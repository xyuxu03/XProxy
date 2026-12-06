//! Real SSH pivot E2E: hub -> ssh -W -> edge listener -> SOCKS target.
//!
//! Unix-only: the harness drives a real `/usr/sbin/sshd` and POSIX
//! permissions. A Windows OpenSSH smoke counterpart will live elsewhere.

#![cfg(unix)]

mod common;

use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use common::{free_ports, read_json_line};

async fn within<T>(future: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    timeout(Duration::from_secs(30), future)
        .await
        .map_err(|_| "timed out waiting for hub JSONL".to_string())?
}

async fn expect_hello(reader: &mut BufReader<tokio::process::ChildStdout>) -> Result<(), String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "event" && value["event"] == "hello" {
            return Ok(());
        }
    }
}

async fn send_request(writer: &mut ChildStdin, value: Value) -> Result<(), String> {
    let mut line =
        serde_json::to_vec(&value).map_err(|error| format!("encode request: {error}"))?;
    line.push(b'\n');
    writer
        .write_all(&line)
        .await
        .map_err(|error| format!("write hub stdin: {error}"))?;
    writer
        .flush()
        .await
        .map_err(|error| format!("flush hub stdin: {error}"))
}

async fn read_result(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    id: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "result" && value["id"] == id {
            return Ok(value);
        }
    }
}

async fn read_event(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    event: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "event" && value["event"] == event {
            return Ok(value);
        }
    }
}

async fn wait_for_log(path: &Path, needle: &str) -> Result<(), String> {
    loop {
        let text = std::fs::read_to_string(path).unwrap_or_default();
        if text.contains(needle) {
            return Ok(());
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn run_socks_curl(socks: &str, url: &str) -> Result<String, String> {
    let output = timeout(
        Duration::from_secs(20),
        Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                "15",
                "--socks5-hostname",
                socks,
                url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "curl timed out".to_string())?
    .map_err(|error| format!("failed to run curl: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| format!("curl stdout: {error}"))
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| format!("<unreadable: {error}>"))
}

fn logs(hub: &Path, edge: &Path, sshd: &Path) -> String {
    format!(
        "--- hub stderr ---\n{}\n--- edge stderr ---\n{}\n--- sshd stderr ---\n{}",
        read_log(hub),
        read_log(edge),
        read_log(sshd)
    )
}

async fn cleanup(
    hub: &mut Option<Child>,
    edge: &mut Option<Child>,
    sshd: &mut Option<Child>,
    server: JoinHandle<()>,
    base: &Path,
    client_key: &Path,
) {
    if let Some(child) = hub.as_mut() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    let _ = std::process::Command::new("/usr/bin/pkill")
        .args(["-f", &client_key.to_string_lossy()])
        .status();
    if let Some(child) = edge.as_mut() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    if let Some(child) = sshd.as_mut() {
        let _ = child.kill().await;
        let _ = child.wait().await;
    }
    server.abort();
    let _ = std::fs::remove_dir_all(base);
}

fn run_keygen(args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new("/usr/bin/ssh-keygen")
        .args(args)
        .output()
        .map_err(|error| format!("run ssh-keygen: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "ssh-keygen failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

fn current_user() -> Result<String, String> {
    let output = std::process::Command::new("/usr/bin/id")
        .arg("-un")
        .output()
        .map_err(|error| format!("run id -un: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "id -un failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(String::from_utf8(output.stdout)
        .map_err(|error| format!("id -un stdout: {error}"))?
        .trim()
        .to_string())
}

#[tokio::test]
async fn ssh_pivot_attaches_edge_and_socks_reaches_target() {
    for tool in [
        "/usr/sbin/sshd",
        "/usr/bin/ssh",
        "/usr/bin/ssh-keygen",
        "/usr/bin/pgrep",
    ] {
        assert!(
            Path::new(tool).is_file(),
            "required SSH tool is unavailable: {tool}"
        );
    }

    let user = current_user().expect("current user");
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-ssh-pivot-body-{target_port}");
    let body = expected_body.clone();
    let server = tokio::spawn(async move {
        let (mut stream, _) = target.accept().await.expect("accept HTTP connection");
        let mut request = [0u8; 1024];
        let _ = stream.read(&mut request).await.expect("read HTTP request");
        let response = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream
            .write_all(response.as_bytes())
            .await
            .expect("write HTTP response");
    });

    let ports = free_ports(4);
    let sshd_port = ports[0];
    let hub_port = ports[1];
    let dport = ports[2];
    let socks_port = ports[3];
    let hub_listen = format!("127.0.0.1:{hub_port}");
    let edge_listen = format!("127.0.0.1:{dport}");
    let edge_label = format!("edge@L-{edge_listen}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "ssh-pivot-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-ssh-pivot-{}-{target_port}",
        std::process::id()
    ));
    let home = base.join("home");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("create isolated HOME");
    std::fs::set_permissions(&home, std::fs::Permissions::from_mode(0o700)).expect("chmod HOME");
    std::fs::set_permissions(&ssh_dir, std::fs::Permissions::from_mode(0o700)).expect("chmod .ssh");
    let known_hosts = ssh_dir.join("known_hosts");
    std::fs::write(&known_hosts, b"").expect("create known_hosts");
    std::fs::set_permissions(&known_hosts, std::fs::Permissions::from_mode(0o600))
        .expect("chmod known_hosts");

    let host_key = base.join("host_key");
    let client_key = base.join("client_key");
    let host_key_text = host_key.to_string_lossy().into_owned();
    let client_key_text = client_key.to_string_lossy().into_owned();
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f", &host_key_text])
        .expect("generate host key");
    run_keygen(&["-q", "-t", "ed25519", "-N", "", "-f", &client_key_text])
        .expect("generate client key");
    let authorized_keys = base.join("authorized_keys");
    std::fs::copy(client_key.with_extension("pub"), &authorized_keys)
        .expect("install authorized key");
    std::fs::set_permissions(&authorized_keys, std::fs::Permissions::from_mode(0o600))
        .expect("chmod authorized_keys");
    std::fs::set_permissions(&host_key, std::fs::Permissions::from_mode(0o600))
        .expect("chmod host key");
    std::fs::set_permissions(&client_key, std::fs::Permissions::from_mode(0o600))
        .expect("chmod client key");

    let sshd_config = base.join("sshd_config");
    let sshd_pid = base.join("sshd.pid");
    let sshd_config_text = sshd_config.to_string_lossy().into_owned();
    std::fs::write(
        &sshd_config,
        format!(
            "Port {sshd_port}\n\
             ListenAddress 127.0.0.1\n\
             HostKey {}\n\
             PidFile {}\n\
             AuthorizedKeysFile {}\n\
             PubkeyAuthentication yes\n\
             PasswordAuthentication no\n\
             KbdInteractiveAuthentication no\n\
             AuthenticationMethods publickey\n\
             PermitRootLogin no\n\
             AllowUsers {user}\n\
             AllowTcpForwarding local\n\
             PermitOpen 127.0.0.1:{dport}\n\
             GatewayPorts no\n\
             UsePAM no\n\
             StrictModes no\n\
             LogLevel VERBOSE\n",
            host_key.display(),
            sshd_pid.display(),
            authorized_keys.display()
        ),
    )
    .expect("write sshd config");

    let hub_log = base.join("hub.err");
    let edge_log = base.join("edge.err");
    let sshd_log = base.join("sshd.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge_stderr = std::fs::File::create(&edge_log).expect("create edge log");
    let sshd_stderr = std::fs::File::create(&sshd_log).expect("create sshd log");

    let mut sshd = Some(
        Command::new("/usr/sbin/sshd")
            .args(["-D", "-e", "-f", &sshd_config_text])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(sshd_stderr))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn isolated sshd"),
    );
    let sshd_ready = within(wait_for_log(
        &sshd_log,
        &format!("Server listening on 127.0.0.1 port {sshd_port}"),
    ))
    .await;
    if let Err(error) = sshd_ready {
        let logs = logs(&hub_log, &edge_log, &sshd_log);
        cleanup(&mut None, &mut None, &mut sshd, server, &base, &client_key).await;
        panic!("isolated sshd did not start: {error}\n{logs}");
    }

    let mut edge = Some(
        Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args(["edge", "--listen", &edge_listen, "--passwd", passwd])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(edge_stderr))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn xproxy edge"),
    );
    let edge_ready = within(wait_for_log(
        &edge_log,
        "edge listening for hub / child edges",
    ))
    .await;
    if let Err(error) = edge_ready {
        let logs = logs(&hub_log, &edge_log, &sshd_log);
        cleanup(&mut None, &mut edge, &mut sshd, server, &base, &client_key).await;
        panic!("edge listener did not start: {error}\n{logs}");
    }

    let mut hub = Some(
        Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args(["hub", "--listen", &hub_listen, "--passwd", passwd, "--json"])
            .env("HOME", &home)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_AGENT_PID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(hub_stderr))
            .kill_on_drop(true)
            .spawn()
            .expect("spawn xproxy hub"),
    );
    let hub_stdout = hub
        .as_mut()
        .and_then(|child| child.stdout.take())
        .expect("hub stdout");
    let mut hub_stdin = hub
        .as_mut()
        .and_then(|child| child.stdin.take())
        .expect("hub stdin");
    let mut reader = BufReader::new(hub_stdout);

    let run: Result<(), String> = async {
        within(expect_hello(&mut reader)).await?;

        let ssh_line = format!(
            "ssh {user}@127.0.0.1:{sshd_port} {dport} key:{}",
            client_key.display()
        );
        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"ssh1","type":"request","line": ssh_line}),
        )
        .await?;
        let ssh = within(read_result(&mut reader, "ssh1")).await?;
        if ssh["ok"] != true {
            return Err(format!("ssh pivot failed: {ssh}"));
        }
        let node_id = ssh["data"]["id"]
            .as_str()
            .ok_or_else(|| format!("ssh pivot missing node id: {ssh}"))?
            .to_string();
        let node_number = ssh["data"]["number"]
            .as_u64()
            .ok_or_else(|| format!("ssh pivot missing edge number: {ssh}"))?;
        if ssh["data"]["label"] != edge_label.as_str() {
            return Err(format!(
                "ssh pivot attached the wrong node label: {ssh} expected {edge_label:?}"
            ));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"t1","type":"request","cmd":"topology"}),
        )
        .await?;
        let topology = within(read_result(&mut reader, "t1")).await?;
        if topology["ok"] != true
            || !topology["data"]["entries"].as_array().is_some_and(|entries| {
                entries.iter().any(|node| {
                    node["id"] == node_id.as_str()
                        && node["number"].as_u64() == Some(node_number)
                        && node["label"] == edge_label.as_str()
                })
            })
        {
            return Err(format!("ssh-attached edge missing from topology: {topology}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"e1","type":"request","cmd":"enter","args":{"edge": node_id.as_str()}}),
        )
        .await?;
        let enter = within(read_result(&mut reader, "e1")).await?;
        if enter["ok"] != true || enter["data"]["number"].as_u64() != Some(node_number) {
            return Err(format!("enter did not select the ssh-attached edge: {enter}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"s1","type":"request","cmd":"proxy socks","args":{"listen": socks_addr.as_str()}}),
        )
        .await?;
        let socks = within(read_result(&mut reader, "s1")).await?;
        if socks["ok"] != true {
            return Err(format!("proxy socks failed: {socks}"));
        }
        let ready = within(read_event(&mut reader, "ready")).await?;
        if ready["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("SOCKS ready advertised the wrong listener: {ready}"));
        }

        let url = format!("http://127.0.0.1:{target_port}/");
        let body = run_socks_curl(&socks_addr, &url).await?;
        if body != expected_body {
            return Err(format!(
                "SOCKS body mismatch: got {body:?}, expected {expected_body:?}"
            ));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"x1","type":"request","cmd":"exit"}),
        )
        .await?;
        let exit = within(read_result(&mut reader, "x1")).await?;
        if exit["ok"] != true {
            return Err(format!("exit failed: {exit}"));
        }
        Ok(())
    }
    .await;

    if let Err(error) = run {
        let logs = logs(&hub_log, &edge_log, &sshd_log);
        cleanup(&mut hub, &mut edge, &mut sshd, server, &base, &client_key).await;
        panic!("ssh pivot E2E failed: {error}\n{logs}");
    }

    // The pivot lifecycle claim, end to end on the production path: the
    // hub exits normally (no kill), its runtime teardown drops the pivot
    // transport, and the transport's drop guard must take the system
    // `ssh -W` tree down with it. The process exit is awaited first so
    // the observation is deterministic; then poll bounded for the sync
    // kill to land in /proc.
    // The hub must be fully gone before judging the ssh tree: its exit
    // drops the runtime, the pivot transport, and the scoped ssh child
    // (the drop guard kills synchronously during teardown).
    if let Some(hub_process) = hub.as_mut() {
        let _joined = tokio::time::timeout(Duration::from_secs(10), hub_process.wait())
            .await
            .expect("the exiting hub settles within 10s")
            .expect("hub process alive");
    }

    let ssh_pattern = format!("ssh -W 127.0.0.1:{dport} ");
    let linger_deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        let alive = std::process::Command::new("/usr/bin/pgrep")
            .args(["-f", &ssh_pattern])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !alive {
            break;
        }
        assert!(
            tokio::time::Instant::now() < linger_deadline,
            "the system ssh -W process outlived the hub: the pivot transport drop must tear it down"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    cleanup(&mut hub, &mut edge, &mut sshd, server, &base, &client_key).await;
}
