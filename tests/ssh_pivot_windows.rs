//! Real Windows SSH pivot smoke: the system OpenSSH client (`ssh.exe`)
//! tunnels through a real Win32 `sshd.exe`, a real xproxy edge attaches
//! through the `ssh` control command, and a SOCKS round trip reaches a
//! live HTTP target. No mocks anywhere on the pivot path.
//!
//! Environment contract:
//! * In CI (GITHUB_ACTIONS=true) the smoke is MANDATORY: a missing
//!   OpenSSH capability, tool or configuration failure fails the build.
//! * Outside CI it only runs when `XPROXY_WINDOWS_SSH_SMOKE=1` is set
//!   explicitly (and prints the reason when skipped), so local
//!   `cargo test` runs are not gated on an installed sshd.
//!
//! Isolation: the smoke drives its own `sshd.exe -D -f <config>` child
//! (never the Windows service), generates per-run host/user keys under
//! a temp directory, pins the client to an isolated HOME, and restores
//! `C:\ProgramData\ssh\administrators_authorized_keys` (the only
//! machine-wide file a Win32 sshd consults for administrator accounts)
//! byte-for-byte afterwards. Security-relevant sshd options stay on:
//! publickey-only auth, StrictModes, accept-new on the client, no
//! password fallback, a pinned PermitOpen.

#![cfg(windows)]

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use tokio::io::{AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, Command};
use tokio::time::timeout;

use common::{free_ports, read_json_line};

/// Mandatory in CI; explicit opt-in locally.
const SMOKE_OPT_IN: &str = "XPROXY_WINDOWS_SSH_SMOKE";

/// The Win32 sshd consults this file for accounts in the Administrators
/// group (the CI runner account is one); it is the only machine-wide
/// state this smoke touches, and it is restored in [`Cleanup::drop`].
const ADMIN_KEYS: &str = r"C:\ProgramData\ssh\administrators_authorized_keys";

fn running_in_ci() -> bool {
    std::env::var("GITHUB_ACTIONS").is_ok_and(|value| value == "true")
}

fn opt_in_set() -> bool {
    std::env::var(SMOKE_OPT_IN).is_ok_and(|value| value == "1")
}

async fn within<T>(
    future: impl std::future::Future<Output = Result<T, String>>,
) -> Result<T, String> {
    timeout(Duration::from_secs(60), future)
        .await
        .map_err(|_| "timed out".to_string())?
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

async fn read_json(reader: &mut BufReader<tokio::process::ChildStdout>) -> Result<Value, String> {
    read_json_line(reader).await
}

async fn read_result(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    id: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json(reader).await?;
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
        let value = read_json(reader).await?;
        if value["type"] == "event" && value["event"] == event {
            return Ok(value);
        }
    }
}

async fn expect_hello(reader: &mut BufReader<tokio::process::ChildStdout>) -> Result<(), String> {
    loop {
        let value = read_json(reader).await?;
        if value["type"] == "event" && value["event"] == "hello" {
            return Ok(());
        }
    }
}

/// Fail-fast tool probe. In CI a missing tool is a hard failure — the
/// capability installation step is part of this smoke's contract.
fn require_tool(program: &str, ci: bool) {
    let found = std::process::Command::new("where.exe")
        .arg(program)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|status| status.success())
        .unwrap_or(false);
    assert!(
        found,
        "{program} not found on PATH{}",
        if ci {
            " — the windows-core job must install the OpenSSH Server capability before this smoke"
        } else {
            " — install the Windows OpenSSH client/server optional features"
        }
    );
}

/// Resolve a tool's absolute path. Win32 sshd re-execs itself and refuses
/// to start from a bare PATH lookup (`sshd re-exec requires execution with
/// an absolute path`), so the server spawn must use the resolved value.
fn tool_path(program: &str) -> PathBuf {
    let output = std::process::Command::new("where.exe")
        .arg(program)
        .output()
        .unwrap_or_else(|error| panic!("where.exe {program}: {error}"));
    assert!(
        output.status.success(),
        "where.exe {program} failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8_lossy(&output.stdout);
    let path = stdout
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or_else(|| panic!("where.exe {program} returned no path"));
    PathBuf::from(path)
}

/// Checked `icacls` rewriter: every ACL/ownership mutation must succeed
/// loudly here — a silent failure would only resurface later as an
/// opaque publickey rejection in the preflight three steps down.
fn icacls_checked(path: &Path, args: &[&str]) -> Result<(), String> {
    let output = std::process::Command::new("icacls.exe")
        .arg(path)
        .args(args)
        .output()
        .map_err(|error| format!("icacls spawn: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "icacls {} {:?} failed: {}",
            path.display(),
            args,
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(())
}

/// Restores every machine-visible thing the smoke may touch. Every field
/// uses take-semantics so running it twice (explicit async cleanup plus
/// the sync Drop fallback after a panic) stays idempotent.
struct Cleanup {
    sshd: Option<Child>,
    hub: Option<Child>,
    edge: Option<Child>,
    admin_keys_backup: Option<Vec<u8>>,
    base: Option<PathBuf>,
}

impl Cleanup {
    async fn run(&mut self) {
        for child in [self.hub.as_mut(), self.edge.as_mut(), self.sshd.as_mut()]
            .into_iter()
            .flatten()
        {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.restore_admin_keys();
        self.remove_base();
    }

    fn kill_children_sync(&mut self) {
        let children = [self.hub.as_mut(), self.edge.as_mut(), self.sshd.as_mut()];
        for child in children.into_iter().flatten() {
            let _ = child.start_kill();
        }
    }

    fn restore_admin_keys(&mut self) {
        let Some(backup) = self.admin_keys_backup.take() else {
            // No backup: the file did not exist before the smoke. Remove
            // it only if the smoke created it.
            let _ = std::fs::remove_file(ADMIN_KEYS);
            return;
        };
        if std::fs::read(ADMIN_KEYS).ok() != Some(backup.clone()) {
            let _ = std::fs::write(ADMIN_KEYS, backup);
        }
    }

    fn remove_base(&mut self) {
        if let Some(base) = self.base.take() {
            let _ = std::fs::remove_dir_all(base);
        }
    }
}

impl Drop for Cleanup {
    /// Synchronous fallback after an assertion panic (the async runtime
    /// may be shutting down): kill the children `start_kill`-style and
    /// restore the machine state. The explicit async path already ran
    /// for successful flows; every step here is idempotent.
    fn drop(&mut self) {
        self.kill_children_sync();
        self.restore_admin_keys();
        self.remove_base();
    }
}

#[tokio::test]
async fn ssh_pivot_attaches_edge_and_socks_reaches_target_on_windows() {
    let ci = running_in_ci();
    if !ci && !opt_in_set() {
        eprintln!(
            "[skip] windows ssh pivot smoke: not running in CI and {SMOKE_OPT_IN}=1 is not set; \
             set it on a machine with the Windows OpenSSH client and server to run the smoke"
        );
        return;
    }

    for tool in [
        "ssh.exe",
        "sshd.exe",
        "ssh-keygen.exe",
        "curl.exe",
        "pwsh.exe",
    ] {
        require_tool(tool, ci);
    }

    let user = std::env::var("USERNAME").unwrap_or_else(|_| "runneradmin".into());
    let target_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target_listener
        .local_addr()
        .expect("HTTP target address")
        .port();
    let expected_body = format!("xproxy-windows-ssh-smoke-{target_port}");
    let http_target = {
        let body = expected_body.clone();
        tokio::spawn(async move {
            let Ok((mut stream, _)) = target_listener.accept().await else {
                return;
            };
            let mut request = [0u8; 1024];
            use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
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
        })
    };

    let ports = free_ports(4);
    let sshd_port = ports[0];
    let hub_port = ports[1];
    let dport = ports[2];
    let socks_port = ports[3];
    let edge_listen = format!("127.0.0.1:{dport}");
    let edge_label = format!("edge@L-{edge_listen}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "windows-ssh-smoke-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-win-ssh-smoke-{}-{target_port}",
        std::process::id()
    ));
    // Isolated client HOME so the probe writes no run state into the
    // real user profile (known_hosts lands in the temp dir).
    let home = base.join("home");
    let ssh_dir = home.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).expect("isolated client HOME");
    let host_key = base.join("host_ed25519_key");
    let client_key = base.join("client_ed25519_key");

    let admin_keys_backup = std::fs::read(ADMIN_KEYS).ok();
    let mut cleanup = Cleanup {
        sshd: None,
        hub: None,
        edge: None,
        admin_keys_backup,
        base: Some(base.clone()),
    };

    let run: Result<(), String> = async {
        for file in [&host_key, &client_key] {
            let output = std::process::Command::new("ssh-keygen.exe")
                .args(["-t", "ed25519", "-N", "", "-f"])
                .arg(file)
                .output()
                .map_err(|error| format!("ssh-keygen spawn: {error}"))?;
            if !output.status.success() {
                return Err(format!(
                    "ssh-keygen failed for {}: {}",
                    file.display(),
                    String::from_utf8_lossy(&output.stderr)
                ));
            }
        }

        // The Win32 OpenSSH client refuses private keys whose ACL lets
        // anyone else read them (UNPROTECTED PRIVATE KEY FILE): pin the
        // owner to the running user, strip inherited ACEs and leave the
        // account alone with Full control. Not a weakening — the
        // opposite: only the key's own user may touch it.
        icacls_checked(&client_key, &["/setowner", user.as_str()])?;
        icacls_checked(&client_key, &["/inheritance:r"])?;
        let client_grant = format!("{user}:F");
        icacls_checked(&client_key, &["/grant", client_grant.as_str()])?;

        // Install the client key for an administrator account the only
        // way a Win32 sshd accepts without weakening StrictModes: the
        // administrators_authorized_keys file. The Win32 server ignores
        // that file unless its OWNER is Administrators or SYSTEM and its
        // ACEs allow exactly those two — the exact failure mode seen in
        // the first CI round ("Failed publickey for ... [preauth]" with
        // only /grant applied). The Cleanup guard restores the previous
        // content afterwards.
        let admin_path = Path::new(ADMIN_KEYS);
        if let Some(parent) = admin_path.parent() {
            std::fs::create_dir_all(parent).map_err(|error| format!("mkdir sshd dir: {error}"))?;
        }
        let pubkey = std::fs::read_to_string(client_key.with_extension("pub"))
            .map_err(|error| format!("read client pubkey: {error}"))?;
        let pubkey = pubkey.trim_end();
        let existing = std::fs::read_to_string(admin_path).unwrap_or_default();
        if !existing.contains(pubkey) {
            let mut authorized = existing;
            if !authorized.is_empty() && !authorized.ends_with('\n') {
                authorized.push('\n');
            }
            authorized.push_str(pubkey);
            authorized.push('\n');
            std::fs::write(admin_path, authorized)
                .map_err(|error| format!("write admin authorized_keys: {error}"))?;
        }
        // Owner first (the requirement the Win32 sshd actually checks),
        // then the ACE hygiene with no inherited ACEs. Both checked:
        // an ACL failure must fail the smoke here and now, not
        // masquerade as an auth failure three steps later.
        icacls_checked(admin_path, &["/setowner", "Administrators"])?;
        icacls_checked(
            admin_path,
            &["/inheritance:r", "/grant", "Administrators:F", "/grant", "SYSTEM:F"],
        )?;

        // Pin the exact authorized_keys file instead of relying on the
        // Win32 account-specific default lookup. StrictModes still checks
        // its owner and ACEs; this only removes lookup ambiguity.
        let sshd_config = base.join("sshd_config");
        std::fs::write(
            &sshd_config,
            format!(
                "Port {sshd_port}\n\
                 ListenAddress 127.0.0.1\n\
                 HostKey {}\n\
                 AuthorizedKeysFile {}\n\
                 PubkeyAuthentication yes\n\
                 PasswordAuthentication no\n\
                 KbdInteractiveAuthentication no\n\
                 AuthenticationMethods publickey\n\
                 AllowUsers {user}\n\
                 AllowTcpForwarding local\n\
                 PermitOpen 127.0.0.1:{dport}\n\
                 GatewayPorts no\n\
                 StrictModes yes\n\
                 LogLevel DEBUG3\n",
                host_key.display(),
                admin_path.display(),
            ),
        )
        .map_err(|error| format!("write sshd config: {error}"))?;

        let sshd_stderr = std::fs::File::create(base.join("sshd.err")).expect("create sshd log");
        cleanup.sshd = Some(
            Command::new(tool_path("sshd.exe"))
                .arg("-D")
                .arg("-e")
                .arg("-f")
                .arg(&sshd_config)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(sshd_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("sshd spawn: {error}"))?,
        );

        // Listen barrier (not an error retry): wait until the per-run
        // sshd actually accepts TCP, so the preflight separates "sshd
        // never started" from any authentication problem.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            match tokio::net::TcpStream::connect(("127.0.0.1", sshd_port)).await {
                Ok(_probe) => break,
                Err(error) => {
                    if Instant::now() >= deadline {
                        return Err(format!(
                            "sshd never listened on 127.0.0.1:{sshd_port}: {error}\n{}",
                            read_all_logs(&base)
                        ));
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            }
        }

        // A REAL OpenSSH client preflight — same key, same isolated
        // HOME/USERPROFILE, same accept-new posture as the pivot below —
        // proving the publickey path end to end before the XProxy pivot
        // is wired. It cannot substitute for the pivot: its success is a
        // prerequisite, never the smoke result. A failure carries the
        // client stderr plus the DEBUG3 sshd log verbatim.
        let preflight = tokio::time::timeout(
            Duration::from_secs(60),
            Command::new(tool_path("ssh.exe"))
                .arg("-p")
                .arg(sshd_port.to_string())
                .arg("-o")
                .arg("StrictHostKeyChecking=accept-new")
                .arg("-o")
                .arg("BatchMode=yes")
                .arg("-i")
                .arg(&client_key)
                .arg(format!("{user}@127.0.0.1"))
                .arg("echo xproxy-ssh-ready")
                .env("HOME", &home)
                .env("USERPROFILE", &home)
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| "ssh publickey preflight timed out".to_string())?
        .map_err(|error| format!("ssh preflight spawn: {error}"))?;
        if !preflight.status.success() {
            return Err(format!(
                "ssh publickey preflight failed (status {}):\nclient stderr: {}\n{}",
                preflight.status,
                String::from_utf8_lossy(&preflight.stderr),
                read_all_logs(&base)
            ));
        }
        let marker = String::from_utf8_lossy(&preflight.stdout).trim().to_string();
        if marker != "xproxy-ssh-ready" {
            return Err(format!(
                "ssh publickey preflight printed {marker:?} instead of the ready marker"
            ));
        }

        let edge_stderr = std::fs::File::create(base.join("edge.err")).expect("create edge log");
        cleanup.edge = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args(["edge", "--listen", &edge_listen, "--passwd", passwd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("xproxy edge spawn: {error}"))?,
        );

        let hub_stderr = std::fs::File::create(base.join("hub.err")).expect("create hub log");
        let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args([
                "hub",
                "--listen",
                &format!("127.0.0.1:{hub_port}"),
                "--passwd",
                passwd,
                "--json",
            ])
            // HOME for the portable behavior and USERPROFILE for the
            // win32 fallback: together every Win32 OpenSSH build keeps
            // known_hosts/run state inside the temp home instead of the
            // real user profile.
            .env("HOME", &home)
            .env("USERPROFILE", &home)
            .env_remove("SSH_AUTH_SOCK")
            .env_remove("SSH_AGENT_PID")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::from(hub_stderr))
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("xproxy hub spawn: {error}"))?;
        let hub_stdout = hub.stdout.take().expect("hub stdout");
        let mut hub_stdin = hub.stdin.take().expect("hub stdin");
        cleanup.hub = Some(hub);
        let mut reader = BufReader::new(hub_stdout);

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

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"t1","type":"request","cmd":"topo"}),
        )
        .await?;
        let topology = within(read_result(&mut reader, "t1")).await?;
        if topology["ok"] != true
            || !topology["data"]["entries"].as_array().is_some_and(|entries| {
                entries.iter().any(|node| {
                    node["id"] == node_id.as_str()
                        && node["number"].as_u64() == Some(node_number)
                        && node["label"].as_str() == Some(edge_label.as_str())
                })
            })
        {
            return Err(format!("ssh-attached edge missing from topology: {topology}"));
        }

        // The SSH pivot registers the edge but does not implicitly select
        // it for edge-scoped commands. Enter it explicitly before SOCKS.
        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"e1","type":"request","cmd":"enter","args":{"edge": node_number}}),
        )
        .await?;
        let entered = within(read_result(&mut reader, "e1")).await?;
        if entered["ok"] != true {
            return Err(format!("enter ssh-attached edge failed: {entered}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"s1","type":"request","cmd":"proxy socks","args":{"listen": socks_addr}}),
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
        let output = timeout(
            Duration::from_secs(40),
            Command::new("curl.exe")
                .args([
                    "--silent",
                    "--show-error",
                    "--fail",
                    "--max-time",
                    "30",
                    "--socks5-hostname",
                    &socks_addr,
                    &url,
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await
        .map_err(|_| "curl timed out".to_string())?
        .map_err(|error| format!("curl spawn: {error}"))?;
        if !output.status.success() {
            return Err(format!(
                "curl through the pivot failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        let body =
            String::from_utf8(output.stdout).map_err(|error| format!("curl stdout: {error}"))?;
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
        let logs = read_all_logs(&base);
        cleanup.run().await;
        panic!("windows ssh pivot smoke failed: {error}\n{logs}");
    }

    // Lifecycle claim, mirroring the Linux E2E: once the hub exits, its
    // runtime teardown drops the pivot transport and the platform drop
    // guard must have taken the ssh.exe tree down with it.
    if let Some(process) = cleanup.hub.as_mut() {
        let _ = timeout(Duration::from_secs(30), process.wait())
            .await
            .expect("the exiting hub settles within 30s")
            .expect("hub process alive");
    }
    let leftover_output = std::process::Command::new("pwsh.exe")
        .args([
            "-NoProfile",
            "-Command",
            &format!(
                "@(Get-CimInstance Win32_Process -Filter \"Name='ssh.exe'\" | \
                 Where-Object {{ $_.CommandLine -like '*-W 127.0.0.1:{dport} *' }}).Count"
            ),
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output();
    let output = leftover_output.expect("the ssh.exe leftover probe must run");
    assert!(
        output.status.success(),
        "ssh.exe leftover probe failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let counted = String::from_utf8_lossy(&output.stdout).trim().to_string();
    let counted: usize = counted.parse().unwrap_or(usize::MAX);
    assert_eq!(
        counted, 0,
        "the ssh.exe -W tunnel outlived the hub: the drop guard must tear it down"
    );

    http_target.abort();
    cleanup.run().await;
}

fn read_all_logs(base: &Path) -> String {
    let mut out = String::new();
    for name in ["hub.err", "edge.err", "sshd.err"] {
        let path = base.join(name);
        match std::fs::read_to_string(&path) {
            Ok(text) => {
                out.push_str(&format!("--- {name} ---\n{text}\n"));
            }
            Err(error) => {
                out.push_str(&format!("--- {name} --- (unreadable: {error})\n"));
            }
        }
    }
    out
}
