//! Real single-hop SOCKS reconnect and tunnel recovery E2E test.

mod common;

use std::future::Future;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use common::{free_ports, logs, read_json_line, stop_all};

async fn within<T>(future: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    timeout(Duration::from_secs(25), future)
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

async fn read_online_for_label(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    label: &str,
    previous_id: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] != "event" || value["event"] != "edge.online" {
            continue;
        }
        if value["data"]["label"] != label {
            continue;
        }
        if value["data"]["id"] == previous_id {
            continue;
        }
        return Ok(value);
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

fn log_text(hub: &Path, edge1: &Path, edge2: &Path) -> String {
    logs(hub, &[edge1, edge2])
}

async fn cleanup(
    hub: &mut Child,
    edge1: &mut Child,
    edge2: &mut Option<Child>,
    server: JoinHandle<()>,
    hub_log: &Path,
    edge1_log: &Path,
    edge2_log: &Path,
) {
    let mut edges: Vec<&mut Child> = vec![edge1];
    if let Some(edge) = edge2.as_mut() {
        edges.push(edge);
    }
    stop_all(hub, &mut edges, server).await;
    let _ = std::fs::remove_file(hub_log);
    let _ = std::fs::remove_file(edge1_log);
    let _ = std::fs::remove_file(edge2_log);
}

#[tokio::test]
async fn single_hop_socks_recovers_after_edge_restart() {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-reconnect-body-{target_port}");
    let body = expected_body.clone();
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                break;
            };
            let body = body.clone();
            tokio::spawn(async move {
                let mut request = [0u8; 1024];
                let _ = stream.read(&mut request).await;
                let response = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes()).await;
            });
        }
    });

    let ports = free_ports(2);
    let edge_port = ports[0];
    let socks_port = ports[1];
    let edge_listen = format!("127.0.0.1:{edge_port}");
    let edge_label = format!("edge@L-{edge_listen}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "reconnect-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-reconnect-{}-{target_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge1_log = base.with_extension("edge1.err");
    let edge2_log = base.with_extension("edge2.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge1_stderr = std::fs::File::create(&edge1_log).expect("create edge1 log");

    let mut edge1 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args(["edge", "--listen", &edge_listen, "--passwd", passwd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge1_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge1");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--connect",
            &edge_listen,
            "--passwd",
            passwd,
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut hub_stdin = hub.stdin.take().expect("hub stdin");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge2: Option<Child> = None;
    let run: Result<(), String> = async {
        within(expect_hello(&mut reader)).await?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"w1","type":"request","cmd":"wait","args":{"count":1,"timeout_seconds":20}}),
        )
        .await?;
        let wait = within(read_result(&mut reader, "w1")).await?;
        if wait["ok"] != true {
            return Err(format!("wait failed: {wait}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"e1","type":"request","cmd":"enter","args":{"edge": edge_label.as_str()}}),
        )
        .await?;
        let enter = within(read_result(&mut reader, "e1")).await?;
        if enter["ok"] != true {
            return Err(format!("enter failed: {enter}"));
        }
        let old_id = enter["data"]["id"]
            .as_str()
            .ok_or_else(|| format!("enter missing id: {enter}"))?
            .to_string();
        if enter["data"]["label"] != edge_label.as_str() {
            return Err(format!("enter selected the wrong label: {enter}"));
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
        let tunnel_id = socks["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("proxy socks missing tunnel_id: {socks}"))?
            .to_string();
        let ready = within(read_event(&mut reader, "ready")).await?;
        if ready["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("socks ready advertised the wrong listener: {ready}"));
        }

        let url = format!("http://127.0.0.1:{target_port}/");
        let first = run_socks_curl(&socks_addr, &url).await?;
        if first != expected_body {
            return Err(format!(
                "first SOCKS request returned {first:?}, expected {expected_body:?}"
            ));
        }

        edge1.kill().await.map_err(|error| format!("kill edge1: {error}"))?;
        edge1.wait().await.map_err(|error| format!("wait edge1: {error}"))?;

        let offline = within(read_event(&mut reader, "edge.offline")).await?;
        if offline["data"]["id"] != old_id.as_str() {
            return Err(format!(
                "offline event does not match the old edge: {offline} old_id={old_id}"
            ));
        }
        within(read_event(&mut reader, "topology")).await?;

        let edge2_stderr = std::fs::File::create(&edge2_log)
            .map_err(|error| format!("create edge2 log: {error}"))?;
        edge2 = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args(["edge", "--listen", &edge_listen, "--passwd", passwd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge2_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("spawn edge2: {error}"))?,
        );

        let online =
            within(read_online_for_label(&mut reader, &edge_label, &old_id)).await?;
        let new_id = online["data"]["id"]
            .as_str()
            .ok_or_else(|| format!("online event missing id: {online}"))?
            .to_string();
        if new_id == old_id {
            return Err(format!("edge restart reused the old peer id: {online}"));
        }
        within(read_event(&mut reader, "topology")).await?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"t1","type":"request","cmd":"topology"}),
        )
        .await?;
        let topology = within(read_result(&mut reader, "t1")).await?;
        if topology["ok"] != true {
            return Err(format!("topology failed: {topology}"));
        }
        let node = topology["data"]["entries"]
            .as_array()
            .and_then(|entries| {
                entries.iter().find(|node| {
                    node["id"] == new_id.as_str() && node["label"] == edge_label.as_str()
                })
            })
            .ok_or_else(|| format!("restarted edge missing from topology: {topology}"))?;
        if node["parent"] != 0 {
            return Err(format!("restarted edge is not a hub child: {topology}"));
        }

        let tunnels = {
            send_request(
                &mut hub_stdin,
                json!({"v":1,"id":"tl1","type":"request","cmd":"tunnel list"}),
            )
            .await?;
            within(read_result(&mut reader, "tl1")).await?
        };
        if tunnels["ok"] != true
            || !tunnels["data"]["tunnels"]
                .as_array()
                .is_some_and(|list| list.iter().any(|tunnel| tunnel["id"] == tunnel_id.as_str()))
        {
            return Err(format!(
                "original SOCKS tunnel disappeared after restart: {tunnels}"
            ));
        }

        let second = run_socks_curl(&socks_addr, &url).await?;
        if second != expected_body {
            return Err(format!(
                "SOCKS request after restart returned {second:?}, expected {expected_body:?}"
            ));
        }

        Ok(())
    }
    .await;

    if let Err(error) = run {
        let logs = log_text(&hub_log, &edge1_log, &edge2_log);
        cleanup(
            &mut hub, &mut edge1, &mut edge2, server, &hub_log, &edge1_log, &edge2_log,
        )
        .await;
        panic!("single-hop reconnect failed: {error}\n{logs}");
    }

    cleanup(
        &mut hub, &mut edge1, &mut edge2, server, &hub_log, &edge1_log, &edge2_log,
    )
    .await;
}
