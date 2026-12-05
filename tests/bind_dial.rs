//! Real bind/dial control-plane E2E: dynamic link listeners and SOCKS.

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
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] != "event" || value["event"] != "edge.online" {
            continue;
        }
        if value["data"]["label"] == label {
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

fn log_text(hub: &Path, edge1: &Path, edge2: &Path) -> String {
    logs(hub, &[edge1, edge2])
}

async fn cleanup(
    hub: &mut Child,
    edge1: &mut Option<Child>,
    edge2: &mut Option<Child>,
    server: JoinHandle<()>,
    hub_log: &Path,
    edge1_log: &Path,
    edge2_log: &Path,
) {
    let mut edges: Vec<&mut Child> = Vec::new();
    if let Some(edge) = edge1.as_mut() {
        edges.push(edge);
    }
    if let Some(edge) = edge2.as_mut() {
        edges.push(edge);
    }
    stop_all(hub, &mut edges, server).await;
    let _ = std::fs::remove_file(hub_log);
    let _ = std::fs::remove_file(edge1_log);
    let _ = std::fs::remove_file(edge2_log);
}

#[tokio::test]
async fn bind_and_dial_attach_dynamic_nodes_and_socks_reaches_target() {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-bind-dial-body-{target_port}");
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

    let ports = free_ports(4);
    let hub_port = ports[0];
    let bind_port = ports[1];
    let edge2_port = ports[2];
    let socks_port = ports[3];
    let hub_listen = format!("127.0.0.1:{hub_port}");
    let bind_addr = format!("0.0.0.0:{bind_port}");
    let bind_connect = format!("127.0.0.1:{bind_port}");
    let edge1_label = format!("edge@{bind_connect}");
    let edge2_listen = format!("127.0.0.1:{edge2_port}");
    let edge2_label = format!("edge@L-{edge2_listen}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "bind-dial-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-bind-dial-{}-{target_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge1_log = base.with_extension("edge1.err");
    let edge2_log = base.with_extension("edge2.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge1_stderr = std::fs::File::create(&edge1_log).expect("create edge1 log");
    let edge2_stderr = std::fs::File::create(&edge2_log).expect("create edge2 log");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args(["hub", "--listen", &hub_listen, "--passwd", passwd, "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut hub_stdin = hub.stdin.take().expect("hub stdin");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge1: Option<Child> = None;
    let mut edge2: Option<Child> = None;
    let run: Result<(), String> = async {
        within(expect_hello(&mut reader)).await?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"b1","type":"request","cmd":"bind","args":{"port": bind_port}}),
        )
        .await?;
        let bind = within(read_result(&mut reader, "b1")).await?;
        if bind["ok"] != true {
            return Err(format!("bind failed: {bind}"));
        }
        let bind_tunnel = bind["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("bind missing tunnel_id: {bind}"))?
            .to_string();
        let ready = within(read_event(&mut reader, "ready")).await?;
        if ready["data"]["listen"] != bind_addr.as_str() {
            return Err(format!("bind ready advertised the wrong listener: {ready}"));
        }

        edge1 = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args(["edge", "--connect", &bind_connect, "--passwd", passwd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge1_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("spawn edge1: {error}"))?,
        );
        let online1 = within(read_online_for_label(&mut reader, &edge1_label)).await?;
        let node1 = online1["data"]["edge"]
            .as_u64()
            .ok_or_else(|| format!("edge1 online event missing edge number: {online1}"))?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"t1","type":"request","cmd":"topology"}),
        )
        .await?;
        let topology1 = within(read_result(&mut reader, "t1")).await?;
        if topology1["ok"] != true || !topology_has(&topology1, &edge1_label, node1) {
            return Err(format!("edge1 missing from topology: {topology1}"));
        }

        edge2 = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args(["edge", "--listen", &edge2_listen, "--passwd", passwd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge2_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("spawn edge2: {error}"))?,
        );

        within(wait_for_log(
            &edge2_log,
            "edge listening for hub / child edges",
        ))
        .await?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"d1","type":"request","cmd":"dial","args":{"ip":"127.0.0.1","port":edge2_port}}),
        )
        .await?;
        let dial = within(read_result(&mut reader, "d1")).await?;
        if dial["ok"] != true {
            return Err(format!("dial failed: {dial}"));
        }
        let node2 = dial["data"]["number"]
            .as_u64()
            .ok_or_else(|| format!("dial missing edge number: {dial}"))?;
        if node2 == node1 {
            return Err(format!(
                "dial attached the same node as bind: node1={node1}, dial={dial}"
            ));
        }

        let online2 = within(read_online_for_label(&mut reader, &edge2_label)).await?;
        if online2["data"]["edge"].as_u64() != Some(node2) {
            return Err(format!(
                "dial edge number does not match online event: dial={dial} online={online2}"
            ));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"t2","type":"request","cmd":"topology"}),
        )
        .await?;
        let topology2 = within(read_result(&mut reader, "t2")).await?;
        if topology2["ok"] != true
            || !topology_has(&topology2, &edge1_label, node1)
            || !topology_has(&topology2, &edge2_label, node2)
        {
            return Err(format!(
                "dynamic nodes missing from topology: {topology2}"
            ));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"e1","type":"request","cmd":"enter","args":{"edge": edge2_label.as_str()}}),
        )
        .await?;
        let enter = within(read_result(&mut reader, "e1")).await?;
        if enter["ok"] != true || enter["data"]["number"].as_u64() != Some(node2) {
            return Err(format!("enter did not select dialed edge: {enter}"));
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
        let socks_tunnel = socks["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("proxy socks missing tunnel_id: {socks}"))?
            .to_string();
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
            json!({"v":1,"id":"tl1","type":"request","cmd":"tunnel list"}),
        )
        .await?;
        let tunnels = within(read_result(&mut reader, "tl1")).await?;
        if tunnels["ok"] != true {
            return Err(format!("tunnel list failed: {tunnels}"));
        }
        let tunnel = tunnels["data"]["tunnels"]
            .as_array()
            .and_then(|list| list.iter().find(|tunnel| tunnel["id"] == socks_tunnel.as_str()))
            .ok_or_else(|| format!("SOCKS tunnel missing from list: {tunnels}"))?;
        if tunnel["edge"].as_u64() != Some(node2)
            || tunnel["kind"] != "socks"
            || !tunnel["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains(&socks_addr))
        {
            return Err(format!(
                "SOCKS tunnel metadata is wrong: tunnel={tunnel} node2={node2}"
            ));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"tc1","type":"request","cmd":"tunnel close","args":{"id": bind_tunnel.as_str()}}),
        )
        .await?;
        let closed = within(read_result(&mut reader, "tc1")).await?;
        if closed["ok"] != true {
            return Err(format!("bind tunnel close failed: {closed}"));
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
        panic!("bind/dial E2E failed: {error}\n{logs}");
    }

    cleanup(
        &mut hub, &mut edge1, &mut edge2, server, &hub_log, &edge1_log, &edge2_log,
    )
    .await;
}

fn topology_has(topology: &Value, label: &str, number: u64) -> bool {
    topology["data"]["entries"]
        .as_array()
        .is_some_and(|entries| {
            entries
                .iter()
                .any(|node| node["label"] == label && node["number"].as_u64() == Some(number))
        })
}
