//! Plain-WebSocket end-to-end tests over the real binaries (no TLS yet).
//!
//! Covers: single-hop WS SOCKS/curl, two-hop WS SOCKS/curl with the same
//! topology/deep-node assertions as the TCP tests, the decoy HTTP backend
//! answering non-Upgrade probes on a WS listener without leaking a fingerprint,
//! and the real `--decoy-backend` reverse proxy coexisting with WS tunnels.

mod common;

use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use common::{
    find_unreachable_backend_url, free_ports, logs, read_json_line, read_until_ready,
    run_curl_probe, spawn_decoy_backend, stop_all,
};

async fn run_curl(extra: &[&str]) -> Result<String, String> {
    let mut command = Command::new("curl");
    command.args(["--silent", "--show-error", "--fail", "--max-time", "15"]);
    command.args(extra);
    let output = timeout(
        Duration::from_secs(20),
        command.stdin(Stdio::null()).output(),
    )
    .await
    .map_err(|_| "curl timed out".to_string())?
    .map_err(|error| format!("spawn curl: {error}"))?;
    if output.status.success() {
        String::from_utf8(output.stdout).map_err(|_| "curl body was not utf-8".to_string())
    } else {
        Err(format!(
            "curl failed: {} {}",
            output.status,
            String::from_utf8_lossy(&output.stderr)
        ))
    }
}

async fn spawn_http_target(body: String) -> (u16, tokio::task::JoinHandle<()>) {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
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
    (target_port, server)
}

async fn send_request(
    writer: &mut ChildStdin,
    id: &str,
    cmd: &str,
    args: serde_json::Value,
) -> Result<(), String> {
    writer
        .write_all(
            json!({"v":1,"id":id,"type":"request","cmd":cmd,"args":args})
                .to_string()
                .as_bytes(),
        )
        .await
        .map_err(|e| format!("write {cmd}: {e}"))?;
    writer
        .write_all(b"\n")
        .await
        .map_err(|e| format!("write newline: {e}"))?;
    Ok(())
}

/// Read lines until the result with `id` arrives (bounded per line read).
async fn read_result(
    reader: &mut BufReader<ChildStdout>,
    id: &str,
) -> Result<serde_json::Value, String> {
    loop {
        let line = timeout(Duration::from_secs(25), read_json_line(reader))
            .await
            .map_err(|_| format!("{id}: timed out waiting for hub JSONL"))??;
        if line["type"] == "result" && line["id"] == id {
            return Ok(line);
        }
    }
}

/// Single hop over plain WebSocket: edge dials the hub's WS listener and the
/// hub serves SOCKS5 through it.
#[tokio::test]
async fn ws_single_hop_socks5_reaches_http_target() {
    let ports = free_ports(2);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let socks = socks_port.to_string();
    let passwd = "ws-single-hop-test-password";

    let expected_body = format!("xproxy-ws-single-hop-body-{listen_port}");
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

    let base = std::env::temp_dir().join(format!(
        "xproxy-ws-single-hop-{}-{listen_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge_log = base.with_extension("edge.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge_stderr = std::fs::File::create(&edge_log).expect("create edge log");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--listen",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
            "--json",
            "--wait",
            "1",
            "--wait-timeout",
            "10s",
            "--edge",
            "1",
            "--socks",
            &socks,
            "--stay",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy hub");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = match timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
            let _ = std::fs::remove_file(&hub_log);
            let _ = std::fs::remove_file(&edge_log);
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
            let _ = std::fs::remove_file(&hub_log);
            let _ = std::fs::remove_file(&edge_log);
            panic!("timed out waiting for SOCKS ready\n{log_text}");
        }
    };
    let socks_addr = format!("127.0.0.1:{socks_port}");
    assert_eq!(ready.listen, socks_addr);

    let url = format!("http://127.0.0.1:{target_port}/");
    let body = timeout(
        Duration::from_secs(20),
        run_curl(&["--socks5-hostname", &socks_addr, &url]),
    )
    .await
    .expect("curl timed out");
    let log_text = logs(&hub_log, &[&edge_log]);
    stop_all(&mut hub, &mut [&mut edge], server).await;
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);
    assert_eq!(body.expect("curl failed"), expected_body, "{log_text}");
}

/// Two hops over plain WebSocket: hub dials edge1's WS listener, edge2 dials
/// the same listener; the deep node serves SOCKS5. Assertions mirror the TCP
/// two-hop harness (parents, depths, distinct numbers, deep SOCKS).
#[tokio::test]
async fn ws_two_hop_socks5_reaches_http_target_via_deep_edge() {
    let passwd = "ws-two-hop-test-password";
    let ports = free_ports(2);
    let edge1_port = ports[0];
    let socks_port = ports[1];
    let edge1_listen = format!("127.0.0.1:{edge1_port}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let edge1_label = format!("edge@L-{edge1_listen}");
    let edge2_label = format!("edge@{edge1_listen}");

    let expected_body = format!("xproxy-ws-two-hop-body-{edge1_port}");
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

    let base = std::env::temp_dir().join(format!(
        "xproxy-ws-two-hop-{}-{edge1_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge1_log = base.with_extension("edge1.err");
    let edge2_log = base.with_extension("edge2.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge1_stderr = std::fs::File::create(&edge1_log).expect("create edge1 log");
    let edge2_stderr = std::fs::File::create(&edge2_log).expect("create edge2 log");

    let mut edge1 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--listen",
            &edge1_listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
        ])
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
            &edge1_listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub");
    let mut hub_stdin = hub.stdin.take().expect("hub stdin");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge2: Option<Child> = None;
    let setup: Result<u64, String> = async {
        // hello comes first on the JSONL stream (an event, not a result).
        let hello = timeout(Duration::from_secs(10), read_json_line(&mut reader))
            .await
            .map_err(|_| "hello timed out".to_string())??;
        if hello["type"] != "event" || hello["event"] != "hello" {
            return Err(format!("expected hello first: {hello}"));
        }

        // Wait for edge1 first so it knows its root before edge2 attaches.
        send_request(
            &mut hub_stdin,
            "w1",
            "wait",
            json!({"count": 1, "timeout_seconds": 20}),
        )
        .await?;
        let wait1 = read_result(&mut reader, "w1").await?;
        if wait1["ok"] != true {
            return Err(format!("wait 1 failed: {wait1}"));
        }

        edge2 = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args([
                    "edge",
                    "--connect",
                    &edge1_listen,
                    "--passwd",
                    passwd,
                    "--transport",
                    "ws",
                ])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge2_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("spawn edge2: {error}"))?,
        );

        send_request(
            &mut hub_stdin,
            "w2",
            "wait",
            json!({"count": 2, "timeout_seconds": 20}),
        )
        .await?;
        let wait2 = read_result(&mut reader, "w2").await?;
        if wait2["ok"] != true || wait2["data"]["count"].as_u64().unwrap_or(0) < 2 {
            return Err(format!("wait 2 failed: {wait2}"));
        }

        let topology = {
            send_request(&mut hub_stdin, "t1", "topology", json!({})).await?;
            read_result(&mut reader, "t1").await?
        };
        if topology["ok"] != true {
            return Err(format!("topology failed: {topology}"));
        }
        let nodes = topology["data"]["entries"]
            .as_array()
            .ok_or_else(|| format!("topology missing entries: {topology}"))?;
        let edge1_node = nodes
            .iter()
            .find(|node| node["label"] == edge1_label.as_str())
            .ok_or_else(|| format!("edge1 missing from topology: {topology}"))?;
        let edge2_node = nodes
            .iter()
            .find(|node| node["label"] == edge2_label.as_str())
            .ok_or_else(|| format!("edge2 missing from topology: {topology}"))?;
        if edge1_node["parent"] != 0 {
            return Err(format!("edge1 is not a hub child: {topology}"));
        }
        if edge2_node["parent"] != edge1_node["number"] {
            return Err(format!("edge2 is not a child of edge1: {topology}"));
        }
        if edge2_node["number"] == edge1_node["number"] {
            return Err(format!("edge1 and edge2 share an edge number: {topology}"));
        }
        if edge1_node["direct"] != true || edge2_node["direct"] != false {
            return Err(format!("edge depths are wrong: {topology}"));
        }

        send_request(
            &mut hub_stdin,
            "e1",
            "enter",
            json!({"edge": edge2_label.as_str()}),
        )
        .await?;
        let enter = read_result(&mut reader, "e1").await?;
        if enter["ok"] != true {
            return Err(format!("enter edge2 failed: {enter}"));
        }
        if enter["data"]["id"] != edge2_node["id"]
            || enter["data"]["number"] != edge2_node["number"]
            || enter["data"]["label"] != edge2_label.as_str()
        {
            return Err(format!(
                "selected edge is not the deep edge2: enter={enter} topology={topology}"
            ));
        }

        send_request(
            &mut hub_stdin,
            "s1",
            "proxy socks",
            json!({"listen": socks_addr.as_str()}),
        )
        .await?;
        let socks = read_result(&mut reader, "s1").await?;
        if socks["ok"] != true || socks["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("proxy socks failed: {socks}"));
        }

        edge2_node["number"]
            .as_u64()
            .ok_or_else(|| format!("edge2 has no edge number: {topology}"))
    }
    .await;

    let deep_number = match setup {
        Ok(number) => number,
        Err(error) => {
            let log_text = logs(&hub_log, &[&edge1_log, &edge2_log]);
            let mut edges: Vec<&mut Child> = Vec::new();
            if let Some(edge) = edge2.as_mut() {
                edges.push(edge);
            }
            stop_all(&mut hub, &mut edges, server).await;
            let _ = edge1.kill().await;
            let _ = std::fs::remove_file(&hub_log);
            let _ = std::fs::remove_file(&edge1_log);
            let _ = std::fs::remove_file(&edge2_log);
            panic!("ws two-hop setup failed: {error}\n{log_text}");
        }
    };
    assert!(deep_number >= 1, "deep edge number must be assigned");

    let url = format!("http://127.0.0.1:{target_port}/");
    let body = timeout(
        Duration::from_secs(20),
        run_curl(&["--socks5-hostname", &socks_addr, &url]),
    )
    .await
    .expect("curl timed out");
    let log_text = logs(&hub_log, &[&edge1_log, &edge2_log]);
    let mut edges: Vec<&mut Child> = Vec::new();
    if let Some(edge) = edge2.as_mut() {
        edges.push(edge);
    }
    stop_all(&mut hub, &mut edges, server).await;
    let _ = edge1.kill().await;
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge1_log);
    let _ = std::fs::remove_file(&edge2_log);
    let body = body.unwrap_or_else(|error| panic!("ws two-hop curl failed: {error}\n{log_text}"));
    assert_eq!(
        body, expected_body,
        "ws two-hop SOCKS5 path returned the wrong body\n{log_text}"
    );
}

/// A non-Upgrade HTTP GET against a WS listener must get the generic decoy
/// page — never an xproxy version/health fingerprint.
#[tokio::test]
async fn ws_listener_decoy_serves_generic_http() {
    let ports = free_ports(1);
    let listen = format!("127.0.0.1:{}", ports[0]);
    let passwd = "ws-decoy-test-password";

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--listen",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge with ws listener");
    // Give the listener a moment to bind.
    tokio::time::sleep(Duration::from_millis(300)).await;

    let mut raw = TcpStream::connect(&listen)
        .await
        .expect("connect to ws listener");
    raw.write_all(b"GET /health HTTP/1.1\r\nHost: probe\r\nConnection: close\r\n\r\n")
        .await
        .expect("write probe");
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        match timeout(Duration::from_secs(3), raw.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
        if buf.len() > 16 * 1024 {
            break;
        }
    }
    let text = String::from_utf8_lossy(&buf).to_string();
    let _ = edge.kill().await;

    assert!(
        text.starts_with("HTTP/1.1 200"),
        "decoy must answer 200, got {text:?}"
    );
    assert!(
        text.contains("Content-Type: text/html"),
        "decoy must look like HTML, got {text:?}"
    );
    let lower = text.to_ascii_lowercase();
    assert!(
        !lower.contains("xproxy"),
        "version fingerprint leaked: {text:?}"
    );
    assert!(
        !lower.contains("health"),
        "health endpoint leaked: {text:?}"
    );
}

/// A hub WS listener with a real `--decoy-backend`: plain HTTP requests are
/// reverse-proxied while a SOCKS tunnel runs over the same WS transport at the
/// same time — the two paths must not interfere.
#[tokio::test]
async fn ws_decoy_backend_proxies_http_alongside_socks() {
    let ports = free_ports(4);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let socks = socks_port.to_string();
    let passwd = "ws-decoy-backend-password";

    let socks_body = format!("xproxy-ws-decoy-socks-body-{listen_port}");
    let (target_port, target_server) = spawn_http_target(socks_body.clone()).await;

    let (backend_port, recorded, backend_server) = spawn_decoy_backend(Arc::new(|req| {
        let line = req.head.lines().next().unwrap_or_default().to_string();
        if line.starts_with("GET /live-check") {
            assert!(line.contains("token=probe"), "query lost: {line}");
            b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 10\r\nX-Backend: yes\r\n\r\ndecoy-live".to_vec()
        } else if line.starts_with("POST /post-me") {
            let body = String::from_utf8_lossy(&req.body).to_string();
            assert_eq!(body, "post-body-42", "POST body corrupted: {body:?}");
            format!(
                "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\necho:{body}",
                body.len() + 5
            )
            .into_bytes()
        } else if line.starts_with("GET /boom") {
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 16\r\n\r\nbackend exploded".to_vec()
        } else {
            panic!("unexpected decoy request: {line}");
        }
    }))
    .await;

    let base = std::env::temp_dir().join(format!(
        "xproxy-ws-decoy-backend-{}-{listen_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge_log = base.with_extension("edge.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge_stderr = std::fs::File::create(&edge_log).expect("create edge log");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--listen",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
            "--decoy-backend",
            &format!("http://127.0.0.1:{backend_port}"),
            "--json",
            "--wait",
            "1",
            "--wait-timeout",
            "10s",
            "--edge",
            "1",
            "--socks",
            &socks,
            "--stay",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy hub");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = match timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], target_server).await;
            backend_server.abort();
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], target_server).await;
            backend_server.abort();
            panic!("timed out waiting for SOCKS ready\n{log_text}");
        }
    };
    let socks_addr = format!("127.0.0.1:{socks_port}");
    assert_eq!(ready.listen, socks_addr);

    let socks_url = format!("http://127.0.0.1:{target_port}/");
    let decoy_url = format!("http://{listen}/live-check?token=probe");
    let socks_args = ["--socks5-hostname", &socks_addr, &socks_url];
    let decoy_args = [&decoy_url as &str];
    // SOCKS through the WS tunnel and decoy reverse-proxying run concurrently.
    let (socks_result, decoy_result) = tokio::join!(
        timeout(Duration::from_secs(20), run_curl(&socks_args)),
        timeout(Duration::from_secs(20), run_curl(&decoy_args))
    );

    let post_result = timeout(
        Duration::from_secs(20),
        run_curl(&[
            "--silent",
            "--show-error",
            "--max-time",
            "15",
            "--request",
            "POST",
            "--data-binary",
            "post-body-42",
            &format!("http://{listen}/post-me"),
        ]),
    )
    .await
    .expect("POST curl timed out");

    let (boom_status, boom_body, _) = timeout(
        Duration::from_secs(20),
        run_curl_probe(&[&format!("http://{listen}/boom")]),
    )
    .await
    .expect("boom curl timed out")
    .expect("boom curl failed");

    let (probe_status, _probe_body, probe_text) = timeout(
        Duration::from_secs(20),
        run_curl_probe(&["-i", &format!("http://{listen}/live-check?token=probe")]),
    )
    .await
    .expect("probe curl timed out")
    .expect("probe curl failed");

    let log_text = logs(&hub_log, &[&edge_log]);
    stop_all(&mut hub, &mut [&mut edge], target_server).await;
    backend_server.abort();
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);

    let socks_body_got = socks_result
        .unwrap_or_else(|error| panic!("socks curl join failed: {error}\n{log_text}"))
        .unwrap_or_else(|error| panic!("socks curl through ws failed: {error}\n{log_text}"));
    assert_eq!(socks_body_got, socks_body, "{log_text}");

    let decoy_body = decoy_result
        .unwrap_or_else(|error| panic!("decoy curl join failed: {error}\n{log_text}"))
        .unwrap_or_else(|error| panic!("decoy curl failed: {error}\n{log_text}"));
    assert_eq!(decoy_body, "decoy-live", "{log_text}");

    assert_eq!(
        post_result.expect("POST decoy curl failed"),
        "echo:post-body-42",
        "{log_text}"
    );
    assert_eq!(
        boom_status, 500,
        "backend error must pass through\n{log_text}"
    );
    assert_eq!(boom_body, "backend exploded", "{log_text}");

    assert_eq!(probe_status, 200, "{log_text}");
    let lower = probe_text.to_ascii_lowercase();
    assert!(
        lower.contains("x-backend: yes"),
        "real backend header missing: {probe_text:?}"
    );
    assert!(
        !lower.contains("welcome"),
        "static decoy page leaked: {probe_text:?}"
    );
    assert!(
        !lower.contains("xproxy"),
        "fingerprint leaked: {probe_text:?}"
    );

    let records = recorded.lock().expect("record lock");
    assert!(
        records.len() >= 3,
        "backend saw too few requests: {}",
        records.len()
    );
    assert!(
        records.iter().any(|r| r
            .head
            .starts_with("GET /live-check?token=probe HTTP/1.1\r\n")),
        "method/path/query not preserved: {records:?}"
    );
    assert!(
        records
            .iter()
            .all(|r| !r.head.to_ascii_lowercase().contains("proxy-authorization")),
        "hop-by-hop header leaked to the backend"
    );
}

/// An edge WS listener with `--decoy-backend`: success paths plus the error
/// mapping (unreachable backend → 502, oversized body → 413) over real binaries.
#[tokio::test]
async fn edge_decoy_backend_success_and_error_paths() {
    let ports = free_ports(3);
    let live_listen = format!("127.0.0.1:{}", ports[0]);
    let refused_listener = format!("127.0.0.1:{}", ports[1]);
    let passwd = "edge-decoy-password";

    let (backend_port, recorded, backend_server) = spawn_decoy_backend(Arc::new(|req| {
        let line = req.head.lines().next().unwrap_or_default().to_string();
        if line.starts_with("POST /echo") {
            let body = String::from_utf8_lossy(&req.body).to_string();
            format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        } else {
            b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nfine".to_vec()
        }
    }))
    .await;

    // A backend the proxy deterministically cannot reach: on Unix a
    // probe-certified low port (immediate ECONNREFUSED), on Windows
    // http://0.0.0.0:9 (immediate WSAEADDRNOTAVAIL, os error 10049 — the
    // runner drops low-port dials, so the refusal probe is unusable there).
    // The URL is used verbatim; its authority is never rewritten.
    let backend_url = find_unreachable_backend_url().await;

    let base = std::env::temp_dir().join(format!(
        "xproxy-edge-decoy-{}-{}",
        std::process::id(),
        ports[0]
    ));
    let edge_log = base.with_extension("edge.err");
    let refused_log = base.with_extension("refused.err");

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--listen",
            &live_listen,
            "--passwd",
            passwd,
            "--transport",
            "ws",
            "--decoy-backend",
            &format!("http://127.0.0.1:{backend_port}"),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(&edge_log).expect("edge log"),
        ))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge with decoy backend");
    let mut edge_refused = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--listen",
            &refused_listener,
            "--passwd",
            passwd,
            "--transport",
            "ws",
            "--decoy-backend",
            &backend_url,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(
            std::fs::File::create(&refused_log).expect("refused log"),
        ))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge with refused backend");
    tokio::time::sleep(Duration::from_millis(400)).await;

    // GET through the live backend.
    let get = timeout(
        Duration::from_secs(20),
        run_curl_probe(&[&format!("http://{live_listen}/anything?here")]),
    )
    .await
    .expect("GET timed out")
    .unwrap_or_else(|error| panic!("GET decoy failed: {error}"));

    // POST with a real body.
    let post = timeout(
        Duration::from_secs(20),
        run_curl(&[
            "--request",
            "POST",
            "--data-binary",
            "edge-post-body",
            &format!("http://{live_listen}/echo"),
        ]),
    )
    .await
    .expect("POST timed out");

    // Oversized declared body: answered 413 without the body being read.
    let oversized = timeout(Duration::from_secs(10), async {
        let mut raw = TcpStream::connect(&live_listen)
            .await
            .expect("connect for 413 probe");
        raw.write_all(b"POST /big HTTP/1.1\r\nHost: probe\r\nContent-Length: 1048577\r\n\r\n")
            .await
            .expect("write oversized head");
        let mut buf = Vec::new();
        let mut chunk = [0u8; 1024];
        loop {
            match timeout(Duration::from_secs(5), raw.read(&mut chunk)).await {
                Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
                Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
            }
            if buf.len() > 16 * 1024 {
                break;
            }
        }
        String::from_utf8_lossy(&buf).to_string()
    })
    .await
    .expect("413 probe timed out");

    // Refused backend → 502, never a fake success.
    let refused = timeout(
        Duration::from_secs(20),
        run_curl_probe(&[&format!("http://{refused_listener}/down")]),
    )
    .await
    .expect("502 probe timed out")
    .unwrap_or_else(|error| panic!("502 probe curl failed: {error}"));

    let _ = edge.kill().await;
    let _ = edge_refused.kill().await;
    backend_server.abort();
    let log_text = format!(
        "{}{}",
        std::fs::read_to_string(&edge_log).unwrap_or_default(),
        std::fs::read_to_string(&refused_log).unwrap_or_default()
    );
    let _ = std::fs::remove_file(&edge_log);
    let _ = std::fs::remove_file(&refused_log);

    let (status, body, _) = get;
    assert_eq!(status, 200, "{log_text}");
    assert_eq!(body, "fine", "{log_text}");
    assert_eq!(
        post.expect("POST decoy failed"),
        "edge-post-body",
        "{log_text}"
    );
    assert!(
        oversized.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "oversized body must answer 413, got {oversized:?}"
    );
    let (status, body, _) = refused;
    assert_eq!(
        status, 502,
        "unreachable backend must answer 502\n{log_text}"
    );
    assert!(
        !body.to_ascii_lowercase().contains("xproxy"),
        "fingerprint leaked: {body:?}"
    );
    assert!(
        recorded.lock().expect("record lock").len() >= 2,
        "{log_text}"
    );
}
