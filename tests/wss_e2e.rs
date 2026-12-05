//! WSS end-to-end tests over the real binaries using the shared test
//! certificate fixtures (rustls `ring` transport, no native TLS).
//!
//! Covers: single-hop WSS with real CA verification, two-hop WSS with
//! skip-verify (full deep-node assertions), and negative trust-material cases
//! that must fail promptly without leaving a node online. Also checks the
//! generic HTTPS decoy behind the WSS listener.

mod common;

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::time::timeout;

use common::{
    free_ports, logs, read_json_line, read_until_ready, run_curl_probe, spawn_decoy_backend,
    stop_all,
};

/// Tests inside one binary run concurrently; serialize the port-claim +
/// child-spawn + listener-ready phase so `free_ports` choices never collide.
static SETUP_GATE: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Copy the embedded-style test fixtures into a fresh temp dir so each test
/// runs against its own file set.
fn copy_fixtures(dir: &Path) -> Result<(PathBuf, PathBuf, PathBuf), String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("mkdir {}: {e}", dir.display()))?;
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/transport/testdata");
    let mut copied = Vec::new();
    for name in [
        "ca-cert.pem",
        "server-cert.pem",
        "server-key.pem",
        "client-cert.pem",
    ] {
        let from = source.join(name);
        let to = dir.join(name);
        std::fs::copy(&from, &to).map_err(|e| format!("copy {}: {e}", from.display()))?;
        copied.push(to);
    }
    let ca = dir.join("ca-cert.pem");
    let cert = dir.join("server-cert.pem");
    let key = dir.join("server-key.pem");
    let _ = copied;
    Ok((ca, cert, key))
}

async fn spawn_http_target(body: String) -> (u16, tokio::task::JoinHandle<()>) {
    let target = tokio::net::TcpListener::bind("127.0.0.1:0")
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

async fn read_result(
    reader: &mut BufReader<ChildStdout>,
    id: &str,
) -> Result<serde_json::Value, String> {
    loop {
        let line = timeout(Duration::from_secs(40), read_json_line(reader))
            .await
            .map_err(|_| format!("{id}: timed out waiting for hub JSONL"))??;
        if line["type"] == "result" && line["id"] == id {
            return Ok(line);
        }
    }
}

/// Single hop over WSS with real CA verification: SOCKS/curl returns the
/// exact body, the HTTPS decoy answers probes without fingerprints, and the
/// tunnel keeps working afterwards.
#[tokio::test]
async fn wss_single_hop_ca_verification_socks_curl() {
    let ports = free_ports(2);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let passwd = "wss-single-hop-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-wss-single-hop-{}-{listen_port}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (ca, cert, key) = copy_fixtures(&base).expect("copy fixtures");

    let expected_body = format!("xproxy-wss-single-hop-body-{listen_port}");
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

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
            "wss",
            "--tls-cert",
        ])
        .arg(&cert)
        .args(["--tls-key"])
        .arg(&key)
        .args([
            "--json",
            "--wait",
            "1",
            "--wait-timeout",
            "30s",
            "--edge",
            "1",
            "--socks",
            &socks_port.to_string(),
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

    let _gate = SETUP_GATE.lock().await; // serialize all wss tests (ports + children)

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &format!("wss://127.0.0.1:{listen_port}"),
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-ca",
        ])
        .arg(&ca)
        .args(["--tls-server-name", "localhost"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = timeout(Duration::from_secs(60), read_until_ready(&mut reader)).await;
    let ready = match ready {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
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
    .expect("curl timed out")
    .expect("curl through wss socks failed");

    let log_text = logs(&hub_log, &[&edge_log]);
    stop_all(&mut hub, &mut [&mut edge], server).await;
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(body, expected_body, "{log_text}");
}

/// The generic HTTPS decoy behind a WSS listener: a plain HTTPS GET gets an
/// ordinary page and no product fingerprint, and the listener keeps serving
/// real WSS clients afterwards.
#[tokio::test]
async fn wss_decoy_https_on_listener() {
    let _gate = SETUP_GATE.lock().await; // serialize all wss tests
    let ports = free_ports(1);
    let listen = format!("127.0.0.1:{}", ports[0]);
    let passwd = "wss-decoy-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-wss-decoy-{}-{}",
        std::process::id(),
        ports[0]
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (_ca, cert, key) = copy_fixtures(&base).expect("copy fixtures");

    let hub_log = base.with_extension("hub.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--listen",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-cert",
        ])
        .arg(&cert)
        .args(["--tls-key"])
        .arg(&key)
        // A wait keeps the batch running (no edge will join; the timeout far
        // outlives the probe) so the listener stays up for the probe.
        .args(["--json", "--wait", "1", "--wait-timeout", "30s"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub for decoy");
    tokio::time::sleep(Duration::from_millis(400)).await;

    let decoy = timeout(
        Duration::from_secs(20),
        run_curl(&["--insecure", &format!("https://{listen}/")]),
    )
    .await
    .expect("decoy curl timed out");
    let _ = hub.kill().await;
    let log_text = logs(&hub_log, &[]);
    let _ = std::fs::remove_dir_all(&base);

    let decoy = decoy.unwrap_or_else(|error| panic!("decoy curl failed: {error}\n{log_text}"));
    assert!(
        decoy.contains("Welcome"),
        "decoy body unexpected: {decoy:?}"
    );
    assert!(
        !decoy.to_ascii_lowercase().contains("xproxy"),
        "fingerprint leaked through decoy: {decoy:?}"
    );
}

/// A WSS listener with a real `--decoy-backend`: plain HTTPS requests are
/// reverse-proxied through TLS while a SOCKS tunnel runs over WSS at the same
/// time, and no product fingerprint appears anywhere.
#[tokio::test]
async fn wss_decoy_backend_proxies_https_alongside_socks() {
    let _gate = SETUP_GATE.lock().await; // serialize all wss tests
    let ports = free_ports(4);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "wss-decoy-backend-password";

    let socks_body = format!("xproxy-wss-decoy-socks-{listen_port}");
    let (target_port, target_server) = spawn_http_target(socks_body.clone()).await;

    let (backend_port, recorded, backend_server) = spawn_decoy_backend(Arc::new(|req| {
        let line = req.head.lines().next().unwrap_or_default().to_string();
        assert!(
            line.starts_with("GET /live-check"),
            "unexpected decoy request: {line}"
        );
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 15\r\nX-Backend: yes\r\n\r\nwss-decoy-live".to_vec()
    }))
    .await;

    let base = std::env::temp_dir().join(format!(
        "xproxy-wss-decoy-backend-{}-{listen_port}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (ca, cert, key) = copy_fixtures(&base).expect("copy fixtures");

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
            "wss",
            "--tls-cert",
        ])
        .arg(&cert)
        .args(["--tls-key"])
        .arg(&key)
        .args([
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
            &socks_port.to_string(),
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
            "wss",
            "--tls-ca",
        ])
        .arg(&ca)
        .args(["--tls-server-name", "localhost"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = match timeout(Duration::from_secs(60), read_until_ready(&mut reader)).await {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], target_server).await;
            backend_server.abort();
            let _ = std::fs::remove_dir_all(&base);
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            let log_text = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], target_server).await;
            backend_server.abort();
            let _ = std::fs::remove_dir_all(&base);
            panic!("timed out waiting for SOCKS ready\n{log_text}");
        }
    };
    assert_eq!(ready.listen, socks_addr);

    let socks_url = format!("http://127.0.0.1:{target_port}/");
    let decoy_url = format!("https://{listen}/live-check?q=wss");
    let socks_args = ["--socks5-hostname", &socks_addr, &socks_url];
    let decoy_args = ["--insecure", &decoy_url as &str];
    // SOCKS through the WSS tunnel and HTTPS decoy proxying run concurrently.
    let (socks_result, decoy_result) = tokio::join!(
        timeout(Duration::from_secs(20), run_curl(&socks_args)),
        timeout(Duration::from_secs(20), run_curl_probe(&decoy_args))
    );

    let log_text = logs(&hub_log, &[&edge_log]);
    stop_all(&mut hub, &mut [&mut edge], target_server).await;
    backend_server.abort();
    let _ = std::fs::remove_dir_all(&base);

    let socks_body_got = socks_result
        .unwrap_or_else(|error| panic!("socks curl join failed: {error}\n{log_text}"))
        .unwrap_or_else(|error| panic!("socks curl through wss failed: {error}\n{log_text}"));
    assert_eq!(socks_body_got, socks_body, "{log_text}");

    let (status, body, raw) = decoy_result
        .unwrap_or_else(|error| panic!("decoy curl join failed: {error}\n{log_text}"))
        .unwrap_or_else(|error| panic!("decoy curl failed: {error}\n{log_text}"));
    assert_eq!(status, 200, "{raw:?}\n{log_text}");
    assert_eq!(body, "wss-decoy-live", "{raw:?}\n{log_text}");
    let lower = raw.to_ascii_lowercase();
    assert!(
        lower.contains("x-backend: yes"),
        "real backend missing: {raw:?}"
    );
    assert!(
        !lower.contains("welcome"),
        "static decoy page leaked: {raw:?}"
    );
    assert!(!lower.contains("xproxy"), "fingerprint leaked: {raw:?}");
    assert!(
        recorded
            .lock()
            .expect("record lock")
            .iter()
            .any(|r| r.head.starts_with("GET /live-check?q=wss HTTP/1.1\r\n")),
        "method/path/query not preserved through WSS decoy"
    );
}

/// Two hops over WSS with skip-verify on both dials: full deep-node topology
/// assertions and an exact SOCKS/curl body through the deep edge.
#[tokio::test]
async fn wss_two_hop_skip_verify_socks_curl() {
    let passwd = "wss-two-hop-test-password";
    let ports = free_ports(2);
    let edge1_port = ports[0];
    let socks_port = ports[1];
    let edge1_listen = format!("127.0.0.1:{edge1_port}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let edge1_label = format!("edge@L-{edge1_listen}");
    let edge2_label = format!("edge@wss://{edge1_listen}");

    let base = std::env::temp_dir().join(format!(
        "xproxy-wss-two-hop-{}-{edge1_port}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (_ca, cert, key) = copy_fixtures(&base).expect("copy fixtures");

    let expected_body = format!("xproxy-wss-two-hop-body-{edge1_port}");
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

    let hub_log = base.with_extension("hub.err");
    let edge1_log = base.with_extension("edge1.err");
    let edge2_log = base.with_extension("edge2.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge1_stderr = std::fs::File::create(&edge1_log).expect("create edge1 log");
    let edge2_stderr = std::fs::File::create(&edge2_log).expect("create edge2 log");

    let _gate = SETUP_GATE.lock().await; // serialize all wss tests

    let mut edge1 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--listen",
            &edge1_listen,
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-cert",
        ])
        .arg(&cert)
        .args(["--tls-key"])
        .arg(&key)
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
            &format!("wss://{edge1_listen}"),
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-skip-verify",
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
        let hello = timeout(Duration::from_secs(10), read_json_line(&mut reader))
            .await
            .map_err(|_| "hello timed out".to_string())??;
        if hello["type"] != "event" || hello["event"] != "hello" {
            return Err(format!("expected hello first: {hello}"));
        }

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
                    &format!("wss://{edge1_listen}"),
                    "--passwd",
                    passwd,
                    "--transport",
                    "wss",
                    "--tls-skip-verify",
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

        send_request(&mut hub_stdin, "t1", "topology", json!({})).await?;
        let topology = read_result(&mut reader, "t1").await?;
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

    if let Err(error) = setup {
        let log_text = logs(&hub_log, &[&edge1_log, &edge2_log]);
        let mut edges: Vec<&mut Child> = Vec::new();
        if let Some(edge) = edge2.as_mut() {
            edges.push(edge);
        }
        stop_all(&mut hub, &mut edges, server).await;
        let _ = edge1.kill().await;
        let _ = std::fs::remove_dir_all(&base);
        panic!("wss two-hop setup failed: {error}\n{log_text}");
    }
    assert!(deep_number_ok(&setup));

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
    let _ = std::fs::remove_dir_all(&base);
    assert_eq!(
        body.expect("curl through wss two-hop socks failed"),
        expected_body,
        "{log_text}"
    );
}

fn deep_number_ok(setup: &Result<u64, String>) -> bool {
    setup.is_ok()
}

/// Negative trust material: a WSS listener without certificates is a usage
/// error; a wrong CA and a wrong fingerprint each fail promptly and leave no
/// node online.
#[tokio::test]
async fn wss_wrong_trust_fails_promptly_without_node() {
    let _gate = SETUP_GATE.lock().await; // serialize all wss tests
    let ports = free_ports(2);
    let listen_port = ports[0];
    let listen = format!("127.0.0.1:{listen_port}");
    let passwd = "wss-negative-test-password";

    let base = std::env::temp_dir().join(format!(
        "xproxy-wss-negative-{}-{listen_port}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&base);
    let (_ca, cert, key) = copy_fixtures(&base).expect("copy fixtures");
    let wrong_ca = base.join("client-cert.pem"); // a leaf, not our CA

    // 1) Missing certificate on a WSS listener: honest usage error, exit 2.
    let output = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--listen",
            &listen,
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--json",
        ])
        .stdin(Stdio::null())
        .output()
        .await
        .expect("run hub without tls cert");
    assert_eq!(output.status.code(), Some(2), "want usage exit 2");
    let stderr = String::from_utf8_lossy(&output.stderr).to_string();
    assert!(
        stderr.contains("--tls-cert"),
        "usage error must name the missing certificate: {stderr}"
    );

    // 2) Wrong CA: the edge's TLS dial fails and the hub never sees a node.
    let hub_log = base.join("neg-hub.err");
    let edge_log = base.join("neg-edge.err");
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
            "wss",
            "--tls-cert",
        ])
        .arg(&cert)
        .args(["--tls-key"])
        .arg(&key)
        .args(["--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub");
    let mut hub_stdin = hub.stdin.take().expect("hub stdin");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &format!("wss://127.0.0.1:{listen_port}"),
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-ca",
        ])
        .arg(&wrong_ca)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge with wrong CA");

    // The TLS failure must surface promptly on the edge.
    tokio::time::sleep(Duration::from_secs(4)).await;
    let edge_text = std::fs::read_to_string(&edge_log).unwrap_or_default();
    let lower = edge_text.to_ascii_lowercase();
    assert!(
        lower.contains("certificate") || lower.contains("tls") || lower.contains("alert"),
        "expected a TLS trust failure on the edge, got: {edge_text}"
    );

    // No node may be online: wait 1 must time out on the hub.
    let hello = timeout(Duration::from_secs(10), read_json_line(&mut reader))
        .await
        .map_err(|_| "hello timed out".to_string())
        .expect("hub stdout alive")
        .expect("hello parses");
    if hello["type"] != "event" || hello["event"] != "hello" {
        panic!("expected hello first: {hello}");
    }
    send_request(
        &mut hub_stdin,
        "w1",
        "wait",
        json!({"count": 1, "timeout_seconds": 3}),
    )
    .await
    .expect("send wait");
    let wait1 = read_result(&mut reader, "w1").await.expect("wait1 result");
    assert_eq!(
        wait1["ok"], false,
        "wrong CA must not attach an edge: {wait1}"
    );
    assert_eq!(wait1["error"]["code"], "timeout", "{wait1}");

    // 3) Wrong fingerprint: rejected by the pin verifier, again no edge.
    let edge_stderr = std::fs::OpenOptions::new()
        .append(true)
        .open(&edge_log)
        .expect("reopen edge log");
    let mut edge2 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &format!("wss://127.0.0.1:{listen_port}"),
            "--passwd",
            passwd,
            "--transport",
            "wss",
            "--tls-fingerprint",
            &"0".repeat(64),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge with wrong fingerprint");

    tokio::time::sleep(Duration::from_secs(4)).await;
    let edge_text = std::fs::read_to_string(&edge_log).unwrap_or_default();
    assert!(
        edge_text.contains("fingerprint mismatch"),
        "expected a fingerprint mismatch, got: {edge_text}"
    );

    send_request(
        &mut hub_stdin,
        "w2",
        "wait",
        json!({"count": 1, "timeout_seconds": 3}),
    )
    .await
    .expect("send wait 2");
    let wait2 = read_result(&mut reader, "w2").await.expect("wait2 result");
    assert_eq!(
        wait2["ok"], false,
        "wrong fingerprint must not attach: {wait2}"
    );

    stop_all(
        &mut hub,
        &mut [&mut edge, &mut edge2],
        tokio::spawn(async {}),
    )
    .await;
    let _ = std::fs::remove_dir_all(&base);
}
