//! End-to-end coverage for the CLI `--proxy` flag on real hub/edge binaries.
//!
//! The listener side never binds the fake dial target; the proxy maps that
//! target to the real peer. A direct dial therefore cannot succeed, and the
//! recorded CONNECT target proves the proxy path was used.

mod common;

use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::task::JoinHandle;
use tokio::time::timeout;

use common::{free_ports, logs, read_until_ready, stop_all};

const PROXY_USER: &str = "proxy-user";
const PROXY_PASS: &str = "proxy-secret";
const BASIC_TOKEN: &str = "cHJveHktdXNlcjpwcm94eS1zZWNyZXQ=";

type SeenTargets = Arc<Mutex<Vec<String>>>;

async fn spawn_http_target(body: String) -> (u16, JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let port = listener.local_addr().expect("HTTP target address").port();
    let server = tokio::spawn(async move {
        let (mut stream, _) = listener.accept().await.expect("accept HTTP connection");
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
    (port, server)
}

async fn wait_log(path: &Path, needle: &str) {
    for _ in 0..200 {
        if let Ok(text) = std::fs::read_to_string(path) {
            if text.contains(needle) {
                return;
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("timed out waiting for {needle:?} in {}", path.display());
}

async fn spawn_http_proxy(
    upstream: SocketAddr,
    expected_auth: Option<String>,
) -> anyhow::Result<(SocketAddr, SeenTargets, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen: SeenTargets = Arc::new(Mutex::new(Vec::new()));
    let seen_task = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&seen_task);
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let _ = handle_http_connect(client, upstream, expected_auth, seen).await;
            });
        }
    });
    Ok((addr, seen, task))
}

async fn handle_http_connect(
    mut client: TcpStream,
    upstream: SocketAddr,
    expected_auth: Option<String>,
    seen: SeenTargets,
) -> anyhow::Result<()> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    let header_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if buf.len() > 16 * 1024 {
            return Ok(());
        }
        match client.read(&mut chunk).await {
            Ok(0) | Err(_) => return Ok(()),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };
    let head = match std::str::from_utf8(&buf[..header_end]) {
        Ok(head) => head,
        Err(_) => return Ok(()),
    };
    let request_line = head.lines().next().unwrap_or_default();
    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or_default();
    let target = parts.next().unwrap_or_default().to_string();
    if method != "CONNECT" || target.is_empty() {
        let _ = client
            .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
            .await;
        return Ok(());
    }
    if let Some(expected) = expected_auth {
        let expected_header = format!("Proxy-Authorization: Basic {expected}");
        if !head
            .lines()
            .any(|line| line.eq_ignore_ascii_case(&expected_header))
        {
            let _ = client
                .write_all(
                    b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n",
                )
                .await;
            return Ok(());
        }
    }
    seen.lock().expect("seen targets lock").push(target);

    let mut upstream_stream = match TcpStream::connect(upstream).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
            return Ok(());
        }
    };
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    let leftover = &buf[header_end..];
    if !leftover.is_empty() {
        upstream_stream.write_all(leftover).await?;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await;
    Ok(())
}

async fn spawn_socks5_proxy(
    upstream: SocketAddr,
    expected_auth: Option<(String, String)>,
) -> anyhow::Result<(SocketAddr, SeenTargets, JoinHandle<()>)> {
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let seen: SeenTargets = Arc::new(Mutex::new(Vec::new()));
    let seen_task = Arc::clone(&seen);
    let task = tokio::spawn(async move {
        loop {
            let Ok((client, _)) = listener.accept().await else {
                return;
            };
            let seen = Arc::clone(&seen_task);
            let expected_auth = expected_auth.clone();
            tokio::spawn(async move {
                let _ = handle_socks5(client, upstream, expected_auth, seen).await;
            });
        }
    });
    Ok((addr, seen, task))
}

async fn handle_socks5(
    mut client: TcpStream,
    upstream: SocketAddr,
    expected_auth: Option<(String, String)>,
    seen: SeenTargets,
) -> anyhow::Result<()> {
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        return Ok(());
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;

    match expected_auth {
        Some((user, pass)) => {
            if !methods.contains(&0x02) {
                let _ = client.write_all(&[0x05, 0xff]).await;
                return Ok(());
            }
            client.write_all(&[0x05, 0x02]).await?;

            let mut version = [0u8; 1];
            client.read_exact(&mut version).await?;
            if version[0] != 0x01 {
                return Ok(());
            }
            let mut user_len = [0u8; 1];
            client.read_exact(&mut user_len).await?;
            let mut got_user = vec![0u8; user_len[0] as usize];
            client.read_exact(&mut got_user).await?;
            let mut pass_len = [0u8; 1];
            client.read_exact(&mut pass_len).await?;
            let mut got_pass = vec![0u8; pass_len[0] as usize];
            client.read_exact(&mut got_pass).await?;

            let ok = got_user == user.as_bytes() && got_pass == pass.as_bytes();
            client
                .write_all(&[0x01, if ok { 0x00 } else { 0x01 }])
                .await?;
            if !ok {
                return Ok(());
            }
        }
        None => {
            if !methods.contains(&0x00) {
                let _ = client.write_all(&[0x05, 0xff]).await;
                return Ok(());
            }
            client.write_all(&[0x05, 0x00]).await?;
        }
    }

    let mut request = [0u8; 4];
    client.read_exact(&mut request).await?;
    if request[1] != 0x01 {
        return Ok(());
    }
    let target = match request[3] {
        0x01 => {
            let mut raw = [0u8; 6];
            client.read_exact(&mut raw).await?;
            format!(
                "{}.{}.{}.{}:{}",
                raw[0],
                raw[1],
                raw[2],
                raw[3],
                u16::from_be_bytes([raw[4], raw[5]])
            )
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut host = vec![0u8; len[0] as usize];
            client.read_exact(&mut host).await?;
            let mut port = [0u8; 2];
            client.read_exact(&mut port).await?;
            format!(
                "{}:{}",
                String::from_utf8_lossy(&host),
                u16::from_be_bytes(port)
            )
        }
        0x04 => {
            let mut raw = [0u8; 18];
            client.read_exact(&mut raw).await?;
            let ip =
                std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&raw[..16]).expect("IPv6 bytes"));
            format!("[{ip}]:{}", u16::from_be_bytes([raw[16], raw[17]]))
        }
        _ => return Ok(()),
    };
    seen.lock().expect("seen targets lock").push(target);

    let mut upstream_stream = match TcpStream::connect(upstream).await {
        Ok(stream) => stream,
        Err(_) => {
            let _ = client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            return Ok(());
        }
    };
    client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
        .await?;
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream_stream).await;
    Ok(())
}

#[tokio::test]
async fn proxy_usage_errors_exit_2_before_network() {
    let cases: [&[&str]; 4] = [
        &[
            "hub",
            "--listen",
            "127.0.0.1:0",
            "--passwd",
            "test",
            "--proxy",
            "http://127.0.0.1:1",
        ],
        &[
            "edge",
            "--listen",
            "127.0.0.1:0",
            "--passwd",
            "test",
            "--proxy",
            "http://127.0.0.1:1",
        ],
        &[
            "hub",
            "--connect",
            "127.0.0.1:1",
            "--passwd",
            "test",
            "--proxy",
            "ftp://127.0.0.1:1",
        ],
        &[
            "edge",
            "--connect",
            "127.0.0.1:1",
            "--passwd",
            "test",
            "--proxy",
            "not-a-url",
        ],
    ];
    for args in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args(args)
            .output()
            .await
            .expect("run xproxy");
        assert_eq!(
            output.status.code(),
            Some(2),
            "args {args:?}: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(
            stderr.contains("--connect") || stderr.contains("invalid --proxy URL"),
            "args {args:?}: {stderr}"
        );
    }
}

#[tokio::test]
async fn hub_dials_edge_through_http_connect_proxy() {
    let expected_body = format!("xproxy-outbound-http-{}", std::process::id());
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

    // Keep the real target bound first so the fake closed port cannot collide.
    let ports = free_ports(3);
    let fake_target = format!("127.0.0.1:{}", ports[0]);
    let edge_addr = format!("127.0.0.1:{}", ports[1]);
    let socks_port = ports[2];
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "outbound-http-proxy-password";

    let (proxy_addr, seen, proxy_task) = spawn_http_proxy(
        edge_addr.parse().expect("edge address"),
        Some(BASIC_TOKEN.to_string()),
    )
    .await
    .expect("spawn HTTP proxy");
    let proxy_url = format!("http://{PROXY_USER}:{PROXY_PASS}@{proxy_addr}");

    let base = std::env::temp_dir().join(format!(
        "xproxy-outbound-http-{}-{target_port}",
        std::process::id()
    ));
    let hub_log = base.with_extension("hub.err");
    let edge_log = base.with_extension("edge.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge_stderr = std::fs::File::create(&edge_log).expect("create edge log");

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args(["edge", "--listen", &edge_addr, "--passwd", passwd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");
    wait_log(&edge_log, "edge listening for hub / child edges").await;

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--connect",
            &fake_target,
            "--proxy",
            &proxy_url,
            "--passwd",
            passwd,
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

    let ready = timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await;
    let log_text = logs(&hub_log, &[&edge_log]);
    let ready = match ready {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            stop_all(&mut hub, &mut [&mut edge], server).await;
            proxy_task.abort();
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            stop_all(&mut hub, &mut [&mut edge], server).await;
            proxy_task.abort();
            panic!("timed out waiting for SOCKS ready\n{log_text}");
        }
    };
    assert!(ready.wait_ok, "wait result was not successful\n{log_text}");
    assert_eq!(ready.listen, socks_addr, "{log_text}");

    let url = format!("http://127.0.0.1:{target_port}/");
    let curl = timeout(
        Duration::from_secs(20),
        Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                "15",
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
    .await;
    let log_text = logs(&hub_log, &[&edge_log]);
    let targets = seen.lock().expect("seen targets lock").clone();
    stop_all(&mut hub, &mut [&mut edge], server).await;
    proxy_task.abort();
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);

    let output = match curl {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => panic!("failed to run curl: {error}\n{log_text}"),
        Err(_) => panic!("curl timed out\n{log_text}"),
    };
    assert!(
        output.status.success(),
        "curl failed: {}\nstdout: {}\n{log_text}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("curl stdout is UTF-8"),
        expected_body,
        "SOCKS5 path returned the wrong body\n{log_text}"
    );
    assert!(
        !targets.is_empty() && targets.iter().all(|target| target == &fake_target),
        "proxy did not observe CONNECT {fake_target:?}: {targets:?}\n{log_text}"
    );
    assert!(!log_text.contains(PROXY_USER), "{log_text}");
    assert!(!log_text.contains(PROXY_PASS), "{log_text}");
    assert!(!log_text.contains(BASIC_TOKEN), "{log_text}");
}

#[tokio::test]
async fn edge_dials_hub_through_socks5_proxy() {
    let expected_body = format!("xproxy-outbound-socks5-{}", std::process::id());
    let (target_port, server) = spawn_http_target(expected_body.clone()).await;

    let ports = free_ports(3);
    let fake_target = format!("127.0.0.1:{}", ports[0]);
    let hub_addr = format!("127.0.0.1:{}", ports[1]);
    let socks_port = ports[2];
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "outbound-socks5-proxy-password";

    let (proxy_addr, seen, proxy_task) = spawn_socks5_proxy(
        hub_addr.parse().expect("hub address"),
        Some((PROXY_USER.to_string(), PROXY_PASS.to_string())),
    )
    .await
    .expect("spawn SOCKS5 proxy");
    let proxy_url = format!("socks5://{PROXY_USER}:{PROXY_PASS}@{proxy_addr}");

    let base = std::env::temp_dir().join(format!(
        "xproxy-outbound-socks5-{}-{target_port}",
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
            &hub_addr,
            "--passwd",
            passwd,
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
    wait_log(&hub_log, "hub listening for edges").await;

    let mut edge = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "edge",
            "--connect",
            &fake_target,
            "--proxy",
            &proxy_url,
            "--passwd",
            passwd,
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await;
    let log_text = logs(&hub_log, &[&edge_log]);
    let ready = match ready {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            stop_all(&mut hub, &mut [&mut edge], server).await;
            proxy_task.abort();
            panic!("hub control failed before SOCKS ready: {error}\n{log_text}");
        }
        Err(_) => {
            stop_all(&mut hub, &mut [&mut edge], server).await;
            proxy_task.abort();
            panic!("timed out waiting for SOCKS ready\n{log_text}");
        }
    };
    assert!(ready.wait_ok, "wait result was not successful\n{log_text}");
    assert_eq!(ready.listen, socks_addr, "{log_text}");

    let url = format!("http://127.0.0.1:{target_port}/");
    let curl = timeout(
        Duration::from_secs(20),
        Command::new("curl")
            .args([
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                "15",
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
    .await;
    let log_text = logs(&hub_log, &[&edge_log]);
    let targets = seen.lock().expect("seen targets lock").clone();
    stop_all(&mut hub, &mut [&mut edge], server).await;
    proxy_task.abort();
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);

    let output = match curl {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => panic!("failed to run curl: {error}\n{log_text}"),
        Err(_) => panic!("curl timed out\n{log_text}"),
    };
    assert!(
        output.status.success(),
        "curl failed: {}\nstdout: {}\n{log_text}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("curl stdout is UTF-8"),
        expected_body,
        "SOCKS5 path returned the wrong body\n{log_text}"
    );
    assert!(
        !targets.is_empty() && targets.iter().all(|target| target == &fake_target),
        "proxy did not observe CONNECT {fake_target:?}: {targets:?}\n{log_text}"
    );
    assert!(!log_text.contains(PROXY_USER), "{log_text}");
    assert!(!log_text.contains(PROXY_PASS), "{log_text}");
}
