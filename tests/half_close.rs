//! Real single-hop SOCKS5 half-close test over the xproxy binaries.
//!
//! A SOCKS client that shuts down its write half after sending the request
//! must still receive the response and then EOF, and the target must observe
//! the client FIN. Without FIN propagation in both pump directions the
//! client and target read halves deadlock and the hub/edge sockets leak.

mod common;

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::Command;
use tokio::time::timeout;

use common::{free_ports, logs, read_until_ready, stop_all};

async fn socks_connect(socks: &str, target_port: u16) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(socks).await?;
    stream.write_all(&[0x05, 0x01, 0x00]).await?;
    let mut greeting = [0u8; 2];
    stream.read_exact(&mut greeting).await?;
    assert_eq!(greeting, [0x05, 0x00], "SOCKS5 no-auth greeting");
    let mut request = vec![0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1];
    request.extend_from_slice(&target_port.to_be_bytes());
    stream.write_all(&request).await?;
    let mut reply = [0u8; 10];
    stream.read_exact(&mut reply).await?;
    assert_eq!(&reply[..2], &[0x05, 0x00], "SOCKS5 CONNECT reply");
    Ok(stream)
}

#[tokio::test]
async fn socks_half_close_propagates_in_both_directions() {
    let ports = free_ports(2);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let socks = format!("127.0.0.1:{socks_port}");
    let passwd = "half-close-test-password";

    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-half-close-body-{target_port}");

    let (eof_tx, eof_rx) = tokio::sync::oneshot::channel::<Result<(), String>>();
    let server = tokio::spawn({
        let expected_body = expected_body.clone();
        async move {
            let (mut stream, _) = target.accept().await.expect("accept HTTP connection");
            let mut request = Vec::new();
            let mut buf = [0u8; 1024];
            loop {
                let read = stream.read(&mut buf).await.expect("read HTTP request");
                if read == 0 {
                    break;
                }
                request.extend_from_slice(&buf[..read]);
                if request.windows(4).any(|window| window == b"\r\n\r\n") {
                    break;
                }
            }
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                expected_body.len(),
                expected_body
            );
            stream
                .write_all(response.as_bytes())
                .await
                .expect("write HTTP response");
            stream.shutdown().await.expect("shutdown target write half");

            // The client half-closed after its request; its FIN must reach
            // the target socket, otherwise this read never completes.
            let mut sink = [0u8; 64];
            let result = loop {
                match stream.read(&mut sink).await {
                    Ok(0) => break Ok(()),
                    Ok(_) => continue,
                    Err(error) => break Err(format!("target read after half-close: {error}")),
                }
            };
            let _ = eof_tx.send(result);
        }
    });

    let base = std::env::temp_dir().join(format!(
        "xproxy-half-close-{}-{target_port}",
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
            "--json",
            "--wait",
            "1",
            "--wait-timeout",
            "10s",
            "--node",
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
        .args(["edge", "--connect", &listen, "--passwd", passwd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await;
    if !matches!(ready, Ok(Ok(_))) {
        let log_text = logs(&hub_log, &[&edge_log]);
        stop_all(&mut hub, &mut [&mut edge], server).await;
        let _ = std::fs::remove_file(&hub_log);
        let _ = std::fs::remove_file(&edge_log);
        panic!("hub control failed before SOCKS ready\n{log_text}");
    }

    let client = async {
        let mut stream = socks_connect(&socks, target_port).await?;
        stream
            .write_all(b"GET /half-close HTTP/1.1\r\nHost: half-close\r\nConnection: close\r\n\r\n")
            .await?;
        // Half-close: the target/proxy must still deliver the response and
        // then EOF. A client that never half-closes would hide the bug.
        stream.shutdown().await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        Ok::<_, std::io::Error>(response)
    };

    let client_result = timeout(Duration::from_secs(15), client).await;
    let target_eof = timeout(Duration::from_secs(5), eof_rx).await;
    let log_text = logs(&hub_log, &[&edge_log]);

    stop_all(&mut hub, &mut [&mut edge], server).await;
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);

    let response = match client_result {
        Ok(Ok(response)) => response,
        Ok(Err(error)) => panic!("SOCKS half-close client failed: {error}\n{log_text}"),
        Err(_) => panic!(
            "SOCKS half-close client timed out waiting for the response/EOF; \
             the pump did not propagate FIN\n{log_text}"
        ),
    };
    let response = String::from_utf8(response).expect("HTTP response is UTF-8");
    assert!(
        response.ends_with(&expected_body),
        "SOCKS half-close response was cut short: {response:?}\n{log_text}"
    );

    match target_eof {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(error))) => {
            panic!("target did not observe the client FIN: {error}\n{log_text}")
        }
        Ok(Err(error)) => panic!("target EOF signal was dropped: {error}\n{log_text}"),
        Err(_) => panic!(
            "target timed out waiting for the client FIN; the pump did not propagate FIN\n{log_text}"
        ),
    }
}
