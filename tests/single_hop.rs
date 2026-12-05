//! Real single-hop SOCKS5 end-to-end test over the xproxy binaries.

mod common;

use std::process::Stdio;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::timeout;

use common::{free_ports, logs, read_until_ready, stop_all};

#[tokio::test]
async fn single_hop_socks5_reaches_http_target() {
    let ports = free_ports(2);
    let listen_port = ports[0];
    let socks_port = ports[1];
    let listen = format!("127.0.0.1:{listen_port}");
    let socks = socks_port.to_string();
    let passwd = "single-hop-test-password";

    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-single-hop-body-{target_port}");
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

    let base = std::env::temp_dir().join(format!(
        "xproxy-single-hop-{}-{target_port}",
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
        .args(["edge", "--connect", &listen, "--passwd", passwd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy edge");

    let ready = timeout(Duration::from_secs(30), read_until_ready(&mut reader)).await;
    let ready = match ready {
        Ok(Ok(ready)) => ready,
        Ok(Err(error)) => {
            let logs = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
            let _ = std::fs::remove_file(&hub_log);
            let _ = std::fs::remove_file(&edge_log);
            panic!("hub control failed before SOCKS ready: {error}\n{logs}");
        }
        Err(_) => {
            let logs = logs(&hub_log, &[&edge_log]);
            stop_all(&mut hub, &mut [&mut edge], server).await;
            let _ = std::fs::remove_file(&hub_log);
            let _ = std::fs::remove_file(&edge_log);
            panic!("timed out waiting for SOCKS ready\n{logs}");
        }
    };

    let socks_addr = format!("127.0.0.1:{socks_port}");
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

    let logs = logs(&hub_log, &[&edge_log]);
    stop_all(&mut hub, &mut [&mut edge], server).await;
    let _ = std::fs::remove_file(&hub_log);
    let _ = std::fs::remove_file(&edge_log);

    let output = match curl {
        Ok(Ok(output)) => output,
        Ok(Err(error)) => panic!("failed to run curl: {error}\n{logs}"),
        Err(_) => panic!("curl timed out\n{logs}"),
    };
    assert!(
        output.status.success(),
        "curl failed: {}\nstdout: {}\n{logs}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    assert_eq!(
        String::from_utf8(output.stdout).expect("curl stdout is UTF-8"),
        expected_body,
        "SOCKS5 path returned the wrong body\n{logs}"
    );

    assert!(ready.wait_ok, "wait result was not successful\n{logs}");
    assert!(
        ready.topology_ok,
        "topology result was not successful\n{logs}"
    );
    assert!(ready.enter_ok, "enter result was not successful\n{logs}");
    assert!(
        ready.socks_ok,
        "proxy socks result was not successful\n{logs}"
    );
    assert_eq!(
        ready.listen, socks_addr,
        "ready event advertised the wrong listener\n{logs}"
    );
}
