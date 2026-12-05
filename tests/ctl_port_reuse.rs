//! Real `xproxy ctl port-reuse` E2E over a loopback trigger receiver.
//!
//! The trigger path only exists on Linux (it arms iptables rules); the
//! refusal behaviour of other platforms is covered by the lib tests.

#![cfg(target_os = "linux")]

use std::process::{Output, Stdio};
use std::time::Duration;

use serde_json::Value;
use tokio::io::AsyncReadExt;
use tokio::net::TcpListener;
use tokio::process::Command;
use tokio::time::timeout;

async fn run_ctl(args: &[&str]) -> Result<Output, String> {
    let mut command = Command::new(env!("CARGO_BIN_EXE_xproxy"));
    command
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    timeout(Duration::from_secs(10), command.output())
        .await
        .map_err(|_| format!("xproxy ctl timed out: args={args:?}"))?
        .map_err(|error| format!("spawn xproxy ctl: {error}"))
}

fn stdout_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn stderr_text(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn parse_json_stdout(output: &Output) -> Value {
    let stdout = stdout_text(output);
    let lines: Vec<&str> = stdout.lines().filter(|line| !line.is_empty()).collect();
    assert_eq!(
        lines.len(),
        1,
        "expected exactly one JSON line on stdout, got {:?}; stderr={:?}",
        stdout,
        stderr_text(output)
    );
    serde_json::from_str(lines[0]).unwrap_or_else(|error| {
        panic!(
            "stdout is not valid JSON: {error}; stdout={:?}; stderr={:?}",
            stdout,
            stderr_text(output)
        )
    })
}

async fn receive_magic(action: &str, magic: &[u8]) {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback trigger receiver");
    let port = listener.local_addr().expect("trigger address").port();
    let lport: u16 = 34567;
    let receiver = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.expect("accept trigger");
        let mut bytes = Vec::new();
        socket.read_to_end(&mut bytes).await.expect("read trigger");
        bytes
    });

    let port_text = port.to_string();
    let lport_text = lport.to_string();
    let output = run_ctl(&[
        "ctl",
        "port-reuse",
        action,
        "--rhost",
        "127.0.0.1",
        "--rport",
        &port_text,
        "--lport",
        &lport_text,
        "--json",
    ])
    .await
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        output.status.code(),
        Some(0),
        "ctl {action} failed; stdout={:?}; stderr={:?}",
        stdout_text(&output),
        stderr_text(&output)
    );
    assert!(
        stderr_text(&output).is_empty(),
        "successful JSON mode wrote to stderr: {:?}",
        stderr_text(&output)
    );

    let value = parse_json_stdout(&output);
    assert_eq!(value["v"], 1);
    assert_eq!(value["id"], "ctl");
    assert_eq!(value["type"], "result");
    let expected_cmd = format!("port-reuse {action}");
    assert_eq!(value["cmd"].as_str(), Some(expected_cmd.as_str()));
    assert_eq!(value["ok"], true);
    assert_eq!(value["data"]["action"], action);
    assert_eq!(value["data"]["rhost"], "127.0.0.1");
    assert_eq!(value["data"]["rport"], port);
    assert_eq!(value["data"]["lport"], lport);
    assert_eq!(
        value["data"]["address"].as_str(),
        Some(format!("127.0.0.1:{port}").as_str())
    );

    let bytes = timeout(Duration::from_secs(5), receiver)
        .await
        .unwrap_or_else(|_| panic!("timed out waiting for {action} trigger bytes"))
        .expect("trigger receiver task");
    assert_eq!(
        bytes, magic,
        "unexpected {action} wire bytes: got {:?}, expected {:?}",
        bytes, magic
    );
}

#[tokio::test]
async fn start_and_stop_emit_exact_json_and_trigger_bytes() {
    receive_magic("start", b"rkon").await;
    receive_magic("stop", b"rkoff").await;
}

#[tokio::test]
async fn refused_connection_is_transport_error_with_json_stdout() {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind temporary port");
    let port = listener.local_addr().expect("temporary address").port();
    drop(listener);

    let port_text = port.to_string();
    let output = run_ctl(&[
        "ctl",
        "port-reuse",
        "stop",
        "--rhost",
        "127.0.0.1",
        "--rport",
        &port_text,
        "--json",
    ])
    .await
    .unwrap_or_else(|error| panic!("{error}"));

    assert_eq!(
        output.status.code(),
        Some(6),
        "refused connection must exit 6; stdout={:?}; stderr={:?}",
        stdout_text(&output),
        stderr_text(&output)
    );
    let value = parse_json_stdout(&output);
    assert_eq!(value["v"], 1);
    assert_eq!(value["id"], "ctl");
    assert_eq!(value["type"], "result");
    assert_eq!(value["cmd"], "port-reuse stop");
    assert_eq!(value["ok"], false);
    assert_eq!(value["error"]["code"], "transport_error");
    assert!(
        value["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains(&format!("127.0.0.1:{port}"))),
        "transport error message lacks the refused address: {value}"
    );
    assert!(
        stderr_text(&output).contains("[-]"),
        "human error log missing from stderr: {:?}",
        stderr_text(&output)
    );
}
