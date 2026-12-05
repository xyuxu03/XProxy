//! End-to-end control-frontend wiring against the real hub runtime.

use std::net::TcpListener;
use std::process::Stdio;
use std::time::Duration;

use serde_json::Value;
use tokio::process::Command;
use tokio::time::timeout;

#[tokio::test]
async fn hub_json_batch_runs_real_topology() {
    let port = {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.local_addr().unwrap().port()
    };
    let listen = format!("127.0.0.1:{port}");

    let child = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--listen",
            &listen,
            "--passwd",
            "integration-test",
            "--json",
            "-c",
            "topo",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn xproxy hub");

    let output = timeout(Duration::from_secs(20), child.wait_with_output())
        .await
        .expect("xproxy hub timed out")
        .expect("wait for xproxy hub");
    assert!(
        output.status.success(),
        "xproxy hub failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout = String::from_utf8(output.stdout).expect("stdout is UTF-8");
    assert!(
        !stdout.contains("integration_pending"),
        "control frontend fell back to PendingBackend:\n{stdout}"
    );

    let lines: Vec<Value> = stdout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| serde_json::from_str(line).expect("stdout must be JSONL only"))
        .collect();
    assert!(
        lines
            .iter()
            .any(|line| line["type"] == "event" && line["event"] == "hello"),
        "missing hello event:\n{stdout}"
    );

    let result = lines
        .iter()
        .find(|line| line["type"] == "result" && line["cmd"] == "topo")
        .expect("missing topology result");
    assert_eq!(result["ok"], true);
    let root = result["data"]["root"].as_str().expect("topology root");
    assert_eq!(root.len(), 64);
    assert!(root.chars().all(|ch| ch.is_ascii_hexdigit()));

    let nodes = result["data"]["entries"]
        .as_array()
        .expect("topology entries");
    assert_eq!(nodes[0]["number"], 0);
    assert_eq!(nodes[0]["id"], root);
    assert_eq!(nodes[0]["label"], "hub");
    assert_eq!(nodes[0]["role"], "hub");
}
