//! Public-surface integration tests for the agent JSONL protocol.
//!
//! These exercise `xproxy::control` exactly as a runtime implementation would:
//! a [`Backend`] is supplied and the frontends are driven with byte streams.

use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use serde_json::{json, Value};

use xproxy::control::{
    run_jsonl, run_script, Backend, Command, ContextInfo, ControlError, ControlOptions, Executor,
    NodeRef,
};

struct TestBackend;

#[async_trait]
impl Backend for TestBackend {
    async fn topology(&self) -> Result<Value, ControlError> {
        Ok(json!({
            "root": "root",
            "entries": [{"number": 1, "id": "peer-1", "parent": "root", "direct": true, "online": true, "role": "edge"}]
        }))
    }

    async fn enter(&self, node: NodeRef) -> Result<Value, ControlError> {
        if node == NodeRef::Number(9) {
            return Err(ControlError::unknown_node("9"));
        }
        Ok(json!({"number": 1, "id": "peer-1", "label": null, "online": true}))
    }

    async fn proxy_socks(
        &self,
        listen: SocketAddr,
        _node: Option<NodeRef>,
    ) -> Result<Value, ControlError> {
        Ok(json!({"tunnel_id": "t1", "listen": listen.to_string()}))
    }

    async fn context(&self) -> ContextInfo {
        ContextInfo::hub()
    }
}

fn executor(options: ControlOptions) -> Executor<TestBackend> {
    Executor::new(Arc::new(TestBackend), options)
}

fn parse_lines(bytes: &[u8]) -> Vec<Value> {
    String::from_utf8(bytes.to_vec())
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

#[tokio::test]
async fn jsonl_hello_and_results_are_contract_shaped() {
    let options = ControlOptions {
        json: true,
        ..ControlOptions::default()
    };
    let exec = executor(options);
    let input = br#"{"v":1,"id":"a1","type":"request","cmd":"topology"}
{"v":1,"id":"a2","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080","edge":1}}
{"v":1,"id":"a3","type":"request","cmd":"exit"}
"#;
    let mut out = Vec::new();
    let code = run_jsonl(&exec, &input[..], &mut out).await;
    assert_eq!(code, 0);

    let lines = parse_lines(&out);
    assert_eq!(lines[0]["v"], 1);
    assert_eq!(lines[0]["type"], "event");
    assert_eq!(lines[0]["event"], "hello");
    assert_eq!(lines[0]["data"]["protocol"], 1);

    assert_eq!(lines[1]["id"], "a1");
    assert_eq!(lines[1]["type"], "result");
    assert_eq!(lines[1]["cmd"], "topo");
    assert_eq!(lines[1]["ok"], true);
    assert_eq!(lines[1]["data"]["root"], "root");

    assert_eq!(lines[2]["cmd"], "proxy socks");
    assert_eq!(lines[2]["data"]["tunnel_id"], "t1");
    assert_eq!(lines[2]["data"]["listen"], "127.0.0.1:1080");

    assert_eq!(lines[3]["type"], "event");
    assert_eq!(lines[3]["event"], "ready");
    assert_eq!(lines[3]["data"]["listen"], "127.0.0.1:1080");

    assert_eq!(lines[4]["cmd"], "exit");
    assert_eq!(lines[4]["ok"], true);
}

#[tokio::test]
async fn jsonl_error_keeps_correlation_id_and_exit_code() {
    let options = ControlOptions {
        json: true,
        ..ControlOptions::default()
    };
    let exec = executor(options);
    let input = br#"{"v":1,"id":"bad","type":"request","cmd":"enter","args":{"edge":9}}
"#;
    let mut out = Vec::new();
    let code = run_jsonl(&exec, &input[..], &mut out).await;
    // A long-lived JSONL session reports per-request failures in the result and
    // exits 0 on clean EOF; only protocol/parse errors terminate the loop.
    assert_eq!(code, 0);

    let lines = parse_lines(&out);
    let result = lines.last().unwrap();
    assert_eq!(result["id"], "bad");
    assert_eq!(result["ok"], false);
    assert_eq!(result["error"]["code"], "unknown_edge");
    assert!(result.get("data").is_none());
}

#[tokio::test]
async fn batch_stops_and_returns_failing_exit_code() {
    let options = ControlOptions {
        batch: true,
        command: Some("topology; enter 9; topology".into()),
        ..ControlOptions::default()
    };
    let exec = executor(options.clone());
    let mut out = Vec::new();
    let mut log = Vec::new();
    let code = run_script(&exec, &options, &mut out, &mut log).await;
    assert_eq!(code, 7);
    let text = String::from_utf8(out).unwrap();
    assert_eq!(
        text.matches("peer-1").count(),
        1,
        "third command must not run"
    );
}

#[tokio::test]
async fn long_lived_commands_require_stay() {
    let options = ControlOptions {
        batch: true,
        command: Some("proxy socks 11080".into()),
        ..ControlOptions::default()
    };
    let exec = executor(options.clone());
    let mut out = Vec::new();
    let mut log = Vec::new();
    let code = run_script(&exec, &options, &mut out, &mut log).await;
    assert_eq!(code, 2);
    assert!(String::from_utf8(out).unwrap().contains("--stay"));
}

#[tokio::test]
async fn shorthand_expands_in_contract_order() {
    let options = ControlOptions {
        wait: Some(1),
        node: Some("2".into()),
        socks: Some(11080),
        ..ControlOptions::default()
    };
    assert_eq!(
        options.shorthand_commands(),
        vec!["wait 1 30", "topo", "enter 2", "proxy socks 11080"]
    );
}

#[test]
fn command_names_use_two_words() {
    assert_eq!(Command::Help.name(), "help");
    assert_eq!(
        xproxy::control::parse_line("forward remote 10.0.0.5 80 18081")
            .unwrap()
            .name(),
        "forward remote"
    );
    assert_eq!(
        xproxy::control::parse_line("file push /tmp/a /tmp/b")
            .unwrap()
            .name(),
        "file push"
    );
}
