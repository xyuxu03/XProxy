//! Shared helpers for the binary-level control/SOCKS end-to-end tests.
#![allow(dead_code)]

use std::path::Path;

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdout};
use tokio::task::JoinHandle;

pub struct ReadyState {
    pub wait_ok: bool,
    pub topology_ok: bool,
    pub enter_ok: bool,
    pub socks_ok: bool,
    pub listen: String,
    pub results: Vec<Value>,
}

pub async fn read_json_line(reader: &mut BufReader<ChildStdout>) -> Result<Value, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|error| format!("read hub stdout: {error}"))?;
    if read == 0 {
        return Err("hub stdout closed".to_string());
    }
    serde_json::from_str(line.trim())
        .map_err(|error| format!("non-JSON hub stdout line {line:?}: {error}"))
}

pub async fn read_until_ready(reader: &mut BufReader<ChildStdout>) -> Result<ReadyState, String> {
    let mut state = ReadyState {
        wait_ok: false,
        topology_ok: false,
        enter_ok: false,
        socks_ok: false,
        listen: String::new(),
        results: Vec::new(),
    };

    loop {
        let value = read_json_line(reader).await?;

        if value["type"] == "event" && value["event"] == "ready" {
            state.listen = value["data"]["listen"]
                .as_str()
                .ok_or_else(|| format!("ready event missing listen: {value}"))?
                .to_string();
            return Ok(state);
        }

        if value["type"] != "result" {
            continue;
        }

        let cmd = value["cmd"].as_str().unwrap_or_default();
        let ok = value["ok"].as_bool().unwrap_or(false);
        if !ok && matches!(cmd, "wait" | "topo" | "topology" | "enter" | "proxy socks") {
            return Err(format!("{cmd} failed: {value}"));
        }
        match cmd {
            "wait" => state.wait_ok = ok,
            "topo" | "topology" => state.topology_ok = ok,
            "enter" => state.enter_ok = ok,
            "proxy socks" => state.socks_ok = ok,
            _ => {}
        }
        state.results.push(value);
    }
}

pub fn free_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..count)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("bind free loopback port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("free port address").port())
        .collect()
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| format!("<unreadable: {error}>"))
}

pub fn logs(hub: &Path, edges: &[&Path]) -> String {
    let mut out = format!("--- hub stderr ---\n{}", read_log(hub));
    for (index, edge) in edges.iter().enumerate() {
        out.push_str(&format!(
            "\n--- edge{} stderr ---\n{}",
            index + 1,
            read_log(edge)
        ));
    }
    out
}

pub async fn stop_all(hub: &mut Child, edges: &mut [&mut Child], server: JoinHandle<()>) {
    for edge in edges.iter_mut() {
        let _ = edge.kill().await;
        let _ = edge.wait().await;
    }
    let _ = hub.kill().await;
    let _ = hub.wait().await;
    server.abort();
}
