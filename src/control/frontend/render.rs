//! Human-readable rendering and shared result writers.

use std::io::{self, Write};

use serde_json::Value;

use crate::control::error::ControlError;
use crate::control::executor::CommandOutcome;
use crate::control::jsonl;

pub(super) fn render_outcome<W: Write, L: Write>(
    outcome: &CommandOutcome,
    out: &mut W,
    log: &mut L,
    json: bool,
) -> io::Result<i32> {
    match &outcome.result {
        Ok(data) => {
            if json {
                jsonl::write_ok(out, "?", &outcome.name, data)?;
            } else {
                let text = render_human(&outcome.name, data);
                if !text.is_empty() {
                    writeln!(out, "{text}")?;
                }
            }
            Ok(0)
        }
        Err(error) => render_error(error, &outcome.name, out, log, json),
    }
}

pub(super) fn render_error<W: Write, L: Write>(
    error: &ControlError,
    cmd: &str,
    out: &mut W,
    log: &mut L,
    json: bool,
) -> io::Result<i32> {
    if json {
        jsonl::write_err(out, "?", cmd, error)?;
        let _ = log;
    } else {
        writeln!(out, "[-] {}", error.message)?;
        if let Some(hint) = &error.hint {
            writeln!(out, "    hint: {hint}")?;
        }
    }
    Ok(error.exit_code())
}

/// Render a command payload as human-readable text for the TTY frontend.
///
/// Runtime payloads may provide a pre-rendered `"human"` string; otherwise the
/// documented fields are formatted here with a JSON fallback.
pub fn render_human(cmd: &str, data: &Value) -> String {
    if let Some(human) = data.get("human").and_then(Value::as_str) {
        return human.to_string();
    }
    match cmd {
        "help" => data
            .get("usage")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        "topology" => render_topology(data),
        "wait" => format!(
            "connected: {} node(s)",
            data.get("count").map(Value::to_string).unwrap_or_default()
        ),
        "enter" => match (data.get("node"), data.get("id").and_then(Value::as_str)) {
            (Some(node), Some(id)) => format!("selected node {node} ({id})"),
            (Some(node), None) => format!("selected node {node}"),
            _ => "selected node".to_string(),
        },
        "leave" => "hub context".to_string(),
        "show" => format!(
            "node: {}\nlabel: {}",
            data.get("node").map(Value::to_string).unwrap_or_default(),
            data.get("description")
                .or_else(|| data.get("label"))
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "label" => format!(
            "label: {}",
            data.get("description")
                .or_else(|| data.get("label"))
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "bind" => format!(
            "listening on port {}",
            data.get("port").map(Value::to_string).unwrap_or_default()
        ),
        "dial" => format!(
            "connected to {}:{}",
            data.get("ip")
                .or_else(|| data.get("host"))
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("port").map(Value::to_string).unwrap_or_default()
        ),
        "ssh" => format!(
            "ssh tunnel {}@{}:{} -> :{}",
            data.get("user").and_then(Value::as_str).unwrap_or_default(),
            data.get("host").and_then(Value::as_str).unwrap_or_default(),
            data.get("ssh_port")
                .or_else(|| data.get("port"))
                .map(Value::to_string)
                .unwrap_or_default(),
            data.get("dport").map(Value::to_string).unwrap_or_default()
        ),
        "exec" => data
            .get("output")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        "file push" => format!(
            "pushed {} -> {}",
            data.get("local")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("remote")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "file pull" => format!(
            "pulled {} -> {}",
            data.get("remote")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("local")
                .and_then(Value::as_str)
                .unwrap_or_default()
        ),
        "proxy socks" => format!(
            "SOCKS5 listening on {}{}",
            data.get("listen")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("tunnel_id")
                .and_then(Value::as_str)
                .map(|id| format!(" (tunnel {id})"))
                .unwrap_or_default()
        ),
        "forward local" => format!(
            "forward local :{} -> {}:{}",
            data.get("dport")
                .or_else(|| data.get("lport"))
                .map(Value::to_string)
                .unwrap_or_default(),
            data.get("rhost")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("rport").map(Value::to_string).unwrap_or_default()
        ),
        "forward remote" => format!(
            "forward remote :{} -> {}:{}",
            data.get("rport").map(Value::to_string).unwrap_or_default(),
            data.get("lhost")
                .and_then(Value::as_str)
                .unwrap_or_default(),
            data.get("lport").map(Value::to_string).unwrap_or_default()
        ),
        "tunnel list" => render_tunnels(data),
        "tunnel close" => format!(
            "closed tunnel {}",
            data.get("id").and_then(Value::as_str).unwrap_or_default()
        ),
        _ => {
            if data.is_null() {
                String::new()
            } else {
                serde_json::to_string_pretty(data).unwrap_or_else(|_| data.to_string())
            }
        }
    }
}

fn render_topology(data: &Value) -> String {
    if let Some(text) = data.get("text").and_then(Value::as_str) {
        return text.to_string();
    }
    let mut out = String::new();
    if let Some(root) = data.get("root").and_then(Value::as_str) {
        out.push_str(root);
        out.push('\n');
    }
    if let Some(nodes) = data.get("nodes").and_then(Value::as_array) {
        out.push_str(&format!("{} node(s)\n", nodes.len()));
        for node in nodes {
            let number = node.get("number").map(Value::to_string).unwrap_or_default();
            let id = node.get("id").and_then(Value::as_str).unwrap_or_default();
            let online = node
                .get("online")
                .and_then(Value::as_bool)
                .or_else(|| node.get("direct").and_then(Value::as_bool))
                .unwrap_or(false);
            let description = node
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or_default();
            out.push_str(&format!(
                "  {}  {id}  {}{}\n",
                number,
                if online { "online" } else { "offline" },
                if description.is_empty() {
                    String::new()
                } else {
                    format!("  {description}")
                }
            ));
        }
    }
    out.trim_end().to_string()
}

fn render_tunnels(data: &Value) -> String {
    let Some(tunnels) = data.get("tunnels").and_then(Value::as_array) else {
        return serde_json::to_string_pretty(data).unwrap_or_else(|_| data.to_string());
    };
    if tunnels.is_empty() {
        return "no tunnels".to_string();
    }
    let mut out = String::new();
    for tunnel in tunnels {
        out.push_str(&format!(
            "{}  {}  {}\n",
            tunnel.get("id").and_then(Value::as_str).unwrap_or("-"),
            tunnel.get("kind").and_then(Value::as_str).unwrap_or("-"),
            tunnel.get("listen").and_then(Value::as_str).unwrap_or("-"),
        ));
    }
    out.trim_end().to_string()
}

#[cfg(test)]
mod tests {
    use super::render_human;

    #[test]
    fn human_rendering_covers_forwarding() {
        let data = serde_json::json!({"rhost": "10.0.0.5", "rport": 80, "dport": 18080});
        assert_eq!(
            render_human("forward local", &data),
            "forward local :18080 -> 10.0.0.5:80"
        );
        let data = serde_json::json!({"listen": "127.0.0.1:1080", "tunnel_id": "t1"});
        assert_eq!(
            render_human("proxy socks", &data),
            "SOCKS5 listening on 127.0.0.1:1080 (tunnel t1)"
        );
        let data = serde_json::json!({"output": "command output"});
        assert_eq!(render_human("exec", &data), "command output");
    }
}
