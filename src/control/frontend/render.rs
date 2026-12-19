use std::io::{self, Write};

use serde_json::Value;

use crate::control::error::ControlError;
use crate::control::executor::CommandOutcome;
use crate::control::jsonl;

use super::style::Style;

pub(super) fn render_outcome<W: Write, L: Write>(
    outcome: &CommandOutcome,
    out: &mut W,
    log: &mut L,
    json: bool,
    style: Style,
) -> io::Result<i32> {
    match &outcome.result {
        Ok(data) => {
            if json {
                jsonl::write_ok(out, "?", &outcome.name, data)?;
            } else {
                let text = render_human_styled(&outcome.name, data, style);
                if !text.is_empty() {
                    writeln!(out, "{text}")?;
                }
            }
            Ok(0)
        }
        Err(error) => render_error(error, &outcome.name, out, log, json, style),
    }
}

pub(super) fn render_error<W: Write, L: Write>(
    error: &ControlError,
    cmd: &str,
    out: &mut W,
    log: &mut L,
    json: bool,
    style: Style,
) -> io::Result<i32> {
    if json {
        jsonl::write_err(out, "?", cmd, error)?;
        let _ = log;
    } else {
        writeln!(out, "{} {}", style.red("[-]"), style.red(&error.message))?;
        if let Some(hint) = &error.hint {
            writeln!(out, "    {} {}", style.dim("hint:"), style.dim(hint))?;
        }
    }
    Ok(error.exit_code())
}

pub fn render_human(cmd: &str, data: &Value) -> String {
    render_human_styled(cmd, data, Style::PLAIN)
}

fn render_human_styled(cmd: &str, data: &Value, style: Style) -> String {
    if let Some(human) = data.get("human").and_then(Value::as_str) {
        return human.to_string();
    }
    match cmd {
        "help" => data
            .get("usage")
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string(),
        "topo" | "topology" => render_topology(data, style),
        "wait" => format!(
            "connected: {} edge(s)",
            data.get("count").map(Value::to_string).unwrap_or_default()
        ),
        "enter" => match data.get("number") {
            Some(number) => format!("selected edge {number}"),
            None => "selected edge".to_string(),
        },
        "leave" => "hub context".to_string(),
        "show" => format!(
            "edge: {}\nlabel: {}",
            data.get("number").map(Value::to_string).unwrap_or_default(),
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

fn render_topology(data: &Value, style: Style) -> String {
    if let Some(text) = data.get("text").and_then(Value::as_str) {
        return text.to_string();
    }
    let mut out = String::new();
    if let Some(entries) = data.get("entries").and_then(Value::as_array) {
        let edge_count = entries
            .iter()
            .filter(|entry| entry.get("role").and_then(Value::as_str) != Some("hub"))
            .count();
        out.push_str(&format!(
            "{} edge(s)\n",
            style.bold(&edge_count.to_string())
        ));
        for entry in entries {
            let number = entry
                .get("number")
                .map(Value::to_string)
                .unwrap_or_default();
            let role = entry
                .get("role")
                .and_then(Value::as_str)
                .unwrap_or_default();
            let online = entry
                .get("online")
                .and_then(Value::as_bool)
                .or_else(|| entry.get("direct").and_then(Value::as_bool))
                .unwrap_or(false);
            let name = if role == "hub" {
                "hub".to_string()
            } else if number.is_empty() || number == "0" {
                "edge".to_string()
            } else {
                format!("edge-{number}")
            };
            let mut extras: Vec<&str> = Vec::new();
            for field in ["label", "description"] {
                let value = entry
                    .get(field)
                    .and_then(Value::as_str)
                    .unwrap_or_default()
                    .trim();
                if !value.is_empty() && value != name.as_str() && !extras.contains(&value) {
                    extras.push(value);
                }
            }
            out.push_str(&format!(
                "  {}  {name}  {}{}\n",
                style.cyan(&number),
                if online {
                    style.green("online")
                } else {
                    style.red("offline")
                },
                if extras.is_empty() {
                    String::new()
                } else {
                    format!("  {}", extras.join("  "))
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

    #[test]
    fn human_rendering_reads_topology_entries_and_roles() {
        let data = serde_json::json!({
            "root": "root",
            "entries": [
                {"number": 0, "id": "root", "role": "hub", "label": "hub", "online": true},
                {"number": 1, "id": "peer-1", "role": "edge", "online": true, "description": "prod"}
            ]
        });
        let text = render_human("topo", &data);
        assert_eq!(
            text,
            "1 edge(s)\n  0  hub  online\n  1  edge-1  online  prod"
        );
        assert!(!text.contains("root"));
        assert!(!text.contains("peer-1"));
    }

    #[test]
    fn human_rendering_shows_edge_labels_without_peer_ids() {
        let data = serde_json::json!({
            "entries": [
                {"number": 0, "id": "hub-id", "role": "hub", "label": "hub", "direct": true},
                {
                    "number": 1,
                    "id": "peer-1",
                    "role": "edge",
                    "label": "edge@10.0.0.1:9999",
                    "description": "prod",
                    "online": true
                }
            ]
        });
        assert_eq!(
            render_human("topo", &data),
            "1 edge(s)\n  0  hub  online\n  1  edge-1  online  edge@10.0.0.1:9999  prod"
        );
    }

    #[test]
    fn human_rendering_uses_edge_language_for_selection() {
        let entered = serde_json::json!({"number": 2, "id": "peer-2"});
        assert_eq!(render_human("enter", &entered), "selected edge 2");
        let shown = serde_json::json!({"number": 2, "label": "prod"});
        assert_eq!(render_human("show", &shown), "edge: 2\nlabel: prod");
        let waited = serde_json::json!({"count": 3, "edges": [1, 2, 3]});
        assert_eq!(render_human("wait", &waited), "connected: 3 edge(s)");
    }
}
