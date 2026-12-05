//! JSONL wire format for agent frontends.
//!
//! One JSON object per line. The protocol version is `1`; every message carries
//! `v` so a future v2 can be negotiated. Field order in examples is
//! `v,id,type,cmd,args/ok,data,error`, which is what serde emits.
//!
//! ```text
//! request  {"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{...}}
//! result   {"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{...}}
//! event    {"v":1,"type":"event","event":"edge.online","data":{...}}
//! ```
//!
//! With `--json`, stdout carries JSONL only; human output and logs go to stderr.

use std::io::{self, Write};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::control::error::ControlError;

/// Protocol version written to `v`.
pub const PROTOCOL_VERSION: u8 = 1;

/// Serialized `type: "event"` line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct EventLine<'a> {
    /// Protocol version.
    pub v: u8,
    /// Always `"event"`.
    pub r#type: &'static str,
    /// Event name, e.g. `hello`, `ready`, `edge.online`.
    pub event: &'a str,
    /// Optional payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Serialized `type: "result"` line.
#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct ResultLine<'a> {
    /// Protocol version.
    pub v: u8,
    /// Correlation id from the request (or a generated one).
    pub id: &'a str,
    /// Always `"result"`.
    pub r#type: &'static str,
    /// Canonical command name.
    pub cmd: &'a str,
    /// Whether the operation really succeeded.
    pub ok: bool,
    /// Command payload on success.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<&'a Value>,
    /// Failure details on error.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<&'a ControlError>,
}

/// Deserialized `type: "request"` line.
#[derive(Debug, Clone, Deserialize, PartialEq, Eq, Default)]
pub struct RequestLine {
    /// Protocol version. Defaults to 1 for hand-written scripts.
    #[serde(default)]
    pub v: u8,
    /// Correlation id echoed in the result.
    #[serde(default)]
    pub id: String,
    /// Must be `"request"` when present.
    #[serde(default, rename = "type")]
    pub kind: Option<String>,
    /// Canonical command name.
    #[serde(default)]
    pub cmd: String,
    /// Structured arguments (object, array or scalar).
    #[serde(default)]
    pub args: Value,
    /// Escape hatch: a raw command line, equivalent to the TTY grammar.
    #[serde(default)]
    pub line: Option<String>,
}

impl EventLine<'static> {
    /// Startup greeting. Emitted before any request is read.
    pub fn hello(version: &str) -> Self {
        Self {
            v: PROTOCOL_VERSION,
            r#type: "event",
            event: "hello",
            data: Some(serde_json::json!({
                "version": version,
                "protocol": PROTOCOL_VERSION,
                "commands": COMMAND_NAMES,
            })),
        }
    }
}

/// Listener-readiness event. Emitted once every requested listener is up.
pub fn ready(listen: &str) -> EventLine<'static> {
    EventLine {
        v: PROTOCOL_VERSION,
        r#type: "event",
        event: "ready",
        data: Some(serde_json::json!({ "listen": listen })),
    }
}

/// Edge lifecycle event.
pub fn node_event(event: &'static str, node: u32, addr: &str) -> EventLine<'static> {
    EventLine {
        v: PROTOCOL_VERSION,
        r#type: "event",
        event,
        data: Some(serde_json::json!({ "edge": node, "addr": addr })),
    }
}

/// All command names advertised in the `hello` event.
pub const COMMAND_NAMES: &[&str] = &[
    "topo",
    "topology",
    "wait",
    "enter",
    "leave",
    "show",
    "label",
    "bind",
    "dial",
    "ssh",
    "exec",
    "file push",
    "file pull",
    "proxy socks",
    "forward local",
    "forward remote",
    "tunnel list",
    "tunnel close",
    "help",
    "exit",
];

/// Write one JSONL value and flush so consumers see it immediately.
pub fn write_line<W: Write, T: Serialize>(writer: &mut W, value: &T) -> io::Result<()> {
    serde_json::to_writer(&mut *writer, value).map_err(io::Error::other)?;
    writer.write_all(b"\n")?;
    writer.flush()
}

/// Write an event line.
pub fn write_event<W: Write>(writer: &mut W, event: &EventLine<'_>) -> io::Result<()> {
    write_line(writer, event)
}

/// Write a successful result.
pub fn write_ok<W: Write>(writer: &mut W, id: &str, cmd: &str, data: &Value) -> io::Result<()> {
    write_line(
        writer,
        &ResultLine {
            v: PROTOCOL_VERSION,
            id,
            r#type: "result",
            cmd,
            ok: true,
            data: Some(data),
            error: None,
        },
    )
}

/// Write a failed result.
pub fn write_err<W: Write>(
    writer: &mut W,
    id: &str,
    cmd: &str,
    error: &ControlError,
) -> io::Result<()> {
    write_line(
        writer,
        &ResultLine {
            v: PROTOCOL_VERSION,
            id,
            r#type: "result",
            cmd,
            ok: false,
            data: None,
            error: Some(error),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::error::ErrorCode;

    #[test]
    fn result_envelope_shape() {
        let data = serde_json::json!({"tunnel_id": "t1", "listen": "127.0.0.1:1080"});
        let mut out = Vec::new();
        write_ok(&mut out, "a1", "proxy socks", &data).unwrap();
        let text = String::from_utf8(out).unwrap();
        assert!(text.ends_with('\n'));
        let value: Value = serde_json::from_str(text.trim_end()).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["id"], "a1");
        assert_eq!(value["type"], "result");
        assert_eq!(value["cmd"], "proxy socks");
        assert_eq!(value["ok"], true);
        assert_eq!(value["data"]["tunnel_id"], "t1");
        assert!(value.get("error").is_none());
    }

    #[test]
    fn error_envelope_shape() {
        let error = ControlError::new(ErrorCode::UnknownNode, "unknown edge \"9\".").retryable();
        let mut out = Vec::new();
        write_err(&mut out, "a2", "enter", &error).unwrap();
        let value: Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "unknown_edge");
        assert_eq!(value["error"]["retryable"], true);
        assert_eq!(value["error"]["message"], "unknown edge \"9\".");
        assert!(value.get("data").is_none());
    }

    #[test]
    fn hello_advertises_commands() {
        let hello = EventLine::hello("3.0.0");
        assert_eq!(hello.event, "hello");
        let value = serde_json::to_value(&hello).unwrap();
        assert_eq!(value["type"], "event");
        assert!(value["data"]["commands"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c == "proxy socks"));
    }

    #[test]
    fn parses_requests() {
        let raw = r#"{"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080"}}"#;
        let req: RequestLine = serde_json::from_str(raw).unwrap();
        assert_eq!(req.id, "a1");
        assert_eq!(req.cmd, "proxy socks");
        assert_eq!(req.args["listen"], "127.0.0.1:1080");
    }
}
