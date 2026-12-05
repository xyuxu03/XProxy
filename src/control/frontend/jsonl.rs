//! JSONL request/result frontend with idle runtime event streaming.

use std::io::{self, Write};

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::control::backend::{Backend, ControlEvent};
use crate::control::command::{command_name, parse_line, Command};
use crate::control::error::{ControlError, ErrorCode};
use crate::control::executor::{CommandOutcome, Executor};
use crate::control::jsonl::{self, EventLine, RequestLine};

use super::listen_address;

/// JSONL request/result loop. Emits `hello` first, then one result per request.
pub async fn run_jsonl<B: Backend, R: AsyncBufRead + Unpin, W: Write>(
    exec: &Executor<B>,
    input: R,
    out: &mut W,
) -> i32 {
    if jsonl::write_event(out, &EventLine::hello(crate::VERSION)).is_err() {
        return 1;
    }

    enum ReadStep {
        Line(io::Result<Option<String>>),
        Event(Option<ControlEvent>),
    }

    let mut lines = input.lines();
    let mut events_open = true;
    loop {
        let step = if events_open {
            tokio::select! {
                line = lines.next_line() => ReadStep::Line(line),
                event = exec.backend().next_event() => ReadStep::Event(event),
            }
        } else {
            ReadStep::Line(lines.next_line().await)
        };

        let line = match step {
            ReadStep::Event(Some(event)) => {
                if write_control_event(out, &event).is_err() {
                    return 1;
                }
                continue;
            }
            ReadStep::Event(None) => {
                events_open = false;
                continue;
            }
            ReadStep::Line(Ok(Some(line))) => line,
            ReadStep::Line(Ok(None)) => break,
            ReadStep::Line(Err(error)) => {
                eprintln!("[-] read stdin: {error}");
                return 1;
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let request: RequestLine = match serde_json::from_str(trimmed) {
            Ok(request) => request,
            Err(error) => {
                let error = ControlError::new(
                    ErrorCode::InvalidArgument,
                    format!("invalid JSONL request: {error}"),
                );
                if jsonl::write_err(out, "?", "", &error).is_err() {
                    return 1;
                }
                return error.exit_code();
            }
        };

        if request.v != 0 && request.v != jsonl::PROTOCOL_VERSION {
            let error = ControlError::new(
                ErrorCode::ProtocolError,
                format!(
                    "unsupported protocol version {}; this build speaks v{}",
                    request.v,
                    jsonl::PROTOCOL_VERSION
                ),
            );
            if jsonl::write_err(out, id_of(&request), "", &error).is_err() {
                return 1;
            }
            return error.exit_code();
        }

        if let Some(kind) = &request.kind {
            if kind != "request" {
                let error = ControlError::new(
                    ErrorCode::ProtocolError,
                    format!("expected type \"request\", got {kind:?}"),
                );
                if jsonl::write_err(out, id_of(&request), "", &error).is_err() {
                    return 1;
                }
                return error.exit_code();
            }
        }

        let parsed = match &request.line {
            Some(raw) => parse_line(raw),
            None => Command::from_json(&request.cmd, &request.args),
        };

        let outcome = match parsed {
            Ok(command) => exec.execute(command).await,
            Err(error) => {
                let name = request
                    .line
                    .as_deref()
                    .map(command_name)
                    .unwrap_or_else(|| request.cmd.clone());
                CommandOutcome::err(&name, error)
            }
        };

        let id = id_of(&request);
        let write = match &outcome.result {
            Ok(data) => jsonl::write_ok(out, id, &outcome.name, data),
            Err(error) => jsonl::write_err(out, id, &outcome.name, error),
        };
        if write.is_err() {
            return 1;
        }
        if let Ok(data) = &outcome.result {
            if let Some(listen) = listen_address(&outcome.name, data) {
                if jsonl::write_event(out, &jsonl::ready(&listen)).is_err() {
                    return 1;
                }
            }
        }
        if exec.exit_requested() {
            return 0;
        }
    }
    0
}

/// Write a runtime event using the existing JSONL event envelope.
fn write_control_event<W: Write>(out: &mut W, event: &ControlEvent) -> io::Result<()> {
    let line = EventLine {
        v: jsonl::PROTOCOL_VERSION,
        r#type: "event",
        event: &event.event,
        data: Some(event.data.clone()),
    };
    jsonl::write_event(out, &line)
}

fn id_of(request: &RequestLine) -> &str {
    if request.id.is_empty() {
        "?"
    } else {
        &request.id
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use serde_json::Value;
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    use crate::control::backend::ControlEvent;
    use crate::control::executor::{ControlOptions, Executor};
    use crate::control::frontend::test_support::{exec, EventBackend, FailingWriter};

    use super::run_jsonl;

    #[tokio::test]
    async fn jsonl_emits_hello_then_results() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"{\"v\":1,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"topology\"}\n\
                      {\"v\":1,\"id\":\"a2\",\"type\":\"request\",\"cmd\":\"enter\",\"args\":{\"node\":9}}\n";
        let mut out = Vec::new();
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 0);
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["event"], "hello");
        assert_eq!(lines[1]["id"], "a1");
        assert_eq!(lines[1]["ok"], true);
        assert_eq!(lines[1]["data"]["root"], "root");
        assert_eq!(lines[2]["id"], "a2");
        assert_eq!(lines[2]["ok"], false);
        assert_eq!(lines[2]["error"]["code"], "unknown_node");
    }

    #[tokio::test]
    async fn jsonl_rejects_bad_version() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"{\"v\":9,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"topology\"}\n";
        let mut out = Vec::new();
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 5);
        let last = String::from_utf8(out)
            .unwrap()
            .lines()
            .last()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .unwrap();
        assert_eq!(last["error"]["code"], "protocol_error");
    }

    #[tokio::test]
    async fn jsonl_emits_backend_event_while_input_is_idle() {
        let emitted = Arc::new(Notify::new());
        let backend = Arc::new(EventBackend::with_signal(
            vec![ControlEvent {
                event: "node.online".into(),
                data: serde_json::json!({"node": 2, "addr": "10.0.0.2:5555"}),
            }],
            emitted.clone(),
        ));
        let executor = Executor::new(
            backend,
            ControlOptions {
                json: true,
                ..ControlOptions::default()
            },
        );

        let (mut writer, reader) = tokio::io::duplex(1024);
        let writer_task = tokio::spawn(async move {
            emitted.notified().await;
            writer
                .write_all(b"{\"v\":1,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"exit\"}\n")
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });

        let mut out = Vec::new();
        let code = run_jsonl(&executor, tokio::io::BufReader::new(reader), &mut out).await;
        assert_eq!(code, 0);

        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["event"], "hello");
        assert_eq!(lines[1]["type"], "event");
        assert_eq!(lines[1]["event"], "node.online");
        assert_eq!(lines[1]["data"]["node"], 2);
        assert!(lines[1].get("id").is_none());
        assert_eq!(lines[2]["id"], "a1");
        assert_eq!(lines[2]["ok"], true);

        writer_task.abort();
    }

    #[tokio::test]
    async fn jsonl_closed_event_stream_still_handles_requests() {
        let emitted = Arc::new(Notify::new());
        let backend = Arc::new(EventBackend::with_signal(Vec::new(), emitted.clone()));
        let executor = Executor::new(
            backend.clone(),
            ControlOptions {
                json: true,
                ..ControlOptions::default()
            },
        );

        let (mut writer, reader) = tokio::io::duplex(1024);
        let writer_task = tokio::spawn(async move {
            emitted.notified().await;
            writer
                .write_all(
                    b"{\"v\":1,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"help\"}\n\
                      {\"v\":1,\"id\":\"a2\",\"type\":\"request\",\"cmd\":\"exit\"}\n",
                )
                .await
                .unwrap();
            std::future::pending::<()>().await;
        });

        let mut out = Vec::new();
        let code = run_jsonl(&executor, tokio::io::BufReader::new(reader), &mut out).await;
        assert_eq!(code, 0);
        assert_eq!(backend.polls(), 1);

        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["event"], "hello");
        assert_eq!(lines[1]["id"], "a1");
        assert_eq!(lines[1]["ok"], true);
        assert_eq!(lines[2]["id"], "a2");
        assert_eq!(lines[2]["ok"], true);

        writer_task.abort();
    }

    #[tokio::test]
    async fn jsonl_reports_event_output_failure() {
        let backend = Arc::new(EventBackend::new(vec![ControlEvent {
            event: "node.online".into(),
            data: serde_json::json!({"node": 1}),
        }]));
        let executor = Executor::new(
            backend,
            ControlOptions {
                json: true,
                ..ControlOptions::default()
            },
        );

        let (_writer, reader) = tokio::io::duplex(1024);
        let mut out = FailingWriter::after_flushes(1);
        let code = run_jsonl(&executor, tokio::io::BufReader::new(reader), &mut out).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn jsonl_reports_hello_write_failure() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"";
        let mut out = FailingWriter::on_write();
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn jsonl_reports_result_flush_failure() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"{\"v\":1,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"topology\"}\n";
        let mut out = FailingWriter::after_flushes(1);
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn jsonl_reports_error_write_failure() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"not json\n";
        let mut out = FailingWriter::after_flushes(1);
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn jsonl_reports_ready_flush_failure() {
        let options = ControlOptions {
            json: true,
            ..ControlOptions::default()
        };
        let executor = exec(options);
        let input = b"{\"v\":1,\"id\":\"a1\",\"type\":\"request\",\"cmd\":\"proxy socks\",\"args\":{\"listen\":\"127.0.0.1:1080\"}}\n";
        let mut out = FailingWriter::after_flushes(2);
        let code = run_jsonl(&executor, &input[..], &mut out).await;
        assert_eq!(code, 1);
    }
}
