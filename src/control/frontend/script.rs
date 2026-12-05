//! Batch (`-c`/`--script`) frontend.

use std::io::Write;

use crate::control::backend::Backend;
use crate::control::executor::{ControlOptions, Executor};
use crate::control::jsonl::{self, EventLine};

use super::listen_address;
use super::render::{render_error, render_outcome};

/// Execute a batch and return its exit code (no blocking for `--stay`).
pub async fn run_script<B: Backend, W: Write, L: Write>(
    exec: &Executor<B>,
    options: &ControlOptions,
    out: &mut W,
    log: &mut L,
) -> i32 {
    if options.json && jsonl::write_event(out, &EventLine::hello(crate::VERSION)).is_err() {
        return 1;
    }

    let commands = match options.script_commands() {
        Ok(commands) => commands,
        Err(error) => {
            return render_error(&error, "", out, log, options.json).unwrap_or(1);
        }
    };

    for raw in commands {
        let outcome = exec.execute_line(&raw).await;
        if render_outcome(&outcome, out, log, options.json).is_err() {
            return 1;
        }
        if let Err(error) = &outcome.result {
            return error.exit_code();
        }
        if options.json {
            if let Ok(data) = &outcome.result {
                if let Some(listen) = listen_address(&outcome.name, data) {
                    if jsonl::write_event(out, &jsonl::ready(&listen)).is_err() {
                        return 1;
                    }
                }
            }
        }
        if exec.exit_requested() {
            return 0;
        }
    }
    0
}

#[cfg(test)]
mod tests {
    use serde_json::Value;

    use crate::control::executor::ControlOptions;
    use crate::control::frontend::test_support::{exec, FailingWriter};

    use super::run_script;

    #[tokio::test]
    async fn script_stops_on_first_error() {
        let options = ControlOptions {
            batch: true,
            command: Some("topology; enter 9; topology".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = Vec::new();
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 7);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("edge(s)").count(), 1);
        assert!(text.contains("unknown edge"));
    }

    #[tokio::test]
    async fn script_requires_stay_for_socks() {
        let options = ControlOptions {
            batch: true,
            command: Some("proxy socks 1080".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = Vec::new();
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 2);
        assert!(String::from_utf8(out).unwrap().contains("--stay"));
    }

    #[tokio::test]
    async fn batch_json_emits_hello_first() {
        let options = ControlOptions {
            batch: true,
            json: true,
            command: Some("help".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = Vec::new();
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 0);
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines[0]["event"], "hello");
        assert_eq!(lines[1]["cmd"], "help");
        assert_eq!(lines[1]["ok"], true);
    }

    #[tokio::test]
    async fn successful_batch_json_writer_emits_hello_result_ready() {
        let options = ControlOptions {
            batch: true,
            json: true,
            stay: true,
            command: Some("proxy socks 1080".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = Vec::new();
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 0);
        let lines: Vec<Value> = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(lines[0]["event"], "hello");
        assert_eq!(lines[1]["cmd"], "proxy socks");
        assert_eq!(lines[1]["ok"], true);
        assert_eq!(lines[2]["event"], "ready");
        assert_eq!(lines[2]["data"]["listen"], "127.0.0.1:1080");
    }

    #[tokio::test]
    async fn script_reports_hello_write_failure() {
        let options = ControlOptions {
            batch: true,
            json: true,
            command: Some("help".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = FailingWriter::on_write();
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn script_reports_result_flush_failure() {
        let options = ControlOptions {
            batch: true,
            json: true,
            command: Some("help".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = FailingWriter::after_flushes(1);
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 1);
    }

    #[tokio::test]
    async fn script_reports_ready_flush_failure() {
        let options = ControlOptions {
            batch: true,
            json: true,
            stay: true,
            command: Some("proxy socks 1080".into()),
            ..ControlOptions::default()
        };
        let executor = exec(options.clone());
        let mut out = FailingWriter::after_flushes(2);
        let mut log = Vec::new();
        let code = run_script(&executor, &options, &mut out, &mut log).await;
        assert_eq!(code, 1);
    }
}
