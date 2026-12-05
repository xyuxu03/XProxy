//! The three control frontends: interactive TTY, batch script and JSONL.
//!
//! All of them drive the same [`Executor`]; they differ only in how commands
//! arrive and how results are rendered. With `--json`, stdout is reserved for
//! JSONL and human diagnostics go to stderr.
//!
//! The frontend implementations are split by mode:
//!
//! * [`run`] selects the mode and wires the process streams;
//! * `script` runs `-c`/`--script` batches;
//! * `jsonl` runs the request/result protocol and streams runtime events;
//! * `tty` runs the interactive REPL and shutdown handling;
//! * `render` formats human and JSON results.

mod jsonl;
mod render;
mod script;
#[cfg(test)]
mod test_support;
mod tty;

pub use jsonl::run_jsonl;
pub use render::render_human;
pub use script::run_script;
pub use tty::{run_tty, wait_for_shutdown};

use std::io;
use std::sync::Arc;

use serde_json::Value;

use crate::control::backend::Backend;
use crate::control::executor::{ControlOptions, Executor};

/// Run the frontend selected by `options` against `backend`.
pub async fn run<B: Backend>(options: ControlOptions, backend: B) -> i32 {
    if let Err(error) = options.validate() {
        eprintln!("[-] {}", error.message);
        return error.exit_code();
    }

    let mut exec_options = options.clone();
    exec_options.batch = options.is_batch();
    let exec = Executor::new(Arc::new(backend), exec_options);

    if options.is_batch() {
        let mut out = io::stdout();
        let mut log = io::stderr();
        let code = run_script(&exec, &options, &mut out, &mut log).await;
        if code != 0 {
            return code;
        }
        if options.stay && !exec.exit_requested() {
            return wait_for_shutdown().await;
        }
        return 0;
    }

    if options.json {
        let stdin = tokio::io::BufReader::new(tokio::io::stdin());
        let mut out = io::stdout();
        return run_jsonl(&exec, stdin, &mut out).await;
    }

    let stdin = tokio::io::BufReader::new(tokio::io::stdin());
    let mut out = io::stdout();
    run_tty(&exec, &options, stdin, &mut out).await
}

/// Listener address for a successful long-lived command, used to emit `ready`.
fn listen_address(cmd: &str, data: &Value) -> Option<String> {
    let field = |key: &str| data.get(key).and_then(Value::as_str).map(str::to_string);
    match cmd {
        "proxy socks" => field("listen"),
        "forward local" => {
            field("listen").or_else(|| data.get("lport").map(|port| format!("127.0.0.1:{port}")))
        }
        "forward remote" => {
            field("listen").or_else(|| data.get("rport").map(|port| format!("0.0.0.0:{port}")))
        }
        "bind" => data.get("port").map(|port| format!("0.0.0.0:{port}")),
        _ => None,
    }
}
