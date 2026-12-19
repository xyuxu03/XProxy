mod jsonl;
mod render;
mod script;
mod style;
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
    let style = style::Style::detect();
    tty::run_tty_styled(&exec, &options, stdin, &mut out, style).await
}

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
