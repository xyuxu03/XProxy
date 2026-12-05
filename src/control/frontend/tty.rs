//! Interactive TTY frontend and shutdown waiting.

use std::io::{self, Write};

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::control::backend::Backend;
use crate::control::executor::{ControlOptions, Executor};

use super::render::render_outcome;

/// Interactive REPL. Returns when `exit` is executed or stdin reaches EOF.
pub async fn run_tty<B: Backend, R: AsyncBufRead + Unpin, W: Write>(
    exec: &Executor<B>,
    options: &ControlOptions,
    mut input: R,
    out: &mut W,
) -> i32 {
    if !options.no_banner {
        let _ = write!(
            out,
            "XProxy {} — type `help` for commands, `exit` to quit.\n\n",
            crate::VERSION
        );
    }

    loop {
        let context = exec.backend().context().await;
        if write!(out, "{}", context.prompt()).is_err() || out.flush().is_err() {
            return 1;
        }

        let mut line = String::new();
        match input.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let _ = writeln!(out, "[-] read stdin: {error}");
                return 1;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let outcome = exec.execute_line(trimmed).await;
        if render_outcome(&outcome, out, &mut io::sink(), false).is_err() {
            return 1;
        }
        if exec.exit_requested() {
            return 0;
        }
    }
    0
}

/// Block until SIGINT or SIGTERM. Used by `--stay` after a batch finishes.
///
/// Returns the contract exit code for the signal (`130` / `143`).
pub async fn wait_for_shutdown() -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(signal) => signal,
            Err(_) => return 0,
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => return 0,
        };
        tokio::select! {
            _ = sigint.recv() => crate::control::EXIT_SIGINT,
            _ = sigterm.recv() => crate::control::EXIT_SIGTERM,
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        0
    }
}

#[cfg(test)]
mod tests {
    use crate::control::executor::ControlOptions;
    use crate::control::frontend::test_support::exec;

    use super::run_tty;

    #[tokio::test]
    async fn tty_executes_and_exits() {
        let options = ControlOptions::default();
        let executor = exec(options.clone());
        let input = b"topology\nexit\n";
        let mut out = Vec::new();
        let code = run_tty(&executor, &options, &input[..], &mut out).await;
        assert_eq!(code, 0);
        assert!(String::from_utf8(out).unwrap().contains("peer-1"));
    }
}
