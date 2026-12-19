use std::io::{self, Write};

use tokio::io::{AsyncBufRead, AsyncBufReadExt};

use crate::control::backend::Backend;
use crate::control::executor::{ControlOptions, Executor};

use super::render::render_outcome;
use super::style::Style;

pub async fn run_tty<B: Backend, R: AsyncBufRead + Unpin, W: Write>(
    exec: &Executor<B>,
    options: &ControlOptions,
    input: R,
    out: &mut W,
) -> i32 {
    run_tty_styled(exec, options, input, out, Style::PLAIN).await
}

pub(super) async fn run_tty_styled<B: Backend, R: AsyncBufRead + Unpin, W: Write>(
    exec: &Executor<B>,
    _options: &ControlOptions,
    mut input: R,
    out: &mut W,
    style: Style,
) -> i32 {
    loop {
        let context = exec.backend().context().await;
        let prompt = context.prompt();
        let prompt = if context.node == 0 {
            style.bold_cyan(&prompt)
        } else if context.online {
            style.bold_green(&prompt)
        } else {
            style.bold_yellow(&prompt)
        };
        if write!(out, "{prompt}").is_err() || out.flush().is_err() {
            return 1;
        }

        let mut line = String::new();
        match input.read_line(&mut line).await {
            Ok(0) => break,
            Ok(_) => {}
            Err(error) => {
                let _ = writeln!(out, "{} read stdin: {error}", style.red("[-]"));
                return 1;
            }
        }

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let outcome = exec.execute_line(trimmed).await;
        if render_outcome(&outcome, out, &mut io::sink(), false, style).is_err() {
            return 1;
        }
        if exec.exit_requested() {
            return 0;
        }
    }
    0
}

pub async fn wait_for_shutdown() -> i32 {
    match crate::platform::signal::Shutdown::install() {
        Ok(mut shutdown) => shutdown.code().await,
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use crate::control::executor::ControlOptions;
    use crate::control::frontend::test_support::exec;

    use super::{run_tty, run_tty_styled};

    #[tokio::test]
    async fn tty_executes_and_exits() {
        let options = ControlOptions::default();
        let executor = exec(options.clone());
        let input = b"topology\nexit\n";
        let mut out = Vec::new();
        let code = run_tty(&executor, &options, &input[..], &mut out).await;
        assert_eq!(code, 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("hub> "));
        assert!(text.contains("edge-1"));
        assert!(!text.contains("peer-1"));
    }

    #[tokio::test]
    async fn tty_colors_the_prompt_only_when_enabled() {
        use super::super::style::Style;

        let options = ControlOptions::default();
        let executor = exec(options.clone());
        let input = b"exit\n";
        let mut out = Vec::new();
        let code = run_tty_styled(&executor, &options, &input[..], &mut out, Style::always()).await;
        assert_eq!(code, 0);
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("\u{1b}[1;36mhub> \u{1b}[0m"), "{text:?}");
    }
}
