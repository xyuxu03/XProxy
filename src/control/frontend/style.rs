//! Minimal ANSI styling for the interactive frontend.
//!
//! Styling is enabled only for the TTY frontend when stdout is a terminal and
//! neither `NO_COLOR` nor `TERM=dumb` disables it. Batch and JSONL output are
//! never styled, so machine-readable contracts stay byte-for-byte stable.

use std::env;
use std::io::IsTerminal;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Style {
    enabled: bool,
}

impl Style {
    pub(super) const PLAIN: Self = Self { enabled: false };

    /// Colors for the real interactive terminal, never for redirected output.
    pub(super) fn detect() -> Self {
        let enabled = std::io::stdout().is_terminal()
            && env::var_os("NO_COLOR").is_none()
            && env::var("TERM").map(|term| term != "dumb").unwrap_or(true);
        Self { enabled }
    }

    pub(super) fn paint(self, code: &str, text: &str) -> String {
        if self.enabled {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    pub(super) fn bold(self, text: &str) -> String {
        self.paint("1", text)
    }

    pub(super) fn dim(self, text: &str) -> String {
        self.paint("2", text)
    }

    pub(super) fn red(self, text: &str) -> String {
        self.paint("31", text)
    }

    pub(super) fn green(self, text: &str) -> String {
        self.paint("32", text)
    }

    pub(super) fn cyan(self, text: &str) -> String {
        self.paint("36", text)
    }

    pub(super) fn bold_cyan(self, text: &str) -> String {
        self.paint("1;36", text)
    }

    pub(super) fn bold_green(self, text: &str) -> String {
        self.paint("1;32", text)
    }

    pub(super) fn bold_yellow(self, text: &str) -> String {
        self.paint("1;33", text)
    }

    #[cfg(test)]
    pub(super) fn always() -> Self {
        Self { enabled: true }
    }
}

#[cfg(test)]
mod tests {
    use super::Style;

    #[test]
    fn plain_style_emits_no_escapes() {
        let plain = Style::PLAIN;
        assert_eq!(plain.red("x"), "x");
        assert_eq!(plain.bold("x"), "x");
    }

    #[test]
    fn enabled_style_wraps_and_resets() {
        let style = Style::always();
        assert_eq!(style.red("x"), "\u{1b}[31mx\u{1b}[0m");
        assert_eq!(style.bold_cyan("hub> "), "\u{1b}[1;36mhub> \u{1b}[0m");
    }
}
