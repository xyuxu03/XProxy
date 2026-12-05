//! The unified shutdown wait that backs the contractual exit codes
//! (design-v3 §5): 130 for an interrupt-style shutdown, 143 for a
//! terminate-style shutdown.
//!
//! * Unix keeps the historical behaviour exactly: SIGINT → 130,
//!   SIGTERM → 143.
//! * Windows maps the console events through tokio's existing handlers:
//!   Ctrl-C and Ctrl-Break → 130; a console close, logoff or system
//!   shutdown → 143 (tokio temporarily represses the default OS
//!   handling and let the runtime drop/cancel paths clean up — note the
//!   OS only allows a few seconds for close/logoff/shutdown).
//!
//! [`Shutdown::install`] is the phase that may fail (matcher/handler
//! installation); a total failure is `Err` and callers keep their
//! historical fallbacks (run without a guard, return 0, refuse to boot).
//! Waiting itself never fails: whoever wins the race reports its code.
//!
//! No platform registers a handler of its own beyond what tokio already
//! installs (Unix signalfd/SIGIO-style registration, Windows
//! `SetConsoleCtrlHandler` via tokio).

use crate::core::exit::{SIGINT, SIGTERM};

/// Installed shutdown listeners for the current platform. One
/// [`Shutdown`] per wait point; tokio allows several concurrent
/// listeners (a `--stay` hub keeps its own besides the process guard).
pub struct Shutdown {
    #[cfg(unix)]
    interrupt: tokio::signal::unix::Signal,
    #[cfg(unix)]
    terminate: tokio::signal::unix::Signal,
    #[cfg(windows)]
    ctrl_c: tokio::signal::windows::CtrlC,
    #[cfg(windows)]
    ctrl_break: tokio::signal::windows::CtrlBreak,
    #[cfg(windows)]
    ctrl_close: tokio::signal::windows::CtrlClose,
    #[cfg(windows)]
    ctrl_logoff: tokio::signal::windows::CtrlLogoff,
    #[cfg(windows)]
    ctrl_shutdown: tokio::signal::windows::CtrlShutdown,
}

impl Shutdown {
    /// Install the shutdown listeners. Any installation failure is a
    /// total failure: the caller falls back to running unguarded
    /// exactly as before (never a partially-armed guard whose code
    /// path was never tested).
    #[cfg(unix)]
    pub fn install() -> std::io::Result<Self> {
        use tokio::signal::unix::{signal, SignalKind};

        let interrupt = signal(SignalKind::interrupt())?;
        let terminate = signal(SignalKind::terminate())?;
        Ok(Self {
            interrupt,
            terminate,
        })
    }

    /// Wait for a shutdown event and report its contractual exit code.
    #[cfg(unix)]
    pub async fn code(&mut self) -> i32 {
        tokio::select! {
            _ = self.interrupt.recv() => SIGINT,
            _ = self.terminate.recv() => SIGTERM,
        }
    }

    /// Install the shutdown listeners (see the platform-unix twin for
    /// the failure contract).
    #[cfg(windows)]
    pub fn install() -> std::io::Result<Self> {
        use tokio::signal::windows::{ctrl_break, ctrl_c, ctrl_close, ctrl_logoff, ctrl_shutdown};

        Ok(Self {
            ctrl_c: ctrl_c()?,
            ctrl_break: ctrl_break()?,
            ctrl_close: ctrl_close()?,
            ctrl_logoff: ctrl_logoff()?,
            ctrl_shutdown: ctrl_shutdown()?,
        })
    }

    /// Wait for a shutdown event and report its contractual exit code:
    /// Ctrl-C / Ctrl-Break are interrupt-style (130); console close,
    /// logoff and system shutdown are terminate-style (143).
    #[cfg(windows)]
    pub async fn code(&mut self) -> i32 {
        tokio::select! {
            _ = self.ctrl_c.recv() => SIGINT,
            _ = self.ctrl_break.recv() => SIGINT,
            _ = self.ctrl_close.recv() => SIGTERM,
            _ = self.ctrl_logoff.recv() => SIGTERM,
            _ = self.ctrl_shutdown.recv() => SIGTERM,
        }
    }
}

#[cfg(not(any(unix, windows)))]
impl Shutdown {
    /// Fallback for other platforms: the shared `ctrl_c` wait.
    pub fn install() -> std::io::Result<Self> {
        Ok(Self {})
    }

    pub async fn code(&mut self) -> i32 {
        let _ = tokio::signal::ctrl_c().await;
        SIGINT
    }
}
