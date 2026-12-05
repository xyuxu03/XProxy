//! Typed control-plane errors and their process exit codes.
//!
//! The exit-code table is frozen by `docs/design-v3.md` §5. Every frontend
//! (TTY, script, JSONL) and `xproxy ctl` must map failures through
//! [`ErrorCode::exit_code`] so shell callers can branch on the numeric code.

use std::fmt;

use serde::ser::{Serialize, SerializeStruct, Serializer};

/// Success exit code.
pub const EXIT_OK: i32 = 0;
/// Runtime or I/O failure.
pub const EXIT_RUNTIME: i32 = 1;
/// Usage or script error.
pub const EXIT_USAGE: i32 = 2;
/// Authentication or handshake failure.
pub const EXIT_AUTH: i32 = 3;
/// Operation timed out.
pub const EXIT_TIMEOUT: i32 = 4;
/// Protocol version mismatch or malformed control frame.
pub const EXIT_PROTOCOL: i32 = 5;
/// Transport dial or listen failure.
pub const EXIT_TRANSPORT: i32 = 6;
/// Node, tunnel or route not found / offline.
pub const EXIT_NOT_FOUND: i32 = 7;
/// Interrupted by SIGINT.
pub const EXIT_SIGINT: i32 = 130;
/// Terminated by SIGTERM.
pub const EXIT_SIGTERM: i32 = 143;

/// Machine-readable error categories shared by every control frontend.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    /// Bad flag, bad argument or malformed script line.
    InvalidArgument,
    /// Command name is not in the v3 grammar.
    UnknownCommand,
    /// Node number or peer id is not in the topology.
    UnknownNode,
    /// Selected node is offline.
    NotConnected,
    /// A node-scoped command ran without `enter`.
    NotSelected,
    /// Tunnel id is not registered.
    UnknownTunnel,
    /// Operation exceeded its deadline.
    Timeout,
    /// Noise authentication or password mismatch.
    AuthFailed,
    /// Wire protocol version or frame error.
    ProtocolError,
    /// Transport dial or listen failure.
    TransportError,
    /// Local I/O failure.
    IoError,
    /// Script could not be read or parsed.
    ScriptError,
    /// Runtime returned an unclassified failure.
    RuntimeError,
    /// The runtime backend is not wired into this binary yet.
    IntegrationPending,
}

impl ErrorCode {
    /// Stable string written to `error.code` in JSONL.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::UnknownCommand => "unknown_command",
            Self::UnknownNode => "unknown_node",
            Self::NotConnected => "not_connected",
            Self::NotSelected => "not_selected",
            Self::UnknownTunnel => "unknown_tunnel",
            Self::Timeout => "timeout",
            Self::AuthFailed => "auth_failed",
            Self::ProtocolError => "protocol_error",
            Self::TransportError => "transport_error",
            Self::IoError => "io_error",
            Self::ScriptError => "script_error",
            Self::RuntimeError => "runtime_error",
            Self::IntegrationPending => "integration_pending",
        }
    }

    /// Process exit code for this category.
    pub fn exit_code(self) -> i32 {
        match self {
            Self::InvalidArgument
            | Self::UnknownCommand
            | Self::NotSelected
            | Self::ScriptError => EXIT_USAGE,
            Self::UnknownNode | Self::NotConnected | Self::UnknownTunnel => EXIT_NOT_FOUND,
            Self::Timeout => EXIT_TIMEOUT,
            Self::AuthFailed => EXIT_AUTH,
            Self::ProtocolError => EXIT_PROTOCOL,
            Self::TransportError => EXIT_TRANSPORT,
            Self::IoError | Self::RuntimeError | Self::IntegrationPending => EXIT_RUNTIME,
        }
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A control-plane failure with a machine code, human message and optional hint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlError {
    /// Machine-readable category.
    pub code: ErrorCode,
    /// Human-readable message. Never empty.
    pub message: String,
    /// Whether retrying the same request may succeed.
    pub retryable: bool,
    /// Optional remediation hint for agents.
    pub hint: Option<String>,
}

impl ControlError {
    /// Build an error with no hint and `retryable = false`.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: false,
            hint: None,
        }
    }

    /// Mark the error as retryable.
    #[must_use]
    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    /// Attach a remediation hint.
    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    /// Process exit code for this failure.
    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    /// Shorthand for usage errors.
    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    /// Shorthand for unknown-command errors.
    pub fn unknown_command(command: &str) -> Self {
        Self::new(
            ErrorCode::UnknownCommand,
            format!("unknown command {command:?}; use \"help\" to list commands."),
        )
    }

    /// Shorthand for a node that is absent from the topology.
    pub fn unknown_node(node: &str) -> Self {
        Self::new(ErrorCode::UnknownNode, format!("unknown node {node:?}."))
            .with_hint("run `topology` after the node connects, or use --wait.")
    }

    /// Shorthand for an offline node.
    pub fn not_connected() -> Self {
        Self::new(ErrorCode::NotConnected, "the node is disconnected.").retryable()
    }

    /// Shorthand for an unselected context.
    pub fn not_selected() -> Self {
        Self::new(
            ErrorCode::NotSelected,
            "no node selected; run `enter <id>` first.",
        )
        .with_hint("use `enter <id|number>` after `topology`.")
    }

    /// Shorthand for an unknown tunnel id.
    pub fn unknown_tunnel(id: &str) -> Self {
        Self::new(ErrorCode::UnknownTunnel, format!("unknown tunnel {id:?}."))
    }

    /// Shorthand for a runtime backend that has not been wired yet.
    pub fn integration_pending(what: &str) -> Self {
        Self::new(
            ErrorCode::IntegrationPending,
            format!("{what} is not wired to the hub runtime yet."),
        )
        .with_hint("the hub runtime (agent A) must supply a control::Backend implementation.")
    }
}

impl fmt::Display for ControlError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ControlError {}

impl Serialize for ControlError {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut state = serializer.serialize_struct("ControlError", 4)?;
        state.serialize_field("code", self.code.as_str())?;
        state.serialize_field("message", &self.message)?;
        state.serialize_field("retryable", &self.retryable)?;
        if let Some(hint) = &self.hint {
            state.serialize_field("hint", hint)?;
        }
        state.end()
    }
}
