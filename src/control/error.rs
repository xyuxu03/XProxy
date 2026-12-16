use std::fmt;

use serde::ser::{Serialize, SerializeStruct, Serializer};

pub const EXIT_OK: i32 = 0;
pub const EXIT_RUNTIME: i32 = 1;
pub const EXIT_USAGE: i32 = 2;
pub const EXIT_AUTH: i32 = 3;
pub const EXIT_TIMEOUT: i32 = 4;
pub const EXIT_PROTOCOL: i32 = 5;
pub const EXIT_TRANSPORT: i32 = 6;
pub const EXIT_NOT_FOUND: i32 = 7;
pub const EXIT_SIGINT: i32 = 130;
pub const EXIT_SIGTERM: i32 = 143;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ErrorCode {
    InvalidArgument,
    UnknownCommand,
    UnknownNode,
    NotConnected,
    NotSelected,
    UnknownTunnel,
    Timeout,
    AuthFailed,
    ProtocolError,
    TransportError,
    IoError,
    ScriptError,
    RuntimeError,
    IntegrationPending,
}

impl ErrorCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::InvalidArgument => "invalid_argument",
            Self::UnknownCommand => "unknown_command",
            Self::UnknownNode => "unknown_edge",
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    pub hint: Option<String>,
}

impl ControlError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: false,
            hint: None,
        }
    }

    #[must_use]
    pub fn retryable(mut self) -> Self {
        self.retryable = true;
        self
    }

    #[must_use]
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = Some(hint.into());
        self
    }

    pub fn exit_code(&self) -> i32 {
        self.code.exit_code()
    }

    pub fn usage(message: impl Into<String>) -> Self {
        Self::new(ErrorCode::InvalidArgument, message)
    }

    pub fn unknown_command(command: &str) -> Self {
        Self::new(
            ErrorCode::UnknownCommand,
            format!("unknown command {command:?}; use \"help\" to list commands."),
        )
    }

    pub fn unknown_node(node: &str) -> Self {
        Self::new(ErrorCode::UnknownNode, format!("unknown edge {node:?}."))
            .with_hint("run `topo` after the edge connects, or use --wait.")
    }

    pub fn not_connected() -> Self {
        Self::new(ErrorCode::NotConnected, "the edge is disconnected.").retryable()
    }

    pub fn not_selected() -> Self {
        Self::new(
            ErrorCode::NotSelected,
            "no edge selected; run `enter <id>` first.",
        )
        .with_hint("use `enter <id|number|label>` after `topo`.")
    }

    pub fn unknown_tunnel(id: &str) -> Self {
        Self::new(ErrorCode::UnknownTunnel, format!("unknown tunnel {id:?}."))
    }

    pub fn integration_pending(what: &str) -> Self {
        Self::new(
            ErrorCode::IntegrationPending,
            format!("{what} is not wired to the hub runtime yet."),
        )
        .with_hint("the hub runtime must supply a control::Backend implementation.")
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
