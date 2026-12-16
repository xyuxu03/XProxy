use thiserror::Error;

pub mod exit {
    pub const OK: i32 = 0;
    pub const IO: i32 = 1;
    pub const USAGE: i32 = 2;
    pub const AUTH: i32 = 3;
    pub const TIMEOUT: i32 = 4;
    pub const VERSION: i32 = 5;
    pub const TRANSPORT: i32 = 6;
    pub const NODE_GONE: i32 = 7;
    pub const SIGINT: i32 = 130;
    pub const SIGTERM: i32 = 143;
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("usage error: {0}")]
    Usage(String),

    #[error("io error: {0}")]
    Io(#[from] std::io::Error),

    #[error("auth or handshake failed: {0}")]
    Auth(String),

    #[error("timed out after {0:?}")]
    Timeout(std::time::Duration),

    #[error("protocol version mismatch: local {local}, remote {remote}")]
    Version { local: String, remote: String },

    #[error("transport failure: {0}")]
    Transport(String),

    #[error("node or tunnel unavailable: {0}")]
    NodeGone(String),

    #[error("wire protocol error: {0}")]
    Protocol(String),

    #[error("topology error: {0}")]
    Topology(String),

    #[error("session table error: {0}")]
    Session(String),
}

impl Error {
    pub fn exit_code(&self) -> i32 {
        match self {
            Error::Usage(_) => exit::USAGE,
            Error::Io(_) => exit::IO,
            Error::Auth(_) => exit::AUTH,
            Error::Timeout(_) => exit::TIMEOUT,
            Error::Version { .. } => exit::VERSION,
            Error::Transport(_) => exit::TRANSPORT,
            Error::NodeGone(_) => exit::NODE_GONE,
            Error::Protocol(_) => exit::IO,
            Error::Topology(_) => exit::IO,
            Error::Session(_) => exit::IO,
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Error::Usage(_) => "usage",
            Error::Io(_) => "io",
            Error::Auth(_) => "auth",
            Error::Timeout(_) => "timeout",
            Error::Version { .. } => "version",
            Error::Transport(_) => "transport",
            Error::NodeGone(_) => "not_connected",
            Error::Protocol(_) => "protocol",
            Error::Topology(_) => "topology",
            Error::Session(_) => "session",
        }
    }
}

impl Error {
    pub fn protocol(msg: impl Into<String>) -> Self {
        Error::Protocol(msg.into())
    }
}

pub type Result<T, E = Error> = std::result::Result<T, E>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_match_contract() {
        assert_eq!(Error::Usage("x".into()).exit_code(), 2);
        assert_eq!(Error::Auth("x".into()).exit_code(), 3);
        assert_eq!(
            Error::Timeout(std::time::Duration::from_secs(1)).exit_code(),
            4
        );
        assert_eq!(
            Error::Version {
                local: "3.0.0".into(),
                remote: "2.0.0".into()
            }
            .exit_code(),
            5
        );
        assert_eq!(Error::Transport("refused".into()).exit_code(), 6);
        assert_eq!(Error::NodeGone("node 1".into()).exit_code(), 7);
    }
}
