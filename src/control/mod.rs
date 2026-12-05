//! Command model, executor, JSONL and TTY frontends. Owner: agent C.
//!
//! The control plane is the agent-facing surface of XProxy. It is shared by
//! three frontends:
//!
//! * interactive TTY ([`frontend::run_tty`]);
//! * `-c`/`--script` batches ([`frontend::run_script`]);
//! * JSONL on stdin/stdout ([`frontend::run_jsonl`]).
//!
//! All three parse into the single [`Command`] enum and execute through
//! [`Executor`]. The runtime is reached through the [`Backend`] trait, so the
//! grammar, JSONL envelope and exit codes are unit-testable without a network.
//!
//! ```text
//! {"v":1,"type":"event","event":"hello","data":{...}}
//! {"v":1,"id":"a1","type":"request","cmd":"proxy socks","args":{"listen":"127.0.0.1:1080"}}
//! {"v":1,"id":"a1","type":"result","cmd":"proxy socks","ok":true,"data":{"tunnel_id":"t1"}}
//! ```

pub mod backend;
pub mod command;
pub mod error;
pub mod executor;
pub mod frontend;
pub mod jsonl;

pub use backend::{Backend, ContextInfo, ControlEvent, PendingBackend};
pub use command::{parse_line, Command, LabelOp, NodeRef, SshAuth};
pub use error::{
    ControlError, ErrorCode, EXIT_AUTH, EXIT_NOT_FOUND, EXIT_OK, EXIT_PROTOCOL, EXIT_RUNTIME,
    EXIT_SIGINT, EXIT_SIGTERM, EXIT_TIMEOUT, EXIT_TRANSPORT, EXIT_USAGE,
};
pub use executor::{usage_text, ControlOptions, Executor};
pub use frontend::{run, run_jsonl, run_script, run_tty, wait_for_shutdown};
pub use jsonl::{EventLine, RequestLine, ResultLine, PROTOCOL_VERSION};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_code_table_is_frozen() {
        assert_eq!(ErrorCode::InvalidArgument.exit_code(), 2);
        assert_eq!(ErrorCode::UnknownCommand.exit_code(), 2);
        assert_eq!(ErrorCode::UnknownNode.exit_code(), 7);
        assert_eq!(ErrorCode::NotConnected.exit_code(), 7);
        assert_eq!(ErrorCode::UnknownTunnel.exit_code(), 7);
        assert_eq!(ErrorCode::Timeout.exit_code(), 4);
        assert_eq!(ErrorCode::AuthFailed.exit_code(), 3);
        assert_eq!(ErrorCode::ProtocolError.exit_code(), 5);
        assert_eq!(ErrorCode::TransportError.exit_code(), 6);
        assert_eq!(ErrorCode::IoError.exit_code(), 1);
        assert_eq!(EXIT_OK, 0);
        assert_eq!(EXIT_SIGINT, 130);
        assert_eq!(EXIT_SIGTERM, 143);
    }
}
