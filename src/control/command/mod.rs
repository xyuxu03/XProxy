//! The single v3 control command grammar.
//!
//! Every frontend (interactive TTY, `-c`/`--script` batches and JSONL) parses
//! input into the same [`Command`] enum. Adding a command means extending the
//! model, its [`Command::name`] mapping and [`Command::is_long_lived`]; no
//! frontend may grow its own parser.
//!
//! The grammar is split by concern:
//!
//! * `model` defines the public command types;
//! * `text` parses command lines and positional arguments;
//! * `json` maps JSONL argument objects onto the same positionals;
//! * `lexer` splits scripts and statements with shell-like quoting.

mod json;
mod lexer;
mod model;
mod text;

pub use lexer::{script_lines, split_fields, split_statements};
pub use model::{Command, LabelOp, NodeRef, SshAuth, DEFAULT_WAIT_SECONDS};
pub use text::{command_name, parse_fields, parse_line, parse_port};
