//! XProxy v3: tree-shaped multi-hop proxy for authorized penetration testing.
//!
//! Module boundaries are contractual; see docs/design-v3.md.

pub mod control;
pub mod core;
pub mod ctl;
pub mod edge;
pub mod hub;
pub mod platform;
pub mod transport;
pub mod wire;

/// Product version reported by `xproxy version` and the JSONL `hello`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
