//! Core identity, topology and session types. Owner: agent A (core/wire).
//!
//! Responsibilities (design-v3 §2):
//! * [`PeerId`] — 32-byte CSPRNG process identity;
//! * [`Topology`] + [`TopologyHandle`] — tree routing state machine and its
//!   supervised actor (no package-level global state, design-v3 §7.1);
//! * [`SessionTableHandle`] — supervised business-session table with cancel
//!   tokens, expiry watchdog and explicit close (design-v3 §7.4);
//! * [`Error`] — taxonomy mapped to the contractual exit codes.

pub mod actor;
pub mod error;
pub mod peer;
pub mod sessions;
pub mod topo;

pub use actor::{LinkDownResult, LinkUpResult, MergeResult, TopologyHandle};
pub use error::{exit, Error, Result};
pub use peer::{PeerId, Role};
pub use sessions::{
    cancel_pair, CancelGuard, CancelToken, SessId, SessionKind, SessionRecord, SessionTableHandle,
    SessionView,
};
pub use topo::{Sync, TopoEntry, Topology, TopologySnapshot};

/// Default timeout bounding every control RPC (design-v3 §7.3).
pub const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

/// Default pending-session timeout for the table watchdog.
pub const SESSION_PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// Default TCP dial timeout when connecting to raw targets.
pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
