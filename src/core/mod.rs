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

pub const RPC_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);

pub const SESSION_PENDING_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

pub const DIAL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(8);
