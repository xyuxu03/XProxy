//! Facade for the hub runtime.
//!
//! The implementation lives in focused sibling modules (see
//! [`crate::hub::state`] for the map); every public name keeps its
//! `crate::hub::runtime::` path through the re-exports below, so callers
//! (the stdio bridge, the control backend, `edge`-facing helpers) are
//! unaffected by the split.

pub use crate::hub::ops::HubNodeOps;
pub use crate::hub::registry::{HubEvent, NodeRecord};
pub use crate::hub::services::{accept_links, IoPair};
pub use crate::hub::state::{HubRuntime, HubRuntimeHandle};
pub use crate::hub::tunnels::{TunnelDetail, TunnelInfo};
