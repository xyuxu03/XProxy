//! Hub runtime core: shared state, constructor, slot handle.
//!
//! The hub runtime is split into focused sibling modules; this one holds
//! the shared [`Inner`] state, the [`HubRuntime`] constructor and the
//! once-slot [`HubRuntimeHandle`] the [`NodeOps`](crate::hub::ops::HubNodeOps)
//! side uses (the driver spawns before the runtime exists).
//!
//! * nodes/events:      [`crate::hub::registry`]
//! * tunnels/recovery:  [`crate::hub::tunnels`]
//! * operator services: [`crate::hub::services`]
//! * exec/files:        [`crate::hub::fileops`]
//! * NodeOps executor:  [`crate::hub::ops`]

use std::collections::HashMap;
use std::sync::atomic::AtomicU64;
use std::sync::{Arc, OnceLock};

use tokio::sync::Mutex;

use crate::core::{CancelToken, PeerId};
use crate::hub::registry::HubEvent;
use crate::hub::registry::NodeRecord;
use crate::hub::tunnels::TunnelInfo;
use crate::wire::driver::NodeDriver;
use crate::wire::session::PeerInfo;

pub(crate) struct Inner {
    pub(crate) driver: Arc<NodeDriver>,
    pub(crate) nodes: Mutex<HashMap<PeerId, NodeRecord>>,
    pub(crate) next_num: AtomicU64,
    pub(crate) tunnels: Mutex<Vec<TunnelInfo>>,
    pub(crate) next_tunnel: AtomicU64,
    pub(crate) current: Mutex<Option<NodeRecord>>,
    pub(crate) events: tokio::sync::broadcast::Sender<HubEvent>,
    pub(crate) listeners: Mutex<HashMap<String, CancelToken>>,
}

/// The hub runtime handle handed to control-plane adapters.
#[derive(Clone)]
pub struct HubRuntime {
    pub(crate) inner: Arc<Inner>,
}

impl HubRuntime {
    /// Wire the runtime around a spawned driver. The NodeOps hook receives
    /// the runtime through a slot since the driver spawns first.
    pub fn new(driver: Arc<NodeDriver>, ops_slot: &Arc<OnceLock<HubRuntimeHandle>>) -> Self {
        let (events, _) = tokio::sync::broadcast::channel(128);
        let inner = Inner {
            driver,
            nodes: Mutex::new(HashMap::new()),
            next_num: AtomicU64::new(1),
            tunnels: Mutex::new(Vec::new()),
            next_tunnel: AtomicU64::new(1),
            current: Mutex::new(None),
            events,
            listeners: Mutex::new(HashMap::new()),
        };
        let runtime = HubRuntime {
            inner: Arc::new(inner),
        };
        let _ = ops_slot.set(HubRuntimeHandle(Arc::clone(&runtime.inner)));
        runtime
    }
}

/// Cloneable handle stored in the once-slot; delegates onto [`HubRuntime`]
/// methods built over the shared inner state.
#[derive(Clone)]
pub struct HubRuntimeHandle(pub(crate) Arc<Inner>);

impl HubRuntimeHandle {
    fn rt(&self) -> HubRuntime {
        HubRuntime {
            inner: Arc::clone(&self.0),
        }
    }

    pub async fn mark_online(&self, peer: PeerInfo) {
        self.rt().mark_online(peer).await;
    }

    pub async fn mark_offline(&self, pruned: &[PeerId]) {
        self.rt().mark_offline(pruned).await;
    }

    pub async fn sync_registry_from_topology(&self) {
        self.rt().sync_registry_from_topology().await;
    }
}

impl HubRuntime {
    pub fn driver(&self) -> &Arc<NodeDriver> {
        &self.inner.driver
    }

    pub fn events(&self) -> tokio::sync::broadcast::Receiver<HubEvent> {
        self.inner.events.subscribe()
    }
}
