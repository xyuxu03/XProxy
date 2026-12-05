//! Link registry owned by each node driver (no package globals, §7.1).

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use crate::core::PeerId;
use crate::wire::session::PeerSession;

/// How a link relates to this node in the tree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkClass {
    /// Rootward link (an edge's single uplink; the hub has none).
    Parent,
    /// A downstream child link.
    Child,
}

/// Registry of live peer sessions, keyed by remote id. The registry *is*
/// owned state of the node driver — this struct is just a handle to it.
#[derive(Clone)]
pub struct LinkSet {
    inner: Arc<RwLock<HashMap<PeerId, PeerSession>>>,
}

impl LinkSet {
    pub fn new() -> Self {
        LinkSet {
            inner: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn upsert(&self, sess: PeerSession) {
        let peer = sess.peer_id();
        self.inner
            .write()
            .expect("link set poisoned")
            .insert(peer, sess);
    }

    pub fn remove(&self, peer: &PeerId) -> Option<PeerSession> {
        self.inner.write().expect("link set poisoned").remove(peer)
    }

    pub fn get(&self, peer: &PeerId) -> Option<PeerSession> {
        self.inner
            .read()
            .expect("link set poisoned")
            .get(peer)
            .cloned()
    }

    pub fn contains(&self, peer: &PeerId) -> bool {
        self.inner
            .read()
            .expect("link set poisoned")
            .contains_key(peer)
    }

    pub fn len(&self) -> usize {
        self.inner.read().expect("link set poisoned").len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn peers(&self) -> Vec<PeerId> {
        let mut peers: Vec<PeerId> = self
            .inner
            .read()
            .expect("link set poisoned")
            .keys()
            .copied()
            .collect();
        peers.sort();
        peers
    }

    pub fn sessions(&self) -> Vec<PeerSession> {
        self.inner
            .read()
            .expect("link set poisoned")
            .values()
            .cloned()
            .collect()
    }
}

impl Default for LinkSet {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_basics() {
        let set = LinkSet::new();
        assert!(set.is_empty());
        let pid = PeerId::generate().unwrap();
        assert!(!set.contains(&pid));
        assert!(set.get(&pid).is_none());
        assert_eq!(set.peers(), Vec::<PeerId>::new());
    }
}
