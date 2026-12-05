//! Tree topology: the frozen `Topology` contract (design-v3 §3).
//!
//! The network is a tree rooted at the hub. Every node keeps a table of
//! `{id, parent}` entries covering the whole tree. `parent` is the *rootward*
//! neighbor of a node. Routing is a pure table walk:
//!
//! * walk the parent chain of `dst` upward;
//! * the first chain element whose parent is us is the next hop (downward);
//! * if the chain exits at the root without meeting us, `dst` is outside our
//!   subtree and the next hop is our own uplink.
//!
//! The hub is the authoritative owner of the table (it merges subtree reports
//! and bumps `Sync.epoch`), while every edge applies the broadcast snapshots.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::core::Error;
use crate::core::PeerId;
use crate::core::Result;

/// One row of the topology table: a node and its rootward parent.
///
/// `children` is derived state for fast subtree pruning.
/// `label` is an optional additive attribute so the hub can address nodes by
/// stable label after a peer-id-changing restart.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopoEntry {
    pub id: PeerId,
    pub parent: Option<PeerId>,
    /// Additive, optional display/routing label propagated in Sync entries.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

/// Topology snapshot broadcast message (design-v3 §4.3).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sync {
    pub epoch: u64,
    pub entries: Vec<TopoEntry>,
}

/// Complete view for a single node, including role info the CLI needs.
#[derive(Clone, Debug)]
pub struct TopologySnapshot {
    pub epoch: u64,
    /// The node that produced this snapshot (`None` = self).
    pub own: PeerId,
    pub root: PeerId,
    /// Rootward neighbor of the snapshot owner; `None` for the root.
    pub uplink: Option<PeerId>,
    pub entries: Vec<TopoEntry>,
}

/// The topology state machine. Pure data + logic; actor supervision lives in
/// [`crate::core::actor`]. All methods are synchronous per the frozen API.
pub struct Topology {
    own: PeerId,
    /// Rootward neighbor; `None` on the hub (root).
    uplink: Option<PeerId>,
    /// Full tree table, keyed by node id (includes ourselves and the root).
    entries: HashMap<PeerId, TopoEntry>,
    children: HashMap<PeerId, Vec<PeerId>>,
    epoch: u64,
}

impl Topology {
    /// Create the authoritative root topology (hub side).
    pub fn new_root(own: PeerId) -> Self {
        Self::seed(own, None)
    }

    /// Create an edge topology that attaches rootward via `uplink`.
    pub fn new_node(own: PeerId, uplink: PeerId) -> Self {
        Self::seed(own, Some(uplink))
    }

    /// Edge topology before the uplink is known (the driver attaches later).
    pub fn new_detached(own: PeerId) -> Self {
        Self::seed(own, None)
    }

    fn seed(own: PeerId, uplink: Option<PeerId>) -> Self {
        let mut topo = Topology {
            own,
            uplink,
            entries: HashMap::new(),
            children: HashMap::new(),
            epoch: 0,
        };
        if uplink.is_none() {
            // The root materializes its own row; edges learn the whole
            // table (including the root row) from Sync broadcasts.
            topo.entries.insert(
                own,
                TopoEntry {
                    id: own,
                    parent: None,
                    label: None,
                },
            );
        }
        topo.rebuild_children();
        topo
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn own_id(&self) -> PeerId {
        self.own
    }

    pub fn uplink(&self) -> Option<PeerId> {
        self.uplink
    }

    pub fn root_id(&self) -> PeerId {
        self.entries
            .iter()
            .find(|(_, e)| e.parent.is_none())
            .map(|(_, e)| e.id)
            .unwrap_or(self.own)
    }

    pub fn set_uplink(&mut self, uplink: Option<PeerId>) {
        self.uplink = uplink;
    }

    /// Monotonic epoch bump. Only the root (hub) authoritatively bumps epochs.
    pub fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }

    /// Next hop toward `dst`.
    ///
    /// * `None` when `dst == own` (local delivery) or when the destination is
    ///   unknown and we are the root (nowhere further to route);
    /// * the id of the direct child on the path when `dst` is in our subtree;
    /// * our uplink when `dst` lies outside our subtree.
    pub fn route_next(&self, dst: PeerId) -> Option<PeerId> {
        if dst == self.own {
            return None;
        }
        let mut cur = dst;
        // Bound the walk by the table size; parent chains longer than the node
        // count would indicate a cycle, which validation should have caught.
        for _ in 0..self.entries.len().saturating_add(1) {
            match self.entries.get(&cur) {
                None => return self.uplink,
                Some(entry) => match entry.parent {
                    Some(p) if p == self.own => return Some(cur),
                    Some(p) if p == cur => return self.uplink, // degenerate, guard
                    Some(p) => cur = p,
                    None => return self.uplink, // walked to the root
                },
            }
        }
        // Cycle safety net: rootward is the only sane answer.
        self.uplink
    }

    /// Whether `dst` is known in the table.
    pub fn knows(&self, dst: PeerId) -> bool {
        dst == self.own || self.entries.contains_key(&dst)
    }

    /// Direct children of `node` (known from the table), sorted by id.
    pub fn children_of(&self, node: PeerId) -> Vec<PeerId> {
        let mut kids = self.children.get(&node).cloned().unwrap_or_default();
        kids.sort();
        kids
    }

    /// Every node whose parent chain passes through `node`, plus `node` itself.
    pub fn subtree_of(&self, node: PeerId) -> Vec<PeerId> {
        let mut out = vec![node];
        let mut i = 0;
        while i < out.len() {
            let cur = out[i];
            for child in self.children_of(cur) {
                if !out.contains(&child) {
                    out.push(child);
                }
            }
            i += 1;
        }
        out
    }

    /// Register a direct child link (used by root and intermediate edges when
    /// a downstream link comes up).
    pub fn link_up_child(&mut self, child: PeerId, label: Option<String>) {
        if child == self.own {
            return;
        }
        self.entries.insert(
            child,
            TopoEntry {
                id: child,
                parent: Some(self.own),
                label: label.or_else(|| self.entries.get(&child).and_then(|e| e.label.clone())),
            },
        );
        self.rebuild_children();
    }

    /// Record the upstream Hello handshake: the hub learned that `own`'s
    /// uplink peer has some role/label (root call-out only).
    pub fn set_entry_label(&mut self, id: PeerId, label: Option<String>) {
        if let Some(e) = self.entries.get_mut(&id) {
            e.label = label;
        }
    }

    /// Prune everything below a child link that went down.
    ///
    /// Returns the pruned ids (including `peer` itself) per the frozen
    /// contract. The actor uses that list to destroy related sessions
    /// (design-v3 §7.6).
    pub fn on_link_down(&mut self, peer: PeerId) -> Vec<PeerId> {
        let pruned = self.subtree_of(peer);
        for id in &pruned {
            self.entries.remove(id);
        }
        self.rebuild_children();
        pruned
    }

    /// Apply a broadcast snapshot (root-authoritative, arrives Flood-ed
    /// downward). Stale epochs are idempotently ignored; regressing or
    /// malformed tables are rejected.
    pub fn apply_sync(&mut self, sync: &Sync) -> Result<()> {
        self.validate_table(&sync.entries)
            .map_err(Error::Topology)?;
        if sync.entries.is_empty() {
            return Err(Error::Topology("empty sync snapshot".into()));
        }
        if sync.epoch < self.epoch {
            // Stale (e.g. reconnect racing an in-flight broadcast): no-op.
            return Ok(());
        }
        self.epoch = sync.epoch;
        self.entries.clear();
        for entry in &sync.entries {
            self.entries.insert(entry.id, entry.clone());
        }
        // Keep our uplink in sync with what the table says.
        if let Some(e) = self.entries.get(&self.own) {
            self.uplink = e.parent;
        }
        self.rebuild_children();
        Ok(())
    }

    /// Hub side: replace the subtree rooted at a direct child with the
    /// entries the child reported upstream.
    ///
    /// Validation: every reported entry must chain (within the report plus
    /// the implicit `child -> hub` anchor) back to the child itself;
    /// anything else is dropped defensively. The child's own row is forced
    /// to `parent = hub` (us).
    ///
    /// Labels: attachment-time Hello labels are the authoritative naming
    /// knowledge — this merge (and the reports feeding it) must never
    /// erase them. A report row without a label keeps whatever label we
    /// already know for that node; without this, an unlabeled seed report
    /// from a freshly attached edge flips our table back and forth with
    /// its own broadcast, producing an endless resync 2-cycle.
    pub fn merge_subtree(&mut self, child: PeerId, entries: &[TopoEntry]) -> Result<()> {
        let old_subtree = self.subtree_of(child);
        // Preserve known labels across the prune below.
        let saved_labels: HashMap<PeerId, Option<String>> = old_subtree
            .iter()
            .map(|id| (*id, self.entries.get(id).and_then(|e| e.label.clone())))
            .collect();
        for id in &old_subtree {
            self.entries.remove(id);
        }
        let keep_label = |id: PeerId, incoming: &Option<String>| -> Option<String> {
            incoming
                .clone()
                .or_else(|| saved_labels.get(&id).cloned().flatten())
        };

        // Report-local parent map for chain validation.
        let mut report: HashMap<PeerId, Option<PeerId>> = HashMap::new();
        for e in entries {
            report.insert(e.id, e.parent);
        }
        let anchor_ok = |id: PeerId, report: &HashMap<PeerId, Option<PeerId>>| -> bool {
            let mut cur = id;
            for _ in 0..=report.len() {
                match report.get(&cur) {
                    Some(Some(p)) => {
                        if *p == child || *p == self.own {
                            return true; // reaches the child (or hub via child row)
                        }
                        cur = *p;
                    }
                    Some(None) => return false, // claims to be root - not accepted from a child
                    None => return cur == child,
                }
            }
            false
        };

        for e in entries {
            if e.id == self.own {
                continue; // never overwrite ourselves
            }
            if !anchor_ok(e.id, &report) {
                // The DIRECT CHILD's own row is forcibly re-anchored to us
                // below regardless of what its self-attestation claimed —
                // a stale `parent = None` from a detached seed can race
                // the first report after the uplink comes up, and re-anchoring
                // is the designed outcome, not a violation. Keep it quiet;
                // genuinely unanchored descendant/root claims are still
                // dropped (defensively) with the diagnostic.
                if e.id != child {
                    tracing::warn!(node = %e.id, "dropping unanchored subtree entry");
                }
                continue;
            }
            let parent = if e.id == child {
                Some(self.own)
            } else {
                e.parent
            };
            self.entries.insert(
                e.id,
                TopoEntry {
                    id: e.id,
                    parent,
                    label: keep_label(e.id, &e.label),
                },
            );
        }
        // The child's own row (self attestation).
        self.entries.insert(
            child,
            TopoEntry {
                id: child,
                parent: Some(self.own),
                label: keep_label(
                    child,
                    &entries
                        .iter()
                        .find(|e| e.id == child)
                        .and_then(|e| e.label.clone()),
                ),
            },
        );
        self.rebuild_children();
        Ok(())
    }

    /// Subtree report an edge sends rootward: every entry whose chain passes
    /// through us, including ourselves (`parent` = our actual uplink peer).
    pub fn subtree_report(&self) -> Vec<TopoEntry> {
        let mut out = Vec::new();
        for id in self.subtree_of(self.own) {
            if id == self.own {
                continue;
            }
            if let Some(e) = self.entries.get(&id) {
                out.push(e.clone());
            }
        }
        if let Some(own_entry) = self.entries.get(&self.own) {
            // The self row reports the CURRENT actual uplink. The table's
            // own row can still carry a stale `parent = None` from the
            // detached seed (or an apply_sync race) even after the uplink
            // is live — a root/None claim for a directly attached child is
            // exactly what the hub must not see (or warn about): the row
            // is re-anchored there anyway. Descendant rows and labels are
            // untouched.
            out.push(TopoEntry {
                id: self.own,
                parent: self.uplink,
                label: own_entry.label.clone(),
            });
        } else if let Some(up) = self.uplink {
            out.push(TopoEntry {
                id: self.own,
                parent: Some(up),
                label: None,
            });
        }
        out
    }

    /// Snapshot for serialization (authoritative broadcast payload).
    pub fn broadcast_payload(&self) -> Sync {
        Sync {
            epoch: self.epoch,
            entries: self.entries.values().cloned().collect(),
        }
    }

    /// Full local snapshot for CLI / operator API.
    pub fn snapshot(&self) -> TopologySnapshot {
        let mut entries: Vec<TopoEntry> = self.entries.values().cloned().collect();
        if !entries.iter().any(|e| e.id == self.own) {
            entries.push(TopoEntry {
                id: self.own,
                parent: self.uplink,
                label: None,
            });
        }
        entries.sort_by_key(|entry| entry.id);
        TopologySnapshot {
            epoch: self.epoch,
            own: self.own,
            root: self.root_id(),
            uplink: self.uplink,
            entries,
        }
    }

    /// Node info lookup.
    pub fn entry(&self, id: PeerId) -> Option<TopoEntry> {
        self.entries.get(&id).cloned()
    }

    /// Track the learned root id (edges learn it from Sync payloads).
    pub fn mark_root_from_sync(&mut self) -> Option<PeerId> {
        self.entries
            .iter()
            .find(|(_, e)| e.parent.is_none())
            .map(|(_, e)| e.id)
    }

    fn validate_table(&self, entries: &[TopoEntry]) -> std::result::Result<(), String> {
        let roots = entries.iter().filter(|e| e.parent.is_none()).count();
        if roots != 1 {
            return Err(format!(
                "topology must have exactly one root, found {roots}"
            ));
        }
        for e in entries {
            if e.parent == Some(e.id) {
                return Err(format!("node {} parents itself", e.id));
            }
        }
        Ok(())
    }

    fn rebuild_children(&mut self) {
        self.children.clear();
        for e in self.entries.values() {
            if let Some(p) = e.parent {
                self.children.entry(p).or_default().push(e.id);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u8) -> PeerId {
        let mut b = [0u8; 32];
        b[0] = n;
        PeerId::from_bytes(b)
    }

    fn entries(pairs: &[(u8, u8, Option<&'static str>)]) -> Vec<TopoEntry> {
        pairs
            .iter()
            .map(|&(id, parent, label)| TopoEntry {
                id: pid(id),
                parent: Some(pid(parent)),
                label: label.map(|s| s.to_string()),
            })
            .collect()
    }

    /// Table where parent 0 means root (parent None).
    fn full_tree(pairs: &[(u8, u8, Option<&'static str>)]) -> Vec<TopoEntry> {
        let mut out = entries(pairs);
        for e in &mut out {
            if e.id == pid(0) {
                e.parent = None;
            }
        }
        out
    }

    #[test]
    fn merge_subtree_never_erases_known_labels() {
        let mut hub = Topology::new_root(pid(0));
        hub.link_up_child(pid(1), Some("edge-with-label".into()));
        // A detached-seed report from the same child carries unlabeled rows:
        // the label must survive (labels live from the Hello at attach time).
        let unlabeled = vec![TopoEntry {
            id: pid(1),
            parent: Some(pid(0)),
            label: None,
        }];
        hub.merge_subtree(pid(1), &unlabeled).unwrap();
        assert_eq!(
            hub.entry(pid(1)).unwrap().label,
            Some("edge-with-label".into()),
            "merge must not erase known labels"
        );

        // Deep rows keep their labels through unlabeled reports as well.
        let deep = vec![
            TopoEntry {
                id: pid(3),
                parent: Some(pid(1)),
                label: Some("deep-labeled".into()),
            },
            TopoEntry {
                id: pid(1),
                parent: Some(pid(0)),
                label: Some("edge-with-label".into()),
            },
        ];
        hub.merge_subtree(pid(1), &deep).unwrap();
        let unlabeled_deep = vec![
            TopoEntry {
                id: pid(3),
                parent: Some(pid(1)),
                label: None,
            },
            TopoEntry {
                id: pid(1),
                parent: Some(pid(0)),
                label: None,
            },
        ];
        hub.merge_subtree(pid(1), &unlabeled_deep).unwrap();
        assert_eq!(
            hub.entry(pid(3)).unwrap().label,
            Some("deep-labeled".into())
        );
        assert_eq!(
            hub.entry(pid(1)).unwrap().label,
            Some("edge-with-label".into())
        );
    }

    #[test]
    fn hub_routes_to_direct_and_deep_children() {
        let mut topo = Topology::new_root(pid(0));
        topo.link_up_child(pid(1), None);
        topo.link_up_child(pid(2), None);
        topo.merge_subtree(pid(1), &entries(&[(1, 0, None), (3, 1, None)]))
            .unwrap();
        // Deep child 3 routes via edge 1.
        assert_eq!(topo.route_next(pid(3)), Some(pid(1)));
        assert_eq!(topo.route_next(pid(1)), Some(pid(1)));

        assert_eq!(topo.route_next(pid(0)), None, "self routes nowhere");
        // Peer 4 unknown on the root: nowhere to go.
        assert_eq!(topo.route_next(pid(4)), None);
    }

    #[test]
    fn two_hop_edges_route_according_to_their_place() {
        // hub=0, edge1=1 (child of 0), edge2=2 (child of 1)
        let sync = Sync {
            epoch: 7,
            entries: full_tree(&[(0, 0, None), (1, 0, None), (2, 1, None)]),
        };

        // edge1
        let mut e1 = Topology::new_node(pid(1), pid(0));
        e1.apply_sync(&sync).unwrap();
        assert_eq!(e1.route_next(pid(0)), Some(pid(0)), "uplink to hub");
        assert_eq!(e1.route_next(pid(2)), Some(pid(2)), "down to edge2");
        assert_eq!(e1.route_next(pid(1)), None, "self");
        assert_eq!(e1.uplink, Some(pid(0)));

        // edge2
        let mut e2 = Topology::new_node(pid(2), pid(1));
        e2.apply_sync(&sync).unwrap();
        assert_eq!(e2.route_next(pid(0)), Some(pid(1)), "rootward via edge1");
        assert_eq!(e2.route_next(pid(1)), Some(pid(1)));
        assert_eq!(e2.route_next(pid(2)), None);
    }

    #[test]
    fn stale_sync_epochs_are_idempotent() {
        let mut topo = Topology::new_root(pid(0));
        let current = Sync {
            epoch: 1,
            entries: full_tree(&[(0, 0, None), (7, 0, None)]),
        };
        topo.apply_sync(&current).unwrap();
        assert!(topo.knows(pid(7)));

        // An older broadcast (no node 7) must be dropped, not applied.
        let stale = Sync {
            epoch: 0,
            entries: full_tree(&[(0, 0, None), (1, 0, None)]),
        };
        topo.apply_sync(&stale).unwrap();
        assert!(topo.knows(pid(7)), "stale snapshot must be ignored");
        assert!(!topo.knows(pid(1)));
        assert_eq!(topo.epoch(), 1);
    }

    #[test]
    fn link_down_prunes_subtree() {
        let mut topo = Topology::new_root(pid(0));
        topo.link_up_child(pid(1), None);
        topo.link_up_child(pid(2), None);
        topo.merge_subtree(
            pid(1),
            &entries(&[(1, 0, None), (3, 1, None), (4, 3, None)]),
        )
        .unwrap();
        assert_eq!(topo.children_of(pid(0)), vec![pid(1), pid(2)]);

        let pruned = topo.on_link_down(pid(1));
        let mut pruned = pruned;
        pruned.sort();
        assert_eq!(pruned, vec![pid(1), pid(3), pid(4)]);
        assert!(topo.knows(pid(2)));
        assert!(!topo.knows(pid(3)));

        // route_next after prune: gone peers become unknown on root.
        assert_eq!(topo.route_next(pid(3)), None);
    }

    #[test]
    fn malformed_tables_are_rejected() {
        let mut topo = Topology::new_root(pid(0));
        let no_root = Sync {
            epoch: 5,
            entries: entries(&[(1, 0, None)]),
        };
        assert!(topo.apply_sync(&no_root).is_err(), "missing root");
        let two_roots = Sync {
            epoch: 5,
            entries: entries(&[(0, 0, None), (1, 1, None)]),
        };
        assert!(topo.apply_sync(&two_roots).is_err(), "self-parent rejected");
    }

    #[test]
    fn subtree_report_matches_place_in_tree() {
        let mut hub = Topology::new_root(pid(0));
        hub.merge_subtree(pid(1), &entries(&[(1, 0, Some("e1")), (2, 1, Some("e2"))]))
            .unwrap();
        let sync = hub.broadcast_payload();
        assert_eq!(sync.entries.len(), 3);

        let mut e2 = Topology::new_node(pid(2), pid(1));
        e2.apply_sync(&sync).unwrap();
        e2.link_up_child(pid(5), Some("e5".into()));

        // The report edges send rootward: subtree strictly below self, plus
        // the self row with `parent` = the actual uplink peer (edge1).
        let report = e2.subtree_report();
        let ids: Vec<PeerId> = report.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![pid(5), pid(2)]);
        assert_eq!(report[1].parent, Some(pid(1)));

        // Hub merges this report arriving on the edge1 link.
        hub.merge_subtree(pid(1), &report).unwrap();
        assert!(hub.knows(pid(5)));
        assert!(hub.knows(pid(2)));
        assert_eq!(hub.route_next(pid(5)), Some(pid(1)));
        assert_eq!(hub.entry(pid(5)).unwrap().label, Some("e5".into()));

        // And prune when edge1 dies.
        let pruned = hub.on_link_down(pid(1));
        assert!(!hub.knows(pid(5)));
        assert!(pruned.contains(&pid(5)));
    }

    /// Regression (real-log defect): an edge seeded detached keeps its own
    /// table row at `parent = None`; when a labelled child attached FIRST
    /// and the uplink materialized later, `subtree_report` reported that
    /// stale row and claimed root — the hub then logged `dropping
    /// unanchored subtree entry` for a DIRECT child it re-anchors anyway.
    ///
    /// Proves: the report's self row uses the CURRENT uplink (never a
    /// root/None claim), descendants stay anchored with their labels, the
    /// hub-side merge is quiet (no unanchored-entry warning), no state
    /// oscillates across repeated merges, and routing stays intact.
    #[test]
    fn detached_seed_report_anchors_the_self_row_to_the_live_uplink() {
        let own = pid(10);
        let hub = pid(11);
        let deep = pid(12);

        // The race order from the logs: detached first, child attaches
        // (labelled), and only then does the uplink materialize.
        let mut topo = Topology::new_detached(own);
        topo.link_up_child(deep, Some("edge@deep".into()));
        topo.set_uplink(Some(hub));
        // Defect precondition: the seeded self row still says parent=None
        // even though the uplink is live.
        assert_eq!(topo.entry(own).unwrap().parent, None);
        assert_eq!(topo.uplink(), Some(hub));

        let report = topo.subtree_report();
        // The SELF row reports the CURRENT uplink — no root/None claim.
        let self_row = report
            .iter()
            .find(|e| e.id == own)
            .expect("the report includes the self row");
        assert_eq!(
            self_row.parent,
            Some(hub),
            "the self row must use the live uplink, not the stale table row"
        );
        // Descendants stay anchored, labels survive.
        let deep_row = report
            .iter()
            .find(|e| e.id == deep)
            .expect("the descendant row is reported");
        assert_eq!(deep_row.parent, Some(own));
        assert_eq!(deep_row.label.as_deref(), Some("edge@deep"));

        // Hub side: merging the report must be quiet — no `dropping
        // unanchored subtree entry` for the re-anchored direct child.
        let mut hub_topo = Topology::new_root(hub);
        let sink: std::sync::Arc<std::sync::Mutex<Vec<u8>>> = Default::default();
        {
            #[derive(Clone)]
            struct SinkWriter(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
            impl std::io::Write for SinkWriter {
                fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                    self.0.lock().unwrap().extend_from_slice(buf);
                    Ok(buf.len())
                }
                fn flush(&mut self) -> std::io::Result<()> {
                    Ok(())
                }
            }
            impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SinkWriter {
                type Writer = SinkWriter;
                fn make_writer(&self) -> Self::Writer {
                    self.clone()
                }
            }

            let captured = sink.clone();
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_writer(SinkWriter(captured))
                .finish();
            tracing::subscriber::with_default(subscriber, || {
                hub_topo
                    .merge_subtree(own, &report)
                    .expect("the detached-seed report must merge cleanly");
            });
        }
        let logged = String::from_utf8_lossy(&sink.lock().unwrap()).to_string();
        assert!(
            !logged.contains("dropping unanchored"),
            "the re-anchored direct child must not trigger the unanchored-entry warning: {logged}"
        );

        // Forced anchors landed with labels intact.
        assert_eq!(hub_topo.entry(own).unwrap().parent, Some(hub));
        assert_eq!(
            hub_topo.entry(deep).unwrap().parent,
            Some(own),
            "the descendant chains through the re-anchored child"
        );
        assert_eq!(
            hub_topo.entry(deep).unwrap().label.as_deref(),
            Some("edge@deep"),
            "labels survive the quiet re-anchor"
        );

        // Stability: re-merging the same (stable) report must not
        // oscillate any row, parent or label.
        let before = {
            let mut v: Vec<TopoEntry> = hub_topo.entries.values().cloned().collect();
            v.sort_by_key(|e| e.id);
            v
        };
        hub_topo.merge_subtree(own, &report).unwrap();
        let after = {
            let mut v: Vec<TopoEntry> = hub_topo.entries.values().cloned().collect();
            v.sort_by_key(|e| e.id);
            v
        };
        assert_eq!(
            before, after,
            "repeated merges of the stable report must not oscillate state"
        );

        // Routing semantics untouched: the hub still reaches the descendant
        // through the re-anchored child.
        assert_eq!(hub_topo.route_next(deep), Some(own));
    }
}
