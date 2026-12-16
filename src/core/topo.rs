use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::core::Error;
use crate::core::PeerId;
use crate::core::Result;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TopoEntry {
    pub id: PeerId,
    pub parent: Option<PeerId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub label: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sync {
    pub epoch: u64,
    pub entries: Vec<TopoEntry>,
}

#[derive(Clone, Debug)]
pub struct TopologySnapshot {
    pub epoch: u64,
    pub own: PeerId,
    pub root: PeerId,
    pub uplink: Option<PeerId>,
    pub entries: Vec<TopoEntry>,
}

pub struct Topology {
    own: PeerId,
    uplink: Option<PeerId>,
    entries: HashMap<PeerId, TopoEntry>,
    children: HashMap<PeerId, Vec<PeerId>>,
    epoch: u64,
}

impl Topology {
    pub fn new_root(own: PeerId) -> Self {
        Self::seed(own, None)
    }

    pub fn new_node(own: PeerId, uplink: PeerId) -> Self {
        Self::seed(own, Some(uplink))
    }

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

    pub fn bump_epoch(&mut self) -> u64 {
        self.epoch = self.epoch.saturating_add(1);
        self.epoch
    }

    pub fn route_next(&self, dst: PeerId) -> Option<PeerId> {
        if dst == self.own {
            return None;
        }
        let mut cur = dst;
        for _ in 0..self.entries.len().saturating_add(1) {
            match self.entries.get(&cur) {
                None => return self.uplink,
                Some(entry) => match entry.parent {
                    Some(p) if p == self.own => return Some(cur),
                    Some(p) if p == cur => return self.uplink,
                    Some(p) => cur = p,
                    None => return self.uplink,
                },
            }
        }
        self.uplink
    }

    pub fn knows(&self, dst: PeerId) -> bool {
        dst == self.own || self.entries.contains_key(&dst)
    }

    pub fn children_of(&self, node: PeerId) -> Vec<PeerId> {
        let mut kids = self.children.get(&node).cloned().unwrap_or_default();
        kids.sort();
        kids
    }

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

    pub fn set_entry_label(&mut self, id: PeerId, label: Option<String>) {
        if let Some(e) = self.entries.get_mut(&id) {
            e.label = label;
        }
    }

    pub fn on_link_down(&mut self, peer: PeerId) -> Vec<PeerId> {
        let pruned = self.subtree_of(peer);
        for id in &pruned {
            self.entries.remove(id);
        }
        self.rebuild_children();
        pruned
    }

    pub fn apply_sync(&mut self, sync: &Sync) -> Result<()> {
        self.validate_table(&sync.entries)
            .map_err(Error::Topology)?;
        if sync.entries.is_empty() {
            return Err(Error::Topology("empty sync snapshot".into()));
        }
        if sync.epoch < self.epoch {
            return Ok(());
        }
        self.epoch = sync.epoch;
        self.entries.clear();
        for entry in &sync.entries {
            self.entries.insert(entry.id, entry.clone());
        }
        if let Some(e) = self.entries.get(&self.own) {
            self.uplink = e.parent;
        }
        self.rebuild_children();
        Ok(())
    }

    pub fn merge_subtree(&mut self, child: PeerId, entries: &[TopoEntry]) -> Result<()> {
        let old_subtree = self.subtree_of(child);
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
                            return true;
                        }
                        cur = *p;
                    }
                    Some(None) => return false,
                    None => return cur == child,
                }
            }
            false
        };

        for e in entries {
            if e.id == self.own {
                continue;
            }
            if !anchor_ok(e.id, &report) {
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

    pub fn broadcast_payload(&self) -> Sync {
        Sync {
            epoch: self.epoch,
            entries: self.entries.values().cloned().collect(),
        }
    }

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

    pub fn entry(&self, id: PeerId) -> Option<TopoEntry> {
        self.entries.get(&id).cloned()
    }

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
        assert_eq!(topo.route_next(pid(3)), Some(pid(1)));
        assert_eq!(topo.route_next(pid(1)), Some(pid(1)));

        assert_eq!(topo.route_next(pid(0)), None, "self routes nowhere");
        assert_eq!(topo.route_next(pid(4)), None);
    }

    #[test]
    fn two_hop_edges_route_according_to_their_place() {
        let sync = Sync {
            epoch: 7,
            entries: full_tree(&[(0, 0, None), (1, 0, None), (2, 1, None)]),
        };

        let mut e1 = Topology::new_node(pid(1), pid(0));
        e1.apply_sync(&sync).unwrap();
        assert_eq!(e1.route_next(pid(0)), Some(pid(0)), "uplink to hub");
        assert_eq!(e1.route_next(pid(2)), Some(pid(2)), "down to edge2");
        assert_eq!(e1.route_next(pid(1)), None, "self");
        assert_eq!(e1.uplink, Some(pid(0)));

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

        let report = e2.subtree_report();
        let ids: Vec<PeerId> = report.iter().map(|e| e.id).collect();
        assert_eq!(ids, vec![pid(5), pid(2)]);
        assert_eq!(report[1].parent, Some(pid(1)));

        hub.merge_subtree(pid(1), &report).unwrap();
        assert!(hub.knows(pid(5)));
        assert!(hub.knows(pid(2)));
        assert_eq!(hub.route_next(pid(5)), Some(pid(1)));
        assert_eq!(hub.entry(pid(5)).unwrap().label, Some("e5".into()));

        let pruned = hub.on_link_down(pid(1));
        assert!(!hub.knows(pid(5)));
        assert!(pruned.contains(&pid(5)));
    }

    #[test]
    fn detached_seed_report_anchors_the_self_row_to_the_live_uplink() {
        let own = pid(10);
        let hub = pid(11);
        let deep = pid(12);

        let mut topo = Topology::new_detached(own);
        topo.link_up_child(deep, Some("edge@deep".into()));
        topo.set_uplink(Some(hub));
        assert_eq!(topo.entry(own).unwrap().parent, None);
        assert_eq!(topo.uplink(), Some(hub));

        let report = topo.subtree_report();
        let self_row = report
            .iter()
            .find(|e| e.id == own)
            .expect("the report includes the self row");
        assert_eq!(
            self_row.parent,
            Some(hub),
            "the self row must use the live uplink, not the stale table row"
        );
        let deep_row = report
            .iter()
            .find(|e| e.id == deep)
            .expect("the descendant row is reported");
        assert_eq!(deep_row.parent, Some(own));
        assert_eq!(deep_row.label.as_deref(), Some("edge@deep"));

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

        assert_eq!(hub_topo.route_next(deep), Some(own));
    }
}
