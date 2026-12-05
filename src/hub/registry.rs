//! Edge registry and JSONL events (design-v3 §5: `edge.online` etc.).
//!
//! Numbers are assigned on first sight and stay stable for an edge id's
//! lifetime; labels arrive via the transport Hello and ride Sync entries;
//! online state tracks the authoritative topology snapshot.

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use serde::Serialize;

use crate::core::{Error, PeerId, Result};
use crate::hub::state::HubRuntime;
use crate::wire::session::PeerInfo;

/// Registry row for one known edge (hub-side bookkeeping).
#[derive(Clone, Debug)]
pub struct NodeRecord {
    pub num: u32,
    pub id: PeerId,
    pub label: Option<String>,
    pub note: String,
    pub online: bool,
    pub first_seen: Instant,
}

/// Events surfaced to the JSONL control plane (design-v3 §5).
#[derive(Clone, Debug, Serialize)]
#[serde(tag = "event", content = "data")]
pub enum HubEvent {
    #[serde(rename = "edge.online")]
    NodeOnline {
        edge: u32,
        id: String,
        label: Option<String>,
    },
    #[serde(rename = "edge.offline")]
    NodeOffline { edge: u32, id: String },
    #[serde(rename = "topology")]
    Topology { epoch: u64 },
    #[serde(rename = "tunnel.ready")]
    TunnelReady {
        tunnel_id: String,
        kind: &'static str,
        detail: String,
    },
    #[serde(rename = "tunnel.closed")]
    TunnelClosed { tunnel_id: String, reason: String },
}

impl HubEvent {
    pub fn name(&self) -> &'static str {
        match self {
            HubEvent::NodeOnline { .. } => "edge.online",
            HubEvent::NodeOffline { .. } => "edge.offline",
            HubEvent::Topology { .. } => "topology",
            HubEvent::TunnelReady { .. } => "tunnel.ready",
            HubEvent::TunnelClosed { .. } => "tunnel.closed",
        }
    }
}

impl HubRuntime {
    // --- node registry ------------------------------------------------------

    /// Register/refresh a directly attached child and re-arm tunnels that
    /// were waiting for its label (reconnect recovery).
    ///
    /// Transition-gated for dedupe: if the topology-driven sync already
    /// announced and armed this node (deep nodes come alive that way; the
    /// sync also runs for direct attaches before `ops.on_link_up`), the
    /// direct path becomes a no-op so no duplicate events/rearms fire.
    pub async fn mark_online(&self, peer: PeerInfo) {
        let (rec, transitioned) = {
            let mut nodes = self.inner.nodes.lock().await;
            match nodes.get_mut(&peer.peer_id) {
                Some(rec) => {
                    let was_online = rec.online;
                    rec.online = true;
                    if rec.label.is_none() {
                        rec.label = peer.label.clone();
                    }
                    (rec.clone(), !was_online)
                }
                None => {
                    let num = self.inner.next_num.fetch_add(1, Ordering::Relaxed) as u32;
                    let rec = NodeRecord {
                        num,
                        id: peer.peer_id,
                        label: peer.label.clone(),
                        note: String::new(),
                        online: true,
                        first_seen: Instant::now(),
                    };
                    nodes.insert(peer.peer_id, rec.clone());
                    (rec, true)
                }
            }
        };
        if !transitioned {
            // The topology sync path already emitted the online transition
            // and scheduled the rearm: a duplicate here would double-announce
            // and could race the reservation.
            return;
        }
        tracing::info!(node = rec.num, peer = %rec.id, label = ?rec.label, "node online");
        let _ = self.inner.events.send(HubEvent::NodeOnline {
            edge: rec.num,
            id: rec.id.hex(),
            label: rec.label.clone(),
        });
        self.rearm_tunnels(&rec).await;
    }

    /// Mark pruned ids offline and flip their tunnels into recovery.
    ///
    /// Takes the `nodes` and `tunnels` locks strictly one at a time (never
    /// nested). The hub-registry lock convention is **nodes before
    /// tunnels** wherever both are needed (see `commit_rearm`); keeping
    /// this path unnested preserves that convention.
    ///
    /// Transition-gated per id: records already offline (the topology sync
    /// handled the prune first, or a duplicate direct prune) are skipped,
    /// suppressing duplicate offline events and tunnel flips.
    pub async fn mark_offline(&self, pruned: &[PeerId]) {
        let downs: Vec<(u32, PeerId, Option<String>)> = {
            let mut nodes = self.inner.nodes.lock().await;
            pruned
                .iter()
                .filter_map(|id| {
                    nodes.get_mut(id).and_then(|rec| {
                        if !rec.online {
                            return None; // already offline: no duplicate transition
                        }
                        rec.online = false;
                        Some((rec.num, rec.id, rec.label.clone()))
                    })
                })
                .collect()
        };
        let mut tunnels = self.inner.tunnels.lock().await;
        for t in tunnels.iter_mut() {
            if t.recovering {
                continue;
            }
            let hit = downs.iter().any(|(num, _id, label)| {
                (t.node != 0 && t.node == *num)
                    || (t.node_label.is_some() && label.is_some() && t.node_label == *label)
            });
            if hit {
                t.recovering = true;
            }
        }
        drop(tunnels);
        for (num, id, _) in downs {
            tracing::info!(node = num, peer = %id, "node offline");
            let _ = self.inner.events.send(HubEvent::NodeOffline {
                edge: num,
                id: id.hex(),
            });
        }
    }

    /// Fold the authoritative snapshot into the registry as *transitions*.
    ///
    /// Deep nodes arrive and leave only through Sync (their link lives on an
    /// intermediate edge), so this pass is the sole place that observes
    /// them. Missing live nodes go through the real [`mark_offline`] path
    /// (truthful events, `recovering` tunnels); new or returning nodes —
    /// including PeerId-changing restarts — emit `edge.online` and schedule
    /// a rearm for label-matching tunnels as **supervised async work**
    /// (never awaited here: this runs inside the dispatch loop that must
    /// stay free to process the rearm's own OpenAck). Dedupe: nodes that
    /// are already online/offline produce no second transition; direct
    /// link events converge on the same gating in `mark_online`/`
    /// `mark_offline`.
    pub async fn sync_registry_from_topology(&self) {
        let Ok(snap) = self.inner.driver.topo().snapshot().await else {
            return;
        };
        let own = self.inner.driver.own_id();
        let came_online: Vec<NodeRecord>;
        let went_offline: Vec<PeerId>;
        {
            let mut nodes = self.inner.nodes.lock().await;
            let mut online_hits: Vec<NodeRecord> = Vec::new();
            for entry in &snap.entries {
                if entry.id == own {
                    continue;
                }
                match nodes.get_mut(&entry.id) {
                    Some(rec) => {
                        if entry.label.is_some() {
                            rec.label = entry.label.clone();
                        }
                        if !rec.online {
                            rec.online = true;
                            online_hits.push(rec.clone());
                        }
                    }
                    None => {
                        let rec = NodeRecord {
                            num: self.inner.next_num.fetch_add(1, Ordering::Relaxed) as u32,
                            id: entry.id,
                            label: entry.label.clone(),
                            note: String::new(),
                            online: true,
                            first_seen: Instant::now(),
                        };
                        nodes.insert(entry.id, rec.clone());
                        online_hits.push(rec);
                    }
                }
            }
            came_online = online_hits;
            // Records currently online that the snapshot dropped are handed
            // to the real offline path; the flags themselves are flipped
            // there so the dedupe in mark_offline stays the single point of
            // truth (and second passes see already-offline records).
            went_offline = nodes
                .values()
                .filter(|rec| rec.id != own && rec.online)
                .filter(|rec| !snap.entries.iter().any(|e| e.id == rec.id))
                .map(|rec| rec.id)
                .collect();
        } // registry lock released

        // Phase 2: offline transitions through the REAL path (events +
        // tunnel recovery flips). No locks are held across this.
        if !went_offline.is_empty() {
            self.mark_offline(&went_offline).await;
        }

        // Phase 3: online transitions — events, then the rearm as
        // supervised async work with the existing reservation/dedupe and
        // commit/rollback rules. Awaiting the rearm here would deadlock:
        // this pass runs on the control dispatch loop that must drain the
        // OpenAck the rearm itself produces.
        for rec in came_online {
            tracing::info!(node = rec.num, peer = %rec.id, label = ?rec.label, "node online");
            let _ = self.inner.events.send(HubEvent::NodeOnline {
                edge: rec.num,
                id: rec.id.hex(),
                label: rec.label.clone(),
            });
            let rearm_rt = self.clone();
            tokio::spawn(async move {
                rearm_rt.rearm_tunnels(&rec).await;
            });
        }
        let _ = self
            .inner
            .events
            .send(HubEvent::Topology { epoch: snap.epoch });
    }

    /// Resolve an operator selector: edge number, peer id hex, or label.
    pub async fn resolve_node_by_str(&self, selector: &str) -> Result<NodeRecord> {
        let nodes = self.inner.nodes.lock().await;
        let trimmed = selector.trim().to_string();
        if let Ok(num) = trimmed.parse::<u32>() {
            if num == 0 {
                return Err(Error::NodeGone("0 is the hub itself".into()));
            }
            let rec = nodes
                .values()
                .find(|r| r.num == num && r.online)
                .ok_or_else(|| Error::NodeGone(format!("edge {num} is offline or unknown")))?;
            return Ok(rec.clone());
        }
        if let Ok(id) = trimmed.parse::<PeerId>() {
            let rec = nodes
                .get(&id)
                .filter(|r| r.online)
                .ok_or_else(|| Error::NodeGone(format!("edge {selector} is offline or unknown")))?;
            return Ok(rec.clone());
        }
        let rec = nodes
            .values()
            .find(|r| r.online && r.label.as_deref() == Some(trimmed.as_str()))
            .ok_or_else(|| Error::NodeGone(format!("no online edge labeled {selector}")))?;
        Ok(rec.clone())
    }

    /// Resolve the edge a tunnel is pinned to: label first (rebind after
    /// restarts), then by number.
    pub(crate) async fn resolve_tunnel_node(
        &self,
        label: &Option<String>,
        num: u32,
    ) -> Result<NodeRecord> {
        let nodes = self.inner.nodes.lock().await;
        if let Some(label) = label {
            if let Some(rec) = nodes
                .values()
                .find(|r| r.online && r.label.as_deref() == Some(label.as_str()))
            {
                return Ok(rec.clone());
            }
        }
        if num != 0 {
            if let Some(rec) = nodes.values().find(|r| r.num == num && r.online) {
                return Ok(rec.clone());
            }
        }
        Err(Error::NodeGone(format!(
            "tunnel edge is offline (label {label:?}, number {num})"
        )))
    }

    pub async fn node_records(&self) -> Vec<NodeRecord> {
        let mut v: Vec<NodeRecord> = self.inner.nodes.lock().await.values().cloned().collect();
        v.sort_by_key(|r| r.num);
        v
    }

    pub async fn set_note(&self, id: PeerId, note: &str) {
        if let Some(rec) = self.inner.nodes.lock().await.get_mut(&id) {
            rec.note = note.to_string();
        }
    }

    // --- operator context ---------------------------------------------------

    pub async fn set_current(&self, rec: Option<NodeRecord>) {
        *self.inner.current.lock().await = rec;
    }

    pub async fn current(&self) -> Option<NodeRecord> {
        self.inner.current.lock().await.clone()
    }

    /// `wait [count] [timeout]`: block until `count` nodes are online.
    pub async fn wait_nodes(&self, count: usize, timeout: Duration) -> Result<Vec<NodeRecord>> {
        let deadline = Instant::now() + timeout;
        let mut events = self.events();
        loop {
            let online: Vec<NodeRecord> = self
                .node_records()
                .await
                .into_iter()
                .filter(|r| r.online)
                .collect();
            if online.len() >= count {
                return Ok(online);
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(Error::Timeout(timeout));
            }
            let _ = tokio::time::timeout(deadline - now, events.recv()).await;
        }
    }

    /// Topology view for the control plane.
    pub async fn topology_view(&self) -> serde_json::Value {
        let snap = match self.inner.driver.topo().snapshot().await {
            Ok(s) => s,
            Err(_) => {
                return serde_json::json!({
                    "epoch": 0,
                    "root": self.inner.driver.own_id().hex(),
                    "entries": [],
                });
            }
        };
        let nodes = self.node_records().await;
        let num_of = |id: PeerId| -> u32 {
            nodes
                .iter()
                .find(|r| r.id == id)
                .map(|r| r.num)
                .unwrap_or(0)
        };
        let mut rows = vec![serde_json::json!({
            "number": 0,
            "id": self.inner.driver.own_id().hex(),
            "parent": serde_json::Value::Null,
            "label": "hub",
            "description": "",
            "direct": true,
            "role": "hub",
        })];
        for e in &snap.entries {
            if e.id == self.inner.driver.own_id() {
                continue;
            }
            let rec = nodes.iter().find(|r| r.id == e.id);
            rows.push(serde_json::json!({
                "number": rec.map(|r| r.num).unwrap_or(0),
                "id": e.id.hex(),
                "parent": e.parent.map(&num_of),
                "label": rec.and_then(|r| r.label.clone()),
                "description": rec.map(|r| r.note.clone()).unwrap_or_default(),
                "direct": e.parent == Some(self.inner.driver.own_id()),
                "role": "edge",
            }));
        }
        serde_json::json!({
            "epoch": snap.epoch,
            "root": self.inner.driver.own_id().hex(),
            "entries": rows,
        })
    }
}

#[cfg(test)]
mod transition_tests {
    use super::*;
    use crate::core::SessId;
    use crate::hub::testkit;
    use crate::hub::tunnels::{TunnelDetail, TunnelInfo};
    use crate::wire::ctrl::{ControlMsg, Dest, Envelope, OpenAck, StreamKind};

    /// Topology-driven transitions for DEEP nodes: they arrive and leave
    /// only through authoritative Sync (no direct hub link ever fires),
    /// so the fold must perform the offline→online and online→offline
    /// work itself. A vanished node goes offline via the real
    /// `mark_offline` path (truthful events + `recovering` tunnel); a
    /// returning node — fresh PeerId, same stable label — is announced
    /// and its label-matching tunnel is re-armed by supervised async work.
    /// Repeated folds are idempotent (no duplicate transitions).
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn topology_sync_drives_deep_node_transitions_and_rearm() {
        let link = testkit::boot_with_executor("edge@deep").await;
        let rt = link.rt.clone();
        let deep_id = link.record.id;
        let deep_label = link.record.label.clone().expect("labelled edge");

        // Minimal executor for the rearm's Listen open (the same shape the
        // tunnels tests use): ack + data stream, no flow needed.
        {
            let session = link.session.clone();
            let inc_rx = link.inc_rx;
            tokio::spawn(async move {
                let mut inc_rx = inc_rx;
                while let Some(inc) = inc_rx.recv().await {
                    if let ControlMsg::Open(open) = inc.env.msg {
                        if open.kind != StreamKind::Listen {
                            continue;
                        }
                        let _data = session
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens listener stream");
                        let _ = session
                            .send_env(Envelope {
                                dst: Dest::Near,
                                req: open.req,
                                msg: ControlMsg::OpenAck(OpenAck {
                                    req: open.req,
                                    stream_id: open.req,
                                    ok: true,
                                    error: None,
                                }),
                            })
                            .await;
                    }
                }
            });
        }

        // A live remote-forward tunnel pinned to the deep label.
        let old_sid = SessId(0xE77E7);
        let t = TunnelInfo {
            id: "t9".into(),
            kind: "forward_remote",
            node: link.record.num,
            node_label: Some(deep_label.clone()),
            detail: TunnelDetail::Remote {
                r_bind: "0.0.0.0:9310".into(),
                l_back: "127.0.0.1:18081".into(),
                sid: old_sid,
            },
            recovering: false,
            rearming: false,
            since: Instant::now(),
        };
        rt.inner.tunnels.lock().await.push(t);

        let mut events = rt.events();

        // The deep node vanishes from the authoritative table (the
        // intermediate edge pruned it): pure topo state + the registry fold
        // that observes it.
        rt.driver()
            .topo()
            .link_down(deep_id)
            .await
            .expect("topo prune");
        rt.sync_registry_from_topology().await;

        // Offline transition: record flipped, tunnel recovering, event
        // emitted via the REAL offline path.
        let rec = rt
            .node_records()
            .await
            .into_iter()
            .find(|r| r.id == deep_id)
            .expect("registry keeps offline rows");
        assert!(!rec.online, "missing node flips offline");
        let mut offline_events = 0;
        while let Ok(ev) = events.try_recv() {
            if ev.name() == "edge.offline" {
                offline_events += 1;
            }
        }
        assert_eq!(offline_events, 1, "exactly one offline transition");
        let row = rt
            .tunnels()
            .await
            .into_iter()
            .find(|t| t.id == "t9")
            .unwrap();
        assert!(
            row.recovering,
            "tunnel enters recovery with the vanishing node"
        );
        assert!(!row.rearming, "a vanish schedules no rearm");

        // Idempotence: fold again, nothing re-emits.
        rt.sync_registry_from_topology().await;
        let mut reoffline = 0;
        while let Ok(ev) = events.try_recv() {
            if ev.name() == "edge.offline" {
                reoffline += 1;
            }
        }
        assert_eq!(
            reoffline, 0,
            "no duplicate offline transition for an already-offline node"
        );

        // The deep node RETURNS (fresh PeerId in the wild, simulated here
        // by re-registering the same id — the fold logic keys off the
        // online/offline state diff, which is exactly what changes on a
        // restart): fold must announce it and the supervised rearm must
        // rebind the tunnel with a fresh sid.
        rt.driver()
            .topo()
            .link_up_child(deep_id, Some(deep_label))
            .await
            .expect("deep child back");
        rt.sync_registry_from_topology().await;

        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let row = rt
                .tunnels()
                .await
                .into_iter()
                .find(|t| t.id == "t9")
                .unwrap();
            if !row.recovering && !row.rearming {
                let TunnelDetail::Remote { sid, .. } = &row.detail else {
                    panic!("t9 must stay a remote-forward tunnel");
                };
                assert_ne!(*sid, old_sid, "rearm swapped in a fresh sid");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "supervised rearm never rebound the tunnel to the returning deep node"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let mut returning_online = 0;
        let mut late_offline = 0;
        while let Ok(ev) = events.try_recv() {
            match ev.name() {
                "edge.online" => returning_online += 1,
                "edge.offline" => late_offline += 1,
                _ => {}
            }
        }
        assert_eq!(
            returning_online, 1,
            "returning deep node announced exactly once"
        );
        assert_eq!(late_offline, 0, "no offline events in the return pass");
    }
}
