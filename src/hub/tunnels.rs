//! Tunnel registry and recovery.
//!
//! Tunnels are operator-visible sessions: SOCKS5 listeners, `forward
//! local`, `forward remote` (bound on an edge), extra `bind` link
//! listeners. Recovery: a remote-forward tunnel flips to `recovering` when
//! its node subtree is pruned and re-arms when a node returns carrying a
//! matching stable label (design §7.6).

use std::net::SocketAddr;
use std::sync::atomic::Ordering;
use std::time::Instant;

use serde::Serialize;

use crate::core::{CancelToken, Error, Result, SessId};
use crate::hub::registry::{HubEvent, NodeRecord};
use crate::hub::state::HubRuntime;
use crate::wire::ctrl::StreamKind;

/// One operator-visible tunnel.
#[derive(Clone, Debug, Serialize)]
pub struct TunnelInfo {
    pub id: String,
    pub kind: &'static str,
    pub node: u32,
    pub node_label: Option<String>,
    #[serde(skip)]
    pub detail: TunnelDetail,
    pub recovering: bool,
    /// Reservation for an in-flight re-arm: set under the registry mutex
    /// while `open_target` runs without the lock held, so concurrent
    /// rearms cannot duplicate listeners and a commit can detect that the
    /// row disappeared or changed underneath.
    #[serde(skip)]
    pub(crate) rearming: bool,
    #[serde(skip)]
    pub since: Instant,
}

#[derive(Clone, Debug)]
pub enum TunnelDetail {
    Socks {
        listen: SocketAddr,
    },
    Local {
        l_listen: SocketAddr,
        r_target: String,
    },
    Remote {
        r_bind: String,
        l_back: String,
        sid: SessId,
    },
    Bind {
        listen: SocketAddr,
    },
}

impl TunnelInfo {
    pub fn describe(&self) -> String {
        match &self.detail {
            TunnelDetail::Socks { listen } => format!("socks5 {listen}"),
            TunnelDetail::Local { l_listen, r_target } => {
                format!("listen {l_listen} -> {r_target}")
            }
            TunnelDetail::Remote { r_bind, l_back, .. } => {
                format!("remote bind {r_bind} -> {l_back}")
            }
            TunnelDetail::Bind { listen } => format!("extra link listener {listen}"),
        }
    }
}

/// Eligible re-arm work snapped from the registry under a short lock.
struct RearmJob {
    tunnel_id: String,
    r_bind: String,
    l_back: String,
}

enum Commit {
    /// The row still exists and is still eligible: commit the fresh sid.
    Committed,
    /// The row vanished or changed state under the re-arm: the freshly
    /// opened session must be closed remotely so it is not orphaned.
    Rollback(SessId),
}

impl HubRuntime {
    // --- tunnels ------------------------------------------------------------

    pub(crate) async fn new_tunnel(
        &self,
        kind: &'static str,
        detail: TunnelDetail,
        node: Option<&NodeRecord>,
    ) -> TunnelInfo {
        let id = format!(
            "t{}",
            self.inner.next_tunnel.fetch_add(1, Ordering::Relaxed)
        );
        let t = TunnelInfo {
            id: id.clone(),
            kind,
            node: node.map(|n| n.num).unwrap_or(0),
            node_label: node.and_then(|n| n.label.clone()),
            detail,
            recovering: false,
            rearming: false,
            since: Instant::now(),
        };
        self.inner.tunnels.lock().await.push(t.clone());
        let _ = self.inner.events.send(HubEvent::TunnelReady {
            tunnel_id: t.id.clone(),
            kind: t.kind,
            detail: t.describe(),
        });
        t
    }

    pub async fn tunnels(&self) -> Vec<TunnelInfo> {
        self.inner.tunnels.lock().await.clone()
    }

    pub async fn close_tunnel(&self, id: &str) -> Result<()> {
        let t = {
            let mut tunnels = self.inner.tunnels.lock().await;
            let pos = tunnels
                .iter()
                .position(|t| t.id == id)
                .ok_or_else(|| Error::NodeGone(format!("no tunnel {id}")))?;
            tunnels.remove(pos)
        };
        if let Some(token) = self.inner.listeners.lock().await.remove(id) {
            token.cancel("tunnel close");
        }
        if let TunnelDetail::Remote { sid, .. } = &t.detail {
            if let Ok(node) = self.resolve_tunnel_node(&t.node_label, t.node).await {
                let _ = self
                    .inner
                    .driver
                    .close_session_to(node.id, *sid, "tunnel close")
                    .await;
            }
        }
        let _ = self.inner.events.send(HubEvent::TunnelClosed {
            tunnel_id: id.to_string(),
            reason: "closed by operator".into(),
        });
        Ok(())
    }

    /// Commit decision + any mutation happen under a *short* double lock —
    /// registry convention: **nodes before tunnels** (the mark_* paths take
    /// at most one lock at a time, so this nesting cannot invert). Both
    /// guards are released before the rollback `close_session_to`, which
    /// awaits on the network.
    ///
    /// Eligibility is re-derived from CURRENT registry state: the node the
    /// re-arm targeted must still exist and be **online** (the `NodeRecord`
    /// argument was cloned at trigger time and may be stale), and the tunnel
    /// row must still be a reserved, recovering remote-forward. Anything
    /// else refuses the commit, clears only the in-flight reservation, and
    /// leaves the tunnel eligible for a future recovery — notably a
    /// `mark_offline` racing the open must not produce a "recovered"
    /// tunnel pinned to a dead node; instead the rollback caller closes
    /// the just-opened session.
    async fn commit_rearm(&self, job: &RearmJob, node: &NodeRecord, sid: SessId) -> Commit {
        let nodes = self.inner.nodes.lock().await;
        let node_live = nodes.get(&node.id).filter(|rec| rec.online).cloned();
        let mut tunnels = self.inner.tunnels.lock().await;
        let Some(t) = tunnels.iter_mut().find(|t| t.id == job.tunnel_id) else {
            return Commit::Rollback(sid); // closed while we were opening
        };
        // Still eligible? The label/number association cannot drift while
        // the row exists (only the commit below rewrites those fields), so
        // re-checking the live node row, kind and state flags plus our
        // reservation is sound. Refusals release the reservation only and
        // keep `recovering` exactly as it is so a future mark_online of a
        // matching node retries the re-arm.
        let eligible = node_live.is_some()
            && t.recovering
            && t.rearming
            && matches!(&t.detail, TunnelDetail::Remote { .. });
        if !eligible {
            t.rearming = false;
            return Commit::Rollback(sid);
        }
        let current = node_live.expect("eligible implies a live node row");
        t.detail = TunnelDetail::Remote {
            r_bind: job.r_bind.clone(),
            l_back: job.l_back.clone(),
            sid,
        };
        t.recovering = false;
        t.rearming = false;
        t.node = current.num;
        t.node_label = current.label.clone();
        tracing::info!(tunnel = %t.id, node = current.num, sid = %sid, "remote-forward tunnel re-armed");
        Commit::Committed
    }

    /// Re-arm forward-remote tunnels when a node reappears with a matching
    /// label (tunnel recovery after edge restart, design §7.6).
    ///
    /// Locking contract (design §7.1): the registry mutex is only ever
    /// held for state inspection/mutation, never across the network
    /// `open_target` await. While that call is in flight, the `rearming`
    /// reservation keeps concurrent rearms from duplicating listeners; on
    /// return, the commit re-checks the row and, if the tunnel was closed
    /// or changed underneath, the just-opened remote session is closed so
    /// no orphan listener binds the edge port.
    pub(crate) async fn rearm_tunnels(&self, node: &NodeRecord) {
        // Phase 1 (short lock): snapshot + reserve eligible tunnels.
        let jobs: Vec<RearmJob> = {
            let mut tunnels = self.inner.tunnels.lock().await;
            let mut jobs = Vec::new();
            for t in tunnels.iter_mut() {
                let TunnelDetail::Remote { r_bind, l_back, .. } = &t.detail else {
                    continue;
                };
                if !t.recovering || t.rearming {
                    continue; // already re-arming (or not in recovery at all)
                }
                let label_hit =
                    t.node_label.is_some() && t.node_label.as_deref() == node.label.as_deref();
                let num_hit = t.node == node.num && node.label.is_none();
                if !label_hit && !num_hit {
                    continue;
                }
                t.rearming = true;
                jobs.push(RearmJob {
                    tunnel_id: t.id.clone(),
                    r_bind: r_bind.clone(),
                    l_back: l_back.clone(),
                });
            }
            jobs
        }; // lock released: everything below may await on the network

        for job in jobs {
            tracing::info!(
                tunnel = %job.tunnel_id,
                node = node.num,
                "reattaching remote-forward tunnel"
            );
            let params = serde_json::json!({ "bind": job.r_bind, "back": job.l_back });
            match self
                .inner
                .driver
                .open_target(node.id, StreamKind::Listen, &params.to_string())
                .await
            {
                Ok((ack, _)) => {
                    let sid = ack.stream_id;
                    match self.commit_rearm(&job, node, sid).await {
                        Commit::Committed => {}
                        Commit::Rollback(opened) => {
                            tracing::info!(
                                tunnel = %job.tunnel_id,
                                sid = %opened,
                                "rearm became stale while opening; closing the just-opened listener"
                            );
                            if let Err(e) = self
                                .inner
                                .driver
                                .close_session_to(
                                    node.id,
                                    opened,
                                    "rearm aborted: tunnel closed or superseded",
                                )
                                .await
                            {
                                tracing::warn!(
                                    tunnel = %job.tunnel_id,
                                    error = %e,
                                    "stale-rearm rollback failed; edge session lingers until link death"
                                );
                            }
                        }
                    }
                }
                Err(e) => {
                    tracing::warn!(tunnel = %job.tunnel_id, error = %e, "rearm failed");
                    // Release the reservation so a later event retries.
                    let mut tunnels = self.inner.tunnels.lock().await;
                    if let Some(t) = tunnels.iter_mut().find(|t| t.id == job.tunnel_id) {
                        t.rearming = false;
                    }
                }
            }
        }
    }

    pub(crate) async fn register_listener(&self, tunnel_id: &str, token: CancelToken) {
        self.inner
            .listeners
            .lock()
            .await
            .insert(tunnel_id.to_string(), token);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hub::testkit;
    use crate::wire::ctrl::{ControlMsg, Envelope, OpenAck, StreamKind};
    use std::sync::Arc;
    use std::time::Duration;

    /// Test-side executor for `Open{listen}`: records every open, gates each
    /// one behind a manual permit (the controllable delay), acks on release
    /// and reports any `Close{stream_id}` it sees. Runs the production
    /// control channel for real.
    struct GatedExecutor {
        session: crate::wire::session::PeerSession,
        opens_rx: tokio::sync::mpsc::Receiver<SessId>,
        closes_rx: tokio::sync::mpsc::Receiver<SessId>,
        permit_tx: tokio::sync::mpsc::Sender<()>,
    }

    /// Wire a real hub runtime with one attached executor link whose
    /// advertised label matches `label` (see the shared test kit). Returns
    /// the runtime, the registry record, and the gated listen-executor.
    async fn hub_with_gated_executor(label: &str) -> (Arc<HubRuntime>, NodeRecord, GatedExecutor) {
        let link = testkit::boot_with_executor(label).await;
        let rt = link.rt;
        let record = link.record;
        let session = link.session;
        let inc_rx = link.inc_rx;

        let (permit_tx, permit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (opens_tx, opens_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (closes_tx, closes_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let exec_session = session.clone();
        tokio::spawn(async move {
            let exec_session = exec_session;
            let mut permit_rx = permit_rx;
            let mut inc_rx = inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                match inc.env.msg {
                    ControlMsg::Open(open) if open.kind == StreamKind::Listen => {
                        let _ = opens_tx.send(open.req).await;
                        // Controllable delay: hold the open until released.
                        let _ = permit_rx.recv().await;
                        let _ = exec_session
                            .send_env(Envelope {
                                dst: crate::wire::ctrl::Dest::Near,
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
                    ControlMsg::Open(open) => {
                        let _ = exec_session
                            .send_env(Envelope {
                                dst: crate::wire::ctrl::Dest::Near,
                                req: open.req,
                                msg: ControlMsg::OpenAck(OpenAck {
                                    req: open.req,
                                    stream_id: open.req,
                                    ok: false,
                                    error: Some("test executor only accepts listen".into()),
                                }),
                            })
                            .await;
                    }
                    ControlMsg::Close(c) => {
                        let _ = closes_tx.send(c.stream_id).await;
                    }
                    ControlMsg::Ping => unreachable!("pings answer in-session"),
                    _ => {}
                }
            }
        });

        (
            rt,
            record,
            GatedExecutor {
                session,
                opens_rx,
                closes_rx,
                permit_tx,
            },
        )
    }

    /// Seed a recovering remote-forward tunnel directly (registry state only).
    async fn seed_remote(rt: &HubRuntime, id: &str, label: &str, old_sid: SessId) {
        let t = TunnelInfo {
            id: id.into(),
            kind: "forward_remote",
            node: 1,
            node_label: Some(label.into()),
            detail: TunnelDetail::Remote {
                r_bind: "0.0.0.0:9110".into(),
                l_back: "127.0.0.1:18081".into(),
                sid: old_sid,
            },
            recovering: true,
            rearming: false,
            since: Instant::now(),
        };
        rt.inner.tunnels.lock().await.push(t);
    }

    async fn still_present(rt: &HubRuntime, tunnel_id: &str) -> Option<TunnelInfo> {
        rt.inner
            .tunnels
            .lock()
            .await
            .iter()
            .find(|t| t.id == tunnel_id)
            .cloned()
    }

    /// (a) + (b): while a rearm `open` is gated mid-flight, the registry
    /// keeps serving (`tunnels()`, `close_tunnel`); closing the re-arming
    /// tunnel inside that window leads to a refused commit and the
    /// just-opened listener session is closed on the executor instead of
    /// being resurrected or orphaned.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn registry_serves_and_close_during_blocked_rearm_prevents_stale_commit() {
        let (rt, record, mut exec) = hub_with_gated_executor("edge@gated").await;
        seed_remote(&rt, "t1", "edge@gated", SessId(0xdead1)).await;
        // A second, unrelated tunnel proves close_tunnel also completes.
        rt.inner.tunnels.lock().await.push(TunnelInfo {
            id: "t_dumb".into(),
            kind: "socks",
            node: record.num,
            node_label: record.label.clone(),
            detail: TunnelDetail::Socks {
                listen: "127.0.0.1:19001".parse().unwrap(),
            },
            recovering: false,
            rearming: false,
            since: Instant::now(),
        });

        // Production trigger, detached so it can block on the gate.
        let rt2 = Arc::clone(&rt);
        let rearm = tokio::spawn(async move {
            rt2.rearm_tunnels(&record).await;
        });

        // The open reached the executor and is gated (blocked in the
        // network phase of the rearm, mutex necessarily released).
        let opened = tokio::time::timeout(Duration::from_secs(4), exec.opens_rx.recv())
            .await
            .expect("rearm open reaches the executor")
            .expect("executor service alive");

        // (a) registry operations complete while the rearm open is blocked.
        let rows = tokio::time::timeout(Duration::from_secs(2), rt.tunnels())
            .await
            .expect("tunnels() must not block on a pending rearm");
        assert_eq!(rows.len(), 2);
        tokio::time::timeout(Duration::from_secs(2), rt.close_tunnel("t_dumb"))
            .await
            .expect("close_tunnel must not block on a pending rearm")
            .expect("closing the dummy tunnel");

        // (b) close the re-arming tunnel inside the window.
        tokio::time::timeout(Duration::from_secs(2), rt.close_tunnel("t1"))
            .await
            .expect("close_tunnel completes during the rearm await")
            .expect("closing the blocked tunnel");

        // Release the gate: the executor acks, the commit finds the tunnel
        // gone, must refuse and instead close the fresh session remotely.
        exec.permit_tx
            .send(())
            .await
            .expect("release the rearm gate");

        // Two Closes are expected on the executor: the stale pre-crash sid
        // (from close_tunnel during the window) and the freshly opened one
        // (the rollback). Collect both, then assert the rollback fired for
        // the correct sid.
        let mut seen_closed = Vec::new();
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(3), exec.closes_rx.recv()).await {
                Ok(Some(sid)) => seen_closed.push(sid),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        assert!(
            seen_closed.contains(&opened),
            "rollback must close the freshly opened sid {opened:?}; saw {seen_closed:?}"
        );

        // Wait for the rearm task to finish its rollback, then verify the
        // registry state: no resurrected t1, no leftover rearming flags.
        tokio::time::timeout(Duration::from_secs(4), rearm)
            .await
            .expect("rearm task finishes after rollback")
            .unwrap();
        assert!(still_present(&rt, "t1").await.is_none(), "t1 stays closed");
        let rows = rt.tunnels().await;
        assert!(
            rows.iter().all(|t| !t.rearming),
            "no dangling rearm reservations"
        );
        assert!(
            rows.iter().all(|t| t.id != "t1"),
            "no stale remote-forward resurrection"
        );
        let _ = exec.session;
    }

    /// (c) + de-dup: a normal successful rearm commits the fresh sid and
    /// clears `recovering`; two concurrent rearms produce exactly one
    // executor-side listen request (no duplicate listeners).
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn successful_rearm_commits_fresh_sid_and_dedupes_concurrent_rearms() {
        let (rt, record, mut exec) = hub_with_gated_executor("edge@free").await;
        let old_sid = SessId(0xdead2);
        seed_remote(&rt, "t2", "edge@free", old_sid).await;

        // Two concurrent production rearm flows race for the same tunnel.
        let rt_a = Arc::clone(&rt);
        let rt_b = Arc::clone(&rt);
        let rec_a = record.clone();
        let rec_b = record.clone();
        let a = tokio::spawn(async move { rt_a.rearm_tunnels(&rec_a).await });
        let b = tokio::spawn(async move { rt_b.rearm_tunnels(&rec_b).await });

        let first = tokio::time::timeout(Duration::from_secs(4), exec.opens_rx.recv())
            .await
            .expect("first rearm open arrives")
            .expect("executor alive");

        // Reservation: the second rearm must not open another listener.
        assert!(
            tokio::time::timeout(Duration::from_millis(600), exec.opens_rx.recv())
                .await
                .is_err(),
            "concurrent rearm duplicated the listener open"
        );

        exec.permit_tx
            .send(())
            .await
            .expect("release the rearm gate");
        tokio::time::timeout(Duration::from_secs(4), a)
            .await
            .expect("first rearm completes")
            .unwrap();
        tokio::time::timeout(Duration::from_secs(4), b)
            .await
            .expect("second rearm completes (no-op)")
            .unwrap();

        let t2 = still_present(&rt, "t2").await.expect("t2 still registered");
        assert!(!t2.recovering, "successful rearm clears recovery");
        assert!(!t2.rearming, "reservation released after commit");
        let TunnelDetail::Remote { sid, .. } = &t2.detail else {
            panic!("t2 must stay a remote-forward tunnel");
        };
        assert_ne!(*sid, old_sid, "fresh sid committed");
        assert_eq!(*sid, first, "committed sid is the one the executor opened");
        assert_eq!(t2.node, record.num, "node number refreshed");
        let _ = exec.session;

        // Both rearms together triggered exactly one open in total.
        assert_eq!(
            exec.opens_rx.try_recv().err().map(|_| 0).unwrap_or(1),
            0,
            "no additional opens after commit"
        );
    }

    /// Stale-commit regression: `mark_offline` lands while the rearm
    /// `Open{listen}` is gated mid-flight. The release must NOT commit —
    /// the tunnel stays recovering with its old sid and no rearming flag,
    /// and the freshly opened session is closed on the executor.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn mark_offline_during_blocked_open_refuses_commit_and_rolls_back() {
        let (rt, record, mut exec) = hub_with_gated_executor("edge@flap").await;
        let old_sid = SessId(0xdeda3);
        seed_remote(&rt, "t3", "edge@flap", old_sid).await;

        // Production rearm trigger, detached so the open can block on the
        // gate while the test drives a real mark_offline for the node.
        let rt2 = Arc::clone(&rt);
        let rec = record.clone();
        let rearm = tokio::spawn(async move {
            rt2.rearm_tunnels(&rec).await;
        });

        let opened = tokio::time::timeout(Duration::from_secs(4), exec.opens_rx.recv())
            .await
            .expect("rearm open reaches the executor")
            .expect("executor service alive");

        // The real offline path: registry row flips offline, and the
        // already-recovering tunnel row stays eligible for a future rearm.
        let offline = [record.id];
        rt.mark_offline(&offline).await;
        let records = rt.node_records().await;
        let row = records
            .iter()
            .find(|r| r.id == record.id)
            .expect("registry row still present (offline, not removed)");
        assert!(!row.online, "node marked offline before the commit");

        // Release the OpenAck: commit must refuse (node offline) and the
        // rollback must close the freshly opened sid on the executor.
        exec.permit_tx
            .send(())
            .await
            .expect("release the rearm gate");
        let mut seen_closed = Vec::new();
        for _ in 0..2 {
            match tokio::time::timeout(Duration::from_secs(3), exec.closes_rx.recv()).await {
                Ok(Some(sid)) => seen_closed.push(sid),
                Ok(None) => break,
                Err(_) => break,
            }
        }
        assert!(
            seen_closed.contains(&opened),
            "rollback must close the freshly opened sid {opened:?}; saw {seen_closed:?}"
        );

        tokio::time::timeout(Duration::from_secs(4), rearm)
            .await
            .expect("rearm task finishes after refused commit")
            .unwrap();

        // No successful commit: the tunnel stays recovering (eligible for
        // the next node online event), keeps its pre-flight sid, and the
        // in-flight reservation is released.
        let t3 = still_present(&rt, "t3")
            .await
            .expect("t3 remains registered");
        assert!(
            t3.recovering,
            "a refused commit must not mark recovery done"
        );
        assert!(!t3.rearming, "in-flight reservation cleared");
        let TunnelDetail::Remote { sid, .. } = &t3.detail else {
            panic!("t3 must stay a remote-forward tunnel");
        };
        assert_eq!(*sid, old_sid, "no stale sid swap on refused commit");
        let _ = exec.session;
    }
}
