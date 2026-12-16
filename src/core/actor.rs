use std::time::Duration;

use tokio::sync::{mpsc, oneshot};

use crate::core::topo::{Sync, TopoEntry, Topology, TopologySnapshot};
use crate::core::{Error, PeerId, Result};

const TOPO_TIMEOUT: Duration = Duration::from_secs(5);

enum TopoCmd {
    RouteNext {
        dst: PeerId,
        reply: oneshot::Sender<Option<PeerId>>,
    },
    Snapshot {
        reply: oneshot::Sender<TopologySnapshot>,
    },
    BroadcastPayload {
        reply: oneshot::Sender<Sync>,
    },
    SubtreeReport {
        reply: oneshot::Sender<Vec<TopoEntry>>,
    },
    Uplink {
        reply: oneshot::Sender<Option<PeerId>>,
    },
    SetUplink {
        uplink: Option<PeerId>,
        reply: oneshot::Sender<()>,
    },
    LinkUpChild {
        child: PeerId,
        label: Option<String>,
        reply: oneshot::Sender<LinkUpResult>,
    },
    LinkDown {
        peer: PeerId,
        reply: oneshot::Sender<LinkDownResult>,
    },
    MergeSubtree {
        child: PeerId,
        entries: Vec<TopoEntry>,
        reply: oneshot::Sender<MergeResult>,
    },
    ApplySync {
        sync: Sync,
        reply: oneshot::Sender<Result<()>>,
    },
    BumpEpoch {
        reply: oneshot::Sender<u64>,
    },
    SetEntryLabel {
        id: PeerId,
        label: Option<String>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

#[derive(Debug, Clone)]
pub struct LinkUpResult {
    pub epoch: u64,
    pub changed: bool,
}

#[derive(Debug, Clone)]
pub struct LinkDownResult {
    pub epoch: u64,
    pub pruned: Vec<PeerId>,
}

#[derive(Debug, Clone)]
pub struct MergeResult {
    pub epoch: u64,
    pub changed: bool,
}

#[derive(Clone)]
pub struct TopologyHandle {
    tx: mpsc::Sender<TopoCmd>,
}

impl TopologyHandle {
    pub fn spawn_root(own: PeerId) -> Self {
        Self::spawn(Topology::new_root(own))
    }

    pub fn spawn_node(own: PeerId, uplink: PeerId) -> Self {
        Self::spawn(Topology::new_node(own, uplink))
    }

    pub fn spawn_detached(own: PeerId) -> Self {
        Self::spawn(Topology::new_detached(own))
    }

    fn spawn(topo: Topology) -> Self {
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(run_actor(topo, rx));
        TopologyHandle { tx }
    }

    pub async fn route_next(&self, dst: PeerId) -> Result<Option<PeerId>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::RouteNext { dst, reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn snapshot(&self) -> Result<TopologySnapshot> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::Snapshot { reply })
            .await
            .map_err(actor_gone)?;
        let snap = call(rx).await?;
        Ok(snap)
    }

    pub async fn broadcast_payload(&self) -> Result<Sync> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::BroadcastPayload { reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn subtree_report(&self) -> Result<Vec<TopoEntry>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::SubtreeReport { reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn uplink(&self) -> Result<Option<PeerId>> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::Uplink { reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn set_uplink(&self, uplink: Option<PeerId>) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::SetUplink { uplink, reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await?;
        Ok(())
    }

    pub async fn link_up_child(
        &self,
        child: PeerId,
        label: Option<String>,
    ) -> Result<LinkUpResult> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::LinkUpChild {
                child,
                label,
                reply,
            })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn link_down(&self, peer: PeerId) -> Result<LinkDownResult> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::LinkDown { peer, reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn merge_subtree(
        &self,
        child: PeerId,
        entries: Vec<TopoEntry>,
    ) -> Result<MergeResult> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::MergeSubtree {
                child,
                entries,
                reply,
            })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn apply_sync(&self, sync: Sync) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::ApplySync { sync, reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await?
    }

    pub async fn bump_epoch(&self) -> Result<u64> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TopoCmd::BumpEpoch { reply })
            .await
            .map_err(actor_gone)?;
        call(rx).await
    }

    pub async fn set_entry_label(&self, id: PeerId, label: Option<String>) -> Result<()> {
        self.tx
            .send(TopoCmd::SetEntryLabel { id, label })
            .await
            .map_err(actor_gone)
    }

    pub async fn shutdown(&self) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(TopoCmd::Shutdown { reply }).await.is_err() {
            return Ok(());
        }
        match tokio::time::timeout(TOPO_TIMEOUT, rx).await {
            Ok(Ok(())) | Ok(Err(_)) => Ok(()),
            Err(_) => Err(Error::Timeout(TOPO_TIMEOUT)),
        }
    }
}

fn actor_gone<E>(_e: E) -> Error {
    Error::Topology("topology actor is gone".into())
}

fn before_sort(v: &mut [TopoEntry]) {
    v.sort_by_key(|e| e.id);
}

async fn call<T>(rx: oneshot::Receiver<T>) -> Result<T> {
    tokio::time::timeout(TOPO_TIMEOUT, rx)
        .await
        .map_err(|_| Error::Timeout(TOPO_TIMEOUT))?
        .map_err(|_| Error::Topology("topology actor dropped a reply".into()))
}

async fn run_actor(mut topo: Topology, mut rx: mpsc::Receiver<TopoCmd>) {
    while let Some(cmd) = rx.recv().await {
        match cmd {
            TopoCmd::RouteNext { dst, reply } => {
                let _ = reply.send(topo.route_next(dst));
            }
            TopoCmd::Snapshot { reply } => {
                let _ = reply.send(topo.snapshot());
            }
            TopoCmd::BroadcastPayload { reply } => {
                let _ = reply.send(topo.broadcast_payload());
            }
            TopoCmd::SubtreeReport { reply } => {
                let _ = reply.send(topo.subtree_report());
            }
            TopoCmd::Uplink { reply } => {
                let _ = reply.send(topo.uplink());
            }
            TopoCmd::SetUplink { uplink, reply } => {
                topo.set_uplink(uplink);
                let _ = reply.send(());
            }
            TopoCmd::LinkUpChild {
                child,
                label,
                reply,
            } => {
                let knew = topo.knows(child);
                topo.link_up_child(child, label);
                let _ = reply.send(LinkUpResult {
                    epoch: topo.epoch(),
                    changed: !knew,
                });
            }
            TopoCmd::LinkDown { peer, reply } => {
                let pruned = topo.on_link_down(peer);
                let epoch = topo.bump_epoch();
                let _ = reply.send(LinkDownResult { epoch, pruned });
            }
            TopoCmd::MergeSubtree {
                child,
                entries,
                reply,
            } => {
                let before = topo.snapshot().entries;
                match topo.merge_subtree(child, &entries) {
                    Ok(()) => {
                        let mut after = topo.snapshot().entries;
                        before_sort(&mut after);
                        let mut b = before;
                        before_sort(&mut b);
                        let changed = b != after;
                        tracing::debug!(%child, changed, "subtree merged");
                        let epoch = topo.bump_epoch();
                        let _ = reply.send(MergeResult { epoch, changed });
                    }
                    Err(e) => {
                        let _ = reply.send(MergeResult {
                            epoch: topo.epoch(),
                            changed: false,
                        });
                        tracing::warn!(error = %e, "subtree merge rejected");
                    }
                }
            }
            TopoCmd::ApplySync { sync, reply } => {
                let _ = reply.send(topo.apply_sync(&sync));
            }
            TopoCmd::BumpEpoch { reply } => {
                let _ = reply.send(topo.bump_epoch());
            }
            TopoCmd::SetEntryLabel { id, label } => {
                topo.set_entry_label(id, label);
            }
            TopoCmd::Shutdown { reply } => {
                let _ = reply.send(());
                tracing::debug!("topology actor stopping by request");
                break;
            }
        }
    }
    tracing::debug!("topology actor stopped");
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pid(n: u8) -> PeerId {
        let mut b = [0u8; 32];
        b[0] = n;
        PeerId::from_bytes(b)
    }

    #[tokio::test]
    async fn actor_serves_route_and_prune() {
        let topo = TopologyHandle::spawn_root(pid(0));
        let res = topo.link_up_child(pid(1), None).await.unwrap();
        assert!(res.changed);
        assert_eq!(topo.route_next(pid(1)).await.unwrap(), Some(pid(1)));

        let entries = vec![
            crate::core::topo::TopoEntry {
                id: pid(2),
                parent: Some(pid(1)),
                label: None,
            },
            crate::core::topo::TopoEntry {
                id: pid(1),
                parent: Some(pid(0)),
                label: None,
            },
        ];
        topo.merge_subtree(pid(1), entries).await.unwrap();
        assert_eq!(topo.route_next(pid(2)).await.unwrap(), Some(pid(1)));

        let down = topo.link_down(pid(1)).await.unwrap();
        assert_eq!(down.pruned, vec![pid(1), pid(2)]);
        assert_eq!(topo.route_next(pid(2)).await.unwrap(), None);
    }

    #[tokio::test]
    async fn shutdown_stops_the_actor_idempotently_and_later_calls_fail_fast() {
        let topo = TopologyHandle::spawn_detached(pid(7));
        let up = topo
            .link_up_child(pid(8), Some("edge@one".into()))
            .await
            .unwrap();
        assert!(up.changed, "pre-shutdown mutations are acknowledged");
        topo.merge_subtree(
            pid(8),
            vec![TopoEntry {
                id: pid(9),
                parent: Some(pid(8)),
                label: Some("edge@deep".into()),
            }],
        )
        .await
        .unwrap();

        let before = topo.snapshot().await.unwrap();
        assert_eq!(before.own, pid(7));
        let e8 = before
            .entries
            .iter()
            .find(|e| e.id == pid(8))
            .expect("child row applied");
        assert_eq!(e8.parent, Some(pid(7)));
        assert_eq!(e8.label.as_deref(), Some("edge@one"));
        let e9 = before
            .entries
            .iter()
            .find(|e| e.id == pid(9))
            .expect("deep row applied");
        assert_eq!(e9.parent, Some(pid(8)));
        assert_eq!(e9.label.as_deref(), Some("edge@deep"));

        topo.shutdown()
            .await
            .expect("shutdown resolves with the actor's completion");

        topo.shutdown()
            .await
            .expect("a second shutdown is a no-op success");

        let started = std::time::Instant::now();
        assert!(matches!(
            topo.route_next(pid(8)).await,
            Err(Error::Topology(_))
        ));
        assert!(matches!(topo.snapshot().await, Err(Error::Topology(_))));
        assert!(matches!(
            topo.broadcast_payload().await,
            Err(Error::Topology(_))
        ));
        assert!(matches!(
            topo.subtree_report().await,
            Err(Error::Topology(_))
        ));
        assert!(matches!(topo.uplink().await, Err(Error::Topology(_))));
        assert!(topo.set_uplink(Some(pid(8))).await.is_err());
        assert!(topo.link_up_child(pid(10), None).await.is_err());
        assert!(topo.link_down(pid(8)).await.is_err());
        assert!(topo
            .merge_subtree(
                pid(8),
                vec![TopoEntry {
                    id: pid(10),
                    parent: Some(pid(8)),
                    label: None,
                }]
            )
            .await
            .is_err());
        assert!(topo
            .apply_sync(Sync {
                epoch: 0,
                entries: vec![],
            })
            .await
            .is_err());
        assert!(topo.bump_epoch().await.is_err());
        assert!(topo.set_entry_label(pid(8), None).await.is_err());

        assert!(
            started.elapsed() < Duration::from_secs(2),
            "post-shutdown calls must fail promptly, not by waiting out the {}s deadline; took {:?}",
            TOPO_TIMEOUT.as_secs(),
            started.elapsed()
        );
    }
}
