//! Supervised session table (design-v3 §7.4).
//!
//! Every business session (SOCKS user connection, forward data pump, remote
//! listener, exec child, file transfer, relay pump) is registered here with
//! a cancel token. The table is owned by a dedicated actor task with a
//! bounded command channel — there is no package-level global state — and a
//! watchdog sweeps entries whose pending deadline expired.
//!
//! The session id (`SessId`) is the same value used as `req_id` on the
//! originating Open and as `stream_id` in OpenAck/Close messages, so
//! `Close{stream_id}` maps 1:1 onto a table cancel.

use std::collections::HashMap;
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{mpsc, oneshot, watch};

use crate::core::{Error, PeerId, Result};

/// Correlation / streaming / close id: the `req_id` of the originating
/// Open RPC (also used as `stream_id` in OpenAck and Close messages).
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, serde::Deserialize,
)]
pub struct SessId(pub u64);

impl std::fmt::Display for SessId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

impl From<u64> for SessId {
    fn from(v: u64) -> Self {
        SessId(v)
    }
}

/// What a session is for; drives `show` and audit actions.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Edge: outbound TCP connection to a raw target (SOCKS / forward local).
    Connect,
    /// Hub: accepted SOCKS5 client connection.
    Socks,
    /// Hub: `forward local` listener port.
    LocalListen,
    /// Edge: `forward remote` bound listener port.
    RemoteListen,
    /// Hub: dialed `dial_back` target connection.
    DialBack,
    /// Edge: spawned exec child process.
    Exec,
    /// Edge: receiving end of a file push.
    FilePush,
    /// Edge: sending end of a file pull.
    FilePull,
    /// Edge: pump between two hops (multi-hop streams).
    Relay,
}

impl SessionKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            SessionKind::Connect => "connect",
            SessionKind::Socks => "socks",
            SessionKind::LocalListen => "forward_local",
            SessionKind::RemoteListen => "forward_remote",
            SessionKind::DialBack => "dial_back",
            SessionKind::Exec => "exec",
            SessionKind::FilePush => "file_push",
            SessionKind::FilePull => "file_pull",
            SessionKind::Relay => "relay",
        }
    }
}

impl std::fmt::Display for SessionKind {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// One supervised business session.
#[derive(Clone, Debug)]
pub struct SessionRecord {
    pub id: SessId,
    pub kind: SessionKind,
    /// Human label for `show`: target address, command, path...
    pub label: String,
    /// The peer this session is pinned to; pruned when that peer subtree dies.
    pub peer: Option<PeerId>,
    pub started: Instant,
    pub cancel: CancelToken,
}

/// Serializable view for the control plane.
#[derive(Clone, Debug, Serialize)]
pub struct SessionView {
    pub id: SessId,
    pub kind: &'static str,
    pub label: String,
    pub pending: bool,
    pub age_ms: u128,
}

/// Cancellation plumbing. The owner loop selects on the guard; the table (or
/// `Close` messages, or link teardown) fires the token side.
#[derive(Clone)]
pub struct CancelToken(watch::Sender<bool>);

impl std::fmt::Debug for CancelToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CancelToken(cancelled={})", self.is_cancelled())
    }
}

impl CancelToken {
    /// The watch sender, for stores that need to hold more than one handle.
    pub fn sender(&self) -> watch::Sender<bool> {
        self.0.clone()
    }

    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    pub fn cancel(&self, reason: &str) {
        // send() fails only if every receiver was dropped (owner gone) —
        // that is fine, the session already ended.
        let _ = self.0.send(true);
        if !reason.is_empty() {
            tracing::debug!(reason, "session cancel signal");
        }
    }
}

/// Watch side handed to the session owner task.
pub struct CancelGuard(watch::Receiver<bool>);

impl CancelGuard {
    pub fn is_cancelled(&self) -> bool {
        *self.0.borrow()
    }

    /// Resolves when the cancel token fires (or immediately if already
    /// cancelled).
    pub async fn cancelled(&mut self) {
        while !self.is_cancelled() {
            if self.0.changed().await.is_err() {
                // Sender dropped == token effectively fired.
                return;
            }
        }
    }
}

/// Create a fresh cancel pair: `(table-held token, owner-held guard)`.
pub fn cancel_pair() -> (CancelToken, CancelGuard) {
    let (tx, rx) = watch::channel(false);
    (CancelToken(tx), CancelGuard(rx))
}

enum TableCmd {
    Insert {
        record: SessionRecord,
        reply: oneshot::Sender<Result<()>>,
    },
    Activate {
        id: SessId,
        reply: oneshot::Sender<Result<()>>,
    },
    Cancel {
        id: SessId,
        reason: String,
        reply: oneshot::Sender<Result<()>>,
    },
    CancelByPeer {
        peer: PeerId,
        reply: oneshot::Sender<Vec<SessId>>,
    },
    Get {
        id: SessId,
        reply: oneshot::Sender<Option<SessionView>>,
    },
    List {
        reply: oneshot::Sender<Vec<SessionView>>,
    },
    Shutdown {
        reply: oneshot::Sender<()>,
    },
}

/// Handle to the supervised table actor. Cheap to clone.
#[derive(Clone)]
pub struct SessionTableHandle {
    tx: mpsc::Sender<TableCmd>,
}

impl SessionTableHandle {
    /// Spawn the supervised table (call from within a tokio runtime).
    ///
    /// `pending_timeout` bounds how long a freshly registered session may
    /// stay without completing its Open flow before the watchdog reaps it.
    pub fn spawn(pending_timeout: Duration) -> Self {
        let (tx, rx) = mpsc::channel(256);
        let actor = SessionActor {
            table: HashMap::new(),
            pending_timeout,
            rx,
        };
        tokio::spawn(actor.run());
        SessionTableHandle { tx }
    }

    /// Register a session. Fails (never silently overwrites) if the id is
    /// already taken — allocation failures are `Result`s, not sentinels.
    pub async fn insert(&self, record: SessionRecord) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TableCmd::Insert { record, reply })
            .await
            .map_err(actor_gone)?;
        rx.await.map_err(actor_gone)?
    }

    /// Flip a session from Pending to Active (its Open completed).
    pub async fn activate(&self, id: SessId) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TableCmd::Activate { id, reply })
            .await
            .map_err(actor_gone)?;
        rx.await.map_err(actor_gone)?
    }

    /// Explicit close: fire the cancel token and drop the record.
    pub async fn cancel(&self, id: SessId, reason: impl Into<String>) -> Result<()> {
        let (reply, rx) = oneshot::channel();
        self.tx
            .send(TableCmd::Cancel {
                id,
                reason: reason.into(),
                reply,
            })
            .await
            .map_err(actor_gone)?;
        rx.await.map_err(actor_gone)?
    }

    /// Destroy every session pinned to a peer (link-down pruning).
    pub async fn cancel_by_peer(&self, peer: PeerId) -> Vec<SessId> {
        let (reply, rx) = oneshot::channel();
        if self
            .tx
            .send(TableCmd::CancelByPeer { peer, reply })
            .await
            .is_err()
        {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    pub async fn get(&self, id: SessId) -> Option<SessionView> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(TableCmd::Get { id, reply }).await.is_err() {
            return None;
        }
        rx.await.ok().flatten()
    }

    pub async fn list(&self) -> Vec<SessionView> {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(TableCmd::List { reply }).await.is_err() {
            return Vec::new();
        }
        rx.await.unwrap_or_default()
    }

    /// Fire every token and stop the actor (process shutdown only).
    pub async fn shutdown(&self) {
        let (reply, rx) = oneshot::channel();
        if self.tx.send(TableCmd::Shutdown { reply }).await.is_ok() {
            let _ = rx.await;
        }
    }
}

fn actor_gone<E>(_e: E) -> Error {
    Error::Topology("session table actor is gone".into())
}

enum SessState {
    Pending { deadline: tokio::time::Instant },
    Active,
}

struct Entry {
    rec: SessionRecord,
    state: SessState,
}

struct SessionActor {
    table: HashMap<SessId, Entry>,
    pending_timeout: Duration,
    rx: mpsc::Receiver<TableCmd>,
}

impl SessionActor {
    async fn run(mut self) {
        let mut watchdog = tokio::time::interval(Duration::from_secs(5));
        watchdog.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                _ = watchdog.tick() => self.sweep_expired(),
                cmd = self.rx.recv() => match cmd {
                    None => break,
                    Some(TableCmd::Shutdown { reply }) => {
                        for (_, e) in self.table.drain() {
                            e.rec.cancel.cancel("shutdown");
                        }
                        let _ = reply.send(());
                        break;
                    }
                    Some(cmd) => self.handle(cmd),
                },
            }
        }
        tracing::debug!("session table actor stopped");
    }

    fn handle(&mut self, cmd: TableCmd) {
        match cmd {
            TableCmd::Insert { record, reply } => {
                if self.table.contains_key(&record.id) {
                    let _ = reply.send(Err(Error::Session(format!(
                        "session id {} already exists",
                        record.id
                    ))));
                    return;
                }
                tracing::debug!(
                    id = %record.id,
                    kind = record.kind.as_str(),
                    label = %record.label,
                    "session registered"
                );
                let state = SessState::Pending {
                    deadline: tokio::time::Instant::now() + self.pending_timeout,
                };
                self.table.insert(record.id, Entry { rec: record, state });
                let _ = reply.send(Ok(()));
            }
            TableCmd::Activate { id, reply } => match self.table.get_mut(&id) {
                Some(e) => {
                    e.state = SessState::Active;
                    let _ = reply.send(Ok(()));
                }
                None => {
                    let _ = reply.send(Err(Error::Session(format!("no session {id}"))));
                }
            },
            TableCmd::Cancel { id, reason, reply } => {
                if let Some(e) = self.table.remove(&id) {
                    e.rec.cancel.cancel(&reason);
                    tracing::debug!(id = %id, %reason, "session closed");
                    let _ = reply.send(Ok(()));
                } else {
                    let _ = reply.send(Err(Error::Session(format!("no session {id}"))));
                }
            }
            TableCmd::CancelByPeer { peer, reply } => {
                let ids: Vec<SessId> = self
                    .table
                    .iter()
                    .filter(|(_, e)| e.rec.peer == Some(peer))
                    .map(|(id, _)| *id)
                    .collect();
                for id in &ids {
                    if let Some(e) = self.table.remove(id) {
                        let msg = format!("peer {} pruned", peer);
                        e.rec.cancel.cancel(&msg);
                    }
                }
                let _ = reply.send(ids);
            }
            TableCmd::Get { id, reply } => {
                let view = self.table.get(&id).map(|e| view_of(&e.rec, &e.state));
                let _ = reply.send(view);
            }
            TableCmd::List { reply } => {
                let mut views: Vec<SessionView> = self
                    .table
                    .values()
                    .map(|e| view_of(&e.rec, &e.state))
                    .collect();
                views.sort_by_key(|v| v.id);
                let _ = reply.send(views);
            }
            TableCmd::Shutdown { .. } => unreachable!("handled inline"),
        }
    }

    /// Watchdog: reap pending sessions that never finished their Open.
    fn sweep_expired(&mut self) {
        let now = tokio::time::Instant::now();
        let expired: Vec<SessId> = self
            .table
            .iter()
            .filter(|(_, e)| match &e.state {
                SessState::Pending { deadline } => now >= *deadline,
                SessState::Active => false,
            })
            .map(|(id, _)| *id)
            .collect();
        for id in expired {
            if let Some(e) = self.table.remove(&id) {
                tracing::warn!(id = %id, kind = e.rec.kind.as_str(), "watchdog reaped stalled session");
                e.rec
                    .cancel
                    .cancel("watchdog: open flow did not complete in time");
            }
        }
    }
}

fn view_of(rec: &SessionRecord, state: &SessState) -> SessionView {
    SessionView {
        id: rec.id,
        kind: rec.kind.as_str(),
        label: rec.label.clone(),
        pending: matches!(state, SessState::Pending { .. }),
        age_ms: rec.started.elapsed().as_millis(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dummy_id(n: u64) -> SessId {
        SessId(n)
    }

    fn record(id: SessId, peer: Option<PeerId>) -> SessionRecord {
        let (cancel, _guard) = cancel_pair();
        SessionRecord {
            id,
            kind: SessionKind::Connect,
            label: "127.0.0.1:80".into(),
            peer,
            started: Instant::now(),
            cancel,
        }
    }

    #[tokio::test(start_paused = true)]
    async fn watchdog_reaps_stalled_pending_sessions() {
        let table = SessionTableHandle::spawn(Duration::from_millis(200));
        let (cancel, guard) = cancel_pair();
        let rec = SessionRecord {
            id: dummy_id(1),
            kind: SessionKind::Connect,
            label: "stalled".into(),
            peer: None,
            started: Instant::now(),
            cancel,
        };
        table.insert(rec).await.unwrap();
        // Duplicate id must be an error, not an overwrite.
        assert!(table.insert(record(dummy_id(1), None)).await.is_err());

        // Owner task waiting on the cancel guard:
        let owner = tokio::spawn(async move {
            let mut guard = guard;
            guard.cancelled().await;
        });

        tokio::time::advance(Duration::from_secs(6)).await;
        // Give the actor loop a chance to run the watchdog tick.
        tokio::time::timeout(Duration::from_secs(5), owner)
            .await
            .expect("watchdog reaped the stalled session")
            .expect("owner task finished cleanly");

        // The reaper removed the record.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(table.get(dummy_id(1)).await.is_none());
    }

    #[tokio::test]
    async fn explicit_close_and_peer_pruning() {
        let table = SessionTableHandle::spawn(Duration::from_secs(60));
        let peer = PeerId::generate().unwrap();
        table.insert(record(dummy_id(7), Some(peer))).await.unwrap();
        table.insert(record(dummy_id(8), Some(peer))).await.unwrap();
        table.insert(record(dummy_id(9), None)).await.unwrap();

        table.activate(dummy_id(7)).await.unwrap();
        assert!(!table.get(dummy_id(7)).await.unwrap().pending);
        assert!(table.get(dummy_id(8)).await.unwrap().pending);

        let mut gone = table.cancel_by_peer(peer).await;
        gone.sort();
        assert_eq!(gone, vec![dummy_id(7), dummy_id(8)]);
        assert_eq!(table.list().await.len(), 1, "unpinned session survives");

        table.cancel(dummy_id(9), "explicit close").await.unwrap();
        assert!(table.list().await.is_empty());
        // Canceling an unknown id fails instead of faking success.
        assert!(table.cancel(dummy_id(9), "re-close").await.is_err());
    }
}
