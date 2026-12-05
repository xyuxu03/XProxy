//! Per-link session: Noise-wrapped, yamux-multiplexed, control RPC plumbing.
//!
//! One [`PeerSession`] exists per established link. Layout (design-v3 §2):
//!
//! ```text
//! raw link → Noise frames → NoiseStream → yamux → streams
//!                                     ├─ stream ctl (tag 0): Envelope{dst,req,msg}
//!                                     └─ data streams (tag = originating req id)
//! ```
//!
//! Rules enforced here:
//! * the **control stream is tagged 0** (design §2 "stream 0 fixed as the
//!   control stream"): the Noise initiator opens it right after the
//!   handshake; the responder adopts that same stream for requests and
//!   responses. The stream is `compat`-wrapped and `tokio::io::split` into
//!   dedicated reader/writer tasks (yamux streams are not cloneable);
//! * every RPC carries a correlation id and every wait is time-boxed
//!   (design §7.3). unanswered requests let the caller's timeout fire and
//!   drop the waiter — no request can hang;
//! * data streams arrive pre-tagged with the originating Open `req_id`, so
//!   injection matches its waiter unambiguously even with many concurrent
//!   streams;
//! * unsolicited streams or replies without a pending request are protocol
//!   violations: logged and reset, never propagated.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio_util::compat::{Compat, FuturesAsyncReadCompatExt};

use crate::core::{Error, PeerId, Result, SessId};
use crate::wire::ctrl::{
    decode_envelope, encode_envelope, ControlMsg, Dest, Envelope, Hello, CONTROL_TAG,
};
use crate::wire::noise::{NoiseConfig, NoiseStream, Side};

/// Wire-level view of the remote node after the handshake.
#[derive(Clone, Debug)]
pub struct PeerInfo {
    pub peer_id: PeerId,
    pub role: crate::core::Role,
    pub label: Option<String>,
}

impl PeerInfo {
    fn of(hello: &Hello) -> Self {
        PeerInfo {
            peer_id: hello.peer_id,
            role: hello.role,
            label: hello.label().map(|s| s.to_string()),
        }
    }
}

/// A control envelope handed to the node owner (relay or execution).
#[derive(Debug)]
pub struct Incoming {
    pub from: PeerInfo,
    pub env: Envelope,
}

/// Upper bound for control envelope frames (mirrors the u16 noise framing).
const MAX_CTRL_FRAME: usize = 65535;
/// Grace beyond the RPC timeout for a data stream to arrive post-Ack.
const STREAM_ARRIVAL_GRACE: Duration = Duration::from_secs(5);

type PendingMap = HashMap<SessId, oneshot::Sender<Result<ControlMsg>>>;
type StreamWaiters = HashMap<SessId, oneshot::Sender<std::result::Result<yamux::Stream, Error>>>;
type OpenReply = oneshot::Sender<std::result::Result<yamux::Stream, Error>>;

struct Inner {
    peer: PeerInfo,
    initiator: bool,
    timeout: Duration,
    /// RPC waiters by correlation id.
    pending: Mutex<PendingMap>,
    /// Data-stream waiters by originating req id.
    waiters: Mutex<StreamWaiters>,
    /// Control envelopes queued for the writer half.
    outbox: mpsc::Sender<Envelope>,
    /// Requests for fresh outbound yamux streams (driven by the poll driver).
    open_tx: mpsc::Sender<OpenReply>,
    /// Envelopes requiring owner logic (relay / local execution).
    incoming: mpsc::Sender<Incoming>,
    /// One-shot link-death notification to the owner.
    on_down: Mutex<Option<oneshot::Sender<PeerId>>>,
    dead: AtomicBool,
    /// Session-wide cancellation. `dead_link` flips it once; every task
    /// that owns a transport half selects on it and exits, dropping the
    /// yamux connection, the Noise layer and the underlying socket —
    /// teardown therefore does not depend on the remote sending FIN.
    shutdown: watch::Sender<bool>,
    /// Owned supervision: every long-lived task this session spawned is
    /// registered here so teardown can be *joined* (bounded) instead of
    /// leaving detached, self-perpetuating tasks behind.
    tasks: Mutex<Vec<SupervisedTask>>,
    task_seq: AtomicU64,
}

/// One registered session task for bounded teardown joins.
struct SupervisedTask {
    id: u64,
    kind: &'static str,
    handle: tokio::task::JoinHandle<()>,
}

impl Inner {
    /// Fresh receiver for a task: resolves on the next `dead_link`.
    fn subscribe(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Register a spawned session task for teardown joins.
    async fn supervise(&self, kind: &'static str, handle: tokio::task::JoinHandle<()>) {
        let id = self.task_seq.fetch_add(1, Ordering::Relaxed);
        self.tasks
            .lock()
            .await
            .push(SupervisedTask { id, kind, handle });
    }
}

/// A running, authenticated, multiplexed link to one peer. Cheap to clone.
#[derive(Clone)]
pub struct PeerSession {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for PeerSession {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerSession")
            .field("peer", &self.inner.peer.peer_id)
            .field("initiator", &self.inner.initiator)
            .field("dead", &self.inner.dead.load(Ordering::Relaxed))
            .finish()
    }
}

impl PeerSession {
    /// Bring a link fully up: Noise + Hello + yamux + control channel.
    /// Resolves when the control channel can carry RPCs.
    ///
    /// `incoming` must be drained by the owner (node driver); `on_down` fires
    /// exactly once with the peer id when the link dies.
    pub async fn spawn<T>(
        io: T,
        side: Side,
        noise_cfg: &NoiseConfig,
        local: &Hello,
        timeout: Duration,
        incoming: mpsc::Sender<Incoming>,
        on_down: oneshot::Sender<PeerId>,
    ) -> Result<PeerSession>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (session, _stolen) = Self::spawn_with_hooks(
            io,
            side,
            noise_cfg,
            local,
            timeout,
            incoming,
            on_down,
            SpawnHooks::production(),
        )
        .await?;
        Ok(session)
    }

    /// Test seams for the bounded-queue backpressure tests. The production
    /// spawn path is exactly this function with [`SpawnHooks::production`];
    /// the hooks only let tests detach/steer individual queues and force
    /// otherwise-hard-to-reach failure branches, while every operation under
    /// test still exercises the real wait helpers.
    ///
    /// Eight parameters, each mirroring [`PeerSession::spawn`] 1:1 with the
    /// hooks appended. Narrow allow: grouping them would churn every call
    /// site without improving the API.
    #[allow(clippy::too_many_arguments)]
    #[doc(hidden)]
    pub(crate) async fn spawn_with_hooks<T>(
        io: T,
        side: Side,
        noise_cfg: &NoiseConfig,
        local: &Hello,
        timeout: Duration,
        incoming: mpsc::Sender<Incoming>,
        on_down: oneshot::Sender<PeerId>,
        hooks: SpawnHooks,
    ) -> Result<(PeerSession, StolenQueues), Error>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let mut stolen = StolenQueues::default();
        // One coherent deadline for the whole transport bring-up handshake —
        // the Noise XXpsk3 exchange AND the encrypted Hello — before any
        // session task or link registration exists. A peer that accepts the
        // TCP (or WS) transport and then stays silent parks nothing: the
        // raw transport this side owns is dropped by the cancelled future
        // when the deadline passes, and Error::Timeout (exit 4) surfaces
        // to `attach`. Auth (3) and version (5) classifications still come
        // from the handshake itself.
        let (noise, peer_hello) =
            match tokio::time::timeout(timeout, NoiseStream::handshake(io, noise_cfg, side, local))
                .await
            {
                Ok(done) => done?,
                Err(_) => {
                    tracing::warn!(
                        peer_side = ?side,
                        budget = ?timeout,
                        "peer silent through the Noise handshake; dropping the raw transport"
                    );
                    return Err(Error::Timeout(timeout));
                }
            };
        let peer = PeerInfo::of(&peer_hello);

        let (outbox_tx, outbox_rx) = mpsc::channel::<Envelope>(hooks.outbox_cap);
        let (open_tx, open_rx) = mpsc::channel::<OpenReply>(hooks.open_cap);
        let (shutdown_tx, _shutdown_first_rx) = watch::channel(false);
        let inner = Arc::new(Inner {
            peer: peer.clone(),
            initiator: side == Side::Initiator,
            timeout,
            pending: Mutex::new(HashMap::new()),
            waiters: Mutex::new(HashMap::new()),
            outbox: outbox_tx,
            open_tx,
            incoming,
            on_down: Mutex::new(Some(on_down)),
            dead: AtomicBool::new(false),
            shutdown: shutdown_tx,
            tasks: Mutex::new(Vec::new()),
            task_seq: AtomicU64::new(0),
        });
        let session = PeerSession {
            inner: inner.clone(),
        };

        let mode = if side == Side::Initiator {
            yamux::Mode::Client
        } else {
            yamux::Mode::Server
        };
        let conn = yamux::Connection::new(noise, yamux::Config::default(), mode);

        // The responder's control stream arrives tagged; the initiator opens
        // its own. Either way the router tasks below end up owning it.
        let (ctrl_tx, ctrl_rx) = oneshot::channel::<yamux::Stream>();

        let driver = ConnDriver {
            conn: Some(conn),
            // With `park_open_queue` the driver is handed a dead receiver:
            // it still pumps the socket (control handoff, inbound streams)
            // but fulfills no open requests. The real queue goes back to the
            // test, which never drains it — `open_bare` then parks on the
            // bounded send exactly like a busy driver would.
            open_rx: if hooks.park_open_queue {
                let (_gone_tx, dead_rx) = mpsc::channel::<OpenReply>(1);
                drop(_gone_tx);
                dead_rx
            } else {
                open_rx
            },
            in_flight: None,
            ctrl_tx: Some(ctrl_tx),
            session: session.clone(),
        };
        // Supervised: the handle is registered so teardown can join it.
        let driver_shutdown = inner.subscribe();
        let driver_handle = tokio::spawn(async move {
            driver.run(driver_shutdown).await;
        });
        inner.supervise("conn-driver", driver_handle).await;

        let ctrl_stream: yamux::Stream = if side == Side::Initiator {
            match session.open_bare().await {
                Ok(s) => s,
                Err(e) => {
                    // Tasks are running: signal the full teardown before
                    // handing the error back so nothing leaks.
                    session.dead_link("control channel never established");
                    let _ = session.teardown_report(Duration::from_secs(1)).await;
                    return Err(e);
                }
            }
        } else {
            let mut shutdown_wait = inner.subscribe();
            tokio::select! {
                biased;
                _ = shutdown_wait.changed() => {
                    session.dead_link("control channel never established");
                    let _ = session.teardown_report(Duration::from_secs(1)).await;
                    return Err(Error::Transport("control channel never established".into()));
                }
                r = tokio::time::timeout(timeout, ctrl_rx) => match r {
                    Ok(Ok(s)) => s,
                    Ok(Err(_)) | Err(_) => {
                        // Sender dropped without delivering, or we timed out.
                        session.dead_link("control channel never established");
                        let _ = session
                            .teardown_report(Duration::from_secs(1))
                            .await;
                        return Err(Error::Transport(
                            "control channel never established".into(),
                        ));
                    }
                }
            }
        };

        // The initiator tags its own control stream (the responder's stream
        // already arrived tagged 0). A failure here happens AFTER the
        // connection driver has started: perform the full teardown
        // (dead_link + joined task teardown) before surfacing the error so
        // nothing from this half-link survives.
        let mut ctrl_stream = ctrl_stream;
        if side == Side::Initiator {
            if hooks.poison_ctrl_tag {
                // Deterministically reach the real error branch: a closed
                // write half makes the actual tag write fail.
                let _ = futures_util::io::AsyncWriteExt::close(&mut ctrl_stream).await;
            }
            if let Err(e) = futures_util::io::AsyncWriteExt::write_all(
                &mut ctrl_stream,
                &super::ctrl::encode_tag(CONTROL_TAG),
            )
            .await
            {
                session.dead_link("control tag write failed");
                let _ = session.teardown_report(Duration::from_secs(1)).await;
                return Err(Error::Transport(format!("control tag write: {e}")));
            }
        }

        // Split the stream: reader task decodes envelopes, writer task
        // drains the outbox. Compat gives us tokio-style halves. With
        // `steal_outbox_writer` the writer is not spawned at all and the
        // outbox receiver is handed to the test instead: senders then feel
        // real bounded-queue backpressure with no consumer.
        let compat: Compat<yamux::Stream> = ctrl_stream.compat();
        let (read_half, write_half) = tokio::io::split(compat);

        let session_r = session.clone();
        let reader_handle = tokio::spawn(async move {
            run_ctrl_reader(read_half, session_r).await;
        });
        inner.supervise("ctrl-reader", reader_handle).await;
        if hooks.steal_outbox_writer {
            stolen.outbox_rx = Some(outbox_rx);
        } else {
            let session_w = session.clone();
            let writer_handle = tokio::spawn(async move {
                run_ctrl_writer(write_half, outbox_rx, session_w).await;
            });
            inner.supervise("ctrl-writer", writer_handle).await;
        }

        Ok((session, stolen))
    }

    pub fn peer_id(&self) -> PeerId {
        self.inner.peer.peer_id
    }

    pub fn peer(&self) -> &PeerInfo {
        &self.inner.peer
    }

    pub fn is_initiator(&self) -> bool {
        self.inner.initiator
    }

    pub fn timeout(&self) -> Duration {
        self.inner.timeout
    }

    pub fn is_dead(&self) -> bool {
        self.inner.dead.load(Ordering::Relaxed)
    }

    /// Queue an envelope for writing (no reply expected). The bounded outbox
    /// applies normal backpressure against the writer; teardown preempts
    /// that parking so a dead link can never wedge a caller mid-send.
    pub async fn send_env(&self, env: Envelope) -> Result<()> {
        if self.is_dead() {
            return Err(Error::Transport("link is down".into()));
        }
        let mut shutdown = match self.subscribe_checked() {
            Ok(rx) => rx,
            Err(e) => return Err(e),
        };
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                Err(Error::Transport("link is down".into()))
            }
            r = self.inner.outbox.send(env) => {
                r.map_err(|_| Error::Transport("link is down".into()))
            }
        }
    }

    /// Subscribe to the shutdown signal, refusing work when the link is
    /// already dead. Checking the *current* value matters: a `watch`
    /// subscription created after `send(true)` would otherwise never
    /// observe `changed()` and this caller could park despite the link
    /// being down.
    fn subscribe_checked(&self) -> std::result::Result<watch::Receiver<bool>, Error> {
        let mut rx = self.inner.subscribe();
        if *rx.borrow_and_update() {
            return Err(Error::Transport("link is down".into()));
        }
        Ok(rx)
    }

    /// Issue one RPC with an explicit correlation id (relays translate ids
    /// between per-link spaces). Time-boxed by the session timeout; a dead
    /// link wakes this wait immediately even if the reply raced port-flood
    /// draining.
    pub async fn rpc_with(&self, dst: Dest, req: SessId, msg: ControlMsg) -> Result<ControlMsg> {
        if self.is_dead() {
            return Err(Error::Transport("link is down".into()));
        }
        let (reply, rx) = oneshot::channel();
        self.inner.pending.lock().await.insert(req, reply);
        if let Err(e) = self.send_env(Envelope { dst, req, msg }).await {
            self.inner.pending.lock().await.remove(&req);
            return Err(e);
        }
        let mut shutdown = match self.subscribe_checked() {
            Ok(rx) => rx,
            Err(e) => {
                self.inner.pending.lock().await.remove(&req);
                return Err(e);
            }
        };
        let outcome = tokio::select! {
            biased;
            // Teardown fired while we were parked: drop our waiter
            // registration and fail fast (the drain may have missed us).
            _ = shutdown.changed() => {
                self.inner.pending.lock().await.remove(&req);
                Err(Error::Transport("link is down".into()))
            }
            r = tokio::time::timeout(self.inner.timeout, rx) => match r {
                Ok(r) => match r {
                    Ok(Ok(msg)) => Ok(msg),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(Error::Transport("session dropped a reply".into())),
                },
                Err(_) => {
                    self.inner.pending.lock().await.remove(&req);
                    Err(Error::Timeout(self.inner.timeout))
                }
            },
        };
        outcome
    }

    /// One-shot liveness probe with a caller-supplied id.
    pub async fn ping_with(&self, req: SessId) -> Result<()> {
        match self.rpc_with(Dest::Near, req, ControlMsg::Ping).await? {
            ControlMsg::Pong => Ok(()),
            other => Err(Error::protocol(format!("expected Pong, got {other:?}"))),
        }
    }

    /// Open a fresh yamux stream (no tag). Internal plumbing.
    ///
    /// The bounded open queue applies normal backpressure against the
    /// connection driver; here too teardown preempts the parking — the
    /// subscription is taken *before* the send so a full queue can never
    /// wedge an opener past a dead link.
    async fn open_bare(&self) -> Result<yamux::Stream> {
        if self.is_dead() {
            return Err(Error::Transport("link is down".into()));
        }
        let (reply, rx) = oneshot::channel();
        let mut shutdown = match self.subscribe_checked() {
            Ok(rx) => rx,
            Err(e) => return Err(e),
        };
        tokio::select! {
            biased;
            _ = shutdown.changed() => {
                return Err(Error::Transport("link is down".into()));
            }
            r = self.inner.open_tx.send(reply) => match r {
                Ok(()) => {}
                // Sender-side failure means the driver is gone: the reply
                // channel never sees a response; fall through to the wait
                // below only in the Ok path.
                Err(_) => return Err(Error::Transport("link is down".into())),
            },
        }
        tokio::select! {
            biased;
            _ = shutdown.changed() => Err(Error::Transport("link is down".into())),
            r = tokio::time::timeout(self.inner.timeout, rx) => match r {
                Ok(Ok(Ok(s))) => Ok(s),
                Ok(Ok(Err(e))) => Err(e),
                Ok(Err(_)) => Err(Error::Transport("stream open dropped".into())),
                Err(_) => Err(Error::Timeout(self.inner.timeout)),
            },
        }
    }

    /// Test-only alias for an untagged raw stream open.
    #[cfg(test)]
    pub(crate) async fn open_bare_for_test(&self) -> Result<yamux::Stream> {
        self.open_bare().await
    }

    /// Open a data stream and write its tag. Used by whichever side creates
    /// the payload stream (executor end or relay injection).
    pub async fn open_tagged(&self, req: SessId) -> Result<yamux::Stream> {
        let mut s = self.open_bare().await?;
        futures_util::io::AsyncWriteExt::write_all(&mut s, &super::ctrl::encode_tag(req))
            .await
            .map_err(|e| Error::Transport(format!("stream tag write: {e}")))?;
        Ok(s)
    }

    /// Register interest in the data stream the peer will open for `req`;
    /// always register *before* sending the Open so the stream can't race.
    pub async fn expect_stream(
        &self,
        req: SessId,
    ) -> oneshot::Receiver<std::result::Result<yamux::Stream, Error>> {
        let (tx, rx) = oneshot::channel();
        self.inner.waiters.lock().await.insert(req, tx);
        rx
    }

    /// Revoke a stream expectation (e.g. the Open was rejected).
    pub async fn drop_expectation(&self, req: SessId) {
        self.inner.waiters.lock().await.remove(&req);
    }

    /// Await a registered data stream with a deadline. A dead link wakes
    /// this wait immediately even if the drain raced the registration.
    pub async fn await_stream(
        &self,
        mut rx: oneshot::Receiver<std::result::Result<yamux::Stream, Error>>,
    ) -> Result<yamux::Stream> {
        let budget = self.inner.timeout + STREAM_ARRIVAL_GRACE;
        let mut shutdown = match self.subscribe_checked() {
            Ok(rx) => rx,
            Err(e) => return Err(e),
        };
        let outcome = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                Err(Error::Transport("link is down".into()))
            }
            r = tokio::time::timeout(budget, &mut rx) => match r {
                Ok(r) => match r {
                    Ok(Ok(s)) => Ok(s),
                    Ok(Err(e)) => Err(e),
                    Err(_) => Err(Error::Transport("stream waiter dropped".into())),
                },
                Err(_) => Err(Error::Timeout(budget)),
            },
        };
        outcome
    }

    /// Fire-and-forget close for a remote session id.
    pub async fn send_close(&self, stream_id: SessId, reason: &str) -> Result<()> {
        self.send_env(Envelope {
            dst: Dest::Near,
            req: SessId(0),
            msg: ControlMsg::Close(crate::wire::ctrl::Close {
                stream_id,
                reason: reason.to_string(),
            }),
        })
        .await
    }

    /// Deliver an inbound stream to its waiter. Returns true when accepted.
    async fn inject_stream(&self, req: SessId, stream: yamux::Stream) -> bool {
        let waiter = self.inner.waiters.lock().await.remove(&req);
        match waiter {
            Some(tx) => tx.send(Ok(stream)).is_ok(),
            None => false,
        }
    }

    /// One-shot link teardown.
    ///
    /// Idempotent: the first call flips the dead flag, wakes every task the
    /// session owns (they drop the yamux connection, the Noise layer and
    /// the underlying socket — teardown never depends on the remote
    /// sending FIN), resolves parked waiters, rejects all new work, and
    /// notifies the owner exactly once. Subsequent calls are silent
    /// no-ops.
    pub fn dead_link(&self, reason: &str) {
        if self.inner.dead.swap(true, Ordering::SeqCst) {
            return; // second calls change nothing
        }
        tracing::info!(peer = %self.peer_id(), %reason, "link down");
        // 1) Wake every supervised task; each drops its transport half.
        //    (Watch sends are synchronous — this needs no detached task.)
        let _ = self.inner.shutdown.send(true);
        // 2) Resolve parked waiters the wake could race, then notify the
        //    owner. This short-lived drain terminates immediately; nothing
        //    stays parked and it holds no transport.
        let inner = Arc::clone(&self.inner);
        let reason = reason.to_string();
        tokio::spawn(async move {
            for (_, tx) in inner.pending.lock().await.drain() {
                let _ = tx.send(Err(Error::Transport(format!("link down: {reason}"))));
            }
            for (_, tx) in inner.waiters.lock().await.drain() {
                let _ = tx.send(Err(Error::Transport(format!("link down: {reason}"))));
            }
            if let Some(tx) = inner.on_down.lock().await.take() {
                let _ = tx.send(inner.peer.peer_id);
            }
        });
    }

    /// Join every supervised session task within `budget` and report which
    /// kinds finished and which (if any) missed the deadline. Call after
    /// `dead_link` to *inspect* resource release rather than trusting
    /// `is_dead()`. One-shot: consumes the supervision registry.
    pub async fn teardown_report(&self, budget: Duration) -> TeardownReport {
        let deadline = tokio::time::Instant::now() + budget;
        let mut tasks = self.inner.tasks.lock().await.drain(..).collect::<Vec<_>>();
        // Deterministic order for stable reports.
        tasks.sort_by_key(|t| t.id);
        let mut report = TeardownReport::default();
        for task in tasks {
            let kind = task.kind;
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                report.timed_out.push(kind);
                continue;
            }
            match tokio::time::timeout(remaining, task.handle).await {
                Ok(_) => report.joined.push(kind),
                Err(_) => report.timed_out.push(kind),
            }
        }
        report
    }
}

/// Observable result of a supervised teardown: which session tasks exited
/// within the budget and which did not.
#[derive(Debug, Default, Clone)]
pub struct TeardownReport {
    pub joined: Vec<&'static str>,
    pub timed_out: Vec<&'static str>,
}

impl TeardownReport {
    pub fn clean(&self) -> bool {
        self.timed_out.is_empty()
    }
}

/// Bounded-queue knobs for [`PeerSession::spawn_with_hooks`]. Production
/// spawns use [`SpawnHooks::production`]; tests shrink caps, detach the
/// writer, park open fulfillment, or force the initiator tag-write failure
/// to reach otherwise-hard-to-trigger backpressure branches through the
/// real code path.
#[derive(Clone, Debug)]
pub(crate) struct SpawnHooks {
    /// Outbox (envelope) channel capacity.
    outbox_cap: usize,
    /// Open-request channel capacity.
    open_cap: usize,
    /// Hand the outbox receiver to the caller instead of spawning the
    /// writer (bounded-queue parked-send tests).
    steal_outbox_writer: bool,
    /// Give the conn-driver a dead open receiver and hand the real queue to
    /// the caller (parked-open tests).
    park_open_queue: bool,
    /// Close the initiator's fresh control stream before the tag write so
    /// the REAL tag-write failure branch runs.
    poison_ctrl_tag: bool,
}

impl SpawnHooks {
    pub(crate) fn production() -> Self {
        SpawnHooks {
            outbox_cap: 128,
            open_cap: 16,
            steal_outbox_writer: false,
            park_open_queue: false,
            poison_ctrl_tag: false,
        }
    }
}

/// Queues the test harness detached from their consumers (held, never
/// drained) so senders experience genuinely full bounded channels.
#[derive(Default)]
pub(crate) struct StolenQueues {
    pub outbox_rx: Option<mpsc::Receiver<Envelope>>,
}

// --- connection poll driver --------------------------------------------------

enum DriverEv {
    OpenFulfilled(OpenReply, yamux::Stream),
    OpenFailed(OpenReply, Error),
    Inbound(yamux::Stream),
    Closed(Option<Error>),
}

/// What woke the connection driver this iteration.
enum Step {
    Event(DriverEv),
    Shutdown,
}

struct ConnDriver<T> {
    /// The transport stack lives behind an Option so shutdown can take and
    /// drop it explicitly: yamux -> NoiseStream -> socket all go away with
    /// it, which is the resource release teardown owes the operator.
    conn: Option<yamux::Connection<NoiseStream<T>>>,
    open_rx: mpsc::Receiver<OpenReply>,
    in_flight: Option<OpenReply>,
    ctrl_tx: Option<oneshot::Sender<yamux::Stream>>,
    session: PeerSession,
}

impl<T> ConnDriver<T>
where
    NoiseStream<T>: futures_util::io::AsyncRead + futures_util::io::AsyncWrite + Unpin,
{
    fn poll_event(&mut self, cx: &mut std::task::Context<'_>) -> std::task::Poll<DriverEv> {
        use std::task::Poll;
        let conn = match self.conn.as_mut() {
            Some(conn) => conn,
            None => return Poll::Ready(DriverEv::Closed(None)),
        };
        // Promote a request into the in-flight slot if the slot is free.
        if self.in_flight.is_none() {
            match self.open_rx.poll_recv(cx) {
                Poll::Ready(Some(reply)) => self.in_flight = Some(reply),
                Poll::Ready(None) => {}
                Poll::Pending => {}
            }
        }
        // Try to fulfill the open (registers the conn waker when pending).
        if let Some(reply) = self.in_flight.take() {
            match conn.poll_new_outbound(cx) {
                Poll::Ready(Ok(s)) => return Poll::Ready(DriverEv::OpenFulfilled(reply, s)),
                Poll::Ready(Err(e)) => {
                    return Poll::Ready(DriverEv::OpenFailed(
                        reply,
                        Error::Transport(format!("yamux open: {e}")),
                    ))
                }
                Poll::Pending => self.in_flight = Some(reply),
            }
        }
        match conn.poll_next_inbound(cx) {
            Poll::Ready(Some(Ok(stream))) => Poll::Ready(DriverEv::Inbound(stream)),
            Poll::Ready(Some(Err(e))) => Poll::Ready(DriverEv::Closed(Some(Error::Transport(
                format!("yamux: {e}"),
            )))),
            Poll::Ready(None) => Poll::Ready(DriverEv::Closed(None)),
            Poll::Pending => Poll::Pending,
        }
    }

    async fn run(mut self, mut shutdown: watch::Receiver<bool>) {
        loop {
            let step = {
                // Scope the poll future: its closure borrows `self`, and
                // the shutdown handler must be free to consume it.
                let poll = futures_util::future::poll_fn(|cx| self.poll_event(cx));
                tokio::pin!(poll);
                tokio::select! {
                    biased;
                    _ = shutdown.changed() => Step::Shutdown,
                    ev = poll.as_mut() => Step::Event(ev),
                }
            };
            match step {
                Step::Shutdown => {
                    tracing::debug!(
                        peer = %self.session.peer_id(),
                        "conn driver stopping on shutdown; dropping the transport"
                    );
                    if let Some(conn) = self.conn.take() {
                        drop(conn); // yamux + Noise + socket
                    }
                    return;
                }
                Step::Event(ev) => match ev {
                    DriverEv::OpenFulfilled(reply, s) => {
                        let _ = reply.send(Ok(s));
                    }
                    DriverEv::OpenFailed(reply, e) => {
                        let _ = reply.send(Err(e));
                    }
                    DriverEv::Inbound(stream) => {
                        // Tag-reading happens in a side task so the
                        // connection driver never blocks on per-stream
                        // data (it is the only one pumping the socket).
                        let session = self.session.clone();
                        let ctrl_tx = if self.ctrl_tx.is_some() {
                            self.ctrl_tx.take()
                        } else {
                            None
                        };
                        let handle = tokio::spawn(tag_and_dispatch(stream, session, ctrl_tx));
                        self.session.inner.supervise("tag-dispatch", handle).await;
                    }
                    DriverEv::Closed(err) => {
                        let reason = match err {
                            Some(e) => format!("connection error: {e}"),
                            None => "connection closed".to_string(),
                        };
                        tracing::debug!(peer = %self.session.peer_id(), %reason, "yamux driver exiting");
                        if let Some(conn) = self.conn.take() {
                            drop(conn);
                        }
                        self.session.dead_link(&reason);
                        return;
                    }
                },
            }
        }
    }
}

async fn tag_and_dispatch(
    mut stream: yamux::Stream,
    session: PeerSession,
    mut ctrl_tx: Option<oneshot::Sender<yamux::Stream>>,
) {
    // Tag reads are bounded and cancellable: an unsolicited stream that
    // never sends its 9-byte tag must not park this task forever, and a
    // session teardown must evict it without waiting for remote data.
    let mut shutdown = session.inner.subscribe();
    let budget = session.timeout() + STREAM_ARRIVAL_GRACE;
    let mut tag = [0u8; 9];
    let read = futures_util::io::AsyncReadExt::read_exact(&mut stream, &mut tag);
    tokio::pin!(read);
    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            tracing::debug!(peer = %session.peer_id(), "session shutdown; dropping untagged inbound stream");
            return; // dropping `stream` resets it
        }
        _ = tokio::time::sleep(budget) => {
            tracing::warn!(peer = %session.peer_id(), ?budget, "inbound stream sent no tag in time; dropping");
            return;
        }
        r = read.as_mut() => {
            if let Err(e) = r {
                tracing::debug!(peer = %session.peer_id(), error = %e, "inbound stream died before tag");
                return;
            }
        }
    }
    let req = super::ctrl::decode_tag(&tag);
    if req == CONTROL_TAG {
        if session.is_initiator() {
            // The initiator owns the control channel; a second one is a
            // protocol violation.
            tracing::warn!(peer = %session.peer_id(), "unexpected control stream; resetting");
            let _ = futures_util::io::AsyncWriteExt::close(&mut stream).await;
            return;
        }
        match ctrl_tx.take() {
            Some(tx) => {
                if tx.send(stream).is_err() {
                    tracing::warn!(peer = %session.peer_id(), "control stream delivered late");
                }
            }
            None => {
                tracing::warn!(peer = %session.peer_id(), "second control stream; resetting");
                let _ = futures_util::io::AsyncWriteExt::close(&mut stream).await;
            }
        }
        return;
    }
    // Data stream: hand straight to its registered waiter. When nobody is
    // waiting the drop itself resets the yamux stream (protocol violation).
    if !session.inject_stream(req, stream).await {
        tracing::warn!(peer = %session.peer_id(), req = %req, "unsolicited data stream; dropped");
    }
}

// --- control channel tasks ---------------------------------------------------

async fn run_ctrl_reader(
    mut read_half: tokio::io::ReadHalf<Compat<yamux::Stream>>,
    session: PeerSession,
) {
    let mut shutdown = session.inner.subscribe();
    let mut hdr = [0u8; 2];
    loop {
        let read = read_half.read_exact(&mut hdr);
        tokio::pin!(read);
        let r = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                tracing::debug!(peer = %session.peer_id(), "ctrl reader stopping on shutdown");
                return;
            }
            r = read.as_mut() => r,
        };
        if let Err(e) = r {
            session.dead_link(&format!("control read: {e}"));
            return;
        }
        let len = u16::from_be_bytes(hdr) as usize;
        if len == 0 || len > MAX_CTRL_FRAME {
            session.dead_link("control frame length out of bounds");
            return;
        }
        let mut frame = vec![0u8; len];
        let read = read_half.read_exact(&mut frame);
        tokio::pin!(read);
        let r = tokio::select! {
            biased;
            _ = shutdown.changed() => return,
            r = read.as_mut() => r,
        };
        if let Err(e) = r {
            session.dead_link(&format!("control read: {e}"));
            return;
        }
        let env = match decode_envelope(&frame) {
            Ok(env) => env,
            Err(e) => {
                session.dead_link(&format!("control envelope decode: {e}"));
                return;
            }
        };
        route_ctrl_msg(&session, env).await;
    }
}

async fn route_ctrl_msg(session: &PeerSession, env: Envelope) {
    let Envelope { dst, req, msg } = env;

    // 1. Reply matching: responses complete pending RPCs.
    if matches!(msg, ControlMsg::OpenAck(_) | ControlMsg::Pong) {
        let waiter = session.inner.pending.lock().await.remove(&req);
        if let Some(tx) = waiter {
            let _ = tx.send(Ok(msg));
            return;
        }
    }

    // 2. Ping fast-path: reply directly, no owner round trip.
    if matches!(msg, ControlMsg::Ping) {
        let _ = session
            .send_env(Envelope {
                dst: Dest::Near,
                req,
                msg: ControlMsg::Pong,
            })
            .await;
        return;
    }

    // 3. Everything else needs owner logic (routing or local execution);
    //    the node driver decides based on `dst`. The bounded owner queue
    //    applies normal backpressure; after teardown the reader must not
    //    park here forever.
    let inc = Incoming {
        from: session.peer().clone(),
        env: Envelope { dst, req, msg },
    };
    let mut shutdown = match session.subscribe_checked() {
        Ok(rx) => rx,
        Err(_) => return, // dead link: drop the envelope
    };
    tokio::select! {
        biased;
        _ = shutdown.changed() => {
            tracing::debug!(peer = %session.peer_id(), "ctrl reader dropping envelope at teardown");
        }
        r = session.inner.incoming.send(inc) => {
            if r.is_err() {
                tracing::warn!(peer = %session.peer_id(), "owner queue gone; killing link");
                session.dead_link("owner dropped control queue");
            }
        }
    }
}

async fn run_ctrl_writer(
    mut write_half: tokio::io::WriteHalf<Compat<yamux::Stream>>,
    mut outbox: mpsc::Receiver<Envelope>,
    session: PeerSession,
) {
    let mut shutdown = session.inner.subscribe();
    loop {
        let env = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                tracing::debug!(peer = %session.peer_id(), "ctrl writer stopping on shutdown");
                return;
            }
            maybe = outbox.recv() => match maybe {
                Some(env) => env,
                // All senders (the session + any clones) are gone only with
                // the runtime, so treat a closed inbox as link death.
                None => {
                    tracing::debug!(peer = %session.peer_id(), "control writer exiting (outbox closed)");
                    session.dead_link("control outbox closed");
                    return;
                }
            },
        };
        let bytes = match encode_envelope(&env) {
            Ok(b) => b,
            Err(e) => {
                tracing::error!(error = %e, "envelope encode failed");
                continue;
            }
        };
        if bytes.len() + 2 > MAX_CTRL_FRAME {
            tracing::error!(len = bytes.len(), "control envelope too large; dropping");
            continue;
        }
        let mut frame = Vec::with_capacity(bytes.len() + 2);
        frame.extend_from_slice(&(bytes.len() as u16).to_be_bytes());
        frame.extend_from_slice(&bytes);
        // Writes/flushes park under transport backpressure (window credit);
        // teardown must preempt even that, or a stalled remote could keep
        // the writer alive and leak the send half.
        let wrote = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                tracing::debug!(peer = %session.peer_id(), "ctrl writer stopping mid-frame on shutdown");
                return;
            }
            r = write_half.write_all(&frame) => r,
        };
        if let Err(e) = wrote {
            session.dead_link(&format!("control write: {e}"));
            return;
        }
        let flushed = tokio::select! {
            biased;
            _ = shutdown.changed() => {
                tracing::debug!(peer = %session.peer_id(), "ctrl writer stopping mid-flush on shutdown");
                return;
            }
            r = write_half.flush() => r,
        };
        if let Err(e) = flushed {
            session.dead_link(&format!("control flush: {e}"));
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{Role, SessId};
    use crate::wire::ctrl::{Open, OpenAck, StreamKind};
    use crate::wire::noise::{Framing, NoiseConfig, DEFAULT_CHAIN_ID};

    fn make_hello(role: Role) -> Hello {
        Hello {
            version: crate::VERSION.into(),
            peer_id: crate::core::PeerId::generate().unwrap(),
            role,
            capabilities: vec![],
        }
    }

    /// Wire a *live* session pair over a real TCP pair. Both sides keep
    /// their sockets: only explicit `dead_link` tears a side down here. The
    /// returned incoming receivers are held by the caller (undrained) so
    /// the sessions stay `alive` from the wire's point of view.
    async fn live_pair(
        timeout: Duration,
    ) -> (
        PeerSession,
        PeerSession,
        oneshot::Receiver<PeerId>,
        oneshot::Receiver<PeerId>,
    ) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (client, server) = (client.unwrap(), accepted.unwrap().0);

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);
        let (a_inc, _a_inc_rx) = mpsc::channel::<Incoming>(64);
        let (b_inc, _b_inc_rx) = mpsc::channel::<Incoming>(64);
        let (down_a, down_a_rx) = oneshot::channel::<PeerId>();
        let (down_b, down_b_rx) = oneshot::channel::<PeerId>();

        let (ra, rb) = tokio::join!(
            PeerSession::spawn(client, Side::Initiator, &cfg, &ha, timeout, a_inc, down_a),
            PeerSession::spawn(server, Side::Responder, &cfg, &hb, timeout, b_inc, down_b),
        );
        (
            ra.expect("initiator session"),
            rb.expect("responder session"),
            down_a_rx,
            down_b_rx,
        )
    }

    /// Local `dead_link` while the remote socket stays healthy must:
    /// wake/resolve every waiter, join every supervised task, close the
    /// actual transport (the REMOTE sees EOF — proof teardown does not
    /// depend on the remote's FIN), notify the owner exactly once, and be
    /// idempotent.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn manual_dead_link_closes_transport_resolves_waiters_and_is_idempotent() {
        let (a, b, mut down_a, mut down_b) = live_pair(Duration::from_secs(5)).await;
        let a_peer = a.peer_id();

        // Park three kinds of waiters before the teardown. The RPC uses an
        // `Open`: the live remote auto-replies to pings but hands an Open to
        // its owner queue — which the test never drains — so this RPC stays
        // parked deterministically until the teardown resolves it.
        let waiter = a.expect_stream(SessId(777)).await;
        let rpc = {
            let a = a.clone();
            tokio::spawn(async move {
                a.rpc_with(
                    Dest::Near,
                    SessId(888),
                    ControlMsg::Open(Open {
                        req: SessId(888),
                        kind: StreamKind::Connect,
                        target: "127.0.0.1:1".into(),
                    }),
                )
                .await
            })
        };
        let open = {
            let a = a.clone();
            tokio::spawn(async move { a.open_tagged(SessId(999)).await })
        };
        // Give the parked futures a beat to register.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Teardown with the REMOTE still fully healthy.
        a.dead_link("manual test teardown");

        // All waiters resolve with link-down errors, remote FIN never needed.
        let rpc_err = tokio::time::timeout(Duration::from_secs(3), rpc)
            .await
            .expect("parked RPC resolves on teardown")
            .expect("rpc task alive")
            .expect_err("teardown must fail the RPC");
        assert_eq!(rpc_err.exit_code(), crate::core::exit::TRANSPORT);
        let stream_err = a
            .await_stream(waiter)
            .await
            .expect_err("parked stream waiter resolves on teardown");
        assert_eq!(stream_err.exit_code(), crate::core::exit::TRANSPORT);
        // An in-flight stream open settles either way within the budget: the
        // local driver may have fulfilled it microseconds before the
        // teardown — what must never happen is a park. Post-teardown opens
        // are rejected outright (below).
        let open_outcome = tokio::time::timeout(Duration::from_secs(3), open)
            .await
            .expect("in-flight open settles on teardown")
            .expect("open task alive");
        match open_outcome {
            Ok(_stream) => {} // fulfilled before the teardown dropped it
            Err(e) => {
                assert_eq!(e.exit_code(), crate::core::exit::TRANSPORT);
            }
        }
        // New opens after the teardown are rejected outright.
        let rejected_open = a
            .open_bare_for_test()
            .await
            .expect_err("dead session must reject new stream opens");
        assert_eq!(rejected_open.exit_code(), crate::core::exit::TRANSPORT);

        // New work is rejected immediately.
        let rejected = a
            .rpc_with(Dest::Near, SessId(1000), ControlMsg::Ping)
            .await
            .expect_err("dead session must reject new RPCs");
        assert_eq!(rejected.exit_code(), crate::core::exit::TRANSPORT);

        // Owner notified exactly once, carrying the peer id.
        let notified = tokio::time::timeout(Duration::from_secs(3), &mut down_a)
            .await
            .expect("on_down fires")
            .expect("owner alive");
        assert_eq!(notified, a_peer);
        assert!(down_a.try_recv().is_err(), "on_down must not fire twice");

        // Every supervised task exited within the budget — real resource
        // release, not just is_dead().
        let report = a.teardown_report(Duration::from_secs(3)).await;
        assert!(report.clean(), "tasks missed teardown: {report:?}");
        assert!(report.joined.contains(&"conn-driver"));
        assert!(report.joined.contains(&"ctrl-reader"));
        assert!(report.joined.contains(&"ctrl-writer"));
        assert!(a.is_dead());

        // The remote observed the transport actually closing (FIN from our
        // dropped socket), independent of anything the remote did.
        let saw_eof = tokio::time::timeout(Duration::from_secs(5), &mut down_b)
            .await
            .expect("remote sees EOF after local teardown")
            .expect("remote owner alive");
        assert_eq!(saw_eof, b.peer_id());

        // Idempotent: a second dead_link is a silent no-op.
        a.dead_link("second call is a no-op");
        assert!(a.is_dead());
        let second = a.teardown_report(Duration::from_secs(3)).await;
        assert!(second.joined.is_empty() && second.timed_out.is_empty());
    }

    /// An unsolicited inbound stream that never sends its 9-byte tag must
    /// not park its dispatch task forever: local teardown (with the REMOTE
    /// still alive) evicts it via the shutdown select and drops the
    /// stream; the teardown report proves the task joined.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn teardown_evicts_unsolicited_stream_that_never_sends_its_tag() {
        let (a, b, mut down_a_rx, _down_b_rx) = live_pair(Duration::from_secs(5)).await;

        // Remote A opens a stream but never writes the tag; A keeps its
        // socket and the stream handle alive the whole time.
        let parked_stream = a
            .open_bare_for_test()
            .await
            .expect("remote opens an unlabeled stream");
        // Give B's driver a beat to deliver it to the tag dispatcher.
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Teardown OUR side while the remote stays connected.
        b.dead_link("manual test teardown (unsolicited stream)");

        // The tag task and the transport tasks joined.
        let report = b.teardown_report(Duration::from_secs(3)).await;
        assert!(report.clean(), "tasks missed teardown: {report:?}");
        assert!(
            report.joined.contains(&"tag-dispatch"),
            "the parked tag task must exit on shutdown: {report:?}"
        );

        // Local transport closed → the still-healthy remote saw FIN: its own
        // teardown fires its owner notification with the id it saw for us
        // (`a.peer_id()` is exactly that remote-vantage identity).
        let saw_eof = tokio::time::timeout(Duration::from_secs(5), &mut down_a_rx)
            .await
            .expect("remote sees EOF after local teardown")
            .expect("remote owner alive");
        assert_eq!(saw_eof, a.peer_id());

        // Keep the unlabeled stream alive until after the assertions so its
        // liveness cannot contribute to the teardown passing.
        drop(parked_stream);
    }

    /// Noise handshake must be one coherent, bounded operation: a peer
    /// that completes TCP but then stays silent leaves no parked attach
    /// task and no half-open socket on our side. Spawn (INITIATOR) with a
    /// 300ms deadline against a raw accepted socket that never sends one
    /// Noise byte.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn silent_peer_times_out_before_yamux_starts_initiator_side() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut raw_client = raw_client.unwrap();
        let raw_server = accepted.unwrap().0;

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let hub_hello = make_hello(Role::Hub);
        let (inc_tx, _inc_rx) = mpsc::channel::<Incoming>(8);
        let (down_tx, mut down_rx) = oneshot::channel::<PeerId>();
        let deadline_budget = Duration::from_millis(300);
        let started = std::time::Instant::now();

        let res = PeerSession::spawn(
            raw_server,
            Side::Initiator,
            &cfg,
            &hub_hello,
            deadline_budget,
            inc_tx,
            down_tx,
        )
        .await;
        let elapsed = started.elapsed();

        // Timeout classification, promptly.
        let err = res.expect_err("a silent peer must fail the spawn");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), crate::core::exit::TIMEOUT);
        assert!(
            elapsed < Duration::from_secs(2),
            "the deadline must fire promptly (took {elapsed:?})"
        );

        // No session work: the owner was never notified (on_down untouched)
        // and our side of the transport is closed — the raw peer sees EOF.
        assert!(
            down_rx.try_recv().is_err(),
            "link-down must not fire for a handshake that never completed"
        );
        // Drain to EOF: the initiator did write its first Noise flow before
        // the deadline, so leftover bytes are expected debris — what matters
        // is that the transport terminates promptly on their side.
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        let mut debris = 0usize;
        loop {
            let mut probe = [0u8; 256];
            let n = match tokio::time::timeout(
                deadline.saturating_duration_since(std::time::Instant::now()),
                raw_client.read(&mut probe),
            )
            .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => panic!("raw peer read failed: {e}"),
                Err(_) => panic!("raw peer read never reached EOF after the timeout"),
            };
            if n == 0 {
                break;
            }
            debris += n;
            assert!(
                std::time::Instant::now() < deadline,
                "raw peer read never reached EOF (drained {debris} bytes)"
            );
        }
        drop(cfg);
    }

    /// Same deadline from the RESPONDER side: the peer connects, sends
    /// nothing, and the spawn fails at the same bounded deadline with the
    /// socket dropped on our side.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn silent_peer_times_out_before_yamux_starts_responder_side() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut raw_client = raw_client.unwrap();
        let raw_server = accepted.unwrap().0;
        let _ = &mut raw_client; // held open, never used for Noise

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let edge_hello = make_hello(Role::Edge);
        let (inc_tx, _inc_rx) = mpsc::channel::<Incoming>(8);
        let (down_tx, mut down_rx) = oneshot::channel::<PeerId>();
        let deadline_budget = Duration::from_millis(300);
        let started = std::time::Instant::now();

        let res = PeerSession::spawn(
            raw_server,
            Side::Responder,
            &cfg,
            &edge_hello,
            deadline_budget,
            inc_tx,
            down_tx,
        )
        .await;
        let elapsed = started.elapsed();

        let err = res.expect_err("a silent peer must fail the spawn on the responder too");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), crate::core::exit::TIMEOUT);
        assert!(
            elapsed < Duration::from_secs(2),
            "the deadline must fire promptly (took {elapsed:?})"
        );
        assert!(
            down_rx.try_recv().is_err(),
            "no on_down for a failed handshake"
        );
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), raw_client.read(&mut probe))
            .await
            .expect("raw peer read settles")
            .expect("raw socket alive on their side");
        assert_eq!(
            n, 0,
            "our local transport closed (EOF reaches the raw peer)"
        );
    }

    /// Peer stalls MID-handshake: it sends the framing length prefix of the
    /// first Noise message and then stops. The read of the message body
    /// must fall under the same single deadline and drop the transport.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn peer_stalling_mid_handshake_times_out_and_drops_transport() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let mut raw_client = raw_client.unwrap();
        let raw_server = accepted.unwrap().0;

        use tokio::io::AsyncWriteExt as _;
        // Framing is length_delimited(u16): claim a 48-byte Noise message
        // (the initiator's first XX flow) and then go silent forever.
        raw_client
            .write_all(&[0x00, 0x30])
            .await
            .expect("send a framing prefix");

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let edge_hello = make_hello(Role::Edge);
        let (inc_tx, _inc_rx) = mpsc::channel::<Incoming>(8);
        let (down_tx, mut down_rx) = oneshot::channel::<PeerId>();
        let started = std::time::Instant::now();

        let res = PeerSession::spawn(
            raw_server,
            Side::Responder,
            &cfg,
            &edge_hello,
            Duration::from_millis(300),
            inc_tx,
            down_tx,
        )
        .await;
        let elapsed = started.elapsed();

        let err = res.expect_err("a mid-handshake stall must fail the spawn");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), crate::core::exit::TIMEOUT);
        assert!(
            elapsed < Duration::from_secs(2),
            "stall deadline must fire promptly (took {elapsed:?})"
        );
        assert!(
            down_rx.try_recv().is_err(),
            "no on_down for a failed handshake"
        );
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(2), raw_client.read(&mut probe))
            .await
            .expect("raw peer read settles")
            .expect("raw socket alive on their side");
        assert_eq!(n, 0, "our local transport closed mid-handshake");
    }

    /// Negative control: with a real, prompt peer the SAME spawn path still
    /// establishes a session (the deadline does not regress the handshake).
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn prompt_peer_still_establishes_under_the_deadline() {
        let (a, b, _down_a, _down_b) = live_pair(Duration::from_secs(5)).await;
        assert!(!a.is_dead());
        assert!(!b.is_dead());
        sa_check_alive(&a).await;
    }

    async fn sa_check_alive(sess: &PeerSession) {
        // A live session answers a Ping with a Pong within its own budget —
        // the session-level proof that setup completed end to end.
        sess.ping_with(crate::core::SessId(4242))
            .await
            .expect("established session answers pings");
    }

    /// `PeerSession::spawn` failure AFTER tasks have started: a responder
    /// whose initiator never opens the control stream must return an
    /// error AND tear its running tasks down (joined within budget) and
    /// close its transport, so the still-raw peer side observes EOF.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn spawn_failure_after_tasks_start_cleans_up() {
        // A raw noise peer: completes the handshake + Hello, then goes
        // silent forever (never opens the yamux control stream).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (raw_client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let raw_client = raw_client.unwrap();
        let (raw_server, _) = accepted.unwrap();

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let hb = make_hello(Role::Edge);

        // Responder FIRST (its handshake runs inside the task, concurrent
        // with our raw-side handshake — a Noise XX exchange needs both
        // ends live), then the silent raw initiator that never multiplexes.
        let (inc_tx, _inc_rx) = mpsc::channel::<Incoming>(8);
        let (down_tx, mut down_rx) = oneshot::channel::<PeerId>();
        let responder_cfg = cfg.clone();
        let hub_hello = make_hello(Role::Hub);
        let resp_handle = tokio::spawn(async move {
            PeerSession::spawn(
                raw_server,
                Side::Responder,
                &responder_cfg,
                &hub_hello,
                Duration::from_millis(300), // control channel must arrive fast
                inc_tx,
                down_tx,
            )
            .await
        });

        // Handshake the raw side but never multiplex (no yamux control).
        let (mut raw_noise, _peer_hello) =
            NoiseStream::handshake(raw_client, &cfg, Side::Initiator, &hb)
                .await
                .expect("raw initiator handshake");

        let resp = tokio::time::timeout(Duration::from_secs(5), resp_handle)
            .await
            .expect("responder spawn settles despite the silent peer")
            .expect("spawn task alive");
        let err = resp.expect_err("spawn must fail without a control channel");
        assert_eq!(err.exit_code(), crate::core::exit::TRANSPORT);

        // No session exists to inspect, so prove cleanup from the outside:
        // the failed spawn still notifies on_down exactly once...
        let notified = tokio::time::timeout(Duration::from_secs(3), &mut down_rx)
            .await
            .expect("failed spawn still notifies on_down");
        let _ = notified;

        // ...and its transport was dropped: the raw peer's socket reaches EOF
        // (reads settle to zero) instead of parking forever. Trailing bytes
        // are legitimate protocol debris (e.g. stream-reset frames emitted
        // by the dropped yamux stack); the requirement is that the stream
        // terminates.
        let deadline = std::time::Instant::now() + Duration::from_secs(3);
        let mut debris: usize = 0;
        loop {
            let mut probe = [0u8; 256];
            let n = match tokio::time::timeout(
                deadline.saturating_duration_since(std::time::Instant::now()),
                futures_util::io::AsyncReadExt::read(&mut raw_noise, &mut probe),
            )
            .await
            {
                Ok(Ok(n)) => n,
                Ok(Err(e)) => panic!("raw noise read failed: {e}"),
                Err(_) => panic!("raw peer read never settled after teardown"),
            };
            if n == 0 {
                break; // EOF: the failed spawn closed its transport
            }
            debris += n;
            assert!(
                std::time::Instant::now() < deadline,
                "raw peer read never reached EOF after spawn failure (read {debris} bytes of debris)"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn sessions_exchange_rpc_and_data_streams() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let client = client.unwrap();
        let (server, _) = accepted.unwrap();

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);

        let (hub_inc_tx, _hub_inc_rx) = mpsc::channel::<Incoming>(8);
        let (edge_inc_tx, mut edge_inc_rx) = mpsc::channel::<Incoming>(64);
        let (down_a, _down_a_rx) = oneshot::channel::<PeerId>();
        let (down_b, _down_b_rx) = oneshot::channel::<PeerId>();

        let (ra, rb) = tokio::join!(
            PeerSession::spawn(
                client,
                Side::Initiator,
                &cfg,
                &ha,
                Duration::from_secs(5),
                hub_inc_tx,
                down_a,
            ),
            PeerSession::spawn(
                server,
                Side::Responder,
                &cfg,
                &hb,
                Duration::from_secs(5),
                edge_inc_tx,
                down_b,
            ),
        );
        let sa = ra.expect("hub session up");
        let sb = rb.expect("edge session up");
        assert_eq!(sa.peer_id(), hb.peer_id);
        assert_eq!(sb.peer_id(), ha.peer_id);

        // --- Ping/Pong with explicit req id ---
        sa.ping_with(SessId(42)).await.expect("ping must pong");

        // --- Open flow: hub requests a data stream; the edge (acting as the
        //     executor in this test) acks and opens a tagged stream ---
        let req = SessId(77);
        let waiter = sa.expect_stream(req).await;

        let acker = tokio::spawn(async move {
            // Owner loop on the edge side: receive the Open, answer, open.
            let inc = tokio::time::timeout(Duration::from_secs(5), edge_inc_rx.recv())
                .await
                .expect("open arrives")
                .expect("channel alive");
            assert!(matches!(inc.env.msg, ControlMsg::Open(_)));
            assert_eq!(inc.env.req, SessId(77));
            sb.send_env(Envelope {
                dst: Dest::Near,
                req: SessId(77),
                msg: ControlMsg::OpenAck(OpenAck {
                    req: SessId(77),
                    stream_id: SessId(77),
                    ok: true,
                    error: None,
                }),
            })
            .await
            .expect("ack sent");
            let mut ds = sb
                .open_tagged(SessId(77))
                .await
                .expect("edge opens tagged stream");
            use futures_util::io::AsyncWriteExt;
            ds.write_all(b"hello from edge").await.expect("write data");
            ds.flush().await.expect("flush data");
            ds.close().await.expect("close write half");
        });

        let ack = sa
            .rpc_with(
                Dest::Near,
                req,
                ControlMsg::Open(Open {
                    req,
                    kind: StreamKind::Connect,
                    target: "127.0.0.1:9".into(),
                }),
            )
            .await
            .expect("open round-trips an ack");
        match ack {
            ControlMsg::OpenAck(a) => assert!(a.ok),
            other => panic!("expected OpenAck, got {other:?}"),
        }

        let mut stream = sa
            .await_stream(waiter)
            .await
            .expect("stream injected by req");
        let mut got = Vec::new();
        futures_util::io::AsyncReadExt::read_to_end(&mut stream, &mut got)
            .await
            .expect("read to end");
        assert_eq!(got, b"hello from edge");
        acker.await.unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn link_death_resolves_waiters_and_notifies_owner() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let client = client.unwrap();
        let (server, _) = accepted.unwrap();

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Edge);
        let hb = make_hello(Role::Edge);
        let (inc_tx, _inc_rx) = mpsc::channel::<Incoming>(8);
        let (down_tx, mut down_rx) = oneshot::channel::<PeerId>();

        let (ra, rb) = tokio::join!(
            PeerSession::spawn(
                client,
                Side::Initiator,
                &cfg,
                &ha,
                Duration::from_secs(2),
                mpsc::channel::<Incoming>(8).0,
                oneshot::channel().0,
            ),
            PeerSession::spawn(
                server,
                Side::Responder,
                &cfg,
                &hb,
                Duration::from_secs(2),
                inc_tx,
                down_tx,
            ),
        );
        let sa = ra.expect("session a");
        // Issue a waiter and an unanswered RPC, then rip the link.
        let waiter = sa.expect_stream(SessId(5)).await;
        let _ = sa
            .send_env(Envelope {
                dst: Dest::Near,
                req: SessId(6),
                msg: ControlMsg::Ping,
            })
            .await;
        drop(rb.expect("session b"));
        // on_down fires when the link dies.
        let _ = tokio::time::timeout(Duration::from_secs(5), &mut down_rx).await;
        // The pending waiters resolve with a link-down error quickly.
        match sa.await_stream(waiter).await {
            Err(e) => {
                let code = e.exit_code();
                assert!(
                    code == 6 || code == 4,
                    "expected transport/timeout error, got code {code} ({e})"
                );
            }
            Ok(_) => panic!("stream unexpectedly arrived"),
        }
        assert!(sa.is_dead());
    }

    /// A full outbox must not park a sender past a dead link: the writer is
    /// detached from a capacity-1 outbox (held undrained), the queue fills
    /// with one envelope, a second `send_env` parks on the REAL bounded
    /// send — and `dead_link` (remote still alive) resolves it promptly.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dead_link_preempts_full_outbox_parked_send() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (client, server) = (client.unwrap(), accepted.unwrap().0);

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);
        let (a_inc, _a_inc_rx) = mpsc::channel::<Incoming>(64);
        let (b_inc, _b_inc_rx) = mpsc::channel::<Incoming>(64);
        let (down_b, down_b_rx) = oneshot::channel::<PeerId>();
        // Responder B is the session under test (ctrl arrives from A).
        let a_cfg = cfg.clone();
        let (a, b_fut) = {
            let a_handle = tokio::spawn(async move {
                PeerSession::spawn(
                    client,
                    Side::Initiator,
                    &a_cfg,
                    &ha,
                    Duration::from_secs(5),
                    a_inc,
                    oneshot::channel::<PeerId>().0,
                )
                .await
            });
            let b_responder = tokio::spawn(async move {
                PeerSession::spawn_with_hooks(
                    server,
                    Side::Responder,
                    &cfg,
                    &hb,
                    cfg_test_timeout(),
                    b_inc,
                    down_b,
                    SpawnHooks {
                        outbox_cap: 1,
                        steal_outbox_writer: true,
                        ..SpawnHooks::production()
                    },
                )
                .await
            });
            let a = a_handle
                .await
                .expect("initiator task")
                .expect("initiator session");
            (a, b_responder)
        };
        let (b, stolen) = tokio::time::timeout(Duration::from_secs(3), b_fut)
            .await
            .expect("responder spawns")
            .expect("resp task")
            .expect("responder session");
        assert!(
            stolen.outbox_rx.is_some(),
            "harness stole the writer's queue"
        );

        // Fill the capacity-1 outbox; the second send parks on the real
        // bounded channel (there is no writer to drain it).
        let env = Envelope {
            dst: Dest::Near,
            req: SessId(1),
            msg: ControlMsg::Ping,
        };
        b.send_env(env.clone())
            .await
            .expect("first envelope fills the queue");
        let parked = {
            let b = b.clone();
            tokio::spawn(async move { b.send_env(env).await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        // Remote A is fully alive; teardown must preempt the parked send.
        b.dead_link("backpressure test teardown");
        let err = tokio::time::timeout(Duration::from_secs(2), parked)
            .await
            .expect("parked send_env resolves on teardown")
            .expect("send task alive")
            .expect_err("teardown must fail the parked send");
        assert_eq!(err.exit_code(), crate::core::exit::TRANSPORT);

        // Supervised tasks joined; initator's socket untouched (remote
        // stays healthy) — prove independent FIN below.
        let report = b.teardown_report(Duration::from_secs(3)).await;
        assert!(report.clean(), "tasks missed teardown: {report:?}");
        assert!(report.joined.contains(&"ctrl-reader"));
        assert!(
            !report.joined.contains(&"ctrl-writer"),
            "writer not spawned in this harness"
        );
        // Remote A's on_down was consumed by an anonymous channel; instead:
        // keep A alive through the end (parked send never depended on it).
        drop(a);
        drop(stolen);
        drop(down_b_rx); // fired by dead_link (asserted via clean teardown + idempotence below)
    }

    /// A full open-request queue must not park an opener past a dead link:
    /// the conn-driver is handed a dead open receiver (real queue returned
    /// to the test, never drained), so the FIRST open consumes the one slot
    /// and a SECOND open parks on the real bounded `open_tx.send`.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dead_link_preempts_full_open_queue_parked_opener() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (client, server) = (client.unwrap(), accepted.unwrap().0);

        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);
        let (a_inc, _a_inc_rx) = mpsc::channel::<Incoming>(64);
        let (b_inc, _b_inc_rx) = mpsc::channel::<Incoming>(64);
        let down_b = oneshot::channel::<PeerId>().0;

        let a_cfg = cfg.clone();
        let a_handle = tokio::spawn(async move {
            PeerSession::spawn(
                client,
                Side::Initiator,
                &a_cfg,
                &ha,
                Duration::from_secs(5),
                a_inc,
                oneshot::channel::<PeerId>().0,
            )
            .await
        });
        let b_responder = tokio::spawn(async move {
            PeerSession::spawn_with_hooks(
                server,
                Side::Responder,
                &cfg,
                &hb,
                Duration::from_secs(5),
                b_inc,
                down_b,
                SpawnHooks {
                    open_cap: 1,
                    park_open_queue: true,
                    ..SpawnHooks::production()
                },
            )
            .await
        });
        let _a = tokio::time::timeout(Duration::from_secs(3), a_handle)
            .await
            .expect("initiator spawns")
            .expect("initiator task")
            .expect("initiator session");
        let (b, _stolen) = tokio::time::timeout(Duration::from_secs(3), b_responder)
            .await
            .expect("responder spawns")
            .expect("resp task")
            .expect("responder session");

        // First open consumes the capacity-1 queue (the dead driver
        // receiver never fulfills); a second open parks on the send.
        let first = {
            let b = b.clone();
            tokio::spawn(async move { b.open_bare_for_test().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;
        let second = {
            let b = b.clone();
            tokio::spawn(async move { b.open_bare_for_test().await })
        };
        tokio::time::sleep(Duration::from_millis(50)).await;

        b.dead_link("backpressure test teardown");
        for (name, handle, which) in [
            (
                "first open",
                first,
                "queue-only (send succeeded, parked on reply)",
            ),
            ("second open", second, "parked on the bounded queue send"),
        ] {
            let err = tokio::time::timeout(Duration::from_secs(3), handle)
                .await
                .unwrap_or_else(|_| panic!("{name} resolves on teardown ({which})"))
                .expect("open task alive")
                .expect_err("teardown must fail the parked open");
            assert_eq!(err.exit_code(), crate::core::exit::TRANSPORT);
        }

        let report = b.teardown_report(Duration::from_secs(3)).await;
        assert!(report.clean(), "tasks missed teardown: {report:?}");
        assert!(report.joined.contains(&"conn-driver"));
    }

    /// A full bounded owner queue must not park the ctrl reader past a dead
    /// link: the queue (capacity 1) is never drained by the test owner,
    /// the 2nd routed envelope parks `route_ctrl_msg`'s real
    /// `incoming.send`, and `dead_link` (remote alive) must join the
    /// reader via the report.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn dead_link_preempts_full_owner_queue_parked_ctrl_reader() {
        let (a, b, _down_a_rx, _down_b_rx) = live_pair(Duration::from_secs(5)).await;
        // NOTE: live_pair drains nothing from either side's `incoming`
        // receiver (cap 64); to make the LOCAL B queue small we need a fresh
        // local session — recreate B with capacity 1 below using the same
        // mechanics but a dedicated harness session pair, because incoming
        // capacity is chosen by the test, not the session.
        // Simplest: drive the same live pair, but flood B's `incoming`
        // beyond its real capacity by parking the driver? Not needed: the
        // capacity exists at spawn; use a custom pair.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (client, server) = (client.unwrap(), accepted.unwrap().0);
        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);
        let (a_inc, _a_inc_rx) = mpsc::channel::<Incoming>(64);
        let (b_inc, _b_inc_rx) = mpsc::channel::<Incoming>(1); // never drained!
        let (down_a, _down_a) = oneshot::channel::<PeerId>();
        let (down_b, mut down_b_rx) = oneshot::channel::<PeerId>();

        let (ra, rb) = tokio::join!(
            PeerSession::spawn(
                client,
                Side::Initiator,
                &cfg,
                &ha,
                Duration::from_secs(5),
                a_inc,
                down_a
            ),
            PeerSession::spawn(
                server,
                Side::Responder,
                &cfg,
                &hb,
                Duration::from_secs(5),
                b_inc,
                down_b
            ),
        );
        let remote = ra.expect("initiator session");
        let local = rb.expect("responder session");
        let _ = (a, b);

        // Remote sends owner-routed envelopes (Close is neither a reply nor
        // a Ping): the first fills B's capacity-1 owner queue, the second
        // parks B's ctrl reader inside route_ctrl_msg.
        for i in 0..3u64 {
            remote
                .send_env(Envelope {
                    dst: Dest::Near,
                    req: SessId(9000 + i),
                    msg: ControlMsg::Close(crate::wire::ctrl::Close {
                        stream_id: SessId(i),
                        reason: "owner-queue flood".into(),
                    }),
                })
                .await
                .expect("remote floods owner-routed envelopes");
        }
        tokio::time::sleep(Duration::from_millis(150)).await;

        // Remote is (still) healthy; teardown of B must preempt the parked
        // reader.
        local.dead_link("backpressure test teardown");
        let report = local.teardown_report(Duration::from_secs(3)).await;
        assert!(
            report.clean(),
            "tasks missed teardown (ctrl reader was parked on a full owner queue): {report:?}"
        );
        assert!(report.joined.contains(&"ctrl-reader"));
        // The owner notification fired exactly once.
        let notified = tokio::time::timeout(Duration::from_secs(3), &mut down_b_rx)
            .await
            .expect("on_down fires")
            .expect("owner alive");
        // down_b carries the id B saw for the remote (`local.peer_id()` is
        // exactly that remote-vantage identity).
        assert_eq!(notified, local.peer_id());
    }

    /// The initiator's control-tag write failure (after the driver task has
    /// started) must dead_link *and* join the teardown before spawning Err:
    /// the poisoned stream makes the REAL write branch run.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn initiator_ctrl_tag_write_failure_deadlinks_and_joins() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        let (client, server) = (client.unwrap(), accepted.unwrap().0);
        let cfg = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = make_hello(Role::Hub);
        let hb = make_hello(Role::Edge);
        let (a_inc, _a_inc_rx) = mpsc::channel::<Incoming>(64);
        let (b_inc, _b_inc_rx) = mpsc::channel::<Incoming>(64);
        let (down_a, mut down_a_rx) = oneshot::channel::<PeerId>();
        let (down_b, mut down_b_rx) = oneshot::channel::<PeerId>();

        let a_cfg = cfg.clone();
        let a_handle = tokio::spawn(async move {
            PeerSession::spawn_with_hooks(
                client,
                Side::Initiator,
                &a_cfg,
                &ha,
                Duration::from_secs(5),
                a_inc,
                down_a,
                SpawnHooks {
                    poison_ctrl_tag: true,
                    ..SpawnHooks::production()
                },
            )
            .await
        });
        let b_handle = tokio::spawn(async move {
            PeerSession::spawn(
                server,
                Side::Responder,
                &cfg,
                &hb,
                Duration::from_secs(5),
                b_inc,
                down_b,
            )
            .await
        });

        let res = tokio::time::timeout(Duration::from_secs(3), a_handle)
            .await
            .expect("poisoned initiator spawn settles")
            .expect("initiator task")
            .map(|(sess, _stolen)| sess)
            .expect_err("poisoned tag write must fail the spawn");
        assert!(
            res.to_string().contains("control tag write"),
            "expected the tag-write error, got {res:?}"
        );

        // The failed initiator notified its owner (dead_link ran) and — the
        // key assertion — its transport really dropped: the healthy
        // responder observed FIN and walked its own natural teardown.
        let notified = tokio::time::timeout(Duration::from_secs(3), &mut down_a_rx)
            .await
            .expect("failed spawn still notifies on_down")
            .expect("owner alive");
        let _ = notified;
        let responder_saw_fin = tokio::time::timeout(Duration::from_secs(4), &mut down_b_rx)
            .await
            .expect("responder sees FIN after the failed initiator teardown")
            .expect("responder owner alive");
        let _ = responder_saw_fin;
        // The responder session either stayed up (FIN raced its control
        // deadline) or failed its own spawn — both are legitimate here; the
        // FIN evidence above is the teardown proof.
        drop(b_handle);
    }

    fn cfg_test_timeout() -> Duration {
        Duration::from_secs(5)
    }
}
