use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::core::topo::Sync;
use crate::core::{
    CancelToken, Error, PeerId, Result, Role, SessId, SessionKind, SessionRecord,
    SessionTableHandle, TopologyHandle, RPC_TIMEOUT, SESSION_PENDING_TIMEOUT,
};
use crate::wire::ctrl::{
    Close, ControlMsg, Dest, Envelope, Hello, Open, OpenAck, StreamKind, CONTROL_TAG,
};
use crate::wire::links::{LinkClass, LinkSet};
use crate::wire::noise::{Framing, NoiseConfig, Side, DEFAULT_CHAIN_ID};
use crate::wire::session::{Incoming, PeerInfo, PeerSession};

const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_TIMEOUT: Duration = RPC_TIMEOUT;
const PENDING_BINDING_TTL: Duration = Duration::from_secs(60);

pub struct DriverConfig {
    pub own_id: PeerId,
    pub role: Role,
    pub label: Option<String>,
    pub noise: NoiseConfig,
    pub rpc_timeout: Duration,
}

impl DriverConfig {
    pub fn new(own_id: PeerId, role: Role, passwd: &str, label: Option<String>) -> Self {
        DriverConfig {
            own_id,
            role,
            label,
            noise: NoiseConfig::from_passwd(passwd, DEFAULT_CHAIN_ID, Framing::Prefix),
            rpc_timeout: RPC_TIMEOUT,
        }
    }

    pub fn hello(&self) -> Hello {
        let mut capabilities = Vec::new();
        if let Some(label) = &self.label {
            capabilities.push(format!("{}{}", crate::wire::ctrl::CAP_LABEL, label));
        }
        Hello {
            version: crate::VERSION.to_string(),
            peer_id: self.own_id,
            role: self.role,
            capabilities,
        }
    }
}

pub struct OpenCtx {
    pub driver: Arc<NodeDriver>,
    pub session: PeerSession,
    pub from: PeerInfo,
    pub req: SessId,
}

impl OpenCtx {
    pub async fn open_data(&self) -> Result<yamux::Stream> {
        self.session.open_tagged(self.req).await
    }

    pub fn table(&self) -> SessionTableHandle {
        self.driver.table()
    }

    pub fn new_cancel(&self) -> (CancelToken, crate::core::CancelGuard) {
        crate::core::cancel_pair()
    }

    pub fn own_id(&self) -> PeerId {
        self.driver.own_id()
    }
}

#[async_trait::async_trait]
pub trait NodeOps: Send + std::marker::Sync + 'static {
    async fn execute_open(&self, ctx: OpenCtx, open: Open) -> ControlMsg;

    async fn on_link_up(&self, peer: PeerInfo, class: LinkClass) {
        let _ = (peer, class);
    }

    async fn on_topology_dirty(&self) {}

    async fn on_link_down(&self, peer: PeerId, class: LinkClass, pruned: Vec<PeerId>) {
        let _ = (peer, class, pruned);
    }
}

#[derive(Clone, Debug)]
struct Binding {
    in_peer: PeerId,
    in_req: SessId,
    out_peer: PeerId,
    out_req: SessId,
    established: bool,
    created: Instant,
}

impl Binding {
    fn keys(&self) -> [(PeerId, SessId); 2] {
        [(self.in_peer, self.in_req), (self.out_peer, self.out_req)]
    }

    fn out_key(&self) -> (PeerId, SessId) {
        (self.out_peer, self.out_req)
    }
}

struct DriverInner {
    cfg: DriverConfig,
    topo: TopologyHandle,
    table: SessionTableHandle,
    links: LinkSet,
    ops: Arc<dyn NodeOps>,
    reqs: AtomicU64,
    parent: Mutex<Option<PeerId>>,
    root: Mutex<Option<PeerId>>,
    bindings: Mutex<HashMap<(PeerId, SessId), Binding>>,
    sweeper: std::sync::Mutex<Option<tokio::task::JoinHandle<()>>>,
}

impl DriverInner {
    fn insert_binding(&self, b: Binding) {
        let mut map = self.bindings.lock().expect("bindings");
        for key in b.keys() {
            map.insert(key, b.clone());
        }
    }

    fn binding_at(&self, key: (PeerId, SessId)) -> Option<Binding> {
        map_binding(&self.bindings, key)
    }

    fn marks_established(&self, key: (PeerId, SessId)) {
        let mut map = self.bindings.lock().expect("bindings");
        if let Some(b) = map.get_mut(&key) {
            b.established = true;
            let b = b.clone();
            for k in b.keys() {
                map.insert(k, b.clone());
            }
        }
    }

    fn remove_binding(&self, key: (PeerId, SessId), expected: &Binding) -> bool {
        let mut map = self.bindings.lock().expect("bindings");
        match map.get(&key) {
            Some(current)
                if current.in_peer == expected.in_peer
                    && current.in_req == expected.in_req
                    && current.out_peer == expected.out_peer
                    && current.out_req == expected.out_req =>
            {
                for k in current.keys() {
                    map.remove(&k);
                }
                true
            }
            Some(other) => {
                tracing::warn!(
                    key = ?key,
                    in_req = %other.in_req,
                    out_req = %other.out_req,
                    "stale relay teardown skipped; binding already replaced"
                );
                false
            }
            None => false,
        }
    }

    fn sweep_link(&self, peer: PeerId) {
        let mut map = self.bindings.lock().expect("bindings");
        let dead: Vec<Binding> = map
            .values()
            .filter(|b| b.in_peer == peer || b.out_peer == peer)
            .cloned()
            .collect();
        for b in dead {
            for k in b.keys() {
                map.remove(&k);
            }
        }
    }

    fn sweep_stale(&self) {
        let cutoff = Instant::now() - PENDING_BINDING_TTL;
        let mut map = self.bindings.lock().expect("bindings");
        let stale: Vec<Binding> = map
            .values()
            .filter(|b| !b.established && b.created < cutoff)
            .cloned()
            .collect();
        for b in stale {
            for k in b.keys() {
                map.remove(&k);
            }
        }
    }
}

fn map_binding(
    map: &Mutex<HashMap<(PeerId, SessId), Binding>>,
    key: (PeerId, SessId),
) -> Option<Binding> {
    map.lock().expect("bindings").get(&key).cloned()
}

pub struct NodeDriver {
    inner: Arc<DriverInner>,
}

impl std::fmt::Debug for NodeDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NodeDriver")
            .field("own", &self.inner.cfg.own_id)
            .field("role", &self.inner.cfg.role)
            .finish()
    }
}

pub fn spawn_driver(cfg: DriverConfig, ops: Arc<dyn NodeOps>) -> Arc<NodeDriver> {
    let topo = match cfg.role {
        Role::Hub => TopologyHandle::spawn_root(cfg.own_id),
        Role::Edge => TopologyHandle::spawn_detached(cfg.own_id),
    };
    let table = SessionTableHandle::spawn(SESSION_PENDING_TIMEOUT);
    let inner = DriverInner {
        cfg,
        topo,
        table,
        links: LinkSet::new(),
        ops,
        reqs: AtomicU64::new(CONTROL_TAG.0 + 1),
        parent: Mutex::new(None),
        root: Mutex::new(None),
        bindings: Mutex::new(HashMap::new()),
        sweeper: std::sync::Mutex::new(None),
    };
    let drv = NodeDriver {
        inner: Arc::new(inner),
    };
    let weak_sweeper = Arc::downgrade(&drv.inner);
    let sweeper_handle = tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(30));
        tick.tick().await;
        loop {
            tick.tick().await;
            let Some(sweeper) = weak_sweeper.upgrade() else {
                tracing::debug!("binding sweeper exiting: driver registry dropped");
                return;
            };
            sweeper.sweep_stale();
        }
    });
    *drv.inner.sweeper.lock().expect("sweeper slot") = Some(sweeper_handle);
    Arc::new(drv)
}

impl NodeDriver {
    pub fn own_id(&self) -> PeerId {
        self.inner.cfg.own_id
    }

    pub fn role(&self) -> Role {
        self.inner.cfg.role
    }

    pub fn label(&self) -> Option<&str> {
        self.inner.cfg.label.as_deref()
    }

    pub fn hello(&self) -> Hello {
        self.inner.cfg.hello()
    }

    pub fn noise_cfg(&self) -> &NoiseConfig {
        &self.inner.cfg.noise
    }

    pub fn rpc_timeout(&self) -> Duration {
        self.inner.cfg.rpc_timeout
    }

    pub fn topo(&self) -> &TopologyHandle {
        &self.inner.topo
    }

    pub fn table(&self) -> SessionTableHandle {
        self.inner.table.clone()
    }

    pub fn links(&self) -> &LinkSet {
        &self.inner.links
    }

    pub fn parent_peer(&self) -> Option<PeerId> {
        *self.inner.parent.lock().expect("parent")
    }

    pub fn root_peer(&self) -> Option<PeerId> {
        *self.inner.root.lock().expect("root")
    }

    pub fn alloc_req(&self) -> SessId {
        SessId(self.inner.reqs.fetch_add(1, Ordering::Relaxed))
    }

    pub fn take_sweeper_handle(&self) -> Option<tokio::task::JoinHandle<()>> {
        self.inner.sweeper.lock().expect("sweeper slot").take()
    }

    pub async fn attach<T>(self: &Arc<Self>, io: T, dialed: bool) -> Result<PeerSession>
    where
        T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
    {
        let (inc_tx, inc_rx) = mpsc::channel::<Incoming>(256);
        let (down_tx, down_rx) = tokio::sync::oneshot::channel::<PeerId>();

        let sess = PeerSession::spawn(
            io,
            if dialed {
                Side::Initiator
            } else {
                Side::Responder
            },
            &self.inner.cfg.noise,
            &self.hello(),
            self.inner.cfg.rpc_timeout,
            inc_tx,
            down_tx,
        )
        .await?;

        let class = self.classify_link(sess.peer(), dialed)?;
        if class == LinkClass::Parent && self.parent_peer().is_some() {
            sess.dead_link("rejected: edge already has a parent link");
            return Err(Error::Auth("edge already has a parent link".into()));
        }

        self.inner.links.upsert(sess.clone());

        match class {
            LinkClass::Parent => {
                *self.inner.parent.lock().expect("parent") = Some(sess.peer_id());
                let _ = self.inner.topo.set_uplink(Some(sess.peer_id())).await;
                if sess.peer().role == Role::Hub {
                    *self.inner.root.lock().expect("root") = Some(sess.peer_id());
                }
                self.after_topology_change().await;
            }
            LinkClass::Child => {
                tracing::debug!(peer = %sess.peer_id(), "attach: child link up; will resync");
                let changed = self
                    .inner
                    .topo
                    .link_up_child(sess.peer_id(), sess.peer().label.clone())
                    .await
                    .map(|r| r.changed)
                    .map_err(|e| {
                        sess.dead_link("topology rejected the link");
                        Error::Topology(format!("{e}"))
                    })?;
                let _ = changed;
                self.after_topology_change().await;
            }
        }

        let dispatcher_drv = Arc::clone(self);
        tokio::spawn(async move {
            dispatch_loop(dispatcher_drv, inc_rx).await;
        });
        let watch_drv = Arc::clone(self);
        tokio::spawn(async move {
            if let Ok(peer) = down_rx.await {
                watch_drv.on_link_dead(peer).await;
            }
        });
        let ping_drv = Arc::clone(self);
        let ping_sess = sess.clone();
        tokio::spawn(async move {
            ping_supervisor(ping_drv, ping_sess).await;
        });

        self.inner.ops.on_link_up(sess.peer().clone(), class).await;

        Ok(sess)
    }

    fn classify_link(&self, peer: &PeerInfo, dialed: bool) -> Result<LinkClass> {
        match (self.inner.cfg.role, peer.role) {
            (Role::Hub, Role::Edge) => Ok(LinkClass::Child),
            (Role::Edge, Role::Hub) => Ok(LinkClass::Parent),
            (Role::Edge, Role::Edge) => {
                if dialed {
                    Ok(LinkClass::Parent)
                } else {
                    Ok(LinkClass::Child)
                }
            }
            (Role::Hub, Role::Hub) => Err(Error::Auth(
                "two hubs cannot link: one side must be an edge".into(),
            )),
        }
    }

    pub async fn on_link_dead(self: &Arc<Self>, peer: PeerId) {
        let is_parent = self.parent_peer() == Some(peer);
        let class = if is_parent {
            LinkClass::Parent
        } else {
            LinkClass::Child
        };
        self.inner.links.remove(&peer);
        self.inner.sweep_link(peer);

        let pruned = match class {
            LinkClass::Parent => {
                *self.inner.parent.lock().expect("parent") = None;
                *self.inner.root.lock().expect("root") = None;
                let _ = self.inner.topo.set_uplink(None).await;
                Vec::new()
            }
            LinkClass::Child => self
                .inner
                .topo
                .link_down(peer)
                .await
                .map(|r| r.pruned)
                .unwrap_or_default(),
        };

        for gone in &pruned {
            self.inner.table.cancel_by_peer(*gone).await;
        }
        if !pruned.is_empty() {
            tracing::info!(
                peer = %peer,
                pruned = pruned.len(),
                "pruned peer subtree and related sessions"
            );
        }

        self.inner.ops.on_link_down(peer, class, pruned).await;
        self.after_topology_change().await;
    }

    pub async fn after_topology_change(self: &Arc<Self>) {
        match self.inner.cfg.role {
            Role::Hub => {
                self.broadcast_sync().await;
                self.inner.ops.on_topology_dirty().await;
            }
            Role::Edge => self.upsync_report().await,
        }
    }

    pub async fn broadcast_sync(self: &Arc<Self>) {
        if self.inner.topo.bump_epoch().await.is_err() {
            return;
        }
        let Ok(payload) = self.inner.topo.broadcast_payload().await else {
            return;
        };
        tracing::debug!(
            epoch = payload.epoch,
            entries = payload.entries.len(),
            "broadcasting flood"
        );
        for sess in self.inner.links.sessions() {
            let env = Envelope {
                dst: Dest::Flood,
                req: CONTROL_TAG,
                msg: ControlMsg::Sync(payload.clone()),
            };
            if let Err(e) = sess.send_env(env).await {
                tracing::warn!(peer = %sess.peer_id(), error = %e, "sync flood target dead");
            }
        }
    }

    pub async fn upsync_report(self: &Arc<Self>) {
        let Some(root) = self.root_peer() else {
            tracing::debug!("upsync skipped: no root known yet");
            return;
        };
        let Ok(entries) = self.inner.topo.subtree_report().await else {
            tracing::debug!("upsync skipped: subtree report unavailable");
            return;
        };
        let Some(next) = self.inner.topo.route_next(root).await.ok().flatten() else {
            tracing::debug!(%root, "upsync skipped: no route to root");
            return;
        };
        let Some(sess) = self.inner.links.get(&next) else {
            tracing::debug!(%root, %next, "upsync skipped: no live link toward root");
            return;
        };
        tracing::debug!(%root, %next, entries = entries.len(), "upsync sending subtree report");
        let env = Envelope {
            dst: Dest::Node(root),
            req: self.alloc_req(),
            msg: ControlMsg::Sync(Sync { epoch: 0, entries }),
        };
        if let Err(e) = sess.send_env(env).await {
            tracing::warn!(peer = %sess.peer_id(), error = %e, "upstream sync send failed");
        }
    }

    pub async fn open_target(
        self: &Arc<Self>,
        dst: PeerId,
        kind: StreamKind,
        target: &str,
    ) -> Result<(OpenAck, Option<yamux::Stream>)> {
        let next = self
            .inner
            .topo
            .route_next(dst)
            .await
            .map_err(|e| Error::Topology(format!("{e}")))?
            .ok_or_else(|| {
                Error::NodeGone(format!("no route to {dst}; edge is offline or unknown"))
            })?;
        let sess = self
            .inner
            .links
            .get(&next)
            .ok_or_else(|| Error::NodeGone(format!("no live link toward {next}")))?;

        let req = self.alloc_req();
        let waiter = sess.expect_stream(req).await;
        let ack_env = sess
            .rpc_with(
                Dest::Node(dst),
                req,
                ControlMsg::Open(Open {
                    req,
                    kind,
                    target: target.to_string(),
                }),
            )
            .await;
        let ack = match ack_env {
            Ok(ControlMsg::OpenAck(a)) => a,
            Ok(other) => {
                sess.drop_expectation(req).await;
                return Err(Error::protocol(format!("expected OpenAck, got {other:?}")));
            }
            Err(e) => {
                sess.drop_expectation(req).await;
                return Err(e);
            }
        };
        if !ack.ok {
            sess.drop_expectation(req).await;
            return Err(Error::NodeGone(format!(
                "open refused by {dst}: {}",
                ack.error.as_deref().unwrap_or("no reason given")
            )));
        }
        if !streamy_open(&Open {
            req,
            kind,
            target: target.to_string(),
        }) {
            sess.drop_expectation(req).await;
            return Ok((ack, None));
        }
        let stream = sess.await_stream(waiter).await?;
        Ok((ack, Some(stream)))
    }

    async fn handle_incoming(self: &Arc<Self>, from: PeerInfo, env: Envelope) {
        let Envelope { dst, req, msg } = env;
        let me = self.inner.cfg.own_id;

        match msg {
            ControlMsg::OpenAck(ack) => {
                self.relay_back_openack(from.peer_id, req, ack).await;
            }
            ControlMsg::Pong => {
                self.relay_back_pinglike(from.peer_id, req).await;
            }
            ControlMsg::Ping => {
                self.respond(from.peer_id, req, ControlMsg::Pong).await;
            }
            ControlMsg::Open(open) => match dst {
                Dest::Near => self.execute_local_open(from, req, open).await,
                Dest::Node(p) if p == me => self.execute_local_open(from, req, open).await,
                Dest::Node(other) => {
                    let expects = streamy_open(&open);
                    let msg = ControlMsg::Open(open);
                    self.relay_request(from, req, other, msg, expects).await;
                }
                Dest::Flood => {
                    tracing::warn!("Flood is reserved for Sync; dropping Open");
                }
            },
            ControlMsg::Sync(sync) => match dst {
                Dest::Flood => self.apply_flood(sync, from).await,
                Dest::Near => {
                    tracing::warn!("Near Sync is not a thing; dropping");
                }
                Dest::Node(target) if target == me => self.merge_upstream(from, sync).await,
                Dest::Node(other) => {
                    let msg = ControlMsg::Sync(sync);
                    self.relay_request(from, req, other, msg, false).await;
                }
            },
            ControlMsg::Close(close) => match dst {
                Dest::Near => {
                    let reason = close.reason.clone();
                    let sid = close.stream_id;
                    if let Err(e) = self.inner.table.cancel(sid, reason).await {
                        tracing::debug!(id = %sid, error = %e, "close of unknown session");
                    }
                }
                Dest::Node(p) if p == me => {
                    let reason = close.reason.clone();
                    let sid = close.stream_id;
                    if let Err(e) = self.inner.table.cancel(sid, reason).await {
                        tracing::debug!(id = %sid, error = %e, "close of unknown session");
                    }
                }
                Dest::Node(_) => {
                    self.relay_close(from.peer_id, close).await;
                }
                Dest::Flood => {}
            },
            ControlMsg::Hello(_) => {
                self.respond(from.peer_id, req, ControlMsg::Hello(self.hello()))
                    .await;
            }
        }
    }

    async fn execute_local_open(self: &Arc<Self>, from: PeerInfo, req: SessId, open: Open) {
        let Some(sess) = self.inner.links.get(&from.peer_id) else {
            tracing::warn!(peer = %from.peer_id, "origin link vanished before execution");
            return;
        };
        let origin = from.peer_id;
        let ctx = OpenCtx {
            driver: Arc::clone(self),
            session: sess,
            from,
            req,
        };
        let reply = self.inner.ops.execute_open(ctx, open).await;
        self.respond(origin, req, reply).await;
    }

    async fn apply_flood(self: &Arc<Self>, sync: Sync, from: PeerInfo) {
        if let Err(e) = self.inner.topo.apply_sync(sync.clone()).await {
            tracing::warn!(error = %e, "bad sync snapshot dropped");
            return;
        }
        if let Ok(snap) = self.inner.topo.snapshot().await {
            if snap.entries.iter().any(|e| e.id == snap.root) {
                *self.inner.root.lock().expect("root") = Some(snap.root);
            }
        }
        for sess in self.inner.links.sessions() {
            if sess.peer_id() == from.peer_id {
                continue;
            }
            let env = Envelope {
                dst: Dest::Flood,
                req: CONTROL_TAG,
                msg: ControlMsg::Sync(sync.clone()),
            };
            let _ = sess.send_env(env).await;
        }
        self.reconcile_live_children().await;
        if self.role() == Role::Edge {
            self.upsync_report().await;
        }
    }

    async fn reconcile_live_children(&self) {
        let parent = self.parent_peer();
        let mut reconciled = 0u32;
        for pid in self.inner.links.peers() {
            if Some(pid) == parent || self.inner.cfg.own_id == pid {
                continue;
            }
            let label = self
                .inner
                .links
                .get(&pid)
                .and_then(|s| s.peer().label.clone());
            match self.inner.topo.link_up_child(pid, label).await {
                Ok(_) => reconciled += 1,
                Err(e) => tracing::warn!(peer = %pid, error = %e, "reconcile of live child failed"),
            }
        }
        if reconciled > 0 {
            tracing::debug!(reconciled, "reconciled live children into the table");
        }
    }

    async fn merge_upstream(self: &Arc<Self>, from: PeerInfo, sync: Sync) {
        tracing::debug!(from = %from.peer_id, entries = sync.entries.len(), "upstream report received");
        match self.inner.cfg.role {
            Role::Hub => match self
                .inner
                .topo
                .merge_subtree(from.peer_id, sync.entries)
                .await
            {
                Ok(res) if res.changed => self.after_topology_change().await,
                Ok(res) => {
                    tracing::debug!(epoch = res.epoch, "merge changed nothing; no rebroadcast");
                }
                Err(e) => tracing::warn!(error = %e, "subtree merge rejected"),
            },
            Role::Edge => {
                tracing::warn!(from = %from.peer_id, "edge got a unicast Sync; dropping");
            }
        }
    }

    async fn respond(&self, from: PeerId, req: SessId, msg: ControlMsg) {
        if let Some(sess) = self.inner.links.get(&from) {
            let _ = sess
                .send_env(Envelope {
                    dst: Dest::Near,
                    req,
                    msg,
                })
                .await;
        }
    }

    async fn relay_back_openack(self: &Arc<Self>, arrived_from: PeerId, req: SessId, ack: OpenAck) {
        let Some(binding) = self.inner.binding_at((arrived_from, req)) else {
            tracing::debug!(from = %arrived_from, req = %req, "ack without binding; dropping");
            return;
        };
        let Some(sess) = self.inner.links.get(&binding.in_peer) else {
            self.inner.remove_binding((arrived_from, req), &binding);
            return;
        };
        let reply = ControlMsg::OpenAck(OpenAck {
            req: binding.in_req,
            stream_id: binding.in_req,
            ok: ack.ok,
            error: ack.error.clone(),
        });
        let _ = sess
            .send_env(Envelope {
                dst: Dest::Near,
                req: binding.in_req,
                msg: reply,
            })
            .await;
        if ack.ok {
            self.inner.marks_established((arrived_from, req));
        } else {
            self.inner.remove_binding((arrived_from, req), &binding);
        }
    }

    async fn relay_back_pinglike(self: &Arc<Self>, arrived_from: PeerId, req: SessId) {
        let Some(binding) = self.inner.binding_at((arrived_from, req)) else {
            return;
        };
        let Some(sess) = self.inner.links.get(&binding.in_peer) else {
            self.inner.remove_binding((arrived_from, req), &binding);
            return;
        };
        let _ = sess
            .send_env(Envelope {
                dst: Dest::Near,
                req: binding.in_req,
                msg: ControlMsg::Pong,
            })
            .await;
    }

    async fn relay_request(
        self: &Arc<Self>,
        from: PeerInfo,
        in_req: SessId,
        dst: PeerId,
        msg: ControlMsg,
        expects_stream: bool,
    ) {
        let is_open = matches!(msg, ControlMsg::Open(_));
        let Some(next) = self.inner.topo.route_next(dst).await.ok().flatten() else {
            if is_open {
                self.respond(
                    from.peer_id,
                    in_req,
                    ControlMsg::OpenAck(OpenAck {
                        req: in_req,
                        stream_id: in_req,
                        ok: false,
                        error: Some(format!("no route to {dst}")),
                    }),
                )
                .await;
            } else {
                tracing::warn!(dst = %dst, "cannot relay without a route");
            }
            return;
        };
        let Some(out_sess) = self.inner.links.get(&next) else {
            if is_open {
                self.respond(
                    from.peer_id,
                    in_req,
                    ControlMsg::OpenAck(OpenAck {
                        req: in_req,
                        stream_id: in_req,
                        ok: false,
                        error: Some(format!("link toward {next} is down")),
                    }),
                )
                .await;
            }
            return;
        };

        let out_req = self.alloc_req();
        let binding = Binding {
            in_peer: from.peer_id,
            in_req,
            out_peer: next,
            out_req,
            established: false,
            created: Instant::now(),
        };
        self.inner.insert_binding(binding.clone());

        let out_msg = match &msg {
            ControlMsg::Open(open) => ControlMsg::Open(Open {
                req: out_req,
                kind: open.kind,
                target: open.target.clone(),
            }),
            other => other.clone(),
        };

        let env = Envelope {
            dst: Dest::Node(dst),
            req: out_req,
            msg: out_msg,
        };
        if out_sess.send_env(env).await.is_err() {
            self.inner.remove_binding((next, out_req), &binding);
            if is_open {
                self.respond(
                    from.peer_id,
                    in_req,
                    ControlMsg::OpenAck(OpenAck {
                        req: in_req,
                        stream_id: in_req,
                        ok: false,
                        error: Some("relay link vanished".into()),
                    }),
                )
                .await;
            }
            return;
        }

        if expects_stream {
            let drv = Arc::clone(self);
            let waiter = out_sess.expect_stream(out_req).await;
            let table = self.inner.table.clone();
            tokio::spawn(async move {
                let out_stream = match drv.await_relay_stream(waiter).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "relay stream never arrived");
                        drv.inner.remove_binding(binding.out_key(), &binding);
                        return;
                    }
                };
                let Some(from_sess) = drv.inner.links.get(&binding.in_peer) else {
                    tracing::debug!(peer = %binding.in_peer, "relay origin link gone");
                    drv.inner.remove_binding(binding.out_key(), &binding);
                    return;
                };
                let in_stream = match from_sess.open_tagged(binding.in_req).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::debug!(error = %e, "relay origin stream open failed");
                        drv.inner.remove_binding(binding.out_key(), &binding);
                        return;
                    }
                };
                relay_pump(drv, table, binding, in_stream, out_stream).await;
            });
        }
    }

    async fn await_relay_stream(
        &self,
        rx: tokio::sync::oneshot::Receiver<std::result::Result<yamux::Stream, Error>>,
    ) -> Result<yamux::Stream> {
        let budget = self.inner.cfg.rpc_timeout + Duration::from_secs(5);
        match tokio::time::timeout(budget, rx).await {
            Ok(Ok(Ok(s))) => Ok(s),
            Ok(Ok(Err(e))) => Err(e),
            Ok(Err(_)) => Err(Error::Transport("relay waiter dropped".into())),
            Err(_) => Err(Error::Timeout(budget)),
        }
    }

    async fn relay_close(self: &Arc<Self>, arrived_from: PeerId, close: Close) {
        let key = (arrived_from, close.stream_id);
        let Some(binding) = self.inner.binding_at(key) else {
            tracing::debug!(id = %close.stream_id, "close without binding");
            return;
        };
        let (target_peer, target_req) = if binding.in_peer == arrived_from {
            (binding.out_peer, binding.out_req)
        } else {
            (binding.in_peer, binding.in_req)
        };
        if let Some(sess) = self.inner.links.get(&target_peer) {
            let _ = sess
                .send_env(Envelope {
                    dst: Dest::Near,
                    req: SessId(0),
                    msg: ControlMsg::Close(Close {
                        stream_id: target_req,
                        reason: close.reason.clone(),
                    }),
                })
                .await;
        }
        self.inner.remove_binding(key, &binding);
    }

    pub async fn close_session_to(
        self: &Arc<Self>,
        dst: PeerId,
        sid: SessId,
        reason: &str,
    ) -> Result<()> {
        if dst == self.inner.cfg.own_id {
            self.inner
                .table
                .cancel(sid, reason.to_string())
                .await
                .map_err(|e| Error::Session(format!("{e}")))?;
            return Ok(());
        }
        let Some(next) = self.inner.topo.route_next(dst).await.ok().flatten() else {
            return Err(Error::NodeGone(format!("no route to {dst}")));
        };
        let Some(sess) = self.inner.links.get(&next) else {
            return Err(Error::NodeGone(format!("link toward {next} is down")));
        };
        sess.send_env(Envelope {
            dst: Dest::Node(dst),
            req: SessId(0),
            msg: ControlMsg::Close(Close {
                stream_id: sid,
                reason: reason.to_string(),
            }),
        })
        .await
    }
}

fn streamy_open(open: &Open) -> bool {
    !matches!(open.kind, StreamKind::Listen)
}

async fn dispatch_loop(drv: Arc<NodeDriver>, mut rx: mpsc::Receiver<Incoming>) {
    while let Some(inc) = rx.recv().await {
        let Incoming { from, env } = inc;
        drv.handle_incoming(from, env).await;
    }
    tracing::debug!("dispatcher exiting (all links closed)");
}

async fn ping_supervisor(drv: Arc<NodeDriver>, sess: PeerSession) {
    loop {
        tokio::time::sleep(PING_INTERVAL).await;
        if sess.is_dead() {
            return;
        }
        if tokio::time::timeout(PING_TIMEOUT, sess.ping_with(drv.alloc_req()))
            .await
            .is_err()
        {
            tracing::warn!(peer = %sess.peer_id(), "liveness ping timed out");
            sess.dead_link("ping timeout");
            return;
        }
    }
}

async fn relay_pump(
    drv: Arc<NodeDriver>,
    table: SessionTableHandle,
    binding: Binding,
    in_stream: yamux::Stream,
    out_stream: yamux::Stream,
) {
    let sid = binding.in_req;
    let downstream = binding.out_peer;
    let upstream = binding.in_peer;

    let (cancel, mut guard) = crate::core::cancel_pair();
    let record = SessionRecord {
        id: sid,
        kind: SessionKind::Relay,
        label: format!("relay {upstream} <-> {downstream}"),
        peer: Some(downstream),
        started: Instant::now(),
        cancel,
    };
    if table.insert(record).await.is_err() {
        tracing::warn!(id = %sid, "relay record id collision; still pumping");
    }
    let _ = table.activate(sid).await;

    let a = in_stream.compat();
    let b = out_stream.compat();
    let (mut ra, mut wa) = tokio::io::split(a);
    let (mut rb, mut wb) = tokio::io::split(b);

    use tokio::io::AsyncWriteExt as _;
    let up = async {
        let mut buf = vec![0u8; crate::wire::pump::PUMP_BUF_SIZE];
        let res = crate::wire::pump::copy_sized(&mut ra, &mut wb, &mut buf).await;
        let _ = wb.shutdown().await;
        res
    };
    let down = async {
        let mut buf = vec![0u8; crate::wire::pump::PUMP_BUF_SIZE];
        let res = crate::wire::pump::copy_sized(&mut rb, &mut wa, &mut buf).await;
        let _ = wa.shutdown().await;
        res
    };
    let pumped = async move { tokio::join!(up, down) };
    let cancelled = Box::pin(guard.cancelled());
    tokio::select! {
        _ = cancelled => {
            let _ = table.cancel(sid, "relay cancelled").await;
        }
        _ = pumped => {
            let _ = table.cancel(sid, "relay pump ended").await;
        }
    }
    drv.inner.remove_binding(binding.out_key(), &binding);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(test)]
    use crate::core::topo::TopologySnapshot;
    #[cfg(test)]
    use crate::hub::testkit::tcp_pair as shared_tcp_pair;
    use crate::wire::ctrl::{Open, StreamKind};

    #[test]
    fn listen_opens_do_not_expect_streams() {
        let open = Open {
            req: SessId(1),
            kind: StreamKind::Listen,
            target: "{}".into(),
        };
        assert!(!streamy_open(&open));
        let open = Open {
            req: SessId(2),
            kind: StreamKind::Connect,
            target: "h:1".into(),
        };
        assert!(streamy_open(&open));
    }

    fn spawn_plain_driver(role: Role, label: &str) -> Arc<NodeDriver> {
        let id = PeerId::generate().unwrap();
        let ops: Arc<dyn NodeOps> = Arc::new(NullOps);
        spawn_driver(DriverConfig::new(id, role, "pw", Some(label.into())), ops)
    }

    async fn attach_pair(
        dialer: &Arc<NodeDriver>,
        listener: &Arc<NodeDriver>,
    ) -> (PeerSession, PeerSession) {
        let (dial_io, listen_io) = shared_tcp_pair().await;
        let (rdial, rlisten) = tokio::join!(
            dialer.attach(dial_io, true),
            listener.attach(listen_io, false),
        );
        let sess_dial = rdial.expect("dialer attach");
        let sess_listen = rlisten.expect("listener attach");
        (sess_dial, sess_listen)
    }

    async fn wait_snapshot<F>(
        drv: &Arc<NodeDriver>,
        deadline: Duration,
        check: F,
        what: &str,
    ) -> TopologySnapshot
    where
        F: Fn(&TopologySnapshot) -> bool,
    {
        let end = Instant::now() + deadline;
        loop {
            let snap = drv.topo().snapshot().await.expect("topo actor alive");
            if check(&snap) {
                return snap;
            }
            assert!(
                Instant::now() < end,
                "topology never converged: {what}; last={snap:?}",
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn assert_epoch_settles(drv: &Arc<NodeDriver>) {
        tokio::time::sleep(Duration::from_millis(750)).await;
        let first = drv.topo().snapshot().await.expect("topo actor alive").epoch;
        tokio::time::sleep(Duration::from_secs(1)).await;
        let second = drv.topo().snapshot().await.expect("topo actor alive").epoch;
        assert_eq!(first, second, "epoch kept advancing: sync pair is storming");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn two_level_topology_converges_when_deep_child_attaches_first() {
        let hub = spawn_plain_driver(Role::Hub, "hub");
        let edge1 = spawn_plain_driver(Role::Edge, "edge@e1");
        let edge2 = spawn_plain_driver(Role::Edge, "edge@e2");

        let _e2_pair = attach_pair(&edge2, &edge1).await;
        let deep_id = edge2.own_id();
        assert_eq!(edge2.parent_peer(), Some(edge1.own_id()));
        assert_eq!(edge1.root_peer(), None, "edge1 must be rootless yet");

        attach_pair(&edge1, &hub).await;
        let e1_id = edge1.own_id();
        assert_eq!(hub.parent_peer(), None);

        let snap = wait_snapshot(
            &hub,
            Duration::from_secs(8),
            |s| {
                s.entries
                    .iter()
                    .any(|e| e.id == deep_id && e.parent == Some(e1_id))
            },
            "hub must learn the deep child via edge1's post-parent report",
        )
        .await;
        assert!(snap.entries.iter().any(|e| e.id == e1_id));
        let next = hub
            .topo()
            .route_next(deep_id)
            .await
            .expect("topo actor alive");
        assert_eq!(next, Some(e1_id));

        let e1_row = snap.entries.iter().find(|e| e.id == e1_id).unwrap();
        assert_eq!(e1_row.label.as_deref(), Some("edge@e1"));
        let deep_row = snap.entries.iter().find(|e| e.id == deep_id).unwrap();
        assert_eq!(deep_row.label.as_deref(), Some("edge@e2"));

        assert_epoch_settles(&hub).await;
        assert_epoch_settles(&edge1).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn two_level_topology_converges_when_roots_attach_first() {
        let hub = spawn_plain_driver(Role::Hub, "hub");
        let edge1 = spawn_plain_driver(Role::Edge, "edge@e1");
        let edge2 = spawn_plain_driver(Role::Edge, "edge@e2");

        attach_pair(&edge1, &hub).await;
        let e1_id = edge1.own_id();
        wait_snapshot(
            &edge1,
            Duration::from_secs(8),
            |s| s.entries.iter().any(|e| e.id == hub.own_id()),
            "edge1 learns the hub from the first flood",
        )
        .await;

        attach_pair(&edge2, &edge1).await;
        let deep_id = edge2.own_id();

        let snap = wait_snapshot(
            &hub,
            Duration::from_secs(8),
            |s| {
                s.entries
                    .iter()
                    .any(|e| e.id == deep_id && e.parent == Some(e1_id))
            },
            "hub must merge edge2's report relayed via edge1",
        )
        .await;
        let deep_row = snap.entries.iter().find(|e| e.id == deep_id).unwrap();
        assert_eq!(deep_row.label.as_deref(), Some("edge@e2"));
        let next = hub
            .topo()
            .route_next(deep_id)
            .await
            .expect("topo actor alive");
        assert_eq!(next, Some(e1_id));

        assert_epoch_settles(&hub).await;
        assert_epoch_settles(&edge1).await;
    }

    struct NullOps;

    #[async_trait::async_trait]
    impl NodeOps for NullOps {
        async fn execute_open(&self, ctx: OpenCtx, _open: Open) -> ControlMsg {
            ControlMsg::OpenAck(OpenAck {
                req: ctx.req,
                stream_id: ctx.req,
                ok: false,
                error: Some("null ops".into()),
            })
        }
    }

    async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (a, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept(),);
        (a.unwrap(), accepted.unwrap().0)
    }

    fn test_hello(role: crate::core::Role) -> crate::wire::ctrl::Hello {
        crate::wire::ctrl::Hello {
            version: crate::VERSION.to_string(),
            peer_id: crate::core::PeerId::generate().unwrap(),
            role,
            capabilities: vec![],
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn relay_binding_teardown_removes_both_keys() {
        let relay_id = crate::core::PeerId::generate().unwrap();
        let cfg = DriverConfig::new(relay_id, Role::Edge, "pw", Some("relay-test".into()));
        let ops: Arc<dyn NodeOps> = Arc::new(NullOps);
        let drv = spawn_driver(cfg, ops);
        let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let timeout = Duration::from_secs(4);

        let (origin_io, origin_relay_io) = tcp_pair().await;
        let (exec_io, exec_relay_io) = tcp_pair().await;

        let (up_inc_tx, up_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (up_down_tx, _up_down_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (exec_inc_tx, exec_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (exec_down_tx, _exec_down_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (org_inc_tx, org_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (org_down_tx, _org_down_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (ex_inc_tx, mut ex_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (ex_down_tx, _ex_down_rx) = tokio::sync::oneshot::channel::<PeerId>();

        let relay_hello = crate::wire::ctrl::Hello {
            version: crate::VERSION.to_string(),
            peer_id: relay_id,
            role: Role::Edge,
            capabilities: vec![],
        };
        let origin_hello = test_hello(Role::Hub);
        let exec_hello = test_hello(Role::Edge);

        let (up_sess_res, exec_sess_res, origin_res, exec_res) = tokio::join!(
            PeerSession::spawn(
                origin_relay_io,
                Side::Responder,
                &noise,
                &relay_hello,
                timeout,
                up_inc_tx,
                up_down_tx,
            ),
            PeerSession::spawn(
                exec_relay_io,
                Side::Responder,
                &noise,
                &relay_hello,
                timeout,
                exec_inc_tx,
                exec_down_tx,
            ),
            PeerSession::spawn(
                origin_io,
                Side::Initiator,
                &noise,
                &origin_hello,
                timeout,
                org_inc_tx,
                org_down_tx,
            ),
            PeerSession::spawn(
                exec_io,
                Side::Initiator,
                &noise,
                &exec_hello,
                timeout,
                ex_inc_tx,
                ex_down_tx,
            ),
        );
        let up_sess = up_sess_res.expect("uplink session");
        let exec_sess = exec_sess_res.expect("executor-link session");
        let origin = origin_res.expect("origin session");
        let executor = exec_res.expect("executor session");
        let origin_peer = up_sess.peer_id();
        let exec_peer = exec_sess.peer_id();

        drv.links().upsert(up_sess.clone());
        drv.links().upsert(exec_sess.clone());
        drv.topo()
            .link_up_child(exec_peer, None)
            .await
            .expect("child registered");
        let dispatch_up = Arc::clone(&drv);
        tokio::spawn(dispatch_loop(dispatch_up, up_inc_rx));
        let dispatch_exec = Arc::clone(&drv);
        tokio::spawn(dispatch_loop(dispatch_exec, exec_inc_rx));

        let happy_target = "relay-happy.example:9";
        let refuse_target = "relay-refuse.example:1";
        let (ack_permit_tx, mut ack_permit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let executor_service = tokio::spawn(async move {
            while let Some(inc) = ex_inc_rx.recv().await {
                let ControlMsg::Open(open) = inc.env.msg else {
                    continue;
                };
                match open.target.as_str() {
                    t if t == happy_target => {
                        ack_permit_rx
                            .recv()
                            .await
                            .expect("test releases the happy-path ack");
                        executor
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
                            .await
                            .expect("executor acks");
                        let mut ds = executor
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens the data stream");
                        use futures_util::io::AsyncWriteExt as _;
                        ds.write_all(b"relay-teardown-check")
                            .await
                            .expect("executor writes");
                        ds.close().await.expect("executor FINs");
                    }
                    t if t == refuse_target => {
                        executor
                            .send_env(Envelope {
                                dst: Dest::Near,
                                req: open.req,
                                msg: ControlMsg::OpenAck(OpenAck {
                                    req: open.req,
                                    stream_id: open.req,
                                    ok: false,
                                    error: Some("refused for the teardown test".into()),
                                }),
                            })
                            .await
                            .expect("executor refuses");
                    }
                    other => panic!("executor got unexpected target {other}"),
                }
            }
        });

        let happy_req = SessId(1001);
        let waiter = origin.expect_stream(happy_req).await;
        origin
            .send_env(Envelope {
                dst: Dest::Node(exec_peer),
                req: happy_req,
                msg: ControlMsg::Open(Open {
                    req: happy_req,
                    kind: StreamKind::Connect,
                    target: happy_target.into(),
                }),
            })
            .await
            .expect("open sent");

        let binding = {
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                let found = {
                    let map = drv.inner.bindings.lock().expect("bindings");
                    map.values()
                        .find(|b| b.in_peer == origin_peer && b.in_req == happy_req)
                        .filter(|b| {
                            map.contains_key(&(b.in_peer, b.in_req))
                                && map.contains_key(&b.out_key())
                        })
                        .cloned()
                };
                let Some(binding) = found else {
                    assert!(
                        Instant::now() < deadline,
                        "relay never registered the binding"
                    );
                    tokio::time::sleep(Duration::from_millis(10)).await;
                    continue;
                };
                break binding;
            }
        };
        assert_eq!(binding.out_peer, exec_peer);
        assert!(
            !binding.established,
            "deterministic pre-ack: the gated executor cannot have answered yet"
        );
        let relayed_req = binding.out_req;
        ack_permit_tx
            .send(())
            .await
            .expect("permit channel stays alive for the ack release");

        let injected = origin
            .await_stream(waiter)
            .await
            .expect("stream relayed back");
        let compat = injected.compat();
        let (mut r, mut w) = tokio::io::split(compat);
        let mut got = [0u8; "relay-teardown-check".len()];
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
        r.read_exact(&mut got).await.expect("read relayed payload");
        assert_eq!(&got, b"relay-teardown-check");
        w.shutdown().await.expect("origin FINs its half");

        let deadline = Instant::now() + Duration::from_secs(8);
        loop {
            let in_gone = drv.inner.binding_at((origin_peer, happy_req)).is_none();
            let out_gone = drv.inner.binding_at((exec_peer, relayed_req)).is_none();
            let no_stray = {
                let map = drv.inner.bindings.lock().expect("bindings");
                !map.values()
                    .any(|b| b.in_req == happy_req || b.out_req == relayed_req)
                    && !map.contains_key(&(origin_peer, happy_req))
                    && !map.contains_key(&(exec_peer, relayed_req))
            };
            let record_gone = drv.table().get(happy_req).await.is_none();
            if in_gone && out_gone && no_stray && record_gone {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "relay pump-end teardown left debris: in_gone={in_gone}                  out_gone={out_gone} no_stray={no_stray} record_gone={record_gone}"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        let refused_req = SessId(1002);
        let ack = origin
            .rpc_with(
                Dest::Node(exec_peer),
                refused_req,
                ControlMsg::Open(Open {
                    req: refused_req,
                    kind: StreamKind::Connect,
                    target: refuse_target.into(),
                }),
            )
            .await
            .expect("refused flow still answers");
        let ControlMsg::OpenAck(a) = ack else {
            panic!("expected OpenAck for the refused flow");
        };
        assert!(!a.ok, "executor side must refuse");
        assert_eq!(a.req, refused_req, "ack re-correlated to the origin req");

        assert!(
            drv.inner.binding_at((origin_peer, refused_req)).is_none(),
            "inbound key removed on refusal"
        );
        let map = drv.inner.bindings.lock().expect("bindings");
        assert!(
            !map.values().any(|b| b.in_req == refused_req),
            "no stale binding for the refused flow"
        );

        executor_service.abort();
        drop(org_inc_rx);
    }

    #[tokio::test]
    async fn stale_teardown_never_evicts_unrelated_bindings() {
        let id = PeerId::generate().unwrap();
        let cfg = DriverConfig::new(id, Role::Edge, "pw", None);
        let ops: Arc<dyn NodeOps> = Arc::new(NullOps);
        let drv = spawn_driver(cfg, ops);

        let mk = |in_req: u64, out_req: u64| Binding {
            in_peer: PeerId::generate().unwrap(),
            in_req: SessId(in_req),
            out_peer: PeerId::generate().unwrap(),
            out_req: SessId(out_req),
            established: false,
            created: Instant::now(),
        };
        let stale = mk(1, 10);
        let newer = mk(2, 10);

        {
            let mut map = drv.inner.bindings.lock().expect("bindings");
            for k in newer.keys() {
                map.insert(k, newer.clone());
            }
        }
        let shared = (newer.out_peer, SessId(10));

        assert!(
            !drv.inner.remove_binding(shared, &stale),
            "stale teardown must not report success"
        );
        {
            let map = drv.inner.bindings.lock().expect("bindings");
            assert!(map.contains_key(&shared), "newer binding still present");
            assert_eq!(map.get(&shared).unwrap().in_req, SessId(2));
        }

        assert!(drv.inner.remove_binding(shared, &newer));
        {
            let map = drv.inner.bindings.lock().expect("bindings");
            for k in newer.keys() {
                assert!(!map.contains_key(&k), "{k:?} must be removed");
            }
        }

        let absent = (PeerId::generate().unwrap(), SessId(999));
        assert!(!drv.inner.remove_binding(absent, &stale));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn relay_pump_propagates_half_close_in_each_direction() {
        let relay_id = crate::core::PeerId::generate().unwrap();
        let cfg = DriverConfig::new(relay_id, Role::Edge, "pw", Some("relay-fins".into()));
        let ops: Arc<dyn NodeOps> = Arc::new(NullOps);
        let drv = spawn_driver(cfg, ops);
        let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let timeout = Duration::from_secs(4);

        let (origin_io, origin_relay_io) = tcp_pair().await;
        let (exec_io, exec_relay_io) = tcp_pair().await;
        let (up_inc_tx, up_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (up_down_tx, _up_down_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (exec_inc_tx, exec_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (exec_down_tx, _exec_down_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (org_inc_tx, _org_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (org_down_tx, _org_down_tx_rx) = tokio::sync::oneshot::channel::<PeerId>();
        let (ex_inc_tx, ex_inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (ex_down_tx, _ex_down_tx_rx) = tokio::sync::oneshot::channel::<PeerId>();

        let relay_hello = crate::wire::ctrl::Hello {
            version: crate::VERSION.to_string(),
            peer_id: relay_id,
            role: Role::Edge,
            capabilities: vec![],
        };
        let origin_hello = test_hello(Role::Hub);
        let exec_hello = test_hello(Role::Edge);

        let (up_sess_res, exec_sess_res, origin_res, exec_res) = tokio::join!(
            PeerSession::spawn(
                origin_relay_io,
                Side::Responder,
                &noise,
                &relay_hello,
                timeout,
                up_inc_tx,
                up_down_tx,
            ),
            PeerSession::spawn(
                exec_relay_io,
                Side::Responder,
                &noise,
                &relay_hello,
                timeout,
                exec_inc_tx,
                exec_down_tx,
            ),
            PeerSession::spawn(
                origin_io,
                Side::Initiator,
                &noise,
                &origin_hello,
                timeout,
                org_inc_tx,
                org_down_tx,
            ),
            PeerSession::spawn(
                exec_io,
                Side::Initiator,
                &noise,
                &exec_hello,
                timeout,
                ex_inc_tx,
                ex_down_tx,
            ),
        );
        let up_sess = up_sess_res.expect("uplink session");
        let exec_sess = exec_sess_res.expect("executor-link session");
        let origin = origin_res.expect("origin session");
        let executor = exec_res.expect("executor session");
        let exec_peer = exec_sess.peer_id();

        drv.links().upsert(up_sess.clone());
        drv.links().upsert(exec_sess.clone());
        drv.topo()
            .link_up_child(exec_peer, None)
            .await
            .expect("child registered");
        let dispatch_up = Arc::clone(&drv);
        tokio::spawn(dispatch_loop(dispatch_up, up_inc_rx));
        let dispatch_exec = Arc::clone(&drv);
        tokio::spawn(dispatch_loop(dispatch_exec, exec_inc_rx));

        let (exec_stream_tx, mut exec_stream_rx) =
            tokio::sync::mpsc::channel::<(SessId, yamux::Stream)>(4);
        let executor_side = {
            let executor = executor.clone();
            let exec_stream_tx = exec_stream_tx;
            tokio::spawn(async move {
                let mut ex_inc_rx = ex_inc_rx;
                while let Some(inc) = ex_inc_rx.recv().await {
                    if let ControlMsg::Open(open) = inc.env.msg {
                        let data = executor
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens the data stream");
                        executor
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
                            .await
                            .expect("executor acks");
                        let _ = exec_stream_tx.send((open.req, data)).await;
                    }
                }
            })
        };

        let req = SessId(7777);
        let waiter = origin.expect_stream(req).await;
        origin
            .send_env(Envelope {
                dst: Dest::Node(exec_peer),
                req,
                msg: ControlMsg::Open(Open {
                    req,
                    kind: StreamKind::Connect,
                    target: "half-close-probe".into(),
                }),
            })
            .await
            .expect("open sent");

        let (relayed_req, mut exec_end) = tokio::time::timeout(timeout, exec_stream_rx.recv())
            .await
            .expect("executor end arrives")
            .expect("executor service alive");
        let _ = relayed_req;
        let mut origin_end = origin
            .await_stream(waiter)
            .await
            .expect("origin stream injected");

        use futures_util::io::AsyncWriteExt as _;
        exec_end
            .write_all(b"down-payload")
            .await
            .expect("executor writes");
        exec_end.close().await.expect("executor FIN");

        use futures_util::io::AsyncReadExt as _;
        let mut origin_read = Vec::new();
        tokio::time::timeout(timeout, origin_end.read_to_end(&mut origin_read))
            .await
            .expect("origin read settles (FIN propagated; no hang)")
            .expect("origin reads its direction");
        assert_eq!(
            origin_read,
            b"down-payload".to_vec(),
            "origin received exactly the bytes before FIN"
        );

        origin_end
            .write_all(b"reverse-after-fin")
            .await
            .expect("reverse write after peer FIN");
        let mut reverse_buf = [0u8; 17];
        tokio::time::timeout(timeout, exec_end.read_exact(&mut reverse_buf))
            .await
            .expect("reverse direction unaffected by the executor FIN")
            .expect("executor reads the reverse bytes");
        assert_eq!(&reverse_buf, b"reverse-after-fin");

        origin_end
            .write_all(b"final-chunk")
            .await
            .expect("final origin write");
        origin_end.close().await.expect("origin FIN");
        let mut exec_read = Vec::new();
        tokio::time::timeout(timeout, exec_end.read_to_end(&mut exec_read))
            .await
            .expect("executor read settles")
            .expect("executor reads to EOF");
        assert_eq!(
            exec_read, b"final-chunk",
            "executor received the remaining bytes then EOF"
        );
        drop(executor_side);
    }

    #[tokio::test(start_paused = true)]
    async fn binding_sweeper_sweeps_while_alive_then_exits_on_owner_drop() {
        let cfg = DriverConfig::new(
            crate::core::PeerId::generate().unwrap(),
            Role::Edge,
            "pw",
            Some("sweeper-lifecycle".into()),
        );
        let drv = spawn_driver(cfg, Arc::new(NullOps));

        let sweeper_handle = drv
            .take_sweeper_handle()
            .expect("sweeper handle registered");
        assert!(
            drv.take_sweeper_handle().is_none(),
            "second take is a no-op (idempotent)"
        );

        let stale_key = {
            let pid = crate::core::PeerId::generate().unwrap();
            let stale = Binding {
                in_peer: pid,
                in_req: SessId(31),
                out_peer: crate::core::PeerId::generate().unwrap(),
                out_req: SessId(32),
                established: false,
                created: Instant::now() - PENDING_BINDING_TTL - Duration::from_secs(1),
            };
            let key = (stale.in_peer, stale.in_req);
            let mut map = drv.inner.bindings.lock().expect("bindings");
            for k in stale.keys() {
                map.insert(k, stale.clone());
            }
            key
        };
        assert!(
            drv.inner.binding_at(stale_key).is_some(),
            "stale binding planted"
        );

        tokio::time::sleep(Duration::from_secs(45)).await;
        assert!(
            drv.inner.binding_at(stale_key).is_none(),
            "live sweeper must reap stale pending bindings"
        );

        let weak_registry = Arc::downgrade(&drv.inner);
        drop(drv);
        assert!(
            weak_registry.upgrade().is_none(),
            "registry dropped with its owner"
        );
        tokio::time::timeout(Duration::from_secs(35), sweeper_handle)
            .await
            .expect("sweeper exits within one tick of the drop")
            .expect("sweeper task alive");
        tracing::debug!("sweeper exited after owner drop");
    }

    #[tokio::test(start_paused = true)]
    async fn live_sweeper_keeps_running_until_its_owner_drops() {
        let cfg = DriverConfig::new(
            crate::core::PeerId::generate().unwrap(),
            Role::Edge,
            "pw",
            Some("sweeper-alive".into()),
        );
        let drv = spawn_driver(cfg, Arc::new(NullOps));
        let handle = drv.take_sweeper_handle().expect("handle");

        let still_running = tokio::time::timeout(Duration::from_secs(90), handle).await;
        assert!(
            still_running.is_err(),
            "a live sweeper must not exit while the driver is alive"
        );
        drop(drv);
    }
}
