//! [`Link`], [`Listener`] and the liveness plumbing shared with the
//! reconnect supervisor.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::Context as _;
use bytes::BytesMut;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::Sleep;

use crate::transport::config::LinkConfig;
use crate::transport::ws::WsIo;

/// Object-safe read+write alias so `Link` can box TCP, TLS and WS streams
/// uniformly. `Unpin` is part of the alias to keep `Box<dyn …>` `Unpin`,
/// which the frozen contract requires of `Link`.
pub trait AsyncReadWrite: AsyncRead + AsyncWrite + Send + Unpin {}
impl<T: AsyncRead + AsyncWrite + Send + Unpin> AsyncReadWrite for T {}

/// Framing dialect a [`Link`] speaks, consumed by the wire layer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkFraming {
    /// Plain byte stream (TCP/TLS): the wire layer must prefix every Noise
    /// message with its `u16` length (`length_delimited(u16)`).
    LengthPrefixed,
    /// Message-oriented (WS/WSS): one `poll_write`/`write_all` emits exactly
    /// one binary WebSocket message and reads never concatenate two messages,
    /// so the wire layer can send one Noise message per frame without any
    /// extra length prefix (design §4.2).
    Message,
}

/// Shared liveness state: `true` while the link is usable, flipped to `false`
/// on drop, IO error or timeout. The supervisor (and the topology layer via
/// [`Link::alive_rx`]) awaits the flip to trigger resync.
#[derive(Debug)]
pub(crate) struct Alive {
    tx: watch::Sender<bool>,
}

impl Alive {
    pub(crate) fn new() -> (Arc<Self>, watch::Receiver<bool>) {
        let (tx, rx) = watch::channel(true);
        (Arc::new(Self { tx }), rx)
    }

    /// Mark dead; idempotent.
    pub(crate) fn kill(&self) {
        self.tx.send_if_modified(|alive| {
            if *alive {
                *alive = false;
                true
            } else {
                false
            }
        });
    }
}

pub(crate) enum Inner {
    /// TCP / TLS byte stream.
    Stream(Box<dyn AsyncReadWrite>),
    /// WebSocket adapter with message-boundary preserving semantics.
    Ws(WsIo),
}

/// Cheap non-cryptographic randomness (xorshift32), used for backoff jitter
/// and WS padding. Not for secrets.
pub(crate) fn random_u32() -> u32 {
    use std::sync::atomic::{AtomicU32, Ordering};
    static COUNTER: AtomicU32 = AtomicU32::new(0x2545_f491);
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos())
        .unwrap_or(0);
    let mut x = COUNTER.fetch_add(0x9e37_79b9, Ordering::Relaxed) ^ nanos;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    x
}

/// A single established transport link: `AsyncRead + AsyncWrite + Send + Unpin`,
/// ready for Noise framing and yamux.
pub struct Link {
    inner: Inner,
    framing: LinkFraming,
    idle_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    read_timer: Option<Pin<Box<Sleep>>>,
    write_timer: Option<Pin<Box<Sleep>>>,
    write_in_flight: bool,
    state: Arc<Alive>,
    /// Accept-concurrency permit; released when the link is dropped.
    _permit: Option<OwnedSemaphorePermit>,
}

impl std::fmt::Debug for Link {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Link")
            .field("framing", &self.framing)
            .field("idle_timeout", &self.idle_timeout)
            .field("write_timeout", &self.write_timeout)
            .field("alive", &self.is_alive())
            .finish()
    }
}

impl Link {
    pub(crate) fn new(
        inner: Inner,
        framing: LinkFraming,
        cfg: &LinkConfig,
        state: Arc<Alive>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            inner,
            framing,
            idle_timeout: cfg.idle_timeout,
            write_timeout: cfg.write_timeout,
            read_timer: None,
            write_timer: None,
            write_in_flight: false,
            state,
            _permit: permit,
        }
    }

    /// Build a link around a ready-made stream (test/embedding helper).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn from_stream(
        io: Box<dyn AsyncReadWrite>,
        framing: LinkFraming,
        idle_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> Self {
        let (state, _) = Alive::new();
        Self {
            inner: Inner::Stream(io),
            framing,
            idle_timeout,
            write_timeout,
            read_timer: None,
            write_timer: None,
            write_in_flight: false,
            state,
            _permit: None,
        }
    }

    /// Fresh stream link (TCP or TLS) with a new liveness channel.
    pub(crate) fn new_stream(
        io: Box<dyn AsyncReadWrite>,
        framing: LinkFraming,
        cfg: &LinkConfig,
    ) -> Self {
        let (state, _) = Alive::new();
        Self::new(Inner::Stream(io), framing, cfg, state, None)
    }

    /// Fresh WebSocket link with a new liveness channel.
    pub(crate) fn new_ws(ws: WsIo, cfg: &LinkConfig) -> Self {
        let (state, _) = Alive::new();
        Self::new_ws_with(ws, cfg, state, None)
    }

    /// WebSocket link sharing an existing liveness channel and accept-concurrency
    /// permit (listener side): the permit is held until the link is dropped.
    pub(crate) fn new_ws_with(
        ws: WsIo,
        cfg: &LinkConfig,
        state: Arc<Alive>,
        permit: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self::new(Inner::Ws(ws), LinkFraming::Message, cfg, state, permit)
    }

    /// Build a WS link around a ready-made adapter with explicit timeouts
    /// (test helper for the write state machine).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn from_ws(
        ws: WsIo,
        idle_timeout: Option<Duration>,
        write_timeout: Option<Duration>,
    ) -> Self {
        let (state, _) = Alive::new();
        Self {
            inner: Inner::Ws(ws),
            framing: LinkFraming::Message,
            idle_timeout,
            write_timeout,
            read_timer: None,
            write_timer: None,
            write_in_flight: false,
            state,
            _permit: None,
        }
    }

    /// Framing dialect for the wire layer.
    pub fn framing(&self) -> LinkFraming {
        self.framing
    }

    /// Watch side of the liveness channel: fires once when the link dies
    /// (EOF, IO error, timeout or drop). Initial value is `true`.
    pub fn alive_rx(&self) -> watch::Receiver<bool> {
        self.state.tx.subscribe()
    }

    /// Current liveness snapshot.
    pub fn is_alive(&self) -> bool {
        *self.state.tx.borrow()
    }

    fn kill(&self) {
        self.state.kill();
    }

    /// Send one framed message (WS links only): the payload becomes exactly
    /// one binary WebSocket message, i.e. one unit for the Noise layer.
    pub async fn send_frame(&mut self, data: &[u8]) -> std::io::Result<()> {
        match &mut self.inner {
            Inner::Ws(_) => self.write_all(data).await,
            Inner::Stream(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "send_frame requires a Message-framed (WS) link",
            )),
        }
    }

    /// Receive one framed message into `buf` (WS links only); returns its
    /// length. Never merges two messages.
    pub async fn recv_frame(&mut self, buf: &mut BytesMut) -> std::io::Result<usize> {
        match &mut self.inner {
            Inner::Ws(ws) => ws.recv_message(buf).await,
            Inner::Stream(_) => Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "recv_frame requires a Message-framed (WS) link",
            )),
        }
    }

    fn arm_write_timer(&mut self) {
        if let Some(wto) = self.write_timeout {
            let timer = self
                .write_timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep(wto)));
            if !self.write_in_flight {
                timer.as_mut().reset(tokio::time::Instant::now() + wto);
                self.write_in_flight = true;
            }
        }
    }

    fn check_write_timer(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if self.write_in_flight {
            if let Some(timer) = &mut self.write_timer {
                if timer.as_mut().poll(cx).is_ready() {
                    self.write_in_flight = false;
                    let err = std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "transport write timed out",
                    );
                    return Poll::Ready(Err(err));
                }
            }
        }
        Poll::Pending
    }
}

impl AsyncRead for Link {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        // Poll the stream first: data available exactly at deadline expiry
        // must win over the timer.
        match this.inner.poll_read_inner(cx, buf) {
            Poll::Ready(Ok(())) => {
                if buf.filled().is_empty() {
                    this.kill(); // EOF
                } else if let Some(idle) = this.idle_timeout {
                    let timer = this
                        .read_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                    timer.as_mut().reset(tokio::time::Instant::now() + idle);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                this.kill();
                Poll::Ready(Err(e))
            }
            Poll::Pending => {
                if let Some(idle) = this.idle_timeout {
                    let timer = this
                        .read_timer
                        .get_or_insert_with(|| Box::pin(tokio::time::sleep(idle)));
                    if timer.as_mut().poll(cx).is_ready() {
                        this.kill();
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::TimedOut,
                            "transport idle read timeout",
                        )));
                    }
                }
                Poll::Pending
            }
        }
    }
}

impl AsyncWrite for Link {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = &mut *self;
        // A dead link (previous error, EOF or timeout) must not accept new
        // writes: this also guarantees a write that timed out mid-flush can
        // never be re-driven into a duplicate send.
        if !this.is_alive() {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "link closed",
            )));
        }
        if this.write_timeout.is_some() {
            this.arm_write_timer();
        }
        let res = this.inner.poll_write_inner(cx, buf);
        if let Poll::Ready(r) = &res {
            this.write_in_flight = false;
            if r.is_err() {
                this.kill();
            }
        } else if this.write_timeout.is_some() {
            // Still pending: enforce the deadline.
            if let Poll::Ready(Err(e)) = this.check_write_timer(cx) {
                this.kill();
                return Poll::Ready(Err(e));
            }
        }
        res
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let res = this.inner.poll_flush_inner(cx);
        if let Poll::Ready(Err(_)) = &res {
            this.kill();
        }
        res
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        let res = this.inner.poll_shutdown_inner(cx);
        if res.is_ready() {
            this.kill();
        }
        res
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.kill();
    }
}

impl Inner {
    fn poll_read_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match self {
            Inner::Stream(io) => std::pin::pin!(io).poll_read(cx, buf),
            Inner::Ws(ws) => std::pin::pin!(ws).poll_read(cx, buf),
        }
    }

    fn poll_write_inner(
        &mut self,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        match self {
            Inner::Stream(io) => std::pin::pin!(io).poll_write(cx, buf),
            Inner::Ws(ws) => std::pin::pin!(ws).poll_write(cx, buf),
        }
    }

    fn poll_flush_inner(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self {
            Inner::Stream(io) => std::pin::pin!(io).poll_flush(cx),
            Inner::Ws(ws) => std::pin::pin!(ws).poll_flush(cx),
        }
    }

    fn poll_shutdown_inner(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        match self {
            Inner::Stream(io) => std::pin::pin!(io).poll_shutdown(cx),
            Inner::Ws(ws) => std::pin::pin!(ws).poll_shutdown(cx),
        }
    }
}

/// Accepted-side listener. `accept()` yields the negotiated [`Link`] plus the
/// peer socket address; concurrency is bounded by
/// [`LinkConfig::accept_concurrency`] (permit held until the link is dropped).
pub struct Listener {
    inner: ListenerInner,
    cfg: Arc<LinkConfig>,
}

enum ListenerInner {
    Tcp {
        listener: tokio::net::TcpListener,
        gate: Arc<Semaphore>,
    },
    Ws {
        listener: tokio::net::TcpListener,
        gate: Arc<Semaphore>,
        tls: Option<tokio_rustls::TlsAcceptor>,
    },
}

impl Listener {
    pub(crate) fn tcp(listener: tokio::net::TcpListener, cfg: Arc<LinkConfig>) -> Self {
        Self {
            inner: ListenerInner::Tcp {
                listener,
                gate: Arc::new(Semaphore::new(cfg.accept_concurrency)),
            },
            cfg,
        }
    }

    pub(crate) fn ws(
        listener: tokio::net::TcpListener,
        tls: Option<tokio_rustls::TlsAcceptor>,
        cfg: Arc<LinkConfig>,
    ) -> Self {
        Self {
            inner: ListenerInner::Ws {
                listener,
                gate: Arc::new(Semaphore::new(cfg.accept_concurrency)),
                tls,
            },
            cfg,
        }
    }

    /// Local bound address.
    pub fn local_addr(&self) -> anyhow::Result<std::net::SocketAddr> {
        let listener = match &self.inner {
            ListenerInner::Tcp { listener, .. } | ListenerInner::Ws { listener, .. } => listener,
        };
        listener.local_addr().context("listener local_addr")
    }

    /// Accept the next link. WS/WSS listeners complete the (decoy-aware)
    /// HTTP upgrade inside this call, bounded by
    /// [`LinkConfig::handshake_timeout`]: a candidate that stalls (silent TCP
    /// client, unfinished TLS handshake, incomplete upgrade) is closed when
    /// the deadline hits. Each candidate consumes one accept-concurrency
    /// permit; a request that needs the decoy reverse proxy is handed to its
    /// own task holding that permit, so a slow backend exchange never blocks
    /// the next handshake.
    pub async fn accept(&self) -> anyhow::Result<(Link, std::net::SocketAddr)> {
        let (listener, gate) = match &self.inner {
            ListenerInner::Tcp { listener, gate } | ListenerInner::Ws { listener, gate, .. } => {
                (listener, gate)
            }
        };
        match &self.inner {
            ListenerInner::Tcp { .. } => {
                let permit = gate
                    .clone()
                    .acquire_owned()
                    .await
                    .context("accept gate closed")?;
                let (stream, peer) = listener.accept().await.context("tcp accept")?;
                crate::transport::tcp::configure(&stream, &self.cfg)
                    .context("socket configuration failed")?;
                let (state, _) = Alive::new();
                let link = Link::new(
                    Inner::Stream(Box::new(stream)),
                    LinkFraming::LengthPrefixed,
                    &self.cfg,
                    state,
                    Some(permit),
                );
                Ok((link, peer))
            }
            ListenerInner::Ws { tls, .. } => loop {
                // One accept-concurrency permit per candidate: an accepted WS
                // link holds it for its lifetime and a spawned decoy-proxy
                // task holds one for the proxied exchange — both draw from the
                // same bounded pool.
                let permit = gate
                    .clone()
                    .acquire_owned()
                    .await
                    .context("accept gate closed")?;
                let (stream, peer) = listener.accept().await.context("tcp accept")?;
                crate::transport::tcp::configure(&stream, &self.cfg)
                    .context("socket configuration failed")?;

                let io: Box<dyn AsyncReadWrite> = match tls {
                    Some(acceptor) => {
                        let handshake =
                            async { acceptor.accept(stream).await.context("tls accept") };
                        match with_handshake_deadline(self.cfg.handshake_timeout, handshake).await?
                        {
                            Some(tls_stream) => Box::new(tls_stream),
                            // Deadline hit: the candidate is dropped (socket
                            // closed) and its permit is released; try the next.
                            None => {
                                tracing::debug!(peer = %peer, "TLS handshake deadline");
                                continue;
                            }
                        }
                    }
                    None => Box::new(stream),
                };
                let classified = with_handshake_deadline(
                    self.cfg.handshake_timeout,
                    crate::transport::ws::accept_or_decoy(io, peer, &self.cfg),
                )
                .await?;
                match classified {
                    Some(crate::transport::ws::WsClassified::WebSocket(ws)) => {
                        // The liveness state and this candidate's permit travel
                        // with the link for its whole lifetime.
                        let (state, _) = Alive::new();
                        break Ok((Link::new_ws_with(ws, &self.cfg, state, Some(permit)), peer));
                    }
                    // The decoy reverse proxy owns the connection from here:
                    // its task runs under this candidate's permit.
                    Some(crate::transport::ws::WsClassified::Spawn(request)) => {
                        tokio::spawn(crate::transport::decoy_proxy::run_decoy_request(
                            *request, permit,
                        ));
                    }
                    // Static decoy served or connection dropped: the permit is
                    // released and the loop accepts the next candidate.
                    Some(crate::transport::ws::WsClassified::Handled) | None => {}
                }
            },
        }
    }
}

/// Run a handshake future under the optional accepted-side deadline.
/// `Ok(None)` means the deadline elapsed: the caller must close the candidate
/// and move on (the connection is dropped together with the future).
pub(crate) async fn with_handshake_deadline<F, T>(
    deadline: Option<Duration>,
    fut: F,
) -> anyhow::Result<Option<T>>
where
    F: std::future::Future<Output = anyhow::Result<T>>,
{
    match deadline {
        Some(t) => match tokio::time::timeout(t, fut).await {
            Ok(res) => res.map(Some),
            Err(_) => Ok(None),
        },
        None => fut.await.map(Some),
    }
}

/// Replay buffer used to hand an already-read HTTP request head to
/// tungstenite's server handshake.
pub(crate) struct PrefixedIo {
    pub prefix: BytesMut,
    pub io: Box<dyn AsyncReadWrite>,
}

impl AsyncRead for PrefixedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let n = self.prefix.len().min(buf.remaining());
            buf.put_slice(&self.prefix.split_to(n));
            return Poll::Ready(Ok(()));
        }
        std::pin::pin!(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::pin::pin!(&mut self.io).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::pin::pin!(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::pin::pin!(&mut self.io).poll_shutdown(cx)
    }
}
