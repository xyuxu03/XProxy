//! WebSocket / WSS transport.
//!
//! Client dials, listener-side decoy HTTP backend and the message-boundary
//! preserving [`WsIo`] adapter that turns a WebSocket into an
//! `AsyncRead + AsyncWrite` link:
//!
//! * one `poll_write` / `write_all` emits exactly **one** binary message
//!   (optionally padded);
//! * reads never merge bytes from two different messages, so the wire layer
//!   can treat "one message == one Noise message" (design §4.2) or run the
//!   same u16 length codec as TCP over it — both parse correctly.

use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use anyhow::{bail, Context as _};
use bytes::{BufMut, Bytes, BytesMut};
use futures_util::stream::{Stream, StreamExt as _};
use futures_util::Sink as _;
use tokio::io::{AsyncRead, AsyncReadExt as _, AsyncWrite, AsyncWriteExt as _, ReadBuf};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::http::header::USER_AGENT;
use tokio_tungstenite::tungstenite::http::HeaderValue;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

use crate::transport::config::{DecoyConfig, LinkConfig, PaddingConfig, TransportMode};
use crate::transport::decoy_proxy::DecoyTimeouts;
use crate::transport::link::{random_u32, AsyncReadWrite, PrefixedIo};

/// Where to reach a WS/WSS endpoint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WsEndpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
}

/// Pass-through handshake callback (server adds no headers).
fn noop_callback(
    _req: &tokio_tungstenite::tungstenite::handshake::client::Request,
    resp: tokio_tungstenite::tungstenite::handshake::server::Response,
) -> Result<
    tokio_tungstenite::tungstenite::handshake::server::Response,
    tokio_tungstenite::tungstenite::handshake::server::ErrorResponse,
> {
    Ok(resp)
}

/// Parse a WS/WSS dial target: either a full `ws(s)://host[:port][/path]` URL
/// or a bare `host:port`. The mode decides the scheme.
pub(crate) fn parse_endpoint(addr: &str, mode: TransportMode) -> anyhow::Result<WsEndpoint> {
    let default_port = match mode {
        TransportMode::Ws => 80,
        _ => 443,
    };

    // Strip an optional scheme (case-insensitive) *before* splitting the path.
    let lower = addr.to_ascii_lowercase();
    let rest = if lower.starts_with("wss://") {
        &addr[6..]
    } else if lower.starts_with("ws://") {
        &addr[5..]
    } else {
        addr
    };

    let (hostpart, path) = match rest.split_once('/') {
        Some((host, path)) => (host, format!("/{path}")),
        None => (rest, "/".to_string()),
    };

    let (host, port) = if let Some(stripped) = hostpart.strip_prefix('[') {
        // IPv6 literal
        let close = stripped
            .find(']')
            .with_context(|| format!("unterminated IPv6 literal in {addr}"))?;
        let host = stripped[..close].to_string();
        let after = &stripped[close + 1..];
        let port = after
            .strip_prefix(':')
            .map(|p| p.parse::<u16>())
            .transpose()
            .context("bad port")?
            .unwrap_or(default_port);
        (host, port)
    } else {
        match hostpart.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().context("bad port")?),
            None => (hostpart.to_string(), default_port),
        }
    };
    if host.is_empty() {
        bail!("empty host in WS address {addr:?}");
    }

    Ok(WsEndpoint { host, port, path })
}

fn ws_request_config(cfg: &LinkConfig) -> WebSocketConfig {
    let mut wc = WebSocketConfig::default();
    wc.max_message_size = Some(cfg.ws_max_message_size);
    wc
}

/// Build the client handshake request (exposed for tests).
pub(crate) fn build_request(
    ep: &WsEndpoint,
    mode: TransportMode,
    cfg: &LinkConfig,
) -> anyhow::Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let scheme = match mode {
        TransportMode::Ws => "ws",
        _ => "wss",
    };
    let hostport = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    let mut request = format!("{scheme}://{hostport}{}", ep.path)
        .into_client_request()
        .context("build websocket request")?;
    if let Some(ua) = &cfg.user_agent {
        let value = HeaderValue::from_str(ua).context("invalid user agent")?;
        request.headers_mut().insert(USER_AGENT, value);
    }
    Ok(request)
}

/// Perform the client handshake over an already-connected (possibly TLS,
/// possibly proxied) stream.
pub(crate) async fn ws_connect(
    io: Box<dyn AsyncReadWrite>,
    ep: &WsEndpoint,
    mode: TransportMode,
    cfg: &LinkConfig,
) -> anyhow::Result<WsIo> {
    let request = build_request(ep, mode, cfg)?;
    let (ws, _response) =
        tokio_tungstenite::client_async_with_config(request, io, Some(ws_request_config(cfg)))
            .await
            .context("websocket handshake failed")?;
    Ok(WsIo::new(ws, cfg.padding, cfg.ws_max_message_size))
}

/// What became of one accepted connection on a WS/WSS listener.
pub(crate) enum WsClassified {
    /// A real WebSocket connection, ready for framing.
    WebSocket(WsIo),
    /// A non-Upgrade request that must be reverse-proxied to the real decoy
    /// backend. The accept loop hands it to
    /// [`crate::transport::decoy_proxy::run_decoy_request`] on its own task,
    /// under its own accept-concurrency permit, so a slow exchange never
    /// blocks the next handshake.
    Spawn(Box<DecoyRequest>),
    /// A non-Upgrade request: the static decoy response was served (or the
    /// peer went away / sent garbage). The connection is finished.
    Handled,
}

/// One accepted non-Upgrade request handed to the decoy reverse proxy.
pub(crate) struct DecoyRequest {
    /// The accepted stream; body bytes already read with the head are in
    /// `remainder` and must not be lost.
    pub(crate) io: Box<dyn AsyncReadWrite>,
    pub(crate) peer: SocketAddr,
    /// Raw request head bytes, through the terminating CRLFCRLF.
    pub(crate) head: Bytes,
    /// Already-buffered bytes following the request head (body prefix).
    pub(crate) remainder: Bytes,
    pub(crate) decoy: DecoyConfig,
    /// Snapshot of the owning listener's transport config (dial timeouts).
    pub(crate) cfg: Arc<LinkConfig>,
    pub(crate) timeouts: DecoyTimeouts,
}

/// Inspect an accepted connection: serve the decoy HTTP backend for plain
/// requests, upgrade real WebSocket requests.
pub(crate) async fn accept_or_decoy(
    mut io: Box<dyn AsyncReadWrite>,
    peer: SocketAddr,
    cfg: &Arc<LinkConfig>,
) -> anyhow::Result<WsClassified> {
    let Some((head, remainder, parsed)) = read_request_head(io.as_mut()).await else {
        // Garbage or early EOF: close silently, no response, no fingerprint.
        return Ok(WsClassified::Handled);
    };
    if is_ws_upgrade(&parsed) {
        // Replay every byte read so far (head + body prefix) so the upgrade
        // sees the stream exactly as the peer wrote it.
        let mut prefix = BytesMut::from(head.as_ref());
        prefix.extend_from_slice(&remainder);
        let prefixed = Box::new(PrefixedIo { prefix, io }) as Box<dyn AsyncReadWrite>;
        let ws = tokio_tungstenite::accept_hdr_async_with_config(
            prefixed,
            noop_callback,
            Some(ws_request_config(cfg)),
        )
        .await
        .with_context(|| format!("websocket upgrade from {peer} failed"))?;
        return Ok(WsClassified::WebSocket(WsIo::new(
            ws,
            cfg.padding,
            cfg.ws_max_message_size,
        )));
    }
    if cfg.decoy.enabled {
        if cfg.decoy.backend.is_some() {
            return Ok(WsClassified::Spawn(Box::new(DecoyRequest {
                io,
                peer,
                head,
                remainder,
                decoy: cfg.decoy.clone(),
                cfg: Arc::clone(cfg),
                timeouts: DecoyTimeouts::from_config(cfg),
            })));
        }
        serve_decoy(io, &parsed, &cfg.decoy).await;
    }
    Ok(WsClassified::Handled)
}

type RawHead = (String, Vec<(String, String)>);

/// Cap on an inbound HTTP request head before it is parsed.
const REQUEST_HEAD_CAP: usize = 16 * 1024;

/// Read a bounded HTTP request head; `None` when the peer sends garbage,
/// exceeds the size cap or times out. Returns the head bytes, any body bytes
/// already read with them, and the parsed head. The cap is re-checked once
/// the terminator is found: the pre-read `buf.len()` guard alone would allow
/// one extra read chunk past the limit.
async fn read_request_head(io: &mut dyn AsyncReadWrite) -> Option<(Bytes, Bytes, RawHead)> {
    let mut buf = BytesMut::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            if pos + 4 > REQUEST_HEAD_CAP {
                return None;
            }
            let head = buf.split_to(pos + 4).freeze();
            // Bytes after the head terminator belong to the request body;
            // they must survive for the decoy reverse proxy.
            let remainder = buf.split().freeze();
            let parsed = parse_head(&head)?;
            return Some((head, remainder, parsed));
        }
        if buf.len() > REQUEST_HEAD_CAP {
            return None;
        }
        let read = tokio::time::timeout_at(deadline, io.read(&mut chunk)).await;
        match read {
            Err(_) | Ok(Err(_)) | Ok(Ok(0)) => return None,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
}

fn parse_head(head: &[u8]) -> Option<RawHead> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next()?.trim().to_string();
    let mut headers = Vec::new();
    for line in lines {
        let line = line.trim_end();
        if line.is_empty() {
            break;
        }
        if let Some((name, value)) = line.split_once(':') {
            headers.push((name.trim().to_ascii_lowercase(), value.trim().to_string()));
        }
    }
    Some((request_line, headers))
}

fn header<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, v)| v.as_str())
}

/// GET + `Upgrade: websocket` + `Connection: upgrade` + a session key.
fn is_ws_upgrade(head: &RawHead) -> bool {
    let (request_line, headers) = head;
    let method = request_line.split(' ').next().unwrap_or_default();
    if !method.eq_ignore_ascii_case("get") {
        return false;
    }
    let upgrade = header(headers, "upgrade").unwrap_or_default();
    let connection = header(headers, "connection").unwrap_or_default();
    let has_key = header(headers, "sec-websocket-key").is_some();
    upgrade.eq_ignore_ascii_case("websocket")
        && connection
            .split(',')
            .any(|t| t.trim().eq_ignore_ascii_case("upgrade"))
        && has_key
}

async fn serve_decoy(mut io: Box<dyn AsyncReadWrite>, head: &RawHead, decoy: &DecoyConfig) {
    let method = head.0.split(' ').next().unwrap_or_default();
    let reason = match decoy.status {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        301 => "Moved Permanently",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let body: &[u8] = if method.eq_ignore_ascii_case("head") {
        b""
    } else {
        decoy.body.as_bytes()
    };
    let mut resp = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n",
        decoy.status,
        reason,
        decoy.content_type,
        body.len()
    );
    for (name, value) in &decoy.extra_headers {
        resp.push_str(&format!("{name}: {value}\r\n"));
    }
    resp.push_str("\r\n");

    let mut out = resp.into_bytes();
    out.extend_from_slice(body);
    let _ = tokio::time::timeout(Duration::from_secs(5), io.write_all(&out)).await;
    let _ = io.shutdown().await;
}

// ---------------------------------------------------------------------------
// the adapter

/// `AsyncRead + AsyncWrite` view over a WebSocket with message semantics.
///
/// Write-side exactly-once guarantee: each successful `poll_write` input
/// produces exactly **one** binary message even across arbitrary
/// `Pending`/`Ready` sequences. Once a (padded) frame has been queued via
/// `start_send`, the length of the caller's buffer is recorded in
/// `pending_write` and any subsequent `poll_write` (the retry mandated by the
/// `AsyncWrite` contract) only drives `poll_flush` to completion and then
/// reports the *recorded* length — the retried buffer is never queued twice.
pub(crate) struct WsIo {
    ws: Pin<Box<tokio_tungstenite::WebSocketStream<Box<dyn AsyncReadWrite>>>>,
    read_buf: BytesMut,
    finished: bool,
    padding: PaddingConfig,
    max_message: usize,
    /// Length of the caller's buffer whose padded frame is already queued in
    /// the sink but whose flush has not completed. `Some(n)` means the next
    /// `poll_write` must finish flushing that frame and return `Ok(n)`.
    pending_write: Option<usize>,
}

impl WsIo {
    pub(crate) fn new(
        ws: tokio_tungstenite::WebSocketStream<Box<dyn AsyncReadWrite>>,
        padding: PaddingConfig,
        max_message: usize,
    ) -> Self {
        Self {
            ws: Box::pin(ws),
            read_buf: BytesMut::new(),
            finished: false,
            padding,
            max_message,
            pending_write: None,
        }
    }

    /// Read exactly one message into `out` (padding already stripped).
    pub(crate) async fn recv_message(&mut self, out: &mut BytesMut) -> std::io::Result<usize> {
        loop {
            if !self.read_buf.is_empty() {
                // Leftovers from a previously fetched message must drain first.
                let chunk = self.read_buf.split();
                let n = chunk.len();
                out.put(chunk);
                return Ok(n);
            }
            if self.finished {
                return Ok(0);
            }
            match self.ws.as_mut().next().await {
                None => {
                    self.finished = true;
                    return Ok(0);
                }
                Some(Err(e)) => return Err(ws_err_to_io(e)),
                Some(Ok(Message::Close(_))) => {
                    self.finished = true;
                    return Ok(0);
                }
                Some(Ok(Message::Binary(data))) => {
                    let data = strip_padding(data, self.padding);
                    let n = data.len();
                    out.put(data);
                    return Ok(n);
                }
                Some(Ok(Message::Text(_))) => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected text websocket frame",
                    ));
                }
                Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_))) => continue,
            }
        }
    }
}

impl AsyncRead for WsIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_buf.is_empty() {
                let n = this.read_buf.len().min(buf.remaining());
                let chunk = this.read_buf.split_to(n);
                buf.put_slice(&chunk);
                return Poll::Ready(Ok(()));
            }
            if this.finished {
                return Poll::Ready(Ok(())); // EOF
            }
            match this.ws.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    this.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(ws_err_to_io(e))),
                Poll::Ready(Some(Ok(Message::Close(_)))) => {
                    this.finished = true;
                    return Poll::Ready(Ok(()));
                }
                Poll::Ready(Some(Ok(Message::Binary(data)))) => {
                    let data = strip_padding(data, this.padding);
                    this.read_buf.put(data);
                }
                Poll::Ready(Some(Ok(Message::Text(_)))) => {
                    return Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "unexpected text websocket frame",
                    )));
                }
                Poll::Ready(Some(Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)))) => {
                    continue;
                }
            }
        }
    }
}

impl AsyncWrite for WsIo {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        // Resume an in-flight write: its frame is already queued in the sink.
        // Flush it to completion and report the *recorded* length; never
        // queue the retried buffer again (that would duplicate the message).
        if this.pending_write.is_some() {
            std::task::ready!(this.ws.as_mut().poll_flush(cx)).map_err(ws_err_to_io)?;
            let n = this
                .pending_write
                .take()
                .expect("pending_write checked above");
            return Poll::Ready(Ok(n));
        }
        if buf.len() > this.max_message {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "websocket message exceeds configured maximum",
            )));
        }
        let frame = pad(buf, this.padding);
        std::task::ready!(this.ws.as_mut().poll_ready(cx)).map_err(ws_err_to_io)?;
        this.ws
            .as_mut()
            .start_send(Message::Binary(Bytes::from(frame)))
            .map_err(ws_err_to_io)?;
        // Record ownership of the queued frame *before* any Pending return so
        // a retry can only ever resume — never re-queue — this message.
        this.pending_write = Some(buf.len());
        match this.ws.as_mut().poll_flush(cx) {
            Poll::Ready(Ok(())) => {
                this.pending_write = None;
                Poll::Ready(Ok(buf.len()))
            }
            Poll::Ready(Err(e)) => {
                this.pending_write = None;
                Poll::Ready(Err(ws_err_to_io(e)))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.ws.as_mut().poll_flush(cx).map_err(ws_err_to_io)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        self.ws.as_mut().poll_close(cx).map_err(ws_err_to_io)
    }
}

fn ws_err_to_io(e: tokio_tungstenite::tungstenite::Error) -> std::io::Error {
    use tokio_tungstenite::tungstenite::Error as E;
    match e {
        E::ConnectionClosed | E::AlreadyClosed => {
            std::io::Error::new(std::io::ErrorKind::UnexpectedEof, e.to_string())
        }
        E::Io(io) => io,
        other => std::io::Error::new(std::io::ErrorKind::InvalidData, other.to_string()),
    }
}

// ---------------------------------------------------------------------------
// padding

/// Append `n ∈ [min, max]` pseudo-random bytes whose last byte encodes `n`.
fn pad(payload: &[u8], cfg: PaddingConfig) -> Vec<u8> {
    if !cfg.enabled {
        return payload.to_vec();
    }
    let span = (cfg.max - cfg.min) as u32 + 1;
    let n = cfg.min as u32 + (random_u32() % span);
    let n = n.clamp(1, 255) as usize;
    let mut out = Vec::with_capacity(payload.len() + n);
    out.extend_from_slice(payload);
    for _ in 0..n.saturating_sub(1) {
        out.push((random_u32() & 0xff) as u8);
    }
    out.push(n as u8);
    out
}

/// Strip the padding suffix added by [`pad`].
fn strip_padding(data: Bytes, cfg: PaddingConfig) -> Bytes {
    if !cfg.enabled || data.is_empty() {
        return data;
    }
    let n = data[data.len() - 1] as usize;
    if n == 0 || n > data.len() {
        return data; // malformed or legacy peer; pass through untouched
    }
    data.slice(..data.len() - n)
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}
