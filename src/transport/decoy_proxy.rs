//! Real HTTP reverse proxy for non-Upgrade requests on WS/WSS listeners
//! (`--decoy-backend http://host:port`).
//!
//! Design rules:
//!
//! * the client request line (method, origin-form path+query) and body are
//!   forwarded verbatim; framing toward the backend is re-declared, never
//!   inherited from the client;
//! * hop-by-hop headers are stripped on both legs (`Connection` and its named
//!   tokens, `Upgrade`, `Keep-Alive`, `Proxy-Connection`, `Proxy-Authenticate`,
//!   `Proxy-Authorization`, `TE`, `Trailer`, `Transfer-Encoding`); `Expect` is
//!   dropped (the body is buffered and sent eagerly) and `Content-Length` is
//!   re-added canonically;
//! * ambiguous heads are rejected outright — duplicate `Content-Length`,
//!   `Content-Length` plus `Transfer-Encoding`, obs-fold continuations,
//!   whitespace before the header colon, non-token field names, non-printable
//!   or absolute-form targets — so the listener cannot become a
//!   request-smuggling relay;
//! * request bodies are buffered under a 1 MiB cap (chunked request bodies
//!   are decoded and re-declared as `Content-Length`); larger bodies answer
//!   413;
//! * response bodies are streamed with the framing the backend chose:
//!   `Content-Length`, chunked (re-framed toward HTTP/1.1 clients, raw
//!   EOF-delimited toward 1.0 clients) or EOF-delimited;
//! * every wait is bounded; backend DNS/refused/malformed failures answer 502
//!   and backend connect/head timeouts answer 504 — never a fake success — and
//!   no XProxy-specific header is ever added to either leg.

use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;

use crate::transport::config::{DecoyBackend, LinkConfig};
use crate::transport::link::AsyncReadWrite;
use crate::transport::tcp;
use crate::transport::ws::DecoyRequest;

/// Request body cap; larger bodies are refused with 413.
const MAX_BODY: usize = 1024 * 1024;
/// Cap on a request/response head per leg.
pub(crate) const MAX_HEAD: usize = 16 * 1024;
/// Cap on one chunk-size line (including extensions) while decoding chunked.
const MAX_CHUNK_LINE: usize = 1024;
/// Cap on total trailer bytes after a chunked body.
const MAX_TRAILERS: usize = 16 * 1024;
/// Streaming chunk size for the body pumps.
const PUMP_CHUNK: usize = 16 * 1024;
/// How many interim (1xx) response heads are tolerated before giving up.
const MAX_INTERIM_RESPONSES: usize = 5;

/// Bounded waits for one decoy exchange. Runtime values derive from the
/// listener's `LinkConfig`; tests shrink them to keep failures fast.
#[derive(Debug, Clone, Copy)]
pub(crate) struct DecoyTimeouts {
    /// Backend TCP connect budget (`LinkConfig::connect_timeout` at runtime).
    pub(crate) backend_connect: Option<Duration>,
    /// Deadline for the backend response head.
    pub(crate) backend_head: Duration,
    /// Per-read deadline while streaming bodies in either direction.
    pub(crate) body_idle: Duration,
    /// Per-write deadline toward the client.
    pub(crate) client_write: Duration,
}

impl DecoyTimeouts {
    pub(crate) fn from_config(cfg: &LinkConfig) -> Self {
        Self {
            backend_connect: cfg.connect_timeout,
            backend_head: Duration::from_secs(10),
            body_idle: Duration::from_secs(30),
            client_write: Duration::from_secs(10),
        }
    }
}

/// Terminal outcomes of a decoy exchange.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyError {
    /// Malformed request head; smuggling-shaped input gets a real 400.
    BadRequest,
    /// Request body over the configured cap; answered with 413.
    PayloadTooLarge,
    /// An `Expect` header the proxy will not satisfy; answered with 417
    /// before any body is read or the backend is contacted.
    ExpectationFailed,
    /// Backend unreachable (DNS, refused, reset) or malformed response head.
    BadGateway,
    /// Backend connect or response-head deadline elapsed.
    GatewayTimeout,
    /// A peer vanished mid-exchange; nothing useful can be said anymore.
    Closed,
}

impl ProxyError {
    /// The synthesized client response for recoverable failures; `None` means
    /// close silently (the peer is gone or already has the real answer).
    fn response(self) -> Option<(u16, &'static str, &'static str)> {
        match self {
            Self::BadRequest => Some((400, "Bad Request", "Bad Request\n")),
            Self::PayloadTooLarge => Some((413, "Payload Too Large", "Payload Too Large\n")),
            Self::ExpectationFailed => Some((417, "Expectation Failed", "Expectation Failed\n")),
            Self::BadGateway => Some((502, "Bad Gateway", "Bad Gateway\n")),
            Self::GatewayTimeout => Some((504, "Gateway Timeout", "Gateway Timeout\n")),
            Self::Closed => None,
        }
    }
}

/// Serve one decoy request while holding the accept-concurrency permit that
/// bounded its accepting handshake: live WS links and decoy exchanges draw
/// from the same bounded pool, so decoy traffic can never outgrow
/// `LinkConfig::accept_concurrency`.
pub(crate) async fn run_decoy_request(req: DecoyRequest, _permit: OwnedSemaphorePermit) {
    // Decoy traffic stays debug-only: no listener-path log noise, no fingerprint.
    tracing::debug!(peer = %req.peer, "decoy reverse proxy request");
    let mut io = req.io;
    let timeouts = req.timeouts;
    // Once the final response head reached the client, a later failure may
    // only close the connection — never append a second (synthesized)
    // response. Interim 1xx responses do not count as "started".
    let mut response_started = false;
    let result = decoy_exchange(
        &mut io,
        &req.head,
        req.remainder.clone(),
        &req.decoy,
        &req.cfg,
        timeouts,
        &mut response_started,
    )
    .await;
    if let Err(error) = result {
        if !response_started {
            if let Some((status, reason, text)) = error.response() {
                write_simple_response(&mut io, status, reason, text, timeouts.client_write).await;
            }
        }
    }
    let _ = io.shutdown().await;
}

/// Proxy one request/response exchange end to end. `response_started` flips
/// to `true` once the final response head has been written to the client.
async fn decoy_exchange(
    client: &mut Box<dyn AsyncReadWrite>,
    head: &[u8],
    remainder: Bytes,
    decoy: &crate::transport::config::DecoyConfig,
    cfg: &LinkConfig,
    t: DecoyTimeouts,
    response_started: &mut bool,
) -> Result<(), ProxyError> {
    let Some(backend) = &decoy.backend else {
        return Ok(()); // unreachable: Spawn is only produced with a backend
    };

    let parsed = parse_request_head(head)?;
    // Standard `Expect: 100-continue`: release the client to send its body
    // before anything is read or dialed. Other Expect values answer 417 here
    // (in parse) instead of stalling into a timeout.
    if parsed.expect_continue && !matches!(parsed.body, ReqBody::None) {
        write_all_bounded(client, b"HTTP/1.1 100 Continue\r\n\r\n", t.client_write).await?;
    }
    let body = collect_request_body(client, remainder, parsed.body, t).await?;

    let mut backend_io = connect_backend(backend, cfg, t).await?;
    let request = build_backend_request(&parsed, body.len(), backend);
    write_all_bounded(&mut backend_io, &request, t.body_idle).await?;
    if !body.is_empty() {
        write_all_bounded(&mut backend_io, &body, t.body_idle).await?;
    }

    let (resp, leftover) = read_response_head(&mut backend_io, t).await?;
    let body_expected =
        !parsed.method.eq_ignore_ascii_case("head") && resp.status != 204 && resp.status != 304;
    let framing = client_framing(&resp, parsed.version_11, body_expected);
    let head = build_client_response_head(&resp, framing);
    write_all_bounded(client, &head, t.client_write).await?;
    *response_started = true;
    stream_response_body(&mut backend_io, client, resp.body, framing, leftover, t).await?;
    Ok(())
}

// ---------------------------------------------------------------------------
// request head

#[derive(Debug)]
pub(crate) struct ReqHead {
    pub(crate) method: String,
    /// Original origin-form target (path + query), forwarded verbatim.
    pub(crate) target: String,
    pub(crate) version_11: bool,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: ReqBody,
    /// The request carried exactly one `Expect: 100-continue`.
    pub(crate) expect_continue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqBody {
    None,
    Length(u64),
    Chunked,
}

/// Body framing shared by both legs, produced by [`scan_framing`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
}

/// Ambiguities that make a message unfit for forwarding. Both legs reject all
/// of them: a proxy must never guess what a sender meant.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingViolation {
    /// More than one `Content-Length` (even with equal values).
    DuplicateContentLength,
    /// `Content-Length` together with any `Transfer-Encoding`.
    ConflictingLengthAndTransfer,
    /// More than one `Transfer-Encoding` header.
    MultipleTransferEncoding,
    /// A `Transfer-Encoding` whose complete value is not `chunked`.
    TransferEncodingNotChunked,
    /// `Content-Length` is not a plain digit string.
    MalformedContentLength,
}

/// Strict framing-header scan shared by the request and response legs:
/// at most one `Content-Length` (digits only), at most one
/// `Transfer-Encoding` whose complete value is exactly `chunked`
/// (surrounding OWS and case tolerated), and never both.
fn scan_framing(headers: &[(String, String)]) -> Result<Framing, FramingViolation> {
    let mut content_length: Option<u64> = None;
    let mut cl_count = 0usize;
    let mut te_count = 0usize;
    let mut te_chunked = false;
    for (name, value) in headers {
        if name.eq_ignore_ascii_case("content-length") {
            cl_count += 1;
            if value.is_empty() || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(FramingViolation::MalformedContentLength);
            }
            content_length = Some(
                value
                    .parse::<u64>()
                    .map_err(|_| FramingViolation::MalformedContentLength)?,
            );
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            te_count += 1;
            te_chunked = value.trim().eq_ignore_ascii_case("chunked");
        }
    }
    if cl_count > 1 {
        return Err(FramingViolation::DuplicateContentLength);
    }
    if cl_count > 0 && te_count > 0 {
        return Err(FramingViolation::ConflictingLengthAndTransfer);
    }
    if te_count > 1 {
        return Err(FramingViolation::MultipleTransferEncoding);
    }
    if te_count == 1 {
        if !te_chunked {
            return Err(FramingViolation::TransferEncodingNotChunked);
        }
        return Ok(Framing::Chunked);
    }
    Ok(match content_length {
        Some(len) => Framing::Length(len),
        None => Framing::None,
    })
}

/// Strict request-head parse for the proxy leg. Every rejection here closes
/// the request with 400 before the backend is ever contacted.
pub(crate) fn parse_request_head(head: &[u8]) -> Result<ReqHead, ProxyError> {
    let text = std::str::from_utf8(head).map_err(|_| ProxyError::BadRequest)?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ').filter(|p| !p.is_empty());
    let (method, target, version) = match (parts.next(), parts.next(), parts.next(), parts.next()) {
        (Some(m), Some(t), Some(v), None) => (m, t, v),
        _ => return Err(ProxyError::BadRequest),
    };
    if !is_token(method) {
        return Err(ProxyError::BadRequest);
    }
    // Origin-form, printable, space-free (a space would have split the line),
    // no fragment: anything else is not a request a reverse proxy forwards.
    if !target.starts_with('/')
        || target.len() > 8 * 1024
        || target.contains('#')
        || target.bytes().any(|b| !(0x21..=0x7e).contains(&b))
    {
        return Err(ProxyError::BadRequest);
    }
    let version_11 = version.eq_ignore_ascii_case("HTTP/1.1");
    if !version_11 && !version.eq_ignore_ascii_case("HTTP/1.0") {
        return Err(ProxyError::BadRequest);
    }
    let headers = parse_header_lines(lines).ok_or(ProxyError::BadRequest)?;

    // Host rules: exactly one Host per message (any version), non-empty;
    // HTTP/1.1 additionally requires one. The backend request is always
    // HTTP/1.1, so a missing Host is supplied from the configured authority.
    let mut host_count = 0usize;
    let mut host_value = String::new();
    let mut expect_count = 0usize;
    let mut expect_continue = false;
    for (name, value) in &headers {
        if name.eq_ignore_ascii_case("host") {
            host_count += 1;
            host_value = value.clone();
        } else if name.eq_ignore_ascii_case("expect") {
            expect_count += 1;
            expect_continue = value.trim().eq_ignore_ascii_case("100-continue");
        }
    }
    if host_count > 1 || (host_count == 1 && host_value.is_empty()) {
        return Err(ProxyError::BadRequest);
    }
    if version_11 && host_count == 0 {
        return Err(ProxyError::BadRequest);
    }
    if expect_count > 1 {
        return Err(ProxyError::BadRequest);
    }
    if expect_count == 1 && !expect_continue {
        return Err(ProxyError::ExpectationFailed);
    }

    // Framing: exactly one Content-Length or exactly chunked TE, never both.
    // HTTP/1.0 requests may not use Transfer-Encoding at all.
    let framing = scan_framing(&headers).map_err(|_| ProxyError::BadRequest)?;
    if !version_11 && matches!(framing, Framing::Chunked) {
        return Err(ProxyError::BadRequest);
    }
    let body = match framing {
        Framing::Chunked => ReqBody::Chunked,
        Framing::Length(len) if len > MAX_BODY as u64 => return Err(ProxyError::PayloadTooLarge),
        Framing::Length(len) => ReqBody::Length(len),
        Framing::None => ReqBody::None,
    };

    Ok(ReqHead {
        method: method.to_string(),
        target: target.to_string(),
        version_11,
        headers,
        body,
        expect_continue,
    })
}

/// Shared strict header-line parser: `None` on obs-fold, whitespace before the
/// colon, non-token names or control characters in values.
fn parse_header_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break; // end of the head block
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return None; // obs-fold continuation
        }
        let (name, value) = line.split_once(':')?;
        if name.is_empty()
            || name.ends_with(' ')
            || name.ends_with('\t')
            || !name.bytes().all(is_tchar_byte)
        {
            return None;
        }
        if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
            return None; // control characters cannot appear in a field value
        }
        // Original spelling is kept; matching happens case-insensitively.
        headers.push((name.to_string(), value.trim().to_string()));
    }
    Some(headers)
}

fn is_tchar_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

fn is_token(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_tchar_byte)
}

// ---------------------------------------------------------------------------
// hop-by-hop filtering

/// Header names that die at a proxy hop (RFC 9110 §7.6.1 plus the classic
/// proxy set). `name` must already be lowercase.
pub(crate) fn is_hop_by_hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "proxy-connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}

/// Field names named inside `Connection:` die with it.
fn connection_named_tokens(headers: &[(String, String)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

/// Headers that may cross one proxy hop. Original name spelling is preserved:
/// the answer must stay byte-faithful to the origin, not normalized.
pub(crate) fn forwardable_headers(headers: &[(String, String)]) -> Vec<(String, String)> {
    let named = connection_named_tokens(headers);
    headers
        .iter()
        .filter(|(name, _)| {
            let lower = name.to_ascii_lowercase();
            !is_hop_by_hop(&lower) && !named.contains(&lower)
        })
        .cloned()
        .collect()
}

// ---------------------------------------------------------------------------
// request body

/// Buffer the full request body (bounded): `Content-Length` bodies are read
/// exactly; chunked bodies are decoded so the backend leg can be re-declared
/// with a plain `Content-Length` (chunk framing is never relayed raw).
async fn collect_request_body(
    client: &mut Box<dyn AsyncReadWrite>,
    remainder: Bytes,
    body: ReqBody,
    t: DecoyTimeouts,
) -> Result<Bytes, ProxyError> {
    let mut pending = BytesMut::from(&remainder[..]);
    match body {
        ReqBody::None => Ok(Bytes::new()),
        ReqBody::Length(len) => {
            let mut buf = vec![0u8; len as usize];
            read_exact_buffered(&mut pending, client, &mut buf, t.body_idle).await?;
            Ok(Bytes::from(buf))
        }
        ReqBody::Chunked => {
            let mut out = BytesMut::new();
            decode_chunked_into(&mut pending, client, &mut out, t.body_idle).await?;
            Ok(out.freeze())
        }
    }
}

/// Decode a chunked stream into `out`, bounded by `MAX_BODY`. The cap check
/// is overflow-free: `size` can be `u64::MAX` from a hostile size line and
/// must never reach an allocation.
async fn decode_chunked_into(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    out: &mut BytesMut,
    idle: Duration,
) -> Result<(), ProxyError> {
    loop {
        let line = read_line(pending, io, MAX_CHUNK_LINE, idle).await?;
        let size = parse_chunk_size(&line).ok_or(ProxyError::BadRequest)?;
        if size == 0 {
            consume_trailers(pending, io, idle).await?;
            return Ok(());
        }
        // Invariant: out.len() <= MAX_BODY, so this subtraction cannot
        // underflow and the comparison cannot overflow.
        let remaining = (MAX_BODY - out.len()) as u64;
        if size > remaining {
            return Err(ProxyError::PayloadTooLarge);
        }
        let mut chunk = vec![0u8; size as usize];
        read_exact_buffered(pending, io, &mut chunk, idle).await?;
        out.extend_from_slice(&chunk);
        let crlf = read_exact_small(pending, io, 2, idle).await?;
        if crlf.as_ref() != b"\r\n" {
            return Err(ProxyError::BadRequest);
        }
    }
}

/// Chunk size line: hex digits, optional `;extensions` ignored.
pub(crate) fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let end = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    let text = std::str::from_utf8(&line[..end]).ok()?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

/// Consume and discard trailer lines after the terminating chunk.
async fn consume_trailers(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    idle: Duration,
) -> Result<(), ProxyError> {
    let mut total = 0usize;
    loop {
        let line = read_line(pending, io, MAX_CHUNK_LINE, idle).await?;
        total += line.len();
        if total > MAX_TRAILERS {
            return Err(ProxyError::BadRequest);
        }
        if line.is_empty() {
            return Ok(());
        }
    }
}

// ---------------------------------------------------------------------------
// backend leg

async fn connect_backend(
    backend: &DecoyBackend,
    cfg: &LinkConfig,
    t: DecoyTimeouts,
) -> Result<Box<dyn AsyncReadWrite>, ProxyError> {
    let dial = tcp::dial_direct(&backend.host, backend.port, cfg);
    let result = match t.backend_connect {
        Some(budget) => match tokio::time::timeout(budget, dial).await {
            Ok(result) => result,
            Err(_) => return Err(ProxyError::GatewayTimeout),
        },
        None => dial.await,
    };
    match result {
        Ok(stream) => Ok(Box::new(stream)),
        Err(error) => {
            // Our own dial timeouts read "connect {addr} timed out after …";
            // every other failure (DNS, refused, reset) is a bad gateway.
            if error.to_string().contains("timed out") {
                Err(ProxyError::GatewayTimeout)
            } else {
                Err(ProxyError::BadGateway)
            }
        }
    }
}

/// Authority for the `Host` header generated when the client sent none
/// (HTTP/1.0): `host` without the default port, bracketed IPv6 otherwise.
pub(crate) fn backend_authority(backend: &DecoyBackend) -> String {
    let host = if backend.host.contains(':') {
        format!("[{}]", backend.host)
    } else {
        backend.host.clone()
    };
    if backend.port == 80 {
        host
    } else {
        format!("{host}:{}", backend.port)
    }
}

/// Rebuild the backend request: original method/target, filtered headers,
/// canonical framing, `Connection: close`. A client Host passes through; a
/// request without one (only possible for HTTP/1.0) gets the configured
/// authority so the unified HTTP/1.1 backend request is RFC-compliant.
pub(crate) fn build_backend_request(
    req: &ReqHead,
    body_len: usize,
    backend: &DecoyBackend,
) -> Bytes {
    let has_host = req
        .headers
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case("host"));
    let mut out = BytesMut::new();
    out.extend_from_slice(format!("{} {} HTTP/1.1\r\n", req.method, req.target).as_bytes());
    if !has_host {
        out.extend_from_slice(format!("Host: {}\r\n", backend_authority(backend)).as_bytes());
    }
    for (name, value) in forwardable_headers(&req.headers) {
        if name.eq_ignore_ascii_case("content-length") || name.eq_ignore_ascii_case("expect") {
            continue; // re-declared below / the body is sent eagerly
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    out.extend_from_slice(b"Connection: close\r\n");
    if body_len > 0 || !matches!(req.body, ReqBody::None) {
        out.extend_from_slice(format!("Content-Length: {body_len}\r\n").as_bytes());
    }
    out.extend_from_slice(b"\r\n");
    out.freeze()
}

#[derive(Debug)]
pub(crate) struct RespHead {
    /// Verbatim status line (version, code, reason as the backend wrote it).
    pub(crate) status_line: String,
    pub(crate) status: u16,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: RespBody,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RespBody {
    Length(u64),
    Chunked,
    Eof,
}

/// Read the backend response head, skipping interim (1xx) responses. Returns
/// the parsed head plus any body bytes already read with it (they must feed
/// the body stream, never be dropped).
async fn read_response_head(
    backend: &mut Box<dyn AsyncReadWrite>,
    t: DecoyTimeouts,
) -> Result<(RespHead, BytesMut), ProxyError> {
    let mut leftover = BytesMut::new();
    let mut interim = 0;
    loop {
        let (head, rest) = read_head_block(backend, leftover, t.backend_head).await?;
        leftover = rest;
        let resp = parse_response_head(&head)?;
        if resp.status == 101 {
            // We never ask the backend to upgrade; a 101 here is nonsense.
            return Err(ProxyError::BadGateway);
        }
        if resp.status < 200 {
            interim += 1;
            if interim > MAX_INTERIM_RESPONSES {
                return Err(ProxyError::BadGateway);
            }
            continue; // interim head without a body; the real head follows
        }
        return Ok((resp, leftover));
    }
}

/// Read one head block (through its terminating CRLFCRLF), bounded. Returns
/// the head bytes and whatever followed them in the same reads. The cap is
/// re-checked once the terminator is found: the pre-read `buf.len()` guard
/// alone allows one extra read chunk past the limit.
async fn read_head_block(
    io: &mut Box<dyn AsyncReadWrite>,
    mut buf: BytesMut,
    timeout: Duration,
) -> Result<(Bytes, BytesMut), ProxyError> {
    let mut chunk = [0u8; 1024];
    loop {
        if let Some(pos) = find_subsequence(&buf, b"\r\n\r\n") {
            if pos + 4 > MAX_HEAD {
                return Err(ProxyError::BadGateway);
            }
            let head = buf.split_to(pos + 4).freeze();
            return Ok((head, buf));
        }
        if buf.len() > MAX_HEAD {
            return Err(ProxyError::BadGateway);
        }
        match tokio::time::timeout(timeout, io.read(&mut chunk)).await {
            Ok(Ok(n)) if n > 0 => buf.extend_from_slice(&chunk[..n]),
            Ok(Ok(_)) | Ok(Err(_)) => return Err(ProxyError::BadGateway), // closed
            Err(_) => return Err(ProxyError::GatewayTimeout),             // deadline
        }
    }
}

/// Strict backend head parse; a backend that speaks ambiguous HTTP gets 502.
pub(crate) fn parse_response_head(head: &[u8]) -> Result<RespHead, ProxyError> {
    let text = std::str::from_utf8(head).map_err(|_| ProxyError::BadGateway)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("").to_string();
    let mut parts = status_line.split(' ').filter(|p| !p.is_empty());
    let version = parts.next().unwrap_or("");
    let code = parts.next().unwrap_or("");
    if !(version.eq_ignore_ascii_case("http/1.0") || version.eq_ignore_ascii_case("http/1.1")) {
        return Err(ProxyError::BadGateway);
    }
    if code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
        return Err(ProxyError::BadGateway);
    }
    let status: u16 = code.parse().map_err(|_| ProxyError::BadGateway)?;
    let headers = parse_header_lines(lines).ok_or(ProxyError::BadGateway)?;

    let framing = scan_framing(&headers).map_err(|_| ProxyError::BadGateway)?;
    // Chunked is an HTTP/1.1 coding: an HTTP/1.0 backend response may not
    // declare it at all.
    if !version.eq_ignore_ascii_case("http/1.1") && matches!(framing, Framing::Chunked) {
        return Err(ProxyError::BadGateway);
    }
    let body = match framing {
        Framing::Chunked => RespBody::Chunked,
        Framing::Length(len) => RespBody::Length(len),
        // No length and no chunked coding: the body runs to EOF (the request
        // declared `Connection: close`, so the backend terminates it).
        Framing::None => RespBody::Eof,
    };
    Ok(RespHead {
        status_line,
        status,
        headers,
        body,
    })
}

// ---------------------------------------------------------------------------
// client leg

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientFraming {
    /// No body at all (HEAD, 204, 304); backend headers pass through as-is.
    None,
    /// Exactly `n` bytes, declared with `Content-Length`.
    Length(u64),
    /// Chunked re-framing toward an HTTP/1.1 client.
    Chunked,
    /// Body until the backend closes; declared by our `Connection: close`.
    Eof,
}

fn client_framing(resp: &RespHead, client_11: bool, body_expected: bool) -> ClientFraming {
    if !body_expected {
        return ClientFraming::None;
    }
    match resp.body {
        RespBody::Length(n) => ClientFraming::Length(n),
        // An HTTP/1.0 client cannot be sent chunked framing: fall back to
        // EOF-delimited streaming (declared by Connection: close).
        RespBody::Chunked if client_11 => ClientFraming::Chunked,
        RespBody::Chunked | RespBody::Eof => ClientFraming::Eof,
    }
}

/// Rebuild the response head for the client: backend status line verbatim,
/// filtered headers, framing re-declared by us, `Connection: close`.
fn build_client_response_head(resp: &RespHead, framing: ClientFraming) -> Bytes {
    let mut out = BytesMut::new();
    out.extend_from_slice(resp.status_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in forwardable_headers(&resp.headers) {
        if name.eq_ignore_ascii_case("content-length") && !matches!(framing, ClientFraming::None) {
            continue; // re-declared below
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    match framing {
        ClientFraming::None => {}
        ClientFraming::Length(n) => {
            out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes())
        }
        ClientFraming::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        ClientFraming::Eof => {} // declared by Connection: close below
    }
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.freeze()
}

/// Stream the response body to the client. Reading is driven by the
/// backend's declared framing (`resp_body`), writing by the client framing we
/// declared in the head — the two are independent (e.g. a chunked backend
/// body is decoded and streamed raw to an HTTP/1.0 client). `pending` carries
/// body bytes that arrived together with the head.
async fn stream_response_body(
    backend: &mut Box<dyn AsyncReadWrite>,
    client: &mut Box<dyn AsyncReadWrite>,
    resp_body: RespBody,
    framing: ClientFraming,
    mut pending: BytesMut,
    t: DecoyTimeouts,
) -> Result<(), ProxyError> {
    // No body was declared for the client (HEAD, 204, 304): read nothing.
    if matches!(framing, ClientFraming::None) {
        return Ok(());
    }
    match resp_body {
        // Fixed length: copy exactly n bytes; the client head declared the
        // same Content-Length, so the framing on the write side is identity.
        RespBody::Length(total) => {
            let mut remaining = total;
            while remaining > 0 {
                let piece = next_piece(
                    &mut pending,
                    backend,
                    remaining.min(PUMP_CHUNK as u64) as usize,
                    t.body_idle,
                )
                .await?;
                if piece.is_empty() {
                    return Err(ProxyError::Closed); // backend died mid-body
                }
                write_all_bounded(client, &piece, t.client_write).await?;
                remaining -= piece.len() as u64;
            }
            Ok(())
        }
        // EOF-delimited backend body: stream raw until the backend closes
        // (the client head declared Connection: close).
        RespBody::Eof => loop {
            let piece = next_piece(&mut pending, backend, PUMP_CHUNK, t.body_idle).await?;
            if piece.is_empty() {
                return Ok(()); // backend closed: the EOF-delimited body is done
            }
            write_all_bounded(client, &piece, t.client_write).await?;
        },
        // Chunked backend body: decode the chunk stream. An HTTP/1.1 client
        // gets it re-framed as chunked; an HTTP/1.0 client gets the bare
        // payload with EOF framing. Raw chunk bytes are never relayed.
        RespBody::Chunked => loop {
            let line = read_line(&mut pending, backend, MAX_CHUNK_LINE, t.body_idle).await?;
            let size = parse_chunk_size(&line).ok_or(ProxyError::BadGateway)?;
            if size == 0 {
                consume_trailers(&mut pending, backend, t.body_idle).await?;
                if matches!(framing, ClientFraming::Chunked) {
                    write_all_bounded(client, b"0\r\n\r\n", t.client_write).await?;
                }
                return Ok(());
            }
            if matches!(framing, ClientFraming::Chunked) {
                write_all_bounded(client, format!("{size:x}\r\n").as_bytes(), t.client_write)
                    .await?;
            }
            pump_exact(&mut pending, backend, client, size, t).await?;
            if matches!(framing, ClientFraming::Chunked) {
                write_all_bounded(client, b"\r\n", t.client_write).await?;
            }
            let crlf = read_exact_small(&mut pending, backend, 2, t.body_idle).await?;
            if crlf.as_ref() != b"\r\n" {
                return Err(ProxyError::BadGateway);
            }
        },
    }
}

/// Stream exactly `want` bytes from the backend to the client.
async fn pump_exact(
    pending: &mut BytesMut,
    backend: &mut Box<dyn AsyncReadWrite>,
    client: &mut Box<dyn AsyncReadWrite>,
    mut want: u64,
    t: DecoyTimeouts,
) -> Result<(), ProxyError> {
    while want > 0 {
        let piece = next_piece(
            pending,
            backend,
            want.min(PUMP_CHUNK as u64) as usize,
            t.body_idle,
        )
        .await?;
        if piece.is_empty() {
            return Err(ProxyError::Closed);
        }
        write_all_bounded(client, &piece, t.client_write).await?;
        want -= piece.len() as u64;
    }
    Ok(())
}

/// Next body bytes from `pending` or the socket, at most `max` of them.
/// Empty means clean EOF.
async fn next_piece(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    max: usize,
    idle: Duration,
) -> Result<Bytes, ProxyError> {
    if !pending.is_empty() {
        let take = pending.len().min(max);
        return Ok(pending.split_to(take).freeze());
    }
    let mut chunk = vec![0u8; max];
    let n = read_bounded(io, &mut chunk, idle).await?;
    chunk.truncate(n);
    Ok(Bytes::from(chunk))
}

// ---------------------------------------------------------------------------
// shared primitives

/// One read under a deadline; any error, EOF-of-call or timeout is `Closed`.
async fn read_bounded(
    io: &mut Box<dyn AsyncReadWrite>,
    buf: &mut [u8],
    idle: Duration,
) -> Result<usize, ProxyError> {
    match tokio::time::timeout(idle, io.read(buf)).await {
        Ok(Ok(n)) => Ok(n),
        _ => Err(ProxyError::Closed),
    }
}

/// Fill `out` exactly, draining `pending` first.
async fn read_exact_buffered(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    out: &mut [u8],
    idle: Duration,
) -> Result<(), ProxyError> {
    let mut filled = 0;
    while filled < out.len() {
        if !pending.is_empty() {
            let take = pending.len().min(out.len() - filled);
            out[filled..filled + take].copy_from_slice(&pending.split_to(take));
            filled += take;
            continue;
        }
        let n = read_bounded(io, &mut out[filled..], idle).await?;
        if n == 0 {
            return Err(ProxyError::Closed);
        }
        filled += n;
    }
    Ok(())
}

async fn read_exact_small(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    want: usize,
    idle: Duration,
) -> Result<Bytes, ProxyError> {
    let mut buf = vec![0u8; want];
    read_exact_buffered(pending, io, &mut buf, idle).await?;
    Ok(Bytes::from(buf))
}

/// Read one CRLF-terminated line (the CRLF is consumed, not returned);
/// over-long lines are malformed.
async fn read_line(
    pending: &mut BytesMut,
    io: &mut Box<dyn AsyncReadWrite>,
    cap: usize,
    idle: Duration,
) -> Result<Vec<u8>, ProxyError> {
    let mut line = Vec::new();
    loop {
        if let Some(pos) = find_subsequence(pending, b"\r\n") {
            line.extend_from_slice(&pending.split_to(pos));
            pending.advance(2); // the CRLF itself
            if line.len() > cap {
                return Err(ProxyError::BadRequest);
            }
            return Ok(line);
        }
        if pending.len() + line.len() > cap {
            return Err(ProxyError::BadRequest);
        }
        let mut chunk = [0u8; PUMP_CHUNK];
        let n = read_bounded(io, &mut chunk, idle).await?;
        if n == 0 {
            return Err(ProxyError::Closed);
        }
        pending.extend_from_slice(&chunk[..n]);
    }
}

async fn write_all_bounded(
    io: &mut Box<dyn AsyncReadWrite>,
    data: &[u8],
    timeout: Duration,
) -> Result<(), ProxyError> {
    match tokio::time::timeout(timeout, io.write_all(data)).await {
        Ok(Ok(())) => Ok(()),
        _ => Err(ProxyError::Closed),
    }
}

/// Minimal, generic HTTP response for proxy-generated failures. No Server or
/// product header is added: the answer must not fingerprint the tool.
async fn write_simple_response(
    io: &mut Box<dyn AsyncReadWrite>,
    status: u16,
    reason: &str,
    text: &str,
    timeout: Duration,
) {
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        text.len()
    );
    let mut out = head.into_bytes();
    out.extend_from_slice(text.as_bytes());
    let _ = tokio::time::timeout(timeout, io.write_all(&out)).await;
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}
