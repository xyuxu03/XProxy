use std::time::Duration;

use bytes::{Buf, Bytes, BytesMut};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::OwnedSemaphorePermit;

use crate::transport::config::{DecoyBackend, LinkConfig};
use crate::transport::link::AsyncReadWrite;
use crate::transport::tcp;
use crate::transport::ws::DecoyRequest;

const MAX_BODY: usize = 1024 * 1024;
pub(crate) const MAX_HEAD: usize = 16 * 1024;
const MAX_CHUNK_LINE: usize = 1024;
const MAX_TRAILERS: usize = 16 * 1024;
const PUMP_CHUNK: usize = 16 * 1024;
const MAX_INTERIM_RESPONSES: usize = 5;

#[derive(Debug, Clone, Copy)]
pub(crate) struct DecoyTimeouts {
    pub(crate) backend_connect: Option<Duration>,
    pub(crate) backend_head: Duration,
    pub(crate) body_idle: Duration,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ProxyError {
    BadRequest,
    PayloadTooLarge,
    ExpectationFailed,
    BadGateway,
    GatewayTimeout,
    Closed,
}

impl ProxyError {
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

pub(crate) async fn run_decoy_request(req: DecoyRequest, _permit: OwnedSemaphorePermit) {
    tracing::debug!(peer = %req.peer, "decoy reverse proxy request");
    let mut io = req.io;
    let timeouts = req.timeouts;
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
        return Ok(());
    };

    let parsed = parse_request_head(head)?;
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

#[derive(Debug)]
pub(crate) struct ReqHead {
    pub(crate) method: String,
    pub(crate) target: String,
    pub(crate) version_11: bool,
    pub(crate) headers: Vec<(String, String)>,
    pub(crate) body: ReqBody,
    pub(crate) expect_continue: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ReqBody {
    None,
    Length(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Framing {
    None,
    Length(u64),
    Chunked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FramingViolation {
    DuplicateContentLength,
    ConflictingLengthAndTransfer,
    MultipleTransferEncoding,
    TransferEncodingNotChunked,
    MalformedContentLength,
}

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

fn parse_header_lines<'a>(lines: impl Iterator<Item = &'a str>) -> Option<Vec<(String, String)>> {
    let mut headers = Vec::new();
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return None;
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
            return None;
        }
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

fn connection_named_tokens(headers: &[(String, String)]) -> Vec<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case("connection"))
        .flat_map(|(_, value)| value.split(','))
        .map(|token| token.trim().to_ascii_lowercase())
        .filter(|token| !token.is_empty())
        .collect()
}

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

pub(crate) fn parse_chunk_size(line: &[u8]) -> Option<u64> {
    let end = line.iter().position(|&b| b == b';').unwrap_or(line.len());
    let text = std::str::from_utf8(&line[..end]).ok()?.trim();
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    u64::from_str_radix(text, 16).ok()
}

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
            if error.to_string().contains("timed out") {
                Err(ProxyError::GatewayTimeout)
            } else {
                Err(ProxyError::BadGateway)
            }
        }
    }
}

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
            continue;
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
            return Err(ProxyError::BadGateway);
        }
        if resp.status < 200 {
            interim += 1;
            if interim > MAX_INTERIM_RESPONSES {
                return Err(ProxyError::BadGateway);
            }
            continue;
        }
        return Ok((resp, leftover));
    }
}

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
            Ok(Ok(_)) | Ok(Err(_)) => return Err(ProxyError::BadGateway),
            Err(_) => return Err(ProxyError::GatewayTimeout),
        }
    }
}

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
    if !version.eq_ignore_ascii_case("http/1.1") && matches!(framing, Framing::Chunked) {
        return Err(ProxyError::BadGateway);
    }
    let body = match framing {
        Framing::Chunked => RespBody::Chunked,
        Framing::Length(len) => RespBody::Length(len),
        Framing::None => RespBody::Eof,
    };
    Ok(RespHead {
        status_line,
        status,
        headers,
        body,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClientFraming {
    None,
    Length(u64),
    Chunked,
    Eof,
}

fn client_framing(resp: &RespHead, client_11: bool, body_expected: bool) -> ClientFraming {
    if !body_expected {
        return ClientFraming::None;
    }
    match resp.body {
        RespBody::Length(n) => ClientFraming::Length(n),
        RespBody::Chunked if client_11 => ClientFraming::Chunked,
        RespBody::Chunked | RespBody::Eof => ClientFraming::Eof,
    }
}

fn build_client_response_head(resp: &RespHead, framing: ClientFraming) -> Bytes {
    let mut out = BytesMut::new();
    out.extend_from_slice(resp.status_line.as_bytes());
    out.extend_from_slice(b"\r\n");
    for (name, value) in forwardable_headers(&resp.headers) {
        if name.eq_ignore_ascii_case("content-length") && !matches!(framing, ClientFraming::None) {
            continue;
        }
        out.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    match framing {
        ClientFraming::None => {}
        ClientFraming::Length(n) => {
            out.extend_from_slice(format!("Content-Length: {n}\r\n").as_bytes())
        }
        ClientFraming::Chunked => out.extend_from_slice(b"Transfer-Encoding: chunked\r\n"),
        ClientFraming::Eof => {}
    }
    out.extend_from_slice(b"Connection: close\r\n");
    out.extend_from_slice(b"\r\n");
    out.freeze()
}

async fn stream_response_body(
    backend: &mut Box<dyn AsyncReadWrite>,
    client: &mut Box<dyn AsyncReadWrite>,
    resp_body: RespBody,
    framing: ClientFraming,
    mut pending: BytesMut,
    t: DecoyTimeouts,
) -> Result<(), ProxyError> {
    if matches!(framing, ClientFraming::None) {
        return Ok(());
    }
    match resp_body {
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
                    return Err(ProxyError::Closed);
                }
                write_all_bounded(client, &piece, t.client_write).await?;
                remaining -= piece.len() as u64;
            }
            Ok(())
        }
        RespBody::Eof => loop {
            let piece = next_piece(&mut pending, backend, PUMP_CHUNK, t.body_idle).await?;
            if piece.is_empty() {
                return Ok(());
            }
            write_all_bounded(client, &piece, t.client_write).await?;
        },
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
            pending.advance(2);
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
