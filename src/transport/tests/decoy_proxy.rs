//! Decoy reverse proxy (`--decoy-backend`): strict head parsing, hop-by-hop
//! filtering, request-body framing, backend failure mapping and live
//! proxy round-trips over loopback. The static decoy page (no backend) is
//! covered by `wss_tls.rs`; here the real proxy path is exercised.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

use crate::transport::config::{DecoyBackend, DecoyConfig, LinkConfig, TransportMode};
use crate::transport::decoy_proxy::{
    backend_authority, build_backend_request, forwardable_headers, is_hop_by_hop, parse_chunk_size,
    parse_request_head, parse_response_head, run_decoy_request, DecoyTimeouts, ProxyError, ReqBody,
    ReqHead, RespBody, MAX_HEAD,
};
use crate::transport::ws::DecoyRequest;
use crate::transport::{Transport, XT};

use super::*;

// ---------------------------------------------------------------------------
// helpers

fn body_of(head: &ReqHead) -> ReqBody {
    head.body
}

fn fast_timeouts() -> DecoyTimeouts {
    DecoyTimeouts {
        backend_connect: Some(Duration::from_secs(2)),
        backend_head: Duration::from_secs(2),
        body_idle: Duration::from_secs(2),
        client_write: Duration::from_secs(2),
    }
}

fn hurry_timeouts() -> DecoyTimeouts {
    DecoyTimeouts {
        backend_connect: Some(Duration::from_millis(500)),
        backend_head: Duration::from_millis(300),
        body_idle: Duration::from_millis(300),
        client_write: Duration::from_millis(300),
    }
}

struct Recorded {
    head: String,
    body: Vec<u8>,
}

type Responder = Arc<dyn Fn(&Recorded) -> Vec<u8> + Send + Sync>;

/// A loopback HTTP backend: one connection per request (the proxy sends
/// `Connection: close`), records every request, answers via `responder`.
async fn spawn_backend(responder: Responder) -> (u16, Arc<Mutex<Vec<Recorded>>>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let recorded = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let responder = Arc::clone(&responder);
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 1024];
                let head_end = loop {
                    if let Some(pos) = find_head_end(&buf) {
                        break pos + 4;
                    }
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        return; // peer gave up
                    }
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let content_length: usize = head
                    .lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
                    .and_then(|line| line.split(':').nth(1))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = buf[head_end..].to_vec();
                while body.len() < content_length {
                    let n = sock.read(&mut chunk).await.unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_length);
                let record = Recorded { head, body };
                let response = responder(&record);
                // Record before answering so a client that saw the response can
                // immediately assert on the recorded request.
                sink.lock().unwrap().push(record);
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, recorded)
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

/// Dial budget used by the Unix refused-port probe below: a candidate only
/// counts as provably refused when the refusal lands *within* this window,
/// which equals the connect budget of the test that consumes the port — so a
/// probe-certified port can never fall into the 504 timeout branch.
#[cfg(not(target_os = "windows"))]
const REFUSAL_PROBE_TIMEOUT: Duration = Duration::from_millis(500);

/// (Unix only) A low port that provably refuses connections.
///
/// Binding an ephemeral port (`0`) and releasing it is NOT deterministic:
/// the freed port returns to the dynamic-port pool that every concurrent
/// port-0 listener draws from, so another test's silent listener could claim
/// it. Instead, dial fixed low ports — outside the ephemeral range, which
/// port-0 listeners never pick — and accept a candidate only when it refuses
/// immediately. This probe must NOT be used on Windows: the CI runners drop
/// low-port dials entirely (job 145968807940 timed out on all candidates),
/// so Windows uses the 0.0.0.0 fixture from [`unreachable_backend`].
#[cfg(not(target_os = "windows"))]
async fn find_refused_port() -> u16 {
    // Well-known services that are never listening in CI, led by discard (9)
    // and echo (7). Connecting to low ports needs no privilege on any
    // supported platform.
    const CANDIDATES: [u16; 8] = [9, 7, 1, 19, 17, 13, 11, 79];
    let mut skipped: Vec<String> = Vec::new();
    for port in CANDIDATES {
        let attempt = tokio::time::timeout(
            REFUSAL_PROBE_TIMEOUT,
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        match attempt {
            // The only acceptable outcome: an immediate refusal — exactly what
            // the production dial will observe moments later.
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                return port;
            }
            Ok(Ok(_)) => skipped.push(format!("{port}: something is listening")),
            Ok(Err(error)) => skipped.push(format!("{port}: unexpected error {error}")),
            Err(_) => skipped.push(format!(
                "{port}: no refusal within {REFUSAL_PROBE_TIMEOUT:?} (ambiguous)"
            )),
        }
    }
    panic!(
        "no provably-refused loopback port found (probed {CANDIDATES:?} with \
         {REFUSAL_PROBE_TIMEOUT:?}): {}",
        skipped.join("; ")
    );
}

/// Explicit port paired with the `0.0.0.0` Windows fixture (see
/// [`unreachable_backend`]): any port works because the address itself is
/// unreachable, and a fixed low port keeps the URL stable in diagnostics.
#[cfg(target_os = "windows")]
const WINDOWS_UNREACHABLE_PORT: u16 = 9;

/// Host and port of a backend that the decoy proxy deterministically cannot
/// reach, so the exchange must answer 502 (a real dial failure) and never 504.
///
/// * Windows: `0.0.0.0:<port>`. Connecting to the unspecified address fails
///   immediately with os error 10049 / WSAEADDRNOTAVAIL
///   (`ErrorKind::AddrNotAvailable`) — CI-verified and independent of
///   firewall state or refusal timing. Note this is NOT
///   `ConnectionRefused`; it is the AddrNotAvailable error path. Low ports
///   must not be probed on Windows: the CI runners drop low-port dials
///   entirely (job 145968807940 timed out on all probe candidates).
/// * Unix: a probe-certified low port that refuses immediately
///   (ECONNREFUSED). `0.0.0.0` is NOT usable there — connecting to it hits
///   loopback, which is exactly what a real listener may occupy.
async fn unreachable_backend() -> (String, u16) {
    #[cfg(target_os = "windows")]
    {
        ("0.0.0.0".to_string(), WINDOWS_UNREACHABLE_PORT)
    }
    #[cfg(not(target_os = "windows"))]
    {
        ("127.0.0.1".to_string(), find_refused_port().await)
    }
}

/// Run one decoy exchange over a duplex pair; returns what the "client" saw.
/// The backend is always loopback; use [`spawn_proxy`] directly for a
/// different backend host (e.g. the Windows `0.0.0.0` unreachable fixture).
async fn proxy_once(
    head: &str,
    remainder: &[u8],
    backend_port: u16,
    timeouts: DecoyTimeouts,
) -> Vec<u8> {
    let mut client_side = spawn_proxy("127.0.0.1", backend_port, head, remainder, timeouts).await;
    client_side
        .write_all(head.as_bytes())
        .await
        .expect("write request head");
    if !remainder.is_empty() {
        client_side
            .write_all(remainder)
            .await
            .expect("write request remainder");
    }
    let mut response = Vec::new();
    client_side
        .read_to_end(&mut response)
        .await
        .expect("read decoy response");
    response
}

/// Spawn the decoy proxy task over a duplex pair and return the client half
/// for step-by-step (interactive) request writing. The backend host is a
/// parameter so platform-specific fixtures (e.g. `0.0.0.0` on Windows) are
/// not silently rewritten to loopback.
async fn spawn_proxy(
    backend_host: &str,
    backend_port: u16,
    head: &str,
    remainder: &[u8],
    timeouts: DecoyTimeouts,
) -> tokio::io::DuplexStream {
    let (client_side, proxy_side) = tokio::io::duplex(256 * 1024);
    let decoy = DecoyConfig {
        backend: Some(DecoyBackend {
            host: backend_host.to_string(),
            port: backend_port,
        }),
        ..DecoyConfig::default()
    };
    let request = DecoyRequest {
        io: Box::new(proxy_side),
        peer: "127.0.0.1:64999".parse().unwrap(),
        head: Bytes::from(head.to_owned()),
        remainder: Bytes::from(remainder.to_vec()),
        decoy,
        cfg: Arc::new(LinkConfig::new(TransportMode::Ws)),
        timeouts,
    };
    let permit: OwnedSemaphorePermit = Arc::new(Semaphore::new(1)).acquire_owned().await.unwrap();
    tokio::spawn(run_decoy_request(request, permit));
    client_side
}

// ---------------------------------------------------------------------------
// pure parsing

#[test]
fn parses_simple_get_with_query() {
    let head = b"GET /a/b?x=1&y=2 HTTP/1.1\r\nHost: example.test\r\n\r\n";
    let req = parse_request_head(head).unwrap();
    assert_eq!(req.method, "GET");
    assert_eq!(req.target, "/a/b?x=1&y=2");
    assert!(req.version_11);
    assert_eq!(body_of(&req), ReqBody::None);
    // Original header spelling is preserved; only matching is case-insensitive.
    assert_eq!(req.headers[0].0, "Host");
}

#[test]
fn parses_length_and_chunked_bodies() {
    let req =
        parse_request_head(b"POST /p HTTP/1.1\r\nHost: h\r\nContent-Length: 5\r\n\r\n").unwrap();
    assert_eq!(body_of(&req), ReqBody::Length(5));

    let req =
        parse_request_head(b"POST /p HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\n\r\n")
            .unwrap();
    assert!(matches!(body_of(&req), ReqBody::Chunked));
    assert!(req.version_11);

    // Transfer-Encoding is an HTTP/1.1 coding: HTTP/1.0 requests may not
    // declare it at all.
    assert_eq!(
        parse_request_head(b"POST /p HTTP/1.0\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(),
        ProxyError::BadRequest
    );
}

#[test]
fn transfer_encoding_rules_are_strict_on_both_legs() {
    // Duplicate TE headers are rejected even when both say chunked.
    assert_eq!(
        parse_request_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadRequest
    );
    // Mixed codings across two headers: rejected.
    assert_eq!(
        parse_request_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadRequest
    );
    // One header listing several codings: rejected (value must be exactly
    // `chunked`).
    assert_eq!(
        parse_request_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadRequest
    );
    // The same strictness for backend responses (502, not 400).
    assert_eq!(
        parse_response_head(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadGateway
    );
    assert_eq!(
        parse_response_head(
            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadGateway
    );
    assert_eq!(
        parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\n").unwrap_err(),
        ProxyError::BadGateway
    );
    // Chunked on an HTTP/1.0 backend response is malformed too.
    assert_eq!(
        parse_response_head(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").unwrap_err(),
        ProxyError::BadGateway
    );
    // OWS and case around the value are tolerated.
    let resp =
        parse_response_head(b"HTTP/1.1 200 OK\r\nTransfer-Encoding:  Chunked \r\n\r\n").unwrap();
    assert_eq!(resp.body, RespBody::Chunked);
}

#[test]
fn host_header_rules() {
    // HTTP/1.1 requires exactly one Host.
    assert_eq!(
        parse_request_head(b"GET / HTTP/1.1\r\n\r\n").unwrap_err(),
        ProxyError::BadRequest
    );
    // Duplicate Host is rejected for ANY version.
    assert_eq!(
        parse_request_head(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").unwrap_err(),
        ProxyError::BadRequest
    );
    assert_eq!(
        parse_request_head(b"GET / HTTP/1.0\r\nHost: a\r\nHost: b\r\n\r\n").unwrap_err(),
        ProxyError::BadRequest
    );
    // Empty Host value is rejected for any version that sends one.
    assert_eq!(
        parse_request_head(b"GET / HTTP/1.1\r\nHost: \r\n\r\n").unwrap_err(),
        ProxyError::BadRequest
    );
    // HTTP/1.0 may omit Host entirely (the backend leg supplies one).
    let req = parse_request_head(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    assert!(!req.version_11);
}

#[test]
fn expect_header_rules() {
    // Exactly one Expect: 100-continue is recognized.
    let req = parse_request_head(
        b"POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nContent-Length: 2\r\n\r\n",
    )
    .unwrap();
    assert!(req.expect_continue);

    // Any other Expect value is refused with 417 semantics.
    assert_eq!(
        parse_request_head(b"POST / HTTP/1.1\r\nHost: h\r\nExpect: 200-ok\r\n\r\n").unwrap_err(),
        ProxyError::ExpectationFailed
    );
    // Duplicate Expect headers are ambiguous.
    assert_eq!(
        parse_request_head(
            b"POST / HTTP/1.1\r\nHost: h\r\nExpect: 100-continue\r\nExpect: 100-continue\r\n\r\n"
        )
        .unwrap_err(),
        ProxyError::BadRequest
    );
}

#[test]
fn backend_request_supplies_configured_host_when_client_omits_it() {
    let backend = DecoyBackend {
        host: "decoy.test".into(),
        port: 8080,
    };
    // HTTP/1.0 without Host: the unified HTTP/1.1 request gets the authority.
    let req = parse_request_head(b"GET / HTTP/1.0\r\n\r\n").unwrap();
    let text = String::from_utf8(build_backend_request(&req, 0, &backend).to_vec()).unwrap();
    assert!(
        text.starts_with("GET / HTTP/1.1\r\nHost: decoy.test:8080\r\n"),
        "{text:?}"
    );
    assert!(text.contains("Connection: close"), "{text:?}");

    // A client Host is passed through and never overwritten.
    let req = parse_request_head(b"GET / HTTP/1.1\r\nHost: client.test\r\n\r\n").unwrap();
    let text = String::from_utf8(build_backend_request(&req, 0, &backend).to_vec()).unwrap();
    assert!(text.contains("Host: client.test\r\n"), "{text:?}");
    assert!(!text.contains("decoy.test"), "{text:?}");

    // Default port 80 renders a bare host; IPv6 gets brackets.
    assert_eq!(
        backend_authority(&DecoyBackend {
            host: "decoy.test".into(),
            port: 80
        }),
        "decoy.test"
    );
    assert_eq!(
        backend_authority(&DecoyBackend {
            host: "::1".into(),
            port: 8080
        }),
        "[::1]:8080"
    );
}

#[test]
fn rejects_smuggling_shapes() {
    let cases: Vec<(&[u8], ProxyError)> = vec![
        // Duplicate Content-Length, even with equal values.
        (
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Content-Length together with Transfer-Encoding.
        (
            b"POST / HTTP/1.1\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n"
                .as_slice(),
            ProxyError::BadRequest,
        ),
        // Unsupported transfer coding.
        (
            b"POST / HTTP/1.1\r\nTransfer-Encoding: gzip\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // obs-fold continuation line.
        (
            b"GET / HTTP/1.1\r\nX-A: one\r\n two\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Whitespace before the header colon.
        (
            b"GET / HTTP/1.1\r\nHost : h\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Non-token field name.
        (
            b"GET / HTTP/1.1\r\nFo o: v\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Control character in a field value.
        (
            b"GET / HTTP/1.1\r\nX-A: \x01bad\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Absolute-form target.
        (
            b"GET http://evil.test/x HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Fragment in the target.
        (
            b"GET /a#frag HTTP/1.1\r\nHost: h\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Unknown version.
        (b"GET / HTTP/2.0\r\n\r\n".as_slice(), ProxyError::BadRequest),
        // Non-digit or signed Content-Length.
        (
            b"POST / HTTP/1.1\r\nContent-Length: +5\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Wrong token count.
        (
            b"GET / HTTP/1.1 extra\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Non-token method.
        (
            b"GE(T / HTTP/1.1\r\n\r\n".as_slice(),
            ProxyError::BadRequest,
        ),
        // Non-ASCII target.
        ("GET /ä HTTP/1.1\r\n\r\n".as_bytes(), ProxyError::BadRequest),
    ];
    for (head, expected) in cases {
        assert_eq!(
            parse_request_head(head).unwrap_err(),
            expected,
            "head: {:?}",
            String::from_utf8_lossy(head)
        );
    }
}

#[test]
fn oversized_content_length_answers_413_at_parse_time() {
    let head = format!(
        "POST / HTTP/1.1\r\nHost: h\r\nContent-Length: {}\r\n\r\n",
        1024 * 1024 + 1
    );
    assert_eq!(
        parse_request_head(head.as_bytes()).unwrap_err(),
        ProxyError::PayloadTooLarge
    );
}

#[test]
fn hop_by_hop_headers_are_filtered_on_both_sides() {
    let headers: Vec<(String, String)> = [
        ("connection", "keep-alive, x-hop"),
        ("x-hop", "must-die"),
        ("upgrade", "websocket"),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("proxy-authenticate", "Basic realm=x"),
        ("proxy-authorization", "Basic dXNlcjpwYXNz"),
        ("te", "trailers"),
        ("trailer", "x-checksum"),
        ("transfer-encoding", "chunked"),
        ("host", "example.test"),
        ("content-type", "text/plain"),
        ("x-custom", "keep me"),
    ]
    .iter()
    .map(|(n, v)| (n.to_string(), v.to_string()))
    .collect();

    for name in headers.iter().map(|(n, _)| n.as_str()) {
        assert_eq!(
            is_hop_by_hop(name),
            !matches!(name, "host" | "content-type" | "x-custom" | "x-hop"),
            "{name}"
        );
    }

    let kept: Vec<String> = forwardable_headers(&headers)
        .into_iter()
        .map(|(n, _)| n)
        .collect();
    assert_eq!(kept, vec!["host", "content-type", "x-custom"]);
}

#[test]
fn parses_chunk_size_lines() {
    assert_eq!(parse_chunk_size(b"A"), Some(10));
    assert_eq!(parse_chunk_size(b"1a;ext=1"), Some(26));
    assert_eq!(parse_chunk_size(b"0"), Some(0));
    assert_eq!(parse_chunk_size(b""), None);
    assert_eq!(parse_chunk_size(b"zz"), None);
    assert_eq!(parse_chunk_size(b"-5"), None);
}

// ---------------------------------------------------------------------------
// live proxy round-trips

#[tokio::test]
async fn proxies_get_preserving_method_path_query_and_filters_headers() {
    let (port, recorded) = spawn_backend(Arc::new(|req: &Recorded| {
        assert!(req.head.starts_with("GET /live-check?token=abc HTTP/1.1\r\n"), "{}", req.head);
        let lower = req.head.to_ascii_lowercase();
        assert!(lower.contains("host: probe.test"), "{}", req.head);
        assert!(!lower.contains("x-hop"), "hop-by-hop leaked: {}", req.head);
        assert!(!lower.contains("proxy-authorization"), "{}", req.head);
        assert!(lower.contains("connection: close"), "{}", req.head);
        b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\nX-Backend: yes\r\nConnection: keep-alive\r\n\r\ndecoy-ok!".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /live-check?token=abc HTTP/1.1\r\nHost: probe.test\r\nX-Hop: must-die\r\nProxy-Authorization: Basic zzz\r\nConnection: keep-alive, x-hop\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.contains("X-Backend: yes"), "{text:?}");
    assert!(text.ends_with("decoy-ok!"), "{text:?}");
    // Hop-by-hop data from the backend is stripped; we declare close.
    assert!(text.contains("Connection: close"), "{text:?}");
    assert!(
        !text.to_ascii_lowercase().contains("keep-alive"),
        "{text:?}"
    );
    // No tool fingerprint anywhere.
    assert!(!text.to_ascii_lowercase().contains("xproxy"), "{text:?}");

    let records = recorded.lock().unwrap();
    assert_eq!(records.len(), 1);
    assert!(records[0].body.is_empty());
}

#[tokio::test]
async fn proxies_post_body_with_content_length() {
    let (port, recorded) = spawn_backend(Arc::new(|req: &Recorded| {
        assert!(
            req.head.starts_with("POST /post-me HTTP/1.1\r\n"),
            "{}",
            req.head
        );
        assert!(
            req.head.to_ascii_lowercase().contains("content-length: 11"),
            "{}",
            req.head
        );
        assert_eq!(req.body, b"hello world");
        format!(
            "HTTP/1.1 201 Created\r\nContent-Length: {}\r\n\r\necho:{}",
            req.body.len() + 5,
            String::from_utf8_lossy(&req.body)
        )
        .into_bytes()
    }))
    .await;

    let response = proxy_once(
        "POST /post-me HTTP/1.1\r\nHost: probe.test\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\n",
        b"hello world",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 201 Created\r\n"), "{text:?}");
    assert!(text.ends_with("echo:hello world"), "{text:?}");
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn decodes_chunked_request_body_into_content_length() {
    let (port, recorded) = spawn_backend(Arc::new(|req: &Recorded| {
        assert!(
            req.head.to_ascii_lowercase().contains("content-length: 11"),
            "{}",
            req.head
        );
        assert!(
            !req.head.to_ascii_lowercase().contains("transfer-encoding"),
            "{}",
            req.head
        );
        assert_eq!(req.body, b"hello world");
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    }))
    .await;

    let response = proxy_once(
        "POST /chunked HTTP/1.1\r\nHost: probe.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn relays_chunked_response_framing_to_http11_client() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nx-check: v\r\n\r\n".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /chunked-out HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.contains("Transfer-Encoding: chunked"), "{text:?}");
    // The backend's chunk framing and trailers are re-framed, not relayed raw.
    assert!(
        text.ends_with("5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n"),
        "{text:?}"
    );
    assert!(!text.contains("x-check"), "{text:?}");
    assert!(
        text.contains("hello world") || text.contains("hello\r\n6\r\n world"),
        "{text:?}"
    );
}

#[tokio::test]
async fn downgrades_chunked_response_to_eof_framing_for_http10_client() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n5\r\nworld\r\n0\r\n\r\n".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /old HTTP/1.0\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    // The backend's status line is forwarded verbatim (HTTP/1.1 is a legal
    // answer to an HTTP/1.0 request); only the chunked framing is downgraded.
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    // No chunk framing may reach an HTTP/1.0 client; raw body + close instead.
    assert!(
        !text.to_ascii_lowercase().contains("transfer-encoding"),
        "{text:?}"
    );
    assert!(text.ends_with("helloworld"), "{text:?}");
    assert!(text.contains("Connection: close"), "{text:?}");
}

#[tokio::test]
async fn streams_eof_delimited_response_until_backend_close() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nstreamed-until-close".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /eof HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("streamed-until-close"), "{text:?}");
    assert!(text.contains("Connection: close"), "{text:?}");
}

#[tokio::test]
async fn head_request_gets_headers_without_body() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 123\r\nConnection: close\r\n\r\n".to_vec()
    }))
    .await;

    let response = proxy_once(
        "HEAD /meta HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.contains("Content-Length: 123"), "{text:?}");
    // Head block only: nothing after the terminating blank line.
    assert!(text.ends_with("\r\n\r\n"), "{text:?}");
}

#[tokio::test]
async fn backend_status_500_is_passed_through_verbatim() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 5\r\n\r\nboom!".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /boom HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 500 Internal Server Error\r\n"),
        "{text:?}"
    );
    assert!(text.ends_with("boom!"), "{text:?}");
}

#[tokio::test]
async fn unreachable_backend_answers_502() {
    let (backend_host, backend_port) = unreachable_backend().await;
    // The fixture is certified unreachable: on Unix a direct dial to the
    // probe-certified low port refuses immediately (ECONNREFUSED); on Windows
    // a dial to 0.0.0.0:<port> fails immediately with os error 10049 /
    // WSAEADDRNOTAVAIL (`ErrorKind::AddrNotAvailable`) — NOT
    // ConnectionRefused, and independent of firewall behavior or refusal
    // timing. Both are non-timeout dial failures and must classify as a
    // refusal (502), never as a connect timeout (504), so the hurry budget
    // stays exactly as tight as for every other failure-mapping test. The
    // fixture host is passed verbatim to the backend config (never rewritten
    // to loopback).
    let mut client = spawn_proxy(
        &backend_host,
        backend_port,
        "GET / HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        hurry_timeouts(),
    )
    .await;
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: probe.test\r\n\r\n")
        .await
        .expect("write request head");
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .await
        .expect("read decoy response");
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"), "{text:?}");
    assert!(!text.to_ascii_lowercase().contains("xproxy"), "{text:?}");
}

#[tokio::test]
async fn silent_backend_answers_504() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    // Accept and HOLD every connection: never read, never answer.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((sock, _)) = listener.accept().await {
            held.push(sock);
        }
    });

    let response = proxy_once(
        "GET /slow HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        hurry_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 504 Gateway Timeout\r\n"),
        "{text:?}"
    );
}

#[tokio::test]
async fn oversized_declared_body_answers_413_without_reading_it() {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        panic!("backend must never be contacted for an oversized body");
    }))
    .await;

    let head = format!(
        "POST /big HTTP/1.1\r\nHost: probe.test\r\nContent-Length: {}\r\n\r\n",
        1024 * 1024 + 1
    );
    let response = proxy_once(&head, b"", port, fast_timeouts()).await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{text:?}"
    );
    assert!(recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn oversized_chunked_body_answers_413() {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        panic!("backend must never be contacted for an oversized body");
    }))
    .await;

    // One declared chunk over the cap is rejected right after its size line.
    let remainder = format!("{}\r\n", 1024 * 1024 + 1).into_bytes();
    let response = proxy_once(
        "POST /big-chunked HTTP/1.1\r\nHost: probe.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        &remainder,
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{text:?}"
    );
    assert!(recorded.lock().unwrap().is_empty());
}

#[tokio::test]
async fn malformed_request_answers_400() {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        panic!("backend must never be contacted for a malformed request");
    }))
    .await;

    let response = proxy_once(
        "POST /smuggle HTTP/1.1\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nAAAAA",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 400 Bad Request\r\n"), "{text:?}");
    assert!(recorded.lock().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// listener-level: the WebSocket path coexists with the decoy backend

#[tokio::test]
async fn ws_upgrade_and_decoy_proxy_share_one_listener() -> anyhow::Result<()> {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ndecoy!".to_vec()
    }))
    .await;

    let decoy = DecoyConfig {
        backend: Some(DecoyBackend {
            host: "127.0.0.1".into(),
            port,
        }),
        ..DecoyConfig::default()
    };
    let transport = XT::new(LinkConfig {
        decoy,
        ..LinkConfig::new(TransportMode::Ws)
    })?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((link, _)) => spawn_link_echo(link),
                Err(_) => return,
            }
        }
    });

    // A real WebSocket client still completes the upgrade and echo round-trip.
    let mut client = transport.connect(&format!("ws://{addr}/ws")).await?;
    roundtrip(&mut client, b"still websocket").await?;

    // A plain GET on the same port is reverse-proxied to the backend.
    let mut raw = tokio::net::TcpStream::connect(addr).await?;
    raw.write_all(b"GET /proxied HTTP/1.1\r\nHost: probe.test\r\n\r\n")
        .await?;
    let mut response = Vec::new();
    raw.read_to_end(&mut response).await?;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("decoy!"), "{text:?}");
    assert_eq!(recorded.lock().unwrap().len(), 1);
    Ok(())
}

// ---------------------------------------------------------------------------
// hardening regressions

/// A hostile chunk size that overflows the naive `out.len() + size` check must
/// answer 413 without panicking or attempting a huge allocation.
#[tokio::test]
async fn chunked_size_overflow_is_capped_not_panicking() {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        panic!("backend must never be contacted for an oversized body");
    }))
    .await;

    // One small chunk, then a size line of u64::MAX.
    let remainder = b"5\r\nhello\r\nffffffffffffffff\r\n".to_vec();
    let response = proxy_once(
        "POST /overflow HTTP/1.1\r\nHost: probe.test\r\nTransfer-Encoding: chunked\r\n\r\n",
        &remainder,
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 413 Payload Too Large\r\n"),
        "{text:?}"
    );
    assert!(recorded.lock().unwrap().is_empty());
}

/// After the final response head reached the client, a later failure (here an
/// illegal chunk size inside a valid 200 chunked response) may only close the
/// connection — never append a synthesized second response.
#[tokio::test]
async fn no_second_response_after_final_head_started() {
    let (port, _) = spawn_backend(Arc::new(|_req: &Recorded| {
        // Valid chunked 200 head, one good chunk, then garbage chunk sizes.
        b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\nzz\r\nzz\r\n".to_vec()
    }))
    .await;

    let response = proxy_once(
        "GET /broken-chunks HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    // Exactly one status line, and it is not a synthesized 502.
    assert_eq!(
        text.matches("HTTP/1.1").count(),
        1,
        "double response: {text:?}"
    );
    assert!(!text.contains("Bad Gateway"), "{text:?}");
    // The good chunk was still relayed before the connection closed.
    assert!(text.contains("hello"), "{text:?}");
}

/// `Expect: 100-continue` with the body already buffered in the remainder:
/// the interim 100 goes out before the body is consumed, then the final
/// response — never two final responses.
#[tokio::test]
async fn expect_100_continue_with_body_already_buffered() {
    let (port, recorded) = spawn_backend(Arc::new(|req: &Recorded| {
        assert_eq!(req.body, b"hello world", "{}", req.head);
        assert!(
            req.head.to_ascii_lowercase().contains("content-length: 11"),
            "{}",
            req.head
        );
        assert!(
            !req.head.to_ascii_lowercase().contains("expect"),
            "Expect must not reach the backend: {}",
            req.head
        );
        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec()
    }))
    .await;

    let response = proxy_once(
        "POST /release-body HTTP/1.1\r\nHost: probe.test\r\nExpect: 100-continue\r\nContent-Length: 11\r\n\r\n",
        b"hello world",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 100 Continue\r\n\r\n"),
        "interim missing: {text:?}"
    );
    // Exactly one interim (100) and one final (200).
    assert_eq!(text.matches("HTTP/1.1").count(), 2, "{text:?}");
    assert!(text.ends_with("ok"), "{text:?}");
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

/// `Expect: 100-continue` where the client actually waits for the interim
/// before sending the body: the 100 must arrive unprompted, the late body is
/// forwarded, and the exchange finishes with a single final response.
#[tokio::test]
async fn expect_100_continue_client_waits_then_sends_body() {
    let (port, recorded) = spawn_backend(Arc::new(|req: &Recorded| {
        assert_eq!(req.body, b"late-body", "{}", req.head);
        b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nafter".to_vec()
    }))
    .await;

    let head = "POST /wait HTTP/1.1\r\nHost: probe.test\r\nExpect: 100-continue\r\nContent-Length: 9\r\n\r\n";
    // The head was already consumed by the listener read (DecoyRequest.head):
    // the duplex socket starts right after it, so nothing is written first.
    let mut client = spawn_proxy("127.0.0.1", port, head, b"", fast_timeouts()).await;

    // The interim response must arrive before any body is sent.
    let mut interim = vec![0u8; "HTTP/1.1 100 Continue\r\n\r\n".len()];
    client
        .read_exact(&mut interim)
        .await
        .expect("read interim 100");
    assert_eq!(interim, b"HTTP/1.1 100 Continue\r\n\r\n");

    // Now the client releases its body.
    client
        .write_all(b"late-body")
        .await
        .expect("write late body");
    let mut response = Vec::new();
    client
        .read_to_end(&mut response)
        .await
        .expect("read final response");
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("after"), "{text:?}");
    assert_eq!(recorded.lock().unwrap().len(), 1);
}

/// An Expect value the proxy cannot satisfy answers 417 immediately — before
/// the body is read and before the backend is ever contacted.
#[tokio::test]
async fn unsupported_expect_answers_417_before_backend() {
    let (port, recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        panic!("backend must never be contacted for an unsupported Expect");
    }))
    .await;

    let response = proxy_once(
        "POST /expect-odd HTTP/1.1\r\nHost: probe.test\r\nExpect: 200-ok\r\nContent-Length: 5\r\n\r\n",
        b"",
        port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(
        text.starts_with("HTTP/1.1 417 Expectation Failed\r\n"),
        "{text:?}"
    );
    assert!(recorded.lock().unwrap().is_empty());
}

/// The response-head cap is enforced against the found terminator position:
/// an exactly-`MAX_HEAD` head passes, one byte more is refused with 502.
#[tokio::test]
async fn response_head_cap_boundary() {
    let fixed = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: ".len() + 2 + 2;
    let pad = MAX_HEAD - fixed;

    let (live_port, _) = spawn_backend(Arc::new(move |_req: &Recorded| {
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: {}\r\n\r\n",
            "x".repeat(pad)
        )
        .into_bytes();
        head.extend_from_slice(b"ok");
        head
    }))
    .await;
    let exact = proxy_once(
        "GET /cap HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        live_port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&exact).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("ok"), "{text:?}");
    // The full padded head was forwarded (not truncated, not replaced by 502).
    assert!(
        text.contains(&format!("X-Pad: {}\r\n", "x".repeat(pad))),
        "padded header lost: {text:?}"
    );

    let (over_port, _) = spawn_backend(Arc::new(move |_req: &Recorded| {
        let mut head = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Pad: {}\r\n\r\n",
            "x".repeat(pad + 1)
        )
        .into_bytes();
        head.extend_from_slice(b"ok");
        head
    }))
    .await;
    let over = proxy_once(
        "GET /cap HTTP/1.1\r\nHost: probe.test\r\n\r\n",
        b"",
        over_port,
        fast_timeouts(),
    )
    .await;
    let text = String::from_utf8_lossy(&over).to_string();
    assert!(
        text.starts_with("HTTP/1.1 502 Bad Gateway\r\n"),
        "over-cap head must be refused: {text:?}"
    );
}

/// Same boundary for the inbound request head: exactly-`MAX_HEAD` is proxied,
/// one byte more is dropped without any response.
#[tokio::test]
async fn request_head_cap_boundary() -> anyhow::Result<()> {
    let (port, _recorded) = spawn_backend(Arc::new(|_req: &Recorded| {
        b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ncap-ok".to_vec()
    }))
    .await;

    let decoy = DecoyConfig {
        backend: Some(DecoyBackend {
            host: "127.0.0.1".into(),
            port,
        }),
        ..DecoyConfig::default()
    };
    let transport = XT::new(LinkConfig {
        decoy,
        ..LinkConfig::new(TransportMode::Ws)
    })?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((link, _)) => spawn_link_echo(link),
                Err(_) => return,
            }
        }
    });

    // Exactly at the cap: accepted and proxied.
    let prefix = "GET /cap HTTP/1.1\r\nHost: probe\r\nX-Pad: ";
    let head = format!(
        "{prefix}{}\r\n\r\n",
        "x".repeat(MAX_HEAD - prefix.len() - 4)
    );
    assert_eq!(head.len(), MAX_HEAD);
    let mut raw = tokio::net::TcpStream::connect(addr).await?;
    raw.write_all(head.as_bytes()).await?;
    let mut response = Vec::new();
    raw.read_to_end(&mut response).await?;
    let text = String::from_utf8_lossy(&response).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text:?}");
    assert!(text.ends_with("cap-ok"), "{text:?}");

    // One byte over the cap: the connection closes with no HTTP response.
    let head = format!(
        "{prefix}{}\r\n\r\n",
        "x".repeat(MAX_HEAD - prefix.len() - 3)
    );
    assert_eq!(head.len(), MAX_HEAD + 1);
    let mut raw = tokio::net::TcpStream::connect(addr).await?;
    raw.write_all(head.as_bytes()).await?;
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout_at(deadline, raw.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    assert!(
        buf.is_empty(),
        "over-cap request head must be dropped silently, got {:?}",
        String::from_utf8_lossy(&buf)
    );
    Ok(())
}
