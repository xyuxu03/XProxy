//! Upstream proxy support for outbound dials: HTTP CONNECT and SOCKS5.
//!
//! Parsed from `http(s)://user:pass@host:port` / `socks5(h)://...` URLs
//! without pulling in a URL crate. The negotiated tunnel is returned as the
//! transport's boxed IO so WS/WSS can layer TLS and the WebSocket handshake
//! on top transparently.

use std::time::Duration;

use anyhow::{bail, Context};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::config::{LinkConfig, ProxyConfig, TlsClientConfig};
use crate::transport::link::AsyncReadWrite;
use crate::transport::tcp;

#[derive(Debug, Clone, PartialEq, Eq)]
enum ProxyKind {
    HttpConnect,
    Socks5,
}

struct ProxyUrl {
    kind: ProxyKind,
    /// TLS toward the proxy itself (`https://` proxies).
    tls_to_proxy: bool,
    user: Option<String>,
    password: Option<String>,
    host: String,
    port: u16,
}

impl std::fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Credentials are rendered as presence flags only.
        f.debug_struct("ProxyUrl")
            .field("kind", &self.kind)
            .field("tls_to_proxy", &self.tls_to_proxy)
            .field("has_user", &self.user.is_some())
            .field("has_password", &self.password.is_some())
            .field("host", &self.host)
            .field("port", &self.port)
            .finish()
    }
}

fn parse_proxy_url(url: &str) -> anyhow::Result<ProxyUrl> {
    let (scheme, rest) = url
        .split_once("://")
        .with_context(|| "proxy URL lacks a scheme (expected http/https/socks5)".to_string())?;
    let (tls_to_proxy, kind) = match scheme.to_ascii_lowercase().as_str() {
        "http" => (false, ProxyKind::HttpConnect),
        "https" => (true, ProxyKind::HttpConnect),
        "socks5" | "socks5h" | "socks" => (false, ProxyKind::Socks5),
        // Never echo the scheme: malformed input can put credentials before
        // the `://` separator.
        _ => bail!("unsupported proxy scheme (use http/https/socks5)"),
    };

    // A proxy URL has no path, query or fragment: everything after the
    // authority must be rejected instead of leaking into DNS at runtime.
    if let Some(index) = rest.find(['/', '?', '#']) {
        bail!(
            "proxy URL must not contain a path, query or fragment: {}",
            crate::transport::config::redact_url(&url[..scheme.len() + 3 + index])
        );
    }
    let authority = rest;

    // Strip userinfo from the authority only.
    let (userinfo, hostport) = match authority.rsplit_once('@') {
        Some((user, hp)) => (Some(user), hp),
        None => (None, authority),
    };
    let (user, password) = match userinfo {
        Some(info) => match info.split_once(':') {
            Some((u, p)) => (Some(u.to_string()), Some(p.to_string())),
            None => (Some(info.to_string()), None),
        },
        None => (None, None),
    };

    // Split host(:port), tolerating bracketed IPv6.
    let (host, port) = if let Some(stripped) = hostport.strip_prefix('[') {
        let close = stripped.find(']').with_context(|| {
            format!(
                "unterminated IPv6 literal in proxy URL: {}",
                crate::transport::config::redact_url(url)
            )
        })?;
        let host = &stripped[..close];
        let after = &stripped[close + 1..];
        if !after.is_empty() && !after.starts_with(':') {
            bail!(
                "unexpected suffix after bracketed IPv6 literal in proxy URL: {}",
                crate::transport::config::redact_url(url)
            );
        }
        host.parse::<std::net::Ipv6Addr>().with_context(|| {
            format!(
                "invalid IPv6 literal in proxy URL: {}",
                crate::transport::config::redact_url(url)
            )
        })?;
        let port = if after.is_empty() {
            80
        } else {
            after[1..].parse::<u16>().context("bad proxy port")?
        };
        (host.to_string(), port)
    } else {
        // Bare IPv6 literals are not accepted; the bracket form is required.
        if hostport.matches(':').count() > 1 {
            bail!(
                "IPv6 literals in proxy URLs must be bracketed: {}",
                crate::transport::config::redact_url(url)
            );
        }
        match hostport.rsplit_once(':') {
            Some((h, p)) => (h.to_string(), p.parse::<u16>().context("bad proxy port")?),
            None => (hostport.to_string(), 80),
        }
    };
    let host_has_invalid_char = host
        .chars()
        .any(|c| c.is_whitespace() || c.is_control() || c == '\\' || c == '[' || c == ']');
    if host.is_empty() {
        bail!(
            "proxy URL has empty host: {}",
            crate::transport::config::redact_url(url)
        );
    }
    if host_has_invalid_char {
        bail!(
            "invalid character in proxy host: {}",
            crate::transport::config::redact_url(url)
        );
    }
    if port == 0 {
        bail!("proxy port must be between 1 and 65535");
    }

    Ok(ProxyUrl {
        kind,
        tls_to_proxy,
        user,
        password,
        host,
        port,
    })
}

/// Validate a proxy URL without exposing the parsed representation.
pub(crate) fn validate_proxy_url(url: &str) -> anyhow::Result<()> {
    parse_proxy_url(url).map(|_| ())
}

/// Dial `host:port` through the configured proxy. Returns a bidirectional
/// stream to the *target* (the tunnel handshake is fully consumed).
pub(crate) async fn dial_via_proxy(
    proxy: &ProxyConfig,
    host: &str,
    port: u16,
    cfg: &LinkConfig,
) -> anyhow::Result<Box<dyn AsyncReadWrite>> {
    let parsed = parse_proxy_url(&proxy.url).context("parse proxy URL")?;

    // Dial the proxy itself without recursing through the proxy layer.
    let mut direct_cfg = cfg.clone();
    direct_cfg.proxy = None;
    let stream = tcp::dial_direct(&parsed.host, parsed.port, &direct_cfg)
        .await
        .with_context(|| {
            format!(
                "dial proxy {}",
                crate::transport::config::redact_url(&proxy.url)
            )
        })?;

    // Everything AFTER TCP (TLS-to-proxy, HTTP CONNECT / SOCKS5 negotiation,
    // early-data replay) runs under ONE coherent `connect_timeout` budget that
    // is never reset between layers; TCP establishment itself stays under the
    // per-candidate dial timeout in `dial_direct`.
    let negotiation = async {
        let mut io: Box<dyn AsyncReadWrite> = match parsed.tls_to_proxy {
            true => {
                let tls_cfg = crate::transport::tls::client_config(&TlsClientConfig::default())?;
                let connector = tokio_rustls::TlsConnector::from(std::sync::Arc::new(tls_cfg));
                let name =
                    crate::transport::tls::server_name(&TlsClientConfig::default(), &parsed.host)?;
                Box::new(
                    connector
                        .connect(name, stream)
                        .await
                        .context("TLS to proxy")?,
                )
            }
            false => Box::new(stream),
        };

        match parsed.kind {
            ProxyKind::HttpConnect => {
                // Early target bytes may be coalesced into the CONNECT
                // response read; replay them through a bounded buffered
                // wrapper so a server that speaks first is not truncated.
                let leftover = http_connect(&mut io, &parsed, host, port, cfg).await?;
                if !leftover.is_empty() {
                    io = Box::new(crate::transport::link::PrefixedIo {
                        prefix: leftover,
                        io,
                    });
                }
            }
            ProxyKind::Socks5 => socks5_connect(&mut io, &parsed, host, port).await?,
        }
        anyhow::Ok(io)
    };

    let budget = cfg.connect_timeout.unwrap_or(Duration::from_secs(10));
    crate::transport::link::with_handshake_deadline(Some(budget), negotiation)
        .await
        .context("proxy negotiation")?
        .ok_or_else(|| anyhow::anyhow!("proxy negotiation timed out (budget {budget:?})"))
}

/// Cap on the CONNECT response header (bytes up to and including the final
/// `\r\n\r\n`), enforced by delimiter position.
const MAX_CONNECT_HEAD: usize = 16 * 1024;

/// Outcome of scanning buffered proxy-response bytes for the header end.
enum HeadScan {
    /// Delimiter found; header (incl. terminator) ends at this offset.
    Complete(usize),
    /// Over-cap: the delimiter position exceeds the cap, or no delimiter
    /// exists within it.
    TooLarge,
    /// No delimiter yet and still under the cap.
    Incomplete,
}

/// Pure scan so the size rules are unit-testable.
fn scan_connect_head(buf: &[u8]) -> HeadScan {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
        let header_end = pos + 4;
        // The cap is on the header itself (delimiter position), never on the
        // total buffered bytes: early target data after the terminator must
        // not inflate the header budget, and a delimiter beyond the cap is
        // rejected even though one was found.
        if header_end > MAX_CONNECT_HEAD {
            return HeadScan::TooLarge;
        }
        return HeadScan::Complete(header_end);
    }
    if buf.len() >= MAX_CONNECT_HEAD {
        return HeadScan::TooLarge;
    }
    HeadScan::Incomplete
}

async fn http_connect(
    io: &mut Box<dyn AsyncReadWrite>,
    proxy: &ProxyUrl,
    host: &str,
    port: u16,
    cfg: &LinkConfig,
) -> anyhow::Result<bytes::BytesMut> {
    let target = format!("{host}:{port}");
    let mut req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n");
    if let Some(user) = &proxy.user {
        let pass = proxy.password.as_deref().unwrap_or("");
        let token = base64(format!("{user}:{pass}").as_bytes());
        req.push_str(&format!("Proxy-Authorization: Basic {token}\r\n"));
    }
    if let Some(ua) = &cfg.user_agent {
        req.push_str(&format!("User-Agent: {ua}\r\n"));
    }
    req.push_str("\r\n");

    io.write_all(req.as_bytes())
        .await
        .context("write proxy CONNECT")?;

    // Read the response head while *keeping* whatever follows the header
    // terminator: a single TCP read may already contain early data from the
    // target behind the tunnel.
    let mut buf = bytes::BytesMut::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    let head_end = loop {
        match scan_connect_head(&buf) {
            HeadScan::Complete(end) => break end,
            HeadScan::TooLarge => {
                bail!("proxy response headers too large (cap {MAX_CONNECT_HEAD} bytes)")
            }
            HeadScan::Incomplete => {}
        }
        let read = io.read(&mut chunk).await;
        match read {
            Err(e) => return Err(e).context("read proxy CONNECT response"),
            Ok(0) => bail!("proxy closed during CONNECT"),
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
        }
    };

    let head = String::from_utf8_lossy(&buf[..head_end - 4]).to_string();
    let status = head
        .lines()
        .next()
        .context("empty proxy response")?
        .trim()
        .to_string();
    let mut parts = status.split(' ');
    let _version = parts.next().unwrap_or_default();
    let code = parts
        .next()
        .and_then(|c| c.parse::<u16>().ok())
        .with_context(|| format!("malformed proxy response: {status:?}"))?;
    if code != 200 {
        bail!("proxy CONNECT refused: {status}");
    }
    // Everything after the header terminator belongs to the tunnel.
    let leftover = buf.split_off(head_end);
    Ok(leftover)
}

async fn socks5_connect(
    io: &mut Box<dyn AsyncReadWrite>,
    proxy: &ProxyUrl,
    host: &str,
    port: u16,
) -> anyhow::Result<()> {
    // Greeting: offer no-auth always, username/password when credentials set.
    let auth_requested = proxy.user.is_some();
    let methods: &[u8] = if auth_requested {
        &[0x00, 0x02]
    } else {
        &[0x00]
    };
    let mut greeting = vec![0x05u8, methods.len() as u8];
    greeting.extend_from_slice(methods);
    io.write_all(&greeting)
        .await
        .context("socks5 greeting write")?;

    let reply = socks_read_exact(io, 2).await?;
    if reply[0] != 0x05 {
        bail!("not a SOCKS5 proxy (version {:#x})", reply[0]);
    }
    match reply[1] {
        0x00 => {}
        0x02 if auth_requested => {
            let user = proxy.user.as_deref().unwrap_or_default();
            let pass = proxy.password.as_deref().unwrap_or_default();
            if user.len() > 255 || pass.len() > 255 {
                bail!("socks5 credentials too long");
            }
            let mut auth = vec![0x01u8, user.len() as u8];
            auth.extend_from_slice(user.as_bytes());
            auth.push(pass.len() as u8);
            auth.extend_from_slice(pass.as_bytes());
            io.write_all(&auth).await.context("socks5 auth write")?;
            let status = socks_read_exact(io, 2).await?;
            if status[1] != 0x00 {
                bail!("socks5 authentication rejected");
            }
        }
        other => bail!("socks5 proxy refused method {:#x}", other),
    }

    // CONNECT request: prefer literal IPv4/IPv6, otherwise let the proxy
    // resolve the domain (socks5h semantics).
    let mut req = vec![0x05u8, 0x01, 0x00];
    if let Ok(ip) = host.parse::<std::net::IpAddr>() {
        match ip {
            std::net::IpAddr::V4(v4) => {
                req.push(0x01);
                req.extend_from_slice(&v4.octets());
            }
            std::net::IpAddr::V6(v6) => {
                req.push(0x04);
                req.extend_from_slice(&v6.octets());
            }
        }
    } else {
        let bytes = host.as_bytes();
        if bytes.len() > 255 {
            bail!("socks5 target host too long");
        }
        req.push(0x03);
        req.push(bytes.len() as u8);
        req.extend_from_slice(bytes);
    }
    req.extend_from_slice(&port.to_be_bytes());
    io.write_all(&req).await.context("socks5 connect write")?;

    let head = socks_read_exact(io, 4).await?;
    if head[0] != 0x05 {
        bail!("not a SOCKS5 proxy (version {:#x})", head[0]);
    }
    if head[1] != 0x00 {
        bail!("socks5 CONNECT failed with code {:#x}", head[1]);
    }
    let tail = match head[3] {
        0x01 => 4 + 2,
        0x03 => {
            let len = socks_read_exact(io, 1).await?;
            2 + len[0] as usize
        }
        0x04 => 16 + 2,
        other => bail!("socks5 bad address type {:#x}", other),
    };
    let _tail = socks_read_exact(io, tail).await?;
    Ok(())
}

async fn socks_read_exact(
    io: &mut Box<dyn AsyncReadWrite>,
    want: usize,
) -> anyhow::Result<Vec<u8>> {
    let mut buf = vec![0u8; want];
    io.read_exact(&mut buf)
        .await
        .context("socks5 handshake read")?;
    Ok(buf)
}

/// Standard base64 with padding (no external crate).
fn base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::config::redact_url;

    #[test]
    fn scan_connect_head_enforces_cap_by_delimiter_position() {
        // Normal small head with no early data.
        let ok = b"HTTP/1.1 200 Connection established\r\n\r\n";
        assert!(matches!(
            scan_connect_head(ok),
            HeadScan::Complete(n) if n == ok.len()
        ));

        // Delimiter within cap plus early target data behind it: complete,
        // and the cap is judged on the header, not the buffered total.
        let mut with_data = b"HTTP/1.1 200 OK\r\n\r\n".to_vec();
        with_data.extend(std::iter::repeat_n(b'z', 64 * 1024));
        let HeadScan::Complete(end) = scan_connect_head(&with_data) else {
            panic!("expected Complete for delimiter inside the cap");
        };
        assert_eq!(end, b"HTTP/1.1 200 OK\r\n\r\n".len());

        // Delimiter found but beyond the cap: rejected by POSITION, not by
        // "delimiter exists".
        let mut over = b"HTTP/1.1 200 OK\r\n".to_vec();
        over.extend(std::iter::repeat_n(b'x', MAX_CONNECT_HEAD));
        over.extend_from_slice(b"\r\n\r\n");
        assert!(matches!(scan_connect_head(&over), HeadScan::TooLarge));

        // No delimiter within the cap: rejected as well.
        let no_delim = vec![b'a'; MAX_CONNECT_HEAD];
        assert!(matches!(scan_connect_head(&no_delim), HeadScan::TooLarge));

        // Under the cap, delimiter not yet arrived: keep reading.
        assert!(matches!(
            scan_connect_head(b"HTTP/1.1 200"),
            HeadScan::Incomplete
        ));
    }

    #[test]
    fn redact_url_hides_userinfo_keeps_host() {
        assert_eq!(
            redact_url("socks5://alice:s3cret@1.2.3.4:1080"),
            "socks5://[redacted]@1.2.3.4:1080"
        );
        // Userinfo without a password.
        assert_eq!(
            redact_url("http://alice@proxy.local:8080"),
            "http://[redacted]@proxy.local:8080"
        );
        // No userinfo at all: unchanged.
        assert_eq!(
            redact_url("http://proxy.local:8080"),
            "http://proxy.local:8080"
        );
        // `@` in the path or query is not userinfo.
        assert_eq!(redact_url("http://h:8080/a@b?c@d"), "http://h:8080/a@b?c@d");
        // Userinfo followed by a path: only the authority is redacted.
        assert_eq!(
            redact_url("http://u:p@h:1/x@y"),
            "http://[redacted]@h:1/x@y"
        );
    }

    #[test]
    fn proxy_url_debug_hides_credentials() {
        let p = parse_proxy_url("socks5://alice:s3cret@1.2.3.4:1080").unwrap();
        let dbg = format!("{p:?}");
        assert!(!dbg.contains("alice"), "{dbg}");
        assert!(!dbg.contains("s3cret"), "{dbg}");
        assert!(dbg.contains("1.2.3.4") && dbg.contains("1080"), "{dbg}");
    }

    #[test]
    fn parses_proxy_urls() {
        let p = parse_proxy_url("socks5://u:p@1.2.3.4:1080").unwrap();
        assert_eq!(p.kind, ProxyKind::Socks5);
        assert_eq!((p.host.as_str(), p.port), ("1.2.3.4", 1080));
        assert_eq!(p.user.as_deref(), Some("u"));
        assert_eq!(p.password.as_deref(), Some("p"));

        let p = parse_proxy_url("http://proxy.local").unwrap();
        assert_eq!(p.kind, ProxyKind::HttpConnect);
        assert_eq!((p.host.as_str(), p.port), ("proxy.local", 80));

        let p = parse_proxy_url("https://[::1]:3128").unwrap();
        assert!(p.tls_to_proxy);
        assert_eq!((p.host.as_str(), p.port), ("::1", 3128));

        let p = parse_proxy_url("http://[::1]").unwrap();
        assert_eq!((p.host.as_str(), p.port), ("::1", 80));

        assert!(parse_proxy_url("ftp://x").is_err());
        assert!(parse_proxy_url("no-scheme").is_err());
        assert!(parse_proxy_url("http://127.0.0.1:0").is_err());
    }

    #[test]
    fn rejects_malformed_proxy_authorities() {
        for url in [
            "http://[::1]junk",
            "http://[::1]junk:80",
            "http://[::1]:80junk",
            "http://[not-ipv6]:80",
            "http://proxy.local/path",
            "http://proxy.local/",
            "http://proxy.local?query",
            "http://proxy.local#fragment",
            "http://proxy.local:80/path",
            "http://proxy.local\\evil:80",
            "http://proxy local:80",
            "http://proxy.local\n:80",
            "http://::1:80",
            "http://proxy.local:80:90",
        ] {
            assert!(parse_proxy_url(url).is_err(), "accepted {url:?}");
        }

        // Malformed authorities must not put credentials into the error.
        for url in [
            "http://alice:s3cret@[::1]junk",
            "http://alice:s3cret@[not-ipv6]:80",
            "http://alice:s3cret@proxy.local/path",
            "http://alice:s3cret@proxy.local?query",
            "http://alice:s3cret@proxy.local#fragment",
            "http://alice:s3cret@proxy.local\\evil:80",
            "http://alice:s3cret@proxy local:80",
            "http://alice:s3cret@:80",
            "http://alice:s3cret@[::1",
            "http://alice:s3cret@proxy.local:bad",
            "alice:s3cret@ftp://proxy.local:80",
        ] {
            let error = parse_proxy_url(url).unwrap_err().to_string();
            assert!(!error.contains("alice"), "{url:?}: {error}");
            assert!(!error.contains("s3cret"), "{url:?}: {error}");
        }
    }

    #[test]
    fn base64_matches_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foob"), "Zm9vYg==");
        assert_eq!(base64(b"user:pass"), "dXNlcjpwYXNz");
    }
}
