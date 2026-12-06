//! Configuration types for the transport layer.
//!
//! [`LinkConfig`] is the frozen contract struct shared with the core/wire
//! layers: `mode`, `tls`, `keepalive`, `idle_timeout`, `write_timeout` and
//! `retry` are contractual field names; the remaining knobs are additive.

use std::path::PathBuf;
use std::time::Duration;

use anyhow::bail;

/// Underlying link technology selected for `bind`/`connect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    /// Raw TCP with keepalive/nodelay; byte-stream framing.
    #[default]
    Tcp,
    /// WebSocket over plain TCP; one binary message carries one frame.
    Ws,
    /// WebSocket over TLS (rustls `ring` provider only).
    Wss,
}

impl TransportMode {
    /// Parse a CLI-style mode name: `tcp` | `ws` | `wss`.
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "ws" => Some(Self::Ws),
            "wss" => Some(Self::Wss),
            _ => None,
        }
    }

    /// `true` when the mode terminates TLS on the transport.
    pub fn is_tls(self) -> bool {
        matches!(self, Self::Wss)
    }
}

/// TLS material, split by role. WSS listeners need `server`, WSS dials need
/// `client` (or nothing, to trust the embedded webpki roots).
#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    /// Outbound (dial) TLS policy.
    pub client: Option<TlsClientConfig>,
    /// Inbound (listener) TLS policy: certificate, key and optional mTLS CA.
    pub server: Option<TlsServerConfig>,
}

/// Client-side TLS policy for WSS dials.
#[derive(Debug, Clone, Default)]
pub struct TlsClientConfig {
    /// Accept any server certificate (self-signed lab use). Ignored when a
    /// `fingerprint` is pinned.
    pub skip_verify: bool,
    /// Extra PEM bundles to trust in addition to the embedded webpki roots.
    pub ca_files: Vec<PathBuf>,
    /// Trust *only* `ca_files` (drop the embedded public roots).
    pub only_custom_ca: bool,
    /// SNI / certificate-name override; defaults to the dial host.
    pub server_name: Option<String>,
    /// SHA-256 fingerprint (hex, `:`/space separated allowed) of the expected
    /// leaf certificate. When set, chain/name validation is replaced by the pin.
    pub fingerprint: Option<String>,
    /// Client certificate chain (PEM) for mTLS.
    pub client_cert: Option<PathBuf>,
    /// Client private key (PEM) for mTLS.
    pub client_key: Option<PathBuf>,
    /// ALPN list; empty means the default `["http/1.1"]` (WSS requirement).
    pub alpn: Vec<String>,
}

/// Server-side TLS policy for WSS listeners.
#[derive(Debug, Clone, Default)]
pub struct TlsServerConfig {
    /// Server certificate chain (PEM, leaf first).
    pub cert_file: PathBuf,
    /// Server private key (PEM, PKCS#8/SEC1/RSA).
    pub key_file: PathBuf,
    /// When set, request client certificates and validate them against this
    /// CA bundle (mTLS).
    pub client_ca_file: Option<PathBuf>,
    /// With `client_ca_file`, request but do not *require* a client cert.
    pub client_cert_optional: bool,
}

/// Outbound WebSocket message padding. **Off by default.**
///
/// When enabled on one side it must be enabled on the peer as well: each
/// binary message gains `n ∈ [min, max]` pseudo-random trailing bytes whose
/// final byte encodes `n`, and the receiver strips that suffix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PaddingConfig {
    pub enabled: bool,
    pub min: u8,
    pub max: u8,
}

impl Default for PaddingConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            min: 16,
            max: 128,
        }
    }
}

impl PaddingConfig {
    /// Enabled padding with the given inclusive byte range (clamped to 1..=255).
    pub fn enabled(min: u8, max: u8) -> Self {
        let (min, max) = if min == 0 {
            (1, max.max(1))
        } else {
            (min, max)
        };
        Self {
            enabled: true,
            min,
            max: max.max(min),
        }
    }
}

/// Upstream proxy used for every outbound dial (TCP underlay included).
///
/// * `http://` / `https://` — HTTP CONNECT tunnel.
/// * `socks5://` / `socks5h://` — SOCKS5 (CONNECT only).
/// * `user:pass@` userinfo enables basic auth (HTTP) or subnegotiation (SOCKS5).
#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub url: String,
}

impl ProxyConfig {
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into() }
    }

    /// Validate a proxy URL and return the configuration used for dials.
    ///
    /// Accepted schemes are `http`, `https`, `socks5` and `socks5h`; userinfo
    /// is optional. The raw URL is kept for authentication, while its `Debug`
    /// representation is redacted.
    pub fn parse(url: impl Into<String>) -> anyhow::Result<Self> {
        let url = url.into();
        super::proxy::validate_proxy_url(&url)?;
        Ok(Self { url })
    }
}

/// Redact userinfo (user:password) from a proxy URL for logs, errors and
/// `Debug` output; scheme and host remain useful for diagnostics. The raw URL
/// is preserved in [`ProxyConfig::url`] for actual authentication.
///
/// Only an `@` inside the scheme's authority (before the first `/`, `?` or
/// `#`) is treated as userinfo, so `@` in a path or query is untouched.
pub(crate) fn redact_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let authority_len = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_len];
    match authority.rfind('@') {
        Some(at) => {
            let mut out = String::with_capacity(url.len());
            out.push_str(&url[..scheme_end + 3]);
            out.push_str("[redacted]@");
            out.push_str(&rest[at + 1..]);
            out
        }
        None => url.to_string(),
    }
}

impl std::fmt::Debug for ProxyConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never render raw credentials: `user:pass@` is replaced wholesale.
        f.debug_struct("ProxyConfig")
            .field("url", &redact_url(&self.url))
            .finish()
    }
}

/// Reconnect policy used by [`crate::transport::Supervisor`].
#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    /// First backoff step.
    pub initial: Duration,
    /// Backoff ceiling.
    pub max: Duration,
    /// Multiplicative growth per failed attempt.
    pub factor: f64,
    /// Uniform relative jitter, e.g. `0.2` → delay ∈ base·[0.8, 1.2].
    pub jitter: f64,
    /// Give up after this many *consecutive* failed dials (`None` = retry forever).
    pub max_attempts: Option<u32>,
}

impl Default for RetryPolicy {
    fn default() -> Self {
        Self {
            initial: Duration::from_millis(500),
            max: Duration::from_secs(30),
            factor: 2.0,
            jitter: 0.2,
            max_attempts: None,
        }
    }
}

impl RetryPolicy {
    /// Deterministic backoff (no jitter) for attempt `n` (1-based).
    pub fn base_delay(&self, attempt: u32) -> Duration {
        if attempt <= 1 {
            return self.initial;
        }
        let growth = self.factor.powi(attempt.saturating_sub(1) as i32);
        let secs = self.initial.as_secs_f64() * growth;
        let clamped = secs.min(self.max.as_secs_f64()).max(0.0);
        Duration::from_secs_f64(clamped)
    }
}

/// Fake HTTP backend served to non-Upgrade requests on WS/WSS listeners so a
/// drive-by scanner sees an ordinary site — no version, health or product
/// fingerprint is ever emitted. With `backend` set, non-Upgrade requests are
/// reverse-proxied to that real plain-HTTP origin instead of the static page.
#[derive(Debug, Clone)]
pub struct DecoyConfig {
    pub enabled: bool,
    pub status: u16,
    pub content_type: String,
    pub body: String,
    /// Extra headers appended verbatim (`"Name: value"` pairs).
    pub extra_headers: Vec<(String, String)>,
    /// Real decoy backend (`http://host:port`). `None` keeps the static page;
    /// the static path is byte-identical to the pre-backend behavior.
    pub backend: Option<DecoyBackend>,
}

impl Default for DecoyConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            status: 200,
            content_type: "text/html; charset=utf-8".into(),
            body: concat!(
                "<!doctype html><html><head><meta charset=\"utf-8\">",
                "<title>Welcome</title></head><body>",
                "<h1>Welcome</h1><p>Hello! This page is working properly.</p>",
                "</body></html>\n"
            )
            .into(),
            extra_headers: Vec::new(),
            backend: None,
        }
    }
}

/// Upstream target for real decoy reverse proxying: a plain-HTTP authority.
///
/// v1 accepts only `http://host[:port]` with no path, query, fragment or
/// userinfo: the proxy forwards whatever request target the client sent, so a
/// fixed base path would be an extra (untested) rewrite semantic. `https://`
/// backends are rejected for now (no TLS-to-backend leg exists yet).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyBackend {
    pub host: String,
    pub port: u16,
}

impl DecoyBackend {
    /// Parse and validate a `--decoy-backend` URL. All failures are usage
    /// errors (CLI exit 2), never runtime conditions.
    pub fn parse(url: &str) -> anyhow::Result<Self> {
        const SCHEME: &str = "http://";
        if !url.to_ascii_lowercase().starts_with(SCHEME) {
            bail!(
                "decoy backend {url:?} must be a plain http://host:port URL (https backends are not supported yet)"
            );
        }
        let authority = &url[SCHEME.len()..];
        if authority.contains(['/', '?', '#']) {
            bail!(
                "decoy backend {url:?} must be http://host:port without a path, query or fragment"
            );
        }
        if authority.contains('@') {
            bail!("decoy backend {url:?} must not contain userinfo (user:pass@host)");
        }
        let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
            let close = stripped.find(']').ok_or_else(|| {
                anyhow::anyhow!("decoy backend {url:?} has an unterminated IPv6 literal")
            })?;
            let host = &stripped[..close];
            let after = &stripped[close + 1..];
            // Only an optional `:port` may follow the closing bracket; any
            // other trailing bytes are rejected instead of silently dropped.
            let port = match after.strip_prefix(':') {
                Some(p) => {
                    if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                        bail!("decoy backend {url:?} has a bad port");
                    }
                    p.parse::<u16>()
                        .map_err(|_| anyhow::anyhow!("decoy backend {url:?} has a bad port"))?
                }
                None if after.is_empty() => 80,
                None => {
                    bail!("decoy backend {url:?} has trailing garbage after the bracketed host")
                }
            };
            // A bracketed authority must be a real IPv6 address.
            host.parse::<std::net::Ipv6Addr>().map_err(|_| {
                anyhow::anyhow!("decoy backend {url:?} does not contain a valid IPv6 address")
            })?;
            (host.to_string(), port)
        } else {
            match authority.rsplit_once(':') {
                Some((h, p)) => {
                    if h.contains(':') {
                        bail!("decoy backend {url:?}: bare IPv6 addresses need brackets, e.g. http://[::1]:8080");
                    }
                    let port = p
                        .parse::<u16>()
                        .map_err(|_| anyhow::anyhow!("decoy backend {url:?} has a bad port"))?;
                    validate_hostname(h, url)?;
                    (h.to_string(), port)
                }
                None => {
                    validate_hostname(authority, url)?;
                    (authority.to_string(), 80)
                }
            }
        };
        if port == 0 {
            bail!("decoy backend {url:?} port must be between 1 and 65535");
        }
        Ok(Self { host, port })
    }
}

/// Hostnames are restricted to letters, digits, dots, dashes and underscores:
/// spaces, control characters, backslashes and separators never appear in a
/// valid authority and must not be smuggled into a dial target or a generated
/// Host header. Bracketed authorities are validated as IPv6 instead.
fn validate_hostname(host: &str, url: &str) -> anyhow::Result<()> {
    if host.is_empty() {
        bail!("decoy backend {url:?} has an empty host");
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
    {
        bail!("decoy backend {url:?} has an invalid host (letters, digits, '.', '-', '_' only)");
    }
    Ok(())
}

/// Full transport configuration. The first six fields are the frozen contract.
#[derive(Debug, Clone)]
pub struct LinkConfig {
    /// TCP, WS or WSS.
    pub mode: TransportMode,
    /// TLS material for WSS (client and/or server halves).
    pub tls: TlsConfig,
    /// TCP keepalive probe interval (`None` disables; default 30 s).
    pub keepalive: Option<Duration>,
    /// Close a link when the read side is silent for this long (`None` = off).
    pub idle_timeout: Option<Duration>,
    /// Fail a write that cannot complete in time (`None` = off).
    pub write_timeout: Option<Duration>,
    /// Reconnect policy handed to the supervisor. `None` means the runtime or
    /// caller applies its default policy; it is not a blanket "no retries"
    /// switch.
    pub retry: Option<RetryPolicy>,
    /// Per-dial timeout (default 10 s).
    pub connect_timeout: Option<Duration>,
    /// Deadline for the entire accepted TLS + WebSocket classification/upgrade
    /// path, from the accepted TCP connection to a usable [`crate::transport::Link`]
    /// (default 10 s; `None` disables). A candidate that exceeds it is closed
    /// and the accept-concurrency permit moves on.
    pub handshake_timeout: Option<Duration>,
    /// Maximum simultaneously open accepted links per listener (default 1024).
    pub accept_concurrency: usize,
    /// Outbound `User-Agent` header; `None` omits the header entirely.
    pub user_agent: Option<String>,
    /// WebSocket message padding (off by default).
    pub padding: PaddingConfig,
    /// Upstream HTTP CONNECT / SOCKS5 proxy for outbound dials.
    pub proxy: Option<ProxyConfig>,
    /// Decoy HTTP backend on WS/WSS listeners (on by default).
    pub decoy: DecoyConfig,
    /// Cap on a single inbound WS message (default 8 MiB).
    pub ws_max_message_size: usize,
}

impl Default for LinkConfig {
    fn default() -> Self {
        Self {
            mode: TransportMode::Tcp,
            tls: TlsConfig::default(),
            keepalive: Some(Duration::from_secs(30)),
            idle_timeout: None,
            write_timeout: None,
            retry: None,
            connect_timeout: Some(Duration::from_secs(10)),
            handshake_timeout: Some(Duration::from_secs(10)),
            accept_concurrency: 1024,
            user_agent: Some(DEFAULT_USER_AGENT.into()),
            padding: PaddingConfig::default(),
            proxy: None,
            decoy: DecoyConfig::default(),
            ws_max_message_size: 8 << 20,
        }
    }
}

impl LinkConfig {
    /// Config for the given mode with library defaults.
    pub fn new(mode: TransportMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

    /// Validate and normalize a dial address for this mode.
    ///
    /// * TCP: bare `host:port` only (CLI canonicalization stays in the CLI).
    /// * WS/WSS: `ws(s)://host[:port][/path]` is validated and returned
    ///   verbatim (the path is preserved for the handshake); a bare
    ///   `host:port` is canonicalized (IPv6 bracketed, default port applied);
    ///   mismatched or unknown schemes are rejected.
    pub fn normalize_connect_address(&self, addr: &str) -> anyhow::Result<String> {
        let addr = addr.trim();
        if addr.is_empty() {
            bail!("want host:port");
        }
        match self.mode {
            TransportMode::Tcp => {
                if addr.contains("://") {
                    bail!("tcp transport expects a bare host:port address");
                }
                Ok(addr.to_string())
            }
            TransportMode::Ws | TransportMode::Wss => {
                let lower = addr.to_ascii_lowercase();
                let wanted = match self.mode {
                    TransportMode::Ws => "ws://",
                    _ => "wss://",
                };
                if lower.starts_with(wanted) {
                    // Full URL: validate host/port/path, preserve as written.
                    let ep = super::ws::parse_endpoint(addr, self.mode)?;
                    if ep.port == 0 {
                        bail!("port must be between 1 and 65535");
                    }
                    Ok(addr.to_string())
                } else if lower.starts_with("ws://") || lower.starts_with("wss://") {
                    bail!(
                        "connect URL scheme does not match the {:?} transport",
                        self.mode
                    );
                } else if addr.contains("://") {
                    bail!(
                        "unsupported scheme in connect address (want {wanted}host[:port][/path] or bare host:port)"
                    );
                } else {
                    // Bare host:port: parse, then canonicalize like the CLI.
                    let ep = super::ws::parse_endpoint(addr, self.mode)?;
                    if ep.port == 0 {
                        bail!("port must be between 1 and 65535");
                    }
                    Ok(if ep.host.contains(':') {
                        format!("[{}]:{}", ep.host, ep.port)
                    } else {
                        format!("{}:{}", ep.host, ep.port)
                    })
                }
            }
        }
    }

    /// Listener addresses are always plain `host:port` for every mode; the
    /// scheme lives in the mode, not the address.
    pub fn validate_listen_address(&self, addr: &str) -> anyhow::Result<()> {
        if !matches!(self.mode, TransportMode::Tcp) && addr.contains("://") {
            bail!("listen address must be host:port without a URL scheme");
        }
        Ok(())
    }

    /// Plausibility checks; cheap, called on `bind`/`connect`.
    pub fn validate(&self) -> anyhow::Result<()> {
        if self.mode.is_tls() {
            // A WSS listener must present a certificate; a WSS dial may rely
            // on the embedded roots, so only the server half is mandatory.
            // (Enforced where it is used: `bind`.)
        }
        if self.accept_concurrency == 0 {
            anyhow::bail!("accept_concurrency must be > 0");
        }
        if let Some(policy) = &self.retry {
            if policy.initial.is_zero() || policy.factor < 1.0 {
                anyhow::bail!("retry policy needs initial > 0 and factor >= 1");
            }
            if !(0.0..=1.0).contains(&policy.jitter) {
                anyhow::bail!("retry jitter must be within [0, 1]");
            }
        }
        Ok(())
    }
}

/// Default outbound `User-Agent`: deliberately indistinguishable from a common
/// browser so the WS handshake does not fingerprint the tool. Override or set
/// `user_agent: None` to send no header at all.
pub const DEFAULT_USER_AGENT: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
     AppleWebKit/537.36 (KHTML, like Gecko) Chrome/124.0.0.0 Safari/537.36";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_config_debug_is_redacted() {
        let cfg = ProxyConfig::new("socks5://alice:s3cret@1.2.3.4:1080");
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("alice"), "{dbg}");
        assert!(!dbg.contains("s3cret"), "{dbg}");
        assert!(dbg.contains("[redacted]"), "{dbg}");
        assert!(dbg.contains("1.2.3.4:1080"), "{dbg}");

        // The raw URL is preserved for real authentication.
        assert_eq!(cfg.url, "socks5://alice:s3cret@1.2.3.4:1080");
    }

    #[test]
    fn link_config_debug_is_redacted_through_nesting() {
        let cfg = LinkConfig {
            proxy: Some(ProxyConfig::new("http://bob:hunter2@proxy:3128")),
            ..LinkConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(!dbg.contains("bob"), "{dbg}");
        assert!(!dbg.contains("hunter2"), "{dbg}");
        assert!(dbg.contains("proxy:3128"), "{dbg}");
    }
}
