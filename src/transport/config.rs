use std::path::PathBuf;
use std::time::Duration;

use anyhow::bail;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransportMode {
    #[default]
    Tcp,
    Ws,
    Wss,
}

impl TransportMode {
    pub fn parse(name: &str) -> Option<Self> {
        match name.to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "ws" => Some(Self::Ws),
            "wss" => Some(Self::Wss),
            _ => None,
        }
    }

    pub fn is_tls(self) -> bool {
        matches!(self, Self::Wss)
    }
}

#[derive(Debug, Clone, Default)]
pub struct TlsConfig {
    pub client: Option<TlsClientConfig>,
    pub server: Option<TlsServerConfig>,
}

#[derive(Debug, Clone, Default)]
pub struct TlsClientConfig {
    pub skip_verify: bool,
    pub ca_files: Vec<PathBuf>,
    pub only_custom_ca: bool,
    pub server_name: Option<String>,
    pub fingerprint: Option<String>,
    pub client_cert: Option<PathBuf>,
    pub client_key: Option<PathBuf>,
    pub alpn: Vec<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TlsServerConfig {
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    pub client_ca_file: Option<PathBuf>,
    pub client_cert_optional: bool,
}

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

#[derive(Clone, PartialEq, Eq)]
pub struct ProxyConfig {
    pub url: String,
}

impl ProxyConfig {
    pub fn new(url: impl Into<String>) -> Self {
        Self { url: url.into() }
    }

    pub fn parse(url: impl Into<String>) -> anyhow::Result<Self> {
        let url = url.into();
        super::proxy::validate_proxy_url(&url)?;
        Ok(Self { url })
    }
}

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
        f.debug_struct("ProxyConfig")
            .field("url", &redact_url(&self.url))
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RetryPolicy {
    pub initial: Duration,
    pub max: Duration,
    pub factor: f64,
    pub jitter: f64,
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

#[derive(Debug, Clone)]
pub struct DecoyConfig {
    pub enabled: bool,
    pub status: u16,
    pub content_type: String,
    pub body: String,
    pub extra_headers: Vec<(String, String)>,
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

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecoyBackend {
    pub host: String,
    pub port: u16,
}

impl DecoyBackend {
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

#[derive(Debug, Clone)]
pub struct LinkConfig {
    pub mode: TransportMode,
    pub tls: TlsConfig,
    pub keepalive: Option<Duration>,
    pub idle_timeout: Option<Duration>,
    pub write_timeout: Option<Duration>,
    pub retry: Option<RetryPolicy>,
    pub connect_timeout: Option<Duration>,
    pub handshake_timeout: Option<Duration>,
    pub accept_concurrency: usize,
    pub user_agent: Option<String>,
    pub padding: PaddingConfig,
    pub proxy: Option<ProxyConfig>,
    pub decoy: DecoyConfig,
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
    pub fn new(mode: TransportMode) -> Self {
        Self {
            mode,
            ..Self::default()
        }
    }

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

    pub fn validate_listen_address(&self, addr: &str) -> anyhow::Result<()> {
        if !matches!(self.mode, TransportMode::Tcp) && addr.contains("://") {
            bail!("listen address must be host:port without a URL scheme");
        }
        Ok(())
    }

    pub fn validate(&self) -> anyhow::Result<()> {
        if self.mode.is_tls() {}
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
