//! TCP / WebSocket / WSS transport, TLS, reconnect and keepalive. Owner: agent B.
//!
//! # Public contract (frozen, see docs/design-v3.md §3)
//!
//! ```ignore
//! #[async_trait]
//! pub trait Transport {
//!     async fn bind(&self, addr: &str) -> anyhow::Result<Listener>;
//!     async fn connect(&self, addr: &str) -> anyhow::Result<Link>;
//! }
//! ```
//!
//! [`Link`] is `AsyncRead + AsyncWrite + Send + Unpin`, ready for Noise
//! framing and yamux; [`Listener::accept`] yields a [`Link`] plus the peer
//! address. [`LinkConfig`] carries `mode`, `tls`, `keepalive`,
//! `idle_timeout`, `write_timeout` and `retry` (frozen names) plus additive
//! knobs (user agent, padding, proxy, decoy, accept concurrency).
//!
//! # Address formats
//!
//! | mode  | `connect(addr)`                                                   |
//! |-------|-------------------------------------------------------------------|
//! | tcp   | `host:port`                                                       |
//! | ws    | `ws://host[:port][/path]` or `host:port` (path defaults to `/`)   |
//! | wss   | `wss://host[:port][/path]` or `host:port` (port defaults to 443)  |
//!
//! `bind(addr)` always takes a `host:port` socket address.
//!
//! # Framing dialects
//!
//! [`Link::framing`] tells the wire layer how to delimit Noise messages:
//! [`LinkFraming::LengthPrefixed`] (TCP: prefix each message with a `u16`
//! length) or [`LinkFraming::Message`] (WS: one binary message carries one
//! Noise message; use [`Link::send_frame`]/[`Link::recv_frame`]). Running the
//! plain u16 codec over a WS link also parses correctly because reads never
//! merge messages.
//!
//! # Security posture
//!
//! TLS uses rustls with the `ring` provider only (aws-lc-rs and native
//! TLS stacks are never linked). Verification supports custom CA bundles,
//! SHA-256 certificate fingerprint pinning, SNI override and
//! `-tls-skip-verify`; listeners can require mTLS. Non-Upgrade requests on
//! WS/WSS listeners are answered by a generic decoy HTTP page.

#[cfg(test)]
mod bench;
mod config;
mod decoy_proxy;
mod fingerprint;
mod link;
mod proxy;
mod supervisor;
mod tcp;
#[cfg(test)]
mod tests;
mod tls;
mod ws;

pub use config::{
    DecoyBackend, DecoyConfig, LinkConfig, PaddingConfig, ProxyConfig, RetryPolicy,
    TlsClientConfig, TlsConfig, TlsServerConfig, TransportMode, DEFAULT_USER_AGENT,
};
pub use fingerprint::parse_fingerprint;
pub use link::{AsyncReadWrite, Link, LinkFraming, Listener};
pub use supervisor::{LinkEvent, Supervisor, SupervisorHandle};

use std::sync::Arc;

use anyhow::bail;
use tokio_rustls::TlsConnector;

/// Transport abstraction (frozen contract). Implemented by [`XT`]; object
/// safe (`dyn Transport`) with `Send + Sync` so supervisors and actors can
/// own it behind an `Arc`.
#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    /// Start listening; WS/WSS listeners terminate TLS and the HTTP upgrade
    /// inside [`Listener::accept`].
    async fn bind(&self, addr: &str) -> anyhow::Result<Listener>;
    /// Establish one link (single attempt; retries belong to [`Supervisor`]).
    async fn connect(&self, addr: &str) -> anyhow::Result<Link>;
}

/// The production transport: one configuration, any mode.
#[derive(Debug, Clone)]
pub struct XT {
    cfg: Arc<LinkConfig>,
}

impl XT {
    /// Build a transport after validating the configuration.
    pub fn new(cfg: LinkConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        Ok(Self { cfg: Arc::new(cfg) })
    }

    /// Configuration snapshot.
    pub fn config(&self) -> &LinkConfig {
        &self.cfg
    }

    /// Spawn a reconnect supervisor for `addr` using this transport's
    /// [`LinkConfig::retry`] policy (or [`RetryPolicy::default`] when unset).
    pub fn supervisor(self: &Arc<Self>, addr: impl Into<String>) -> Supervisor {
        let policy = self.cfg.retry.clone().unwrap_or_default();
        Supervisor::new(self.clone(), addr, policy)
    }
}

#[async_trait::async_trait]
impl Transport for XT {
    async fn bind(&self, addr: &str) -> anyhow::Result<Listener> {
        let listener = tcp::bind(addr).await?;
        match self.cfg.mode {
            TransportMode::Tcp => Ok(Listener::tcp(listener, self.cfg.clone())),
            TransportMode::Ws => Ok(Listener::ws(listener, None, self.cfg.clone())),
            TransportMode::Wss => {
                let Some(server) = &self.cfg.tls.server else {
                    bail!("WSS listener requires LinkConfig.tls.server (certificate and key)");
                };
                tls::ensure_ring_provider();
                let server_config = tls::server_config(server)?;
                let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_config));
                Ok(Listener::ws(listener, Some(acceptor), self.cfg.clone()))
            }
        }
    }

    async fn connect(&self, addr: &str) -> anyhow::Result<Link> {
        match self.cfg.mode {
            TransportMode::Tcp => {
                let (host, port) = tcp::parse_host_port(addr)?;
                let stream = tcp::dial(&host, port, &self.cfg).await?;
                Ok(Link::new_stream(
                    stream,
                    LinkFraming::LengthPrefixed,
                    &self.cfg,
                ))
            }
            TransportMode::Ws | TransportMode::Wss => {
                let ep = ws::parse_endpoint(addr, self.cfg.mode)?;
                let raw = tcp::dial(&ep.host, ep.port, &self.cfg).await?;
                // One coherent deadline over the whole post-TCP TLS + WS
                // sequence (TCP establishment itself stays under
                // `connect_timeout`); the window is never reset between the
                // TLS and WebSocket layers.
                let handshake = async {
                    let io: Box<dyn link::AsyncReadWrite> = if self.cfg.mode.is_tls() {
                        let client = self.cfg.tls.client.clone().unwrap_or_default();
                        let config = tls::client_config(&client)?;
                        let connector = TlsConnector::from(Arc::new(config));
                        let name = tls::server_name(&client, &ep.host)?;
                        // No extra context: the TLS error (unknown CA,
                        // fingerprint mismatch, refused) must stay on top so
                        // supervisor logs show the real cause.
                        Box::new(connector.connect(name, raw).await?)
                    } else {
                        raw
                    };
                    anyhow::Ok(ws::ws_connect(io, &ep, self.cfg.mode, &self.cfg).await?)
                };
                let ws_io = link::with_handshake_deadline(self.cfg.handshake_timeout, handshake)
                    .await? // real handshake errors propagate with their causes
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "outbound TLS/WS handshake timed out (deadline {:?})",
                            self.cfg.handshake_timeout
                        )
                    })?;
                Ok(Link::new_ws(ws_io, &self.cfg))
            }
        }
    }
}
