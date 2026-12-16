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

#[async_trait::async_trait]
pub trait Transport: Send + Sync {
    async fn bind(&self, addr: &str) -> anyhow::Result<Listener>;
    async fn connect(&self, addr: &str) -> anyhow::Result<Link>;
}

#[derive(Debug, Clone)]
pub struct XT {
    cfg: Arc<LinkConfig>,
}

impl XT {
    pub fn new(cfg: LinkConfig) -> anyhow::Result<Self> {
        cfg.validate()?;
        Ok(Self { cfg: Arc::new(cfg) })
    }

    pub fn config(&self) -> &LinkConfig {
        &self.cfg
    }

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
                let handshake = async {
                    let io: Box<dyn link::AsyncReadWrite> = if self.cfg.mode.is_tls() {
                        let client = self.cfg.tls.client.clone().unwrap_or_default();
                        let config = tls::client_config(&client)?;
                        let connector = TlsConnector::from(Arc::new(config));
                        let name = tls::server_name(&client, &ep.host)?;
                        Box::new(connector.connect(name, raw).await?)
                    } else {
                        raw
                    };
                    anyhow::Ok(ws::ws_connect(io, &ep, self.cfg.mode, &self.cfg).await?)
                };
                let ws_io = link::with_handshake_deadline(self.cfg.handshake_timeout, handshake)
                    .await?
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
