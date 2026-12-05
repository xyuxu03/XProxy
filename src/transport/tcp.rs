//! TCP dial/accept with socket-level hardening.

use std::net::SocketAddr;
use std::time::Duration;

use anyhow::{bail, Context};
use socket2::{SockRef, TcpKeepalive};
use tokio::net::{TcpListener, TcpStream};

use crate::transport::config::LinkConfig;

/// Apply nodelay + keepalive to a connected socket (both sides of a link).
pub(crate) fn configure(stream: &TcpStream, cfg: &LinkConfig) -> std::io::Result<()> {
    let sock = SockRef::from(stream);
    sock.set_tcp_nodelay(true)?;
    if let Some(interval) = cfg.keepalive {
        let mut ka = TcpKeepalive::new().with_time(interval);
        // Probe roughly twice per keepalive window.
        let probe = interval / 2;
        if probe > Duration::ZERO {
            ka = ka.with_interval(probe);
        }
        #[cfg(target_os = "linux")]
        {
            ka = ka.with_retries(3);
        }
        sock.set_tcp_keepalive(&ka)?;
    }
    Ok(())
}

/// Bind a listener; SO_REUSEADDR is tokio's default, matching the Go build.
pub(crate) async fn bind(addr: &str) -> anyhow::Result<TcpListener> {
    let listener = TcpListener::bind(addr)
        .await
        .with_context(|| format!("tcp bind {addr}"))?;
    Ok(listener)
}

/// Parse a bare `host:port` dial target (`[v6]:port` supported).
pub(crate) fn parse_host_port(addr: &str) -> anyhow::Result<(String, u16)> {
    let (host, port) = if let Some(stripped) = addr.strip_prefix('[') {
        let close = stripped
            .find(']')
            .with_context(|| format!("unterminated IPv6 literal in {addr}"))?;
        let host = stripped[..close].to_string();
        let after = &stripped[close + 1..];
        let port = after
            .strip_prefix(':')
            .with_context(|| format!("missing port in {addr}"))?;
        (host, port.parse::<u16>().context("bad port")?)
    } else {
        let (host, port) = addr
            .rsplit_once(':')
            .with_context(|| format!("missing port in {addr:?}"))?;
        (host.to_string(), port.parse::<u16>().context("bad port")?)
    };
    if host.is_empty() {
        anyhow::bail!("empty host in {addr:?}");
    }
    Ok((host, port))
}

/// Dial with resolution across all candidate addresses, connect timeout,
/// nodelay and keepalive. Optionally tunneled through the configured proxy.
/// The result is the transport's boxed IO (TLS/WS layer on top).
pub(crate) async fn dial(
    host: &str,
    port: u16,
    cfg: &LinkConfig,
) -> anyhow::Result<Box<dyn crate::transport::link::AsyncReadWrite>> {
    if let Some(proxy) = &cfg.proxy {
        return crate::transport::proxy::dial_via_proxy(proxy, host, port, cfg).await;
    }
    Ok(Box::new(dial_direct(host, port, cfg).await?))
}

pub(crate) async fn dial_direct(
    host: &str,
    port: u16,
    cfg: &LinkConfig,
) -> anyhow::Result<TcpStream> {
    let candidates: Vec<SocketAddr> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}:{port}"))?
        .collect();
    if candidates.is_empty() {
        bail!("resolve {host}:{port} returned no addresses");
    }
    let mut last_err: Option<anyhow::Error> = None;
    for addr in candidates {
        let attempt = async {
            let stream = match cfg.connect_timeout {
                Some(t) => tokio::time::timeout(t, TcpStream::connect(addr))
                    .await
                    .map_err(|_| {
                        anyhow::anyhow!("connect {addr} timed out after {}", t.as_secs_f64())
                    })??,
                None => TcpStream::connect(addr).await?,
            };
            configure(&stream, cfg)?;
            anyhow::Ok(stream)
        };
        match attempt.await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = Some(e),
        }
    }
    Err(last_err.unwrap_or_else(|| anyhow::anyhow!("dial {host}:{port} failed")))
}
