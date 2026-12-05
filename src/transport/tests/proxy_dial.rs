//! Proxy dialing (HTTP CONNECT, SOCKS5) and link timeout behavior.

use std::time::Duration;

use super::*;
use crate::transport::config::{LinkConfig, ProxyConfig, TransportMode};
use crate::transport::{Transport, XT};

/// Minimal SOCKS5 server: handshake (optional user/pass), then raw pipe to
/// the requested loopback target.
async fn spawn_socks5(auth: Option<(&str, &str)>) -> anyhow::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let auth = auth.map(|(u, p)| (u.to_string(), p.to_string()));
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let auth = auth.clone();
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                if let Some((user, pass)) = &auth {
                    if !methods.contains(&2) {
                        let _ = sock.write_all(&[5, 0xff]).await;
                        return;
                    }
                    let _ = sock.write_all(&[5, 2]).await;
                    // RFC 1929 subnegotiation: ver(1) ulen(1) uname plen(1) passwd
                    let mut ver = [0u8; 1];
                    if sock.read_exact(&mut ver).await.is_err() {
                        return;
                    }
                    if ver[0] != 1 {
                        return;
                    }
                    let mut ulen = [0u8; 1];
                    if sock.read_exact(&mut ulen).await.is_err() {
                        return;
                    }
                    let mut u = vec![0u8; ulen[0] as usize];
                    if sock.read_exact(&mut u).await.is_err() {
                        return;
                    }
                    let mut plen = [0u8; 1];
                    if sock.read_exact(&mut plen).await.is_err() {
                        return;
                    }
                    let mut p = vec![0u8; plen[0] as usize];
                    if sock.read_exact(&mut p).await.is_err() {
                        return;
                    }
                    let ok = u == user.as_bytes() && p == pass.as_bytes();
                    if sock.write_all(&[1, if ok { 0 } else { 1 }]).await.is_err() {
                        return;
                    }
                    if !ok {
                        return;
                    }
                } else {
                    if !methods.contains(&0) {
                        let _ = sock.write_all(&[5, 0xff]).await;
                        return;
                    }
                    let _ = sock.write_all(&[5, 0]).await;
                }
                // CONNECT request.
                let mut hdr = [0u8; 4];
                if sock.read_exact(&mut hdr).await.is_err() {
                    return;
                }
                if hdr[1] != 1 {
                    return;
                }
                let target: Option<std::net::SocketAddr> = match hdr[3] {
                    1 => {
                        let mut o = [0u8; 6];
                        if sock.read_exact(&mut o).await.is_err() {
                            return;
                        }
                        let ip = std::net::Ipv4Addr::new(o[0], o[1], o[2], o[3]);
                        Some((ip, u16::from_be_bytes([o[4], o[5]])).into())
                    }
                    3 => {
                        let mut l = [0u8; 1];
                        if sock.read_exact(&mut l).await.is_err() {
                            return;
                        }
                        let mut host = vec![0u8; l[0] as usize];
                        if sock.read_exact(&mut host).await.is_err() {
                            return;
                        }
                        let mut port = [0u8; 2];
                        if sock.read_exact(&mut port).await.is_err() {
                            return;
                        }
                        let host = String::from_utf8_lossy(&host).to_string();
                        match tokio::task::spawn_blocking(move || {
                            std::net::ToSocketAddrs::to_socket_addrs(&(
                                host,
                                u16::from_be_bytes(port),
                            ))
                            .ok()
                            .and_then(|mut i| i.next())
                        })
                        .await
                        .ok()
                        .flatten()
                        {
                            Some(a) => Some(a),
                            None => {
                                let _ = sock.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                                return;
                            }
                        }
                    }
                    _ => return,
                };
                let Some(target) = target else { return };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                    let _ = sock.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).await;
                    return;
                };
                let _ = sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
            });
        }
    });
    Ok(addr)
}

/// Minimal HTTP CONNECT proxy: answer 200 then raw pipe.
async fn spawn_http_proxy() -> anyhow::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_string();
                if !head.starts_with("CONNECT ") {
                    let _ = sock
                        .write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n")
                        .await;
                    return;
                }
                use std::net::ToSocketAddrs as _;
                let Some(mut resolved) = tokio::task::spawn_blocking(move || {
                    target.to_socket_addrs().ok().map(|i| i.collect::<Vec<_>>())
                })
                .await
                .unwrap_or(None) else {
                    let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let Some(target) = resolved.pop() else {
                    let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let Ok(mut upstream) = tokio::net::TcpStream::connect(target).await else {
                    let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
                    return;
                };
                let _ = sock
                    .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                    .await;
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
            });
        }
    });
    Ok(addr)
}

async fn proxied_transport(proxy_url: &str) -> anyhow::Result<XT> {
    let cfg = LinkConfig {
        proxy: Some(ProxyConfig::new(proxy_url)),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    XT::new(cfg)
}

#[tokio::test]
async fn tcp_via_socks5_proxy() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    let proxy = spawn_socks5(None).await?;
    let transport = proxied_transport(&format!("socks5://{proxy}")).await?;
    let mut link = transport.connect(&target.to_string()).await?;
    roundtrip(&mut link, b"via socks5").await?;
    Ok(())
}

#[tokio::test]
async fn tcp_via_socks5_with_auth() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    let proxy = spawn_socks5(Some(("alice", "s3cret"))).await?;
    let transport = proxied_transport(&format!("socks5://alice:s3cret@{proxy}")).await?;
    let mut link = transport.connect(&target.to_string()).await?;
    roundtrip(&mut link, b"via socks5+auth").await?;

    // Wrong credentials must fail the handshake.
    let transport = proxied_transport(&format!("socks5://alice:wrong@{proxy}")).await?;
    assert!(transport.connect(&target.to_string()).await.is_err());
    Ok(())
}

#[tokio::test]
async fn tcp_via_http_connect_proxy() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    let proxy = spawn_http_proxy().await?;
    let transport = proxied_transport(&format!("http://{proxy}")).await?;
    let mut link = transport.connect(&target.to_string()).await?;
    roundtrip(&mut link, b"via http connect").await?;
    Ok(())
}

#[tokio::test]
async fn ws_via_socks5_proxy() -> anyhow::Result<()> {
    // WS over a SOCKS5 tunnel to a local WS listener.
    let cfg = LinkConfig::new(TransportMode::Ws);
    let listener = XT::new(cfg)?.bind("127.0.0.1:0").await?;
    let ws_addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((link, _)) => spawn_link_echo(link),
                Err(_) => return,
            }
        }
    });

    let proxy = spawn_socks5(None).await?;
    let cfg = LinkConfig {
        proxy: Some(ProxyConfig::new(format!("socks5://{proxy}"))),
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let mut link = transport.connect(&ws_addr.to_string()).await?;
    roundtrip(&mut link, b"ws via socks5").await?;
    Ok(())
}

/// Idle read timeout: a silent peer must surface as `TimedOut`.
#[tokio::test]
async fn idle_read_timeout() -> anyhow::Result<()> {
    let cfg = LinkConfig {
        idle_timeout: Some(Duration::from_millis(150)),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        // Accept and hold the link open without ever writing.
        let (link, _) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        std::future::pending::<()>().await; // hold forever
        drop(link);
    });
    let mut client = transport.connect(&addr.to_string()).await?;
    let start = std::time::Instant::now();
    let err = client.read(&mut [0u8; 8]).await.expect_err("must time out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(start.elapsed() >= Duration::from_millis(140));
    assert!(!client.is_alive(), "timed-out link must be marked dead");
    Ok(())
}

/// Write timeout with a never-writable mock stream (deterministic).
#[tokio::test]
async fn write_timeout_mock() {
    use crate::transport::link::{Link, LinkFraming};
    use std::pin::Pin;
    use std::task::{Context, Poll};

    #[derive(Default)]
    struct Stuck;
    impl tokio::io::AsyncRead for Stuck {
        fn poll_read(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }
    impl tokio::io::AsyncWrite for Stuck {
        fn poll_write(
            self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
            _buf: &[u8],
        ) -> Poll<std::io::Result<usize>> {
            Poll::Pending
        }
        fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
        fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
            Poll::Pending
        }
    }

    let mut link = Link::from_stream(
        Box::new(Stuck),
        LinkFraming::LengthPrefixed,
        None,
        Some(Duration::from_millis(100)),
    );
    let err = link
        .write_all(b"payload")
        .await
        .expect_err("write must time out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(!link.is_alive());
}

/// `recv_frame`/`send_frame` are rejected on LengthPrefixed links.
#[tokio::test]
async fn frame_api_rejected_on_tcp() -> anyhow::Result<()> {
    let transport = XT::new(LinkConfig::new(TransportMode::Tcp))?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let mut client = transport.connect(&addr.to_string()).await?;
    let mut buf = bytes::BytesMut::new();
    assert!(client.recv_frame(&mut buf).await.is_err());
    Ok(())
}

/// Liveness: dropping a link flips its `alive_rx` watch.
#[tokio::test]
async fn liveness_watch_on_drop() -> anyhow::Result<()> {
    let transport = XT::new(LinkConfig::new(TransportMode::Tcp))?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = listener.accept().await;
    });
    let client = transport.connect(&addr.to_string()).await?;
    let mut alive = client.alive_rx();
    assert!(client.is_alive());
    drop(client);
    // The watch flips to false (or its sender is dropped entirely).
    let flipped = tokio::time::timeout(Duration::from_secs(1), async {
        loop {
            if !*alive.borrow_and_update() {
                return true;
            }
            if alive.changed().await.is_err() {
                return true;
            }
        }
    })
    .await
    .expect("watch must fire");
    assert!(flipped);
    Ok(())
}

/// HTTP CONNECT proxy that answers with the 200 header and an early
/// target payload coalesced into a single TCP write, then pipes raw traffic
/// to the requested target (echo server).
async fn spawn_http_proxy_early_data(greeting: Vec<u8>) -> anyhow::Result<std::net::SocketAddr> {
    // Only spawns the echo server; its address reaches the proxy via the
    // CONNECT request line.
    let _target = spawn_echo_tcp().await?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let greeting = greeting.clone();
            tokio::spawn(async move {
                // Read the CONNECT request head.
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                let head = String::from_utf8_lossy(&buf);
                let target = head
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or_default()
                    .to_string();
                let Ok(mut upstream) = tokio::net::TcpStream::connect(
                    std::net::ToSocketAddrs::to_socket_addrs(&target)
                        .ok()
                        .and_then(|mut i| i.next())
                        .expect("resolvable target"),
                )
                .await
                else {
                    return;
                };
                // Header terminator and early target payload in ONE write —
                // the client must observe the payload despite the coalescing.
                let mut response = b"HTTP/1.1 200 Connection established\r\n\r\n".to_vec();
                response.extend_from_slice(&greeting);
                if sock.write_all(&response).await.is_err() {
                    return;
                }
                let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
            });
        }
    });
    Ok(addr)
}

/// A single early payload coalesced into the CONNECT response must be
/// delivered intact, readable before the client sends anything, with the
/// tunnel fully usable afterwards.
#[tokio::test]
async fn http_connect_replays_early_target_data() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    let greeting = b"server-speaks-first greeting\r\n".to_vec();
    let proxy = spawn_http_proxy_early_data(greeting.clone()).await?;

    let transport = proxied_transport(&format!("http://{proxy}")).await?;
    let mut link = transport.connect(&target.to_string()).await?;

    // The target spoke first: read its payload before sending anything.
    let mut got = vec![0u8; greeting.len()];
    link.read_exact(&mut got).await?;
    assert_eq!(got, greeting, "early target data must not be dropped");

    // The tunnel continues to work normally after the replay.
    roundtrip(&mut link, b"after greeting").await?;
    Ok(())
}

/// HTTP CONNECT proxy that answers with a single write whose header
/// terminator sits beyond the 16 KiB cap.
async fn spawn_http_proxy_over_cap(pad: usize) -> anyhow::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 512];
                loop {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                // Delimiter position ~pad bytes in: beyond the client's cap.
                let mut response =
                    format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\n", "x".repeat(pad)).into_bytes();
                response.extend_from_slice(b"\r\n\r\n");
                let _ = sock.write_all(&response).await;
            });
        }
    });
    Ok(addr)
}

/// A CONNECT response whose header terminator lies beyond the 16 KiB cap is
/// rejected outright, even though a delimiter exists.
#[tokio::test]
async fn http_connect_rejects_over_cap_header() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    let proxy = spawn_http_proxy_over_cap(20 * 1024).await?;
    let transport = proxied_transport(&format!("http://{proxy}")).await?;

    let err = transport
        .connect(&target.to_string())
        .await
        .expect_err("over-cap header must be rejected");
    let chain = format!("{err:#}");
    assert!(
        chain.contains("headers too large"),
        "expected a header-size rejection, got {chain}"
    );
    Ok(())
}

/// A malformed proxy URL must not echo credentials into the error, while the
/// host (diagnostically useful) survives.
#[tokio::test]
async fn malformed_proxy_url_error_hides_credentials() -> anyhow::Result<()> {
    let target = spawn_echo_tcp().await?;
    // Unterminated IPv6 literal: parse fails after the userinfo is stripped.
    let cfg = LinkConfig {
        proxy: Some(ProxyConfig::new("socks5://alice:s3cret@[::1")),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let err = transport
        .connect(&target.to_string())
        .await
        .expect_err("malformed proxy URL must fail");
    let chain = format!("{err:#}");
    assert!(!chain.contains("alice"), "username leaked: {chain}");
    assert!(!chain.contains("s3cret"), "password leaked: {chain}");
    Ok(())
}

/// A dial failure against a credential-bearing proxy URL must redact the
/// userinfo everywhere in the error chain.
#[tokio::test]
async fn dial_failure_error_hides_credentials() -> anyhow::Result<()> {
    // A port with nothing listening: the dial fails fast on loopback.
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_port = dead.local_addr()?.port();
    drop(dead);

    let target = spawn_echo_tcp().await?;
    let cfg = LinkConfig {
        proxy: Some(ProxyConfig::new(format!(
            "socks5://alice:s3cret@127.0.0.1:{dead_port}"
        ))),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let err = transport
        .connect(&target.to_string())
        .await
        .expect_err("dial against a dead proxy must fail");
    let chain = format!("{err:#}");
    assert!(!chain.contains("alice"), "username leaked: {chain}");
    assert!(!chain.contains("s3cret"), "password leaked: {chain}");
    assert!(
        chain.contains(&format!("127.0.0.1:{dead_port}")),
        "proxy host must remain diagnostically visible: {chain}"
    );
    Ok(())
}

/// A silent HTTPS proxy (accepts TCP, never starts TLS) must fail promptly at
/// the single negotiation budget; a working proxy then roundtrips normally
/// under the same tight budget.
#[tokio::test]
async fn https_proxy_tls_timeout_when_silent() -> anyhow::Result<()> {
    let silent = spawn_silent_tcp_server().await?;
    let cfg = LinkConfig {
        connect_timeout: Some(Duration::from_millis(300)),
        proxy: Some(ProxyConfig::new(format!("https://{silent}"))),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;

    let started = std::time::Instant::now();
    let err = transport
        .connect("127.0.0.1:9")
        .await
        .expect_err("silent HTTPS proxy must time out");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "budget must be honored, failed after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "failure must be prompt, took {elapsed:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected a timeout error, got {err:#}"
    );

    // Successful proxy behavior under the same tight budget.
    let proxy = spawn_http_proxy().await?;
    let target = spawn_echo_tcp().await?;
    let cfg = LinkConfig {
        connect_timeout: Some(Duration::from_millis(300)),
        proxy: Some(ProxyConfig::new(format!("http://{proxy}"))),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let mut link = transport.connect(&target.to_string()).await?;
    roundtrip(&mut link, b"through https-budget proxy").await?;
    Ok(())
}

/// A SOCKS5 proxy that consumes the greeting and then stalls must hit the
/// single negotiation budget promptly; a working SOCKS5 proxy then roundtrips.
#[tokio::test]
async fn socks5_negotiation_timeout_when_stalled_after_greeting() -> anyhow::Result<()> {
    // Accepts the greeting exchange, then never replies.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let stalled = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut head = [0u8; 2];
                if sock.read_exact(&mut head).await.is_err() {
                    return;
                }
                if head[0] != 5 {
                    return;
                }
                let mut methods = vec![0u8; head[1] as usize];
                if sock.read_exact(&mut methods).await.is_err() {
                    return;
                }
                // Greeting fully consumed: stall without replying. The socket
                // is kept open (not dropped) so the client stays stuck.
                std::future::pending::<()>().await;
                drop(sock);
            });
        }
    });

    let cfg = LinkConfig {
        connect_timeout: Some(Duration::from_millis(300)),
        proxy: Some(ProxyConfig::new(format!("socks5://{stalled}"))),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;

    let started = std::time::Instant::now();
    let err = transport
        .connect("127.0.0.1:9")
        .await
        .expect_err("stalled SOCKS5 proxy must time out");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "budget must be honored, failed after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "failure must be prompt, took {elapsed:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected a timeout error, got {err:#}"
    );

    // Successful proxy behavior under the same tight budget.
    let proxy = spawn_socks5(None).await?;
    let target = spawn_echo_tcp().await?;
    let cfg = LinkConfig {
        connect_timeout: Some(Duration::from_millis(300)),
        proxy: Some(ProxyConfig::new(format!("socks5://{proxy}"))),
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let mut link = transport.connect(&target.to_string()).await?;
    roundtrip(&mut link, b"through budget socks5").await?;
    Ok(())
}
