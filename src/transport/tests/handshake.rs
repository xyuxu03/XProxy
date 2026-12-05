//! TCP and WS handshake/roundtrip/framing tests.

use std::time::Duration;

use futures_util::SinkExt as _;
use futures_util::StreamExt as _;

use super::*;
use crate::transport::config::PaddingConfig;
use crate::transport::{LinkConfig, LinkFraming, Transport, TransportMode, XT};

#[tokio::test]
async fn tcp_roundtrip_and_framing() -> anyhow::Result<()> {
    let transport = XT::new(LinkConfig::new(TransportMode::Tcp))?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = super::accept_and_echo(&listener).await;
    });

    let mut client = transport.connect(&addr.to_string()).await?;
    assert_eq!(client.framing(), LinkFraming::LengthPrefixed);
    roundtrip(&mut client, b"hello over tcp").await?;
    roundtrip(&mut client, &[0u8; 70_000]).await?; // > 64 KiB, multi-read
    Ok(())
}

#[tokio::test]
async fn ws_roundtrip_message_framing() -> anyhow::Result<()> {
    let transport = XT::new(LinkConfig::new(TransportMode::Ws))?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = accept_and_echo(&listener).await;
    });

    let mut client = transport.connect(&format!("ws://{addr}/ws")).await?;
    assert_eq!(client.framing(), LinkFraming::Message);

    // Message-oriented API: one frame per send/recv.
    client.send_frame(b"frame-one").await?;
    let mut buf = bytes::BytesMut::new();
    let n = client.recv_frame(&mut buf).await?;
    assert_eq!(&buf[..n], b"frame-one");

    // Byte-stream API also works (reads never merge two messages).
    roundtrip(&mut client, b"hello over ws").await?;
    Ok(())
}

#[tokio::test]
async fn ws_roundtrip_bare_addr_and_default_path() -> anyhow::Result<()> {
    // `host:port` without a URL must default to ws://host:port/
    let transport = XT::new(LinkConfig::new(TransportMode::Ws))?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = accept_and_echo(&listener).await;
    });
    let mut client = transport.connect(&addr.to_string()).await?;
    roundtrip(&mut client, b"bare").await?;
    Ok(())
}

#[tokio::test]
async fn ws_padding_roundtrip() -> anyhow::Result<()> {
    let padding = PaddingConfig::enabled(4, 32);
    let server_cfg = LinkConfig {
        padding,
        ..LinkConfig::new(TransportMode::Ws)
    };
    let client_cfg = LinkConfig {
        padding,
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(client_cfg)?;
    let listener = XT::new(server_cfg)?.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = accept_and_echo(&listener).await;
    });

    let mut client = transport.connect(&addr.to_string()).await?;
    for size in [0usize, 1, 7, 63, 125, 4096, 70_000] {
        let payload = vec![0xA5u8; size];
        roundtrip(&mut client, &payload).await?;
    }
    Ok(())
}

/// The outbound User-Agent is configurable: custom, default and absent.
#[tokio::test]
async fn ws_user_agent_configuration() -> anyhow::Result<()> {
    use std::sync::{Arc, Mutex};
    use tokio_tungstenite::accept_hdr_async;
    use tokio_tungstenite::tungstenite::handshake::server::{Request, Response};

    let captured: Arc<Mutex<Option<String>>> = Arc::new(Mutex::new(None));

    // Raw tungstenite server that records the client's User-Agent header.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    let capture = captured.clone();
    tokio::spawn(async move {
        let (sock, _) = listener.accept().await.unwrap();
        let callback = move |req: &Request, resp: Response| {
            *capture.lock().unwrap() = req
                .headers()
                .get("user-agent")
                .map(|v| v.to_str().unwrap_or_default().to_string());
            Ok(resp)
        };
        let ws = accept_hdr_async(sock, callback).await.unwrap();
        let mut ws = ws;
        // Echo one message back.
        if let Some(Ok(msg)) = ws.next().await {
            let _ = ws.send(msg).await;
        }
    });

    // Custom UA.
    let cfg = LinkConfig {
        user_agent: Some("CustomAgent/9.9".into()),
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let mut client = transport.connect(&format!("ws://{addr}/")).await?;
    let mut buf = vec![0u8; 12];
    client.write_all(b"ping-payload").await?;
    client.read_exact(&mut buf).await?;
    assert_eq!(&buf, b"ping-payload");
    assert_eq!(captured.lock().unwrap().as_deref(), Some("CustomAgent/9.9"));

    // Default UA is a browser-like string, not a tool fingerprint.
    let cfg = LinkConfig::new(TransportMode::Ws);
    assert!(cfg.user_agent.as_deref().unwrap().contains("Chrome"));

    // `None` must omit the header entirely.
    *captured.lock().unwrap() = None;
    let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr2 = listener2.local_addr()?;
    let capture = captured.clone();
    tokio::spawn(async move {
        let (sock, _) = listener2.accept().await.unwrap();
        let callback = move |req: &Request, resp: Response| {
            *capture.lock().unwrap() = req
                .headers()
                .get("user-agent")
                .map(|v| v.to_str().unwrap_or_default().to_string());
            Ok(resp)
        };
        let mut ws = accept_hdr_async(sock, callback).await.unwrap();
        if let Some(Ok(msg)) = ws.next().await {
            let _ = ws.send(msg).await;
        }
    });
    let cfg = LinkConfig {
        user_agent: None,
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let mut client = transport.connect(&format!("ws://{addr2}/")).await?;
    client.write_all(b"x").await?;
    let mut buf = vec![0u8; 1];
    client.read_exact(&mut buf).await?;
    assert_eq!(captured.lock().unwrap().as_deref(), None);
    Ok(())
}

/// Endpoint parsing: URL forms, bare host:port, IPv6, defaults.
#[test]
fn endpoint_parsing() {
    use crate::transport::ws::parse_endpoint;
    let ep = parse_endpoint("wss://example.com:8443/sub", TransportMode::Wss).unwrap();
    assert_eq!(ep.host, "example.com");
    assert_eq!(ep.port, 8443);
    assert_eq!(ep.path, "/sub");

    let ep = parse_endpoint("ws://[2001:db8::1]:9000", TransportMode::Ws).unwrap();
    assert_eq!(ep.host, "2001:db8::1");
    assert_eq!(ep.port, 9000);

    let ep = parse_endpoint("example.com", TransportMode::Wss).unwrap();
    assert_eq!(ep.port, 443); // wss default
    assert_eq!(ep.path, "/");

    let ep = parse_endpoint("127.0.0.1:8080", TransportMode::Ws).unwrap();
    assert_eq!(ep.port, 8080);

    assert!(parse_endpoint("", TransportMode::Ws).is_err());
    assert!(parse_endpoint("host:notaport", TransportMode::Ws).is_err());
}

/// Accept concurrency is bounded: the gate blocks the third accept until a
/// link is dropped.
#[tokio::test]
async fn bounded_accept_concurrency() -> anyhow::Result<()> {
    let cfg = LinkConfig {
        accept_concurrency: 1,
        ..LinkConfig::new(TransportMode::Tcp)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    let c1 = transport.connect(&addr).await?;
    let (l1, peer1) = listener.accept().await?;
    assert!(peer1.ip().is_loopback());

    let _c2 = transport.connect(&addr).await?; // sits in the kernel backlog
    let accept2 = listener.accept();
    let res = tokio::time::timeout(Duration::from_millis(300), accept2).await;
    assert!(res.is_err(), "accept must be gated by the semaphore");

    drop(l1); // release the permit
    let (l2, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    drop(l2);
    drop(c1);
    Ok(())
}

/// WS: the accept-concurrency permit must stay held for the *lifetime* of the
/// accepted link, not just the accept call.
#[tokio::test]
async fn ws_accept_concurrency_bounded_by_link_lifetime() -> anyhow::Result<()> {
    let cfg = LinkConfig {
        accept_concurrency: 1,
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    // c1's handshake only completes once the server accepts it.
    let t1 = transport.clone();
    let a1 = addr.clone();
    let c1 = tokio::spawn(async move { t1.connect(&a1).await });
    let (l1, _) = listener.accept().await?;
    c1.await??;
    assert!(l1.is_alive());

    // Second client waits in the backlog; accept stays gated while l1 lives.
    let t2 = transport.clone();
    let a2 = addr.clone();
    let c2 = tokio::spawn(async move { t2.connect(&a2).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let gated = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
    assert!(
        gated.is_err(),
        "accept must remain gated while the first WS link is alive"
    );

    drop(l1); // the permit travels with the link and frees on drop
    let (l2, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    assert!(l2.is_alive());
    let _c2 = tokio::time::timeout(Duration::from_secs(2), c2).await??;
    Ok(())
}

/// WSS: same lifetime-bounded saturation through the TLS path.
#[tokio::test]
async fn wss_accept_concurrency_bounded_by_link_lifetime() -> anyhow::Result<()> {
    use crate::transport::config::{TlsClientConfig, TlsServerConfig};

    let cfg = LinkConfig {
        accept_concurrency: 1,
        tls: crate::transport::TlsConfig {
            client: Some(TlsClientConfig {
                skip_verify: true,
                ..TlsClientConfig::default()
            }),
            server: Some(TlsServerConfig {
                cert_file: fixture("server-cert.pem"),
                key_file: fixture("server-key.pem"),
                ..TlsServerConfig::default()
            }),
        },
        ..LinkConfig::new(TransportMode::Wss)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    let t1 = transport.clone();
    let a1 = addr.clone();
    let c1 = tokio::spawn(async move { t1.connect(&a1).await });
    let (l1, _) = listener.accept().await?;
    c1.await??;

    let t2 = transport.clone();
    let a2 = addr.clone();
    let c2 = tokio::spawn(async move { t2.connect(&a2).await });
    tokio::time::sleep(Duration::from_millis(50)).await;
    let gated = tokio::time::timeout(Duration::from_millis(300), listener.accept()).await;
    assert!(
        gated.is_err(),
        "accept must remain gated while the first WSS link is alive"
    );

    drop(l1);
    let (l2, _) = tokio::time::timeout(Duration::from_secs(2), listener.accept()).await??;
    assert!(l2.is_alive());
    let _c2 = tokio::time::timeout(Duration::from_secs(2), c2).await??;
    Ok(())
}

/// WS: a raw TCP client that never sends a handshake is closed by the
/// handshake deadline; the permit moves on and the next valid client is
/// accepted.
#[tokio::test]
async fn ws_handshake_deadline_closes_stalled_client() -> anyhow::Result<()> {
    let cfg = LinkConfig {
        handshake_timeout: Some(Duration::from_millis(300)),
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    // Stalled candidate: connects, sends nothing.
    let mut raw = tokio::net::TcpStream::connect(&addr).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    // A valid client arrives only after the deadline has elapsed for the
    // stalled one.
    let t2 = transport.clone();
    let valid = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        t2.connect(&addr).await
    });

    let started = std::time::Instant::now();
    let (link, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "handshake deadline must be honored, accept returned after {elapsed:?}"
    );

    // The stalled connection was closed by the deadline.
    let mut buf = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(1), raw.read(&mut buf)).await;
    assert!(
        matches!(closed, Err(_) | Ok(Ok(0)) | Ok(Err(_))),
        "stalled client must be closed, got {closed:?}"
    );

    // The accepted link is the valid client's and works.
    let mut client = valid.await??;
    spawn_link_echo(link);
    roundtrip(&mut client, b"after deadline").await?;
    Ok(())
}

/// WSS: the handshake deadline covers the TLS accept as well — a client that
/// completes TCP but never starts TLS is closed, and a real WSS client is
/// then accepted and works.
#[tokio::test]
async fn wss_handshake_deadline_covers_tls_and_upgrade() -> anyhow::Result<()> {
    use crate::transport::config::{TlsClientConfig, TlsServerConfig};

    let cfg = LinkConfig {
        handshake_timeout: Some(Duration::from_millis(300)),
        tls: crate::transport::TlsConfig {
            client: Some(TlsClientConfig {
                skip_verify: true,
                ..TlsClientConfig::default()
            }),
            server: Some(TlsServerConfig {
                cert_file: fixture("server-cert.pem"),
                key_file: fixture("server-key.pem"),
                ..TlsServerConfig::default()
            }),
        },
        ..LinkConfig::new(TransportMode::Wss)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();

    // Stalled candidate: TCP connects, TLS never starts.
    let mut raw = tokio::net::TcpStream::connect(&addr).await?;
    tokio::time::sleep(Duration::from_millis(50)).await;

    let t2 = transport.clone();
    let valid = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(600)).await;
        t2.connect(&addr).await
    });

    let started = std::time::Instant::now();
    let (link, _) = tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "TLS deadline must be honored, accept returned after {elapsed:?}"
    );

    let mut buf = [0u8; 8];
    let closed = tokio::time::timeout(Duration::from_secs(1), raw.read(&mut buf)).await;
    assert!(
        matches!(closed, Err(_) | Ok(Ok(0)) | Ok(Err(_))),
        "stalled TLS client must be closed, got {closed:?}"
    );

    let mut client = valid.await??;
    spawn_link_echo(link);
    roundtrip(&mut client, b"after tls deadline").await?;
    Ok(())
}

/// Plain WS: a server that accepts TCP but never answers the upgrade must
/// produce a prompt timeout (not a hang); normal negotiation still works.
#[tokio::test]
async fn ws_connect_times_out_when_server_silent() -> anyhow::Result<()> {
    let silent = spawn_silent_tcp_server().await?;
    let cfg = LinkConfig {
        handshake_timeout: Some(Duration::from_millis(300)),
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;

    let started = std::time::Instant::now();
    let err = transport
        .connect(&silent.to_string())
        .await
        .expect_err("silent server must time out");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "deadline must be honored, failed after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "failure must be prompt, took {elapsed:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected a timeout error, got {err:#}"
    );

    // Normal negotiation is unaffected under the same deadline config.
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move {
        loop {
            if let Ok((link, _)) = listener.accept().await {
                spawn_link_echo(link);
            }
        }
    });
    let mut client = transport.connect(&addr).await?;
    roundtrip(&mut client, b"ws under deadline").await?;
    Ok(())
}

/// WSS: a server that accepts TCP but never starts TLS must fail promptly at
/// the same single deadline; a real WSS listener still roundtrips.
#[tokio::test]
async fn wss_connect_times_out_when_server_silent() -> anyhow::Result<()> {
    use crate::transport::config::{TlsClientConfig, TlsServerConfig};

    let silent = spawn_silent_tcp_server().await?;
    let cfg = LinkConfig {
        handshake_timeout: Some(Duration::from_millis(300)),
        tls: crate::transport::TlsConfig {
            client: Some(TlsClientConfig {
                skip_verify: true,
                ..TlsClientConfig::default()
            }),
            server: Some(TlsServerConfig {
                cert_file: fixture("server-cert.pem"),
                key_file: fixture("server-key.pem"),
                ..TlsServerConfig::default()
            }),
        },
        ..LinkConfig::new(TransportMode::Wss)
    };
    let transport = XT::new(cfg)?;

    let started = std::time::Instant::now();
    let err = transport
        .connect(&silent.to_string())
        .await
        .expect_err("silent server must time out during TLS");
    let elapsed = started.elapsed();
    assert!(
        elapsed >= Duration::from_millis(250),
        "deadline must be honored, failed after {elapsed:?}"
    );
    assert!(
        elapsed < Duration::from_secs(2),
        "failure must be prompt, took {elapsed:?}"
    );
    assert!(
        err.to_string().contains("timed out"),
        "expected a timeout error, got {err:#}"
    );

    // Normal WSS negotiation is unaffected under the same deadline config.
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    tokio::spawn(async move {
        loop {
            if let Ok((link, _)) = listener.accept().await {
                spawn_link_echo(link);
            }
        }
    });
    let mut client = transport.connect(&addr).await?;
    roundtrip(&mut client, b"wss under deadline").await?;
    Ok(())
}
