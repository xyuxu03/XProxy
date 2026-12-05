//! WSS loopback with the embedded self-signed certificate: CA verification,
//! skip-verify, fingerprint pinning, SNI override, mTLS and the decoy HTTP
//! backend.

use std::time::Duration;

use super::*;
use crate::transport::config::{TlsClientConfig, TlsServerConfig};
use crate::transport::{LinkConfig, Transport, TransportMode, XT};

fn server_tls() -> TlsServerConfig {
    TlsServerConfig {
        cert_file: fixture("server-cert.pem"),
        key_file: fixture("server-key.pem"),
        client_ca_file: None,
        client_cert_optional: false,
    }
}

async fn spawn_wss_echo() -> anyhow::Result<std::net::SocketAddr> {
    spawn_wss_echo_with(server_tls()).await
}

async fn spawn_wss_echo_with(server: TlsServerConfig) -> anyhow::Result<std::net::SocketAddr> {
    let cfg = LinkConfig {
        tls: crate::transport::TlsConfig {
            client: None,
            server: Some(server),
        },
        ..LinkConfig::new(TransportMode::Wss)
    };
    let listener = XT::new(cfg)?.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((link, _)) => spawn_link_echo(link),
                Err(_) => return,
            }
        }
    });
    Ok(addr)
}

fn wss_client(tls: TlsClientConfig) -> anyhow::Result<XT> {
    let cfg = LinkConfig {
        tls: crate::transport::TlsConfig {
            client: Some(tls),
            server: None,
        },
        ..LinkConfig::new(TransportMode::Wss)
    };
    XT::new(cfg)
}

#[tokio::test]
async fn wss_roundtrip_skip_verify() -> anyhow::Result<()> {
    let addr = spawn_wss_echo().await?;
    let client = wss_client(TlsClientConfig {
        skip_verify: true,
        ..TlsClientConfig::default()
    })?;
    let mut link = client.connect(&format!("wss://{addr}/secure")).await?;
    assert_eq!(link.framing(), crate::transport::LinkFraming::Message);
    roundtrip(&mut link, b"hello over wss").await?;
    Ok(())
}

/// Custom CA verification: the embedded CA validates the self-signed server.
#[tokio::test]
async fn wss_ca_verification() -> anyhow::Result<()> {
    let addr = spawn_wss_echo().await?;

    // Trusted via the CA bundle.
    let client = wss_client(TlsClientConfig {
        ca_files: vec![fixture("ca-cert.pem")],
        only_custom_ca: true,
        ..TlsClientConfig::default()
    })?;
    let mut link = client.connect(&addr.to_string()).await?;
    roundtrip(&mut link, b"ca ok").await?;

    // Without any trust anchor (public roots only) the self-signed server
    // must be rejected.
    let client = wss_client(TlsClientConfig::default())?;
    let err = client.connect(&addr.to_string()).await;
    assert!(err.is_err(), "untrusted self-signed cert must fail");
    Ok(())
}

/// SHA-256 certificate fingerprint pinning: matching pin works, wrong pin
/// fails.
#[tokio::test]
async fn wss_fingerprint_pinning() -> anyhow::Result<()> {
    let addr = spawn_wss_echo().await?;
    let good = server_fingerprint();

    let client = wss_client(TlsClientConfig {
        fingerprint: Some(good.clone()),
        ..TlsClientConfig::default()
    })?;
    let mut link = client.connect(&addr.to_string()).await?;
    roundtrip(&mut link, b"pinned").await?;

    let bad = "00".repeat(32);
    let client = wss_client(TlsClientConfig {
        fingerprint: Some(bad),
        ..TlsClientConfig::default()
    })?;
    assert!(
        client.connect(&addr.to_string()).await.is_err(),
        "wrong fingerprint must fail"
    );

    // Malformed fingerprints are rejected up front.
    let client = wss_client(TlsClientConfig {
        fingerprint: Some("zz".into()),
        ..TlsClientConfig::default()
    })?;
    assert!(client.connect(&addr.to_string()).await.is_err());
    Ok(())
}

/// SNI override: the verification name can differ from the dial address.
#[tokio::test]
async fn wss_sni_override() -> anyhow::Result<()> {
    let addr = spawn_wss_echo().await?;

    // Dial by IP, verify against "localhost" (in the SAN).
    let client = wss_client(TlsClientConfig {
        ca_files: vec![fixture("ca-cert.pem")],
        only_custom_ca: true,
        server_name: Some("localhost".into()),
        ..TlsClientConfig::default()
    })?;
    let mut link = client.connect(&addr.to_string()).await?;
    roundtrip(&mut link, b"sni ok").await?;

    // A name not in the SAN must fail.
    let client = wss_client(TlsClientConfig {
        ca_files: vec![fixture("ca-cert.pem")],
        only_custom_ca: true,
        server_name: Some("wrong.example.org".into()),
        ..TlsClientConfig::default()
    })?;
    assert!(client.connect(&addr.to_string()).await.is_err());
    Ok(())
}

/// mTLS: the server requires a client certificate signed by its CA.
#[tokio::test]
async fn wss_mtls() -> anyhow::Result<()> {
    let server = TlsServerConfig {
        client_ca_file: Some(fixture("ca-cert.pem")),
        ..server_tls()
    };
    let addr = spawn_wss_echo_with(server).await?;

    // With a client certificate the handshake succeeds.
    let client = wss_client(TlsClientConfig {
        skip_verify: true,
        client_cert: Some(fixture("client-cert.pem")),
        client_key: Some(fixture("client-key.pem")),
        ..TlsClientConfig::default()
    })?;
    let mut link = client.connect(&addr.to_string()).await?;
    roundtrip(&mut link, b"mtls ok").await?;

    // Without one the server rejects the handshake.
    let client = wss_client(TlsClientConfig {
        skip_verify: true,
        ..TlsClientConfig::default()
    })?;
    assert!(client.connect(&addr.to_string()).await.is_err());
    Ok(())
}

/// Non-Upgrade requests on a WS listener get the decoy HTTP page; real
/// WebSocket clients are unaffected. No version/health fingerprint leaks.
#[tokio::test]
async fn decoy_http_backend() -> anyhow::Result<()> {
    let transport = XT::new(LinkConfig::new(TransportMode::Ws))?;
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

    // Plain HTTP GET (not an upgrade) → generic 200 page.
    let mut raw = tokio::net::TcpStream::connect(addr).await?;
    raw.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
    let mut buf = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let mut chunk = [0u8; 1024];
        match tokio::time::timeout_at(deadline, raw.read(&mut chunk)).await {
            Ok(Ok(0)) | Err(_) | Ok(Err(_)) => break,
            Ok(Ok(n)) => buf.extend_from_slice(&chunk[..n]),
        }
    }
    let text = String::from_utf8_lossy(&buf);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "got: {text:?}");
    assert!(text.contains("Content-Type: text/html"));
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("xproxy"), "version fingerprint leaked");
    assert!(!lower.contains("health"), "health endpoint leaked");

    // Meanwhile a real WS client still completes the handshake.
    let mut client = transport.connect(&format!("ws://{addr}/ws")).await?;
    roundtrip(&mut client, b"still websocket").await?;
    Ok(())
}

/// With the decoy disabled, plain HTTP requests are dropped without any
/// response at all.
#[tokio::test]
async fn decoy_can_be_disabled() -> anyhow::Result<()> {
    let cfg = LinkConfig {
        decoy: crate::transport::DecoyConfig {
            enabled: false,
            ..Default::default()
        },
        ..LinkConfig::new(TransportMode::Ws)
    };
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let _ = listener.accept().await; // classify + drop decoys
        }
    });

    let mut raw = tokio::net::TcpStream::connect(addr).await?;
    raw.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n").await?;
    let mut chunk = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_secs(2), raw.read(&mut chunk)).await;
    // Connection closes with no HTTP response.
    assert!(matches!(read, Ok(Ok(0)) | Err(_)), "got {read:?}");
    Ok(())
}
