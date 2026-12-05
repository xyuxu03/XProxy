//! Shared test fixtures: embedded PEM material written to a temp dir, echo
//! servers and roundtrip helpers.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::OnceLock;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

use crate::transport::{Link, Listener};

pub const CA_CERT: &str = include_str!("../testdata/ca-cert.pem");
pub const CA_KEY: &str = include_str!("../testdata/ca-key.pem");
pub const SERVER_CERT: &str = include_str!("../testdata/server-cert.pem");
pub const SERVER_KEY: &str = include_str!("../testdata/server-key.pem");
pub const CLIENT_CERT: &str = include_str!("../testdata/client-cert.pem");
pub const CLIENT_KEY: &str = include_str!("../testdata/client-key.pem");

struct Fixtures {
    dir: PathBuf,
}

static FIXTURES: OnceLock<Fixtures> = OnceLock::new();

mod decoy_proxy;
mod handshake;
mod proxy_dial;
mod supervisor;
mod ws_write;
mod wss_tls;

/// Write the embedded PEM material once per test process.
fn fixtures() -> &'static Fixtures {
    FIXTURES.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!(
            "xproxy-transport-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_millis()
        ));
        std::fs::create_dir_all(&dir).expect("create fixture dir");
        for (name, content) in [
            ("ca-cert.pem", CA_CERT),
            ("ca-key.pem", CA_KEY),
            ("server-cert.pem", SERVER_CERT),
            ("server-key.pem", SERVER_KEY),
            ("client-cert.pem", CLIENT_CERT),
            ("client-key.pem", CLIENT_KEY),
        ] {
            let path = dir.join(name);
            std::fs::write(&path, content)
                .unwrap_or_else(|e| panic!("write {}: {e}", path.display()));
        }
        Fixtures { dir }
    })
}

/// Path to a fixture file by name.
pub fn fixture(name: &str) -> PathBuf {
    fixtures().dir.join(name)
}

/// SHA-256 fingerprint (lowercase hex) of the embedded server certificate.
pub fn server_fingerprint() -> String {
    crate::transport::tls::pem_fingerprint(SERVER_CERT.as_bytes()).expect("fingerprint")
}

/// A plain TCP echo server: every accepted connection is copied back.
pub async fn spawn_echo_tcp() -> anyhow::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match sock.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if sock.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    Ok(addr)
}

/// A server that accepts TCP connections but then stays completely silent
/// (never sends a TLS ServerHello nor a 101 response).
async fn spawn_silent_tcp_server() -> anyhow::Result<std::net::SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let mut held = Vec::new(); // accept and hold, never respond
        loop {
            match listener.accept().await {
                Ok((sock, _)) => held.push(sock),
                Err(_) => return,
            }
        }
    });
    Ok(addr)
}

/// Echo everything received on `link` back to the peer until EOF.
pub fn spawn_link_echo(link: Link) {
    tokio::spawn(async move {
        let mut link = link;
        let mut buf = [0u8; 8192];
        loop {
            match link.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => {
                    if link.write_all(&buf[..n]).await.is_err() {
                        return;
                    }
                }
            }
        }
    });
}

/// Accept exactly one link from `listener` and echo on it.
pub async fn accept_and_echo(listener: &Listener) -> anyhow::Result<()> {
    let (link, _) = listener.accept().await?;
    spawn_link_echo(link);
    Ok(())
}

/// Write `payload` through `client`, expect it echoed back by a task
/// previously spawned via [`spawn_link_echo`]/[`accept_and_echo`].
pub async fn roundtrip(client: &mut Link, payload: &[u8]) -> anyhow::Result<()> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    client.write_all(payload).await?;
    let mut got = vec![0u8; payload.len()];
    client.read_exact(&mut got).await?;
    assert_eq!(got, payload, "roundtrip payload mismatch");
    Ok(())
}
