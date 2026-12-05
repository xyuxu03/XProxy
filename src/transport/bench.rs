//! Raw link throughput benchmarks (ignored by default).
//!
//! Run with:
//! ```text
//! cargo test --release --lib transport::bench -- --ignored --nocapture
//! ```
//!
//! Each bench drives `payload_mib` through a loopback link and back
//! (echo server) and prints MiB/s.

use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::transport::config::{LinkConfig, TlsClientConfig, TlsServerConfig, TransportMode};
use crate::transport::tests::{fixture, spawn_link_echo};
use crate::transport::{Transport, XT};
use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

const PAYLOAD_MIB: usize = 16;
const CHUNK: usize = 64 * 1024;

fn bench_cfg(mode: TransportMode) -> LinkConfig {
    let mut cfg = LinkConfig::new(mode);
    // Realistic socket hygiene; keep buffers big so we measure the link,
    // not the allocator.
    cfg.keepalive = Some(Duration::from_secs(30));
    cfg
}

async fn run_throughput(mode: TransportMode) -> anyhow::Result<f64> {
    let mut cfg = bench_cfg(mode);
    if mode.is_tls() {
        cfg.tls.server = Some(TlsServerConfig {
            cert_file: fixture("server-cert.pem"),
            key_file: fixture("server-key.pem"),
            ..Default::default()
        });
        cfg.tls.client = Some(TlsClientConfig {
            skip_verify: true,
            ..Default::default()
        });
    }
    let transport = XT::new(cfg)?;
    let listener = transport.bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?.to_string();
    let acceptor = tokio::spawn(async move {
        loop {
            match listener.accept().await {
                Ok((link, _)) => spawn_link_echo(link),
                Err(_) => return,
            }
        }
    });

    let mut link = transport.connect(&addr).await?;
    let payload = Arc::new(vec![0xABu8; CHUNK]);
    let mut total = 0usize;
    let deadline = Instant::now() + Duration::from_secs(60);

    let start = Instant::now();
    while total < PAYLOAD_MIB * 1024 * 1024 {
        link.write_all(&payload[..]).await?;
        let mut echoed = vec![0u8; CHUNK];
        link.read_exact(&mut echoed).await?;
        total += CHUNK;
        if Instant::now() > deadline {
            anyhow::bail!("bench deadline exceeded");
        }
    }
    let elapsed = start.elapsed();
    acceptor.abort();
    Ok(total as f64 / 1024.0 / 1024.0 / elapsed.as_secs_f64())
}

macro_rules! bench {
    ($name:ident, $mode:expr) => {
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        #[ignore = "throughput benchmark; run with --ignored"]
        async fn $name() -> anyhow::Result<()> {
            let mibs = run_throughput($mode).await?;
            println!("{:>8} throughput: {mibs:8.1} MiB/s", stringify!($name));
            Ok(())
        }
    };
}

bench!(bench_tcp_throughput, TransportMode::Tcp);
bench!(bench_ws_throughput, TransportMode::Ws);
bench!(bench_wss_throughput, TransportMode::Wss);
