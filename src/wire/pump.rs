//! Neutral data-pump helpers shared by the hub and edge runtimes.
//!
//! Kept here (wire) so neither runtime depends on the other; both pump a
//! plain TCP connection against an incoming yamux data stream with cancel
//! wiring into the supervised session table.

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::core::{CancelGuard, SessId};

/// Data-pump copy buffer, shared by every pump direction. 64 KiB reduces
/// per-syscall overhead on loopback links with bounded per-session memory
/// (8 KiB measurably throttled the single-hop data path).
pub(crate) const PUMP_BUF_SIZE: usize = 64 * 1024;

/// One-direction copy with an explicit buffer. EOF simply ends the
/// direction: shutdown/FIN decisions stay with the caller so each pump keeps
/// its exact previous half-close semantics (this is `tokio::io::copy` with a
/// configurable buffer).
pub(crate) async fn copy_sized<R, W>(
    reader: &mut R,
    writer: &mut W,
    buf: &mut [u8],
) -> std::io::Result<u64>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut total = 0u64;
    loop {
        let n = reader.read(buf).await?;
        if n == 0 {
            return Ok(total);
        }
        writer.write_all(&buf[..n]).await?;
        total += n as u64;
    }
}

/// Shared TCP ↔ yamux-stream pump with cancel + table cleanup.
pub(crate) async fn pump_tcp(
    sock: tokio::net::TcpStream,
    stream: yamux::Stream,
    guard: CancelGuard,
    table: crate::core::SessionTableHandle,
    sid: SessId,
) {
    let compat = stream.compat();
    let (mut sr, mut sw) = tokio::io::split(compat);
    let (mut tr, mut tw) = sock.into_split();
    // Propagate EOF as a FIN on the destination write half in *both*
    // directions. Dropping a write half is not enough: without an explicit
    // shutdown the peer keeps its read half open, both pumps block, and the
    // accepted socket plus the remote dial socket leak (the CI soak exposed
    // this as one leaked FD per SOCKS request).
    let up = async {
        let mut buf = vec![0u8; PUMP_BUF_SIZE];
        let res = copy_sized(&mut tr, &mut sw, &mut buf).await;
        let _ = sw.shutdown().await;
        res
    };
    let down = async {
        let mut buf = vec![0u8; PUMP_BUF_SIZE];
        let res = copy_sized(&mut sr, &mut tw, &mut buf).await;
        let _ = tw.shutdown().await;
        res
    };
    let mut g = guard;
    tokio::select! {
        _ = g.cancelled() => {},
        _ = async move { tokio::join!(up, down) } => {},
    }
    table.cancel(sid, "session closed").await.ok();
}
