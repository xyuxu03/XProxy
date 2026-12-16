use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::core::{CancelGuard, SessId};

pub(crate) const PUMP_BUF_SIZE: usize = 64 * 1024;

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
