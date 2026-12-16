use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use futures_util::StreamExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio_tungstenite::tungstenite::client::IntoClientRequest as _;
use tokio_tungstenite::tungstenite::Message;

use crate::transport::config::PaddingConfig;
use crate::transport::ws::WsIo;

struct GatedIo {
    io: tokio::io::DuplexStream,
    gate: Arc<AtomicBool>,
}

impl AsyncRead for GatedIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        std::pin::pin!(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for GatedIo {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        std::pin::pin!(&mut self.io).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        if !self.gate.load(Ordering::SeqCst) {
            return Poll::Pending;
        }
        std::pin::pin!(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        std::pin::pin!(&mut self.io).poll_shutdown(cx)
    }
}

async fn collect_server(half: tokio::io::DuplexStream) -> anyhow::Result<Vec<Vec<u8>>> {
    let mut ws = tokio_tungstenite::accept_async(half).await?;
    let mut seen = Vec::new();
    loop {
        match tokio::time::timeout(Duration::from_millis(200), ws.next()).await {
            Err(_) => break,
            Ok(None) => break,
            Ok(Some(Err(_))) => break,
            Ok(Some(Ok(Message::Binary(data)))) => seen.push(data.to_vec()),
            Ok(Some(Ok(_))) => continue,
        }
    }
    Ok(seen)
}

async fn gated_wsio(
    client_half: tokio::io::DuplexStream,
    gate: Arc<AtomicBool>,
) -> anyhow::Result<WsIo> {
    let request = "ws://127.0.0.1/duplex".into_client_request()?;
    let io = Box::new(GatedIo {
        io: client_half,
        gate,
    }) as Box<dyn crate::transport::AsyncReadWrite>;
    let (ws, _resp) = tokio_tungstenite::client_async(request, io).await?;
    Ok(WsIo::new(ws, PaddingConfig::default(), usize::MAX))
}

fn poll_write_once(
    wsio: Pin<&mut WsIo>,
    cx: &mut Context<'_>,
    buf: &'static [u8],
) -> Poll<std::io::Result<usize>> {
    wsio.poll_write(cx, buf)
}

#[tokio::test]
async fn flush_pending_then_retry_emits_exactly_once() -> anyhow::Result<()> {
    let gate = Arc::new(AtomicBool::new(true));
    let (client_half, server_half) = tokio::io::duplex(4096);
    let server = tokio::spawn(collect_server(server_half));

    let mut owned = gated_wsio(client_half, gate.clone()).await?;
    let mut wsio = Pin::new(&mut owned);

    gate.store(false, Ordering::SeqCst);

    let mut cx = Context::from_waker(Waker::noop());

    let first = poll_write_once(wsio.as_mut(), &mut cx, b"payload-one");
    assert!(
        matches!(first, Poll::Pending),
        "expected Pending under gated flush, got {first:?}"
    );

    let retry = poll_write_once(wsio.as_mut(), &mut cx, b"payload-one");
    assert!(matches!(retry, Poll::Pending), "got {retry:?}");

    let other = poll_write_once(
        wsio.as_mut(),
        &mut cx,
        b"an-entirely-different-and-longer-payload",
    );
    assert!(matches!(other, Poll::Pending), "got {other:?}");

    gate.store(true, Ordering::SeqCst);
    let mut completed = None;
    for _ in 0..1000 {
        if let Poll::Ready(res) = poll_write_once(wsio.as_mut(), &mut cx, b"payload-one") {
            completed = Some(res?);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        completed,
        Some(b"payload-one".len()),
        "completion must report the originally queued buffer"
    );

    let mut second = None;
    for _ in 0..1000 {
        if let Poll::Ready(res) = poll_write_once(wsio.as_mut(), &mut cx, b"second") {
            second = Some(res?);
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(second, Some(b"second".len()));

    tokio::io::AsyncWriteExt::shutdown(&mut owned).await?;
    let seen = server.await??;
    assert_eq!(
        seen,
        vec![b"payload-one".to_vec(), b"second".to_vec()],
        "peer must see each payload exactly once, in order"
    );
    Ok(())
}

#[tokio::test]
async fn write_timeout_does_not_duplicate() -> anyhow::Result<()> {
    let gate = Arc::new(AtomicBool::new(true));
    let (client_half, server_half) = tokio::io::duplex(4096);
    let server = tokio::spawn(collect_server(server_half));

    let wsio = gated_wsio(client_half, gate.clone()).await?;
    let mut link = crate::transport::Link::from_ws(wsio, None, Some(Duration::from_millis(80)));

    gate.store(false, Ordering::SeqCst);
    let err = tokio::time::timeout(
        Duration::from_secs(2),
        tokio::io::AsyncWriteExt::write_all(&mut link, b"payload-one"),
    )
    .await
    .expect("write must fail via the timeout, not hang forever")
    .expect_err("gated flush must time out");
    assert_eq!(err.kind(), std::io::ErrorKind::TimedOut);
    assert!(!link.is_alive(), "timed-out link must be marked dead");

    let again = tokio::io::AsyncWriteExt::write_all(&mut link, b"payload-one").await;
    assert_eq!(again.unwrap_err().kind(), std::io::ErrorKind::BrokenPipe);

    gate.store(true, Ordering::SeqCst);
    drop(link);
    let seen = server.await??;
    assert!(
        seen.len() <= 1,
        "peer must never observe a duplicate after a write timeout, got {seen:?}"
    );
    if let Some(first) = seen.first() {
        assert_eq!(first, b"payload-one");
    }
    Ok(())
}
