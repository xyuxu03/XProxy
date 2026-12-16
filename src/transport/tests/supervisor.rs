use std::sync::Arc;
use std::time::Duration;

use crate::transport::config::{LinkConfig, RetryPolicy, TransportMode};
use crate::transport::{LinkEvent, Supervisor};
use crate::transport::{Transport, XT};

fn fast_policy(max_attempts: Option<u32>) -> RetryPolicy {
    RetryPolicy {
        initial: Duration::from_millis(20),
        max: Duration::from_millis(60),
        factor: 2.0,
        jitter: 0.0,
        max_attempts,
    }
}

#[tokio::test]
async fn supervisor_gives_up_after_cap() -> anyhow::Result<()> {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?.to_string();
    drop(dead);

    let transport = Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?);
    let supervisor = Supervisor::new(transport, dead_addr, fast_policy(Some(3)));
    let mut handle = supervisor.spawn();

    let mut retries = Vec::new();
    while let Some(event) = handle.events.recv().await {
        match event {
            LinkEvent::Retrying { attempt, after, .. } => retries.push((attempt, after)),
            LinkEvent::GaveUp { attempts, .. } => {
                assert_eq!(attempts, 3);
                break;
            }
            other => panic!("unexpected event {other:?}"),
        }
    }
    assert_eq!(retries.len(), 2, "retries before the final failed dial");
    assert_eq!(retries[0].0, 1);
    assert_eq!(retries[1].0, 2);
    assert_eq!(retries[0].1, Duration::from_millis(20));
    assert_eq!(retries[1].1, Duration::from_millis(40));
    assert!(!handle.is_running());
    Ok(())
}

#[tokio::test]
async fn supervisor_reconnects_and_resurfaces_events() -> anyhow::Result<()> {
    let holder = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = holder.local_addr()?.to_string();
    drop(holder);

    let transport = Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?);
    let supervisor = Supervisor::new(transport, addr.clone(), fast_policy(None));
    let mut handle = supervisor.spawn();

    let first = handle.events.recv().await;
    assert!(matches!(
        first,
        Some(LinkEvent::Retrying { attempt: 1, .. })
    ));

    let listener = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind(&addr)
        .await?;
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            match listener.accept().await {
                Ok((link, _)) => held.push(link),
                Err(_) => return,
            }
        }
    });

    let client_link = match handle.events.recv().await {
        Some(LinkEvent::Up(link)) => link,
        other => panic!("expected Up, got {other:?}"),
    };
    assert!(client_link.is_alive());

    let mut alive = client_link.alive_rx();
    drop(client_link);
    let down = handle.events.recv().await;
    assert!(matches!(down, Some(LinkEvent::Down { .. })));
    let _ = alive.changed().await;
    let _ = alive;

    match handle.events.recv().await {
        Some(LinkEvent::Up(link)) => {
            assert!(link.is_alive());
            drop(link);
        }
        other => panic!("expected second Up, got {other:?}"),
    }

    handle.shutdown_and_wait().await;
    server.abort();
    Ok(())
}

#[tokio::test]
async fn supervisor_channel_closes_on_give_up() -> anyhow::Result<()> {
    let dead = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let dead_addr = dead.local_addr()?.to_string();
    drop(dead);

    let transport = Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?);
    let supervisor = Supervisor::new(transport, dead_addr, fast_policy(Some(1)));
    let mut handle = supervisor.spawn();

    let mut saw_gave_up = false;
    while let Some(event) = handle.events.recv().await {
        if matches!(event, LinkEvent::GaveUp { .. }) {
            saw_gave_up = true;
        }
    }
    assert!(saw_gave_up, "GaveUp must be delivered before close");
    assert!(!handle.is_running());
    Ok(())
}

#[tokio::test]
async fn down_then_failed_reconnect_counts_toward_cap() -> anyhow::Result<()> {
    let listener = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind("127.0.0.1:0")
        .await?;
    let addr = listener.local_addr()?.to_string();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server = tokio::spawn(async move {
        let _accepted = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        drop(_accepted);
        let _ = done_tx.send(());
    });

    struct CountingTransport {
        inner: Arc<XT>,
        dials: std::sync::atomic::AtomicU32,
    }
    #[async_trait::async_trait]
    impl crate::transport::Transport for CountingTransport {
        async fn bind(&self, addr: &str) -> anyhow::Result<crate::transport::Listener> {
            self.inner.bind(addr).await
        }
        async fn connect(&self, addr: &str) -> anyhow::Result<crate::transport::Link> {
            self.dials.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.inner.connect(addr).await
        }
    }
    let counting = Arc::new(CountingTransport {
        inner: Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?),
        dials: std::sync::atomic::AtomicU32::new(0),
    });
    let counter = Arc::clone(&counting);
    let supervisor = Supervisor::new(counting, addr.clone(), fast_policy(Some(1)));
    let mut handle = supervisor.spawn();

    assert!(
        matches!(handle.events.recv().await, Some(LinkEvent::Up(_))),
        "expected initial Up"
    );
    tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("server task must finish")?;

    assert!(
        matches!(handle.events.recv().await, Some(LinkEvent::Down { .. })),
        "expected Down after dropping the link"
    );

    let dials = || counter.dials.load(std::sync::atomic::Ordering::SeqCst);
    let attempts = match tokio::time::timeout(Duration::from_secs(10), handle.events.recv()).await {
        Ok(Some(LinkEvent::GaveUp { attempts, .. })) => attempts,
        Ok(Some(other)) => panic!(
            "expected GaveUp after the failed reconnect dial, got {other:?} (dials so far: {})",
            dials()
        ),
        Ok(None) => panic!(
            "events channel closed before GaveUp (dials so far: {})",
            dials()
        ),
        Err(_) => panic!("GaveUp not seen within 10s (dials so far: {})", dials()),
    };
    assert_eq!(attempts, 1);
    assert_eq!(
        counter.dials.load(std::sync::atomic::Ordering::SeqCst),
        2,
        "the failed reconnect must be an actual dial attempt"
    );
    assert!(
        handle.events.recv().await.is_none(),
        "channel must close after GaveUp"
    );
    assert!(!handle.is_running());
    server.abort();
    Ok(())
}

#[tokio::test]
async fn down_then_successful_reconnect_emits_second_up() -> anyhow::Result<()> {
    let listener1 = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind("127.0.0.1:0")
        .await?;
    let addr = listener1.local_addr()?.to_string();
    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let server1 = tokio::spawn(async move {
        let _accepted = match listener1.accept().await {
            Ok(accepted) => accepted,
            Err(_) => return,
        };
        drop(_accepted);
        let _ = done_tx.send(());
    });

    let transport = Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?);
    let supervisor = Supervisor::new(transport, addr.clone(), fast_policy(Some(1)));
    let mut handle = supervisor.spawn();

    assert!(matches!(handle.events.recv().await, Some(LinkEvent::Up(_))));
    tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("server task must finish")?;

    let listener2 = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind(&addr)
        .await?;
    let server2 = tokio::spawn(async move {
        let _ = listener2.accept().await;
    });

    assert!(matches!(
        handle.events.recv().await,
        Some(LinkEvent::Down { .. })
    ));
    let second = tokio::time::timeout(Duration::from_secs(2), handle.events.recv())
        .await
        .expect("second Up must arrive promptly")
        .ok_or_else(|| anyhow::anyhow!("events channel closed before second Up"))?;
    assert!(
        matches!(second, LinkEvent::Up(_)),
        "successful reconnect must emit Up even with cap=1, got {second:?}"
    );

    handle.shutdown();
    let drained = tokio::time::timeout(Duration::from_secs(2), handle.events.recv()).await;
    assert!(
        matches!(drained, Ok(None) | Err(_)),
        "no further events after shutdown, got {drained:?}"
    );
    server1.abort();
    server2.abort();
    Ok(())
}
