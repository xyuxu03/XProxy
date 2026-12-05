//! Reconnect supervisor integration: retry caps, backoff-driven reconnects,
//! and the Up/Down event surface for topology resync.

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

/// Retry caps: `max_attempts` consecutive failed dials end in `GaveUp`.
#[tokio::test]
async fn supervisor_gives_up_after_cap() -> anyhow::Result<()> {
    // A port with nothing listening: instant refusal on loopback.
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

/// Unbounded policy keeps retrying until the endpoint appears, then reports
/// `Up`; when the link dies it reports `Down` and reconnects again.
#[tokio::test]
async fn supervisor_reconnects_and_resurfaces_events() -> anyhow::Result<()> {
    // Reserve a port, then free it so the first dials are refused.
    let holder = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = holder.local_addr()?.to_string();
    drop(holder);

    let transport = Arc::new(XT::new(LinkConfig::new(TransportMode::Tcp))?);
    let supervisor = Supervisor::new(transport, addr.clone(), fast_policy(None));
    let mut handle = supervisor.spawn();

    // First dial fails; then we start the real listener.
    let first = handle.events.recv().await;
    assert!(matches!(
        first,
        Some(LinkEvent::Retrying { attempt: 1, .. })
    ));

    let listener = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind(&addr)
        .await?;
    let server = tokio::spawn(async move {
        let mut held = Vec::new(); // keep every accepted link open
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

    // Kill the link from the client side → Down event → reconnect → Up again.
    let mut alive = client_link.alive_rx();
    drop(client_link);
    let down = handle.events.recv().await;
    assert!(matches!(down, Some(LinkEvent::Down { .. })));
    let _ = alive.changed().await; // liveness flip surfaced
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

/// The events channel closing marks supervisor termination (consumer contract
/// for the topology layer).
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

/// cap=1: an initial Up whose link is then dropped must NOT immediately
/// produce GaveUp — the supervisor must actually attempt one reconnect dial,
/// and only when *that dial fails* does it give up (with attempts == 1).
#[tokio::test]
async fn down_then_failed_reconnect_counts_toward_cap() -> anyhow::Result<()> {
    // A listener that accepts exactly one connection, then frees the port.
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
        drop(_accepted); // the supervisor's client link stays Up regardless
        let _ = done_tx.send(());
        // listener dropped here: the port refuses further dials
    });

    // Count actual dials so the test can prove the reconnect was attempted.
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

    // 1) Initial dial succeeds.
    assert!(
        matches!(handle.events.recv().await, Some(LinkEvent::Up(_))),
        "expected initial Up"
    );
    // Wait until the server task has freed the port.
    tokio::time::timeout(Duration::from_secs(2), done_rx)
        .await
        .expect("server task must finish")?;

    // 2) Consumer drops the link → Down.
    assert!(
        matches!(handle.events.recv().await, Some(LinkEvent::Down { .. })),
        "expected Down after dropping the link"
    );

    // 3) The reconnect dial is actually attempted and fails → GaveUp{1}.
    //    No other event may appear: cap=1 is hit by the first failed dial,
    //    so a stray event fails the test immediately. The 10s budget only
    //    tolerates CI load and platform-specific refused-dial latency —
    //    every failure path reports the actual event / dial count.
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
    // The reconnect dial was really attempted (initial + reconnect = 2), not
    // skipped by counting the link loss as a failure.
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

/// Up -> Down -> successful reconnect must emit a second Up (the link loss
/// consumed no attempt), not GaveUp — even with a tight cap.
#[tokio::test]
async fn down_then_successful_reconnect_emits_second_up() -> anyhow::Result<()> {
    // First listener accepts one connection, then frees the port.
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

    // Re-bind the same port before the reconnect: the next dial will succeed.
    let listener2 = XT::new(LinkConfig::new(TransportMode::Tcp))?
        .bind(&addr)
        .await?;
    let server2 = tokio::spawn(async move {
        // Accept (or just hold the listener); the dial only needs the port open.
        let _ = listener2.accept().await;
    });

    // Drop the client link: Down, then a *successful* reconnect → second Up.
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

    // Shutdown semantics unchanged: signalling stops the supervisor and the
    // channel closes without further events.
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
