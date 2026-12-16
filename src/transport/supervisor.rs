use std::sync::Arc;
use std::time::Duration;

use tokio::sync::{mpsc, watch};

use crate::transport::config::RetryPolicy;
use crate::transport::link::random_u32;
use crate::transport::Transport;

const EVENT_CAP: usize = 32;

#[derive(Debug)]
pub enum LinkEvent {
    Up(Link),
    Down {
        reason: String,
    },
    Retrying {
        attempt: u32,
        after: Duration,
        error: String,
    },
    GaveUp {
        attempts: u32,
        error: String,
    },
}

use crate::transport::Link;

pub struct Supervisor {
    transport: Arc<dyn Transport>,
    addr: String,
    policy: RetryPolicy,
}

impl Supervisor {
    pub fn new(
        transport: Arc<dyn Transport>,
        addr: impl Into<String>,
        policy: RetryPolicy,
    ) -> Self {
        Self {
            transport,
            addr: addr.into(),
            policy,
        }
    }

    pub fn spawn(self) -> SupervisorHandle {
        let (events_tx, events_rx) = mpsc::channel(EVENT_CAP);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let join = tokio::spawn(run_loop(
            self.transport,
            self.addr,
            self.policy,
            events_tx,
            shutdown_rx,
        ));
        SupervisorHandle {
            events: events_rx,
            shutdown: shutdown_tx,
            join,
        }
    }
}

pub struct SupervisorHandle {
    pub events: mpsc::Receiver<LinkEvent>,
    shutdown: watch::Sender<bool>,
    join: tokio::task::JoinHandle<()>,
}

impl SupervisorHandle {
    pub fn shutdown(&self) {
        let _ = self.shutdown.send(true);
    }

    pub async fn shutdown_and_wait(self) {
        let SupervisorHandle { shutdown, join, .. } = self;
        let _ = shutdown.send(true);
        let _ = join.await;
    }

    pub fn is_running(&self) -> bool {
        !self.join.is_finished()
    }
}

async fn run_loop(
    transport: Arc<dyn Transport>,
    addr: String,
    policy: RetryPolicy,
    events: mpsc::Sender<LinkEvent>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut attempt: u32 = 0;
    loop {
        if *shutdown.borrow() {
            return;
        }

        let connect = transport.connect(&addr);
        tokio::pin!(connect);
        let dial_result = tokio::select! {
            res = &mut connect => Some(res),
            _ = wait_shutdown(&mut shutdown) => None,
        };
        let Some(dial_result) = dial_result else {
            return;
        };

        match dial_result {
            Ok(link) => {
                attempt = 0;
                let alive_rx = link.alive_rx();
                if events.send(LinkEvent::Up(link)).await.is_err() {
                    return;
                }
                let reason = tokio::select! {
                    reason = wait_dead(alive_rx) => reason,
                    _ = wait_shutdown(&mut shutdown) => return,
                };
                if events.send(LinkEvent::Down { reason }).await.is_err() {
                    return;
                }
                if !sleep_backoff(&policy, 1, &mut shutdown, &events).await {
                    return;
                }
            }
            Err(error) => {
                let error = error.to_string();
                attempt += 1;
                if let Some(cap) = policy.max_attempts {
                    if attempt >= cap {
                        let _ = events
                            .send(LinkEvent::GaveUp {
                                attempts: attempt,
                                error,
                            })
                            .await;
                        return;
                    }
                }
                let after = backoff_of(&policy, attempt);
                if events
                    .send(LinkEvent::Retrying {
                        attempt,
                        after,
                        error,
                    })
                    .await
                    .is_err()
                {
                    return;
                }
                if !sleep_backoff(&policy, attempt, &mut shutdown, &events).await {
                    return;
                }
            }
        }
    }
}

async fn sleep_backoff(
    policy: &RetryPolicy,
    attempt: u32,
    shutdown: &mut watch::Receiver<bool>,
    _events: &mpsc::Sender<LinkEvent>,
) -> bool {
    let delay = backoff_of(policy, attempt);
    tokio::select! {
        _ = tokio::time::sleep(delay) => true,
        _ = wait_shutdown(shutdown) => false,
    }
}

fn backoff_of(policy: &RetryPolicy, attempt: u32) -> Duration {
    jittered(policy.base_delay(attempt), policy.jitter)
}

fn jittered(base: Duration, jitter: f64) -> Duration {
    if jitter <= f64::EPSILON {
        return base;
    }
    let unit = random_u32() as f64 / u32::MAX as f64;
    let factor = 1.0 + jitter * (2.0 * unit - 1.0);
    let secs = (base.as_secs_f64() * factor).max(0.001);
    Duration::from_secs_f64(secs)
}

async fn wait_shutdown(shutdown: &mut watch::Receiver<bool>) {
    loop {
        if *shutdown.borrow_and_update() {
            return;
        }
        if shutdown.changed().await.is_err() {
            return;
        }
    }
}

async fn wait_dead(mut alive: watch::Receiver<bool>) -> String {
    loop {
        if !*alive.borrow_and_update() {
            return "link closed".into();
        }
        if alive.changed().await.is_err() {
            return "link closed".into();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::config::RetryPolicy;

    #[test]
    fn backoff_grows_and_caps() {
        let policy = RetryPolicy {
            initial: Duration::from_millis(100),
            max: Duration::from_millis(1_000),
            factor: 2.0,
            jitter: 0.0,
            max_attempts: None,
        };
        assert_eq!(policy.base_delay(1), Duration::from_millis(100));
        assert_eq!(policy.base_delay(2), Duration::from_millis(200));
        assert_eq!(policy.base_delay(3), Duration::from_millis(400));
        assert_eq!(policy.base_delay(4), Duration::from_millis(800));
        assert_eq!(policy.base_delay(5), Duration::from_millis(1_000));
        assert_eq!(policy.base_delay(50), Duration::from_millis(1_000));
    }

    #[test]
    fn jitter_stays_within_bounds() {
        let policy = RetryPolicy {
            initial: Duration::from_millis(1_000),
            ..RetryPolicy::default()
        };
        let base = Duration::from_millis(1_000);
        for _ in 0..200 {
            let d = backoff_of(&policy, 1);
            assert!(d >= Duration::from_millis(800), "{d:?}");
            assert!(d <= Duration::from_millis(1_200), "{d:?}");
        }
        let exact = jittered(base, 0.0);
        assert_eq!(exact, base);
    }
}
