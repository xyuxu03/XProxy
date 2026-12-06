//! Hub runtime and the frozen public entry points (design-v3 §3).
//!
//! ```rust,ignore
//! let code = xproxy::hub::run(xproxy::hub::HubConfig {
//!     listen: Some("0.0.0.0:9999".into()),
//!     connect: None,
//!     passwd: Some("secret".into()),
//! }).await;
//! ```
//!
//! [`run_control`] starts the live driver/runtime/listeners and drives the
//! control frontends through [`HubBackend`]; it does not install a signal
//! guard. [`run`] is the library convenience wrapper that uses default
//! [`ControlOptions`] and owns the single shutdown guard.

pub mod backend;
pub mod runtime;

mod fileops;
mod ops;
mod registry;
mod services;
mod state;
#[cfg(test)]
pub(crate) mod testkit;
mod tunnels;

pub use backend::HubBackend;
pub use runtime::{
    HubEvent, HubNodeOps, HubRuntime, HubRuntimeHandle, NodeRecord, TunnelDetail, TunnelInfo,
};

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use clap::Args as ClapArgs;

use crate::control::ControlOptions;
use crate::transport::{
    LinkConfig, LinkEvent, RetryPolicy, Supervisor, Transport, TransportMode, XT,
};

/// Hub startup configuration (frozen contract).
#[derive(ClapArgs, Debug, Clone, Default)]
pub struct HubConfig {
    /// Listen address for incoming edges, e.g. 0.0.0.0:9999.
    pub listen: Option<String>,
    /// Connect to an edge listener instead of listening.
    pub connect: Option<String>,
    /// Shared password for per-hop Noise authentication.
    pub passwd: Option<String>,
    /// Transport selection for every link. TCP by default; WS/WSS and the
    /// connection tunables are wired through the same code path.
    #[clap(skip)]
    pub transport: LinkConfig,
}

/// Old-style exponential backoff preserved from the interim dial supervisor:
/// deterministic (no jitter), unbounded retries.
const RECONNECT_POLICY: fn(Duration) -> RetryPolicy = |max_backoff| RetryPolicy {
    initial: Duration::from_millis(500),
    max: max_backoff,
    factor: 2.0,
    jitter: 0.0,
    max_attempts: None,
};

/// Effective reconnect policy: an explicit CLI/library policy wins; otherwise
/// preserve the historical hub fallback (10s ceiling).
fn retry_policy_for(cfg: &LinkConfig) -> RetryPolicy {
    cfg.retry
        .clone()
        .unwrap_or_else(|| RECONNECT_POLICY(Duration::from_secs(10)))
}

/// Driver config with Noise framing consistent with the transport mode: TCP
/// links carry the u16 length prefix, WS/WSS links are message-framed.
fn driver_config(
    id: crate::core::PeerId,
    role: crate::core::Role,
    passwd: &str,
    label: Option<String>,
    mode: TransportMode,
) -> crate::wire::driver::DriverConfig {
    let mut cfg = crate::wire::driver::DriverConfig::new(id, role, passwd, label);
    if !matches!(mode, TransportMode::Tcp) {
        cfg.noise = crate::wire::noise::NoiseConfig::from_passwd(
            passwd,
            crate::wire::noise::DEFAULT_CHAIN_ID,
            crate::wire::noise::Framing::Messages,
        );
    }
    cfg
}

/// Replace the interim dial supervisor with the reviewed transport supervisor:
/// `Up` attaches the link to the driver, `Down` relies on the real
/// PeerSession teardown (the transport liveness watch flips when the session
/// drops its io halves), `Retrying`/`GaveUp` surface the reconnect policy.
fn spawn_supervised_dial(
    transport: Arc<XT>,
    addr: String,
    policy: RetryPolicy,
    driver: Arc<crate::wire::driver::NodeDriver>,
    role: &'static str,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut handle = Supervisor::new(transport, addr.clone(), policy).spawn();
        while let Some(event) = handle.events.recv().await {
            match event {
                LinkEvent::Up(link) => match driver.attach(link, true).await {
                    Ok(sess) => {
                        tracing::info!(peer = %sess.peer_id(), target = %addr, "{} link established", role)
                    }
                    Err(e) => tracing::warn!(
                        target = %addr,
                        error = %e,
                        "{} attach failed; supervisor will redial",
                        role
                    ),
                },
                LinkEvent::Down { reason } => {
                    tracing::info!(target = %addr, %reason, "{} link lost; reconnecting", role)
                }
                LinkEvent::Retrying {
                    attempt,
                    after,
                    error,
                } => tracing::warn!(
                    target = %addr,
                    attempt,
                    after = ?after,
                    error = %error,
                    "{} dial failed; retrying",
                    role
                ),
                LinkEvent::GaveUp { attempts, error } => {
                    tracing::error!(target = %addr, attempts, error = %error, "{} gave up dialing", role);
                    break;
                }
            }
        }
    })
}

/// Start the hub runtime and run the control frontend selected by `options`.
///
/// The caller owns shutdown: this function installs no signal guard, so
/// `main` can wrap it exactly once for TTY, batch and JSONL alike.
pub async fn run_control(cfg: HubConfig, options: ControlOptions) -> i32 {
    let runtime = match start_runtime(cfg).await {
        Ok(runtime) => runtime,
        Err(code) => return code,
    };
    crate::control::run(options, HubBackend::new(runtime)).await
}

/// Run the hub until SIGINT/SIGTERM; returns the process exit code.
pub async fn run(cfg: HubConfig) -> i32 {
    run_guarded(run_control(cfg, ControlOptions::default())).await
}

async fn start_runtime(cfg: HubConfig) -> Result<Arc<HubRuntime>, i32> {
    if cfg.listen.is_none() && cfg.connect.is_none() {
        eprintln!("[-] either --listen or --connect is required");
        return Err(crate::core::exit::USAGE);
    }
    // Credential gate BEFORE any listener or outbound connection is
    // opened (and before the driver or transport exist: there is nothing
    // to clean up behind this check). Hub links authenticate through a
    // Noise PSK derived from --passwd, so a missing, empty or
    // whitespace-only password is a startup usage error — not a warning.
    let passwd = match cfg.passwd.clone() {
        Some(passwd) if !passwd.trim().is_empty() => passwd,
        _ => {
            eprintln!("[-] --passwd is required: a non-empty (not whitespace-only) password");
            eprintln!("    hint: link authentication derives its PSK from --passwd");
            return Err(crate::core::exit::USAGE);
        }
    };
    init_tracing();

    let Some(id) = crate::core::PeerId::generate().ok() else {
        eprintln!("[-] CSPRNG unavailable");
        return Err(crate::core::exit::AUTH);
    };

    let transport = match XT::new(cfg.transport.clone()) {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("[-] transport configuration: {e}");
            return Err(crate::core::exit::TRANSPORT);
        }
    };

    let (ops, slot) = HubNodeOps::new();
    let driver = crate::wire::driver::spawn_driver(
        driver_config(
            id,
            crate::core::Role::Hub,
            &passwd,
            Some("hub".into()),
            cfg.transport.mode,
        ),
        ops,
    );
    let runtime = Arc::new(HubRuntime::new(Arc::clone(&driver), &slot));

    // Link listeners.
    if let Some(listen) = cfg.listen.clone() {
        let listener = match transport.bind(&listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[-] listen {listen}: {e}");
                return Err(crate::core::exit::TRANSPORT);
            }
        };
        tracing::info!(%listen, "hub listening for edges");
        let driver2 = Arc::clone(&driver);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((link, _peer)) => {
                        let driver3 = Arc::clone(&driver2);
                        tokio::spawn(async move {
                            match driver3.attach(link, false).await {
                                Ok(sess) => {
                                    tracing::info!(peer_id = %sess.peer_id(), "edge attached")
                                }
                                Err(e) => tracing::warn!(error = %e, "edge attach failed"),
                            }
                        });
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "accept failed");
                        tokio::time::sleep(Duration::from_millis(200)).await;
                    }
                }
            }
        });
    }

    // Outbound dial supervisor (hub -> edge listener).
    if let Some(connect) = cfg.connect.clone() {
        spawn_supervised_dial(
            transport,
            connect,
            retry_policy_for(&cfg.transport),
            driver,
            "hub",
        );
    }

    Ok(runtime)
}

/// Race a runtime future against SIGINT/SIGTERM and map the exit codes.
async fn run_guarded<F: Future<Output = i32>>(future: F) -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(signal) => signal,
            Err(_) => return future.await,
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => return future.await,
        };
        tokio::select! {
            code = future => code,
            _ = sigint.recv() => crate::core::exit::SIGINT,
            _ = sigterm.recv() => crate::core::exit::SIGTERM,
        }
    }
    #[cfg(not(unix))]
    {
        future.await
    }
}

fn init_tracing() {
    use tracing_subscriber::EnvFilter;
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .with_target(false)
        .try_init();
}

/// Startup credential-gate coverage: unusable passwords must reject with
/// the usage exit BEFORE any listener or outbound connection is opened,
/// and a valid password must pass the gate byte-identically so startup
/// proceeds unchanged.
#[cfg(test)]
mod credential_gate_tests {
    use super::*;

    /// A port deliberately kept bound by a probe listener: if startup ever
    /// reached the listener stage, `bind` would fail with a transport
    /// error — distinguishing "rejected at the gate" (usage) from "did
    /// real socket work".
    fn taken_port() -> (std::net::TcpListener, String) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe listener");
        let port = probe.local_addr().expect("local addr").port();
        (probe, format!("127.0.0.1:{port}"))
    }

    /// Missing, empty and whitespace-only passwords are all usage errors
    /// (exit 2). The taken listen port proves the gate fires first: had
    /// startup proceeded, the bind would have failed with exit 6 instead.
    #[tokio::test]
    async fn unusable_passwd_rejects_startup_before_any_listener() {
        for bad in [None, Some(String::new()), Some("   \t  ".into())] {
            let (_probe, listen) = taken_port();
            let cfg = HubConfig {
                listen: Some(listen),
                connect: None,
                passwd: bad,
                ..HubConfig::default()
            };
            let res = tokio::time::timeout(std::time::Duration::from_secs(5), start_runtime(cfg))
                .await
                .expect("startup settles at the credential gate");
            let Err(code) = res else {
                panic!("an unusable password must reject startup");
            };
            assert_eq!(
                code,
                crate::core::exit::USAGE,
                "exit 2 usage error — not a bind/transport error, so no listener was ever opened"
            );
        }
    }

    /// The valid case: the gate accepts the password (including
    /// deliberately-spaced ones — only whitespace-only is rejected) and
    /// startup proceeds to real listener work, observable as the probe
    /// port refusing the bind with a transport exit instead of the usage
    /// exit.
    #[tokio::test]
    async fn valid_passwd_passes_the_gate_and_startup_proceeds() {
        let (_probe, listen) = taken_port();
        let cfg = HubConfig {
            listen: Some(listen),
            connect: None,
            passwd: Some("  a real password  ".into()),
            ..HubConfig::default()
        };
        let res = tokio::time::timeout(std::time::Duration::from_secs(5), start_runtime(cfg))
            .await
            .expect("startup advances past the credential gate");
        let Err(code) = res else {
            panic!("the probe-held port must refuse the bind");
        };
        assert_eq!(
            code,
            crate::core::exit::TRANSPORT,
            "a valid password flows through the gate to the listener stage unchanged"
        );
    }
}

#[cfg(test)]
mod retry_policy_tests {
    use super::*;

    #[test]
    fn default_policy_keeps_hub_fallback() {
        let policy = retry_policy_for(&LinkConfig::default());
        assert_eq!(policy.initial, Duration::from_millis(500));
        assert_eq!(policy.max, Duration::from_secs(10));
        assert_eq!(policy.factor, 2.0);
        assert_eq!(policy.jitter, 0.0);
        assert_eq!(policy.max_attempts, None);
    }

    #[test]
    fn explicit_policy_wins() {
        let explicit = RetryPolicy {
            initial: Duration::from_secs(2),
            max: Duration::from_secs(3),
            factor: 3.0,
            jitter: 0.5,
            max_attempts: Some(4),
        };
        let cfg = LinkConfig {
            retry: Some(explicit.clone()),
            ..LinkConfig::default()
        };
        assert_eq!(retry_policy_for(&cfg), explicit);
    }
}
