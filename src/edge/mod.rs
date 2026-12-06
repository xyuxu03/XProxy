//! Edge runtime and the frozen public entry point (design-v3 §3).
//!
//! ```rust,ignore
//! let code = xproxy::edge::run(xproxy::edge::EdgeConfig {
//!     listen: None,
//!     connect: Some("127.0.0.1:9999".into()),
//!     passwd: Some("secret".into()),
//! }).await;
//! ```
//!
//! Boot sequence: spawn the node driver + executor ops, attach the uplink
//! (retrying with capped backoff until it sticks) and/or listen for child
//! edges. Labels default to `edge@<connect-target>` (or `edge@L-<listen>`),
//! which stays stable across restarts — that is what lets the hub re-arm
//! remote-forward tunnels after an edge process restart.

pub mod runtime;

pub use runtime::{EdgeHandle, EdgeNodeOps};

use std::sync::Arc;
use std::time::Duration;

use clap::Args as ClapArgs;

use crate::core::Role;
use crate::transport::{
    LinkConfig, LinkEvent, RetryPolicy, Supervisor, Transport, TransportMode, XT,
};
use crate::wire::driver::{spawn_driver, DriverConfig};

/// Edge startup configuration (frozen contract).
#[derive(ClapArgs, Debug, Clone, Default)]
pub struct EdgeConfig {
    /// Listen for a hub connection, e.g. 0.0.0.0:8888 (for chained edges or
    /// hub-dials-edge deployments).
    pub listen: Option<String>,
    /// Connect to a hub listener, e.g. 10.0.0.5:9999.
    pub connect: Option<String>,
    /// Shared password for per-hop Noise authentication.
    pub passwd: Option<String>,
    /// Transport selection for every link. TCP by default; WS/WSS and the
    /// connection tunables are wired through the same code path.
    #[clap(skip)]
    pub transport: LinkConfig,
}

/// Compat alias for the clap-based entry in `src/main.rs`.
pub type Args = EdgeConfig;

/// Stable label derived from the configuration so a restart with the same
/// argv re-attaches to the same hub-side tunnels.
pub fn default_label(cfg: &EdgeConfig) -> String {
    match (&cfg.connect, &cfg.listen) {
        (Some(c), _) => format!("edge@{c}"),
        (None, Some(l)) => format!("edge@L-{l}"),
        (None, None) => "edge@local".to_string(),
    }
}

/// Driver config with Noise framing consistent with the transport mode: TCP
/// links carry the u16 length prefix, WS/WSS links are message-framed.
fn driver_config(
    id: crate::core::PeerId,
    role: Role,
    passwd: &str,
    label: Option<String>,
    mode: TransportMode,
) -> DriverConfig {
    let mut cfg = DriverConfig::new(id, role, passwd, label);
    if !matches!(mode, TransportMode::Tcp) {
        cfg.noise = crate::wire::noise::NoiseConfig::from_passwd(
            passwd,
            crate::wire::noise::DEFAULT_CHAIN_ID,
            crate::wire::noise::Framing::Messages,
        );
    }
    cfg
}

/// Effective reconnect policy: an explicit CLI/library policy wins; otherwise
/// preserve the historical edge fallback (5s ceiling).
fn retry_policy_for(cfg: &LinkConfig) -> RetryPolicy {
    cfg.retry.clone().unwrap_or(RetryPolicy {
        initial: Duration::from_millis(500),
        max: Duration::from_secs(5),
        factor: 2.0,
        jitter: 0.0,
        max_attempts: None,
    })
}

/// Replace the interim uplink dial loop with the reviewed transport
/// supervisor: `Up` attaches the uplink, `Down` relies on the real
/// PeerSession teardown via the transport liveness watch, `Retrying`/`GaveUp`
/// surface the reconnect policy. Every re-attach triggers topology resync
/// from the hub (§7.6).
fn spawn_supervised_uplink(
    transport: Arc<XT>,
    connect: String,
    policy: RetryPolicy,
    driver: Arc<crate::wire::driver::NodeDriver>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let mut handle = Supervisor::new(transport, connect.clone(), policy).spawn();
        while let Some(event) = handle.events.recv().await {
            match event {
                LinkEvent::Up(link) => match driver.attach(link, true).await {
                    Ok(sess) => tracing::info!(
                        peer = %sess.peer_id(),
                        target = %connect,
                        "uplink established (parent hub)"
                    ),
                    Err(e) => tracing::warn!(
                        target = %connect,
                        error = %e,
                        "uplink attach failed; supervisor will redial"
                    ),
                },
                LinkEvent::Down { reason } => {
                    tracing::info!(target = %connect, %reason, "uplink lost; reconnecting")
                }
                LinkEvent::Retrying {
                    attempt,
                    after,
                    error,
                } => tracing::warn!(
                    target = %connect,
                    attempt,
                    after = ?after,
                    error = %error,
                    "uplink dial failed; retrying"
                ),
                LinkEvent::GaveUp { attempts, error } => {
                    tracing::error!(target = %connect, attempts, error = %error, "uplink gave up dialing");
                    break;
                }
            }
        }
    })
}

/// Run the edge until SIGINT/SIGTERM; returns the process exit code.
pub async fn run(cfg: EdgeConfig) -> i32 {
    if cfg.listen.is_none() && cfg.connect.is_none() {
        eprintln!("[-] either --listen or --connect is required");
        return crate::core::exit::USAGE;
    }
    // Credential gate BEFORE any listener or outbound connection is opened
    // (and before the driver or transport exist: there is nothing to
    // clean up behind this check). Edge links authenticate through a
    // Noise PSK derived from --passwd, so a missing, empty or
    // whitespace-only password is a startup usage error — not a warning.
    let passwd = match cfg.passwd.clone() {
        Some(passwd) if !passwd.trim().is_empty() => passwd,
        _ => {
            eprintln!("[-] --passwd is required: a non-empty (not whitespace-only) password");
            eprintln!("    hint: link authentication derives its PSK from --passwd");
            return crate::core::exit::USAGE;
        }
    };
    init_tracing();

    let id = match crate::core::PeerId::generate() {
        Ok(id) => id,
        Err(e) => {
            eprintln!("[-] CSPRNG unavailable: {e}");
            return crate::core::exit::AUTH;
        }
    };

    let transport = match XT::new(cfg.transport.clone()) {
        Ok(t) => Arc::new(t),
        Err(e) => {
            eprintln!("[-] transport configuration: {e}");
            return crate::core::exit::TRANSPORT;
        }
    };

    let label = default_label(&cfg);
    let (ops, slot) = EdgeNodeOps::new();
    let driver = spawn_driver(
        driver_config(id, Role::Edge, &passwd, Some(label), cfg.transport.mode),
        ops,
    );

    // The parent-down notify stays available to the runtime's link-down hook
    // (`EdgeHandle`); reconnect itself is now driven by the transport
    // supervisor's Up/Down events.
    let parent_down = Arc::new(tokio::sync::Notify::new());
    let _ = slot.set(EdgeHandle {
        driver: Arc::clone(&driver),
        parent_down: Arc::clone(&parent_down),
    });

    // Uplink supervisor: dial until attached, reattach after loss. Every
    // re-attach triggers topology resync from the hub (§7.6).
    if let Some(connect) = cfg.connect.clone() {
        spawn_supervised_uplink(
            Arc::clone(&transport),
            connect,
            retry_policy_for(&cfg.transport),
            Arc::clone(&driver),
        );
    }

    // Downstream listener: hub dials in, or chained edges attach here. A Hub
    // peer becomes our parent; an Edge peer becomes our child.
    if let Some(listen) = cfg.listen.clone() {
        let listener = match Arc::clone(&transport).bind(&listen).await {
            Ok(l) => l,
            Err(e) => {
                eprintln!("[-] listen {listen}: {e}");
                return crate::core::exit::TRANSPORT;
            }
        };
        tracing::info!(%listen, "edge listening for hub / child edges");
        let drv = Arc::clone(&driver);
        tokio::spawn(async move {
            loop {
                match listener.accept().await {
                    Ok((link, _peer)) => {
                        let drv2 = Arc::clone(&drv);
                        tokio::spawn(async move {
                            match drv2.attach(link, false).await {
                                Ok(sess) => {
                                    tracing::info!(peer_id = %sess.peer_id(), "link attached")
                                }
                                Err(e) => tracing::warn!(error = %e, "link attach failed"),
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

    // Wait for signals; edges are unattended.
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("[-] cannot install SIGTERM handler: {e}");
                return crate::core::exit::IO;
            }
        };
        tokio::select! {
            _ = tokio::signal::ctrl_c() => crate::core::exit::SIGINT,
            _ = sigterm.recv() => crate::core::exit::SIGTERM,
        }
    }
    #[cfg(not(unix))]
    {
        loop {
            tokio::time::sleep(Duration::from_secs(3600)).await;
        }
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
/// and a valid password must pass the gate so startup proceeds unchanged.
#[cfg(test)]
mod credential_gate_tests {
    use super::*;

    /// A port deliberately kept bound by a probe listener (see the hub
    /// twin of this harness for the differential rationale: a gate hit is
    /// exit 2, real listener work is a bind failure with exit 6).
    fn taken_port() -> (std::net::TcpListener, String) {
        let probe = std::net::TcpListener::bind("127.0.0.1:0").expect("probe listener");
        let port = probe.local_addr().expect("local addr").port();
        (probe, format!("127.0.0.1:{port}"))
    }

    fn cfg(listen: String, passwd: Option<String>) -> EdgeConfig {
        EdgeConfig {
            listen: Some(listen),
            connect: None,
            passwd,
            ..EdgeConfig::default()
        }
    }

    /// Missing, empty and whitespace-only passwords are all usage errors
    /// (exit 2) raised before any socket work.
    #[tokio::test]
    async fn unusable_passwd_rejects_startup_before_any_listener() {
        for bad in [None, Some(String::new()), Some("  \n\t ".into())] {
            let (_probe, listen) = taken_port();
            let code =
                tokio::time::timeout(std::time::Duration::from_secs(5), run(cfg(listen, bad)))
                    .await
                    .expect("run settles at the credential gate");
            assert_eq!(
                code,
                crate::core::exit::USAGE,
                "exit 2 usage error — not a bind/transport error, so no listener was ever opened"
            );
        }
    }

    /// The valid case: the gate accepts the password (spaces preserved —
    /// only whitespace-only is rejected) and startup proceeds to real
    /// listener work, observable as the probe port refusing the bind with
    /// the transport exit instead of the usage exit.
    #[tokio::test]
    async fn valid_passwd_passes_the_gate_and_startup_proceeds() {
        let (_probe, listen) = taken_port();
        let code = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            run(cfg(listen, Some("  a real password  ".into()))),
        )
        .await
        .expect("run advances past the credential gate");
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
    fn default_policy_keeps_edge_fallback() {
        let policy = retry_policy_for(&LinkConfig::default());
        assert_eq!(policy.initial, Duration::from_millis(500));
        assert_eq!(policy.max, Duration::from_secs(5));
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
