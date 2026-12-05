//! In-crate test scaffolding shared by the hub runtime test modules: a
//! production hub driver + runtime with one *manually driven* executor
//! link (a raw `PeerSession` the test controls), attached through the
//! real `NodeDriver::attach` path.

use std::sync::Arc;
use std::time::Duration;

use tokio::sync::mpsc;

use crate::core::{PeerId, Role};
use crate::hub::ops::HubNodeOps;
use crate::hub::registry::NodeRecord;
use crate::hub::state::HubRuntime;
use crate::wire::ctrl::{Hello, CAP_LABEL};
use crate::wire::driver::{spawn_driver, DriverConfig};
use crate::wire::noise::{Framing, NoiseConfig, Side, DEFAULT_CHAIN_ID};
use crate::wire::session::{Incoming, PeerSession};

pub async fn tcp_pair() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (a, accepted) = tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept(),);
    (a.unwrap(), accepted.unwrap().0)
}

pub fn hello(label: Option<&str>, role: Role) -> Hello {
    Hello {
        version: crate::VERSION.into(),
        peer_id: PeerId::generate().unwrap(),
        role,
        capabilities: match label {
            Some(l) => vec![format!("{}{}", CAP_LABEL, l)],
            None => Vec::new(),
        },
    }
}

/// A booted hub runtime plus the manually driven executor link.
pub struct HubLink {
    pub rt: Arc<HubRuntime>,
    /// The registry row of the attached executor (as `rearm`/ops see it).
    pub record: NodeRecord,
    /// Raw executor-side session the test drives.
    pub session: PeerSession,
    /// Executor-side control envelopes (Open/Ping/Close...) for the service
    /// loop each test implements.
    pub inc_rx: mpsc::Receiver<Incoming>,
}

/// Boot the hub and attach a gated executor link advertising `label`.
pub async fn boot_with_executor(label: &str) -> HubLink {
    let hub_id = PeerId::generate().unwrap();
    let (ops, slot) = HubNodeOps::new();
    let driver = spawn_driver(
        DriverConfig::new(hub_id, Role::Hub, "pw", Some("hub".into())),
        ops,
    );
    let rt = Arc::new(HubRuntime::new(driver.clone(), &slot));

    let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
    let edge_hello = hello(Some(label), Role::Edge);
    let (edge_io, hub_io) = tcp_pair().await;
    let (inc_tx, inc_rx) = mpsc::channel::<Incoming>(64);
    let (down_tx, _down_rx) = tokio::sync::oneshot::channel::<PeerId>();
    let (session_res, attach_res) = tokio::join!(
        PeerSession::spawn(
            edge_io,
            Side::Responder,
            &noise,
            &edge_hello,
            Duration::from_secs(4),
            inc_tx,
            down_tx,
        ),
        driver.attach(hub_io, /*dialed=*/ true),
    );
    let session = session_res.expect("executor session");
    attach_res.expect("hub attached the executor link");

    // attach awaits the on_link_up hook, so the registry row exists now.
    let records = rt.node_records().await;
    let record = records
        .iter()
        .find(|r| r.label.as_deref() == Some(label))
        .expect("registry knows the attached node")
        .clone();

    HubLink {
        rt,
        record,
        session,
        inc_rx,
    }
}
