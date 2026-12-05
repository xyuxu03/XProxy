//! Hub-side NodeOps: executes Open requests addressed to the hub itself.
//!
//! * `dial_back` — the `forward remote` return flow (§4.4): dial
//!   `lhost:lport`, open the data stream, ack, only then pump;
//! * `exec` — hub-context command execution with stdio bridged through the
//!   data stream;
//! * registry/events upkeep hooks run here as well.

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use crate::core::{cancel_pair, PeerId, SessId, SessionKind, SessionRecord};
use crate::hub::state::HubRuntimeHandle;
use crate::wire::ctrl::{Open, OpenAck, StreamKind};
use crate::wire::driver::{NodeOps, OpenCtx};
use crate::wire::links::LinkClass;
use crate::wire::pump::pump_tcp;
use crate::wire::session::PeerInfo;
use tokio_util::compat::FuturesAsyncReadCompatExt;

/// Raw-target dial timeout (`dial_back`).
const DIAL_TIMEOUT: Duration = Duration::from_secs(8);

// --- NodeOps ------------------------------------------------------------------

/// Slot-bound ops: the driver spawns before the runtime exists, so the ops
/// struct carries a shared `OnceLock` the runtime fills in immediately after.
pub struct HubNodeOps {
    slot: Arc<OnceLock<HubRuntimeHandle>>,
}

impl HubNodeOps {
    /// Create the ops object together with its shared slot. Clone the slot
    /// into `HubRuntime::new`.
    pub fn new() -> (Arc<Self>, Arc<OnceLock<HubRuntimeHandle>>) {
        let slot: Arc<OnceLock<HubRuntimeHandle>> = Arc::new(OnceLock::new());
        (
            Arc::new(HubNodeOps {
                slot: Arc::clone(&slot),
            }),
            slot,
        )
    }

    fn rt(&self) -> Option<&HubRuntimeHandle> {
        self.slot.get()
    }
}

impl Default for HubNodeOps {
    fn default() -> Self {
        let (ops, _slot) = HubNodeOps::new();
        // Default is only used by tests; leak-free via Arc cycle is fine
        // because the runtime slot is never set here.
        match Arc::try_unwrap(ops) {
            Ok(v) => v,
            Err(_) => unreachable!("freshly created Arc has one owner"),
        }
    }
}

#[async_trait::async_trait]
impl NodeOps for HubNodeOps {
    async fn execute_open(&self, ctx: OpenCtx, open: Open) -> crate::wire::ctrl::ControlMsg {
        let ack_err = |req: SessId, msg: String| {
            crate::wire::ctrl::ControlMsg::OpenAck(OpenAck {
                req,
                stream_id: req,
                ok: false,
                error: Some(msg),
            })
        };

        match open.kind {
            // §4.4: hub dials lhost:lport, opens the data stream, acks, and
            // only then pumps (data never precedes the OpenAck).
            StreamKind::DialBack => {
                let sock = match dial_target(&open.target, DIAL_TIMEOUT).await {
                    Ok(s) => s,
                    Err(e) => return ack_err(ctx.req, format!("dial back failed: {e}")),
                };
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::DialBack,
                    label: format!("dial_back {}", open.target),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                let sid = ctx.req;
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(sid).await.ok();
                        let ack = crate::wire::ctrl::ControlMsg::OpenAck(OpenAck {
                            req: sid,
                            stream_id: sid,
                            ok: true,
                            error: None,
                        });
                        tokio::spawn(pump_tcp(sock, stream, guard, table, sid));
                        ack
                    }
                    Err(e) => {
                        table.cancel(sid, "cannot open data stream").await.ok();
                        ack_err(sid, format!("cannot open data stream: {e}"))
                    }
                }
            }
            // Hub-context exec: run locally, stream stdout/stderr back.
            StreamKind::Exec => {
                let mut command = crate::platform::process::shell_command(&open.target);
                command
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped());
                let mut child = match crate::platform::process::Child::spawn(command) {
                    Ok(c) => c,
                    Err(e) => return ack_err(ctx.req, format!("spawn failed: {e}")),
                };
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::Exec,
                    label: format!("hub exec: {}", open.target),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    // The child already exists: tear its whole tree down
                    // instead of leaking it behind a refused open.
                    child
                        .kill_and_reap(
                            crate::platform::process::REAP_BOUND,
                            "hub exec supervision failed",
                        )
                        .await;
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                let sid = ctx.req;
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(sid).await.ok();
                        let ack = crate::wire::ctrl::ControlMsg::OpenAck(OpenAck {
                            req: sid,
                            stream_id: sid,
                            ok: true,
                            error: None,
                        });
                        let stdout = child.take_stdout();
                        let stdin = child.take_stdin();
                        tokio::spawn(async move {
                            let compat = stream.compat();
                            let (mut sr, mut sw) = tokio::io::split(compat);
                            let to_child = async {
                                if let Some(mut si) = stdin {
                                    let _ = tokio::io::copy(&mut sr, &mut si).await;
                                }
                            };
                            let from_child = async {
                                if let Some(mut so) = stdout {
                                    let _ = tokio::io::copy(&mut so, &mut sw).await;
                                }
                            };
                            let mut g = guard;
                            let work = async move {
                                tokio::join!(to_child, from_child);
                            };
                            tokio::select! {
                                _ = g.cancelled() => {
                                    // Tree kill (process group / Job
                                    // Object) with a bounded reap.
                                    child
                                        .kill_and_reap(
                                            crate::platform::process::REAP_BOUND,
                                            "hub exec cancelled",
                                        )
                                        .await;
                                }
                                _ = work => {
                                    // Natural completion (the copiers end
                                    // at the tree's stdout EOF): reap the
                                    // shell and sweep any straggler, same
                                    // semantics as the edge exec pump.
                                    let _ = child
                                        .wait()
                                        .await;
                                }
                            }
                            table.cancel(sid, "hub exec done").await.ok();
                        });
                        ack
                    }
                    Err(e) => {
                        table.cancel(sid, "cannot open data stream").await.ok();
                        child
                            .kill_and_reap(
                                crate::platform::process::REAP_BOUND,
                                "hub exec data stream failed",
                            )
                            .await;
                        ack_err(sid, format!("cannot open data stream: {e}"))
                    }
                }
            }
            other => ack_err(
                ctx.req,
                format!("hub context does not accept {other:?} opens; select an edge"),
            ),
        }
    }

    async fn on_link_up(&self, peer: PeerInfo, _class: LinkClass) {
        if let Some(rt) = self.rt() {
            rt.mark_online(peer).await;
            rt.sync_registry_from_topology().await;
        }
    }

    async fn on_link_down(&self, _peer: PeerId, _class: LinkClass, pruned: Vec<PeerId>) {
        if let Some(rt) = self.rt() {
            rt.mark_offline(&pruned).await;
        }
    }

    async fn on_topology_dirty(&self) {
        if let Some(rt) = self.rt() {
            rt.sync_registry_from_topology().await;
        }
    }
}

async fn dial_target(
    addr: &str,
    timeout: Duration,
) -> std::result::Result<tokio::net::TcpStream, String> {
    match tokio::time::timeout(timeout, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("{e}")),
        Err(_) => Err("dial timeout".into()),
    }
}
