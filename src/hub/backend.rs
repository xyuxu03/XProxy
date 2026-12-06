//! `control::Backend` implementation over the live hub runtime.
//!
//! This is the typed seam agent C's `control::run(options, backend)`
//! frontends (TTY / `-c/--script` / JSONL) use once they swap
//! `PendingBackend` for [`HubBackend`]. Methods return the JSON payload
//! placed in the JSONL `data` field; errors map to [`control::ControlError`]
//! with the contractual exit codes.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::{broadcast, Mutex};

use crate::control::command::{LabelOp, NodeRef, SshAuth};
use crate::control::error::{ControlError, ErrorCode};
use crate::control::{Backend, ContextInfo, ControlEvent};
use crate::core::Error;
use crate::hub::fileops::ExecOutcome;
use crate::hub::runtime::{HubEvent, HubRuntime, TunnelDetail};
use crate::wire::execframe::ExecStatus;

/// Wrap the live hub runtime as the control-plane backend.
pub struct HubBackend {
    runtime: Arc<HubRuntime>,
    events: Mutex<broadcast::Receiver<HubEvent>>,
}

impl HubBackend {
    pub fn new(runtime: Arc<HubRuntime>) -> Self {
        let events = runtime.events();
        HubBackend {
            runtime,
            events: Mutex::new(events),
        }
    }
}

fn cvt(e: Error) -> ControlError {
    let code = match e.exit_code() {
        2 => ErrorCode::InvalidArgument,
        3 => ErrorCode::AuthFailed,
        4 => ErrorCode::Timeout,
        5 => ErrorCode::ProtocolError,
        6 => ErrorCode::TransportError,
        7 => ErrorCode::NotConnected,
        _ => ErrorCode::RuntimeError,
    };
    ControlError::new(code, e.to_string())
}

/// JSON payload for one exec result: the agent-visible truth — the
/// collected `output`, the real `exit_code` (null unless the child exited
/// with a numeric code), the `signal` when it was killed by one, and a
/// short `status` kind. A completed command with a nonzero exit code is a
/// completed operation: the status arrives explicitly, never as a generic
/// success with no status.
fn exec_payload(outcome: &ExecOutcome) -> Value {
    let (exit_code, signal): (Option<i32>, Option<i32>) = match outcome.status {
        ExecStatus::Exit(code) => (Some(code), None),
        ExecStatus::Signal(sig) => (None, Some(sig)),
        ExecStatus::Unknown => (None, None),
    };
    serde_json::json!({
        "output": outcome.output,
        "exit_code": exit_code,
        "signal": signal,
        "status": outcome.status.as_str(),
        // The TTY frontend prints this pre-rendered line verbatim (its
        // renderer honors a backend-provided "human" string); JSONL
        // consumers read the structured fields above.
        "human": exec_human_line(outcome),
    })
}

/// Human rendering for the TTY frontends: the output, plus an explicit
/// exit-status line whenever the status is anything but a clean exit 0
/// (a nonzero status must never read as a bare success).
fn exec_human_line(outcome: &ExecOutcome) -> String {
    let status_line = match outcome.status {
        ExecStatus::Exit(0) => return outcome.output.clone(),
        ExecStatus::Exit(code) => format!("exit code {code}"),
        ExecStatus::Signal(sig) => format!("killed by signal {sig}"),
        ExecStatus::Unknown => "exit status unknown".to_string(),
    };
    // Single separating newline whether or not the output ended in one.
    let body = match outcome.output.strip_suffix('\n') {
        Some("") => return status_line,
        Some(body) => body,
        None if outcome.output.is_empty() => return status_line,
        None => outcome.output.as_str(),
    };
    format!("{body}\n{status_line}")
}

impl HubBackend {
    async fn next_event_from(events: &mut broadcast::Receiver<HubEvent>) -> Option<ControlEvent> {
        loop {
            match events.recv().await {
                Ok(event) => {
                    let name = event.name().to_string();
                    let mut value = serde_json::to_value(&event).unwrap_or(Value::Null);
                    let data = value
                        .as_object_mut()
                        .and_then(|object| object.remove("data"))
                        .unwrap_or(Value::Null);
                    return Some(ControlEvent { event: name, data });
                }
                Err(broadcast::error::RecvError::Lagged(skipped)) => {
                    tracing::warn!(skipped, "control event stream lagged; continuing");
                }
                Err(broadcast::error::RecvError::Closed) => return None,
            }
        }
    }
}

#[async_trait]
impl Backend for HubBackend {
    async fn topology(&self) -> Result<Value, ControlError> {
        Ok(self.runtime.topology_view().await)
    }

    async fn wait(&self, count: usize, timeout: Duration) -> Result<Value, ControlError> {
        let nodes = self.runtime.wait_nodes(count, timeout).await.map_err(cvt)?;
        Ok(serde_json::json!({
            "count": nodes.len(),
            "edges": nodes.iter().map(|n| n.num).collect::<Vec<u32>>(),
        }))
    }

    async fn enter(&self, node: NodeRef) -> Result<Value, ControlError> {
        let rec = self
            .runtime
            .resolve_node_by_str(&node.as_str())
            .await
            .map_err(cvt)?;
        self.runtime.set_current(Some(rec.clone())).await;
        Ok(serde_json::json!({
            "number": rec.num,
            "id": rec.id.hex(),
            "label": rec.label,
            "online": rec.online,
        }))
    }

    async fn leave(&self) -> Result<Value, ControlError> {
        self.runtime.set_current(None).await;
        Ok(serde_json::json!({"context": "hub"}))
    }

    async fn show(&self) -> Result<Value, ControlError> {
        match self.runtime.current().await {
            Some(rec) => Ok(serde_json::json!({
                "number": rec.num,
                "id": rec.id.hex(),
                "label": rec.label,
                "online": rec.online,
                "description": rec.note,
            })),
            None => Ok(serde_json::json!({"context": "hub"})),
        }
    }

    async fn label(&self, op: LabelOp) -> Result<Value, ControlError> {
        let cur = self
            .runtime
            .current()
            .await
            .ok_or_else(ControlError::not_selected)?;
        let text = match op {
            LabelOp::Show => serde_json::json!({"description": cur.note}),
            LabelOp::Clear => {
                self.runtime.set_note(cur.id, "").await;
                serde_json::json!({"description": ""})
            }
            LabelOp::Set(t) => {
                self.runtime.set_note(cur.id, &t).await;
                serde_json::json!({"description": t})
            }
        };
        Ok(text)
    }

    async fn bind(&self, port: u16) -> Result<Value, ControlError> {
        let t = self.runtime.start_bind(port).await.map_err(cvt)?;
        let (port, listen) = match &t.detail {
            TunnelDetail::Bind { listen } => (listen.port(), listen.to_string()),
            _ => (port, format!("0.0.0.0:{port}")),
        };
        let detail = t.describe();
        Ok(serde_json::json!({
            "tunnel_id": t.id,
            "port": port,
            "listen": listen,
            "detail": detail,
        }))
    }

    async fn dial(&self, host: IpAddr, port: u16) -> Result<Value, ControlError> {
        let addr = format!("{host}:{port}");
        let rec = self.runtime.dial_edge(&addr).await.map_err(cvt)?;
        Ok(serde_json::json!({
            "number": rec.num,
            "id": rec.id.hex(),
            "label": rec.label,
        }))
    }

    async fn ssh(
        &self,
        user: &str,
        host: &str,
        port: u16,
        dport: u16,
        auth: Option<&SshAuth>,
    ) -> Result<Value, ControlError> {
        let (key, password) = match auth {
            None => (None, None),
            Some(SshAuth::Password(p)) => (None, Some(p.as_str())),
            Some(SshAuth::Key(path)) => (Some(path.display().to_string()), None),
        };
        let rec = self
            .runtime
            .ssh_pivot(user, host, port, dport, key.as_deref(), password)
            .await
            .map_err(cvt)?;
        Ok(serde_json::json!({
            "number": rec.num,
            "id": rec.id.hex(),
            "label": rec.label,
        }))
    }

    async fn exec(&self, command: &str) -> Result<Value, ControlError> {
        let outcome = self.runtime.exec_outcome(command).await.map_err(cvt)?;
        Ok(exec_payload(&outcome))
    }

    async fn file_push(&self, local: PathBuf, remote: PathBuf) -> Result<Value, ControlError> {
        let n = self.runtime.file_push(local, remote).await.map_err(cvt)?;
        Ok(serde_json::json!({"bytes": n}))
    }

    async fn file_pull(&self, remote: PathBuf, local: PathBuf) -> Result<Value, ControlError> {
        let n = self.runtime.file_pull(remote, local).await.map_err(cvt)?;
        Ok(serde_json::json!({"bytes": n}))
    }

    async fn proxy_socks(
        &self,
        listen: SocketAddr,
        node: Option<NodeRef>,
    ) -> Result<Value, ControlError> {
        let sel = node.map(|n| n.as_str());
        let t = self
            .runtime
            .start_socks(listen, sel.as_deref())
            .await
            .map_err(cvt)?;
        Ok(serde_json::json!({
            "tunnel_id": t.id,
            "listen": listen.to_string(),
            "detail": t.describe(),
        }))
    }

    async fn forward_local(
        &self,
        rhost: IpAddr,
        rport: u16,
        lport: u16,
    ) -> Result<Value, ControlError> {
        let t = self
            .runtime
            .start_forward_local(&rhost.to_string(), rport, lport, None)
            .await
            .map_err(cvt)?;
        Ok(serde_json::json!({
            "tunnel_id": t.id,
            "listen": format!("0.0.0.0:{lport}"),
            "detail": t.describe(),
        }))
    }

    async fn forward_remote(
        &self,
        lhost: IpAddr,
        lport: u16,
        rport: u16,
    ) -> Result<Value, ControlError> {
        let t = self
            .runtime
            .start_forward_remote(lhost, lport, rport, None)
            .await
            .map_err(cvt)?;
        let listen = match &t.detail {
            TunnelDetail::Remote { r_bind, .. } => r_bind.clone(),
            _ => format!("0.0.0.0:{rport}"),
        };
        let detail = t.describe();
        Ok(serde_json::json!({
            "tunnel_id": t.id,
            "listen": listen,
            "rport": rport,
            "remote_bind": rport,
            "detail": detail,
        }))
    }

    async fn tunnel_list(&self) -> Result<Value, ControlError> {
        let list = self.runtime.tunnels().await;
        Ok(serde_json::json!({
            "tunnels": list.iter().map(|t| serde_json::json!({
                "id": t.id,
                "kind": t.kind,
                "edge": t.node,
                "detail": t.describe(),
                "recovering": t.recovering,
            })).collect::<Vec<_>>(),
        }))
    }

    async fn tunnel_close(&self, id: &str) -> Result<Value, ControlError> {
        self.runtime.close_tunnel(id).await.map_err(cvt)?;
        Ok(serde_json::json!({"closed": id}))
    }

    async fn context(&self) -> ContextInfo {
        match self.runtime.current().await {
            Some(rec) => ContextInfo {
                node: rec.num,
                online: rec.online,
                label: rec.note.clone(),
            },
            None => ContextInfo::hub(),
        }
    }

    async fn next_event(&self) -> Option<ControlEvent> {
        let mut events = self.events.lock().await;
        Self::next_event_from(&mut events).await
    }
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::Arc;
    use std::time::Duration;

    use super::{exec_payload, ExecOutcome};
    use crate::wire::execframe::ExecStatus;

    use tokio::sync::broadcast;

    use crate::control::{Backend, ControlEvent};
    use crate::core::{PeerId, Role};
    use crate::hub::runtime::{HubEvent, HubNodeOps, HubRuntime, TunnelDetail};
    use crate::wire::driver::{spawn_driver, DriverConfig};
    use crate::wire::session::PeerInfo;

    use super::HubBackend;

    async fn runtime_and_backend() -> (Arc<HubRuntime>, HubBackend) {
        let hub_id = PeerId::generate().unwrap();
        let (ops, slot) = HubNodeOps::new();
        let driver = spawn_driver(
            DriverConfig::new(hub_id, Role::Hub, "pw", Some("hub".into())),
            ops,
        );
        let runtime = Arc::new(HubRuntime::new(driver, &slot));
        let backend = HubBackend::new(Arc::clone(&runtime));
        (runtime, backend)
    }

    async fn next(backend: &HubBackend) -> ControlEvent {
        tokio::time::timeout(Duration::from_secs(2), backend.next_event())
            .await
            .expect("next_event timed out")
            .expect("event stream closed")
    }

    #[tokio::test]
    async fn next_event_maps_all_hub_event_payloads() {
        let (runtime, backend) = runtime_and_backend().await;
        let peer_id = PeerId::generate().unwrap();

        runtime
            .mark_online(PeerInfo {
                peer_id,
                role: Role::Edge,
                label: Some("edge-a".into()),
            })
            .await;
        let event = next(&backend).await;
        assert_eq!(event.event, "edge.online");
        assert_eq!(
            event.data,
            serde_json::json!({
                "edge": 1,
                "id": peer_id.hex(),
                "label": "edge-a",
            })
        );
        assert!(event.data.get("event").is_none());
        assert!(event.data.get("data").is_none());

        runtime.mark_offline(&[peer_id]).await;
        let event = next(&backend).await;
        assert_eq!(event.event, "edge.offline");
        assert_eq!(
            event.data,
            serde_json::json!({"edge": 1, "id": peer_id.hex()})
        );

        runtime.sync_registry_from_topology().await;
        let event = next(&backend).await;
        assert_eq!(event.event, "topology");
        assert_eq!(event.data.as_object().unwrap().len(), 1);
        assert!(event.data.get("epoch").is_some());

        let listen: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let tunnel = runtime
            .new_tunnel("bind", TunnelDetail::Bind { listen }, None)
            .await;
        let event = next(&backend).await;
        assert_eq!(event.event, "tunnel.ready");
        assert_eq!(
            event.data,
            serde_json::json!({
                "tunnel_id": &tunnel.id,
                "kind": "bind",
                "detail": format!("extra link listener {listen}"),
            })
        );

        runtime.close_tunnel(&tunnel.id).await.unwrap();
        let event = next(&backend).await;
        assert_eq!(event.event, "tunnel.closed");
        assert_eq!(
            event.data,
            serde_json::json!({
                "tunnel_id": &tunnel.id,
                "reason": "closed by operator",
            })
        );
    }

    #[tokio::test]
    async fn next_event_survives_broadcast_lag() {
        let (tx, mut rx) = broadcast::channel::<HubEvent>(1);
        tx.send(HubEvent::Topology { epoch: 1 }).unwrap();
        tx.send(HubEvent::NodeOffline {
            edge: 2,
            id: "peer-2".into(),
        })
        .unwrap();

        let event =
            tokio::time::timeout(Duration::from_secs(1), HubBackend::next_event_from(&mut rx))
                .await
                .expect("lagged stream must continue")
                .expect("event stream closed");
        assert_eq!(event.event, "edge.offline");
        assert_eq!(event.data, serde_json::json!({"edge": 2, "id": "peer-2"}));
    }

    #[tokio::test]
    async fn next_event_returns_none_when_broadcast_closes() {
        let (tx, mut rx) = broadcast::channel::<HubEvent>(4);
        drop(tx);

        let event =
            tokio::time::timeout(Duration::from_secs(1), HubBackend::next_event_from(&mut rx))
                .await
                .expect("closed stream must return");
        assert!(event.is_none());
    }

    #[tokio::test]
    async fn exec_returns_real_output_without_fake_interactive_note() {
        let (_runtime, backend) = runtime_and_backend().await;
        #[cfg(unix)]
        let snippet = "printf hub-exec-output";
        #[cfg(windows)]
        // Prints without a trailing newline (the `set /p` prompt trick);
        // the quoted prompt keeps the shell-appended `2>&1` out of the
        // printed text. The explicit `& exit 0` defines the SUCCESS
        // status of the probe command — `set /p` ends with errorlevel 1
        // on the `<nul` EOF, which would otherwise fake a failed exec —
        // it does not mask anything: output and exit code stay asserted.
        let snippet = "<nul set /p \"xp=hub-exec-output\" & exit 0";
        let output = tokio::time::timeout(Duration::from_secs(10), backend.exec(snippet))
            .await
            .expect("exec timed out")
            .expect("exec failed");
        assert_eq!(output["output"], "hub-exec-output");
        assert_eq!(
            output["exit_code"], 0,
            "a zero-status run reports exit_code 0"
        );
        assert_eq!(output["status"], "exit");
        assert!(output.get("interactive").is_none());
        assert!(output.get("note").is_none());
        // Human rendering of a clean run is the bare output (backwards
        // compatible with the TTY line agents already parse).
        assert_eq!(output["human"], "hub-exec-output");
    }

    /// A command that exits nonzero is a COMPLETED operation: the backend
    /// must still succeed and expose the real `exit_code` explicitly, in
    /// both the structured fields and the human line (no fake interactive
    /// metadata, no generic success-that-hides-status).
    #[tokio::test]
    async fn exec_exposes_a_nonzero_exit_code_as_a_completed_operation() {
        let (_runtime, backend) = runtime_and_backend().await;
        #[cfg(unix)]
        let snippet = "printf hub-exec-nonzero; exit 42";
        #[cfg(windows)]
        // `& exit 42` stays outside the prompt quotes: the last command's
        // exit code is the session status.
        let snippet = "<nul set /p \"xp=hub-exec-nonzero\" & exit 42";
        let outcome = tokio::time::timeout(Duration::from_secs(10), backend.exec(snippet))
            .await
            .expect("exec timed out")
            .expect("a nonzero exit is a completed operation, not an error");
        assert_eq!(outcome["output"], "hub-exec-nonzero");
        assert_eq!(outcome["exit_code"], 42, "the real exit status is explicit");
        assert_eq!(outcome["status"], "exit");
        assert_eq!(outcome["signal"], serde_json::Value::Null);
        assert!(outcome.get("interactive").is_none());
        assert!(
            outcome["human"]
                .as_str()
                .unwrap_or_default()
                .contains("exit code 42"),
            "the human line names the status: {outcome}"
        );
    }

    /// The payload renderer maps every termination kind honestly: signal
    /// kills report the signal (no fabricated exit code), an unobserved
    /// termination reports unknown instead of pretending success.
    #[test]
    fn exec_payload_maps_signal_and_unknown_honestly() {
        let sig = ExecOutcome {
            output: String::new(),
            status: ExecStatus::Signal(9),
        };
        let payload = exec_payload(&sig);
        assert_eq!(payload["exit_code"], serde_json::Value::Null);
        assert_eq!(payload["signal"], 9);
        assert_eq!(payload["status"], "signal");
        assert_eq!(payload["human"], "killed by signal 9");

        let unknown = ExecOutcome {
            output: "partial".into(),
            status: ExecStatus::Unknown,
        };
        let payload = exec_payload(&unknown);
        assert_eq!(payload["exit_code"], serde_json::Value::Null);
        assert_eq!(payload["status"], "unknown");
        assert_eq!(payload["human"], "partial\nexit status unknown");

        let zero = ExecOutcome {
            output: "done".into(),
            status: ExecStatus::Exit(0),
        };
        let payload = exec_payload(&zero);
        assert_eq!(payload["exit_code"], 0);
        assert_eq!(payload["human"], "done");
    }
}
