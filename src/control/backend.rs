//! Runtime seam between the control frontends and the hub/edge runtime.
//!
//! The control plane is deliberately runtime-agnostic: [`Backend`] is the only
//! type it knows about. Agent A's hub runtime implements this trait (or supplies
//! an adapter) and hands it to [`crate::control::run`]. That keeps the JSONL
//! protocol, grammar and exit codes unit-testable without a live network.
//!
//! Every method returns the JSON object placed in the JSONL `data` field. The
//! documented shapes are implemented by the runtime; the default methods return
//! [`ControlError::integration_pending`] so a partially wired build fails loudly
//! instead of claiming success.

use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;

use crate::control::command::{LabelOp, NodeRef, SshAuth};
use crate::control::error::ControlError;

/// Prompt context returned by the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextInfo {
    /// Topology number of the selected edge, or `0` for the hub context.
    pub node: u32,
    /// Whether the selected edge is online.
    pub online: bool,
    /// Current label, empty when unset.
    pub label: String,
}

impl ContextInfo {
    /// The hub/root context.
    pub fn hub() -> Self {
        Self {
            node: 0,
            online: true,
            label: String::new(),
        }
    }

    /// Render the interactive prompt. `edge-N (offline)> ` when disconnected.
    pub fn prompt(&self) -> String {
        if self.node == 0 {
            "hub> ".to_string()
        } else if self.online {
            format!("edge-{}> ", self.node)
        } else {
            format!("edge-{} (offline)> ", self.node)
        }
    }
}

impl Default for ContextInfo {
    fn default() -> Self {
        Self::hub()
    }
}

/// Runtime event delivered to the JSONL frontend while it is idle.
#[derive(Debug, Clone, PartialEq)]
pub struct ControlEvent {
    /// Event name, for example `edge.online`.
    pub event: String,
    /// Event payload placed in the JSONL `data` field.
    pub data: Value,
}

/// Operations the control plane can request from the runtime.
#[async_trait]
pub trait Backend: Send + Sync {
    /// Synchronize and return the tree view.
    async fn topology(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("topology"))
    }

    /// Block until `count` edges are connected or the timeout elapses.
    async fn wait(&self, _count: usize, _timeout: Duration) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("wait"))
    }

    /// Select an edge as the operation target.
    async fn enter(&self, _node: NodeRef) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("enter"))
    }

    /// Return to the hub context.
    async fn leave(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("leave"))
    }

    /// Return the selected edge number and label.
    async fn show(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("show"))
    }

    /// Show, set or clear the selected edge label.
    async fn label(&self, _op: LabelOp) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("label"))
    }

    /// Listen on a port through the selected context.
    async fn bind(&self, _port: u16) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("bind"))
    }

    /// Connect to a new edge through the selected context.
    async fn dial(&self, _host: IpAddr, _port: u16) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("dial"))
    }

    /// Create an SSH tunnel through the selected context.
    async fn ssh(
        &self,
        _user: &str,
        _host: &str,
        _port: u16,
        _dport: u16,
        _auth: Option<&SshAuth>,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("ssh"))
    }

    /// Run a command on the selected context and collect its output.
    ///
    /// Implementations currently return stdout/stderr text but not the child
    /// exit status; a nonzero child status is not yet reported separately.
    async fn exec(&self, _command: &str) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("exec"))
    }

    /// Push a local file to the selected context.
    async fn file_push(&self, _local: PathBuf, _remote: PathBuf) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("file push"))
    }

    /// Pull a remote file from the selected context.
    async fn file_pull(&self, _remote: PathBuf, _local: PathBuf) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("file pull"))
    }

    /// Start a SOCKS5 proxy.
    async fn proxy_socks(
        &self,
        _listen: std::net::SocketAddr,
        _node: Option<NodeRef>,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("proxy socks"))
    }

    /// `forward local`: hub listens on `lport`, traffic reaches `rhost:rport`.
    async fn forward_local(
        &self,
        _rhost: IpAddr,
        _rport: u16,
        _lport: u16,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("forward local"))
    }

    /// `forward remote`: edge listens on `rport`, traffic reaches `lhost:lport`.
    async fn forward_remote(
        &self,
        _lhost: IpAddr,
        _lport: u16,
        _rport: u16,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("forward remote"))
    }

    /// List registered tunnels.
    async fn tunnel_list(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("tunnel list"))
    }

    /// Close a tunnel by id.
    async fn tunnel_close(&self, _id: &str) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("tunnel close"))
    }

    /// Current prompt context (edge number, online flag, label).
    async fn context(&self) -> ContextInfo {
        ContextInfo::hub()
    }

    /// Wait for the next runtime event.
    ///
    /// Implementations must make this wait cancellation-safe: dropping the
    /// future (for example when the JSONL frontend selects an input line) must
    /// not lose an event. Returning `None` permanently closes the event stream;
    /// request handling continues.
    async fn next_event(&self) -> Option<ControlEvent> {
        std::future::pending().await
    }
}

/// Empty backend that reports every runtime operation as not yet wired.
///
/// `main` uses it until agent A's hub exposes a real [`Backend`]. Protocol-level
/// commands (`help`, `exit`) still work, so JSONL handshakes and scripts are
/// testable end to end.
#[derive(Debug, Default, Clone, Copy)]
pub struct PendingBackend;

#[async_trait]
impl Backend for PendingBackend {}
