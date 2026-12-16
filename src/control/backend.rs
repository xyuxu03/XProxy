use std::net::IpAddr;
use std::path::PathBuf;
use std::time::Duration;

use async_trait::async_trait;
use serde::Serialize;
use serde_json::Value;

use crate::control::command::{LabelOp, NodeRef, SshAuth};
use crate::control::error::ControlError;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ContextInfo {
    pub node: u32,
    pub online: bool,
    pub label: String,
}

impl ContextInfo {
    pub fn hub() -> Self {
        Self {
            node: 0,
            online: true,
            label: String::new(),
        }
    }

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

#[derive(Debug, Clone, PartialEq)]
pub struct ControlEvent {
    pub event: String,
    pub data: Value,
}

#[async_trait]
pub trait Backend: Send + Sync {
    async fn topology(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("topology"))
    }

    async fn wait(&self, _count: usize, _timeout: Duration) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("wait"))
    }

    async fn enter(&self, _node: NodeRef) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("enter"))
    }

    async fn leave(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("leave"))
    }

    async fn show(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("show"))
    }

    async fn label(&self, _op: LabelOp) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("label"))
    }

    async fn bind(&self, _port: u16) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("bind"))
    }

    async fn dial(&self, _host: IpAddr, _port: u16) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("dial"))
    }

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

    async fn exec(&self, _command: &str) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("exec"))
    }

    async fn file_push(&self, _local: PathBuf, _remote: PathBuf) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("file push"))
    }

    async fn file_pull(&self, _remote: PathBuf, _local: PathBuf) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("file pull"))
    }

    async fn proxy_socks(
        &self,
        _listen: std::net::SocketAddr,
        _node: Option<NodeRef>,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("proxy socks"))
    }

    async fn forward_local(
        &self,
        _rhost: IpAddr,
        _rport: u16,
        _lport: u16,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("forward local"))
    }

    async fn forward_remote(
        &self,
        _lhost: IpAddr,
        _lport: u16,
        _rport: u16,
    ) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("forward remote"))
    }

    async fn tunnel_list(&self) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("tunnel list"))
    }

    async fn tunnel_close(&self, _id: &str) -> Result<Value, ControlError> {
        Err(ControlError::integration_pending("tunnel close"))
    }

    async fn context(&self) -> ContextInfo {
        ContextInfo::hub()
    }

    async fn next_event(&self) -> Option<ControlEvent> {
        std::future::pending().await
    }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct PendingBackend;

#[async_trait]
impl Backend for PendingBackend {}
