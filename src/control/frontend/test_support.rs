//! Shared mock backends and failing writers for frontend tests.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use serde_json::Value;
use tokio::sync::Notify;

use crate::control::backend::{Backend, ContextInfo, ControlEvent};
use crate::control::command::{LabelOp, NodeRef};
use crate::control::error::ControlError;
use crate::control::executor::{ControlOptions, Executor};

pub(crate) struct Mock;

#[async_trait]
impl Backend for Mock {
    async fn topology(&self) -> Result<Value, ControlError> {
        Ok(serde_json::json!({
            "root": "root",
            "entries": [{"number": 1, "id": "peer-1", "online": true, "description": "edge", "role": "edge"}]
        }))
    }

    async fn enter(&self, node: NodeRef) -> Result<Value, ControlError> {
        if node == NodeRef::Number(9) {
            return Err(ControlError::unknown_node("9"));
        }
        Ok(serde_json::json!({"number": 1, "id": "peer-1", "label": null, "online": true}))
    }

    async fn label(&self, _op: LabelOp) -> Result<Value, ControlError> {
        Ok(serde_json::json!({"description": "prod"}))
    }

    async fn proxy_socks(
        &self,
        listen: std::net::SocketAddr,
        _node: Option<NodeRef>,
    ) -> Result<Value, ControlError> {
        Ok(serde_json::json!({"listen": listen.to_string(), "tunnel_id": "t1"}))
    }

    async fn context(&self) -> ContextInfo {
        ContextInfo::hub()
    }
}

pub(crate) fn exec(options: ControlOptions) -> Executor<Mock> {
    Executor::new(Arc::new(Mock), options)
}

pub(crate) struct EventBackend {
    events: Mutex<VecDeque<ControlEvent>>,
    emitted: Option<Arc<Notify>>,
    polls: AtomicUsize,
}

impl EventBackend {
    pub(crate) fn new(events: Vec<ControlEvent>) -> Self {
        Self {
            events: Mutex::new(VecDeque::from(events)),
            emitted: None,
            polls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn with_signal(events: Vec<ControlEvent>, emitted: Arc<Notify>) -> Self {
        Self {
            events: Mutex::new(VecDeque::from(events)),
            emitted: Some(emitted),
            polls: AtomicUsize::new(0),
        }
    }

    pub(crate) fn polls(&self) -> usize {
        self.polls.load(Ordering::SeqCst)
    }
}

#[async_trait]
impl Backend for EventBackend {
    async fn next_event(&self) -> Option<ControlEvent> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        let event = self.events.lock().unwrap().pop_front();
        if let Some(emitted) = &self.emitted {
            emitted.notify_one();
        }
        event
    }
}

pub(crate) struct FailingWriter {
    fail_writes: bool,
    successful_flushes: usize,
}

impl FailingWriter {
    pub(crate) fn on_write() -> Self {
        Self {
            fail_writes: true,
            successful_flushes: 0,
        }
    }

    pub(crate) fn after_flushes(count: usize) -> Self {
        Self {
            fail_writes: false,
            successful_flushes: count,
        }
    }
}

impl Write for FailingWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.fail_writes {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "write failed"))
        } else {
            Ok(buf.len())
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.successful_flushes == 0 {
            Err(io::Error::new(io::ErrorKind::BrokenPipe, "flush failed"))
        } else {
            self.successful_flushes -= 1;
            Ok(())
        }
    }
}
