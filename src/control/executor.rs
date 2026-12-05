//! Shared command executor and CLI option model.
//!
//! All three frontends ([`crate::control::frontend`]) drive the same
//! [`Executor`]. The executor owns no I/O: it validates the parsed [`Command`],
//! enforces the `--stay` rule for long-lived tunnels in batch mode and forwards
//! typed arguments to the runtime [`Backend`].

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};

use crate::control::backend::Backend;
use crate::control::command::{command_name, parse_line, Command};
use crate::control::error::{ControlError, ErrorCode};

/// Default `--wait-timeout`.
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Flags shared by the TTY, script and JSONL frontends.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlOptions {
    /// `-c/--command`: semicolon or newline separated commands.
    pub command: Option<String>,
    /// `--script`: file containing commands.
    pub script: Option<PathBuf>,
    /// `--json`: emit JSONL on stdout and human output on stderr.
    pub json: bool,
    /// `--stay`: keep listeners open after a batch finishes.
    pub stay: bool,
    /// `--no-banner`: suppress the interactive banner.
    pub no_banner: bool,
    /// `--wait N`: shorthand `wait N`.
    pub wait: Option<usize>,
    /// `--wait-timeout`: timeout for the shorthand `wait`.
    pub wait_timeout: Duration,
    /// `--edge`: shorthand `enter <edge>`.
    pub node: Option<String>,
    /// `--socks PORT`: shorthand `proxy socks PORT`.
    pub socks: Option<u16>,
    /// `--forward-local rhost:rport:lport`, expanded to `forward local ...`.
    pub forward_local: Vec<String>,
    /// `--forward-remote lhost:lport:rport`, expanded to `forward remote ...`.
    pub forward_remote: Vec<String>,
    /// Set by the batch frontend; enables the `--stay` requirement.
    pub batch: bool,
}

impl Default for ControlOptions {
    fn default() -> Self {
        Self {
            command: None,
            script: None,
            json: false,
            stay: false,
            no_banner: false,
            wait: None,
            wait_timeout: DEFAULT_WAIT_TIMEOUT,
            node: None,
            socks: None,
            forward_local: Vec::new(),
            forward_remote: Vec::new(),
            batch: false,
        }
    }
}

impl ControlOptions {
    /// Whether any agent shorthand flag is present.
    pub fn has_shorthand(&self) -> bool {
        self.wait.is_some()
            || self.node.is_some()
            || self.socks.is_some()
            || !self.forward_local.is_empty()
            || !self.forward_remote.is_empty()
    }

    /// Whether this invocation is a batch (`-c`, `--script` or shorthand).
    pub fn is_batch(&self) -> bool {
        self.command.is_some() || self.script.is_some() || self.has_shorthand()
    }

    /// Whether the caller asked for the JSONL frontend without a batch.
    pub fn is_jsonl(&self) -> bool {
        self.json && !self.is_batch()
    }

    /// Validate cross-flag constraints. Returns a usage error (exit 2).
    pub fn validate(&self) -> Result<(), ControlError> {
        if self.command.is_some() && self.script.is_some() {
            return Err(ControlError::usage(
                "-c and --script are mutually exclusive",
            ));
        }
        if let Some(wait) = self.wait {
            if wait < 1 {
                return Err(ControlError::usage("--wait must be at least 1"));
            }
            if self.wait_timeout < Duration::from_secs(1) {
                return Err(ControlError::usage("--wait-timeout must be at least 1s"));
            }
        } else if self.wait_timeout != DEFAULT_WAIT_TIMEOUT {
            return Err(ControlError::usage("--wait-timeout requires --wait"));
        }
        if let Some(node) = &self.node {
            if node.trim().is_empty() {
                return Err(ControlError::usage("--edge requires a value"));
            }
        }
        if let Some(socks) = self.socks {
            if socks == 0 {
                return Err(ControlError::usage("--socks must be between 1 and 65535"));
            }
            if self.node.is_none() {
                return Err(ControlError::usage("--socks requires --edge"));
            }
        }
        if !self.forward_local.is_empty() && self.node.is_none() {
            return Err(ControlError::usage("--forward-local requires --edge"));
        }
        if !self.forward_remote.is_empty() && self.node.is_none() {
            return Err(ControlError::usage("--forward-remote requires --edge"));
        }
        for command in self.forward_local.iter().chain(&self.forward_remote) {
            parse_line(command).map_err(|error| ControlError::usage(error.message))?;
        }
        Ok(())
    }

    /// Commands generated from shorthand flags, in contract order:
    /// `wait; topo; enter; proxy socks`.
    pub fn shorthand_commands(&self) -> Vec<String> {
        let mut commands = Vec::new();
        if let Some(wait) = self.wait {
            commands.push(format!(
                "wait {wait} {}",
                self.wait_timeout.as_secs().max(1)
            ));
        }
        let needs_context = self.node.is_some()
            || self.socks.is_some()
            || !self.forward_local.is_empty()
            || !self.forward_remote.is_empty();
        if needs_context {
            commands.push("topo".to_string());
            if let Some(node) = &self.node {
                commands.push(format!("enter {}", node.trim()));
            }
            if let Some(socks) = self.socks {
                commands.push(format!("proxy socks {socks}"));
            }
            commands.extend(self.forward_local.iter().cloned());
            commands.extend(self.forward_remote.iter().cloned());
        }
        commands
    }

    /// Shorthand commands followed by `-c`/`--script` statements.
    ///
    /// Blank lines and `#` comments are dropped. A missing script file is a
    /// [`ErrorCode::ScriptError`].
    pub fn script_commands(&self) -> Result<Vec<String>, ControlError> {
        let mut commands = self.shorthand_commands();
        let body = match (&self.command, &self.script) {
            (Some(command), None) => command.clone(),
            (None, Some(path)) => std::fs::read_to_string(path).map_err(|err| {
                ControlError::new(
                    ErrorCode::ScriptError,
                    format!("read script {}: {err}", path.display()),
                )
            })?,
            (Some(_), Some(_)) => {
                return Err(ControlError::usage(
                    "-c and --script are mutually exclusive",
                ))
            }
            (None, None) => String::new(),
        };
        commands.extend(crate::control::command::script_lines(&body));
        Ok(commands)
    }
}

/// Result of executing one command.
#[derive(Debug, Clone)]
pub struct CommandOutcome {
    /// Canonical command name, or empty when the line could not be parsed.
    pub name: String,
    /// Command payload on success.
    pub result: Result<Value, ControlError>,
}

impl CommandOutcome {
    /// Construct a successful outcome.
    pub fn ok(name: &str, data: Value) -> Self {
        Self {
            name: name.to_string(),
            result: Ok(data),
        }
    }

    /// Construct a failed outcome.
    pub fn err(name: &str, error: ControlError) -> Self {
        Self {
            name: name.to_string(),
            result: Err(error),
        }
    }

    /// Whether the operation succeeded.
    pub fn is_ok(&self) -> bool {
        self.result.is_ok()
    }

    /// Process exit code for this outcome.
    pub fn exit_code(&self) -> i32 {
        match &self.result {
            Ok(_) => 0,
            Err(error) => error.exit_code(),
        }
    }
}

/// Executes parsed commands against a runtime backend.
pub struct Executor<B: Backend> {
    backend: Arc<B>,
    options: ControlOptions,
    exit: AtomicBool,
}

impl<B: Backend> Executor<B> {
    /// Create an executor. `options.batch` is set by the batch frontend.
    pub fn new(backend: Arc<B>, options: ControlOptions) -> Self {
        Self {
            backend,
            options,
            exit: AtomicBool::new(false),
        }
    }

    /// Runtime backend.
    pub fn backend(&self) -> &B {
        &self.backend
    }

    /// Active options.
    pub fn options(&self) -> &ControlOptions {
        &self.options
    }

    /// Whether an `exit` command was executed.
    pub fn exit_requested(&self) -> bool {
        self.exit.load(Ordering::SeqCst)
    }

    /// Parse and execute one raw line.
    pub async fn execute_line(&self, line: &str) -> CommandOutcome {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            return CommandOutcome::ok("", Value::Null);
        }
        match parse_line(line) {
            Ok(command) => self.execute(command).await,
            Err(error) => CommandOutcome::err(&command_name(line), error),
        }
    }

    /// Execute an already-parsed command.
    pub async fn execute(&self, command: Command) -> CommandOutcome {
        let name = command.name();
        if command.is_long_lived() && self.options.batch && !self.options.stay {
            return CommandOutcome::err(
                name,
                ControlError::usage(format!(
                    "`{name}` keeps a listener open; add --stay to keep it alive after the batch"
                )),
            );
        }

        let result = match command {
            Command::Help => Ok(json!({ "usage": usage_text() })),
            Command::Exit => {
                self.exit.store(true, Ordering::SeqCst);
                Ok(json!({ "exit": true }))
            }
            Command::Topology => self.backend.topology().await,
            Command::Wait { count, timeout } => self.backend.wait(count, timeout).await,
            Command::Enter { node } => self.backend.enter(node).await,
            Command::Leave => self.backend.leave().await,
            Command::Show => self.backend.show().await,
            Command::Label(op) => self.backend.label(op).await,
            Command::Bind { port } => self.backend.bind(port).await,
            Command::Dial { host, port } => self.backend.dial(host, port).await,
            Command::Ssh {
                user,
                host,
                port,
                dport,
                auth,
            } => {
                self.backend
                    .ssh(&user, &host, port, dport, auth.as_ref())
                    .await
            }
            Command::Exec { command } => self.backend.exec(&command).await,
            Command::FilePush { local, remote } => self.backend.file_push(local, remote).await,
            Command::FilePull { remote, local } => self.backend.file_pull(remote, local).await,
            Command::ProxySocks { listen, node } => self.backend.proxy_socks(listen, node).await,
            Command::ForwardLocal {
                rhost,
                rport,
                lport,
            } => self.backend.forward_local(rhost, rport, lport).await,
            Command::ForwardRemote {
                lhost,
                lport,
                rport,
            } => self.backend.forward_remote(lhost, lport, rport).await,
            Command::TunnelList => self.backend.tunnel_list().await,
            Command::TunnelClose { id } => self.backend.tunnel_close(&id).await,
        };

        CommandOutcome {
            name: name.to_string(),
            result,
        }
    }
}

/// The v3 interactive command reference printed by `help`.
pub fn usage_text() -> String {
    r#"  help                                     Show this help.
  exit                                     Exit the control loop.
  topo                                     Sync and display the network topology.
  wait       [count] [timeout_seconds]     Wait until at least count edges are connected.
  enter      [id|number|label]             Select an edge as the operation target.
  leave                                    Return to the hub context.
  show                                     Show the selected edge number and label.
  label      [--clear | <label>]           Show, set or clear the selected edge label.
  bind       [lport]                       Listen on a port through the selected context.
  dial       [rhost] [rport]               Connect to a new edge through the selected context.
  ssh        [user@host:port] [dport]      Create an SSH tunnel through the selected context.
  exec       <command...>                  Run a command on the selected context.
  file push  [local_file] [remote_file]    Push a file to the selected context.
  file pull  [remote_file] [local_file]    Pull a file from the selected context.
  proxy socks [port]                       Start a SOCKS5 proxy to the selected context.
  forward local  [rhost] [rport] [lport]   Hub listens on lport, forwards to rhost:rport.
  forward remote [lhost] [lport] [rport]   Edge listens on rport, forwards to lhost:lport.
  tunnel list                              List registered tunnels.
  tunnel close [tunnel_id]                 Close a tunnel.

Batch mode:
  xproxy hub --listen 0.0.0.0:9999 --passwd ChangeMe -c "wait 1 30; topo; enter 1; proxy socks 1080" --stay --json
  xproxy hub --listen 0.0.0.0:9999 --passwd ChangeMe --script ops.txt --stay

Shorthand (expands to wait; topo; enter; proxy socks):
  xproxy hub --listen 0.0.0.0:9999 --passwd ChangeMe --wait 1 --edge 1 --socks 1080 --stay --json

Exit codes:
  0 success  1 runtime  2 usage  3 auth  4 timeout  5 protocol  6 transport  7 not found/offline
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::backend::ContextInfo;
    use crate::control::command::{LabelOp, NodeRef};
    use async_trait::async_trait;
    use std::sync::Mutex;

    #[derive(Default)]
    struct MockBackend {
        calls: Mutex<Vec<String>>,
        context: Mutex<ContextInfo>,
    }

    #[async_trait]
    impl Backend for MockBackend {
        async fn topology(&self) -> Result<Value, ControlError> {
            self.calls.lock().unwrap().push("topology".into());
            Ok(json!({"root": "r", "entries": []}))
        }

        async fn enter(&self, node: NodeRef) -> Result<Value, ControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("enter:{}", node.as_str()));
            if node == NodeRef::Number(9) {
                return Err(ControlError::unknown_node("9"));
            }
            Ok(json!({"number": 1, "id": "peer-1", "label": null, "online": true}))
        }

        async fn label(&self, op: LabelOp) -> Result<Value, ControlError> {
            self.calls.lock().unwrap().push(format!("label:{op:?}"));
            Ok(json!({"description": "x"}))
        }

        async fn proxy_socks(
            &self,
            listen: std::net::SocketAddr,
            node: Option<NodeRef>,
        ) -> Result<Value, ControlError> {
            self.calls
                .lock()
                .unwrap()
                .push(format!("socks:{listen}:{node:?}"));
            Ok(json!({"tunnel_id": "t1", "listen": listen.to_string()}))
        }

        async fn exec(&self, command: &str) -> Result<Value, ControlError> {
            self.calls.lock().unwrap().push(format!("exec:{command}"));
            Ok(json!({"output": format!("ran:{command}")}))
        }

        async fn context(&self) -> ContextInfo {
            self.context.lock().unwrap().clone()
        }
    }

    fn opts() -> ControlOptions {
        ControlOptions::default()
    }

    #[tokio::test]
    async fn help_and_exit_are_local() {
        let exec = Executor::new(Arc::new(MockBackend::default()), opts());
        let help = exec.execute(Command::Help).await;
        assert!(help.is_ok());
        assert!(help.result.unwrap()["usage"]
            .as_str()
            .unwrap()
            .contains("topology"));
        assert!(!exec.exit_requested());
        let exit = exec.execute(Command::Exit).await;
        assert!(exit.is_ok());
        assert!(exec.exit_requested());
    }

    #[tokio::test]
    async fn forwards_typed_arguments() {
        let backend = Arc::new(MockBackend::default());
        let exec = Executor::new(backend.clone(), opts());
        let outcome = exec.execute_line("enter 1").await;
        assert!(outcome.is_ok());
        exec.execute_line("label hello world").await;
        exec.execute_line("proxy socks 1080").await;
        assert_eq!(
            *backend.calls.lock().unwrap(),
            vec![
                "enter:1".to_string(),
                "label:Set(\"hello world\")".to_string(),
                "socks:127.0.0.1:1080:None".to_string(),
            ]
        );
    }

    #[tokio::test]
    async fn exec_forwards_command_and_returns_output() {
        let backend = Arc::new(MockBackend::default());
        let exec = Executor::new(backend.clone(), opts());
        let outcome = exec.execute_line("exec printf hello world").await;
        assert!(outcome.is_ok());
        assert_eq!(outcome.result.unwrap()["output"], "ran:printf hello world");
        assert_eq!(
            *backend.calls.lock().unwrap(),
            vec!["exec:printf hello world".to_string()]
        );
    }

    #[tokio::test]
    async fn exec_without_command_is_usage_error() {
        let exec = Executor::new(Arc::new(MockBackend::default()), opts());
        let outcome = exec.execute_line("exec").await;
        assert_eq!(outcome.exit_code(), 2);
        let error = outcome.result.unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error
            .message
            .contains("interactive shell is not implemented"));
        assert!(error.message.contains("exec <command...>"));
    }

    #[tokio::test]
    async fn enforces_stay_for_long_lived_batch() {
        let mut options = opts();
        options.batch = true;
        let exec = Executor::new(Arc::new(MockBackend::default()), options);
        let outcome = exec.execute_line("proxy socks 1080").await;
        assert_eq!(outcome.exit_code(), 2);
        assert!(matches!(
            outcome.result.unwrap_err().code,
            ErrorCode::InvalidArgument
        ));
    }

    #[tokio::test]
    async fn stay_allows_long_lived_batch() {
        let mut options = opts();
        options.batch = true;
        options.stay = true;
        let exec = Executor::new(Arc::new(MockBackend::default()), options);
        let outcome = exec.execute_line("proxy socks 1080").await;
        assert!(outcome.is_ok());
    }

    #[tokio::test]
    async fn parse_errors_carry_command_name() {
        let exec = Executor::new(Arc::new(MockBackend::default()), opts());
        let outcome = exec.execute_line("bogus 1").await;
        assert_eq!(outcome.name, "bogus");
        assert_eq!(outcome.exit_code(), 2);
    }

    #[tokio::test]
    async fn backend_errors_preserve_exit_code() {
        let exec = Executor::new(Arc::new(MockBackend::default()), opts());
        let outcome = exec.execute_line("enter 9").await;
        assert_eq!(outcome.exit_code(), 7);
    }

    #[test]
    fn shorthand_expansion_order() {
        let options = ControlOptions {
            wait: Some(2),
            wait_timeout: Duration::from_secs(45),
            node: Some("3".into()),
            socks: Some(1080),
            forward_local: vec!["forward local 10.0.0.5 80 18080".into()],
            forward_remote: vec!["forward remote 10.0.0.5 80 18081".into()],
            ..ControlOptions::default()
        };
        assert_eq!(
            options.shorthand_commands(),
            vec![
                "wait 2 45",
                "topo",
                "enter 3",
                "proxy socks 1080",
                "forward local 10.0.0.5 80 18080",
                "forward remote 10.0.0.5 80 18081",
            ]
        );
        let forwards_only = ControlOptions {
            node: Some("3".into()),
            forward_local: vec!["forward local 10.0.0.5 80 18080".into()],
            ..ControlOptions::default()
        };
        assert_eq!(
            forwards_only.shorthand_commands(),
            vec!["topo", "enter 3", "forward local 10.0.0.5 80 18080"]
        );
    }

    #[test]
    fn validation_rules() {
        assert!(ControlOptions::default().validate().is_ok());

        let socks_without_node = ControlOptions {
            socks: Some(1080),
            ..ControlOptions::default()
        };
        assert!(socks_without_node.validate().is_err());

        let socks_with_node = ControlOptions {
            socks: Some(1080),
            node: Some("1".into()),
            ..ControlOptions::default()
        };
        assert!(socks_with_node.validate().is_ok());

        let zero_wait = ControlOptions {
            wait: Some(0),
            ..ControlOptions::default()
        };
        assert!(zero_wait.validate().is_err());

        let short_timeout = ControlOptions {
            wait: Some(1),
            wait_timeout: Duration::from_millis(500),
            ..ControlOptions::default()
        };
        assert!(short_timeout.validate().is_err());
    }

    #[test]
    fn script_commands_strip_comments() {
        let options = ControlOptions {
            command: Some("topology; # comment\nenter 1".into()),
            ..ControlOptions::default()
        };
        assert_eq!(
            options.script_commands().unwrap(),
            vec!["topology", "enter 1"]
        );
    }

    #[test]
    fn prompt_matches_contract() {
        assert_eq!(ContextInfo::hub().prompt(), "hub> ");
        assert_eq!(
            ContextInfo {
                node: 2,
                online: true,
                label: String::new()
            }
            .prompt(),
            "edge-2> "
        );
        assert_eq!(
            ContextInfo {
                node: 2,
                online: false,
                label: String::new()
            }
            .prompt(),
            "edge-2 (offline)> "
        );
    }
}
