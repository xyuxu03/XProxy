//! Public control command model.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

/// Default `wait` timeout in seconds.
pub const DEFAULT_WAIT_SECONDS: u64 = 30;

/// A node selector: either the topology number or the stable peer id.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRef {
    /// Topology number assigned by the hub (`1`, `2`, ...).
    Number(u32),
    /// Stable peer id (hex/base32 string).
    Id(String),
}

impl NodeRef {
    /// Render the selector as it appeared on the command line.
    pub fn as_str(&self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::Id(id) => id.clone(),
        }
    }
}

/// SSH authentication material for `ssh`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuth {
    /// Inline password.
    Password(String),
    /// Path to a private key file.
    Key(PathBuf),
}

/// State-transition for `label`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOp {
    /// Print the current label.
    Show,
    /// Clear the label.
    Clear,
    /// Set the label to the given text.
    Set(String),
}

/// A parsed control command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Synchronize and display the tree.
    Topology,
    /// Wait until at least `count` nodes are connected.
    Wait { count: usize, timeout: Duration },
    /// Select a node as the operation target.
    Enter { node: NodeRef },
    /// Return to the hub context.
    Leave,
    /// Show the selected node number and label.
    Show,
    /// Show, set or clear the selected node label.
    Label(LabelOp),
    /// Listen on a port through the selected context.
    Bind { port: u16 },
    /// Connect to a new node through the selected context.
    Dial { host: IpAddr, port: u16 },
    /// Create an SSH tunnel through the selected context.
    Ssh {
        user: String,
        host: String,
        port: u16,
        dport: u16,
        auth: Option<SshAuth>,
    },
    /// Run a command on the selected context and collect its output.
    Exec { command: String },
    /// Push a local file to the selected context.
    FilePush { local: PathBuf, remote: PathBuf },
    /// Pull a remote file from the selected context.
    FilePull { remote: PathBuf, local: PathBuf },
    /// Start a SOCKS5 proxy bound to `listen`.
    ProxySocks {
        listen: SocketAddr,
        node: Option<NodeRef>,
    },
    /// Listen on the hub and forward to `rhost:rport` through the selected node.
    ForwardLocal {
        rhost: IpAddr,
        rport: u16,
        lport: u16,
    },
    /// Listen on the selected node and forward back to `lhost:lport`.
    ForwardRemote {
        lhost: IpAddr,
        lport: u16,
        rport: u16,
    },
    /// List registered tunnels.
    TunnelList,
    /// Close a tunnel by id.
    TunnelClose { id: String },
    /// Print help.
    Help,
    /// Exit the control loop.
    Exit,
}

impl Command {
    /// Canonical full command name used in JSONL `cmd` fields.
    pub fn name(&self) -> &'static str {
        match self {
            Self::Topology => "topology",
            Self::Wait { .. } => "wait",
            Self::Enter { .. } => "enter",
            Self::Leave => "leave",
            Self::Show => "show",
            Self::Label(_) => "label",
            Self::Bind { .. } => "bind",
            Self::Dial { .. } => "dial",
            Self::Ssh { .. } => "ssh",
            Self::Exec { .. } => "exec",
            Self::FilePush { .. } => "file push",
            Self::FilePull { .. } => "file pull",
            Self::ProxySocks { .. } => "proxy socks",
            Self::ForwardLocal { .. } => "forward local",
            Self::ForwardRemote { .. } => "forward remote",
            Self::TunnelList => "tunnel list",
            Self::TunnelClose { .. } => "tunnel close",
            Self::Help => "help",
            Self::Exit => "exit",
        }
    }

    /// Whether this command creates a listener that outlives the request.
    ///
    /// Batch mode requires `--stay` for these commands; otherwise the process
    /// exits and the listener is torn down immediately, which is never useful.
    pub fn is_long_lived(&self) -> bool {
        matches!(
            self,
            Self::Bind { .. }
                | Self::Ssh { .. }
                | Self::ProxySocks { .. }
                | Self::ForwardLocal { .. }
                | Self::ForwardRemote { .. }
        )
    }
}

#[cfg(test)]
mod tests {
    use crate::control::command::parse_line;

    #[test]
    fn long_lived_detection() {
        assert!(parse_line("proxy socks 1080").unwrap().is_long_lived());
        assert!(parse_line("forward remote 10.0.0.5 80 18080")
            .unwrap()
            .is_long_lived());
        assert!(!parse_line("topology").unwrap().is_long_lived());
    }
}
