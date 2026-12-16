use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::time::Duration;

pub const DEFAULT_WAIT_SECONDS: u64 = 30;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NodeRef {
    Number(u32),
    Id(String),
}

impl NodeRef {
    pub fn as_str(&self) -> String {
        match self {
            Self::Number(n) => n.to_string(),
            Self::Id(id) => id.clone(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuth {
    Password(String),
    Key(PathBuf),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LabelOp {
    Show,
    Clear,
    Set(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Topology,
    Wait {
        count: usize,
        timeout: Duration,
    },
    Enter {
        node: NodeRef,
    },
    Leave,
    Show,
    Label(LabelOp),
    Bind {
        port: u16,
    },
    Dial {
        host: IpAddr,
        port: u16,
    },
    Ssh {
        user: String,
        host: String,
        port: u16,
        dport: u16,
        auth: Option<SshAuth>,
    },
    Exec {
        command: String,
    },
    FilePush {
        local: PathBuf,
        remote: PathBuf,
    },
    FilePull {
        remote: PathBuf,
        local: PathBuf,
    },
    ProxySocks {
        listen: SocketAddr,
        node: Option<NodeRef>,
    },
    ForwardLocal {
        rhost: IpAddr,
        rport: u16,
        lport: u16,
    },
    ForwardRemote {
        lhost: IpAddr,
        lport: u16,
        rport: u16,
    },
    TunnelList,
    TunnelClose {
        id: String,
    },
    Help,
    Exit,
}

impl Command {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Topology => "topo",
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
