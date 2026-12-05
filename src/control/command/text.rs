//! Text command-line parsing.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use crate::control::error::ControlError;

use super::lexer::split_fields;
use super::model::{Command, LabelOp, NodeRef, SshAuth, DEFAULT_WAIT_SECONDS};

/// Parse one logical command line.
pub fn parse_line(line: &str) -> Result<Command, ControlError> {
    if let Some(command) = parse_exec_line(line) {
        return command;
    }
    let fields = split_fields(line)?;
    parse_fields(&fields)
}

/// Preserve the raw shell snippet after the `exec` word.
fn parse_exec_line(line: &str) -> Option<Result<Command, ControlError>> {
    let rest = line.trim_start().strip_prefix("exec")?;
    if let Some(first) = rest.chars().next() {
        if !first.is_whitespace() {
            return None;
        }
    }
    let command = rest.trim();
    if command.is_empty() {
        return Some(parse_exec(&[]));
    }
    Some(Ok(Command::Exec {
        command: command.to_string(),
    }))
}

/// Best-effort canonical command name for a raw line.
///
/// Used to populate `cmd` in an error result when parsing itself failed, so the
/// consumer still learns which command was rejected.
pub fn command_name(line: &str) -> String {
    match split_fields(line) {
        Ok(fields) if !fields.is_empty() => split_command(&fields).0,
        _ => String::new(),
    }
}

/// Parse already-split fields. The first word (or two for `proxy`/`forward`/
/// `file`/`tunnel`) is the command name.
pub fn parse_fields(fields: &[String]) -> Result<Command, ControlError> {
    if fields.is_empty() {
        return Err(ControlError::usage("empty command"));
    }
    let (name, args) = split_command(fields);
    match name.as_str() {
        "help" => no_args(&name, args).map(|()| Command::Help),
        "exit" => no_args(&name, args).map(|()| Command::Exit),
        "topo" => no_args(&name, args).map(|()| Command::Topology),
        "leave" => no_args(&name, args).map(|()| Command::Leave),
        "show" => no_args(&name, args).map(|()| Command::Show),
        "exec" => parse_exec(args),
        "tunnel list" => no_args(&name, args).map(|()| Command::TunnelList),
        "wait" => parse_wait(args),
        "enter" => parse_enter(args),
        "label" => parse_label(args),
        "bind" => parse_bind(args),
        "dial" => parse_dial(args),
        "ssh" => parse_ssh(args),
        "file push" => parse_file_push(args),
        "file pull" => parse_file_pull(args),
        "proxy socks" => parse_proxy_socks(args),
        "forward local" => parse_forward_local(args),
        "forward remote" => parse_forward_remote(args),
        "tunnel close" => parse_tunnel_close(args),
        "" => Err(ControlError::usage("empty command")),
        _ => Err(ControlError::unknown_command(&name)),
    }
}

/// Split a field vector into its canonical command name and remaining args.
fn split_command(fields: &[String]) -> (String, &[String]) {
    // `topology` is a compatibility alias for the canonical `topo` name.
    let head = match fields[0].as_str() {
        "topology" => "topo",
        other => other,
    };
    let rest = &fields[1..];
    match head {
        "proxy" | "forward" | "file" | "tunnel" => match rest.first() {
            Some(sub) => (format!("{head} {sub}"), &rest[1..]),
            None => (head.to_string(), rest),
        },
        _ => (head.to_string(), rest),
    }
}

fn no_args(name: &str, args: &[String]) -> Result<(), ControlError> {
    if args.is_empty() {
        Ok(())
    } else {
        Err(ControlError::usage(format!(
            "{name} takes no arguments, got {:?}",
            args.join(" ")
        )))
    }
}

fn arity(name: &str, args: &[String], expected: usize, usage: &str) -> Result<(), ControlError> {
    if args.len() == expected {
        Ok(())
    } else {
        Err(ControlError::usage(format!(
            "{name} expects {expected} argument(s): {usage}"
        )))
    }
}

/// Parse a 1..=65535 TCP port.
pub fn parse_port(raw: &str) -> Result<u16, ControlError> {
    let port = raw
        .parse::<u16>()
        .map_err(|_| ControlError::usage(format!("invalid port {raw:?}; want 1..65535")))?;
    if port == 0 {
        return Err(ControlError::usage("port must be between 1 and 65535"));
    }
    Ok(port)
}

fn parse_ip(raw: &str) -> Result<IpAddr, ControlError> {
    IpAddr::from_str(raw).map_err(|_| ControlError::usage(format!("invalid IP address {raw:?}")))
}

pub(super) fn parse_node(raw: &str) -> Result<NodeRef, ControlError> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err(ControlError::usage("edge selector must not be empty"));
    }
    if let Ok(number) = raw.parse::<u32>() {
        return Ok(NodeRef::Number(number));
    }
    Ok(NodeRef::Id(raw.to_string()))
}

/// Parse `port` or `host:port` into a socket address (loopback when no host).
pub(super) fn parse_listen(raw: &str) -> Result<SocketAddr, ControlError> {
    if let Ok(addr) = SocketAddr::from_str(raw) {
        return Ok(addr);
    }
    if raw.chars().all(|c| c.is_ascii_digit()) {
        let port = parse_port(raw)?;
        return Ok(SocketAddr::from(([127, 0, 0, 1], port)));
    }
    Err(ControlError::usage(format!(
        "invalid listen address {raw:?}; want port or host:port"
    )))
}

fn parse_wait(args: &[String]) -> Result<Command, ControlError> {
    if args.len() > 2 {
        return Err(ControlError::usage("usage: wait [count] [timeout_seconds]"));
    }
    let count = match args.first() {
        Some(raw) => raw
            .parse::<usize>()
            .map_err(|_| ControlError::usage("wait count must be a positive integer"))?,
        None => 1,
    };
    if count == 0 {
        return Err(ControlError::usage("wait count must be at least 1"));
    }
    let seconds = match args.get(1) {
        Some(raw) => raw
            .parse::<u64>()
            .map_err(|_| ControlError::usage("wait timeout must be a positive integer"))?,
        None => DEFAULT_WAIT_SECONDS,
    };
    if seconds == 0 {
        return Err(ControlError::usage("wait timeout must be at least 1s"));
    }
    Ok(Command::Wait {
        count,
        timeout: Duration::from_secs(seconds),
    })
}

fn parse_exec(args: &[String]) -> Result<Command, ControlError> {
    let command = args.join(" ");
    if command.trim().is_empty() {
        return Err(ControlError::usage(
            "exec requires a command; interactive shell is not implemented, use `exec <command...>`",
        ));
    }
    Ok(Command::Exec { command })
}

fn parse_enter(args: &[String]) -> Result<Command, ControlError> {
    arity("enter", args, 1, "usage: enter <id|number|label>")?;
    Ok(Command::Enter {
        node: parse_node(&args[0])?,
    })
}

fn parse_label(args: &[String]) -> Result<Command, ControlError> {
    match args.len() {
        0 => Ok(Command::Label(LabelOp::Show)),
        1 if args[0] == "--clear" => Ok(Command::Label(LabelOp::Clear)),
        _ if args[0] == "--clear" => Err(ControlError::usage("usage: label [--clear | <label>]")),
        _ => Ok(Command::Label(LabelOp::Set(args.join(" ")))),
    }
}

fn parse_bind(args: &[String]) -> Result<Command, ControlError> {
    arity("bind", args, 1, "usage: bind <port>")?;
    Ok(Command::Bind {
        port: parse_port(&args[0])?,
    })
}

fn parse_dial(args: &[String]) -> Result<Command, ControlError> {
    arity("dial", args, 2, "usage: dial <ip> <port>")?;
    Ok(Command::Dial {
        host: parse_ip(&args[0])?,
        port: parse_port(&args[1])?,
    })
}

fn parse_ssh(args: &[String]) -> Result<Command, ControlError> {
    if !(2..=3).contains(&args.len()) {
        return Err(ControlError::usage(
            "usage: ssh <user@host:port> <dport> [password|key:path]",
        ));
    }
    let (user, host, port) = parse_ssh_target(&args[0])?;
    let dport = parse_port(&args[1])?;
    let auth = match args.get(2) {
        None => None,
        Some(raw) => match raw.strip_prefix("key:") {
            Some(path) => Some(SshAuth::Key(PathBuf::from(path))),
            None => match raw.strip_prefix("pass:") {
                Some(password) => Some(SshAuth::Password(password.to_string())),
                None => Some(SshAuth::Password(raw.clone())),
            },
        },
    };
    Ok(Command::Ssh {
        user,
        host,
        port,
        dport,
        auth,
    })
}

fn parse_ssh_target(raw: &str) -> Result<(String, String, u16), ControlError> {
    let (user, target) = match raw.split_once('@') {
        Some((user, target)) => (user.to_string(), target),
        None => (String::new(), raw),
    };
    if target.is_empty() {
        return Err(ControlError::usage("ssh target host must not be empty"));
    }
    // Bracketed IPv6: [::1]:22
    if let Some(rest) = target.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = match tail.strip_prefix(':') {
                Some(port) => parse_port(port)?,
                None => 22,
            };
            return Ok((user, host.to_string(), port));
        }
        return Err(ControlError::usage("invalid bracketed IPv6 ssh target"));
    }
    match target.rsplit_once(':') {
        Some((host, port)) if !host.is_empty() => Ok((user, host.to_string(), parse_port(port)?)),
        _ => Ok((user, target.to_string(), 22)),
    }
}

fn parse_file_push(args: &[String]) -> Result<Command, ControlError> {
    arity(
        "file push",
        args,
        2,
        "usage: file push <local_file> <remote_file>",
    )?;
    Ok(Command::FilePush {
        local: PathBuf::from(&args[0]),
        remote: PathBuf::from(&args[1]),
    })
}

fn parse_file_pull(args: &[String]) -> Result<Command, ControlError> {
    arity(
        "file pull",
        args,
        2,
        "usage: file pull <remote_file> <local_file>",
    )?;
    Ok(Command::FilePull {
        remote: PathBuf::from(&args[0]),
        local: PathBuf::from(&args[1]),
    })
}

fn parse_proxy_socks(args: &[String]) -> Result<Command, ControlError> {
    arity(
        "proxy socks",
        args,
        1,
        "usage: proxy socks <port|host:port>",
    )?;
    Ok(Command::ProxySocks {
        listen: parse_listen(&args[0])?,
        node: None,
    })
}

fn parse_forward_local(args: &[String]) -> Result<Command, ControlError> {
    arity(
        "forward local",
        args,
        3,
        "usage: forward local <rhost> <rport> <lport>",
    )?;
    Ok(Command::ForwardLocal {
        rhost: parse_ip(&args[0])?,
        rport: parse_port(&args[1])?,
        lport: parse_port(&args[2])?,
    })
}

fn parse_forward_remote(args: &[String]) -> Result<Command, ControlError> {
    arity(
        "forward remote",
        args,
        3,
        "usage: forward remote <lhost> <lport> <rport>",
    )?;
    Ok(Command::ForwardRemote {
        lhost: parse_ip(&args[0])?,
        lport: parse_port(&args[1])?,
        rport: parse_port(&args[2])?,
    })
}

fn parse_tunnel_close(args: &[String]) -> Result<Command, ControlError> {
    arity("tunnel close", args, 1, "usage: tunnel close <tunnel_id>")?;
    Ok(Command::TunnelClose {
        id: args[0].clone(),
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use crate::control::error::ErrorCode;

    use super::*;

    #[test]
    fn parses_two_word_commands() {
        assert_eq!(
            parse_line("proxy socks 1080").unwrap(),
            Command::ProxySocks {
                listen: "127.0.0.1:1080".parse().unwrap(),
                node: None,
            }
        );
        assert_eq!(
            parse_line("file push /tmp/a /tmp/b").unwrap(),
            Command::FilePush {
                local: "/tmp/a".into(),
                remote: "/tmp/b".into()
            }
        );
        assert_eq!(
            parse_line("forward local 10.0.0.5 80 18080").unwrap(),
            Command::ForwardLocal {
                rhost: "10.0.0.5".parse().unwrap(),
                rport: 80,
                lport: 18080
            }
        );
        assert_eq!(
            parse_line("tunnel close t1").unwrap(),
            Command::TunnelClose { id: "t1".into() }
        );
    }

    #[test]
    fn topo_is_canonical_and_topology_is_an_alias() {
        assert_eq!(parse_line("topo").unwrap(), Command::Topology);
        assert_eq!(parse_line("topology").unwrap(), Command::Topology);
        assert_eq!(parse_line("topo").unwrap().name(), "topo");
        assert_eq!(parse_line("topology").unwrap().name(), "topo");
        assert_eq!(command_name("topology"), "topo");
        assert_eq!(command_name("topo"), "topo");
    }

    #[test]
    fn parses_waits_and_labels() {
        assert_eq!(
            parse_line("wait 2 5").unwrap(),
            Command::Wait {
                count: 2,
                timeout: Duration::from_secs(5)
            }
        );
        assert_eq!(
            parse_line("wait").unwrap(),
            Command::Wait {
                count: 1,
                timeout: Duration::from_secs(30)
            }
        );
        assert_eq!(
            parse_line("label hello world").unwrap(),
            Command::Label(LabelOp::Set("hello world".into()))
        );
        assert_eq!(
            parse_line("label --clear").unwrap(),
            Command::Label(LabelOp::Clear)
        );
    }

    #[test]
    fn parses_exec_command() {
        assert_eq!(
            exec_command("exec printf hello world"),
            "printf hello world"
        );
        assert_eq!(
            exec_command("   exec   printf \"a b\"   "),
            "printf \"a b\""
        );
        assert_eq!(exec_command("exec printf '%s' 'a b'"), "printf '%s' 'a b'");
        assert_eq!(
            exec_command("exec printf '%s' 'a;b|c$d&&e'"),
            "printf '%s' 'a;b|c$d&&e'"
        );
        assert_eq!(
            exec_command("exec printf '%s\\n' one | tr a-z A-Z"),
            "printf '%s\\n' one | tr a-z A-Z"
        );

        assert_eq!(
            parse_fields(&["exec".into(), "printf".into(), "hello".into()]).unwrap(),
            Command::Exec {
                command: "printf hello".into()
            }
        );

        for line in ["exec", "exec   "] {
            let error = parse_line(line).unwrap_err();
            assert_eq!(error.code, ErrorCode::InvalidArgument);
            assert!(error
                .message
                .contains("interactive shell is not implemented"));
            assert!(error.message.contains("exec <command...>"));
        }
    }

    /// The preserved snippets run through the real Unix shell: the parse
    /// layer must hand the operator's text to `/bin/sh -c` byte-for-byte.
    /// (Windows runs a different shell — these POSIX snippets are not
    /// expected to behave there and the Windows path exits the parse
    /// layer unchanged; see the lexer tests for the Windows grammar.)
    #[cfg(unix)]
    #[test]
    fn parsed_snippets_execute_via_bin_sh() {
        assert_eq!(run_shell("printf \"a b\""), "a b");
        assert_eq!(run_shell("printf '%s' 'a b'"), "a b");
        assert_eq!(run_shell("printf '%s' \"it's\""), "it's");
        assert_eq!(run_shell("printf '%s' 'a;b|c$d&&e'"), "a;b|c$d&&e");
        assert_eq!(run_shell("printf '%s\\n' one | tr a-z A-Z"), "ONE\n");
    }

    /// Windows paths reach the command model unchanged: drive letters,
    /// UNC roots and quoted paths with spaces parse into `PathBuf`s
    /// byte-for-byte (both file targets and the ssh key material).
    #[cfg(windows)]
    #[test]
    fn windows_paths_parse_into_commands() {
        assert_eq!(
            parse_line(r#"file push "C:\data dir\f.bin" C:\Users\x\a.txt"#).unwrap(),
            Command::FilePush {
                local: r"C:\data dir\f.bin".into(),
                remote: r"C:\Users\x\a.txt".into()
            }
        );
        assert_eq!(
            parse_line(r"file pull \\server\share\f.bin E:\y.bin").unwrap(),
            Command::FilePull {
                remote: r"\\server\share\f.bin".into(),
                local: r"E:\y.bin".into()
            }
        );
        assert_eq!(
            parse_line(r"ssh root@10.0.0.5:2222 80 key:C:\Users\k\id").unwrap(),
            Command::Ssh {
                user: "root".into(),
                host: "10.0.0.5".into(),
                port: 2222,
                dport: 80,
                auth: Some(SshAuth::Key(r"C:\Users\k\id".into()))
            }
        );
    }

    fn exec_command(line: &str) -> String {
        match parse_line(line).unwrap() {
            Command::Exec { command } => command,
            other => panic!("expected exec command, got {other:?}"),
        }
    }

    #[cfg(unix)]
    fn run_shell(command: &str) -> String {
        let output = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .output()
            .expect("run /bin/sh");
        assert!(
            output.status.success(),
            "shell failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).expect("shell stdout is UTF-8")
    }

    #[test]
    fn parses_ssh() {
        let cmd = parse_line("ssh root@10.0.0.5:2222 80 key:/tmp/id").unwrap();
        assert_eq!(
            cmd,
            Command::Ssh {
                user: "root".into(),
                host: "10.0.0.5".into(),
                port: 2222,
                dport: 80,
                auth: Some(SshAuth::Key("/tmp/id".into()))
            }
        );
    }

    #[test]
    fn rejects_bad_ports_and_commands() {
        assert_eq!(
            parse_line("bind 0").unwrap_err().code,
            ErrorCode::InvalidArgument
        );
        assert_eq!(
            parse_line("bogus").unwrap_err().code,
            ErrorCode::UnknownCommand
        );
        assert!(parse_line("enter").is_err());
        assert!(parse_line("dial 1.2.3.4").is_err());
    }
}
