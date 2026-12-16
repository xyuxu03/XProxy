use std::io::Write;

use clap::{Args as ClapArgs, Subcommand, ValueEnum};

use crate::control::error::ControlError;
use crate::control::jsonl;

#[cfg(target_os = "linux")]
use std::time::Duration;

#[cfg(target_os = "linux")]
use serde_json::json;

#[cfg(target_os = "linux")]
use crate::control::error::ErrorCode;

#[cfg(target_os = "linux")]
use tokio::io::AsyncWriteExt;
#[cfg(target_os = "linux")]
use tokio::net::TcpStream;

#[cfg(target_os = "linux")]
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
#[cfg(target_os = "linux")]
const WRITE_TIMEOUT: Duration = Duration::from_secs(2);

#[cfg(target_os = "linux")]
pub const START_FORWARDING: &[u8] = b"rkon";
#[cfg(target_os = "linux")]
pub const STOP_FORWARDING: &[u8] = b"rkoff";

#[derive(ClapArgs, Debug)]
pub struct Args {
    #[command(subcommand)]
    pub command: CtlCommand,
}

#[derive(Subcommand, Debug)]
pub enum CtlCommand {
    #[command(name = "port-reuse")]
    PortReuse(PortReuseArgs),
}

#[derive(ClapArgs, Debug)]
pub struct PortReuseArgs {
    #[arg(value_enum)]
    pub action: ReuseAction,
    #[arg(long)]
    pub rhost: String,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub rport: u16,
    #[arg(long, value_parser = clap::value_parser!(u16).range(1..))]
    pub lport: Option<u16>,
    #[arg(long)]
    pub json: bool,
}

#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReuseAction {
    Start,
    Stop,
}

impl ReuseAction {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
        }
    }

    #[cfg(target_os = "linux")]
    pub fn magic(self) -> &'static [u8] {
        match self {
            Self::Start => START_FORWARDING,
            Self::Stop => STOP_FORWARDING,
        }
    }
}

pub async fn run(args: Args) -> i32 {
    match args.command {
        CtlCommand::PortReuse(args) => {
            let mut out = std::io::stdout();
            let mut err = std::io::stderr();
            run_port_reuse(&args, &mut out, &mut err).await
        }
    }
}

#[allow(clippy::unused_async)]
pub async fn run_port_reuse<W: Write, E: Write>(
    args: &PortReuseArgs,
    out: &mut W,
    err: &mut E,
) -> i32 {
    #[cfg(not(target_os = "linux"))]
    {
        let cmd = format!("port-reuse {}", args.action.as_str());
        fail(
            args.json,
            &cmd,
            out,
            err,
            ControlError::usage(
                "port-reuse is only supported on Linux: the rkon/rkoff trigger arms iptables \
                 rules owned by a Linux-side listener; this build cannot arm them",
            ),
        )
    }

    #[cfg(target_os = "linux")]
    {
        let cmd = format!("port-reuse {}", args.action.as_str());
        let rhost = normalize_host(&args.rhost);
        if rhost.is_empty() {
            return fail(
                args.json,
                &cmd,
                out,
                err,
                ControlError::usage("--rhost must not be empty"),
            );
        }
        let address = format_host_port(&rhost, args.rport);

        let result = send_trigger(&address, args.action.magic()).await;
        if let Err(error) = result {
            return fail(args.json, &cmd, out, err, error);
        }

        let data = json!({
            "action": args.action.as_str(),
            "rhost": rhost,
            "rport": args.rport,
            "lport": args.lport.unwrap_or(0),
            "address": address,
        });

        if args.json {
            if jsonl::write_ok(out, "ctl", &cmd, &data).is_err() {
                return 1;
            }
        } else if writeln!(
            out,
            "[+] port-reuse {} signal sent to {}",
            args.action.as_str(),
            address
        )
        .is_err()
        {
            return 1;
        }
        0
    }
}

#[cfg(target_os = "linux")]
async fn send_trigger(address: &str, magic: &[u8]) -> Result<(), ControlError> {
    let stream = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect(address))
        .await
        .map_err(|_| {
            ControlError::new(
                ErrorCode::Timeout,
                format!("connect to {address} timed out"),
            )
            .retryable()
        })?
        .map_err(|error| {
            ControlError::new(
                ErrorCode::TransportError,
                format!("connect to {address}: {error}"),
            )
            .retryable()
        })?;

    let mut stream = stream;
    tokio::time::timeout(WRITE_TIMEOUT, stream.write_all(magic))
        .await
        .map_err(|_| {
            ControlError::new(
                ErrorCode::Timeout,
                format!("send port-reuse signal to {address} timed out"),
            )
        })?
        .map_err(|error| {
            ControlError::new(
                ErrorCode::IoError,
                format!("send port-reuse signal to {address}: {error}"),
            )
        })?;

    let _ = stream.shutdown().await;
    Ok(())
}

fn fail<W: Write, E: Write>(
    json: bool,
    cmd: &str,
    out: &mut W,
    err: &mut E,
    error: ControlError,
) -> i32 {
    let _ = writeln!(err, "[-] {}", error.message);
    if json {
        let _ = jsonl::write_err(out, "ctl", cmd, &error);
    }
    error.exit_code()
}

#[cfg(target_os = "linux")]
fn normalize_host(raw: &str) -> String {
    raw.trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_string()
}

#[cfg(target_os = "linux")]
fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(not(target_os = "linux"))]
    #[tokio::test]
    async fn non_linux_refuses_with_usage_error_and_json_envelope() {
        let args = PortReuseArgs {
            action: ReuseAction::Start,
            rhost: "10.1.2.3".into(),
            rport: 80,
            lport: Some(8080),
            json: true,
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_port_reuse(&args, &mut out, &mut err).await;
        assert_eq!(code, 2, "a usage refusal must exit 2");

        let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(value["v"], 1);
        assert_eq!(value["id"], "ctl");
        assert_eq!(value["type"], "result");
        assert_eq!(value["cmd"], "port-reuse start");
        assert_eq!(value["ok"], false);
        assert_eq!(value["error"]["code"], "invalid_argument");
        assert!(value["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("only supported on Linux")));

        let args = PortReuseArgs {
            json: false,
            ..args
        };
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run_port_reuse(&args, &mut out, &mut err).await;
        assert_eq!(code, 2);
        assert!(out.is_empty(), "no success text on stdout");
        assert!(
            String::from_utf8_lossy(&err).contains("[-] port-reuse is only supported on Linux"),
            "the refusal explains itself: {err:?}"
        );
    }

    #[cfg(target_os = "linux")]
    mod linux_trigger {
        use super::*;
        use tokio::io::AsyncReadExt;
        use tokio::net::TcpListener;

        async fn listener() -> (TcpListener, u16) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            (listener, port)
        }

        fn args(action: ReuseAction, port: u16, json: bool) -> PortReuseArgs {
            PortReuseArgs {
                action,
                rhost: "127.0.0.1".into(),
                rport: port,
                lport: Some(8080),
                json,
            }
        }

        #[tokio::test]
        async fn sends_start_and_stop_magic() {
            for action in [ReuseAction::Start, ReuseAction::Stop] {
                let (listener, port) = listener().await;
                let handle = tokio::spawn(async move {
                    let (mut socket, _) = listener.accept().await.unwrap();
                    let mut buf = Vec::new();
                    socket.read_to_end(&mut buf).await.unwrap();
                    buf
                });

                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = run_port_reuse(&args(action, port, false), &mut out, &mut err).await;
                assert_eq!(code, 0, "{}", String::from_utf8_lossy(&err));
                assert_eq!(handle.await.unwrap(), action.magic());
                assert!(String::from_utf8_lossy(&out).contains("signal sent"));
            }
        }

        #[tokio::test]
        async fn json_success_shape() {
            let (listener, port) = listener().await;
            tokio::spawn(async move {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 8];
                let _ = socket.read(&mut buf).await;
            });

            let mut out = Vec::new();
            let mut err = Vec::new();
            let code =
                run_port_reuse(&args(ReuseAction::Start, port, true), &mut out, &mut err).await;
            assert_eq!(code, 0);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(value["v"], 1);
            assert_eq!(value["type"], "result");
            assert_eq!(value["cmd"], "port-reuse start");
            assert_eq!(value["ok"], true);
            assert_eq!(value["data"]["action"], "start");
            assert_eq!(value["data"]["rport"], port);
            assert_eq!(value["data"]["lport"], 8080);
            assert_eq!(value["data"]["address"], format!("127.0.0.1:{port}"));
        }

        #[tokio::test]
        async fn connection_refused_is_transport_error() {
            let (listener, port) = listener().await;
            drop(listener);

            let mut out = Vec::new();
            let mut err = Vec::new();
            let code =
                run_port_reuse(&args(ReuseAction::Stop, port, true), &mut out, &mut err).await;
            assert_eq!(code, 6);
            let value: serde_json::Value = serde_json::from_slice(&out).unwrap();
            assert_eq!(value["ok"], false);
            assert_eq!(value["error"]["code"], "transport_error");
        }

        #[test]
        fn formats_ipv6_hosts() {
            assert_eq!(format_host_port("::1", 80), "[::1]:80");
            assert_eq!(format_host_port("127.0.0.1", 80), "127.0.0.1:80");
            assert_eq!(normalize_host("[::1]"), "::1");
        }
    }
}
