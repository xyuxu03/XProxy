//! XProxy v3 single binary entry point.
//!
//! Subcommands map one-to-one onto the frozen runtime configs:
//!
//! ```text
//! xproxy hub  [--listen host:port | --connect host:port] --passwd string [control flags]
//! xproxy edge (--listen host:port | --connect host:port) --passwd string
//! xproxy ctl port-reuse start|stop --rhost host --rport port [--lport port] [--json]
//! xproxy version
//! ```
//!
//! Exit codes are defined in `docs/design-v3.md` §5 and implemented by
//! [`xproxy::control::ErrorCode`].

use std::future::Future;
use std::path::PathBuf;
use std::time::Duration;

use clap::{Args as ClapArgs, Parser, Subcommand};

use xproxy::control::ControlOptions;
use xproxy::edge::EdgeConfig;
use xproxy::hub::HubConfig;

#[derive(Parser)]
#[command(
    name = "xproxy",
    version = xproxy::VERSION,
    about = "Tree-shaped multi-hop proxy for authorized penetration testing",
    disable_help_subcommand = true
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Start the hub and its control shell.
    Hub(HubArgs),
    /// Start an edge.
    Edge(EdgeArgs),
    /// Utility commands (port-reuse).
    Ctl(xproxy::ctl::Args),
    /// Print version information.
    Version,
}

#[derive(ClapArgs, Debug)]
struct HubArgs {
    /// Listen for edge connections, e.g. 0.0.0.0:9999.
    #[arg(long, value_name = "host:port", conflicts_with = "connect")]
    listen: Option<String>,
    /// Connect to an edge listener, e.g. 10.0.0.5:9999.
    #[arg(long, value_name = "host:port")]
    connect: Option<String>,
    /// Outbound proxy URL for --connect dials:
    /// http://, https://, socks5:// or socks5h:// (userinfo optional).
    #[arg(long, value_name = "URL")]
    proxy: Option<String>,
    /// Shared password for per-hop Noise authentication.
    #[arg(long, value_name = "password")]
    passwd: Option<String>,
    /// Execute command(s) and exit; separate with ';' or newlines.
    #[arg(
        short = 'c',
        long = "command",
        value_name = "commands",
        conflicts_with = "script"
    )]
    command: Option<String>,
    /// Read batch commands from a file.
    #[arg(long, value_name = "file")]
    script: Option<PathBuf>,
    /// Emit machine-readable JSONL on stdout; human output goes to stderr.
    #[arg(long)]
    json: bool,
    /// Keep listeners open after a batch finishes.
    #[arg(long)]
    stay: bool,
    /// Do not print the interactive banner.
    #[arg(long = "no-banner")]
    no_banner: bool,
    /// Wait until at least N edges are connected (shorthand for `wait N`).
    #[arg(long, value_name = "N")]
    wait: Option<usize>,
    /// Timeout for --wait, e.g. 30s (minimum 1s).
    #[arg(long = "wait-timeout", value_name = "DURATION", default_value = "30s", value_parser = parse_duration)]
    wait_timeout: Duration,
    /// Select an edge by id, number or label (shorthand for `enter`).
    #[arg(long = "edge", value_name = "id|number|label")]
    node: Option<String>,
    /// Start SOCKS5 on this port for --edge (shorthand for `proxy socks`).
    #[arg(long, value_name = "port", value_parser = clap::value_parser!(u16).range(1..))]
    socks: Option<u16>,
    /// Forward a hub listener to rhost:rport (shorthand `forward local`).
    #[arg(long = "forward-local", value_name = "rhost:rport:lport")]
    forward_local: Vec<String>,
    /// Forward an edge listener to lhost:lport (shorthand `forward remote`).
    #[arg(long = "forward-remote", value_name = "lhost:lport:rport")]
    forward_remote: Vec<String>,
    /// Link transport: `tcp` (default), `ws`, or `wss`.
    #[arg(long, value_name = "tcp|ws|wss", default_value = "tcp")]
    transport: String,
    /// Reverse-proxy non-Upgrade HTTP requests to this plain-HTTP backend
    /// (http://host:port) instead of the static decoy page. Requires
    /// --listen with --transport ws|wss.
    #[arg(long = "decoy-backend", value_name = "URL")]
    decoy_backend: Option<String>,
    /// TCP keepalive interval; `0s` disables it (default 30s).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    keepalive: Option<Duration>,
    /// Reconnect backoff floor for --connect dials (default 500ms).
    #[arg(long = "retry-min", value_name = "DURATION", value_parser = parse_duration)]
    retry_min: Option<Duration>,
    /// Reconnect backoff ceiling for --connect dials (hub 10s, edge 5s).
    #[arg(long = "retry-max", value_name = "DURATION", value_parser = parse_duration)]
    retry_max: Option<Duration>,
    /// Reconnect attempt cap; 0 means unlimited (default).
    #[arg(long = "retry-count", value_name = "N", value_parser = clap::value_parser!(u32))]
    retry_count: Option<u32>,
    /// TLS material for WSS links (server cert/key for listeners, client
    /// trust material for dials).
    #[command(flatten)]
    tls: TlsArgs,
}

/// TLS options shared by hub and edge (flattened into both arg structs).
///
/// Only meaningful with `--transport wss`; the listener half needs
/// `--tls-cert` + `--tls-key`, the dial half uses the trust flags. mTLS is
/// not exposed on the CLI yet.
#[derive(ClapArgs, Debug, Default)]
struct TlsArgs {
    /// Server certificate chain (PEM) for WSS listeners; requires --tls-key.
    #[arg(long, value_name = "PEM")]
    tls_cert: Option<PathBuf>,
    /// Server private key (PEM) for WSS listeners; requires --tls-cert.
    #[arg(long, value_name = "PEM")]
    tls_key: Option<PathBuf>,
    /// Extra CA bundle (PEM) to trust when dialing WSS; repeatable.
    #[arg(long = "tls-ca", value_name = "PEM")]
    tls_ca: Vec<PathBuf>,
    /// Pin the server certificate by SHA-256 fingerprint (hex); mutually
    /// exclusive with --tls-skip-verify.
    #[arg(long, value_name = "SHA-256")]
    tls_fingerprint: Option<String>,
    /// SNI / certificate-name override for WSS dials.
    #[arg(long, value_name = "NAME")]
    tls_server_name: Option<String>,
    /// Accept any server certificate (self-signed lab use); mutually
    /// exclusive with --tls-fingerprint.
    #[arg(long)]
    tls_skip_verify: bool,
}

#[derive(ClapArgs, Debug)]
struct EdgeArgs {
    /// Listen for a hub connection, e.g. 0.0.0.0:8888.
    #[arg(long, value_name = "host:port", conflicts_with = "connect")]
    listen: Option<String>,
    /// Connect to a hub listener, e.g. 10.0.0.5:9999.
    #[arg(long, value_name = "host:port")]
    connect: Option<String>,
    /// Outbound proxy URL for --connect dials:
    /// http://, https://, socks5:// or socks5h:// (userinfo optional).
    #[arg(long, value_name = "URL")]
    proxy: Option<String>,
    /// Shared password for per-hop Noise authentication.
    #[arg(long, value_name = "password")]
    passwd: Option<String>,
    /// Link transport: `tcp` (default), `ws`, or `wss`.
    #[arg(long, value_name = "tcp|ws|wss", default_value = "tcp")]
    transport: String,
    /// Reverse-proxy non-Upgrade HTTP requests to this plain-HTTP backend
    /// (http://host:port) instead of the static decoy page. Requires
    /// --listen with --transport ws|wss.
    #[arg(long = "decoy-backend", value_name = "URL")]
    decoy_backend: Option<String>,
    /// TCP keepalive interval; `0s` disables it (default 30s).
    #[arg(long, value_name = "DURATION", value_parser = parse_duration)]
    keepalive: Option<Duration>,
    /// Reconnect backoff floor for --connect dials (default 500ms).
    #[arg(long = "retry-min", value_name = "DURATION", value_parser = parse_duration)]
    retry_min: Option<Duration>,
    /// Reconnect backoff ceiling for --connect dials (hub 10s, edge 5s).
    #[arg(long = "retry-max", value_name = "DURATION", value_parser = parse_duration)]
    retry_max: Option<Duration>,
    /// Reconnect attempt cap; 0 means unlimited (default).
    #[arg(long = "retry-count", value_name = "N", value_parser = clap::value_parser!(u32))]
    retry_count: Option<u32>,
    /// TLS material for WSS links (server cert/key for listeners, client
    /// trust material for dials).
    #[command(flatten)]
    tls: TlsArgs,
}

#[tokio::main]
async fn main() {
    let code = match Cli::parse().cmd {
        Cmd::Hub(args) => run_hub(args).await,
        Cmd::Edge(args) => run_edge(args).await,
        Cmd::Ctl(args) => xproxy::ctl::run(args).await,
        Cmd::Version => {
            println!("xproxy {}", xproxy::VERSION);
            0
        }
    };
    std::process::exit(code);
}

async fn run_hub(args: HubArgs) -> i32 {
    let mode = match transport_mode(&args.transport) {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let tls = match build_tls_config(
        mode,
        &args.tls,
        args.listen.is_some(),
        args.connect.is_some(),
    ) {
        Ok(tls) => tls,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let proxy = match build_proxy_config(args.proxy.as_deref(), args.connect.is_some()) {
        Ok(proxy) => proxy,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let decoy = match build_decoy_config(mode, args.listen.is_some(), args.decoy_backend.as_deref())
    {
        Ok(decoy) => decoy,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let keepalive = build_keepalive(args.keepalive);
    let retry = match build_retry_policy(
        RetryRole::Hub,
        args.retry_min,
        args.retry_max,
        args.retry_count,
        args.connect.is_some(),
    ) {
        Ok(retry) => retry,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let transport = xproxy::transport::LinkConfig {
        mode,
        tls,
        proxy,
        decoy,
        keepalive,
        retry,
        ..Default::default()
    };

    let listen = match normalize_listen_for(mode, args.listen.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("[-] invalid --listen address: {error}");
            return 2;
        }
    };
    let connect = match normalize_connect_for(mode, args.connect.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("[-] invalid --connect address: {error}");
            return 2;
        }
    };

    let forward_local = match expand_forwards(&args.forward_local, "local") {
        Ok(commands) => commands,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let forward_remote = match expand_forwards(&args.forward_remote, "remote") {
        Ok(commands) => commands,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };

    let options = ControlOptions {
        command: args.command,
        script: args.script,
        json: args.json,
        stay: args.stay,
        no_banner: args.no_banner,
        wait: args.wait,
        wait_timeout: args.wait_timeout,
        node: args.node,
        socks: args.socks,
        forward_local,
        forward_remote,
        batch: false,
    };
    if let Err(error) = options.validate() {
        eprintln!("[-] {}", error.message);
        return error.exit_code();
    }

    let config = HubConfig {
        listen,
        connect,
        passwd: args.passwd,
        transport,
    };

    run_guarded(xproxy::hub::run_control(config, options)).await
}

async fn run_edge(args: EdgeArgs) -> i32 {
    let mode = match transport_mode(&args.transport) {
        Ok(mode) => mode,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let tls = match build_tls_config(
        mode,
        &args.tls,
        args.listen.is_some(),
        args.connect.is_some(),
    ) {
        Ok(tls) => tls,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let proxy = match build_proxy_config(args.proxy.as_deref(), args.connect.is_some()) {
        Ok(proxy) => proxy,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let decoy = match build_decoy_config(mode, args.listen.is_some(), args.decoy_backend.as_deref())
    {
        Ok(decoy) => decoy,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let keepalive = build_keepalive(args.keepalive);
    let retry = match build_retry_policy(
        RetryRole::Edge,
        args.retry_min,
        args.retry_max,
        args.retry_count,
        args.connect.is_some(),
    ) {
        Ok(retry) => retry,
        Err(error) => {
            eprintln!("[-] {error}");
            return 2;
        }
    };
    let transport = xproxy::transport::LinkConfig {
        mode,
        tls,
        proxy,
        decoy,
        keepalive,
        retry,
        ..Default::default()
    };

    let listen = match normalize_listen_for(mode, args.listen.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("[-] invalid --listen address: {error}");
            return 2;
        }
    };
    let connect = match normalize_connect_for(mode, args.connect.as_deref()) {
        Ok(value) => value,
        Err(error) => {
            eprintln!("[-] invalid --connect address: {error}");
            return 2;
        }
    };

    let config = EdgeConfig {
        listen,
        connect,
        passwd: args.passwd,
        transport,
    };
    run_guarded(xproxy::edge::run(config)).await
}

/// Race a runtime future against SIGINT/SIGTERM and map the exit codes.
async fn run_guarded<F: Future<Output = i32>>(future: F) -> i32 {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigint = match signal(SignalKind::interrupt()) {
            Ok(signal) => signal,
            Err(_) => return future.await,
        };
        let mut sigterm = match signal(SignalKind::terminate()) {
            Ok(signal) => signal,
            Err(_) => return future.await,
        };
        tokio::select! {
            code = future => code,
            _ = sigint.recv() => xproxy::control::EXIT_SIGINT,
            _ = sigterm.recv() => xproxy::control::EXIT_SIGTERM,
        }
    }
    #[cfg(not(unix))]
    {
        future.await
    }
}

fn normalize_opt(raw: Option<&str>) -> Result<Option<String>, String> {
    raw.map(normalize_endpoint).transpose()
}

/// Parse the `--transport` value. `wss` is recognized but rejected with a
/// clear message until TLS material can be configured.
fn transport_mode(raw: &str) -> Result<xproxy::transport::TransportMode, String> {
    match raw.to_ascii_lowercase().as_str() {
        "tcp" => Ok(xproxy::transport::TransportMode::Tcp),
        "ws" => Ok(xproxy::transport::TransportMode::Ws),
        "wss" => Ok(xproxy::transport::TransportMode::Wss),
        other => Err(format!("unknown transport {other:?} (want tcp|ws|wss)")),
    }
}

/// Map CLI TLS flags into the transport TLS config.
///
/// Rules (all reported as usage errors, exit 2):
/// * TLS flags require `--transport wss`;
/// * listeners need a matching `--tls-cert`/`--tls-key` pair (both or
///   neither, and required when a listener is configured);
/// * `--tls-fingerprint` and `--tls-skip-verify` are mutually exclusive
///   (two different trust models - no silent precedence);
/// * referenced files must exist and contain PEM material.
fn build_tls_config(
    mode: xproxy::transport::TransportMode,
    tls: &TlsArgs,
    has_listen: bool,
    has_connect: bool,
) -> Result<xproxy::transport::TlsConfig, String> {
    use xproxy::transport::{TlsClientConfig, TlsConfig, TlsServerConfig};

    let any_tls_flag = tls.tls_cert.is_some()
        || tls.tls_key.is_some()
        || !tls.tls_ca.is_empty()
        || tls.tls_fingerprint.is_some()
        || tls.tls_server_name.is_some()
        || tls.tls_skip_verify;
    if !matches!(mode, xproxy::transport::TransportMode::Wss) {
        if any_tls_flag {
            return Err("--tls-* options require --transport wss".into());
        }
        return Ok(TlsConfig::default());
    }

    // Server half: a matching cert/key pair, required for listeners.
    match (&tls.tls_cert, &tls.tls_key) {
        (Some(cert), Some(key)) => {
            check_pem_file(cert, "certificate")?;
            check_pem_file(key, "private key")?;
        }
        (None, None) => {
            if has_listen {
                return Err("--transport wss listener requires --tls-cert and --tls-key".into());
            }
        }
        _ => {
            return Err("--tls-cert and --tls-key must be provided together".into());
        }
    }
    if (tls.tls_cert.is_some() || tls.tls_key.is_some()) && !has_listen {
        return Err(
            "--tls-cert/--tls-key configure a WSS listener; nothing to listen on (pass --listen)"
                .into(),
        );
    }

    // Client half: fingerprint and skip-verify are different trust models and
    // must never be silently combined.
    if tls.tls_fingerprint.is_some() && tls.tls_skip_verify {
        return Err(
            "--tls-fingerprint and --tls-skip-verify are mutually exclusive (pick one trust mode)"
                .into(),
        );
    }
    let client = if has_connect {
        for ca in &tls.tls_ca {
            check_pem_file(ca, "CA bundle")?;
        }
        if let Some(fingerprint) = &tls.tls_fingerprint {
            if xproxy::transport::parse_fingerprint(fingerprint).is_none() {
                return Err(format!(
                    "invalid --tls-fingerprint {fingerprint:?}: want 64 hex digits"
                ));
            }
        }
        Some(TlsClientConfig {
            skip_verify: tls.tls_skip_verify,
            ca_files: tls.tls_ca.clone(),
            server_name: tls.tls_server_name.clone(),
            fingerprint: tls.tls_fingerprint.clone(),
            ..TlsClientConfig::default()
        })
    } else {
        if !tls.tls_ca.is_empty() {
            return Err("--tls-ca applies to WSS dials; nothing to dial (pass --connect)".into());
        }
        if tls.tls_fingerprint.is_some() || tls.tls_skip_verify || tls.tls_server_name.is_some() {
            return Err(
                "--tls-fingerprint/--tls-skip-verify/--tls-server-name apply to WSS dials; nothing to dial (pass --connect)".into(),
            );
        }
        None
    };

    let server = match (&tls.tls_cert, &tls.tls_key) {
        (Some(cert), Some(key)) => Some(TlsServerConfig {
            cert_file: cert.clone(),
            key_file: key.clone(),
            ..TlsServerConfig::default()
        }),
        _ => None,
    };

    Ok(TlsConfig { client, server })
}

/// Validate `--proxy` and build the transport proxy config.
///
/// `--proxy` only applies to outbound `--connect` dials; a listener-only or
/// connect-less invocation is a usage error (exit 2). Invalid schemes/URLs are
/// rejected here, before any listener or dial is opened.
fn build_proxy_config(
    raw: Option<&str>,
    has_connect: bool,
) -> Result<Option<xproxy::transport::ProxyConfig>, String> {
    let Some(raw) = raw else {
        return Ok(None);
    };
    if !has_connect {
        return Err("--proxy requires --connect (it applies to outbound dials only)".into());
    }
    xproxy::transport::ProxyConfig::parse(raw)
        .map(Some)
        .map_err(|error| format!("invalid --proxy URL: {error}"))
}

/// Role-specific reconnect defaults used when no explicit retry policy is
/// supplied. These match the pre-CLI runtime behavior and must not inherit
/// `LinkConfig`'s library defaults.
#[derive(Clone, Copy, Debug)]
enum RetryRole {
    Hub,
    Edge,
}

impl RetryRole {
    fn default_max(self) -> Duration {
        match self {
            Self::Hub => Duration::from_secs(10),
            Self::Edge => Duration::from_secs(5),
        }
    }
}

/// `--keepalive` mapping: omitted keeps the existing 30s default, `0s`
/// disables it, and every other value is passed through.
fn build_keepalive(value: Option<Duration>) -> Option<Duration> {
    match value {
        None => Some(Duration::from_secs(30)),
        Some(value) if value.is_zero() => None,
        Some(value) => Some(value),
    }
}

/// Build the optional reconnect policy from the CLI flags.
///
/// No retry flag means `None`, preserving the runtime's role-specific legacy
/// fallback. Any retry flag constructs a policy, filling unspecified values
/// from the role defaults. Retry flags are usage errors without `--connect`.
fn build_retry_policy(
    role: RetryRole,
    retry_min: Option<Duration>,
    retry_max: Option<Duration>,
    retry_count: Option<u32>,
    has_connect: bool,
) -> Result<Option<xproxy::transport::RetryPolicy>, String> {
    if retry_min.is_none() && retry_max.is_none() && retry_count.is_none() {
        return Ok(None);
    }
    if !has_connect {
        return Err(
            "--retry-min/--retry-max/--retry-count require --connect (they apply to outbound dials only)"
                .into(),
        );
    }

    let initial = retry_min.unwrap_or(Duration::from_millis(500));
    let max = retry_max.unwrap_or_else(|| role.default_max());
    if initial.is_zero() {
        return Err("--retry-min must be greater than 0".into());
    }
    if max.is_zero() {
        return Err("--retry-max must be greater than 0".into());
    }
    if max < initial {
        return Err("--retry-max must be greater than or equal to --retry-min".into());
    }

    Ok(Some(xproxy::transport::RetryPolicy {
        initial,
        max,
        factor: 2.0,
        jitter: 0.0,
        // 0 means unlimited; omitted also means unlimited.
        max_attempts: retry_count.filter(|count| *count > 0),
    }))
}

/// Map the `--decoy-backend` flag onto the transport decoy config.
///
/// Rules (all reported as usage errors, exit 2):
/// * the flag requires `--transport ws` or `wss` (TCP has no HTTP surface);
/// * it configures a listener, so `--listen` must be present;
/// * the URL must be a plain `http://host:port` authority (no path, query,
///   fragment or userinfo; `https` backends are not supported yet).
///
/// Without the flag the static decoy page is kept, unchanged.
fn build_decoy_config(
    mode: xproxy::transport::TransportMode,
    has_listen: bool,
    backend: Option<&str>,
) -> Result<xproxy::transport::DecoyConfig, String> {
    use xproxy::transport::{DecoyBackend, DecoyConfig};
    let Some(url) = backend else {
        return Ok(DecoyConfig::default());
    };
    if !matches!(
        mode,
        xproxy::transport::TransportMode::Ws | xproxy::transport::TransportMode::Wss
    ) {
        return Err("--decoy-backend requires --transport ws or wss".into());
    }
    if !has_listen {
        return Err(
            "--decoy-backend configures a listener; nothing to listen on (pass --listen)".into(),
        );
    }
    let backend = DecoyBackend::parse(url).map_err(|error| error.to_string())?;
    Ok(DecoyConfig {
        backend: Some(backend),
        ..DecoyConfig::default()
    })
}

/// Usage-time sanity check: the file exists, is readable and holds PEM text.
fn check_pem_file(path: &std::path::Path, what: &str) -> Result<(), String> {
    let bytes = std::fs::read(path)
        .map_err(|error| format!("cannot read {what} {}: {error}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    if !text.contains("-----BEGIN ") {
        return Err(format!(
            "{} {} does not look like a PEM file",
            what,
            path.display()
        ));
    }
    Ok(())
}

/// Listen addresses are always `host:port`; WS/WSS additionally reject URL
/// schemes that would silently end up in the bind call. TCP is unchanged.
fn normalize_listen_for(
    mode: xproxy::transport::TransportMode,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let normalized = normalize_opt(raw)?;
    match mode {
        xproxy::transport::TransportMode::Tcp => Ok(normalized),
        _ => match &normalized {
            Some(addr) if addr.contains("://") => Err(
                "listen address must be host:port without a URL scheme (the scheme comes from --transport)"
                    .into(),
            ),
            _ => Ok(normalized),
        },
    }
}

/// Dial addresses: TCP keeps the existing `host:port` normalization; WS/WSS
/// accept `ws(s)://host[:port][/path]` (path preserved) or bare `host:port`,
/// and reject mismatched or unknown schemes.
fn normalize_connect_for(
    mode: xproxy::transport::TransportMode,
    raw: Option<&str>,
) -> Result<Option<String>, String> {
    let raw = match raw {
        None => return Ok(None),
        Some(raw) => raw,
    };
    match mode {
        xproxy::transport::TransportMode::Tcp => normalize_endpoint(raw).map(Some),
        _ => {
            let cfg = xproxy::transport::LinkConfig {
                mode,
                ..Default::default()
            };
            cfg.normalize_connect_address(raw)
                .map(Some)
                .map_err(|e| e.to_string())
        }
    }
}

/// Expand repeatable `--forward-local`/`--forward-remote` specs into commands.
///
/// Each spec is `host:port:port`; the command name selects which port is the
/// listener. IPv4 (or a hostname without colons) is required because `:` is the
/// field separator; use `-c` for bracketed IPv6.
fn expand_forwards(specs: &[String], kind: &str) -> Result<Vec<String>, String> {
    specs
        .iter()
        .map(|spec| {
            let parts: Vec<&str> = spec.split(':').collect();
            if parts.len() != 3 || parts.iter().any(|part| part.is_empty()) {
                return Err(format!(
                    "--forward-{kind} wants host:port:port, got {spec:?}"
                ));
            }
            Ok(format!(
                "forward {kind} {} {} {}",
                parts[0], parts[1], parts[2]
            ))
        })
        .collect()
}

fn normalize_endpoint(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("want host:port".into());
    }
    let (host, port) = if let Some(rest) = raw.strip_prefix('[') {
        let (host, tail) = rest
            .split_once(']')
            .ok_or_else(|| "want [ipv6]:port".to_string())?;
        let port = tail
            .strip_prefix(':')
            .ok_or_else(|| "want [ipv6]:port".to_string())?;
        (host.to_string(), port)
    } else {
        let (host, port) = raw
            .rsplit_once(':')
            .ok_or_else(|| "want host:port".to_string())?;
        (host.to_string(), port)
    };
    if host.is_empty() {
        return Err("host must not be empty".into());
    }
    let port: u16 = port
        .parse()
        .map_err(|_| "port must be between 1 and 65535".to_string())?;
    if port == 0 {
        return Err("port must be between 1 and 65535".into());
    }
    Ok(if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    })
}

fn parse_duration(raw: &str) -> Result<Duration, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Err("duration must not be empty".into());
    }
    let split = raw
        .find(|c: char| !c.is_ascii_digit() && c != '.')
        .unwrap_or(raw.len());
    let (number, unit) = raw.split_at(split);
    let value: f64 = number
        .parse()
        .map_err(|_| format!("invalid duration {raw:?}"))?;
    let seconds = match unit {
        "" | "s" => value,
        "ms" => value / 1_000.0,
        "m" => value * 60.0,
        "h" => value * 3_600.0,
        _ => {
            return Err(format!(
                "invalid duration unit {unit:?} (want s, ms, m or h)"
            ))
        }
    };
    if !seconds.is_finite() || seconds < 0.0 {
        return Err(format!("invalid duration {raw:?}"));
    }
    Ok(Duration::from_secs_f64(seconds))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_endpoints() {
        assert_eq!(normalize_endpoint(" 1.2.3.4:80 ").unwrap(), "1.2.3.4:80");
        assert_eq!(normalize_endpoint("[::1]:80").unwrap(), "[::1]:80");
        assert!(normalize_endpoint("host").is_err());
        assert!(normalize_endpoint(":80").is_err());
        assert!(normalize_endpoint("host:0").is_err());
        assert!(normalize_endpoint("host:99999").is_err());
    }

    #[test]
    fn parses_transport_modes() {
        use xproxy::transport::TransportMode;
        assert!(matches!(transport_mode("tcp").unwrap(), TransportMode::Tcp));
        assert!(matches!(transport_mode("WS").unwrap(), TransportMode::Ws));
        // wss is now a real mode (TLS options validated separately).
        assert!(matches!(transport_mode("wss").unwrap(), TransportMode::Wss));
        assert!(transport_mode("quic").is_err());
    }

    #[test]
    fn ws_connect_addresses_are_validated() {
        use xproxy::transport::TransportMode;
        let cfg = xproxy::transport::LinkConfig {
            mode: TransportMode::Ws,
            ..Default::default()
        };
        // URL form preserved verbatim, path intact.
        assert_eq!(
            cfg.normalize_connect_address("ws://10.0.0.5:9999/sub")
                .unwrap(),
            "ws://10.0.0.5:9999/sub"
        );
        // Bare host:port canonicalized (default port applies when omitted).
        assert_eq!(
            cfg.normalize_connect_address("10.0.0.5:9999").unwrap(),
            "10.0.0.5:9999"
        );
        assert_eq!(
            cfg.normalize_connect_address("example.test").unwrap(),
            "example.test:80"
        );
        assert_eq!(
            cfg.normalize_connect_address("[2001:db8::1]:9000").unwrap(),
            "[2001:db8::1]:9000"
        );
        // Mismatched / unknown schemes rejected.
        assert!(cfg
            .normalize_connect_address("wss://10.0.0.5:9999")
            .is_err());
        assert!(cfg
            .normalize_connect_address("http://10.0.0.5:9999")
            .is_err());
        assert!(cfg.normalize_connect_address("10.0.0.5:0").is_err());
        // TCP unchanged: bare form only.
        let tcp = xproxy::transport::LinkConfig {
            mode: TransportMode::Tcp,
            ..Default::default()
        };
        assert_eq!(
            tcp.normalize_connect_address("10.0.0.5:9999").unwrap(),
            "10.0.0.5:9999"
        );
        assert!(tcp.normalize_connect_address("ws://10.0.0.5:9999").is_err());
    }

    #[test]
    fn ws_listen_addresses_reject_schemes() {
        use xproxy::transport::TransportMode;
        let cfg = xproxy::transport::LinkConfig {
            mode: TransportMode::Ws,
            ..Default::default()
        };
        cfg.validate_listen_address("127.0.0.1:9000").unwrap();
        assert!(cfg.validate_listen_address("ws://127.0.0.1:9000").is_err());
        // TCP listen stays on the existing normalization path (no new checks).
        let tcp = xproxy::transport::LinkConfig {
            mode: TransportMode::Tcp,
            ..Default::default()
        };
        tcp.validate_listen_address("127.0.0.1:9000").unwrap();
    }

    #[test]
    fn expands_forward_shorthand() {
        assert_eq!(
            expand_forwards(&["10.0.0.5:80:18080".to_string()], "local").unwrap(),
            vec!["forward local 10.0.0.5 80 18080"]
        );
        assert_eq!(
            expand_forwards(&["10.0.0.5:80:18081".to_string()], "remote").unwrap(),
            vec!["forward remote 10.0.0.5 80 18081"]
        );
        assert!(expand_forwards(&["10.0.0.5:80".to_string()], "local").is_err());
        assert!(expand_forwards(&[":80:18080".to_string()], "local").is_err());
    }

    #[test]
    fn decoy_backend_flag_validation() {
        use xproxy::transport::TransportMode;

        // TCP has no HTTP surface for a decoy.
        let error = build_decoy_config(TransportMode::Tcp, true, Some("http://127.0.0.1:8080"))
            .unwrap_err();
        assert!(error.contains("--transport ws or wss"), "{error}");

        // The flag configures a listener; there must be one.
        let error = build_decoy_config(TransportMode::Ws, false, Some("http://127.0.0.1:8080"))
            .unwrap_err();
        assert!(error.contains("--listen"), "{error}");

        // https backends are explicitly unsupported in this version.
        let error =
            build_decoy_config(TransportMode::Ws, true, Some("https://example.test")).unwrap_err();
        assert!(error.contains("http://"), "{error}");

        // Paths, queries, fragments, userinfo and malformed ports are rejected.
        for url in [
            "http://example.test/base",
            "http://example.test/?a=1",
            "http://example.test/#f",
            "http://user:pass@example.test",
            "http://",
            "http://[::1",
            "http://host:0",
            "http://host:99999",
            "example.test:8080",
            // Garbage after the closing bracket is rejected, not dropped.
            "http://[::1]junk",
            "http://[::1]:80x",
            // Bracketed authorities must be real IPv6 addresses.
            "http://[zz::1]:80",
            "http://[999.1.1.1]:80",
            // Host characters that cannot appear in a valid authority.
            "http://exa mple.test",
            "http://back\\slash.test",
            "http://host%zone.test",
        ] {
            assert!(
                build_decoy_config(TransportMode::Ws, true, Some(url)).is_err(),
                "{url} must be rejected"
            );
        }

        // Valid forms parse into host/port.
        let config = build_decoy_config(TransportMode::Wss, true, Some("http://127.0.0.1:8080"))
            .expect("valid decoy backend");
        let backend = config.backend.expect("backend set");
        assert_eq!(backend.host, "127.0.0.1");
        assert_eq!(backend.port, 8080);

        let config = build_decoy_config(TransportMode::Ws, true, Some("http://example.test"))
            .expect("default port");
        let backend = config.backend.expect("backend set");
        assert_eq!(backend.port, 80);

        let config = build_decoy_config(TransportMode::Ws, true, Some("http://[::1]:9000"))
            .expect("bracketed ipv6");
        let backend = config.backend.expect("backend set");
        assert_eq!(backend.host, "::1");
        assert_eq!(backend.port, 9000);

        // Without the flag the static decoy page is kept unchanged.
        let config = build_decoy_config(TransportMode::Ws, true, None).unwrap();
        assert!(config.backend.is_none());
        assert!(config.enabled);
    }

    #[test]
    fn parses_durations() {
        assert_eq!(parse_duration("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("30").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_duration("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert!(parse_duration("1d").is_err());
        assert!(parse_duration("").is_err());
    }

    #[test]
    fn proxy_cli_requires_connect() {
        let error = build_proxy_config(Some("http://127.0.0.1:8080"), false).unwrap_err();
        assert!(error.contains("--connect"), "{error}");
        assert!(build_proxy_config(None, false).unwrap().is_none());
        assert!(build_proxy_config(None, true).unwrap().is_none());
    }

    #[test]
    fn proxy_cli_accepts_supported_schemes() {
        for url in [
            "http://127.0.0.1:8080",
            "http://[::1]",
            "https://proxy.local:3128",
            "socks5://127.0.0.1:1080",
            "socks5h://proxy.local:1080",
            "http://alice:s3cret@proxy.local:8080",
            "socks5://alice:s3cret@127.0.0.1:1080",
        ] {
            let cfg = build_proxy_config(Some(url), true).unwrap().unwrap();
            assert_eq!(cfg.url, url);
        }
    }

    #[test]
    fn proxy_cli_rejects_bad_urls_without_leaking_credentials() {
        for url in [
            "ftp://alice:s3cret@127.0.0.1:8080",
            "not-a-url",
            "http://alice:s3cret@:80",
            "socks5://alice:s3cret@[::1",
            "http://127.0.0.1:0",
            "http://[::1]junk",
            "http://[::1]junk:80",
            "http://[not-ipv6]:80",
            "http://proxy.local/path",
            "http://proxy.local?query",
            "http://proxy.local#fragment",
            "http://proxy.local\\evil:80",
            "http://proxy local:80",
            "http://::1:80",
            "http://alice:s3cret@[::1]junk",
            "http://alice:s3cret@proxy.local/path",
            "http://alice:s3cret@proxy.local\\evil:80",
            "alice:s3cret@ftp://proxy.local:80",
        ] {
            let error = build_proxy_config(Some(url), true).unwrap_err();
            assert!(!error.contains("alice"), "{url}: {error}");
            assert!(!error.contains("s3cret"), "{url}: {error}");
        }
    }

    #[test]
    fn proxy_cli_debug_is_redacted() {
        let cfg = build_proxy_config(Some("http://alice:s3cret@proxy.local:3128"), true)
            .unwrap()
            .unwrap();
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("alice"), "{debug}");
        assert!(!debug.contains("s3cret"), "{debug}");
        assert!(debug.contains("[redacted]"), "{debug}");
        assert!(debug.contains("proxy.local:3128"), "{debug}");
    }

    #[test]
    fn tunable_flags_parse_through_cli() {
        let cli = Cli::try_parse_from([
            "xproxy",
            "hub",
            "--connect",
            "127.0.0.1:1",
            "--passwd",
            "test",
            "--keepalive",
            "0s",
            "--retry-min",
            "250ms",
            "--retry-max",
            "8s",
            "--retry-count",
            "5",
        ])
        .expect("hub tunables parse");
        let Cmd::Hub(hub) = cli.cmd else {
            panic!("expected hub subcommand");
        };
        assert_eq!(hub.keepalive, Some(Duration::ZERO));
        assert_eq!(hub.retry_min, Some(Duration::from_millis(250)));
        assert_eq!(hub.retry_max, Some(Duration::from_secs(8)));
        assert_eq!(hub.retry_count, Some(5));

        let cli = Cli::try_parse_from([
            "xproxy",
            "edge",
            "--connect",
            "127.0.0.1:1",
            "--passwd",
            "test",
            "--keepalive",
            "45s",
        ])
        .expect("edge keepalive parses");
        let Cmd::Edge(edge) = cli.cmd else {
            panic!("expected edge subcommand");
        };
        assert_eq!(edge.keepalive, Some(Duration::from_secs(45)));
        assert!(edge.retry_min.is_none());
    }

    #[tokio::test]
    async fn retry_flags_listen_only_exit_2_before_network() {
        let hub_cli = Cli::try_parse_from([
            "xproxy",
            "hub",
            "--listen",
            "127.0.0.1:0",
            "--passwd",
            "test",
            "--retry-min",
            "1s",
        ])
        .expect("hub listen-only retry flags parse");
        let Cmd::Hub(hub) = hub_cli.cmd else {
            panic!("expected hub");
        };
        assert_eq!(run_hub(hub).await, 2);

        let edge_cli = Cli::try_parse_from([
            "xproxy",
            "edge",
            "--listen",
            "127.0.0.1:0",
            "--passwd",
            "test",
            "--retry-count",
            "3",
        ])
        .expect("edge listen-only retry flags parse");
        let Cmd::Edge(edge) = edge_cli.cmd else {
            panic!("expected edge");
        };
        assert_eq!(run_edge(edge).await, 2);
    }

    #[test]
    fn keepalive_cli_mapping() {
        assert_eq!(build_keepalive(None), Some(Duration::from_secs(30)));
        assert_eq!(
            build_keepalive(Some(parse_duration("0s").unwrap())),
            None,
            "0s disables keepalive"
        );
        assert_eq!(
            build_keepalive(Some(parse_duration("45s").unwrap())),
            Some(Duration::from_secs(45))
        );
        assert_eq!(
            build_keepalive(Some(parse_duration("500ms").unwrap())),
            Some(Duration::from_millis(500))
        );
    }

    #[test]
    fn retry_cli_defaults_are_none_and_role_specific() {
        assert!(build_retry_policy(RetryRole::Hub, None, None, None, true)
            .unwrap()
            .is_none());
        assert!(build_retry_policy(RetryRole::Edge, None, None, None, true)
            .unwrap()
            .is_none());
        assert!(xproxy::transport::LinkConfig::default().retry.is_none());

        let hub = build_retry_policy(RetryRole::Hub, None, None, Some(1), true)
            .unwrap()
            .expect("retry-count constructs a policy");
        assert_eq!(hub.initial, Duration::from_millis(500));
        assert_eq!(hub.max, Duration::from_secs(10));
        assert_eq!(hub.factor, 2.0);
        assert_eq!(hub.jitter, 0.0);
        assert_eq!(hub.max_attempts, Some(1));

        let edge = build_retry_policy(RetryRole::Edge, None, None, Some(1), true)
            .unwrap()
            .expect("retry-count constructs a policy");
        assert_eq!(edge.max, Duration::from_secs(5));
        assert_ne!(edge.max, Duration::from_secs(30));
    }

    #[test]
    fn retry_cli_individual_flags_and_count() {
        let min_only = build_retry_policy(
            RetryRole::Edge,
            Some(Duration::from_secs(2)),
            None,
            None,
            true,
        )
        .unwrap()
        .expect("retry-min constructs a policy");
        assert_eq!(min_only.initial, Duration::from_secs(2));
        assert_eq!(min_only.max, Duration::from_secs(5), "role default max");

        let max_only = build_retry_policy(
            RetryRole::Hub,
            None,
            Some(Duration::from_secs(3)),
            None,
            true,
        )
        .unwrap()
        .expect("retry-max constructs a policy");
        assert_eq!(max_only.initial, Duration::from_millis(500));
        assert_eq!(max_only.max, Duration::from_secs(3));

        let unlimited = build_retry_policy(RetryRole::Edge, None, None, Some(0), true)
            .unwrap()
            .expect("retry-count 0 constructs a policy");
        assert_eq!(unlimited.max_attempts, None, "0 means unlimited");
        assert_eq!(unlimited.max, Duration::from_secs(5));

        let limited = build_retry_policy(RetryRole::Hub, None, None, Some(7), true)
            .unwrap()
            .expect("retry-count N constructs a policy");
        assert_eq!(limited.max_attempts, Some(7));
    }

    #[test]
    fn retry_cli_requires_connect_and_validates_bounds() {
        for role in [RetryRole::Hub, RetryRole::Edge] {
            let error = build_retry_policy(role, None, None, Some(1), false).unwrap_err();
            assert!(error.contains("--connect"), "{error}");
            let error =
                build_retry_policy(role, Some(Duration::ZERO), None, None, true).unwrap_err();
            assert!(error.contains("--retry-min"), "{error}");
            let error =
                build_retry_policy(role, None, Some(Duration::ZERO), None, true).unwrap_err();
            assert!(error.contains("--retry-max"), "{error}");
            let error = build_retry_policy(
                role,
                Some(Duration::from_secs(5)),
                Some(Duration::from_secs(1)),
                None,
                true,
            )
            .unwrap_err();
            assert!(error.contains("--retry-max"), "{error}");
        }

        // The edge default ceiling is 5s, so a 10s floor is invalid without
        // an explicit larger maximum.
        let error = build_retry_policy(
            RetryRole::Edge,
            Some(Duration::from_secs(10)),
            None,
            None,
            true,
        )
        .unwrap_err();
        assert!(error.contains("--retry-max"), "{error}");
    }
}
