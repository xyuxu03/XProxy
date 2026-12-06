//! Shared helpers for the binary-level control/SOCKS end-to-end tests.
#![allow(dead_code)]

use std::path::Path;
use std::sync::{Arc, Mutex};

use serde_json::Value;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, ChildStdout};
use tokio::task::JoinHandle;

pub struct ReadyState {
    pub wait_ok: bool,
    pub topology_ok: bool,
    pub enter_ok: bool,
    pub socks_ok: bool,
    pub listen: String,
    pub results: Vec<Value>,
}

pub async fn read_json_line(reader: &mut BufReader<ChildStdout>) -> Result<Value, String> {
    let mut line = String::new();
    let read = reader
        .read_line(&mut line)
        .await
        .map_err(|error| format!("read hub stdout: {error}"))?;
    if read == 0 {
        return Err("hub stdout closed".to_string());
    }
    serde_json::from_str(line.trim())
        .map_err(|error| format!("non-JSON hub stdout line {line:?}: {error}"))
}

pub async fn read_until_ready(reader: &mut BufReader<ChildStdout>) -> Result<ReadyState, String> {
    let mut state = ReadyState {
        wait_ok: false,
        topology_ok: false,
        enter_ok: false,
        socks_ok: false,
        listen: String::new(),
        results: Vec::new(),
    };

    loop {
        let value = read_json_line(reader).await?;

        if value["type"] == "event" && value["event"] == "ready" {
            state.listen = value["data"]["listen"]
                .as_str()
                .ok_or_else(|| format!("ready event missing listen: {value}"))?
                .to_string();
            return Ok(state);
        }

        if value["type"] != "result" {
            continue;
        }

        let cmd = value["cmd"].as_str().unwrap_or_default();
        let ok = value["ok"].as_bool().unwrap_or(false);
        if !ok && matches!(cmd, "wait" | "topo" | "topology" | "enter" | "proxy socks") {
            return Err(format!("{cmd} failed: {value}"));
        }
        match cmd {
            "wait" => state.wait_ok = ok,
            "topo" | "topology" => state.topology_ok = ok,
            "enter" => state.enter_ok = ok,
            "proxy socks" => state.socks_ok = ok,
            _ => {}
        }
        state.results.push(value);
    }
}

pub fn free_ports(count: usize) -> Vec<u16> {
    let listeners: Vec<std::net::TcpListener> = (0..count)
        .map(|_| std::net::TcpListener::bind("127.0.0.1:0").expect("bind free loopback port"))
        .collect();
    listeners
        .iter()
        .map(|listener| listener.local_addr().expect("free port address").port())
        .collect()
}

fn read_log(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap_or_else(|error| format!("<unreadable: {error}>"))
}

pub fn logs(hub: &Path, edges: &[&Path]) -> String {
    let mut out = format!("--- hub stderr ---\n{}", read_log(hub));
    for (index, edge) in edges.iter().enumerate() {
        out.push_str(&format!(
            "\n--- edge{} stderr ---\n{}",
            index + 1,
            read_log(edge)
        ));
    }
    out
}

pub async fn stop_all(hub: &mut Child, edges: &mut [&mut Child], server: JoinHandle<()>) {
    for edge in edges.iter_mut() {
        let _ = edge.kill().await;
        let _ = edge.wait().await;
    }
    let _ = hub.kill().await;
    let _ = hub.wait().await;
    server.abort();
}

// ---------------------------------------------------------------------------
// real --decoy-backend helpers

#[derive(Debug)]
pub struct RecordedRequest {
    pub head: String,
    pub body: Vec<u8>,
}

pub type Responder = Arc<dyn Fn(&RecordedRequest) -> Vec<u8> + Send + Sync>;

/// Dial budget for the refused-port probe: a candidate only counts as
/// provably refused when the refusal lands within this window, matching the
/// budgets the consuming tests use for backend dials.
#[cfg(not(target_os = "windows"))]
pub const REFUSAL_PROBE_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(500);

/// (Unix only) Find a loopback port that provably refuses connections.
///
/// Binding an ephemeral port (0) and releasing it is NOT deterministic:
/// the freed port returns to the dynamic-port pool shared by every
/// concurrent port-0 listener, so another test's silent listener can claim it
/// and the decoy dial then *succeeds*, turning an expected 502 into a 504
/// regardless of the connect budget. Instead this probes fixed low ports —
/// outside the ephemeral range, which port-0 listeners never pick — and
/// accepts a candidate only when a direct dial is refused immediately.
/// Windows must NOT use this probe: its CI runners drop low-port dials
/// entirely (job 145968807940 timed out on all candidates), so Windows uses
/// the `0.0.0.0` fixture from [`find_unreachable_backend_url`] instead.
#[cfg(not(target_os = "windows"))]
pub async fn find_refused_port() -> u16 {
    // Well-known services that are never listening in CI, led by discard (9)
    // and echo (7). Connecting to low ports needs no privilege anywhere.
    const CANDIDATES: [u16; 8] = [9, 7, 1, 19, 17, 13, 11, 79];
    let mut skipped: Vec<String> = Vec::new();
    for port in CANDIDATES {
        let attempt = tokio::time::timeout(
            REFUSAL_PROBE_TIMEOUT,
            tokio::net::TcpStream::connect(("127.0.0.1", port)),
        )
        .await;
        match attempt {
            // The only acceptable outcome: an immediate refusal — exactly what
            // the backend dial under test will observe moments later.
            Ok(Err(error)) if error.kind() == std::io::ErrorKind::ConnectionRefused => {
                return port;
            }
            Ok(Ok(_)) => skipped.push(format!("{port}: something is listening")),
            Ok(Err(error)) => skipped.push(format!("{port}: unexpected error {error}")),
            Err(_) => skipped.push(format!(
                "{port}: no refusal within {REFUSAL_PROBE_TIMEOUT:?} (ambiguous)"
            )),
        }
    }
    panic!(
        "no provably-refused loopback port found (probed {CANDIDATES:?} with \
         {REFUSAL_PROBE_TIMEOUT:?}): {}",
        skipped.join("; ")
    );
}

/// Full `--decoy-backend` URL the decoy proxy deterministically cannot reach,
/// returned verbatim so callers must not rewrite the authority (the Windows
/// fixture host is `0.0.0.0` and must never be swapped for loopback).
///
/// * Windows: `http://0.0.0.0:9`. Connecting to the unspecified address fails
///   immediately with os error 10049 / WSAEADDRNOTAVAIL
///   (`ErrorKind::AddrNotAvailable`) — CI-verified, independent of firewall
///   state or refusal timing, and NOT ConnectionRefused. The refusal probe
///   is unusable there because the CI runners drop low-port dials entirely
///   (job 145968807940 timed out on all probe candidates).
/// * Unix: a probe-certified low port (`http://127.0.0.1:<port>`) that
///   refuses immediately with ECONNREFUSED; `0.0.0.0` would hit loopback
///   there and is not deterministic.
pub async fn find_unreachable_backend_url() -> String {
    #[cfg(target_os = "windows")]
    {
        "http://0.0.0.0:9".to_string()
    }
    #[cfg(not(target_os = "windows"))]
    {
        format!("http://127.0.0.1:{}", find_refused_port().await)
    }
}

/// A loopback HTTP origin for the decoy backend: one connection per request,
/// records every request (head + body) and answers via `responder`.
pub async fn spawn_decoy_backend(
    responder: Responder,
) -> (u16, Arc<Mutex<Vec<RecordedRequest>>>, JoinHandle<()>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind decoy backend");
    let port = listener.local_addr().expect("backend address").port();
    let recorded: Arc<Mutex<Vec<RecordedRequest>>> = Arc::new(Mutex::new(Vec::new()));
    let sink = Arc::clone(&recorded);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let responder = Arc::clone(&responder);
            let sink = Arc::clone(&sink);
            tokio::spawn(async move {
                use tokio::io::{AsyncReadExt, AsyncWriteExt};
                let mut buf: Vec<u8> = Vec::new();
                let mut chunk = [0u8; 1024];
                let head_end = loop {
                    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => n,
                    };
                    buf.extend_from_slice(&chunk[..n]);
                };
                let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
                let content_length: usize = head
                    .lines()
                    .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
                    .and_then(|line| line.split(':').nth(1))
                    .and_then(|value| value.trim().parse().ok())
                    .unwrap_or(0);
                let mut body = buf[head_end..].to_vec();
                while body.len() < content_length {
                    let n = match sock.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(n) => n,
                    };
                    body.extend_from_slice(&chunk[..n]);
                }
                body.truncate(content_length);
                let record = RecordedRequest { head, body };
                let response = responder(&record);
                // Record before answering so a client that saw the response can
                // immediately assert on the recorded request.
                sink.lock().expect("record lock").push(record);
                let _ = sock.write_all(&response).await;
                let _ = sock.shutdown().await;
            });
        }
    });
    (port, recorded, server)
}

/// curl without `--fail`: returns the HTTP status code, the body and the raw
/// response text (headers included) so error statuses (500/502/413) and
/// header hygiene can both be asserted.
pub async fn run_curl_probe(extra: &[&str]) -> Result<(u16, String, String), String> {
    let mut command = tokio::process::Command::new("curl");
    command.args(["--silent", "--show-error", "--max-time", "15", "-i"]);
    command.args(extra);
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        command.stdin(std::process::Stdio::null()).output(),
    )
    .await
    .map_err(|_| "curl timed out".to_string())?
    .map_err(|error| format!("spawn curl: {error}"))?;
    let text = String::from_utf8_lossy(&output.stdout).to_string();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .ok_or_else(|| format!("no HTTP status in curl output: {text:?}"))?;
    let body = text
        .split("\r\n\r\n")
        .nth(1)
        .unwrap_or_default()
        .to_string();
    Ok((status, body, text))
}
