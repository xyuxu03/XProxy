//! Resource soak for the real two-hop binary topology.
//!
//! This intentionally runs for roughly 90 seconds so several 30-second
//! housekeeping ticks are crossed. It uses real `xproxy` hub/edge binaries and
//! real curl requests through the SOCKS listener.
//!
//! Linux-only by nature: the FD/RSS sampling reads `/proc`.

#![cfg(target_os = "linux")]

mod common;

use std::future::Future;
use std::path::Path;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use common::{free_ports, logs, read_json_line, stop_all};

const SOAK_DURATION: Duration = Duration::from_secs(92);
const MID_SAMPLE: Duration = Duration::from_secs(45);
const POST_SETTLE: Duration = Duration::from_secs(3);
const SEQUENTIAL_REQUESTS: usize = 20;
const CONCURRENT_BATCH: usize = 16;
const CONCURRENT_ROUNDS: usize = 2;
const FD_ALLOWANCE: u64 = 16;
// Allocator/runtime noise is tolerated, but sustained growth is not. A 64 MiB
// increase after warmup, or any process above 512 MiB RSS, fails the soak.
const RSS_GROWTH_KIB: u64 = 64 * 1024;
const RSS_CEILING_KIB: u64 = 512 * 1024;
const LARGE_BODY_LEN: usize = 8 * 1024 * 1024;
const ROUND_FILE_LEN: usize = 128 * 1024;

#[derive(Clone, Copy, Debug)]
struct Metrics {
    fd: u64,
    rss_kib: u64,
}

#[derive(Clone, Copy, Debug)]
struct Sample {
    hub: Metrics,
    edge1: Metrics,
    edge2: Metrics,
}

fn proc_metrics(pid: u32) -> Result<Metrics, String> {
    let fd = std::fs::read_dir(format!("/proc/{pid}/fd"))
        .map_err(|error| format!("read /proc/{pid}/fd: {error}"))?
        .count() as u64;
    let status = std::fs::read_to_string(format!("/proc/{pid}/status"))
        .map_err(|error| format!("read /proc/{pid}/status: {error}"))?;
    let rss_kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|value| value.split_whitespace().next())
        .and_then(|value| value.parse::<u64>().ok())
        .ok_or_else(|| format!("/proc/{pid}/status has no VmRSS"))?;
    Ok(Metrics { fd, rss_kib })
}

fn sample(phase: &str, hub_pid: u32, edge1_pid: u32, edge2_pid: u32) -> Result<Sample, String> {
    let sample = Sample {
        hub: proc_metrics(hub_pid)?,
        edge1: proc_metrics(edge1_pid)?,
        edge2: proc_metrics(edge2_pid)?,
    };
    println!(
        "SOAK {phase} hub fd={} rss_kib={} edge1 fd={} rss_kib={} edge2 fd={} rss_kib={}",
        sample.hub.fd,
        sample.hub.rss_kib,
        sample.edge1.fd,
        sample.edge1.rss_kib,
        sample.edge2.fd,
        sample.edge2.rss_kib
    );
    Ok(sample)
}

async fn within<T>(future: impl Future<Output = Result<T, String>>) -> Result<T, String> {
    timeout(Duration::from_secs(30), future)
        .await
        .map_err(|_| "timed out waiting for hub JSONL".to_string())?
}

async fn expect_hello(reader: &mut BufReader<tokio::process::ChildStdout>) -> Result<(), String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "event" && value["event"] == "hello" {
            return Ok(());
        }
    }
}

async fn send_request(writer: &mut ChildStdin, value: Value) -> Result<(), String> {
    let mut line =
        serde_json::to_vec(&value).map_err(|error| format!("encode request: {error}"))?;
    line.push(b'\n');
    writer
        .write_all(&line)
        .await
        .map_err(|error| format!("write hub stdin: {error}"))?;
    writer
        .flush()
        .await
        .map_err(|error| format!("flush hub stdin: {error}"))
}

async fn read_result(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    id: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "result" && value["id"] == id {
            return Ok(value);
        }
    }
}

async fn read_event(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    event: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] == "event" && value["event"] == event {
            return Ok(value);
        }
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

async fn run_curl(args: &[&str]) -> Result<Vec<u8>, String> {
    let output = timeout(
        Duration::from_secs(60),
        Command::new("curl")
            .args(["--silent", "--show-error", "--fail", "--max-time", "55"])
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "curl timed out".to_string())?
    .map_err(|error| format!("run curl: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    Ok(output.stdout)
}

async fn socks_curl(socks: &str, url: &str) -> Result<String, String> {
    let bytes = run_curl(&["--socks5-hostname", socks, url]).await?;
    String::from_utf8(bytes).map_err(|error| format!("curl body UTF-8: {error}"))
}

async fn file_round(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    writer: &mut ChildStdin,
    base: &Path,
    round: usize,
    size: usize,
) -> Result<(), String> {
    let source = base.join(format!("source-{round}.bin"));
    let remote = base.join(format!("remote-{round}.bin"));
    let pulled = base.join(format!("pulled-{round}.bin"));
    let payload: Vec<u8> = (0..size)
        .map(|index| ((index + round * 17) % 251) as u8)
        .collect();
    let hash = sha256_hex(&payload);
    std::fs::write(&source, &payload)
        .map_err(|error| format!("write {}: {error}", source.display()))?;

    send_request(
        writer,
        json!({
            "v":1,
            "id":format!("push-{round}"),
            "type":"request",
            "cmd":"file push",
            "args":{
                "local": source.to_string_lossy().into_owned(),
                "remote": remote.to_string_lossy().into_owned()
            }
        }),
    )
    .await?;
    let push = within(read_result(reader, &format!("push-{round}"))).await?;
    if push["ok"] != true || push["data"]["bytes"].as_u64() != Some(size as u64) {
        return Err(format!("file push round {round} failed: {push}"));
    }
    let remote_bytes =
        std::fs::read(&remote).map_err(|error| format!("read {}: {error}", remote.display()))?;
    if sha256_hex(&remote_bytes) != hash {
        return Err(format!(
            "file push round {round} checksum mismatch remote={} expected={hash}",
            sha256_hex(&remote_bytes)
        ));
    }

    send_request(
        writer,
        json!({
            "v":1,
            "id":format!("pull-{round}"),
            "type":"request",
            "cmd":"file pull",
            "args":{
                "remote": remote.to_string_lossy().into_owned(),
                "local": pulled.to_string_lossy().into_owned()
            }
        }),
    )
    .await?;
    let pull = within(read_result(reader, &format!("pull-{round}"))).await?;
    if pull["ok"] != true || pull["data"]["bytes"].as_u64() != Some(size as u64) {
        return Err(format!("file pull round {round} failed: {pull}"));
    }
    let pulled_bytes =
        std::fs::read(&pulled).map_err(|error| format!("read {}: {error}", pulled.display()))?;
    if sha256_hex(&pulled_bytes) != hash {
        return Err(format!(
            "file pull round {round} checksum mismatch pulled={} expected={hash}",
            sha256_hex(&pulled_bytes)
        ));
    }
    Ok(())
}

async fn cleanup(
    hub: &mut Child,
    edge1: &mut Child,
    edge2: &mut Option<Child>,
    server: JoinHandle<()>,
    base: &Path,
) {
    let mut edges: Vec<&mut Child> = vec![edge1];
    if let Some(edge) = edge2.as_mut() {
        edges.push(edge);
    }
    stop_all(hub, &mut edges, server).await;
    let _ = std::fs::remove_dir_all(base);
}

#[tokio::test]
async fn two_hop_resource_soak_stays_bounded() {
    let target = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind HTTP target");
    let target_port = target.local_addr().expect("HTTP target address").port();
    let expected_body = format!("xproxy-soak-body-{target_port}");
    let small_body = expected_body.clone();
    let large_body: Arc<Vec<u8>> = Arc::new(
        (0..LARGE_BODY_LEN)
            .map(|index| (index % 251) as u8)
            .collect(),
    );
    let expected_large = Arc::clone(&large_body);
    let server = tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = target.accept().await else {
                break;
            };
            let small = small_body.clone();
            let large = Arc::clone(&large_body);
            tokio::spawn(async move {
                let mut request = [0u8; 2048];
                let read = stream.read(&mut request).await.unwrap_or(0);
                let request = String::from_utf8_lossy(&request[..read]);
                let body: &[u8] = if request.starts_with("GET /large ") {
                    large.as_slice()
                } else {
                    small.as_bytes()
                };
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(body).await;
            });
        }
    });

    let ports = free_ports(2);
    let edge1_port = ports[0];
    let socks_port = ports[1];
    let edge1_listen = format!("127.0.0.1:{edge1_port}");
    let edge2_label = format!("edge@{edge1_listen}");
    let socks_addr = format!("127.0.0.1:{socks_port}");
    let passwd = "soak-test-password";

    let base =
        std::env::temp_dir().join(format!("xproxy-soak-{}-{target_port}", std::process::id()));
    std::fs::create_dir_all(&base).expect("create soak temp dir");
    let hub_log = base.join("hub.err");
    let edge1_log = base.join("edge1.err");
    let edge2_log = base.join("edge2.err");
    let hub_stderr = std::fs::File::create(&hub_log).expect("create hub log");
    let edge1_stderr = std::fs::File::create(&edge1_log).expect("create edge1 log");
    let edge2_stderr = std::fs::File::create(&edge2_log).expect("create edge2 log");

    let mut edge1 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args(["edge", "--listen", &edge1_listen, "--passwd", passwd])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::from(edge1_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn edge1");
    let edge1_pid = edge1.id().expect("edge1 pid");

    let mut hub = Command::new(env!("CARGO_BIN_EXE_xproxy"))
        .args([
            "hub",
            "--connect",
            &edge1_listen,
            "--passwd",
            passwd,
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::from(hub_stderr))
        .kill_on_drop(true)
        .spawn()
        .expect("spawn hub");
    let hub_pid = hub.id().expect("hub pid");
    let hub_stdout = hub.stdout.take().expect("hub stdout");
    let mut hub_stdin = hub.stdin.take().expect("hub stdin");
    let mut reader = BufReader::new(hub_stdout);

    let mut edge2: Option<Child> = None;
    let mut edge2_pid: Option<u32> = None;
    let run: Result<(), String> = async {
        within(expect_hello(&mut reader)).await?;

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"w1","type":"request","cmd":"wait","args":{"count":1,"timeout_seconds":20}}),
        )
        .await?;
        let wait1 = within(read_result(&mut reader, "w1")).await?;
        if wait1["ok"] != true {
            return Err(format!("wait 1 failed: {wait1}"));
        }

        edge2 = Some(
            Command::new(env!("CARGO_BIN_EXE_xproxy"))
                .args(["edge", "--connect", &edge1_listen, "--passwd", passwd])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::from(edge2_stderr))
                .kill_on_drop(true)
                .spawn()
                .map_err(|error| format!("spawn edge2: {error}"))?,
        );
        edge2_pid = edge2.as_ref().and_then(Child::id);

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"w2","type":"request","cmd":"wait","args":{"count":2,"timeout_seconds":20}}),
        )
        .await?;
        let wait2 = within(read_result(&mut reader, "w2")).await?;
        if wait2["ok"] != true || wait2["data"]["count"].as_u64().unwrap_or(0) < 2 {
            return Err(format!("wait 2 failed: {wait2}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"e1","type":"request","cmd":"enter","args":{"edge": edge2_label.as_str()}}),
        )
        .await?;
        let enter = within(read_result(&mut reader, "e1")).await?;
        if enter["ok"] != true {
            return Err(format!("enter edge2 failed: {enter}"));
        }

        send_request(
            &mut hub_stdin,
            json!({"v":1,"id":"s1","type":"request","cmd":"proxy socks","args":{"listen": socks_addr.as_str()}}),
        )
        .await?;
        let socks = within(read_result(&mut reader, "s1")).await?;
        if socks["ok"] != true {
            return Err(format!("proxy socks failed: {socks}"));
        }
        let ready = within(read_event(&mut reader, "ready")).await?;
        if ready["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("SOCKS ready advertised the wrong listener: {ready}"));
        }

        let small_url = format!("http://127.0.0.1:{target_port}/");
        let large_url = format!("http://127.0.0.1:{target_port}/large");
        // Warm up both data paths before taking the baseline.
        if socks_curl(&socks_addr, &small_url).await? != expected_body {
            return Err("warmup SOCKS body mismatch".into());
        }
        file_round(&mut reader, &mut hub_stdin, &base, 0, 64 * 1024).await?;
        tokio::time::sleep(Duration::from_secs(1)).await;

        let edge2_pid = edge2_pid.ok_or("edge2 pid missing")?;
        let start = sample("start", hub_pid, edge1_pid, edge2_pid)?;
        let start_at = Instant::now();

        // One continuous large transfer runs while small data/control work
        // continues; curl's rate limit keeps it alive across many samples.
        let large_socks = socks_addr.clone();
        let large_url_owned = large_url.clone();
        let large_task = tokio::spawn(async move {
            run_curl(&[
                "--limit-rate",
                "256k",
                "--socks5-hostname",
                &large_socks,
                &large_url_owned,
            ])
            .await
        });

        for _ in 0..SEQUENTIAL_REQUESTS {
            if socks_curl(&socks_addr, &small_url).await? != expected_body {
                return Err("sequential SOCKS body mismatch".into());
            }
        }

        for _ in 0..CONCURRENT_ROUNDS {
            let mut tasks = Vec::with_capacity(CONCURRENT_BATCH);
            for _ in 0..CONCURRENT_BATCH {
                let socks = socks_addr.clone();
                let url = small_url.clone();
                tasks.push(tokio::spawn(async move { socks_curl(&socks, &url).await }));
            }
            for task in tasks {
                let body = task
                    .await
                    .map_err(|error| format!("concurrent curl task: {error}"))??;
                if body != expected_body {
                    return Err("concurrent SOCKS body mismatch".into());
                }
            }
        }

        for round in 1..=3 {
            file_round(&mut reader, &mut hub_stdin, &base, round, ROUND_FILE_LEN).await?;
        }

        let mut mid: Option<Sample> = None;
        while start_at.elapsed() < SOAK_DURATION {
            if socks_curl(&socks_addr, &small_url).await? != expected_body {
                return Err("periodic SOCKS body mismatch".into());
            }
            if mid.is_none() && start_at.elapsed() >= MID_SAMPLE {
                mid = Some(sample("mid", hub_pid, edge1_pid, edge2_pid)?);
            }
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
        let mid = match mid {
            Some(sample) => sample,
            None => sample("mid", hub_pid, edge1_pid, edge2_pid)?,
        };
        let end = sample("end", hub_pid, edge1_pid, edge2_pid)?;

        let large = large_task
            .await
            .map_err(|error| format!("large transfer task: {error}"))??;
        if large.as_slice() != expected_large.as_slice() {
            return Err(format!(
                "large transfer body mismatch: got {} bytes, expected {}",
                large.len(),
                expected_large.len()
            ));
        }

        tokio::time::sleep(POST_SETTLE).await;
        let post = sample("post", hub_pid, edge1_pid, edge2_pid)?;

        let mut problems = Vec::new();
        for (name, before, during_end, after) in [
            ("hub", start.hub, end.hub, post.hub),
            ("edge1", start.edge1, end.edge1, post.edge1),
            ("edge2", start.edge2, end.edge2, post.edge2),
        ] {
            let fd_delta = after.fd as i64 - before.fd as i64;
            let rss_delta_kib = during_end.rss_kib as i64 - before.rss_kib as i64;
            println!(
                "SOAK growth {name} fd_delta={fd_delta} rss_delta_kib={rss_delta_kib}"
            );
            if after.fd > before.fd + FD_ALLOWANCE {
                problems.push(format!(
                    "{name} FD did not return to baseline: start={} post={} allowance={FD_ALLOWANCE}",
                    before.fd, after.fd
                ));
            }
            if during_end.rss_kib > before.rss_kib + RSS_GROWTH_KIB
                || during_end.rss_kib > RSS_CEILING_KIB
            {
                problems.push(format!(
                    "{name} RSS grew beyond allowance/ceiling: start={} end={} growth_allowance={RSS_GROWTH_KIB} ceiling={RSS_CEILING_KIB}",
                    before.rss_kib, during_end.rss_kib
                ));
            }
            if after.rss_kib > before.rss_kib + RSS_GROWTH_KIB
                || after.rss_kib > RSS_CEILING_KIB
            {
                problems.push(format!(
                    "{name} post-settle RSS remained above allowance/ceiling: start={} post={}",
                    before.rss_kib, after.rss_kib
                ));
            }
        }
        if !problems.is_empty() {
            return Err(format!(
                "resource growth detected: {}\nstart={start:?}\nmid={mid:?}\nend={end:?}\npost={post:?}",
                problems.join("; ")
            ));
        }
        Ok(())
    }
    .await;

    if let Err(error) = run {
        let log_text = logs(&hub_log, &[&edge1_log, &edge2_log]);
        cleanup(&mut hub, &mut edge1, &mut edge2, server, &base).await;
        panic!("two-hop soak failed: {error}\n{log_text}");
    }

    cleanup(&mut hub, &mut edge1, &mut edge2, server, &base).await;
}
