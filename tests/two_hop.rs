//! Real two-hop end-to-end tests: hub -> edge1 -> edge2 -> HTTP target.

mod common;

use std::future::Future;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tokio::process::{Child, ChildStdin, Command};
use tokio::task::JoinHandle;
use tokio::time::timeout;

use common::{free_ports, logs, read_json_line, stop_all};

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

async fn read_online_for_label(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    label: &str,
    previous_id: &str,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] != "event" || value["event"] != "edge.online" {
            continue;
        }
        if value["data"]["label"] != label {
            continue;
        }
        if value["data"]["id"] == previous_id {
            continue;
        }
        return Ok(value);
    }
}

async fn read_topology_after(
    reader: &mut BufReader<tokio::process::ChildStdout>,
    previous_epoch: u64,
) -> Result<Value, String> {
    loop {
        let value = read_json_line(reader).await?;
        if value["type"] != "event" || value["event"] != "topology" {
            continue;
        }
        if value["data"]["epoch"].as_u64().unwrap_or(0) <= previous_epoch {
            continue;
        }
        return Ok(value);
    }
}

struct TwoHop {
    hub: Child,
    edge1: Child,
    edge2: Child,
    reader: BufReader<tokio::process::ChildStdout>,
    writer: ChildStdin,
    server: JoinHandle<()>,
    hub_log: PathBuf,
    edge1_log: PathBuf,
    edge2_log: PathBuf,
    target_port: u16,
    extra_port: u16,
    expected_body: String,
    deep_number: u64,
    deep_id: String,
    topology_epoch: u64,
    edge1_listen: String,
    edge2_label: String,
}

impl TwoHop {
    async fn start(passwd: &str) -> Result<Self, String> {
        let target = TcpListener::bind("127.0.0.1:0")
            .await
            .map_err(|error| format!("bind HTTP target: {error}"))?;
        let target_port = target
            .local_addr()
            .map_err(|error| format!("HTTP target address: {error}"))?
            .port();

        let ports = free_ports(2);
        let edge1_port = ports[0];
        let extra_port = ports[1];
        let edge1_listen = format!("127.0.0.1:{edge1_port}");
        let edge1_label = format!("edge@L-{edge1_listen}");
        let edge2_label = format!("edge@{edge1_listen}");

        let expected_body = format!("xproxy-two-hop-body-{target_port}");
        let body = expected_body.clone();
        let server = tokio::spawn(async move {
            loop {
                let Ok((mut stream, _)) = target.accept().await else {
                    break;
                };
                let body = body.clone();
                tokio::spawn(async move {
                    let mut request = [0u8; 1024];
                    let _ = stream.read(&mut request).await.expect("read HTTP request");
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    stream
                        .write_all(response.as_bytes())
                        .await
                        .expect("write HTTP response");
                });
            }
        });

        let base = std::env::temp_dir().join(format!(
            "xproxy-two-hop-{}-{target_port}",
            std::process::id()
        ));
        let hub_log = base.with_extension("hub.err");
        let edge1_log = base.with_extension("edge1.err");
        let edge2_log = base.with_extension("edge2.err");
        let hub_stderr = std::fs::File::create(&hub_log).map_err(|error| error.to_string())?;
        let edge1_stderr = std::fs::File::create(&edge1_log).map_err(|error| error.to_string())?;
        let edge2_stderr = std::fs::File::create(&edge2_log).map_err(|error| error.to_string())?;

        let mut edge1 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args(["edge", "--listen", &edge1_listen, "--passwd", passwd])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(edge1_stderr))
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("spawn edge1: {error}"))?;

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
            .map_err(|error| format!("spawn hub: {error}"))?;
        let hub_stdout = hub.stdout.take().ok_or("hub stdout missing")?;
        let mut hub_stdin = hub.stdin.take().ok_or("hub stdin missing")?;
        let mut reader = BufReader::new(hub_stdout);

        let mut edge2: Option<Child> = None;
        let setup: Result<(u64, String, u64), String> = async {
            within(expect_hello(&mut reader)).await?;

            // Wait for edge1 first, so edge1 knows its root before edge2 attaches.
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
                json!({"v":1,"id":"t1","type":"request","cmd":"topology"}),
            )
            .await?;
            let topology = within(read_result(&mut reader, "t1")).await?;
            if topology["ok"] != true {
                return Err(format!("topology failed: {topology}"));
            }
            let nodes = topology["data"]["entries"]
                .as_array()
                .ok_or_else(|| format!("topology missing entries: {topology}"))?;
            let edge1_node = nodes
                .iter()
                .find(|node| node["label"] == edge1_label.as_str())
                .ok_or_else(|| format!("edge1 missing from topology: {topology}"))?;
            let edge2_node = nodes
                .iter()
                .find(|node| node["label"] == edge2_label.as_str())
                .ok_or_else(|| format!("edge2 missing from topology: {topology}"))?;
            if edge1_node["parent"] != 0 {
                return Err(format!("edge1 is not a hub child: {topology}"));
            }
            if edge2_node["parent"] != edge1_node["number"] {
                return Err(format!("edge2 is not a child of edge1: {topology}"));
            }
            if edge2_node["number"] == edge1_node["number"] {
                return Err(format!("edge1 and edge2 share an edge number: {topology}"));
            }
            if edge1_node["direct"] != true || edge2_node["direct"] != false {
                return Err(format!("edge depths are wrong: {topology}"));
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
            if enter["data"]["id"] != edge2_node["id"]
                || enter["data"]["number"] != edge2_node["number"]
                || enter["data"]["label"] != edge2_label.as_str()
            {
                return Err(format!(
                    "selected edge is not the deep edge2: enter={enter} topology={topology}"
                ));
            }

            let number = edge2_node["number"]
                .as_u64()
                .ok_or_else(|| format!("edge2 has no edge number: {topology}"))?;
            let id = edge2_node["id"]
                .as_str()
                .ok_or_else(|| format!("edge2 has no peer id: {topology}"))?
                .to_string();
            let topology_epoch = topology["data"]["epoch"].as_u64().unwrap_or(0);
            Ok((number, id, topology_epoch))
        }
        .await;

        let (deep_number, deep_id, topology_epoch) = match setup {
            Ok(value) => value,
            Err(error) => {
                let logs = logs(&hub_log, &[&edge1_log, &edge2_log]);
                let mut edges: Vec<&mut Child> = vec![&mut edge1];
                if let Some(edge) = edge2.as_mut() {
                    edges.push(edge);
                }
                stop_all(&mut hub, &mut edges, server).await;
                let _ = std::fs::remove_file(&hub_log);
                let _ = std::fs::remove_file(&edge1_log);
                let _ = std::fs::remove_file(&edge2_log);
                return Err(format!("{error}\n{logs}"));
            }
        };

        Ok(Self {
            hub,
            edge1,
            edge2: edge2.ok_or("edge2 missing after setup")?,
            reader,
            writer: hub_stdin,
            server,
            hub_log,
            edge1_log,
            edge2_log,
            target_port,
            extra_port,
            expected_body,
            deep_number,
            deep_id,
            topology_epoch,
            edge1_listen,
            edge2_label,
        })
    }

    async fn send(&mut self, value: Value) -> Result<(), String> {
        within(send_request(&mut self.writer, value)).await
    }

    async fn result(&mut self, id: &str) -> Result<Value, String> {
        within(read_result(&mut self.reader, id)).await
    }

    async fn event(&mut self, event: &str) -> Result<Value, String> {
        within(read_event(&mut self.reader, event)).await
    }

    fn logs(&self) -> String {
        logs(&self.hub_log, &[&self.edge1_log, &self.edge2_log])
    }

    async fn cleanup(self) {
        let Self {
            mut hub,
            mut edge1,
            mut edge2,
            server,
            hub_log,
            edge1_log,
            edge2_log,
            ..
        } = self;
        let mut edges: Vec<&mut Child> = vec![&mut edge1, &mut edge2];
        stop_all(&mut hub, &mut edges, server).await;
        let _ = std::fs::remove_file(hub_log);
        let _ = std::fs::remove_file(edge1_log);
        let _ = std::fs::remove_file(edge2_log);
    }
}

async fn run_curl(extra: &[&str]) -> Result<String, String> {
    let mut command = Command::new("curl");
    command.args(["--silent", "--show-error", "--fail", "--max-time", "15"]);
    command.args(extra);
    let output = timeout(
        Duration::from_secs(20),
        command
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await
    .map_err(|_| "curl timed out".to_string())?
    .map_err(|error| format!("failed to run curl: {error}"))?;
    if !output.status.success() {
        return Err(format!(
            "curl failed: {}",
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|error| format!("curl stdout: {error}"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[tokio::test]
async fn two_hop_socks5_reaches_http_target_via_deep_edge() {
    let passwd = "two-hop-test-password";
    let mut h = TwoHop::start(passwd).await.expect("two-hop setup");
    let socks_addr = format!("127.0.0.1:{}", h.extra_port);
    let url = format!("http://127.0.0.1:{}/", h.target_port);
    let expected_body = h.expected_body.clone();

    let setup: Result<(), String> = async {
        h.send(
            json!({"v":1,"id":"s1","type":"request","cmd":"proxy socks","args":{"listen": socks_addr.as_str()}}),
        )
        .await?;
        let socks = h.result("s1").await?;
        if socks["ok"] != true {
            return Err(format!("proxy socks failed: {socks}"));
        }
        if socks["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("proxy socks advertised the wrong listener: {socks}"));
        }
        let ready = h.event("ready").await?;
        if ready["data"]["listen"] != socks_addr.as_str() {
            return Err(format!("ready advertised the wrong listener: {ready}"));
        }
        Ok(())
    }
    .await;

    if let Err(error) = setup {
        let logs = h.logs();
        h.cleanup().await;
        panic!("two-hop SOCKS setup failed: {error}\n{logs}");
    }

    let body = run_curl(&["--socks5-hostname", &socks_addr, &url]).await;
    let logs = h.logs();
    h.cleanup().await;
    let body = match body {
        Ok(body) => body,
        Err(error) => panic!("two-hop SOCKS curl failed: {error}\n{logs}"),
    };
    assert_eq!(
        body, expected_body,
        "two-hop SOCKS5 path returned the wrong body\n{logs}"
    );
}

#[tokio::test]
async fn two_hop_file_push_pull_roundtrip_via_deep_edge() {
    let passwd = "two-hop-file-test-password";
    let mut h = TwoHop::start(passwd).await.expect("two-hop setup");
    let base = std::env::temp_dir().join(format!(
        "xproxy-two-hop-file-{}-{}",
        std::process::id(),
        h.target_port
    ));
    std::fs::create_dir_all(&base).expect("create temp dir");
    let source = base.join("source.bin");
    let remote = base.join("remote.bin");
    let pulled = base.join("pulled.bin");

    // 300 KiB with non-UTF8 bytes, long runs and repeating data across chunks.
    let mut payload = vec![0u8; 300 * 1024];
    for (index, byte) in payload.iter_mut().enumerate() {
        *byte = match (index / 4096) % 5 {
            0 => 0x00,
            1 => 0xFF,
            2 => 0x80,
            3 => b'X',
            _ => (index % 251) as u8,
        };
    }
    let source_hash = sha256_hex(&payload);
    std::fs::write(&source, &payload).expect("write source payload");

    let setup: Result<(), String> = async {
        h.send(json!({
            "v":1,
            "id":"fp1",
            "type":"request",
            "cmd":"file push",
            "args":{
                "local": source.to_string_lossy().into_owned(),
                "remote": remote.to_string_lossy().into_owned()
            }
        }))
        .await?;
        let push = h.result("fp1").await?;
        if push["ok"] != true {
            return Err(format!("file push failed: {push}"));
        }
        if push["data"]["bytes"].as_u64() != Some(payload.len() as u64) {
            return Err(format!("file push byte count mismatch: {push}"));
        }

        // Current backend exposes only `bytes`; there is no path/checksum metadata
        // to validate, so the file contents below are the source of truth.
        let remote_bytes = std::fs::read(&remote)
            .map_err(|error| format!("read remote {}: {error}", remote.display()))?;
        let remote_hash = sha256_hex(&remote_bytes);
        if remote_bytes != payload {
            return Err(format!(
                "remote bytes differ from source (source sha256 {source_hash}, remote sha256 {remote_hash})"
            ));
        }
        if remote_hash != source_hash {
            return Err(format!(
                "remote sha256 mismatch (source {source_hash}, remote {remote_hash})"
            ));
        }

        h.send(json!({
            "v":1,
            "id":"fp2",
            "type":"request",
            "cmd":"file pull",
            "args":{
                "remote": remote.to_string_lossy().into_owned(),
                "local": pulled.to_string_lossy().into_owned()
            }
        }))
        .await?;
        let pull = h.result("fp2").await?;
        if pull["ok"] != true {
            return Err(format!("file pull failed: {pull}"));
        }
        if pull["data"]["bytes"].as_u64() != Some(payload.len() as u64) {
            return Err(format!("file pull byte count mismatch: {pull}"));
        }
        let pulled_bytes = std::fs::read(&pulled)
            .map_err(|error| format!("read pulled {}: {error}", pulled.display()))?;
        let pulled_hash = sha256_hex(&pulled_bytes);
        if pulled_bytes != payload {
            return Err(format!(
                "pulled bytes differ from source (source sha256 {source_hash}, pulled sha256 {pulled_hash})"
            ));
        }
        if pulled_hash != source_hash {
            return Err(format!(
                "pulled sha256 mismatch (source {source_hash}, pulled {pulled_hash})"
            ));
        }
        Ok(())
    }
    .await;

    if let Err(error) = setup {
        let logs = h.logs();
        h.cleanup().await;
        let _ = std::fs::remove_dir_all(&base);
        panic!("two-hop file roundtrip failed: {error}\n{logs}");
    }

    h.cleanup().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn two_hop_forward_remote_reaches_http_target_via_deep_edge() {
    let passwd = "two-hop-forward-remote-test-password";
    let mut h = TwoHop::start(passwd).await.expect("two-hop setup");
    let rport = h.extra_port;
    let listen = format!("0.0.0.0:{rport}");
    let url = format!("http://127.0.0.1:{rport}/");
    let target_port = h.target_port;
    let deep_number = h.deep_number;
    let expected_body = h.expected_body.clone();

    let setup: Result<(), String> = async {
        h.send(json!({
            "v":1,
            "id":"fr1",
            "type":"request",
            "cmd":"forward remote",
            "args":{"lhost":"127.0.0.1","lport":target_port,"rport":rport}
        }))
        .await?;
        let forward = h.result("fr1").await?;
        if forward["ok"] != true {
            return Err(format!("forward remote failed: {forward}"));
        }
        if forward["data"]["remote_bind"].as_u64() != Some(u64::from(rport)) {
            return Err(format!(
                "forward remote advertised the wrong remote bind: {forward}"
            ));
        }

        let ready = h.event("ready").await.map_err(|error| {
            format!("missing ready event after forward remote result {forward}: {error}")
        })?;
        if ready["data"]["listen"] != listen.as_str() {
            return Err(format!("ready advertised the wrong listener: {ready}"));
        }

        h.send(json!({"v":1,"id":"tl1","type":"request","cmd":"tunnel list"}))
            .await?;
        let tunnels = h.result("tl1").await?;
        if tunnels["ok"] != true {
            return Err(format!("tunnel list failed: {tunnels}"));
        }
        let tunnel_id = forward["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("forward remote missing tunnel_id: {forward}"))?;
        let tunnel = tunnels["data"]["tunnels"]
            .as_array()
            .and_then(|list| list.iter().find(|tunnel| tunnel["id"] == tunnel_id))
            .ok_or_else(|| format!("forward remote tunnel missing from list: {tunnels}"))?;
        if tunnel["edge"].as_u64() != Some(deep_number) {
            return Err(format!(
                "forward remote is not pinned to deep edge2 ({}): {tunnels}",
                deep_number
            ));
        }
        Ok(())
    }
    .await;

    if let Err(error) = setup {
        let logs = h.logs();
        h.cleanup().await;
        panic!("two-hop forward remote setup failed: {error}\n{logs}");
    }

    let body = run_curl(&[&url]).await;
    let logs = h.logs();
    h.cleanup().await;
    let body = match body {
        Ok(body) => body,
        Err(error) => panic!("two-hop forward remote curl failed: {error}\n{logs}"),
    };
    assert_eq!(
        body, expected_body,
        "two-hop forward remote path returned the wrong body\n{logs}"
    );
}

#[tokio::test]
async fn two_hop_forward_local_reaches_http_target_via_deep_edge() {
    let passwd = "two-hop-forward-test-password";
    let mut h = TwoHop::start(passwd).await.expect("two-hop setup");
    let lport = h.extra_port;
    let listen = format!("0.0.0.0:{lport}");
    let url = format!("http://127.0.0.1:{lport}/");
    let target_port = h.target_port;
    let deep_number = h.deep_number;
    let expected_body = h.expected_body.clone();

    let setup: Result<(), String> = async {
        h.send(json!({
            "v":1,
            "id":"f1",
            "type":"request",
            "cmd":"forward local",
            "args":{"rhost":"127.0.0.1","rport":target_port,"lport":lport}
        }))
        .await?;
        let forward = h.result("f1").await?;
        if forward["ok"] != true {
            return Err(format!("forward local failed: {forward}"));
        }
        if forward["data"]["listen"] != listen.as_str() {
            return Err(format!(
                "forward local advertised the wrong listener: {forward}"
            ));
        }
        let ready = h.event("ready").await?;
        if ready["data"]["listen"] != listen.as_str() {
            return Err(format!("ready advertised the wrong listener: {ready}"));
        }

        h.send(json!({"v":1,"id":"tl1","type":"request","cmd":"tunnel list"}))
            .await?;
        let tunnels = h.result("tl1").await?;
        if tunnels["ok"] != true {
            return Err(format!("tunnel list failed: {tunnels}"));
        }
        let tunnel_id = forward["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("forward local missing tunnel_id: {forward}"))?;
        let tunnel = tunnels["data"]["tunnels"]
            .as_array()
            .and_then(|list| list.iter().find(|tunnel| tunnel["id"] == tunnel_id))
            .ok_or_else(|| format!("forward local tunnel missing from list: {tunnels}"))?;
        if tunnel["edge"].as_u64() != Some(deep_number) {
            return Err(format!(
                "forward local is not pinned to deep edge2 ({}): {tunnels}",
                deep_number
            ));
        }
        Ok(())
    }
    .await;

    if let Err(error) = setup {
        let logs = h.logs();
        h.cleanup().await;
        panic!("two-hop forward local setup failed: {error}\n{logs}");
    }

    let body = run_curl(&[&url]).await;
    let logs = h.logs();
    h.cleanup().await;
    let body = match body {
        Ok(body) => body,
        Err(error) => panic!("two-hop forward local curl failed: {error}\n{logs}"),
    };
    assert_eq!(
        body, expected_body,
        "two-hop forward local path returned the wrong body\n{logs}"
    );
}

#[tokio::test]
async fn two_hop_exec_returns_real_output_from_deep_edge() {
    let mut h = TwoHop::start("two-hop-exec-test-password")
        .await
        .expect("two-hop setup");
    let expected = format!("xproxy-two-hop-exec-{}", h.target_port);
    // Platform shell selection: `printf` (no newline) on Unix; the
    // `set /p` prompt trick on Windows prints without a newline too.
    #[cfg(unix)]
    let command = format!("printf {expected}");
    #[cfg(windows)]
    // The quoted prompt keeps the trailing `2>&1` (added by the platform
    // shell) out of the printed text, and the explicit `& exit 0` defines
    // the SUCCESS status of the probe: `set /p` ends with errorlevel 1 on
    // the `<nul` EOF, which would otherwise fake a failed exec. Output is
    // still asserted byte-exact.
    let command = format!("<nul set /p \"xp={expected}\" & exit 0");

    let setup: Result<(), String> = async {
        h.send(json!({
            "v":1,
            "id":"x1",
            "type":"request",
            "cmd":"exec",
            "args":{"command": command.as_str()}
        }))
        .await?;
        let result = h.result("x1").await?;
        if result["ok"] != true {
            return Err(format!("exec failed: {result}"));
        }
        if result["data"]["output"] != expected.as_str() {
            return Err(format!(
                "exec output mismatch: got {result}, expected {expected:?}"
            ));
        }
        if result["data"].get("interactive").is_some() {
            return Err(format!("exec returned fake interactive metadata: {result}"));
        }
        Ok(())
    }
    .await;

    if let Err(error) = setup {
        let logs = h.logs();
        h.cleanup().await;
        panic!("two-hop exec failed: {error}\n{logs}");
    }

    h.cleanup().await;
}

#[tokio::test]
async fn two_hop_forward_remote_recovers_after_deep_edge_restart() {
    let passwd = "two-hop-forward-remote-recovery-password";
    let mut h = TwoHop::start(passwd).await.expect("two-hop setup");
    let rport = h.extra_port;
    let url = format!("http://127.0.0.1:{rport}/");
    let listen = format!("0.0.0.0:{rport}");
    let target_port = h.target_port;
    let expected_body = h.expected_body.clone();
    let old_id = h.deep_id.clone();
    let previous_epoch = h.topology_epoch;
    let edge1_listen = h.edge1_listen.clone();
    let edge2_label = h.edge2_label.clone();

    let run: Result<(), String> = async {
        h.send(json!({
            "v":1,
            "id":"fr1",
            "type":"request",
            "cmd":"forward remote",
            "args":{"lhost":"127.0.0.1","lport":target_port,"rport":rport}
        }))
        .await?;
        let forward = h.result("fr1").await?;
        if forward["ok"] != true {
            return Err(format!("forward remote failed: {forward}"));
        }
        let tunnel_id = forward["data"]["tunnel_id"]
            .as_str()
            .ok_or_else(|| format!("forward remote missing tunnel_id: {forward}"))?
            .to_string();
        let ready = h.event("ready").await?;
        if ready["data"]["listen"] != listen.as_str() {
            return Err(format!(
                "forward remote ready advertised the wrong listener: {ready}"
            ));
        }

        let first = run_curl(&[&url]).await?;
        if first != expected_body {
            return Err(format!(
                "first forward-remote request returned {first:?}, expected {expected_body:?}"
            ));
        }

        h.edge2
            .kill()
            .await
            .map_err(|error| format!("kill edge2: {error}"))?;
        h.edge2
            .wait()
            .await
            .map_err(|error| format!("wait edge2: {error}"))?;

        let offline = within(read_topology_after(&mut h.reader, previous_epoch)).await?;
        if offline["data"]["epoch"].as_u64().unwrap_or(0) <= previous_epoch {
            return Err(format!(
                "no fresh topology event after edge2 death: {offline}"
            ));
        }

        let edge2_stderr = std::fs::OpenOptions::new()
            .append(true)
            .open(&h.edge2_log)
            .map_err(|error| format!("open edge2 log: {error}"))?;
        h.edge2 = Command::new(env!("CARGO_BIN_EXE_xproxy"))
            .args(["edge", "--connect", &edge1_listen, "--passwd", passwd])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::from(edge2_stderr))
            .kill_on_drop(true)
            .spawn()
            .map_err(|error| format!("restart edge2: {error}"))?;

        let online = within(read_online_for_label(&mut h.reader, &edge2_label, &old_id)).await?;
        let new_id = online["data"]["id"]
            .as_str()
            .ok_or_else(|| format!("online event missing id: {online}"))?
            .to_string();
        let new_number = online["data"]["edge"]
            .as_u64()
            .ok_or_else(|| format!("online event missing edge number: {online}"))?;

        h.send(json!({"v":1,"id":"t1","type":"request","cmd":"topology"}))
            .await?;
        let topology = h.result("t1").await?;
        if topology["ok"] != true {
            return Err(format!("topology failed after restart: {topology}"));
        }
        let node = topology["data"]["entries"]
            .as_array()
            .and_then(|entries| {
                entries.iter().find(|node| {
                    node["id"] == new_id.as_str() && node["label"] == edge2_label.as_str()
                })
            })
            .ok_or_else(|| format!("restarted deep edge missing from topology: {topology}"))?;
        if node["parent"].as_u64().is_none() {
            return Err(format!("restarted deep edge has no parent: {topology}"));
        }

        within(async {
            loop {
                h.send(json!({"v":1,"id":"tl","type":"request","cmd":"tunnel list"}))
                    .await?;
                let tunnels = h.result("tl").await?;
                if tunnels["ok"] != true {
                    return Err(format!("tunnel list failed: {tunnels}"));
                }
                let list = tunnels["data"]["tunnels"]
                    .as_array()
                    .ok_or_else(|| format!("tunnel list missing tunnels: {tunnels}"))?;
                if list.len() != 1 {
                    return Err(format!("expected exactly one tunnel: {tunnels}"));
                }
                let tunnel = &list[0];
                if tunnel["id"] != tunnel_id.as_str() {
                    return Err(format!(
                        "original forward-remote tunnel disappeared: {tunnels}"
                    ));
                }
                if tunnel["recovering"] == false {
                    if tunnel["edge"].as_u64() != Some(new_number) {
                        return Err(format!(
                            "recovered tunnel is not pinned to the restarted deep edge: {tunnels}"
                        ));
                    }
                    return Ok(());
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;

        let second = run_curl(&[&url]).await?;
        if second != expected_body {
            return Err(format!(
                "recovered forward-remote request returned {second:?}, expected {expected_body:?}"
            ));
        }

        Ok(())
    }
    .await;

    if let Err(error) = run {
        let logs = h.logs();
        h.cleanup().await;
        panic!("two-hop forward-remote recovery failed: {error}\n{logs}");
    }

    h.cleanup().await;
}
