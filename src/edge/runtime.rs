//! Edge runtime: the executor side of every operator request.
//!
//! Responsibilities:
//!
//! * `Open{connect}` — dial the raw target and pump it into the data stream
//!   (SOCKS + `forward local` data plane);
//! * `Open{listen}` — bind the `forward remote` listener; every accepted
//!   connection opens a `dial_back` toward the hub, which dials `lhost:lport`
//!   and only pumps after its OpenAck (§4.4); re-binding the same port on
//!   re-arm (hub tunnel recovery) replaces the previous listener;
//! * `Open{exec}` — spawn the platform shell (`/bin/sh -c` on Unix,
//!   `cmd.exe /C` on Windows, see [`crate::platform::process`]) and pipe
//!   stdio through the
//!   data stream; output is **framed** (typed DATA chunks + one terminal
//!   STATUS frame with the real exit status, then FIN — see
//!   [`crate::wire::execframe`], never a magic suffix); `exec` is killable
//!   via `Close{stream_id}` and a kill tears down the child's whole
//!   process tree (process group / Job Object);
//! * `Open{file_push}` / `Open{file_pull}` — remote file receive/send with
//!   the v2-style existence checks (`remote file already exists` /
//!   `remote file not exists`);
//! * uplink supervision: the connect loop retries with capped backoff and
//!   re-triggers topology resync (handled by the driver) whenever the
//!   parent link returns.

use std::sync::{Arc, OnceLock};
use std::time::Instant;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::Notify;
use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::core::{
    cancel_pair, CancelGuard, PeerId, SessId, SessionKind, SessionRecord, DIAL_TIMEOUT,
};
use crate::wire::ctrl::target::{FilePullParams, FilePushParams, ListenParams};
use crate::wire::ctrl::{Open, OpenAck, StreamKind};
use crate::wire::driver::{NodeDriver, NodeOps, OpenCtx};
use crate::wire::links::LinkClass;

/// File transfer chunk size.
const FILE_CHUNK: usize = 64 * 1024;

/// Handle shared with the ops implementation (see `HubNodeOps` for the slot
/// dance — the ops struct exists before the driver/notify wiring completes).
#[derive(Clone)]
pub struct EdgeHandle {
    pub driver: Arc<NodeDriver>,
    pub parent_down: Arc<Notify>,
}

/// Edge NodeOps: everything happens against the local machine.
pub struct EdgeNodeOps {
    slot: Arc<OnceLock<EdgeHandle>>,
}

impl EdgeNodeOps {
    pub fn new() -> (Arc<Self>, Arc<OnceLock<EdgeHandle>>) {
        let slot: Arc<OnceLock<EdgeHandle>> = Arc::new(OnceLock::new());
        (
            Arc::new(EdgeNodeOps {
                slot: Arc::clone(&slot),
            }),
            slot,
        )
    }

    fn handle(&self) -> Option<&EdgeHandle> {
        self.slot.get()
    }
}

impl Default for EdgeNodeOps {
    fn default() -> Self {
        let (ops, _slot) = EdgeNodeOps::new();
        match Arc::try_unwrap(ops) {
            Ok(v) => v,
            Err(_) => unreachable!("freshly created Arc has one owner"),
        }
    }
}

#[async_trait::async_trait]
impl NodeOps for EdgeNodeOps {
    async fn execute_open(&self, ctx: OpenCtx, open: Open) -> crate::wire::ctrl::ControlMsg {
        let ack_ok = |req: SessId| {
            crate::wire::ctrl::ControlMsg::OpenAck(OpenAck {
                req,
                stream_id: req,
                ok: true,
                error: None,
            })
        };
        let ack_err = |req: SessId, msg: String| {
            crate::wire::ctrl::ControlMsg::OpenAck(OpenAck {
                req,
                stream_id: req,
                ok: false,
                error: Some(msg),
            })
        };

        match open.kind {
            StreamKind::Connect => {
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::Connect,
                    label: format!("connect {}", open.target),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                let sock = match dial_target(&open.target).await {
                    Ok(s) => s,
                    Err(e) => {
                        table
                            .cancel(ctx.req, format!("dial failed: {e}"))
                            .await
                            .ok();
                        return ack_err(ctx.req, format!("dial { } failed: {e}", open.target));
                    }
                };
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(ctx.req).await.ok();
                        let table2 = ctx.table();
                        let sid = ctx.req;
                        tokio::spawn(async move {
                            crate::wire::pump::pump_tcp(sock, stream, guard, table2, sid).await;
                        });
                        ack_ok(ctx.req)
                    }
                    Err(e) => {
                        table.cancel(ctx.req, "stream open failed").await.ok();
                        ack_err(ctx.req, format!("cannot open data stream: {e}"))
                    }
                }
            }

            StreamKind::Listen => {
                let Ok(params) = serde_json::from_str::<ListenParams>(&open.target) else {
                    return ack_err(ctx.req, "bad listen parameters".into());
                };
                let table = ctx.table();
                // Tunnel recovery re-arms: the same bind replaces the old
                // listener rather than colliding with it.
                if let Some(old) = table.list().await.into_iter().find(|v| {
                    v.kind == SessionKind::RemoteListen.as_str() && v.label.contains(&params.bind)
                }) {
                    let _ = table
                        .cancel(old.id, "re-bound by a new forward remote")
                        .await;
                }
                let listener = match tokio::net::TcpListener::bind(&params.bind).await {
                    Ok(l) => l,
                    Err(e) => return ack_err(ctx.req, format!("bind {} failed: {e}", params.bind)),
                };
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::RemoteListen,
                    label: format!("listen {} -> {}", params.bind, params.back),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                table.activate(ctx.req).await.ok();
                let handle = match self.handle() {
                    Some(h) => Arc::clone(&h.driver),
                    None => return ack_err(ctx.req, "edge runtime is not wired".into()),
                };
                let back = params.back.clone();
                let bind_desc = params.bind.clone();
                let table2 = ctx.table();
                let sid = ctx.req;
                tokio::spawn(async move {
                    remote_listen_loop(handle, table2, sid, bind_desc, back, listener, guard).await;
                });
                ack_ok(ctx.req)
            }

            StreamKind::Exec => {
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::Exec,
                    label: format!("exec {}", open.target),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                let mut command = crate::platform::process::shell_command(&open.target);
                command
                    .stdin(std::process::Stdio::piped())
                    .stdout(std::process::Stdio::piped());
                let mut child = match crate::platform::process::Child::spawn(command) {
                    Ok(c) => c,
                    Err(e) => {
                        table.cancel(ctx.req, "spawn failed").await.ok();
                        return ack_err(ctx.req, format!("spawn failed: {e}"));
                    }
                };
                let stdout = child.take_stdout();
                let stdin = child.take_stdin();
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(ctx.req).await.ok();
                        let table2 = ctx.table();
                        let sid = ctx.req;
                        tokio::spawn(async move {
                            exec_pump(child, stdin, stdout, stream, guard, table2, sid).await;
                        });
                        ack_ok(ctx.req)
                    }
                    Err(e) => {
                        table.cancel(ctx.req, "stream open failed").await.ok();
                        child
                            .kill_and_reap(
                                crate::platform::process::REAP_BOUND,
                                "exec data stream failed",
                            )
                            .await;
                        ack_err(ctx.req, format!("cannot open data stream: {e}"))
                    }
                }
            }

            StreamKind::FilePush => {
                let Ok(params) = serde_json::from_str::<FilePushParams>(&open.target) else {
                    return ack_err(ctx.req, "bad file_push parameters".into());
                };
                // v2 parity: refuse to clobber a file that already exists.
                if tokio::fs::try_exists(&params.path).await.unwrap_or(false) {
                    return ack_err(ctx.req, "remote file already exists".into());
                }
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::FilePush,
                    label: format!("file_push {}", params.path),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(ctx.req).await.ok();
                        let table2 = ctx.table();
                        let sid = ctx.req;
                        tokio::spawn(async move {
                            file_push_sink(&params.path, params.size, stream, guard, table2, sid)
                                .await;
                        });
                        ack_ok(ctx.req)
                    }
                    Err(e) => {
                        table.cancel(ctx.req, "stream open failed").await.ok();
                        ack_err(ctx.req, format!("cannot open data stream: {e}"))
                    }
                }
            }

            StreamKind::FilePull => {
                let Ok(params) = serde_json::from_str::<FilePullParams>(&open.target) else {
                    return ack_err(ctx.req, "bad file_pull parameters".into());
                };
                let Ok(meta) = tokio::fs::metadata(&params.path).await else {
                    return ack_err(ctx.req, "remote file not exists".into());
                };
                if meta.is_dir() {
                    return ack_err(ctx.req, "remote file cannot be a folder".into());
                }
                let table = ctx.table();
                let (cancel, guard) = cancel_pair();
                let rec = SessionRecord {
                    id: ctx.req,
                    kind: SessionKind::FilePull,
                    label: format!("file_pull {}", params.path),
                    peer: Some(ctx.from.peer_id),
                    started: Instant::now(),
                    cancel,
                };
                if let Err(e) = table.insert(rec).await {
                    return ack_err(ctx.req, format!("session table: {e}"));
                }
                match ctx.open_data().await {
                    Ok(stream) => {
                        table.activate(ctx.req).await.ok();
                        let table2 = ctx.table();
                        let sid = ctx.req;
                        let path = params.path.clone();
                        tokio::spawn(async move {
                            file_pull_source(&path, stream, guard, table2, sid).await;
                        });
                        ack_ok(ctx.req)
                    }
                    Err(e) => {
                        table.cancel(ctx.req, "stream open failed").await.ok();
                        ack_err(ctx.req, format!("cannot open data stream: {e}"))
                    }
                }
            }

            StreamKind::DialBack => ack_err(ctx.req, "dial_back is a hub-side operation".into()),
        }
    }

    async fn on_link_down(&self, _peer: PeerId, class: LinkClass, _pruned: Vec<PeerId>) {
        if class == LinkClass::Parent {
            if let Some(handle) = self.handle() {
                // Wake the uplink supervisor for reconnection + resync.
                handle.parent_down.notify_one();
            }
        }
    }
}

async fn dial_target(addr: &str) -> std::result::Result<tokio::net::TcpStream, String> {
    match tokio::time::timeout(DIAL_TIMEOUT, tokio::net::TcpStream::connect(addr)).await {
        Ok(Ok(s)) => Ok(s),
        Ok(Err(e)) => Err(format!("{e}")),
        Err(_) => Err("dial timeout".into()),
    }
}

/// Accept loop for the `forward remote` listener: each accepted connection
/// dials back through the hub (`Open{dial_back, lhost:lport}`).
async fn remote_listen_loop(
    driver: Arc<NodeDriver>,
    table: crate::core::SessionTableHandle,
    sid: SessId,
    bind: String,
    back: String,
    listener: tokio::net::TcpListener,
    mut guard: CancelGuard,
) {
    tracing::info!(%bind, %back, "forward remote listener up (edge side)");
    loop {
        tokio::select! {
            _ = guard.cancelled() => {
                tracing::info!(%bind, "forward remote listener closed");
                table.cancel(sid, "listener cancelled").await.ok();
                return;
            }
            accepted = listener.accept() => match accepted {
                Ok((sock, peer)) => {
                    let driver = Arc::clone(&driver);
                    let back = back.clone();
                    tokio::spawn(async move {
                        if let Err(e) = remote_listen_conn(driver, sock, back, peer).await {
                            tracing::debug!(%peer, error = %e, "forward remote conn ended");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(%bind, error = %e, "forward remote accept failed");
                    table.cancel(sid, "accept loop failed").await.ok();
                    return;
                }
            },
        }
    }
}

async fn remote_listen_conn(
    driver: Arc<NodeDriver>,
    sock: tokio::net::TcpStream,
    back: String,
    peer: std::net::SocketAddr,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    // The hub dials `lhost:lport` and opens the data stream; data flows only
    // after the OpenAck (§4.4).
    let Some(root) = driver.root_peer() else {
        return Err("no root known; is the uplink up?".into());
    };
    let table = driver.table();
    // Correlation: the supervised row is keyed by the wire id the hub
    // actually OpenAcked (`ack.stream_id` of `open_target`); nothing is
    // registered before the ack, so a refused open leaves no orphan row
    // and activate/cancel/cancel_by_peer manage the real hub-side session
    // (same contract as the hub's exec / file push flows).
    match driver.open_target(root, StreamKind::DialBack, &back).await {
        Ok((ack, Some(stream))) => {
            let sid = ack.stream_id;
            let (cancel, guard) = cancel_pair();
            let rec = SessionRecord {
                id: sid,
                kind: SessionKind::DialBack,
                label: format!("{peer} -> {back}"),
                peer: Some(root),
                started: Instant::now(),
                cancel,
            };
            // Register + activate honestly: on failure close the
            // just-opened hub-side session instead of leaking an
            // unsupervised dial-back (and drop any partial row).
            if let Err(e) = table.insert(rec).await {
                if let Err(close_err) = driver
                    .close_session_to(root, sid, "dial_back supervision failed")
                    .await
                {
                    tracing::warn!(
                        %sid,
                        error = %close_err,
                        "close of unsupervised dial_back failed; hub session dies with its link"
                    );
                }
                return Err(format!("cannot supervise dial_back session {sid}: {e}").into());
            }
            if let Err(e) = table.activate(sid).await {
                if let Err(close_err) = driver
                    .close_session_to(root, sid, "dial_back supervision failed")
                    .await
                {
                    tracing::warn!(
                        %sid,
                        error = %close_err,
                        "close of unsupervised dial_back failed; hub session dies with its link"
                    );
                }
                table
                    .cancel(sid, "cleanup after activation failure")
                    .await
                    .ok();
                return Err(format!("cannot activate dial_back session {sid}: {e}").into());
            }
            crate::wire::pump::pump_tcp(sock, stream, guard, table, sid).await;
            Ok(())
        }
        Ok((_ack, None)) => Err("dial_back executor opened no stream".into()),
        Err(e) => Err(e.into()),
    }
}

/// Exec: pipe the data stream into the child's stdin and its stdout back.
///
/// The data direction follows the framed exec protocol
/// ([`crate::wire::execframe`]): the child's output is streamed as typed
/// DATA chunks, then exactly one terminal STATUS frame carries the child's
/// real termination ([`ExecStatus`]), then this side FINs. A collector can
/// thereby tell a completed command (even with a nonzero exit code) from a
/// cut link, without any magic suffix in arbitrary child output.
///
/// Half-close semantics: when the command exits, its output is drained and
/// the session's output half is shut down (FIN, after the STATUS frame) so
/// the origin observes completion. Through a relay that shutdown propagates
/// as EOF — a parked stdin copier (command never read stdin, origin never
/// closed its write half) must not pin the session, so it runs on its own
/// task and is aborted once the command exits and the FIN has been sent.
async fn exec_pump(
    mut child: crate::platform::process::Child,
    stdin: Option<tokio::process::ChildStdin>,
    stdout: Option<tokio::process::ChildStdout>,
    stream: yamux::Stream,
    mut guard: CancelGuard,
    table: crate::core::SessionTableHandle,
    sid: SessId,
) {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    use crate::wire::execframe::{encode_data_frame, encode_status_frame, ExecStatus, EXEC_CHUNK};

    let compat = stream.compat();
    let (mut sr, mut sw) = tokio::io::split(compat);
    let to_child = tokio::spawn(async move {
        if let Some(mut si) = stdin {
            let _ = tokio::io::copy(&mut sr, &mut si).await;
        }
    });
    tokio::select! {
        _ = guard.cancelled() => {
            // Tree kill (process group / Job Object) with a bounded reap:
            // the shell and everything it spawned must die, never just the
            // shell.
            child
                .kill_and_reap(
                    crate::platform::process::REAP_BOUND,
                    "exec cancelled",
                )
                .await;
            to_child.abort();
            table.cancel(sid, "exec cancelled").await.ok();
        }
        status = child.wait() => {
            // Stream the command's output as DATA frames (bounded chunks),
            // then the terminal STATUS frame with the real exit status,
            // then FIN our output half.
            if let Some(mut so) = stdout {
                let mut buf = vec![0u8; EXEC_CHUNK];
                loop {
                    match so.read(&mut buf).await {
                        Ok(0) => break,
                        Ok(n) => {
                            if sw
                                .write_all(&encode_data_frame(&buf[..n]))
                                .await
                                .is_err()
                            {
                                // Collector gone (cap exceeded, link death):
                                // stop streaming — nothing still waits for a
                                // STATUS frame on a closed stream.
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
            // The honest terminal status; Unknown only if the wait itself
            // failed (no status was observable).
            let status = status
                .map(|st| ExecStatus::from_exit_status(&st))
                .unwrap_or(ExecStatus::Unknown);
            let _ = sw.write_all(&encode_status_frame(status)).await;
            let _ = sw.shutdown().await;
            to_child.abort();
            table.cancel(sid, "exec finished").await.ok();
        }
    }
}

/// Receive a pushed file: stream -> file, until EOF or the expected size.
/// Receive a pushed file over the established data session and answer with
/// a **completion receipt** (byte-counted, never EOF-delimited).
///
/// Contract:
/// * the initial `OpenAck` only means "sink ready" — data may flow;
/// * after the sender half-closes, the sink validates the received byte
///   count against the declared size (early EOF and over-runs are honest
///   failures, the partial file is removed), finishes `flush` + `sync_all`
///   with their errors surfaced, and writes the receipt frame on the same
///   stream: `ok` / `received` / bounded error text;
/// * the hub must not report success before reading an `ok` receipt whose
///   `received` equals the declared size.
async fn file_push_sink(
    path: &str,
    size: u64,
    stream: yamux::Stream,
    guard: CancelGuard,
    table: crate::core::SessionTableHandle,
    sid: SessId,
) {
    let mut file = match tokio::fs::File::create(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(%path, error = %e, "file_push create failed");
            table.cancel(sid, "create failed").await.ok();
            // The create failed before any data flowed; no receipt is owed
            // (the hub's open was already acked — kill the session so the
            // hub does not wait: the frame below relies on the writer half
            // still being alive for the failure receipt.
            let _ = send_failure_receipt(stream, format!("create failed: {e}")).await;
            return;
        }
    };
    let compat = stream.compat();
    let (mut r, mut w) = tokio::io::split(compat);
    let mut remaining = size;
    let mut buf = vec![0u8; FILE_CHUNK];
    let mut g = guard;

    // The outcome drives both the receipt and the row cleanup.
    let mut result: Result<(), String> = Ok(());
    loop {
        if remaining == 0 {
            break;
        }
        tokio::select! {
            _ = g.cancelled() => {
                // Explicit kill (Close / pruned link): no receipt is owed.
                tracing::warn!(%path, "file_push cancelled");
                table.cancel(sid, "file_push cancelled").await.ok();
                let _ = tokio::fs::remove_file(path).await;
                return;
            }
            read = r.read(&mut buf[..size.min(FILE_CHUNK as u64) as usize]) => match read {
                Ok(0) => {
                    // Premature EOF: EOF before the declared size arrived.
                    result = Err(format!(
                        "premature EOF at {} of {size} declared bytes",
                        size - remaining
                    ));
                    break;
                }
                Ok(k) => {
                    if k as u64 > remaining {
                        result = Err(format!(
                            "over-run: {} bytes arrived, {} declared",
                            size - remaining + k as u64, size
                        ));
                        break;
                    }
                    if let Err(e) = tokio::io::AsyncWriteExt::write_all(&mut file, &buf[..k]).await {
                        result = Err(format!("sink write failed: {e}"));
                        break;
                    }
                    remaining -= k as u64;
                }
                Err(e) => {
                    result = Err(format!("sink read failed: {e}"));
                    break;
                }
            },
        }
    }

    let received = size - remaining;
    match result {
        Ok(()) => {
            // Finish + fsync with errors surfaced: only a durable write
            // counts as success.
            if let Err(e) = tokio::io::AsyncWriteExt::flush(&mut file).await {
                tracing::warn!(%path, error = %e, "file_push flush failed");
                let _ =
                    send_push_receipt(&mut w, false, received, format!("flush failed: {e}")).await;
                let _ = tokio::fs::remove_file(path).await;
                table.cancel(sid, "file_push flush failed").await.ok();
                return;
            }
            if let Err(e) = file.sync_all().await {
                tracing::warn!(%path, error = %e, "file_push sync failed");
                let _ =
                    send_push_receipt(&mut w, false, received, format!("sync failed: {e}")).await;
                let _ = tokio::fs::remove_file(path).await;
                table.cancel(sid, "file_push sync failed").await.ok();
                return;
            }
            tracing::info!(%path, size, "file_push complete (receipt sent)");
            if send_push_receipt(&mut w, true, received, String::new())
                .await
                .is_err()
            {
                // The hub vanished before reading the receipt; the row still
                // ends normally on our side.
                tracing::warn!(%path, "file_push receipt could not be delivered");
            }
            table.cancel(sid, "file_push complete").await.ok();
        }
        Err(reason) => {
            tracing::warn!(%path, %reason, "file_push failed");
            let _ = send_push_receipt(&mut w, false, received, reason).await;
            let _ = tokio::fs::remove_file(path).await;
            table.cancel(sid, "file_push failed").await.ok();
        }
    }
}

/// Write one receipt frame over the data stream's write half (byte-counted,
/// the reader never needs EOF).
async fn send_push_receipt(
    w: &mut tokio::io::WriteHalf<tokio_util::compat::Compat<yamux::Stream>>,
    ok: bool,
    received: u64,
    error: String,
) -> std::result::Result<(), crate::core::Error> {
    use crate::wire::ctrl::encode_push_receipt;
    let frame = encode_push_receipt(ok, received, &error);
    tokio::io::AsyncWriteExt::write_all(w, &frame)
        .await
        .map_err(|e| crate::core::Error::Transport(format!("receipt write: {e}")))?;
    tokio::io::AsyncWriteExt::flush(w)
        .await
        .map_err(|e| crate::core::Error::Transport(format!("receipt flush: {e}")))?;
    // Half-close after the receipt: cheap, and lets relays wrap up.
    let _ = tokio::io::AsyncWriteExt::shutdown(w).await;
    Ok(())
}

/// Create-failure path: the writer half remains usable before any data
/// flowed, so still answer honestly instead of leaving the hub waiting.
async fn send_failure_receipt(stream: yamux::Stream, error: String) {
    let compat = stream.compat();
    let (_, mut w) = tokio::io::split(compat);
    let _ = send_push_receipt(&mut w, false, 0, error).await;
}

/// Send a pulled file: file -> stream, then FIN.
async fn file_pull_source(
    path: &str,
    stream: yamux::Stream,
    guard: CancelGuard,
    table: crate::core::SessionTableHandle,
    sid: SessId,
) {
    let mut file = match tokio::fs::File::open(path).await {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(%path, error = %e, "file_pull open failed");
            table.cancel(sid, "open failed").await.ok();
            return;
        }
    };
    let compat = stream.compat();
    let (_, mut w) = tokio::io::split(compat);
    let copy = Box::pin(async move {
        let res = tokio::io::copy(&mut file, &mut w).await;
        // FIN so the receiver sees EOF even on half-close.
        let _ = AsyncWriteExt::shutdown(&mut w).await;
        res
    });
    let mut g = guard;
    let cancel = Box::pin(g.cancelled());
    tokio::select! {
        _ = cancel => {
            table.cancel(sid, "file_pull cancelled").await.ok();
        }
        res = copy => {
            let _ = res;
            table.cancel(sid, "file_pull complete").await.ok();
        }
    }
    tracing::info!(%path, "file_pull complete");
}

#[cfg(test)]
mod push_tests {
    use super::*;
    use crate::core::{Role, SessId};
    use crate::hub::testkit::tcp_pair;
    use crate::wire::ctrl::{ControlMsg, Dest, Envelope, Open, OpenAck, StreamKind, CAP_LABEL};
    use crate::wire::driver::{spawn_driver, DriverConfig, NodeDriver};
    use crate::wire::noise::{Framing, NoiseConfig, Side, DEFAULT_CHAIN_ID};
    use crate::wire::session::{Incoming, PeerSession};
    use std::sync::Arc;
    use std::time::Duration;

    /// A raw "push origin" peer attached to a real edge driver whose
    /// EdgeNodeOps file_push_sink is the code under test.
    async fn edge_with_sink() -> (PeerSession, tokio::sync::mpsc::Receiver<Incoming>) {
        let id = crate::core::PeerId::generate().unwrap();
        let (ops, slot) = EdgeNodeOps::new();
        let drv = spawn_driver(
            DriverConfig::new(id, Role::Edge, "pw", Some("edge@sink".into())),
            ops,
        );
        let parent_down = Arc::new(tokio::sync::Notify::new());
        let _ = slot.set(EdgeHandle {
            driver: Arc::clone(&drv),
            parent_down,
        });

        let (sender_io, edge_io) = tcp_pair().await;
        let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let sender_hello = crate::wire::ctrl::Hello {
            version: crate::VERSION.into(),
            peer_id: crate::core::PeerId::generate().unwrap(),
            role: Role::Hub,
            capabilities: vec![format!("{}sender@sink", CAP_LABEL)],
        };
        let (inc_tx, inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let attach_fut = {
            let drv = Arc::clone(&drv);
            tokio::spawn(async move { drv.attach(edge_io, false).await })
        };
        let sender = PeerSession::spawn(
            sender_io,
            Side::Initiator,
            &noise,
            &sender_hello,
            Duration::from_secs(5),
            inc_tx,
            tokio::sync::oneshot::channel::<crate::core::PeerId>().0,
        )
        .await
        .expect("sender session");
        attach_fut
            .await
            .expect("attach task")
            .expect("edge attached the sender link");
        let _edge_driver: Arc<NodeDriver> = drv;
        (sender, inc_rx)
    }

    /// The REAL sink must reject a short stream (premature EOF before the
    /// declared size) with `ok=false`, the exact received count, and must
    /// delete the partial file. The sender follows the production sequence:
    /// write payload (short), half-close, read the byte-counted receipt.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn sink_rejects_premature_eof_and_deletes_partial_file() {
        let (sender, mut inc_rx) = edge_with_sink().await;
        let sid = SessId(4711);
        let dir = std::env::temp_dir().join(format!("xsink-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let remote_path = dir.join("partial.bin");

        let declared: u64 = 1024;
        let params = serde_json::json!({
            "path": remote_path.display().to_string(),
            "size": declared,
        });
        sender
            .send_env(Envelope {
                dst: Dest::Near,
                req: sid,
                msg: ControlMsg::Open(Open {
                    req: sid,
                    kind: StreamKind::FilePush,
                    target: params.to_string(),
                }),
            })
            .await
            .expect("push open sent");

        // Adopt the data stream the sink opens toward us: exactly the
        // waiter the hub registers in production.
        let waiter = sender.expect_stream(sid).await;
        // Wait for the OpenAck ("sink ready") on the control channel — any
        // nack fails the test.
        let acked = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let inc = inc_rx.recv().await.expect("incoming alive");
                match inc.env.msg {
                    ControlMsg::OpenAck(OpenAck {
                        ok: false, error, ..
                    }) => panic!("sink refused the open: {error:?}"),
                    ControlMsg::OpenAck(_) => return,
                    _ => {}
                }
            }
        })
        .await;
        acked.expect("sink acks within budget");

        let mut data = sender
            .await_stream(waiter)
            .await
            .expect("sink opened the data stream");

        // Short write: 300 of 1024 declared bytes, then half-close.
        let sent: u64 = 300;
        use futures_util::io::AsyncWriteExt as _;
        data.write_all(&vec![0xA5u8; sent as usize])
            .await
            .expect("short payload write");
        data.close().await.expect("premature FIN");

        // Read the byte-counted receipt back (never EOF-delimited).
        let receipt = read_receipt(&mut data).await.expect("receipt arrives");
        assert!(
            !receipt.ok,
            "premature EOF must not read as success: {receipt:?}"
        );
        assert_eq!(
            receipt.received, sent,
            "receipt carries the exact received count"
        );
        assert!(
            receipt.error.contains("EOF") || receipt.error.contains("declared"),
            "receipt explains the short write: {receipt:?}"
        );
        // The sink sends the failure receipt before its async cleanup
        // finishes, so receipt arrival is not a deletion barrier. Poll the
        // actual filesystem with a hard bound instead of assuming the
        // scheduler already ran remove_file (Windows exposes this race).
        let deletion_deadline = Instant::now() + Duration::from_secs(5);
        while remote_path.exists() {
            assert!(
                Instant::now() < deletion_deadline,
                "partial file must be deleted after the rejection"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Byte-counted receipt read over the sink's data stream (mirrors the
    /// hub side, without importing it).
    async fn read_receipt(
        data: &mut yamux::Stream,
    ) -> Result<crate::wire::ctrl::PushReceipt, String> {
        use crate::wire::ctrl::{decode_push_receipt, push_receipt_frame_len, PUSH_RECEIPT_HDR};
        use futures_util::io::AsyncReadExt as _;
        tokio::time::timeout(Duration::from_secs(5), async {
            let mut header = [0u8; PUSH_RECEIPT_HDR];
            data.read_exact(&mut header)
                .await
                .map_err(|e| format!("receipt header: {e}"))?;
            let frame_len = push_receipt_frame_len(&header).map_err(|e| format!("{e}"))?;
            let mut frame = Vec::with_capacity(frame_len);
            frame.extend_from_slice(&header);
            if frame_len > PUSH_RECEIPT_HDR {
                let mut err_text = vec![0u8; frame_len - PUSH_RECEIPT_HDR];
                data.read_exact(&mut err_text)
                    .await
                    .map_err(|e| format!("receipt body: {e}"))?;
                frame.extend_from_slice(&err_text);
            }
            decode_push_receipt(&frame).map_err(|e| format!("{e}"))
        })
        .await
        .map_err(|_| "receipt deadline exceeded".to_string())?
    }

    /// The PRODUCTION exec pump (real `EdgeNodeOps`, real `sh -c` child)
    /// must speak the framed exec protocol on the data stream: the
    /// command's output as typed DATA frames, exactly one terminal STATUS
    /// frame carrying the child's real termination, then FIN. A command
    /// that exits 42 stays a readable *completed* stream — no magic suffix
    /// inside arbitrary child output.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_pump_frames_output_and_reports_the_real_status() {
        let (sender, mut inc_rx) = edge_with_sink().await;
        let sid = SessId(5150);
        let marker = format!("edge-exec-marker-{}", std::process::id());
        #[cfg(unix)]
        let command = format!("echo {marker}; exit 42");
        #[cfg(windows)]
        let command = format!("echo {marker}& exit 42");

        sender
            .send_env(Envelope {
                dst: Dest::Near,
                req: sid,
                msg: ControlMsg::Open(Open {
                    req: sid,
                    kind: StreamKind::Exec,
                    target: command.clone(),
                }),
            })
            .await
            .expect("exec open sent");

        // Adopt the data stream the edge opens toward us: exactly the
        // waiter the hub registers in production.
        let waiter = sender.expect_stream(sid).await;
        // The edge must ack (the real spawn succeeded) — a nack fails.
        let acked = tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let inc = inc_rx.recv().await.expect("incoming alive");
                match inc.env.msg {
                    ControlMsg::OpenAck(OpenAck {
                        ok: false, error, ..
                    }) => panic!("edge refused the exec open: {error:?}"),
                    ControlMsg::OpenAck(_) => return,
                    _ => {}
                }
            }
        })
        .await;
        acked.expect("edge acks the exec open within budget");

        let data = sender
            .await_stream(waiter)
            .await
            .expect("edge opened the exec data stream");

        // Decode the protocol off the adopted stream end.
        use tokio_util::compat::FuturesAsyncReadCompatExt as _;
        let compat = data.compat();
        let (mut r, _w) = tokio::io::split(compat);
        use crate::wire::execframe::{read_frame, ExecFrame, ExecStatus};
        let cap = 8 * 1024 * 1024;

        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut r, None, cap))
            .await
            .expect("output frame arrives")
            .expect("output frame read");
        #[cfg(unix)]
        let expected_data = format!("{marker}\n");
        #[cfg(windows)]
        let expected_data = format!("{marker}\r\n");
        assert_eq!(
            frame,
            ExecFrame::Data(expected_data.into_bytes()),
            "the child's output rides a typed DATA frame"
        );

        let frame = tokio::time::timeout(Duration::from_secs(5), read_frame(&mut r, None, cap))
            .await
            .expect("status frame arrives")
            .expect("status frame read");
        assert_eq!(
            frame,
            ExecFrame::Status(ExecStatus::Exit(42)),
            "the REAL nonzero status terminates the stream"
        );

        // Then the pump FINs its half: clean EOF, no trailing magic.
        use tokio::io::AsyncReadExt as _;
        let mut probe = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), r.read(&mut probe))
            .await
            .expect("EOF settles")
            .expect("read after the status frame");
        assert_eq!(
            n, 0,
            "the stream FINs right after the STATUS frame (protocol-conformant end)"
        );
    }

    /// A real edge driver with a raw "hub-peer" uplink, for exercising the
    /// production dial-back flow (`remote_listen_conn`) against a
    /// hand-driven far end. Returns the driver so the supervised table can
    /// be inspected.
    async fn edge_with_dial_link() -> (
        Arc<NodeDriver>,
        PeerSession,
        tokio::sync::mpsc::Receiver<Incoming>,
    ) {
        let id = PeerId::generate().unwrap();
        let (ops, slot) = EdgeNodeOps::new();
        let drv = spawn_driver(
            DriverConfig::new(id, Role::Edge, "pw", Some("edge@dialback".into())),
            ops,
        );
        let parent_down = Arc::new(Notify::new());
        let _ = slot.set(EdgeHandle {
            driver: Arc::clone(&drv),
            parent_down,
        });

        let (sender_io, edge_io) = tcp_pair().await;
        let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let sender_hello = crate::wire::ctrl::Hello {
            version: crate::VERSION.into(),
            peer_id: PeerId::generate().unwrap(),
            role: Role::Hub,
            capabilities: vec![],
        };
        let (inc_tx, inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let attach_fut = {
            let drv = Arc::clone(&drv);
            tokio::spawn(async move { drv.attach(edge_io, false).await })
        };
        let sender = PeerSession::spawn(
            sender_io,
            Side::Initiator,
            &noise,
            &sender_hello,
            Duration::from_secs(5),
            inc_tx,
            tokio::sync::oneshot::channel::<PeerId>().0,
        )
        .await
        .expect("hub-side peer session");
        attach_fut
            .await
            .expect("attach task")
            .expect("edge attached the uplink");
        (drv, sender, inc_rx)
    }

    /// Supervised dial_back rows currently in the edge's session table.
    async fn dial_rows(drv: &Arc<NodeDriver>) -> Vec<crate::core::SessionView> {
        drv.table()
            .list()
            .await
            .into_iter()
            .filter(|v| v.kind == SessionKind::DialBack.as_str())
            .collect()
    }

    /// Dial-back correlation on the production path: nothing is registered
    /// before the hub's OpenAck; the in-flight DialBack row is keyed by
    /// the REAL OpenAck stream id (the req the hub side saw); ending the
    /// dial removes the row.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn dial_back_rows_track_the_real_openack_sid_and_cleanup_removes_them() {
        let (drv, sender, inc_rx) = edge_with_dial_link().await;
        assert!(drv.root_peer().is_some(), "uplink wires a root");

        let (permit_tx, permit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (close_tx, close_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let hub_side = {
            let sender = sender.clone();
            tokio::spawn(async move {
                let mut permit = permit_rx;
                let mut close_rx = close_rx;
                let mut inc_rx = inc_rx;
                while let Some(inc) = inc_rx.recv().await {
                    let ControlMsg::Open(open) = inc.env.msg else {
                        continue;
                    };
                    // Pre-ack observation point: the edge is parked inside
                    // open_target waiting for this ack.
                    let _ = open_seen_tx.send(open.req).await;
                    let _ = permit.recv().await;
                    let held = sender
                        .open_tagged(open.req)
                        .await
                        .expect("hub side opens the dial-back data stream");
                    sender
                        .send_env(Envelope {
                            dst: Dest::Near,
                            req: open.req,
                            msg: ControlMsg::OpenAck(OpenAck {
                                req: open.req,
                                stream_id: open.req,
                                ok: true,
                                error: None,
                            }),
                        })
                        .await
                        .expect("hub side acks with the real wire id");
                    close_rx.recv().await;
                    drop(held);
                    break;
                }
            })
        };

        let (sock, local_end) = tcp_pair().await;
        let peer: std::net::SocketAddr = "127.0.0.1:12345".parse().unwrap();
        let conn = {
            let drv = Arc::clone(&drv);
            tokio::spawn(async move {
                remote_listen_conn(drv, sock, "127.0.0.1:18080".into(), peer).await
            })
        };

        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("dial-back open reaches the hub side")
            .expect("hub-side task alive");
        assert!(
            dial_rows(&drv).await.is_empty(),
            "no dial_back row may exist before the hub acks (preallocated ids are the defect)"
        );

        permit_tx.send(()).await.expect("release the ack gate");
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        loop {
            let rows = dial_rows(&drv).await;
            if rows.len() == 1 && rows[0].id == req && !rows[0].pending {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "supervised dial_back row keyed by the real OpenAck sid never appeared; last={rows:?}"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }

        // Cleanup: both ends go away -> the pump ends -> the row is gone.
        close_tx.send(()).await.expect("release the stream gate");
        drop(local_end);
        let deadline = std::time::Instant::now() + Duration::from_secs(4);
        while !dial_rows(&drv).await.is_empty() {
            assert!(
                std::time::Instant::now() < deadline,
                "dial_back row survived the ended session"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        conn.await
            .expect("conn task alive")
            .expect("dial-back finished cleanly");
        hub_side.await.expect("hub-side task finished");
    }

    /// A refused dial-back surfaces an error and never registers a
    /// session row — no preallocated junk, no orphan on refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn dial_back_refusal_leaves_no_session_row() {
        let (drv, sender, inc_rx) = edge_with_dial_link().await;
        let hub_side = tokio::spawn(async move {
            let mut inc_rx = inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                let ControlMsg::Open(open) = inc.env.msg else {
                    continue;
                };
                sender
                    .send_env(Envelope {
                        dst: Dest::Near,
                        req: open.req,
                        msg: ControlMsg::OpenAck(OpenAck {
                            req: open.req,
                            stream_id: open.req,
                            ok: false,
                            error: Some("refused by the test hub side".into()),
                        }),
                    })
                    .await
                    .expect("hub side nacks");
            }
        });

        let (sock, _local_end) = tcp_pair().await;
        let conn = {
            let drv = Arc::clone(&drv);
            tokio::spawn(async move {
                remote_listen_conn(
                    drv,
                    sock,
                    "127.0.0.1:18080".into(),
                    "127.0.0.1:12345".parse().unwrap(),
                )
                .await
            })
        };
        let res = tokio::time::timeout(Duration::from_secs(4), conn)
            .await
            .expect("refused dial-back settles")
            .expect("task alive");
        assert!(res.is_err(), "refused dial-back must surface an error");
        assert!(
            dial_rows(&drv).await.is_empty(),
            "a refused dial-back must not leave a session row"
        );
        hub_side.abort();
    }
}
