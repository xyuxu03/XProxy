use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tokio_util::compat::FuturesAsyncReadCompatExt;

use crate::core::{
    cancel_pair, CancelGuard, Error, PeerId, Result, SessId, SessionKind, SessionRecord,
};
use crate::hub::state::HubRuntime;
use crate::wire::ctrl::StreamKind;
use crate::wire::execframe::{read_frame, ExecFrame, ExecStatus};

const EXEC_COLLECT: Duration = Duration::from_secs(30);
pub(crate) const EXEC_OUTPUT_CAP: usize = 8 * 1024 * 1024;
const PUSH_RECEIPT_TIMEOUT: Duration = Duration::from_secs(30);
const FILE_CHUNK: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecOutcome {
    pub output: String,
    pub status: ExecStatus,
}

impl HubRuntime {
    async fn close_unsupervised(&self, node: PeerId, sid: SessId, why: &str) {
        tracing::warn!(%sid, %node, why, "local supervision failed; closing the remote session");
        if let Err(e) = self
            .inner
            .driver
            .close_session_to(node, sid, &format!("local supervision failed: {why}"))
            .await
        {
            tracing::warn!(
                %sid,
                error = %e,
                "close of unsupervised session failed; remote session lingers until link death"
            );
        }
    }

    async fn supervise_open_session(
        &self,
        sid: SessId,
        kind: SessionKind,
        label: String,
        peer: PeerId,
    ) -> Result<()> {
        self.supervise_pumped_session(sid, kind, label, peer)
            .await
            .map(|_| ())
    }

    pub(crate) async fn supervise_pumped_session(
        &self,
        sid: SessId,
        kind: SessionKind,
        label: String,
        peer: PeerId,
    ) -> Result<CancelGuard> {
        let table = self.inner.driver.table();
        let (cancel, guard) = cancel_pair();
        let rec = SessionRecord {
            id: sid,
            kind,
            label,
            peer: Some(peer),
            started: Instant::now(),
            cancel,
        };
        if let Err(e) = table.insert(rec).await {
            self.close_unsupervised(peer, sid, "insert failed").await;
            return Err(Error::Session(format!(
                "cannot supervise {kind} session {sid}: {e}"
            )));
        }
        if let Err(e) = table.activate(sid).await {
            self.close_unsupervised(peer, sid, "activate failed").await;
            if let Err(cleanup) = table.cancel(sid, "cleanup after activation failure").await {
                tracing::warn!(%sid, error = %cleanup, "failed to drop the pending row");
            }
            return Err(Error::Session(format!(
                "cannot activate {kind} session {sid}: {e}"
            )));
        }
        Ok(guard)
    }

    async fn retire_session_row(&self, sid: SessId, reason: &str) {
        if let Err(e) = self.inner.driver.table().cancel(sid, reason).await {
            tracing::warn!(%sid, error = %e, "session row cleanup failed");
        }
    }

    pub(crate) async fn kill_and_reap_bounded(
        child: &mut crate::platform::process::Child,
        why: &str,
    ) {
        child
            .kill_and_reap(crate::platform::process::REAP_BOUND, why)
            .await;
    }

    pub async fn exec(self: &Arc<Self>, cmd: &str) -> Result<String> {
        Ok(self.exec_outcome(cmd).await?.output)
    }

    pub async fn exec_outcome(self: &Arc<Self>, cmd: &str) -> Result<ExecOutcome> {
        self.exec_outcome_with(cmd, EXEC_COLLECT, EXEC_OUTPUT_CAP)
            .await
    }

    pub(crate) async fn exec_outcome_with(
        self: &Arc<Self>,
        cmd: &str,
        budget: Duration,
        cap: usize,
    ) -> Result<ExecOutcome> {
        match self.current().await {
            None => exec_local_collect(cmd, budget, cap).await,
            Some(node) => {
                let (ack, stream) = self
                    .inner
                    .driver
                    .open_target(node.id, StreamKind::Exec, cmd)
                    .await?;
                let sid = ack.stream_id;
                let stream = stream
                    .ok_or_else(|| Error::protocol("exec executor did not open a data stream"))?;
                self.supervise_open_session(sid, SessionKind::Exec, format!("exec {cmd}"), node.id)
                    .await?;

                let compat = stream.compat();
                let (r, _w) = tokio::io::split(compat);
                self.exec_remote_collect(r, budget, cap, node.id, sid).await
            }
        }
    }

    pub(crate) async fn exec_remote_collect<R>(
        &self,
        mut rd: R,
        budget: Duration,
        cap: usize,
        node: PeerId,
        sid: SessId,
    ) -> Result<ExecOutcome>
    where
        R: tokio::io::AsyncRead + Unpin,
    {
        use tokio::io::AsyncReadExt;

        let mut collected: Vec<u8> = Vec::new();
        let mut status: Option<ExecStatus> = None;
        let frames = async {
            loop {
                let mut tag = [0u8; 1];
                let n = rd
                    .read(&mut tag)
                    .await
                    .map_err(|e| Error::Transport(format!("exec read: {e}")))?;
                if n == 0 {
                    return match status {
                        Some(_) => Ok(()),
                        None => Err(Error::protocol(
                            "exec stream ended without a status frame (cut link or edge crash)",
                        )),
                    };
                }
                match read_frame(&mut rd, Some(tag[0]), cap.saturating_sub(collected.len())).await?
                {
                    ExecFrame::Data(bytes) => {
                        if status.is_some() {
                            return Err(Error::protocol("exec data frame after terminal status"));
                        }
                        collected.extend_from_slice(&bytes);
                    }
                    ExecFrame::Status(s) => {
                        if status.replace(s).is_some() {
                            return Err(Error::protocol("duplicate exec status frame"));
                        }
                    }
                }
            }
        };
        match tokio::time::timeout(budget, frames).await {
            Ok(Ok(())) => {
                self.retire_session_row(sid, "exec finished").await;
                Ok(ExecOutcome {
                    output: String::from_utf8_lossy(&collected).to_string(),
                    status: status.unwrap_or(ExecStatus::Unknown),
                })
            }
            Ok(Err(e)) => {
                tracing::warn!(
                    %sid,
                    %node,
                    error = %e,
                    "exec data stream failed; closing the remote process"
                );
                let reason = format!("exec failed: {e}");
                if let Err(close_err) = self.inner.driver.close_session_to(node, sid, &reason).await
                {
                    tracing::warn!(
                        %sid,
                        error = %close_err,
                        "post-error Close undeliverable; edge child dies with its link"
                    );
                }
                self.retire_session_row(sid, "exec failed").await;
                Err(e)
            }
            Err(_) => {
                tracing::warn!(
                    %sid,
                    %node,
                    ?budget,
                    "exec collect deadline hit; closing the remote process"
                );
                if let Err(e) = self
                    .inner
                    .driver
                    .close_session_to(node, sid, "exec deadline exceeded")
                    .await
                {
                    tracing::warn!(
                        %sid,
                        error = %e,
                        "deadline Close could not be delivered; edge child dies with its link"
                    );
                }
                self.retire_session_row(sid, "exec deadline exceeded").await;
                Err(Error::Timeout(budget))
            }
        }
    }

    pub async fn file_push(self: &Arc<Self>, local: PathBuf, remote: PathBuf) -> Result<u64> {
        self.file_push_with(local, remote, PUSH_RECEIPT_TIMEOUT)
            .await
    }

    pub(crate) async fn file_push_with(
        self: &Arc<Self>,
        local: PathBuf,
        remote: PathBuf,
        receipt_budget: Duration,
    ) -> Result<u64> {
        let node = self
            .current()
            .await
            .ok_or_else(|| Error::Usage("file push: select an edge first".into()))?;
        let meta = tokio::fs::metadata(&local).await.map_err(Error::Io)?;
        if !meta.is_file() {
            return Err(Error::Usage(format!("{} is not a file", local.display())));
        }
        let declared = meta.len();
        let params = serde_json::json!({
            "path": remote.display().to_string(),
            "size": declared,
        });
        let (ack, stream) = self
            .inner
            .driver
            .open_target(node.id, StreamKind::FilePush, &params.to_string())
            .await?;
        let sid = ack.stream_id;
        let stream = stream
            .ok_or_else(|| Error::protocol("file push executor did not open a data stream"))?;
        self.supervise_open_session(
            sid,
            SessionKind::FilePush,
            format!("push {} -> {}", local.display(), remote.display()),
            node.id,
        )
        .await?;

        let res = self
            .push_and_collect_receipt(&local, stream, declared, receipt_budget)
            .await;

        match res {
            Ok(sent) => {
                self.retire_session_row(sid, "file push finished").await;
                Ok(sent)
            }
            Err(e) => {
                tracing::warn!(%sid, error = %e, "file push failed; closing the remote sink");
                if let Err(close_err) = self
                    .inner
                    .driver
                    .close_session_to(node.id, sid, "file push failed")
                    .await
                {
                    tracing::warn!(%sid, error = %close_err, "post-failure Close undeliverable");
                }
                self.retire_session_row(sid, "file push failed").await;
                Err(e)
            }
        }
    }

    async fn push_and_collect_receipt(
        &self,
        local: &PathBuf,
        stream: yamux::Stream,
        declared: u64,
        receipt_budget: Duration,
    ) -> Result<u64> {
        use crate::wire::ctrl::{decode_push_receipt, push_receipt_frame_len, PUSH_RECEIPT_HDR};
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let compat = stream.compat();
        let (mut r, mut w) = tokio::io::split(compat);

        let mut file = tokio::fs::File::open(local)
            .await
            .map_err(|e| Error::Transport(format!("open {}: {e}", local.display())))?;
        let mut sent: u64 = 0;
        let mut buf = vec![0u8; FILE_CHUNK];
        loop {
            let n = file
                .read(&mut buf)
                .await
                .map_err(|e| Error::Transport(format!("read: {e}")))?;
            if n == 0 {
                break;
            }
            w.write_all(&buf[..n])
                .await
                .map_err(|e| Error::Transport(format!("write: {e}")))?;
            sent += n as u64;
        }
        w.shutdown()
            .await
            .map_err(|e| Error::Transport(format!("finish: {e}")))?;

        let receipt = tokio::time::timeout(receipt_budget, async {
            let mut header = [0u8; PUSH_RECEIPT_HDR];
            r.read_exact(&mut header)
                .await
                .map_err(|e| Error::Transport(format!("receipt header read: {e}")))?;
            let frame_len = push_receipt_frame_len(&header)?;
            let mut frame = Vec::with_capacity(frame_len);
            frame.extend_from_slice(&header);
            if frame_len > PUSH_RECEIPT_HDR {
                let mut err_text = vec![0u8; frame_len - PUSH_RECEIPT_HDR];
                r.read_exact(&mut err_text)
                    .await
                    .map_err(|e| Error::Transport(format!("receipt body read: {e}")))?;
                frame.extend_from_slice(&err_text);
            }
            decode_push_receipt(&frame)
        })
        .await
        .map_err(|_| Error::Timeout(receipt_budget))??;

        if !receipt.ok {
            return Err(Error::Transport(format!(
                "remote sink rejected the push: {}",
                if receipt.error.is_empty() {
                    "no reason given"
                } else {
                    &receipt.error
                }
            )));
        }
        if receipt.received != declared || receipt.received != sent {
            return Err(Error::Transport(format!(
                "receipt byte mismatch: received {}, declared {declared}, sent {sent}",
                receipt.received
            )));
        }
        Ok(sent)
    }

    pub async fn file_pull(self: &Arc<Self>, remote: PathBuf, local: PathBuf) -> Result<u64> {
        let node = self
            .current()
            .await
            .ok_or_else(|| Error::Usage("file pull: select an edge first".into()))?;
        let params = serde_json::json!({
            "path": remote.display().to_string(),
        });
        let (ack, stream) = self
            .inner
            .driver
            .open_target(node.id, StreamKind::FilePull, &params.to_string())
            .await?;
        let sid = ack.stream_id;
        let stream = stream
            .ok_or_else(|| Error::protocol("file pull executor did not open a data stream"))?;
        self.supervise_open_session(
            sid,
            SessionKind::FilePull,
            format!("pull {} -> {}", remote.display(), local.display()),
            node.id,
        )
        .await?;

        let res = self.pull_bytes(stream, &local).await;
        self.retire_session_row(sid, "file pull finished").await;
        res
    }

    async fn pull_bytes(&self, stream: yamux::Stream, local: &PathBuf) -> Result<u64> {
        let mut file = tokio::fs::File::create(local)
            .await
            .map_err(|e| Error::Transport(format!("create {}: {e}", local.display())))?;
        let compat = stream.compat();
        let (mut r, _) = tokio::io::split(compat);
        let n = tokio::io::copy(&mut r, &mut file)
            .await
            .map_err(|e| Error::Transport(format!("copy: {e}")))?;
        Ok(n)
    }
}

async fn exec_local_collect(cmd: &str, budget: Duration, cap: usize) -> Result<ExecOutcome> {
    let mut command = crate::platform::process::shell_command(cmd);
    command
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped());
    let mut child = match crate::platform::process::Child::spawn(command) {
        Ok(child) => child,
        Err(e) => return Err(Error::Transport(format!("spawn: {e}"))),
    };
    match child.take_stdout() {
        Some(pipe) => exec_local_with_reader(pipe, &mut child, budget, cap).await,
        None => exec_local_with_reader(tokio::io::empty(), &mut child, budget, cap).await,
    }
}

pub(crate) async fn exec_local_with_reader<R>(
    rd: R,
    child: &mut crate::platform::process::Child,
    budget: Duration,
    cap: usize,
) -> Result<ExecOutcome>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let deadline = tokio::time::Instant::now() + budget;
    let mut out = Vec::new();
    let mut limited = rd.take(cap as u64 + 1);
    let read = async {
        use tokio::io::AsyncReadExt;
        limited.read_to_end(&mut out).await
    };
    tokio::select! {
        _ = tokio::time::sleep_until(deadline) => {
            HubRuntime::kill_and_reap_bounded(child, "exec deadline").await;
            return Err(Error::Timeout(budget));
        }
        r = read => match r {
            Ok(_) => {}
            Err(e) => {
                HubRuntime::kill_and_reap_bounded(child, "exec read failure").await;
                return Err(Error::Transport(format!("exec read: {e}")));
            }
        }
    }
    if out.len() > cap {
        tracing::warn!(
            bytes = out.len(),
            cap,
            "exec output exceeded the collection cap; killing the child"
        );
        HubRuntime::kill_and_reap_bounded(child, "exec output cap exceeded").await;
        return Err(Error::Transport(format!(
            "exec output cap exceeded: {collected} bytes collected exceeds the {cap}-byte cap",
            collected = out.len(),
        )));
    }
    let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
    match tokio::time::timeout(remaining, child.wait()).await {
        Ok(Ok(status)) => Ok(ExecOutcome {
            output: String::from_utf8_lossy(&out).to_string(),
            status: ExecStatus::from_exit_status(&status),
        }),
        Ok(Err(e)) => {
            HubRuntime::kill_and_reap_bounded(child, "exec wait error").await;
            Err(Error::Transport(format!("exec wait: {e}")))
        }
        Err(_) => {
            HubRuntime::kill_and_reap_bounded(child, "exec wait exceeded budget").await;
            Err(Error::Timeout(budget))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::SessionKind;
    use crate::hub::testkit;
    use crate::wire::ctrl::{ControlMsg, Dest, Envelope, OpenAck};
    use crate::wire::execframe::ExecStatus;
    use std::time::Instant;

    async fn rows_of(rt: &Arc<HubRuntime>, kind: SessionKind) -> Vec<crate::core::SessionView> {
        rt.driver()
            .table()
            .list()
            .await
            .into_iter()
            .filter(|v| v.kind == kind.as_str())
            .collect()
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_session_row_tracks_the_real_openack_sid() {
        let link = testkit::boot_with_executor("edge@exec").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let (permit1_tx, permit1_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (permit2_tx, permit2_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut permit1 = permit1_rx;
            let mut permit2 = permit2_rx;
            let mut inc_rx = link.inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                let ControlMsg::Open(open) = inc.env.msg else {
                    continue;
                };
                let _ = open_seen_tx.send(open.req).await;
                let _ = permit1.recv().await;
                let mut data = session
                    .open_tagged(open.req)
                    .await
                    .expect("executor opens exec data stream");
                session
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
                    .expect("executor acks");
                let _ = ready_tx.send(open.req).await;
                let _ = permit2.recv().await;
                use futures_util::io::AsyncWriteExt as _;
                data.write_all(&crate::wire::execframe::encode_data_frame(b"exec-ok\n"))
                    .await
                    .expect("executor writes the data frame");
                data.write_all(&crate::wire::execframe::encode_status_frame(
                    ExecStatus::Exit(0),
                ))
                .await
                .expect("executor writes the status frame");
                data.close().await.expect("executor FINs");
            }
        });

        let hub_task = {
            let rt = rt.clone();
            tokio::spawn(async move { rt.exec("uname -a").await })
        };

        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("exec open reaches the executor")
            .expect("service alive");

        let pre = rows_of(&rt, SessionKind::Exec).await;
        assert!(pre.is_empty(), "no exec row before the ack; saw {pre:?}");

        permit1_tx.send(()).await.expect("release ack gate");
        let ready = tokio::time::timeout(Duration::from_secs(4), ready_rx.recv())
            .await
            .expect("executor signalled post-ack")
            .expect("service alive");
        assert_eq!(ready, req, "executor acked exactly the wire req");

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let rows = rows_of(&rt, SessionKind::Exec).await;
            if rows.iter().any(|r| r.id == req && !r.pending) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "supervised exec row {req} never appeared/activated"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert_eq!(
            rows_of(&rt, SessionKind::Exec).await.len(),
            1,
            "no unrelated exec rows"
        );

        permit2_tx.send(()).await.expect("release fin gate");
        let out = tokio::time::timeout(Duration::from_secs(8), hub_task)
            .await
            .expect("exec completes")
            .expect("task alive")
            .expect("exec succeeded");
        assert_eq!(out.trim_end(), "exec-ok");

        let deadline = Instant::now() + Duration::from_secs(4);
        while !rows_of(&rt, SessionKind::Exec).await.is_empty() {
            assert!(
                Instant::now() < deadline,
                "exec row was not cleaned up after completion"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_refusal_leaves_no_session_row() {
        let link = testkit::boot_with_executor("edge@execrefused").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut inc_rx = link.inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                let ControlMsg::Open(open) = inc.env.msg else {
                    continue;
                };
                session
                    .send_env(Envelope {
                        dst: Dest::Near,
                        req: open.req,
                        msg: ControlMsg::OpenAck(OpenAck {
                            req: open.req,
                            stream_id: open.req,
                            ok: false,
                            error: Some("refused by the test executor".into()),
                        }),
                    })
                    .await
                    .expect("executor nacks");
            }
        });

        let res = tokio::time::timeout(Duration::from_secs(6), rt.exec("nope")).await;
        assert!(
            matches!(&res, Ok(Err(_))),
            "refused exec must surface an error, got {res:?}"
        );
        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "no exec rows may linger after a refused open"
        );
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn file_push_session_row_tracks_the_real_openack_sid() {
        const SIZE: usize = 512 * 1024;
        let link = testkit::boot_with_executor("edge@push").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let tmp = std::env::temp_dir().join(format!("xpush-test-{}.bin", std::process::id()));
        tokio::fs::write(&tmp, vec![0xA5u8; SIZE])
            .await
            .expect("write test file");

        let (permit1_tx, permit1_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (permit2_tx, permit2_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (ready_tx, mut ready_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (bytes_tx, mut bytes_rx) = tokio::sync::mpsc::channel::<usize>(4);
        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut permit1 = permit1_rx;
            let mut permit2 = permit2_rx;
            let mut inc_rx = link.inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                let ControlMsg::Open(open) = inc.env.msg else {
                    continue;
                };
                let _ = open_seen_tx.send(open.req).await;
                let _ = permit1.recv().await;
                let mut data = session
                    .open_tagged(open.req)
                    .await
                    .expect("executor opens push data stream");
                session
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
                    .expect("executor acks");
                let _ = ready_tx.send(open.req).await;
                let _ = permit2.recv().await;
                use futures_util::io::AsyncReadExt as _;
                let mut buf = Vec::new();
                let _ = data.read_to_end(&mut buf).await;
                let _ = bytes_tx.send(buf.len()).await;
                use futures_util::io::AsyncWriteExt as _;
                let frame = crate::wire::ctrl::encode_push_receipt(true, buf.len() as u64, "");
                data.write_all(&frame).await.expect("receipt send");
                data.flush().await.expect("receipt flush");
            }
        });

        let hub_task = {
            let rt = rt.clone();
            let tmp = tmp.clone();
            tokio::spawn(async move { rt.file_push(tmp.clone(), "remote.bin".into()).await })
        };

        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("push open reaches the executor")
            .expect("service alive");
        let pre = rows_of(&rt, SessionKind::FilePush).await;
        assert!(
            pre.is_empty(),
            "no file_push row before the ack; saw {pre:?}"
        );

        permit1_tx.send(()).await.expect("release ack gate");
        let ready = tokio::time::timeout(Duration::from_secs(4), ready_rx.recv())
            .await
            .expect("executor signalled post-ack")
            .expect("service alive");
        assert_eq!(ready, req);

        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let rows = rows_of(&rt, SessionKind::FilePush).await;
            if rows.iter().any(|r| r.id == req && !r.pending) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "supervised file_push row {req} never appeared/activated"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let rows = rows_of(&rt, SessionKind::FilePush).await;
        assert_eq!(rows.len(), 1, "no unrelated file_push rows: {rows:?}");

        permit2_tx.send(()).await.expect("release drain gate");
        let pushed = tokio::time::timeout(Duration::from_secs(10), hub_task)
            .await
            .expect("push completes")
            .expect("task alive")
            .expect("push succeeded");
        assert_eq!(pushed, SIZE as u64);
        let received = tokio::time::timeout(Duration::from_secs(4), bytes_rx.recv())
            .await
            .expect("executor reports received size")
            .expect("service alive");
        assert_eq!(received, SIZE, "executor received the pushed bytes");

        let deadline = Instant::now() + Duration::from_secs(4);
        while !rows_of(&rt, SessionKind::FilePush).await.is_empty() {
            assert!(
                Instant::now() < deadline,
                "file_push row was not cleaned up after completion"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        service.abort();
        let _ = tokio::fs::remove_file(&tmp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_deadline_times_out_closes_remote_and_cleans_row() {
        let link = testkit::boot_with_executor("edge@exectimeout").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (closes_tx, mut closes_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut inc_rx = link.inc_rx;
            let mut held: Vec<yamux::Stream> = Vec::new();
            while let Some(inc) = inc_rx.recv().await {
                match inc.env.msg {
                    ControlMsg::Open(open) => {
                        let mut data = session
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens exec data stream");
                        session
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
                            .expect("executor acks");
                        let _ = open_seen_tx.send(open.req).await;
                        use futures_util::io::AsyncWriteExt as _;
                        data.write_all(&crate::wire::execframe::encode_data_frame(
                            b"partial-never-delivered\n",
                        ))
                        .await
                        .expect("executor writes partial");
                        let _ = data.flush().await;
                        held.push(data);
                    }
                    ControlMsg::Close(c) => {
                        let _ = closes_tx.send(c.stream_id).await;
                    }
                    _ => {}
                }
            }
        });

        let hub_task = {
            let rt = rt.clone();
            tokio::spawn(async move {
                rt.exec_outcome_with("slow-command", Duration::from_millis(500), EXEC_OUTPUT_CAP)
                    .await
            })
        };

        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("exec open reaches the executor")
            .expect("service alive");

        let result = tokio::time::timeout(Duration::from_secs(6), hub_task)
            .await
            .expect("exec terminates at its deadline")
            .expect("task alive");
        let err = result.expect_err("deadline must not read as success");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), 4);

        let closed = tokio::time::timeout(Duration::from_secs(4), closes_rx.recv())
            .await
            .expect("deadline Close reaches the executor")
            .expect("service alive");
        assert_eq!(closed, req, "Close must carry the actual wire sid");

        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "no exec row remains after the deadline"
        );
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_local_deadline_kills_and_reaps() {
        let link = testkit::boot_with_executor("edge@localonly").await;
        let rt = link.rt;

        #[cfg(unix)]
        let marker = format!("never-finishes-{}", std::process::id());
        #[cfg(unix)]
        let cmd = format!("while :; do :; done # {marker}");
        #[cfg(windows)]
        let cmd = "ping -n 30 127.0.0.1".to_string();
        let budget = Duration::from_millis(400);
        let started = Instant::now();
        let res = rt.exec_outcome_with(&cmd, budget, EXEC_OUTPUT_CAP).await;
        let elapsed = started.elapsed();

        let err = res.expect_err("local deadline must surface Timeout");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), 4);
        assert!(
            elapsed < Duration::from_secs(2),
            "exec must not wait for the child; took {elapsed:?}"
        );
        assert!(elapsed >= budget, "deadline must be respected");

        #[cfg(target_os = "linux")]
        {
            assert!(
                !proc_cmdline_contains(&marker),
                "the timed-out shell still lives (kill/reap failed)"
            );
        }
        let _ = link.session;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_local_deadline_kills_the_whole_process_tree() {
        let link = testkit::boot_with_executor("edge@treekill").await;
        let rt = link.rt;

        #[cfg(unix)]
        let marker = format!("987654321.{}", std::process::id());
        #[cfg(unix)]
        let cmd = format!("sh -c \"sleep {marker}\"");
        #[cfg(windows)]
        let cmd = "cmd /C ping -n 300 127.0.0.1".to_string();
        let budget = Duration::from_secs(2);

        let started = Instant::now();
        let task = {
            let rt = rt.clone();
            tokio::spawn(async move { rt.exec_outcome_with(&cmd, budget, EXEC_OUTPUT_CAP).await })
        };

        #[cfg(target_os = "linux")]
        {
            let deadline = Instant::now() + Duration::from_secs(4);
            loop {
                if proc_cmdline_contains(&marker) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "the grandchild never appeared; exec ended before the tree spawned"
                );
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        let res = tokio::time::timeout(Duration::from_secs(10), task)
            .await
            .expect("exec settles")
            .expect("task alive");
        let elapsed = started.elapsed();
        let err = res.expect_err("local deadline must surface Timeout");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected Timeout, got {err:?}"
        );
        assert_eq!(err.exit_code(), 4);
        assert!(
            elapsed < Duration::from_secs(5),
            "exec must not wait for the tree; took {elapsed:?}"
        );

        #[cfg(target_os = "linux")]
        {
            let deadline = Instant::now() + Duration::from_secs(5);
            loop {
                if !proc_cmdline_contains(&marker) {
                    break;
                }
                assert!(
                    Instant::now() < deadline,
                    "grandchildren survived the tree kill (marker still alive)"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let _ = link.session;
    }

    #[cfg(target_os = "linux")]
    fn proc_cmdline_contains(needle: &str) -> bool {
        let dir = match std::fs::read_dir("/proc") {
            Ok(d) => d,
            Err(_) => return false,
        };
        for entry in dir.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            if name.is_empty() || !name.bytes().all(|b| b.is_ascii_digit()) {
                continue;
            }
            if let Ok(cmdline) = std::fs::read_to_string(format!("/proc/{name}/cmdline")) {
                if cmdline.contains(needle) {
                    return true;
                }
            }
        }
        false
    }

    struct FailingReader;

    impl tokio::io::AsyncRead for FailingReader {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::result::Result<(), std::io::Error>> {
            std::task::Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "injected reader failure",
            )))
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn exec_local_read_failure_kills_and_reaps() {
        #[cfg(unix)]
        let marker = format!("read-fail-reap-{}", std::process::id());
        #[cfg(unix)]
        let snippet = format!("while :; do :; done # {marker}");
        #[cfg(windows)]
        let snippet = "ping -n 30 127.0.0.1".to_string();
        let mut command = crate::platform::process::shell_command(&snippet);
        command
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null());
        let mut child =
            crate::platform::process::Child::spawn(command).expect("spawn the busy-loop shell");

        let res = exec_local_with_reader(
            FailingReader,
            &mut child,
            Duration::from_secs(2),
            EXEC_OUTPUT_CAP,
        )
        .await;
        let err = res.expect_err("read failure must surface an error");
        assert!(
            matches!(err, Error::Transport(ref m) if m.to_string().contains("exec read")),
            "expected the read error, got {err:?}"
        );
        assert_ne!(err.exit_code(), 4, "read errors are not timeouts");

        #[cfg(target_os = "linux")]
        {
            assert!(
                !proc_cmdline_contains(&marker),
                "the shell behind a failed local read must be killed and reaped"
            );
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_remote_read_error_closes_remote_and_cleans_row() {
        let link = testkit::boot_with_executor("edge@readerr").await;
        let rt = link.rt.clone();
        let node = link.record.clone();
        rt.set_current(Some(node.clone())).await;

        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (closes_tx, mut closes_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut inc_rx = link.inc_rx;
            let mut held: Vec<yamux::Stream> = Vec::new();
            while let Some(inc) = inc_rx.recv().await {
                match inc.env.msg {
                    ControlMsg::Open(open) => {
                        let data = session
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens data stream");
                        session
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
                            .expect("executor acks");
                        held.push(data);
                        let _ = open_seen_tx.send(open.req).await;
                    }
                    ControlMsg::Close(c) => {
                        let _ = closes_tx.send(c.stream_id).await;
                    }
                    _ => {}
                }
            }
        });

        let (ack, data_stream) = tokio::time::timeout(
            Duration::from_secs(4),
            rt.driver()
                .open_target(node.id, StreamKind::Exec, "remote-read-failure"),
        )
        .await
        .expect("open acks in time")
        .expect("open succeeded");
        let sid = ack.stream_id;
        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("executor saw the open")
            .expect("service alive");
        assert_eq!(sid, req, "correlation: ack.stream_id is the wire req");
        drop(data_stream);

        rt.supervise_open_session(
            sid,
            SessionKind::Exec,
            "exec remote-read-failure".into(),
            node.id,
        )
        .await
        .expect("row supervised");
        let res = tokio::time::timeout(
            Duration::from_secs(4),
            rt.exec_remote_collect(
                FailingReader,
                Duration::from_secs(2),
                EXEC_OUTPUT_CAP,
                node.id,
                sid,
            ),
        )
        .await
        .expect("collector finishes at the read error");
        let err = res.expect_err("read failure must surface an error");
        assert!(
            matches!(err, Error::Transport(ref m) if m.to_string().contains("exec read")),
            "expected the read error, got {err:?}"
        );
        assert_ne!(err.exit_code(), 4, "read errors are not timeouts");

        let closed = tokio::time::timeout(Duration::from_secs(4), closes_rx.recv())
            .await
            .expect("post-error Close travels on the live control channel")
            .expect("service alive");
        assert_eq!(closed, sid, "Close must carry the actual wire sid");
        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "the supervised row is removed after the read failure"
        );
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn file_push_without_receipt_times_out_and_cleans_up() {
        let link = testkit::boot_with_executor("edge@noreceipt").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (closes_tx, mut closes_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let session = link.session.clone();
        let mut held: Vec<yamux::Stream> = Vec::new();
        let service = tokio::spawn(async move {
            let mut inc_rx = link.inc_rx;
            while let Some(inc) = inc_rx.recv().await {
                match inc.env.msg {
                    ControlMsg::Open(open) if open.kind == StreamKind::FilePush => {
                        let data = session
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens push data stream");
                        session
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
                            .expect("executor acks");
                        held.push(data);
                        let _ = open_seen_tx.send(open.req).await;
                    }
                    ControlMsg::Close(c) => {
                        let _ = closes_tx.send(c.stream_id).await;
                    }
                    _ => {}
                }
            }
        });

        let tmp = std::env::temp_dir().join(format!("xpush-noreceipt-{}.bin", std::process::id()));
        tokio::fs::write(&tmp, b"payload-for-a-silent-sink")
            .await
            .unwrap();

        let res = tokio::time::timeout(
            Duration::from_secs(6),
            rt.file_push_with(tmp.clone(), "remote.bin".into(), Duration::from_millis(700)),
        )
        .await
        .expect("push terminates at its bounded budget");
        let err = res.expect_err("a sink that never answers must fail the push");
        assert!(
            matches!(err, Error::Timeout(_)),
            "expected the receipt deadline, got {err:?}"
        );
        assert_eq!(err.exit_code(), 4);

        let sid = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("push open reached the executor")
            .expect("service alive");
        let closed = tokio::time::timeout(Duration::from_secs(4), closes_rx.recv())
            .await
            .expect("post-timeout Close travels to the sink")
            .expect("service alive");
        assert_eq!(closed, sid, "Close carries the actual wire session id");

        assert!(
            rows_of(&rt, SessionKind::FilePush).await.is_empty(),
            "file_push row cleaned after the timeout"
        );
        service.abort();
        let _ = tokio::fs::remove_file(&tmp).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn file_push_receipt_outcomes_are_validated_honestly() {
        let payload = b"0123456789abcdef".to_vec();
        for (variant, receipt_frame, expect_msg) in [
            (
                "not-ok receipt",
                crate::wire::ctrl::encode_push_receipt(false, 5, "sync failed: nospc"),
                "sync failed: nospc",
            ),
            (
                "ok receipt with byte mismatch",
                crate::wire::ctrl::encode_push_receipt(true, payload.len() as u64 - 1, ""),
                "receipt byte mismatch",
            ),
            (
                "malformed receipt",
                {
                    let mut frame =
                        crate::wire::ctrl::encode_push_receipt(true, payload.len() as u64, "");
                    frame[0] = b'Q';
                    frame
                },
                "magic mismatch",
            ),
        ] {
            let link = testkit::boot_with_executor("edge@receipts").await;
            let rt = link.rt.clone();
            rt.set_current(Some(link.record.clone())).await;

            let (seen_tx, _seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
            let session = link.session.clone();
            let frame = receipt_frame.clone();
            let service = tokio::spawn(async move {
                let mut inc_rx = link.inc_rx;
                while let Some(inc) = inc_rx.recv().await {
                    if let ControlMsg::Open(open) = inc.env.msg {
                        if open.kind != StreamKind::FilePush {
                            continue;
                        }
                        let data = session
                            .open_tagged(open.req)
                            .await
                            .expect("push data stream");
                        session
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
                            .expect("ack");
                        use tokio::io::AsyncWriteExt as _;
                        let compat = data.compat();
                        let (mut r, mut w2) = tokio::io::split(compat);
                        let mut sink = tokio::io::sink();
                        let _ = tokio::io::copy(&mut r, &mut sink).await;
                        w2.write_all(&frame).await.expect("receipt send");
                        w2.flush().await.expect("receipt flush");
                        let _ = seen_tx.send(open.req).await;
                    }
                }
            });

            let tmp = std::env::temp_dir().join(format!(
                "xpush-{}-{}.bin",
                std::process::id(),
                payload.len()
            ));
            tokio::fs::write(&tmp, &payload).await.unwrap();

            let res = tokio::time::timeout(
                Duration::from_secs(6),
                rt.file_push_with(tmp.clone(), "remote.bin".into(), Duration::from_secs(3)),
            )
            .await
            .expect("push settles");
            let err = res.expect_err("every bad receipt variant must fail the push");
            assert!(
                err.to_string().contains(expect_msg),
                "variant {variant}: expected {expect_msg:?}, got {err:?}"
            );
            assert!(
                rows_of(&rt, SessionKind::FilePush).await.is_empty(),
                "variant {variant}: row not cleaned"
            );
            service.abort();
            let _ = tokio::fs::remove_file(&tmp).await;
        }
    }

    async fn run_framed_exec_service(
        session: crate::wire::session::PeerSession,
        inc_rx: tokio::sync::mpsc::Receiver<crate::wire::session::Incoming>,
    ) {
        let deep = session;
        let mut inc_rx = inc_rx;
        while let Some(inc) = inc_rx.recv().await {
            let ControlMsg::Open(open) = inc.env.msg else {
                continue;
            };
            let mut command = crate::platform::process::shell_command(&open.target);
            command
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::piped());
            let mut child = crate::platform::process::Child::spawn(command)
                .expect("executor spawns the real command");
            let mut so = child
                .take_stdout()
                .expect("executor pipes the command's stdout");
            let mut buf = Vec::new();
            use tokio::io::AsyncReadExt as _;
            so.read_to_end(&mut buf)
                .await
                .expect("executor drains the command's output");
            let status = child.wait().await.expect("executor reaps the command");
            let mut data = deep
                .open_tagged(open.req)
                .await
                .expect("executor opens exec data stream");
            deep.send_env(Envelope {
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
            .expect("executor acks");
            use futures_util::io::AsyncWriteExt as _;
            if !buf.is_empty() {
                data.write_all(&crate::wire::execframe::encode_data_frame(&buf))
                    .await
                    .expect("executor streams the output frame");
            }
            data.write_all(&crate::wire::execframe::encode_status_frame(
                ExecStatus::from_exit_status(&status),
            ))
            .await
            .expect("executor streams the status frame");
            data.close().await.expect("executor FINs");
        }
    }

    #[cfg(unix)]
    fn print_no_newline(text: &str) -> String {
        format!("printf {text}")
    }
    #[cfg(windows)]
    fn print_no_newline(text: &str) -> String {
        format!("<nul set /p \"xp={text}\" & exit 0")
    }

    #[cfg(unix)]
    fn print_line_then_exit(text: &str, code: i32) -> String {
        format!("echo {text}; exit {code}")
    }
    #[cfg(windows)]
    fn print_line_then_exit(text: &str, code: i32) -> String {
        format!("echo {text}& exit {code}")
    }

    #[cfg(unix)]
    const LINE_ENDING: &str = "\n";
    #[cfg(windows)]
    const LINE_ENDING: &str = "\r\n";

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_outcome_reports_the_real_remote_exit_status() {
        let link = testkit::boot_with_executor("edge@status").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;
        let service = tokio::spawn(run_framed_exec_service(link.session.clone(), link.inc_rx));

        let marker = format!("status-marker-{}", std::process::id());
        let outcome = tokio::time::timeout(
            Duration::from_secs(10),
            rt.exec_outcome(&print_line_then_exit(&marker, 42)),
        )
        .await
        .expect("nonzero exec settles")
        .expect("a nonzero exit is a completed operation, not an error");
        assert_eq!(
            outcome.output,
            format!("{marker}{LINE_ENDING}"),
            "exact framed output, no magic suffixes"
        );
        assert_eq!(
            outcome.status,
            ExecStatus::Exit(42),
            "the real nonzero status must be explicit"
        );

        let zero = tokio::time::timeout(
            Duration::from_secs(10),
            rt.exec_outcome(&print_no_newline(&format!("{marker}-zero"))),
        )
        .await
        .expect("zero exec settles")
        .expect("zero exit completes");
        assert_eq!(zero.output, format!("{marker}-zero"));
        assert_eq!(zero.status, ExecStatus::Exit(0));

        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "supervised rows are cleaned after completion"
        );
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn exec_output_cap_exceeded_closes_remote_and_cleans_row() {
        let link = testkit::boot_with_executor("edge@cap").await;
        let rt = link.rt.clone();
        rt.set_current(Some(link.record.clone())).await;

        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let (closes_tx, mut closes_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let session = link.session.clone();
        let service = tokio::spawn(async move {
            let mut inc_rx = link.inc_rx;
            let mut held: Vec<yamux::Stream> = Vec::new();
            while let Some(inc) = inc_rx.recv().await {
                match inc.env.msg {
                    ControlMsg::Open(open) => {
                        let mut data = session
                            .open_tagged(open.req)
                            .await
                            .expect("executor opens data stream");
                        session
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
                            .expect("executor acks");
                        let _ = open_seen_tx.send(open.req).await;
                        use futures_util::io::AsyncWriteExt as _;
                        let mut adv = Vec::new();
                        adv.push(crate::wire::execframe::EXEC_FRAME_DATA);
                        adv.extend_from_slice(&4096u32.to_be_bytes());
                        data.write_all(&adv).await.expect("oversized advertisement");
                        held.push(data);
                    }
                    ControlMsg::Close(c) => {
                        let _ = closes_tx.send(c.stream_id).await;
                    }
                    _ => {}
                }
            }
        });

        let res = tokio::time::timeout(
            Duration::from_secs(6),
            rt.exec_outcome_with("yuge-output", Duration::from_secs(5), 64),
        )
        .await
        .expect("cap rejection settles");
        let err = res.expect_err("over-cap output must be an error");
        assert!(
            matches!(&err, Error::Transport(m) if m.contains("cap")),
            "honest cap error, got {err:?}"
        );
        assert_ne!(err.exit_code(), 4, "cap overflow is not a timeout");

        let closed = tokio::time::timeout(Duration::from_secs(4), closes_rx.recv())
            .await
            .expect("cap failure Close reaches the executor")
            .expect("service alive");
        let seen = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("executor saw the open")
            .expect("service alive");
        assert_eq!(closed, seen, "Close carries the actual wire sid");

        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "no exec row remains after the cap failure"
        );
        service.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 8)]
    async fn exec_reaches_a_two_level_deep_node_and_reports_real_status() {
        use crate::hub::ops::HubNodeOps;
        use crate::wire::ctrl::Open;
        use crate::wire::driver::{spawn_driver, DriverConfig, NodeOps, OpenCtx};
        use crate::wire::noise::{Framing, NoiseConfig, Side, DEFAULT_CHAIN_ID};
        use crate::wire::session::{Incoming, PeerSession};

        let hub_id = crate::core::PeerId::generate().unwrap();
        let (ops, slot) = HubNodeOps::new();
        let hub = spawn_driver(
            DriverConfig::new(hub_id, crate::core::Role::Hub, "pw", Some("hub".into())),
            ops,
        );
        let rt = Arc::new(HubRuntime::new(hub.clone(), &slot));

        struct RelayOps;
        #[async_trait::async_trait]
        impl NodeOps for RelayOps {
            async fn execute_open(&self, ctx: OpenCtx, _open: Open) -> ControlMsg {
                ControlMsg::OpenAck(OpenAck {
                    req: ctx.req,
                    stream_id: ctx.req,
                    ok: false,
                    error: Some("relay has no local executor".into()),
                })
            }
        }
        let edge1 = spawn_driver(
            DriverConfig::new(
                crate::core::PeerId::generate().unwrap(),
                crate::core::Role::Edge,
                "pw",
                Some("edge@mid-2l".into()),
            ),
            std::sync::Arc::new(RelayOps),
        );

        let (up_io, hub_io) = testkit::tcp_pair().await;
        let (up_res, hub_res) = tokio::join!(edge1.attach(up_io, true), hub.attach(hub_io, false));
        up_res.expect("edge1 attaches to the hub");
        hub_res.expect("hub takes the child link");

        let noise = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let deep_hello = testkit::hello(Some("edge@deep-exec-2l"), crate::core::Role::Edge);
        let deep_own = deep_hello.peer_id;
        let (deep_io, e1_child_io) = testkit::tcp_pair().await;
        let (inc_tx, inc_rx) = tokio::sync::mpsc::channel::<Incoming>(64);
        let (deep_down_tx, _deep_down_rx) = tokio::sync::oneshot::channel::<crate::core::PeerId>();
        let (deep_res, attach_res) = tokio::join!(
            PeerSession::spawn(
                deep_io,
                Side::Initiator,
                &noise,
                &deep_hello,
                Duration::from_secs(5),
                inc_tx,
                deep_down_tx,
            ),
            edge1.attach(e1_child_io, false),
        );
        let deep = deep_res.expect("deep executor session");
        attach_res.expect("edge1 takes the deep child link");

        let service = tokio::spawn(run_framed_exec_service(deep, inc_rx));

        let deep_rec = {
            let deadline = Instant::now() + Duration::from_secs(8);
            loop {
                if let Some(rec) = rt
                    .node_records()
                    .await
                    .into_iter()
                    .find(|r| r.label.as_deref() == Some("edge@deep-exec-2l"))
                {
                    break rec;
                }
                assert!(
                    Instant::now() < deadline,
                    "hub registry never learned the deep executor"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        assert_eq!(
            deep_rec.id, deep_own,
            "registry row is the executor's advertised PeerId"
        );
        rt.set_current(Some(deep_rec)).await;

        let marker = format!("two-level-exec-marker-{}", std::process::id());
        let outcome = tokio::time::timeout(
            Duration::from_secs(15),
            rt.exec_outcome(&print_line_then_exit(&marker, 42)),
        )
        .await
        .expect("two-level exec settles")
        .expect("completed command is not an error");
        assert_eq!(
            outcome.output,
            format!("{marker}{LINE_ENDING}"),
            "exact output carried through both hops"
        );
        assert_eq!(
            outcome.status,
            ExecStatus::Exit(42),
            "exit code 42 must survive the two-hop path"
        );

        let zero = tokio::time::timeout(
            Duration::from_secs(15),
            rt.exec_outcome(&print_no_newline(&format!("{marker}-zero"))),
        )
        .await
        .expect("zero-status exec settles")
        .expect("zero exit completes");
        assert_eq!(zero.output, format!("{marker}-zero"));
        assert_eq!(zero.status, ExecStatus::Exit(0));

        assert!(
            rows_of(&rt, SessionKind::Exec).await.is_empty(),
            "supervised rows are cleaned after both runs"
        );
        service.abort();
    }
}
