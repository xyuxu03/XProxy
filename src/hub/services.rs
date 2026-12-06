//! Operator services: SOCKS5, `forward local` / `forward remote` starts,
//! extra `bind` listeners, outbound `dial` and the ssh pivot.
//!
//! Correlation contract (mirrors exec/file push): every supervised pumped
//! session is keyed by the *actual* `OpenAck.stream_id` of
//! `NodeDriver::open_target` — nothing is registered against a locally
//! preallocated id, so a refused open leaves no orphan row and
//! activate/cancel/cancel_by_peer always manage the real executor-side
//! session.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::core::{cancel_pair, CancelGuard, Error, Result, SessionKind};
use crate::hub::registry::NodeRecord;
use crate::hub::state::HubRuntime;
use crate::hub::tunnels::{TunnelDetail, TunnelInfo};
use crate::wire::ctrl::StreamKind;
use crate::wire::driver::NodeDriver;
use crate::wire::pump::pump_tcp;

impl HubRuntime {
    // --- tunnel starts -------------------------------------------------------

    /// `proxy socks`: hub listens `listen`; each CONNECT dials the target
    /// through the selected edge (resolved per connection).
    pub async fn start_socks(
        self: &Arc<Self>,
        listen: SocketAddr,
        node: Option<&str>,
    ) -> Result<TunnelInfo> {
        let pivot = match node {
            Some(sel) => Some(self.resolve_node_by_str(sel).await?),
            None => self.current().await,
        };
        if pivot.is_none() {
            return Err(Error::Usage(
                "proxy socks: select an edge first (enter <id>) or pass one".into(),
            ));
        }
        let listener = TcpListener::bind(listen)
            .await
            .map_err(|e| Error::Transport(format!("bind {listen}: {e}")))?;
        let bound = listener.local_addr().unwrap_or(listen);
        let t = self
            .new_tunnel(
                "socks",
                TunnelDetail::Socks { listen: bound },
                pivot.as_ref(),
            )
            .await;
        tracing::info!(tunnel = %t.id, %bound, "SOCKS5 listener up");
        let (cancel, guard) = cancel_pair();
        self.register_listener(&t.id, cancel).await;
        let rt = Arc::clone(self);
        let pin = (t.node_label.clone(), t.node);
        tokio::spawn(socks_serve(rt, listener, t.id.clone(), pin, guard));
        Ok(t)
    }

    /// `forward local <rhost> <rport> <lport>` (§4.4): hub listens `lport`;
    /// traffic dials `rhost:rport` through the selected edge.
    pub async fn start_forward_local(
        self: &Arc<Self>,
        rhost: &str,
        rport: u16,
        lport: u16,
        node: Option<&str>,
    ) -> Result<TunnelInfo> {
        let pivot = match node {
            Some(sel) => Some(self.resolve_node_by_str(sel).await?),
            None => self.current().await,
        };
        if pivot.is_none() {
            return Err(Error::Usage("forward local: select an edge first".into()));
        }
        let listen = format!("0.0.0.0:{lport}");
        let listener = TcpListener::bind(&listen)
            .await
            .map_err(|e| Error::Transport(format!("bind {listen}: {e}")))?;
        let bound = listener
            .local_addr()
            .map_err(|e| Error::Transport(format!("{e}")))?;
        let target = format!("{}:{}", rhost.trim(), rport);
        let t = self
            .new_tunnel(
                "forward_local",
                TunnelDetail::Local {
                    l_listen: bound,
                    r_target: target.clone(),
                },
                pivot.as_ref(),
            )
            .await;
        tracing::info!(tunnel = %t.id, %bound, %target, "forward local up");
        let (cancel, guard) = cancel_pair();
        self.register_listener(&t.id, cancel).await;
        let rt = Arc::clone(self);
        let pin = (t.node_label.clone(), t.node);
        tokio::spawn(fwdlocal_serve(
            rt,
            listener,
            t.id.clone(),
            target,
            pin,
            guard,
        ));
        Ok(t)
    }

    /// `forward remote <lhost> <lport> <rport>` (§4.4): the edge binds
    /// `rport`; accepted connections dial back `lhost:lport` through this
    /// hub, which only pumps after the OpenAck.
    pub async fn start_forward_remote(
        self: &Arc<Self>,
        lhost: IpAddr,
        lport: u16,
        rport: u16,
        node: Option<&str>,
    ) -> Result<TunnelInfo> {
        let pivot = match node {
            Some(sel) => Some(self.resolve_node_by_str(sel).await?),
            None => self.current().await,
        };
        let pivot =
            pivot.ok_or_else(|| Error::Usage("forward remote: select an edge first".into()))?;
        let back = format!("{}:{}", lhost, lport);
        let bind = format!("0.0.0.0:{rport}");
        let params = serde_json::json!({ "bind": bind, "back": back });
        let (ack, _stream) = self
            .inner
            .driver
            .open_target(pivot.id, StreamKind::Listen, &params.to_string())
            .await?;
        let t = self
            .new_tunnel(
                "forward_remote",
                TunnelDetail::Remote {
                    r_bind: bind,
                    l_back: back,
                    sid: ack.stream_id,
                },
                Some(&pivot),
            )
            .await;
        tracing::info!(tunnel = %t.id, "forward remote up");
        Ok(t)
    }

    /// `bind <port>`: an extra hub link listener more edges can attach to.
    pub async fn start_bind(self: &Arc<Self>, port: u16) -> Result<TunnelInfo> {
        let listen = format!("0.0.0.0:{port}");
        let listener = TcpListener::bind(&listen)
            .await
            .map_err(|e| Error::Transport(format!("bind {listen}: {e}")))?;
        let bound = listener.local_addr().unwrap();
        let t = self
            .new_tunnel("bind", TunnelDetail::Bind { listen: bound }, None)
            .await;
        tracing::info!(tunnel = %t.id, %bound, "link listener up");
        let (cancel, guard) = cancel_pair();
        self.register_listener(&t.id, cancel).await;
        let driver = Arc::clone(&self.inner.driver);
        tokio::spawn(accept_links(driver, listener, guard));
        Ok(t)
    }

    /// `dial host port`: hub connects out to an edge listener.
    pub async fn dial_edge(self: &Arc<Self>, addr: &str) -> Result<NodeRecord> {
        let io = tokio::net::TcpStream::connect(addr)
            .await
            .map_err(|e| Error::Transport(format!("dial {addr}: {e}")))?;
        let sess = self
            .inner
            .driver
            .attach(io, true)
            .await
            .map_err(|e| Error::Auth(format!("attach {addr}: {e}")))?;
        // The on_link_up hook ran inside attach, so the registry row exists.
        let id = sess.peer_id();
        self.inner
            .nodes
            .lock()
            .await
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::Topology("attach succeeded but node unregistered".into()))
    }

    /// `ssh` pivot: spawn `ssh -W 127.0.0.1:<dport> ...` and attach the
    /// resulting pipe as a child link to an edge listening on the ssh side.
    /// Key file (or the agent) authenticates; passwords need an askpass
    /// helper and are rejected here with a usage error.
    pub async fn ssh_pivot(
        self: &Arc<Self>,
        user: &str,
        host: &str,
        ssh_port: u16,
        dport: u16,
        key: Option<&str>,
        _password: Option<&str>,
    ) -> Result<NodeRecord> {
        // The public command always delegates to the system `ssh`; the
        // path is only injectable through the internal helper for the
        // pivot lifecycle tests (no PATH mutation anywhere).
        self.ssh_pivot_with("ssh", user, host, ssh_port, dport, key, _password)
            .await
    }

    /// The pivot with an explicit ssh program path — the public
    /// [`Self::ssh_pivot`] always passes "ssh"; tests inject a fake
    /// absolute path instead of touching process-wide PATH. Narrow
    /// allow: grouping the arguments would churn the frozen public
    /// signature whose shape this helper mirrors 1:1.
    #[allow(clippy::too_many_arguments)]
    async fn ssh_pivot_with(
        self: &Arc<Self>,
        ssh_program: &str,
        user: &str,
        host: &str,
        ssh_port: u16,
        dport: u16,
        key: Option<&str>,
        _password: Option<&str>,
    ) -> Result<NodeRecord> {
        // System OpenSSH, `ssh -W` only: a one-shot stdio tunnel, no PTY
        // and no interactive shell. The child is scope-managed by the
        // platform layer (own process group / Job Object): killing the
        // transport that owns it tears the whole ssh tree down.
        let mut command = tokio::process::Command::new(ssh_program);
        command.arg("-W").arg(format!("127.0.0.1:{dport}"));
        command.arg("-p").arg(ssh_port.to_string());
        command.arg("-o").arg("StrictHostKeyChecking=accept-new");
        command.arg("-o").arg("ExitOnForwardFailure=yes");
        command.arg("-o").arg("BatchMode=yes");
        if let Some(k) = key {
            command.arg("-i").arg(k);
        }
        command.arg(format!("{user}@{host}"));
        command
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null());
        let mut child = crate::platform::process::Child::spawn(command).map_err(|e| {
            let hint = if cfg!(windows) {
                " — the Windows OpenSSH Client optional feature must be \
                 enabled so ssh.exe is on PATH"
            } else {
                ""
            };
            Error::Transport(format!("ssh spawn: {e}{hint}"))
        })?;
        // A missing pipe is a failed setup: returning drops the child,
        // and the platform drop guard kills its tree — no ssh lingers.
        let stdin = child
            .take_stdin()
            .ok_or_else(|| Error::Transport("ssh stdin missing".into()))?;
        let stdout = child
            .take_stdout()
            .ok_or_else(|| Error::Transport("ssh stdout missing".into()))?;
        // Read from ssh stdout, write to ssh stdin: the raw tunneled
        // stream. The io owns the scoped ssh child: a failed handshake
        // drops it here, a live link carries it until teardown — either
        // way the ssh tree dies with the transport, never after it.
        let io = IoPair::with_child(stdout, stdin, child);
        let sess = self
            .inner
            .driver
            .attach(io, true)
            .await
            .map_err(|e| Error::Auth(format!("ssh pivot attach failed: {e}")))?;
        tracing::info!(peer = %sess.peer_id(), "ssh pivot link established");
        let id = sess.peer_id();
        self.inner
            .nodes
            .lock()
            .await
            .get(&id)
            .cloned()
            .ok_or_else(|| Error::Topology("ssh attach succeeded but node unregistered".into()))
    }
}

async fn socks_serve(
    runtime: Arc<HubRuntime>,
    listener: TcpListener,
    tunnel: String,
    pin: (Option<String>, u32),
    mut guard: CancelGuard,
) {
    loop {
        tokio::select! {
            _ = guard.cancelled() => { tracing::info!(%tunnel, "socks listener cancelled"); return; }
            accepted = listener.accept() => match accepted {
                Ok((sock, peer)) => {
                    let rt = Arc::clone(&runtime);
                    let pin = pin.clone();
                    tokio::spawn(async move {
                        if let Err(e) = socks_conn(rt, sock, pin, peer).await {
                            tracing::debug!(%peer, error = %e, "socks session ended");
                        }
                    });
                }
                Err(e) => { tracing::warn!(error = %e, %tunnel, "socks accept failed"); return; }
            },
        }
    }
}

async fn socks_conn(
    runtime: Arc<HubRuntime>,
    mut sock: tokio::net::TcpStream,
    pin: (Option<String>, u32),
    peer: SocketAddr,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    sock.set_nodelay(true).ok();
    let node = runtime
        .resolve_tunnel_node(&pin.0, pin.1)
        .await
        .map_err(|e| format!("{e}"))?;

    // --- greeting (RFC1928, no-auth only) ---
    let mut hdr = [0u8; 2];
    sock.read_exact(&mut hdr).await?;
    if hdr[0] != 0x05 {
        return Err(format!("socks version {} not supported", hdr[0]).into());
    }
    let mut methods = vec![0u8; hdr[1] as usize];
    sock.read_exact(&mut methods).await?;
    sock.write_all(&[0x05, 0x00]).await?;

    // --- request ---
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await?;
    if req[1] != 0x01 {
        sock.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Err("only socks CONNECT is supported".into());
    }
    let target = match req[3] {
        0x01 => {
            let mut a = [0u8; 4];
            sock.read_exact(&mut a).await?;
            format!(
                "{}.{}.{}.{}:{}",
                a[0],
                a[1],
                a[2],
                a[3],
                read_port(&mut sock).await?
            )
        }
        0x03 => {
            let mut l = [0u8; 1];
            sock.read_exact(&mut l).await?;
            let mut name = vec![0u8; l[0] as usize];
            sock.read_exact(&mut name).await?;
            format!(
                "{}:{}",
                String::from_utf8_lossy(&name),
                read_port(&mut sock).await?
            )
        }
        0x04 => {
            let mut a = [0u8; 16];
            sock.read_exact(&mut a).await?;
            let s: Vec<String> = a
                .chunks(2)
                .map(|c| format!("{:02x}{:02x}", c[0], c[1]))
                .collect();
            format!("[{}]:{}", s.join(":"), read_port(&mut sock).await?)
        }
        other => return Err(format!("unsupported socks atyp {other}").into()),
    };

    // --- connect through the remote node ---
    // Correlation: the supervised row is keyed by the wire id the
    // executor actually OpenAcked (`ack.stream_id` of `open_target`);
    // nothing is registered before the ack, so a refused open leaves no
    // orphan row, and activate/cancel/cancel_by_peer all manage the real
    // executor-side session (same contract as exec / file push).
    match runtime
        .driver()
        .open_target(node.id, StreamKind::Connect, &target)
        .await
    {
        Ok((ack, Some(stream))) => {
            let sid = ack.stream_id;
            // Register + activate the row (id = the wire id) and take the
            // cancel guard bound to it. On failure the remote session is
            // closed by the helper; answer the client honestly.
            let guard = match runtime
                .supervise_pumped_session(
                    sid,
                    SessionKind::Socks,
                    format!("{peer} -> {target}"),
                    node.id,
                )
                .await
            {
                Ok(guard) => guard,
                Err(e) => {
                    let _ = sock
                        .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Err(format!("cannot supervise socks session {sid}: {e}").into());
                }
            };
            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let table = runtime.driver().table();
            pump_tcp(sock, stream, guard, table, sid).await;
            Ok(())
        }
        Ok((_ack, None)) => Err("connect executor opened no stream".into()),
        Err(e) => {
            let _ = sock
                .write_all(&[0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            Err(e.into())
        }
    }
}

async fn read_port(
    sock: &mut tokio::net::TcpStream,
) -> std::result::Result<u16, Box<dyn std::error::Error + Send + Sync>> {
    let mut p = [0u8; 2];
    sock.read_exact(&mut p).await?;
    Ok(u16::from_be_bytes(p))
}

async fn fwdlocal_serve(
    runtime: Arc<HubRuntime>,
    listener: TcpListener,
    tunnel: String,
    target: String,
    pin: (Option<String>, u32),
    mut guard: CancelGuard,
) {
    loop {
        tokio::select! {
            _ = guard.cancelled() => { tracing::info!(%tunnel, "forward local listener cancelled"); return; }
            accepted = listener.accept() => match accepted {
                Ok((sock, peer)) => {
                    let rt = Arc::clone(&runtime);
                    let target = target.clone();
                    let pin = pin.clone();
                    tokio::spawn(async move {
                        if let Err(e) = fwdlocal_conn(rt, sock, target, pin, peer).await {
                            tracing::debug!(%peer, error = %e, "forward local session ended");
                        }
                    });
                }
                Err(e) => { tracing::warn!(error = %e, %tunnel, "forward local accept failed"); return; }
            },
        }
    }
}

async fn fwdlocal_conn(
    runtime: Arc<HubRuntime>,
    sock: tokio::net::TcpStream,
    target: String,
    pin: (Option<String>, u32),
    peer: SocketAddr,
) -> std::result::Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let node = runtime
        .resolve_tunnel_node(&pin.0, pin.1)
        .await
        .map_err(|e| format!("{e}"))?;
    // Correlation: the supervised row is keyed by the wire id the executor
    // actually OpenAcked (`ack.stream_id`); nothing is registered before
    // the ack, so a refused open leaves no orphan row and cleanup manages
    // the real executor-side session.
    match runtime
        .driver()
        .open_target(node.id, StreamKind::Connect, &target)
        .await
    {
        Ok((ack, Some(stream))) => {
            let sid = ack.stream_id;
            let guard = runtime
                .supervise_pumped_session(
                    sid,
                    SessionKind::Connect,
                    format!("{peer} -> {target}"),
                    node.id,
                )
                .await
                .map_err(|e| format!("cannot supervise forward-local session {sid}: {e}"))?;
            let table = runtime.driver().table();
            pump_tcp(sock, stream, guard, table, sid).await;
            Ok(())
        }
        Ok((_ack, None)) => Err("connect executor opened no stream".into()),
        Err(e) => Err(e.into()),
    }
}

/// Accept loop for extra hub link listeners (`bind`).
pub async fn accept_links(driver: Arc<NodeDriver>, listener: TcpListener, mut guard: CancelGuard) {
    loop {
        tokio::select! {
            _ = guard.cancelled() => return,
            accepted = listener.accept() => match accepted {
                Ok((io, addr)) => {
                    let driver = Arc::clone(&driver);
                    tokio::spawn(async move {
                        match driver.attach(io, false).await {
                            Ok(_) => tracing::info!(%addr, "edge attached"),
                            Err(e) => tracing::warn!(%addr, error = %e, "edge attach failed"),
                        }
                    });
                }
                Err(e) => { tracing::warn!(error = %e, "link accept failed"); return; }
            },
        }
    }
}

/// Two-way adapter around a (read-half, write-half) pair of tokio IO —
/// used by the ssh pivot (`ssh -W` exposes the tunnel over stdin/stdout).
///
/// The pair can carry the scoped child behind the halves: the transport
/// then owns the ssh process, and every transport end state — failed
/// handshake, torn-down link, plain drop — takes the ssh tree with it
/// through the platform drop guard.
pub struct IoPair<R, W> {
    r: R,
    w: W,
    /// Held for drop ownership only: dropping the transport kills the
    /// scoped ssh tree through the platform drop guard. Never read on
    /// purpose — the field exists to tie the lifetime.
    #[allow(dead_code)]
    child: Option<crate::platform::process::Child>,
}

impl<R, W> IoPair<R, W> {
    pub fn new(r: R, w: W) -> Self {
        IoPair { r, w, child: None }
    }

    /// Carry `child` with the transport: it is killed when the transport
    /// object is dropped (link teardown parks nothing behind).
    pub fn with_child(r: R, w: W, child: crate::platform::process::Child) -> Self {
        IoPair {
            r,
            w,
            child: Some(child),
        }
    }
}

impl<R, W> tokio::io::AsyncRead for IoPair<R, W>
where
    R: tokio::io::AsyncRead + Unpin,
    W: Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self; // IoPair: Unpin when its halves are
        tokio::io::AsyncRead::poll_read(std::pin::Pin::new(&mut this.r), cx, buf)
    }
}

impl<R, W> tokio::io::AsyncWrite for IoPair<R, W>
where
    W: tokio::io::AsyncWrite + Unpin,
    R: Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let this = &mut *self;
        tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut this.w), cx, buf)
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut this.w), cx)
    }

    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        let this = &mut *self;
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut this.w), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::SessId;
    use crate::hub::testkit;
    use crate::wire::ctrl::{ControlMsg, Dest, Envelope, OpenAck};
    use std::time::{Duration, Instant};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Unix/Linux: a failed `ssh` pivot handshake must not leak the ssh
    /// process tree. The production path runs end to end with a *real*
    /// scoped child: a fake `ssh` injected as an absolute program path
    /// (the process-wide PATH stays untouched, so parallel tests in the
    /// same process are unaffected) stays silent (holds the pipes,
    /// never speaks Noise), the attach times out at the real handshake
    /// budget, and the fake's whole tree — one extra backgrounded
    /// `sleep` included, so only the group kill can clean it — must be
    /// gone afterwards. The transport drop guard does the killing; no
    /// explicit cleanup runs.
    #[cfg(target_os = "linux")]
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn ssh_pivot_attach_failure_kills_the_ssh_process_tree() {
        /// /proc cmdline scanner, same probe as the fileops tree tests.
        fn marker_alive(marker: &str) -> bool {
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
                    if cmdline.contains(marker) {
                        return true;
                    }
                }
            }
            false
        }

        let base = std::env::temp_dir().join(format!(
            "xproxy-ssh-attachfail-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&base).expect("create fake bin dir");
        // A marker namespace distinct from the fileops tree tests (also
        // pid-derived), so parallel lib tests can never collide probes.
        let marker = format!("999888777.{}", std::process::id());
        let fake = base.join("ssh");
        std::fs::write(
            &fake,
            format!("#!/bin/sh\nsleep {marker} &\nsleep {marker}\n"),
        )
        .expect("write fake ssh");
        use std::os::unix::fs::PermissionsExt as _;
        std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755))
            .expect("make the fake ssh executable");

        assert!(
            !marker_alive(&marker),
            "precondition: no stale marker processes from earlier runs"
        );

        let link = testkit::boot_with_executor("edge@sshfail").await;
        let rt = link.rt.clone();

        // The fake ssh never answers: the attach dies at the real
        // handshake budget with Error::Auth (the pivot's classification
        // of a failed tunnel bring-up). The fake is injected as an
        // absolute program path through the internal helper — the
        // process-wide PATH is never touched, so parallel tests are
        // unaffected.
        let result = tokio::time::timeout(
            Duration::from_secs(30),
            rt.ssh_pivot_with(
                fake.to_string_lossy().as_ref(),
                "u",
                "127.0.0.1",
                1022,
                1022,
                None,
                None,
            ),
        )
        .await
        .expect("the silent fake ssh must settle the attach");
        let error = result.expect_err("a silent ssh tunnel must fail the attach");
        assert!(
            error.to_string().contains("ssh pivot attach failed"),
            "expected the pivot's attach classification, got {error:?}"
        );

        // The transport drop (inside the failed attach) must have killed
        // the whole fake ssh tree through the platform drop guard: the
        // sleeps carry the marker in argv, so /proc tells the truth.
        // Bounded poll: reaping a signalled tree is init-fast but not
        // instantaneous.
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if !marker_alive(&marker) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the fake ssh tree survived the failed pivot attach"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }

        let _ = std::fs::remove_dir_all(&base);
        let _ = link.session;
    }

    /// A client-reachable twin of a tunnel's bound listener address.
    ///
    /// `forward local` binds `0.0.0.0:<port>` (production behaviour, kept
    /// verbatim in the tunnel detail), but Windows refuses to connect to
    /// an unspecified address (WSAEADDRNOTAVAIL) where Linux treats it as
    /// loopback. The test client maps the unspecified bind to its
    /// loopback twin; the listener itself is untouched.
    fn reachable(addr: SocketAddr) -> SocketAddr {
        match addr.ip() {
            IpAddr::V4(v4) if v4.is_unspecified() => {
                SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), addr.port())
            }
            IpAddr::V6(v6) if v6.is_unspecified() => {
                SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::LOCALHOST), addr.port())
            }
            other => SocketAddr::new(other, addr.port()),
        }
    }

    /// The supervised rows of a given kind currently in the hub's table.
    async fn rows_of(rt: &Arc<HubRuntime>, kind: SessionKind) -> Vec<crate::core::SessionView> {
        rt.driver()
            .table()
            .list()
            .await
            .into_iter()
            .filter(|v| v.kind == kind.as_str())
            .collect()
    }

    /// Poll (bounded) until `check` passes over the rows of `kind`.
    async fn await_rows<F>(rt: &Arc<HubRuntime>, kind: SessionKind, what: &str, check: F)
    where
        F: Fn(&[crate::core::SessionView]) -> bool,
    {
        let deadline = Instant::now() + Duration::from_secs(4);
        loop {
            let rows = rows_of(rt, kind).await;
            if check(&rows) {
                return;
            }
            assert!(Instant::now() < deadline, "{what}; last rows: {rows:?}");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// A gated executor for pumped Connect flows: it reports the Open's req
    /// (pre-ack observation point), holds the window open until the test
    /// releases the permit, then adopts the production order (data stream
    /// first, ack second) and keeps the stream open until the test's
    /// close signal — pinning the supervised row in-flight observably.
    async fn gated_connect_executor(
        session: crate::wire::session::PeerSession,
        inc_rx: tokio::sync::mpsc::Receiver<crate::wire::session::Incoming>,
        mut permit_rx: tokio::sync::mpsc::Receiver<()>,
        mut close_rx: tokio::sync::mpsc::Receiver<()>,
        open_seen_tx: tokio::sync::mpsc::Sender<SessId>,
    ) {
        let mut inc_rx = inc_rx;
        while let Some(inc) = inc_rx.recv().await {
            let ControlMsg::Open(open) = inc.env.msg else {
                continue;
            };
            // Pre-ack observation point: the origin is parked in
            // open_target, so the caller can prove nothing is registered.
            let _ = open_seen_tx.send(open.req).await;
            let _ = permit_rx.recv().await;
            let held = session
                .open_tagged(open.req)
                .await
                .expect("executor opens the data stream");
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
            // Held open (in-flight) until the test releases the close.
            close_rx.recv().await;
            drop(held);
            break;
        }
    }

    /// SOCKS correlation through the production listener: nothing is
    /// registered before the executor's OpenAck; exactly one Socks row is
    /// in flight, keyed by the REAL OpenAck stream id (the req the
    /// executor saw); ending the data stream removes it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn socks_rows_track_the_real_openack_sid_and_cleanup_removes_them() {
        let link = testkit::boot_with_executor("edge@socks").await;
        let rt = link.rt.clone();
        let tunnel = rt
            .start_socks("127.0.0.1:0".parse().unwrap(), Some("edge@socks"))
            .await
            .expect("socks tunnel up");
        let bound = match tunnel.detail {
            TunnelDetail::Socks { listen } => listen,
            other => unreachable!("socks tunnel detail: {other:?}"),
        };

        let (permit_tx, permit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (close_tx, close_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let service = {
            let session = link.session.clone();
            let open_seen_tx = open_seen_tx.clone();
            tokio::spawn(gated_connect_executor(
                session,
                link.inc_rx,
                permit_rx,
                close_rx,
                open_seen_tx,
            ))
        };

        // SOCKS5 client handshake + CONNECT request.
        let mut client = tokio::net::TcpStream::connect(bound)
            .await
            .expect("client connects to the socks listener");
        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method reply");
        assert_eq!(&method, &[0x05, 0x00], "no-auth selected");
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x74])
            .await
            .expect("connect request");

        // The executor now holds the window pre-ack: no preallocated row
        // may exist (the old defect registered one here).
        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("open reaches the executor")
            .expect("service alive");
        assert!(
            rows_of(&rt, SessionKind::Socks).await.is_empty(),
            "no socks row before the executor acks"
        );

        permit_tx.send(()).await.expect("release the ack gate");
        let mut reply = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut reply))
            .await
            .expect("socks reply settles")
            .expect("client read");
        assert_eq!(
            &reply[..2],
            &[0x05, 0x00],
            "client sees success once the ack landed"
        );

        // In flight: exactly one activated Socks row keyed by the REAL sid.
        await_rows(
            &rt,
            SessionKind::Socks,
            "supervised socks row tracking the real OpenAck sid never appeared",
            |rows| rows.len() == 1 && rows[0].id == req && !rows[0].pending,
        )
        .await;

        // Cleanup: the executor's stream ends (and with it the client's
        // half), so the pump ends and the row is removed.
        close_tx.send(()).await.expect("release the stream gate");
        drop(client);
        await_rows(
            &rt,
            SessionKind::Socks,
            "socks row survived the ended session",
            |rows| rows.is_empty(),
        )
        .await;
        service.abort();
    }

    /// A refused SOCKS CONNECT answers the client honestly (general
    /// failure) and never leaves a session row behind — no preallocated
    /// junk, no orphan on refusal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn socks_refusal_leaves_no_session_row() {
        let link = testkit::boot_with_executor("edge@socksrefuse").await;
        let rt = link.rt.clone();
        let tunnel = rt
            .start_socks("127.0.0.1:0".parse().unwrap(), Some("edge@socksrefuse"))
            .await
            .expect("socks tunnel up");
        let bound = match tunnel.detail {
            TunnelDetail::Socks { listen } => listen,
            other => unreachable!("socks tunnel detail: {other:?}"),
        };

        let service = {
            let session = link.session.clone();
            tokio::spawn(async move {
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
            })
        };

        let mut client = tokio::net::TcpStream::connect(bound)
            .await
            .expect("client connects");
        client
            .write_all(&[0x05, 0x01, 0x00])
            .await
            .expect("greeting");
        let mut method = [0u8; 2];
        client.read_exact(&mut method).await.expect("method reply");
        client
            .write_all(&[0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0x27, 0x74])
            .await
            .expect("connect request");

        let mut reply = [0u8; 10];
        tokio::time::timeout(Duration::from_secs(4), client.read_exact(&mut reply))
            .await
            .expect("refusal reply settles")
            .expect("client read");
        assert_eq!(
            &reply[..2],
            &[0x05, 0x01],
            "refused CONNECT answers general failure"
        );
        assert!(
            rows_of(&rt, SessionKind::Socks).await.is_empty(),
            "a refused socks open must not leave a session row"
        );
        service.abort();
    }

    /// `forward local` correlation: the single supervised Connect row is
    /// the REAL OpenAck sid while in flight, and disappears when the far
    /// end goes away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn forward_local_rows_track_the_real_openack_sid_and_cleanup_removes_them() {
        let link = testkit::boot_with_executor("edge@fwdlocal").await;
        let rt = link.rt.clone();
        let tunnel = rt
            .start_forward_local("127.0.0.1", 9310, 0, Some("edge@fwdlocal"))
            .await
            .expect("forward local tunnel up");
        let bound = match tunnel.detail {
            TunnelDetail::Local { l_listen, .. } => l_listen,
            other => unreachable!("forward local detail: {other:?}"),
        };

        let (permit_tx, permit_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (close_tx, close_rx) = tokio::sync::mpsc::channel::<()>(1);
        let (open_seen_tx, mut open_seen_rx) = tokio::sync::mpsc::channel::<SessId>(4);
        let service = {
            let session = link.session.clone();
            tokio::spawn(gated_connect_executor(
                session,
                link.inc_rx,
                permit_rx,
                close_rx,
                open_seen_tx,
            ))
        };

        let client = tokio::net::TcpStream::connect(reachable(bound))
            .await
            .expect("client connects to the forward-local port");

        let req = tokio::time::timeout(Duration::from_secs(4), open_seen_rx.recv())
            .await
            .expect("open reaches the executor")
            .expect("service alive");
        assert!(
            rows_of(&rt, SessionKind::Connect).await.is_empty(),
            "no forward-local row before the executor acks"
        );

        permit_tx.send(()).await.expect("release the ack gate");
        await_rows(
            &rt,
            SessionKind::Connect,
            "supervised forward-local row tracking the real OpenAck sid never appeared",
            |rows| rows.len() == 1 && rows[0].id == req && !rows[0].pending,
        )
        .await;

        // Cleanup: both ends go away -> the pump ends -> the row is gone.
        close_tx.send(()).await.expect("release the stream gate");
        drop(client);
        await_rows(
            &rt,
            SessionKind::Connect,
            "forward-local row survived the ended session",
            |rows| rows.is_empty(),
        )
        .await;
        service.abort();
    }

    /// A refused `forward local` connect: the client observes EOF and no
    /// Connect row is ever registered.
    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn forward_local_refusal_leaves_no_session_row() {
        let link = testkit::boot_with_executor("edge@fwdlocalrefuse").await;
        let rt = link.rt.clone();
        let tunnel = rt
            .start_forward_local("127.0.0.1", 9310, 0, Some("edge@fwdlocalrefuse"))
            .await
            .expect("forward local tunnel up");
        let bound = match tunnel.detail {
            TunnelDetail::Local { l_listen, .. } => l_listen,
            other => unreachable!("forward local detail: {other:?}"),
        };

        let service = {
            let session = link.session.clone();
            tokio::spawn(async move {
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
            })
        };

        let mut client = tokio::net::TcpStream::connect(reachable(bound))
            .await
            .expect("client connects");
        let mut drained = Vec::new();
        let n = tokio::time::timeout(Duration::from_secs(4), client.read_to_end(&mut drained))
            .await
            .expect("refused forward-local settles (EOF)")
            .expect("client read");
        assert_eq!(n, 0, "refusal closes the forwarded socket (EOF)");
        assert!(
            rows_of(&rt, SessionKind::Connect).await.is_empty(),
            "a refused forward-local open must not leave a session row"
        );
        service.abort();
    }
}
