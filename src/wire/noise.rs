//! Noise handshake + encrypted transport framing.
//!
//! * Pattern: `Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s` (design-v3 §4.1).
//! * The PSK is HKDF-SHA256 derived from `--passwd`; the prologue is the
//!   `chain_id`, binding the handshake to the protocol/link.
//! * Both static keys are **generated fresh per connection** (the client
//!   static explicitly so); authentication comes from psk3 plus the
//!   encrypted `Hello` exchange that follows.
//! * TCP framing: `length_delimited(u16)` around every Noise message
//!   (design-v3 §4.2). WebSocket links pass one binary message per Noise
//!   message instead — see [`Framing::Messages`].
//!
//! After `into_transport_mode`, both sides exchange their encrypted `Hello`
//! (CBOR, inside the Noise channel); only after both sides confirmed the
//! version does yamux start on top of the resulting [`NoiseStream`].
//!
//! Framing is hand-rolled over tokio IO primitives (no codec crate) so the
//! stream is `Unpin`, which yamux's `Connection<T>` requires.

use bytes::{Buf, BytesMut};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::core::{Error, Result};
use crate::wire::ctrl::Hello;

/// The frozen pattern string.
pub const PATTERN: &str = "Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s";

/// Default chain_id / prologue. Both link ends must agree byte-for-byte.
pub const DEFAULT_CHAIN_ID: &str = "xproxy/v3";

/// Snow PSK slot for `psk3` modifiers (matches snow's own XXpsk3 tests).
const PSK_SLOT: u8 = 3;

/// `length_delimited(u16)` caps frames at 65535 bytes; AEAD adds 16.
const MAX_NOISE_MSG: usize = 65535;
const MAX_PLAINTEXT: usize = MAX_NOISE_MSG - 16;

/// How Noise messages are delimited on the raw link. Agent B's transport
/// picks the variant per link type; plain TCP uses `Prefix`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Framing {
    /// TCP: 2-byte big-endian length prefix before every Noise message.
    Prefix,
    /// WebSocket: one binary message = one Noise message (no extra prefix).
    /// The link's read side must deliver whole messages per `poll_read`.
    Messages,
}

impl Framing {
    pub fn from_addr(addr: &str) -> Self {
        if addr.starts_with("ws://") || addr.starts_with("wss://") {
            Framing::Messages
        } else {
            Framing::Prefix
        }
    }
}

/// Handshake + framing configuration.
#[derive(Clone)]
pub struct NoiseConfig {
    /// HKDF-derived 32-byte PSK.
    pub psk: [u8; 32],
    /// Noise prologue (chain_id).
    pub chain_id: Vec<u8>,
    /// Link framing mode.
    pub framing: Framing,
}

impl std::fmt::Debug for NoiseConfig {
    /// Credential safety: `psk` is derived from the operator's `--passwd`
    /// and must never reach logs, panics or `tracing` output. Debug shows
    /// only the nonsecret metadata (chain id, framing) and reports the
    /// PSK as redacted — no secret byte, in any representation.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseConfig")
            .field("psk", &"[redacted: 32-byte secret]")
            .field("chain_id", &String::from_utf8_lossy(&self.chain_id))
            .field("framing", &self.framing)
            .finish()
    }
}

impl NoiseConfig {
    /// Derive the PSK from the shared password via HKDF-SHA256.
    pub fn from_passwd(passwd: &str, chain_id: &str, framing: Framing) -> Self {
        let hk = Hkdf::<Sha256>::new(Some(b"xproxy/v3/psk"), passwd.as_bytes());
        let mut psk = [0u8; 32];
        hk.expand(b"xproxy/v3/xxpsk3", &mut psk)
            .expect("32 bytes is a valid HKDF length");
        NoiseConfig {
            psk,
            chain_id: chain_id.as_bytes().to_vec(),
            framing,
        }
    }
}

/// Which side of the XX exchange this node drives. The node that opened the
/// transport connection (dialer) is the Noise initiator.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side {
    Initiator,
    Responder,
}

fn io_noise_err<E: std::fmt::Display>(e: E) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, format!("noise: {e}"))
}

/// Drive the staged framed ciphertext into the underlying writer.
///
/// `Ready(Ok(()))` — the frame is fully sent and the buffer cleared;
/// `Pending` — the frame stays staged at its current offset (resume from
/// there on the next poll); `Ready(Err(..))` — the underlying link rejected
/// the write. The buffer/offset bookkeeping lives here so every caller
/// (write/flush/close) resumes at the same offset.
fn drain_pending<T>(
    io: &mut T,
    cx: &mut std::task::Context<'_>,
    wbuf: &mut Vec<u8>,
    wpos: &mut usize,
) -> std::task::Poll<std::io::Result<()>>
where
    T: tokio::io::AsyncWrite + Unpin,
{
    use std::task::Poll;
    loop {
        if wbuf.is_empty() {
            *wpos = 0;
            return Poll::Ready(Ok(()));
        }
        let offset = *wpos;
        match tokio::io::AsyncWrite::poll_write(std::pin::Pin::new(&mut *io), cx, &wbuf[offset..]) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "link drank nothing",
                )));
            }
            Poll::Ready(Ok(k)) => {
                *wpos += k;
                if *wpos >= wbuf.len() {
                    wbuf.clear();
                    *wpos = 0;
                    return Poll::Ready(Ok(()));
                }
            }
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
    }
}

/// Discard the staged frame and latch the write half shut: after an
/// underlying write error the Noise nonce behind the frame is already
/// consumed, so the frame must never be re-sent and no new one staged —
/// later write-side polls fail predictably with the same error instead of
/// risking duplicate or reordered ciphertext.
fn latch_write_error<T>(stream: &mut NoiseStream<T>, e: &std::io::Error) {
    tracing::warn!(error = %e, "noise write half failed; rejecting further use");
    stream.wbuf.clear();
    stream.wpos = 0;
    stream.wpending_claim = None;
    if stream.wfatal.is_none() {
        stream.wfatal = Some((e.kind(), e.to_string()));
    }
}

/// The encrypted, message-oriented channel wrapping the raw link. Implements
/// futures-io: this is what yamux runs over. `Unpin` whenever `T: Unpin`.
pub struct NoiseStream<T> {
    noise: snow::TransportState,
    io: T,
    framing: Framing,
    /// 2-byte length header state (Prefix mode).
    rhdr: [u8; 2],
    rhdr_have: usize,
    /// In-flight noise message being accumulated (Prefix mode).
    rbuf: Vec<u8>,
    rhave: usize,
    /// Decrypted bytes waiting for the reader.
    plain: BytesMut,
    /// Scratch for decrypted frames.
    msg_scratch: Vec<u8>,
    /// Outgoing frame buffer + write position.
    wbuf: Vec<u8>,
    wpos: usize,
    /// How many caller bytes the buffered frame stands for.
    wpending_claim: Option<usize>,
    /// Latched fatal write-side error, as (kind, message): once the
    /// underlying writer rejects a frame whose Noise nonce was already
    /// consumed, the write half must never be re-used — a retry could
    /// duplicate or reorder ciphertext after an error nobody can walk
    /// back. Every later write-side poll fails predictably with this.
    wfatal: Option<(std::io::ErrorKind, String)>,
    scratch: Vec<u8>,
}

impl<T> std::fmt::Debug for NoiseStream<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NoiseStream").finish()
    }
}

impl<T> NoiseStream<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    pub fn is_initiator(&self) -> bool {
        self.noise.is_initiator()
    }

    /// Handshake + encrypted Hello; returns the ready stream and peer hello.
    pub async fn handshake(
        io: T,
        cfg: &NoiseConfig,
        side: Side,
        local: &Hello,
    ) -> Result<(NoiseStream<T>, Hello)> {
        let mut io = io;

        let builder = snow::Builder::new(
            PATTERN
                .parse()
                .map_err(|e| Error::Auth(format!("unsupported pattern {PATTERN}: {e:?}")))?,
        );
        // Ephemeral static on both ends: the client static is explicitly
        // per-connection; the responder static only completes XX.
        let kp = builder
            .generate_keypair()
            .map_err(|e| Error::Auth(format!("keypair generation: {e}")))?;

        let hs = builder
            .psk(PSK_SLOT, &cfg.psk)
            .map_err(|e| Error::Auth(format!("psk setup: {e}")))?
            .prologue(&cfg.chain_id)
            .map_err(|e| Error::Auth(format!("prologue: {e}")))?
            .local_private_key(&kp.private)
            .map_err(|e| Error::Auth(format!("local static: {e}")))?;

        let mut hs = match side {
            Side::Initiator => hs
                .build_initiator()
                .map_err(|e| Error::Auth(format!("initiator build: {e}")))?,
            Side::Responder => hs
                .build_responder()
                .map_err(|e| Error::Auth(format!("responder build: {e}")))?,
        };

        let mut scratch = vec![0u8; MAX_NOISE_MSG];
        let mut msg_scratch = vec![0u8; MAX_NOISE_MSG];
        let mut envelope = Vec::with_capacity(512);

        while !hs.is_handshake_finished() {
            if hs.is_my_turn() {
                let n = hs
                    .write_message(&[], &mut scratch)
                    .map_err(|e| Error::Auth(format!("handshake write: {e}")))?;
                send_raw_frame(&mut io, cfg.framing, &scratch[..n]).await?;
            } else {
                let msg = recv_raw_frame(&mut io, cfg.framing)
                    .await
                    .map_err(|e| Error::Auth(format!("handshake interrupted: {e}")))?;
                hs.read_message(&msg, &mut msg_scratch)
                    .map_err(|e| Error::Auth(format!("handshake read: {e}")))?;
            }
        }

        let noise = hs
            .into_transport_mode()
            .map_err(|e| Error::Auth(format!("into transport: {e}")))?;

        let mut stream = NoiseStream {
            noise,
            io,
            framing: cfg.framing,
            rhdr: [0u8; 2],
            rhdr_have: 0,
            rbuf: Vec::new(),
            rhave: 0,
            plain: BytesMut::with_capacity(16 * 1024),
            msg_scratch: vec![0u8; MAX_NOISE_MSG],
            wbuf: Vec::new(),
            wpos: 0,
            wpending_claim: None,
            wfatal: None,
            scratch: vec![0u8; MAX_NOISE_MSG],
        };

        // --- Encrypted Hello confirmation (design-v3 §4.1) ---
        envelope.clear();
        ciborium::into_writer(local, &mut envelope)
            .map_err(|e| Error::protocol(format!("hello encode: {e}")))?;
        let n = stream
            .noise
            .write_message(&envelope, &mut stream.scratch)
            .map_err(|e| Error::Auth(format!("hello write: {e}")))?;
        send_raw_frame(&mut stream.io, cfg.framing, &stream.scratch[..n]).await?;

        // Handshake-phase transport errors are still handshake failures for
        // this link: the peer hung up mid-crypto (e.g. it caught the PSK
        // mismatch first), which design §5 classifies as exit 3.
        let enc = recv_raw_frame(&mut stream.io, cfg.framing)
            .await
            .map_err(|e| Error::Auth(format!("handshake interrupted: {e}")))?;
        let n = stream
            .noise
            .read_message(&enc, &mut stream.msg_scratch)
            .map_err(|e| Error::Auth(format!("hello read: {e}")))?;
        let peer: Hello = ciborium::from_reader(&stream.msg_scratch[..n])
            .map_err(|e| Error::Auth(format!("hello decode: {e}")))?;

        if peer.version != local.version {
            return Err(Error::Version {
                local: local.version.clone(),
                remote: peer.version,
            });
        }

        Ok((stream, peer))
    }
}

async fn send_raw_frame<T>(io: &mut T, framing: Framing, msg: &[u8]) -> Result<()>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncWriteExt;
    match framing {
        Framing::Prefix => {
            let mut frame = Vec::with_capacity(msg.len() + 2);
            frame.extend_from_slice(&(msg.len() as u16).to_be_bytes());
            frame.extend_from_slice(msg);
            io.write_all(&frame)
                .await
                .map_err(|e| Error::Transport(format!("link write: {e}")))?;
        }
        Framing::Messages => {
            io.write_all(msg)
                .await
                .map_err(|e| Error::Transport(format!("link write: {e}")))?;
        }
    }
    io.flush()
        .await
        .map_err(|e| Error::Transport(format!("link flush: {e}")))
}

async fn recv_raw_frame<T>(io: &mut T, framing: Framing) -> Result<Vec<u8>>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    use tokio::io::AsyncReadExt;
    match framing {
        Framing::Prefix => {
            let mut hdr = [0u8; 2];
            io.read_exact(&mut hdr)
                .await
                .map_err(|e| Error::Transport(format!("link read header: {e}")))?;
            let len = u16::from_be_bytes(hdr) as usize;
            let mut buf = vec![0u8; len];
            io.read_exact(&mut buf)
                .await
                .map_err(|e| Error::Transport(format!("link read body: {e}")))?;
            Ok(buf)
        }
        Framing::Messages => {
            // Trust the transport to deliver one whole message per read.
            let mut buf = vec![0u8; MAX_NOISE_MSG];
            let n = io
                .read(&mut buf)
                .await
                .map_err(|e| Error::Transport(format!("link read: {e}")))?;
            buf.truncate(n);
            Ok(buf)
        }
    }
}

impl<T> futures_util::io::AsyncRead for NoiseStream<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut [u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let this = &mut *self;
        loop {
            if !this.plain.is_empty() {
                let n = buf.len().min(this.plain.len());
                buf[..n].copy_from_slice(&this.plain[..n]);
                this.plain.advance(n); // bytes::Buf on BytesMut
                return Poll::Ready(Ok(n));
            }

            let msg: Vec<u8> = match this.poll_next_noise_msg(cx)? {
                Poll::Ready(Some(msg)) => msg,
                Poll::Ready(None) => {
                    // Clean EOF only after all buffered plaintext is served
                    // (handled above), so a real 0 here is end-of-stream.
                    return Poll::Ready(Ok(0));
                }
                Poll::Pending => return Poll::Pending,
            };
            let n = this
                .noise
                .read_message(&msg, &mut this.msg_scratch)
                .map_err(io_noise_err)?;
            this.plain.extend_from_slice(&this.msg_scratch[..n]);
        }
    }
}

/// Slice-based poll read over tokio IO (local convenience).
fn poll_read_slice<T>(
    io: &mut T,
    cx: &mut std::task::Context<'_>,
    dst: &mut [u8],
) -> std::task::Poll<std::io::Result<usize>>
where
    T: tokio::io::AsyncRead + Unpin,
{
    let mut rb = tokio::io::ReadBuf::new(dst);
    match tokio::io::AsyncRead::poll_read(std::pin::Pin::new(io), cx, &mut rb) {
        std::task::Poll::Ready(Ok(())) => std::task::Poll::Ready(Ok(rb.filled().len())),
        std::task::Poll::Ready(Err(e)) => std::task::Poll::Ready(Err(e)),
        std::task::Poll::Pending => std::task::Poll::Pending,
    }
}

impl<T> NoiseStream<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    /// Accumulate exactly one whole noise message from the raw io.
    fn poll_next_noise_msg(
        &mut self,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<Option<Vec<u8>>>> {
        use std::task::Poll;
        const EOF_MIDFRAME: std::io::ErrorKind = std::io::ErrorKind::UnexpectedEof;

        match self.framing {
            Framing::Prefix => {
                if self.rhdr_have == 0 && self.rbuf.is_empty() {
                    // Need a fresh header.
                    while self.rhdr_have < 2 {
                        match poll_read_slice(&mut self.io, cx, &mut self.rhdr[self.rhdr_have..]) {
                            Poll::Ready(Ok(0)) => return Poll::Ready(Ok(None)),
                            Poll::Ready(Ok(k)) => self.rhdr_have += k,
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => return Poll::Pending,
                        }
                    }
                    let len = u16::from_be_bytes(self.rhdr) as usize;
                    self.rbuf = vec![0u8; len];
                    self.rhave = 0;
                    self.rhdr_have = 0; // consumed by this message
                }
                while self.rhave < self.rbuf.len() {
                    match poll_read_slice(&mut self.io, cx, &mut self.rbuf[self.rhave..]) {
                        Poll::Ready(Ok(0)) => {
                            return Poll::Ready(Err(std::io::Error::new(
                                EOF_MIDFRAME,
                                "link closed mid-frame",
                            )))
                        }
                        Poll::Ready(Ok(k)) => self.rhave += k,
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                        Poll::Pending => return Poll::Pending,
                    }
                }
                let msg = std::mem::take(&mut self.rbuf);
                Poll::Ready(Ok(Some(msg)))
            }
            Framing::Messages => {
                // Transport contract: one poll_read return = one full message.
                if self.rbuf.is_empty() {
                    self.rbuf = vec![0u8; MAX_NOISE_MSG];
                }
                debug_assert_eq!(self.rbuf.len(), MAX_NOISE_MSG);
                match poll_read_slice(&mut self.io, cx, &mut self.rbuf) {
                    Poll::Ready(Ok(0)) => Poll::Ready(Ok(None)),
                    Poll::Ready(Ok(n)) => Poll::Ready(Ok(Some(self.rbuf[..n].to_vec()))),
                    Poll::Ready(Err(e)) => Poll::Ready(Err(e)),
                    Poll::Pending => Poll::Pending,
                }
            }
        }
    }
}

impl<T> futures_util::io::AsyncWrite for NoiseStream<T>
where
    T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        use std::task::Poll;
        let this = &mut *self;

        // 0. A latched fatal error: the write half must never be re-used
        //    after a failure that already consumed a nonce.
        if let Some((kind, msg)) = &this.wfatal {
            return Poll::Ready(Err(std::io::Error::new(*kind, msg.clone())));
        }

        // 1. An outstanding claim resolves EXACTLY ONCE, before a single
        //    new plaintext byte is consumed. Its encrypted frame is either
        //    still staged (drain it first — the drain may have been pushed
        //    along by poll_flush or poll_close) or it was already fully
        //    drained by poll_flush; resolving the claim without
        //    re-encrypting is precisely what keeps a retry after a flush
        //    from transmitting the same plaintext twice.
        if this.wpending_claim.is_some() {
            if !this.wbuf.is_empty() {
                match drain_pending(&mut this.io, cx, &mut this.wbuf, &mut this.wpos) {
                    Poll::Ready(Ok(())) => {}
                    Poll::Ready(Err(e)) => {
                        latch_write_error(this, &e);
                        return Poll::Ready(Err(e));
                    }
                    Poll::Pending => return Poll::Pending,
                }
            }
            let claimed = this
                .wpending_claim
                .take()
                .expect("claim presence checked above");
            return Poll::Ready(Ok(claimed));
        }
        // Invariant: a staged frame always stands for exactly one claim.
        debug_assert!(this.wbuf.is_empty());

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        // 2. Clean half: encrypt exactly one message (the Noise nonce is
        //    consumed HERE), stage its framed ciphertext, and record the
        //    claim BEFORE the first send attempt — exactly one resolution
        //    exists no matter how its drain interleaves write/flush/close.
        let n = buf.len().min(MAX_PLAINTEXT);
        let enc_len = this
            .noise
            .write_message(&buf[..n], &mut this.scratch)
            .map_err(io_noise_err)?;
        let mut framed = Vec::with_capacity(enc_len + 2);
        if let Framing::Prefix = this.framing {
            framed.extend_from_slice(&(enc_len as u16).to_be_bytes());
        }
        framed.extend_from_slice(&this.scratch[..enc_len]);
        this.wbuf = framed;
        this.wpos = 0;
        this.wpending_claim = Some(n);

        // 3. Send as much as the underlying link takes this poll.
        match drain_pending(&mut this.io, cx, &mut this.wbuf, &mut this.wpos) {
            Poll::Ready(Ok(())) => {
                this.wpending_claim = None;
                Poll::Ready(Ok(n))
            }
            // Partial/Pending: the frame stays staged with its claim; the
            // next poll_write (or a poll_flush) resumes the exact offset.
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => {
                // The nonce is spent and the frame must never be re-sent
                // after its write failed once: discard and fail closed.
                latch_write_error(this, &e);
                Poll::Ready(Err(e))
            }
        }
    }

    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let this = &mut *self;
        if let Some((kind, msg)) = &this.wfatal {
            return Poll::Ready(Err(std::io::Error::new(*kind, msg.clone())));
        }
        // A staged frame must reach the wire before "flushed" can mean
        // anything: drive its drain to completion first. The CALLER'S
        // COMPLETION CLAIM is deliberately left in place — the poll_write
        // that returned Pending for those bytes resolves it exactly once
        // on its next poll, whether this flush drained the frame or a
        // previous poll did.
        if !this.wbuf.is_empty() {
            match drain_pending(&mut this.io, cx, &mut this.wbuf, &mut this.wpos) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(e)) => {
                    latch_write_error(this, &e);
                    return Poll::Ready(Err(e));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        tokio::io::AsyncWrite::poll_flush(std::pin::Pin::new(&mut this.io), cx)
    }

    fn poll_close(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        use std::task::Poll;
        let this = &mut *self;
        // Fatal: closing a poisoned write half is a predictable failure
        // (the caller drops the stream, taking the link down with it).
        if let Some((kind, msg)) = &this.wfatal {
            return Poll::Ready(Err(std::io::Error::new(*kind, msg.clone())));
        }
        // Drain any staged frame first; the claim stays untouched (its
        // bytes are going out here, and any subsequent poll_write would
        // still resolve it exactly once).
        match drain_pending(&mut this.io, cx, &mut this.wbuf, &mut this.wpos) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => {
                latch_write_error(this, &e);
                return Poll::Ready(Err(e));
            }
            Poll::Pending => return Poll::Pending,
        }
        tokio::io::AsyncWrite::poll_shutdown(std::pin::Pin::new(&mut this.io), cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::{PeerId, Role};
    use tokio::io::AsyncReadExt;
    use tokio_util::compat::FuturesAsyncReadCompatExt;

    async fn pipe() -> (tokio::net::TcpStream, tokio::net::TcpStream) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::join!(tokio::net::TcpStream::connect(addr), listener.accept());
        (client.unwrap(), accepted.unwrap().0)
    }

    fn hello(peer: PeerId, role: Role) -> Hello {
        Hello {
            version: crate::VERSION.to_string(),
            peer_id: peer,
            role,
            capabilities: vec![format!("{}edge@x", crate::wire::ctrl::CAP_LABEL)],
        }
    }

    #[tokio::test]
    async fn xxpsk3_handshake_and_hello_confirmation_work() {
        let (a, b) = pipe().await;
        let id_a = PeerId::generate().unwrap();
        let id_b = PeerId::generate().unwrap();
        let cfg_i = NoiseConfig::from_passwd("hunter2", DEFAULT_CHAIN_ID, Framing::Prefix);
        let cfg_r = NoiseConfig::from_passwd("hunter2", DEFAULT_CHAIN_ID, Framing::Prefix);
        let ha = hello(id_a, Role::Hub);
        let hb = hello(id_b, Role::Edge);

        let (ra, rb) = tokio::join!(
            NoiseStream::handshake(a, &cfg_i, Side::Initiator, &ha),
            NoiseStream::handshake(b, &cfg_r, Side::Responder, &hb),
        );
        let (s_i, hello_b) = ra.expect("initiator handshake");
        let (s_r, hello_a) = rb.expect("responder handshake");
        assert_eq!(hello_b.peer_id, id_b);
        assert_eq!(hello_b.role, Role::Edge);
        assert_eq!(hello_b.label(), Some("edge@x"));
        assert_eq!(hello_a.peer_id, id_a);
        assert!(s_i.is_initiator());
        assert!(!s_r.is_initiator());
    }

    #[tokio::test]
    async fn psk_mismatch_fails_the_handshake_with_auth_error() {
        let (a, b) = pipe().await;
        let id = PeerId::generate().unwrap();
        let hi = hello(id, Role::Hub);
        let hr = hello(id, Role::Edge);
        let cfg_i = NoiseConfig::from_passwd("right", DEFAULT_CHAIN_ID, Framing::Prefix);
        let cfg_r = NoiseConfig::from_passwd("wrong", DEFAULT_CHAIN_ID, Framing::Prefix);

        let (ra, rb) = tokio::join!(
            NoiseStream::handshake(a, &cfg_i, Side::Initiator, &hi),
            NoiseStream::handshake(b, &cfg_r, Side::Responder, &hr),
        );
        assert!(ra.is_err(), "initiator fails on psk mismatch");
        assert!(rb.is_err(), "responder fails on psk mismatch");
        assert_eq!(
            ra.unwrap_err().exit_code(),
            3,
            "auth failures map to exit 3"
        );
    }

    #[tokio::test]
    async fn version_mismatch_maps_to_version_error() {
        let (a, b) = pipe().await;
        let id = PeerId::generate().unwrap();
        let mut hi = hello(id, Role::Hub);
        hi.version = "9.9.9".into();
        let hr = hello(id, Role::Edge);
        let cfg = NoiseConfig::from_passwd("x", DEFAULT_CHAIN_ID, Framing::Prefix);
        let (ra, rb) = tokio::join!(
            NoiseStream::handshake(a, &cfg, Side::Initiator, &hi),
            NoiseStream::handshake(b, &cfg, Side::Responder, &hr),
        );
        assert!(matches!(ra.unwrap_err(), Error::Version { .. }));
        assert!(rb.is_err(), "responder eventually notices too");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn bulk_transfer_survives_partial_writes_and_signals_eof() {
        let (a, b) = pipe().await;
        let id = PeerId::generate().unwrap();
        let hi = hello(id, Role::Edge);
        let hr = hello(id, Role::Hub);
        let cfg = NoiseConfig::from_passwd("bulk", DEFAULT_CHAIN_ID, Framing::Prefix);
        let (ra, rb) = tokio::join!(
            NoiseStream::handshake(a, &cfg, Side::Initiator, &hi),
            NoiseStream::handshake(b, &cfg, Side::Responder, &hr),
        );
        let s_a = ra.unwrap().0;
        let s_b = rb.unwrap().0;

        // futures-io both halves → one tokio wrapper per side.
        let mut ca = s_a.compat();
        let mut cb = s_b.compat();

        let payload: Vec<u8> = (0..700_000usize).map(|i| (i % 251) as u8).collect();
        let sent = payload.clone();
        let writer = tokio::spawn(async move {
            use tokio::io::AsyncWriteExt;
            ca.write_all(&sent).await?;
            ca.flush().await?;
            ca.shutdown().await?;
            Ok::<_, std::io::Error>(())
        });

        let mut got = vec![0u8; payload.len()];
        cb.read_exact(&mut got).await.expect("read_exact all");
        assert_eq!(got, payload, "bulk payload survives framing chunks");

        let mut eof = [0u8; 16];
        let n = cb.read(&mut eof).await.unwrap();
        assert_eq!(n, 0, "shutdown produces a clean EOF");
        writer.await.unwrap().unwrap();
    }

    #[test]
    fn psk_derivation_is_deterministic_and_input_sensitive() {
        let a = NoiseConfig::from_passwd("abc", DEFAULT_CHAIN_ID, Framing::Prefix);
        let b = NoiseConfig::from_passwd("abc", DEFAULT_CHAIN_ID, Framing::Prefix);
        let c = NoiseConfig::from_passwd("abd", DEFAULT_CHAIN_ID, Framing::Prefix);
        assert_eq!(a.psk, b.psk);
        assert_ne!(a.psk, c.psk);
        assert_ne!(a.psk, [0u8; 32]);
    }

    /// Credential safety: `Debug` output must never carry the password or
    /// the derived PSK bytes in any representation, while the nonsecret
    /// framing/chain metadata stays visible.
    #[test]
    fn debug_output_never_leaks_password_or_psk() {
        const PASSWORD: &str = "sup3r-secret-p4ssw0rd-9f1a";
        let cfg = NoiseConfig::from_passwd(PASSWORD, DEFAULT_CHAIN_ID, Framing::Prefix);
        let out = format!("{cfg:?}");

        // Fixed, secret-free shape: metadata visible, PSK explicitly redacted.
        assert_eq!(
            out,
            "NoiseConfig { psk: \"[redacted: 32-byte secret]\", chain_id: \"xproxy/v3\", framing: Prefix }",
            "the debug form is the owned, documented shape"
        );
        assert!(out.contains("redacted"), "redaction is explicit: {out}");
        assert!(
            out.contains(DEFAULT_CHAIN_ID) && out.contains("Prefix"),
            "nonsecret metadata stays visible: {out}"
        );

        // The password never appears...
        assert!(!out.contains(PASSWORD), "password leaked: {out}");
        // ...and neither do the derived PSK bytes, hexed or decimal.
        let hex: String = cfg.psk.iter().map(|b| format!("{b:02x}")).collect();
        assert!(!out.contains(&hex), "derived PSK (hex) leaked: {out}");
        let dec: String = cfg
            .psk
            .iter()
            .map(|b| b.to_string())
            .collect::<Vec<_>>()
            .join(", ");
        assert!(!out.contains(&dec), "derived PSK (decimal) leaked: {out}");

        // Strongest form: the output is byte-identical for completely
        // different secrets — nothing about the credential reaches Debug.
        let other = NoiseConfig::from_passwd(
            "a-totally-different-password",
            DEFAULT_CHAIN_ID,
            Framing::Prefix,
        );
        assert_eq!(
            format!("{other:?}"),
            out,
            "debug output must be independent of the secret material"
        );
        assert_ne!(cfg.psk, other.psk, "sanity: the two secrets really differ");
    }

    #[test]
    fn framing_picked_from_addr() {
        assert_eq!(Framing::from_addr("ws://h:1"), Framing::Messages);
        assert_eq!(Framing::from_addr("wss://h:1"), Framing::Messages);
        assert_eq!(Framing::from_addr("127.0.0.1:19999"), Framing::Prefix);
    }

    // --- buffered-write state machine (raw poll drives) ----------------------
    //
    // The scripted link steers the underlying writer deterministically: an
    // accept budget per call, a Pending/accept cadence, an optional
    // injected write error, and a full wire transcript. The stream under
    // test embeds a real post-handshake transport state, and the peer's
    // state decrypts the transcript — a byte lost, duplicated or resumed
    // at a wrong offset fails the AEAD tag, so "decrypts in order" IS the
    // exactly-once proof.

    #[derive(Default)]
    struct Script {
        accept_per_call: usize,
        accept_every: usize,
        fail_on: Option<usize>,
        calls: usize,
        wire: Vec<u8>,
        shutdowns: usize,
    }

    struct ScriptIo(std::sync::Arc<std::sync::Mutex<Script>>);

    impl ScriptIo {
        /// `accept_per_call` bytes on every `accept_every`-th call (1 =
        /// every call); the other calls return Pending.
        fn new(accept_per_call: usize, accept_every: usize) -> Self {
            ScriptIo(std::sync::Arc::new(std::sync::Mutex::new(Script {
                accept_per_call,
                accept_every: accept_every.max(1),
                ..Default::default()
            })))
        }
    }

    impl tokio::io::AsyncWrite for ScriptIo {
        fn poll_write(
            self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<std::io::Result<usize>> {
            use std::task::Poll;
            let mut script = self.0.lock().unwrap();
            script.calls += 1;
            if script.fail_on == Some(script.calls) {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::ConnectionReset,
                    "scripted link write failure",
                )));
            }
            let accepting = script.accept_every == 1 || script.calls % script.accept_every == 1;
            if !accepting || script.accept_per_call == 0 {
                // Progress is driven by the caller's re-polls.
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            let k = buf.len().min(script.accept_per_call);
            script.wire.extend_from_slice(&buf[..k]);
            Poll::Ready(Ok(k))
        }
        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
        fn poll_shutdown(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            self.0.lock().unwrap().shutdowns += 1;
            std::task::Poll::Ready(Ok(()))
        }
    }

    impl tokio::io::AsyncRead for ScriptIo {
        fn poll_read(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            _buf: &mut tokio::io::ReadBuf<'_>,
        ) -> std::task::Poll<std::io::Result<()>> {
            std::task::Poll::Ready(Ok(())) // EOF; the read side is unused here
        }
    }

    /// Handshake a real pair, then re-house the INITIATOR's post-handshake
    /// transport state on the scripted link and keep the RESPONDER's state
    /// as the decryption oracle. Whatever the scripted stream puts on its
    /// wire must decrypt, under the peer state, to exactly the plaintexts
    /// written, in order, each exactly once.
    async fn scripted_writer(
        accept_per_call: usize,
        accept_every: usize,
    ) -> (
        NoiseStream<ScriptIo>,
        snow::TransportState,
        std::sync::Arc<std::sync::Mutex<Script>>,
    ) {
        let (a, b) = pipe().await;
        let cfg_i = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let cfg_r = NoiseConfig::from_passwd("pw", DEFAULT_CHAIN_ID, Framing::Prefix);
        let id_a = PeerId::generate().unwrap();
        let id_b = PeerId::generate().unwrap();
        let ha = hello(id_a, Role::Hub);
        let hb = hello(id_b, Role::Edge);
        let (ra, rb) = tokio::join!(
            NoiseStream::handshake(a, &cfg_i, Side::Initiator, &ha),
            NoiseStream::handshake(b, &cfg_r, Side::Responder, &hb),
        );
        let (initiator, _) = ra.expect("initiator handshake");
        let (responder, _) = rb.expect("responder handshake");
        // Child-module privilege: move the live states out of the streams.
        let NoiseStream {
            noise: init_state, ..
        } = initiator;
        let NoiseStream {
            noise: resp_state, ..
        } = responder;

        let script = ScriptIo::new(accept_per_call, accept_every);
        let shared = std::sync::Arc::clone(&script.0);
        let stream = NoiseStream {
            noise: init_state,
            io: script,
            framing: Framing::Prefix,
            rhdr: [0u8; 2],
            rhdr_have: 0,
            rbuf: Vec::new(),
            rhave: 0,
            plain: bytes::BytesMut::with_capacity(16 * 1024),
            msg_scratch: vec![0u8; MAX_NOISE_MSG],
            wbuf: Vec::new(),
            wpos: 0,
            wpending_claim: None,
            wfatal: None,
            scratch: vec![0u8; MAX_NOISE_MSG],
        };
        (stream, resp_state, shared)
    }

    fn pwrite(
        s: &mut NoiseStream<ScriptIo>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        futures_util::io::AsyncWrite::poll_write(std::pin::Pin::new(s), &mut cx, buf)
    }

    fn pflush(s: &mut NoiseStream<ScriptIo>) -> std::task::Poll<std::io::Result<()>> {
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        futures_util::io::AsyncWrite::poll_flush(std::pin::Pin::new(s), &mut cx)
    }

    fn pclose(s: &mut NoiseStream<ScriptIo>) -> std::task::Poll<std::io::Result<()>> {
        let waker = futures_util::task::noop_waker();
        let mut cx = std::task::Context::from_waker(&waker);
        futures_util::io::AsyncWrite::poll_close(std::pin::Pin::new(s), &mut cx)
    }

    /// Decrypt the scripted wire (length-prefixed frames) with the peer
    /// state: any lost, duplicated or misaligned ciphertext fails the
    /// AEAD tag, so success here is the exactly-once proof.
    fn decrypt_transcript(state: &mut snow::TransportState, wire: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut at = 0usize;
        while at + 2 <= wire.len() {
            let n = u16::from_be_bytes([wire[at], wire[at + 1]]) as usize;
            assert!(
                at + 2 + n <= wire.len(),
                "truncated frame on the scripted wire at offset {at}"
            );
            let mut plain = vec![0u8; n + 16];
            let k = state
                .read_message(&wire[at + 2..at + 2 + n], &mut plain)
                .expect("every wire frame must decrypt (no loss, no duplicate, no misresume)");
            out.push(plain[..k].to_vec());
            at += 2 + n;
        }
        out
    }

    /// flush drains a partially sent frame (claim preserved!), the
    /// caller's write retry resolves from that claim WITHOUT re-encrypting
    /// — each message reaches the wire exactly once — and repeated flush
    /// is harmless.
    #[tokio::test]
    async fn flush_then_retry_emits_each_message_exactly_once() {
        // Accept 3 bytes on every other underlying call: every poll makes
        // real progress and every poll boundary is a real Pending.
        let (mut stream, mut oracle, script) = scripted_writer(3, 2).await;

        // 1. First write: partial progress then Pending, claim staged.
        let frame_a_len = 2 + 5 + 16; // prefix + "msg-a" + AEAD tag
        match pwrite(&mut stream, b"msg-a") {
            std::task::Poll::Pending => {
                assert_eq!(
                    script.lock().unwrap().wire.len(),
                    3,
                    "exactly one 3-byte accept per polling round"
                );
            }
            other => panic!("the scripted link must park the first write, got {other:?}"),
        }

        // 2. Flush drives the frame out across Pending rounds until clean;
        // it must NOT resolve or drop the writer's completion claim.
        for _ in 0..30 {
            match pflush(&mut stream) {
                std::task::Poll::Ready(Ok(())) => break,
                std::task::Poll::Pending => continue,
                std::task::Poll::Ready(Err(e)) => panic!("flush failed: {e}"),
            }
        }
        let full = script.lock().unwrap().wire.len();
        assert_eq!(full, frame_a_len, "flush drained the whole framed message");

        // 3. The caller's retry (write_all semantics re-submit the same
        // bytes): resolved from the claim alone — the wire did NOT grow,
        // so the message is transmitted exactly once.
        match pwrite(&mut stream, b"msg-a") {
            std::task::Poll::Ready(Ok(5)) => {}
            other => panic!("the flush-drained claim must resolve exactly once, got {other:?}"),
        }
        assert_eq!(
            script.lock().unwrap().wire.len(),
            full,
            "resolving the claim must not encrypt or send anything"
        );

        // 4. A second message completes the same way through retries.
        for _ in 0..30 {
            match pwrite(&mut stream, b"msg-b") {
                std::task::Poll::Pending => continue,
                std::task::Poll::Ready(Ok(5)) => break,
                other => panic!("second message failed: {other:?}"),
            }
        }
        let after_b = script.lock().unwrap().wire.len();
        assert_eq!(after_b, 2 * frame_a_len, "exactly one frame per message");

        // 5. Repeated flush is harmless: nothing new on the wire.
        for _ in 0..3 {
            assert!(matches!(
                pflush(&mut stream),
                std::task::Poll::Ready(Ok(()))
            ));
        }
        assert_eq!(script.lock().unwrap().wire.len(), after_b);

        // 6. Exactly-once proof: the transcript decrypts, in order, to the
        // two messages with no duplicates.
        let said = decrypt_transcript(&mut oracle, &script.lock().unwrap().wire);
        assert_eq!(
            said,
            vec![b"msg-a".to_vec(), b"msg-b".to_vec()],
            "each encrypted message reached the wire exactly once"
        );
    }

    /// Partial writes resume at the exact offset: a longer payload goes
    /// out across many Pending rounds; the wire grows byte-exactly and
    /// the final transcript decrypts to the pristine payload (any wrong
    /// resume offset fails the AEAD tag).
    #[tokio::test]
    async fn partial_writes_resume_at_the_exact_offset() {
        let payload: Vec<u8> = (0u8..=39).collect(); // 40 bytes, one message
        let (mut stream, mut oracle, script) = scripted_writer(4, 2).await;

        let mut rounds = 0usize;
        let mut last_seen = 0usize;
        let wire_len = loop {
            rounds += 1;
            match pwrite(&mut stream, &payload) {
                std::task::Poll::Pending => {}
                std::task::Poll::Ready(Ok(40)) => break script.lock().unwrap().wire.len(),
                other => panic!("resume round failed: {other:?}"),
            }
            let seen = script.lock().unwrap().wire.len();
            assert!(
                seen > last_seen || rounds == 1,
                "each polling round must make real progress: {seen} vs {last_seen}"
            );
            assert!(
                seen - last_seen <= 4,
                "accept budget honored: grew from {last_seen} to {seen}"
            );
            last_seen = seen;
            assert!(rounds < 100, "resume never completed");
        };

        // Byte-exact single frame: prefix + ciphertext (40 + 16 tag).
        assert_eq!(wire_len, 2 + 40 + 16, "one framed message, resumed intact");
        let said = decrypt_transcript(&mut oracle, &script.lock().unwrap().wire);
        assert_eq!(
            said,
            vec![payload],
            "the resumed frame is the pristine payload"
        );

        // A clean close still drains + shuts the link down (EOF/shutdown
        // semantics unchanged by the state machine).
        assert!(matches!(
            pclose(&mut stream),
            std::task::Poll::Ready(Ok(()))
        ));
        assert_eq!(script.lock().unwrap().shutdowns, 1);
    }

    /// An underlying write error — right away, or mid-frame after partial
    /// accepts — poisons the write half predictably: retries, flushes and
    /// closes all fail with the same error and the wire never grows
    /// again, so a consumed nonce can never cause duplicate transmission
    /// or unsafe re-use.
    #[tokio::test]
    async fn write_error_never_duplicates_and_rejects_reuse() {
        // (a) Error on the very first underlying attempt: nothing on the
        // wire, every later operation fails with the latched error.
        let (mut stream, _oracle, script) = scripted_writer(8, 1).await;
        script.lock().unwrap().fail_on = Some(1);
        match pwrite(&mut stream, b"never-sent") {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset);
            }
            other => panic!("the injected error must surface, got {other:?}"),
        }
        assert!(
            script.lock().unwrap().wire.is_empty(),
            "nothing was accepted"
        );
        for _ in 0..2 {
            match pwrite(&mut stream, b"never-sent") {
                std::task::Poll::Ready(Err(e)) => {
                    assert_eq!(
                        e.kind(),
                        std::io::ErrorKind::ConnectionReset,
                        "re-use is rejected with the same latched failure"
                    );
                }
                other => panic!("unsafe retry must fail, got {other:?}"),
            }
            assert!(matches!(
                pflush(&mut stream),
                std::task::Poll::Ready(Err(_))
            ));
            assert!(matches!(
                pclose(&mut stream),
                std::task::Poll::Ready(Err(_))
            ));
        }
        assert!(
            script.lock().unwrap().wire.is_empty(),
            "no retry may put ciphertext on the wire after the failure"
        );

        // (b) Error MID-FRAME after partial accepts: the accepted prefix
        // stays, but nothing else is ever sent — no retransmission of the
        // consumed-nonce frame, no new frames.
        let (mut stream2, _oracle2, script2) = scripted_writer(3, 1).await;
        script2.lock().unwrap().fail_on = Some(2); // call 1 accepts 3, call 2 errs
        match pwrite(&mut stream2, b"boom") {
            std::task::Poll::Ready(Err(e)) => {
                assert_eq!(e.kind(), std::io::ErrorKind::ConnectionReset)
            }
            other => panic!("mid-frame error must surface, got {other:?}"),
        }
        assert_eq!(
            script2.lock().unwrap().wire.len(),
            3,
            "only the accepted prefix"
        );
        // Retries/flushes all latched; the 3-byte prefix must never grow.
        assert!(matches!(
            pwrite(&mut stream2, b"boom"),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(matches!(
            pflush(&mut stream2),
            std::task::Poll::Ready(Err(_))
        ));
        assert!(matches!(
            pclose(&mut stream2),
            std::task::Poll::Ready(Err(_))
        ));
        assert_eq!(
            script2.lock().unwrap().wire.len(),
            3,
            "the staged frame is never re-sent or extended after the error"
        );
    }
}
