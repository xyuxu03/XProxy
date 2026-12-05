//! Framed exec data protocol (design-v3 §4.3 exec sessions).
//!
//! The exec data stream is full-duplex. Since this task the data direction
//! carries typed frames instead of raw child bytes:
//!
//! ```text
//! DATA   frame: 0x01 [u32 BE len] [len bytes of child output]
//! STATUS frame: 0x02 [u8 kind]   [u32 BE code]    (exactly one, terminal)
//! ```
//!
//! Rationale: raw output plus "magic string suffix" heuristics cannot
//! distinguish arbitrary child output (which may contain the marker) from
//! real termination, and could not carry the true exit status. Framed
//! typed output + an explicit terminal status frame is unambiguous, still
//! half-close friendly (the sender FINs after STATUS), and preserves both
//! stdin handling (the reverse direction is untouched) and request ids.
//!
//! STATUS kinds:
//! * [`EXEC_STATUS_EXIT`]   — normal exit, `code` = the child's exit code;
//! * [`EXEC_STATUS_SIGNAL`] — terminated by signal, `code` = signal number;
//! * [`EXEC_STATUS_UNKNOWN`]— termination not observed (watchdog, cut link).

use crate::core::{Error, Result};

/// Frame type: one chunk of child output.
pub const EXEC_FRAME_DATA: u8 = 0x01;
/// Frame type: terminal status (exactly one per session, then FIN).
pub const EXEC_FRAME_STATUS: u8 = 0x02;

/// Status kind: normal exit (code = exit code).
pub const EXEC_STATUS_EXIT: u8 = 1;
/// Status kind: killed by a signal (code = signal number).
pub const EXEC_STATUS_SIGNAL: u8 = 2;
/// Status kind: termination not observed.
pub const EXEC_STATUS_UNKNOWN: u8 = 3;

/// Chunk size the sender splits child output into.
pub const EXEC_CHUNK: usize = 32 * 1024;

/// The child's honest terminal status.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExecStatus {
    /// Exited normally with this code (may be nonzero — still *completed*).
    Exit(i32),
    /// Killed by this signal before producing an exit code.
    Signal(i32),
    /// Termination unobserved (deadline/watchdog/cut link).
    Unknown,
}

impl ExecStatus {
    pub fn from_exit_status(status: &std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt as _;
            if let Some(sig) = status.signal() {
                return ExecStatus::Signal(sig);
            }
        }
        if let Some(code) = status.code() {
            ExecStatus::Exit(code)
        } else {
            ExecStatus::Unknown
        }
    }

    /// Machine-readable kind byte + code for the STATUS frame.
    fn parts(&self) -> (u8, u32) {
        match self {
            ExecStatus::Exit(c) => (EXEC_STATUS_EXIT, *c as u32),
            ExecStatus::Signal(n) => (EXEC_STATUS_SIGNAL, *n as u32),
            ExecStatus::Unknown => (EXEC_STATUS_UNKNOWN, 0),
        }
    }

    fn from_parts(kind: u8, code: u32) -> Result<Self> {
        match kind {
            EXEC_STATUS_EXIT => Ok(ExecStatus::Exit(code as i32)),
            EXEC_STATUS_SIGNAL => Ok(ExecStatus::Signal(code as i32)),
            EXEC_STATUS_UNKNOWN => Ok(ExecStatus::Unknown),
            other => Err(Error::protocol(format!("unknown exec status kind {other}"))),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ExecStatus::Exit(_) => "exit",
            ExecStatus::Signal(_) => "signal",
            ExecStatus::Unknown => "unknown",
        }
    }
}

impl std::fmt::Display for ExecStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExecStatus::Exit(c) => write!(f, "exit {c}"),
            ExecStatus::Signal(n) => write!(f, "signal {n}"),
            ExecStatus::Unknown => write!(f, "unknown"),
        }
    }
}

/// One decoded exec frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExecFrame {
    Data(Vec<u8>),
    Status(ExecStatus),
}

/// Encode a DATA frame for `bytes` (caller may chunk with [`EXEC_CHUNK`]).
pub fn encode_data_frame(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + bytes.len());
    out.push(EXEC_FRAME_DATA);
    out.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    out.extend_from_slice(bytes);
    out
}

/// Encode the terminal STATUS frame.
pub fn encode_status_frame(status: ExecStatus) -> Vec<u8> {
    let (kind, code) = status.parts();
    let mut out = Vec::with_capacity(6);
    out.push(EXEC_FRAME_STATUS);
    out.push(kind);
    out.extend_from_slice(&code.to_be_bytes());
    out
}

/// Read exactly one frame. `first` is the already-read frame-type byte when
/// the caller pre-reads (the collector reads the type eagerly so it can
/// enforce the output cap before trusting the advertised length).
pub async fn read_frame<R>(r: &mut R, first: Option<u8>, remaining_cap: usize) -> Result<ExecFrame>
where
    R: tokio::io::AsyncRead + Unpin,
{
    use tokio::io::AsyncReadExt as _;
    let tag = match first {
        Some(tag) => tag,
        None => {
            let mut tag = [0u8; 1];
            r.read_exact(&mut tag)
                .await
                .map_err(|e| Error::Transport(format!("exec frame tag read: {e}")))?;
            tag[0]
        }
    };
    match tag {
        EXEC_FRAME_DATA => {
            let mut len_buf = [0u8; 4];
            r.read_exact(&mut len_buf)
                .await
                .map_err(|e| Error::Transport(format!("exec frame length read: {e}")))?;
            let len = u32::from_be_bytes(len_buf) as usize;
            if len > remaining_cap {
                return Err(Error::Transport(format!(
                    "exec output cap exceeded: advertised {len} bytes with {remaining_cap} left"
                )));
            }
            let mut body = vec![0u8; len];
            r.read_exact(&mut body)
                .await
                .map_err(|e| Error::Transport(format!("exec frame body read: {e}")))?;
            Ok(ExecFrame::Data(body))
        }
        EXEC_FRAME_STATUS => {
            let mut tail = [0u8; 5];
            r.read_exact(&mut tail)
                .await
                .map_err(|e| Error::Transport(format!("exec status read: {e}")))?;
            let kind = tail[0];
            let code = u32::from_be_bytes(tail[1..5].try_into().expect("4 bytes"));
            Ok(ExecFrame::Status(ExecStatus::from_parts(kind, code)?))
        }
        other => Err(Error::protocol(format!("unknown exec frame type {other}"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn data_and_status_frames_roundtrip() {
        let frames = [
            encode_data_frame(b"hello"),
            encode_data_frame(&vec![0u8; 400]),
            encode_status_frame(ExecStatus::Exit(42)),
        ];
        let mut bytes = Vec::new();
        for f in &frames {
            bytes.extend_from_slice(f);
        }
        let mut cur = std::io::Cursor::new(bytes.clone());
        let mut remaining = 8 * 1024 * 1024;
        assert_eq!(
            read_frame(&mut cur, None, remaining).await.unwrap(),
            ExecFrame::Data(b"hello".to_vec())
        );
        remaining -= 5;
        assert_eq!(
            read_frame(&mut cur, None, remaining).await.unwrap(),
            ExecFrame::Data(vec![0u8; 400])
        );
        remaining -= 400;
        assert_eq!(
            read_frame(&mut cur, None, remaining).await.unwrap(),
            ExecFrame::Status(ExecStatus::Exit(42))
        );
        assert_eq!(
            cur.position() as usize,
            bytes.len(),
            "all frame bytes consumed"
        );
    }

    #[tokio::test]
    async fn cap_is_enforced_before_allocation() {
        let frames = encode_data_frame(&vec![7u8; 4096]);
        let mut cur = std::io::Cursor::new(frames);
        let err = read_frame(&mut cur, None, 1024)
            .await
            .expect_err("cap must reject the frame");
        assert!(err.to_string().contains("cap exceeded"), "got {err:?}");
    }

    #[test]
    fn status_encoding_covers_all_kinds() {
        for (status, kind, code) in [
            (ExecStatus::Exit(0), EXEC_STATUS_EXIT, 0u32),
            (ExecStatus::Exit(42), EXEC_STATUS_EXIT, 42),
            (ExecStatus::Signal(9), EXEC_STATUS_SIGNAL, 9),
            (ExecStatus::Unknown, EXEC_STATUS_UNKNOWN, 0),
        ] {
            let frame = encode_status_frame(status);
            assert_eq!(frame, {
                let mut v = vec![EXEC_FRAME_STATUS, kind];
                v.extend_from_slice(&code.to_be_bytes());
                v
            });
        }
        assert!(matches!(
            ExecStatus::from_parts(77, 0),
            Err(crate::core::Error::Protocol(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn exit_status_helpers_map_real_terminations() {
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg("exit 7")
            .output()
            .expect("run child");
        assert_eq!(
            ExecStatus::from_exit_status(&out.status),
            ExecStatus::Exit(7)
        );
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg("kill -9 $$")
            .output()
            .expect("run child");
        match ExecStatus::from_exit_status(&out.status) {
            ExecStatus::Signal(9) => {}
            other => panic!("expected SIGKILL, got {other:?}"),
        }
    }
}
