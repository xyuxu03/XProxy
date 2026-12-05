//! CBOR control messages (design-v3 §4.3).
//!
//! Wire format for every message that travels on the yamux control stream:
//!
//! ```text
//! [u16 len][CBOR Envelope]
//! Envelope { dst: Dest, req: SessId, msg: ControlMsg }
//! ```
//!
//! `dst` drives multi-hop routing; `req` is the correlation id assigned by
//! the request source (relays translate it per link). Open/OpenAck carry
//! `req_id`/`stream_id` in their *payloads* as the contract requires; the
//! same value doubles as the supervised session id in the session tables.
//!
//! Data streams prepend a 9-byte CBOR tag ([0x1b, req_be_u64]); the reserved
//! tag 0 marks the control stream (the "stream 0" of design-v3 §2).

use serde::{Deserialize, Serialize};

use crate::core::{PeerId, Role, SessId, Sync};

/// Handshake + capability message (design-v3 §4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: String,
    pub peer_id: PeerId,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

/// Hello capability: stable node label (survives peer-id-changing restarts,
/// used for tunnel re-attachment).
pub const CAP_LABEL: &str = "label=";

impl Hello {
    pub fn label(&self) -> Option<&str> {
        self.capabilities
            .iter()
            .find_map(|c| c.strip_prefix(CAP_LABEL))
    }
}

/// What kind of data stream an `Open` establishes (design-v3 §4.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    /// Connect to a raw TCP target (`host:port`).
    Connect,
    /// Bind a forward-remote listener; `target` is JSON
    /// `{"bind":"addr","back":"addr"}`.
    Listen,
    /// Edge→hub request to dial back a `forward remote` target
    /// (`host:port`); the hub then opens the data stream.
    DialBack,
    /// Run a command through `/bin/sh -c`; `target` is the command line.
    Exec,
    /// Push a file to the node; `target` is `{"path":"...","size":N}` (JSON).
    FilePush,
    /// Pull a file from the node; `target` is `{"path":"..."}` (JSON).
    FilePull,
}

impl StreamKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            StreamKind::Connect => "connect",
            StreamKind::Listen => "listen",
            StreamKind::DialBack => "dial_back",
            StreamKind::Exec => "exec",
            StreamKind::FilePush => "file_push",
            StreamKind::FilePull => "file_pull",
        }
    }
}

/// `Open{req_id, kind, target}` — request to establish a data session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub req: SessId,
    pub kind: StreamKind,
    pub target: String,
}

/// `OpenAck{req_id, stream_id, ok, error}` — response to an Open.
///
/// `stream_id` equals `req` (one id space; design-v3 §7.3 and §7.4) and names
/// the data session for later `Close{stream_id}`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAck {
    pub req: SessId,
    pub stream_id: SessId,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

/// `Close{stream_id, reason}` — explicitly destroy a remote session.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Close {
    pub stream_id: SessId,
    #[serde(default)]
    pub reason: String,
}

// --- FilePush completion receipt ---------------------------------------------
//
// A FilePush data stream is full-duplex: the hub sends the payload on its
// write half, and after the sink finishes (validated size + flushed +
// synced) the edge answers with a bounded, self-delimiting receipt on the
// same stream. Byte-counted, never EOF-delimited: the hub MUST NOT depend
// on relay half-close propagation to know the receipt is complete.

/// Receipt frame magic.
pub const PUSH_RECEIPT_MAGIC: [u8; 4] = *b"XPR1";
/// Fixed header: magic(4) + ok(1) + received(8) + err_len(2).
pub const PUSH_RECEIPT_HDR: usize = 15;
/// Upper bound for receipt error text — keeps the frame bounded.
pub const PUSH_RECEIPT_ERR_MAX: usize = 255;

/// decoded completion receipt.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushReceipt {
    pub ok: bool,
    pub received: u64,
    pub error: String,
}

/// Encode a receipt frame: fixed header + (bounded) error text.
pub fn encode_push_receipt(ok: bool, received: u64, error: &str) -> Vec<u8> {
    let err: Vec<u8> = error
        .as_bytes()
        .iter()
        .copied()
        .take(PUSH_RECEIPT_ERR_MAX)
        .collect();
    let mut out = Vec::with_capacity(PUSH_RECEIPT_HDR + err.len());
    out.extend_from_slice(&PUSH_RECEIPT_MAGIC);
    out.push(u8::from(ok));
    out.extend_from_slice(&received.to_be_bytes());
    out.extend_from_slice(&(err.len() as u16).to_be_bytes());
    out.extend_from_slice(&err);
    out
}

/// Decode a receipt from a full frame (header + error text).
pub fn decode_push_receipt(frame: &[u8]) -> Result<PushReceipt, crate::core::Error> {
    use crate::core::Error;
    if frame.len() < PUSH_RECEIPT_HDR {
        return Err(Error::protocol(format!(
            "push receipt too short: {} < {PUSH_RECEIPT_HDR}",
            frame.len()
        )));
    }
    if frame[0..4] != PUSH_RECEIPT_MAGIC {
        return Err(Error::protocol("push receipt magic mismatch"));
    }
    let ok = frame[4] != 0;
    let received = u64::from_be_bytes(frame[5..13].try_into().expect("8 bytes"));
    let err_len = u16::from_be_bytes(frame[13..15].try_into().expect("2 bytes")) as usize;
    if frame.len() != PUSH_RECEIPT_HDR + err_len {
        return Err(Error::protocol(format!(
            "push receipt length mismatch: got {} for err_len {err_len}",
            frame.len()
        )));
    }
    let error = String::from_utf8_lossy(&frame[PUSH_RECEIPT_HDR..]).to_string();
    Ok(PushReceipt {
        ok,
        received,
        error,
    })
}

/// Exact total frame length implied by a header (used to read precisely the
/// header + error text without waiting for EOF).
pub fn push_receipt_frame_len(
    header: &[u8; PUSH_RECEIPT_HDR],
) -> Result<usize, crate::core::Error> {
    if header[0..4] != PUSH_RECEIPT_MAGIC {
        return Err(crate::core::Error::protocol("push receipt magic mismatch"));
    }
    let err_len = u16::from_be_bytes(header[13..15].try_into().expect("2 bytes")) as usize;
    Ok(PUSH_RECEIPT_HDR + err_len)
}

/// Control message union (design-v3 §4.3).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ControlMsg {
    Hello(Hello),
    Sync(Sync),
    Open(Open),
    OpenAck(OpenAck),
    Ping,
    Pong,
    Close(Close),
}

/// Where a control message is headed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dest {
    /// The immediate peer on this link (`Session::rpc`).
    Near,
    /// A specific node by id; relays forward hop by hop.
    Node(PeerId),
    /// Apply locally and forward to every downstream link (Sync floods).
    Flood,
}

/// Link-level frame for the control stream.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub dst: Dest,
    pub req: SessId,
    pub msg: ControlMsg,
}

/// 9-byte CBOR stream tag: [0x1b, req u64 big-endian]. Tag `req == 0` marks
/// the control stream (`ReqId(0)` is never allocated to data sessions).
pub const CONTROL_TAG: SessId = SessId(0);

pub fn encode_tag(req: SessId) -> [u8; 9] {
    let mut buf = [0u8; 9];
    buf[0] = 0x1b; // CBOR major 0, additional info 27 (u64 follows)
    buf[1..9].copy_from_slice(&req.0.to_be_bytes());
    buf
}

pub fn decode_tag(buf: &[u8; 9]) -> SessId {
    if buf[0] != 0x1b {
        // Not our tag framing; treat the value as garbage rather than panic.
        return SessId(u64::from_be_bytes(buf[1..9].try_into().unwrap()));
    }
    SessId(u64::from_be_bytes(buf[1..9].try_into().unwrap()))
}

/// Encode one envelope as CBOR bytes.
pub fn encode_envelope(env: &Envelope) -> Result<Vec<u8>, crate::core::Error> {
    let mut out = Vec::with_capacity(64);
    ciborium::into_writer(env, &mut out)
        .map_err(|e| crate::core::Error::protocol(format!("cbor encode: {e}")))?;
    Ok(out)
}

pub fn decode_envelope(bytes: &[u8]) -> Result<Envelope, crate::core::Error> {
    ciborium::from_reader(bytes)
        .map_err(|e| crate::core::Error::protocol(format!("cbor decode: {e}")))
}

/// `Open` target grammar structured forms.
pub mod target {
    use serde::{Deserialize, Serialize};

    /// `Open{listen}` parameter block.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct ListenParams {
        /// The port to bind on the edge, e.g. "0.0.0.0:9100".
        pub bind: String,
        /// The hub-side `lhost:lport` to dial back for each accepted conn.
        pub back: String,
    }

    /// `Open{file_push}` parameter block.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct FilePushParams {
        pub path: String,
        pub size: u64,
    }

    /// `Open{file_pull}` parameter block.
    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct FilePullParams {
        pub path: String,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_roundtrips_through_cbor() {
        let env = Envelope {
            dst: Dest::Node(PeerId::generate().unwrap()),
            req: SessId(7),
            msg: ControlMsg::Open(Open {
                req: SessId(9),
                kind: StreamKind::Connect,
                target: "example.com:443".into(),
            }),
        };
        let bytes = encode_envelope(&env).unwrap();
        assert_eq!(decode_envelope(&bytes).unwrap(), env);
    }

    #[test]
    fn all_message_kinds_roundtrip() {
        let id = PeerId::generate().unwrap();
        let msgs = vec![
            ControlMsg::Hello(Hello {
                version: "3.0.0".into(),
                peer_id: id,
                role: Role::Edge,
                capabilities: vec!["label=edge@x".into()],
            }),
            ControlMsg::Sync(Sync {
                epoch: 12,
                entries: vec![crate::core::TopoEntry {
                    id,
                    parent: None,
                    label: Some("h".into()),
                }],
            }),
            ControlMsg::Open(Open {
                req: SessId(1),
                kind: StreamKind::Listen,
                target: r#"{"bind":"0.0.0.0:80","back":"10.0.0.1:22"}"#.into(),
            }),
            ControlMsg::OpenAck(OpenAck {
                req: SessId(1),
                stream_id: SessId(1),
                ok: false,
                error: Some("refused".into()),
            }),
            ControlMsg::Ping,
            ControlMsg::Pong,
            ControlMsg::Close(Close {
                stream_id: SessId(3),
                reason: "bye".into(),
            }),
        ];
        for msg in msgs {
            let env = Envelope {
                dst: Dest::Flood,
                req: SessId(2),
                msg,
            };
            let bytes = encode_envelope(&env).unwrap();
            assert_eq!(decode_envelope(&bytes).unwrap().msg, env.msg);
        }
    }

    #[test]
    fn tag_codec_is_stable() {
        for req in [SessId(0), SessId(1), SessId(u64::MAX)] {
            let enc = encode_tag(req);
            assert_eq!(enc[0], 0x1b);
            assert_eq!(decode_tag(&enc), req);
        }
    }

    #[test]
    fn target_json_parses() {
        let lp: target::ListenParams =
            serde_json::from_str(r#"{"bind":"0.0.0.0:9000","back":"127.0.0.1:18081"}"#).unwrap();
        assert_eq!(lp.back, "127.0.0.1:18081");
        let fp: target::FilePushParams =
            serde_json::from_str(r#"{"path":"/tmp/a.bin","size":123}"#).unwrap();
        assert_eq!(fp.size, 123);
    }

    #[test]
    fn push_receipt_roundtrips_and_rejects_malformed() {
        let ok_frame = encode_push_receipt(true, 300 * 1024, "");
        assert_eq!(ok_frame.len(), PUSH_RECEIPT_HDR);
        let r = decode_push_receipt(&ok_frame).unwrap();
        assert!(r.ok);
        assert_eq!(r.received, 300 * 1024);
        assert_eq!(r.error, "");

        let err_frame = encode_push_receipt(false, 12, "short write: disk full");
        let r = decode_push_receipt(&err_frame).unwrap();
        assert!(!r.ok);
        assert_eq!(r.received, 12);
        assert_eq!(r.error, "short write: disk full");

        // Error text over the bound is truncated, never rejected whole.
        let long = "x".repeat(1000);
        let long_frame = encode_push_receipt(false, 1, &long);
        assert_eq!(long_frame.len(), PUSH_RECEIPT_HDR + PUSH_RECEIPT_ERR_MAX);
        assert_eq!(
            decode_push_receipt(&long_frame).unwrap().error.len(),
            PUSH_RECEIPT_ERR_MAX
        );

        // Malformed frames are rejected: bad magic, short frame, length
        // mismatch.
        let mut bad_magic = ok_frame.clone();
        bad_magic[0] = b'Q';
        assert!(decode_push_receipt(&bad_magic).is_err());
        assert!(decode_push_receipt(&ok_frame[..PUSH_RECEIPT_HDR - 1]).is_err());
        let mut mismatch = ok_frame.clone();
        mismatch.extend_from_slice(b"junk");
        assert!(decode_push_receipt(&mismatch).is_err());

        // The header implies the exact frame length for byte-counted reads.
        let hdr: [u8; PUSH_RECEIPT_HDR] = err_frame[..PUSH_RECEIPT_HDR].try_into().unwrap();
        assert_eq!(push_receipt_frame_len(&hdr).unwrap(), err_frame.len());
        assert!(push_receipt_frame_len(&{
            let mut h = hdr;
            h[0] = b'Q';
            h
        })
        .is_err());
    }
}
