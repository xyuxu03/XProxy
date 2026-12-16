use serde::{Deserialize, Serialize};

use crate::core::{PeerId, Role, SessId, Sync};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hello {
    pub version: String,
    pub peer_id: PeerId,
    pub role: Role,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
}

pub const CAP_LABEL: &str = "label=";

impl Hello {
    pub fn label(&self) -> Option<&str> {
        self.capabilities
            .iter()
            .find_map(|c| c.strip_prefix(CAP_LABEL))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamKind {
    Connect,
    Listen,
    DialBack,
    Exec,
    FilePush,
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Open {
    pub req: SessId,
    pub kind: StreamKind,
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpenAck {
    pub req: SessId,
    pub stream_id: SessId,
    pub ok: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Close {
    pub stream_id: SessId,
    #[serde(default)]
    pub reason: String,
}

pub const PUSH_RECEIPT_MAGIC: [u8; 4] = *b"XPR1";
pub const PUSH_RECEIPT_HDR: usize = 15;
pub const PUSH_RECEIPT_ERR_MAX: usize = 255;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PushReceipt {
    pub ok: bool,
    pub received: u64,
    pub error: String,
}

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

pub fn push_receipt_frame_len(
    header: &[u8; PUSH_RECEIPT_HDR],
) -> Result<usize, crate::core::Error> {
    if header[0..4] != PUSH_RECEIPT_MAGIC {
        return Err(crate::core::Error::protocol("push receipt magic mismatch"));
    }
    let err_len = u16::from_be_bytes(header[13..15].try_into().expect("2 bytes")) as usize;
    Ok(PUSH_RECEIPT_HDR + err_len)
}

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

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Dest {
    Near,
    Node(PeerId),
    Flood,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Envelope {
    pub dst: Dest,
    pub req: SessId,
    pub msg: ControlMsg,
}

pub const CONTROL_TAG: SessId = SessId(0);

pub fn encode_tag(req: SessId) -> [u8; 9] {
    let mut buf = [0u8; 9];
    buf[0] = 0x1b;
    buf[1..9].copy_from_slice(&req.0.to_be_bytes());
    buf
}

pub fn decode_tag(buf: &[u8; 9]) -> SessId {
    if buf[0] != 0x1b {
        return SessId(u64::from_be_bytes(buf[1..9].try_into().unwrap()));
    }
    SessId(u64::from_be_bytes(buf[1..9].try_into().unwrap()))
}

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

pub mod target {
    use serde::{Deserialize, Serialize};

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct ListenParams {
        pub bind: String,
        pub back: String,
    }

    #[derive(Clone, Debug, Serialize, Deserialize)]
    pub struct FilePushParams {
        pub path: String,
        pub size: u64,
    }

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

        let long = "x".repeat(1000);
        let long_frame = encode_push_receipt(false, 1, &long);
        assert_eq!(long_frame.len(), PUSH_RECEIPT_HDR + PUSH_RECEIPT_ERR_MAX);
        assert_eq!(
            decode_push_receipt(&long_frame).unwrap().error.len(),
            PUSH_RECEIPT_ERR_MAX
        );

        let mut bad_magic = ok_frame.clone();
        bad_magic[0] = b'Q';
        assert!(decode_push_receipt(&bad_magic).is_err());
        assert!(decode_push_receipt(&ok_frame[..PUSH_RECEIPT_HDR - 1]).is_err());
        let mut mismatch = ok_frame.clone();
        mismatch.extend_from_slice(b"junk");
        assert!(decode_push_receipt(&mismatch).is_err());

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
