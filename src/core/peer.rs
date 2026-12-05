//! Peer identity: 32-byte CSPRNG [`PeerId`] plus the node [`Role`].

use std::fmt;

use getrandom::fill;
use serde::{Deserialize, Serialize};

use crate::core::Error;
use crate::core::Result;

/// Length of a PeerId in bytes.
pub const PEER_ID_LEN: usize = 32;

/// Randomly generated node identity (32 bytes, CSPRNG).
///
/// PeerIds are per-process: every hub/edge start generates a fresh one. Stable
/// re-attachment across restarts is handled by node labels, not by identity.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct PeerId(#[serde(with = "serde_bytes")] [u8; PEER_ID_LEN]);

impl PeerId {
    /// Generate a fresh identity from the OS CSPRNG.
    pub fn generate() -> Result<Self> {
        let mut buf = [0u8; PEER_ID_LEN];
        fill(&mut buf).map_err(|e| Error::Auth(format!("csprng failure: {e}")))?;
        Ok(PeerId(buf))
    }

    /// Build from raw bytes (must be exactly 32 bytes).
    pub fn from_bytes(bytes: [u8; PEER_ID_LEN]) -> Self {
        PeerId(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PEER_ID_LEN] {
        &self.0
    }

    /// Lowercase hex representation used in CLI / JSONL output.
    pub fn hex(&self) -> String {
        let mut s = String::with_capacity(PEER_ID_LEN * 2);
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Short form for logs: first 8 hex chars.
    pub fn short(&self) -> String {
        self.hex()[..8].to_string()
    }
}

impl fmt::Display for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.hex())
    }
}

impl fmt::Debug for PeerId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PeerId({})", self.short())
    }
}

impl std::str::FromStr for PeerId {
    type Err = Error;
    fn from_str(s: &str) -> Result<Self> {
        let bytes = hex_decode(s.as_bytes())?;
        Self::try_from(&bytes[..])
            .map_err(|_| Error::protocol(format!("peer id must be {PEER_ID_LEN} bytes")))
    }
}

impl TryFrom<&[u8]> for PeerId {
    type Error = Error;
    fn try_from(value: &[u8]) -> Result<Self> {
        if value.len() != PEER_ID_LEN {
            return Err(Error::protocol(format!(
                "peer id must be {PEER_ID_LEN} bytes, got {}",
                value.len()
            )));
        }
        let mut buf = [0u8; PEER_ID_LEN];
        buf.copy_from_slice(value);
        Ok(PeerId(buf))
    }
}

fn hex_decode(s: &[u8]) -> Result<Vec<u8>> {
    let s = std::str::from_utf8(s).map_err(|_| Error::protocol("peer id not utf-8"))?;
    if s.len() % 2 != 0 {
        return Err(Error::protocol("peer id hex length must be even"));
    }
    let map = |c: u8| -> Result<u8> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(Error::protocol("peer id has non-hex char")),
        }
    };
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        out.push((map(pair[0])? << 4) | map(pair[1])?);
    }
    Ok(out)
}

/// Node role. The hub is the root of the tree; every edge has exactly one
/// rootward ("uplink") link, which terminates at the hub either directly or
/// through a chain of edges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Hash)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Hub,
    Edge,
}

impl Role {
    pub fn as_str(&self) -> &'static str {
        match self {
            Role::Hub => "hub",
            Role::Edge => "edge",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn peer_id_roundtrip() {
        let a = PeerId::generate().unwrap();
        let b = PeerId::generate().unwrap();
        assert_ne!(a, b, "CSPRNG collision");
        assert_eq!(a.hex().len(), 64);
        let parsed = PeerId::from_str(&a.hex()).unwrap();
        assert_eq!(a, parsed);
        assert!(PeerId::from_str("zz").is_err());
        assert!(PeerId::try_from(&[0u8; 4][..]).is_err());
    }
}
