//! Certificate fingerprint helpers: SHA-256 via `ring` (the selected rustls
//! provider — no additional crypto library), hex formatting and parsing.

use ring::digest;

/// SHA-256 digest of `data`.
pub(crate) fn sha256(data: &[u8]) -> [u8; 32] {
    let d = digest::digest(&digest::SHA256, data);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Lowercase hex encoding.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}

/// Decode a hex SHA-256 fingerprint, tolerating `:`/space separators and any
/// case. Returns `None` for anything that is not exactly 64 hex digits.
pub fn parse_fingerprint(input: &str) -> Option<[u8; 32]> {
    let cleaned: String = input
        .chars()
        .filter(|c| !c.is_whitespace() && *c != ':')
        .collect();
    if cleaned.len() != 64 || !cleaned.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, pair) in cleaned.as_bytes().chunks_exact(2).enumerate() {
        let hi = (pair[0] as char).to_digit(16)? as u8;
        let lo = (pair[1] as char).to_digit(16)? as u8;
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_digest_vector() {
        assert_eq!(
            to_hex(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }

    #[test]
    fn fingerprint_parsing() {
        let hex = "AB:CD:EF"; // wrong length
        assert!(parse_fingerprint(hex).is_none());
        let hex = to_hex(&sha256(b"x"));
        assert_eq!(parse_fingerprint(&hex).unwrap(), sha256(b"x"));
        assert_eq!(
            parse_fingerprint(&hex.to_uppercase()).unwrap(),
            sha256(b"x")
        );
        assert!(parse_fingerprint("zz").is_none());
        assert!(parse_fingerprint("").is_none());
    }
}
