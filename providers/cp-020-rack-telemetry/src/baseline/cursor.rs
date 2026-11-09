//! The reliable 1 Hz cursor (SEAM-18 §3.21, ruling R4): `c1.` + base64url(epoch u64 BE ‖ seq u64 BE ‖ scope_tag),
//! `scope_tag` = the first 8 bytes of HMAC-SHA-256(baseline key, tenant ‖ namespace ‖ epoch BE).
//!
//! `seq` names the first interval the holder has **not** received: a cursor at `n` resumes with the entries whose
//! seq is `n` or more. That lets a cursor be issued before any interval has closed, with no sentinel value.
//!
//! The cursor detects a mismatch only. The scope a resume reads is always its caller's, never the cursor's.

use aws_lc_rs::hmac;

use super::Scope;

/// The cursor's version prefix.
pub const PREFIX: &str = "c1.";

/// The decoded body length: epoch, seq and tag.
const BODY_LEN: usize = 24;

/// The base64url text length of the body (24 bytes, no padding).
const TEXT_LEN: usize = 32;

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 base64url without padding.
fn b64url_encode(b: &[u8]) -> String {
    let mut out = String::with_capacity(b.len().div_ceil(3).saturating_mul(4));
    for chunk in b.chunks(3) {
        let byte = |i: usize| u32::from(chunk.get(i).copied().unwrap_or(0));
        let v = (byte(0) << 16) | (byte(1) << 8) | byte(2);
        for i in 0..=chunk.len() {
            let idx = (v >> (18 - 6 * i)) & 0x3f;
            out.push(char::from(B64.get(idx as usize).copied().unwrap_or(b'A')));
        }
    }
    out
}

/// Strict RFC 4648 §5 decoding: no padding, no other alphabet, no non-zero trailing bits.
fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    let bytes = s.as_bytes();
    if bytes.len() % 4 == 1 {
        return None;
    }
    let val = |c: u8| -> Option<u32> {
        Some(u32::from(match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => return None,
        }))
    };
    let mut out = Vec::with_capacity(bytes.len() / 4 * 3 + 2);
    for chunk in bytes.chunks(4) {
        let mut v = 0u32;
        for (i, &c) in chunk.iter().enumerate() {
            v |= val(c)? << (18 - 6 * i);
        }
        let n = chunk.len().saturating_sub(1);
        if v & ((1u32 << (24 - 8 * n)) - 1) != 0 {
            return None;
        }
        for i in 0..n {
            out.push(((v >> (16 - 8 * i)) & 0xff) as u8);
        }
    }
    Some(out)
}

/// The 8-byte scope tag of `scope` under `key` in `epoch`.
#[must_use]
pub fn scope_tag(key: &hmac::Key, scope: &Scope, epoch: u64) -> [u8; 8] {
    let mut ctx = hmac::Context::with_key(key);
    ctx.update(&scope.tenant);
    ctx.update(&scope.namespace);
    ctx.update(&epoch.to_be_bytes());
    let tag = ctx.sign();
    tag.as_ref()
        .get(..8)
        .and_then(|s| <[u8; 8]>::try_from(s).ok())
        .unwrap_or([0; 8])
}

/// The cursor text for `(epoch, seq, tag)`.
#[must_use]
pub fn encode(epoch: u64, seq: u64, tag: &[u8; 8]) -> String {
    let mut b = Vec::with_capacity(BODY_LEN);
    b.extend_from_slice(&epoch.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(tag);
    format!("{PREFIX}{}", b64url_encode(&b))
}

/// The decoded parts of a well-formed cursor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Decoded {
    /// The baseline epoch it was issued in.
    pub epoch: u64,
    /// The first seq its holder has not received.
    pub seq: u64,
    /// The scope tag it carries.
    pub tag: [u8; 8],
}

/// Decodes a cursor; `None` for anything that is not exactly `c1.` + 32 strict base64url characters.
#[must_use]
pub fn decode(s: &str) -> Option<Decoded> {
    let body = s.strip_prefix(PREFIX)?;
    if body.len() != TEXT_LEN {
        return None;
    }
    let b = b64url_decode(body)?;
    if b.len() != BODY_LEN {
        return None;
    }
    let epoch = u64::from_be_bytes(b.get(0..8)?.try_into().ok()?);
    let seq = u64::from_be_bytes(b.get(8..16)?.try_into().ok()?);
    let tag = <[u8; 8]>::try_from(b.get(16..24)?).ok()?;
    Some(Decoded { epoch, seq, tag })
}

/// Constant-time equality of two tags.
#[must_use]
pub fn tags_equal(a: &[u8; 8], b: &[u8; 8]) -> bool {
    a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips_and_refuses_non_canonical_text() {
        for n in 0..=24 {
            let b: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64url_decode(&b64url_encode(&b)), Some(b));
        }
        // padding, another alphabet, non-zero trailing bits, a length of 4k+1
        for bad in ["AA==", "AA+/", "AB", "A", "AAAAA"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn a_cursor_round_trips() {
        let c = encode(7, 9, &[1, 2, 3, 4, 5, 6, 7, 8]);
        assert!(c.starts_with(PREFIX));
        assert_eq!(c.len(), PREFIX.len() + TEXT_LEN);
        assert_eq!(
            decode(&c),
            Some(Decoded {
                epoch: 7,
                seq: 9,
                tag: [1, 2, 3, 4, 5, 6, 7, 8]
            })
        );
        assert_eq!(decode(&c[1..]), None);
        assert_eq!(decode(&format!("{c}A")), None);
        assert_eq!(decode(&c.replace("c1.", "c2.")), None);
    }
}
