//! SHA-256 (through `aws-lc-rs`) and the artifact-digest text form.
//!
//! Interim (SEAM-02 §3.7b): `ArtifactDigest` is to be declared in `nv-stx-types` and re-exported here; it does not exist
//! yet (WP-M0-07). This crate must never declare its own digest type, so until then digests are plain `[u8; 32]` and the
//! text form (`"sha256:"` + 64 lowercase hex) lives in the two functions below. Replace them with the type's `Display`
//! and `FromStr` when it lands.

use aws_lc_rs::digest;

/// A raw SHA-256 value (an artifact digest is the SHA-256 of the `manifest.json` entry bytes).
pub type Sha256Bytes = [u8; 32];

/// SHA-256 of `data`.
pub fn sha256(data: &[u8]) -> Sha256Bytes {
    finish(digest::digest(&digest::SHA256, data))
}

fn finish(d: digest::Digest) -> Sha256Bytes {
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Incremental SHA-256 for streamed payloads.
pub(crate) struct Hasher(digest::Context);

impl Hasher {
    pub(crate) fn new() -> Self {
        Hasher(digest::Context::new(&digest::SHA256))
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    pub(crate) fn finish(self) -> Sha256Bytes {
        finish(self.0.finish())
    }
}

/// Lowercase hex of a 32-byte value.
pub fn hex(d: &Sha256Bytes) -> String {
    use std::fmt::Write as _;
    let mut s = String::with_capacity(64);
    for b in d {
        let _ = write!(s, "{b:02x}"); // writing to a String cannot fail
    }
    s
}

/// Parses exactly 64 lowercase hex digits (uppercase or any other length is refused, SEAM-19 §3.14).
pub fn parse_hex64(s: &str) -> Option<Sha256Bytes> {
    let b = s.as_bytes();
    if b.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, [h, l]) in b.as_chunks::<2>().0.iter().enumerate() {
        *out.get_mut(i)? = (nibble(*h)? << 4) | nibble(*l)?;
    }
    Some(out)
}

fn nibble(c: u8) -> Option<u8> {
    // lowercase only (uppercase is refused); to_digit's value is < 16, so the conversion cannot fail
    if c.is_ascii_digit() || (b'a'..=b'f').contains(&c) {
        char::from(c)
            .to_digit(16)
            .and_then(|d| u8::try_from(d).ok())
    } else {
        None
    }
}

/// `"sha256:" + 64 lowercase hex` (SEAM-19 §3.14 artifact identity text form; interim, see the module doc).
pub fn digest_text(d: &Sha256Bytes) -> String {
    format!("sha256:{}", hex(d))
}

/// Parses the artifact-digest text form strictly (interim, see the module doc).
pub fn parse_digest_text(s: &str) -> Option<Sha256Bytes> {
    parse_hex64(s.strip_prefix("sha256:")?)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha256_known_vector() {
        // FIPS 180-2 "abc"
        assert_eq!(
            hex(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        let mut h = Hasher::new();
        h.update(b"a");
        h.update(b"bc");
        assert_eq!(h.finish(), sha256(b"abc"));
    }

    #[test]
    fn text_form_is_strict() {
        let d = sha256(b"x");
        let t = digest_text(&d);
        assert_eq!(parse_digest_text(&t), Some(d));
        assert_eq!(parse_digest_text(&t.to_uppercase()), None);
        assert_eq!(parse_digest_text(&t.replace("sha256:", "sha512:")), None);
        assert_eq!(parse_digest_text(&t[..t.len() - 1]), None);
        assert_eq!(parse_hex64(&"AB".repeat(32)), None);
    }
}
