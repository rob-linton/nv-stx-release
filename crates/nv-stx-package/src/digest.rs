//! SHA-256 (through `aws-lc-rs`) and the artifact identity.
//!
//! The artifact identity is `nv_stx_types::ArtifactDigest` (SEAM-02 §3.7b), declared there and re-exported here; this
//! crate never declares a second artifact or release digest type. Its text form (`"sha256:"` + 64 lowercase hex,
//! SEAM-19 §3.14) is the type's strict `Display`/`FromStr`. [`Sha256Bytes`] stays for digests that are not artifact
//! identities: file contents, build-record binaries and key fingerprints.

use aws_lc_rs::digest;
pub use nv_stx_types::ArtifactDigest;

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

/// Incremental SHA-256 for streamed payloads (public since S1.7: the helper's InstallRelease hashes each file in the
/// one read pass that copies it).
pub struct Hasher(digest::Context);

impl Default for Hasher {
    fn default() -> Self {
        Self::new()
    }
}

impl Hasher {
    /// A fresh SHA-256 context.
    #[must_use]
    pub fn new() -> Self {
        Hasher(digest::Context::new(&digest::SHA256))
    }

    /// Feeds `data`.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The digest of everything fed.
    #[must_use]
    pub fn finish(self) -> Sha256Bytes {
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

/// The artifact digest of a `manifest.json` entry: SHA-256 of its JCS bytes (SEAM-19 §3.14).
pub fn artifact_digest(manifest_bytes: &[u8]) -> ArtifactDigest {
    ArtifactDigest(sha256(manifest_bytes))
}

/// Strict parse of the artifact-digest text form (`ArtifactDigest`'s `FromStr`; any other spelling is refused).
pub(crate) fn parse_artifact_digest(s: &str) -> Option<ArtifactDigest> {
    s.parse().ok()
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
        let d = artifact_digest(b"x");
        let t = d.to_string();
        assert_eq!(t, format!("sha256:{}", hex(&sha256(b"x"))));
        assert_eq!(parse_artifact_digest(&t), Some(d));
        assert_eq!(parse_artifact_digest(&t.to_uppercase()), None);
        assert_eq!(
            parse_artifact_digest(&t.replace("sha256:", "sha512:")),
            None
        );
        assert_eq!(parse_artifact_digest(&t[..t.len() - 1]), None);
        assert_eq!(parse_hex64(&"AB".repeat(32)), None);
    }
}
