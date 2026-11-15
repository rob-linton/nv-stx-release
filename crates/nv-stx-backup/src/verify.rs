//! SEAM-24 §3.10.2, §3.14.1, §3.18.2: verification of one stored repository object against the operator's trust anchor.
//! `nv-stxctl backup verify-object` and CP-005's repository verify job both call [`verify_object`], so an object one
//! accepts the other accepts.
//!
//! - The object is decoded by [`container::decode`]: its `object_sha256`, its header CRC32C and every field rule. A
//!   manifest (kind 2) or a seal (kind 8) must carry the signed trailer.
//! - A signed object verifies only against the operator-supplied [`TrustAnchor`]: the trailer's signer digest must be
//!   the SHA-256 of the anchor's DER SubjectPublicKeyInfo, and the ES256 signature must verify under the anchor's key
//!   over [`container::signing_input`]. A key the object names or carries is never trusted (never trust-on-first-use).
//! - Every refusal is SEAM-24 §6.1 `BAK_REPOSITORY_INTEGRITY`; the caller raises it.
//!
//! The crate stays free of crypto (as `container`): the caller supplies SHA-256 and the ES256 check as a
//! [`TrailerCrypto`], from the workspace crypto provider.

use crate::container::{self, Container, ContainerError, ObjectKind};

/// The DER prefix of an ECDSA P-256 SubjectPublicKeyInfo (id-ecPublicKey, prime256v1, a 66-byte BIT STRING): the
/// uncompressed point follows it.
pub const P256_SPKI_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// The DER length of an ECDSA P-256 SubjectPublicKeyInfo with an uncompressed point.
pub const P256_SPKI_LEN: usize = P256_SPKI_PREFIX.len() + 65;

/// The crypto [`verify_object`] needs, from the caller's provider.
pub trait TrailerCrypto {
    /// SHA-256 of `b`.
    fn sha256(&self, b: &[u8]) -> [u8; 32];
    /// Whether `sig` (ASN.1 DER) is a valid ECDSA P-256 SHA-256 signature of `msg` under the uncompressed `point`.
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool;
}

/// The operator's trust anchor: one ECDSA P-256 SubjectPublicKeyInfo (DER).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    der: Vec<u8>,
}

/// Why a trust anchor was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AnchorRefused;

impl TrustAnchor {
    /// The anchor from its DER SubjectPublicKeyInfo.
    ///
    /// # Errors
    /// [`AnchorRefused`] for anything but an ECDSA P-256 key with an uncompressed point.
    pub fn from_spki_der(der: &[u8]) -> Result<Self, AnchorRefused> {
        if der.len() != P256_SPKI_LEN
            || der[..P256_SPKI_PREFIX.len()] != P256_SPKI_PREFIX
            || der[P256_SPKI_PREFIX.len()] != 0x04
        {
            return Err(AnchorRefused);
        }
        Ok(Self { der: der.to_vec() })
    }

    /// The DER SubjectPublicKeyInfo.
    #[must_use]
    pub fn spki_der(&self) -> &[u8] {
        &self.der
    }

    /// The uncompressed point.
    #[must_use]
    pub fn point(&self) -> &[u8] {
        &self.der[P256_SPKI_PREFIX.len()..]
    }
}

/// What a verified object is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The object kind.
    pub kind: ObjectKind,
    /// The header's checkpoint sequence.
    pub checkpoint_seq: u64,
    /// The header's encryption code (SEAM-02 family `0x02`).
    pub encryption_code: u16,
    /// Whether it carried a signed trailer that verified under the anchor.
    pub signed: bool,
    /// The body length in bytes.
    pub body_len: usize,
}

/// Why an object did not verify (each is `BAK_REPOSITORY_INTEGRITY`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refused {
    /// The container's digest, CRC or a field rule.
    Container(ContainerError),
    /// The trailer names a signer other than the trust anchor.
    NotTheAnchor,
    /// The signature does not verify under the trust anchor.
    BadSignature,
}

impl core::fmt::Display for Refused {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Container(e) => write!(f, "the object does not decode: {e:?}"),
            Self::NotTheAnchor => {
                f.write_str("the object is signed by a key other than the trust anchor")
            }
            Self::BadSignature => {
                f.write_str("the object's signature does not verify under the trust anchor")
            }
        }
    }
}

/// Verifies one stored repository object against `anchor` (module doc).
///
/// # Errors
/// [`Refused`], the first check that failed.
pub fn verify_object(
    bytes: &[u8],
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Verified, Refused> {
    let sha = |b: &[u8]| crypto.sha256(b);
    // SEAM-24 INV-BAK-22: digest, CRC and every field rule; a manifest or seal must be signed
    let c: Container = container::decode(bytes, &sha).map_err(Refused::Container)?;
    let signed = match &c.trailer {
        None => false,
        Some(t) => {
            // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted, never a key the object names
            if crypto.sha256(anchor.spki_der()) != t.signer_spki_sha256 {
                return Err(Refused::NotTheAnchor);
            }
            let input = container::signing_input(&c.header, &c.body).map_err(Refused::Container)?;
            if !crypto.verify_es256(anchor.point(), &input, &t.signature) {
                return Err(Refused::BadSignature);
            }
            true
        }
    };
    Ok(Verified {
        kind: c.header.kind,
        checkpoint_seq: c.header.checkpoint_seq,
        encryption_code: c.header.encryption_code,
        signed,
        body_len: c.body.len(),
    })
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
