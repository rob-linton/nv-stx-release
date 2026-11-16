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

use nv_stx_types::id::{Id128, NamespaceId, TenantId};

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
    /// The header's source tenant.
    pub tenant: TenantId,
    /// The header's source namespace.
    pub namespace: NamespaceId,
    /// The header's repository ID (kinds 1-9; the export ID for kinds 10-12).
    pub subject: Id128,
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
        tenant: c.header.tenant,
        namespace: c.header.namespace,
        subject: c.header.subject,
        checkpoint_seq: c.header.checkpoint_seq,
        encryption_code: c.header.encryption_code,
        signed,
        body_len: c.body.len(),
    })
}

/// The repository a verify job reads: the tenant, namespace and repository ID every object of it must name (SEAM-24
/// INV-BAK-07, INV-BAK-27: one namespace per repository).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepositoryScope {
    /// The source tenant.
    pub tenant: TenantId,
    /// The source namespace.
    pub namespace: NamespaceId,
    /// The repository ID.
    pub repository: Id128,
}

/// The kind a key under the repository root holds (SEAM-24 §3.10.1), and the checkpoint sequence the key names when it
/// names one (`ckpt/`, `snap/`, `inv/`). `None` for a key outside the table.
#[must_use]
pub fn key_kind(key: &str) -> Option<(ObjectKind, Option<u64>)> {
    // 16 lowercase hex digits, as the writer formats `{seq:016x}`
    let seq = |s: &str| {
        let lower_hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
        if s.len() != 16 || !s.bytes().all(lower_hex) {
            return None;
        }
        u64::from_str_radix(s, 16).ok()
    };
    let parts: Vec<&str> = key.split('/').collect();
    match parts.as_slice() {
        ["repository"] => Some((ObjectKind::Repository, None)),
        ["ckpt", f] => {
            if let Some(s) = f.strip_suffix(".mf") {
                Some((ObjectKind::Manifest, Some(seq(s)?)))
            } else {
                let s = f.strip_suffix(".seal")?;
                Some((ObjectKind::Seal, Some(seq(s)?)))
            }
        }
        ["seg", _, f] if f.ends_with(".sg") => Some((ObjectKind::Segment, None)),
        ["snap", s, f] if f.ends_with(".sp") => Some((ObjectKind::SnapshotPart, Some(seq(s)?))),
        ["inv", s, f] if f.ends_with(".iv") => Some((ObjectKind::InventoryPart, Some(seq(s)?))),
        ["rec", _, f] if f.ends_with(".rc") => Some((ObjectKind::DataRecord, None)),
        ["ledger", f] if f.ends_with(".pl") => Some((ObjectKind::LedgerEntry, None)),
        ["sync", _, f] if f.ends_with(".ss") => Some((ObjectKind::SyncSegment, None)),
        _ => None,
    }
}

/// Why one object of a repository did not verify (each is `BAK_REPOSITORY_INTEGRITY` in the job's report).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObjectRefused {
    /// The object itself ([`verify_object`]).
    Object(Refused),
    /// The key is not one of SEAM-24 §3.10.1's.
    UnknownKey,
    /// The header's kind is not the one its key holds.
    KindMismatch,
    /// The header's checkpoint sequence is not the one its key names.
    SeqMismatch,
    /// The header names another tenant, namespace or repository.
    ForeignScope,
}

/// The outcome of one repository verification: every object read, and each refusal with its key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RepositoryReport {
    /// Objects read.
    pub objects: u64,
    /// Objects that verified.
    pub verified: u64,
    /// Signed objects (manifests and seals) that verified under the anchor.
    pub signed: u64,
    /// Whether the `repository` descriptor was among the objects.
    pub descriptor_present: bool,
    /// Each refused object's key and why, in reading order.
    pub refused: Vec<(String, ObjectRefused)>,
}

impl RepositoryReport {
    /// Whether the repository verified: a descriptor, at least one object, and no refusal.
    #[must_use]
    pub fn passed(&self) -> bool {
        self.descriptor_present && self.objects > 0 && self.refused.is_empty()
    }
}

/// Verifies one repository object read under `key` (relative to the repository root) and adds it to `report`: the
/// object itself ([`verify_object`]), then its key against its kind and sequence, then its scope against `scope`.
///
/// The Merkle roots a manifest commits to are recomputed when the manifest v1 body codec lands (SEAM-24 §3.11); this
/// covers every object's digest, header, signature and placement.
pub fn verify_repository_object(
    report: &mut RepositoryReport,
    key: &str,
    bytes: &[u8],
    scope: &RepositoryScope,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) {
    report.objects = report.objects.saturating_add(1);
    let refused = match (verify_object(bytes, anchor, crypto), key_kind(key)) {
        (Err(r), _) => Some(ObjectRefused::Object(r)),
        (Ok(_), None) => Some(ObjectRefused::UnknownKey),
        (Ok(v), Some((kind, seq))) => {
            if v.kind != kind {
                Some(ObjectRefused::KindMismatch)
            } else if seq.is_some_and(|s| s != v.checkpoint_seq) {
                Some(ObjectRefused::SeqMismatch)
            // SEAM-24 INV-BAK-07: one namespace per repository; an object of another scope is never part of it
            } else if v.tenant != scope.tenant
                || v.namespace != scope.namespace
                || v.subject != scope.repository
            {
                Some(ObjectRefused::ForeignScope)
            } else {
                report.verified = report.verified.saturating_add(1);
                if v.signed {
                    report.signed = report.signed.saturating_add(1);
                }
                if kind == ObjectKind::Repository {
                    report.descriptor_present = true;
                }
                None
            }
        }
    };
    if let Some(r) = refused {
        report.refused.push((key.to_owned(), r));
    }
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
