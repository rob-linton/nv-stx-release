//! SEAM-24 §3.10.2, §3.14.1, §3.18.2: verification of one stored repository object against the operator's trust anchor.
//! `nv-stxctl backup verify-object` and CP-005's repository verify job both call [`verify_object`], so an object one
//! accepts the other accepts.
//!
//! - The object is decoded by [`container::decode`]: its `object_sha256`, its header CRC32C and every field rule. A
//!   manifest (kind 2) or a seal (kind 8) must carry the signed trailer.
//! - A signed object verifies only against the operator-supplied [`TrustAnchor`]: the trailer's signer digest must be
//!   the SHA-256 of the anchor's DER SubjectPublicKeyInfo, and the ES256 signature must verify under the anchor's key
//!   over [`container::signing_input`] (for a manifest and a seal, the domain-tagged input of
//!   [`crate::manifest`]). A key the object names or carries is never trusted (never trust-on-first-use).
//! - Every refusal is SEAM-24 §6.1 `BAK_REPOSITORY_INTEGRITY`; the caller raises it.
//!
//! The crate stays free of crypto (as `container`): the caller supplies SHA-256 and the ES256 check as a
//! [`TrailerCrypto`], from the workspace crypto provider.

use nv_stx_types::id::{CheckpointId, Id128, NamespaceId, TenantId};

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
    verify_container(bytes, anchor, crypto).map(|(v, _)| v)
}

/// [`verify_object`], also handing back the decoded container.
fn verify_container(
    bytes: &[u8],
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<(Verified, Container), Refused> {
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
            // (S4.18 T2-1d-3a) a manifest or seal verifies only over its domain-tagged input (container::signing_input)
            let input =
                container::signing_input(&c.header, &c.body, &sha).map_err(Refused::Container)?;
            if !crypto.verify_es256(anchor.point(), &input, &t.signature) {
                return Err(Refused::BadSignature);
            }
            true
        }
    };
    let v = Verified {
        kind: c.header.kind,
        tenant: c.header.tenant,
        namespace: c.header.namespace,
        subject: c.header.subject,
        checkpoint_seq: c.header.checkpoint_seq,
        encryption_code: c.header.encryption_code,
        signed,
        body_len: c.body.len(),
    };
    Ok((v, c))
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

/// What a key under the repository root names: its kind, its checkpoint sequence and its checkpoint attempt's
/// `CheckpointId` (each when the key names one).
pub type RepositoryKey = (ObjectKind, Option<u64>, Option<CheckpointId>);

/// `s` when it is exactly `n` lowercase hex digits, as the writer formats them.
fn lower_hex(s: &str, n: usize) -> Option<&str> {
    let hex = |c: u8| c.is_ascii_digit() || (b'a'..=b'f').contains(&c);
    (s.len() == n && s.bytes().all(hex)).then_some(s)
}

/// The sequence of `{seq:016x}`.
fn seq_of(s: &str) -> Option<u64> {
    u64::from_str_radix(lower_hex(s, 16)?, 16).ok()
}

/// The sequence and checkpoint of `{seq:016x}-{ck:032x}` (the attempt's segment; a zero ck is no checkpoint).
fn attempt_of(s: &str) -> Option<(u64, CheckpointId)> {
    let (seq, ck) = s.split_once('-')?;
    let ck = u128::from_str_radix(lower_hex(ck, 32)?, 16).ok()?;
    Some((
        seq_of(seq)?,
        CheckpointId::from_bytes(ck.to_be_bytes()).ok()?,
    ))
}

/// The `{part:08x}` file name with `suffix`.
fn part_of(f: &str, suffix: &str) -> Option<()> {
    lower_hex(f.strip_suffix(suffix)?, 8).map(|_| ())
}

/// The manifest key of `checkpoint` at `seq`: `ckpt/<seq:016x>-<ck:032x>.mf` (SEAM-24 §3.10.1; per attempt, so an
/// attempt that ended without acceptance never blocks the next attempt at the same sequence).
#[must_use]
pub fn manifest_key(seq: u64, checkpoint: &CheckpointId) -> String {
    format!(
        "ckpt/{seq:016x}-{:032x}.mf",
        u128::from_be_bytes(*checkpoint.as_bytes())
    )
}

/// The seal key of the accepted checkpoint at `seq`: `ckpt/<seq:016x>.seal`, one per accepted sequence, written by the
/// storage kernel after acceptance; its acceptance names the checkpoint whose manifest it seals.
#[must_use]
pub fn seal_key(seq: u64) -> String {
    format!("ckpt/{seq:016x}.seal")
}

/// The key of snapshot part `part` of `checkpoint` at `seq`: `snap/<seq:016x>-<ck:032x>/<part:08x>.sp`.
#[must_use]
pub fn snapshot_part_key(seq: u64, checkpoint: &CheckpointId, part: u32) -> String {
    format!(
        "snap/{seq:016x}-{:032x}/{part:08x}.sp",
        u128::from_be_bytes(*checkpoint.as_bytes())
    )
}

/// The key of inventory part `part` of `checkpoint` at `seq`: `inv/<seq:016x>-<ck:032x>/<part:08x>.iv`.
#[must_use]
pub fn inventory_part_key(seq: u64, checkpoint: &CheckpointId, part: u32) -> String {
    format!(
        "inv/{seq:016x}-{:032x}/{part:08x}.iv",
        u128::from_be_bytes(*checkpoint.as_bytes())
    )
}

/// The key of the repository descriptor (`NXBK` kind 1) under the repository root (SEAM-24 §3.10.1).
pub const DESCRIPTOR_KEY: &str = "repository";

/// The [`crate::wire::RepositoryDescriptor`] a kind-1 container of header `h` carries in `body`, when the body is its
/// one canonical protobuf form, names the header's own tenant, namespace and repository, and this codec's `NXBK` major.
///
/// # Errors
/// `ForeignScope` for a body naming another tenant, namespace or repository than the header; `Object(Container(
/// BodyMismatch))` for a header of another kind, a body that is not one canonical descriptor, or another major.
pub fn descriptor_body(
    h: &container::ContainerHeader,
    body: &[u8],
) -> Result<crate::wire::RepositoryDescriptor, ObjectRefused> {
    use prost::Message as _;
    let mismatch = ObjectRefused::Object(Refused::Container(ContainerError::BodyMismatch));
    if h.kind != ObjectKind::Repository {
        return Err(mismatch);
    }
    let d = crate::wire::RepositoryDescriptor::decode(body).map_err(|_| mismatch.clone())?;
    if d.encode_to_vec() != body || d.format_major != u32::from(container::FORMAT_MAJOR) {
        return Err(mismatch);
    }
    // SEAM-24 INV-BAK-07: the descriptor binds the one repository of one namespace its header names
    if d.tenant.as_slice() != h.tenant.as_bytes().as_slice()
        || d.namespace.as_slice() != h.namespace.as_bytes().as_slice()
        || d.repository.as_slice() != h.subject.as_bytes().as_slice()
    {
        return Err(ObjectRefused::ForeignScope);
    }
    Ok(d)
}

/// (S4.18 T2-1e-2, the SEAM-24 owner's ruling of 17 November 2026) The key of envelope part `part` of `checkpoint` at
/// `seq`: `env/<seq:016x>/<ck:032x>/<part:08x>.ev`, in the attempt's prefix.
#[must_use]
pub fn envelope_part_key(seq: u64, checkpoint: &CheckpointId, part: u32) -> String {
    format!(
        "env/{seq:016x}/{:032x}/{part:08x}.ev",
        u128::from_be_bytes(*checkpoint.as_bytes())
    )
}

/// The sequence and checkpoint of the `<seq:016x>` and `<ck:032x>` segments of an `env/` key.
fn env_attempt_of(seq: &str, ck: &str) -> Option<(u64, CheckpointId)> {
    let ck = u128::from_str_radix(lower_hex(ck, 32)?, 16).ok()?;
    Some((
        seq_of(seq)?,
        CheckpointId::from_bytes(ck.to_be_bytes()).ok()?,
    ))
}

/// (S4.18 T2-1e, the SEAM-24 owner's ruling R-e2) The key of part `part` of record `record_id`'s DataRecord image:
/// `rec/<rid_hex[0..2]>/<rid_hex>/<part:08x>.rc`, repository-wide (never under an attempt's prefix), written once and
/// reused by every later checkpoint that holds the record.
#[must_use]
pub fn data_record_key(record_id: &[u8; 16], part: u32) -> String {
    let rid = format!("{:032x}", u128::from_be_bytes(*record_id));
    format!("rec/{}/{rid}/{part:08x}.rc", &rid[..2])
}

/// The record ID and part a `rec/` key names, when it is exactly [`data_record_key`]'s form (lowercase hex, the fan-out
/// segment the ID's first two digits, a non-zero ID); `None` for any other key.
#[must_use]
pub fn data_record_of(key: &str) -> Option<([u8; 16], u32)> {
    let ["rec", fan, rid, f] = key.split('/').collect::<Vec<_>>()[..] else {
        return None;
    };
    let id = u128::from_str_radix(lower_hex(rid, 32)?, 16).ok()?;
    if id == 0 || rid.get(..2) != Some(fan) {
        return None;
    }
    let part = u32::from_str_radix(lower_hex(f.strip_suffix(".rc")?, 8)?, 16).ok()?;
    Some((id.to_be_bytes(), part))
}

/// The kind a key under the repository root holds (SEAM-24 §3.10.1), the checkpoint sequence the key names when it
/// names one (`ckpt/`, `snap/`, `inv/`, `env/`), and the attempt's `CheckpointId` when it names one (the manifest,
/// snapshot, inventory and envelope keys; never the seal, which is per accepted sequence). `None` for a key outside the
/// table, including the per-sequence `ckpt/<seq>.mf`, `snap/<seq>/` and `inv/<seq>/` forms an attempt never writes.
#[must_use]
pub fn key_kind(key: &str) -> Option<RepositoryKey> {
    let parts: Vec<&str> = key.split('/').collect();
    match parts.as_slice() {
        ["repository"] => Some((ObjectKind::Repository, None, None)),
        ["ckpt", f] => {
            if let Some(s) = f.strip_suffix(".mf") {
                let (seq, ck) = attempt_of(s)?;
                Some((ObjectKind::Manifest, Some(seq), Some(ck)))
            } else {
                let s = f.strip_suffix(".seal")?;
                Some((ObjectKind::Seal, Some(seq_of(s)?), None))
            }
        }
        ["seg", _, f] if f.ends_with(".sg") => Some((ObjectKind::Segment, None, None)),
        ["snap", s, f] => {
            part_of(f, ".sp")?;
            let (seq, ck) = attempt_of(s)?;
            Some((ObjectKind::SnapshotPart, Some(seq), Some(ck)))
        }
        ["inv", s, f] => {
            part_of(f, ".iv")?;
            let (seq, ck) = attempt_of(s)?;
            Some((ObjectKind::InventoryPart, Some(seq), Some(ck)))
        }
        // (S4.18 T2-1e-2) an EnvelopePart is per attempt: its sequence and checkpoint are path segments
        ["env", s, c, f] => {
            part_of(f, ".ev")?;
            let (seq, ck) = env_attempt_of(s, c)?;
            Some((ObjectKind::EnvelopePart, Some(seq), Some(ck)))
        }
        // (S4.18 T2-1e, R-e2) a DataRecord is stored in parts, each under its record's key
        ["rec", ..] => data_record_of(key).map(|_| (ObjectKind::DataRecord, None, None)),
        ["ledger", f] if f.ends_with(".pl") => Some((ObjectKind::LedgerEntry, None, None)),
        ["sync", _, f] if f.ends_with(".ss") => Some((ObjectKind::SyncSegment, None, None)),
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
    /// A seal that is not one signed checkpoint acceptance naming a checkpoint ([`verify_seal`]).
    SealInvalid,
    /// A manifest whose signed body names a checkpoint other than the one its key names.
    CheckpointMismatch,
    /// A manifest other than the one the seal accepted: another checkpoint's, or a commitment other than the
    /// acceptance's `manifest_digest` ([`verify_sealed_manifest`]).
    NotSealed,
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
    let checked = repository_object(key, bytes, scope, anchor, crypto).map(|(v, _)| v);
    tally(report, key, checked);
}

/// What a verified seal accepted ([`verify_seal`]): the checkpoint and its manifest's commitment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sealed {
    /// The accepted checkpoint attempt.
    pub checkpoint: CheckpointId,
    /// The acceptance's `manifest_digest`: [`crate::manifest::commitment`] of the accepted manifest, stripped.
    pub manifest_digest: [u8; 32],
}

/// Verifies the manifest read under `key` ([`manifest_key`]) as [`verify_repository_object`] does, then that it is the
/// manifest `sealed` accepted: its signed body names the sealed checkpoint and its commitment is the acceptance's
/// `manifest_digest`. The seal's signed acceptance names no tenant, namespace or repository; this chain (seal → digest
/// → the manifest's signed body, which names the scope) is what ties an accepted checkpoint to this repository, so a
/// rejected attempt's manifest, or another repository's seal, never verifies as this checkpoint.
pub fn verify_sealed_manifest(
    report: &mut RepositoryReport,
    key: &str,
    bytes: &[u8],
    scope: &RepositoryScope,
    sealed: &Sealed,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) {
    let checked = sealed_manifest(key, bytes, scope, sealed, anchor, crypto).map(|(v, _)| v);
    tally(report, key, checked);
}

/// The checks of [`verify_sealed_manifest`], handing back the verified manifest body (the restore planner,
/// [`crate::restore::check_plan`], reads its fields).
pub(crate) fn sealed_manifest(
    key: &str,
    bytes: &[u8],
    scope: &RepositoryScope,
    sealed: &Sealed,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<(Verified, crate::wire::Manifest), ObjectRefused> {
    let (v, m) = repository_object(key, bytes, scope, anchor, crypto)?;
    let m = m.ok_or(ObjectRefused::KindMismatch)?;
    let sha = |b: &[u8]| crypto.sha256(b);
    // SEAM-24 INV-BAK-07: the manifest of the accepted attempt and no other (S4.18 T2-1d review HIGH)
    if m.checkpoint_id.as_slice() != sealed.checkpoint.as_bytes().as_slice()
        || crate::manifest::commitment(&crate::manifest::strip(&m), &sha) != sealed.manifest_digest
    {
        return Err(ObjectRefused::NotSealed);
    }
    Ok((v, m))
}

/// Adds one object's outcome to `report`.
fn tally(report: &mut RepositoryReport, key: &str, checked: Result<Verified, ObjectRefused>) {
    report.objects = report.objects.saturating_add(1);
    match checked {
        Ok(v) => {
            report.verified = report.verified.saturating_add(1);
            if v.signed {
                report.signed = report.signed.saturating_add(1);
            }
            if v.kind == ObjectKind::Repository {
                report.descriptor_present = true;
            }
        }
        Err(r) => report.refused.push((key.to_owned(), r)),
    }
}

/// (S4.18 T4-3d) The checks of [`verify_repository_object`] for a snapshot part read under `key` ([`snapshot_part_key`]):
/// an unencrypted kind-4 container of `scope` at the key's sequence. Returns its body (the §3.10.3 frames).
pub(crate) fn snapshot_part(
    key: &str,
    bytes: &[u8],
    scope: &RepositoryScope,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Vec<u8>, ObjectRefused> {
    let (v, c) = verify_container(bytes, anchor, crypto).map_err(ObjectRefused::Object)?;
    let (kind, seq, _) = key_kind(key).ok_or(ObjectRefused::UnknownKey)?;
    if kind != ObjectKind::SnapshotPart || v.kind != kind {
        return Err(ObjectRefused::KindMismatch);
    }
    if seq != Some(v.checkpoint_seq) {
        return Err(ObjectRefused::SeqMismatch);
    }
    // SEAM-24 INV-BAK-07: one namespace per repository; a part of another scope is never staged
    if v.tenant != scope.tenant || v.namespace != scope.namespace || v.subject != scope.repository {
        return Err(ObjectRefused::ForeignScope);
    }
    // SEAM-24 INV-BAK-09: a part of a backup without explicit-none encryption is never read as plaintext
    if v.encryption_code != container::ENCRYPTION_NONE {
        return Err(ObjectRefused::Object(Refused::Container(
            ContainerError::UnknownEncryption(v.encryption_code),
        )));
    }
    Ok(c.body)
}

/// The checks of [`verify_repository_object`]; a manifest comes back with its decoded body.
pub(crate) fn repository_object(
    key: &str,
    bytes: &[u8],
    scope: &RepositoryScope,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<(Verified, Option<crate::wire::Manifest>), ObjectRefused> {
    use prost::Message as _;
    let (v, c) = verify_container(bytes, anchor, crypto).map_err(ObjectRefused::Object)?;
    let (kind, seq, ck) = key_kind(key).ok_or(ObjectRefused::UnknownKey)?;
    if v.kind != kind {
        return Err(ObjectRefused::KindMismatch);
    }
    if seq.is_some_and(|s| s != v.checkpoint_seq) {
        return Err(ObjectRefused::SeqMismatch);
    }
    // SEAM-24 INV-BAK-07: one namespace per repository; an object of another scope is never part of it
    if v.tenant != scope.tenant || v.namespace != scope.namespace || v.subject != scope.repository {
        return Err(ObjectRefused::ForeignScope);
    }
    // SEAM-24 INV-BAK-07: (S4.18) a signed descriptor, as the storage kernel writes it, binds the same scope in its
    // signed body; trailer bit 1 stays optional on kind 1 (container rules), so an unsigned one is not decoded here
    if kind == ObjectKind::Repository && v.signed {
        descriptor_body(&c.header, &c.body)?;
    }
    if kind != ObjectKind::Manifest {
        return Ok((v, None));
    }
    // a signed manifest's body already decoded canonically for its signing input (container::signing_input)
    let m = crate::wire::Manifest::decode(c.body.as_slice())
        .map_err(|_| ObjectRefused::Object(Refused::Container(ContainerError::BodyMismatch)))?;
    // SEAM-24 INV-BAK-07: a per-attempt key names its checkpoint, and the signed body must name the same one
    if ck.is_some_and(|ck| m.checkpoint_id.as_slice() != ck.as_bytes().as_slice()) {
        return Err(ObjectRefused::CheckpointMismatch);
    }
    Ok((v, Some(m)))
}

/// Verifies the seal read under `key` (`ckpt/<seq:016x>.seal`, [`seal_key`]) and adds it to `report`: the stored seal
/// is the `NXBK` kind-8 container the storage kernel wrote after acceptance (S4.18 T2-1d-3a; SEAM-24 §3.10.1: every
/// repository object is a container), whose body is the `CheckpointAcceptance` and whose trailer is signed by the trust
/// anchor over [`crate::manifest::seal_signing_input`] of it ([`verify_object`]: its signer digest the anchor's, never a
/// key the seal carries). The container must be kind 8 at the key's sequence, and its acceptance must name a
/// checkpoint and a 32-byte manifest digest. Returns what it sealed, whose manifest ([`manifest_key`]) the reader
/// verifies next with [`verify_sealed_manifest`]; `None` when refused.
pub fn verify_seal(
    report: &mut RepositoryReport,
    key: &str,
    bytes: &[u8],
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Option<Sealed> {
    report.objects = report.objects.saturating_add(1);
    match seal(key, bytes, anchor, crypto) {
        Ok(sealed) => {
            report.verified = report.verified.saturating_add(1);
            report.signed = report.signed.saturating_add(1);
            Some(sealed)
        }
        Err(r) => {
            report.refused.push((key.to_owned(), r));
            None
        }
    }
}

/// The checks of [`verify_seal`] as a result: what the seal under `key` accepted, or why it was refused.
pub(crate) fn seal(
    key: &str,
    bytes: &[u8],
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Sealed, ObjectRefused> {
    match key_kind(key) {
        Some((ObjectKind::Seal, Some(seq), None)) => sealed_checkpoint(bytes, seq, anchor, crypto),
        Some(_) => Err(ObjectRefused::KindMismatch),
        None => Err(ObjectRefused::UnknownKey),
    }
}

/// What the seal `bytes` at sequence `seq` accepted, once its container verified under `anchor` ([`verify_seal`]).
fn sealed_checkpoint(
    bytes: &[u8],
    seq: u64,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Sealed, ObjectRefused> {
    use prost::Message as _;
    // SEAM-24 INV-BAK-24: only the operator-supplied anchor is trusted, over the seal's domain-tagged input
    let (v, c) = match verify_container(bytes, anchor, crypto) {
        Ok(vc) => vc,
        // a body that is not one canonical acceptance (of the header's sequence) is no seal
        Err(Refused::Container(ContainerError::BodyMismatch)) => {
            return Err(ObjectRefused::SealInvalid);
        }
        Err(r) => return Err(ObjectRefused::Object(r)),
    };
    if v.kind != ObjectKind::Seal {
        return Err(ObjectRefused::KindMismatch);
    }
    if v.checkpoint_seq != seq {
        return Err(ObjectRefused::SeqMismatch);
    }
    let a = crate::wire::Acceptance::decode(c.body.as_slice())
        .map_err(|_| ObjectRefused::SealInvalid)?;
    let ck = <[u8; 16]>::try_from(a.checkpoint_id.as_slice())
        .ok()
        .and_then(|b| CheckpointId::from_bytes(b).ok())
        .ok_or(ObjectRefused::SealInvalid)?;
    let manifest_digest = <[u8; 32]>::try_from(a.manifest_digest.as_slice())
        .map_err(|_| ObjectRefused::SealInvalid)?;
    Ok(Sealed {
        checkpoint: ck,
        manifest_digest,
    })
}

/// (S4.18 T4-3f-2a) The checks of [`verify_repository_object`] for a part a restore reads under `key`: a container of
/// `kind` (the kind the key holds), at the key's sequence when it names one, of `scope`, with explicit-none encryption.
/// Returns its body.
pub(crate) fn plain_part_body(
    key: &str,
    kind: ObjectKind,
    bytes: &[u8],
    scope: &RepositoryScope,
    anchor: &TrustAnchor,
    crypto: &dyn TrailerCrypto,
) -> Result<Vec<u8>, ObjectRefused> {
    let (v, c) = verify_container(bytes, anchor, crypto).map_err(ObjectRefused::Object)?;
    let (key_kind, seq, _) = key_kind(key).ok_or(ObjectRefused::UnknownKey)?;
    if key_kind != kind || v.kind != kind {
        return Err(ObjectRefused::KindMismatch);
    }
    if seq.is_some_and(|s| s != v.checkpoint_seq) {
        return Err(ObjectRefused::SeqMismatch);
    }
    // SEAM-24 INV-BAK-07: one namespace per repository; a part of another scope is never read into a restore
    if v.tenant != scope.tenant || v.namespace != scope.namespace || v.subject != scope.repository {
        return Err(ObjectRefused::ForeignScope);
    }
    // SEAM-24 INV-BAK-09: a part without explicit-none encryption is never read as plaintext
    if v.encryption_code != container::ENCRYPTION_NONE {
        return Err(ObjectRefused::Object(Refused::Container(
            ContainerError::UnknownEncryption(v.encryption_code),
        )));
    }
    Ok(c.body)
}

#[cfg(test)]
#[path = "verify_tests.rs"]
mod tests;
