//! The authority restore from a `KmsBackupBundle v1` (S4.14 / WP-D3-14 task 7 slice 3; SEAM-22 §3.21 R3, INV-KMS-12,
//! INV-KMS-13, INV-KMS-32, INV-KMS-41): a verified bundle and k officer shares rebuild a member's state directory on a
//! fresh state, at the next authority epoch, under a new member ID. `nv-stx-kms backup restore` is the caller.
//!
//! [`restore_bundle`] runs in this order and stops at the first refusal; nothing is written before step 6:
//!
//! 1. the bundle verifies under the operator's pinned AuSK public key ([`verify_bundle`]), and its release floor admits
//!    this binary (INV-KMS-29);
//! 2. the target holds no state: neither `<state>/state` nor `<state>/unseal/manifest.v1` exists
//!    ([`RestoreRefusalKind::ExistingState`]; a restore never takes over or replaces a member);
//! 3. the shares rebuild ARR, which must match the escrow manifest's commitment (`rebuild_arr`, export's check), and
//!    every SEK escrow and the canary open under it;
//! 4. the infrastructure section opens under ARR and agrees with the header, the manifest and the pinned AuSK; every
//!    namespace section opens and is read; each namespace's NSK escrow (family 0x15, S4.14 CP-022) is opened under ARR
//!    and escrowed again for the next epoch (`reescrow_roots`), so the restored member's unseal opens its NRKs;
//! 5. in memory: a fresh member ID (not in the bundle's member history), a fresh AuSK, and the unseal manifest of the
//!    next epoch (the current SEK and a fresh canary escrowed under ARR with the new epoch's contexts, the new ARR commitment,
//!    the same officers, threshold, recovery generation and floor), signed by the new AuSK;
//! 6. the store is created by [`Store::genesis`] under `<state>/state`: the `AuthorityRecord` at epoch + 1, the AuSK
//!    sealed under the SEK, the revocation floor `revocation_seq + 2^32` (SEAM-22 §3.11 "Restore jump") and, for a
//!    layout-2 bundle, each namespace's records ([`Store::restore_records`], one entry per namespace); every entry is
//!    stamped `term = (epoch + 1) << 40 | 1` under the new member;
//! 7. the manifest is published at `<state>/unseal/manifest.v1` (a temporary file, fsynced, hard-linked, never
//!    replacing a file, the directory fsynced).
//!
//! **Layout 2** (`backup-bundle.v1.md` §4.3, S4.14 slice 4; what `backup export` writes) carries the store's
//! `AuthorityRecord` and every namespace record (domain, policies, lineages, versions with their states and wrapped
//! material, bucket profiles, assignments): the authority keeps its trust domain, custody and admitted transport, and
//! every version is restored, none lost. **Layout 1** (the feasibility tool) carries no version material and none of
//! the domain fields, so its restore rebuilds the authority, never a namespace: every version of every namespace
//! section is returned in [`Restored::lost_versions`] (R3: "uncovered versions reported, never silently dropped"), and
//! the fields it lacks take the colocated development values the feasibility genesis writes. In both, the AuSK private
//! key is never in a bundle (§5): the restored AuSK is new, and its public key is returned for the operator to pin.
//!
//! ARR, the SEK and the AuSK private key live only in [`SecretArena`] slots; no refusal, `Debug` output or log line
//! carries a secret byte.

use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use aws_lc_rs::rand::SecureRandom;
use nv_stx_kms_proto::lease_types::AuthorityStamp;
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_locks::QualifiedNow;
use nv_stx_types::generation::RecoveryGeneration;
use nv_stx_types::id::{KeyAuthorityId, KmsApprovalId, KmsMemberId};
use nv_stx_types::profile::ProfileRef;

use super::export::{ExportRefusal, ExportRefusalKind, open_seks, rebuild_arr, with_key};
use super::layout::{InfraLayoutV1, NamespaceLayoutV1, RecordBytes};
use super::{
    SECTION_ESCROW, SECTION_INFRA, SECTION_NAMESPACE, open_section, section_body, verify_bundle,
};
use crate::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, KEY_LEN, commitment,
    kwp_ctx_v1_unwrap_into, kwp_ctx_v1_wrap, verify_commitment,
};
use crate::policy::AuditIndex;
use crate::seal::manifest::{
    EscrowRecord, EscrowScope, PinnedKey, RecordSignature, ReleaseFloor, SecretKind,
    UnsealManifest, WRAPPED_LEN,
};
use crate::secret_memory::{SecretArena, SecretSlot};
use crate::state::ausk::{AUSK_SLOT_LEN, AuskSigner, AuthoritySigner};
use crate::state::codec::Record as _;
use crate::state::families::{Family, authority_key};
use crate::state::records::{AuthorityRecord, NamespaceRootsRecord, OfficerPolicy, TrustDomain};
use crate::state::store::{EntryContext, OpenOptions, SekSource, Store, StoreError};
use nv_stx_types::id::{NamespaceId, TenantId};
use nv_stx_types::scope::NamespaceScope;

/// The `RevocationSeq` jump of a restored authority (SEAM-22 §3.11: `RevocationSeq = backup_seq + 2^32`).
pub const REVOCATION_JUMP: u64 = 1 << 32;
/// The store's directory below the state directory (the layout `nv-stx-kms serve` opens).
pub const STATE_SUBDIR: &str = "state";
/// The unseal manifest below the state directory.
pub const MANIFEST_REL: &str = "unseal/manifest.v1";
/// The custody profile a layout-1 restore writes (the colocated development KMS, SEAM-22 §3.22).
pub const RESTORE_CUSTODY: &str = "kms-custody-colocated-dev";
/// The admitted transport profile a layout-1 restore writes.
pub const RESTORE_TRANSPORT: &str = "hybrid-kms";
/// The largest `AuthorityEpoch` an `AuthorityStamp` term carries (SEAM-22 §3.11: `authority_epoch < 2^24`).
const MAX_EPOCH: u32 = (1 << 24) - 1;
/// The DER prefix of a P-384 `SubjectPublicKeyInfo` before its 97-byte uncompressed point (RFC 5480: id-ecPublicKey,
/// secp384r1).
const P384_SPKI_PREFIX: [u8; 23] = [
    0x30, 0x76, 0x30, 0x10, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b,
    0x81, 0x04, 0x00, 0x22, 0x03, 0x62, 0x00,
];

/// Why a restore was refused: a stable class ([`RestoreRefusalKind::as_str`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RestoreRefusalKind {
    /// The bundle does not verify under the pinned AuSK, or its epoch cannot advance.
    Bundle,
    /// The bundle's release floor names another artifact or a higher `security_version` (INV-KMS-29).
    ReleaseFloor,
    /// A share is not `x u8 ‖ y[32]` with `x` in `1..=16`.
    MalformedShare,
    /// Two shares carry the same index.
    DuplicateShare,
    /// Fewer distinct shares than the manifest's threshold.
    TooFewShares,
    /// The shares do not rebuild the ARR the manifest commits to (a wrong officer's share, a corrupted one, another
    /// authority's).
    ArrMismatch,
    /// An SEK or canary escrow does not open under ARR.
    Escrow,
    /// A section does not open under ARR, does not decode, or disagrees with the header, the manifest or the pinned
    /// AuSK.
    Section,
    /// The state directory already holds a store or a manifest: a member exists there.
    ExistingState,
    /// The new store refused a write.
    StateRefused,
    /// The state directory or a share source could not be read or written (I/O).
    Unreadable,
    /// A local failure: no locked memory, the random source, the cipher or the signer.
    Internal,
}

impl RestoreRefusalKind {
    /// The kind as printed in `verdict=REFUSED reason=<kind>`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bundle => "bundle",
            Self::ReleaseFloor => "release-floor",
            Self::MalformedShare => "malformed-share",
            Self::DuplicateShare => "duplicate-share",
            Self::TooFewShares => "too-few-shares",
            Self::ArrMismatch => "arr-mismatch",
            Self::Escrow => "escrow",
            Self::Section => "section",
            Self::ExistingState => "existing-state",
            Self::StateRefused => "state-refused",
            Self::Unreadable => "unreadable",
            Self::Internal => "internal",
        }
    }
}

impl fmt::Display for RestoreRefusalKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// A refused restore: its kind and a detail. Neither carries a share, ARR, SEK or AuSK byte.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreRefusal {
    kind: RestoreRefusalKind,
    detail: String,
}

impl RestoreRefusal {
    /// A refusal of `kind`.
    #[must_use]
    pub fn new(kind: RestoreRefusalKind, detail: impl Into<String>) -> Self {
        RestoreRefusal {
            kind,
            detail: detail.into(),
        }
    }

    /// Its kind.
    #[must_use]
    pub fn kind(&self) -> RestoreRefusalKind {
        self.kind
    }

    /// Its detail.
    #[must_use]
    pub fn detail(&self) -> &str {
        &self.detail
    }
}

impl fmt::Display for RestoreRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.kind, self.detail)
    }
}

impl std::error::Error for RestoreRefusal {}

impl From<ExportRefusal> for RestoreRefusal {
    fn from(e: ExportRefusal) -> Self {
        use RestoreRefusalKind as R;
        let kind = match e.kind() {
            ExportRefusalKind::MalformedShare => R::MalformedShare,
            ExportRefusalKind::DuplicateShare => R::DuplicateShare,
            ExportRefusalKind::TooFewShares => R::TooFewShares,
            ExportRefusalKind::ArrMismatch => R::ArrMismatch,
            ExportRefusalKind::Escrow => R::Escrow,
            ExportRefusalKind::Unreadable => R::Unreadable,
            _ => R::Internal,
        };
        RestoreRefusal::new(kind, e.detail())
    }
}

fn refuse(kind: RestoreRefusalKind, detail: impl Into<String>) -> RestoreRefusal {
    RestoreRefusal::new(kind, detail)
}

fn internal(what: &str) -> RestoreRefusal {
    refuse(RestoreRefusalKind::Internal, what)
}

fn store_refusal(what: &str, e: &StoreError) -> RestoreRefusal {
    match e {
        StoreError::Io(_) => refuse(RestoreRefusalKind::Unreadable, format!("{what}: {e}")),
        StoreError::AlreadyExists(_) => {
            refuse(RestoreRefusalKind::ExistingState, format!("{what}: {e}"))
        }
        _ => refuse(RestoreRefusalKind::StateRefused, format!("{what}: {e}")),
    }
}

/// What [`restore_bundle`] reads besides the shares.
#[derive(Debug, Clone, Copy)]
pub struct RestoreRequest<'a> {
    /// The `KmsBackupBundle v1` bytes.
    pub bundle: &'a [u8],
    /// The operator's pinned AuSK public key (97-byte SEC1 P-384 point) the bundle verifies under.
    pub ausk_public: &'a [u8],
    /// The member's state directory (`serve`'s): the store goes to `<state>/state`, the manifest to
    /// `<state>/unseal/manifest.v1`. It must exist and hold neither.
    pub state_dir: &'a Path,
    /// This binary's SEAM-19 release: the bundle's floor must admit it, and the restored store opens at it.
    pub software: &'a ReleaseFloor,
    /// The time of the restore's entries; used only to expire, never to extend.
    pub now: QualifiedNow,
}

/// One key version a layout-1 bundle names and the restore could not bring back (no material in layout 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LostVersion {
    /// `TenantId`.
    pub tenant_id: Id16,
    /// `NamespaceId`.
    pub namespace_id: Id16,
    /// `KeyId`.
    pub key_id: Id16,
    /// The version.
    pub version: u64,
    /// Its `KeyVersionState` code at export.
    pub state: u16,
}

/// A restored authority (no secret).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Restored {
    /// `KeyAuthorityId` (the bundle's).
    pub authority_id: Id16,
    /// The restored `AuthorityEpoch`: the bundle's plus one.
    pub epoch: u32,
    /// The new `KmsMemberId`.
    pub member_id: Id16,
    /// The new AuSK's `key_id`.
    pub ausk_key_id: Id16,
    /// The new AuSK's public key (97-byte SEC1 point): what `serve` and the next `backup verify` pin.
    pub ausk_public: Vec<u8>,
    /// The revocation floor: every later `RevocationSeq` is above it.
    pub revocation_floor: u64,
    /// The bundle's namespace sections.
    pub namespaces: usize,
    /// Every version the bundle names, none restored (layout 1).
    pub lost_versions: Vec<LostVersion>,
    /// Indexes of submitted shares that took part in no subset matching the commitment (more than k were given).
    pub rejected_shares: Vec<u8>,
}

/// A P-384 `SubjectPublicKeyInfo` (DER) of a 97-byte uncompressed SEC1 point (the `AuthorityRecord`'s `ausk_public`
/// form).
#[must_use]
pub fn p384_spki(sec1: &[u8]) -> Vec<u8> {
    let mut der = Vec::with_capacity(P384_SPKI_PREFIX.len() + sec1.len());
    der.extend_from_slice(&P384_SPKI_PREFIX);
    der.extend_from_slice(sec1);
    der
}

fn fresh_id(rng: &dyn SecureRandom) -> Result<Id16, RestoreRefusal> {
    let mut id = Id16::ZERO;
    while id == Id16::ZERO {
        rng.fill(&mut id.0)
            .map_err(|_| internal("system random failed"))?;
    }
    Ok(id)
}

/// Whether `p` exists (a symlink counts: it is never followed or replaced).
fn exists(p: &Path) -> bool {
    fs::symlink_metadata(p).is_ok()
}

/// The new epoch's escrow of `secret` under ARR.
fn escrow(
    arr: &SecretSlot,
    ctx: &EscrowContext,
    kind: SecretKind,
    generation: Option<core::num::NonZeroU32>,
    secret: &[u8],
) -> Result<EscrowRecord, RestoreRefusal> {
    // SEAM-22 INV-KMS-41: ARR wraps only escrow material, at an authority restore (R3)
    let wrapped: [u8; WRAPPED_LEN] = with_key(arr, |a| {
        kwp_ctx_v1_wrap(a, ctx, secret)
            .map_err(|_| ExportRefusal::new(ExportRefusalKind::Internal, "escrow wrap failed"))
    })?
    .try_into()
    .map_err(|_| internal("wrapped length is not 40"))?;
    Ok(EscrowRecord {
        scope: EscrowScope::Authority,
        secret_kind: kind,
        recovery_generation: ctx.recovery_generation,
        secret_generation: generation,
        wrapped,
        commitment: commitment(secret, ctx),
    })
}

/// Re-wraps each namespace's NSK escrow (family 0x15, S4.14 CP-022) for the restored `epoch`: the bundle's escrow
/// binds the bundle's epoch, and the restored member unseals at the next one. The NSK is opened under ARR with the old
/// context straight into a locked slot of `arena`, checked against its commitment, escrowed again under the new
/// context and wiped. The NRK's seal under the NSK binds no epoch and is carried unchanged.
///
/// # Errors
/// [`RestoreRefusalKind::Section`] for a roots record that does not decode, names another recovery generation or whose
/// escrow does not open under ARR (nothing is written); `Internal` for the arena.
fn reescrow_roots(
    arr: &SecretSlot,
    arena: &SecretArena,
    m: &UnsealManifest,
    epoch: u32,
    records: &mut [RecordBytes],
) -> Result<(), RestoreRefusal> {
    use RestoreRefusalKind::Section;
    for r in records
        .iter_mut()
        .filter(|r| r.family == Family::NamespaceEscrow.code())
    {
        let mut rec = NamespaceRootsRecord::from_record_bytes(&r.value)
            .map_err(|e| refuse(Section, format!("namespace roots: {e}")))?;
        if rec.nsk.recovery_generation != m.recovery_generation {
            return Err(refuse(
                Section,
                "namespace roots of another recovery generation",
            ));
        }
        let old = rec
            .nsk
            .escrow_context(m.authority_id, m.epoch)
            .map_err(|_| refuse(Section, "namespace roots escrow"))?;
        let new = EscrowContext {
            authority_epoch: epoch,
            ..old
        };
        let mut nsk = arena
            .alloc()
            .map_err(|e| internal(&format!("NSK slot: {e}")))?;
        // SEAM-22 INV-KMS-41: ARR opens and wraps only escrow material, at an authority restore (R3)
        let n = with_key(arr, |a| {
            Ok(nsk
                .fill(|out| kwp_ctx_v1_unwrap_into(a, &old, &rec.nsk.wrapped, out).ok())
                .flatten())
        })?;
        let opened = n == Some(KEY_LEN)
            && nsk
                .expose(|k| verify_commitment(k, &old, &rec.nsk.commitment))
                .unwrap_or(false);
        if !opened {
            return Err(refuse(
                Section,
                "a namespace's NSK escrow does not open under ARR",
            ));
        }
        let again = nsk
            .expose(|k| escrow(arr, &new, SecretKind::Nsk, None, k))
            .ok_or_else(|| internal("NSK slot unavailable"))??;
        drop(nsk);
        rec.nsk = EscrowRecord {
            scope: rec.nsk.scope,
            ..again
        };
        r.value = zeroize::Zeroizing::new(
            rec.to_record_bytes()
                .map_err(|e| internal(&format!("namespace roots: {e}")))?,
        );
    }
    Ok(())
}

/// Publishes `bytes` at `path` (0600) without replacing a file: a temporary in the same directory, fsynced,
/// hard-linked, removed, the directory fsynced.
fn publish(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp: PathBuf = dir.join(format!(".manifest.v1.restore-{}.tmp", std::process::id()));
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    let written = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let linked = written.and_then(|()| fs::hard_link(&tmp, path));
    let removed = fs::remove_file(&tmp);
    linked?;
    removed?;
    fs::File::open(dir)?.sync_all()
}

/// Restores the authority of `req.bundle` into `req.state_dir` with `shares` (module docs, steps 1-7).
///
/// # Errors
/// The first refusal, with its [`RestoreRefusalKind`]. Before step 6 nothing is written; a failure after it leaves a
/// store without a manifest, which `serve` refuses and a rerun refuses to reuse ([`RestoreRefusalKind::ExistingState`]).
#[allow(clippy::too_many_lines)]
pub fn restore_bundle(
    req: &RestoreRequest<'_>,
    shares: &[SecretSlot],
    rng: &dyn SecureRandom,
) -> Result<Restored, RestoreRefusal> {
    use RestoreRefusalKind::{Bundle, ExistingState, ReleaseFloor as Floor, Section};
    // SEAM-22 INV-KMS-12: the bundle is trusted only under the operator's pinned AuSK; no live KMS, S3, TiKV or console
    let v = verify_bundle(req.bundle, req.ausk_public)
        .map_err(|e| refuse(Bundle, format!("bundle refused: {e}")))?;
    let (h, m) = (&v.header, &v.manifest);
    // SEAM-22 INV-KMS-29: a restore never admits software older than the bundle's floor
    if h.min_software.artifact_name != req.software.artifact_name
        || h.min_software.security_version > req.software.security_version
    {
        return Err(refuse(
            Floor,
            format!(
                "release floor {}@{} does not admit {}@{}",
                h.min_software.artifact_name,
                h.min_software.security_version,
                req.software.artifact_name,
                req.software.security_version
            ),
        ));
    }
    let epoch = m
        .epoch
        .checked_add(1)
        .filter(|e| *e <= MAX_EPOCH)
        .ok_or_else(|| refuse(Bundle, "the authority epoch cannot advance"))?;
    let authority = KeyAuthorityId::from_bytes(m.authority_id.0)
        .map_err(|_| refuse(Bundle, "the authority ID is not a KeyAuthorityId"))?;
    let store_dir = req.state_dir.join(STATE_SUBDIR);
    let manifest_path = req.state_dir.join(MANIFEST_REL);
    if !fs::metadata(req.state_dir).is_ok_and(|md| md.is_dir()) {
        return Err(refuse(
            RestoreRefusalKind::Unreadable,
            format!("{} is not a directory", req.state_dir.display()),
        ));
    }
    // SEAM-22 INV-KMS-06: a restore never takes over a member's state or replaces its manifest
    if exists(&store_dir) || exists(&manifest_path) {
        return Err(refuse(
            ExistingState,
            "the state directory already holds a store or an unseal manifest",
        ));
    }

    let page = rustix::param::page_size();
    let keys_arena =
        SecretArena::new(page, KEY_LEN).map_err(|e| internal(&format!("key arena: {e}")))?;
    // SEAM-22 INV-KMS-14: ARR only from k distinct officer shares, checked against the manifest's commitment first
    let (arr, rejected_shares) = rebuild_arr(m, shares, &keys_arena)?;
    let sek = open_seks(&arr, m)?;
    if sek.newest.0 != h.sek_generation {
        return Err(refuse(
            Bundle,
            "the bundle's SEK generation is not the manifest's newest escrow",
        ));
    }

    let mut infra: Option<InfraLayoutV1> = None;
    let mut lost_versions = Vec::new();
    let mut restored_ns: Vec<(NamespaceScope, Vec<RecordBytes>)> = Vec::new();
    let mut namespaces = 0usize;
    for e in &h.sections {
        if e.kind == SECTION_ESCROW {
            continue;
        }
        let body = section_body(req.bundle, e).map_err(|x| refuse(Section, x.to_string()))?;
        let ctx = h.section_context(e);
        // SEAM-22 INV-KMS-41: ARR opens a section key only for a restore
        let plain = with_key(&arr, |a| {
            open_section(a, &ctx, body)
                .map_err(|x| ExportRefusal::new(ExportRefusalKind::Internal, x.to_string()))
        })
        .map_err(|x| refuse(Section, x.detail().to_owned()))?;
        match e.kind {
            SECTION_INFRA if infra.is_none() => {
                infra = Some(
                    InfraLayoutV1::decode(&plain).map_err(|x| refuse(Section, x.to_string()))?,
                );
            }
            SECTION_NAMESPACE => {
                let ns = NamespaceLayoutV1::decode(&plain)
                    .map_err(|x| refuse(Section, x.to_string()))?;
                // the plaintext names the namespace its table entry (and so its section context) names
                if ns.tenant_id != e.tenant || ns.namespace_id != e.namespace {
                    return Err(refuse(
                        Section,
                        "a namespace section names another namespace",
                    ));
                }
                namespaces = namespaces.saturating_add(1);
                // layout 2: the records are restored, so no version of this namespace is lost
                if !ns.records.is_empty() {
                    let scope = NamespaceScope {
                        tenant: TenantId::from_bytes(ns.tenant_id.0)
                            .map_err(|_| refuse(Section, "tenant ID"))?,
                        namespace: NamespaceId::from_bytes(ns.namespace_id.0)
                            .map_err(|_| refuse(Section, "namespace ID"))?,
                    };
                    restored_ns.push((scope, ns.records));
                    continue;
                }
                for l in &ns.lineages {
                    for (version, state) in &l.versions {
                        lost_versions.push(LostVersion {
                            tenant_id: ns.tenant_id,
                            namespace_id: ns.namespace_id,
                            key_id: l.key_id,
                            version: *version,
                            state: *state,
                        });
                    }
                }
            }
            _ => return Err(refuse(Section, "an unexpected or repeated section kind")),
        }
    }
    // S4.14 CP-022: every NSK escrow moves to the restored epoch's context while ARR is alive
    for (_, records) in &mut restored_ns {
        reescrow_roots(&arr, &keys_arena, m, epoch, records)?;
    }
    let infra = infra.ok_or_else(|| refuse(Section, "the bundle has no infrastructure section"))?;
    if infra.authority_id != m.authority_id
        || infra.epoch != m.epoch
        || infra.recovery_generation != m.recovery_generation
        || infra.sek_generation != h.sek_generation
        || infra.threshold != m.threshold
        || infra.share_count != m.share_count
        || infra.officers != m.officers
        || infra.ausk_key_id != v.signer_key_id
        || infra.ausk_public != req.ausk_public
    {
        return Err(refuse(
            Section,
            "the infrastructure section disagrees with the header, the manifest or the pinned AuSK",
        ));
    }
    // layout 2: the authority's own record, which must agree with the manifest; its trust domain, custody and admitted
    // transport are restored (layout 1 has none: the colocated development values below)
    let source_authority = match infra.records.as_slice() {
        [] => None,
        [r] if r.family == Family::Authority.code() && r.key == authority_key() => {
            let a = AuthorityRecord::from_record_bytes(&r.value)
                .map_err(|_| refuse(Section, "the authority record does not decode"))?;
            if a.authority_id.as_bytes() != &m.authority_id.0
                || a.epoch != m.epoch
                || a.sek_generation != h.sek_generation
                || a.officers.threshold != m.threshold
                || a.officers.share_count != m.share_count
                || a.officers.recovery_generation.get() != m.recovery_generation
            {
                return Err(refuse(
                    Section,
                    "the authority record disagrees with the manifest",
                ));
            }
            Some(a)
        }
        _ => {
            return Err(refuse(
                Section,
                "layout 2's infrastructure records are not one authority record",
            ));
        }
    };
    let revocation_floor = infra
        .revocation_seq
        .checked_add(REVOCATION_JUMP)
        .ok_or_else(|| refuse(Section, "the revocation floor cannot jump"))?;

    // SEAM-22 INV-KMS-24: a restored member is a new KmsMemberId, never one of the bundle's history
    let member_id = loop {
        let id = fresh_id(rng)?;
        if !infra.members.iter().any(|(mbr, _)| *mbr == id) {
            break id;
        }
    };
    let member = KmsMemberId::from_bytes(member_id.0).map_err(|_| internal("member ID"))?;
    let ausk_key_id = fresh_id(rng)?;
    let ausk_arena = SecretArena::new(page.max(AUSK_SLOT_LEN), AUSK_SLOT_LEN)
        .map_err(|e| internal(&format!("AuSK arena: {e}")))?;
    let signer = Arc::new(
        AuskSigner::generate(&ausk_arena, ausk_key_id).map_err(|_| internal("AuSK generation"))?,
    );
    let ausk_public = signer.public_key().to_vec();

    // The unseal manifest of the restored epoch: the escrow and ARR contexts bind the epoch, so each is rebuilt.
    let ctx = |secret| EscrowContext {
        authority_id: m.authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation: m.recovery_generation,
    };
    let generation = core::num::NonZeroU32::new(sek.newest.0)
        .ok_or_else(|| refuse(Bundle, "SEK generation 0"))?;
    let sek_ctx = ctx(EscrowSecret::Sek { generation });
    let mut sek_escrow = Err(internal("SEK slot unavailable"));
    if !sek.with_current(&mut |_, k| {
        sek_escrow = escrow(&arr, &sek_ctx, SecretKind::Sek, Some(generation), k);
    }) {
        return Err(internal("SEK slot unavailable"));
    }
    let sek_escrow = sek_escrow?;
    let mut canary = keys_arena
        .alloc()
        .map_err(|e| internal(&format!("canary slot: {e}")))?;
    canary
        .fill(|b| rng.fill(b))
        .ok_or_else(|| internal("canary slot unavailable"))?
        .map_err(|_| internal("system random failed"))?;
    let canary_ctx = ctx(EscrowSecret::Canary);
    let canary_escrow = canary
        .expose(|c| escrow(&arr, &canary_ctx, SecretKind::Canary, None, c))
        .ok_or_else(|| internal("canary slot unavailable"))??;
    drop(canary);
    let arr_ctx = ArrCommitContext {
        authority_id: m.authority_id,
        authority_epoch: epoch,
        recovery_generation: m.recovery_generation,
    };
    let arr_commitment = with_key(&arr, |a| Ok(commitment(a, &arr_ctx)))?;
    drop(arr);
    let mut manifest = UnsealManifest {
        authority_id: m.authority_id,
        epoch,
        recovery_generation: m.recovery_generation,
        threshold: m.threshold,
        share_count: m.share_count,
        officers: m.officers.clone(),
        arr_commitment,
        sek_escrows: vec![sek_escrow],
        canary_escrow,
        min_software: h.min_software.clone(),
        store_format: m.store_format,
        signatures: Vec::new(),
    };
    let input = manifest
        .signing_input()
        .map_err(|e| internal(&format!("manifest encoding: {e}")))?;
    manifest.signatures.push(RecordSignature {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk_key_id,
        signature: signer
            .sign_ecdsa_p384(&input)
            .map_err(|_| internal("manifest signing"))?,
    });
    let manifest_bytes = manifest
        .to_cbe_bytes()
        .map_err(|e| internal(&format!("manifest encoding: {e}")))?;

    // Step 6: the store, created by genesis alone.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&store_dir)
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::AlreadyExists => {
                refuse(ExistingState, "the state directory already holds a store")
            }
            _ => refuse(
                RestoreRefusalKind::Unreadable,
                format!("{}: {e}", store_dir.display()),
            ),
        })?;
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: ausk_key_id,
        public_key: &ausk_public,
    }];
    let sek: Arc<dyn SekSource> = Arc::new(sek);
    let opts = OpenOptions::new(authority, req.software.clone());
    let store = Store::genesis(&store_dir, &opts, &pinned, sek, signer.clone())
        .map_err(|e| store_refusal("store genesis", &e))?;
    // SEAM-22 INV-KMS-32: the restored epoch's stamps dominate every stamp of the lost authority
    let term = (u64::from(epoch) << 40) | 1;
    let entry = |index: u64| EntryContext {
        stamp: AuthorityStamp::new(term, index, member),
        audit: AuditIndex(index),
        now: req.now,
    };
    let profile = |id: &str| -> Result<ProfileRef, RestoreRefusal> {
        Ok(ProfileRef {
            id: id.parse().map_err(|_| internal("profile"))?,
            version: 1,
        })
    };
    let (trust_domain, custody, admitted_transport) = match source_authority {
        Some(a) => (a.trust_domain, a.custody, a.admitted_transport),
        None => {
            let mut trust = [0u8; 8];
            rng.fill(&mut trust)
                .map_err(|_| internal("system random failed"))?;
            let td: String = std::iter::once("dev-".to_owned())
                .chain(trust.iter().map(|b| format!("{b:02x}")))
                .collect();
            (
                TrustDomain::new(&td).map_err(|_| internal("trust domain"))?,
                profile(RESTORE_CUSTODY)?,
                [profile(RESTORE_TRANSPORT)?]
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
            )
        }
    };
    let recovery_generation = RecoveryGeneration::new(m.recovery_generation)
        .ok_or_else(|| refuse(Bundle, "recovery generation 0"))?;
    store
        .init_authority(
            &entry(1),
            &AuthorityRecord {
                authority_id: authority,
                epoch,
                trust_domain,
                custody,
                admitted_transport,
                officers: OfficerPolicy {
                    share_count: m.share_count,
                    threshold: m.threshold,
                    recovery_generation,
                },
                sek_generation: generation.get(),
                min_software: req.software.clone(),
                ausk_public: vec![p384_spki(&ausk_public)],
                genesis_approval: KmsApprovalId::from_bytes(fresh_id(rng)?.0)
                    .map_err(|_| internal("approval ID"))?,
            },
        )
        .map_err(|e| store_refusal("authority", &e))?;
    // SEAM-22 INV-KMS-03: the new AuSK's private key is stored only sealed under the SEK
    store
        .put_ausk(&entry(2), &signer)
        .map_err(|e| store_refusal("AuSK", &e))?;
    store
        .init_revocation_floor(&entry(3), revocation_floor)
        .map_err(|e| store_refusal("revocation floor", &e))?;
    // layout 2: each namespace's records, re-sealed under the SEK, one entry per namespace
    let mut index = 3u64;
    for (scope, records) in &restored_ns {
        index = index.saturating_add(1);
        store
            .restore_records(&entry(index), scope, records)
            .map_err(|e| store_refusal("namespace records", &e))?;
    }
    drop(store);

    // Step 7: the manifest, last, so a restore cut short leaves no openable member.
    let unseal = manifest_path
        .parent()
        .ok_or_else(|| internal("manifest path"))?;
    if !exists(unseal) {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(unseal)
            .map_err(|e| {
                refuse(
                    RestoreRefusalKind::Unreadable,
                    format!("{}: {e}", unseal.display()),
                )
            })?;
    }
    publish(&manifest_path, &manifest_bytes).map_err(|e| match e.kind() {
        std::io::ErrorKind::AlreadyExists => refuse(ExistingState, "an unseal manifest appeared"),
        _ => refuse(
            RestoreRefusalKind::Unreadable,
            format!("{}: {e}", manifest_path.display()),
        ),
    })?;
    Ok(Restored {
        authority_id: m.authority_id,
        epoch,
        member_id,
        ausk_key_id,
        ausk_public,
        revocation_floor,
        namespaces,
        lost_versions,
        rejected_shares,
    })
}

#[cfg(test)]
mod tests;
