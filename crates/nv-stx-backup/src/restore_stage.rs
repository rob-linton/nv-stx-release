//! SEAM-24 §3.14.2-§3.14.3 (S4.18 T4-3a): the pure rules of restore staging into MD domain `0x31`.
//!
//! - [`check_batch`] judges one staging batch: the SnapshotPart rows (§3.10.3 kind 4 frames, [`crate::snapshot`]) a
//!   staging writer copies verbatim under `0x31 ‖ tenant ‖ namespace ‖ restore_id`. A family §3.7.4 excludes or holds,
//!   a `0xB0` kind it does not carry, a sealed value and (ruling Q10) a staged `0x40`/`0x41` row its [`AclParse`]
//!   refuses (every one, without a parse: [`check_batch`]; S4.18 T4-3f's [`check_batch_with`] takes CP-019's CP-018
//!   parse) are `BAK_SCHEMA_UNSUPPORTED`; a value owned by another tenant or namespace is `BAK_SCOPE_MISMATCH`; an empty batch, one
//!   over [`MAX_BATCH_ROWS`] or [`MAX_BATCH_BYTES`], rows not strictly ascending and a value that is not an MD value of
//!   its frame's family are `BAK_REPOSITORY_INTEGRITY`. (S4.18 T4-3f) A row under an ObjectGroup `0xE7` key (every
//!   ObjectVersion, order, writer-lock and release row on main) is judged by the family it groups, which SEAM-03's key
//!   validation reads from its tuple (a group tuple it refuses is `BAK_REPOSITORY_INTEGRITY`); its value names that
//!   family.
//! - [`batch_digest`] is the batch's content digest (no generation in it, so a resume at `g + 1` re-sends the same
//!   batch under the same digest); [`next_chain`] folds it into the restore's stage chain.
//! - [`StageCursor`] is the restore record's staging progress (fields 25-28): [`StageCursor::admit`] makes a batch
//!   idempotent per (restore, generation, batch index) and the cursor survives a start's `g → g + 1` (ruling Q4).
//! - [`CompleteReport`] is what a staging writer claims at `Staging → Staged`; it must equal the cursor.
//!
//! No I/O. SHA-256 is the workspace provider's (aws-lc-rs, already this crate's edge for the export codec).

use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, KeyBuf};
use nv_stx_types::id::{NamespaceId, TenantId};

use crate::families::{self, Coverage};
use crate::snapshot::Row;

/// The most rows one batch stages: with the restore record, one transaction's 256 mutations (SEAM-03 INV-MD-08).
pub const MAX_BATCH_ROWS: usize = 255;
/// The most frame bytes (tuple and value) one batch stages: the storage snapshot page's row-byte bound.
pub const MAX_BATCH_BYTES: usize = 192 * 1024;
/// The domain tag of [`batch_digest`].
pub const BATCH_DIGEST_TAG: &[u8] = b"nv-stx restore-stage-batch v1";
/// The domain tag of [`next_chain`].
pub const CHAIN_TAG: &[u8] = b"nv-stx restore-stage-chain v1";
/// The stage chain before the first batch.
pub const CHAIN_ZERO: [u8; 32] = [0; 32];

/// SEAM-02/SEAM-03 Namespace domain class byte, the only domain a staged value's MD header may name (ruling Q1 (a)).
const DOMAIN_NAMESPACE: u8 = 0x30;
/// §3.5 `value_protection` explicit none.
const PROTECTION_NONE: u8 = 0x01;
/// §3.5 `value_protection` sealed.
const PROTECTION_SEALED: u8 = 0x02;
/// The §3.5 fixed bytes a staged value must carry before its ownership stamp ends (magic .. `owner_namespace`).
const OWNER_END: usize = 44;
/// FolderSecurity `0x40` and SecurityDescriptor `0x41`: staged only once an [`AclParse`] passes them (ruling Q10).
pub const ACL_FAMILIES: [u8; 2] = [0x40, 0x41];

/// (S4.18 T4-3f, ruling Q10) The CP-018 parse a staged ACL row passes before it is staged and again when it is
/// verified (§3.14.3 "ACL descriptor parse"). This crate cannot parse a descriptor (no edge to SEAM-14's codec); its
/// caller, CP-019, implements it with `nv_stx_auth::windows`. The row's coverage, order and owner are checked first,
/// so a row of another owner is never parsed.
pub trait AclParse: Send + Sync + core::fmt::Debug {
    /// Whether the staged row of `family` (one of [`ACL_FAMILIES`]) with key `tuple` and §3.5 `value`, of the
    /// restore of `tenant`/`namespace`, parses.
    ///
    /// # Errors
    /// [`StageCode::SchemaUnsupported`] for a descriptor the parse refuses; [`StageCode::Integrity`] for a body or key
    /// that is not a well-formed row of its family.
    fn check(
        &self,
        family: u8,
        tuple: &[u8],
        value: &[u8],
        tenant: &TenantId,
        namespace: &NamespaceId,
    ) -> Result<(), StageCode>;
}

/// The parse a caller without one gets: every ACL row is refused, as ruling Q10 had it before T4-3f.
#[derive(Clone, Copy, Debug, Default)]
pub struct RefuseAcl;

impl AclParse for RefuseAcl {
    fn check(
        &self,
        _: u8,
        _: &[u8],
        _: &[u8],
        _: &TenantId,
        _: &NamespaceId,
    ) -> Result<(), StageCode> {
        // SEAM-24 INV-BAK-12: (ruling Q10) without a CP-018 parse, an ACL row is never staged
        Err(StageCode::SchemaUnsupported)
    }
}

/// Why a batch is refused; nothing of it is staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StageCode {
    /// `BAK_SCHEMA_UNSUPPORTED`: a family, kind or protection staging does not carry.
    SchemaUnsupported,
    /// `BAK_SCOPE_MISMATCH`: a value owned by another tenant or namespace.
    ScopeMismatch,
    /// `BAK_REPOSITORY_INTEGRITY`: a batch that is not a well-formed, bounded, ordered run of MD values.
    Integrity,
}

impl StageCode {
    /// The registered code name (`schemas/errors/bak.v1.toml`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SchemaUnsupported => "BAK_SCHEMA_UNSUPPORTED",
            Self::ScopeMismatch => "BAK_SCOPE_MISMATCH",
            Self::Integrity => "BAK_REPOSITORY_INTEGRITY",
        }
    }
}

/// Whether a row holding a record of `family` (its [`record_family`]: under an ObjectGroup `0xE7` key the grouped
/// family, S4.18 T4-3f) with tuple `tuple` is one staging carries: §3.7.4's table (an ACL row also needs its
/// [`AclParse`], ruling Q10). Shared with [`crate::restore_verify`], which holds every staged row to it again.
pub(crate) fn check_carried(family: u8, tuple: &[u8]) -> Result<(), StageCode> {
    // SEAM-24 INV-BAK-07: only what §3.7.4 backs up is restored (CT-BAK-46's table)
    let carried = match families::coverage(family) {
        Coverage::Included | Coverage::MetadataOnly => true,
        Coverage::Kinds(kinds) => tuple.first().is_some_and(|k| kinds.contains(k)),
        Coverage::Held | Coverage::Excluded => false,
    };
    if carried {
        Ok(())
    } else {
        Err(StageCode::SchemaUnsupported)
    }
}

/// Whether `value` is a §3.5 MD value of `family` that staging may carry for `tenant`/`namespace`.
pub(crate) fn check_value(
    family: u8,
    value: &[u8],
    tenant: &TenantId,
    namespace: &NamespaceId,
) -> Result<(), StageCode> {
    let head = value.get(..OWNER_END).ok_or(StageCode::Integrity)?;
    if head.get(..3) != Some(b"MD\x01".as_slice())
        || head.get(3) != Some(&DOMAIN_NAMESPACE)
        || head.get(4) != Some(&family)
    {
        return Err(StageCode::Integrity);
    }
    // SEAM-24 INV-BAK-07: a value stamped for another tenant or namespace is never staged here
    if head.get(12..28) != Some(tenant.as_bytes().as_slice())
        || head.get(28..44) != Some(namespace.as_bytes().as_slice())
    {
        return Err(StageCode::ScopeMismatch);
    }
    // SEAM-24 INV-BAK-08: T4-3a stages explicit-none values only; a sealed one waits for its key path, never opened
    match head.get(5).copied() {
        Some(PROTECTION_NONE) => Ok(()),
        Some(PROTECTION_SEALED) => Err(StageCode::SchemaUnsupported),
        _ => Err(StageCode::Integrity),
    }
}

/// Whether `rows` may be staged as one batch for `tenant`/`namespace` (module docs), with no ACL parse: an ACL row is
/// refused ([`RefuseAcl`]).
///
/// # Errors
/// The first [`StageCode`] a row breaks; nothing of the batch is staged.
pub fn check_batch(
    rows: &[Row<'_>],
    tenant: &TenantId,
    namespace: &NamespaceId,
) -> Result<(), StageCode> {
    check_batch_with(rows, tenant, namespace, &RefuseAcl)
}

/// [`check_batch`] with `acl`, the CP-018 parse every ACL row must pass (S4.18 T4-3f, ruling Q10).
///
/// # Errors
/// The first [`StageCode`] a row breaks, or `acl`'s; nothing of the batch is staged.
pub fn check_batch_with(
    rows: &[Row<'_>],
    tenant: &TenantId,
    namespace: &NamespaceId,
    acl: &dyn AclParse,
) -> Result<(), StageCode> {
    if rows.is_empty() || rows.len() > MAX_BATCH_ROWS {
        return Err(StageCode::Integrity);
    }
    let bytes = rows.iter().try_fold(0usize, |n, (_, t, v)| {
        n.checked_add(t.len())?.checked_add(v.len())
    });
    if bytes.is_none_or(|b| b > MAX_BATCH_BYTES) {
        return Err(StageCode::Integrity);
    }
    let mut prev: Option<(u8, &[u8])> = None;
    for &(family, tuple, value) in rows {
        let record = record_family(family, tuple, tenant, namespace)?;
        check_carried(record, tuple)?;
        // the 0x31 key order is the (family, tuple) order: strictly ascending, so no row is staged twice
        if prev.is_some_and(|p| p >= (family, tuple)) {
            return Err(StageCode::Integrity);
        }
        prev = Some((family, tuple));
        check_value(record, value, tenant, namespace)?;
        // SEAM-24 INV-BAK-12: (ruling Q10, S4.18 T4-3f) an ACL row is staged only once the CP-018 parse passes it
        if ACL_FAMILIES.contains(&record) {
            acl.check(record, tuple, value, tenant, namespace)?;
        }
    }
    Ok(())
}

/// The family of the record a staged row of physical `family` (its key `tuple` after the family byte) holds: `family`
/// itself, except under an ObjectGroup `0xE7` key, where it is the grouped family after `bucket_id ‖ esc(key)` (SEAM-03
/// D37 K-6), read by SEAM-03's own key validation, never an ad-hoc parse.
///
/// # Errors
/// [`StageCode::Integrity`] for a group tuple SEAM-03's registry refuses (truncated, a family not grouped, a malformed
/// tail).
pub(crate) fn record_family(
    family: u8,
    tuple: &[u8],
    tenant: &TenantId,
    namespace: &NamespaceId,
) -> Result<u8, StageCode> {
    if family != FAMILY_OBJECT_GROUP {
        return Ok(family);
    }
    // SEAM-03 INV-MD-06: the group tuple is parsed by SEAM-03's registry, under this restore's own namespace header
    let mut key = KeyBuf::namespace(tenant.as_bytes(), namespace.as_bytes(), family)
        .and_then(KeyBuf::finish)
        .map_err(|_| StageCode::Integrity)?;
    key.extend_from_slice(tuple);
    let (header, _) = validate_key(&key).map_err(|_| StageCode::Integrity)?;
    Ok(header.record_family)
}

pub(crate) fn sha256(parts: &[&[u8]]) -> [u8; 32] {
    let mut c = aws_lc_rs::digest::Context::new(&aws_lc_rs::digest::SHA256);
    for p in parts {
        c.update(p);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// SHA-256 over [`BATCH_DIGEST_TAG`] ‖ `frames` (the batch's §3.10.3 kind 4 frames): its content only, no generation.
#[must_use]
pub fn batch_digest(frames: &[u8]) -> [u8; 32] {
    sha256(&[BATCH_DIGEST_TAG, frames])
}

/// The stage chain after a batch of digest `digest`: SHA-256 over [`CHAIN_TAG`] ‖ `prev` ‖ `digest`.
#[must_use]
pub fn next_chain(prev: &[u8; 32], digest: &[u8; 32]) -> [u8; 32] {
    sha256(&[CHAIN_TAG, prev, digest])
}

/// What [`StageCursor::admit`] answers for one batch.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Admit {
    /// The next batch: stage it and advance the cursor.
    Apply,
    /// The last batch staged again with the same content: answer it, write nothing.
    Replay,
    /// A gap, an older batch or the last index with other content: refused (`BAK_RESTORE_STATE_CONFLICT`).
    Conflict,
}

/// A restore record's staging progress (RestoreRecord fields 25-28).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageCursor {
    /// Batches staged.
    pub batches: u32,
    /// Rows staged.
    pub rows: u64,
    /// The stage chain ([`CHAIN_ZERO`] before the first batch).
    pub chain: [u8; 32],
    /// The last batch's digest (zero before the first batch).
    pub last_digest: [u8; 32],
}

impl StageCursor {
    /// The cursor of a restore that staged nothing.
    pub const EMPTY: Self = Self {
        batches: 0,
        rows: 0,
        chain: CHAIN_ZERO,
        last_digest: [0; 32],
    };

    /// Whether batch `index` of digest `digest` is the next one, a replay of the last one, or refused.
    #[must_use]
    pub fn admit(&self, index: u32, digest: &[u8; 32]) -> Admit {
        // SEAM-24 INV-BAK-12: (ruling Q4) one batch per index; the cursor, not the generation, says which is next
        if index == self.batches {
            Admit::Apply
        } else if self.batches > 0 && index == self.batches - 1 && *digest == self.last_digest {
            Admit::Replay
        } else {
            Admit::Conflict
        }
    }

    /// The cursor after staging `rows` rows of a batch of digest `digest`; `None` on a counter overflow.
    #[must_use]
    pub fn advance(&self, rows: u32, digest: [u8; 32]) -> Option<Self> {
        Some(Self {
            batches: self.batches.checked_add(1)?,
            rows: self.rows.checked_add(u64::from(rows))?,
            chain: next_chain(&self.chain, &digest),
            last_digest: digest,
        })
    }
}

/// What a staging writer claims at `Staging → Staged`: every batch, row and the chain it staged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompleteReport {
    /// Batches staged.
    pub batches: u32,
    /// Rows staged.
    pub rows: u64,
    /// The stage chain.
    pub chain: [u8; 32],
}

impl CompleteReport {
    /// Whether this report is exactly `c`'s progress, with at least one batch staged.
    #[must_use]
    pub fn matches(&self, c: &StageCursor) -> bool {
        // SEAM-24 INV-BAK-12: a restore is Staged only with what its record counted, never a writer's claim alone
        c.batches >= 1 && self.batches == c.batches && self.rows == c.rows && self.chain == c.chain
    }
}

/// (S4.18 T4-3d) The largest snapshot part the kernel reads for staging: the repository object bound (960 KiB, the
/// writer's `OBJECT_MAX`), on the restore read path's own cap (nv-stx7's Q-6; the management route's 256 KiB
/// `repository.get` cap is another path's and stays).
pub const PART_READ_MAX: usize = 960 * 1024;

/// (S4.18 T4-3d) One snapshot part a verified manifest lists ([`crate::restore::check_stage_plan`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagePart {
    /// Its index, `0..` in manifest order.
    pub index: u32,
    /// Its key under the repository root ([`crate::verify::snapshot_part_key`]).
    pub key: String,
    /// The stored object's size.
    pub size: u64,
    /// The stored object's SHA-256.
    pub sha256: [u8; 32],
}

/// (S4.18 T4-3d) The frames of snapshot part `part` read as `bytes` (ruling Q-1 (B)): the size and SHA-256 the verified
/// manifest lists, then an unencrypted kind-4 container of `scope` at the part key's sequence.
///
/// # Errors
/// [`StageCode::ScopeMismatch`] for a container of another tenant, namespace or repository; [`StageCode::Integrity`]
/// for every other difference. Nothing is staged.
pub fn part_frames(
    part: &StagePart,
    bytes: &[u8],
    scope: &crate::verify::RepositoryScope,
    anchor: &crate::verify::TrustAnchor,
    crypto: &dyn crate::verify::TrailerCrypto,
) -> Result<Vec<u8>, StageCode> {
    // SEAM-24 INV-BAK-07: (nv-stx7's Q-6) size and SHA-256 against the verified manifest before anything is decoded
    if u64::try_from(bytes.len()).ok() != Some(part.size) || crypto.sha256(bytes) != part.sha256 {
        return Err(StageCode::Integrity);
    }
    crate::verify::snapshot_part(&part.key, bytes, scope, anchor, crypto).map_err(|r| match r {
        crate::verify::ObjectRefused::ForeignScope => StageCode::ScopeMismatch,
        _ => StageCode::Integrity,
    })
}

/// (S4.18 T4-3d) The batches of one part's `frames`, deterministic: each a byte range of whole frames, in order, of at
/// most [`MAX_BATCH_ROWS`] rows and [`MAX_BATCH_BYTES`] row bytes (tuple and value, as [`check_batch`] counts them); a
/// frame is never split. `None` for frames that are empty, are not whole `0x10` frames, or hold one row over the byte
/// bound.
#[must_use]
pub fn plan_batches(frames: &[u8]) -> Option<Vec<core::ops::Range<usize>>> {
    let rows = crate::snapshot::rows(frames)?;
    if rows.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let (mut start, mut at, mut n, mut bytes) = (0usize, 0usize, 0usize, 0usize);
    for (_, tuple, value) in rows {
        let row = tuple.len().checked_add(value.len())?;
        if row > MAX_BATCH_BYTES {
            return None;
        }
        // SEAM-24 INV-BAK-12: a batch is bounded so one transaction stages it (SEAM-03 INV-MD-08)
        if n == MAX_BATCH_ROWS || bytes + row > MAX_BATCH_BYTES {
            out.push(start..at);
            (start, n, bytes) = (at, 0, 0);
        }
        at = at.checked_add(8)?.checked_add(row)?;
        n += 1;
        bytes += row;
    }
    out.push(start..at);
    Some(out)
}

#[cfg(test)]
#[path = "restore_stage_tests.rs"]
mod tests;
