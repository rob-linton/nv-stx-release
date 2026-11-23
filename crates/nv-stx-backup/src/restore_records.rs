//! SEAM-24 §3.14.3 (S4.18 T4-3f-2a, plan t4-3f2 items 1 and 2; the SEAM-24 owner's rulings Q-S24-1/Q-S04-1/Q-S04-2 and
//! nv-stx7's SEAM-14 conditions of 23 November 2026): the pure half of restoring a checkpoint's data records. Pure: no
//! I/O; the caller reads every object and supplies SHA-256 ([`TrailerCrypto`]).
//!
//! - **V4** ([`v4_record_items`]): a plaintext inventory (no key dependency, no envelope) of at most [`MAX_VERIFY_ROWS`]
//!   records is admitted once record staging writes record bytes ([`RECORD_STAGING`], off until T4-3f-2 item 4 lands:
//!   until then every inventory with records stays `BAK_SCHEMA_UNSUPPORTED`). Encrypted records wait for T4-3f-2c.
//! - **Record plan** ([`record_plan`]): the signed manifest's inventory commitment and its parts, part `i` at exactly
//!   [`verify::inventory_part_key`]`(seq, checkpoint, i)`, 1 to [`PART_READ_MAX`] bytes, a 32-byte SHA-256.
//! - **Inventory index** ([`InventoryIndex::load`]): each part's size and SHA-256 against the plan BEFORE it is decoded,
//!   then a kind-5 container of the restore's repository, its entries strictly ascending across parts, each present,
//!   their Merkle root, count and Σ `stored_len` the signed commitment's; a representation other than explicit none is
//!   `BAK_SCHEMA_UNSUPPORTED`.
//! - **Record image** ([`ImageAssembler`], [`assemble`]): the `rec/` parts of one record, named ONLY by its signed
//!   inventory entry (`data_record_key(rid, 0..)`, never a listing), read in order. The image ends where its SHA-256 is
//!   the entry's, between `stored_len + 192` and `stored_len + 8192` bytes (SEAM-04's header bounds), so no part past
//!   the end is ever requested and the image bytes are never parsed before the digest matches. A missing part, an
//!   over-cap part (never split), an overshoot or no match is `BAK_REPOSITORY_INTEGRITY`.
//! - **Record** ([`record_of`]): SEAM-04's inverse `record_from_image_v1`, then the header against the entry and the
//!   snapshot row (record ID, lengths, security domain, encryption) and the restore's own tenant and namespace.
//! - **Batches** ([`plan_batches_weighted`]): T4-3d's batch planner with a per-row weight (a record row's
//!   `stored_len`), closing a batch also at [`MAX_BATCH_RECORD_BYTES`].
//!
//! The data root (`data.merkle_root`) is not re-derived (Q-S24-1): the per-record image SHA-256 under the signed
//! inventory root authenticates every byte.

use core::ops::Range;

use nv_stx_format::record::{
    FIXED_HEADER_LEN, MAX_RECORD_PAYLOAD, MAX_TOTAL_HEADER_LEN, RecordHeaderV1,
    record_from_image_v1,
};
use nv_stx_types::id::{NamespaceId, TenantId};

use crate::container::{ENCRYPTION_NONE, ObjectKind};
use crate::inventory::{self, Entry, OP_PRESENT};
use crate::restore::{Plan, PlanRefusal, RepositoryObject};
use crate::restore_stage::{MAX_BATCH_BYTES, MAX_BATCH_ROWS, StageCode};
use crate::restore_verify::MAX_VERIFY_ROWS;
use crate::verify::{self, ObjectRefused, RepositoryScope, TrailerCrypto, TrustAnchor};
use crate::wire;

/// Whether record staging writes record bytes yet. Off until T4-3f-2 item 4 (StageMetadata stages a batch's records):
/// while off, a checkpoint whose inventory lists any record is V4 (`BAK_SCHEMA_UNSUPPORTED`) end to end.
pub const RECORD_STAGING: bool = false;
/// The largest repository part the kernel reads for a restore: the writer's object bound (960 KiB), on the restore
/// read path's own cap (nv-stx7's Q-6); never raised, and an over-cap part is refused, never split.
pub const PART_READ_MAX: usize = 960 * 1024;
/// The most record bytes (Σ `stored_len`) one staging batch writes (CP-005's 30 s nested wait, Q-S16-1).
pub const MAX_BATCH_RECORD_BYTES: u64 = 32 << 20;

/// The V4 items of an inventory's records (§3.14.2 `dependencies.unsupported_schemas`), empty when none is refused.
/// With `staging` off any record is one item; with it on, only an encrypted manifest's records (a key dependency or an
/// envelope) and more than [`MAX_VERIFY_ROWS`] records are.
#[must_use]
pub fn v4_record_items(
    inventory: Option<&wire::Inventory>,
    key_dependencies: usize,
    envelopes: Option<&wire::Envelopes>,
    staging: bool,
) -> Vec<String> {
    let records = inventory.map_or(0, |i| i.records);
    if records == 0 {
        return Vec::new();
    }
    // SEAM-24 INV-BAK-29: records are restored only by a staging that writes their bytes, never staged without them
    if !staging {
        return vec![format!("inventory records ({records})")];
    }
    let mut out = Vec::new();
    // SEAM-24 INV-BAK-08: (T4-3f-2a) plaintext only; an encrypted record waits for its key path (T4-3f-2c)
    if key_dependencies > 0 || envelopes.is_some_and(|e| e.records > 0 || !e.parts.is_empty()) {
        out.push(format!("encrypted inventory records ({records})"));
    }
    // SEAM-24 INV-BAK-12: (ruling Q-C) the inventory index stays bounded
    if records > MAX_VERIFY_ROWS {
        out.push(format!(
            "inventory records ({records}) above {MAX_VERIFY_ROWS}"
        ));
    }
    out
}

/// One repository part a verified manifest lists for staging to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RepoPart {
    /// Its index, `0..` in manifest order.
    pub index: u32,
    /// Its key under the repository root.
    pub key: String,
    /// The stored object's size.
    pub size: u64,
    /// The stored object's SHA-256.
    pub sha256: [u8; 32],
}

/// The inventory commitment a verified manifest signs, and the parts it lists ([`record_plan`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RecordPlan {
    /// `inventory.merkle_root` (all zero when there are no records).
    pub merkle_root: [u8; 32],
    /// `inventory.records`.
    pub records: u64,
    /// `inventory.stored_bytes`.
    pub stored_bytes: u64,
    /// The inventory parts, in order (empty when there are no records).
    pub parts: Vec<RepoPart>,
}

/// The record plan of `plan`'s verified manifest `inventory`: its commitment, and each inventory part at exactly
/// [`verify::inventory_part_key`]`(seq, checkpoint, i)` with a 32-byte SHA-256 and 1 to [`PART_READ_MAX`] bytes.
///
/// # Errors
/// [`crate::restore::PlanCode::RepositoryIntegrity`] for a part entry that breaks a rule above, a root that is not 32
/// bytes, or parts listed for no record (and none for some).
pub fn record_plan(
    plan: &Plan,
    inventory: Option<&wire::Inventory>,
) -> Result<RecordPlan, PlanRefusal> {
    let bad = || {
        PlanRefusal::integrity(
            "the manifest lists an inventory part staging cannot read",
            Some(RepositoryObject::Manifest),
        )
    };
    let Some(inv) = inventory.filter(|i| i.records > 0 || !i.parts.is_empty()) else {
        return Ok(RecordPlan::default());
    };
    if inv.records == 0 || inv.parts.is_empty() {
        return Err(bad());
    }
    let merkle_root = <[u8; 32]>::try_from(inv.merkle_root.as_slice()).map_err(|_| bad())?;
    let mut parts = Vec::with_capacity(inv.parts.len());
    for (i, r) in inv.parts.iter().enumerate() {
        let index = u32::try_from(i).map_err(|_| bad())?;
        // SEAM-24 INV-BAK-07: only the parts the sealed manifest lists, each by its exact key (nv-stx7's Q-6)
        if r.key != verify::inventory_part_key(plan.seq, &plan.checkpoint_id, index)
            || r.size == 0
            || r.size > PART_READ_MAX as u64
        {
            return Err(bad());
        }
        let sha256 = <[u8; 32]>::try_from(r.sha256.as_slice()).map_err(|_| bad())?;
        parts.push(RepoPart {
            index,
            key: r.key.clone(),
            size: r.size,
            sha256,
        });
    }
    Ok(RecordPlan {
        merkle_root,
        records: inv.records,
        stored_bytes: inv.stored_bytes,
        parts,
    })
}

/// The repository a restore reads and how its objects verify.
#[derive(Clone, Copy)]
pub struct RepoCtx<'a> {
    /// The restore's own tenant, namespace and repository.
    pub scope: &'a RepositoryScope,
    /// The operator-supplied trust anchor.
    pub anchor: &'a TrustAnchor,
    /// SHA-256 and ES256 from the caller's crypto provider.
    pub crypto: &'a dyn TrailerCrypto,
}

fn part_refused(r: &ObjectRefused) -> StageCode {
    match r {
        ObjectRefused::ForeignScope => StageCode::ScopeMismatch,
        _ => StageCode::Integrity,
    }
}

/// Every inventory entry of a checkpoint, checked against its signed commitment ([`InventoryIndex::load`]).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InventoryIndex {
    entries: Vec<Entry>,
}

impl InventoryIndex {
    /// The index of `plan`'s inventory from `parts`, the bytes read at each of `plan.parts` (same order, same count).
    ///
    /// # Errors
    /// [`StageCode::Integrity`] for a part whose size or SHA-256 is not the plan's (checked before anything is
    /// decoded), that is not a kind-5 container of the repository or does not decode, entries not strictly ascending
    /// across parts, an entry not present, or a root, count or Σ `stored_len` other than the commitment's;
    /// [`StageCode::ScopeMismatch`] for a container of another scope; [`StageCode::SchemaUnsupported`] for an entry
    /// whose representation is not explicit none (after every integrity check).
    pub fn load(plan: &RecordPlan, parts: &[&[u8]], ctx: &RepoCtx<'_>) -> Result<Self, StageCode> {
        if parts.len() != plan.parts.len() {
            return Err(StageCode::Integrity);
        }
        let mut entries: Vec<Entry> = Vec::new();
        for (part, bytes) in plan.parts.iter().zip(parts) {
            // SEAM-24 INV-BAK-07: (nv-stx7's Q-6) size and SHA-256 against the signed manifest before any decode
            if u64::try_from(bytes.len()).ok() != Some(part.size)
                || ctx.crypto.sha256(bytes) != part.sha256
            {
                return Err(StageCode::Integrity);
            }
            let body = verify::plain_part_body(
                &part.key,
                ObjectKind::InventoryPart,
                bytes,
                ctx.scope,
                ctx.anchor,
                ctx.crypto,
            )
            .map_err(|r| part_refused(&r))?;
            let got = inventory::decode_part(&body).ok_or(StageCode::Integrity)?;
            // SEAM-24 INV-BAK-12: (ruling Q-C) the index stays bounded, checked before it grows
            let total = entries
                .len()
                .checked_add(got.len())
                .ok_or(StageCode::Integrity)?;
            if !u64::try_from(total).is_ok_and(|n| n <= MAX_VERIFY_ROWS.min(plan.records)) {
                return Err(StageCode::Integrity);
            }
            if let (Some(last), Some(first)) = (entries.last(), got.first())
                && last.record_id >= first.record_id
            {
                return Err(StageCode::Integrity);
            }
            entries.extend(got);
        }
        // SEAM-24 INV-BAK-01: a Full lists every record present, exactly the set the accepted checkpoint signed
        if entries.iter().any(|e| e.op != OP_PRESENT) {
            return Err(StageCode::Integrity);
        }
        let root = inventory::merkle_root(&entries, &|b| ctx.crypto.sha256(b))
            .map_err(|_| StageCode::Integrity)?;
        let stored = entries
            .iter()
            .try_fold(0u64, |a, e| a.checked_add(e.stored_len))
            .ok_or(StageCode::Integrity)?;
        if root != plan.merkle_root
            || u64::try_from(entries.len()).ok() != Some(plan.records)
            || stored != plan.stored_bytes
        {
            return Err(StageCode::Integrity);
        }
        // SEAM-24 INV-BAK-08: (T4-3f-2a) explicit-none records only; an encrypted one waits for T4-3f-2c
        if entries.iter().any(|e| e.representation != ENCRYPTION_NONE) {
            return Err(StageCode::SchemaUnsupported);
        }
        Ok(Self { entries })
    }

    /// The entry of `record_id` (binary search).
    #[must_use]
    pub fn get(&self, record_id: &[u8; 16]) -> Option<&Entry> {
        self.entries
            .binary_search_by(|e| e.record_id.cmp(record_id))
            .ok()
            .and_then(|i| self.entries.get(i))
    }

    /// Every entry, ascending by record ID.
    #[must_use]
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
}

/// The reassembly of one record's image from its `rec/` parts (module docs "Record image"): ask [`Self::next_key`],
/// read that key, [`Self::push`] what was read (`None` when absent), until `push` answers the image.
#[derive(Clone, Debug)]
pub struct ImageAssembler {
    entry: Entry,
    image: Vec<u8>,
    next: u32,
    done: bool,
}

impl ImageAssembler {
    /// An assembler for the record `entry` names.
    ///
    /// # Errors
    /// [`StageCode::Integrity`] for a `stored_len` of 0 or above SEAM-04's 16 MiB payload bound.
    pub fn new(entry: Entry) -> Result<Self, StageCode> {
        if entry.stored_len == 0 || entry.stored_len > MAX_RECORD_PAYLOAD {
            return Err(StageCode::Integrity);
        }
        Ok(Self {
            entry,
            image: Vec::new(),
            next: 0,
            done: false,
        })
    }

    /// The key of the next part to read: [`verify::data_record_key`] of the entry's record; `None` once done.
    #[must_use]
    pub fn next_key(&self) -> Option<String> {
        // SEAM-24 INV-BAK-07: (nv-stx7) the part set comes only from the signed entry, never from a listing
        (!self.done).then(|| verify::data_record_key(&self.entry.record_id, self.next))
    }

    /// Takes the part read at [`Self::next_key`] (`None`: absent). Answers the image once its SHA-256 is the entry's.
    ///
    /// # Errors
    /// [`StageCode::Integrity`] for a part pushed after the image ended, an absent part, a part above
    /// [`PART_READ_MAX`], one that is not a kind-6 container of the repository or carries no byte, bytes past the
    /// largest image the entry allows, or no match by then; [`StageCode::ScopeMismatch`] for a container of another
    /// scope. The assembler is spent after an error.
    pub fn push(
        &mut self,
        part: Option<&[u8]>,
        ctx: &RepoCtx<'_>,
    ) -> Result<Option<Vec<u8>>, StageCode> {
        let key = self.next_key().ok_or(StageCode::Integrity)?;
        self.done = true;
        // SEAM-24 INV-BAK-29: a named part that is missing fails the record; an over-cap part is refused, never split
        let part = part.ok_or(StageCode::Integrity)?;
        if part.len() > PART_READ_MAX {
            return Err(StageCode::Integrity);
        }
        let body = verify::plain_part_body(
            &key,
            ObjectKind::DataRecord,
            part,
            ctx.scope,
            ctx.anchor,
            ctx.crypto,
        )
        .map_err(|r| part_refused(&r))?;
        // the record header bounds (SEAM-04): the image is total_header_len (192..=8192) + stored_len bytes
        let min = self
            .entry
            .stored_len
            .saturating_add(FIXED_HEADER_LEN as u64);
        let max = self
            .entry
            .stored_len
            .saturating_add(MAX_TOTAL_HEADER_LEN as u64);
        let len = self
            .image
            .len()
            .checked_add(body.len())
            .ok_or(StageCode::Integrity)?;
        if body.is_empty() || !u64::try_from(len).is_ok_and(|n| n <= max) {
            return Err(StageCode::Integrity);
        }
        self.image.extend_from_slice(&body);
        let len = u64::try_from(self.image.len()).unwrap_or(u64::MAX);
        // SEAM-24 INV-BAK-29: the image is the one the signed entry names, checked before any byte of it is parsed
        if len >= min && ctx.crypto.sha256(&self.image) == self.entry.sha256 {
            return Ok(Some(core::mem::take(&mut self.image)));
        }
        if len >= max {
            return Err(StageCode::Integrity);
        }
        self.next = self.next.checked_add(1).ok_or(StageCode::Integrity)?;
        self.done = false;
        Ok(None)
    }
}

/// [`ImageAssembler`] driven by `read` (the bytes at a key, `None` when absent).
///
/// # Errors
/// As [`ImageAssembler::new`] and [`ImageAssembler::push`].
pub fn assemble(
    entry: Entry,
    ctx: &RepoCtx<'_>,
    read: &mut dyn FnMut(&str) -> Option<Vec<u8>>,
) -> Result<Vec<u8>, StageCode> {
    let mut a = ImageAssembler::new(entry)?;
    loop {
        let key = a.next_key().ok_or(StageCode::Integrity)?;
        let part = read(&key);
        if let Some(image) = a.push(part.as_deref(), ctx)? {
            return Ok(image);
        }
    }
}

/// What [`record_of`] holds an image to from the record's snapshot RecordDirectory `0x22` row (the caller decodes the
/// row with SEAM-03's `decode_snapshot`; this crate never decodes a `0x22` body, so the S4.32 protocol floor that gates
/// field 16 readers is not crossed here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RowFacts {
    /// The row's `record_id`.
    pub record_id: [u8; 16],
    /// The row's `stored_length`.
    pub stored_length: u64,
    /// The row's `security_domain`.
    pub security_domain: [u8; 16],
    /// The row's `representation.encryption.code` (`None` when absent).
    pub encryption_code: Option<u32>,
}

/// The record of `image` (an [`assemble`]d image of `entry`) for the snapshot row `row` names, in the restore of
/// `tenant`/`namespace`: SEAM-04's `record_from_image_v1` (no envelope: plaintext only), then the header's record ID,
/// stored length, security domain and encryption equal to the entry's and the row's, and its tenant and namespace the
/// restore's. Returns the header (physical fields zero) and the payload.
///
/// # Errors
/// [`StageCode::Integrity`] for an image that is not a record image or a field that differs; [`StageCode::ScopeMismatch`]
/// for a record of another tenant or namespace.
pub fn record_of<'i>(
    image: &'i [u8],
    entry: &Entry,
    row: &RowFacts,
    tenant: &TenantId,
    namespace: &NamespaceId,
) -> Result<(RecordHeaderV1, &'i [u8]), StageCode> {
    let (h, payload) = record_from_image_v1(image, None).map_err(|_| StageCode::Integrity)?;
    // SEAM-24 INV-BAK-07: a record of another tenant or namespace is never restored here
    if h.tenant != *tenant.as_bytes() || h.namespace != *namespace.as_bytes() {
        return Err(StageCode::ScopeMismatch);
    }
    // SEAM-24 INV-BAK-29: the source RecordId and bytes, as the entry and the snapshot row both name them
    if h.record_id != entry.record_id
        || row.record_id != entry.record_id
        || h.stored_length == 0
        || h.stored_length != entry.stored_len
        || row.stored_length != entry.stored_len
        || h.security_domain != entry.security_domain
        || row.security_domain != entry.security_domain
        || h.encryption_code != entry.representation
        || row.encryption_code != Some(u32::from(entry.representation))
    {
        return Err(StageCode::Integrity);
    }
    Ok((h, payload))
}

/// The weight of one snapshot row (`family`, key tuple, value) for [`plan_batches_weighted`]; `None` refuses the row.
pub type RowWeight<'a> = &'a dyn Fn(u8, &[u8], &[u8]) -> Option<u64>;

/// [`crate::restore_stage`]'s batches of one part's `frames` with a per-row `weight` (a record row's `stored_len`, 0
/// for every other row; `None` refuses the frames): each a byte range of whole frames, in order, of at most
/// [`MAX_BATCH_ROWS`] rows, [`MAX_BATCH_BYTES`] row bytes and [`MAX_BATCH_RECORD_BYTES`] of weight; a frame is never
/// split. With every weight 0 the batches are T4-3d's own, so its cursor and digests stay valid. `None` for frames that
/// are empty or not whole `0x10` frames, one row over the byte bound, or one weight over the record bound.
#[must_use]
pub fn plan_batches_weighted(frames: &[u8], weight: RowWeight<'_>) -> Option<Vec<Range<usize>>> {
    let rows = crate::snapshot::rows(frames)?;
    if rows.is_empty() {
        return None;
    }
    let mut out = Vec::new();
    let (mut start, mut at, mut n, mut bytes, mut heavy) = (0usize, 0usize, 0usize, 0usize, 0u64);
    for (family, tuple, value) in rows {
        let row = tuple.len().checked_add(value.len())?;
        let w = weight(family, tuple, value)?;
        if row > MAX_BATCH_BYTES || w > MAX_BATCH_RECORD_BYTES {
            return None;
        }
        // SEAM-24 INV-BAK-12: a batch is bounded so one transaction stages it and one host call writes its records
        if n == MAX_BATCH_ROWS
            || bytes + row > MAX_BATCH_BYTES
            || heavy + w > MAX_BATCH_RECORD_BYTES
        {
            out.push(start..at);
            (start, n, bytes, heavy) = (at, 0, 0, 0);
        }
        at = at.checked_add(8)?.checked_add(row)?;
        n += 1;
        bytes += row;
        heavy += w;
    }
    out.push(start..at);
    Some(out)
}

#[cfg(test)]
#[path = "restore_records_tests.rs"]
mod tests;
