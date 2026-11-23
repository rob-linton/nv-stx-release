//! S4.18 T4-3a: restore staging into MD domain `0x31` (SEAM-24 §3.14.2-§3.14.3; SEAM-03 §3.4.1). Every transaction
//! here runs under a self-marked [`ScopePurpose::RestoreStage`] scope of ONE restore (purpose 60, the SEAM-24/SEAM-03
//! owner's ruling Q2 with nv-stx2's SEAM-03 conditions), whose gate pins that restore's record, its namespace's head,
//! outbox partition 0 and the `0x31 ‖ tenant ‖ namespace ‖ restore_id` header. Staged rows are never served as live
//! objects (condition (5)): only T4-4's promotion reads them back.
//!
//! **Stage a batch** ([`stage_batch`]), one pessimistic transaction, in this order (nothing is written on any refusal):
//! 1. The batch is checked with no I/O ([`nv_stx_backup::restore_stage::check_batch`]: families §3.7.4 carries, the
//!    restore's own tenant and namespace in every value's ownership stamp, explicit-none values, a `0x40`/`0x41` row
//!    only once CP-018's parse passes it ([`crate::restore_verify::Cp018Acl`], ruling Q10, S4.18 T4-3f), at most 255
//!    rows, keys strictly ascending), and its content digest computed. (S4.18 T4-3f-2a) A RecordDirectory `0x22` row
//!    is staged only through [`stage_batch_with_records`], filled with its placements (coverage none); the plain
//!    [`stage_batch`] refuses a batch holding one (`BAK_REPOSITORY_INTEGRITY`), so no `0x22` row enters `0x31` unplaced.
//! 2. [`check_stage`] locks the record: `Staging` at the fence's generation and plan digest, else
//!    `BAK_RESTORE_STATE_CONFLICT`.
//! 3. The record's cursor admits the batch index ([`StageCursor::admit`]): the next index applies; the last index again
//!    with the same digest is a replay that answers and writes nothing; anything else is `BAK_RESTORE_STATE_CONFLICT`.
//!    The cursor survives a start's `g → g + 1` (ruling Q4), so `g + 1` continues where `g` stopped.
//! 4. Each row is inserted verbatim at `0x31 ‖ t ‖ n ‖ rd ‖ family ‖ tuple` ([`StagingTxn::stage_insert`]): its §3.5
//!    value keeps the source's `0x30` header (ruling Q1 (a)) and is decoded under the `0x31` key first; a key already
//!    there is `BAK_REPOSITORY_INTEGRITY` and the whole transaction rolls back.
//! 5. The record's cursor is advanced by compare-and-set at the revision step 2 read; the commit is self-marked.
//!
//! A start's generation bump writes the same record key, so a batch of the old generation in flight conflicts with it.
//!
//! **Complete** ([`complete_stage`]): the fence as above; the writer's [`CompleteReport`] must equal the record's
//! cursor; `Staging → Staged` by compare-and-set at the same generation, with the caller's `bak.restore.staged` T1 row
//! in partition 0. A replay on `Staged` with an equal report answers and writes nothing; (S4.18 T4-3d, ruling M2) so does
//! one on `Verified` at the same generation and plan digest, since the kernel verifies right after the completion commits.
//!
//! **Fail** ([`fail_staging`]): the fence; `Staging → Failed{code}` by compare-and-set with the caller's audit row; a
//! restore that staged rows is left `discard_pending` and keeps the head, one that staged none frees it. (S4.18 T4-3e)
//! Its quota reservation is released in the same transaction ([`crate::restore_quota::release`]). (S4.18 T4-3f-2b
//! item 2) A `Staged` restore at the fence's generation and plan digest fails the same way: the kernel's re-read of
//! its copies before `Verified` found one missing or changed. `Verified` and every other state are refused.
//!
//! **Discard** ([`discard_step`]), idempotent and resumable: on a `Failed` or `Aborted` restore with `discard_pending`,
//! one transaction deletes up to [`DISCARD_PAGE`] of its `0x31` rows (the gate's one range, never `0x30` or another
//! restore's); when the page comes back short, the same transaction clears `discard_pending` and frees the head. On any
//! other restore it is a no-op. No audit row (ruling Q5).

use core::future::Future;
use core::num::NonZeroU64;

use nv_stx_backup::restore::StageFence;
use nv_stx_backup::restore_stage::{
    Admit, CompleteReport, StageCode, StageCursor, batch_digest, check_batch_with,
};
use nv_stx_backup::snapshot;
use nv_stx_errors::{NvStxError, bak, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition,
    RecordDirectoryKey, RestoreHeadKey, RestoreRecordKey, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyBuf;
use nv_stx_metadata::records::publication::encode_body;
use nv_stx_metadata::records::record_directory::{
    Placement, RecordDirectoryEntry, snapshot_records,
};
use nv_stx_metadata::records::restore::{RestoreHead, RestoreRecord, RestoreRecordState};
use nv_stx_metadata::value::encode_value;
use nv_stx_types::id::{BackupPolicyId, NamespaceId, RestoreId, TenantId};
use std::collections::{BTreeMap, BTreeSet};

use crate::count_versions::within;
use crate::restore::{
    check_driver, check_stage, conflict, emit_one, fenced, free_head, malformed, policy_of,
    stage_driver,
};
use crate::restore_verify::Cp018Acl;

/// The most `0x31` rows one discard step deletes: with the record and the head, one transaction's 256 mutations.
pub const DISCARD_PAGE: u32 = 254;

/// The SEAM-17 audit code (`tools/xtask` `audit_codes::CODES` 161, `namespaces.restores.stage`) a `bak.restore.staged`
/// row names as its action: the staging operation's, whose route is T4-3d's.
pub const ACTION_RESTORES_STAGE: u32 = 161;

pub(crate) mod sealed {
    /// Seals [`super::StagingTxn`]: only CP-019 decides which transactions can write the `0x31` domain.
    pub trait Sealed {}
}

/// (S4.18 T4-3b) One page of a restore's staged `(key, value)` rows, in key order.
pub type StagedRows = Vec<(Vec<u8>, Vec<u8>)>;

/// A `GuardedTxn` that can write a restore's `0x31` rows: CP-019's `TikvTxn` (and, in this crate's tests, the
/// in-memory double). Sealed; every key passes the scope's gate ([`nv_stx_metadata::scope_gate::ScopeGate::staged_write`]),
/// which admits only a `RestoreStage` scope's own restore header.
pub trait StagingTxn: GuardedTxn + Send + sealed::Sealed {
    /// Inserts each `(key, value)` verbatim (insert-if-absent), each value first decoded under its `0x31` key.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the scope's restore header; `MD_VALUE_MALFORMED` / `MD_OWNERSHIP_MISMATCH` for a
    /// value its key refuses; `BAK_REPOSITORY_INTEGRITY` when a key is already staged; `MD_BOUND_EXCEEDED`; the
    /// store's class.
    fn stage_insert(
        &mut self,
        rows: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> impl Future<Output = Result<(), MdError>> + Send;

    /// Up to `limit` staged keys of the scope's restore, in key order, read at the transaction's start timestamp.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for any other scope; the store's class.
    fn staged_keys(
        &mut self,
        limit: u32,
    ) -> impl Future<Output = Result<Vec<Vec<u8>>, MdError>> + Send;

    /// (S4.18 T4-3b) Up to `limit` staged `(key, value)` rows of the scope's restore, in key order from the start of
    /// its range or just after `after` (a key of the same range), read at the transaction's start timestamp, never
    /// locked.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` for any other scope or an `after` outside the scope's restore; `MD_KEY_MALFORMED` for a
    /// `limit` outside 1..=256; the store's class.
    fn staged_scan(
        &mut self,
        after: Option<Vec<u8>>,
        limit: u32,
    ) -> impl Future<Output = Result<StagedRows, MdError>> + Send;

    /// Deletes each staged key.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` outside the scope's restore header; `MD_BOUND_EXCEEDED`; the store's class.
    fn stage_delete(
        &mut self,
        keys: Vec<Vec<u8>>,
    ) -> impl Future<Output = Result<(), MdError>> + Send;
}

/// The SEAM-03 checks a staged value passes under its `0x31` key before it is written (nv-stx2's conditions (1), (2)):
/// the whole §3.5 decode, so only the header's domain test is relaxed (to Namespace exactly), and explicit none.
///
/// It answers the decoded value (S4.18 T4-3b: verification reads its body).
///
/// # Errors
/// `MD_KEY_MALFORMED`, `MD_VALUE_MALFORMED`, `MD_OWNERSHIP_MISMATCH`, `MD_UNKNOWN_REQUIRED_CAPABILITY`.
pub(crate) fn check_staged_value(
    key: &[u8],
    value: &[u8],
) -> Result<nv_stx_metadata::value::Value, MdError> {
    let (kh, _) = nv_stx_metadata::families::validate_key(key)?;
    let v = nv_stx_metadata::value::decode_value(&kh, value, crate::authority::KNOWN_CAPS)?;
    // SEAM-24 INV-BAK-08: T4-3a stages explicit-none values only
    if v.header.protection != nv_stx_metadata::value::ValueProtection::None {
        return Err(malformed("a staged value is not explicit none"));
    }
    Ok(v)
}

/// What one staging transaction left: the record's state and cursor (for a replay or a no-op, as stored now).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StageWritten {
    pub restore: RestoreId,
    pub state: RestoreRecordState,
    pub stage_generation: u64,
    pub cursor: StageCursor,
    pub discard_pending: bool,
    /// The audit row's outbox position, when one was written.
    pub audit: Option<OutboxPosition>,
    /// Nothing was written now: a replay of a committed batch or completion.
    pub replayed: bool,
}

/// What the caller's `bak.restore.staged` row names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedFacts {
    pub restore: RestoreId,
    pub policy: BackupPolicyId,
    pub stage_generation: NonZeroU64,
    pub plan_digest: [u8; 32],
    pub batches: u32,
    pub rows: u64,
    pub chain: [u8; 32],
}

/// What the caller's audit row of a staging failure names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StagingFailedFacts {
    pub restore: RestoreId,
    pub policy: BackupPolicyId,
    pub stage_generation: NonZeroU64,
    /// The registered code name the record is written `Failed` with.
    pub code: String,
    /// Whether `0x31` rows are left to discard (the head is then kept).
    pub discard_pending: bool,
    /// (S4.18 T4-3d) The batches the restore had staged when it failed (the record's cursor).
    pub batches_staged: u64,
}

/// The caller's `bak.restore.staged` row (partition 0).
pub trait StagedAudit: FnOnce(&StagedFacts) -> Result<OutboxEventDraft, MdError> + Send {}
impl<F: FnOnce(&StagedFacts) -> Result<OutboxEventDraft, MdError> + Send> StagedAudit for F {}

/// The caller's audit row of a staging failure (partition 0).
pub trait StagingFailedAudit:
    FnOnce(&StagingFailedFacts) -> Result<OutboxEventDraft, MdError> + Send
{
}
impl<F: FnOnce(&StagingFailedFacts) -> Result<OutboxEventDraft, MdError> + Send> StagingFailedAudit
    for F
{
}

/// What one discard step did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiscardStep {
    /// The `0x31` rows deleted now.
    pub deleted: u32,
    /// No discard is owed any more (cleared now, or none was pending).
    pub done: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn stage_error(code: StageCode) -> MdError {
    NvStxError::builder(match code {
        StageCode::SchemaUnsupported => bak::BAK_SCHEMA_UNSUPPORTED,
        StageCode::ScopeMismatch => bak::BAK_SCOPE_MISMATCH,
        StageCode::Integrity => bak::BAK_REPOSITORY_INTEGRITY,
    })
    .build()
}

/// The scope's tenant, namespace and restore: a self-marked `RestoreStage` scope of one restore (and, with `fence`,
/// the fence's restore).
pub(crate) fn stage_scope(
    scope: &MetadataScope,
    fence: Option<&StageFence>,
) -> Result<(TenantId, NamespaceId, RestoreId), MdError> {
    // SEAM-03 INV-MD-02: only the staging scope of this very restore, with its own reconcile identity
    if scope.purpose() != ScopePurpose::RestoreStage || scope.self_marked_commit().is_none() {
        return Err(violation());
    }
    match (
        scope.tenant_id(),
        scope.namespace_id(),
        scope.stage_restore(),
    ) {
        (Some(t), Some(n), Some(rd)) if fence.is_none_or(|f| f.restore == *rd) => Ok((t, n, *rd)),
        _ => Err(violation()),
    }
}

/// The record's cursor (its v1 rules hold the shape).
fn cursor_of(r: &RestoreRecord) -> Result<StageCursor, MdError> {
    let d32 = |b: &[u8]| {
        if b.is_empty() {
            Ok([0; 32])
        } else {
            <[u8; 32]>::try_from(b).map_err(|_| malformed("restore stage digest is not 32 bytes"))
        }
    };
    Ok(StageCursor {
        batches: r.staged_batches,
        rows: r.staged_rows,
        chain: d32(&r.stage_chain)?,
        last_digest: d32(&r.last_batch_digest)?,
    })
}

fn set_cursor(r: &mut RestoreRecord, c: &StageCursor) {
    r.staged_batches = c.batches;
    r.staged_rows = c.rows;
    r.stage_chain = c.chain.to_vec();
    r.last_batch_digest = c.last_digest.to_vec();
}

pub(crate) fn written(
    restore: RestoreId,
    r: &RestoreRecord,
    audit: Option<OutboxPosition>,
    replayed: bool,
) -> Result<StageWritten, MdError> {
    Ok(StageWritten {
        restore,
        state: r.state(),
        stage_generation: r.stage_generation,
        cursor: cursor_of(r)?,
        discard_pending: r.discard_pending,
        audit,
        replayed,
    })
}

/// Commits a write, rolls back a replay or a refusal.
async fn finish<T: GuardedTxn>(
    txn: T,
    staged: Result<StageWritten, MdError>,
    what: &'static str,
) -> Result<StageWritten, MdError> {
    finish_with(txn, staged, what, None).await
}

/// (S4.18 T4-3f-2b commit C) A step's own row `draft` and, when given, a resumed restore's `bak.restore.resumed` row
/// after it, in ONE emit: two emits in one transaction would both read the partition head as stored and claim one
/// order (`GuardedTxn::emit_all`). The step's row's position.
pub(crate) async fn emit_with<T: GuardedTxn>(
    txn: &mut T,
    draft: OutboxEventDraft,
    resumed: Option<&OutboxEventDraft>,
) -> Result<OutboxPosition, MdError> {
    let mut evs = vec![draft];
    evs.extend(resumed.cloned());
    txn.emit_all(evs)
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))
}

/// (S4.18 T4-3f-2b commit C) [`finish`] with the caller's `resumed` row (`bak.restore.resumed`, nv-stx3's SEAM-18
/// ruling) for a step that emits no row of its own (a staged batch): emitted in the step's own transaction, only when
/// the step writes (never on a replay or a refusal), so it commits with the first resumed step or not at all.
async fn finish_with<T: GuardedTxn>(
    mut txn: T,
    staged: Result<StageWritten, MdError>,
    what: &'static str,
    resumed: Option<OutboxEventDraft>,
) -> Result<StageWritten, MdError> {
    let staged = match (staged, resumed) {
        // SEAM-18 INV-TEL-02: the resume's row commits with the step that writes, or not at all
        (Ok(w), Some(draft)) if !w.replayed => emit_one(&mut txn, draft).await.map(|_| w),
        (s, _) => s,
    };
    match staged {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(w) if !w.replayed => txn.commit(None).await.map(|_| w).inspect_err(|e| {
            tracing::warn!(step = "commit", op = what, code = %e.code(), err = ?e, "cp-019: a restore staging write failed");
        }),
        Ok(w) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            tracing::warn!(step = "stage", op = what, code = %e.code(), err = ?e, "cp-019: a restore staging write failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Stages batch `index` (`frames`, §3.10.3 kind 4 frames) of `fence`'s restore (module docs "Stage a batch").
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `BAK_SCHEMA_UNSUPPORTED`, `BAK_SCOPE_MISMATCH` or `BAK_REPOSITORY_INTEGRITY` for the batch;
/// `BAK_RESTORE_STATE_CONFLICT` for a stale fence or an index out of turn; `MD_VALUE_MALFORMED`; `MD_DEADLINE`; the
/// store's class. Nothing is written on any of them.
pub async fn stage_batch<A>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    index: u32,
    frames: &[u8],
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    // (commit C) boxed: the batch's future is over clippy's large-future bound (16 KiB) with the resumed row
    Box::pin(stage_batch_inner(
        store, scope, fence, index, frames, None, None,
    ))
    .await
}

/// (S4.18 T4-3f-2a, plan item 5) One restored record's placements: the copies the restore wrote under its source
/// RecordId, as SEAM-05 builds a PUT's from their durability receipts.
#[derive(Clone, Debug, PartialEq)]
pub struct RecordFill {
    /// The record (a RecordDirectory `0x22` row of the batch).
    pub record_id: [u8; 16],
    /// Its placements (1..=8).
    pub placements: Vec<Placement>,
}

/// (S4.18 T4-3f-2a, plan item 5) [`stage_batch`] for a batch holding RecordDirectory `0x22` rows: each is staged as
/// its fill (`RecordDirectoryEntry::fill`: placements from `fills`, coverage and stripe none, every other field and
/// the value header verbatim). Every `0x22` row must have exactly one fill and every fill must name a `0x22` row of the
/// batch, else `BAK_REPOSITORY_INTEGRITY` and nothing is written. The batch digest stays the snapshot bytes', so a
/// re-sent batch with re-written copies is a replay that writes nothing.
///
/// # Errors
/// As [`stage_batch`]; `MD_VALUE_MALFORMED` for a fill that breaks a RecordDirectory rule.
pub async fn stage_batch_with_records<A>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    index: u32,
    frames: &[u8],
    fills: &[RecordFill],
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    Box::pin(stage_batch_inner(
        store,
        scope,
        fence,
        index,
        frames,
        Some(fills),
        None,
    ))
    .await
}

/// (S4.18 T4-3f-2b commit C) [`stage_batch_with_records`] carrying a resumed restore's `bak.restore.resumed` row,
/// emitted in the batch's own transaction when the batch writes (a replayed batch writes nothing, the row included).
///
/// # Errors
/// As [`stage_batch_with_records`].
pub async fn stage_batch_resumed<A>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    index: u32,
    frames: &[u8],
    fills: &[RecordFill],
    resumed: Option<OutboxEventDraft>,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    Box::pin(stage_batch_inner(
        store,
        scope,
        fence,
        index,
        frames,
        Some(fills),
        resumed,
    ))
    .await
}

/// The staged value of each `0x22` row of `rows` (by row index): its snapshot body filled from `fills`. With no
/// `fills` (the plain [`stage_batch`]) a `0x22` row is refused: it never enters `0x31` without placements.
fn filled_rows(
    (t, n, rd): (&TenantId, &NamespaceId, &RestoreId),
    rows: &[snapshot::Row<'_>],
    fills: Option<&[RecordFill]>,
) -> Result<BTreeMap<usize, Vec<u8>>, MdError> {
    let records = snapshot_records(t.as_bytes(), n.as_bytes(), rows).map_err(|e| {
        tracing::warn!(code = %MdError::from(e).code(), "cp-019: a staging batch's record rows do not decode");
        stage_error(StageCode::Integrity)
    })?;
    let fills = fills.unwrap_or_default();
    // SEAM-03 INV-MD-38: (T4-3f-2a) a 0x22 row is staged only filled: exactly one fill per row, none for no row
    let mut by_rid: BTreeMap<[u8; 16], &RecordFill> = BTreeMap::new();
    for f in fills {
        if by_rid.insert(f.record_id, f).is_some() {
            return Err(stage_error(StageCode::Integrity));
        }
    }
    let rids: BTreeSet<[u8; 16]> = records.iter().map(|r| r.record_id).collect();
    if rids.len() != records.len()
        || rids.len() != by_rid.len()
        || rids.iter().any(|r| !by_rid.contains_key(r))
    {
        tracing::warn!(
            records = records.len(),
            fills = fills.len(),
            "cp-019: a staging batch whose record rows and fills differ was refused"
        );
        return Err(stage_error(StageCode::Integrity));
    }
    let mut out = BTreeMap::new();
    for row in records {
        let fill = by_rid
            .get(&row.record_id)
            .ok_or_else(|| stage_error(StageCode::Integrity))?;
        let (family, tuple, _) = rows
            .get(row.index)
            .copied()
            .ok_or_else(|| stage_error(StageCode::Integrity))?;
        let mut key =
            KeyBuf::staging(t.as_bytes(), n.as_bytes(), rd.as_bytes(), family)?.finish()?;
        key.extend_from_slice(tuple);
        let (kh, _) = validate_key(&key)?;
        // SEAM-24 INV-BAK-29: the source RecordId and header verbatim (ruling Q1); only the placements are this
        // cluster's, and coverage is none (Q-S24-2)
        let body = encode_body(&row.entry.fill(fill.placements.clone())?)?;
        out.insert(row.index, encode_value(&kh, &row.header, &body)?);
    }
    Ok(out)
}

async fn stage_batch_inner<A>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    index: u32,
    frames: &[u8],
    fills: Option<&[RecordFill]>,
    resumed: Option<OutboxEventDraft>,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    let (t, n, rd) = stage_scope(scope, Some(fence))?;
    let driver = stage_driver(scope)?;
    let rows = snapshot::rows(frames).ok_or_else(|| stage_error(StageCode::Integrity))?;
    // SEAM-24 INV-BAK-07: the batch is judged before anything is read or written; (S4.18 T4-3f) an ACL row passes
    // CP-018's parse first
    check_batch_with(&rows, &t, &n, &Cp018Acl).map_err(stage_error)?;
    let mut filled = filled_rows((&t, &n, &rd), &rows, fills)?;
    let digest = batch_digest(frames);
    let mut staged = Vec::with_capacity(rows.len());
    for (i, (family, tuple, value)) in rows.iter().enumerate() {
        // SEAM-24 INV-BAK-29: the source key's tuple under this restore's own 0x31 header, the value verbatim (a
        // 0x22 row's filled, T4-3f-2a)
        let mut key =
            KeyBuf::staging(t.as_bytes(), n.as_bytes(), rd.as_bytes(), *family)?.finish()?;
        key.extend_from_slice(tuple);
        let value = filled.remove(&i).unwrap_or_else(|| value.to_vec());
        staged.push((key, value));
    }
    let count = u32::try_from(staged.len()).map_err(|_| stage_error(StageCode::Integrity))?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = stage_rows(&mut txn, (fence, &driver), index, digest, count, staged).await;
    finish_with(txn, out, "stage_batch", resumed).await
}

async fn stage_rows<T: StagingTxn>(
    txn: &mut T,
    (fence, driver): (&StageFence, &[u8; 16]),
    index: u32,
    digest: [u8; 32],
    count: u32,
    rows: Vec<(Vec<u8>, Vec<u8>)>,
) -> Result<StageWritten, MdError> {
    // SEAM-24 INV-BAK-12: (ruling R-c) a stale writer stops before it writes anything; (T4-3f-2b) so does a node
    // that does not drive the restore
    let row = check_stage(txn, fence).await?;
    check_driver(&row.record, fence, driver)?;
    let mut record = row.record;
    let cursor = cursor_of(&record)?;
    match cursor.admit(index, &digest) {
        Admit::Apply => {}
        Admit::Replay => return written(fence.restore, &record, None, true),
        Admit::Conflict => {
            tracing::warn!(
                restore = %fence.restore.to_text(),
                index,
                staged = cursor.batches,
                "cp-019: a staging batch out of turn was refused"
            );
            return Err(conflict());
        }
    }
    let next = cursor
        .advance(count, digest)
        .ok_or_else(|| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?;
    txn.stage_insert(rows).await?;
    set_cursor(&mut record, &next);
    // SEAM-03 INV-MD-12: the cursor by compare-and-set at the revision the fence read
    txn.put_if_revision(
        &RestoreRecordKey {
            restore: fence.restore,
        },
        &record,
        Some(row.revision),
    )?;
    written(fence.restore, &record, None, false)
}

/// Moves `fence`'s restore `Staging → Staged` once `report` equals its cursor (module docs "Complete").
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `BAK_RESTORE_STATE_CONFLICT` for a stale fence or a report that is not the cursor; the audit
/// closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them.
pub async fn complete_stage<A, F>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    report: &CompleteReport,
    audit: F,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    F: StagedAudit,
{
    complete_stage_resumed(store, scope, fence, report, audit, None).await
}

/// (S4.18 T4-3f-2b commit C) [`complete_stage`] carrying a resumed restore's `bak.restore.resumed` row, emitted in the
/// completion's own transaction when it writes.
///
/// # Errors
/// As [`complete_stage`].
pub async fn complete_stage_resumed<A, F>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    report: &CompleteReport,
    audit: F,
    resumed: Option<OutboxEventDraft>,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    F: StagedAudit,
{
    stage_scope(scope, Some(fence))?;
    let driver = stage_driver(scope)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = stage_complete(&mut txn, (fence, &driver), report, audit, resumed.as_ref()).await;
    finish(txn, out, "complete_stage").await
}

async fn stage_complete<T: GuardedTxn, F: StagedAudit>(
    txn: &mut T,
    (fence, driver): (&StageFence, &[u8; 16]),
    report: &CompleteReport,
    audit: F,
    resumed: Option<&OutboxEventDraft>,
) -> Result<StageWritten, MdError> {
    let key = RestoreRecordKey {
        restore: fence.restore,
    };
    let prior = txn.get_for_update::<RestoreRecord>(&key).await?;
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) only the node that drives the restore completes it (a replay included)
    if let Some(r) = &prior {
        check_driver(&r.record, fence, driver)?;
    }
    // SEAM-24 INV-BAK-12: a completion already committed at this fence, for this report, answers and writes nothing;
    // (S4.18 T4-3d, ruling M2) also once the kernel's verify moved it on to Verified at the same generation and plan
    if let Some(r) = prior
        && (fenced(&r.record, fence, RestoreRecordState::Staged)
            || fenced(&r.record, fence, RestoreRecordState::Verified))
        && report.matches(&cursor_of(&r.record)?)
    {
        return written(fence.restore, &r.record, None, true);
    }
    let row = check_stage(txn, fence).await?;
    let mut record = row.record;
    // SEAM-24 INV-BAK-12: Staged only with exactly what the record counted, never the writer's claim alone
    if !report.matches(&cursor_of(&record)?) {
        tracing::warn!(
            restore = %fence.restore.to_text(),
            "cp-019: a staging completion whose report is not the record's cursor was refused"
        );
        return Err(conflict());
    }
    let policy = policy_of(&record)?;
    let plan_digest = <[u8; 32]>::try_from(record.plan_digest.as_slice())
        .map_err(|_| malformed("restore plan_digest is not 32 bytes"))?;
    record.state = RestoreRecordState::Staged as i32;
    // SEAM-03 INV-MD-12: by compare-and-set at the revision read, the generation unchanged
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    // SEAM-18 INV-TEL-02: bak.restore.staged commits with the Staged record or not at all
    let draft = audit(&StagedFacts {
        restore: fence.restore,
        policy,
        stage_generation: fence.generation,
        plan_digest,
        batches: report.batches,
        rows: report.rows,
        chain: report.chain,
    })?;
    // SEAM-18 INV-TEL-02: (commit C) a resumed restore's row in the same emit
    let at = emit_with(txn, draft, resumed).await?;
    written(fence.restore, &record, Some(at), false)
}

/// Fails `fence`'s staging restore with the registered code `code` (module docs "Fail").
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for a code that is not a code name; `BAK_RESTORE_STATE_CONFLICT` for a
/// stale fence; the audit closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them.
pub async fn fail_staging<A, F>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    code: &str,
    audit: F,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    F: StagingFailedAudit,
{
    fail_staging_resumed(store, scope, fence, code, audit, None).await
}

/// (S4.18 T4-3f-2b commit C) [`fail_staging`] carrying a resumed restore's `bak.restore.resumed` row, emitted in the
/// Failed transition's own transaction.
///
/// # Errors
/// As [`fail_staging`].
pub async fn fail_staging_resumed<A, F>(
    store: &A,
    scope: &MetadataScope,
    fence: &StageFence,
    code: &str,
    audit: F,
    resumed: Option<OutboxEventDraft>,
) -> Result<StageWritten, MdError>
where
    A: MetadataAuthority,
    F: StagingFailedAudit,
{
    let (_, n, _) = stage_scope(scope, Some(fence))?;
    let driver = stage_driver(scope)?;
    let b = code.as_bytes();
    if !(b.first().is_some_and(u8::is_ascii_uppercase)
        && b.len() <= 64
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_'))
    {
        return Err(malformed("a staging failure names no code"));
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = stage_fail(&mut txn, n, (fence, &driver), code, audit, resumed.as_ref()).await;
    finish(txn, out, "fail_staging").await
}

async fn stage_fail<T: GuardedTxn, F: StagingFailedAudit>(
    txn: &mut T,
    n: NamespaceId,
    (fence, driver): (&StageFence, &[u8; 16]),
    code: &str,
    audit: F,
    resumed: Option<&OutboxEventDraft>,
) -> Result<StageWritten, MdError> {
    // SEAM-24 INV-BAK-12: (T4-3f-2b item 2) Staging, or Staged at the same fence (the verify re-read's refusal); never
    // a Verified restore, nor a stale or foreign fence
    let row = match txn
        .get_for_update::<RestoreRecord>(&RestoreRecordKey {
            restore: fence.restore,
        })
        .await?
    {
        Some(r)
            if fenced(&r.record, fence, RestoreRecordState::Staging)
                || fenced(&r.record, fence, RestoreRecordState::Staged) =>
        {
            r
        }
        _ => {
            tracing::warn!(
                restore = %fence.restore.to_text(),
                generation = fence.generation.get(),
                "cp-019: a staging failure on a stale fence was refused"
            );
            return Err(conflict());
        }
    };
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) only the node that drives the restore fails it (a restart's past-TTL
    // failure included)
    check_driver(&row.record, fence, driver)?;
    let mut record = row.record;
    let policy = policy_of(&record)?;
    record.state = RestoreRecordState::Failed as i32;
    code.clone_into(&mut record.failure_code);
    // SEAM-24 INV-BAK-12: (ruling Q5) staged rows are owed a discard; the head stays held until it completes
    record.discard_pending = record.staged_batches > 0;
    // (S4.18 T4-3e) the restore's quota reservation is released with its terminal state
    crate::restore_quota::release(txn, n, fence.restore, &mut record).await?;
    // SEAM-03 INV-MD-12: by compare-and-set at the revision the fence read
    txn.put_if_revision(
        &RestoreRecordKey {
            restore: fence.restore,
        },
        &record,
        Some(row.revision),
    )?;
    if !record.discard_pending {
        free_head(txn, n, fence.restore).await?;
    }
    // SEAM-18 INV-TEL-02: the failure's row commits with the Failed record or not at all
    let draft = audit(&StagingFailedFacts {
        restore: fence.restore,
        policy,
        stage_generation: fence.generation,
        code: code.to_owned(),
        discard_pending: record.discard_pending,
        batches_staged: u64::from(record.staged_batches),
    })?;
    // SEAM-18 INV-TEL-02: (commit C) a resumed restore's row in the same emit
    let at = emit_with(txn, draft, resumed).await?;
    written(fence.restore, &record, Some(at), false)
}

/// One bounded discard step of the scope's restore (module docs "Discard").
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `BAK_RESTORE_STATE_CONFLICT` for a restore that is not there; `MD_DEADLINE`; the store's
/// class. A step that fails wrote nothing; the next one resumes.
pub async fn discard_step<A>(store: &A, scope: &MetadataScope) -> Result<DiscardStep, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: StagingTxn,
{
    let (_, n, rd) = stage_scope(scope, None)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match discard_rows(&mut txn, n, rd).await {
        Ok((step, true)) => txn.commit(None).await.map(|_| step).inspect_err(|e| {
            tracing::warn!(step = "commit", op = "discard_step", code = %e.code(), err = ?e, "cp-019: a restore discard step failed");
        }),
        Ok((step, false)) => {
            let _ = txn.rollback().await;
            Ok(step)
        }
        Err(e) => {
            tracing::warn!(step = "stage", op = "discard_step", code = %e.code(), err = ?e, "cp-019: a restore discard step failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The step and whether it wrote.
async fn discard_rows<T: StagingTxn>(
    txn: &mut T,
    n: NamespaceId,
    rd: RestoreId,
) -> Result<(DiscardStep, bool), MdError> {
    let key = RestoreRecordKey { restore: rd };
    let row = txn
        .get_for_update::<RestoreRecord>(&key)
        .await?
        .ok_or_else(conflict)?;
    let mut record = row.record;
    let over = matches!(
        record.state(),
        RestoreRecordState::Failed | RestoreRecordState::Aborted
    );
    // SEAM-24 INV-BAK-12: only a restore that is over and owes a discard loses its staged rows
    if !(over && record.discard_pending) {
        let done = !record.discard_pending;
        return Ok((DiscardStep { deleted: 0, done }, false));
    }
    // SEAM-03 INV-MD-07: the gate's one range of this restore's own 0x31 header, never 0x30 or another restore
    let keys = txn.staged_keys(DISCARD_PAGE).await?;
    let deleted = u32::try_from(keys.len()).map_err(|_| malformed("discard page above u32"))?;
    txn.stage_delete(keys).await?;
    let done = deleted < DISCARD_PAGE;
    if done {
        record.discard_pending = false;
        // SEAM-03 INV-MD-12: the record and the head by compare-and-set at the revisions read
        txn.put_if_revision(&key, &record, Some(row.revision))?;
        free_head(txn, n, rd).await?;
        tracing::info!(restore = %rd.to_text(), "cp-019: a restore's staged rows are discarded; its head is freed");
    }
    Ok((DiscardStep { deleted, done }, true))
}

/// The namespace's open restore when it owes a discard (S4.18 T4-3a): what a create drains before it plans. Read under
/// the namespace's `RestoreAdmin` scope, in one read-only transaction.
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for a head naming a restore that is not there; `MD_DEADLINE`; the
/// store's class.
pub async fn pending_discard<A: MetadataAuthority>(
    store: &A,
    scope: &MetadataScope,
) -> Result<Option<RestoreId>, MdError> {
    if scope.purpose() != ScopePurpose::RestoreAdmin || scope.self_marked_commit().is_none() {
        return Err(violation());
    }
    let n = scope.namespace_id().ok_or_else(violation)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let answer = pending_of(&mut txn, n).await;
    let _ = txn.rollback().await;
    answer
}

/// (S4.18 T4-3f-2b commit C) The namespace's open restore when it is `Staging` or `Staged`: what a restart's re-drive
/// finds, read once per namespace per pass under the namespace's `RestoreAdmin` scope (storage's own grant, no actor),
/// in one read-only transaction. `None` for no open restore or one in any other state.
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for a head naming a restore that is not there; `MD_DEADLINE`; the
/// store's class: the caller skips that namespace for the pass (fail closed), never the others.
pub async fn open_staging<A: MetadataAuthority>(
    store: &A,
    scope: &MetadataScope,
) -> Result<Option<RestoreRecord>, MdError> {
    if scope.purpose() != ScopePurpose::RestoreAdmin || scope.self_marked_commit().is_none() {
        return Err(violation());
    }
    let n = scope.namespace_id().ok_or_else(violation)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let answer = open_staging_of(&mut txn, n).await;
    let _ = txn.rollback().await;
    answer
}

async fn open_staging_of<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
) -> Result<Option<RestoreRecord>, MdError> {
    let Some(head) = txn
        .get::<RestoreHead>(&RestoreHeadKey { namespace: n })
        .await?
        .and_then(|h| h.record.open)
    else {
        return Ok(None);
    };
    let open = <[u8; 16]>::try_from(head.as_slice())
        .ok()
        .and_then(|b| RestoreId::from_bytes(b).ok())
        .ok_or_else(|| malformed("restore head open is not a RestoreId"))?;
    let held = txn
        .get::<RestoreRecord>(&RestoreRecordKey { restore: open })
        .await?
        .ok_or_else(|| malformed("the restore head names a restore that is not there"))?
        .record;
    // SEAM-24 INV-BAK-12: only a restore still staging or staged is a re-drive's; a discard owed is the create's
    Ok(matches!(
        held.state(),
        RestoreRecordState::Staging | RestoreRecordState::Staged
    )
    .then_some(held))
}

async fn pending_of<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
) -> Result<Option<RestoreId>, MdError> {
    let Some(head) = txn
        .get::<RestoreHead>(&RestoreHeadKey { namespace: n })
        .await?
        .and_then(|h| h.record.open)
    else {
        return Ok(None);
    };
    let open = <[u8; 16]>::try_from(head.as_slice())
        .ok()
        .and_then(|b| RestoreId::from_bytes(b).ok())
        .ok_or_else(|| malformed("restore head open is not a RestoreId"))?;
    let held = txn
        .get::<RestoreRecord>(&RestoreRecordKey { restore: open })
        .await?
        .ok_or_else(|| malformed("the restore head names a restore that is not there"))?;
    Ok(held.record.discard_pending.then_some(open))
}

/// (S4.18 T4-3f-2a item 4, `reserve_record`; nv-stx2's Q-S03-2 (a)) The live RecordDirectory `0x22` rows at exactly
/// `keys` (one staging batch's restored RecordIds, at most [`nv_stx_backup::restore_stage::MAX_BATCH_ROWS`]) in the
/// scope's own namespace, the namespace the broker derived from the scope, by point get in one read-only transaction:
/// `Some` where a row is live. No range read.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` (not this restore's staging scope); `MD_BOUND_EXCEEDED` for more keys than one batch holds;
/// `MD_DEADLINE`; the store's class.
pub async fn live_records<A: MetadataAuthority>(
    store: &A,
    scope: &MetadataScope,
    keys: &[RecordDirectoryKey],
) -> Result<Vec<Option<RecordDirectoryEntry>>, MdError> {
    stage_scope(scope, None)?;
    if keys.len() > nv_stx_backup::restore_stage::MAX_BATCH_ROWS {
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        // SEAM-03 INV-MD-02: (Q-S03-2 (a)) one point get per restored RecordId under 0x30 0x22; the gate refuses a scan
        match txn.get::<RecordDirectoryEntry>(k).await {
            Ok(r) => out.push(r.map(|r| r.record)),
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
    }
    let _ = txn.rollback().await;
    Ok(out)
}

/// (S4.18 T4-3d) The scope's restore record now, read in one read-only transaction under its `RestoreStage` scope:
/// what the storage kernel checks a presented stage fence against before any staging call (`None`: no such record).
///
/// # Errors
/// `MD_SCOPE_VIOLATION`; `MD_DEADLINE`; the store's class.
pub async fn staging_record<A: MetadataAuthority>(
    store: &A,
    scope: &MetadataScope,
) -> Result<Option<RestoreRecord>, MdError> {
    let (_, _, rd) = stage_scope(scope, None)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let answer = txn
        .get::<RestoreRecord>(&RestoreRecordKey { restore: rd })
        .await
        .map(|r| r.map(|r| r.record));
    let _ = txn.rollback().await;
    answer
}

impl crate::authority::TikvAuthority {
    /// (S4.18 T4-3d) The scope's restore record ([`staging_record`]).
    ///
    /// # Errors
    /// As [`staging_record`].
    pub async fn restore_staging_record(
        &self,
        scope: &MetadataScope,
    ) -> Result<Option<RestoreRecord>, MdError> {
        staging_record(self, scope).await
    }

    /// (S4.18 T4-3d) Stages one batch ([`stage_batch`]).
    ///
    /// # Errors
    /// As [`stage_batch`].
    pub async fn restore_stage_batch(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
    ) -> Result<StageWritten, MdError> {
        stage_batch(self, scope, fence, index, frames).await
    }

    /// (S4.18 T4-3f-2a) Stages one batch with its records' fills ([`stage_batch_with_records`]).
    ///
    /// # Errors
    /// As [`stage_batch_with_records`].
    pub async fn restore_stage_batch_with_records(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        index: u32,
        frames: &[u8],
        fills: &[RecordFill],
        resumed: Option<OutboxEventDraft>,
    ) -> Result<StageWritten, MdError> {
        stage_batch_resumed(self, scope, fence, index, frames, fills, resumed).await
    }

    /// (S4.18 T4-3f-2a) The live `0x22` rows at `keys` ([`live_records`]).
    ///
    /// # Errors
    /// As [`live_records`].
    pub async fn restore_live_records(
        &self,
        scope: &MetadataScope,
        keys: &[RecordDirectoryKey],
    ) -> Result<Vec<Option<RecordDirectoryEntry>>, MdError> {
        live_records(self, scope, keys).await
    }

    /// (S4.18 T4-3d) Completes the staging ([`complete_stage`]).
    ///
    /// # Errors
    /// As [`complete_stage`].
    pub async fn restore_complete_stage<F: StagedAudit>(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        report: &CompleteReport,
        audit: F,
        resumed: Option<OutboxEventDraft>,
    ) -> Result<StageWritten, MdError> {
        // (commit C) boxed: over clippy's large-future bound with the resumed row
        Box::pin(complete_stage_resumed(
            self, scope, fence, report, audit, resumed,
        ))
        .await
    }

    /// (S4.18 T4-3d) Fails the staging ([`fail_staging`]).
    ///
    /// # Errors
    /// As [`fail_staging`].
    pub async fn restore_fail_staging<F: StagingFailedAudit>(
        &self,
        scope: &MetadataScope,
        fence: &StageFence,
        code: &str,
        audit: F,
        resumed: Option<OutboxEventDraft>,
    ) -> Result<StageWritten, MdError> {
        Box::pin(fail_staging_resumed(
            self, scope, fence, code, audit, resumed,
        ))
        .await
    }

    /// One bounded discard step of the scope's restore ([`discard_step`]).
    ///
    /// # Errors
    /// As [`discard_step`].
    pub async fn restore_discard_step(
        &self,
        scope: &MetadataScope,
    ) -> Result<DiscardStep, MdError> {
        discard_step(self, scope).await
    }

    /// The namespace's open restore when it owes a discard ([`pending_discard`]).
    ///
    /// # Errors
    /// As [`pending_discard`].
    pub async fn restore_pending_discard(
        &self,
        scope: &MetadataScope,
    ) -> Result<Option<RestoreId>, MdError> {
        pending_discard(self, scope).await
    }

    /// (S4.18 T4-3f-2b commit C) The namespace's open restore when it is `Staging` or `Staged` ([`open_staging`]).
    ///
    /// # Errors
    /// As [`open_staging`].
    pub async fn restore_open_staging(
        &self,
        scope: &MetadataScope,
    ) -> Result<Option<RestoreRecord>, MdError> {
        open_staging(self, scope).await
    }
}
