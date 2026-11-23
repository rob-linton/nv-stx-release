//! S4.18 T4-1b: a namespace's restore, created and aborted (SEAM-24 §3.14.2; SEAM-03 §3.6). Both run under a
//! self-marked [`ScopePurpose::RestoreAdmin`] scope whose actor is the request's (else `MD_SCOPE_VIOLATION`), each in
//! **one** transaction (the nv-stx5 ruling R8: planning is never durable on its own).
//!
//! **Create** ([`TikvAuthority::create_restore`]). The caller (storage) has resolved the selector, read the three
//! repository objects and had the kernel plan them; it passes the record in its post-planning state, `Planned` or
//! `Failed{code}`, with the kernel-minted `restore_id` (`mint_restore_id`). In one transaction:
//! 1. A replay of the request's Idempotency `0x0B` key answers the first restore (its record's state as stored);
//!    another binding digest under the key is `ERR_IDEMPOTENCY_KEY_REUSED` (the route's 409), nothing written.
//! 2. The record's policy must be the namespace's own BackupPolicy `0xB0` kind `0x01` (`ERR_CONCEALED_NOT_FOUND`; another
//!    namespace's policy is not under this key), and its Destination and repository must be that policy's (the SEAM-14
//!    condition (1): never the body's or the path's; `MD_SCOPE_VIOLATION`).
//! 3. The namespace's RestoreHead `0xB0` kind `0x0D` is read for update: an open restore that is not terminal is
//!    `BAK_RESTORE_STATE_CONFLICT` (SEAM-24 INV-BAK-12), nothing written.
//! 4. A `Planned` record is cross-checked against the same cluster's Checkpoint `0xB0` kind `0x04` it names: it must be
//!    `Accepted`, of the record's policy and sequence, with the record's manifest digest. Otherwise the record is
//!    written `Failed{BAK_REPOSITORY_INTEGRITY}` (design §3, V1's same-cluster cross-check).
//! 5. The record is inserted (insert-if-absent: the ID is fresh); a `Planned` record takes the head by compare-and-set
//!    (a concurrent create conflicts), a `Failed` one leaves the head as it is. The caller's T1 audit row
//!    (`bak.restore.created` or `.failed`, its choice by [`CreatedFacts::state`]) is emitted in partition 0 and the
//!    `0x0B` record written naming the restore (status 202).
//!
//! **Abort** ([`TikvAuthority::abort_restore`]), in one transaction: the idempotency replay as above; the record
//! (absent: `ERR_CONCEALED_NOT_FOUND`) moves `Planned`, `Validated`, `Staging` (S4.18 T4-2) or `Staged` (T4-3a) →
//! `Aborted` by compare-and-set, a terminal one is `BAK_RESTORE_STATE_CONFLICT`; the head is cleared by compare-and-set
//! when it names this restore; the caller's audit row (`bak.restore.aborted`) and the `0x0B` record (status 200) commit
//! with it. (S4.18 T4-3a, ruling Q5) A restore that staged rows is written `Aborted` with `discard_pending` and KEEPS the
//! head: [`crate::restore_stage::discard_step`] deletes its `0x31` rows in bounded steps and frees the head with the
//! last one, and a create while a discard is pending is `BAK_RESTORE_STATE_CONFLICT`.
//!
//! **Validate** ([`TikvAuthority::validate_restore`], S4.18 T4-2), in one transaction: the idempotency replay; the
//! record (absent: concealed) must be `Planned` and still bound to the plan digest the caller validated (another
//! state or digest: `BAK_RESTORE_STATE_CONFLICT`, nothing written). The caller's outcome is written by compare-and-set:
//! `Validated` (the head untouched), unless the same-cluster cross-check of step 4 above no longer holds, which writes
//! `Failed{BAK_REPOSITORY_INTEGRITY}`; or the caller's own `Failed{code}`. A `Failed` restore clears the head by
//! compare-and-set as abort does. The caller's audit row (`bak.restore.validated` or `.failed`, by
//! [`ValidatedFacts::state`]) and the `0x0B` record (status 200) commit with it.
//!
//! **Start** ([`TikvAuthority::start_restore`], S4.18 T4-2; the SEAM-24 owner's ruling R-a), in one transaction: the
//! idempotency replay (a replay never moves the generation); the record (absent: concealed) moves `Validated` →
//! `Staging` at stage generation 1, whose head must name it (else `MD_VALUE_MALFORMED`), or `Staging(g)` →
//! `Staging(g + 1)` by compare-and-set at the revision read (a resume, fencing every writer of `g`); any other state is
//! `BAK_RESTORE_STATE_CONFLICT`. The caller's `bak.restore.started` row and the `0x0B` record (status 202) commit with
//! it. (S4.18 T4-3e, V7) Every start first releases the namespace's leaked restore reservations (the backstop), and
//! `Validated → Staging` takes the restore's quota reservation of the caller's estimate (`ADM_QUOTA_EXCEEDED`: nothing
//! written); abort releases it ([`crate::restore_quota`]).
//!
//! **Stage fence** ([`check_stage`], for T4-3's staging writers, [`crate::restore_stage`]): inside the writer's own
//! transaction, the record read for update must be `Staging` at the fence's generation and plan digest; anything else is
//! `BAK_RESTORE_STATE_CONFLICT` (ruling R-c: a stale writer stops, it never refreshes). It answers the record it locked.

use core::num::NonZeroU64;

use nv_stx_backup::restore::{RestoreState, StageFence};
use nv_stx_errors::{NvStxError, bak, err, md};
use nv_stx_metadata::authority::{
    BackupPolicyKey, CheckpointKey, GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority,
    MetadataScope, OutboxEventDraft, OutboxPosition, Record as _, RestoreHeadKey, RestoreRecordKey,
    ScopePurpose, TxnOptions, Versioned,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::backup_state::{Checkpoint, CheckpointState};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::restore::{RestoreHead, RestoreRecord, RestoreRecordState};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, NamespaceId, RestoreId};

use crate::authority::TikvAuthority;
use crate::count_versions::within;
use crate::namespace_profile::ProfileIdempotency;
use crate::restore_quota::RestoreReserve;

/// The code a `Planned` record that fails the same-cluster cross-check is written with (SEAM-24 §6.1 row 17).
pub const CODE_REPOSITORY_INTEGRITY: &str = "BAK_REPOSITORY_INTEGRITY";

/// What the caller's audit row of a create names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedFacts {
    pub restore: RestoreId,
    /// `Planned` (`bak.restore.created`) or `Failed` (`bak.restore.failed`), as written.
    pub state: RestoreRecordState,
    pub policy: BackupPolicyId,
    pub resolved_seq: u64,
    /// The failure's code name when `Failed`, else empty.
    pub failure_code: String,
}

/// What the caller's audit row of an abort names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbortedFacts {
    pub restore: RestoreId,
    pub policy: BackupPolicyId,
    /// The state the abort left.
    pub from: RestoreRecordState,
}

/// The caller's audit row of one create (partition 0) and its 16-byte SEAM-18 event ID. A refusal commits nothing.
pub trait CreateAudit:
    FnOnce(&CreatedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&CreatedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> CreateAudit
    for F
{
}

/// The caller's audit row of one abort (partition 0) and its 16-byte SEAM-18 event ID.
pub trait AbortAudit:
    FnOnce(&AbortedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&AbortedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> AbortAudit
    for F
{
}

/// What the caller's audit row of a validate names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidatedFacts {
    pub restore: RestoreId,
    /// `Validated` (`bak.restore.validated`) or `Failed` (`bak.restore.failed`), as written.
    pub state: RestoreRecordState,
    pub policy: BackupPolicyId,
    pub resolved_seq: u64,
    /// The failure's code name when `Failed`, else empty.
    pub failure_code: String,
}

/// What the caller's audit row of a start names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StartedFacts {
    pub restore: RestoreId,
    pub policy: BackupPolicyId,
    /// The state the start left: `Validated` or `Staging`.
    pub from: RestoreRecordState,
    /// The stage generation written.
    pub stage_generation: NonZeroU64,
    /// The plan digest staging is bound to.
    pub plan_digest: [u8; 32],
}

/// The caller's audit row of one validate (partition 0) and its 16-byte SEAM-18 event ID.
pub trait ValidateAudit:
    FnOnce(&ValidatedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&ValidatedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send>
    ValidateAudit for F
{
}

/// The caller's audit row of one start (partition 0) and its 16-byte SEAM-18 event ID.
pub trait StartAudit:
    FnOnce(&StartedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&StartedFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> StartAudit
    for F
{
}

/// The outcome the caller's validation reached (S4.18 T4-2): the plan re-checked and V3/V5/V6 passed, or the refusal it
/// records. A V6 refusal is never passed here: it writes nothing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ValidateOutcome {
    /// Every check passed; CP-019's same-cluster cross-check runs once more.
    Validated,
    /// The registered code name the record is written `Failed` with, and the unsupported items it lists.
    Failed {
        code: String,
        unsupported: Vec<String>,
    },
}

/// The answer of a create, an abort, a validate or a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreWritten {
    pub restore: RestoreId,
    /// The record's state as written (or, for a replay, as stored now).
    pub state: RestoreRecordState,
    /// (T4-2) The record's stage generation as written (or, for a replay, as stored now).
    pub stage_generation: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// A replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

pub(crate) fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

pub(crate) fn conflict() -> MdError {
    NvStxError::builder(bak::BAK_RESTORE_STATE_CONFLICT).build()
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b).map_err(|_| malformed(why))
}

/// The scope's own namespace, under a self-marked `RestoreAdmin` scope acting as `idem`'s actor only.
fn restore_ns(scope: &MetadataScope, idem: &ProfileIdempotency) -> Result<NamespaceId, MdError> {
    // SEAM-03 INV-MD-02: only the restore scope, with its own reconcile identity and the request's actor
    if scope.purpose() != ScopePurpose::RestoreAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(violation());
    }
    match (scope.tenant_id(), scope.namespace_id()) {
        (Some(_), Some(n)) => Ok(n),
        _ => Err(violation()),
    }
}

impl TikvAuthority {
    /// Writes a planned or failed restore (module docs "Create").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for a record v1 refuses; `ERR_CONCEALED_NOT_FOUND`;
    /// `ERR_IDEMPOTENCY_KEY_REUSED`; `BAK_RESTORE_STATE_CONFLICT`; the audit closure's refusal; `MD_DEADLINE`; the
    /// store's class. Nothing is written on any of them.
    pub async fn create_restore<F: CreateAudit>(
        &self,
        scope: &MetadataScope,
        record: RestoreRecord,
        idem: &ProfileIdempotency,
        audit: F,
    ) -> Result<RestoreWritten, MdError> {
        create(self, scope, record, idem, audit).await
    }

    /// Aborts `restore` (module docs "Abort").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_CONCEALED_NOT_FOUND`; `ERR_IDEMPOTENCY_KEY_REUSED`; `BAK_RESTORE_STATE_CONFLICT`;
    /// the audit closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn abort_restore<F: AbortAudit>(
        &self,
        scope: &MetadataScope,
        restore: RestoreId,
        idem: &ProfileIdempotency,
        audit: F,
    ) -> Result<RestoreWritten, MdError> {
        abort(self, scope, restore, idem, audit).await
    }

    /// Writes a planned restore `Validated` or `Failed` (module docs "Validate", S4.18 T4-2).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED`; `ERR_CONCEALED_NOT_FOUND`; `ERR_IDEMPOTENCY_KEY_REUSED`;
    /// `BAK_RESTORE_STATE_CONFLICT`; the audit closure's refusal; `MD_DEADLINE`; the store's class. Nothing is written on
    /// any of them.
    pub async fn validate_restore<F: ValidateAudit>(
        &self,
        scope: &MetadataScope,
        ask: ValidateAsk,
        idem: &ProfileIdempotency,
        audit: F,
    ) -> Result<RestoreWritten, MdError> {
        validate(self, scope, ask, idem, audit).await
    }

    /// Moves a validated or staging restore to its next stage generation (module docs "Start", S4.18 T4-2), taking its
    /// quota reservation at `Validated → Staging` (S4.18 T4-3e, [`crate::restore_quota`]): the record's own
    /// `reserve_estimate` (field 31, S4.18 T4-3f) under `reserve`'s fresh ID.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED`; `ERR_CONCEALED_NOT_FOUND`; `ERR_IDEMPOTENCY_KEY_REUSED`;
    /// `BAK_RESTORE_STATE_CONFLICT`; `BAK_SCHEMA_UNSUPPORTED` for a validated record without field 31 (written before
    /// it); `DM_GENERATION_OVERFLOW`; `ADM_QUOTA_EXCEEDED`; the audit closure's refusal;
    /// `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn start_restore<F: StartAudit>(
        &self,
        scope: &MetadataScope,
        restore: RestoreId,
        reserve: &RestoreReserve,
        idem: &ProfileIdempotency,
        audit: F,
    ) -> Result<RestoreWritten, MdError> {
        start(self, scope, restore, reserve, idem, audit).await
    }

    /// The idempotent replay of `idem`'s key alone, read before a validate reads anything else (S4.18 T4-2; the T4-1
    /// review's M1 for this route): `Some` answers the first request, `None` when the key is unused.
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_IDEMPOTENCY_KEY_REUSED`; `MD_VALUE_MALFORMED`; `MD_DEADLINE`; the store's class.
    pub async fn restore_replay(
        &self,
        scope: &MetadataScope,
        idem: &ProfileIdempotency,
    ) -> Result<Option<RestoreWritten>, MdError> {
        replay_only(self, scope, idem).await
    }
}

/// [`TikvAuthority::restore_replay`] over any store: one read-only transaction, always rolled back.
pub(crate) async fn replay_only<A: MetadataAuthority>(
    store: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<Option<RestoreWritten>, MdError> {
    restore_ns(scope, idem)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    let answer = match txn.get::<IdempotencyRecord>(&idem_key).await {
        Ok(Some(prior)) => replay(&mut txn, &prior.record, idem).await.map(Some),
        Ok(None) => Ok(None),
        Err(e) => Err(e),
    };
    let _ = txn.rollback().await;
    answer
}

/// Commits `staged` when it wrote, rolls back otherwise.
async fn finish<T: GuardedTxn>(
    txn: T,
    staged: Result<RestoreWritten, MdError>,
    what: &'static str,
) -> Result<RestoreWritten, MdError> {
    match staged {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(w) if !w.replayed => txn.commit(None).await.map(|_| w).inspect_err(|e| {
            tracing::warn!(step = "commit", op = what, code = %e.code(), err = ?e, "cp-019: a restore write failed");
        }),
        Ok(w) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            tracing::warn!(step = "stage", op = what, code = %e.code(), err = ?e, "cp-019: a restore write failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`TikvAuthority::create_restore`] over any store.
pub(crate) async fn create<A, F>(
    store: &A,
    scope: &MetadataScope,
    record: RestoreRecord,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError>
where
    A: MetadataAuthority,
    F: CreateAudit,
{
    let n = restore_ns(scope, idem)?;
    // SEAM-03 INV-MD-38: the record names its own key; the v1 body rules run again at the put
    let key = record.self_key()?.ok_or_else(violation)?;
    // SEAM-24 INV-BAK-12: create writes Planned or Failed only (Planning is never durable; abort is its own write)
    if !matches!(
        record.state(),
        RestoreRecordState::Planned | RestoreRecordState::Failed
    ) || record.requested_by.as_slice() != idem.actor.as_bytes().as_slice()
    {
        return Err(malformed(
            "a restore create writes a Planned or Failed record of its caller",
        ));
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_create(&mut txn, scope, n, key, record, idem, audit).await;
    finish(txn, staged, "create").await
}

#[allow(clippy::too_many_arguments)]
async fn stage_create<T: GuardedTxn, F: CreateAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    n: NamespaceId,
    key: RestoreRecordKey,
    mut record: RestoreRecord,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError> {
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first restore, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    let policy_id = BackupPolicyId::from_bytes(id16(&record.policy_id, "restore policy_id")?)
        .map_err(|_| malformed("restore policy_id is not a BackupPolicyId"))?;
    // SEAM-03 INV-MD-05: another namespace's policy is not under this key: the same answer as none
    let Some(policy) = txn
        .get::<BackupPolicy>(&BackupPolicyKey { policy: policy_id })
        .await?
    else {
        return Err(concealed());
    };
    // SEAM-24 INV-BAK-21: the repository and Destination are the namespace's own live policy's, never the request's
    if policy.record.repository_id != record.repository_id
        || policy.record.dest_id != record.dest_id
    {
        return Err(violation());
    }
    let head_key = RestoreHeadKey { namespace: n };
    let (head, head_rev) = match txn.get_for_update::<RestoreHead>(&head_key).await? {
        Some(v) => (v.record, Some(v.revision)),
        None => (RestoreHead::default(), None),
    };
    // SEAM-24 INV-BAK-12: at most one non-terminal restore per namespace; a second create writes nothing
    if let Some(open) = &head.open {
        let open = RestoreId::from_bytes(id16(open, "restore head open")?)
            .map_err(|_| malformed("restore head open is not a RestoreId"))?;
        let held = txn
            .get::<RestoreRecord>(&RestoreRecordKey { restore: open })
            .await?
            .ok_or_else(|| malformed("the restore head names a restore that is not there"))?;
        // SEAM-24 INV-BAK-12: (S4.18 T4-3a, ruling Q5) a restore whose 0x31 rows are not yet discarded keeps the slot
        if !held.record.state().is_terminal() || held.record.discard_pending {
            return Err(conflict());
        }
    }
    if record.state() == RestoreRecordState::Planned && !accepted_here(txn, &record).await? {
        // SEAM-24 INV-BAK-07: (V1, same cluster) a plan whose checkpoint is not this cluster's accepted one fails
        record.state = RestoreRecordState::Failed as i32;
        CODE_REPOSITORY_INTEGRITY.clone_into(&mut record.failure_code);
    }
    let state = record.state();
    // SEAM-03 INV-MD-12: the record inserted (the kernel's fresh ID), the head taken by compare-and-set
    txn.put_if_revision(&key, &record, None)?;
    if state == RestoreRecordState::Planned {
        txn.put_if_revision(
            &head_key,
            &RestoreHead {
                open: Some(key.restore.as_bytes().to_vec()),
            },
            head_rev,
        )?;
    }
    // SEAM-18 INV-TEL-02: the request's T1 audit row commits with the record or not at all
    let (draft, audit_event_id) = audit(&CreatedFacts {
        restore: key.restore,
        state,
        policy: policy_id,
        resolved_seq: record.resolved_seq,
        failure_code: record.failure_code.clone(),
    })?;
    let at = emit_one(txn, draft).await?;
    put_idempotency(
        txn,
        scope,
        &idem_key,
        idem,
        202,
        key.restore,
        audit_event_id,
        at,
    )?;
    Ok(RestoreWritten {
        restore: key.restore,
        state,
        stage_generation: record.stage_generation,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// Whether the record's checkpoint is this cluster's `Accepted` checkpoint of its policy and sequence, with its digest.
async fn accepted_here<T: GuardedTxn>(
    txn: &mut T,
    record: &RestoreRecord,
) -> Result<bool, MdError> {
    let ck = CheckpointId::from_bytes(id16(&record.checkpoint_id, "restore checkpoint_id")?)
        .map_err(|_| malformed("restore checkpoint_id is not a CheckpointId"))?;
    let Some(c) = txn
        .get::<Checkpoint>(&CheckpointKey { checkpoint: ck })
        .await?
    else {
        return Ok(false);
    };
    let c: Checkpoint = c.record;
    Ok(c.state == CheckpointState::Accepted as i32
        && c.policy_id == record.policy_id
        && c.seq == record.resolved_seq
        && c.manifest_digest.as_deref() == Some(record.manifest_digest.as_slice()))
}

pub(crate) async fn emit_one<T: GuardedTxn>(
    txn: &mut T,
    draft: OutboxEventDraft,
) -> Result<OutboxPosition, MdError> {
    txn.emit_all(vec![draft])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))
}

#[allow(clippy::too_many_arguments)]
fn put_idempotency<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    key: &IdempotencyRecordKey,
    idem: &ProfileIdempotency,
    status: u32,
    restore: RestoreId,
    audit_event_id: [u8; 16],
    at: OutboxPosition,
) -> Result<(), MdError> {
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, naming the restore a replay answers
    txn.put_if_revision(
        key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: restore.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )
}

/// The first request's answer, from its idempotency record and the restore's record as stored now.
async fn replay<T: GuardedTxn>(
    txn: &mut T,
    r: &IdempotencyRecord,
    idem: &ProfileIdempotency,
) -> Result<RestoreWritten, MdError> {
    // SEAM-20 INV-ERR-24: the same key with another body is refused, never answered (SEAM-17's 409)
    if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
        return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
    }
    let restore = RestoreId::from_bytes(id16(&r.resource_id, "idempotency resource_id")?)
        .map_err(|_| malformed("idempotency resource_id is not a RestoreId"))?;
    let partition =
        u16::try_from(r.audit_partition).map_err(|_| malformed("audit partition above u16"))?;
    let stored = txn
        .get::<RestoreRecord>(&RestoreRecordKey { restore })
        .await?
        .ok_or_else(|| malformed("idempotency record names a restore that is not there"))?;
    Ok(RestoreWritten {
        restore,
        state: stored.record.state(),
        stage_generation: stored.record.stage_generation,
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id: id16(&r.audit_event_id, "idempotency audit_event_id")?,
        replayed: true,
    })
}

/// [`TikvAuthority::abort_restore`] over any store.
pub(crate) async fn abort<A, F>(
    store: &A,
    scope: &MetadataScope,
    restore: RestoreId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError>
where
    A: MetadataAuthority,
    F: AbortAudit,
{
    let n = restore_ns(scope, idem)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_abort(&mut txn, scope, n, restore, idem, audit).await;
    finish(txn, staged, "abort").await
}

async fn stage_abort<T: GuardedTxn, F: AbortAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    n: NamespaceId,
    restore: RestoreId,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError> {
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first abort, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    let key = RestoreRecordKey { restore };
    // SEAM-03 INV-MD-05: another namespace's restore is not under this key: the same answer as none
    let Some(row) = txn.get_for_update::<RestoreRecord>(&key).await? else {
        return Err(concealed());
    };
    let mut record = row.record;
    let from = record.state();
    // SEAM-24 INV-BAK-12: only a restore that is not over is aborted (promotion is forward-only; v1 stores Planned,
    // Validated, Staging and, S4.18 T4-3a, Staged; Verified is admitted for T4-3b)
    if !matches!(
        from,
        RestoreRecordState::Planning
            | RestoreRecordState::Planned
            | RestoreRecordState::Validated
            | RestoreRecordState::Staging
            | RestoreRecordState::Staged
            | RestoreRecordState::Verified
    ) {
        return Err(conflict());
    }
    let policy = BackupPolicyId::from_bytes(id16(&record.policy_id, "restore policy_id")?)
        .map_err(|_| malformed("restore policy_id is not a BackupPolicyId"))?;
    record.state = RestoreRecordState::Aborted as i32;
    // SEAM-24 INV-BAK-12: (S4.18 T4-3a, ruling Q5) a restore that staged rows owes their discard and keeps the head
    // until `restore_stage::discard_step` has deleted them; one that staged nothing frees the head now
    record.discard_pending = record.staged_batches > 0;
    // (S4.18 T4-3e) a restore that reached Staging releases its quota reservation with the abort (none is taken before)
    if matches!(
        from,
        RestoreRecordState::Staging | RestoreRecordState::Staged | RestoreRecordState::Verified
    ) {
        crate::restore_quota::release(txn, n, restore, &mut record).await?;
    }
    // SEAM-03 INV-MD-12: the record and the head by compare-and-set at the revisions read
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    if !record.discard_pending {
        free_head(txn, n, restore).await?;
    }
    // SEAM-18 INV-TEL-02: bak.restore.aborted commits with the Aborted record or not at all
    let (draft, audit_event_id) = audit(&AbortedFacts {
        restore,
        policy,
        from,
    })?;
    let at = emit_one(txn, draft).await?;
    put_idempotency(
        txn,
        scope,
        &idem_key,
        idem,
        200,
        restore,
        audit_event_id,
        at,
    )?;
    Ok(RestoreWritten {
        restore,
        state: RestoreRecordState::Aborted,
        stage_generation: record.stage_generation,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// [`TikvAuthority::validate_restore`] over any store.
pub(crate) async fn validate<A, F>(
    store: &A,
    scope: &MetadataScope,
    ask: ValidateAsk,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError>
where
    A: MetadataAuthority,
    F: ValidateAudit,
{
    let n = restore_ns(scope, idem)?;
    if let ValidateOutcome::Failed { code, .. } = &ask.outcome
        && !code_name(code)
    {
        return Err(malformed("a failed validate names no code"));
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_validate(&mut txn, scope, n, ask, idem, audit).await;
    finish(txn, staged, "validate").await
}

/// What a validate writes: the restore, the plan digest the caller validated and its outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidateAsk {
    pub restore: RestoreId,
    /// The record's plan digest as the caller read it and validated it.
    pub plan_digest: [u8; 32],
    pub outcome: ValidateOutcome,
}

/// Whether `code` has the SEAM-20 code-name shape `[A-Z][A-Z0-9_]{0,63}`.
fn code_name(code: &str) -> bool {
    let b = code.as_bytes();
    b.first().is_some_and(u8::is_ascii_uppercase)
        && b.len() <= 64
        && b.iter()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == b'_')
}

/// The id of `record`'s policy.
pub(crate) fn policy_of(record: &RestoreRecord) -> Result<BackupPolicyId, MdError> {
    BackupPolicyId::from_bytes(id16(&record.policy_id, "restore policy_id")?)
        .map_err(|_| malformed("restore policy_id is not a BackupPolicyId"))
}

/// Clears the namespace's head by compare-and-set when it names `restore`.
pub(crate) async fn free_head<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    restore: RestoreId,
) -> Result<(), MdError> {
    let head_key = RestoreHeadKey { namespace: n };
    if let Some(h) = txn.get_for_update::<RestoreHead>(&head_key).await?
        && h.record.open.as_deref() == Some(restore.as_bytes().as_slice())
    {
        txn.put_if_revision(&head_key, &RestoreHead { open: None }, Some(h.revision))?;
    }
    Ok(())
}

async fn stage_validate<T: GuardedTxn, F: ValidateAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    n: NamespaceId,
    ask: ValidateAsk,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError> {
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first validate, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    let key = RestoreRecordKey {
        restore: ask.restore,
    };
    // SEAM-03 INV-MD-05: another namespace's restore is not under this key: the same answer as none
    let Some(row) = txn.get_for_update::<RestoreRecord>(&key).await? else {
        return Err(concealed());
    };
    let mut record = row.record;
    // SEAM-24 INV-BAK-07: only a Planned restore still bound to the plan the caller validated is validated
    if record.state() != RestoreRecordState::Planned
        || record.plan_digest.as_slice() != ask.plan_digest.as_slice()
    {
        return Err(conflict());
    }
    let policy = policy_of(&record)?;
    match ask.outcome {
        ValidateOutcome::Validated if accepted_here(txn, &record).await? => {
            record.state = RestoreRecordState::Validated as i32;
        }
        // SEAM-24 INV-BAK-07: (V1, same cluster) a checkpoint no longer this cluster's accepted one fails the restore
        ValidateOutcome::Validated => {
            record.state = RestoreRecordState::Failed as i32;
            CODE_REPOSITORY_INTEGRITY.clone_into(&mut record.failure_code);
        }
        ValidateOutcome::Failed { code, unsupported } => {
            record.state = RestoreRecordState::Failed as i32;
            record.failure_code = code;
            if !unsupported.is_empty() {
                record
                    .dependencies
                    .get_or_insert_with(Default::default)
                    .unsupported_schemas = unsupported;
            }
        }
    }
    let state = record.state();
    // SEAM-03 INV-MD-12: the record by compare-and-set at the revision read; a failed restore frees the head
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    if state == RestoreRecordState::Failed {
        free_head(txn, n, ask.restore).await?;
    }
    // SEAM-18 INV-TEL-02: the request's T1 audit row commits with the record or not at all
    let (draft, audit_event_id) = audit(&ValidatedFacts {
        restore: ask.restore,
        state,
        policy,
        resolved_seq: record.resolved_seq,
        failure_code: record.failure_code.clone(),
    })?;
    let at = emit_one(txn, draft).await?;
    put_idempotency(
        txn,
        scope,
        &idem_key,
        idem,
        200,
        ask.restore,
        audit_event_id,
        at,
    )?;
    Ok(RestoreWritten {
        restore: ask.restore,
        state,
        stage_generation: record.stage_generation,
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// [`TikvAuthority::start_restore`] over any store.
pub(crate) async fn start<A, F>(
    store: &A,
    scope: &MetadataScope,
    restore: RestoreId,
    reserve: &RestoreReserve,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError>
where
    A: MetadataAuthority,
    F: StartAudit,
{
    let n = restore_ns(scope, idem)?;
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage_start(&mut txn, scope, n, restore, reserve, idem, audit).await;
    finish(txn, staged, "start").await
}

async fn stage_start<T: GuardedTxn, F: StartAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    n: NamespaceId,
    restore: RestoreId,
    reserve: &RestoreReserve,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RestoreWritten, MdError> {
    let idem_key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first start and never moves the generation again (R-a)
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    let key = RestoreRecordKey { restore };
    // SEAM-03 INV-MD-05: another namespace's restore is not under this key: the same answer as none
    let Some(row) = txn.get_for_update::<RestoreRecord>(&key).await? else {
        return Err(concealed());
    };
    let mut record = row.record;
    let from = record.state();
    match from {
        RestoreRecordState::Validated => {
            // SEAM-24 INV-BAK-12: a validated restore holds the namespace's head; one that does not is corrupt
            let head = txn
                .get::<RestoreHead>(&RestoreHeadKey { namespace: n })
                .await?;
            if head.and_then(|h| h.record.open).as_deref() != Some(restore.as_bytes().as_slice()) {
                return Err(malformed(
                    "a validated restore is not the namespace's open restore",
                ));
            }
        }
        RestoreRecordState::Staging => {}
        _ => return Err(conflict()),
    }
    let policy = policy_of(&record)?;
    let plan_digest = <[u8; 32]>::try_from(record.plan_digest.as_slice())
        .map_err(|_| malformed("restore plan_digest is not 32 bytes"))?;
    // SEAM-24 INV-BAK-12: (ruling R-a) every start moves to a fresh generation, fencing every writer of the old one
    let generation = nv_stx_backup::restore::next_stage_generation(record.stage_generation)
        .map_err(MdError::from)?;
    // (S4.18 T4-3e) the backstop releases a kind-12 reservation of a restore that is over (or gone); the reservation is
    // taken once, at Validated -> Staging (a resume keeps the one it holds)
    let take = if from == RestoreRecordState::Validated {
        // SEAM-21 INV-ADM-01: (S4.18 T4-3f; nv-stx2's Q-2 condition) the estimate is the recorded plan's, read from the
        // record locked here, never the caller's; a record written before field 31 is refused, never reserved at 0
        let Some(estimate) = record.reserve_estimate else {
            tracing::warn!(
                restore = %restore.to_text(),
                "cp-019: a restore start refused: its record carries no reserve estimate (written before field 31)"
            );
            return Err(NvStxError::builder(bak::BAK_SCHEMA_UNSUPPORTED).build());
        };
        Some((estimate, reserve.reservation))
    } else {
        None
    };
    if let Some(r) = crate::restore_quota::on_start(txn, n, restore, take).await? {
        record.reservation_id = r.as_bytes().to_vec();
    }
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2a, Q-S03-1) the restored records' staging lease, minted once and kept across
    // every later start (g -> g + 1), in the same transaction as the reservation
    if record.record_lease.is_empty() {
        record.record_lease = reserve.record_lease.as_bytes().to_vec();
    }
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) every start names its own node as the driver, from the scope's grant
    // (never a request field), in the same transaction as the new generation: a start on another node takes the
    // restore over through the generation fence
    let driver = scope.restore_driver().ok_or_else(violation)?;
    record.driver_node = driver.to_vec();
    record.state = RestoreRecordState::Staging as i32;
    record.stage_generation = generation.get();
    // SEAM-03 INV-MD-12: by compare-and-set at the revision read: two concurrent starts never both commit
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    // SEAM-18 INV-TEL-02: bak.restore.started commits with the Staging record or not at all
    let (draft, audit_event_id) = audit(&StartedFacts {
        restore,
        policy,
        from,
        stage_generation: generation,
        plan_digest,
    })?;
    let at = emit_one(txn, draft).await?;
    put_idempotency(
        txn,
        scope,
        &idem_key,
        idem,
        202,
        restore,
        audit_event_id,
        at,
    )?;
    Ok(RestoreWritten {
        restore,
        state: RestoreRecordState::Staging,
        stage_generation: generation.get(),
        audit: at,
        audit_event_id,
        replayed: false,
    })
}

/// The stage fence (module docs "Stage fence"): inside `txn`, whose scope is the restore's namespace, the restore must be
/// `Staging` at `fence`'s generation and plan digest. T4-3's staging writers call it before every write.
///
/// (S4.18 T4-3a) It answers the record it locked, so the writer's compare-and-set is at the revision the fence read.
///
/// # Errors
/// `BAK_RESTORE_STATE_CONFLICT` for a stale or foreign fence (an absent record included); the store's class.
pub async fn check_stage<T: GuardedTxn>(
    txn: &mut T,
    fence: &StageFence,
) -> Result<Versioned<RestoreRecord>, MdError> {
    let row = txn
        .get_for_update::<RestoreRecord>(&RestoreRecordKey {
            restore: fence.restore,
        })
        .await?;
    // SEAM-24 INV-BAK-12: (ruling R-c) a stale writer stops: only the record's own generation and plan are current
    match row {
        Some(r) if fenced(&r.record, fence, RestoreRecordState::Staging) => Ok(r),
        _ => {
            tracing::warn!(
                restore = %fence.restore.to_text(),
                generation = fence.generation.get(),
                "cp-019: a stale stage fence was refused"
            );
            Err(conflict())
        }
    }
}

/// (S4.18 T4-3f-2b) The node a `RestoreStage` scope writes as: its grant minter's NodeId (never a request field).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for a scope that names none.
pub(crate) fn stage_driver(scope: &MetadataScope) -> Result<[u8; 16], MdError> {
    scope.restore_driver().copied().ok_or_else(violation)
}

/// (S4.18 T4-3f-2b) The staging writers' driver fence, inside the writer's transaction on the record it locked: only
/// the node the record names as its driver writes the restore's staging.
///
/// # Errors
/// `BAK_RESTORE_STATE_CONFLICT` for another node, or a record that names none (unowned); nothing is written.
pub(crate) fn check_driver(
    record: &RestoreRecord,
    fence: &StageFence,
    driver: &[u8; 16],
) -> Result<(), MdError> {
    // SEAM-24 INV-BAK-12: (S4.18 T4-3f-2b) one node drives a restore: a stale or foreign writer stops in-txn
    if record.driven_by(driver) {
        return Ok(());
    }
    tracing::warn!(
        restore = %fence.restore.to_text(),
        generation = fence.generation.get(),
        owned = !record.driver_node.is_empty(),
        "cp-019: a staging write by a node that does not drive the restore was refused"
    );
    Err(conflict())
}

/// Whether `record` is in `state` at `fence`'s generation and bound to its plan digest.
pub(crate) fn fenced(
    record: &RestoreRecord,
    fence: &StageFence,
    state: RestoreRecordState,
) -> bool {
    let digest = <[u8; 32]>::try_from(record.plan_digest.as_slice()).ok();
    // the fence's own rule is Staging's; a Staged record is held to the same generation and digest
    record.state() == state
        && digest
            .is_some_and(|d| fence.is_current(RestoreState::Staging, record.stage_generation, &d))
}
