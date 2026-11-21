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
//! (absent: `ERR_CONCEALED_NOT_FOUND`) moves `Planned` → `Aborted` by compare-and-set, a terminal one is
//! `BAK_RESTORE_STATE_CONFLICT`; the head is cleared by compare-and-set when it names this restore; the caller's audit
//! row (`bak.restore.aborted`) and the `0x0B` record (status 200) commit with it.

use nv_stx_errors::{NvStxError, bak, err, md};
use nv_stx_metadata::authority::{
    BackupPolicyKey, CheckpointKey, GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority,
    MetadataScope, OutboxEventDraft, OutboxPosition, Record as _, RestoreHeadKey, RestoreRecordKey,
    ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::backup_state::{Checkpoint, CheckpointState};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::restore::{RestoreHead, RestoreRecord, RestoreRecordState};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, NamespaceId, RestoreId};

use crate::authority::TikvAuthority;
use crate::count_versions::within;
use crate::namespace_profile::ProfileIdempotency;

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

/// The answer of a create or an abort.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreWritten {
    pub restore: RestoreId,
    /// The record's state as written (or, for a replay, as stored now).
    pub state: RestoreRecordState,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// A replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

fn conflict() -> MdError {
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
        if !held.record.state().is_terminal() {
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

async fn emit_one<T: GuardedTxn>(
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
    // SEAM-24 INV-BAK-12: only a restore that is not over is aborted (promotion is forward-only; v1 stores Planned)
    if !matches!(
        from,
        RestoreRecordState::Planning | RestoreRecordState::Planned
    ) {
        return Err(conflict());
    }
    let policy = BackupPolicyId::from_bytes(id16(&record.policy_id, "restore policy_id")?)
        .map_err(|_| malformed("restore policy_id is not a BackupPolicyId"))?;
    record.state = RestoreRecordState::Aborted as i32;
    // SEAM-03 INV-MD-12: the record and the head by compare-and-set at the revisions read
    txn.put_if_revision(&key, &record, Some(row.revision))?;
    let head_key = RestoreHeadKey { namespace: n };
    if let Some(h) = txn.get_for_update::<RestoreHead>(&head_key).await?
        && h.record.open.as_deref() == Some(restore.as_bytes().as_slice())
    {
        txn.put_if_revision(&head_key, &RestoreHead { open: None }, Some(h.revision))?;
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
        audit: at,
        audit_event_id,
        replayed: false,
    })
}
