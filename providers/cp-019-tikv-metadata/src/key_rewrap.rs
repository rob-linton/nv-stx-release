//! S4.3 slices (a)+(b): the metadata half of one key-rewrap step (`POST /v1/namespaces/{namespace_id}/keys/{key_id}/
//! rewrap`, forwarded by CP-023 as `metadata.namespace_key.rewrap`). The step itself (storage's, over CP-011's
//! `rewrap_object`) writes SupersedingEnvelope `0x26` rows under per-version contexts; this module decides who may run
//! it and keeps its idempotency record and T1 audit row, in three short transactions under the `KeyRewrapAdmin` scope
//! (purpose 48, built from a kernel grant of operation `KeyRewrap`):
//!
//! - **[`decide_rewrap_step`]** (read only, rolled back): the owner check for the rewrap action
//!   (`mgmt:namespaces.keys.rewrap`; the tenant's Active root, or an Active member a `namespace.key-admin` binding of this
//!   namespace grants it; `owner_check_for`), then the actor's `0x0B` record for the key fingerprint. It lets the caller
//!   answer a replay before it reads anything else, and refuse before any rewrap work.
//! - **[`admit_rewrap_step`]**: the same owner check and record read in its own transaction; for a fresh key it inserts
//!   the `0x0B` record IN PROGRESS (status [`STATUS_ADMITTED`], no answer) and emits the caller's ONE T1 `audit.required`
//!   event (partition 0), both insert-if-absent, before any rewrap work. Two admits under one key: one commits, the
//!   other conflicts (`MD_CONFLICT`).
//! - **[`finish_rewrap_step`]**: a compare-and-set of that record, at the revision read, to status 200 with the step's
//!   answer. No audit row: the admit's is the step's one.
//!
//! The record decides every repeat of a key: another binding digest is `ERR_IDEMPOTENCY_KEY_REUSED`; the same digest
//! while in progress is `MD_CONFLICT` (retry with backoff; SEAM-20 retired `ERR_IDEMPOTENCY_IN_PROGRESS`, ordinal 19, so
//! no in-progress code exists); the same digest finished is the stored answer, with no second step and no second audit
//! row. A step whose finish never ran (a crash between admit and finish) leaves its key in progress for good; a new key
//! proceeds, which the per-record fence of the `0x26` writes makes safe.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    OutboxPosition, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::idempotency::{
    IdempotencyRecord, MAX_ANSWER_BYTES, STATUS_ADMITTED, idem_key_of,
};

use crate::bucket_admin::BucketAdminTxn;
use crate::namespace_profile::{ProfileIdempotency, owner_check_for};

/// The step's SEAM-14 action: `mgmt:` + SEAM-17 `namespaces.keys.rewrap`.
pub const ACTION: &str = nv_stx_auth::catalogue::ACTION_NAMESPACE_KEYS_REWRAP;

/// Where the step's T1 audit row sits.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RewrapAudit {
    /// The audit row's outbox position.
    pub at: OutboxPosition,
    /// The audit event's SEAM-18 event ID.
    pub event_id: [u8; 16],
}

/// What a key's record says before the step runs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RewrapAdmission {
    /// A fresh key: [`decide_rewrap_step`] read no record; [`admit_rewrap_step`] committed the record in progress and
    /// the audit row now.
    Fresh(Option<RewrapAudit>),
    /// A finished step under the same key and digest: its stored answer and its audit row; nothing runs again.
    Replay {
        /// The stored answer body.
        answer: Vec<u8>,
        /// The admit's audit row.
        audit: RewrapAudit,
    },
}

/// The step's audit event, drafted by the caller: the `audit.required` outbox draft (partition 0) and its event ID.
pub trait RewrapAuditDraft:
    FnOnce() -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce() -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> RewrapAuditDraft for F {}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

// SEAM-03 INV-MD-02: only the grant's purpose-48 scope, with its own reconcile identity and the dispatch's actor
fn scope_checked(scope: &MetadataScope, idem: &ProfileIdempotency) -> Result<(), MdError> {
    if scope.purpose() != ScopePurpose::KeyRewrapAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(code(md::MD_SCOPE_VIOLATION));
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at
    if idem.principal_state_generation == 0 {
        return Err(code(err::ERR_MALFORMED_MESSAGE));
    }
    Ok(())
}

fn record_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

/// The audit position a stored record names.
fn audit_of(r: &IdempotencyRecord) -> Result<RewrapAudit, MdError> {
    let (Ok(event_id), Ok(partition)) = (
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(malformed("idempotency record names no audit row"));
    };
    Ok(RewrapAudit {
        at: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        event_id,
    })
}

/// The owner check, then what the key's record says (module docs). `Ok(None)`: no record.
async fn check<T: BucketAdminTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<Option<RewrapAdmission>, MdError> {
    // SEAM-14 INV-AUZ-62: the owner check runs first, in this transaction, for the rewrap action (nv-stx7's condition 1)
    owner_check_for(txn, scope, idem, ACTION).await?;
    let Some(prior) = txn.get::<IdempotencyRecord>(&record_key(idem)).await? else {
        return Ok(None);
    };
    let r = prior.record;
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    if r.status == STATUS_ADMITTED {
        tracing::info!("key rewrap step: a replay of a step still in progress; refused for now");
        return Err(code(md::MD_CONFLICT));
    }
    Ok(Some(RewrapAdmission::Replay {
        audit: audit_of(&r)?,
        answer: r.answer,
    }))
}

/// The read-only pre-check (module docs): the owner check and the key's record, in a transaction that is rolled back.
/// `Fresh(None)` for an unused key.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any scope but a self-marked `KeyRewrapAdmin` one acting as `idem.actor`;
/// `ERR_MALFORMED_MESSAGE` for a principal state generation of 0 (both before anything is read); `AUZ_DENIED`;
/// `ERR_IDEMPOTENCY_KEY_REUSED`; `MD_CONFLICT` while the key's step is in progress; the store's.
pub async fn decide_rewrap_step<A>(
    authority: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
) -> Result<RewrapAdmission, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    scope_checked(scope, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = check(&mut txn, scope, idem).await;
    let _ = txn.rollback().await;
    Ok(out?.unwrap_or(RewrapAdmission::Fresh(None)))
}

/// The admit (module docs): the owner check and the key's record again, then for a fresh key the record in progress
/// and the ONE T1 audit row, committed together before any rewrap work.
///
/// # Errors
/// As [`decide_rewrap_step`]; the audit closure's refusal (nothing commits); `MD_CONFLICT` for a concurrent admit
/// under the same key; `MD_AMBIGUOUS_COMMIT`.
pub async fn admit_rewrap_step<A, F>(
    authority: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    audit: F,
) -> Result<RewrapAdmission, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
    F: RewrapAuditDraft,
{
    scope_checked(scope, idem)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = async {
        if let Some(replay) = check(&mut txn, scope, idem).await? {
            return Ok((replay, false));
        }
        // SEAM-18 INV-TEL-02: the step's T1 audit row commits with its admission, before any rewrap work
        let (draft, event_id) = audit()?;
        let at = txn.emit(draft).await?;
        let commit = scope
            .self_marked_commit()
            .ok_or_else(|| code(md::MD_SCOPE_VIOLATION))?;
        // SEAM-20 INV-ERR-24: the record in progress, insert-if-absent: a concurrent admit under the key conflicts
        txn.put_if_revision(
            &record_key(idem),
            &IdempotencyRecord {
                actor_id: idem.actor.as_bytes().to_vec(),
                key_fingerprint: idem.key_fingerprint.to_vec(),
                binding_digest: idem.binding_digest.to_vec(),
                operation: idem.operation.clone(),
                status: STATUS_ADMITTED,
                etag_revision: None,
                commit_id: commit.as_bytes().to_vec(),
                audit_event_id: event_id.to_vec(),
                audit_partition: u32::from(at.partition),
                audit_commit_order: at.commit_order,
                committed_unix_ms: idem.committed_unix_ms,
                resource_id: Vec::new(),
                answer: Vec::new(),
            },
            None,
        )?;
        Ok::<_, MdError>((
            RewrapAdmission::Fresh(Some(RewrapAudit { at, event_id })),
            true,
        ))
    }
    .await;
    match staged {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok((a, true)) => txn.commit(None).await.map(|_| a),
        Ok((a, false)) => {
            let _ = txn.rollback().await;
            Ok(a)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The finish (module docs): the key's in-progress record, compared and set at the revision read, to status 200 with
/// `answer`. A record already finished with the same answer is left as it is (a repeated finish).
///
/// # Errors
/// As [`decide_rewrap_step`]'s scope checks; `ERR_INTERNAL` for an answer over [`MAX_ANSWER_BYTES`], or no record, a
/// record of another digest or one finished with another answer (never overwritten); `MD_CONFLICT` for a concurrent
/// change of the record; `MD_AMBIGUOUS_COMMIT`.
pub async fn finish_rewrap_step<A>(
    authority: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    answer: &[u8],
) -> Result<(), MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    scope_checked(scope, idem)?;
    if answer.len() > MAX_ANSWER_BYTES {
        return Err(code(err::ERR_INTERNAL));
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let key = record_key(idem);
    let staged = async {
        let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? else {
            return Err(code(err::ERR_INTERNAL));
        };
        let r = prior.record;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(code(err::ERR_INTERNAL));
        }
        if r.status != STATUS_ADMITTED {
            return if r.answer == answer {
                Ok(false)
            } else {
                Err(code(err::ERR_INTERNAL))
            };
        }
        // SEAM-03 INV-MD-12: compare-and-set at the revision read; the audit position and commit stay the admit's
        txn.put_if_revision(
            &key,
            &IdempotencyRecord {
                status: 200,
                answer: answer.to_vec(),
                ..r
            },
            Some(prior.revision),
        )?;
        Ok(true)
    }
    .await;
    match staged {
        Ok(true) => txn.commit(None).await.map(|_| ()),
        Ok(false) => {
            let _ = txn.rollback().await;
            Ok(())
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}
