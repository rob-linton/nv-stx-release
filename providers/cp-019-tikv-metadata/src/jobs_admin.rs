//! S3.9 slice 5: one job request, the forwarded `metadata.namespace_job.create` dispatch (SEAM-17 §3.2.1), written
//! under the `JobRequestAdmin` scope (purpose 43; nv-stx5's SEAM-03 option (a) of 18 November 2026) in **one**
//! transaction, exactly:
//! - the request's Idempotency `0x0B` record (insert-if-absent), whose `commit_id` is the request's CommitId and whose
//!   `resource_id` is the job's ID;
//! - its T1 `audit.required` row (`mgt.namespace.job_requested`, SEAM-18 0x0007001C);
//! - one `job.requested` outbox event, whose `commit_id` is the request's own CommitId (never the source version's),
//!   both events in partition 0 through one `emit_all`.
//!
//! No Job record is written here (option (a)): the requested feed enqueues the job from the event, under the ID this
//! answer names (`JobId` = the request's CommitId bytes). The source's visibility and the caller's read decision were
//! settled before (storage's `job_request`, the kernel's acceptance); this module trusts nothing of the request but
//! the scope the kernel's grant built.
//!
//! A replay under the same key and binding digest answers the stored job and writes nothing (no second audit row, no
//! second event); the same key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED` (SEAM-20 INV-ERR-24).

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft,
    OutboxPosition, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_types::id::JobId;

use crate::namespace_profile::ProfileIdempotency;

/// The one partition both events take: the namespace-level partition 0, as every namespace-admin write's.
pub const JOB_REQUEST_PARTITION: u16 = 0;

/// The two drafts of one request and the audit event's ID: the T1 `audit.required` row, then the `job.requested`
/// event (which carries the audit event's ID in its binding). Built by the caller once the write is certain to be new.
pub struct JobRequestDrafts {
    /// The T1 `audit.required` draft.
    pub audit: OutboxEventDraft,
    /// The audit event's 16-byte ID.
    pub audit_event_id: [u8; 16],
    /// The `job.requested` draft.
    pub requested: OutboxEventDraft,
}

/// A committed request (or the stored answer to a replay).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JobRequested {
    /// The job's ID: the request's CommitId bytes.
    pub job: JobId,
    /// The T1 audit row's position and event ID.
    pub audit: (OutboxPosition, [u8; 16]),
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Writes one job request (module docs). `drafts` is called only for a new request, never for a replay.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `JobRequestAdmin` scope of `idem.actor`, before anything is read.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key's record holds another binding digest or operation; nothing is written.
/// - `MD_VALUE_MALFORMED`: drafts outside the module docs' shape (another class or partition, another commit), or a
///   stored record naming no outcome; `drafts`' own refusal; `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` or the store's
///   failure class. Nothing is written on any error.
pub async fn write_job_request<A, F>(
    authority: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    drafts: F,
) -> Result<JobRequested, MdError>
where
    A: MetadataAuthority,
    F: FnOnce() -> Result<JobRequestDrafts, MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the grant's purpose-43 scope, with its own reconcile identity and the dispatch's actor
    if scope.purpose() != ScopePurpose::JobRequestAdmin
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(violation());
    }
    let commit = *scope.self_marked_commit().ok_or_else(violation)?;
    let job = JobId::from_bytes(*commit.as_bytes()).map_err(|_| malformed("job id"))?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, idem, commit, job, drafts).await;
    match staged {
        Ok((w, true)) => txn.commit(None).await.map(|_| w),
        Ok((w, false)) => {
            let _ = txn.rollback().await;
            Ok(w)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

fn idem_key(idem: &ProfileIdempotency) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    }
}

async fn stage<T: GuardedTxn + Send, F>(
    txn: &mut T,
    idem: &ProfileIdempotency,
    commit: nv_stx_types::id::CommitId,
    job: JobId,
    drafts: F,
) -> Result<(JobRequested, bool), MdError>
where
    F: FnOnce() -> Result<JobRequestDrafts, MdError> + Send,
{
    if let Some(prior) = txn.get::<IdempotencyRecord>(&idem_key(idem)).await? {
        let r = prior.record;
        // SEAM-20 INV-ERR-24: a key reused for another request is refused, never answered
        if r.binding_digest.as_slice() != idem.binding_digest || r.operation != idem.operation {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Ok(stored), Ok(event), Ok(partition)) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice()),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
            u16::try_from(r.audit_partition),
        ) else {
            return Err(malformed("idempotency record names no job"));
        };
        let job = JobId::from_bytes(stored).map_err(|_| malformed("job id"))?;
        return Ok((
            JobRequested {
                job,
                audit: (
                    OutboxPosition {
                        partition,
                        commit_order: r.audit_commit_order,
                    },
                    event,
                ),
                replayed: true,
            },
            false,
        ));
    }
    let d = drafts()?;
    // SEAM-03 INV-MD-30: both events in partition 0, the request's own commit identity on the job.requested event
    // (review M4 of #3006: never the source version's), one class each
    if d.audit.class != EventClass::AuditRequired
        || d.requested.class != EventClass::JobRequested
        || d.audit.partition != JOB_REQUEST_PARTITION
        || d.requested.partition != JOB_REQUEST_PARTITION
        || d.requested.commit_id != Some(commit)
    {
        return Err(malformed("job request drafts"));
    }
    // SEAM-18 INV-TEL-02: the T1 audit row and the job.requested event commit together or not at all (nv-stx7's
    // condition 1: the binding the event carries and its audit row are atomic)
    let at = txn.emit_all(vec![d.audit, d.requested]).await?;
    let audit_at = at
        .first()
        .copied()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, insert-if-absent, in the same transaction
    txn.put_if_revision(
        &idem_key(idem),
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: d.audit_event_id.to_vec(),
            audit_partition: u32::from(audit_at.partition),
            audit_commit_order: audit_at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: job.as_bytes().to_vec(),
        },
        None,
    )?;
    Ok((
        JobRequested {
            job,
            audit: (audit_at, d.audit_event_id),
            replayed: false,
        },
        true,
    ))
}
