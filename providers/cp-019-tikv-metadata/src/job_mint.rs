//! S3.9 slice 5b B2: the transaction of one `job.requested` job's source-context mint, under the `JobRequestedMint`
//! scope (purpose 45; nv-stx5's SEAM-03 rulings of 18 and 19 November 2026), exactly:
//!
//! 1. the event's dedupe marker (Idempotency `0x0B`, keyed by the event alone): a marker that records a refusal answers
//!    that refusal and nothing else is read or written; one that records a mint re-decides on fresh rows (the job's
//!    context is minted again from the same binding) and writes nothing;
//! 2. point reads of the event's OutboxEvent `0x70` row and its Job `0x82` row, then locking reads (`get_for_update`)
//!    of the requester's Principal `0x04`, its tenant's TenantRecord `0x01`, its credential's Session `0x28` and the
//!    named DestinationGrant `0x44`, so a concurrent disable, suspend, revoke or grant change conflicts with this
//!    commit instead of slipping between the read and the mint;
//! 3. the caller's decision over those rows (the kernel's mint), then, for a first attempt, its T1 `audit.required`
//!    row in partition 0 (`ext.job.requested_minted`, minted or refused, SEAM-18 INV-TEL-02) and the marker recording
//!    the outcome, inserted if absent, in the same commit.
//!
//! Every key is the scope's pin (the gate refuses any other); nothing else is read or written, and nothing is
//! deleted. A retried mint therefore never writes a second audit record.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterSessionKey, DestinationGrantKey, GuardedTxn, JobKey, JobMintRecorded, MdError,
    MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition, PrincipalKey, ScopePurpose,
    TenantRecordKey, TxnOptions, job_mint_marker_key, job_mint_operation, job_mint_recorded,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::cluster_session::{ClusterSessionRecord, PrincipalRecord};
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::idempotency::IdempotencyRecord;
use nv_stx_metadata::records::job::Job;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_metadata::records::tenant_record::TenantRecord;

/// The one partition the mint's audit row takes: the namespace-level partition 0.
pub const JOB_MINT_PARTITION: u16 = 0;

/// The rows one mint reads (`None`: absent), each at the scope's pinned key.
#[derive(Clone, Debug, Default)]
pub struct JobMintRows {
    /// The `job.requested` event.
    pub event: Option<OutboxEvent>,
    /// Its Job row.
    pub job: Option<Job>,
    /// The requester's Principal row (locked).
    pub principal: Option<PrincipalRecord>,
    /// Its tenant's record (locked).
    pub tenant: Option<TenantRecord>,
    /// The POST credential's Session row (locked).
    pub session: Option<ClusterSessionRecord>,
    /// The named DestinationGrant row (locked).
    pub grant: Option<DestinationGrant>,
}

/// The first attempt's writes: its T1 audit draft and the marker's fields. Built by the caller once the outcome is
/// known and the attempt is the first.
pub struct JobMintWrite {
    /// The `audit.required` draft (partition 0, the scope's commit).
    pub audit: OutboxEventDraft,
    /// The audit event's 16-byte ID.
    pub audit_event_id: [u8; 16],
    /// The marker's binding digest (the event's binding), 32 non-zero bytes.
    pub binding_digest: [u8; 32],
    /// When the mint committed, Unix ms, > 0.
    pub committed_unix_ms: i64,
}

/// What one mint came to.
#[derive(Debug)]
pub struct JobMintAnswer<T> {
    /// The outcome: this attempt's (committed with its audit row) or the one the marker recorded.
    pub outcome: JobMintRecorded,
    /// This attempt's audit row (position and event ID); `None`: the marker already held the outcome, nothing written.
    pub audit: Option<(OutboxPosition, [u8; 16])>,
    /// The decision's value (the minted context) when the outcome is a mint and the fresh rows still mint it.
    pub value: Option<T>,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Runs one mint (module docs). `decide` judges the rows: `Ok(value)` mints, `Err(code)` refuses with that SEAM-18
/// `ExtJobMintRefusal` code, and an outer `Err` aborts the attempt (nothing written, the error returned). `write` builds the first attempt's audit row for the outcome.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `JobRequestedMint` scope with its pins, before anything is read.
/// - `MD_VALUE_MALFORMED`: a marker that records no outcome, a refusal code of 0, an audit draft of another class,
///   partition or commit; `write`'s own refusal; `MD_CONFLICT` (a concurrent change of a locked row),
///   `MD_AMBIGUOUS_COMMIT` or the store's failure class. Nothing is written on any error.
pub async fn mint_job_requested<A, D, W, T>(
    authority: &A,
    scope: &MetadataScope,
    decide: D,
    write: W,
) -> Result<JobMintAnswer<T>, MdError>
where
    A: MetadataAuthority,
    D: FnOnce(&JobMintRows) -> Result<Result<T, u8>, MdError> + Send,
    W: FnOnce(JobMintRecorded) -> Result<JobMintWrite, MdError> + Send,
    T: Send,
{
    // SEAM-03 INV-MD-02: only purpose 45's own scope, built from the feed page and the revalidated event's pins
    if scope.purpose() != ScopePurpose::JobRequestedMint {
        return Err(violation());
    }
    let pins = *scope.job_mint().ok_or_else(violation)?;
    let commit = *scope.self_marked_commit().ok_or_else(violation)?;
    let tenant = scope.tenant_id().ok_or_else(violation)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let staged = stage(&mut txn, &pins, commit, tenant, decide, write).await;
    match staged {
        Ok((answer, true)) => txn.commit(None).await.map(|_| answer),
        Ok((answer, false)) => {
            let _ = txn.rollback().await;
            Ok(answer)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<X: GuardedTxn + Send, D, W, T>(
    txn: &mut X,
    pins: &nv_stx_metadata::authority::JobMintPins,
    commit: nv_stx_types::id::CommitId,
    tenant: nv_stx_types::id::TenantId,
    decide: D,
    write: W,
) -> Result<(JobMintAnswer<T>, bool), MdError>
where
    W: FnOnce(JobMintRecorded) -> Result<JobMintWrite, MdError> + Send,
    T: Send,
    D: FnOnce(&JobMintRows) -> Result<Result<T, u8>, MdError> + Send,
{
    let marker_key = job_mint_marker_key(pins);
    let prior = match txn.get::<IdempotencyRecord>(&marker_key).await? {
        Some(m) => Some(
            job_mint_recorded(&m.record.operation).ok_or_else(|| malformed("job mint marker"))?,
        ),
        None => None,
    };
    // nv-stx5's ruling 2 (19 November 2026): a recorded refusal is answered as recorded, whatever the rows say now
    if let Some(r @ JobMintRecorded::Refused(_)) = prior {
        return Ok((
            JobMintAnswer {
                outcome: r,
                audit: None,
                value: None,
            },
            false,
        ));
    }
    let event = txn.get::<OutboxEvent>(&pins.event).await?.map(|v| v.record);
    let job = txn
        .get::<Job>(&JobKey { job: pins.job })
        .await?
        .map(|v| v.record);
    // SEAM-03 INV-MD-02: (nv-stx5's ruling (4)) the rows a revoke or suspend writes are read locked, so the mint's
    // commit conflicts with one that lands after this read
    let principal = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: pins.principal,
        })
        .await?
        .map(|v| v.record);
    let tenant_row = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await?
        .map(|v| v.record);
    let session = read_session(txn, pins).await?;
    let grant = txn
        .get_for_update::<DestinationGrant>(&DestinationGrantKey { grant: pins.grant })
        .await?
        .map(|v| v.record);
    let rows = JobMintRows {
        event,
        job,
        principal,
        tenant: tenant_row,
        session,
        grant,
    };
    // an aborted decision (the decider cannot judge now) writes nothing and is tried again
    let decided = decide(&rows)?;
    // a mint the marker already recorded writes nothing: its context is minted again only if the fresh rows allow it
    if prior == Some(JobMintRecorded::Minted) {
        return Ok((
            JobMintAnswer {
                outcome: JobMintRecorded::Minted,
                audit: None,
                value: decided.ok(),
            },
            false,
        ));
    }
    let (outcome, value) = match decided {
        Ok(v) => (JobMintRecorded::Minted, Some(v)),
        Err(0) => return Err(malformed("job mint refusal code 0")),
        Err(code) => (JobMintRecorded::Refused(code), None),
    };
    let w = write(outcome)?;
    // SEAM-03 INV-MD-30: the audit row in partition 0, of class audit.required, under the mint's own commit identity
    if w.audit.class != EventClass::AuditRequired
        || w.audit.partition != JOB_MINT_PARTITION
        || w.audit.commit_id != Some(commit)
    {
        return Err(malformed("job mint audit draft"));
    }
    // SEAM-18 INV-TEL-02: the audit row and the marker commit together with the outcome, or nothing does
    let at = txn.emit(w.audit).await?;
    txn.put_if_revision(
        &marker_key,
        &IdempotencyRecord {
            actor_id: pins.event.event.as_bytes().to_vec(),
            key_fingerprint: nv_stx_metadata::authority::JOB_MINT_FINGERPRINT.to_vec(),
            binding_digest: w.binding_digest.to_vec(),
            operation: job_mint_operation(outcome),
            status: 200,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: w.audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: w.committed_unix_ms,
            resource_id: pins.job.as_bytes().to_vec(),
            // (S4.3 merge) no two-phase answer: a dedupe marker stores none
            answer: Vec::new(),
        },
        None,
    )?;
    Ok((
        JobMintAnswer {
            outcome,
            audit: Some((at, w.audit_event_id)),
            value,
        },
        true,
    ))
}

/// The POST credential's Session `0x28` row, read locked (kept in one place: nv-stx5's ruling 1 of 19 November 2026,
/// the key is the event binding's pin alone).
async fn read_session<X: GuardedTxn + Send>(
    txn: &mut X,
    pins: &nv_stx_metadata::authority::JobMintPins,
) -> Result<Option<ClusterSessionRecord>, MdError> {
    Ok(txn
        .get_for_update::<ClusterSessionRecord>(&ClusterSessionKey {
            session_id: pins.session,
        })
        .await?
        .map(|v| v.record))
}
