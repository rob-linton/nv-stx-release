//! S3.9 slice 5: one job request, the forwarded `metadata.namespace_job.create` dispatch (SEAM-17 §3.2.1), written
//! under the `JobRequestAdmin` scope (purpose 43; nv-stx5's SEAM-03 option (a) of 18 November 2026) in **one**
//! transaction, exactly:
//! - the request's Idempotency `0x0B` record (insert-if-absent), whose `commit_id` is the request's CommitId and whose
//!   `resource_id` is the job's ID;
//! - its T1 `audit.required` row (`mgt.namespace.job_requested`, SEAM-18 0x0007001C);
//! - one `job.requested` outbox event, whose `commit_id` is the request's own CommitId (never the source version's),
//!   both events in partition 0 through one `emit_all`.
//!
//! Before a new request is written, the same transaction reads (only) the source bucket's PluginBinding rows and the
//! DestinationGrant row this node publishes job outputs under, and the caller's [`JobCapability`] judges them: no
//! `job.requested` binding with a covering grant is `EXT_CAPABILITY_DENIED`, the route's 403, with nothing written.
//!
//! First of all, the same transaction decides the route's own action, `mgmt:namespaces.jobs.create` (5b review HIGH,
//! nv-stx7's SEAM-14 ruling of 19 November 2026), by the profile route's owner check
//! ([`crate::namespace_profile::owner_check_for`]): the tenant's Active root, or an Active member at its session's
//! generation holding it through a `namespace.admin` binding of this namespace, read locked; anything else is
//! `AUZ_DENIED` with nothing written. The route answers it after storage's concealed source check, so a 403 never tells
//! an invisible source from a missing one.
//!
//! No Job record is written here (option (a)): the requested feed enqueues the job from the event, under the ID this
//! answer names (`JobId` = the request's CommitId bytes). The source's visibility and the caller's read decision were
//! settled before (storage's `job_request`, the kernel's acceptance); this module trusts nothing of the request but
//! the scope the kernel's grant built.
//!
//! A replay under the same key and binding digest answers the stored job and writes nothing (no second audit row, no
//! second event); the same key with another digest is `ERR_IDEMPOTENCY_KEY_REUSED` (SEAM-20 INV-ERR-24).

use nv_stx_errors::{NvStxError, err, ext, md};
use nv_stx_metadata::authority::{
    DestinationGrantKey, GuardedTxn, IdempotencyRecordKey, MAX_SCAN_READ, MdError,
    MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition, PluginBindingKey,
    ScopePurpose, ScopedRange, TxnOptions,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::plugin_binding::{BindingSetHead, PluginBinding};
use nv_stx_types::id::{BucketId, DestinationGrantId, JobId};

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

/// What the route's 403 reads in the write's own transaction (read only; the scope gate admits nothing else of them).
#[derive(Clone, Debug, Default)]
pub struct CapabilityRows {
    /// The source bucket's PluginBinding `0x80` rows and whether the page was full; `None`: the bucket has no binding
    /// head row (and no binding).
    pub bindings: Option<(Vec<PluginBinding>, bool)>,
    /// The DestinationGrant `0x44` row the job's output would be published under; `None`: none named, or no row.
    pub grant: Option<DestinationGrant>,
}

/// The route's 403 check (nv-stx's ruling (A): only after the source is visible and the read accepted): the source
/// `bucket`, the grant this node publishes job outputs under (`None`: none) and `covers`, the caller's judgement of
/// the rows (a `job.requested` binding this node runs, and a grant that covers its output now).
pub struct JobCapability<C> {
    pub bucket: BucketId,
    pub grant: Option<DestinationGrantId>,
    pub covers: C,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Writes one job request (module docs). A new request is first checked by `capability` in the same transaction;
/// `drafts` is called only for a new request that passed it, never for a replay.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `JobRequestAdmin` scope of `idem.actor`, before anything is read.
/// - `AUZ_DENIED`: the caller is neither the tenant's Active root nor granted `mgmt:namespaces.jobs.create` by a role
///   binding of this namespace (5b review HIGH), checked first in the transaction, a replay included; nothing is
///   written.
/// - `ERR_IDEMPOTENCY_KEY_REUSED`: the key's record holds another binding digest or operation; nothing is written.
/// - `EXT_CAPABILITY_DENIED`: `capability.covers` refused the rows; nothing is written.
/// - `MD_VALUE_MALFORMED`: drafts outside the module docs' shape (another class or partition, another commit), a
///   binding row without its head, or a stored record naming no outcome; `drafts`' own refusal; `MD_CONFLICT`,
///   `MD_AMBIGUOUS_COMMIT` or the store's failure class. Nothing is written on any error.
pub async fn write_job_request<A, C, F>(
    authority: &A,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    capability: JobCapability<C>,
    drafts: F,
) -> Result<JobRequested, MdError>
where
    A: MetadataAuthority,
    C: FnOnce(&CapabilityRows) -> bool + Send,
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
    let staged = stage(&mut txn, scope, idem, commit, job, capability, drafts).await;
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

/// The capability rows of `bucket` and `grant`, read in `txn` (the same head rule as the feed's binding plan: a binding
/// row without its head is malformed, never read as unbound; SEAM-16 INV-EXT-18).
async fn capability_rows<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    grant: Option<DestinationGrantId>,
) -> Result<CapabilityRows, MdError> {
    let head = PluginBindingKey::head(bucket);
    let bindings = if txn.get::<BindingSetHead>(&head).await?.is_none() {
        let stray = txn
            .scan(&ScopedRange::<PluginBinding>::lead(&bucket), 1)
            .await?;
        if !stray.is_empty() {
            return Err(malformed("binding row without its head"));
        }
        None
    } else {
        let rows = txn
            .scan(
                &ScopedRange::<PluginBinding>::lead(&bucket).after(head),
                MAX_SCAN_READ,
            )
            .await?;
        let full = rows.len() >= usize::try_from(MAX_SCAN_READ).unwrap_or(usize::MAX);
        Some((rows.into_iter().map(|(_, v)| v.record).collect(), full))
    };
    let grant = match grant {
        Some(grant) => txn
            .get::<DestinationGrant>(&DestinationGrantKey { grant })
            .await?
            .map(|v| v.record),
        None => None,
    };
    Ok(CapabilityRows { bindings, grant })
}

async fn stage<T: GuardedTxn + Send, C, F>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &ProfileIdempotency,
    commit: nv_stx_types::id::CommitId,
    job: JobId,
    capability: JobCapability<C>,
    drafts: F,
) -> Result<(JobRequested, bool), MdError>
where
    C: FnOnce(&CapabilityRows) -> bool + Send,
    F: FnOnce() -> Result<JobRequestDrafts, MdError> + Send,
{
    // SEAM-14 INV-AUZ-62: (5b review HIGH, nv-stx7's ruling of 19 November 2026) the route's own action,
    // `mgmt:namespaces.jobs.create`, first in this transaction, as the profile route's owner check: the tenant's Active
    // root, or an Active member granted it by a namespace.admin binding of this namespace, read locked so a revoke
    // conflicts with this commit. Refused: AUZ_DENIED with nothing written (no job, event or idempotency record)
    crate::namespace_profile::owner_check_for(
        txn,
        scope,
        idem,
        nv_stx_auth::catalogue::ACTION_NAMESPACE_JOBS_CREATE,
    )
    .await?;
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
    // SEAM-16 INV-EXT-18: (the route's 403, after the source was visible and the read accepted) a new request is
    // written only while a job.requested binding this node runs and a covering grant exist, read in this transaction
    let rows = capability_rows(txn, capability.bucket, capability.grant).await?;
    if !(capability.covers)(&rows) {
        return Err(NvStxError::builder(ext::EXT_CAPABILITY_DENIED).build());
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
            // (S4.3 merge) no two-phase answer: a job request replays from its own audit and resource
            answer: Vec::new(),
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
