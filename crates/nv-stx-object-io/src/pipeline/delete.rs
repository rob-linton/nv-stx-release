//! The pilot's DELETE (XO ruling R2, 6 November 2026; SEAM-14 OD-AUZ-34): the storage half of a key DELETE.
//!
//! One guarded CP-019 transaction removes the current version of a key, and commits only when both hold:
//! - the bucket is unversioned (`BucketRecord.versioning == Unversioned`), so the DELETE removes the null version and
//!   never creates a delete marker;
//! - the head's current generation is the one the DELETE token binds, so a token never removes a version it did not
//!   resolve.
//!
//! It removes the ObjectVersion, its order row and its release row, and rewrites the ObjectHead with no current version
//! (keeping the key's `last_version_seq`, which only the head holds). The manifest page, the
//! RecordDirectory entries and the payload records stay for reclamation (CP-017, not yet built). The commit carries a
//! `PublicationMarker` under the DELETE's own `CommitId`, the only reconcile identity a CP-019 write commit has
//! (SEAM-03 §3.7a, INV-MD-60): `Committed` there means "this DELETE committed". The `object.version-deleted` outbox
//! event ([`super::removed_event`]) is written only when the caller names its ID (a node running a built-in index).
//! On a bucket with a usage shard (SEAM-21 slice 2) the removed length leaves the shard's `committed` in the same
//! transaction.
//!
//! S4.6 slice 2: the bucket's versioning is the bound version-lifecycle provider's to decide
//! ([`super::versioning::delete_disposition`]). With none bound only an unversioned bucket is served (Enabled or
//! Suspended: `ERR_FEATURE_NOT_INSTALLED`, S3 501). A provider's `Marker` disposition never removes a row: the DELETE
//! writes a delete-marker version (ObjectVersion `0x11`, order `0x19` of kind DeleteMarker, release `0x81`) and makes it
//! the head's current. With a provider bound the DELETE also locks the key's bucket PolicyStripe, so a versioning
//! change that commits after this transaction's snapshot conflicts it and the loop decides again.
//!
//! S4.6 slice 3c: a DELETE whose context names a version (`versionId`) removes exactly that version and never writes a
//! marker ([`delete_named`]); a removed current version's newest live predecessor becomes current.
//!
//! S4.20 (SEAM-25 §3.8; SEAM-05 §3.14 E6): with metering on, every DELETE that commits writes ONE `metering.evidence`
//! event in its own transaction, beside the usage-counter move it makes, in the same `emit_all` as its other events
//! ([`meter`]): a removed version is "version permanently deleted" (`−L`, versions `−1`, from the length it frees,
//! [`remove_bytes`]); a marker that displaces nothing is "delete marker committed" (versions `+1`); a Suspended
//! bucket's null marker that displaces the null version is a "null-version overwrite" by a zero-length version (`−L`,
//! the bytes it frees, versions `0`). Metering off, nothing is built or written.

use nv_stx_errors::{NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectTagsKey, ObjectVersionKey, ObjectVersionOrderKey, OutboxEventDraft, PolicyStripeKey,
    PublicationMarkerKey, ScopePurpose, StripeScope, TxnOptions, VersionReleaseRowKey,
    stripe_from_digest, stripe_hash_input,
};
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion,
    ObjectVersionOrder, PolicyStripe, PublicVersionKind, PublicationMarker, ReleaseStateCode,
    Representation, VersionReleaseRow,
};
use nv_stx_types::PublicVersionSelector;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, InternalGenerationId, OutboxEventId, UploadId,
};
use nv_stx_types::name::ObjectKey;

use super::digest::{PIPELINE_DIGEST_ALG, pipeline_digest};
use super::gc_handoff::{self, AnsweredChunks, Handoff};
use super::publication::{PUBLISH_CONFLICT_RETRIES, RECORD_FORMAT_VERSION, fenced_bucket, sha256};
use super::removed_event;
use super::versioning::{DeleteDisposition, PublicVersion, VersionPolicy, delete_disposition};
use super::withdrawn_audit;
pub use super::withdrawn_audit::WithdrawActor;
use nv_stx_kernel::resources::metering::{self, DeleteFacts, LifecycleDelta, Metering};

const ORIGIN: &str = "nv-stx-object-io/pipeline.delete";

/// One DELETE of the version a DELETE token binds.
#[derive(Clone, Copy, Debug)]
pub struct DeleteRequest<'a> {
    /// The kernel-minted context of the DELETE (its scope and bucket).
    pub ctx: &'a RequestContext,
    /// The bucket the DELETE names; must be the context's.
    pub bucket: BucketId,
    /// The key.
    pub key: &'a ObjectKey,
    /// The generation the token binds: the version current when the lb resolved the DELETE.
    pub generation: InternalGenerationId,
    /// The DELETE's own commit identity, storage-minted and fresh.
    pub commit_id: CommitId,
    /// (WP-D0-13 task 6) The ID of the `gc.handoff` outbox event the DELETE commits with (SEAM-02 0x0022),
    /// kernel-minted by the caller.
    pub handoff_event_id: OutboxEventId,
    /// (S4.2 (h) follow-up) The ID of the `object.version-deleted` outbox event the DELETE commits with
    /// ([`super::removed_event`], for the built-in index consumer), kernel-minted by the caller; `None` (a node with no
    /// built-in index) writes no such event.
    pub removed_event_id: Option<OutboxEventId>,
    /// When the DELETE runs (the event's advisory time; informational, never a decision, SEAM-06 INV-LK-31).
    pub now_ns: i64,
    /// S6.23 slice D2-1 (Z′): the key's answered PUTs whose publication was given up, as `(CommitId, generation)`.
    /// Each is withdrawn (its `Abandoned` marker, expected absent) in the DELETE's own transaction, so a later replay
    /// never publishes it over the DELETE; a DELETE that does not commit withdraws none. Empty for every other caller.
    pub withdraw: &'a [(CommitId, InternalGenerationId)],
    /// (S6.23 D2-2) The IDs of each withdrawal's `io.object.withdrawn` audit event, parallel to `withdraw` (same length,
    /// same order): each withdrawal commits with its audit event.
    pub withdraw_ids: &'a [WithdrawalIds],
    /// (q79 C3b, lane nv-stx's ruling, condition 2) The chunks of each ANSWERED chunked PUT in `withdraw`, matched by
    /// commit (at most one each; every commit named must be in `withdraw`): its withdrawal emits their
    /// [`Handoff::AnsweredStagedChunks`] in the DELETE's transaction, so CP-017 retires them after it. Empty for every
    /// other caller.
    pub withdraw_chunks: &'a [AnsweredChunks],
    /// S4.6 slice 2: the bound version-lifecycle provider; `None` when none is bound (only an unversioned bucket is
    /// served).
    pub versioning: Option<&'a dyn VersionPolicy>,
    /// S4.6 slice 2: the kernel-minted generation of the delete marker a provider's `Marker` disposition writes. `None`
    /// there is a wiring fault (`ERR_INTERNAL`); unused otherwise.
    pub marker_generation: Option<InternalGenerationId>,
    /// S4.6 (SEAM-06 §3.14.2): the version DELETE's token holds `RETENTION_BYPASS` (the SEAM-14 decision allowed
    /// `s3:BypassGovernanceRetention` and the request carried the bypass header), so a GOVERNANCE retention does not
    /// protect the named version. Never a legal hold or COMPLIANCE. `false` for every other DELETE.
    pub bypass_governance: bool,
    /// (S4.19 PR-A) The node's metering switch is on (`[billing] metering_enabled`, `Metering::Enabled`): an unlimited
    /// bucket's removed bytes leave its metered counter ([`super::quota::free_metered_in`]). `false` (the default
    /// configuration) frees exactly as before ([`super::quota::free_in`]): no other usage read or write.
    pub metered: bool,
    /// (S4.20, SEAM-25 §3.8) The ID of the `metering.evidence` outbox event the DELETE commits with while `metered`
    /// (SEAM-02 0x0022), kernel-minted by the caller: required then (`ERR_INTERNAL` before any transaction otherwise)
    /// and unused when not metered.
    pub metering_event_id: Option<OutboxEventId>,
}

/// (S4.25 task 2; SEAM-16 §3.15 `MutationProposal::Delete`, INV-EXT-26/33) The job a proposed version delete runs
/// under, as [`super::publication::PublishJob`] is a derived publication's: its row and its DestinationGrant row are
/// locked in the delete's own transaction, so a cancelled or taken-over job, or a revoked grant, deletes nothing.
pub trait DeleteJob: Send + Sync + core::fmt::Debug {
    /// The job's row key.
    fn key(&self) -> nv_stx_metadata::authority::JobKey;
    /// The DestinationGrant `0x44` row that authorises the delete (SEAM-14 §3.16).
    fn grant(&self) -> nv_stx_metadata::authority::DestinationGrantKey;
    /// Admits this attempt for the job row and the grant row as it read them (both locked; `None` when absent): the
    /// caller's fence and grant checks. (S4.25 sweep) Returns the job row to write in its place, in this transaction at
    /// the revision read (as [`super::publication::PublishJob::admit`]'s), so it commits with the delete or not at all
    /// (see [`admit_delete_job_row`]); `None` writes no job row. The grant row is never written.
    ///
    /// # Errors
    /// The refusal; nothing is written and the delete ends with it (never `MD_CONFLICT`).
    fn admit(
        &self,
        row: Option<&nv_stx_metadata::records::job::Job>,
        grant: Option<&nv_stx_metadata::records::destination_grant::DestinationGrant>,
    ) -> Result<Option<nv_stx_metadata::records::job::Job>, NvStxError>;
    /// Admits this attempt for the BucketRecord it read (the fenced read): the caller's check that the bucket policy
    /// its rights decision bound is still the bucket's (SEAM-05 G2), so a policy change committed since refuses it
    /// retryably.
    ///
    /// # Errors
    /// The refusal; nothing is written.
    fn admit_bucket(&self, bucket: &BucketRecord) -> Result<(), NvStxError>;
    /// (S3.9, CT-EXT-38) As [`super::publication::PublishJob::binding_bucket`]: the bucket of the binding the job runs
    /// under, whose rows the delete reads locked and admits by [`super::publication::admit_binding_rows`]. `None` (the
    /// default) rechecks no binding.
    fn binding_bucket(&self) -> Option<nv_stx_types::id::BucketId> {
        None
    }
    /// (S3.9) The refusal of a delete whose job's binding moved past its generation (default `EXT_LEASE_FENCED`).
    fn binding_fenced(&self) -> NvStxError {
        NvStxError::builder(nv_stx_errors::ext::EXT_LEASE_FENCED).build()
    }
}

/// (S4.25 sweep) Why [`admit_delete_job_row`] refused an attempt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteJobRowRefusal {
    /// The job row is gone, not leased or running, or at another fence: cancelled or taken over.
    Fenced,
    /// The key is at or below the job's delete cursor (Job field 22, raw byte order): a key this job already handled,
    /// even if a client wrote it again since; nothing is deleted.
    Behind,
}

/// (S4.25 sweep) The fence and cursor rule of a job's proposed delete, for a [`DeleteJob::admit`], as
/// [`super::publication::admit_job_row`] is a derived publication's: only the lease at `fence` of a leased or running
/// job deletes (SEAM-16 INV-EXT-33), and only a key strictly above the job's delete cursor, so a redelivery that scans
/// again never deletes a key the job already handled. Otherwise the row to write, with `key` as its delete cursor. A
/// takeover's claim keeps field 22 (it rewrites only the lease fields), so the cursor holds under a new fence too.
///
/// # Errors
/// The refusal; the caller refuses the attempt with it.
pub fn admit_delete_job_row(
    row: Option<&nv_stx_metadata::records::job::Job>,
    fence: u64,
    key: &[u8],
) -> Result<nv_stx_metadata::records::job::Job, DeleteJobRowRefusal> {
    use nv_stx_metadata::records::job::JobState;
    let Some(row) = row.filter(|r| {
        r.fence == fence && matches!(r.job_state(), Some(JobState::Leased | JobState::Running))
    }) else {
        return Err(DeleteJobRowRefusal::Fenced);
    };
    if !row.delete_cursor.is_empty() && key <= row.delete_cursor.as_slice() {
        return Err(DeleteJobRowRefusal::Behind);
    }
    let mut next = row.clone();
    next.delete_cursor = key.to_vec();
    Ok(next)
}

/// (S4.25 task 2) What a job's proposed version delete adds to a version DELETE: its job, and the qualified time a
/// retention is judged at (`None`: unqualified, so any retention defers the delete, `LK_TIME_UNQUALIFIED`).
#[derive(Clone, Copy, Debug)]
pub struct JobDelete<'a> {
    /// The job and its grant, admitted in the transaction.
    pub job: &'a dyn DeleteJob,
    /// The time a retention is judged at.
    pub retention_now: Option<super::versioning::QualifiedTime>,
}

/// The delete marker a DELETE wrote.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrittenMarker {
    /// The marker version's generation (the request's `marker_generation`).
    pub generation: InternalGenerationId,
    /// Its public version: `null` (Suspended) or its own version ID (Enabled).
    pub version: PublicVersion,
}

/// S6.23 D2-2: the two IDs of one withdrawal's `io.object.withdrawn` audit event, kernel-minted by the caller (SEAM-02
/// 0x00A3 and 0x0022): object-io mints nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawalIds {
    /// The audit event's ID (SEAM-02 0x00A3).
    pub audit_event_id: AuditEventId,
    /// The ID of the `audit.required` outbox event carrying it (SEAM-02 0x0022).
    pub outbox_event_id: OutboxEventId,
    /// q79 C8c (nv-stx's SEAM-05 ruling (b)): for a given-up Complete, its upload and the ID of the `gc.handoff`
    /// (`CompletionRemoved`) that wakes the upload's reclaim gate in the withdrawal's own transaction, so the gate drops
    /// the hold the withdrawal's `Abandoned` marker settled. `None` for a PUT.
    pub wake: Option<(UploadId, OutboxEventId)>,
}

/// q79 C8c: the reclaim gate's wake for withdrawal `p` (a given-up Complete of an upload), committed under `commit`.
fn wake_of(
    ctx: &RequestContext,
    commit: CommitId,
    now_ns: i64,
    bucket: BucketId,
    key: &ObjectKey,
    p: &Pending,
) -> Result<Option<OutboxEventDraft>, NvStxError> {
    let Some((upload, id)) = p.ids.wake else {
        return Ok(None);
    };
    let h = Handoff::CompletionRemoved {
        bucket,
        key: key.clone(),
        generation: p.generation,
        upload,
    };
    gc_handoff::draft(ctx, id, commit, now_ns, &h)
        .map(Some)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))
}

/// S6.23 D2-2: `ids` must pair one-to-one with `list`; a caller that mints a different number is a wiring fault, refused
/// before any transaction so nothing is withdrawn without its audit record.
fn paired(
    list: &[(CommitId, InternalGenerationId)],
    ids: &[WithdrawalIds],
) -> Result<(), NvStxError> {
    if list.len() == ids.len() {
        return Ok(());
    }
    tracing::error!(
        withdrawals = list.len(),
        audit_ids = ids.len(),
        "io.delete: the withdrawals and their audit IDs differ in number; nothing is withdrawn"
    );
    Err(refuse(err::ERR_INTERNAL))
}

/// (q79 C3b) Every [`AnsweredChunks`] names a commit of `list`, at most once; otherwise a wiring fault, refused before
/// any transaction.
fn chunks_paired(
    list: &[(CommitId, InternalGenerationId)],
    chunks: &[AnsweredChunks],
) -> Result<(), NvStxError> {
    let mut seen = std::collections::HashSet::new();
    if chunks
        .iter()
        .all(|c| seen.insert(c.commit) && list.iter().any(|(w, _)| *w == c.commit))
    {
        return Ok(());
    }
    tracing::error!(
        chunked = chunks.len(),
        "io.delete: a chunked withdrawal names no listed commit, or one twice; nothing is withdrawn"
    );
    Err(refuse(err::ERR_INTERNAL))
}

/// A committed DELETE.
#[derive(Clone, Debug, PartialEq)]
pub struct DeleteOutcome {
    /// The generation removed, or (with `marker`) the one the marker made noncurrent.
    pub generation: InternalGenerationId,
    /// The commit timestamp.
    pub commit_ts: u64,
    /// The removed version's manifest root, read in the DELETE's own transaction, for CP-017's reclamation of its
    /// records after the commit (WP-D0-13 task 6). The ManifestPage and RecordDirectory rows stay until then. `None`
    /// when a marker was written (nothing was removed).
    pub manifest_root: Option<ManifestRootRef>,
    /// S4.6 slice 2: the delete marker written, when the provider's disposition was `Marker`.
    pub marker: Option<WrittenMarker>,
}

/// One attempt's result: the removed version's root, or the marker written.
type Attempted = (Option<ManifestRootRef>, Option<WrittenMarker>);

/// (S3.5 slice 2; SEAM-16 §3.17) Queues the delete of `version`'s DerivedArtifact `0x17` row in `txn`, the transaction
/// that removes the version (a versioned DELETE, or CP-017 reclaim of a superseded inline version), so a version with
/// `lineage_ref` has its row and a row has its version. A version with no lineage queues nothing. A source's own DELETE
/// never touches this row: the derived object stays, and slice 3's `LineageGuard` refuses it once a source is gone.
///
/// # Errors
/// `MD_BOUND_EXCEEDED` past the transaction's bounds.
pub(crate) fn delete_lineage_in<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    version: &ObjectVersion,
) -> Result<(), NvStxError> {
    if let Some(artifact) = version.lineage() {
        txn.delete::<nv_stx_metadata::records::derived_artifact::DerivedArtifact>(
            &nv_stx_metadata::authority::DerivedArtifactKey {
                bucket,
                key: key.clone(),
                generation,
                artifact,
            },
        )?;
    }
    Ok(())
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// The removed version's `len` bytes leave the bucket's usage in the DELETE's transaction: with metering off exactly
/// as before ([`super::quota::free_in`], a limited bucket's shard 0); with it on, an unlimited bucket's metered counter
/// too ([`super::quota::free_metered_in`]). `published` is the removed version's own `commit_id` as stored (M32: the
/// key of the UsageDelta row its PUT wrote; bytes that are not a CommitId are passed as none).
async fn free<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    len: u64,
    published: &[u8],
) -> Result<(), NvStxError> {
    // SEAM-21 INV-ADM-03: (S4.19 PR-A, XO ruling Q1) the metering-off DELETE gains no usage read or write
    if req.metered {
        let published = <[u8; 16]>::try_from(published)
            .ok()
            .and_then(|b| CommitId::from_bytes(b).ok());
        super::quota::free_metered_in(txn, req.bucket, req.commit_id, published, len).await
    } else {
        super::quota::free_in(txn, req.bucket, len).await
    }
}

/// (S4.20, SEAM-25 §3.8; SEAM-05 §3.14 E6) With metering on, the DELETE's `LifecycleDelta`, captured by the kernel
/// (`capture`: one of `resources::metering`'s DELETE captures) from values this transaction already holds (the bucket
/// owner from the BucketRecord it read with its fence, the context's actor, its own CommitId and time), queued as its
/// `metering.evidence` event with its other events, in the object's partition: emitted in the same `emit_all`, so it
/// commits exactly when the DELETE does and a rolled-back attempt leaves none (SEAM-25 §6). Metering off: nothing is
/// built or written. An owner that is not a principal, a delta the kernel refuses, or a payload SEAM-25's codec refuses
/// is `ERR_INTERNAL`: the DELETE never commits unattributed evidence, nor drops it.
fn meter(
    req: &DeleteRequest<'_>,
    owner: &[u8],
    events: &mut Vec<OutboxEventDraft>,
    capture: impl FnOnce(Metering, &DeleteFacts<'_>) -> Option<LifecycleDelta>,
) -> Result<(), NvStxError> {
    if !req.metered {
        return Ok(());
    }
    // SEAM-25 INV-BIL-23: the bucket owner pays; a record that names no principal is never billed to a guess
    <[u8; 16]>::try_from(owner)
        .ok()
        .and_then(|b| nv_stx_types::id::PrincipalId::from_bytes(b).ok())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let facts = DeleteFacts {
        bucket: req.bucket,
        owner_principal: owner,
        actor: req.ctx.principal().principal,
        commit_id: req.commit_id,
        at_ns: req.now_ns,
    };
    // SEAM-25 INV-BIL-05: one bounded record of values already held, inside the committing transaction
    let d = capture(Metering::Enabled, &facts).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let id = req
        .metering_event_id
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let ev = super::metering_event::draft(
        req.ctx,
        id,
        gc_handoff::partition(req.bucket, req.key),
        req.now_ns,
        &d,
    )
    .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    events.push(ev);
    Ok(())
}

/// A version removed for good (a key DELETE in an unversioned bucket, a DELETE naming a version): its bytes leave the
/// bucket's usage ([`free_or_defer`]) and, with metering on, its `LifecycleDelta` (SEAM-25 §3.8 "Version permanently
/// deleted") is queued ([`meter`]), both from the one `logical_length` read in this transaction, so the evidence's byte
/// delta is the counter's free byte for byte.
async fn remove_bytes<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    version: &ObjectVersion,
    acc: Option<&mut GroupAcc>,
    owner: &[u8],
    events: &mut Vec<OutboxEventDraft>,
) -> Result<(), NvStxError> {
    let len = version.logical_length;
    // SEAM-25 INV-BIL-02: (S4.20) the evidence of the free below, in the same transaction, from the same length
    meter(req, owner, events, |m, f| {
        metering::capture_version_deleted(m, f, len)
    })?;
    free_or_defer(txn, req, version, acc).await
}

/// One attempt's reads, checks and buffered deletes. Lock order: the head, then the version key, as a publication.
#[allow(
    clippy::too_many_arguments,
    reason = "the attempt's keys and outputs, one each, plus a job's rechecks"
)]
async fn attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    head_key: &ObjectHeadKey,
    version_key: &ObjectVersionKey,
    stage: &mut &'static str,
    events: &mut Vec<OutboxEventDraft>,
    stamp: OrderStamp,
    job: Option<&JobDelete<'_>>,
) -> Result<Attempted, NvStxError> {
    *stage = "bucket_read";
    // R2: a key DELETE removes the current version only in an unversioned bucket. A key DELETE's token is the same as a
    // version DELETE's for this generation, and the lb cannot see the bucket's versioning, so this decision is the one
    // that keeps a key DELETE from removing a versioned bucket's current version. With no provider, Enabled or
    // Suspended is ERR_FEATURE_NOT_INSTALLED, never a default (S4.6 slice 2, fail closed). Read in this transaction,
    // never locked: every DELETE in the bucket would otherwise queue on the one BucketRecord lock, and under load (D9
    // S1.13, after a PD/TiKV restart) a DELETE ran out of its retries on that lock alone, 503 for a key nobody else
    // touched. The versioning writer fences in-flight DELETEs through the key's stripe instead (`fence_versioning`)
    // WP-D0-13 task 5: the namespace fence (read with the BucketRecord, one round trip) and the empty writer-lock
    // read, as the PUT publication's
    let bucket = fenced_bucket(txn, req.ctx.fencing().namespace_epoch, req.bucket, req.key)
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let disposition = delete_disposition(req.versioning, bucket.record.versioning)?;
    if req.versioning.is_some() {
        *stage = "stripe_lock";
        fence_versioning(txn, req, &bucket.record).await?;
    }
    // S4.6 slice 3c: a DELETE naming a version removes that version and never writes a marker, whatever the provider's
    // disposition for a key DELETE; the refusals above (an Enabled or Suspended bucket with no provider bound or
    // answering) hold for it too
    // S4.25 task 2 (SEAM-16 INV-EXT-33, SEAM-14 §3.16): a job's proposed delete locks its job row and its grant row in
    // this transaction and is admitted on them, so a cancelled or taken-over job or a revoked grant deletes nothing
    if let Some(j) = job {
        *stage = "job_lock";
        let row = txn
            .get_for_update::<nv_stx_metadata::records::job::Job>(&j.job.key())
            .await?;
        let grant = txn
            .get_for_update::<nv_stx_metadata::records::destination_grant::DestinationGrant>(
                &j.job.grant(),
            )
            .await?;
        let next = j.job.admit(
            row.as_ref().map(|r| &r.record),
            grant.as_ref().map(|g| &g.record),
        )?;
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the job's binding generation, rechecked on its rows read locked here:
        // once a cancel has committed, the old generation's proposed delete deletes nothing
        if let (Some(bb), Some(r)) = (j.job.binding_bucket(), row.as_ref())
            && let Some(rows) =
                super::publication::job_binding_rows(&mut *txn, bb, &r.record, true).await?
            && rows.admit().is_err()
        {
            tracing::warn!(
                binding_generation = r.record.binding_generation,
                "job delete refused: the job's binding moved past its generation (cancelled)"
            );
            return Err(j.job.binding_fenced());
        }
        j.job.admit_bucket(&bucket.record)?;
        // S4.25 sweep: the job row the admit returned (its delete cursor) is written at the revision read, so it
        // commits with this delete or not at all
        if let Some(next) = next {
            txn.put_if_revision(&j.job.key(), &next, row.as_ref().map(|r| r.revision))?;
        }
    }
    attempt_key(
        txn,
        req,
        (head_key, version_key),
        stage,
        events,
        stamp,
        (&bucket.record, disposition),
        job,
        None,
    )
    .await
}

/// q193 (b): what a group transaction takes once for all its members instead of once per member: the bucket's usage
/// shard (each member's freed bytes, freed together at the end, [`super::quota::free_group_in`]), the transaction's
/// order stamp (one membership read) and the bucket's UnstampedDeleteMark (one write). `None` in a per-key DELETE: each
/// step runs in place, as before.
#[derive(Debug, Default)]
struct GroupAcc {
    /// Each member's freed version: (the member's own CommitId, the removed version's stored `commit_id`, its length).
    frees: Vec<(CommitId, Vec<u8>, u64)>,
    /// The transaction's order stamp, once a member read it ([`stamp_ts`]).
    stamp: Option<u64>,
    /// Whether a member emptied a head with no stamp in an unversioned bucket ([`mark_unstamped`] at the end).
    mark: bool,
}

/// The removed version's bytes leave the bucket's usage: now ([`free`], a per-key DELETE) or with the group's members'
/// at the group's end (`acc`, [`super::quota::free_group_in`]).
async fn free_or_defer<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    version: &ObjectVersion,
    acc: Option<&mut GroupAcc>,
) -> Result<(), NvStxError> {
    match acc {
        None => free(txn, req, version.logical_length, &version.commit_id).await,
        Some(a) => {
            a.frees.push((
                req.commit_id,
                version.commit_id.clone(),
                version.logical_length,
            ));
            Ok(())
        }
    }
}

/// One member's part of an attempt after the bucket-wide reads and locks: the head and version locks, the checks and the
/// buffered writes of its own key ([`attempt`]'s rest, unchanged). With `acc` (a group transaction) the bucket-wide
/// writes are left to the group ([`GroupAcc`]).
#[allow(
    clippy::too_many_arguments,
    reason = "the attempt's keys and outputs, one each, plus a job's rechecks and the group's accumulator"
)]
async fn attempt_key<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    (head_key, version_key): (&ObjectHeadKey, &ObjectVersionKey),
    stage: &mut &'static str,
    events: &mut Vec<OutboxEventDraft>,
    stamp: OrderStamp,
    (bucket_record, disposition): (&BucketRecord, DeleteDisposition),
    job: Option<&JobDelete<'_>>,
    mut acc: Option<&mut GroupAcc>,
) -> Result<Attempted, NvStxError> {
    if names_a_version(req) {
        return delete_named(
            txn,
            req,
            (head_key, version_key),
            stage,
            events,
            (bucket_record, job),
            acc,
        )
        .await
        .map(|root| (root, None));
    }
    // R2: only while the head's current generation is the bound one. No head, or no current version (a concurrent
    // DELETE won): IO_NOT_FOUND, which the lb answers 204, never a success for a DELETE that did not happen. Another
    // live generation (a PUT won): IO_PUBLISH_CONFLICT, so the lb resolves again (SEAM-05 INV-IO-52: never a
    // precondition failure)
    *stage = "head_lock";
    let head = match txn.get_for_update::<ObjectHead>(head_key).await? {
        None => return Err(refuse(io::IO_NOT_FOUND)),
        Some(h) if h.record.current.is_empty() => return Err(refuse(io::IO_NOT_FOUND)),
        Some(h) if h.record.current != req.generation.as_bytes().as_slice() => {
            // diagnosis of S1.13's DELETE 503s: the head names another generation than the token's (never the IDs)
            tracing::warn!(
                head_revision = h.revision,
                "DELETE refused: the head names another generation than the one the lb resolved"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        Some(h) => h,
    };
    if let DeleteDisposition::Marker(kind) = disposition {
        // a marker removes nothing, so the current version is not read; a marker already current is not found (the lb
        // answers 204), the same as a key with no current version
        if h_is_marker(&head.record) {
            return Err(refuse(io::IO_NOT_FOUND));
        }
        *stage = "marker_write";
        return write_marker(
            txn,
            req,
            head_key,
            (&head, &bucket_record.owner_principal),
            kind,
            events,
            acc,
        )
        .await
        .map(|m| (None, Some(m)));
    }
    *stage = "version_lock";
    let version = txn
        .get_for_update::<ObjectVersion>(version_key)
        .await?
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // SEAM-05 INV-IO-33: the destructive gate on the version this DELETE removes, read above in this transaction
    // (SEAM-03 R5 condition 3, INV-MD-44/45)
    super::versioning::removal_gate(req.versioning, &version.record.provider_attachment, false)?;
    // SEAM-21 INV-ADM-03: (owner ruling R7) the removed version's bytes leave a limited bucket's usage in this
    // transaction (a bucket with no shard was never counted and writes nothing)
    *stage = "quota_free";
    remove_bytes(
        txn,
        req,
        &version.record,
        acc.as_deref_mut(),
        &bucket_record.owner_principal,
        events,
    )
    .await?;
    // The head stays, with no current version: it holds the key's only `last_version_seq`, so the next PUT takes the
    // next order row, never one an older overwritten version still holds (an unversioned overwrite keeps those rows).
    // SEAM-05 INV-IO-45: S6.23 (XO ruling on Q4), the DELETE's order stamp, its transaction's PD TSO, so an answered
    // one-sync PUT published late is ordered against this DELETE (G3 `HeadOlderThan`): older loses, newer publishes.
    // Only where the md.cleared_at gate is open and still at this transaction's membership revision (C1). q193 (b): a
    // group transaction reads it once, for every member (one transaction, one TSO, one membership revision)
    let cleared_at_tso = match acc.as_deref_mut() {
        None => stamp_ts(txn, stamp).await?,
        Some(a) => match a.stamp {
            Some(s) => s,
            None => {
                let s = stamp_ts(txn, stamp).await?;
                a.stamp = Some(s);
                s
            }
        },
    };
    // SEAM-05 INV-IO-45: S6.23 (b2), an unversioned DELETE that empties the head with no stamp marks its bucket in this
    // transaction, so a released node's late publication of an answer it cannot order is held. q193 (b): in a group
    // transaction the bucket's one mark is written once, at its end, for every member that needs it
    if cleared_at_tso == 0
        && bucket_record.versioning
            == nv_stx_metadata::records::policy_state::Versioning::Unversioned as i32
    {
        *stage = "delete_mark";
        match acc {
            None => {
                mark_unstamped(txn, req.bucket, stamp.mark_window_ms()).await?;
            }
            Some(a) => a.mark = true,
        }
    }
    // R8: a head without current carries no kind, summary or manifest; its revision is the stored one + 1
    let emptied = ObjectHead {
        current: Vec::new(),
        current_kind: 0,
        last_version_seq: head.record.last_version_seq,
        null_version: Vec::new(),
        manifest_root: None,
        summary: None,
        head_revision: head
            .revision
            .checked_add(1)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        last_commit_id: req.commit_id.as_bytes().to_vec(),
        payload_inline: false,
        cleared_at_tso,
    };
    txn.put_if_revision::<ObjectHead>(head_key, &emptied, Some(head.revision))?;
    txn.delete::<ObjectVersion>(version_key)?;
    txn.delete::<ObjectVersionOrder>(&ObjectVersionOrderKey {
        bucket: req.bucket,
        key: req.key.clone(),
        version_seq: version.record.version_seq,
    })?;
    txn.delete::<VersionReleaseRow>(&VersionReleaseRowKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    })?;
    // S4.6: the removed version's ObjectTags 0x15 row goes with it (none, or one per version), never left behind
    txn.delete::<ObjectTags>(&ObjectTagsKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    })?;
    // S3.5 slice 2: and so does a derived version's lineage row
    delete_lineage_in(txn, req.bucket, req.key, req.generation, &version.record)?;
    // WP-D0-13 task 6 (XO ruling, 7 November 2026): the durable handoff of the removed version commits with the
    // DELETE, carrying its root (the version row is gone afterwards); its partition head is locked last (OD-MD-06).
    // design v2 H1: a Complete's version (linked, field 23) owns no record, so it hands off its upload instead of a
    // root: the parts are the upload's, reclaimed only by the upload-level gate once no completion's version exists
    let link = version
        .record
        .upload_link()
        .and_then(|u| UploadId::from_bytes(u).ok());
    if let Some(root) = &version.record.manifest_root {
        let h = match link {
            Some(upload) => Handoff::CompletionRemoved {
                bucket: req.bucket,
                key: req.key.clone(),
                generation: req.generation,
                upload,
            },
            None => Handoff::Deleted {
                bucket: req.bucket,
                key: req.key.clone(),
                generation: req.generation,
                root: root.clone(),
            },
        };
        let ev = gc_handoff::draft(req.ctx, req.handoff_event_id, req.commit_id, req.now_ns, &h)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // S6.23 D2-2: emitted with the withdrawals' audit events in one `emit_all` (one partition head read, so the
        // events take consecutive orders; a second `emit` would claim the order this one took)
        events.push(ev);
    }
    // S4.2 (h) follow-up: with a built-in index, the removed version's content type and length commit with the DELETE
    // (the version row is gone afterwards), so the index consumer removes its entries; the same partition as the
    // handoff, so one head read for both (queued here, emitted by the caller with the withdrawals' audit events)
    if let Some(id) = req.removed_event_id {
        let r = removed_event::Removed {
            bucket: req.bucket,
            key: req.key.clone(),
            generation: req.generation,
            length: version.record.logical_length,
            content_type: version.record.content_type.clone(),
        };
        let ev = removed_event::draft(req.ctx, id, req.commit_id, req.now_ns, &r)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        events.push(ev);
    }
    // the head was read for update, so a concurrent PUT conflicts this commit and the loop re-evaluates both checks
    Ok((version.record.manifest_root, None))
}

fn h_is_marker(head: &ObjectHead) -> bool {
    head.current_kind == EntryKind::DeleteMarker as i32
}

/// How many order rows one probe for a removed current version's successor reads in one round trip.
const SUCCESSOR_BATCH: u64 = 128;

/// S4.6 slice 3c: the DELETE names a version (`versionId` = a token or `null`): the kernel-minted context carries the
/// selector the request named, bound into its capability (SEAM-02 0.33), never a field the caller sets beside it.
fn names_a_version(req: &DeleteRequest<'_>) -> bool {
    matches!(
        req.ctx.selector(),
        Some(PublicVersionSelector::Id(_) | PublicVersionSelector::Null)
    )
}

fn generation_of(bytes: &[u8]) -> Result<InternalGenerationId, NvStxError> {
    <[u8; 16]>::try_from(bytes)
        .ok()
        .and_then(|b| InternalGenerationId::from_bytes(b).ok())
        .ok_or_else(|| refuse(err::ERR_INTERNAL))
}

/// A version a client can see under its key (3b's listing rule): a `Versioned` one, or the head's null version.
/// Anything else is a superseded null version awaiting reclamation.
pub(crate) fn is_live(v: &ObjectVersion, null_version: &[u8]) -> bool {
    match PublicVersionKind::try_from(v.public_version) {
        Ok(PublicVersionKind::Versioned) => true,
        _ => !null_version.is_empty() && v.generation == null_version,
    }
}

/// S4.6 slice 3c (SEAM-05 §3.19 "Permanent version deletion"): removes the version the token binds, in the same
/// transaction shape as a key DELETE (head, then version, both locked).
/// - The version must be one the client can see, as the selector named it: `Id(t)` a `Versioned` version, `null` the
///   head's null version. Otherwise (absent, removed by a concurrent DELETE, or a superseded null version)
///   `IO_NOT_FOUND`, and nothing is written.
/// - A version carrying a provider attachment (R5, field 64: the provider-owned state Object Lock and retention live
///   in) is removed only while a bound provider that declares attachments answers: none bound or not declaring is
///   `ERR_FEATURE_NOT_INSTALLED`, one not answering `ERR_PROVIDER_UNAVAILABLE`; nothing is written (the 3c lock
///   condition, fail closed).
/// - Its ObjectVersion, order and release rows go; its manifest is handed to reclamation as a key DELETE's is.
/// - The head is rewritten with a new revision, so every DELETE of any version of the key serialises on it. If the
///   removed version was current, the newest live version older than it becomes current (a delete marker included); if
///   none is left, the head has no current version. If it was the null version, the head names none.
#[allow(
    clippy::too_many_arguments,
    reason = "the attempt's keys and outputs, one each, plus a job's rechecks and the group's accumulator"
)]
async fn delete_named<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    (head_key, version_key): (&ObjectHeadKey, &ObjectVersionKey),
    stage: &mut &'static str,
    events: &mut Vec<OutboxEventDraft>,
    (bucket_record, job): (&BucketRecord, Option<&JobDelete<'_>>),
    acc: Option<&mut GroupAcc>,
) -> Result<Option<ManifestRootRef>, NvStxError> {
    *stage = "head_lock";
    let head = txn
        .get_for_update::<ObjectHead>(head_key)
        .await?
        .ok_or_else(|| refuse(io::IO_NOT_FOUND))?;
    *stage = "version_lock";
    let version = txn
        .get_for_update::<ObjectVersion>(version_key)
        .await?
        .ok_or_else(|| refuse(io::IO_NOT_FOUND))?;
    let generation = req.generation.as_bytes().as_slice();
    let named_null = !head.record.null_version.is_empty() && head.record.null_version == generation;
    let as_named = match req.ctx.selector() {
        Some(PublicVersionSelector::Id(_)) => {
            PublicVersionKind::try_from(version.record.public_version)
                == Ok(PublicVersionKind::Versioned)
        }
        Some(PublicVersionSelector::Null) => named_null,
        _ => false,
    };
    if !as_named || !is_live(&version.record, &head.record.null_version) {
        return Err(refuse(io::IO_NOT_FOUND));
    }
    // S4.25 task 2: a job's proposal deletes only the version still current, read and locked in this transaction (a
    // version written since the job resolved it refuses the delete: never on a stale version)
    if job.is_some() && head.record.current != generation {
        return Err(refuse(io::IO_PRECONDITION_FAILED));
    }
    // SEAM-05 INV-IO-33: the destructive gate (SEAM-03 R5 condition 3, INV-MD-44/45): the version's field 64, read in
    // this transaction, is removed only when the provider owning it admits it (a legal hold ON never is); provider
    // state with no owner bound fails closed, as 3c's lock condition did. SEAM-06 §3.14.2: only a verified
    // RETENTION_BYPASS token lifts a GOVERNANCE retention here (the provider decides; a hold or COMPLIANCE never).
    // S4.25 task 2: a job's proposal never bypasses, and its retention is judged at the job's qualified time (a
    // retention not definitely past protects; unqualified time defers)
    match job {
        Some(j) => super::versioning::removal_gate_at(
            req.versioning,
            &version.record.provider_attachment,
            j.retention_now,
        )?,
        None => super::versioning::removal_gate(
            req.versioning,
            &version.record.provider_attachment,
            req.bypass_governance,
        )?,
    }
    // SEAM-21 INV-ADM-03: (owner ruling R7, as the key DELETE above) the removed version's bytes leave a limited
    // bucket's usage in this transaction; a versioned bucket counts every version (`quota::net_delta`), so without this
    // a permanent version delete would leave its bytes counted for good (a marker's length is 0). q193 (b): in a group
    // transaction, freed with the other members' at the group's end, the shard locked once
    *stage = "quota_free";
    remove_bytes(
        txn,
        req,
        &version.record,
        acc,
        &bucket_record.owner_principal,
        events,
    )
    .await?;
    let null_version = if named_null {
        Vec::new()
    } else {
        head.record.null_version.clone()
    };
    let head_revision = head
        .revision
        .checked_add(1)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let next = if head.record.current == generation {
        *stage = "successor_read";
        match successor(txn, req, version.record.version_seq, &null_version).await? {
            // R8: a current version's head has its summary; a marker's has no length, ETag or manifest
            Some(s) => ObjectHead {
                current: s.generation.clone(),
                current_kind: s.kind,
                last_version_seq: head.record.last_version_seq,
                null_version,
                manifest_root: s.manifest_root.clone(),
                summary: Some(HeadSummary {
                    logical_length: s.logical_length,
                    etag: s.etag.clone(),
                    last_modified_ns: s.committed_at_ns,
                    storage_class: 1,
                    // S6.23 A2: the version row does not say whether its stamp was a raw TSO, so the key's next
                    // one-sync PUT takes two-sync
                    tso_ordered: false,
                }),
                head_revision,
                last_commit_id: req.commit_id.as_bytes().to_vec(),
                payload_inline: !s.inline_payload.is_empty(),
                cleared_at_tso: 0,
            },
            // the key's last version: the head stays with no current version, holding `last_version_seq` (R8)
            None => ObjectHead {
                current: Vec::new(),
                current_kind: 0,
                last_version_seq: head.record.last_version_seq,
                null_version: Vec::new(),
                manifest_root: None,
                summary: None,
                head_revision,
                last_commit_id: req.commit_id.as_bytes().to_vec(),
                payload_inline: false,
                // a version DELETE (a versioned bucket, where no one-sync PUT is answered) orders nothing
                cleared_at_tso: 0,
            },
        }
    } else {
        ObjectHead {
            null_version,
            head_revision,
            last_commit_id: req.commit_id.as_bytes().to_vec(),
            ..head.record.clone()
        }
    };
    *stage = "version_delete";
    txn.put_if_revision::<ObjectHead>(head_key, &next, Some(head.revision))?;
    txn.delete::<ObjectVersion>(version_key)?;
    txn.delete::<ObjectVersionOrder>(&ObjectVersionOrderKey {
        bucket: req.bucket,
        key: req.key.clone(),
        version_seq: version.record.version_seq,
    })?;
    txn.delete::<VersionReleaseRow>(&VersionReleaseRowKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    })?;
    // as a key DELETE (#1665): the removed version's ObjectTags 0x15 row goes with it, never left behind (reclaim stops
    // once the version row is gone, so nothing would remove it later)
    txn.delete::<ObjectTags>(&ObjectTagsKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    })?;
    // S3.5 slice 2: and so does a derived version's lineage row
    delete_lineage_in(txn, req.bucket, req.key, req.generation, &version.record)?;
    // as a key DELETE: the removed version's handoff (a marker has no manifest, so none); a Complete's version (linked,
    // field 23; only ever a null version) owns no record, so it hands off its upload, never its root (design v2 H1):
    // only the upload-level gate retires its parts, the unlisted ones included
    // (S6.23 D2-2) queued, not emitted: the caller emits it with the withdrawals' audit events in one `emit_all`
    if let Some(root) = &version.record.manifest_root {
        let link = version
            .record
            .upload_link()
            .and_then(|u| UploadId::from_bytes(u).ok());
        let h = match link {
            Some(upload) => Handoff::CompletionRemoved {
                bucket: req.bucket,
                key: req.key.clone(),
                generation: req.generation,
                upload,
            },
            None => Handoff::Deleted {
                bucket: req.bucket,
                key: req.key.clone(),
                generation: req.generation,
                root: root.clone(),
            },
        };
        let ev = gc_handoff::draft(req.ctx, req.handoff_event_id, req.commit_id, req.now_ns, &h)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        events.push(ev);
    }
    Ok(version.record.manifest_root)
}

/// SEAM-05 INV-IO-33: the destructive gate on the key's null version `prior`, which a Suspended publication or a null
/// marker displaces (its row read in the caller's transaction; an absent row has no lock state left to protect).
/// Answers the row it read and admitted (`None`: absent), so a null marker frees the displaced version's bytes from the
/// same read (S4.20 finding 5).
///
/// # Errors
/// [`super::versioning::removal_gate`]'s, and any store error.
pub(crate) async fn null_version_gate<T: GuardedTxn + Send>(
    txn: &mut T,
    versioning: Option<&dyn VersionPolicy>,
    bucket: BucketId,
    key: &ObjectKey,
    prior: InternalGenerationId,
) -> Result<Option<ObjectVersion>, NvStxError> {
    let key = ObjectVersionKey {
        bucket,
        key: key.clone(),
        generation: prior,
    };
    match txn.get::<ObjectVersion>(&key).await? {
        Some(v) => {
            super::versioning::removal_gate(versioning, &v.record.provider_attachment, false)?;
            Ok(Some(v.record))
        }
        None => Ok(None),
    }
}

/// The newest live version of the key older than `below` (its order position), probing order positions downward in
/// batches of [`SUCCESSOR_BATCH`] point reads (one round trip each; `GuardedTxn::scan` is deferred, SEAM-03 §3.7a).
/// Every version write rewrites the head, which this transaction holds locked, so no position can gain a row under it;
/// a row removed since this transaction's snapshot is caught by reading each candidate's version locked (latest).
async fn successor<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    below: u64,
    null_version: &[u8],
) -> Result<Option<ObjectVersion>, NvStxError> {
    let mut top = below;
    while top > 0 {
        let low = top.saturating_sub(SUCCESSOR_BATCH);
        let keys: Vec<ObjectVersionOrderKey> = (low..top)
            .rev()
            .map(|version_seq| ObjectVersionOrderKey {
                bucket: req.bucket,
                key: req.key.clone(),
                version_seq,
            })
            .collect();
        let rows = txn.get_many::<ObjectVersionOrder>(&keys, false).await?;
        for row in rows.into_iter().flatten() {
            let key = ObjectVersionKey {
                bucket: req.bucket,
                key: req.key.clone(),
                generation: generation_of(&row.record.generation)?,
            };
            // review H1: a locking read, so it answers the latest committed row, as the head's does. A plain read answers
            // this transaction's start snapshot, where a version a concurrent DELETE removed since is still present;
            // the head would then name a version that no longer exists. Locked, a removed version reads absent and is
            // skipped, and a DELETE of the candidate that has not committed yet waits on (or conflicts with) this one
            if let Some(v) = txn.get_for_update::<ObjectVersion>(&key).await?
                && is_live(&v.record, null_version)
            {
                return Ok(Some(v.record));
            }
        }
        top = low;
    }
    Ok(None)
}

/// S4.6 slice 2 (the F5 race): a versioning change commits a new `bucket_policy_generation` and the same value on all
/// of the bucket's stripes (CP-019 `put_bucket_versioning`). The BucketRecord this attempt decided on was read without
/// a lock, at the snapshot; the key's stripe is read here for update, at the latest commit. A stripe newer than the
/// record means a change landed after the snapshot: `MD_CONFLICT`, and the loop decides again on a fresh one. A change
/// that commits later waits on this lock. An absent stripe means no writer ever committed (CreateBucket writes all of
/// them and every writer writes all of them), so nothing landed after the snapshot either.
async fn fence_versioning<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    record: &BucketRecord,
) -> Result<(), NvStxError> {
    fence_stripe(txn, &stripe_of(req.bucket, req.key), record).await
}

/// The bucket PolicyStripe `key` of `bucket` falls in.
fn stripe_of(bucket: BucketId, key: &ObjectKey) -> PolicyStripeKey {
    let mut digest = [0u8; 32];
    let d = sha256(&stripe_hash_input(bucket.as_bytes(), key.as_bytes()));
    for (o, i) in digest.iter_mut().zip(d.iter()) {
        *o = *i;
    }
    PolicyStripeKey {
        scope: StripeScope::Bucket(bucket),
        stripe: stripe_from_digest(&digest),
    }
}

/// [`fence_versioning`]'s check of one stripe, read for update.
async fn fence_stripe<T: GuardedTxn + Send>(
    txn: &mut T,
    key: &PolicyStripeKey,
    record: &BucketRecord,
) -> Result<(), NvStxError> {
    match txn.get_for_update::<PolicyStripe>(key).await? {
        Some(s) if s.record.policy_generation != record.bucket_policy_generation => {
            tracing::info!(
                "DELETE decided again: the bucket's versioning or policy changed after its snapshot"
            );
            Err(nv_stx_metadata::authority::conflict())
        }
        _ => Ok(()),
    }
}

/// A provider's `Marker` disposition: a delete-marker version becomes the head's current, and nothing is removed. A
/// `null` marker replaces the key's null version, which goes to reclamation (Suspended hands over only the old null
/// version, nv-stx5's ruling); a versioned one supersedes nothing. (S4.20 finding 5) The displaced null version's bytes
/// leave the bucket's usage in this transaction, as a removed version's do ([`free_or_defer`]; with `acc`, at the
/// group's end): reclamation never moves the counter, so without it they stayed counted for good.
async fn write_marker<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    head_key: &ObjectHeadKey,
    (head, owner): (&nv_stx_metadata::authority::Versioned<ObjectHead>, &[u8]),
    kind: PublicVersion,
    events: &mut Vec<OutboxEventDraft>,
    acc: Option<&mut GroupAcc>,
) -> Result<WrittenMarker, NvStxError> {
    let generation = req
        .marker_generation
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let bucket = req
        .ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let marker = generation.as_bytes().to_vec();
    let version_seq = head
        .record
        .last_version_seq
        .checked_add(1)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let (public_version, null_version) = match kind {
        PublicVersion::Null => (PublicVersionKind::Null, marker.clone()),
        PublicVersion::Versioned => (
            PublicVersionKind::Versioned,
            head.record.null_version.clone(),
        ),
    };
    let version = ObjectVersion {
        generation: marker.clone(),
        version_seq,
        public_version: public_version as i32,
        kind: EntryKind::DeleteMarker as i32,
        commit_id: req.commit_id.as_bytes().to_vec(),
        committed_at_ns: req.now_ns,
        // SEAM-03 INV-MD-38: a marker has no bytes, so no manifest, inline payload or digest; the representation is
        // always present
        representation: Some(Representation {
            encryption_profile: bucket.encryption.id.as_bytes().to_vec(),
            pipeline_digest_alg: PIPELINE_DIGEST_ALG,
            pipeline_digest: pipeline_digest(bucket, RECORD_FORMAT_VERSION).to_vec(),
            record_format_version: u32::from(RECORD_FORMAT_VERSION),
        }),
        policy_generation: req.ctx.policy_generation().get(),
        pipeline_generation: bucket.pipeline_generation.get(),
        owner_principal: req.ctx.principal().principal.as_bytes().to_vec(),
        // SEAM-03 INV-MD-38: R5, field 64 absent: a declaring provider is refused before this
        ..Default::default()
    };
    super::versioning::check_attachment(false, &version.provider_attachment)?;
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation,
    };
    // the marker's generation is fresh, so every row is insert-if-absent
    txn.put_if_revision::<ObjectVersion>(&version_key, &version, None)?;
    txn.put_if_revision::<ObjectVersionOrder>(
        &ObjectVersionOrderKey {
            bucket: req.bucket,
            key: req.key.clone(),
            version_seq,
        },
        &ObjectVersionOrder {
            generation: marker.clone(),
            kind: EntryKind::DeleteMarker as i32,
        },
        None,
    )?;
    txn.put_if_revision::<VersionReleaseRow>(
        &VersionReleaseRowKey {
            bucket: req.bucket,
            key: req.key.clone(),
            generation,
        },
        &VersionReleaseRow {
            release_state: ReleaseStateCode::Released as i32,
            changed_at_ns: req.now_ns,
            ..Default::default()
        },
        None,
    )?;
    // R8: a head with a current version has a summary; a marker's has no length or ETag and no manifest
    let next = ObjectHead {
        current: marker.clone(),
        current_kind: EntryKind::DeleteMarker as i32,
        last_version_seq: version_seq,
        null_version,
        manifest_root: None,
        summary: Some(HeadSummary {
            logical_length: 0,
            etag: Vec::new(),
            last_modified_ns: req.now_ns,
            storage_class: 1,
            // S6.23 A2: a marker's stamp is not a raw TSO, so the key's next one-sync PUT takes two-sync
            tso_ordered: false,
        }),
        head_revision: head
            .revision
            .checked_add(1)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        last_commit_id: req.commit_id.as_bytes().to_vec(),
        payload_inline: false,
        // SEAM-03 INV-MD-38: a marker is a current version, so the head carries no DELETE order stamp
        cleared_at_tso: 0,
    };
    txn.put_if_revision::<ObjectHead>(head_key, &next, Some(head.revision))?;
    // a null marker takes the key's null version out of the head: its durable handoff commits with the DELETE, and
    // CP-017 rechecks it against the head before removing anything (reclaim's `out_of_head`)
    let prior_null = &head.record.null_version;
    if kind == PublicVersion::Null && !prior_null.is_empty() && *prior_null != marker {
        let prior = <[u8; 16]>::try_from(prior_null.as_slice())
            .ok()
            .and_then(|b| InternalGenerationId::from_bytes(b).ok())
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-33: the null version this marker displaces leaves the key, so it passes the destructive gate
        // first (SEAM-03 R5 condition 3: its row read in this transaction; the head lock above serializes it with a
        // legal-hold write, which locks the head too)
        let displaced = null_version_gate(txn, req.versioning, req.bucket, req.key, prior).await?;
        // SEAM-25 INV-BIL-02: (S4.20) the marker's evidence names the displaced version's length, the value freed
        // below (an absent row displaces nothing billed: a marker committed, versions +1)
        let freed = displaced.as_ref().map(|v| v.logical_length);
        meter(req, owner, events, |m, f| {
            metering::capture_delete_marker(m, f, freed)
        })?;
        // SEAM-21 INV-ADM-03: (S4.20 finding 5) the displaced null version's bytes leave the bucket's usage with the
        // marker, through the DELETE's own free (reclamation never moves the counter); a displaced marker (length 0)
        // or an absent row frees nothing, so no shard is locked for it
        if let Some(v) = displaced.as_ref().filter(|v| v.logical_length > 0) {
            free_or_defer(txn, req, v, acc).await?;
        }
        let h = Handoff::Superseded {
            bucket: req.bucket,
            key: req.key.clone(),
            generation: prior,
        };
        let ev = gc_handoff::draft(req.ctx, req.handoff_event_id, req.commit_id, req.now_ns, &h)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // (S6.23 D2-2) queued, not emitted: the caller emits it with the withdrawals' audit events in one `emit_all`
        events.push(ev);
    } else {
        // SEAM-25 INV-BIL-02: (S4.20) a marker that displaces nothing (a versioned one, or a null one over no null
        // version): one more version, no bytes; it moves no usage counter
        meter(req, owner, events, |m, f| {
            metering::capture_delete_marker(m, f, None)
        })?;
    }
    Ok(WrittenMarker {
        generation,
        version: kind,
    })
}

/// Removes the current version of `req.key` under ruling R2, or writes the delete marker the bound provider decides
/// (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record.
/// - `ERR_FEATURE_NOT_INSTALLED`: the bucket is Enabled or Suspended and no version-lifecycle provider is bound.
/// - `ERR_INTERNAL`: a provider declaring an attachment, a stored state no record may hold, or a `Marker` disposition
///   without `marker_generation`.
/// - `IO_NOT_FOUND`: the key has no head, or no current version, or (marker disposition) a delete marker is current.
/// - `IO_PUBLISH_CONFLICT`: another generation is current, or still conflicting after [`PUBLISH_CONFLICT_RETRIES`]
///   retries.
/// - `ERR_INTERNAL`: the head names a version that has no record, or `withdraw_ids` does not pair with `withdraw`.
/// - Any other store error, unchanged; an undetermined commit is passed through as the store reports it.
pub async fn delete_current<Md: MetadataAuthority>(
    md: &Md,
    req: &DeleteRequest<'_>,
) -> Result<DeleteOutcome, NvStxError> {
    delete_current_ordered(md, req, OrderStamp::None).await
}

/// S6.23 (the SEAM-03 owner's md.cleared_at gate): [`delete_current`], except that an unversioned DELETE that empties
/// the head writes its order stamp (`ObjectHead.cleared_at_tso`, this transaction's start TSO) when `stamp` says the
/// gate is open and the transaction still reads the gate's membership revision ([`OrderStamp`]); otherwise it writes
/// the unstamped emptied head, as [`delete_current`] does.
///
/// # Errors
/// As [`delete_current`]; the membership read's.
pub async fn delete_current_ordered<Md: MetadataAuthority>(
    md: &Md,
    req: &DeleteRequest<'_>,
    stamp: OrderStamp,
) -> Result<DeleteOutcome, NvStxError> {
    delete_as(md, req, stamp, None).await
}

/// (S4.25 task 2; SEAM-16 §3.15 `MutationProposal::Delete`) A job's proposed version delete: the version DELETE of
/// [`delete_current`] for the version `req.generation` the context's selector names, with the job's rechecks in the
/// same transaction: the job row at its fence and the grant ([`DeleteJob::admit`], whose returned job row, the job's
/// delete cursor, is written in this transaction), the version still the key's
/// current one, and the version's legal hold and retention judged at `job.retention_now` (SEAM-06; never early, and
/// unqualified time defers). Nothing is deleted unless all of them pass in the transaction that deletes it.
///
/// # Errors
/// As [`delete_current`], and: `IO_PRECONDITION_FAILED` when another version is the key's current one (written since
/// the job resolved it); the job's own refusal; `LK_TIME_UNQUALIFIED` (retryable) for a retention at unqualified time;
/// the provider's `LK_LEGAL_HOLD_ACTIVE`, `LK_RETENTION_ACTIVE` or `LK_COMPLIANCE_IMMUTABLE`; `ERR_INTERNAL` for a
/// context that names no version.
pub async fn delete_job_version<Md: MetadataAuthority>(
    md: &Md,
    req: &DeleteRequest<'_>,
    job: JobDelete<'_>,
) -> Result<DeleteOutcome, NvStxError> {
    if !names_a_version(req) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    delete_as(md, req, OrderStamp::None, Some(&job)).await
}

/// A DELETE's refusals before any transaction, and its scope: every DELETE, per key or in a group, passes these first.
fn precheck(req: &DeleteRequest<'_>) -> Result<MetadataScope, NvStxError> {
    // SEAM-14 INV-AUZ-13: (S4.18 T2-1c-1, nv-stx7's write-only condition) a backup writer's context never deletes: the
    // concealed miss, before anything is read or written
    if req.ctx.principal().kind == nv_stx_types::principal::PrincipalKind::BackupWriter {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C3) an export-read context never deletes, before anything is read
    super::engine::refuse_export_read(req.ctx)?;
    // SEAM-05 INV-IO-14: the DELETE never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    paired(req.withdraw, req.withdraw_ids)?;
    chunks_paired(req.withdraw, req.withdraw_chunks)?;
    // SEAM-25 INV-BIL-02: (S4.20) a metered DELETE without its evidence event's ID is a wiring fault: refused before any
    // transaction, never committed unmetered
    if req.metered && req.metering_event_id.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)
}

/// The DELETE's own `PublicationMarker`, under its own CommitId (SEAM-03 INV-MD-60).
fn marker_of(req: &DeleteRequest<'_>) -> MarkerPut {
    // D37 K1: the delete's marker is grouped under its object
    MarkerPut::object_of(
        req.bucket,
        req.key.clone(),
        req.commit_id,
        PublicationMarker {
            commit_id: Vec::new(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: Vec::new(),
            key: Vec::new(),
            generation: req.generation.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    )
}

/// The head and version keys of the DELETE's key.
fn keys_of(req: &DeleteRequest<'_>) -> (ObjectHeadKey, ObjectVersionKey) {
    (
        ObjectHeadKey {
            bucket: req.bucket,
            key: req.key.clone(),
        },
        ObjectVersionKey {
            bucket: req.bucket,
            key: req.key.clone(),
            generation: req.generation,
        },
    )
}

async fn delete_as<Md: MetadataAuthority>(
    md: &Md,
    req: &DeleteRequest<'_>,
    stamp: OrderStamp,
    job: Option<&JobDelete<'_>>,
) -> Result<DeleteOutcome, NvStxError> {
    let scope = precheck(req)?;
    let (head_key, version_key) = keys_of(req);
    let marker = marker_of(req);
    let mut retries = 0u32;
    let started = std::time::Instant::now();
    loop {
        let mut txn = begin(md, &scope, req.ctx).await?;
        let mut stage = "begin";
        let mut events = Vec::new();
        let attempted = match attempt(
            &mut txn,
            req,
            &head_key,
            &version_key,
            &mut stage,
            &mut events,
            stamp,
            job,
        )
        .await
        {
            // S6.23 slice D2-1: the given-up PUTs of this key are withdrawn with the DELETE, all or nothing; (D2-2)
            // each with its audit event, emitted with the DELETE's gc.handoff in one partition head write
            Ok(done) => match withdraw_given_up(&mut txn, req, &mut events).await {
                Ok(()) if events.is_empty() => Ok(done),
                Ok(()) => txn.emit_all(events).await.map(|_| done),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match attempted {
            Ok((manifest_root, written)) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    return Ok(DeleteOutcome {
                        generation: req.generation,
                        commit_ts,
                        manifest_root,
                        marker: written,
                    });
                }
                Err(e) if e.code() == md::MD_CONFLICT => stage = "commit",
                Err(e) => return Err(e),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        if retries >= PUBLISH_CONFLICT_RETRIES {
            // which step still conflicted after every retry, and how long the DELETE tried (no key, no generation)
            tracing::warn!(
                stage,
                attempts = retries + 1,
                elapsed_ms = u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX),
                "DELETE still conflicting after its retries"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// q193 (b) (operator ruling, option (b)): the most DELETEs one group transaction carries. A removed version writes
/// about ten rows (head, version, order, release, tags, lineage, its outbox rows, its marker), so 16 stay well under
/// SEAM-03's 256-mutation bound (INV-MD-08); a group the store refuses anyway is deleted per key.
pub const MAX_DELETE_GROUP: usize = 16;

/// q193 (b): how a group DELETE ([`delete_group_ordered`]) left one member.
#[derive(Debug)]
pub enum GroupDeleted {
    /// The group decided it: committed in the group transaction (its outcome, under its own CommitId and marker),
    /// refused on its own (its refusal; nothing of it was written), or, the group's commit undetermined,
    /// `MD_AMBIGUOUS_COMMIT` under its own CommitId, which the caller settles by that CommitId exactly as it settles an
    /// undetermined per-key DELETE (SEAM-05 INV-IO-21: never replayed).
    Decided(Result<DeleteOutcome, NvStxError>),
    /// The group did not decide it (a group of one, a member that may not share the transaction, a conflict, a store
    /// failure, a write set the store refused): nothing of it committed, and the caller deletes it on the per-key path
    /// ([`delete_current_ordered`]) under the same CommitId.
    PerKey,
}

/// q193 (b): whether `req` may be deleted in a group transaction at all: no given-up PUTs to withdraw (their rows and
/// audit events stay with the per-key DELETE) and a context naming the request's bucket.
fn groupable(req: &DeleteRequest<'_>) -> bool {
    req.withdraw.is_empty()
        && req.withdraw_chunks.is_empty()
        && req.ctx.bucket().is_some_and(|b| b.bucket == req.bucket)
}

/// q193 (b): whether `a` and `b` may share a group DELETE transaction: both [`groupable`], the same bucket, distinct
/// keys, the same versioning binding (bound or not) and metering, and contexts giving the same scope (everything but the
/// deadline). A group therefore never spans buckets, namespaces or principals.
#[must_use]
pub fn may_group_delete(a: &DeleteRequest<'_>, b: &DeleteRequest<'_>) -> bool {
    let scope = |r: &DeleteRequest<'_>| MetadataScope::from_verified(r.ctx, ScopePurpose::ObjectIo);
    groupable(a)
        && groupable(b)
        // SEAM-05 INV-IO-14: one bucket per group, so one namespace
        && a.bucket == b.bucket
        && a.key != b.key
        && a.versioning.is_some() == b.versioning.is_some()
        && a.metered == b.metered
        // SEAM-03 INV-MD-04: one scope per transaction, each member's from its own kernel-minted context (INV-MD-02)
        && matches!((scope(a), scope(b)), (Ok(x), Ok(y)) if x.same_authority(&y))
}

/// q193 (b) (operator ruling, option (b); the S6.28 L1 precedent `publication::publish_group_in`): the key DELETEs
/// `reqs` of one bucket in ONE metadata transaction, the bucket-wide locks taken once for all of them instead of once
/// each: the BucketRecord and namespace fence read once, each distinct PolicyStripe of the members' keys locked once in
/// stripe order (a provider bound), the bucket's usage shard 0 locked and written once
/// ([`super::quota::free_group_in`]), the order stamp read once and the UnstampedDeleteMark written at most once. Each
/// member runs its per-key attempt unchanged inside the transaction (its decision, guards, head and version locks,
/// versioning result, outbox events and quota delta), and the commit writes every member's own marker
/// (`GuardedTxn::commit_many`; SEAM-03 INV-MD-60 per member). The answer is per member, in `reqs` order
/// ([`GroupDeleted`]):
/// - a member refused before any transaction, or refused on its own inside one (a guard, its decision, not found), is
///   decided with that refusal alone, and the rest are grouped again in a fresh transaction;
/// - any conflict, store failure or refused write set ends the group with nothing committed, and every member left goes
///   per key: the worst case is the per-key path;
/// - an undetermined group commit is settled per member by its own CommitId (the caller's reconcile).
///
/// At most [`MAX_DELETE_GROUP`] members; a larger or single-member call answers every member [`GroupDeleted::PerKey`].
pub async fn delete_group_ordered<Md: MetadataAuthority>(
    md: &Md,
    reqs: &[DeleteRequest<'_>],
    stamp: OrderStamp,
) -> Vec<GroupDeleted> {
    let mut out: Vec<GroupDeleted> = reqs.iter().map(|_| GroupDeleted::PerKey).collect();
    if reqs.len() < 2 || reqs.len() > MAX_DELETE_GROUP {
        return out;
    }
    let mut live: Vec<usize> = Vec::with_capacity(reqs.len());
    for (i, req) in reqs.iter().enumerate() {
        // as `delete_as` refuses them, before any transaction: the member's own refusal
        if let Err(e) = precheck(req) {
            out[i] = GroupDeleted::Decided(Err(e));
            continue;
        }
        if groupable(req) && live.iter().all(|&j| may_group_delete(&reqs[j], req)) {
            live.push(i);
        }
    }
    while live.len() > 1 {
        match group_once(md, reqs, &live, stamp).await {
            Group::Committed(outs) => {
                for (&i, o) in live.iter().zip(outs) {
                    out[i] = GroupDeleted::Decided(Ok(o));
                }
                return out;
            }
            Group::Member(k, e) => {
                let i = live.remove(k);
                out[i] = GroupDeleted::Decided(Err(e));
            }
            Group::Ambiguous => {
                // SEAM-05 INV-IO-21: each member's marker was in the one commit; each is settled by its own CommitId,
                // never replayed
                tracing::warn!(
                    members = live.len(),
                    "DELETE group commit undetermined; each member is reconciled by its own CommitId"
                );
                for &i in &live {
                    out[i] = GroupDeleted::Decided(Err(
                        nv_stx_metadata::authority::ambiguous_commit(&reqs[i].commit_id),
                    ));
                }
                return out;
            }
            Group::Failed => return out,
        }
    }
    out
}

/// How one group transaction ended.
enum Group {
    /// Committed: each member's outcome, in the order of the members given.
    Committed(Vec<DeleteOutcome>),
    /// Member `.0` (an index into the members given) was refused on its own; nothing was committed.
    Member(usize, NvStxError),
    /// The commit's outcome is unknown.
    Ambiguous,
    /// Nothing was committed, for a reason that is not one member's own.
    Failed,
}

/// Why a group's staging stopped.
enum Staged {
    /// Member `.0` was refused on its own.
    Member(usize, NvStxError),
    /// The group as a whole (a conflict, a store failure, a bucket-wide refusal).
    Group(NvStxError),
}

/// A member's error as the group reads it: a SEAM-03 store error (a conflict, a bound, an unavailable store) is the
/// group's, never pinned on one member; anything else is the member's own refusal.
fn staged(k: usize, e: NvStxError) -> Staged {
    if e.code().domain() == md::MD_CONFLICT.domain() {
        Staged::Group(e)
    } else {
        Staged::Member(k, e)
    }
}

/// One group transaction over `reqs[live]`.
async fn group_once<Md: MetadataAuthority>(
    md: &Md,
    reqs: &[DeleteRequest<'_>],
    live: &[usize],
    stamp: OrderStamp,
) -> Group {
    // SEAM-20 INV-ERR-19: the transaction runs under the member whose deadline comes first, so it never outlives any
    // member's request; every member's scope is the same but for the deadline (`may_group_delete`)
    let now = std::time::Instant::now();
    let Some(&first) = live
        .iter()
        .min_by_key(|&&i| reqs[i].ctx.deadline().remaining(now))
    else {
        return Group::Failed;
    };
    let Ok(scope) = MetadataScope::from_verified(reqs[first].ctx, ScopePurpose::ObjectIo) else {
        return Group::Failed;
    };
    let mut txn = match begin(md, &scope, reqs[first].ctx).await {
        Ok(t) => t,
        Err(e) => {
            tracing::debug!(code = %e.code(), "DELETE group did not begin; each member deletes per key");
            return Group::Failed;
        }
    };
    let (done, markers) = match stage_group(&mut txn, reqs, live, stamp).await {
        Ok(s) => s,
        Err(Staged::Member(k, e)) => {
            let _ = txn.rollback().await;
            return Group::Member(k, e);
        }
        Err(Staged::Group(e)) => {
            let _ = txn.rollback().await;
            tracing::debug!(code = %e.code(), members = live.len(), "DELETE group stopped; each member deletes per key");
            return Group::Failed;
        }
    };
    match txn.commit_many(markers).await {
        // SEAM-05 INV-IO-01: each member's outcome exists only once the commit with its marker returned
        Ok(CommitOutcome::Committed { commit_ts }) => Group::Committed(
            live.iter()
                .zip(done)
                .map(|(&i, (manifest_root, marker))| DeleteOutcome {
                    generation: reqs[i].generation,
                    commit_ts,
                    manifest_root,
                    marker,
                })
                .collect(),
        ),
        Err(e)
            if e.code() == md::MD_AMBIGUOUS_COMMIT
                || e.effect() == nv_stx_errors::Effect::Unknown =>
        {
            Group::Ambiguous
        }
        Err(e) => {
            tracing::debug!(
                code = %e.code(),
                members = live.len(),
                "DELETE group not committed; each member deletes per key"
            );
            Group::Failed
        }
    }
}

/// The reads, checks and buffered writes of one group transaction: the bucket-wide reads and locks once, each member's
/// per-key attempt, then the bucket-wide writes once and every member's events. Answers each member's attempt and the
/// markers to commit, in member order.
async fn stage_group<T: GuardedTxn + Send>(
    txn: &mut T,
    reqs: &[DeleteRequest<'_>],
    live: &[usize],
    stamp: OrderStamp,
) -> Result<(Vec<Attempted>, Vec<MarkerPut>), Staged> {
    let lead = &reqs[live[0]];
    // WP-D0-13 task 5, once for the group: the BucketRecord with the namespace fence (every member's context carries the
    // same epoch, `may_group_delete`), and each member's empty writer-lock read
    let bucket = fenced_bucket(
        txn,
        lead.ctx.fencing().namespace_epoch,
        lead.bucket,
        lead.key,
    )
    .await
    .map_err(Staged::Group)?
    .ok_or_else(|| Staged::Group(refuse(err::ERR_CONCEALED_NOT_FOUND)))?;
    for &i in &live[1..] {
        // SEAM-06 INV-LK-05: each member's key is checked against no writer lock inside the transaction
        txn.guard(nv_stx_metadata::authority::Guard::NoWriterLock {
            bucket: reqs[i].bucket,
            key: reqs[i].key.clone(),
        })
        .await
        .map_err(Staged::Group)?;
    }
    // S4.6 slice 2 (the F5 race), once per distinct stripe and in stripe order, so two groups lock them in one order: a
    // versioning change committed after the snapshot conflicts the group (and its members then go per key)
    if lead.versioning.is_some() {
        let mut stripes: Vec<PolicyStripeKey> = live
            .iter()
            .map(|&i| stripe_of(reqs[i].bucket, reqs[i].key))
            .collect();
        stripes.sort_by_key(|k| k.stripe);
        stripes.dedup();
        for k in &stripes {
            fence_stripe(txn, k, &bucket.record)
                .await
                .map_err(Staged::Group)?;
        }
    }
    let mut acc = GroupAcc::default();
    let mut events = Vec::new();
    let mut done = Vec::with_capacity(live.len());
    for (k, &i) in live.iter().enumerate() {
        let a = member_attempt(txn, &reqs[i], &bucket.record, stamp, &mut events, &mut acc)
            .await
            .map_err(|e| staged(k, e))?;
        done.push(a);
    }
    // SEAM-21 INV-ADM-03: the members' removed bytes leave the bucket's usage in this transaction, shard 0 read for
    // update and written once
    let frees: Vec<(CommitId, Option<CommitId>, u64)> = acc
        .frees
        .iter()
        .map(|(commit, published, len)| {
            let published = <[u8; 16]>::try_from(published.as_slice())
                .ok()
                .and_then(|b| CommitId::from_bytes(b).ok());
            (*commit, published, *len)
        })
        .collect();
    super::quota::free_group_in(txn, lead.bucket, lead.metered, &frees)
        .await
        .map_err(Staged::Group)?;
    // SEAM-05 INV-IO-45: S6.23 (b2), the bucket's one UnstampedDeleteMark for every member that emptied a head unstamped
    if acc.mark {
        mark_unstamped(txn, lead.bucket, stamp.mark_window_ms())
            .await
            .map_err(Staged::Group)?;
    }
    // each partition's events in one `emit_all` (its head read once), partitions in ascending order, members in order
    let mut by_partition: std::collections::BTreeMap<u16, Vec<OutboxEventDraft>> =
        std::collections::BTreeMap::new();
    for ev in events {
        by_partition.entry(ev.partition).or_default().push(ev);
    }
    for (_, evs) in by_partition {
        txn.emit_all(evs).await.map_err(Staged::Group)?;
    }
    // SEAM-03 INV-MD-60: every member's own marker, under its own CommitId, in this one commit
    let markers = live.iter().map(|&i| marker_of(&reqs[i])).collect();
    Ok((done, markers))
}

/// One member's attempt in a group transaction: its decision on the BucketRecord the group read, then its per-key
/// attempt ([`attempt_key`]) with the bucket-wide writes left to the group, then its withdrawals (none: a member has no
/// given-up PUT, [`groupable`]).
async fn member_attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    bucket: &BucketRecord,
    stamp: OrderStamp,
    events: &mut Vec<OutboxEventDraft>,
    acc: &mut GroupAcc,
) -> Result<Attempted, NvStxError> {
    let disposition = delete_disposition(req.versioning, bucket.versioning)?;
    let (head_key, version_key) = keys_of(req);
    let mut stage = "group";
    let done = attempt_key(
        txn,
        req,
        (&head_key, &version_key),
        &mut stage,
        events,
        stamp,
        (bucket, disposition),
        None,
        Some(acc),
    )
    .await?;
    withdraw_given_up(txn, req, events).await?;
    Ok(done)
}

/// S6.23 (XO ruling on Q4; the SEAM-03 owner's ObjectHead field 10): a key DELETE that found no current version to
/// remove (the lb resolved the key absent and sent the blind DELETE, or a concurrent DELETE won) while an answered
/// one-sync PUT of the key may still publish late (a released cluster member's, which the caller decides from the
/// membership record before calling).
#[derive(Clone, Copy, Debug)]
pub struct ClearRequest<'a> {
    /// The kernel-minted context of the DELETE (its scope and bucket).
    pub ctx: &'a RequestContext,
    /// The bucket the DELETE names; must be the context's.
    pub bucket: BucketId,
    /// The key.
    pub key: &'a ObjectKey,
    /// The stamp's own commit identity, storage-minted and fresh (its `PublicationMarker`, SEAM-03 INV-MD-60).
    pub commit_id: CommitId,
    /// The generation the stamp's marker names (kernel-minted and fresh: it names no version).
    pub marker_generation: InternalGenerationId,
    /// The md.cleared_at gate's decision ([`OrderStamp`]); with no stamp (S6.23 (b2)) only the bucket's mark is written.
    pub stamp: OrderStamp,
}

/// S6.23 (the SEAM-03 owner's md.cleared_at gate): whether a DELETE writes its order stamp. The caller (storage's one
/// stamp-or-not function) decides it from the gate it cached: every cluster member advertises `md.cleared_at`
/// (SEAM-02 §3.12 0x0006) at its current lease, so every reader can read a stamped head.
///
/// S6.23 (b2) (the SEAM-03 owner's yes): every head-clearing write in an unversioned bucket that ends with no order
/// stamp (`None`, `Closed`, or a `Gated` stamp whose membership moved) writes the bucket's UnstampedDeleteMark `0x1C`
/// in the same transaction ([`mark_unstamped`]), rate-limited by the mark window (`Closed`'s; 0 for the others: every
/// such write is marked).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OrderStamp {
    /// No stamp: a cluster member may run a binary that refuses a stamped head (or no gate was read). Marked with a
    /// window of 0.
    None,
    /// S6.23 (b2): no stamp, the gate read closed; the mark is written only when the stored one is at least
    /// `mark_window_ms` older than this transaction (the writer's renewal interval, the reader's window too).
    Closed {
        /// The mark's rate-limit window in ms.
        mark_window_ms: u32,
    },
    /// Stamp, provided the transaction still reads the ClusterMembership `0x22` record at `membership_revision`, the
    /// revision the gate was decided at (condition C1: a membership change since, a join included, writes no stamp).
    Gated {
        /// The gate's ClusterMembership record revision.
        membership_revision: u64,
    },
}

impl OrderStamp {
    /// The mark window an unstamped clear under this decision rate-limits by: `Closed`'s, else 0 (always marked).
    #[must_use]
    pub fn mark_window_ms(self) -> u32 {
        match self {
            Self::Closed { mark_window_ms } => mark_window_ms,
            Self::None | Self::Gated { .. } => 0,
        }
    }
}

/// S6.23 (b2), the SEAM-03 owner's mark rule: in `txn` (a head-clearing write in `bucket` that carries no order stamp),
/// the bucket's UnstampedDeleteMark is read and, when absent or at least `window_ms` older than the transaction's start
/// TSO, written at that TSO (monotone, never lowered; `mark_step`). Answers whether it was written. A stored mark that
/// does not decode refuses the DELETE (`MD_VALUE_MALFORMED`), never skipped.
///
/// # Errors
/// The read's (`MD_VALUE_MALFORMED` included) and the write's.
async fn mark_unstamped<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    window_ms: u32,
) -> Result<bool, NvStxError> {
    use nv_stx_metadata::authority::UnstampedDeleteMarkKey;
    use nv_stx_metadata::records::delete_mark::{UnstampedDeleteMark, mark_step};
    let key = UnstampedDeleteMarkKey { bucket };
    let stored = txn.get::<UnstampedDeleteMark>(&key).await?;
    let Some(next) = mark_step(
        bucket.as_bytes(),
        stored.as_ref().map(|s| &s.record),
        txn.start_ts(),
        window_ms,
    ) else {
        return Ok(false);
    };
    // SEAM-03 INV-MD-38: a concurrent mark writer, or a late publication that read the mark locked, conflicts here
    txn.put_if_revision(&key, &next, stored.as_ref().map(|s| s.revision))?;
    Ok(true)
}

/// The order stamp `txn` writes under `stamp`: its start TSO when the gate is open and the transaction reads the
/// ClusterMembership record at the gate's revision (one plain get, `GuardedTxn::cluster_membership_revision`), else 0
/// (the unstamped clear). A key DELETE that removes a version uses this: its emptied head with no stamp holds a late
/// publication (`held_unresolved`), so the moved gate needs no retry there.
///
/// # Errors
/// The membership read's.
async fn stamp_ts<T: GuardedTxn + Send>(txn: &mut T, stamp: OrderStamp) -> Result<u64, NvStxError> {
    Ok(gated_stamp_ts(txn, stamp).await?.unwrap_or(0))
}

/// [`stamp_ts`] that tells a moved gate apart: `None` when the gate was open (`Gated`) but the transaction reads another
/// membership revision (C1), `Some(0)` when the gate is closed, `Some(start TSO)` otherwise.
///
/// # Errors
/// The membership read's.
async fn gated_stamp_ts<T: GuardedTxn + Send>(
    txn: &mut T,
    stamp: OrderStamp,
) -> Result<Option<u64>, NvStxError> {
    let OrderStamp::Gated {
        membership_revision,
    } = stamp
    else {
        return Ok(Some(0));
    };
    // SEAM-03 INV-MD-39: S6.23 C1, the gate is stale once the membership moved: no stamp an older binary could meet
    if txn.cluster_membership_revision().await? != Some(membership_revision) {
        tracing::info!(
            "S6.23: the cluster membership changed since the md.cleared_at gate was read; this transaction writes no \
             order stamp"
        );
        return Ok(None);
    }
    Ok(Some(txn.start_ts()))
}

/// What [`stamp_cleared`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClearOutcome {
    /// The order stamp was written (`cleared_at_tso`, never lowered).
    Stamped,
    /// Nothing to stamp: the gate is closed ([`OrderStamp::None`], [`OrderStamp::Closed`]; S6.23 (b2): the bucket's mark
    /// was written or was recent enough), the bucket is versioned, the head has a current version, or the store gives
    /// no TSO. The 204 may be answered.
    Unstamped,
    /// S6.23 HIGH-1 (nv-stx5's C1 ruling: a join between the gate and the stamp aborts): the gate was open but the
    /// membership moved since it was read, so nothing was written. The caller re-reads the gate and retries, and never
    /// answers the 204 on this outcome alone: a late publication past the absent-head bound would resurrect the key.
    GateMoved,
}

/// S6.23 (XO ruling on Q4): the order stamp of a DELETE that found no current version ([`ClearRequest`]). In one
/// transaction, on an unversioned bucket only (a versioned one answers no one-sync PUT, so nothing publishes late): an
/// absent head is written emptied (no current version, `last_version_seq` 1, revision 1), and an emptied one is
/// rewritten, each with `cleared_at_tso` this transaction's start TSO (never lowered) and `last_commit_id` the stamp's
/// commit. A head with a current version is left alone (a PUT landed since the lb resolved the key: this DELETE removed
/// nothing). Nothing else is read or written, so the S3 answer stays the 204 of a key with no current version.
/// S6.23 (the md.cleared_at gate): only under [`OrderStamp::Gated`] and while the transaction still reads the gate's
/// membership revision; otherwise no stamp is written (the unstamped clear of a head with no current version).
/// S6.23 (b2): an unstamped clear (the gate closed or unread, never a moved one) writes the bucket's UnstampedDeleteMark
/// instead, rate-limited by [`OrderStamp::mark_window_ms`], and answers [`ClearOutcome::Unstamped`].
///
/// Answers what was done ([`ClearOutcome`]); [`ClearOutcome::GateMoved`] (an open gate whose membership revision moved,
/// C1) is never a success on its own: the caller re-reads the gate and retries, or refuses retryable (HIGH-1).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record.
/// - `IO_PUBLISH_CONFLICT`: still conflicting after [`PUBLISH_CONFLICT_RETRIES`] retries.
/// - Any other store error, unchanged (the caller answers an error, never the 204: the late PUT could still win).
pub async fn stamp_cleared<Md: MetadataAuthority>(
    md: &Md,
    req: &ClearRequest<'_>,
) -> Result<ClearOutcome, NvStxError> {
    use nv_stx_metadata::records::policy_state::Versioning;
    // SEAM-05 INV-IO-14: the stamp never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    // S6.23 (b2): a closed (or unread) gate no longer skips the transaction: the unstamped clear marks its bucket
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let head_key = ObjectHeadKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    // D37 K1: grouped under its object, as a DELETE's
    let marker = MarkerPut::object_of(
        req.bucket,
        req.key.clone(),
        req.commit_id,
        PublicationMarker {
            commit_id: Vec::new(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: Vec::new(),
            key: Vec::new(),
            generation: req.marker_generation.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    );
    let mut retries = 0u32;
    loop {
        let mut txn = begin(md, &scope, req.ctx).await?;
        let staged = async {
            let bucket = fenced_bucket(
                &mut txn,
                req.ctx.fencing().namespace_epoch,
                req.bucket,
                req.key,
            )
            .await?
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
            if bucket.record.versioning != Versioning::Unversioned as i32 {
                return Ok((ClearOutcome::Unstamped, false));
            }
            let head = txn.get_for_update::<ObjectHead>(&head_key).await?;
            // a head with a current version: a PUT landed since the lb resolved the key, nothing to order
            if head.as_ref().is_some_and(|h| !h.record.current.is_empty()) {
                return Ok((ClearOutcome::Unstamped, false));
            }
            // S6.23 (the md.cleared_at gate, C1; HIGH-1): the membership moved since the open gate was read: nothing
            // is written, and the caller never answers the 204 on that alone
            let Some(stamp) = gated_stamp_ts(&mut txn, req.stamp).await? else {
                return Ok((ClearOutcome::GateMoved, false));
            };
            if stamp == 0 {
                // SEAM-05 INV-IO-45: S6.23 (b2), the gate closed (or unread): no stamp, so the bucket's mark is written
                // in this transaction (rate-limited), and a released node's late publication of an answer it cannot
                // order against this DELETE is held
                let marked =
                    mark_unstamped(&mut txn, req.bucket, req.stamp.mark_window_ms()).await?;
                return Ok((ClearOutcome::Unstamped, marked));
            }
            let (next, revision) = match head {
                Some(h) if !h.record.current.is_empty() => {
                    return Ok((ClearOutcome::Unstamped, false));
                }
                Some(h) => (
                    ObjectHead {
                        head_revision: h
                            .revision
                            .checked_add(1)
                            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                        last_commit_id: req.commit_id.as_bytes().to_vec(),
                        cleared_at_tso: h.record.cleared_at_tso.max(stamp),
                        ..h.record
                    },
                    Some(h.revision),
                ),
                // R8: the validator's `last_version_seq >= 1`; no version or order row exists for it, as for a head an
                // unversioned DELETE emptied, so the key's first PUT takes the next seq
                None => (
                    ObjectHead {
                        current: Vec::new(),
                        current_kind: 0,
                        last_version_seq: 1,
                        null_version: Vec::new(),
                        manifest_root: None,
                        summary: None,
                        head_revision: 1,
                        last_commit_id: req.commit_id.as_bytes().to_vec(),
                        payload_inline: false,
                        cleared_at_tso: stamp,
                    },
                    None,
                ),
            };
            if next.cleared_at_tso == 0 {
                // a store with no TSO has nothing to order by: writing the head would only add a row
                return Ok((ClearOutcome::Unstamped, false));
            }
            txn.put_if_revision::<ObjectHead>(&head_key, &next, revision)?;
            Ok::<_, NvStxError>((ClearOutcome::Stamped, true))
        }
        .await;
        match staged {
            Ok((done, false)) => {
                let _ = txn.rollback().await;
                return Ok(done);
            }
            // the stamp, or (b2) the unstamped clear's mark, commits under the clear's own marker
            Ok((done, true)) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { .. }) => return Ok(done),
                Err(e) if e.code() == md::MD_CONFLICT => {}
                Err(e) => return Err(e),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        if retries >= PUBLISH_CONFLICT_RETRIES {
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// Queues one `Abandoned` marker per entry of `req.withdraw` whose marker is still absent (SEAM-03
/// `GuardedTxn::withdraw`). A commit whose marker exists is settled already (withdrawn by an earlier DELETE, which a
/// later start's replay re-quarantines and notes again; or published) and is skipped, so it never fails the DELETE
/// (review HIGH on 7873360b2); the expected-absent write still refuses a marker that appears after this read.
async fn withdraw_given_up<T: GuardedTxn>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    events: &mut Vec<OutboxEventDraft>,
) -> Result<(), NvStxError> {
    // S6.23 D2-2: the DELETE commits under its own marker, which each record names as `withdrawn_by`
    let by = withdrawn_audit::Withdrawer {
        ctx: req.ctx,
        bucket: req.bucket,
        key: req.key,
        now_ns: req.now_ns,
        txn_commit: req.commit_id,
        actor: WithdrawActor::Delete,
        withdrawn_by: Some(req.commit_id),
    };
    for p in still_absent(
        txn,
        req.bucket,
        req.key,
        req.withdraw,
        req.withdraw_ids,
        req.withdraw_chunks,
    )
    .await?
    {
        // S6.23 D2-2 (SEAM-05 E11, SEAM-18 T1): the withdrawal's `io.object.withdrawn` record, in this transaction,
        // so the marker and its audit record commit together or not at all; a skipped (settled) commit has none
        events.push(withdrawn_audit::draft(&by, &p)?);
        // q79 C3b: an answered chunked PUT's withdrawal hands its chunks to CP-017 in the same transaction
        if let Some(ev) = p.chunks_draft(req.ctx, req.commit_id, req.bucket, req.key)? {
            events.push(ev);
        }
        events.extend(wake_of(
            req.ctx,
            req.commit_id,
            req.now_ns,
            req.bucket,
            req.key,
            &p,
        )?);
        txn.withdraw(p.marker)?;
    }
    Ok(())
}

/// One still-absent withdrawal: the given-up commit, its generation, its audit IDs and its `Abandoned` marker.
pub(crate) struct Pending {
    /// The given-up PUT's commit.
    pub(crate) commit: CommitId,
    /// Its generation.
    pub(crate) generation: InternalGenerationId,
    /// Its `io.object.withdrawn` event's IDs.
    pub(crate) ids: WithdrawalIds,
    /// Its withdrawal marker.
    pub(crate) marker: MarkerPut,
    /// (q79 C3b) Its chunks, when it is an answered chunked PUT.
    pub(crate) chunks: Option<AnsweredChunks>,
}

impl Pending {
    /// (q79 C3b) The `gc.handoff` of its chunks in the transaction committing as `txn_commit`, if it has chunks.
    fn chunks_draft(
        &self,
        ctx: &RequestContext,
        txn_commit: CommitId,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<OutboxEventDraft>, NvStxError> {
        self.chunks
            .as_ref()
            .map(|c| {
                c.draft(ctx, txn_commit, bucket, key, self.generation)
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))
            })
            .transpose()
    }
}

/// Each entry of `list` (paired with `ids`) whose marker is still absent, in order; a settled commit (its marker exists)
/// is skipped.
async fn still_absent<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    key: &ObjectKey,
    list: &[(CommitId, InternalGenerationId)],
    ids: &[WithdrawalIds],
    chunks: &[AnsweredChunks],
) -> Result<Vec<Pending>, NvStxError> {
    let mut out = Vec::new();
    for (&(commit, generation), &ids) in list.iter().zip(ids) {
        let at = PublicationMarkerKey::Object {
            bucket,
            key: key.clone(),
            commit,
        };
        if txn.get::<PublicationMarker>(&at).await?.is_some() {
            continue;
        }
        out.push(Pending {
            commit,
            generation,
            ids,
            marker: MarkerPut::withdrawal_of(bucket, key.clone(), commit, generation),
            chunks: chunks.iter().find(|c| c.commit == commit).cloned(),
        });
    }
    Ok(out)
}

/// S6.23 D2-3 (shape A): the blind DELETE of a key the lb resolved as absent or as a delete marker. It withdraws the
/// key's given-up records and nothing else.
#[derive(Clone, Copy, Debug)]
pub struct WithdrawRequest<'a> {
    /// The kernel-minted context of the DELETE (its scope and bucket).
    pub ctx: &'a RequestContext,
    /// The bucket the DELETE names; must be the context's.
    pub bucket: BucketId,
    /// The key.
    pub key: &'a ObjectKey,
    /// The key's answered PUTs whose publication was given up, as `(CommitId, generation)`; not empty.
    pub withdraw: &'a [(CommitId, InternalGenerationId)],
    /// (S6.23 D2-2) The IDs of each withdrawal's `io.object.withdrawn` audit event, parallel to `withdraw`.
    pub withdraw_ids: &'a [WithdrawalIds],
    /// (q79 C3b) As [`DeleteRequest::withdraw_chunks`].
    pub withdraw_chunks: &'a [AnsweredChunks],
    /// When the DELETE runs (the audit and outbox events' advisory time; never a decision, SEAM-06 INV-LK-31).
    pub now_ns: i64,
}

/// What [`withdraw_given_up_only`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Withdrawn {
    /// The commits whose `Abandoned` marker this call wrote (empty when every listed commit was settled already).
    pub withdrawn: Vec<CommitId>,
}

/// The most given-up commits one withdraw-only transaction carries. Each costs at most two mutations (its `Abandoned`
/// marker and its `io.object.withdrawn` outbox row, S6.23 D2-2), plus one partition head write per batch, so a batch
/// stays far below SEAM-03's 256-mutation bound (`MAX_MUTATIONS`) however many records a key has (nv-stx3's #1775
/// review MED; the XO's order of 10 November 2026).
pub const WITHDRAW_BATCH: usize = 64;

/// S6.23 D2-3 (shape A): withdraws `req.withdraw`'s still-absent commits in transactions of at most
/// [`WITHDRAW_BATCH`] commits that read and write nothing else: no head, version, bucket or versioning read, so it
/// never removes or replaces a version and works on any bucket. In each batch, the first still-absent commit's
/// `Abandoned` marker is the transaction's own marker (a CP-019 write commit needs one, SEAM-03 INV-MD-60); the rest
/// are queued with [`GuardedTxn::withdraw`], all expected absent, so a batch lands whole or not at all. Settled commits
/// are skipped; a batch whose commits are all settled writes nothing. A failed batch ends the call with its error; the
/// batches before it stay withdrawn (each withdrawal stands alone), and a retry skips them. (S6.23 D2-2) Each withdrawn
/// commit's `io.object.withdrawn` audit record is emitted in its batch's transaction, with no `withdrawn_by`; a skipped
/// commit gets none.
///
/// An undetermined commit is passed through as the store reports it; the caller settles it by calling again, whose
/// marker read skips what landed (the markers' bytes are the same, so a late landing and the re-run agree; the caller
/// passes the same audit IDs, so do the records).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket.
/// - `ERR_INTERNAL`: `withdraw_ids` does not pair with `withdraw`.
/// - `IO_PUBLISH_CONFLICT`: still conflicting after [`PUBLISH_CONFLICT_RETRIES`] retries.
/// - Any other store error, unchanged.
pub async fn withdraw_given_up_only<Md: MetadataAuthority>(
    md: &Md,
    req: &WithdrawRequest<'_>,
) -> Result<Withdrawn, NvStxError> {
    withdraw_as(md, req, WithdrawActor::Delete, false).await
}

/// S6.23 M6b-2 (option R-a): [`withdraw_given_up_only`] by a returning released node's start, which withdraws its own
/// pending acks: the same transactions, written the same way (CP-019 admits exactly such a write set through the
/// membership fence), with each `io.object.withdrawn` record naming the node's system principal `service` and the MGT
/// `action` (112 `membership.reconcile`) instead of the DELETE's, no request ID and no `withdrawn_by`.
///
/// # Errors
/// As [`withdraw_given_up_only`].
pub async fn withdraw_reconciled<Md: MetadataAuthority>(
    md: &Md,
    req: &WithdrawRequest<'_>,
    service: &'static str,
    action: u32,
) -> Result<Withdrawn, NvStxError> {
    withdraw_as(md, req, WithdrawActor::Reconcile { service, action }, false).await
}

/// S6.23 MAJOR-B (H2 ruled (A); nv-stx5's yes of 18 November 2026, item 3): [`withdraw_reconciled`] by a returning
/// node that has rejoined (its membership fence no longer refuses it), which resolves its held key: each batch that
/// writes a withdrawal also deletes the key's HeldKeyMarker `0x1D` row (absent: a no-op delete) in the same
/// transaction, so the key stops answering 503 in the commit that resolves it. Never under the fence: the withdraw-only
/// exemption refuses any delete (`withdraw_reconciled` stays the fenced form).
///
/// # Errors
/// As [`withdraw_given_up_only`].
pub async fn withdraw_reconciled_resolving<Md: MetadataAuthority>(
    md: &Md,
    req: &WithdrawRequest<'_>,
    service: &'static str,
    action: u32,
) -> Result<Withdrawn, NvStxError> {
    withdraw_as(md, req, WithdrawActor::Reconcile { service, action }, true).await
}

async fn withdraw_as<Md: MetadataAuthority>(
    md: &Md,
    req: &WithdrawRequest<'_>,
    actor: WithdrawActor,
    held_marker: bool,
) -> Result<Withdrawn, NvStxError> {
    // SEAM-05 INV-IO-14: the withdrawal never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    paired(req.withdraw, req.withdraw_ids)?;
    chunks_paired(req.withdraw, req.withdraw_chunks)?;
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let mut withdrawn = Vec::new();
    for (batch, ids) in req
        .withdraw
        .chunks(WITHDRAW_BATCH)
        .zip(req.withdraw_ids.chunks(WITHDRAW_BATCH))
    {
        withdrawn.extend(withdraw_batch(md, &scope, req, batch, ids, actor, held_marker).await?);
    }
    Ok(Withdrawn { withdrawn })
}

/// One [`withdraw_given_up_only`] transaction over `batch` (paired with `ids`): the commits it withdrew.
async fn withdraw_batch<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    req: &WithdrawRequest<'_>,
    batch: &[(CommitId, InternalGenerationId)],
    ids: &[WithdrawalIds],
    actor: WithdrawActor,
    held_marker: bool,
) -> Result<Vec<CommitId>, NvStxError> {
    let mut retries = 0u32;
    loop {
        let mut txn = begin(md, scope, req.ctx).await?;
        let pending = match still_absent(
            &mut txn,
            req.bucket,
            req.key,
            batch,
            ids,
            req.withdraw_chunks,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
                if retries >= PUBLISH_CONFLICT_RETRIES {
                    return Err(refuse(io::IO_PUBLISH_CONFLICT));
                }
                retries += 1;
                continue;
            }
        };
        let mut rest = pending.into_iter();
        let Some(first) = rest.next() else {
            let _ = txn.rollback().await;
            return Ok(Vec::new());
        };
        // S6.23 D2-2 (SEAM-05 E11, SEAM-18 T1): one `io.object.withdrawn` record per withdrawn commit, emitted in this
        // batch's transaction, so each marker and its record commit together or not at all. The batch commits under its
        // first withdrawal's marker, which each record's outbox row names; `withdrawn_by` is absent: a blind DELETE
        // publishes nothing and has no commit of its own, and the envelope's request ID (its kernel-minted context's)
        // ties the record to it (the SEAM-18 owner's rule, 10 November 2026)
        let by = withdrawn_audit::Withdrawer {
            ctx: req.ctx,
            bucket: req.bucket,
            key: req.key,
            now_ns: req.now_ns,
            txn_commit: first.commit,
            actor,
            withdrawn_by: None,
        };
        let mut withdrawn = vec![first.commit];
        let mut events = Vec::new();
        // q79 C3b: each answered chunked PUT's withdrawal hands its chunks to CP-017 in this transaction
        // q79 C8c: and a given-up Complete's withdrawal wakes its upload's reclaim gate
        let txn_commit = first.commit;
        let wake = |p: &Pending| wake_of(req.ctx, txn_commit, req.now_ns, req.bucket, req.key, p);
        let mut queued = withdrawn_audit::draft(&by, &first)
            .map(|ev| events.push(ev))
            .and_then(|()| first.chunks_draft(req.ctx, txn_commit, req.bucket, req.key))
            .map(|h| events.extend(h))
            .and_then(|()| wake(&first).map(|w| events.extend(w)));
        let own = first.marker;
        if queued.is_ok() {
            for p in rest {
                withdrawn.push(p.commit);
                queued = withdrawn_audit::draft(&by, &p)
                    .map(|ev| events.push(ev))
                    .and_then(|()| p.chunks_draft(req.ctx, txn_commit, req.bucket, req.key))
                    .map(|h| events.extend(h))
                    .and_then(|()| wake(&p).map(|w| events.extend(w)))
                    .and_then(|()| txn.withdraw(p.marker));
                if queued.is_err() {
                    break;
                }
            }
        }
        if queued.is_ok() {
            // one partition head read, so the batch's records take consecutive orders
            queued = txn.emit_all(events).await.map(|_| ());
        }
        // S6.23 MAJOR-B (nv-stx5's yes, item 3): a rejoined node's withdrawal resolves its held key: the key's
        // HeldKeyMarker goes in this same transaction
        if held_marker && queued.is_ok() {
            queued = txn.delete::<nv_stx_metadata::records::held_key_marker::HeldKeyMarker>(
                &nv_stx_metadata::authority::HeldKeyMarkerKey {
                    bucket: req.bucket,
                    key: req.key.clone(),
                },
            );
        }
        if let Err(e) = queued {
            let _ = txn.rollback().await;
            if e.code() != md::MD_CONFLICT {
                return Err(e);
            }
            if retries >= PUBLISH_CONFLICT_RETRIES {
                return Err(refuse(io::IO_PUBLISH_CONFLICT));
            }
            retries += 1;
            continue;
        }
        match txn.commit(Some(own)).await {
            Ok(CommitOutcome::Committed { .. }) => return Ok(withdrawn),
            Err(e) if e.code() == md::MD_CONFLICT => {}
            Err(e) => return Err(e),
        }
        if retries >= PUBLISH_CONFLICT_RETRIES {
            tracing::warn!(
                attempts = retries + 1,
                "withdraw-only DELETE still conflicting after its retries"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// S4.6 slice 2: the delete marker at `generation`, read back for a DELETE whose answer was lost and reconciled as
/// committed (its attempt's disposition is not known there). `None`: no marker version at that generation (the DELETE
/// removed a version instead).
///
/// # Errors
/// The store's read error; `ERR_INTERNAL` for a version at that generation that is not a delete marker.
pub async fn written_marker<Md: MetadataAuthority>(
    md: &Md,
    scope: &MetadataScope,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
) -> Result<Option<WrittenMarker>, NvStxError> {
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let version = txn
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation,
        })
        .await;
    let _ = txn.rollback().await;
    let Some(v) = version? else {
        return Ok(None);
    };
    if v.record.kind != EntryKind::DeleteMarker as i32 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let version = if v.record.public_version == PublicVersionKind::Versioned as i32 {
        PublicVersion::Versioned
    } else {
        PublicVersion::Null
    };
    Ok(Some(WrittenMarker {
        generation,
        version,
    }))
}

async fn begin<'m, Md: MetadataAuthority>(
    md: &'m Md,
    scope: &MetadataScope,
    ctx: &RequestContext,
) -> Result<Md::Txn<'m>, NvStxError> {
    md.begin(scope, TxnOptions::publication(ctx.deadline()))
        .await
}

#[cfg(test)]
#[path = "delete_tests.rs"]
pub(crate) mod tests;
