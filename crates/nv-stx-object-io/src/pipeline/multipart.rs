//! PILOT multipart, slices S1 and S2 (the XO-approved multipart plan, 6 November 2026): the storage half of
//! CreateMultipartUpload, AbortMultipartUpload, UploadPart's part commit (S1) and CompleteMultipartUpload (S2)
//! (SEAM-05 §3.17; SEAM-03 §3.6.4).
//!
//! Each operation is one guarded CP-019 transaction, in the DELETE's style ([`super::delete`]): the records are read for
//! update, so a concurrent writer conflicts the commit and the loop re-evaluates every check, at most
//! [`PUBLISH_CONFLICT_RETRIES`] times (`IO_PUBLISH_CONFLICT` after that), each retry after SEAM-20's `io.publish_conflict`
//! jittered backoff and a WARN naming the operation, upload and part. The exception is a part commit's read of its
//! upload, which takes no lock, so concurrent parts of one upload never queue on its record ([`commit_part`]). Every write commit carries a
//! `PublicationMarker` under the operation's own `CommitId` (SEAM-03 §3.7a: a write commit's only reconcile identity).
//! An undetermined commit is `IO_COMMIT_AMBIGUOUS` with that `CommitId`; the pilot does not reconcile it (the caller
//! answers it as an unresolved failure, never as a success).
//!
//! - [`create_upload`] writes MultipartUpload `Initiated`, expected absent (S4.6 slice 2b: a versioned or suspended
//!   bucket needs a bound version-lifecycle provider, as a PUT does, else 501). Pinned from the kernel-minted context: the owner
//!   (the context's principal, which is also the initiator, so `initiator` stays empty), the policy generation, and the
//!   bucket context's pipeline generation and encryption profile (the values a publication of the same context writes
//!   into its version); the placement generation from the Dispatch's pins; the writer fence (a `WriterFencePin`, S5.12
//!   steps 2a and 2b: the key's lock record, or the holder's own holding). Pilot stand-ins: no provider profile
//!   generation (0, "not pinned"), no requested headers
//!   (`content_type`, `user_metadata`), no staging lease or quota reservation. The checksum algorithm the client
//!   requested (`UploadTarget.checksum_alg`) is stored, and [`commit_part`] refuses a part naming another one.
//! - [`abort_upload`] marks an `Initiated` upload `Aborted`. Its parts become unreferenced staging (SEAM-05 §3.17 Abort
//!   row): the part records and their staged manifests and payload records stay for CP-017 reclamation. They are not
//!   deleted here because `GuardedTxn` has no range scan (SEAM-03 §3.7a), so the transaction cannot find them without
//!   reading every part number, and every reader of a part reads its upload first and refuses one that is not
//!   `Initiated`.
//! - [`commit_part`] commits one part's staged candidate under its upload: the part's inline manifest page and its
//!   RecordDirectory entries (the publication's [`staged_manifest`], unchanged) and the MultipartPart record whose
//!   `staged_manifest_id` is that page's `manifest_id`, so Complete (S2) finds the part's records through ManifestPage
//!   (`staged_manifest_id`, page 0). A re-uploaded part number commits `part_generation` g+1 (SEAM-05 §3.17 Part
//!   replacement); the g records become unreferenced staging.
//! - [`complete_upload`] (S2) publishes the assembled object in one transaction, C1-C8 of SEAM-05 §3.17 as the
//!   pilot runs them:
//!   - C1: the bucket's versioning state is decided as a PUT's (S4.6 slice 2b) and this key's upload is `Initiated`, read for update
//!     (else the concealed miss);
//!   - C2: the upload's pinned encryption profile and pipeline generation still equal the context's (the current
//!     authority re-checked by the lb kernel's token at this request; the policy generation is the context's own).
//!     A moved pipeline generation is `ERR_UNSUPPORTED`: the parts were encoded under the old pipeline and the pilot
//!     does not re-encode (SEAM-05 §6's own code, `IO_PIPELINE_REVOKED`, is held, not registered). A different
//!     encryption profile cannot happen to one bucket (SEAM-02 INV-DM-13: the profile is never updated), so it is
//!     `IO_INTEGRITY_FAILURE`, logged;
//!   - C3: each listed part's MultipartPart is read for update; an absent part or an ETag that differs from the stored
//!     one (both compared with one surrounding pair of `"` removed) is `S3_PART_INVALID`;
//!   - C4: a non-final part below 5 MiB is `S3_PART_TOO_SMALL`; the checked-u64 total above 50,000 GiB is
//!     `S3_ENTITY_TOO_LARGE` (MVP §8 L578);
//!   - C5: one SEAM-04 §3.13 ASSEMBLY root page whose part-manifest entries name each part's own manifest
//!     (`staged_manifest_id`), its object range and the SHA-256 of its page 0, which is read and checked here; no
//!     payload or extent is copied (INV-IO-24); the part number, part generation and size stay in MultipartPart;
//!   - C6 (`object.validate`) has nothing to run in the zero-plugin core;
//!   - C7: head, version, order and release rows exactly as a PUT publication writes them ([`version_rows`]), with
//!     the assembled length, the multipart ETag, the token-bound generation (E2 expected absent) and no whole-object
//!     `payload_sha256` (R19: absent, so a GET checks each record's CRC only);
//!   - C8: the upload is marked `Completed` in the same transaction.
//!
//!   Up to 509 parts the assembly is one level-0 root page. Above that (SEAM-04 §3.13, OD-PF-07: 509 entries a page)
//!   the part entries fill level-0 ASSEMBLY pages 1..=k, 509 a page, under a level-1 root of interior entries naming
//!   each page's number, range and SHA-256 (`page_count` k + 1). All of them are written in the commit transaction, a
//!   number bounded by the 10,000-part limit (20 level-0 pages), never by the object's size (SEAM-05 INV-IO-04).
//!   Pilot bound, in the transaction: a zero-length final part (a part-manifest entry cannot be empty;
//!   `ERR_UNSUPPORTED`).
//!
//! Every miss of the upload (absent, another key, not `Initiated`) is the one concealed answer
//! `ERR_CONCEALED_NOT_FOUND` (the same code as another bucket's; CP-021 renders it `NoSuchUpload`, agreed with
//! nv-stx8), so a request naming another key's upload learns nothing about it.

use md5::{Digest as _, Md5};
use nv_stx_errors::{NvStxError, err, io, lk, md, s3};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, InteriorEntry, MAX_PAGE_ENTRIES, ManifestPageV1, PartEntry,
    decode_manifest_page, encode_manifest_page,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, CommitOutcome, Guard, GuardedTxn, ManifestPageKey, MarkerPut,
    MetadataAuthority, MetadataScope, MultipartPartKey, MultipartUploadKey, ObjectHeadKey,
    ObjectVersionKey, OutboxEventDraft, PolicyStripeKey, RecordDirectoryKey, ScopePurpose,
    StripeScope, TxnOptions, Versioned, WriterLockKey,
};
use nv_stx_metadata::records::multipart::{
    MAX_UPLOAD_COMPLETIONS, MultipartPart, MultipartUpload, UploadCompletion, UploadHold,
    UploadState, is_part_number,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::{
    Checksum, ChecksumScope, ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion,
    PolicyStripe, PublicationMarker,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, ProtectionState, RecordDirectoryEntry,
};
use nv_stx_metadata::records::writer_lock::{WriterFencePin, WriterLock, held_absent_refusal};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, InternalGenerationId, ManifestId, OutboxEventId,
    StagingLeaseId, UploadId,
};
use nv_stx_types::name::ObjectKey;

use super::engine::{ExpectedHead, MAX_INLINE_RECORDS, PutCondition, PutMetadata};
use super::gc_handoff::{self, Handoff};
use super::lease_guard::{LeaseGuard, guard_of, guarded_commit};
use super::publication::{
    GateFacts, HeldWriter, PAGE_FORMAT_VERSION, PUBLISH_CONFLICT_RETRIES, Pacer as _, PublishGate,
    PublishRequest, ReleaseRecord, StagedManifest, TokioPacer, VersionBody, VersionFacts, backoff,
    commit_ambiguous, deadline_exceeded, gate_refused, head_sequence, part_leaf, part_root,
    precheck, precheck_part, selection_moved, sha256, staged_manifest, version_absent,
    version_rows,
};
use super::versioning::Supersede;
use nv_stx_kernel::resources::metering::{self, Metering, PutFacts};

const ORIGIN: &str = "nv-stx-object-io/pipeline.multipart";

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// One Create or Abort of an upload.
#[derive(Clone, Copy, Debug)]
pub struct UploadRequest<'a> {
    /// The kernel-minted context (its scope, bucket, principal and policy).
    pub ctx: &'a RequestContext,
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The object key the request names.
    pub key: &'a ObjectKey,
    /// The upload, minted by the lb (Create) or named by the client (Abort).
    pub upload_id: UploadId,
    /// `UploadTarget.generation`, the lb-minted generation the token binds; the marker names it.
    pub generation: InternalGenerationId,
    /// The operation's own commit identity, storage-minted and fresh.
    pub commit_id: CommitId,
    /// Create: `initiated_ns`; Abort: its `gc.handoff` event's advisory time (informational, never a decision; SEAM-06
    /// INV-LK-31).
    pub now_ns: u64,
    /// Create: the placement generation the Dispatch pins; 0 = not pinned. Unused by Abort.
    pub placement_generation: u64,
    /// Create: `UploadTarget.checksum_alg`, the algorithm `x-amz-checksum-algorithm` requested (SEAM-08 codes 1..=4),
    /// stored as the upload's `checksum_alg`; 0 = none requested. Unused by Abort.
    pub checksum_alg: u32,
    /// (WP-D0-13 task 6) Abort: the ID of the `gc.handoff` outbox event it commits with (SEAM-02 0x0022),
    /// kernel-minted by the caller. Unused by Create.
    pub handoff_event_id: OutboxEventId,
    /// S4.6 slice 2b: the bound version-lifecycle provider. Create asks it on the BucketRecord it read, so a versioned
    /// bucket with no provider refuses at Create, as the Complete would. `None` serves only an unversioned bucket.
    /// Unused by Abort.
    pub versioning: Option<&'a dyn super::versioning::VersionPolicy>,
    /// S4.6 Object Lock slice 2 step 2d: Create's time sample for the bucket's default retention rule, taken before
    /// its transaction (`None`: unqualified, every build today). Create judges it as Complete will (advisory, as its
    /// versioning decision: Complete decides again). Unused by Abort.
    pub retention_time: Option<super::versioning::QualifiedTime>,
}

/// One part's commit: its staged candidate as a publication would carry it, and the upload and part it belongs to.
///
/// `staged.put` describes the part: the request's bucket and key, the part's length, `PutCondition::None`, and
/// `PartTarget.generation` as the generation (the marker names it). `staged.manifest_id` is the part's own manifest,
/// stored as `staged_manifest_id`; `staged.committed_at_ns` is the part's `uploaded_ns`.
#[derive(Debug)]
pub struct PartCommitRequest<'a> {
    /// The part's staged candidate, checked exactly as a publication's (G12, namespace, security domain, records).
    pub staged: &'a PublishRequest<'a>,
    /// The upload the part belongs to.
    pub upload_id: UploadId,
    /// The part number, 1..=10,000.
    pub part_number: u16,
    /// `PartTarget.checksum_alg`, the algorithm of the checksum the lb verified over the part (SEAM-08 codes 1..=4);
    /// 0 = none. A part naming another algorithm than the upload requested is refused.
    pub checksum_alg: u32,
    /// The checksum's value the lb matched (the permit's, MAC-covered), stored with the part for the completion to
    /// compare; `None` without one.
    pub checksum: Option<&'a [u8]>,
    /// q79 C7: for a part of more than [`MAX_INLINE_RECORDS`] records, the kernel-minted commit identity of each of its
    /// leaf pages (one per [`MAX_INLINE_RECORDS`] records, in order), each staged in its own transaction before the
    /// part commit writes the Interior root over them; empty for a part of one page.
    pub leaves: &'a [CommitId],
}

/// A committed part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartOutcome {
    /// The part generation committed: 1, or the replaced part's + 1; an order-ruled part's
    /// ([`commit_part_ordered`]) is its order stamp.
    pub part_generation: u64,
    /// The commit timestamp.
    pub commit_ts: u64,
}

pub(crate) fn marker(
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    commit_id: CommitId,
) -> MarkerPut {
    // D37 K1: an object publication's marker is grouped under its object
    MarkerPut::object_of(
        bucket,
        key.clone(),
        commit_id,
        PublicationMarker {
            commit_id: Vec::new(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: Vec::new(),
            key: Vec::new(),
            generation: generation.as_bytes().to_vec(),
            expires_after_ns: 0,
        },
    )
}

/// The request's bucket is the context's (concealed otherwise).
fn same_bucket(ctx: &RequestContext, bucket: BucketId) -> Result<(), NvStxError> {
    // SEAM-05 INV-IO-14: a multipart operation never leaves the context's bucket, so never its namespace
    match ctx.bucket() {
        Some(b) if b.bucket == bucket => Ok(()),
        _ => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// How an operation reads its upload: Abort and Complete lock it ([`UploadRead::ForUpdate`]); a part commit reads it
/// without a lock ([`UploadRead::Snapshot`]), so concurrent parts of one upload never queue on its one record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UploadRead {
    ForUpdate,
    Snapshot,
}

/// S5.12 step 2a, SEAM-06 §3.9 "completion requires the pinned fence to equal the current record": the key's WriterLock
/// record, read locked (latest committed, and held until this commit, so no acquire or break lands in between), must
/// still be what `upload` pinned at Create. A held record answers its own code, as `Guard::NoWriterLock` would; any
/// other difference (absent against present, another fencing counter) is `LK_FENCED`: a lock was held on the key since
/// Create, so a part may have been staged under it. An upload with an empty `writer_fence` (created before step 2a) is
/// not pinned and keeps only the guard. Called after the parts are read locked, so every part this Complete publishes
/// committed before this read: a lock it committed under has already moved the record.
///
/// S5.12 step 2b, the holder's own Complete (`writer`): the record must still be its holding
/// ([`WriterLock::held_refusal`], the guard's mapping, here a double use; absent is [`held_absent_refusal`]), and the
/// upload must have been created under that very holding (the held pin, [`WriterFencePin::held`]); an upload created
/// with no token, under another holding, or before step 2a is `LK_FENCED`: the pin cannot vouch for its parts' history.
/// A token-less Complete of a held-pinned upload meets either the holder's still-active lock (its code) or a record that
/// differs from the held pin (`LK_FENCED`), so it never publishes.
async fn pinned_fence_holds<T: GuardedTxn>(
    txn: &mut T,
    ctx: &RequestContext,
    upload: &MultipartUpload,
    (bucket, key): (BucketId, &ObjectKey),
    writer: Option<&HeldWriter>,
) -> Result<(), NvStxError> {
    let pin = WriterFencePin::from_bytes(&upload.writer_fence)
        .map_err(|_| integrity(ctx, "an upload's writer_fence does not decode"))?;
    if pin.is_none() && writer.is_none() {
        return Ok(());
    }
    let lock = txn
        .get_for_update::<WriterLock>(&WriterLockKey {
            bucket,
            key: key.clone(),
        })
        .await?;
    let lock = lock.as_ref().map(|l| &l.record);
    let (refusal, current) = match writer {
        // SEAM-06 INV-LK-05: the holder's own Complete: its exact active holding, and an upload pinned under it
        Some(w) => {
            let holder = w.holder();
            let refusal = match lock {
                None => Some(held_absent_refusal()),
                Some(l) => l.held_refusal(&holder),
            };
            (refusal, Some(WriterFencePin::held(&holder)))
        }
        None => (
            lock.and_then(WriterLock::publish_refusal),
            WriterFencePin::of(lock),
        ),
    };
    if let Some(code) = refusal {
        return Err(NvStxError::builder(code).build());
    }
    // SEAM-06 INV-LK-05: a lock held on the key since Create (released or broken since), or a Complete under another
    // holding than the Create's, fences the Complete
    if current != pin {
        tracing::warn!(
            request_id = %ctx.request_id(),
            origin = ORIGIN,
            pinned = ?pin.as_ref().map(pin_kind),
            current = ?current.as_ref().map(pin_kind),
            holder = writer.is_some(),
            "io.multipart: the key's writer lock changed since CreateMultipartUpload; Complete refused LK_FENCED"
        );
        return Err(NvStxError::builder(lk::LK_FENCED).build());
    }
    Ok(())
}

/// A pin's form and fencing counter for a log line, never its lock session (SEAM-06 INV-LK-40).
fn pin_kind(p: &WriterFencePin) -> (&'static str, u64) {
    match p {
        WriterFencePin::Absent => ("absent", 0),
        WriterFencePin::Released { fencing_counter } => ("released", *fencing_counter),
        WriterFencePin::Held {
            fencing_counter, ..
        } => ("held", *fencing_counter),
    }
}

/// The upload, read as `how` says, if it is this key's and `Initiated`; every other case is the concealed miss.
async fn initiated_upload<T: GuardedTxn>(
    txn: &mut T,
    upload_key: &MultipartUploadKey,
    key: &ObjectKey,
    how: UploadRead,
) -> Result<Versioned<MultipartUpload>, NvStxError> {
    let read = match how {
        UploadRead::ForUpdate => txn.get_for_update::<MultipartUpload>(upload_key).await?,
        UploadRead::Snapshot => txn.get::<MultipartUpload>(upload_key).await?,
    };
    let Some(upload) = read else {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    };
    // SEAM-05 INV-IO-14: the upload key holds no object key (SEAM-03 §3.4.4), so the stored key is compared here: an
    // upload ID used under another key is the same concealed miss as an absent one
    if upload.record.key.as_slice() != key.as_bytes() {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    if upload.record.upload_state()? != UploadState::Initiated {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    Ok(upload)
}

/// What a multipart transaction contends on, for the conflict WARN: the operation, its upload and its part number (0
/// for none). Never the object key, which is tenant data (SEAM-18).
#[derive(Clone, Copy, Debug)]
struct Site {
    op: &'static str,
    upload: UploadId,
    part: u16,
}

/// One transaction per attempt, retried on `MD_CONFLICT`; the attempt queues its writes, the commit carries `marker`.
async fn run<'m, Md, A>(
    md: &'m Md,
    ctx: &RequestContext,
    marker: &MarkerPut,
    commit_id: CommitId,
    site: Site,
    attempt: A,
) -> Result<u64, NvStxError>
where
    Md: MetadataAuthority,
    A: AsyncFnMut(&mut Md::Txn<'m>) -> Result<(), NvStxError>,
{
    run_guarded(md, ctx, marker, commit_id, site, None, attempt).await
}

/// [`run`] with each attempt's commit under `guard` (S4.3 C2, R-S43C1-c: an UploadPart's staging commit; every other
/// multipart transaction passes `None`): its check inside the transaction just before the commit, the commit within D.
async fn run_guarded<'m, Md, A>(
    md: &'m Md,
    ctx: &RequestContext,
    marker: &MarkerPut,
    commit_id: CommitId,
    site: Site,
    guard: Option<LeaseGuard<'_>>,
    mut attempt: A,
) -> Result<u64, NvStxError>
where
    Md: MetadataAuthority,
    A: AsyncFnMut(&mut Md::Txn<'m>) -> Result<(), NvStxError>,
{
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let deadline = ctx.deadline();
    let pacer = TokioPacer;
    let mut retries = 0u32;
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(ctx.deadline()))
            .await?;
        match attempt(&mut txn).await {
            Ok(()) => {
                match guarded_commit(guard, txn, commit_id, |t| t.commit(Some(marker.clone())))
                    .await
                {
                    Ok(CommitOutcome::Committed { commit_ts }) => return Ok(commit_ts),
                    Err(e) if e.code() == md::MD_CONFLICT => {}
                    // SEAM-05 INV-IO-21: an undetermined commit carries its CommitId and is never retried or replayed
                    Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
                        return Err(commit_ambiguous(commit_id));
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        // SEAM-05 INV-IO-52: a conflict is retried with every check re-evaluated, then refused as a conflict
        if retries >= PUBLISH_CONFLICT_RETRIES {
            // one line per exhausted operation: the client's 503 SlowDown is otherwise in no storage log
            tracing::warn!(
                request_id = %ctx.request_id(),
                origin = ORIGIN,
                f.op = site.op,
                f.upload_id = %site.upload.to_text(),
                f.part_number = site.part,
                f.retries = retries,
                "io.multipart: still conflicting after the bounded retries; IO_PUBLISH_CONFLICT, nothing committed"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
        let delay = backoff(retries)?;
        tracing::warn!(
            request_id = %ctx.request_id(),
            origin = ORIGIN,
            f.op = site.op,
            f.upload_id = %site.upload.to_text(),
            f.part_number = site.part,
            f.retry = retries,
            f.delay_us = u64::try_from(delay.as_micros()).unwrap_or(u64::MAX),
            "io.multipart: the transaction conflicted on its upload's records; retrying after a jittered backoff"
        );
        // SEAM-20 INV-ERR-19: a retry never outlives the request; SEAM-05 INV-IO-05: no wait inside a transaction
        match deadline.remaining(pacer.now()) {
            Some(left) if left > delay => {}
            _ => return Err(deadline_exceeded()),
        }
        pacer.pause(delay).await;
    }
}

/// CreateMultipartUpload: writes the upload `Initiated` (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record.
/// - `ERR_FEATURE_NOT_INSTALLED`, `ERR_PROVIDER_UNAVAILABLE`, `ERR_INTERNAL`: a versioned or suspended bucket with no
///   provider bound, with one that cannot decide, or with one declaring an attachment
///   ([`super::versioning::publish_disposition`]).
/// - `ERR_INTERNAL`: an upload already exists under this ID (the lb mints a fresh 128-bit one, so it is a replay or a
///   wiring fault, never overwritten), or `now_ns` is 0.
/// - `LK_LOCK_HELD`, `LK_LOCK_ORPHANED`, `LK_LOCK_RECOVERY_BLOCKED`, `LK_UNSUPPORTED_RECORD`: the key's writer lock
///   refuses a token-less Create (`Guard::NoWriterLock`, SEAM-06 §3.9).
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` and any other store error, as in the module doc.
pub async fn create_upload<Md: MetadataAuthority>(
    md: &Md,
    req: &UploadRequest<'_>,
) -> Result<(), NvStxError> {
    create_upload_held(md, req, None).await
}

/// [`create_upload`] by the holder of the key's writer lock, presenting its token (S5.12 step 2b; SEAM-06 §3.9
/// "Multipart on a held object": initiate requires the owner's valid token while the key is locked). `writer` is the
/// opened token's holding, as a held PUT's ([`PublishRequest::writer`]): the Create declares `Guard::WriterLockHeld`
/// in place of `Guard::NoWriterLock` and pins the held form ([`WriterFencePin::held`]), so only a Complete under the
/// same holding publishes the upload. `None` is [`create_upload`].
///
/// # Errors
/// As [`create_upload`]; with `writer`, the guard's `WriterLock::held_refusal` codes instead of the lock's own
/// (`LK_FENCED` for a released, broken or absent lock, `LK_LOCK_HELD` for another owner's or epoch's).
pub async fn create_upload_held<Md: MetadataAuthority>(
    md: &Md,
    req: &UploadRequest<'_>,
    writer: Option<&HeldWriter>,
) -> Result<(), NvStxError> {
    same_bucket(req.ctx, req.bucket)?;
    let bucket = req
        .ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    if req.now_ns == 0 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-05 INV-IO-25: the upload's state lives in the metadata store, pinned at Create (SEAM-05 §3.17 Create row)
    let upload = MultipartUpload {
        upload_id: req.upload_id.as_bytes().to_vec(),
        key: req.key.as_bytes().to_vec(),
        initiated_ns: req.now_ns,
        // the initiator is the owner (the context's principal), so it stays empty (SEAM-03 §3.6.4)
        initiator: Vec::new(),
        owner_principal: req.ctx.principal().principal.as_bytes().to_vec(),
        state: UploadState::Initiated as i32,
        pipeline_generation: bucket.pipeline_generation.get(),
        // pilot: no provider profile generation reaches the context yet; 0 = not pinned
        provider_profile_generation: 0,
        policy_generation: req.ctx.policy_generation().get(),
        placement_generation: req.placement_generation,
        // SEAM-05 INV-IO-13: the bucket's encryption profile is pinned, explicit none included
        encryption_profile: bucket.encryption.id.as_bytes().to_vec(),
        // the algorithm the client requested at Create; each part's checksum must name it (commit_part)
        checksum_alg: req.checksum_alg,
        ..Default::default()
    };
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let marker = marker(req.bucket, req.key, req.generation, req.commit_id);
    let site = Site {
        op: "create",
        upload: req.upload_id,
        part: 0,
    };
    run(md, req.ctx, &marker, req.commit_id, site, async |txn| {
        // S4.6 slice 2b: the bucket's versioning state is decided as the PUT's is (publish_disposition): a versioned
        // bucket needs a bound, available provider, else 501 (or 503) here rather than at Complete. Read in this
        // transaction and checked on every attempt, never locked: every Create and Complete in the bucket would
        // otherwise queue on its one BucketRecord lock (#836's DELETE finding). Create's decision is advisory only:
        // Complete decides again on the state it reads, so a versioning change between them is honoured there
        let b = txn
            .get::<BucketRecord>(&BucketRecordKey { bucket: req.bucket })
            .await?
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        // a bucket no longer Active (DeleteBucket committed after the lb's decision) is absent, as the PUT answers it
        // (publication::bucket_accepts_writes): no upload is left under a Deleting bucket
        if b.record.state != BucketState::Active as i32 {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        let pin = if let Some(w) = writer {
            // SEAM-06 INV-LK-05: §3.9 "Multipart on a held object", the holder's own Create (S5.12 step 2b): its exact
            // active holding (`Guard::WriterLockHeld`, locked like a held PUT's, checked inside this transaction), and
            // the upload pins that holding, so only a Complete under it publishes the upload. The snapshot read answers a
            // record that is not the holding first, with the guard's code, as the token-less branch answers its own
            txn.guard(w.guard(req.bucket, req.key.clone())).await?;
            let holder = w.holder();
            let lock = txn
                .get::<WriterLock>(&WriterLockKey {
                    bucket: req.bucket,
                    key: req.key.clone(),
                })
                .await?;
            let refusal = match lock {
                None => Some(held_absent_refusal()),
                Some(l) => l.record.held_refusal(&holder),
            };
            if let Some(code) = refusal {
                return Err(NvStxError::builder(code).build());
            }
            WriterFencePin::held(&holder)
        } else {
            // SEAM-06 INV-LK-05: §3.9 "Multipart on a held object", initiate needs the owner's token while the key is
            // locked, so a held lock refuses a token-less Create here (row 5's code by state). Locked like a
            // publication's, so a Create racing an acquire serializes with it; once per upload, never per part
            txn.guard(Guard::NoWriterLock {
                bucket: req.bucket,
                key: req.key.clone(),
            })
            .await?;
            // SEAM-06 INV-LK-05: §3.9, the upload pins WriterFenceRef (S5.12 step 2a): what the key's WriterLock record
            // is now, absent or released at its counter, so Complete refuses once any lock was held on the key since
            // (the record is never deleted and its counter only grows). A snapshot read: an acquire committing between
            // it and this commit's locked guard read leaves the pin older than the record, which only makes Complete
            // refuse
            let lock = txn
                .get::<WriterLock>(&WriterLockKey {
                    bucket: req.bucket,
                    key: req.key.clone(),
                })
                .await?;
            let lock = lock.as_ref().map(|l| &l.record);
            let Some(pin) = WriterFencePin::of(lock) else {
                // a record the guard refuses: answered with its code (`publish_refusal`), as the guard would
                let code = lock
                    .and_then(WriterLock::publish_refusal)
                    .unwrap_or(lk::LK_UNSUPPORTED_RECORD);
                return Err(NvStxError::builder(code).build());
            };
            pin
        };
        let mut upload = upload.clone();
        upload.writer_fence = pin.to_bytes();
        super::versioning::publish_disposition(req.versioning, b.record.versioning)?;
        // S4.6 Object Lock slice 2 step 2d: a default rule Complete could not apply refuses here first (advisory, as
        // the versioning decision above; Complete's G11 is authoritative)
        super::versioning::default_retention_gate(
            req.versioning,
            &b.record.provider_attachment,
            req.retention_time,
        )?;
        if txn
            .get_for_update::<MultipartUpload>(&upload_key)
            .await?
            .is_some()
        {
            tracing::error!(
                request_id = %req.ctx.request_id(),
                origin = ORIGIN,
                "io.multipart: CreateMultipartUpload names an existing upload ID; refused, never overwritten"
            );
            return Err(refuse(err::ERR_INTERNAL));
        }
        // expected absent, so a concurrent Create of the same ID conflicts and is refused on the retry
        txn.put_if_revision(&upload_key, &upload, None)?;
        Ok(())
    })
    .await
    .map(|_| ())
}

/// AbortMultipartUpload: marks this key's `Initiated` upload `Aborted` (module doc: the parts stay as unreferenced
/// staging).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket; no upload under this ID in the bucket, an upload of
///   another key, or one not `Initiated`.
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` and any other store error, as in the module doc.
pub async fn abort_upload<Md: MetadataAuthority>(
    md: &Md,
    req: &UploadRequest<'_>,
) -> Result<(), NvStxError> {
    same_bucket(req.ctx, req.bucket)?;
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let marker = marker(req.bucket, req.key, req.generation, req.commit_id);
    let site = Site {
        op: "abort",
        upload: req.upload_id,
        part: 0,
    };
    run(md, req.ctx, &marker, req.commit_id, site, async |txn| {
        let upload = initiated_upload(txn, &upload_key, req.key, UploadRead::ForUpdate).await?;
        // q87 MP2 (design v2, H3): an acked Complete of this upload was given up and is held: S3 keeps an acked
        // object's upload completed, so the Abort answers NoSuchUpload and aborts nothing
        if !upload.record.holds.is_empty() {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        let mut aborted = upload.record.clone();
        aborted.state = UploadState::Aborted as i32;
        // SEAM-05 INV-IO-23: only the upload's state changes; its parts become unreferenced staging, reclaimed by
        // CP-017's rechecked path, never deleted on a hook
        txn.put_if_revision(&upload_key, &aborted, Some(upload.revision))?;
        // WP-D0-13 task 6 (XO ruling, 7 November 2026): the durable handoff of the parts commits with the Abort, its
        // partition head locked last (SEAM-03 §3.12, OD-MD-06)
        let h = Handoff::Aborted {
            bucket: req.bucket,
            key: req.key.clone(),
            upload: req.upload_id,
            generation: req.generation,
        };
        let now_ns = i64::try_from(req.now_ns).unwrap_or(i64::MAX);
        let ev = gc_handoff::draft(req.ctx, req.handoff_event_id, req.commit_id, now_ns, &h)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        txn.emit(ev).await?;
        Ok(())
    })
    .await
    .map(|_| ())
}

/// UploadPart's commit: the part's staged manifest and its MultipartPart record, under its `Initiated` upload (module
/// doc).
///
/// # Errors
/// - The publication's `precheck` errors on `staged`, before any transaction (`ERR_CONCEALED_NOT_FOUND`,
///   `ERR_UNSUPPORTED` above 16 records, `ERR_INTERNAL` for a wiring fault).
/// - `ERR_INTERNAL`: a part number outside 1..=10,000, or `committed_at_ns` not positive.
/// - `ERR_CONCEALED_NOT_FOUND`: the upload is absent, another key's, or not `Initiated`.
/// - `S3_CHECKSUM_MISMATCH` (`400 BadDigest`): the part's checksum names another algorithm than the upload's.
/// - `IO_INTEGRITY_FAILURE`: the stored part at this number names another part number.
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` (with the stream's `CommitId`) and any other store error.
pub async fn commit_part<Md: MetadataAuthority>(
    md: &Md,
    req: &PartCommitRequest<'_>,
) -> Result<PartOutcome, NvStxError> {
    commit_part_with(md, req, false).await.map(|(o, _)| o)
}

/// What an order-ruled part commit ([`commit_part_ordered`]) did with its part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PartFate {
    /// The part row now names this part (its `part_generation` is its order stamp).
    Stored,
    /// A part of this number with a later or equal order stamp is stored: only the marker committed, and this part's
    /// records are unreferenced staging (CP-017's).
    Superseded,
    /// The upload is absent, another key's, or no longer `Initiated` (aborted or completed before this publication):
    /// only the marker committed, the part is never visible, and its records are unreferenced staging (CP-017's).
    Orphaned,
}

/// q87 MP1, one-sync UploadPart (answered before this publication): [`commit_part`] ruled by order, never by arrival.
/// The part's `part_generation` is its order stamp `staged.committed_at_ns` (a raw TSO, `uploaded_ns`), and it
/// replaces a stored part of its number only when that stamp is later than the stored one (a two-sync row's stamp is
/// its `uploaded_ns`, its commit time, not its arrival generation: S6.21 gap 3d'), so a re-uploaded part wins
/// by its order whichever publication lands first. An answered part is never refused for what changed after its answer:
/// an upload no longer `Initiated` makes it [`PartFate::Orphaned`], a later stored part [`PartFate::Superseded`]; both
/// commit the marker alone, so the publication settles and is never retried.
///
/// # Errors
/// As [`commit_part`], less the upload's concealed miss and the checksum-algorithm mismatch (both are
/// [`PartFate::Orphaned`]: checked before the answer, they can only be found here after it).
pub async fn commit_part_ordered<Md: MetadataAuthority>(
    md: &Md,
    req: &PartCommitRequest<'_>,
) -> Result<(PartOutcome, PartFate), NvStxError> {
    commit_part_with(md, req, true).await
}

async fn commit_part_with<Md: MetadataAuthority>(
    md: &Md,
    req: &PartCommitRequest<'_>,
    by_order: bool,
) -> Result<(PartOutcome, PartFate), NvStxError> {
    let staged = req.staged;
    // SEAM-05 INV-IO-19: the part is committed only for the verdict matched to this commit and length (G12), with the
    // publication's namespace, security-domain and record checks
    let bucket = if req.leaves.is_empty() {
        precheck(staged)?.bucket
    } else {
        // q79 C7: each leaf has its own commit identity, never the part's or another leaf's. q79 C8b: an answered
        // (ordered) part over one page is a chained one-sync part, its leaf identities the chain's chunk commits
        if req
            .leaves
            .iter()
            .enumerate()
            .any(|(i, c)| *c == staged.commit_id || req.leaves.iter().take(i).any(|d| d == c))
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        precheck_part(staged, req.leaves.len())?.bucket
    };
    // B4: a part is always written as records (its page is referenced by the assembly); never an inline body
    if staged.inline.is_some() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // S4.12 B1, S4.12b B2: a coded part of one page (one stripe or several) commits every stripe's StripeDescriptor
    // `0x25` row with its part row and its members' directory rows (the parity entries and owners `staged_manifest`
    // stamps), so a committed part is always rebuildable; checked against the part by `precheck` above (which, without
    // `ec-provisional`, refuses any stripe). SEAM-05 INV-IO-04: at most 16 data records, so at most 16 / k stripes. A
    // coded part over one page commits each stripe's rows with the leaf page of its last data record instead
    // (`stage_part_leaves`, as a chunked PUT's chunks do), so its part transaction writes none
    #[cfg(feature = "ec-provisional")]
    let descriptors = if req.leaves.is_empty() {
        super::publication::stripe::descriptor_rows(staged)?
    } else {
        Vec::new()
    };
    if !is_part_number(u32::from(req.part_number)) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let uploaded_ns = u64::try_from(staged.committed_at_ns)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // S4.3 C2 (R-S43C1-c): an UploadPart's own staging commit (UploadPartCopy's too) is guarded unless it was answered
    // before this publication (q87 MP1's ordered part), and a part already late stages no leaf page
    let guard = if by_order { None } else { guard_of(staged) };
    if guard.is_some() {
        super::lease_guard::precheck(staged)?;
    }
    // q79 C7: a part over one page stages its leaf pages first (each its own transaction); its commit then writes the
    // Interior root over them, and their records' entries are already written
    let (leaves, skipped) = if req.leaves.is_empty() {
        (Vec::new(), Vec::new())
    } else {
        stage_part_leaves(md, req, bucket, by_order).await?
    };
    let StagedManifest {
        root: _,
        page,
        directory,
        owners,
    } = if leaves.is_empty() {
        staged_manifest(staged)?
    } else {
        part_root(staged, leaves.clone())?
    };
    let upload_key = MultipartUploadKey {
        bucket,
        upload: req.upload_id,
    };
    let part_key = MultipartPartKey {
        bucket,
        upload: req.upload_id,
        part: req.part_number,
    };
    // D37 K2: a part's pages and directory entries sit in the upload's object group, where Complete publishes it
    let page_key = ManifestPageKey {
        bucket,
        key: staged.put.key.clone(),
        manifest: staged.manifest_id,
        page: 0,
    };
    let key = &staged.put.key;
    let marker = marker(bucket, key, staged.put.generation, staged.commit_id);
    let mut part_generation = 0u64;
    let mut fate = PartFate::Stored;
    let site = Site {
        op: "upload_part",
        upload: req.upload_id,
        part: req.part_number,
    };
    let commit_ts = run_guarded(md, staged.ctx, &marker, staged.commit_id, site, guard, async |txn| {
        // A new part number reads the upload without a lock. Locking it made every concurrent part of one upload queue
        // on its one record, and the stock aws-cli's ten parts in flight then failed IO_PUBLISH_CONFLICT (bed, 7
        // November 2026). Such a part writes only its own keys: the part, a fresh manifest page and fresh directory
        // rows. An Abort or Complete that commits between this read and this commit reads none of them (Complete reads
        // only the listed parts, and a new number is not among them, or Complete would have found it absent), so it
        // serializes after the part. The part is then unreferenced staging under a closed upload, never visible: every
        // reader of a part reads its upload first and refuses one that is not Initiated (S3 says the same of parts in
        // flight during an Abort). A part that begins after the Abort or Complete commits is refused. A re-upload
        // locks the upload below.
        // every attempt decides afresh (a conflict retry re-reads everything)
        fate = PartFate::Stored;
        part_generation = 0;
        let upload = match initiated_upload(txn, &upload_key, key, UploadRead::Snapshot).await {
            Ok(u) => u,
            // q87 MP1: an answered part whose upload closed before its publication is an orphan, never a failure
            Err(e) if by_order && e.code() == err::ERR_CONCEALED_NOT_FOUND => {
                fate = PartFate::Orphaned;
                return settled_part_handoff(txn, req, bucket).await;
            }
            Err(e) => return Err(e),
        };
        // SEAM-06 INV-LK-05: §3.9 "Multipart on a held object", parts need the owner's token while the key is locked,
        // so a held lock refuses a token-less part, with the code `Guard::NoWriterLock` gives (`publish_refusal`), and
        // the holder's part (S5.12 step 2b: `staged.writer`, its opened token) is admitted only under its exact holding
        // (`held_refusal`, `Guard::WriterLockHeld`'s mapping; an absent record `held_absent_refusal`). A snapshot read,
        // never the guard's lock: every concurrent part of one upload would queue on that one key (the 7 November
        // ten-parts finding above); Complete's locked read and its pin are what decide publication. An answered part
        // (q87 MP1) is an orphan, never a failure: it stays unreferenced staging, so Complete never finds it
        let lock = txn
            .get::<WriterLock>(&WriterLockKey {
                bucket,
                key: key.clone(),
            })
            .await?;
        let refusal = match (&staged.writer, lock) {
            (None, lock) => lock.and_then(|l| l.record.publish_refusal()),
            (Some(_), None) => Some(held_absent_refusal()),
            (Some(w), Some(l)) => l.record.held_refusal(&w.holder()),
        };
        if let Some(code) = refusal {
            if by_order {
                fate = PartFate::Orphaned;
                return settled_part_handoff(txn, req, bucket).await;
            }
            return Err(NvStxError::builder(code).build());
        }
        // a part whose checksum names another algorithm than the upload requested at Create is refused, never stored
        // under the upload (S3: the upload's checksum type is fixed at Create)
        let wanted = upload.record.checksum_alg;
        if req.checksum_alg != 0 && wanted != 0 && req.checksum_alg != wanted {
            if by_order {
                fate = PartFate::Orphaned;
                return settled_part_handoff(txn, req, bucket).await;
            }
            return Err(refuse(s3::S3_CHECKSUM_MISMATCH));
        }
        let previous = txn.get_for_update::<MultipartPart>(&part_key).await?;
        // SEAM-05 INV-IO-24: a re-upload replaces a part that a Complete may have listed and already published. The
        // unlocked read above may predate that Complete, so a re-upload reads the upload again, locked and current,
        // and is refused once the upload is no longer Initiated. Re-uploads are rare, so the common path stays
        // lock-free.
        if previous.is_some() {
            match initiated_upload(txn, &upload_key, key, UploadRead::ForUpdate).await {
                Ok(_) => {}
                Err(e) if by_order && e.code() == err::ERR_CONCEALED_NOT_FOUND => {
                    fate = PartFate::Orphaned;
                    return settled_part_handoff(txn, req, bucket).await;
                }
                Err(e) => return Err(e),
            }
        }
        if by_order {
            // q87 MP1: the part generation is the order stamp, and the later stamp wins whatever lands first
            if let Some(p) = &previous {
                if p.record.part_number != u32::from(req.part_number) {
                    tracing::error!(
                        request_id = %staged.ctx.request_id(),
                        origin = ORIGIN,
                        "io.multipart: a stored part names another part number than its key; refused"
                    );
                    return Err(refuse(io::IO_INTEGRITY_FAILURE));
                }
                // SEAM-05 INV-IO-45: S6.21 gap 3d' (nv-stx's ruling (b)): both paths are compared on one key, the stored
                // row's order stamp. A by-order row's is its generation; a two-sync row's is its `uploaded_ns`, its commit
                // time, which under option (A) is a TSO taken after its key's answered stamps (the writer's fence), while
                // its arrival generation (1, or the stored one + 1) is no stamp. Without this a given-up answered copy,
                // replayed at a later start, replaced a re-upload committed two-sync after it
                if p.record.part_generation.max(p.record.uploaded_ns) >= uploaded_ns {
                    fate = PartFate::Superseded;
                    part_generation = uploaded_ns;
                    return settled_part_handoff(txn, req, bucket).await;
                }
            }
        }
        let (generation, base) = match &previous {
            Some(p) if by_order => (uploaded_ns, Some(p.revision)),
            None if by_order => (uploaded_ns, None),
            None => (1, None),
            Some(p) => {
                // SEAM-03 INV-MD-38: a stored part body names the part number of the key it is stored under
                if p.record.part_number != u32::from(req.part_number) {
                    tracing::error!(
                        request_id = %staged.ctx.request_id(),
                        origin = ORIGIN,
                        "io.multipart: a stored part names another part number than its key; refused"
                    );
                    return Err(refuse(io::IO_INTEGRITY_FAILURE));
                }
                // Rule (SEAM-05 §3.17 Part replacement): g+1; the g records become unreferenced staging
                let g = p
                    .record
                    .part_generation
                    .checked_add(1)
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                (g, Some(p.revision))
            }
        };
        let part = MultipartPart {
            part_number: u32::from(req.part_number),
            part_generation: generation,
            // one attempt per part generation in the pilot
            attempt: 1,
            size: staged.put.len,
            etag: staged.etag.clone(),
            // the verified part checksum, for CompleteMultipartUpload's per-part comparison (SEAM-07 INV-S3-22)
            checksum: match (req.checksum_alg, req.checksum) {
                (alg, Some(value)) if alg != 0 => Some(Checksum {
                    alg,
                    scope: ChecksumScope::Full as i32,
                    value: value.to_vec(),
                }),
                _ => None,
            },
            staged_manifest_id: staged.manifest_id.as_bytes().to_vec(),
            receipt_set_ref: Vec::new(),
            uploaded_ns,
        };
        txn.put_if_revision(&part_key, &part, base)?;
        // q79 C8a (review M1; nv-stx's ruling, condition 1): the replaced row's manifest is unreferenced staging once no
        // part row names it; its durable handoff commits with the replacement (two-sync and by-order alike), never after
        if let Some(p) = &previous
            && p.record.staged_manifest_id != staged.manifest_id.as_bytes()
        {
            replaced_handoff(txn, req, bucket, &p.record.staged_manifest_id).await?;
        }
        // q79 C7 (nv-stx's ruling, condition (ii)): the staged leaves are exactly pages 1..=n of this manifest, each
        // the page its root entry's digest names, and no page n + 1
        if !leaves.is_empty() {
            check_leaves(txn, &page_key, &leaves).await?;
        }
        // q79 C8b (as C3's backstop): a resumed part's skipped leaves must still be Protected, read locked here
        check_skipped_leaves(txn, staged, &skipped).await?;
        // the staged manifest: fresh IDs, so every row is expected absent
        txn.put_if_revision(&page_key, &page, None)?;
        for (k, v) in &directory {
            txn.put_if_revision(k, v, None)?;
        }
        // D37 K2: each entry's RecordOwner intent commits with it, expected absent
        for (k, v) in &owners {
            txn.put_if_revision(k, v, None)?;
        }
        // S4.12 B1, S4.12b B2: each stripe's descriptor, expected absent (a fresh EcGroupId), next to its members' rows
        #[cfg(feature = "ec-provisional")]
        for (k, v) in &descriptors {
            txn.put_if_revision(k, v, None)?;
        }
        part_generation = generation;
        Ok(())
    })
    .await?;
    Ok((
        PartOutcome {
            part_generation,
            commit_ts,
        },
        fate,
    ))
}

/// q79 C8a: emits the `PartReplaced` handoff (kind 8) for the stored part row `req` replaces, whose manifest is
/// `replaced`, inside the replacing transaction. The handoff carries the SHA-256 of that manifest's root (page 0, read
/// here) for the consumer's walk, under the request's `handoff_event_id` (unused otherwise by a part, which commits no
/// version). An invalid manifest ID or a missing root page is `ERR_INTERNAL`.
async fn replaced_handoff<T: GuardedTxn>(
    txn: &mut T,
    req: &PartCommitRequest<'_>,
    bucket: BucketId,
    replaced: &[u8],
) -> Result<(), NvStxError> {
    let staged = req.staged;
    let bad = || refuse(err::ERR_INTERNAL);
    // a part commits no version, so its request's overwrite handoff ID is free for this one
    let event_id = staged.handoff_event_id;
    let manifest = ManifestId::from_bytes(<[u8; 16]>::try_from(replaced).map_err(|_| bad())?)
        .map_err(|_| bad())?;
    let root = txn
        .get::<ManifestPageBody>(&ManifestPageKey {
            bucket,
            key: staged.put.key.clone(),
            manifest,
            page: 0,
        })
        .await?
        .ok_or_else(|| {
            tracing::error!(
                request_id = %staged.ctx.request_id(),
                origin = ORIGIN,
                "io.multipart: a stored part names a manifest with no root page; the re-upload is refused"
            );
            bad()
        })?;
    let root_digest: [u8; 32] = sha256(root.record.as_bytes())
        .as_slice()
        .try_into()
        .map_err(|_| bad())?;
    let h = Handoff::PartReplaced {
        bucket,
        key: staged.put.key.clone(),
        generation: staged.put.generation,
        upload: req.upload_id,
        part_number: req.part_number,
        manifest,
        root_digest,
    };
    let ev = gc_handoff::draft(
        staged.ctx,
        event_id,
        staged.commit_id,
        staged.committed_at_ns,
        &h,
    )
    .ok_or_else(bad)?;
    txn.emit(ev).await?;
    Ok(())
}

/// q79 C7: stages a part's leaf pages (pages 1..=n of its manifest, [`MAX_INLINE_RECORDS`] records each, in order),
/// one CP-019 transaction each: the page, its records' RecordDirectory entries and owners, every row expected absent
/// (leaf page keys are create-only), and the leaf's own marker under its commit identity. Returns the Interior root's
/// entries over them. Each transaction's key count is bounded by the page width, never by the part's size (INV-IO-04).
/// A leaf that is not staged abandons the part with nothing committed (`IO_CANDIDATE_ABANDONED`).
///
/// q79 C8b (resumable staging, as C3's chunks): a leaf whose own marker already reads Committed for this part's key
/// and generation was staged under the same identity by an earlier attempt (a replay resuming an answered part); it is
/// not staged again, its root entry is the same pure function of its receipts, and its RecordDirectory keys are
/// returned so the part commit re-reads them locked ([`check_skipped_leaves`]). An Abandoned leaf marker, or one naming
/// another object, is `IO_INTEGRITY_FAILURE`.
async fn stage_part_leaves<Md: MetadataAuthority>(
    md: &Md,
    req: &PartCommitRequest<'_>,
    bucket: BucketId,
    by_order: bool,
) -> Result<(Vec<InteriorEntry>, Vec<RecordDirectoryKey>), NvStxError> {
    let staged = req.staged;
    let leaves = req.leaves;
    let scope = MetadataScope::from_verified(staged.ctx, ScopePurpose::ObjectIo)?;
    // q79 C7 (nv-stx's ruling Q2): the first leaf transaction also commits the part's durable handoff of every leaf it
    // will stage, so a part whose commit fails or crashes, or that a later upload of its number replaces, leaves CP-017
    // the event (kind 7); its leaves are unreferenced staging once no part row of the upload names this manifest
    let mut handoff = {
        let lease = staged
            .receipts
            .first()
            .map(|r| r.staging_lease_id)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let h = part_pages_handoff(req, bucket, lease, by_order)?;
        let event_id = staged
            .staged_event_id
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let first = leaves.first().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        Some(
            gc_handoff::draft(staged.ctx, event_id, *first, staged.committed_at_ns, &h)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        )
    };
    let mut entries = Vec::with_capacity(leaves.len());
    let mut skipped = Vec::new();
    let mut start = 0u64;
    for (index, (commit, receipts)) in leaves
        .iter()
        .zip(staged.receipts.chunks(MAX_INLINE_RECORDS as usize))
        .enumerate()
    {
        let page_number = u32::try_from(index)
            .ok()
            .and_then(|i| i.checked_add(1))
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        #[cfg_attr(not(feature = "ec-provisional"), allow(unused_mut))]
        let mut leaf = part_leaf(staged, page_number, start, receipts)?;
        // S4.12b B2 (A2's chunk rule for a part's leaf pages): the leaf's data entries name their stripes, and the
        // stripes that close in it (their last data record is one of its records) commit their parity entries, owners
        // and descriptors with it (SEAM-05 INV-IO-04: at most the leaf's 16 records' stripes per transaction). The page
        // bytes hold no stripe, so its digest (the root's entry) is unchanged; a resumed leaf's parity keys join the
        // locked Protected recheck (`skipped`)
        #[cfg(feature = "ec-provisional")]
        let descriptors = {
            let first = index
                .checked_mul(MAX_INLINE_RECORDS as usize)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            super::publication::stripe::stamp_records(staged, first, &mut leaf)?;
            super::publication::stripe::descriptor_rows_closing(
                staged,
                first,
                first.saturating_add(receipts.len()),
            )?
        };
        let page_key = ManifestPageKey {
            bucket,
            key: staged.put.key.clone(),
            manifest: staged.manifest_id,
            page: page_number,
        };
        let marker = marker(bucket, &staged.put.key, staged.put.generation, *commit);
        let failed = |e: &NvStxError| {
            tracing::warn!(
                request_id = %staged.ctx.request_id(),
                origin = ORIGIN,
                leaf = page_number,
                store.code = ?e.code(),
                "io.multipart: a part's leaf page was not staged; the part is abandoned, nothing committed"
            );
            NvStxError::builder(io::IO_CANDIDATE_ABANDONED)
                .origin(ORIGIN)
                .build()
        };
        let end = start
            .checked_add(receipts.iter().map(|r| r.logical_length).sum::<u64>())
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let child_sha256: [u8; 32] = leaf
            .root
            .root_digest
            .as_slice()
            .try_into()
            .map_err(|_| refuse(err::ERR_INTERNAL))?;
        let entry = InteriorEntry {
            child_page_number: page_number,
            logical_start: start,
            logical_end: end,
            child_sha256,
        };
        start = end;
        let mut txn = md
            .begin(&scope, TxnOptions::publication(scope.deadline()))
            .await?;
        // q79 C8b: a leaf already staged under its own identity is not staged again
        match leaf_staged(
            &mut txn,
            bucket,
            &staged.put.key,
            staged.put.generation,
            *commit,
        )
        .await
        {
            Ok(false) => {}
            Ok(true) => {
                let _ = txn.rollback().await;
                // an unanswered part is never resumed, and its staged leaf 1 already carries kind 7
                if index == 0 && !by_order {
                    handoff = None;
                }
                skipped.extend(leaf.directory.iter().map(|(k, _)| k.clone()));
                entries.push(entry);
                continue;
            }
            Err(e) => {
                let _ = txn.rollback().await;
                return Err(e);
            }
        }
        let mut wrote = txn.put_if_revision(&page_key, &leaf.page, None);
        for (k, v) in &leaf.directory {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        // D37 K2: the leaf's RecordOwner intents commit with its directory entries
        for (k, v) in &leaf.owners {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        // S4.12b B2: the descriptors of the stripes closing in this leaf, expected absent (fresh EcGroupIds), next to
        // their members' rows
        #[cfg(feature = "ec-provisional")]
        for (k, v) in &descriptors {
            if wrote.is_ok() {
                wrote = txn.put_if_revision(k, v, None);
            }
        }
        if let (Ok(()), Some(ev)) = (&wrote, handoff.take()) {
            // the partition head is locked last (SEAM-03 §3.12, OD-MD-06)
            wrote = txn.emit(ev).await.map(|_| ());
        }
        if let Err(e) = wrote {
            let _ = txn.rollback().await;
            return Err(failed(&e));
        }
        // S4.3 C2 (R-S43C1-c): a leaf's directory rows name the part's records, so its commit is guarded as the part's
        let guard = if by_order { None } else { guard_of(staged) };
        match guarded_commit(guard, txn, *commit, |t| t.commit(Some(marker))).await {
            Ok(_) => {}
            Err(e) if e.code() == io::IO_ADMISSION_REJECTED => return Err(e),
            Err(e) => return Err(failed(&e)),
        }
        entries.push(entry);
    }
    Ok((entries, skipped))
}

/// q79 C7/C8b: the durable handoff of a part's staged leaf pages: kind 7 for a two-sync part (its leaves are
/// unreferenced staging once nothing names its manifest and its lease is gone), kind 9 for an answered (ordered) part,
/// which names the part's own commit so its leaves retire only once that marker is terminal (lane nv-stx's ruling).
fn part_pages_handoff(
    req: &PartCommitRequest<'_>,
    bucket: BucketId,
    lease: StagingLeaseId,
    answered: bool,
) -> Result<Handoff, NvStxError> {
    let staged = req.staged;
    let leaves = u16::try_from(req.leaves.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(if answered {
        Handoff::AnsweredPartStagedPages {
            bucket,
            key: staged.put.key.clone(),
            generation: staged.put.generation,
            upload: req.upload_id,
            part_number: req.part_number,
            manifest: staged.manifest_id,
            lease,
            leaves,
            commit: staged.commit_id,
        }
    } else {
        Handoff::PartStagedPages {
            bucket,
            key: staged.put.key.clone(),
            generation: staged.put.generation,
            upload: req.upload_id,
            part_number: req.part_number,
            manifest: staged.manifest_id,
            lease,
            leaves,
        }
    })
}

/// q79 C8b (lane nv-stx's ruling: every writer of an answered part's terminal marker re-emits kind 9 in that marker's
/// own transaction): an ordered part over one page that commits its marker alone (`Superseded` or `Orphaned`) hands its
/// staged leaves to CP-017 in this transaction, under the part request's `handoff_event_id` (unused in these fates: no
/// part row is replaced). A part with no leaves emits nothing.
async fn settled_part_handoff<T: GuardedTxn>(
    txn: &mut T,
    req: &PartCommitRequest<'_>,
    bucket: BucketId,
) -> Result<(), NvStxError> {
    if req.leaves.is_empty() {
        return Ok(());
    }
    let staged = req.staged;
    let lease = staged
        .receipts
        .first()
        .map(|r| r.staging_lease_id)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let h = part_pages_handoff(req, bucket, lease, true)?;
    let ev = gc_handoff::draft(
        staged.ctx,
        staged.handoff_event_id,
        staged.commit_id,
        staged.committed_at_ns,
        &h,
    )
    .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    txn.emit(ev).await?;
    Ok(())
}

/// q79 C8b: whether the leaf committing as `commit` is already staged: its marker reads Committed for this part's
/// bucket, key and generation. Absent is `false`; an Abandoned leaf marker, or one naming another object, is refused
/// (SEAM-05 INV-IO-44: one CommitId names one candidate), never read as either.
async fn leaf_staged<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    commit: CommitId,
) -> Result<bool, NvStxError> {
    let m = txn
        .get::<PublicationMarker>(&nv_stx_metadata::authority::PublicationMarkerKey::Object {
            bucket,
            key: key.clone(),
            commit,
        })
        .await?;
    match m {
        None => Ok(false),
        Some(m)
            if m.record.outcome == MarkerOutcome::Committed as i32
                && m.record.bucket_id.as_slice() == bucket.as_bytes()
                && m.record.key.as_slice() == key.as_bytes()
                && m.record.generation.as_slice() == generation.as_bytes() =>
        {
            Ok(true)
        }
        Some(_) => Err(refuse(io::IO_INTEGRITY_FAILURE)),
    }
}

/// q79 C8b backstop (C3's, for a part): inside the part commit, every RecordDirectory row of a leaf
/// [`stage_part_leaves`] skipped is re-read locked and must be Protected. A row that is Retiring or gone means CP-017
/// reclaimed what this part would name: `IO_INTEGRITY_FAILURE` (the caller holds its carrier; never a part over
/// retired rows), warned and counted.
async fn check_skipped_leaves<T: GuardedTxn>(
    txn: &mut T,
    staged: &PublishRequest<'_>,
    skipped: &[RecordDirectoryKey],
) -> Result<(), NvStxError> {
    if skipped.is_empty() {
        return Ok(());
    }
    let rows = txn.get_many::<RecordDirectoryEntry>(skipped, true).await?;
    let bad = rows
        .iter()
        .filter(|r| {
            r.as_ref()
                .is_none_or(|v| v.record.protection_state != ProtectionState::Protected as i32)
        })
        .count();
    if bad > 0 {
        tracing::error!(
            request_id = %staged.ctx.request_id(),
            origin = ORIGIN,
            rows = bad,
            "io.multipart: a resumed part's staged leaf rows are no longer Protected; the part is not committed"
        );
        return Err(refuse(io::IO_INTEGRITY_FAILURE));
    }
    Ok(())
}

/// q79 C7 (nv-stx's ruling, condition (ii)), inside the part commit: pages 1..=n of the part's manifest (`root_key`
/// names page 0) are exactly the leaves `entries` names, each with the SHA-256 its entry carries, and page n + 1 is
/// absent. Anything else is `IO_INTEGRITY_FAILURE`: the part is never committed over pages it did not stage.
async fn check_leaves<T: GuardedTxn>(
    txn: &mut T,
    root_key: &ManifestPageKey,
    entries: &[InteriorEntry],
) -> Result<(), NvStxError> {
    let page = |n: u32| ManifestPageKey {
        page: n,
        ..root_key.clone()
    };
    for e in entries {
        let got = txn
            .get::<ManifestPageBody>(&page(e.child_page_number))
            .await?;
        if got.is_none_or(|p| sha256(p.record.as_bytes()) != e.child_sha256.to_vec()) {
            return Err(refuse(io::IO_INTEGRITY_FAILURE));
        }
    }
    let past = u32::try_from(entries.len())
        .ok()
        .and_then(|n| n.checked_add(1))
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    if txn.get::<ManifestPageBody>(&page(past)).await?.is_some() {
        return Err(refuse(io::IO_INTEGRITY_FAILURE));
    }
    Ok(())
}

/// The smallest non-final part (MVP §8 L578; SEAM-05 §3.17 limits).
pub const MIN_PART_SIZE: u64 = 5 * 1024 * 1024;
/// The largest assembled object: 50,000 GiB (MVP §8 L578; SEAM-05 §3.17 limits).
pub const MAX_OBJECT_SIZE: u64 = 53_687_091_200_000;

/// One entry of the client's ordered part list, as the lb relays it (SEAM-08 `CompletedPart`).
#[derive(Clone, Copy, Debug)]
pub struct ListedPart<'a> {
    /// The part number, 1..=10,000.
    pub part_number: u32,
    /// The ETag as the client sent it (1..=64 bytes, quoted or not).
    pub etag: &'a [u8],
    /// The client's part checksum algorithm (SEAM-08 codes 1..=4); 0 = none listed.
    pub checksum_alg: u32,
    /// That checksum's value; empty when `checksum_alg` is 0.
    pub checksum: &'a [u8],
}

/// (S6.25; SEAM-05 E11, SEAM-18 T1) The kernel-minted IDs of a Complete's T1 `io.object.published` record: the audit
/// event's (SEAM-02 0x00A3) and its `audit.required` outbox event's (SEAM-02 0x0022). Object-io mints nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CompleteAudit {
    pub audit_event_id: AuditEventId,
    pub outbox_event_id: OutboxEventId,
}

/// (S6.25) What a Complete that published a version commits to its outbox ([`complete_events`]).
#[derive(Clone, Copy, Debug)]
pub struct CompleteEvents<'a> {
    pub ctx: &'a RequestContext,
    pub bucket: BucketId,
    pub key: &'a ObjectKey,
    pub generation: InternalGenerationId,
    pub commit_id: CommitId,
    /// The publication's stamp (`committed_at_ns`, or an ordered Complete's `T_c`).
    pub at_ns: i64,
    pub version_seq: u64,
    pub length: u64,
    /// The version the Complete took out of the head (an unversioned overwrite), handed to CP-017.
    pub superseded: Option<InternalGenerationId>,
    pub handoff_event_id: OutboxEventId,
    pub committed_event_id: Option<OutboxEventId>,
    pub audit: CompleteAudit,
}

/// (S6.25) The outbox events of a Complete that published a version, in commit order: the superseded version's
/// `gc.handoff`, the version's `object.committed` (with a consumer), and last its T1 `io.object.published` record
/// (`audit.required`), all in the object's partition. The record is what lets the namespace's T1 reserve drain: the
/// audit sealer seals, and so acks through the last order its read covered, only a partition read that holds an
/// `audit.required` event, so a Complete with no record left its events counted (nv-stx2's finding (2) on #1946). One record per committed version, never per part; a Superseded
/// or Repeated ordered Complete, an aborted or a refused one publishes no version and writes none (SEAM-18 owner's
/// conditions, 11 November 2026).
///
/// # Errors
/// `ERR_INTERNAL` when an event does not encode (a wiring fault), so no version is published without its record.
pub fn complete_events(e: &CompleteEvents<'_>) -> Result<Vec<OutboxEventDraft>, NvStxError> {
    let mut events = Vec::with_capacity(3);
    if let Some(generation) = e.superseded {
        let h = Handoff::Superseded {
            bucket: e.bucket,
            key: e.key.clone(),
            generation,
        };
        events.push(
            gc_handoff::draft(e.ctx, e.handoff_event_id, e.commit_id, e.at_ns, &h)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        );
    }
    // WP-D1-07 task 5 (SEAM-05 §3.28): the assembled version's object.committed event, only when a consumer exists
    if let Some(event_id) = e.committed_event_id {
        let c = super::committed_event::Committed {
            bucket: e.bucket,
            key: e.key.clone(),
            generation: e.generation,
            commit_id: e.commit_id,
            version_seq: e.version_seq,
            length: e.length,
        };
        events.push(
            // a Complete is never the derived path (the origin marker is WP-D2-05's, set from a job)
            super::committed_event::draft(e.ctx, event_id, e.at_ns, &c, false)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        );
    }
    // SEAM-18 INV-TEL-02: the version's T1 record commits with it (SEAM-05 E11); a refused event fails the Complete
    let published = super::published_audit::Published {
        ctx: e.ctx,
        bucket: e.bucket,
        key: e.key,
        generation: e.generation,
        commit_id: e.commit_id,
        audit_event_id: e.audit.audit_event_id,
        outbox_event_id: e.audit.outbox_event_id,
        at_ns: e.at_ns,
    };
    events.push(super::published_audit::draft_of(&published, e.version_seq)?);
    Ok(events)
}

/// One CompleteMultipartUpload.
#[derive(Clone, Copy, Debug)]
pub struct CompleteRequest<'a> {
    /// The kernel-minted context (its scope, bucket, principal, policy and pinned pipeline).
    pub ctx: &'a RequestContext,
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The object key the request names.
    pub key: &'a ObjectKey,
    /// The upload completed.
    pub upload_id: UploadId,
    /// `CompleteTarget.generation`: the lb-minted, token-bound generation the assembled object is published under.
    pub generation: InternalGenerationId,
    /// The publication's commit identity, storage-minted and fresh.
    pub commit_id: CommitId,
    /// The assembly manifest's identity, storage-minted and fresh.
    pub manifest_id: ManifestId,
    /// The client's ordered part list: 1..=10,000 entries, strictly ascending.
    pub parts: &'a [ListedPart<'a>],
    /// `committed_at_ns` (informational, never a decision; SEAM-06 INV-LK-31); positive.
    pub committed_at_ns: i64,
    /// The placement generation the Dispatch pins; never 0.
    pub placement_generation: u64,
    /// The ID of the `gc.handoff` outbox event (SEAM-02 0x0022) the Complete commits with when it takes the head from
    /// another generation (an unversioned overwrite), so CP-017 reclaims the version it supersedes.
    pub handoff_event_id: OutboxEventId,
    /// (WP-D1-07 task 5) The ID of the `object.committed` outbox event the Complete commits with
    /// ([`super::committed_event`]), kernel-minted by the caller; `None` writes none (a node with no consumer).
    pub committed_event_id: Option<OutboxEventId>,
    /// (S6.25) The IDs of the T1 `io.object.published` record a published Complete commits with ([`complete_events`]).
    pub audit: CompleteAudit,
    /// (WP-D2-02) The metadata the assembled version stores: `None` stores none (the upload keeps no requested headers
    /// yet); `Some` is a pre-publish gate's accepted, rechecked result.
    pub metadata: Option<&'a PutMetadata>,
    /// (WP-D2-02) The candidate a pre-publish gate allowed ([`complete_candidate`]): the commit publishes only that
    /// candidate, and refuses with `IO_PUBLISH_CONFLICT` if its assembly differs (SEAM-05 INV-IO-26). `None`: no gate.
    pub gated: Option<&'a CompleteCandidate>,
    /// (WP-D2-03 task 4) A [`PublishGate`] run inside every attempt of the Complete's transaction, on that attempt's
    /// BucketRecord and NsPolicy stripe 0 (read only when a gate is set), before any write: the recheck of a
    /// pre-publish answer's generations. A refusal ends the Complete with nothing written and is never retried.
    pub gate: Option<&'a dyn PublishGate>,
    /// S3.5 (WP-D2-05 slice 1): the kernel's release decision on a gated Complete, written into the version release
    /// row as a PUT's ([`PublishRequest`]'s `release`); `None` (every ungated Complete) writes `Released`, no receipts
    /// and generation 0.
    pub release: Option<&'a ReleaseRecord>,
    /// S4.6 slice 2b: the bound version-lifecycle provider, asked inside each attempt on the BucketRecord it read, as
    /// a PUT publication asks it ([`super::versioning::publish_disposition`]); `None` serves only an unversioned bucket.
    pub versioning: Option<&'a dyn super::versioning::VersionPolicy>,
    /// S4.6 Object Lock slice 2 step 2d: the time sample G11 judges the bucket's default retention rule with, taken
    /// once before the transaction (`None`: unqualified, every build today).
    pub retention_time: Option<super::versioning::QualifiedTime>,
    /// (S4.7 folder ACL slice B) SEAM-08 `CompleteTarget.expected_head`: the selection nv-stx-lb's fresh Complete-time
    /// folder decision was made on. Guard G3's `HeadIs` arm holds the head read for update in C7 to it; a miss is
    /// `IO_SELECTION_MOVED` and nothing is published. `None`: no pin (a bucket with no folder).
    pub expected_head: Option<ExpectedHead>,
    /// S3 `If-None-Match: *` on the Complete (SEAM-08 `CompleteTarget.if_none_match_any`): SEAM-05 guard G3 on the head
    /// read for update in C7, as a PUT publication checks it; a miss is `IO_PRECONDITION_FAILED` (412) and nothing is
    /// published. `false`: unconditional.
    pub if_none_match_any: bool,
    /// (S4.19 PR-A) The node's metering switch is on (`[billing] metering_enabled`): an unlimited bucket's assembled
    /// length is counted on its metered counter ([`super::quota::charge_metered_in`]). `false` (the default
    /// configuration) charges exactly as before ([`super::quota::charge_in`]): no other usage read or write.
    pub metered: bool,
    /// (S4.20, SEAM-25 §3.8) The ID of the `metering.evidence` outbox event the Complete commits with while `metered`
    /// (SEAM-02 0x0022), kernel-minted by the caller: required then (`ERR_INTERNAL` before any transaction otherwise)
    /// and unused when not metered.
    pub metering_event_id: Option<OutboxEventId>,
}

/// (WP-D2-02) What an `object.pre-publish` gate is shown for a CompleteMultipartUpload, read before the commit
/// transaction opens (SEAM-16 INV-EXT-17): the assembled object's length and multipart ETag, and the digest of its
/// ordered parts that a receipt binds (WP-D2-03 task 3 (b)).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteCandidate {
    /// The assembled object's length.
    pub len: u64,
    /// Its multipart ETag (`<md5 of the part MD5s>-<parts>`).
    pub etag: Vec<u8>,
    /// SHA-256 over the ordered part entries, each `part_manifest_id` (16) ‖ `logical_start` (u64 BE) ‖
    /// `logical_end` (u64 BE) ‖ `part_root_sha256` (32): the assembly's identity at manifest level (the parts carry no
    /// payload SHA-256, R19). A receipt for a Complete is bound to it, and the gated commit checks it again.
    pub parts_digest: [u8; 32],
}

/// A committed CompleteMultipartUpload.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompleteOutcome {
    /// The published generation (the request's).
    pub generation: InternalGenerationId,
    /// Its commit-order sequence.
    pub version_seq: u64,
    /// The commit identity.
    pub commit_id: CommitId,
    /// The metadata commit timestamp.
    pub commit_ts: u64,
    /// The assembled object's length.
    pub logical_length: u64,
    /// The multipart ETag, `"<hex>-<N>"` with its quotes.
    pub etag: Vec<u8>,
    /// S4.6 slice 2b: the published version's kind in an Enabled or Suspended bucket, so the answer names it
    /// (`x-amz-version-id`); `None` in an unversioned bucket, which names no version.
    pub public_version: Option<super::versioning::PublicVersion>,
}

/// An ETag with one surrounding pair of `"` removed (S3 clients send the ETag quoted or not).
fn unquoted(e: &[u8]) -> &[u8] {
    match e {
        [b'"', inner @ .., b'"'] => inner,
        _ => e,
    }
}

fn hex_nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// The 16-byte MD5 a single-part ETag (`"` + 32 hex + `"`) names; `None` for any other form.
fn etag_md5(stored: &[u8]) -> Option<[u8; 16]> {
    let hex = unquoted(stored);
    if hex.len() != 32 {
        return None;
    }
    let (pairs, _) = hex.as_chunks::<2>();
    let mut out = [0u8; 16];
    for (o, [hi, lo]) in out.iter_mut().zip(pairs) {
        *o = (hex_nibble(*hi)? << 4) | hex_nibble(*lo)?;
    }
    Some(out)
}

/// The S3 multipart ETag (SEAM-07 §3.11 validators table): `"` + lower-case hex MD5 of the parts' concatenated 16-byte
/// binary MD5s, in part order, + `-` + the part count + `"`. `None` when a stored part ETag is not an MD5.
pub(crate) fn multipart_etag(part_etags: &[&[u8]]) -> Option<Vec<u8>> {
    let mut h = Md5::new();
    for e in part_etags {
        h.update(etag_md5(e)?);
    }
    let digest = h.finalize();
    let mut out = Vec::with_capacity(48);
    out.push(b'"');
    for b in digest.iter() {
        out.extend_from_slice(format!("{b:02x}").as_bytes());
    }
    out.extend_from_slice(format!("-{}\"", part_etags.len()).as_bytes());
    Some(out)
}

/// A stored record that cannot be what Complete reads (a fault of the store, never of the client): logged, then
/// `IO_INTEGRITY_FAILURE`.
fn integrity(ctx: &RequestContext, what: &'static str) -> NvStxError {
    tracing::error!(
        request_id = %ctx.request_id(),
        origin = ORIGIN,
        what,
        "io.multipart: CompleteMultipartUpload read an inconsistent record; refused"
    );
    refuse(io::IO_INTEGRITY_FAILURE)
}

/// The checks that need no metadata read, run before the first `begin`.
fn complete_precheck(req: &CompleteRequest<'_>) -> Result<(), NvStxError> {
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C3) an export-read context completes no upload
    super::engine::refuse_export_read(req.ctx)?;
    same_bucket(req.ctx, req.bucket)?;
    if req.parts.is_empty() || req.committed_at_ns <= 0 || req.placement_generation == 0 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // the lb's validate_target refused a disordered list already; here it is the client's InvalidPartOrder
    let mut last = 0u32;
    for p in req.parts {
        if !is_part_number(p.part_number) || p.part_number <= last {
            return Err(refuse(s3::S3_PART_ORDER_INVALID));
        }
        last = p.part_number;
    }
    Ok(())
}

/// The encoded root page, the other pages as `(page number, page)`, and the `page_count` (the root counted).
type AssemblyPages = (Vec<u8>, Vec<(u32, Vec<u8>)>, u32);

/// C6: the assembly's manifest pages, as `(root page, [(page number, page)], page_count)`. Up to 509 part entries
/// the root is the one level-0 ASSEMBLY page. Above that, the entries fill level-0 ASSEMBLY pages 1..=k (509 a page)
/// under a level-1 root of interior entries, each naming its page's number, range and SHA-256.
fn assembly_pages(
    req: &CompleteRequest<'_>,
    total: u64,
    entries: Vec<PartEntry>,
) -> Result<AssemblyPages, NvStxError> {
    let scope = req.ctx.scope();
    let internal = |_| refuse(err::ERR_INTERNAL);
    let page = |level: u8, root: bool, number: u32, (lo, hi): (u64, u64), entries: Entries| {
        encode_manifest_page(
            &ManifestPageV1 {
                page_level: level,
                root,
                assembly: true,
                manifest_id: *req.manifest_id.as_bytes(),
                page_number: number,
                logical_start: lo,
                logical_end: hi,
                object_logical_length: total,
                tenant_id: *scope.tenant.as_bytes(),
                namespace_id: *scope.namespace.as_bytes(),
                entries,
                auth_tag: None,
            },
            AuthTagPolicy::Absent,
        )
        .map_err(|_| refuse(err::ERR_INTERNAL))
    };
    if entries.len() <= MAX_PAGE_ENTRIES {
        let root = page(0, true, 0, (0, total), Entries::Part(entries))?;
        return Ok((root, Vec::new(), 1));
    }
    let mut children = Vec::new();
    let mut interior = Vec::new();
    for (i, chunk) in entries.chunks(MAX_PAGE_ENTRIES).enumerate() {
        let number = u32::try_from(i + 1).map_err(internal)?;
        let (Some(first), Some(last)) = (chunk.first(), chunk.last()) else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let range = (first.logical_start, last.logical_end);
        let bytes = page(0, false, number, range, Entries::Part(chunk.to_vec()))?;
        // SEAM-04 INV-PF-33: the parent names each child page by number, range and digest, so a reader verifies the
        // child (`verify_child`) before it interprets it
        let child_sha256: [u8; 32] = sha256(&bytes)
            .try_into()
            .map_err(|_| refuse(err::ERR_INTERNAL))?;
        interior.push(InteriorEntry {
            child_page_number: number,
            logical_start: range.0,
            logical_end: range.1,
            child_sha256,
        });
        children.push((number, bytes));
    }
    // 10,000 parts make 20 level-0 pages, so one level-1 root (509 entries) always holds them
    if interior.len() > MAX_PAGE_ENTRIES {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let root = page(1, true, 0, (0, total), Entries::Interior(interior))?;
    let page_count = u32::try_from(children.len() + 1).map_err(internal)?;
    Ok((root, children, page_count))
}

/// One attempt's assembly: the parts read (C3), checked (C4) and their page-0 digests (C5).
struct Assembly {
    entries: Vec<PartEntry>,
    total: u64,
    etag: Vec<u8>,
    /// [`CompleteCandidate::parts_digest`].
    parts_digest: [u8; 32],
}

/// C3-C5 inside the attempt's transaction. `lock` reads the listed parts for update (the commit); the read-only
/// candidate pass ([`complete_candidate`]) takes no lock.
async fn assemble<T: GuardedTxn>(
    txn: &mut T,
    req: &CompleteRequest<'_>,
    lock: bool,
) -> Result<Assembly, NvStxError> {
    let ctx = req.ctx;
    // C3: every listed part, read for update, so a concurrent re-upload of a listed part conflicts this commit
    let keys = req
        .parts
        .iter()
        .map(|listed| {
            let part = u16::try_from(listed.part_number).map_err(|_| refuse(err::ERR_INTERNAL))?;
            Ok(MultipartPartKey {
                bucket: req.bucket,
                upload: req.upload_id,
                part,
            })
        })
        .collect::<Result<Vec<_>, NvStxError>>()?;
    // one batched locking read for the whole list, not one round trip per part (Complete was linear in the parts)
    let stored = txn.get_many::<MultipartPart>(&keys, lock).await?;
    // SEAM-03 INV-MD-19: one answer per key, never a short list read as absent parts (#975 review L4)
    if stored.len() != keys.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let mut parts = Vec::with_capacity(req.parts.len());
    for (listed, got) in req.parts.iter().zip(stored) {
        let Some(p) = got else {
            return Err(refuse(s3::S3_PART_INVALID));
        };
        // SEAM-03 INV-MD-38: a stored part body names the part number of the key it is stored under
        if p.record.part_number != listed.part_number {
            return Err(integrity(ctx, "part number differs from its key"));
        }
        // the client's ETag must name this part's committed generation exactly (quotes aside)
        if unquoted(&p.record.etag) != unquoted(listed.etag) {
            return Err(refuse(s3::S3_PART_INVALID));
        }
        // SEAM-07 INV-S3-22: a part checksum the client lists is verified against the one the part was stored with
        // (the trailer value the lb matched), never ignored: another algorithm is BadDigest, no stored checksum or
        // another value is InvalidPart
        if listed.checksum_alg != 0 {
            match &p.record.checksum {
                Some(c) if c.alg != listed.checksum_alg => {
                    return Err(refuse(s3::S3_CHECKSUM_MISMATCH));
                }
                Some(c) if c.value.as_slice() == listed.checksum => {}
                _ => return Err(refuse(s3::S3_PART_INVALID)),
            }
        }
        parts.push(p.record);
    }
    // C4: every part but the last is at least 5 MiB; the total is checked u64 and bounded (MVP §8 L578, L582)
    let last = parts.len().saturating_sub(1);
    let mut total = 0u64;
    for (i, p) in parts.iter().enumerate() {
        if i < last && p.size < MIN_PART_SIZE {
            return Err(refuse(s3::S3_PART_TOO_SMALL));
        }
        // SEAM-05 INV-IO-40: checked u64, never wrapped
        total = total
            .checked_add(p.size)
            .ok_or_else(|| refuse(s3::S3_ENTITY_TOO_LARGE))?;
    }
    if total > MAX_OBJECT_SIZE {
        return Err(refuse(s3::S3_ENTITY_TOO_LARGE));
    }
    // C5: one part-manifest entry per part, naming its manifest and the digest of its page 0
    let own = ctx.scope();
    let mut ids = Vec::with_capacity(parts.len());
    let mut page_keys = Vec::with_capacity(parts.len());
    for p in &parts {
        // pilot bound: a part-manifest entry covers a non-empty range (SEAM-04 §3.13), so a zero-length (final) part
        // cannot be assembled
        if p.size == 0 {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let id: [u8; 16] = p
            .staged_manifest_id
            .as_slice()
            .try_into()
            .map_err(|_| integrity(ctx, "staged_manifest_id"))?;
        let manifest =
            ManifestId::from_bytes(id).map_err(|_| integrity(ctx, "staged_manifest_id"))?;
        ids.push(id);
        page_keys.push(ManifestPageKey {
            bucket: req.bucket,
            key: req.key.clone(),
            manifest,
            page: 0,
        });
    }
    // one batched read of every part's page 0, not one round trip per part
    let pages = txn.get_many::<ManifestPageBody>(&page_keys, false).await?;
    // SEAM-03 INV-MD-19: one answer per key, never a short list read as missing pages (#975 review L4)
    if pages.len() != page_keys.len() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let mut entries = Vec::with_capacity(parts.len());
    let mut offset = 0u64;
    for ((p, id), got) in parts.iter().zip(ids).zip(pages) {
        let Some(page) = got else {
            return Err(integrity(ctx, "part manifest page missing"));
        };
        let bytes = page.record.as_bytes();
        // SEAM-04 INV-PF-33: the part's page is decoded and checked before its digest is bound into the assembly
        let decoded = decode_manifest_page(bytes, AuthTagPolicy::Absent)
            .map_err(|_| integrity(ctx, "part manifest page does not decode"))?;
        if !decoded.root
            || decoded.assembly
            || decoded.manifest_id != id
            || decoded.tenant_id != *own.tenant.as_bytes()
            || decoded.namespace_id != *own.namespace.as_bytes()
            || decoded.object_logical_length != p.size
        {
            return Err(integrity(
                ctx,
                "part manifest page is not the part's own root",
            ));
        }
        let end = offset
            .checked_add(p.size)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let digest: [u8; 32] = sha256(bytes)
            .try_into()
            .map_err(|_| refuse(err::ERR_INTERNAL))?;
        // SEAM-05 INV-IO-24: the assembly references the part's manifest by identity and root digest; no payload or
        // extent is copied
        entries.push(PartEntry {
            part_manifest_id: id,
            logical_start: offset,
            logical_end: end,
            part_root_sha256: digest,
        });
        offset = end;
    }
    let etags: Vec<&[u8]> = parts.iter().map(|p| p.etag.as_slice()).collect();
    let etag =
        multipart_etag(&etags).ok_or_else(|| integrity(ctx, "a part ETag is not an MD5 ETag"))?;
    // WP-D2-03 task 3 (b): the ordered parts' identity, the digest a Complete's receipt binds
    let mut framed = Vec::with_capacity(entries.len() * 64);
    for e in &entries {
        framed.extend_from_slice(&e.part_manifest_id);
        framed.extend_from_slice(&e.logical_start.to_be_bytes());
        framed.extend_from_slice(&e.logical_end.to_be_bytes());
        framed.extend_from_slice(&e.part_root_sha256);
    }
    let parts_digest: [u8; 32] = sha256(&framed)
        .try_into()
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(Assembly {
        entries,
        total,
        etag,
        parts_digest,
    })
}

/// (WP-D2-02) The candidate a CompleteMultipartUpload would publish, read without locks in a transaction that is rolled
/// back: the upload must be this key's and `Initiated`, and the listed parts must assemble (C3-C5). A pre-publish gate
/// is asked about it after this returns and before [`complete_upload`] opens its commit (SEAM-16 INV-EXT-17), which
/// then publishes only this candidate (`CompleteRequest::gated`).
///
/// # Errors
/// [`complete_upload`]'s precheck, C1 upload and C3-C4 refusals, and any store error. Nothing is written.
pub async fn complete_candidate<Md: MetadataAuthority>(
    md: &Md,
    req: &CompleteRequest<'_>,
) -> Result<CompleteCandidate, NvStxError> {
    complete_precheck(req)?;
    let ctx = req.ctx;
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let read = async {
        initiated_upload(&mut txn, &upload_key, req.key, UploadRead::Snapshot).await?;
        assemble(&mut txn, req, false).await
    }
    .await;
    // read only: nothing to commit, whatever the outcome
    let _ = txn.rollback().await;
    let a = read?;
    Ok(CompleteCandidate {
        len: a.total,
        etag: a.etag,
        parts_digest: a.parts_digest,
    })
}

/// (WP-D2-02) A CompleteMultipartUpload through a required `object.pre-publish` gate (SEAM-16 §3.10.4 `deny` policy):
/// the candidate is read ([`complete_candidate`]), `gate` is asked about it with no transaction open (SEAM-16
/// INV-EXT-17), and only its `Ok` metadata is published, on that exact candidate (SEAM-05 INV-IO-26), with the
/// release decision the gate's `Ok` carries in its version release row (S3.5; `None`, the ungated row). A gate's `Err`
/// is returned with nothing committed and the upload still `Initiated`.
///
/// # Errors
/// [`complete_candidate`]'s, the gate's own, and [`complete_upload`]'s (`IO_PUBLISH_CONFLICT` when the assembly is no
/// longer the candidate the gate allowed).
pub async fn complete_upload_gated<Md, G>(
    md: &Md,
    req: &CompleteRequest<'_>,
    gate: G,
) -> Result<CompleteOutcome, NvStxError>
where
    Md: MetadataAuthority,
    G: FnOnce(&CompleteCandidate) -> Result<(PutMetadata, Option<ReleaseRecord>), NvStxError>,
{
    complete_upload_gated_held(md, req, None, gate).await
}

/// [`complete_upload_gated`] by the holder of the key's writer lock (S5.12 step 2b), published as
/// [`complete_upload_held`].
///
/// # Errors
/// As [`complete_upload_gated`] and [`complete_upload_held`].
pub async fn complete_upload_gated_held<Md, G>(
    md: &Md,
    req: &CompleteRequest<'_>,
    writer: Option<&HeldWriter>,
    gate: G,
) -> Result<CompleteOutcome, NvStxError>
where
    Md: MetadataAuthority,
    G: FnOnce(&CompleteCandidate) -> Result<(PutMetadata, Option<ReleaseRecord>), NvStxError>,
{
    let candidate = complete_candidate(md, req).await?;
    let (metadata, release) = gate(&candidate)?;
    complete_upload_held(
        md,
        // S4.7 folder ACL slice B (pilot review H1): `expected_head` is the caller's, kept, never dropped here
        &CompleteRequest {
            metadata: Some(&metadata),
            gated: Some(&candidate),
            // SEAM-05 INV-IO-26: E5 records the decision that released this candidate
            release: release.as_ref(),
            ..*req
        },
        writer,
    )
    .await
}

/// CompleteMultipartUpload: publishes the assembled object and marks the upload `Completed`, in one transaction (module
/// doc, C1-C8).
///
/// # Errors
/// - Before any transaction: `ERR_CONCEALED_NOT_FOUND` (the context names another bucket), `S3_PART_ORDER_INVALID`
///   (a part number outside 1..=10,000 or not strictly ascending) and `ERR_INTERNAL` (an empty list,
///   `committed_at_ns` not positive, placement generation 0: wiring faults).
/// - C1: as Create's for a versioned or suspended bucket ([`super::versioning::publish_disposition`]);
///   `ERR_CONCEALED_NOT_FOUND` for no bucket record, or an
///   upload that is absent, another key's or not `Initiated`.
/// - C2: `ERR_UNSUPPORTED` (the pipeline generation moved), `IO_INTEGRITY_FAILURE` (another encryption profile).
/// - C3: `S3_PART_INVALID` (a listed part is absent or its ETag differs); `IO_INTEGRITY_FAILURE` (a stored part names
///   another number, or its manifest page is missing or not its own root, or its ETag is not an MD5 ETag).
/// - C4: `S3_PART_TOO_SMALL`, `S3_ENTITY_TOO_LARGE`; a zero-length part is `ERR_UNSUPPORTED` (pilot bound).
/// - C7: `IO_GENERATION_EXISTS` (another commit's version at the generation; logged as a security event);
///   `IO_SELECTION_MOVED` (S4.7 folder ACL slice B, G3 `HeadIs`: the head no longer selects `expected_head`).
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` (with this `CommitId`) and any other store error, as in the module
///   doc. On every error nothing was committed and the upload stays `Initiated` (SEAM-05 §3.17: "upload stays open").
pub async fn complete_upload<Md: MetadataAuthority>(
    md: &Md,
    req: &CompleteRequest<'_>,
) -> Result<CompleteOutcome, NvStxError> {
    complete_upload_held(md, req, None).await
}

/// [`complete_upload`] by the holder of the key's writer lock, presenting its token (S5.12 step 2b; SEAM-06 §3.9
/// "Multipart on a held object", rows 7-9). `writer` is the opened token's holding, as a held PUT's
/// ([`PublishRequest::writer`]): the Complete declares `Guard::WriterLockHeld` in place of `Guard::NoWriterLock`, and its
/// C7 lock read requires the record to still be that holding and the upload to have been created under it (the held
/// pin). `None` is [`complete_upload`], under which an upload the holder created never publishes.
///
/// # Errors
/// As [`complete_upload`]; with `writer`, `WriterLock::held_refusal`'s codes for a record that is not its holding, and
/// `LK_FENCED` for an upload not pinned under that holding (created with no token, under another holding, or before
/// S5.12 step 2a).
pub async fn complete_upload_held<Md: MetadataAuthority>(
    md: &Md,
    req: &CompleteRequest<'_>,
    writer: Option<&HeldWriter>,
) -> Result<CompleteOutcome, NvStxError> {
    complete_precheck(req)?;
    // SEAM-25 INV-BIL-02: (S4.20) a metered two-sync Complete without its evidence event's ID is a wiring fault:
    // refused before any transaction, never committed unmetered (the one-sync plan writes nothing; its ordered
    // publication carries its own ID, `OrderedComplete::metering_event_id`)
    if req.metered && req.metering_event_id.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let ctx = req.ctx;
    let bucket = ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let head_key = ObjectHeadKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    let marker = marker(req.bucket, req.key, req.generation, req.commit_id);
    type Out = (u64, u64, Vec<u8>, Option<super::versioning::PublicVersion>);
    let mut out: Option<Out> = None;
    let site = Site {
        op: "complete",
        upload: req.upload_id,
        part: 0,
    };
    let commit_ts = run(md, ctx, &marker, req.commit_id, site, async |txn| {
        // C1: the BucketRecord, read on every attempt but never locked (the bucket's one record would serialize every
        // Complete in it); S4.6 slice 2b: its versioning state is decided below as a PUT publication's is.
        // WP-D0-13 task 5: Complete publishes, so it carries the namespace fence (read with the BucketRecord, one round
        // trip) and the empty writer-lock read; the holder's own Complete (S5.12 step 2b) its WriterLockHeld instead
        let b = super::publication::fenced_bucket_as(
            txn,
            ctx.fencing().namespace_epoch,
            req.bucket,
            req.key,
            writer,
        )
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        // as Create: a bucket no longer Active is absent, so a Complete never publishes into a Deleting bucket
        if b.record.state != BucketState::Active as i32 {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        // S4.6 slice 2b (SEAM-05 destructive_gate): the bound provider decides on the state this attempt read, before
        // any write, as for a PUT; with none, a versioned record fails closed (501). Pure (SEAM-16 INV-EXT-17)
        let disposition =
            super::versioning::publish_disposition(req.versioning, b.record.versioning)?;
        // SEAM-25 INV-BIL-23: (S4.20) with metering on, the owner and whether a replaced current version stays retained
        // come from the BucketRecord read above, checked before any write exactly as a PUT publication checks them
        // (`publication::metered_bucket`: an owner that is not a principal refused, a Suspended bucket refused, owner
        // ruling STOP-5); metering off, nothing is checked
        let metering = if req.metered {
            Metering::Enabled
        } else {
            Metering::Disabled
        };
        let metered = super::publication::metered_bucket(Some(&b), metering)?;
        // WP-D2-03 task 4 (SEAM-05 INV-IO-05): the caller's gate runs on this attempt's own reads, before any write; it
        // reads nothing itself, and a refusal is never retried
        if let Some(gate) = req.gate {
            let stripe0 = txn
                .get::<PolicyStripe>(&PolicyStripeKey {
                    scope: StripeScope::Namespace,
                    stripe: 0,
                })
                .await?;
            gate.admit(&GateFacts {
                bucket: Some(&b.record),
                policy_stripe0: stripe0.as_ref().map(|s| &s.record),
            })
            .map_err(gate_refused)?;
        }
        // SEAM-05 INV-IO-32: G11 (S4.6 Object Lock slice 2 step 2d, owner ruling nv-stx-8c 7(ii)), the bucket's
        // default rule on the field 64 this attempt read, before any write; a refusal publishes nothing and the upload
        // stays Initiated. SEAM-06 INV-LK-22 OD-LK-07: no qualified time, no rule
        super::versioning::default_retention_gate(
            req.versioning,
            &b.record.provider_attachment,
            req.retention_time,
        )?;
        // C1, and C7's "upload state = Initiated": read for update, so a concurrent Abort or Complete conflicts (a part
        // commit reads it without a lock; C3's locks on the listed parts are what conflict a re-upload of one)
        let upload = initiated_upload(txn, &upload_key, req.key, UploadRead::ForUpdate).await?;
        // SEAM-05 INV-IO-24: C2, the current security requirements are rechecked, not only the initiation pin
        // SEAM-05 INV-IO-13: the parts were encoded under the pinned profile, explicit none included
        if upload.record.encryption_profile.as_slice() != bucket.encryption.id.as_bytes() {
            return Err(integrity(ctx, "upload pins another encryption profile"));
        }
        if upload.record.pipeline_generation != bucket.pipeline_generation.get() {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let a = assemble(txn, req, true).await?;
        // SEAM-05 INV-IO-26: a gated Complete publishes only the candidate its gate allowed
        if req.gated.is_some_and(|g| {
            g.len != a.total || g.etag != a.etag || g.parts_digest != a.parts_digest
        }) {
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        // C6: the root page, and above 509 parts the level-0 pages it names
        let (page_bytes, children, page_count) = assembly_pages(req, a.total, a.entries)?;
        let root = ManifestRootRef {
            manifest_id: req.manifest_id.as_bytes().to_vec(),
            page_count,
            root_digest: sha256(&page_bytes),
            page_format_version: PAGE_FORMAT_VERSION,
        };
        let root_sha256 = root.root_digest.clone();
        let page = ManifestPageBody::new(page_bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;
        // C7: the head, then the version key, read for update, as a PUT publication locks them
        let current = txn.get_for_update::<ObjectHead>(&head_key).await?;
        // S4.7 folder ACL slice B (SEAM-05 G3 HeadIs, INV-IO-07): the head read for update still selects what the
        // Complete-time folder decision saw; a miss ends the attempt (never retried as a guard-key conflict, never 412)
        if let Some(pin) = &req.expected_head
            && !super::publication::head_is(pin, current.as_ref())
        {
            return Err(selection_moved());
        }
        let existing = txn.get_for_update::<ObjectVersion>(&version_key).await?;
        // SEAM-05 INV-IO-54: the token-bound generation names no committed version (E2 expected absent)
        version_absent(ctx, req.generation, req.commit_id, existing.as_ref())?;
        // SEAM-06 INV-LK-05: §3.9, the pinned writer fence equals the current record (S5.12 step 2a), or the holder's
        // own holding (step 2b), read locked after the parts (C3) and in the head's lock order (C7, as the guard's
        // commit lock was), before any write
        pinned_fence_holds(txn, ctx, &upload.record, (req.bucket, req.key), writer).await?;
        // SEAM-05 INV-IO-07: (S3 If-None-Match) G3 on the head read for update, after the replay check (R3 before G3, as
        // a PUT: an own committed attempt reconciles, never fails its own precondition); a miss is never retried
        if req.if_none_match_any
            && !super::publication::g3_holds(&PutCondition::IfNoneMatchAny, current.as_ref())
        {
            return Err(super::publication::precondition_failed());
        }
        // SEAM-21 INV-ADM-02: (owner ruling R7, F8) on a limited bucket the assembled length, net of the version it
        // replaces, is charged here, W1 and E8 in this one transaction; a Complete that does not fit is
        // ADM_QUOTA_EXCEEDED and nothing commits, so multipart never bypasses the limit. SEAM-21 INV-ADM-12: (S4.20
        // finding 4, SEAM-21 owner ruling of 24 November 2026) as a PUT publication charges (publication.rs, E8): only an
        // Unversioned bucket's Complete replaces the current version (`+L_new − L_old`); an Enabled or Suspended one
        // keeps it retained (`+L_new`; Suspended counted as versioned: over-counts, never under, `quota::net_delta`)
        let unversioned = b.record.versioning == Versioning::Unversioned as i32;
        let delta = super::quota::net_delta(a.total, unversioned, current.as_ref());
        // SEAM-25 INV-BIL-05: (S4.20) the Complete's lifecycle evidence, from values this transaction holds (the head read
        // for update above, the assembled length, the owner from its BucketRecord), captured as a PUT's is
        // (`resources::metering::capture_put`): a new current version (none replaced, or a versioning-Enabled bucket,
        // which keeps the old one noncurrent) is `+L`, versions `+1`; an unversioned overwrite `+L_new − L_old`. Equal to
        // the counter's `delta` above (finding 4); a metered Suspended Complete is refused before this (`metered_bucket`)
        let evidence = match metered {
            None => None,
            Some(m) => {
                let facts = PutFacts {
                    bucket: req.bucket,
                    owner_principal: m.owner,
                    actor: ctx.principal().principal,
                    logical_length: a.total,
                    replaced_length: super::publication::replaced_length(current.as_ref(), m),
                    commit_id: req.commit_id,
                    committed_at_ns: req.committed_at_ns,
                };
                Some(
                    metering::capture_put(metering, &facts)
                        .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                )
            }
        };
        // SEAM-21 INV-ADM-03: (S4.19 PR-A, XO ruling Q1) the metering-off Complete gains no usage read or write
        if req.metered {
            super::quota::charge_metered_in(txn, req.bucket, req.commit_id, delta).await?;
        } else {
            super::quota::charge_in(txn, req.bucket, delta).await?;
        }
        let no_metadata = PutMetadata::default();
        let facts = VersionFacts {
            ctx,
            bucket,
            key: req.key,
            generation: req.generation,
            commit_id: req.commit_id,
            manifest_id: req.manifest_id,
            len: a.total,
            etag: &a.etag,
            committed_at_ns: req.committed_at_ns,
            // S6.23 A2: a Complete's head is pre-TSO (fail-closed): the key's next one-sync PUT takes two-sync once
            tso_ordered: false,
            placement_generation: req.placement_generation,
            // R19: no whole-object digest of the assembled bytes exists (each record keeps its own CRC)
            payload_sha256: Vec::new(),
            // pilot stand-in (module doc): the upload stores no requested headers yet, so the assembly has none unless a
            // pre-publish gate annotated it (WP-D2-02)
            metadata: req.metadata.unwrap_or(&no_metadata),
            // S4.6 slice 2b: the version kind the disposition decided, as a PUT's; a Versioned one keeps the head's
            // null version
            version: disposition.version,
            prior_null: current
                .as_ref()
                .map(|h| h.record.null_version.clone())
                .unwrap_or_default(),
            // q87 MP2 (H1): the parts belong to the upload, so a later retire of this version never walks them
            upload: Some(req.upload_id),
            // S3.5 (SEAM-05 INV-IO-26): E5, a gated Complete's release decision; none, the ungated row
            release: req.release,
        };
        // the assembly writes no RecordDirectory entry: its records are the parts', written with them
        let set = version_rows(
            &facts,
            VersionBody::Staged(StagedManifest {
                root,
                page,
                directory: Vec::new(),
                owners: Vec::new(),
            }),
            head_sequence(current.as_ref())?,
        )?;
        txn.put_if_revision(&set.head_key, &set.head, set.base_revision)?;
        txn.put_if_revision(&set.version_key, &set.version, None)?;
        txn.put_if_revision(&set.order_key, &set.order, None)?;
        txn.put_if_revision(&set.release_key, &set.release, None)?;
        // S4.6: an upload stores no tags yet (CreateMultipartUpload refuses x-amz-tagging), so this is None; written
        // here so a later upload tag set commits with its version as a PUT's does
        if let Some((k, v)) = &set.tags {
            txn.put_if_revision(k, v, None)?;
        }
        let page = set.page.as_ref().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        txn.put_if_revision(&set.page_key, page, None)?;
        // SEAM-05 INV-IO-04: every page of the manifest is written in the one commit (at most 21 pages); a fresh
        // manifest's page keys are expected absent
        for (number, bytes) in children {
            let body = ManifestPageBody::new(bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let key = ManifestPageKey {
                bucket: req.bucket,
                key: req.key.clone(),
                manifest: req.manifest_id,
                page: number,
            };
            txn.put_if_revision(&key, &body, None)?;
        }
        // C8: the upload is Completed with the publication, in the same transaction
        let mut completed = upload.record.clone();
        completed.state = UploadState::Completed as i32;
        // q87 MP2 (design v2, H2): the completion is recorded, so the upload-level reclaim gate knows every Complete
        completed.completions.push(completion_of(
            req.commit_id,
            req.generation,
            req.committed_at_ns,
            req.manifest_id,
            root_sha256,
        ));
        txn.put_if_revision(&upload_key, &completed, Some(upload.revision))?;
        // WP-D0-13 task 6: a Complete that replaces an existing object hands the version it supersedes to CP-017, as
        // a PUT publication does, in the same commit, its partition head locked last (SEAM-03 §3.12, OD-MD-06); without
        // it the old version's records (or inline bytes) leak. S4.6 slice 2b: the disposition says which, as for a PUT:
        // the previous current (unversioned), the previous null version only (Suspended), or none (Enabled)
        let generation_of = |g: &[u8]| {
            <[u8; 16]>::try_from(g)
                .ok()
                .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                .filter(|g| *g != req.generation)
        };
        let superseded = match disposition.supersede {
            Supersede::Previous => current
                .as_ref()
                .and_then(|h| generation_of(&h.record.current)),
            Supersede::NullOnly => current
                .as_ref()
                .and_then(|h| generation_of(&h.record.null_version)),
            Supersede::Nothing => None,
        };
        // S6.25: its gc.handoff, its object.committed and its T1 record, in one emit (the object's partition:
        // one head read, locked last, SEAM-03 §3.12, OD-MD-06)
        let events = complete_events(&CompleteEvents {
            ctx,
            bucket: req.bucket,
            key: req.key,
            generation: req.generation,
            commit_id: req.commit_id,
            at_ns: req.committed_at_ns,
            version_seq: set.version.version_seq,
            length: a.total,
            superseded,
            handoff_event_id: req.handoff_event_id,
            committed_event_id: req.committed_event_id,
            audit: req.audit,
        })?;
        // E6 (S4.20; SEAM-25 §3.8, §3.10): with metering on, the version's metering.evidence commits with it in the same
        // emit (the object's partition, as the T1 record's: one more key, no extra round trip)
        let mut events = events;
        if let Some(d) = &evidence {
            // SEAM-25 INV-BIL-02: one bounded evidence record of values already held, inside the committing transaction
            let id = req
                .metering_event_id
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            events.push(
                super::metering_event::draft(
                    ctx,
                    id,
                    super::published_audit::object_partition(req.bucket, req.key),
                    req.committed_at_ns,
                    d,
                )
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
            );
        }
        txn.emit_all(events).await?;
        // S4.6 slice 2b: an Enabled or Suspended bucket's answer names the version (an unversioned one's none)
        let public =
            (b.record.versioning != Versioning::Unversioned as i32).then_some(disposition.version);
        out = Some((set.version.version_seq, a.total, a.etag, public));
        Ok(())
    })
    .await?;
    let (version_seq, logical_length, etag, public_version) =
        out.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    Ok(CompleteOutcome {
        generation: req.generation,
        version_seq,
        commit_id: req.commit_id,
        commit_ts,
        logical_length,
        etag,
        public_version,
    })
}

/// q87 MP2b: the SHA-256 of a pinned ASSEMBLY root page, as an ordered Complete records it (the carrier record's
/// OBJECT_META `sha256`, checked again by the crash replay before it publishes).
#[must_use]
pub fn page_sha256(page: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(&sha256(page));
    out
}

/// q87 MP2: an upload's completion record.
fn completion_of(
    commit_id: CommitId,
    generation: InternalGenerationId,
    order_ns: i64,
    manifest_id: ManifestId,
    root_sha256: Vec<u8>,
) -> UploadCompletion {
    UploadCompletion {
        commit_id: commit_id.as_bytes().to_vec(),
        generation: generation.as_bytes().to_vec(),
        order_ts: u64::try_from(order_ns).unwrap_or(0),
        manifest_id: manifest_id.as_bytes().to_vec(),
        root_sha256,
    }
}

/// q87 MP2 (review M1): the recorded completion of the upload whose root page lists exactly `entries` (each part's
/// manifest, range and root digest), if any. Storage mints a fresh `ManifestId` for every Complete, so two Completes
/// of one list never share root bytes: the parts they name are what makes one a repeat of the other. Each completion's
/// root page is read in `txn` and must hash to its recorded digest before its entries are compared (SEAM-04
/// INV-PF-33); a page no longer there matches nothing.
async fn repeat_of<'u, T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    key: &ObjectKey,
    completions: &'u [UploadCompletion],
    entries: &[PartEntry],
) -> Result<Option<&'u UploadCompletion>, NvStxError> {
    let bad = || refuse(err::ERR_INTERNAL);
    for c in completions {
        let id = <[u8; 16]>::try_from(c.manifest_id.as_slice()).map_err(|_| bad())?;
        let manifest = ManifestId::from_bytes(id).map_err(|_| bad())?;
        let page_key = ManifestPageKey {
            bucket,
            key: key.clone(),
            manifest,
            page: 0,
        };
        let Some(page) = txn.get::<ManifestPageBody>(&page_key).await? else {
            continue;
        };
        let bytes = page.record.as_bytes();
        if sha256(bytes) != c.root_sha256 {
            return Err(bad());
        }
        let root = decode_manifest_page(bytes, AuthTagPolicy::Absent).map_err(|_| bad())?;
        if matches!(&root.entries, Entries::Part(p) if p.as_slice() == entries) {
            return Ok(Some(c));
        }
    }
    Ok(None)
}

/// q87 MP2: what a one-sync Complete's read-only assembly found, before its answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CompletePlan {
    /// The upload is `Initiated` and the list assembles into one ASSEMBLY root page (at most 509 parts): the page to pin,
    /// the assembled length and the multipart ETag.
    Assembled {
        root_page: Vec<u8>,
        logical_length: u64,
        etag: Vec<u8>,
    },
    /// The upload is `Completed` by a Complete of this very list (the same parts, [`repeat_of`]): S3's repeated
    /// Complete, answered 200 with this ETag and the generation that completion published, never published again.
    Repeated {
        etag: Vec<u8>,
        generation: InternalGenerationId,
    },
    /// More than 509 parts: the Complete takes the two-sync path (`complete_upload`), counted.
    TooManyParts,
}

/// q87 MP2: C1-C6 of [`complete_upload`] read-only, in a transaction rolled back, so a one-sync Complete pins its
/// ASSEMBLY root before its answer (design v2 §3.3 steps 2-4). The caller orders it: every part answered before the
/// Complete began is published first (on one node, the key's read barrier).
///
/// # Errors
/// As [`complete_upload`] before C7: a closed upload (`Aborted`, `Reclaimed`, or `Completed` by another list) is the
/// concealed `ERR_CONCEALED_NOT_FOUND` (NoSuchUpload); `S3_PART_INVALID` for a missing or other-ETag part.
pub async fn plan_complete<Md: MetadataAuthority>(
    md: &Md,
    req: &CompleteRequest<'_>,
) -> Result<CompletePlan, NvStxError> {
    complete_precheck(req)?;
    let ctx = req.ctx;
    let bucket = ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    // q79 C8d (nv-stx's ruling (b)): this transaction begins after the caller took the key's place and its order stamp
    // `T_c`, so its snapshot sees every part re-upload committed before it, and one committed later has a commit order
    // above `T_c`, whose reclaim waits on this node's window row. Never hoist this read before the place: the
    // cross-node proof that no answered Complete's pinned part is retired depends on it.
    let mut txn = md
        .begin(&scope, TxnOptions::publication(ctx.deadline()))
        .await?;
    let planned = async {
        let b = txn
            .get::<BucketRecord>(&BucketRecordKey { bucket: req.bucket })
            .await?
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        if b.record.state != BucketState::Active as i32 {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        if b.record.versioning != Versioning::Unversioned as i32 {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let upload_key = MultipartUploadKey {
            bucket: req.bucket,
            upload: req.upload_id,
        };
        let Some(upload) = txn.get::<MultipartUpload>(&upload_key).await? else {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        };
        if upload.record.key.as_slice() != req.key.as_bytes() {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        let state = upload.record.upload_state()?;
        if !matches!(state, UploadState::Initiated | UploadState::Completed) {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        if upload.record.encryption_profile.as_slice() != bucket.encryption.id.as_bytes() {
            return Err(integrity(ctx, "upload pins another encryption profile"));
        }
        if upload.record.pipeline_generation != bucket.pipeline_generation.get() {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let a = assemble(&mut txn, req, true).await?;
        if state == UploadState::Completed {
            // S3's repeated Complete: the same list names the same parts (manifests, ranges and digests; review M1);
            // another list is NoSuchUpload, never a second completion
            let repeat = repeat_of(
                &mut txn,
                req.bucket,
                req.key,
                &upload.record.completions,
                &a.entries,
            )
            .await?;
            return match repeat {
                Some(c) => Ok(CompletePlan::Repeated {
                    etag: a.etag,
                    generation: <[u8; 16]>::try_from(c.generation.as_slice())
                        .ok()
                        .and_then(|g| InternalGenerationId::from_bytes(g).ok())
                        .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                }),
                None => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
            };
        }
        let (page_bytes, children, _) = assembly_pages(req, a.total, a.entries)?;
        if !children.is_empty() {
            return Ok(CompletePlan::TooManyParts);
        }
        Ok(CompletePlan::Assembled {
            root_page: page_bytes,
            logical_length: a.total,
            etag: a.etag,
        })
    }
    .await;
    let _ = txn.rollback().await;
    planned
}

/// q87 MP2: a one-sync Complete's background publication, over the ASSEMBLY root page it pinned before its answer.
#[derive(Clone, Copy, Debug)]
pub struct OrderedComplete<'a> {
    /// The Complete's own context and identities, as [`CompleteRequest`]'s.
    pub ctx: &'a RequestContext,
    pub bucket: BucketId,
    pub key: &'a ObjectKey,
    pub upload_id: UploadId,
    pub generation: InternalGenerationId,
    pub commit_id: CommitId,
    pub manifest_id: ManifestId,
    /// The order stamp `T_c` (its view's raw TSO, `committed_at_ns`).
    pub order_ns: i64,
    pub placement_generation: u64,
    /// The pinned ASSEMBLY root page ([`CompletePlan::Assembled`]).
    pub root_page: &'a [u8],
    pub logical_length: u64,
    pub etag: &'a [u8],
    pub handoff_event_id: OutboxEventId,
    pub committed_event_id: Option<OutboxEventId>,
    /// (S6.25) The IDs of the T1 `io.object.published` record a published Complete commits with ([`complete_events`]):
    /// a one-sync Complete's are the ones its carrier's audit ref names.
    pub audit: CompleteAudit,
    /// (S4.20 finding 6; SEAM-21 INV-ADM-02, S4.19 PR-A XO ruling Q1) The node's metering switch, as
    /// [`CompleteRequest::metered`]: `true` counts a Published Complete's net change on the bucket's usage
    /// ([`super::quota::count_in`]) and writes its `metering.evidence`; `false` (the default configuration) reads and
    /// writes no usage, as before.
    pub metered: bool,
    /// (S4.20 finding 6, SEAM-25 §3.8) The ID of the `metering.evidence` outbox event a Published Complete commits with
    /// while `metered` (SEAM-02 0x0022), kernel-minted by the publisher: required then (`ERR_INTERNAL` before any
    /// transaction otherwise) and unused when not metered.
    pub metering_event_id: Option<OutboxEventId>,
}

/// q87 MP2: what an ordered Complete's publication did (each commits its marker).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CompleteFate {
    /// Published: the version is the key's head, and the upload records the completion.
    Published,
    /// A newer write of the key is current (its order is later): no version; the upload still completes.
    Superseded,
    /// The upload is already `Completed` by this list (the same root): marker only (design v2, H1).
    Repeated,
}

/// q87 MP2 (design v2 §3.3 step 7): publishes an acked one-sync Complete by order. The head is replaced only by a later
/// order stamp (`tso_ordered`); the upload moves to `Completed` from `Initiated`, or from `Aborted` (the override: the
/// Abort answered within this Complete's lag; [`ORDERED_COMPLETE_OVERRIDES`] counts it); a `Completed` upload of the
/// same root commits the marker only, of another root publishes and adds its completion. A version superseding a
/// completion of the same upload hands nothing to CP-017: their shared parts are the upload gate's (design v2, H1).
///
/// # Errors
/// `IO_INTEGRITY_FAILURE` for an upload that is absent, another key's, `Reclaimed`, or at its completion bound (the
/// one acked-and-lost case, logged); otherwise as [`complete_upload`]'s C7.
pub async fn complete_upload_ordered<Md: MetadataAuthority>(
    md: &Md,
    req: &OrderedComplete<'_>,
) -> Result<(CompleteFate, bool), NvStxError> {
    same_bucket(req.ctx, req.bucket)?;
    let ctx = req.ctx;
    let bucket = ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    if req.order_ns <= 0 || req.placement_generation == 0 {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // SEAM-25 INV-BIL-02: (S4.20 finding 6) a metered ordered Complete without its evidence event's ID is a wiring
    // fault: refused before any transaction, never committed unmetered (the job fails; its carrier stays for the replay)
    if req.metered && req.metering_event_id.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let metering = if req.metered {
        Metering::Enabled
    } else {
        Metering::Disabled
    };
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let head_key = ObjectHeadKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    let root_sha256 = sha256(req.root_page);
    // review M2: the pinned page is this Complete's own ASSEMBLY root (its manifest, this namespace, one level-0 page
    // of part entries, the assembled length), never another page a caller pinned by mistake
    let own = ctx.scope();
    let pinned = decode_manifest_page(req.root_page, AuthTagPolicy::Absent)
        .map_err(|_| integrity(ctx, "an acked Complete's pinned page does not decode"))?;
    let Entries::Part(entries) = &pinned.entries else {
        return Err(integrity(
            ctx,
            "an acked Complete's pinned page lists no parts",
        ));
    };
    if !pinned.root
        || !pinned.assembly
        || pinned.page_level != 0
        || pinned.manifest_id != *req.manifest_id.as_bytes()
        || pinned.tenant_id != *own.tenant.as_bytes()
        || pinned.namespace_id != *own.namespace.as_bytes()
        || pinned.object_logical_length != req.logical_length
    {
        return Err(integrity(
            ctx,
            "an acked Complete's pinned page is not its own root",
        ));
    }
    let marker = marker(req.bucket, req.key, req.generation, req.commit_id);
    let site = Site {
        op: "complete_ordered",
        upload: req.upload_id,
        part: 0,
    };
    let mut out = (CompleteFate::Published, false);
    run(md, ctx, &marker, req.commit_id, site, async |txn| {
        out = (CompleteFate::Published, false);
        let b = super::publication::fenced_bucket(
            txn,
            ctx.fencing().namespace_epoch,
            req.bucket,
            req.key,
        )
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        if b.record.state != BucketState::Active as i32 {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        // SEAM-25 INV-BIL-23: (S4.20 finding 6) with metering on, the owner and whether a replaced current version stays
        // retained come from the BucketRecord just read with the fence (no extra read), checked before any write as a
        // one-sync PUT's background publication checks them (`publication::metered_bucket`; a Suspended bucket refused,
        // owner ruling STOP-5); metering off, nothing is checked
        let metered = super::publication::metered_bucket(Some(&b), metering)?;
        let Some(upload) = txn.get_for_update::<MultipartUpload>(&upload_key).await? else {
            return Err(integrity(ctx, "an acked Complete's upload is absent"));
        };
        if upload.record.key.as_slice() != req.key.as_bytes() {
            return Err(integrity(ctx, "an acked Complete's upload names another key"));
        }
        let overrode = match upload.record.upload_state()? {
            UploadState::Initiated => false,
            // the override (design v2 §3.4 step 2): the Abort answered within this acked Complete's lag; every acked
            // Complete reads its upload Initiated at its T_c, so it is earlier than the Abort's commit
            UploadState::Aborted => true,
            UploadState::Completed => {
                // review M1: a repeat names the same parts, whatever manifest ID its own Complete minted
                if repeat_of(
                    txn,
                    req.bucket,
                    req.key,
                    &upload.record.completions,
                    entries,
                )
                .await?
                .is_some()
                {
                    out = (CompleteFate::Repeated, false);
                    return Ok(());
                }
                false
            }
            _ => {
                tracing::error!(
                    request_id = %ctx.request_id(),
                    origin = ORIGIN,
                    f.upload_id = %req.upload_id.to_text(),
                    "io.multipart: an acked Complete met its upload reclaimed; it can never be published (a named loss)"
                );
                return Err(refuse(io::IO_INTEGRITY_FAILURE));
            }
        };
        let current = txn.get_for_update::<ObjectHead>(&head_key).await?;
        // S4.7 folder ACL slice B: an OrderedComplete carries no pin by construction: a pinned Complete never takes the
        // one-sync path that ends here (storage's `complete` routes it to two-sync, whose C7 holds the pin)
        let existing = txn.get_for_update::<ObjectVersion>(&version_key).await?;
        version_absent(ctx, req.generation, req.commit_id, existing.as_ref())?;
        // SEAM-06 INV-LK-05: §3.9, the pinned writer fence equals the current record (S5.12 step 2a), read locked in the
        // head's lock order, before any write; an acked Complete meeting a changed record is refused, as it is under a
        // held lock (`Guard::NoWriterLock` above). It carries no token (S5.12 step 2b serves the holder's two-sync
        // Complete only), so an upload the holder created is refused here, never published token-less
        pinned_fence_holds(txn, ctx, &upload.record, (req.bucket, req.key), None).await?;
        // last writer wins by order (S6.23 A2): a head of unknown or later age is never replaced
        let newer = current.as_ref().is_some_and(|h| {
            !h.record.current.is_empty()
                && h.record
                    .summary
                    .as_ref()
                    .is_none_or(|s| s.last_modified_ns >= req.order_ns)
        });
        let mut completed = upload.record.clone();
        completed.state = UploadState::Completed as i32;
        completed.abort_ts = 0;
        if completed.completions.len() >= MAX_UPLOAD_COMPLETIONS {
            return Err(integrity(ctx, "an upload is at its completion bound"));
        }
        if newer {
            // nv-stx8's MP2c review MED: a superseded Complete still records its completion, so the upload is never
            // `Completed` with an empty set (which the upload-level gate keeps whole, as a pre-MP2 upload); its version
            // is never written, so the gate finds that completion dead and reclaims the parts no live one names
            out = (CompleteFate::Superseded, overrode);
            completed.completions.push(completion_of(
                req.commit_id,
                req.generation,
                req.order_ns,
                req.manifest_id,
                root_sha256.clone(),
            ));
            txn.put_if_revision(&upload_key, &completed, Some(upload.revision))?;
            return Ok(());
        }
        // SEAM-21 INV-ADM-02: (S4.20 finding 6; S4.19 PR-A, XO ruling Q1) metering on, the Published Complete's net change
        // over the head read for update above is counted in this transaction, as a one-sync PUT's background publication
        // counts its own (`publication`'s metered E8, `quota::count_in`): one point read of the bucket's limits document,
        // then growth as the Complete's own insert-if-absent UsageDelta row. Never `charge_metered_in`: the Complete was
        // answered on an unlimited bucket (storage's `one_sync_unlimited`), so a limit set since is the C2 window, counted
        // on shard 0 and never refused (an acked Complete refused here could never be published). Superseded and
        // Repeated fates retain no version and count nothing. SEAM-21 INV-ADM-03: metering off, no usage read or write
        let evidence = match metered {
            None => None,
            Some(m) => {
                // SEAM-21 INV-ADM-12: (S4.20 finding 4) the replaced version is freed only in an Unversioned bucket, as
                // the two-sync Complete and a PUT charge it (`metered_bucket` refused a Suspended one above)
                let unversioned = b.record.versioning == Versioning::Unversioned as i32;
                let delta =
                    super::quota::net_delta(req.logical_length, unversioned, current.as_ref());
                super::quota::count_in(txn, req.bucket, req.commit_id, delta).await?;
                // SEAM-25 INV-BIL-05: the Complete's lifecycle evidence, from values this transaction holds (the head
                // read for update, the pinned assembled length, the owner from its BucketRecord), captured as the
                // two-sync Complete's is (`resources::metering::capture_put`)
                let facts = PutFacts {
                    bucket: req.bucket,
                    owner_principal: m.owner,
                    actor: ctx.principal().principal,
                    logical_length: req.logical_length,
                    replaced_length: super::publication::replaced_length(current.as_ref(), m),
                    commit_id: req.commit_id,
                    committed_at_ns: req.order_ns,
                };
                Some(
                    metering::capture_put(metering, &facts)
                        .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                )
            }
        };
        let root = ManifestRootRef {
            manifest_id: req.manifest_id.as_bytes().to_vec(),
            page_count: 1,
            root_digest: root_sha256.clone(),
            page_format_version: PAGE_FORMAT_VERSION,
        };
        let page =
            ManifestPageBody::new(req.root_page.to_vec()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let no_metadata = PutMetadata::default();
        let facts = VersionFacts {
            ctx,
            bucket,
            key: req.key,
            generation: req.generation,
            commit_id: req.commit_id,
            manifest_id: req.manifest_id,
            len: req.logical_length,
            etag: req.etag,
            committed_at_ns: req.order_ns,
            // S6.23 A2: the stamp is the Complete's view TSO
            tso_ordered: true,
            placement_generation: req.placement_generation,
            payload_sha256: Vec::new(),
            metadata: &no_metadata,
            // q87 MP2 (H1): the parts belong to the upload (its completion set and holds), never to this version
            upload: Some(req.upload_id),
            // S4.6 slice 2: as `complete_upload`, a Complete serves only an unversioned bucket (its ack checked it), so
            // the null row
            version: super::versioning::PublicVersion::Null,
            prior_null: Vec::new(),
            // S3.5: an ordered (one-sync) Complete is never gated (storage takes it only with no object.pre-publish
            // gate bound, WP-D2-02), so it writes the ungated row
            release: None,
        };
        let set = version_rows(
            &facts,
            VersionBody::Staged(StagedManifest {
                root,
                page,
                directory: Vec::new(),
                owners: Vec::new(),
            }),
            head_sequence(current.as_ref())?,
        )?;
        txn.put_if_revision(&set.head_key, &set.head, set.base_revision)?;
        txn.put_if_revision(&set.version_key, &set.version, None)?;
        txn.put_if_revision(&set.order_key, &set.order, None)?;
        txn.put_if_revision(&set.release_key, &set.release, None)?;
        if let Some((k, v)) = &set.tags {
            txn.put_if_revision(k, v, None)?;
        }
        let page = set.page.as_ref().ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        txn.put_if_revision(&set.page_key, page, None)?;
        completed.completions.push(completion_of(
            req.commit_id,
            req.generation,
            req.order_ns,
            req.manifest_id,
            root_sha256.clone(),
        ));
        // design v2 H1: the version taken out of the head is handed off as any overwrite's; when it is a Complete's
        // (linked, field 23) retire walks none of its parts, which only the upload-level gate reclaims
        let superseded = current
            .as_ref()
            .and_then(|h| <[u8; 16]>::try_from(h.record.current.as_slice()).ok())
            .and_then(|g| InternalGenerationId::from_bytes(g).ok())
            .filter(|g| *g != req.generation);
        txn.put_if_revision(&upload_key, &completed, Some(upload.revision))?;
        // S6.25: as `complete_upload`'s, the T1 record last; only a Published Complete writes one (Superseded and
        // Repeated returned above with no version)
        let events = complete_events(&CompleteEvents {
            ctx,
            bucket: req.bucket,
            key: req.key,
            generation: req.generation,
            commit_id: req.commit_id,
            at_ns: req.order_ns,
            version_seq: set.version.version_seq,
            length: req.logical_length,
            superseded,
            handoff_event_id: req.handoff_event_id,
            committed_event_id: req.committed_event_id,
            audit: req.audit,
        })?;
        // E6 (S4.20 finding 6; SEAM-25 §3.8, §3.10): with metering on, the version's metering.evidence commits with it in
        // the same emit (the object's partition, as the T1 record's and the two-sync Complete's: one more key, no extra
        // round trip)
        let mut events = events;
        if let Some(d) = &evidence {
            // SEAM-25 INV-BIL-02: one bounded evidence record of values already held, inside the committing transaction
            let id = req
                .metering_event_id
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            events.push(
                super::metering_event::draft(
                    ctx,
                    id,
                    super::published_audit::object_partition(req.bucket, req.key),
                    req.order_ns,
                    d,
                )
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
            );
        }
        txn.emit_all(events).await?;
        out = (CompleteFate::Published, overrode);
        Ok(())
    })
    .await?;
    if out.1 {
        let n = ORDERED_COMPLETE_OVERRIDES
            .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
            .saturating_add(1);
        tracing::warn!(
            request_id = %ctx.request_id(),
            origin = ORIGIN,
            f.upload_id = %req.upload_id.to_text(),
            f.overrides = n,
            "io.multipart: an acked Complete overrode an Abort answered within its lag (the upload is Completed)"
        );
    }
    Ok(out)
}

/// q87 MP2: acked Completes that overrode an Abort answered within their lag (`nvstx_multipart_abort_overridden_total`
/// when SEAM-18 registers it). Process-wide.
pub static ORDERED_COMPLETE_OVERRIDES: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// q87 MP2 (design v2, H3): holds `upload` for an acked Complete `commit_id` (stamp `order_ns`) the crash replay gave up,
/// so an Abort answers NoSuchUpload and CP-017 reclaims none of its parts. Idempotent (a held commit is not added
/// twice); commits under `marker_commit`, a fresh `CommitId` of the caller.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND` for an absent or other key's upload; `IO_INTEGRITY_FAILURE` at the hold bound; store errors.
#[allow(clippy::too_many_arguments, reason = "the hold's inputs, one each")]
pub async fn hold_upload<Md: MetadataAuthority>(
    md: &Md,
    ctx: &RequestContext,
    bucket: BucketId,
    key: &ObjectKey,
    upload_id: UploadId,
    held: CommitId,
    order_ns: i64,
    marker_commit: (CommitId, InternalGenerationId),
) -> Result<(), NvStxError> {
    same_bucket(ctx, bucket)?;
    let upload_key = MultipartUploadKey {
        bucket,
        upload: upload_id,
    };
    let order_ts = u64::try_from(order_ns)
        .ok()
        .filter(|t| *t > 0)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let marker = marker(bucket, key, marker_commit.1, marker_commit.0);
    let site = Site {
        op: "hold",
        upload: upload_id,
        part: 0,
    };
    run(md, ctx, &marker, marker_commit.0, site, async |txn| {
        let Some(upload) = txn.get_for_update::<MultipartUpload>(&upload_key).await? else {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        };
        if upload.record.key.as_slice() != key.as_bytes() {
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
        let commit = held.as_bytes().to_vec();
        if upload.record.holds.iter().any(|h| h.commit_id == commit) {
            return Ok(());
        }
        // q79 C8c (review MED): a commit already withdrawn (its marker `Abandoned`, the S6.23 DELETE) settled its hold,
        // which the reclaim gate may have dropped; a restart's replay re-quarantining it never holds the upload again
        let settled = txn
            .get::<PublicationMarker>(&nv_stx_metadata::authority::PublicationMarkerKey::Object {
                bucket,
                key: key.clone(),
                commit: held,
            })
            .await?
            .is_some_and(|m| m.record.outcome == MarkerOutcome::Abandoned as i32);
        if settled {
            return Ok(());
        }
        if upload.record.holds.len() >= MAX_UPLOAD_COMPLETIONS {
            return Err(integrity(ctx, "an upload is at its hold bound"));
        }
        let mut held_up = upload.record.clone();
        held_up.holds.push(UploadHold {
            commit_id: commit,
            order_ts,
        });
        txn.put_if_revision(&upload_key, &held_up, Some(upload.revision))?;
        Ok(())
    })
    .await
    .map(|_| ())
}

#[cfg(test)]
#[path = "multipart_tests.rs"]
pub(crate) mod tests;
