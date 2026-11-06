//! PILOT multipart, slice S1 (the XO-approved multipart plan, 6 November 2026): the storage half of
//! CreateMultipartUpload, AbortMultipartUpload and UploadPart's part commit (SEAM-05 §3.17; SEAM-03 §3.6.4).
//! CompleteMultipartUpload is S2's.
//!
//! Each operation is one guarded CP-019 transaction, in the DELETE's style ([`super::delete`]): the records are read for
//! update, so a concurrent writer conflicts the commit and the loop re-evaluates every check, at most
//! [`PUBLISH_CONFLICT_RETRIES`] times (`IO_PUBLISH_CONFLICT` after that). Every write commit carries a
//! `PublicationMarker` under the operation's own `CommitId` (SEAM-03 §3.7a: a write commit's only reconcile identity).
//! An undetermined commit is `IO_COMMIT_AMBIGUOUS` with that `CommitId`; the pilot does not reconcile it (the caller
//! answers it as an unresolved failure, never as a success).
//!
//! - [`create_upload`] writes MultipartUpload `Initiated`, expected absent, on an unversioned bucket only (as the
//!   DELETE: a versioned or suspended bucket is `ERR_UNSUPPORTED`). Pinned from the kernel-minted context: the owner
//!   (the context's principal, which is also the initiator, so `initiator` stays empty), the policy generation, and the
//!   bucket context's pipeline generation and encryption profile (the values a publication of the same context writes
//!   into its version); the placement generation from the Dispatch's pins. Pilot stand-ins: no writer fence (no
//!   `WriterFenceRef` bytes yet), no provider profile generation (0, "not pinned"), no requested headers
//!   (`content_type`, `user_metadata`) and no checksum algorithm (none reaches storage yet), no staging lease or quota
//!   reservation.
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
//!
//! Every miss of the upload (absent, another key, not `Initiated`) is the one concealed answer
//! `ERR_CONCEALED_NOT_FOUND` (the same code as another bucket's; CP-021 renders it `NoSuchUpload`, agreed with
//! nv-stx8), so a request naming another key's upload learns nothing about it.

use nv_stx_errors::{NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, CommitOutcome, GuardedTxn, ManifestPageKey, MetadataAuthority, MetadataScope,
    MultipartPartKey, MultipartUploadKey, ScopePurpose, TxnOptions, Versioned,
};
use nv_stx_metadata::records::multipart::{
    MultipartPart, MultipartUpload, UploadState, is_part_number,
};
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId, UploadId};
use nv_stx_types::name::ObjectKey;

use super::publication::{
    PUBLISH_CONFLICT_RETRIES, PublishRequest, StagedManifest, commit_ambiguous, precheck,
    staged_manifest,
};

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
    /// Create: `initiated_ns` (informational, never a decision; SEAM-06 INV-LK-31). Unused by Abort.
    pub now_ns: u64,
    /// Create: the placement generation the Dispatch pins; 0 = not pinned. Unused by Abort.
    pub placement_generation: u64,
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
}

/// A committed part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PartOutcome {
    /// The part generation committed: 1, or the replaced part's + 1.
    pub part_generation: u64,
    /// The commit timestamp.
    pub commit_ts: u64,
}

fn marker(
    bucket: BucketId,
    key: &ObjectKey,
    generation: InternalGenerationId,
    commit_id: CommitId,
) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket.as_bytes().to_vec(),
        key: key.as_bytes().to_vec(),
        generation: generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

/// The request's bucket is the context's (concealed otherwise).
fn same_bucket(ctx: &RequestContext, bucket: BucketId) -> Result<(), NvStxError> {
    // SEAM-05 INV-IO-14: a multipart operation never leaves the context's bucket, so never its namespace
    match ctx.bucket() {
        Some(b) if b.bucket == bucket => Ok(()),
        _ => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

/// The upload, read for update, if it is this key's and `Initiated`; every other case is the concealed miss.
async fn initiated_upload<T: GuardedTxn>(
    txn: &mut T,
    upload_key: &MultipartUploadKey,
    key: &ObjectKey,
) -> Result<Versioned<MultipartUpload>, NvStxError> {
    let Some(upload) = txn.get_for_update::<MultipartUpload>(upload_key).await? else {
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

/// One transaction per attempt, retried on `MD_CONFLICT`; the attempt queues its writes, the commit carries `marker`.
async fn run<'m, Md, A>(
    md: &'m Md,
    ctx: &RequestContext,
    marker: &PublicationMarker,
    commit_id: CommitId,
    mut attempt: A,
) -> Result<u64, NvStxError>
where
    Md: MetadataAuthority,
    A: AsyncFnMut(&mut Md::Txn<'m>) -> Result<(), NvStxError>,
{
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
    let mut retries = 0u32;
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(ctx.deadline()))
            .await?;
        match attempt(&mut txn).await {
            Ok(()) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => return Ok(commit_ts),
                Err(e) if e.code() == md::MD_CONFLICT => {}
                // SEAM-05 INV-IO-21: an undetermined commit carries its CommitId and is never retried or replayed
                Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
                    return Err(commit_ambiguous(commit_id));
                }
                Err(e) => return Err(e),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        // SEAM-05 INV-IO-52: a conflict is retried with every check re-evaluated, then refused as a conflict
        if retries >= PUBLISH_CONFLICT_RETRIES {
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// CreateMultipartUpload: writes the upload `Initiated` (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record.
/// - `ERR_UNSUPPORTED`: the bucket is not unversioned.
/// - `ERR_INTERNAL`: an upload already exists under this ID (the lb mints a fresh 128-bit one, so it is a replay or a
///   wiring fault, never overwritten), or `now_ns` is 0.
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` and any other store error, as in the module doc.
pub async fn create_upload<Md: MetadataAuthority>(
    md: &Md,
    req: &UploadRequest<'_>,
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
        ..Default::default()
    };
    let upload_key = MultipartUploadKey {
        bucket: req.bucket,
        upload: req.upload_id,
    };
    let marker = marker(req.bucket, req.key, req.generation, req.commit_id);
    run(md, req.ctx, &marker, req.commit_id, async |txn| {
        // as the DELETE: only an unversioned bucket (versioned multipart is out of the pilot's scope); read for update,
        // so a concurrent versioning change conflicts the commit
        let b = txn
            .get_for_update::<BucketRecord>(&BucketRecordKey { bucket: req.bucket })
            .await?
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        if b.record.versioning != Versioning::Unversioned as i32 {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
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
    run(md, req.ctx, &marker, req.commit_id, async |txn| {
        let upload = initiated_upload(txn, &upload_key, req.key).await?;
        let mut aborted = upload.record.clone();
        aborted.state = UploadState::Aborted as i32;
        // SEAM-05 INV-IO-23: only the upload's state changes; its parts become unreferenced staging, reclaimed by
        // CP-017's rechecked path, never deleted on a hook
        txn.put_if_revision(&upload_key, &aborted, Some(upload.revision))?;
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
/// - `IO_INTEGRITY_FAILURE`: the stored part at this number names another part number.
/// - `IO_PUBLISH_CONFLICT`, `IO_COMMIT_AMBIGUOUS` (with the stream's `CommitId`) and any other store error.
pub async fn commit_part<Md: MetadataAuthority>(
    md: &Md,
    req: &PartCommitRequest<'_>,
) -> Result<PartOutcome, NvStxError> {
    let staged = req.staged;
    // SEAM-05 INV-IO-19: the part is committed only for the verdict matched to this commit and length (G12), with the
    // publication's namespace, security-domain and record checks
    let bucket = precheck(staged)?.bucket;
    if !is_part_number(u32::from(req.part_number)) {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let uploaded_ns = u64::try_from(staged.committed_at_ns)
        .ok()
        .filter(|n| *n > 0)
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    let StagedManifest {
        root: _,
        page,
        directory,
    } = staged_manifest(staged)?;
    let upload_key = MultipartUploadKey {
        bucket,
        upload: req.upload_id,
    };
    let part_key = MultipartPartKey {
        bucket,
        upload: req.upload_id,
        part: req.part_number,
    };
    let page_key = ManifestPageKey {
        manifest: staged.manifest_id,
        page: 0,
    };
    let key = &staged.put.key;
    let marker = marker(bucket, key, staged.put.generation, staged.commit_id);
    let mut part_generation = 0u64;
    let commit_ts = run(md, staged.ctx, &marker, staged.commit_id, async |txn| {
        // the upload first, for update: a concurrent Abort or Complete conflicts this commit
        initiated_upload(txn, &upload_key, key).await?;
        let previous = txn.get_for_update::<MultipartPart>(&part_key).await?;
        let (generation, base) = match &previous {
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
            checksum: None,
            staged_manifest_id: staged.manifest_id.as_bytes().to_vec(),
            receipt_set_ref: Vec::new(),
            uploaded_ns,
        };
        txn.put_if_revision(&part_key, &part, base)?;
        // the staged manifest: fresh IDs, so every row is expected absent
        txn.put_if_revision(&page_key, &page, None)?;
        for (k, v) in &directory {
            txn.put_if_revision(k, v, None)?;
        }
        part_generation = generation;
        Ok(())
    })
    .await?;
    Ok(PartOutcome {
        part_generation,
        commit_ts,
    })
}

#[cfg(test)]
#[path = "multipart_tests.rs"]
mod tests;
