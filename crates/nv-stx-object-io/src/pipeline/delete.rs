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
//! event is not written yet.

use nv_stx_errors::{NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectTagsKey, ObjectVersionKey, ObjectVersionOrderKey, OutboxEventDraft, PublicationMarkerKey,
    ScopePurpose, TxnOptions, VersionReleaseRowKey,
};
use nv_stx_metadata::records::object_tags::ObjectTags;
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_metadata::records::publication::{
    ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion, ObjectVersionOrder,
    PublicationMarker, VersionReleaseRow,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, InternalGenerationId, OutboxEventId, UploadId,
};
use nv_stx_types::name::ObjectKey;

use super::gc_handoff::{self, Handoff};
use super::publication::{PUBLISH_CONFLICT_RETRIES, fenced_bucket};
use super::withdrawn_audit;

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
    /// When the DELETE runs (the event's advisory time; informational, never a decision, SEAM-06 INV-LK-31).
    pub now_ns: i64,
    /// S6.23 slice D2-1 (Z′): the key's answered PUTs whose publication was given up, as `(CommitId, generation)`.
    /// Each is withdrawn (its `Abandoned` marker, expected absent) in the DELETE's own transaction, so a later replay
    /// never publishes it over the DELETE; a DELETE that does not commit withdraws none. Empty for every other caller.
    pub withdraw: &'a [(CommitId, InternalGenerationId)],
    /// (S6.23 D2-2) The IDs of each withdrawal's `io.object.withdrawn` audit event, parallel to `withdraw` (same length,
    /// same order): each withdrawal commits with its audit event.
    pub withdraw_ids: &'a [WithdrawalIds],
}

/// S6.23 D2-2: the two IDs of one withdrawal's `io.object.withdrawn` audit event, kernel-minted by the caller (SEAM-02
/// 0x00A3 and 0x0022): object-io mints nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WithdrawalIds {
    /// The audit event's ID (SEAM-02 0x00A3).
    pub audit_event_id: AuditEventId,
    /// The ID of the `audit.required` outbox event carrying it (SEAM-02 0x0022).
    pub outbox_event_id: OutboxEventId,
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

/// A committed DELETE.
#[derive(Clone, Debug, PartialEq)]
pub struct DeleteOutcome {
    /// The generation removed.
    pub generation: InternalGenerationId,
    /// The commit timestamp.
    pub commit_ts: u64,
    /// The removed version's manifest root, read in the DELETE's own transaction, for CP-017's reclamation of its
    /// records after the commit (WP-D0-13 task 6). The ManifestPage and RecordDirectory rows stay until then.
    pub manifest_root: Option<ManifestRootRef>,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// One attempt's reads, checks and buffered deletes. Lock order: the head, then the version key, as a publication.
async fn attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &DeleteRequest<'_>,
    head_key: &ObjectHeadKey,
    version_key: &ObjectVersionKey,
    stage: &mut &'static str,
    events: &mut Vec<OutboxEventDraft>,
) -> Result<Option<ManifestRootRef>, NvStxError> {
    *stage = "bucket_read";
    // R2: only an unversioned bucket, where a key DELETE removes the null version; never a marker. Unspecified is not
    // unversioned. A key DELETE's token is the same as a version DELETE's for this generation, and the lb cannot see
    // the bucket's versioning, so this is the one check that keeps a key DELETE from removing a versioned bucket's
    // current version. Read in this transaction, never locked: every DELETE in the bucket would otherwise queue on
    // the one BucketRecord lock, and under load (D9 S1.13, after a PD/TiKV restart) a DELETE ran out of its retries
    // on that lock alone, 503 for a key nobody else touched. Nothing changes a bucket's versioning today (CreateBucket
    // writes Unversioned and no other writer exists); the versioning writer, when it comes, must fence in-flight key
    // DELETEs itself rather than through this lock
    // WP-D0-13 task 5: the namespace fence (read with the BucketRecord, one round trip) and the empty writer-lock
    // read, as the PUT publication's
    let bucket = fenced_bucket(txn, req.ctx.fencing().namespace_epoch, req.bucket, req.key)
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    if bucket.record.versioning != Versioning::Unversioned as i32 {
        return Err(refuse(err::ERR_UNSUPPORTED));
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
    *stage = "version_lock";
    let version = txn
        .get_for_update::<ObjectVersion>(version_key)
        .await?
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // The head stays, with no current version: it holds the key's only `last_version_seq`, so the next PUT takes the
    // next order row, never one an older overwritten version still holds (an unversioned overwrite keeps those rows).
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
    // the head was read for update, so a concurrent PUT conflicts this commit and the loop re-evaluates both checks
    Ok(version.record.manifest_root)
}

/// Removes the current version of `req.key` under ruling R2 (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, or the bucket has no record.
/// - `ERR_UNSUPPORTED`: the bucket is not unversioned.
/// - `IO_NOT_FOUND`: the key has no head, or no current version.
/// - `IO_PUBLISH_CONFLICT`: another generation is current, or still conflicting after [`PUBLISH_CONFLICT_RETRIES`]
///   retries.
/// - `ERR_INTERNAL`: the head names a version that has no record, or `withdraw_ids` does not pair with `withdraw`.
/// - Any other store error, unchanged; an undetermined commit is passed through as the store reports it.
pub async fn delete_current<Md: MetadataAuthority>(
    md: &Md,
    req: &DeleteRequest<'_>,
) -> Result<DeleteOutcome, NvStxError> {
    // SEAM-05 INV-IO-14: the DELETE never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    paired(req.withdraw, req.withdraw_ids)?;
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let head_key = ObjectHeadKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    // D37 K1: the delete's marker is grouped under its object
    let marker = MarkerPut::object_of(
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
    );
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
        )
        .await
        {
            // S6.23 slice D2-1: the given-up PUTs of this key are withdrawn with the DELETE, all or nothing; (D2-2)
            // each with its audit event, emitted with the DELETE's gc.handoff in one partition head write
            Ok(root) => match withdraw_given_up(&mut txn, req, &mut events).await {
                Ok(()) if events.is_empty() => Ok(root),
                Ok(()) => txn.emit_all(events).await.map(|_| root),
                Err(e) => Err(e),
            },
            Err(e) => Err(e),
        };
        match attempted {
            Ok(manifest_root) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    return Ok(DeleteOutcome {
                        generation: req.generation,
                        commit_ts,
                        manifest_root,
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
        withdrawn_by: Some(req.commit_id),
    };
    for p in still_absent(txn, req.bucket, req.key, req.withdraw, req.withdraw_ids).await? {
        // S6.23 D2-2 (SEAM-05 E11, SEAM-18 T1): the withdrawal's `io.object.withdrawn` record, in this transaction,
        // so the marker and its audit record commit together or not at all; a skipped (settled) commit has none
        events.push(withdrawn_audit::draft(&by, &p)?);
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
}

/// Each entry of `list` (paired with `ids`) whose marker is still absent, in order; a settled commit (its marker exists)
/// is skipped.
async fn still_absent<T: GuardedTxn>(
    txn: &mut T,
    bucket: BucketId,
    key: &ObjectKey,
    list: &[(CommitId, InternalGenerationId)],
    ids: &[WithdrawalIds],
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
    // SEAM-05 INV-IO-14: the withdrawal never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    paired(req.withdraw, req.withdraw_ids)?;
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let mut withdrawn = Vec::new();
    for (batch, ids) in req
        .withdraw
        .chunks(WITHDRAW_BATCH)
        .zip(req.withdraw_ids.chunks(WITHDRAW_BATCH))
    {
        withdrawn.extend(withdraw_batch(md, &scope, req, batch, ids).await?);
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
) -> Result<Vec<CommitId>, NvStxError> {
    let mut retries = 0u32;
    loop {
        let mut txn = begin(md, scope, req.ctx).await?;
        let pending = match still_absent(&mut txn, req.bucket, req.key, batch, ids).await {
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
            withdrawn_by: None,
        };
        let mut withdrawn = vec![first.commit];
        let mut events = Vec::new();
        let mut queued = withdrawn_audit::draft(&by, &first).map(|ev| events.push(ev));
        let own = first.marker;
        if queued.is_ok() {
            for p in rest {
                withdrawn.push(p.commit);
                queued = withdrawn_audit::draft(&by, &p)
                    .map(|ev| events.push(ev))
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
mod tests;
