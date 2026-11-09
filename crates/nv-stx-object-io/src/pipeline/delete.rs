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
    /// (S6.23 D2-2) Each withdrawal commits with its `io.object.withdrawn` audit event.
    pub withdraw: &'a [Withdrawal],
}

/// S6.23 slice D2-1/D2-2: one given-up answered PUT a DELETE withdraws, with the two IDs of its `io.object.withdrawn`
/// audit event, kernel-minted by the caller (SEAM-02 0x00A3 and 0x0022): object-io mints nothing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Withdrawal {
    /// The given-up PUT's commit.
    pub commit: CommitId,
    /// Its generation.
    pub generation: InternalGenerationId,
    /// The audit event's ID (SEAM-02 0x00A3).
    pub audit_event_id: AuditEventId,
    /// The ID of the `audit.required` outbox event carrying it (SEAM-02 0x0022).
    pub outbox_event_id: OutboxEventId,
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
/// - `ERR_INTERNAL`: the head names a version that has no record.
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
        let mut txn = begin(md, &scope, req).await?;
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
    for w in req.withdraw {
        let at = PublicationMarkerKey::Object {
            bucket: req.bucket,
            key: req.key.clone(),
            commit: w.commit,
        };
        if txn.get::<PublicationMarker>(&at).await?.is_some() {
            continue;
        }
        txn.withdraw(MarkerPut::withdrawal_of(
            req.bucket,
            req.key.clone(),
            w.commit,
            w.generation,
        ))?;
        // S6.23 D2-2 (SEAM-05 E11, SEAM-18 T1): the withdrawal's `io.object.withdrawn` record, in this transaction,
        // so the marker and its audit record commit together or not at all; a skipped (settled) commit has none
        events.push(withdrawn_audit::draft(req, w)?);
    }
    Ok(())
}

async fn begin<'m, Md: MetadataAuthority>(
    md: &'m Md,
    scope: &MetadataScope,
    req: &DeleteRequest<'_>,
) -> Result<Md::Txn<'m>, NvStxError> {
    md.begin(scope, TxnOptions::publication(req.ctx.deadline()))
        .await
}

#[cfg(test)]
#[path = "delete_tests.rs"]
mod tests;
