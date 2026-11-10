//! S4.6 tagging slice 2: PutObjectTagging and DeleteObjectTagging, the storage half (SEAM-03 ObjectTags `0x15`).
//!
//! One guarded CP-019 transaction replaces or removes the tag set of the version a kind 14 `ObjectMetadata` token
//! binds, and commits only while that version is the key's current object version: the head is read for update and
//! must name exactly the bound generation, as the pilot DELETE's must. A new set is written over the stored row at its
//! revision (expected absent when there is none); an empty set and a DeleteObjectTagging remove the row, since the
//! `0x15` body holds 1..=10 tags and no tags is no row. The version, its manifest and its records are untouched. The
//! commit carries a `PublicationMarker` under the write's own `CommitId` (its only reconcile identity, SEAM-03 §3.7a).
//! The `object.tags-changed` outbox event is left out until CP-001 (XO, slice 1).

use nv_stx_errors::{NvStxError, err, io, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectTagsKey, ObjectVersionKey, ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::object_tags::{ObjectTags, Tag};
use nv_stx_metadata::records::publication::{
    EntryKind, MarkerOutcome, ObjectHead, ObjectVersion, PublicationMarker,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, CommitId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

use super::publication::{PUBLISH_CONFLICT_RETRIES, bucket_accepts_writes, fenced_bucket};

const ORIGIN: &str = "nv-stx-object-io/pipeline.tagging";

/// One PutObjectTagging or DeleteObjectTagging of the version an `ObjectMetadata` token binds.
#[derive(Clone, Copy, Debug)]
pub struct TagsRequest<'a> {
    /// The kernel-minted context (its scope and bucket).
    pub ctx: &'a RequestContext,
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The key.
    pub key: &'a ObjectKey,
    /// The generation the token binds: the version current when the lb resolved the request.
    pub generation: InternalGenerationId,
    /// The write's own commit identity, storage-minted and fresh.
    pub commit_id: CommitId,
    /// The new set as (key, value), ascending by key: PutObjectTagging's (empty removes the row); DeleteObjectTagging
    /// passes none.
    pub tags: &'a [(Vec<u8>, Vec<u8>)],
}

/// A committed tag write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TagsOutcome {
    /// The version written (the request's).
    pub generation: InternalGenerationId,
    /// The commit timestamp.
    pub commit_ts: u64,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// One attempt's reads, checks and buffered write. Lock order: the head, then the tags row.
async fn attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &TagsRequest<'_>,
    head_key: &ObjectHeadKey,
) -> Result<(), NvStxError> {
    // the namespace fence and the bucket's record, as every write reads them; a bucket no longer Active is absent
    let bucket = fenced_bucket(txn, req.ctx.fencing().namespace_epoch, req.bucket, req.key)
        .await?
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    bucket_accepts_writes(Some(&bucket))?;
    // only while the head's current object version is the bound one: no head, no current version or a delete marker is
    // IO_NOT_FOUND (the lb answers NoSuchKey); another generation (a PUT won) is IO_PUBLISH_CONFLICT, so the lb
    // resolves again, and a tag write never lands on a version it did not resolve (SEAM-05 INV-IO-52)
    let head = match txn.get_for_update::<ObjectHead>(head_key).await? {
        None => return Err(refuse(io::IO_NOT_FOUND)),
        Some(h) if h.record.current.is_empty() => return Err(refuse(io::IO_NOT_FOUND)),
        Some(h) if h.record.current != req.generation.as_bytes().as_slice() => {
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        Some(h) => h,
    };
    if head.record.current_kind != EntryKind::Object as i32 {
        return Err(refuse(io::IO_NOT_FOUND));
    }
    let version_key = ObjectVersionKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    if txn.get::<ObjectVersion>(&version_key).await?.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    let tags_key = ObjectTagsKey {
        bucket: req.bucket,
        key: req.key.clone(),
        generation: req.generation,
    };
    let stored = txn.get_for_update::<ObjectTags>(&tags_key).await?;
    if req.tags.is_empty() {
        // no tags is no row: remove it if there is one
        if stored.is_some() {
            txn.delete::<ObjectTags>(&tags_key)?;
        }
        return Ok(());
    }
    // SEAM-07 INV-S3-11: encode_body applies the tag-set rule again, so a set GetObjectTagging would refuse is never
    // written; the row is replaced at the revision read, or written expected-absent
    let body = ObjectTags {
        bucket: req.bucket.as_bytes().to_vec(),
        key: req.key.as_bytes().to_vec(),
        generation: req.generation.as_bytes().to_vec(),
        tags: req
            .tags
            .iter()
            .map(|(k, v)| Tag {
                key: k.clone(),
                value: v.clone(),
            })
            .collect(),
    };
    txn.put_if_revision(&tags_key, &body, stored.map(|s| s.revision))?;
    Ok(())
}

/// Replaces (`req.tags` non-empty) or removes (empty) the tag set of the version `req.generation` (module doc).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names another bucket, the bucket has no record, or it is not Active.
/// - `IO_NOT_FOUND`: the key has no head, no current version, or its current version is a delete marker.
/// - `IO_PUBLISH_CONFLICT`: another generation is current, or still conflicting after [`PUBLISH_CONFLICT_RETRIES`]
///   retries.
/// - `ERR_INTERNAL`: the head names a version that has no record.
/// - The tag-set rule's refusal from the body codec, and any other store error, unchanged.
pub async fn write_tags<Md: MetadataAuthority>(
    md: &Md,
    req: &TagsRequest<'_>,
) -> Result<TagsOutcome, NvStxError> {
    // SEAM-05 INV-IO-14: the write never leaves the context's bucket, so never its namespace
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
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
            .await?;
        match attempt(&mut txn, req, &head_key).await {
            Ok(()) => match txn.commit(Some(marker.clone())).await {
                Ok(CommitOutcome::Committed { commit_ts }) => {
                    return Ok(TagsOutcome {
                        generation: req.generation,
                        commit_ts,
                    });
                }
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
            tracing::warn!(
                attempts = retries + 1,
                "io.tagging: the tag write still conflicting after its retries"
            );
            return Err(refuse(io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

#[cfg(test)]
#[path = "tagging_tests.rs"]
mod tests;
