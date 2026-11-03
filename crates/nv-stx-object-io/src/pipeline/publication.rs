//! The PUT publication (WP-D0-13 X5-b2; SEAM-05 W6, §3.12; SEAM-03 §3.7a): the record set one object publication
//! writes, and the one guarded transaction that writes it.
//!
//! [`build`] is pure: from the request context, the records' durability receipts and the current head it builds the
//! version (with SEAM-06 `version-protection.v1` bytes and the SEAM-05 pipeline digest), the head (revision rule R8),
//! the order row, the release row, the inline manifest page, one RecordDirectory entry per record and the
//! PublicationMarker. [`publish`] reads the head for update inside one CP-019 transaction, writes the set and commits
//! with the marker. A publication is acknowledged only after `commit` returns (SEAM-05 INV-IO-01); an ambiguous commit
//! is the store's `MD_AMBIGUOUS_COMMIT`, reconciled by `CommitId`, never retried here (INV-IO-21).
//!
//! The walking skeleton (S2b-2 plan B7) evaluates only the HeadCondition guard, publishes unversioned (`Null`) versions
//! with no transforms, and fits the object in one inline manifest page (OD-IO-03 (a)).

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::manifest::{
    AuthTagPolicy, Entries, LEAF_RECORD_KIND_DATA, LeafEntry, ManifestPageV1, encode_manifest_page,
};
use nv_stx_locks::protection::VersionProtection;
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, ManifestPageKey, MetadataAuthority, MetadataScope, ObjectHeadKey,
    ObjectVersionKey, ObjectVersionOrderKey, RecordDirectoryKey, ScopePurpose, TxnOptions,
    VersionReleaseRowKey, Versioned,
};
use nv_stx_metadata::records::publication::{
    EntryKind, HeadSummary, ManifestRootRef, MarkerOutcome, ObjectHead, ObjectVersion,
    ObjectVersionOrder, PublicVersionKind, PublicationMarker, ReleaseStateCode, Representation,
    VersionReleaseRow,
};
use nv_stx_metadata::records::record_directory::{
    ManifestPageBody, Placement, ProtectionState, RecordDirectoryEntry, RecordRepresentation,
    ReprTag,
};
use nv_stx_types::canon::Cbe;
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::WriterFenceRef;
use nv_stx_types::id::{CommitId, InternalGenerationId, ManifestId};
use nv_stx_types::name::ObjectKey;

use super::digest::{PIPELINE_DIGEST_ALG, pipeline_digest};

/// The record format version of the skeleton's raw records (SEAM-04 v1).
pub const RECORD_FORMAT_VERSION: u16 = 1;
/// The SEAM-04 manifest page format version.
pub const PAGE_FORMAT_VERSION: u32 = 1;

/// What one PUT publishes. The IDs are kernel-minted by the caller; the receipts are the records' durability
/// receipts in object order (each follows its `fdatasync`, SEAM-04 INV-PF-11).
#[derive(Debug)]
pub struct PublishRequest<'a> {
    /// The kernel-minted request context; scope, bucket, principal and policy come from it, never from a field.
    pub ctx: &'a RequestContext,
    /// The object key.
    pub key: ObjectKey,
    /// The publication's fresh internal generation (SEAM-02 INV-DM-06).
    pub generation: InternalGenerationId,
    /// The commit identity, reconciled through the marker (INV-IO-21).
    pub commit_id: CommitId,
    /// The manifest of this version.
    pub manifest_id: ManifestId,
    /// The records, in object order.
    pub receipts: &'a [DurabilityReceipt],
    /// The object's logical length (the permit's `actual_len`).
    pub logical_length: u64,
    /// The S3 ETag bytes (at most 64).
    pub etag: Vec<u8>,
    /// When the publication commits, for `Last-Modified`; informational, never a decision (SEAM-06 INV-LK-31).
    pub committed_at_ns: i64,
    /// The writer fence the PUT held, if any.
    pub published_under: Option<WriterFenceRef>,
}

/// The result of a committed publication.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishOutcome {
    /// The published generation.
    pub generation: InternalGenerationId,
    /// Its commit-order sequence.
    pub version_seq: u64,
    /// The commit identity.
    pub commit_id: CommitId,
    /// The metadata commit timestamp.
    pub commit_ts: u64,
}

/// Every record one publication writes, with the head revision it expects (R8).
#[derive(Debug, Clone)]
pub struct PublicationSet {
    /// ObjectHead `0x10`.
    pub head_key: ObjectHeadKey,
    /// The new head.
    pub head: ObjectHead,
    /// The head revision read for update (`None`: absent).
    pub base_revision: Option<u64>,
    /// ObjectVersion `0x11`.
    pub version_key: ObjectVersionKey,
    /// The version.
    pub version: ObjectVersion,
    /// ObjectVersionOrder `0x19`.
    pub order_key: ObjectVersionOrderKey,
    /// The order row.
    pub order: ObjectVersionOrder,
    /// The version release row `0x81`.
    pub release_key: VersionReleaseRowKey,
    /// The release row.
    pub release: VersionReleaseRow,
    /// ManifestPage `0x20`, the root page.
    pub page_key: ManifestPageKey,
    /// The SEAM-04 page bytes.
    pub page: ManifestPageBody,
    /// RecordDirectory `0x22`, one per record.
    pub directory: Vec<(RecordDirectoryKey, RecordDirectoryEntry)>,
    /// The marker the commit writes.
    pub marker: PublicationMarker,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

fn sha256(b: &[u8]) -> Vec<u8> {
    let mut c = Context::new(&SHA256);
    c.update(b);
    c.finish().as_ref().to_vec()
}

fn tag(t: nv_stx_types::repr::ReprTag) -> ReprTag {
    ReprTag {
        code: u32::from(t.code),
        version: u32::from(t.version),
    }
}

/// The RecordDirectory entry of one durable record (SEAM-03 §3.6.3, from the SEAM-04 receipt).
fn directory_entry(r: &DurabilityReceipt) -> Result<RecordDirectoryEntry, NvStxError> {
    let locator = nv_stx_format::locator::encode_locator(&r.locator)
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(RecordDirectoryEntry {
        record_id: r.record_id.as_bytes().to_vec(),
        security_domain: r.security_domain.as_bytes().to_vec(),
        representation: Some(RecordRepresentation {
            compression: Some(tag(r.representation.compression)),
            encryption: Some(tag(r.representation.encryption)),
            chunking: Some(tag(r.representation.chunking)),
            representation_version: u32::from(r.representation.representation_version),
            checksum_code: u32::from(r.representation.checksum_code),
        }),
        logical_length: r.logical_length,
        stored_length: r.stored_length,
        placements: vec![Placement {
            node_id: r.node.as_bytes().to_vec(),
            pool_id: r.locator.pool_id.to_vec(),
            locator: locator.to_vec(),
            placement_generation: 1,
            allocation_generation: r.allocation_generation,
            flush_profile: u32::from(r.flush_profile.code()),
            qualification: u32::from(r.qualification.code()),
            writer_epoch: r.writer_epoch,
        }],
        protection_state: ProtectionState::Protected as i32,
        live_generation: 1,
        payload_crc32c: r.payload_crc32c,
        ..Default::default()
    })
}

/// Builds the record set of one publication over `current`, the head read for update (pure).
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the context names no bucket.
/// - `ERR_MALFORMED_MESSAGE`: the receipts do not tile `logical_length`, or the ETag is longer than 64 bytes.
/// - `ERR_INTERNAL`: a receipt belongs to another tenant or namespace (a wiring fault no client can cause), a manifest
///   page or locator cannot be encoded, or the version sequence would overflow.
pub fn build(
    req: &PublishRequest<'_>,
    current: Option<&Versioned<ObjectHead>>,
) -> Result<PublicationSet, NvStxError> {
    let bucket = req
        .ctx
        .bucket()
        .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
    let scope = req.ctx.scope();
    if req.etag.len() > 64 {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    // SEAM-05 INV-IO-14: every record lives in the context's own namespace
    if req
        .receipts
        .iter()
        .any(|r| r.tenant != scope.tenant || r.namespace != scope.namespace)
    {
        return Err(refuse(err::ERR_INTERNAL));
    }
    // the leaf entries tile [0, logical_length) in order, checked u64 (SEAM-05 §3.12, INV-IO-40)
    let mut entries = Vec::with_capacity(req.receipts.len());
    let mut offset = 0u64;
    for r in req.receipts {
        entries.push(LeafEntry {
            logical_offset: offset,
            logical_length: r.logical_length,
            record_id: *r.record_id.as_bytes(),
            record_logical_offset: 0,
            record_logical_length: r.logical_length,
            record_kind: LEAF_RECORD_KIND_DATA,
        });
        offset = offset
            .checked_add(r.logical_length)
            .ok_or_else(|| refuse(err::ERR_MALFORMED_MESSAGE))?;
    }
    if offset != req.logical_length {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    let page_bytes = encode_manifest_page(
        &ManifestPageV1 {
            page_level: 0,
            root: true,
            assembly: false,
            manifest_id: *req.manifest_id.as_bytes(),
            page_number: 0,
            logical_start: 0,
            logical_end: req.logical_length,
            object_logical_length: req.logical_length,
            tenant_id: *scope.tenant.as_bytes(),
            namespace_id: *scope.namespace.as_bytes(),
            entries: Entries::Leaf(entries),
            auth_tag: None,
        },
        AuthTagPolicy::Absent,
    )
    .map_err(|_| refuse(err::ERR_INTERNAL))?;
    let manifest_root = ManifestRootRef {
        manifest_id: req.manifest_id.as_bytes().to_vec(),
        page_count: 1,
        root_digest: sha256(&page_bytes),
        page_format_version: PAGE_FORMAT_VERSION,
    };
    let page = ManifestPageBody::new(page_bytes).map_err(|_| refuse(err::ERR_INTERNAL))?;

    // R8: the head revision the commit assigns is the stored revision + 1, or 1 when absent
    let (version_seq, base_revision, head_revision) = match current {
        Some(v) => (
            v.record
                .last_version_seq
                .checked_add(1)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
            Some(v.revision),
            v.revision
                .checked_add(1)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        ),
        None => (1, None, 1),
    };
    let generation = req.generation.as_bytes().to_vec();
    let commit_id = req.commit_id.as_bytes().to_vec();
    let protection = VersionProtection::no_lock(req.published_under).to_cbe_vec();

    let version = ObjectVersion {
        generation: generation.clone(),
        version_seq,
        public_version: PublicVersionKind::Null as i32,
        kind: EntryKind::Object as i32,
        commit_id: commit_id.clone(),
        committed_at_ns: req.committed_at_ns,
        logical_length: req.logical_length,
        etag: req.etag.clone(),
        manifest_root: Some(manifest_root.clone()),
        representation: Some(Representation {
            encryption_profile: bucket.encryption.id.as_bytes().to_vec(),
            pipeline_digest_alg: PIPELINE_DIGEST_ALG,
            // SEAM-05 INV-IO-53: the one producer of the pipeline digest
            pipeline_digest: pipeline_digest(bucket, RECORD_FORMAT_VERSION).to_vec(),
            record_format_version: u32::from(RECORD_FORMAT_VERSION),
        }),
        policy_generation: req.ctx.policy_generation().get(),
        pipeline_generation: bucket.pipeline_generation.get(),
        owner_principal: req.ctx.principal().principal.as_bytes().to_vec(),
        // SEAM-06 INV-LK-52: the version-protection.v1 bytes, never filler
        protection,
        ..Default::default()
    };
    let head = ObjectHead {
        current: generation.clone(),
        current_kind: EntryKind::Object as i32,
        last_version_seq: version_seq,
        null_version: generation.clone(),
        manifest_root: Some(manifest_root),
        summary: Some(HeadSummary {
            logical_length: req.logical_length,
            etag: req.etag.clone(),
            last_modified_ns: req.committed_at_ns,
            storage_class: 1,
        }),
        head_revision,
        last_commit_id: commit_id.clone(),
    };
    let directory = req
        .receipts
        .iter()
        .map(|r| {
            Ok((
                RecordDirectoryKey {
                    record: r.record_id,
                },
                directory_entry(r)?,
            ))
        })
        .collect::<Result<Vec<_>, NvStxError>>()?;
    Ok(PublicationSet {
        head_key: ObjectHeadKey {
            bucket: bucket.bucket,
            key: req.key.clone(),
        },
        head,
        base_revision,
        version_key: ObjectVersionKey {
            bucket: bucket.bucket,
            key: req.key.clone(),
            generation: req.generation,
        },
        version,
        order_key: ObjectVersionOrderKey {
            bucket: bucket.bucket,
            key: req.key.clone(),
            version_seq,
        },
        order: ObjectVersionOrder {
            generation: generation.clone(),
            kind: EntryKind::Object as i32,
        },
        release_key: VersionReleaseRowKey {
            bucket: bucket.bucket,
            key: req.key.clone(),
            generation: req.generation,
        },
        release: VersionReleaseRow {
            release_state: ReleaseStateCode::Released as i32,
            changed_at_ns: req.committed_at_ns,
            ..Default::default()
        },
        page_key: ManifestPageKey {
            manifest: req.manifest_id,
            page: 0,
        },
        page,
        directory,
        marker: PublicationMarker {
            commit_id,
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket.bucket.as_bytes().to_vec(),
            key: req.key.as_bytes().to_vec(),
            generation,
            expires_after_ns: 0,
        },
    })
}

/// Publishes one PUT: read the head for update, write the set, commit with the marker (one transaction).
///
/// # Errors
/// [`build`]'s errors; the store's errors unchanged (`MD_CONFLICT` for a lost head race, `MD_AMBIGUOUS_COMMIT` for an
/// undetermined commit, which the caller reconciles by `CommitId`, never by a replay). On any error before the commit
/// the transaction is rolled back; nothing is acknowledged.
pub async fn publish<Md: MetadataAuthority>(
    md: &Md,
    req: &PublishRequest<'_>,
) -> Result<PublishOutcome, NvStxError> {
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    let bucket = match req.ctx.bucket() {
        Some(b) => b.bucket,
        None => {
            let _ = txn.rollback().await;
            return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
        }
    };
    let head_key = ObjectHeadKey {
        bucket,
        key: req.key.clone(),
    };
    let staged = async {
        let current = txn.get_for_update::<ObjectHead>(&head_key).await?;
        let set = build(req, current.as_ref())?;
        txn.put(&set.version_key, &set.version)?;
        txn.put(&set.order_key, &set.order)?;
        txn.put(&set.release_key, &set.release)?;
        txn.put_if_revision(&set.page_key, &set.page, None)?;
        for (k, v) in &set.directory {
            txn.put_if_revision(k, v, None)?;
        }
        txn.put_if_revision(&set.head_key, &set.head, set.base_revision)?;
        Ok::<_, NvStxError>(set)
    }
    .await;
    let set = match staged {
        Ok(s) => s,
        Err(e) => {
            // nothing was committed; the candidate is abandoned by the caller (SEAM-05 §3.25)
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    // SEAM-05 INV-IO-01: the outcome exists only after the commit (with its marker) returns
    let CommitOutcome::Committed { commit_ts } = txn.commit(Some(set.marker.clone())).await?;
    Ok(PublishOutcome {
        generation: req.generation,
        version_seq: set.version.version_seq,
        commit_id: req.commit_id,
        commit_ts,
    })
}

#[cfg(test)]
#[path = "publication_tests.rs"]
pub(crate) mod tests;
