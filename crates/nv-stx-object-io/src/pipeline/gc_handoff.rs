//! The durable CP-017 handoff (WP-D0-13 task 6, the XO's ruling of 7 November 2026): one SEAM-03 §3.6.6 `gc.handoff`
//! outbox event, written inside the transaction that leaves records for CP-017, so the handoff commits with that
//! transaction or not at all. A reply lost after the commit (R1), a restart that drops storage's in-memory queue (R2),
//! a full queue, and a chunked PUT that fails after its chunks were staged all leave the event behind, and CP-017's
//! outbox consumer retires through the existing rechecks.
//!
//! The emitters, each inside its existing transaction, never a new one:
//! - an unversioned overwrite's version transaction: [`Handoff::Superseded`], in the same `emit_all` as the PUT's
//!   `audit.required` event (one head read, so one extra key and no extra round trip);
//! - a DELETE's transaction: [`Handoff::Deleted`] with the removed version's root (its version row is gone afterwards);
//! - an AbortMultipartUpload's transaction: [`Handoff::Aborted`];
//! - a chunked PUT's first chunk-staging transaction: [`Handoff::StagedChunks`], naming every chunk manifest the PUT
//!   will stage and the PUT's staging lease (a consumer retires them only once no version of that generation exists).
//! - (q87 MP2, design v2 H1) a DELETE of a Complete's version (linked to its upload, ObjectVersion field 23):
//!   [`Handoff::CompletionRemoved`] instead of `Deleted`, since that version owns no record; its parts are the
//!   upload's, and only the upload-level gate (MP2c) reclaims them.
//! - (q79 C3b, lane nv-stx's SEAM-05 ruling of 13 November 2026) an ANSWERED chunked PUT's first chunk-staging
//!   transaction: [`Handoff::AnsweredStagedChunks`] instead of `StagedChunks` (its chunks retire only under the PUT's own
//!   `Abandoned` marker, never on its lease alone: a replay may still publish it); and every transaction that writes
//!   such a PUT's `Abandoned` marker (reconcile's abandon, a DELETE's withdrawal, a blind DELETE's withdraw-only batch)
//!   emits the same kind for that PUT, so its chunks retire after the withdrawal.
//! - (q79 C7) a multipart part over 16 records' first leaf-page transaction: [`Handoff::PartStagedPages`], naming the
//!   part's manifest, its leaf count and its staging lease; a consumer retires the leaves only once no part row of
//!   its upload names that manifest.
//! - (q79 C8a, review M1) a part re-upload's row-replacing transaction: [`Handoff::PartReplaced`], naming the replaced
//!   row's manifest and the SHA-256 of its root (page 0); a consumer retires the whole manifest once no part row of the
//!   upload names it.
//!
//! Payload v1 (namespace-private, never rendered; [`MAX_OUTBOX_DATA_LEN`] bounds it): big-endian, in this order, no
//! trailing byte. `version` `0x01`; `kind` (1 superseded, 2 deleted, 3 aborted, 4 staged chunks); `bucket` 16 B;
//! `generation` 16 B; `key_len` u16 then the key's bytes (1..=1,024); then by kind: nothing (1), the root as
//! `manifest_id` 16 B, `page_count` u32, `root_digest` 32 B, `page_format_version` u32 (2), `upload` 16 B (3), or
//! `staging_lease` 16 B, `count` u16 (1..=509) and `count` manifest IDs of 16 B (4), or `upload` 16 B (5, completion
//! removed), or kind 4's fields then the PUT's `commit_id` 16 B (6, answered staged chunks; an older build decodes it as
//! `None` and skips it: a leak, never a loss), or (7, q79 C7, part staged pages) `upload` 16 B,
//! `part_number` u16 (1..=10,000), `manifest` 16 B, `staging_lease` 16 B and `leaves` u16 (1..=509: pages 1..=leaves), or
//! (8, q79 C8a, part replaced) `upload` 16 B, `part_number` u16 (1..=10,000), `manifest` 16 B and `root_digest` 32 B, or
//! (9, q79 C8b, answered part staged pages) kind 7's fields then the part's `commit_id` 16 B. Every ID is a non-zero
//! SEAM-02 ID; anything else decodes as `None`, never as a default.
use nv_stx_metadata::authority::{
    OutboxEventDraft, outbox_partition_from_digest, stripe_hash_input,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::MAX_OUTBOX_DATA_LEN;
use nv_stx_metadata::records::publication::ManifestRootRef;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, ManifestId, OutboxEventId, StagingLeaseId, UploadId,
};
use nv_stx_types::name::ObjectKey;

use super::engine::MAX_CHUNKED_RECORDS;
use super::engine::MAX_INLINE_RECORDS;
use super::publication::sha256;

/// The payload's version byte.
pub const PAYLOAD_VERSION: u8 = 1;
/// The most chunk manifests one [`Handoff::StagedChunks`] names: a chunked PUT's chunk count.
pub const MAX_CHUNKS: usize = (MAX_CHUNKED_RECORDS / MAX_INLINE_RECORDS as u64) as usize;
/// The longest object key (SEAM-02 `ObjectKey`).
const MAX_KEY: usize = ObjectKey::MAX_BYTES;

/// What one `gc.handoff` event hands to CP-017.
#[derive(Clone, Debug, PartialEq)]
pub enum Handoff {
    /// An unversioned overwrite took `generation` out of the head; its version row stays and names its root.
    Superseded {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
    },
    /// A DELETE removed `generation`, whose root (read in the DELETE's transaction) is `root`.
    Deleted {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        root: ManifestRootRef,
    },
    /// An Abort (its own generation `generation`) closed `upload`; its committed parts are unreferenced staging.
    Aborted {
        bucket: BucketId,
        key: ObjectKey,
        upload: UploadId,
        generation: InternalGenerationId,
    },
    /// A chunked PUT of `generation` under `lease` stages `chunks`; a chunk no version of `generation` references is
    /// unreferenced staging.
    StagedChunks {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        lease: StagingLeaseId,
        chunks: Vec<ManifestId>,
    },
    /// (q79 C7) A multipart part (`part_number` of `upload`, staged as `generation`) over 16 records staged `leaves`
    /// leaf pages (pages 1..=`leaves` of `manifest`) under `lease`; they are unreferenced staging once no part row of
    /// the upload names `manifest` (its commit failed, or a later upload of the number replaced it) or the upload is
    /// aborted or gone.
    PartStagedPages {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        upload: UploadId,
        part_number: u16,
        manifest: ManifestId,
        lease: StagingLeaseId,
        leaves: u16,
    },
    /// (q79 C3b) An answered chunked PUT `commit` of `generation` under `lease` staged `chunks`; they are unreferenced
    /// staging only once `commit`'s marker reads `Abandoned` and no version of `generation` exists.
    AnsweredStagedChunks {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        lease: StagingLeaseId,
        chunks: Vec<ManifestId>,
        commit: CommitId,
    },
    /// (q79 C8b; lane nv-stx's SEAM-05 ruling, 13 November 2026) An ANSWERED (one-sync, chained) part's staged leaf
    /// pages, as [`Self::PartStagedPages`] names them, plus the part's own `commit`: they are unreferenced staging only
    /// once `commit`'s marker is terminal (Abandoned, or Committed) and nothing names `manifest` (never on the lease
    /// alone: a replay may still commit an answered part). A kind of its own, so an older build never retires on it.
    AnsweredPartStagedPages {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        upload: UploadId,
        part_number: u16,
        manifest: ManifestId,
        lease: StagingLeaseId,
        leaves: u16,
        commit: CommitId,
    },
    /// (q79 C8a, review M1) A re-upload of `part_number` of `upload` (staged as `generation`) replaced the part row that
    /// named `manifest`, whose root (page 0) had the SHA-256 `root_digest`; its records are unreferenced staging once no
    /// part row of the upload names `manifest`.
    PartReplaced {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        upload: UploadId,
        part_number: u16,
        manifest: ManifestId,
        root_digest: [u8; 32],
    },
    /// (q87 MP2) A DELETE removed `generation`, the version a Complete of `upload` published; the version owned no
    /// record, so nothing is retired from it, and the upload-level gate decides its parts.
    CompletionRemoved {
        bucket: BucketId,
        key: ObjectKey,
        generation: InternalGenerationId,
        upload: UploadId,
    },
}

impl Handoff {
    fn kind(&self) -> u8 {
        match self {
            Self::Superseded { .. } => 1,
            Self::Deleted { .. } => 2,
            Self::Aborted { .. } => 3,
            Self::StagedChunks { .. } => 4,
            Self::CompletionRemoved { .. } => 5,
            Self::AnsweredStagedChunks { .. } => 6,
            Self::PartStagedPages { .. } => 7,
            Self::PartReplaced { .. } => 8,
            Self::AnsweredPartStagedPages { .. } => 9,
        }
    }

    fn head(&self) -> (BucketId, &ObjectKey, InternalGenerationId) {
        match self {
            Self::Superseded {
                bucket,
                key,
                generation,
            }
            | Self::Deleted {
                bucket,
                key,
                generation,
                ..
            }
            | Self::Aborted {
                bucket,
                key,
                generation,
                ..
            }
            | Self::StagedChunks {
                bucket,
                key,
                generation,
                ..
            }
            | Self::AnsweredStagedChunks {
                bucket,
                key,
                generation,
                ..
            }
            | Self::CompletionRemoved {
                bucket,
                key,
                generation,
                ..
            }
            | Self::PartStagedPages {
                bucket,
                key,
                generation,
                ..
            }
            | Self::PartReplaced {
                bucket,
                key,
                generation,
                ..
            }
            | Self::AnsweredPartStagedPages {
                bucket,
                key,
                generation,
                ..
            } => (*bucket, key, *generation),
        }
    }

    /// The bucket and key the handoff names.
    #[must_use]
    pub fn object(&self) -> (BucketId, &ObjectKey) {
        let (b, k, _) = self.head();
        (b, k)
    }

    /// Payload v1 (module doc); `None` for a value the layout cannot hold (a key over 1,024 bytes, a root that is not
    /// 16 + 32 bytes, no chunk or more than [`MAX_CHUNKS`]).
    #[must_use]
    pub fn encode(&self) -> Option<Vec<u8>> {
        let (bucket, key, generation) = self.head();
        let k = key.as_bytes();
        if k.is_empty() || k.len() > MAX_KEY {
            return None;
        }
        let mut out = Vec::with_capacity(40 + k.len());
        out.push(PAYLOAD_VERSION);
        out.push(self.kind());
        out.extend_from_slice(bucket.as_bytes());
        out.extend_from_slice(generation.as_bytes());
        out.extend_from_slice(&u16::try_from(k.len()).ok()?.to_be_bytes());
        out.extend_from_slice(k);
        match self {
            Self::Superseded { .. } => {}
            Self::Deleted { root, .. } => {
                if root.manifest_id.len() != 16 || root.root_digest.len() != 32 {
                    return None;
                }
                out.extend_from_slice(&root.manifest_id);
                out.extend_from_slice(&root.page_count.to_be_bytes());
                out.extend_from_slice(&root.root_digest);
                out.extend_from_slice(&root.page_format_version.to_be_bytes());
            }
            Self::Aborted { upload, .. } | Self::CompletionRemoved { upload, .. } => {
                out.extend_from_slice(upload.as_bytes());
            }
            Self::StagedChunks { lease, chunks, .. } => put_chunks(&mut out, *lease, chunks)?,
            Self::AnsweredStagedChunks {
                lease,
                chunks,
                commit,
                ..
            } => {
                put_chunks(&mut out, *lease, chunks)?;
                out.extend_from_slice(commit.as_bytes());
            }
            Self::PartStagedPages {
                upload,
                part_number,
                manifest,
                lease,
                leaves,
                ..
            } => put_part_pages(&mut out, *upload, *part_number, *manifest, *lease, *leaves)?,
            Self::AnsweredPartStagedPages {
                upload,
                part_number,
                manifest,
                lease,
                leaves,
                commit,
                ..
            } => {
                put_part_pages(&mut out, *upload, *part_number, *manifest, *lease, *leaves)?;
                out.extend_from_slice(commit.as_bytes());
            }
            Self::PartReplaced {
                upload,
                part_number,
                manifest,
                root_digest,
                ..
            } => {
                if !(1..=10_000).contains(part_number) {
                    return None;
                }
                out.extend_from_slice(upload.as_bytes());
                out.extend_from_slice(&part_number.to_be_bytes());
                out.extend_from_slice(manifest.as_bytes());
                out.extend_from_slice(root_digest);
            }
        }
        (out.len() <= MAX_OUTBOX_DATA_LEN).then_some(out)
    }

    /// Payload v1 back; `None` for any byte outside the layout (unknown version or kind, a zero ID, a key out of
    /// bounds, a short or long payload).
    #[must_use]
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut r = Reader(bytes);
        if r.u8()? != PAYLOAD_VERSION {
            return None;
        }
        let kind = r.u8()?;
        let bucket = BucketId::from_bytes(r.id()?).ok()?;
        let generation = InternalGenerationId::from_bytes(r.id()?).ok()?;
        let key_len = usize::from(r.u16()?);
        if key_len == 0 || key_len > MAX_KEY {
            return None;
        }
        let key = ObjectKey::from_wire_bytes(r.take(key_len)?).ok()?;
        let h = match kind {
            1 => Self::Superseded {
                bucket,
                key,
                generation,
            },
            2 => {
                let manifest_id = r.take(16)?.to_vec();
                if manifest_id.iter().all(|b| *b == 0) {
                    return None;
                }
                let page_count = r.u32()?;
                let root_digest = r.take(32)?.to_vec();
                let page_format_version = r.u32()?;
                Self::Deleted {
                    bucket,
                    key,
                    generation,
                    root: ManifestRootRef {
                        manifest_id,
                        page_count,
                        root_digest,
                        page_format_version,
                    },
                }
            }
            3 => Self::Aborted {
                bucket,
                key,
                upload: UploadId::from_bytes(r.id()?).ok()?,
                generation,
            },
            4 => {
                let (lease, chunks) = take_chunks(&mut r)?;
                Self::StagedChunks {
                    bucket,
                    key,
                    generation,
                    lease,
                    chunks,
                }
            }
            6 => {
                let (lease, chunks) = take_chunks(&mut r)?;
                Self::AnsweredStagedChunks {
                    bucket,
                    key,
                    generation,
                    lease,
                    chunks,
                    commit: CommitId::from_bytes(r.id()?).ok()?,
                }
            }
            5 => Self::CompletionRemoved {
                bucket,
                key,
                generation,
                upload: UploadId::from_bytes(r.id()?).ok()?,
            },
            9 => {
                let (upload, part_number, manifest, lease, leaves) = take_part_pages(&mut r)?;
                Self::AnsweredPartStagedPages {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    lease,
                    leaves,
                    commit: CommitId::from_bytes(r.id()?).ok()?,
                }
            }
            7 => {
                let (upload, part_number, manifest, lease, leaves) = take_part_pages(&mut r)?;
                Self::PartStagedPages {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    lease,
                    leaves,
                }
            }
            8 => {
                let upload = UploadId::from_bytes(r.id()?).ok()?;
                let part_number = r.u16()?;
                let manifest = ManifestId::from_bytes(r.id()?).ok()?;
                let root_digest: [u8; 32] = r.take(32)?.try_into().ok()?;
                if !(1..=10_000).contains(&part_number) {
                    return None;
                }
                Self::PartReplaced {
                    bucket,
                    key,
                    generation,
                    upload,
                    part_number,
                    manifest,
                    root_digest,
                }
            }
            _ => return None,
        };
        r.0.is_empty().then_some(h)
    }
}

/// q79 C7: a [`Handoff::PartStagedPages`]'s part number (1..=10,000) and leaf count (1..=509, one Interior root's
/// entries) are in bounds.
fn part_pages_in_bounds(part_number: u16, leaves: u16) -> bool {
    (1..=10_000).contains(&part_number) && leaves > 0 && usize::from(leaves) <= MAX_CHUNKS
}

/// Kinds 7 and 9: `upload`, `part_number`, `manifest`, `lease` and `leaves`; `None` out of bounds.
fn put_part_pages(
    out: &mut Vec<u8>,
    upload: UploadId,
    part_number: u16,
    manifest: ManifestId,
    lease: StagingLeaseId,
    leaves: u16,
) -> Option<()> {
    if !part_pages_in_bounds(part_number, leaves) {
        return None;
    }
    out.extend_from_slice(upload.as_bytes());
    out.extend_from_slice(&part_number.to_be_bytes());
    out.extend_from_slice(manifest.as_bytes());
    out.extend_from_slice(lease.as_bytes());
    out.extend_from_slice(&leaves.to_be_bytes());
    Some(())
}

/// [`put_part_pages`] back.
fn take_part_pages(r: &mut Reader<'_>) -> Option<(UploadId, u16, ManifestId, StagingLeaseId, u16)> {
    let upload = UploadId::from_bytes(r.id()?).ok()?;
    let part_number = r.u16()?;
    let manifest = ManifestId::from_bytes(r.id()?).ok()?;
    let lease = StagingLeaseId::from_bytes(r.id()?).ok()?;
    let leaves = r.u16()?;
    part_pages_in_bounds(part_number, leaves).then_some((
        upload,
        part_number,
        manifest,
        lease,
        leaves,
    ))
}

/// Kinds 4 and 6: `lease`, `count` u16 (1..=[`MAX_CHUNKS`]) and the chunk manifest IDs; `None` for a count out of bounds.
fn put_chunks(out: &mut Vec<u8>, lease: StagingLeaseId, chunks: &[ManifestId]) -> Option<()> {
    if chunks.is_empty() || chunks.len() > MAX_CHUNKS {
        return None;
    }
    out.extend_from_slice(lease.as_bytes());
    out.extend_from_slice(&u16::try_from(chunks.len()).ok()?.to_be_bytes());
    for c in chunks {
        out.extend_from_slice(c.as_bytes());
    }
    Some(())
}

/// [`put_chunks`] back.
fn take_chunks(r: &mut Reader<'_>) -> Option<(StagingLeaseId, Vec<ManifestId>)> {
    let lease = StagingLeaseId::from_bytes(r.id()?).ok()?;
    let n = usize::from(r.u16()?);
    if n == 0 || n > MAX_CHUNKS {
        return None;
    }
    let mut chunks = Vec::with_capacity(n);
    for _ in 0..n {
        chunks.push(ManifestId::from_bytes(r.id()?).ok()?);
    }
    Some((lease, chunks))
}

/// (q79 C3b) An answered chunked PUT's chunks, as the writer of its `Abandoned` marker hands them to CP-017: the
/// [`Handoff::AnsweredStagedChunks`] that writer emits in its own transaction (lane nv-stx's ruling, condition 2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AnsweredChunks {
    /// The answered PUT's commit, whose marker the writer withdraws.
    pub commit: CommitId,
    /// The PUT's staging lease (kind 4's field; the consumer of kind 6 does not wait on it).
    pub lease: StagingLeaseId,
    /// Every chunk manifest the PUT stages, in order.
    pub chunks: Vec<ManifestId>,
    /// The handoff's `gc.handoff` outbox event ID, kernel-minted by the caller (SEAM-02 0x0022).
    pub event_id: OutboxEventId,
    /// The event's advisory time (never a decision, SEAM-06 INV-LK-31).
    pub time_ns: i64,
    /// q79 C8b: for an answered chained PART, its upload, number and leaf count; `chunks` then holds exactly the part's
    /// manifest, and the handoff is kind 9 ([`Handoff::AnsweredPartStagedPages`]).
    pub part: Option<AnsweredPart>,
}

/// q79 C8b: the part an [`AnsweredChunks`] names (a given-up chained part's withdrawal hands its leaves to CP-017).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AnsweredPart {
    pub upload: UploadId,
    pub part_number: u16,
    /// The part's leaf pages (1..=509): pages 1..=`leaves` of its manifest.
    pub leaves: u16,
}

impl AnsweredChunks {
    /// The handoff for the PUT of `generation` at `(bucket, key)`.
    #[must_use]
    pub fn handoff(
        &self,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> Handoff {
        match (self.part, self.chunks.as_slice()) {
            (Some(p), [manifest]) => Handoff::AnsweredPartStagedPages {
                bucket,
                key: key.clone(),
                generation,
                upload: p.upload,
                part_number: p.part_number,
                manifest: *manifest,
                lease: self.lease,
                leaves: p.leaves,
                commit: self.commit,
            },
            _ => Handoff::AnsweredStagedChunks {
                bucket,
                key: key.clone(),
                generation,
                lease: self.lease,
                chunks: self.chunks.clone(),
                commit: self.commit,
            },
        }
    }

    /// The handoff's `gc.handoff` draft for the PUT of `generation` at `(bucket, key)`, in the transaction committing as
    /// `txn_commit`; `None` when it does not encode (a wiring fault the caller refuses as `ERR_INTERNAL`).
    #[must_use]
    pub(crate) fn draft(
        &self,
        ctx: &RequestContext,
        txn_commit: CommitId,
        bucket: BucketId,
        key: &ObjectKey,
        generation: InternalGenerationId,
    ) -> Option<OutboxEventDraft> {
        // a part names exactly its one manifest (a wiring fault otherwise, refused by the caller)
        if self.part.is_some() && self.chunks.len() != 1 {
            return None;
        }
        draft(
            ctx,
            self.event_id,
            txn_commit,
            self.time_ns,
            &self.handoff(bucket, key, generation),
        )
    }
}

/// A big-endian payload reader (`gc.handoff` and `object.committed` payload v1).
pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl Reader<'_> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&[u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        let out = a;
        self.0 = b;
        Some(out)
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        self.take(1)?.first().copied()
    }
    pub(crate) fn u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }
    pub(crate) fn u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
    pub(crate) fn u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.take(8)?.try_into().ok()?))
    }
    pub(crate) fn id(&mut self) -> Option<[u8; 16]> {
        self.take(16)?.try_into().ok()
    }
}

/// The outbox partition of an object's events: SHA-256(bucket_id ‖ esc(key)) mod P (SEAM-03 §3.12), the partition
/// of the PUT's `audit.required` event for the same object.
pub(crate) fn partition(bucket: BucketId, key: &ObjectKey) -> u16 {
    let digest = sha256(&stripe_hash_input(bucket.as_bytes(), key.as_bytes()));
    let mut d = [0u8; 32];
    for (o, i) in d.iter_mut().zip(digest.iter()) {
        *o = *i;
    }
    outbox_partition_from_digest(&d)
}

/// The `gc.handoff` draft of `h` under the request `ctx`, in the object's partition, for the transaction committing
/// as `commit_id`. `None` when `h` does not encode (a wiring fault the caller refuses as `ERR_INTERNAL`).
pub(crate) fn draft(
    ctx: &RequestContext,
    event_id: OutboxEventId,
    commit_id: CommitId,
    time_ns: i64,
    h: &Handoff,
) -> Option<OutboxEventDraft> {
    let (bucket, key) = h.object();
    Some(OutboxEventDraft {
        event_id,
        class: EventClass::GcHandoff,
        partition: partition(bucket, key),
        time_ns,
        commit_id: Some(commit_id),
        policy_generation: ctx.policy_generation().get(),
        trace_id: Some(*ctx.request_id().as_bytes()),
        data: h.encode()?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id16(b: u8) -> [u8; 16] {
        let mut x = [b; 16];
        x[0] = 0x01;
        x
    }

    fn all() -> Vec<Handoff> {
        let bucket = BucketId::from_bytes(id16(0x11)).unwrap();
        let key = ObjectKey::from_wire_bytes(b"a/b").unwrap();
        let generation = InternalGenerationId::from_bytes(id16(0x22)).unwrap();
        vec![
            Handoff::Superseded {
                bucket,
                key: key.clone(),
                generation,
            },
            Handoff::Deleted {
                bucket,
                key: key.clone(),
                generation,
                root: ManifestRootRef {
                    manifest_id: id16(0x33).to_vec(),
                    page_count: 3,
                    root_digest: vec![0x44; 32],
                    page_format_version: 1,
                },
            },
            Handoff::Aborted {
                bucket,
                key: key.clone(),
                upload: UploadId::from_bytes(id16(0x55)).unwrap(),
                generation,
            },
            Handoff::CompletionRemoved {
                bucket,
                key: key.clone(),
                generation,
                upload: UploadId::from_bytes(id16(0x77)).unwrap(),
            },
            // q79 C3b: kind 6, kind 4's fields then the answered PUT's commit
            Handoff::AnsweredStagedChunks {
                bucket,
                key: key.clone(),
                generation,
                lease: StagingLeaseId::from_bytes(id16(0x66)).unwrap(),
                chunks: (0..MAX_CHUNKS)
                    .map(|i| {
                        ManifestId::from_bytes(id16(u8::try_from(i % 200).unwrap() + 1)).unwrap()
                    })
                    .collect(),
                commit: CommitId::from_bytes(id16(0x88)).unwrap(),
            },
            Handoff::StagedChunks {
                bucket,
                key,
                generation,
                lease: StagingLeaseId::from_bytes(id16(0x66)).unwrap(),
                chunks: (0..MAX_CHUNKS)
                    .map(|i| {
                        ManifestId::from_bytes(id16(u8::try_from(i % 200).unwrap() + 1)).unwrap()
                    })
                    .collect(),
            },
        ]
    }

    #[test]
    fn every_kind_round_trips_within_the_outbox_bound() {
        for h in all() {
            let bytes = h.encode().unwrap();
            assert!(bytes.len() <= MAX_OUTBOX_DATA_LEN);
            assert_eq!(Handoff::decode(&bytes), Some(h));
        }
        // a 1,024-byte key with all 509 chunks still fits one event
        let Handoff::StagedChunks {
            bucket,
            generation,
            lease,
            chunks,
            ..
        } = all().pop().unwrap()
        else {
            unreachable!()
        };
        let long = Handoff::StagedChunks {
            bucket,
            key: ObjectKey::from_wire_bytes(&[b'k'; MAX_KEY]).unwrap(),
            generation,
            lease,
            chunks,
        };
        assert!(long.encode().is_some());
    }

    #[test]
    fn anything_outside_the_layout_decodes_as_none() {
        let good = all()[1].encode().unwrap();
        // a trailing byte, a short payload, another version or kind
        let mut long = good.clone();
        long.push(0);
        assert_eq!(Handoff::decode(&long), None);
        assert_eq!(Handoff::decode(&good[..good.len() - 1]), None);
        for (at, v) in [(0usize, 2u8), (1, 0), (1, 5), (1, 7)] {
            let mut b = good.clone();
            b[at] = v;
            assert_eq!(Handoff::decode(&b), None, "byte {at} = {v}");
        }
        // a zero bucket or a zero root manifest ID
        let mut zero = good.clone();
        zero[2..18].fill(0);
        assert_eq!(Handoff::decode(&zero), None);
        let key_end = 2 + 32 + 2 + 3;
        let mut zero_root = good;
        zero_root[key_end..key_end + 16].fill(0);
        assert_eq!(Handoff::decode(&zero_root), None);
        // a chunk list that is empty or over the bound does not encode
        let Handoff::StagedChunks {
            bucket,
            key,
            generation,
            lease,
            mut chunks,
        } = all().pop().unwrap()
        else {
            unreachable!()
        };
        chunks.push(chunks[0]);
        let over = Handoff::StagedChunks {
            bucket,
            key: key.clone(),
            generation,
            lease,
            chunks,
        };
        assert_eq!(over.encode(), None);
        let none = Handoff::StagedChunks {
            bucket,
            key,
            generation,
            lease,
            chunks: Vec::new(),
        };
        assert_eq!(none.encode(), None);
    }

    /// q79 C3b: kind 6 round-trips with its commit; a zero commit or a missing commit byte decodes as `None`.
    #[test]
    fn q79_c3b_answered_staged_chunks_carry_the_commit() {
        let h = all()
            .into_iter()
            .find(|h| matches!(h, Handoff::AnsweredStagedChunks { .. }))
            .unwrap();
        let b = h.encode().unwrap();
        assert_eq!(b[1], 6);
        assert_eq!(Handoff::decode(&b), Some(h));
        let mut zero = b.clone();
        let n = zero.len();
        zero[n - 16..].fill(0);
        assert_eq!(Handoff::decode(&zero), None);
        assert_eq!(Handoff::decode(&b[..n - 1]), None);
    }
}
