//! The object engine's request surface (WP-D0-13 S2b-2, X5-a): what nv-stx-storage's exec server hands the engine for
//! a PUT or a GET, and the admission that runs before any record is written or read. No I/O here; the PUT and GET paths
//! over `EncodedStore` and `MetadataAuthority` arrive in X5-b and X5-c
//! (`PLANS/implementation/notes/D36-X5-object-engine-plan.md`).
//!
//! Admission binds every request to the kernel-minted `RequestContext`: the bucket a request names must be the
//! context's bucket, so a request field can never move an operation into another bucket or namespace.

use nv_stx_encoded_store::store::{StoreOps, StoreScope, WriteIo};
use nv_stx_errors::{ErrorCode, NvStxError, err, s3};
use nv_stx_types::ByteRange;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

/// SEAM-05 OD-IO-03 (a): the skeleton's inline manifest holds at most 16 extents.
pub const MAX_INLINE_RECORDS: u32 = 16;

/// The largest single PUT: 5 GiB, S3's limit (MVP §8 L578).
pub const MAX_PUT_SIZE: u64 = 5 << 30;

/// The most records of one chunked PUT: 509 chunk entries in its ASSEMBLY root (SEAM-04 `MAX_PAGE_ENTRIES`), each a
/// chunk sub-manifest of [`MAX_INLINE_RECORDS`] records.
pub const MAX_CHUNKED_RECORDS: u64 = 509 * MAX_INLINE_RECORDS as u64;

/// The engine's size limits for the skeleton's single-page manifests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineLimits {
    /// The logical length of every record but the last; never zero.
    pub record_size: u64,
    /// The most records of one inline manifest page (≤ [`MAX_INLINE_RECORDS`]). Below the full width it is also the
    /// most records one object may have; at the full width a larger PUT is chunked, up to [`MAX_PUT_SIZE`].
    pub max_inline_records: u32,
    /// B4: the largest whole PUT carried inline in its version (`PutSession::begin_object`), at most
    /// `nv_stx_metadata::value::INLINE_PAYLOAD_MAX`; 0 writes every body as records.
    pub inline_max: u64,
    /// S6.29 q121 (Rob: "ship whatever is fastest"): the PUT size gate. A PUT (or part) whose declared length is at
    /// least this many bytes writes its data records [`WriteIo::Direct`], a smaller one [`WriteIo::Buffered`]
    /// ([`EngineLimits::write_io_for`]); 0 is the gate off, every PUT on the pool's own setting ([`WriteIo::Pool`]).
    pub direct_min_object_bytes: u64,
}

impl EngineLimits {
    /// The skeleton's default: 4 MiB records, 16 per page (one-page objects up to 64 MiB; chunked above), bodies up
    /// to [`DEFAULT_INLINE_MAX`] inline, the size gate at [`DEFAULT_DIRECT_MIN_OBJECT_BYTES`].
    pub const DEFAULT: Self = Self {
        record_size: 4 << 20,
        max_inline_records: MAX_INLINE_RECORDS,
        inline_max: DEFAULT_INLINE_MAX,
        direct_min_object_bytes: DEFAULT_DIRECT_MIN_OBJECT_BYTES,
    };

    /// S6.29 q121: the write path of a PUT (or part) of `declared_len` bytes under the size gate.
    #[must_use]
    pub const fn write_io_for(&self, declared_len: u64) -> WriteIo {
        if self.direct_min_object_bytes == 0 {
            WriteIo::Pool
        } else if declared_len >= self.direct_min_object_bytes {
            WriteIo::Direct
        } else {
            WriteIo::Buffered
        }
    }
}

/// S6.29 q121 (Rob: "ship whatever is fastest"; XO ruling on the rwx4 counted read-out, 13 November 2026): the size
/// gate's default per architecture, the smallest swept size where every PUT hinted `O_DIRECT` beat every PUT
/// buffered beyond max(3 %, both arms' spreads) with no larger size slower. rwx4 counted, PUT c32, 4 instance-store
/// drives, ABBA plus A/A, MinIO paired: x86_64 (i4i.16xlarge) even at 64 MiB (+1.4 %), direct faster from 128 MiB
/// (+6.2 %) to 1 GiB (+5.9..+7.0 %), so 128 MiB; aarch64 (i4g.16xlarge) even at every size 64 MiB..1 GiB (within
/// 0.6 %), so 0 (off: every PUT on the pool's `data_write_direct`). Every other architecture is unmeasured and off.
/// x86_64 lowered to 64 MiB (q121g, XO GO of 20 November 2026 under q121/q133): with the held one-sync record on the
/// PUT's hint (#3446), a 64 MiB PUT c32 on i4i.2xlarge instance store wrote all 16 records direct at gate 64 MiB vs 16
/// buffered at 128 MiB: CPU -4.2 % (3.650 / 3.742 vs 3.855 s/GiB), MiB/s equal or better (1,038.9 / 1,006.0 vs
/// 1,006.0); aarch64 unchanged (its pool already writes direct: no mechanism, no regression).
#[cfg(target_arch = "x86_64")]
pub const DEFAULT_DIRECT_MIN_OBJECT_BYTES: u64 = 64 << 20;
/// S6.29 q121: off on every architecture but x86_64 (see the x86_64 definition for the measurement).
#[cfg(not(target_arch = "x86_64"))]
pub const DEFAULT_DIRECT_MIN_OBJECT_BYTES: u64 = 0;

/// S6.29 q121: the smallest non-zero size gate: one record (4 MiB), below which every PUT is one record.
pub const MIN_DIRECT_MIN_OBJECT_BYTES: u64 = 4 << 20;

/// B4: the default inline threshold, 16 KiB. The x86 bench sweep of 7 November 2026 (inline vs record path, same
/// binary, 4/16/64 KiB × PUT/GET × c1/c32, two rounds) found every cell up to 16 KiB faster inline, but 64 KiB PUT c32
/// slower in both rounds (546/558 vs 567/572 obj/s; TiKV wrote ~1.8 GiB per cell against ~0.1 GiB), so a larger
/// default would make some clean cell slower than the record path. A namespace can still raise it to
/// `INLINE_PAYLOAD_MAX` (`namespace_profiles.inline_max_bytes`).
pub const DEFAULT_INLINE_MAX: u64 = 16 << 10;

const _: () = assert!(DEFAULT_INLINE_MAX <= nv_stx_metadata::value::INLINE_PAYLOAD_MAX as u64);

/// A PUT's precondition (S3 `If-None-Match: *` / `If-Match`): SEAM-05 guard G3, evaluated by
/// [`super::publication::publish`] on the head it reads for update inside the publication transaction, never through
/// SEAM-03 `Guard::HeadCondition` (whose failure is a retryable `MD_CONFLICT`). `IfMatch` compares exact bytes: ETag
/// quoting and weak or strong comparison are SEAM-07's to normalise before this value is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutCondition {
    /// Unconditional.
    None,
    /// Only if no current version exists.
    IfNoneMatchAny,
    /// Only if the current version's ETag equals these bytes.
    IfMatch(Vec<u8>),
    /// Option (A) (`object-meta`; `small-put-parity-replay.md` §3): only if no current version exists or
    /// the current one was committed before this time (`committed_at_ns`, the head summary's `last_modified_ns`), so an
    /// older answered PUT published late never replaces a newer version (last writer wins). Never built from a request.
    /// S6.23 (XO ruling on Q4): a head with no current version that carries a DELETE's order stamp
    /// (`ObjectHead.cleared_at_tso`) holds only when that DELETE's time is before this one, so a DELETE after the answer
    /// wins; an emptied head with no stamp (an older binary's DELETE) holds, as before.
    #[cfg(feature = "object-meta")]
    HeadOlderThan(i64),
    /// S6.23 (XO design B, reconcile on return): [`Self::HeadOlderThan`]`(at)` for the late publication of a released
    /// node's held answered PUT, except that it is refused `IO_SELECTION_MOVED` (never 412, never retried, nothing
    /// written) where it cannot be ordered against a DELETE: an emptied head with no DELETE order stamp, and (the SEAM-03
    /// owner's md.cleared_at gate) an ABSENT head unless `at > absent_after` (`all_capable_since` plus the gate's cache
    /// bound, in order ns: only after that does every member stamp an absent-key DELETE, so only then does "no head" mean
    /// "no DELETE"). It is then held, never published over a DELETE. Never built from a request.
    #[cfg(feature = "object-meta")]
    HeadOrderedBefore {
        /// The answered PUT's order time (`committed_at_ns`).
        at: i64,
        /// Above this order time an absent head publishes; at or below it the publication is held.
        absent_after: i64,
        /// S6.23 (b2), the SEAM-03 owner's mark rule: the UnstampedDeleteMark window in order ns (the writers' renewal
        /// interval). Over a head with no current version the publication is also held while the bucket's mark, read
        /// locked in the publication transaction, satisfies `mark + mark_window > at`.
        mark_window: i64,
    },
    /// S6.21 3e (SEAM-05 owner conditions 3 and 4, 24 November 2026): the background publication or crash replay of a
    /// conditional (`If-None-Match: *`) one-sync PUT decided at its answer against an absent key. Both guards hold:
    /// [`Self::IfNoneMatchAny`] (no current object version; a current one means the head moved since the answer, a
    /// fence hole, refused `IO_SELECTION_MOVED`, never 412 and never retried) and [`Self::HeadOlderThan`]`(at)` (the
    /// order guard: a later DELETE's stamp or delete marker supersedes it, refused `IO_PRECONDITION_FAILED` as an
    /// unconditional answered PUT's). Never built from a request.
    #[cfg(feature = "object-meta")]
    IfNoneMatchAnyOlderThan(i64),
}

/// (S4.7 folder ACL slice B, nv-stx's SEAM-05 ruling of 16 November 2026) SEAM-05 guard G3 `HeadIs(Selection)`: what
/// the key's head selected when nv-stx-lb's folder decision was made (SEAM-08 `PutTarget.expected_head`). The
/// publication holds it on the head it reads for update inside its W6 transaction, after the client's own condition
/// ([`PutCondition`]): a head that selects anything else refuses `IO_SELECTION_MOVED`, never 412 and never retried as a
/// guard-key conflict, and nothing is published. Never a magic generation: "no version" is its own variant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExpectedHead {
    /// The head's current entry (an object version or a delete marker) is this generation.
    Version(InternalGenerationId),
    /// The key has no head, or its head has no current entry.
    NoVersion,
}

/// A PUT as the exec server admits it (the API agreed with nv-stx8, 3 November 2026).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PutRequest {
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The object key.
    pub key: ObjectKey,
    /// The declared payload length; the permit's `actual_len` must equal what arrives.
    pub len: u64,
    /// The precondition.
    pub conditional: PutCondition,
    /// The publication's internal generation: the SEAM-08 `PutTarget.generation` the PUT token binds (lb-minted, X7),
    /// which the exec server copies here and object-io adopts unchanged; object-io mints no ID (SEAM-02 INV-DM-32).
    // SEAM-05 INV-IO-54: one generation source per PUT, the token-bound PutTarget.generation, never a storage-minted one
    pub generation: InternalGenerationId,
    /// The client's `Content-Type` and `x-amz-meta-*` the version stores (ObjectVersion fields 10 and 12).
    pub metadata: PutMetadata,
    /// (S4.7 folder ACL slice B) The SEAM-05 G3 `HeadIs` pin, the SEAM-08 `PutTarget.expected_head` the exec server
    /// decoded; `None` pins nothing (every PUT outside a folder decision, and every internal publication).
    pub expected_head: Option<ExpectedHead>,
}

/// A PUT's stored metadata: SEAM-08 `PutTarget` fields 5 (`content_type`) and 6 (`user_metadata`), which nv-stx-lb fills
/// from CP-021's parse and the exec server's `validate_target` has re-checked (content type at most 1 KiB; names
/// 1..=2,048 bytes, strictly ascending, names plus values at most 2 KiB). The publication writes them into
/// ObjectVersion fields 10 and 12 unchanged, and SEAM-03 R3 checks them again in `encode_body`, so a version a GET would
/// refuse is never stored. Empty: no `Content-Type` and no user metadata. `Debug` shows only lengths: the values are the
/// tenant's.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct PutMetadata {
    /// The `Content-Type` bytes; empty for none.
    pub content_type: Vec<u8>,
    /// `(name, value)` pairs, the name without the `x-amz-meta-` prefix, lowercased, in strictly ascending name order.
    pub user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// The S3 tag set (`x-amz-tagging`, S4.6) as `(key, value)` pairs in strictly ascending key order; empty for none.
    /// A non-empty set is written as the version's ObjectTags `0x15` row in the publication transaction, and the
    /// body's `encode_body` applies the tag-set rule again, so a set a reader would refuse is never stored.
    pub tags: Vec<(Vec<u8>, Vec<u8>)>,
}

impl core::fmt::Debug for PutMetadata {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PutMetadata")
            .field("content_type_len", &self.content_type.len())
            .field("user_metadata_entries", &self.user_metadata.len())
            .field("tags", &self.tags.len())
            .finish()
    }
}

/// Which version a GET reads.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersionSelector {
    /// The current version.
    Current,
    /// One publication, by its internal generation.
    Generation(InternalGenerationId),
}

/// A GET as the exec server admits it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetRequest {
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The object key.
    pub key: ObjectKey,
    /// The version.
    pub version: VersionSelector,
    /// The range asked for, resolved against the version's length at read time.
    pub range: ReadRange,
}

/// The bytes a GET asks for, before the version's length is known (B3: the worker resolves the version itself, so an
/// S3 `Range` header that needs the length, SEAM-07 §3.11, is resolved here, at read time).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadRange {
    /// The whole object.
    Whole,
    /// Exactly these bytes; refused unless non-empty and within the length.
    Exact(ByteRange),
    /// `bytes=first-last` (`last` inclusive, clamped to the last byte) or `bytes=first-`; refused when `first` is past
    /// the last byte, or `last < first`.
    From {
        /// The first byte.
        first: u64,
        /// The last byte, inclusive; `None` is the end of the object.
        last: Option<u64>,
    },
    /// `bytes=-n`: the last `n` bytes (all of them when `n` is larger); refused for `n == 0` or an empty object.
    Suffix(u64),
}

impl From<Option<ByteRange>> for ReadRange {
    fn from(r: Option<ByteRange>) -> Self {
        r.map_or(Self::Whole, Self::Exact)
    }
}

impl ReadRange {
    /// The served range for a version of `length` bytes, or `None` when the ask is unsatisfiable (S3 416).
    pub fn resolve(self, length: u64) -> Option<ByteRange> {
        match self {
            Self::Whole => ByteRange::new(0, length),
            Self::Exact(r) => (!r.is_empty() && r.end_exclusive() <= length).then_some(r),
            Self::From { first, last } => {
                let end = length.checked_sub(1)?;
                let last = match last {
                    Some(l) if l < first => return None,
                    Some(l) => l.min(end),
                    None => end,
                };
                if first > end {
                    return None;
                }
                ByteRange::new(first, last.checked_add(1)?)
            }
            Self::Suffix(n) => {
                if n == 0 || length == 0 {
                    return None;
                }
                ByteRange::new(length.saturating_sub(n), length)
            }
        }
    }
}

/// How an admitted PUT is cut into records: `count` records, each `record_size` long except the last, which is
/// `last_len` long. A zero-length object has no record (SEAM-04: an empty object is one ROOT leaf with zero entries).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PutPlan {
    /// The number of records.
    pub count: u32,
    /// The length of every record but the last.
    pub record_size: u64,
    /// The length of the last record (equals `record_size` when `len` divides evenly; 0 only when `count` is 0).
    pub last_len: u64,
}

impl PutPlan {
    /// The logical length of record `i`, or `None` past the end.
    pub fn record_len(&self, i: u32) -> Option<u64> {
        if i >= self.count {
            None
        } else if i + 1 == self.count {
            Some(self.last_len)
        } else {
            Some(self.record_size)
        }
    }
}

fn refuse(code: ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// (S4.18 T5-1b) Refuses a write, delete or publication under the kernel's export-read context (operation
/// `OP_EXPORT_READ`, minted only by `mint_export_read_context` for a held export's object reads): it only ever reads.
///
/// # Errors
/// `ERR_CONCEALED_DENIED` under an export-read context, before anything is read or written.
// SEAM-14 INV-AUZ-13: (S4.18 T5-1b, SEAM-14 owner nv-stx7's C3) an export-read context is read-only on every object-io
// write, delete and publication path; the metadata gate refuses every mutation under its scope as well (SEAM-03 C2)
pub fn refuse_export_read(ctx: &RequestContext) -> Result<(), NvStxError> {
    if ctx.operation() == nv_stx_metadata::authority::OP_EXPORT_READ {
        return Err(refuse(err::ERR_CONCEALED_DENIED));
    }
    Ok(())
}

/// The bucket a request names must be the context's (SEAM-20 INV-ERR-06: a foreign bucket answers exactly like an absent
/// object; SEAM-02 INV-DM-18: an ownership mismatch is a rejection).
fn bind_bucket(bound: Option<&BucketId>, named: &BucketId) -> Result<(), NvStxError> {
    match bound {
        // SEAM-05 INV-IO-14: an operation never leaves the context's bucket, so never its namespace
        Some(b) if b == named => Ok(()),
        _ => Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
}

fn plan_put(
    bound: Option<&BucketId>,
    req: &PutRequest,
    limits: &EngineLimits,
) -> Result<PutPlan, NvStxError> {
    bind_bucket(bound, &req.bucket)?;
    if limits.record_size == 0
        || limits.max_inline_records == 0
        || limits.max_inline_records > MAX_INLINE_RECORDS
    {
        return Err(refuse(err::ERR_INTERNAL));
    }
    if req.len == 0 {
        return Ok(PutPlan {
            count: 0,
            record_size: limits.record_size,
            last_len: 0,
        });
    }
    // SEAM-05 INV-IO-40: checked u64 arithmetic; a length near u64::MAX is refused, never wrapped
    let max = limits
        .record_size
        .checked_mul(u64::from(limits.max_inline_records))
        .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
    // PILOT (the XO's GO of 6 November 2026): above one inline page, a PUT of the full page width is published as chunk
    // sub-manifests of MAX_INLINE_RECORDS records under one ASSEMBLY root (`publication::publish`); a narrower
    // configuration keeps the one-page bound
    if req.len > max && limits.max_inline_records != MAX_INLINE_RECORDS {
        // SEAM-05 OD-IO-03: one inline manifest page; never truncated
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    if req.len > MAX_PUT_SIZE {
        // S3's single-PUT limit (MVP §8 L578); a larger object is a multipart upload
        return Err(refuse(s3::S3_ENTITY_TOO_LARGE));
    }
    let full = req.len / limits.record_size;
    let rem = req.len % limits.record_size;
    let (count, last_len) = if rem == 0 {
        (full, limits.record_size)
    } else {
        (full + 1, rem)
    };
    // one ASSEMBLY root page holds at most 509 chunk entries (SEAM-04 OD-PF-07); a record size that small is refused
    if count > MAX_CHUNKED_RECORDS {
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let count = u32::try_from(count).map_err(|_| refuse(err::ERR_INTERNAL))?;
    Ok(PutPlan {
        count,
        record_size: limits.record_size,
        last_len,
    })
}

/// Admit a PUT under `ctx`: the bucket is the context's, and the object fits one inline manifest page.
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the request names a bucket other than the context's, or the context has none.
/// - `ERR_UNSUPPORTED`: the object needs more than `limits.max_inline_records` records.
/// - `ERR_INTERNAL`: `limits` is invalid.
/// - `ERR_CONCEALED_DENIED`: (S4.18 T5-1b) the context is the kernel's export-read context ([`refuse_export_read`]).
pub fn admit_put(
    ctx: &RequestContext,
    req: &PutRequest,
    limits: &EngineLimits,
) -> Result<PutPlan, NvStxError> {
    refuse_export_read(ctx)?;
    plan_put(ctx.bucket().map(|b| &b.bucket), req, limits)
}

/// Admit a GET under `ctx`: the bucket is the context's.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND`: the request names a bucket other than the context's, or the context has none.
pub fn admit_get(ctx: &RequestContext, req: &GetRequest) -> Result<(), NvStxError> {
    bind_bucket(ctx.bucket().map(|b| &b.bucket), &req.bucket)
}

/// Binds the `StoreScope` nv-stx-storage hands in to the request's context (X5-b1), before any record is written or
/// read: the scope's tenant and namespace are the context's, it grants `needed` (no reserved op bit), and a WRITE scope
/// names its writer epoch. The engine never builds a scope from a request field (S2b-2 plan, isolation amendment).
///
/// # Errors
/// - `ERR_INTERNAL`: the scope belongs to another tenant or namespace, or a WRITE scope has no writer epoch. Neither is
///   reachable from a client request, so nothing is concealed.
/// - `PF_OWNERSHIP_MISMATCH`: the scope does not grant `needed`, or carries a reserved op bit.
/// - `ERR_CONCEALED_DENIED`: (S4.18 T5-1b) a write, reclaim or relocation bound to the kernel's export-read context
///   ([`refuse_export_read`]); it binds READ only.
pub fn bind_store_scope(
    ctx: &RequestContext,
    scope: &StoreScope,
    needed: StoreOps,
) -> Result<(), NvStxError> {
    // SEAM-14 INV-AUZ-13: (S4.18 T5-1b, nv-stx7's C3) no pool record is written, reclaimed or relocated under an
    // export-read context
    if needed.contains(StoreOps::WRITE)
        || needed.contains(StoreOps::RECLAIM)
        || needed.contains(StoreOps::RELOCATE)
    {
        refuse_export_read(ctx)?;
    }
    let own = ctx.scope();
    // SEAM-05 INV-IO-14: the records of a request live only in its own namespace's allocation
    if scope.tenant != own.tenant || scope.namespace != own.namespace {
        return Err(refuse(err::ERR_INTERNAL));
    }
    scope.ops.check(needed)?;
    if needed.contains(StoreOps::WRITE) && scope.writer_epoch.is_none() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(())
}

/// Cuts a PUT's incoming windows into the records of its [`PutPlan`] (X5-b). It holds at most one record's bytes, and
/// its buffer is reused, so memory stays at one `record_size` whatever the object length (SEAM-05 INV-IO-40); the
/// whole object is never buffered.
#[derive(Debug)]
pub struct RecordCutter {
    plan: PutPlan,
    next: u32,
    buf: Vec<u8>,
    received: u64,
    /// S6.27 ([`Self::feed_shared`]): the current record's parts so far, slices of the received windows (never copied),
    /// and their length.
    parts: Vec<bytes::Bytes>,
    held: usize,
}

impl RecordCutter {
    /// A cutter for an admitted plan.
    pub fn new(plan: PutPlan) -> Self {
        Self {
            plan,
            next: 0,
            buf: Vec::new(),
            received: 0,
            parts: Vec::new(),
            held: 0,
        }
    }

    /// S6.27: whether a record is partly cut from shared windows ([`Self::feed_shared`]).
    pub fn holds_parts(&self) -> bool {
        !self.parts.is_empty()
    }

    /// S6.27 (the PUT copy-cut): [`Self::feed`] for a window held as `Bytes`. The same records at the same cuts, but
    /// each record is passed to `emit` as its parts: slices of the windows (`Bytes::split_to`, which copies nothing),
    /// in order. The cutter holds the current record's parts, never a buffer of its bytes. A session feeds one way only:
    /// a window fed here while [`Self::feed`] holds part of a record (or the reverse) is refused.
    ///
    /// # Errors
    /// As [`Self::feed`]; `ERR_INTERNAL` for mixed feeding.
    pub fn feed_shared<F>(&mut self, mut data: bytes::Bytes, mut emit: F) -> Result<(), NvStxError>
    where
        F: FnMut(u32, Vec<bytes::Bytes>) -> Result<(), NvStxError>,
    {
        if !self.buf.is_empty() {
            return Err(refuse(err::ERR_INTERNAL));
        }
        while !data.is_empty() {
            // SEAM-05 INV-IO-40: bytes beyond the declared length are refused, never written or truncated
            let want = self
                .plan
                .record_len(self.next)
                .ok_or_else(|| refuse(err::ERR_MALFORMED_MESSAGE))?;
            let want = usize::try_from(want).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let take = want.saturating_sub(self.held).min(data.len());
            let head = data.split_to(take);
            self.held = self.held.saturating_add(take);
            self.received = self
                .received
                .checked_add(u64::try_from(take).map_err(|_| refuse(err::ERR_INTERNAL))?)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            if !head.is_empty() {
                self.parts.push(head);
            }
            if self.held == want {
                emit(self.next, core::mem::take(&mut self.parts))?;
                self.next += 1;
                self.held = 0;
            }
        }
        Ok(())
    }

    /// The bytes received so far.
    pub fn received(&self) -> u64 {
        self.received
    }

    /// Feeds one window. Each record completed by it is passed to `emit` with its index, in order.
    ///
    /// # Errors
    /// - `ERR_MALFORMED_MESSAGE`: more bytes than the declared length (the stream is refused; nothing past the plan is
    ///   ever written).
    /// - `ERR_INTERNAL`: a record length the platform cannot address.
    /// - Any error of `emit`, unchanged.
    pub fn feed<F>(&mut self, mut data: &[u8], mut emit: F) -> Result<(), NvStxError>
    where
        F: FnMut(u32, &[u8]) -> Result<(), NvStxError>,
    {
        // S6.27: one way of feeding per session ([`Self::feed_shared`] holds part of a record)
        if !self.parts.is_empty() {
            return Err(refuse(err::ERR_INTERNAL));
        }
        while !data.is_empty() {
            // SEAM-05 INV-IO-40: bytes beyond the declared length are refused, never written or truncated
            let want = self
                .plan
                .record_len(self.next)
                .ok_or_else(|| refuse(err::ERR_MALFORMED_MESSAGE))?;
            let want = usize::try_from(want).map_err(|_| refuse(err::ERR_INTERNAL))?;
            if self.buf.capacity() < want {
                self.buf.reserve_exact(want - self.buf.len());
            }
            let take = (want - self.buf.len()).min(data.len());
            let (head, rest) = data
                .split_at_checked(take)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            self.buf.extend_from_slice(head);
            data = rest;
            self.received = self
                .received
                .checked_add(u64::try_from(take).map_err(|_| refuse(err::ERR_INTERNAL))?)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            if self.buf.len() == want {
                emit(self.next, &self.buf)?;
                self.next += 1;
                self.buf.clear();
            }
        }
        Ok(())
    }

    /// Ends the body: every planned record has been emitted.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE`: fewer bytes arrived than the declared length.
    pub fn finish(self) -> Result<u64, NvStxError> {
        if self.next == self.plan.count && self.buf.is_empty() && self.parts.is_empty() {
            Ok(self.received)
        } else {
            Err(refuse(err::ERR_MALFORMED_MESSAGE))
        }
    }
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
