//! The object engine's request surface (WP-D0-13 S2b-2, X5-a): what nv-stx-storage's exec server hands the engine for
//! a PUT or a GET, and the admission that runs before any record is written or read. No I/O here; the PUT and GET paths
//! over `EncodedStore` and `MetadataAuthority` arrive in X5-b and X5-c
//! (`PLANS/implementation/notes/D36-X5-object-engine-plan.md`).
//!
//! Admission binds every request to the kernel-minted `RequestContext`: the bucket a request names must be the
//! context's bucket, so a request field can never move an operation into another bucket or namespace.

use nv_stx_errors::{ErrorCode, NvStxError, err};
use nv_stx_types::ByteRange;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{BucketId, InternalGenerationId};
use nv_stx_types::name::ObjectKey;

/// SEAM-05 OD-IO-03 (a): the skeleton's inline manifest holds at most 16 extents.
pub const MAX_INLINE_RECORDS: u32 = 16;

/// The engine's size limits for the skeleton's single-page manifests.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EngineLimits {
    /// The logical length of every record but the last; never zero.
    pub record_size: u64,
    /// The most records one object may have (≤ [`MAX_INLINE_RECORDS`]).
    pub max_inline_records: u32,
}

impl EngineLimits {
    /// The skeleton's default: 4 MiB records, 16 per object (64 MiB objects).
    pub const DEFAULT: Self = Self {
        record_size: 4 << 20,
        max_inline_records: MAX_INLINE_RECORDS,
    };
}

/// A PUT's precondition (S3 `If-None-Match: *` / `If-Match`), evaluated as the SEAM-03 HeadCondition guard at publish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PutCondition {
    /// Unconditional.
    None,
    /// Only if no current version exists.
    IfNoneMatchAny,
    /// Only if the current version's ETag equals these bytes.
    IfMatch(Vec<u8>),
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
    /// The authorized range, if ranged; resolved against the version's length at read time.
    pub range: Option<ByteRange>,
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
    if req.len > max {
        // SEAM-05 OD-IO-03: one inline manifest page; larger objects wait for staged manifests, never truncated
        return Err(refuse(err::ERR_UNSUPPORTED));
    }
    let full = req.len / limits.record_size;
    let rem = req.len % limits.record_size;
    let (count, last_len) = if rem == 0 {
        (full, limits.record_size)
    } else {
        (full + 1, rem)
    };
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
pub fn admit_put(
    ctx: &RequestContext,
    req: &PutRequest,
    limits: &EngineLimits,
) -> Result<PutPlan, NvStxError> {
    plan_put(ctx.bucket().map(|b| &b.bucket), req, limits)
}

/// Admit a GET under `ctx`: the bucket is the context's.
///
/// # Errors
/// `ERR_CONCEALED_NOT_FOUND`: the request names a bucket other than the context's, or the context has none.
pub fn admit_get(ctx: &RequestContext, req: &GetRequest) -> Result<(), NvStxError> {
    bind_bucket(ctx.bucket().map(|b| &b.bucket), &req.bucket)
}

#[cfg(test)]
#[path = "engine_tests.rs"]
mod tests;
