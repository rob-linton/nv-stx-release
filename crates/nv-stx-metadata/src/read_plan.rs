//! The MD payload of a read-plan token (SEAM-03 §3.16 "LB adapter types v1", 0.5): what CP-019 seals inside the
//! SEAM-02 §3.14 envelope with `token_kind` 8, and the `PageWindow` checks run on it after the envelope verifies.
//!
//! Pure and crypto-free (INV-MD-59): the envelope, its AEAD, its expiry and its scope belong to SEAM-02 and CP-019.
//! This module only encodes, decodes and checks the payload. Every failure is `MD_TOKEN_INVALID`; the reason travels
//! only as the never-rendered source, so a caller cannot tell which check failed (§3.10, §3.16).

use core::fmt;

use nv_stx_types::ByteRange;
use nv_stx_types::canon::{Reader, Writer};
use nv_stx_types::id::{BucketId, InternalGenerationId};

use crate::error::MdCodecError;

/// The SEAM-02 §3.14 `token_kind` of a read plan (SEAM-02 0.8).
pub const TOKEN_KIND_READ_PLAN: u8 = 8;
/// Largest payload, in bytes (SEAM-02 §3.14 `payload_len`).
pub const MAX_PAYLOAD: usize = 2048;
/// Object key bound (SEAM-02 §3.3; §3.16 `ResolveRead.key`).
pub const KEY_MAX: usize = 1024;
/// Largest window (§3.16 `window_pages` and `PageWindow.count`).
pub const WINDOW_PAGES_MAX: u16 = 16;

/// A decoded payload v1. Built only through [`ReadPlanPayload::new`] or [`decode`], so every instance satisfies
/// the §3.16 rules.
#[derive(Clone, PartialEq, Eq)]
pub struct ReadPlanPayload {
    bucket: BucketId,
    key: Vec<u8>,
    generation: InternalGenerationId,
    range: Option<ByteRange>,
    page_count: u32,
    next_page: u32,
}

fn invalid(why: &'static str) -> MdCodecError {
    MdCodecError::TokenInvalid(why)
}

impl ReadPlanPayload {
    /// A payload for the version `(bucket, key, generation)` with `page_count` pages, the first `next_page` of which
    /// the issuing answer summarised.
    ///
    /// # Errors
    /// `MD_TOKEN_INVALID` for a key outside 1..=1,024 bytes, `page_count` 0 or `next_page` above `page_count`.
    pub fn new(
        bucket: BucketId,
        key: Vec<u8>,
        generation: InternalGenerationId,
        range: Option<ByteRange>,
        page_count: u32,
        next_page: u32,
    ) -> Result<Self, MdCodecError> {
        // SEAM-03 INV-MD-27: the plan token is opaque and authenticated; its fields obey the §3.16 rules on both
        // encode and decode, so a payload decode would refuse is never sealed
        if key.is_empty() || key.len() > KEY_MAX {
            return Err(invalid("key outside 1..=1024 bytes"));
        }
        if page_count == 0 {
            return Err(invalid("page_count 0"));
        }
        if next_page > page_count {
            return Err(invalid("next_page above page_count"));
        }
        Ok(Self {
            bucket,
            key,
            generation,
            range,
            page_count,
            next_page,
        })
    }

    pub fn bucket(&self) -> &BucketId {
        &self.bucket
    }
    /// The exact object key bytes, never normalised.
    pub fn key(&self) -> &[u8] {
        &self.key
    }
    pub fn generation(&self) -> &InternalGenerationId {
        &self.generation
    }
    pub fn range(&self) -> Option<&ByteRange> {
        self.range.as_ref()
    }
    pub fn page_count(&self) -> u32 {
        self.page_count
    }
    pub fn next_page(&self) -> u32 {
        self.next_page
    }

    /// The payload to re-seal after a `PageWindow` answer for `[from_page, from_page + count)`: only `next_page`
    /// moves. The envelope's `expires_at_ms` and `scope_generation` are copied by CP-019, never extended (§3.16
    /// ruling 2 (b)).
    ///
    /// # Errors
    /// `MD_TOKEN_INVALID` when the window does not fit the plan (call [`check_window`] first).
    pub fn advanced(&self, from_page: u32, count: u16) -> Result<Self, MdCodecError> {
        let end = window_end(self, from_page, count)?;
        Ok(Self {
            next_page: end,
            ..self.clone()
        })
    }
}

impl fmt::Debug for ReadPlanPayload {
    // SEAM-02 INV-DM-34: an object key is never rendered in logs; only its length is shown
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReadPlanPayload")
            .field("bucket", &self.bucket)
            .field("key_len", &self.key.len())
            .field("generation", &self.generation)
            .field("range", &self.range)
            .field("page_count", &self.page_count)
            .field("next_page", &self.next_page)
            .finish()
    }
}

/// Encodes payload v1: `bucket_id` 16, `key_len` u16, `key`, `generation` 16, DM-CBE `Option<ByteRange>` (1 or 17),
/// `page_count` u32, `next_page` u32, big-endian, no padding.
///
/// # Errors
/// None in practice (a [`ReadPlanPayload`] always fits); kept fallible so a future field cannot overflow silently.
pub fn encode(p: &ReadPlanPayload) -> Result<Vec<u8>, MdCodecError> {
    let key_len = u16::try_from(p.key.len()).map_err(|_| invalid("key too long"))?;
    let mut w = Writer::new();
    w.raw(p.bucket.as_bytes());
    w.u16(key_len);
    w.raw(&p.key);
    w.raw(p.generation.as_bytes());
    w.option(p.range.as_ref());
    w.u32(p.page_count);
    w.u32(p.next_page);
    let out = w.into_bytes();
    if out.len() > MAX_PAYLOAD {
        return Err(invalid("payload above 2048 bytes"));
    }
    Ok(out)
}

/// Decodes payload v1, refusing anything [`encode`] would not produce.
///
/// # Errors
/// `MD_TOKEN_INVALID` for a truncated or oversize payload, trailing bytes, an all-zero ID, a key outside 1..=1,024
/// bytes, a presence byte other than 0 or 1, an inverted range, `page_count` 0 or `next_page` above `page_count`.
pub fn decode(bytes: &[u8]) -> Result<ReadPlanPayload, MdCodecError> {
    if bytes.len() > MAX_PAYLOAD {
        return Err(invalid("payload above 2048 bytes"));
    }
    let mut r = Reader::new(bytes);
    let bucket = BucketId::from_bytes(r.array::<16>().map_err(|_| invalid("truncated"))?)
        .map_err(|_| invalid("all-zero bucket_id"))?;
    let key_len = usize::from(r.u16().map_err(|_| invalid("truncated"))?);
    let key = r
        .take(key_len)
        .map_err(|_| invalid("key_len past the end"))?
        .to_vec();
    let generation =
        InternalGenerationId::from_bytes(r.array::<16>().map_err(|_| invalid("truncated"))?)
            .map_err(|_| invalid("all-zero generation"))?;
    let range = r
        .option::<ByteRange>()
        .map_err(|_| invalid("bad range presence or inverted range"))?;
    let page_count = r.u32().map_err(|_| invalid("truncated"))?;
    let next_page = r.u32().map_err(|_| invalid("truncated"))?;
    // SEAM-03 INV-MD-27: trailing bytes are refused, never ignored
    r.finish().map_err(|_| invalid("trailing bytes"))?;
    ReadPlanPayload::new(bucket, key, generation, range, page_count, next_page)
}

fn window_end(p: &ReadPlanPayload, from_page: u32, count: u16) -> Result<u32, MdCodecError> {
    if count == 0 || count > WINDOW_PAGES_MAX {
        return Err(invalid("window count outside 1..=16"));
    }
    let end = from_page
        .checked_add(u32::from(count))
        .ok_or(invalid("window end overflows"))?;
    if end > p.page_count {
        return Err(invalid("window past the plan's last page"));
    }
    Ok(end)
}

/// The `PageWindow` checks of §3.16, run after the envelope verified (SEAM-02 §3.14), in order:
/// 1. the payload bucket equals the envelope's `bucket_id`;
/// 2. `count` is 1..=16 and `from_page + count ≤ page_count`, without overflow (ruling 2 (a));
/// 3. `resolved` is the generation CP-019 found for `(bucket, key, generation)` at the window's read timestamp, and
///    must be that same generation: `None` (deleted, reclaimed, never published) or another one is refused (ruling
///    2 (a)).
///
/// Nothing here touches the expiry: it is the envelope's and is never extended (ruling 2 (b)).
///
/// # Errors
/// `MD_TOKEN_INVALID` for any failed check.
pub fn check_window(
    p: &ReadPlanPayload,
    envelope_bucket: &BucketId,
    from_page: u32,
    count: u16,
    resolved: Option<&InternalGenerationId>,
) -> Result<(), MdCodecError> {
    // SEAM-03 INV-MD-02: a token never names a bucket outside the scope it was sealed under
    if &p.bucket != envelope_bucket {
        return Err(invalid("payload bucket differs from the envelope bucket"));
    }
    // SEAM-03 INV-MD-34: the window is bounded by the plan's own page count, never by the caller
    window_end(p, from_page, count)?;
    // SEAM-03 INV-MD-34: a plan whose generation no longer resolves is refused; the LB re-issues ResolveRead
    if resolved != Some(&p.generation) {
        return Err(invalid("plan generation no longer resolves"));
    }
    Ok(())
}
