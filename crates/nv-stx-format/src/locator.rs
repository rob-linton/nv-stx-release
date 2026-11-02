//! Record locator (SEAM-04 §3.14): 80 bytes naming one physical copy of a record. SEAM-03 stores it in the record
//! directory under the record ID; only CP-014 interprets the physical part, and the kernel may read `pool_id` for
//! routing and compare locators for equality. Locators never leave trusted processes (INV-PF-24): this codec has no
//! I/O and no wire form of its own.

use crate::crc32c::crc32c;
use crate::error::FormatError;
use crate::record::{Cur, malformed, torn, zero};
use crate::segment::{FIRST_RECORD_OFFSET, SegmentHeaderV1, first_record_offset};

pub const LOCATOR_LEN: usize = 80;
pub const LOCATOR_V1: u8 = 1;
pub const LOCATOR_KIND_SEGMENT_COPY: u8 = 1;
/// Kind 2, stripe member, is M2 (§3.12) and rejected by this reader.
pub const LOCATOR_KIND_STRIPE_MEMBER: u8 = 2;

/// A kind-1 (segment copy) locator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RecordLocatorV1 {
    pub span_len: u32,
    pub offset: u64,
    pub segment_generation: u64,
    pub pool_id: [u8; 16],
    pub allocation_id: [u8; 16],
    pub segment_id: [u8; 16],
    /// The record prefix CRC expected at `offset`, for early mismatch detection.
    pub prefix_crc: u32,
}

fn validate(l: &RecordLocatorV1) -> Result<(), FormatError> {
    // on decode these run after the locator CRC, so a broken rule was written that way (SEAM-04 0.3 §3.14)
    if zero(&l.pool_id) || zero(&l.allocation_id) || zero(&l.segment_id) {
        return Err(malformed("locator identity field is zero"));
    }
    if l.span_len == 0 {
        return Err(malformed("locator span_len is zero"));
    }
    if l.offset < FIRST_RECORD_OFFSET {
        return Err(malformed("locator offset inside the segment header block"));
    }
    l.offset
        .checked_add(u64::from(l.span_len))
        .ok_or(FormatError::LengthOverflow("locator end"))?;
    Ok(())
}

// SEAM-04 INV-PF-27: field by field in little-endian, identical on every architecture
/// Encodes the 80-byte locator with its CRC over bytes 0..76.
pub fn encode_locator(l: &RecordLocatorV1) -> Result<[u8; LOCATOR_LEN], FormatError> {
    validate(l)?;
    let mut v = Vec::with_capacity(LOCATOR_LEN);
    v.push(LOCATOR_V1);
    v.push(LOCATOR_KIND_SEGMENT_COPY);
    v.extend_from_slice(&0u16.to_le_bytes()); // flags: none defined in v0.1
    v.extend_from_slice(&l.span_len.to_le_bytes());
    v.extend_from_slice(&l.offset.to_le_bytes());
    v.extend_from_slice(&l.segment_generation.to_le_bytes());
    v.extend_from_slice(&l.pool_id);
    v.extend_from_slice(&l.allocation_id);
    v.extend_from_slice(&l.segment_id);
    v.extend_from_slice(&l.prefix_crc.to_le_bytes());
    let crc = crc32c(&v);
    v.extend_from_slice(&crc.to_le_bytes());
    <[u8; LOCATOR_LEN]>::try_from(v).map_err(|_| torn("locator length"))
}

/// Decodes and checks an 80-byte locator.
pub fn decode_locator(buf: &[u8]) -> Result<RecordLocatorV1, FormatError> {
    if buf.len() != LOCATOR_LEN {
        return Err(torn("locator is not 80 bytes"));
    }
    let (body, crc) = buf.split_at(76);
    let crc = u32::from_le_bytes(<[u8; 4]>::try_from(crc).map_err(|_| torn("crc"))?);
    if crc32c(body) != crc {
        return Err(FormatError::ChecksumMismatch("locator crc32c"));
    }
    let mut c = Cur { b: body, at: 0 };
    let [version, kind] = c.arr::<2>()?;
    // SEAM-04 INV-PF-04: an unknown locator version is rejected, never read as v1
    if version != LOCATOR_V1 {
        return Err(FormatError::Unsupported("unknown locator_version"));
    }
    match kind {
        LOCATOR_KIND_SEGMENT_COPY => {}
        LOCATOR_KIND_STRIPE_MEMBER => {
            return Err(FormatError::Unsupported(
                "stripe-member locators (M2) are not supported by this reader",
            ));
        }
        // SEAM-04 INV-PF-03: kind 0 and unregistered kinds are rejected
        _ => return Err(FormatError::Unsupported("unknown locator_kind")),
    }
    // SEAM-04 INV-PF-04: no flag is defined in v1, so a set bit is a required bit of a newer writer (CRC verified above)
    if c.u16()? != 0 {
        return Err(FormatError::Unsupported("locator flags set"));
    }
    let l = RecordLocatorV1 {
        span_len: c.u32()?,
        offset: c.u64()?,
        segment_generation: c.u64()?,
        pool_id: c.arr::<16>()?,
        allocation_id: c.arr::<16>()?,
        segment_id: c.arr::<16>()?,
        prefix_crc: c.u32()?,
    };
    validate(&l)?;
    Ok(l)
}

impl RecordLocatorV1 {
    /// SEAM-04 INV-PF-09: the segment opened for this locator is the one it names. A locator generation older than
    /// the segment on disk is `PF_STALE_GENERATION` (re-resolve through SEAM-03); any other disagreement is
    /// `PF_OWNERSHIP_MISMATCH`.
    pub fn check_segment(&self, h: &SegmentHeaderV1) -> Result<(), FormatError> {
        if self.pool_id != h.pool_id
            || self.allocation_id != h.allocation_id
            || self.segment_id != h.segment_id
        {
            return Err(FormatError::OwnershipMismatch(
                "locator names another pool, allocation or segment",
            ));
        }
        if self.segment_generation < h.segment_generation {
            return Err(FormatError::StaleGeneration(
                "locator segment_generation older than on disk",
            ));
        }
        if self.segment_generation > h.segment_generation {
            return Err(FormatError::OwnershipMismatch(
                "locator segment_generation newer than on disk",
            ));
        }
        let align = u64::from(h.record_alignment);
        if self.offset.checked_rem(align) != Some(0)
            || u64::from(self.span_len).checked_rem(align) != Some(0)
        {
            // a verified locator against a verified header: a disagreement is malformed, never a torn record
            return Err(malformed(
                "locator offset or span not aligned to the segment",
            ));
        }
        // §3.14 (0.9): implied by the alignment rule above for every power-of-two alignment, checked explicitly
        if self.offset < first_record_offset(h.record_alignment) {
            return Err(malformed(
                "locator offset below the segment's first record offset",
            ));
        }
        Ok(())
    }

    /// Early mismatch detection: the prefix found at `offset` must carry the CRC the locator recorded.
    pub fn check_prefix_crc(&self, found: u32) -> Result<(), FormatError> {
        if found != self.prefix_crc {
            return Err(FormatError::ChecksumMismatch(
                "record prefix CRC differs from the locator",
            ));
        }
        Ok(())
    }
}
