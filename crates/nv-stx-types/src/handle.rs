//! Upload, part, manifest, record and handle types (SEAM-02 §3.5). So far: `ByteRange`.

use crate::canon::{Cbe, Reader, Writer};
use crate::error::DomainError;

/// A half-open byte range `[start, end_exclusive)` of an object's logical bytes, `start <= end_exclusive`
/// (SEAM-02 §3.5). Built only through the checked constructors; the S3 inclusive `bytes=a-b` form is converted by
/// SEAM-07, never here. DM-CBE: `start` u64 then `end_exclusive` u64, 16 bytes, no struct header (§3.13, §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ByteRange {
    start: u64,
    end_exclusive: u64,
}

impl ByteRange {
    /// `[start, end_exclusive)`; `None` when `start > end_exclusive`. An empty range (`start == end_exclusive`) is
    /// valid.
    pub const fn new(start: u64, end_exclusive: u64) -> Option<Self> {
        if start > end_exclusive {
            None
        } else {
            Some(Self {
                start,
                end_exclusive,
            })
        }
    }

    /// `[start, start + len)`; `None` when the end overflows.
    // SEAM-02 INV-DM-21: lengths and offsets use checked arithmetic, never a wrap or a truncated range
    pub const fn from_start_len(start: u64, len: u64) -> Option<Self> {
        match start.checked_add(len) {
            Some(end_exclusive) => Some(Self {
                start,
                end_exclusive,
            }),
            None => None,
        }
    }

    /// The first byte offset.
    pub const fn start(&self) -> u64 {
        self.start
    }

    /// One past the last byte offset.
    pub const fn end_exclusive(&self) -> u64 {
        self.end_exclusive
    }

    /// The number of bytes (no overflow: `start <= end_exclusive` holds by construction).
    pub const fn len(&self) -> u64 {
        self.end_exclusive - self.start
    }

    /// Whether the range is empty.
    pub const fn is_empty(&self) -> bool {
        self.start == self.end_exclusive
    }

    /// Whether `self` lies inside `outer`: the check a narrowed context or grant must pass, since narrowing never
    /// widens (SEAM-02 §3.13 `narrowed`).
    pub const fn is_within(&self, outer: &ByteRange) -> bool {
        self.start >= outer.start && self.end_exclusive <= outer.end_exclusive
    }
}

/// An object's logical length in bytes (SEAM-02 §3.5): a `u64` newtype with checked arithmetic only, so a length
/// never wraps (MVP §8 L582).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LogicalLength(u64);

impl LogicalLength {
    /// A length of `n` bytes.
    pub const fn new(n: u64) -> Self {
        Self(n)
    }

    /// The length in bytes.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// `self + n`, or `None` on overflow; never wraps.
    pub const fn checked_add(self, n: u64) -> Option<Self> {
        match self.0.checked_add(n) {
            Some(v) => Some(Self(v)),
            None => None,
        }
    }

    /// The range `[0, len)`, the whole object.
    pub const fn whole(self) -> ByteRange {
        ByteRange {
            start: 0,
            end_exclusive: self.0,
        }
    }
}

impl Cbe for LogicalLength {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.0);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self(r.u64()?))
    }
}

impl Cbe for ByteRange {
    fn encode(&self, w: &mut Writer) {
        w.u64(self.start);
        w.u64(self.end_exclusive);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let start = r.u64()?;
        let end_exclusive = r.u64()?;
        // SEAM-02 INV-DM-21: a decoded range passes the constructor's rule; an inverted one is refused, never swapped
        Self::new(start, end_exclusive).ok_or(DomainError::MalformedEncoding)
    }
}
