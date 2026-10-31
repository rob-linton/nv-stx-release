//! Bounds-checked big-endian reader and writer for the live-telemetry frames.
//!
//! Every read goes through [`Reader::take`], which checks the end offset before slicing, so a truncated or hostile
//! frame produces [`FrameError::Truncated`] and never a panic (SEAM-01 §3.11; the crate denies indexing,
//! unchecked arithmetic and truncating casts).

use core::fmt;

/// Why a live-telemetry frame was rejected.
///
/// Crate-local until `nv-stx-errors` carries the SEAM-20 registry; each variant then maps to a `TEL_*` code
/// (SEAM-18 §6). [`FrameError::reason`] is the stable name shared with the reference implementation
/// (`tools/fixture-ref/telemetry/nvt_ref.py`) and the golden fixtures.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum FrameError {
    /// The frame ends before a field it declares.
    Truncated,
    /// The first four bytes are not the expected magic.
    BadMagic,
    /// The version byte is not one this decoder implements; the caller discards and counts the frame
    /// (SEAM-18 §3.22).
    UnknownVersion {
        /// The version byte found.
        found: u8,
    },
    /// `header_len` differs from the value the layout fixes for this frame and version.
    BadHeaderLen {
        /// The `header_len` found.
        found: u16,
    },
    /// A reserved field or reserved flag bit is not zero.
    ReservedNonZero,
    /// An enumerated field carries a code outside its table.
    UnknownCode {
        /// The field name, as in `telemetry-frames.v1.layout.md`.
        field: &'static str,
        /// The value found.
        value: u64,
    },
    /// Bytes follow the last declared element.
    TrailingBytes,
    /// The encoded frame would exceed a size or count limit.
    TooLarge {
        /// What overflowed.
        what: &'static str,
    },
}

impl FrameError {
    /// Stable reason name, identical to the reference implementation's rejection names.
    #[must_use]
    pub fn reason(&self) -> &'static str {
        match self {
            Self::Truncated => "Truncated",
            Self::BadMagic => "BadMagic",
            Self::UnknownVersion { .. } => "UnknownVersion",
            Self::BadHeaderLen { .. } => "BadHeaderLen",
            Self::ReservedNonZero => "ReservedNonZero",
            Self::UnknownCode { .. } => "UnknownCode",
            Self::TrailingBytes => "TrailingBytes",
            Self::TooLarge { .. } => "TooLarge",
        }
    }
}

impl fmt::Display for FrameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UnknownVersion { found } => write!(f, "unknown frame version {found}"),
            Self::BadHeaderLen { found } => write!(f, "unexpected header_len {found}"),
            Self::UnknownCode { field, value } => write!(f, "unknown code {value} in {field}"),
            Self::TooLarge { what } => write!(f, "{what} exceeds its limit"),
            other => f.write_str(other.reason()),
        }
    }
}

impl std::error::Error for FrameError {}

/// Cursor over an untrusted byte slice.
pub(crate) struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub(crate) fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8], FrameError> {
        let end = self.pos.checked_add(n).ok_or(FrameError::Truncated)?;
        let s = self.buf.get(self.pos..end).ok_or(FrameError::Truncated)?;
        self.pos = end;
        Ok(s)
    }

    fn array<const N: usize>(&mut self) -> Result<[u8; N], FrameError> {
        <[u8; N]>::try_from(self.take(N)?).map_err(|_| FrameError::Truncated)
    }

    pub(crate) fn u8(&mut self) -> Result<u8, FrameError> {
        Ok(u8::from_be_bytes(self.array::<1>()?))
    }

    pub(crate) fn u16(&mut self) -> Result<u16, FrameError> {
        Ok(u16::from_be_bytes(self.array::<2>()?))
    }

    pub(crate) fn u32(&mut self) -> Result<u32, FrameError> {
        Ok(u32::from_be_bytes(self.array::<4>()?))
    }

    pub(crate) fn u64(&mut self) -> Result<u64, FrameError> {
        Ok(u64::from_be_bytes(self.array::<8>()?))
    }

    pub(crate) fn i64(&mut self) -> Result<i64, FrameError> {
        Ok(i64::from_be_bytes(self.array::<8>()?))
    }

    pub(crate) fn id16(&mut self) -> Result<[u8; 16], FrameError> {
        self.array::<16>()
    }

    /// Consumes `n` reserved bytes, which must all be zero.
    pub(crate) fn reserved(&mut self, n: usize) -> Result<(), FrameError> {
        if self.take(n)?.iter().any(|b| *b != 0) {
            return Err(FrameError::ReservedNonZero);
        }
        Ok(())
    }

    pub(crate) fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Fails unless `count` elements of at least `min_size` bytes each can still fit, so a hostile count can
    /// never drive an allocation larger than the input.
    pub(crate) fn ensure_room(&self, count: usize, min_size: usize) -> Result<(), FrameError> {
        let need = count.checked_mul(min_size).ok_or(FrameError::Truncated)?;
        if need > self.remaining() {
            return Err(FrameError::Truncated);
        }
        Ok(())
    }

    pub(crate) fn finish(self) -> Result<(), FrameError> {
        if self.remaining() != 0 {
            return Err(FrameError::TrailingBytes);
        }
        Ok(())
    }
}

/// Big-endian frame builder.
#[derive(Default)]
pub(crate) struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    pub(crate) fn with_capacity(n: usize) -> Self {
        Self {
            buf: Vec::with_capacity(n),
        }
    }

    pub(crate) fn bytes(&mut self, b: &[u8]) {
        self.buf.extend_from_slice(b);
    }

    pub(crate) fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub(crate) fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    pub(crate) fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    pub(crate) fn u64(&mut self, v: u64) {
        self.bytes(&v.to_be_bytes());
    }

    pub(crate) fn i64(&mut self, v: i64) {
        self.bytes(&v.to_be_bytes());
    }

    pub(crate) fn zeros(&mut self, n: usize) {
        self.buf.resize(self.buf.len().saturating_add(n), 0);
    }

    pub(crate) fn len(&self) -> usize {
        self.buf.len()
    }

    pub(crate) fn into_vec(self) -> Vec<u8> {
        self.buf
    }
}

/// Converts an element count to the `u16` a frame header carries.
pub(crate) fn count_u16(n: usize, what: &'static str) -> Result<u16, FrameError> {
    u16::try_from(n).map_err(|_| FrameError::TooLarge { what })
}
