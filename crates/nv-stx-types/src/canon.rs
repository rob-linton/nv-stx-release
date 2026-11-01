//! DM-CBE/1, the canonical binary encoding of DM values (SEAM-02 §3.16), and the struct-code rules (§3.16a).
//!
//! Every DM value has exactly one byte string: big-endian integers, `bool` as `0x00`/`0x01`, name types with a
//! 1-byte length, long byte strings with a 2-byte length, `Option` as a `0x00`/`0x01` tag, sets and maps as a
//! 4-byte count followed by entries sorted by their own encoding with no duplicates, and structs behind a 2-byte
//! struct code plus a 2-byte schema version. It is MAC, AAD and digest input; it is neither the TiKV key encoding
//! (SEAM-03) nor RPC framing (SEAM-08). A decoder rejects every non-canonical input with
//! `DomainError::MalformedEncoding` (an unknown struct code with `UnsupportedSchema`) and never allocates from an
//! untrusted count.

use crate::error::DomainError;

/// Longest name type (SEAM-02 §3.16 "Name types (≤ 63 bytes)").
pub const NAME_MAX: usize = 63;

/// A value with a DM-CBE/1 encoding.
pub trait Cbe: Sized {
    /// Appends the canonical encoding.
    fn encode(&self, w: &mut Writer);
    /// Reads one value; the reader is left after it.
    ///
    /// # Errors
    /// `MalformedEncoding` (or the value's own validation error) for non-canonical input.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError>;

    /// The canonical encoding as a new buffer.
    fn to_cbe_vec(&self) -> Vec<u8> {
        let mut w = Writer::new();
        self.encode(&mut w);
        w.into_bytes()
    }

    /// Decodes exactly one value from `bytes`; trailing bytes are `MalformedEncoding`.
    ///
    /// # Errors
    /// As [`Cbe::decode`], plus `MalformedEncoding` for trailing bytes.
    fn from_cbe_slice(bytes: &[u8]) -> Result<Self, DomainError> {
        let mut r = Reader::new(bytes);
        let v = Self::decode(&mut r)?;
        r.finish()?;
        Ok(v)
    }
}

/// A DM-CBE struct code (SEAM-02 §3.16a): the owning seam's number written as hex digits in the high byte
/// (`0x02xx` SEAM-02, `0x15xx` SEAM-15, `0x22xx` SEAM-22), an append-only non-zero low byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StructCode(u16);

impl StructCode {
    /// Validates a struct code. `0x0000`, a `0x00` low byte, and a high byte that does not spell a catalogued
    /// seam number (`0x01`-`0x09`, `0x10`-`0x19`, `0x20`-`0x26`) are `UnsupportedSchema`.
    ///
    /// # Errors
    /// `UnsupportedSchema` as above.
    // SEAM-02 INV-DM-40: every DM-CBE struct code is non-zero and inside its owning seam's block.
    pub const fn new(code: u16) -> Result<Self, DomainError> {
        let [high, low] = code.to_be_bytes();
        let (tens, units) = (high >> 4, high & 0x0f);
        let seam = tens * 10 + units;
        if low == 0 || tens > 9 || units > 9 || seam == 0 || seam > 26 {
            return Err(DomainError::UnsupportedSchema);
        }
        Ok(Self(code))
    }

    /// The code value.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// The owning seam's number (2 for `0x02xx`, 15 for `0x15xx`).
    pub const fn seam(self) -> u8 {
        let high = (self.0 >> 8) as u8;
        (high >> 4) * 10 + (high & 0x0f)
    }
}

/// Builds a DM-CBE byte string.
#[derive(Debug, Default)]
pub struct Writer {
    buf: Vec<u8>,
}

impl Writer {
    /// An empty writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// The finished bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }

    /// Raw bytes with no length (fixed-width values such as IDs and digests).
    pub fn raw(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    /// `u8`.
    pub fn u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    /// `u16`, big-endian.
    pub fn u16(&mut self, v: u16) {
        self.raw(&v.to_be_bytes());
    }

    /// `u32`, big-endian.
    pub fn u32(&mut self, v: u32) {
        self.raw(&v.to_be_bytes());
    }

    /// `u64`, big-endian.
    pub fn u64(&mut self, v: u64) {
        self.raw(&v.to_be_bytes());
    }

    /// `i64`, big-endian two's complement.
    pub fn i64(&mut self, v: i64) {
        self.raw(&v.to_be_bytes());
    }

    /// `bool` as `0x00` or `0x01`.
    pub fn bool(&mut self, v: bool) {
        self.u8(u8::from(v));
    }

    /// A name type: 1-byte length then the bytes.
    ///
    /// # Errors
    /// `MalformedEncoding` if `bytes` is longer than [`NAME_MAX`]; nothing is written.
    pub fn name8(&mut self, bytes: &[u8]) -> Result<(), DomainError> {
        let len = u8::try_from(bytes.len())
            .ok()
            .filter(|l| usize::from(*l) <= NAME_MAX)
            .ok_or(DomainError::MalformedEncoding)?;
        self.u8(len);
        self.raw(bytes);
        Ok(())
    }

    /// A long byte string: 2-byte big-endian length then the bytes.
    ///
    /// # Errors
    /// `MalformedEncoding` if `bytes` is longer than `u16::MAX`; nothing is written.
    pub fn bytes16(&mut self, bytes: &[u8]) -> Result<(), DomainError> {
        let len = u16::try_from(bytes.len()).map_err(|_| DomainError::MalformedEncoding)?;
        self.u16(len);
        self.raw(bytes);
        Ok(())
    }

    /// A struct header: the struct code then the schema version.
    pub fn struct_header(&mut self, code: StructCode, version: u16) {
        self.u16(code.get());
        self.u16(version);
    }

    /// `Option<T>`: `0x00`, or `0x01` then the value.
    pub fn option<T: Cbe>(&mut self, v: Option<&T>) {
        match v {
            None => self.u8(0),
            Some(v) => {
                self.u8(1);
                v.encode(self);
            }
        }
    }

    /// A set: a 4-byte count, then the entries sorted by their own encoding.
    ///
    /// # Errors
    /// `MalformedEncoding` for a duplicate entry or more than `u32::MAX` entries; nothing is written.
    pub fn set<'a, T: Cbe + 'a>(
        &mut self,
        items: impl IntoIterator<Item = &'a T>,
    ) -> Result<(), DomainError> {
        let mut encoded: Vec<Vec<u8>> = items.into_iter().map(Cbe::to_cbe_vec).collect();
        encoded.sort_unstable();
        if encoded.windows(2).any(|w| w.first() == w.get(1)) {
            return Err(DomainError::MalformedEncoding);
        }
        let count = u32::try_from(encoded.len()).map_err(|_| DomainError::MalformedEncoding)?;
        self.u32(count);
        for e in &encoded {
            self.raw(e);
        }
        Ok(())
    }
}

/// Reads a DM-CBE byte string; every method rejects non-canonical input.
#[derive(Debug)]
pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    /// A reader over `buf`.
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    /// Bytes not yet read.
    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    /// Succeeds only when every byte was read (no trailing bytes).
    ///
    /// # Errors
    /// `MalformedEncoding` if bytes remain.
    pub fn finish(&self) -> Result<(), DomainError> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(DomainError::MalformedEncoding)
        }
    }

    /// The next `n` bytes.
    ///
    /// # Errors
    /// `MalformedEncoding` if fewer than `n` remain.
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], DomainError> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or(DomainError::MalformedEncoding)?;
        let s = self
            .buf
            .get(self.pos..end)
            .ok_or(DomainError::MalformedEncoding)?;
        self.pos = end;
        Ok(s)
    }

    /// The next `N` bytes as an array.
    ///
    /// # Errors
    /// `MalformedEncoding` if fewer than `N` remain.
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], DomainError> {
        let mut out = [0u8; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// `u8`.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn u8(&mut self) -> Result<u8, DomainError> {
        Ok(u8::from_be_bytes(self.array()?))
    }

    /// `u16`, big-endian.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn u16(&mut self) -> Result<u16, DomainError> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// `u32`, big-endian.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn u32(&mut self) -> Result<u32, DomainError> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// `u64`, big-endian.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn u64(&mut self) -> Result<u64, DomainError> {
        Ok(u64::from_be_bytes(self.array()?))
    }

    /// `i64`, big-endian two's complement.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn i64(&mut self) -> Result<i64, DomainError> {
        Ok(i64::from_be_bytes(self.array()?))
    }

    /// `bool`; any byte other than `0x00`/`0x01` is rejected.
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated or out of range.
    pub fn bool(&mut self) -> Result<bool, DomainError> {
        match self.u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(DomainError::MalformedEncoding),
        }
    }

    /// A name type (1-byte length, at most [`NAME_MAX`]).
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated or the length exceeds [`NAME_MAX`].
    pub fn name8(&mut self) -> Result<&'a [u8], DomainError> {
        let len = usize::from(self.u8()?);
        if len > NAME_MAX {
            return Err(DomainError::MalformedEncoding);
        }
        self.take(len)
    }

    /// A long byte string (2-byte length).
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated.
    pub fn bytes16(&mut self) -> Result<&'a [u8], DomainError> {
        let len = usize::from(self.u16()?);
        self.take(len)
    }

    /// A struct header whose code must equal `expected`; returns the schema version. The caller rejects an
    /// unknown schema version with `UnsupportedSchema` (SEAM-02 §5).
    ///
    /// # Errors
    /// `MalformedEncoding` if truncated; `UnsupportedSchema` for an invalid or different struct code.
    pub fn struct_header(&mut self, expected: StructCode) -> Result<u16, DomainError> {
        let code = StructCode::new(self.u16()?)?;
        if code != expected {
            return Err(DomainError::UnsupportedSchema);
        }
        self.u16()
    }

    /// `Option<T>`; a tag other than `0x00`/`0x01` is rejected.
    ///
    /// # Errors
    /// `MalformedEncoding` for a bad tag, or the value's own error.
    pub fn option<T: Cbe>(&mut self) -> Result<Option<T>, DomainError> {
        match self.u8()? {
            0 => Ok(None),
            1 => Ok(Some(T::decode(self)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }

    /// A set: the entries must be in strictly increasing order of their encodings (sorted, no duplicates). The
    /// count is checked against the remaining bytes (each entry is at least one byte) before anything is allocated.
    ///
    /// # Errors
    /// `MalformedEncoding` for an implausible count, an unsorted or duplicate entry, or the value's own error.
    pub fn set<T: Cbe>(&mut self) -> Result<Vec<T>, DomainError> {
        let count = usize::try_from(self.u32()?).map_err(|_| DomainError::MalformedEncoding)?;
        if count > self.remaining() {
            return Err(DomainError::MalformedEncoding);
        }
        let mut out = Vec::with_capacity(count);
        let mut prev: Option<&'a [u8]> = None;
        for _ in 0..count {
            let start = self.pos;
            out.push(T::decode(self)?);
            let this = self
                .buf
                .get(start..self.pos)
                .ok_or(DomainError::MalformedEncoding)?;
            if prev.is_some_and(|p| p >= this) {
                return Err(DomainError::MalformedEncoding);
            }
            prev = Some(this);
        }
        Ok(out)
    }
}

impl Cbe for bool {
    fn encode(&self, w: &mut Writer) {
        w.bool(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        r.bool()
    }
}

impl Cbe for u16 {
    fn encode(&self, w: &mut Writer) {
        w.u16(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        r.u16()
    }
}

impl Cbe for u32 {
    fn encode(&self, w: &mut Writer) {
        w.u32(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        r.u32()
    }
}

impl Cbe for u64 {
    fn encode(&self, w: &mut Writer) {
        w.u64(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        r.u64()
    }
}

impl Cbe for i64 {
    fn encode(&self, w: &mut Writer) {
        w.i64(*self);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        r.i64()
    }
}

impl Cbe for crate::ArtifactDigest {
    fn encode(&self, w: &mut Writer) {
        w.raw(&self.to_cbe());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self::from_cbe(r.array()?))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_dm_26_struct_code_rules() {
        for ok in [
            0x0201u16, 0x02FF, 0x1501, 0x1401, 0x2201, 0x2260, 0x2601, 0x0101, 0x0901,
        ] {
            assert!(StructCode::new(ok).is_ok(), "{ok:#06x} must be accepted");
        }
        for bad in [
            0x0000u16, 0x0200, 0x0A01, 0x0F01, 0x1A01, 0x1F01, 0x2701, 0x3001, 0xFF01, 0x0001,
        ] {
            assert_eq!(
                StructCode::new(bad),
                Err(DomainError::UnsupportedSchema),
                "{bad:#06x} must be rejected"
            );
        }
        assert_eq!(StructCode::new(0x2214).map(StructCode::seam), Ok(22));
        assert_eq!(StructCode::new(0x0205).map(StructCode::seam), Ok(2));
    }

    #[test]
    fn struct_header_must_match_and_be_valid() {
        let code = StructCode::new(0x1501).unwrap();
        let mut w = Writer::new();
        w.struct_header(code, 1);
        let b = w.into_bytes();
        assert_eq!(b, [0x15, 0x01, 0x00, 0x01]);
        assert_eq!(Reader::new(&b).struct_header(code), Ok(1));
        let other = StructCode::new(0x1502).unwrap();
        assert_eq!(
            Reader::new(&b).struct_header(other),
            Err(DomainError::UnsupportedSchema)
        );
        assert_eq!(
            Reader::new(&[0x00, 0x00, 0x00, 0x01]).struct_header(code),
            Err(DomainError::UnsupportedSchema)
        );
        assert_eq!(
            Reader::new(&[0x15]).struct_header(code),
            Err(DomainError::MalformedEncoding)
        );
    }

    #[test]
    fn primitives_reject_non_canonical_input() {
        assert_eq!(
            bool::from_cbe_slice(&[2]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(bool::from_cbe_slice(&[1]), Ok(true));
        assert_eq!(bool::from_cbe_slice(&[0]), Ok(false));
        assert_eq!(
            u16::from_cbe_slice(&[1]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(
            u16::from_cbe_slice(&[1, 2, 3]),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(u16::from_cbe_slice(&[1, 2]), Ok(0x0102));
        assert_eq!(i64::from_cbe_slice(&(-2i64).to_be_bytes()), Ok(-2));
        let mut r = Reader::new(&[2, 0x41]);
        assert_eq!(r.option::<bool>(), Err(DomainError::MalformedEncoding));
        let mut r = Reader::new(&[64]);
        assert_eq!(r.name8(), Err(DomainError::MalformedEncoding));
        assert_eq!(
            Writer::new().name8(&[b'a'; 64]),
            Err(DomainError::MalformedEncoding)
        );
        let mut w = Writer::new();
        w.name8(b"abc").unwrap();
        assert_eq!(w.into_bytes(), [3, b'a', b'b', b'c']);
    }

    #[test]
    fn sets_are_sorted_unique_and_bounded() {
        let mut w = Writer::new();
        w.set([&3u16, &1, &2]).unwrap();
        let b = w.into_bytes();
        assert_eq!(b, [0, 0, 0, 3, 0, 1, 0, 2, 0, 3]);
        assert_eq!(Reader::new(&b).set::<u16>(), Ok(vec![1, 2, 3]));
        // duplicate on encode
        assert_eq!(
            Writer::new().set([&1u16, &1]),
            Err(DomainError::MalformedEncoding)
        );
        // unsorted and duplicate on decode
        assert_eq!(
            Reader::new(&[0, 0, 0, 2, 0, 2, 0, 1]).set::<u16>(),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(
            Reader::new(&[0, 0, 0, 2, 0, 1, 0, 1]).set::<u16>(),
            Err(DomainError::MalformedEncoding)
        );
        // a count the input cannot hold is refused before allocation
        assert_eq!(
            Reader::new(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 1]).set::<u16>(),
            Err(DomainError::MalformedEncoding)
        );
        assert_eq!(Reader::new(&[0, 0, 0, 0]).set::<u16>(), Ok(vec![]));
    }

    /// The committed struct-code registry follows the §3.16a rules: every code and range bound is a valid code,
    /// ranges stay inside one seam's block, and no two entries overlap (CT-DM-26, unit half).
    #[test]
    fn ct_dm_26_struct_code_registry_is_consistent() {
        let v: serde_json::Value = serde_json::from_str(include_str!(
            "../../../schemas/records/dm/struct-codes.v1.json"
        ))
        .unwrap();
        assert_eq!(v["x-nv-stx-seam"], "SEAM-02");
        let entries = v["codes"].as_array().unwrap();
        assert!(entries.len() >= 4);
        let hex = |s: &serde_json::Value| {
            u16::from_str_radix(s.as_str().unwrap().trim_start_matches("0x"), 16).unwrap()
        };
        let mut spans: Vec<(u16, u16)> = vec![];
        for e in entries {
            let (from, to) = (hex(&e["from"]), hex(&e["to"]));
            let (a, b) = (StructCode::new(from).unwrap(), StructCode::new(to).unwrap());
            assert!(from <= to, "{e}");
            assert_eq!(a.seam(), b.seam(), "{e}: a range stays in one seam's block");
            assert_eq!(
                u64::from(a.seam()),
                e["owner_seam"].as_u64().unwrap(),
                "{e}: owner"
            );
            spans.push((from, to));
        }
        spans.sort_unstable();
        assert!(
            spans.windows(2).all(|w| w[0].1 < w[1].0),
            "no overlap: {spans:?}"
        );
    }
}
