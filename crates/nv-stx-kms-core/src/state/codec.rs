//! Value codec of the state store (SEAM-22 §3.12 "Values"): every value is a DM-CBE/1 struct (SEAM-02 §3.16: struct
//! code, schema version, fields) and decodes only to a value its constructors accept, so a member that reopens the
//! store rebuilds exactly the records it wrote. Pure byte code: no I/O, no clock.
//!
//! [`Record`] ties a record type to its family, struct code and schema version; the store seals the bytes with
//! `kms-store-gcm-v1` under the SEK and binds them to that family, key, struct code and schema version (SEAM-22
//! §3.6 `StoreValueContext`).

use std::fmt;

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;

use crate::lease_cbe::LeaseCbeError;
use crate::state::families::Family;

/// The schema version of every record this module writes, unless the record names a later one.
pub const SCHEMA_V1: u16 = 1;

/// Schema version 2: `KeyVersionRecord` with `decrypt_only_since_ms` (S4.3 C1).
pub const SCHEMA_V2: u16 = 2;

/// Why bytes were refused, or a value could not be encoded. The class order is the decoder's refusal order: struct
/// code, schema version, malformed DM-CBE, unknown variant, then each field's own rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// A struct code other than the family's.
    StructCode(u16),
    /// A schema version other than 1.
    SchemaVersion(u16),
    /// Malformed DM-CBE: truncation, trailing bytes, a bad `bool`/`Option` tag, an unsorted or duplicate set, a count
    /// beyond its bound or the input.
    Malformed,
    /// An unknown variant code of a SEAM-22 enum.
    UnknownVariant {
        /// The enum.
        kind: &'static str,
        /// The code read.
        code: u16,
    },
    /// The named field's value is refused by its own rules.
    Invalid(&'static str),
}

impl fmt::Display for RecordError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RecordError::StructCode(c) => write!(f, "StructCode(0x{c:04x})"),
            RecordError::SchemaVersion(v) => write!(f, "SchemaVersion({v})"),
            RecordError::Malformed => f.write_str("Malformed"),
            RecordError::UnknownVariant { kind, code } => {
                write!(f, "UnknownVariant({kind},0x{code:04x})")
            }
            RecordError::Invalid(field) => write!(f, "Invalid({field})"),
        }
    }
}

impl std::error::Error for RecordError {}

impl From<LeaseCbeError> for RecordError {
    fn from(e: LeaseCbeError) -> Self {
        match e {
            LeaseCbeError::StructCode(c) => RecordError::StructCode(c),
            LeaseCbeError::SchemaVersion(v) => RecordError::SchemaVersion(v),
            LeaseCbeError::Malformed | LeaseCbeError::ItemCount(_) => RecordError::Malformed,
            LeaseCbeError::UnknownVariant { kind, code } => {
                RecordError::UnknownVariant { kind, code }
            }
            LeaseCbeError::Invalid(field) => RecordError::Invalid(field),
        }
    }
}

/// A state-store value: one family, one struct code, one schema version (SEAM-22 §3.12 table).
pub trait Record: Sized {
    /// The family whose values this type is.
    const FAMILY: Family;
    /// Its DM-CBE struct code (`0x22xx`).
    const STRUCT_CODE: u16;
    /// Its schema version: the one it writes.
    const SCHEMA_VERSION: u16 = SCHEMA_V1;
    /// The schema versions it reads (each sealed under its own `StoreValueContext`): the written one, plus earlier
    /// ones a later schema still decodes.
    const READ_SCHEMA_VERSIONS: &'static [u16] = &[Self::SCHEMA_VERSION];

    /// The canonical bytes.
    ///
    /// # Errors
    /// A value outside a bound its Rust type does not carry (a length, a count) is refused, so every encoding decodes.
    fn to_record_bytes(&self) -> Result<Vec<u8>, RecordError>;

    /// Decodes exactly one value.
    ///
    /// # Errors
    /// The first refusal in [`RecordError`] order.
    fn from_record_bytes(bytes: &[u8]) -> Result<Self, RecordError>;
}

/// A primitive read: any failure is malformed DM-CBE.
pub(crate) fn prim<T>(v: Result<T, DomainError>) -> Result<T, RecordError> {
    v.map_err(|_| RecordError::Malformed)
}

/// A typed value decoded through its own `Cbe` rules: a failure names the field.
pub(crate) fn value<T: Cbe>(r: &mut Reader<'_>, field: &'static str) -> Result<T, RecordError> {
    T::decode(r).map_err(|_| RecordError::Invalid(field))
}

/// An encode-side bound failure names the field.
pub(crate) fn enc(v: Result<(), DomainError>, field: &'static str) -> Result<(), RecordError> {
    v.map_err(|_| RecordError::Invalid(field))
}

/// A writer that has the struct header of `R` already written.
pub(crate) fn writer_for<R: Record>() -> Writer {
    let mut w = Writer::new();
    w.u16(R::STRUCT_CODE);
    w.u16(R::SCHEMA_VERSION);
    w
}

// SEAM-22 INV-KMS-34: an unknown struct code or schema version is refused before any field is read.
// SEAM-22 INV-KMS-29: a value of an unknown struct or schema makes the member refuse to unseal (the store maps it).
/// A reader positioned after the checked struct header of `R`.
pub(crate) fn reader_for<R: Record>(bytes: &[u8]) -> Result<Reader<'_>, RecordError> {
    let mut r = Reader::new(bytes);
    let code = prim(r.u16())?;
    if code != R::STRUCT_CODE {
        return Err(RecordError::StructCode(code));
    }
    let version = prim(r.u16())?;
    if version != R::SCHEMA_VERSION {
        return Err(RecordError::SchemaVersion(version));
    }
    Ok(r)
}

/// A reader positioned after the checked struct header of `R`, for any of `R`'s [`Record::READ_SCHEMA_VERSIONS`],
/// with the version it found.
pub(crate) fn reader_for_versions<R: Record>(
    bytes: &[u8],
) -> Result<(Reader<'_>, u16), RecordError> {
    let mut r = Reader::new(bytes);
    let code = prim(r.u16())?;
    if code != R::STRUCT_CODE {
        return Err(RecordError::StructCode(code));
    }
    let version = prim(r.u16())?;
    if !R::READ_SCHEMA_VERSIONS.contains(&version) {
        return Err(RecordError::SchemaVersion(version));
    }
    Ok((r, version))
}

/// No trailing bytes.
pub(crate) fn finish(r: &Reader<'_>) -> Result<(), RecordError> {
    prim(r.finish())
}

/// A SEAM-22 enum carried as a u16 code (code 0 and unlisted codes refused).
pub(crate) trait Code: Sized + Copy {
    /// The enum's name, for [`RecordError::UnknownVariant`].
    const KIND: &'static str;
    /// Its wire code.
    fn code(self) -> u16;
    /// The variant of a code.
    fn from_code(code: u16) -> Option<Self>;

    fn write(self, w: &mut Writer) {
        w.u16(self.code());
    }

    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        let code = prim(r.u16())?;
        Self::from_code(code).ok_or(RecordError::UnknownVariant {
            kind: Self::KIND,
            code,
        })
    }
}

/// A sequence: u32 count (at most `max`, and never more than the remaining bytes), then the items in order.
pub(crate) fn read_seq<T>(
    r: &mut Reader<'_>,
    max: u32,
    min_item: usize,
    mut item: impl FnMut(&mut Reader<'_>) -> Result<T, RecordError>,
) -> Result<Vec<T>, RecordError> {
    let count = prim(r.u32())?;
    let n = usize::try_from(count).map_err(|_| RecordError::Malformed)?;
    if count > max || n.saturating_mul(min_item.max(1)) > r.remaining() {
        return Err(RecordError::Malformed);
    }
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        out.push(item(r)?);
    }
    Ok(out)
}

/// The count of a sequence about to be written, refused above `max`.
pub(crate) fn seq_len(len: usize, max: u32, field: &'static str) -> Result<u32, RecordError> {
    u32::try_from(len)
        .ok()
        .filter(|n| *n <= max)
        .ok_or(RecordError::Invalid(field))
}
