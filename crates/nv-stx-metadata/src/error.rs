//! Codec errors, one variant per SEAM-03 §6 error code the key/value codec can raise. Mapped onto the SEAM-20
//! `ErrorCode` registry once `nv-stx-errors` carries it; the code strings here are the registry names.

use core::fmt;

/// Why a key or value was rejected.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MdCodecError {
    /// `MD_KEY_MALFORMED`: bad header, bad escape, zero ID outside a zero-when-absent field, trailing bytes.
    KeyMalformed(&'static str),
    /// `MD_VALUE_MALFORMED`: bad magic/version/protection/flags/lengths/CRC, or header fields that contradict the key.
    ValueMalformed(&'static str),
    /// `MD_OWNERSHIP_MISMATCH`: `owner_tenant`/`owner_namespace` disagree with the key header (INV-MD-05).
    OwnershipMismatch,
    /// `MD_UNKNOWN_REQUIRED_CAPABILITY`: a required capability this broker does not know (INV-MD-39).
    UnknownRequiredCapability(u16),
    /// `MD_BOUND_EXCEEDED`: a key above 4,096 bytes, a value above 64 KiB, or a typed value above 512 bytes.
    BoundExceeded(&'static str),
}

impl MdCodecError {
    /// The SEAM-03 §6 error-code name.
    pub fn code(&self) -> &'static str {
        match self {
            Self::KeyMalformed(_) => "MD_KEY_MALFORMED",
            Self::ValueMalformed(_) => "MD_VALUE_MALFORMED",
            Self::OwnershipMismatch => "MD_OWNERSHIP_MISMATCH",
            Self::UnknownRequiredCapability(_) => "MD_UNKNOWN_REQUIRED_CAPABILITY",
            Self::BoundExceeded(_) => "MD_BOUND_EXCEEDED",
        }
    }
}

impl fmt::Display for MdCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMalformed(w) | Self::ValueMalformed(w) | Self::BoundExceeded(w) => {
                write!(f, "{}: {w}", self.code())
            }
            Self::OwnershipMismatch => f.write_str(self.code()),
            Self::UnknownRequiredCapability(c) => write!(f, "{}: 0x{c:04x}", self.code()),
        }
    }
}

impl std::error::Error for MdCodecError {}
