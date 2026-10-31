//! Codec errors, one variant per SEAM-04 §6 code the record codec raises. Mapped onto SEAM-20 `ErrorCode` once
//! `nv-stx-errors` carries the registry.

use core::fmt;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FormatError {
    /// `PF_FORMAT_UNSUPPORTED`: unknown version, required feature bit, critical TLV, code, suite or chunking code; never
    /// stripped, defaulted or read as raw (INV-PF-04, INV-PF-26).
    Unsupported(&'static str),
    /// `PF_PROFILE_UNSUPPORTED`: confidential-layer content a baseline reader must reject (CONF §1.3 L74).
    ProfileUnsupported(&'static str),
    /// `PF_CHECKSUM_MISMATCH`: a prefix, block, payload or trailer CRC32C does not verify.
    ChecksumMismatch(&'static str),
    /// `PF_TORN_RECORD`: truncated, inconsistent or corrupt framing ("anything else is torn or corrupt", §3.8).
    Torn(&'static str),
    /// `PF_LENGTH_OVERFLOW`: a length above its §3.8 bound or checked arithmetic overflow (INV-PF-17).
    LengthOverflow(&'static str),
    /// `PF_OWNERSHIP_MISMATCH`: a segment header disagrees with its allocation or pool descriptor, or an allocation
    /// with its pool (INV-PF-09); an isolation alarm, never retried.
    OwnershipMismatch(&'static str),
    /// `PF_STALE_GENERATION`: a locator or scope generation older than the one on disk; re-resolve through SEAM-03.
    StaleGeneration(&'static str),
}

impl FormatError {
    pub fn code(&self) -> &'static str {
        match self {
            Self::Unsupported(_) => "PF_FORMAT_UNSUPPORTED",
            Self::ProfileUnsupported(_) => "PF_PROFILE_UNSUPPORTED",
            Self::ChecksumMismatch(_) => "PF_CHECKSUM_MISMATCH",
            Self::Torn(_) => "PF_TORN_RECORD",
            Self::LengthOverflow(_) => "PF_LENGTH_OVERFLOW",
            Self::OwnershipMismatch(_) => "PF_OWNERSHIP_MISMATCH",
            Self::StaleGeneration(_) => "PF_STALE_GENERATION",
        }
    }
}

impl fmt::Display for FormatError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (Self::Unsupported(w)
        | Self::ProfileUnsupported(w)
        | Self::ChecksumMismatch(w)
        | Self::Torn(w)
        | Self::LengthOverflow(w)
        | Self::OwnershipMismatch(w)
        | Self::StaleGeneration(w)) = self;
        write!(f, "{}: {w}", self.code())
    }
}

impl std::error::Error for FormatError {}
