//! Codec errors, one variant per SEAM-04 §6 code the codecs raise, converted into SEAM-20 `NvStxError` with the
//! registered `PF_*` code (`schemas/errors/pf.v1.toml`) at the public API.

use core::fmt;
use nv_stx_errors::{ErrorCode, NvStxError, pf};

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
    /// The SEAM-04 §6 code name.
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

    /// The registered SEAM-20 code (generated constant, never a literal).
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::Unsupported(_) => pf::PF_FORMAT_UNSUPPORTED,
            Self::ProfileUnsupported(_) => pf::PF_PROFILE_UNSUPPORTED,
            Self::ChecksumMismatch(_) => pf::PF_CHECKSUM_MISMATCH,
            Self::Torn(_) => pf::PF_TORN_RECORD,
            Self::LengthOverflow(_) => pf::PF_LENGTH_OVERFLOW,
            Self::OwnershipMismatch(_) => pf::PF_OWNERSHIP_MISMATCH,
            Self::StaleGeneration(_) => pf::PF_STALE_GENERATION,
        }
    }
}

// SEAM-20 INV-ERR-02: a codec error leaves the crate as an `NvStxError` with its registered code; the kind, retry
// class and effect come from the registry, and the variant's static text travels only as the never-rendered
// `source` (INV-ERR-05)
impl From<FormatError> for NvStxError {
    fn from(e: FormatError) -> Self {
        NvStxError::builder(e.error_code()).source(e).build()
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use nv_stx_errors::{Effect, ErrorKind, RetryClass};

    /// Every variant maps to the registered code whose name is the SEAM-04 §6 name the variant already carries, with
    /// the SEAM-20 §3.6 kind and default retry (an independent source: the §3.6 PF table, copied here).
    #[test]
    fn ct_err_02_every_format_error_maps_to_its_registered_pf_code() {
        let cases = [
            (
                FormatError::Unsupported("x"),
                ErrorKind::UnsupportedFeature,
                RetryClass::No,
            ),
            (
                FormatError::ProfileUnsupported("x"),
                ErrorKind::UnsupportedFeature,
                RetryClass::No,
            ),
            (
                FormatError::ChecksumMismatch("x"),
                ErrorKind::IntegrityFailure,
                RetryClass::Reselect,
            ),
            (
                FormatError::Torn("x"),
                ErrorKind::IntegrityFailure,
                RetryClass::Reselect,
            ),
            (
                FormatError::LengthOverflow("x"),
                ErrorKind::LimitExceeded,
                RetryClass::No,
            ),
            (
                FormatError::OwnershipMismatch("x"),
                ErrorKind::IntegrityFailure,
                RetryClass::No,
            ),
            (
                FormatError::StaleGeneration("x"),
                ErrorKind::StaleGeneration,
                RetryClass::Refresh,
            ),
        ];
        for (e, kind, retry) in cases {
            let name = e.code();
            let n: NvStxError = e.into();
            assert_eq!(n.code().name(), Some(name));
            assert_eq!(
                (n.kind(), n.retry(), n.effect()),
                (kind, retry, Effect::None),
                "{name}"
            );
            // the codec's detail text is never part of what is rendered
            assert!(!n.to_string().contains(": x"), "{name}: {n}");
        }
    }
}
