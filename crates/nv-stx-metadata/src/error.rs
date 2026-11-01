//! Codec errors, one variant per SEAM-03 §6 error code the key/value codec can raise, converted into SEAM-20
//! `NvStxError` with the registered `MD_*` code (`schemas/errors/md.v1.toml`) at the public API.

use core::fmt;
use nv_stx_errors::{ErrorCode, NvStxError, md};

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
    /// `MD_SCOPE_VIOLATION`: a scan bound, transaction member or continuation outside the scope's family header
    /// (INV-MD-04, INV-MD-07). The reason never reaches a caller; concealed rendering is SEAM-20 §3.9's.
    ScopeViolation(&'static str),
    /// `MD_TOKEN_INVALID`: a continuation payload that does not decode or does not match the request (§3.10). The
    /// reason is never rendered: every token failure looks the same to the caller.
    TokenInvalid(&'static str),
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
            Self::ScopeViolation(_) => "MD_SCOPE_VIOLATION",
            Self::TokenInvalid(_) => "MD_TOKEN_INVALID",
        }
    }

    /// The registered SEAM-20 code (generated constant, never a literal).
    pub fn error_code(&self) -> ErrorCode {
        match self {
            Self::KeyMalformed(_) => md::MD_KEY_MALFORMED,
            Self::ValueMalformed(_) => md::MD_VALUE_MALFORMED,
            Self::OwnershipMismatch => md::MD_OWNERSHIP_MISMATCH,
            Self::UnknownRequiredCapability(_) => md::MD_UNKNOWN_REQUIRED_CAPABILITY,
            Self::BoundExceeded(_) => md::MD_BOUND_EXCEEDED,
            Self::ScopeViolation(_) => md::MD_SCOPE_VIOLATION,
            Self::TokenInvalid(_) => md::MD_TOKEN_INVALID,
        }
    }
}

// SEAM-20 INV-ERR-02: a codec error leaves the crate as an `NvStxError` with its registered code; the kind, retry
// class and effect come from the registry, and the variant's detail travels only as the never-rendered `source`
// (INV-ERR-05)
impl From<MdCodecError> for NvStxError {
    fn from(e: MdCodecError) -> Self {
        NvStxError::builder(e.error_code()).source(e).build()
    }
}

impl fmt::Display for MdCodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::KeyMalformed(w)
            | Self::ValueMalformed(w)
            | Self::BoundExceeded(w)
            | Self::ScopeViolation(w)
            | Self::TokenInvalid(w) => {
                write!(f, "{}: {w}", self.code())
            }
            Self::OwnershipMismatch => f.write_str(self.code()),
            Self::UnknownRequiredCapability(c) => write!(f, "{}: 0x{c:04x}", self.code()),
        }
    }
}

impl std::error::Error for MdCodecError {}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_errors::{Effect, ErrorKind, RetryClass};

    /// Every variant maps to the registered code whose name is the SEAM-03 §6 name the variant already carries, with
    /// the kind and default retry of the SEAM-20 §3.6 MD table (copied here as an independent source; MD_VALUE_MALFORMED
    /// from SEAM-03 §6).
    #[test]
    fn ct_err_02_every_md_codec_error_maps_to_its_registered_md_code() {
        let cases = [
            (MdCodecError::KeyMalformed("x"), ErrorKind::IntegrityFailure),
            (
                MdCodecError::ValueMalformed("x"),
                ErrorKind::IntegrityFailure,
            ),
            (MdCodecError::OwnershipMismatch, ErrorKind::IntegrityFailure),
            (
                MdCodecError::UnknownRequiredCapability(0x7777),
                ErrorKind::UnsupportedFeature,
            ),
            (MdCodecError::BoundExceeded("x"), ErrorKind::LimitExceeded),
            (
                MdCodecError::ScopeViolation("x"),
                ErrorKind::PermissionDenied,
            ),
            (MdCodecError::TokenInvalid("x"), ErrorKind::InvalidArgument),
        ];
        for (e, kind) in cases {
            let name = e.code();
            let n: NvStxError = e.into();
            assert_eq!(n.code().name(), Some(name));
            assert_eq!(
                (n.kind(), n.retry(), n.effect()),
                (kind, RetryClass::No, Effect::None),
                "{name}"
            );
            // the codec's detail (text or capability number) is never part of what is rendered
            let shown = n.to_string();
            assert!(
                !shown.contains(": x") && !shown.contains("7777"),
                "{name}: {shown}"
            );
        }
    }
}
