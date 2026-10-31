//! `DomainError`, the error type of `nv-stx-types` (SEAM-02 §6).
//!
//! Variants arrive with the types that raise them; the enum is `#[non_exhaustive]` so adding one is compatible.
//! SEAM-20 §3.6 fixes each variant's registered code, kind and retry class. `From<DomainError> for NvStxError`
//! lands with the DM fragment `schemas/errors/dm.v1.toml` (SEAM-20 OD-ERR-01 (a)).

use core::fmt;

/// A domain value failed validation (SEAM-02 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    /// A text form is not the one canonical spelling (SEAM-02 §3.16); SEAM-20 §3.6 `DM_NON_CANONICAL_TEXT`.
    NonCanonicalText,
    /// An enum or representation code is 0 or not registered (SEAM-02 §6); SEAM-20 §3.6
    /// `DM_REPRESENTATION_UNKNOWN`, kind `integrity_failure`. Raised by `ClaimClass` for an unknown DM-CBE variant
    /// code; an RPC decode path maps it to its own code.
    UnknownRepresentation {
        /// The rejected code.
        code: u16,
    },
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonCanonicalText => f.write_str("the text is not in its canonical form"),
            Self::UnknownRepresentation { code } => {
                write!(f, "unknown representation code {code:#06x}")
            }
        }
    }
}

impl std::error::Error for DomainError {}
