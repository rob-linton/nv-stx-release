//! `DomainError`, the error type of `nv-stx-types` (SEAM-02 §6).
//!
//! Variants arrive with the types that raise them; the enum is `#[non_exhaustive]` so adding one is compatible.
//! SEAM-20 §3.6 fixes each variant's registered code, kind and retry class. `From<DomainError> for NvStxError`
//! lands with the DM fragment `schemas/errors/dm.v1.toml` (SEAM-20 OD-ERR-01 (a)).

use core::fmt;

use crate::name::NameKind;

/// A domain value failed validation (SEAM-02 §6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DomainError {
    /// An ID is all-zero, or an ID source produced only zeros (SEAM-02 §3.2); SEAM-20 §3.6 `DM_INVALID_ID`.
    InvalidId,
    /// A text form is not the one canonical spelling (SEAM-02 §3.16); SEAM-20 §3.6 `DM_NON_CANONICAL_TEXT`.
    NonCanonicalText,
    /// A name breaks its syntax rule (SEAM-02 §3.3, §3.12); SEAM-20 §3.6 `DM_INVALID_NAME`.
    InvalidName {
        /// Which name rule failed.
        kind: NameKind,
    },
    /// An enum or representation code is 0 or not registered (SEAM-02 §6); SEAM-20 §3.6
    /// `DM_REPRESENTATION_UNKNOWN`, kind `integrity_failure`. Raised by `ClaimClass` and `ServiceRole` for an unknown
    /// DM-CBE variant code; an RPC decode path maps it to its own code.
    UnknownRepresentation {
        /// The rejected code.
        code: u16,
    },
    /// A record carries no ownership stamp (SEAM-02 §3.1, INV-DM-18); SEAM-20 §3.6 `DM_OWNERSHIP`.
    OwnershipMissing,
    /// A record's ownership stamp names another namespace (INV-DM-18); SEAM-20 §3.6 `DM_OWNERSHIP`, concealed.
    OwnershipMismatch,
    /// A two-scope operation crosses namespaces (INV-DM-33); SEAM-20 §3.6 `DM_OWNERSHIP`, concealed.
    ScopeMismatch,
    /// A presented generation is not the authority's current one (SEAM-02 §3.8); `DM_STALE_GENERATION`.
    StaleGeneration,
    /// A generation would pass its maximum (SEAM-02 §3.8); `DM_GENERATION_OVERFLOW`.
    GenerationOverflow,
    /// An unknown struct code or schema version (SEAM-02 §3.16a, §5); `DM_UNSUPPORTED_SCHEMA`.
    UnsupportedSchema,
    /// DM-CBE input that is truncated, has trailing bytes, an out-of-range tag, an unsorted or duplicate set, or a
    /// count beyond the input (SEAM-02 §3.16); `DM_MALFORMED_ENCODING`, kind `payload_invalid`.
    MalformedEncoding,
}

impl fmt::Display for DomainError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidId => f.write_str("the identifier is invalid"),
            Self::NonCanonicalText => f.write_str("the text is not in its canonical form"),
            Self::InvalidName { kind } => write!(f, "the {kind} is invalid"),
            Self::UnknownRepresentation { code } => {
                write!(f, "unknown representation code {code:#06x}")
            }
            // SEAM-02 INV-DM-18: the three ownership failures render without naming the other scope.
            Self::OwnershipMissing | Self::OwnershipMismatch | Self::ScopeMismatch => {
                f.write_str("the ownership check failed")
            }
            Self::StaleGeneration => f.write_str("the generation is stale"),
            Self::GenerationOverflow => f.write_str("the generation cannot advance"),
            Self::UnsupportedSchema => f.write_str("the schema is not supported"),
            Self::MalformedEncoding => f.write_str("the canonical encoding is malformed"),
        }
    }
}

impl std::error::Error for DomainError {}
