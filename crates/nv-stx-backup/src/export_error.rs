//! `BakError` (SEAM-24 §6.1, re-exported as `export::BakError`): the registered code a codec of this crate
//! refuses with, and the reason it decided on.
//! Only codes `schemas/errors/bak.v1.toml` registers are named here; a caller raises [`BakError::code`] and logs
//! [`BakError::reason`], never the bytes it refused.

use nv_stx_errors::{ErrorCode, bak};

/// A refusal of this crate's codecs, with the field or check that decided.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BakError {
    /// `BAK_REPOSITORY_INTEGRITY`: a signature, digest, Merkle root or field that does not verify.
    RepositoryIntegrity(&'static str),
    /// `BAK_SCHEMA_UNSUPPORTED`: an object kind, format, capability, TLV or body field this build does not know.
    SchemaUnsupported(&'static str),
}

impl BakError {
    /// The registered SEAM-24 §6.1 code.
    #[must_use]
    pub const fn code(&self) -> ErrorCode {
        match self {
            Self::RepositoryIntegrity(_) => bak::BAK_REPOSITORY_INTEGRITY,
            Self::SchemaUnsupported(_) => bak::BAK_SCHEMA_UNSUPPORTED,
        }
    }

    /// The code's registered name.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::RepositoryIntegrity(_) => "BAK_REPOSITORY_INTEGRITY",
            Self::SchemaUnsupported(_) => "BAK_SCHEMA_UNSUPPORTED",
        }
    }

    /// The check that decided (for logs; it names no tenant, namespace or key).
    #[must_use]
    pub const fn reason(&self) -> &'static str {
        match self {
            Self::RepositoryIntegrity(r) | Self::SchemaUnsupported(r) => r,
        }
    }
}

impl core::fmt::Display for BakError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}: {}", self.name(), self.reason())
    }
}

impl std::error::Error for BakError {}
