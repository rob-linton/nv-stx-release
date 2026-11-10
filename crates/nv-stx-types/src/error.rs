//! `DomainError`, the error type of `nv-stx-types` (SEAM-02 §6).
//!
//! Variants arrive with the types that raise them; the enum is `#[non_exhaustive]` so adding one is compatible.
//! SEAM-20 §3.6 fixes each variant's registered code, kind and retry class; the codes are registered in the DM
//! fragment `schemas/errors/dm.v1.toml` (domain 0x02), and `From<DomainError> for NvStxError` below maps every
//! variant to one of them (SEAM-02 §6, 0.4; SEAM-20 OD-ERR-01 (a)).

use core::fmt;

use nv_stx_errors::{ErrorCode, NvStxError, dm};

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
    /// A representation is missing: a decoded representation code is 0x0000, invalid in every family (SEAM-02
    /// §3.11), or a persisted record has no representation field (§3.10). Never read as `none` [ARCH] (MVP §4 L339).
    /// SEAM-20 §3.6 `DM_REPRESENTATION_UNKNOWN` (SEAM-02 §6 maps both representation variants to it).
    MissingRepresentation,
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
    /// An object key longer than 1,024 bytes (SEAM-02 §3.3, INV-DM-05); `DM_KEY_TOO_LONG`, kind `limit_exceeded`:
    /// a precise error, never truncation.
    KeyTooLong,
    /// Bytes that must be UTF-8 are not (SEAM-02 §3.3, OD-DM-07); `DM_INVALID_UTF8`.
    InvalidUtf8,
    /// A request context would widen its scope, range or access (SEAM-02 §3.13); `DM_CONTEXT_WIDENING`, kind
    /// `internal`: widening is a security alarm, never a caller error.
    ContextWidening,
    /// DM-CBE input that is truncated, has trailing bytes, an out-of-range tag, an unsorted or duplicate set, or a
    /// count beyond the input (SEAM-02 §3.16); `DM_MALFORMED_ENCODING`, kind `payload_invalid`.
    MalformedEncoding,
    /// A scoped token fails any check (SEAM-02 §3.14, §6); `DM_TOKEN_INVALID`: one uniform error whatever the cause,
    /// so nothing about another scope is disclosed.
    TokenInvalid,
    /// A profile identifier that is not in the §3.12 registry (SEAM-02 §3.9); `DM_PROFILE_UNSUPPORTED`.
    UnknownProfile,
    /// A registered profile this build does not implement, such as `confidential-namespace` in every baseline build
    /// (INV-DM-11); `DM_PROFILE_UNSUPPORTED`.
    ProfileNotImplemented,
    /// A `Required` capability this build does not implement (INV-DM-10); `DM_UNKNOWN_REQUIRED_CAPABILITY`.
    UnknownRequiredCapability,
    /// A profile change §3.9 forbids: a changed profile identity, base profile or owner, a downgrade-class change
    /// without `allow_downgrade_class`, or a confidential change that is not a tightening; `DM_IMMUTABLE`.
    ProfileDowngradeForbidden,
    /// A changed trust class (CONF §1.2 L46; INV-DM-12); `DM_IMMUTABLE`.
    TrustClassImmutable,
    /// A persisted representation field that is absent or zeroed (SEAM-02 §3.10, §3.11; INV-DM-14): never read as
    /// `none`; `DM_REPRESENTATION_UNKNOWN`.
    MissingRepresentation,
    /// A selected provider the namespace does not admit, or that is not installed (SEAM-02 §3.10, INV-DM-16): the
    /// operation fails and never becomes `none`; `DM_PROFILE_UNSUPPORTED`.
    ProfileNotAdmitted,
    /// A change to a bucket's encryption profile (SEAM-02 §3.10, INV-DM-13): a new bucket and a copy instead;
    /// `DM_IMMUTABLE`.
    EncryptionProfileImmutable,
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
            Self::MissingRepresentation => f.write_str("the representation is missing"),
            // SEAM-02 INV-DM-18: the three ownership failures render without naming the other scope.
            Self::OwnershipMissing | Self::OwnershipMismatch | Self::ScopeMismatch => {
                f.write_str("the ownership check failed")
            }
            Self::StaleGeneration => f.write_str("the generation is stale"),
            Self::GenerationOverflow => f.write_str("the generation cannot advance"),
            Self::UnsupportedSchema => f.write_str("the schema is not supported"),
            Self::MalformedEncoding => f.write_str("the canonical encoding is malformed"),
            Self::KeyTooLong => f.write_str("the object key is longer than 1024 bytes"),
            Self::InvalidUtf8 => f.write_str("the value is not valid UTF-8"),
            Self::ContextWidening => f.write_str("the request context cannot be widened"),
            // SEAM-02 INV-DM-19: the same text for every cause
            Self::TokenInvalid => f.write_str("the token is invalid"),
            Self::UnknownProfile => f.write_str("the profile is not registered"),
            Self::ProfileNotImplemented => f.write_str("the profile is not implemented"),
            Self::UnknownRequiredCapability => f.write_str("a required capability is unknown"),
            Self::ProfileDowngradeForbidden => {
                f.write_str("the profile change is not permitted; create a new namespace")
            }
            Self::TrustClassImmutable => {
                f.write_str("the trust class cannot change; create a new namespace")
            }
            Self::MissingRepresentation => f.write_str("a representation field is missing"),
            Self::ProfileNotAdmitted => f.write_str("the selected provider is not admitted"),
            Self::EncryptionProfileImmutable => f.write_str(
                "the bucket encryption profile cannot change; create a new bucket and copy",
            ),
        }
    }
}

impl std::error::Error for DomainError {}

impl DomainError {
    /// The registered SEAM-20 code of this variant (SEAM-02 §6). An exhaustive match: a new variant does not compile
    /// until it is mapped here and registered in `schemas/errors/dm.v1.toml`.
    pub const fn code(self) -> ErrorCode {
        match self {
            Self::InvalidId => dm::DM_INVALID_ID,
            Self::NonCanonicalText => dm::DM_NON_CANONICAL_TEXT,
            Self::InvalidName { .. } => dm::DM_INVALID_NAME,
            Self::UnknownRepresentation { .. } | Self::MissingRepresentation => {
                dm::DM_REPRESENTATION_UNKNOWN
            }
            // SEAM-02 INV-DM-18: every ownership failure is the one concealed code, so the cause is not disclosed.
            Self::OwnershipMissing | Self::OwnershipMismatch | Self::ScopeMismatch => {
                dm::DM_OWNERSHIP
            }
            Self::StaleGeneration => dm::DM_STALE_GENERATION,
            Self::GenerationOverflow => dm::DM_GENERATION_OVERFLOW,
            Self::UnsupportedSchema => dm::DM_UNSUPPORTED_SCHEMA,
            Self::MalformedEncoding => dm::DM_MALFORMED_ENCODING,
            Self::KeyTooLong => dm::DM_KEY_TOO_LONG,
            Self::InvalidUtf8 => dm::DM_INVALID_UTF8,
            Self::ContextWidening => dm::DM_CONTEXT_WIDENING,
            Self::TokenInvalid => dm::DM_TOKEN_INVALID,
            Self::UnknownProfile | Self::ProfileNotImplemented | Self::ProfileNotAdmitted => {
                dm::DM_PROFILE_UNSUPPORTED
            }
            Self::UnknownRequiredCapability => dm::DM_UNKNOWN_REQUIRED_CAPABILITY,
            Self::ProfileDowngradeForbidden
            | Self::TrustClassImmutable
            | Self::EncryptionProfileImmutable => dm::DM_IMMUTABLE,
            Self::MissingRepresentation => dm::DM_REPRESENTATION_UNKNOWN,
        }
    }
}

impl From<DomainError> for NvStxError {
    /// The variant's registered code, with the variant as the never-rendered source (SEAM-20 INV-ERR-05).
    fn from(e: DomainError) -> Self {
        NvStxError::builder(e.code()).source(e).build()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_errors::registry;

    const SEAM02: &str = include_str!("../../../PLANS/architecture/seams/SEAM-02-domain-model.md");
    const SEAM20: &str =
        include_str!("../../../PLANS/architecture/seams/SEAM-20-errors-retries.md");

    /// `(code, kind, retry)` from a §6-style table row "| variants | `DM_A`, `DM_B` | `kind` ... | `retry` ... |".
    fn dm_rows(doc: &str) -> Vec<(String, String, String)> {
        let first_tick = |s: &str| s.split('`').nth(1).unwrap_or_default().to_owned();
        let mut out = vec![];
        for l in doc.lines() {
            let c: Vec<&str> = l.split('|').map(str::trim).collect();
            if c.len() < 5 || !c[2].starts_with("`DM_") {
                continue;
            }
            for code in c[2].split('`').filter(|t| t.starts_with("DM_")) {
                out.push((code.to_owned(), first_tick(c[3]), first_tick(c[4])));
            }
        }
        out
    }

    /// SEAM-02 §6 (0.9), against oracles the DM fragment is not the source of: the SEAM-20 concealed codes
    /// (`err.v1.toml`) and the quoted text of the SEAM-02 §6 rule.
    /// DENY: `DM_OWNERSHIP` and `DM_TOMBSTONED` say exactly what a concealed denial and a concealed absence say, so
    /// their text tells a caller nothing about another scope or a deletion. PRESERVE: a non-concealing code keeps its
    /// own message, so the comparison is not vacuously equal for every code.
    #[test]
    fn dm_ownership_and_tombstoned_messages_are_neutral() {
        let msg = |n: &str| {
            registry::lookup_name(n)
                .unwrap_or_else(|| panic!("{n} is not registered"))
                .message()
        };
        assert_eq!(msg("DM_OWNERSHIP"), msg("ERR_CONCEALED_DENIED"));
        assert_eq!(msg("DM_TOMBSTONED"), msg("ERR_CONCEALED_NOT_FOUND"));
        for (code, text) in [
            ("DM_OWNERSHIP", "(\"Access denied.\")"),
            ("DM_TOMBSTONED", "(\"The resource"),
        ] {
            assert!(
                SEAM02.contains(&format!("`{code}` {text}")),
                "SEAM-02 §6 quotes {code}'s neutral message"
            );
        }
        // PRESERVE
        let other = msg("DM_ILLEGAL_TRANSITION");
        assert!(!other.is_empty());
        assert_ne!(other, msg("ERR_CONCEALED_DENIED"));
        assert_ne!(other, msg("ERR_CONCEALED_NOT_FOUND"));
    }

    /// SEAM-02 §6 (0.4), against documents the fragment is not generated from: every `DM_*` code of SEAM-02 §6 is
    /// registered with that row's kind and retry class, SEAM-20 §3.6 agrees wherever it lists the code, and the
    /// registry holds no `DM_*` code the table lacks.
    #[test]
    fn dm_fragment_matches_seam02_and_seam20() {
        let s02 = dm_rows(SEAM02);
        assert_eq!(s02.len(), 20, "SEAM-02 §6 lists 20 DM codes: {s02:?}");
        for (code, kind, retry) in &s02 {
            let e =
                registry::lookup_name(code).unwrap_or_else(|| panic!("{code} is not registered"));
            assert_eq!(e.kind().public_code(), kind, "{code}: kind");
            assert_eq!(e.retry().name(), retry, "{code}: retry");
        }
        for (code, kind, retry) in dm_rows(SEAM20) {
            let ours = s02.iter().find(|r| r.0 == code);
            assert_eq!(
                ours.map(|r| (&r.1, &r.2)),
                Some((&kind, &retry)),
                "SEAM-20 §3.6 disagrees on {code}"
            );
        }
        let registered = registry::entries()
            .filter(|e| e.name().starts_with("DM_"))
            .count();
        assert_eq!(
            registered,
            s02.len(),
            "the registry holds a DM code SEAM-02 §6 lacks"
        );
    }

    /// Every current variant maps to its §6 code, kind and retry; the three ownership variants share the one
    /// concealed code, and the rendered error never shows the variant's own text.
    #[test]
    fn from_domain_error_maps_every_variant() {
        let cases = [
            (DomainError::InvalidId, "DM_INVALID_ID"),
            (DomainError::NonCanonicalText, "DM_NON_CANONICAL_TEXT"),
            (
                DomainError::InvalidName {
                    kind: NameKind::HardwareClass,
                },
                "DM_INVALID_NAME",
            ),
            (
                DomainError::UnknownRepresentation { code: 9 },
                "DM_REPRESENTATION_UNKNOWN",
            ),
            (
                DomainError::MissingRepresentation,
                "DM_REPRESENTATION_UNKNOWN",
            ),
            (DomainError::OwnershipMissing, "DM_OWNERSHIP"),
            (DomainError::OwnershipMismatch, "DM_OWNERSHIP"),
            (DomainError::ScopeMismatch, "DM_OWNERSHIP"),
            (DomainError::StaleGeneration, "DM_STALE_GENERATION"),
            (DomainError::GenerationOverflow, "DM_GENERATION_OVERFLOW"),
            (DomainError::UnsupportedSchema, "DM_UNSUPPORTED_SCHEMA"),
            (DomainError::MalformedEncoding, "DM_MALFORMED_ENCODING"),
            (DomainError::KeyTooLong, "DM_KEY_TOO_LONG"),
            (DomainError::InvalidUtf8, "DM_INVALID_UTF8"),
            (DomainError::ContextWidening, "DM_CONTEXT_WIDENING"),
            (DomainError::TokenInvalid, "DM_TOKEN_INVALID"),
            (DomainError::UnknownProfile, "DM_PROFILE_UNSUPPORTED"),
            (DomainError::ProfileNotImplemented, "DM_PROFILE_UNSUPPORTED"),
            (
                DomainError::UnknownRequiredCapability,
                "DM_UNKNOWN_REQUIRED_CAPABILITY",
            ),
            (DomainError::ProfileDowngradeForbidden, "DM_IMMUTABLE"),
            (DomainError::TrustClassImmutable, "DM_IMMUTABLE"),
            (
                DomainError::MissingRepresentation,
                "DM_REPRESENTATION_UNKNOWN",
            ),
            (DomainError::ProfileNotAdmitted, "DM_PROFILE_UNSUPPORTED"),
            (DomainError::EncryptionProfileImmutable, "DM_IMMUTABLE"),
            (
                DomainError::InvalidName {
                    kind: NameKind::ObjectKey,
                },
                "DM_INVALID_NAME",
            ),
        ];
        for (d, name) in cases {
            let entry = registry::lookup_name(name).unwrap_or_else(|| panic!("{name}"));
            let n: NvStxError = d.into();
            assert_eq!(n.code(), entry.code(), "{d:?}");
            assert_eq!(n.kind(), entry.kind(), "{d:?}");
            assert_eq!(n.retry(), entry.retry(), "{d:?}");
            let shown = n.to_string();
            assert!(
                !shown.contains(&d.to_string()),
                "{d:?}: source text rendered: {shown}"
            );
        }
        assert_eq!(
            NvStxError::from(DomainError::StaleGeneration)
                .retry()
                .name(),
            "refresh"
        );
    }
}
