//! Verification failures with their SEAM-19 §3.15 step and §6 code.
//!
//! Interim: SEAM-20 has no `schemas/errors/dep.v1.toml` fragment yet, so there are no generated `DEP_*` constants and no
//! `From<VerifyError> for NvStxError`. `DepCode::as_str` returns the exact SEAM-19 §6 names, so the conversion is
//! mechanical once the fragment exists (WP-M0-07).

use std::fmt;

/// The SEAM-19 §6 code of a verification failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum DepCode {
    /// Step 2: container layout, manifest bytes, payload bounds.
    ArtifactLayoutInvalid,
    /// Step 3: manifest core schema, unknown field or critical extension.
    ManifestUnknownRequired,
    /// Step 4: a file, artifact or build-record digest differs.
    ArtifactDigestMismatch,
    /// Step 5: target or ELF machine differs from the card.
    TargetMismatch,
    /// Step 6: an ABI version is not installed.
    AbiIncompatible,
    /// Step 7: a dependency is not installed at its exact digest.
    DependencyMissing,
    /// Step 8: privileges above the class ceiling (artifacts without an `extension` object).
    PrivilegeExceeded,
    /// Step 8: resources do not fit the staging budget or preset.
    PresetUnfit,
    /// Step 8 for `plugin`/`provider`: a SEAM-16 extension check (V8-V12, SEAM-16 §3.6) refused the artifact; the
    /// detail starts with the §3.6 reason (`error_declaration_invalid`, ...). Kind `validation_failed` (SEAM-20 §3.6).
    ExtPackageRejected,
    /// Step 8 for `plugin`/`provider`: SEAM-16 V8-V11 are not implemented here, so an artifact that passed V12 is
    /// still refused (fail closed), never passed. Not a registered code.
    ExtensionChecksNotImplemented,
    /// Step 9: source content, scripts or a non-ELF entrypoint.
    SourceArtifactRejected,
    /// Step 10: no release envelope in production.
    SignatureRequired,
    /// Step 10: no admitted signer, a bad signature by a listed key, or a statement for another artifact.
    SignerNotTrusted,
    /// Step 11: provenance absent, invalid, unadmitted, or a dirty-tree build record in production.
    ProvenanceInvalid,
    /// Step 12: the accepted trust timestamp is outside its validity window.
    RevocationStale,
    /// Step 12: the digest or a signing key is revoked.
    ArtifactRevoked,
    /// Step 13: `security_version` below the anti-rollback floor.
    RollbackRefused,
    /// Step 14: a `development_only` artifact in production.
    DevOnlyArtifact,
}

impl DepCode {
    /// The SEAM-19 §6 name.
    pub fn as_str(self) -> &'static str {
        match self {
            DepCode::ArtifactLayoutInvalid => "DEP_ARTIFACT_LAYOUT_INVALID",
            DepCode::ManifestUnknownRequired => "DEP_MANIFEST_UNKNOWN_REQUIRED",
            DepCode::ArtifactDigestMismatch => "DEP_ARTIFACT_DIGEST_MISMATCH",
            DepCode::TargetMismatch => "DEP_TARGET_MISMATCH",
            DepCode::AbiIncompatible => "DEP_ABI_INCOMPATIBLE",
            DepCode::DependencyMissing => "DEP_DEPENDENCY_MISSING",
            DepCode::PrivilegeExceeded => "DEP_PRIVILEGE_EXCEEDED",
            DepCode::PresetUnfit => "DEP_PRESET_UNFIT",
            DepCode::ExtPackageRejected => "EXT_PACKAGE_REJECTED",
            DepCode::ExtensionChecksNotImplemented => "EXT_CHECKS_NOT_IMPLEMENTED",
            DepCode::SourceArtifactRejected => "DEP_SOURCE_ARTIFACT_REJECTED",
            DepCode::SignatureRequired => "DEP_SIGNATURE_REQUIRED",
            DepCode::SignerNotTrusted => "DEP_SIGNER_NOT_TRUSTED",
            DepCode::ProvenanceInvalid => "DEP_PROVENANCE_INVALID",
            DepCode::RevocationStale => "DEP_REVOCATION_STALE",
            DepCode::ArtifactRevoked => "DEP_ARTIFACT_REVOKED",
            DepCode::RollbackRefused => "DEP_ROLLBACK_REFUSED",
            DepCode::DevOnlyArtifact => "DEP_DEV_ONLY_ARTIFACT",
        }
    }

    /// The §3.15 step that raises this code.
    pub fn step(self) -> u8 {
        match self {
            DepCode::ArtifactLayoutInvalid => 2,
            DepCode::ManifestUnknownRequired => 3,
            DepCode::ArtifactDigestMismatch => 4,
            DepCode::TargetMismatch => 5,
            DepCode::AbiIncompatible => 6,
            DepCode::DependencyMissing => 7,
            DepCode::PrivilegeExceeded
            | DepCode::PresetUnfit
            | DepCode::ExtPackageRejected
            | DepCode::ExtensionChecksNotImplemented => 8,
            DepCode::SourceArtifactRejected => 9,
            DepCode::SignatureRequired | DepCode::SignerNotTrusted => 10,
            DepCode::ProvenanceInvalid => 11,
            DepCode::RevocationStale | DepCode::ArtifactRevoked => 12,
            DepCode::RollbackRefused => 13,
            DepCode::DevOnlyArtifact => 14,
        }
    }
}

/// A verification verdict: the artifact is refused at `code.step()`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Rejection {
    /// The SEAM-19 §6 code.
    pub code: DepCode,
    /// Operator-facing detail (never key material; paths and field names only).
    pub detail: String,
}

impl Rejection {
    pub(crate) fn new(code: DepCode, detail: impl Into<String>) -> Self {
        Rejection {
            code,
            detail: detail.into(),
        }
    }

    /// The §3.15 step.
    pub fn step(&self) -> u8 {
        self.code.step()
    }
}

/// Why verification did not produce a verdict or produced a refusal.
#[derive(Debug)]
pub enum VerifyError {
    /// The artifact is refused (SEAM-19 §3.15). Staged bytes must be discarded (INV-DEP-13).
    Rejected(Rejection),
    /// The input stream failed (not a verdict about the artifact).
    Io(std::io::Error),
    /// The staging sink failed (not a verdict about the artifact).
    Sink(std::io::Error),
}

impl VerifyError {
    /// The rejection, if this is a verdict.
    pub fn rejection(&self) -> Option<&Rejection> {
        match self {
            VerifyError::Rejected(r) => Some(r),
            _ => None,
        }
    }
}

impl From<Rejection> for VerifyError {
    fn from(r: Rejection) -> Self {
        VerifyError::Rejected(r)
    }
}

impl fmt::Display for VerifyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            VerifyError::Rejected(r) => {
                write!(f, "{} (step {}): {}", r.code.as_str(), r.step(), r.detail)
            }
            VerifyError::Io(e) => write!(f, "artifact stream: {e}"),
            VerifyError::Sink(e) => write!(f, "staging sink: {e}"),
        }
    }
}

impl std::error::Error for VerifyError {}

/// Shorthand used by the step implementations.
pub(crate) fn reject<T>(code: DepCode, detail: impl Into<String>) -> Result<T, Rejection> {
    Err(Rejection::new(code, detail))
}
