//! SEAM-16 error code names (SEAM-16 §6.1).
//!
//! Names only. Numeric codes, kinds and retry classes are registered in SEAM-20's fragment
//! `schemas/errors/ext.v1.toml` (domain `0x10`), which SEAM-20 numbers; until that fragment exists no number is
//! assigned here.

/// An EXT error, by its §6.1 code name.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtError {
    /// `EXT_FEATURE_NOT_INSTALLED`
    FeatureNotInstalled,
    /// `EXT_PROVIDER_MISSING`
    ProviderMissing,
    /// `EXT_PROVIDER_UNAVAILABLE`
    ProviderUnavailable,
    /// `EXT_DEPENDENCY_UNAVAILABLE`
    DependencyUnavailable,
    /// `EXT_PACKAGE_REJECTED`
    PackageRejected,
    /// `EXT_ABI_INCOMPATIBLE`
    AbiIncompatible,
    /// `EXT_UNSUPPORTED`
    Unsupported,
    /// `EXT_BINDING_INVALID`
    BindingInvalid,
    /// `EXT_BINDING_SUSPENDED`
    BindingSuspended,
    /// `EXT_BINDING_REVOKED`
    BindingRevoked,
    /// `EXT_GENERATION_STALE`
    GenerationStale,
    /// `EXT_CAPABILITY_DENIED`
    CapabilityDenied,
    /// `EXT_HANDLE_INVALID`
    HandleInvalid,
    /// `EXT_HOOK_DENIED`
    HookDenied,
    /// `EXT_HOOK_TIMEOUT`
    HookTimeout,
    /// `EXT_HOOK_ERROR`
    HookError,
    /// `EXT_HOOK_INDETERMINATE`
    HookIndeterminate,
    /// `EXT_WORKER_CRASHED`
    WorkerCrashed,
    /// `EXT_WORKER_RESOURCE_EXCEEDED`
    WorkerResourceExceeded,
    /// `EXT_RPC_VERSION_UNSUPPORTED`
    RpcVersionUnsupported,
    /// `EXT_WORKER_UNAUTHENTICATED` (SEAM-16 0.3)
    WorkerUnauthenticated,
}

impl ExtError {
    /// Every variant, in declaration order.
    pub const ALL: [ExtError; 21] = [
        ExtError::FeatureNotInstalled,
        ExtError::ProviderMissing,
        ExtError::ProviderUnavailable,
        ExtError::DependencyUnavailable,
        ExtError::PackageRejected,
        ExtError::AbiIncompatible,
        ExtError::Unsupported,
        ExtError::BindingInvalid,
        ExtError::BindingSuspended,
        ExtError::BindingRevoked,
        ExtError::GenerationStale,
        ExtError::CapabilityDenied,
        ExtError::HandleInvalid,
        ExtError::HookDenied,
        ExtError::HookTimeout,
        ExtError::HookError,
        ExtError::HookIndeterminate,
        ExtError::WorkerCrashed,
        ExtError::WorkerResourceExceeded,
        ExtError::RpcVersionUnsupported,
        ExtError::WorkerUnauthenticated,
    ];

    /// The §6.1 code name.
    pub fn code_name(self) -> &'static str {
        match self {
            ExtError::FeatureNotInstalled => "EXT_FEATURE_NOT_INSTALLED",
            ExtError::ProviderMissing => "EXT_PROVIDER_MISSING",
            ExtError::ProviderUnavailable => "EXT_PROVIDER_UNAVAILABLE",
            ExtError::DependencyUnavailable => "EXT_DEPENDENCY_UNAVAILABLE",
            ExtError::PackageRejected => "EXT_PACKAGE_REJECTED",
            ExtError::AbiIncompatible => "EXT_ABI_INCOMPATIBLE",
            ExtError::Unsupported => "EXT_UNSUPPORTED",
            ExtError::BindingInvalid => "EXT_BINDING_INVALID",
            ExtError::BindingSuspended => "EXT_BINDING_SUSPENDED",
            ExtError::BindingRevoked => "EXT_BINDING_REVOKED",
            ExtError::GenerationStale => "EXT_GENERATION_STALE",
            ExtError::CapabilityDenied => "EXT_CAPABILITY_DENIED",
            ExtError::HandleInvalid => "EXT_HANDLE_INVALID",
            ExtError::HookDenied => "EXT_HOOK_DENIED",
            ExtError::HookTimeout => "EXT_HOOK_TIMEOUT",
            ExtError::HookError => "EXT_HOOK_ERROR",
            ExtError::HookIndeterminate => "EXT_HOOK_INDETERMINATE",
            ExtError::WorkerCrashed => "EXT_WORKER_CRASHED",
            ExtError::WorkerResourceExceeded => "EXT_WORKER_RESOURCE_EXCEEDED",
            ExtError::RpcVersionUnsupported => "EXT_RPC_VERSION_UNSUPPORTED",
            ExtError::WorkerUnauthenticated => "EXT_WORKER_UNAUTHENTICATED",
        }
    }
}

impl std::fmt::Display for ExtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code_name())
    }
}

impl std::error::Error for ExtError {}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn code_names_unique_and_well_formed() {
        let names: BTreeSet<_> = ExtError::ALL.iter().map(|e| e.code_name()).collect();
        assert_eq!(names.len(), ExtError::ALL.len());
        for n in names {
            assert!(n.starts_with("EXT_"), "{n}");
            assert!(
                n.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'),
                "{n}"
            );
        }
    }

    #[test]
    fn code_names_exist_in_seam_16() {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
        for e in ExtError::ALL {
            assert!(
                doc.contains(&format!("`{}`", e.code_name())),
                "{e} is not a SEAM-16 §6.1 code"
            );
        }
    }
}
