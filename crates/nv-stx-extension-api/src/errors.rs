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
    /// `EXT_LEASE_FENCED` (S3.4): the job's lease expired or its fence advanced, so the coordinator's durable record
    /// refused this attempt's heartbeat or checkpoint (SEAM-16 §3.18; registered in `ext.v1.toml`, ordinal 18).
    LeaseFenced,
    /// `ERR_SNAPSHOT_EXPIRED` (S4.24 slice 1, SEAM-16 §3.12.4 0x0010 `catalog_snapshot`): the catalog snapshot's lease
    /// ended (its metadata hold or its job's lease, whichever came first); the worker opens a new snapshot. The one
    /// variant that is not an `EXT_` code: the SEAM-20 owner's ruling of 19 November 2026 reuses the registered
    /// `ERR_SNAPSHOT_EXPIRED` (kind `fenced`, retry `after_change`) rather than a new EXT code, and the host maps both
    /// bounds to it, so a worker never sees an MD code or learns which bound ended the snapshot.
    SnapshotExpired,
}

impl ExtError {
    /// Every variant, in declaration order.
    pub const ALL: [ExtError; 23] = [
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
        ExtError::LeaseFenced,
        ExtError::SnapshotExpired,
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
            ExtError::LeaseFenced => "EXT_LEASE_FENCED",
            ExtError::SnapshotExpired => "ERR_SNAPSHOT_EXPIRED",
        }
    }

    /// The registered code a host refuses a request with when a metadata gate failed with `self` (the same mapping
    /// nv-stx-storage's `put.admit` uses): a missing provider, a missed deadline, a crashed worker, a suspended or
    /// revoked binding and a capability refusal keep their own code; every other failure is unavailable. A failed
    /// gate is never reported as the veto's `EXT_HOOK_DENIED`, and none of them is a pass (INV-EXT-18, INV-EXT-39).
    pub fn gate_refusal(self) -> nv_stx_errors::ErrorCode {
        use nv_stx_errors::ext;
        match self {
            ExtError::ProviderMissing => ext::EXT_PROVIDER_MISSING,
            ExtError::HookTimeout => ext::EXT_HOOK_TIMEOUT,
            ExtError::WorkerCrashed => ext::EXT_WORKER_CRASHED,
            ExtError::BindingSuspended => ext::EXT_BINDING_SUSPENDED,
            ExtError::BindingRevoked => ext::EXT_BINDING_REVOKED,
            ExtError::CapabilityDenied => ext::EXT_CAPABILITY_DENIED,
            _ => ext::EXT_PROVIDER_UNAVAILABLE,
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
            // the SEAM-20 owner's ruling (19 November 2026): the one reused ERR_ code
            assert!(n.starts_with("EXT_") || n == "ERR_SNAPSHOT_EXPIRED", "{n}");
            assert!(
                n.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'),
                "{n}"
            );
        }
    }

    #[test]
    fn code_names_exist_in_seam_16() {
        let doc = include_str!("../../../PLANS/architecture/seams/SEAM-16-plugin-extension.md");
        // ERR_SNAPSHOT_EXPIRED is SEAM-20's (registered in err.v1.toml); its SEAM-16 text follows in the daily docs PR
        for e in ExtError::ALL
            .into_iter()
            .filter(|e| *e != ExtError::SnapshotExpired)
        {
            assert!(
                doc.contains(&format!("`{}`", e.code_name())),
                "{e} is not a SEAM-16 §6.1 code"
            );
        }
    }

    #[test]
    fn s424_the_snapshot_expiry_is_the_registered_err_code() {
        let c = nv_stx_errors::registry::lookup(nv_stx_errors::err::ERR_SNAPSHOT_EXPIRED)
            .expect("ERR_SNAPSHOT_EXPIRED is registered");
        assert_eq!(ExtError::SnapshotExpired.code_name(), c.name());
    }

    #[test]
    fn a_failed_gate_keeps_its_cause_is_registered_and_is_never_the_veto() {
        use nv_stx_errors::ext;
        assert_eq!(ExtError::HookTimeout.gate_refusal(), ext::EXT_HOOK_TIMEOUT);
        assert_eq!(
            ExtError::WorkerCrashed.gate_refusal(),
            ext::EXT_WORKER_CRASHED
        );
        assert_eq!(
            ExtError::ProviderMissing.gate_refusal(),
            ext::EXT_PROVIDER_MISSING
        );
        assert_eq!(
            ExtError::HookError.gate_refusal(),
            ext::EXT_PROVIDER_UNAVAILABLE
        );
        for e in ExtError::ALL {
            let c = e.gate_refusal();
            assert_ne!(c, ext::EXT_HOOK_DENIED, "{e:?}");
            assert!(nv_stx_errors::registry::lookup(c).is_some(), "{e:?}");
        }
    }
}
