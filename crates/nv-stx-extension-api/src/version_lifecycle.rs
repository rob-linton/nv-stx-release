//! The version-lifecycle provider class (S4.6 slice 1; D37 step 2b's provider class).
//!
//! The operator directive of 3 November 2026 makes S3-visible versioning (the bucket versioning state and API, and
//! later noncurrent versions, delete markers and Object Lock) a SEAM-16 provider and never core. Core keeps the
//! internal generation and stores what the provider decided; the decision is the provider's.
//!
//! A service holds at most one provider of this family per node. With none installed, the S3 versioning write is
//! `ERR_FEATURE_NOT_INSTALLED` (501) and every bucket is unversioned; an installed provider that cannot decide now is
//! `ERR_PROVIDER_UNAVAILABLE` (503). Neither is ever a successful configuration that does nothing.
//!
//! Slice 1 (this module) is the bucket versioning state. Slice 2 adds the publication coupling (SEAM-05
//! `destructive_gate`: keep the noncurrent version, write a delete marker); until it lands no default or dist build
//! installs a provider, because an Enabled bucket without that coupling would refuse DELETE and multipart.

use nv_stx_errors::NvStxError;

/// The family name a provider of this class declares (SEAM-16 §3.19).
pub const FAMILY: &str = "nv-stx.version-lifecycle.v1";

/// A bucket's versioning state, as the provider sees it (the S3 `VersioningConfiguration` `Status`, plus never set).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VersioningState {
    /// Never versioned: every bucket starts here, and every bucket stays here without a provider.
    Unversioned,
    /// `Status` `Enabled`.
    Enabled,
    /// `Status` `Suspended`.
    Suspended,
}

/// A version-lifecycle provider: the authority on a bucket's versioning changes.
pub trait VersionLifecycleProvider: Send + Sync {
    /// Whether the provider can decide now. `false` makes the caller answer `ERR_PROVIDER_UNAVAILABLE`, never a
    /// default decision.
    fn available(&self) -> bool;

    /// Admits the change of one bucket's state `from` → `to` (`to` is Enabled or Suspended), or refuses it with the
    /// registered error the client sees. Called inside the metadata transaction, against the record read for update;
    /// nothing is written unless it returns `Ok`.
    ///
    /// # Errors
    /// The provider's refusal (for example a state its policy does not allow).
    fn admit_change(&self, from: VersioningState, to: VersioningState) -> Result<(), NvStxError>;
}
