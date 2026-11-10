//! S4.6 slice 1: which version-lifecycle provider (SEAM-16 `nv-stx.version-lifecycle.v1`) decides a PutBucketVersioning,
//! and the mapping between its states and the `BucketRecord` field core stores.
//!
//! Operator directive, 3 November 2026: S3-visible versioning is a SEAM-16 provider, never core. With no provider
//! installed the write is `ERR_FEATURE_NOT_INSTALLED` (S3 501 NotImplemented); with one installed but unable to decide,
//! `ERR_PROVIDER_UNAVAILABLE` (503); never a successful configuration that does nothing.
//!
//! No build installs a provider until slice 2's publication coupling (SEAM-05 `destructive_gate`) lands: an Enabled
//! bucket without it would refuse DELETE and multipart (object-io serves Unversioned buckets only). So
//! [`installed`] is `None` in every build, and every PutBucketVersioning answers 501.

use nv_stx_errors::{NvStxError, err};
use nv_stx_extension_api::version_lifecycle::{VersionLifecycleProvider, VersioningState};
use nv_stx_metadata::records::policy_state::Versioning;

/// The node's installed version-lifecycle provider: none in this slice (see the module note).
pub(crate) fn installed() -> Option<&'static dyn VersionLifecycleProvider> {
    None
}

/// The provider that decides, or the refusal the client sees: none installed is `ERR_FEATURE_NOT_INSTALLED`, an
/// unavailable one `ERR_PROVIDER_UNAVAILABLE`.
///
/// # Errors
/// Those two codes; nothing is read or written before either.
pub(crate) fn decider(
    provider: Option<&dyn VersionLifecycleProvider>,
) -> Result<&dyn VersionLifecycleProvider, NvStxError> {
    match provider {
        None => Err(NvStxError::builder(err::ERR_FEATURE_NOT_INSTALLED).build()),
        Some(p) if !p.available() => {
            Err(NvStxError::builder(err::ERR_PROVIDER_UNAVAILABLE).build())
        }
        Some(p) => Ok(p),
    }
}

/// The requested state on the wire (`PUT_VERSIONING`'s one-byte document; `validate_target` admitted only 2 or 3).
pub(crate) fn requested(document: &[u8]) -> Option<Versioning> {
    match document {
        [2] => Some(Versioning::Enabled),
        [3] => Some(Versioning::Suspended),
        _ => None,
    }
}

/// The provider's view of a stored state; `Unspecified` never reaches it (CP-019 refuses an unknown record state).
pub(crate) fn state_of(v: Versioning) -> VersioningState {
    match v {
        Versioning::Enabled => VersioningState::Enabled,
        Versioning::Suspended => VersioningState::Suspended,
        Versioning::Unversioned | Versioning::Unspecified => VersioningState::Unversioned,
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use nv_stx_errors::map::s3::{S3Resource, to_s3};

    struct Double {
        up: bool,
    }
    impl VersionLifecycleProvider for Double {
        fn available(&self) -> bool {
            self.up
        }
        fn admit_change(&self, _: VersioningState, _: VersioningState) -> Result<(), NvStxError> {
            Ok(())
        }
    }

    /// The default build (every build in slice 1) has no provider, and a versioning write is 501 NotImplemented.
    #[test]
    fn the_default_build_answers_501_not_installed() {
        assert!(installed().is_none());
        let e = decider(installed()).err().unwrap();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
        assert_eq!(to_s3(&e, S3Resource::Bucket).http, 501);
    }

    /// An installed provider that cannot decide is 503, never a default decision; an available one decides.
    #[test]
    fn an_unavailable_provider_is_503_and_an_available_one_decides() {
        let down = Double { up: false };
        let e = decider(Some(&down)).err().unwrap();
        assert_eq!(e.code(), err::ERR_PROVIDER_UNAVAILABLE);
        assert_eq!(to_s3(&e, S3Resource::Bucket).http, 503);
        let up = Double { up: true };
        assert!(decider(Some(&up)).is_ok());
    }

    #[test]
    fn the_wire_byte_maps_to_the_record_state() {
        assert_eq!(requested(&[2]), Some(Versioning::Enabled));
        assert_eq!(requested(&[3]), Some(Versioning::Suspended));
        assert_eq!(requested(&[1]), None);
        assert_eq!(requested(&[]), None);
        assert_eq!(
            state_of(Versioning::Unversioned),
            VersioningState::Unversioned
        );
        assert_eq!(state_of(Versioning::Enabled), VersioningState::Enabled);
    }
}
