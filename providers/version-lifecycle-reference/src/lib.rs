//! The reference version-lifecycle provider (S4.6 slice 2): S3's bucket versioning, as AWS defines it, behind the
//! SEAM-16 `nv-stx.version-lifecycle.v1` class (operator directive of 3 November 2026: versioning is a provider, never
//! core).
//!
//! It is linked only under nv-stx-storage's `provider-version-lifecycle` feature, which no default, generic or dist
//! build enables. Every decision is a pure table lookup: no I/O, no state.
//!
//! | State | PUT | DELETE (no `versionId`) |
//! |---|---|---|
//! | Unversioned | `null`, the previous version reclaimed | the current version removed |
//! | Enabled | a version ID of its own, the previous one kept | a delete marker with a version ID of its own |
//! | Suspended | `null`, only the previous null version reclaimed | a `null` delete marker replacing the null version |
//!
//! [AWS versioning behavior](https://docs.aws.amazon.com/AmazonS3/latest/userguide/versioning-workflows.html)
#![forbid(unsafe_code)]

use nv_stx_errors::{NvStxError, err};
use nv_stx_extension_api::version_lifecycle::{
    DeleteDisposition, PublicVersion, PublishDisposition, Supersede, VersionLifecycleProvider,
    VersioningState,
};

/// The provider. Stateless; [`PROVIDER`] is the one instance.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReferenceVersioning;

/// The instance nv-stx-storage installs.
pub static PROVIDER: ReferenceVersioning = ReferenceVersioning;

impl VersionLifecycleProvider for ReferenceVersioning {
    fn available(&self) -> bool {
        true
    }

    /// S3 never returns a bucket to unversioned: a change to Unversioned is refused (`ERR_UNSUPPORTED`). Every other
    /// change, the same state again included, is admitted.
    fn admit_change(&self, _from: VersioningState, to: VersioningState) -> Result<(), NvStxError> {
        match to {
            VersioningState::Unversioned => Err(NvStxError::builder(err::ERR_UNSUPPORTED).build()),
            VersioningState::Enabled | VersioningState::Suspended => Ok(()),
        }
    }

    fn on_publish(&self, state: VersioningState) -> PublishDisposition {
        match state {
            VersioningState::Unversioned => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::Previous,
            },
            VersioningState::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::Nothing,
            },
            VersioningState::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
        }
    }

    fn on_delete(&self, state: VersioningState) -> DeleteDisposition {
        match state {
            VersioningState::Unversioned => DeleteDisposition::RemoveCurrent,
            VersioningState::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            VersioningState::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
        }
    }

    fn writes_attachment(&self) -> bool {
        false
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// The table of the module doc, row by row (oracle: the AWS versioning workflow page cited there).
    #[test]
    fn the_aws_table() {
        use VersioningState as S;
        let p = &PROVIDER;
        assert!(p.available());
        assert!(!p.writes_attachment());
        let put = |s| p.on_publish(s);
        assert_eq!(
            (put(S::Unversioned).version, put(S::Unversioned).supersede),
            (PublicVersion::Null, Supersede::Previous)
        );
        assert_eq!(
            (put(S::Enabled).version, put(S::Enabled).supersede),
            (PublicVersion::Versioned, Supersede::Nothing)
        );
        assert_eq!(
            (put(S::Suspended).version, put(S::Suspended).supersede),
            (PublicVersion::Null, Supersede::NullOnly)
        );
        assert_eq!(
            p.on_delete(S::Unversioned),
            DeleteDisposition::RemoveCurrent
        );
        assert_eq!(
            p.on_delete(S::Enabled),
            DeleteDisposition::Marker(PublicVersion::Versioned)
        );
        assert_eq!(
            p.on_delete(S::Suspended),
            DeleteDisposition::Marker(PublicVersion::Null)
        );
    }

    /// DENY: no bucket returns to unversioned. ALLOW: enabling, suspending, re-enabling.
    #[test]
    fn a_bucket_never_returns_to_unversioned() {
        use VersioningState as S;
        let p = &PROVIDER;
        for from in [S::Unversioned, S::Enabled, S::Suspended] {
            assert_eq!(
                p.admit_change(from, S::Unversioned).unwrap_err().code(),
                err::ERR_UNSUPPORTED
            );
            assert!(p.admit_change(from, S::Enabled).is_ok());
            assert!(p.admit_change(from, S::Suspended).is_ok());
        }
    }
}
