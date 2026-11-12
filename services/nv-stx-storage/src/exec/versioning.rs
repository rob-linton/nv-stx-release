//! S4.6: which version-lifecycle provider (SEAM-16 `nv-stx.version-lifecycle.v1`) decides a bucket's versioning, the
//! mapping between its states and the `BucketRecord` field core stores, and (slice 2) the adapter through which
//! object-io's publication and DELETE ask it.
//!
//! Operator directive, 3 November 2026: S3-visible versioning is a SEAM-16 provider, never core. With no provider
//! installed a PutBucketVersioning is `ERR_FEATURE_NOT_INSTALLED` (S3 501 NotImplemented), and so is a PUT or DELETE
//! in a bucket whose record holds Enabled or Suspended; with one installed but unable to decide,
//! `ERR_PROVIDER_UNAVAILABLE` (503); never a successful configuration that does nothing.
//!
//! The provider is static, in this process (SEAM-16 INV-EXT-17, XO ruling Q1): at most one per node, chosen at build
//! time. Only the `provider-version-lifecycle` feature installs one (the reference provider), and no default, generic
//! or dist build enables it.

use nv_stx_errors::{NvStxError, err};
use nv_stx_extension_api::version_lifecycle::{
    self as ext, VersionLifecycleProvider, VersioningState,
};
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_object_io::pipeline::versioning::{
    DeleteDisposition, LegalHold, LockOwner, PublicVersion, PublishDisposition, Retention,
    RetentionMode, Supersede, VersionPolicy,
};

/// object-io's view of the installed SEAM-16 provider: the same decisions, in object-io's own types (object-io keeps no
/// edge to `nv-stx-extension-api`).
pub(crate) struct Adapter(pub(crate) &'static dyn VersionLifecycleProvider);

impl core::fmt::Debug for Adapter {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("versioning::Adapter")
    }
}

fn version(v: ext::PublicVersion) -> PublicVersion {
    match v {
        ext::PublicVersion::Null => PublicVersion::Null,
        ext::PublicVersion::Versioned => PublicVersion::Versioned,
    }
}

impl VersionPolicy for Adapter {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        let d = self.0.on_publish(state_of(state));
        PublishDisposition {
            version: version(d.version),
            supersede: match d.supersede {
                ext::Supersede::Previous => Supersede::Previous,
                ext::Supersede::NullOnly => Supersede::NullOnly,
                ext::Supersede::Nothing => Supersede::Nothing,
            },
        }
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        match self.0.on_delete(state_of(state)) {
            ext::DeleteDisposition::RemoveCurrent => DeleteDisposition::RemoveCurrent,
            ext::DeleteDisposition::Marker(v) => DeleteDisposition::Marker(version(v)),
        }
    }
    fn writes_attachment(&self) -> bool {
        self.0.writes_attachment()
    }
    fn available(&self) -> bool {
        self.0.available()
    }
    // S4.6 Object Lock slice 1: the provider's lock state, passed through unread
    fn lock_owner(&self) -> Option<LockOwner> {
        self.0.lock_owner().map(|o| LockOwner {
            provider: o.provider,
            schema: o.schema,
        })
    }
    fn admit_legal_hold(&self, state: Versioning) -> Result<(), NvStxError> {
        self.0.admit_legal_hold(state_of(state))
    }
    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        self.0.legal_hold(lock).map(hold_of)
    }
    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        self.0.set_legal_hold(
            lock,
            match hold {
                LegalHold::Off => ext::LegalHold::Off,
                LegalHold::On => ext::LegalHold::On,
            },
        )
    }
    // S4.6 Object Lock retention: the same lock state; core decided the change before `set_retention`
    fn admit_retention(&self, state: Versioning) -> Result<(), NvStxError> {
        self.0.admit_retention(state_of(state))
    }
    fn retention(&self, lock: Option<&[u8]>) -> Result<Option<Retention>, NvStxError> {
        self.0.retention(lock).map(|r| r.map(retention_of))
    }
    fn set_retention(
        &self,
        lock: Option<&[u8]>,
        retention: Option<Retention>,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        self.0.set_retention(
            lock,
            retention.map(|r| ext::LockRetention {
                mode: match r.mode {
                    RetentionMode::Governance => ext::RetentionMode::Governance,
                    RetentionMode::Compliance => ext::RetentionMode::Compliance,
                },
                retain_until_ms: r.retain_until.as_millis(),
            }),
        )
    }
    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        self.0.admit_removal(lock)
    }
}

fn retention_of(r: ext::LockRetention) -> Retention {
    Retention {
        mode: match r.mode {
            ext::RetentionMode::Governance => RetentionMode::Governance,
            ext::RetentionMode::Compliance => RetentionMode::Compliance,
        },
        retain_until: nv_stx_locks::time::UnixMillis::from_millis(r.retain_until_ms),
    }
}

fn hold_of(h: ext::LegalHold) -> LegalHold {
    match h {
        ext::LegalHold::Off => LegalHold::Off,
        ext::LegalHold::On => LegalHold::On,
    }
}

#[cfg(feature = "provider-version-lifecycle")]
static INSTALLED: Adapter = Adapter(&nv_stx_version_lifecycle_reference::PROVIDER);

/// The node's installed version-lifecycle provider: the reference provider under `provider-version-lifecycle`, none
/// otherwise.
pub(crate) fn installed() -> Option<&'static dyn VersionLifecycleProvider> {
    policy().map(|a| a.0)
}

/// The installed provider as object-io asks it (`PublishRequest.versioning`, `DeleteRequest.versioning`).
pub(crate) fn policy() -> Option<&'static Adapter> {
    #[cfg(feature = "provider-version-lifecycle")]
    {
        Some(&INSTALLED)
    }
    #[cfg(not(feature = "provider-version-lifecycle"))]
    {
        None
    }
}

/// [`policy`] as the trait object a request carries (in a test, the one [`bind_for_test`] bound on this thread first).
pub(crate) fn object_policy() -> Option<&'static dyn VersionPolicy> {
    #[cfg(test)]
    if let Some(p) = BOUND.with(core::cell::Cell::get) {
        return Some(p);
    }
    policy().map(|a| a as &dyn VersionPolicy)
}

#[cfg(test)]
thread_local! {
    /// Test-only: the policy a test bound on its own thread, so a build without `provider-version-lifecycle` (the
    /// bed's `bed-config-source`) can publish to a versioned bucket's record in a test that is not about versioning.
    static BOUND: core::cell::Cell<Option<&'static dyn VersionPolicy>> = const { core::cell::Cell::new(None) };
}

/// Test-only: unbinds on drop, restoring what was bound before.
#[cfg(test)]
pub(crate) struct BoundForTest(Option<&'static dyn VersionPolicy>);

#[cfg(test)]
impl Drop for BoundForTest {
    fn drop(&mut self) {
        BOUND.with(|b| b.set(self.0));
    }
}

/// Test-only: binds `p` as this thread's [`object_policy`] until the guard drops.
#[cfg(test)]
pub(crate) fn bind_for_test(p: &'static dyn VersionPolicy) -> BoundForTest {
    BoundForTest(BOUND.with(|b| b.replace(Some(p))))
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

/// The provider's view of a stored state; `Unspecified` never reaches it (CP-019 and object-io refuse an unknown
/// record state first).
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
        fn on_publish(&self, _: VersioningState) -> ext::PublishDisposition {
            ext::PublishDisposition {
                version: ext::PublicVersion::Versioned,
                supersede: ext::Supersede::NullOnly,
            }
        }
        fn on_delete(&self, _: VersioningState) -> ext::DeleteDisposition {
            ext::DeleteDisposition::Marker(ext::PublicVersion::Null)
        }
        fn writes_attachment(&self) -> bool {
            false
        }
    }

    /// A default build has no provider: a versioning write is 501 NotImplemented, and object-io is given none (so a
    /// versioned record's PUT or DELETE is 501 there too).
    #[cfg(not(feature = "provider-version-lifecycle"))]
    #[test]
    fn the_default_build_answers_501_not_installed() {
        assert!(installed().is_none());
        assert!(object_policy().is_none());
        let e = decider(installed()).err().unwrap();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
        assert_eq!(to_s3(&e, S3Resource::Bucket).http, 501);
    }

    /// The feature build installs the reference provider, for the versioning write and for object-io alike.
    #[cfg(feature = "provider-version-lifecycle")]
    #[test]
    fn the_feature_build_installs_the_reference_provider() {
        assert!(decider(installed()).is_ok());
        let p = object_policy().unwrap();
        assert!(p.available() && !p.writes_attachment());
        assert_eq!(
            p.on_delete(Versioning::Enabled),
            DeleteDisposition::Marker(PublicVersion::Versioned)
        );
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

    /// The adapter hands object-io the provider's decisions unchanged, availability included.
    #[test]
    fn the_adapter_maps_every_decision() {
        static UP: Double = Double { up: true };
        static DOWN: Double = Double { up: false };
        let a = Adapter(&UP);
        assert_eq!(
            a.on_publish(Versioning::Enabled),
            PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::NullOnly,
            }
        );
        assert_eq!(
            a.on_delete(Versioning::Suspended),
            DeleteDisposition::Marker(PublicVersion::Null)
        );
        assert!(a.available() && !a.writes_attachment());
        assert!(!Adapter(&DOWN).available());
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
