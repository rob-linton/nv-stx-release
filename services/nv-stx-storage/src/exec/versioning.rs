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
//! time. Only the `provider-version-lifecycle` feature installs one (the reference provider); `default` and `generic`
//! enable it, so every dist build ships versioning (XO, 15 November 2026, once #2500 closed S6.25's durability gate).

use nv_stx_errors::{NvStxError, err};
use nv_stx_extension_api::version_lifecycle::{
    self as ext, VersionLifecycleProvider, VersioningState,
};
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_object_io::pipeline::versioning::{
    DefaultRetention, DeleteDisposition, LegalHold, LockConfig, LockOwner, PublicVersion,
    PublishDisposition, QualifiedTime, Retention, RetentionMode, RetentionPeriod, RuleRetention,
    Supersede, VersionPolicy,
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
    fn admit_legal_hold(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        self.0.admit_legal_hold(bucket_lock)
    }
    // S4.6 Object Lock slice 2: the bucket's configuration, passed through unread
    fn lock_config(&self, bucket_lock: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        self.0
            .lock_config(bucket_lock)
            .map(|c| c.map(|c| config_from_ext(&c)))
    }
    fn admit_lock_config_change(
        &self,
        bucket_lock: Option<&[u8]>,
        state: Versioning,
    ) -> Result<(), NvStxError> {
        self.0
            .admit_lock_config_change(bucket_lock, state_of(state))
    }
    fn set_lock_config(
        &self,
        bucket_lock: Option<&[u8]>,
        next: &LockConfig,
    ) -> Result<Vec<u8>, NvStxError> {
        self.0.set_lock_config(bucket_lock, &config_to_ext(next))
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
    fn admit_retention(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        self.0.admit_retention(bucket_lock)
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
    fn admit_removal_with(
        &self,
        lock: Option<&[u8]>,
        bypass_governance: bool,
    ) -> Result<(), NvStxError> {
        self.0.admit_removal_with(lock, bypass_governance)
    }
    // S4.6 Object Lock slice 2 step 2d: the default rule at publication, passed through (pure, 7(iii))
    fn effective_retention(
        &self,
        bucket_lock: Option<&[u8]>,
        now: Option<QualifiedTime>,
    ) -> Result<Option<RuleRetention>, NvStxError> {
        let now = now.map(|t| ext::QualifiedTime {
            lower_ms: t.lower_ms,
            upper_ms: t.upper_ms,
        });
        self.0.effective_retention(bucket_lock, now).map(|r| {
            r.map(|r| RuleRetention {
                mode: match r.mode {
                    ext::RetentionMode::Governance => RetentionMode::Governance,
                    ext::RetentionMode::Compliance => RetentionMode::Compliance,
                },
                retain_until_ms: r.retain_until_ms,
            })
        })
    }
}

/// SEAM-05 W1 for a PutObject (S4.6 Object Lock slice 2 step 2d, owner ruling nv-stx-8c 7(i)): the bucket's default
/// retention rule judged on field 64 as the `Dispatch`'s view read it from 0x03 (storage's own read; the lb never sees
/// it), with this publication's time sample, before `Accepted`, so a refused PUT stages nothing. A request with no view
/// or no bucket judges no field 64 (its admission is refused elsewhere). G11 at publication stays authoritative.
///
/// # Errors
/// As object-io's `default_retention_gate`: `LK_TIME_UNQUALIFIED` for a rule (no build has qualified time), and the
/// fail-closed refusals of a lock-enabled bucket with no, an unavailable or another provider.
// The exec server compiles under `data-path` (main's product default), so W1 does too
#[cfg(feature = "data-path")]
pub(crate) fn admit_put_retention(
    policy: Option<&dyn VersionPolicy>,
    view: Option<&super::bed_authority::ExecView>,
) -> Result<(), NvStxError> {
    nv_stx_object_io::pipeline::versioning::default_retention_gate(
        policy,
        view.map_or(&[][..], super::bed_authority::ExecView::bucket_lock),
        super::put::retention_time_sample(),
    )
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

fn config_from_ext(c: &ext::LockConfig) -> LockConfig {
    LockConfig {
        default_retention: c.default_retention.map(|r| DefaultRetention {
            mode: match r.mode {
                ext::RetentionMode::Governance => RetentionMode::Governance,
                ext::RetentionMode::Compliance => RetentionMode::Compliance,
            },
            period: match r.period {
                ext::RetentionPeriod::Days(n) => RetentionPeriod::Days(n),
                ext::RetentionPeriod::Years(n) => RetentionPeriod::Years(n),
            },
        }),
    }
}

fn config_to_ext(c: &LockConfig) -> ext::LockConfig {
    ext::LockConfig {
        default_retention: c.default_retention.map(|r| ext::DefaultRetention {
            mode: match r.mode {
                RetentionMode::Governance => ext::RetentionMode::Governance,
                RetentionMode::Compliance => ext::RetentionMode::Compliance,
            },
            period: match r.period {
                RetentionPeriod::Days(n) => ext::RetentionPeriod::Days(n),
                RetentionPeriod::Years(n) => ext::RetentionPeriod::Years(n),
            },
        }),
    }
}

#[cfg(feature = "provider-version-lifecycle")]
static INSTALLED: Adapter = Adapter(&nv_stx_version_lifecycle_reference::PROVIDER);

/// The node's installed version-lifecycle provider: the reference provider under `provider-version-lifecycle`, none
/// otherwise.
pub(crate) fn installed() -> Option<&'static dyn VersionLifecycleProvider> {
    policy().map(|a| a.0)
}

/// S4.6 (Rob, q140, 15 Nov 2026): `[metadata] versioning` ([`crate::config::VERSIONING_KEY`]), set once at start
/// before any request; on until then.
static ENABLED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);

/// The start path's one write of the node's versioning switch.
pub(crate) fn set_enabled(on: bool) {
    ENABLED.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// The installed provider as object-io asks it (`PublishRequest.versioning`, `DeleteRequest.versioning`).
pub(crate) fn policy() -> Option<&'static Adapter> {
    policy_for(ENABLED.load(core::sync::atomic::Ordering::Relaxed))
}

/// [`policy`] under the switch `enabled`: off binds no provider, so a DELETE takes no stripe fence and a
/// PutBucketVersioning is `ERR_FEATURE_NOT_INSTALLED` (501), as a build without `provider-version-lifecycle`.
fn policy_for(enabled: bool) -> Option<&'static Adapter> {
    if !enabled {
        return None;
    }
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

/// S4.6 Object Lock slice 2: the SEAM-08 wire form of a bucket's configuration (`PUT_LOCK_CONFIG`'s document,
/// `GET_LOCK_CONFIG`'s `BucketDone.object_lock`) as object-io's [`LockConfig`]; `None` for bytes `validate_target`
/// refuses (`nv_stx_rpc::exec::lock_config_well_formed`). The bounds of a rule are the provider's to judge.
pub(crate) fn config_from_wire(b: &[u8]) -> Option<LockConfig> {
    use nv_stx_rpc::exec as wire;
    if !wire::lock_config_well_formed(b) {
        return None;
    }
    let [mode, unit, a, b2, c, d] = *b else {
        return None;
    };
    let amount = u32::from_be_bytes([a, b2, c, d]);
    let default_retention = match (mode, unit) {
        (0, 0) => None,
        (m, u) => Some(DefaultRetention {
            mode: match m {
                wire::LOCK_MODE_GOVERNANCE => RetentionMode::Governance,
                wire::LOCK_MODE_COMPLIANCE => RetentionMode::Compliance,
                _ => return None,
            },
            period: match u {
                wire::LOCK_UNIT_DAYS => RetentionPeriod::Days(amount),
                wire::LOCK_UNIT_YEARS => RetentionPeriod::Years(amount),
                _ => return None,
            },
        }),
    };
    Some(LockConfig { default_retention })
}

/// The wire form of `c`, the inverse of [`config_from_wire`].
pub(crate) fn config_to_wire(c: &LockConfig) -> Vec<u8> {
    use nv_stx_rpc::exec as wire;
    let Some(r) = c.default_retention else {
        return vec![0; wire::LOCK_CONFIG_LEN];
    };
    let mode = match r.mode {
        RetentionMode::Governance => wire::LOCK_MODE_GOVERNANCE,
        RetentionMode::Compliance => wire::LOCK_MODE_COMPLIANCE,
    };
    let (unit, amount) = match r.period {
        RetentionPeriod::Days(n) => (wire::LOCK_UNIT_DAYS, n),
        RetentionPeriod::Years(n) => (wire::LOCK_UNIT_YEARS, n),
    };
    let mut out = vec![mode, unit];
    out.extend_from_slice(&amount.to_be_bytes());
    out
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

    /// S4.6 (XO, 15 November 2026): the default and generic builds install the reference provider (`main.rs`
    /// `version_lifecycle_is_in_every_release_set` holds both sets to it), so this build decides a versioning write and
    /// hands object-io the provider for PUT (`put::version_policy`, the release gate) and DELETE alike. DENY pair: with
    /// no provider (a build without the feature) a versioning write is still 501 NotImplemented, never a default.
    #[cfg(feature = "provider-version-lifecycle")]
    #[test]
    fn the_default_build_installs_the_provider_and_none_is_501() {
        assert!(installed().is_some());
        assert!(decider(installed()).is_ok());
        assert!(object_policy().is_some());
        assert!(super::super::put::version_policy().is_some());
        let e = decider(None).err().unwrap();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
        assert_eq!(to_s3(&e, S3Resource::Bucket).http, 501);
    }

    /// S4.6 (Rob, q140, 15 November 2026): `[metadata] versioning = "off"` binds no provider, so object-io gets
    /// `versioning: None` (its DELETE takes no stripe fence, object-io
    /// `a_delete_with_no_provider_reads_no_stripe_even_when_stale`) and a PutBucketVersioning is 501, as in a build
    /// without the feature. ON (absent or `on`, the start default): the installed provider decides, as before.
    #[test]
    fn versioning_off_binds_no_provider_and_refuses_a_versioning_write() {
        // DENY (off): no policy for PUT or DELETE, and the versioning write is 501 NotImplemented
        assert!(policy_for(false).is_none());
        let e = decider(policy_for(false).map(|a| a.0)).err().unwrap();
        assert_eq!(e.code(), err::ERR_FEATURE_NOT_INSTALLED);
        assert_eq!(to_s3(&e, S3Resource::Bucket).http, 501);
        // ALLOW (on): the start default, and the installed provider decides
        assert!(ENABLED.load(core::sync::atomic::Ordering::Relaxed));
        #[cfg(feature = "provider-version-lifecycle")]
        {
            assert!(policy_for(true).is_some());
            assert!(decider(policy_for(true).map(|a| a.0)).is_ok());
            assert!(policy().is_some());
        }
    }

    /// S4.6 (XO, 15 November 2026), security-relevant: the default build versions a bucket and deletes a named version
    /// under GOVERNANCE only with the bypass, through the SHIPPED provider (no test-bound policy), on the same object-io
    /// gates a PutBucketVersioning, a PUT and a DELETE ?versionId run. ALLOW: a lock-enabled bucket goes Enabled, a PUT
    /// publishes a versioned version, a GOVERNANCE retention is set on it, and the version DELETE with the bypass passes
    /// the removal gate. DENY: the same DELETE without the bypass is `LK_RETENTION_ACTIVE`; COMPLIANCE refuses even with
    /// the bypass (`LK_COMPLIANCE_IMMUTABLE`); a legal hold refuses even with the bypass (`LK_LEGAL_HOLD_ACTIVE`).
    #[cfg(feature = "provider-version-lifecycle")]
    #[test]
    fn the_default_build_versions_a_bucket_and_deletes_a_governance_version_only_with_the_bypass() {
        use nv_stx_errors::lk;
        use nv_stx_locks::UnixMillis;
        use nv_stx_object_io::pipeline::versioning::{
            admit_versioning_change, lock_enabled_at_create, publish_disposition, removal_gate,
            with_legal_hold, with_retention,
        };
        let p: &dyn VersionPolicy =
            object_policy().expect("the default build installs the provider");
        assert!(
            decider(installed()).is_ok(),
            "PutBucketVersioning is decided, not 501"
        );
        // a bucket created with Object Lock (S3: versioning Enabled with it), then versioned
        let bucket64 = lock_enabled_at_create(Some(p)).unwrap();
        admit_versioning_change(true, Versioning::Enabled).unwrap();
        let d = publish_disposition(Some(p), Versioning::Enabled as i32).unwrap();
        assert_eq!(
            d.version,
            PublicVersion::Versioned,
            "a PUT into an Enabled bucket makes a versioned version"
        );
        let until = UnixMillis::from_millis(4_102_444_800_000); // 2100: far in the future
        let governed = with_retention(
            Some(p),
            &bucket64,
            &[],
            Some(Retention {
                mode: RetentionMode::Governance,
                retain_until: until,
            }),
        )
        .unwrap();
        // DENY: no bypass
        let e = removal_gate(Some(p), &governed, false).unwrap_err();
        assert_eq!(e.code(), lk::LK_RETENTION_ACTIVE);
        // ALLOW: the version DELETE whose token holds RETENTION_BYPASS
        removal_gate(Some(p), &governed, true).unwrap();
        // DENY: a legal hold beside the GOVERNANCE retention holds even with the bypass
        let held = with_legal_hold(Some(p), &bucket64, &governed, LegalHold::On).unwrap();
        let e = removal_gate(Some(p), &held, true).unwrap_err();
        assert_eq!(e.code(), lk::LK_LEGAL_HOLD_ACTIVE);
        // DENY: COMPLIANCE, bypass or not
        let compliant = with_retention(
            Some(p),
            &bucket64,
            &[],
            Some(Retention {
                mode: RetentionMode::Compliance,
                retain_until: until,
            }),
        )
        .unwrap();
        for bypass in [false, true] {
            let e = removal_gate(Some(p), &compliant, bypass).unwrap_err();
            assert_eq!(e.code(), lk::LK_COMPLIANCE_IMMUTABLE, "bypass {bypass}");
        }
    }

    /// S4.6: installing the provider changes nothing for an unversioned bucket. Its PUT and key DELETE get the same
    /// decision with the provider as without one (object-io's no-provider answers), so an unversioned bucket's objects
    /// behave as on a build without the feature.
    #[cfg(feature = "provider-version-lifecycle")]
    #[test]
    fn an_unversioned_bucket_decides_as_with_no_provider() {
        use nv_stx_object_io::pipeline::versioning::{delete_disposition, publish_disposition};
        let p = object_policy().unwrap();
        let unversioned = Versioning::Unversioned as i32;
        assert_eq!(
            publish_disposition(Some(p), unversioned).unwrap(),
            publish_disposition(None, unversioned).unwrap()
        );
        assert_eq!(
            delete_disposition(Some(p), unversioned).unwrap(),
            delete_disposition(None, unversioned).unwrap()
        );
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

    /// S4.6 Object Lock slice 2. The adapter passes the bucket's bytes through unread and the provider's fail-closed
    /// defaults unchanged. ALLOW: no attachment is no configuration. DENY: a provider keeping no lock state refuses a
    /// present attachment, every configuration write and every hold (`ERR_FEATURE_NOT_INSTALLED`).
    #[test]
    fn the_adapter_passes_the_fail_closed_lock_defaults_through() {
        static UP: Double = Double { up: true };
        let a = Adapter(&UP);
        assert_eq!(a.lock_config(None).unwrap(), None);
        let next = LockConfig {
            default_retention: None,
        };
        for b in [None, Some(&[0xB1, 0, 0, 0, 0, 0, 0][..])] {
            assert_eq!(
                a.admit_legal_hold(b).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
            assert_eq!(
                a.admit_lock_config_change(b, Versioning::Enabled)
                    .unwrap_err()
                    .code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
            assert_eq!(
                a.set_lock_config(b, &next).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
        }
        assert_eq!(
            a.lock_config(Some(&[0xB1, 0, 0, 0, 0, 0, 0]))
                .unwrap_err()
                .code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
    }

    /// The configuration maps both ways without loss, every mode and unit.
    #[test]
    fn the_lock_configuration_maps_both_ways() {
        let mut all = vec![LockConfig {
            default_retention: None,
        }];
        for mode in [RetentionMode::Governance, RetentionMode::Compliance] {
            for period in [RetentionPeriod::Days(7), RetentionPeriod::Years(3)] {
                all.push(LockConfig {
                    default_retention: Some(DefaultRetention { mode, period }),
                });
            }
        }
        for c in all {
            assert_eq!(config_from_ext(&config_to_ext(&c)), c);
        }
    }

    /// S4.6 Object Lock slice 2: the SEAM-08 wire form. ALLOW: no rule (six zero bytes), each mode and unit, and the
    /// largest amount round-trip, with the documented bytes. DENY: every form `validate_target` refuses reads as `None`,
    /// never as a default configuration.
    #[test]
    fn the_wire_configuration_maps_both_ways_and_refuses_the_rest() {
        let none = LockConfig {
            default_retention: None,
        };
        assert_eq!(config_to_wire(&none), vec![0; 6]);
        assert_eq!(config_from_wire(&[0; 6]), Some(none));
        let gov = LockConfig {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Governance,
                period: RetentionPeriod::Days(30),
            }),
        };
        assert_eq!(config_to_wire(&gov), vec![1, 1, 0, 0, 0, 30]);
        for c in [
            gov,
            LockConfig {
                default_retention: Some(DefaultRetention {
                    mode: RetentionMode::Compliance,
                    period: RetentionPeriod::Years(u32::MAX),
                }),
            },
        ] {
            assert_eq!(config_from_wire(&config_to_wire(&c)), Some(c));
        }
        for bad in [
            &[][..],
            &[0; 5],
            &[0; 7],
            &[1, 1, 0, 0, 0, 0],
            &[3, 1, 0, 0, 0, 1],
            &[1, 3, 0, 0, 0, 1],
            &[0, 1, 0, 0, 0, 1],
        ] {
            assert_eq!(config_from_wire(bad), None, "{bad:?}");
        }
    }

    /// The feature build: the reference provider's configuration through the adapter. ALLOW: enabling an Enabled
    /// bucket, then reading the rule back, then a hold admitted. DENY: enabling a Suspended bucket and a hold in a
    /// bucket that is not lock-enabled (`LK_OBJECT_LOCK_NOT_ENABLED`).
    #[cfg(feature = "provider-version-lifecycle")]
    #[test]
    fn the_reference_provider_keeps_the_configuration_through_the_adapter() {
        let a = policy().unwrap();
        let rule = LockConfig {
            default_retention: Some(DefaultRetention {
                mode: RetentionMode::Compliance,
                period: RetentionPeriod::Days(30),
            }),
        };
        assert!(
            a.admit_lock_config_change(None, Versioning::Enabled)
                .is_ok()
        );
        let not_enabled = a
            .admit_lock_config_change(None, Versioning::Suspended)
            .unwrap_err();
        assert_eq!(
            not_enabled.code(),
            nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
        );
        let bytes = a.set_lock_config(None, &rule).unwrap();
        assert_eq!(a.lock_config(Some(&bytes)).unwrap(), Some(rule));
        assert!(a.admit_legal_hold(Some(&bytes)).is_ok());
        assert_eq!(
            a.admit_legal_hold(None).unwrap_err().code(),
            nv_stx_errors::lk::LK_OBJECT_LOCK_NOT_ENABLED
        );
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
