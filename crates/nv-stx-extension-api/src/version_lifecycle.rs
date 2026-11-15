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

use nv_stx_errors::{NvStxError, err};
use nv_stx_types::ProviderRef;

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

/// The public version a publication or a delete marker takes (the SEAM-02 `PublicVersionId` variant).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicVersion {
    /// `null`: the key's one null version, which the next null publication replaces.
    Null,
    /// A version ID of its own, kept as a noncurrent version when superseded.
    Versioned,
}

/// What a superseded version becomes when a new one is published (S4.6 slice 2, SEAM-05 `destructive_gate`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supersede {
    /// The previous current version is handed to reclamation (an unversioned overwrite).
    Previous,
    /// Only the key's previous null version is handed to reclamation; a Versioned one stays noncurrent.
    NullOnly,
    /// Nothing is reclaimed: every previous version stays noncurrent.
    Nothing,
}

/// The provider's decision for one publication in a bucket of a given state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishDisposition {
    /// The new version's public version.
    pub version: PublicVersion,
    /// What happens to what it supersedes.
    pub supersede: Supersede,
}

/// The provider's decision for one key DELETE (no `versionId`) in a bucket of a given state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteDisposition {
    /// The current version is removed (an unversioned bucket).
    RemoveCurrent,
    /// A delete marker of this public version becomes current; a `Null` marker replaces the null version.
    Marker(PublicVersion),
}

/// A version's legal hold (S3 `ObjectLockLegalHold` `Status`; S4.6 Object Lock slice 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegalHold {
    /// `OFF`: no hold (a version with no lock state is OFF).
    Off,
    /// `ON`: the version is never removed while it lasts (SEAM-06 INV-LK-25).
    On,
}

/// A retention mode (S3 `ObjectLockRetention` `Mode`; SEAM-06 §3.14.1). COMPLIANCE is the stronger.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RetentionMode {
    /// `GOVERNANCE`: weakened only with the bypass permission and header.
    Governance,
    /// `COMPLIANCE`: never weakened while active.
    Compliance,
}

/// A version's retention (S3 `ObjectLockRetention`; S4.6 Object Lock retention).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockRetention {
    /// The mode.
    pub mode: RetentionMode,
    /// `RetainUntilDate`, Unix milliseconds (absolute).
    pub retain_until_ms: i64,
}

/// Who owns the lock state a provider writes on versions: the SEAM-02 `ProviderAttachment` header core wraps the
/// provider's bytes in (ObjectVersion field 64, SEAM-03 R5). Core routes the bytes by it alone and never reads them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockOwner {
    /// The provider release.
    pub provider: ProviderRef,
    /// The provider's schema number for its bytes (non-zero).
    pub schema: u16,
}

/// A default retention period: `Days` or `Years` (the provider checks the bounds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionPeriod {
    /// `Days`.
    Days(u32),
    /// `Years`.
    Years(u32),
}

/// A bucket's default retention: S3 `Rule/DefaultRetention`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultRetention {
    /// The mode new versions get.
    pub mode: RetentionMode,
    /// How long from their creation.
    pub period: RetentionPeriod,
}

/// A bucket's Object Lock configuration (S3 `ObjectLockConfiguration`). There is no "disabled" value: the bucket's
/// attachment being present is what makes it lock-enabled, and once present it stays (owner rulings D2/D3, 10 November
/// 2026).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockConfig {
    /// The default rule; `None`: lock-enabled with no default retention.
    pub default_retention: Option<DefaultRetention>,
}

/// A qualified time sample: SEAM-06 `QualifiedNow`'s interval in Unix milliseconds (`lower_ms <= upper_ms`). Core
/// builds one only from `TrustedTime::now()` while time is `Qualified`, once per publication, before the publication
/// transaction (owner ruling nv-stx-8c 7(iii), 10 November 2026); no build has one today, so core passes `None`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QualifiedTime {
    /// The earliest the true time can be.
    pub lower_ms: u64,
    /// The latest the true time can be (a default retention runs from here, SEAM-06 §3.14.2).
    pub upper_ms: u64,
}

/// The retention a new version takes from its bucket's default rule (S3 `ObjectLockRetention`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Retention {
    /// The rule's mode.
    pub mode: RetentionMode,
    /// The instant the retention runs to, Unix milliseconds.
    pub retain_until_ms: u64,
}

fn not_installed() -> NvStxError {
    NvStxError::builder(err::ERR_FEATURE_NOT_INSTALLED).build()
}

/// A version-lifecycle provider: the authority on a bucket's versioning changes.
///
/// Every method is a pure, synchronous decision over its arguments: no I/O, no clock, no lock, no allocation that can
/// block. The kernel calls `admit_change`, `on_publish` and `on_delete` inside the metadata transaction (SEAM-16
/// INV-EXT-17 forbids plugin, worker and remote calls there; a statically linked provider's pure call is neither, XO
/// ruling Q1 of 9 November 2026), so a method that did I/O would hold the transaction open on it.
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

    /// The publication coupling (SEAM-05 `destructive_gate`, S4.6 slice 2): how a publication in a bucket of `state`
    /// is versioned and what it supersedes.
    fn on_publish(&self, state: VersioningState) -> PublishDisposition;

    /// How a key DELETE in a bucket of `state` is carried out.
    fn on_delete(&self, state: VersioningState) -> DeleteDisposition;

    /// Whether this provider writes a SEAM-02 `ProviderAttachment` (ObjectVersion field 64) on each version. The
    /// kernel enforces both directions at publication: a provider that declares one gets exactly one written, and
    /// field 64 is absent otherwise (SEAM-03 R5, nv-stx5's ruling of 9 November 2026). A versioning-only provider
    /// has nothing per version to carry and declares none.
    fn writes_attachment(&self) -> bool;

    // ---- S4.6 Object Lock slice 1: legal hold (SEAM-03 R5 lazy attachment, nv-stx5's and nv-stx's approval) ----
    //
    // A provider that keeps lock state writes it only when a lock setting changes, never at publication: a version
    // with no field 64 has no lock state (legal hold OFF). `lock` below is the provider's own bytes from the version's
    // attachment (`None`: absent); core passes them through and never interprets them (SEAM-02 INV-DM-46). Each method
    // is pure, as above. The defaults are a provider that keeps no lock state: no owner, every write refused
    // `ERR_FEATURE_NOT_INSTALLED`, and only a version without lock state removable.

    /// The owner of the lock state this provider writes; `None`: it keeps none, and legal hold is not served.
    fn lock_owner(&self) -> Option<LockOwner> {
        None
    }

    /// Admits placing a legal hold in a bucket whose Object Lock configuration is `bucket_lock` (the provider's own
    /// bytes from the bucket's attachment, BucketRecord field 64; `None`: absent, the bucket is not lock-enabled), or
    /// refuses it with the registered error the client sees (`LK_OBJECT_LOCK_NOT_ENABLED` for `None`). A hold is
    /// admitted only in a lock-enabled bucket (owner ruling nv-stx6 condition 4, 10 November 2026). Core never asks it
    /// to clear one: clearing is always admitted.
    ///
    /// # Errors
    /// The provider's refusal.
    fn admit_legal_hold(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        let _ = bucket_lock;
        Err(not_installed())
    }

    /// The legal hold `lock` records.
    ///
    /// # Errors
    /// Bytes this provider cannot read.
    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        match lock {
            None => Ok(LegalHold::Off),
            Some(_) => Err(not_installed()),
        }
    }

    /// The lock state after setting the legal hold to `hold`: `None` when no lock state is left (core then removes
    /// field 64; never zero bytes, R5 condition 4).
    ///
    /// # Errors
    /// Bytes this provider cannot read.
    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let _ = (lock, hold);
        Err(not_installed())
    }

    // ---- S4.6 Object Lock retention (PutObjectRetention) ----
    //
    // The provider keeps a version's retention in the same lock state. Core decides every change by SEAM-06 §3.14.2
    // (nv-stx-locks `retention::evaluate_retention_change`, against qualified time); the provider admits the bucket
    // and stores what core decided.

    /// Admits setting a retention in a bucket whose Object Lock configuration is `bucket_lock` (as for
    /// [`Self::admit_legal_hold`]: the provider's own bytes of BucketRecord field 64; `None`: the bucket is not
    /// lock-enabled), or refuses it with the registered error the client sees (`LK_OBJECT_LOCK_NOT_ENABLED` for
    /// `None`). S3: a retention needs Object Lock enabled on the bucket (S4.6 slice 2, XO ruling 12 November 2026).
    /// Core never asks it to remove one.
    ///
    /// # Errors
    /// The provider's refusal.
    fn admit_retention(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        let _ = bucket_lock;
        Err(not_installed())
    }

    /// The retention `lock` records (`None`: none).
    ///
    /// # Errors
    /// Bytes this provider cannot read.
    fn retention(&self, lock: Option<&[u8]>) -> Result<Option<LockRetention>, NvStxError> {
        match lock {
            None => Ok(None),
            Some(_) => Err(not_installed()),
        }
    }

    /// The lock state after setting the retention to `retention` (`None` removes it), keeping the legal hold:
    /// `None` when no lock state is left.
    ///
    /// # Errors
    /// Bytes this provider cannot read.
    fn set_retention(
        &self,
        lock: Option<&[u8]>,
        retention: Option<LockRetention>,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let _ = (lock, retention);
        Err(not_installed())
    }

    /// SEAM-05 `destructive_gate` for removing one version whose lock state is `lock`: `Ok` only if nothing protects
    /// it (SEAM-06 §3.14: a legal hold ON is `LK_LEGAL_HOLD_ACTIVE`, whatever any bypass says). It is given no time,
    /// so a provider that keeps retention refuses every version carrying one (expiry needs qualified time, which a
    /// later slice brings; until then a retained version is never removed, the safe side).
    ///
    /// # Errors
    /// The protection that refuses the removal.
    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        match lock {
            None => Ok(()),
            Some(_) => Err(not_installed()),
        }
    }

    /// [`Self::admit_removal`] for a version DELETE whose verified token holds `RETENTION_BYPASS` when
    /// `bypass_governance` is set (SEAM-06 §3.14.2: `s3:BypassGovernanceRetention` allowed and the header sent). A
    /// GOVERNANCE retention then does not protect the version; a legal hold ON and a COMPLIANCE retention still do
    /// (SEAM-06 §3.14). The default ignores the bypass, the safe side for a provider that does not implement it.
    ///
    /// # Errors
    /// As [`Self::admit_removal`].
    fn admit_removal_with(
        &self,
        lock: Option<&[u8]>,
        bypass_governance: bool,
    ) -> Result<(), NvStxError> {
        let _ = bypass_governance;
        self.admit_removal(lock)
    }

    // ---- S4.6 Object Lock slice 2: the bucket's Object Lock configuration (owner rulings of 10 November 2026) ----
    //
    // The configuration is the provider's own bytes in the bucket's attachment (BucketRecord field 64, wrapped by core
    // in the `lock_owner()` header). `bucket_lock` is those bytes (`None`: absent, not lock-enabled). Each method is
    // pure (nv-stx6 condition 1). The defaults fail closed (condition 2): with an attachment present they refuse, never
    // reading it as "no lock".

    /// The configuration `bucket_lock` records: `None` only when there is no attachment.
    ///
    /// # Errors
    /// Bytes this provider cannot read; with the default, every attachment.
    fn lock_config(&self, bucket_lock: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        match bucket_lock {
            None => Ok(None),
            Some(_) => Err(not_installed()),
        }
    }

    /// Admits replacing the bucket's configuration `bucket_lock` (as read in the writing transaction) in a bucket of
    /// versioning `state`. Monotonic: a bucket becomes lock-enabled and stays so (there is no "disabled" value to move
    /// to), and the provider decides which buckets may become lock-enabled.
    ///
    /// # Errors
    /// The provider's refusal; with the default, every change.
    fn admit_lock_config_change(
        &self,
        bucket_lock: Option<&[u8]>,
        state: VersioningState,
    ) -> Result<(), NvStxError> {
        let _ = (bucket_lock, state);
        Err(not_installed())
    }

    /// The whole new configuration bytes after setting `next` over `bucket_lock`: non-empty and at most 1,024 bytes
    /// (SEAM-02 §3.13d payload bound). Core wraps them in the `lock_owner()` header and writes them in the same
    /// transaction as the BucketRecord rewrite (nv-stx6 condition 3).
    ///
    /// # Errors
    /// Bytes this provider cannot read, or a `next` it refuses; with the default, every call.
    fn set_lock_config(
        &self,
        bucket_lock: Option<&[u8]>,
        next: &LockConfig,
    ) -> Result<Vec<u8>, NvStxError> {
        let _ = (bucket_lock, next);
        Err(not_installed())
    }

    // ---- S4.6 Object Lock slice 2 step 2d: the default rule at publication (owner ruling nv-stx-8c 7, 10 November
    // 2026) ----

    /// The retention a version published now into a bucket whose configuration is `bucket_lock` takes, judged with
    /// the qualified time sample `now` (`None`: time is not qualified). Pure over its two arguments (7(iii), SEAM-16
    /// INV-EXT-17): core calls it inside the publication transaction on the configuration that transaction read.
    ///
    /// - No attachment: `Ok(None)`. An attachment with no default rule: `Ok(None)`.
    /// - A rule and no qualified time: `LK_TIME_UNQUALIFIED`, never `Ok(None)`: the version is not published
    ///   unprotected (SEAM-06 §3.14.2 needs "now" for a default; OD-LK-07 interim).
    /// - A rule with qualified time: the provider's decision. Per-version retention is deferred, so core writes no
    ///   retention state and refuses any `Some` it is given.
    ///
    /// The default fails closed (nv-stx6 condition 2): `Ok(None)` only with no attachment; with one, refused.
    ///
    /// # Errors
    /// `LK_TIME_UNQUALIFIED` as above; bytes this provider cannot read; with the default, every attachment.
    fn effective_retention(
        &self,
        bucket_lock: Option<&[u8]>,
        now: Option<QualifiedTime>,
    ) -> Result<Option<Retention>, NvStxError> {
        let _ = now;
        match bucket_lock {
            None => Ok(None),
            Some(_) => Err(not_installed()),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// A provider that overrides none of the lock methods.
    struct Bare;
    impl VersionLifecycleProvider for Bare {
        fn available(&self) -> bool {
            true
        }
        fn admit_change(&self, _: VersioningState, _: VersioningState) -> Result<(), NvStxError> {
            Ok(())
        }
        fn on_publish(&self, _: VersioningState) -> PublishDisposition {
            PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::Previous,
            }
        }
        fn on_delete(&self, _: VersioningState) -> DeleteDisposition {
            DeleteDisposition::RemoveCurrent
        }
        fn writes_attachment(&self) -> bool {
            false
        }
    }

    /// nv-stx6 condition 2 (10 November 2026): the defaults fail closed. ALLOW: no attachment reads as no
    /// configuration. DENY: an attachment present is never read as "no lock" (refused), and every write and every
    /// hold placement is refused `ERR_FEATURE_NOT_INSTALLED`.
    #[test]
    fn the_lock_defaults_fail_closed() {
        let p = Bare;
        assert_eq!(p.lock_config(None).unwrap(), None);
        let some: &[u8] = &[0xB1, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            p.lock_config(Some(some)).unwrap_err().code(),
            err::ERR_FEATURE_NOT_INSTALLED
        );
        let next = LockConfig {
            default_retention: None,
        };
        for b in [None, Some(some)] {
            assert_eq!(
                p.admit_lock_config_change(b, VersioningState::Enabled)
                    .unwrap_err()
                    .code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
            assert_eq!(
                p.set_lock_config(b, &next).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
            assert_eq!(
                p.admit_legal_hold(b).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
        }
        // S4.6 Object Lock slice 2 step 2d: the default rule's decision fails closed the same way. ALLOW: no
        // attachment is no retention, with or without time. DENY: an attachment is refused, never "no retention"
        let t = QualifiedTime {
            lower_ms: 1,
            upper_ms: 2,
        };
        for now in [None, Some(t)] {
            assert_eq!(p.effective_retention(None, now).unwrap(), None);
            assert_eq!(
                p.effective_retention(Some(some), now).unwrap_err().code(),
                err::ERR_FEATURE_NOT_INSTALLED
            );
        }
    }

    /// XO ruling Q1: the trait has no async or I/O surface. The oracle is this file's own text, outside the tests:
    /// no `async`, no `Future`, and no I/O, clock, thread or sync module (the methods are plain `fn`s by their
    /// signatures, which the compiler checks).
    #[test]
    fn the_trait_has_no_async_or_io_surface() {
        let src = include_str!("version_lifecycle.rs");
        let code = src.split("#[cfg(test)]").next().unwrap_or(src);
        for banned in [
            "async",
            "Future",
            "std::io",
            "std::fs",
            "std::net",
            "std::time",
            "std::thread",
            "std::sync",
            "tokio",
        ] {
            assert!(
                !code.contains(banned),
                "the trait's surface names `{banned}`"
            );
        }
    }
}
