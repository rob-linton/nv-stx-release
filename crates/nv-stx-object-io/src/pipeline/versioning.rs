//! S4.6 slice 2: the publication coupling of a bucket's versioning (SEAM-05 `destructive_gate`).
//!
//! S3-visible versioning is a SEAM-16 version-lifecycle provider, never core (operator directive of 3 November 2026).
//! Core reads the bucket's stored state inside the publication or DELETE transaction and asks the bound provider what
//! to do; it never decides a versioned outcome itself. With no provider bound only an unversioned bucket is served,
//! exactly as before slice 2: a stored Enabled or Suspended state then fails closed with `ERR_FEATURE_NOT_INSTALLED`
//! (S3 501), never a default.
//!
//! The policy is a pure, synchronous decision (SEAM-05 INV-IO-05, as [`super::publication::PublishGate`]): it reads
//! nothing and does bounded CPU work, so calling it inside the transaction holds nothing open on I/O (SEAM-16
//! INV-EXT-17, XO ruling Q1 of 9 November 2026). object-io takes it as this trait, not the SEAM-16 one, so it keeps no
//! edge to `nv-stx-extension-api`; nv-stx-storage adapts its installed provider.

use nv_stx_errors::{NvStxError, err};
pub use nv_stx_locks::retention::{Mode as RetentionMode, Retention};
use nv_stx_metadata::records::policy_state::Versioning;
use nv_stx_types::{Cbe, ProviderAttachment, ProviderRef};

const ORIGIN: &str = "nv-stx-object-io/pipeline.versioning";

/// The public version a publication or a delete marker takes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PublicVersion {
    /// `null` (`PublicVersionKind::Null`): the key's one null version, which the next null publication replaces.
    Null,
    /// A version ID of its own (`PublicVersionKind::Versioned`).
    Versioned,
}

/// What a publication supersedes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Supersede {
    /// The previous current version goes to reclamation (an unversioned overwrite).
    Previous,
    /// Only the key's previous null version goes to reclamation; a Versioned one stays noncurrent.
    NullOnly,
    /// Nothing goes to reclamation.
    Nothing,
}

/// One publication's versioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PublishDisposition {
    /// The new version's public version.
    pub version: PublicVersion,
    /// What it supersedes.
    pub supersede: Supersede,
}

/// One key DELETE's versioning.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DeleteDisposition {
    /// The current version is removed (an unversioned bucket).
    RemoveCurrent,
    /// A delete marker of this public version becomes current.
    Marker(PublicVersion),
}

/// The unversioned row: what every publication and DELETE did before slice 2, and what they do with no provider.
pub const UNVERSIONED_PUBLISH: PublishDisposition = PublishDisposition {
    version: PublicVersion::Null,
    supersede: Supersede::Previous,
};

/// A version's legal hold (S4.6 Object Lock slice 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegalHold {
    /// No hold (a version with no lock state).
    Off,
    /// Held: the version is never removed while it lasts (SEAM-06 INV-LK-25).
    On,
}

/// A default retention period (the provider checks the bounds).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetentionPeriod {
    /// `Days`.
    Days(u32),
    /// `Years`.
    Years(u32),
}

/// A bucket's default retention.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultRetention {
    /// The mode new versions get.
    pub mode: RetentionMode,
    /// How long from their creation.
    pub period: RetentionPeriod,
}

/// A bucket's Object Lock configuration; there is no "disabled" value (field 64 present = lock-enabled, for good).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockConfig {
    /// The default rule, if any.
    pub default_retention: Option<DefaultRetention>,
}

/// A qualified time sample (object-io's mirror of the SEAM-16 type): SEAM-06 `QualifiedNow`'s interval, Unix ms. The
/// caller takes it once per publication, before the transaction (owner ruling nv-stx-8c 7(iii)); `None` everywhere
/// today, as no build has qualified time.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct QualifiedTime {
    /// The earliest the true time can be.
    pub lower_ms: u64,
    /// The latest the true time can be.
    pub upper_ms: u64,
}

/// The retention a new version would take from its bucket's default rule (unlike a version's stored [`Retention`],
/// computed from a time sample's upper bound).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleRetention {
    /// The rule's mode.
    pub mode: RetentionMode,
    /// The instant it runs to, Unix ms.
    pub retain_until_ms: u64,
}

/// The owner of a provider's lock state: the `ProviderAttachment` header core wraps its bytes in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockOwner {
    /// The provider release.
    pub provider: ProviderRef,
    /// Its schema number for the bytes.
    pub schema: u16,
}

/// The bound version-lifecycle provider, as object-io asks it.
///
/// SEAM-05 INV-IO-05: an implementor reads nothing (no TSO, RPC, KMS or clock call) and does bounded CPU work only.
pub trait VersionPolicy: Send + Sync + core::fmt::Debug {
    /// How a publication in a bucket of `state` (never `Unspecified`) is versioned.
    fn on_publish(&self, state: Versioning) -> PublishDisposition;
    /// How a key DELETE in a bucket of `state` (never `Unspecified`) is carried out.
    fn on_delete(&self, state: Versioning) -> DeleteDisposition;
    /// Whether the provider writes a `ProviderAttachment` on each version (SEAM-03 R5).
    fn writes_attachment(&self) -> bool;
    /// Whether the provider can decide now. A bound provider that cannot refuses every publication and DELETE
    /// (`ERR_PROVIDER_UNAVAILABLE`, S3 503), never a default: another node's provider may change the bucket's state.
    fn available(&self) -> bool;

    // S4.6 Object Lock slice 1 (SEAM-03 R5 lazy attachment): `lock` is the provider's own bytes of a version's field 64
    // (`None`: absent). The defaults are a provider that keeps no lock state.

    /// The owner of the lock state the provider writes; `None`: it keeps none.
    fn lock_owner(&self) -> Option<LockOwner> {
        None
    }
    /// Admits placing a legal hold in a bucket whose Object Lock configuration is `bucket_lock` (the provider's bytes
    /// of the bucket's field 64; `None`: not lock-enabled). Never asked to clear one.
    ///
    /// # Errors
    /// The provider's refusal (`LK_OBJECT_LOCK_NOT_ENABLED`); `ERR_FEATURE_NOT_INSTALLED` for one that keeps no lock
    /// state.
    fn admit_legal_hold(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        let _ = bucket_lock;
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// The legal hold `lock` records.
    ///
    /// # Errors
    /// Bytes the provider cannot read.
    fn legal_hold(&self, lock: Option<&[u8]>) -> Result<LegalHold, NvStxError> {
        match lock {
            None => Ok(LegalHold::Off),
            Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        }
    }
    /// The lock state after setting the hold (`None`: none left, field 64 removed).
    ///
    /// # Errors
    /// Bytes the provider cannot read.
    fn set_legal_hold(
        &self,
        lock: Option<&[u8]>,
        hold: LegalHold,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let _ = (lock, hold);
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// Admits setting a retention in a bucket whose Object Lock configuration is `bucket_lock` (as for
    /// [`Self::admit_legal_hold`]; `None`: not lock-enabled). Never asked to remove one.
    ///
    /// # Errors
    /// The provider's refusal (`LK_OBJECT_LOCK_NOT_ENABLED`); `ERR_FEATURE_NOT_INSTALLED` for one that keeps no lock
    /// state.
    fn admit_retention(&self, bucket_lock: Option<&[u8]>) -> Result<(), NvStxError> {
        let _ = bucket_lock;
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// The retention `lock` records (`None`: none).
    ///
    /// # Errors
    /// Bytes the provider cannot read.
    fn retention(&self, lock: Option<&[u8]>) -> Result<Option<Retention>, NvStxError> {
        match lock {
            None => Ok(None),
            Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        }
    }
    /// The lock state after setting the retention (`None` removes it), the legal hold kept (`None`: none left).
    ///
    /// # Errors
    /// Bytes the provider cannot read.
    fn set_retention(
        &self,
        lock: Option<&[u8]>,
        retention: Option<Retention>,
    ) -> Result<Option<Vec<u8>>, NvStxError> {
        let _ = (lock, retention);
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// SEAM-05 `destructive_gate` for one version's removal: `Ok` only if nothing protects it.
    ///
    /// # Errors
    /// The protection that refuses it (`LK_LEGAL_HOLD_ACTIVE`).
    fn admit_removal(&self, lock: Option<&[u8]>) -> Result<(), NvStxError> {
        match lock {
            None => Ok(()),
            Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        }
    }
    /// [`Self::admit_removal`] for a version DELETE whose token holds `RETENTION_BYPASS` when `bypass_governance`
    /// (SEAM-06 §3.14.2): a GOVERNANCE retention then does not protect the version; a legal hold ON and a COMPLIANCE
    /// retention still do. The default ignores the bypass (the safe side).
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

    // S4.6 Object Lock slice 2: the bucket's configuration, the provider's bytes of BucketRecord field 64 (`None`:
    // absent). The defaults fail closed (SEAM-16 nv-stx6 condition 2): an attachment is never read as "no lock".

    /// The configuration `bucket_lock` records (`None` only for no attachment).
    ///
    /// # Errors
    /// Bytes the provider cannot read; `ERR_FEATURE_NOT_INSTALLED` for one that keeps no lock state.
    fn lock_config(&self, bucket_lock: Option<&[u8]>) -> Result<Option<LockConfig>, NvStxError> {
        match bucket_lock {
            None => Ok(None),
            Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        }
    }
    /// Admits replacing `bucket_lock` (read in the writing transaction) in a bucket of `state` (monotonic: once
    /// enabled, enabled).
    ///
    /// # Errors
    /// The provider's refusal (`LK_OBJECT_LOCK_NOT_ENABLED`); `ERR_FEATURE_NOT_INSTALLED` by default.
    fn admit_lock_config_change(
        &self,
        bucket_lock: Option<&[u8]>,
        state: Versioning,
    ) -> Result<(), NvStxError> {
        let _ = (bucket_lock, state);
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// The whole new configuration bytes after setting `next` (non-empty, at most 1,024 bytes).
    ///
    /// # Errors
    /// Bytes the provider cannot read, or a `next` it refuses; `ERR_FEATURE_NOT_INSTALLED` by default.
    fn set_lock_config(
        &self,
        bucket_lock: Option<&[u8]>,
        next: &LockConfig,
    ) -> Result<Vec<u8>, NvStxError> {
        let _ = (bucket_lock, next);
        Err(refuse(err::ERR_FEATURE_NOT_INSTALLED))
    }
    /// The retention a version published now takes under `bucket_lock`'s default rule, judged with `now` (`None`:
    /// unqualified): no attachment or no rule `Ok(None)`; a rule without qualified time `LK_TIME_UNQUALIFIED`.
    ///
    /// # Errors
    /// The provider's refusal; `ERR_FEATURE_NOT_INSTALLED` for any attachment by default (fail closed).
    fn effective_retention(
        &self,
        bucket_lock: Option<&[u8]>,
        now: Option<QualifiedTime>,
    ) -> Result<Option<RuleRetention>, NvStxError> {
        let _ = now;
        match bucket_lock {
            None => Ok(None),
            Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        }
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// The stored state, refusing one no record may hold (SEAM-03 never stores Unspecified).
fn state(stored: i32) -> Result<Versioning, NvStxError> {
    match Versioning::try_from(stored) {
        Ok(Versioning::Unspecified) | Err(_) => Err(refuse(err::ERR_INTERNAL)),
        Ok(v) => Ok(v),
    }
}

/// The provider, if one is bound and it can be honoured: one that declares a `ProviderAttachment` is refused, as no
/// kernel path writes one yet (nv-stx5's ruling: never "declared, none written").
fn bound(policy: Option<&dyn VersionPolicy>) -> Result<Option<&dyn VersionPolicy>, NvStxError> {
    match policy {
        Some(p) if p.writes_attachment() => Err(refuse(err::ERR_INTERNAL)),
        Some(p) if !p.available() => Err(refuse(err::ERR_PROVIDER_UNAVAILABLE)),
        p => Ok(p),
    }
}

/// The disposition of one publication in a bucket whose record holds `stored` (pure).
///
/// # Errors
/// `ERR_FEATURE_NOT_INSTALLED`: a versioned state with no provider bound. `ERR_PROVIDER_UNAVAILABLE`: a bound provider
/// that cannot decide now. `ERR_INTERNAL`: a state no record may hold, or a provider declaring an attachment.
pub fn publish_disposition(
    policy: Option<&dyn VersionPolicy>,
    stored: i32,
) -> Result<PublishDisposition, NvStxError> {
    let s = state(stored)?;
    match (bound(policy)?, s) {
        (Some(p), s) => Ok(p.on_publish(s)),
        (None, Versioning::Unversioned) => Ok(UNVERSIONED_PUBLISH),
        (None, _) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
    }
}

/// The disposition of one key DELETE in a bucket whose record holds `stored` (pure).
///
/// # Errors
/// As [`publish_disposition`].
pub fn delete_disposition(
    policy: Option<&dyn VersionPolicy>,
    stored: i32,
) -> Result<DeleteDisposition, NvStxError> {
    let s = state(stored)?;
    match (bound(policy)?, s) {
        (Some(p), s) => Ok(p.on_delete(s)),
        (None, Versioning::Unversioned) => Ok(DeleteDisposition::RemoveCurrent),
        (None, _) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
    }
}

/// SEAM-03 R5 (nv-stx5's ruling of 9 November 2026), both directions: a version carries field 64 exactly when its
/// provider declares an attachment.
///
/// # Errors
/// `ERR_INTERNAL`: an attachment written without a declaring provider, or none written for one.
pub fn check_attachment(declared: bool, written: &[u8]) -> Result<(), NvStxError> {
    if declared == written.is_empty() {
        return Err(refuse(err::ERR_INTERNAL));
    }
    Ok(())
}

/// The bound provider that keeps lock state, or the refusal: none bound (or one keeping no lock state)
/// `ERR_FEATURE_NOT_INSTALLED`, one unable to decide `ERR_PROVIDER_UNAVAILABLE`.
fn lock_keeper(
    policy: Option<&dyn VersionPolicy>,
) -> Result<(&dyn VersionPolicy, LockOwner), NvStxError> {
    match policy {
        Some(p) if !p.available() => Err(refuse(err::ERR_PROVIDER_UNAVAILABLE)),
        Some(p) => match p.lock_owner() {
            Some(o) => Ok((p, o)),
            None => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
        },
        None => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
    }
}

/// The provider's bytes in a version's or a bucket's field 64 (`None`: absent). SEAM-02 INV-DM-46: core routes the attachment by its
/// provider alone and never reads the bytes; one another provider (or another schema) owns is never passed to this
/// one: `ERR_FEATURE_NOT_INSTALLED`, as for state with no provider bound. A malformed field 64 is `ERR_INTERNAL`
/// (the record codec refuses it before this, R5 condition 4).
fn lock_bytes(owner: &LockOwner, field64: &[u8]) -> Result<Option<Vec<u8>>, NvStxError> {
    if field64.is_empty() {
        return Ok(None);
    }
    let a = ProviderAttachment::from_cbe_slice(field64).map_err(|_| refuse(err::ERR_INTERNAL))?;
    if *a.provider() != owner.provider || a.schema().get() != owner.schema {
        return Err(refuse(err::ERR_FEATURE_NOT_INSTALLED));
    }
    Ok(Some(a.provider_bytes().to_vec()))
}

/// SEAM-05 `destructive_gate` (SEAM-03 R5 condition 3; SEAM-06 INV-LK-26): whether the version whose field 64 is
/// `field64`, read in the removing transaction, may leave the key. A version with no lock state always may; one with
/// lock state only when the bound provider that owns it admits it, told whether the DELETE's verified token holds the
/// GOVERNANCE bypass (`bypass_governance`, SEAM-06 §3.14.2; only a version DELETE's may).
///
/// # Errors
/// The provider's refusal (`LK_LEGAL_HOLD_ACTIVE`); `ERR_FEATURE_NOT_INSTALLED` with no provider owning the state;
/// `ERR_PROVIDER_UNAVAILABLE`; `ERR_INTERNAL` for a malformed field 64.
pub fn removal_gate(
    policy: Option<&dyn VersionPolicy>,
    field64: &[u8],
    bypass_governance: bool,
) -> Result<(), NvStxError> {
    if field64.is_empty() {
        return Ok(());
    }
    let (p, owner) = lock_keeper(policy)?;
    p.admit_removal_with(lock_bytes(&owner, field64)?.as_deref(), bypass_governance)
}

/// (S4.25 task 2; SEAM-06 INV-LK-25/26, SEAM-16 §3.15) The destructive gate of a job's proposed version delete: the
/// version whose field 64 is `field64` is removed only when it has no legal hold and no retention that is not
/// definitely past at `now` (never early: the earliest the true time can be must have reached its retain-until
/// instant). A job never bypasses GOVERNANCE. A retention with no qualified time cannot be judged, so it defers.
///
/// # Errors
/// `LK_LEGAL_HOLD_ACTIVE`; `LK_TIME_UNQUALIFIED` (retryable) for a retention with `now` `None`; `LK_RETENTION_ACTIVE`
/// (GOVERNANCE) or `LK_COMPLIANCE_IMMUTABLE` (COMPLIANCE) for one not definitely past; as [`legal_hold_of`] otherwise.
pub fn removal_gate_at(
    policy: Option<&dyn VersionPolicy>,
    field64: &[u8],
    now: Option<QualifiedTime>,
) -> Result<(), NvStxError> {
    use nv_stx_errors::lk;
    if field64.is_empty() {
        return Ok(());
    }
    if legal_hold_of(policy, field64)? == LegalHold::On {
        return Err(refuse(lk::LK_LEGAL_HOLD_ACTIVE));
    }
    let Some(r) = retention_of(policy, field64)? else {
        return Ok(());
    };
    let Some(now) = now else {
        return Err(refuse(lk::LK_TIME_UNQUALIFIED));
    };
    let until = u64::try_from(r.retain_until.as_millis()).unwrap_or(0);
    if now.lower_ms < until {
        return Err(refuse(match r.mode {
            RetentionMode::Governance => lk::LK_RETENTION_ACTIVE,
            RetentionMode::Compliance => lk::LK_COMPLIANCE_IMMUTABLE,
        }));
    }
    Ok(())
}

/// The legal hold of the version whose field 64 is `field64`.
///
/// # Errors
/// As [`removal_gate`], and the provider's refusal of bytes it cannot read.
pub fn legal_hold_of(
    policy: Option<&dyn VersionPolicy>,
    field64: &[u8],
) -> Result<LegalHold, NvStxError> {
    let (p, owner) = lock_keeper(policy)?;
    p.legal_hold(lock_bytes(&owner, field64)?.as_deref())
}

/// Field 64 of a version after setting its legal hold, in a bucket whose field 64 is `bucket_field64` (R5 condition
/// 4: one valid `ProviderAttachment` of the provider's, or empty = absent; never zero provider bytes).
///
/// Placing a hold is admitted only in a lock-enabled bucket (SEAM-16 nv-stx6 condition 4; nv-stx5 condition 2: core
/// keys on the bucket's field 64 and passes the provider its own bytes). Clearing one is always admitted, so a hold
/// placed earlier can always be released; a present bucket field 64 is still routed by its owner on both (nv-stx6
/// condition 2: another provider's or schema's is refused, never treated as "no lock").
///
/// # Errors
/// As [`legal_hold_of`] (for either field 64), and (placing a hold only) the provider's refusal of the bucket
/// (`LK_OBJECT_LOCK_NOT_ENABLED`).
pub fn with_legal_hold(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
    field64: &[u8],
    hold: LegalHold,
) -> Result<Vec<u8>, NvStxError> {
    let (p, owner) = lock_keeper(policy)?;
    let bucket_lock = lock_bytes(&owner, bucket_field64)?;
    if hold == LegalHold::On {
        // SEAM-06 INV-LK-25: a legal hold is an Object Lock setting, placed only in a lock-enabled bucket
        p.admit_legal_hold(bucket_lock.as_deref())?;
    }
    match p.set_legal_hold(lock_bytes(&owner, field64)?.as_deref(), hold)? {
        None => Ok(Vec::new()),
        Some(bytes) => wrap(&owner, bytes),
    }
}

/// The provider's bytes in its `ProviderAttachment` header, encoded (refused as internal when empty or over the
/// SEAM-02 §3.13d bound: the provider broke its contract).
fn wrap(owner: &LockOwner, bytes: Vec<u8>) -> Result<Vec<u8>, NvStxError> {
    ProviderAttachment::new(owner.provider, owner.schema, bytes)
        .map(|a| a.to_cbe_vec())
        .map_err(|_| refuse(err::ERR_INTERNAL))
}

/// The Object Lock configuration of a bucket whose field 64 is `bucket_field64`: `None` exactly when it is absent (the
/// bucket is not lock-enabled; no provider is needed to say so). A present field 64 needs its owning provider, and a
/// provider that reads it as no configuration is refused (fail closed, SEAM-16 nv-stx6 condition 2).
///
/// # Errors
/// `ERR_FEATURE_NOT_INSTALLED`: no provider keeping lock state, or a field 64 another provider or schema owns.
/// `ERR_PROVIDER_UNAVAILABLE`. `ERR_INTERNAL`: a malformed field 64, or a provider answering `None` for one. The
/// provider's refusal of bytes it cannot read.
pub fn lock_config_of(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
) -> Result<Option<LockConfig>, NvStxError> {
    if bucket_field64.is_empty() {
        return Ok(None);
    }
    let (p, owner) = lock_keeper(policy)?;
    match p.lock_config(lock_bytes(&owner, bucket_field64)?.as_deref())? {
        Some(c) => Ok(Some(c)),
        None => Err(refuse(err::ERR_INTERNAL)),
    }
}

/// The bucket's new field 64 after setting its Object Lock configuration to `next`, in a bucket whose record holds
/// `stored` versioning and `bucket_field64` (both as read in the writing transaction): the provider admits the change
/// (monotonic), gives its whole new bytes, and core wraps them in the provider's header. Never empty: there is no
/// "disabled" configuration (owner rulings D2/D3).
///
/// # Errors
/// As [`lock_config_of`]; the provider's refusal (`LK_OBJECT_LOCK_NOT_ENABLED` for a bucket whose versioning is not
/// Enabled, or a rule it refuses); `ERR_INTERNAL` for a state no record may hold or provider bytes that are empty or
/// over the bound.
pub fn with_lock_config(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
    stored: i32,
    next: &LockConfig,
) -> Result<Vec<u8>, NvStxError> {
    let s = state(stored)?;
    let (p, owner) = lock_keeper(policy)?;
    let current = lock_bytes(&owner, bucket_field64)?;
    p.admit_lock_config_change(current.as_deref(), s)?;
    let bytes = p.set_lock_config(current.as_deref(), next)?;
    wrap(&owner, bytes)
}

/// Field 64 of a bucket CreateBucket makes Object Lock enabled (S3 `x-amz-bucket-object-lock-enabled: true`; S4.6
/// Object Lock slice 2): the provider's configuration with no default rule, for a bucket born versioning Enabled
/// (nv-stx-8c condition 6), exactly as [`with_lock_config`] gives it. No provider keeping lock state, or one unable to
/// decide, refuses: a lock-enabled create is never served as a plain bucket.
///
/// # Errors
/// As [`with_lock_config`]: `ERR_FEATURE_NOT_INSTALLED` (no provider, or one keeping no lock state),
/// `ERR_PROVIDER_UNAVAILABLE`, the provider's refusal.
pub fn lock_enabled_at_create(policy: Option<&dyn VersionPolicy>) -> Result<Vec<u8>, NvStxError> {
    with_lock_config(
        policy,
        &[],
        Versioning::Enabled as i32,
        &LockConfig {
            default_retention: None,
        },
    )
}

/// SEAM-05 G11 for a publication into a bucket whose field 64 is `bucket_field64` (as read in the publishing
/// transaction, or in the admitting view), judged with the time sample `now` taken once before the transaction (`None`:
/// time is not qualified, every build today). S4.6 Object Lock slice 2 step 2d (owner ruling nv-stx-8c 7):
///
/// - An unlocked bucket (no field 64) passes with no provider call: unchanged (7(v)).
/// - A lock-enabled bucket asks its owning provider, pure over (configuration, sample) (7(iii), SEAM-16 INV-EXT-17):
///   no default rule passes; a rule with no qualified time is the provider's `LK_TIME_UNQUALIFIED`.
/// - A provider answering a retention is refused `ERR_FEATURE_NOT_INSTALLED`: per-version retention is deferred, so
///   core never writes retention state and never publishes the version without the retention it would take.
///
/// # Errors
/// `LK_TIME_UNQUALIFIED`; `ERR_FEATURE_NOT_INSTALLED` (no provider keeping lock state, a field 64 another provider or
/// schema owns, a provider without the method, or a retention answered); `ERR_PROVIDER_UNAVAILABLE`; `ERR_INTERNAL`
/// for a malformed field 64; the provider's refusal of bytes it cannot read.
pub fn default_retention_gate(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
    now: Option<QualifiedTime>,
) -> Result<(), NvStxError> {
    if bucket_field64.is_empty() {
        return Ok(());
    }
    // fail closed (SEAM-16 nv-stx6 condition 2): a lock-enabled bucket with no, an unavailable or another provider is
    // refused for a PUT under a possible default rule, never published as "no lock"
    let (p, owner) = lock_keeper(policy)?;
    match p.effective_retention(lock_bytes(&owner, bucket_field64)?.as_deref(), now)? {
        None => Ok(()),
        // SEAM-06 INV-LK-22: a retention that cannot be written atomically with the version refuses the version
        Some(_) => Err(refuse(err::ERR_FEATURE_NOT_INSTALLED)),
    }
}

/// Whether a bucket whose field 64 is present (`lock_enabled`, presence only) may have its versioning set to `to`
/// (S4.6 Object Lock slice 2; owner rulings D3 and nv-stx5 condition 2): a lock-enabled bucket stays Enabled, so only
/// Enabled → Enabled is admitted there. Storage asks this before the provider's `admit_change` and before any write;
/// CP-019's R14 rule on the 0x03 rewrite is the store's backstop.
///
/// # Errors
/// `LK_OBJECT_LOCK_IRREVERSIBLE`: any state but Enabled for a lock-enabled bucket.
pub fn admit_versioning_change(lock_enabled: bool, to: Versioning) -> Result<(), NvStxError> {
    // SEAM-06 INV-LK-21: enabling Object Lock also enabled versioning, and neither can be reversed (MVP §7 L548)
    if lock_enabled && to != Versioning::Enabled {
        return Err(refuse(nv_stx_errors::lk::LK_OBJECT_LOCK_IRREVERSIBLE));
    }
    Ok(())
}

/// The retention of the version whose field 64 is `field64` (`None`: none).
///
/// # Errors
/// As [`legal_hold_of`].
pub fn retention_of(
    policy: Option<&dyn VersionPolicy>,
    field64: &[u8],
) -> Result<Option<Retention>, NvStxError> {
    let (p, owner) = lock_keeper(policy)?;
    p.retention(lock_bytes(&owner, field64)?.as_deref())
}

/// Whether a retention may be set in a bucket whose field 64 is `bucket_field64`: only a lock-enabled bucket admits one
/// (as a legal hold). The retention write asks this before it judges the change against time, so a bucket without
/// Object Lock is refused for good (`LK_OBJECT_LOCK_NOT_ENABLED`, S3 `InvalidRequest`), never with the retryable
/// `LK_TIME_UNQUALIFIED` (nv-stx7, 12 November 2026).
///
/// # Errors
/// As [`with_retention`]'s admission.
pub fn admit_retention(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
) -> Result<(), NvStxError> {
    let (p, owner) = lock_keeper(policy)?;
    p.admit_retention(lock_bytes(&owner, bucket_field64)?.as_deref())
}

/// Field 64 after setting the retention of a version whose field 64 is `field64`, in a bucket whose field 64 is
/// `bucket_field64` (both as read in the writing transaction), to `retention` (`None` removes it), the legal hold
/// kept. The caller has already decided the change by SEAM-06 §3.14.2. Setting one is admitted only in a lock-enabled
/// bucket, as placing a legal hold is (S3: retention needs Object Lock enabled on the bucket; XO ruling, 12 November
/// 2026); removing one is always admitted.
///
/// # Errors
/// As [`with_legal_hold`]; setting a retention also needs the bucket's admission (`LK_OBJECT_LOCK_NOT_ENABLED`).
pub fn with_retention(
    policy: Option<&dyn VersionPolicy>,
    bucket_field64: &[u8],
    field64: &[u8],
    retention: Option<Retention>,
) -> Result<Vec<u8>, NvStxError> {
    let (p, owner) = lock_keeper(policy)?;
    let bucket_lock = lock_bytes(&owner, bucket_field64)?;
    if retention.is_some() {
        // as a legal hold (S3): a retention is an Object Lock setting, set only in a lock-enabled bucket
        p.admit_retention(bucket_lock.as_deref())?;
    }
    match p.set_retention(lock_bytes(&owner, field64)?.as_deref(), retention)? {
        None => Ok(Vec::new()),
        Some(bytes) => wrap(&owner, bytes),
    }
}
#[cfg(test)]
#[path = "versioning_tests.rs"]
pub(crate) mod tests;
