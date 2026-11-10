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
    /// Admits placing a legal hold in a bucket of `state` (never asked to clear one).
    ///
    /// # Errors
    /// The provider's refusal; `ERR_FEATURE_NOT_INSTALLED` for one that keeps no lock state.
    fn admit_legal_hold(&self, state: Versioning) -> Result<(), NvStxError> {
        let _ = state;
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
    /// Admits setting a retention in a bucket of `state`.
    ///
    /// # Errors
    /// The provider's refusal (`LK_OBJECT_LOCK_NOT_ENABLED`); `ERR_FEATURE_NOT_INSTALLED` for one that keeps no lock
    /// state.
    fn admit_retention(&self, state: Versioning) -> Result<(), NvStxError> {
        let _ = state;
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

/// The provider's bytes in a version's field 64 (`None`: absent). SEAM-02 INV-DM-46: core routes the attachment by its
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
/// lock state only when the bound provider that owns it admits it.
///
/// # Errors
/// The provider's refusal (`LK_LEGAL_HOLD_ACTIVE`); `ERR_FEATURE_NOT_INSTALLED` with no provider owning the state;
/// `ERR_PROVIDER_UNAVAILABLE`; `ERR_INTERNAL` for a malformed field 64.
pub fn removal_gate(policy: Option<&dyn VersionPolicy>, field64: &[u8]) -> Result<(), NvStxError> {
    if field64.is_empty() {
        return Ok(());
    }
    let (p, owner) = lock_keeper(policy)?;
    p.admit_removal(lock_bytes(&owner, field64)?.as_deref())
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

/// Field 64 after setting the legal hold of a version in a bucket whose record holds `stored` (R5 condition 4: one
/// valid `ProviderAttachment` of the provider's, or empty = absent; never zero provider bytes).
///
/// # Errors
/// As [`legal_hold_of`], and (placing a hold only) the provider's refusal of the bucket (`LK_OBJECT_LOCK_NOT_ENABLED`).
pub fn with_legal_hold(
    policy: Option<&dyn VersionPolicy>,
    stored: i32,
    field64: &[u8],
    hold: LegalHold,
) -> Result<Vec<u8>, NvStxError> {
    let s = state(stored)?;
    let (p, owner) = lock_keeper(policy)?;
    // only placing a hold needs the bucket's admission; clearing one is always admitted, so a hold placed before the
    // bucket's state changed can still be released
    if hold == LegalHold::On {
        p.admit_legal_hold(s)?;
    }
    match p.set_legal_hold(lock_bytes(&owner, field64)?.as_deref(), hold)? {
        None => Ok(Vec::new()),
        Some(bytes) => ProviderAttachment::new(owner.provider, owner.schema, bytes)
            .map(|a| a.to_cbe_vec())
            .map_err(|_| refuse(err::ERR_INTERNAL)),
    }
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

/// Field 64 after setting the retention of a version in a bucket whose record holds `stored` to `retention` (`None`
/// removes it), the legal hold kept. The caller has already decided the change by SEAM-06 §3.14.2.
///
/// # Errors
/// As [`with_legal_hold`]; setting a retention also needs the bucket's admission (`LK_OBJECT_LOCK_NOT_ENABLED`).
pub fn with_retention(
    policy: Option<&dyn VersionPolicy>,
    stored: i32,
    field64: &[u8],
    retention: Option<Retention>,
) -> Result<Vec<u8>, NvStxError> {
    let s = state(stored)?;
    let (p, owner) = lock_keeper(policy)?;
    if retention.is_some() {
        p.admit_retention(s)?;
    }
    match p.set_retention(lock_bytes(&owner, field64)?.as_deref(), retention)? {
        None => Ok(Vec::new()),
        Some(bytes) => ProviderAttachment::new(owner.provider, owner.schema, bytes)
            .map(|a| a.to_cbe_vec())
            .map_err(|_| refuse(err::ERR_INTERNAL)),
    }
}

#[cfg(test)]
#[path = "versioning_tests.rs"]
pub(crate) mod tests;
