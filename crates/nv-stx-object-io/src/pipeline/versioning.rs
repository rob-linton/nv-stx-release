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
use nv_stx_metadata::records::policy_state::Versioning;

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

#[cfg(test)]
#[path = "versioning_tests.rs"]
pub(crate) mod tests;
