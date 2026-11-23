//! Namespace import admission, the pure checks I1-I5 (SEAM-24 §3.16 L1036-1048, `ImportAdmission` [PROPOSED; boundary
//! ARCH MVP §4 L347]; CT-BAK-30 unit half; INV-BAK-19).
//!
//! The destination namespace's kernel gathers the facts (its own namespace record and profile, the caller's
//! authorization, the export package's verified header and manifest, its bucket list) and calls [`admit`]; this module
//! does no I/O and holds no key. The checks run in table order and the first failure is the refusal:
//!
//! | # | Check | Refusal |
//! |---|---|---|
//! | I1 | destination `Active`, never the source namespace | `BAK_IMPORT_NOT_ADMITTED` |
//! | I2 | the manifest verified under the operator-supplied source anchor | `BAK_REPOSITORY_INTEGRITY` |
//! | I3 | trust class: baseline → baseline only (OD-BAK-24) | `BAK_TRUST_CLASS_MISMATCH` |
//! | I4 | the caller holds `mgmt:namespaces.imports.create` on the destination | `BAK_IMPORT_NOT_ADMITTED` |
//! | I5 | the operator's bucket mapping covers every package bucket, once, onto existing destination buckets | `MGT_FIELD_INVALID` (`bucket_mapping`) |
//!
//! Not here, by design:
//! - I4's source half (the export route was granted on the source) is not established here. The anchor is
//!   operator-supplied (I2), so a verified manifest proves the package's integrity under the operator's chosen key, not
//!   a source export grant (nv-stx7's SEAM-14 ruling on M3, 21 Nov 2026, option (c); co-signed by nv-stx5). Header
//!   facts count only through the signed manifest's `header_sha256` binding, and even then as data under that key,
//!   never as authority; they are read only by I1 and I3. I4's destination half (the caller holds the import action on
//!   the destination namespace) is enforced by the owner check before any read. Until a pinned source anchor lands (the
//!   dated follow-up, option (b)), the destination kernel admits a package only from its own namespace's
//!   development-loopback Destination.
//! - I6 (every object through IO `PublishImport` with PUT's final gates) is the publication path, per object, after
//!   admission (SEAM-05 §3.4 L175-186; nv-stx's ruling: the ordinary PUT publication with new IDs and generations).
//! - I7 (destination quota, SEAM-21 `ADM_*`) is a reservation, an effect: the kernel makes it after [`admit`] passes
//!   and returns the reservation's own error.
//! - I8 (source retention and holds untouched) is the export side's: import never writes the source.
use nv_stx_types::id::{ExportId, NamespaceId, TenantId};
use nv_stx_types::lifecycle::NamespaceState;
use nv_stx_types::name::BucketName;
use nv_stx_types::profile::TrustClass;

/// One `ImportAdmission` check (SEAM-24 §3.16).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportCheck {
    /// Destination `Active` and not the source namespace.
    I1,
    /// Manifest signature under the operator anchor.
    I2,
    /// Trust-class transition.
    I3,
    /// The import action on the destination.
    I4,
    /// The operator's bucket mapping.
    I5,
}

/// The refusal's code (§6.1, or SEAM-17's `MGT_FIELD_INVALID` for a mapping that names no valid bucket).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportCode {
    /// `BAK_IMPORT_NOT_ADMITTED` (§6.1: "Import admission I1/I4 failed").
    ImportNotAdmitted,
    /// `BAK_REPOSITORY_INTEGRITY`.
    RepositoryIntegrity,
    /// `BAK_TRUST_CLASS_MISMATCH` (kind `unsupported_feature`).
    TrustClassMismatch,
    /// `MGT_FIELD_INVALID` on `bucket_mapping`.
    MappingInvalid,
}

impl ImportCode {
    /// The registered code's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::ImportNotAdmitted => "BAK_IMPORT_NOT_ADMITTED",
            Self::RepositoryIntegrity => "BAK_REPOSITORY_INTEGRITY",
            Self::TrustClassMismatch => "BAK_TRUST_CLASS_MISMATCH",
            Self::MappingInvalid => "MGT_FIELD_INVALID",
        }
    }
}

/// The first failed check and its code. Its text names no tenant, namespace, bucket or key (§6.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportRefusal {
    /// The first check that failed.
    pub check: ImportCheck,
    /// Its code.
    pub code: ImportCode,
}

/// The source as the export package's verified header names it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportSource {
    /// The export.
    pub export_id: ExportId,
    /// Source tenant.
    pub tenant: TenantId,
    /// Source namespace.
    pub namespace: NamespaceId,
    /// Source trust class.
    pub trust_class: TrustClass,
}

/// The destination namespace as its own records say.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportDestination {
    /// Destination tenant.
    pub tenant: TenantId,
    /// Destination namespace.
    pub namespace: NamespaceId,
    /// Its lifecycle state.
    pub state: NamespaceState,
    /// Its immutable trust class.
    pub trust_class: TrustClass,
}

/// One operator-chosen bucket mapping entry (I5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BucketMapping {
    /// A bucket the package holds objects of.
    pub source: BucketName,
    /// The destination namespace's bucket they go to.
    pub destination: BucketName,
}

/// What the kernel read before calling [`admit`].
#[derive(Clone, Copy, Debug)]
pub struct ImportFacts<'a> {
    /// The destination namespace.
    pub destination: ImportDestination,
    /// The source, from the verified header; read only when `manifest_verified` (an unverified package names none).
    pub source: ImportSource,
    /// `verify_manifest` under the operator-supplied anchor succeeded (I2).
    pub manifest_verified: bool,
    /// The caller holds `mgmt:namespaces.imports.create` on the destination (I4).
    pub import_authorized: bool,
    /// The distinct source buckets the package's objects name.
    pub package_buckets: &'a [BucketName],
    /// The operator's mapping.
    pub mapping: &'a [BucketMapping],
    /// The destination namespace's existing buckets.
    pub destination_buckets: &'a [BucketName],
}

fn refuse(ok: bool, check: ImportCheck, code: ImportCode) -> Result<(), ImportRefusal> {
    if ok {
        Ok(())
    } else {
        Err(ImportRefusal { check, code })
    }
}

/// Runs I1-I5 in table order; the first failure is the refusal.
///
/// # Errors
/// [`ImportRefusal`] naming the failed check and its code.
pub fn admit(f: &ImportFacts<'_>) -> Result<(), ImportRefusal> {
    use ImportCheck::*;
    use ImportCode as C;
    let d = &f.destination;
    let s = &f.source;
    // SEAM-24 INV-BAK-19: I1: restore is the same-namespace path; an import never lands in its own source. The source
    // is the verified header's only: an unverified package names no source (header data is never authority, nv-stx7's
    // condition 5 under SEAM-14), so its I1 is the destination's state alone and I2 refuses it
    let own_source = f.manifest_verified && d.tenant == s.tenant && d.namespace == s.namespace;
    refuse(
        d.state == NamespaceState::Active && !own_source,
        I1,
        C::ImportNotAdmitted,
    )?;
    // I2 (SEAM-24 §3.16): the operator-supplied anchor, never trust on first use
    refuse(f.manifest_verified, I2, C::RepositoryIntegrity)?;
    // SEAM-24 INV-BAK-19 OD-BAK-24: I3: baseline -> baseline only. baseline -> confidential needs the confidential
    // layer's admission (reserved, unsupported here); confidential -> baseline is refused by the baseline policy
    refuse(
        s.trust_class == TrustClass::TrustedInfrastructure
            && d.trust_class == TrustClass::TrustedInfrastructure,
        I3,
        C::TrustClassMismatch,
    )?;
    // I4 (SEAM-24 §3.16): administrative rights over two namespaces alone create no sharing (MVP §6 L450)
    refuse(f.import_authorized, I4, C::ImportNotAdmitted)?;
    // I5 (SEAM-24 §3.16): every package bucket mapped exactly once onto a destination bucket that exists; no entry for
    // a bucket the package does not hold
    let mapped_once = f
        .package_buckets
        .iter()
        .all(|b| f.mapping.iter().filter(|m| &m.source == b).count() == 1);
    let all_known = f.mapping.iter().all(|m| {
        f.package_buckets.contains(&m.source) && f.destination_buckets.contains(&m.destination)
    });
    refuse(mapped_once && all_known, I5, C::MappingInvalid)
}

/// The destination bucket the mapping gives `source` (call after [`admit`]); `None` for a bucket it does not map.
#[must_use]
pub fn destination_bucket<'a>(
    mapping: &'a [BucketMapping],
    source: &BucketName,
) -> Option<&'a BucketName> {
    mapping
        .iter()
        .find(|m| &m.source == source)
        .map(|m| &m.destination)
}

#[cfg(test)]
#[path = "import_tests.rs"]
mod tests;
