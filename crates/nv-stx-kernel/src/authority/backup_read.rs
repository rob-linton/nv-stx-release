//! S4.18 B3a: the backup read mint (kernel feature `backup-read-mint`; option (A), accepted by both owners on
//! 15 November 2026: nv-stx for SEAM-02/05/01, nv-stx7 for SEAM-14). It mints the one context storage's
//! `repository.get` (0x0102) handler reads a repository object under: a CP-005-relayed read of the namespace's own
//! development-loopback bucket, on behalf of the verified dispatch owner. It is a sibling of
//! [`super::mint_recovery_context`], with the same checks in the same order, plus the decision acceptance and the
//! repository prefix:
//!
//! 1. (nv-stx 1) The issuer is a storage instance admitted now (`ScopeMismatch`, or `StaleGeneration` for another
//!    admission).
//! 2. (nv-stx 1; nv-stx7 R1) The principal is the verified owner: not under node authority (INV-AUZ-13), not a node,
//!    provider or extension-job principal, and homed in the scope's own tenant (INV-DM-30). A provider (cp-005) is
//!    only the relaying origin, never the principal.
//! 3. (nv-stx 1) The namespace is active in the live view and the bucket is that namespace's own, read through
//!    `live.bucket(&scope, ..)` (INV-DM-18); authority comes only from the live view.
//! 4. (nv-stx (a); nv-stx7 R4, R5) The [`AcceptedDecision`] is for this principal, this tenant and namespace, this
//!    bucket and key, and the read's action (`s3:GetObject`, or `s3:GetObjectVersion` for a version selector); it was
//!    accepted at the live policy generation (else `StaleGeneration`, rendered `AUZ_POLICY_CHANGED`), and its guard set
//!    holds the R4 pairs `NsPolicy{stripe}`, `PrincipalMirror(p)`, `TenantMirror` and `BucketPolicy(b)`.
//! 5. (nv-stx (b); nv-stx7 R5) The key lies under the repository root `<prefix>/nvstx-bak/v1/<repository_id>/`,
//!    compared byte for byte on the `ObjectKey`: no normalising, no decoding of `/` or `..`, and the root alone is not
//!    a key under it.
//!
//! (S4.18 T5-2; nv-stx5's SEAM-24 ruling (i), nv-stx's kernel conditions) [`mint_import_read_context`] is the import's
//! sibling: the same steps 1-5 in the same order, its root the export package root `<prefix>/nvstx-exp/v1/<export_id>/`
//! (SEAM-24 §3.16 L1020, outside every repository root) and its selector `Current`; storage reads only the package's
//! header and manifest under it, at admission. The repository mint is unchanged byte for byte.
//!
//! Every refusal but the stale generation is the concealed `ScopeMismatch`, so a foreign bucket, principal or key reads
//! like a missing one. The context carries `GetObject` and `AccessClass::Read`, the selector `Current` or a version,
//! and no endpoint, writer fence, placement pin or range; its deadline is the caller's (the verify DISPATCH's), so the
//! authority dies with it (R5). The mint is not a grant: storage still reads only through `GetEngine::get`, with its
//! normal visibility (nv-stx 3).

use std::sync::Arc;

use nv_stx_auth::decision::{AuthzTarget, target_digest};
use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{
    AccessClass, FencingRef, ObjectTarget, RequestContext, RequestContextParts,
};
use nv_stx_types::guard::PolicyGuardKey;
use nv_stx_types::id::{BucketId, ExportId, RepositoryId, RequestId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::{AuthorityScope, PrincipalContext, PrincipalHome, PrincipalKind};
use nv_stx_types::scope::NamespaceScope;
use nv_stx_types::version::PublicVersionSelector;

use super::{AcceptedDecision, LiveAuthority, LocalService, SEAL, op, storage_admitted_now};

/// The SEAM-14 action of a current-version read.
pub const ACTION_GET_OBJECT: &str = "s3:GetObject";
/// The SEAM-14 action of a version read.
pub const ACTION_GET_OBJECT_VERSION: &str = "s3:GetObjectVersion";

/// What one backup read names: the namespace, its bucket, the key and version, and the repository it must lie in.
#[derive(Clone, Debug)]
pub struct BackupReadTarget<'a> {
    /// The namespace of the verify dispatch's pinned target chain.
    pub scope: NamespaceScope,
    /// The Destination's bucket, resolved by name in that namespace.
    pub bucket: BucketId,
    /// The full object key: the repository root, then the repository-relative key.
    pub key: ObjectKey,
    /// `Current`, or a version (`Null` is refused).
    pub selector: PublicVersionSelector,
    /// The Destination profile's key prefix (empty, or without a trailing `/`).
    pub prefix: &'a str,
    /// The repository a namespace's BackupPolicy `0xB0` row names.
    pub repository: RepositoryId,
}

/// The repository root `<prefix>/nvstx-bak/v1/<repository_id>/` (SEAM-24 §3.10.1), byte for byte what
/// `nv_stx_backup::destination::repository_root` builds (storage's tests hold the two equal).
#[must_use]
pub fn backup_repository_root(prefix: &str, repository: RepositoryId) -> String {
    if prefix.is_empty() {
        format!("nvstx-bak/v1/{repository}/")
    } else {
        format!("{prefix}/nvstx-bak/v1/{repository}/")
    }
}

/// Whether `principal` may be a backup read's principal in `scope` (module docs step 2).
fn owner_ok(principal: &PrincipalContext, scope: &NamespaceScope) -> bool {
    // SEAM-14 INV-AUZ-13: a node-authority principal never acts at namespace scope
    if matches!(principal.authority, AuthorityScope::Node(_)) {
        return false;
    }
    // nv-stx7's R1 (SEAM-14): the verified owner only; never a node, a provider's service identity or an extension job.
    // SEAM-14 INV-AUZ-13: (S4.18 T2-1c, nv-stx7 condition: write-only) nor a backup writer: its context never reads
    if matches!(
        principal.kind,
        PrincipalKind::NodeMaintenance
            | PrincipalKind::ServiceIdentity
            | PrincipalKind::ExtensionJob
            | PrincipalKind::BackupWriter
    ) {
        return false;
    }
    // SEAM-02 INV-DM-30: homed in the scope's own tenant (a system principal has no tenant to read in)
    matches!(principal.home, PrincipalHome::Tenant(t) if t == scope.tenant)
}

/// Mints the context of one backup repository read (module docs).
///
/// # Errors
/// - `StaleGeneration`: this instance's admission is not the live one, or `accepted` was accepted at another policy
///   generation than the live namespace's.
/// - `ScopeMismatch` (concealed): every other refusal of the module docs' steps 1-5.
// SEAM-02 INV-DM-09: authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-21: no context without the kernel's acceptance of this read's decision
pub fn mint_backup_read_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    target: BackupReadTarget<'_>,
    principal: PrincipalContext,
    accepted: &AcceptedDecision,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    let root = backup_repository_root(target.prefix, target.repository);
    mint_read(
        live,
        local,
        ReadOf {
            scope: target.scope,
            bucket: target.bucket,
            key: target.key,
            selector: target.selector,
            root: &root,
        },
        principal,
        accepted,
        request_id,
        deadline,
    )
}

/// What one import's package read names (S4.18 T5-2; nv-stx5's ruling (i), SEAM-24 §3.16 L1020): the importing
/// namespace, its Destination's bucket, the key, and the export package root it must lie in. The current version only.
#[derive(Clone, Debug)]
pub struct ExportReadTarget<'a> {
    /// The namespace of the import dispatch's pinned target chain (the destination namespace).
    pub scope: NamespaceScope,
    /// This namespace's own Destination's bucket, resolved by name in that namespace.
    pub bucket: BucketId,
    /// The full object key: the export root, then the package-relative key.
    pub key: ObjectKey,
    /// This namespace's own live Destination profile's key prefix (empty, or without a trailing `/`); never the body's.
    pub prefix: &'a str,
    /// The export the operator names, parsed as a canonical typed `ExportId` before this target exists.
    pub export: ExportId,
}

/// The export package root `<prefix>/nvstx-exp/v1/<export_id>/` (SEAM-24 §3.16 L1020), outside every repository root;
/// byte for byte what `nv_stx_backup::export::export_root_in` builds (storage's tests hold the two equal).
#[must_use]
pub fn backup_export_root(prefix: &str, export: ExportId) -> String {
    if prefix.is_empty() {
        format!("nvstx-exp/v1/{export}/")
    } else {
        format!("{prefix}/nvstx-exp/v1/{export}/")
    }
}

/// Mints the context of one import's package read (S4.18 T5-2): [`mint_backup_read_context`]'s steps 1-5 in the same
/// order, with step 5's root the export package root ([`backup_export_root`]) and the selector `Current`.
///
/// # Errors
/// As [`mint_backup_read_context`].
// SEAM-02 INV-DM-09: authority from the live view only; the caller names, never grants
// SEAM-14 INV-AUZ-21: no context without the kernel's acceptance of this read's decision
pub fn mint_import_read_context(
    live: &dyn LiveAuthority,
    local: &LocalService,
    target: ExportReadTarget<'_>,
    principal: PrincipalContext,
    accepted: &AcceptedDecision,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    let root = backup_export_root(target.prefix, target.export);
    mint_read(
        live,
        local,
        ReadOf {
            scope: target.scope,
            bucket: target.bucket,
            key: target.key,
            selector: PublicVersionSelector::Current,
            root: &root,
        },
        principal,
        accepted,
        request_id,
        deadline,
    )
}

/// One read the two mints check alike: the target and the root its key must lie strictly under.
struct ReadOf<'a> {
    scope: NamespaceScope,
    bucket: BucketId,
    key: ObjectKey,
    selector: PublicVersionSelector,
    root: &'a str,
}

/// The module docs' steps 1-5 over `target`, then the context.
fn mint_read(
    live: &dyn LiveAuthority,
    local: &LocalService,
    target: ReadOf<'_>,
    principal: PrincipalContext,
    accepted: &AcceptedDecision,
    request_id: RequestId,
    deadline: Deadline,
) -> Result<Arc<RequestContext>, DomainError> {
    storage_admitted_now(live, local)?;
    let scope = target.scope;
    if !owner_ok(&principal, &scope) {
        return Err(DomainError::ScopeMismatch);
    }
    let ns = live.namespace(&scope).ok_or(DomainError::ScopeMismatch)?;
    // SEAM-02 INV-DM-18: the live view answers only a bucket this namespace owns
    let bucket = live
        .bucket(&scope, target.bucket)
        .ok_or(DomainError::ScopeMismatch)?;
    let action = match target.selector {
        PublicVersionSelector::Current => ACTION_GET_OBJECT,
        PublicVersionSelector::Id(_) => ACTION_GET_OBJECT_VERSION,
        PublicVersionSelector::Null => return Err(DomainError::ScopeMismatch),
    };
    // nv-stx (a): the acceptance is of this read: same principal, tenant and namespace, bucket and key, GetObject
    let digest = target_digest(
        &scope,
        &AuthzTarget::Object(target.bucket, target.key.clone()),
    );
    if accepted.principal() != principal.principal
        || *accepted.scope() != scope
        || accepted.target_digest() != digest
        || accepted.action().as_str() != action
    {
        return Err(DomainError::ScopeMismatch);
    }
    // SEAM-14 INV-AUZ-63: decided at the live policy generation, or the policy changed under it
    if accepted.policy_generation() != Some(ns.policy_generation) {
        return Err(DomainError::StaleGeneration);
    }
    // nv-stx7's R4 (SEAM-14): the guard set the read is bound to
    let guards = accepted.guards();
    let has = |k: &PolicyGuardKey| guards.pairs().any(|(g, _)| g == k);
    if guards
        .pairs()
        .filter(|(k, _)| matches!(k, PolicyGuardKey::NsPolicy { .. }))
        .count()
        != 1
        || !has(&PolicyGuardKey::PrincipalMirror {
            principal: principal.principal,
        })
        || !has(&PolicyGuardKey::TenantMirror)
        || !has(&PolicyGuardKey::BucketPolicy {
            bucket: target.bucket,
        })
    {
        return Err(DomainError::ScopeMismatch);
    }
    // nv-stx (b), SEAM-14 R5: byte-exact prefix on the ObjectKey, in the mint; outside is the concealed not-found
    let root = target.root;
    let key = target.key.as_bytes();
    if key.len() <= root.len() || !key.starts_with(root.as_bytes()) {
        return Err(DomainError::ScopeMismatch);
    }
    let ctx = RequestContext::mint(
        &SEAL,
        RequestContextParts {
            request_id,
            issuer: local.issuer,
            scope,
            endpoint: None,
            profile: ns.profile,
            policy_generation: ns.policy_generation,
            storage_format: ns.storage_format,
            principal,
            operation: op::GET_OBJECT,
            access: AccessClass::Read,
            bucket: Some(bucket),
            object: Some(ObjectTarget::Unresolved {
                key: target.key,
                selector: target.selector,
            }),
            authorized_range: None,
            fencing: FencingRef {
                namespace_epoch: ns.namespace_epoch,
                writer: None,
                placement: None,
            },
            admission: local.admission,
            deadline,
        },
    )?;
    Ok(Arc::new(ctx))
}

#[cfg(test)]
#[path = "backup_read_tests.rs"]
mod tests;
