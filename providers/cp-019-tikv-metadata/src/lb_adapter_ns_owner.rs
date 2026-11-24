//! q192 item (i) (operator q192, XO MAJOR): `PolicyStateAnswer.namespace_owner` (SEAM-03 0.18, answer field 4) from
//! stored rows, read in the answer's own snapshot. A namespace the management API created has no catalog row (the
//! catalog is signed offline), so the catalog stand-in alone denied its tenant root every namespace-scope action.
//!
//! - The endpoint's `(tenant, namespace)` (the §3.16 acceptance rule's scope, never a request field) names exactly two
//!   point gets: its infrastructure NamespaceOwnership `0x02` row (`namespace_admin::create_namespace` writes it) and
//!   its tenant's administrative TenantRecord `0x01` row (`tenant_admin::create_tenant` writes it).
//! - The owner is the tenant's `root_principal` only when the ownership row is `Active` and names this very pair, and
//!   the TenantRecord names this tenant and is `Active` (SEAM-14 §3.3: the root of an Active tenant). Anything else is
//!   no owner, and the decision denies every namespace-scope action (`OwnerUnknown`).
//! - Precedence: the stored rows decide. Only a pair with no ownership row falls back to the catalog stand-in (the
//!   bed's seeded namespaces). Both held and naming different principals is no owner, with a WARN.
//! - A row that fails the §3.5 checks or its body rules, and a store failure, is the answer's error (its existing
//!   mapping), never a silent `None`.
use nv_stx_metadata::authority::{FAMILY_NAMESPACE_OWNERSHIP, FAMILY_TENANT_RECORD, MdError};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::namespace_create::{NAMESPACE_OWNERSHIP_ACTIVE, NamespaceOwnership};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::PrincipalId;

use super::{GuardStandIns, PolicySnapshot, read_record};

/// What the stored rows say about `scope`'s namespace owner.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StoredOwner {
    /// No NamespaceOwnership row: the namespace was not created through the API (the catalog stand-in may answer).
    NoRow,
    /// The rows prove this principal is the namespace's tenant root.
    Root(PrincipalId),
    /// The rows exist and prove no owner (another tenant's or namespace's row, a tenant that is not Active or has no
    /// record): no owner, and no stand-in either.
    NoOwner,
}

/// The two exact keys [`stored_owner`] reads: `scope`'s infrastructure NamespaceOwnership `0x02` row (tuple
/// `tenant_id, namespace_id`) and its tenant's administrative TenantRecord `0x01` row (empty tuple).
fn keys(scope: &NamespaceScope) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    // SEAM-03 INV-MD-02: both from the endpoint's own scope (the acceptance rule's), never a request field
    let mut owned = KeyBuf::infrastructure(FAMILY_NAMESPACE_OWNERSHIP);
    owned
        .id(scope.tenant.as_bytes())?
        .id(scope.namespace.as_bytes())?;
    let tenant = KeyBuf::administrative(
        AdminScope::Tenant(*scope.tenant.as_bytes()),
        FAMILY_TENANT_RECORD,
    )?
    .finish()?;
    Ok((owned.finish()?, tenant))
}

/// The two keys [`stored_owner`] reads, for the answer's first prefetch round (a key that cannot be built is left out:
/// [`stored_owner`] then refuses exactly as it would).
pub(super) fn owner_keys(scope: &NamespaceScope) -> Vec<Vec<u8>> {
    keys(scope).map_or_else(|_| Vec::new(), |(o, t)| vec![o, t])
}

/// The stored answer for `scope` in `snap` (module docs): two point gets, both keys from `scope`.
///
/// # Errors
/// The §3.5 checks' and body rules' refusals of a stored row (`MD_VALUE_MALFORMED`, …) and the store's failure class.
pub(crate) async fn stored_owner<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
) -> Result<StoredOwner, MdError> {
    let (owned, tenant_key) = keys(scope)?;
    let Some(row) = read_record::<NamespaceOwnership, _>(snap, owned).await? else {
        return Ok(StoredOwner::NoRow);
    };
    // SEAM-03 INV-MD-05: the stored pair must be the scope's, never trusted from the key alone (an infrastructure
    // value carries no owner stamp)
    if row.tenant_id.as_slice() != scope.tenant.as_bytes().as_slice()
        || row.namespace_id.as_slice() != scope.namespace.as_bytes().as_slice()
    {
        tracing::warn!(
            tenant = ?scope.tenant,
            namespace = ?scope.namespace,
            "md.lb_adapter: a namespace ownership row names another tenant or namespace; no namespace owner"
        );
        return Ok(StoredOwner::NoOwner);
    }
    if row.state != NAMESPACE_OWNERSHIP_ACTIVE {
        return Ok(StoredOwner::NoOwner);
    }
    let Some(tenant) = read_record::<TenantRecord, _>(snap, tenant_key).await? else {
        tracing::warn!(
            tenant = ?scope.tenant,
            namespace = ?scope.namespace,
            "md.lb_adapter: a namespace ownership row has no tenant record; no namespace owner"
        );
        return Ok(StoredOwner::NoOwner);
    };
    // SEAM-03 INV-MD-05: R9 holds at decode (the body names its key's tenant); checked again here, against the scope
    if tenant.tenant_id.as_slice() != scope.tenant.as_bytes().as_slice() {
        tracing::warn!(
            tenant = ?scope.tenant,
            namespace = ?scope.namespace,
            "md.lb_adapter: a tenant record names another tenant; no namespace owner"
        );
        return Ok(StoredOwner::NoOwner);
    }
    // SEAM-14 INV-AUZ-62: only the root of an Active tenant owns its namespaces
    if tenant.state != TENANT_ACTIVE {
        return Ok(StoredOwner::NoOwner);
    }
    let root = <[u8; 16]>::try_from(tenant.root_principal.as_slice())
        .ok()
        .and_then(|b| PrincipalId::from_bytes(b).ok())
        .ok_or_else(super::malformed)?;
    Ok(StoredOwner::Root(root))
}

/// `PolicyStateAnswer.namespace_owner` for `scope`: the stored rows first, the catalog stand-in only for a pair with
/// no ownership row, and no owner when both are held and differ (module docs).
///
/// # Errors
/// [`stored_owner`]'s.
pub(crate) async fn namespace_owner<P: PolicySnapshot, G: GuardStandIns>(
    snap: &mut P,
    scope: &NamespaceScope,
    stand_ins: &G,
) -> Result<Option<PrincipalId>, MdError> {
    Ok(match stored_owner(snap, scope).await? {
        // SEAM-03 OD-MD-29: a namespace with no stored row (the bed's seeded catalog namespaces) keeps its stand-in
        StoredOwner::NoRow => stand_ins.namespace_owner(scope),
        StoredOwner::NoOwner => None,
        StoredOwner::Root(root) => match stand_ins.namespace_owner(scope) {
            Some(listed) if listed != root => {
                tracing::warn!(
                    tenant = ?scope.tenant,
                    namespace = ?scope.namespace,
                    "md.lb_adapter: the stored tenant root and the catalog's namespace owner differ; no namespace owner"
                );
                None
            }
            _ => Some(root),
        },
    })
}
