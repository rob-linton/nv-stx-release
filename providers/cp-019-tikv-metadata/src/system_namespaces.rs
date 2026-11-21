//! S4.19 task 1 slice 6 (WP-D3-19, SEAM-14 §3.22's super-admin answer, namespaces): a tenant's namespaces and one
//! namespace, read for a `metadata.system_tenant_namespaces.list` / `metadata.system_namespaces.get` dispatch that
//! CP-023 forwarded over the supervisor channel (SEAM-17 §3.2.1) for a caller whose System-scope binding storage's
//! `internal.auz.evaluate` already allowed (SEAM-03 owner nv-stx5's yes of 18 November 2026: purpose 44 reused, no gate
//! change; SEAM-14 owner nv-stx7's yes of 18 November 2026, conditions 5-10).
//!
//! - **Source.** No namespace record body exists (SEAM-03 OD-MD-36, OD-MD-29): which namespaces a tenant owns, and which
//!   tenant owns a namespace, come from the verified catalog stand-in ([`SystemNamespaceSource`], implemented by
//!   [`ProductStandIns`]), as for the tenant's own namespace read (slice 4). No source (no catalog, or one that failed to
//!   verify or load) is `ERR_DEPENDENCY_UNAVAILABLE`, asked before any read: never an empty 200.
//! - **Scope.** Only a `SystemInventoryRead` scope (purpose 44) of no tenant and no namespace, from a kernel-minted
//!   `SystemInventoryReadGrant`, exactly as the system tenant read's ([`crate::system_tenants`]).
//! - **What is read (nv-stx5's condition 1).** Exactly one TenantRecord `0x01` get by its exact key, in one transaction
//!   of plain reads that is rolled back, never committed ([`read_tenant_system`]): the path's tenant for the list, the
//!   catalog's owner tenant of the namespace for the get. No TenantNameIndex `0x02` range read, nothing else under the
//!   purpose-44 scope.
//! - **A tenant that does not exist (nv-stx5's condition 2).** No namespace is ever answered under a tenant with no
//!   TenantRecord: the list of such a tenant and the get of a namespace whose catalog owner has none are `None` (the
//!   caller's plain 404), with one `tracing::warn!` naming both IDs when the catalog names the namespace under it. A
//!   namespace the catalog does not name (or names under more than one tenant) is `None` too, read nothing.
//! - **Authorization is not here.** The system-role decision ran before this transaction (storage's System evaluate);
//!   this module never repeats or widens it. The tenant root's own path (slice 4, [`crate::tenant_namespaces`]) is
//!   untouched and never reaches here.
//! - **Answers (nv-stx7's condition 6).** The list: the catalog's namespaces of the tenant in `NamespaceId` byte order,
//!   counted before anything is rendered: at most [`NAMESPACES_LIST_MAX`], one more refuses the whole list with
//!   `MD_BOUND_EXCEEDED` (nv-stx5's condition 4). The get: the namespace with its owner tenant.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{MdError, MetadataAuthority, MetadataScope};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, TenantId};

use crate::catalog::ProductStandIns;
use crate::system_tenants::read_tenant_system;
pub use crate::tenant_namespaces::NAMESPACES_LIST_MAX;
use crate::tenant_namespaces::TenantNamespaceSource;

/// Where a system caller's namespace answers come from until a namespace record body exists (module docs, "Source").
pub trait SystemNamespaceSource: TenantNamespaceSource {
    /// The tenants the source lists `namespace` under (any order), or `None` when there is no source to ask.
    fn namespace_tenants(&self, namespace: &NamespaceId) -> Option<Vec<TenantId>>;
}

impl SystemNamespaceSource for ProductStandIns {
    fn namespace_tenants(&self, namespace: &NamespaceId) -> Option<Vec<TenantId>> {
        // SEAM-03 INV-MD-61 OD-MD-36: the verified catalog's rows of that namespace only; no catalog, no answer
        ProductStandIns::namespace_tenants(self, namespace)
    }
}

fn no_source() -> MdError {
    tracing::warn!("system namespace read: no verified catalog to answer from; refused");
    NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
}

/// `tenant`'s namespaces in `NamespaceId` byte order, or `None` when `tenant` has no TenantRecord (module docs).
///
/// # Errors
/// - `ERR_DEPENDENCY_UNAVAILABLE`: `source` has no answer (no verified catalog); nothing is read.
/// - `MD_SCOPE_VIOLATION`: not a `SystemInventoryRead` scope of no tenant and no namespace.
/// - `MD_BOUND_EXCEEDED`: the source lists more than [`NAMESPACES_LIST_MAX`] namespaces for the tenant.
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn list_tenant_namespaces_system<A, S>(
    authority: &A,
    scope: &MetadataScope,
    tenant: TenantId,
    source: &S,
) -> Result<Option<Vec<NamespaceId>>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    S: SystemNamespaceSource + ?Sized,
{
    // SEAM-03 INV-MD-61 OD-MD-36: (nv-stx5's condition 4) no catalog is an error, never an empty list
    let Some(mut ids) = source.tenant_namespaces(&tenant) else {
        return Err(no_source());
    };
    // SEAM-03 INV-MD-02: (purpose 44, nv-stx5's condition 1) the path's tenant's 0x01 by its exact key, nothing else
    if read_tenant_system(authority, scope, tenant)
        .await?
        .is_none()
    {
        // (nv-stx5's condition 2) never a namespace under a tenant that does not exist
        if !ids.is_empty() {
            tracing::warn!(
                tenant_id = %tenant,
                namespaces = ids.len(),
                "system namespace list: the catalog names namespaces under a tenant with no TenantRecord; refused"
            );
        }
        return Ok(None);
    }
    ids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids.dedup();
    // SEAM-20 INV-ERR-01: (nv-stx5's condition 4) counted before anything is rendered: over the bound is refused whole
    if ids.len() > NAMESPACES_LIST_MAX {
        tracing::info!(
            max = NAMESPACES_LIST_MAX,
            "system namespace list refused: more namespaces than the bound"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    Ok(Some(ids))
}

/// `namespace` with its owner tenant, or `None` when the catalog does not name it under exactly one tenant or that
/// tenant has no TenantRecord (module docs).
///
/// # Errors
/// - `ERR_DEPENDENCY_UNAVAILABLE`: `source` has no answer (no verified catalog); nothing is read.
/// - `MD_SCOPE_VIOLATION`: not a `SystemInventoryRead` scope of no tenant and no namespace.
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn read_namespace_system<A, S>(
    authority: &A,
    scope: &MetadataScope,
    namespace: NamespaceId,
    source: &S,
) -> Result<Option<NamespaceScope>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    S: SystemNamespaceSource + ?Sized,
{
    let Some(mut owners) = source.namespace_tenants(&namespace) else {
        return Err(no_source());
    };
    owners.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    owners.dedup();
    let tenant = match owners.as_slice() {
        [t] => *t,
        [] => {
            tracing::info!("system namespace read: the catalog names no such namespace");
            return Ok(None);
        }
        _ => {
            // SEAM-03 INV-MD-02: an owner the catalog does not name uniquely is never chosen
            tracing::warn!(
                namespace_id = %namespace,
                owners = owners.len(),
                "system namespace read: the catalog names the namespace under more than one tenant; refused"
            );
            return Ok(None);
        }
    };
    // SEAM-03 INV-MD-02: (purpose 44, nv-stx5's condition 1) the owner tenant's 0x01 by its exact key, nothing else
    if read_tenant_system(authority, scope, tenant)
        .await?
        .is_none()
    {
        // (nv-stx5's condition 2) one warn with both IDs; never a namespace under a tenant that does not exist
        tracing::warn!(
            tenant_id = %tenant,
            namespace_id = %namespace,
            "system namespace read: the catalog's owner tenant has no TenantRecord; refused"
        );
        return Ok(None);
    }
    Ok(Some(NamespaceScope { tenant, namespace }))
}

#[cfg(test)]
#[path = "system_namespaces_tests.rs"]
mod tests;
