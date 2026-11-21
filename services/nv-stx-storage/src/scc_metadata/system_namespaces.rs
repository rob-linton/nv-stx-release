//! S4.19 task 1 slice 6 (WP-D3-19, SEAM-14 §3.22's super-admin answer, namespaces): CP-019's answers to CP-023's
//! forwarded system namespace reads, `metadata.system_tenant_namespaces.list` (`GET /v1/tenants/{tenant_id}/namespaces`)
//! and `metadata.system_namespaces.get` (`GET /v1/namespaces/{namespace_id}`) for a system caller, behind the
//! supervisor-channel checks and allowlist ([`super::allowed`]: CP-023 only).
//!
//! - **Authorization is not here.** The agent asked this storage's `internal.auz.evaluate` over `[System]` for the
//!   route's action before it dispatched (SEAM-14 part I): only an Active System-scope `system.super-admin` or
//!   `system.read-only` binding allows it (`mgmt:tenants.namespaces.list` / `mgmt:namespaces.get` are in the closed
//!   `SYSTEM_TENANT_READ_ACTIONS`). Storage does not repeat the decision and names no principal in the scope. A
//!   tenant-home caller (even its tenant's root) never reaches here: its reads are [`super::tenant_namespaces`]'s.
//! - **Input.** `target_chain` exactly `[System(cluster)]`, the cluster this storage's verified catalog names (none:
//!   `ERR_DEPENDENCY_UNAVAILABLE`; another: the system deny `AUZ_DENIED`); the list takes exactly the path parameter
//!   `tenant_id`, the get exactly `namespace_id`; no query, `If-Match` or body. Anything else is malformed. An ID that
//!   does not parse (or not canonically) answers exactly as a missing one: the plain `AUZ_NOT_FOUND`.
//! - **Scope (SEAM-03 owner nv-stx5's yes of 18 November 2026: purpose 44 reused, no gate change).**
//!   `MetadataScope::for_system_inventory_read` over the kernel's `SystemInventoryReadGrant`, as the system tenant read
//!   ([`super::system_tenants`]).
//! - **Read.** CP-019's [`list_tenant_namespaces_system`] / [`read_namespace_system`]: exactly one TenantRecord `0x01`
//!   get (the path's tenant, or the catalog's owner of the namespace) in one transaction rolled back, then the verified
//!   catalog stand-in (SEAM-03 OD-MD-36). A tenant with no record, a namespace the catalog does not name and one whose
//!   owner tenant has no record are the PLAIN 404 `AUZ_NOT_FOUND` (never the concealed one); no catalog is
//!   `ERR_DEPENDENCY_UNAVAILABLE` (never an empty 200); the list's cap refusal `MD_BOUND_EXCEEDED` and every store
//!   failure keep their own codes.
//! - **View (nv-stx7's condition 6).** The tenant admin's own ([`super::tenant_namespaces::view_of`]): exactly
//!   `namespace_id` and `tenant_id`; the list is `{"namespaces": [view]}` in `NamespaceId` byte order, with no ETag,
//!   count or continuation.

use std::io;

use nv_stx_cp_019_tikv_metadata::system_namespaces::{
    SystemNamespaceSource, list_tenant_namespaces_system, read_namespace_system,
};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{ClusterId, NamespaceId, TenantId};

use super::limits::problem;
use super::tenant_namespaces::view_of;
use crate::scc_session::SessionResolveDeps;

/// The operation CP-023 names through `metadata.dispatch` for a system caller's namespace list of one tenant.
pub(crate) const OP_SYSTEM_TENANT_NAMESPACES_LIST: &str = "metadata.system_tenant_namespaces.list";
/// The operation CP-023 names through `metadata.dispatch` for a system caller's namespace get.
pub(crate) const OP_SYSTEM_NAMESPACES_GET: &str = "metadata.system_namespaces.get";
/// The list's one path parameter.
pub(crate) const PARAM_TENANT_ID: &str = "tenant_id";
/// The get's one path parameter.
pub(crate) const PARAM_NAMESPACE_ID: &str = "namespace_id";

/// What a checked request asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Asked {
    /// One tenant's namespaces.
    Tenant(TenantId),
    /// One namespace.
    Namespace(NamespaceId),
}

/// `request`'s [`Asked`] against this storage's `cluster` (module docs, "Input").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`; `ERR_DEPENDENCY_UNAVAILABLE` with no verified cluster; `AUZ_DENIED` for another cluster's
/// System scope; `AUZ_NOT_FOUND` for an ID that does not parse canonically.
pub(super) fn target(
    request: &DispatchRequest,
    cluster: Option<ClusterId>,
) -> Result<Asked, ErrorCode> {
    let get = request.operation == OP_SYSTEM_NAMESPACES_GET;
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32
        || request.if_match.is_some()
        || !request.body.is_empty()
        || !request.query.is_empty()
    {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let want = if get {
        PARAM_NAMESPACE_ID
    } else {
        PARAM_TENANT_ID
    };
    let [param] = request.path_params.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if param.name != want {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC system namespace read: a system scope of another cluster; refused");
        return Err(auz::AUZ_DENIED);
    }
    // the typed ID must round-trip to the very text sent; anything else is a tenant or namespace that does not exist
    let text = &param.value;
    let asked = if get {
        NamespaceId::parse_text(text)
            .ok()
            .filter(|n| n.to_text() == *text)
            .map(Asked::Namespace)
    } else {
        TenantId::parse_text(text)
            .ok()
            .filter(|t| t.to_text() == *text)
            .map(Asked::Tenant)
    };
    asked.ok_or(auz::AUZ_NOT_FOUND)
}

/// The 200 body of CP-019's answer to `asked` (module docs, "View"): the list's views of `tenant`'s `namespaces` in
/// the order given, or the get's one view of the namespace in its owner tenant.
pub(super) fn render(asked: Asked, tenant: TenantId, namespaces: &[NamespaceId]) -> Vec<u8> {
    match asked {
        Asked::Tenant(_) => {
            let views: Vec<_> = namespaces.iter().map(|n| view_of(tenant, *n)).collect();
            serde_json::json!({ "namespaces": views })
                .to_string()
                .into_bytes()
        }
        Asked::Namespace(n) => view_of(tenant, n).to_string().into_bytes(),
    }
}

/// `metadata.system_tenant_namespaces.list` / `metadata.system_namespaces.get` (module docs), over `deps`, the
/// catalog stand-in `source` and the kernel clock reading `clock`.
pub(crate) fn answer<D, S>(
    deps: &D,
    source: &S,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse
where
    D: SessionResolveDeps,
    S: SystemNamespaceSource + ?Sized,
{
    let asked = match target(request, deps.cluster()) {
        Ok(a) => a,
        Err(code) => return problem(code, id),
    };
    let deadline = match super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-03 INV-MD-02: (purpose 44) the scope comes from the kernel's grant over the live view, never the request
    let grant = match nv_stx_kernel::authority::mint_system_inventory_read_grant(
        &live,
        deps.local(),
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC system namespace read: grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let scope = MetadataScope::for_system_inventory_read(grant);
    let read = match asked {
        Asked::Tenant(t) => deps
            .block_on(list_tenant_namespaces_system(
                deps.authority(),
                &scope,
                t,
                source,
            ))
            .map(|o| o.map(|ns| (t, ns))),
        Asked::Namespace(n) => deps
            .block_on(read_namespace_system(deps.authority(), &scope, n, source))
            .map(|o| o.map(|s| (s.tenant, vec![s.namespace]))),
    };
    match read {
        Ok(Some((tenant, namespaces))) => DispatchResponse {
            status: 200,
            body: render(asked, tenant, &namespaces),
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        // (SEAM-14 §3.22, nv-stx7's condition 7) a missing tenant or namespace is the plain 404, never concealed
        Ok(None) => problem(auz::AUZ_NOT_FOUND, id),
        Err(e) => {
            tracing::info!(code = %e.code(), "SCC system namespace read refused by CP-019");
            problem(e.code(), id)
        }
    }
}

#[cfg(test)]
mod tests;
