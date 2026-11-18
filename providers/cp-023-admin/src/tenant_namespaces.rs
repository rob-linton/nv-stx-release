//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 4): CP-023's handler for the namespace reads, SEAM-17
//! `GET /v1/tenants/{tenant_id}/namespaces` (`tenants.namespaces.list`) and `GET /v1/namespaces/{namespace_id}`
//! (`namespaces.get`), cluster authority, API-B05. The read and the decision are CP-019's (storage's
//! `scc_metadata::tenant_namespaces`): CP-023 pre-checks and forwards the inner `metadata.tenant_namespaces.list` /
//! `metadata.namespaces.get` through the agent (SEAM-16 host method 0x0101 `metadata.dispatch`).
//!
//! Order (each refusal forwards nothing):
//! 1. The target chain is exactly `[tenant]` for the list and `[tenant, namespace]` for the get (the agent fills the
//!    caller's home tenant and the path's namespace), fields 3 and 4 agree on a cluster authority and field 14 is not 0;
//!    no body, no `If-Match` and no path parameter (the IDs are the chain): anything else is malformed.
//! 2. A system principal on a tenant chain is the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner
//!    nv-stx7's condition 5): the agent sends an authorized system caller on a `[System]` chain (below), so one reaching
//!    CP-023 on a tenant chain carries no `ALLOW` CP-023 can see.
//! 3. A tenant principal of another tenant than the chain's: the concealed not-found on the list and the get alike,
//!    the answer a missing tenant or namespace gets (nv-stx7's condition 1; SEAM-03 owner nv-stx5's (a): refused before
//!    any read).
//! 4. Any query is `MGT_FIELD_INVALID` (the routes take none).
//! 5. The inner request carries the same `request_id`, chain, principal, deadline and field 14. CP-019's answer is passed
//!    through as it is; a forward that sent nothing or got no answer is `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote
//!    nothing: retry).
//!
//! (S4.19 T1 slice 6; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026) A system caller's read arrives on a
//! `[System(cluster)]` chain, after the agent's System evaluate allowed it (a `system.super-admin` or `system.read-only`
//! binding), with the checks of the system tenant read ([`crate::tenants::forward_system`]): the list carries exactly
//! the path parameter `tenant_id`, the get exactly `namespace_id`; a tenant principal on that chain is the system deny;
//! any query is `MGT_FIELD_INVALID`. It forwards the inner `metadata.system_tenant_namespaces.list` /
//! `metadata.system_namespaces.get` with the same fields and the path parameter; CP-019's answer (the plain 404 of a
//! missing tenant or namespace, the list's `MD_BOUND_EXCEEDED`, the 503 of no catalog) passes through as it is. The
//! decision is never CP-023's, and the tenant path above is unchanged.

use nv_stx_errors::{auz, err};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::principal::PrincipalHome;

use crate::security_profile::{Forwarded, MetadataForward, refuse};
use crate::tenant_installation::reader_of;

/// `GET /v1/tenants/{tenant_id}/namespaces` (SEAM-17 registry row).
pub const LIST_OPERATION: &str = "tenants.namespaces.list";
/// `GET /v1/namespaces/{namespace_id}` (SEAM-17 registry row).
pub const GET_OPERATION: &str = "namespaces.get";
/// The inner operations CP-019 serves for them (storage's allowlist rows for CP-023).
pub const INNER_LIST: &str = "metadata.tenant_namespaces.list";
pub const INNER_GET: &str = "metadata.namespaces.get";
/// (S4.19 T1 slice 6) The inner operations CP-019 serves for a system caller (storage's allowlist rows for CP-023).
pub const INNER_SYSTEM_LIST: &str = "metadata.system_tenant_namespaces.list";
pub const INNER_SYSTEM_GET: &str = "metadata.system_namespaces.get";
/// (S4.19 T1 slice 6) The list's path parameter on the system path.
pub const PARAM_TENANT_ID: &str = "tenant_id";
/// (S4.19 T1 slice 6) The get's path parameter on the system path.
pub const PARAM_NAMESPACE_ID: &str = "namespace_id";

/// The tenant a `[tenant, namespace]` (`get`) or `[tenant]` chain names, or `None` for any other chain or an all-zero
/// ID.
fn tenant_of(chain: &[ScopeRef], get: bool) -> Option<[u8; 16]> {
    let id = |s: &ScopeRef, kind: ScopeKind| {
        (s.kind == kind as i32)
            .then(|| <[u8; 16]>::try_from(s.id.as_slice()).ok())
            .flatten()
            .filter(|i| *i != [0; 16])
    };
    let t = match (get, chain) {
        (true, [t, n]) => {
            id(n, ScopeKind::Namespace)?;
            t
        }
        (false, [t]) => t,
        _ => return None,
    };
    id(t, ScopeKind::Tenant)
}

/// Handles one namespace list or get (the order above). `request` is the route's dispatch as the agent sent it.
pub fn read(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let get = request.operation == GET_OPERATION;
    // (S4.19 T1 slice 6) a system caller's read on the `[System]` chain (module docs); the tenant path below is untouched
    if let Some(cluster) = crate::tenants::system_chain(&request.target_chain) {
        let (param, inner) = if get {
            (PARAM_NAMESPACE_ID, INNER_SYSTEM_GET)
        } else {
            (PARAM_TENANT_ID, INNER_SYSTEM_LIST)
        };
        return crate::tenants::forward_system(request, forward, &id, cluster, Some(param), inner);
    }
    let (Some(tenant), Some(principal)) =
        (tenant_of(&request.target_chain, get), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.if_match.is_some() || !request.body.is_empty() || !request.path_params.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    match principal.home {
        // SEAM-14 INV-AUZ-17: (nv-stx7's condition 5) a system principal is never told a tenant or namespace is missing
        PrincipalHome::System => {
            tracing::info!(
                "cp-023: namespace read refused: a system principal reached the handler"
            );
            return refuse(auz::AUZ_DENIED, &id);
        }
        // SEAM-14 INV-AUZ-62: only a principal of the tenant can be its root; another tenant's sees what a missing
        // tenant or namespace sees, on the list and the get alike
        PrincipalHome::Tenant(t) if *t.as_bytes() != tenant => {
            tracing::info!("cp-023: namespace read refused: the caller is not of the tenant");
            return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
        }
        PrincipalHome::Tenant(_) => {}
    }
    // the routes take no query parameter: any query is refused, never ignored
    if !request.query.is_empty() {
        return refuse(nv_stx_errors::mgt::MGT_FIELD_INVALID, &id);
    }
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: if get { INNER_GET } else { INNER_LIST }.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-023: namespace read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

#[cfg(test)]
#[path = "tenant_namespaces_tests.rs"]
mod tests;
