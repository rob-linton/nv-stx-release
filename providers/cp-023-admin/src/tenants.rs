//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 1): CP-023's handler for the tenant reads, SEAM-17
//! `GET /v1/tenants/{tenant_id}` (`tenants.get`) and `GET /v1/tenants` (`tenants.list`), cluster authority, API-B05. The
//! read and the decision are CP-019's (storage's `scc_metadata::tenants`): CP-023 pre-checks and forwards the inner
//! `metadata.tenants.get` / `.list` through the agent (SEAM-16 host method 0x0101 `metadata.dispatch`).
//!
//! Order (each refusal forwards nothing):
//! 1. The target chain is exactly `[tenant]` (for the list the agent fills the caller's home tenant), fields 3 and 4
//!    agree on a cluster authority and field 14 is not 0; no body, no `If-Match` and no path parameter (the tenant is
//!    the chain, never a parameter): anything else is malformed.
//! 2. A system principal on a `[tenant]` chain is the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14
//!    owner nv-stx7's condition 5): the agent sends an authorized system caller on a `[System]` chain (below), so one
//!    reaching CP-023 on a tenant chain carries no `ALLOW` CP-023 can see.
//! 3. A tenant principal of another tenant than the chain's: on the get the concealed not-found, the answer an unknown
//!    tenant gets (nv-stx7's conditions 1 and 5; SEAM-03 owner nv-stx5's C2: refused before any read); on the list the
//!    plain `AUZ_DENIED` (condition 6).
//! 4. Any query is `MGT_FIELD_INVALID` (the routes take none).
//! 5. The inner request carries the same `request_id`, chain, principal, deadline and field 14. CP-019's answer is passed
//!    through as it is; a forward that sent nothing or got no answer is `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote
//!    nothing: retry).
//!
//! (S4.19 T1 slice 5; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026) A system caller's read arrives on a
//! `[System(cluster)]` chain, after the agent's System evaluate allowed it (a `system.super-admin` or `system.read-only`
//! binding): fields 3 and 4 agree on the cluster authority the chain names and field 14 is not 0; the principal is
//! System-home (a tenant principal on that chain is the system deny `AUZ_DENIED`); the get carries exactly the path
//! parameter `tenant_id`, the list none; no body, no `If-Match`; any query is `MGT_FIELD_INVALID`. It forwards the inner
//! `metadata.system_tenants.get` / `.list` with the same fields and the path parameter; CP-019's answer (the plain 404
//! for a missing tenant, the list's `MD_BOUND_EXCEEDED`) passes through as it is. The decision is never CP-023's.

use nv_stx_errors::{auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::principal::PrincipalHome;

use crate::security_profile::{Forwarded, MetadataForward, refuse};
use crate::tenant_installation::{reader_of, target_of};

/// `GET /v1/tenants/{tenant_id}` (SEAM-17 registry row).
pub const GET_OPERATION: &str = "tenants.get";
/// `GET /v1/tenants` (SEAM-17 registry row).
pub const LIST_OPERATION: &str = "tenants.list";
/// The inner operations CP-019 serves for them (storage's allowlist rows for CP-023).
pub const INNER_GET: &str = "metadata.tenants.get";
pub const INNER_LIST: &str = "metadata.tenants.list";
/// (S4.19 T1 slice 5) The inner operations CP-019 serves for a system caller (storage's allowlist rows for CP-023).
pub const INNER_SYSTEM_GET: &str = "metadata.system_tenants.get";
pub const INNER_SYSTEM_LIST: &str = "metadata.system_tenants.list";
/// The get's one path parameter on the system path.
pub const PARAM_TENANT_ID: &str = "tenant_id";

/// (S4.19 T1 slice 5) The cluster a `[System(cluster)]` chain names, if that is the chain. (Slice 6) Also the namespace
/// reads' System branch ([`crate::tenant_namespaces`]).
pub(crate) fn system_chain(chain: &[dispatch::ScopeRef]) -> Option<[u8; 16]> {
    let [s] = chain else { return None };
    if s.kind != ScopeKind::System as i32 {
        return None;
    }
    <[u8; 16]>::try_from(s.id.as_slice())
        .ok()
        .filter(|i| *i != [0; 16])
}

/// Handles one tenant get or list (the order above). `request` is the route's dispatch as the agent sent it.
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
    if let Some(cluster) = system_chain(&request.target_chain) {
        return read_system(request, forward, &id, get, cluster);
    }
    let (Some(tenant), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.if_match.is_some() || !request.body.is_empty() || !request.path_params.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    match principal.home {
        // SEAM-14 INV-AUZ-17: (nv-stx7's condition 5) a system principal is never told a tenant is missing
        PrincipalHome::System => {
            tracing::info!(
                "cp-023: tenant read refused: a system principal reached the tenant handler"
            );
            return refuse(auz::AUZ_DENIED, &id);
        }
        // SEAM-14 INV-AUZ-62: only a principal of this tenant can be its root; another tenant's sees what an unknown
        // tenant ID sees on the get, and the plain deny on the list
        PrincipalHome::Tenant(t) if *t.as_bytes() != tenant => {
            tracing::info!("cp-023: tenant read refused: the caller is not of the tenant");
            return refuse(
                if get {
                    err::ERR_CONCEALED_NOT_FOUND
                } else {
                    auz::AUZ_DENIED
                },
                &id,
            );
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
            tracing::warn!("cp-023: tenant read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

/// (S4.19 T1 slice 5) A system caller's get or list on the `[System(cluster)]` chain (module docs).
fn read_system(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    id: &[u8; 16],
    get: bool,
    cluster: [u8; 16],
) -> DispatchResponse {
    let (param, inner) = if get {
        (Some(PARAM_TENANT_ID), INNER_SYSTEM_GET)
    } else {
        (None, INNER_SYSTEM_LIST)
    };
    forward_system(request, forward, id, cluster, param, inner)
}

/// (S4.19 T1 slice 5) A system caller's read on the `[System(cluster)]` chain (module docs): the checks, then the inner
/// `inner` forwarded with the same fields. `param` is the one path parameter the route carries (`None`: none). (Slice 6)
/// Shared with the namespace reads' System branch ([`crate::tenant_namespaces`]), each with its own parameter and inner
/// operation.
pub(crate) fn forward_system(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    id: &[u8; 16],
    cluster: [u8; 16],
    param: Option<&str>,
    inner: &str,
) -> DispatchResponse {
    use nv_stx_types::principal::AuthorityScope;
    let Some(principal) = reader_of(request) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // the chain names the cluster whose authority the session is (fields 3 and 4 already agree)
    if !matches!(principal.authority, AuthorityScope::Cluster(c) if *c.as_bytes() == cluster) {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    }
    let params_ok = match (param, request.path_params.as_slice()) {
        (Some(name), [p]) => p.name == name,
        (None, []) => true,
        _ => false,
    };
    if request.if_match.is_some() || !request.body.is_empty() || !params_ok {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    }
    // SEAM-14 INV-AUZ-17: the System target is a system principal's only; a tenant principal there is the system deny
    if principal.home != PrincipalHome::System {
        tracing::info!("cp-023: system read refused: a tenant principal on the System chain");
        return refuse(auz::AUZ_DENIED, id);
    }
    if !request.query.is_empty() {
        return refuse(nv_stx_errors::mgt::MGT_FIELD_INVALID, id);
    }
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: inner.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        path_params: request.path_params.clone(),
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-023: system read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id)
        }
    }
}

#[cfg(test)]
#[path = "tenants_tests.rs"]
mod tests;
