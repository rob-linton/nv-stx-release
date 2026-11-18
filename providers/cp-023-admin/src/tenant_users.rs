//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 3): CP-023's handler for the tenant user reads, SEAM-17
//! `GET /v1/tenants/{tenant_id}/users/{principal_id}` (`tenants.users.get`) and `GET /v1/tenants/{tenant_id}/users`
//! (`tenants.users.list`), cluster authority. The read and the decision are CP-019's (storage's
//! `scc_metadata::tenant_users`): CP-023 pre-checks and forwards the inner `metadata.tenant_users.get` / `.list` through
//! the agent (SEAM-16 host method 0x0101 `metadata.dispatch`).
//!
//! Order (each refusal forwards nothing):
//! 1. The target chain is exactly `[tenant]` (the agent fills the caller's home tenant), fields 3 and 4 agree on a
//!    cluster authority and field 14 is not 0; no body and no `If-Match`: anything else is malformed.
//! 2. A system principal is the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner nv-stx7's
//!    condition 5): the agent answers an authorized one `ERR_FEATURE_PLANNED` after storage's evaluate and sends nothing
//!    here, so one reaching CP-023 carries no `ALLOW` CP-023 can see.
//! 3. A tenant principal of another tenant than the chain's: the concealed not-found on the get and on the list, the
//!    answer a missing tenant gets (the tenant is in the path; SEAM-03 owner nv-stx5's C2: refused before any read).
//! 4. Any query is `MGT_FIELD_INVALID` (the routes take none). The get's one path parameter is `principal_id`; text that
//!    is not a canonical `PrincipalId` is the concealed not-found too, as an unknown user. The list takes none.
//! 5. The inner request carries the same `request_id`, chain, principal, deadline and field 14, and the get's ID in its
//!    canonical text. CP-019's answer is passed through as it is; a forward that sent nothing or got no answer is
//!    `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote nothing: retry).

use nv_stx_errors::{auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::principal::PrincipalHome;

use crate::security_profile::{Forwarded, MetadataForward, refuse};
use crate::tenant_installation::{reader_of, target_of};

/// `GET /v1/tenants/{tenant_id}/users/{principal_id}` (SEAM-17 registry row).
pub const GET_OPERATION: &str = "tenants.users.get";
/// `GET /v1/tenants/{tenant_id}/users` (SEAM-17 registry row).
pub const LIST_OPERATION: &str = "tenants.users.list";
/// The inner operations CP-019 serves for them (storage's allowlist rows for CP-023).
pub const INNER_GET: &str = "metadata.tenant_users.get";
pub const INNER_LIST: &str = "metadata.tenant_users.list";
/// The get's one path parameter.
pub const PARAM_PRINCIPAL_ID: &str = "principal_id";

/// Handles one user get or list (the order above). `request` is the route's dispatch as the agent sent it.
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
    let (Some(tenant), Some(principal)) = (target_of(&request.target_chain), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.if_match.is_some() || !request.body.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    match principal.home {
        // SEAM-14 INV-AUZ-17: (nv-stx7's condition 5) a system principal is never told a tenant or user is missing
        PrincipalHome::System => {
            tracing::info!(
                "cp-023: tenant user read refused: a system principal reached the handler"
            );
            return refuse(auz::AUZ_DENIED, &id);
        }
        // SEAM-14 INV-AUZ-62: only a principal of this tenant can be its root; another tenant's sees what a missing
        // tenant sees, on the get and the list alike
        PrincipalHome::Tenant(t) if *t.as_bytes() != tenant => {
            tracing::info!("cp-023: tenant user read refused: the caller is not of the tenant");
            return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
        }
        PrincipalHome::Tenant(_) => {}
    }
    // the routes take no query parameter: any query is refused, never ignored
    if !request.query.is_empty() {
        return refuse(nv_stx_errors::mgt::MGT_FIELD_INVALID, &id);
    }
    let path_params = match (get, request.path_params.as_slice()) {
        (false, []) => Vec::new(),
        (true, [p]) if p.name == PARAM_PRINCIPAL_ID => {
            // an unparseable or non-canonical ID answers exactly as an unknown user does, nothing sent
            let Some(user) = nv_stx_types::id::PrincipalId::parse_text(&p.value)
                .ok()
                .filter(|u| u.to_text() == p.value)
            else {
                return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
            };
            vec![dispatch::PathParam {
                name: PARAM_PRINCIPAL_ID.to_owned(),
                value: user.to_text(),
            }]
        }
        _ => return refuse(err::ERR_MALFORMED_MESSAGE, &id),
    };
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: if get { INNER_GET } else { INNER_LIST }.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params,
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
            tracing::warn!("cp-023: tenant user read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

#[cfg(test)]
#[path = "tenant_users_tests.rs"]
mod tests;
