//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 2): CP-023's handler for a namespace's bucket reads, SEAM-17
//! `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}` (`namespaces.buckets.get`) and
//! `GET /v1/namespaces/{namespace_id}/buckets` (`namespaces.buckets.list`), cluster authority, API-B05. The read and the
//! decision are CP-019's (storage's `scc_metadata::namespace_buckets`): CP-023 pre-checks and forwards the inner
//! `metadata.namespace_buckets.get` / `.list` through the agent (SEAM-16 host method 0x0101 `metadata.dispatch`).
//!
//! Order (each refusal forwards nothing):
//! 1. The target chain is exactly `[tenant, namespace, bucket]` for the get and `[tenant, namespace]` for the list (the
//!    agent fills the caller's home tenant and the path's IDs), fields 3 and 4 agree on a cluster authority and field 14
//!    is not 0; no body, no `If-Match` and no path parameter (the IDs are the chain, never parameters): anything else is
//!    malformed.
//! 2. A system principal is the system deny `AUZ_DENIED`, never the concealed not-found (SEAM-14 owner nv-stx7's
//!    condition 5): the agent answers an authorized one `ERR_FEATURE_PLANNED` after storage's evaluate and sends nothing
//!    here, so one reaching CP-023 carries no `ALLOW` CP-023 can see.
//! 3. A tenant principal of another tenant than the chain's: the concealed not-found on the get and on the list alike,
//!    the answer an unknown namespace or bucket gets (nv-stx7's conditions 1 and 5 one level down; SEAM-03 owner
//!    nv-stx5's C2: refused before any read).
//! 4. Any query is `MGT_FIELD_INVALID` (the routes take none).
//! 5. The inner request carries the same `request_id`, chain, principal, deadline and field 14. CP-019's answer is passed
//!    through as it is; a forward that sent nothing or got no answer is `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote
//!    nothing: retry).

use nv_stx_errors::{auz, err};
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::principal::PrincipalHome;

use crate::security_profile::{Forwarded, MetadataForward, refuse};
use crate::tenant_installation::reader_of;

/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}` (SEAM-17 registry row).
pub const GET_OPERATION: &str = "namespaces.buckets.get";
/// `GET /v1/namespaces/{namespace_id}/buckets` (SEAM-17 registry row).
pub const LIST_OPERATION: &str = "namespaces.buckets.list";
/// The inner operations CP-019 serves for them (storage's allowlist rows for CP-023).
pub const INNER_GET: &str = "metadata.namespace_buckets.get";
pub const INNER_LIST: &str = "metadata.namespace_buckets.list";

/// The tenant a `[tenant, namespace, bucket]` (`get`) or `[tenant, namespace]` chain names, or `None` for any other
/// chain or an all-zero ID.
fn tenant_of(chain: &[ScopeRef], get: bool) -> Option<[u8; 16]> {
    let id = |s: &ScopeRef, kind: ScopeKind| {
        (s.kind == kind as i32)
            .then(|| <[u8; 16]>::try_from(s.id.as_slice()).ok())
            .flatten()
            .filter(|i| *i != [0; 16])
    };
    let (t, n) = match (get, chain) {
        (true, [t, n, b]) => {
            id(b, ScopeKind::Bucket)?;
            (t, n)
        }
        (false, [t, n]) => (t, n),
        _ => return None,
    };
    id(n, ScopeKind::Namespace)?;
    id(t, ScopeKind::Tenant)
}

/// Handles one bucket get or list (the order above). `request` is the route's dispatch as the agent sent it.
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
    let (Some(tenant), Some(principal)) =
        (tenant_of(&request.target_chain, get), reader_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.if_match.is_some() || !request.body.is_empty() || !request.path_params.is_empty() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    match principal.home {
        // SEAM-14 INV-AUZ-17: (nv-stx7's condition 5) a system principal is never told a namespace or bucket is missing
        PrincipalHome::System => {
            tracing::info!(
                "cp-023: namespace bucket read refused: a system principal reached the tenant handler"
            );
            return refuse(auz::AUZ_DENIED, &id);
        }
        // SEAM-14 INV-AUZ-62: only a principal of the namespace's tenant can be its root; another tenant's sees what an
        // unknown namespace or bucket sees, on the get and the list alike
        PrincipalHome::Tenant(t) if *t.as_bytes() != tenant => {
            tracing::info!(
                "cp-023: namespace bucket read refused: the caller is not of the tenant"
            );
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
            tracing::warn!("cp-023: namespace bucket read not answered by CP-019");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

#[cfg(test)]
#[path = "namespace_buckets_tests.rs"]
mod tests;
