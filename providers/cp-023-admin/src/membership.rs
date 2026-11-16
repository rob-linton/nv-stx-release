//! S6.23 M9-2: CP-023's handlers for the cluster-membership routes (SEAM-11 `S/membership`; SEAM-17 registry rows
//! `system.membership.get` and `system.membership.members.declare`, cluster authority, ProductDispatch(ProductAdmin);
//! nv-stx3's owner rulings R17-R21 of 16 November 2026, R19 as amended). As for the `/limits` routes
//! ([`crate::limits`]), CP-023 judges the request and CP-019 owns the read and the write: CP-023 sends the inner
//! `metadata.cluster_membership.*` operation through the agent's host method 0x0101 ([`MetadataForward`]).
//!
//! - **Who.** The dispatch's principal (field 4) must be a system principal at the dispatch's cluster authority, and the
//!   target chain exactly `[Cluster(that cluster)]`; otherwise `AUZ_DENIED` (a tenant principal) or
//!   `ERR_MALFORMED_MESSAGE` (a host defect), before anything is sent. That is a pre-check only: CP-019 decides, in the
//!   write's own transaction (an Active system principal at the session's principal state generation, R18 interim).
//! - **`GET /v1/system/membership`**: CP-019's view passed through; a forward with no answer is
//!   `ERR_DEPENDENCY_UNAVAILABLE` (a read wrote nothing).
//! - **`PUT /v1/system/membership/members/{node_id}`**: `If-Match` (`"r0"`: no record), field 9 and field 14 are
//!   required. CP-019's 200 must carry the infrastructure stream's T2 `AuditRef` (`check_system_audit`), otherwise the
//!   answer is `ERR_OUTCOME_UNKNOWN`, reconciled by the key fingerprint; so are CP-019's ambiguous commit and a forward
//!   with no answer. Any other refusal is CP-019's, passed through.
//! - **`POST .../members/{node_id}/drain`, `DELETE .../members/{node_id}`** (S6.23 M9-2b, nv-stx3's R28): the
//!   declare's rules exactly, forwarded as `metadata.cluster_membership.drain` and `.remove`.
//! - **Revisions.** The route's revision is the record's own revision (`"r0"` names no record, the first declare
//!   writes revision 1).

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

use crate::security_profile::{Forwarded, MetadataForward};

/// `GET /v1/system/membership`.
pub const OP_GET: &str = "system.membership.get";
/// `PUT /v1/system/membership/members/{node_id}`.
pub const OP_DECLARE: &str = "system.membership.members.declare";
/// S6.23 M9-2b: `POST /v1/system/membership/members/{node_id}/drain`.
pub const OP_DRAIN: &str = "system.membership.members.drain";
/// S6.23 M9-2b: `DELETE /v1/system/membership/members/{node_id}`.
pub const OP_REMOVE: &str = "system.membership.members.remove";

/// The inner operations CP-019 serves for these routes (storage's allowlist rows for CP-023).
const INNER_GET: &str = "metadata.cluster_membership.get";
const INNER_DECLARE: &str = "metadata.cluster_membership.declare";
const INNER_DRAIN: &str = "metadata.cluster_membership.drain";
const INNER_REMOVE: &str = "metadata.cluster_membership.remove";

/// Whether `operation` is one of this module's routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(operation, OP_GET | OP_DECLARE | OP_DRAIN | OP_REMOVE)
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a membership refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// A write whose outcome is unknown, reconciled by the route's idempotency record (SEAM-20 INV-ERR-13).
fn unknown(id: &[u8; 16], key_fingerprint: &[u8; 8]) -> DispatchResponse {
    dispatch::problem_response_reconciled(
        err::ERR_OUTCOME_UNKNOWN,
        id,
        Some(nv_stx_errors::map::problem::ProblemReconcile::idempotency(
            key_fingerprint,
        )),
    )
    .unwrap_or_else(|| refuse(err::ERR_OUTCOME_UNKNOWN, id))
}

/// The pre-check (module docs "Who").
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` when fields 3 and 4 are absent or disagree, or the chain is not exactly the authority's
/// cluster (a host defect); `AUZ_DENIED` for a principal homed in a tenant.
fn system_caller(request: &DispatchRequest) -> Result<(), ErrorCode> {
    let authority = request
        .authority
        .as_ref()
        .and_then(dispatch::AuthorityScope::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let AuthorityScope::Cluster(cluster) = authority else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if principal.authority != authority {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-17 INV-MGT-08: (R17) the chain is the dispatch's own cluster, nothing else
    let [c] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if c.kind != ScopeKind::Cluster as i32 || c.id.as_slice() != cluster.as_bytes().as_slice() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // (R18 interim) only a system principal acts on the cluster's membership; CP-019 decides in the transaction
    match principal.home {
        PrincipalHome::System => Ok(()),
        PrincipalHome::Tenant(_) => Err(auz::AUZ_DENIED),
    }
}

/// The inner request: the dispatch's own request ID, chain, principal (field 4), idempotency binding (9), If-Match,
/// body, deadline and principal state generation (14) as the agent sent them, no field 3.
fn inner(request: &DispatchRequest, operation: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        if_match: request.if_match,
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// Whether CP-019's problem leaves the write's outcome unknown (SEAM-20 effect `unknown`: `MD_AMBIGUOUS_COMMIT`).
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

fn get(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    if let Err(code) = system_caller(request) {
        return refuse(code, id);
    }
    match forward.forward(&inner(request, INNER_GET)) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

/// A membership write (declare; M9-2b drain and remove): forwarded as `inner_op` (module docs).
fn declare(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
    inner_op: &str,
) -> DispatchResponse {
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = system_caller(request) {
        tracing::info!(code = %code, inner_op, "cp-023: membership write refused by the pre-check");
        return refuse(code, id);
    }
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if request.principal_state_generation == 0 {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    }
    if request.if_match.is_none() {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    }
    match forward.forward(&inner(request, inner_op)) {
        Forwarded::Answered(r) if (200..300).contains(&r.status) => {
            // SEAM-17 INV-MGT-12: the declare's infrastructure T2 row, committed with it (R20)
            if let Err(why) = dispatch::check_system_audit(&r) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's membership 200 has no infrastructure audit reference"
                );
                return unknown(id, &fp);
            }
            r
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: membership declare forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// Handles one membership route (module docs); `request.operation` is one [`serves`] names.
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    match request.operation.as_str() {
        OP_GET => get(request, &id, forward),
        OP_DECLARE => declare(request, &id, forward, INNER_DECLARE),
        OP_DRAIN => declare(request, &id, forward, INNER_DRAIN),
        OP_REMOVE => declare(request, &id, forward, INNER_REMOVE),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
#[path = "membership_tests.rs"]
mod tests;
