//! S4.19 T3: CP-023's handler for `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/ownership` (SEAM-17 registry
//! row `namespaces.buckets.ownership.transfer`, cluster authority, ProductDispatch(ProductAdmin), audit code 120;
//! SEAM-21 §3.10 owner-only slice). As for the `/limits` change ([`crate::limits`]), CP-023 judges the request and
//! CP-019 owns the decision and the write: CP-023 sends the inner `metadata.bucket_ownership.transfer` through the
//! agent's host method 0x0101 ([`MetadataForward`]), and storage runs it on CP-019's `bucket_ownership`.
//!
//! - **Who.** The dispatch's principal (field 4) must be of the chain's own tenant. That is a pre-check only, and a
//!   principal of another tenant (or the system) gets exactly the missing-bucket answer, the concealed not-found
//!   (SEAM-14 condition 2): the decision (the bucket's owner or a `namespace.admin` of its namespace) is CP-019's, in
//!   the write's own transaction. CP-023 sends no role.
//! - **Inputs.** The chain is `[tenant, namespace]`; field 6 is the one `bucket_id` the agent parsed; `If-Match` is
//!   required (`ERR_PRECONDITION_REQUIRED`, 428), and so are fields 9 and 14. The revision is the bucket's policy
//!   generation itself (it starts at 1), so `"r0"` names no state (`ERR_REVISION_CONFLICT`, 412) and is never sent. The
//!   body is forwarded unchanged; storage parses it.
//! - **Success.** CP-019's 200 must carry its revision and this namespace's T1 `AuditRef` (`check_route_audit`,
//!   SEAM-17 INV-MGT-12); otherwise the answer is `ERR_OUTCOME_UNKNOWN`, reconciled by the key fingerprint.
//! - **Outcome unknown.** `MD_AMBIGUOUS_COMMIT` and a forward with no answer are `ERR_OUTCOME_UNKNOWN`; any other
//!   refusal is CP-019's or storage's, passed through (`AUZ_DENIED`, `AUZ_NOT_FOUND`, `ERR_REVISION_CONFLICT`, the
//!   concealed not-found, `ERR_IDEMPOTENCY_KEY_REUSED`, and `ERR_FEATURE_PLANNED` while the node meters).
// SEAM-21 INV-ADM-15: owner-only slice; drain, capacity and attribution owed

use nv_stx_errors::{ErrorCode, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};

use crate::security_profile::{Forwarded, MetadataForward};

/// `POST /v1/namespaces/{namespace_id}/buckets/{bucket_id}/ownership`.
pub const OPERATION: &str = "namespaces.buckets.ownership.transfer";
/// The inner operation CP-019 serves for it (storage's allowlist row for CP-023).
pub const INNER_OPERATION: &str = "metadata.bucket_ownership.transfer";

/// Whether `operation` is this module's route.
#[must_use]
pub fn serves(operation: &str) -> bool {
    operation == OPERATION
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a bucket ownership refusal rendered no problem document");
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

/// The `(tenant, namespace)` of a `[tenant, namespace]` chain.
fn target_of(chain: &[ScopeRef]) -> Option<([u8; 16], [u8; 16])> {
    let id = |s: &ScopeRef, kind: ScopeKind| {
        let b = <[u8; 16]>::try_from(s.id.as_slice()).ok()?;
        (s.kind == kind as i32 && b != [0; 16]).then_some(b)
    };
    let [t, n] = chain else { return None };
    Some((id(t, ScopeKind::Tenant)?, id(n, ScopeKind::Namespace)?))
}

/// The pre-check of the dispatch's principal against `tenant`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` when fields 3 and 4 are absent or disagree (a host defect); the concealed not-found for a
/// principal of another tenant or of the system (the missing-bucket answer, SEAM-14 condition 2).
fn caller_in(request: &DispatchRequest, tenant: &[u8; 16]) -> Result<(), ErrorCode> {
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
    if !matches!(authority, AuthorityScope::Cluster(_)) || principal.authority != authority {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-62: a pre-check only; another tenant's principal learns nothing of this tenant's buckets
    match principal.home {
        PrincipalHome::Tenant(t) if t.as_bytes() == tenant => Ok(()),
        _ => Err(err::ERR_CONCEALED_NOT_FOUND),
    }
}

/// Whether CP-019's problem leaves the write's outcome unknown (SEAM-20 effect `unknown`: `MD_AMBIGUOUS_COMMIT`).
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

/// Handles the transfer route (module docs); `request.operation` is [`OPERATION`].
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
    if request.operation != OPERATION {
        return refuse(err::ERR_UNSUPPORTED, &id);
    }
    let Some((tenant, namespace)) = target_of(&request.target_chain) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = caller_in(request, &tenant) {
        tracing::info!(code = %code, "cp-023: bucket ownership transfer refused by the pre-check");
        return refuse(code, &id);
    }
    let bucket = match request.path_params.as_slice() {
        [p] if p.name == "bucket_id" => nv_stx_types::id::BucketId::parse_text(&p.value).ok(),
        _ => None,
    };
    if bucket.is_none() {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    if request.principal_state_generation == 0 {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    }
    let Some(revision) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, &id);
    };
    // the bucket's policy generation starts at 1: "r0" names no state, so it can never match
    if revision == 0 {
        return refuse(err::ERR_REVISION_CONFLICT, &id);
    }
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: request.path_params.clone(),
        principal: request.principal.clone(),
        if_match: Some(revision),
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the transfer's T1 audit row, in this namespace, committed with it
            if let Err(why) = dispatch::check_route_audit(&r, &tenant, &namespace) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's bucket ownership 200 has no T1 audit reference"
                );
                return unknown(&id, &fp);
            }
            if r.etag_revision.is_none() {
                tracing::error!("cp-023: CP-019's bucket ownership 200 has no revision");
                return unknown(&id, &fp);
            }
            r
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(&id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: bucket ownership transfer forwarded with no answer");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "bucket_ownership_tests.rs"]
mod tests;
