//! WP-D3-19 task 2 (S4.19 slice (b)): CP-023's handlers for the tenant and namespace `/limits` routes (SEAM-21 §3.5,
//! §3.20; SEAM-17 registry rows `tenants.limits.{get,update}` and `namespaces.limits.{get,update}`, cluster authority,
//! ProductDispatch). As for the security-profile route ([`crate::security_profile`]), CP-023 judges the request and
//! CP-019 owns the read and the write: CP-023 sends the inner `metadata.*_limits.*` operation through the agent's host
//! method 0x0101 ([`MetadataForward`]), and storage runs it on CP-019's `scope_limits`.
//!
//! - **Who.** The dispatch's principal (field 4, filled by the agent from the verified cluster session) must be of the
//!   target's own tenant, otherwise `AUZ_DENIED`, before anything is read or sent. That is a pre-check only: the
//!   decision for a write is CP-019's owner check, in the write's own transaction (only the tenant's Active root, at
//!   the session's principal state generation; SEAM-14 INV-AUZ-62, OD-AUZ-30). CP-023 sends no role: CP-019 never
//!   takes one from a request.
//! - **`PATCH /v1/tenants/{tenant_id}/limits`** (S4.2-B, WP-D3-02 task 5): a super administrator's only (SEAM-21
//!   INV-ADM-19). The pre-check is the other way round from the rest: the dispatch's principal must be SYSTEM-homed at
//!   cluster authority (a tenant-home principal, its tenant's root included, is `AUZ_DENIED` before anything is sent);
//!   CP-019 then decides the role on the System bindings it locks in the write's own transaction. Inputs, revisions and
//!   outcome-unknown handling are the namespace change's; the 200 must carry this tenant's T2 head `AuditRef`
//!   (`check_tenant_route_audit`), otherwise `ERR_OUTCOME_UNKNOWN`.
//! - **`PATCH /v1/namespaces/{namespace_id}/limits`**:
//!   - Inputs: `If-Match` is required (`ERR_PRECONDITION_REQUIRED`, 428), and so are fields 9 and 14. The body is
//!     the PATCH JSON, forwarded unchanged; CP-019 parses it with SEAM-21's codec.
//!   - Success: CP-019's 200 must carry this namespace's T1 `AuditRef` (`check_route_audit`); otherwise the answer
//!     is `ERR_OUTCOME_UNKNOWN`, reconciled by the key fingerprint.
//!   - Outcome unknown: `MD_AMBIGUOUS_COMMIT` and a forward with no answer are also `ERR_OUTCOME_UNKNOWN`.
//!   - Any other refusal is CP-019's, passed through: `ADM_PARENT_LIMIT` (409), `ERR_REVISION_CONFLICT` (412),
//!     `AUZ_DENIED`, `ADM_DIMENSION_UNSUPPORTED` and the concealed not-found.
//! - **`GET`** of either: CP-019's view (SEAM-21 §3.20: `enforced_generation` `"0"`, `apply_state` `"pending"`,
//!   OD-ADM-10), passed through.
//! - **Revisions.** SEAM-17 §3.3 revisions start at 1, and a scope with no document has configured generation 0. On
//!   the route, the revision is the configured generation + 1, in both directions:
//!   - `If-Match: "r1"` names a scope with no document;
//!   - every answer's ETag and its body's `etag` field are `"r<generation + 1>"`.
//!
//!   CP-019 and storage keep the generation itself.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::principal::{AuthorityScope, PrincipalContext, PrincipalHome};

use crate::security_profile::{Forwarded, MetadataForward};

/// `GET /v1/tenants/{tenant_id}/limits`.
pub const OP_TENANT_GET: &str = "tenants.limits.get";
/// `PATCH /v1/tenants/{tenant_id}/limits` (S4.2-B: a super administrator's, with its T2 audit event).
pub const OP_TENANT_UPDATE: &str = "tenants.limits.update";
/// `GET /v1/namespaces/{namespace_id}/limits`.
pub const OP_NAMESPACE_GET: &str = "namespaces.limits.get";
/// `PATCH /v1/namespaces/{namespace_id}/limits`.
pub const OP_NAMESPACE_UPDATE: &str = "namespaces.limits.update";
/// `GET /v1/namespaces/{namespace_id}/usage` (S4.19 slice (c)).
pub const OP_NAMESPACE_USAGE_GET: &str = "namespaces.usage.get";
/// `GET /v1/tenants/{tenant_id}/usage` (S4.19 slice (c)): the sum of the tenant's namespaces'.
pub const OP_TENANT_USAGE_GET: &str = "tenants.usage.get";
/// (S4.19 T3 user grant) `GET /v1/tenants/{tenant_id}/users/{user_id}/limits`: the user's per-namespace grants.
pub const OP_TENANT_USER_GET: &str = "tenants.users.limits.get";
/// (S4.19 T3 user grant) `PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits`: the user's grants in 1 to 64 namespaces.
pub const OP_TENANT_USER_UPDATE: &str = "tenants.users.limits.update";

/// The inner operations CP-019 serves for these routes (storage's allowlist rows for CP-023).
const INNER_TENANT_GET: &str = "metadata.tenant_limits.get";
pub(crate) const INNER_NAMESPACE_GET: &str = "metadata.namespace_limits.get";
const INNER_NAMESPACE_UPDATE: &str = "metadata.namespace_limits.update";
/// (S4.2-B) storage's `scc_metadata::limits::OP_TENANT_LIMITS_UPDATE`.
const INNER_TENANT_UPDATE: &str = "metadata.tenant_limits.update";
const INNER_NAMESPACE_USAGE_GET: &str = "metadata.namespace_usage.get";
const INNER_TENANT_USAGE_GET: &str = "metadata.tenant_usage.get";
/// (S4.19 T3 user grant) storage's `scc_metadata::limits::user::OP_USER_LIMITS_{GET,UPDATE}`.
const INNER_USER_GET: &str = "metadata.user_limits.get";
const INNER_USER_UPDATE: &str = "metadata.user_limits.update";

/// Whether `operation` is one of this module's routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(
        operation,
        OP_TENANT_GET
            | OP_TENANT_UPDATE
            | OP_NAMESPACE_GET
            | OP_NAMESPACE_UPDATE
            | OP_NAMESPACE_USAGE_GET
            | OP_TENANT_USAGE_GET
            | OP_TENANT_USER_GET
            | OP_TENANT_USER_UPDATE
    )
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a limits refusal rendered no problem document");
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

/// The `(tenant, namespace)` a chain names: `[tenant]` for a tenant route, `[tenant, namespace]` for a namespace one.
pub(crate) fn target_of(
    chain: &[ScopeRef],
    namespace: bool,
) -> Option<([u8; 16], Option<[u8; 16]>)> {
    let id = |s: &ScopeRef, kind: ScopeKind| {
        let b = <[u8; 16]>::try_from(s.id.as_slice()).ok()?;
        (s.kind == kind as i32 && b != [0; 16]).then_some(b)
    };
    match (chain, namespace) {
        ([t], false) => Some((id(t, ScopeKind::Tenant)?, None)),
        ([t, n], true) => Some((
            id(t, ScopeKind::Tenant)?,
            Some(id(n, ScopeKind::Namespace)?),
        )),
        _ => None,
    }
}

/// The dispatch's principal, at cluster authority, homed in `tenant`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` when fields 3 and 4 are absent or disagree (a host defect); `AUZ_DENIED` for a principal of
/// another tenant or of the system.
pub(crate) fn caller_in(
    request: &DispatchRequest,
    tenant: &[u8; 16],
) -> Result<PrincipalContext, ErrorCode> {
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
    // SEAM-14 INV-AUZ-62: a pre-check only; a system principal or another tenant's never acts on this tenant
    match principal.home {
        PrincipalHome::Tenant(t) if t.as_bytes() == tenant => Ok(principal),
        _ => Err(auz::AUZ_DENIED),
    }
}

/// The inner request: the dispatch's own request ID, chain, principal (field 4), idempotency binding (9), deadline and
/// principal state generation (14) as the agent sent them (it compares 4, 9 and 14 byte for byte), no field 3; (S4.19 T3
/// user grant) and the route's path parameters (field 6, the `user_id` of the user routes; empty for the others).
fn inner(request: &DispatchRequest, operation: &str, if_match: Option<u64>) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        path_params: request.path_params.clone(),
        principal: request.principal.clone(),
        if_match,
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// CP-019's 200 with its generation `g` as the route's revision `g + 1`, in the ETag and the body's `etag` field;
/// `None` when the answer has no generation or its body is not a JSON object.
fn revised(mut r: DispatchResponse) -> Option<DispatchResponse> {
    let revision = r.etag_revision?.checked_add(1)?;
    let mut body: serde_json::Value = serde_json::from_slice(&r.body).ok()?;
    body.as_object_mut()?.insert(
        "etag".to_owned(),
        serde_json::Value::String(format!("\"r{revision}\"")),
    );
    r.body = body.to_string().into_bytes();
    r.etag_revision = Some(revision);
    Some(r)
}

/// Whether CP-019's problem leaves the write's outcome unknown (SEAM-20 effect `unknown`: `MD_AMBIGUOUS_COMMIT`).
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

fn get(
    request: &DispatchRequest,
    id: &[u8; 16],
    namespace: bool,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, _)) = target_of(&request.target_chain, namespace) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if let Err(code) = caller_in(request, &tenant) {
        return refuse(code, id);
    }
    let op = if namespace {
        INNER_NAMESPACE_GET
    } else {
        INNER_TENANT_GET
    };
    match forward.forward(&inner(request, op, None)) {
        Forwarded::Answered(r) if r.status == 200 => revised(r).unwrap_or_else(|| {
            tracing::error!("cp-023: CP-019's limits view has no generation or no JSON body");
            refuse(err::ERR_INTERNAL, id)
        }),
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

/// (S4.19 slice (c)) A namespace's usage: the home-tenant pre-check, then CP-019's view passed through (no ETag:
/// usage is server-owned). Its `coverage` and lower-bound rule are CP-019's (`scope_usage`, SEAM-21 owner ruling (B)).
fn usage(
    request: &DispatchRequest,
    id: &[u8; 16],
    namespace: bool,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, _)) = target_of(&request.target_chain, namespace) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if let Err(code) = caller_in(request, &tenant) {
        return refuse(code, id);
    }
    // (tenant) the sum of its namespaces' is storage's (SEAM-21 owner ruling (B) condition 4: an unreadable namespace
    // is counted, never skipped); this handler only checks the home tenant and forwards
    let op = if namespace {
        INNER_NAMESPACE_USAGE_GET
    } else {
        INNER_TENANT_USAGE_GET
    };
    match forward.forward(&inner(request, op, None)) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

fn update(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, Some(namespace))) = target_of(&request.target_chain, true) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = caller_in(request, &tenant) {
        tracing::info!(code = %code, "cp-023: namespace limits update refused by the pre-check");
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
    let Some(revision) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    // the route's revision is the generation + 1; "r0" names no state, so it can never match
    let Some(generation) = revision.checked_sub(1) else {
        return refuse(err::ERR_REVISION_CONFLICT, id);
    };
    match forward.forward(&inner(request, INNER_NAMESPACE_UPDATE, Some(generation))) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the change's T1 audit row, in this namespace, committed with it
            if let Err(why) = dispatch::check_route_audit(&r, &tenant, &namespace) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's limits 200 has no T1 audit reference"
                );
                return unknown(id, &fp);
            }
            revised(r).unwrap_or_else(|| {
                tracing::error!("cp-023: CP-019's limits 200 has no generation or no JSON body");
                unknown(id, &fp)
            })
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: namespace limits update forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// (S4.2-B) The dispatch's principal, at cluster authority, homed in the SYSTEM: the tenant route's pre-check (only a
/// super administrator sets a tenant's ceilings, SEAM-21 INV-ADM-19; a tenant-home principal, its tenant's root
/// included, never does, SEAM-14 INV-AUZ-17). A pre-check only: the decision is CP-019's, on the System bindings it
/// locks in the write's own transaction.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` when fields 3 and 4 are absent or disagree; `AUZ_DENIED` for a tenant-home principal.
fn system_caller(request: &DispatchRequest) -> Result<PrincipalContext, ErrorCode> {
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
    // SEAM-14 INV-AUZ-17: a system role is never a tenant-home principal's
    match principal.home {
        PrincipalHome::System => Ok(principal),
        _ => Err(auz::AUZ_DENIED),
    }
}

/// (S4.2-B) `PATCH /v1/tenants/{tenant_id}/limits`: as the namespace change ([`update`]), but for a system-home caller
/// and with the T2 audit check: CP-019's 200 must carry this tenant's T2 head `AuditRef`
/// ([`dispatch::check_tenant_route_audit`]), otherwise the answer is `ERR_OUTCOME_UNKNOWN`.
fn tenant_update(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, None)) = target_of(&request.target_chain, false) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = system_caller(request) {
        tracing::info!(code = %code, "cp-023: tenant limits update refused by the pre-check");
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
    let Some(revision) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    // the route's revision is the generation + 1; "r0" names no state, so it can never match
    let Some(generation) = revision.checked_sub(1) else {
        return refuse(err::ERR_REVISION_CONFLICT, id);
    };
    match forward.forward(&inner(request, INNER_TENANT_UPDATE, Some(generation))) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the change's T2 audit event, in this tenant's stream, committed with it
            if let Err(why) = dispatch::check_tenant_route_audit(&r, &tenant) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's tenant limits 200 has no T2 audit reference"
                );
                return unknown(id, &fp);
            }
            revised(r).unwrap_or_else(|| {
                tracing::error!(
                    "cp-023: CP-019's tenant limits 200 has no generation or no JSON body"
                );
                unknown(id, &fp)
            })
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: tenant limits update forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// (S4.19 T3 user grant) `GET /v1/tenants/{tenant_id}/users/{user_id}/limits`: the home-tenant pre-check, then CP-019's
/// view passed through (no ETag: each namespace's grant carries its own generation; its route revision is that + 1).
/// CP-019 decides the caller (the tenant's root, or the user itself) and conceals an unknown or inactive user.
fn user_get(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, None)) = target_of(&request.target_chain, false) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if let Err(code) = caller_in(request, &tenant) {
        return refuse(code, id);
    }
    match forward.forward(&inner(request, INNER_USER_GET, None)) {
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

/// (S4.19 T3 user grant) `PATCH /v1/tenants/{tenant_id}/users/{user_id}/limits`: as the tenant change
/// ([`tenant_update`]), but for a principal of the target's own tenant (CP-019 then decides: the tenant's Active root
/// only on this base, never the user itself) and with the T2 audit check: CP-019's 200 must carry this tenant's T2 head
/// `AuditRef`, otherwise the answer is `ERR_OUTCOME_UNKNOWN`. One `If-Match` covers the whole body: the
/// generation + 1 every changing entry's grant is at (`"r1"` for no grant yet).
fn user_update(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Some((tenant, None)) = target_of(&request.target_chain, false) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = caller_in(request, &tenant) {
        tracing::info!(code = %code, "cp-023: user limits update refused by the pre-check");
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
    let Some(revision) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    // the route's revision is the generation + 1; "r0" names no state, so it can never match
    let Some(generation) = revision.checked_sub(1) else {
        return refuse(err::ERR_REVISION_CONFLICT, id);
    };
    match forward.forward(&inner(request, INNER_USER_UPDATE, Some(generation))) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the request's T2 audit event, in this tenant's stream, committed with its record
            if let Err(why) = dispatch::check_tenant_route_audit(&r, &tenant) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's user limits 200 has no T2 audit reference"
                );
                return unknown(id, &fp);
            }
            revised(r).unwrap_or_else(|| {
                tracing::error!(
                    "cp-023: CP-019's user limits 200 has no generation or no JSON body"
                );
                unknown(id, &fp)
            })
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: user limits update forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// Handles one `/limits` route (module docs); `request.operation` is one [`serves`] names.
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
        OP_TENANT_GET => get(request, &id, false, forward),
        OP_NAMESPACE_GET => get(request, &id, true, forward),
        OP_NAMESPACE_UPDATE => update(request, &id, forward),
        OP_NAMESPACE_USAGE_GET => usage(request, &id, true, forward),
        OP_TENANT_USAGE_GET => usage(request, &id, false, forward),
        // (S4.2-B) a super administrator's change, with its T2 audit event in the same commit (SEAM-17 INV-MGT-12)
        OP_TENANT_UPDATE => tenant_update(request, &id, forward),
        // (S4.19 T3 user grant) a tenant user's per-namespace grants, read and changed (T2 audit, code 126)
        OP_TENANT_USER_GET => user_get(request, &id, forward),
        OP_TENANT_USER_UPDATE => user_update(request, &id, forward),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
mod tests;
