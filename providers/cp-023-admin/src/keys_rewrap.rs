//! S4.3 slices (a)+(b): CP-023's handler for one bounded key-rewrap step (SEAM-17 route
//! `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap`, cluster authority), shaped as
//! [`crate::role_bindings`]': CP-023 judges the request, CP-019 decides and runs the step (the inner
//! `metadata.namespace_key.rewrap` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[tenant, namespace]` and the agent's fields 3, 4, 9 and 14 are present (else malformed; the agent
//!    refuses a request without an `Idempotency-Key` with `ERR_IDEMPOTENCY_KEY_REQUIRED` before it dispatches, so a
//!    missing field 9 here is a host defect, as for the neighbours).
//! 2. The caller is a principal of the target's tenant ([`TenantHomePrecheck`]): a system principal or another
//!    tenant's is `AUZ_DENIED`. The decision itself (the `namespace.key-admin` action) is CP-019's, in the step's
//!    transaction.
//! 3. The path's `key_id` (field 6, exactly one parameter) is a SEAM-15 `KeyId` in its canonical text form, else
//!    `MGT_FIELD_INVALID`.
//! 4. The body is at most [`MAX_BODY_BYTES`] and exactly `{"to_version": <u64 ≥ 1>}`, else `MGT_FIELD_INVALID`.
//! 5. The inner request carries the same request ID, chain, principal, idempotency binding, deadline and principal
//!    state generation (fields 4, 9 and 14 as they are), no field 3, no `If-Match`, no path parameters, and the 24-byte
//!    body: the key's 16 raw bytes, then `to_version` as a big-endian u64.
//!
//! CP-019's 200 carries the answer JSON it rendered (`key_id`, `to_version`, `rewrapped`, `refused`, `outstanding`,
//! `complete`) and this namespace's T1 audit reference. A 200 without that reference (INV-MGT-12), or whose body is not
//! that object for this key, is `ERR_OUTCOME_UNKNOWN`, never a success; otherwise the body and the reference pass
//! through unchanged. An ambiguous commit and an unanswered forward are `ERR_OUTCOME_UNKNOWN` reconciled by the key
//! fingerprint; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`; any other answer is CP-019's problem document.

use std::collections::BTreeMap;

use nv_stx_errors::ErrorCode;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::KeyId;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, ProfileAuthorizer, ProfileTarget, TenantHomePrecheck, caller_of,
    outcome_unknown, refuse, target_of, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "namespaces.keys.rewrap";
/// The inner operation CP-019 serves for a rewrap step.
pub const INNER_OPERATION: &str = "metadata.namespace_key.rewrap";
/// The path parameter that names the key (field 6).
pub const PARAM_KEY_ID: &str = "key_id";
/// The route's body bound (the registry row's `max_bytes`).
pub const MAX_BODY_BYTES: usize = 256;
/// The inner body's length: the key's 16 bytes and the big-endian u64 `to_version`.
pub const INNER_BODY_BYTES: usize = 24;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StepBody {
    to_version: u64,
}

/// CP-019's answer to one step, as it renders it (only its shape and its key are checked here).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[expect(
    dead_code,
    reason = "every member is parsed to check the answer's shape; only key_id is compared"
)]
struct StepAnswer {
    key_id: String,
    to_version: u64,
    rewrapped: u64,
    refused: BTreeMap<String, u64>,
    outstanding: u64,
    complete: bool,
}

/// The key the path names: exactly one field-6 parameter, `key_id`, in the canonical text form.
fn key_of(request: &DispatchRequest) -> Result<KeyId, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let [param] = request.path_params.as_slice() else {
        return Err(invalid);
    };
    if param.name != PARAM_KEY_ID {
        return Err(invalid);
    }
    KeyId::parse_text(&param.value)
        .ok()
        .filter(|k| k.to_text() == param.value)
        .ok_or(invalid)
}

/// The version the body asks for (module docs, step 4).
fn to_version_of(body: &[u8]) -> Result<u64, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    if body.len() > MAX_BODY_BYTES {
        return Err(invalid);
    }
    let b: StepBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    if b.to_version == 0 {
        return Err(invalid);
    }
    Ok(b.to_version)
}

/// The inner body: the key's 16 raw bytes, then `to_version` as a big-endian u64.
fn inner_body(key: &KeyId, to_version: u64) -> Vec<u8> {
    let mut b = Vec::with_capacity(INNER_BODY_BYTES);
    b.extend_from_slice(key.as_bytes());
    b.extend_from_slice(&to_version.to_be_bytes());
    b
}

/// The public answer to CP-019's (module docs).
fn answer(
    r: DispatchResponse,
    target: &ProfileTarget,
    key: &KeyId,
    id: &[u8; 16],
    fp: &[u8; 8],
) -> DispatchResponse {
    if r.status != 200 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: CP-019's key rewrap step outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    // SEAM-17 INV-MGT-12: the step's T1 audit row, in this namespace, committed with it; anything else is not a success
    if let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered a key rewrap step without this namespace's T1 audit reference"
        );
        return unknown(id, fp);
    }
    let for_this_key =
        serde_json::from_slice::<StepAnswer>(&r.body).is_ok_and(|a| a.key_id == key.to_text());
    if !for_this_key {
        tracing::error!("cp-023: CP-019 answered a key rewrap step with no answer for this key");
        return unknown(id, fp);
    }
    DispatchResponse {
        status: 200,
        body: r.body,
        etag_revision: None,
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap` (module docs) with the authorization
/// pre-check `authz` ([`TenantHomePrecheck`] in production).
pub fn rewrap_with(
    request: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(target), Some((principal, fp))) =
        (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(nv_stx_errors::err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-34: the authorization pre-check comes first, before the key or the body is judged
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: key rewrap step refused by authorization");
        return refuse(code, &id);
    }
    let key = match key_of(request) {
        Ok(k) => k,
        Err(code) => return refuse(code, &id),
    };
    let to_version = match to_version_of(&request.body) {
        Ok(v) => v,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: inner_body(&key, to_version),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &target, &key, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: key rewrap step not forwarded; nothing committed");
            refuse(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: key rewrap step forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/keys/{key_id}/rewrap` with the production pre-check (SEAM-14
/// INV-AUZ-62: a principal of the target's tenant only; the decision is CP-019's).
pub fn rewrap(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    rewrap_with(request, &TenantHomePrecheck, forward)
}

#[cfg(test)]
#[path = "keys_rewrap_tests.rs"]
mod tests;
