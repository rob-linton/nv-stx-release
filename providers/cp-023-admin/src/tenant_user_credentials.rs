//! S3.6 slice 3: CP-023's handler for `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` (SEAM-17 operation
//! `tenants.users.s3_credentials.create`, cluster authority, action `mgmt:tenants.users.s3_credentials.create`), shaped
//! as [`crate::tenant_users`]'s: CP-023 judges the request, storage and CP-019 decide and write it (the inner
//! `metadata.tenant_user.s3_credential.create` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[Tenant(t)]` with a non-zero 16-byte ID, the agent's path parameter `user_id` is a `PrincipalId`
//!    in its text form, and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a system-home principal (a pre-check only: a tenant-home one, its tenant's root included, is
//!    `AUZ_DENIED`); the decision itself (the System super administrator; the tenant administrator's, namespace.admin's
//!    and the user's own grants are deferred, SEAM-14:3047) is storage's, before anything is minted or looked up.
//! 3. The body: `{"namespace_id": "ns_…"}` and nothing else (nv-stx7's ruling Q1). Any other field, a missing
//!    `namespace_id` or a body that is not that JSON object is `ERR_MALFORMED_MESSAGE` (400); a namespace ID not in its
//!    text form is `MGT_FIELD_INVALID` (422), as the users create answers it.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14; its body is the
//!    namespace's 16 bytes, then the user's 16 bytes. Whether the namespace is the tenant's and active, and whether the
//!    user is an Active member of it homed in the tenant, is CP-019's check, concealed alike.
//!
//! The 201 storage answers is `{"credential_id", "access_key_id", "secret"}`, or on a replay `"secret": null` with
//! `"secret_status": "already_delivered"`. CP-023 checks its shape and the namespace's T1 audit reference
//! ([`dispatch::check_route_audit`], INV-MGT-12) and passes it through unchanged, else `ERR_OUTCOME_UNKNOWN`. The body
//! holds the secret: it is never logged, and no value of it is named in an error. An ambiguous commit and an unanswered
//! forward are `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; a forward never sent is
//! `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{CredentialId, NamespaceId, PrincipalId};
use nv_stx_types::principal::PrincipalHome;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "tenants.users.s3_credentials.create";
/// The inner operation storage serves.
pub const INNER: &str = "metadata.tenant_user.s3_credential.create";
/// The route's one path parameter below the tenant, the user (the agent's `PARAM_USER_ID`).
pub const PARAM_USER_ID: &str = "user_id";

/// The secret's text length (SEAM-14 §3.8: 30 bytes, base64 without padding).
const SECRET_TEXT_LEN: usize = 40;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddBody {
    namespace_id: String,
}

/// The namespace the body names (module docs, step 3).
fn add_body(body: &[u8]) -> Result<NamespaceId, ErrorCode> {
    // nv-stx7's SEAM-14 ruling Q1: `namespace_id` only; any other field, a missing one or a body that is not that
    // object is 400, never ignored
    let b: AddBody = serde_json::from_slice(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    // a namespace ID not in its text form is the field's (422), as the users create answers it
    NamespaceId::parse_text(&b.namespace_id).map_err(|_| nv_stx_errors::mgt::MGT_FIELD_INVALID)
}

/// The tenant of a chain that is exactly one Tenant scope with a non-zero 16-byte ID.
fn tenant_of(request: &DispatchRequest) -> Option<[u8; 16]> {
    let [s] = request.target_chain.as_slice() else {
        return None;
    };
    let id = <[u8; 16]>::try_from(s.id.as_slice()).ok()?;
    (s.kind == ScopeKind::Tenant as i32 && id.iter().any(|b| *b != 0)).then_some(id)
}

/// The user of the agent's path parameter: exactly one, `user_id`, a `PrincipalId` text.
fn user_of(request: &DispatchRequest) -> Option<PrincipalId> {
    let [p] = request.path_params.as_slice() else {
        return None;
    };
    (p.name == PARAM_USER_ID)
        .then(|| PrincipalId::parse_text(&p.value).ok())
        .flatten()
}

/// Whether storage's 201 body has the route's shape (module docs): the IDs in their text forms, a fresh answer's secret
/// of 40 characters with no `secret_status`, or a replay's `null` secret with `already_delivered`.
fn added_shape(body: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let text = |k: &str| m.get(k).and_then(serde_json::Value::as_str);
    let ids = text("credential_id").is_some_and(|t| CredentialId::parse_text(t).is_ok())
        && text("access_key_id").is_some_and(|t| t.len() == 20 && t.starts_with("NX"));
    let secret = match (m.get("secret"), text("secret_status")) {
        (Some(serde_json::Value::String(s)), None) => s.len() == SECRET_TEXT_LEN,
        (Some(serde_json::Value::Null), Some("already_delivered")) => true,
        _ => false,
    };
    let known = m.keys().all(|k| {
        matches!(
            k.as_str(),
            "credential_id" | "access_key_id" | "secret" | "secret_status"
        )
    });
    ids && secret && known
}

/// The public answer to storage's (module docs).
fn answer(
    r: DispatchResponse,
    tenant: &[u8; 16],
    namespace: &[u8; 16],
    id: &[u8; 16],
    fp: &[u8; 8],
) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: the tenant user credential add's commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    // the body holds the secret: never logged, only its shape is judged
    if !added_shape(&r.body) {
        tracing::error!(
            "cp-023: storage answered a tenant user credential add outside the route's shape"
        );
        return unknown(id, fp);
    }
    // SEAM-17 INV-MGT-12: the namespace's T1 event, committed with the credential
    if let Err(why) = dispatch::check_route_audit(&r, tenant, namespace) {
        tracing::error!(
            ?why,
            "cp-023: storage answered a tenant user credential add without the namespace's T1 audit reference"
        );
        return unknown(id, fp);
    }
    DispatchResponse {
        status: 201,
        body: r.body,
        etag_revision: None,
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials` (module docs).
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some(tenant), Some(user), Some((principal, fp))) =
        (tenant_of(request), user_of(request), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-17: the System super administrator adds keys today; a tenant-home caller (its root included) is
    // refused before the body is judged (the tenant administrator's and namespace.admin's grants are deferred, as
    // line 3047 of SEAM-14 says)
    if principal.home != PrincipalHome::System {
        tracing::info!(
            "cp-023: tenant user credential add refused by the pre-check: a tenant-home caller"
        );
        return refuse(auz::AUZ_DENIED, &id);
    }
    let namespace = match add_body(&request.body) {
        Ok(n) => n,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset;
    // the body is the namespace's 16 bytes, then the user's (never a field of the caller's JSON)
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: [namespace.as_bytes().as_slice(), user.as_bytes().as_slice()].concat(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &tenant, namespace.as_bytes(), &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: tenant user credential add not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                "cp-023: tenant user credential add forwarded with no answer; outcome unknown"
            );
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "tenant_user_credentials_tests.rs"]
mod tests;
