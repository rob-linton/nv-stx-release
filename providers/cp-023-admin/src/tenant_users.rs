//! S3.6 slice 2 (EN-D2-07): CP-023's handler for `POST /v1/tenants/{tenant_id}/users` (SEAM-17 operation
//! `tenants.users.create`, cluster authority, action `mgmt:tenants.users.create`), shaped as
//! [`crate::system_role_bindings`]'s: CP-023 judges the request, storage and CP-019 decide and write it (the inner
//! `metadata.tenant_user.create` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[Tenant(t)]` with a non-zero 16-byte ID and the agent's fields 3, 4, 9 and 14 are present (else
//!    malformed).
//! 2. The caller is a system-home principal (a pre-check only: a tenant-home one, its tenant's root included, is
//!    `AUZ_DENIED`); the decision itself (the System super administrator; the tenant administrator grant is deferred,
//!    SEAM-14 line 3043) is storage's, before anything is minted.
//! 3. The body: `{"namespace_id": "ns_…", "initial_s3_credential": true}`. `initial_s3_credential` absent or anything
//!    but `true` is `ERR_MALFORMED_MESSAGE` (400); an unknown field or a namespace ID not in its text form is
//!    `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and its body is the
//!    namespace's 16 bytes. Whether the namespace is the tenant's and active is CP-019's check, concealed alike.
//!
//! The 201 storage answers is `{"user_id", "credential_id", "access_key_id", "secret"}`, or on a replay `"secret": null`
//! with `"secret_status": "already_delivered"`. CP-023 checks its shape and the namespace's T1 audit reference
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
pub const OPERATION: &str = "tenants.users.create";
/// The inner operation storage serves.
pub const INNER: &str = "metadata.tenant_user.create";

/// The secret's text length (SEAM-14 §3.8: 30 bytes, base64 without padding).
const SECRET_TEXT_LEN: usize = 40;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    namespace_id: String,
    #[serde(default)]
    initial_s3_credential: Option<serde_json::Value>,
}

/// The namespace the body names (module docs, step 3).
fn create_body(body: &[u8]) -> Result<NamespaceId, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    // the first S3 key is created with the user (SEAM-14 §3.8, line 3043): the flag is `true` or the request is 400
    if b.initial_s3_credential != Some(serde_json::Value::Bool(true)) {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    NamespaceId::parse_text(&b.namespace_id).map_err(|_| invalid)
}

/// The tenant of a chain that is exactly one Tenant scope with a non-zero 16-byte ID.
fn tenant_of(request: &DispatchRequest) -> Option<[u8; 16]> {
    let [s] = request.target_chain.as_slice() else {
        return None;
    };
    let id = <[u8; 16]>::try_from(s.id.as_slice()).ok()?;
    (s.kind == ScopeKind::Tenant as i32 && id.iter().any(|b| *b != 0)).then_some(id)
}

/// Whether storage's 201 body has the route's shape (module docs): the IDs in their text forms, a fresh answer's secret
/// of 40 characters with no `secret_status`, or a replay's `null` secret with `already_delivered`.
fn created_shape(body: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let text = |k: &str| m.get(k).and_then(serde_json::Value::as_str);
    let ids = text("user_id").is_some_and(|t| PrincipalId::parse_text(t).is_ok())
        && text("credential_id").is_some_and(|t| CredentialId::parse_text(t).is_ok())
        && text("access_key_id").is_some_and(|t| t.len() == 20 && t.starts_with("NX"));
    let secret = match (m.get("secret"), text("secret_status")) {
        (Some(serde_json::Value::String(s)), None) => s.len() == SECRET_TEXT_LEN,
        (Some(serde_json::Value::Null), Some("already_delivered")) => true,
        _ => false,
    };
    let known = m.keys().all(|k| {
        matches!(
            k.as_str(),
            "user_id" | "credential_id" | "access_key_id" | "secret" | "secret_status"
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
            tracing::warn!("cp-023: the tenant user create's commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    // the body holds the secret: never logged, only its shape is judged
    if !created_shape(&r.body) {
        tracing::error!("cp-023: storage answered a tenant user create outside the route's shape");
        return unknown(id, fp);
    }
    // SEAM-17 INV-MGT-12: the namespace's T1 event, committed with the user
    if let Err(why) = dispatch::check_route_audit(&r, tenant, namespace) {
        tracing::error!(
            ?why,
            "cp-023: storage answered a tenant user create without the namespace's T1 audit reference"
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

/// Handles one `POST /v1/tenants/{tenant_id}/users` (module docs).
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
    let (Some(tenant), Some((principal, fp))) = (tenant_of(request), caller_of(request)) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-17: the System super administrator creates today; a tenant-home caller (its root included) is
    // refused before the body is judged (the tenant administrator grant is deferred, SEAM-14 line 3043)
    if principal.home != PrincipalHome::System {
        tracing::info!("cp-023: tenant user create refused by the pre-check: a tenant-home caller");
        return refuse(auz::AUZ_DENIED, &id);
    }
    let namespace = match create_body(&request.body) {
        Ok(n) => n,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: namespace.as_bytes().to_vec(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &tenant, namespace.as_bytes(), &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: tenant user create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: tenant user create forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "tenant_users_tests.rs"]
mod tests;
