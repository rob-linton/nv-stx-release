//! S4.10 P2 (b): CP-023's handler for `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets` (SEAM-17
//! operation `tenants.users.credential_resets.create`, cluster authority, action
//! `mgmt:tenants.users.credential_resets.create`), shaped as [`crate::tenant_user_credentials`]'s: CP-023 judges the
//! request, storage and CP-019 decide and write it (the inner `metadata.tenant_user.credential_reset.create` through the
//! agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[Tenant(t)]` with a non-zero 16-byte ID, the agent's path parameter `user_id` is a `PrincipalId` in
//!    its text form, and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a system-home principal (a pre-check only: a tenant-home one, its tenant's root included, is
//!    `AUZ_DENIED`); the decision itself is CP-019's, on the System rows it locks in the issue's own transaction.
//! 3. The body: `{"login_name"?: "…", "ttl"?: seconds}` and nothing else. Any other field or a body that is not that
//!    JSON object is `ERR_MALFORMED_MESSAGE` (400); an empty or over-64-byte login name, or a `ttl` outside 1..=86400,
//!    is `MGT_FIELD_INVALID` (422). The login name's canonical form is checked by storage.
//! 4. The inner body is the user's 16 bytes, the lifetime in seconds (u32, big-endian), then the login name's bytes
//!    (none for a reset of the user's existing credential).
//!
//! The 201 storage answers is `{"credential_id", "token", "expires_at_ms"}`, or on a replay `"token": null` with
//! `"token_status": "already_delivered"`. CP-023 checks its shape and the System stream's T2 audit reference
//! ([`dispatch::check_system_audit`], INV-MGT-12) and passes it through unchanged, else `ERR_OUTCOME_UNKNOWN`. The body
//! holds the token: it is never logged, and no value of it is named in an error.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{CredentialId, PrincipalId};
use nv_stx_types::principal::PrincipalHome;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "tenants.users.credential_resets.create";
/// The inner operation storage serves.
pub const INNER: &str = "metadata.tenant_user.credential_reset.create";
/// The route's one path parameter below the tenant, the user (the agent's `PARAM_USER_ID`).
pub const PARAM_USER_ID: &str = "user_id";
/// The default lifetime, seconds (SEAM-14 §3.4: 1 h).
pub const DEFAULT_TTL_SECONDS: u32 = 3_600;
/// The longest lifetime, seconds (SEAM-14 §3.4: 24 h).
pub const MAX_TTL_SECONDS: u32 = 86_400;
/// The longest login name, bytes (as the 0x27 body's).
const MAX_LOGIN_BYTES: usize = 64;
/// A token's text length: `nvx1p_`, 64 locator characters, 43 secret characters.
const TOKEN_TEXT_LEN: usize = 113;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResetBody {
    login_name: Option<String>,
    ttl: Option<u64>,
}

/// The lifetime and the login name the body names (module docs, step 3).
fn reset_body(body: &[u8]) -> Result<(u32, Option<String>), ErrorCode> {
    let b: ResetBody = serde_json::from_slice(body).map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    let ttl = match b.ttl {
        None => DEFAULT_TTL_SECONDS,
        Some(t) => u32::try_from(t)
            .ok()
            .filter(|t| (1..=MAX_TTL_SECONDS).contains(t))
            .ok_or(nv_stx_errors::mgt::MGT_FIELD_INVALID)?,
    };
    if b.login_name
        .as_ref()
        .is_some_and(|l| l.is_empty() || l.len() > MAX_LOGIN_BYTES)
    {
        return Err(nv_stx_errors::mgt::MGT_FIELD_INVALID);
    }
    Ok((ttl, b.login_name))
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

/// Whether storage's 201 body has the route's shape (module docs): the credential ID in its text form, a fresh answer's
/// token of 113 characters with its expiry and no `token_status`, or a replay's `null` token with `already_delivered`.
fn issued_shape(body: &[u8]) -> bool {
    let Ok(serde_json::Value::Object(m)) = serde_json::from_slice::<serde_json::Value>(body) else {
        return false;
    };
    let text = |k: &str| m.get(k).and_then(serde_json::Value::as_str);
    let id = text("credential_id").is_some_and(|t| CredentialId::parse_text(t).is_ok());
    let expiry = m.get("expires_at_ms").and_then(serde_json::Value::as_u64);
    let token = match (m.get("token"), text("token_status")) {
        (Some(serde_json::Value::String(t)), None) => {
            t.len() == TOKEN_TEXT_LEN && t.starts_with("nvx1p_") && expiry.is_some_and(|e| e > 0)
        }
        (Some(serde_json::Value::Null), Some("already_delivered")) => true,
        _ => false,
    };
    let known = m.keys().all(|k| {
        matches!(
            k.as_str(),
            "credential_id" | "token" | "expires_at_ms" | "token_status"
        )
    });
    id && token && known
}

/// The public answer to storage's (module docs).
fn answer(r: DispatchResponse, id: &[u8; 16], fp: &[u8; 8]) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: the credential reset issue's commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    // SEAM-14 INV-AUZ-42: the body holds the token: never logged, only its shape is judged
    if !issued_shape(&r.body) {
        tracing::error!(
            "cp-023: storage answered a credential reset issue outside the route's shape"
        );
        return unknown(id, fp);
    }
    // SEAM-17 INV-MGT-12: the System stream's T2 event, committed with the reset
    if let Err(why) = dispatch::check_system_audit(&r) {
        tracing::error!(
            ?why,
            "cp-023: storage answered a credential reset issue without the System T2 audit reference"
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

/// Handles one `POST /v1/tenants/{tenant_id}/users/{user_id}/credential-resets` (module docs).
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
    let (Some(_), Some(user), Some((principal, fp))) =
        (tenant_of(request), user_of(request), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-17: the System super administrator issues resets; a tenant-home caller (its root included) is
    // refused before the body is judged
    if principal.home != PrincipalHome::System {
        tracing::info!(
            "cp-023: credential reset issue refused by the pre-check: a tenant-home caller"
        );
        return refuse(auz::AUZ_DENIED, &id);
    }
    let (ttl, login) = match reset_body(&request.body) {
        Ok(b) => b,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let mut body = Vec::with_capacity(20 + login.as_ref().map_or(0, String::len));
    body.extend_from_slice(user.as_bytes());
    body.extend_from_slice(&ttl.to_be_bytes());
    body.extend_from_slice(login.as_deref().unwrap_or_default().as_bytes());
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body,
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: credential reset issue not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                "cp-023: credential reset issue forwarded with no answer; outcome unknown"
            );
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "credential_reset_issue_tests.rs"]
mod tests;
