//! S4.2-C: CP-023's handler for `POST /v1/system/role-bindings` (SEAM-17 operation `system.role_bindings.create`,
//! cluster authority, action `mgmt:system.role_bindings.create`), shaped as [`crate::role_bindings`]'s: CP-023 judges
//! the request, CP-019 decides and writes it (the inner `metadata.system_role_binding.create` through the agent's host
//! method 0x0101; nv-stx7's SEAM-14 owner ruling of 18 November 2026).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[System(cluster)]` and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a system-home principal (the limits route's pre-check: a tenant-home one, its tenant's root
//!    included, is `AUZ_DENIED`); the decision itself (a super administrator, or the system root's single-use first
//!    grant) is CP-019's, in the write's transaction.
//! 3. The body: `{"principal_id": "pr_…", "role": "system.super-admin", "not_after"?: RFC 3339 ms}`; anything else is
//!    `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and its body is SEAM-03's
//!    own System `RoleBinding` encoding with only the subject, role, System scope and expiry set.
//!
//! CP-019's 201 carries the binding ID as its 16-byte body and revision 1; it becomes `{"role_binding_id", "state",
//! "revision"}`. It must carry the System stream's T2 audit reference ([`dispatch::check_system_audit`], INV-MGT-12),
//! else `ERR_OUTCOME_UNKNOWN`. An ambiguous commit and an unanswered forward are `ERR_OUTCOME_UNKNOWN` reconciled by the
//! key fingerprint; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::records::role_binding::{
    BindingScope, BindingScopeKind, RoleBinding, binding_subject::Subject,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::meta::Rfc3339Millis;
use nv_stx_types::id::{PrincipalId, RoleBindingId};
use nv_stx_types::principal::PrincipalHome;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "system.role_bindings.create";
/// The inner operation CP-019 serves.
pub const INNER: &str = "metadata.system_role_binding.create";

/// SEAM-14 §3.9 built-in role `system.super-admin` (`nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN`; CP-023 has no
/// `nv-stx-auth` edge). CP-019 checks the role it receives itself, so a drift here is refused, never granted.
const ROLE_SYSTEM_SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];
/// SEAM-14 §3.9 built-in role `system.infrastructure-admin` (`ROLE_SYSTEM_INFRASTRUCTURE_ADMIN`; S5.8 slice 3).
const ROLE_SYSTEM_INFRASTRUCTURE_ADMIN: [u8; 16] =
    [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    principal_id: String,
    role: String,
    #[serde(default)]
    not_after: Option<String>,
}

/// The inner body: the subject, the role, the System scope and the expiry, nothing else.
fn create_body(body: &[u8]) -> Result<RoleBinding, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    let subject = PrincipalId::parse_text(&b.principal_id).map_err(|_| invalid)?;
    // the two roles this route grants (SEAM-14 §3.9 rows 1 and 3; ruling item 3; S5.8 slice 3)
    let role = match b.role.as_str() {
        "system.super-admin" => ROLE_SYSTEM_SUPER_ADMIN,
        "system.infrastructure-admin" => ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        _ => return Err(invalid),
    };
    let not_after_ns = match b.not_after {
        None => None,
        Some(t) => Some(
            Rfc3339Millis::parse(t)
                .ok()
                .and_then(|t| t.to_unix_millis())
                .and_then(|ms| ms.checked_mul(1_000_000))
                .ok_or(invalid)?,
        ),
    };
    Ok(RoleBinding {
        subject: Some(Subject::PrincipalId(subject.as_bytes().to_vec())),
        role_id: role.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            ..BindingScope::default()
        }),
        not_after_ns,
        ..RoleBinding::default()
    })
}

/// Whether the chain is exactly one System scope with a non-zero 16-byte ID.
fn system_chain(request: &DispatchRequest) -> bool {
    matches!(request.target_chain.as_slice(), [s]
        if s.kind == ScopeKind::System as i32 && s.id.len() == 16 && s.id.iter().any(|b| *b != 0))
}

/// The public answer to CP-019's (module docs).
fn answer(r: DispatchResponse, id: &[u8; 16], fp: &[u8; 8]) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: CP-019's system role binding commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    let (Some(revision), Ok(bytes)) = (r.etag_revision, <[u8; 16]>::try_from(r.body.as_slice()))
    else {
        tracing::error!(
            "cp-023: CP-019 answered a system role binding with no binding or revision"
        );
        return unknown(id, fp);
    };
    let Ok(binding) = RoleBindingId::from_bytes(bytes) else {
        return unknown(id, fp);
    };
    // SEAM-17 INV-MGT-12: the grant's T2 event, in the System stream, committed with it
    if let Err(why) = dispatch::check_system_audit(&r) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered a system role binding without the System T2 audit reference"
        );
        return unknown(id, fp);
    }
    let body = serde_json::json!({
        "role_binding_id": binding.to_string(),
        "state": "active",
        "revision": revision.to_string(),
    });
    DispatchResponse {
        status: 201,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/system/role-bindings` (module docs).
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
    let (true, Some((principal, fp))) = (system_chain(request), caller_of(request)) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-17: a system role is never a tenant-home principal's; a pre-check only, before the body is judged
    if principal.home != PrincipalHome::System {
        tracing::info!(
            "cp-023: system role binding refused by the pre-check: a tenant-home caller"
        );
        return refuse(auz::AUZ_DENIED, &id);
    }
    let body = match create_body(&request.body) {
        Ok(b) => b,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: prost::Message::encode_to_vec(&body),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: system role binding not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: system role binding forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "system_role_bindings_tests.rs"]
mod tests;
