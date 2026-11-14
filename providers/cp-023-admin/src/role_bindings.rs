//! S4.7 slice 5: CP-023's handlers for a namespace's role bindings (SEAM-17 routes
//! `POST /v1/namespaces/{namespace_id}/role-bindings` and `POST /v1/namespaces/{namespace_id}/role-binding-revocations`,
//! cluster authority), shaped as [`crate::security_profile`]'s: CP-023 judges the request, CP-019 decides and writes it
//! (the inner `metadata.namespace_role_binding.create` / `.revoke` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[tenant, namespace]` and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a principal of the target's tenant ([`crate::security_profile::TenantHomePrecheck`]); the decision itself (the tenant's
//!    Active root only) is CP-019's, in the write's transaction.
//! 3. The body: create `{"principal_id": "pr_…", "role": "namespace.admin" | "namespace.key-admin"}`, revoke
//!    `{"role_binding_id": "rb_…"}`; anything else is `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and its body is SEAM-03's
//!    own `NamespaceRoleBinding` encoding with only the named fields set (subject and role; or the binding ID).
//!
//! CP-019's answer (201 for a create, 200 for a revoke) carries the binding ID as its 16-byte body and the binding's
//! generation as its revision; it becomes `{"role_binding_id", "state", "revision"}`. A write must carry this
//! namespace's T1 audit reference (INV-MGT-12), else `ERR_OUTCOME_UNKNOWN`; the one answer without one is a revoke of a
//! binding already revoked, which wrote nothing. An ambiguous commit and an unanswered forward are
//! `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::ErrorCode;
use nv_stx_metadata::records::role_binding::{NamespaceRoleBinding, binding_subject::Subject};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{PrincipalId, RoleBindingId};
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, ProfileAuthorizer, ProfileTarget, caller_of, outcome_unknown,
    refuse, target_of, unknown,
};

/// The create route's operation.
pub const CREATE_OPERATION: &str = "namespaces.role_bindings.create";
/// The revoke route's operation.
pub const REVOKE_OPERATION: &str = "namespaces.role_bindings.revoke";
/// The inner operation CP-019 serves for a create.
pub const INNER_CREATE: &str = "metadata.namespace_role_binding.create";
/// The inner operation CP-019 serves for a revoke.
pub const INNER_REVOKE: &str = "metadata.namespace_role_binding.revoke";

/// SEAM-14 §3.9 built-in role `namespace.admin` (`nv_stx_auth::catalogue::ROLE_NAMESPACE_ADMIN`; CP-023 has no
/// `nv-stx-auth` edge). CP-019 checks the role it receives against that catalogue itself, so a drift here is refused,
/// never granted.
const ROLE_NAMESPACE_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0B];
/// SEAM-14 §3.9 built-in role `namespace.key-admin` (`nv_stx_auth::catalogue::ROLE_NAMESPACE_KEY_ADMIN`).
const ROLE_NAMESPACE_KEY_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0D];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    principal_id: String,
    role: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokeBody {
    role_binding_id: String,
}

/// The inner body of a create: the subject and the built-in role, nothing else.
fn create_body(body: &[u8]) -> Result<NamespaceRoleBinding, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    let subject = PrincipalId::parse_text(&b.principal_id).map_err(|_| invalid)?;
    // the built-in namespace roles only (SEAM-14 §3.9; S4.7 slice 5)
    let role = match b.role.as_str() {
        "namespace.admin" => ROLE_NAMESPACE_ADMIN,
        "namespace.key-admin" => ROLE_NAMESPACE_KEY_ADMIN,
        _ => return Err(invalid),
    };
    Ok(NamespaceRoleBinding {
        subject: Some(Subject::PrincipalId(subject.as_bytes().to_vec())),
        role_id: role.to_vec(),
        ..NamespaceRoleBinding::default()
    })
}

/// The inner body of a revoke: the binding ID, nothing else.
fn revoke_body(body: &[u8]) -> Result<NamespaceRoleBinding, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: RevokeBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    let binding = RoleBindingId::parse_text(&b.role_binding_id).map_err(|_| invalid)?;
    Ok(NamespaceRoleBinding {
        binding_id: binding.as_bytes().to_vec(),
        ..NamespaceRoleBinding::default()
    })
}

/// The public answer to CP-019's (module docs).
fn answer(
    r: DispatchResponse,
    created: bool,
    target: &ProfileTarget,
    id: &[u8; 16],
    fp: &[u8; 8],
) -> DispatchResponse {
    let ok = if created { 201 } else { 200 };
    if r.status != ok {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: CP-019's role binding commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    let (Some(revision), Ok(bytes)) = (r.etag_revision, <[u8; 16]>::try_from(r.body.as_slice()))
    else {
        tracing::error!("cp-023: CP-019 answered a role binding write with no binding or revision");
        return unknown(id, fp);
    };
    let Ok(binding) = RoleBindingId::from_bytes(bytes) else {
        return unknown(id, fp);
    };
    // a revoke of a binding already revoked wrote nothing, so it carries no audit reference; every other answer is a
    // write, and SEAM-17 INV-MGT-12 holds it to this namespace's T1 audit row
    let noop = !created && r.audit_ref.is_empty();
    if !noop && let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered a role binding write without this namespace's T1 audit reference"
        );
        return unknown(id, fp);
    }
    let body = serde_json::json!({
        "role_binding_id": binding.to_string(),
        "state": if created { "active" } else { "revoked" },
        "revision": revision.to_string(),
    });
    DispatchResponse {
        status: ok,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    }
}

/// Handles one create (`created`) or revoke (module docs).
fn write(
    request: &DispatchRequest,
    created: bool,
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
    // SEAM-14 INV-AUZ-34: the authorization pre-check comes first, before the body is judged
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: role binding write refused by authorization");
        return refuse(code, &id);
    }
    let body = if created {
        create_body(&request.body)
    } else {
        revoke_body(&request.body)
    };
    let body = match body {
        Ok(b) => b,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: if created { INNER_CREATE } else { INNER_REVOKE }.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: prost::Message::encode_to_vec(&body),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, created, &target, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: role binding write not forwarded; nothing committed");
            refuse(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: role binding write forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/role-bindings` (module docs).
pub fn create(
    request: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    write(request, true, authz, forward)
}

/// Handles one `POST /v1/namespaces/{namespace_id}/role-binding-revocations` (module docs).
pub fn revoke(
    request: &DispatchRequest,
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    write(request, false, authz, forward)
}

#[cfg(test)]
#[path = "role_bindings_tests.rs"]
mod tests;
