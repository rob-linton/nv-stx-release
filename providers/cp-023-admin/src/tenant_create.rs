//! S3.6 slice 1a (EN-D2-07): CP-023's handler for `POST /v1/tenants` (SEAM-17 operation `tenants.create`, cluster
//! authority, action `mgmt:tenants.create`), shaped as [`crate::system_role_bindings`]'s: CP-023 judges the request,
//! CP-019 decides and writes it (the inner `metadata.tenant.create` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[System(cluster)]` and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a system-home principal (a pre-check: a tenant-home one, any tenant's root included, is
//!    `AUZ_DENIED`); the decision itself (a super administrator only) is CP-019's, in the write's transaction.
//! 3. The body: `{"name": "<SEAM-02 TenantName>"}`; anything else (another field, a client-chosen ID, a name outside
//!    the rule) is `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and its body is SEAM-03's
//!    own `TenantRecord` encoding with only the name set: the tenant and its root are drawn by the storage kernel.
//!
//! CP-019's 201 carries the new `TenantRecord` and revision 1; it becomes `{"tenant_id", "name", "root_principal_id"?}`
//! (a replay names no root). It must carry the System stream's T2 audit reference ([`dispatch::check_system_audit`],
//! INV-MGT-12), else `ERR_OUTCOME_UNKNOWN`. An ambiguous commit and an unanswered forward are `ERR_OUTCOME_UNKNOWN`
//! reconciled by the key fingerprint; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{PrincipalId, TenantId};
use nv_stx_types::name::TenantName;
use nv_stx_types::principal::PrincipalHome;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "tenants.create";
/// The inner operation CP-019 serves.
pub const INNER: &str = "metadata.tenant.create";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
}

/// The inner body: the canonical name, nothing else (SEAM-02 INV-DM-03: no client-chosen ID).
fn create_body(body: &[u8]) -> Result<TenantRecord, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    // SEAM-02 INV-DM-04: the §3.3 rule, never folded: an uppercase name is refused, not lowered
    let name = TenantName::parse(&b.name).map_err(|_| invalid)?;
    Ok(TenantRecord {
        name: name.as_str().to_owned(),
        ..TenantRecord::default()
    })
}

/// Whether the chain is exactly one System scope with a non-zero 16-byte ID.
fn system_chain(request: &DispatchRequest) -> bool {
    matches!(request.target_chain.as_slice(), [s]
        if s.kind == ScopeKind::System as i32 && s.id.len() == 16 && s.id.iter().any(|b| *b != 0))
}

/// The public answer to CP-019's (module docs).
fn answer(r: DispatchResponse, sent: &str, id: &[u8; 16], fp: &[u8; 8]) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: CP-019's tenant create commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    let record = prost::Message::decode(r.body.as_slice()).ok();
    let parsed = record.as_ref().and_then(|t: &TenantRecord| {
        let tenant =
            TenantId::from_bytes(<[u8; 16]>::try_from(t.tenant_id.as_slice()).ok()?).ok()?;
        let root = if t.root_principal.is_empty() {
            None
        } else {
            Some(
                PrincipalId::from_bytes(<[u8; 16]>::try_from(t.root_principal.as_slice()).ok()?)
                    .ok()?,
            )
        };
        // the name CP-019 recorded is the one sent
        (t.name == sent).then_some((tenant, root))
    });
    let (Some(revision), Some((tenant, root))) = (r.etag_revision, parsed) else {
        tracing::error!("cp-023: CP-019 answered a tenant create with no tenant or revision");
        return unknown(id, fp);
    };
    // SEAM-17 INV-MGT-12: the create's T2 event, in the System stream, committed with it
    if let Err(why) = dispatch::check_system_audit(&r) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered a tenant create without the System T2 audit reference"
        );
        return unknown(id, fp);
    }
    let mut body = serde_json::json!({
        "tenant_id": tenant.to_string(),
        "name": sent,
    });
    if let (Some(root), Some(map)) = (root, body.as_object_mut()) {
        map.insert(
            "root_principal_id".into(),
            serde_json::Value::String(root.to_string()),
        );
    }
    DispatchResponse {
        status: 201,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/tenants` (module docs).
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
    // SEAM-14 INV-AUZ-17: a tenant is never created by a tenant-home principal; a pre-check only, before the body
    if principal.home != PrincipalHome::System {
        tracing::info!("cp-023: tenant create refused by the pre-check: a tenant-home caller");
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
        Forwarded::Answered(r) => answer(r, &body.name, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: tenant create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: tenant create forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "tenant_create_tests.rs"]
mod tests;
