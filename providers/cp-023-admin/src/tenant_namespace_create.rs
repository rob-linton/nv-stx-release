//! S3.6 slice 1b (EN-D2-07): CP-023's handler for `POST /v1/tenants/{tenant_id}/namespaces` (SEAM-17 operation
//! `tenants.namespaces.create`, cluster authority, action `mgmt:tenants.namespaces.create`), shaped as
//! [`crate::tenant_create`]'s: CP-023 judges the request, CP-019 decides and writes it (the inner
//! `metadata.tenant.namespace.create` through the agent's host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is exactly `[Tenant(the path's tenant)]` with a 16-byte non-zero ID, and the agent's fields 3, 4, 9 and
//!    14 are present (else malformed). The tenant is the path's only, never a body value.
//! 2. The caller is a system-home principal (a pre-check: a tenant-home one, any tenant's root included, its own tenant
//!    or another, is `AUZ_DENIED`); the decision itself (a super administrator only, System scope) is CP-019's, in the
//!    write's transaction on the System rows it locks, exactly as the tenant create's.
//! 3. The body: `{"name": "<SEAM-02 NamespaceName>"}`; anything else (a `tenant_id` or `tenant` field, even one equal
//!    to the path's, a client-chosen namespace ID, another field, a name outside the rule) is `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and its body is SEAM-03's
//!    `NamespaceCreateRequest` with the canonical name only: the namespace ID is drawn by the storage kernel.
//!
//! CP-019's 201 carries the new `NamespaceOwnership` and revision 1; its namespace must be a valid `NamespaceId`, its
//! tenant the chain's, and it must carry the System stream's T2 audit reference ([`dispatch::check_system_audit`],
//! INV-MGT-12), else `ERR_OUTCOME_UNKNOWN`. It becomes `{"namespace_id", "tenant_id", "name"}`. An unknown tenant is
//! CP-019's concealed not-found and a name the tenant holds its 409, both passed through. An ambiguous commit and an
//! unanswered forward are `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; a forward never sent is
//! `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::records::namespace_create::{NamespaceCreateRequest, NamespaceOwnership};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{NamespaceId, TenantId};
use nv_stx_types::name::NamespaceName;
use nv_stx_types::principal::PrincipalHome;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, caller_of, outcome_unknown, refuse, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "tenants.namespaces.create";
/// The inner operation CP-019 serves.
pub const INNER: &str = "metadata.tenant.namespace.create";

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    name: String,
}

/// The inner body: the canonical name, nothing else (SEAM-02 INV-DM-03: no client-chosen ID; the tenant is the path's).
fn create_body(body: &[u8]) -> Result<NamespaceCreateRequest, ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    // SEAM-14 INV-AUZ-15: a body naming a tenant (even the path's) is refused here, never read as the target
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    // SEAM-02 INV-DM-04: the §3.3 rule, never folded: an uppercase name is refused, not lowered
    let name = NamespaceName::parse(&b.name).map_err(|_| invalid)?;
    Ok(NamespaceCreateRequest {
        name: name.as_str().to_owned(),
    })
}

/// The chain's one Tenant scope, if the chain is exactly that with a non-zero 16-byte ID.
fn tenant_chain(request: &DispatchRequest) -> Option<TenantId> {
    let [s] = request.target_chain.as_slice() else {
        return None;
    };
    if s.kind != ScopeKind::Tenant as i32 {
        return None;
    }
    TenantId::from_bytes(<[u8; 16]>::try_from(s.id.as_slice()).ok()?).ok()
}

/// The public answer to CP-019's (module docs).
fn answer(
    r: DispatchResponse,
    tenant: TenantId,
    sent: &str,
    id: &[u8; 16],
    fp: &[u8; 8],
) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: CP-019's namespace create commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    let record = prost::Message::decode(r.body.as_slice()).ok();
    let namespace = record.as_ref().and_then(|o: &NamespaceOwnership| {
        let ns =
            NamespaceId::from_bytes(<[u8; 16]>::try_from(o.namespace_id.as_slice()).ok()?).ok()?;
        // SEAM-03 INV-MD-02: the tenant CP-019 recorded is the path's, never another's
        (o.tenant_id.as_slice() == tenant.as_bytes().as_slice()).then_some(ns)
    });
    let (Some(revision), Some(namespace)) = (r.etag_revision, namespace) else {
        tracing::error!(
            "cp-023: CP-019 answered a namespace create off the tenant or with no revision"
        );
        return unknown(id, fp);
    };
    // SEAM-17 INV-MGT-12: the create's T2 event, in the System stream, committed with it
    if let Err(why) = dispatch::check_system_audit(&r) {
        tracing::error!(
            ?why,
            "cp-023: CP-019 answered a namespace create without the System T2 audit reference"
        );
        return unknown(id, fp);
    }
    let body = serde_json::json!({
        "namespace_id": namespace.to_string(),
        "tenant_id": tenant.to_string(),
        "name": sent,
    });
    DispatchResponse {
        status: 201,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/tenants/{tenant_id}/namespaces` (module docs).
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
    let (Some(tenant), Some((principal, fp))) = (tenant_chain(request), caller_of(request)) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-17: a namespace is never created by a tenant-home principal here, its own tenant's included; a
    // pre-check only, before the body
    if principal.home != PrincipalHome::System {
        tracing::info!("cp-023: namespace create refused by the pre-check: a tenant-home caller");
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
        Forwarded::Answered(r) => answer(r, tenant, &body.name, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: namespace create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: namespace create forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "tenant_namespace_create_tests.rs"]
mod tests;
