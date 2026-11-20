//! q143 PR 3: CP-023's handlers for one bucket's integrity setting (SEAM-17 rows `namespaces.buckets.integrity.get`
//! and `namespaces.buckets.integrity.update`: `GET`/`PUT /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`,
//! cluster authority, ProductDispatch(ProductAdmin)). As for the limits routes ([`crate::limits`]), CP-023 judges the
//! request and CP-019 owns the read and the write: CP-023 sends the inner `metadata.bucket_integrity.get` / `.update`
//! through the agent's host method 0x0101 ([`MetadataForward`]), and storage runs it on CP-019's `bucket_admin`.
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[tenant, namespace]`, field 6 holds exactly `bucket_id` (a `BucketId` text), and the agent's fields
//!    3, 4 and 14 (and, for the write, 9) are present; else malformed.
//! 2. The caller is a principal of the target's tenant ([`crate::security_profile::TenantHomePrecheck`]); the decision
//!    itself (the tenant's Active root only) is CP-019's, in the read's or the write's own transaction.
//! 3. (write) `If-Match` is required (`ERR_PRECONDITION_REQUIRED`); the body is exactly
//!    `{"require_whole_sha256": <bool>}`, any other shape or member `MGT_FIELD_INVALID`.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14 (no field 3, no field 6),
//!    the `If-Match` revision as it is, and as its body SEAM-03's own `BucketRecord` encoding with only the bucket ID
//!    and, when set, field 12.
//!
//! - **Revisions.** The route's revision is the bucket's `bucket_policy_generation` itself (it starts at 1), in both
//!   directions: `If-Match: "r<generation>"` and the answer's ETag `"r<generation>"`.
//! - **Answer.** CP-019's 200 becomes `{"namespace_id", "bucket_id", "require_whole_sha256", "revision"}`. A write must
//!   carry this namespace's T1 audit reference (INV-MGT-12), else `ERR_OUTCOME_UNKNOWN`. An ambiguous commit and an
//!   unanswered forward are `ERR_OUTCOME_UNKNOWN` reconciled by the key fingerprint; a forward never sent is
//!   `ERR_DEPENDENCY_UNAVAILABLE`. Any other refusal is CP-019's, passed through (`ERR_REVISION_CONFLICT` 412,
//!   `AUZ_DENIED`, the concealed not-found).
//! - **Enforcement.** Clearing the flag rewrites no object. Storage stores the flag and does not enforce it: the
//!   integrity choice for a PUT is nv-stx-lb's alone (SEAM-08), from `PolicyStateAnswer` field 16. An older release
//!   cannot read a bucket with this flag set; clear it before a rollback.

use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{BucketId, NamespaceId};
use nv_stx_types::principal::{AuthorityScope, PrincipalContext};
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, ProfileAuthorizer, ProfileTarget, outcome_unknown, refuse,
    target_of, unknown,
};

/// `GET /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`.
pub const OP_GET: &str = "namespaces.buckets.integrity.get";
/// `PUT /v1/namespaces/{namespace_id}/buckets/{bucket_id}/integrity`.
pub const OP_UPDATE: &str = "namespaces.buckets.integrity.update";
/// The inner read CP-019 serves (storage's allowlist row for CP-023).
pub const INNER_GET: &str = "metadata.bucket_integrity.get";
/// The inner write CP-019 serves (storage's allowlist row for CP-023).
pub const INNER_UPDATE: &str = "metadata.bucket_integrity.update";

/// Whether `operation` is one of this module's routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(operation, OP_GET | OP_UPDATE)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateBody {
    require_whole_sha256: bool,
}

/// The asked setting of a write's body (module docs, step 3).
///
/// # Errors
/// `MGT_FIELD_INVALID` for anything but the one member, a boolean.
fn flag_of(body: &[u8]) -> Result<bool, ErrorCode> {
    serde_json::from_slice::<UpdateBody>(body)
        .map(|b| b.require_whole_sha256)
        .map_err(|_| nv_stx_errors::mgt::MGT_FIELD_INVALID)
}

/// The bucket field 6 names: exactly one `bucket_id` entry holding a `BucketId` text.
fn bucket_of(request: &DispatchRequest) -> Option<BucketId> {
    let [p] = request.path_params.as_slice() else {
        return None;
    };
    (p.name == "bucket_id")
        .then(|| BucketId::parse_text(&p.value).ok())
        .flatten()
}

/// The dispatch's principal at cluster authority (fields 3 and 4, which must agree) with field 14 set.
fn principal_of(request: &DispatchRequest) -> Option<PrincipalContext> {
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some(principal)
}

/// The inner request (module docs, step 4).
fn inner(
    request: &DispatchRequest,
    operation: &str,
    bucket: BucketId,
    flag: bool,
    if_match: Option<u64>,
) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        if_match,
        idempotency: request.idempotency.clone(),
        body: prost::Message::encode_to_vec(&BucketRecord {
            bucket_id: bucket.as_bytes().to_vec(),
            require_whole_sha256: flag,
            ..BucketRecord::default()
        }),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// CP-019's 200 as the route's view, or `None` when it names another bucket or carries no revision.
fn view(r: DispatchResponse, target: &ProfileTarget, bucket: BucketId) -> Option<DispatchResponse> {
    let revision = r.etag_revision.filter(|g| *g >= 1)?;
    let b = <BucketRecord as prost::Message>::decode(r.body.as_slice()).ok()?;
    if b.bucket_id.as_slice() != bucket.as_bytes() {
        return None;
    }
    let ns = NamespaceId::from_bytes(target.namespace).ok()?;
    let body = serde_json::json!({
        "namespace_id": ns.to_string(),
        "bucket_id": bucket.to_string(),
        "require_whole_sha256": b.require_whole_sha256,
        "revision": revision.to_string(),
    });
    Some(DispatchResponse {
        status: 200,
        body: body.to_string().into_bytes(),
        etag_revision: Some(revision),
        audit_ref: r.audit_ref,
    })
}

fn get(
    request: &DispatchRequest,
    id: &[u8; 16],
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let (Some(target), Some(bucket), Some(principal)) = (
        target_of(&request.target_chain),
        bucket_of(request),
        principal_of(request),
    ) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before anything is sent
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: bucket integrity read refused by the pre-check");
        return refuse(code, id);
    }
    match forward.forward(&inner(request, INNER_GET, bucket, false, None)) {
        Forwarded::Answered(r) if r.status == 200 => {
            view(r, &target, bucket).unwrap_or_else(|| {
                tracing::error!(
                    "cp-023: CP-019's bucket integrity view names another bucket or no revision"
                );
                refuse(err::ERR_INTERNAL, id)
            })
        }
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

fn update(
    request: &DispatchRequest,
    id: &[u8; 16],
    authz: &dyn ProfileAuthorizer,
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    let (Some(target), Some(bucket), Some(principal)) = (
        target_of(&request.target_chain),
        bucket_of(request),
        principal_of(request),
    ) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    // SEAM-14 INV-AUZ-34: who comes first, before the request's other fields are judged
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: bucket integrity update refused by the pre-check");
        return refuse(code, id);
    }
    // SEAM-17 INV-MGT-11: never applied blind
    let Some(revision) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    let flag = match flag_of(&request.body) {
        Ok(f) => f,
        Err(code) => return refuse(code, id),
    };
    match forward.forward(&inner(request, INNER_UPDATE, bucket, flag, Some(revision))) {
        Forwarded::Answered(r) if r.status == 200 => {
            // SEAM-17 INV-MGT-12: the change's (or the no-op's) T1 audit row, in this namespace, committed with it
            if let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
                tracing::error!(
                    ?why,
                    "cp-023: CP-019's bucket integrity 200 has no T1 audit reference"
                );
                return unknown(id, &fp);
            }
            view(r, &target, bucket).unwrap_or_else(|| {
                tracing::error!(
                    "cp-023: CP-019's bucket integrity 200 names another bucket or no revision"
                );
                unknown(id, &fp)
            })
        }
        // SEAM-20 INV-ERR-13: an unknown effect names the caller's own idempotency record, never CP-019's commit
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: bucket integrity update forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// Handles one integrity route (module docs); `request.operation` is one [`serves`] names.
pub fn route(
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
    match request.operation.as_str() {
        OP_GET => get(request, &id, authz, forward),
        OP_UPDATE => update(request, &id, authz, forward),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
#[path = "bucket_integrity_tests.rs"]
mod tests;
