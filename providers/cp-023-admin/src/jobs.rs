//! S3.9 slice 5: CP-023's handler for a namespace's job request (SEAM-17 route
//! `POST /v1/namespaces/{namespace_id}/jobs`, cluster authority), shaped as [`crate::role_bindings`]': CP-023 judges
//! the request's shape, storage decides and writes it (the inner `metadata.namespace_job.create` through the agent's
//! host method 0x0101).
//!
//! Order (each refusal forwards nothing):
//! 1. The chain is `[tenant, namespace]` and the agent's fields 3, 4, 9 and 14 are present (else malformed).
//! 2. The caller is a principal of the target's tenant ([`crate::security_profile::TenantHomePrecheck`]). A caller of
//!    another tenant gets the concealed not-found, the same answer storage gives for a namespace, bucket or version the
//!    caller cannot see (SEAM-14 A4 of 18 November 2026: nothing tells a hidden source from a missing one).
//! 3. The body `{"bucket_id": "bk_…", "key": "<1-1024 bytes>", "version_id": "null" | "1…"}`; anything else, an
//!    empty key or one longer than 1,024 bytes included, is `MGT_FIELD_INVALID` (422; never truncated). `version_id`
//!    is required: `null` is the null version, never the latest.
//! 4. The inner request carries the same request ID, chain, deadline and fields 4, 9 and 14, and the body unchanged
//!    (storage parses it again and is the authority on it).
//!
//! Storage's 201 carries the job's 16-byte ID as its body; it becomes `{"job_id", "state": "queued", "hook":
//! "job.requested", "bucket_id", "version_id"}`. The 201 must carry this namespace's T1 audit reference (INV-MGT-12),
//! else `ERR_OUTCOME_UNKNOWN`. An ambiguous commit and an unanswered forward are `ERR_OUTCOME_UNKNOWN` reconciled by
//! the key fingerprint; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::ErrorCode;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{BucketId, JobId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::version::PublicVersionId;
use serde::Deserialize;

use crate::security_profile::{
    Forwarded, MetadataForward, ProfileAuthorizer, ProfileTarget, caller_of, outcome_unknown,
    refuse, target_of, unknown,
};

/// The route's operation.
pub const OPERATION: &str = "namespaces.jobs.create";
/// The inner operation storage serves.
pub const INNER: &str = "metadata.namespace_job.create";

/// The route's body (module docs, step 3).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    bucket_id: String,
    key: String,
    version_id: String,
}

/// The body's bucket and exact version, after the shape checks (module docs, step 3).
fn parse(body: &[u8]) -> Result<(BucketId, PublicVersionId), ErrorCode> {
    let invalid = nv_stx_errors::mgt::MGT_FIELD_INVALID;
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| invalid)?;
    let bucket = BucketId::parse_text(&b.bucket_id).map_err(|_| invalid)?;
    // SEAM-02 INV-DM-05: 1-1,024 bytes, checked, never truncated
    ObjectKey::from_wire_bytes(b.key.as_bytes()).map_err(|_| invalid)?;
    let version = b
        .version_id
        .parse::<PublicVersionId>()
        .map_err(|_| invalid)?;
    Ok((bucket, version))
}

/// The public answer to storage's (module docs).
fn answer(
    r: DispatchResponse,
    target: &ProfileTarget,
    source: (BucketId, PublicVersionId),
    id: &[u8; 16],
    fp: &[u8; 8],
) -> DispatchResponse {
    if r.status != 201 {
        if outcome_unknown(&r) {
            tracing::warn!("cp-023: storage's job request commit outcome is unknown");
            return unknown(id, fp);
        }
        return r;
    }
    let Some(job) = <[u8; 16]>::try_from(r.body.as_slice())
        .ok()
        .and_then(|b| JobId::from_bytes(b).ok())
    else {
        tracing::error!("cp-023: storage answered a job request with no job ID");
        return unknown(id, fp);
    };
    // SEAM-17 INV-MGT-12: an accepted request is a write, held to this namespace's T1 audit row
    if let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
        tracing::error!(
            ?why,
            "cp-023: storage answered a job request without this namespace's T1 audit reference"
        );
        return unknown(id, fp);
    }
    let (bucket, version) = source;
    let body = serde_json::json!({
        "job_id": job.to_string(),
        "state": "queued",
        "hook": "job.requested",
        "bucket_id": bucket.to_string(),
        "version_id": version.to_string(),
    });
    DispatchResponse {
        status: 201,
        body: body.to_string().into_bytes(),
        etag_revision: None,
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/jobs` (module docs). `request` is the route's dispatch as the agent
/// sent it.
pub fn create(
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
    // SEAM-14 INV-AUZ-34: the authorization pre-check comes first, before the body is judged; a refusal here is the
    // concealed not-found, never a 403 that would tell a foreign namespace from a missing one (SEAM-14 A4)
    if let Err(code) = authz.may_update(&principal, &target) {
        tracing::info!(code = %code, "cp-023: job request refused by the tenant pre-check");
        return refuse(nv_stx_errors::err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    let source = match parse(&request.body) {
        Ok(s) => s,
        Err(code) => return refuse(code, &id),
    };
    // the SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 copied as they are (the agent compares them); field 3 unset
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: request.body.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &target, source, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-023: job request not forwarded; nothing committed");
            refuse(nv_stx_errors::err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-023: job request forwarded with no answer; outcome unknown");
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "jobs_tests.rs"]
mod tests;
