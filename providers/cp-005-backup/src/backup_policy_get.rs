//! S4.18 B5 (XO-approved 16 November 2026): CP-005's handler for
//! `GET /v1/namespaces/{namespace_id}/backup-policies/{policy_id}` (SEAM-17 registry row
//! `namespaces.backup_policies.get`, `ProductDispatch(Backup)`, cluster authority, a read; SEAM-24 §3.5, §3.18). A
//! namespace owner reads back the policy they created: its public fields only.
//!
//! Order (each refusal sends nothing after it, and nothing is ever written, journaled or stored):
//! 1. As the verify's step 1 ([`crate::backup_verify`]): the target chain is exactly `[tenant, namespace]`, the
//!    dispatch carries fields 3, 4 and 14 (cluster authority, its principal, the session's state generation) and field
//!    6 names `policy_id`, else `ERR_MALFORMED_MESSAGE` (a host defect). A principal of another tenant, or a `policy_id`
//!    that is no `BackupPolicyId`, is the concealed `ERR_CONCEALED_NOT_FOUND`, the answer of a missing policy.
//! 2. **Exactly one forward**, `0x0101` `metadata.backup_policy.get` with `{"policy_id"}`, carrying the open
//!    dispatch's request ID, chain, deadline and fields 4 and 14 as they are (no field 3, no field 9). Storage answers
//!    for the owner only; its non-200 (the concealed not-found of a missing policy, another namespace's or a
//!    non-owner's, or a dependency refusal) passes through unchanged. A forward that did not complete is
//!    `ERR_DEPENDENCY_UNAVAILABLE`.
//! 3. **Answer** `200` (no ETag, no audit reference; the agent adds `Cache-Control: no-store`) with `policy_id` and
//!    storage's `dest_id`, `repository_id` and `destination {kind, bucket, prefix}`. Storage's body is re-serialized
//!    through `deny_unknown_fields` types: any member beyond those, or an ID out of its form, is refused as
//!    `ERR_INTERNAL` and never passed through.

use nv_stx_errors::err;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{BackupPolicyId, RepositoryId};
use nv_stx_types::principal::PrincipalHome;
use serde::{Deserialize, Serialize};

use crate::backup_verify::{home_of, inner, refuse, scope_of};
use crate::route::{Forwarded, MetadataForward};

/// The route's operation (SEAM-17 registry row).
pub const OPERATION: &str = dispatch::OPERATION_BACKUP_POLICY_GET_ROUTE;

/// Storage's `metadata.backup_policy.get` answer; any other member is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredView {
    dest_id: String,
    repository_id: String,
    destination: PublicProfile,
}

/// The destination's public profile, in and out; any other member is refused.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PublicProfile {
    kind: String,
    bucket: String,
    prefix: String,
}

/// The answer's body: exactly these four members.
#[derive(Serialize)]
struct View<'a> {
    policy_id: String,
    dest_id: &'a str,
    repository_id: &'a str,
    destination: &'a PublicProfile,
}

/// Whether `s` is a Destination ID as storage answers it: 32 lowercase hex digits.
fn dest_id_ok(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Handles one policy get (module docs). `request` is the route's dispatch as the agent sent it.
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        };
    };
    let (Some((tenant, _)), Some(home), Some(policy_text)) = (
        scope_of(&request.target_chain),
        home_of(request),
        request.path_param("policy_id"),
    ) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-62: another tenant's principal is never this tenant's root; the answer of an absent policy
    if !matches!(home, PrincipalHome::Tenant(t) if t == tenant) {
        tracing::info!("cp-005: policy get refused by the tenant pre-check; concealed");
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    }
    let Ok(policy) = BackupPolicyId::parse_text(policy_text) else {
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let read = inner(
        request,
        dispatch::OPERATION_BACKUP_POLICY_GET,
        &serde_json::json!({ "policy_id": policy.to_text() }),
    );
    let stored = match forward.forward(&read) {
        Forwarded::Answered(r) if r.status == 200 => r,
        // SEAM-20 INV-ERR-06: the concealed not-found is storage's, byte for byte, so it passes through as it is
        Forwarded::Answered(r) => return r,
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: policy get: the policy read did not complete; refused");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
    };
    // SEAM-24 INV-BAK-10: public fields only; an unexpected member (a credential, an endpoint) is refused, never passed
    let Some(view) = serde_json::from_slice::<StoredView>(&stored.body)
        .ok()
        .filter(|v| dest_id_ok(&v.dest_id) && RepositoryId::parse_text(&v.repository_id).is_ok())
    else {
        tracing::error!("cp-005: policy get: storage's policy read answered another shape");
        return refuse(err::ERR_INTERNAL, &id);
    };
    let body = View {
        policy_id: policy.to_text(),
        dest_id: &view.dest_id,
        repository_id: &view.repository_id,
        destination: &view.destination,
    };
    let Ok(body) = serde_json::to_vec(&body) else {
        return refuse(err::ERR_INTERNAL, &id);
    };
    DispatchResponse {
        status: 200,
        body,
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

#[cfg(test)]
#[path = "backup_policy_get_tests.rs"]
mod tests;
