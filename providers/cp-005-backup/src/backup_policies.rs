//! S4.18 B4 step 7: CP-005's handler for `POST /v1/namespaces/{namespace_id}/backup-policies` (SEAM-17 registry row
//! `namespaces.backup_policies.create`, `ProductDispatch(Backup)`, cluster authority; SEAM-24 §3.18.1). CP-005 judges
//! the request; the write is storage's: CP-005 sends the inner `metadata.backup_policy.create` through the agent
//! ([`MetadataForward`]; SEAM-16 host method 0x0101), storage mints the IDs and the grant in its kernel and CP-019
//! writes the 0x0E Destination, the 0xB0 BackupPolicy, the two T1 rows and the idempotency record in one
//! owner-checked transaction (`services/nv-stx-storage/src/scc_metadata/backup_policy.rs`).
//!
//! Order (each refusal forwards nothing, so nothing is committed):
//! 1. The target chain is exactly `[tenant, namespace]`, and the dispatch carries what the agent fills (fields 3, 4, 9
//!    and 14): cluster authority, a principal of that cluster, the route's idempotency binding and the principal state
//!    generation the session was verified at. Anything else is `ERR_MALFORMED_MESSAGE`.
//! 2. The caller is a principal of the target's own tenant (the pre-check CP-023 runs, `TenantHomePrecheck`); a
//!    refusal is `AUZ_DENIED`. The owner decision itself is CP-019's, in the write's transaction.
//! 3. The body is `{"destination": {"kind", "bucket", "prefix"}, "interval_s"?, "verify_every_s"?}`, unknown fields
//!    refused (`MGT_FIELD_INVALID`). The intervals default to SEAM-24 §3.5.1's `Scheduled{3600}` and 86,400 s and must
//!    lie in 300..=604,800 s and ≥ 1 s (`MGT_FIELD_INVALID`).
//! 4. The destination kind is `development_loopback`, the one kind v1 qualifies; any other is
//!    `BAK_DESTINATION_NOT_QUALIFIED`. So is a `development_loopback` when field 13 says the accepting node is not in
//!    development (0): the plan's answer to its open question, the agent fills the mode from its own state. This is
//!    the provider's early refusal only: storage still judges development from its own configuration and refuses on
//!    its own (never trusting CP-005's).
//! 5. The inner request carries the same `request_id`, chain, deadline and fields 4, 9 and 14 (the agent compares them
//!    byte for byte against the open dispatch), no field 3 and no field 13, and the body with both intervals explicit.
//!
//! Storage's 201 `{"policy_id", "repository_id"}` becomes the public view below, with the ETag revision 1 and storage's
//! `audit_ref` unchanged. A 201 without this namespace's T1 audit reference (INV-MGT-12), or whose IDs do not parse,
//! is `ERR_OUTCOME_UNKNOWN`, never a success; so is storage's `MD_AMBIGUOUS_COMMIT`, reconciled by the key fingerprint.
//! Any other answer (a concealed namespace, `AUZ_DENIED`, `BAK_DESTINATION_NOT_QUALIFIED`) passes through. A forward
//! never sent is `ERR_DEPENDENCY_UNAVAILABLE`; one with no answer `ERR_OUTCOME_UNKNOWN`.

use nv_stx_errors::{ErrorCode, auz, bak, err, mgt};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::id::{BackupPolicyId, NamespaceId, RepositoryId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use serde::Deserialize;

use crate::route::{Forwarded, MetadataForward};

/// The route's operation (SEAM-17 registry row `POST /v1/namespaces/{namespace_id}/backup-policies`).
pub const OPERATION: &str = "namespaces.backup_policies.create";

/// The inner operation storage serves for CP-005 (its only `metadata.dispatch` allowlist row for this origin).
pub const INNER_OPERATION: &str = "metadata.backup_policy.create";

/// The destination kind v1 qualifies (SEAM-24 §3.9.1 `DevelopmentLoopback`).
pub const KIND_LOOPBACK: &str = "development_loopback";

/// SEAM-24 §3.5.1 `Scheduled{interval_s}` default and bounds.
pub const DEFAULT_INTERVAL_S: u32 = 3600;
/// Shortest scheduled interval.
pub const MIN_INTERVAL_S: u32 = 300;
/// Longest scheduled interval (7 days).
pub const MAX_INTERVAL_S: u32 = 604_800;
/// SEAM-24 §3.5.1 `verify_every_s` default.
pub const DEFAULT_VERIFY_EVERY_S: u32 = 86_400;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DestinationBody {
    kind: String,
    bucket: String,
    prefix: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    destination: DestinationBody,
    interval_s: Option<u32>,
    verify_every_s: Option<u32>,
}

/// The `[tenant, namespace]` a chain names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Target {
    tenant: [u8; 16],
    namespace: [u8; 16],
}

/// The `[tenant, namespace]` a chain names, or `None` for any other chain.
fn target_of(chain: &[ScopeRef]) -> Option<Target> {
    let [t, n] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice()).ok()?;
    let namespace = <[u8; 16]>::try_from(n.id.as_slice()).ok()?;
    (tenant != [0; 16] && namespace != [0; 16]).then_some(Target { tenant, namespace })
}

/// The caller's home and the key fingerprint the agent filled in (fields 3, 4, 9 and 14), or `None` when any is
/// missing or malformed (a host defect: the agent fills them for every dispatch of a cluster route).
fn caller_of(request: &DispatchRequest) -> Option<(PrincipalHome, [u8; 8])> {
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    let fp = request.idempotency.as_ref()?.fingerprint()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some((principal.home, fp))
}

/// The checked body: the destination and both intervals, defaults filled.
struct Input {
    bucket: String,
    prefix: String,
    interval_s: u32,
    verify_every_s: u32,
}

/// `body`'s [`Input`], judged against the node's `development_epoch` (module docs steps 3 and 4).
///
/// # Errors
/// `MGT_FIELD_INVALID` for another shape or an interval out of bounds; `BAK_DESTINATION_NOT_QUALIFIED` for a kind
/// other than `development_loopback`, or that kind on a node not in development.
fn input_of(body: &[u8], development_epoch: u64) -> Result<Input, ErrorCode> {
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| mgt::MGT_FIELD_INVALID)?;
    // SEAM-24 INV-BAK-07: v1 qualifies one destination kind; anything else is never accepted as if it were
    if b.destination.kind != KIND_LOOPBACK {
        return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
    }
    // SEAM-24 §3.9.1: a development loopback only on a node in development (the agent's own mode, field 13)
    if development_epoch == 0 {
        return Err(bak::BAK_DESTINATION_NOT_QUALIFIED);
    }
    let interval_s = b.interval_s.unwrap_or(DEFAULT_INTERVAL_S);
    let verify_every_s = b.verify_every_s.unwrap_or(DEFAULT_VERIFY_EVERY_S);
    if !(MIN_INTERVAL_S..=MAX_INTERVAL_S).contains(&interval_s) || verify_every_s == 0 {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok(Input {
        bucket: b.destination.bucket,
        prefix: b.destination.prefix,
        interval_s,
        verify_every_s,
    })
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-005: a refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// An answer whose write may have committed (SEAM-20 INV-ERR-13): reconciled by the route's idempotency record, by
/// its key fingerprint (CP-005 never holds the key itself).
fn unknown(id: &[u8; 16], key_fingerprint: &[u8; 8]) -> DispatchResponse {
    dispatch::problem_response_reconciled(
        err::ERR_OUTCOME_UNKNOWN,
        id,
        Some(nv_stx_errors::map::problem::ProblemReconcile::idempotency(
            key_fingerprint,
        )),
    )
    .unwrap_or_else(|| refuse(err::ERR_OUTCOME_UNKNOWN, id))
}

/// Whether storage's problem leaves the write's outcome unknown (SEAM-20 effect `unknown`: `MD_AMBIGUOUS_COMMIT`),
/// whose `commit` reconcile is operator-only and so never shown to this route's caller as it is.
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

#[derive(Deserialize)]
struct Created {
    policy_id: String,
    repository_id: String,
}

/// The two IDs storage's 201 names, parsed as their SEAM-02 kinds.
fn created_ids(body: &[u8]) -> Option<(BackupPolicyId, RepositoryId)> {
    let c: Created = serde_json::from_slice(body).ok()?;
    Some((
        BackupPolicyId::parse_text(&c.policy_id).ok()?,
        RepositoryId::parse_text(&c.repository_id).ok()?,
    ))
}

/// The public answer to storage's (module docs).
fn answer(
    r: DispatchResponse,
    target: &Target,
    input: &Input,
    id: &[u8; 16],
    key_fingerprint: &[u8; 8],
) -> DispatchResponse {
    if r.status != 201 {
        // SEAM-20 INV-ERR-13: an unknown effect names what the caller reconciles by: its own idempotency record
        if outcome_unknown(&r) {
            tracing::warn!(
                "cp-005: storage's commit outcome is unknown; answered as outcome unknown"
            );
            return unknown(id, key_fingerprint);
        }
        return r;
    }
    // SEAM-17 INV-MGT-12: the write's T1 audit row, in this namespace, committed with it; anything else is not a success
    if let Err(why) = dispatch::check_route_audit(&r, &target.tenant, &target.namespace) {
        tracing::error!(
            ?why,
            "cp-005: storage answered 201 without this namespace's T1 audit reference"
        );
        return unknown(id, key_fingerprint);
    }
    let (Some((policy, repository)), Ok(ns)) = (
        created_ids(&r.body),
        NamespaceId::from_bytes(target.namespace),
    ) else {
        tracing::error!("cp-005: storage answered 201 naming no policy or repository");
        return unknown(id, key_fingerprint);
    };
    // SEAM-24 INV-BAK-08: no backup encryption is written and reported explicitly, never implied
    let body = serde_json::json!({
        "policy_id": policy.to_text(),
        "namespace_id": ns.to_string(),
        "repository_id": repository.to_text(),
        "generation": "1",
        "state": "active",
        "required": false,
        "destination": {
            "kind": KIND_LOOPBACK,
            "bucket": input.bucket,
            "prefix": input.prefix,
        },
        "interval_s": input.interval_s,
        "verify_every_s": input.verify_every_s,
        "backup_encryption": {"kind": "none"},
        "revision": "1",
    });
    DispatchResponse {
        status: 201,
        body: body.to_string().into_bytes(),
        etag_revision: Some(1),
        audit_ref: r.audit_ref,
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/backup-policies` (module docs). `request` is the route's dispatch
/// as the agent sent it (its fields already checked by `decode_request`).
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
    let (Some(target), Some((home, fp))) = (target_of(&request.target_chain), caller_of(request))
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    // SEAM-14 INV-AUZ-62: a system principal or another tenant's can never be this tenant's root; the owner decision
    // itself is CP-019's, in the write's transaction
    if !matches!(home, PrincipalHome::Tenant(t) if *t.as_bytes() == target.tenant) {
        tracing::info!("cp-005: backup-policy create refused by the tenant pre-check");
        return refuse(auz::AUZ_DENIED, &id);
    }
    let input = match input_of(&request.body, request.development_epoch) {
        Ok(i) => i,
        Err(code) => return refuse(code, &id),
    };
    let inner_body = serde_json::json!({
        "destination": {"kind": KIND_LOOPBACK, "bucket": input.bucket, "prefix": input.prefix},
        "interval_s": input.interval_s,
        "verify_every_s": input.verify_every_s,
    });
    // The SEAM-16 §3.19.5 inner hop: fields 4, 9 and 14 are copied from the open dispatch as-is (the agent compares
    // them byte for byte); field 3 stays unset (the provider adds no authority), and so does field 13 (storage judges
    // development from its own configuration)
    let inner = DispatchRequest {
        request_id: request.request_id.clone(),
        operation: INNER_OPERATION.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: inner_body.to_string().into_bytes(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) => answer(r, &target, &input, &id, &fp),
        Forwarded::NotSent => {
            tracing::warn!("cp-005: backup-policy create not forwarded; nothing committed");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
        Forwarded::Unknown => {
            tracing::warn!(
                "cp-005: backup-policy create forwarded with no answer; outcome unknown"
            );
            unknown(&id, &fp)
        }
    }
}

#[cfg(test)]
#[path = "backup_policies_tests.rs"]
mod tests;
