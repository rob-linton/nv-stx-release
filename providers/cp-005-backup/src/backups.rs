//! S4.18 T2-1d-3b: CP-005's handlers for `POST /v1/namespaces/{namespace_id}/backups` (SEAM-17 registry row
//! `namespaces.backups.create`, audit code 118) and `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}`
//! (`namespaces.backups.get`, a read), both `ProductDispatch(Backup)` at cluster authority (SEAM-24 §3.7.2, §3.18).
//! Backups cover every namespace as a Full; encrypted objects are copied as ciphertext and the key versions they need are
//! kept while the backup is held; backup encryption is not offered (policies are explicit none); a namespace with
//! superseding key envelopes (0x26) is refused until their codec exists (storage's ticket open answers
//! `ERR_FEATURE_PLANNED` and writes nothing).
//!
//! CP-005 judges the request; the ticket and its state are the storage kernel's. Each route forwards exactly one inner
//! request through the agent (SEAM-16 host method 0x0101), which relays it only inside its own route
//! (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`):
//! - **create** → `metadata.backup.open` with `{"policy_id"}`: storage checks the owner, opens the policy's ticket
//!   (seq = accepted + 1, kind full, at a barrier) with its T1 audit row and idempotency record in one transaction, and
//!   starts the build on its recovery session without waiting. Its `202 {checkpoint_id, seq, kind, barrier_ts,
//!   state}` passes through with its `audit_ref`; the agent adds the `Location`.
//! - **get** → `metadata.backup.get` with `{"checkpoint_id"}`: storage's owner-checked read; its `200` passes through.
//!
//! Order (each refusal forwards nothing): the target chain is exactly `[tenant, namespace]` and the agent filled fields
//! 3, 4 and 14 (and 9 for the create), else `ERR_MALFORMED_MESSAGE`; a caller of another tenant (or a system
//! principal) is the concealed `ERR_CONCEALED_NOT_FOUND`, the answer of an unknown policy or checkpoint (SEAM-20
//! INV-ERR-06); the create's body is `{"policy_id"}` with unknown members refused (`MGT_FIELD_INVALID`), a text that is
//! no `BackupPolicyId` concealed; the get's `checkpoint_id` (field 6) that is no `CheckpointId` concealed.
//!
//! A create 202 without this namespace's T1 audit reference (INV-MGT-12), or whose body does not name a checkpoint, is
//! `ERR_OUTCOME_UNKNOWN`, never a success; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE` (nothing opened); one
//! with no answer is `ERR_OUTCOME_UNKNOWN` for the create (the ticket may have opened) and `ERR_DEPENDENCY_UNAVAILABLE`
//! for the get (a read).

use nv_stx_errors::{ErrorCode, err, mgt};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind, ScopeRef};
use nv_stx_types::id::{BackupPolicyId, CheckpointId};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use serde::Deserialize;

use crate::route::{Forwarded, MetadataForward};

/// The create route's operation.
pub const OPERATION_CREATE: &str = dispatch::OPERATION_BACKUPS_CREATE;
/// The get route's operation.
pub const OPERATION_GET: &str = dispatch::OPERATION_BACKUPS_GET;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    policy_id: String,
}

#[derive(Deserialize)]
struct Opened {
    checkpoint_id: String,
}

/// The `[tenant, namespace]` a chain names, or `None` for any other chain.
fn target_of(chain: &[ScopeRef]) -> Option<([u8; 16], [u8; 16])> {
    let [t, n] = chain else { return None };
    if t.kind != ScopeKind::Tenant as i32 || n.kind != ScopeKind::Namespace as i32 {
        return None;
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice()).ok()?;
    let namespace = <[u8; 16]>::try_from(n.id.as_slice()).ok()?;
    (tenant != [0; 16] && namespace != [0; 16]).then_some((tenant, namespace))
}

/// The caller's home when the agent filled fields 3, 4 and 14 as a cluster dispatch (`None`: a host defect).
fn home_of(request: &DispatchRequest) -> Option<PrincipalHome> {
    let authority = request.authority.as_ref()?.to_domain()?;
    let principal = request.principal.as_ref()?.to_domain()?;
    (matches!(authority, AuthorityScope::Cluster(_))
        && principal.authority == authority
        && request.principal_state_generation != 0)
        .then_some(principal.home)
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
pub(crate) fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-005: a backups refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// An answer whose open may have committed (SEAM-20 INV-ERR-13): reconciled by the route's key fingerprint.
pub(crate) fn unknown(id: &[u8; 16], key_fingerprint: &[u8; 8]) -> DispatchResponse {
    dispatch::problem_response_reconciled(
        err::ERR_OUTCOME_UNKNOWN,
        id,
        Some(nv_stx_errors::map::problem::ProblemReconcile::idempotency(
            key_fingerprint,
        )),
    )
    .unwrap_or_else(|| refuse(err::ERR_OUTCOME_UNKNOWN, id))
}

/// The inner request of `operation` with `body`: the open dispatch's request ID, chain, deadline and fields 4, 9 and 14
/// as they are (the agent compares them byte for byte); no field 3, no field 13.
pub(crate) fn inner(
    request: &DispatchRequest,
    operation: &str,
    body: &serde_json::Value,
) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        body: body.to_string().into_bytes(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

/// A request past [`admitted`]: its ID and the `[tenant, namespace]` it targets.
pub(crate) struct Admitted {
    pub(crate) id: [u8; 16],
    pub(crate) tenant: [u8; 16],
    pub(crate) namespace: [u8; 16],
}

/// The checks every backups request passes before anything is forwarded (module docs "Order"): the request ID, the
/// target and the caller of the target's own tenant.
pub(crate) fn admitted(request: &DispatchRequest) -> Result<Admitted, DispatchResponse> {
    let Ok(id) = <[u8; 16]>::try_from(request.request_id.as_slice()) else {
        // decode_request refuses it first; never reached
        return Err(DispatchResponse {
            status: 400,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        });
    };
    let (Some((tenant, namespace)), Some(home)) =
        (target_of(&request.target_chain), home_of(request))
    else {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE, &id));
    };
    // SEAM-14 INV-AUZ-62: another tenant's principal is never this tenant's root; the answer of an unknown policy or
    // checkpoint (SEAM-20 INV-ERR-06). The owner decision itself is storage's, over CP-019
    if !matches!(home, PrincipalHome::Tenant(t) if *t.as_bytes() == tenant) {
        tracing::info!("cp-005: a backups request refused by the tenant pre-check; concealed");
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND, &id));
    }
    Ok(Admitted {
        id,
        tenant,
        namespace,
    })
}

/// Handles one `POST /v1/namespaces/{namespace_id}/backups` (module docs).
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted {
        id,
        tenant,
        namespace,
    } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    let Ok(body) = serde_json::from_slice::<CreateBody>(&request.body) else {
        return refuse(mgt::MGT_FIELD_INVALID, &id);
    };
    let Ok(policy) = BackupPolicyId::parse_text(&body.policy_id) else {
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let open = inner(
        request,
        dispatch::OPERATION_BACKUP_OPEN,
        &serde_json::json!({ "policy_id": policy.to_text() }),
    );
    let r = match forward.forward(&open) {
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => {
            tracing::warn!("cp-005: backup open not forwarded; nothing opened");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id);
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-005: backup open forwarded with no answer; outcome unknown");
            return unknown(&id, &fp);
        }
    };
    if r.status != 202 {
        return r;
    }
    // SEAM-17 INV-MGT-12: the open's T1 audit row, in this namespace, committed with it; anything else is not a success
    if let Err(why) = dispatch::check_route_audit(&r, &tenant, &namespace) {
        tracing::error!(
            ?why,
            "cp-005: storage answered 202 without this namespace's T1 audit reference"
        );
        return unknown(&id, &fp);
    }
    let named = serde_json::from_slice::<Opened>(&r.body)
        .ok()
        .is_some_and(|o| CheckpointId::parse_text(&o.checkpoint_id).is_ok());
    if !named {
        tracing::error!("cp-005: storage answered 202 naming no checkpoint");
        return unknown(&id, &fp);
    }
    r
}

/// Handles one `GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}` (module docs).
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let Admitted { id, .. } = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(text) = request.path_param("checkpoint_id") else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &id);
    };
    let Ok(checkpoint) = CheckpointId::parse_text(text) else {
        return refuse(err::ERR_CONCEALED_NOT_FOUND, &id);
    };
    let read = inner(
        request,
        dispatch::OPERATION_BACKUP_GET,
        &serde_json::json!({ "checkpoint_id": checkpoint.to_text() }),
    );
    match forward.forward(&read) {
        Forwarded::Answered(r) => r,
        // a read changes nothing, so a lost answer is the read not done
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: backup get: the read did not complete; refused");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &id)
        }
    }
}

#[cfg(test)]
#[path = "backups_tests.rs"]
mod tests;
