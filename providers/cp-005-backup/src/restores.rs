//! S4.18 T4-1c and T4-2: CP-005's handlers for the five restore routes (SEAM-24 §3.14.2, §3.18; SEAM-17 API-B22),
//! each `ProductDispatch(Backup)` at cluster authority:
//! - `POST /v1/namespaces/{namespace_id}/restores` (`namespaces.restores.create`, audit code 149);
//! - `GET /v1/namespaces/{namespace_id}/restores/{restore_id}` (`namespaces.restores.get`, a read, unaudited);
//! - `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/abort` (`namespaces.restores.abort`, audit code 150);
//! - (T4-2) `POST .../restores/{restore_id}/validate` (`namespaces.restores.validate`, audit code 158) and
//!   `POST .../restores/{restore_id}/start` (`namespaces.restores.start`, audit code 159).
//!
//! CP-005 judges the request; the plan and the record are the storage kernel's (the nv-stx5 ruling R1: storage reads,
//! the kernel plans, CP-005's own `PlanRestore` comes with staging). Each route forwards exactly one inner request
//! through the agent (SEAM-16 host method 0x0101), which relays it only inside its own route
//! (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`):
//! - **create** → `metadata.restore.create` with `{policy_id, selector, target_mode, trust_anchor_der}`: storage checks
//!   the owner, reads the seal, the manifest and the repository descriptor of the policy's own repository, the kernel
//!   checks the plan (V1/V2/V4) and CP-019 writes the restore `Planned` or `Failed` with its T1 audit row and
//!   idempotency record in one transaction. Its `202 {restore_id, state}` passes through with its `audit_ref`; the agent
//!   adds the `Location`.
//! - **get** → `metadata.restore.get` with `{restore_id}`: storage's owner-checked read; its `200` passes through.
//! - **abort** → `metadata.restore.abort` with `{restore_id}`: CP-019 moves a `Planned` restore to `Aborted` and frees
//!   the namespace's restore slot; its `200` view passes through with its `audit_ref`.
//! - **validate** → `metadata.restore.validate` with `{restore_id}`: storage re-reads the same three objects, the kernel
//!   re-checks the plan and runs V3/V5/V6, and CP-019 writes the restore `Validated` or `Failed`; its `200` view passes
//!   through with its `audit_ref`.
//! - **start** → `metadata.restore.start` with `{restore_id}`: CP-019 moves the restore to `Staging` at its next stage
//!   generation; its `202` view (no operation) passes through with its `audit_ref`.
//!
//! Order (each refusal forwards nothing): the target chain is exactly `[tenant, namespace]` and the agent filled fields
//! 3, 4 and 14 (and 9 for the two mutations), else `ERR_MALFORMED_MESSAGE`; a caller of another tenant is the concealed
//! `ERR_CONCEALED_NOT_FOUND` (SEAM-20 INV-ERR-06). The create's body (nv-stx3's SEAM-17 conditions (a)):
//! - more than [`dispatch::RESTORE_CREATE_MAX_BODY_BYTES`] bytes is `ERR_LIMIT_EXCEEDED` before it is parsed;
//! - unknown members, a missing member or a value of another shape are `MGT_FIELD_INVALID`;
//! - a `selector` `at_or_before`, `allow_unsealed: true` and `scope: "bucket"` are `ERR_FEATURE_PLANNED` (ruling R2);
//! - a `policy_id` text that is no `BackupPolicyId` is concealed;
//! - a `trust_anchor` that is not one P-256 SubjectPublicKeyInfo ([`crate::trust_anchor::Anchor::parse`]) is
//!   `DM_MALFORMED_ENCODING`. The anchor is forwarded as hex DER; only its fingerprint is ever logged (condition (d)).
//!
//! The `restore_id` (field 6) of the get, the abort, the validate and the start that is no `RestoreId` is concealed.
//!
//! A mutation's 2xx without this namespace's T1 audit reference (INV-MGT-12), or a create 202 naming no restore, is
//! `ERR_OUTCOME_UNKNOWN`, never a success; a forward never sent is `ERR_DEPENDENCY_UNAVAILABLE` (nothing written); a
//! mutation forwarded with no answer is `ERR_OUTCOME_UNKNOWN`, a get with no answer `ERR_DEPENDENCY_UNAVAILABLE`.

use nv_stx_errors::{dm, err, mgt};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::id::{BackupPolicyId, RestoreId};
use serde::Deserialize;

use crate::backups::{Admitted, admitted, inner, refuse, unknown};
use crate::route::{Forwarded, MetadataForward};
use crate::trust_anchor::Anchor;

/// The create route's operation.
pub const OPERATION_CREATE: &str = dispatch::OPERATION_RESTORES_CREATE;
/// The get route's operation.
pub const OPERATION_GET: &str = dispatch::OPERATION_RESTORES_GET;
/// The abort route's operation.
pub const OPERATION_ABORT: &str = dispatch::OPERATION_RESTORES_ABORT;
/// (S4.18 T4-2) The validate route's operation.
pub const OPERATION_VALIDATE: &str = dispatch::OPERATION_RESTORES_VALIDATE;
/// (S4.18 T4-2) The start route's operation.
pub const OPERATION_START: &str = dispatch::OPERATION_RESTORES_START;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SelectorBody {
    Latest(Empty),
    Seq(String),
    /// Refused before planning in T4-1 (ruling R2); its form is never read.
    AtOrBefore(serde::de::IgnoredAny),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    policy_id: String,
    selector: SelectorBody,
    target_mode: String,
    scope: String,
    trust_anchor: String,
    #[serde(default)]
    allow_unsealed: bool,
}

#[derive(Deserialize)]
struct Planned {
    restore_id: String,
}

/// A decimal `u64` text with no sign, no leading zero, at least 1.
fn seq_of(text: &str) -> Option<u64> {
    if text.is_empty() || text.starts_with('0') || !text.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok().filter(|s| *s >= 1)
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The inner create's body for `body` (module docs), or the code to refuse with.
fn create_inner_body(body: &[u8]) -> Result<serde_json::Value, nv_stx_errors::ErrorCode> {
    // nv-stx3's SEAM-17 condition (a): the bound is checked before a byte is parsed
    if body.len() > dispatch::RESTORE_CREATE_MAX_BODY_BYTES {
        return Err(err::ERR_LIMIT_EXCEEDED);
    }
    let b: CreateBody = serde_json::from_slice(body).map_err(|_| mgt::MGT_FIELD_INVALID)?;
    let selector = match b.selector {
        SelectorBody::Latest(Empty {}) => serde_json::json!({ "latest": {} }),
        SelectorBody::Seq(s) => {
            let seq = seq_of(&s).ok_or(mgt::MGT_FIELD_INVALID)?;
            serde_json::json!({ "seq": seq.to_string() })
        }
        // ruling R2: at_or_before is not served in T4-1
        SelectorBody::AtOrBefore(_) => return Err(err::ERR_FEATURE_PLANNED),
    };
    if !matches!(b.target_mode.as_str(), "replace" | "rollback") {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    match b.scope.as_str() {
        "namespace" => {}
        // SEAM-24 OD-BAK-08: a bucket-scoped restore is reserved
        "bucket" => return Err(err::ERR_FEATURE_PLANNED),
        _ => return Err(mgt::MGT_FIELD_INVALID),
    }
    // SEAM-24 INV-BAK-24 OD-BAK-11: only sealed checkpoints are restored in T4-1
    if b.allow_unsealed {
        return Err(err::ERR_FEATURE_PLANNED);
    }
    let policy =
        BackupPolicyId::parse_text(&b.policy_id).map_err(|_| err::ERR_CONCEALED_NOT_FOUND)?;
    // SEAM-24 INV-BAK-24: the operator's anchor, never trust-on-first-use; a malformed one is refused here
    let anchor = Anchor::parse(&b.trust_anchor).map_err(|why| {
        tracing::info!(
            ?why,
            "cp-005: restore create: the trust anchor is malformed; refused"
        );
        dm::DM_MALFORMED_ENCODING
    })?;
    tracing::info!(
        trust_anchor_fingerprint = %anchor.fingerprint_hex(),
        "cp-005: restore create: forwarding the plan request"
    );
    Ok(serde_json::json!({
        "policy_id": policy.to_text(),
        "selector": selector,
        "target_mode": b.target_mode,
        "trust_anchor_der": hex(anchor.trust_anchor().spki_der()),
    }))
}

/// The key fingerprint of a mutation's dispatch (`None`: the agent sent no field 9, a host defect).
fn fingerprint_of(request: &DispatchRequest) -> Option<[u8; 8]> {
    request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
}

/// The answer of a mutation's forward (module docs): a 2xx of `status` must carry this namespace's T1 row, and a
/// create's must name its restore.
fn mutation_answer(
    a: &Admitted,
    fp: &[u8; 8],
    forwarded: Forwarded,
    status: u32,
    names_restore: bool,
) -> DispatchResponse {
    let r = match forwarded {
        Forwarded::Answered(r) => r,
        Forwarded::NotSent => {
            tracing::warn!("cp-005: restore mutation not forwarded; nothing written");
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &a.id);
        }
        Forwarded::Unknown => {
            tracing::warn!("cp-005: restore mutation forwarded with no answer; outcome unknown");
            return unknown(&a.id, fp);
        }
    };
    if r.status != status {
        return r;
    }
    // SEAM-17 INV-MGT-12: the mutation's T1 audit row, in this namespace, committed with it; else not a success
    if let Err(why) = dispatch::check_route_audit(&r, &a.tenant, &a.namespace) {
        tracing::error!(
            ?why,
            "cp-005: storage answered a restore 2xx without this namespace's T1 audit reference"
        );
        return unknown(&a.id, fp);
    }
    if names_restore {
        let named = serde_json::from_slice::<Planned>(&r.body)
            .ok()
            .is_some_and(|p| RestoreId::parse_text(&p.restore_id).is_ok());
        if !named {
            tracing::error!("cp-005: storage answered a restore 202 naming no restore");
            return unknown(&a.id, fp);
        }
    }
    r
}

/// Handles one `POST /v1/namespaces/{namespace_id}/restores` (module docs).
pub fn create(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let a = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(fp) = fingerprint_of(request) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &a.id);
    };
    let body = match create_inner_body(&request.body) {
        Ok(b) => b,
        Err(code) => return refuse(code, &a.id),
    };
    let plan = inner(request, dispatch::OPERATION_RESTORE_CREATE, &body);
    mutation_answer(&a, &fp, forward.forward(&plan), 202, true)
}

/// The `restore_id` field 6 names, or the refusal (module docs).
fn restore_of(request: &DispatchRequest, a: &Admitted) -> Result<RestoreId, DispatchResponse> {
    let Some(text) = request.path_param("restore_id") else {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE, &a.id));
    };
    RestoreId::parse_text(text).map_err(|_| refuse(err::ERR_CONCEALED_NOT_FOUND, &a.id))
}

/// Handles one `GET /v1/namespaces/{namespace_id}/restores/{restore_id}` (module docs).
pub fn get(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    let a = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let restore = match restore_of(request, &a) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let read = inner(
        request,
        dispatch::OPERATION_RESTORE_GET,
        &serde_json::json!({ "restore_id": restore.to_text() }),
    );
    match forward.forward(&read) {
        Forwarded::Answered(r) => r,
        // a read changes nothing, so a lost answer is the read not done
        Forwarded::NotSent | Forwarded::Unknown => {
            tracing::warn!("cp-005: restore get: the read did not complete; refused");
            refuse(err::ERR_DEPENDENCY_UNAVAILABLE, &a.id)
        }
    }
}

/// Handles one `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/abort` (module docs).
pub fn abort(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    keyed(request, forward, dispatch::OPERATION_RESTORE_ABORT, 200)
}

/// (S4.18 T4-2) Handles one `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/validate` (module docs).
pub fn validate(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    keyed(request, forward, dispatch::OPERATION_RESTORE_VALIDATE, 200)
}

/// (S4.18 T4-2) Handles one `POST /v1/namespaces/{namespace_id}/restores/{restore_id}/start` (module docs).
pub fn start(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    keyed(request, forward, dispatch::OPERATION_RESTORE_START, 202)
}

/// One keyed mutation of one restore, no body: the inner `operation` with `{restore_id}`, its `status` with this
/// namespace's T1 audit reference passed through (module docs).
fn keyed(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
    operation: &str,
    status: u32,
) -> DispatchResponse {
    let a = match admitted(request) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let Some(fp) = fingerprint_of(request) else {
        return refuse(err::ERR_MALFORMED_MESSAGE, &a.id);
    };
    let restore = match restore_of(request, &a) {
        Ok(r) => r,
        Err(r) => return r,
    };
    let mutation = inner(
        request,
        operation,
        &serde_json::json!({ "restore_id": restore.to_text() }),
    );
    mutation_answer(&a, &fp, forward.forward(&mutation), status, false)
}

#[cfg(test)]
#[path = "restores_tests.rs"]
mod tests;
