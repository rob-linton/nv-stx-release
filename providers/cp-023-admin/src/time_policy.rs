//! SEAM-06 §3.15.5: CP-023's handlers for the cluster's trusted-time policy, SEAM-17 registry rows
//! `system.time_policy.get` (`GET S/time-policy`) and `system.time_policy.update` (`PATCH S/time-policy`), cluster
//! authority, ProductDispatch. As for the ingress-group rows ([`crate::ingress_groups`]), CP-019 owns the record: CP-023
//! sends the inner `metadata.time_policy.get` / `metadata.time_policy.put` through the agent's host method 0x0101
//! ([`MetadataForward`]), and storage decides, writes and records.
//!
//! - **Who.** The agent authorizes the row (`mgmt:system.time_policy.read` / `.update`, storage's `internal.auz.evaluate`
//!   over `[System]`) before it dispatches, and for the change storage evaluates again and seals its allow (only
//!   `system.super-admin` holds the change). CP-023 pre-checks only: fields 3 and 4 agree on a cluster authority
//!   (`ERR_MALFORMED_MESSAGE` otherwise) and the principal is a system principal (`AUZ_DENIED` for a tenant's).
//! - **Target.** Exactly `[System(cluster)]`, the cluster of field 3; no path parameter and no query (`MGT_FIELD_INVALID`
//!   for a query, `ERR_MALFORMED_MESSAGE` for anything else the agent would never build).
//! - **JSON.** The record's fields by their SEAM-06 §3.15.2 names: `sources` (`id`, `kind` `"nts"` or
//!   `"development_test_clock"`, `endpoint_ref`, `trust_anchor_ref`), the ten numeric settings and `hardening`
//!   (`"baseline"` or `"strict"`). GET adds `generation` (a decimal string, SEAM-02). The PATCH body is the whole policy
//!   without `generation` (server-owned): every field required, an unknown or duplicate one refused, so nothing is ever
//!   reset to a default silently. A body that is not that shape, or breaks a record rule (SEAM-06 §3.15.2 bounds), is 422
//!   `MGT_FIELD_INVALID` with nothing sent; the NTS-only, two-operator bar is storage's (422 there too).
//! - **ETag.** The policy's generation (`"r<generation>"`, SEAM-17 §3.3). `If-Match` is required on the change (428
//!   without it; the agent answers that first): `"r0"` (or `"0"`) expects no policy, `"r<n>"` the stored generation `n`;
//!   a stale one is storage's 412 naming the current generation, passed through.
//! - **Audit** (SEAM-17 INV-MGT-12). A 200 that moved the generation (`expected + 1`) must carry the infrastructure
//!   stream's T2 head reference (`dispatch::check_system_audit`); an unchanged body (the generation as sent) carries
//!   none. Any other 200, a forward with no answer and a problem whose effect is unknown are `ERR_OUTCOME_UNKNOWN`
//!   naming the caller's idempotency record (SEAM-20 INV-ERR-13).

use nv_stx_errors::{ErrorCode, auz, err, mgt};
use nv_stx_metadata::records::time_state::{
    RetentionHardening, TimePolicy, TimePolicySource, TimeSourceKind,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::principal::{AuthorityScope, PrincipalHome};
use serde::Deserialize;

use crate::security_profile::{Forwarded, MetadataForward};

/// `GET S/time-policy`.
pub const OP_GET: &str = "system.time_policy.get";
/// `PATCH S/time-policy`.
pub const OP_UPDATE: &str = "system.time_policy.update";
/// The inner read (storage's `metadata.time_policy.get`).
const INNER_GET: &str = "metadata.time_policy.get";
/// The inner change (storage's `metadata.time_policy.put`).
const INNER_PUT: &str = "metadata.time_policy.put";

/// Whether `operation` is one of this module's routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(operation, OP_GET | OP_UPDATE)
}

/// A problem document for `code`, or a bare 500 if the registry cannot render one (logged; never a success).
fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: a time-policy refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// The checks of either row before anything is sent (module docs: who, target).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`, `AUZ_DENIED` or `MGT_FIELD_INVALID`.
fn target(request: &DispatchRequest) -> Result<(), ErrorCode> {
    let authority = request
        .authority
        .as_ref()
        .and_then(dispatch::AuthorityScope::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let AuthorityScope::Cluster(cluster) = authority else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if principal.authority != authority {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // SEAM-14 INV-AUZ-62: a pre-check only (the decision is the agent's evaluate, and storage's for the change)
    if !matches!(principal.home, PrincipalHome::System) {
        tracing::info!("cp-023: a time-policy row by a tenant principal; refused");
        return Err(auz::AUZ_DENIED);
    }
    // SEAM-03 INV-MD-02: exactly the system scope of the cluster whose listener accepted the route
    let [system] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if system.kind != ScopeKind::System as i32 || system.id.as_slice() != cluster.as_bytes() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    if !request.path_params.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    // the rows take no query parameter: any query is refused, never ignored
    if !request.query.is_empty() {
        return Err(mgt::MGT_FIELD_INVALID);
    }
    Ok(())
}

/// The inner request: the dispatch's own request ID, chain, principal (field 4), idempotency binding (9), deadline and
/// principal state generation (14) as the agent sent them; no field 3, no parameter and no query.
fn inner(request: &DispatchRequest, operation: &str) -> DispatchRequest {
    DispatchRequest {
        request_id: request.request_id.clone(),
        operation: operation.to_owned(),
        target_chain: request.target_chain.clone(),
        principal: request.principal.clone(),
        idempotency: request.idempotency.clone(),
        deadline_unix_ms: request.deadline_unix_ms,
        principal_state_generation: request.principal_state_generation,
        ..DispatchRequest::default()
    }
}

fn kind_name(kind: i32) -> &'static str {
    match TimeSourceKind::try_from(kind) {
        Ok(TimeSourceKind::Nts) => "nts",
        Ok(TimeSourceKind::DevelopmentTestClock) => "development_test_clock",
        _ => "unspecified",
    }
}

fn hardening_name(h: i32) -> &'static str {
    match RetentionHardening::try_from(h) {
        Ok(RetentionHardening::Strict) => "strict",
        Ok(RetentionHardening::Baseline) => "baseline",
        _ => "unspecified",
    }
}

/// The policy as JSON (module docs, "JSON").
pub(crate) fn policy_json(p: &TimePolicy) -> serde_json::Value {
    serde_json::json!({
        "generation": p.generation.to_string(),
        "sources": p.sources.iter().map(|s| serde_json::json!({
            "id": s.id,
            "kind": kind_name(s.kind),
            "endpoint_ref": s.endpoint_ref,
            "trust_anchor_ref": s.trust_anchor_ref,
        })).collect::<Vec<_>>(),
        "min_agreeing_sources": p.min_agreeing_sources,
        "max_uncertainty_ms": p.max_uncertainty_ms,
        "drift_bound_ppm": p.drift_bound_ppm,
        "sample_interval_ms": p.sample_interval_ms,
        "evidence_max_age_ms": p.evidence_max_age_ms,
        "max_forward_step_ms": p.max_forward_step_ms,
        "rollback_tolerance_ms": p.rollback_tolerance_ms,
        "max_peer_disagreement_ms": p.max_peer_disagreement_ms,
        "block_view_max_age_ms": p.block_view_max_age_ms,
        "hardening": hardening_name(p.hardening),
    })
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceBody {
    id: String,
    kind: String,
    endpoint_ref: String,
    trust_anchor_ref: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PolicyBody {
    sources: Vec<SourceBody>,
    min_agreeing_sources: u32,
    max_uncertainty_ms: u32,
    drift_bound_ppm: u32,
    sample_interval_ms: u32,
    evidence_max_age_ms: u32,
    max_forward_step_ms: u32,
    rollback_tolerance_ms: u32,
    max_peer_disagreement_ms: u32,
    block_view_max_age_ms: u32,
    hardening: String,
}

/// The PATCH body as the TimePolicy `0x0F` body CP-019 stores (module docs, "JSON"), encoded: its `generation` is a
/// placeholder 1 (CP-019 owns it), and every record rule is checked by the metadata crate's own encoder.
///
/// # Errors
/// `MGT_FIELD_INVALID`, the problem's detail naming the failing part (a field's name or the rule, never a value).
pub(crate) fn parse_body(body: &[u8]) -> Result<Vec<u8>, String> {
    if body.len() > MAX_BODY_BYTES {
        return Err("body".into());
    }
    let b: PolicyBody = serde_json::from_slice(body).map_err(|_| "body".to_owned())?;
    let mut sources = Vec::with_capacity(b.sources.len());
    for (i, s) in b.sources.into_iter().enumerate() {
        let kind = match s.kind.as_str() {
            "nts" => TimeSourceKind::Nts,
            "development_test_clock" => TimeSourceKind::DevelopmentTestClock,
            _ => return Err(format!("sources[{i}].kind")),
        };
        sources.push(TimePolicySource {
            id: s.id,
            kind: kind as i32,
            endpoint_ref: s.endpoint_ref,
            trust_anchor_ref: s.trust_anchor_ref,
        });
    }
    let hardening = match b.hardening.as_str() {
        "baseline" => RetentionHardening::Baseline,
        "strict" => RetentionHardening::Strict,
        _ => return Err("hardening".into()),
    };
    let p = TimePolicy {
        generation: 1,
        sources,
        min_agreeing_sources: b.min_agreeing_sources,
        max_uncertainty_ms: b.max_uncertainty_ms,
        drift_bound_ppm: b.drift_bound_ppm,
        sample_interval_ms: b.sample_interval_ms,
        evidence_max_age_ms: b.evidence_max_age_ms,
        max_forward_step_ms: b.max_forward_step_ms,
        rollback_tolerance_ms: b.rollback_tolerance_ms,
        max_peer_disagreement_ms: b.max_peer_disagreement_ms,
        block_view_max_age_ms: b.block_view_max_age_ms,
        hardening: hardening as i32,
    };
    // SEAM-03 INV-MD-38: the metadata crate's own codec checks every record rule, so CP-023 never forwards a body
    // CP-019 would refuse
    nv_stx_metadata::records::publication::encode_body(&p).map_err(|e| match e {
        nv_stx_metadata::MdCodecError::ValueMalformed(rule) => format!("rule: {rule}"),
        _ => "body".to_owned(),
    })
}

/// The PATCH body bound (the registry row's `max_bytes`).
pub(crate) const MAX_BODY_BYTES: usize = 16 * 1024;

/// CP-019's 200 checked: a canonical policy body whose generation is the ETag revision.
fn decoded(r: &DispatchResponse) -> Option<TimePolicy> {
    let p: TimePolicy = nv_stx_metadata::records::publication::decode_body(&r.body).ok()?;
    (r.etag_revision == Some(p.generation)).then_some(p)
}

fn get(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    if let Err(code) = target(request) {
        return refuse(code, id);
    }
    match forward.forward(&inner(request, INNER_GET)) {
        Forwarded::Answered(r) if r.status == 200 => match decoded(&r) {
            Some(p) => DispatchResponse {
                status: 200,
                body: policy_json(&p).to_string().into_bytes(),
                etag_revision: Some(p.generation),
                audit_ref: Vec::new(),
            },
            None => {
                tracing::error!("cp-023: CP-019's time-policy 200 has no policy at its ETag");
                refuse(err::ERR_INTERNAL, id)
            }
        },
        Forwarded::Answered(r) => r,
        // a read wrote nothing whatever became of it: retry
        Forwarded::NotSent | Forwarded::Unknown => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
    }
}

fn update(
    request: &DispatchRequest,
    id: &[u8; 16],
    forward: &dyn MetadataForward,
) -> DispatchResponse {
    if let Err(code) = target(request) {
        return refuse(code, id);
    }
    let Some(fp) = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
    else {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    };
    if request.principal_state_generation == 0 {
        return refuse(err::ERR_MALFORMED_MESSAGE, id);
    }
    // SEAM-17 INV-MGT-11: never applied blind
    let Some(expected) = request.if_match else {
        return refuse(err::ERR_PRECONDITION_REQUIRED, id);
    };
    let body = match parse_body(&request.body) {
        Ok(b) => b,
        Err(part) => {
            tracing::warn!(part = %part, "cp-023: a time-policy body refused (nothing sent)");
            return dispatch::problem_response_detailed(mgt::MGT_FIELD_INVALID, id, &part)
                .unwrap_or_else(|| refuse(mgt::MGT_FIELD_INVALID, id));
        }
    };
    let inner = DispatchRequest {
        if_match: Some(expected),
        body,
        ..inner(request, INNER_PUT)
    };
    match forward.forward(&inner) {
        Forwarded::Answered(r) if r.status == 200 => {
            let Some(p) = decoded(&r) else {
                tracing::error!("cp-023: CP-019's time-policy 200 has no policy at its ETag");
                return unknown(id, &fp);
            };
            let moved = expected.checked_add(1) == Some(p.generation);
            let unchanged = p.generation == expected && r.audit_ref.is_empty();
            // SEAM-17 INV-MGT-12: a change is acknowledged only with its T2 record; an unchanged body has none
            if moved {
                if let Err(why) = dispatch::check_system_audit(&r) {
                    tracing::error!(
                        ?why,
                        "cp-023: CP-019's time-policy change has no T2 audit reference"
                    );
                    return unknown(id, &fp);
                }
            } else if !unchanged {
                tracing::error!(
                    expected,
                    answered = p.generation,
                    "cp-023: CP-019's time-policy 200 names neither the expected generation nor the next"
                );
                return unknown(id, &fp);
            }
            DispatchResponse {
                status: 200,
                body: policy_json(&p).to_string().into_bytes(),
                etag_revision: Some(p.generation),
                audit_ref: r.audit_ref,
            }
        }
        Forwarded::Answered(r) if outcome_unknown(&r) => unknown(id, &fp),
        Forwarded::Answered(r) => r,
        // nothing was sent: nothing was written
        Forwarded::NotSent => refuse(err::ERR_DEPENDENCY_UNAVAILABLE, id),
        Forwarded::Unknown => {
            tracing::warn!("cp-023: time-policy change forwarded with no answer");
            unknown(id, &fp)
        }
    }
}

/// An unknown effect (SEAM-20 INV-ERR-13), naming the caller's own idempotency record, never CP-019's.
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

/// Whether `r` is a problem whose effect is unknown.
fn outcome_unknown(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .is_ok_and(|p| p.get("effect").and_then(serde_json::Value::as_str) == Some("unknown"))
}

/// Handles one time-policy route (module docs); `request.operation` is one [`serves`] names.
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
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
        OP_GET => get(request, &id, forward),
        OP_UPDATE => update(request, &id, forward),
        _ => refuse(err::ERR_UNSUPPORTED, &id),
    }
}

#[cfg(test)]
mod tests;
