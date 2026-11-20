//! S4.21: the agent's `internal.auz.evaluate` client (nv-stx7's SEAM-14 owner ruling of 15 November 2026; the SEAM-17
//! co-owner's ruling of 14 November 2026, item 3), next to the session resolve it follows.
//!
//! - **Request.** Built only from the verified cluster session (its principal and the `state_generation` it was
//!   verified at) and the route's [`PathTarget`] (the matched path's `[tenant, namespace]`): no body or query field of
//!   the HTTP request reaches it. One `ProductDispatch(Authorization)` over the shared storage SCC session, under the
//!   agent's own (host) origin, deadline `DEADLINE_NO_WALL_CLOCK` (storage caps it at 5 s; each SCC send and receive is
//!   bounded on the monotonic clock). Its request ID is derived per attempt ([`evaluate_id`]), since the shared session
//!   refuses an ID it has seen.
//! - **Answer.** Decoded whole, then its echo compared with the request sent: a mismatch is `ERR_INTERNAL`, logged at
//!   error, never an allow. No SCC answer, a non-200 answer or a body that does not decode is
//!   `AUZ_DEPENDENCY_UNAVAILABLE` (503); `UNAVAILABLE` keeps its code (`MD_QUORUM_UNAVAILABLE` or
//!   `AUZ_DEPENDENCY_UNAVAILABLE`).
//! - **STALE.** The principal's generation moved: [`authorize`] re-resolves the cluster session once (the caller's
//!   closure) and asks once more; a second `STALE` is 401 `AUZ_TOKEN_INVALID`. Never a loop.
//! - **Permission.** Only an explicit `ALLOW` whose echo matched yields a [`Permit`], which has no other constructor;
//!   `CONCEALED` is [`Refused::Concealed`], which the route renders as an unknown namespace.

use nv_stx_auth::authz_evaluate::{
    self, Answer, EvaluateRequest, SystemAnswer, SystemEvaluateRequest,
};
use nv_stx_auth::cluster_session::VerifiedClusterSession;
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_mgmt_api::dispatch::{DEADLINE_NO_WALL_CLOCK, DispatchRequest};
use nv_stx_mgmt_api::scc::HandlerRole;
use nv_stx_types::action::ActionId;
use nv_stx_types::id::{ClusterId, NamespaceId, RequestId, TenantId};
use nv_stx_types::principal::PrincipalHome;

use super::StorageScc;

/// The route's verified target chain: from the matched path only, never a body or query field.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PathTarget {
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
}

/// Permission for one request: storage's explicit `ALLOW`, its echo checked. No constructor outside this module.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Permit {
    policy_generation: u64,
    principal_state_generation: u64,
}

impl Permit {
    /// The namespace policy generation the decision read.
    pub(crate) const fn policy_generation(&self) -> u64 {
        self.policy_generation
    }

    /// The principal's state generation the ALLOW answered for: the session's, or the re-resolved one's after a
    /// `STALE` (the routed dispatch's field 14).
    pub(crate) const fn principal_state_generation(&self) -> u64 {
        self.principal_state_generation
    }
}

/// Why no [`Permit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// Rendered byte for byte as an unknown namespace.
    Concealed,
    /// A refusal with its code: `AUZ_TOKEN_INVALID` (401) after a second `STALE` or a failed re-resolve's own code,
    /// `AUZ_DEPENDENCY_UNAVAILABLE` / `MD_QUORUM_UNAVAILABLE` (503), `ERR_INTERNAL` (an answer for another request).
    Code(ErrorCode),
}

/// The request ID of evaluate attempt `attempt` (0 or 1) of HTTP request `request`: the first 16 bytes of
/// SHA-256("nv-stx/agent/authz-evaluate/v1" 0x00 ‖ attempt ‖ request ID), never all zero (as `resolve_id`).
pub(crate) fn evaluate_id(request: &RequestId, attempt: u8) -> [u8; 16] {
    let mut input = b"nv-stx/agent/authz-evaluate/v1\x00".to_vec();
    input.push(attempt);
    input.extend_from_slice(request.as_bytes());
    let digest = nv_stx_package::sha256(&input);
    match digest.first_chunk::<16>() {
        Some(id) if *id != [0; 16] => *id,
        _ => *request.as_bytes(),
    }
}

/// One evaluate dispatch for `session` asking `action` on `target`; the checked answer.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` (no answer, a non-200 answer, a body that does not decode); `ERR_INTERNAL` (the echo
/// does not repeat the request).
pub(crate) fn evaluate_once(
    scc: &dyn StorageScc,
    request: &RequestId,
    attempt: u8,
    session: &VerifiedClusterSession,
    action: &ActionId,
    target: PathTarget,
) -> Result<Answer, ErrorCode> {
    let rq = EvaluateRequest {
        request_id: evaluate_id(request, attempt),
        // SEAM-14 INV-AUZ-15: (nv-stx7's ruling, item 2) the principal from the verified session, the target from the
        // matched path; nothing from the HTTP request's body or query
        principal: session.principal_id,
        principal_state_generation: session.principal_state_generation,
        action: action.clone(),
        tenant: target.tenant,
        namespace: target.namespace,
    };
    let dispatch = DispatchRequest {
        request_id: rq.request_id.to_vec(),
        operation: authz_evaluate::OP_EVALUATE.to_owned(),
        body: authz_evaluate::encode_request(&rq),
        deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    };
    let answer = scc
        .dispatch(HandlerRole::Authorization, &dispatch)
        .map_err(|e| {
            tracing::warn!(error = %e, "authz evaluate: storage is unavailable over the SCC");
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        })?;
    if answer.status != 200 {
        tracing::warn!(
            status = answer.status,
            "authz evaluate: storage refused the evaluate"
        );
        return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    }
    let decoded = authz_evaluate::decode_result(&answer.body).map_err(|e| {
        tracing::warn!(error = %e, "authz evaluate: storage's answer is malformed");
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })?;
    // SEAM-14 INV-AUZ-15: (nv-stx7's ruling, item 3) an answer whose echo is not this request is never acted on
    decoded.checked(&rq).map_err(|e| {
        tracing::error!(error = %e, action = %rq.action.as_str(), "authz evaluate: answer for another request; refused");
        err::ERR_INTERNAL
    })
}

/// [`evaluate_once`], and on `STALE` one re-resolve (`reresolve`) and one more ask (module docs). Only an explicit
/// `ALLOW` is a [`Permit`].
///
/// # Errors
/// [`Refused`].
pub(crate) fn authorize(
    scc: &dyn StorageScc,
    request: &RequestId,
    session: &VerifiedClusterSession,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
    action: &ActionId,
    target: PathTarget,
) -> Result<Permit, Refused> {
    let once = |attempt: u8, s: &VerifiedClusterSession| {
        evaluate_once(scc, request, attempt, s, action, target).map_err(Refused::Code)
    };
    let (answer, generation) = match once(0, session)? {
        Answer::Stale => {
            // nv-stx7's ruling: STALE is not a 503; one re-resolve, one more ask, never a loop
            let again = reresolve().map_err(Refused::Code)?;
            match once(1, &again)? {
                Answer::Stale => {
                    tracing::info!("authz evaluate: the principal moved twice; 401");
                    return Err(Refused::Code(auz::AUZ_TOKEN_INVALID));
                }
                a => (a, again.principal_state_generation.get()),
            }
        }
        a => (a, session.principal_state_generation.get()),
    };
    match answer {
        // SEAM-14 INV-AUZ-22: only an explicit allow grants (the SEAM-17 co-owner's item 3)
        Answer::Allow { policy_generation } => Ok(Permit {
            policy_generation,
            principal_state_generation: generation,
        }),
        Answer::Concealed => Err(Refused::Concealed),
        Answer::Unavailable(u) => Err(Refused::Code(if u == authz_evaluate::Unavailable::Quorum {
            md::MD_QUORUM_UNAVAILABLE
        } else {
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        })),
        Answer::Stale => Err(Refused::Code(auz::AUZ_TOKEN_INVALID)),
    }
}

/// (S5.8 slice 1 part H) Permission over the cluster's `[System]` target: storage's explicit System `ALLOW`, its echo
/// checked. No constructor outside this module.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct SystemPermit {
    snapshot_ts: u64,
    principal_state_generation: u64,
    binding: Option<[u8; 16]>,
}

impl SystemPermit {
    /// The snapshot TSO the System decision was taken on.
    pub(crate) const fn snapshot_ts(&self) -> u64 {
        self.snapshot_ts
    }

    /// (S4.19 T1 slice 5) The RoleBindingId that granted it (echo field 10); `None` for the system root's implicit
    /// grant.
    pub(crate) const fn binding(&self) -> Option<[u8; 16]> {
        self.binding
    }

    /// The principal's state generation the ALLOW answered for: the session's, or the re-resolved one's after a
    /// `STALE` (the routed dispatch's field 14).
    pub(crate) const fn principal_state_generation(&self) -> u64 {
        self.principal_state_generation
    }
}

/// (S5.8 slice 1 part H) Why no [`SystemPermit`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SystemRefused {
    /// Storage answered `CONCEALED`, every System "no"; the route renders it exactly as its `AUZ_DENIED` 403.
    Concealed,
    /// A second `STALE`: the principal moved twice. The route renders it: 401 `AUZ_TOKEN_INVALID` on the System rows;
    /// (S4.2-B, nv-stx7's SEAM-14 ruling F) 409 `AUZ_POLICY_CHANGED` on the tenant limits change.
    Stale,
    /// A refusal with its code: a failed re-resolve's own code, `AUZ_DENIED` (a re-resolved session that is no longer
    /// a system principal), `AUZ_DEPENDENCY_UNAVAILABLE` / `MD_QUORUM_UNAVAILABLE` (503), `ERR_INTERNAL` (an answer for
    /// another request).
    Code(ErrorCode),
}

/// (S5.8 slice 1 part H; nv-stx7's SEAM-14 part I ruling, nv-stx3's SEAM-17 ruling) One System evaluate dispatch for
/// `session` asking `action` on `[System(cluster)]`; the checked answer. The dispatch carries no `path_params` and no
/// `query` (storage refuses an evaluate with either); the body is the System request only.
///
/// # Errors
/// As [`evaluate_once`].
pub(crate) fn evaluate_system_once(
    scc: &dyn StorageScc,
    request: &RequestId,
    attempt: u8,
    session: &VerifiedClusterSession,
    action: &ActionId,
    cluster: ClusterId,
) -> Result<SystemAnswer, ErrorCode> {
    let rq = SystemEvaluateRequest {
        request_id: evaluate_id(request, attempt),
        // SEAM-14 INV-AUZ-15: the principal from the verified session, the target the accepting listener's cluster
        principal: session.principal_id,
        principal_state_generation: session.principal_state_generation,
        action: action.clone(),
        cluster,
    };
    let dispatch = DispatchRequest {
        request_id: rq.request_id.to_vec(),
        operation: authz_evaluate::OP_EVALUATE.to_owned(),
        body: authz_evaluate::encode_system_request(&rq),
        deadline_unix_ms: DEADLINE_NO_WALL_CLOCK,
        ..DispatchRequest::default()
    };
    let answer = scc
        .dispatch(HandlerRole::Authorization, &dispatch)
        .map_err(|e| {
            tracing::warn!(error = %e, "authz evaluate (system): storage is unavailable over the SCC");
            auz::AUZ_DEPENDENCY_UNAVAILABLE
        })?;
    if answer.status != 200 {
        tracing::warn!(
            status = answer.status,
            "authz evaluate (system): storage refused the evaluate"
        );
        return Err(auz::AUZ_DEPENDENCY_UNAVAILABLE);
    }
    let decoded = authz_evaluate::decode_system_result(&answer.body).map_err(|e| {
        tracing::warn!(error = %e, "authz evaluate (system): storage's answer is malformed");
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    })?;
    // SEAM-14 INV-AUZ-15: an answer whose echo is not this request is never acted on
    decoded.checked(&rq).map_err(|e| {
        tracing::error!(error = %e, action = %rq.action.as_str(), "authz evaluate (system): answer for another request; refused");
        err::ERR_INTERNAL
    })
}

/// (S5.8 slice 1 part H) [`evaluate_system_once`], and on `STALE` one re-resolve (`reresolve`) and one more ask, as
/// [`authorize`]. Only an explicit System `ALLOW` is a [`SystemPermit`].
///
/// # Errors
/// [`SystemRefused`].
pub(crate) fn authorize_system(
    scc: &dyn StorageScc,
    request: &RequestId,
    session: &VerifiedClusterSession,
    reresolve: impl FnOnce() -> Result<VerifiedClusterSession, ErrorCode>,
    action: &ActionId,
    cluster: ClusterId,
) -> Result<SystemPermit, SystemRefused> {
    let once = |attempt: u8, s: &VerifiedClusterSession| {
        evaluate_system_once(scc, request, attempt, s, action, cluster).map_err(SystemRefused::Code)
    };
    let (answer, generation) = match once(0, session)? {
        SystemAnswer::Stale => {
            // nv-stx7's ruling: STALE is not a 503; one re-resolve, one more ask, never a loop
            let again = reresolve().map_err(SystemRefused::Code)?;
            // the re-resolved session is the same caller's: a system principal of the same cluster, or nothing
            if again.principal_id != session.principal_id
                || again.audience != session.audience
                || again.principal_home != PrincipalHome::System
            {
                tracing::info!(
                    "authz evaluate (system): the re-resolved session is not the same system caller"
                );
                return Err(SystemRefused::Code(auz::AUZ_DENIED));
            }
            match once(1, &again)? {
                SystemAnswer::Stale => {
                    tracing::info!("authz evaluate (system): the principal moved twice; 401");
                    return Err(SystemRefused::Stale);
                }
                a => (a, again.principal_state_generation.get()),
            }
        }
        a => (a, session.principal_state_generation.get()),
    };
    match answer {
        // SEAM-14 INV-AUZ-22: only an explicit allow grants
        SystemAnswer::Allow {
            snapshot_ts,
            binding,
            ..
        } => Ok(SystemPermit {
            snapshot_ts,
            principal_state_generation: generation,
            binding,
        }),
        SystemAnswer::Concealed => Err(SystemRefused::Concealed),
        SystemAnswer::Unavailable(u) => Err(SystemRefused::Code(
            if u == authz_evaluate::Unavailable::Quorum {
                md::MD_QUORUM_UNAVAILABLE
            } else {
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            },
        )),
        SystemAnswer::Stale => Err(SystemRefused::Stale),
    }
}

#[cfg(test)]
#[path = "evaluate_tests.rs"]
mod tests;
