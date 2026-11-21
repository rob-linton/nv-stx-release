//! S4.21: storage's Authorization-role answer to the host-internal dispatch operation `internal.auz.evaluate` (SEAM-17
//! §3.2.1; nv-stx7's SEAM-14 owner ruling of 15 November 2026 for the wire, nv-stx5's SEAM-03 ruling of 14 November
//! 2026 for the read, nv-stx's SEAM-17 co-owner ruling of 14 November 2026 for the origin), over the supervisor channel
//! `scc_metadata` serves.
//!
//! - **Who.** Only the agent's own dispatches (origin `Host`); every provider origin is refused by the allowlist before
//!   any handler ([`super::allowed`]), so no grant is minted and nothing is read. The origin attests who caused the
//!   dispatch and grants nothing.
//! - **Request.** `DispatchRequest.body` is one `AuthzEvaluateRequest` (`nv_stx_auth::authz_evaluate`, at most 4 KiB);
//!   anything that does not decode whole, or whose `request_id` is not the dispatch's own, is `ERR_MALFORMED_MESSAGE`,
//!   and so is an evaluate dispatch that itself carries `path_params` or `query` (fields 6 and 7 are never evaluate
//!   inputs). That refusal is the evaluate's own: the product dispatches it authorizes keep their fields 6 and 7.
//! - **Order** (each step reads nothing after a refusal): the namespace is known to the verified catalog under exactly
//!   `[tenant, namespace]` (as #2308's grant checks it), or (S3.6 slice 1b) the store's NamespaceOwnership row names
//!   that tenant ([`namespace_owned_by_row`]; else `CONCEALED`, no authorization row read); the deadline, judged on
//!   storage's qualified time when there is one and capped at [`MAX_EVALUATE`] either way; this instance's admission and
//!   the kernel's [`mint_namespace_authz_read_grant`](nv_stx_kernel::authority::mint_namespace_authz_read_grant) (a
//!   refusal is `UNAVAILABLE`); CP-019's one-snapshot read
//!   ([`read_namespace_authz`](nv_stx_cp_019_tikv_metadata::namespace_authz::read_namespace_authz); a failure is
//!   `UNAVAILABLE`, quorum loss keeping `MD_QUORUM_UNAVAILABLE`); then the decision.
//! - **Decision.** On what storage read, never on what the agent asserts: no NsPolicy stripe 0 (no such namespace under
//!   the tenant) or no subject row under the tenant or the system home is `CONCEALED`; a subject not `Active` at the
//!   request's `state_generation` is `STALE`; otherwise SEAM-14's
//!   [`evaluate_permits`](nv_stx_auth::rbac::evaluate_permits) (`effective_permission` at assurance 1; a step-up is
//!   never an allow) over the subject's own `Active` bindings on `[tenant, namespace]`, using the registered role table
//!   as it is. A time-limited binding counts only on
//!   storage's qualified time, and only when it grants at both ends of the reading; with no qualified time and no
//!   timeless grant, a time-limited binding makes the answer `UNAVAILABLE`. `Allow` is `ALLOW` at the stripe's
//!   generation; anything else is `CONCEALED`, its reason in the trace only.
//! - **Logs.** One line per decision naming its outcome, reason code and the asked `[tenant, namespace]` IDs: `warn`
//!   for every refusal (S1.18 rerun 7 triage: a bed unit takes no `RUST_LOG`, so a debug line never showed), `info`
//!   for an allow (one per served racks snapshot or namespace metrics read); never a key, a principal ID or a row.
//!   Only the agent's racks, namespace metrics and key routes ask an evaluate, so the line is off the S3 data path.
//! - **KMS assertion** (S4.14 keys-list e2e). A request carrying `kms_op` (field 5, the cluster key routes only) gets,
//!   after an `ALLOW` and only then, the SEAM-14 `KmsAdminAssertion` storage mints for it ([`kms_assertion`]) in result
//!   field 4. A mint that fails (no qualified time outside development mode, no KMS authority learned, no signing leaf,
//!   a leaf expiring first) turns the `ALLOW` into `UNAVAILABLE` (`AUZ_DEPENDENCY_UNAVAILABLE`): never an `ALLOW`
//!   without the assertion, and never an assertion without an `ALLOW`.
//! - **(S5.8 slice 1) Fields 6 and 7, and the System target.** A dispatch carrying `path_params` or `query` is
//!   `ERR_MALFORMED_MESSAGE` (nv-stx3's SEAM-17 ruling of 16 November 2026: the evaluate's target is in its body).
//!   A body whose target is `[System(cluster)]` is decided by [`super::evaluate_system`]; the namespace path above is
//!   unchanged, and a target naming both kinds, or neither, is `ERR_MALFORMED_MESSAGE`.

use std::collections::BTreeSet;
use std::time::Duration;

use nv_stx_auth::authz_evaluate::{self, Answer, AnyRequest, EvaluateRequest, Unavailable};
use nv_stx_auth::cluster_session::wire;
use nv_stx_auth::rbac::{AuthzTarget, Condition, HeldBinding, ResourceScope, evaluate_permits};
use nv_stx_cp_019_tikv_metadata::namespace_authz::{NamespaceAuthzFacts, read_namespace_authz};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScopeKind, NamespaceRoleBinding, binding_condition::Condition as C,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{RoleBindingId, RoleId};

use super::{SessionResolveDeps, allowed};

// S4.14: the KmsAdminAssertion minted after an ALLOW that asked for one
use super::kms_assertion;

/// The longest one evaluate's grant lives, whatever deadline the dispatch carries (the resolve's cap, `MAX_RESOLVE`).
const MAX_EVALUATE: Duration = nv_stx_kernel::authority::CLUSTER_SESSION_GRANT_MAX;

/// Why a decision is not `ALLOW`: the trace's `reason` field only, never on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    UnknownNamespace,
    PrincipalOutsideChain,
    NoGrant,
}

impl Reason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::UnknownNamespace => "unknown_namespace",
            Self::PrincipalOutsideChain => "principal_outside_chain",
            Self::NoGrant => "no_grant",
        }
    }
}

/// The answer to an admitted `internal.auz.evaluate` from `origin` (module docs).
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
) -> DispatchResponse {
    match result_body(deps, origin, request) {
        Ok(body) => DispatchResponse {
            status: 200,
            body,
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => {
            tracing::warn!(code = %code, "SCC evaluate refused");
            dispatch::problem_response(code, id).unwrap_or(DispatchResponse {
                status: 500,
                body: Vec::new(),
                etag_revision: None,
                audit_ref: Vec::new(),
            })
        }
    }
}

fn result_body<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    request: &DispatchRequest,
) -> Result<Vec<u8>, ErrorCode> {
    // SEAM-14 INV-AUZ-34: the agent's own dispatch alone (the SEAM-17 co-owner's ruling); repeated at the handler so no
    // other route reaches the grant
    if !allowed(origin, &request.operation) {
        return Err(auz::AUZ_DENIED);
    }
    // (S5.8 slice 1; nv-stx3's SEAM-17 ruling of 16 November 2026) the evaluate's target is its body's, never a path
    // or query parameter of the dispatch
    if !request.path_params.is_empty() || !request.query.is_empty() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let rq = match authz_evaluate::decode_any_request(&request.body)
        .map_err(|_| err::ERR_MALFORMED_MESSAGE)?
    {
        AnyRequest::Namespace(rq) => rq,
        // SEAM-14 INV-AUZ-15: (S5.8 slice 1, part I) the [System] target, decided beside the namespace path
        AnyRequest::System(rq) => {
            if rq.request_id.as_slice() != request.request_id.as_slice() {
                return Err(err::ERR_MALFORMED_MESSAGE);
            }
            let decided =
                super::evaluate_system::decide(deps, origin, &rq, request.deadline_unix_ms);
            return Ok(authz_evaluate::encode_system_result(&rq, decided));
        }
    };
    // the body's request is the dispatch's own: the echo the agent checks names this dispatch
    if rq.request_id.as_slice() != request.request_id.as_slice() {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let (mut decided, roles) = decide(deps, &rq, request.deadline_unix_ms);
    // S4.14: after ALLOW and only with kms_op, the assertion; no mint is UNAVAILABLE, never an ALLOW without it
    let assertion = match (decided, rq.kms_op) {
        (Answer::Allow { .. }, Some(kms)) => {
            match kms_assertion::mint(
                deps.kms_minter(),
                &rq,
                &kms,
                roles,
                deps.cluster(),
                deps.time().as_ref(),
                deps.development(),
            ) {
                Ok(a) => {
                    tracing::info!(
                        outcome = "allow",
                        f.kms_op = kms.op,
                        f.assertion_len = a.len(),
                        f.namespace_id = %rq.namespace.to_text(),
                        "SCC evaluate: KMS admin assertion minted"
                    );
                    Some(a)
                }
                Err(why) => {
                    tracing::warn!(
                        outcome = "unavailable",
                        reason = why.as_str(),
                        f.kms_op = kms.op,
                        f.namespace_id = %rq.namespace.to_text(),
                        "SCC evaluate: allowed, but no KMS admin assertion was minted; answering unavailable"
                    );
                    decided = Answer::Unavailable(Unavailable::Dependency);
                    None
                }
            }
        }
        _ => None,
    };
    Ok(authz_evaluate::encode_result_minted(
        &rq,
        decided,
        assertion.as_deref(),
    ))
}

/// The deadline of one evaluate: judged on storage's qualified reading when there is one (`ERR_DEADLINE_EXCEEDED` once
/// passed), and never more than [`MAX_EVALUATE`] away.
pub(super) fn deadline_of(
    deadline_unix_ms: u64,
    now: Option<&wire::ServedTime>,
) -> Result<nv_stx_errors::Deadline, ErrorCode> {
    let left = match now {
        Some(t) => {
            let left = deadline_unix_ms.saturating_sub(t.upper_ms);
            if left == 0 {
                return Err(err::ERR_DEADLINE_EXCEEDED);
            }
            Duration::from_millis(left).min(MAX_EVALUATE)
        }
        None => MAX_EVALUATE,
    };
    Ok(nv_stx_errors::Deadline::after(
        std::time::Instant::now(),
        left,
    ))
}

fn unavailable(e: ErrorCode) -> Answer {
    // quorum loss keeps its own code (SEAM-14 §6); everything else is the dependency's
    if e == md::MD_QUORUM_UNAVAILABLE {
        Answer::Unavailable(Unavailable::Quorum)
    } else {
        Answer::Unavailable(Unavailable::Dependency)
    }
}

/// The decision (module docs, "Order" and "Decision"). Never `Allow` but from `effective_permission`'s `Allow`. With
/// the answer, (S4.14) the names of the roles that grant the action on their own (empty unless `Allow`).
fn decide<D: SessionResolveDeps>(
    deps: &D,
    rq: &EvaluateRequest,
    deadline_unix_ms: u64,
) -> (Answer, BTreeSet<String>) {
    let none = |a: Answer| (a, BTreeSet::new());
    let scope = NamespaceScope {
        tenant: rq.tenant,
        namespace: rq.namespace,
    };
    let concealed = |reason: Reason| {
        tracing::warn!(
            outcome = "concealed",
            reason = reason.as_str(),
            f.tenant_id = %rq.tenant.to_text(),
            f.namespace_id = %rq.namespace.to_text(),
            "SCC evaluate"
        );
        Answer::Concealed
    };
    // SEAM-14 INV-AUZ-15: the namespace must be the tenant's in the verified catalog, matched on the whole pair, or (S3.6
    // slice 1b) on the store's NamespaceOwnership row naming that tenant; an unknown namespace and another tenant's are
    // one answer, before any authorization row is read
    if !deps.namespace_known(&scope) && !deps.namespace_owned(&scope, rq.principal) {
        return none(concealed(Reason::UnknownNamespace));
    }
    // only a reading of quality Qualified decides a time-limited binding (XO ruling TT-A1)
    let now = deps.time().filter(|t| t.quality == wire::QUALITY_QUALIFIED);
    let deadline = match deadline_of(deadline_unix_ms, now.as_ref()) {
        Ok(d) => d,
        Err(e) => return none(unavailable(e)),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(e) => return none(unavailable(e)),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's item 1) one kernel-minted grant per dispatch, its life the dispatch's, never cached
    let grant = match nv_stx_kernel::authority::mint_namespace_authz_read_grant(
        &live,
        deps.local(),
        scope,
        rq.principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC evaluate: grant refused");
            return none(Answer::Unavailable(Unavailable::Dependency));
        }
    };
    let md_scope = MetadataScope::for_namespace_authz_read(grant);
    let facts = match deps.block_on(read_namespace_authz(deps.authority(), &md_scope)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC evaluate: the store was not read");
            return none(unavailable(e.code()));
        }
    };
    decide_on(rq, &facts, now.as_ref())
}

/// (S3.6 slice 1b, nv-stx5's condition) The namespace-authority lookup's second source, after the verified catalog's
/// stand-in: a kernel-minted `NamespaceAuthzReadGrant` for `subject` over `scope` (its life one evaluate's at most),
/// then CP-019's read of `scope`'s own NamespaceOwnership row. `true` only when that row is `Active` and names
/// `scope`'s tenant; an absent row, one naming another tenant, a refused grant or a store failure is `false` (the
/// caller conceals), never an allow.
pub(crate) fn namespace_owned_by_row<D: SessionResolveDeps>(
    deps: &D,
    scope: &NamespaceScope,
    subject: nv_stx_types::id::PrincipalId,
) -> bool {
    let Ok(live) = deps.live() else {
        return false;
    };
    let deadline = nv_stx_errors::Deadline::after(std::time::Instant::now(), MAX_EVALUATE);
    let Ok(grant) = nv_stx_kernel::authority::mint_namespace_authz_read_grant(
        &live,
        deps.local(),
        *scope,
        subject,
        deadline,
    ) else {
        tracing::warn!("SCC evaluate: no grant for the namespace ownership read; concealed");
        return false;
    };
    let md_scope = MetadataScope::for_namespace_authz_read(grant);
    // SEAM-03 INV-MD-61 OD-MD-36: after the stand-in, the NamespaceOwnership row; its stored tenant must be the scope's
    match deps.block_on(
        nv_stx_cp_019_tikv_metadata::namespace_admin::namespace_owner(deps.authority(), &md_scope),
    ) {
        Ok(owner) => owner == Some(scope.tenant),
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC evaluate: the namespace ownership row was not read; concealed");
            false
        }
    }
}

/// The decision on what was read (module docs, "Decision"); pure. (S4.14) With an `Allow`, the names of the built-in
/// roles of the bindings that each grant the action on their own at the same instants (the assertion's `roles`).
fn decide_on(
    rq: &EvaluateRequest,
    facts: &NamespaceAuthzFacts,
    now: Option<&wire::ServedTime>,
) -> (Answer, BTreeSet<String>) {
    let none = |a: Answer| (a, BTreeSet::new());
    let concealed = |reason: Reason| {
        tracing::warn!(
            outcome = "concealed",
            reason = reason.as_str(),
            f.tenant_id = %rq.tenant.to_text(),
            f.namespace_id = %rq.namespace.to_text(),
            "SCC evaluate"
        );
        Answer::Concealed
    };
    let Some(policy_generation) = facts.policy_generation.filter(|g| *g != 0) else {
        return none(concealed(Reason::UnknownNamespace));
    };
    // SEAM-14 INV-AUZ-16: a principal under neither the target tenant's home nor the system's is outside the chain
    let Some((p, home)) = &facts.principal else {
        return none(concealed(Reason::PrincipalOutsideChain));
    };
    if p.principal_id.as_slice() != rq.principal.as_bytes().as_slice() {
        return none(concealed(Reason::PrincipalOutsideChain));
    }
    // storage re-reads the subject's 0x04 itself (SEAM-14 §3.7 L704; the SEAM-17 co-owner's ruling, item 2): a moved
    // generation or a principal no longer Active is STALE, never a decision on the session's old standing
    if p.state != PRINCIPAL_ACTIVE || p.state_generation != rq.principal_state_generation.get() {
        tracing::warn!(
            outcome = "stale",
            f.namespace_id = %rq.namespace.to_text(),
            "SCC evaluate"
        );
        return none(Answer::Stale);
    }
    let target = AuthzTarget {
        action: rq.action.clone(),
        tenant: rq.tenant,
        namespace: rq.namespace,
        reason_given: false,
    };
    let held: Vec<HeldBinding> = facts
        .bindings
        .iter()
        .filter_map(|b| held_binding(b, rq))
        .collect();
    let (timeless, timed): (Vec<HeldBinding>, Vec<HeldBinding>) =
        held.into_iter().partition(|h| !time_limited(h));
    // the evaluate request carries no assurance: rbac decides at EVALUATE_ASSURANCE (1), so an action above it is never
    // allowed here, and only its Allow counts (nv-stx7's condition 3)
    let allows = |bindings: &[HeldBinding], at_ns: u64| {
        evaluate_permits(rq.principal, *home, &target, bindings, at_ns)
    };
    // SEAM-14 OD-AUZ-05: a timeless grant needs no clock
    // (S4.14) a binding counts toward the assertion's roles when it grants on its own at the instants the decision used
    let grants_alone = |h: &HeldBinding| {
        let one = std::slice::from_ref(h);
        if !time_limited(h) {
            return allows(one, 0);
        }
        now.is_some_and(|t| {
            allows(one, t.lower_ms.saturating_mul(1_000_000))
                && allows(one, t.upper_ms.saturating_mul(1_000_000))
        })
    };
    let granted = if allows(&timeless, 0) {
        true
    } else if timed.is_empty() {
        false
    } else if let Some(t) = now {
        // a time-limited grant counts only at both ends of the qualified reading
        let all: Vec<HeldBinding> = timeless.iter().chain(&timed).cloned().collect();
        allows(&all, t.lower_ms.saturating_mul(1_000_000))
            && allows(&all, t.upper_ms.saturating_mul(1_000_000))
    } else {
        tracing::warn!(
            outcome = "unavailable",
            reason = "time_untrusted",
            f.namespace_id = %rq.namespace.to_text(),
            "SCC evaluate"
        );
        return none(Answer::Unavailable(Unavailable::Dependency));
    };
    if granted {
        tracing::info!(
            outcome = "allow",
            f.policy_generation = policy_generation,
            f.namespace_id = %rq.namespace.to_text(),
            "SCC evaluate"
        );
        let roles = timeless
            .iter()
            .chain(&timed)
            .filter(|h| grants_alone(h))
            .filter_map(|h| nv_stx_auth::catalogue::builtin_role(&h.role))
            .map(|r| r.name.to_owned())
            .collect();
        (Answer::Allow { policy_generation }, roles)
    } else {
        none(concealed(Reason::NoGrant))
    }
}

/// Whether `h` depends on the time.
pub(super) fn time_limited(h: &HeldBinding) -> bool {
    h.not_after_ns.is_some()
        || h.conditions
            .iter()
            .any(|c| matches!(c, Condition::NotBefore(_) | Condition::NotAfter(_)))
}

/// `b` as the evaluator reads it: a namespace-scope binding of the request's `[tenant, namespace]`, its ID, role and
/// conditions parsed whole; anything else (another scope, a field that does not parse) is `None` and grants nothing.
fn held_binding(b: &NamespaceRoleBinding, rq: &EvaluateRequest) -> Option<HeldBinding> {
    let s = b.scope()?;
    let in_ns = BindingScopeKind::try_from(s.kind).ok()? == BindingScopeKind::Namespace
        && s.tenant_id.as_slice() == rq.tenant.as_bytes().as_slice()
        && s.namespace_id.as_slice() == rq.namespace.as_bytes().as_slice();
    if !in_ns {
        return None;
    }
    let conditions = b
        .conditions()
        .iter()
        .map(|c| match c.condition? {
            C::MinAssurance(v) => Some(Condition::MinAssurance(u8::try_from(v).ok()?)),
            C::RequireReason(_) => Some(Condition::RequireReason),
            C::NotBeforeMs(ms) => Some(Condition::NotBefore(ms)),
            C::NotAfterMs(ms) => Some(Condition::NotAfter(ms)),
        })
        .collect::<Option<Vec<_>>>()?;
    Some(HeldBinding {
        binding: RoleBindingId::from_bytes(b.binding_id().try_into().ok()?).ok()?,
        principal: rq.principal,
        role: RoleId::from_bytes(b.role_id().try_into().ok()?).ok()?,
        scope: ResourceScope::Namespace(rq.tenant, rq.namespace),
        conditions,
        active: true,
        not_after_ns: b.not_after_ns,
    })
}
