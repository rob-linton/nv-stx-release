//! S5.8 slice 1, SEAM-14 part I: storage's answer to `internal.auz.evaluate` over the cluster's `[System]` target
//! (nv-stx7's SEAM-14 owner ruling of 15 November 2026; nv-stx5's SEAM-03 ruling on `RoleBindingRead` (25) of the same
//! day), beside the namespace path of [`super::evaluate`], which it leaves unchanged.
//!
//! - **Who.** As the namespace path: only the agent's own dispatch reaches here (the allowlist), and the kernel's
//!   [`mint_system_authz_read_grant`](nv_stx_kernel::authority::mint_system_authz_read_grant) refuses any other origin
//!   again.
//! - **Order** (each step reads nothing after a refusal): the verified catalog's cluster (none: `UNAVAILABLE`; another
//!   than the target's: `CONCEALED`, nothing read); the deadline, as the namespace path judges it; this instance's
//!   admission and the kernel's grant (a refusal is `UNAVAILABLE`); CP-019's one-snapshot
//!   [`read_system_authz`](nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz) (the subject's system-home
//!   `0x04` and the System `0x06` rows; a failure is `UNAVAILABLE`, quorum loss keeping `MD_QUORUM_UNAVAILABLE`); then
//!   the decision.
//! - **Decision.** On what storage read: no system-home `0x04` for the subject (a tenant-home principal, the tenant root
//!   included, has none) is `CONCEALED`; a subject not `Active` at the request's `state_generation` is `STALE` (as the
//!   namespace path); otherwise SEAM-14's [`system_permission`] (assurance 1, no reason; `rbac::effective_permission`
//!   and `evaluate_permits` unchanged) over the subject's own `Active` System-scope bindings, the Active filtering done
//!   here, not in the store (nv-stx5's item (e)); a Revoked row, another principal's, a group's (membership is not
//!   read) and a non-System row grant nothing. The system-home root ([`SessionResolveDeps::system_root`]) holds only
//!   its closed implicit set, the single-use first grant `mgmt:system.role_bindings.create`
//!   (`rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`, `Grounds::ImplicitSystemRoot`; S4.2-D, nv-stx7's SEAM-14 ruling of 18
//!   November 2026, superseding OD-AUZ-30 part I's implicit `system.infrastructure-admin`): every other System action,
//!   the ingress-group reads included, needs an explicit binding. That one action is decided only inside the grant's
//!   write ([`decide_timed`] with the root named), whose own transaction opens it while the first-grant marker is
//!   absent; `internal.auz.evaluate` names no root, so the root's evaluate stands on its bindings alone. Time-limited bindings count as on the
//!   namespace path: only on qualified time, at both ends of the reading.
//! - **Generation token (STALE, nv-stx5).** No System policy stripe exists, so an `ALLOW` carries the read's snapshot TSO
//!   and CP-019's facts digest (the `(binding_id, record_revision)` of every System `0x06` row read and the subject's
//!   `0x04` revision) in place of the namespace path's policy generation: the decision is valid for that snapshot, and
//!   a cache holding it treats it as STALE past the evaluate cache bound or when a newer digest is presented. Any binding
//!   or subject change moves the digest; the TSO orders two digests of the same rows.
//! - **Logs.** One `debug` line per decision naming its outcome and reason code; never a key or a row.

use nv_stx_auth::authz_evaluate::{SystemAnswer, SystemEvaluateRequest, Unavailable};
use nv_stx_auth::cluster_session::wire;
use nv_stx_auth::rbac::{
    Condition, Grounds, HeldBinding, Permission, ResourceScope, system_permission,
};
use nv_stx_cp_019_tikv_metadata::system_authz::{SystemAuthzFacts, read_system_authz};
use nv_stx_errors::{ErrorCode, md};
use nv_stx_kernel::authority::DispatchOriginRef;
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, BindingScopeKind, RoleBinding, RoleBindingState,
    binding_condition::Condition as C, binding_subject::Subject,
};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::{PrincipalId, RoleBindingId, RoleId};
use nv_stx_types::principal::PrincipalHome;

use super::SessionResolveDeps;
use super::evaluate::{deadline_of, time_limited};

/// Why a decision is not `ALLOW`: the trace's `reason` field only, never on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Reason {
    OtherCluster,
    PrincipalOutsideSystem,
    NoGrant,
}

impl Reason {
    const fn as_str(self) -> &'static str {
        match self {
            Self::OtherCluster => "other_cluster",
            Self::PrincipalOutsideSystem => "principal_outside_system",
            Self::NoGrant => "no_grant",
        }
    }
}

fn concealed(reason: Reason) -> SystemAnswer {
    tracing::debug!(
        outcome = "concealed",
        reason = reason.as_str(),
        "SCC evaluate (system)"
    );
    SystemAnswer::Concealed
}

fn unavailable(e: ErrorCode) -> SystemAnswer {
    // quorum loss keeps its own code (SEAM-14 §6); everything else is the dependency's
    if e == md::MD_QUORUM_UNAVAILABLE {
        SystemAnswer::Unavailable(Unavailable::Quorum)
    } else {
        SystemAnswer::Unavailable(Unavailable::Dependency)
    }
}

/// The dispatch origin storage's supervisor endpoint checked, as the kernel's mint reads it.
fn origin_ref(origin: &Origin) -> DispatchOriginRef<'_> {
    match origin {
        Origin::Host => DispatchOriginRef::Host,
        Origin::Provider { code, provider, .. } => DispatchOriginRef::Provider {
            code: *code,
            provider,
        },
    }
}

/// The decision for the System request `rq` (module docs, "Order" and "Decision"). Never `Allow` but from
/// [`system_permission`]'s `Allow`.
pub(crate) fn decide<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    rq: &SystemEvaluateRequest,
    deadline_unix_ms: u64,
) -> SystemAnswer {
    // SEAM-14 INV-AUZ-15: the target is this storage's own verified cluster; another cluster's system scope is never
    // read, and no verified cluster is a dependency failure, never a guess
    let Some(cluster) = deps.cluster() else {
        return SystemAnswer::Unavailable(Unavailable::Dependency);
    };
    if cluster != rq.cluster {
        return concealed(Reason::OtherCluster);
    }
    // only a reading of quality Qualified decides a time-limited binding (XO ruling TT-A1)
    let now = deps.time().filter(|t| t.quality == wire::QUALITY_QUALIFIED);
    let deadline = match deadline_of(deadline_unix_ms, now.as_ref()) {
        Ok(d) => d,
        Err(e) => return unavailable(e),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(e) => return unavailable(e),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's RoleBindingRead item (a)) one kernel-minted grant per dispatch, bound to the
    // subject, its life the dispatch's, never cached
    let grant = match nv_stx_kernel::authority::mint_system_authz_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        rq.principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC evaluate (system): grant refused");
            return SystemAnswer::Unavailable(Unavailable::Dependency);
        }
    };
    let scope = MetadataScope::for_role_binding_read(grant);
    let facts = match deps.block_on(read_system_authz(deps.authority(), &scope, rq.principal)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC evaluate (system): the store was not read");
            return unavailable(e.code());
        }
    };
    // SEAM-14 INV-AUZ-17: (S4.2-D; the XO's least-privilege ruling, nv-stx7's of 18 November 2026) the evaluate never
    // applies the system root's implicit set: its one member, the single-use first grant, is decided only inside the
    // grant's own write, which reads the first-grant marker; this read cannot, so the root here holds only what its
    // explicit bindings give it
    decide_on(rq, &facts, now.as_ref(), None)
}

/// The decision on what was read (module docs, "Decision"); pure. A time-limited binding that only qualified time could
/// decide answers `UNAVAILABLE` here, as `internal.auz.evaluate` always has ([`decide_timed`] keeps the cause).
pub(crate) fn decide_on(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&wire::ServedTime>,
    system_root: Option<PrincipalId>,
) -> SystemAnswer {
    decide_timed(rq, facts, now, system_root)
        .unwrap_or(SystemAnswer::Unavailable(Unavailable::Dependency))
}

/// No qualified time, and only a time-limited binding could grant: the decision cannot be taken (never a deny, and
/// never on the local clock).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TimeUntrusted;

/// [`decide_on`], keeping an untrusted time as its own cause. (S4.2-B) The tenant limits write's decision: CP-019 hands
/// it the System facts it read and locked inside the write's own transaction (`scc_metadata::limits`), and the write
/// answers [`TimeUntrusted`] `AUZ_TIME_UNTRUSTED` (nv-stx7's ruling E).
///
/// # Errors
/// [`TimeUntrusted`].
pub(crate) fn decide_timed(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&wire::ServedTime>,
    system_root: Option<PrincipalId>,
) -> Result<SystemAnswer, TimeUntrusted> {
    // SEAM-14 INV-AUZ-17: only a system-home principal has a 0x04 at the system home; a tenant-home one (its tenant's
    // root included) is outside the System target
    let Some(p) = &facts.principal else {
        return Ok(concealed(Reason::PrincipalOutsideSystem));
    };
    if p.record.principal_id.as_slice() != rq.principal.as_bytes().as_slice()
        || !p.record.home_tenant_id.is_empty()
    {
        return Ok(concealed(Reason::PrincipalOutsideSystem));
    }
    // storage re-reads the subject's 0x04 itself (as the namespace path): a moved generation or a principal no longer
    // Active is STALE, never a decision on the session's old standing
    if p.record.state != PRINCIPAL_ACTIVE
        || p.record.state_generation != rq.principal_state_generation.get()
    {
        tracing::debug!(outcome = "stale", "SCC evaluate (system)");
        return Ok(SystemAnswer::Stale);
    }
    // a snapshot TSO of 0 cannot stand for the decision's generation token: never an allow on it
    if facts.snapshot_ts == 0 {
        return Ok(SystemAnswer::Unavailable(Unavailable::Dependency));
    }
    let held: Vec<HeldBinding> = facts
        .bindings
        .iter()
        .filter_map(|v| held_binding(&v.record, rq))
        .collect();
    let (timeless, timed): (Vec<HeldBinding>, Vec<HeldBinding>) =
        held.into_iter().partition(|h| !time_limited(h));
    // SEAM-14 INV-AUZ-17: the root as an authority record names it, never by name or login; (S4.2-D) it holds only the
    // closed implicit set `system_permission` applies
    let root = system_root == Some(rq.principal);
    // (S4.19 T1 slice 5) the grounds of an allow: the granting binding is echoed (field 10) for the system read's audit
    let allows = |bindings: &[HeldBinding], at_ns: u64| match system_permission(
        rq.principal,
        PrincipalHome::System,
        root,
        &rq.action,
        bindings,
        at_ns,
    ) {
        Permission::Allow(g) => Some(g),
        _ => None,
    };
    // SEAM-14 OD-AUZ-05: a timeless grant (or the root's implicit one) needs no clock
    let granted = if let Some(g) = allows(&timeless, 0) {
        Some(g)
    } else if timed.is_empty() {
        None
    } else if let Some(t) = now {
        // a time-limited grant counts only at both ends of the qualified reading (the lower end's grounds are named)
        let all: Vec<HeldBinding> = timeless.iter().chain(&timed).cloned().collect();
        allows(&all, t.lower_ms.saturating_mul(1_000_000))
            .filter(|_| allows(&all, t.upper_ms.saturating_mul(1_000_000)).is_some())
    } else {
        tracing::debug!(
            outcome = "unavailable",
            reason = "time_untrusted",
            "SCC evaluate (system)"
        );
        // SEAM-14 OD-AUZ-05: never decided on the local clock, and never a deny
        return Err(TimeUntrusted);
    };
    match granted {
        Some(g) => {
            tracing::debug!(outcome = "allow", "SCC evaluate (system)");
            Ok(SystemAnswer::Allow {
                snapshot_ts: facts.snapshot_ts,
                facts_digest: facts.digest,
                binding: match g {
                    Grounds::Binding(b) => Some(*b.as_bytes()),
                    _ => None,
                },
            })
        }
        None => Ok(concealed(Reason::NoGrant)),
    }
}

/// (S5.8 slice 2; nv-stx7's write-mint conditions 1 and 3 and approved design) The System decision of one write, sealed:
/// storage, the evaluator, decides `rq` on the rows it read ([`decide_timed`], unchanged) and seals its `ALLOW` as the
/// typed [`SystemWriteAllow`] the write's kernel mint consumes, naming the principal at the request's state generation
/// and the ONE System binding that granted, with that `0x06` row's record revision as read (the write's transaction
/// locks both and writes nothing if either moved). Only a grant on a binding is sealed: the system-home root's implicit
/// `system.infrastructure-admin` names no binding, so it is not counted here (`system_root` is never passed), and a
/// root with no binding of its own is refused like any principal without one.
///
/// # Errors
/// The decision that is not a sealed allow, for the caller to render (`super_admin_answer`'s mapping): `Ok(Concealed)`
/// (no system-home principal, no granting binding, or an allow that names no decided state), `Ok(Stale)`,
/// `Ok(Unavailable(_))` or `Err(TimeUntrusted)`.
// SEAM-14 INV-AUZ-22: only an explicit allow on a binding is sealed, never a bool
pub(crate) fn decide_write(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&wire::ServedTime>,
) -> Result<nv_stx_types::context::SystemWriteAllow, Result<SystemAnswer, TimeUntrusted>> {
    match decide_timed(rq, facts, now, None) {
        Ok(SystemAnswer::Allow { .. }) => {}
        other => return Err(other),
    }
    let held: Vec<HeldBinding> = facts
        .bindings
        .iter()
        .filter_map(|v| held_binding(&v.record, rq))
        .collect();
    let grounds = |at_ns: u64, bindings: &[HeldBinding]| match system_permission(
        rq.principal,
        PrincipalHome::System,
        false,
        &rq.action,
        bindings,
        at_ns,
    ) {
        Permission::Allow(nv_stx_auth::rbac::Grounds::Binding(b)) => Some(b),
        _ => None,
    };
    let timeless: Vec<HeldBinding> = held.iter().filter(|h| !time_limited(h)).cloned().collect();
    // the binding decide_timed allowed on: a timeless one needs no clock; a time-limited one counts only when the same
    // binding grants at both ends of the qualified reading (decide_timed already refused an untrusted time)
    let binding = grounds(0, &timeless).or_else(|| {
        let t = now?;
        let lower = grounds(t.lower_ms.saturating_mul(1_000_000), &held)?;
        let upper = grounds(t.upper_ms.saturating_mul(1_000_000), &held)?;
        (lower == upper).then_some(lower)
    });
    let Some(binding) = binding else {
        return Err(Ok(concealed(Reason::NoGrant)));
    };
    let Some(binding_revision) = facts
        .bindings
        .iter()
        .find(|v| v.record.binding_id.as_slice() == binding.as_bytes().as_slice())
        .map(|v| v.revision)
    else {
        return Err(Ok(concealed(Reason::NoGrant)));
    };
    nv_stx_kernel::authority::seal_system_write_allow(nv_stx_types::context::SystemWriteAllowFacts {
        action: rq.action.clone(),
        cluster: rq.cluster,
        principal: rq.principal,
        principal_state_generation: rq.principal_state_generation.get(),
        binding,
        binding_revision,
    })
    .map_err(|e| {
        tracing::warn!(refusal = ?e, "SCC evaluate (system write): the allow names no decided state");
        Ok(concealed(Reason::NoGrant))
    })
}

/// `b` as the evaluator reads it: an `Active` System-scope binding whose subject is the request's principal, its ID,
/// role and conditions parsed whole; anything else (Revoked, another principal's, a group's, another scope, a field
/// that does not parse) is `None` and grants nothing (nv-stx5's item (e): the Active filtering is here).
pub(crate) fn held_binding(b: &RoleBinding, rq: &SystemEvaluateRequest) -> Option<HeldBinding> {
    if b.binding_state()? != RoleBindingState::Active {
        return None;
    }
    match b.subject()? {
        Subject::PrincipalId(p) if p.as_slice() == rq.principal.as_bytes().as_slice() => {}
        // a group's binding grants nothing: membership is not read (SEAM-03 ruling item 3)
        _ => return None,
    }
    if BindingScopeKind::try_from(b.scope()?.kind).ok()? != BindingScopeKind::System {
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
        scope: ResourceScope::System,
        conditions,
        active: true,
        // the field, never prost's `not_after_ns()` getter, which answers 0 for "no expiry"
        not_after_ns: b.not_after_ns,
    })
}
