//! S4.2-C: storage's answer to CP-023's forwarded `metadata.system_role_binding.create` (SEAM-17 operation
//! `system.role_bindings.create`, `POST /v1/system/role-bindings`), shaped as the tenant limits change's
//! ([`super::limits`]): the request is checked, this process's audit boot epoch is required, the kernel mints the System
//! grant over this instance's admission, the IDs are the storage kernel's, and CP-019 writes under the
//! `SystemRoleBindingAdmin` scope ([`nv_stx_cp_019_tikv_metadata::system_role_binding`]; nv-stx7's SEAM-14 owner ruling
//! of 18 November 2026).
//!
//! - **Request.** The chain is `[System(cluster)]` with this storage's own verified cluster (another is concealed);
//!   fields 4, 9 and 14 are present ([`super::caller_of`]); there is no `If-Match`; the body is SEAM-03's System
//!   `RoleBinding` encoding with only the subject (one principal), the role, the scope, conditions and `not_after_ns`
//!   set. A server-assigned field (binding ID, grant option, granter, generation, state) is `ERR_MALFORMED_MESSAGE`; the
//!   role, scope and conditions are CP-019's to refuse (`AUZ_ESCALATION_REJECTED`).
//! - **Decision** ([`grant_grounds`], pure). Over the facts CP-019 read and LOCKED in the write's own transaction:
//!   `internal.auz.evaluate`'s decision (`decide_timed`) for `mgmt:system.role_bindings.create`, first over the actor's
//!   own bindings alone, where only `system.super-admin` holds it. `ALLOW` there is a super administrator, whose grant
//!   must pass SEAM-14 `may_grant` (rule 6: a delegable covering binding valid now, its conditions kept) or is
//!   `AUZ_ESCALATION_REJECTED`. Otherwise the system root ([`crate::scc_session::SessionResolveDeps::system_root`]),
//!   system-home, `Active` at its session's generation, allowed by the same decision with its closed implicit set
//!   (S4.2-D: `rbac::SYSTEM_ROOT_IMPLICIT_ACTIONS`, this action only), is the first-grant ground, which CP-019 opens
//!   only while its single-use marker is absent, and only for `system.super-admin` (nv-stx7 SEAM-14 ruling 19 Nov, S4.2-D
//!   items 2-4: any other role there is `AUZ_ESCALATION_REJECTED`). Anything else is the tenant write's mapping (`AUZ_DENIED`, `AUZ_POLICY_CHANGED`,
//!   `AUZ_TIME_UNTRUSTED`, a dependency code).
//! - **Answer.** 201 with the binding ID as its 16-byte body, revision 1 and the encoded T2 `AuditRef` of its event in
//!   the System administrative stream; a replay answers the same. `MD_AMBIGUOUS_COMMIT` carries the commit to reconcile
//!   by; any other refusal is its registered problem document.

use nv_stx_auth::authz_evaluate::{SystemAnswer, SystemEvaluateRequest};
use nv_stx_auth::cluster_session::wire::ServedTime;
use nv_stx_auth::rbac::{self, Condition, ResourceScope};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts;
use nv_stx_cp_019_tikv_metadata::system_role_binding::{
    FIRST_GRANT_REASON, SystemBindingWritten, SystemGrantAudit, SystemGrantGrounds,
    SystemGrantSpec, create_system_role_binding,
};
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::role_binding::{RoleBinding, binding_subject::Subject};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::{PrincipalId, RoleId};
use nv_stx_types::principal::PrincipalHome;
use prost::Message as _;

use super::{Caller, ProductHandler, boot_epoch_of, caller_of};

/// The inner create CP-023 may name (CP-019's allowlist).
pub(crate) const OP_SYSTEM_ROLE_BINDING_CREATE: &str = "metadata.system_role_binding.create";
/// The route's registry operation (SEAM-17), recorded in the AdminIdempotency record and the audit details.
pub(super) const OPERATION: &str = "system.role_bindings.create";
/// The route's registry `audit_code` (the T2 event's `action`).
pub(super) const ACTION: u32 = 119;

/// A grant request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct GrantInput {
    pub(super) caller: Caller,
    pub(super) subject: PrincipalId,
    pub(super) spec: SystemGrantSpec,
}

/// `request`'s [`GrantInput`] against this storage's `cluster`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything outside the module docs' "Request"; `ERR_DEPENDENCY_UNAVAILABLE` with no
/// verified cluster; `ERR_CONCEALED_NOT_FOUND` for another cluster's system scope.
pub(super) fn grant_input(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<GrantInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let [system] = request.target_chain.as_slice() else {
        return Err(malformed);
    };
    if system.kind != ScopeKind::System as i32
        || request.if_match.is_some()
        || !request.path_params.is_empty()
        || !request.query.is_empty()
    {
        return Err(malformed);
    }
    let caller = caller_of(request).ok_or(malformed)?;
    let b = RoleBinding::decode(request.body.as_slice()).map_err(|_| malformed)?;
    // exactly the subject, role, scope, conditions and expiry: no ID, grant option, granter, generation or state
    let only = RoleBinding {
        subject: b.subject.clone(),
        role_id: b.role_id.clone(),
        scope: b.scope.clone(),
        conditions: b.conditions.clone(),
        not_after_ns: b.not_after_ns,
        ..RoleBinding::default()
    };
    if b != only {
        return Err(malformed);
    }
    let Some(Subject::PrincipalId(p)) = &b.subject else {
        return Err(malformed);
    };
    let subject = <[u8; 16]>::try_from(p.as_slice())
        .ok()
        .and_then(|p| PrincipalId::from_bytes(p).ok())
        .ok_or(malformed)?;
    let role = <[u8; 16]>::try_from(b.role_id.as_slice())
        .ok()
        .and_then(|r| RoleId::from_bytes(r).ok())
        .ok_or(malformed)?;
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC system role binding: a system scope of another cluster; concealed");
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    Ok(GrantInput {
        caller,
        subject,
        spec: SystemGrantSpec {
            role,
            scope: b.scope,
            conditions: b.conditions,
            not_after_ns: b.not_after_ns,
        },
    })
}

/// Whether `h`'s time conditions and expiry hold at both ends of the qualified reading `now` (`None`: no trusted time,
/// and a time-limited binding never counts).
fn valid_now(h: &rbac::HeldBinding, now: Option<&ServedTime>) -> bool {
    let timed = h.not_after_ns.is_some()
        || h.conditions
            .iter()
            .any(|c| matches!(c, Condition::NotBefore(_) | Condition::NotAfter(_)));
    if !timed {
        return true;
    }
    let Some(t) = now else { return false };
    let upper_ns = t.upper_ms.saturating_mul(1_000_000);
    h.not_after_ns.is_none_or(|na| upper_ns < na)
        && h.conditions.iter().all(|c| match *c {
            Condition::NotBefore(ms) => t.lower_ms >= ms,
            Condition::NotAfter(ms) => t.upper_ms < ms,
            _ => true,
        })
}

/// SEAM-14 `may_grant` for a super administrator's grant of `role` to `subject` until `not_after_ns`, the real rule 6
/// over the granter's bindings: every action of `role` must be covered by one DELEGABLE System binding of the granter
/// (S5.8 slice 3). A `system.super-admin` grant is as #2942 had it; a `system.infrastructure-admin` grant is covered by a
/// delegable super-admin binding, since super-admin holds every infrastructure-admin action (nv-stx7 SEAM-14 ruling
/// 19 Nov: super-admin ⊇ infra-admin for §3.9-row areas), and by nothing that lacks one (`ActionsNotCovered`) or is not
/// delegable (`NonDelegableSource`). The granter's own `Active` System bindings valid now (time-limited ones only on trusted time)
/// are the sources; an expiry travels as a `NotAfter` condition on both sides, so a time-bounded granter grants only to
/// its own expiry.
fn may_grant(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&ServedTime>,
    subject: PrincipalId,
    role: RoleId,
    not_after_ns: Option<u64>,
) -> Result<(), rbac::Escalation> {
    let with_expiry = |mut cs: Vec<Condition>, na: Option<u64>| {
        if let Some(na) = na {
            cs.push(Condition::NotAfter(na / 1_000_000));
        }
        cs
    };
    let bindings = facts
        .bindings
        .iter()
        .filter_map(|v| {
            let h = crate::scc_session::evaluate_system::held_binding(&v.record, rq)?;
            valid_now(&h, now).then(|| rbac::RoleBinding {
                subject: rbac::Subject::Principal(rq.principal),
                role: h.role,
                scope: ResourceScope::System,
                conditions: with_expiry(h.conditions.clone(), h.not_after_ns),
                delegable: v.record.delegable,
                active: true,
            })
        })
        .collect();
    let roles = nv_stx_auth::catalogue::BUILTIN_ROLES
        .iter()
        .filter_map(|r| {
            let actions = r
                .actions
                .iter()
                .map(|a| a.parse().ok())
                .collect::<Option<_>>()?;
            Some((RoleId::from_bytes(r.id).ok()?, rbac::Role { actions }))
        })
        .collect();
    let snap = rbac::PolicySnapshot {
        roles,
        bindings,
        principal_homes: [(subject, PrincipalHome::System)].into_iter().collect(),
        ..rbac::PolicySnapshot::default()
    };
    let new = rbac::RoleBindingSpec {
        subject: rbac::Subject::Principal(subject),
        role,
        scope: ResourceScope::System,
        conditions: with_expiry(Vec::new(), not_after_ns),
        delegable: true,
    };
    rbac::may_grant(rq.principal, &new, &snap)
}

/// The grant's SEAM-14 decision over CP-019's locked `facts` (module docs, "Decision"): the grounds, or the code to
/// refuse with. `root` is the system root an authority record names (`None`: none, so no first grant).
pub(crate) fn grant_grounds(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&ServedTime>,
    root: Option<PrincipalId>,
    subject: PrincipalId,
    role: RoleId,
    not_after_ns: Option<u64>,
) -> Result<SystemGrantGrounds, ErrorCode> {
    // the actor's own bindings first, with no implicit ground: an allow here is a super administrator's
    let by_binding = crate::scc_session::evaluate_system::decide_timed(rq, facts, now, None);
    match by_binding {
        // SEAM-14 INV-AUZ-17: (ruling item 4) a super administrator grants within its delegable authority only
        Ok(SystemAnswer::Allow { .. }) => {
            match may_grant(rq, facts, now, subject, role, not_after_ns) {
                Ok(()) => Ok(SystemGrantGrounds::SuperAdmin),
                Err(e) => {
                    tracing::info!(escalation = ?e, "SCC system role binding: may_grant refused");
                    Err(auz::AUZ_ESCALATION_REJECTED)
                }
            }
        }
        // SEAM-14 INV-AUZ-17: (ruling item 2; S4.2-D, nv-stx7's ruling of 18 November 2026) the system root, as a
        // record names it, system-home and Active at its session's generation, holds the action only as its closed
        // implicit set's one member: its single-use first grant (CP-019 checks the marker in the write's transaction)
        _ if root == Some(rq.principal)
            && matches!(
                crate::scc_session::evaluate_system::decide_timed(rq, facts, now, root),
                Ok(SystemAnswer::Allow { .. })
            )
            && facts.principal.as_ref().is_some_and(|p| {
                p.record.principal_id.as_slice() == rq.principal.as_bytes().as_slice()
                    && p.record.home_tenant_id.is_empty()
                    && p.record.state == PRINCIPAL_ACTIVE
                    && p.record.state_generation == rq.principal_state_generation.get()
            }) =>
        {
            // SEAM-14 INV-AUZ-17: (nv-stx7 SEAM-14 ruling 19 Nov, S4.2-D items 2-4) the root's first grant is
            // system.super-admin only; any other role is refused here, and CP-019 refuses it again before its marker
            if role.as_bytes() != &nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN {
                tracing::info!(
                    "SCC system role binding: the root's first grant is system.super-admin only"
                );
                return Err(auz::AUZ_ESCALATION_REJECTED);
            }
            Ok(SystemGrantGrounds::FirstGrant)
        }
        other => match super::limits::super_admin_answer(other) {
            // only `Allow` maps to Ok, and it was matched above
            Ok(()) => Err(err::ERR_INTERNAL),
            Err(code) => Err(code),
        },
    }
}

/// The System scope as an audit target and stream scope.
fn system_scope() -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// The system's T2 administrative stream: partition 0 of its System scope (SEAM-18 §3.7).
fn system_t2_stream() -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(system_scope()),
        stream_kind: proto::StreamKind::T2 as i32,
        partition: nv_stx_metadata::admin_audit::T2_PARTITION
            .to_be_bytes()
            .to_vec(),
    }
}

/// Everything of the grant's `mgt.system.role_binding_created` event but what only the transaction knows (kind
/// `0x00070019`, T2).
pub(super) struct GrantEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    pub(super) boot_epoch: u32,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim, never the key.
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl GrantEvent {
    /// The unencoded event of the grant `a`: actor the granter, target the binding, details the principal granted.
    pub(super) fn event(&self, a: &SystemGrantAudit) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_SYSTEM_ROLE_BINDING_CREATED,
            stream: Some(system_t2_stream()),
            occurred_unix_ns: self.occurred_unix_ns,
            clock: Some(proto::ClockQualityStamp {
                state: proto::ClockState::Unqualified as i32,
                uncertainty_ns: None,
                policy_generation: 0,
            }),
            source: Some(proto::AuditSource {
                source: Some(Source::Live(proto::LiveSource {
                    node_id: self.node.to_vec(),
                    service: "storage".into(),
                    boot_epoch: u64::from(self.boot_epoch),
                    console_id: Vec::new(),
                })),
            }),
            actor: Some(proto::Actor {
                actor: Some(ActorForm::Principal(proto::PrincipalActor {
                    principal_id: self.actor.to_vec(),
                    ..Default::default()
                })),
            }),
            target: Some(proto::AuditTarget {
                scope: Some(system_scope()),
                resource_kind: "role_binding".into(),
                resource_id: a.binding.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            // (ruling item 3) the root's first grant names its reason
            reason: if a.first_grant {
                FIRST_GRANT_REASON.into()
            } else {
                String::new()
            },
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtSystemRoleBindingCreated(
                    proto::MgtSystemRoleBindingCreated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        principal_id: a.subject.as_bytes().to_vec(),
                        role_id: a.role.as_bytes().to_vec(),
                        first_grant: a.first_grant,
                        not_after_ns: a.not_after_ns.unwrap_or(0),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `a`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit event.
    pub(super) fn draft(
        self,
        a: &SystemGrantAudit,
    ) -> Result<
        (
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft,
            [u8; 16],
        ),
        nv_stx_errors::NvStxError,
    > {
        let data = nv_stx_telemetry::audit::encode(&self.event(a)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC system role binding: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// The dispatch answer to CP-019's result (module docs, "Answer").
pub(super) fn grant_answer(
    result: Result<SystemBindingWritten, nv_stx_errors::NvStxError>,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                first_grant = w.first_grant,
                replayed = w.replayed,
                audit.seq = w.audit_seq,
                "SCC system role binding: the binding committed with its T2 audit event and idempotency record"
            );
            DispatchResponse {
                status: 201,
                body: w.binding.as_bytes().to_vec(),
                etag_revision: Some(1),
                audit_ref: AuditRef {
                    stream: Some(system_t2_stream()),
                    event_id: w.audit_event_id.to_vec(),
                    position: Some(Position::Head(HeadPosition { seq: w.audit_seq })),
                }
                .encode_to_vec(),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| problem(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC system role binding refused by CP-019");
            problem(e.code(), id)
        }
    }
}

impl ProductHandler {
    /// `metadata.system_role_binding.create` (module docs).
    pub(super) fn system_role_binding_create(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        let input = match grant_input(request, self.cluster()) {
            Ok(i) => i,
            Err(code) => return problem(code, id),
        };
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let Some(cluster) = self.cluster() else {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        };
        let Some(generation) = nv_stx_types::generation::PrincipalStateGeneration::new(
            input.caller.principal_state_generation,
        ) else {
            return problem(err::ERR_MALFORMED_MESSAGE, id);
        };
        let Ok(action) = nv_stx_auth::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE
            .parse::<nv_stx_types::action::ActionId>()
        else {
            return problem(err::ERR_INTERNAL, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return problem(code, id),
            };
        // this instance's admission as verified now (the trait's, not the namespace live view)
        let live = match crate::scc_session::SessionResolveDeps::live(self) {
            Ok(l) => l,
            Err(code) => return problem(code, id),
        };
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over this instance's admission, never the request
        let grant = match nv_stx_kernel::authority::mint_system_role_binding_grant(
            &live,
            &self.local,
            input.subject,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return problem(err::ERR_CONCEALED_NOT_FOUND, id);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC system role binding: grant refused");
                return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // CommitId (0x0013, the binding's ID) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(commit), Ok(audit_event)) = ids else {
            tracing::error!("SCC system role binding: no CommitId or AuditEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        let event = GrantEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_system_role_binding_admin(
            grant,
            commit,
            input.caller.principal,
        );
        let idem = ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: OPERATION.into(),
            committed_unix_ms: crate::exec::audit_s1::wall_ns()
                .div_euclid(1_000_000)
                .max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let rq = SystemEvaluateRequest {
            request_id: *id,
            principal: input.caller.principal,
            principal_state_generation: generation,
            action,
            cluster,
        };
        // SEAM-14 OD-AUZ-05: only storage's qualified trusted time decides a time-limited binding
        let now = self
            .time()
            .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED);
        let root = self.system_root();
        let (subject, role, not_after_ns) =
            (input.subject, input.spec.role, input.spec.not_after_ns);
        let decide = move |facts: &SystemAuthzFacts| {
            grant_grounds(&rq, facts, now.as_ref(), root, subject, role, not_after_ns)
        };
        let result = self.rt.block_on(create_system_role_binding(
            self.authority.authority(),
            &md_scope,
            &input.spec,
            &idem,
            decide,
            move |a| event.draft(a),
        ));
        grant_answer(result, id, commit)
    }
}

#[cfg(test)]
mod tests;
