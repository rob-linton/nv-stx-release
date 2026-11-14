//! S4.7 slice 5: storage's answer to CP-023's forwarded `metadata.namespace_role_binding.create` and `.revoke`
//! (SEAM-17 §3.2.1), shaped as the profile update's ([`super::ProductHandler::update`]): the request is checked, this
//! process's audit boot epoch is required, the kernel mints the namespace grant over the live view, the IDs are the
//! storage kernel's, and CP-019 writes under the `RoleBindingAdmin` scope (purpose 26; nv-stx5's SEAM-03 ruling of 14
//! November 2026, `nv_stx_cp_019_tikv_metadata::role_binding_admin`).
//!
//! - **Request.** The chain is `[tenant, namespace]`, fields 4, 9 and 14 are present ([`super::caller_of`]), there is
//!   no `If-Match`, and the body is SEAM-03's `NamespaceRoleBinding` encoding with exactly the named fields set: a
//!   create's subject (one principal) and role, a revoke's binding ID. Anything else is `ERR_MALFORMED_MESSAGE`.
//! - **Answer.** A write is 201 (create) or 200 (revoke) with the binding ID as its 16-byte body, the binding's
//!   generation as its revision and the encoded T1 `AuditRef` of its row; a revoke of a binding already revoked wrote
//!   nothing and carries none. `MD_AMBIGUOUS_COMMIT` carries the commit to reconcile by; any other refusal is its
//!   registered problem document.
//! - **Binding ID.** A create's binding ID is the dispatch's CommitId, drawn here from the OS CSPRNG by the storage
//!   kernel (never derived from the subject or role), so a replay recovers it from the idempotency record.

use prost::Message as _;

use nv_stx_metadata::records::role_binding::{NamespaceRoleBinding, binding_subject::Subject};
use nv_stx_types::id::{PrincipalId, RoleBindingId, RoleId};

use super::{
    Caller, DispatchRequest, DispatchResponse, ErrorCode, PROFILE_PARTITION, ProductHandler,
    boot_epoch_of, caller_of, chain_scope, dispatch, err, grant_for_op, namespace_scope,
    profile_stream,
};

/// The inner create CP-023 may name (CP-019's allowlist).
pub(crate) const OP_ROLE_BINDING_CREATE: &str = "metadata.namespace_role_binding.create";
/// The inner revoke CP-023 may name (CP-019's allowlist).
pub(crate) const OP_ROLE_BINDING_REVOKE: &str = "metadata.namespace_role_binding.revoke";

/// The routes' registry operations (SEAM-17), recorded in the idempotency record and the audit event.
pub(super) const CREATE_OPERATION: &str = "namespaces.role_bindings.create";
pub(super) const REVOKE_OPERATION: &str = "namespaces.role_bindings.revoke";
/// The routes' registry `audit_code`s (the events' `action`).
pub(super) const CREATE_ACTION: u32 = 95;
pub(super) const REVOKE_ACTION: u32 = 96;

/// What a request asks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Ask {
    Create { subject: PrincipalId, role: RoleId },
    Revoke { binding: RoleBindingId },
}

/// A role-binding request, checked before anything is granted, read or written.
#[derive(Debug)]
pub(super) struct BindingInput {
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) caller: Caller,
    pub(super) ask: Ask,
}

/// `request`'s [`BindingInput`] for a create (`created`) or a revoke.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything outside the module docs' "Request".
pub(super) fn binding_input(
    request: &DispatchRequest,
    created: bool,
) -> Result<BindingInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    if request.if_match.is_some() {
        return Err(malformed);
    }
    let b = NamespaceRoleBinding::decode(request.body.as_slice()).map_err(|_| malformed)?;
    let ask = if created {
        // exactly the subject and the role: no ID, scope, condition, expiry, grant option or state from the caller
        let only = NamespaceRoleBinding {
            subject: b.subject.clone(),
            role_id: b.role_id.clone(),
            ..NamespaceRoleBinding::default()
        };
        let Some(Subject::PrincipalId(p)) = &b.subject else {
            return Err(malformed);
        };
        if b != only {
            return Err(malformed);
        }
        let subject = <[u8; 16]>::try_from(p.as_slice())
            .ok()
            .and_then(|p| PrincipalId::from_bytes(p).ok())
            .ok_or(malformed)?;
        let role = <[u8; 16]>::try_from(b.role_id.as_slice())
            .ok()
            .and_then(|r| RoleId::from_bytes(r).ok())
            .ok_or(malformed)?;
        Ask::Create { subject, role }
    } else {
        let only = NamespaceRoleBinding {
            binding_id: b.binding_id.clone(),
            ..NamespaceRoleBinding::default()
        };
        if b != only {
            return Err(malformed);
        }
        let binding = <[u8; 16]>::try_from(b.binding_id.as_slice())
            .ok()
            .and_then(|r| RoleBindingId::from_bytes(r).ok())
            .ok_or(malformed)?;
        Ask::Revoke { binding }
    };
    Ok(BindingInput { scope, caller, ask })
}

/// The `mgt.namespace.role_binding_created` / `_revoked` event of one write (no details message; SEAM-18 kinds
/// `0x00070012`, `0x00070013`).
pub(super) struct BindingEvent {
    pub(super) created: bool,
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) policy_generation: u64,
    pub(super) node: [u8; 16],
    pub(super) boot_epoch: u32,
    pub(super) scope: nv_stx_types::NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) binding: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl BindingEvent {
    pub(super) fn event(&self) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_outcome::Outcome, audit_source::Source,
            mode_stamp::Mode,
        };
        let (kind_code, action) = if self.created {
            (
                nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_ROLE_BINDING_CREATED,
                CREATE_ACTION,
            )
        } else {
            (
                nv_stx_telemetry::audit::kinds::MGT_NAMESPACE_ROLE_BINDING_REVOKED,
                REVOKE_ACTION,
            )
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code,
            stream: Some(profile_stream(self.scope)),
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
                scope: Some(namespace_scope(self.scope)),
                resource_kind: "role_binding".into(),
                resource_id: self.binding.to_vec(),
            }),
            action,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition 0) carrying the encoded event, and the event's ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event: nothing commits without its audit row.
    pub(super) fn draft(
        self,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(&self.event()).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC role binding write: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_metadata::authority::OutboxEventDraft {
                event_id: self.outbox_event_id,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation: self.policy_generation,
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The dispatch answer to CP-019's result (module docs "Answer").
pub(super) fn binding_answer(
    result: Result<
        nv_stx_cp_019_tikv_metadata::role_binding_admin::BindingWritten,
        nv_stx_errors::NvStxError,
    >,
    created: bool,
    scope: nv_stx_types::NamespaceScope,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    let internal = || DispatchResponse {
        status: 500,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    match result {
        Ok(w) => {
            tracing::info!(
                created,
                generation = w.generation,
                replayed = w.replayed,
                written = w.audit.is_some(),
                "SCC role binding write answered"
            );
            DispatchResponse {
                status: if created { 201 } else { 200 },
                body: w.binding.as_bytes().to_vec(),
                etag_revision: Some(w.generation),
                audit_ref: w.audit.map_or_else(Vec::new, |(at, event)| {
                    AuditRef {
                        stream: Some(profile_stream(scope)),
                        event_id: event.to_vec(),
                        position: Some(Position::Outbox(OutboxPosition {
                            partition: u32::from(at.partition),
                            commit_order: at.commit_order,
                        })),
                    }
                    .encode_to_vec()
                }),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == nv_stx_errors::md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC role binding write refused by CP-019");
            dispatch::problem_response(e.code(), id)
                .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
                .unwrap_or_else(internal)
        }
    }
}

impl ProductHandler {
    /// One forwarded role-binding create (`created`) or revoke (module docs).
    pub(super) fn role_binding(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
        created: bool,
    ) -> DispatchResponse {
        let refuse = |code: ErrorCode| {
            dispatch::problem_response(code, id).unwrap_or_else(|| {
                tracing::error!(code = %code, "SCC role binding write: a refusal rendered no problem document");
                DispatchResponse {
                    status: 500,
                    body: Vec::new(),
                    etag_revision: None,
                    audit_ref: Vec::new(),
                }
            })
        };
        let input = match binding_input(request, created) {
            Ok(i) => i,
            Err(code) => return refuse(code),
        };
        // a live audit source names this process's real boot epoch; without one nothing is written
        let Some(boot_epoch) = boot_epoch_of(self.boot_epoch) else {
            return refuse(err::ERR_DEPENDENCY_UNAVAILABLE);
        };
        let policy = std::cell::Cell::new(None);
        let grant = match grant_for_op(
            nv_stx_types::context::NamespaceAdminOp::RoleBindingWrite,
            input.scope,
            request.deadline_unix_ms,
            nv_stx_kernel_clock::read(),
            |s| {
                let live = self.live(s)?;
                policy.set(live.namespace.as_ref().map(|n| n.policy_generation.get()));
                Ok(live)
            },
            &self.local,
        ) {
            Ok(g) => g,
            Err(code) => return refuse(code),
        };
        let Some(policy_generation) = policy.get() else {
            return refuse(err::ERR_INTERNAL);
        };
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<
                nv_stx_kernel::ids::Storage,
                nv_stx_types::id::OutboxEventKind,
            >(&mut entropy),
        );
        let (Ok(commit), Ok(audit_event), Ok(outbox_event)) = ids else {
            tracing::error!(
                "SCC role binding write: no CommitId, AuditEventId or OutboxEventId drawn"
            );
            return refuse(err::ERR_INTERNAL);
        };
        // SEAM-03: (nv-stx5's ruling (2), interim) a create's binding ID is this CommitId (CP-019 role_binding_admin);
        // the SEAM-01 [mint] follow-up for RoleBindingId is owed
        let (subject, binding) = match input.ask {
            Ask::Create { subject, .. } => (Some(subject), *commit.as_bytes()),
            Ask::Revoke { binding } => (None, *binding.as_bytes()),
        };
        let now = crate::exec::audit_s1::wall_ns();
        let event = BindingEvent {
            created,
            event_id: *audit_event.as_bytes(),
            outbox_event_id: outbox_event,
            commit,
            policy_generation,
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            scope: input.scope,
            actor: *input.caller.principal.as_bytes(),
            binding,
            request_id: *id,
            occurred_unix_ns: now,
            idempotency_digest: input.caller.actor_key_digest,
        };
        // the grant was minted for this operation (`grant_for_op`), so this never refuses
        let Ok(md_scope) = nv_stx_metadata::authority::MetadataScope::for_role_binding_admin(
            grant,
            commit,
            input.caller.principal,
            subject,
        ) else {
            return refuse(err::ERR_INTERNAL);
        };
        let idem = nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency {
            actor: input.caller.principal,
            key_fingerprint: input.caller.fingerprint,
            binding_digest: input.caller.digest,
            operation: if created {
                CREATE_OPERATION
            } else {
                REVOKE_OPERATION
            }
            .into(),
            committed_unix_ms: now.div_euclid(1_000_000).max(1),
            principal_state_generation: input.caller.principal_state_generation,
        };
        let audit = move |_: u64, _: u64| event.draft();
        let authority = self.authority.authority();
        let result = match input.ask {
            Ask::Create { role, .. } => self.rt.block_on(
                nv_stx_cp_019_tikv_metadata::role_binding_admin::create_role_binding(
                    authority, &md_scope, role, &idem, audit,
                ),
            ),
            Ask::Revoke { binding } => self.rt.block_on(
                nv_stx_cp_019_tikv_metadata::role_binding_admin::revoke_role_binding(
                    authority, &md_scope, binding, &idem, audit,
                ),
            ),
        };
        binding_answer(result, created, input.scope, id, commit)
    }
}

#[cfg(test)]
#[path = "role_binding_tests.rs"]
mod tests;
