//! S3.6 slice 2 (EN-D2-07): CP-019's answer to CP-023's forwarded `POST /v1/tenants/{tenant_id}/users`,
//! `metadata.tenant_user.create`, behind the supervisor-channel checks and allowlist of every metadata dispatch
//! ([`super::allowed`]: CP-023 under 0x0101 only). It creates a tenant user and its first S3 credential in one namespace
//! of the path's tenant (SEAM-14 owner nv-stx7's rulings and SEAM-03 owner nv-stx's rulings Q1 (b) and Q3, 20 November
//! 2026).
//!
//! - **Input**, checked before anything is granted, read or written: `target_chain` exactly `[Tenant(t)]`; the body the
//!   16-byte `NamespaceId` CP-023 parsed from the JSON (`initial_s3_credential` is CP-023's to require); fields 4, 9
//!   and 14 (`ERR_MALFORMED_MESSAGE` without them, or for any other body).
//! - **Sealer.** Without an `s3-credential-seal` ring holding an `Active` member ([`ProductHandler`]'s sealer, set by the
//!   product start only when one is held) the create is refused `AUZ_DEPENDENCY_UNAVAILABLE` (retryable) before any
//!   grant or identifier is minted (SEAM-14 owner's fail-closed rule; never a secret stored unsealed).
//! - **Evaluation** (as the ingress-group write's, [`super::ingress_groups::put`]). Storage runs the System decision for
//!   the dispatch's principal at field 14's generation, on the rows it reads under a RoleBindingRead grant the kernel
//!   mints for CP-023 only (`mint_tenant_user_authz_read_grant`), and seals its `ALLOW` on one binding as
//!   `SystemWriteAllow` ([`crate::scc_session::evaluate_system::decide_write`]). Only `system.super-admin` holds
//!   `mgmt:tenants.users.create` (the tenant administrator's grant is deferred, SEAM-14 line 3043); the system-home
//!   root's implicit grant names no binding, so it never writes. Refusals render as the tenant limits write's
//!   ([`super::limits::super_admin_answer`]).
//! - **Write.** The identifiers and the secret are drawn by the one helper the S3 CreatePrincipal uses
//!   ([`crate::exec::serve::mint_principal_material`]); the kernel's `mint_tenant_user_create_grant` consumes the allow
//!   into a one-use grant for (the path's tenant, the body's namespace, the actor with the state generation, binding
//!   and binding revision the allow was decided on, the drawn CommitId), and its scope
//!   ([`MetadataScope::for_tenant_user_create`]) reaches the namespace's own record by one point read. CP-019's
//!   `create_tenant_user` first re-reads, locked, the actor's `0x04` and that binding's `0x06` as the ingress-group
//!   write does (moved, revoked or gone since the decision: `AUZ_POLICY_CHANGED`, nothing written), checks the
//!   namespace is that tenant's and `Active` (another tenant's, an absent one and an inactive one are the concealed
//!   404, nothing written), then writes the mirror, (S3.6 MAJOR) the user's Principal `0x04` (homed in the tenant, so a
//!   namespace role binding can name it; the grant names the drawn principal), the coupled `0x08` + `0x45`, the
//!   `auz.principal.created` T1 outbox row and the actor's `0x0B` record, in one transaction.
//! - **Answer.** 201 `{user_id, credential_id, access_key_id, secret}` with the T1 `AuditRef`; the secret is in this
//!   answer only (never logged, audited, traced or stored for replay). A replay under the same key and digest answers
//!   the first IDs with `secret: null` and `secret_status: "already_delivered"` (SEAM-14 INV-AUZ-42, §3.7).
//!   `MD_AMBIGUOUS_COMMIT` carries the CommitId to reconcile by.

use std::io;

use nv_stx_auth::s3cred::SecretSealer;
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::principal_admin::{
    CreatedIds, TenantUserCreated, create_tenant_user,
};
use nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz;
use nv_stx_errors::{ErrorCode, auz, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, TenantId};
use prost::Message as _;

use super::ingress_groups::{origin_ref, problem};
use super::{Caller, PROFILE_PARTITION, caller_of, namespace_scope, profile_stream};
use crate::scc_session::SessionResolveDeps;

/// A tenant user's create with its first S3 credential (S3.6 slice 2).
pub(crate) const OP_TENANT_USER_CREATE: &str = "metadata.tenant_user.create";

/// The route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
const OPERATION: &str = "tenants.users.create";
/// The route's registry `audit_code` (SEAM-17; the event's `action`).
pub(crate) const ACTION: u32 = 146;

/// A create's request, checked before anything is granted, read or written (module docs, "Input").
#[derive(Debug)]
pub(super) struct CreateInput {
    pub(super) scope: NamespaceScope,
    pub(super) caller: Caller,
}

/// `request`'s [`CreateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for a target chain other than `[Tenant]`, a body other than one non-zero 16-byte
/// `NamespaceId`, or an absent or malformed field 4, 9 or 14.
pub(super) fn create_input(request: &DispatchRequest) -> Result<CreateInput, ErrorCode> {
    let [t] = request.target_chain.as_slice() else {
        return Err(err::ERR_MALFORMED_MESSAGE);
    };
    if t.kind != ScopeKind::Tenant as i32 {
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    let tenant = <[u8; 16]>::try_from(t.id.as_slice())
        .ok()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let namespace = <[u8; 16]>::try_from(request.body.as_slice())
        .ok()
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable, replayable or evaluated
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    Ok(CreateInput {
        scope: NamespaceScope { tenant, namespace },
        caller,
    })
}

/// Everything of the create's `auz.principal.created` event but the IDs, which CP-019 tells the closure (kind
/// 0x00010007, T1, the namespace the user joins, outbox partition 0).
pub(super) struct TenantUserEvent {
    pub(super) event_id: [u8; 16],
    pub(super) outbox_event_id: nv_stx_types::id::OutboxEventId,
    pub(super) commit: nv_stx_types::id::CommitId,
    pub(super) node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    pub(super) boot_epoch: u32,
    pub(super) scope: NamespaceScope,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim; `None` leaves it unset.
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl TenantUserEvent {
    /// The unencoded event naming `ids` (the new principal, its credential and the access key ID; never the secret).
    pub(super) fn event(&self, ids: &CreatedIds<'_>) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::AUZ_PRINCIPAL_CREATED,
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
                resource_kind: "namespace".into(),
                resource_id: self.scope.namespace.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            // field 13 (trace_id) stays unset: no TraceContext reaches this path
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                // SEAM-14 INV-AUZ-42: the IDs and the access key ID only; never the secret, its hash or the sealed blob
                details: Some(Details::AuzPrincipalCreated(proto::AuzPrincipalCreated {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpCluster as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: u32::from(
                            nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                        ),
                        accepted_async: false,
                    }),
                    principal_id: ids.principal.as_bytes().to_vec(),
                    credential_id: ids.credential.as_bytes().to_vec(),
                    access_key_id: ids.access_key_id.to_owned(),
                })),
            }),
            ..Default::default()
        }
    }

    /// The `audit.required` outbox draft (partition [`PROFILE_PARTITION`]) carrying the encoded event, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit row.
    pub(super) fn draft(
        self,
        ids: &CreatedIds<'_>,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let event = self.event(ids);
        self.draft_of(&event)
    }

    /// (S3.6 slice 3) The `audit.required` outbox draft carrying `event` (this create's, or the credential add's built
    /// on it, `super::tenant_user_credential`), and its ID.
    ///
    /// # Errors
    /// As [`Self::draft`].
    pub(super) fn draft_of(
        self,
        event: &nv_stx_telemetry::audit::proto::AuditEvent,
    ) -> Result<(nv_stx_metadata::authority::OutboxEventDraft, [u8; 16]), nv_stx_errors::NvStxError>
    {
        let data = nv_stx_telemetry::audit::encode(event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC tenant user create: the audit event was refused by its codec; nothing commits"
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
                // the grant-built scope's floor: no namespace row but its own fence is read here (nv-stx's Q3)
                policy_generation: nv_stx_types::generation::PolicyGeneration::FIRST.get(),
                trace_id: None,
                data,
            },
            self.event_id,
        ))
    }
}

/// The dispatch's deadline and the creation time, both read from one kernel clock reading.
pub(super) fn time_of(
    deadline_unix_ms: u64,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> Result<(nv_stx_errors::Deadline, Option<u64>), ErrorCode> {
    // the creation time is informational (no decision reads it), taken only from a synchronised reading
    let created_at_ms = clock
        .as_ref()
        .ok()
        .filter(|r| r.synchronised())
        .and_then(|r| u64::try_from(r.realtime_ns.div_euclid(1_000_000)).ok())
        .filter(|ms| *ms > 0);
    let deadline = super::deadline_of(deadline_unix_ms, clock)?;
    Ok((deadline, created_at_ms))
}

/// `metadata.tenant_user.create` (module docs), over `deps`, the kernel clock reading `clock`, this process's audit
/// `boot_epoch` and the credential ring's `sealer` (`None`: no `Active` member is held).
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    boot_epoch: Option<u32>,
    sealer: Option<&dyn SecretSealer>,
) -> DispatchResponse {
    let input = match create_input(request) {
        Ok(i) => i,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-42: (the SEAM-14 owner's fail-closed rule) no Active sealing member, nothing is minted or written
    let Some(sealer) = sealer else {
        tracing::warn!(
            "SCC tenant user create: no s3-credential-seal Active member is held; refused before any mint"
        );
        return problem(auz::AUZ_DEPENDENCY_UNAVAILABLE, id);
    };
    // SEAM-14 INV-AUZ-22: the relayed caller is read once; this one value is the read grant's subject, the evaluated
    // principal (so the sealed allow's and the grant's actor), the idempotency actor and the audit event's actor
    let principal = input.caller.principal;
    let Some(cluster) = deps.cluster() else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let Some(boot_epoch) = boot_epoch.filter(|b| *b >= 1) else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let Some(generation) = nv_stx_types::generation::PrincipalStateGeneration::new(
        input.caller.principal_state_generation,
    ) else {
        return problem(err::ERR_MALFORMED_MESSAGE, id);
    };
    let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANTS_USERS_CREATE
        .parse::<nv_stx_types::action::ActionId>()
    else {
        return problem(err::ERR_INTERNAL, id);
    };
    let (deadline, created_at_ms) = match time_of(request.deadline_unix_ms, clock) {
        Ok(t) => t,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-22: storage evaluates the create itself, on the rows it reads under a grant the kernel mints for
    // CP-023's dispatch only
    let read_grant = match nv_stx_kernel::authority::mint_tenant_user_authz_read_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC tenant user create: evaluate read grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    let read_scope = MetadataScope::for_role_binding_read(read_grant);
    let facts = match deps.block_on(read_system_authz(deps.authority(), &read_scope, principal)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC tenant user create: the System bindings were not read");
            // quorum loss keeps its own code (SEAM-14 §6); everything else is the dependency's
            let code = if e.code() == nv_stx_errors::md::MD_QUORUM_UNAVAILABLE {
                e.code()
            } else {
                auz::AUZ_DEPENDENCY_UNAVAILABLE
            };
            return problem(code, id);
        }
    };
    let rq = nv_stx_auth::authz_evaluate::SystemEvaluateRequest {
        request_id: *id,
        principal,
        principal_state_generation: generation,
        action,
        cluster,
    };
    // SEAM-14 OD-AUZ-05: only storage's qualified trusted time decides a time-limited binding
    let now = deps
        .time()
        .filter(|t| t.quality == nv_stx_auth::cluster_session::wire::QUALITY_QUALIFIED);
    let allow = match crate::scc_session::evaluate_system::decide_write(&rq, &facts, now.as_ref()) {
        Ok(a) => a,
        Err(answer) => {
            let code = super::limits::super_admin_answer(answer)
                .err()
                // decide_write never refuses with an allow
                .unwrap_or(auz::AUZ_DENIED);
            tracing::info!(code = %code, "SCC tenant user create: not allowed");
            return problem(code, id);
        }
    };
    // SEAM-02 INV-DM-03: the principal, its credential, the CommitId and the secret, by the S3 create's one helper
    let material = match crate::exec::serve::mint_principal_material(created_at_ms) {
        Ok(m) => m,
        Err(crate::exec::serve::MaterialRefused::TimeUntrusted) => {
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
        Err(crate::exec::serve::MaterialRefused::Internal) => {
            tracing::error!("SCC tenant user create: no identifier or secret drawn");
            return problem(err::ERR_INTERNAL, id);
        }
    };
    let commit = material.commit_id;
    let grant = match nv_stx_kernel::authority::mint_tenant_user_create_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        allow,
        cluster,
        nv_stx_kernel::authority::TenantUserTarget {
            tenant: input.scope.tenant,
            namespace: input.scope.namespace,
            commit,
        },
        // SEAM-03 INV-MD-02: (S3.6 MAJOR) the grant names the drawn principal, the one whose 0x04 its scope inserts
        material.principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC tenant user create: create grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    // AuditEventId (0x00A3) and OutboxEventId are the storage kernel's to mint (SEAM-02)
    let mut entropy = crate::exec::entropy::OsEntropy::new();
    let ids = (
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
            &mut entropy,
        ),
        nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::OutboxEventKind>(
            &mut entropy,
        ),
    );
    let (Ok(audit_event), Ok(outbox_event_id)) = ids else {
        tracing::error!("SCC tenant user create: no AuditEventId or OutboxEventId drawn");
        return problem(err::ERR_INTERNAL, id);
    };
    // (S3.6 slice 3) the grant's op is checked at its consumption: a users-create grant only
    let Ok(scope) = MetadataScope::for_tenant_user_create(grant) else {
        tracing::error!("SCC tenant user create: the create grant is not a users-create grant");
        return problem(err::ERR_INTERNAL, id);
    };
    let occurred_unix_ns = crate::exec::audit_s1::wall_ns();
    let idem = ProfileIdempotency {
        actor: principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: OPERATION.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    let event = TenantUserEvent {
        event_id: *audit_event.as_bytes(),
        outbox_event_id,
        commit,
        node: *deps.local().issuer.node.as_bytes(),
        boot_epoch,
        scope: input.scope,
        actor: *principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        idempotency_digest: input.caller.actor_key_digest,
    };
    let req = material.request(&scope);
    let result = deps.block_on(create_tenant_user(
        deps.authority(),
        sealer,
        &req,
        &idem,
        move |ids| event.draft(ids),
    ));
    created_answer(result, input.scope, &material.secret, id, commit)
}

/// The 201 body (module docs, "Answer"). Its `Debug` is never derived: it holds the secret's text.
#[derive(serde::Serialize)]
struct CreatedBody<'a> {
    user_id: String,
    credential_id: String,
    access_key_id: &'a str,
    secret: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    secret_status: Option<&'static str>,
}

/// The dispatch answer to CP-019's create result: the secret (its text form) only when this request committed.
fn created_answer(
    result: Result<TenantUserCreated, nv_stx_errors::NvStxError>,
    scope: NamespaceScope,
    secret: &[u8; nv_stx_auth::s3cred::SECRET_LEN],
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    match result {
        Ok(c) => {
            // SEAM-07 INV-S3-39: neither the secret nor the access key ID is logged; the principal is not a secret
            tracing::info!(
                replayed = c.replayed,
                audit.partition = c.audit.partition,
                audit.commit_order = c.audit.commit_order,
                "SCC tenant user create: committed with its T1 audit row"
            );
            let text = nv_stx_auth::s3cred::secret_text(secret);
            // SEAM-14 INV-AUZ-42: a replay never carries a secret (none is stored for it)
            let secret_text = if c.replayed {
                None
            } else {
                core::str::from_utf8(&*text).ok()
            };
            let body = CreatedBody {
                user_id: c.principal.to_text(),
                credential_id: c.credential.to_text(),
                access_key_id: &c.access_key_id,
                secret: secret_text,
                secret_status: c.replayed.then_some("already_delivered"),
            };
            let Ok(bytes) = serde_json::to_vec(&body) else {
                tracing::error!("SCC tenant user create: the answer does not encode");
                return problem(err::ERR_INTERNAL, id);
            };
            DispatchResponse {
                status: 201,
                body: bytes,
                etag_revision: None,
                audit_ref: AuditRef {
                    stream: Some(profile_stream(scope)),
                    event_id: c.audit_event_id.to_vec(),
                    position: Some(Position::Outbox(OutboxPosition {
                        partition: u32::from(c.audit.partition),
                        commit_order: c.audit.commit_order,
                    })),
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
            // the code only: the error never carries the request's secret or access key ID
            tracing::info!(code = %e.code(), "SCC tenant user create refused by CP-019");
            problem(e.code(), id)
        }
    }
}

#[cfg(test)]
mod tests;
