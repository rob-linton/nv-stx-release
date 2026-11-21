//! S3.6 slice 1a (EN-D2-07): storage's answer to CP-023's forwarded `metadata.tenant.create` (SEAM-17 operation
//! `tenants.create`, `POST /v1/tenants`), shaped as the System grant's ([`super::system_role_binding`]): the request is
//! checked, this process's audit boot epoch is required, the kernel mints the TenantCreate grant over this instance's
//! admission and draws the tenant and its root inside that mint (`nv_stx_kernel::tenant_create`, the one product draw
//! site), and CP-019 writes under the `TenantCreate` scope ([`nv_stx_cp_019_tikv_metadata::tenant_admin`]).
//!
//! - **Request.** The chain is `[System(cluster)]` with this storage's own verified cluster (another is concealed);
//!   fields 4, 9 and 14 are present ([`super::caller_of`]); there is no `If-Match`, path parameter or query; the body
//!   is SEAM-03's `TenantRecord` encoding with only `name` set, a SEAM-02 `TenantName`. Any other field (an ID, a root,
//!   a state or generation the client cannot choose) or a name outside the rule is `ERR_MALFORMED_MESSAGE` (CP-023
//!   checks the name first and answers 422).
//! - **Decision** (`decide`, pure over CP-019's locked facts). `internal.auz.evaluate`'s decision (`decide_timed`) for
//!   `mgmt:tenants.create`, held only by `system.super-admin`: only `ALLOW` creates; anything else is the tenant limits
//!   write's mapping ([`super::limits::super_admin_answer`]: `AUZ_DENIED`, `AUZ_POLICY_CHANGED`, `AUZ_TIME_UNTRUSTED`,
//!   a dependency code). A tenant-home principal (any tenant's root) is `AUZ_DENIED` by CP-019 before it is asked.
//! - **Answer.** 201 with the SEAM-03 `TenantRecord` of the new tenant as its body (its ID, root, `Active`, generation
//!   1 and name), revision 1 and the encoded T2 `AuditRef` of its event in the System administrative stream; a replay
//!   answers the stored tenant with the request's name and no root (the `0x0B` record names only the tenant).
//!   `MD_AMBIGUOUS_COMMIT` carries the commit to reconcile by; any other refusal (`MD_TENANT_NAME_TAKEN` 409 among
//!   them) is its registered problem document.

use nv_stx_auth::authz_evaluate::SystemEvaluateRequest;
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts;
use nv_stx_cp_019_tikv_metadata::tenant_admin::{TenantCreateAudit, TenantWritten, create_tenant};
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::name::TenantName;
use prost::Message as _;

use super::{Caller, ProductHandler, boot_epoch_of, caller_of};

/// The inner create CP-023 may name (CP-019's allowlist).
pub(crate) const OP_TENANT_CREATE: &str = "metadata.tenant.create";
/// The route's registry operation (SEAM-17), recorded in the AdminIdempotency record and the audit details.
pub(super) const OPERATION: &str = "tenants.create";
/// The route's registry `audit_code` (the T2 event's `action`).
pub(super) const ACTION: u32 = 141;

/// A create request, checked before anything is minted, read or written.
#[derive(Debug)]
pub(super) struct CreateInput {
    pub(super) caller: Caller,
    pub(super) name: TenantName,
}

/// `request`'s [`CreateInput`] against this storage's `cluster`.
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything outside the module docs' "Request"; `ERR_DEPENDENCY_UNAVAILABLE` with no
/// verified cluster; `ERR_CONCEALED_NOT_FOUND` for another cluster's system scope.
pub(super) fn create_input(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<CreateInput, ErrorCode> {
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
    let t = TenantRecord::decode(request.body.as_slice()).map_err(|_| malformed)?;
    // SEAM-02 INV-DM-03: the name only; the IDs are the storage kernel's draw, never the client's
    let only = TenantRecord {
        name: t.name.clone(),
        ..TenantRecord::default()
    };
    if t != only {
        return Err(malformed);
    }
    let name = TenantName::parse(&t.name).map_err(|_| malformed)?;
    let cluster = cluster.ok_or(err::ERR_DEPENDENCY_UNAVAILABLE)?;
    // SEAM-03 INV-MD-02: the system scope is this storage's own cluster, from its verified catalog, never the request's
    if system.id.as_slice() != cluster.as_bytes() {
        tracing::warn!("SCC tenant create: a system scope of another cluster; concealed");
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    }
    Ok(CreateInput { caller, name })
}

/// The System scope as a stream scope.
fn system_scope() -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// The system's T2 administrative stream: partition 0 of its System scope (SEAM-18 §3.7); the namespace create's too.
pub(super) fn system_t2_stream() -> nv_stx_telemetry::audit::proto::AuditStreamRef {
    use nv_stx_telemetry::audit::proto;
    proto::AuditStreamRef {
        scope: Some(system_scope()),
        stream_kind: proto::StreamKind::T2 as i32,
        partition: nv_stx_metadata::admin_audit::T2_PARTITION
            .to_be_bytes()
            .to_vec(),
    }
}

/// Everything of the create's `mgt.tenant.created` event but what only the transaction knows (kind `0x00070020`, T2).
pub(super) struct CreateEvent {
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

impl CreateEvent {
    /// The unencoded event of the create `a`: actor the super administrator, target the new tenant (its tenant scope),
    /// details the tenant and its root; never the tenant's name.
    pub(super) fn event(
        &self,
        a: &TenantCreateAudit,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_TENANT_CREATED,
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
                scope: Some(proto::TelemetryScope {
                    kind: proto::ScopeKind::Tenant as i32,
                    tenant_id: a.tenant.as_bytes().to_vec(),
                    ..Default::default()
                }),
                resource_kind: "tenant".into(),
                resource_id: a.tenant.as_bytes().to_vec(),
            }),
            action: ACTION,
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
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtTenantCreated(proto::MgtTenantCreated {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpCluster as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: u32::from(
                            nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                        ),
                        accepted_async: false,
                    }),
                    tenant_id: a.tenant.as_bytes().to_vec(),
                    root_principal_id: a.root.as_bytes().to_vec(),
                })),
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
        a: &TenantCreateAudit,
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
                "SCC tenant create: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

pub(super) fn problem(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or(DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        })
}

/// The dispatch answer to CP-019's result for a tenant named `name` (module docs, "Answer").
pub(super) fn create_answer(
    result: Result<TenantWritten, nv_stx_errors::NvStxError>,
    name: &TenantName,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                replayed = w.replayed,
                audit.seq = w.audit_seq,
                "SCC tenant create: the tenant committed with its root, T2 audit event and idempotency record"
            );
            let record = TenantRecord {
                tenant_id: w.tenant.as_bytes().to_vec(),
                root_principal: w.root.map_or_else(Vec::new, |r| r.as_bytes().to_vec()),
                state: TENANT_ACTIVE,
                state_generation: 1,
                name: name.as_str().to_owned(),
            };
            DispatchResponse {
                status: 201,
                body: record.encode_to_vec(),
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
            tracing::warn!(code = %e.code(), "SCC tenant create refused by CP-019");
            problem(e.code(), id)
        }
    }
}

/// The create's SEAM-14 decision over CP-019's locked `facts` (module docs, "Decision"): `Ok` only on `ALLOW`.
pub(super) fn decide(
    rq: &SystemEvaluateRequest,
    facts: &SystemAuthzFacts,
    now: Option<&nv_stx_auth::cluster_session::wire::ServedTime>,
    root: Option<nv_stx_types::id::PrincipalId>,
) -> Result<(), ErrorCode> {
    // SEAM-14 INV-AUZ-22: only an explicit allow creates a tenant
    super::limits::super_admin_answer(crate::scc_session::evaluate_system::decide_timed(
        rq, facts, now, root,
    ))
}

impl ProductHandler {
    /// `metadata.tenant.create` (module docs).
    pub(super) fn tenant_create(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        let input = match create_input(request, self.cluster()) {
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
        let Ok(action) =
            nv_stx_auth::catalogue::ACTION_TENANTS_CREATE.parse::<nv_stx_types::action::ActionId>()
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
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over this instance's admission, never the
        // request; SEAM-02 INV-DM-03: the tenant and its root are drawn inside that mint, never the client's
        let grant = match nv_stx_kernel::tenant_create::mint_tenant_create_grant(
            &live,
            &self.local,
            &mut entropy,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return problem(err::ERR_CONCEALED_NOT_FOUND, id);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC tenant create: grant refused");
                return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
            }
        };
        // CommitId (0x0013) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
        let ids = (
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::CommitKind>(
                &mut entropy,
            ),
            nv_stx_kernel::ids::mint::<nv_stx_kernel::ids::Storage, nv_stx_types::id::AuditEventKind>(
                &mut entropy,
            ),
        );
        let (Ok(commit), Ok(audit_event)) = ids else {
            tracing::error!("SCC tenant create: no CommitId or AuditEventId drawn");
            return problem(err::ERR_INTERNAL, id);
        };
        let event = CreateEvent {
            event_id: *audit_event.as_bytes(),
            node: *self.local.issuer.node.as_bytes(),
            boot_epoch,
            actor: *input.caller.principal.as_bytes(),
            request_id: *id,
            occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
            idempotency_digest: input.caller.actor_key_digest,
        };
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_tenant_create(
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
        let result = self.rt.block_on(create_tenant(
            self.authority.authority(),
            &md_scope,
            &input.name,
            &idem,
            move |facts: &SystemAuthzFacts| decide(&rq, facts, now.as_ref(), root),
            move |a| event.draft(a),
        ));
        create_answer(result, &input.name, id, commit)
    }
}

#[cfg(test)]
mod tests;
