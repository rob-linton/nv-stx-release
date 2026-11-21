//! S3.6 slice 1b (EN-D2-07): storage's answer to CP-023's forwarded `metadata.tenant.namespace.create` (SEAM-17
//! operation `tenants.namespaces.create`, `POST /v1/tenants/{tenant_id}/namespaces`), shaped as slice 1a's tenant
//! create ([`super::tenant_create`]): the request is checked, this process's audit boot epoch is required, the kernel
//! mints the NamespaceCreate grant over this instance's admission for the path's tenant and draws the namespace inside
//! that mint (`nv_stx_kernel::tenant_create::mint_namespace_create_grant`, the one product draw site), and CP-019
//! writes under the `NamespaceCreate` scope ([`nv_stx_cp_019_tikv_metadata::namespace_admin`]).
//!
//! - **Request.** The chain is exactly `[Tenant(t)]`, `t` a valid `TenantId` (the route's path, the only source of the
//!   tenant); fields 4, 9 and 14 are present ([`super::caller_of`]); there is no `If-Match`, path parameter or query;
//!   the body is the canonical encoding of `NamespaceCreateRequest` with only `name` set, a SEAM-02 `NamespaceName`. Any
//!   other byte (a tenant or namespace ID the client cannot choose) is `ERR_MALFORMED_MESSAGE` (CP-023 checks the JSON
//!   first and answers 422).
//! - **Decision** (the XO's ruling of 19 November 2026, option (b)). Exactly the tenant create's
//!   ([`super::tenant_create::decide`]): `decide_timed` for the System action `mgmt:tenants.namespaces.create`, held
//!   only by `system.super-admin`; only `ALLOW` creates. No new evaluator path: the tenant is the write's target, not
//!   the decision's scope. A tenant-home principal (the path's tenant's own root or admin included) is `AUZ_DENIED` by
//!   CP-019 before it is asked.
//! - **Answer.** 201 with the SEAM-03 `NamespaceOwnership` of the new namespace as its body (its ID, the tenant, the
//!   creation time, `Active`), revision 1 and the encoded T2 `AuditRef` of its event in the System administrative
//!   stream; a replay answers the stored namespace. An unknown tenant is the concealed 404, a held name 409
//!   `MD_NAMESPACE_NAME_TAKEN` (no ID echoed); `MD_AMBIGUOUS_COMMIT` carries the commit to reconcile by.

use nv_stx_auth::authz_evaluate::SystemEvaluateRequest;
use nv_stx_cp_019_tikv_metadata::namespace_admin::{
    NamespaceCreateAudit, NamespaceWritten, create_namespace,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::system_authz::SystemAuthzFacts;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::records::namespace_create::{
    NAMESPACE_OWNERSHIP_ACTIVE, NamespaceCreateRequest, NamespaceOwnership,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse, ScopeKind};
use nv_stx_types::id::TenantId;
use nv_stx_types::name::NamespaceName;
use prost::Message as _;

use super::tenant_create::{problem, system_t2_stream};
use super::{Caller, ProductHandler, boot_epoch_of, caller_of};

/// The inner create CP-023 may name (CP-019's allowlist).
pub(crate) const OP_NAMESPACE_CREATE: &str = "metadata.tenant.namespace.create";
/// The route's registry operation (SEAM-17), recorded in the AdminIdempotency record and the audit details.
pub(super) const OPERATION: &str = "tenants.namespaces.create";
/// The route's registry `audit_code` (the T2 event's `action`).
pub(super) const ACTION: u32 = 142;

/// A create request, checked before anything is minted, read or written.
#[derive(Debug)]
pub(super) struct CreateInput {
    pub(super) caller: Caller,
    pub(super) tenant: TenantId,
    pub(super) name: NamespaceName,
}

/// `request`'s [`CreateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE` for anything outside the module docs' "Request".
pub(super) fn create_input(request: &DispatchRequest) -> Result<CreateInput, ErrorCode> {
    let malformed = err::ERR_MALFORMED_MESSAGE;
    let [scope] = request.target_chain.as_slice() else {
        return Err(malformed);
    };
    if scope.kind != ScopeKind::Tenant as i32
        || request.if_match.is_some()
        || !request.path_params.is_empty()
        || !request.query.is_empty()
    {
        return Err(malformed);
    }
    // SEAM-14 INV-AUZ-15: the tenant is the path's (the chain), never a body field
    let tenant = <[u8; 16]>::try_from(scope.id.as_slice())
        .ok()
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or(malformed)?;
    let caller = caller_of(request).ok_or(malformed)?;
    let body = NamespaceCreateRequest::decode(request.body.as_slice()).map_err(|_| malformed)?;
    // SEAM-02 INV-DM-03: the name only, canonically encoded; any other field (an unknown one included, which prost
    // would skip) is refused, never read as a tenant or a namespace
    if body.encode_to_vec() != request.body {
        return Err(malformed);
    }
    let name = NamespaceName::parse(&body.name).map_err(|_| malformed)?;
    Ok(CreateInput {
        caller,
        tenant,
        name,
    })
}

/// Everything of the create's `mgt.tenant.namespace_created` event but what only the transaction knows (kind
/// `0x00070021`, T2).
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
    /// The unencoded event of the create `a`: actor the super administrator, target the new namespace (its namespace
    /// scope), details the tenant and the namespace; never the namespace's name.
    pub(super) fn event(
        &self,
        a: &NamespaceCreateAudit,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_TENANT_NAMESPACE_CREATED,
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
                    kind: proto::ScopeKind::Namespace as i32,
                    tenant_id: a.tenant.as_bytes().to_vec(),
                    namespace_id: a.namespace.as_bytes().to_vec(),
                    ..Default::default()
                }),
                resource_kind: "namespace".into(),
                resource_id: a.namespace.as_bytes().to_vec(),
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
                details: Some(Details::MgtTenantNamespaceCreated(
                    proto::MgtTenantNamespaceCreated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        tenant_id: a.tenant.as_bytes().to_vec(),
                        namespace_id: a.namespace.as_bytes().to_vec(),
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
        a: &NamespaceCreateAudit,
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
                "SCC namespace create: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// The dispatch answer to CP-019's result for a namespace of `tenant` (module docs, "Answer").
pub(super) fn create_answer(
    result: Result<NamespaceWritten, nv_stx_errors::NvStxError>,
    tenant: TenantId,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                replayed = w.replayed,
                audit.seq = w.audit_seq,
                "SCC namespace create: the namespace committed with its rows, T2 audit event and idempotency record"
            );
            let record = NamespaceOwnership {
                namespace_id: w.namespace.as_bytes().to_vec(),
                tenant_id: tenant.as_bytes().to_vec(),
                created_unix_ms: w.created_unix_ms,
                state: NAMESPACE_OWNERSHIP_ACTIVE,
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
            tracing::warn!(code = %e.code(), "SCC namespace create refused by CP-019");
            problem(e.code(), id)
        }
    }
}

impl ProductHandler {
    /// `metadata.tenant.namespace.create` (module docs).
    pub(super) fn namespace_create(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        use crate::scc_session::SessionResolveDeps as _;
        let input = match create_input(request) {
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
        // the System action (catalogue: super-admin only), the tenant create's decision path
        let Ok(action) = nv_stx_auth::catalogue::ACTION_TENANTS_NAMESPACES_CREATE
            .parse::<nv_stx_types::action::ActionId>()
        else {
            return problem(err::ERR_INTERNAL, id);
        };
        let deadline =
            match super::deadline_of(request.deadline_unix_ms, nv_stx_kernel_clock::read()) {
                Ok(d) => d,
                Err(code) => return problem(code, id),
            };
        let live = match crate::scc_session::SessionResolveDeps::live(self) {
            Ok(l) => l,
            Err(code) => return problem(code, id),
        };
        let mut entropy = crate::exec::entropy::OsEntropy::new();
        // SEAM-03 INV-MD-02: the scope comes from the kernel's grant over this instance's admission and the path's
        // tenant, never the request body; SEAM-02 INV-DM-03: the namespace is drawn inside that mint, never the client's
        let grant = match nv_stx_kernel::tenant_create::mint_namespace_create_grant(
            &live,
            &self.local,
            input.tenant,
            &mut entropy,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return problem(err::ERR_CONCEALED_NOT_FOUND, id);
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC namespace create: grant refused");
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
            tracing::error!("SCC namespace create: no CommitId or AuditEventId drawn");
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
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_namespace_create(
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
        let result = self.rt.block_on(create_namespace(
            self.authority.authority(),
            &md_scope,
            &input.name,
            &idem,
            move |facts: &SystemAuthzFacts| {
                super::tenant_create::decide(&rq, facts, now.as_ref(), root)
            },
            move |a| event.draft(a),
        ));
        create_answer(result, input.tenant, id, commit)
    }
}

#[cfg(test)]
mod tests;
