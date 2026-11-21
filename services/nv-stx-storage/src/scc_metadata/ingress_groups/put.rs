//! S5.8 slice 2 part E (WP-D4-08): CP-019's answer to CP-023's forwarded ingress-group write,
//! `metadata.ingress_group.put`, behind the same supervisor-channel checks and allowlist as the slice-1 read
//! ([`super::super::allowed`]). It serves `PUT S/ingress-groups/{ingress_group_id}` (SEAM-17 row
//! `system.ingress_groups.update`); CP-023 parses and validates the JSON body and sends the IngressGroup `0x0B` body
//! (`schema_id` 0x0340) it encodes.
//!
//! - **Input**, checked before anything is granted, read or written: `target_chain` exactly `[System(cluster)]` of this
//!   storage's verified cluster and `path_params` exactly `ingress_group_id`, as the read ([`super::target`]); fields 4,
//!   9 and 14 (`ERR_MALFORMED_MESSAGE` without them); `If-Match` required (`ERR_PRECONDITION_REQUIRED`; the agent
//!   answers 428 first, so this is defence in depth): `0` expects the group absent (create only), `r` its record
//!   revision; the body a canonical 0x0340 body naming the path's group (`ERR_MALFORMED_MESSAGE` otherwise: CP-023
//!   encodes it, a host defect).
//! - **Evaluation** (nv-stx7's approved design: storage is the evaluator). Storage runs the System decision itself for
//!   the dispatch's principal at field 14's generation, on the rows it reads under a RoleBindingRead grant the kernel
//!   mints for CP-023's write dispatch only (`mint_ingress_write_authz_read_grant`), and seals its `ALLOW` on one binding
//!   as the typed `SystemWriteAllow` ([`crate::scc_session::evaluate_system::decide_write`]). Only
//!   `system.infrastructure-admin` holds `mgmt:system.ingress_groups.write` (SEAM-14 ruling (a)). The refusals render
//!   as the tenant limits write's (`super_admin_answer`): `AUZ_DENIED`, `AUZ_POLICY_CHANGED`, `AUZ_TIME_UNTRUSTED`, or
//!   the dependency's code. The agent's own evaluate stays the edge gate. Trust basis: storage evaluates for the
//!   principal CP-023 relays (field 4, read once), so CP-023 is trusted for the caller's identity on this write, as on
//!   its other forwarded 0x0101 calls. The read grant feeds only `MetadataScope::for_role_binding_read`, never the
//!   write's transaction.
//! - **Write.** The kernel's `mint_ingress_groups_write_grant` consumes the allow (CP-023 under 0x0101 only, this
//!   cluster, the write action; deadline capped); the scope is `MetadataScope::for_ingress_groups_write` with the
//!   storage-minted CommitId and its audit scope `MetadataScope::for_admin_audit`; CP-019's `write_ingress_group` locks
//!   the principal's `0x04` and the granting `0x06`, compares and puts the `0x0B` row, and appends the
//!   `mgt.system.ingress_group_updated` event to the system's T2 administrative stream, all in one transaction. A
//!   mismatched `If-Match` is `ERR_REVISION_CONFLICT` (412) with nothing written.
//! - **Answer.** 200 with the stored body's canonical bytes (its server-owned `IngressRevision` set), the new record
//!   revision as the ETag revision, and the T2 `AuditRef` (head seq). `MD_AMBIGUOUS_COMMIT` carries the CommitId to
//!   reconcile by.

use std::io;

use nv_stx_cp_019_tikv_metadata::ingress_groups::{
    IngressGroupWritten, WriteIngressGroup, write_ingress_group,
};
use nv_stx_cp_019_tikv_metadata::system_authz::read_system_authz;
use nv_stx_errors::{ErrorCode, err};
use nv_stx_metadata::authority::MetadataScope;
use nv_stx_metadata::records::ingress_group::IngressGroup;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::scc::Origin;
use nv_stx_types::id::IngressGroupId;
use prost::Message as _;

use super::{origin_ref, problem, target};
use crate::scc_metadata::{Caller, caller_of};
use crate::scc_session::SessionResolveDeps;

/// One ingress group's write (S5.8 slice 2).
pub(crate) const OP_INGRESS_GROUP_PUT: &str = "metadata.ingress_group.put";

/// The route's registry operation (SEAM-17), the audit details' `operation_name`.
const OPERATION: &str = "system.ingress_groups.update";
/// The route's registry `audit_code` (SEAM-17; the T2 event's `action`).
pub(crate) const ACTION: u32 = 136;

/// A write's request, checked before anything is granted, read or written (module docs, "Input").
#[derive(Debug)]
pub(super) struct PutInput {
    pub(super) group: IngressGroupId,
    pub(super) caller: Caller,
    pub(super) expected_revision: u64,
    pub(super) body: IngressGroup,
}

/// `request`'s [`PutInput`] against this storage's `cluster`.
///
/// # Errors
/// As [`super::target`]; `ERR_MALFORMED_MESSAGE` without field 4, 9 or 14 or for a body that does not decode or names
/// another group; `ERR_PRECONDITION_REQUIRED` without `If-Match`.
pub(super) fn put_input(
    request: &DispatchRequest,
    cluster: Option<nv_stx_types::id::ClusterId>,
) -> Result<PutInput, ErrorCode> {
    let group = target(request, cluster)?;
    // fields 4, 9 and 14 (SEAM-17 §3.2.1): without them nothing is attributable or evaluated
    let caller = caller_of(request).ok_or(err::ERR_MALFORMED_MESSAGE)?;
    let expected_revision = request.if_match.ok_or(err::ERR_PRECONDITION_REQUIRED)?;
    // SEAM-03 INV-MD-38: the metadata crate's own codec (canonical form, every body rule), never a parse of storage's
    let body: IngressGroup = nv_stx_metadata::records::publication::decode_body(&request.body)
        .map_err(|_| err::ERR_MALFORMED_MESSAGE)?;
    if body.group_id.as_slice() != group.as_bytes().as_slice() {
        tracing::warn!("SCC ingress group write: the body names another group than the path");
        return Err(err::ERR_MALFORMED_MESSAGE);
    }
    Ok(PutInput {
        group,
        caller,
        expected_revision,
        body,
    })
}

/// The system's T2 administrative stream: partition 0 of the System Administrative scope (SEAM-18 §3.7).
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

fn system_scope() -> nv_stx_telemetry::audit::proto::TelemetryScope {
    use nv_stx_telemetry::audit::proto;
    proto::TelemetryScope {
        kind: proto::ScopeKind::System as i32,
        ..Default::default()
    }
}

/// Everything of the write's `mgt.system.ingress_group_updated` event but its revisions, which only the transaction
/// reads (kind 0x0007001D, T2, the system stream).
pub(super) struct IngressGroupEvent {
    pub(super) event_id: [u8; 16],
    pub(super) node: [u8; 16],
    /// The S1 spool's boot (>= 1), this process's audit `boot_epoch`.
    pub(super) boot_epoch: u32,
    pub(super) group: IngressGroupId,
    pub(super) actor: [u8; 16],
    pub(super) request_id: [u8; 16],
    pub(super) occurred_unix_ns: i64,
    /// The dispatch's `actor_key_digest`, the event's `idempotency_digest` (field 15) verbatim; `None` leaves it unset.
    pub(super) idempotency_digest: Option<[u8; 32]>,
}

impl IngressGroupEvent {
    /// The unencoded event of the record revision change `prior` → `next` (`created`): the revisions in field 16 and in
    /// the details, with the group's ID and nothing else of the body (no address, hostname or SNI; nv-stx3's ruling).
    pub(super) fn event(
        &self,
        prior: u64,
        next: u64,
        created: bool,
    ) -> nv_stx_telemetry::audit::proto::AuditEvent {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.event_id.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::MGT_SYSTEM_INGRESS_GROUP_UPDATED,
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
                resource_kind: "ingress_group".into(),
                resource_id: self.group.as_bytes().to_vec(),
            }),
            action: ACTION,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            // SEAM-18 INV-TEL-43: the old and new record revisions
            revisions: Some(proto::Revisions {
                old_revision: prior,
                new_revision: next,
            }),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(Details::MgtSystemIngressGroupUpdated(
                    proto::MgtSystemIngressGroupUpdated {
                        common: Some(proto::MgtCommon {
                            origin: proto::MgtOrigin::HttpCluster as i32,
                            operation_name: OPERATION.into(),
                            route_registry_version: u32::from(
                                nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                            ),
                            accepted_async: false,
                        }),
                        ingress_group_id: self.group.as_bytes().to_vec(),
                        prior_revision: prior,
                        new_revision: next,
                        created,
                    },
                )),
            }),
            ..Default::default()
        }
    }

    /// The T2 draft carrying the encoded event of `prior` → `next`, and its ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the SEAM-18 codec refuses the event (a wiring fault): nothing commits without its audit event.
    pub(super) fn draft(
        self,
        prior: u64,
        next: u64,
        created: bool,
    ) -> Result<
        (
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft,
            [u8; 16],
        ),
        nv_stx_errors::NvStxError,
    > {
        let data =
            nv_stx_telemetry::audit::encode(&self.event(prior, next, created)).map_err(|e| {
                tracing::error!(
                    err.reason = e.reason(),
                    "SCC ingress group write: the audit event was refused by its codec; nothing commits"
                );
                nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
            })?;
        Ok((
            nv_stx_cp_019_tikv_metadata::audit_t2::AdminAuditDraft::new(data),
            self.event_id,
        ))
    }
}

/// `metadata.ingress_group.put` (module docs), over `deps`, the kernel clock reading `clock` and this process's audit
/// `boot_epoch`.
pub(crate) fn answer<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: io::Result<nv_stx_kernel_clock::KernelClockReading>,
    boot_epoch: Option<u32>,
) -> DispatchResponse {
    let input = match put_input(request, deps.cluster()) {
        Ok(i) => i,
        Err(code) => return problem(code, id),
    };
    // SEAM-14 INV-AUZ-22: (nv-stx7's condition 1) the relayed caller is read once; this one value is the read grant's
    // subject, the evaluated principal (so the sealed allow's and the write's actor) and the audit event's actor
    let principal = input.caller.principal;
    // target() checked it against this storage's verified cluster
    let Some(cluster) = deps.cluster() else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let Some(boot_epoch) = boot_epoch.filter(|b| *b >= 1) else {
        return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    let deadline = match super::super::deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return problem(code, id),
    };
    let live = match deps.live() {
        Ok(l) => l,
        Err(code) => return problem(code, id),
    };
    let allow = match evaluate_system_write(
        deps,
        origin,
        id,
        &input.caller,
        nv_stx_auth::catalogue::ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
        cluster,
        deadline,
        &live,
    ) {
        Ok(a) => a,
        Err(r) => return r,
    };
    let grant = match nv_stx_kernel::authority::mint_ingress_groups_write_grant(
        &live,
        deps.local(),
        origin_ref(origin),
        allow,
        cluster,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return problem(err::ERR_CONCEALED_NOT_FOUND, id);
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC ingress group write: write grant refused");
            return problem(err::ERR_DEPENDENCY_UNAVAILABLE, id);
        }
    };
    // CommitId (0x0013) and AuditEventId (0x00A3) are the storage kernel's to mint (SEAM-02)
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
        tracing::error!("SCC ingress group write: no CommitId or AuditEventId drawn");
        return problem(err::ERR_INTERNAL, id);
    };
    let scope = MetadataScope::for_ingress_groups_write(grant, commit);
    let audit = match MetadataScope::for_admin_audit(&scope) {
        Ok(a) => a,
        Err(e) => return problem(e.code(), id),
    };
    let event = IngressGroupEvent {
        event_id: *audit_event.as_bytes(),
        node: *deps.local().issuer.node.as_bytes(),
        boot_epoch,
        group: input.group,
        actor: *principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns: crate::exec::audit_s1::wall_ns(),
        idempotency_digest: input.caller.actor_key_digest,
    };
    let result = deps.block_on(write_ingress_group(
        deps.authority(),
        &WriteIngressGroup {
            scope: &scope,
            audit: &audit,
            group: input.group,
            body: &input.body,
            expected_revision: input.expected_revision,
        },
        move |prior, next, created| event.draft(prior, next, created),
    ));
    written_answer(result, input.body, id, commit)
}

/// Storage's System decision of one forwarded write (module docs, "Evaluation"), shared by the ingress-group write and
/// (SEAM-06 §3.15.5) the time policy's change: the relayed `caller` (read once) is evaluated for `action` on `cluster`
/// at its field-14 generation, on the rows read under the kernel's evaluate read grant for CP-023's dispatch, and an
/// ALLOW on one binding is sealed as the typed allow the write's kernel mint consumes. Nothing is written.
///
/// # Errors
/// The refusal's problem answer: `ERR_MALFORMED_MESSAGE` (generation 0), `ERR_CONCEALED_NOT_FOUND` (not CP-023's
/// dispatch), `AUZ_DENIED`, `AUZ_POLICY_CHANGED`, `AUZ_TIME_UNTRUSTED`, `MD_QUORUM_UNAVAILABLE`,
/// `AUZ_DEPENDENCY_UNAVAILABLE`, `ERR_DEPENDENCY_UNAVAILABLE` or `ERR_INTERNAL`.
#[allow(clippy::too_many_arguments)]
pub(in crate::scc_metadata) fn evaluate_system_write<D: SessionResolveDeps>(
    deps: &D,
    origin: &Origin,
    id: &[u8; 16],
    caller: &Caller,
    action: &str,
    cluster: nv_stx_types::id::ClusterId,
    deadline: nv_stx_errors::Deadline,
    live: &D::Live,
) -> Result<nv_stx_types::context::SystemWriteAllow, DispatchResponse> {
    // SEAM-14 INV-AUZ-22: (nv-stx7's condition 1) the relayed caller is read once; this one value is the read grant's
    // subject and the evaluated principal (so the sealed allow's and the write's actor)
    let principal = caller.principal;
    let Some(generation) =
        nv_stx_types::generation::PrincipalStateGeneration::new(caller.principal_state_generation)
    else {
        return Err(problem(err::ERR_MALFORMED_MESSAGE, id));
    };
    let Ok(action) = action.parse::<nv_stx_types::action::ActionId>() else {
        return Err(problem(err::ERR_INTERNAL, id));
    };
    // SEAM-14 INV-AUZ-22: (nv-stx7's condition 1, approved design) storage evaluates the write itself, on the rows it
    // reads under a grant the kernel mints for CP-023's write dispatch only
    let read_grant = match nv_stx_kernel::authority::mint_ingress_write_authz_read_grant(
        live,
        deps.local(),
        origin_ref(origin),
        principal,
        deadline,
    ) {
        Ok(g) => g,
        Err(nv_stx_types::DomainError::ScopeMismatch) => {
            return Err(problem(err::ERR_CONCEALED_NOT_FOUND, id));
        }
        Err(e) => {
            tracing::warn!(refusal = ?e, "SCC system write: evaluate read grant refused");
            return Err(problem(err::ERR_DEPENDENCY_UNAVAILABLE, id));
        }
    };
    let read_scope = MetadataScope::for_role_binding_read(read_grant);
    let facts = match deps.block_on(read_system_authz(deps.authority(), &read_scope, principal)) {
        Ok(f) => f,
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC system write: the System bindings were not read");
            // quorum loss keeps its own code (SEAM-14 §6); everything else is the dependency's
            let code = if e.code() == nv_stx_errors::md::MD_QUORUM_UNAVAILABLE {
                e.code()
            } else {
                nv_stx_errors::auz::AUZ_DEPENDENCY_UNAVAILABLE
            };
            return Err(problem(code, id));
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
    crate::scc_session::evaluate_system::decide_write(&rq, &facts, now.as_ref()).map_err(|answer| {
        let code = super::super::limits::super_admin_answer(answer)
            .err()
            // decide_write never refuses with an allow
            .unwrap_or(nv_stx_errors::auz::AUZ_DENIED);
        tracing::warn!(code = %code, action = %rq.action.as_str(), "SCC system write: not allowed (nothing written, no audit)");
        problem(code, id)
    })
}

/// The dispatch answer to CP-019's write result (module docs, "Answer").
fn written_answer(
    result: Result<IngressGroupWritten, nv_stx_errors::NvStxError>,
    mut body: IngressGroup,
    id: &[u8; 16],
    commit: nv_stx_types::id::CommitId,
) -> DispatchResponse {
    use nv_stx_telemetry::audit::proto::{AuditRef, HeadPosition, audit_ref::Position};
    match result {
        Ok(w) => {
            tracing::info!(
                record_revision = w.revision,
                created = w.created,
                audit.seq = w.audit_seq,
                "SCC ingress group write: committed with its T2 audit event"
            );
            // the body as stored: its IngressRevision is the server's
            body.revision = w.ingress_revision;
            let Ok(bytes) = nv_stx_metadata::records::publication::encode_body(&body) else {
                // committed: the answer still carries the revision and the audit reference, never a failure
                tracing::error!("SCC ingress group write: the stored body does not re-encode");
                return problem(err::ERR_INTERNAL, id);
            };
            DispatchResponse {
                status: 200,
                body: bytes,
                etag_revision: Some(w.revision),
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
            tracing::info!(code = %e.code(), "SCC ingress group write refused by CP-019");
            problem(e.code(), id)
        }
    }
}

#[cfg(test)]
mod tests;
