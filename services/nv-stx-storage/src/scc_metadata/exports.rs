//! S4.18 T5-1: storage's answers to CP-005's two export inner operations (host method 0x0101), each relayed by the agent
//! only inside its own route (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`). An export covers an inline,
//! unencrypted namespace's current objects (XO R6), logical and decoded (SEAM-24 §3.16), from a live snapshot with the
//! accepted source checkpoint as provenance (the SEAM-24 owner's ruling Q7(b)).
//!
//! **`metadata.backup.export`** (`POST /v1/namespaces/{namespace_id}/backups/{checkpoint_id}/export`, audit code 151),
//! in this order, each refusal before anything after it is read or written:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`, fields 4, 9 and 14 are present
//!    ([`super::caller_of`]), the body is `{"checkpoint_id"}` (unknown members refused) and a `CheckpointId` text; else
//!    `ERR_MALFORMED_MESSAGE`.
//! 2. **Audit boot epoch, admission, deadline** (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_DEADLINE_EXCEEDED`).
//! 3. **Owner.** CP-019's `read_backup_checkpoint` (the #2308 owner check, the Checkpoint under this namespace's key):
//!    a non-owner, another tenant's or namespace's checkpoint and an unknown one are the one concealed
//!    `ERR_CONCEALED_NOT_FOUND`. A checkpoint not `Accepted` is `ERR_FAILED_PREREQUISITE`. Then the checkpoint's policy by
//!    the policy routes' own read, and its Destination's `DevelopmentLoopback` profile (storage's development switch),
//!    which gives the export root `<bucket>/<prefix>/nvstx-exp/v1/<export_id>/` (`BAK_DESTINATION_NOT_QUALIFIED`).
//! 4. **IDs.** The ExportId (SEAM-24 §3.3: the kernel's, at export creation), the CommitId and the audit and outbox
//!    event IDs; never the request's.
//! 5. **Open.** CP-019's `open_export` under a `BackupTicket` scope of the kernel's grant on a live view: the `Export`
//!    snapshot lease at a fresh TSO, XO R6 (`ERR_FEATURE_PLANNED`, nothing written), a replay of the key answers the
//!    first export, else the ExportRecord `Open`, the `bak.export.started` T1 row and the 0x0B record commit together.
//!    The source checkpoint's retention and holds are never touched.
//! 6. **Start.** A new export is recorded for the session's `BeginExport` (`recovery_methods::export::OpenExports`) and
//!    the kernel's `Export` dispatch is sent on its own thread (`CheckpointStarter::start_export`); the route never
//!    waits for it.
//! 7. **Answer.** `202 {"export_id", "checkpoint_id", "snapshot_ts", "state": "open"}` (the TSO a decimal string) with
//!    the T1 row's AuditRef; a replay answers the same 202. `MD_AMBIGUOUS_COMMIT` carries the CommitId.
//!
//! **`metadata.backup.export_get`** (`GET …/backups/{checkpoint_id}/exports/{export_id}`, no audit): the request (fields
//! 4 and 14, body `{"checkpoint_id", "export_id"}`), admission and deadline, the same owner check through the path's
//! checkpoint, then the ExportRecord under this namespace's key, which must name that checkpoint; every refusal is the
//! one concealed `ERR_CONCEALED_NOT_FOUND` (a foreign checkpoint or export ID leaks nothing). Answered `200` with
//! [`view`].

use nv_stx_cp_019_tikv_metadata::backup_export::{ExportFacts, ExportRequest, OpenedExport};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{CheckpointAsk, PolicyAsk};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_errors::{ErrorCode, bak, err, md};
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::backup_state::{
    Checkpoint, CheckpointState, ExportRecord, ExportState,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupPolicyId, CheckpointId, CommitId, ExportId, OutboxEventId};
use nv_stx_types::principal::AuthorityScope;
use prost::Message as _;

use super::backups::store_code;
use super::{Caller, caller_of, chain_scope, deadline_of};
use crate::recovery_host::runs::CheckpointStarter;
use crate::recovery_methods::export::{ExportBinding, OpenExports};

/// The route's registry operation, recorded in the idempotency record and the audit details.
const OPERATION: &str = dispatch::OPERATION_BACKUPS_EXPORT;
/// The route's registry `audit_code` (xtask audit_codes CODES): the event's `action`.
pub(crate) const ACTION_BACKUPS_EXPORT: u32 = 151;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenBody {
    checkpoint_id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    checkpoint_id: String,
    export_id: String,
}

/// An export open's request, checked before anything is minted, read or written (module docs step 1).
struct OpenInput {
    scope: NamespaceScope,
    caller: Caller,
    checkpoint: CheckpointId,
}

fn open_input(request: &DispatchRequest) -> Result<OpenInput, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let caller = caller_of(request).ok_or(bad)?;
    let body: OpenBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let checkpoint = CheckpointId::parse_text(&body.checkpoint_id).map_err(|_| bad)?;
    Ok(OpenInput {
        scope,
        caller,
        checkpoint,
    })
}

/// The IDs one export open draws from the storage kernel (module docs step 4).
struct OpenIds {
    commit: CommitId,
    export: ExportId,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

fn draw_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Result<OpenIds, nv_stx_types::DomainError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{AuditEventKind, CommitKind, ExportKind, OutboxEventKind};
    Ok(OpenIds {
        commit: ids::mint::<Storage, CommitKind>(entropy)?,
        // SEAM-24 INV-BAK-03: the kernel issues the export's ID; CP-005 never selects it
        export: ids::mint::<Storage, ExportKind>(entropy)?,
        audit_event: *ids::mint::<Storage, AuditEventKind>(entropy)?.as_bytes(),
        outbox: ids::mint::<Storage, OutboxEventKind>(entropy)?,
    })
}

/// The SHA-256 of the canonical export scope this slice exports (every bucket, current versions): the audit row's
/// `scope_digest`.
pub(crate) fn scope_digest() -> [u8; 32] {
    let scope = nv_stx_backup::export::ExportScope {
        buckets: Vec::new(),
        versions: nv_stx_backup::export::VERSIONS_CURRENT,
    };
    nv_stx_backup::export::sha256(&scope.encode_to_vec())
}

/// Everything the open's `bak.export.started` row carries but what only the transaction knows (SEAM-18 §3.6).
pub(crate) struct ExportEvent {
    scope: NamespaceScope,
    node: [u8; 16],
    boot_epoch: u32,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    commit: CommitId,
    key_fingerprint: [u8; 8],
    idempotency_digest: Option<[u8; 32]>,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

impl ExportEvent {
    /// The T1 `audit.required` draft (partition 0) of the opened export `f`, of a namespace of `trust_class` at policy
    /// generation `policy_generation`, and its event ID.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
    pub(crate) fn draft(
        &self,
        f: &ExportFacts,
        trust_class: u32,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        let event = proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.audit_event.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::BAK_EXPORT_STARTED,
            stream: Some(super::profile_stream(self.scope)),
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
                scope: Some(super::namespace_scope(self.scope)),
                resource_kind: "backup_export".into(),
                resource_id: f.export.as_bytes().to_vec(),
            }),
            action: ACTION_BACKUPS_EXPORT,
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
                // SEAM-24 INV-BAK-10: identifiers and numbers only (§3.19: export ID, scope digest, counts, trust class)
                details: Some(Details::BakExportStarted(proto::BakExportStarted {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpCluster as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: u32::from(
                            nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                        ),
                        accepted_async: false,
                    }),
                    export_id: f.export.as_bytes().to_vec(),
                    checkpoint_id: f.checkpoint.as_bytes().to_vec(),
                    scope_digest: scope_digest().to_vec(),
                    buckets: 0,
                    trust_class,
                    snapshot_ts: f.snapshot_ts,
                    key_fingerprint: self.key_fingerprint.to_vec(),
                })),
            }),
            ..Default::default()
        };
        let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC backup export: the audit event was refused by its codec; nothing commits"
            );
            nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build()
        })?;
        Ok((
            OutboxEventDraft {
                event_id: self.outbox,
                class: nv_stx_metadata::outbox::EventClass::AuditRequired,
                partition: super::PROFILE_PARTITION,
                time_ns: self.occurred_unix_ns,
                commit_id: Some(self.commit),
                policy_generation,
                trace_id: None,
                data,
            },
            self.audit_event,
        ))
    }
}

/// CP-019 and the kernel behind the two operations (the product's is [`super::ProductHandler`]; tests script one).
pub(crate) trait ExportOps {
    /// Whether this instance's admission verifies now.
    fn admitted(&self) -> bool;
    /// The audit boot epoch (>= 1), `None` when the S1 spool did not open.
    fn boot_epoch(&self) -> Option<u32>;
    /// This node (the audit source).
    fn node(&self) -> [u8; 16];
    /// The owner's checkpoint `ask.checkpoint` of `ask.scope`, `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode>;
    /// The export root of export `export` under the owner's policy `ask.policy` (its Destination's loopback profile),
    /// `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer (`BAK_DESTINATION_NOT_QUALIFIED`).
    fn export_root(&self, ask: &PolicyAsk, export: ExportId) -> Result<Option<String>, ErrorCode>;
    /// CP-019's `open_export` of `req` in `scope` under a `BackupTicket` scope of the kernel's grant, self-marked with
    /// `commit`, before `deadline` (module docs step 5). Returns the answer and the namespace epoch the grant was minted
    /// at.
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn open_export(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: nv_stx_errors::Deadline,
        req: ExportRequest<'_>,
        audit: &ExportEvent,
    ) -> Result<(OpenedExport, NamespaceEpoch), MdError>;
    /// The ExportRecord `export` of `scope` now.
    ///
    /// # Errors
    /// The registered code to answer.
    fn export_record(
        &self,
        scope: NamespaceScope,
        export: ExportId,
    ) -> Result<Option<ExportRecord>, ErrorCode>;
}

/// A response with no problem document (the renderer refused even `ERR_INTERNAL`).
fn bare(status: u32) -> DispatchResponse {
    DispatchResponse {
        status,
        body: Vec::new(),
        etag_revision: None,
        audit_ref: Vec::new(),
    }
}

/// The problem document of `code` for request `id`.
fn refusal(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    tracing::info!(code = %code, "SCC backup export operation refused");
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or_else(|| bare(500))
}

/// The encoded AuditRef of the open's T1 row.
fn open_audit_ref(scope: NamespaceScope, o: &OpenedExport) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    AuditRef {
        stream: Some(super::profile_stream(scope)),
        event_id: o.audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(o.audit.partition),
            commit_order: o.audit.commit_order,
        })),
    }
    .encode_to_vec()
}

/// The kernel's `Export` dispatch request of `export`, and its dispatch IDs (the route's request is the export's
/// operation).
fn export_of(
    export: ExportId,
    request_id: &[u8; 16],
) -> Option<(
    Vec<u8>,
    nv_stx_extension_api::provider_channel::host::DispatchIds,
)> {
    let body = nv_stx_backup::wire::ExportRequest {
        export_id: export.as_bytes().to_vec(),
        operation_id: request_id.to_vec(),
    }
    .encode_to_vec();
    let ids = nv_stx_extension_api::provider_channel::host::DispatchIds::new(
        nv_stx_errors::ReconcileRef::Operation {
            operation_id: u128::from_be_bytes(*request_id),
        },
        [0; 32],
    )
    .ok()?;
    Some((body, ids))
}

/// The whole export open for `request` (module docs), with the kernel clock `clock` and the entropy `entropy`.
#[allow(
    clippy::too_many_arguments,
    reason = "the open's injected seams, as `backups::open`"
)]
pub(crate) fn open<O: ExportOps>(
    ops: &O,
    exports: &OpenExports,
    starter: Option<&dyn CheckpointStarter>,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
    entropy: &mut impl nv_stx_types::id::IdEntropy,
    occurred_unix_ns: i64,
) -> DispatchResponse {
    let input = match open_input(request) {
        Ok(i) => i,
        Err(code) => return refusal(code, id),
    };
    let Some(boot_epoch) = super::boot_epoch_of(ops.boot_epoch()) else {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    // SEAM-13 INV-ID-09: an instance whose admission does not verify now opens nothing
    if !ops.admitted() {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    }
    let deadline = match deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return refusal(code, id),
    };
    // SEAM-14 INV-AUZ-62: owner only, by the checkpoint read's own check; every refusal one concealed answer
    // (SEAM-20 INV-ERR-06): a foreign checkpoint ID and another tenant's namespace answer the same 404
    let ask = CheckpointAsk {
        scope: input.scope,
        principal: input.caller.principal,
        principal_state_generation: input.caller.principal_state_generation,
        checkpoint: input.checkpoint,
    };
    let ck = match ops.checkpoint(&ask) {
        Ok(Some(c)) => c,
        Ok(None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => return refusal(code, id),
    };
    if ck.state != CheckpointState::Accepted as i32 {
        return refusal(err::ERR_FAILED_PREREQUISITE, id);
    }
    let Some(policy) = <[u8; 16]>::try_from(ck.policy_id.as_slice())
        .ok()
        .and_then(|b| BackupPolicyId::from_bytes(b).ok())
    else {
        tracing::error!("SCC backup export: a Checkpoint row breaks its record rules");
        return refusal(err::ERR_INTERNAL, id);
    };
    let Ok(ids) = draw_ids(entropy) else {
        tracing::error!("SCC backup export: the kernel drew no IDs");
        return refusal(err::ERR_INTERNAL, id);
    };
    let pask = PolicyAsk {
        scope: input.scope,
        principal: input.caller.principal,
        principal_state_generation: input.caller.principal_state_generation,
        policy,
    };
    let export_root = match ops.export_root(&pask, ids.export) {
        Ok(Some(r)) => r,
        Ok(None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => return refusal(code, id),
    };
    let event = ExportEvent {
        scope: input.scope,
        node: ops.node(),
        boot_epoch,
        actor: *input.caller.principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        commit: ids.commit,
        key_fingerprint: input.caller.fingerprint,
        idempotency_digest: input.caller.actor_key_digest,
        audit_event: ids.audit_event,
        outbox: ids.outbox,
    };
    let idem = ProfileIdempotency {
        actor: input.caller.principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: OPERATION.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    let req = ExportRequest {
        export: ids.export,
        checkpoint: input.checkpoint,
        policy,
        export_root: &export_root,
        idem: &idem,
    };
    match ops.open_export(input.scope, ids.commit, deadline, req, &event) {
        Ok((o, epoch)) => {
            tracing::info!(
                export = %o.export.to_text(),
                replayed = o.replayed,
                audit.partition = o.audit.partition,
                audit.commit_order = o.audit.commit_order,
                "SCC backup export: the export is open with its T1 row and idempotency record"
            );
            // a replay answers the first export; its dispatch was started by the first request
            if !o.replayed {
                // SEAM-24 INV-BAK-03: the session's BeginExport serves only this export, in this namespace
                exports.insert(
                    o.export,
                    ExportBinding::new(
                        input.scope,
                        epoch,
                        policy,
                        o.checkpoint,
                        o.seq,
                        o.barrier_ts,
                        o.snapshot_ts,
                        export_root,
                    ),
                );
                match (starter, export_of(o.export, id)) {
                    (Some(s), Some((body, ids))) => {
                        s.start_export(body, ids);
                    }
                    (None, _) => tracing::warn!(
                        "SCC backup export: no recovery session wired; the export's lease ends it"
                    ),
                    (_, None) => {
                        tracing::error!("SCC backup export: no dispatch IDs for the export")
                    }
                }
            }
            let body = serde_json::json!({
                "export_id": o.export.to_text(),
                "checkpoint_id": o.checkpoint.to_text(),
                "snapshot_ts": o.snapshot_ts.to_string(),
                "state": "open",
            });
            DispatchResponse {
                status: 202,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: open_audit_ref(input.scope, &o),
            }
        }
        // SEAM-20 INV-ERR-13: an unknown outcome carries the commit identity to reconcile by
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT => {
            let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
                kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
                id: ids.commit.to_text(),
            };
            dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
                .unwrap_or_else(|| refusal(err::ERR_INTERNAL, id))
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "SCC backup export open refused");
            refusal(e.code(), id)
        }
    }
}

/// `request`'s owner ask and export; `Ok(None)` for a principal outside cluster authority (concealed).
fn get_input(request: &DispatchRequest) -> Result<Option<(CheckpointAsk, ExportId)>, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(bad)?;
    // SEAM-14 INV-AUZ-62: without the session's generation the owner check cannot run
    if request.principal_state_generation == 0 {
        return Err(bad);
    }
    let body: GetBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let checkpoint = CheckpointId::parse_text(&body.checkpoint_id).map_err(|_| bad)?;
    let export = ExportId::parse_text(&body.export_id).map_err(|_| bad)?;
    // SEAM-14 INV-AUZ-13: a node-authority principal is no tenant's root; the same answer as a non-owner
    if !matches!(principal.authority, AuthorityScope::Cluster(_)) {
        return Ok(None);
    }
    Ok(Some((
        CheckpointAsk {
            scope,
            principal: principal.principal,
            principal_state_generation: request.principal_state_generation,
            checkpoint,
        },
        export,
    )))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The public view of a held ExportRecord (module docs).
///
/// # Errors
/// `ERR_INTERNAL` for a row breaking its record rules.
pub(crate) fn view(r: &ExportRecord) -> Result<serde_json::Value, ErrorCode> {
    let id16 = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
    let export = id16(&r.export_id)
        .and_then(|b| ExportId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let ck = id16(&r.checkpoint_id)
        .and_then(|b| CheckpointId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let mut v = serde_json::json!({
        "export_id": export.to_text(),
        "checkpoint_id": ck.to_text(),
        "snapshot_ts": r.snapshot_ts.to_string(),
        "export_root": r.export_root,
    });
    match ExportState::try_from(r.state).map_err(|_| err::ERR_INTERNAL)? {
        ExportState::Open => v["state"] = "open".into(),
        ExportState::Completed => {
            let (Some(d), Some(n), Some(b)) = (r.manifest_digest.as_ref(), r.objects, r.bytes)
            else {
                return Err(err::ERR_INTERNAL);
            };
            v["state"] = "completed".into();
            v["manifest_digest"] = hex(d).into();
            v["objects"] = n.to_string().into();
            v["bytes"] = b.to_string().into();
        }
        ExportState::Failed => {
            v["state"] = "failed".into();
            v["code"] = r.code.clone().into();
        }
        ExportState::Unspecified => return Err(err::ERR_INTERNAL),
    }
    Ok(v)
}

/// The whole export get for `request` (module docs), with the kernel clock `clock`.
pub(crate) fn get<O: ExportOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let answer = (|| {
        let input = get_input(request)?;
        // SEAM-13 INV-ID-09: an instance whose admission does not verify now answers nothing
        if !ops.admitted() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        deadline_of(request.deadline_unix_ms, clock)?;
        let Some((ask, export)) = input else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        // SEAM-20 INV-ERR-06: a non-owner, a foreign checkpoint and a foreign export are one answer
        ops.checkpoint(&ask)?.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        let r = ops
            .export_record(ask.scope, export)?
            .filter(|r| r.checkpoint_id.as_slice() == ask.checkpoint.as_bytes())
            .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        view(&r).inspect_err(|_| {
            tracing::error!("SCC backup export get: an ExportRecord row breaks its record rules");
        })
    })();
    match answer {
        Ok(v) => DispatchResponse {
            status: 200,
            body: v.to_string().into_bytes(),
            etag_revision: None,
            audit_ref: Vec::new(),
        },
        Err(code) => refusal(code, id),
    }
}

/// The SEAM-24 trust class code of a namespace profile.
fn trust_class_code(p: &nv_stx_types::profile::NamespaceProfileRef) -> u32 {
    if matches!(
        p.trust_class,
        nv_stx_types::profile::TrustClass::ConfidentialNamespace
    ) {
        nv_stx_backup::export::TRUST_CLASS_CONFIDENTIAL_NAMESPACE
    } else {
        nv_stx_backup::export::TRUST_CLASS_TRUSTED_INFRASTRUCTURE
    }
}

impl super::ProductHandler {
    /// A `BackupTicket` scope of `scope` from the kernel's grant on a live view, its epoch, the namespace's trust class
    /// code and policy generation.
    fn export_scope(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        actor: Option<nv_stx_types::id::PrincipalId>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<
        (
            nv_stx_metadata::authority::MetadataScope,
            NamespaceEpoch,
            u32,
            u64,
        ),
        MdError,
    > {
        let fail = |c: ErrorCode| nv_stx_errors::NvStxError::builder(c).build();
        let live = self.live(scope).map_err(fail)?;
        let ns = live
            .namespace
            .as_ref()
            .ok_or_else(|| fail(err::ERR_CONCEALED_NOT_FOUND))?;
        let (trust, generation) = (trust_class_code(&ns.profile), ns.policy_generation.get());
        // SEAM-03 INV-MD-02: the scope comes only from the kernel's grant on the live view, never the request
        let grant = match nv_stx_kernel::authority::mint_backup_policy_grant(
            &live,
            &self.local,
            scope,
            deadline,
        ) {
            Ok(g) => g,
            Err(nv_stx_types::DomainError::ScopeMismatch) => {
                return Err(fail(err::ERR_CONCEALED_NOT_FOUND));
            }
            Err(e) => {
                tracing::warn!(refusal = ?e, "SCC backup export: grant refused");
                return Err(fail(err::ERR_DEPENDENCY_UNAVAILABLE));
            }
        };
        let epoch = grant.namespace_epoch();
        Ok((
            nv_stx_metadata::authority::MetadataScope::for_backup_ticket(grant, commit, actor),
            epoch,
            trust,
            generation,
        ))
    }
}

// The product's operations: CP-019 over the shared TiKV authority, the kernel's grant on the live view
impl ExportOps for super::ProductHandler {
    fn admitted(&self) -> bool {
        self.own.admitted_now().is_ok()
    }
    fn boot_epoch(&self) -> Option<u32> {
        self.boot_epoch
    }
    fn node(&self) -> [u8; 16] {
        *self.local.issuer.node.as_bytes()
    }
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode> {
        self.rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_backup_checkpoint(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map_err(|e| store_code(&e))
    }
    fn export_root(&self, ask: &PolicyAsk, export: ExportId) -> Result<Option<String>, ErrorCode> {
        let Some(v) = self
            .rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_backup_policy(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map_err(|e| store_code(&e))?
        else {
            return Ok(None);
        };
        // SEAM-24 INV-BAK-07: a DevelopmentLoopback destination this storage qualifies only
        let profile =
            crate::exec::repository_write::loopback(&v.destination, self.backup_development)
                .map_err(|_| bak::BAK_DESTINATION_NOT_QUALIFIED)?;
        Ok(Some(nv_stx_backup::export::export_root_of(
            &profile, export,
        )))
    }
    fn open_export(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: nv_stx_errors::Deadline,
        req: ExportRequest<'_>,
        audit: &ExportEvent,
    ) -> Result<(OpenedExport, NamespaceEpoch), MdError> {
        let (md_scope, epoch, trust, generation) =
            self.export_scope(scope, commit, Some(req.idem.actor), deadline)?;
        self.rt
            .block_on(
                self.authority
                    .authority()
                    .open_export(&md_scope, req, |f: &ExportFacts| {
                        audit.draft(f, trust, generation)
                    }),
            )
            .map(|o| (o, epoch))
    }
    fn export_record(
        &self,
        scope: NamespaceScope,
        export: ExportId,
    ) -> Result<Option<ExportRecord>, ErrorCode> {
        let commit = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut crate::exec::entropy::OsEntropy::new())
        .map_err(|e| nv_stx_errors::NvStxError::from(e).code())?;
        let deadline = nv_stx_errors::Deadline::after(
            std::time::Instant::now(),
            std::time::Duration::from_secs(10),
        );
        let (md_scope, ..) = self
            .export_scope(scope, commit, None, deadline)
            .map_err(|e| {
                if e.code() == err::ERR_CONCEALED_NOT_FOUND {
                    e.code()
                } else {
                    store_code(&e)
                }
            })?;
        self.rt
            .block_on(self.authority.authority().export_record(&md_scope, export))
            .map_err(|e| store_code(&e))
    }
}

impl super::ProductHandler {
    /// (S4.18 T5-1) The admitted `metadata.backup.export` (module docs).
    pub(crate) fn backup_export(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        open(
            self,
            &crate::recovery_methods::export::open_exports(),
            self.backups.as_deref(),
            id,
            request,
            nv_stx_kernel_clock::read(),
            &mut crate::exec::entropy::OsEntropy::new(),
            crate::exec::audit_s1::wall_ns(),
        )
    }

    /// (S4.18 T5-1) The admitted `metadata.backup.export_get` (module docs).
    pub(crate) fn backup_export_get(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        get(self, id, request, nv_stx_kernel_clock::read())
    }
}

#[cfg(test)]
#[path = "exports_tests.rs"]
mod tests;
