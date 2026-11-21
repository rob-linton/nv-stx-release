//! S4.18 T2-1d-3b: storage's answers to CP-005's two backup inner operations (host method 0x0101), each relayed by the
//! agent only inside its own route (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`). Backups cover
//! every namespace as a Full; encrypted objects are copied as ciphertext and the key versions they need are kept while
//! the backup is held; backup encryption is not offered (policies are explicit none); a namespace with superseding key
//! envelopes (0x26) is refused until their codec exists.
//!
//! **`metadata.backup.open`** (`POST /v1/namespaces/{namespace_id}/backups`, audit code 118), in this order, each
//! refusal before anything after it is read or written:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`, fields 4, 9 and 14 are present
//!    ([`super::caller_of`]), the body is `{"policy_id"}` with unknown members refused and a `BackupPolicyId` text;
//!    else `ERR_MALFORMED_MESSAGE`.
//! 2. **Audit boot epoch, admission, deadline** (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_DEADLINE_EXCEEDED`).
//! 3. **Owner.** The policy routes' authz: CP-019's `read_backup_policy` (the namespace stand-in, the #2308 owner check,
//!    the policy under this namespace's key, cp-005's Destination). A non-owner, a stale session, another namespace's
//!    policy and an unknown one are the one concealed `ERR_CONCEALED_NOT_FOUND`; nothing is opened.
//! 4. **IDs.** The ticket's `ck`/`bt` from the kernel (`mint_ticket_ids`), the CommitId and the audit and outbox event
//!    IDs; never the request's.
//! 5. **Open.** CP-019's `open_backup_ticket` under a `BackupTicket` scope of the kernel's grant on a live view
//!    ([`BackupOps::open_ticket`]): XO R6 (a live `0x22`, a non-`none` `0xC0`, any `0xC1`) is `ERR_FEATURE_PLANNED` with
//!    nothing written; a replay of the key answers the first ticket; the ticket, its Checkpoint `Open` row, the
//!    `bak.checkpoint.opened` T1 row and the 0x0B record commit together.
//! 6. **Start.** The opened ticket is recorded for the session's `OpenCheckpoint` ([`CheckpointStarter::opened`]) and,
//!    for a new open only, `BuildCheckpoint` is sent on its own thread ([`CheckpointStarter::start`]); the route never
//!    waits for the build.
//! 7. **Answer.** `202 {"checkpoint_id", "seq", "kind": "full", "barrier_ts", "state": "open"}` (u64s as decimal
//!    strings) with the T1 row's AuditRef; a replay answers the same 202. Another open ticket of the policy is
//!    answered `ERR_REVISION_CONFLICT` (412, nothing written, the open checkpoint logged): `BAK_CHECKPOINT_OPEN` is no
//!    registered code (SEAM-20), so the registered code of its class answers, as `crate::recovery_methods` answers
//!    §6.1 names. `MD_AMBIGUOUS_COMMIT` carries the CommitId.
//! 8. **A stranded ticket** (S4.18, XO 21 Nov: a node lost or restarted mid-build leaves its ticket open, and no other
//!    node can close it). On `Busy`, before answering 412, the kernel asks CP-019 to abandon that open ticket for
//!    expiry (`AbandonCause::Expired`, [`BackupOps::abandon_expired`]): CP-019 abandons it only once its snapshot lease
//!    no longer protects its barrier (`BAK_SNAPSHOT_FENCED`, the `bak.checkpoint.abandoned` row, actor
//!    `nv-stx-storage`, under its own CommitId) and answers `StillLeased` otherwise. `Abandoned` or `NotOpen` (another
//!    node closed it first) retries the open ONCE with the same request and IDs (the first open wrote nothing);
//!    `StillLeased`, a failed abandon and a second `Busy` answer the 412 above. Two nodes racing it get one 202: the
//!    ticket is one compare-and-set row.
//!
//! **`metadata.backup.get`** (`GET /v1/namespaces/{namespace_id}/backups/{checkpoint_id}`, no audit): the request
//! (fields 4 and 14, body `{"checkpoint_id"}`), admission and deadline, then CP-019's `read_backup_checkpoint` (the
//! same owner check first, the Checkpoint row under this namespace's key; every refusal the one concealed
//! `ERR_CONCEALED_NOT_FOUND`), answered `200` with the row's held fields ([`view`]). A store failure is
//! `AUZ_DEPENDENCY_UNAVAILABLE`, quorum loss `MD_QUORUM_UNAVAILABLE`; never not-found.

use nv_stx_cp_019_tikv_metadata::backup_ticket::{
    AbandonCause, ClosedFacts, OpenFacts, TicketClose, TicketOpen, TicketRequest,
};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{CheckpointAsk, PolicyAsk};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::backup_state::{Checkpoint, CheckpointState, KIND_FULL};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{BackupPolicyId, CheckpointId, CommitId, OutboxEventId};
use nv_stx_types::principal::AuthorityScope;

use super::{Caller, caller_of, chain_scope, deadline_of};
use crate::recovery_host::runs::CheckpointStarter;

/// The forwarding provider admitted to name both operations.
pub(crate) const CP_005: &str = super::backup_policy::CP_005;
/// The route's registry operation (SEAM-17 API-B21), recorded in the idempotency record and the audit details.
const OPERATION: &str = dispatch::OPERATION_BACKUPS_CREATE;
/// The route's registry `audit_code` (SEAM-17; xtask audit_codes CODES): the event's `action`.
pub(crate) const ACTION_BACKUPS_CREATE: u32 = 118;
/// The SEAM-24 checkpoint kind code of a `Full` (the audit details' `kind`).
const KIND_CODE_FULL: u32 = 1;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct OpenBody {
    policy_id: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct GetBody {
    checkpoint_id: String,
}

/// An open's request, checked before anything is minted, read or written (module docs step 1).
pub(crate) struct OpenInput {
    pub(crate) scope: NamespaceScope,
    caller: Caller,
    pub(crate) policy: BackupPolicyId,
}

/// `request`'s [`OpenInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn open_input(request: &DispatchRequest) -> Result<OpenInput, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let caller = caller_of(request).ok_or(bad)?;
    let body: OpenBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let policy = BackupPolicyId::parse_text(&body.policy_id).map_err(|_| bad)?;
    Ok(OpenInput {
        scope,
        caller,
        policy,
    })
}

/// The IDs one open draws from the storage kernel (module docs step 4).
pub(crate) struct OpenIds {
    pub(crate) commit: CommitId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) attempt: nv_stx_types::id::BackupAttemptId,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

fn draw_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Result<OpenIds, nv_stx_types::DomainError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{AuditEventKind, CommitKind, OutboxEventKind};
    // SEAM-24 INV-BAK-03: the kernel issues the ticket's IDs; CP-005 never selects them
    let (checkpoint, attempt) = nv_stx_kernel::protection::recovery::mint_ticket_ids(entropy)?;
    Ok(OpenIds {
        commit: ids::mint::<Storage, CommitKind>(entropy)?,
        checkpoint,
        attempt,
        audit_event: *ids::mint::<Storage, AuditEventKind>(entropy)?.as_bytes(),
        outbox: ids::mint::<Storage, OutboxEventKind>(entropy)?,
    })
}

/// Everything the open's `bak.checkpoint.opened` row carries but what only the transaction knows (SEAM-18 §3.6).
pub(crate) struct OpenEvent {
    scope: NamespaceScope,
    node: [u8; 16],
    boot_epoch: u32,
    actor: [u8; 16],
    request_id: [u8; 16],
    occurred_unix_ns: i64,
    commit: CommitId,
    policy: BackupPolicyId,
    key_fingerprint: [u8; 8],
    idempotency_digest: Option<[u8; 32]>,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

impl OpenEvent {
    /// The T1 `audit.required` draft (partition 0) of the opened ticket `f`, in a namespace at policy generation
    /// `policy_generation`, and its event ID (CP-019's `TicketAudit`).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
    pub(crate) fn draft(
        &self,
        f: &OpenFacts,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
            audit_source::Source, mode_stamp::Mode,
        };
        let event = proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.audit_event.to_vec(),
            kind_code: nv_stx_telemetry::audit::kinds::BAK_CHECKPOINT_OPENED,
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
                resource_kind: "backup_checkpoint".into(),
                resource_id: f.checkpoint.as_bytes().to_vec(),
            }),
            action: ACTION_BACKUPS_CREATE,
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
                details: Some(Details::BakCheckpointOpened(proto::BakCheckpointOpened {
                    common: Some(proto::MgtCommon {
                        origin: proto::MgtOrigin::HttpCluster as i32,
                        operation_name: OPERATION.into(),
                        route_registry_version: u32::from(
                            nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION,
                        ),
                        accepted_async: false,
                    }),
                    checkpoint_id: f.checkpoint.as_bytes().to_vec(),
                    policy_id: self.policy.as_bytes().to_vec(),
                    seq: f.seq,
                    kind: KIND_CODE_FULL,
                    barrier_ts: f.barrier_ts,
                    key_fingerprint: self.key_fingerprint.to_vec(),
                })),
            }),
            ..Default::default()
        };
        let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC backup open: the audit event was refused by its codec; nothing commits"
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
pub(crate) trait BackupOps {
    /// Whether this instance's admission verifies now.
    fn admitted(&self) -> bool;
    /// The audit boot epoch (>= 1), `None` when the S1 spool did not open.
    fn boot_epoch(&self) -> Option<u32>;
    /// This node (the audit source).
    fn node(&self) -> [u8; 16];
    /// The owner's policy `ask.policy` of `ask.scope` (module docs step 3): its generation, `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn owned_policy(&self, ask: &PolicyAsk) -> Result<Option<u64>, ErrorCode>;
    /// CP-019's `open_backup_ticket` of `req` in `scope` under a `BackupTicket` scope of the kernel's grant, self-marked
    /// with `commit`, before `deadline` (module docs step 5); `audit` is given the open's facts and the namespace's
    /// policy generation. Returns the answer and the namespace epoch the grant was minted at.
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn open_ticket(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: nv_stx_errors::Deadline,
        req: TicketRequest<'_>,
        audit: &OpenEvent,
    ) -> Result<(TicketOpen, NamespaceEpoch), MdError>;
    /// The owner's checkpoint `ask.checkpoint` of `ask.scope`, `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn checkpoint(&self, ask: &CheckpointAsk) -> Result<Option<Checkpoint>, ErrorCode>;
    /// CP-019's `abandon_backup_ticket` of `ask.checkpoint`, `ask.policy`'s open ticket, for expiry
    /// (`AbandonCause::Expired`) under a `BackupTicket` scope of the kernel's grant self-marked with a fresh CommitId
    /// (module docs step 8).
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn abandon_expired(&self, ask: &Stranded) -> Result<TicketClose, MdError>;
}

/// A policy's open ticket the open found (module docs step 8), and the facts of its abandon's audit row.
pub(crate) struct Stranded {
    pub(crate) scope: NamespaceScope,
    pub(crate) deadline: nv_stx_errors::Deadline,
    pub(crate) policy: BackupPolicyId,
    pub(crate) checkpoint: CheckpointId,
    pub(crate) boot_epoch: u32,
    pub(crate) now_ns: i64,
}

/// Module docs step 8: whether `ask`'s ticket is closed (abandoned for expiry now, or already closed), so the open is
/// retried once.
fn closed_stranded<O: BackupOps>(ops: &O, ask: &Stranded) -> bool {
    // SEAM-24 INV-BAK-05: an expired snapshot lease ends the attempt; CP-019 abandons only a ticket whose lease no
    // longer protects its barrier, so a live build is never cut
    match ops.abandon_expired(ask) {
        Ok(TicketClose::Abandoned { audit }) => {
            tracing::warn!(
                open = %ask.checkpoint.to_text(),
                audit.partition = audit.partition,
                audit.commit_order = audit.commit_order,
                "SCC backup open: the policy's open checkpoint had no snapshot lease left (its build was lost); \
                 abandoned, the open is retried once"
            );
            true
        }
        Ok(TicketClose::NotOpen) => {
            tracing::info!(
                open = %ask.checkpoint.to_text(),
                "SCC backup open: the policy's open checkpoint was closed meanwhile; the open is retried once"
            );
            true
        }
        Ok(TicketClose::StillLeased) => false,
        Err(e) => {
            tracing::warn!(
                code = %e.code(),
                open = %ask.checkpoint.to_text(),
                "SCC backup open: the expiry abandon of the policy's open checkpoint failed; refused"
            );
            false
        }
    }
}

/// The CP-019 read failure as these operations answer it.
pub(crate) fn store_code(e: &nv_stx_errors::NvStxError) -> ErrorCode {
    let c = e.code();
    if c == md::MD_QUORUM_UNAVAILABLE || c == auz::AUZ_DEPENDENCY_UNAVAILABLE {
        return c;
    }
    tracing::warn!(code = %c, "SCC backup read: the store did not read; refused");
    auz::AUZ_DEPENDENCY_UNAVAILABLE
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
    tracing::info!(code = %code, "SCC backup operation refused");
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or_else(|| bare(500))
}

/// The encoded AuditRef of the open's T1 row.
fn open_audit_ref(
    scope: NamespaceScope,
    o: &nv_stx_cp_019_tikv_metadata::backup_ticket::OpenedTicket,
) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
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

/// The `BuildCheckpoint` request of the opened `policy` at `generation`, and its dispatch IDs (the route's request
/// is the on-demand backup's operation, SEAM-24 §3.6).
fn build_of(
    policy: BackupPolicyId,
    generation: u64,
    request_id: &[u8; 16],
) -> Option<(
    Vec<u8>,
    nv_stx_extension_api::provider_channel::host::DispatchIds,
)> {
    use prost::Message as _;
    let body = nv_stx_backup::wire::BuildCheckpointRequest {
        policy: policy.as_bytes().to_vec(),
        policy_generation: generation,
        force_full: false,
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

/// The whole open for `request` (module docs), with the kernel clock `clock` and the entropy `entropy`.
pub(crate) fn open<O: BackupOps>(
    ops: &O,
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
    // SEAM-14 INV-AUZ-62: owner only, by the policy routes' own check; every refusal one concealed answer (INV-ERR-06)
    let ask = PolicyAsk {
        scope: input.scope,
        principal: input.caller.principal,
        principal_state_generation: input.caller.principal_state_generation,
        policy: input.policy,
    };
    let generation = match ops.owned_policy(&ask) {
        Ok(Some(g)) => g,
        Ok(None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => return refusal(code, id),
    };
    let Ok(ids) = draw_ids(entropy) else {
        tracing::error!("SCC backup open: the kernel drew no IDs");
        return refusal(err::ERR_INTERNAL, id);
    };
    let event = OpenEvent {
        scope: input.scope,
        node: ops.node(),
        boot_epoch,
        actor: *input.caller.principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        commit: ids.commit,
        policy: input.policy,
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
    let req = TicketRequest {
        policy: input.policy,
        checkpoint: ids.checkpoint,
        attempt: ids.attempt,
        idem: &idem,
    };
    let mut answer = ops.open_ticket(input.scope, ids.commit, deadline, req, &event);
    if let Ok((TicketOpen::Busy { open }, _)) = &answer {
        let stranded = Stranded {
            scope: input.scope,
            deadline,
            policy: input.policy,
            checkpoint: *open,
            boot_epoch,
            now_ns: occurred_unix_ns,
        };
        if closed_stranded(ops, &stranded) {
            // module docs step 8: once, with the same request and IDs (the busy open wrote nothing)
            answer = ops.open_ticket(input.scope, ids.commit, deadline, req, &event);
        }
    }
    match answer {
        Ok((TicketOpen::Opened(o), epoch)) => {
            tracing::info!(
                seq = o.seq,
                replayed = o.replayed,
                audit.partition = o.audit.partition,
                audit.commit_order = o.audit.commit_order,
                "SCC backup open: the checkpoint ticket is open with its T1 row and idempotency record"
            );
            if let Some(s) = starter {
                // SEAM-24 INV-BAK-03: CP-005's OpenCheckpoint adopts only this ticket, in this namespace
                s.opened(input.policy, input.scope, epoch);
                // a replay answers the first ticket; its build was started by the first request
                if !o.replayed {
                    match build_of(input.policy, generation, id) {
                        Some((body, ids)) => {
                            s.start(body, ids);
                        }
                        None => tracing::error!("SCC backup open: no dispatch IDs for the build"),
                    }
                }
            } else {
                tracing::warn!(
                    "SCC backup open: no recovery session wired; the ticket's lease ends it"
                );
            }
            let body = serde_json::json!({
                "checkpoint_id": o.checkpoint.to_text(),
                "seq": o.seq.to_string(),
                "kind": "full",
                "barrier_ts": o.barrier_ts.to_string(),
                "state": "open",
            });
            DispatchResponse {
                status: 202,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: open_audit_ref(input.scope, &o),
            }
        }
        Ok((TicketOpen::Busy { open }, _)) => {
            // SEAM-24 INV-BAK-03: one open ticket per policy; nothing written. BAK_CHECKPOINT_OPEN is unregistered:
            // its class's registered code answers (module docs step 7)
            tracing::info!(
                bak_code = "BAK_CHECKPOINT_OPEN",
                open = %open.to_text(),
                "SCC backup open: another checkpoint of the policy is open; refused"
            );
            refusal(err::ERR_REVISION_CONFLICT, id)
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
            tracing::warn!(code = %e.code(), "SCC backup open refused");
            refusal(e.code(), id)
        }
    }
}

/// `request`'s [`CheckpointAsk`]; `Ok(None)` for a principal outside cluster authority (concealed).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn get_input(request: &DispatchRequest) -> Result<Option<CheckpointAsk>, ErrorCode> {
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
    // SEAM-14 INV-AUZ-13: a node-authority principal is no tenant's root; the same answer as a non-owner
    if !matches!(principal.authority, AuthorityScope::Cluster(_)) {
        return Ok(None);
    }
    Ok(Some(CheckpointAsk {
        scope,
        principal: principal.principal,
        principal_state_generation: request.principal_state_generation,
        checkpoint,
    }))
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The public view of a held Checkpoint row (module docs).
///
/// # Errors
/// `ERR_INTERNAL` for a row breaking its record rules (an unknown state, a kind other than `Full`, no barrier).
pub(crate) fn view(c: &Checkpoint) -> Result<serde_json::Value, ErrorCode> {
    let ck = <[u8; 16]>::try_from(c.checkpoint_id.as_slice())
        .ok()
        .and_then(|b| CheckpointId::from_bytes(b).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let barrier_ts = c
        .barrier
        .as_ref()
        .map(|b| b.barrier_ts)
        .ok_or(err::ERR_INTERNAL)?;
    if c.kind != KIND_FULL {
        return Err(err::ERR_INTERNAL);
    }
    let mut v = serde_json::json!({
        "checkpoint_id": ck.to_text(),
        "seq": c.seq.to_string(),
        "kind": "full",
        "barrier_ts": barrier_ts.to_string(),
    });
    let state = CheckpointState::try_from(c.state).map_err(|_| err::ERR_INTERNAL)?;
    match state {
        CheckpointState::Open => v["state"] = "open".into(),
        CheckpointState::Accepted => {
            v["state"] = "accepted".into();
            let (Some(d), Some(ts)) = (c.manifest_digest.as_ref(), c.accepted_commit_ts) else {
                return Err(err::ERR_INTERNAL);
            };
            v["manifest_digest"] = hex(d).into();
            v["accepted_commit_ts"] = ts.to_string().into();
        }
        CheckpointState::Rejected => {
            v["state"] = "rejected".into();
            v["code"] = c.code.clone().into();
        }
        CheckpointState::Abandoned => {
            v["state"] = "abandoned".into();
            v["code"] = c.code.clone().into();
        }
        CheckpointState::Unspecified => return Err(err::ERR_INTERNAL),
    }
    Ok(v)
}

/// The whole get for `request` (module docs), with the kernel clock `clock`.
pub(crate) fn get<O: BackupOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let answer = (|| {
        let ask = get_input(request)?;
        // SEAM-13 INV-ID-09: an instance whose admission does not verify now answers nothing
        if !ops.admitted() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        deadline_of(request.deadline_unix_ms, clock)?;
        let Some(ask) = ask else {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        };
        // SEAM-20 INV-ERR-06: missing, another namespace's and not the owner's are one answer
        let c = ops.checkpoint(&ask)?.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        view(&c).inspect_err(|_| {
            tracing::error!("SCC backup get: a Checkpoint row breaks its record rules");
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

// The product's operations: CP-019 over the shared TiKV authority, the kernel's grant on the live view
impl BackupOps for super::ProductHandler {
    fn admitted(&self) -> bool {
        self.own.admitted_now().is_ok()
    }
    fn boot_epoch(&self) -> Option<u32> {
        self.boot_epoch
    }
    fn node(&self) -> [u8; 16] {
        *self.local.issuer.node.as_bytes()
    }
    fn owned_policy(&self, ask: &PolicyAsk) -> Result<Option<u64>, ErrorCode> {
        self.rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_backup_policy(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map(|v| v.map(|v| v.generation))
            .map_err(|e| store_code(&e))
    }
    fn open_ticket(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: nv_stx_errors::Deadline,
        req: TicketRequest<'_>,
        audit: &OpenEvent,
    ) -> Result<(TicketOpen, NamespaceEpoch), MdError> {
        let fail = |c: ErrorCode| nv_stx_errors::NvStxError::builder(c).build();
        let live = self.live(scope).map_err(fail)?;
        let policy_generation = live
            .namespace
            .as_ref()
            .map(|n| n.policy_generation.get())
            .ok_or_else(|| fail(err::ERR_CONCEALED_NOT_FOUND))?;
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
                tracing::warn!(refusal = ?e, "SCC backup open: grant refused");
                return Err(fail(err::ERR_DEPENDENCY_UNAVAILABLE));
            }
        };
        let epoch = grant.namespace_epoch();
        let md_scope = nv_stx_metadata::authority::MetadataScope::for_backup_ticket(
            grant,
            commit,
            Some(req.idem.actor),
        );
        self.rt
            .block_on(self.authority.authority().open_backup_ticket(
                &md_scope,
                req,
                |f: &OpenFacts| audit.draft(f, policy_generation),
            ))
            .map(|o| (o, epoch))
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
    fn abandon_expired(&self, ask: &Stranded) -> Result<TicketClose, MdError> {
        use crate::recovery_methods::port::{AuditAt, abandoned_details, checkpoint_audit};
        use nv_stx_telemetry::audit::kinds::BAK_CHECKPOINT_ABANDONED;
        let fail = |c: ErrorCode| nv_stx_errors::NvStxError::builder(c).build();
        let live = self.live(ask.scope).map_err(fail)?;
        let policy_generation = live
            .namespace
            .as_ref()
            .map(|n| n.policy_generation.get())
            .ok_or_else(|| fail(err::ERR_CONCEALED_NOT_FOUND))?;
        // SEAM-03 INV-MD-02: the scope comes only from the kernel's grant on the live view, as the open's
        let grant = nv_stx_kernel::authority::mint_backup_policy_grant(
            &live,
            &self.local,
            ask.scope,
            ask.deadline,
        )
        .map_err(|_| fail(err::ERR_CONCEALED_NOT_FOUND))?;
        let commit = nv_stx_kernel::ids::mint::<
            nv_stx_kernel::ids::Storage,
            nv_stx_types::id::CommitKind,
        >(&mut crate::exec::entropy::OsEntropy::new())
        .map_err(nv_stx_errors::NvStxError::from)?;
        let md_scope =
            nv_stx_metadata::authority::MetadataScope::for_backup_ticket(grant, commit, None);
        let at = AuditAt {
            node: self.node(),
            boot_epoch: ask.boot_epoch,
            now_ns: ask.now_ns,
            commit,
            policy_generation,
        };
        let ck = *ask.checkpoint.as_bytes();
        self.rt
            .block_on(self.authority.authority().abandon_backup_ticket(
                &md_scope,
                ask.policy,
                ask.checkpoint,
                AbandonCause::Expired,
                |f: &ClosedFacts| {
                    // SEAM-18 INV-TEL-02: bak.checkpoint.abandoned commits with the Abandoned row or not at all
                    checkpoint_audit(
                        &at,
                        ask.scope,
                        BAK_CHECKPOINT_ABANDONED,
                        &ck,
                        abandoned_details(f),
                    )
                },
            ))
    }
}

impl super::ProductHandler {
    /// (S4.18 T2-1d-3b) The admitted `metadata.backup.open` (module docs).
    pub(crate) fn backup_open(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        open(
            self,
            self.backups.as_deref(),
            id,
            request,
            nv_stx_kernel_clock::read(),
            &mut crate::exec::entropy::OsEntropy::new(),
            crate::exec::audit_s1::wall_ns(),
        )
    }

    /// (S4.18 T2-1d-3b) The admitted `metadata.backup.get` (module docs).
    pub(crate) fn backup_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        get(self, id, request, nv_stx_kernel_clock::read())
    }
}

#[cfg(test)]
mod tests;
