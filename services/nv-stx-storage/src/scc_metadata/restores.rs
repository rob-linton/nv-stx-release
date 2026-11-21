//! S4.18 T4-1c: storage's answers to CP-005's three restore inner operations (host method 0x0101), each relayed by the
//! agent only inside its own route (`nv_stx_mgmt_api::dispatch::BOUND_INNER_OPERATIONS`). SEAM-24 §3.14.2: a restore of
//! one sealed `Full` checkpoint into the same namespace, planned (V1/V2/V4) and recorded, never staged in T4-1.
//!
//! **`metadata.restore.create`** (`POST /v1/namespaces/{namespace_id}/restores`, audit code 149), in this order, each
//! refusal before anything after it is read or written:
//! 1. **Request.** `target_chain` is exactly `[tenant, namespace]`, fields 4, 9 and 14 are present, the body is
//!    `{policy_id, selector, target_mode, trust_anchor_der}` with unknown members refused (CP-005 checked the route's
//!    body and parsed the anchor; storage parses again and never trusts it); else `ERR_MALFORMED_MESSAGE`.
//! 2. **Audit boot epoch, admission, deadline** (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_DEADLINE_EXCEEDED`). A
//!    node-authority principal is no tenant's root: concealed.
//! 3. **Owner and source** (the SEAM-14 condition (1) and (3)): CP-019's `read_restore_source` in one snapshot (the
//!    namespace stand-in, the #2308 owner check first, the policy under this namespace's key, cp-005's Destination, the
//!    policy's BackupState). A non-owner, a stale session, another namespace's policy and an unknown one are the one
//!    concealed `ERR_CONCEALED_NOT_FOUND`, and **no repository object is read and nothing is written**. The repository
//!    and destination come only from here, never from the request.
//! 4. **Selector** (the nv-stx5 ruling R8): `latest` is the policy's accepted sequence; with nothing accepted it is the
//!    same concealed answer. `seq` is the request's.
//! 5. **IDs.** The `RestoreId` from the kernel (`mint_restore_id`, nv-stx's ruling R5a), the CommitId and the audit and
//!    outbox event IDs; never the request's.
//! 6. **Read** (nv-stx's ruling R5b; the SEAM-14 condition (2)): the seal at `seal_key(seq)`, then, when it verifies
//!    under the operator's anchor, the manifest at `manifest_key(seq, sealed checkpoint)` and the `repository`
//!    descriptor; each through `repository_get`'s own authorize and read (the backup read mint's one call site), for
//!    the restore's dispatch, read-only, at most 256 KiB. Nothing else is read. A read the repository could not answer
//!    (a dependency, a deadline, an unreleased version) writes nothing: `ERR_DEPENDENCY_UNAVAILABLE` (503, retry).
//!    Development off or no data path: concealed or `ERR_FEATURE_PLANNED`, nothing written.
//! 7. **Plan.** `nv_stx_backup::restore::check_plan` (V1/V2/V4, pure); the record is `Planned` with the plan digest, or
//!    `Failed` with the refusal's registered code (`plan_error_code`); a V4 refusal lists what is unsupported.
//! 8. **Write.** CP-019's `create_restore` in **one** transaction under a `RestoreAdmin` scope of the kernel's grant on
//!    the live view: the idempotency replay (another body under the key: `ERR_IDEMPOTENCY_KEY_REUSED`, 409), the policy
//!    owning the repository, the namespace's restore head (an open restore: `BAK_RESTORE_STATE_CONFLICT`, 409), the
//!    same-cluster Checkpoint cross-check, the record, the head, the T1 row (`bak.restore.created` or `.failed`, which
//!    is also the audit of the reads in step 6: the restore's ID, its namespace and the objects read) and the 0x0B
//!    record.
//! 9. **Answer.** `202 {"restore_id", "state"}` with the T1 row's AuditRef; a replay answers the first restore.
//!    `MD_AMBIGUOUS_COMMIT` carries the CommitId.
//!
//! **`metadata.restore.get`** (`GET .../restores/{restore_id}`, no audit): the request, admission and deadline, then
//! CP-019's `read_restore` (the same owner check first, the record under this namespace's key; every refusal the one
//! concealed answer), answered `200` with [`view`]: the trust anchor only as its fingerprint (nv-stx3's condition (d)),
//! a failure only as its registered code (nv-stx's ruling R6).
//!
//! **`metadata.restore.abort`** (`POST .../restores/{restore_id}/abort`, audit code 150): the request (fields 4, 9 and
//! 14), admission and deadline, the owner's read of the restore (concealed otherwise; nothing written), then CP-019's
//! `abort_restore` in one transaction (`Planned` → `Aborted`, the head cleared, the `bak.restore.aborted` T1 row and the
//! 0x0B record; a terminal restore `BAK_RESTORE_STATE_CONFLICT`, 409), answered `200` with the restore's view.

use nv_stx_backup::restore::{
    self as plan, Plan, PlanInput, PlanRefusal, RepositoryObject, Selector, TargetMode,
};
use nv_stx_backup::verify::{self, TrailerCrypto, TrustAnchor};
use nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::{
    PolicyAsk, RestoreAsk, RestoreSourceView,
};
use nv_stx_cp_019_tikv_metadata::namespace_profile::ProfileIdempotency;
use nv_stx_cp_019_tikv_metadata::restore::{AbortedFacts, CreatedFacts, RestoreWritten};
use nv_stx_errors::{Deadline, ErrorCode, auz, err, io, md};
use nv_stx_metadata::authority::{MdError, OutboxEventDraft};
use nv_stx_metadata::records::restore::{
    MAX_DEPENDENCIES, MAX_DEPENDENCY_LEN, RestoreDependenciesBody, RestoreRecord,
    RestoreRecordState, RestoreSelectorBody, SCOPE_NAMESPACE, SELECTOR_LATEST, SELECTOR_SEQ,
    TARGET_REPLACE, TARGET_ROLLBACK,
};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BackupPolicyId, CheckpointId, CommitId, OutboxEventId, RepositoryId, RequestId, RestoreId,
};
use nv_stx_types::principal::{AuthorityScope, PrincipalContext};

use super::backups::store_code;
use super::{Caller, caller_of, chain_scope, deadline_of};

/// The forwarding provider admitted to name the three operations.
pub(crate) const CP_005: &str = super::backup_policy::CP_005;
/// The create route's registry `audit_code` (SEAM-17; xtask audit_codes CODES, nv-stx3's ruling R7).
pub(crate) const ACTION_RESTORES_CREATE: u32 = 149;
/// The abort route's registry `audit_code`.
pub(crate) const ACTION_RESTORES_ABORT: u32 = 150;

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Empty {}

#[derive(serde::Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SelectorBody {
    Latest(Empty),
    Seq(String),
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    policy_id: String,
    selector: SelectorBody,
    target_mode: String,
    trust_anchor_der: String,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreBody {
    restore_id: String,
}

/// The workspace crypto provider (aws-lc-rs) behind the plan check: the one CP-005 and `nv-stxctl` verify with.
pub(crate) struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        crate::recovery_methods::sha256(b)
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2)
        || !s
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The request's verified principal at cluster authority; `Ok(None)` for a node-authority principal (concealed).
fn cluster_principal(request: &DispatchRequest) -> Result<Option<PrincipalContext>, ErrorCode> {
    let principal = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .ok_or(err::ERR_MALFORMED_MESSAGE)?;
    // SEAM-14 INV-AUZ-13: a node-authority principal is no tenant's root; the same answer as a non-owner
    Ok(matches!(principal.authority, AuthorityScope::Cluster(_)).then_some(principal))
}

/// A create's request, checked before anything is minted, read or written (module docs step 1).
pub(crate) struct CreateInput {
    pub(crate) scope: NamespaceScope,
    caller: Caller,
    principal: Option<PrincipalContext>,
    pub(crate) policy: BackupPolicyId,
    pub(crate) selector: Selector,
    pub(crate) mode: TargetMode,
    anchor: TrustAnchor,
    request_id: RequestId,
}

/// `request`'s [`CreateInput`].
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn create_input(request: &DispatchRequest) -> Result<CreateInput, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let caller = caller_of(request).ok_or(bad)?;
    let principal = cluster_principal(request)?;
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).map_err(|_| bad)?;
    let request_id = RequestId::from_bytes(id).map_err(|_| bad)?;
    // nv-stx3's condition (a), again: the bound before a byte is parsed
    if request.body.len() > dispatch::RESTORE_CREATE_MAX_BODY_BYTES {
        return Err(bad);
    }
    let body: CreateBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let policy = BackupPolicyId::parse_text(&body.policy_id).map_err(|_| bad)?;
    let selector = match body.selector {
        SelectorBody::Latest(Empty {}) => Selector::Latest,
        SelectorBody::Seq(s) => {
            if s.starts_with('0') {
                return Err(bad);
            }
            Selector::Seq(s.parse::<u64>().ok().filter(|n| *n >= 1).ok_or(bad)?)
        }
    };
    let mode = match body.target_mode.as_str() {
        "replace" => TargetMode::Replace,
        "rollback" => TargetMode::Rollback,
        _ => return Err(bad),
    };
    // SEAM-24 INV-BAK-24: the operator's anchor as CP-005 forwarded it, parsed here again
    let der = unhex(&body.trust_anchor_der).ok_or(bad)?;
    let anchor = TrustAnchor::from_spki_der(&der).map_err(|_| bad)?;
    Ok(CreateInput {
        scope,
        caller,
        principal,
        policy,
        selector,
        mode,
        anchor,
        request_id,
    })
}

/// The IDs one create draws from the storage kernel (module docs step 5).
pub(crate) struct CreateIds {
    pub(crate) commit: CommitId,
    pub(crate) restore: RestoreId,
    audit_event: [u8; 16],
    outbox: OutboxEventId,
}

fn draw_ids(
    entropy: &mut impl nv_stx_types::id::IdEntropy,
) -> Result<CreateIds, nv_stx_types::DomainError> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::{AuditEventKind, CommitKind, OutboxEventKind};
    Ok(CreateIds {
        commit: ids::mint::<Storage, CommitKind>(entropy)?,
        // SEAM-02 INV-DM-32: the kernel issues the restore's ID (nv-stx's ruling R5a); never the request's
        restore: nv_stx_kernel::protection::recovery::mint_restore_id(entropy)?,
        audit_event: *ids::mint::<Storage, AuditEventKind>(entropy)?.as_bytes(),
        outbox: ids::mint::<Storage, OutboxEventKind>(entropy)?,
    })
}

/// One repository object read for a restore (module docs step 6): the policy's own Destination and repository, a key
/// of `nv_stx_backup::verify`'s table, the restore's dispatch.
// without backup-loopback the store's read_object refuses before reading the ask (no backup read mint in that build)
#[cfg_attr(not(feature = "backup-loopback"), allow(dead_code))]
pub(crate) struct ObjectAsk<'a> {
    pub(crate) scope: NamespaceScope,
    pub(crate) principal: PrincipalContext,
    pub(crate) principal_state_generation: u64,
    pub(crate) dest_id: [u8; 16],
    pub(crate) repository: RepositoryId,
    pub(crate) key: &'a str,
    pub(crate) request_id: RequestId,
    pub(crate) deadline: Deadline,
}

/// The parts of a restore's T1 row only the request knows (SEAM-18 §3.6); the kind, the restore and its state are the
/// transaction's.
pub(crate) struct RestoreEvent {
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

/// What a create's row carries beside [`RestoreEvent`]: the plan's checkpoint, digest and mode, the anchor's
/// fingerprint and the objects read.
pub(crate) struct CreateEvent {
    pub(crate) base: RestoreEvent,
    checkpoint: Option<CheckpointId>,
    plan_digest: Option<[u8; 32]>,
    mode: TargetMode,
    anchor_fingerprint: [u8; 32],
    objects_read: u32,
}

impl RestoreEvent {
    /// The encoded T1 `audit.required` draft (partition 0) of kind `kind` on restore `restore`, and its event ID.
    fn draft(
        &self,
        kind: u32,
        action: u32,
        restore: RestoreId,
        outcome: nv_stx_telemetry::audit::proto::audit_outcome::Outcome,
        details: nv_stx_telemetry::audit::proto::audit_details::Details,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::proto::{
            self, actor::Actor as ActorForm, audit_source::Source, mode_stamp::Mode,
        };
        let event = proto::AuditEvent {
            schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
            event_id: self.audit_event.to_vec(),
            kind_code: kind,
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
                resource_kind: "restore".into(),
                resource_id: restore.as_bytes().to_vec(),
            }),
            action,
            outcome: Some(proto::AuditOutcome {
                outcome: Some(outcome),
            }),
            request_id: self.request_id.to_vec(),
            idempotency_digest: self
                .idempotency_digest
                .map_or_else(Vec::new, |d| d.to_vec()),
            mode: Some(proto::ModeStamp {
                mode: Some(Mode::Production(proto::Production {})),
            }),
            details: Some(proto::AuditDetails {
                details: Some(details),
            }),
            ..Default::default()
        };
        let data = nv_stx_telemetry::audit::encode(&event).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "SCC restore: the audit event was refused by its codec; nothing commits"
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

    fn common(operation: &str) -> nv_stx_telemetry::audit::proto::MgtCommon {
        nv_stx_telemetry::audit::proto::MgtCommon {
            origin: nv_stx_telemetry::audit::proto::MgtOrigin::HttpCluster as i32,
            operation_name: operation.into(),
            route_registry_version: u32::from(nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION),
            accepted_async: false,
        }
    }

    /// The abort's `bak.restore.aborted` row of `f` (CP-019's `AbortAudit`).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the codec refuses the event: nothing commits.
    pub(crate) fn abort_draft(
        &self,
        f: &AbortedFacts,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::proto::{
            self, audit_details::Details, audit_outcome::Outcome,
        };
        self.draft(
            nv_stx_telemetry::audit::kinds::BAK_RESTORE_ABORTED,
            ACTION_RESTORES_ABORT,
            f.restore,
            Outcome::Succeeded(proto::Succeeded {}),
            Details::BakRestoreAborted(proto::BakRestoreAborted {
                common: Some(Self::common(dispatch::OPERATION_RESTORES_ABORT)),
                restore_id: f.restore.as_bytes().to_vec(),
                policy_id: f.policy.as_bytes().to_vec(),
                from_state: u32::try_from(f.from as i32).unwrap_or(0),
                key_fingerprint: self.key_fingerprint.to_vec(),
            }),
            policy_generation,
        )
    }
}

impl CreateEvent {
    /// The create's row of `f` (CP-019's `CreateAudit`): `bak.restore.created` for a `Planned` record,
    /// `bak.restore.failed` for a `Failed` one (CP-019's cross-check may have failed a planned one).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the codec refuses the event or `f` is neither: nothing commits.
    pub(crate) fn draft(
        &self,
        f: &CreatedFacts,
        policy_generation: u64,
    ) -> Result<(OutboxEventDraft, [u8; 16]), MdError> {
        use nv_stx_telemetry::audit::kinds;
        use nv_stx_telemetry::audit::proto::{
            self, audit_details::Details, audit_outcome::Outcome,
        };
        let common = Some(RestoreEvent::common(dispatch::OPERATION_RESTORES_CREATE));
        match (f.state, self.checkpoint, self.plan_digest) {
            // SEAM-24 INV-BAK-10: identifiers and numbers only; the anchor's fingerprint, never the anchor
            (RestoreRecordState::Planned, Some(ck), Some(digest)) => self.base.draft(
                kinds::BAK_RESTORE_CREATED,
                ACTION_RESTORES_CREATE,
                f.restore,
                Outcome::Succeeded(proto::Succeeded {}),
                Details::BakRestoreCreated(proto::BakRestoreCreated {
                    common,
                    restore_id: f.restore.as_bytes().to_vec(),
                    policy_id: f.policy.as_bytes().to_vec(),
                    seq: f.resolved_seq,
                    checkpoint_id: ck.as_bytes().to_vec(),
                    target_mode: u32::from(self.mode.code()),
                    plan_digest: digest.to_vec(),
                    anchor_fingerprint: self.anchor_fingerprint.to_vec(),
                    objects_read: self.objects_read,
                    key_fingerprint: self.base.key_fingerprint.to_vec(),
                }),
                policy_generation,
            ),
            // SEAM-24 INV-BAK-07: the registered code only (nv-stx's ruling R6), never which part differed
            (RestoreRecordState::Failed, _, _) => self.base.draft(
                kinds::BAK_RESTORE_FAILED,
                ACTION_RESTORES_CREATE,
                f.restore,
                Outcome::Failed(proto::Failed {
                    error_code: f.failure_code.clone(),
                }),
                Details::BakRestoreFailed(proto::BakRestoreFailed {
                    common,
                    restore_id: f.restore.as_bytes().to_vec(),
                    policy_id: f.policy.as_bytes().to_vec(),
                    seq: f.resolved_seq,
                    code: f.failure_code.clone(),
                    objects_read: self.objects_read,
                    anchor_fingerprint: self.anchor_fingerprint.to_vec(),
                    key_fingerprint: self.base.key_fingerprint.to_vec(),
                }),
                policy_generation,
            ),
            _ => {
                tracing::error!(state = ?f.state, "SCC restore create: no audit row for this state");
                Err(nv_stx_errors::NvStxError::builder(err::ERR_INTERNAL).build())
            }
        }
    }
}

/// CP-019, the repository read and the kernel behind the three operations (the product's is [`super::ProductHandler`];
/// tests script one).
pub(crate) trait RestoreOps {
    /// Whether this instance's admission verifies now.
    fn admitted(&self) -> bool;
    /// The audit boot epoch (>= 1), `None` when the S1 spool did not open.
    fn boot_epoch(&self) -> Option<u32>;
    /// This node (the audit source).
    fn node(&self) -> [u8; 16];
    /// The owner's policy `ask.policy` of `ask.scope` and its accepted sequence (module docs step 3), `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn source(&self, ask: &PolicyAsk) -> Result<Option<RestoreSourceView>, ErrorCode>;
    /// One repository object (module docs step 6): its bytes, `None` when the repository has no such object.
    ///
    /// # Errors
    /// The registered code of a read that did not complete.
    fn read_object(&self, ask: &ObjectAsk<'_>) -> Result<Option<Vec<u8>>, ErrorCode>;
    /// CP-019's `create_restore` of `record` in `scope` under a `RestoreAdmin` scope of the kernel's grant, self-marked
    /// with `commit`, before `deadline` (module docs step 8).
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn create(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        record: RestoreRecord,
        idem: &ProfileIdempotency,
        audit: &CreateEvent,
    ) -> Result<RestoreWritten, MdError>;
    /// CP-019's `abort_restore` of `restore` in `scope`, as [`RestoreOps::create`].
    ///
    /// # Errors
    /// The grant's or CP-019's error (nothing written).
    fn abort(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        restore: RestoreId,
        idem: &ProfileIdempotency,
        audit: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError>;
    /// The owner's restore `ask.restore` of `ask.scope`, `None` concealed.
    ///
    /// # Errors
    /// The registered code to answer.
    fn restore(&self, ask: &RestoreAsk) -> Result<Option<RestoreRecord>, ErrorCode>;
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
    tracing::info!(code = %code, "SCC restore operation refused");
    dispatch::problem_response(code, id)
        .or_else(|| dispatch::problem_response(err::ERR_INTERNAL, id))
        .unwrap_or_else(|| bare(500))
}

/// The encoded AuditRef of a written restore's T1 row.
fn audit_ref(scope: NamespaceScope, w: &RestoreWritten) -> Vec<u8> {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    use prost::Message as _;
    AuditRef {
        stream: Some(super::profile_stream(scope)),
        event_id: w.audit_event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition: u32::from(w.audit.partition),
            commit_order: w.audit.commit_order,
        })),
    }
    .encode_to_vec()
}

/// A repository read's failure as the create answers it (module docs step 6): a read that could not complete is the
/// retryable `ERR_DEPENDENCY_UNAVAILABLE` (quorum loss keeps its own code); a refusal of the read itself is its code.
fn read_code(c: ErrorCode) -> ErrorCode {
    if c == md::MD_QUORUM_UNAVAILABLE {
        return c;
    }
    if c == auz::AUZ_DEPENDENCY_UNAVAILABLE
        || c == err::ERR_NOT_AVAILABLE
        || c == err::ERR_DEPENDENCY_UNAVAILABLE
        || c == err::ERR_DEADLINE_EXCEEDED
        || c == io::IO_NOT_RELEASED
        || c == err::ERR_INTERNAL
    {
        tracing::warn!(code = %c, "SCC restore create: a repository read did not complete; nothing written");
        return err::ERR_DEPENDENCY_UNAVAILABLE;
    }
    c
}

/// What planning gave the record: the plan or the refusal, and how many objects were read.
struct Planning {
    outcome: Result<Plan, PlanRefusal>,
    objects_read: u32,
}

/// Module docs steps 6 and 7: the three reads and the pure check.
///
/// # Errors
/// The code of a read that did not complete (nothing is written).
fn plan_of<O: RestoreOps>(
    ops: &O,
    input: &CreateInput,
    principal: PrincipalContext,
    source: &RestoreSourceView,
    seq: u64,
    restore: RestoreId,
    deadline: Deadline,
) -> Result<Planning, ErrorCode> {
    let crypto = AwsLc;
    let read = |key: &str| {
        // nv-stx's ruling R5b: the read is the restore's (its ID, its namespace, this key), read-only
        tracing::info!(
            restore = %restore.to_text(),
            key,
            "SCC restore create: reading a repository object for the restore"
        );
        ops.read_object(&ObjectAsk {
            scope: input.scope,
            principal,
            principal_state_generation: input.caller.principal_state_generation,
            dest_id: source.policy.dest_id,
            repository: source.policy.repository,
            key,
            request_id: input.request_id,
            deadline,
        })
        .map_err(read_code)
    };
    let missing = |object| PlanRefusal {
        code: plan::PlanCode::RepositoryIntegrity,
        reason: "a repository object the plan needs is missing",
        object: Some(object),
        unsupported: Vec::new(),
    };
    let Some(seal) = read(&verify::seal_key(seq))? else {
        return Ok(Planning {
            outcome: Err(missing(RepositoryObject::Seal)),
            objects_read: 1,
        });
    };
    // SEAM-24 INV-BAK-24 OD-BAK-11: only a seal under the operator's anchor names the manifest to read
    let sealed = match plan::read_seal(seq, &seal, &input.anchor, &crypto) {
        Ok(s) => s,
        Err(r) => {
            return Ok(Planning {
                outcome: Err(r),
                objects_read: 1,
            });
        }
    };
    let manifest = read(&verify::manifest_key(seq, &sealed.checkpoint))?;
    let descriptor = read("repository")?;
    let outcome = plan::check_plan(PlanInput {
        seq,
        seal: Some(&seal),
        manifest: manifest.as_deref(),
        descriptor: descriptor.as_deref(),
        anchor: &input.anchor,
        tenant: input.scope.tenant,
        namespace: input.scope.namespace,
        repository: source.policy.repository,
        crypto: &crypto,
    });
    Ok(Planning {
        outcome,
        objects_read: 3,
    })
}

/// The record a create writes (module docs step 7).
fn record_of(
    input: &CreateInput,
    source: &RestoreSourceView,
    seq: u64,
    restore: RestoreId,
    anchor_sha256: [u8; 32],
    planning: &Planning,
) -> (RestoreRecord, Option<CheckpointId>, Option<[u8; 32]>) {
    let (kind, requested_seq) = match input.selector {
        Selector::Latest => (SELECTOR_LATEST, 0),
        Selector::Seq(n) => (SELECTOR_SEQ, n),
    };
    let mut r = RestoreRecord {
        restore_id: restore.as_bytes().to_vec(),
        policy_id: input.policy.as_bytes().to_vec(),
        dest_id: source.policy.dest_id.to_vec(),
        repository_id: source.policy.repository.as_bytes().to_vec(),
        selector: Some(RestoreSelectorBody {
            kind,
            requested_seq,
        }),
        resolved_seq: seq,
        allow_unsealed: false,
        target_mode: match input.mode {
            TargetMode::Replace => TARGET_REPLACE,
            TargetMode::Rollback => TARGET_ROLLBACK,
        },
        scope: SCOPE_NAMESPACE,
        trust_anchor_spki: input.anchor.spki_der().to_vec(),
        trust_anchor_sha256: anchor_sha256.to_vec(),
        dependencies: Some(RestoreDependenciesBody::default()),
        requested_by: input.caller.principal.as_bytes().to_vec(),
        ..RestoreRecord::default()
    };
    match &planning.outcome {
        Ok(p) => {
            let digest = plan::plan_digest(&restore, p, input.mode, &anchor_sha256, &|b| {
                AwsLc.sha256(b)
            });
            r.checkpoint_id = p.checkpoint_id.as_bytes().to_vec();
            r.manifest_digest = p.manifest_digest.to_vec();
            r.base_seq = p.base_seq;
            r.plan_digest = digest.to_vec();
            r.state = RestoreRecordState::Planned as i32;
            (r, Some(p.checkpoint_id), Some(digest))
        }
        Err(refused) => {
            r.state = RestoreRecordState::Failed as i32;
            r.failure_code =
                nv_stx_kernel::protection::recovery::plan_error_code(refused.code).to_string();
            // the record's bounds: at most 64 entries, each 1..=128 bytes
            r.dependencies = Some(RestoreDependenciesBody {
                unsupported_schemas: refused
                    .unsupported
                    .iter()
                    .filter(|u| !u.is_empty())
                    .map(|u| u.chars().take(MAX_DEPENDENCY_LEN).collect())
                    .take(MAX_DEPENDENCIES)
                    .collect(),
                ..RestoreDependenciesBody::default()
            });
            (r, None, None)
        }
    }
}

/// The whole create for `request` (module docs), with the kernel clock `clock` and the entropy `entropy`.
pub(crate) fn create<O: RestoreOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
    entropy: &mut impl nv_stx_types::id::IdEntropy,
    occurred_unix_ns: i64,
) -> DispatchResponse {
    let input = match create_input(request) {
        Ok(i) => i,
        Err(code) => return refusal(code, id),
    };
    let Some(boot_epoch) = super::boot_epoch_of(ops.boot_epoch()) else {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    // SEAM-13 INV-ID-09: an instance whose admission does not verify now plans nothing
    if !ops.admitted() {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    }
    let deadline = match deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return refusal(code, id),
    };
    let Some(principal) = input.principal else {
        return refusal(err::ERR_CONCEALED_NOT_FOUND, id);
    };
    // SEAM-14 INV-AUZ-62: owner only, before any repository object is read; every refusal one concealed answer
    let ask = PolicyAsk {
        scope: input.scope,
        principal: input.caller.principal,
        principal_state_generation: input.caller.principal_state_generation,
        policy: input.policy,
    };
    let source = match ops.source(&ask) {
        Ok(Some(s)) => s,
        Ok(None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => return refusal(code, id),
    };
    // the nv-stx5 ruling R8: latest with nothing accepted is the concealed answer
    let seq = match (input.selector, source.accepted_seq) {
        (Selector::Latest, Some(s)) => s,
        (Selector::Latest, None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        (Selector::Seq(n), _) => n,
    };
    let Ok(ids) = draw_ids(entropy) else {
        tracing::error!("SCC restore create: the kernel drew no IDs");
        return refusal(err::ERR_INTERNAL, id);
    };
    let planning = match plan_of(ops, &input, principal, &source, seq, ids.restore, deadline) {
        Ok(p) => p,
        Err(code) => return refusal(code, id),
    };
    let anchor_sha256 = AwsLc.sha256(input.anchor.spki_der());
    let (record, checkpoint, plan_digest) =
        record_of(&input, &source, seq, ids.restore, anchor_sha256, &planning);
    if let Err(r) = &planning.outcome {
        tracing::info!(
            restore = %ids.restore.to_text(),
            code = r.code.as_str(),
            reason = r.reason,
            object = ?r.object,
            "SCC restore create: the plan was refused; the restore is recorded failed"
        );
    }
    let event = CreateEvent {
        base: RestoreEvent {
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
        },
        checkpoint,
        plan_digest,
        mode: input.mode,
        anchor_fingerprint: anchor_sha256,
        objects_read: planning.objects_read,
    };
    let idem = ProfileIdempotency {
        actor: input.caller.principal,
        key_fingerprint: input.caller.fingerprint,
        binding_digest: input.caller.digest,
        operation: dispatch::OPERATION_RESTORES_CREATE.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: input.caller.principal_state_generation,
    };
    match ops.create(input.scope, ids.commit, deadline, record, &idem, &event) {
        Ok(w) => {
            let state = match w.state {
                RestoreRecordState::Planned => "planned",
                RestoreRecordState::Failed => "failed",
                RestoreRecordState::Aborted => "aborted",
                other => {
                    tracing::error!(state = ?other, "SCC restore create: an unexpected state was written");
                    return refusal(err::ERR_INTERNAL, id);
                }
            };
            tracing::info!(
                restore = %w.restore.to_text(),
                state,
                replayed = w.replayed,
                audit.partition = w.audit.partition,
                audit.commit_order = w.audit.commit_order,
                "SCC restore create: the restore is recorded with its T1 row and idempotency record"
            );
            let body = serde_json::json!({
                "restore_id": w.restore.to_text(),
                "state": state,
            });
            DispatchResponse {
                status: 202,
                body: body.to_string().into_bytes(),
                etag_revision: None,
                audit_ref: audit_ref(input.scope, &w),
            }
        }
        Err(e) => written_refusal(&e, ids.commit, id, "create"),
    }
}

/// A refused or unknown write (`MD_AMBIGUOUS_COMMIT` carries the CommitId, SEAM-20 INV-ERR-13).
fn written_refusal(
    e: &nv_stx_errors::NvStxError,
    commit: CommitId,
    id: &[u8; 16],
    what: &'static str,
) -> DispatchResponse {
    if e.code() == md::MD_AMBIGUOUS_COMMIT {
        let reconcile = nv_stx_errors::map::problem::ProblemReconcile {
            kind: nv_stx_errors::map::problem::ProblemReconcileKind::Commit,
            id: commit.to_text(),
        };
        return dispatch::problem_response_reconciled(e.code(), id, Some(reconcile))
            .unwrap_or_else(|| refusal(err::ERR_INTERNAL, id));
    }
    tracing::warn!(code = %e.code(), op = what, "SCC restore write refused");
    refusal(e.code(), id)
}

/// `request`'s [`RestoreAsk`] (body `{restore_id}`); `Ok(None)` for a node-authority principal (concealed).
///
/// # Errors
/// `ERR_MALFORMED_MESSAGE`.
fn restore_ask(request: &DispatchRequest) -> Result<Option<RestoreAsk>, ErrorCode> {
    let bad = err::ERR_MALFORMED_MESSAGE;
    let scope = chain_scope(&request.target_chain).ok_or(bad)?;
    let principal = cluster_principal(request)?;
    // SEAM-14 INV-AUZ-62: without the session's generation the owner check cannot run
    if request.principal_state_generation == 0 {
        return Err(bad);
    }
    let body: RestoreBody = serde_json::from_slice(&request.body).map_err(|_| bad)?;
    let restore = RestoreId::parse_text(&body.restore_id).map_err(|_| bad)?;
    Ok(principal.map(|p| RestoreAsk {
        scope,
        principal: p.principal,
        principal_state_generation: request.principal_state_generation,
        restore,
    }))
}

fn id16<K: nv_stx_types::id::IdKind>(b: &[u8]) -> Option<nv_stx_types::id::TypedId<K>> {
    nv_stx_types::id::TypedId::<K>::from_bytes(<[u8; 16]>::try_from(b).ok()?).ok()
}

/// The public view of a held restore (module docs): the anchor only as its fingerprint, a failure only as its code.
///
/// # Errors
/// `ERR_INTERNAL` for a record breaking its rules.
pub(crate) fn view(r: &RestoreRecord) -> Result<serde_json::Value, ErrorCode> {
    let bad = err::ERR_INTERNAL;
    let restore = id16::<nv_stx_types::id::RestoreKind>(&r.restore_id).ok_or(bad)?;
    let policy = id16::<nv_stx_types::id::BackupPolicyKind>(&r.policy_id).ok_or(bad)?;
    let state = match RestoreRecordState::try_from(r.state).map_err(|_| bad)? {
        RestoreRecordState::Planning => "planning",
        RestoreRecordState::Planned => "planned",
        RestoreRecordState::Validated => "validated",
        RestoreRecordState::Staging => "staging",
        RestoreRecordState::Staged => "staged",
        RestoreRecordState::Verified => "verified",
        RestoreRecordState::Promoting => "promoting",
        RestoreRecordState::Completed => "completed",
        RestoreRecordState::Failed => "failed",
        RestoreRecordState::Aborted => "aborted",
        RestoreRecordState::Unspecified => return Err(bad),
    };
    let mode = match r.target_mode {
        TARGET_REPLACE => "replace",
        TARGET_ROLLBACK => "rollback",
        _ => return Err(bad),
    };
    if r.trust_anchor_sha256.len() != 32 || r.resolved_seq == 0 {
        return Err(bad);
    }
    let mut source = serde_json::json!({
        "policy_id": policy.to_text(),
        "seq": r.resolved_seq.to_string(),
    });
    if !r.checkpoint_id.is_empty() {
        let ck = id16::<nv_stx_types::id::CheckpointKind>(&r.checkpoint_id).ok_or(bad)?;
        source["checkpoint_id"] = ck.to_text().into();
    }
    if !r.manifest_digest.is_empty() {
        source["manifest_digest"] = hex(&r.manifest_digest).into();
    }
    let deps = r.dependencies.clone().unwrap_or_default();
    // SEAM-17 INV-MGT-13: the anchor's fingerprint only (nv-stx3's condition (d)), never its bytes
    let mut v = serde_json::json!({
        "restore_id": restore.to_text(),
        "state": state,
        "source": source,
        "mode": mode,
        "dependencies": {
            "missing_plugins": deps.missing_plugins,
            "missing_keys": deps.missing_keys,
            "unsupported_schemas": deps.unsupported_schemas,
        },
        "trust_anchor_fingerprint": hex(&r.trust_anchor_sha256),
    });
    if !r.plan_digest.is_empty() {
        v["plan_digest"] = hex(&r.plan_digest).into();
    }
    if !r.failure_code.is_empty() {
        v["failure"] = serde_json::json!({ "code": r.failure_code });
    }
    Ok(v)
}

/// The whole get for `request` (module docs), with the kernel clock `clock`.
pub(crate) fn get<O: RestoreOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
) -> DispatchResponse {
    let answer = (|| {
        let ask = restore_ask(request)?;
        // SEAM-13 INV-ID-09: an instance whose admission does not verify now answers nothing
        if !ops.admitted() {
            return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
        }
        deadline_of(request.deadline_unix_ms, clock)?;
        let ask = ask.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        // SEAM-20 INV-ERR-06: missing, another namespace's and not the owner's are one answer
        let r = ops.restore(&ask)?.ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
        view(&r).inspect_err(|_| {
            tracing::error!("SCC restore get: a restore record breaks its rules");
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

/// The whole abort for `request` (module docs), with the kernel clock `clock` and the entropy `entropy`.
pub(crate) fn abort<O: RestoreOps>(
    ops: &O,
    id: &[u8; 16],
    request: &DispatchRequest,
    clock: std::io::Result<nv_stx_kernel_clock::KernelClockReading>,
    entropy: &mut impl nv_stx_types::id::IdEntropy,
    occurred_unix_ns: i64,
) -> DispatchResponse {
    let (ask, caller) = match (restore_ask(request), caller_of(request)) {
        (Ok(a), Some(c)) => (a, c),
        (Err(code), _) => return refusal(code, id),
        (Ok(_), None) => return refusal(err::ERR_MALFORMED_MESSAGE, id),
    };
    let Some(boot_epoch) = super::boot_epoch_of(ops.boot_epoch()) else {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    };
    if !ops.admitted() {
        return refusal(err::ERR_DEPENDENCY_UNAVAILABLE, id);
    }
    let deadline = match deadline_of(request.deadline_unix_ms, clock) {
        Ok(d) => d,
        Err(code) => return refusal(code, id),
    };
    let Some(ask) = ask else {
        return refusal(err::ERR_CONCEALED_NOT_FOUND, id);
    };
    // SEAM-14 INV-AUZ-62: the owner's restore first; anyone else writes nothing (concealed)
    let held = match ops.restore(&ask) {
        Ok(Some(r)) => r,
        Ok(None) => return refusal(err::ERR_CONCEALED_NOT_FOUND, id),
        Err(code) => return refusal(code, id),
    };
    let ids = {
        use nv_stx_kernel::ids::{self, Storage};
        use nv_stx_types::id::{AuditEventKind, CommitKind, OutboxEventKind};
        let drawn = (|| {
            Ok::<_, nv_stx_types::DomainError>((
                ids::mint::<Storage, CommitKind>(entropy)?,
                *ids::mint::<Storage, AuditEventKind>(entropy)?.as_bytes(),
                ids::mint::<Storage, OutboxEventKind>(entropy)?,
            ))
        })();
        match drawn {
            Ok(d) => d,
            Err(_) => {
                tracing::error!("SCC restore abort: the kernel drew no IDs");
                return refusal(err::ERR_INTERNAL, id);
            }
        }
    };
    let (commit, audit_event, outbox) = ids;
    let event = RestoreEvent {
        scope: ask.scope,
        node: ops.node(),
        boot_epoch,
        actor: *caller.principal.as_bytes(),
        request_id: *id,
        occurred_unix_ns,
        commit,
        key_fingerprint: caller.fingerprint,
        idempotency_digest: caller.actor_key_digest,
        audit_event,
        outbox,
    };
    let idem = ProfileIdempotency {
        actor: caller.principal,
        key_fingerprint: caller.fingerprint,
        binding_digest: caller.digest,
        operation: dispatch::OPERATION_RESTORES_ABORT.into(),
        committed_unix_ms: occurred_unix_ns.div_euclid(1_000_000).max(1),
        principal_state_generation: caller.principal_state_generation,
    };
    match ops.abort(ask.scope, commit, deadline, ask.restore, &idem, &event) {
        Ok(w) => {
            let mut now = held;
            now.state = w.state as i32;
            match view(&now) {
                Ok(v) => {
                    tracing::info!(
                        restore = %w.restore.to_text(),
                        replayed = w.replayed,
                        "SCC restore abort: the restore is aborted with its T1 row and idempotency record"
                    );
                    DispatchResponse {
                        status: 200,
                        body: v.to_string().into_bytes(),
                        etag_revision: None,
                        audit_ref: audit_ref(ask.scope, &w),
                    }
                }
                Err(code) => refusal(code, id),
            }
        }
        Err(e) => written_refusal(&e, commit, id, "abort"),
    }
}

impl super::ProductHandler {
    /// The `RestoreAdmin` scope of `scope` from the kernel's grant on the live view, and the namespace's policy
    /// generation (the audit draft's).
    fn restore_scope(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        actor: nv_stx_types::id::PrincipalId,
    ) -> Result<(nv_stx_metadata::authority::MetadataScope, u64), MdError> {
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
                tracing::warn!(refusal = ?e, "SCC restore: grant refused");
                return Err(fail(err::ERR_DEPENDENCY_UNAVAILABLE));
            }
        };
        Ok((
            nv_stx_metadata::authority::MetadataScope::for_restore_admin(
                grant,
                commit,
                Some(actor),
            ),
            policy_generation,
        ))
    }

    /// (S4.18 T4-1c) The admitted `metadata.restore.create` (module docs).
    pub(crate) fn restore_create(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        create(
            self,
            id,
            request,
            nv_stx_kernel_clock::read(),
            &mut crate::exec::entropy::OsEntropy::new(),
            crate::exec::audit_s1::wall_ns(),
        )
    }

    /// (S4.18 T4-1c) The admitted `metadata.restore.get` (module docs).
    pub(crate) fn restore_get(&self, id: &[u8; 16], request: &DispatchRequest) -> DispatchResponse {
        get(self, id, request, nv_stx_kernel_clock::read())
    }

    /// (S4.18 T4-1c) The admitted `metadata.restore.abort` (module docs).
    pub(crate) fn restore_abort(
        &self,
        id: &[u8; 16],
        request: &DispatchRequest,
    ) -> DispatchResponse {
        abort(
            self,
            id,
            request,
            nv_stx_kernel_clock::read(),
            &mut crate::exec::entropy::OsEntropy::new(),
            crate::exec::audit_s1::wall_ns(),
        )
    }
}

// The product's operations: CP-019 over the shared TiKV authority, the repository read of `repository_get`, the
// kernel's grant on the live view
impl RestoreOps for super::ProductHandler {
    fn admitted(&self) -> bool {
        self.own.admitted_now().is_ok()
    }
    fn boot_epoch(&self) -> Option<u32> {
        self.boot_epoch
    }
    fn node(&self) -> [u8; 16] {
        *self.local.issuer.node.as_bytes()
    }
    fn source(&self, ask: &PolicyAsk) -> Result<Option<RestoreSourceView>, ErrorCode> {
        self.rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_restore_source(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map_err(|e| store_code(&e))
    }
    #[cfg(feature = "backup-loopback")]
    fn read_object(&self, ask: &ObjectAsk<'_>) -> Result<Option<Vec<u8>>, ErrorCode> {
        use super::repository_get::{Deps, GetInput, authorize, read};
        let Some(reader) = self.repository.as_ref() else {
            tracing::warn!("SCC restore create: no data path here; refused");
            return Err(err::ERR_FEATURE_PLANNED);
        };
        // nv-stx 4 + SEAM-19 INV-DEP-14 (F1): storage's own development switch, read for this request; off reads like a
        // missing destination
        let development = self.backup_development.on();
        if !development {
            return Err(err::ERR_CONCEALED_NOT_FOUND);
        }
        let deps = Deps {
            store: &self.authority,
            stand_ins: &self.stand_ins,
            providers: self.authz.as_ref(),
            local: &self.local,
            // SEAM-13 INV-ID-09: expired, revoked or invalid: the kernel refuses the mint
            admission: self.own.admitted_now().ok(),
            development,
        };
        let input = GetInput::for_restore(
            ask.scope,
            ask.principal,
            ask.principal_state_generation,
            ask.dest_id,
            ask.repository,
            ask.key.to_owned(),
            ask.request_id,
        );
        let authorized = self.rt.block_on(authorize(&deps, &input, ask.deadline))?;
        match read(reader.as_ref(), authorized) {
            Ok(b) => Ok(Some(b)),
            Err(c) if c == io::IO_NOT_FOUND => Ok(None),
            Err(c) => Err(c),
        }
    }
    #[cfg(not(feature = "backup-loopback"))]
    fn read_object(&self, _: &ObjectAsk<'_>) -> Result<Option<Vec<u8>>, ErrorCode> {
        // the backup read mint is a development build's only (check-layers): no restore reads here yet
        tracing::warn!("SCC restore create: no repository read in this build; refused");
        Err(err::ERR_FEATURE_PLANNED)
    }
    fn create(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        record: RestoreRecord,
        idem: &ProfileIdempotency,
        audit: &CreateEvent,
    ) -> Result<RestoreWritten, MdError> {
        let (md_scope, policy_generation) =
            self.restore_scope(scope, commit, deadline, idem.actor)?;
        self.rt.block_on(self.authority.authority().create_restore(
            &md_scope,
            record,
            idem,
            |f: &CreatedFacts| audit.draft(f, policy_generation),
        ))
    }
    fn abort(
        &self,
        scope: NamespaceScope,
        commit: CommitId,
        deadline: Deadline,
        restore: RestoreId,
        idem: &ProfileIdempotency,
        audit: &RestoreEvent,
    ) -> Result<RestoreWritten, MdError> {
        let (md_scope, policy_generation) =
            self.restore_scope(scope, commit, deadline, idem.actor)?;
        self.rt.block_on(self.authority.authority().abort_restore(
            &md_scope,
            restore,
            idem,
            |f: &AbortedFacts| audit.abort_draft(f, policy_generation),
        ))
    }
    fn restore(&self, ask: &RestoreAsk) -> Result<Option<RestoreRecord>, ErrorCode> {
        self.rt
            .block_on(
                nv_stx_cp_019_tikv_metadata::lb_adapter::backup_read::read_restore(
                    &self.authority,
                    &self.stand_ins,
                    ask,
                ),
            )
            .map_err(|e| store_code(&e))
    }
}

#[cfg(test)]
pub(crate) mod tests;
