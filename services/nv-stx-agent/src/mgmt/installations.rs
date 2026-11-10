//! `POST /v1/system/plugin-installations` (`system.plugin_installations.create`, SEAM-17 §3.14.3; WP-D0-07 S1.7 PR-2):
//! SEAM-19 §3.17 steps 1-4 of a provider installation, through the helper's `InstallRelease` and `ActivateGeneration`
//! verbs (S1.7 PR-1). The provider's `UnitControl` start is not part of this route.
//!
//! - **Who.** An unrestricted `node.admin` session on `agent.mgmt` (SEAM-14 INV-AUZ-13); the cluster listener never
//!   reaches here (`session::route` answers it first).
//! - **Order.** `Idempotency-Key` from the head, then the strict v1 body and its checks
//!   ([`InstallationCreate::check`]); the instance must be an entry of SEAM-19's closed `HOSTABLE_PROVIDERS` list.
//!   Then, under one hold of the store, the development-mode read lock and the journal ([`PackageHost::install_txn`]):
//!   1. a key this principal already used on this route replays its first answer when the body names the same
//!      instance, artifact and generation, and is `ERR_IDEMPOTENCY_KEY_REUSED` otherwise. The key, the operation and
//!      the `0x8032` record are journalled, so a replay after a restart still returns the stored ID and mints nothing;
//!   2. no installation may be in flight on the node (an instance whose latest `0x8032` record is `activating`):
//!      `ERR_FAILED_PREREQUISITE`. The helper drains one request at a time;
//!   3. `expected_generation` must be the instance's current generation `n` (the newest `active` record's, else 0):
//!      otherwise `DEP_GENERATION_CONFLICT`, with nothing journalled;
//!   4. the artifact must be a served, eligible staged record (`ERR_CONCEALED_NOT_FOUND`, `DEP_DEV_ONLY_ARTIFACT`),
//!      of kind `provider`: any other kind is refused `DEP_HELPER_REFUSED`, the helper's own code for it, before any
//!      queue write;
//!   5. the `InstallationId` (0x0042) and `OperationId` are drawn from the OS CSPRNG, and one batch journals the
//!      `0x8032` `activating{n + 1}` record, the `plugin_installation` operation (`running`) and the
//!      `ext.installation.activating` audit record. The 202 is answered only after that batch's `fdatasync`
//!      (SEAM-17 INV-MGT-07; SEAM-19 INV-DEP-09).
//! - **Then** (a worker thread): `InstallRelease` is queued and its result awaited; on `executed`,
//!   `ActivateGeneration{n}` is queued and awaited. One batch then journals `active{n + 1}` (or `failed{n + 1}` with
//!   the helper's code), the operation's terminal rev and its audit record. A result that never arrives leaves the
//!   `activating` record standing and the operation `awaiting_reconciliation`: the outcome is unknown (SEAM-19 §3.17's
//!   restart reconciliation of an `activating` record is owed).
//! - **The staged tree** stays: the agent removes a served staged tree only when its record is not durable, so the
//!   tree the helper copies is in place until, and after, `active` is journalled.
//! - **The update** (S2.2 task 5b): `PATCH …/{installation_id}` with `{desired_state: enabled|disabled}`, its
//!   `Idempotency-Key` and one `If-Match` (428 without; the revision is the number of the installation's `0x8032`
//!   records), moves `active ↔ staged` at the kept generation in one batch ([`accept_update`]).
//! - **The console channel** (S2.2 task 5b): both routes are `channel_delegable` in group `installations`.
//!   `console::dispatch` calls [`serve`] as the binding's console delegate, after SEAM-23 §3.12 checks 6-7 put the
//!   group in the binding's effective set; the operation's `origin` is then `console_channel`. Request key 10 reaches
//!   the update as its `If-Match`.

use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{
    self, ActivationTarget, HelperAction, HelperRequest, HostedInstance, Outcome,
};
use nv_stx_config::installation_record::{self as irec, InstallationRecord, InstallationState};
use nv_stx_errors::{ErrorCode, dep, err, mgt, registry};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::installation::{
    CreateRefusal, DesiredChange, INSTALLATIONS_PATH, InstallationAccepted, InstallationCreate,
    InstallationPatch, installation_path, plugin_change_warning,
};
use nv_stx_mgmt_api::operation::{
    self as mop, Operation, OperationKind, OperationRecord, OperationState, Origin,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome as AuditOutcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{SCHEMA_VERSION, encode, kinds};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{AuditEventId, InstallationId, NodeId, OperationId, PrincipalId};
use nv_stx_types::{ArtifactDigest, ArtifactKind};
use tokio::io::AsyncRead;

use super::listener::OsEntropy;
use super::local::{ClaimHost, MAX_BODY_BYTES, Refusal};
use super::operations::{self as ops, Entry, OPERATIONS_PATH};
use super::package::{InstallTxn, PackageHost, eligible, idempotency_key};
use super::session::{Answer, Head, read_body};
use crate::journal::store::{AUDIT_RECORD, PersistPhase};

/// SEAM-17's MGT audit_code of `system.plugin_installations.create` (the registry row's `audit_code`).
pub(crate) const ACTION_PLUGIN_INSTALLATION: u32 = 25;
/// SEAM-17's MGT audit_code of `system.plugin_installations.update` (S2.2 task 5b; the registry row's `audit_code`).
pub(crate) const ACTION_PLUGIN_INSTALLATION_UPDATE: u32 = 41;
/// The audit target's `resource_kind`.
const RESOURCE_KIND: &str = "plugin_installation";

/// Whether `method` and `target` are the create (`POST` on the collection).
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    method == "POST" && target == INSTALLATIONS_PATH
}

/// Whether `method` and `target` are the update (`PATCH` on one installation; S2.2 task 5b).
pub(crate) fn is_item_route(method: &str, target: &str) -> bool {
    method == "PATCH" && item_id(target).is_some()
}

/// The `{installation_id}` segment of an item path, when the path is exactly `…/plugin-installations/<one segment>`.
fn item_id(target: &str) -> Option<&str> {
    target
        .strip_prefix(INSTALLATIONS_PATH)?
        .strip_prefix('/')
        .filter(|id| !id.is_empty() && !id.contains(['/', '?']))
}

/// The routes on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14 INV-AUZ-13), then [`serve`].
pub(crate) async fn route<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    session: &nv_stx_auth::session::VerifiedSession,
    host: &ClaimHost,
) -> Answer {
    if let Err(r) = host.require_node_admin(session) {
        return Answer::Refused(r);
    }
    // SEAM-17 INV-MGT-34: no packages store is an error, never a silent success
    let Some(p) = host.packages.as_ref() else {
        return Answer::Refused(Refusal::problem(err::ERR_DEPENDENCY_UNAVAILABLE));
    };
    serve(s, head, session.principal_id, Origin::HttpNode, p).await
}

/// The create and the update for `owner`, once the caller is authorized: the local route's node.admin session
/// ([`route`]) or the console channel's delegate of a binding that delegates `installations` (SEAM-23 §3.12 checks
/// 6-7, then step 10 in `console::dispatch`). One implementation for both: the same key, body, journal batch and
/// audit; only the operation's `origin` differs.
pub(crate) async fn serve<S: AsyncRead + Unpin>(
    s: &mut S,
    head: Head,
    owner: PrincipalId,
    origin: Origin,
    p: &Arc<PackageHost>,
) -> Answer {
    let update = is_item_route(&head.method, &head.target);
    if !update && !is_route(&head.method, &head.target) {
        return Answer::Refused(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    }
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body, so a replay is decided on it
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    // SEAM-17 INV-MGT-11: the update is revision-guarded: no If-Match is 428, never applied blind
    let if_match = if update {
        match head.headers.all("if-match").as_slice() {
            [] => return Answer::Refused(Refusal::problem(err::ERR_PRECONDITION_REQUIRED)),
            [one] => Some((*one).to_owned()),
            _ => return Answer::Refused(Refusal::problem(err::ERR_REVISION_CONFLICT)),
        }
    } else {
        None
    };
    let body = match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(b) => b,
        Err(r) => return Answer::Refused(r),
    };
    match (if_match, item_id(&head.target)) {
        (Some(m), Some(id)) => {
            let ask = PatchAsk {
                owner,
                origin,
                key: &key,
                if_match: &m,
                id,
            };
            update_installation(p, &ask, &body)
        }
        _ => create(p, owner, origin, &key, &body),
    }
}

/// What an accepted create hands its worker.
#[derive(Clone, Debug)]
struct Started {
    installation_id: InstallationId,
    operation_id: OperationId,
    owner: PrincipalId,
    node: NodeId,
    instance: HostedInstance,
    artifact: ArtifactDigest,
    /// The generation the helper is asked to advance from (`n`); the record names `n + 1`.
    from: u64,
    epoch: DevelopmentEpoch,
    /// The `0x8032` `activating` record's seq: the helper requests' `journal_seq`.
    seq: u64,
    /// The audit records' `action`: the route's audit_code.
    action: u32,
}

/// What the store step decided.
enum Accepted {
    New(Box<Started>, OperationRecord),
    Replay(OperationRecord),
}

/// `POST /v1/system/plugin-installations` for `owner`, once the caller is authorized (module doc); the operation
/// records `origin`.
pub(crate) fn create(
    p: &Arc<PackageHost>,
    owner: PrincipalId,
    origin: Origin,
    key: &str,
    body: &[u8],
) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    let Ok(req) = serde_json::from_slice::<InstallationCreate>(body) else {
        return refuse(Refusal::problem(mgt::MGT_FIELD_INVALID));
    };
    match req.check() {
        Ok(()) => {}
        Err(CreateRefusal::Unsupported(field)) => return refuse(unsupported(field)),
        Err(CreateRefusal::Field(field)) => return refuse(Refusal::field(field)),
    }
    // SEAM-19 INV-DEP-36: the instance is an entry of the compiled list, never the request's text
    let Ok(instance) = HostedInstance::from_str(&req.target_instance) else {
        return refuse(Refusal::field("target_instance"));
    };
    let ask = Ask {
        owner,
        origin,
        key,
        instance,
        artifact: req.release.artifact_digest,
        expected: req.expected_generation.get(),
    };
    match p.install_txn(|t| accept(t, &ask)) {
        Ok(Accepted::Replay(first)) => match answer(&first) {
            Some((_, body, _)) => Answer::Replayed(202, body),
            None => refuse(Refusal::problem(err::ERR_INTERNAL)),
        },
        Ok(Accepted::New(started, op)) => {
            let Some((status, body, location)) = answer(&op) else {
                // durable already: the worker still runs, and the operation is readable
                spawn(p, *started);
                return refuse(Refusal::problem(err::ERR_INTERNAL));
            };
            spawn(p, *started);
            Answer::Located(status, body, location)
        }
        Err(code) => refuse(Refusal::problem(code)),
    }
}

/// `unsupported_feature` naming `field` (SEAM-17 owner ruling of 10 November 2026).
fn unsupported(field: &'static str) -> Refusal {
    Refusal::Problem {
        code: err::ERR_UNSUPPORTED,
        status: None,
        field: Some(field),
        reconcile: None,
    }
}

/// The checked request.
struct Ask<'a> {
    owner: PrincipalId,
    origin: Origin,
    key: &'a str,
    instance: HostedInstance,
    artifact: ArtifactDigest,
    expected: u64,
}

/// The 202 of an operation at its first rev: status, body and `Location`.
fn answer(op: &OperationRecord) -> Option<(u16, Vec<u8>, String)> {
    let target = op
        .target
        .strip_prefix(INSTALLATIONS_PATH)?
        .strip_prefix('/')?;
    let installation_id = InstallationId::parse_text(target).ok()?;
    let first = OperationRecord {
        state: OperationState::Running,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
        ..op.clone()
    };
    let body = InstallationAccepted {
        installation_id,
        operation: Operation::from_record(&first, true).ok()?,
        warnings: vec![plugin_change_warning()],
    };
    let bytes = serde_json::to_vec(&body).ok()?;
    Some((
        202,
        bytes,
        format!("{OPERATIONS_PATH}/{}", op.operation_id.to_text()),
    ))
}

/// The `0x8032` records in journal order; `Err` when one does not decode (fail closed: no generation is known).
fn installation_records(frames: &[Frame]) -> Result<Vec<InstallationRecord>, ErrorCode> {
    frames
        .iter()
        .filter(|f| f.record_type == irec::RECORD_TYPE)
        .map(|f| {
            irec::decode(&f.payload, f.payload_version).map_err(|e| {
                tracing::warn!(
                    f.seq = f.seq,
                    error = e.class(),
                    "installations: a 0x8032 record does not decode"
                );
                err::ERR_DEPENDENCY_UNAVAILABLE
            })
        })
        .collect()
}

/// The store step of an accepted or replayed create (module doc, steps 1-5).
fn accept(t: InstallTxn<'_>, a: &Ask<'_>) -> Result<Accepted, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let records = installation_records(t.journal.frames())?;
    // 1. SEAM-20 §3.17: the key is this principal's on this route; a replay never mints again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let id = first
            .target
            .strip_prefix(INSTALLATIONS_PATH)
            .and_then(|t| t.strip_prefix('/'))
            .and_then(|t| InstallationId::parse_text(t).ok());
        let same = id.is_some_and(|id| {
            records.iter().any(|r| {
                r.installation_id == id
                    && r.state == InstallationState::Activating
                    && r.instance == a.instance
                    && r.artifact == a.artifact.0
                    && Some(r.generation) == a.expected.checked_add(1)
            })
        });
        return if same {
            Ok(Accepted::Replay(first))
        } else {
            Err(err::ERR_IDEMPOTENCY_KEY_REUSED)
        };
    }
    // 2. one installation at a time on the node
    let mut latest: Vec<&InstallationRecord> = Vec::new();
    for r in &records {
        latest.retain(|l| l.instance != r.instance);
        latest.push(r);
    }
    if latest
        .iter()
        .any(|r| r.state == InstallationState::Activating)
    {
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    // 3. SEAM-19 §3.17: the caller's n is the instance's current generation (a disabled installation keeps its
    //    generation: S2.2 task 5b's Staged)
    let current = current_generation(&records, a.instance);
    if a.expected != current {
        return Err(dep::DEP_GENERATION_CONFLICT);
    }
    // 4. a served, eligible staged provider release
    let rec = t
        .staged
        .get(&a.artifact.0)
        .ok_or(err::ERR_CONCEALED_NOT_FOUND)?;
    // SEAM-19 INV-DEP-14: a development-verified artifact is never usable outside its development epoch
    if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
        return Err(dep::DEP_DEV_ONLY_ARTIFACT);
    }
    // SEAM-16 INV-EXT-01: an installation is a provider process; the helper refuses any other kind with this code
    if rec.kind != ArtifactKind::Provider {
        return Err(dep::DEP_HELPER_REFUSED);
    }
    let generation = current
        .checked_add(1)
        .filter(|g| *g <= helper::MAX_GENERATION)
        .ok_or(dep::DEP_GENERATION_CONFLICT)?;
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    // 5. nv-stx ruling (10 November 2026): both IDs from the OS CSPRNG, inside the batch that journals them
    let mut rng = OsEntropy(SystemRandom::new());
    let installation_id = InstallationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut rng).map_err(|_| err::ERR_INTERNAL)?;
    let record = InstallationRecord {
        installation_id,
        instance: a.instance,
        artifact: a.artifact.0,
        generation,
        state: InstallationState::Activating,
        dep_code: None,
        floor: None,
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Running,
        target: format!("{INSTALLATIONS_PATH}/{}", installation_id.to_text()),
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: None,
        error_detail_code: None,
        rev: 1,
    };
    let started = Started {
        installation_id,
        operation_id,
        owner: a.owner,
        node,
        instance: a.instance,
        artifact: a.artifact,
        from: current,
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION,
    };
    let batch = vec![
        record_entry(&record)?,
        op_entry(&op)?,
        audit_entry(&started, t.now_unix_ms, Change::Activating)?,
    ];
    // SEAM-17 INV-MGT-07: the 202 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: one change is one batch, so the record, the operation and the audit land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the activating batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    let seq = t
        .journal
        .frames()
        .iter()
        .rev()
        .find(|f| f.record_type == irec::RECORD_TYPE)
        .map_or(0, |f| f.seq);
    t.ops.apply(op.clone());
    tracing::info!(
        f.installation_id = %installation_id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.instance = a.instance.as_str(),
        f.artifact = %a.artifact,
        f.generation = generation,
        f.journal_seq = seq,
        "plugin installation accepted: activating"
    );
    Ok(Accepted::New(Box::new(Started { seq, ..started }), op))
}

/// The current generation `n` of `instance`: its newest `active` or `staged` record's (a disabled installation keeps
/// its generation), else 0.
fn current_generation(records: &[InstallationRecord], instance: HostedInstance) -> u64 {
    records
        .iter()
        .rev()
        .find(|r| {
            r.instance == instance
                && matches!(
                    r.state,
                    InstallationState::Active | InstallationState::Staged
                )
        })
        .map_or(0, |r| r.generation)
}

/// The checked head of an update (S2.2 task 5b).
struct PatchAsk<'a> {
    owner: PrincipalId,
    origin: Origin,
    key: &'a str,
    /// The single `If-Match` value, as sent.
    if_match: &'a str,
    /// The `{installation_id}` segment, not yet parsed.
    id: &'a str,
}

/// What the update's store step decided: the 202 body, and the `Location` of a new operation.
enum Patched {
    New(Vec<u8>, String),
    Replay(Vec<u8>),
}

/// `PATCH /v1/system/plugin-installations/{installation_id}` (`system.plugin_installations.update`, S2.2 task 5b; the
/// routes of SEAM-17 §3.14.3 and the edges of SEAM-16 §3.7.2), once the caller is authorized and the head carried an
/// `Idempotency-Key` and one `If-Match`:
/// 1. the ID must parse (a malformed one is the concealed 404, as an unknown one), the strict v1 body must read and
///    pass [`InstallationPatch::check`];
/// 2. under one hold of the store and the journal ([`accept_update`]): the key's replay, the installation, its
///    revision against `If-Match`, its state, then one batch and the 202.
fn update_installation(p: &Arc<PackageHost>, a: &PatchAsk<'_>, body: &[u8]) -> Answer {
    let refuse = |r: Refusal| Answer::Refused(r);
    // SEAM-17 INV-MGT-09: a malformed ID answers as an unknown one
    let Ok(id) = InstallationId::parse_text(a.id) else {
        return refuse(Refusal::problem(err::ERR_CONCEALED_NOT_FOUND));
    };
    let Ok(req) = serde_json::from_slice::<InstallationPatch>(body) else {
        return refuse(Refusal::problem(mgt::MGT_FIELD_INVALID));
    };
    let change = match req.check() {
        Ok(c) => c,
        Err(CreateRefusal::Unsupported(field)) => return refuse(unsupported(field)),
        Err(CreateRefusal::Field(field)) => return refuse(Refusal::field(field)),
    };
    match p.install_txn(|t| accept_update(t, a, id, change)) {
        Ok(Patched::Replay(body)) => Answer::Replayed(202, body),
        Ok(Patched::New(body, location)) => Answer::Located(202, body, location),
        Err(code) => refuse(Refusal::problem(code)),
    }
}

/// The 202 body of operation `op` on installation `id`: the installation, the operation as it stands, the warning.
fn accepted_body(id: InstallationId, op: &OperationRecord) -> Option<Vec<u8>> {
    serde_json::to_vec(&InstallationAccepted {
        installation_id: id,
        operation: Operation::from_record(op, true).ok()?,
        warnings: vec![plugin_change_warning()],
    })
    .ok()
}

/// The installation and state an update's batch journalled for operation `op`: the `0x8032` frame right before the
/// operation's first `0x0040` frame, in the same batch ([`accept_update`] writes the record, the operation and the
/// audit record in that order). `None` when `op` was not an update (a create's batch also starts with its record,
/// in state `activating`, which no update writes).
fn patched_state(
    frames: &[Frame],
    op: &OperationId,
) -> Option<(InstallationId, InstallationState)> {
    let at = frames.iter().position(|f| {
        f.record_type == mop::RECORD_TYPE
            && mop::decode_operation_record(&f.payload, f.payload_version)
                .is_ok_and(|r| r.operation_id == *op && r.rev == 1)
    })?;
    let first = frames.get(at)?;
    let prev = frames.get(at.checked_sub(1)?)?;
    if prev.record_type != irec::RECORD_TYPE || prev.seq.checked_add(1) != Some(first.seq) {
        return None;
    }
    let r = irec::decode(&prev.payload, prev.payload_version).ok()?;
    (r.state != InstallationState::Activating).then_some((r.installation_id, r.state))
}

/// The store step of an update (S2.2 task 5b; [`update_installation`]'s step 2):
/// 1. a key this principal already used on these routes replays its first answer when it was an update of the same
///    installation to the same state, and is `ERR_IDEMPOTENCY_KEY_REUSED` otherwise (a create's key included). A
///    replay is not re-checked against `If-Match`: the revision it changed has moved on;
/// 2. the installation must have a `0x8032` record: otherwise the concealed 404;
/// 3. `If-Match` must be its revision `"<n>"`, `n` the number of its `0x8032` records (SEAM-17 INV-MGT-11):
///    otherwise `ERR_REVISION_CONFLICT`;
/// 4. it must be its instance's newest record, `active` or `staged` (SEAM-16 §3.7.2's only edges of a desired-state
///    change): otherwise `ERR_FAILED_PREREQUISITE`. An enable also needs its release still a staged record eligible
///    under the node's mode (SEAM-19 INV-DEP-14: `DEP_DEV_ONLY_ARTIFACT`); a disable needs nothing of the release
///    (SEAM-17 INV-MGT-18);
/// 5. one batch: the `0x8032` record in the new state at the same generation (`staged` is payload version 2), the
///    `plugin_installation` operation already `succeeded`, and `ext.installation.disabled` or
///    `ext.installation.activated` (action 41). The 202 follows its `fdatasync` (SEAM-17 INV-MGT-07).
///
/// The provider unit is not started or stopped here: the create does not start it either, and no agent producer of
/// the helper's `UnitControl` exists yet (owed).
fn accept_update(
    t: InstallTxn<'_>,
    a: &PatchAsk<'_>,
    id: InstallationId,
    change: DesiredChange,
) -> Result<Patched, ErrorCode> {
    // S6-R18b: an unreadable store is never appended to
    if t.ops.unreadable() {
        return Err(err::ERR_DEPENDENCY_UNAVAILABLE);
    }
    let records = installation_records(t.journal.frames())?;
    let target = installation_path(&id);
    let want = match change {
        DesiredChange::Enable => InstallationState::Active,
        DesiredChange::Disable => InstallationState::Staged,
    };
    // 1. SEAM-20 §3.17: the key is this principal's on these routes; a replay never applies again
    let used = t
        .ops
        .newest()
        .into_iter()
        .find(|r| {
            r.kind == OperationKind::PluginInstallation
                && r.initiated_by == a.owner
                && r.idempotency_key.as_deref() == Some(a.key)
        })
        .cloned();
    if let Some(first) = used {
        let same = first.target == target
            && first.rev == 1
            && first.state == OperationState::Succeeded
            && patched_state(t.journal.frames(), &first.operation_id) == Some((id, want));
        if !same {
            return Err(err::ERR_IDEMPOTENCY_KEY_REUSED);
        }
        return accepted_body(id, &first)
            .map(Patched::Replay)
            .ok_or(err::ERR_INTERNAL);
    }
    // 2. SEAM-17 INV-MGT-09: an unknown installation is the concealed 404
    let Some(latest) = records.iter().rev().find(|r| r.installation_id == id) else {
        return Err(err::ERR_CONCEALED_NOT_FOUND);
    };
    // 3. SEAM-17 INV-MGT-11: a stale revision is 412, with nothing journalled
    let revision = records.iter().filter(|r| r.installation_id == id).count();
    if a.if_match != format!("\"{revision}\"") {
        return Err(err::ERR_REVISION_CONFLICT);
    }
    // 4. SEAM-16 §3.7.2: only active <-> staged, on the instance's current installation
    let current = records
        .iter()
        .rev()
        .find(|r| r.instance == latest.instance)
        .map(|r| r.installation_id);
    if current != Some(id)
        || !matches!(
            latest.state,
            InstallationState::Active | InstallationState::Staged
        )
    {
        return Err(err::ERR_FAILED_PREREQUISITE);
    }
    if change == DesiredChange::Enable {
        let rec = t
            .staged
            .get(&latest.artifact)
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        // SEAM-19 INV-DEP-14: a development-verified release is never enabled outside its development epoch
        if !eligible(rec.mode, rec.development_epoch, Some(t.mode)) {
            return Err(dep::DEP_DEV_ONLY_ARTIFACT);
        }
    }
    let node = t
        .journal
        .node_id()
        .and_then(|n| NodeId::from_bytes(n).ok())
        .ok_or(err::ERR_INTERNAL)?;
    let operation_id = OperationId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let record = InstallationRecord {
        state: want,
        dep_code: None,
        floor: None,
        ..latest.clone()
    };
    let op = OperationRecord {
        operation_id,
        kind: OperationKind::PluginInstallation,
        state: OperationState::Succeeded,
        target,
        initiated_by: a.owner,
        origin: a.origin,
        idempotency_key: Some(a.key.to_owned()),
        development_epoch: t.mode.epoch,
        accepted_unix_ms: t.now_unix_ms,
        finished_unix_ms: Some(t.now_unix_ms),
        error_detail_code: None,
        rev: 1,
    };
    let audited = Started {
        installation_id: id,
        operation_id,
        owner: a.owner,
        node,
        instance: latest.instance,
        artifact: ArtifactDigest(latest.artifact),
        // the audit's generation is `from + 1`: the record's own, kept
        from: latest.generation.saturating_sub(1),
        epoch: t.mode.epoch,
        seq: 0,
        action: ACTION_PLUGIN_INSTALLATION_UPDATE,
    };
    let event = match want {
        InstallationState::Staged => Change::Disabled,
        _ => Change::Activated,
    };
    let batch = vec![
        record_entry(&record)?,
        op_entry(&op)?,
        audit_entry(&audited, t.now_unix_ms, event)?,
    ];
    // SEAM-17 INV-MGT-07: the 202 is answered only after this batch's fdatasync
    // SEAM-19 INV-DEP-09: one change is one batch: the state, its operation and its audit record land together
    t.journal.append_batch(&batch).map_err(|e| {
        tracing::warn!(error = %e, "installations: the update batch was not journalled");
        e.code(PersistPhase::Append)
    })?;
    t.ops.apply(op.clone());
    tracing::info!(
        f.installation_id = %id.to_text(),
        f.operation_id = %operation_id.to_text(),
        f.instance = latest.instance.as_str(),
        f.generation = latest.generation,
        f.from_state = latest.state.name(),
        f.to_state = want.name(),
        f.revision = revision.saturating_add(1),
        "plugin installation desired state updated"
    );
    let body = accepted_body(id, &op).ok_or(err::ERR_INTERNAL)?;
    Ok(Patched::New(
        body,
        format!("{OPERATIONS_PATH}/{}", operation_id.to_text()),
    ))
}

fn record_entry(r: &InstallationRecord) -> Result<Entry, ErrorCode> {
    let payload = irec::encode(r).map_err(|e| {
        tracing::warn!(error = e.class(), "installations: no 0x8032 record");
        err::ERR_INTERNAL
    })?;
    // S2.2 task 5b: state 6 (staged) is payload version 2, every other state version 1
    Ok((irec::RECORD_TYPE, r.payload_version(), payload))
}

fn op_entry(op: &OperationRecord) -> Result<Entry, ErrorCode> {
    ops::entry(op).map_err(|e| {
        tracing::warn!(f.operation_id = %op.operation_id.to_text(), error = %e, "installations: no 0x0040 record");
        err::ERR_INTERNAL
    })
}

/// Which `ext.installation.*` event a batch carries.
#[derive(Clone, Copy, Debug)]
enum Change<'a> {
    Activating,
    Activated,
    /// With its registered SEAM-20 code name.
    Failed(&'a str),
    /// S2.2 task 5b: the update's `disabled` (the record's `Staged`).
    Disabled,
}

/// The J1 audit event of `s` reaching `c` (SEAM-18 `ext.installation.*`, node stream, A1): the installation is the
/// target; the details carry the instance, the artifact and the generation `n + 1`, and `code` when failed.
fn audit_event(
    event_id: [u8; 16],
    s: &Started,
    occurred_unix_ns: i64,
    c: Change<'_>,
) -> AuditEvent {
    let node = s.node.as_bytes().to_vec();
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.clone(),
        ..Default::default()
    };
    let change = |code: &str| proto::ExtInstallationChange {
        instance: s.instance.as_str().to_owned(),
        artifact: s.artifact.0.to_vec(),
        generation: s.from.saturating_add(1),
        code: code.to_owned(),
    };
    let (kind_code, outcome, details) = match c {
        Change::Activating => (
            kinds::EXT_INSTALLATION_ACTIVATING,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationActivating(change("")),
        ),
        Change::Activated => (
            kinds::EXT_INSTALLATION_ACTIVATED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationActivated(change("")),
        ),
        Change::Failed(code) => (
            kinds::EXT_INSTALLATION_FAILED,
            AuditOutcome::Failed(proto::Failed {
                error_code: code.to_owned(),
            }),
            Details::ExtInstallationFailed(change(code)),
        ),
        Change::Disabled => (
            kinds::EXT_INSTALLATION_DISABLED,
            AuditOutcome::Succeeded(proto::Succeeded {}),
            Details::ExtInstallationDisabled(change("")),
        ),
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code,
        stream: Some(proto::AuditStreamRef {
            scope: Some(scope.clone()),
            stream_kind: proto::StreamKind::J1 as i32,
            partition: vec![],
        }),
        occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: node,
                service: "agent".into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: s.owner.as_bytes().to_vec(),
                realm: "local".into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: s.installation_id.as_bytes().to_vec(),
        }),
        action: s.action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    }
}

/// The `0x0100` record of [`audit_event`] under a fresh event ID (`[mint.kinds]` grants the agent 0x00A3).
fn audit_entry(s: &Started, now_unix_ms: u64, c: Change<'_>) -> Result<Entry, ErrorCode> {
    let at = super::claim_audit::unix_ns(now_unix_ms).ok_or(err::ERR_INTERNAL)?;
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| err::ERR_INTERNAL)?;
    let ev = audit_event(*id.as_bytes(), s, at, c);
    let bytes = encode(&ev).map_err(|e| {
        tracing::warn!(error = ?e, "installations: no audit record");
        err::ERR_INTERNAL
    })?;
    let version = u16::try_from(SCHEMA_VERSION).map_err(|_| err::ERR_INTERNAL)?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// Runs the helper steps of `s` on their own thread; a thread that cannot start fails the installation now.
fn spawn(p: &Arc<PackageHost>, s: Started) {
    let host = Arc::clone(p);
    let worker = s.clone();
    let spawned = std::thread::Builder::new()
        .name("nv-stx-install".to_owned())
        .spawn(move || run(&host, &worker));
    if spawned.is_err() {
        tracing::error!(f.installation_id = %s.installation_id.to_text(), "installations: no worker thread");
        finish(p, &s, Step::Refused(name(err::ERR_INTERNAL)));
    }
}

/// What one helper request came to.
#[derive(Debug, PartialEq, Eq)]
enum Step {
    Executed,
    /// Refused or failed, with the registered SEAM-20 code name to journal.
    Refused(String),
    /// No result within the wait: the outcome is unknown.
    Unknown,
}

fn name(code: ErrorCode) -> String {
    code.name().unwrap_or("ERR_INTERNAL").to_owned()
}

/// SEAM-19 §3.17 steps 2-4 of `s`.
fn run(p: &PackageHost, s: &Started) {
    let step = match ask(
        p,
        s,
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    ) {
        Step::Executed => ask(
            p,
            s,
            HelperAction::ActivateGeneration {
                target: ActivationTarget::Installation(s.instance),
                artifact: s.artifact,
                generation: s.from,
            },
        ),
        other => other,
    };
    finish(p, s, step);
}

/// Queues one helper request for `s` and waits for its result, through [`helper::submit`]: one request in the helper
/// queue at a time, for every producer that names the same queue directory. A failed submit is a refusal only when
/// the request provably never reached the helper; otherwise the outcome is unknown.
fn ask(p: &PackageHost, s: &Started, action: HelperAction) -> Step {
    let (queue, results, wait) = p.helper();
    let Ok(request_id) = OperationId::generate(&mut OsEntropy(SystemRandom::new())) else {
        return Step::Refused(name(err::ERR_INTERNAL));
    };
    let req = HelperRequest {
        request_id,
        node_id: s.node,
        journal_seq: s.seq,
        expected_development_epoch: s.epoch,
        action,
    };
    let verb = req.action.verb();
    match helper::submit(queue, results, &req, wait) {
        Ok(Some((Outcome::Executed, _, _))) => Step::Executed,
        Ok(Some((Outcome::Refused, code, _))) => {
            // the record carries a registered code only: the helper's, else its generic refusal
            let code = code
                .filter(|c| registry::lookup_name(c).is_some())
                .unwrap_or_else(|| name(dep::DEP_HELPER_REFUSED));
            tracing::warn!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.dep_code = %code, "installations: the helper refused");
            Step::Refused(code)
        }
        Ok(None) => {
            tracing::warn!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.request_id = %request_id, "installations: no helper result in time; the outcome is unknown");
            Step::Unknown
        }
        Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
            tracing::error!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, f.request_id = %request_id, "installations: the helper's result file is not a result; the outcome is unknown");
            Step::Unknown
        }
        Err(e) => {
            // SEAM-20 INV-ERR-13: a refusal only if the request is provably not with the helper (never queued, or
            // withdrawn now); a request the helper may have taken leaves the outcome unknown
            let not_with_helper = match std::fs::remove_file(queue.join(req.file_name())) {
                Ok(()) => true,
                Err(r) => r.kind() == std::io::ErrorKind::NotFound && !queued_ever(&e),
            };
            tracing::error!(f.installation_id = %s.installation_id.to_text(), f.verb = verb, error = %e, not_with_helper, "installations: the helper request failed");
            if not_with_helper {
                Step::Refused(name(dep::DEP_HELPER_REFUSED))
            } else {
                Step::Unknown
            }
        }
    }
}

/// Whether a failed [`helper::submit`] may have placed its request: only an error after the rename (the queue
/// directory's `fsync`, or reading the results) can have; opening or locking the queue and writing the `.json.tmp` fail
/// before anything is visible to the helper. Without a way to tell them apart from the error alone, any error but a
/// missing queue directory counts as possibly placed.
fn queued_ever(e: &std::io::Error) -> bool {
    e.kind() != std::io::ErrorKind::NotFound
}

/// Journals the outcome of `s` in one batch: the `0x8032` record, the operation's next rev and the audit record (an
/// unknown outcome writes only the operation's `awaiting_reconciliation` rev).
fn finish(p: &PackageHost, s: &Started, step: Step) {
    let done = p.install_txn(|t| {
        let prev = t
            .ops
            .get(&s.operation_id)
            .filter(|r| !r.state.is_terminal())
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let record = |state: InstallationState, dep_code: Option<String>| InstallationRecord {
            installation_id: s.installation_id,
            instance: s.instance,
            artifact: s.artifact.0,
            generation: s.from.saturating_add(1),
            state,
            dep_code,
            floor: None,
        };
        let (op, batch) = match &step {
            Step::Executed => {
                let op = ops::next(prev, OperationState::Succeeded, None, t.now_unix_ms);
                let batch = vec![
                    record_entry(&record(InstallationState::Active, None))?,
                    op_entry(&op)?,
                    audit_entry(s, t.now_unix_ms, Change::Activated)?,
                ];
                (op, batch)
            }
            Step::Refused(code) => {
                let op = ops::next(
                    prev,
                    OperationState::Failed,
                    Some(code.as_str()),
                    t.now_unix_ms,
                );
                let batch = vec![
                    record_entry(&record(InstallationState::Failed, Some(code.clone())))?,
                    op_entry(&op)?,
                    audit_entry(s, t.now_unix_ms, Change::Failed(code))?,
                ];
                (op, batch)
            }
            Step::Unknown => {
                let op = ops::next(
                    prev,
                    OperationState::AwaitingReconciliation,
                    None,
                    t.now_unix_ms,
                );
                let batch = vec![op_entry(&op)?];
                (op, batch)
            }
        };
        // SEAM-19 INV-DEP-09: the outcome and its operation rev land together or not at all
        t.journal
            .append_batch(&batch)
            .map_err(|e| e.code(PersistPhase::Append))?;
        t.ops.apply(op);
        Ok(())
    });
    match done {
        Ok(()) => tracing::info!(
            f.installation_id = %s.installation_id.to_text(),
            f.instance = s.instance.as_str(),
            f.generation = s.from.saturating_add(1),
            outcome = ?step,
            "plugin installation settled"
        ),
        Err(code) => tracing::error!(
            f.installation_id = %s.installation_id.to_text(),
            f.code = code.name().unwrap_or("?"),
            outcome = ?step,
            "installations: the outcome was not journalled; a restart leaves the operation awaiting reconciliation"
        ),
    }
}
