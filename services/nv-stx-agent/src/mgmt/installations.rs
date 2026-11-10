//! `POST /v1/system/plugin-installations` (`system.plugin_installations.create`, SEAM-17 §3.14.3; WP-D0-07 S1.7 PR-2):
//! SEAM-19 §3.17 steps 1-4 of a provider installation, through the helper's `InstallRelease` and `ActivateGeneration`
//! verbs (S1.7 PR-1), then the provider's start (S2.2 task 5d-b-1): after `active` is journalled, the agent queues the
//! helper's `UnitControl Start` of `nv-stx-provider@<instance>.socket` with `journal_seq` = that `active` record, and
//! the run set (`super::providers`) adds the instance's supervisor, whose verified `nvpv/1` HELLO is the effective
//! state (`running` or `unavailable`). The run set is recomputed after every `0x8032` append (the `activating` record,
//! then the outcome). A Start the helper refused, or that never ran, is re-issued by the provider set while the
//! instance's socket is missing ([`starter`]; `super::providers::ProviderSet::restart_missing`), bound to the latest
//! active record and rate-limited. An instance whose latest record is failed, removed or revoked and whose socket unit
//! still listens gets the helper's `UnitControl Stop` the same way, bound to that record ([`stopper`]; S2.2 task 5d-b,
//! `super::providers::ProviderSet::stop_unwanted`).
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

use std::str::FromStr;
use std::sync::Arc;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_config::helper::{
    self, ActivationTarget, HelperAction, HelperRequest, HostedInstance, Outcome, UnitOp,
};
use nv_stx_config::installation_record::{self as irec, InstallationRecord, InstallationState};
use nv_stx_config::provider_run;
use nv_stx_errors::{ErrorCode, dep, err, mgt, registry};
use nv_stx_journal::frame::Frame;
use nv_stx_mgmt_api::installation::{
    CreateRefusal, INSTALLATIONS_PATH, InstallationAccepted, InstallationCreate,
    plugin_change_warning,
};
use nv_stx_mgmt_api::operation::{
    Operation, OperationKind, OperationRecord, OperationState, Origin,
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
/// The audit target's `resource_kind`.
const RESOURCE_KIND: &str = "plugin_installation";

/// Whether `method` and `target` are this route.
pub(crate) fn is_route(method: &str, target: &str) -> bool {
    method == "POST" && target == INSTALLATIONS_PATH
}

/// The route on `agent.mgmt`: an unrestricted `node.admin` session (SEAM-14 INV-AUZ-13).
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
    // SEAM-17 INV-MGT-10: the key is read from the head, before the body, so a replay is decided on it
    let key = match idempotency_key(&head) {
        Ok(k) => k,
        Err(r) => return Answer::Refused(r),
    };
    match read_body(s, &head, MAX_BODY_BYTES).await {
        Ok(body) => create(p, session.principal_id, &key, &body),
        Err(r) => Answer::Refused(r),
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
}

impl Started {
    /// What its helper requests are bound to, at `seq`.
    const fn bound(&self, seq: u64) -> Bound {
        Bound {
            installation_id: self.installation_id,
            node: self.node,
            epoch: self.epoch,
            seq,
        }
    }
}

/// What one helper request is bound to: the installation it serves (for the logs), the node, the persisted
/// development epoch and the `0x8032` record's seq.
#[derive(Clone, Copy, Debug)]
struct Bound {
    installation_id: InstallationId,
    node: NodeId,
    epoch: DevelopmentEpoch,
    seq: u64,
}

/// What the store step decided.
enum Accepted {
    New(Box<Started>, OperationRecord),
    Replay(OperationRecord),
}

/// `POST /v1/system/plugin-installations` for `owner`, once the caller is authorized (module doc).
pub(crate) fn create(p: &Arc<PackageHost>, owner: PrincipalId, key: &str, body: &[u8]) -> Answer {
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
    // 3. SEAM-19 §3.17: the caller's n is the instance's current generation
    let current = records
        .iter()
        .rev()
        .find(|r| r.instance == a.instance && r.state == InstallationState::Active)
        .map_or(0, |r| r.generation);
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
        origin: Origin::HttpNode,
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

fn record_entry(r: &InstallationRecord) -> Result<Entry, ErrorCode> {
    let payload = irec::encode(r).map_err(|e| {
        tracing::warn!(error = e.class(), "installations: no 0x8032 record");
        err::ERR_INTERNAL
    })?;
    Ok((irec::RECORD_TYPE, irec::PAYLOAD_VERSION, payload))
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
        action: ACTION_PLUGIN_INSTALLATION,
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

/// SEAM-19 §3.17 steps 2-4 of `s`, then the provider's start (module doc).
fn run(p: &PackageHost, s: &Started) {
    // plan decision 1: the `activating` record was just appended; the instance leaves the run set until it is active
    p.reconcile_providers();
    let bound = s.bound(s.seq);
    let step = match ask(
        p,
        &bound,
        HelperAction::InstallRelease {
            artifact: s.artifact,
        },
    ) {
        Step::Executed => ask(
            p,
            &bound,
            HelperAction::ActivateGeneration {
                target: ActivationTarget::Installation(s.instance),
                artifact: s.artifact,
                generation: s.from,
            },
        ),
        other => other,
    };
    if let Some(active_seq) = finish(p, s, step) {
        start_unit(p, &s.bound(active_seq), s.instance, s.artifact);
    }
    p.reconcile_providers();
}

/// The helper `UnitControl Start` of `instance`'s provider socket, authorized by the `active` record at `b.seq` (S2.2
/// task 5d-b-1). The helper reads that record itself; its answer is logged and returned, and the effective state comes
/// from the supervisor's HELLO, never from this answer.
fn start_unit(
    p: &PackageHost,
    b: &Bound,
    instance: HostedInstance,
    artifact: ArtifactDigest,
) -> Step {
    let unit = provider_run::provider_socket(instance);
    let Ok(unit) = unit.parse() else {
        tracing::error!(f.unit = %unit, "installations: the provider socket is not a unit name");
        return Step::Refused(name(err::ERR_INTERNAL));
    };
    let step = ask(
        p,
        b,
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Start,
            expected_release: artifact,
            // SEAM-19 INV-DEP-34: a provider unit takes no instance token
            instance_token: None,
        },
    );
    match &step {
        Step::Executed => tracing::info!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = b.seq,
            "plugin installation: the provider socket started"
        ),
        other => tracing::warn!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = b.seq,
            outcome = ?other,
            "plugin installation: the provider socket did not start; the provider stays unavailable"
        ),
    }
    step
}

/// The [`Starter`](super::providers::Starter) the provider set re-issues a missing socket's Start through (S2.2 task
/// 5d-b-1, fsp01 10 November 2026: a refused Start was never re-issued). It holds the store weakly (the store holds
/// the set).
pub(crate) fn starter(p: &Arc<PackageHost>) -> super::providers::Starter {
    let weak = Arc::downgrade(p);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        weak.upgrade()
            .is_some_and(|p| restart_unit(&p, instance, seq) == Step::Executed)
    })
}

/// Re-issues `instance`'s `UnitControl Start` bound to the `0x8032` record at `seq`, only while that record is still
/// the instance's latest and runs (active and enabled): its artifact is the `expected_release`, the persisted epoch
/// and the node ID are read now, under the store's hold. Anything else queues nothing. Blocking (the helper wait).
fn restart_unit(p: &PackageHost, instance: HostedInstance, seq: u64) -> Step {
    let read = p.install_txn(|t| {
        let fold = provider_run::fold(t.journal.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        // SEAM-19 INV-DEP-34: the Start is bound to the instance's latest record, and only an active, enabled one
        let (installation_id, artifact) = fold
            .latest(instance.as_str())
            .filter(|(s, r)| *s == seq && provider_run::runs(r))
            .map(|(_, r)| (r.installation_id, r.artifact))
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        Ok((
            Bound {
                installation_id,
                node,
                epoch: t.mode.epoch,
                seq,
            },
            ArtifactDigest(artifact),
        ))
    });
    match read {
        Ok((b, artifact)) => start_unit(p, &b, instance, artifact),
        Err(code) => {
            tracing::warn!(f.instance = instance.as_str(), f.journal_seq = seq, f.dep_code = %name(code),
                "installations: the provider start is no longer owed; nothing queued");
            Step::Refused(name(code))
        }
    }
}

/// The [`Stopper`](super::providers::Stopper) the provider set queues an owed Stop through (S2.2 task 5d-b: a revoked,
/// removed or failed installation's provider kept running). It holds the store weakly (the store holds the set).
pub(crate) fn stopper(p: &Arc<PackageHost>) -> super::providers::Stopper {
    let weak = Arc::downgrade(p);
    Arc::new(move |instance: HostedInstance, seq: u64| {
        weak.upgrade()
            .is_some_and(|p| stop_unit(&p, instance, seq) == Step::Executed)
    })
}

/// Queues `instance`'s `UnitControl Stop` bound to the `0x8032` record at `seq`, only while that record is still in
/// the journal's stop set (the instance's latest record, failed, removed or revoked: `Fold::stop_set`), with its
/// artifact as `expected_release` and the persisted epoch and node ID read now, under the store's hold. The helper
/// stops the socket, then the service. Anything else queues nothing (an unreadable journal included: A1 mirror).
/// Blocking (the helper wait).
fn stop_unit(p: &PackageHost, instance: HostedInstance, seq: u64) -> Step {
    let read = p.install_txn(|t| {
        let fold = provider_run::fold(t.journal.frames().iter().map(|f| {
            (
                f.seq,
                f.record_type,
                f.payload_version,
                f.payload.as_slice(),
            )
        }))
        .map_err(|_| err::ERR_DEPENDENCY_UNAVAILABLE)?;
        // SEAM-19 INV-DEP-34: the Stop is bound to the instance's latest record, and only one that does not run (A2)
        if fold.stop_set().get(instance.as_str()) != Some(&seq) {
            return Err(err::ERR_FAILED_PREREQUISITE);
        }
        let (installation_id, artifact) = fold
            .at(seq)
            .map(|r| (r.installation_id, r.artifact))
            .ok_or(err::ERR_FAILED_PREREQUISITE)?;
        let node = t
            .journal
            .node_id()
            .and_then(|n| NodeId::from_bytes(n).ok())
            .ok_or(err::ERR_INTERNAL)?;
        Ok((
            Bound {
                installation_id,
                node,
                epoch: t.mode.epoch,
                seq,
            },
            ArtifactDigest(artifact),
        ))
    });
    let (b, artifact) = match read {
        Ok(r) => r,
        Err(code) => {
            tracing::warn!(f.instance = instance.as_str(), f.journal_seq = seq, f.dep_code = %name(code),
                "installations: the provider stop is no longer owed; nothing queued");
            return Step::Refused(name(code));
        }
    };
    let unit = provider_run::provider_socket(instance);
    let Ok(unit) = unit.parse() else {
        tracing::error!(f.unit = %unit, "installations: the provider socket is not a unit name");
        return Step::Refused(name(err::ERR_INTERNAL));
    };
    let step = ask(
        p,
        &b,
        HelperAction::UnitControl {
            unit,
            op: UnitOp::Stop,
            expected_release: artifact,
            // SEAM-19 INV-DEP-34: a provider unit takes no instance token
            instance_token: None,
        },
    );
    match &step {
        Step::Executed => tracing::info!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = seq,
            "installations: the provider socket and service stopped"
        ),
        other => tracing::warn!(
            f.installation_id = %b.installation_id.to_text(),
            f.instance = instance.as_str(),
            f.journal_seq = seq,
            outcome = ?other,
            "installations: the provider stop did not execute; it is asked again after the stop interval"
        ),
    }
    step
}

/// Queues one helper request bound to `s` and waits for its result, through [`helper::submit`]: one request in the
/// helper queue at a time, for every producer that names the same queue directory. A failed submit is a refusal only
/// when the request provably never reached the helper; otherwise the outcome is unknown.
fn ask(p: &PackageHost, s: &Bound, action: HelperAction) -> Step {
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
/// unknown outcome writes only the operation's `awaiting_reconciliation` rev). Returns the seq of the `active` record
/// once it is durable, `None` for every other outcome.
fn finish(p: &PackageHost, s: &Started, step: Step) -> Option<u64> {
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
        // the `active` record's seq: the start's journal_seq (the batch's only 0x8032 frame, now the newest)
        Ok((step == Step::Executed).then(|| {
            t.journal
                .frames()
                .iter()
                .rev()
                .find(|f| f.record_type == irec::RECORD_TYPE)
                .map(|f| f.seq)
        }))
    });
    match done {
        Ok(active_seq) => {
            tracing::info!(
                f.installation_id = %s.installation_id.to_text(),
                f.instance = s.instance.as_str(),
                f.generation = s.from.saturating_add(1),
                outcome = ?step,
                "plugin installation settled"
            );
            active_seq.flatten()
        }
        Err(code) => {
            tracing::error!(
                f.installation_id = %s.installation_id.to_text(),
                f.code = code.name().unwrap_or("?"),
                outcome = ?step,
                "installations: the outcome was not journalled; a restart leaves the operation awaiting reconciliation"
            );
            None
        }
    }
}
