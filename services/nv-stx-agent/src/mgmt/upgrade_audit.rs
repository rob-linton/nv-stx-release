//! The J1 records of the core-upgrade routes (WP-D0-10 task 2): one SEAM-18 `dep.upgrade.planned` (0x000A0009) or
//! `dep.upgrade.started` (0x000A000A) event, node stream, A1, written by [`crate::mgmt::package`] in the same
//! host-journal batch as the upgrade's own `0x8041` `planned` or `started` record, so the record and its audit are
//! committed together, by one `fdatasync`, or not at all, before the 2xx (SEAM-17 INV-MGT-07; SEAM-18 INV-TEL-02).
//!
//! - Stream and target: `Node(<this node>)`, J1; the target is the upgrade (`core_upgrade`, its `OperationId`), which
//!   is also the event's `operation_id`.
//! - Actor: the route's principal as a `local` principal (a `node.admin` session on `agent.mgmt`, or the binding's
//!   console delegate over the channel); claim class RuntimeObserved; action 82 = `system.upgrades.create` or 78 =
//!   `system.upgrades.start` (SEAM-17's MGT audit_code; numbers agreed with nv-stx4, 10 November 2026).
//! - Mode: the node's mode under the lock the record was journalled with: `development` (its epoch, signature policy
//!   bypassed) in development mode, else `production` (SEAM-18 INV-TEL-44).
//! - Details: `common` (origin `http_node` or `console_channel`; the start is `accepted_async`, its 202 names the
//!   operation), the upgrade's ID, the from and to digests and, for a start, whether the plan drains. Never a key.
//! - A refusal (validation, a conflict, a failing check, including a start journalled `failed_before_boundary`) and a
//!   replay under the same `Idempotency-Key` write no event (the `mgt.trust.updated` pattern).
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.
//!
//! Native-dependency service upgrades (S2.2 task 7b; [`service_audit_record`]) reuse the two kinds: the plan's
//! `dep.upgrade.planned` (action 85, `system.service_upgrades.create`) and the start's `dep.upgrade.started` (action
//! 86, `system.service_upgrades.start`), each in the batch of the upgrade's `0x0040` operation record and its `0x0042`
//! idempotency record. The target is `service_upgrade` and its operation ID; `from_digest` is all zero (nothing is
//! replaced), `to_digest` the staged artifact, `drain_required` false. The helper's outcome is journalled without an
//! audit record (like a core upgrade's completion today; `dep.helper.*` is owed).
//!
//! The local verb (`nv-stxctl core update`, `POST /local/v1/core/update` on `agent.admin.local`, [`Asker::LocalRoot`];
//! #upgrade-audit review LOW-1): it plans and starts in one call, so its one `0x8041` record is `started` (no
//! `planned` record is journalled; [`crate::mgmt::package::PackageHost::start_core_update`]) and it writes ONE
//! `dep.upgrade.started` event, in that record's batch, before the 202. No `dep.upgrade.planned` is written for it.
//! - Actor: node-root, the kernel's peer (`uid` 0 and the caller's `gid` and `pid` from `SO_PEERCRED`; SEAM-17
//!   OD-MGT-13), as `mgt.trust.reprovisioned` records it; origin `local_socket`; action 79 = `local.core.update` (the
//!   next free MGT audit_code; not a route-registry row, like `local.trust.reprovision`'s 12; the SEAM-17 §3.2 row is
//!   owed by the seam owner). The socket mints no request ID for a success, so `request_id` is empty, as in the
//!   reprovision record. The 202 names the upgrade, so `accepted_async` is set.
//! - A refusal, a failing check journalled `failed_before_boundary` included, writes no event; a refused (non-root)
//!   peer keeps its `dev.mode.refused` record (`unrouted`), as the reprovision route's.
//!
//! The agent's self-settle (q134, XO 22 Nov: settled by the product, no operator step; [`Asker::Agent`]): actor the
//! system `agent`, origin `local_socket` (the card's own start-up reconcile, no request), no request ID.
//! - The revert it starts is a new `0x8041` `started` record (`to_digest` = the settling upgrade's `from_digest`) with
//!   one `dep.upgrade.started` event in its batch, action 78 and operation `system.upgrades.start`, as a route's start.
//! - Each record that settles an `activation_uncertain` or `failed_after_boundary` upgrade (`completed`,
//!   `reverted_uncommitted`, `superseded_by_loaded`) is journalled with one `dep.upgrade.settled` event (0x000A000D)
//!   in its batch: action [`ACTION_UPGRADES_SETTLE`] (`agent.upgrade.settle`), details the upgrade, its digests, the
//!   state code it settled into and the loaded digest. Both numbers are the XO register's (23 November 2026). The
//!   loaded digest is empty only for a `reverted_uncommitted` record from the all-zero bootstrap `from_digest`, settled
//!   by its `0x0044` from fingerprint with key 11 absent (XO ruling on #3905's MAJOR).

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::upgrade_record::{CoreUpgradeRecord, Drain, StateCode};
use nv_stx_telemetry::audit::kinds::{
    DEP_UPGRADE_PLANNED, DEP_UPGRADE_SETTLED, DEP_UPGRADE_STARTED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::{AuditEventId, PrincipalId, RequestId};

use crate::devmode::ModeState;
use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of `dep.upgrade.planned`: SEAM-17's MGT audit_code 82, `system.upgrades.create`
/// (SEAM-17 owner ruling: 77 is taken by #1909's `system.plugin_installations.revoke`).
pub(crate) const ACTION_UPGRADES_CREATE: u32 = 82;
/// `action` of `dep.upgrade.started`: SEAM-17's MGT audit_code 78, `system.upgrades.start`.
pub(crate) const ACTION_UPGRADES_START: u32 = 78;
/// `action` of the local verb's `dep.upgrade.started`: MGT audit_code 79, `local.core.update` (the next free code;
/// not a registry row, as `local.trust.reprovision`'s 12; the SEAM-17 §3.2 row is owed by the seam owner).
pub(crate) const ACTION_LOCAL_CORE_UPDATE: u32 = 79;
/// `action` of a native-dependency service upgrade's `dep.upgrade.planned`: SEAM-17's MGT audit_code 85,
/// `system.service_upgrades.create` (S2.2 task 7b; 83 and 84 are the recovery routes').
pub(crate) const ACTION_SERVICE_UPGRADES_CREATE: u32 = 85;
/// `action` of a native-dependency service upgrade's `dep.upgrade.started`: MGT audit_code 86,
/// `system.service_upgrades.start`.
pub(crate) const ACTION_SERVICE_UPGRADES_START: u32 = 86;
/// `action` of `dep.upgrade.settled` (`DEP_UPGRADE_SETTLED`, 0x000A000D): MGT audit_code 160, `agent.upgrade.settle`,
/// from the XO register, 23 November 2026 (not a route-registry row: no request asks for it).
pub(crate) const ACTION_UPGRADES_SETTLE: u32 = 160;
/// The self-settle's operation name (`details.common.operation_name`).
const SETTLE_OPERATION: &str = "agent.upgrade.settle";
/// The system actor of the agent's own self-settle.
const AGENT_ACTOR: &str = "agent";
/// The target's `resource_kind` of a service upgrade (SEAM-17 §3.12, `service_upgrade`).
pub(crate) const SERVICE_RESOURCE_KIND: &str = "service_upgrade";
/// The local verb's operation name (`details.common.operation_name`).
const LOCAL_OPERATION: &str = "local.core.update";
/// The target's `resource_kind` (SEAM-17 §3.15 `core_upgrade`).
pub(crate) const RESOURCE_KIND: &str = "core_upgrade";
/// The actor's realm: the agent's local accounts.
const REALM: &str = "local";
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// Where an upgrade request arrived (`details.common.origin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Origin {
    /// `agent.mgmt` (`http_node`).
    Node,
    /// The console channel (`console_channel`), as the binding's console delegate.
    Channel,
}

/// Who asked for a plan or a start, and in which request: the audit record's actor, origin and `request_id`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct UpgradeActor {
    pub(crate) principal: PrincipalId,
    pub(crate) origin: Origin,
    pub(crate) request: RequestId,
}

/// Who journalled an upgrade record: a route's caller, or node-root through the local verb.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Asker<'a> {
    /// `POST /v1/system/upgrades` or its `/start`, on `agent.mgmt` or over the console channel.
    Route(&'a UpgradeActor),
    /// `POST /local/v1/core/update` on `agent.admin.local`: node-root (uid 0) with the peer's `gid` and `pid`.
    LocalRoot { gid: u32, pid: u32 },
    /// The agent itself: its self-settle's revert start (q134, XO 22 Nov: settled by the product, no operator step).
    Agent,
}

/// The kind, action and operation name of `record`'s state as `by` asked for it: a route's `planned` or `started`, or
/// the local verb's `started`; else `None` (no event).
fn step(record: &CoreUpgradeRecord, by: Asker<'_>) -> Option<(u32, u32, &'static str)> {
    match (by, record.state) {
        (Asker::Route(_), StateCode::Planned) => Some((
            DEP_UPGRADE_PLANNED,
            ACTION_UPGRADES_CREATE,
            "system.upgrades.create",
        )),
        (Asker::Route(_), StateCode::Started) => Some((
            DEP_UPGRADE_STARTED,
            ACTION_UPGRADES_START,
            "system.upgrades.start",
        )),
        // the local verb plans and starts in one call: its one record is `started` (module doc)
        (Asker::LocalRoot { .. }, StateCode::Started) => Some((
            DEP_UPGRADE_STARTED,
            ACTION_LOCAL_CORE_UPDATE,
            LOCAL_OPERATION,
        )),
        // the self-revert's start: a start like the route's (coordinator ruling, 23 November 2026)
        (Asker::Agent, StateCode::Started) => Some((
            DEP_UPGRADE_STARTED,
            ACTION_UPGRADES_START,
            "system.upgrades.start",
        )),
        _ => None,
    }
}

/// What one `dep.upgrade.planned` or `dep.upgrade.started` event says about its upgrade: the core upgrade's from its
/// `0x8041` record ([`event`]), a native-dependency service upgrade's from its operation ([`service_event`]).
struct Facts {
    kind_code: u32,
    action: u32,
    operation: &'static str,
    /// The target's `resource_kind`: `core_upgrade` or `service_upgrade`.
    resource_kind: &'static str,
    upgrade_id: [u8; 16],
    from_digest: [u8; 32],
    to_digest: [u8; 32],
    /// A `started` event (`dep.upgrade.started`), else `planned`.
    started: bool,
    drain_required: bool,
    /// A `dep.upgrade.settled` event: the `0x8041` state code settled into and the loaded digest (absent only for a
    /// `reverted_uncommitted` record without one: the bootstrap core's from fingerprint settle).
    settled: Option<(u32, Option<[u8; 32]>)>,
}

/// The event of `by` journalling `record` (its state `planned` or `started`) on `node` at `occurred_unix_ns` in `mode`,
/// unencoded; `None` for any other state, and for a local `planned`.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: Asker<'_>,
    record: &CoreUpgradeRecord,
    mode: ModeState,
) -> Option<AuditEvent> {
    let (kind_code, action, operation) = step(record, by)?;
    let f = Facts {
        kind_code,
        action,
        operation,
        resource_kind: RESOURCE_KIND,
        upgrade_id: *record.upgrade_id.as_bytes(),
        from_digest: record.from_digest,
        to_digest: record.to_digest,
        started: record.state == StateCode::Started,
        drain_required: matches!(record.drain, Drain::Required { .. }),
        settled: None,
    };
    Some(build(event_id, node, occurred_unix_ns, by, &f, mode))
}

/// A native-dependency service upgrade's plan or start, as its audit event names it.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ServiceStep {
    /// The upgrade's operation ID.
    pub(crate) upgrade_id: [u8; 16],
    /// The staged artifact it installs.
    pub(crate) to_digest: [u8; 32],
    /// The start (`dep.upgrade.started`), else the plan (`dep.upgrade.planned`).
    pub(crate) started: bool,
}

/// The event of a native-dependency service upgrade's plan (`started` false) or start (S2.2 task 7b): the same kinds
/// as a core upgrade's, `dep.upgrade.planned` (action 85, `system.service_upgrades.create`) or `dep.upgrade.started`
/// (action 86, `system.service_upgrades.start`), with the target `service_upgrade` and its operation ID. The details'
/// `from_digest` is all zero (no release is replaced: the bootstrap "unknown" form), `to_digest` the staged artifact,
/// and `drain_required` false (SEAM-19 §3.19 step 3 does not apply).
pub(crate) fn service_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: &UpgradeActor,
    step: ServiceStep,
    mode: ModeState,
) -> AuditEvent {
    let ServiceStep {
        upgrade_id,
        to_digest,
        started,
    } = step;
    let (kind_code, action, operation) = if started {
        (
            DEP_UPGRADE_STARTED,
            ACTION_SERVICE_UPGRADES_START,
            "system.service_upgrades.start",
        )
    } else {
        (
            DEP_UPGRADE_PLANNED,
            ACTION_SERVICE_UPGRADES_CREATE,
            "system.service_upgrades.create",
        )
    };
    let f = Facts {
        kind_code,
        action,
        operation,
        resource_kind: SERVICE_RESOURCE_KIND,
        upgrade_id,
        from_digest: [0; 32],
        to_digest,
        started,
        drain_required: false,
        settled: None,
    };
    build(event_id, node, occurred_unix_ns, Asker::Route(by), &f, mode)
}

/// The journal record of [`service_event`], under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn service_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: &UpgradeActor,
    step: ServiceStep,
    mode: ModeState,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = service_event(*id.as_bytes(), node, occurred_unix_ns, by, step, mode);
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// One upgrade event from its facts `f`.
fn build(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: Asker<'_>,
    f: &Facts,
    mode: ModeState,
) -> AuditEvent {
    let Facts {
        kind_code,
        action,
        operation,
        resource_kind,
        started,
        ..
    } = *f;
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let common = proto::MgtCommon {
        origin: match by {
            Asker::Route(UpgradeActor {
                origin: Origin::Node,
                ..
            }) => proto::MgtOrigin::HttpNode,
            Asker::Route(UpgradeActor {
                origin: Origin::Channel,
                ..
            }) => proto::MgtOrigin::ConsoleChannel,
            // the agent's own self-settle runs on the card, for no request: the local origin
            Asker::LocalRoot { .. } | Asker::Agent => proto::MgtOrigin::LocalSocket,
        } as i32,
        operation_name: operation.into(),
        route_registry_version: 1,
        // the start's 202 names the upgrade as its operation (SEAM-17 §3.23), as does the local verb's; the plan's 201
        // is the resource
        accepted_async: started,
    };
    let upgrade_id = f.upgrade_id.to_vec();
    let details = if let Some((state, loaded)) = f.settled {
        Details::DepUpgradeSettled(proto::DepUpgradeSettled {
            common: Some(common),
            upgrade_id: upgrade_id.clone(),
            from_digest: f.from_digest.to_vec(),
            to_digest: f.to_digest.to_vec(),
            state,
            // an absent loaded digest is an empty field, never an executable hash (XO ruling on #3905's MAJOR)
            loaded_digest: loaded.map(|l| l.to_vec()).unwrap_or_default(),
        })
    } else if started {
        Details::DepUpgradeStarted(proto::DepUpgradeStarted {
            common: Some(common),
            upgrade_id: upgrade_id.clone(),
            from_digest: f.from_digest.to_vec(),
            to_digest: f.to_digest.to_vec(),
            drain_required: f.drain_required,
        })
    } else {
        Details::DepUpgradePlanned(proto::DepUpgradePlanned {
            common: Some(common),
            upgrade_id: upgrade_id.clone(),
            from_digest: f.from_digest.to_vec(),
            to_digest: f.to_digest.to_vec(),
        })
    };
    // SEAM-18 INV-TEL-44: the mode stamp records the development epoch and the signature bypass
    let stamp = if mode.mode == NodeMode::Development {
        Mode::Development(proto::Development {
            epoch: mode.epoch.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })
    } else {
        Mode::Production(proto::Production {})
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
                node_id: node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(match by {
                Asker::Route(r) => ActorForm::Principal(proto::PrincipalActor {
                    principal_id: r.principal.as_bytes().to_vec(),
                    realm: REALM.into(),
                    ..Default::default()
                }),
                // SEAM-17 OD-MGT-13: the actor is the kernel's peer, uid 0 = node-root (as mgt.trust.reprovisioned)
                Asker::LocalRoot { gid, pid } => ActorForm::NodeRoot(proto::NodeRootActor {
                    uid: 0,
                    gid,
                    pid,
                    ..Default::default()
                }),
                Asker::Agent => ActorForm::System(proto::SystemActor {
                    service: AGENT_ACTOR.into(),
                }),
            }),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: resource_kind.into(),
            resource_id: upgrade_id.clone(),
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        // the local socket mints no request ID for a success (as the reprovision record)
        request_id: match by {
            Asker::Route(r) => r.request.as_bytes().to_vec(),
            Asker::LocalRoot { .. } | Asker::Agent => Vec::new(),
        },
        operation_id: upgrade_id,
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp { mode: Some(stamp) }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    }
}

/// The `dep.upgrade.settled` event of the agent's self-settle that journalled `record` (its state `completed`,
/// `reverted_uncommitted` or `superseded_by_loaded`, with its loaded digest), unencoded; `None` for any other record.
/// q134 (XO 22 Nov): settled by the product, no operator step.
pub(crate) fn settled_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    record: &CoreUpgradeRecord,
    mode: ModeState,
) -> Option<AuditEvent> {
    if !matches!(
        record.state,
        StateCode::Completed | StateCode::RevertedUncommitted | StateCode::SupersededByLoaded
    ) {
        return None;
    }
    // the loaded digest is required, except for a `reverted_uncommitted` record from the bootstrap core (all-zero
    // `from_digest`) settled by its 0x0044 from fingerprint, which has none (XO ruling on #3905's MAJOR)
    let loaded = match record.loaded_digest_after_restart {
        Some(l) => Some(l),
        None if record.state == StateCode::RevertedUncommitted && record.from_digest == [0; 32] => {
            None
        }
        None => return None,
    };
    let f = Facts {
        kind_code: DEP_UPGRADE_SETTLED,
        action: ACTION_UPGRADES_SETTLE,
        operation: SETTLE_OPERATION,
        resource_kind: RESOURCE_KIND,
        upgrade_id: *record.upgrade_id.as_bytes(),
        from_digest: record.from_digest,
        to_digest: record.to_digest,
        started: false,
        drain_required: false,
        settled: Some((u32::from(record.state.code()), loaded)),
    };
    Some(build(
        event_id,
        node,
        occurred_unix_ns,
        Asker::Agent,
        &f,
        mode,
    ))
}

/// The journal record of [`settled_event`], under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, a record that settles nothing, or an event the codec refuses.
pub(crate) fn settled_audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    record: &CoreUpgradeRecord,
    mode: ModeState,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = settled_event(*id.as_bytes(), node, occurred_unix_ns, record, mode).ok_or(
        CoreAuditError::Codec(AuditCodecError::Invalid("settled state")),
    )?;
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of [`event`], under a fresh event
/// ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, a state that has no event, or an event the codec refuses.
pub(crate) fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: Asker<'_>,
    record: &CoreUpgradeRecord,
    mode: ModeState,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(aws_lc_rs::rand::SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = event(*id.as_bytes(), node, occurred_unix_ns, by, record, mode).ok_or(
        CoreAuditError::Codec(AuditCodecError::Invalid("upgrade state")),
    )?;
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}
