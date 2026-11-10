//! The J1 records of the core-upgrade routes (WP-D0-10 task 2): one SEAM-18 `dep.upgrade.planned` (0x000A0009) or
//! `dep.upgrade.started` (0x000A000A) event, node stream, A1, written by [`crate::mgmt::package`] in the same
//! host-journal batch as the upgrade's own `0x8041` `planned` or `started` record, so the record and its audit are
//! committed together, by one `fdatasync`, or not at all, before the 2xx (SEAM-17 INV-MGT-07; SEAM-18 INV-TEL-02).
//!
//! - Stream and target: `Node(<this node>)`, J1; the target is the upgrade (`core_upgrade`, its `OperationId`), which
//!   is also the event's `operation_id`.
//! - Actor: the route's principal as a `local` principal (a `node.admin` session on `agent.mgmt`, or the binding's
//!   console delegate over the channel); claim class RuntimeObserved; action 77 = `system.upgrades.create` or 78 =
//!   `system.upgrades.start` (SEAM-17's MGT audit_code; numbers agreed with nv-stx4, 10 November 2026).
//! - Mode: the node's mode under the lock the record was journalled with: `development` (its epoch, signature policy
//!   bypassed) in development mode, else `production` (SEAM-18 INV-TEL-44).
//! - Details: `common` (origin `http_node` or `console_channel`; the start is `accepted_async`, its 202 names the
//!   operation), the upgrade's ID, the from and to digests and, for a start, whether the plan drains. Never a key.
//! - A refusal (validation, a conflict, a failing check, including a start journalled `failed_before_boundary`) and a
//!   replay under the same `Idempotency-Key` write no event (the `mgt.trust.updated` pattern).
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::upgrade_record::{CoreUpgradeRecord, Drain, StateCode};
use nv_stx_telemetry::audit::kinds::{DEP_UPGRADE_PLANNED, DEP_UPGRADE_STARTED};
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

/// `action` of `dep.upgrade.planned`: SEAM-17's MGT audit_code 77, `system.upgrades.create`.
pub(crate) const ACTION_UPGRADES_CREATE: u32 = 77;
/// `action` of `dep.upgrade.started`: SEAM-17's MGT audit_code 78, `system.upgrades.start`.
pub(crate) const ACTION_UPGRADES_START: u32 = 78;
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

/// The kind, action and operation name of `record`'s state: `planned` or `started`, else `None` (no event).
fn step(record: &CoreUpgradeRecord) -> Option<(u32, u32, &'static str)> {
    match record.state {
        StateCode::Planned => Some((
            DEP_UPGRADE_PLANNED,
            ACTION_UPGRADES_CREATE,
            "system.upgrades.create",
        )),
        StateCode::Started => Some((
            DEP_UPGRADE_STARTED,
            ACTION_UPGRADES_START,
            "system.upgrades.start",
        )),
        _ => None,
    }
}

/// The event of `by` journalling `record` (its state `planned` or `started`) on `node` at `occurred_unix_ns` in `mode`,
/// unencoded; `None` for any other state.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: &UpgradeActor,
    record: &CoreUpgradeRecord,
    mode: ModeState,
) -> Option<AuditEvent> {
    let (kind_code, action, operation) = step(record)?;
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let started = record.state == StateCode::Started;
    let common = proto::MgtCommon {
        origin: match by.origin {
            Origin::Node => proto::MgtOrigin::HttpNode,
            Origin::Channel => proto::MgtOrigin::ConsoleChannel,
        } as i32,
        operation_name: operation.into(),
        route_registry_version: 1,
        // the start's 202 names the upgrade as its operation (SEAM-17 §3.23); the plan's 201 is the resource
        accepted_async: started,
    };
    let upgrade_id = record.upgrade_id.as_bytes().to_vec();
    let details = if started {
        Details::DepUpgradeStarted(proto::DepUpgradeStarted {
            common: Some(common),
            upgrade_id: upgrade_id.clone(),
            from_digest: record.from_digest.to_vec(),
            to_digest: record.to_digest.to_vec(),
            drain_required: matches!(record.drain, Drain::Required { .. }),
        })
    } else {
        Details::DepUpgradePlanned(proto::DepUpgradePlanned {
            common: Some(common),
            upgrade_id: upgrade_id.clone(),
            from_digest: record.from_digest.to_vec(),
            to_digest: record.to_digest.to_vec(),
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
    Some(AuditEvent {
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
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: by.principal.as_bytes().to_vec(),
                realm: REALM.into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: upgrade_id.clone(),
        }),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: by.request.as_bytes().to_vec(),
        operation_id: upgrade_id,
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp { mode: Some(stamp) }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    })
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of [`event`], under a fresh event
/// ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, a state that has no event, or an event the codec refuses.
pub(crate) fn audit_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    by: &UpgradeActor,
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
