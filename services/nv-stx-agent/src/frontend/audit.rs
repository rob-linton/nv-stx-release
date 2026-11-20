//! The J1 record of a frontend reconcile change (S5.8 slice 9; XO ruling R2; nv-stx3's SEAM-18 ledger, 20 November
//! 2026): one SEAM-18 `mgt.frontend_config.internal_read` event (0x00070023, node stream, A1, no details) per change,
//! written through the host journal's audit-only door (`Store::append_audit_event`), never per poll.
//!
//! - Stream and target scope: `Node(<this node>)`, J1 (SEAM-18 §3.7); source: the agent on this node.
//! - Actor: the system `agent`, this agent service instance (the SEAM-14 owner ruling's condition 5: no principal).
//! - Target: the bound ingress group (`resource_kind` "ingress_group", its 16 ID bytes).
//! - `action` 1, MGT's `unrouted`: the internal op has no route and so no audit_code (the codec refuses 0).
//! - Outcome: `succeeded` for a new revision applied, with field 16 the prior and new applied revisions; `failed` with a
//!   registered SEAM-20 code for a refusal.
//! - Mode: `development` with the epoch while the node is in Development, else `production` (SEAM-18 INV-TEL-44).
//! - The event ID is drawn from the OS CSPRNG; a failed draw writes nothing.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::MGT_FRONTEND_CONFIG_INTERNAL_READ;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{DecodedAuditEvent, SCHEMA_VERSION, decode, encode};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::{AuditEventId, IngressGroupId};

use super::Change;
use crate::mgmt::listener::OsEntropy;

/// SEAM-17 MGT audit_code 1, `unrouted`: the internal op has no route.
pub(crate) const ACTION_UNROUTED: u32 = 1;
/// The System actor's `service` and the source's `service`: this agent.
const AGENT: &str = "agent";
/// The target's `resource_kind`.
pub(crate) const RESOURCE_KIND: &str = "ingress_group";

/// The event of `change` of `group` on `node` at `occurred_unix_ns`, unencoded. `development`: the epoch while the
/// node is in Development.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    group: &IngressGroupId,
    change: &Change,
    development: Option<DevelopmentEpoch>,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (outcome, revisions) = match change {
        Change::Applied { prior, revision } => (
            Outcome::Succeeded(proto::Succeeded {}),
            Some(proto::Revisions {
                old_revision: *prior,
                new_revision: *revision,
            }),
        ),
        Change::Refused { code } => (
            Outcome::Failed(proto::Failed {
                error_code: (*code).into(),
            }),
            None,
        ),
    };
    let mode = development.map_or(Mode::Production(proto::Production {}), |e| {
        Mode::Development(proto::Development {
            epoch: e.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })
    });
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: MGT_FRONTEND_CONFIG_INTERNAL_READ,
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
                service: AGENT.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        // SEAM-14 INV-AUZ-15: the agent service instance, never a principal
        actor: Some(proto::Actor {
            actor: Some(ActorForm::System(proto::SystemActor {
                service: AGENT.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: group.as_bytes().to_vec(),
        }),
        action: ACTION_UNROUTED,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        revisions,
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp { mode: Some(mode) }),
        ..Default::default()
    }
}

/// The event of `change` under a fresh event ID, encoded and decoded by the SEAM-18 codec (the journal stores the exact
/// bytes).
///
/// # Errors
/// No ID from the CSPRNG, or an event the codec refuses: nothing to write.
pub(crate) fn decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    group: &IngressGroupId,
    change: &Change,
    development: Option<DevelopmentEpoch>,
) -> Result<DecodedAuditEvent, String> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| "the CSPRNG gave no audit event ID".to_owned())?;
    let bytes = encode(&event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        group,
        change,
        development,
    ))
    .map_err(|e| format!("the mgt.frontend_config.internal_read event: {e}"))?;
    decode(&bytes).map_err(|e| format!("the mgt.frontend_config.internal_read event: {e}"))
}
