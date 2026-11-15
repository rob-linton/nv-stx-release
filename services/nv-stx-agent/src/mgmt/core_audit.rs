//! The J1 record of core enable (WP-D0-11 (S1.11) (d); XO rulings Q1-Q3 of 7 November 2026): one SEAM-18
//! `dep.core.enabled` event (0x000A0001, node stream, A1, no details), written by the first enable in the same host
//! journal batch as the first identity floors ([`crate::identity_floors::JournalFloorStore::create_initial_with`]), so
//! the activation and its audit record are committed together, by one `fdatasync`, or not at all. The batch commits
//! before `READY=1`; an event that cannot be built or written stops the start with nothing sent to systemd.
//!
//! - Stream and target: `Node(<this node>)`, J1 (SEAM-18 §3.7); source: the agent on this node.
//! - Actor: System `nv-stxctl core enable` (the operator's command, a direct systemd start, SEAM-19 §3.5); claim class
//!   RuntimeObserved; action 22 = `core.enable` ([`ACTION_CORE_ENABLE`]).
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.

use std::fmt;

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::DEP_CORE_ENABLED;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::listener::OsEntropy;

/// `action` of a `dep.core.enabled` event: `core.enable`, MGT audit_code 22 (nv-stx3 ruling, 8 November 2026; it was
/// 1, which is MGT's `unrouted`).
pub(crate) const ACTION_CORE_ENABLE: u32 = 22;
/// The System actor's `service`.
pub(crate) const ACTOR: &str = "nv-stxctl core enable";
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// Why the event could not be built. Nothing was written.
#[derive(Debug)]
pub(crate) enum CoreAuditError {
    /// The CSPRNG gave no event ID.
    Entropy,
    /// The event failed the SEAM-18 codec's checks.
    Codec(AuditCodecError),
}

impl fmt::Display for CoreAuditError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Entropy => f.write_str("the CSPRNG gave no audit event ID"),
            Self::Codec(e) => write!(f, "the dep.core.enabled event: {e}"),
        }
    }
}

/// The `dep.core.enabled` event of `node`'s first enable at `occurred_unix_ns`, unencoded.
pub(crate) fn event(event_id: [u8; 16], node: [u8; 16], occurred_unix_ns: i64) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: DEP_CORE_ENABLED,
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
            actor: Some(ActorForm::System(proto::SystemActor {
                service: ACTOR.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            ..Default::default()
        }),
        action: ACTION_CORE_ENABLE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of `node`'s first enable at
/// `occurred_unix_ns`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes =
        encode(&event(*id.as_bytes(), node, occurred_unix_ns)).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

#[cfg(test)]
mod tests {
    use super::ACTION_CORE_ENABLE;

    /// `core.enable` is MGT audit_code 22 (nv-stx3 ruling, 8 November 2026): it was 1, MGT's `unrouted`. No other
    /// `ACTION_*` the agent defines (session, claim, console, package, admin/devmode, trust) may share 22, and the
    /// collected set has no duplicate, so a later const that reuses a code fails here.
    #[test]
    fn the_core_enable_action_is_22_and_no_other_agent_action_is() {
        assert_eq!(ACTION_CORE_ENABLE, 22);
        let others: [(&str, u32); 16] = [
            (
                "system.upgrades.create",
                crate::mgmt::upgrade_audit::ACTION_UPGRADES_CREATE,
            ),
            (
                "local.core.update",
                crate::mgmt::upgrade_audit::ACTION_LOCAL_CORE_UPDATE,
            ),
            (
                "system.upgrades.start",
                crate::mgmt::upgrade_audit::ACTION_UPGRADES_START,
            ),
            (
                "session.create",
                crate::mgmt::session_audit::ACTION_SESSION_CREATE,
            ),
            (
                "session.delete_current",
                crate::mgmt::session_audit::ACTION_SESSION_DELETE_CURRENT,
            ),
            (
                "local.node.claim",
                crate::mgmt::claim_audit::ACTION_LOCAL_NODE_CLAIM,
            ),
            (
                "local.node.claim.info",
                crate::mgmt::claim_audit::ACTION_LOCAL_NODE_CLAIM_INFO,
            ),
            (
                "console.bindings.create",
                crate::mgmt::console_audit::ACTION_CONSOLE_BINDINGS_CREATE,
            ),
            (
                "package.upload",
                crate::mgmt::package_audit::ACTION_PACKAGE_UPLOAD,
            ),
            ("unrouted", crate::devmode::audit::ACTION_UNROUTED),
            ("development.enable", crate::devmode::audit::ACTION_ENABLE),
            ("development.disable", crate::devmode::audit::ACTION_DISABLE),
            (
                "development.requalify",
                crate::devmode::audit::ACTION_REQUALIFY,
            ),
            (
                "identity.rotate_mk",
                crate::devmode::audit::ACTION_ROTATE_MK,
            ),
            (
                "trust.update",
                crate::mgmt::trust_record::ACTION_TRUST_UPDATE,
            ),
            (
                "trust.reprovision",
                crate::mgmt::trust_record::ACTION_TRUST_REPROVISION,
            ),
        ];
        for (name, code) in others {
            assert_ne!(code, ACTION_CORE_ENABLE, "{name} collides with core.enable");
        }
        let mut codes: Vec<u32> = others.iter().map(|(_, c)| *c).collect();
        codes.push(ACTION_CORE_ENABLE);
        codes.sort_unstable();
        let n = codes.len();
        codes.dedup();
        assert_eq!(codes.len(), n, "two agent actions share a code: {others:?}");
    }
}
