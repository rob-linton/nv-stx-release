//! The J1 record of a console registration (MASTER_PLAN §9.4.19 task 1, slice 1; nv-stx3's ruling R3): one SEAM-18
//! `con.binding.requested` (0x000B0001) event, node stream, A1, written by [`crate::mgmt::console`] in the register
//! batch beside the pending `0x8021` binding and its `0x8023` `console_pairing` claim, so the reservation and its audit
//! record are committed together, by one `fdatasync`, or not at all.
//!
//! - Stream and target: `Node(<this node>)`, J1; the target names the binding (`console_binding`, its binding ID).
//! - Actor: the session's principal as a `local` principal; claim class RuntimeObserved; action 10 =
//!   `system.console_bindings.create` (SEAM-17's MGT audit_code, the next free row after 9); mode production.
//! - `idempotency_digest`: SHA-256 over the principal's 16 ID bytes then the `Idempotency-Key` bytes (SEAM-18 §3.5
//!   field 15, "SHA-256 over (actor, key); raw key not stored").
//! - Details [`ConBindingRequested`]: the binding and claim IDs, the reservation g and floor, the host identity, the
//!   ceiling's codes and `channel_enabled`. Never the URL's path or query, a trust digest or a secret.
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::CON_BINDING_REQUESTED;
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, ConBindingRequested, TelemetryScope, actor::Actor as ActorForm,
    audit_details::Details, audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of the event: SEAM-17's MGT audit_code 10, `system.console_bindings.create`.
pub(crate) const ACTION_CONSOLE_BINDINGS_CREATE: u32 = 10;
/// The target's `resource_kind`.
const RESOURCE_KIND: &str = "console_binding";
/// The actor's realm: the agent's local accounts.
const REALM: &str = "local";
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// What the event records of one registration.
#[derive(Debug, Clone)]
pub(crate) struct Requested {
    /// The session's principal.
    pub(crate) principal: [u8; 16],
    /// The `0x8021` binding ID.
    pub(crate) binding_id: [u8; 16],
    /// The `0x8023` claim ID.
    pub(crate) claim_id: [u8; 16],
    /// The reservation g (key 6).
    pub(crate) binding_generation: u64,
    /// The floor it was read from (key 22).
    pub(crate) binding_floor: u64,
    /// The URL's host (key 3).
    pub(crate) console_identity: String,
    /// The ceiling's §3.5.3 codes, ascending (key 12).
    pub(crate) groups: Vec<u8>,
    /// Key 15.
    pub(crate) channel_enabled: bool,
    /// SHA-256 over (principal, `Idempotency-Key`).
    pub(crate) idempotency_digest: [u8; 32],
}

/// The event of `r` on `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Requested,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    AuditEvent {
        schema_version: SCHEMA_VERSION,
        event_id: event_id.to_vec(),
        kind_code: CON_BINDING_REQUESTED,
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
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: r.principal.to_vec(),
                realm: REALM.into(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: r.binding_id.to_vec(),
        }),
        action: ACTION_CONSOLE_BINDINGS_CREATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        idempotency_digest: r.idempotency_digest.to_vec(),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(Details::ConBindingRequested(ConBindingRequested {
                binding_id: r.binding_id.to_vec(),
                claim_id: r.claim_id.to_vec(),
                binding_generation: r.binding_generation,
                binding_floor: r.binding_floor,
                console_identity: r.console_identity.clone(),
                requested_groups: r.groups.clone(),
                channel_enabled: r.channel_enabled,
            })),
        }),
        ..Default::default()
    }
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of `r`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Requested,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes =
        encode(&event(*id.as_bytes(), node, occurred_unix_ns, r)).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )] // test module
    use super::*;
    use nv_stx_telemetry::audit::decode;

    /// The reference's bytes of `case` (tools/fixture-ref/telemetry/audit_ref.py, an independent encoder).
    fn vector(case: &str) -> Vec<u8> {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../schemas/telemetry/fixtures/audit/audit-event.v1.vectors.txt"
        );
        let text = std::fs::read_to_string(path).expect("harness: the SEAM-18 vectors");
        let block = text
            .split(&format!("== {case}\n"))
            .nth(1)
            .and_then(|b| b.split("\n\n").next())
            .expect("harness: the case");
        let hex: String = block
            .lines()
            .filter_map(|l| l.strip_prefix("hex: "))
            .collect();
        (0..hex.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).expect("harness: hex"))
            .collect()
    }

    fn id(prefix: [u8; 2], last: u8) -> [u8; 16] {
        let mut b = [0u8; 16];
        b[..2].copy_from_slice(&prefix);
        b[15] = last;
        b
    }

    fn requested() -> Requested {
        let mut idem = [0u8; 32];
        for (i, b) in idem.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        Requested {
            principal: id(*b"pr", 7),
            binding_id: id(*b"cb", 0x10),
            claim_id: id(*b"nc", 0x11),
            binding_generation: 2,
            binding_floor: 1,
            console_identity: "console.example.com".to_owned(),
            groups: vec![1, 2, 3, 4, 5, 6, 7],
            channel_enabled: true,
            idempotency_digest: idem,
        }
    }

    /// The event is byte-identical to the reference golden built from the same inputs.
    #[test]
    fn the_event_matches_the_reference_golden() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let mut eid = [0u8; 16];
        eid[0] = 0xA0;
        eid[1] = 41;
        eid[15] = 41;
        let ev = event(eid, id(*b"nd", 1), T0 + 41, &requested());
        assert_eq!(
            encode(&ev).expect("the codec admits the event"),
            vector("kind-con-binding-requested")
        );
    }

    /// DENY: the codec refuses details whose g is not floor + 1, unsorted or out-of-table groups, or an empty identity;
    /// PRESERVE: the record of a valid registration decodes, under a fresh ID each time.
    #[test]
    fn the_codec_refuses_inconsistent_details() {
        let node = id(*b"nd", 1);
        for bad in [
            Requested {
                binding_floor: 2,
                ..requested()
            },
            Requested {
                groups: vec![2, 1],
                ..requested()
            },
            Requested {
                groups: vec![9],
                ..requested()
            },
            Requested {
                console_identity: String::new(),
                ..requested()
            },
        ] {
            assert!(
                matches!(record(node, 5, &bad), Err(CoreAuditError::Codec(_))),
                "{bad:?}"
            );
        }
        let (a, b) = (
            record(node, 5, &requested()).unwrap(),
            record(node, 5, &requested()).unwrap(),
        );
        assert_eq!(a.0, AUDIT_RECORD);
        assert!(decode(&a.2).is_ok());
        assert_ne!(a.2, b.2);
    }
}
