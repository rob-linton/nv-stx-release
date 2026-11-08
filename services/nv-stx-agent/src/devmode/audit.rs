//! The J1 records of the development-mode routes on `agent.admin.local` (SEAM-19 §3.21; SEAM-18 §3.6 kinds
//! `dev.mode.enable` 0x000A0002, `dev.mode.disable` 0x000A0003, `dev.mode.refused` 0x000A0004 and
//! `dev.mode.ineligible` 0x000A0005, stream node, A1, no details, owner SEAM-19):
//!
//! - **`dev.mode.enable` / `dev.mode.disable` / `dev.mode.ineligible`**: written in the transition's one `LocalOnly`
//!   batch, beside the `0x8013` floor advance and the `0x8050` record
//!   ([`crate::identity_floors::JournalFloorStore::advance_mode`]), so the transition and its audit record are durable
//!   together or not at all. Actor node-root (only uid 0 reaches a transition), except an `ineligible` the agent writes
//!   when it resumes an interrupted disable at start: actor the system `agent`. The enable is stamped `development` at
//!   the new epoch with the signature policy bypassed; the disable and the ineligible are stamped `production` (the
//!   production verification policy is in force from the disable's record on). The ineligible's `action` is the
//!   disable's (S1.8 task 7, ruling R6): it completes that route's sequence.
//! - **`dev.mode.refused`**: a refusal (a non-root peer before its body, a failed precondition, a source state the
//!   transition does not leave from), through the audit-only door (`Journal::append_audit_event`), before the
//!   refusal is answered. Actor the peer (`local_peer` when not uid 0); stamped with the mode in force.
//!
//! - **`dev.grant.create`** (0x000A0008, provisional; owner SEAM-17; WP-D1-05 task 5, nv-stx-59's amendment): the
//!   grant route's record, in the grant's one `LocalOnly` batch beside its `0x0051` record, so a grant is never durable
//!   without it. Actor node-root; target `debug_grant` with the grant ID's 16 bytes; stamped `development` at the
//!   grant's epoch with the signature policy bypassed; no details (the row's `details_schema` is `none`: the build and
//!   the pid are in the `0x0051` record of the same batch, which the grant ID names). Its refusals are
//!   `dev.mode.refused` records with `action` 1 `unrouted`.
//!
//! All: stream and target scope `Node(<this node>)`, J1, target `node_mode` (but `debug_grant` for a grant); source the
//! agent; claim class RuntimeObserved; `action` the route's SEAM-17 MGT audit_code, 5 `local.development.enable`, 6
//! `local.development.disable`, or 1 `unrouted` for a refused request that named neither route and for the grant
//! route, which has no audit_code yet. The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent
//! 0x00A3); a failed draw writes nothing.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::{
    DEV_GRANT_CREATE, DEV_MODE_DISABLE, DEV_MODE_ENABLE, DEV_MODE_INELIGIBLE, DEV_MODE_REFUSED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_outcome::Outcome,
    audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, DecodedAuditEvent, SCHEMA_VERSION, decode, encode};
use nv_stx_types::generation::DevelopmentEpoch;
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;
use crate::mgmt::package_audit::error_code;

/// SEAM-17 MGT audit_code 1, `unrouted`: a refused request that matched neither development route.
pub(crate) const ACTION_UNROUTED: u32 = 1;
/// SEAM-17 MGT audit_code 5, `local.development.enable` (`POST /local/v1/development/enable`).
pub(crate) const ACTION_ENABLE: u32 = 5;
/// SEAM-17 MGT audit_code 6, `local.development.disable` (`POST /local/v1/development/disable`).
pub(crate) const ACTION_DISABLE: u32 = 6;
/// The `action` of `POST /local/v1/development/grants` and of its refusals: 1 `unrouted`, an interim.
// TODO(WP-D1-05): SEAM-17 owes the route's MGT audit_code (local.development.grants.create); replace this then
pub(crate) const ACTION_GRANT: u32 = ACTION_UNROUTED;
/// The target's `resource_kind`.
const RESOURCE_KIND: &str = "node_mode";
/// A grant's target `resource_kind`.
const GRANT_RESOURCE_KIND: &str = "debug_grant";
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// The socket peer the kernel reported at accept (`SO_PEERCRED`), as plain values. Production builds it only from
/// `nv_stx_net::bind::PeerCred` (SEAM-12 INV-NET-39); a handler test passes the values it wants to prove.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Peer {
    /// The peer's uid: 0 is node-root.
    pub(crate) uid: u32,
    /// The peer's gid.
    pub(crate) gid: u32,
    /// The peer's pid (0 when the kernel's value does not fit).
    pub(crate) pid: u32,
}

/// What an event records.
#[derive(Debug, Clone, Copy)]
pub(crate) enum DevEvent<'a> {
    /// Development mode entered at `epoch`.
    Enabled {
        /// The new epoch.
        epoch: DevelopmentEpoch,
    },
    /// `Disabling` persisted (the production verification policy is in force).
    Disabled,
    /// The disable sequence ended: `ProductionIneligible` persisted. `by_agent` when the agent resumed it at start (the
    /// actor is then the system `agent`, not the socket peer).
    Ineligible {
        /// Resumed by the agent at start.
        by_agent: bool,
    },
    /// A refusal: `action` is the route's audit_code, `reason` the SEAM-20 code it was refused with, `development` the
    /// epoch when the node is in `Development` (else the stamp is `production`).
    Refused {
        /// The route's audit_code.
        action: u32,
        /// The code name.
        reason: &'a str,
        /// `Some(epoch)` in `Development`.
        development: Option<DevelopmentEpoch>,
    },
    /// A `0x0051` grant issued in `Development` at `epoch`.
    GrantCreated {
        /// The grant ID's bytes, the record's target.
        grant_id: [u8; 16],
        /// The grant's epoch.
        epoch: DevelopmentEpoch,
    },
}

fn development(epoch: DevelopmentEpoch) -> Mode {
    Mode::Development(proto::Development {
        epoch: epoch.get(),
        signature_policy: proto::SignaturePolicy::Bypassed as i32,
    })
}

/// The event `e` by `peer` on `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    peer: Peer,
    e: DevEvent<'_>,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (kind_code, action, outcome, mode) = match e {
        DevEvent::Enabled { epoch } => (
            DEV_MODE_ENABLE,
            ACTION_ENABLE,
            Outcome::Succeeded(proto::Succeeded {}),
            development(epoch),
        ),
        DevEvent::Disabled => (
            DEV_MODE_DISABLE,
            ACTION_DISABLE,
            Outcome::Succeeded(proto::Succeeded {}),
            Mode::Production(proto::Production {}),
        ),
        // S1.8 task 7, ruling R6: the disable route's code, stamped production
        DevEvent::Ineligible { .. } => (
            DEV_MODE_INELIGIBLE,
            ACTION_DISABLE,
            Outcome::Succeeded(proto::Succeeded {}),
            Mode::Production(proto::Production {}),
        ),
        DevEvent::Refused {
            action,
            reason,
            development: dev,
        } => (
            DEV_MODE_REFUSED,
            action,
            // the 607087643 pattern: a reason that is not a code name renders ERR_INTERNAL, so the record still builds
            Outcome::Denied(proto::Denied {
                reason: error_code(reason).into(),
            }),
            dev.map_or(Mode::Production(proto::Production {}), development),
        ),
        DevEvent::GrantCreated { epoch, .. } => (
            DEV_GRANT_CREATE,
            ACTION_GRANT,
            Outcome::Succeeded(proto::Succeeded {}),
            development(epoch),
        ),
    };
    let target = match e {
        DevEvent::GrantCreated { grant_id, .. } => proto::AuditTarget {
            scope: Some(scope.clone()),
            resource_kind: GRANT_RESOURCE_KIND.into(),
            resource_id: grant_id.to_vec(),
        },
        _ => proto::AuditTarget {
            scope: Some(scope.clone()),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: vec![],
        },
    };
    // SEAM-17 OD-MGT-13: the actor is the kernel's peer; uid 0 is node-root, any other uid a refused local peer; a
    // disable the agent resumes at start has no peer, so its actor is the agent itself
    let actor = if matches!(e, DevEvent::Ineligible { by_agent: true }) {
        ActorForm::System(proto::SystemActor {
            service: SOURCE_SERVICE.into(),
        })
    } else if peer.uid == 0 {
        ActorForm::NodeRoot(proto::NodeRootActor {
            uid: 0,
            gid: peer.gid,
            pid: peer.pid,
            ..Default::default()
        })
    } else {
        ActorForm::LocalPeer(proto::LocalPeerActor {
            uid: peer.uid,
            gid: peer.gid,
            pid: peer.pid,
            ..Default::default()
        })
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
            })),
        }),
        actor: Some(proto::Actor { actor: Some(actor) }),
        target: Some(target),
        action,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(outcome),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp { mode: Some(mode) }),
        ..Default::default()
    }
}

/// The event's exact SEAM-18 bytes under a fresh event ID.
fn bytes(
    node: [u8; 16],
    occurred_unix_ns: i64,
    peer: Peer,
    e: DevEvent<'_>,
) -> Result<Vec<u8>, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    encode(&event(*id.as_bytes(), node, occurred_unix_ns, peer, e)).map_err(CoreAuditError::Codec)
}

/// The journal record (`0x0100`, schema version, the event's bytes) of `e`, for a transition's batch.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    peer: Peer,
    e: DevEvent<'_>,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let b = bytes(node, occurred_unix_ns, peer, e)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, b))
}

/// The decoded event of `e`, for the audit-only door (`Journal::append_audit_event`).
///
/// # Errors
/// As [`record`].
pub(crate) fn decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    peer: Peer,
    e: DevEvent<'_>,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    decode(&bytes(node, occurred_unix_ns, peer, e)?).map_err(CoreAuditError::Codec)
}

/// The decoded event of `e` by the verified management session `session_id` of `principal` (WP-D1-04 task 6: a
/// development route asked for on `agent.mgmt`), for the audit-only door. The actor is the session's principal in the
/// `local` realm, as the node's session records name it; everything else is [`event`]'s.
///
/// # Errors
/// As [`record`].
pub(crate) fn decoded_by_session(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    e: DevEvent<'_>,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let none = Peer {
        uid: 0,
        gid: 0,
        pid: 0,
    };
    let mut ev = event(*id.as_bytes(), node, occurred_unix_ns, none, e);
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::Principal(proto::PrincipalActor {
            principal_id: principal.to_vec(),
            realm: "local".into(),
            session_id: session_id.to_vec(),
            ..Default::default()
        })),
    });
    decode(&encode(&ev).map_err(CoreAuditError::Codec)?).map_err(CoreAuditError::Codec)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects
    )]
    use super::*;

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

    /// Each development-mode event is byte-identical to the reference golden built from the same inputs.
    #[test]
    fn dev_mode_events_match_the_reference_goldens() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let node = id(*b"nd", 1);
        let root = Peer {
            uid: 0,
            gid: 0,
            pid: 4242,
        };
        let peer = Peer {
            uid: 1000,
            gid: 1000,
            pid: 31337,
        };
        let e2 = DevelopmentEpoch::new(2).unwrap();
        for (n, who, e, case) in [
            (
                32u8,
                root,
                DevEvent::Enabled { epoch: e2 },
                "kind-dev-mode-enable",
            ),
            (33, root, DevEvent::Disabled, "kind-dev-mode-disable"),
            (
                34,
                peer,
                DevEvent::Refused {
                    action: ACTION_ENABLE,
                    reason: "MGT_LOCAL_ONLY_OPERATION",
                    development: None,
                },
                "kind-dev-mode-refused",
            ),
            (
                35,
                root,
                DevEvent::Refused {
                    action: ACTION_ENABLE,
                    reason: "MGT_MODE_ENTRY_REJECTED",
                    development: Some(e2),
                },
                "dev-mode-refused-precondition",
            ),
            (
                39,
                root,
                DevEvent::Ineligible { by_agent: false },
                "kind-dev-mode-ineligible",
            ),
            (
                40,
                root,
                DevEvent::Ineligible { by_agent: true },
                "dev-mode-ineligible-resumed",
            ),
            (
                47,
                root,
                DevEvent::GrantCreated {
                    grant_id: id(*b"db", 0x12),
                    epoch: DevelopmentEpoch::new(3).unwrap(),
                },
                "kind-dev-grant-create",
            ),
        ] {
            let mut eid = [0u8; 16];
            eid[0] = 0xA0;
            eid[1] = n;
            eid[15] = n;
            let ev = event(eid, node, T0 + i64::from(n), who, e);
            assert_eq!(encode(&ev).expect("codec"), vector(case), "{case}");
        }
    }

    /// A reason that is not a code name still gives a record, carrying ERR_INTERNAL; records carry fresh IDs.
    #[test]
    fn a_refusal_without_a_code_name_still_gives_a_record() {
        let peer = Peer {
            uid: 1000,
            gid: 1000,
            pid: 1,
        };
        let r = decoded(
            id(*b"nd", 1),
            5,
            peer,
            DevEvent::Refused {
                action: ACTION_UNROUTED,
                reason: "",
                development: None,
            },
        )
        .unwrap();
        let Some(proto::audit_outcome::Outcome::Denied(d)) =
            &r.event().outcome.as_ref().unwrap().outcome
        else {
            panic!("a denied outcome");
        };
        assert_eq!(d.reason, "ERR_INTERNAL");
        let root = Peer {
            uid: 0,
            gid: 0,
            pid: 1,
        };
        let a = record(id(*b"nd", 1), 5, root, DevEvent::Disabled).unwrap();
        let b = record(id(*b"nd", 1), 5, root, DevEvent::Disabled).unwrap();
        assert_eq!((a.0, a.1), (AUDIT_RECORD, 1));
        assert_ne!(a.2, b.2, "fresh event IDs");
    }
}
