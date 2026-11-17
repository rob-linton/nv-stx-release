//! The J1 records of a node management session (WP-D0-11 (S1.11), the login and logout audit; SEAM-14 §3.21's
//! `mgt.session.created` 0x00070004 and `mgt.session.revoked` 0x00070005, registered code-first): a session issued by a
//! password login on `agent.mgmt` (`POST /v1/auth/sessions`) and revoked by its logout (`DELETE
//! /v1/auth/sessions/current`), written by the agent through the journal's audit-only door before the answer (SEAM-18
//! OD-TEL-23; management audit before acknowledgement).
//!
//! - Stream and target: `Node(<this node>)`, J1; the target is the session (`node_session`, its 16 ID bytes).
//! - Actor: the session's principal, `local` realm, with the session ID; claim class RuntimeObserved; no details
//!   (SEAM-14's members are owed).
//! - `action`: the route's SEAM-17 MGT audit_code, 8 `auth.sessions.create` or 9 `auth.sessions.delete_current`.
//! - The claim's restricted session (`POST /local/v1/node/claim`) is a `mgt.session.created` too, `action` 2; the
//!   restricted session is issued after the consume batch, so its record follows that batch, before the 201.
//! - A refused login (`AUZ_LOGIN_FAILED`, or the SEAM-14 §3.5.1 throttle's `AUZ_RATE_LIMITED`) is
//!   `mgt.session.login_failed` 0x00070006 or `mgt.session.login_throttled` 0x00070007, folded per source
//!   ([`super::claim_audit::RefusalFold`]) and written after the answer: actor `anonymous` (nothing was verified),
//!   target the node, `action` 8, outcome denied with the code, details `MgtLoginRefused` (the throttle's source key
//!   and the previous window's folded count). Never the login name, the secret or whether the account exists.
//! - (S4.21, SEAM-18 owner ruling R36) A cluster session (`agent.mgmt.cluster`) is recorded the same way, on the serving
//!   agent's J1 node stream: `mgt.session.created` `action` 8 after storage's issue commits and before the 201,
//!   `mgt.session.revoked` `action` 9 after storage's revoke commits and before the 204. The target is
//!   `cluster_session` (its 16 ID bytes), which is how the record says the session's authority is the cluster until
//!   SEAM-14's details members exist. Never the token, its hash or the login name. No T1 or System-scope outbox row.
//! - The event ID is drawn from the OS CSPRNG (`[mint.kinds]` grants the agent 0x00A3); a failed draw writes nothing.

use aws_lc_rs::rand::SystemRandom;
use nv_stx_telemetry::audit::kinds::{
    MGT_SESSION_CREATED, MGT_SESSION_LOGIN_FAILED, MGT_SESSION_LOGIN_THROTTLED, MGT_SESSION_REVOKED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, SCHEMA_VERSION, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of a login: SEAM-17's MGT audit_code 8, `auth.sessions.create`.
pub(crate) const ACTION_SESSION_CREATE: u32 = 8;
/// `action` of a logout: SEAM-17's MGT audit_code 9, `auth.sessions.delete_current`.
pub(crate) const ACTION_SESSION_DELETE_CURRENT: u32 = 9;
/// `action` of the claim's restricted session: SEAM-17's MGT audit_code 2, `local.node.claim`.
const ACTION_LOCAL_NODE_CLAIM: u32 = super::claim_audit::ACTION_LOCAL_NODE_CLAIM;
/// The source's `service`, the agent's `svc`.
const SOURCE_SERVICE: &str = "agent";

/// What an event records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionEvent {
    /// A password login issued the session.
    Created,
    /// The local claim issued its restricted session.
    ClaimCreated,
    /// Its holder logged out.
    Revoked,
    /// (S4.21) A cluster login: storage issued the cluster session.
    ClusterCreated,
    /// (S4.21) A cluster logout: storage revoked the cluster session (Logout).
    ClusterRevoked,
}

impl SessionEvent {
    /// The target's `resource_kind`: `cluster_session` for a cluster session, `node_session` otherwise.
    const fn resource_kind(self) -> &'static str {
        match self {
            Self::ClusterCreated | Self::ClusterRevoked => "cluster_session",
            Self::Created | Self::ClaimCreated | Self::Revoked => "node_session",
        }
    }
}

/// The event `e` of session `session_id`, held by `principal`, on `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    e: SessionEvent,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let (kind_code, action) = match e {
        SessionEvent::Created => (MGT_SESSION_CREATED, ACTION_SESSION_CREATE),
        SessionEvent::ClaimCreated => (MGT_SESSION_CREATED, ACTION_LOCAL_NODE_CLAIM),
        SessionEvent::Revoked => (MGT_SESSION_REVOKED, ACTION_SESSION_DELETE_CURRENT),
        SessionEvent::ClusterCreated => (MGT_SESSION_CREATED, ACTION_SESSION_CREATE),
        SessionEvent::ClusterRevoked => (MGT_SESSION_REVOKED, ACTION_SESSION_DELETE_CURRENT),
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
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: principal.to_vec(),
                realm: "local".into(),
                session_id: session_id.to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: e.resource_kind().into(),
            resource_id: session_id.to_vec(),
        }),
        action,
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

/// Why a login was refused: the kind it records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LoginRefusal {
    /// `AUZ_LOGIN_FAILED`: an unknown name or a wrong password, never told apart.
    Failed,
    /// `AUZ_RATE_LIMITED`: the login-attempt throttle (SEAM-14 §3.5.1).
    Throttled,
    /// `AUZ_PROVIDER_UNAVAILABLE` at `POST /v1/auth/challenges/{challenge_id}/complete`: a refused sign-in, recorded
    /// as a failed login with its reason (nv-stx3's SEAM-18 ruling for WP-D3-07 slice 4b). Never counted by the
    /// throttle (SEAM-14 §3.5.1).
    ProviderUnavailable,
}

/// The listener a refused login arrived on (S1.18): its authority comes from the accepting listener only, never the
/// request. It keys the refusal fold with the source, so a cluster window and a node window of one source never fold
/// into each other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub(crate) enum LoginListener {
    /// `agent.mgmt` (node authority).
    #[default]
    Node,
    /// `agent.mgmt.cluster` (cluster authority).
    Cluster,
}

impl LoginListener {
    /// `MgtLoginRefused.authority`: `cluster` for the cluster listener; absent for the node listener, so a node
    /// record keeps the bytes it had before S1.18 (absent reads as `node`).
    const fn authority(self) -> Option<&'static str> {
        match self {
            Self::Node => None,
            Self::Cluster => Some("cluster"),
        }
    }
    /// `MgtCommon.origin`.
    const fn origin(self) -> proto::MgtOrigin {
        match self {
            Self::Node => proto::MgtOrigin::HttpNode,
            Self::Cluster => proto::MgtOrigin::HttpCluster,
        }
    }
}

/// The refused-login event `r` from `source_key` on the node listener, carrying `suppressed` folded refusals, on
/// `node` at `occurred_unix_ns`, unencoded.
pub(crate) fn refused_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: LoginRefusal,
    source_key: &[u8],
    suppressed: u32,
) -> AuditEvent {
    refused_event_on(
        event_id,
        node,
        occurred_unix_ns,
        r,
        LoginListener::Node,
        source_key,
        suppressed,
    )
}

/// [`refused_event`] of a refusal on `listener`.
pub(crate) fn refused_event_on(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: LoginRefusal,
    listener: LoginListener,
    source_key: &[u8],
    suppressed: u32,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
    };
    let m = proto::MgtLoginRefused {
        common: Some(proto::MgtCommon {
            origin: listener.origin() as i32,
            operation_name: "auth.sessions.create".into(),
            route_registry_version: 1,
            accepted_async: false,
        }),
        source_key: source_key.to_vec(),
        suppressed,
        authority: listener.authority().map(str::to_owned),
    };
    let (kind_code, code, details) = match r {
        LoginRefusal::Failed => (
            MGT_SESSION_LOGIN_FAILED,
            "AUZ_LOGIN_FAILED",
            Details::MgtSessionLoginFailed(m),
        ),
        LoginRefusal::Throttled => (
            MGT_SESSION_LOGIN_THROTTLED,
            "AUZ_RATE_LIMITED",
            Details::MgtSessionLoginThrottled(m),
        ),
        LoginRefusal::ProviderUnavailable => (
            MGT_SESSION_LOGIN_FAILED,
            "AUZ_PROVIDER_UNAVAILABLE",
            Details::MgtSessionLoginFailed(m),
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
                node_id: node.to_vec(),
                service: SOURCE_SERVICE.into(),
                boot_epoch: 0,
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Anonymous(proto::AnonymousActor {})),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            ..Default::default()
        }),
        action: ACTION_SESSION_CREATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Denied(proto::Denied {
                reason: code.into(),
            })),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    }
}

/// The journal record of a refused-login window, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn refused_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: LoginRefusal,
    listener: LoginListener,
    source_key: &[u8],
    suppressed: u32,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = refused_event_on(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        r,
        listener,
        source_key,
        suppressed,
    );
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

/// The journal record (`0x0100`, schema version, the event's exact SEAM-18 bytes) of `e`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`]: no ID from the CSPRNG, or an event the codec refuses.
pub(crate) fn record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    principal: [u8; 16],
    session_id: [u8; 16],
    e: SessionEvent,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let ev = event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        principal,
        session_id,
        e,
    );
    let bytes = encode(&ev).map_err(CoreAuditError::Codec)?;
    let version = u16::try_from(SCHEMA_VERSION)
        .map_err(|_| CoreAuditError::Codec(AuditCodecError::Invalid("schema_version")))?;
    Ok((AUDIT_RECORD, version, bytes))
}

#[cfg(test)]
mod tests {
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

    /// Each event is byte-identical to the reference golden built from the same inputs.
    #[test]
    fn session_events_match_the_reference_goldens() {
        const T0: i64 = 1_793_000_000_123_456_789;
        for (n, e, case) in [
            (30u8, SessionEvent::Created, "kind-mgt-session-created"),
            (31, SessionEvent::Revoked, "kind-mgt-session-revoked"),
            (
                36,
                SessionEvent::ClaimCreated,
                "kind-mgt-session-created-claim",
            ),
        ] {
            let mut eid = [0u8; 16];
            eid[0] = 0xA0;
            eid[1] = n;
            eid[15] = n;
            let ev = event(
                eid,
                id(*b"nd", 1),
                T0 + i64::from(n),
                id(*b"pr", 7),
                id(*b"se", 8),
                e,
            );
            assert_eq!(
                encode(&ev).expect("the codec admits it"),
                vector(case),
                "{case}"
            );
        }
    }

    /// Each refused-login event is byte-identical to the reference golden built from the same inputs.
    #[test]
    fn refused_login_events_match_the_reference_goldens() {
        const T0: i64 = 1_793_000_000_123_456_789;
        for (n, r, folded, case) in [
            (
                37u8,
                LoginRefusal::Failed,
                4,
                "kind-mgt-session-login-failed",
            ),
            (
                38,
                LoginRefusal::Throttled,
                0,
                "kind-mgt-session-login-throttled",
            ),
        ] {
            let mut eid = [0u8; 16];
            eid[0] = 0xA0;
            eid[1] = n;
            eid[15] = n;
            let ev = refused_event(
                eid,
                id(*b"nd", 1),
                T0 + i64::from(n),
                r,
                &[4, 192, 0, 2, 7],
                folded,
            );
            assert_eq!(
                encode(&ev).expect("the codec admits it"),
                vector(case),
                "{case}"
            );
        }
    }

    /// S1.18: a refusal on the cluster listener names its authority (`cluster`, origin `HttpCluster`) and decodes back
    /// whole. PRESERVE: the node listener's event is the one `refused_event` builds, without the field (its golden
    /// bytes above). DENY: an authority other than `node` or `cluster` is refused by the codec.
    #[test]
    fn s118_a_cluster_refusal_names_its_authority() {
        use nv_stx_telemetry::audit::decode;
        let ev = refused_event_on(
            id(*b"ev", 9),
            id(*b"nd", 1),
            1_793_000_000_000_000_000,
            LoginRefusal::Failed,
            LoginListener::Cluster,
            &[4, 192, 0, 2, 7],
            2,
        );
        let Some(proto::AuditDetails {
            details: Some(Details::MgtSessionLoginFailed(m)),
        }) = &ev.details
        else {
            panic!("not a login-failed event");
        };
        assert_eq!(m.authority.as_deref(), Some("cluster"));
        assert_eq!(
            m.common.as_ref().map(|c| c.origin),
            Some(proto::MgtOrigin::HttpCluster as i32)
        );
        let bytes = encode(&ev).expect("the codec admits it");
        assert!(decode(&bytes).is_ok());
        let node = refused_event_on(
            id(*b"ev", 9),
            id(*b"nd", 1),
            1_793_000_000_000_000_000,
            LoginRefusal::Failed,
            LoginListener::Node,
            &[4, 192, 0, 2, 7],
            2,
        );
        assert_eq!(
            node,
            refused_event(
                id(*b"ev", 9),
                id(*b"nd", 1),
                1_793_000_000_000_000_000,
                LoginRefusal::Failed,
                &[4, 192, 0, 2, 7],
                2,
            )
        );
        let mut bad = ev;
        if let Some(proto::AuditDetails {
            details: Some(Details::MgtSessionLoginFailed(m)),
        }) = &mut bad.details
        {
            m.authority = Some("console".into());
        }
        assert!(encode(&bad).is_err(), "an unknown authority is refused");
    }

    /// S4.21 (R36): a cluster session's events are the node kinds and actions with the target `cluster_session`, the
    /// actor the principal with the session, and they decode back whole. PRESERVE: the node events keep their
    /// `node_session` target (their golden bytes above). DENY: no field carries anything but the IDs given (no token,
    /// hash or login has a place in the event).
    #[test]
    fn s421_cluster_session_events_name_the_cluster_session() {
        use nv_stx_telemetry::audit::decode;
        for (e, kind, action) in [
            (
                SessionEvent::ClusterCreated,
                MGT_SESSION_CREATED,
                ACTION_SESSION_CREATE,
            ),
            (
                SessionEvent::ClusterRevoked,
                MGT_SESSION_REVOKED,
                ACTION_SESSION_DELETE_CURRENT,
            ),
        ] {
            let ev = event(
                id(*b"ev", 9),
                id(*b"nd", 1),
                1_793_000_000_000_000_000,
                id(*b"pr", 7),
                id(*b"se", 8),
                e,
            );
            assert_eq!((ev.kind_code, ev.action), (kind, action), "{e:?}");
            let target = ev.target.as_ref().expect("a target");
            assert_eq!(target.resource_kind, "cluster_session");
            assert_eq!(target.resource_id, id(*b"se", 8).to_vec());
            let Some(proto::Actor {
                actor: Some(ActorForm::Principal(p)),
            }) = &ev.actor
            else {
                panic!("not a principal actor");
            };
            assert_eq!(
                (p.principal_id.clone(), p.session_id.clone()),
                (id(*b"pr", 7).to_vec(), id(*b"se", 8).to_vec())
            );
            assert_eq!(
                ev.stream.as_ref().map(|s| s.stream_kind),
                Some(proto::StreamKind::J1 as i32)
            );
            assert!(ev.details.is_none());
            let bytes = encode(&ev).expect("the codec admits it");
            assert!(decode(&bytes).is_ok());
        }
        for e in [SessionEvent::Created, SessionEvent::Revoked] {
            let ev = event(
                id(*b"ev", 9),
                id(*b"nd", 1),
                1_793_000_000_000_000_000,
                id(*b"pr", 7),
                id(*b"se", 8),
                e,
            );
            assert_eq!(ev.target.expect("a target").resource_kind, "node_session");
        }
    }
}
