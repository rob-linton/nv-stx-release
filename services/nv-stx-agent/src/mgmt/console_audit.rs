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
use nv_stx_telemetry::audit::kinds::{
    CON_BINDING_ACTIVATED, CON_BINDING_REAUTH_REQUESTED, CON_BINDING_REMOVED,
    CON_BINDING_REQUESTED, CON_BINDING_REVOKED, CON_DELEGATION_UPDATED,
};
use nv_stx_telemetry::audit::proto::{
    self, AuditEvent, ConBindingActivated, ConBindingRemoved, ConBindingRequested,
    ConDelegationUpdated, TelemetryScope, actor::Actor as ActorForm, audit_details::Details,
    audit_outcome::Outcome, audit_source::Source, mode_stamp::Mode,
};
use nv_stx_telemetry::audit::{AuditCodecError, DecodedAuditEvent, SCHEMA_VERSION, decode, encode};
use nv_stx_types::id::AuditEventId;

use crate::journal::store::AUDIT_RECORD;
use crate::mgmt::core_audit::CoreAuditError;
use crate::mgmt::listener::OsEntropy;

/// `action` of the event: SEAM-17's MGT audit_code 10, `system.console_bindings.create`.
pub(crate) const ACTION_CONSOLE_BINDINGS_CREATE: u32 = 10;
/// `action` of `con.delegation.updated`: SEAM-17's MGT audit_code 18, `system.console_bindings.update_delegation`
/// (nv-stx3's ruling of 8 November 2026, C1a; was 10 in C3).
pub(crate) const ACTION_UPDATE_DELEGATION: u32 = 18;
/// `action` of a re-authorization's `con.binding.reauth_requested` and `con.binding.activated` (S5.5 slice 2): SEAM-17's
/// MGT audit_code 104, `system.console_bindings.credentials_renew` (the XO's number, 15 November 2026).
pub(crate) const ACTION_CREDENTIALS_RENEW: u32 = 104;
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
                console_id: Vec::new(),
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
    to_record(|id| event(id, node, occurred_unix_ns, r))
}

/// What `con.binding.activated` (0x000B0002) records of one activation (slice 3b): never a certificate, a key, the
/// device code or a nonce.
#[derive(Debug, Clone)]
pub(crate) struct Activated {
    pub(crate) binding_id: [u8; 16],
    pub(crate) claim_id: [u8; 16],
    pub(crate) binding_generation: u64,
    pub(crate) console_id: [u8; 16],
    pub(crate) credential_generation: u64,
    pub(crate) delegation_revision: u64,
    /// The delegated §3.5.3 codes, ascending (key 11).
    pub(crate) groups: Vec<u8>,
    /// 0 production, 1 pdk (key 16).
    pub(crate) console_role: u32,
    /// The success body's role differs from the `201`'s.
    pub(crate) role_changed: bool,
    pub(crate) credential_not_after: u64,
    pub(crate) leaf_sha256: [u8; 32],
    pub(crate) key_epoch: u64,
    /// The success body's `alg.credential_sig` and `alg.desired_state_sig` (SEAM-23 INV-CON-48).
    pub(crate) alg_credential: String,
    pub(crate) alg_desired_state: String,
}

/// What `con.binding.removed` (0x000B0003) records of one failed claim (slice 3b).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Removed {
    pub(crate) binding_id: [u8; 16],
    pub(crate) claim_id: [u8; 16],
    pub(crate) binding_generation: u64,
    /// The `0x8023` key 11 code (1-8).
    pub(crate) cause: u32,
}

/// What `con.delegation.updated` (0x000B0004) records of one applied `con.delegation.update` (WP-D1-01 C3; nv-stx3's
/// ruling R-C3-8): never key material.
#[derive(Debug, Clone)]
pub(crate) struct DelegationUpdated {
    pub(crate) binding_id: [u8; 16],
    pub(crate) binding_generation: u64,
    /// Key 13 before; key 13 after is `from_revision` + 1.
    pub(crate) from_revision: u64,
    /// The console's approval set's §3.5.3 codes, ascending.
    pub(crate) approval: Vec<u8>,
    /// Key 11 after: approval ∩ the key-12 ceiling, ascending.
    pub(crate) effective: Vec<u8>,
}

/// A node-stream J1 event of the poller: the system agent as the actor (no session), action 10, the binding as the
/// target, no request ID or idempotency digest.
fn system_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    kind_code: u32,
    binding_id: [u8; 16],
    details: Option<Details>,
) -> AuditEvent {
    let scope = TelemetryScope {
        kind: proto::ScopeKind::Node as i32,
        node_id: node.to_vec(),
        ..Default::default()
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
            actor: Some(ActorForm::System(proto::SystemActor {
                service: SOURCE_SERVICE.into(),
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(scope),
            resource_kind: RESOURCE_KIND.into(),
            resource_id: binding_id.to_vec(),
        }),
        action: ACTION_CONSOLE_BINDINGS_CREATE,
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        claim_class: proto::ClaimClass::RuntimeObserved as i32,
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: details.map(|d| proto::AuditDetails { details: Some(d) }),
        ..Default::default()
    }
}

/// The `con.binding.activated` event of `a`, unencoded.
pub(crate) fn activated_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    a: &Activated,
) -> AuditEvent {
    system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_BINDING_ACTIVATED,
        a.binding_id,
        Some(Details::ConBindingActivated(ConBindingActivated {
            binding_id: a.binding_id.to_vec(),
            claim_id: a.claim_id.to_vec(),
            binding_generation: a.binding_generation,
            console_id: a.console_id.to_vec(),
            credential_generation: a.credential_generation,
            delegation_revision: a.delegation_revision,
            delegated_groups: a.groups.clone(),
            console_role: a.console_role,
            role_changed: a.role_changed,
            credential_not_after: a.credential_not_after,
            leaf_sha256: a.leaf_sha256.to_vec(),
            key_epoch: a.key_epoch,
            alg_credential: a.alg_credential.clone(),
            alg_desired_state: a.alg_desired_state.clone(),
        })),
    )
}

/// The `con.binding.removed` event of `r`, unencoded.
pub(crate) fn removed_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Removed,
) -> AuditEvent {
    system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_BINDING_REMOVED,
        r.binding_id,
        Some(Details::ConBindingRemoved(ConBindingRemoved {
            binding_id: r.binding_id.to_vec(),
            claim_id: r.claim_id.to_vec(),
            binding_generation: r.binding_generation,
            cause: r.cause,
            // the claim-failure form: the unregister fields stay at their defaults (initiator 0)
            from_state: 0,
            credential_generation: 0,
            unchanged: false,
            initiator: 0,
        })),
    )
}

/// The `con.delegation.updated` event of `d`, unencoded (the system agent as the actor, action 18, the binding as the
/// target, like the poller's records).
pub(crate) fn delegation_updated_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    d: &DelegationUpdated,
) -> AuditEvent {
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_DELEGATION_UPDATED,
        d.binding_id,
        Some(Details::ConDelegationUpdated(ConDelegationUpdated {
            binding_id: d.binding_id.to_vec(),
            binding_generation: d.binding_generation,
            from_revision: d.from_revision,
            to_revision: d.from_revision.saturating_add(1),
            approval_groups: d.approval.clone(),
            effective_groups: d.effective.clone(),
        })),
    );
    ev.action = ACTION_UPDATE_DELEGATION;
    ev
}

/// The journal record of `d`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn delegation_updated_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    d: &DelegationUpdated,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| delegation_updated_event(id, node, occurred_unix_ns, d))
}

/// The journal record of `a`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn activated_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    a: &Activated,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| activated_event(id, node, occurred_unix_ns, a))
}

/// The journal record of `r`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn removed_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Removed,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| removed_event(id, node, occurred_unix_ns, r))
}

/// `action` of the card's local unregister: SEAM-17's MGT audit_code 14, `system.console_bindings.delete` (the
/// registry row's `audit_code`; the console's registered-device delete carries the same code on its C1 stream).
pub(crate) const ACTION_CONSOLE_BINDINGS_DELETE: u32 = 14;

/// What `con.binding.removed` records of one local unregister (SEAM-23 §3.7.3, §3.25: generations and the initiator
/// side; the details' unregister form, which names no claim).
#[derive(Debug, Clone, Copy)]
pub(crate) struct Unregister {
    pub(crate) binding_id: [u8; 16],
    /// Key 6, kept.
    pub(crate) binding_generation: u64,
    /// Key 14 before the request: 1 active, 3 revoked, or 4 removed for a no-op.
    pub(crate) from_state: u32,
    /// Key 7, kept (0 when the binding was never established).
    pub(crate) credential_generation: u64,
}

/// The `con.binding.removed` event of a local unregister (WP-D1-01 S2.1, SEAM-23 §3.7.3 and §3.25: the removal's kind is
/// `removed`): action 14, the node-root `peer` as the actor and `request_id` as field 12, so an unknown outcome
/// reconciles by the request; the details' unregister form (initiator 1 local, no claim, `unchanged` exactly for a
/// binding already removed, SEAM-13 §3.3 item 8's no-op).
pub(crate) fn unregistered_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Unregister,
    peer: crate::devmode::Peer,
    request_id: [u8; 16],
) -> AuditEvent {
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_BINDING_REMOVED,
        r.binding_id,
        Some(Details::ConBindingRemoved(ConBindingRemoved {
            binding_id: r.binding_id.to_vec(),
            claim_id: Vec::new(),
            binding_generation: r.binding_generation,
            cause: 0,
            from_state: r.from_state,
            credential_generation: r.credential_generation,
            unchanged: r.from_state == 4,
            initiator: 1,
        })),
    );
    ev.action = ACTION_CONSOLE_BINDINGS_DELETE;
    // SEAM-17 OD-MGT-13: only uid 0 on agent.mgmt.local reaches the route, so the actor is node-root
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::NodeRoot(proto::NodeRootActor {
            uid: 0,
            gid: peer.gid,
            pid: peer.pid,
            ..Default::default()
        })),
    });
    ev.request_id = request_id.to_vec();
    ev
}

/// The journal record of a local unregister of `r` by `peer` for request `request_id`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn unregistered_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Unregister,
    peer: crate::devmode::Peer,
    request_id: [u8; 16],
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| unregistered_event(id, node, occurred_unix_ns, r, peer, request_id))
}

/// The decoded event of a local unregister of `r` by `peer` for request `request_id`, under a fresh event ID, for the
/// J1 audit-only door (SEAM-13 §3.3 item 8's no-op: an unregister of a binding already removed writes no state batch).
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn unregistered_decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    r: &Unregister,
    peer: crate::devmode::Peer,
    request_id: [u8; 16],
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let (_, _, bytes) = unregistered_record(node, occurred_unix_ns, r, peer, request_id)?;
    decode(&bytes).map_err(CoreAuditError::Codec)
}

/// `action` of a card's credential revocation: SEAM-17's MGT audit_code 13, `system.console_bindings.revoke` (the
/// registry row of `POST /v1/system/console-bindings/{binding_id}/credentials/revoke`; the console's registered-device
/// revoke carries the same code on its C1 stream, and the card's `con.binding.console_revoked` handler records the
/// same operation, ended by the console).
pub(crate) const ACTION_CONSOLE_BINDINGS_REVOKE: u32 = 13;

/// Who moved the binding to `revoked` (SEAM-23 §3.6.2): the node administrator's local route, or the console through
/// the card's one handler `con.binding.console_revoked`.
#[derive(Debug, Clone, Copy)]
pub(crate) enum RevokedBy {
    /// The local revoke route, by node-root `peer` for request `request_id`.
    Local {
        peer: crate::devmode::Peer,
        request_id: [u8; 16],
    },
    /// `con.binding.console_revoked`: no request; the system agent is the actor.
    Console,
}

/// The J1 `con.binding.revoked` (0x000B0005, node and console streams; SEAM-23 §3.6.2, §3.25) event of a revocation of
/// `binding_id`: action 13, the binding as the target, and no details (the kind defines none). The local route's actor
/// is node-root (SEAM-17 OD-MGT-13: only uid 0 on `agent.mgmt.local` reaches it) with its request ID as field 12; the
/// console-initiated handler's is the system agent.
pub(crate) fn revoked_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    binding_id: [u8; 16],
    by: RevokedBy,
) -> AuditEvent {
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_BINDING_REVOKED,
        binding_id,
        None,
    );
    ev.action = ACTION_CONSOLE_BINDINGS_REVOKE;
    if let RevokedBy::Local { peer, request_id } = by {
        ev.actor = Some(proto::Actor {
            actor: Some(ActorForm::NodeRoot(proto::NodeRootActor {
                uid: 0,
                gid: peer.gid,
                pid: peer.pid,
                ..Default::default()
            })),
        });
        ev.request_id = request_id.to_vec();
    }
    ev
}

/// The journal record of a revocation of `binding_id` by `by`, under a fresh event ID.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn revoked_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    binding_id: [u8; 16],
    by: RevokedBy,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| revoked_event(id, node, occurred_unix_ns, binding_id, by))
}

/// `action` of the card's storage-fault relay record: the console's `dev.sessions.faults.create` (91) for an arm and
/// `dev.sessions.faults.remove` (92) for a disarm, the codes its `con.dev_session.fault` records carry.
#[cfg(feature = "dev-failpoints")]
pub(crate) const ACTION_DEV_FAULTS_CREATE: u32 = 91;
/// See [`ACTION_DEV_FAULTS_CREATE`].
#[cfg(feature = "dev-failpoints")]
pub(crate) const ACTION_DEV_FAULTS_REMOVE: u32 = 92;
/// SEAM-17 audit code 94, `dev.faults.disarm_all_at_start` (non-route, origin LOCAL, never accepted async): the agent's
/// start disarms every storage failpoint an earlier process left (the SEAM-17 owner's ruling, 14 November 2026).
#[cfg(feature = "dev-failpoints")]
pub(crate) const ACTION_DEV_FAULTS_DISARM_ALL_AT_START: u32 = 94;

/// `MgtDevFault.action`: an arm.
#[cfg(feature = "dev-failpoints")]
pub(crate) const DEV_FAULT_ARM: u32 = 1;
/// `MgtDevFault.action`: a disarm.
#[cfg(feature = "dev-failpoints")]
pub(crate) const DEV_FAULT_DISARM: u32 = 2;
/// `MgtDevFault.action`: a disarm-all.
#[cfg(feature = "dev-failpoints")]
pub(crate) const DEV_FAULT_DISARM_ALL: u32 = 3;

/// What the card's J1 `mgt.dev.fault` record of one storage-fault relay records (S2.13 PR-3; the SEAM-17/18/19
/// owner's rulings of 13 November 2026; nv-stx's SEAM-05 §3.29 condition 4). An arm or disarm: the development session
/// and its seq, the point, the selector with its key prefix by LENGTH only, an arm's lifetime and bound, and the nvcc/1
/// request, written before the SCC send. A disarm-all: only the count storage removed, written after its answer.
#[cfg(feature = "dev-failpoints")]
#[derive(Debug, Clone)]
pub(crate) struct StorageFaultRelay {
    /// [`DEV_FAULT_ARM`], [`DEV_FAULT_DISARM`] or [`DEV_FAULT_DISARM_ALL`].
    pub(crate) action: u32,
    pub(crate) dev_session: [u8; 16],
    pub(crate) seq: u32,
    pub(crate) failpoint: String,
    pub(crate) namespace_id: [u8; 16],
    pub(crate) bucket_id: [u8; 16],
    pub(crate) key_prefix_len: u32,
    pub(crate) expires_ms: u64,
    pub(crate) max_hits: u64,
    pub(crate) request_id: [u8; 16],
    pub(crate) removed: u32,
    /// The development epoch the relay runs under (the mode stamp); `None` outside `Development` (a disarm-all at
    /// start), stamped `Production`.
    pub(crate) development_epoch: Option<std::num::NonZeroU64>,
    /// `MgtCommon.operation_name`.
    pub(crate) operation: &'static str,
    /// The event's `action`: [`ACTION_DEV_FAULTS_CREATE`] or [`ACTION_DEV_FAULTS_REMOVE`] for an arm or disarm; for a
    /// disarm-all the development route whose transition sent it, or [`ACTION_DEV_FAULTS_DISARM_ALL_AT_START`] at the
    /// agent's start (which ends what an earlier process left armed).
    pub(crate) event_action: u32,
}

#[cfg(feature = "dev-failpoints")]
impl StorageFaultRelay {
    /// A disarm-all that removed `removed` storage arms, by `operation` (event action `event_action`), under
    /// `development_epoch`.
    pub(crate) fn disarm_all(
        removed: u32,
        development_epoch: Option<std::num::NonZeroU64>,
        operation: &'static str,
        event_action: u32,
    ) -> Self {
        Self {
            event_action,
            action: DEV_FAULT_DISARM_ALL,
            dev_session: [0; 16],
            seq: 0,
            failpoint: String::new(),
            namespace_id: [0; 16],
            bucket_id: [0; 16],
            key_prefix_len: 0,
            expires_ms: 0,
            max_hits: 0,
            request_id: [0; 16],
            removed,
            development_epoch,
            operation,
        }
    }
}

/// The `mgt.dev.fault` event of the storage-fault relay `f`, unencoded: the card's J1 node stream, actor the agent,
/// target the development session (the node for a disarm-all), mode stamp `Development` at the relay's epoch.
#[cfg(feature = "dev-failpoints")]
pub(crate) fn storage_fault_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    f: &StorageFaultRelay,
) -> AuditEvent {
    let all = f.action == DEV_FAULT_DISARM_ALL;
    let opt = |b: [u8; 16]| if all { Vec::new() } else { b.to_vec() };
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        nv_stx_telemetry::audit::kinds::MGT_DEV_FAULT,
        f.dev_session,
        Some(Details::MgtDevFault(proto::MgtDevFault {
            common: Some(proto::MgtCommon {
                origin: if all {
                    proto::MgtOrigin::LocalSocket
                } else {
                    proto::MgtOrigin::ConsoleChannel
                } as i32,
                operation_name: f.operation.into(),
                route_registry_version: 1,
                accepted_async: false,
            }),
            action: f.action,
            session_id: opt(f.dev_session),
            seq: u64::from(f.seq),
            failpoint: f.failpoint.clone(),
            namespace_id: opt(f.namespace_id),
            bucket_id: opt(f.bucket_id),
            key_prefix_len: f.key_prefix_len,
            expires_ms: f.expires_ms,
            max_hits: f.max_hits,
            request_id: opt(f.request_id),
            removed: f.removed,
        })),
    );
    ev.action = f.event_action;
    if let Some(t) = ev.target.as_mut() {
        if all {
            t.resource_kind = "node".into();
            t.resource_id = Vec::new();
        } else {
            t.resource_kind = "development_session".into();
        }
    }
    if let Some(epoch) = f.development_epoch {
        ev.mode = Some(proto::ModeStamp {
            mode: Some(Mode::Development(proto::Development {
                epoch: epoch.get(),
                signature_policy: proto::SignaturePolicy::Bypassed as i32,
            })),
        });
    }
    ev
}

/// [`storage_fault_event`] under a fresh event ID, encoded and decoded (validated) for the journal's audit-only door.
///
/// # Errors
/// [`CoreAuditError`].
#[cfg(feature = "dev-failpoints")]
pub(crate) fn storage_fault_decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    f: &StorageFaultRelay,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes = encode(&storage_fault_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        f,
    ))
    .map_err(CoreAuditError::Codec)?;
    decode(&bytes).map_err(CoreAuditError::Codec)
}

/// `action` of `tel.capture.created`: the card op `dev.dumps.capture` (nv-stx3 as SEAM-18 owner, 18 November 2026).
pub(crate) const ACTION_DEV_DUMPS_CAPTURE: u32 = 121;

/// What the card's J1 `tel.capture.created` record (0x000C0004; S2.11 slice 2b) of one development core dump records:
/// ids, digests, sizes and counts only, never memory bytes, a path, a symbol or an environment.
#[derive(Debug, Clone)]
pub(crate) struct CaptureCreated {
    /// The binding's console delegate (the actor).
    pub(crate) principal: [u8; 16],
    pub(crate) capture_id: [u8; 16],
    pub(crate) installation_id: [u8; 16],
    pub(crate) instance: String,
    /// The development session (the target).
    pub(crate) dev_session: [u8; 16],
    pub(crate) development_epoch: std::num::NonZeroU64,
    pub(crate) journal_seq: u64,
    pub(crate) release: [u8; 32],
    pub(crate) core_size: u64,
    pub(crate) core_sha256: [u8; 32],
    pub(crate) truncated_bytes: u64,
    pub(crate) unreadable_segments: u64,
}

/// The `tel.capture.created` event of `c`, unencoded: the card's J1 node stream, actor the delegate, target the
/// development session, action 121, mode stamp `Development` at the capture's epoch.
pub(crate) fn capture_created_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    c: &CaptureCreated,
) -> AuditEvent {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        nv_stx_telemetry::audit::kinds::TEL_CAPTURE_CREATED,
        c.dev_session,
        Some(Details::TelCaptureCreated(proto::TelCaptureCreated {
            common: Some(proto::MgtCommon {
                origin: proto::MgtOrigin::ConsoleChannel as i32,
                operation_name: "dev.dumps.capture".into(),
                route_registry_version: 1,
                accepted_async: false,
            }),
            capture_id: c.capture_id.to_vec(),
            installation_id: c.installation_id.to_vec(),
            instance: c.instance.clone(),
            dev_session_id: c.dev_session.to_vec(),
            development_epoch: c.development_epoch.get(),
            journal_seq: c.journal_seq,
            release_sha256: hex(&c.release),
            core_size: c.core_size,
            core_sha256: hex(&c.core_sha256),
            truncated_bytes: c.truncated_bytes,
            unreadable_segments: c.unreadable_segments,
            may_contain_secrets: true,
            class: "dev-capture".into(),
        })),
    );
    ev.action = ACTION_DEV_DUMPS_CAPTURE;
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::Principal(proto::PrincipalActor {
            principal_id: c.principal.to_vec(),
            realm: REALM.into(),
            ..Default::default()
        })),
    });
    if let Some(t) = ev.target.as_mut() {
        t.resource_kind = "development_session".into();
    }
    ev.mode = Some(proto::ModeStamp {
        mode: Some(Mode::Development(proto::Development {
            epoch: c.development_epoch.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })),
    });
    ev
}

/// [`capture_created_event`] under a fresh event ID, encoded and decoded (validated) for the journal's audit-only door.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn capture_created_decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    c: &CaptureCreated,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes = encode(&capture_created_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        c,
    ))
    .map_err(CoreAuditError::Codec)?;
    decode(&bytes).map_err(CoreAuditError::Codec)
}

/// `action` of `tel.profile.created`: the card op `dev.profiles.start` (nv-stx3 as SEAM-18 owner, 18 November 2026).
pub(crate) const ACTION_DEV_PROFILES_START: u32 = 123;

/// What the card's J1 `tel.profile.created` record (0x000C0005; S2.11 slice 3) of one development CPU profile records:
/// ids, digests, sizes and the parameters actually used only, never samples, a path, a symbol or an environment.
#[derive(Debug, Clone)]
pub(crate) struct ProfileCreated {
    /// The binding's console delegate (the actor).
    pub(crate) principal: [u8; 16],
    pub(crate) capture_id: [u8; 16],
    pub(crate) installation_id: [u8; 16],
    pub(crate) instance: String,
    /// The development session (the target).
    pub(crate) dev_session: [u8; 16],
    pub(crate) development_epoch: std::num::NonZeroU64,
    pub(crate) journal_seq: u64,
    pub(crate) release: [u8; 32],
    pub(crate) profile_size: u64,
    pub(crate) profile_sha256: [u8; 32],
    /// The seconds the helper actually recorded (1-5).
    pub(crate) seconds: u64,
    /// The sampling frequency the helper actually used (1-999).
    pub(crate) frequency_hz: u64,
    /// Samples perf reported lost; `None` when not read (never 0 for unknown).
    pub(crate) samples_lost: Option<u64>,
}

/// The `tel.profile.created` event of `p`, unencoded: the card's J1 node stream, actor the delegate, target the
/// development session, action 123, mode stamp `Development` at the profile's epoch.
pub(crate) fn profile_created_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    p: &ProfileCreated,
) -> AuditEvent {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        nv_stx_telemetry::audit::kinds::TEL_PROFILE_CREATED,
        p.dev_session,
        Some(Details::TelProfileCreated(proto::TelProfileCreated {
            common: Some(proto::MgtCommon {
                origin: proto::MgtOrigin::ConsoleChannel as i32,
                operation_name: "dev.profiles.start".into(),
                route_registry_version: 1,
                accepted_async: false,
            }),
            capture_id: p.capture_id.to_vec(),
            installation_id: p.installation_id.to_vec(),
            instance: p.instance.clone(),
            dev_session_id: p.dev_session.to_vec(),
            development_epoch: p.development_epoch.get(),
            journal_seq: p.journal_seq,
            release_sha256: hex(&p.release),
            profile_size: p.profile_size,
            profile_sha256: hex(&p.profile_sha256),
            seconds: p.seconds,
            frequency_hz: p.frequency_hz,
            samples_lost: p.samples_lost,
            may_contain_secrets: true,
            class: "dev-profile".into(),
        })),
    );
    ev.action = ACTION_DEV_PROFILES_START;
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::Principal(proto::PrincipalActor {
            principal_id: p.principal.to_vec(),
            realm: REALM.into(),
            ..Default::default()
        })),
    });
    if let Some(t) = ev.target.as_mut() {
        t.resource_kind = "development_session".into();
    }
    ev.mode = Some(proto::ModeStamp {
        mode: Some(Mode::Development(proto::Development {
            epoch: p.development_epoch.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })),
    });
    ev
}

/// [`profile_created_event`] under a fresh event ID, encoded and decoded (validated) for the journal's audit-only door.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn profile_created_decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    p: &ProfileCreated,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes = encode(&profile_created_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        p,
    ))
    .map_err(CoreAuditError::Codec)?;
    decode(&bytes).map_err(CoreAuditError::Codec)
}

/// `action` of the card's `mgt.devmode.test_clock_script_set` record: SEAM-17 MGT audit_code 143,
/// `dev.sessions.cards.test_clock.set` (test-clock slice (c); the console's `PUT D/cards/{node_id}/test-clock`).
pub(crate) const ACTION_DEV_TEST_CLOCK_SET: u32 = 143;

/// What the card's J1 `mgt.devmode.test_clock_script_set` record of one accepted `dev.test_clock.set` records
/// (test-clock slice (c); owner ruling "(C)", 19 November 2026): the development session's principal and session ID
/// (request key 14), the nvcc/1 request, the epoch storage holds the script for, and the held script's step count and
/// offset as storage answered them, never more than storage confirmed.
#[derive(Debug, Clone, Copy)]
pub(crate) struct TestClockScriptSet {
    /// Request key 14.3: the development session's principal.
    pub(crate) principal: [u8; 16],
    /// Request key 14.4: the development session.
    pub(crate) dev_session: [u8; 16],
    /// Request key 1.
    pub(crate) request_id: [u8; 16],
    /// The development epoch storage accepted the script for.
    pub(crate) epoch: std::num::NonZeroU64,
    /// The held script's steps.
    pub(crate) step_count: u32,
    /// The held script's offset, ms.
    pub(crate) offset_ms: i64,
}

/// The `mgt.devmode.test_clock_script_set` event of `s`, unencoded: the card's J1 node stream, actor the development
/// session's principal (with its session), target the node, the nvcc/1 request as field 12, mode stamp `Development`
/// at the epoch.
pub(crate) fn test_clock_script_set_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    s: &TestClockScriptSet,
) -> AuditEvent {
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        nv_stx_telemetry::audit::kinds::MGT_DEVMODE_TEST_CLOCK_SCRIPT_SET,
        node,
        Some(Details::MgtDevmodeTestClockScriptSet(
            proto::MgtDevmodeTestClockScriptSet {
                node: node.to_vec(),
                epoch: s.epoch.get(),
                step_count: s.step_count,
                offset_ms: s.offset_ms,
            },
        )),
    );
    ev.action = ACTION_DEV_TEST_CLOCK_SET;
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::Principal(proto::PrincipalActor {
            principal_id: s.principal.to_vec(),
            session_id: s.dev_session.to_vec(),
            ..Default::default()
        })),
    });
    if let Some(t) = ev.target.as_mut() {
        t.resource_kind = "node".into();
    }
    ev.request_id = s.request_id.to_vec();
    ev.mode = Some(proto::ModeStamp {
        mode: Some(Mode::Development(proto::Development {
            epoch: s.epoch.get(),
            signature_policy: proto::SignaturePolicy::Bypassed as i32,
        })),
    });
    ev
}

/// [`test_clock_script_set_event`] under a fresh event ID, encoded and decoded (validated) for the journal's
/// audit-only door.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn test_clock_script_set_decoded(
    node: [u8; 16],
    occurred_unix_ns: i64,
    s: &TestClockScriptSet,
) -> Result<DecodedAuditEvent, CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes = encode(&test_clock_script_set_event(
        *id.as_bytes(),
        node,
        occurred_unix_ns,
        s,
    ))
    .map_err(CoreAuditError::Codec)?;
    decode(&bytes).map_err(CoreAuditError::Codec)
}

/// The `con.binding.reauth_requested` event (0x000B0023, the XO's number of 15 November 2026) of a local
/// re-authorization of `binding_id` (S5.5 slice 2, `console renew`; SEAM-23 §3.6.3): action 104, the node-root `peer`
/// as the actor, `request_id` as field 12, no idempotency digest (the route takes no key) and no details. A
/// re-authorization reserves no generation, so `con.binding.requested`'s g = floor + 1 rule never describes it.
pub(crate) fn reauth_requested_event(
    event_id: [u8; 16],
    node: [u8; 16],
    occurred_unix_ns: i64,
    binding_id: [u8; 16],
    peer: crate::devmode::Peer,
    request_id: [u8; 16],
) -> AuditEvent {
    let mut ev = system_event(
        event_id,
        node,
        occurred_unix_ns,
        CON_BINDING_REAUTH_REQUESTED,
        binding_id,
        None,
    );
    ev.action = ACTION_CREDENTIALS_RENEW;
    // SEAM-17 OD-MGT-13: only uid 0 on agent.mgmt.local reaches the route, so the actor is node-root
    ev.actor = Some(proto::Actor {
        actor: Some(ActorForm::NodeRoot(proto::NodeRootActor {
            uid: 0,
            gid: peer.gid,
            pid: peer.pid,
            ..Default::default()
        })),
    });
    ev.request_id = request_id.to_vec();
    ev
}

/// The journal record of [`reauth_requested_event`], under a fresh event ID, for the renew's claim batch.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn reauth_requested_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    binding_id: [u8; 16],
    peer: crate::devmode::Peer,
    request_id: [u8; 16],
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| reauth_requested_event(id, node, occurred_unix_ns, binding_id, peer, request_id))
}

/// The `con.binding.activated` record of a redeemed re-authorization (S5.5 slice 2): the activation's details for the
/// same binding at `credential_generation` + 1, action 104.
///
/// # Errors
/// [`CoreAuditError`].
pub(crate) fn reauth_activated_record(
    node: [u8; 16],
    occurred_unix_ns: i64,
    a: &Activated,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    to_record(|id| {
        let mut ev = activated_event(id, node, occurred_unix_ns, a);
        ev.action = ACTION_CREDENTIALS_RENEW;
        ev
    })
}

/// Draws an event ID, builds the event and encodes it as a journal record.
fn to_record(
    build: impl FnOnce([u8; 16]) -> AuditEvent,
) -> Result<(u16, u16, Vec<u8>), CoreAuditError> {
    let id = AuditEventId::generate(&mut OsEntropy(SystemRandom::new()))
        .map_err(|_| CoreAuditError::Entropy)?;
    let bytes = encode(&build(*id.as_bytes())).map_err(CoreAuditError::Codec)?;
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

    fn eid(n: u8) -> [u8; 16] {
        let mut e = [0u8; 16];
        e[0] = 0xA0;
        e[1] = n;
        e[15] = n;
        e
    }

    fn activated() -> Activated {
        let mut leaf = [0u8; 32];
        for (i, b) in leaf.iter_mut().enumerate() {
            *b = u8::try_from(i).unwrap();
        }
        let mut console = [0u8; 16];
        console[0] = 0x40;
        console[15] = 0xC0;
        Activated {
            binding_id: id(*b"cb", 0x10),
            claim_id: id(*b"nc", 0x11),
            binding_generation: 2,
            console_id: console,
            credential_generation: 1,
            delegation_revision: 1,
            groups: vec![1, 2, 3],
            console_role: 1,
            role_changed: false,
            credential_not_after: 1_762_604_800,
            leaf_sha256: leaf,
            key_epoch: 3,
            alg_credential: "ecdsa-p256-sha256".to_owned(),
            alg_desired_state: "ecdsa-p256-sha256".to_owned(),
        }
    }

    fn removed() -> Removed {
        Removed {
            binding_id: id(*b"cb", 0x10),
            claim_id: id(*b"nc", 0x11),
            binding_generation: 2,
            cause: 1,
        }
    }

    /// The slice-3b events are byte-identical to the reference goldens built from the same inputs.
    #[test]
    fn the_activation_and_removal_events_match_the_reference_goldens() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let node = id(*b"nd", 1);
        assert_eq!(
            encode(&activated_event(eid(42), node, T0 + 42, &activated())).unwrap(),
            vector("kind-con-binding-activated")
        );
        assert_eq!(
            encode(&removed_event(eid(43), node, T0 + 43, &removed())).unwrap(),
            vector("kind-con-binding-removed")
        );
    }

    /// DENY: the codec refuses an activation with unsorted groups, a role of 2 or key epoch 0,
    /// and a removal with cause 0 or 9; PRESERVE: the valid records decode.
    #[test]
    fn the_codec_refuses_inconsistent_slice_3b_details() {
        let node = id(*b"nd", 1);
        for bad in [
            Activated {
                groups: vec![3, 1],
                ..activated()
            },
            Activated {
                console_role: 2,
                ..activated()
            },
            Activated {
                key_epoch: 0,
                ..activated()
            },
            // SEAM-23 INV-CON-48: an algorithm name is 1-64 ASCII graphic bytes
            Activated {
                alg_credential: String::new(),
                ..activated()
            },
            Activated {
                alg_desired_state: "ecdsa p256".to_owned(),
                ..activated()
            },
            Activated {
                alg_desired_state: "a".repeat(65),
                ..activated()
            },
        ] {
            assert!(matches!(
                activated_record(node, 5, &bad),
                Err(CoreAuditError::Codec(_))
            ));
        }
        for cause in [0, 9] {
            assert!(matches!(
                removed_record(node, 5, &Removed { cause, ..removed() }),
                Err(CoreAuditError::Codec(_))
            ));
        }
        assert!(decode(&activated_record(node, 5, &activated()).unwrap().2).is_ok());
        assert!(decode(&removed_record(node, 5, &removed()).unwrap().2).is_ok());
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

    fn renew_peer() -> crate::devmode::Peer {
        crate::devmode::Peer {
            uid: 0,
            gid: 0,
            pid: 4242,
        }
    }

    /// S5.5 slice 2: the renew's `con.binding.reauth_requested` (0x000B0023) is byte-identical to the reference golden
    /// built from the same inputs (node-root, action 104, the request ID, no details).
    #[test]
    fn the_reauth_request_matches_the_reference_golden() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let ev = reauth_requested_event(
            eid(83),
            id(*b"nd", 1),
            T0 + 83,
            id(*b"cb", 0x10),
            renew_peer(),
            id(*b"rq", 5),
        );
        assert_eq!(
            encode(&ev).unwrap(),
            vector("kind-con-binding-reauth-requested")
        );
    }

    /// Test-clock slice (c): the card's `mgt.devmode.test_clock_script_set` event is byte-identical to the reference
    /// golden built from the same inputs (an independent encoder).
    #[test]
    fn tclk_c_the_script_set_event_matches_the_reference_golden() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let ev = test_clock_script_set_event(
            eid(143),
            id(*b"nd", 1),
            T0 + 143,
            &TestClockScriptSet {
                principal: id(*b"pr", 7),
                dev_session: id(*b"ds", 0x15),
                request_id: id(*b"rq", 5),
                epoch: std::num::NonZeroU64::new(3).unwrap(),
                step_count: 2,
                offset_ms: -5,
            },
        );
        assert_eq!(
            encode(&ev).unwrap(),
            vector("kind-mgt-devmode-test-clock-script-set")
        );
    }

    /// A re-authorization encodes with no generation reservation: PRESERVE, its record decodes as 0x000B0023 with
    /// action 104, a node-root actor, the request ID and no details; DENY, the same event carrying a reservation's
    /// `con.binding.requested` details is refused, and so is a `con.binding.requested` at the binding's own g (g =
    /// floor, which the re-authorization does not raise), which is why the renew cannot record itself with that kind.
    #[test]
    fn a_reauthorization_encodes_with_no_generation_reservation() {
        let node = id(*b"nd", 1);
        let binding = id(*b"cb", 0x10);
        let (rt, version, bytes) =
            reauth_requested_record(node, 5, binding, renew_peer(), id(*b"rq", 5)).unwrap();
        assert_eq!(rt, AUDIT_RECORD);
        assert_eq!(u32::from(version), SCHEMA_VERSION);
        let d = decode(&bytes).unwrap();
        let ev = d.event();
        assert_eq!(ev.kind_code, CON_BINDING_REAUTH_REQUESTED);
        assert_eq!(ev.kind_code, 0x000B_0023);
        assert_eq!(ev.action, ACTION_CREDENTIALS_RENEW);
        assert_eq!(ev.request_id, id(*b"rq", 5).to_vec());
        assert!(ev.idempotency_digest.is_empty());
        assert!(ev.details.is_none());
        assert_eq!(ev.target.as_ref().unwrap().resource_id, binding.to_vec());
        assert!(matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(ActorForm::NodeRoot(r)) if r.uid == 0 && r.pid == 4242
        ));
        // DENY: a reservation's details on the re-authorization kind
        let mut with_details =
            reauth_requested_event(eid(83), node, 5, binding, renew_peer(), id(*b"rq", 5));
        with_details.details = event(eid(84), node, 5, &requested()).details;
        assert!(encode(&with_details).is_err());
        // DENY: con.binding.requested at g = floor (no reservation) is refused
        assert!(matches!(
            record(
                node,
                5,
                &Requested {
                    binding_generation: 1,
                    binding_floor: 1,
                    ..requested()
                }
            ),
            Err(CoreAuditError::Codec(_))
        ));
    }

    fn profile() -> ProfileCreated {
        let mut sha = [0u8; 32];
        for (c, b) in sha.chunks_mut(8).zip(std::iter::repeat([
            0xfe, 0xdc, 0xba, 0x98, 0x76, 0x54, 0x32, 0x10,
        ])) {
            c.copy_from_slice(&b);
        }
        ProfileCreated {
            principal: id(*b"pr", 7),
            capture_id: id(*b"cp", 0x31),
            installation_id: id(*b"in", 0x17),
            instance: "cp-023".to_owned(),
            dev_session: id(*b"ds", 0x15),
            development_epoch: std::num::NonZeroU64::new(3).unwrap(),
            journal_seq: 11,
            release: [0xab; 32],
            profile_size: 262_144,
            profile_sha256: sha,
            seconds: 5,
            frequency_hz: 99,
            samples_lost: Some(0),
        }
    }

    /// S2.11 slice 3: the `tel.profile.created` event (0x000C0005) is byte-identical to the reference golden built from
    /// the same inputs (`samples_lost` present as 0, which the optional field writes).
    #[test]
    fn the_profile_created_event_matches_the_reference_golden() {
        const T0: i64 = 1_793_000_000_123_456_789;
        let ev = profile_created_event(eid(85), id(*b"nd", 1), T0 + 85, &profile());
        assert_eq!(encode(&ev).unwrap(), vector("kind-tel-profile-created"));
    }

    /// ALLOW: the built profile record decodes and validates as 0x000C0005, action 123, a secret-bearing dev-profile,
    /// with `samples_lost` absent when not read. DENY: the same event with class `dev-capture`, with
    /// `may_contain_secrets` false, or with seconds 6 is refused by the envelope decode (bytes built past the encoder).
    #[test]
    fn the_profile_record_is_a_secret_bearing_dev_profile() {
        let node = id(*b"nd", 1);
        let d = profile_created_decoded(node, 5, &profile()).unwrap();
        let ev = d.event();
        assert_eq!(
            ev.kind_code,
            nv_stx_telemetry::audit::kinds::TEL_PROFILE_CREATED
        );
        assert_eq!(ev.kind_code, 0x000C_0005);
        assert_eq!(ev.action, ACTION_DEV_PROFILES_START);
        let Some(Details::TelProfileCreated(m)) =
            ev.details.as_ref().and_then(|x| x.details.as_ref())
        else {
            panic!("not a tel.profile.created member");
        };
        assert_eq!(m.class, "dev-profile");
        assert!(m.may_contain_secrets);
        assert_eq!(m.samples_lost, Some(0));
        let unread = profile_created_decoded(
            node,
            5,
            &ProfileCreated {
                samples_lost: None,
                ..profile()
            },
        )
        .unwrap();
        assert!(matches!(
            unread.event().details.as_ref().and_then(|x| x.details.as_ref()),
            Some(Details::TelProfileCreated(m)) if m.samples_lost.is_none()
        ));
        // DENY: tampered members, encoded with prost directly so only the decode's validation stands between them
        let tamper = |f: &dyn Fn(&mut proto::TelProfileCreated)| {
            let mut ev = profile_created_event(eid(85), node, 5, &profile());
            if let Some(Details::TelProfileCreated(m)) =
                ev.details.as_mut().and_then(|x| x.details.as_mut())
            {
                f(m);
            }
            assert!(encode(&ev).is_err(), "the encoder admits a tampered member");
            decode(&prost::Message::encode_to_vec(&ev))
        };
        assert!(matches!(
            tamper(&|m| m.class = "dev-capture".into()),
            Err(AuditCodecError::Invalid("details.class"))
        ));
        assert!(matches!(
            tamper(&|m| m.may_contain_secrets = false),
            Err(AuditCodecError::Invalid("details.may_contain_secrets"))
        ));
        assert!(matches!(
            tamper(&|m| m.seconds = 6),
            Err(AuditCodecError::Invalid("details.seconds"))
        ));
    }
}
