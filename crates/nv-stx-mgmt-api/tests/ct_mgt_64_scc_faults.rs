//! CT-MGT-64 (unit part, S2.13 PR-3; SEAM-17 §3.18.6, §3.21.1): the agent's storage-failpoint relay,
//! `nv_stx_mgmt_api::scc::relay_fault`, over a scripted SCC peer, and the `FaultArm` form check. `dev-failpoints` only
//! (without the feature the messages do not exist; `ct_mgt_64_scc_messages` holds that build to the empty envelope).
//!
//! The SEAM-17/19 owner's ruling of 13 November 2026, condition 1, in the relay's order: the request goes out only when
//! THIS session's `HelloAck` (checked as storage, under the current launch's token) offered `dev.faults.v1`, and only
//! after the caller's audit step returned `true`.
//!
//! - **DENY, nothing of the request sent.** No capability in the ack (the audit step never runs); a capability a
//!   previous session offered but this one does not (re-read on reconnect); the audit step failing; a kms role
//!   offering the capability; another launch's token.
//! - **ALLOW.** The capability offered: `Hello`, the audit step, then exactly one `FaultArm` byte for byte, and the
//!   `FaultResult` returned; an answer with another id is `Unavailable`, never a success.
//! - **Form.** `check_fault_arm` refuses every broken rule and passes the well-formed arm.
#![cfg(feature = "dev-failpoints")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::cell::Cell;
use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    CAP_DEV_FAULTS_V1, FaultArm, FaultDisarm, FaultRelayError, FaultRequest, FaultResult,
    FaultSelector, FaultState, HelloAck, Role, ScBody, SccRefusal, SccTransport, check_fault_arm,
    decode_packet, encode_packet, fault_id, relay_fault,
};

/// A scripted peer: answers in order (`None` = the peer closes), and the packets the relay sent.
struct Peer {
    answers: VecDeque<Option<Vec<u8>>>,
    sent: Vec<Vec<u8>>,
}

impl Peer {
    fn new(answers: Vec<Option<Vec<u8>>>) -> Self {
        Peer {
            answers: answers.into(),
            sent: Vec::new(),
        }
    }
    fn sent(&self) -> Vec<ScBody> {
        self.sent
            .iter()
            .map(|p| decode_packet(p).unwrap())
            .collect()
    }
    fn sent_fault(&self) -> bool {
        self.sent()
            .iter()
            .any(|b| matches!(b, ScBody::FaultArm(_) | ScBody::FaultDisarm(_)))
    }
}

impl SccTransport for Peer {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.sent.push(packet.to_vec());
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.answers.pop_front() {
            Some(a) => Ok(a),
            None => Err(std::io::Error::from(std::io::ErrorKind::WouldBlock)),
        }
    }
}

fn token_bytes() -> Vec<u8> {
    (1u8..=32).collect()
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&token_bytes()).unwrap()
}

fn ack(role: Role, token: Vec<u8>, caps: &[&str]) -> Option<Vec<u8>> {
    Some(
        encode_packet(ScBody::HelloAck(HelloAck {
            protocol_major: 1,
            protocol_minor: 0,
            role: i32::from(role),
            pid: 4242,
            instance_token: token,
            loaded_artifact_digest: vec![0xd1; 32],
            release_version: "0.1.0".into(),
            capabilities: caps.iter().map(|c| (*c).to_string()).collect(),
        }))
        .unwrap(),
    )
}

fn id() -> Vec<u8> {
    fault_id([0x5A; 16], 7).to_vec()
}

fn arm() -> FaultArm {
    FaultArm {
        id: id(),
        failpoint: "io.w6.before_commit".into(),
        selector: Some(FaultSelector {
            namespace_id: vec![0x4E; 16],
            bucket_id: vec![0x42; 16],
            key_prefix: b"fp-".to_vec(),
        }),
        max_hits: 3,
        expires_ms: 60_000,
        request_id: vec![0x61; 16],
    }
}

fn result(id: Vec<u8>, state: FaultState) -> Option<Vec<u8>> {
    Some(
        encode_packet(ScBody::FaultResult(FaultResult {
            id,
            state: state as i32,
            hits: 0,
            error_code: String::new(),
            cleared: 0,
        }))
        .unwrap(),
    )
}

/// Runs one relay of `request` over `peer`; whether the audit step ran.
fn relay(
    peer: &mut Peer,
    request: FaultRequest,
    audit_ok: bool,
) -> (Result<FaultResult, FaultRelayError>, bool) {
    let audited = Cell::new(false);
    let r = relay_fault(peer, &token(), request, &mut || {
        audited.set(true);
        audit_ok
    });
    (r, audited.get())
}

#[test]
fn ct_mgt_64_fault_relay_deny_without_the_capability_sends_nothing_and_audits_nothing() {
    let mut peer = Peer::new(vec![ack(
        Role::Storage,
        token_bytes(),
        &["mgmt-handler.v1:metadata"],
    )]);
    let (r, audited) = relay(&mut peer, FaultRequest::Arm(arm()), true);
    assert_eq!(r, Err(FaultRelayError::NotOffered));
    assert!(
        !audited,
        "the audit step ran for a session without the capability"
    );
    assert!(!peer.sent_fault());
    assert_eq!(peer.sent().len(), 1, "only Hello left");
}

#[test]
fn ct_mgt_64_fault_relay_rereads_the_capability_on_each_session() {
    // ALLOW: the first session offers it
    let mut first = Peer::new(vec![
        ack(Role::Storage, token_bytes(), &[CAP_DEV_FAULTS_V1]),
        result(id(), FaultState::Armed),
    ]);
    let (r, _) = relay(&mut first, FaultRequest::Arm(arm()), true);
    assert_eq!(r.unwrap().state, FaultState::Armed as i32);
    // DENY: a reconnect whose HelloAck no longer offers it (a release build restarted in its place)
    let mut second = Peer::new(vec![ack(Role::Storage, token_bytes(), &[])]);
    let (r, audited) = relay(&mut second, FaultRequest::Arm(arm()), true);
    assert_eq!(r, Err(FaultRelayError::NotOffered));
    assert!(!audited);
    assert!(!second.sent_fault());
}

#[test]
fn ct_mgt_64_fault_relay_deny_audit_failure_sends_nothing() {
    let mut peer = Peer::new(vec![
        ack(Role::Storage, token_bytes(), &[CAP_DEV_FAULTS_V1]),
        result(id(), FaultState::Armed),
    ]);
    let (r, audited) = relay(&mut peer, FaultRequest::Arm(arm()), false);
    assert_eq!(r, Err(FaultRelayError::Audit));
    assert!(audited);
    assert!(
        !peer.sent_fault(),
        "a request left without its audit record"
    );
}

#[test]
fn ct_mgt_64_fault_relay_deny_other_role_or_launch() {
    let mut kms = Peer::new(vec![ack(Role::Kms, token_bytes(), &[CAP_DEV_FAULTS_V1])]);
    let (r, audited) = relay(&mut kms, FaultRequest::Arm(arm()), true);
    assert_eq!(r, Err(FaultRelayError::Refused(SccRefusal::RoleMismatch)));
    assert!(!audited && !kms.sent_fault());
    let mut stale = Peer::new(vec![ack(
        Role::Storage,
        (2u8..=33).collect(),
        &[CAP_DEV_FAULTS_V1],
    )]);
    let (r, audited) = relay(&mut stale, FaultRequest::Arm(arm()), true);
    assert_eq!(r, Err(FaultRelayError::Refused(SccRefusal::TokenMismatch)));
    assert!(!audited && !stale.sent_fault());
}

#[test]
fn ct_mgt_64_fault_relay_allow_audits_then_sends_the_request_once() {
    let mut peer = Peer::new(vec![
        ack(Role::Storage, token_bytes(), &["x.v1", CAP_DEV_FAULTS_V1]),
        result(id(), FaultState::Armed),
    ]);
    let (r, audited) = relay(&mut peer, FaultRequest::Arm(arm()), true);
    assert!(audited);
    assert_eq!(r.unwrap().state, FaultState::Armed as i32);
    let sent = peer.sent();
    assert_eq!(sent.len(), 2);
    assert!(matches!(sent[0], ScBody::Hello(_)));
    assert_eq!(sent[1], ScBody::FaultArm(arm()));
    // a disarm-all travels the same way
    let mut peer = Peer::new(vec![
        ack(Role::Storage, token_bytes(), &[CAP_DEV_FAULTS_V1]),
        result(Vec::new(), FaultState::Disarmed),
    ]);
    let all = FaultDisarm {
        id: Vec::new(),
        all: true,
        request_id: Vec::new(),
    };
    let (r, _) = relay(&mut peer, FaultRequest::Disarm(all.clone()), true);
    assert_eq!(r.unwrap().state, FaultState::Disarmed as i32);
    assert_eq!(peer.sent()[1], ScBody::FaultDisarm(all));
}

#[test]
fn ct_mgt_64_fault_relay_deny_an_answer_for_another_id() {
    let mut peer = Peer::new(vec![
        ack(Role::Storage, token_bytes(), &[CAP_DEV_FAULTS_V1]),
        result(fault_id([0x5A; 16], 8).to_vec(), FaultState::Armed),
    ]);
    let (r, _) = relay(&mut peer, FaultRequest::Arm(arm()), true);
    assert_eq!(r, Err(FaultRelayError::Unavailable));
}

#[test]
fn ct_mgt_64_fault_arm_form_deny_each_rule_allow_well_formed() {
    assert_eq!(check_fault_arm(&arm()), None, "ALLOW: the well-formed arm");
    type Edit = fn(&mut FaultArm);
    let broken: Vec<(&str, Edit)> = vec![
        ("short id", |a| a.id.truncate(16)),
        ("zero id", |a| a.id = vec![0; 20]),
        ("no selector", |a| a.selector = None),
        ("zero namespace", |a| {
            a.selector.as_mut().unwrap().namespace_id = vec![0; 16];
        }),
        ("short bucket", |a| {
            a.selector.as_mut().unwrap().bucket_id.truncate(15);
        }),
        ("empty prefix", |a| {
            a.selector.as_mut().unwrap().key_prefix.clear();
        }),
        ("long prefix", |a| {
            a.selector.as_mut().unwrap().key_prefix = vec![b'k'; 1025];
        }),
        ("max_hits 0", |a| a.max_hits = 0),
        ("max_hits over", |a| a.max_hits = 1_000_001),
        ("expires 0", |a| a.expires_ms = 0),
        ("expires over an hour", |a| a.expires_ms = 3_600_001),
        ("no request_id", |a| a.request_id.clear()),
    ];
    for (why, edit) in broken {
        let mut a = arm();
        edit(&mut a);
        assert!(check_fault_arm(&a).is_some(), "{why} passed");
    }
    // the selector's Debug never prints the prefix bytes
    let shown = format!("{:?}", arm().selector.unwrap());
    assert!(
        shown.contains("key_prefix_len: 3") && !shown.contains("fp-"),
        "{shown}"
    );
}
