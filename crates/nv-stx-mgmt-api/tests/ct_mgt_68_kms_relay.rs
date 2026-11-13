//! CT-MGT-68 (unit part; SEAM-17 §3.21.3, OD-MGT-08): the agent's `KmsAdmin` relay session,
//! `nv_stx_mgmt_api::scc::relay_kms_admin`, over a scripted SCC peer.
//!
//! The peer is a script of answer packets built here with `encode_packet`; every packet the relay sends is recorded and
//! decoded independently, so each test sees exactly what left the agent.
//!
//! - **ALLOW.** A KMS role that offered `kms-admin.v1` under the current launch's token: the relay sends `Hello`, then
//!   one `KmsAdmin` whose request is the input byte for byte, and returns the `KmsAdminResult.result` byte for byte (a
//!   result carrying a refusal such as `KMS_NOT_LEADER` is opaque bytes like any other).
//! - **DENY, nothing of the request sent.** A role that did not offer the capability, another launch's token, another
//!   role, an oversize request (refused before even `Hello`), a closed or silent peer, and an answer that is not a
//!   `HelloAck`.
//! - **DENY after the send.** A close or another message instead of the `KmsAdminResult` is `Unavailable`, never an
//!   empty success.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    CAP_KMS_ADMIN_V1, Hello, HelloAck, KmsAdminResult, MAX_PACKET_BYTES, RelayError, Role, ScBody,
    SccRefusal, SccTransport, decode_packet, encode_packet, relay_kms_admin,
};

/// A scripted peer: answers in order (`None` = the peer closes), and the packets the relay sent.
struct Peer {
    answers: VecDeque<Option<Vec<u8>>>,
    sent: Vec<Vec<u8>>,
    fail_send: bool,
}

impl Peer {
    fn new(answers: Vec<Option<Vec<u8>>>) -> Self {
        Peer {
            answers: answers.into(),
            sent: Vec::new(),
            fail_send: false,
        }
    }
    /// The decoded bodies the relay sent.
    fn sent(&self) -> Vec<ScBody> {
        self.sent
            .iter()
            .map(|p| decode_packet(p).unwrap())
            .collect()
    }
    /// Whether any packet the relay sent was a `KmsAdmin`.
    fn sent_admin(&self) -> bool {
        self.sent().iter().any(|b| matches!(b, ScBody::KmsAdmin(_)))
    }
}

impl SccTransport for Peer {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        if self.fail_send {
            return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        }
        self.sent.push(packet.to_vec());
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.answers.pop_front() {
            Some(a) => Ok(a),
            // a silent peer: the socket's receive timeout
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

fn kms_ack() -> Option<Vec<u8>> {
    ack(Role::Kms, token_bytes(), &["other.v1", CAP_KMS_ADMIN_V1])
}

fn result(bytes: &[u8]) -> Option<Vec<u8>> {
    Some(
        encode_packet(ScBody::KmsAdminResult(KmsAdminResult {
            result: bytes.to_vec(),
        }))
        .unwrap(),
    )
}

/// A request whose bytes are no valid `KmsAdminRequest`: the relay never decodes it.
fn request() -> Vec<u8> {
    (0u8..=255).cycle().take(3000).collect()
}

/// ALLOW: `Hello`, then one `KmsAdmin` with the request unchanged; the result comes back unchanged, a refusal result
/// (`KMS_NOT_LEADER` in its detail) included.
#[test]
fn ct_mgt_68_relay_sends_the_request_unchanged_and_returns_the_result_unchanged() {
    for answer in [
        b"\x08\x00\x12\x03abc".to_vec(),
        b"\x08\x01\x2a\x0eKMS_NOT_LEADER".to_vec(),
    ] {
        let mut peer = Peer::new(vec![kms_ack(), result(&answer)]);
        let got = relay_kms_admin(&mut peer, &token(), &request()).unwrap();
        assert_eq!(got, answer);
        let sent = peer.sent();
        assert_eq!(sent.len(), 2);
        assert_eq!(sent[0], ScBody::Hello(Hello::current()));
        let ScBody::KmsAdmin(a) = &sent[1] else {
            panic!("not a KmsAdmin: {:?}", sent[1]);
        };
        assert_eq!(a.request, request());
    }
}

/// DENY: a KMS role without `kms-admin.v1`, an lb role offering it, another launch's token: nothing but `Hello` is
/// sent.
#[test]
fn ct_mgt_68_relay_sends_nothing_to_a_peer_that_did_not_offer_the_kms_role() {
    let cases = [
        (
            ack(Role::Kms, token_bytes(), &["other.v1"]),
            RelayError::NotOffered,
        ),
        (
            ack(Role::Lb, token_bytes(), &[CAP_KMS_ADMIN_V1]),
            RelayError::Refused(SccRefusal::RoleMismatch),
        ),
        (
            ack(Role::Kms, vec![0x77; 32], &[CAP_KMS_ADMIN_V1]),
            RelayError::Refused(SccRefusal::TokenMismatch),
        ),
    ];
    for (a, want) in cases {
        let mut peer = Peer::new(vec![a, result(b"never")]);
        assert_eq!(relay_kms_admin(&mut peer, &token(), &request()), Err(want));
        assert!(!peer.sent_admin(), "{want:?}: a KmsAdmin was sent");
        assert_eq!(peer.sent(), vec![ScBody::Hello(Hello::current())]);
    }
}

/// DENY: a request that cannot fit one SCC packet is refused before `Hello`; PRESERVE: the largest that fits relays.
#[test]
fn ct_mgt_68_relay_refuses_an_oversize_request_before_the_session() {
    let mut peer = Peer::new(vec![kms_ack(), result(b"ok")]);
    assert_eq!(
        relay_kms_admin(&mut peer, &token(), &vec![0x5a; MAX_PACKET_BYTES]),
        Err(RelayError::Oversize)
    );
    assert!(peer.sent.is_empty());
    // the envelope costs 1 + 3 + 1 + 3 bytes around a request just under 64 KiB
    let fits = vec![0x5a; MAX_PACKET_BYTES - 8];
    let mut peer = Peer::new(vec![kms_ack(), result(b"ok")]);
    assert_eq!(
        relay_kms_admin(&mut peer, &token(), &fits).unwrap(),
        b"ok".to_vec()
    );
}

/// DENY: a peer that closes, stays silent, fails the send or answers something else is `Unavailable`; before the
/// `HelloAck` nothing of the request is sent, after it no empty success is invented.
#[test]
fn ct_mgt_68_relay_without_an_answer_is_unavailable() {
    let hello_again = Some(encode_packet(ScBody::Hello(Hello::current())).unwrap());
    let before = [
        vec![None],
        vec![],
        vec![Some(b"\xff\xff".to_vec())],
        vec![hello_again.clone()],
    ];
    for answers in before {
        let mut peer = Peer::new(answers);
        assert_eq!(
            relay_kms_admin(&mut peer, &token(), &request()),
            Err(RelayError::Unavailable)
        );
        assert!(!peer.sent_admin());
    }
    let mut peer = Peer::new(vec![kms_ack()]);
    peer.fail_send = true;
    assert_eq!(
        relay_kms_admin(&mut peer, &token(), &request()),
        Err(RelayError::Unavailable)
    );
    assert!(peer.sent.is_empty());
    for after in [None, hello_again, kms_ack()] {
        let mut peer = Peer::new(vec![kms_ack(), after]);
        assert_eq!(
            relay_kms_admin(&mut peer, &token(), &request()),
            Err(RelayError::Unavailable)
        );
        assert!(peer.sent_admin());
    }
}
