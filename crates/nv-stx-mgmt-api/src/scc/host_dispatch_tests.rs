#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test module; SEAM-01 §3.11

use std::collections::VecDeque;

use super::*;
use crate::scc::{HelloAck, ProductDispatchResult, Role, split_dispatch_result};

const ID: [u8; 16] = [7; 16];

fn token(b: u8) -> InstanceToken {
    InstanceToken::from_wire(&[b; 32]).unwrap()
}

fn request() -> DispatchRequest {
    DispatchRequest {
        request_id: ID.to_vec(),
        operation: "internal.auz.session_resolve".to_owned(),
        body: vec![0xab; 32],
        deadline_unix_ms: 1_800_000_000_000,
        ..DispatchRequest::default()
    }
}

/// The role's answer to one reassembled dispatch and its last part: the packets it sends back.
type Answer = Box<dyn FnMut(&DispatchRequest, &crate::scc::ProductDispatch) -> Vec<ScBody>>;

/// A role service behind one SCC session: `ack` answers the `Hello`, `answer` the reassembled dispatch (or the
/// packets it gives instead). Records every packet the agent sent.
struct Role1 {
    ack: HelloAck,
    answer: Answer,
    sent: Vec<ScBody>,
    out: VecDeque<Vec<u8>>,
    parts: Vec<u8>,
    /// The last reassembled request's encoded bytes, as they arrived.
    last_encoded: Vec<u8>,
}

fn ack(role: Role, tok: u8, caps: &[&str]) -> HelloAck {
    HelloAck {
        protocol_major: 1,
        protocol_minor: 0,
        role: role as i32,
        pid: 42,
        instance_token: vec![tok; 32],
        loaded_artifact_digest: vec![1; 32],
        release_version: "1.0.0".to_owned(),
        capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
    }
}

impl Role1 {
    fn new(
        ack: HelloAck,
        answer: impl FnMut(&DispatchRequest, &crate::scc::ProductDispatch) -> Vec<ScBody> + 'static,
    ) -> Self {
        Self {
            ack,
            answer: Box::new(answer),
            sent: Vec::new(),
            out: VecDeque::new(),
            parts: Vec::new(),
            last_encoded: Vec::new(),
        }
    }

    fn dispatches(&self) -> usize {
        self.sent
            .iter()
            .filter(|b| matches!(b, ScBody::ProductDispatch(_)))
            .count()
    }
}

impl SccTransport for Role1 {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        let body = decode_packet(packet).unwrap();
        self.sent.push(body.clone());
        match body {
            ScBody::Hello(_) => self
                .out
                .push_back(encode_packet(ScBody::HelloAck(self.ack.clone())).unwrap()),
            ScBody::ProductDispatch(d) => {
                self.parts.extend_from_slice(&d.fragment);
                if d.last {
                    let req = crate::dispatch::decode_request(&self.parts).unwrap();
                    self.last_encoded = std::mem::take(&mut self.parts);
                    for b in (self.answer)(&req, &d) {
                        self.out.push_back(encode_packet(b).unwrap());
                    }
                }
            }
            _ => panic!("the agent sent another message"),
        }
        Ok(())
    }

    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        Ok(self.out.pop_front())
    }
}

fn ok_answer(req: &DispatchRequest, _: &crate::scc::ProductDispatch) -> Vec<ScBody> {
    let resp = DispatchResponse {
        status: 200,
        body: req.body.iter().rev().copied().collect(),
        etag_revision: None,
        audit_ref: Vec::new(),
    };
    split_dispatch_result(&ID, &resp.encode_to_vec())
}

/// ALLOW: a storage launch with the expected token that offers `authorization` gets the request whole, with a host
/// origin and role `authorization`, and its answer comes back decoded.
#[test]
fn the_dispatch_reaches_the_offering_role_and_its_answer_comes_back() {
    let mut role = Role1::new(
        ack(Role::Storage, 9, &["mgmt-handler.v1:authorization"]),
        |req, part| {
            assert_eq!(req, &request());
            assert_eq!(part.role, "authorization");
            assert_eq!(
                crate::scc::check_origin(part.origin.as_ref()).unwrap(),
                crate::scc::Origin::Host
            );
            ok_answer(req, part)
        },
    );
    let r = product_dispatch(&mut role, &token(9), HandlerRole::Authorization, &request()).unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, vec![0xab; 32]);
    assert_eq!(role.dispatches(), 1);
}

/// DENY: another launch's token, another role or a role that did not offer the handler gets no part of the request.
#[test]
fn no_part_is_sent_without_the_launch_proof_and_the_offer() {
    for (a, want) in [
        (
            ack(Role::Storage, 8, &["mgmt-handler.v1:authorization"]),
            ProductDispatchError::Refused(SccRefusal::TokenMismatch),
        ),
        (
            ack(Role::Lb, 9, &["mgmt-handler.v1:authorization"]),
            ProductDispatchError::Refused(SccRefusal::RoleMismatch),
        ),
        (
            ack(Role::Storage, 9, &["mgmt-handler.v1:metadata"]),
            ProductDispatchError::NotOffered,
        ),
    ] {
        let mut role = Role1::new(a, ok_answer);
        let e = product_dispatch(&mut role, &token(9), HandlerRole::Authorization, &request())
            .unwrap_err();
        assert_eq!(e, want);
        assert_eq!(role.dispatches(), 0, "{want:?}");
    }
}

/// DENY: a malformed request is refused before the session opens (nothing sent at all).
#[test]
fn a_malformed_request_is_refused_before_anything_is_sent() {
    let mut role = Role1::new(
        ack(Role::Storage, 9, &["mgmt-handler.v1:authorization"]),
        ok_answer,
    );
    let mut bad = request();
    bad.deadline_unix_ms = 0;
    assert_eq!(
        product_dispatch(&mut role, &token(9), HandlerRole::Authorization, &bad).unwrap_err(),
        ProductDispatchError::Malformed(DispatchRefusal::Deadline)
    );
    assert!(role.sent.is_empty());
}

/// DENY: another request's result, an endless run of empty parts, an undecodable response or a close are all
/// unavailable, never an answer.
#[test]
fn a_foreign_endless_or_broken_answer_is_unavailable() {
    let foreign = |_: &DispatchRequest, _: &crate::scc::ProductDispatch| {
        split_dispatch_result(&[6; 16], &DispatchResponse::default().encode_to_vec())
    };
    let endless = |_: &DispatchRequest, _: &crate::scc::ProductDispatch| {
        (0..=u32::try_from(MAX_RESULT_PARTS).unwrap())
            .map(|part| {
                ScBody::ProductDispatchResult(ProductDispatchResult {
                    request_id: ID.to_vec(),
                    part,
                    last: false,
                    fragment: Vec::new(),
                })
            })
            .collect()
    };
    let garbage = |_: &DispatchRequest, _: &crate::scc::ProductDispatch| {
        split_dispatch_result(&ID, &[0xff, 0xff, 0xff])
    };
    let closed = |_: &DispatchRequest, _: &crate::scc::ProductDispatch| Vec::new();
    let answers: Vec<Answer> = vec![
        Box::new(foreign),
        Box::new(endless),
        Box::new(garbage),
        Box::new(closed),
    ];
    for (n, answer) in answers.into_iter().enumerate() {
        let mut role = Role1::new(
            ack(Role::Storage, 9, &["mgmt-handler.v1:authorization"]),
            answer,
        );
        assert_eq!(
            product_dispatch(&mut role, &token(9), HandlerRole::Authorization, &request()),
            Err(ProductDispatchError::Unavailable),
            "answer {n}"
        );
    }
}

/// KMS 2e (ii-a2) (verifier review M1): one session serves several dispatches after one `Hello`, in order; a
/// provider's encoded request is forwarded byte for byte with its provider origin; a session whose exchange failed
/// after sending is broken and sends nothing more.
#[test]
fn kms2e_ii_a2_one_session_serves_dispatches_and_forwards_byte_for_byte() {
    let mut role = Role1::new(
        ack(
            Role::Storage,
            9,
            &["mgmt-handler.v1:authorization", "mgmt-handler.v1:metadata"],
        ),
        ok_answer,
    );
    let mut s = SccSession::open(&mut role, &token(9), Role::Storage).unwrap();
    for _ in 0..3 {
        let r = s.dispatch(HandlerRole::Authorization, &request()).unwrap();
        assert_eq!(r.status, 200);
    }
    // the provider's own encoding, with an unknown field 31 the agent never re-encodes away (15 is S4.14's kms_admin)
    let mut encoded = request().encode_to_vec();
    encoded.extend([0xF8, 0x01, 0x01]);
    let origin = ProviderOrigin {
        provider_code: crate::scc::HOST_METHOD_METADATA_DISPATCH,
        provider: "cp-023".to_owned(),
        release_digest: vec![5; 32],
        route_operation: String::new(),
    };
    let r = s
        .forward(HandlerRole::Metadata, &ID, &encoded, origin.clone())
        .unwrap();
    assert_eq!(r.status, 200);
    assert!(!s.broken());
    let hellos = role
        .sent
        .iter()
        .filter(|b| matches!(b, ScBody::Hello(_)))
        .count();
    assert_eq!(hellos, 1);
    assert_eq!(role.last_encoded, encoded, "forwarded byte for byte");
    let last = role
        .sent
        .iter()
        .rev()
        .find_map(|b| match b {
            ScBody::ProductDispatch(d) => Some(d.clone()),
            _ => None,
        })
        .unwrap();
    assert_eq!(last.role, "metadata");
    assert_eq!(
        crate::scc::check_origin(last.origin.as_ref()).unwrap(),
        crate::scc::Origin::Provider {
            code: 0x0101,
            provider: "cp-023".to_owned(),
            release_digest: [5; 32],
        }
    );
    // DENY: an all-zero request_id is forwarded nowhere
    let mut role = Role1::new(
        ack(Role::Storage, 9, &["mgmt-handler.v1:metadata"]),
        ok_answer,
    );
    let mut s = SccSession::open(&mut role, &token(9), Role::Storage).unwrap();
    assert_eq!(
        s.forward(HandlerRole::Metadata, &[0; 16], &encoded, origin),
        Err(ProductDispatchError::Malformed(DispatchRefusal::RequestId))
    );
    assert_eq!(role.dispatches(), 0);
    // DENY: after a failed exchange the session is broken and sends nothing more
    let mut role = Role1::new(
        ack(Role::Storage, 9, &["mgmt-handler.v1:authorization"]),
        |_: &DispatchRequest, _: &crate::scc::ProductDispatch| Vec::new(),
    );
    let mut s = SccSession::open(&mut role, &token(9), Role::Storage).unwrap();
    assert_eq!(
        s.dispatch(HandlerRole::Authorization, &request()),
        Err(ProductDispatchError::Unavailable)
    );
    assert!(s.broken());
    assert_eq!(
        s.dispatch(HandlerRole::Authorization, &request()),
        Err(ProductDispatchError::Unavailable)
    );
    assert_eq!(role.dispatches(), 1);
}
