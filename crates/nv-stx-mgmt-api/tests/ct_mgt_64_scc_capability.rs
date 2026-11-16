//! CT-MGT-64 (unit part, S4.13 slice 1; SEAM-17 §3.21.1; the SEAM-17/19 owner's rulings R32 and R32a): the agent's
//! capability query, `nv_stx_mgmt_api::scc::query_capability_report`, over a scripted SCC peer, the report bounds and
//! the strict report-JSON check.
//!
//! - **DENY, nothing asked.** No `capability-report.v1` in this session's ack; a kms role offering it; another launch's
//!   token.
//! - **Unknown is not absent.** A close, a timeout, another message (an older storage's `FaultResult` refusal) or an
//!   unsolicited message before the query: `Unavailable`; a report breaking its bounds: `Malformed`.
//! - **ALLOW.** The capability offered: `Hello`, then exactly one `CapabilityQuery`, and the explicit absent answer or
//!   the observed report returned.
//! - **Bounds.** 61,440 report bytes pass and 61,441 are refused at the role and at the agent; the largest report still
//!   fits one SCC packet.
//! - **Report JSON.** Each top-level rule refused alone; the well-formed report passes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::VecDeque;

use nv_stx_config::instance_token::InstanceToken;
use nv_stx_mgmt_api::scc::{
    CAP_CAPABILITY_REPORT_V1, CapabilityAnswer, CapabilityRefusal, CapabilityReport, FaultResult,
    HelloAck, MAX_PACKET_BYTES, MAX_REPORT_JSON_BYTES, QueryError, ReportJsonRefusal, Role, ScBody,
    SccRefusal, SccTransport, check_capability_report, check_hello_ack, check_report_json,
    decode_packet, encode_packet, may_query_capability, query_capability_report,
};

/// One scripted answer of the peer.
enum A {
    Packet(Vec<u8>),
    Close,
    Timeout,
}

/// A scripted peer: answers in order, and the packets the agent sent.
struct Peer {
    answers: VecDeque<A>,
    sent: Vec<Vec<u8>>,
}

impl Peer {
    fn new(answers: Vec<A>) -> Self {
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
    fn asked(&self) -> bool {
        self.sent()
            .iter()
            .any(|b| matches!(b, ScBody::CapabilityQuery(_)))
    }
}

impl SccTransport for Peer {
    fn send(&mut self, packet: &[u8]) -> std::io::Result<()> {
        self.sent.push(packet.to_vec());
        Ok(())
    }
    fn recv(&mut self) -> std::io::Result<Option<Vec<u8>>> {
        match self.answers.pop_front() {
            Some(A::Packet(p)) => Ok(Some(p)),
            Some(A::Close) | None => Ok(None),
            Some(A::Timeout) => Err(std::io::Error::from(std::io::ErrorKind::TimedOut)),
        }
    }
}

fn token() -> InstanceToken {
    InstanceToken::from_wire(&(1u8..=32).collect::<Vec<_>>()).unwrap()
}

fn ack(role: Role, caps: &[&str], tok: &[u8]) -> A {
    A::Packet(
        encode_packet(ScBody::HelloAck(HelloAck {
            protocol_major: 1,
            protocol_minor: 0,
            role: i32::from(role),
            pid: 77,
            instance_token: tok.to_vec(),
            loaded_artifact_digest: vec![0xd1; 32],
            release_version: "0.1.0".into(),
            capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
        }))
        .unwrap(),
    )
}

fn storage_ack(caps: &[&str]) -> A {
    ack(Role::Storage, caps, &(1u8..=32).collect::<Vec<_>>())
}

fn report(r: CapabilityReport) -> A {
    A::Packet(encode_packet(ScBody::CapabilityReport(r)).unwrap())
}

const NODE: &str = "nd_01jc5x0000000000000000000a";

/// A well-formed SEAM-10 §3.12 report of `NODE` (the schema's eleven members).
fn report_json() -> serde_json::Value {
    serde_json::json!({
        "schema": "nv-stx.ffi.capability-report/1",
        "node_id": NODE,
        "boot_id": "0123456789abcdef0123456789abcdef",
        "observed_monotonic_ns": 5,
        "observed_wall_clock_advisory": null,
        "shim": {"abi": "1.0"},
        "source": {"service": "storage", "provider": "cp-015", "provider_generation": 1},
        "vendor_pins_profile": "dev",
        "devices": [{"name": "mlx5_0", "link_layer": "eth", "engines": []}],
        "cuobject_client_limits": null,
        "claim_class": "runtime_observed"
    })
}

#[test]
fn ct_mgt_64_capability_allow_absent_and_observed() {
    // the explicit absent answer
    let mut p = Peer::new(vec![
        storage_ack(&["mgmt-handler.v1:metadata", CAP_CAPABILITY_REPORT_V1]),
        report(CapabilityReport::absent(9)),
    ]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Ok(CapabilityAnswer::Absent { reported_at_ms: 9 })
    );
    let sent = p.sent();
    assert_eq!(sent.len(), 2, "Hello then exactly one query");
    assert!(matches!(sent[0], ScBody::Hello(_)));
    assert!(matches!(sent[1], ScBody::CapabilityQuery(_)));
    // an observed report
    let json = serde_json::to_vec(&report_json()).unwrap();
    let mut p = Peer::new(vec![
        storage_ack(&[CAP_CAPABILITY_REPORT_V1]),
        report(CapabilityReport::observed(json.clone(), 1, 10).unwrap()),
    ]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Ok(CapabilityAnswer::Observed {
            report_json: json,
            provider_generation: 1,
            reported_at_ms: 10,
            claims: Vec::new(),
        })
    );
}

#[test]
fn ct_mgt_64_capability_deny_without_the_offer() {
    // no capability in this session's ack: nothing asked
    let mut p = Peer::new(vec![storage_ack(&["mgmt-handler.v1:metadata"])]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::NotOffered)
    );
    assert!(!p.asked());
    // a near miss
    let mut p = Peer::new(vec![storage_ack(&["capability-report.v2"])]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::NotOffered)
    );
    assert!(!p.asked());
    // a kms role that offers it: the role check refuses before the offer is looked at
    let mut p = Peer::new(vec![ack(
        Role::Kms,
        &[CAP_CAPABILITY_REPORT_V1],
        &(1u8..=32).collect::<Vec<_>>(),
    )]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Refused(SccRefusal::RoleMismatch))
    );
    assert!(!p.asked());
    // another launch's token
    let mut p = Peer::new(vec![ack(
        Role::Storage,
        &[CAP_CAPABILITY_REPORT_V1],
        &(2u8..=33).collect::<Vec<_>>(),
    )]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Refused(SccRefusal::TokenMismatch))
    );
    assert!(!p.asked());
    // the pure check: storage with the offer only
    let checked = |role: Role, caps: &[&str]| {
        let a = HelloAck {
            protocol_major: 1,
            protocol_minor: 0,
            role: i32::from(role),
            pid: 77,
            instance_token: (1u8..=32).collect(),
            loaded_artifact_digest: vec![0xd1; 32],
            release_version: "0.1.0".into(),
            capabilities: caps.iter().map(|c| (*c).to_owned()).collect(),
        };
        check_hello_ack(&token(), role, &a).unwrap()
    };
    assert!(may_query_capability(&checked(
        Role::Storage,
        &[CAP_CAPABILITY_REPORT_V1]
    )));
    assert!(!may_query_capability(&checked(Role::Storage, &[])));
    assert!(!may_query_capability(&checked(
        Role::Lb,
        &[CAP_CAPABILITY_REPORT_V1]
    )));
}

#[test]
fn ct_mgt_64_capability_unknown_is_never_absent() {
    let offered = || storage_ack(&[CAP_CAPABILITY_REPORT_V1]);
    // no answer: the role closes, or the receive times out
    for last in [A::Close, A::Timeout] {
        let mut p = Peer::new(vec![offered(), last]);
        assert_eq!(
            query_capability_report(&mut p, &token()),
            Err(QueryError::Unavailable)
        );
        assert!(p.asked());
    }
    // no HelloAck at all
    let mut p = Peer::new(vec![A::Timeout]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Unavailable)
    );
    // another message: an older storage's typed refusal of a body it does not know
    let mut p = Peer::new(vec![
        offered(),
        A::Packet(
            encode_packet(ScBody::FaultResult(FaultResult::refused(
                Vec::new(),
                "ERR_UNSUPPORTED",
            )))
            .unwrap(),
        ),
    ]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Unavailable)
    );
    // an unsolicited report in place of the HelloAck: refused, nothing asked
    let mut p = Peer::new(vec![report(CapabilityReport::absent(1))]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Unavailable)
    );
    assert!(!p.asked());
    // bytes that do not decode
    let mut p = Peer::new(vec![offered(), A::Packet(vec![0xff, 0xff])]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Unavailable)
    );
    // malformed: a report at generation 0, and a generation with no report
    for bad in [
        CapabilityReport {
            report_json: b"{}".to_vec(),
            provider_generation: 0,
            reported_at_ms: 1,
            claims: Vec::new(),
        },
        CapabilityReport {
            report_json: Vec::new(),
            provider_generation: 3,
            reported_at_ms: 1,
            claims: Vec::new(),
        },
    ] {
        let mut p = Peer::new(vec![offered(), report(bad)]);
        assert!(matches!(
            query_capability_report(&mut p, &token()),
            Err(QueryError::Malformed(_))
        ));
    }
}

#[test]
fn ct_mgt_64_capability_report_bounds() {
    // exactly the bound passes, at the role and at the agent, and still fits one packet
    let max = vec![b'x'; MAX_REPORT_JSON_BYTES];
    let r = CapabilityReport::observed(max, u64::MAX, u64::MAX).unwrap();
    assert!(check_capability_report(&r).is_ok());
    assert!(encode_packet(ScBody::CapabilityReport(r)).unwrap().len() <= MAX_PACKET_BYTES);
    // one more byte is refused before it is sent, and by the agent when a role sends it anyway
    let over = vec![b'x'; MAX_REPORT_JSON_BYTES + 1];
    assert_eq!(
        CapabilityReport::observed(over.clone(), 1, 0),
        Err(CapabilityRefusal::Oversize {
            len: MAX_REPORT_JSON_BYTES + 1
        })
    );
    let sent = CapabilityReport {
        report_json: over,
        provider_generation: 1,
        reported_at_ms: 0,
        claims: Vec::new(),
    };
    let mut p = Peer::new(vec![storage_ack(&[CAP_CAPABILITY_REPORT_V1]), report(sent)]);
    assert_eq!(
        query_capability_report(&mut p, &token()),
        Err(QueryError::Malformed(CapabilityRefusal::Oversize {
            len: MAX_REPORT_JSON_BYTES + 1
        }))
    );
    // the role never builds an observed report without its generation or its JSON
    assert_eq!(
        CapabilityReport::observed(b"{}".to_vec(), 0, 0),
        Err(CapabilityRefusal::GenerationZero)
    );
    assert_eq!(
        CapabilityReport::observed(Vec::new(), 0, 0),
        Err(CapabilityRefusal::ReportWithoutGeneration)
    );
    // Debug prints the report's length, never its bytes
    let d = format!(
        "{:?}",
        CapabilityReport::observed(b"SECRETISH".to_vec(), 1, 0).unwrap()
    );
    assert!(d.contains("<9 bytes>") && !d.contains("SECRETISH"), "{d}");
}

#[test]
fn ct_mgt_64_report_json_strict_check() {
    let good = report_json();
    let bytes = |v: &serde_json::Value| serde_json::to_vec(v).unwrap();
    // ALLOW: the well-formed report of this node
    let map = check_report_json(&bytes(&good), NODE).unwrap();
    assert_eq!(map.len(), 11);
    // DENY, one rule each
    assert_eq!(
        check_report_json(b"not json", NODE),
        Err(ReportJsonRefusal::NotJson)
    );
    assert_eq!(
        check_report_json(b"[1]", NODE),
        Err(ReportJsonRefusal::NotObject)
    );
    let with = |k: &str, v: serde_json::Value| {
        let mut g = good.clone();
        g[k] = v;
        bytes(&g)
    };
    let without = |k: &str| {
        let mut g = good.clone();
        g.as_object_mut().unwrap().remove(k);
        bytes(&g)
    };
    assert_eq!(
        check_report_json(&without("boot_id"), NODE),
        Err(ReportJsonRefusal::Members)
    );
    assert_eq!(
        check_report_json(&with("extra", serde_json::json!(1)), NODE),
        Err(ReportJsonRefusal::Members)
    );
    assert_eq!(
        check_report_json(
            &with(
                "schema",
                serde_json::json!("nv-stx.ffi.capability-report/2")
            ),
            NODE
        ),
        Err(ReportJsonRefusal::Schema)
    );
    assert_eq!(
        check_report_json(
            &with("claim_class", serde_json::json!("hardware_measured")),
            NODE
        ),
        Err(ReportJsonRefusal::ClaimClass)
    );
    assert_eq!(
        check_report_json(&bytes(&good), "nd_01jc5x0000000000000000000b"),
        Err(ReportJsonRefusal::NodeMismatch)
    );
    assert_eq!(
        check_report_json(&with("devices", serde_json::json!({})), NODE),
        Err(ReportJsonRefusal::Devices)
    );
    assert_eq!(
        check_report_json(&with("devices", serde_json::json!([0])), NODE),
        Err(ReportJsonRefusal::Devices)
    );
}

/// The view the agent pushes in these tests: fn/0000:03:00.0 owned by platform-os, `use` delegated (2 v1, active).
fn ownership_view() -> nv_stx_mgmt_api::scc::OwnershipView {
    use nv_stx_mgmt_api::scc::{OwnerRefEntry, OwnershipView, RIGHTS_USE, STATE_ACTIVE};
    OwnershipView {
        registry_generation: 7,
        entries: vec![OwnerRefEntry {
            kind: 0x0020,
            resource: b"fn/0000:03:00.0".to_vec(),
            owner: 3,
            generation: 2,
            delegation_id: 2,
            delegation_version: 1,
            rights: RIGHTS_USE,
            quota: 0,
            state: STATE_ACTIVE,
        }],
    }
}

/// S4.13 slice 5 (SEAM-26 §3.6, INV-NVP-02). DENY: a storage role without `ownership-view.v1`, a kms role offering it
/// and another launch's token get no view; a malformed view is refused before the session opens. ALLOW: the offering
/// storage role gets `Hello` then exactly the view.
#[test]
fn s413_the_ownership_view_goes_only_to_the_offering_storage_launch() {
    use nv_stx_mgmt_api::scc::{
        CAP_OWNERSHIP_VIEW_V1, PushError, ViewRefusal, push_ownership_view,
    };
    let view = ownership_view();
    let pushed = |p: &Peer| {
        p.sent()
            .iter()
            .any(|b| matches!(b, ScBody::OwnershipView(_)))
    };
    let mut p = Peer::new(vec![storage_ack(&[CAP_CAPABILITY_REPORT_V1])]);
    assert_eq!(
        push_ownership_view(&mut p, &token(), &view),
        Err(PushError::NotOffered)
    );
    assert!(!pushed(&p));
    let mut p = Peer::new(vec![ack(
        Role::Kms,
        &[CAP_OWNERSHIP_VIEW_V1],
        &(1u8..=32).collect::<Vec<_>>(),
    )]);
    assert!(matches!(
        push_ownership_view(&mut p, &token(), &view),
        Err(PushError::Refused(SccRefusal::RoleMismatch))
    ));
    assert!(!pushed(&p));
    let mut p = Peer::new(vec![ack(
        Role::Storage,
        &[CAP_OWNERSHIP_VIEW_V1],
        &(2u8..=33).collect::<Vec<_>>(),
    )]);
    assert!(matches!(
        push_ownership_view(&mut p, &token(), &view),
        Err(PushError::Refused(SccRefusal::TokenMismatch))
    ));
    assert!(!pushed(&p));
    let mut bad = view.clone();
    bad.registry_generation = 0;
    let mut p = Peer::new(vec![storage_ack(&[CAP_OWNERSHIP_VIEW_V1])]);
    assert_eq!(
        push_ownership_view(&mut p, &token(), &bad),
        Err(PushError::Malformed(ViewRefusal::GenerationZero))
    );
    assert!(p.sent.is_empty(), "nothing sent, not even Hello");
    // ALLOW
    let mut p = Peer::new(vec![storage_ack(&[CAP_OWNERSHIP_VIEW_V1])]);
    assert_eq!(push_ownership_view(&mut p, &token(), &view), Ok(()));
    let sent = p.sent();
    assert!(
        matches!(sent.as_slice(), [ScBody::Hello(_), ScBody::OwnershipView(v)] if *v == view),
        "{sent:?}"
    );
}

/// S4.13 slice 5: the capability query sends the view first only to a role offering it (else the query runs as
/// before), and a claimed device comes back in the observed answer; a claim in the absent answer is malformed.
#[test]
fn s413_the_query_carries_the_view_first_and_returns_the_claims() {
    use nv_stx_mgmt_api::scc::{
        CAP_OWNERSHIP_VIEW_V1, DeviceClaim, query_capability_report_after_view,
    };
    let view = ownership_view();
    let json = serde_json::to_vec(&report_json()).unwrap();
    let claim = DeviceClaim {
        device: "mlx5_0".into(),
        function: "fn/0000:03:00.0".into(),
        owner: 3,
        registry_generation: 7,
        generation: 2,
        delegation_id: 2,
        delegation_version: 1,
    };
    let mut claimed = CapabilityReport::observed(json.clone(), 1, 10).unwrap();
    claimed.claims = vec![claim.clone()];
    let mut p = Peer::new(vec![
        storage_ack(&[CAP_CAPABILITY_REPORT_V1, CAP_OWNERSHIP_VIEW_V1]),
        report(claimed),
    ]);
    assert_eq!(
        query_capability_report_after_view(&mut p, &token(), Some(&view)),
        Ok(CapabilityAnswer::Observed {
            report_json: json.clone(),
            provider_generation: 1,
            reported_at_ms: 10,
            claims: vec![claim.clone()],
        })
    );
    let sent = p.sent();
    assert!(
        matches!(
            sent.as_slice(),
            [ScBody::Hello(_), ScBody::OwnershipView(v), ScBody::CapabilityQuery(_)] if *v == view
        ),
        "{sent:?}"
    );
    // a role without the capability: no view, the query alone
    let mut p = Peer::new(vec![
        storage_ack(&[CAP_CAPABILITY_REPORT_V1]),
        report(CapabilityReport::observed(json, 1, 10).unwrap()),
    ]);
    assert!(query_capability_report_after_view(&mut p, &token(), Some(&view)).is_ok());
    assert!(matches!(
        p.sent().as_slice(),
        [ScBody::Hello(_), ScBody::CapabilityQuery(_)]
    ));
    // DENY: the explicit absent answer never carries a claim
    let mut absent = CapabilityReport::absent(9);
    absent.claims = vec![claim];
    assert_eq!(
        check_capability_report(&absent),
        Err(CapabilityRefusal::ClaimsWithoutReport)
    );
}
