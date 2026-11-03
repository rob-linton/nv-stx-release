//! Both halves of the META rules (SEAM-08 0.7 §3.28 "META bodies") that the golden fixtures do not reach: the bounds
//! at their edges, the Debug of a credential answer, and the zeroizing hand-over.
#![allow(
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::proto::envelope::Body as Req;
use crate::proto::response_envelope::Body as Resp;
use crate::proto::{EnvelopeScope, RequestIds, ResponseEnvelope};

type ReqBody = fn(Vec<u8>) -> Req;
type RespBody = fn(Vec<u8>) -> Resp;

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::META_POLICY_STATE)
}

fn envelope(method: u32, body: Req) -> proto::Envelope {
    proto::Envelope {
        service: service::META,
        method,
        required: Some(negotiated().into()),
        ids: Some(RequestIds {
            request_id: vec![0x44; 16],
            route_attempt: 1,
            delegation_depth: 1,
            commit_id: vec![],
        }),
        scope: Some(EnvelopeScope {
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            profile_id: vec![0x33; 16],
            profile_version: 1,
            policy_generation: 4,
            namespace_epoch: 2,
            storage_format_version: 1,
        }),
        budget_ms: 2_000,
        trace: vec![0xAA; 32],
        config_generation: 7,
        ext: vec![],
        body: Some(body),
    }
}

#[test]
fn request_bounds_at_their_edges() {
    #[rustfmt::skip]
    let cases: &[(u32, ReqBody, usize)] = &[
        (method::RESOLVE_READ, Req::ResolveRead, MAX_RESOLVE_READ),
        (method::LOOKUP_CREDENTIAL, Req::LookupCredential, MAX_LOOKUP_CREDENTIAL),
        (method::READ_POLICY_STATE, Req::ReadPolicyState, MAX_READ_POLICY_STATE),
    ];
    for (m, body, max) in cases {
        // PRESERVE at the bound; DENY one byte over it, and empty.
        let e = envelope(*m, body(vec![1; *max]));
        assert!(
            validate_meta_envelope(&e, negotiated()).is_ok(),
            "{m} at {max}"
        );
        let e = envelope(*m, body(vec![1; max + 1]));
        assert_eq!(
            validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
            Err("Length"),
            "{m} over"
        );
        let e = envelope(*m, body(vec![]));
        assert_eq!(
            validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
            Err("Length"),
            "{m} empty"
        );
    }
}

#[test]
fn the_header_checks_are_shared_with_exec() {
    // A META envelope passes the same header checks as EXEC (§3.28); each defect is refused as there.
    type M = fn(&mut proto::Envelope);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str)] = &[
        ("trace 31 bytes", |e| e.trace = vec![0xAA; 31], "Length"),
        ("config generation 0", |e| e.config_generation = 0, "Zero"),
        ("ext", |e| e.ext = vec![1], "Unexpected"),
        ("delegation depth 2", |e| e.ids.as_mut().expect("ids").delegation_depth = 2, "DelegationDepth"),
        ("no scope", |e| e.scope = None, "Missing"),
        ("route attempt 0", |e| e.ids.as_mut().expect("ids").route_attempt = 0, "Zero"),
    ];
    for (what, m, name) in deny {
        let mut e = envelope(method::LOOKUP_CREDENTIAL, Req::LookupCredential(vec![1; 8]));
        m(&mut e);
        assert_eq!(
            validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
            Err(*name),
            "{what}"
        );
    }
}

#[test]
fn a_credential_answer_is_never_printed_and_is_handed_over_wiped() {
    // SEAM-08 INV-RPC-19: the scoped signing key in a CredentialAnswer never reaches a log line
    let key_bytes = vec![0x5Au8; 64];
    let mut r = ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(Resp::CredentialAnswer(key_bytes.clone())),
    };
    let shown = format!("{r:?}");
    assert!(shown.contains("CredentialAnswer(64 bytes)"), "{shown}");
    assert!(!shown.contains("90, 90"), "the body bytes leaked: {shown}");
    // The body leaves the response, so the response keeps no copy; the caller's buffer is a Zeroizing.
    let b: Zeroizing<Vec<u8>> = take_response_body(&mut r, method::LOOKUP_CREDENTIAL).expect("ok");
    assert_eq!(b.as_slice(), key_bytes.as_slice());
    assert!(r.body.is_none());
    // Every copy is a Body, which wipes a CredentialAnswer when dropped: a clone is wiped in the same way. Drop
    // itself cannot be observed without unsafe code (forbidden here), so the method it calls is tested directly.
    let mut copy = Resp::CredentialAnswer(key_bytes.clone()).clone();
    copy.wipe_secrets();
    assert_eq!(copy, Resp::CredentialAnswer(vec![]), "wiped and emptied");
    let mut other = Resp::LbReadPlan(vec![3; 4]);
    other.wipe_secrets();
    assert_eq!(
        other,
        Resp::LbReadPlan(vec![3; 4]),
        "non-secret bodies untouched"
    );
    // A request body is shown by length too.
    let e = envelope(method::RESOLVE_READ, Req::ResolveRead(vec![7; 12]));
    assert!(format!("{e:?}").contains("ResolveRead(12 bytes)"));
}

#[test]
fn response_bounds_and_a_foreign_body_put_back() {
    #[rustfmt::skip]
    let cases: &[(u32, RespBody, usize)] = &[
        (method::RESOLVE_READ, Resp::LbReadPlan, MAX_LB_READ_PLAN),
        (method::LOOKUP_CREDENTIAL, Resp::CredentialAnswer, MAX_CREDENTIAL_ANSWER),
        (method::READ_POLICY_STATE, Resp::PolicyStateAnswer, MAX_POLICY_STATE_ANSWER),
    ];
    let resp = |b| ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(b),
    };
    for (m, body, max) in cases {
        assert!(
            take_response_body(&mut resp(body(vec![1; *max])), *m).is_ok(),
            "{m}"
        );
        assert_eq!(
            take_response_body(&mut resp(body(vec![1; max + 1])), *m).map_err(ExecError::name),
            Err("Length"),
            "{m}"
        );
    }
    // A body for another method is refused and left in place.
    let mut r = resp(Resp::LbReadPlan(vec![1; 4]));
    assert_eq!(
        take_response_body(&mut r, method::LOOKUP_CREDENTIAL).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    assert_eq!(r.body, Some(Resp::LbReadPlan(vec![1; 4])));
    // An EXEC body on a META response is a mismatch too.
    let mut r = resp(Resp::CreditGrant(crate::proto::exec::CreditGrant::default()));
    assert_eq!(
        take_response_body(&mut r, method::RESOLVE_READ).map_err(ExecError::name),
        Err("BodyMismatch")
    );
}
