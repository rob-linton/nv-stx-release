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
        (method::LIST_OBJECTS, Req::ListObjects, MAX_LIST_OBJECTS),
        (method::LIST_BUCKETS, Req::ListBuckets, MAX_LIST_BUCKETS),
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
    // DENY: a ListObjects body under method 11, and a ListBuckets body under method 10; PRESERVE: each under its own
    let e = envelope(method::LIST_BUCKETS, Req::ListObjects(vec![1; 8]));
    assert_eq!(
        validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let e = envelope(method::LIST_OBJECTS, Req::ListBuckets(vec![1; 8]));
    assert_eq!(
        validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let e = envelope(method::LIST_BUCKETS, Req::ListBuckets(vec![1; 8]));
    assert!(matches!(
        validate_meta_envelope(&e, negotiated()),
        Ok(MetaRequest::ListBuckets(b)) if b == [1; 8]
    ));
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
fn s623_m5a_the_membership_read_is_unscoped_bounded_and_may_answer_empty() {
    let read = |key: Vec<u8>| {
        let mut e = envelope(
            method::READ_CLUSTER_MEMBERSHIP,
            Req::ReadClusterMembership(key),
        );
        e.scope = None;
        e
    };
    // PRESERVE: no scope, a key within its bound
    assert!(matches!(
        validate_meta_envelope(&read(vec![0x22; MAX_READ_CLUSTER_MEMBERSHIP]), negotiated()),
        Ok(MetaRequest::ReadClusterMembership(b)) if b.len() == MAX_READ_CLUSTER_MEMBERSHIP
    ));
    // DENY: a scope (an infrastructure read binds no namespace), an empty or oversized key, another method's body,
    // and every other header rule as on a scoped call
    type M = fn(&mut proto::Envelope);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str)] = &[
        ("a scope", |e| e.scope = envelope(1, Req::ResolveRead(vec![1])).scope, "Unexpected"),
        ("empty key", |e| e.body = Some(Req::ReadClusterMembership(vec![])), "Length"),
        ("key over", |e| e.body = Some(Req::ReadClusterMembership(vec![1; MAX_READ_CLUSTER_MEMBERSHIP + 1])), "Length"),
        ("foreign body", |e| e.body = Some(Req::ListBuckets(vec![1; 8])), "BodyMismatch"),
        ("budget 0", |e| e.budget_ms = 0, "Zero"),
        ("ext", |e| e.ext = vec![1], "Unexpected"),
    ];
    for (what, m, name) in deny {
        let mut e = read(vec![0x22; 4]);
        m(&mut e);
        assert_eq!(
            validate_meta_envelope(&e, negotiated()).map_err(ExecError::name),
            Err(*name),
            "{what}"
        );
    }
    // the answer: empty (no record) and at its bound pass, one byte over and a foreign member are refused
    let answer = |b: Resp| ResponseEnvelope {
        status: RpcStatus::Ok.to_wire(),
        error: None,
        required: None,
        body: Some(b),
    };
    let m = method::READ_CLUSTER_MEMBERSHIP;
    let mut r = answer(Resp::ClusterMembership(vec![]));
    assert_eq!(take_response_body(&mut r, m).map(|b| b.len()), Ok(0));
    let mut r = answer(Resp::ClusterMembership(vec![
        1;
        MAX_CLUSTER_MEMBERSHIP_ANSWER
    ]));
    assert_eq!(
        take_response_body(&mut r, m).map(|b| b.len()),
        Ok(MAX_CLUSTER_MEMBERSHIP_ANSWER)
    );
    let mut r = answer(Resp::ClusterMembership(vec![
        1;
        MAX_CLUSTER_MEMBERSHIP_ANSWER
            + 1
    ]));
    assert_eq!(
        take_response_body(&mut r, m).map_err(ExecError::name),
        Err("Length")
    );
    let mut r = answer(Resp::LbReadPlan(vec![1; 8]));
    assert_eq!(
        take_response_body(&mut r, m).map_err(ExecError::name),
        Err("BodyMismatch")
    );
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
        (method::LIST_OBJECTS, Resp::ListObjectsAnswer, MAX_LIST_OBJECTS_ANSWER),
        (method::LIST_BUCKETS, Resp::ListBucketsAnswer, MAX_LIST_BUCKETS_ANSWER),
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
    // An empty LIST page is zero proto bytes and is taken; an empty body of any other method is refused.
    assert_eq!(
        take_response_body(
            &mut resp(Resp::ListObjectsAnswer(vec![])),
            method::LIST_OBJECTS
        )
        .map(|b| b.len())
        .map_err(ExecError::name),
        Ok(0)
    );
    // An empty namespace's ListBuckets answer is zero proto bytes and is taken too.
    assert_eq!(
        take_response_body(
            &mut resp(Resp::ListBucketsAnswer(vec![])),
            method::LIST_BUCKETS
        )
        .map(|b| b.len())
        .map_err(ExecError::name),
        Ok(0)
    );
    // A ListObjects body on a ListBuckets response (and the reverse) is a mismatch, left in place.
    let mut r = resp(Resp::ListObjectsAnswer(vec![1; 4]));
    assert_eq!(
        take_response_body(&mut r, method::LIST_BUCKETS).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    assert_eq!(r.body, Some(Resp::ListObjectsAnswer(vec![1; 4])));
    let mut r = resp(Resp::ListBucketsAnswer(vec![1; 4]));
    assert_eq!(
        take_response_body(&mut r, method::LIST_OBJECTS).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    assert_eq!(
        take_response_body(&mut resp(Resp::LbReadPlan(vec![])), method::RESOLVE_READ)
            .map_err(ExecError::name),
        Err("Length")
    );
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

/// S4.20 slice 1, method 7 `AppendMeterCheckpoint` (OD-RPC-19 (a); feature bit 14).
/// - ALLOW: bit 14 negotiated and required, a body at the one-frame bound.
/// - DENY: bit 14 not negotiated, or negotiated but not declared required (`RequiredFeatureUnknown`); one byte over the
///   bound and an empty body (`Length`); another method's body under method 7 (`BodyMismatch`).
/// - The answer: taken at its bound and refused one over it, and an empty answer is refused (an answer always holds a
///   member).
#[test]
fn s420_append_meter_checkpoint_needs_bit_14_and_one_frame() {
    let with14 = negotiated().with(Feature::META_METER_CHECKPOINT);
    let meter = |len: usize, required: FeatureSet| {
        let mut e = envelope(
            method::APPEND_METER_CHECKPOINT,
            Req::AppendMeterCheckpoint(vec![1; len]),
        );
        e.required = Some(required.into());
        e
    };
    // ALLOW
    let e = meter(MAX_APPEND_METER_CHECKPOINT, with14);
    assert!(matches!(
        validate_meta_envelope(&e, with14),
        Ok(MetaRequest::AppendMeterCheckpoint(b)) if b.len() == MAX_APPEND_METER_CHECKPOINT
    ));
    // the one-frame bound sits inside the default frame body with room for the envelope
    let encoded = prost::Message::encoded_len(&e);
    assert!(encoded <= crate::exec::FRAME_BODY_MAX as usize, "{encoded}");
    // DENY: no bit 14 negotiated (the lb required it, storage never offered it)
    assert_eq!(
        validate_meta_envelope(&meter(64, with14), negotiated()).map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    // DENY: negotiated, but the envelope does not declare it required
    assert_eq!(
        validate_meta_envelope(&meter(64, negotiated()), with14).map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    // DENY: oversize and empty
    assert_eq!(
        validate_meta_envelope(&meter(MAX_APPEND_METER_CHECKPOINT + 1, with14), with14)
            .map_err(ExecError::name),
        Err("Length")
    );
    assert_eq!(
        validate_meta_envelope(&meter(0, with14), with14).map_err(ExecError::name),
        Err("Length")
    );
    // DENY: a ListBuckets body under method 7
    let mut e = envelope(
        method::APPEND_METER_CHECKPOINT,
        Req::ListBuckets(vec![1; 8]),
    );
    e.required = Some(with14.into());
    assert_eq!(
        validate_meta_envelope(&e, with14).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    // the answer
    let resp = |b| ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(b),
    };
    let m = method::APPEND_METER_CHECKPOINT;
    assert!(
        take_response_body(
            &mut resp(Resp::AppendMeterCheckpointAnswer(vec![1; MAX_METER_ANSWER])),
            m
        )
        .is_ok()
    );
    for len in [0, MAX_METER_ANSWER + 1] {
        assert_eq!(
            take_response_body(
                &mut resp(Resp::AppendMeterCheckpointAnswer(vec![1; len])),
                m
            )
            .map_err(ExecError::name),
            Err("Length"),
            "{len}"
        );
    }
    // a PolicyStateAnswer is never read as a meter answer (the encoder's old fall-through)
    assert_eq!(
        take_response_body(&mut resp(Resp::PolicyStateAnswer(vec![1; 4])), m)
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

/// S4.21 5b-2: META 15 `OwnMeterProducer` is gated like method 7 and carries no `EnvelopeScope`.
/// - ALLOW: bit 14 negotiated and required, no scope, an empty body (the empty message) and a body at the bound.
/// - DENY: no bit 14 negotiated, or not declared required (`RequiredFeatureUnknown`); a scope present (`Unexpected`,
///   an infrastructure read binds no namespace); a body one byte over the bound (`Length`); another method's body
///   (`BodyMismatch`); the shared header checks still run (a zero budget). Method 7 still needs its scope.
/// - The answer: taken at its bound, refused empty and one over it, and never read from another member.
#[test]
fn s421_own_meter_producer_needs_bit_14_and_no_scope() {
    let with14 = negotiated().with(Feature::META_METER_CHECKPOINT);
    let own = |len: usize, required: FeatureSet| {
        let mut e = envelope(
            method::OWN_METER_PRODUCER,
            Req::OwnMeterProducer(vec![0; len]),
        );
        e.required = Some(required.into());
        e.scope = None;
        e
    };
    // ALLOW: the empty request and one at the bound
    for len in [0, MAX_OWN_METER_PRODUCER] {
        assert!(
            matches!(
                validate_meta_envelope(&own(len, with14), with14),
                Ok(MetaRequest::OwnMeterProducer(b)) if b.len() == len
            ),
            "{len}"
        );
    }
    // DENY: no bit 14 negotiated; negotiated but not required
    assert_eq!(
        validate_meta_envelope(&own(0, with14), negotiated()).map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    assert_eq!(
        validate_meta_envelope(&own(0, negotiated()), with14).map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    // DENY: a scope is malformed here
    let mut scoped = own(0, with14);
    scoped.scope = envelope(method::OWN_METER_PRODUCER, Req::OwnMeterProducer(vec![])).scope;
    assert_eq!(
        validate_meta_envelope(&scoped, with14).map_err(ExecError::name),
        Err("Unexpected")
    );
    // DENY: over the bound
    assert_eq!(
        validate_meta_envelope(&own(MAX_OWN_METER_PRODUCER + 1, with14), with14)
            .map_err(ExecError::name),
        Err("Length")
    );
    // DENY: an AppendMeterCheckpoint body under method 15
    let mut e = own(0, with14);
    e.body = Some(Req::AppendMeterCheckpoint(vec![1; 8]));
    assert_eq!(
        validate_meta_envelope(&e, with14).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    // DENY: the shared header checks still run without a scope
    let mut e = own(0, with14);
    e.budget_ms = 0;
    assert_eq!(
        validate_meta_envelope(&e, with14).map_err(ExecError::name),
        Err("Zero")
    );
    // PRESERVE: method 7 without a scope is still refused (only methods 14 and 15 are unscoped)
    let mut e = envelope(
        method::APPEND_METER_CHECKPOINT,
        Req::AppendMeterCheckpoint(vec![1; 8]),
    );
    e.required = Some(with14.into());
    e.scope = None;
    assert_eq!(
        validate_meta_envelope(&e, with14).map_err(ExecError::name),
        Err("Missing")
    );
    // the answer
    let resp = |b| ResponseEnvelope {
        status: 0,
        error: None,
        required: None,
        body: Some(b),
    };
    let m = method::OWN_METER_PRODUCER;
    assert!(
        take_response_body(
            &mut resp(Resp::OwnMeterProducerAnswer(vec![
                1;
                MAX_OWN_METER_PRODUCER_ANSWER
            ])),
            m
        )
        .is_ok()
    );
    for len in [0, MAX_OWN_METER_PRODUCER_ANSWER + 1] {
        assert_eq!(
            take_response_body(&mut resp(Resp::OwnMeterProducerAnswer(vec![1; len])), m)
                .map_err(ExecError::name),
            Err("Length"),
            "{len}"
        );
    }
    assert_eq!(
        take_response_body(&mut resp(Resp::AppendMeterCheckpointAnswer(vec![1; 4])), m)
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

// ---- SEAM-08 0.11 §3.28 "The status of a C2 failure" (CT-RPC-51, unit half) ----
//
// The oracle is this literal table, written from the seam text and SEAM-20 §3.3's kind list, never from
// `meta_status_for`: (kind name, wire status from ResolveRead (method 1), wire status from any other method).
// 12 AUTHORITY_UNAVAILABLE, 3 STALE_GENERATION, 13 NOT_FOUND, 23 FAILED (SEAM-08 §6.1).
const ORACLE: [(&str, u32, u32); 44] = [
    ("invalid_argument", 23, 23),
    ("validation_failed", 23, 23),
    ("limit_exceeded", 23, 23),
    ("payload_invalid", 23, 23),
    ("protocol_violation", 23, 23),
    ("misdirected", 23, 23),
    ("unauthenticated", 23, 23),
    ("permission_denied", 23, 23),
    ("not_found", 13, 23),
    ("already_exists", 23, 23),
    ("revision_conflict", 23, 23),
    ("precondition_required", 23, 23),
    ("state_conflict", 23, 23),
    ("lock_conflict", 23, 23),
    ("idempotency_conflict", 23, 23),
    ("retention_protected", 23, 23),
    ("fenced", 23, 23),
    ("stale_generation", 3, 3),
    ("quota_exceeded", 23, 23),
    ("parent_limit_exceeded", 23, 23),
    ("insufficient_capacity", 23, 23),
    ("gate_rejected", 23, 23),
    ("gate_indeterminate", 23, 23),
    ("not_released", 23, 23),
    ("unsupported_feature", 23, 23),
    ("feature_not_installed", 23, 23),
    ("plugin_missing", 23, 23),
    ("runtime_abi_incompatible", 23, 23),
    ("provider_unavailable", 23, 23),
    ("dependency_unavailable", 23, 23),
    ("authority_unavailable", 12, 12),
    ("quorum_unavailable", 12, 12),
    ("key_unavailable", 23, 23),
    ("freshness_unavailable", 23, 23),
    ("device_lost", 23, 23),
    ("not_ready", 23, 23),
    ("overloaded", 23, 23),
    ("resource_exhausted", 23, 23),
    ("deadline_exceeded", 23, 23),
    ("cancelled", 23, 23),
    ("outcome_unknown", 23, 23),
    ("transport_failure", 23, 23),
    ("integrity_failure", 23, 23),
    ("internal", 23, 23),
];

/// Every other C2 method ID, assigned or not (2, 3, 6, 7 and 9 have no wire body yet; 5 is reserved forever; 10 is
/// ListObjects; 12 is the next free ID), plus the META methods 4, 8 and 11.
const NOT_RESOLVE_READ: [u32; 12] = [
    method::LOOKUP_CREDENTIAL,
    method::READ_POLICY_STATE,
    method::LIST_BUCKETS,
    2,
    3,
    5,
    6,
    7,
    9,
    10,
    12,
    u32::MAX,
];

fn kind(name: &str) -> ErrorKind {
    ErrorKind::ALL
        .iter()
        .copied()
        .find(|k| k.public_code() == name)
        .unwrap_or_else(|| panic!("{name} is not a SEAM-20 kind"))
}

#[test]
fn ct_rpc_51_meta_status_authority_kinds_fail_closed() {
    for name in ["authority_unavailable", "quorum_unavailable"] {
        for m in [method::RESOLVE_READ].iter().chain(NOT_RESOLVE_READ.iter()) {
            let s = meta_status_for(*m, kind(name));
            assert_eq!(s.to_wire(), 12, "{name} from method {m}");
            assert_eq!(s.name(), "AUTHORITY_UNAVAILABLE");
        }
    }
    // PRESERVE: a kind that is not an authority loss is not 12
    assert_eq!(
        meta_status_for(method::RESOLVE_READ, kind("key_unavailable")).to_wire(),
        23
    );
}

#[test]
fn ct_rpc_51_meta_status_stale_generation_refreshes() {
    for m in [method::RESOLVE_READ].iter().chain(NOT_RESOLVE_READ.iter()) {
        let s = meta_status_for(*m, kind("stale_generation"));
        assert_eq!(s.to_wire(), 3, "method {m}");
        assert_eq!(s.name(), "STALE_GENERATION");
    }
}

#[test]
fn ct_rpc_51_meta_status_not_found_only_from_resolve_read() {
    let s = meta_status_for(method::RESOLVE_READ, kind("not_found"));
    assert_eq!((s.to_wire(), s.name()), (13, "NOT_FOUND"));
    // DENY: absence from LookupCredential, ReadPolicyState or any other method is never NOT_FOUND
    for m in NOT_RESOLVE_READ {
        let s = meta_status_for(m, kind("not_found"));
        assert_eq!((s.to_wire(), s.name()), (23, "FAILED"), "method {m}");
    }
}

#[test]
fn ct_rpc_51_meta_status_auz_kinds_are_failed() {
    use nv_stx_errors::registry::lookup_name;
    // Resolved through the SEAM-20 registry, so a code that changes kind moves its status visibly here. The rule is
    // by kind (lane nv-stx8's reading of "AUZ_* included", pending the XO's confirmation).
    let cases: [(&str, u32, u32); 7] = [
        ("AUZ_STALE_GENERATION", 3, 3),
        ("AUZ_POLICY_CHANGED", 3, 3),
        ("AUZ_NOT_FOUND", 13, 23),
        ("AUZ_DENIED", 23, 23),
        ("AUZ_CAPABILITY_INVALID", 23, 23),
        ("AUZ_NAMESPACE_MISMATCH", 23, 23),
        ("AUZ_SERVICE_NOT_ASSIGNED", 23, 23),
    ];
    for (code, from_resolve_read, from_others) in cases {
        let k = lookup_name(code)
            .unwrap_or_else(|| panic!("{code} is registered"))
            .kind();
        assert_eq!(
            meta_status_for(method::RESOLVE_READ, k).to_wire(),
            from_resolve_read,
            "{code} from ResolveRead"
        );
        for m in NOT_RESOLVE_READ {
            let s = meta_status_for(m, k);
            assert_eq!(s.to_wire(), from_others, "{code} from method {m}");
            // never the EXEC capability statuses
            assert!(
                !matches!(
                    s,
                    RpcStatus::CapabilityInvalid | RpcStatus::NamespaceMismatch
                ),
                "{code}"
            );
        }
    }
}

#[test]
fn ct_rpc_51_meta_status_covers_every_kind() {
    // A kind SEAM-20 adds fails here until the table (and the seam text) names it.
    assert_eq!(
        ORACLE.len(),
        ErrorKind::ALL.len(),
        "the oracle lists every SEAM-20 kind"
    );
    for k in ErrorKind::ALL {
        assert!(
            ORACLE.iter().any(|(name, _, _)| *name == k.public_code()),
            "{} has no row in the oracle",
            k.public_code()
        );
    }
    for (name, from_resolve_read, from_others) in ORACLE {
        let k = kind(name);
        let s = meta_status_for(method::RESOLVE_READ, k);
        assert_eq!(s.to_wire(), from_resolve_read, "{name} from ResolveRead");
        for m in NOT_RESOLVE_READ {
            let s = meta_status_for(m, k);
            assert_eq!(s.to_wire(), from_others, "{name} from method {m}");
        }
        for m in [method::RESOLVE_READ].iter().chain(NOT_RESOLVE_READ.iter()) {
            let s = meta_status_for(*m, k);
            assert!(!s.is_ok(), "{name}: a failure is never OK");
            assert_ne!(s, RpcStatus::Internal, "{name}: never INTERNAL");
        }
    }
}
