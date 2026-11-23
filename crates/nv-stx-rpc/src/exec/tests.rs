//! Both halves of every exec structural rule (SEAM-08 0.5): a valid message passes (PRESERVE), and each single defect
//! is refused with its documented status (DENY).
#![allow(clippy::expect_used, clippy::panic, clippy::indexing_slicing)]

use super::*;
use crate::features::Feature;
use crate::proto::envelope::Body;
use crate::proto::exec::*;
use crate::proto::{Envelope, EnvelopeScope, InstanceRef, RequestIds};

const NS: [u8; 16] = [0x22; 16];
const TENANT: [u8; 16] = [0x11; 16];
const COMMIT: [u8; 16] = [0xC0; 16];

fn negotiated() -> FeatureSet {
    FeatureSet::default()
        .with(Feature::CORE_V1)
        .with(Feature::TRANSPORT_LOCAL_OWNED)
        .with(Feature::PERMIT_SHA256)
}

fn scope() -> EnvelopeScope {
    EnvelopeScope {
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        profile_id: vec![0x33; 16],
        profile_version: 1,
        policy_generation: 4,
        namespace_epoch: 2,
        storage_format_version: 1,
    }
}

fn ids() -> RequestIds {
    RequestIds {
        request_id: vec![0x44; 16],
        route_attempt: 1,
        delegation_depth: 1,
        commit_id: vec![],
    }
}

fn plan(read: bool) -> TransportPlan {
    TransportPlan {
        kind: TRANSPORT_LOCAL_IPC,
        protection: PROTECTION_LOCAL_PROCESS,
        suite: 0,
        window_size: 1 << 20,
        initial_window_credits: 8,
        class: 0x0401,
        digest_alg: DIGEST_SHA256,
        release_token: if read { vec![0x55; 32] } else { vec![] },
    }
}

// (0.14) A PolicyGuardSet written by hand from SEAM-02 §3.13b and §3.16, never through the nv-stx-types encoder: a
// pair is the 2-byte variant code, the payload, then the generation u64; a set is a 4-byte count, then the pairs.
fn pair(code: u16, payload: &[u8], generation: u64) -> Vec<u8> {
    let mut v = code.to_be_bytes().to_vec();
    v.extend_from_slice(payload);
    v.extend_from_slice(&generation.to_be_bytes());
    v
}

/// The pairs in the given order (an unsorted list makes a non-canonical set).
fn set_of(pairs: &[Vec<u8>]) -> Vec<u8> {
    let count = u32::try_from(pairs.len()).expect("count");
    let mut v = count.to_be_bytes().to_vec();
    for p in pairs {
        v.extend_from_slice(p);
    }
    v
}

/// The canonical set: the pairs sorted by their own bytes.
fn guard_set(mut pairs: Vec<Vec<u8>>) -> Vec<u8> {
    pairs.sort();
    set_of(&pairs)
}

/// A `Folder` pair on bucket 66*16 with a 1,024-byte prefix, the largest pair (1,052 bytes).
fn folder(i: u64, generation: u64) -> Vec<u8> {
    let mut payload = vec![0x66; 16];
    payload.extend_from_slice(&1024u16.to_be_bytes());
    payload.extend_from_slice(&[b'p'; 1022]);
    payload.extend_from_slice(format!("{i:02}").as_bytes());
    pair(0x0003, &payload, generation)
}

/// The five pairs of a plain owner-only decision (the same set as `tools/fixture-ref/nvrpc_exec.py` `OWNER_GUARDS`).
fn owner_pairs() -> Vec<Vec<u8>> {
    vec![
        pair(0x0001, &3u16.to_be_bytes(), (1 << 33) + 1),
        pair(0x0002, &[0x66; 16], 7),
        pair(0x0004, &[0x8C; 16], (1 << 40) + 2),
        pair(0x0005, &[0x9A; 16], 5),
        pair(0x0006, &[], 9),
    ]
}

fn dispatch(read: bool) -> Dispatch {
    let kind = if read {
        target_identity::Kind::Read(ReadTarget {
            bucket: vec![0x66; 16],
            key: b"photos/a b.jpg".to_vec(),
            generation: vec![0x77; 16],
            range: Some(ByteRange {
                start: 0,
                end_exclusive: 10,
            }),
            ..ReadTarget::default()
        })
    } else {
        target_identity::Kind::Put(PutTarget {
            bucket: vec![0x66; 16],
            key: b"photos/a b.jpg".to_vec(),
            declared_len: Some(5),
            generation: vec![0x5A; 16],
            ..PutTarget::default()
        })
    };
    Dispatch {
        op: vec![1; 40],
        context: vec![2; 300],
        capability: vec![3; 120],
        capability_id: vec![0x88; 16],
        evidence: Some(OriginalRequestEvidence {
            method: b"PUT".to_vec(),
            host: b"bk.s3.example".to_vec(),
            raw_path: b"/photos/a%20b.jpg".to_vec(),
            raw_query: vec![],
            signed_header_names: vec![b"host".to_vec(), b"x-amz-date".to_vec()],
            signed_header_values: vec![b"bk.s3.example".to_vec(), b"20261103T000000Z".to_vec()],
            credential_scope: b"20261103/us-east-1/s3/aws4_request".to_vec(),
        }),
        pins: Some(PinnedGenerations {
            bucket_pipeline: 1,
            provider_profile: 1,
            policy: 4,
            binding: 1,
            placement: 1,
            topology: 1,
            configuration: 7,
            namespace_epoch: 2,
            lock_policy: None,
            writer_fence: vec![],
        }),
        target: Some(TargetIdentity { kind: Some(kind) }),
        credit: Some(CreditRef {
            kind: Some(credit_ref::Kind::GrantId(9)),
        }),
        transport: Some(plan(read)),
        route: Some(RouteDecisionRecord {
            attempt: 1,
            chosen: Some(InstanceRef {
                instance_id: vec![0x99; 16],
                generation: 3,
            }),
            reason: 3,
            band_floor_us: 10,
            band_ceiling_us: 11,
            candidates_considered: 1,
            fallback: 0,
        }),
        policy_guards: guard_set(owner_pairs()),
        early_windows: 0,
    }
}

fn envelope(body: Body, method: u32) -> Envelope {
    Envelope {
        service: service::EXEC,
        method,
        required: Some(negotiated().into()),
        ids: Some(ids()),
        scope: Some(scope()),
        budget_ms: 2000,
        trace: vec![0xAA; 32],
        config_generation: 7,
        ext: vec![],
        body: Some(body),
    }
}

fn put() -> Envelope {
    envelope(Body::Dispatch(dispatch(false)), method::DISPATCH)
}

fn read() -> Envelope {
    envelope(Body::Dispatch(dispatch(true)), method::DISPATCH)
}

fn dmut(e: &mut Envelope) -> &mut Dispatch {
    match e.body.as_mut() {
        Some(Body::Dispatch(d)) => d,
        _ => panic!("the test envelope carries a Dispatch body"),
    }
}

fn refuse(e: &Envelope, name: &str, status: RpcStatus) {
    let r = validate_envelope(e, negotiated()).expect_err("refused");
    assert_eq!((r.name(), r.status()), (name, status), "{r:?}");
}

fn read_target(e: &mut Envelope) -> &mut ReadTarget {
    match dmut(e).target.as_mut().and_then(|t| t.kind.as_mut()) {
        Some(target_identity::Kind::Read(r)) => r,
        _ => panic!("a read target"),
    }
}

/// B3: an unresolved read (empty generation) passes with a RangeSpec or none and an If-Match; the oneof, a RangeSpec or
/// If-Match on a resolved read, an ill-formed RangeSpec and an over-long If-Match are refused.
#[test]
fn b3_unresolved_read_targets() {
    let spec = |first, last, suffix_len| RangeSpec {
        first,
        last,
        suffix_len,
    };
    // PRESERVE: unresolved, whole object; with each RangeSpec form; with an If-Match
    for s in [
        None,
        Some(spec(Some(0), Some(9), None)),
        Some(spec(Some(5), None, None)),
        Some(spec(None, None, Some(3))),
    ] {
        let mut e = read();
        let r = read_target(&mut e);
        r.generation.clear();
        r.range = None;
        r.range_spec = s;
        r.if_match = b"\"e\"".to_vec();
        assert!(validate_envelope(&e, negotiated()).is_ok(), "{s:?}");
    }
    // DENY: ill-formed RangeSpecs are malformed, never 416
    for s in [
        spec(None, None, None),
        spec(Some(9), Some(3), None),
        spec(None, None, Some(0)),
        spec(Some(1), None, Some(2)),
        spec(None, Some(4), None),
    ] {
        let mut e = read();
        let r = read_target(&mut e);
        r.generation.clear();
        r.range = None;
        r.range_spec = Some(s);
        refuse(&e, "Inconsistent", RpcStatus::ProtocolViolation);
    }
    // DENY: both members of the oneof
    let mut e = read();
    let r = read_target(&mut e);
    r.generation.clear();
    r.range_spec = Some(spec(Some(0), None, None));
    refuse(&e, "Inconsistent", RpcStatus::ProtocolViolation);
    // DENY: a RangeSpec or an If-Match on a resolved read
    let mut e = read();
    let r = read_target(&mut e);
    r.range = None;
    r.range_spec = Some(spec(Some(0), None, None));
    refuse(&e, "Inconsistent", RpcStatus::ProtocolViolation);
    let mut e = read();
    read_target(&mut e).if_match = b"\"e\"".to_vec();
    refuse(&e, "Inconsistent", RpcStatus::ProtocolViolation);
    // DENY: an If-Match over 64 bytes
    let mut e = read();
    let r = read_target(&mut e);
    r.generation.clear();
    r.if_match = vec![b'e'; MAX_ETAG + 1];
    refuse(&e, "Length", RpcStatus::ProtocolViolation);
    // DENY: a 16-byte all-zero generation is still refused (B3's unresolved form is the empty field, never zeros)
    let mut e = read();
    read_target(&mut e).generation = vec![0; 16];
    assert!(validate_envelope(&e, negotiated()).is_err());
}

#[test]
fn valid_requests_pass() {
    assert_eq!(
        validate_envelope(&put(), negotiated()).map(|r| match r {
            ExecRequest::Dispatch(_, k) => k,
            _ => panic!(),
        }),
        Ok(TargetKind::Put)
    );
    assert!(matches!(
        validate_envelope(&read(), negotiated()),
        Ok(ExecRequest::Dispatch(_, TargetKind::Read))
    ));
    let rc = envelope(
        Body::ReserveCredits(ReserveCredits {
            op_class: 2,
            est_bytes: 5,
            est_cpu_us: 0,
            namespace: NS.to_vec(),
        }),
        method::RESERVE_CREDITS,
    );
    assert!(matches!(
        validate_envelope(&rc, negotiated()),
        Ok(ExecRequest::ReserveCredits(_))
    ));
    let rel = envelope(
        Body::ReleaseCredits(ReleaseCredits { grant_id: 9 }),
        method::RELEASE_CREDITS,
    );
    assert!(validate_envelope(&rel, negotiated()).is_ok());
    let mut rec = envelope(
        Body::Reconcile(Reconcile {
            commit_id: COMMIT.to_vec(),
            fence_if_unpublished: true,
            ..Reconcile::default()
        }),
        method::RECONCILE,
    );
    if let Some(i) = rec.ids.as_mut() {
        i.commit_id = COMMIT.to_vec();
    }
    assert!(validate_envelope(&rec, negotiated()).is_ok());
    // A whole-object read, an unknown informational reason, a lock policy, an empty required set: all still pass.
    let mut e = read();
    if let Some(target_identity::Kind::Read(r)) =
        dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut())
    {
        r.range = None;
    }
    dmut(&mut e).route.as_mut().expect("route").reason = 4000;
    dmut(&mut e).pins.as_mut().expect("pins").lock_policy = Some(5);
    e.required = None;
    assert!(validate_envelope(&e, negotiated()).is_ok());
    // The largest capability SEAM-14 §3.15 step 1 admits (4 KiB) is carried; one byte more is refused below.
    let mut e = put();
    dmut(&mut e).capability = vec![3; MAX_CAPABILITY];
    assert_eq!(MAX_CAPABILITY, 4096);
    assert!(validate_envelope(&e, negotiated()).is_ok());
}

#[test]
fn service_method_and_features() {
    let mut e = put();
    e.service = 5; // BROKER, reserved and unused (OD-RPC-18)
    refuse(&e, "MethodUnsupported", RpcStatus::MethodUnsupported);
    let mut e = put();
    e.service = 2; // META: not served by this slice
    refuse(&e, "MethodUnsupported", RpcStatus::MethodUnsupported);
    let mut e = put();
    // 5 is BindRelayPool since operator q44 R-E; 6 is the first unknown EXEC method
    e.method = 6;
    refuse(&e, "MethodUnsupported", RpcStatus::MethodUnsupported);
    let mut e = put();
    e.method = method::RECONCILE; // the body is a Dispatch
    refuse(&e, "BodyMismatch", RpcStatus::ProtocolViolation);
    let mut e = put();
    e.required = Some(negotiated().with(Feature::DIRECT_CUOBJECT).into());
    refuse(
        &e,
        "RequiredFeatureUnknown",
        RpcStatus::RequiredFeatureUnknown,
    );
    let mut e = put();
    e.body = None;
    refuse(&e, "Missing", RpcStatus::ProtocolViolation);
}

#[test]
fn envelope_fields() {
    type M = fn(&mut Envelope);
    #[rustfmt::skip]
    let cases: &[(&str, M, &str)] = &[
        ("no ids", |e| e.ids = None, "Missing"),
        ("zero request id", |e| e.ids.as_mut().expect("ids").request_id = vec![0; 16], "BadId"),
        ("short request id", |e| e.ids.as_mut().expect("ids").request_id = vec![1; 15], "BadId"),
        ("route attempt 0", |e| e.ids.as_mut().expect("ids").route_attempt = 0, "Zero"),
        ("depth 2", |e| e.ids.as_mut().expect("ids").delegation_depth = 2, "DelegationDepth"),
        ("depth 0", |e| e.ids.as_mut().expect("ids").delegation_depth = 0, "DelegationDepth"),
        ("commit id on dispatch", |e| e.ids.as_mut().expect("ids").commit_id = COMMIT.to_vec(), "Unexpected"),
        ("no scope", |e| e.scope = None, "Missing"),
        ("zero tenant", |e| e.scope.as_mut().expect("s").tenant = vec![0; 16], "BadId"),
        ("profile version 0", |e| e.scope.as_mut().expect("s").profile_version = 0, "Zero"),
        ("policy 0", |e| e.scope.as_mut().expect("s").policy_generation = 0, "Zero"),
        ("epoch 0", |e| e.scope.as_mut().expect("s").namespace_epoch = 0, "Zero"),
        ("format 0", |e| e.scope.as_mut().expect("s").storage_format_version = 0, "BadCode"),
        ("format > u16", |e| e.scope.as_mut().expect("s").storage_format_version = 65_536, "BadCode"),
        ("budget 0", |e| e.budget_ms = 0, "Zero"),
        ("trace 31", |e| e.trace = vec![1; 31], "Length"),
        ("config 0", |e| e.config_generation = 0, "Zero"),
        ("ext set", |e| e.ext = vec![1], "Unexpected"),
    ];
    for (what, m, name) in cases {
        let mut e = put();
        m(&mut e);
        let r = validate_envelope(&e, negotiated()).expect_err(what);
        assert_eq!(r.name(), *name, "{what}: {r:?}");
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
}

#[test]
fn dispatch_fields() {
    type M = fn(&mut Dispatch);
    #[rustfmt::skip]
    let cases: &[(&str, M, &str)] = &[
        ("empty op", |d| d.op.clear(), "Length"),
        ("op over bound", |d| d.op = vec![1; MAX_OP + 1], "Length"),
        ("context over bound", |d| d.context = vec![1; MAX_CONTEXT + 1], "Length"),
        ("empty capability", |d| d.capability.clear(), "Length"),
        ("capability over bound", |d| d.capability = vec![1; MAX_CAPABILITY + 1], "Length"),
        ("zero capability id", |d| d.capability_id = vec![0; 16], "BadId"),
        ("no evidence", |d| d.evidence = None, "Missing"),
        ("value count", |d| {
            d.evidence.as_mut().expect("e").signed_header_values.pop();
        }, "Inconsistent"),
        ("authorization signed", |d| {
            let e = d.evidence.as_mut().expect("e");
            e.signed_header_names.push(b"Authorization".to_vec());
            e.signed_header_values.push(b"AWS4-HMAC-SHA256 x".to_vec());
        }, "Unexpected"),
        ("too many headers", |d| {
            let e = d.evidence.as_mut().expect("e");
            e.signed_header_names = vec![b"h".to_vec(); MAX_SIGNED_HEADERS + 1];
            e.signed_header_values = vec![vec![]; MAX_SIGNED_HEADERS + 1];
        }, "Length"),
        ("empty host", |d| d.evidence.as_mut().expect("e").host.clear(), "Length"),
        ("query over bound", |d| d.evidence.as_mut().expect("e").raw_query = vec![b'a'; MAX_RAW_QUERY + 1], "Length"),
        ("no pins", |d| d.pins = None, "Missing"),
        ("pin 0", |d| d.pins.as_mut().expect("p").placement = 0, "Zero"),
        ("lock policy 0", |d| d.pins.as_mut().expect("p").lock_policy = Some(0), "Zero"),
        ("epoch differs", |d| d.pins.as_mut().expect("p").namespace_epoch = 3, "Inconsistent"),
        ("fence over bound", |d| d.pins.as_mut().expect("p").writer_fence = vec![1; MAX_WRITER_FENCE + 1], "Length"),
        ("no target", |d| d.target = None, "Missing"),
        ("unknown target", |d| d.target = Some(TargetIdentity { kind: None }), "UnknownVariant"),
        ("no credit", |d| d.credit = None, "Missing"),
        ("unknown credit", |d| d.credit = Some(CreditRef { kind: None }), "UnknownVariant"),
        ("grant 0", |d| d.credit = Some(CreditRef { kind: Some(credit_ref::Kind::GrantId(0)) }), "Zero"),
        ("no route", |d| d.route = None, "Missing"),
        ("route attempt differs", |d| d.route.as_mut().expect("r").attempt = 2, "Inconsistent"),
        ("no chosen", |d| d.route.as_mut().expect("r").chosen = None, "Missing"),
        ("chosen generation 0", |d| d.route.as_mut().expect("r").chosen.as_mut().expect("c").generation = 0, "Zero"),
        ("reason 0", |d| d.route.as_mut().expect("r").reason = 0, "BadCode"),
        ("band inverted", |d| d.route.as_mut().expect("r").band_ceiling_us = 9, "Inconsistent"),
        ("9 candidates", |d| d.route.as_mut().expect("r").candidates_considered = 9, "BadCode"),
        ("0 candidates", |d| d.route.as_mut().expect("r").candidates_considered = 0, "BadCode"),
        ("no plan", |d| d.transport = None, "Missing"),
    ];
    for (what, m, name) in cases {
        let mut e = put();
        m(dmut(&mut e));
        let r = validate_envelope(&e, negotiated()).expect_err(what);
        assert_eq!(r.name(), *name, "{what}: {r:?}");
    }
}

#[test]
fn targets() {
    fn read_mut(e: &mut Envelope) -> &mut ReadTarget {
        match dmut(e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Read(r)) => r,
            _ => panic!("the test dispatch carries a Read target"),
        }
    }
    let mut e = read();
    read_mut(&mut e).range = Some(ByteRange {
        start: 11,
        end_exclusive: 10,
    });
    refuse(&e, "Inconsistent", RpcStatus::ProtocolViolation);
    let mut e = read();
    read_mut(&mut e).range = Some(ByteRange {
        start: 10,
        end_exclusive: 10,
    }); // empty range: valid (SEAM-02)
    assert!(validate_envelope(&e, negotiated()).is_ok());
    let mut e = read();
    read_mut(&mut e).generation = vec![0; 16];
    refuse(&e, "BadId", RpcStatus::ProtocolViolation);
    let mut e = read();
    read_mut(&mut e).key = vec![b'k'; MAX_KEY];
    assert!(validate_envelope(&e, negotiated()).is_ok(), "1024-byte key");
    let mut e = read();
    read_mut(&mut e).key = vec![b'k'; MAX_KEY + 1];
    refuse(&e, "Length", RpcStatus::ProtocolViolation);
    let mut e = read();
    read_mut(&mut e).key = vec![0xFF, 0xFE];
    refuse(&e, "Length", RpcStatus::ProtocolViolation);
    let mut e = put();
    if let Some(target_identity::Kind::Put(p)) =
        dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut())
    {
        p.key.clear();
    }
    refuse(&e, "Length", RpcStatus::ProtocolViolation);
}

/// CT-RPC-53 (a), SEAM-08 0.10 INV-RPC-37: a PUT carries the lb-minted, token-bound generation. DENY: absent (proto3
/// reads it as empty, the decodable 0.9 form), 15 or 17 bytes, all zeros, each `BadId` on `target.generation` →
/// `PROTOCOL_VIOLATION`. PRESERVE: any 16-byte non-zero generation passes, including one with a single non-zero byte.
#[test]
fn put_target_generation() {
    fn put_with(generation: Vec<u8>) -> Envelope {
        let mut e = put();
        match dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Put(p)) => p.generation = generation,
            _ => panic!("the test dispatch carries a Put target"),
        }
        e
    }
    let mut last = vec![0u8; 16];
    last[15] = 1;
    for (what, g) in [
        ("16 bytes", vec![0x5A; 16]),
        ("one non-zero byte", last),
        ("all ones", vec![0xFF; 16]),
    ] {
        assert!(
            matches!(
                validate_envelope(&put_with(g), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "{what}"
        );
    }
    for (what, g) in [
        ("absent (empty)", vec![]),
        ("15 bytes", vec![0x5A; 15]),
        ("17 bytes", vec![0x5A; 17]),
        ("all zeros", vec![0; 16]),
    ] {
        let r = validate_envelope(&put_with(g), negotiated()).expect_err(what);
        assert_eq!(
            r,
            ExecError::BadId {
                field: "target.generation"
            },
            "{what}"
        );
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
}

/// `PutTarget` fields 5 and 6, the client's Content-Type and x-amz-meta-* (XO GO, 7 November 2026). PRESERVE: none
/// carried, a 1,024-byte content type, and ascending names totalling exactly 2,048 bytes all pass; with neither field
/// set the encoding is byte-identical to a target built without them (zero wire bytes on the bench path). DENY: a
/// 1,025-byte content type and 2,049 bytes of metadata are `Length`, an empty name `Length`, and unsorted or repeated
/// names `Malformed`, each `PROTOCOL_VIOLATION`.
#[test]
fn put_target_tags_both_halves() {
    // S4.6, PutTarget 7. ALLOW: no tags, two ascending tags, ten tags, a 128-character key and a 256-character value
    // of four-byte characters. DENY: eleven tags (Length), a 129-character key or 257-character value (Length), an
    // empty key (Length), a repeated or descending key (Malformed), a non-UTF-8 value (Malformed); each is
    // PROTOCOL_VIOLATION before any authority read.
    fn put_tags(tags: &[(Vec<u8>, Vec<u8>)]) -> Envelope {
        let mut e = put();
        match dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Put(p)) => {
                p.tags = tags
                    .iter()
                    .map(|(k, v)| Tag {
                        key: k.clone(),
                        value: v.clone(),
                    })
                    .collect();
            }
            _ => panic!("the test dispatch carries a Put target"),
        }
        e
    }
    let t = |k: &str, v: &str| (k.as_bytes().to_vec(), v.as_bytes().to_vec());
    let ten: Vec<_> = (0..10).map(|i| t(&format!("k{i}"), "v")).collect();
    let eleven: Vec<_> = (0..11).map(|i| t(&format!("k{i:02}"), "")).collect();
    let wide = |c: char, n: usize| c.to_string().repeat(n);
    for (what, tags) in [
        ("none", vec![]),
        ("two ascending", vec![t("env", "prod"), t("team", "")]),
        ("ten", ten),
        (
            "at the character bounds",
            vec![t(&wide('\u{10000}', 128), &wide('\u{10FFFF}', 256))],
        ),
    ] {
        assert!(
            matches!(
                validate_envelope(&put_tags(&tags), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "{what}"
        );
    }
    let len = ExecError::Length {
        field: "target.tags",
    };
    let bad = ExecError::Malformed {
        field: "target.tags",
    };
    for (what, tags, want) in [
        ("eleven", eleven, len),
        ("129-character key", vec![t(&wide('k', 129), "")], len),
        ("257-character value", vec![t("k", &wide('v', 257))], len),
        ("empty key", vec![t("", "v")], len),
        ("repeated key", vec![t("a", "1"), t("a", "2")], bad),
        ("descending keys", vec![t("b", ""), t("a", "")], bad),
        ("non-UTF-8 value", vec![(b"k".to_vec(), vec![0xFF])], bad),
    ] {
        let r = validate_envelope(&put_tags(&tags), negotiated()).expect_err(what);
        assert_eq!(r, want, "{what}");
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
}

#[test]
fn put_target_metadata_bounds() {
    use prost::Message as _;
    fn put_with(content_type: Vec<u8>, md: &[(&[u8], &[u8])]) -> Envelope {
        let mut e = put();
        match dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Put(p)) => {
                p.content_type = content_type;
                p.user_metadata = md
                    .iter()
                    .map(|(n, v)| UserMetadataEntry {
                        name: n.to_vec(),
                        value: v.to_vec(),
                    })
                    .collect();
            }
            _ => panic!("the test dispatch carries a Put target"),
        }
        e
    }
    let big = vec![b'v'; 2_048 - 2];
    for (what, e) in [
        ("none", put_with(vec![], &[])),
        ("1,024-byte content type", put_with(vec![b'a'; 1_024], &[])),
        (
            "two ascending names",
            put_with(b"text/csv".to_vec(), &[(b"a", b"1"), (b"b", b"")]),
        ),
        ("2,048 bytes in all", put_with(vec![], &[(b"aa", &big)])),
    ] {
        assert!(
            matches!(
                validate_envelope(&e, negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "{what}"
        );
    }
    let over = vec![b'v'; 2_048 - 1];
    for (what, e, want) in [
        (
            "1,025-byte content type",
            put_with(vec![b'a'; 1_025], &[]),
            ExecError::Length {
                field: "target.content_type",
            },
        ),
        (
            "2,049 bytes in all",
            put_with(vec![], &[(b"aa", &over)]),
            ExecError::Length {
                field: "target.user_metadata",
            },
        ),
        (
            "empty name",
            put_with(vec![], &[(b"", b"x")]),
            ExecError::Length {
                field: "target.user_metadata",
            },
        ),
        (
            "descending names",
            put_with(vec![], &[(b"b", b"1"), (b"a", b"2")]),
            ExecError::Malformed {
                field: "target.user_metadata",
            },
        ),
        (
            "a repeated name",
            put_with(vec![], &[(b"a", b"1"), (b"a", b"2")]),
            ExecError::Malformed {
                field: "target.user_metadata",
            },
        ),
    ] {
        let r = validate_envelope(&e, negotiated()).expect_err(what);
        assert_eq!(r, want, "{what}");
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
    // the bench path: a PUT that carries neither field encodes exactly as one built before fields 5 and 6 existed
    let without = PutTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        declared_len: Some(65_536),
        generation: vec![0x5A; 16],
        ..PutTarget::default()
    };
    let mut expected = Vec::new();
    for (tag, bytes) in [(0x0A, &without.bucket), (0x12, &without.key)] {
        expected.push(tag);
        expected.push(u8::try_from(bytes.len()).unwrap());
        expected.extend_from_slice(bytes);
    }
    expected.extend_from_slice(&[0x18, 0x80, 0x80, 0x04]); // field 3, varint 65,536
    expected.push(0x22);
    expected.push(16);
    expected.extend_from_slice(&without.generation);
    assert_eq!(without.encode_to_vec(), expected);
}

/// S4.6 slice 3: `PutTarget.lock_token` (field 8). PRESERVE: absent (empty) and exactly 210 bytes validate as a PUT,
/// and an absent token adds no wire byte. DENY: 1, 209 and 211 bytes are `Length` (PROTOCOL_VIOLATION). `Debug`
/// shows the token's length, never its bytes.
#[test]
fn put_target_lock_token_both_halves() {
    use prost::Message as _;
    fn put_with(token: Vec<u8>) -> Envelope {
        let mut e = put();
        match dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Put(p)) => p.lock_token = token,
            _ => panic!("the test dispatch carries a Put target"),
        }
        e
    }
    for len in [0, LOCK_TOKEN_LEN] {
        assert!(
            matches!(
                validate_envelope(&put_with(vec![0x3C; len]), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "{len} bytes"
        );
    }
    for len in [1, LOCK_TOKEN_LEN - 1, LOCK_TOKEN_LEN + 1] {
        let r = validate_envelope(&put_with(vec![0x3C; len]), negotiated()).expect_err("length");
        assert_eq!(
            r,
            ExecError::Length {
                field: "target.lock_token"
            },
            "{len} bytes"
        );
        assert_eq!(r.status(), RpcStatus::ProtocolViolation);
    }
    let bare = PutTarget {
        bucket: vec![0x66; 16],
        ..PutTarget::default()
    };
    let with = PutTarget {
        lock_token: vec![0x3C; LOCK_TOKEN_LEN],
        ..bare.clone()
    };
    assert_eq!(
        with.encode_to_vec().len(),
        bare.encode_to_vec().len() + 1 + 2 + LOCK_TOKEN_LEN
    );
    let d = format!("{with:?}");
    assert!(
        d.contains("lock_token_len: 210") && !d.contains("60, 60"),
        "{d}"
    );
}

/// S5.12 step 2b (SEAM-08 co-owner ruling, 20 November 2026): `PartTarget.lock_token` (8), `CompleteTarget.lock_token`
/// (10) and `UploadTarget.lock_token` (7, Create only), `PutTarget.lock_token`'s rule. ALLOW: absent and exactly 210
/// bytes dispatch as the step, and an absent token adds no wire byte. DENY: 1, 209 and 211 bytes are `Length`
/// (`target.lock_token`, PROTOCOL_VIOLATION), the PUT's refusal; a token on an Abort is `Inconsistent`. `Debug` shows the
/// length only. OLD PEER: a decoder that predates the field (the targets as they were) skips it as an unknown field, so
/// an older storage sees the step token-less (which its admission and a held lock refuse; storage's tests).
#[test]
fn multipart_target_lock_token_both_halves() {
    use prost::Message as _;
    let part = |token: Vec<u8>| PartTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        part_number: 1,
        declared_len: Some(5),
        generation: vec![0x5A; 16],
        checksum_alg: 0,
        lock_token: token,
    };
    let complete = |token: Vec<u8>| CompleteTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        generation: vec![0x5B; 16],
        parts: vec![CompletedPart {
            part_number: 1,
            etag: b"\"a\"".to_vec(),
            ..Default::default()
        }],
        lock_token: token,
        ..Default::default()
    };
    let upload = |op: u32, token: Vec<u8>| UploadTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        op,
        generation: vec![0x5C; 16],
        checksum_alg: 0,
        lock_token: token,
    };
    let kinds = |token: Vec<u8>| {
        [
            (
                target_identity::Kind::Part(part(token.clone())),
                TargetKind::Part,
            ),
            (
                target_identity::Kind::Complete(complete(token.clone())),
                TargetKind::Complete,
            ),
            (
                target_identity::Kind::Upload(upload(UPLOAD_OP_CREATE, token)),
                TargetKind::Upload,
            ),
        ]
    };
    for len in [0, LOCK_TOKEN_LEN] {
        for (k, want) in kinds(vec![0x3C; len]) {
            assert_eq!(dispatched(&with_target(k)), Ok(want), "{len} bytes");
        }
    }
    for len in [1, LOCK_TOKEN_LEN - 1, LOCK_TOKEN_LEN + 1] {
        for (k, want) in kinds(vec![0x3C; len]) {
            let r = validate_envelope(&with_target(k), negotiated()).expect_err("length");
            assert_eq!(
                r,
                ExecError::Length {
                    field: "target.lock_token"
                },
                "{want:?}, {len} bytes"
            );
            assert_eq!(r.status(), RpcStatus::ProtocolViolation);
        }
    }
    // an Abort names no token (CP-021 refuses one); PRESERVE: the Abort without one
    assert_eq!(
        dispatched(&with_target(target_identity::Kind::Upload(upload(
            UPLOAD_OP_ABORT,
            vec![0x3C; LOCK_TOKEN_LEN]
        )))),
        Err("Inconsistent")
    );
    assert_eq!(
        dispatched(&with_target(target_identity::Kind::Upload(upload(
            UPLOAD_OP_ABORT,
            Vec::new()
        )))),
        Ok(TargetKind::Upload)
    );
    // the wire: an absent token adds nothing; a present one is its tag (8, 10 and 7), a 2-byte length and the bytes
    let token = vec![0x3C; LOCK_TOKEN_LEN];
    let grows = |bare: usize, with: usize, tag: u8, what: &str| {
        assert_eq!(with, bare + 1 + 2 + LOCK_TOKEN_LEN, "{what}: tag {tag}");
    };
    grows(
        part(Vec::new()).encode_to_vec().len(),
        part(token.clone()).encode_to_vec().len(),
        8,
        "part",
    );
    grows(
        complete(Vec::new()).encode_to_vec().len(),
        complete(token.clone()).encode_to_vec().len(),
        10,
        "complete",
    );
    grows(
        upload(UPLOAD_OP_CREATE, Vec::new()).encode_to_vec().len(),
        upload(UPLOAD_OP_CREATE, token.clone())
            .encode_to_vec()
            .len(),
        7,
        "upload",
    );
    // the field's key byte, by hand: (field << 3) | 2 (length-delimited)
    let key_at =
        |bytes: &[u8], key: u8| bytes.windows(3).any(|w| w == [key, 0xD2, 0x01].as_slice());
    assert!(key_at(&part(token.clone()).encode_to_vec(), (8 << 3) | 2));
    assert!(key_at(
        &complete(token.clone()).encode_to_vec(),
        (10 << 3) | 2
    ));
    assert!(key_at(
        &upload(UPLOAD_OP_CREATE, token.clone()).encode_to_vec(),
        (7 << 3) | 2
    ));
    for d in [
        format!("{:?}", part(token.clone())),
        format!("{:?}", complete(token.clone())),
        format!("{:?}", upload(UPLOAD_OP_CREATE, token.clone())),
    ] {
        assert!(
            d.contains("lock_token_len: 210") && !d.contains("60, 60"),
            "{d}"
        );
    }
    // OLD PEER: the three targets as a storage before this field decodes them (fields 1..=7, 1..=9, 1..=6)
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct OldPart {
        #[prost(bytes = "vec", tag = "1")]
        bucket: Vec<u8>,
        #[prost(bytes = "vec", tag = "3")]
        upload_id: Vec<u8>,
        #[prost(uint32, tag = "4")]
        part_number: u32,
        #[prost(bytes = "vec", tag = "6")]
        generation: Vec<u8>,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct OldComplete {
        #[prost(bytes = "vec", tag = "3")]
        upload_id: Vec<u8>,
        #[prost(bool, tag = "9")]
        if_none_match_any: bool,
    }
    #[derive(Clone, PartialEq, ::prost::Message)]
    struct OldUpload {
        #[prost(uint32, tag = "4")]
        op: u32,
        #[prost(uint32, tag = "6")]
        checksum_alg: u32,
    }
    let old = OldPart::decode(part(token.clone()).encode_to_vec().as_slice()).unwrap();
    assert_eq!(
        (old.upload_id, old.part_number),
        (vec![0xAB; 16], 1),
        "an old peer decodes the part and skips field 8"
    );
    assert!(OldComplete::decode(complete(token.clone()).encode_to_vec().as_slice()).is_ok());
    assert_eq!(
        OldUpload::decode(upload(UPLOAD_OP_CREATE, token).encode_to_vec().as_slice())
            .unwrap()
            .op,
        UPLOAD_OP_CREATE
    );
    // and the new decoder of an old peer's bytes reads no token
    let from_old = PartTarget::decode(
        OldPart {
            bucket: vec![0x66; 16],
            upload_id: vec![0xAB; 16],
            part_number: 1,
            generation: vec![0x5A; 16],
        }
        .encode_to_vec()
        .as_slice(),
    )
    .unwrap();
    assert!(from_old.lock_token.is_empty());
}

/// S4.7 folder ACL slice B: `PutTarget` oneof `expected_head` (fields 9 `expected_generation`, 10 `expected_none`).
/// ALLOW: no pin, a 16-byte non-zero generation and `expected_none = true` validate as a PUT; no pin adds no wire byte
/// (a bucket with no folder sends exactly the bytes it sent before the fields), and each member is its own tag. DENY:
/// a generation of 0, 15 or 17 bytes or all zeros is `BadId` (PROTOCOL_VIOLATION), as field 4 is, and
/// `expected_none = false` is refused (it names nothing). `Debug` names the pin's kind, never the generation.
#[test]
fn s47_folder_put_pin_fields_both_halves() {
    use crate::proto::exec::put_target::ExpectedHead;
    use prost::Message as _;
    fn put_with(pin: Option<ExpectedHead>) -> Envelope {
        let mut e = put();
        match dmut(&mut e).target.as_mut().and_then(|t| t.kind.as_mut()) {
            Some(target_identity::Kind::Put(p)) => p.expected_head = pin,
            _ => panic!("the test dispatch carries a Put target"),
        }
        e
    }
    for (what, pin) in [
        ("no pin", None),
        (
            "a generation",
            Some(ExpectedHead::ExpectedGeneration(vec![0x7E; 16])),
        ),
        ("no version", Some(ExpectedHead::ExpectedNone(true))),
    ] {
        assert!(
            matches!(
                validate_envelope(&put_with(pin), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "ALLOW {what}"
        );
    }
    for (what, bad) in [
        ("empty", Vec::new()),
        ("15 bytes", vec![0x7E; 15]),
        ("17 bytes", vec![0x7E; 17]),
        ("all zeros", vec![0; 16]),
    ] {
        let r = validate_envelope(
            &put_with(Some(ExpectedHead::ExpectedGeneration(bad))),
            negotiated(),
        )
        .expect_err(what);
        assert_eq!(
            r,
            ExecError::BadId {
                field: "target.expected_generation"
            },
            "DENY {what}"
        );
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
    let r = validate_envelope(
        &put_with(Some(ExpectedHead::ExpectedNone(false))),
        negotiated(),
    )
    .expect_err("expected_none = false");
    assert_eq!(
        r,
        ExecError::Inconsistent {
            rule: "target.expected_none is true when present"
        }
    );
    // the wire: no pin is zero bytes; a generation is tag 9 (0x4A), "none" tag 10 (0x50) with value 1
    let bare = PutTarget {
        bucket: vec![0x66; 16],
        generation: vec![0x5A; 16],
        ..PutTarget::default()
    };
    let generation = PutTarget {
        expected_head: Some(ExpectedHead::ExpectedGeneration(vec![0x7E; 16])),
        ..bare.clone()
    };
    let none = PutTarget {
        expected_head: Some(ExpectedHead::ExpectedNone(true)),
        ..bare.clone()
    };
    let mut want = bare.encode_to_vec();
    want.extend_from_slice(&[0x4A, 16]);
    want.extend_from_slice(&[0x7E; 16]);
    assert_eq!(generation.encode_to_vec(), want);
    let mut want = bare.encode_to_vec();
    want.extend_from_slice(&[0x50, 0x01]);
    assert_eq!(none.encode_to_vec(), want);
    assert_eq!(
        PutTarget::decode(generation.encode_to_vec().as_slice()).unwrap(),
        generation
    );
    let d = format!("{generation:?}");
    assert!(
        d.contains("expected_head: \"generation\"") && !d.contains("126, 126"),
        "{d}"
    );
    assert!(format!("{bare:?}").contains("expected_head: \"none\""));
}

/// S4.7 folder ACL slice B (SEAM-08 `CompleteTarget` oneof `expected_head`, fields 7 and 8, PutTarget's decode rules).
/// ALLOW: no pin, a 16-byte generation, `expected_none = true` dispatch as `TargetKind::Complete`. DENY: a generation
/// that is empty, 15 or 17 bytes or all zero is `BadId` (`PROTOCOL_VIOLATION`); `expected_none = false` is refused.
/// The wire: no pin is zero bytes; a generation is tag 7 (0x3A), "none" tag 8 (0x40) with value 1.
#[test]
fn s47_folder_put_complete_pin_fields_both_halves() {
    use crate::proto::exec::complete_target::ExpectedHead;
    use prost::Message as _;
    let bare = CompleteTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        generation: vec![0x5B; 16],
        parts: vec![CompletedPart {
            part_number: 1,
            etag: b"\"a\"".to_vec(),
            ..Default::default()
        }],
        continued: false,
        expected_head: None,
        if_none_match_any: false,
        lock_token: Vec::new(),
    };
    let with = |pin: Option<ExpectedHead>| {
        with_target(target_identity::Kind::Complete(CompleteTarget {
            expected_head: pin,
            ..bare.clone()
        }))
    };
    for (what, pin) in [
        ("no pin", None),
        (
            "a generation",
            Some(ExpectedHead::ExpectedGeneration(vec![0x7E; 16])),
        ),
        ("no version", Some(ExpectedHead::ExpectedNone(true))),
    ] {
        assert!(
            matches!(
                validate_envelope(&with(pin), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Complete))
            ),
            "ALLOW {what}"
        );
    }
    for (what, bad) in [
        ("empty", Vec::new()),
        ("15 bytes", vec![0x7E; 15]),
        ("17 bytes", vec![0x7E; 17]),
        ("all zeros", vec![0; 16]),
    ] {
        let r = validate_envelope(
            &with(Some(ExpectedHead::ExpectedGeneration(bad))),
            negotiated(),
        )
        .expect_err(what);
        assert_eq!(
            r,
            ExecError::BadId {
                field: "target.expected_generation"
            },
            "DENY {what}"
        );
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
    let r = validate_envelope(&with(Some(ExpectedHead::ExpectedNone(false))), negotiated())
        .expect_err("expected_none = false");
    assert_eq!(
        r,
        ExecError::Inconsistent {
            rule: "target.expected_none is true when present"
        }
    );
    let generation = CompleteTarget {
        expected_head: Some(ExpectedHead::ExpectedGeneration(vec![0x7E; 16])),
        ..bare.clone()
    };
    let none = CompleteTarget {
        expected_head: Some(ExpectedHead::ExpectedNone(true)),
        ..bare.clone()
    };
    let mut want = bare.encode_to_vec();
    want.extend_from_slice(&[0x3A, 16]);
    want.extend_from_slice(&[0x7E; 16]);
    assert_eq!(generation.encode_to_vec(), want);
    let mut want = bare.encode_to_vec();
    want.extend_from_slice(&[0x40, 0x01]);
    assert_eq!(none.encode_to_vec(), want);
    assert_eq!(
        CompleteTarget::decode(generation.encode_to_vec().as_slice()).unwrap(),
        generation
    );
}

/// PILOT (XO ruling R2, 6 November 2026): the unary key DELETE is `TargetIdentity` field 3. PRESERVE: a resolved
/// generation validates as `TargetKind::Delete`, and its `Completed` (the removed generation, the DELETE's own commit,
/// no ETag) passes with no `Accepted` commit to compare. DENY: a zero generation, a release token, any `Accepted`, an
/// ETag, a `ReadDone`.
#[test]
fn delete_target_both_halves() {
    fn delete_with(generation: Vec<u8>) -> Envelope {
        let mut e = put();
        dmut(&mut e).target = Some(TargetIdentity {
            kind: Some(target_identity::Kind::Delete(DeleteTarget {
                bucket: vec![0x66; 16],
                key: b"photos/a b.jpg".to_vec(),
                generation,
            })),
        });
        e
    }
    assert!(matches!(
        validate_envelope(&delete_with(vec![0x77; 16]), negotiated()),
        Ok(ExecRequest::Dispatch(_, TargetKind::Delete))
    ));
    // S6.23 D2-3: no generation is the blind DELETE (withdraw-only at the worker, under an unbound token)
    assert!(matches!(
        validate_envelope(&delete_with(Vec::new()), negotiated()),
        Ok(ExecRequest::Dispatch(_, TargetKind::Delete))
    ));
    let r = validate_envelope(&delete_with(vec![0x77; 15]), negotiated())
        .expect_err("a short generation");
    assert_eq!(r.status(), RpcStatus::ProtocolViolation);
    let r =
        validate_envelope(&delete_with(vec![0; 16]), negotiated()).expect_err("zero generation");
    assert_eq!(r.status(), RpcStatus::ProtocolViolation);
    assert_eq!(
        r,
        ExecError::BadId {
            field: "target.generation"
        }
    );
    let mut p = plan(false);
    p.release_token = vec![1; 8];
    assert_eq!(
        validate_plan(&p, TargetKind::Delete).map_err(ExecError::name),
        Err("Unexpected")
    );
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Delete, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let done = |etag: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Committed(CommittedOutcome {
                internal_generation: vec![0x77; 16],
                public_version_id: Vec::new(),
                etag,
                commit_id: vec![0xD1; 16],
                delete_marker: false,
            })),
        }),
        audit: Some(AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    };
    assert!(validate_completed(&done(Vec::new()), TargetKind::Delete, &[]).is_ok());
    assert_eq!(
        validate_completed(&done(b"\"e\"".to_vec()), TargetKind::Delete, &[])
            .map_err(ExecError::name),
        Err("Unexpected")
    );
    let read_done = Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::ReadDone(ReadDone {
                bytes_sent: 0,
                checksum_verified: false,
            })),
        }),
        audit: done(Vec::new()).audit,
    };
    assert_eq!(
        validate_completed(&read_done, TargetKind::Delete, &[]).map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

/// S4.6 tagging slice 2: Put/DeleteObjectTagging is `TargetIdentity` field 7 (SEAM-08 §3.10 `Metadata`). PRESERVE: a
/// PUT_TAGGING with a valid set (or none: removes it) and a DELETE_TAGGING with none validate as `TargetKind::Metadata`
/// when `Dispatch.op` is the operation's S3OperationId, and their `Completed` passes as a DELETE's does. DENY: the other
/// operation's op bytes, an unknown op code, a zero generation, tags on a DELETE_TAGGING, a set out of order or over 10,
/// a release token, any `Accepted`, an ETag, and a prost round trip that would drop the member (tag 7 in the oneof list).
#[test]
fn metadata_target_both_halves() {
    fn meta(op: u32, wire: u16, generation: Vec<u8>, tags: Vec<Tag>) -> Envelope {
        let mut e = put();
        let d = dmut(&mut e);
        d.op = wire.to_be_bytes().to_vec();
        d.target = Some(TargetIdentity {
            kind: Some(target_identity::Kind::Metadata(MetadataTarget {
                op,
                bucket: vec![0x66; 16],
                key: b"photos/a b.jpg".to_vec(),
                generation,
                tags,
                legal_hold: 0,
                ..Default::default()
            })),
        });
        e
    }
    let tag = |k: &str, v: &str| Tag {
        key: k.as_bytes().to_vec(),
        value: v.as_bytes().to_vec(),
    };
    let set = vec![tag("env", "prod"), tag("team", "a")];
    let (put_op, del_op) = (
        crate::exec::METADATA_OPERATION_PUT_TAGGING,
        crate::exec::METADATA_OPERATION_DELETE_TAGGING,
    );
    // ALLOW
    for e in [
        meta(METADATA_OP_PUT_TAGGING, put_op, vec![0x77; 16], set.clone()),
        meta(METADATA_OP_PUT_TAGGING, put_op, vec![0x77; 16], Vec::new()),
        meta(
            METADATA_OP_DELETE_TAGGING,
            del_op,
            vec![0x77; 16],
            Vec::new(),
        ),
    ] {
        assert_eq!(dispatched(&e), Ok(TargetKind::Metadata));
        // the member survives a prost round trip (its tag is in the oneof's list)
        let back = Envelope::decode(e.encode_to_vec().as_slice()).unwrap();
        assert_eq!(dispatched(&back), Ok(TargetKind::Metadata));
    }
    // DENY
    let eleven: Vec<Tag> = (0..11).map(|i| tag(&format!("k{i:02}"), "v")).collect();
    for (e, why) in [
        (
            meta(METADATA_OP_PUT_TAGGING, del_op, vec![0x77; 16], set.clone()),
            "Inconsistent",
        ),
        (
            meta(
                METADATA_OP_DELETE_TAGGING,
                put_op,
                vec![0x77; 16],
                Vec::new(),
            ),
            "Inconsistent",
        ),
        (meta(0, put_op, vec![0x77; 16], Vec::new()), "BadCode"),
        (meta(3, put_op, vec![0x77; 16], Vec::new()), "BadCode"),
        (
            meta(METADATA_OP_PUT_TAGGING, put_op, vec![0; 16], set.clone()),
            "BadId",
        ),
        (
            meta(
                METADATA_OP_DELETE_TAGGING,
                del_op,
                vec![0x77; 16],
                set.clone(),
            ),
            "Unexpected",
        ),
        (
            meta(
                METADATA_OP_PUT_TAGGING,
                put_op,
                vec![0x77; 16],
                vec![tag("team", "a"), tag("env", "prod")],
            ),
            "Malformed",
        ),
        (
            meta(METADATA_OP_PUT_TAGGING, put_op, vec![0x77; 16], eleven),
            "Length",
        ),
    ] {
        assert_eq!(dispatched(&e), Err(why));
    }
    let mut p = plan(false);
    p.release_token = vec![1; 8];
    assert_eq!(
        validate_plan(&p, TargetKind::Metadata).map_err(ExecError::name),
        Err("Unexpected")
    );
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Metadata, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let done = |etag: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Committed(CommittedOutcome {
                internal_generation: vec![0x77; 16],
                public_version_id: Vec::new(),
                etag,
                commit_id: vec![0xD1; 16],
                delete_marker: false,
            })),
        }),
        audit: Some(AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    };
    assert!(validate_completed(&done(Vec::new()), TargetKind::Metadata, &[]).is_ok());
    assert_eq!(
        validate_completed(&done(b"\"e\"".to_vec()), TargetKind::Metadata, &[])
            .map_err(ExecError::name),
        Err("Unexpected")
    );
}

/// S4.6 Object Lock slice 1. ALLOW: PUT_LEGAL_HOLD with OFF or ON under op 44, and GET_LEGAL_HOLD with none under
/// op 45, validate as `Metadata` and survive a prost round trip; a `LegalHoldDone` naming a version and OFF or ON is a
/// valid `Completed` for it. DENY: PUT_LEGAL_HOLD with no or an unknown hold, a hold on any other op, tags on either,
/// the wrong `Dispatch.op`, and a `LegalHoldDone` with an unknown status or no version.
#[test]
fn a_legal_hold_metadata_target_is_validated() {
    fn hold(op: u32, wire: u16, legal_hold: u32, tags: Vec<Tag>) -> Envelope {
        let mut e = put();
        let d = dmut(&mut e);
        d.op = wire.to_be_bytes().to_vec();
        d.target = Some(TargetIdentity {
            kind: Some(target_identity::Kind::Metadata(MetadataTarget {
                op,
                bucket: vec![0x66; 16],
                key: b"photos/a b.jpg".to_vec(),
                generation: vec![0x77; 16],
                tags,
                legal_hold,
                ..Default::default()
            })),
        });
        e
    }
    let (put_op, get_op) = (
        crate::exec::METADATA_OPERATION_PUT_LEGAL_HOLD,
        crate::exec::METADATA_OPERATION_GET_LEGAL_HOLD,
    );
    for e in [
        hold(
            METADATA_OP_PUT_LEGAL_HOLD,
            put_op,
            LEGAL_HOLD_OFF,
            Vec::new(),
        ),
        hold(
            METADATA_OP_PUT_LEGAL_HOLD,
            put_op,
            LEGAL_HOLD_ON,
            Vec::new(),
        ),
        hold(METADATA_OP_GET_LEGAL_HOLD, get_op, 0, Vec::new()),
    ] {
        assert_eq!(dispatched(&e), Ok(TargetKind::Metadata));
        let back = Envelope::decode(e.encode_to_vec().as_slice()).unwrap();
        assert_eq!(dispatched(&back), Ok(TargetKind::Metadata));
    }
    let one = vec![Tag {
        key: b"env".to_vec(),
        value: b"prod".to_vec(),
    }];
    for (e, why) in [
        (
            hold(METADATA_OP_PUT_LEGAL_HOLD, put_op, 0, Vec::new()),
            "BadCode",
        ),
        (
            hold(METADATA_OP_PUT_LEGAL_HOLD, put_op, 3, Vec::new()),
            "BadCode",
        ),
        (
            hold(
                METADATA_OP_GET_LEGAL_HOLD,
                get_op,
                LEGAL_HOLD_ON,
                Vec::new(),
            ),
            "Unexpected",
        ),
        (
            hold(
                METADATA_OP_PUT_TAGGING,
                crate::exec::METADATA_OPERATION_PUT_TAGGING,
                LEGAL_HOLD_ON,
                one.clone(),
            ),
            "Unexpected",
        ),
        (
            hold(
                METADATA_OP_PUT_LEGAL_HOLD,
                put_op,
                LEGAL_HOLD_ON,
                one.clone(),
            ),
            "Unexpected",
        ),
        (
            hold(METADATA_OP_GET_LEGAL_HOLD, get_op, 0, one),
            "Unexpected",
        ),
        (
            hold(
                METADATA_OP_PUT_LEGAL_HOLD,
                get_op,
                LEGAL_HOLD_ON,
                Vec::new(),
            ),
            "Inconsistent",
        ),
        (
            hold(METADATA_OP_GET_LEGAL_HOLD, put_op, 0, Vec::new()),
            "Inconsistent",
        ),
    ] {
        assert_eq!(dispatched(&e), Err(why));
    }
    let done = |internal_generation: Vec<u8>, status: u32| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::LegalHold(LegalHoldDone {
                internal_generation,
                status,
            })),
        }),
        audit: Some(AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    };
    for s in [LEGAL_HOLD_OFF, LEGAL_HOLD_ON] {
        assert!(validate_completed(&done(vec![0x77; 16], s), TargetKind::Metadata, &[]).is_ok());
        let back = Completed::decode(done(vec![0x77; 16], s).encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, done(vec![0x77; 16], s));
    }
    for (c, why) in [
        (done(vec![0x77; 16], 0), "BadCode"),
        (done(vec![0x77; 16], 3), "BadCode"),
        (done(Vec::new(), LEGAL_HOLD_ON), "BadId"),
    ] {
        assert_eq!(
            validate_completed(&c, TargetKind::Metadata, &[]).map_err(ExecError::name),
            Err(why)
        );
    }
    // only a Metadata dispatch takes it
    assert!(
        validate_completed(
            &done(vec![0x77; 16], LEGAL_HOLD_ON),
            TargetKind::Delete,
            &[]
        )
        .is_err()
    );
}

/// S4.6 writer locks: `TargetIdentity` field 11, ops 1-5 (4 RECONCILE and 5 BREAK since slice 3). PRESERVE: acquire
/// with nothing, heartbeat, release and reconcile with a 210-byte token, break with an expected counter >= 1 and a
/// printable reason of 1 or 1,024 bytes, each under its own S3OperationId; the members survive a prost round trip.
/// DENY: another op's bytes; op 0 and 6; a token on acquire or break, none or 209 bytes on reconcile; a break with
/// counter 0, an empty, 1,025-byte or non-printable reason; a counter or reason on any other op. `Completed`: ACTIVE
/// with a token (reconcile) and RELEASED without one (break) pass; another state is refused.
#[test]
fn writer_lock_target_both_halves() {
    fn lock(op: u32, wire: u16, token: Vec<u8>, counter: u64, reason: &str) -> Envelope {
        let mut e = put();
        let d = dmut(&mut e);
        d.op = wire.to_be_bytes().to_vec();
        d.target = Some(TargetIdentity {
            kind: Some(target_identity::Kind::WriterLock(WriterLockTarget {
                op,
                bucket: vec![0x66; 16],
                key: b"logs/a.bin".to_vec(),
                lock_token: token,
                expected_counter: counter,
                reason: reason.to_owned(),
            })),
        });
        e
    }
    use crate::exec::{
        WRITER_LOCK_OPERATION_ACQUIRE as ACQ, WRITER_LOCK_OPERATION_BREAK as BRK,
        WRITER_LOCK_OPERATION_HEARTBEAT as HB, WRITER_LOCK_OPERATION_RECONCILE as REC,
        WRITER_LOCK_OPERATION_RELEASE as REL,
    };
    let tok = || vec![0xAB; LOCK_TOKEN_LEN];
    let r1024 = "r".repeat(1024);
    let r1025 = "r".repeat(1025);
    // ALLOW
    for e in [
        lock(WRITER_LOCK_OP_ACQUIRE, ACQ, Vec::new(), 0, ""),
        lock(WRITER_LOCK_OP_HEARTBEAT, HB, tok(), 0, ""),
        lock(WRITER_LOCK_OP_RELEASE, REL, tok(), 0, ""),
        lock(WRITER_LOCK_OP_RECONCILE, REC, tok(), 0, ""),
        lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 7, "host lost"),
        lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), u64::MAX, &r1024),
    ] {
        assert_eq!(dispatched(&e), Ok(TargetKind::WriterLock));
        let back = Envelope::decode(e.encode_to_vec().as_slice()).unwrap();
        assert_eq!(
            back, e,
            "the member and its fields survive a prost round trip"
        );
        assert_eq!(dispatched(&back), Ok(TargetKind::WriterLock));
    }
    // DENY
    for (e, why) in [
        (
            lock(WRITER_LOCK_OP_RECONCILE, HB, tok(), 0, ""),
            "Inconsistent",
        ),
        (
            lock(WRITER_LOCK_OP_BREAK, REL, Vec::new(), 7, "x"),
            "Inconsistent",
        ),
        (lock(0, BRK, Vec::new(), 7, "x"), "BadCode"),
        (lock(6, BRK, Vec::new(), 7, "x"), "BadCode"),
        (lock(WRITER_LOCK_OP_BREAK, BRK, tok(), 7, "x"), "Unexpected"),
        (
            lock(WRITER_LOCK_OP_ACQUIRE, ACQ, tok(), 0, ""),
            "Unexpected",
        ),
        (
            lock(WRITER_LOCK_OP_RECONCILE, REC, Vec::new(), 0, ""),
            "Length",
        ),
        (
            lock(WRITER_LOCK_OP_RECONCILE, REC, vec![1; 209], 0, ""),
            "Length",
        ),
        (lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 0, "x"), "Zero"),
        (lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 7, ""), "Length"),
        (
            lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 7, &r1025),
            "Length",
        ),
        (
            lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 7, "tab\there"),
            "Inconsistent",
        ),
        (
            lock(WRITER_LOCK_OP_BREAK, BRK, Vec::new(), 7, "café"),
            "Inconsistent",
        ),
        (
            lock(WRITER_LOCK_OP_RECONCILE, REC, tok(), 7, ""),
            "Unexpected",
        ),
        (
            lock(WRITER_LOCK_OP_HEARTBEAT, HB, tok(), 0, "x"),
            "Unexpected",
        ),
        (
            lock(WRITER_LOCK_OP_ACQUIRE, ACQ, Vec::new(), 7, ""),
            "Unexpected",
        ),
    ] {
        assert_eq!(dispatched(&e), Err(why), "{e:?}");
    }
    let done = |state: u32, token: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::WriterLock(WriterLockDone {
                state,
                fencing_counter: 4,
                namespace_epoch: 2,
                heartbeat_seq: 0,
                lock_token: token,
                commit_id: vec![0xD1; 16],
            })),
        }),
        audit: audit_none(),
    };
    assert!(
        validate_completed(
            &done(WRITER_LOCK_STATE_ACTIVE, tok()),
            TargetKind::WriterLock,
            &[]
        )
        .is_ok()
    );
    assert!(
        validate_completed(
            &done(WRITER_LOCK_STATE_RELEASED, Vec::new()),
            TargetKind::WriterLock,
            &[]
        )
        .is_ok()
    );
    assert_eq!(
        validate_completed(&done(2, Vec::new()), TargetKind::WriterLock, &[])
            .map_err(ExecError::name),
        Err("BadCode"),
        "an orphaned state is never a committed lock operation's answer"
    );
}

fn with_target(kind: target_identity::Kind) -> Envelope {
    let mut e = put();
    dmut(&mut e).target = Some(TargetIdentity { kind: Some(kind) });
    e
}

fn dispatched(e: &Envelope) -> std::result::Result<TargetKind, &'static str> {
    match validate_envelope(e, negotiated()) {
        Ok(ExecRequest::Dispatch(_, k)) => Ok(k),
        Ok(_) => Err("not a dispatch"),
        Err(r) => Err(r.name()),
    }
}

fn audit_none() -> Option<AuditEvidence> {
    Some(AuditEvidence {
        required: false,
        persisted: Vec::new(),
    })
}

/// PILOT multipart: UploadPart is `TargetIdentity` field 4, streamed like a PUT. PRESERVE: a valid part dispatches as
/// `TargetKind::Part`, its `Accepted` is a PUT's, and its `PartStaged` under the Accepted's commit passes. DENY: part
/// number 0 and 10,001, a zero upload ID or generation, a release token, a `PartStaged` under another commit or with
/// part generation 0 or no ETag, and a `Committed` answer.
#[test]
fn part_target_both_halves() {
    let part_alg = |n: u32, upload: Vec<u8>, generation: Vec<u8>, checksum_alg: u32| {
        with_target(target_identity::Kind::Part(PartTarget {
            bucket: vec![0x66; 16],
            key: b"photos/a b.jpg".to_vec(),
            upload_id: upload,
            part_number: n,
            declared_len: Some(5),
            generation,
            checksum_alg,
            lock_token: Vec::new(),
        }))
    };
    let part = |n: u32, upload: Vec<u8>, generation: Vec<u8>| part_alg(n, upload, generation, 0);
    // the checksum algorithm the part names: 0..=4 (none, CRC32, CRC32C, SHA256, CRC64NVME), nothing else
    for alg in 0..=4 {
        assert_eq!(
            dispatched(&part_alg(1, vec![0xAB; 16], vec![0x5A; 16], alg)),
            Ok(TargetKind::Part),
            "checksum_alg {alg}"
        );
    }
    assert_eq!(
        dispatched(&part_alg(1, vec![0xAB; 16], vec![0x5A; 16], 5)),
        Err("BadCode")
    );
    for n in [1, 10_000] {
        assert_eq!(
            dispatched(&part(n, vec![0xAB; 16], vec![0x5A; 16])),
            Ok(TargetKind::Part),
            "part {n}"
        );
    }
    for n in [0, 10_001] {
        assert_eq!(
            dispatched(&part(n, vec![0xAB; 16], vec![0x5A; 16])),
            Err("BadCode"),
            "part {n}"
        );
    }
    assert_eq!(
        dispatched(&part(1, vec![0; 16], vec![0x5A; 16])),
        Err("BadId")
    );
    assert_eq!(
        dispatched(&part(1, vec![0xAB; 16], vec![0; 16])),
        Err("BadId")
    );
    let mut p = plan(false);
    p.release_token = vec![1; 8];
    assert_eq!(
        validate_plan(&p, TargetKind::Part).map_err(ExecError::name),
        Err("Unexpected")
    );
    assert!(validate_plan(&plan(false), TargetKind::Part).is_ok());
    assert!(validate_accepted(&accepted(TargetKind::Put), TargetKind::Part, &scope()).is_ok());
    let staged = |generation: u64, etag: Vec<u8>, commit: [u8; 16]| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::PartStaged(PartStaged {
                upload_id: vec![0xAB; 16],
                part_number: 1,
                part_generation: generation,
                etag,
                commit_id: commit.to_vec(),
            })),
        }),
        audit: audit_none(),
    };
    let etag = b"\"5d41402abc4b2a76b9719d911017c592\"".to_vec();
    assert!(
        validate_completed(&staged(1, etag.clone(), COMMIT), TargetKind::Part, &COMMIT).is_ok()
    );
    for (what, c, name) in [
        (
            "other commit",
            staged(1, etag.clone(), [0xC1; 16]),
            "Inconsistent",
        ),
        ("generation 0", staged(0, etag.clone(), COMMIT), "Zero"),
        ("no etag", staged(1, Vec::new(), COMMIT), "Length"),
    ] {
        assert_eq!(
            validate_completed(&c, TargetKind::Part, &COMMIT).map_err(ExecError::name),
            Err(name),
            "{what}"
        );
    }
    // a PUT's outcome never answers a part, nor a part's a PUT
    let committed = Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Committed(CommittedOutcome {
                internal_generation: vec![0x5A; 16],
                public_version_id: Vec::new(),
                etag: etag.clone(),
                commit_id: COMMIT.to_vec(),
                delete_marker: false,
            })),
        }),
        audit: audit_none(),
    };
    assert_eq!(
        validate_completed(&committed, TargetKind::Part, &COMMIT).map_err(ExecError::name),
        Err("BodyMismatch")
    );
    assert_eq!(
        validate_completed(&staged(1, etag, COMMIT), TargetKind::Put, &COMMIT)
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

/// PILOT multipart: CompleteMultipartUpload is `TargetIdentity` field 5, unary. PRESERVE: an ascending part list
/// dispatches as `TargetKind::Complete`, and its `Committed` (storage's own commit, a multipart ETag) passes. DENY: an
/// empty list, a repeated or descending part number, a part ETag empty or over 64 bytes, a zero generation, any
/// `Accepted`, a `Committed` with no ETag.
#[test]
fn complete_target_both_halves() {
    let cp = |n: u32, etag: &[u8]| CompletedPart {
        part_number: n,
        etag: etag.to_vec(),
        ..Default::default()
    };
    let complete = |parts: Vec<CompletedPart>, generation: Vec<u8>| {
        with_target(target_identity::Kind::Complete(CompleteTarget {
            bucket: vec![0x66; 16],
            key: b"photos/a b.jpg".to_vec(),
            upload_id: vec![0xAB; 16],
            generation,
            parts,
            continued: false,
            expected_head: None,
            if_none_match_any: false,
            lock_token: Vec::new(),
        }))
    };
    let ok = vec![cp(1, b"\"a\""), cp(2, b"\"b\""), cp(10_000, b"\"c\"")];
    assert_eq!(
        dispatched(&complete(ok.clone(), vec![0x5B; 16])),
        Ok(TargetKind::Complete)
    );
    // a part checksum (the CRT client's Checksum<ALG>): a served algorithm with its value
    let ck = |n: u32, alg: u32, v: &[u8]| CompletedPart {
        part_number: n,
        etag: b"\"a\"".to_vec(),
        checksum_alg: alg,
        checksum: v.to_vec(),
    };
    assert_eq!(
        dispatched(&complete(
            vec![ck(1, 4, &[7; 8]), ck(2, 3, &[7; 32])],
            vec![0x5B; 16]
        )),
        Ok(TargetKind::Complete)
    );
    for (what, parts, generation, name) in [
        ("no parts", vec![], vec![0x5B; 16], "Missing"),
        (
            "repeated",
            vec![cp(1, b"a"), cp(1, b"b")],
            vec![0x5B; 16],
            "Inconsistent",
        ),
        (
            "descending",
            vec![cp(2, b"a"), cp(1, b"b")],
            vec![0x5B; 16],
            "Inconsistent",
        ),
        ("part 0", vec![cp(0, b"a")], vec![0x5B; 16], "BadCode"),
        ("empty etag", vec![cp(1, b"")], vec![0x5B; 16], "Length"),
        (
            "long etag",
            vec![cp(1, &[b'e'; 65])],
            vec![0x5B; 16],
            "Length",
        ),
        ("zero generation", ok.clone(), vec![0; 16], "BadId"),
        (
            "part checksum alg 5",
            vec![ck(1, 5, &[0; 8])],
            vec![0x5B; 16],
            "BadCode",
        ),
        (
            "part checksum value without alg",
            vec![ck(1, 0, &[0; 8])],
            vec![0x5B; 16],
            "Inconsistent",
        ),
        (
            "part checksum alg without value",
            vec![ck(1, 4, &[])],
            vec![0x5B; 16],
            "Length",
        ),
        (
            "part checksum over 32 bytes",
            vec![ck(1, 3, &[0; 33])],
            vec![0x5B; 16],
            "Length",
        ),
    ] {
        assert_eq!(
            dispatched(&complete(parts, generation)),
            Err(name),
            "{what}"
        );
    }
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Complete, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let done = |etag: &[u8]| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Committed(CommittedOutcome {
                internal_generation: vec![0x5B; 16],
                public_version_id: Vec::new(),
                etag: etag.to_vec(),
                commit_id: vec![0xD2; 16],
                delete_marker: false,
            })),
        }),
        audit: audit_none(),
    };
    assert!(validate_completed(&done(b"\"abc-3\""), TargetKind::Complete, &[]).is_ok());
    assert_eq!(
        validate_completed(&done(b""), TargetKind::Complete, &[]).map_err(ExecError::name),
        Err("Length")
    );
}

/// SEAM-08 §3.3 continuation (frame-cap (b)), INV-RPC-05. ALLOW: a continued Complete whose envelope requires bit 17
/// on a session that enabled it dispatches; its list collects across `CompleteParts` chunks to the one marked `last`.
/// DENY: a continued Complete without bit 17 required; bit 17 required on a session without it; an empty chunk, a
/// chunk not above the parts before it, a malformed part, a chunk after the last, and a list without its last chunk.
#[test]
fn a_continued_complete_needs_bit_17_and_an_ordered_list() {
    let cp = |n: u32| CompletedPart {
        part_number: n,
        etag: b"\"0123456789abcdef0123456789abcdef\"".to_vec(),
        checksum_alg: CHECKSUM_ALG_SHA256,
        checksum: vec![0xC5; 32],
    };
    let continued = with_target(target_identity::Kind::Complete(CompleteTarget {
        bucket: vec![0x66; 16],
        key: b"k".to_vec(),
        upload_id: vec![0xAB; 16],
        generation: vec![0x5B; 16],
        parts: vec![cp(1), cp(2)],
        continued: true,
        expected_head: None,
        if_none_match_any: false,
        lock_token: Vec::new(),
    }));
    let with_17 = negotiated().with(Feature::EXEC_COMPLETE_CONTINUATION);
    let mut e = continued.clone();
    e.required = Some(with_17.into());
    assert!(matches!(
        validate_envelope(&e, with_17),
        Ok(ExecRequest::Dispatch(_, TargetKind::Complete))
    ));
    // DENY: not required (the worker would publish the first chunk alone) and required without the session's bit
    assert_eq!(
        validate_envelope(&continued, with_17).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert_eq!(
        validate_envelope(&e, negotiated()).map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );

    let chunk = |parts: Vec<CompletedPart>, last: bool| CompleteParts { parts, last };
    let mut list = CompletePartList::start(&[cp(1), cp(2)]);
    assert_eq!(list.push(&chunk(vec![cp(3), cp(9_999)], false)), Ok(false));
    assert_eq!(list.push(&chunk(vec![cp(10_000)], true)), Ok(true));
    let all = list.finish().expect("the whole list");
    assert_eq!(
        all.iter().map(|p| p.part_number).collect::<Vec<_>>(),
        [1, 2, 3, 9_999, 10_000]
    );

    let mut bad_etag = cp(3);
    bad_etag.etag.clear();
    for (what, c, name) in [
        ("empty chunk", chunk(vec![], true), "Missing"),
        (
            "not above the first chunk",
            chunk(vec![cp(2)], true),
            "Inconsistent",
        ),
        (
            "disordered in a chunk",
            chunk(vec![cp(4), cp(3)], true),
            "Inconsistent",
        ),
        ("part 10,001", chunk(vec![cp(10_001)], true), "BadCode"),
        (
            "an empty etag",
            chunk(vec![bad_etag.clone()], true),
            "Length",
        ),
    ] {
        let mut list = CompletePartList::start(&[cp(1), cp(2)]);
        assert_eq!(list.push(&c).map_err(ExecError::name), Err(name), "{what}");
    }
    let mut list = CompletePartList::start(&[cp(1)]);
    assert_eq!(list.push(&chunk(vec![cp(2)], true)), Ok(true));
    assert_eq!(
        list.push(&chunk(vec![cp(3)], true))
            .map_err(ExecError::name),
        Err("Inconsistent"),
        "a chunk after the last"
    );
    let mut list = CompletePartList::start(&[cp(1)]);
    assert_eq!(list.push(&chunk(vec![cp(2)], false)), Ok(false));
    assert_eq!(list.finish().map_err(ExecError::name), Err("Missing"));
    // the per-event shape check carries the chunk's own rules
    let ev = |c| StreamEvent {
        event: Some(stream_event::Event::CompleteParts(c)),
    };
    assert!(validate_event(&ev(chunk(vec![cp(5)], true)), 1 << 20).is_ok());
    assert_eq!(
        validate_event(&ev(chunk(vec![], true)), 1 << 20).map_err(ExecError::name),
        Err("Missing")
    );
}

/// PILOT multipart: Create and Abort are `TargetIdentity` field 8, unary. PRESERVE: op 1 and op 2 dispatch as
/// `TargetKind::Upload`, and `Meta` answers it. DENY: op 0 and 3, a zero upload ID or generation, any `Accepted`, a `Committed`
/// answer.
#[test]
fn upload_target_both_halves() {
    let upload_alg = |op: u32, id: Vec<u8>, generation: Vec<u8>, checksum_alg: u32| {
        with_target(target_identity::Kind::Upload(UploadTarget {
            bucket: vec![0x66; 16],
            key: b"photos/a b.jpg".to_vec(),
            upload_id: id,
            op,
            generation,
            checksum_alg,
            lock_token: Vec::new(),
        }))
    };
    let upload_at = |op: u32, id: Vec<u8>, generation: Vec<u8>| upload_alg(op, id, generation, 0);
    let upload = |op: u32, id: Vec<u8>| upload_at(op, id, vec![0x5C; 16]);
    // a Create records the requested algorithm (0..=4); an Abort names none, and 5 is no algorithm
    for alg in 0..=4 {
        assert_eq!(
            dispatched(&upload_alg(
                UPLOAD_OP_CREATE,
                vec![0xAB; 16],
                vec![0x5C; 16],
                alg
            )),
            Ok(TargetKind::Upload),
            "create checksum_alg {alg}"
        );
    }
    assert_eq!(
        dispatched(&upload_alg(
            UPLOAD_OP_CREATE,
            vec![0xAB; 16],
            vec![0x5C; 16],
            5
        )),
        Err("BadCode")
    );
    assert_eq!(
        dispatched(&upload_alg(
            UPLOAD_OP_ABORT,
            vec![0xAB; 16],
            vec![0x5C; 16],
            4
        )),
        Err("Inconsistent")
    );
    // the token's binding names a generation, so the target carries one: a zero one is malformed
    assert_eq!(
        dispatched(&upload_at(1, vec![0xAB; 16], vec![0; 16])),
        Err("BadId")
    );
    for op in [UPLOAD_OP_CREATE, UPLOAD_OP_ABORT] {
        assert_eq!(
            dispatched(&upload(op, vec![0xAB; 16])),
            Ok(TargetKind::Upload),
            "op {op}"
        );
    }
    for op in [0, 3] {
        assert_eq!(
            dispatched(&upload(op, vec![0xAB; 16])),
            Err("BadCode"),
            "op {op}"
        );
    }
    assert_eq!(dispatched(&upload(1, vec![0; 16])), Err("BadId"));
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Upload, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let meta = |id: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Meta(MetaDone { upload_id: id })),
        }),
        audit: audit_none(),
    };
    assert!(validate_completed(&meta(vec![0xAB; 16]), TargetKind::Upload, &[]).is_ok());
    assert_eq!(
        validate_completed(&meta(vec![0; 16]), TargetKind::Upload, &[]).map_err(ExecError::name),
        Err("BadId")
    );
    assert_eq!(
        validate_completed(&meta(vec![0xAB; 16]), TargetKind::Complete, &[])
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

/// WP-D0-17 PR-2: a PUT_POLICY names its bucket and carries a 1..=20,480-byte document; a DELETE_POLICY names its
/// bucket only; each Dispatch's `op` is its S3OperationId (8, 13). DENY: a PUT_POLICY with no document, an oversized
/// one, a name, or DeleteBucket's code; a document on any other op.
#[test]
fn bucket_policy_targets_both_halves() {
    let target = |op: u32, code: u16, name: &[u8], doc: Vec<u8>| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            op,
            name: name.to_vec(),
            bucket: vec![0x66; 16],
            document: doc,
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let put = BUCKET_OPERATION_PUT_POLICY;
    let del = BUCKET_OPERATION_DELETE_POLICY;
    assert_eq!(
        dispatched(&target(
            BUCKET_OP_PUT_POLICY,
            put,
            b"",
            vec![b'{'; MAX_POLICY_DOCUMENT]
        )),
        Ok(TargetKind::Bucket)
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_DELETE_POLICY, del, b"", vec![])),
        Ok(TargetKind::Bucket)
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_PUT_POLICY, put, b"", vec![])),
        Err("Length")
    );
    assert_eq!(
        dispatched(&target(
            BUCKET_OP_PUT_POLICY,
            put,
            b"",
            vec![b'{'; MAX_POLICY_DOCUMENT + 1]
        )),
        Err("Length")
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_PUT_POLICY, put, b"abc", vec![b'{'])),
        Err("Unexpected")
    );
    assert_eq!(
        dispatched(&target(
            BUCKET_OP_PUT_POLICY,
            BUCKET_OPERATION_DELETE,
            b"",
            vec![b'{']
        )),
        Err("Inconsistent")
    );
    for (op, code) in [
        (BUCKET_OP_DELETE_POLICY, del),
        (BUCKET_OP_DELETE, BUCKET_OPERATION_DELETE),
    ] {
        assert_eq!(
            dispatched(&target(op, code, b"", vec![b'{'])),
            Err("Unexpected"),
            "op {op}"
        );
    }
}

/// S4.6 slice 1: a PUT_VERSIONING names its bucket and carries one byte, 2 Enabled or 3 Suspended; its Dispatch's `op`
/// is S3OperationId 7. DENY: any other byte, an empty or two-byte document, a name, a zero bucket, DeleteBucket's code.
#[test]
fn bucket_versioning_target_both_halves() {
    let target = |code: u16, name: &[u8], bucket: Vec<u8>, doc: Vec<u8>| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            op: BUCKET_OP_PUT_VERSIONING,
            name: name.to_vec(),
            bucket,
            document: doc,
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let v = BUCKET_OPERATION_PUT_VERSIONING;
    for state in [VERSIONING_ENABLED, VERSIONING_SUSPENDED] {
        assert_eq!(
            dispatched(&target(v, b"", vec![0x66; 16], vec![state])),
            Ok(TargetKind::Bucket)
        );
    }
    for doc in [vec![], vec![0], vec![1], vec![4], vec![2, 3]] {
        assert_eq!(
            dispatched(&target(v, b"", vec![0x66; 16], doc.clone())),
            Err("Inconsistent"),
            "{doc:?}"
        );
    }
    assert_eq!(
        dispatched(&target(v, b"abc", vec![0x66; 16], vec![2])),
        Err("Unexpected")
    );
    assert_eq!(
        dispatched(&target(v, b"", vec![0; 16], vec![2])),
        Err("BadId")
    );
    assert_eq!(
        dispatched(&target(
            BUCKET_OPERATION_DELETE,
            b"",
            vec![0x66; 16],
            vec![2]
        )),
        Err("Inconsistent")
    );
}

/// S4.6 Object Lock slice 2, `BucketTarget.object_lock_enabled` (tag 7; SEAM-08 co-owner ruling, lane nv-stx-8c, 10
/// November 2026). ALLOW: a CREATE with the flag set, and without it. DENY: the flag set on every other bucket op is
/// refused `Unexpected` as PROTOCOL_VIOLATION (the receiver's own rule: storage honours it only on CREATE), each with a
/// target otherwise valid for its op.
#[test]
fn object_lock_enabled_is_a_create_flag_only() {
    let target = |op: u32, code: u16, flag: bool| {
        let (name, bucket, document, release_digest, grant_id) = match op {
            BUCKET_OP_CREATE => (b"new-bucket".to_vec(), vec![], vec![], vec![], vec![]),
            BUCKET_OP_PUT_POLICY => (vec![], vec![0x66; 16], b"{}".to_vec(), vec![], vec![]),
            BUCKET_OP_PUT_VERSIONING => (vec![], vec![0x66; 16], vec![2], vec![], vec![]),
            BUCKET_OP_PUT_LOCK_CONFIG => (vec![], vec![0x66; 16], vec![0; 6], vec![], vec![]),
            BUCKET_OP_CREATE_GRANT => (vec![], vec![0x66; 16], vec![], vec![0xD1; 32], vec![]),
            BUCKET_OP_REVOKE_GRANT => (vec![], vec![0x66; 16], vec![], vec![], vec![0xD2; 16]),
            _ => (vec![], vec![0x66; 16], vec![], vec![], vec![]),
        };
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            expected_generation: 0,
            op,
            name,
            bucket,
            document,
            release_digest,
            grant_id,
            object_lock_enabled: flag,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    // the contract's literal, never the constant under test: CreateBucket's S3OperationId
    let create = target(BUCKET_OP_CREATE, 2, true);
    assert_eq!(dispatched(&create), Ok(TargetKind::Bucket));
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE, 2, false)),
        Ok(TargetKind::Bucket)
    );
    for (op, code) in [
        (BUCKET_OP_DELETE, 3u16),
        (BUCKET_OP_PUT_POLICY, 8),
        (BUCKET_OP_DELETE_POLICY, 13),
        (BUCKET_OP_PUT_VERSIONING, 7),
        (BUCKET_OP_CREATE_GRANT, 56),
        (BUCKET_OP_REVOKE_GRANT, 57),
        (BUCKET_OP_PUT_LOCK_CONFIG, 40),
        (BUCKET_OP_GET_LOCK_CONFIG, 41),
    ] {
        // PRESERVE: the same target without the flag is admitted
        assert_eq!(
            dispatched(&target(op, code, false)),
            Ok(TargetKind::Bucket),
            "op {op}"
        );
        let r = validate_envelope(&target(op, code, true), negotiated()).expect_err("refused");
        assert_eq!(
            (r.name(), r.status()),
            ("Unexpected", RpcStatus::ProtocolViolation),
            "op {op}"
        );
    }
}

/// S4.25, `BucketTarget.grant_delete` (tag 9). ALLOW: a CREATE_GRANT with the flag set, and without it. DENY: the flag
/// set on every other bucket op is refused `Unexpected` as PROTOCOL_VIOLATION, so no other request is ever read as a
/// grant that lets a release delete, each with a target otherwise valid for its op.
#[test]
fn grant_delete_is_a_create_grant_flag_only() {
    let target = |op: u32, code: u16, flag: bool| {
        let (name, bucket, document, release_digest, grant_id) = match op {
            BUCKET_OP_CREATE => (b"new-bucket".to_vec(), vec![], vec![], vec![], vec![]),
            BUCKET_OP_PUT_POLICY => (vec![], vec![0x66; 16], b"{}".to_vec(), vec![], vec![]),
            BUCKET_OP_PUT_VERSIONING => (vec![], vec![0x66; 16], vec![2], vec![], vec![]),
            BUCKET_OP_PUT_LOCK_CONFIG => (vec![], vec![0x66; 16], vec![0; 6], vec![], vec![]),
            BUCKET_OP_CREATE_GRANT => (vec![], vec![0x66; 16], vec![], vec![0xD1; 32], vec![]),
            BUCKET_OP_REVOKE_GRANT => (vec![], vec![0x66; 16], vec![], vec![], vec![0xD2; 16]),
            _ => (vec![], vec![0x66; 16], vec![], vec![], vec![]),
        };
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            expected_generation: 0,
            op,
            name,
            bucket,
            document,
            release_digest,
            grant_id,
            object_lock_enabled: false,
            grant_delete: flag,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    // the contract's literal, never the constant under test: CreateDestinationGrant's S3OperationId
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE_GRANT, 56, true)),
        Ok(TargetKind::Bucket)
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE_GRANT, 56, false)),
        Ok(TargetKind::Bucket)
    );
    for (op, code) in [
        (BUCKET_OP_CREATE, 2u16),
        (BUCKET_OP_DELETE, 3),
        (BUCKET_OP_PUT_POLICY, 8),
        (BUCKET_OP_DELETE_POLICY, 13),
        (BUCKET_OP_PUT_VERSIONING, 7),
        (BUCKET_OP_REVOKE_GRANT, 57),
        (BUCKET_OP_PUT_LOCK_CONFIG, 40),
        (BUCKET_OP_GET_LOCK_CONFIG, 41),
    ] {
        // PRESERVE: the same target without the flag is admitted
        assert_eq!(
            dispatched(&target(op, code, false)),
            Ok(TargetKind::Bucket),
            "op {op}"
        );
        let r = validate_envelope(&target(op, code, true), negotiated()).expect_err("refused");
        assert_eq!(
            (r.name(), r.status()),
            ("Unexpected", RpcStatus::ProtocolViolation),
            "op {op}"
        );
    }
}

/// S4.6 Object Lock slice 2: a PUT_LOCK_CONFIG names its bucket and carries one 6-byte configuration, a GET_LOCK_CONFIG
/// its bucket only; their Dispatch's `op` is S3OperationId 40 or 41; a CREATE carries no document (its Object Lock flag
/// is `object_lock_enabled`, [`object_lock_enabled_is_a_create_flag_only`]); the answer's `object_lock` is a
/// configuration when present. PRESERVE: no rule, each mode and unit, the read, a create, an answer with and without a
/// configuration. DENY: an empty, 5- or 7-byte document, an unknown mode or unit, a rule of amount 0, a half rule, a GET
/// with a document, a name, a zero bucket, the other op's code, a CREATE with any document, and a malformed answer.
#[test]
fn bucket_lock_config_targets_both_halves() {
    // the contract's literals, never the constants under test
    assert_eq!(
        (
            BUCKET_OP_PUT_LOCK_CONFIG,
            BUCKET_OP_GET_LOCK_CONFIG,
            BUCKET_OPERATION_PUT_LOCK_CONFIG,
            BUCKET_OPERATION_GET_LOCK_CONFIG,
            LOCK_CONFIG_LEN
        ),
        (10, 11, 40, 41, 6)
    );
    let target = |op: u32, code: u16, name: &[u8], bucket: Vec<u8>, doc: Vec<u8>| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            expected_generation: 0,
            op,
            name: name.to_vec(),
            bucket,
            document: doc,
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let put = |doc: Vec<u8>| target(BUCKET_OP_PUT_LOCK_CONFIG, 40, b"", vec![0x66; 16], doc);
    for doc in [
        vec![0, 0, 0, 0, 0, 0],
        vec![1, 1, 0, 0, 0, 30],
        vec![2, 2, 0, 0, 0, 1],
        vec![1, 2, 0, 0, 0x8E, 0x94],
    ] {
        assert_eq!(
            dispatched(&put(doc.clone())),
            Ok(TargetKind::Bucket),
            "{doc:?}"
        );
    }
    for doc in [
        vec![],
        vec![0; 5],
        vec![0; 7],
        vec![3, 1, 0, 0, 0, 1],
        vec![1, 3, 0, 0, 0, 1],
        vec![1, 1, 0, 0, 0, 0],
        vec![1, 0, 0, 0, 0, 0],
        vec![0, 1, 0, 0, 0, 1],
        vec![0, 0, 0, 0, 0, 1],
    ] {
        assert_eq!(
            dispatched(&put(doc.clone())),
            Err("Inconsistent"),
            "{doc:?}"
        );
    }
    let get = |doc: Vec<u8>| target(BUCKET_OP_GET_LOCK_CONFIG, 41, b"", vec![0x66; 16], doc);
    assert_eq!(dispatched(&get(vec![])), Ok(TargetKind::Bucket));
    assert_eq!(dispatched(&get(vec![0; 6])), Err("Unexpected"));
    for op in [BUCKET_OP_PUT_LOCK_CONFIG, BUCKET_OP_GET_LOCK_CONFIG] {
        let code = if op == BUCKET_OP_PUT_LOCK_CONFIG {
            40
        } else {
            41
        };
        let doc = || {
            if op == BUCKET_OP_PUT_LOCK_CONFIG {
                vec![0; 6]
            } else {
                vec![]
            }
        };
        assert_eq!(
            dispatched(&target(op, code, b"abc", vec![0x66; 16], doc())),
            Err("Unexpected")
        );
        assert_eq!(
            dispatched(&target(op, code, b"", vec![0; 16], doc())),
            Err("BadId")
        );
        // the other op's code, or PutBucketVersioning's
        for wrong in [81 - code, 7] {
            assert_eq!(
                dispatched(&target(op, wrong, b"", vec![0x66; 16], doc())),
                Err("Inconsistent"),
                "op {op} code {wrong}"
            );
        }
    }
    // CREATE carries no document at all, as on main (the SEAM-08 co-owner ruling of 10 November 2026 moved the Object
    // Lock flag to `object_lock_enabled`, tag 7)
    let create = |doc: Vec<u8>| target(BUCKET_OP_CREATE, 2, b"new-bucket", Vec::new(), doc);
    assert_eq!(dispatched(&create(vec![])), Ok(TargetKind::Bucket));
    for doc in [vec![0], vec![1], vec![2], vec![1, 1], vec![0; 6]] {
        assert_eq!(
            dispatched(&create(doc.clone())),
            Err("Unexpected"),
            "{doc:?}"
        );
    }
    // the answer
    let done = |lock: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Bucket(BucketDone {
                document: Vec::new(),
                limits_generation: 0,
                bucket: vec![0x66; 16],
                commit_id: vec![0x77; 16],
                grant_id: Vec::new(),
                object_lock: lock,
            })),
        }),
        audit: audit_none(),
    };
    for lock in [vec![], vec![0; 6], vec![2, 2, 0, 0, 0, 5]] {
        assert!(
            validate_completed(&done(lock.clone()), TargetKind::Bucket, &[]).is_ok(),
            "{lock:?}"
        );
    }
    for lock in [vec![0; 5], vec![9, 1, 0, 0, 0, 1]] {
        assert_eq!(
            validate_completed(&done(lock.clone()), TargetKind::Bucket, &[])
                .map_err(ExecError::name),
            Err("Inconsistent"),
            "{lock:?}"
        );
    }
}

/// WP-D2-05 task 2 PR-2: a CREATE_GRANT names its bucket and a 32-byte `release_digest`, a REVOKE_GRANT its bucket and
/// a 16-byte `grant_id`; their Dispatch's `op` is S3OperationId 56 or 57. PRESERVE: both. DENY: CREATE_GRANT with no,
/// a 31- or a 33-byte digest, or with a `grant_id`; REVOKE_GRANT with no, a zero or a 15-byte grant, or with a digest;
/// either with a name, a document, a zero bucket or the other's code; and a grant field on every other bucket op. The
/// minted grant in `BucketDone` is a 16-byte ID when present.
#[test]
fn bucket_grant_targets_both_halves() {
    let target = |op: u32, code: u16, digest: Vec<u8>, grant: Vec<u8>| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            op,
            name: Vec::new(),
            bucket: vec![0x66; 16],
            document: Vec::new(),
            release_digest: digest,
            grant_id: grant,
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let (create, revoke) = (BUCKET_OPERATION_CREATE_GRANT, BUCKET_OPERATION_REVOKE_GRANT);
    assert_eq!((create, revoke), (56, 57));
    let digest = || vec![0xD1; 32];
    let grant = || vec![0xD8; 16];
    // PRESERVE: each with exactly its own argument
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE_GRANT, create, digest(), vec![])),
        Ok(TargetKind::Bucket)
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_REVOKE_GRANT, revoke, vec![], grant())),
        Ok(TargetKind::Bucket)
    );
    // DENY: CREATE_GRANT's digest is required and exactly 32 bytes; a grant ID is refused
    for d in [vec![], vec![0xD1; 31], vec![0xD1; 33]] {
        assert_eq!(
            dispatched(&target(BUCKET_OP_CREATE_GRANT, create, d.clone(), vec![])),
            Err("Length"),
            "{} bytes",
            d.len()
        );
    }
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE_GRANT, create, digest(), grant())),
        Err("Unexpected")
    );
    // DENY: REVOKE_GRANT's grant is required, a 16-byte non-zero ID; a digest is refused
    for g in [vec![], vec![0; 16], vec![0xD8; 15]] {
        assert_eq!(
            dispatched(&target(BUCKET_OP_REVOKE_GRANT, revoke, vec![], g.clone())),
            Err("BadId"),
            "{g:?}"
        );
    }
    assert_eq!(
        dispatched(&target(BUCKET_OP_REVOKE_GRANT, revoke, digest(), grant())),
        Err("Unexpected")
    );
    // DENY: a name, a document, a zero bucket, the other op's code
    let mut named = target(BUCKET_OP_CREATE_GRANT, create, digest(), vec![]);
    if let Some(target_identity::Kind::Bucket(b)) = dmut(&mut named)
        .target
        .as_mut()
        .and_then(|t| t.kind.as_mut())
    {
        b.name = b"abc".to_vec();
    }
    assert_eq!(dispatched(&named), Err("Unexpected"));
    let mut doc = target(BUCKET_OP_REVOKE_GRANT, revoke, vec![], grant());
    if let Some(target_identity::Kind::Bucket(b)) =
        dmut(&mut doc).target.as_mut().and_then(|t| t.kind.as_mut())
    {
        b.document = vec![2];
    }
    assert_eq!(dispatched(&doc), Err("Unexpected"));
    let mut zero = target(BUCKET_OP_REVOKE_GRANT, revoke, vec![], grant());
    if let Some(target_identity::Kind::Bucket(b)) = dmut(&mut zero)
        .target
        .as_mut()
        .and_then(|t| t.kind.as_mut())
    {
        b.bucket = vec![0; 16];
    }
    assert_eq!(dispatched(&zero), Err("BadId"));
    assert_eq!(
        dispatched(&target(BUCKET_OP_CREATE_GRANT, revoke, digest(), vec![])),
        Err("Inconsistent")
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_REVOKE_GRANT, create, vec![], grant())),
        Err("Inconsistent")
    );
    // DENY: a grant field on another bucket op (DeleteBucket, DeleteBucketPolicy)
    for (op, code) in [
        (BUCKET_OP_DELETE, BUCKET_OPERATION_DELETE),
        (BUCKET_OP_DELETE_POLICY, BUCKET_OPERATION_DELETE_POLICY),
    ] {
        assert_eq!(
            dispatched(&target(op, code, digest(), vec![])),
            Err("Unexpected"),
            "a digest on op {op}"
        );
        assert_eq!(
            dispatched(&target(op, code, vec![], grant())),
            Err("Unexpected"),
            "a grant on op {op}"
        );
    }
    // the answer: BucketDone's minted grant, a 16-byte non-zero ID when present
    let done = |g: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Bucket(BucketDone {
                bucket: vec![0x66; 16],
                commit_id: vec![0x77; 16],
                grant_id: g,
                document: Vec::new(),
                limits_generation: 0,
                object_lock: Vec::new(),
            })),
        }),
        audit: audit_none(),
    };
    assert!(validate_completed(&done(grant()), TargetKind::Bucket, &[]).is_ok());
    assert!(validate_completed(&done(vec![]), TargetKind::Bucket, &[]).is_ok());
    for g in [vec![0; 16], vec![0xD8; 15], vec![0xD8; 17]] {
        assert_eq!(
            validate_completed(&done(g.clone()), TargetKind::Bucket, &[]).map_err(ExecError::name),
            Err("BadId"),
            "{g:?}"
        );
    }
}

/// S3.9 1b: `BucketTarget` tags 10 (`grant_source_bucket`) and 11 (`grant_grantee`). PRESERVE: a CREATE_GRANT with
/// neither, with both, and with each alone (16-byte IDs). DENY: either of 15 or 17 bytes or all-zero on a CREATE_GRANT
/// (`BadId`), and either on every other bucket op, a REVOKE_GRANT included (`Unexpected`).
#[test]
fn bucket_grant_source_and_grantee_both_halves() {
    let target = |op: u32, code: u16, source: Vec<u8>, grantee: Vec<u8>| {
        let (digest, grant) = if op == BUCKET_OP_CREATE_GRANT {
            (vec![0xD1; 32], Vec::new())
        } else if op == BUCKET_OP_REVOKE_GRANT {
            (Vec::new(), vec![0xD8; 16])
        } else {
            (Vec::new(), Vec::new())
        };
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            op,
            name: Vec::new(),
            bucket: vec![0x66; 16],
            document: Vec::new(),
            release_digest: digest,
            grant_id: grant,
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: source,
            grant_grantee: grantee,
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let create = BUCKET_OPERATION_CREATE_GRANT;
    let (src, who) = (|| vec![0x41; 16], || vec![0x50; 16]);
    for (s, g) in [
        (vec![], vec![]),
        (src(), who()),
        (src(), vec![]),
        (vec![], who()),
    ] {
        assert_eq!(
            dispatched(&target(
                BUCKET_OP_CREATE_GRANT,
                create,
                s.clone(),
                g.clone()
            )),
            Ok(TargetKind::Bucket),
            "{s:?} {g:?}"
        );
    }
    for bad in [vec![0x41; 15], vec![0x41; 17], vec![0; 16]] {
        assert_eq!(
            dispatched(&target(BUCKET_OP_CREATE_GRANT, create, bad.clone(), who())),
            Err("BadId"),
            "source {bad:?}"
        );
        assert_eq!(
            dispatched(&target(BUCKET_OP_CREATE_GRANT, create, src(), bad.clone())),
            Err("BadId"),
            "grantee {bad:?}"
        );
    }
    for (op, code) in [
        (BUCKET_OP_REVOKE_GRANT, BUCKET_OPERATION_REVOKE_GRANT),
        (BUCKET_OP_DELETE, BUCKET_OPERATION_DELETE),
        (BUCKET_OP_DELETE_POLICY, BUCKET_OPERATION_DELETE_POLICY),
    ] {
        assert_eq!(
            dispatched(&target(op, code, src(), vec![])),
            Err("Unexpected"),
            "a source bucket on op {op}"
        );
        assert_eq!(
            dispatched(&target(op, code, vec![], who())),
            Err("Unexpected"),
            "a grantee on op {op}"
        );
    }
}

/// SEAM-21 slice 1 (pilot ops 8 and 9, Dispatch op 63 and 64): GET_LIMITS names its bucket alone, PUT_LIMITS its bucket,
/// a 1..=4,096-byte change and its expected generation (0 allowed). PRESERVE: both, with generation 0 and 7. DENY:
/// GET_LIMITS with a document or an expected generation, PUT_LIMITS with no or a 4,097-byte document, a name or a zero
/// bucket, the other op's code, an expected generation on another bucket op. The answer: a view with no commit, a
/// write's commit; a view with a commit or a grant, an oversize view, and a write with no commit are refused.
#[test]
fn bucket_limits_targets_both_halves() {
    let target = |op: u32, code: u16, doc: Vec<u8>, generation: u64| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            object_lock_enabled: false,
            grant_delete: false,
            op,
            name: Vec::new(),
            bucket: vec![0x66; 16],
            document: doc,
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            expected_generation: generation,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        dmut(&mut e).op = code.to_be_bytes().to_vec();
        e
    };
    let (get, put) = (BUCKET_OPERATION_GET_LIMITS, BUCKET_OPERATION_PUT_LIMITS);
    assert_eq!((get, put), (63, 64));
    let change = || br#"{"unset":["request_rate"]}"#.to_vec();
    // PRESERVE
    assert_eq!(
        dispatched(&target(BUCKET_OP_GET_LIMITS, get, vec![], 0)),
        Ok(TargetKind::Bucket)
    );
    for g in [0, 7] {
        assert_eq!(
            dispatched(&target(BUCKET_OP_PUT_LIMITS, put, change(), g)),
            Ok(TargetKind::Bucket),
            "generation {g}"
        );
    }
    assert_eq!(
        dispatched(&target(
            BUCKET_OP_PUT_LIMITS,
            put,
            vec![b' '; MAX_LIMITS_CHANGE],
            0
        )),
        Ok(TargetKind::Bucket)
    );
    // DENY: GET_LIMITS carries nothing but its bucket
    assert_eq!(
        dispatched(&target(BUCKET_OP_GET_LIMITS, get, change(), 0)),
        Err("Unexpected")
    );
    assert_eq!(
        dispatched(&target(BUCKET_OP_GET_LIMITS, get, vec![], 1)),
        Err("Unexpected")
    );
    // DENY: PUT_LIMITS needs a bounded change
    for d in [vec![], vec![b' '; MAX_LIMITS_CHANGE + 1]] {
        assert_eq!(
            dispatched(&target(BUCKET_OP_PUT_LIMITS, put, d.clone(), 0)),
            Err("Length"),
            "{} bytes",
            d.len()
        );
    }
    // DENY: a name, a zero bucket, the other op's code
    for op in [BUCKET_OP_GET_LIMITS, BUCKET_OP_PUT_LIMITS] {
        let code = if op == BUCKET_OP_GET_LIMITS { get } else { put };
        let doc = if op == BUCKET_OP_GET_LIMITS {
            vec![]
        } else {
            change()
        };
        let mut named = target(op, code, doc.clone(), 0);
        let mut zero = target(op, code, doc.clone(), 0);
        for (e, f) in [(&mut named, 0), (&mut zero, 1)] {
            if let Some(target_identity::Kind::Bucket(b)) =
                dmut(e).target.as_mut().and_then(|t| t.kind.as_mut())
            {
                if f == 0 {
                    b.name = b"abc".to_vec();
                } else {
                    b.bucket = vec![0; 16];
                }
            }
        }
        assert_eq!(dispatched(&named), Err("Unexpected"), "op {op}");
        assert_eq!(dispatched(&zero), Err("BadId"), "op {op}");
        let other = if op == BUCKET_OP_GET_LIMITS { put } else { get };
        assert_eq!(
            dispatched(&target(op, other, doc, 0)),
            Err("Inconsistent"),
            "op {op}"
        );
    }
    // DENY: an expected generation on another bucket op
    assert_eq!(
        dispatched(&target(
            BUCKET_OP_DELETE,
            BUCKET_OPERATION_DELETE,
            vec![],
            1
        )),
        Err("Unexpected")
    );
    // the answer
    let done = |doc: Vec<u8>, commit: Vec<u8>, grant: Vec<u8>, g: u64| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Bucket(BucketDone {
                object_lock: Vec::new(),
                bucket: vec![0x66; 16],
                commit_id: commit,
                grant_id: grant,
                document: doc,
                limits_generation: g,
            })),
        }),
        audit: audit_none(),
    };
    let check =
        |c: Completed| validate_completed(&c, TargetKind::Bucket, &[]).map_err(ExecError::name);
    let view = || br#"{"scope":"bucket"}"#.to_vec();
    // PRESERVE: the read's view (generation 0 or later) with no commit; the write's commit and new generation
    assert_eq!(check(done(view(), vec![], vec![], 0)), Ok(()));
    assert_eq!(check(done(view(), vec![], vec![], 3)), Ok(()));
    assert_eq!(check(done(vec![], vec![0x77; 16], vec![], 4)), Ok(()));
    assert_eq!(
        check(done(vec![b' '; MAX_LIMITS_VIEW], vec![], vec![], 0)),
        Ok(())
    );
    // DENY
    assert_eq!(
        check(done(view(), vec![0x77; 16], vec![], 0)),
        Err("Unexpected")
    );
    assert_eq!(
        check(done(view(), vec![], vec![0xD8; 16], 0)),
        Err("Unexpected")
    );
    assert_eq!(
        check(done(vec![b' '; MAX_LIMITS_VIEW + 1], vec![], vec![], 0)),
        Err("Length")
    );
    assert_eq!(check(done(vec![], vec![], vec![], 4)), Err("BadId"));
}

/// Bucket ops: CreateBucket and DeleteBucket are `TargetIdentity` field 9, unary. PRESERVE: a CREATE naming a 3- and a
/// 63-byte name and a DELETE naming a bucket dispatch as `TargetKind::Bucket`, and `Bucket` answers it. DENY: op 0 and
/// 3, a 2- or 64-byte name, a CREATE that also names a bucket, a DELETE with a zero bucket or a name, any `Accepted`, a
/// zero minted bucket or commit, and a `Meta` answer.
#[test]
fn bucket_target_both_halves() {
    let bucket = |op: u32, name: &[u8], id: Vec<u8>| {
        let mut e = with_target(target_identity::Kind::Bucket(BucketTarget {
            op,
            name: name.to_vec(),
            bucket: id,
            document: Vec::new(),
            release_digest: Vec::new(),
            grant_id: Vec::new(),
            expected_generation: 0,
            object_lock_enabled: false,
            grant_delete: false,
            grant_source_bucket: Vec::new(),
            grant_grantee: Vec::new(),
        }));
        // the op is the target's S3OperationId (CreateBucket 2, DeleteBucket 3)
        dmut(&mut e).op = if op == BUCKET_OP_DELETE {
            BUCKET_OPERATION_DELETE.to_be_bytes().to_vec()
        } else {
            BUCKET_OPERATION_CREATE.to_be_bytes().to_vec()
        };
        e
    };
    for name in [&b"abc"[..], &[b'a'; 63][..]] {
        assert_eq!(
            dispatched(&bucket(BUCKET_OP_CREATE, name, vec![])),
            Ok(TargetKind::Bucket)
        );
    }
    assert_eq!(
        dispatched(&bucket(BUCKET_OP_DELETE, b"", vec![0x66; 16])),
        Ok(TargetKind::Bucket)
    );
    // 0 and the first op no release assigns (5 is PUT_VERSIONING since S4.6 slice 1; 6 and 7 the destination-grant
    // writes since WP-D2-05 task 2 PR-2; 8 and 9 the bucket-limits read and write since SEAM-21 slice 1; 10 and 11 the
    // Object Lock configuration since S4.6 Object Lock slice 2)
    for op in [0, 12] {
        assert_eq!(
            dispatched(&bucket(op, b"new-bucket", vec![])),
            Err("BadCode"),
            "op {op}"
        );
    }
    for name in [&b"ab"[..], &[b'a'; 64][..]] {
        assert_eq!(
            dispatched(&bucket(BUCKET_OP_CREATE, name, vec![])),
            Err("Length")
        );
    }
    assert_eq!(
        dispatched(&bucket(BUCKET_OP_CREATE, b"new-bucket", vec![0x66; 16])),
        Err("Unexpected")
    );
    assert_eq!(
        dispatched(&bucket(BUCKET_OP_DELETE, b"", vec![0; 16])),
        Err("BadId")
    );
    assert_eq!(
        dispatched(&bucket(BUCKET_OP_DELETE, b"new-bucket", vec![0x66; 16])),
        Err("Unexpected")
    );
    // the op names another operation than the target: a CREATE carrying DeleteBucket's code, or a normalized form
    let mut e = bucket(BUCKET_OP_CREATE, b"new-bucket", vec![]);
    dmut(&mut e).op = BUCKET_OPERATION_DELETE.to_be_bytes().to_vec();
    assert_eq!(dispatched(&e), Err("Inconsistent"));
    dmut(&mut e).op = vec![1; 40];
    assert_eq!(dispatched(&e), Err("Inconsistent"));
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Bucket, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    let done = |id: Vec<u8>, commit: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Bucket(BucketDone {
                bucket: id,
                commit_id: commit,
                grant_id: Vec::new(),
                document: Vec::new(),
                limits_generation: 0,
                object_lock: Vec::new(),
            })),
        }),
        audit: audit_none(),
    };
    assert!(
        validate_completed(
            &done(vec![0x66; 16], vec![0x77; 16]),
            TargetKind::Bucket,
            &[]
        )
        .is_ok()
    );
    assert_eq!(
        validate_completed(&done(vec![0; 16], vec![0x77; 16]), TargetKind::Bucket, &[])
            .map_err(ExecError::name),
        Err("BadId")
    );
    assert_eq!(
        validate_completed(&done(vec![0x66; 16], vec![]), TargetKind::Bucket, &[])
            .map_err(ExecError::name),
        Err("BadId")
    );
    let meta = Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Meta(MetaDone {
                upload_id: vec![0xAB; 16],
            })),
        }),
        audit: audit_none(),
    };
    assert_eq!(
        validate_completed(&meta, TargetKind::Bucket, &[]).map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

/// S1.14 task 3: CreateTenantPrincipal is `TargetIdentity` field 10, unary. PRESERVE: a CREATE whose Dispatch op is
/// 55 dispatches as `TargetKind::Principal`, and a `PrincipalDone` with a 16-byte principal and commit, an `NX` access
/// key ID and a 30-byte secret answers it; its `Debug` shows lengths only. DENY: op 0 and 2, a Dispatch op of
/// CreateBucket's code or a normalized form, any `Accepted`, a 29- or 31-byte secret, an access key ID of another
/// length or alphabet, a zero principal or commit, a `Bucket` answer, and a `Principal` answer to a Bucket dispatch.
#[test]
fn principal_target_both_halves() {
    // the contract's literals, never the constants under test
    let principal = |op: u32| {
        let mut e = with_target(target_identity::Kind::Principal(PrincipalTarget { op }));
        dmut(&mut e).op = 55u16.to_be_bytes().to_vec();
        e
    };
    assert_eq!(
        dispatched(&principal(PRINCIPAL_OP_CREATE)),
        Ok(TargetKind::Principal)
    );
    for op in [0, 2] {
        assert_eq!(dispatched(&principal(op)), Err("BadCode"), "op {op}");
    }
    let mut e = principal(PRINCIPAL_OP_CREATE);
    dmut(&mut e).op = BUCKET_OPERATION_CREATE.to_be_bytes().to_vec();
    assert_eq!(dispatched(&e), Err("Inconsistent"));
    dmut(&mut e).op = vec![1; 40];
    assert_eq!(dispatched(&e), Err("Inconsistent"));
    assert_eq!(
        validate_accepted(&accepted(TargetKind::Put), TargetKind::Principal, &scope())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
    const AKID: &[u8] = b"NXABCDEFGHIJKLMNOP27";
    let done = |p: Vec<u8>, akid: &[u8], secret: Vec<u8>, commit: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Principal(PrincipalDone {
                principal_id: p,
                access_key_id: akid.to_vec(),
                secret,
                commit_id: commit,
            })),
        }),
        audit: audit_none(),
    };
    let ok = done(vec![0x61; 16], AKID, vec![0x5E; 30], vec![0x77; 16]);
    assert!(validate_completed(&ok, TargetKind::Principal, &[]).is_ok());
    // SEAM-08 INV-RPC-19: Debug never shows the access key ID or a secret byte
    let shown = format!("{ok:?}");
    assert!(
        !shown.contains("NXABC") && !shown.contains("94, 94") && shown.contains("secret_len: 30"),
        "{shown}"
    );
    let refused =
        |c: Completed, k: TargetKind| validate_completed(&c, k, &[]).map_err(ExecError::name);
    for (c, want) in [
        (
            done(vec![0x61; 16], AKID, vec![0x5E; 29], vec![0x77; 16]),
            "Length",
        ),
        (
            done(vec![0x61; 16], AKID, vec![0x5E; 31], vec![0x77; 16]),
            "Length",
        ),
        (
            done(
                vec![0x61; 16],
                b"NXABCDEFGHIJKLMNOP2",
                vec![0x5E; 30],
                vec![0x77; 16],
            ),
            "Length",
        ),
        (
            done(
                vec![0x61; 16],
                b"AKIDEFGHIJKLMNOP2345",
                vec![0x5E; 30],
                vec![0x77; 16],
            ),
            "Inconsistent",
        ),
        (
            done(
                vec![0x61; 16],
                b"NXabcdefghijklmnop27",
                vec![0x5E; 30],
                vec![0x77; 16],
            ),
            "Inconsistent",
        ),
        (
            done(
                vec![0x61; 16],
                b"NXABCDEFGHIJKLMNOP18",
                vec![0x5E; 30],
                vec![0x77; 16],
            ),
            "Inconsistent",
        ),
        (
            done(vec![0; 16], AKID, vec![0x5E; 30], vec![0x77; 16]),
            "BadId",
        ),
        (done(vec![0x61; 16], AKID, vec![0x5E; 30], vec![]), "BadId"),
    ] {
        assert_eq!(refused(c, TargetKind::Principal), Err(want));
    }
    let bucket_done = Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Bucket(BucketDone {
                bucket: vec![0x66; 16],
                commit_id: vec![0x77; 16],
                grant_id: Vec::new(),
                document: Vec::new(),
                limits_generation: 0,
                object_lock: Vec::new(),
            })),
        }),
        audit: audit_none(),
    };
    assert_eq!(
        refused(bucket_done, TargetKind::Principal),
        Err("BodyMismatch")
    );
    assert_eq!(refused(ok, TargetKind::Bucket), Err("BodyMismatch"));
}

/// `Dispatch.policy_guards` (0.14, §3.28 "The policy guard set"). The bounds are the contract's literals (32 pairs,
/// 33,668 bytes), never the constants under test.
#[test]
fn dispatch_policy_guards_both_halves() {
    fn with(guards: Vec<u8>) -> Envelope {
        let mut e = put();
        dmut(&mut e).policy_guards = guards;
        e
    }
    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }
    let owner = guard_set(owner_pairs());
    let max = guard_set((0..32).map(|i| folder(i, 1 + i)).collect());
    assert_eq!(max.len(), 33_668, "4 + 32 * 1,052");
    // PRESERVE: the owner set, one pair, and the bound itself (32 pairs, 33,668 bytes) are accepted
    for (what, g) in [
        ("the five-pair owner set", owner.clone()),
        (
            "one NsPolicy pair",
            guard_set(vec![pair(0x0001, &0u16.to_be_bytes(), 1)]),
        ),
        ("32 Folder pairs, 33,668 bytes", max.clone()),
    ] {
        assert!(
            matches!(
                validate_envelope(&with(g), negotiated()),
                Ok(ExecRequest::Dispatch(_, TargetKind::Put))
            ),
            "{what}"
        );
    }
    // PRESERVE: the carried bytes are exactly guard_digest's input. The hand encoder above agrees with the independent
    // reference (tools/fixture-ref/nvrpc_exec.py OWNER_GUARDS); SEAM-02's decode re-encodes the carried bytes byte for
    // byte; and their SHA-256 prefix is the one the reference computes with Python's hashlib.
    assert_eq!(
        hex(&owner),
        "00000005000100030000000200000001000266666666666666666666666666666666000000000000000700048c8c8c8c\
         8c8c8c8c8c8c8c8c8c8c8c8c000001000000000200059a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a0000000000000005\
         00060000000000000009"
    );
    for carried in [&owner, &max] {
        let set = <nv_stx_types::PolicyGuardSet as nv_stx_types::Cbe>::from_cbe_slice(carried)
            .expect("the carried set decodes");
        assert_eq!(&nv_stx_types::Cbe::to_cbe_vec(&set), carried);
    }
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &owner);
    assert_eq!(
        hex(&digest.as_ref()[..16]),
        "cf1c1b301302ba8ed504526d7f2ee7c5"
    );
    // DENY: each single defect, with its §3.28 refusal
    let mut over = max.clone();
    over.push(0);
    assert_eq!(over.len(), 33_669);
    let mut trailing = owner.clone();
    trailing.push(0);
    let ns = || pair(0x0001, &3u16.to_be_bytes(), 1);
    let length = ExecError::Length {
        field: "policy_guards",
    };
    let malformed = ExecError::Malformed {
        field: "policy_guards",
    };
    let kind = |code| ExecError::BadCode {
        field: "policy_guards.kind",
        code,
    };
    for (what, g, want) in [
        ("absent (empty)", vec![], length),
        ("count 0", set_of(&[]), length),
        (
            "33 pairs",
            guard_set(
                (0..33u8)
                    .map(|i| pair(0x0002, &[0x40 + i; 16], 1))
                    .collect(),
            ),
            length,
        ),
        ("33,669 bytes", over, length),
        // (revision 2) the count is read and bounded before the strict decode: a count of 1,025 over a one-pair body
        // is `Length`, never the decoder's `Malformed`; fewer than 4 bytes has no count and is `Malformed`
        (
            "count 1,025 with a one-pair body",
            [1025u32.to_be_bytes().to_vec(), ns()].concat(),
            length,
        ),
        ("3 bytes, no count", vec![0, 0, 0], malformed),
        (
            "generation 0 (an Absent read)",
            guard_set(vec![ns(), pair(0x0006, &[], 0)]),
            malformed,
        ),
        ("unsorted", set_of(&[pair(0x0006, &[], 9), ns()]), malformed),
        (
            "one key with two generations",
            guard_set(vec![ns(), pair(0x0001, &3u16.to_be_bytes(), 2)]),
            malformed,
        ),
        (
            "unknown variant 0x000B",
            guard_set(vec![ns(), pair(0x000B, &[], 1)]),
            malformed,
        ),
        ("trailing byte", trailing, malformed),
        (
            "SystemMirror 0x0007",
            guard_set(vec![ns(), pair(0x0007, &[], 1)]),
            kind(7),
        ),
        (
            "System 0x000A",
            guard_set(vec![ns(), pair(0x000A, &[], 1)]),
            kind(10),
        ),
    ] {
        let r = validate_envelope(&with(g), negotiated()).expect_err(what);
        assert_eq!(r, want, "{what}");
        assert_eq!(r.status(), RpcStatus::ProtocolViolation, "{what}");
    }
}

#[test]
fn transport_plans() {
    type M = fn(&mut TransportPlan);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str, RpcStatus)] = &[
        ("kind 0", |p| p.kind = 0, "BadCode", RpcStatus::ProtocolViolation),
        ("kind unknown", |p| p.kind = 0x0B, "BadCode", RpcStatus::ProtocolViolation),
        ("rdma: no silent substitute", |p| { p.kind = 0x02; p.protection = 0x02 }, "TransportUnsupported", RpcStatus::TransportUnavailable),
        ("tcp compat", |p| { p.kind = 0x05; p.protection = 0x05 }, "TransportUnsupported", RpcStatus::TransportUnavailable),
        ("protection 0", |p| p.protection = 0, "BadCode", RpcStatus::ProtocolViolation),
        ("local with plaintext fabric", |p| p.protection = 0x02, "Inconsistent", RpcStatus::ProtocolViolation),
        ("suite without encryption", |p| p.suite = 1, "Inconsistent", RpcStatus::ProtocolViolation),
        ("window not power of two", |p| p.window_size = 3 << 18, "BadCode", RpcStatus::ProtocolViolation),
        ("window below 64 KiB", |p| p.window_size = 32 * 1024, "BadCode", RpcStatus::ProtocolViolation),
        ("window above 16 MiB", |p| p.window_size = 32 << 20, "BadCode", RpcStatus::ProtocolViolation),
        ("credits 0", |p| p.initial_window_credits = 0, "BadCode", RpcStatus::ProtocolViolation),
        ("credits above u16", |p| p.initial_window_credits = 65_536, "BadCode", RpcStatus::ProtocolViolation),
        ("class outside 0x04", |p| p.class = 0x0301, "BadCode", RpcStatus::ProtocolViolation),
        // alg 2 is CRC-32C since bit 18; 3 is the first unknown one
        ("digest unknown", |p| p.digest_alg = 3, "BadCode", RpcStatus::ProtocolViolation),
        ("release token on put", |p| p.release_token = vec![1], "Unexpected", RpcStatus::ProtocolViolation),
    ];
    for (what, m, name, status) in deny {
        let mut p = plan(false);
        m(&mut p);
        let r = validate_plan(&p, TargetKind::Put).expect_err(what);
        assert_eq!((r.name(), r.status()), (*name, *status), "{what}");
    }
    assert!(validate_plan(&plan(false), TargetKind::Put).is_ok());
    assert!(validate_plan(&plan(true), TargetKind::Read).is_ok());
    for w in [MIN_WINDOW, MAX_WINDOW] {
        let mut p = plan(false);
        p.window_size = w;
        assert!(validate_plan(&p, TargetKind::Put).is_ok(), "window {w}");
    }
    let mut p = plan(true);
    p.release_token.clear();
    assert_eq!(
        validate_plan(&p, TargetKind::Read).map_err(ExecError::name),
        Err("Length")
    );
}

#[test]
fn reserve_reconcile_and_grants() {
    let rc = |op_class, ns: &[u8]| {
        envelope(
            Body::ReserveCredits(ReserveCredits {
                op_class,
                est_bytes: 0,
                est_cpu_us: 0,
                namespace: ns.to_vec(),
            }),
            method::RESERVE_CREDITS,
        )
    };
    refuse(&rc(0, &NS), "BadCode", RpcStatus::ProtocolViolation);
    refuse(&rc(4, &NS), "BadCode", RpcStatus::ProtocolViolation);
    refuse(
        &rc(1, &[0x23; 16]),
        "NamespaceMismatch",
        RpcStatus::NamespaceMismatch,
    );
    for c in 1..=3 {
        assert!(validate_envelope(&rc(c, &NS), negotiated()).is_ok());
    }
    let rel = envelope(
        Body::ReleaseCredits(ReleaseCredits { grant_id: 0 }),
        method::RELEASE_CREDITS,
    );
    refuse(&rel, "Zero", RpcStatus::ProtocolViolation);
    let mut rec = envelope(
        Body::Reconcile(Reconcile {
            commit_id: COMMIT.to_vec(),
            fence_if_unpublished: true,
            ..Reconcile::default()
        }),
        method::RECONCILE,
    );
    refuse(&rec, "BadId", RpcStatus::ProtocolViolation); // ids.commit_id absent
    if let Some(i) = rec.ids.as_mut() {
        i.commit_id = vec![0xC1; 16];
    }
    refuse(&rec, "Inconsistent", RpcStatus::ProtocolViolation);
    let g = CreditGrant {
        grant_id: 1,
        credits: 1,
        staging_bytes: 0,
        ttl_ms: 1,
    };
    assert!(validate_credit_grant(&g).is_ok());
    for (m, f) in [
        (CreditGrant { grant_id: 0, ..g }, "grant_id"),
        (CreditGrant { credits: 0, ..g }, "credits"),
        (CreditGrant { ttl_ms: 0, ..g }, "ttl_ms"),
    ] {
        assert_eq!(validate_credit_grant(&m), Err(ExecError::Zero { field: f }));
    }
}

fn exec_ref() -> ExecutionRef {
    ExecutionRef {
        worker: vec![0x99; 16],
        instance_generation: 3,
        execution_generation: 41,
    }
}

fn accepted(kind: TargetKind) -> Accepted {
    Accepted {
        exec: Some(exec_ref()),
        commit_id: if kind == TargetKind::Put {
            COMMIT.to_vec()
        } else {
            vec![]
        },
        windows: if kind == TargetKind::Put {
            (0..8)
                .map(|s| WindowGrantEntry {
                    window_seq: s,
                    remote_window: vec![],
                })
                .collect()
        } else {
            vec![]
        },
        head: (kind == TargetKind::Read).then(|| HeadConfirm {
            internal_generation: vec![0x77; 16],
            length: 10,
            representation: vec![1],
            etag: b"\"5d41402abc4b2a76b9719d911017c592\"".to_vec(),
            ..HeadConfirm::default()
        }),
        payload_bind: Some(PayloadChannelToken {
            namespace: NS.to_vec(),
            token: vec![0xBB; 32],
            ttl_ms: 10_000,
        }),
        served_inline: false,
        first_granted_seq: 0,
    }
}

#[test]
fn accepted_both_halves() {
    let s = scope();
    for k in [TargetKind::Put, TargetKind::Read] {
        assert!(validate_accepted(&accepted(k), k, &s).is_ok(), "{k:?}");
    }
    type M = fn(&mut Accepted);
    #[rustfmt::skip]
    let put_deny: &[(&str, M, &str)] = &[
        ("no exec", |a| a.exec = None, "Missing"),
        ("execution generation 0", |a| a.exec.as_mut().expect("e").execution_generation = 0, "Zero"),
        ("zero worker", |a| a.exec.as_mut().expect("e").worker = vec![0; 16], "BadId"),
        ("no commit id", |a| a.commit_id.clear(), "BadId"),
        ("head on put", |a| a.head = accepted(TargetKind::Read).head, "Unexpected"),
        ("duplicate window", |a| a.windows[1].window_seq = 0, "Inconsistent"),
        ("remote window on local", |a| a.windows[0].remote_window = vec![1], "Unexpected"),
        ("no token", |a| a.payload_bind = None, "Missing"),
        ("token for another namespace", |a| a.payload_bind.as_mut().expect("t").namespace = vec![0x23; 16], "NamespaceMismatch"),
        ("short token", |a| a.payload_bind.as_mut().expect("t").token = vec![1; 31], "Length"),
        ("ttl 0", |a| a.payload_bind.as_mut().expect("t").ttl_ms = 0, "BadCode"),
        ("ttl over 10 s", |a| a.payload_bind.as_mut().expect("t").ttl_ms = 10_001, "BadCode"),
        ("served inline on put", |a| a.served_inline = true, "Unexpected"),
    ];
    for (what, m, name) in put_deny {
        let mut a = accepted(TargetKind::Put);
        m(&mut a);
        let r = validate_accepted(&a, TargetKind::Put, &s).expect_err(what);
        assert_eq!(r.name(), *name, "{what}: {r:?}");
    }
    #[rustfmt::skip]
    let read_deny: &[(&str, M, &str)] = &[
        ("no head", |a| a.head = None, "Missing"),
        ("commit id on read", |a| a.commit_id = COMMIT.to_vec(), "Unexpected"),
        ("windows on read", |a| a.windows = accepted(TargetKind::Put).windows, "Unexpected"),
        ("etag over 64 bytes", |a| a.head.as_mut().expect("h").etag = vec![b'e'; MAX_ETAG + 1], "Length"),
        ("zero generation", |a| a.head.as_mut().expect("h").internal_generation = vec![0; 16], "BadId"),
    ];
    for (what, m, name) in read_deny {
        let mut a = accepted(TargetKind::Read);
        m(&mut a);
        let r = validate_accepted(&a, TargetKind::Read, &s).expect_err(what);
        assert_eq!(r.name(), *name, "{what}: {r:?}");
    }
    // (pilot, goal 1) the worker's GET engine confirms the generation and length with no ETag of its own yet
    let mut a = accepted(TargetKind::Read);
    a.head.as_mut().expect("h").etag.clear();
    assert!(validate_accepted(&a, TargetKind::Read, &s).is_ok());
    // operator q44 R-E, the size band: a GET outside RELAY_BAND is announced inline
    let mut a = accepted(TargetKind::Read);
    a.served_inline = true;
    assert!(validate_accepted(&a, TargetKind::Read, &s).is_ok());
}

/// `HeadConfirm.user_metadata` (field 9), the stored `x-amz-meta-*` the lb renders: ALLOW ascending names within
/// SEAM-03 R3 (2,048 bytes of names plus values, exactly at the bound too); DENY an empty name, a repeated or
/// descending name, and one byte over the bound, each before the lb renders anything.
#[test]
fn head_confirm_tag_count_both_halves() {
    // S4.6, HeadConfirm 10: ALLOW 0 and 10; DENY 11, before the lb renders x-amz-tagging-count
    let s = scope();
    let with = |n: u32| {
        let mut a = accepted(TargetKind::Read);
        a.head.as_mut().expect("h").tag_count = n;
        validate_accepted(&a, TargetKind::Read, &s)
    };
    assert!(with(0).is_ok() && with(10).is_ok());
    assert_eq!(
        with(11).expect_err("eleven"),
        ExecError::Length {
            field: "head.tag_count"
        }
    );
}

#[test]
fn head_confirm_user_metadata_both_halves() {
    let s = scope();
    let with = |md: &[(&[u8], &[u8])]| {
        let mut a = accepted(TargetKind::Read);
        a.head.as_mut().expect("h").user_metadata = md
            .iter()
            .map(|(n, v)| UserMetadataEntry {
                name: n.to_vec(),
                value: v.to_vec(),
            })
            .collect();
        validate_accepted(&a, TargetKind::Read, &s)
    };
    assert!(with(&[(b"camera", b"x100v"), (b"color", b"blue sky")]).is_ok());
    let at_bound = vec![b'v'; MAX_PUT_USER_METADATA - 1];
    assert!(with(&[(b"a", &at_bound)]).is_ok());
    let over = vec![b'v'; MAX_PUT_USER_METADATA];
    for (what, md, name) in [
        ("empty name", vec![(&b""[..], &b"v"[..])], "Length"),
        (
            "repeated name",
            vec![(&b"a"[..], &b"1"[..]), (b"a", b"2")],
            "Malformed",
        ),
        (
            "descending",
            vec![(&b"b"[..], &b"1"[..]), (b"a", b"2")],
            "Malformed",
        ),
        ("over 2 KiB", vec![(&b"a"[..], &over[..])], "Length"),
    ] {
        let r = with(&md).expect_err(what);
        assert_eq!(r.name(), name, "{what}: {r:?}");
    }
}

#[test]
fn window_events() {
    let ev = |e| StreamEvent { event: Some(e) };
    use stream_event::Event;
    let posted = |len, offset| {
        ev(Event::WindowPosted(WindowPosted {
            seq: 0,
            logical_offset: offset,
            len,
            window: vec![],
            crc32c: 0,
        }))
    };
    assert!(validate_event(&posted(1 << 20, 0), 1 << 20).is_ok());
    assert!(validate_event(&posted(1, u64::MAX - 1), 1 << 20).is_ok());
    assert_eq!(
        validate_event(&posted(0, 0), 1 << 20).map_err(ExecError::name),
        Err("Length")
    );
    assert_eq!(
        validate_event(&posted((1 << 20) + 1, 0), 1 << 20).map_err(ExecError::name),
        Err("Length")
    );
    assert_eq!(
        validate_event(&posted(2, u64::MAX), 1 << 20).map_err(ExecError::name),
        Err("Inconsistent")
    );
    let mut w = posted(5, 0);
    if let Some(Event::WindowPosted(p)) = w.event.as_mut() {
        p.window = vec![1];
    }
    assert_eq!(
        validate_event(&w, 1 << 20).map_err(ExecError::name),
        Err("Unexpected")
    );
    // (pilot, goal 1) inline bytes: exactly `len` of them pass
    if let Some(Event::WindowPosted(p)) = w.event.as_mut() {
        p.window = vec![1; 5];
    }
    assert!(validate_event(&w, 1 << 20).is_ok());
    let grant = |g: Vec<u32>| {
        ev(Event::WindowGrant(WindowGrant {
            grants: g
                .into_iter()
                .map(|s| WindowGrantEntry {
                    window_seq: s,
                    remote_window: vec![],
                })
                .collect(),
        }))
    };
    assert!(validate_event(&grant(vec![8, 9]), 1 << 20).is_ok());
    assert_eq!(
        validate_event(&grant(vec![]), 1 << 20).map_err(ExecError::name),
        Err("Length")
    );
    assert_eq!(
        validate_event(&grant(vec![8, 8]), 1 << 20).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert_eq!(
        validate_event(&StreamEvent { event: None }, 1 << 20).map_err(ExecError::name),
        Err("Missing")
    );
}

fn permit() -> FinalValidationPermit {
    FinalValidationPermit {
        permit_id: vec![0xDD; 16],
        tenant: TENANT.to_vec(),
        namespace: NS.to_vec(),
        target: Some(PermitTarget {
            kind: Some(permit_target::Kind::Put(PermitPut {
                commit_id: COMMIT.to_vec(),
            })),
        }),
        exec: Some(exec_ref()),
        actual_len: 5,
        digest: Some(Digest {
            alg: DIGEST_SHA256,
            value: vec![0xEE; 32],
        }),
        content_md5: vec![0x5D; 16],
        checksums: vec![ChecksumValue {
            algorithm: b"CRC32C".to_vec(),
            value: vec![1, 2, 3, 4],
        }],
        validated: 0b11,
        issuer: Some(InstanceRef {
            instance_id: vec![0x12; 16],
            generation: 1,
        }),
        auth: Some(PermitAuth {
            alg: 1,
            key_ref: vec![1; 8],
            value: vec![2; 32],
            key_generation: 1,
        }),
    }
}

/// The session peer, the issuer of `permit()`.
fn peer() -> InstanceRef {
    InstanceRef {
        instance_id: vec![0x12; 16],
        generation: 1,
    }
}

#[test]
fn permit_binding_both_halves() {
    let s = scope();
    let x = exec_ref();
    let i = peer();
    let cx = PermitContext {
        scope: &s,
        exec: &x,
        commit_id: &COMMIT,
        total_len: 5,
        issuer: &i,
        digest_alg: DIGEST_SHA256,
    };
    assert!(validate_permit_binding(&permit(), &cx).is_ok());
    type M = fn(&mut FinalValidationPermit);
    #[rustfmt::skip]
    let deny: &[(&str, M, &str, RpcStatus)] = &[
        ("zero permit id", |p| p.permit_id = vec![0; 16], "BadId", RpcStatus::ProtocolViolation),
        ("other tenant", |p| p.tenant = vec![0x10; 16], "NamespaceMismatch", RpcStatus::NamespaceMismatch),
        ("other namespace", |p| p.namespace = vec![0x23; 16], "NamespaceMismatch", RpcStatus::NamespaceMismatch),
        ("other commit", |p| p.target = Some(PermitTarget { kind: Some(permit_target::Kind::Put(PermitPut { commit_id: vec![0xC1; 16] })) }), "PermitBinding", RpcStatus::PermitMismatch),
        ("unknown target", |p| p.target = Some(PermitTarget { kind: None }), "UnknownVariant", RpcStatus::ProtocolViolation),
        ("stale execution generation", |p| p.exec.as_mut().expect("e").execution_generation = 40, "PermitBinding", RpcStatus::PermitMismatch),
        ("other worker", |p| p.exec.as_mut().expect("e").worker = vec![0x98; 16], "PermitBinding", RpcStatus::PermitMismatch),
        ("length differs from StreamEnd", |p| p.actual_len = 6, "PermitBinding", RpcStatus::PermitMismatch),
        ("digest alg", |p| p.digest.as_mut().expect("d").alg = 3, "BadCode", RpcStatus::ProtocolViolation),
        ("digest 31 bytes", |p| p.digest.as_mut().expect("d").value = vec![1; 31], "Length", RpcStatus::ProtocolViolation),
        ("md5 15 bytes", |p| p.content_md5 = vec![1; 15], "Length", RpcStatus::ProtocolViolation),
        ("9 checksums", |p| p.checksums = vec![p.checksums[0].clone(); 9], "Length", RpcStatus::ProtocolViolation),
        ("non-ascii algorithm", |p| p.checksums[0].algorithm = vec![0xC3, 0xA9], "Length", RpcStatus::ProtocolViolation),
        ("unknown validated bit", |p| p.validated = 0x20, "BadCode", RpcStatus::ProtocolViolation),
        ("no issuer", |p| p.issuer = None, "Missing", RpcStatus::ProtocolViolation),
        ("foreign issuer", |p| p.issuer.as_mut().expect("i").instance_id = vec![0x13; 16], "PermitBinding", RpcStatus::PermitMismatch),
        ("issuer generation + 1", |p| p.issuer.as_mut().expect("i").generation += 1, "PermitBinding", RpcStatus::PermitMismatch),
        ("no auth", |p| p.auth = None, "Missing", RpcStatus::ProtocolViolation),
        ("empty auth", |p| p.auth.as_mut().expect("a").value.clear(), "Length", RpcStatus::ProtocolViolation),
    ];
    for (what, m, name, status) in deny {
        let mut p = permit();
        m(&mut p);
        let r = validate_permit_binding(&p, &cx).expect_err(what);
        assert_eq!((r.name(), r.status()), (*name, *status), "{what}: {r:?}");
    }
}

#[test]
fn only_the_registered_auth_algorithm_is_accepted() {
    // SEAM-08 OD-RPC-08: no unauthenticated default (D14). 0.6 registers alg 1 (HMAC-SHA256) only.
    use crate::permit::{PermitKey, sign_permit};
    let s = scope();
    let x = exec_ref();
    let i = peer();
    let cx = PermitContext {
        scope: &s,
        exec: &x,
        commit_id: &COMMIT,
        total_len: 5,
        issuer: &i,
        digest_alg: DIGEST_SHA256,
    };
    let key = PermitKey::new(
        [0x6B; 16],
        core::num::NonZeroU64::new(3).expect("3"),
        [0x4B; 32],
    );
    assert_eq!(PERMIT_AUTH_ALGS, [1]);
    // PRESERVE: a permit signed under the session key passes the full check.
    let mut signed = permit();
    sign_permit(&mut signed, &key).expect("sign");
    assert_eq!(validate_permit(&signed, &cx, &key), Ok(()));
    // DENY: every other algorithm code, with a well-formed binding and tag.
    for alg in [0, 2, u32::MAX] {
        let mut p = signed.clone();
        p.auth.as_mut().expect("a").alg = alg;
        assert!(validate_permit_binding(&p, &cx).is_ok());
        assert_eq!(
            validate_permit(&p, &cx, &key),
            Err(ExecError::PermitAuthUnsupported { alg })
        );
    }
    for e in [
        ExecError::PermitAuthUnsupported { alg: 0 },
        ExecError::PermitAuthMalformed {
            field: "auth.value",
        },
        ExecError::PermitKeyUnknown,
        ExecError::PermitTagInvalid,
    ] {
        assert_eq!(e.status(), RpcStatus::PermitMismatch, "{e:?}");
    }
    // A binding defect is reported before the MAC.
    let mut p = signed;
    p.actual_len = 6;
    assert_eq!(
        validate_permit(&p, &cx, &key).map_err(ExecError::name),
        Err("PermitBinding")
    );
}

#[test]
fn completed_and_reconcile() {
    let committed = || CommittedOutcome {
        internal_generation: vec![0x77; 16],
        public_version_id: b"null".to_vec(),
        etag: b"\"e\"".to_vec(),
        commit_id: COMMIT.to_vec(),
        delete_marker: false,
    };
    let done = |kind: outcome::Kind, required: bool, persisted: Vec<u8>| Completed {
        outcome: Some(Outcome { kind: Some(kind) }),
        audit: Some(AuditEvidence {
            required,
            persisted,
        }),
    };
    assert!(
        validate_completed(
            &done(outcome::Kind::Committed(committed()), true, vec![1; 8]),
            TargetKind::Put,
            &COMMIT
        )
        .is_ok()
    );
    assert!(
        validate_completed(
            &done(
                outcome::Kind::ReadDone(ReadDone {
                    bytes_sent: 10,
                    checksum_verified: true
                }),
                false,
                vec![]
            ),
            TargetKind::Read,
            &COMMIT
        )
        .is_ok()
    );
    let err = |c: Completed, k| validate_completed(&c, k, &COMMIT).map_err(ExecError::name);
    // MVP §12 L854: no success without the required audit evidence
    assert_eq!(
        err(
            done(outcome::Kind::Committed(committed()), true, vec![]),
            TargetKind::Put
        ),
        Err("Missing")
    );
    assert_eq!(
        err(
            done(outcome::Kind::Committed(committed()), false, vec![]),
            TargetKind::Read
        ),
        Err("BodyMismatch")
    );
    let mut other = committed();
    other.commit_id = vec![0xC1; 16];
    assert_eq!(
        err(
            done(outcome::Kind::Committed(other), false, vec![]),
            TargetKind::Put
        ),
        Err("Inconsistent")
    );
    let mut long = committed();
    long.public_version_id = vec![b'1'; 28];
    assert_eq!(
        err(
            done(outcome::Kind::Committed(long), false, vec![]),
            TargetKind::Put
        ),
        Err("Length")
    );
    assert_eq!(
        err(
            Completed {
                outcome: Some(Outcome { kind: None }),
                audit: None
            },
            TargetKind::Put
        ),
        Err("UnknownVariant")
    );
    use reconcile_result::Outcome as R;
    let rr = |o| ReconcileResult { outcome: Some(o) };
    assert!(validate_reconcile_result(&rr(R::Committed(committed())), true).is_ok());
    // S1.16: a reconciled commit whose version is gone carries no etag (allowed only here); a Completed still needs one
    let gone = CommittedOutcome {
        etag: Vec::new(),
        public_version_id: Vec::new(),
        ..committed()
    };
    assert!(validate_reconcile_result(&rr(R::Committed(gone.clone())), true).is_ok());
    assert!(validate_committed(&gone).is_err());
    let long = CommittedOutcome {
        etag: vec![b'e'; MAX_ETAG + 1],
        ..committed()
    };
    assert!(validate_reconcile_result(&rr(R::Committed(long)), true).is_err());
    assert!(validate_reconcile_result(&rr(R::Fenced(Fenced {})), true).is_ok());
    assert!(validate_reconcile_result(&rr(R::Pending(Pending {})), false).is_ok());
    assert_eq!(
        validate_reconcile_result(&rr(R::Pending(Pending {})), true).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert_eq!(
        validate_reconcile_result(&ReconcileResult { outcome: None }, true)
            .map_err(ExecError::name),
        Err("Missing")
    );
}

/// `AuditEvidence.persisted` holds one SEAM-18 `AuditRef`, bounded at 128 bytes (§3.28; SEAM-18 §3.5
/// `MAX_AUDIT_REF_BYTES`), apart from the 64-byte `HeadConfirm.representation` bound.
#[test]
fn audit_persisted_bound_both_halves() {
    let committed = CommittedOutcome {
        internal_generation: vec![0x77; 16],
        public_version_id: b"null".to_vec(),
        etag: b"\"e\"".to_vec(),
        commit_id: COMMIT.to_vec(),
        delete_marker: false,
    };
    let done = |persisted: Vec<u8>| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Committed(committed.clone())),
        }),
        audit: Some(AuditEvidence {
            required: true,
            persisted,
        }),
    };
    assert_eq!(MAX_AUDIT_REF, 128);
    // PRESERVE: the largest SEAM-18 §3.5 form (99 B), one over the old 64-byte bound, and exactly the bound
    for len in [99, MAX_SMALL_REF + 1, MAX_AUDIT_REF] {
        assert!(
            validate_completed(&done(vec![0xA5; len]), TargetKind::Put, &COMMIT).is_ok(),
            "{len}"
        );
    }
    // DENY: one byte past the bound
    assert_eq!(
        validate_completed(
            &done(vec![0xA5; MAX_AUDIT_REF + 1]),
            TargetKind::Put,
            &COMMIT
        )
        .map_err(ExecError::name),
        Err("Length")
    );
}

#[test]
fn cancels() {
    let c = |reason, tr: Option<u32>, detail: &str| Cancel {
        reason,
        transport_reason: tr,
        fence_seq: 0,
        detail: detail.to_owned(),
    };
    assert!(validate_cancel(&c(1, None, "client gone")).is_ok());
    assert!(validate_cancel(&c(CANCEL_TRANSPORT, Some(7), "")).is_ok());
    assert!(
        validate_cancel(&c(99, None, "")).is_ok(),
        "an unknown reason still cancels"
    );
    assert_eq!(
        validate_cancel(&c(0, None, "")).map_err(ExecError::name),
        Err("BadCode")
    );
    assert_eq!(
        validate_cancel(&c(CANCEL_TRANSPORT, None, "")).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert_eq!(
        validate_cancel(&c(3, Some(1), "")).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert_eq!(
        validate_cancel(&c(1, None, &"x".repeat(257))).map_err(ExecError::name),
        Err("Length")
    );
}

fn evidence_with(headers: &[(&str, &str)]) -> OriginalRequestEvidence {
    let mut ev = dispatch(false).evidence.expect("evidence");
    for (n, v) in headers {
        ev.signed_header_names.push(n.as_bytes().to_vec());
        ev.signed_header_values.push(v.as_bytes().to_vec());
    }
    ev
}

/// Bit 18's eligibility rule over the forwarded evidence. PRESERVE: `UNSIGNED-PAYLOAD` with no trailer, and
/// `STREAMING-UNSIGNED-PAYLOAD-TRAILER` naming CRC-32C or CRC-32 (any case). DENY: a signed single-shot payload, signed
/// chunks (with or without a trailer), a SHA-256 trailer (alone or in a list), a signed `x-amz-checksum-sha256`, an
/// unsigned trailer mode with no signed `x-amz-trailer`, `UNSIGNED-PAYLOAD` with a trailer, and no signed
/// `x-amz-content-sha256` at all.
#[test]
fn crc32c_eligibility_both_halves() {
    let sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    let mode = "x-amz-content-sha256";
    let unsigned_trailer = "STREAMING-UNSIGNED-PAYLOAD-TRAILER";
    #[rustfmt::skip]
    let allow: &[&[(&str, &str)]] = &[
        &[(mode, "UNSIGNED-PAYLOAD")],
        &[(mode, unsigned_trailer), ("x-amz-trailer", "x-amz-checksum-crc32c")],
        &[(mode, unsigned_trailer), ("X-Amz-Trailer", " x-amz-checksum-CRC32 ")],
    ];
    #[rustfmt::skip]
    let deny: &[&[(&str, &str)]] = &[
        &[(mode, sha)],
        &[(mode, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD")],
        &[(mode, "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER"), ("x-amz-trailer", "x-amz-checksum-crc32c")],
        &[(mode, unsigned_trailer), ("x-amz-trailer", "x-amz-checksum-sha256")],
        &[(mode, unsigned_trailer), ("x-amz-trailer", "x-amz-checksum-crc32c, x-amz-checksum-SHA256")],
        &[(mode, unsigned_trailer), ("x-amz-trailer", "")],
        &[(mode, "UNSIGNED-PAYLOAD"), ("x-amz-checksum-sha256", "AAAA")],
        &[(mode, unsigned_trailer)],
        &[(mode, "UNSIGNED-PAYLOAD"), ("x-amz-trailer", "x-amz-checksum-crc32c")],
        &[],
    ];
    for h in allow {
        assert!(crc32c_digest_eligible(&evidence_with(h)), "{h:?}");
    }
    for h in deny {
        assert!(!crc32c_digest_eligible(&evidence_with(h)), "{h:?}");
    }
}

/// Bit 18 at the worker (nv-stx condition 1). PRESERVE: a PutObject dispatch declaring CRC-32C with unsigned evidence
/// and bit 18 in `required`, on a session that negotiated it, is valid. DENY on the same fixture: a signed payload's
/// evidence (`Inconsistent`, the worker refuses whatever the lb decided); CRC-32C on an UploadPart (`Inconsistent`);
/// bit 18 not in `required` (`Inconsistent`); bit 18 required on a session that did not negotiate it
/// (`RequiredFeatureUnknown`).
#[test]
fn a_crc32c_dispatch_needs_bit_18_a_put_and_unsigned_evidence() {
    let with_18 = negotiated().with(Feature::PERMIT_CRC32C);
    let crc_put = |headers: &[(&str, &str)]| {
        let mut e = put();
        e.required = Some(with_18.into());
        let d = dmut(&mut e);
        d.transport.as_mut().expect("plan").digest_alg = DIGEST_CRC32C;
        d.evidence = Some(evidence_with(headers));
        e
    };
    let unsigned = [("x-amz-content-sha256", "UNSIGNED-PAYLOAD")];
    let ok = crc_put(&unsigned);
    assert!(matches!(
        validate_envelope(&ok, with_18),
        Ok(ExecRequest::Dispatch(_, TargetKind::Put))
    ));
    let name =
        |e: &Envelope, n: FeatureSet| validate_envelope(e, n).map(|_| ()).map_err(|x| x.name());
    // a signed payload: its digest stays SHA-256
    let signed = crc_put(&[(
        "x-amz-content-sha256",
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    )]);
    assert_eq!(name(&signed, with_18), Err("Inconsistent"));
    // the same signed request on SHA-256 is fine
    let mut sha = signed.clone();
    dmut(&mut sha).transport.as_mut().expect("plan").digest_alg = DIGEST_SHA256;
    assert_eq!(name(&sha, with_18), Ok(()));
    // bit 18 not required
    let mut unrequired = ok.clone();
    unrequired.required = Some(negotiated().into());
    assert_eq!(name(&unrequired, with_18), Err("Inconsistent"));
    // required but not negotiated
    assert_eq!(name(&ok, negotiated()), Err("RequiredFeatureUnknown"));
    // an UploadPart keeps SHA-256 (validate_plan)
    let mut p = plan(false);
    p.digest_alg = DIGEST_CRC32C;
    assert_eq!(
        validate_plan(&p, TargetKind::Part).map_err(ExecError::name),
        Err("Inconsistent")
    );
    assert!(validate_plan(&p, TargetKind::Put).is_ok());
}

/// Bit 12 at the worker (OD-RPC-15 (b), XO GO 7 November 2026). PRESERVE: a PutObject dispatch whose credit is
/// `ReserveInline`, with bit 12 in `required` on a session that negotiated it, is valid; an explicit grant needs no
/// bit 12. DENY: `ReserveInline` without bit 12 in `required` (`Inconsistent`: a worker never runs it unreserved);
/// bit 12 required on a session that did not negotiate it (`RequiredFeatureUnknown`).
#[test]
fn a_reserve_inline_dispatch_needs_bit_12() {
    let with_12 = negotiated().with(Feature::EXEC_RESERVE_INLINE);
    let mut ok = put();
    ok.required = Some(with_12.into());
    dmut(&mut ok).credit = Some(CreditRef {
        kind: Some(credit_ref::Kind::ReserveInline(ReserveInline {})),
    });
    assert!(matches!(
        validate_envelope(&ok, with_12),
        Ok(ExecRequest::Dispatch(_, TargetKind::Put))
    ));
    let name =
        |e: &Envelope, n: FeatureSet| validate_envelope(e, n).map(|_| ()).map_err(|x| x.name());
    // bit 12 not required
    let mut unrequired = ok.clone();
    unrequired.required = Some(negotiated().into());
    assert_eq!(name(&unrequired, with_12), Err("Inconsistent"));
    // required but not negotiated
    assert_eq!(name(&ok, negotiated()), Err("RequiredFeatureUnknown"));
    // the explicit grant is unchanged
    assert_eq!(name(&put(), negotiated()), Ok(()));
    // the wire form round-trips: CreditRef field 2, an empty message
    use prost::Message as _;
    let c = CreditRef {
        kind: Some(credit_ref::Kind::ReserveInline(ReserveInline {})),
    };
    assert_eq!(c.encode_to_vec(), vec![0x12, 0x00]);
    assert_eq!(CreditRef::decode(&[0x12u8, 0x00][..]).expect("decode"), c);
}

/// The permit's digest algorithm is the dispatch's (bit 18). PRESERVE: a CRC-32C permit with a 4-byte value binds under
/// a CRC-32C context. DENY: the same permit under a SHA-256 context, and a SHA-256 permit under a CRC-32C one
/// (`PermitBinding`); a CRC-32C value of 32 bytes (`Length`); alg 3 (`BadCode`).
#[test]
fn the_permit_digest_alg_is_the_dispatchs() {
    let (s, x, i) = (scope(), exec_ref(), peer());
    let cx = |alg| PermitContext {
        scope: &s,
        exec: &x,
        commit_id: &COMMIT,
        total_len: 5,
        issuer: &i,
        digest_alg: alg,
    };
    let mut crc = permit();
    crc.digest = Some(Digest {
        alg: DIGEST_CRC32C,
        value: vec![0xE3, 0x06, 0x92, 0x83],
    });
    assert!(validate_permit_binding(&crc, &cx(DIGEST_CRC32C)).is_ok());
    let name = |p: &FinalValidationPermit, alg| {
        validate_permit_binding(p, &cx(alg)).map_err(ExecError::name)
    };
    assert_eq!(name(&crc, DIGEST_SHA256), Err("PermitBinding"));
    assert_eq!(name(&permit(), DIGEST_CRC32C), Err("PermitBinding"));
    let mut long = crc.clone();
    long.digest.as_mut().expect("digest").value = vec![0xEE; 32];
    assert_eq!(name(&long, DIGEST_CRC32C), Err("Length"));
    let mut unknown = crc;
    unknown.digest.as_mut().expect("digest").alg = 3;
    assert_eq!(name(&unknown, 3), Err("BadCode"));
}

// ---- operator q44 R-E: BindRelayPool (EXEC 5, bit 19) and LocalRelay events ----

fn relay_negotiated() -> FeatureSet {
    negotiated().with(Feature::TRANSPORT_LOCAL_RELAY)
}

fn bind(slots: u32, slot_size: u32) -> Envelope {
    let mut e = envelope(
        Body::BindRelayPool(BindRelayPool { slots, slot_size }),
        method::BIND_RELAY_POOL,
    );
    e.required = Some(
        FeatureSet::default()
            .with(Feature::TRANSPORT_LOCAL_RELAY)
            .into(),
    );
    e.scope = None;
    e
}

#[test]
fn a_bind_relay_pool_is_session_level_and_needs_bit_19() {
    // ALLOW: a bind of 1..=1024 slots of either knob size (256 KiB, 1 MiB), no scope, bit 19 required and negotiated
    for size in RELAY_SLOT_SIZES {
        for slots in [1, 32, MAX_RELAY_SLOTS] {
            let e = bind(slots, size);
            assert!(matches!(
                validate_envelope(&e, relay_negotiated()),
                Ok(ExecRequest::BindRelayPool(b)) if b.slots == slots && b.slot_size == size
            ));
        }
    }
    // DENY: bit 19 not negotiated, or not required
    assert_eq!(
        validate_envelope(&bind(32, RELAY_SLOT_SIZE), negotiated())
            .map(|_| ())
            .map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    let mut e = bind(32, RELAY_SLOT_SIZE);
    e.required = Some(negotiated().into());
    assert_eq!(
        validate_envelope(&e, relay_negotiated())
            .map(|_| ())
            .map_err(ExecError::name),
        Err("RequiredFeatureUnknown")
    );
    // DENY: a namespace scope on a session-level bind
    let mut e = bind(32, RELAY_SLOT_SIZE);
    e.scope = Some(scope());
    assert_eq!(
        validate_envelope(&e, relay_negotiated())
            .map(|_| ())
            .map_err(ExecError::name),
        Err("Unexpected")
    );
    // DENY: a slot count or size outside the bound
    for (slots, size) in [
        (0, RELAY_SLOT_SIZE),
        (MAX_RELAY_SLOTS + 1, RELAY_SLOT_SIZE),
        (32, 512 * 1024),
        (32, 2 << 20),
        (32, 0),
    ] {
        assert_eq!(
            validate_envelope(&bind(slots, size), relay_negotiated())
                .map(|_| ())
                .map_err(ExecError::name),
            Err("BadCode"),
            "{slots} × {size}"
        );
    }
    // DENY: a commit ID, or another body under method 5
    let mut e = bind(32, RELAY_SLOT_SIZE);
    if let Some(i) = e.ids.as_mut() {
        i.commit_id = COMMIT.to_vec();
    }
    assert!(validate_envelope(&e, relay_negotiated()).is_err());
    let mut e = bind(32, RELAY_SLOT_SIZE);
    e.body = Some(Body::ReleaseCredits(ReleaseCredits { grant_id: 1 }));
    assert_eq!(
        validate_envelope(&e, relay_negotiated())
            .map(|_| ())
            .map_err(ExecError::name),
        Err("BodyMismatch")
    );
}

#[test]
fn a_local_relay_plan_is_a_get_of_one_slot_per_window() {
    let mut p = plan(true);
    p.kind = TRANSPORT_LOCAL_RELAY;
    p.window_size = RELAY_SLOT_SIZE;
    // ALLOW
    assert_eq!(validate_plan(&p, TargetKind::Read), Ok(()));
    // DENY: a relay PUT, or a window other than one slot
    assert!(validate_plan(&p, TargetKind::Put).is_err());
    p.window_size = 512 * 1024;
    assert!(validate_plan(&p, TargetKind::Read).is_err());
    // ALLOW: the knob's other slot size (the worker checks it against the pool it adopted)
    p.window_size = 1 << 20;
    assert_eq!(validate_plan(&p, TargetKind::Read), Ok(()));
    // an unknown kind past 0x0A is still refused
    p.kind = 0x0B;
    p.window_size = RELAY_SLOT_SIZE;
    assert!(validate_plan(&p, TargetKind::Read).is_err());
}

#[test]
fn relay_events_name_a_12_byte_slot_and_never_carry_bytes() {
    let relay_ev = |e: &StreamEvent| validate_relay_event(e, RELAY_SLOT_SIZE);
    let grant = |refs: &[&[u8]]| StreamEvent {
        event: Some(stream_event::Event::WindowGrant(WindowGrant {
            grants: refs
                .iter()
                .zip(0u32..)
                .map(|(r, i)| WindowGrantEntry {
                    window_seq: i,
                    remote_window: r.to_vec(),
                })
                .collect(),
        })),
    };
    let posted = |len: u32, window: &[u8]| StreamEvent {
        event: Some(stream_event::Event::WindowPosted(WindowPosted {
            seq: 0,
            logical_offset: 0,
            len,
            window: window.to_vec(),
            crc32c: 0,
        })),
    };
    // ALLOW
    assert_eq!(relay_ev(&grant(&[&[1; 12], &[2; 12]])), Ok(()));
    assert_eq!(relay_ev(&posted(RELAY_SLOT_SIZE, &[1; 12])), Ok(()));
    // DENY: a grant without a slot reference, or of another length; none at all
    assert!(relay_ev(&grant(&[&[]])).is_err());
    assert!(relay_ev(&grant(&[&[1; 13]])).is_err());
    assert!(relay_ev(&grant(&[])).is_err());
    // DENY: a post with inline bytes instead of a reference, over the slot, or empty
    assert!(relay_ev(&posted(12, &[0; 12][..11])).is_err());
    assert!(relay_ev(&posted(64, &[7; 64])).is_err());
    assert!(relay_ev(&posted(RELAY_SLOT_SIZE + 1, &[1; 12])).is_err());
    assert!(relay_ev(&posted(0, &[1; 12])).is_err());
    // the slot-size knob: a post is bounded by the bound pool's slot size, and only a size a pool may have is a bound
    let mib = 1 << 20;
    assert_eq!(validate_relay_event(&posted(mib, &[1; 12]), mib), Ok(()));
    assert!(validate_relay_event(&posted(mib + 1, &[1; 12]), mib).is_err());
    assert!(validate_relay_event(&posted(12, &[1; 12]), 512 * 1024).is_err());
}

/// D36 (c), feature bit 20. PRESERVE: a local_ipc PutObject Dispatch with `early_windows` 1..=initial_window_credits
/// and bit 20 required passes; `early_windows` 0 is unchanged. DENY (PROTOCOL_VIOLATION): bit 20 not required; bit 20
/// required but not negotiated; a GET or a part with early windows; k above the plan's credits or MAX_EARLY_WINDOWS;
/// an `Accepted` of a GET naming `first_granted_seq`.
#[test]
fn early_windows_need_bit_20_a_local_ipc_put_and_k_within_the_credits() {
    let with_20 = negotiated().with(Feature::EXEC_EARLY_WINDOWS);
    let early = |mut e: Envelope, k: u32| {
        e.required = Some(with_20.into());
        dmut(&mut e).early_windows = k;
        e
    };
    let name =
        |e: &Envelope, n: FeatureSet| validate_envelope(e, n).map(|_| ()).map_err(|x| x.name());
    let credits = plan(false).initial_window_credits;
    assert_eq!(name(&early(put(), 1), with_20), Ok(()));
    assert_eq!(name(&early(put(), credits), with_20), Ok(()));
    assert_eq!(name(&put(), negotiated()), Ok(()), "bitless unchanged");
    let mut unrequired = early(put(), 1);
    unrequired.required = Some(negotiated().into());
    assert_eq!(name(&unrequired, with_20), Err("Inconsistent"));
    assert_eq!(
        name(&early(put(), 1), negotiated()),
        Err("RequiredFeatureUnknown")
    );
    assert_eq!(name(&early(read(), 1), with_20), Err("Inconsistent"));
    let part = with_target(target_identity::Kind::Part(PartTarget {
        bucket: vec![0x66; 16],
        key: b"photos/a b.jpg".to_vec(),
        upload_id: vec![0x99; 16],
        part_number: 1,
        declared_len: Some(5),
        generation: vec![0x77; 16],
        checksum_alg: 0,
        lock_token: Vec::new(),
    }));
    assert_eq!(
        name(&part, negotiated()),
        Ok(()),
        "the part itself is valid"
    );
    assert_eq!(name(&early(part, 1), with_20), Err("Inconsistent"));
    assert_eq!(
        name(&early(put(), credits + 1), with_20),
        Err("Inconsistent")
    );
    let mut wide = early(put(), crate::hello::MAX_EARLY_WINDOWS + 1);
    if let Some(p) = dmut(&mut wide).transport.as_mut() {
        p.initial_window_credits = 64;
    }
    assert_eq!(name(&wide, with_20), Err("Inconsistent"));
    let r = validate_envelope(&unrequired, with_20).expect_err("refused");
    assert_eq!(r.status(), RpcStatus::ProtocolViolation);
    // the wire form: Dispatch field 14, Accepted field 7, Hello field 22 (varints)
    use prost::Message as _;
    let d = Dispatch {
        early_windows: 3,
        ..Dispatch::default()
    };
    assert_eq!(d.encode_to_vec(), vec![0x70, 0x03]);
    let a = Accepted {
        first_granted_seq: 3,
        ..Accepted::default()
    };
    assert_eq!(a.encode_to_vec(), vec![0x38, 0x03]);
    let h = crate::proto::Hello {
        max_early_windows: 4,
        ..crate::proto::Hello::default()
    };
    assert_eq!(h.encode_to_vec(), vec![0xB0, 0x01, 0x04]);
    // a GET's Accepted never names early windows
    let s = scope();
    let mut get = accepted(TargetKind::Read);
    assert!(validate_accepted(&get, TargetKind::Read, &s).is_ok());
    get.first_granted_seq = 1;
    assert!(validate_accepted(&get, TargetKind::Read, &s).is_err());
}

/// S4.6 Object Lock slice 2. ALLOW: PUT_RETENTION with a mode and a date (and the bypass flag), or none and no date
/// (a clear), under op 42, and GET_RETENTION with none under op 43, validate as `Metadata` and survive a prost round
/// trip; a `RetentionDone` naming a version, with a mode and a date or neither, is a valid `Completed`. DENY: a mode
/// without a date, a date without a mode, an unknown mode, any retention field or the bypass on another op, the wrong
/// `Dispatch.op`, and a `RetentionDone` with a mode and no date, a date and no mode, an unknown mode or no version.
#[test]
fn a_retention_metadata_target_is_validated() {
    fn ret(op: u32, wire: u16, mode: u32, until: i64, bypass: bool) -> Envelope {
        let mut e = put();
        let d = dmut(&mut e);
        d.op = wire.to_be_bytes().to_vec();
        d.target = Some(TargetIdentity {
            kind: Some(target_identity::Kind::Metadata(MetadataTarget {
                op,
                bucket: vec![0x66; 16],
                key: b"photos/a b.jpg".to_vec(),
                generation: vec![0x77; 16],
                retention_mode: mode,
                retain_until_ms: until,
                bypass_governance: bypass,
                ..Default::default()
            })),
        });
        e
    }
    let (p, g) = (
        crate::exec::METADATA_OPERATION_PUT_RETENTION,
        crate::exec::METADATA_OPERATION_GET_RETENTION,
    );
    let put_op = METADATA_OP_PUT_RETENTION;
    for e in [
        ret(put_op, p, RETENTION_MODE_GOVERNANCE, 1_000, false),
        ret(put_op, p, RETENTION_MODE_COMPLIANCE, -1, false),
        ret(put_op, p, RETENTION_MODE_GOVERNANCE, 1_000, true),
        ret(put_op, p, RETENTION_MODE_NONE, 0, true),
        ret(METADATA_OP_GET_RETENTION, g, 0, 0, false),
    ] {
        assert_eq!(dispatched(&e), Ok(TargetKind::Metadata));
        let back = Envelope::decode(e.encode_to_vec().as_slice()).unwrap();
        assert_eq!(dispatched(&back), Ok(TargetKind::Metadata));
    }
    for (e, why) in [
        (
            ret(put_op, p, RETENTION_MODE_GOVERNANCE, 0, false),
            "Missing",
        ),
        (ret(put_op, p, RETENTION_MODE_NONE, 5, false), "Unexpected"),
        (ret(put_op, p, 3, 5, false), "BadCode"),
        (
            ret(
                METADATA_OP_GET_RETENTION,
                g,
                RETENTION_MODE_GOVERNANCE,
                5,
                false,
            ),
            "Unexpected",
        ),
        (ret(METADATA_OP_GET_RETENTION, g, 0, 0, true), "Unexpected"),
        (
            ret(
                METADATA_OP_DELETE_TAGGING,
                crate::exec::METADATA_OPERATION_DELETE_TAGGING,
                0,
                0,
                true,
            ),
            "Unexpected",
        ),
        (
            ret(put_op, g, RETENTION_MODE_GOVERNANCE, 5, false),
            "Inconsistent",
        ),
        (
            ret(METADATA_OP_GET_RETENTION, p, 0, 0, false),
            "Inconsistent",
        ),
    ] {
        assert_eq!(dispatched(&e), Err(why));
    }
    let done = |internal_generation: Vec<u8>, mode: u32, retain_until_ms: i64| Completed {
        outcome: Some(Outcome {
            kind: Some(outcome::Kind::Retention(RetentionDone {
                internal_generation,
                mode,
                retain_until_ms,
            })),
        }),
        audit: Some(AuditEvidence {
            required: false,
            persisted: Vec::new(),
        }),
    };
    for (m, d) in [
        (RETENTION_MODE_NONE, 0),
        (RETENTION_MODE_GOVERNANCE, 9),
        (RETENTION_MODE_COMPLIANCE, 9),
    ] {
        assert!(validate_completed(&done(vec![0x77; 16], m, d), TargetKind::Metadata, &[]).is_ok());
        let back =
            Completed::decode(done(vec![0x77; 16], m, d).encode_to_vec().as_slice()).unwrap();
        assert_eq!(back, done(vec![0x77; 16], m, d));
    }
    for (c, why) in [
        (
            done(vec![0x77; 16], RETENTION_MODE_GOVERNANCE, 0),
            "Missing",
        ),
        (done(vec![0x77; 16], RETENTION_MODE_NONE, 9), "Unexpected"),
        (done(vec![0x77; 16], 3, 9), "BadCode"),
        (done(Vec::new(), RETENTION_MODE_COMPLIANCE, 9), "BadId"),
    ] {
        assert_eq!(
            validate_completed(&c, TargetKind::Metadata, &[]).map_err(ExecError::name),
            Err(why)
        );
    }
}
