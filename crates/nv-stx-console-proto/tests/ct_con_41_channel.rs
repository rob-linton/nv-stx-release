//! SEAM-23 CT-CON-41 (headers and bodies refused before use; unknown critical keys and required bits rejected) and
//! CT-CON-44 (one deterministic encoding pinned by golden bytes) for the `nvcc/1` frame header, the stateless stream
//! rule, the feature set and the `HELLO` / `HELLO_ACK` bodies.
//!
//! The vectors come from `tools/fixture-ref/con_channel_ref.py`, a stdlib encoder written from the seam text
//! (§3.9-§3.10, §3.14.6), never from this crate. `python3 -I tools/fixture-ref/con_channel_ref.py --check` holds the
//! file to the reference and the two schema TOMLs to the seam tables. Every refusal class has accepted partners, so a
//! decoder that refused everything fails the suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeSet;
use std::num::NonZeroU64;

use nv_stx_console_proto::cbor::BodyError;
use nv_stx_console_proto::frame::{
    Direction, FrameHeader, FrameType, HARD_MAX_FRAME_BODY, HEADER_LEN, Placement, Side,
    check_stream,
};
use nv_stx_console_proto::hello::{
    ChannelLimits, FeatureSet, Hello, HelloAck, MAX_PENDING_OPERATIONS, feature,
};
use nv_stx_dcbor::DValue;

const VECTORS: &str = include_str!("vectors/channel-con-v1.txt");
const FRAME_TYPES_TOML: &str = include_str!("../../../schemas/rpc/console/v1/frame-types.toml");
const FEATURES_TOML: &str = include_str!("../../../schemas/rpc/console/v1/features.toml");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn lines(verb: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == verb)
        .collect()
}

fn header_bytes(h: &str) -> [u8; HEADER_LEN] {
    <[u8; HEADER_LEN]>::try_from(unhex(h).as_slice()).expect("a 24-byte header")
}

#[test]
fn ct_con_41_vectors_cover_every_verb_type_and_class() {
    let n = |v: &str| lines(v).len();
    for v in [
        "frame-ok",
        "frame-refuse",
        "stream",
        "features",
        "accept",
        "ignore",
        "refuse",
        "refuse-patch",
    ] {
        assert!(n(v) > 0, "no {v} lines");
    }
    let ok_types: BTreeSet<u8> = lines("frame-ok")
        .iter()
        .map(|f| {
            FrameHeader::decode(&header_bytes(f[4]), u32::MAX)
                .expect("ok")
                .frame_type
                .code()
        })
        .collect();
    assert_eq!(ok_types, FrameType::ALL.iter().map(|t| t.code()).collect());
    let frame_classes: BTreeSet<&str> = lines("frame-refuse").iter().map(|f| f[3]).collect();
    assert_eq!(
        frame_classes,
        [
            "BadMagic",
            "BadVersion",
            "UnknownType",
            "UndefinedFlags",
            "NonZeroReserved",
            "BodyTooLarge"
        ]
        .into_iter()
        .collect()
    );
    let body_classes: BTreeSet<&str> = lines("refuse")
        .iter()
        .chain(lines("refuse-patch").iter())
        .map(|f| f[3])
        .collect();
    assert_eq!(
        body_classes,
        ["Malformed", "UnknownCriticalKey", "UnknownKey", "Rule"]
            .into_iter()
            .collect()
    );
    for msg in ["hello", "ack"] {
        for v in ["accept", "ignore", "refuse", "refuse-patch"] {
            assert!(lines(v).iter().any(|f| f[1] == msg), "no {v} {msg} line");
        }
    }
}

#[test]
fn ct_con_41_good_headers_decode_and_reencode_byte_identically() {
    for f in lines("frame-ok") {
        let (label, max, expect, raw) = (
            f[1],
            f[2].parse::<u32>().expect("max"),
            f[3],
            header_bytes(f[4]),
        );
        let h = FrameHeader::decode(&raw, max).unwrap_or_else(|e| panic!("{label}: {e}"));
        let got = format!(
            "type={:02x};flags={};stream={};len={}",
            h.frame_type.code(),
            h.flags,
            h.stream_id,
            h.body_len
        );
        assert_eq!(got, expect, "{label}");
        assert_eq!(h.to_bytes(), raw, "{label}: re-encode");
        let mut out = [0xAAu8; HEADER_LEN];
        h.encode(&mut out);
        assert_eq!(out, raw, "{label}: encode into a dirty buffer");
    }
}

#[test]
fn ct_con_41_bad_headers_are_refused_with_their_class() {
    for f in lines("frame-refuse") {
        let (label, max, class, raw) = (
            f[1],
            f[2].parse::<u32>().expect("max"),
            f[3],
            header_bytes(f[4]),
        );
        match FrameHeader::decode(&raw, max) {
            Ok(h) => panic!("{label}: accepted {h:?}"),
            Err(e) => assert_eq!(e.class(), class, "{label}: {e}"),
        }
    }
}

#[test]
fn ct_con_41_body_limit_is_the_lower_of_negotiated_and_hard_cap() {
    let h = FrameHeader {
        frame_type: FrameType::Data,
        flags: 0,
        stream_id: 2,
        body_len: HARD_MAX_FRAME_BODY,
    };
    assert!(FrameHeader::decode(&h.to_bytes(), u32::MAX).is_ok());
    let over = FrameHeader {
        body_len: HARD_MAX_FRAME_BODY + 1,
        ..h
    };
    assert!(FrameHeader::decode(&over.to_bytes(), u32::MAX).is_err());
    assert!(FrameHeader::decode(&h.to_bytes(), HARD_MAX_FRAME_BODY - 1).is_err());
}

fn frame_type(code: &str) -> FrameType {
    FrameType::try_from(u8::from_str_radix(code, 16).expect("hex")).expect("known type")
}

#[test]
fn ct_con_41_stream_placement_follows_the_frame_type_table() {
    for f in lines("stream") {
        let (label, t, stream, sender, want) = (f[1], frame_type(f[2]), f[3], f[4], f[5]);
        let stream = stream.parse::<u64>().expect("stream");
        let sender = match sender {
            "card" => Side::Card,
            "console" => Side::Console,
            other => panic!("{label}: sender {other}"),
        };
        let got = match check_stream(t, stream, sender) {
            Ok(()) => "ok",
            Err(e) => e.class(),
        };
        assert_eq!(got, want, "{label}");
    }
}

fn fs(h: &str) -> FeatureSet {
    FeatureSet::from_bytes(<[u8; 16]>::try_from(unhex(h).as_slice()).expect("16 bytes"))
}

#[test]
fn ct_con_41_unknown_required_bits_are_found() {
    for f in lines("features") {
        let (label, req, known, unknown) = (f[1], fs(f[2]), fs(f[3]), fs(f[4]));
        assert_eq!(req.unknown_in(known), unknown, "{label}");
        assert_eq!(hex(&req.to_bytes()), f[2], "{label}: byte order");
    }
}

fn opt<T: std::fmt::Display>(v: Option<T>) -> String {
    v.map_or_else(|| "-".to_owned(), |x| x.to_string())
}

fn crit(c: &[u64]) -> String {
    if c.is_empty() {
        "-".to_owned()
    } else {
        c.iter().map(u64::to_string).collect::<Vec<_>>().join(",")
    }
}

fn limits(l: &ChannelLimits) -> String {
    l.to_array()
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

fn b(v: bool) -> &'static str {
    if v { "1" } else { "0" }
}

fn hello_expect(h: &Hello) -> String {
    let roles = h
        .readiness
        .roles
        .iter()
        .map(|r| format!("{}:{}", r.role, r.state))
        .collect::<Vec<_>>()
        .join(",");
    let ops = h
        .pending_operations
        .iter()
        .map(|o| {
            format!(
                "{}/{}/{}",
                hex(o.op_id.as_bytes()),
                o.idempotency_key,
                o.state
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let resume = h.resume.map_or_else(
        || "-".to_owned(),
        |r| {
            format!(
                "{}/{}",
                hex(r.last_session_id.as_bytes()),
                r.last_console_seq_acked
            )
        },
    );
    [
        format!("proto=1.{}", h.proto_minor),
        format!("freq={}", hex(&h.features_required.to_bytes())),
        format!("fsup={}", hex(&h.features_supported.to_bytes())),
        format!("node={}", hex(h.node_id.as_bytes())),
        format!("bind={}", hex(h.binding_id.as_bytes())),
        format!("cons={}", hex(h.console_id.as_bytes())),
        format!("bg={}", h.binding_generation),
        format!("cg={}", h.credential_generation),
        format!("dr={}", h.delegation_revision),
        format!("ke={}", h.key_epoch),
        format!("mode={}", h.mode.code()),
        format!("de={}", h.development_epoch),
        format!("boot={}", hex(&h.process.boot_id)),
        format!("sc={}", h.process.start_counter),
        format!("core={}", hex(h.loaded_core.as_bytes())),
        format!("cgen={}", h.core_generation),
        format!("jhs={}", h.journal_high_seq),
        format!("caps={}", hex(&h.capabilities_digest)),
        format!("inv={}", h.inventory_revision),
        format!("mready={}", b(h.readiness.management_ready)),
        format!("dready={}", b(h.readiness.data_ready)),
        format!(
            "roles={}",
            if roles.is_empty() {
                "-".to_owned()
            } else {
                roles
            }
        ),
        format!("ops={}", if ops.is_empty() { "-".to_owned() } else { ops }),
        format!("resume={resume}"),
        format!("limits={}", limits(&h.limits_offer)),
        format!("dsr={}", opt(h.desired_state_revision_seen)),
        format!("crit={}", crit(&h.critical_keys)),
    ]
    .join(";")
}

fn ack_expect(a: &HelloAck) -> String {
    [
        format!("proto=1.{}", a.proto_minor),
        format!("freq={}", hex(&a.features_required.to_bytes())),
        format!("cons={}", hex(a.console_id.as_bytes())),
        format!("role={}", a.console_role.code()),
        format!("sess={}", hex(a.session_id.as_bytes())),
        format!("bg={}", a.binding_generation),
        format!("cs={}", a.credential_status.code()),
        format!("limits={}", limits(&a.limits)),
        format!("hb={}", a.heartbeat_ms),
        format!("nonce={}", hex(&a.renew_nonce)),
        format!("time={}", a.console_time_ms),
        format!(
            "fen={}",
            a.features_enabled
                .map_or_else(|| "-".to_owned(), |f| hex(&f.to_bytes()))
        ),
        format!("crit={}", crit(&a.critical_keys)),
    ]
    .join(";")
}

/// Decode only, so a refusal is the decoder's and never the encoder's (a decoder that accepted an unknown critical
/// key would otherwise be masked by the encoder refusing to write it back; found by the falsification run).
fn decode_only(msg: &str, raw: &[u8]) -> Result<String, BodyError> {
    match msg {
        "hello" => Hello::decode(raw).map(|h| hello_expect(&h)),
        "ack" => HelloAck::decode(raw).map(|a| ack_expect(&a)),
        other => panic!("message {other}"),
    }
}

/// Decode as `msg`, returning the expect string and the re-encoding.
fn roundtrip(msg: &str, raw: &[u8]) -> Result<(String, Vec<u8>), BodyError> {
    match msg {
        "hello" => {
            let h = Hello::decode(raw)?;
            Ok((hello_expect(&h), h.encode()?))
        }
        "ack" => {
            let a = HelloAck::decode(raw)?;
            Ok((ack_expect(&a), a.encode()?))
        }
        other => panic!("message {other}"),
    }
}

#[test]
fn ct_con_44_hello_bodies_decode_and_reencode_byte_identically() {
    for f in lines("accept") {
        let (msg, label, expect, raw) = (f[1], f[2], f[3], unhex(f[4]));
        let (got, again) = roundtrip(msg, &raw).unwrap_or_else(|e| panic!("{msg} {label}: {e}"));
        assert_eq!(got, expect, "{msg} {label}");
        assert_eq!(hex(&again), f[4], "{msg} {label}: re-encode");
    }
}

#[test]
fn ct_con_41_unlisted_unknown_keys_are_ignored() {
    for f in lines("ignore") {
        let (msg, label, canonical, raw) = (f[1], f[2], f[3], unhex(f[4]));
        let (got, again) = roundtrip(msg, &raw).unwrap_or_else(|e| panic!("{msg} {label}: {e}"));
        assert_eq!(
            hex(&again),
            canonical,
            "{msg} {label}: the known part re-encodes"
        );
        let (want, _) = roundtrip(msg, &unhex(canonical)).expect("canonical decodes");
        assert_eq!(got, want, "{msg} {label}: same value as the canonical body");
    }
}

/// SEAM-23 owner ruling R-C1 (7 November 2026): every nested map of HELLO and HELLO_ACK (readiness, its roles, the
/// pending operations, resume, limits) ignores an unlisted unknown key like the top level, and still refuses key 0
/// (no critical list there) and a key that is not an unsigned integer. Each nested map has its ignore vector here and
/// at least one refusal, so neither half can pass on the other's lines.
#[test]
fn ct_con_41_r_c1_nested_maps_ignore_unlisted_keys() {
    let ignore: Vec<(String, String)> = lines("ignore")
        .into_iter()
        .map(|f| (f[1].to_owned(), f[2].to_owned()))
        .collect();
    for (msg, label) in [
        ("hello", "readiness-unknown-key-4"),
        ("hello", "readiness-role-unknown-key"),
        ("hello", "pending-operation-unknown-key"),
        ("hello", "resume-unknown-key"),
        ("hello", "limits-unknown-key-10"),
        ("hello", "limits-unknown-key-u64-max"),
        ("ack", "limits-unknown-key-10"),
    ] {
        assert!(
            ignore.contains(&(msg.to_owned(), label.to_owned())),
            "{msg} {label} is an ignore vector"
        );
    }
    let refused: Vec<(String, String, String)> = lines("refuse-patch")
        .into_iter()
        .map(|f| (f[1].to_owned(), f[2].to_owned(), f[3].to_owned()))
        .collect();
    for label in [
        "readiness-key-0",
        "readiness-text-key",
        "readiness-role-key-0",
        "pending-operation-negative-key",
        "resume-key-0",
        "limits-key-0",
    ] {
        assert!(
            refused.contains(&("hello".into(), label.into(), "UnknownKey".into())),
            "hello {label} is refused as UnknownKey"
        );
    }
    // and directly: an unknown key 9 inside a role is ignored, the decoded role is the listed fields only
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "hello" && f[2] == "minimal")
        .expect("minimal hello");
    let mut role = vec![
        (u(1), DValue::Text("lb".into())),
        (u(2), u(1)),
        (u(9), DValue::Text("future".into())),
    ];
    let raw = |role: Vec<(DValue, DValue)>| {
        let DValue::Map(mut entries) =
            nv_stx_dcbor::decode(&unhex(f[4]), nv_stx_dcbor::MAX_CAP).expect("dcbor item")
        else {
            panic!("not a map")
        };
        entries.retain(|(k, _)| *k != u(20));
        entries.push((
            u(20),
            DValue::Map(vec![
                (u(1), DValue::Bool(true)),
                (u(2), DValue::Bool(true)),
                (u(3), DValue::Array(vec![DValue::Map(role)])),
            ]),
        ));
        nv_stx_dcbor::encode(&DValue::Map(entries)).expect("encode")
    };
    let h = Hello::decode(&raw(role.clone())).expect("an unknown nested key is ignored");
    assert_eq!(h.readiness.roles.len(), 1);
    assert_eq!(h.readiness.roles[0].role, "lb");
    assert_eq!(h.readiness.roles[0].state, 1);
    role[2].0 = u(0);
    assert_eq!(
        Hello::decode(&raw(role)).map(|_| ()),
        Err(BodyError::UnknownKey),
        "key 0 in a nested map is still refused"
    );
}

/// The `base` accept vector of `msg` with the reference's top-level edits applied through `nv-stx-dcbor` map
/// operations (never the hello codec), re-encoded deterministically.
fn patched(msg: &str, base: &str, patch: &str) -> Vec<u8> {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == msg && f[2] == base)
        .expect("base vector");
    let dec = |h: &str| nv_stx_dcbor::decode(&unhex(h), nv_stx_dcbor::MAX_CAP).expect("dcbor item");
    let DValue::Map(mut entries) = dec(f[4]) else {
        panic!("base is not a map")
    };
    for p in patch.split(',') {
        let (k, v) = p.split_once(':').expect("key:value");
        let key = dec(k);
        entries.retain(|(ek, _)| *ek != key);
        if v != "-" {
            entries.push((key, dec(v)));
        }
    }
    nv_stx_dcbor::encode(&DValue::Map(entries)).expect("encode")
}

#[test]
fn ct_con_41_bad_bodies_are_refused_with_their_class() {
    let full = lines("refuse")
        .into_iter()
        .map(|f| (f[1], f[2], f[3], unhex(f[4])));
    let patches = lines("refuse-patch")
        .into_iter()
        .map(|f| (f[1], f[2], f[3], patched(f[1], f[4], f[5])));
    let mut n = 0;
    for (msg, label, class, raw) in full.chain(patches) {
        match decode_only(msg, &raw) {
            Ok(got) => panic!("{msg} {label}: accepted {got}"),
            Err(e) => assert_eq!(e.class(), class, "{msg} {label}: {e}"),
        }
        n += 1;
    }
    assert_eq!(n, lines("refuse").len() + lines("refuse-patch").len());
}

#[test]
fn ct_con_41_hello_ack_requiring_an_unknown_bit_is_detectable() {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "ack" && f[2] == "requires-unknown-bit-9")
        .expect("vector");
    let a =
        HelloAck::decode(&unhex(f[4])).expect("decodes: the bit check is the card's, after decode");
    assert_eq!(
        a.unknown_required(FeatureSet::KNOWN_V1),
        FeatureSet::EMPTY.with(9)
    );
    let minimal = lines("accept")
        .into_iter()
        .find(|f| f[1] == "ack" && f[2] == "minimal")
        .expect("vector");
    let a = HelloAck::decode(&unhex(minimal[4])).expect("decodes");
    assert!(a.unknown_required(FeatureSet::KNOWN_V1).is_empty());
}

#[test]
fn ct_con_41_encoder_refuses_what_the_decoder_refuses() {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "hello" && f[2] == "full")
        .expect("vector");
    let good = Hello::decode(&unhex(f[4])).expect("decodes");
    let mut h = good.clone();
    h.critical_keys = vec![25];
    assert_eq!(h.encode(), Err(BodyError::UnknownCriticalKey(25)));
    let mut h = good.clone();
    h.critical_keys = vec![12, 5];
    assert!(matches!(h.encode(), Err(BodyError::Rule(_))));
    let mut h = good.clone();
    h.pending_operations[0].idempotency_key = "short".to_owned();
    assert!(matches!(h.encode(), Err(BodyError::Rule(_))));
    let mut h = good.clone();
    h.limits_offer.card_streams = 9;
    assert!(matches!(h.encode(), Err(BodyError::Rule(_))));
    let mut h = good;
    h.binding_generation = NonZeroU64::MIN;
    assert!(h.encode().is_ok());
}

// ---- the pending_operations boundary, built from nv-stx-dcbor values (never the hello encoder)

fn u(n: u64) -> DValue {
    DValue::Uint(n)
}

fn id16(tag: u8) -> Vec<u8> {
    let mut v = vec![0x40];
    v.extend([0u8; 14]);
    v.push(tag);
    v
}

fn minimal_hello_with_ops(n: u8) -> Vec<u8> {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "hello" && f[2] == "minimal")
        .expect("vector");
    let DValue::Map(mut entries) =
        nv_stx_dcbor::decode(&unhex(f[4]), nv_stx_dcbor::MAX_CAP).expect("dcbor")
    else {
        panic!("not a map")
    };
    let ops = (0..n)
        .map(|i| {
            DValue::Map(vec![
                (u(1), DValue::Bytes(id16(0x41 + i))),
                (u(2), DValue::Text(format!("op-key-{i:010}"))),
                (u(3), u(u64::from(i))),
            ])
        })
        .collect();
    for (k, v) in entries.iter_mut() {
        if *k == u(21) {
            *v = DValue::Array(ops);
            break;
        }
    }
    nv_stx_dcbor::encode(&DValue::Map(entries)).expect("encode")
}

#[test]
fn ct_con_41_pending_operations_bound() {
    let at = minimal_hello_with_ops(64);
    let h = Hello::decode(&at).expect("64 pending operations are accepted");
    assert_eq!(h.pending_operations.len(), MAX_PENDING_OPERATIONS);
    assert_eq!(
        h.encode().expect("encode"),
        at,
        "re-encodes byte-identically"
    );
    let over = minimal_hello_with_ops(65);
    assert!(
        matches!(Hello::decode(&over), Err(BodyError::Rule(_))),
        "65 are refused"
    );
}

/// The minimal accept vector with key 20 replaced by `readiness`, built from nv-stx-dcbor values (never the hello
/// encoder).
fn minimal_hello_with_readiness(readiness: Vec<(DValue, DValue)>) -> Vec<u8> {
    let f = lines("accept")
        .into_iter()
        .find(|f| f[1] == "hello" && f[2] == "minimal")
        .expect("vector");
    let DValue::Map(mut entries) =
        nv_stx_dcbor::decode(&unhex(f[4]), nv_stx_dcbor::MAX_CAP).expect("dcbor")
    else {
        panic!("not a map")
    };
    for (k, v) in entries.iter_mut() {
        if *k == u(20) {
            *v = DValue::Map(readiness);
            break;
        }
    }
    nv_stx_dcbor::encode(&DValue::Map(entries)).expect("encode")
}

/// SEAM-23 owner ruling RE-1 (10 November 2026): HELLO key 20.4 `role_assignment`. `true` with roles round-trips
/// byte-identically; a HELLO without key 4 (every vector written before it) decodes as `false`, and `false` is
/// encoded by leaving key 4 out, so those bytes are unchanged; the R-C1 vector's uint under key 4 is not a source.
#[test]
fn ct_con_44_readiness_key_4_role_assignment_round_trips_and_absent_is_false() {
    let role = |name: &str| DValue::Map(vec![(u(1), DValue::Text(name.to_owned())), (u(2), u(1))]);
    let with = minimal_hello_with_readiness(vec![
        (u(1), DValue::Bool(true)),
        (u(2), DValue::Bool(true)),
        (u(3), DValue::Array(vec![role("ingress"), role("storage")])),
        (u(4), DValue::Bool(true)),
    ]);
    let h = Hello::decode(&with).expect("key 20.4 true decodes");
    assert!(h.readiness.role_assignment);
    let names: Vec<&str> = h.readiness.roles.iter().map(|r| r.role.as_str()).collect();
    assert_eq!(names, ["ingress", "storage"]);
    assert_eq!(
        h.encode().expect("encode"),
        with,
        "re-encodes byte-identically"
    );

    // absent: false, and the bytes of a HELLO with false are the bytes without the key
    let without = minimal_hello_with_readiness(vec![
        (u(1), DValue::Bool(true)),
        (u(2), DValue::Bool(true)),
        (u(3), DValue::Array(vec![role("storage")])),
    ]);
    let mut h = Hello::decode(&without).expect("no key 20.4 decodes");
    assert!(!h.readiness.role_assignment, "absent is no source");
    assert_eq!(h.encode().expect("encode"), without);
    h.readiness.role_assignment = true;
    let flipped = h.encode().expect("encode");
    assert_ne!(flipped, without, "true is on the wire");
    assert!(
        Hello::decode(&flipped)
            .expect("decode")
            .readiness
            .role_assignment
    );

    // an explicit false reads as false and re-encodes without the key
    let explicit = minimal_hello_with_readiness(vec![
        (u(1), DValue::Bool(true)),
        (u(2), DValue::Bool(true)),
        (u(3), DValue::Array(vec![role("storage")])),
        (u(4), DValue::Bool(false)),
    ]);
    let h = Hello::decode(&explicit).expect("explicit false decodes");
    assert!(!h.readiness.role_assignment);
    assert_eq!(h.encode().expect("encode"), without);

    // every accept vector (none carries key 20.4) reads as no source
    for f in lines("accept").into_iter().filter(|f| f[1] == "hello") {
        let h = Hello::decode(&unhex(f[4])).expect("accept vector");
        assert!(!h.readiness.role_assignment, "{}", f[2]);
    }
    // the R-C1 ignore vector put a uint under the then-unlisted key 4: still ignored, still no source
    let f = lines("ignore")
        .into_iter()
        .find(|f| f[1] == "hello" && f[2] == "readiness-unknown-key-4")
        .expect("vector");
    let h = Hello::decode(&unhex(f[4])).expect("ignore vector");
    assert!(!h.readiness.role_assignment);
}

// ---- the schema TOMLs against the Rust enums (the reference holds them to the seam tables)

/// The `[[<table>]]` blocks of a flat TOML file as (key, raw value) lists.
fn toml_blocks(src: &str, table: &str) -> Vec<Vec<(String, String)>> {
    let marker = format!("[[{table}]]");
    let mut out: Vec<Vec<(String, String)>> = Vec::new();
    for line in src.lines() {
        let line = line.trim();
        if line == marker {
            out.push(Vec::new());
        } else if let (Some(block), Some((k, v))) = (out.last_mut(), line.split_once(" = ")) {
            block.push((k.trim().to_owned(), v.trim().trim_matches('"').to_owned()));
        }
    }
    out
}

fn get<'a>(block: &'a [(String, String)], key: &str) -> &'a str {
    block
        .iter()
        .find(|(k, _)| k == key)
        .map(|(_, v)| v.as_str())
        .unwrap_or_else(|| panic!("no {key}"))
}

#[test]
fn ct_con_41_frame_types_toml_matches_the_enum() {
    assert!(FRAME_TYPES_TOML.starts_with("x-nv-stx-seam = \"SEAM-23\"\n"));
    let blocks = toml_blocks(FRAME_TYPES_TOML, "frame-type");
    assert_eq!(blocks.len(), FrameType::ALL.len());
    for (block, t) in blocks.iter().zip(FrameType::ALL) {
        let code = get(block, "code");
        assert_eq!(code, format!("0x{:02x}", t.code()), "{}", t.name());
        assert_eq!(get(block, "name"), t.name());
        let dir = match t.direction() {
            Direction::CardToConsole => "card-to-console",
            Direction::ConsoleToCard => "console-to-card",
            Direction::Either => "either",
            Direction::RequestSender => "request-sender",
        };
        assert_eq!(get(block, "direction"), dir, "{}", t.name());
        let stream = match t.placement() {
            Placement::Session => "session",
            Placement::New => "new",
            Placement::Existing => "existing",
            Placement::ExistingOrSession => "existing-or-session",
        };
        assert_eq!(get(block, "stream"), stream, "{}", t.name());
    }
    for code in 0u8..=255 {
        let listed = blocks
            .iter()
            .any(|b| get(b, "code") == format!("0x{code:02x}"));
        assert_eq!(
            FrameType::try_from(code).is_ok(),
            listed,
            "code {code:#04x}"
        );
    }
}

#[test]
fn ct_con_41_features_toml_matches_the_constants() {
    assert!(FEATURES_TOML.starts_with("x-nv-stx-seam = \"SEAM-23\"\n"));
    let blocks = toml_blocks(FEATURES_TOML, "feature");
    assert_eq!(blocks.len(), feature::NAMED.len());
    let mut all = FeatureSet::EMPTY;
    for (block, (bit, name, stage)) in blocks.iter().zip(feature::NAMED) {
        assert_eq!(get(block, "bit"), bit.to_string());
        assert_eq!(get(block, "name"), name);
        assert_eq!(get(block, "first_stage"), stage);
        all = all.with(bit);
    }
    assert_eq!(all, FeatureSet::KNOWN_V1);
}
