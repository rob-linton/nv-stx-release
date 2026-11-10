//! The `0x8082 ProviderDesiredState` payload codec and fold (S1.18 slice 2b; the SEAM-19 owner's ruling "2b ruling:
//! 0x8082" of 8 November 2026). CT ID CT-DEP-89, allocated by the SEAM-19 co-owner (the seam-document row follows).
//!
//! - Oracle: two golden vectors assembled BY HAND below as literal `nvstx-dcbor-v1` bytes, never produced by the
//!   codec. Decode gives the expected record, and encode gives the same bytes.
//! - PRESERVE: the goldens, a 32-byte instance, both `desired` codes, a large generation; the fold's last-wins and
//!   exact replay.
//! - DENY: an unknown or missing key, each wrong type, an unknown `payload_version`, a bad instance or `<d>`,
//!   generation 0, a zero or short `request_id`, a non-map, malformed bytes; `encode` of a bad instance or `<d>`; a
//!   fold whose generation goes backwards or repeats with a different record, and an undecodable `0x8082` frame.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::NonZeroU64;

use nv_stx_config::provider_desired::{
    Desired, FoldError, Frame, PAYLOAD_VERSION, ProviderDesiredState, RECORD_TYPE, RecordError,
    decode, encode, fold, is_instance_name, is_release_dir,
};
use nv_stx_dcbor::DValue;
use nv_stx_types::id::OperationId;

/// `"0123456789abcdef"` four times: a 64-character `<d>`.
const D_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

/// Golden A, by hand: `{1: "cp-023", 2: 1, 3: D_A, 4: 7, 5: h'0102..10'}`.
#[rustfmt::skip]
const GOLDEN_A: &[u8] = &[
    0xa5,                                           // map, 5 pairs
    0x01,                                           // key 1 (instance)
    0x66, b'c', b'p', b'-', b'0', b'2', b'3',       //   tstr, 6 bytes: "cp-023"
    0x02,                                           // key 2 (desired)
    0x01,                                           //   uint 1: running
    0x03,                                           // key 3 (expected_release)
    0x78, 0x40,                                     //   tstr, 1-byte length follows: 64 bytes
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, //   "01234567"
    0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66, //   "89abcdef"
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, //   (x4: 64 characters in all)
    0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37,
    0x38, 0x39, 0x61, 0x62, 0x63, 0x64, 0x65, 0x66,
    0x04,                                           // key 4 (generation)
    0x07,                                           //   uint 7 (immediate)
    0x05,                                           // key 5 (request_id)
    0x50,                                           //   bstr, 16 bytes
    0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08,
    0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10,
];

/// Golden B, by hand: `{1: "authn-ldap", 2: 2, 3: "f" x 64, 4: 1000, 5: h'ff' x 16}`.
#[rustfmt::skip]
const GOLDEN_B: &[u8] = &[
    0xa5,                                           // map, 5 pairs
    0x01,                                           // key 1 (instance)
    0x6a, b'a', b'u', b't', b'h', b'n', b'-',       //   tstr, 10 bytes: "authn-ldap"
    b'l', b'd', b'a', b'p',
    0x02,                                           // key 2 (desired)
    0x02,                                           //   uint 2: stopped
    0x03,                                           // key 3 (expected_release)
    0x78, 0x40,                                     //   tstr, 64 bytes, all "f" (0x66)
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66,
    0x04,                                           // key 4 (generation)
    0x19, 0x03, 0xe8,                               //   uint, 2-byte argument: 1000
    0x05,                                           // key 5 (request_id)
    0x50,                                           //   bstr, 16 bytes, all 0xff
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
];

fn op(b: [u8; 16]) -> OperationId {
    OperationId::from_bytes(b).unwrap()
}

fn seq16() -> [u8; 16] {
    core::array::from_fn(|i| u8::try_from(i + 1).unwrap())
}

fn golden_a() -> ProviderDesiredState {
    ProviderDesiredState {
        instance: "cp-023".to_owned(),
        desired: Desired::Running,
        expected_release: D_A.to_owned(),
        generation: NonZeroU64::new(7).unwrap(),
        request_id: op(seq16()),
    }
}

fn golden_b() -> ProviderDesiredState {
    ProviderDesiredState {
        instance: "authn-ldap".to_owned(),
        desired: Desired::Stopped,
        expected_release: "f".repeat(64),
        generation: NonZeroU64::new(1000).unwrap(),
        request_id: op([0xff; 16]),
    }
}

/// Golden A's fields as a key list, for building refusal cases through `nv-stx-dcbor` (never through the codec).
fn fields_a() -> Vec<(DValue, DValue)> {
    vec![
        (DValue::Uint(1), DValue::Text("cp-023".to_owned())),
        (DValue::Uint(2), DValue::Uint(1)),
        (DValue::Uint(3), DValue::Text(D_A.to_owned())),
        (DValue::Uint(4), DValue::Uint(7)),
        (DValue::Uint(5), DValue::Bytes(seq16().to_vec())),
    ]
}

fn bytes_of(entries: Vec<(DValue, DValue)>) -> Vec<u8> {
    nv_stx_dcbor::encode(&DValue::Map(entries)).unwrap()
}

fn with(key: u64, value: DValue) -> Vec<u8> {
    let mut e = fields_a();
    e.retain(|(k, _)| *k != DValue::Uint(key));
    e.push((DValue::Uint(key), value));
    bytes_of(e)
}

fn without(key: u64) -> Vec<u8> {
    let mut e = fields_a();
    e.retain(|(k, _)| *k != DValue::Uint(key));
    bytes_of(e)
}

fn class(bytes: &[u8]) -> &'static str {
    decode(bytes, PAYLOAD_VERSION).unwrap_err().class()
}

#[test]
fn ct_dep_89_the_record_type_and_version() {
    assert_eq!(RECORD_TYPE, 0x8082);
    assert_ne!(RECORD_TYPE & 0x8000, 0, "a critical record (bit 15)");
    assert_eq!(PAYLOAD_VERSION, 1);
}

#[test]
fn ct_dep_89_the_hand_built_goldens_decode_and_re_encode_byte_for_byte() {
    for (bytes, want) in [(GOLDEN_A, golden_a()), (GOLDEN_B, golden_b())] {
        assert_eq!(decode(bytes, PAYLOAD_VERSION).unwrap(), want);
        assert_eq!(encode(&want).unwrap(), bytes);
    }
    // the same bytes through the generic decoder: the hand bytes are one canonical nvstx-dcbor-v1 item
    assert!(nv_stx_dcbor::decode(GOLDEN_A, nv_stx_dcbor::MAX_CAP).is_ok());
}

#[test]
fn ct_dep_89_preserve_edges_round_trip() {
    let mut r = golden_a();
    r.instance = format!("a{}", "-".repeat(31)); // 32 bytes, the longest
    r.generation = NonZeroU64::new(u64::MAX).unwrap();
    r.desired = Desired::Stopped;
    let bytes = encode(&r).unwrap();
    assert_eq!(decode(&bytes, PAYLOAD_VERSION).unwrap(), r);
    for d in Desired::ALL {
        assert_eq!(Desired::from_code(u64::from(d.code())), Some(d));
    }
    assert_eq!(
        (Desired::Running.name(), Desired::Stopped.name()),
        ("running", "stopped")
    );
}

#[test]
fn ct_dep_89_an_unknown_payload_version_is_refused() {
    for v in [0, 2] {
        assert_eq!(
            decode(GOLDEN_A, v).unwrap_err(),
            RecordError::UnknownPayloadVersion(v)
        );
    }
}

#[test]
fn ct_dep_89_an_unknown_key_is_refused() {
    assert_eq!(class(&with(6, DValue::Uint(0))), "UnknownKey");
    assert_eq!(class(&with(0, DValue::Uint(0))), "UnknownKey");
    // the key list itself is accepted: re-encoding golden A's fields gives golden A
    assert_eq!(bytes_of(fields_a()), GOLDEN_A);
    let mut e = fields_a();
    e.push((DValue::Text("x".into()), DValue::Uint(0)));
    assert_eq!(class(&bytes_of(e)), "UnknownKey");
}

#[test]
fn ct_dep_89_a_missing_key_is_refused() {
    for key in 1..=5 {
        assert_eq!(class(&without(key)), "Rule", "key {key}");
    }
}

#[test]
fn ct_dep_89_a_wrong_type_is_refused() {
    let cases = [
        (1, DValue::Uint(1)),
        (2, DValue::Text("running".into())),
        (3, DValue::Bytes(vec![0x11; 32])),
        (4, DValue::Text("7".into())),
        (4, DValue::Nint(6)),
        (5, DValue::Text("x".into())),
        (5, DValue::Uint(1)),
    ];
    for (key, value) in cases {
        assert_eq!(
            class(&with(key, value.clone())),
            "Rule",
            "key {key}: {value:?}"
        );
    }
    assert_eq!(class(&bytes_of(vec![])), "Rule");
    assert_eq!(class(&[0x80]), "Rule", "an array, not a map");
}

#[test]
fn ct_dep_89_bad_values_are_refused() {
    let bad = [
        (2, DValue::Uint(0)),
        (2, DValue::Uint(3)),
        (4, DValue::Uint(0)),
        (5, DValue::Bytes(vec![0; 16])),
        (5, DValue::Bytes(vec![1; 15])),
        (5, DValue::Bytes(vec![1; 17])),
        (1, DValue::Text(String::new())),
        (1, DValue::Text("-cp".into())),
        (1, DValue::Text("CP-023".into())),
        (1, DValue::Text("cp_023".into())),
        (1, DValue::Text("cp.023".into())),
        (1, DValue::Text("a".repeat(33))),
        (3, DValue::Text("0".repeat(64))),
        (3, DValue::Text(D_A.to_uppercase())),
        (3, DValue::Text("a".repeat(63))),
        (3, DValue::Text("a".repeat(65))),
        (3, DValue::Text(format!("{}g", "a".repeat(63)))),
    ];
    for (key, value) in bad {
        assert_eq!(
            class(&with(key, value.clone())),
            "Rule",
            "key {key}: {value:?}"
        );
    }
}

#[test]
fn ct_dep_89_malformed_bytes_are_refused() {
    let mut trailing = GOLDEN_A.to_vec();
    trailing.push(0x00);
    assert_eq!(class(&trailing), "Malformed");
    // keys 2 and 1 swapped: not in canonical order
    let mut swapped = vec![0xa2, 0x02, 0x01, 0x01, 0x66];
    swapped.extend_from_slice(b"cp-023");
    assert_eq!(class(&swapped), "Malformed");
    assert_eq!(class(&GOLDEN_A[..GOLDEN_A.len() - 1]), "Malformed");
}

#[test]
fn ct_dep_89_encode_refuses_what_decode_refuses() {
    for instance in ["", "-a", "A", "a_b", &"a".repeat(33)] {
        let mut r = golden_a();
        r.instance = instance.to_owned();
        assert_eq!(encode(&r).unwrap_err().class(), "Rule", "{instance:?}");
    }
    for d in ["0".repeat(64), D_A.to_uppercase(), "a".repeat(63)] {
        let mut r = golden_a();
        r.expected_release = d.clone();
        assert_eq!(encode(&r).unwrap_err().class(), "Rule", "{d}");
    }
    // generation 0 and an all-zero request_id cannot be built: NonZeroU64 and OperationId::from_bytes refuse them
    assert!(NonZeroU64::new(0).is_none());
    assert!(OperationId::from_bytes([0; 16]).is_err());
}

#[test]
fn ct_dep_89_the_validators() {
    assert!(is_instance_name("cp-023") && is_instance_name("0") && is_instance_name("nvi-01-dms"));
    assert!(!is_instance_name("") && !is_instance_name("-") && !is_instance_name("a b"));
    assert!(is_release_dir(D_A) && !is_release_dir(&"0".repeat(64)));
}

fn rec(instance: &str, generation: u64, desired: Desired, id: u8) -> Vec<u8> {
    encode(&ProviderDesiredState {
        instance: instance.to_owned(),
        desired,
        expected_release: D_A.to_owned(),
        generation: NonZeroU64::new(generation).unwrap(),
        request_id: op([id; 16]),
    })
    .unwrap()
}

fn frame(payload: &[u8]) -> Frame<'_> {
    Frame {
        record_type: RECORD_TYPE,
        payload_version: PAYLOAD_VERSION,
        payload,
    }
}

#[test]
fn ct_dep_89_the_fold_takes_the_last_record_per_instance() {
    assert!(fold(Vec::<Frame<'_>>::new()).unwrap().is_empty());
    let a1 = rec("cp-023", 1, Desired::Running, 1);
    let b1 = rec("cp-005", 4, Desired::Running, 2);
    let a2 = rec("cp-023", 2, Desired::Stopped, 3);
    let junk = [0xffu8, 0x00];
    let frames = vec![
        frame(&a1),
        // another record type is skipped, whatever its payload
        Frame {
            record_type: 0x8081,
            payload_version: 9,
            payload: &junk,
        },
        frame(&b1),
        frame(&a2),
        frame(&a2), // an exact replay of the same generation
    ];
    let m = fold(frames).unwrap();
    assert_eq!(m.len(), 2);
    assert_eq!(m["cp-023"], decode(&a2, 1).unwrap());
    assert_eq!(m["cp-005"], decode(&b1, 1).unwrap());
    assert_eq!(m["cp-023"].desired, Desired::Stopped);
}

#[test]
fn ct_dep_89_a_generation_going_backwards_is_corrupt() {
    let a5 = rec("cp-023", 5, Desired::Running, 1);
    let a4 = rec("cp-023", 4, Desired::Stopped, 2);
    let b1 = rec("cp-005", 1, Desired::Running, 3);
    // another instance's lower generation is not backwards
    assert!(fold(vec![frame(&a5), frame(&b1)]).is_ok());
    assert_eq!(
        fold(vec![frame(&a5), frame(&b1), frame(&a4)]).unwrap_err(),
        FoldError::GenerationBackwards {
            instance: "cp-023".into(),
            last: 5,
            got: 4
        }
    );
}

#[test]
fn ct_dep_89_a_generation_reused_with_another_record_is_corrupt() {
    let a = rec("cp-023", 3, Desired::Running, 1);
    let a_other = rec("cp-023", 3, Desired::Stopped, 2);
    assert_eq!(
        fold(vec![frame(&a), frame(&a_other)]).unwrap_err(),
        FoldError::GenerationReused {
            instance: "cp-023".into(),
            generation: 3
        }
    );
}

#[test]
fn ct_dep_89_an_undecodable_0x8082_frame_is_corrupt_never_skipped() {
    let a1 = rec("cp-023", 1, Desired::Running, 1);
    let a2 = rec("cp-023", 2, Desired::Running, 2);
    let zero_gen = with(4, DValue::Uint(0));
    let got = fold(vec![frame(&a1), frame(&zero_gen), frame(&a2)]).unwrap_err();
    assert!(
        matches!(
            got,
            FoldError::Record {
                index: 1,
                error: RecordError::Rule(_)
            }
        ),
        "{got:?}"
    );
    let v2 = Frame {
        payload_version: 2,
        ..frame(&a1)
    };
    assert_eq!(
        fold(vec![v2]).unwrap_err(),
        FoldError::Record {
            index: 0,
            error: RecordError::UnknownPayloadVersion(2)
        }
    );
}
