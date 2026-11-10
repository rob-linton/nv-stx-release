//! CT-DEP-76's method (INV-DEP-62 strict host-journal payloads) applied to the `0x8032 InstallationRecord` payload
//! codec (SEAM-19 §3.17, §3.20 registry row `0x8032`; owner ruling Q4): the codec against the golden vectors of the
//! independent reference `tools/fixture-ref/installation_record_ref.py`, which reads the registered code names from
//! `schemas/errors/*.v1.toml` itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::helper::{HostedInstance, MAX_GENERATION};
use nv_stx_config::installation_record::{
    DesiredState, InstallationRecord, InstallationState, PAYLOAD_VERSION, PAYLOAD_VERSION_DESIRED,
    RECORD_TYPE, RecordError, decode, decode_up_to, encode,
};
use nv_stx_types::id::InstallationId;

const VECTORS: &str = include_str!("vectors/installation-record-v1.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vectors' byte field: "+"-joined parts, each lowercase hex or `<hh>*<n>` (n copies of byte hh).
fn unpack(field: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for part in field.split('+') {
        match part.split_once('*') {
            Some((b, n)) => {
                let byte = hex(b);
                assert_eq!(byte.len(), 1, "run part {part}");
                out.extend(std::iter::repeat_n(byte[0], n.parse::<usize>().unwrap()));
            }
            None => out.extend(hex(part)),
        }
    }
    out
}

struct Vector {
    kind: String,
    label: String,
    arg: String,
    bytes: Vec<u8>,
}

fn vectors() -> Vec<Vector> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
        .map(|l| {
            let f: Vec<&str> = l.split(' ').collect();
            assert_eq!(f.len(), 4, "vector line {l}");
            Vector {
                kind: f[0].to_owned(),
                label: f[1].to_owned(),
                arg: f[2].to_owned(),
                bytes: unpack(f[3]),
            }
        })
        .collect()
}

fn vector(label: &str) -> Vector {
    vectors().into_iter().find(|v| v.label == label).unwrap()
}

#[test]
fn ct_dep_76_installation_record_preserve_accept_vectors_round_trip() {
    assert_eq!(RECORD_TYPE, 0x8032);
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(
            u64::from(rec.state.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: state",
            v.label
        );
        assert_eq!(
            encode(&rec).unwrap(),
            v.bytes,
            "{}: re-encoding differs",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 9, "accept vectors read");
}

#[test]
fn ct_dep_76_installation_record_preserve_covers_every_state_and_bound() {
    let recs: Vec<InstallationRecord> = vectors()
        .iter()
        .filter(|v| v.kind == "accept")
        .map(|v| decode(&v.bytes, PAYLOAD_VERSION).unwrap())
        .collect();
    for s in InstallationState::ALL {
        assert!(
            recs.iter().any(|r| r.state == s),
            "no accept vector for {}",
            s.name()
        );
    }
    // the SEAM-16 owner ruling on key 6: a registered EXT_* code is as valid as a DEP_* one
    for code in [
        "DEP_HELPER_REFUSED",
        "EXT_PACKAGE_REJECTED",
        "DEP_GENERATION_CONFLICT",
    ] {
        assert!(
            recs.iter().any(|r| r.dep_code.as_deref() == Some(code)),
            "no failed vector with {code}"
        );
    }
    assert!(recs.iter().any(|r| r.generation == 1));
    assert!(recs.iter().any(|r| r.generation == MAX_GENERATION));
    assert!(recs.iter().any(|r| r.instance.as_str() == "cp-020"));
    assert!(recs.iter().any(|r| r.instance.as_str() == "cp-023"));
    assert!(recs.iter().any(|r| r.floor.is_some()));
}

#[test]
fn ct_dep_76_installation_record_deny_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse") {
        let got = decode(&v.bytes, PAYLOAD_VERSION);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    // 37: S2.2 task 5b's desired-disabled-in-v1 and desired-enabled-in-v1 (key 8 is version 2's only)
    assert_eq!(n, 37, "refuse vectors read");
}

/// S2.2 task 5b, PRESERVE: payload version 2 is a record whose desired state is `disabled` (key 8 = 2) in any
/// effective state; it round-trips byte for byte and is the version the record names. Every version-1 accept vector
/// is desired `enabled` and names version 1.
#[test]
fn ct_dep_76_installation_record_preserve_v2_desired_disabled_round_trips() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_DESIRED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.desired, DesiredState::Disabled, "{}", v.label);
        assert_eq!(u64::from(rec.state.code()), v.arg.parse::<u64>().unwrap());
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_DESIRED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        // DENY: key 8 is never a version-1 key
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 4, "accept-v2 vectors read");
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION).unwrap();
        assert_eq!(rec.desired, DesiredState::Enabled, "{}", v.label);
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION, "{}", v.label);
    }
}

/// S2.2 task 5b, DENY (the SEAM-19 owner's pinned downgrade behaviour): a reader of version 1 only, as main's codec
/// before this change and every older core, refuses each version-2 frame as `UnknownPayloadVersion(2)`, by type and
/// before reading a byte, never skipping it (the journal store then opens `ReadOnly`, SEAM-19 §3.20). The same bytes
/// decode under this build's gate, so only the version refused them.
#[test]
fn ct_dep_76_installation_record_deny_a_v1_only_reader_refuses_v2() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION),
            Err(RecordError::UnknownPayloadVersion(2)),
            "{}",
            v.label
        );
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_DESIRED, PAYLOAD_VERSION_DESIRED).is_ok(),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 4);
    // PRESERVE: the version-1 reader still reads every version-1 accept vector
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION, PAYLOAD_VERSION).is_ok(),
            "{}",
            v.label
        );
    }
}

/// S2.2 task 5b, DENY: version 2 needs key 8 = 2 and keeps every version-1 key rule; state 6 does not exist.
#[test]
fn ct_dep_76_installation_record_deny_v2_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v2") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_DESIRED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    assert_eq!(n, 10, "refuse-v2 vectors read");
}

/// S2.2 task 5b, the SEAM-19 owner's two exact-shape rules, so a record has exactly one encoding. DENY: a version-1
/// frame carrying key 8 (enabled or disabled) is `UnknownKey`; a version-2 frame without key 8, or with key 8 = 1
/// (enabled), is `DesiredShape`, before any field rule (the owner's ruling: its own variant, its own class and text).
/// PRESERVE: the same record as version 1 without key 8 decodes, as desired enabled.
#[test]
fn ct_dep_76_installation_record_deny_desired_has_one_encoding() {
    assert_eq!(RecordError::DesiredShape.class(), "DesiredShape");
    assert_eq!(
        RecordError::DesiredShape.to_string(),
        "0x8032 payload: `desired` (key 8) is valid only in payload_version 2 with value disabled"
    );
    for label in ["desired-disabled-in-v1", "desired-enabled-in-v1"] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{label}"
        );
    }
    for label in [
        "no-desired-in-v2",
        "desired-1-in-v2",
        "no-desired-dep-code-on-active-v2",
    ] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_DESIRED),
            Err(RecordError::DesiredShape),
            "{label}"
        );
    }
    // PRESERVE: the v2-without-key-8 bytes are exactly the version-1 active record, which decodes as enabled
    assert_eq!(vector("no-desired-in-v2").bytes, vector("active").bytes);
    let rec = decode(&vector("no-desired-in-v2").bytes, PAYLOAD_VERSION).unwrap();
    assert_eq!(rec.desired, DesiredState::Enabled);
    assert_eq!(rec.payload_version(), PAYLOAD_VERSION);
    // key 8 with a value that encodes no record stays a Rule refusal
    assert!(matches!(
        decode(&vector("desired-3-in-v2").bytes, PAYLOAD_VERSION_DESIRED),
        Err(RecordError::Rule(_))
    ));
}

#[test]
fn ct_dep_76_installation_record_deny_unknown_payload_version_is_typed() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-version") {
        let version = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode(&v.bytes, version),
            Err(RecordError::UnknownPayloadVersion(version)),
            "{}",
            v.label
        );
        // the same bytes are a valid version-1 payload, so only the version refused them
        assert!(decode(&v.bytes, PAYLOAD_VERSION).is_ok(), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 2);
}

/// SEAM-02 INV-DM-24: an all-zero `installation_id` is refused by `InstallationId::from_bytes`, while the
/// reference's ID (bytes 0x21..=0x30) decodes to exactly that ID.
#[test]
fn ct_dep_76_installation_record_deny_all_zero_installation_id() {
    assert_eq!(
        decode(&vector("installation-id-zero").bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(
            "installation_id is all-zero, not an InstallationId"
        ))
    );
    let rec = decode(&vector("active").bytes, PAYLOAD_VERSION).unwrap();
    let want: [u8; 16] = std::array::from_fn(|i| 0x21 + u8::try_from(i).unwrap());
    assert_eq!(rec.installation_id.as_bytes(), &want);
}

/// The SEAM-16 owner ruling on key 6: the refusal of an unregistered name is the registry's, and the same record
/// with a registered name decodes.
#[test]
fn ct_dep_76_installation_record_deny_unregistered_dep_code() {
    assert_eq!(
        decode(&vector("dep-code-unregistered").bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(
            "dep_code is not a registered SEAM-20 code"
        ))
    );
    assert!(nv_stx_errors::registry::lookup_name("DEP_NOT_A_REGISTERED_CODE").is_none());
    assert!(decode(&vector("failed-dep-helper-refused").bytes, PAYLOAD_VERSION).is_ok());
}

fn active() -> InstallationRecord {
    InstallationRecord {
        installation_id: InstallationId::from_bytes([9; 16]).unwrap(),
        instance: "cp-023".parse::<HostedInstance>().unwrap(),
        artifact: [3; 32],
        generation: 4,
        state: InstallationState::Active,
        dep_code: None,
        floor: None,
        desired: DesiredState::Enabled,
    }
}

#[test]
fn ct_dep_76_installation_record_deny_encode_refuses_what_decode_refuses() {
    // PRESERVE: the base record and its failed and revoked forms encode and decode back to themselves.
    for good in [
        active(),
        InstallationRecord {
            state: InstallationState::Failed,
            dep_code: Some("EXT_PACKAGE_REJECTED".into()),
            ..active()
        },
        InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(4),
            ..active()
        },
        InstallationRecord {
            generation: MAX_GENERATION,
            ..active()
        },
        // S2.2 task 5b: desired disabled, in an active and a revoked record (payload version 2)
        InstallationRecord {
            desired: DesiredState::Disabled,
            ..active()
        },
        InstallationRecord {
            state: InstallationState::Revoked,
            floor: Some(4),
            desired: DesiredState::Disabled,
            ..active()
        },
    ] {
        assert_eq!(
            decode(&encode(&good).unwrap(), good.payload_version()).unwrap(),
            good
        );
    }
    let broken: Vec<(&str, InstallationRecord)> = vec![
        (
            "dep_code on active",
            InstallationRecord {
                dep_code: Some("DEP_HELPER_REFUSED".into()),
                ..active()
            },
        ),
        (
            "unregistered dep_code",
            InstallationRecord {
                state: InstallationState::Failed,
                dep_code: Some("DEP_NOT_A_REGISTERED_CODE".into()),
                ..active()
            },
        ),
        (
            "failed without dep_code",
            InstallationRecord {
                state: InstallationState::Failed,
                ..active()
            },
        ),
        (
            "floor without revoked",
            InstallationRecord {
                floor: Some(2),
                ..active()
            },
        ),
        (
            "revoked without floor",
            InstallationRecord {
                state: InstallationState::Revoked,
                ..active()
            },
        ),
        (
            "floor 0",
            InstallationRecord {
                state: InstallationState::Revoked,
                floor: Some(0),
                ..active()
            },
        ),
        (
            "generation 0",
            InstallationRecord {
                generation: 0,
                ..active()
            },
        ),
        (
            "generation 2^53",
            InstallationRecord {
                generation: MAX_GENERATION + 1,
                ..active()
            },
        ),
    ];
    for (what, r) in broken {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encode accepted: {what}"
        );
    }
}

/// The state codes the codec writes are the ones the owner ruling fixes (1 activating, 2 active, 3 failed,
/// 4 removed, 5 revoked; append-only, never 0), and no code outside them decodes.
#[test]
fn ct_dep_76_installation_record_oracle_state_codes() {
    let ruling = [
        (1, "activating"),
        (2, "active"),
        (3, "failed"),
        (4, "removed"),
        (5, "revoked"),
    ];
    assert_eq!(InstallationState::ALL.len(), ruling.len());
    for (s, (code, name)) in InstallationState::ALL.into_iter().zip(ruling) {
        assert_eq!(s.code(), code, "{name}");
        assert_eq!(s.name(), name);
        assert_eq!(InstallationState::from_code(u64::from(code)), Some(s));
    }
    assert_eq!(InstallationState::from_code(0), None);
    assert_eq!(InstallationState::from_code(6), None);
}
