//! CT-DEP-76's method (INV-DEP-62 strict host-journal payloads) applied to the `0x8032 InstallationRecord` payload
//! codec (SEAM-19 §3.17, §3.20 registry row `0x8032`; owner ruling Q4): the codec against the golden vectors of the
//! independent reference `tools/fixture-ref/installation_record_ref.py`, which reads the registered code names from
//! `schemas/errors/*.v1.toml` itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::helper::{HostedInstance, MAX_GENERATION};
use nv_stx_config::installation_record::{
    InstallationRecord, InstallationState, PAYLOAD_VERSION, PAYLOAD_VERSION_STAGED, RECORD_TYPE,
    RecordError, decode, encode,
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

/// S2.2 task 5b: payload version 2 carries state 6 `staged`, round-trips byte for byte, and is the version the
/// record names; under version 1 the same bytes are refused.
#[test]
fn ct_dep_76_installation_record_preserve_v2_staged_round_trips() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_STAGED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.state, InstallationState::Staged, "{}", v.label);
        assert_eq!(u64::from(rec.state.code()), v.arg.parse::<u64>().unwrap());
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION_STAGED);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        // DENY: state 6 is never a version-1 record
        assert!(
            matches!(decode(&v.bytes, PAYLOAD_VERSION), Err(RecordError::Rule(_))),
            "{}: accepted as version 1",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 2, "accept-v2 vectors read");
    // every version-1 accept vector names version 1
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION).unwrap().payload_version(),
            PAYLOAD_VERSION
        );
    }
}

/// S2.2 task 5b, DENY: version 2 carries state 6 only, with the same key rules as version 1.
#[test]
fn ct_dep_76_installation_record_deny_v2_refuse_vectors_by_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v2") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_STAGED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    assert_eq!(n, 8, "refuse-v2 vectors read");
}

#[test]
fn ct_dep_76_installation_record_preserve_covers_every_state_and_bound() {
    let recs: Vec<InstallationRecord> = vectors()
        .iter()
        .filter(|v| v.kind == "accept" || v.kind == "accept-v2")
        .map(|v| {
            let version = if v.kind == "accept" {
                PAYLOAD_VERSION
            } else {
                PAYLOAD_VERSION_STAGED
            };
            decode(&v.bytes, version).unwrap()
        })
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
    assert_eq!(n, 35, "refuse vectors read");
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
        InstallationRecord {
            state: InstallationState::Staged,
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
            "dep_code on staged",
            InstallationRecord {
                state: InstallationState::Staged,
                dep_code: Some("DEP_HELPER_REFUSED".into()),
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
        // S2.2 task 5b: version 2's one state (SEAM-16 §3.7.2 Staged)
        (6, "staged"),
    ];
    assert_eq!(InstallationState::ALL.len(), ruling.len());
    for (s, (code, name)) in InstallationState::ALL.into_iter().zip(ruling) {
        assert_eq!(s.code(), code, "{name}");
        assert_eq!(s.name(), name);
        assert_eq!(InstallationState::from_code(u64::from(code)), Some(s));
    }
    assert_eq!(InstallationState::from_code(0), None);
    assert_eq!(InstallationState::from_code(7), None);
}
