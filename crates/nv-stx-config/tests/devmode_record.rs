//! The `0x8050 DevelopmentModeTransition` payload codec (SEAM-19 §3.21; nv-stx3's ruling of 7 November 2026) against
//! the golden vectors of the independent reference `tools/fixture-ref/devmode_record_ref.py`, plus a round trip of a
//! record built in Rust and the rule checks of `encode`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::devmode::{FreshAdmission, NodeMode, Requalification};
use nv_stx_config::devmode_record::{
    DevelopmentModeRecord, PAYLOAD_VERSION, PAYLOAD_VERSION_REQUALIFY, RECORD_TYPE, RecordError,
    TTY_MAX_BYTES, decode, encode,
};
use nv_stx_types::generation::{DevelopmentEpoch, KeyEpoch};

const VECTORS: &str = include_str!("vectors/devmode-record-v1.txt");
const VECTORS_V2: &str = include_str!("vectors/devmode-record-v2.txt");

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length in {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The vectors' byte field: "+"-joined parts, each lowercase hex or `<hh>*<n>` (n copies of byte hh); `-` is no bytes.
fn unpack(field: &str) -> Vec<u8> {
    if field == "-" {
        return Vec::new();
    }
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
    parse(VECTORS)
}

fn vectors_v2() -> Vec<Vector> {
    parse(VECTORS_V2)
}

fn parse(text: &str) -> Vec<Vector> {
    text.lines()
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

fn sample() -> DevelopmentModeRecord {
    DevelopmentModeRecord {
        mode: NodeMode::Development,
        development_epoch: DevelopmentEpoch::new(2).unwrap(),
        actor_uid: 0,
        actor_tty: Some("pts/0".to_owned()),
        requalification: None,
    }
}

/// The requalification of the v2 reference's `rec2()`: production at the disable's epoch 3, key epoch 4.
fn sample_v2() -> DevelopmentModeRecord {
    DevelopmentModeRecord {
        mode: NodeMode::Production,
        development_epoch: DevelopmentEpoch::new(3).unwrap(),
        actor_uid: 0,
        actor_tty: Some("pts/0".to_owned()),
        requalification: Some(Requalification {
            dev_artifacts_removed: true,
            verified_core_restored: true,
            verified_providers_and_config_restored: true,
            state_sanitized_or_reprovisioned: true,
            rotated_key_epoch: KeyEpoch::new(4).unwrap(),
            fresh_admission: Some(FreshAdmission {
                admission_id: [0x5a; 16],
                issued_at_ms: 1_793_491_200_001,
                decision_sha256: [0xa5; 32],
            }),
        }),
    }
}

#[test]
fn the_record_type_is_0x8050_and_critical() {
    assert_eq!(RECORD_TYPE, 0x8050);
    assert_eq!(RECORD_TYPE & 0x8000, 0x8000, "SEAM-19 §3.20: critical");
    assert_eq!(PAYLOAD_VERSION, 1);
    assert_eq!(PAYLOAD_VERSION_REQUALIFY, 2);
    assert_eq!(TTY_MAX_BYTES, 64);
}

#[test]
fn accept_vectors_decode_and_re_encode_byte_identically() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(
            u64::from(rec.mode.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: mode",
            v.label
        );
        assert_eq!(
            encode(&rec).unwrap(),
            v.bytes,
            "{}: re-encoding differs",
            v.label
        );
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION, "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 15, "accept vectors read");
}

#[test]
fn refuse_vectors_are_refused_with_their_class() {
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
fn an_unknown_payload_version_is_refused_by_type() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-version") {
        let version = v.arg.parse::<u16>().unwrap();
        assert_eq!(
            decode(&v.bytes, version),
            Err(RecordError::UnknownPayloadVersion(version)),
            "{}",
            v.label
        );
        // ALLOW: the same bytes under version 1 decode
        assert!(decode(&v.bytes, PAYLOAD_VERSION).is_ok(), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 3);
}

#[test]
fn a_record_round_trips_for_every_mode() {
    for mode in NodeMode::ALL {
        let rec = DevelopmentModeRecord {
            mode,
            actor_tty: None,
            ..sample()
        };
        assert_eq!(
            decode(&encode(&rec).unwrap(), PAYLOAD_VERSION).unwrap(),
            rec
        );
    }
    let rec = sample();
    assert_eq!(
        decode(&encode(&rec).unwrap(), PAYLOAD_VERSION).unwrap(),
        rec
    );
}

#[test]
fn encode_refuses_what_decode_refuses() {
    for tty in ["", "pts\t0", "pts/é", "pts\u{7f}", &"t".repeat(65)] {
        let r = DevelopmentModeRecord {
            actor_tty: Some(tty.to_owned()),
            ..sample()
        };
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encoded {r:?}"
        );
    }
    // PRESERVE: the 64-byte bound itself encodes
    let r = DevelopmentModeRecord {
        actor_tty: Some("t".repeat(64)),
        ..sample()
    };
    assert!(encode(&r).is_ok());
}

// ALLOW: every v2 accept vector decodes under payload_version 2, re-encodes byte for byte and is written as v2.
#[test]
fn v2_accept_vectors_decode_and_re_encode_byte_identically() {
    let mut n = 0;
    for v in vectors_v2().iter().filter(|v| v.kind == "accept") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_REQUALIFY)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(
            u64::from(rec.mode.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: mode",
            v.label
        );
        assert!(rec.requalification.is_some(), "{}", v.label);
        assert_eq!(
            rec.payload_version(),
            PAYLOAD_VERSION_REQUALIFY,
            "{}",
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
    assert_eq!(n, 9, "v2 accept vectors read");
}

// DENY: every v2 refuse vector (no key 5, a false or missing flag, key 5 off the production step, unknown keys at
// either level, bad admission fields, non-canonical bytes) is refused under payload_version 2 with its class.
#[test]
fn v2_refuse_vectors_are_refused_with_their_class() {
    let mut n = 0;
    for v in vectors_v2().iter().filter(|v| v.kind == "refuse") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_REQUALIFY);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    assert_eq!(n, 56, "v2 refuse vectors read");
}

// DENY (forward-only): a v2 record under payload_version 1 is refused, key 5 never read as v1.
#[test]
fn a_v2_record_is_refused_under_v1() {
    let mut n = 0;
    for v in vectors_v2().iter().filter(|v| v.kind == "refuse-v1") {
        let got = decode(&v.bytes, PAYLOAD_VERSION);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        // ALLOW: the same bytes are a v2 record
        assert!(
            decode(&v.bytes, PAYLOAD_VERSION_REQUALIFY).is_ok(),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 2);
}

#[test]
fn a_requalification_round_trips_as_v2() {
    let rec = sample_v2();
    assert_eq!(rec.payload_version(), PAYLOAD_VERSION_REQUALIFY);
    let bytes = encode(&rec).unwrap();
    assert_eq!(decode(&bytes, PAYLOAD_VERSION_REQUALIFY).unwrap(), rec);
    assert_eq!(
        decode(&bytes, PAYLOAD_VERSION),
        Err(RecordError::UnknownKey)
    );
}

// DENY: encode refuses an incomplete requalification and one on any step but the one to production.
#[test]
fn encode_refuses_an_incomplete_or_misplaced_requalification() {
    type Edit = fn(&mut Requalification);
    let edits: [Edit; 5] = [
        |r| r.dev_artifacts_removed = false,
        |r| r.verified_core_restored = false,
        |r| r.verified_providers_and_config_restored = false,
        |r| r.state_sanitized_or_reprovisioned = false,
        |r| r.fresh_admission = None,
    ];
    for edit in edits {
        let mut rec = sample_v2();
        edit(rec.requalification.as_mut().unwrap());
        assert!(
            matches!(encode(&rec), Err(RecordError::Rule(_))),
            "encoded {rec:?}"
        );
    }
    for mode in NodeMode::ALL
        .into_iter()
        .filter(|m| *m != NodeMode::Production)
    {
        let rec = DevelopmentModeRecord {
            mode,
            ..sample_v2()
        };
        assert!(
            matches!(encode(&rec), Err(RecordError::Rule(_))),
            "encoded {mode:?}"
        );
    }
    // PRESERVE: the complete record encodes
    assert!(encode(&sample_v2()).is_ok());
}
