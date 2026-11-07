//! The `0x8050 DevelopmentModeTransition` payload codec (SEAM-19 §3.21; nv-stx3's ruling of 7 November 2026) against
//! the golden vectors of the independent reference `tools/fixture-ref/devmode_record_ref.py`, plus a round trip of a
//! record built in Rust and the rule checks of `encode`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::devmode::NodeMode;
use nv_stx_config::devmode_record::{
    DevelopmentModeRecord, PAYLOAD_VERSION, RECORD_TYPE, RecordError, TTY_MAX_BYTES, decode, encode,
};
use nv_stx_types::generation::DevelopmentEpoch;

const VECTORS: &str = include_str!("vectors/devmode-record-v1.txt");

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

fn sample() -> DevelopmentModeRecord {
    DevelopmentModeRecord {
        mode: NodeMode::Development,
        development_epoch: DevelopmentEpoch::new(2).unwrap(),
        actor_uid: 0,
        actor_tty: Some("pts/0".to_owned()),
    }
}

#[test]
fn the_record_type_is_0x8050_and_critical() {
    assert_eq!(RECORD_TYPE, 0x8050);
    assert_eq!(RECORD_TYPE & 0x8000, 0x8000, "SEAM-19 §3.20: critical");
    assert_eq!(PAYLOAD_VERSION, 1);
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
