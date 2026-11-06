//! The `0x0031 UploadProgress` payload codec (SEAM-19 §3.20 registry row `0x0031`; WP-D0-07 S1.7 PR-2a) against the
//! golden vectors of the independent reference `tools/fixture-ref/upload_progress_ref.py`, plus a round trip of a
//! record built in Rust and the bound checks of `encode`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::num::NonZeroU64;

use nv_stx_config::upload_progress::{
    MAX_RANGES, MAX_TEXT_BYTES, PAYLOAD_VERSION, ProgressState, RECORD_TYPE, RecordError,
    UploadProgressRecord, decode, encode, upload_id_hint,
};
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{PackageUploadId, PrincipalId};

const VECTORS: &str = include_str!("vectors/upload-progress-v1.txt");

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

fn sample() -> UploadProgressRecord {
    UploadProgressRecord {
        upload_id: PackageUploadId::from_bytes([7; 16]).unwrap(),
        owner: PrincipalId::from_bytes([9; 16]).unwrap(),
        artifact_kind: ArtifactKind::Core,
        package_id: "nv-stx-fixture".to_owned(),
        release_id: "fixture-0.3.0".to_owned(),
        version: "0.3.0".to_owned(),
        expected_digest: [1; 32],
        total_size: NonZeroU64::new(4096).unwrap(),
        expires_at_ms: 1_793_577_600_000,
        state: ProgressState::Open,
        received: vec![(0, 1024), (2048, 4096)],
        idempotency_key: "ik_0123456789abcdef".to_owned(),
        request_digest: [2; 32],
    }
}

#[test]
fn the_record_type_is_0x0031_and_not_critical() {
    assert_eq!(RECORD_TYPE, 0x0031);
    assert_eq!(
        RECORD_TYPE & 0x8000,
        0,
        "bit 15 clear: an undecodable frame never stops the journal"
    );
    assert_eq!(PAYLOAD_VERSION, 1);
}

#[test]
fn accept_vectors_decode_and_re_encode_byte_identically() {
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
        assert_eq!(upload_id_hint(&v.bytes), Some(rec.upload_id), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 25, "accept vectors read");
}

#[test]
fn accept_vectors_cover_every_state_kind_and_bound() {
    let recs: Vec<UploadProgressRecord> = vectors()
        .iter()
        .filter(|v| v.kind == "accept")
        .map(|v| decode(&v.bytes, PAYLOAD_VERSION).unwrap())
        .collect();
    for s in ProgressState::ALL {
        assert!(
            recs.iter().any(|r| r.state == s),
            "no accept vector for {s:?}"
        );
    }
    for k in ArtifactKind::ALL {
        assert!(
            recs.iter().any(|r| r.artifact_kind == k),
            "no accept vector for {k}"
        );
    }
    assert_eq!(
        recs.iter().map(|r| r.received.len()).max(),
        Some(MAX_RANGES)
    );
    assert_eq!(
        recs.iter().map(|r| r.package_id.len()).max(),
        Some(MAX_TEXT_BYTES)
    );
    assert!(recs.iter().any(|r| r.received.is_empty()));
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
    assert_eq!(n, 40, "refuse vectors read");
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
    assert_eq!(n, 2);
}

#[test]
fn a_record_round_trips() {
    let rec = sample();
    let bytes = encode(&rec).unwrap();
    assert_eq!(decode(&bytes, PAYLOAD_VERSION).unwrap(), rec);
    for s in ProgressState::ALL {
        let r = UploadProgressRecord {
            state: s,
            ..sample()
        };
        assert_eq!(decode(&encode(&r).unwrap(), PAYLOAD_VERSION).unwrap(), r);
        assert_eq!(ProgressState::from_code(u64::from(s.code())), Some(s));
    }
    assert_eq!(ProgressState::from_code(0), None);
}

#[test]
fn encode_refuses_what_decode_refuses() {
    let refused = |r: UploadProgressRecord| {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encoded {r:?}"
        );
    };
    refused(UploadProgressRecord {
        received: vec![(0, 4097)],
        ..sample()
    });
    refused(UploadProgressRecord {
        received: vec![(10, 10)],
        ..sample()
    });
    refused(UploadProgressRecord {
        received: vec![(2048, 4096), (0, 1024)],
        ..sample()
    });
    refused(UploadProgressRecord {
        received: vec![(0, 1024), (1000, 2000)],
        ..sample()
    });
    refused(UploadProgressRecord {
        received: (0..=MAX_RANGES as u64)
            .map(|i| (2 * i, 2 * i + 1))
            .collect(),
        total_size: NonZeroU64::new(1 << 20).unwrap(),
        ..sample()
    });
    refused(UploadProgressRecord {
        package_id: String::new(),
        ..sample()
    });
    refused(UploadProgressRecord {
        idempotency_key: "k".repeat(MAX_TEXT_BYTES + 1),
        ..sample()
    });
    // ALLOW: adjacent ranges and the bounds themselves
    let ok = UploadProgressRecord {
        received: vec![(0, 1024), (1024, 4096)],
        idempotency_key: "k".repeat(MAX_TEXT_BYTES),
        ..sample()
    };
    assert!(encode(&ok).is_ok());
}

#[test]
fn the_upload_id_hint_names_an_undecodable_record_only_when_key_1_is_an_id() {
    // a record whose state breaks a rule still names its upload, so the packages store can drop exactly that upload
    let state_0 = vectors()
        .into_iter()
        .find(|v| v.label == "state-0")
        .unwrap();
    assert!(decode(&state_0.bytes, PAYLOAD_VERSION).is_err());
    assert_eq!(
        upload_id_hint(&state_0.bytes),
        Some(PackageUploadId::from_bytes(core::array::from_fn(|i| 0x10 + i as u8)).unwrap())
    );
    // an all-zero ID, a non-map and bytes that are not CBOR name nothing
    for label in ["upload-id-zero", "not-a-map", "keys-out-of-order"] {
        let v = vectors().into_iter().find(|v| v.label == label).unwrap();
        assert_eq!(upload_id_hint(&v.bytes), None, "{label}");
    }
    assert_eq!(upload_id_hint(b"\xff\x00"), None);
}
