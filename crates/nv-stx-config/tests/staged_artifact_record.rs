//! The `0x8030` VerificationRecord + staged state payload codec (SEAM-19 §3.20 registry row `0x8030`; WP-D0-07 S1.7
//! PR-2b) against the golden vectors of the independent reference `tools/fixture-ref/staged_artifact_ref.py`, plus a
//! round trip of a record built in Rust and the rule checks of `encode`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::staged_artifact::{
    CodeTable, Mode, PAYLOAD_VERSION, PAYLOAD_VERSION_REMOVED, PlatformFact, ProvenanceCode,
    RECORD_TYPE, RecordError, Removal, SignatureCode, Signer, SignerAlg, StagedArtifactRecord,
    StagedState, artifact_hint, decode, encode,
};
use nv_stx_types::ArtifactKind;
use nv_stx_types::id::{PackageUploadId, PrincipalId};

const VECTORS: &str = include_str!("vectors/staged-artifact-v1.txt");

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

fn sample() -> StagedArtifactRecord {
    StagedArtifactRecord {
        artifact: [5; 32],
        kind: ArtifactKind::Core,
        name: "nv-stx-fixture".to_owned(),
        version: "0.3.0".to_owned(),
        mode: Mode::Production,
        development_epoch: None,
        signature_status: SignatureCode::Verified,
        provenance_status: ProvenanceCode::Verified,
        signers: vec![Signer {
            key_id: "fixture-release-1".to_owned(),
            alg: SignerAlg::Ed25519,
            publisher_id: "nv-stx.fixture".to_owned(),
        }],
        builder: Some("builder".to_owned()),
        trust_generation: 3,
        trust_timestamp_sequence: Some(42),
        platform_match: vec![PlatformFact::Card, PlatformFact::Triple],
        verified_at_journal_seq: 17,
        verifier_version: "nv-stx-agent/0.1.0".to_owned(),
        staged_state: StagedState::Staged,
        upload_id: PackageUploadId::from_bytes([7; 16]).unwrap(),
        owner: PrincipalId::from_bytes([9; 16]).unwrap(),
        release_id: "fixture-0.3.0".to_owned(),
        removal: None,
    }
}

/// `sample()` removed (S2.2 task 5c): staged state `removed` with its removal, payload version 2.
fn removed() -> StagedArtifactRecord {
    StagedArtifactRecord {
        staged_state: StagedState::Removed,
        removal: Some(Removal {
            by: PrincipalId::from_bytes([0x50; 16]).unwrap(),
            key: "ik_staged_remove_0001".to_owned(),
        }),
        ..sample()
    }
}

#[test]
fn the_record_type_is_0x8030_and_critical() {
    assert_eq!(RECORD_TYPE, 0x8030);
    assert_eq!(RECORD_TYPE & 0x8000, 0x8000, "SEAM-19 §3.20: critical");
    assert_eq!(PAYLOAD_VERSION, 1);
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
        assert_eq!(artifact_hint(&v.bytes), Some(rec.artifact), "{}", v.label);
        n += 1;
    }
    assert_eq!(n, 21, "accept vectors read");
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
    assert_eq!(n, 46, "refuse vectors read");
}

/// S2.2 task 5c, payload version 2 (a removal): the accept vectors decode as `removed` with their removal, re-encode
/// byte for byte, and are refused under version 1 (a removal is never a version-1 record).
#[test]
fn accept_v2_vectors_decode_as_removed_and_re_encode_byte_identically() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        let rec = decode(&v.bytes, PAYLOAD_VERSION_REMOVED)
            .unwrap_or_else(|e| unreachable!("{}: refused as {e}", v.label));
        assert_eq!(rec.staged_state, StagedState::Removed, "{}", v.label);
        assert!(rec.removal.is_some(), "{}", v.label);
        assert_eq!(
            rec.payload_version(),
            PAYLOAD_VERSION_REMOVED,
            "{}",
            v.label
        );
        assert_eq!(
            u64::from(rec.mode.code()),
            v.arg.parse::<u64>().unwrap(),
            "{}: mode",
            v.label
        );
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        assert_eq!(artifact_hint(&v.bytes), Some(rec.artifact), "{}", v.label);
        // DENY: the same bytes are not a version-1 record (keys 20 and 21 are outside its table)
        assert_eq!(
            decode(&v.bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 5, "accept-v2 vectors read");
}

#[test]
fn refuse_v2_vectors_are_refused_with_their_class() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "refuse-v2") {
        let got = decode(&v.bytes, PAYLOAD_VERSION_REMOVED);
        let class = got.as_ref().map_err(RecordError::class);
        assert_eq!(class, Err(v.arg.as_str()), "{}: got {got:?}", v.label);
        n += 1;
    }
    assert_eq!(n, 17, "refuse-v2 vectors read");
}

/// One encoding per record: a removal round-trips as version 2, and `encode` refuses a removed state without its
/// removal, a removal on a staged record, and a key outside SEAM-20's form.
#[test]
fn a_removal_round_trips_as_version_2_and_encode_refuses_a_broken_one() {
    let rec = removed();
    assert_eq!(rec.payload_version(), PAYLOAD_VERSION_REMOVED);
    assert_eq!(sample().payload_version(), PAYLOAD_VERSION);
    assert_eq!(
        decode(&encode(&rec).unwrap(), PAYLOAD_VERSION_REMOVED).unwrap(),
        rec
    );
    for bad in [
        StagedArtifactRecord {
            removal: None,
            ..removed()
        },
        StagedArtifactRecord {
            staged_state: StagedState::Staged,
            ..removed()
        },
        StagedArtifactRecord {
            removal: Some(Removal {
                by: PrincipalId::from_bytes([0x50; 16]).unwrap(),
                key: "short".to_owned(),
            }),
            ..removed()
        },
    ] {
        assert!(
            matches!(encode(&bad), Err(RecordError::Rule(_))),
            "encoded {bad:?}"
        );
    }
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
fn a_record_round_trips_and_the_code_tables_are_closed() {
    let rec = sample();
    assert_eq!(
        decode(&encode(&rec).unwrap(), PAYLOAD_VERSION).unwrap(),
        rec
    );
    let dev = StagedArtifactRecord {
        mode: Mode::Development,
        development_epoch: Some(7),
        signature_status: SignatureCode::NotRequiredDevelopment,
        provenance_status: ProvenanceCode::Unverified,
        signers: Vec::new(),
        builder: None,
        trust_generation: 0,
        trust_timestamp_sequence: None,
        ..sample()
    };
    assert_eq!(
        decode(&encode(&dev).unwrap(), PAYLOAD_VERSION).unwrap(),
        dev
    );
    assert_eq!(PlatformFact::ALL.len(), 11);
    for p in PlatformFact::ALL {
        assert_eq!(PlatformFact::from_text(p.as_str()), Some(*p));
        assert_eq!(PlatformFact::from_code(u64::from(p.code())), Some(*p));
    }
    assert_eq!(StagedState::from_code(0), None);
    assert_eq!(StagedState::from_code(2), Some(StagedState::Removed));
    assert_eq!(StagedState::from_code(3), None);
    assert_eq!(
        SignatureCode::from_text("verified"),
        Some(SignatureCode::Verified)
    );
    assert_eq!(SignerAlg::from_text("ml-dsa-65"), Some(SignerAlg::MlDsa65));
}

#[test]
fn encode_refuses_what_decode_refuses() {
    let refused = |r: StagedArtifactRecord| {
        assert!(
            matches!(encode(&r), Err(RecordError::Rule(_))),
            "encoded {r:?}"
        );
    };
    refused(StagedArtifactRecord {
        development_epoch: Some(1),
        ..sample()
    });
    refused(StagedArtifactRecord {
        mode: Mode::Development,
        ..sample()
    });
    refused(StagedArtifactRecord {
        name: "Fixture".to_owned(),
        ..sample()
    });
    refused(StagedArtifactRecord {
        platform_match: vec![PlatformFact::Os, PlatformFact::Os],
        ..sample()
    });
    refused(StagedArtifactRecord {
        verified_at_journal_seq: 0,
        ..sample()
    });
    refused(StagedArtifactRecord {
        signers: vec![sample().signers[0].clone(); 9],
        ..sample()
    });
    refused(StagedArtifactRecord {
        release_id: String::new(),
        ..sample()
    });
}

#[test]
fn the_artifact_hint_names_an_undecodable_record_only_when_key_1_is_a_digest() {
    let staged_0 = vectors()
        .into_iter()
        .find(|v| v.label == "staged-state-0")
        .unwrap();
    assert!(decode(&staged_0.bytes, PAYLOAD_VERSION).is_err());
    assert!(artifact_hint(&staged_0.bytes).is_some());
    for label in ["artifact-31", "not-a-map", "keys-out-of-order"] {
        let v = vectors().into_iter().find(|v| v.label == label).unwrap();
        assert_eq!(artifact_hint(&v.bytes), None, "{label}");
    }
}
