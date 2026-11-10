//! The `0x8030` VerificationRecord + staged state payload codec (SEAM-19 §3.20 registry row `0x8030`; WP-D0-07 S1.7
//! PR-2b) against the golden vectors of the independent reference `tools/fixture-ref/staged_artifact_ref.py`, plus a
//! round trip of a record built in Rust and the rule checks of `encode`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_config::staged_artifact::{
    CodeTable, Mode, PAYLOAD_VERSION, PAYLOAD_VERSION_REMOVED, PlatformFact, ProvenanceCode,
    RECORD_TYPE, RecordError, Removal, SignatureCode, Signer, SignerAlg, StagedArtifactRecord,
    StagedState, artifact_hint, decode, decode_up_to, encode,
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

fn vector(label: &str) -> Vector {
    vectors()
        .into_iter()
        .find(|v| v.label == label)
        .unwrap_or_else(|| unreachable!("no vector {label}"))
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
    // 47: S2.2 task 5c's removed-in-v1, removal-key-in-v1 and removed-by-in-v1 (keys 20 and 21 are version 2's)
    assert_eq!(n, 47, "refuse vectors read");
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
    assert_eq!(n, 21, "refuse-v2 vectors read");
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

/// S2.2 task 5c, the SEAM-19 owner's exact shape of `0x8030` payload version 2 (the `0x8032` `DesiredShape` sibling).
/// DENY: a version-1 frame carrying key 20 or 21 (either or both) is `UnknownKey`; a version-2 frame without key 20,
/// without key 21, or whose key 16 is anything but 2 (absent, staged, 0, 3, text) is `RemovalShape`, before any field
/// rule (the broken-field and long-key vectors would otherwise be `Rule`). PRESERVE: the staged-in-v2 bytes are exactly
/// the version-1 production record, which decodes as staged; a version-2 frame of the right shape whose key 20 or 21
/// breaks its value rule stays `Rule`.
#[test]
fn ct_dep_76_staged_artifact_record_deny_removal_has_one_shape() {
    assert_eq!(RecordError::RemovalShape.class(), "RemovalShape");
    assert_eq!(
        RecordError::RemovalShape.to_string(),
        "0x8030 payload: payload_version 2 holds only a removed record (key 16 = 2 with keys 20 and 21)"
    );
    for label in ["removed-in-v1", "removal-key-in-v1", "removed-by-in-v1"] {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION),
            Err(RecordError::UnknownKey),
            "{label}"
        );
    }
    let shape = [
        "staged-in-v2",
        "staged-in-v2-with-a-broken-field",
        "staged-with-removal-in-v2",
        "removed-without-removal",
        "removed-by-only",
        "removal-key-only",
        "staged-state-0-in-v2",
        "staged-state-3-in-v2",
        "no-staged-state-in-v2",
        "staged-state-text-in-v2",
        "removed-by-only-with-a-broken-field",
        "staged-with-removal-and-a-long-key-in-v2",
    ];
    for label in shape {
        assert_eq!(
            decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
            Err(RecordError::RemovalShape),
            "{label}"
        );
    }
    // every RemovalShape vector of the file is in the list above, so a new one is named here too
    let in_file = vectors()
        .iter()
        .filter(|v| v.kind == "refuse-v2" && v.arg == "RemovalShape")
        .count();
    assert_eq!(in_file, shape.len());
    // PRESERVE: a staged record is the version-1 bytes, unchanged
    assert_eq!(vector("staged-in-v2").bytes, vector("production").bytes);
    let staged = decode(&vector("staged-in-v2").bytes, PAYLOAD_VERSION).unwrap();
    assert_eq!(staged.staged_state, StagedState::Staged);
    assert_eq!(staged.removal, None);
    // the shape holds, so the value rules of keys 20 and 21 (and of version 1) decide
    for label in [
        "removed-by-zero",
        "removed-by-15-bytes",
        "removed-by-text",
        "removal-key-15",
        "removal-key-129",
        "removal-key-slash",
        "removal-key-bytes",
        "v1-rule-in-v2",
    ] {
        assert!(
            matches!(
                decode(&vector(label).bytes, PAYLOAD_VERSION_REMOVED),
                Err(RecordError::Rule(_))
            ),
            "{label}"
        );
    }
    // a removed state in a version-1 frame without keys 20 and 21 is a Rule refusal, never a removal
    assert!(matches!(
        decode(&vector("staged-state-2").bytes, PAYLOAD_VERSION),
        Err(RecordError::Rule(_))
    ));
}

/// The SHA-256 of the 21 version-1 `accept` lines of the vector file as they were before payload version 2 existed
/// (commit 14119793b, before S2.2 task 5c), computed outside this codec:
/// `git show 14119793b:crates/nv-stx-config/tests/vectors/staged-artifact-v1.txt | grep '^accept ' | sha256sum`.
const PRE_V2_ACCEPT_LINES_SHA256: &str =
    "1136147a2f7f89e15287038941d9132fe8d945617dd10121f65506fb5aa48c61";

/// S2.2 task 5c, PRESERVE (the SEAM-19 owner's write rule): `removed` is written only as payload version 2, and every
/// other state as version 1, byte for byte as before version 2. The version-1 accept lines are the pre-change file's
/// (pinned SHA-256), a version-1-only reader still reads each, and `encode` writes each record back to exactly those
/// bytes. Over the whole state table, only `removed` is version 2; DENY: `encode` writes no removed record without its
/// removal and no staged record with one, and each version's bytes are refused under the other version.
#[test]
fn ct_dep_76_staged_artifact_record_preserve_staged_is_written_byte_unchanged_as_v1() {
    let lines: String = VECTORS
        .lines()
        .filter(|l| l.starts_with("accept "))
        .flat_map(|l| [l, "\n"])
        .collect();
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, lines.as_bytes());
    assert_eq!(
        digest.as_ref(),
        hex(PRE_V2_ACCEPT_LINES_SHA256).as_slice(),
        "the version-1 accept vectors are no longer the pre-version-2 bytes"
    );
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        let rec = decode_up_to(&v.bytes, PAYLOAD_VERSION, PAYLOAD_VERSION)
            .unwrap_or_else(|e| unreachable!("{}: a version-1 reader refused it as {e}", v.label));
        assert_eq!(rec.staged_state, StagedState::Staged, "{}", v.label);
        assert_eq!(rec.removal, None, "{}", v.label);
        assert_eq!(rec.payload_version(), PAYLOAD_VERSION, "{}", v.label);
        assert_eq!(encode(&rec).unwrap(), v.bytes, "{}: re-encoding", v.label);
        n += 1;
    }
    assert_eq!(n, 21, "accept vectors read");
    for state in StagedState::ALL {
        let rec = if *state == StagedState::Removed {
            removed()
        } else {
            StagedArtifactRecord {
                staged_state: *state,
                ..sample()
            }
        };
        let (written, other) = if *state == StagedState::Removed {
            (PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION)
        } else {
            (PAYLOAD_VERSION, PAYLOAD_VERSION_REMOVED)
        };
        assert_eq!(rec.payload_version(), written, "{state:?}");
        let bytes = encode(&rec).unwrap();
        assert_eq!(decode(&bytes, written).unwrap(), rec, "{state:?}");
        assert!(decode(&bytes, other).is_err(), "{state:?}");
    }
    for bad in [
        StagedArtifactRecord {
            removal: None,
            ..removed()
        },
        StagedArtifactRecord {
            staged_state: StagedState::Staged,
            ..removed()
        },
    ] {
        assert!(matches!(encode(&bad), Err(RecordError::Rule(_))), "{bad:?}");
    }
}

/// S2.2 task 5c, DENY: the `0x8030` sibling of `ct_dep_76_installation_record_deny_a_v1_only_reader_refuses_v2` (the
/// SEAM-19 owner's pinned downgrade behaviour). A reader of version 1 only, as main's codec before this change and
/// every older core, refuses each version-2 vector as `UnknownPayloadVersion(2)`, by type and before reading a byte,
/// never skipping it (the journal store then opens `ReadOnly`, SEAM-19 §3.20). The same bytes decode under this
/// build's gate, so only the version refused them. PRESERVE: the version-1 reader reads every version-1 accept vector.
#[test]
fn ct_dep_76_staged_artifact_record_deny_a_v1_only_reader_refuses_v2() {
    let mut n = 0;
    for v in vectors().iter().filter(|v| v.kind == "accept-v2") {
        assert_eq!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION),
            Err(RecordError::UnknownPayloadVersion(2)),
            "{}",
            v.label
        );
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION_REMOVED).is_ok(),
            "{}",
            v.label
        );
        n += 1;
    }
    assert_eq!(n, 5);
    // not even bytes that are no record get read: the version is refused first
    assert_eq!(
        decode_up_to(b"\xff", PAYLOAD_VERSION_REMOVED, PAYLOAD_VERSION),
        Err(RecordError::UnknownPayloadVersion(2))
    );
    for v in vectors().iter().filter(|v| v.kind == "accept") {
        assert!(
            decode_up_to(&v.bytes, PAYLOAD_VERSION, PAYLOAD_VERSION).is_ok(),
            "{}",
            v.label
        );
    }
}
