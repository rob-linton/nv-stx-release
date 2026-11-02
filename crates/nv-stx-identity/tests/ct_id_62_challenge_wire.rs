//! SEAM-13 CT-ID-62 (0.18): the challenge wire form (§3.8), both halves.
//!
//! Oracle: `tests/vectors/challenge-v1.txt`, written by the independent reference `tools/fixture-ref/challenge_ref.py`
//! (its own deterministic-CBOR encoder, the Part 2 `TPMS_PCR_SELECTION` layout; `--check` reproduces it byte for
//! byte). Each valid case decodes to the reference fields and our encoder reproduces the reference bytes exactly; each
//! invalid case is refused with its own error. A challenge issued by `MemChallengeStore` round-trips unchanged.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_identity::evidence::wire::{
    ChallengeWire, MAX_CHALLENGE_LEN, WireError, decode_challenge, encode_challenge,
};
use nv_stx_identity::evidence::{
    ChallengePurpose, ChallengeRequest, ChallengeStore, ChallengeTtl, DeploymentProfile,
    EvidenceFormat, EvidenceRequest, IdentityTypes, MemChallengeStore, PcrSelection,
    TPM_ALG_SHA256,
};
use nv_stx_identity::policy::{Measurement, ReferenceSet};

const VECTORS: &str = include_str!("vectors/challenge-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    bytes: Vec<u8>,
    expect: String,
}

fn cases() -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push(Case {
                name: n.to_owned(),
                bytes: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().bytes = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().expect = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

fn field<'a>(expect: &'a str, key: &str) -> &'a str {
    expect
        .split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap()
}

#[test]
fn ct_id_62_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 20);
    assert_eq!(c.iter().filter(|c| c.expect.starts_with("ok")).count(), 4);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        16
    );
}

/// PRESERVE: each reference challenge decodes to the reference fields, and our encoder reproduces its bytes exactly.
#[test]
fn ct_id_62_reference_challenges_decode_and_reencode() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("ok")) {
        let w =
            decode_challenge(&c.bytes).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(
            w.purpose.code().to_string(),
            field(&c.expect, "purpose"),
            "[{}]",
            c.name
        );
        assert_eq!(
            w.format.code().to_string(),
            field(&c.expect, "format"),
            "[{}]",
            c.name
        );
        let request = match w.request {
            EvidenceRequest::None => "none".to_owned(),
            EvidenceRequest::Tpm2Quote { pcrs } => format!(
                "tpm:{}",
                pcrs.indices()
                    .iter()
                    .map(u8::to_string)
                    .collect::<Vec<_>>()
                    .join(",")
            ),
            _ => "other".to_owned(),
        };
        assert_eq!(request, field(&c.expect, "request"), "[{}]", c.name);
        assert_eq!(w.nonce.len(), 32);
        assert_eq!(encode_challenge(&w).unwrap(), c.bytes, "[{}] bytes", c.name);
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// DENY: each reference negative is refused with its own error (version 2, an unknown key, purpose 0 and 8, format
/// 5, a TPM challenge without a selection, a selection on a BF3 challenge, a SHA-1 bank, `sizeofSelect` 4, an empty
/// selection, a 31-byte nonce, an all-zero `challenge_id`, `node_id` or `verifier` (SEAM-02 INV-DM-24),
/// `expires <= issued`, a critical extension).
#[test]
fn ct_id_62_reference_negatives_are_refused() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let e = decode_challenge(&c.bytes)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(
            got == want || got.starts_with(&format!("{want}(")),
            "[{}] want {want}, got {got}",
            c.name
        );
        checked += 1;
    }
    assert_eq!(checked, 16);
}

/// DENY: more than 512 bytes is refused before decoding; every truncation of a valid challenge is refused.
#[test]
fn ct_id_62_oversize_and_truncations_are_refused() {
    assert_eq!(
        decode_challenge(&vec![0u8; MAX_CHALLENGE_LEN + 1]),
        Err(WireError::TooLarge)
    );
    let valid = &cases()[0].bytes;
    assert!(decode_challenge(valid).is_ok());
    for n in 0..valid.len() {
        assert!(
            decode_challenge(&valid[..n]).is_err(),
            "prefix of {n} bytes accepted"
        );
    }
}

/// Codes round-trip; 0 and the next unused code are refused.
#[test]
fn ct_id_62_codes_round_trip() {
    for p in [
        ChallengePurpose::Enrollment,
        ChallengePurpose::Boot,
        ChallengePurpose::Refresh,
        ChallengePurpose::FirmwareChange,
        ChallengePurpose::Replacement,
        ChallengePurpose::PostUpdate,
        ChallengePurpose::Bootstrap,
    ] {
        assert_eq!(ChallengePurpose::from_code(p.code()), Some(p));
    }
    assert_eq!(ChallengePurpose::from_code(0), None);
    assert_eq!(ChallengePurpose::from_code(8), None);
    for f in [
        EvidenceFormat::Bf3SpdmRedfishV1,
        EvidenceFormat::Bf4Pending,
        EvidenceFormat::DevelopmentNone,
        EvidenceFormat::Tpm20QuoteV1,
    ] {
        assert_eq!(EvidenceFormat::from_code(f.code()), Some(f));
    }
    assert_eq!(EvidenceFormat::from_code(0), None);
    assert_eq!(EvidenceFormat::from_code(5), None);
    // `from_tpms` is the inverse of `marshal`
    let s = PcrSelection::from_indices(&[0, 7, 8, 23]).unwrap();
    assert_eq!(PcrSelection::from_tpms(&s.marshal()), Ok(s));
}

struct G;

impl IdentityTypes for G {
    type NodeId = u32;
    type ChallengeId = u64;
    type EvidenceId = u64;
    type VerifierMemberId = u8;
    type KeyEpoch = u32;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = (u32, &'static str);

    fn is_verifier_on(requester: &Self::Requester, node: &u32) -> bool {
        requester.0 == *node && requester.1 == "verifier"
    }

    fn class_profile(_class: &String) -> DeploymentProfile {
        DeploymentProfile::GenericHost
    }
}

fn b16(n: u64) -> [u8; 16] {
    let mut out = [0u8; 16];
    out[8..].copy_from_slice(&n.to_be_bytes());
    out
}

/// PRESERVE: a challenge the store issues for a TPM node, its request built from the approved reference set,
/// round-trips through the wire unchanged (the verifier encodes, the agent decodes the same request).
#[test]
fn ct_id_62_an_issued_challenge_round_trips() {
    let refs = ReferenceSet::new(
        [0u32, 4, 7]
            .iter()
            .map(|i| Measurement {
                index: *i,
                alg: TPM_ALG_SHA256,
                digest: vec![1; 32],
            })
            .collect(),
        0,
    )
    .unwrap();
    let mut store = MemChallengeStore::<G>::new(4, ChallengeTtl::default());
    let ch = store
        .issue(
            ChallengeRequest {
                id: 77,
                node: 9,
                purpose: ChallengePurpose::Boot,
                format: EvidenceFormat::Tpm20QuoteV1,
                request: EvidenceRequest::Tpm2Quote {
                    pcrs: PcrSelection::from_reference_set(&refs).unwrap(),
                },
                verifier: 3,
                policy_generation: 5,
            },
            1_000_000,
        )
        .unwrap();
    let w = ChallengeWire {
        challenge_id: b16(ch.id),
        nonce: ch.nonce,
        node_id: b16(u64::from(ch.node)),
        purpose: ch.purpose,
        format: ch.format,
        request: ch.request,
        issued_at_ms: ch.issued_at_ms,
        expires_at_ms: ch.expires_at_ms,
        verifier: b16(u64::from(ch.verifier)),
        policy_generation: ch.policy_generation,
        extensions: Vec::new(),
    };
    let back = decode_challenge(&encode_challenge(&w).unwrap()).unwrap();
    assert_eq!(back, w);
    // the nonce stays out of `Debug` (a one-time value kept out of logs, as `Challenge`'s Debug does)
    let shown = format!("{back:?}");
    assert!(!shown.contains("nonce"), "{shown}");
    assert!(
        !shown.contains(
            &format!("{:?}", &back.nonce[..4])
                .trim_end_matches(']')
                .to_owned()
        )
    );
    let EvidenceRequest::Tpm2Quote { pcrs } = back.request else {
        panic!("the TPM request was lost");
    };
    assert_eq!(pcrs.indices(), [0, 4, 7]);
    // DENY at the encoder too: the verifier can never send a challenge the agent refuses
    let mut unfit = w.clone();
    unfit.request = EvidenceRequest::None;
    assert_eq!(encode_challenge(&unfit), Err(WireError::RequestMismatch));
    let mut backwards = w.clone();
    backwards.expires_at_ms = backwards.issued_at_ms;
    assert_eq!(encode_challenge(&backwards), Err(WireError::BadValidity));
    // the encoder holds INV-DM-24 (SEAM-02) too: no all-zero identifier is ever sent
    for which in 0..3 {
        let mut zero = w.clone();
        match which {
            0 => zero.challenge_id = [0; 16],
            1 => zero.node_id = [0; 16],
            _ => zero.verifier = [0; 16],
        }
        assert_eq!(encode_challenge(&zero), Err(WireError::ZeroId));
    }
    // paired positive: one non-zero byte is a valid identifier
    let mut one = w;
    one.node_id = [0; 16];
    one.node_id[15] = 1;
    assert!(encode_challenge(&one).is_ok());
}
