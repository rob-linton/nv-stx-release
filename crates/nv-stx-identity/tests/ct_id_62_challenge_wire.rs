//! SEAM-13 CT-ID-62 (0.18; wire v2 since 0.25): the challenge wire form (§3.8), both halves.
//!
//! Oracle: `tests/vectors/challenge-v2.txt`, written by the independent reference `tools/fixture-ref/challenge_ref.py`
//! (its own deterministic-CBOR encoder; selectors are opaque bytes to it and to the core; `--check` reproduces it byte
//! for byte). Each valid case decodes to the reference fields and our encoder reproduces the reference bytes exactly;
//! each invalid case is refused with its own error. The historic `tests/vectors/challenge-v1.txt` (0.18, reproduced
//! by the same reference) is read as negative cases: a v1 map is refused. A challenge issued by `MemChallengeStore`
//! round-trips unchanged. The code-4 provider's own selector bytes are checked against these vectors in
//! `providers/attest-tpm` (CT-ID-61, provider half).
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
    EvidenceFormat, EvidenceRequest, IdentityTypes, MAX_SELECTOR_LEN, MemChallengeStore,
    ProviderRegistry, Selector,
};

const VECTORS_V2: &str = include_str!("vectors/challenge-v2.txt");
const VECTORS_V1: &str = include_str!("vectors/challenge-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Case {
    name: String,
    bytes: Vec<u8>,
    expect: String,
}

fn cases(text: &str) -> Vec<Case> {
    let mut out: Vec<Case> = Vec::new();
    for line in text.lines() {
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

fn format(code: u64) -> EvidenceFormat {
    EvidenceFormat::from_code(code).unwrap()
}

#[test]
fn ct_id_62_vectors_cover_both_halves() {
    let c = cases(VECTORS_V2);
    assert_eq!(c.len(), 29);
    assert_eq!(c.iter().filter(|c| c.expect.starts_with("ok")).count(), 6);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        23
    );
    // the historic v1 file is unchanged: 20 cases
    assert_eq!(cases(VECTORS_V1).len(), 20);
}

/// PRESERVE: each reference challenge decodes to the reference fields, and our encoder reproduces its bytes exactly.
/// The pair of the 0/257 DENY: selectors of 1 and 256 bytes decode, and the 256-byte case is within 512 bytes.
#[test]
fn ct_id_62_reference_challenges_decode_and_reencode() {
    let mut checked = 0;
    for c in cases(VECTORS_V2)
        .iter()
        .filter(|c| c.expect.starts_with("ok"))
    {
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
        let request = match &w.request {
            EvidenceRequest::None => "none".to_owned(),
            EvidenceRequest::Provider { provider, selector } => {
                format!("provider:{provider}:{}", hex(selector.as_bytes()))
            }
            _ => "other".to_owned(),
        };
        assert_eq!(request, field(&c.expect, "request"), "[{}]", c.name);
        assert_eq!(w.nonce.len(), 32);
        assert!(c.bytes.len() <= MAX_CHALLENGE_LEN, "[{}]", c.name);
        assert_eq!(encode_challenge(&w).unwrap(), c.bytes, "[{}] bytes", c.name);
        checked += 1;
    }
    assert_eq!(checked, 6);
    let lens: Vec<usize> = cases(VECTORS_V2)
        .iter()
        .filter(|c| c.name.starts_with("v-selector-"))
        .map(|c| match decode_challenge(&c.bytes).unwrap().request {
            EvidenceRequest::Provider { selector, .. } => selector.as_bytes().len(),
            _ => 0,
        })
        .collect();
    assert_eq!(lens, [1, MAX_SELECTOR_LEN]);
}

/// DENY: each reference negative is refused with its own error (version 1 and 3, an unknown key, purpose 0 and 8,
/// format 0 and 5, format 4 without key 7, key 7 on format 1 and on `DevelopmentNone`, a provider other than the
/// format, a selector of 0 and 257 bytes, a key 7 that is not a two-item array, a 31-byte nonce, an all-zero
/// `challenge_id`, `node_id` or `verifier` (SEAM-02 INV-DM-24), `expires <= issued`, a critical extension, and a
/// challenge over 512 bytes).
#[test]
fn ct_id_62_reference_negatives_are_refused() {
    let mut checked = 0;
    for c in cases(VECTORS_V2)
        .iter()
        .filter(|c| c.expect.starts_with("err="))
    {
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
    assert_eq!(checked, 23);
}

/// DENY (0.25, INV-ID-59): every case of the historic v1 file is refused, and each valid v1 challenge is refused as
/// `UnsupportedVersion`, so a v1 map is never read as v2.
#[test]
fn ct_id_62_v1_challenges_are_refused() {
    let v1 = cases(VECTORS_V1);
    for c in &v1 {
        assert!(
            decode_challenge(&c.bytes).is_err(),
            "[v1 {}] accepted",
            c.name
        );
    }
    let ok: Vec<&Case> = v1.iter().filter(|c| c.expect.starts_with("ok")).collect();
    assert_eq!(ok.len(), 4);
    for c in ok {
        assert_eq!(
            decode_challenge(&c.bytes),
            Err(WireError::UnsupportedVersion),
            "[v1 {}]",
            c.name
        );
    }
}

/// DENY: more than 512 bytes is refused before decoding; every truncation of a valid challenge is refused.
#[test]
fn ct_id_62_oversize_and_truncations_are_refused() {
    assert_eq!(
        decode_challenge(&vec![0u8; MAX_CHALLENGE_LEN + 1]),
        Err(WireError::TooLarge)
    );
    let valid = &cases(VECTORS_V2)[0].bytes;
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
    for code in 1..=4u64 {
        let f = format(code);
        assert_eq!(f.code(), code);
        assert_eq!(EvidenceFormat::from_code(f.code()), Some(f));
    }
    assert_eq!(
        EvidenceFormat::from_code(3),
        Some(EvidenceFormat::DevelopmentNone)
    );
    assert_eq!(EvidenceFormat::from_code(0), None);
    assert_eq!(EvidenceFormat::from_code(5), None);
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

/// PRESERVE: a challenge the store issues for a selector-taking format, its request built through the checked
/// constructor, round-trips through the wire unchanged (the verifier encodes, the agent decodes the same request).
#[test]
fn ct_id_62_an_issued_challenge_round_trips() {
    let mut providers = ProviderRegistry::new();
    providers
        .register(4, DeploymentProfile::GenericHost)
        .unwrap();
    let request = EvidenceRequest::for_format(format(4), Some(vec![0xA5, 0x5A, 0x01])).unwrap();
    let mut store = MemChallengeStore::<G>::new(4, ChallengeTtl::default());
    let ch = store
        .issue(
            ChallengeRequest {
                id: 77,
                node: 9,
                purpose: ChallengePurpose::Boot,
                format: format(4),
                request,
                verifier: 3,
                policy_generation: 5,
            },
            &providers,
            1_000_000,
        )
        .unwrap();
    let w = ChallengeWire {
        challenge_id: b16(ch.id),
        nonce: ch.nonce,
        node_id: b16(u64::from(ch.node)),
        purpose: ch.purpose,
        format: ch.format,
        request: ch.request.clone(),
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
    let EvidenceRequest::Provider { provider, selector } = &back.request else {
        panic!("the provider request was lost");
    };
    assert_eq!(
        (*provider, selector.as_bytes()),
        (4, &[0xA5, 0x5A, 0x01][..])
    );
    // DENY at the encoder too: the verifier can never send a challenge the agent refuses
    let mut unfit = w.clone();
    unfit.request = EvidenceRequest::None;
    assert_eq!(encode_challenge(&unfit), Err(WireError::RequestMismatch));
    let mut other_provider = w.clone();
    other_provider.request = EvidenceRequest::Provider {
        provider: 1,
        selector: Selector::new(vec![1]).unwrap(),
    };
    assert_eq!(
        encode_challenge(&other_provider),
        Err(WireError::ProviderMismatch)
    );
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
