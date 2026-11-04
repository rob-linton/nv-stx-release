//! SEAM-13 CT-ID-61 (0.16), provider half since 0.25: the PCR selection a format-4 challenge carries as its opaque
//! selector. The selection, marshal and reference-set unit tests moved here from `nv-stx-identity::evidence` (their
//! names unchanged); the challenge-v1 reference negatives `x-selection-sha1-bank` and `x-selection-size-4` (and the
//! empty selection) moved here from the core wire tests as `from_tpms` / `selector_task` cases (SEAM-13 0.25 M4: a v2
//! challenge never parses a selector, so `WireError::BadSelection` is retired). The selector bytes are pinned to the
//! core challenge-v2 vectors, and a challenge built through the linked provider round-trips through wire v2.
#![cfg(feature = "verify")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_attest_tpm::selection::{PcrSelection, PcrSelectionError, TPM_ALG_SHA256};
use nv_stx_attest_tpm::tpm2::Tpm20QuoteV1Parser;
use nv_stx_attest_tpm::{FORMAT, PROVIDER};
use nv_stx_identity::attest::{
    EvidenceParser, FormatProvider, LinkedProviders, ParseError, UnfitReferenceSet,
};
use nv_stx_identity::evidence::wire::{ChallengeWire, decode_challenge, encode_challenge};
use nv_stx_identity::evidence::{ChallengePurpose, EvidenceRequest};
use nv_stx_identity::policy::{Measurement, ReferenceSet};

/// The core challenge vectors (v2 and the historic v1), read as data: the provider's own bytes must match them.
const CHALLENGE_V2: &str =
    include_str!("../../../crates/nv-stx-identity/tests/vectors/challenge-v2.txt");
const CHALLENGE_V1: &str =
    include_str!("../../../crates/nv-stx-identity/tests/vectors/challenge-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// CT-ID-61 (selection part). DENY: empty, an index above 23 and a duplicate. PRESERVE: PCRs 0-23, ascending
/// indices from any order, and the marshalled `TPMS_PCR_SELECTION` for a selection spanning all three bytes,
/// derived by hand from Part 2 (bit j of byte i = PCR 8i+j): {0, 7, 8, 23} = `00 0B 03 81 01 80`.
#[test]
fn ct_id_61_pcr_selection_bounds_and_marshal() {
    assert_eq!(
        PcrSelection::from_indices(&[]),
        Err(PcrSelectionError::Empty)
    );
    assert_eq!(
        PcrSelection::from_indices(&[0, 24]),
        Err(PcrSelectionError::IndexOutOfRange)
    );
    assert_eq!(
        PcrSelection::from_indices(&[3, 3]),
        Err(PcrSelectionError::Duplicate)
    );
    let all: Vec<u8> = (0..24).collect();
    let s = PcrSelection::from_indices(&all).expect("0-23");
    assert_eq!(s.indices(), all);
    assert_eq!(s.marshal(), [0x00, 0x0B, 0x03, 0xFF, 0xFF, 0xFF]);
    let s = PcrSelection::from_indices(&[23, 8, 0, 7]).expect("span");
    assert_eq!(s.indices(), [0, 7, 8, 23]);
    assert_eq!(s.marshal(), [0x00, 0x0B, 0x03, 0x81, 0x01, 0x80]);
    assert_eq!(s.target(), "sha256:0,7,8,23");
    // `from_tpms` is the inverse of `marshal`
    assert_eq!(PcrSelection::from_tpms(&s.marshal()), Ok(s));
}

/// CT-ID-61 (reference-set part). DENY: a measurement outside the SHA-256 bank, an index above 23 (also one
/// beyond `u8`) and a 31-byte digest. PRESERVE: the selection is exactly the set's indices. The provider's
/// `selector_for` refuses the same sets (`UnfitReferenceSet`) and marshals the good one.
#[test]
fn ct_id_61_selection_follows_the_reference_set() {
    let m = |index: u32, alg: u16, len: usize| Measurement {
        index,
        alg,
        digest: vec![7; len],
    };
    let refs = |ms: Vec<Measurement>| ReferenceSet::new(ms, 0).expect("refs");
    let ok = refs(vec![m(7, TPM_ALG_SHA256, 32), m(0, TPM_ALG_SHA256, 32)]);
    assert_eq!(
        PcrSelection::from_reference_set(&ok).expect("ok").indices(),
        [0, 7]
    );
    assert_eq!(
        PROVIDER.selector_for(&ok),
        Ok(Some(
            PcrSelection::from_indices(&[0, 7])
                .unwrap()
                .marshal()
                .to_vec()
        ))
    );
    let cases = [
        (m(1, 0x0004, 32), PcrSelectionError::WrongBank),
        (
            m(24, TPM_ALG_SHA256, 32),
            PcrSelectionError::IndexOutOfRange,
        ),
        (
            m(300, TPM_ALG_SHA256, 32),
            PcrSelectionError::IndexOutOfRange,
        ),
        (
            m(1, TPM_ALG_SHA256, 31),
            PcrSelectionError::WrongDigestLength,
        ),
    ];
    for (bad, want) in cases {
        let set = refs(vec![m(0, TPM_ALG_SHA256, 32), bad]);
        assert_eq!(PcrSelection::from_reference_set(&set), Err(want));
        assert_eq!(PROVIDER.selector_for(&set), Err(UnfitReferenceSet));
    }
}

/// The retired v1 wire negatives, now provider decode cases (SEAM-13 0.25 M4). DENY: a SHA-1 bank, `sizeofSelect` 4,
/// an empty bitmap, 5 and 7 bytes: `from_tpms` refuses each, and `selector_task` refuses each (row 6 then reports
/// `ID_EVIDENCE_TASK_MISMATCH`). PRESERVE: a v1 selection decodes to task `tpm2-quote` and its target.
#[test]
fn ct_id_61_selector_task_refuses_non_v1_selections() {
    let cases: [(&[u8], PcrSelectionError); 5] = [
        (
            &[0x00, 0x04, 0x03, 0x01, 0x00, 0x00],
            PcrSelectionError::WrongBank,
        ),
        (
            &[0x00, 0x0B, 0x04, 0x01, 0x00, 0x00, 0x00],
            PcrSelectionError::BadEncoding,
        ),
        (
            &[0x00, 0x0B, 0x03, 0x00, 0x00, 0x00],
            PcrSelectionError::Empty,
        ),
        (
            &[0x00, 0x0B, 0x03, 0x01, 0x00],
            PcrSelectionError::BadEncoding,
        ),
        (
            &[0x00, 0x0B, 0x02, 0x01, 0x00, 0x00],
            PcrSelectionError::BadEncoding,
        ),
    ];
    for (bytes, want) in cases {
        assert_eq!(PcrSelection::from_tpms(bytes), Err(want), "{bytes:02x?}");
        assert_eq!(
            Tpm20QuoteV1Parser.selector_task(bytes).err(),
            Some(ParseError::Malformed),
            "{bytes:02x?}"
        );
    }
    let t = Tpm20QuoteV1Parser
        .selector_task(&[0x00, 0x0B, 0x03, 0x81, 0x01, 0x80])
        .unwrap();
    assert_eq!(
        (t.task_id.as_str(), t.target.as_str()),
        ("tpm2-quote", "sha256:0,7,8,23")
    );
}

/// The provider's selector bytes equal the opaque selector of the core challenge-v2 vectors (`v-provider-4`, written
/// by `tools/fixture-ref/challenge_ref.py`, which never builds a selector) and the selection inside the historic v1
/// vector `v-tpm`: {0, 7, 8, 23}. So the core wire carries exactly what this provider builds and decodes.
#[test]
fn ct_id_61_selector_bytes_match_the_core_challenge_vectors() {
    let want = PcrSelection::from_indices(&[0, 7, 8, 23])
        .unwrap()
        .marshal();
    let bytes_of = |text: &str, case: &str| {
        let mut lines = text.lines().skip_while(|l| *l != format!("[case {case}]"));
        lines.next().expect("case header");
        unhex(lines.next().unwrap().strip_prefix("bytes=").unwrap())
    };
    let v2 = decode_challenge(&bytes_of(CHALLENGE_V2, "v-provider-4")).unwrap();
    let EvidenceRequest::Provider { provider, selector } = &v2.request else {
        panic!("v-provider-4 carries a selector");
    };
    assert_eq!(*provider, nv_stx_attest_tpm::FORMAT_CODE);
    assert_eq!(selector.as_bytes(), &want[..]);
    let task = Tpm20QuoteV1Parser
        .selector_task(selector.as_bytes())
        .unwrap();
    assert_eq!(task.target, "sha256:0,7,8,23");
    // The historic v1 file carried the same six bytes as `[1, TPMS_PCR_SELECTION]` (the CBOR head 0x46 then 6 bytes).
    let v1 = bytes_of(CHALLENGE_V1, "v-tpm");
    let mut needle = vec![0x82, 0x01, 0x46];
    needle.extend_from_slice(&want);
    assert!(v1.windows(needle.len()).any(|w| w == needle.as_slice()));
}

/// PRESERVE: a challenge request built through the linked provider (the verifier's path) round-trips through wire v2
/// with the provider's selector intact.
#[test]
fn ct_id_61_provider_request_round_trips_through_wire_v2() {
    let mut linked = LinkedProviders::new();
    linked.link(&PROVIDER).unwrap();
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
    let request = linked.request_for(FORMAT, &refs).unwrap();
    let w = ChallengeWire {
        challenge_id: [1; 16],
        nonce: [2; 32],
        node_id: [3; 16],
        purpose: ChallengePurpose::Boot,
        format: FORMAT,
        request,
        issued_at_ms: 1,
        expires_at_ms: 2,
        verifier: [4; 16],
        policy_generation: 5,
        extensions: Vec::new(),
    };
    let back = decode_challenge(&encode_challenge(&w).unwrap()).unwrap();
    assert_eq!(back, w);
    let EvidenceRequest::Provider { selector, .. } = &back.request else {
        panic!("the selector was lost");
    };
    assert_eq!(
        PcrSelection::from_tpms(selector.as_bytes())
            .unwrap()
            .indices(),
        [0, 4, 7]
    );
}
