//! SEAM-13 CT-ID-60 (0.15, INV-ID-53), parser half: the AK public area v1 (§3.27.1 item 1) on specification vectors.
//! The pipeline half (the quote's `qualifiedSigner` bound to the verifying AK, and the trust root) is in
//! `ct_id_58_tpm2_quote.rs`, on the same world as CT-ID-58. Moved from `crates/nv-stx-identity/tests/` to this provider
//! in SEAM-13 0.25 (SEAM-16 INV-EXT-82); the vectors are byte-identical.
//!
//! Oracle: `tests/vectors/tpm2-ak-public-v1.txt`, written by the independent reference
//! `tools/fixture-ref/tpm2_quote_ref.py` (`--print-ak`; `--check` reproduces it) from the TPM 2.0 Part 2
//! `TPMT_PUBLIC` layout. Unit / golden-vector level: no real TPM's AK has been read yet (qualify in M0).
#![cfg(feature = "verify")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_attest_tpm::tpm2::{AK_NAME_LEN, AkPublic, Tpm20QuoteV1Parser};
use nv_stx_identity::attest::{EvidenceParser, ParseError};

const VECTORS: &str = include_str!("vectors/tpm2-ak-public-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    public: Vec<u8>,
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
                public: Vec::new(),
                expect: String::new(),
            });
        } else if let Some(h) = line.strip_prefix("public=") {
            out.last_mut().expect("case").public = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().expect("case").expect = e.to_owned();
        } else {
            panic!("unexpected line: {line}");
        }
    }
    out
}

fn field<'a>(c: &'a Case, key: &str) -> &'a str {
    c.expect
        .split(' ')
        .find_map(|kv| kv.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap_or_else(|| panic!("[{}] lacks {key}", c.name))
}

#[test]
fn ct_id_60_vectors_cover_both_halves() {
    let all = cases();
    let valid = all.iter().filter(|c| c.name.starts_with("v-")).count();
    let invalid = all.iter().filter(|c| c.name.starts_with("x-")).count();
    assert_eq!((valid, invalid), (4, 19));
    assert_eq!(valid + invalid, all.len());
}

#[test]
fn ct_id_60_valid_ak_public_areas_give_the_reference_name_and_point() {
    for c in cases().iter().filter(|c| c.name.starts_with("v-")) {
        let ak =
            AkPublic::parse(&c.public).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(ak.name().len(), AK_NAME_LEN);
        assert_eq!(
            ak.name().as_slice(),
            unhex(field(c, "name")),
            "[{}] name",
            c.name
        );
        assert_eq!(
            ak.sec1_point().as_slice(),
            unhex(field(c, "point")),
            "[{}] point",
            c.name
        );
        // The quote parser exposes the same derivation through the pipeline's hook.
        let sk = Tpm20QuoteV1Parser.signer_key(&c.public).unwrap();
        assert_eq!(sk.name, ak.name().to_vec(), "[{}]", c.name);
        assert_eq!(sk.sec1_point, ak.sec1_point().to_vec(), "[{}]", c.name);
    }
}

#[test]
fn ct_id_60_invalid_ak_public_areas_are_refused() {
    for c in cases().iter().filter(|c| c.name.starts_with("x-")) {
        assert_eq!(c.expect, "err Malformed", "[{}]", c.name);
        assert_eq!(
            AkPublic::parse(&c.public).err(),
            Some(ParseError::Malformed),
            "[{}]",
            c.name
        );
        assert_eq!(
            Tpm20QuoteV1Parser.signer_key(&c.public).err(),
            Some(ParseError::Malformed),
            "[{}] through signer_key",
            c.name
        );
    }
}

#[test]
fn ct_id_60_every_truncation_of_a_valid_area_is_refused() {
    let all = cases();
    let good = &all.iter().find(|c| c.name == "v-ak-policy").unwrap().public;
    for n in 0..good.len() {
        assert_eq!(
            AkPublic::parse(&good[..n]).err(),
            Some(ParseError::Malformed),
            "truncated to {n}"
        );
    }
    assert!(AkPublic::parse(good).is_ok());
}
