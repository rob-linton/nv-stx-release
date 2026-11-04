//! CT-DM-32 (`nvstx-dcbor-v1` codec) and CT-DM-33 (its COSE_Sign1 profile), SEAM-02 §3.16b, INV-DM-44/-45.
//!
//! The vectors come from `tools/fixture-ref/dcbor_ref.py`, a hand-encoder written from RFC 8949 §4.2.1 and RFC 9052
//! with Python `cryptography` signatures (nv-stx #80 review R6): an oracle independent of ciborium and coset. Every
//! DENY test has a PRESERVE partner, so a decoder that refused everything would fail the suite.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1_SIGNING, ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING,
    ECDSA_P384_SHA384_FIXED, ECDSA_P384_SHA384_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use nv_stx_dcbor::cose::{CoseAlg, Sign1Error, Sign1Header, sign1, verify1};
use nv_stx_dcbor::{
    DECISION_CAP, DValue, DcborError, ForbiddenKind, MAX_CAP, MAX_DEPTH, decode, encode,
};

const VECTORS: &str = include_str!("vectors/dcbor-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The oracle's description language: `u:N n:N b:HEX t:HEX T F Z [a,b] {k=v,k=v}`.
fn parse_desc(s: &str) -> DValue {
    let mut p = Desc {
        s: s.as_bytes(),
        i: 0,
    };
    let v = p.value();
    assert_eq!(p.i, s.len(), "trailing description in {s}");
    v
}

struct Desc<'a> {
    s: &'a [u8],
    i: usize,
}

impl Desc<'_> {
    fn peek(&self) -> u8 {
        self.s[self.i]
    }
    fn eat(&mut self, c: u8) {
        assert_eq!(self.peek(), c, "at {}", self.i);
        self.i += 1;
    }
    fn atom(&mut self) -> &str {
        let start = self.i;
        while self.i < self.s.len() && !b",]}=".contains(&self.s[self.i]) {
            self.i += 1;
        }
        std::str::from_utf8(&self.s[start..self.i]).unwrap()
    }
    fn value(&mut self) -> DValue {
        match self.peek() {
            b'[' => {
                self.eat(b'[');
                let mut items = Vec::new();
                while self.peek() != b']' {
                    items.push(self.value());
                    if self.peek() == b',' {
                        self.eat(b',');
                    }
                }
                self.eat(b']');
                DValue::Array(items)
            }
            b'{' => {
                self.eat(b'{');
                let mut entries = Vec::new();
                while self.peek() != b'}' {
                    let k = self.value();
                    self.eat(b'=');
                    let v = self.value();
                    entries.push((k, v));
                    if self.peek() == b',' {
                        self.eat(b',');
                    }
                }
                self.eat(b'}');
                DValue::Map(entries)
            }
            _ => {
                let a = self.atom().to_owned();
                match a.split_once(':') {
                    Some(("u", n)) => DValue::Uint(n.parse().unwrap()),
                    Some(("n", n)) => DValue::Nint(n.parse().unwrap()),
                    Some(("b", h)) => DValue::Bytes(unhex(h)),
                    Some(("t", h)) => DValue::Text(String::from_utf8(unhex(h)).unwrap()),
                    None if a == "T" => DValue::Bool(true),
                    None if a == "F" => DValue::Bool(false),
                    None if a == "Z" => DValue::Null,
                    _ => panic!("bad atom {a}"),
                }
            }
        }
    }
}

fn lines(kind: &str) -> Vec<Vec<&'static str>> {
    VECTORS
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| l.split(' ').collect::<Vec<_>>())
        .filter(|f| f[0] == kind)
        .collect()
}

fn alg_of(name: &str) -> CoseAlg {
    match name {
        "ES256" => CoseAlg::Es256,
        "ES384" => CoseAlg::Es384,
        _ => panic!("alg {name}"),
    }
}

/// The real verifier: aws-lc-rs fixed-length ECDSA over the Sig_structure, with the line's public key.
fn verifier(alg: CoseAlg, public: Vec<u8>) -> impl FnOnce(&Sign1Header, &[u8], &[u8]) -> bool {
    move |header, tbs, sig| {
        if header.alg != alg {
            return false;
        }
        let params = match alg {
            CoseAlg::Es256 => &ECDSA_P256_SHA256_FIXED,
            CoseAlg::Es384 => &ECDSA_P384_SHA384_FIXED,
        };
        UnparsedPublicKey::new(params, &public)
            .verify(tbs, sig)
            .is_ok()
    }
}

fn class(e: &Sign1Error) -> String {
    let d = format!("{e:?}");
    d.split('(').next().unwrap().to_owned()
}

fn nest(depth: usize) -> DValue {
    let mut v = DValue::Uint(0);
    for _ in 1..depth {
        v = DValue::Array(vec![v]);
    }
    v
}

/// CT-DM-32 PRESERVE: every reference value decodes to the described value, and the described value (built in Rust,
/// map entries in description order) encodes to the reference bytes.
#[test]
fn ct_dm_32_value_vectors_decode_and_encode() {
    let values = lines("value");
    assert_eq!(values.len(), 29, "vector count");
    for f in values {
        let (desc, bytes) = (f[1], unhex(f[2]));
        let want = parse_desc(desc);
        assert_eq!(decode(&bytes, MAX_CAP), Ok(want.clone()), "decode {desc}");
        assert_eq!(
            encode(&want).as_deref(),
            Ok(bytes.as_slice()),
            "encode {desc}"
        );
    }
}

/// CT-DM-32 E3: map entries given in any order encode sorted bytewise by their encoded key (not by length first,
/// not by insertion order); the reference map has keys of every major type.
#[test]
fn ct_dm_32_map_keys_sorted_by_encoding() {
    let shuffled = DValue::Map(vec![
        (DValue::text("z"), DValue::Uint(2)),
        (DValue::Uint(100), DValue::Map(vec![])),
        (DValue::Bytes(vec![0]), DValue::Uint(3)),
        (DValue::Nint(0), DValue::text("b")),
        (DValue::Uint(10), DValue::Array(vec![])),
        (DValue::Uint(1), DValue::text("a")),
    ]);
    assert_eq!(
        encode(&shuffled).unwrap(),
        unhex("a60161610a801864a0206162410003617a02")
    );
}

/// CT-DM-32 DENY: every refusal vector is refused with its named class (D1 with a 64-byte cap, the rest with the
/// decision cap); PRESERVE partner: the over-cap vector is well-formed and decodes under the decision cap, so its
/// refusal is the cap and nothing else.
#[test]
fn ct_dm_32_refusal_vectors_by_class() {
    let refusals = lines("refuse");
    assert_eq!(refusals.len(), 16, "vector count");
    for f in refusals {
        let (label, want, bytes) = (f[1], f[2], unhex(f[3]));
        let cap = if want == "TooLarge" { 64 } else { DECISION_CAP };
        let got = decode(&bytes, cap).expect_err(label);
        assert_eq!(got.class(), want, "{label}: {got:?}");
        if want == "TooLarge" {
            assert_eq!(
                decode(&bytes, DECISION_CAP),
                Ok(DValue::Bytes(vec![0; 100])),
                "{label} under the decision cap"
            );
        }
    }
    // The D3 kinds are precise, not just the class.
    assert_eq!(
        decode(&unhex("c100"), MAX_CAP),
        Err(DcborError::Forbidden(ForbiddenKind::Tag))
    );
    assert_eq!(
        decode(&unhex("f93c00"), MAX_CAP),
        Err(DcborError::Forbidden(ForbiddenKind::Float))
    );
    assert_eq!(
        decode(&unhex("f7"), MAX_CAP),
        Err(DcborError::Forbidden(ForbiddenKind::Simple))
    );
    assert_eq!(
        decode(&unhex("9f01ff"), MAX_CAP),
        Err(DcborError::Forbidden(ForbiddenKind::Indefinite))
    );
}

/// CT-DM-32 D1/D2 boundaries: depth 16 decodes and 17 is refused, on encode and decode alike; a cap above
/// [`MAX_CAP`] is treated as [`MAX_CAP`]; an empty input and an untrusted length beyond the input are malformed.
#[test]
fn ct_dm_32_boundaries() {
    let ok = encode(&nest(MAX_DEPTH)).unwrap();
    assert_eq!(decode(&ok, MAX_CAP), Ok(nest(MAX_DEPTH)));
    assert_eq!(encode(&nest(MAX_DEPTH + 1)), Err(DcborError::TooDeep));
    let big = encode(&DValue::Bytes(vec![7; MAX_CAP])).unwrap();
    assert_eq!(decode(&big, usize::MAX), Err(DcborError::TooLarge));
    let fits = encode(&DValue::Bytes(vec![7; MAX_CAP - 3])).unwrap();
    assert_eq!(fits.len(), MAX_CAP);
    assert_eq!(
        decode(&fits, usize::MAX),
        Ok(DValue::Bytes(vec![7; MAX_CAP - 3]))
    );
    assert_eq!(decode(&[], MAX_CAP), Err(DcborError::Malformed));
    // a 2^32-element array header with nothing behind it: refused before any allocation
    assert_eq!(
        decode(&unhex("9b0000000100000000"), MAX_CAP),
        Err(DcborError::Malformed)
    );
    assert_eq!(
        decode(&unhex("5b00000001000000000000"), MAX_CAP),
        Err(DcborError::Malformed)
    );
}

/// CT-DM-32 E4 DENY: a map with two equal keys is refused at encode, even when the values differ; PRESERVE: the same
/// keys made distinct encode.
#[test]
fn ct_dm_32_encode_refuses_duplicate_keys() {
    let dup = DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(0)),
        (DValue::Uint(1), DValue::Uint(9)),
    ]);
    assert_eq!(encode(&dup), Err(DcborError::DuplicateKey));
    let nested = DValue::Array(vec![DValue::Map(vec![
        (DValue::text("a"), DValue::Null),
        (DValue::text("a"), DValue::Null),
    ])]);
    assert_eq!(encode(&nested), Err(DcborError::DuplicateKey));
    let distinct = DValue::Map(vec![
        (DValue::Uint(1), DValue::Uint(0)),
        (DValue::Uint(2), DValue::Uint(9)),
    ]);
    assert_eq!(encode(&distinct).unwrap(), unhex("a201000209"));
}

/// CT-DM-33 PRESERVE: the reference ES256/ES384 objects (with and without x5chain) verify under the real aws-lc-rs
/// verifier, and return the described payload and header.
#[test]
fn ct_dm_33_reference_objects_verify() {
    let objects = lines("cose");
    assert_eq!(objects.len(), 4, "vector count");
    for f in objects {
        let (label, alg, public, aad, desc, bytes) = (
            f[1],
            alg_of(f[2]),
            unhex(f[3]),
            unhex(f[4]),
            f[5],
            unhex(f[6]),
        );
        let v = verify1(&bytes, DECISION_CAP, &aad, verifier(alg, public))
            .unwrap_or_else(|e| panic!("{label}: {e:?}"));
        assert_eq!(v.payload, parse_desc(desc), "{label}");
        assert_eq!(v.header.alg, alg, "{label}");
        let want_chain: Vec<Vec<u8>> = match label {
            "es256-x5chain" => vec![b"cert-der".to_vec()],
            "es384-x5chain" => vec![b"cert-leaf".to_vec(), b"cert-ca".to_vec()],
            _ => vec![],
        };
        assert_eq!(v.header.x5chain, want_chain, "{label}");
    }
}

/// CT-DM-33 the Rust builder reproduces the reference bytes: given the reference signature, `sign1` emits the
/// reference object byte for byte, and the Sig_structure it hands the signer verifies under that signature (so
/// coset's `tbs_data` equals the oracle's Sig_structure).
#[test]
fn ct_dm_33_builder_matches_reference_bytes() {
    for f in lines("cose") {
        let (label, alg, public, aad, desc, bytes) = (
            f[1],
            alg_of(f[2]),
            unhex(f[3]),
            unhex(f[4]),
            f[5],
            unhex(f[6]),
        );
        let sig = bytes[bytes.len() - alg.signature_len()..].to_vec();
        let mut header = Sign1Header::new(alg);
        header.x5chain = match label {
            "es256-x5chain" => vec![b"cert-der".to_vec()],
            "es384-x5chain" => vec![b"cert-leaf".to_vec(), b"cert-ca".to_vec()],
            _ => vec![],
        };
        let check = verifier(alg, public);
        let out = sign1(&header, &parse_desc(desc), &aad, |tbs| {
            assert!(
                check(&header, tbs, &sig),
                "{label}: Sig_structure differs from the oracle's"
            );
            Some(sig.clone())
        })
        .unwrap();
        assert_eq!(out, bytes, "{label}");
    }
}

/// CT-DM-33 DENY: every refusal object is refused by the rule its line names, under the real verifier with the
/// line's key (the tampered-signature, payload, protected-header and aad cases reach the signature check; the
/// structural cases never call it).
#[test]
fn ct_dm_33_refusal_objects_by_class() {
    let refusals = lines("cose-refuse");
    assert_eq!(refusals.len(), 12, "vector count");
    for f in refusals {
        let (label, want, alg, public, aad, bytes) = (
            f[1],
            f[2],
            alg_of(f[3]),
            unhex(f[4]),
            unhex(f[5]),
            unhex(f[6]),
        );
        let got = verify1(&bytes, DECISION_CAP, &aad, verifier(alg, public)).expect_err(label);
        assert_eq!(class(&got), want, "{label}: {got:?}");
    }
}

/// CT-DM-33 M3: the tagged form (tag 18) is refused by the strict pass, before coset parses it, as `Forbidden(Tag)`;
/// the verifier closure is never called for any structural refusal.
#[test]
fn ct_dm_33_tagged_refused_by_strict_pass() {
    let f = lines("cose-refuse")
        .into_iter()
        .find(|f| f[1] == "tagged")
        .unwrap();
    let got = verify1(&unhex(f[6]), DECISION_CAP, &unhex(f[5]), |_, _, _| {
        panic!("verifier reached")
    });
    assert_eq!(
        got,
        Err(Sign1Error::Encoding(DcborError::Forbidden(
            ForbiddenKind::Tag
        )))
    );
    for label in [
        "der",
        "unprotected",
        "unknown-alg",
        "x5chain-one-array",
        "protected-kid",
        "detached",
    ] {
        let f = lines("cose-refuse")
            .into_iter()
            .find(|f| f[1] == label)
            .unwrap();
        assert!(
            verify1(&unhex(f[6]), DECISION_CAP, &unhex(f[5]), |_, _, _| panic!(
                "verifier reached: {label}"
            ))
            .is_err()
        );
    }
}

/// CT-DM-33 round trip with fresh keys, both algorithms: PRESERVE sign then verify returns the payload; DENY a
/// flipped byte anywhere in the object, another key, and another aad.
#[test]
fn ct_dm_33_round_trip_and_tamper() {
    let rng = SystemRandom::new();
    let payload = DValue::Map(vec![
        (DValue::text("verdict"), DValue::Uint(1)),
        (DValue::text("node"), DValue::Bytes(vec![9; 16])),
        (DValue::text("ok"), DValue::Bool(true)),
    ]);
    for (alg, signing) in [
        (CoseAlg::Es256, &ECDSA_P256_SHA256_FIXED_SIGNING),
        (CoseAlg::Es384, &ECDSA_P384_SHA384_FIXED_SIGNING),
    ] {
        let kp = EcdsaKeyPair::generate(signing).unwrap();
        let other = EcdsaKeyPair::generate(signing).unwrap();
        let public = kp.public_key().as_ref().to_vec();
        let mut header = Sign1Header::new(alg);
        header.content_type = Some("application/nvstx-test".to_owned());
        let bytes = sign1(&header, &payload, b"aad-1", |tbs| {
            Some(kp.sign(&rng, tbs).ok()?.as_ref().to_vec())
        })
        .unwrap();
        let v = verify1(
            &bytes,
            DECISION_CAP,
            b"aad-1",
            verifier(alg, public.clone()),
        )
        .unwrap();
        assert_eq!(v.header, header);
        assert_eq!(
            decode(&encode(&v.payload).unwrap(), MAX_CAP).unwrap(),
            v.payload
        );
        assert_eq!(v.payload.get_text("verdict"), Some(&DValue::Uint(1)));
        for i in 0..bytes.len() {
            let mut t = bytes.clone();
            t[i] ^= 0x01;
            assert!(
                verify1(&t, DECISION_CAP, b"aad-1", verifier(alg, public.clone())).is_err(),
                "{alg:?} byte {i}"
            );
        }
        let wrong_key = other.public_key().as_ref().to_vec();
        assert_eq!(
            verify1(&bytes, DECISION_CAP, b"aad-1", verifier(alg, wrong_key)),
            Err(Sign1Error::BadSignature)
        );
        assert_eq!(
            verify1(&bytes, DECISION_CAP, b"aad-2", verifier(alg, public)),
            Err(Sign1Error::BadSignature)
        );
    }
}

/// CT-DM-33 the builder never emits what the verifier refuses: a DER signer and a failing signer are refused at
/// `sign1`; a verifier that says no yields `BadSignature` and no payload.
#[test]
fn ct_dm_33_builder_refuses_der_and_failed_signers() {
    let rng = SystemRandom::new();
    let der = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let header = Sign1Header::new(CoseAlg::Es256);
    let got = sign1(&header, &DValue::Null, b"", |tbs| {
        Some(der.sign(&rng, tbs).ok()?.as_ref().to_vec())
    });
    assert_eq!(got, Err(Sign1Error::SignatureLength));
    assert_eq!(
        sign1(&header, &DValue::Null, b"", |_| None),
        Err(Sign1Error::SignerFailed)
    );
    let fixed = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let ok = sign1(&header, &DValue::Null, b"", |tbs| {
        Some(fixed.sign(&rng, tbs).ok()?.as_ref().to_vec())
    })
    .unwrap();
    assert_eq!(
        verify1(&ok, DECISION_CAP, b"", |_, _, _| false),
        Err(Sign1Error::BadSignature)
    );
    assert_eq!(
        verify1(&ok, DECISION_CAP, b"", |_, _, _| true).map(|v| v.payload),
        Ok(DValue::Null)
    );
    // the cap applies to the whole object
    assert_eq!(
        verify1(&ok, ok.len() - 1, b"", |_, _, _| true),
        Err(Sign1Error::Encoding(DcborError::TooLarge))
    );
}

/// The crate states the seam version it implements: SEAM-02's current version in the seam catalogue, read here
/// independently of the crate (SEAM-01 CT-WS-02 checks the catalogue against the document). No literal: since SEAM-01
/// 0.57 the version is stamped from changelog fragments, and a pinned literal would break every stamp. A wrong
/// constant still fails, here and in check-seams.
#[test]
fn seam_version_and_profile() {
    assert_eq!(nv_stx_dcbor::SEAM_VERSION, catalogue_version("SEAM-02"));
    assert_eq!(nv_stx_dcbor::PROFILE, "nvstx-dcbor-v1");
}

/// The `version` of one seam in `schemas/workspace/seam-catalogue.toml`.
fn catalogue_version(seam: &str) -> String {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../schemas/workspace/seam-catalogue.toml"
    );
    let text = std::fs::read_to_string(path).expect("the seam catalogue");
    let mut this = false;
    for l in text.lines().map(str::trim) {
        if l.starts_with("id ") || l.starts_with("id=") {
            this = l.ends_with(&format!("\"{seam}\""));
        }
        if this && (l.starts_with("version ") || l.starts_with("version=")) {
            return l.split('"').nth(1).expect("a quoted version").to_owned();
        }
    }
    panic!("{seam} is not in the seam catalogue");
}
