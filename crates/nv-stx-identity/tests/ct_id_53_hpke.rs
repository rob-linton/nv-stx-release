//! SEAM-13 CT-ID-53 part (1): qualification of the pinned HPKE (OD-ID-24 (a)), RFC 9180 base mode with
//! `rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256` (KEM 0x0010, KDF 0x0001, AEAD 0x0002) on the
//! pinned rustls 0.23.46 / aws-lc-rs 1.18.2 (WP-M0-10 task 4).
//!
//! Oracles, both independent of this implementation:
//! - the CFRG HPKE test vector for exactly this suite (`tests/vectors/hpke/`, provenance in `SOURCES.txt`; RFC 9180
//!   Appendix A has none for it);
//! - the Python reference `tools/fixture-ref/hpke_ref.py`, which reproduces that vector from `cryptography`
//!   primitives and opens `rustls-sealed.txt` (made by `crypto-probe hpke-seal-fixture`).
//!
//! rustls's sealer cannot be seeded from outside the crate, so the seal direction is checked by that reference open,
//! never by byte equality. Here, the fixture-open test is only a consistency check.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use rustls::crypto::aws_lc_rs::hpke::DH_KEM_P256_HKDF_SHA256_AES_256 as SUITE;
use rustls::crypto::hpke::{EncapsulatedSecret, Hpke, HpkePrivateKey, HpkePublicKey};
use std::collections::BTreeMap;

const CFRG: &str = include_str!("vectors/hpke/cfrg-base-p256-sha256-aes256gcm.txt");
const SEALED: &str = include_str!("vectors/hpke/rustls-sealed.txt");

type Section = (String, BTreeMap<String, Vec<u8>>);

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The fixture line format shared with `hpke_ref.py`: `[name]` then `key=hex` lines; `#` comments.
fn sections(text: &str) -> Vec<Section> {
    let mut out: Vec<Section> = Vec::new();
    for line in text.lines().map(str::trim) {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            out.push((name.to_string(), BTreeMap::new()));
        } else {
            let (k, v) = line.split_once('=').expect("key=hex line");
            out.last_mut()
                .expect("a section first")
                .1
                .insert(k.to_string(), unhex(v));
        }
    }
    out
}

fn field<'a>(s: &'a Section, k: &str) -> &'a [u8] {
    s.1.get(k).unwrap_or_else(|| panic!("[{}] lacks {k}", s.0))
}

fn flip(v: &[u8]) -> Vec<u8> {
    let mut w = v.to_vec();
    w[0] ^= 1;
    w
}

#[test]
fn ct_id_53_suite_ids() {
    let s = SUITE.suite();
    assert_eq!(u16::from(s.kem), 0x0010, "KEM DHKEM(P-256, HKDF-SHA256)");
    assert_eq!(u16::from(s.sym.kdf_id), 0x0001, "KDF HKDF-SHA256");
    assert_eq!(u16::from(s.sym.aead_id), 0x0002, "AEAD AES-256-GCM");
    // rustls's `fips()` here classifies the algorithm choice (a NIST P-curve DH-KEM with an AES-GCM AEAD;
    // rustls-0.23.46 src/crypto/aws_lc_rs/hpke.rs:360-374). It says nothing about whether the build runs a FIPS
    // module; the workspace builds no FIPS mode. The suite OD-ID-24 picks must stay in that class.
    assert!(
        SUITE.fips(),
        "OD-ID-24 suite is a FIPS-compatible algorithm choice"
    );
}

#[test]
fn ct_id_53_cfrg_vector_opens_in_sequence() {
    let secs = sections(CFRG);
    let v = &secs[0];
    assert_eq!(v.0, "vector");
    let sk = HpkePrivateKey::from(field(v, "skRm").to_vec());
    let enc = EncapsulatedSecret(field(v, "enc").to_vec());
    let info = field(v, "info");
    let encs: Vec<&Section> = secs.iter().filter(|s| s.0.starts_with("enc ")).collect();
    assert_eq!(encs.len(), 16, "the trimmed vector keeps 16 encryptions");

    // PRESERVE: the right key, info and aad open every kept message, in sequence order.
    let mut opener = SUITE.setup_opener(&enc, info, &sk).unwrap();
    for x in &encs {
        let pt = opener
            .open(field(x, "aad"), field(x, "ct"))
            .unwrap_or_else(|e| panic!("[{}] did not open: {e:?}", x.0));
        assert_eq!(pt, field(x, "pt"), "[{}] plaintext", x.0);
    }

    // DENY: each single change is refused on the first message (a fresh opener each time).
    let x0 = encs[0];
    let open0 =
        |enc: &EncapsulatedSecret, info: &[u8], sk: &HpkePrivateKey, aad: &[u8], ct: &[u8]| {
            SUITE
                .setup_opener(enc, info, sk)
                .and_then(|mut o| o.open(aad, ct))
        };
    assert!(
        open0(&enc, info, &sk, field(x0, "aad"), &flip(field(x0, "ct"))).is_err(),
        "flipped ciphertext"
    );
    assert!(
        open0(&enc, b"other info", &sk, field(x0, "aad"), field(x0, "ct")).is_err(),
        "other info"
    );
    assert!(
        open0(&enc, info, &sk, b"other aad", field(x0, "ct")).is_err(),
        "other aad"
    );
    let (_, other_sk) = SUITE.generate_key_pair().unwrap();
    assert!(
        open0(&enc, info, &other_sk, field(x0, "aad"), field(x0, "ct")).is_err(),
        "another recipient key"
    );
    // ... and the paired positive on the same fresh-opener path, so the refusals above are not an opener failure.
    assert_eq!(
        open0(&enc, info, &sk, field(x0, "aad"), field(x0, "ct")).unwrap(),
        field(x0, "pt")
    );
}

#[test]
fn ct_id_53_single_shot_roundtrip() {
    let (pk, sk) = SUITE.generate_key_pair().unwrap();
    assert_eq!(pk.0.len(), 65, "uncompressed SEC1 P-256 point");
    assert_eq!(pk.0[0], 0x04);
    let info = b"nv-stx/ct-id-53/roundtrip/v1";
    let aad = b"ring/cp019-token-root/gen-1";
    let pt = [0x5au8; 1024];
    let (enc, ct) = SUITE.seal(info, aad, &pt, &pk).unwrap();
    assert_eq!(ct.len(), pt.len() + 16, "AES-256-GCM tag");
    // PRESERVE: the recipient opens it.
    assert_eq!(SUITE.open(&enc, info, aad, &ct, &sk).unwrap(), pt);
    // DENY: another recipient cannot; nor can a changed aad.
    let (_, other_sk) = SUITE.generate_key_pair().unwrap();
    assert!(SUITE.open(&enc, info, aad, &ct, &other_sk).is_err());
    assert!(
        SUITE
            .open(&enc, info, b"ring/cp019-token-root/gen-2", &ct, &sk)
            .is_err()
    );
    // Two seals of the same message differ (fresh ephemeral key per seal).
    let (enc2, ct2) = SUITE.seal(info, aad, &pt, &pk).unwrap();
    assert_ne!(enc.0, enc2.0);
    assert_ne!(ct, ct2);
}

#[test]
fn ct_id_53_rustls_sealed_fixture_opens() {
    let secs = sections(SEALED);
    let r = secs
        .iter()
        .find(|s| s.0 == "recipient TEST ONLY")
        .expect("recipient section");
    let sk = HpkePrivateKey::from(field(r, "skR").to_vec());
    let _pk = HpkePublicKey(field(r, "pkR").to_vec());
    let mut opened = 0;
    for s in &secs {
        if s.0.starts_with("single ") {
            let enc = EncapsulatedSecret(field(s, "enc").to_vec());
            let pt = SUITE
                .open(&enc, field(s, "info"), field(s, "aad"), field(s, "ct"), &sk)
                .unwrap_or_else(|e| panic!("[{}]: {e:?}", s.0));
            assert_eq!(pt, field(s, "pt"));
            opened += 1;
        } else if s.0.starts_with("context ") {
            let enc = EncapsulatedSecret(field(s, "enc").to_vec());
            let mut o = SUITE.setup_opener(&enc, field(s, "info"), &sk).unwrap();
            let mut seq = 0;
            while s.1.contains_key(&format!("ct{seq}")) {
                let pt = o
                    .open(
                        field(s, &format!("aad{seq}")),
                        field(s, &format!("ct{seq}")),
                    )
                    .unwrap();
                assert_eq!(pt, field(s, &format!("pt{seq}")));
                opened += 1;
                seq += 1;
            }
        }
    }
    assert_eq!(opened, 5, "3 single-shot envelopes and 2 context messages");
}
