//! CP-011's in-place calls (D36: no copy on the provider path; SEAM-16 INV-EXT-41). The oracle is the committed
//! Python `cryptography` vectors: `seal_in_place` turns the caller's plaintext buffer into the vector's ciphertext and
//! tag, and `open_in_place` turns the vector's ciphertext back into the plaintext in the caller's buffer. A failed open
//! leaves only zeros in the buffer (SEAM-15 INV-KEY-28), paired with the passing open of the same record.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, LessSafeKey, UnboundKey};
use nv_stx_cp_011_crypto_at_rest::{
    AeadParams, EngineChoice, EngineError, NONCE_LEN, SoftwareEngine, select_engine,
};

const VECTORS: &str =
    include_str!("../../../schemas/records/fixtures/ext/cp-011/aes-256-gcm-records.v1.txt");

struct Vector {
    case: String,
    key: Vec<u8>,
    nonce: [u8; NONCE_LEN],
    aad: Vec<u8>,
    plaintext: Vec<u8>,
    ciphertext: Vec<u8>,
    tag: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    for block in VECTORS.split("\n\n") {
        let fields: Vec<(&str, &str)> = block
            .lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| l.split_once(" = ").unwrap())
            .collect();
        if fields.is_empty() {
            continue;
        }
        let get = |k: &str| fields.iter().find(|(n, _)| *n == k).unwrap().1;
        out.push(Vector {
            case: get("case").to_owned(),
            key: unhex(get("key")),
            nonce: unhex(get("nonce")).try_into().unwrap(),
            aad: unhex(get("aad")),
            plaintext: unhex(get("plaintext")),
            ciphertext: unhex(get("ciphertext")),
            tag: unhex(get("tag")),
        });
    }
    assert!(out.len() >= 5, "harness: the vector file is present");
    out
}

fn key(bytes: &[u8]) -> UnboundKey {
    UnboundKey::new(&AES_256_GCM, bytes).unwrap()
}

fn params(v: &Vector) -> AeadParams {
    AeadParams {
        nonce: v.nonce,
        tag: v.tag.clone().try_into().unwrap(),
    }
}

#[test]
fn seal_in_place_turns_the_callers_buffer_into_the_vector_ciphertext() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    for v in vectors() {
        let mut buf = v.plaintext.clone();
        let p = engine
            .seal_in_place(key(&v.key), v.nonce, &v.aad, &mut buf)
            .unwrap();
        assert_eq!(buf, v.ciphertext, "{}", v.case);
        assert_eq!(p, params(&v), "{}", v.case);
    }
}

#[test]
fn open_in_place_turns_the_callers_buffer_into_the_plaintext() {
    let engine = select_engine(EngineChoice::Software).unwrap();
    for v in vectors() {
        let mut buf = v.ciphertext.clone();
        engine
            .open_in_place(
                &LessSafeKey::new(key(&v.key)),
                &params(&v),
                &v.aad,
                &mut buf,
            )
            .unwrap();
        assert_eq!(buf, v.plaintext, "{}", v.case);
    }
}

#[test]
fn a_failed_open_leaves_only_zeros_and_the_good_open_passes() {
    let engine = SoftwareEngine;
    for v in vectors() {
        let k = LessSafeKey::new(key(&v.key));
        // paired positive: the untouched record opens
        let mut good = v.ciphertext.clone();
        engine
            .open_in_place(&k, &params(&v), &v.aad, &mut good)
            .unwrap();
        assert_eq!(good, v.plaintext, "{}", v.case);
        // one flipped tag bit: refused, and no byte of the buffer survives (no unauthenticated plaintext)
        let mut bad_tag = params(&v);
        bad_tag.tag[0] ^= 1;
        let mut buf = v.ciphertext.clone();
        assert_eq!(
            engine.open_in_place(&k, &bad_tag, &v.aad, &mut buf),
            Err(EngineError::Open),
            "{}",
            v.case
        );
        assert!(
            buf.iter().all(|b| *b == 0),
            "{}: bytes left after a failed open",
            v.case
        );
        // one flipped ciphertext bit: the same
        if !v.ciphertext.is_empty() {
            let mut buf = v.ciphertext.clone();
            buf[0] ^= 1;
            assert_eq!(
                engine.open_in_place(&k, &params(&v), &v.aad, &mut buf),
                Err(EngineError::Open)
            );
            assert!(buf.iter().all(|b| *b == 0), "{}", v.case);
        }
    }
}

#[test]
fn in_place_calls_refuse_a_wrong_key_algorithm_and_an_empty_aad_before_touching_the_buffer() {
    let engine = SoftwareEngine;
    let v = &vectors()[0];
    let mut buf = v.plaintext.clone();
    let k128 = UnboundKey::new(&AES_128_GCM, &[7u8; 16]).unwrap();
    assert_eq!(
        engine.seal_in_place(k128, v.nonce, &v.aad, &mut buf),
        Err(EngineError::KeyAlgorithm)
    );
    assert_eq!(
        buf, v.plaintext,
        "a refused seal leaves the plaintext as it was"
    );
    assert_eq!(
        engine.seal_in_place(key(&v.key), v.nonce, &[], &mut buf),
        Err(EngineError::AadLength(0))
    );
    assert_eq!(buf, v.plaintext);
    // paired positive
    assert!(
        engine
            .seal_in_place(key(&v.key), v.nonce, &v.aad, &mut buf)
            .is_ok()
    );
}
