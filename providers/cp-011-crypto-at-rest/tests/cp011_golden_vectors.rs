//! CP-011 software engine against the independent golden vectors (D35 item 3; SEAM-16 §3.32 interchangeable records).
//!
//! The vectors come from `tools/fixture-ref/cp011_ref.py` (Python `cryptography`, OpenSSL), which shares no code with
//! aws-lc-rs or this crate. Every positive case is paired with negatives built from it, and every refusal with the
//! case it refuses beside a passing one.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use aws_lc_rs::aead::{AES_128_GCM, AES_256_GCM, LessSafeKey, UnboundKey};
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use nv_stx_cp_011_crypto_at_rest::{
    AEAD_PARAMS_LEN, AeadParams, Engine, EngineChoice, EngineError, MAX_AAD_LEN, NONCE_LEN,
    SoftwareEngine, select_engine,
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
    aead_params: Vec<u8>,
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
            aead_params: unhex(get("aead_params")),
        });
    }
    out
}

fn key(bytes: &[u8]) -> UnboundKey {
    UnboundKey::new(&AES_256_GCM, bytes).unwrap()
}

fn open_key(bytes: &[u8]) -> LessSafeKey {
    LessSafeKey::new(key(bytes))
}

#[test]
fn the_vector_file_is_the_expected_set() {
    let vs = vectors();
    let cases: Vec<&str> = vs.iter().map(|v| v.case.as_str()).collect();
    assert_eq!(
        cases,
        [
            "one-byte",
            "one-block",
            "odd-length",
            "page",
            "aad-at-engine-limit"
        ]
    );
    // the record AADs are SEAM-04 §3.11: 110 fixed bytes + two IN_AAD TLVs of 6 + 40 bytes
    for v in &vs[..4] {
        assert_eq!(v.aad.len(), 110 + 2 * (6 + 40), "{}", v.case);
        assert_eq!(&v.aad[..12], b"NVSTX-AAD-v1", "{}", v.case);
    }
    assert_eq!(vs[4].aad.len(), MAX_AAD_LEN);
}

#[test]
fn software_engine_reproduces_every_vector() {
    for v in vectors() {
        let (ct, params) = SoftwareEngine
            .seal(key(&v.key), v.nonce, &v.aad, &v.plaintext)
            .unwrap();
        assert_eq!(ct, v.ciphertext, "{}: ciphertext", v.case);
        assert_eq!(params.tag.as_slice(), v.tag.as_slice(), "{}: tag", v.case);
        assert_eq!(
            params.encode().as_slice(),
            v.aead_params.as_slice(),
            "{}: AEAD_PARAMS",
            v.case
        );
        // and opens the reference's record (the "reads the other's records" half)
        let ref_params = AeadParams::decode(&v.aead_params).unwrap();
        let pt = SoftwareEngine
            .open(&open_key(&v.key), &ref_params, &v.aad, &v.ciphertext)
            .unwrap();
        assert_eq!(pt, v.plaintext, "{}: plaintext", v.case);
    }
}

#[test]
fn any_altered_byte_is_refused_without_plaintext() {
    for v in vectors() {
        let params = AeadParams::decode(&v.aead_params).unwrap();
        let k = open_key(&v.key);
        // paired positive
        assert!(
            SoftwareEngine
                .open(&k, &params, &v.aad, &v.ciphertext)
                .is_ok()
        );
        let mut ct = v.ciphertext.clone();
        ct[0] ^= 1;
        assert_eq!(
            SoftwareEngine.open(&k, &params, &v.aad, &ct),
            Err(EngineError::Open),
            "{} ct",
            v.case
        );
        let mut tag = params;
        tag.tag[15] ^= 0x80;
        assert_eq!(
            SoftwareEngine.open(&k, &tag, &v.aad, &v.ciphertext),
            Err(EngineError::Open),
            "{} tag",
            v.case
        );
        let mut nonce = params;
        nonce.nonce[0] ^= 1;
        assert_eq!(
            SoftwareEngine.open(&k, &nonce, &v.aad, &v.ciphertext),
            Err(EngineError::Open),
            "{} nonce",
            v.case
        );
        let mut aad = v.aad.clone();
        let last = aad.len() - 1;
        aad[last] ^= 1;
        assert_eq!(
            SoftwareEngine.open(&k, &params, &aad, &v.ciphertext),
            Err(EngineError::Open),
            "{} aad",
            v.case
        );
        let mut other = v.key.clone();
        other[31] ^= 1;
        assert_eq!(
            SoftwareEngine.open(&open_key(&other), &params, &v.aad, &v.ciphertext),
            Err(EngineError::Open),
            "{} key",
            v.case
        );
    }
}

#[test]
fn aead_params_reserved_bytes_must_be_zero() {
    let v = &vectors()[0];
    assert!(AeadParams::decode(&v.aead_params).is_ok());
    for i in AEAD_PARAMS_LEN - 4..AEAD_PARAMS_LEN {
        let mut bad = v.aead_params.clone();
        bad[i] = 1;
        assert_eq!(
            AeadParams::decode(&bad),
            Err(EngineError::AeadParamsMalformed),
            "reserved byte {i}"
        );
    }
    assert_eq!(
        AeadParams::decode(&v.aead_params[..AEAD_PARAMS_LEN - 1]),
        Err(EngineError::AeadParamsMalformed)
    );
}

#[test]
fn aad_outside_the_shared_bound_is_refused() {
    let v = &vectors()[4];
    // paired positive: exactly MAX_AAD_LEN seals (the vector) and opens
    assert!(
        SoftwareEngine
            .seal(key(&v.key), v.nonce, &v.aad, &v.plaintext)
            .is_ok()
    );
    let long = vec![7u8; MAX_AAD_LEN + 1];
    assert_eq!(
        SoftwareEngine
            .seal(key(&v.key), v.nonce, &long, &v.plaintext)
            .err(),
        Some(EngineError::AadLength(MAX_AAD_LEN + 1))
    );
    assert_eq!(
        SoftwareEngine
            .seal(key(&v.key), v.nonce, &[], &v.plaintext)
            .err(),
        Some(EngineError::AadLength(0))
    );
    let params = AeadParams::decode(&v.aead_params).unwrap();
    assert_eq!(
        SoftwareEngine.open(&open_key(&v.key), &params, &long, &v.ciphertext),
        Err(EngineError::AadLength(MAX_AAD_LEN + 1))
    );
}

#[test]
fn only_aes_256_gcm_keys_are_accepted() {
    let v = &vectors()[1];
    let k128 = UnboundKey::new(&AES_128_GCM, &v.key[..16]).unwrap();
    assert_eq!(
        SoftwareEngine
            .seal(k128, v.nonce, &v.aad, &v.plaintext)
            .err(),
        Some(EngineError::KeyAlgorithm)
    );
    assert!(
        SoftwareEngine
            .seal(key(&v.key), v.nonce, &v.aad, &v.plaintext)
            .is_ok()
    );
}

#[test]
fn round_trip_with_a_fresh_random_key_and_nonce() {
    let rng = SystemRandom::new();
    let mut k = [0u8; 32];
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill(&mut k).unwrap();
    rng.fill(&mut nonce).unwrap();
    let v = &vectors()[3];
    let (ct, params) = SoftwareEngine
        .seal(key(&k), nonce, &v.aad, &v.plaintext)
        .unwrap();
    assert_eq!(
        ct.len(),
        v.plaintext.len(),
        "the tag is not appended (SEAM-04 stored_length)"
    );
    assert_ne!(ct, v.plaintext);
    assert_eq!(
        SoftwareEngine
            .open(&open_key(&k), &params, &v.aad, &ct)
            .unwrap(),
        v.plaintext
    );
}

#[test]
fn doca_selection_fails_closed_and_never_yields_the_software_engine() {
    assert!(matches!(
        select_engine(EngineChoice::Software),
        Ok(Engine::Software(_))
    ));
    assert_eq!(
        select_engine(EngineChoice::Doca).err(),
        Some(EngineError::Unavailable(EngineChoice::Doca))
    );
}
