//! CT-KMS-40 (unit part, WP-M0-16 task 2b): ML-KEM-768 and ML-DSA-65 conformance on the pinned `aws-lc-rs` with NIST
//! ACVP vectors (`tests/vectors/acvp/`, trimmed by `tools/fixture-ref/acvp_trim.py`, provenance in `SOURCES.txt`),
//! malformed encodings and decapsulation-failure handling. The real-card half (each admitted BF3/BF4 profile) runs
//! on the builders and card later. Cases `aws-lc-rs` cannot express (encapsulation with a fixed `m`, ML-DSA contexts,
//! pre-hash and internal interfaces) are counted `Unsupported` in `SOURCES.txt`, never claimed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;

use aws_lc_rs::kem::{Ciphertext, DecapsulationKey, EncapsulationKey, ML_KEM_768};
use aws_lc_rs::signature::{
    KeyPair, ML_DSA_65, ML_DSA_65_SIGNING, PqdsaKeyPair, UnparsedPublicKey,
};

type Case = BTreeMap<String, String>;

fn parse(text: &str) -> Vec<Case> {
    let mut out = Vec::new();
    let mut cur: Option<Case> = None;
    for line in text.lines() {
        if line.starts_with("[tc ") {
            out.extend(cur.take());
            cur = Some(Case::from([("tc".to_string(), line.to_string())]));
        } else if let (Some(c), Some((k, v))) = (cur.as_mut(), line.split_once('=')) {
            c.insert(k.to_string(), v.to_string());
        }
    }
    out.extend(cur);
    out
}

fn hex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn passed(c: &Case) -> bool {
    match c["testPassed"].as_str() {
        "true" => true,
        "false" => false,
        other => panic!("testPassed={other}"),
    }
}

const KEM_DECAP: &str = include_str!("vectors/acvp/ml-kem-768-decapsulation.txt");
const KEM_CHECKS: &str = include_str!("vectors/acvp/ml-kem-768-key-checks.txt");
const DSA_SIGVER: &str = include_str!("vectors/acvp/ml-dsa-65-sigver.txt");
const DSA_KEYGEN: &str = include_str!("vectors/acvp/ml-dsa-65-keygen.txt");

#[test]
fn ct_kms_40_ml_kem_768_decapsulation_including_implicit_rejection() {
    let cases = parse(KEM_DECAP);
    assert_eq!(cases.len(), 10);
    let (mut valid, mut rejected) = (0, 0);
    for c in &cases {
        let dk = DecapsulationKey::new(&ML_KEM_768, &hex(&c["dk"])).unwrap();
        let ct = hex(&c["c"]);
        let k = dk.decapsulate(Ciphertext::from(ct.as_slice())).unwrap();
        // PRESERVE (valid ciphertexts) and implicit rejection (modified ciphertexts): both must yield exactly the
        // ACVP shared secret; a modified ciphertext yields the FIPS 203 rejection key, never an error or the real key.
        assert_eq!(
            k.as_ref(),
            hex(&c["k"]).as_slice(),
            "{} ({})",
            c["tc"],
            c["reason"]
        );
        match c["reason"].as_str() {
            "valid decapsulation" => valid += 1,
            "modified ciphertext" => rejected += 1,
            r => panic!("unexpected reason {r}"),
        }
    }
    assert!(
        valid > 0 && rejected > 0,
        "both halves present: {valid} valid, {rejected} rejection"
    );
}

#[test]
fn ct_kms_40_ml_kem_768_key_checks_are_enforced_before_use() {
    let cases = parse(KEM_CHECKS);
    assert_eq!(cases.len(), 20);
    let any_ct = hex(parse(KEM_DECAP)[0]["c"].as_str());
    let (mut ok, mut bad) = (0, 0);
    for c in &cases {
        // aws-lc-rs 1.18.2 accepts the bytes at construction and runs the FIPS 203 §7.2/§7.3 input checks at use
        // (measured, WP-M0-16 task 2b): an invalid key must fail the operation, a valid one must succeed.
        let usable = if let Some(ek) = c.get("ek") {
            EncapsulationKey::new(&ML_KEM_768, &hex(ek))
                .map(|k| k.encapsulate().is_ok())
                .unwrap_or(false)
        } else {
            DecapsulationKey::new(&ML_KEM_768, &hex(&c["dk"]))
                .map(|k| k.decapsulate(Ciphertext::from(any_ct.as_slice())).is_ok())
                .unwrap_or(false)
        };
        assert_eq!(usable, passed(c), "{} ({})", c["tc"], c["reason"]);
        if passed(c) { ok += 1 } else { bad += 1 }
    }
    assert!(ok > 0 && bad > 0);
}

#[test]
fn ct_kms_40_ml_kem_768_malformed_encodings_fail_cleanly() {
    let c = &parse(KEM_DECAP)[0];
    let dk_bytes = hex(&c["dk"]);
    let ct = hex(&c["c"]);
    // DENY: wrong lengths are errors, never panics.
    assert!(DecapsulationKey::new(&ML_KEM_768, &dk_bytes[..dk_bytes.len() - 1]).is_err());
    assert!(DecapsulationKey::new(&ML_KEM_768, &[]).is_err());
    assert!(EncapsulationKey::new(&ML_KEM_768, &[0u8; 1183]).is_err());
    let dk = DecapsulationKey::new(&ML_KEM_768, &dk_bytes).unwrap();
    assert!(
        dk.decapsulate(Ciphertext::from(&ct[..ct.len() - 1]))
            .is_err()
    );
    let mut long = ct.clone();
    long.push(0);
    assert!(dk.decapsulate(Ciphertext::from(long.as_slice())).is_err());
    // PRESERVE: the well-formed ciphertext decapsulates.
    assert!(dk.decapsulate(Ciphertext::from(ct.as_slice())).is_ok());
}

#[test]
fn ct_kms_40_ml_dsa_65_keygen_from_seed_matches_acvp() {
    let cases = parse(DSA_KEYGEN);
    assert_eq!(cases.len(), 25);
    for c in &cases {
        let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &hex(&c["seed"])).unwrap();
        assert_eq!(
            kp.public_key().as_ref(),
            hex(&c["pk"]).as_slice(),
            "{}",
            c["tc"]
        );
    }
    // PRESERVE for verification: a signature by the ACVP-derived key verifies under the ACVP public key; DENY: a
    // modified message, signature or key does not.
    let c = &cases[0];
    let kp = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &hex(&c["seed"])).unwrap();
    let mut sig = vec![0u8; 3309];
    let n = kp.sign(b"CT-KMS-40", &mut sig).unwrap();
    assert_eq!(n, 3309);
    let pk = hex(&c["pk"]);
    let v = UnparsedPublicKey::new(&ML_DSA_65, &pk);
    v.verify(b"CT-KMS-40", &sig).unwrap();
    assert!(v.verify(b"CT-KMS-41", &sig).is_err());
    let mut bad_sig = sig.clone();
    bad_sig[100] ^= 1;
    assert!(v.verify(b"CT-KMS-40", &bad_sig).is_err());
    let other = hex(&cases[1]["pk"]);
    assert!(
        UnparsedPublicKey::new(&ML_DSA_65, &other)
            .verify(b"CT-KMS-40", &sig)
            .is_err()
    );
    // Seeds of the wrong length are refused.
    assert!(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0u8; 31]).is_err());
    assert!(PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0u8; 33]).is_err());
}

#[test]
fn ct_kms_40_ml_dsa_65_sigver_rejections_and_context_binding() {
    let cases = parse(DSA_SIGVER);
    assert_eq!(cases.len(), 15);
    let (mut rejected, mut ctx_bound) = (0, 0);
    for c in &cases {
        let v = UnparsedPublicKey::new(&ML_DSA_65, hex(&c["pk"]));
        let ok = v.verify(&hex(&c["message"]), &hex(&c["signature"])).is_ok();
        if !passed(c) {
            // DENY: every ACVP-invalid signature (modified message, commitment, hint or z) is rejected.
            assert!(
                !ok,
                "{} accepted an invalid signature ({})",
                c["tc"], c["reason"]
            );
            rejected += 1;
        } else {
            // A valid signature made under a non-empty context must not verify through the empty-context API:
            // the context is bound (domain separation). Verifying the positive with its context is Unsupported in
            // aws-lc-rs 1.18.2 (no context API) and counted in SOURCES.txt.
            assert!(
                !c["context"].is_empty(),
                "{}: empty-context valid case should verify",
                c["tc"]
            );
            assert!(
                !ok,
                "{}: a context-bound signature verified without its context",
                c["tc"]
            );
            ctx_bound += 1;
        }
    }
    assert!(rejected > 0 && ctx_bound > 0);
}

#[test]
fn ct_kms_40_ml_dsa_65_malformed_encodings_fail_cleanly() {
    let c = &parse(DSA_SIGVER)[0];
    let pk = hex(&c["pk"]);
    let sig = hex(&c["signature"]);
    let msg = hex(&c["message"]);
    for (p, s) in [
        (&pk[..pk.len() - 1], &sig[..]),
        (&[][..], &sig[..]),
        (&pk[..], &sig[..sig.len() - 1]),
        (&pk[..], &[][..]),
    ] {
        assert!(
            UnparsedPublicKey::new(&ML_DSA_65, p)
                .verify(&msg, s)
                .is_err()
        );
    }
}
