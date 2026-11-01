//! AuSK signatures over the unseal manifest (SEAM-22 §3.14 "Signing input"; SEAM-15 0.8 §3.18 `0x0001
//! ecdsa-p384-sha384`: DER signature, SEC1 uncompressed public key), against vectors from the independent reference
//! `tools/fixture-ref/ausk_sig_ref.py` (Python `cryptography`, OpenSSL-backed; published test keys only).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::hierarchy::Id16;
use nv_stx_kms_core::seal::manifest::{
    ManifestSigError, PinnedKey, RecordSignature, UNSEAL_MANIFEST_SIGNING_PREFIX, UnsealManifest,
};
use nv_stx_kms_proto::registry::SigAlg;

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn vector_file(name: &str) -> String {
    std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors")
            .join(name),
    )
    .unwrap()
}

/// `prod-2of3` from the escrow-manifest reference vectors.
fn prod() -> UnsealManifest {
    let text = vector_file("escrow-manifest-v1.txt");
    let line = text
        .lines()
        .find(|l| l.starts_with("manifest prod-2of3 "))
        .unwrap();
    UnsealManifest::from_cbe_bytes(&unhex(line.split(' ').nth(2).unwrap())).unwrap()
}

struct Sig {
    publics: BTreeMap<String, Vec<u8>>,
    message: Vec<u8>,
    good: (String, Vec<u8>),
    refused: Vec<(String, String, Vec<u8>)>,
    accepted: Vec<(String, String, Vec<u8>)>,
}

fn sig_vectors() -> Sig {
    let mut v = Sig {
        publics: BTreeMap::new(),
        message: vec![],
        good: (String::new(), vec![]),
        refused: vec![],
        accepted: vec![],
    };
    for l in vector_file("ausk-sig-v1.txt")
        .lines()
        .filter(|l| !l.starts_with('#') && !l.is_empty())
    {
        let f: Vec<&str> = l.split(' ').collect();
        match f[0] {
            "public" => drop(v.publics.insert(f[1].into(), unhex(f[2]))),
            "message" => v.message = unhex(f[1]),
            "signature" => v.good = (f[1].into(), unhex(f[2])),
            "refuse" => v.refused.push((f[1].into(), f[2].into(), unhex(f[3]))),
            "accept" => v.accepted.push((f[1].into(), f[2].into(), unhex(f[3]))),
            other => panic!("unknown line {other}"),
        }
    }
    v
}

fn with_signature(mut m: UnsealManifest, signer: Id16, sig: Vec<u8>) -> UnsealManifest {
    m.signatures = vec![RecordSignature {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        signature: sig,
    }];
    m
}

#[test]
fn ausk_reference_signature_verifies_and_the_refused_ones_do_not() {
    let v = sig_vectors();
    let m = prod();
    // The reference signed exactly this manifest's signing input.
    assert_eq!(m.signing_input().unwrap(), v.message);
    assert!(v.message.starts_with(UNSEAL_MANIFEST_SIGNING_PREFIX));
    let signer = m.signatures[0].signer_key_id;
    let pin = |name: &str| PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: v.publics[name].as_slice(),
    };
    // PRESERVE: Python's DER signature verifies under the Rust verifier.
    let ok = with_signature(m.clone(), signer, v.good.1.clone());
    assert_eq!(ok.verify_signatures(&[pin(&v.good.0)]), Ok(()));
    // PRESERVE: the high-S twin is accepted, as Python accepts it (SEAM-15 0.8 §3.18: a signature is never an
    // identity, so malleability gives nothing).
    assert_eq!(v.accepted.len(), 1);
    for (label, key, sig) in &v.accepted {
        let twin = with_signature(m.clone(), signer, sig.clone());
        assert_eq!(twin.verify_signatures(&[pin(key)]), Ok(()), "{label}");
    }
    // DENY: wrong key, flipped byte, truncated DER, a signature over another message, empty, and the strict-DER set
    // (non-minimal INTEGER, long-form length, trailing byte, r = 0, s = 0), each refused by Python's verifier too.
    assert_eq!(v.refused.len(), 10);
    assert_eq!(
        v.refused
            .iter()
            .filter(|(l, _, _)| l.starts_with("der-"))
            .count(),
        5
    );
    for (label, key, sig) in &v.refused {
        let mut bad = with_signature(m.clone(), signer, sig.clone());
        if sig.is_empty() {
            // An empty signature cannot even be a manifest; the verifier still refuses it.
            bad.signatures[0].signature.clear();
        }
        assert!(
            bad.verify_signatures(&[pin(key)]).is_err(),
            "{label} verified"
        );
    }
}

#[test]
fn ausk_sign_then_verify_round_trips_and_binds_every_field() {
    let rng = SystemRandom::new();
    let key = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let other = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let signer = Id16([0x5A; 16]);
    let mut m = prod();
    m.sign_ecdsa_p384(&key, signer, &rng).unwrap();
    assert_eq!(
        m.signatures.len(),
        1,
        "the earlier ecdsa entry is replaced, not duplicated"
    );
    let pub_key = key.public_key().as_ref().to_vec();
    assert_eq!(pub_key.len(), 97);
    let pinned = [PinnedKey {
        sig_alg: SigAlg::EcdsaP384Sha384,
        signer_key_id: signer,
        public_key: &pub_key,
    }];
    // PRESERVE: the signed manifest verifies, and still does after an encode/decode round trip.
    assert_eq!(m.verify_signatures(&pinned), Ok(()));
    let back = UnsealManifest::from_cbe_bytes(&m.to_cbe_bytes().unwrap()).unwrap();
    assert_eq!(back.verify_signatures(&pinned), Ok(()));
    // DENY: any body change breaks it.
    for change in [
        |x: &mut UnsealManifest| x.epoch += 1,
        |x: &mut UnsealManifest| x.threshold = 3,
        |x: &mut UnsealManifest| x.arr_commitment[5] ^= 1,
        |x: &mut UnsealManifest| x.min_software.security_version += 1,
        |x: &mut UnsealManifest| x.canary_escrow.commitment[0] ^= 1,
    ] {
        let mut c = m.clone();
        change(&mut c);
        assert_eq!(
            c.verify_signatures(&pinned),
            Err(ManifestSigError::BadSignature)
        );
    }
    // DENY: another key pinned under the same ID; an unknown signer ID; a malformed pinned key; ML-DSA.
    let other_pub = other.public_key().as_ref().to_vec();
    let wrong = [PinnedKey {
        public_key: &other_pub,
        ..pinned[0]
    }];
    assert_eq!(
        m.verify_signatures(&wrong),
        Err(ManifestSigError::BadSignature)
    );
    let unknown = [PinnedKey {
        signer_key_id: Id16([0x11; 16]),
        ..pinned[0]
    }];
    assert_eq!(
        m.verify_signatures(&unknown),
        Err(ManifestSigError::NoPinnedKey)
    );
    let short = [PinnedKey {
        public_key: &pub_key[..96],
        ..pinned[0]
    }];
    assert_eq!(
        m.verify_signatures(&short),
        Err(ManifestSigError::BadPublicKey)
    );
    let mut mldsa = m.clone();
    mldsa.signatures.push(RecordSignature {
        sig_alg: SigAlg::MlDsa65,
        signer_key_id: signer,
        signature: vec![1; 64],
    });
    let both = [
        pinned[0],
        PinnedKey {
            sig_alg: SigAlg::MlDsa65,
            ..pinned[0]
        },
    ];
    assert_eq!(
        mldsa.verify_signatures(&both),
        Err(ManifestSigError::Unsupported)
    );
    // An entry with no pinned key of its algorithm is refused, never skipped.
    assert_eq!(
        mldsa.verify_signatures(&pinned),
        Err(ManifestSigError::NoPinnedKey)
    );
}
