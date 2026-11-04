//! SEAM-13 CT-ID-64 (0.20): the evidence-bundle wire form (§3.8), both halves.
//!
//! Oracle: `tests/vectors/evidence-bundle-v1.txt`, written by the independent reference
//! `tools/fixture-ref/evidence_bundle_ref.py` (its own deterministic-CBOR encoder, `hashlib` SHA-256, the forwarder
//! message from the seam text; `--check` reproduces it byte for byte). Each valid case opens with the reference digest
//! and forwarder message, and our encoder reproduces its manifest exactly; each invalid case is refused with its own
//! error. A bundle sealed with a real `MK` opens and its forwarder signature verifies; another key's does not.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use nv_stx_dcbor::DValue;
use nv_stx_identity::claims::{ClaimKey, ClaimValue, Coverage};
use nv_stx_identity::decision::codec::DecisionClaim;
use nv_stx_identity::evidence::bundle::{
    BundleError, BundleManifest, BundleWire, Collection, FORWARDER_SIG_LEN, MAX_MANIFEST_LEN,
    MAX_OBSERVATIONS, forwarder_message, open_bundle, seal_bundle,
};
use nv_stx_identity::evidence::{EvidenceFormat, IdCode, limits};

const VECTORS: &str = include_str!("vectors/evidence-bundle-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

struct Case {
    name: String,
    wire: BundleWire,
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
                wire: BundleWire {
                    manifest: Vec::new(),
                    // open_bundle never checks the signature (row 9 does); any 64 bytes have the right shape
                    forwarder_sig: vec![0; FORWARDER_SIG_LEN],
                    vendor_evidence: Vec::new(),
                    vendor_cert_chain: Vec::new(),
                },
                expect: String::new(),
            });
        } else if let Some(h) = line.strip_prefix("manifest=") {
            out.last_mut().unwrap().wire.manifest = unhex(h);
        } else if let Some(h) = line.strip_prefix("evidence=") {
            out.last_mut().unwrap().wire.vendor_evidence = unhex(h);
        } else if let Some(h) = line.strip_prefix("cert=") {
            out.last_mut()
                .unwrap()
                .wire
                .vendor_cert_chain
                .push(unhex(h));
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

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ok_bf3() -> BundleWire {
    cases()
        .into_iter()
        .find(|c| c.name == "ok-bf3")
        .unwrap()
        .wire
}

#[test]
fn ct_id_64_vectors_cover_both_halves() {
    let c = cases();
    assert_eq!(c.len(), 33);
    assert_eq!(c.iter().filter(|c| c.expect.starts_with("ok")).count(), 4);
    assert_eq!(
        c.iter().filter(|c| c.expect.starts_with("err=")).count(),
        29
    );
}

/// PRESERVE: each reference bundle opens with the reference digest and forwarder message, and our encoder reproduces
/// its manifest byte for byte from the opened fields and the same blobs.
#[test]
fn ct_id_64_reference_bundles_open_with_the_reference_digest_and_message() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("ok")) {
        let o = open_bundle(&c.wire).unwrap_or_else(|e| panic!("[{}] refused: {e:?}", c.name));
        assert_eq!(hex(&o.digest), field(&c.expect, "digest"), "[{}]", c.name);
        assert_eq!(
            hex(&forwarder_message(&o.digest)),
            field(&c.expect, "message"),
            "[{}]",
            c.name
        );
        let again = seal_bundle(
            &o.manifest,
            c.wire.vendor_evidence.clone(),
            c.wire.vendor_cert_chain.clone(),
            |_| Some([0; FORWARDER_SIG_LEN]),
        )
        .unwrap();
        assert_eq!(
            again.manifest, c.wire.manifest,
            "[{}] manifest bytes",
            c.name
        );
        checked += 1;
    }
    assert_eq!(checked, 4);
}

/// DENY: each reference negative is refused with its own error, and every refusal is `ID_EVIDENCE_MALFORMED`.
#[test]
fn ct_id_64_reference_negatives_are_refused() {
    let mut checked = 0;
    for c in cases().iter().filter(|c| c.expect.starts_with("err=")) {
        let want = c.expect.strip_prefix("err=").unwrap();
        let e = open_bundle(&c.wire)
            .err()
            .unwrap_or_else(|| panic!("[{}] accepted", c.name));
        let got = format!("{e:?}");
        assert!(
            got == want || got.starts_with(&format!("{want}(")),
            "[{}] want {want}, got {got}",
            c.name
        );
        assert_eq!(e.code(), IdCode::EvidenceMalformed, "[{}]", c.name);
        checked += 1;
    }
    assert_eq!(checked, 29);
}

/// DENY: every part over its limit, a signature of the wrong length and every manifest truncation are refused before
/// the blobs are bound. PRESERVE: the untouched bundle opens.
#[test]
fn ct_id_64_oversize_parts_and_truncations_are_refused() {
    let good = ok_bf3();
    assert!(open_bundle(&good).is_ok());
    let tweak = |f: &dyn Fn(&mut BundleWire)| {
        let mut w = good.clone();
        f(&mut w);
        open_bundle(&w)
    };
    assert_eq!(
        tweak(&|w| w.manifest = vec![0; MAX_MANIFEST_LEN + 1]),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        tweak(&|w| w.forwarder_sig = vec![0; FORWARDER_SIG_LEN - 1]),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        tweak(&|w| w.forwarder_sig = vec![0; FORWARDER_SIG_LEN + 1]),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        tweak(&|w| w.vendor_evidence = vec![0; limits::MAX_VENDOR_EVIDENCE + 1]),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        tweak(&|w| w.vendor_cert_chain[0] = vec![0; limits::MAX_CERT_LEN + 1]),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        tweak(&|w| w.vendor_cert_chain = vec![vec![1]; limits::MAX_CHAIN_CERTS + 1]),
        Err(BundleError::TooLarge)
    );
    // a blob changed after sealing no longer matches the descriptor the forwarder signed
    assert_eq!(
        tweak(&|w| w.vendor_evidence[0] ^= 1),
        Err(BundleError::BlobMismatch)
    );
    for n in 0..good.manifest.len() {
        let mut w = good.clone();
        w.manifest.truncate(n);
        assert!(
            open_bundle(&w).is_err(),
            "manifest prefix of {n} bytes opened"
        );
    }
}

fn observed(key: &str, value: ClaimValue) -> DecisionClaim {
    DecisionClaim::new(ClaimKey::parse(key).unwrap(), Coverage::Covered, value)
}

fn manifest() -> BundleManifest {
    BundleManifest {
        evidence_id: [0xE1; 16],
        challenge_id: [0xC3; 16],
        node_id: [0x4E; 16],
        format: EvidenceFormat::from_code(4).unwrap(),
        format_version: 1,
        key_epoch: 3,
        collection: Collection {
            elapsed_ms: 12,
            task_id: None,
            source: Some("/dev/tpmrm0".into()),
        },
        observations: vec![observed("node.mode", ClaimValue::Text("production".into()))],
        extensions: Vec::new(),
    }
}

/// PRESERVE: a bundle the agent seals with its MK opens unchanged, and its forwarder signature verifies with that MK
/// over the forwarder message of the opened digest. DENY: another key's signature does not verify, and neither does
/// the right signature over the bare digest.
#[test]
fn ct_id_64_sealed_bundle_opens_and_the_forwarder_signature_verifies() {
    let rng = SystemRandom::new();
    let mk = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    fn sign_with<'a>(
        k: &'a EcdsaKeyPair,
        rng: &'a SystemRandom,
    ) -> impl FnOnce(&[u8]) -> Option<[u8; FORWARDER_SIG_LEN]> + 'a {
        move |msg| k.sign(rng, msg).ok()?.as_ref().try_into().ok()
    }
    let m = manifest();
    let evidence = vec![0x42; 300];
    let chain = vec![b"ak-cert".to_vec(), b"root".to_vec()];
    let w = seal_bundle(&m, evidence.clone(), chain.clone(), sign_with(&mk, &rng)).unwrap();
    let o = open_bundle(&w).unwrap();
    assert_eq!(o.manifest, m);
    assert_eq!(w.vendor_evidence, evidence);
    let mk_pub = UnparsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, mk.public_key().as_ref());
    assert!(
        mk_pub
            .verify(&forwarder_message(&o.digest), &w.forwarder_sig)
            .is_ok()
    );
    assert!(mk_pub.verify(&o.digest, &w.forwarder_sig).is_err());
    let forged = seal_bundle(&m, evidence, chain, sign_with(&other, &rng)).unwrap();
    assert!(
        mk_pub
            .verify(&forwarder_message(&o.digest), &forged.forwarder_sig)
            .is_err()
    );
    // a signer that refuses is a refusal, never an unsigned bundle
    assert_eq!(
        seal_bundle(&m, vec![], vec![], |_| None),
        Err(BundleError::Malformed("forwarder signature"))
    );
}

/// DENY at the encoder: the agent can never forward a bundle the verifier refuses.
#[test]
fn ct_id_64_the_encoder_refuses_what_the_decoder_refuses() {
    let seal = |m: &BundleManifest, ev: Vec<u8>, chain: Vec<Vec<u8>>| {
        seal_bundle(m, ev, chain, |_| Some([0; FORWARDER_SIG_LEN]))
    };
    // PRESERVE: the base manifest seals
    assert!(seal(&manifest(), vec![1], vec![]).is_ok());
    let mut m = manifest();
    m.observations = vec![observed(
        "device.identity",
        ClaimValue::Bytes(b"device-7".to_vec()),
    )];
    assert_eq!(seal(&m, vec![1], vec![]), Err(BundleError::NotObserved));
    let mut m = manifest();
    m.observations =
        vec![observed("node.mode", ClaimValue::Text("p".into())); MAX_OBSERVATIONS + 1];
    assert_eq!(
        seal(&m, vec![1], vec![]),
        Err(BundleError::TooManyObservations)
    );
    let mut m = manifest();
    m.collection.task_id = Some("task\n7".into());
    assert_eq!(seal(&m, vec![1], vec![]), Err(BundleError::BadText));
    let mut m = manifest();
    m.format_version = 0;
    assert_eq!(
        seal(&m, vec![1], vec![]),
        Err(BundleError::Malformed("format_version"))
    );
    let mut m = manifest();
    m.extensions = vec![(DValue::Nint(0), DValue::Uint(1))];
    assert_eq!(
        seal(&m, vec![1], vec![]),
        Err(BundleError::CriticalExtension)
    );
    // no all-zero identifier is ever forwarded (INV-DM-24, SEAM-02); one non-zero byte is a valid identifier
    let mut one = [0u8; 16];
    one[15] = 1;
    for which in 0..3 {
        for (value, refused) in [([0u8; 16], true), (one, false)] {
            let mut m = manifest();
            match which {
                0 => m.evidence_id = value,
                1 => m.challenge_id = value,
                _ => m.node_id = value,
            }
            let got = seal(&m, vec![1], vec![]);
            if refused {
                assert_eq!(got, Err(BundleError::ZeroId), "identifier {which}");
            } else {
                assert!(got.is_ok(), "identifier {which}");
            }
        }
    }
    assert_eq!(
        seal(
            &manifest(),
            vec![0; limits::MAX_VENDOR_EVIDENCE + 1],
            vec![]
        ),
        Err(BundleError::TooLarge)
    );
    assert_eq!(
        seal(
            &manifest(),
            vec![1],
            vec![vec![1]; limits::MAX_CHAIN_CERTS + 1]
        ),
        Err(BundleError::TooLarge)
    );
}

/// Raw evidence needs its own grant (INV-ID-35): `Debug` shows lengths only.
#[test]
fn ct_id_64_debug_shows_lengths_only() {
    let w = ok_bf3();
    let shown = format!("{w:?}");
    assert!(shown.contains("vendor_evidence_len: 16"), "{shown}");
    assert!(!shown.contains("[0, 1, 2"), "{shown}");
}
