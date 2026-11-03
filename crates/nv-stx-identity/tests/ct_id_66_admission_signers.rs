//! SEAM-13 CT-ID-66 (0.22): the bed admission-signers file (§3.15a; INV-ID-56), both halves.
//!
//! Oracle: `tests/vectors/admission-signers-v1.txt`, written by the independent reference
//! `tools/fixture-ref/id_admission_signers_ref.py` (its own deterministic-CBOR encoder; P-256 points computed in pure
//! Python). Every PRESERVE case decodes and re-encodes to the reference bytes; every DENY case is refused with the
//! named reason. The end-to-end PRESERVE half feeds the decoded `member_keys()` to `verify_decision`.
#![cfg(feature = "bed-files")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::decision::codec::decode_payload;
use nv_stx_identity::decision::signers::{
    AdmissionSigners, SIGNERS_FILE_CAP, SignersError, decode_admission_signers,
    encode_admission_signers,
};
use nv_stx_identity::decision::{
    DecisionKind, DecisionMode, VerifyContext, sign_decision, verify_decision,
};
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore};
use nv_stx_identity::peer_binding::{
    Endpoint, SignerSide, TranscriptFields, Transport, sign_proof, verify_proof,
};
use zeroize::Zeroizing;

const VECTORS: &str = include_str!("vectors/admission-signers-v1.txt");
const DECISIONS: &str = include_str!("vectors/admission-decision-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Vec<(String, Vec<u8>, String)> {
    let mut out: Vec<(String, Vec<u8>, String)> = Vec::new();
    for line in VECTORS.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(n) = line
            .strip_prefix("[case ")
            .and_then(|l| l.strip_suffix(']'))
        {
            out.push((n.to_owned(), Vec::new(), String::new()));
        } else if let Some(h) = line.strip_prefix("bytes=") {
            out.last_mut().unwrap().1 = unhex(h);
        } else if let Some(e) = line.strip_prefix("expect=") {
            out.last_mut().unwrap().2 = e.to_owned();
        } else {
            panic!("unexpected vectors line: {line}");
        }
    }
    out
}

fn reason(e: SignersError) -> &'static str {
    match e {
        SignersError::TooLarge => "TooLarge",
        SignersError::Malformed => "Malformed",
        SignersError::UnsupportedVersion => "UnsupportedVersion",
        SignersError::ProductionTrustDomain => "ProductionTrustDomain",
        SignersError::SignerCount => "SignerCount",
        SignersError::ZeroId => "ZeroId",
        SignersError::Duplicate => "Duplicate",
        SignersError::InvalidKey => "InvalidKey",
    }
}

/// Both halves against the reference: every `ok` case decodes and re-encodes to the same bytes; every other case is
/// refused with its named reason. The file has at least two of each.
#[test]
fn ct_id_66_reference_cases() {
    let all = cases();
    assert!(all.iter().filter(|c| c.2 == "ok").count() >= 2);
    assert!(all.iter().filter(|c| c.2 != "ok").count() >= 10);
    for (name, bytes, expect) in &all {
        let r = decode_admission_signers(bytes);
        if expect == "ok" {
            let s = r.unwrap_or_else(|e| panic!("[{name}] refused: {e:?}"));
            assert!(s.trust_domain().starts_with("dev-"), "[{name}]");
            assert_eq!(
                &encode_admission_signers(&s).unwrap(),
                bytes,
                "[{name}] re-encode"
            );
        } else {
            let e = r.expect_err(name);
            assert_eq!(reason(e), expect, "[{name}]");
        }
    }
}

/// DENY by construction: a production or empty trust domain, 17 signers, an over-cap input.
#[test]
fn ct_id_66_construction_rules() {
    let pt = |t: u8| {
        let mut p = [0u8; 65];
        p.copy_from_slice(
            EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING)
                .unwrap()
                .public_key()
                .as_ref(),
        );
        ([t; 16], p)
    };
    for td in [
        "prod",
        "",
        "dev-",
        "Dev-x",
        "dev-A",
        "development",
        "dev-a b",
        "dev",
        "dev-a-b",
        "dev-abcdefghijklmnopq",
    ] {
        assert!(
            AdmissionSigners::new(td, [1; 16], vec![pt(1)]).is_err(),
            "trust domain {td:?}"
        );
    }
    // PRESERVE: the §3.12 ABNF's development domains, 1 and 16 characters
    for td in ["dev-a", "dev-t1", "dev-abcdefghijklmnop"] {
        assert!(
            AdmissionSigners::new(td, [1; 16], vec![pt(1)]).is_ok(),
            "trust domain {td:?}"
        );
    }
    assert_eq!(
        AdmissionSigners::new("prod", [1; 16], vec![pt(1)]),
        Err(SignersError::ProductionTrustDomain)
    );
    assert_eq!(
        AdmissionSigners::new("dev-a", [1; 16], vec![pt(0)]),
        Err(SignersError::ZeroId),
        "all-zero member_id"
    );
    let seventeen: Vec<_> = (1..=17).map(pt).collect();
    assert_eq!(
        AdmissionSigners::new("dev-a", [1; 16], seventeen.clone()),
        Err(SignersError::SignerCount)
    );
    // PRESERVE: sixteen distinct signers fit, and the file stays under the cap
    let sixteen = AdmissionSigners::new("dev-a", [1; 16], seventeen[..16].to_vec()).unwrap();
    assert!(encode_admission_signers(&sixteen).unwrap().len() <= SIGNERS_FILE_CAP);
    assert_eq!(
        decode_admission_signers(&vec![0xA0; SIGNERS_FILE_CAP + 1]),
        Err(SignersError::TooLarge)
    );
}

/// PRESERVE end to end: a decision signed by a member listed in the file verifies through `verify_decision` with the
/// file's `member_keys()`, trust domain and cluster. DENY: the same decision against a file without that member.
#[test]
fn ct_id_66_member_keys_verify_a_decision() {
    let member = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let mid = [0x5A; 16];
    let cluster = [0xC7; 16];
    let mut point = [0u8; 65];
    point.copy_from_slice(member.public_key().as_ref());
    let file = encode_admission_signers(
        &AdmissionSigners::new("dev-fsp01", cluster, vec![(mid, point)]).unwrap(),
    )
    .unwrap();
    let signers = decode_admission_signers(&file).unwrap();

    // the reference service decision, moved into the bed's trust domain and cluster and re-signed by this member
    let payload = DECISIONS
        .lines()
        .skip_while(|l| *l != "[case v-service-generic-tpm]")
        .find_map(|l| l.strip_prefix("payload="))
        .unwrap();
    let mut d = decode_payload(&nv_stx_dcbor::decode(&unhex(payload), 4096).unwrap()).unwrap();
    d.common.trust_domain = "dev-fsp01".to_owned();
    d.common.cluster_id = cluster;
    d.common.mode = DecisionMode::Development;
    d.common.verifier.0 = mid;
    let now = d.common.issued_at_ms + 1;
    let audience = d.common.audience[0].clone();
    let spki_hash = d.service.as_ref().unwrap().service_key_spki_sha256;
    let cose = sign_decision(&d, |tbs| {
        member
            .sign(&SystemRandom::new(), tbs)
            .ok()
            .map(|s| s.as_ref().to_vec())
    })
    .unwrap();
    let never = |_: &[u8; 16], _: u64| false;
    let keys = signers.member_keys();
    let ctx = VerifyContext {
        trust_domain: signers.trust_domain(),
        cluster_id: *signers.cluster_id(),
        audience: &audience,
        expected_kind: DecisionKind::Service,
        now_ms: now,
        member_keys: &keys,
        require_production: false,
        is_revoked: &never,
        presented_spki_sha256: Some(spki_hash),
    };
    verify_decision(&cose, &ctx).unwrap();

    // DENY: a file listing another member only
    let other = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let mut op = [0u8; 65];
    op.copy_from_slice(other.public_key().as_ref());
    let wrong = AdmissionSigners::new("dev-fsp01", cluster, vec![([0x6B; 16], op)]).unwrap();
    let wrong_keys = wrong.member_keys();
    let ctx_wrong = VerifyContext {
        member_keys: &wrong_keys,
        ..ctx
    };
    assert!(verify_decision(&cose, &ctx_wrong).is_err());
}

/// The bed's one-key store signs a proof that verifies under its SPKI, answers only for its own name, and refuses a
/// document that is not a P-256 PKCS#8 key.
#[test]
fn ct_id_66_pkcs8_store_signs_proofs() {
    let doc = EcdsaKeyPair::generate_pkcs8(
        &aws_lc_rs::signature::ECDSA_P256_SHA256_ASN1_SIGNING,
        &SystemRandom::new(),
    )
    .unwrap();
    let store = Pkcs8KeyStore::new("svc", Zeroizing::new(doc.as_ref().to_vec())).unwrap();
    let f = TranscriptFields {
        transport: Transport::UnixSeqpacket,
        initiator: Endpoint {
            node_id: [1; 16],
            role: 5,
            instance_generation: 1,
        },
        acceptor: Endpoint {
            node_id: [2; 16],
            role: 6,
            instance_generation: 1,
        },
        initiator_nonce: [3; 32],
        acceptor_nonce: [4; 32],
        transport_binding: [5; 32],
        cap_key_shares_digest: [6; 32],
    };
    let proof = sign_proof(&store, "svc", &f, SignerSide::Initiator, 2).unwrap();
    let spki = store.public_key_spki("svc").unwrap();
    verify_proof(&spki, &f, SignerSide::Initiator, 2, &proof).unwrap();
    assert!(store.public_key_spki("other").is_err());
    assert!(sign_proof(&store, "other", &f, SignerSide::Initiator, 2).is_err());
    assert!(store.generate("svc").is_err());
    assert!(Pkcs8KeyStore::new("svc", Zeroizing::new(b"not a key".to_vec())).is_err());
}
