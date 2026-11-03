//! SEAM-13 CT-ID-65 (0.22): the HELLO channel-binding transcript and proofs (§3.14; INV-ID-55), both halves.
//!
//! Oracle: `tests/vectors/peer-binding-v1.txt`, written by the independent reference
//! `tools/fixture-ref/id_peer_binding_ref.py` from the §3.14 text (`--check` reproduces it). Our `transcript_v1`,
//! `cap_key_shares_digest` and `unix_transport_binding` must equal its bytes for both sides on both transports.
//! The proofs are made through the `ServiceKeyStore` surface by a test store over a generated P-256 key, so the
//! tests do not depend on the host's uid mapping.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_identity::keystore::{KeyStoreError, ServiceKeyStore};
use nv_stx_identity::peer_binding::{
    Endpoint, MAX_PROOF_LEN, MTLS_CAP_KEY_SHARES_DIGEST, ProofError, SignerSide, TranscriptFields,
    Transport, cap_key_shares_digest, leaf_spki, leaf_spki_sha256, sign_proof, transcript_v1,
    unix_transport_binding, verify_proof,
};
use zeroize::Zeroizing;

const VECTORS: &str = include_str!("vectors/peer-binding-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2));
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn value(key: &str) -> Vec<u8> {
    let line = VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
        .unwrap_or_else(|| panic!("no {key} in the vectors"));
    unhex(line)
}

fn case(name: &str) -> Vec<u8> {
    let mut lines = VECTORS.lines();
    let header = format!("[case {name}]");
    lines.find(|l| *l == header).unwrap();
    unhex(lines.next().unwrap().strip_prefix("bytes=").unwrap())
}

fn arr32(v: &[u8]) -> [u8; 32] {
    v.try_into().unwrap()
}

fn seq(from: u8, n: usize) -> Vec<u8> {
    (0..n).map(|i| from.wrapping_add(i as u8)).collect()
}

/// The reference's inputs (the same constants as `id_peer_binding_ref.py`).
fn fields(transport: Transport, binding: [u8; 32], shares: [u8; 32]) -> TranscriptFields {
    TranscriptFields {
        transport,
        initiator: Endpoint {
            node_id: seq(0x10, 16).try_into().unwrap(),
            role: 5,
            instance_generation: 7,
        },
        acceptor: Endpoint {
            node_id: seq(0x20, 16).try_into().unwrap(),
            role: 6,
            instance_generation: 0x0102_0304_0506_0708,
        },
        initiator_nonce: arr32(&seq(0x40, 32)),
        acceptor_nonce: arr32(&seq(0x60, 32)),
        transport_binding: binding,
        cap_key_shares_digest: shares,
    }
}

/// A one-key test store over a generated P-256 key (the trait surface the product signs through).
struct TestStore {
    pair: EcdsaKeyPair,
    pkcs8: Zeroizing<Vec<u8>>,
}

impl TestStore {
    fn new() -> Self {
        let doc =
            EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &SystemRandom::new())
                .unwrap();
        let pkcs8 = Zeroizing::new(doc.as_ref().to_vec());
        let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &pkcs8).unwrap();
        Self { pair, pkcs8 }
    }
    fn spki(&self) -> Vec<u8> {
        self.pair.public_key().as_der().unwrap().as_ref().to_vec()
    }
}

impl ServiceKeyStore for TestStore {
    fn generate(&self, _: &str) -> Result<Vec<u8>, KeyStoreError> {
        Err(KeyStoreError::Exists)
    }
    fn public_key_spki(&self, _: &str) -> Result<Vec<u8>, KeyStoreError> {
        Ok(self.spki())
    }
    fn sign(&self, _: &str, msg: &[u8]) -> Result<Vec<u8>, KeyStoreError> {
        Ok(self
            .pair
            .sign(&SystemRandom::new(), msg)
            .unwrap()
            .as_ref()
            .to_vec())
    }
    fn derive_secret(&self, _: &str, _: &[u8]) -> Result<Zeroizing<[u8; 32]>, KeyStoreError> {
        let _ = &self.pkcs8;
        Err(KeyStoreError::Crypto)
    }
}

/// The transcript bytes equal the independent reference for both sides on both transports, and the two helpers
/// equal its digests.
#[test]
fn ct_id_65_transcript_matches_the_reference() {
    let shares =
        cap_key_shares_digest(&value("initiator_share"), &value("acceptor_share")).unwrap();
    assert_eq!(shares.to_vec(), value("cap_key_shares_digest"));
    let path = value("socket_path");
    let i_bind = unix_transport_binding(&path, 1001, 1002, 4242);
    let a_bind = unix_transport_binding(&path, 2001, 2002, 4343);
    assert_eq!(i_bind.to_vec(), value("unix_binding_initiator"));
    assert_eq!(a_bind.to_vec(), value("unix_binding_acceptor"));
    let exporter = arr32(&seq(0x80, 32));
    let mtls = fields(Transport::Mtls, exporter, MTLS_CAP_KEY_SHARES_DIGEST);
    assert_eq!(
        transcript_v1(&mtls, SignerSide::Initiator, 41).to_vec(),
        case("mtls-initiator")
    );
    assert_eq!(
        transcript_v1(&mtls, SignerSide::Acceptor, 42).to_vec(),
        case("mtls-acceptor")
    );
    assert_eq!(
        transcript_v1(
            &fields(Transport::UnixSeqpacket, i_bind, shares),
            SignerSide::Initiator,
            41
        )
        .to_vec(),
        case("unix-initiator")
    );
    assert_eq!(
        transcript_v1(
            &fields(Transport::UnixSeqpacket, a_bind, shares),
            SignerSide::Acceptor,
            42
        )
        .to_vec(),
        case("unix-acceptor")
    );
}

/// PRESERVE: each side's proof verifies for that side, on both transports, at the signer's bundle generation.
#[test]
fn ct_id_65_each_sides_proof_verifies() {
    let store = TestStore::new();
    let spki = store.spki();
    for f in [
        fields(Transport::Mtls, [3; 32], MTLS_CAP_KEY_SHARES_DIGEST),
        fields(Transport::UnixSeqpacket, [4; 32], [5; 32]),
    ] {
        for (side, generation) in [(SignerSide::Initiator, 41), (SignerSide::Acceptor, 42)] {
            let proof = sign_proof(&store, "svc", &f, side, generation).unwrap();
            assert!((1..=MAX_PROOF_LEN).contains(&proof.len()));
            verify_proof(&spki, &f, side, generation, &proof).unwrap();
        }
    }
}

/// DENY, the `signer_side` domain separator (SEAM-08 0.9 rule 15, INV-ID-55): the acceptor's proof (HELLO_ACK) is
/// never accepted as the initiator's (HELLO_FINISH), nor the reverse, even with the same key and fields.
#[test]
fn ct_id_65_a_proof_for_one_side_is_refused_for_the_other() {
    let store = TestStore::new();
    let spki = store.spki();
    let f = fields(Transport::UnixSeqpacket, [4; 32], [5; 32]);
    let acceptor = sign_proof(&store, "svc", &f, SignerSide::Acceptor, 7).unwrap();
    let initiator = sign_proof(&store, "svc", &f, SignerSide::Initiator, 7).unwrap();
    assert_eq!(
        verify_proof(&spki, &f, SignerSide::Initiator, 7, &acceptor),
        Err(ProofError::KeyPossessionFailed)
    );
    assert_eq!(
        verify_proof(&spki, &f, SignerSide::Acceptor, 7, &initiator),
        Err(ProofError::KeyPossessionFailed)
    );
    // PRESERVE on the same fixtures
    verify_proof(&spki, &f, SignerSide::Acceptor, 7, &acceptor).unwrap();
    verify_proof(&spki, &f, SignerSide::Initiator, 7, &initiator).unwrap();
}

/// DENY: any one field changed (each field of the transcript), the signer's bundle generation changed, another key,
/// and malformed proofs or keys are all the one opaque refusal.
#[test]
fn ct_id_65_any_change_is_refused() {
    let store = TestStore::new();
    let spki = store.spki();
    let f = fields(Transport::UnixSeqpacket, [4; 32], [5; 32]);
    let side = SignerSide::Initiator;
    let proof = sign_proof(&store, "svc", &f, side, 9).unwrap();
    let mutants: Vec<(&str, TranscriptFields)> = vec![
        (
            "transport",
            TranscriptFields {
                transport: Transport::Mtls,
                ..f
            },
        ),
        ("initiator node", {
            let mut m = f;
            m.initiator.node_id[0] ^= 1;
            m
        }),
        ("initiator role", {
            let mut m = f;
            m.initiator.role ^= 1;
            m
        }),
        ("acceptor node", {
            let mut m = f;
            m.acceptor.node_id[15] ^= 1;
            m
        }),
        ("acceptor role", {
            let mut m = f;
            m.acceptor.role ^= 1;
            m
        }),
        ("initiator generation", {
            let mut m = f;
            m.initiator.instance_generation += 1;
            m
        }),
        ("acceptor generation", {
            let mut m = f;
            m.acceptor.instance_generation += 1;
            m
        }),
        ("initiator nonce", {
            let mut m = f;
            m.initiator_nonce[31] ^= 1;
            m
        }),
        ("acceptor nonce", {
            let mut m = f;
            m.acceptor_nonce[0] ^= 1;
            m
        }),
        ("transport binding", {
            let mut m = f;
            m.transport_binding[5] ^= 1;
            m
        }),
        ("cap key shares", {
            let mut m = f;
            m.cap_key_shares_digest[9] ^= 1;
            m
        }),
    ];
    for (what, m) in &mutants {
        assert_eq!(
            verify_proof(&spki, m, side, 9, &proof),
            Err(ProofError::KeyPossessionFailed),
            "{what}"
        );
    }
    assert_eq!(
        verify_proof(&spki, &f, side, 10, &proof),
        Err(ProofError::KeyPossessionFailed),
        "signer bundle generation"
    );
    let other = TestStore::new();
    assert_eq!(
        verify_proof(&other.spki(), &f, side, 9, &proof),
        Err(ProofError::KeyPossessionFailed),
        "another key"
    );
    for bad in [Vec::new(), vec![0x30; MAX_PROOF_LEN + 1]] {
        assert_eq!(
            verify_proof(&spki, &f, side, 9, &bad),
            Err(ProofError::KeyPossessionFailed)
        );
    }
    let mut truncated = spki.clone();
    truncated.pop();
    let p384 = EcdsaKeyPair::generate(&aws_lc_rs::signature::ECDSA_P384_SHA384_ASN1_SIGNING)
        .unwrap()
        .public_key()
        .as_der()
        .unwrap()
        .as_ref()
        .to_vec();
    for key in [truncated, p384, Vec::new()] {
        assert_eq!(
            verify_proof(&key, &f, side, 9, &proof),
            Err(ProofError::KeyPossessionFailed)
        );
    }
    // PRESERVE on the same fixtures
    verify_proof(&spki, &f, side, 9, &proof).unwrap();
}

/// `leaf_spki` / `leaf_spki_sha256` read the certificate's own SPKI: equal to the key's SPKI and its SHA-256, and
/// `None` for bytes that are not a certificate.
#[test]
fn ct_id_65_leaf_spki_is_the_certificates_key() {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
    let cert = rcgen::CertificateParams::new(vec!["peer.invalid".to_owned()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().to_vec();
    let spki = rcgen::PublicKeyData::subject_public_key_info(&key);
    assert_eq!(leaf_spki(&der).unwrap(), spki);
    assert_eq!(
        leaf_spki_sha256(&der).unwrap().to_vec(),
        digest(&SHA256, &spki).as_ref().to_vec()
    );
    assert_eq!(leaf_spki(b"not a certificate"), None);
    assert_eq!(leaf_spki_sha256(&der[..der.len() - 1]), None);
}
