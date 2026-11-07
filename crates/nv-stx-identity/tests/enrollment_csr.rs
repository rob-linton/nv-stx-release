//! The enrollment CSR against the independent oracle `tools/fixture-ref/id_enroll_csr_ref.py` (Python `cryptography`;
//! G1 ruling item 4): the builder's CertificationRequestInfo equals the oracle's byte for byte for the same key, node,
//! nonce and floor (ECDSA signatures are randomized, so whole requests are never compared), the builder's signature
//! verifies under `MK`'s SPKI, the oracle's signed request verifies (ALLOW), and every oracle-built breach is refused
//! (DENY).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::cert::enroll::{ENROLL_REQUEST_DIGEST_DER, NVSTX_OID_ROOT_DER};
use nv_stx_identity::cert::{enroll_request_digest, enrollment_csr, verify_enrollment_csr};
use nv_stx_identity::evidence::IdCode;
use nv_stx_identity::keystore::{Pkcs8KeyStore, ServiceKeyStore, Zeroizing};
use nv_stx_identity::node::MK_KEY_NAME;
use nv_stx_types::id::NodeId;

const VECTORS: &str = include_str!("vectors/enroll-csr-v1.txt");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn field(name: &str) -> &'static str {
    VECTORS
        .lines()
        .find_map(|l| l.strip_prefix(name).and_then(|r| r.strip_prefix(' ')))
        .unwrap_or_else(|| panic!("no {name} line"))
}

/// One DER TLV header: (header length, content length). Written here, independent of the crate's reader.
fn header(b: &[u8]) -> (usize, usize) {
    match b[1] {
        n @ 0..=0x7f => (2, usize::from(n)),
        0x81 => (3, usize::from(b[2])),
        0x82 => (4, usize::from(u16::from_be_bytes([b[2], b[3]]))),
        _ => panic!("length form"),
    }
}

/// (CertificationRequestInfo TLV, signature) of a DER CSR.
fn split(csr: &[u8]) -> (Vec<u8>, Vec<u8>) {
    let (h, _) = header(csr);
    let body = &csr[h..];
    let (ih, il) = header(body);
    let info = body[..ih + il].to_vec();
    let rest = &body[ih + il..];
    let (ah, al) = header(rest);
    let bits = &rest[ah + al..];
    let (bh, bl) = header(bits);
    assert_eq!(bits[bh], 0, "unused bits");
    (info, bits[bh + 1..bh + bl].to_vec())
}

struct Fixture {
    store: Pkcs8KeyStore,
    spki: Vec<u8>,
    node: NodeId,
    nonce: [u8; 32],
    floor: u64,
}

fn fixture() -> Fixture {
    let store = Pkcs8KeyStore::new(MK_KEY_NAME, Zeroizing::new(unhex(field("pkcs8")))).unwrap();
    let spki = store.public_key_spki(MK_KEY_NAME).unwrap();
    assert_eq!(
        spki,
        unhex(field("spki")),
        "the oracle's SPKI is the store's"
    );
    Fixture {
        store,
        spki,
        node: NodeId::from_bytes(unhex(field("node_id")).try_into().unwrap()).unwrap(),
        nonce: unhex(field("nonce")).try_into().unwrap(),
        floor: field("floor").parse().unwrap(),
    }
}

/// The OID content octets and the request digest equal the oracle's.
#[test]
fn the_oids_and_the_digest_equal_the_oracle() {
    let f = fixture();
    assert_eq!(NVSTX_OID_ROOT_DER.to_vec(), unhex(field("oid_root")));
    assert_eq!(
        ENROLL_REQUEST_DIGEST_DER.to_vec(),
        unhex(field("oid_digest"))
    );
    assert_eq!(
        enroll_request_digest(&f.nonce, f.floor).to_vec(),
        unhex(field("digest"))
    );
}

/// The builder's CertificationRequestInfo is the oracle's, byte for byte, and its signature verifies under MK's SPKI;
/// the crate's own verifier accepts it too.
#[test]
fn the_builder_matches_the_oracle_tbs_and_its_signature_verifies() {
    let f = fixture();
    let digest = enroll_request_digest(&f.nonce, f.floor);
    let der = enrollment_csr(&f.store, &f.node, &digest).unwrap();
    let (info, sig) = split(&der);
    assert_eq!(info, unhex(field("tbs")));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &f.spki[26..])
        .verify(&info, &sig)
        .unwrap();
    assert_eq!(
        verify_enrollment_csr(&der, &f.node, &f.nonce, f.floor, &f.spki),
        Ok(())
    );
}

/// ALLOW: the oracle's signed request verifies. DENY: each oracle-built breach (missing digest, 31 bytes, another
/// nonce, another floor, another node, a critical digest extension, another signing key) is
/// ID_KEY_POSSESSION_FAILED; the ALLOW is re-checked against the same inputs.
#[test]
fn the_oracle_requests_verify_or_are_refused() {
    let f = fixture();
    let check = |hex: &str| verify_enrollment_csr(&unhex(hex), &f.node, &f.nonce, f.floor, &f.spki);
    assert_eq!(check(field("csr")), Ok(()));
    let denies: Vec<(&str, &str)> = VECTORS
        .lines()
        .filter_map(|l| l.strip_prefix("deny "))
        .map(|r| r.split_once(' ').unwrap())
        .collect();
    assert_eq!(denies.len(), 7);
    for (label, hex) in denies {
        assert_eq!(check(hex), Err(IdCode::KeyPossessionFailed), "{label}");
    }
    assert_eq!(check(field("csr")), Ok(()));
}
