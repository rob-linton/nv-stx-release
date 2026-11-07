//! The enrollment CSR's builder and verifier (G1 ruling items 3 and 4): every DENY is paired with the ALLOW on the
//! same card. The golden against an independent oracle is `tests/enrollment_csr.rs`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::path::PathBuf;

use rcgen::{DistinguishedName, DnType};

use super::*;
use crate::keystore::FileKeyStore;

const NONCE: [u8; 32] = [0x5a; 32];
const FLOOR: u64 = 7;

struct Store {
    dir: PathBuf,
    keys: FileKeyStore,
    spki: Vec<u8>,
}

impl Drop for Store {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn store(tag: &str) -> Store {
    let dir = std::env::temp_dir().join(format!("nvstx-enroll-csr-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    let keys = FileKeyStore::create(&dir).unwrap();
    let spki = keys.generate(MK_KEY_NAME).unwrap();
    Store { dir, keys, spki }
}

fn node() -> NodeId {
    let mut b = [0x40; 16];
    b[15] = 0x07;
    NodeId::from_bytes(b).unwrap()
}

fn verify(der: &[u8], s: &Store) -> Result<(), IdCode> {
    verify_enrollment_csr(der, &node(), &NONCE, FLOOR, &s.spki)
}

fn digest_ok() -> [u8; 32] {
    enroll_request_digest(&NONCE, FLOOR)
}

/// The base-128 arcs of a dotted OID, written here from the dotted text alone (not from the constants).
fn oid_der(dotted: &str) -> Vec<u8> {
    let arcs: Vec<u128> = dotted.split('.').map(|a| a.parse().unwrap()).collect();
    let mut out = Vec::new();
    let mut push = |mut v: u128| {
        let mut tmp = vec![(v & 0x7f) as u8];
        v >>= 7;
        while v > 0 {
            tmp.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        tmp.reverse();
        out.extend(tmp);
    };
    push(arcs[0] * 40 + arcs[1]);
    for a in &arcs[2..] {
        push(*a);
    }
    out
}

/// The OID constants equal their dotted forms, and the digest arc is root.13.1.
#[test]
fn the_oid_constants_match_their_dotted_text() {
    assert_eq!(oid_der(NVSTX_OID_ROOT), NVSTX_OID_ROOT_DER);
    assert_eq!(oid_der(ENROLL_REQUEST_DIGEST), ENROLL_REQUEST_DIGEST_DER);
    assert_eq!(ENROLL_REQUEST_DIGEST, format!("{NVSTX_OID_ROOT}.13.1"));
    assert_eq!(oid_der("1.2.840.113549.1.9.14"), EXTENSION_REQUEST_DER);
    assert_eq!(oid_der("2.5.29.17"), SUBJECT_ALT_NAME_DER);
}

/// The digest is the §3.4.2 concatenation, and it binds both the nonce and the floor.
#[test]
fn the_request_digest_binds_the_nonce_and_the_floor() {
    let mut m = b"nv-stx/con/enroll-request/v1\x00".to_vec();
    m.extend_from_slice(&NONCE);
    m.extend_from_slice(&FLOOR.to_be_bytes());
    assert_eq!(digest_ok().as_slice(), digest(&SHA256, &m).as_ref());
    assert_ne!(digest_ok(), enroll_request_digest(&[0x5b; 32], FLOOR));
    assert_ne!(digest_ok(), enroll_request_digest(&NONCE, FLOOR + 1));
}

/// ALLOW: the card's CSR verifies, and it is the profile (empty subject, SAN critical, digest extension).
#[test]
fn a_well_formed_csr_verifies() {
    let s = store("allow");
    let der = enrollment_csr(&s.keys, &node(), &digest_ok()).unwrap();
    assert_eq!(verify(&der, &s), Ok(()));
    let p = parse(&der).unwrap();
    assert_eq!(p.spki, s.spki.as_slice());
    let (san, dig) = extension_values(p.extensions).unwrap();
    assert_eq!(
        san_uri(san).unwrap(),
        format!("nvstx://mgmt/node/{}", node().to_text()).as_bytes()
    );
    assert_eq!(digest_value(dig).unwrap(), digest_ok().as_slice());
}

/// DENY (each against the ALLOW above): missing, duplicated, 31-byte and non-OCTET-STRING digest extensions, a digest
/// over another nonce or another floor, an SPKI that is not MK's, a non-empty subject, an unknown critical
/// extension, a SAN for another node or with two URIs, and a tampered request all refuse uniformly.
#[test]
fn every_profile_breach_is_key_possession_failed() {
    let s = store("deny");
    let other = store("deny-other");
    let empty = DistinguishedName::new;
    let san = san_extension(&node()).unwrap();
    let dig = digest_extension(&digest_ok()).unwrap();
    let build = |subject: DistinguishedName, exts: &[Vec<u8>]| {
        csr_with_extensions(&s.keys, MK_KEY_NAME, subject, exts).unwrap()
    };
    let refused = Err(IdCode::KeyPossessionFailed);
    // the paired ALLOW: the same builder with the profile's two extensions
    assert_eq!(
        verify(&build(empty(), &[san.clone(), dig.clone()]), &s),
        Ok(())
    );
    assert_eq!(
        verify(&build(empty(), std::slice::from_ref(&san)), &s),
        refused,
        "missing"
    );
    assert_eq!(
        verify(
            &build(empty(), &[san.clone(), dig.clone(), dig.clone()]),
            &s
        ),
        refused,
        "duplicated"
    );
    let short = digest_extension(&digest_ok()[..31]).unwrap();
    assert_eq!(
        verify(&build(empty(), &[san.clone(), short]), &s),
        refused,
        "31 bytes"
    );
    let not_octets = tlv(
        TAG_SEQUENCE,
        &cat(&[
            &tlv(TAG_OID, &ENROLL_REQUEST_DIGEST_DER).unwrap(),
            &tlv(TAG_OCTET_STRING, &tlv(TAG_INTEGER, &digest_ok()).unwrap()).unwrap(),
        ]),
    )
    .unwrap();
    assert_eq!(
        verify(&build(empty(), &[san.clone(), not_octets]), &s),
        refused,
        "not an OCTET STRING"
    );
    let other_nonce =
        enrollment_csr(&s.keys, &node(), &enroll_request_digest(&[0x5b; 32], FLOOR)).unwrap();
    assert_eq!(verify(&other_nonce, &s), refused, "another nonce");
    let other_floor =
        enrollment_csr(&s.keys, &node(), &enroll_request_digest(&NONCE, FLOOR + 1)).unwrap();
    assert_eq!(verify(&other_floor, &s), refused, "another floor");
    let good = enrollment_csr(&s.keys, &node(), &digest_ok()).unwrap();
    assert_eq!(
        verify_enrollment_csr(&good, &node(), &NONCE, FLOOR, &other.spki),
        refused,
        "not MK's SPKI"
    );
    let foreign = enrollment_csr(&other.keys, &node(), &digest_ok()).unwrap();
    assert_eq!(verify(&foreign, &s), refused, "signed by another key");
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, "mk.card");
    assert_eq!(
        verify(&build(dn, &[san.clone(), dig.clone()]), &s),
        refused,
        "subject"
    );
    let unknown_critical = tlv(
        TAG_SEQUENCE,
        &cat(&[
            &tlv(TAG_OID, &[0x2a, 0x03, 0x04]).unwrap(),
            &[TAG_BOOLEAN, 0x01, 0xff],
            &tlv(TAG_OCTET_STRING, &[0x05, 0x00]).unwrap(),
        ]),
    )
    .unwrap();
    assert_eq!(
        verify(
            &build(empty(), &[san.clone(), dig.clone(), unknown_critical]),
            &s
        ),
        refused,
        "unknown critical"
    );
    let mut b = [0x40; 16];
    b[15] = 0x08;
    let other_node = san_extension(&NodeId::from_bytes(b).unwrap()).unwrap();
    assert_eq!(
        verify(&build(empty(), &[other_node, dig.clone()]), &s),
        refused,
        "another node"
    );
    let uri = format!("{CSR_SAN_PREFIX}{}", node().to_text());
    let two = tlv(
        TAG_SEQUENCE,
        &cat(&[
            &tlv(TAG_OID, &SUBJECT_ALT_NAME_DER).unwrap(),
            &[TAG_BOOLEAN, 0x01, 0xff],
            &tlv(
                TAG_OCTET_STRING,
                &tlv(
                    TAG_SEQUENCE,
                    &cat(&[
                        &tlv(TAG_URI, uri.as_bytes()).unwrap(),
                        &tlv(TAG_URI, uri.as_bytes()).unwrap(),
                    ]),
                )
                .unwrap(),
            )
            .unwrap(),
        ]),
    )
    .unwrap();
    assert_eq!(
        verify(&build(empty(), &[two, dig.clone()]), &s),
        refused,
        "two URIs"
    );
    // a flipped byte inside the signed info (the SAN's last URI byte) breaks the signature
    let mut tampered = good.clone();
    let at = tampered
        .windows(uri.len())
        .position(|w| w == uri.as_bytes())
        .unwrap()
        + uri.len()
        - 1;
    tampered[at] ^= 0x01;
    assert_eq!(verify(&tampered, &s), refused, "tampered");
    let mut long = good;
    long.resize(MAX_CSR_DER + 1, 0);
    assert_eq!(verify(&long, &s), refused, "oversized");
}

/// DENY: lengths must be minimal and definite, and nothing may trail the request.
#[test]
fn the_reader_refuses_non_minimal_and_trailing_bytes() {
    assert!(
        Der::new(&[0x04, 0x81, 0x05, 1, 2, 3, 4, 5])
            .read()
            .is_none()
    );
    assert!(Der::new(&[0x04, 0x80]).read().is_none());
    assert!(Der::new(&[0x1f, 0x01, 0x00]).read().is_none());
    assert!(Der::new(&[0x04, 0x02, 0x01]).read().is_none());
    assert_eq!(Der::new(&[0x04, 0x01, 0x07]).read().unwrap().1, [0x07]);
    let s = store("trailing");
    let mut der = enrollment_csr(&s.keys, &node(), &digest_ok()).unwrap();
    assert_eq!(verify(&der, &s), Ok(()));
    der.push(0);
    assert_eq!(verify(&der, &s), Err(IdCode::KeyPossessionFailed));
}
