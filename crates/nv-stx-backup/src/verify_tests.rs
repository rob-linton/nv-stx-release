//! SEAM-24 §3.14.1 verification against the operator's trust anchor. ALLOW: a manifest and a seal signed by the
//! anchor verify; an unsigned segment verifies as unsigned. DENY: a bad signature (a flipped byte, another key naming
//! the anchor, a body changed after signing), the wrong anchor and a missing trailer are refused; an anchor that is not
//! one P-256 SubjectPublicKeyInfo is refused before any object is read.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_ASN1, ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair,
    UnparsedPublicKey,
};
use nv_stx_types::id::{Id128, NamespaceId, TenantId};

use super::*;
use crate::container::{
    ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};

struct AwsLc;

impl TrailerCrypto for AwsLc {
    fn sha256(&self, b: &[u8]) -> [u8; 32] {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
        d.as_ref().try_into().unwrap()
    }
    fn verify_es256(&self, point: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, point)
            .verify(msg, sig)
            .is_ok()
    }
}

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn anchor(kp: &EcdsaKeyPair) -> TrustAnchor {
    TrustAnchor::from_spki_der(&spki(kp)).unwrap()
}

fn header(kind: ObjectKind, flags: u16) -> ContainerHeader {
    ContainerHeader {
        kind,
        flags,
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        subject: Id128::from_bytes([0x33; 16]).unwrap(),
        checkpoint_seq: 9,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

/// A container of `kind` signed by `signer`, its trailer naming the SPKI `named`.
fn signed(kind: ObjectKind, signer: &EcdsaKeyPair, named: &[u8]) -> Container {
    let h = header(kind, FLAG_SIGNED_TRAILER);
    let body = b"manifest body".to_vec();
    let input = container::signing_input(&h, &body).unwrap();
    let sig = signer
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &input)
        .unwrap();
    Container {
        header: h,
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(named),
            signature: sig.as_ref().to_vec(),
        }),
    }
}

fn bytes(c: &Container) -> Vec<u8> {
    container::encode(c, &|b| AwsLc.sha256(b)).unwrap()
}

#[test]
fn a_manifest_or_seal_signed_by_the_anchor_verifies() {
    let op = key();
    let der = spki(&op);
    for kind in [ObjectKind::Manifest, ObjectKind::Seal] {
        let v = verify_object(&bytes(&signed(kind, &op, &der)), &anchor(&op), &AwsLc).unwrap();
        assert_eq!(v.kind, kind);
        assert!(v.signed);
        assert_eq!(v.checkpoint_seq, 9);
        assert_eq!(v.body_len, 13);
    }
    let seg = Container {
        header: header(ObjectKind::Segment, 0),
        body: vec![7; 12],
        trailer: None,
    };
    let v = verify_object(&bytes(&seg), &anchor(&op), &AwsLc).unwrap();
    assert!(!v.signed);
}

#[test]
fn a_bad_signature_wrong_anchor_or_missing_trailer_is_refused() {
    let op = key();
    let other = key();
    let der = spki(&op);
    let a = anchor(&op);
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    let t = c.trailer.as_mut().unwrap();
    let last = t.signature.len() - 1;
    t.signature[last] ^= 0x01;
    assert_eq!(
        verify_object(&bytes(&c), &a, &AwsLc),
        Err(Refused::BadSignature)
    );
    let forged = signed(ObjectKind::Seal, &other, &der);
    assert_eq!(
        verify_object(&bytes(&forged), &a, &AwsLc),
        Err(Refused::BadSignature)
    );
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    c.body[0] ^= 0x01;
    assert_eq!(
        verify_object(&bytes(&c), &a, &AwsLc),
        Err(Refused::BadSignature)
    );
    let theirs = signed(ObjectKind::Manifest, &other, &spki(&other));
    assert_eq!(
        verify_object(&bytes(&theirs), &a, &AwsLc),
        Err(Refused::NotTheAnchor)
    );
    // missing trailer: cut off with the flag kept, the digest re-sealed
    let c = signed(ObjectKind::Manifest, &op, &der);
    let sig_len = c.trailer.as_ref().unwrap().signature.len();
    let full = bytes(&c);
    let mut stripped = full[..full.len() - 32 - (40 + sig_len)].to_vec();
    let d = AwsLc.sha256(&stripped);
    stripped.extend_from_slice(&d);
    assert!(matches!(
        verify_object(&stripped, &a, &AwsLc),
        Err(Refused::Container(_))
    ));
    // missing trailer: a manifest with the flag cleared, its CRC and digest re-sealed
    let plain = bytes(&Container {
        header: header(ObjectKind::Repository, 0),
        body: b"manifest body".to_vec(),
        trailer: None,
    });
    let hl = usize::from(u16::from_be_bytes([plain[8], plain[9]]));
    let mut f = plain[..plain.len() - 32].to_vec();
    f[4] = ObjectKind::Manifest as u8;
    let crc = nv_stx_format::crc32c::crc32c(&f[..hl - 4]);
    f[hl - 4..hl].copy_from_slice(&crc.to_be_bytes());
    let d = AwsLc.sha256(&f);
    f.extend_from_slice(&d);
    assert_eq!(
        verify_object(&f, &a, &AwsLc),
        Err(Refused::Container(ContainerError::TrailerRequired))
    );
}

#[test]
fn an_anchor_that_is_not_one_p256_spki_is_refused() {
    let der = spki(&key());
    assert!(TrustAnchor::from_spki_der(&der).is_ok());
    let mut oid = der.clone();
    oid[12] ^= 0x01;
    assert_eq!(TrustAnchor::from_spki_der(&oid), Err(AnchorRefused));
    assert_eq!(TrustAnchor::from_spki_der(&der[..90]), Err(AnchorRefused));
    let mut compressed = der.clone();
    compressed[26] = 0x02;
    assert_eq!(TrustAnchor::from_spki_der(&compressed), Err(AnchorRefused));
    assert_eq!(TrustAnchor::from_spki_der(&[]), Err(AnchorRefused));
}
