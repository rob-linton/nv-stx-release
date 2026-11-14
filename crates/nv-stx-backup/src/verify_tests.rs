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

fn scope() -> RepositoryScope {
    RepositoryScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        repository: Id128::from_bytes([0x33; 16]).unwrap(),
    }
}

fn unsigned(kind: ObjectKind, seq: u64) -> Vec<u8> {
    let mut h = header(kind, 0);
    h.checkpoint_seq = seq;
    bytes(&Container {
        header: h,
        body: vec![5; 8],
        trailer: None,
    })
}

/// A whole repository of one checkpoint (§3.10.1 keys): descriptor, signed manifest and seal at seq 9, a segment, a
/// snapshot part and an inventory part at seq 9.
fn repository(op: &EcdsaKeyPair) -> Vec<(String, Vec<u8>)> {
    let der = spki(op);
    vec![
        ("repository".into(), unsigned(ObjectKind::Repository, 0)),
        (
            "ckpt/0000000000000009.mf".into(),
            bytes(&signed(ObjectKind::Manifest, op, &der)),
        ),
        (
            "ckpt/0000000000000009.seal".into(),
            bytes(&signed(ObjectKind::Seal, op, &der)),
        ),
        (
            "seg/0000/0000000000000000-0000000000000009.sg".into(),
            unsigned(ObjectKind::Segment, 9),
        ),
        (
            "snap/0000000000000009/00000000.sp".into(),
            unsigned(ObjectKind::SnapshotPart, 9),
        ),
        (
            "inv/0000000000000009/00000000.iv".into(),
            unsigned(ObjectKind::InventoryPart, 9),
        ),
    ]
}

fn run(objects: &[(String, Vec<u8>)], a: &TrustAnchor) -> RepositoryReport {
    let mut r = RepositoryReport::default();
    for (k, b) in objects {
        verify_repository_object(&mut r, k, b, &scope(), a, &AwsLc);
    }
    r
}

/// ALLOW: a repository whose every object verifies, sits under its §3.10.1 key and names the job's scope passes.
#[test]
fn a_whole_repository_in_scope_passes() {
    let op = key();
    let r = run(&repository(&op), &anchor(&op));
    assert!(r.passed(), "{r:?}");
    assert_eq!((r.objects, r.verified, r.signed), (6, 6, 2));
}

/// DENY: an object of another namespace, a manifest under a segment key, a seal whose key names another sequence, an
/// unknown key, a corrupted object and a manifest signed by another key are each refused by key; a repository with no
/// descriptor does not pass.
#[test]
fn a_foreign_misplaced_or_corrupted_object_fails_the_repository() {
    let op = key();
    let other = key();
    let der = spki(&op);
    let a = anchor(&op);
    let mut foreign_h = header(ObjectKind::Segment, 0);
    foreign_h.namespace = NamespaceId::from_bytes([0x99; 16]).unwrap();
    let foreign = bytes(&Container {
        header: foreign_h,
        body: vec![1],
        trailer: None,
    });
    let mut corrupt = unsigned(ObjectKind::InventoryPart, 9);
    corrupt[90] ^= 0x01;
    let cases: Vec<(&str, Vec<u8>, ObjectRefused)> = vec![
        (
            "seg/0001/0000000000000000-0000000000000009.sg",
            foreign,
            ObjectRefused::ForeignScope,
        ),
        (
            "seg/0002/0000000000000000-0000000000000009.sg",
            bytes(&signed(ObjectKind::Manifest, &op, &der)),
            ObjectRefused::KindMismatch,
        ),
        (
            "ckpt/000000000000000a.seal",
            bytes(&signed(ObjectKind::Seal, &op, &der)),
            ObjectRefused::SeqMismatch,
        ),
        (
            "ckpt/notes.txt",
            unsigned(ObjectKind::Repository, 0),
            ObjectRefused::UnknownKey,
        ),
        (
            "inv/0000000000000009/00000001.iv",
            corrupt,
            ObjectRefused::Object(Refused::Container(ContainerError::ObjectDigest)),
        ),
        (
            "ckpt/0000000000000009.mf",
            bytes(&signed(ObjectKind::Manifest, &other, &der)),
            ObjectRefused::Object(Refused::BadSignature),
        ),
    ];
    for (k, b, want) in cases {
        let mut objects = repository(&op);
        objects.push((k.to_owned(), b));
        let r = run(&objects, &a);
        assert!(!r.passed(), "{k}");
        assert_eq!(r.refused, vec![(k.to_owned(), want)], "{k}");
    }
    let mut no_descriptor = repository(&op);
    no_descriptor.remove(0);
    let r = run(&no_descriptor, &a);
    assert!(r.refused.is_empty() && !r.descriptor_present && !r.passed());
    assert!(!run(&[], &a).passed());
}

#[test]
fn keys_map_to_their_kinds_and_sequences() {
    assert_eq!(key_kind("repository"), Some((ObjectKind::Repository, None)));
    assert_eq!(
        key_kind("ckpt/00000000000000ff.mf"),
        Some((ObjectKind::Manifest, Some(255)))
    );
    assert_eq!(key_kind("ckpt/00000000000000FF.mf"), None, "uppercase hex");
    assert_eq!(key_kind("ckpt/ff.mf"), None, "short sequence");
    assert_eq!(key_kind("ckpt/00000000000000ff.tmp"), None);
    assert_eq!(
        key_kind("rec/ab/x.rc"),
        Some((ObjectKind::DataRecord, None))
    );
    assert_eq!(key_kind("../repository"), None);
    assert_eq!(key_kind(""), None);
}
