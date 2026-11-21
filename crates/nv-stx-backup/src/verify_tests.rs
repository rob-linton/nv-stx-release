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

/// The body of a signed `kind` at the test header: a manifest naming its scope and sequence, a seal's acceptance of
/// checkpoint 0xC9.., any other kind opaque bytes.
fn body_of(kind: ObjectKind) -> Vec<u8> {
    use prost::Message as _;
    match kind {
        ObjectKind::Manifest => crate::wire::Manifest {
            repository: vec![0x33; 16],
            checkpoint_id: vec![0xC9; 16],
            seq: 9,
            kind: 1,
            tenant: vec![0x11; 16],
            namespace: vec![0x22; 16],
            ..crate::wire::Manifest::default()
        }
        .encode_to_vec(),
        ObjectKind::Seal => crate::wire::Acceptance {
            checkpoint_id: vec![0xC9; 16],
            seq: 9,
            manifest_digest: vec![0x4D; 32],
            ..crate::wire::Acceptance::default()
        }
        .encode_to_vec(),
        _ => b"manifest body".to_vec(),
    }
}

/// A container of `kind` signed by `signer`, its trailer naming the SPKI `named`.
fn signed(kind: ObjectKind, signer: &EcdsaKeyPair, named: &[u8]) -> Container {
    let h = header(kind, FLAG_SIGNED_TRAILER);
    let body = body_of(kind);
    let input = container::signing_input(&h, &body, &|b| AwsLc.sha256(b)).unwrap();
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
        assert_eq!(v.body_len, body_of(kind).len());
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
    // a body changed after signing (another checkpoint, still canonical and in scope)
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    let mut m = <crate::wire::Manifest as prost::Message>::decode(c.body.as_slice()).unwrap();
    m.checkpoint_id[0] ^= 0x01;
    c.body = prost::Message::encode_to_vec(&m);
    assert_eq!(
        verify_object(&bytes(&c), &a, &AwsLc),
        Err(Refused::BadSignature)
    );
    // (S4.18 T2-1d-3a) a header relabelled to another namespace, re-sealed: the signed body names the old one
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    c.header.namespace = NamespaceId::from_bytes([0x99; 16]).unwrap();
    assert_eq!(
        verify_object(&bytes(&c), &a, &AwsLc),
        Err(Refused::Container(ContainerError::BodyMismatch))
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
            "ckpt/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9.mf".into(),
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
            "snap/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9/00000000.sp".into(),
            unsigned(ObjectKind::SnapshotPart, 9),
        ),
        (
            "inv/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9/00000000.iv".into(),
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
            "inv/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9/00000001.iv",
            corrupt,
            ObjectRefused::Object(Refused::Container(ContainerError::ObjectDigest)),
        ),
        (
            "ckpt/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9.mf",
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
    let ck = CheckpointId::from_bytes([0xC9; 16]).unwrap();
    let hex = "c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9";
    assert_eq!(
        key_kind("repository"),
        Some((ObjectKind::Repository, None, None))
    );
    // S4.18 T2-1d M1: the attempt's objects carry its CheckpointId; the seal is per accepted sequence
    let mf = format!("ckpt/00000000000000ff-{hex}.mf");
    assert_eq!(
        key_kind(&mf),
        Some((ObjectKind::Manifest, Some(255), Some(ck)))
    );
    assert_eq!(manifest_key(255, &ck), mf);
    assert_eq!(
        key_kind("ckpt/00000000000000ff.seal"),
        Some((ObjectKind::Seal, Some(255), None))
    );
    assert_eq!(seal_key(255), "ckpt/00000000000000ff.seal");
    let sp = format!("snap/00000000000000ff-{hex}/0000000a.sp");
    assert_eq!(
        key_kind(&sp),
        Some((ObjectKind::SnapshotPart, Some(255), Some(ck)))
    );
    assert_eq!(snapshot_part_key(255, &ck, 10), sp);
    let iv = format!("inv/00000000000000ff-{hex}/0000000a.iv");
    assert_eq!(
        key_kind(&iv),
        Some((ObjectKind::InventoryPart, Some(255), Some(ck)))
    );
    assert_eq!(inventory_part_key(255, &ck, 10), iv);
    // S4.18 T2-1e-2: an EnvelopePart, per attempt, its sequence and checkpoint separate path segments
    let ev = format!("env/00000000000000ff/{hex}/0000000a.ev");
    assert_eq!(
        key_kind(&ev),
        Some((ObjectKind::EnvelopePart, Some(255), Some(ck)))
    );
    assert_eq!(envelope_part_key(255, &ck, 10), ev);
    for bad in [
        format!("env/00000000000000ff-{hex}/0000000a.ev"),
        format!("env/00000000000000ff/{hex}/0000000a.iv"),
        format!("env/00000000000000FF/{hex}/0000000a.ev"),
        "env/00000000000000ff/00000000000000000000000000000000/0000000a.ev".to_owned(),
        format!("env/00000000000000ff/{hex}/a.ev"),
    ] {
        assert_eq!(key_kind(&bad), None, "{bad}");
    }
    for bad in [
        // the per-sequence forms an attempt never writes
        "ckpt/00000000000000ff.mf",
        "snap/00000000000000ff/0000000a.sp",
        "inv/00000000000000ff/0000000a.iv",
        // a seal never names a checkpoint
        &format!("ckpt/00000000000000ff-{hex}.seal"),
        // uppercase, short, zero or misformatted parts
        "ckpt/00000000000000FF-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9.mf",
        "ckpt/00000000000000ff-C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9C9.mf",
        "ckpt/00000000000000ff-c9c9.mf",
        "ckpt/00000000000000ff-00000000000000000000000000000000.mf",
        &format!("snap/00000000000000ff-{hex}/a.sp"),
        &format!("inv/00000000000000ff-{hex}/0000000A.iv"),
        "ckpt/ff.seal",
        "ckpt/00000000000000ff.tmp",
        "../repository",
        "",
    ] {
        assert_eq!(key_kind(bad), None, "{bad}");
    }
    // S4.18 T2-1e (R-e2): a DataRecord lives in parts under its record's key; the part-less §3.10.1 form names none
    let rid = [0xAB, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F];
    let key = data_record_key(&rid, 0x12);
    assert_eq!(key, "rec/ab/ab01000000000000000000000000007f/00000012.rc");
    assert_eq!(key_kind(&key), Some((ObjectKind::DataRecord, None, None)));
    assert_eq!(data_record_of(&key), Some((rid, 0x12)));
    for bad in [
        "rec/ab/x.rc",
        "rec/ab/ab01000000000000000000000000007f.rc",
        // a fan-out segment that is not the ID's first two digits
        "rec/ac/ab01000000000000000000000000007f/00000012.rc",
        // uppercase, short, zero or misformatted parts
        "rec/AB/AB01000000000000000000000000007F/00000012.rc",
        "rec/ab/ab01/00000012.rc",
        "rec/00/00000000000000000000000000000000/00000000.rc",
        "rec/ab/ab01000000000000000000000000007f/12.rc",
        "rec/ab/ab01000000000000000000000000007f/00000012.rx",
        "rec/ab/ab01000000000000000000000000007f/00000012.rc/x",
    ] {
        assert_eq!(key_kind(bad), None, "{bad}");
        assert_eq!(data_record_of(bad), None, "{bad}");
    }
}

/// The seal the storage kernel stores (S4.18 T2-1d-3a): an `NXBK` kind-8 container at `seq` whose body is the
/// acceptance of checkpoint `ck`, signed by `signer` over the seal signing input, its trailer naming `named`'s SPKI.
fn acceptance(seq: u64, ck: [u8; 16], signer: &EcdsaKeyPair, named: &[u8]) -> Vec<u8> {
    use prost::Message as _;
    let a = signed_acceptance(seq, ck, signer, named);
    let mut h = header(ObjectKind::Seal, FLAG_SIGNED_TRAILER);
    h.checkpoint_seq = seq;
    bytes(&Container {
        header: h,
        body: a.encode_to_vec(),
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(named),
            signature: a.signature,
        }),
    })
}

/// A kind-8 container at seq 9 naming the anchor `named` whose body is no acceptance (its trailer cannot have been
/// made over a seal input).
fn no_acceptance(named: &[u8]) -> Vec<u8> {
    bytes(&Container {
        header: header(ObjectKind::Seal, FLAG_SIGNED_TRAILER),
        body: b"not an acceptance \xff\xff".to_vec(),
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(named),
            signature: vec![0x30; 70],
        }),
    })
}

/// The acceptance of checkpoint `ck` at `seq`, its signature by `signer` over the seal signing input.
fn signed_acceptance(
    seq: u64,
    ck: [u8; 16],
    signer: &EcdsaKeyPair,
    named: &[u8],
) -> crate::wire::Acceptance {
    let mut a = crate::wire::Acceptance {
        checkpoint_id: ck.to_vec(),
        seq,
        barrier_ts: 7,
        manifest_digest: vec![0x4D; 32],
        accepted_commit_ts: 9,
        signer_spki_sha256: AwsLc.sha256(named).to_vec(),
        ..crate::wire::Acceptance::default()
    };
    a.signature = signer
        .sign(
            &aws_lc_rs::rand::SystemRandom::new(),
            &crate::manifest::seal_signing_input(&a),
        )
        .unwrap()
        .as_ref()
        .to_vec();
    a
}

/// S4.18 T2-1d (M1): ALLOW: the stored seal of seq 9 verifies under the anchor and names the checkpoint whose manifest
/// key the reader derives. DENY: another sequence's key, another key's signature naming the anchor, a seal naming
/// another signer, a tampered acceptance, a container whose body is no acceptance and the bare acceptance bytes of
/// before (no container) are each refused by key, and name nothing. (S4.18 T2-1d-3a: the seal decodes as kind 8.)
#[test]
fn the_seal_names_the_accepted_checkpoint_and_only_the_anchors_seal_verifies() {
    let op = key();
    let other = key();
    let der = spki(&op);
    let a = anchor(&op);
    let key9 = seal_key(9);
    let mut r = RepositoryReport::default();
    let ck = verify_seal(
        &mut r,
        &key9,
        &acceptance(9, [0xC9; 16], &op, &der),
        &a,
        &AwsLc,
    );
    assert_eq!(
        ck.map(|s| s.checkpoint),
        Some(CheckpointId::from_bytes([0xC9; 16]).unwrap())
    );
    assert_eq!((r.objects, r.verified, r.signed), (1, 1, 1));
    assert!(r.refused.is_empty());
    assert_eq!(
        manifest_key(9, &ck.unwrap().checkpoint),
        "ckpt/0000000000000009-c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9c9.mf"
    );
    let mut tampered = acceptance(9, [0xC9; 16], &op, &der);
    let at = tampered.len() - 80;
    tampered[at] ^= 0x01;
    let cases: Vec<(String, Vec<u8>, ObjectRefused)> = vec![
        (
            seal_key(10),
            acceptance(9, [0xC9; 16], &op, &der),
            ObjectRefused::SeqMismatch,
        ),
        (
            key9.clone(),
            acceptance(9, [0xC9; 16], &other, &der),
            ObjectRefused::Object(Refused::BadSignature),
        ),
        (
            key9.clone(),
            acceptance(9, [0xC9; 16], &other, &spki(&other)),
            ObjectRefused::Object(Refused::NotTheAnchor),
        ),
        (
            key9.clone(),
            acceptance(9, [0; 16], &op, &der),
            ObjectRefused::SealInvalid,
        ),
        (
            key9.clone(),
            no_acceptance(&der),
            ObjectRefused::SealInvalid,
        ),
        // (S4.18 T2-1d-3a) the bare acceptance protobuf of before is no NXBK container
        (
            key9.clone(),
            prost::Message::encode_to_vec(&signed_acceptance(9, [0xC9; 16], &op, &der)),
            ObjectRefused::Object(Refused::Container(ContainerError::ObjectDigest)),
        ),
        (
            manifest_key(9, &CheckpointId::from_bytes([0xC9; 16]).unwrap()),
            acceptance(9, [0xC9; 16], &op, &der),
            ObjectRefused::KindMismatch,
        ),
    ];
    for (k, b, want) in cases {
        let mut r = RepositoryReport::default();
        assert_eq!(verify_seal(&mut r, &k, &b, &a, &AwsLc), None, "{k}");
        assert_eq!(r.refused, vec![(k.clone(), want)], "{k}");
        assert_eq!((r.objects, r.verified), (1, 0));
    }
    // a flipped byte inside the signed fields: refused (whatever the decode makes of it), never verified
    let mut r = RepositoryReport::default();
    assert_eq!(verify_seal(&mut r, &key9, &tampered, &a, &AwsLc), None);
    assert_eq!(r.verified, 0);
}

/// A signed descriptor (`NXBK` kind 1, checkpoint_seq 0) as the storage kernel writes it: header scope `h_ns`, body
/// naming namespace `b_ns` and repository `b_repo`, signed by `signer`.
fn signed_descriptor(h_ns: u8, b_ns: u8, b_repo: u8, signer: &EcdsaKeyPair) -> Vec<u8> {
    let mut h = header(ObjectKind::Repository, FLAG_SIGNED_TRAILER);
    h.checkpoint_seq = 0;
    h.namespace = NamespaceId::from_bytes([h_ns; 16]).unwrap();
    let body = prost::Message::encode_to_vec(&crate::wire::RepositoryDescriptor {
        tenant: vec![0x11; 16],
        namespace: vec![b_ns; 16],
        repository: vec![b_repo; 16],
        destination: vec![0xD0; 16],
        destination_profile_sha256: vec![0xD1; 32],
        writer_spki_sha256: AwsLc.sha256(&spki(signer)).to_vec(),
        format_major: 1,
    });
    let input = container::signing_input(&h, &body, &|b| AwsLc.sha256(b)).unwrap();
    let sig = signer
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &input)
        .unwrap();
    bytes(&Container {
        header: h,
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(&spki(signer)),
            signature: sig.as_ref().to_vec(),
        }),
    })
}

/// S4.18 SEAM-24 INV-BAK-07 ALLOW: a signed descriptor binding the job's scope verifies, signed, and counts as the
/// descriptor; DENY: a descriptor of another namespace (header) or whose signed body names another namespace or
/// repository is `ForeignScope`, a body that is no canonical descriptor is refused, and another signer is not the anchor.
#[test]
fn s418_a_signed_descriptor_binds_its_scope_and_a_foreign_one_is_refused() {
    let op = key();
    let a = anchor(&op);
    let mut objects = repository(&op);
    objects[0].1 = signed_descriptor(0x22, 0x22, 0x33, &op);
    let r = run(&objects, &a);
    assert!(r.passed() && r.descriptor_present, "{r:?}");
    assert_eq!((r.objects, r.verified, r.signed), (6, 6, 3));
    let (_, c) = verify_container(&objects[0].1, &a, &AwsLc).unwrap();
    let d = descriptor_body(&c.header, &c.body).unwrap();
    assert_eq!((d.format_major, d.repository), (1, vec![0x33; 16]));

    let mut garbage = header(ObjectKind::Repository, FLAG_SIGNED_TRAILER);
    garbage.checkpoint_seq = 0;
    let gbody = vec![0xFF; 4];
    let input = container::signing_input(&garbage, &gbody, &|b| AwsLc.sha256(b)).unwrap();
    let sig = op
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &input)
        .unwrap();
    let garbage = bytes(&Container {
        header: garbage,
        body: gbody,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: AwsLc.sha256(&spki(&op)),
            signature: sig.as_ref().to_vec(),
        }),
    });
    let other = key();
    for (b, want) in [
        (
            signed_descriptor(0x99, 0x99, 0x33, &op),
            ObjectRefused::ForeignScope,
        ),
        (
            signed_descriptor(0x22, 0x99, 0x33, &op),
            ObjectRefused::ForeignScope,
        ),
        (
            signed_descriptor(0x22, 0x22, 0x44, &op),
            ObjectRefused::ForeignScope,
        ),
        (
            garbage,
            ObjectRefused::Object(Refused::Container(ContainerError::BodyMismatch)),
        ),
        (
            signed_descriptor(0x22, 0x22, 0x33, &other),
            ObjectRefused::Object(Refused::NotTheAnchor),
        ),
    ] {
        let mut objects = repository(&op);
        objects[0].1 = b;
        let r = run(&objects, &a);
        assert!(!r.passed() && !r.descriptor_present);
        assert_eq!(r.refused, vec![(DESCRIPTOR_KEY.to_owned(), want)]);
    }
}
