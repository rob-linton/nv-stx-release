//! SEAM-24 §3.10.2-§3.10.3 `NXBK` container and Merkle root. CT-BAK-01 (golden): the encoder's bytes equal bytes
//! assembled here by hand from the §3.10.2 offset table (the oracle is the table, not the encoder), and a repeated
//! encode is byte-identical (INV-BAK-22). DENY: each refusal rule of the module doc, with the integrity fields
//! re-sealed so the field rule itself is reached; corruption is caught by the trailer and by the header CRC.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_types::id::{Id128, NamespaceId, TenantId};

use super::*;

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().try_into().unwrap()
}

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];
const R: [u8; 16] = [0x33; 16];

fn header(kind: ObjectKind) -> ContainerHeader {
    ContainerHeader {
        kind,
        flags: 0,
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(N).unwrap(),
        subject: Id128::from_bytes(R).unwrap(),
        checkpoint_seq: 7,
        encryption_code: ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    }
}

/// An unsigned repository descriptor (kind 1).
fn plain() -> Container {
    Container {
        header: header(ObjectKind::Repository),
        body: b"body".to_vec(),
        trailer: None,
    }
}

/// An encrypted snapshot part: TLV 0x0001 (envelope, 3 bytes) and 0x0002 (part_mode Delta).
fn encrypted_part() -> Container {
    let mut h = header(ObjectKind::SnapshotPart);
    h.flags = FLAG_BODY_ENCRYPTED;
    h.encryption_code = ENCRYPTION_AES_256_GCM_SEG_V1;
    h.ext = vec![
        Tlv {
            ty: TLV_BACKUP_DEK_ENVELOPE,
            value: vec![0xA1, 0xA2, 0xA3],
        },
        Tlv {
            ty: TLV_PART_MODE,
            value: vec![2],
        },
    ];
    Container {
        header: h,
        body: vec![0xCC; 40],
        trailer: None,
    }
}

/// Re-seals `bytes` (a header of `header_len` bytes, a body and a trailer): the header CRC over its first
/// `header_len - 4` bytes, then the trailer over everything before it.
fn reseal(mut bytes: Vec<u8>, header_len: usize) -> Vec<u8> {
    let crc = nv_stx_format::crc32c::crc32c(&bytes[..header_len - 4]);
    bytes[header_len - 4..header_len].copy_from_slice(&crc.to_be_bytes());
    let n = bytes.len() - 32;
    let d = sha(&bytes[..n]);
    bytes[n..].copy_from_slice(&d);
    bytes
}

#[test]
fn ct_bak_01_the_encoding_is_the_offset_tables_and_repeats_byte_identically() {
    // the CRC this codec uses is CRC-32C: its standard check value
    assert_eq!(nv_stx_format::crc32c::crc32c(b"123456789"), 0xE306_9283);
    // §3.10.2 by hand: 80-byte header (no caps, no TLV), body "body", trailer
    let mut want = Vec::new();
    want.extend_from_slice(b"NXBK"); // 0 magic
    want.push(1); // 4 object_kind: repository
    want.push(1); // 5 format_major
    want.extend_from_slice(&[0, 0]); // 6 format_minor
    want.extend_from_slice(&[0, 80]); // 8 header_len
    want.extend_from_slice(&[0, 0]); // 10 flags
    want.extend_from_slice(&T); // 12 tenant_id
    want.extend_from_slice(&N); // 28 namespace_id
    want.extend_from_slice(&R); // 44 repository_id
    want.extend_from_slice(&7u64.to_be_bytes()); // 60 checkpoint_seq
    want.extend_from_slice(&[0x02, 0x01]); // 68 encryption_code: none
    want.extend_from_slice(&[0, 0]); // 70 required_caps_count
    want.extend_from_slice(&[0, 0, 0, 0]); // 72 ext_len
    assert_eq!(want.len(), 76);
    want.extend_from_slice(&[0; 4]); // 76 header_crc32c, filled by reseal
    want.extend_from_slice(b"body");
    want.extend_from_slice(&[0; 32]);
    let want = reseal(want, 80);
    let got = encode(&plain(), &sha).unwrap();
    assert_eq!(got, want);
    // INV-BAK-22: a retry of the same key writes the same bytes
    assert_eq!(encode(&plain(), &sha).unwrap(), got);
    assert_eq!(decode(&got, &sha).unwrap(), plain());
}

#[test]
fn an_encrypted_snapshot_part_with_its_tlvs_round_trips() {
    let c = encrypted_part();
    let bytes = encode(&c, &sha).unwrap();
    // 72 fixed + 4 ext_len + (4 + 3) + (4 + 1) TLVs + 4 crc
    assert_eq!(u16::from_be_bytes([bytes[8], bytes[9]]), 92);
    // ext_len at offset 72 (no caps), then the envelope TLV's type and length
    assert_eq!(&bytes[72..76], &[0, 0, 0, 12]);
    assert_eq!(&bytes[76..80], &[0, 1, 0, 3]);
    assert_eq!(decode(&bytes, &sha).unwrap(), c);
}

#[test]
fn corruption_is_detected_by_the_trailer_and_the_header_crc() {
    let good = encode(&plain(), &sha).unwrap();
    // a flipped body byte: the trailer
    let mut body = good.clone();
    body[81] ^= 1;
    assert_eq!(decode(&body, &sha), Err(ContainerError::ObjectDigest));
    // a flipped trailer byte
    let mut tail = good.clone();
    *tail.last_mut().unwrap() ^= 1;
    assert_eq!(decode(&tail, &sha), Err(ContainerError::ObjectDigest));
    // a flipped header byte under a recomputed trailer: the header CRC
    let mut head = good.clone();
    head[61] ^= 1;
    let n = head.len() - 32;
    let d = sha(&head[..n]);
    head[n..].copy_from_slice(&d);
    assert_eq!(decode(&head, &sha), Err(ContainerError::HeaderCrc));
    // too short for a header and a trailer, and a header_len past the bytes
    assert_eq!(decode(&good[..100], &sha), Err(ContainerError::Truncated));
}

/// DENY: each field rule, on bytes whose CRC and trailer are re-sealed so the rule itself is what refuses.
#[test]
fn every_field_rule_refuses_on_decode() {
    let good = encode(&plain(), &sha).unwrap();
    // ALLOW: kind 13 (EnvelopePart) decodes
    let mut env = plain();
    env.header.kind = ObjectKind::EnvelopePart;
    let bytes = encode(&env, &sha).unwrap();
    assert_eq!(bytes[4], 13);
    assert_eq!(
        decode(&bytes, &sha).unwrap().header.kind,
        ObjectKind::EnvelopePart
    );
    let at = |offset: usize, patch: &[u8]| {
        let mut b = good.clone();
        b[offset..offset + patch.len()].copy_from_slice(patch);
        reseal(b, 80)
    };
    let cases: Vec<(Vec<u8>, ContainerError)> = vec![
        (at(0, b"NXBX"), ContainerError::BadMagic),
        (at(4, &[0]), ContainerError::UnknownKind(0)),
        // (S4.18 T2-1e-2) 13 is EnvelopePart now (the SEAM-24 owner's ruling); the first unknown kind is 14
        (at(4, &[14]), ContainerError::UnknownKind(14)),
        (
            at(5, &[2]),
            ContainerError::UnsupportedFormat { major: 2, minor: 0 },
        ),
        (
            at(6, &[0, 1]),
            ContainerError::UnsupportedFormat { major: 1, minor: 1 },
        ),
        (at(10, &[0, 4]), ContainerError::BadFlags(4)),
        // bit 1 with no trailer bytes after the body
        (at(10, &[0, 2]), ContainerError::BadTrailer),
        // bit 0 with explicit none
        (at(10, &[0, 1]), ContainerError::BadFlags(1)),
        (at(12, &[0; 16]), ContainerError::ZeroId),
        (at(28, &[0; 16]), ContainerError::ZeroId),
        (at(44, &[0; 16]), ContainerError::ZeroId),
        // INV-BAK-09: never read as none
        (at(68, &[0, 0]), ContainerError::UnknownEncryption(0)),
        (
            at(68, &[0x01, 0x01]),
            ContainerError::UnknownEncryption(0x0101),
        ),
        (
            at(68, &[0x02, 0x02]),
            ContainerError::UnknownEncryption(0x0202),
        ),
        // 0x0203 without bit 0 (and without its envelope)
        (at(68, &[0x02, 0x03]), ContainerError::BadFlags(0)),
    ];
    for (bytes, want) in cases {
        assert_eq!(decode(&bytes, &sha), Err(want));
    }
    // header_len below the minimum, and a header padded past its content (one encoding)
    let short = at(8, &[0, 79]);
    assert_eq!(decode(&short, &sha), Err(ContainerError::BadHeaderLen(79)));
    let mut padded = good[..76].to_vec();
    padded[8..10].copy_from_slice(&84u16.to_be_bytes());
    padded.extend_from_slice(&[0; 4]); // padding where nothing is declared
    padded.extend_from_slice(&[0; 4]); // crc
    padded.extend_from_slice(b"body");
    padded.extend_from_slice(&[0; 32]);
    let padded = reseal(padded, 84);
    assert_eq!(decode(&padded, &sha), Err(ContainerError::BadHeaderLen(84)));
}

/// DENY: the header rules refuse on encode too (the writer refuses what a reader refuses), and on decode of bytes
/// whose TLVs or caps break them.
#[test]
fn caps_and_tlv_rules_refuse() {
    let refuse = |c: Container, want: ContainerError| {
        assert_eq!(encode(&c, &sha), Err(want), "{c:?}");
    };
    let with = |f: &dyn Fn(&mut ContainerHeader)| {
        let mut c = encrypted_part();
        f(&mut c.header);
        c
    };
    refuse(
        with(&|h| h.required_caps = vec![0x0001]),
        ContainerError::UnknownCapability(1),
    );
    refuse(with(&|h| h.ext.reverse()), ContainerError::BadExt);
    refuse(
        with(&|h| {
            let dup = h.ext[0].clone();
            h.ext.insert(0, dup);
        }),
        ContainerError::BadExt,
    );
    refuse(
        with(&|h| {
            h.ext.push(Tlv {
                ty: 0x8001,
                value: vec![1],
            })
        }),
        ContainerError::ConfidentialTlv(0x8001),
    );
    refuse(
        with(&|h| {
            h.ext.push(Tlv {
                ty: 0x0003,
                value: vec![],
            })
        }),
        ContainerError::UnknownTlv(3),
    );
    refuse(with(&|h| h.ext[1].value = vec![3]), ContainerError::BadExt);
    refuse(
        with(&|h| h.kind = ObjectKind::Segment),
        ContainerError::BadExt,
    );
    // encrypted without its envelope, and an envelope on an explicit-none body
    refuse(
        with(&|h| {
            h.ext.remove(0);
        }),
        ContainerError::BadExt,
    );
    let mut none_with_envelope = plain();
    none_with_envelope.header.ext = vec![Tlv {
        ty: TLV_BACKUP_DEK_ENVELOPE,
        value: vec![1],
    }];
    refuse(none_with_envelope, ContainerError::BadExt);
    // bit 1 without a trailer, a trailer without bit 1, and an unsigned manifest or seal
    let mut flag_only = plain();
    flag_only.header.flags = FLAG_SIGNED_TRAILER;
    refuse(flag_only, ContainerError::TrailerRequired);
    let mut trailer_only = plain();
    trailer_only.trailer = Some(SignedTrailer {
        alg: SIG_ALG_ECDSA_P256_SHA256,
        signer_spki_sha256: [7; 32],
        signature: vec![1; 70],
    });
    refuse(trailer_only, ContainerError::TrailerRequired);
    for kind in [
        ObjectKind::Manifest,
        ObjectKind::Seal,
        ObjectKind::ExportManifest,
    ] {
        let mut unsigned = plain();
        unsigned.header.kind = kind;
        refuse(unsigned, ContainerError::TrailerRequired);
    }

    // decode: a cap listed in otherwise valid bytes
    let mut b = encode(&plain(), &sha).unwrap()[..72].to_vec();
    b[8..10].copy_from_slice(&82u16.to_be_bytes());
    b[70..72].copy_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&0x0009u16.to_be_bytes());
    b.extend_from_slice(&[0; 4]); // ext_len
    b.extend_from_slice(&[0; 4]); // crc
    b.extend_from_slice(b"body");
    b.extend_from_slice(&[0; 32]);
    let b = reseal(b, 82);
    assert_eq!(decode(&b, &sha), Err(ContainerError::UnknownCapability(9)));
}

#[test]
fn the_merkle_root_follows_the_tree_rule() {
    let leaf = |e: &[u8]| {
        let mut p = vec![0x00];
        p.extend_from_slice(e);
        sha(&p)
    };
    let node = |l: [u8; 32], r: [u8; 32]| {
        let mut p = vec![0x01];
        p.extend_from_slice(&l);
        p.extend_from_slice(&r);
        sha(&p)
    };
    assert_eq!(merkle_root(&[], &sha).unwrap(), sha(b"NXBK-empty"));
    assert_eq!(merkle_root(&[b"a"], &sha).unwrap(), leaf(b"a"));
    assert_eq!(
        merkle_root(&[b"a", b"b"], &sha).unwrap(),
        node(leaf(b"a"), leaf(b"b"))
    );
    // three leaves: the odd third is promoted unchanged, then joins the pair's node
    assert_eq!(
        merkle_root(&[b"a", b"b", b"c"], &sha).unwrap(),
        node(node(leaf(b"a"), leaf(b"b")), leaf(b"c"))
    );
    // five: ((ab)(cd)) and e promoted twice
    assert_eq!(
        merkle_root(&[b"a", b"b", b"c", b"d", b"e"], &sha).unwrap(),
        node(
            node(node(leaf(b"a"), leaf(b"b")), node(leaf(b"c"), leaf(b"d"))),
            leaf(b"e")
        )
    );
    assert_eq!(
        merkle_root(&[b"b", b"a"], &sha),
        Err(MerkleError::NotSorted)
    );
    assert_eq!(
        merkle_root(&[b"a", b"a"], &sha),
        Err(MerkleError::NotSorted)
    );
}

/// A manifest body naming the test header's tenant, namespace, repository and sequence.
fn manifest_body() -> crate::wire::Manifest {
    crate::wire::Manifest {
        repository: R.to_vec(),
        checkpoint_id: vec![0xC4; 16],
        seq: 7,
        kind: 1,
        tenant: T.to_vec(),
        namespace: N.to_vec(),
        created_tso: 0x5EED,
        ..crate::wire::Manifest::default()
    }
}

/// A manifest signed over `signing_input` with a real ES256 key, encoded and decoded.
fn signed_manifest() -> (Container, Vec<u8>) {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
    use prost::Message as _;
    let kp = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap();
    let mut h = header(ObjectKind::Manifest);
    h.flags = FLAG_SIGNED_TRAILER;
    let body = manifest_body().encode_to_vec();
    let input = signing_input(&h, &body, &sha).unwrap();
    let sig = kp
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &input)
        .unwrap();
    let c = Container {
        header: h,
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: [0x5E; 32],
            signature: sig.as_ref().to_vec(),
        }),
    };
    (c, kp.public_key().as_ref().to_vec())
}

/// ALLOW: a signed manifest round-trips; the decoded header and body give the same signing input, so the signature
/// verifies after decode. The trailer is found from its length at the end, and the trailer is under the digest.
#[test]
fn a_signed_manifest_round_trips_and_its_signature_verifies_after_decode() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    let (c, point) = signed_manifest();
    let bytes = encode(&c, &sha).unwrap();
    let back = decode(&bytes, &sha).unwrap();
    assert_eq!(back, c);
    let t = back.trailer.as_ref().unwrap();
    let input = signing_input(&back.header, &back.body, &sha).unwrap();
    // S4.18 T2-1d-3a: exactly the domain-tagged input over the manifest digest (without the advisory created_tso)
    let digest = crate::manifest::commitment(&crate::manifest::strip(&manifest_body()), &sha);
    assert_eq!(input, crate::manifest::manifest_signing_input(&digest));
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
        .verify(&input, &t.signature)
        .unwrap();
    // trailer_len, the last 4 stored bytes before the digest
    let n = bytes.len() - 36;
    let len = u32::from_be_bytes(bytes[n..n + 4].try_into().unwrap()) as usize;
    assert_eq!(len, 40 + t.signature.len());
    // a flipped signature byte under a recomputed digest decodes (shape only) but no longer verifies
    let mut flipped = bytes.clone();
    let sig_at = bytes.len() - 32 - 4 - t.signature.len();
    flipped[sig_at + 5] ^= 1;
    let m = flipped.len() - 32;
    let d = sha(&flipped[..m]);
    flipped[m..].copy_from_slice(&d);
    let bad = decode(&flipped, &sha).unwrap();
    assert!(
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(&input, &bad.trailer.unwrap().signature)
            .is_err()
    );
}

/// S4.18 T2-1d-3a (nv-stx6's condition 7c): the trailer input of a manifest is `"nv-stx backup-manifest v1"` ‖ its
/// commitment and of a seal `"nv-stx backup-seal v1"` ‖ its acceptance, never the generic `SIGNING_CONTEXT` form nor a
/// bare commitment, so a manifest signature verifies only under its domain tag. DENY: a manifest or seal body that is
/// not canonical, or names another tenant, namespace, repository or sequence than the header, has no signing input.
#[test]
fn manifest_and_seal_trailers_sign_exactly_the_domain_tagged_inputs() {
    use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
    use prost::Message as _;
    let (c, point) = signed_manifest();
    let sig = &c.trailer.as_ref().unwrap().signature;
    let verifies = |msg: &[u8]| {
        UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &point)
            .verify(msg, sig)
            .is_ok()
    };
    let digest = crate::manifest::commitment(&crate::manifest::strip(&manifest_body()), &sha);
    assert!(verifies(&crate::manifest::manifest_signing_input(&digest)));
    // only under the domain tag: the bare commitment, and the generic context form over the same bytes, fail
    assert!(!verifies(&digest));
    let mut generic = SIGNING_CONTEXT.to_vec();
    generic.extend_from_slice(&header_bytes(&c.header).unwrap());
    generic.extend_from_slice(&c.body);
    assert!(!verifies(&generic));
    // DENY: a non-canonical body (a field the decode drops) and a body naming another scope or sequence
    let mut trailing = c.body.clone();
    trailing.extend_from_slice(&[0xF8, 0x07, 0x01]);
    assert_eq!(
        signing_input(&c.header, &trailing, &sha),
        Err(ContainerError::BodyMismatch)
    );
    for edit in [
        (|m: &mut crate::wire::Manifest| m.tenant = vec![0x12; 16])
            as fn(&mut crate::wire::Manifest),
        |m| m.namespace = vec![0x23; 16],
        |m| m.repository = vec![0x34; 16],
        |m| m.seq = 8,
    ] {
        let mut m = manifest_body();
        edit(&mut m);
        assert_eq!(
            signing_input(&c.header, &m.encode_to_vec(), &sha),
            Err(ContainerError::BodyMismatch)
        );
    }
    assert_eq!(
        signing_input(&c.header, b"manifest body", &sha),
        Err(ContainerError::BodyMismatch)
    );
    // a seal: the seal input of its acceptance, at the header's sequence only
    let mut h = header(ObjectKind::Seal);
    h.flags = FLAG_SIGNED_TRAILER;
    let a = crate::wire::Acceptance {
        checkpoint_id: vec![0xC4; 16],
        seq: 7,
        signature: vec![0x30; 8],
        ..crate::wire::Acceptance::default()
    };
    assert_eq!(
        signing_input(&h, &a.encode_to_vec(), &sha).unwrap(),
        crate::manifest::seal_signing_input(&a)
    );
    let other = crate::wire::Acceptance { seq: 8, ..a };
    assert_eq!(
        signing_input(&h, &other.encode_to_vec(), &sha),
        Err(ContainerError::BodyMismatch)
    );
    // PRESERVE: any other kind keeps the generic context form
    let mut seg = header(ObjectKind::Segment);
    seg.flags = FLAG_SIGNED_TRAILER;
    assert!(
        signing_input(&seg, b"frames", &sha)
            .unwrap()
            .starts_with(SIGNING_CONTEXT)
    );
}

/// DENY: a malformed trailer (an unknown algorithm, a signature length that disagrees with `trailer_len`, a
/// `trailer_len` past the bytes), and a manifest or seal stored unsigned, are refused on decode.
#[test]
fn a_malformed_trailer_or_an_unsigned_manifest_is_refused_on_decode() {
    let (c, _) = signed_manifest();
    let good = encode(&c, &sha).unwrap();
    let sig_len = c.trailer.as_ref().unwrap().signature.len();
    let t0 = good.len() - 32 - 4 - sig_len - 36;
    let patch = |at: usize, v: &[u8]| {
        let mut b = good.clone();
        b[at..at + v.len()].copy_from_slice(v);
        let m = b.len() - 32;
        let d = sha(&b[..m]);
        b[m..].copy_from_slice(&d);
        b
    };
    assert_eq!(
        decode(&patch(t0, &[0, 2]), &sha),
        Err(ContainerError::UnknownSignatureAlg(2))
    );
    assert_eq!(
        decode(&patch(t0 + 34, &[0, 1]), &sha),
        Err(ContainerError::BadTrailer)
    );
    let end = good.len() - 36;
    assert_eq!(
        decode(&patch(end, &[0, 0, 0xFF, 0xFF]), &sha),
        Err(ContainerError::BadTrailer)
    );
    // an unsigned object relabelled as a manifest, then as a seal (CRC and digest re-sealed)
    let unsigned = encode(&plain(), &sha).unwrap();
    for kind in [2u8, 8] {
        let mut b = unsigned.clone();
        b[4] = kind;
        assert_eq!(
            decode(&reseal(b, 80), &sha),
            Err(ContainerError::TrailerRequired)
        );
    }
}
