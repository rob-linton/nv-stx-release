//! SEAM-24 §3.16 export package codec (S4.18 T5-1). ALLOW: a package written by the encoders decodes, its manifest
//! verifies under the anchor and lists every object, and each stored object checks against its entry. DENY: a backup
//! manifest's signature (or a seal's) over the same digest never verifies as an export manifest, nor an export
//! signature as a backup manifest (the owner's ruling Q5); another key, a flipped signature, a changed entry, a wrong
//! Merkle root, a short count and a tampered payload are `BAK_REPOSITORY_INTEGRITY`; an unknown body field, kind,
//! content mode or encryption is `BAK_SCHEMA_UNSUPPORTED`. CT-BAK-15/CT-BAK-29 (codec half): the package bytes carry
//! nothing but the logical fields.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_errors::bak;

use super::*;
use crate::container::{SIG_ALG_ECDSA_P256_SHA256, SignedTrailer};
use crate::verify::P256_SPKI_PREFIX;

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

fn trailer(kp: &EcdsaKeyPair, input: &[u8]) -> SignedTrailer {
    SignedTrailer {
        alg: SIG_ALG_ECDSA_P256_SHA256,
        signer_spki_sha256: sha256(&spki(kp)),
        signature: kp
            .sign(&SystemRandom::new(), input)
            .unwrap()
            .as_ref()
            .to_vec(),
    }
}

fn scope() -> PackageScope {
    PackageScope {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        export_id: ExportId::from_bytes([0x84; 16]).unwrap(),
        seq: 3,
    }
}

fn header_body() -> ExportHeader {
    ExportHeader {
        export_id: vec![0x84; 16],
        tenant: vec![0x11; 16],
        namespace: vec![0x22; 16],
        profile_id: vec![0x0D; 16],
        profile_version: 1,
        trust_class: TRUST_CLASS_TRUSTED_INFRASTRUCTURE,
        provenance: Some(ExportProvenance {
            checkpoint_id: vec![0xC9; 16],
            seq: 3,
            barrier_ts: 100,
            snapshot_ts: 200,
        }),
        scope: Some(ExportScope {
            buckets: Vec::new(),
            versions: VERSIONS_CURRENT,
        }),
        content_mode: CONTENT_MODE_LOGICAL,
        export_encryption: EXPORT_ENCRYPTION_NONE,
        writer: Some(ExportWriter {
            provider_release: vec![0x5A; 32],
            node: vec![0x6B; 16],
        }),
    }
}

fn object(key: &str, payload: &[u8]) -> ExportObject {
    ExportObject {
        meta: Some(ExportObjectMeta {
            bucket_name: "photos".into(),
            key: key.as_bytes().to_vec(),
            version_id: "null".into(),
            size: u64::try_from(payload.len()).unwrap(),
            sha256: sha256(payload).to_vec(),
            content_type: "image/png".into(),
            user_metadata: vec![ExportMetaPair {
                name: "colour".into(),
                value: "blue".into(),
            }],
            ..ExportObjectMeta::default()
        }),
        frames: frames_of(payload),
    }
}

/// A whole package signed by `kp`: the header, two objects (one over a frame), the manifest and its body.
struct Package {
    header: Vec<u8>,
    objects: Vec<Vec<u8>>,
    manifest: Vec<u8>,
    body: Vec<u8>,
}

fn package(kp: &EcdsaKeyPair) -> Package {
    let s = scope();
    let header = encode_header(&s, &header_body()).unwrap();
    let big = vec![0xA5; FRAME_MAX + 17];
    let mut b = object("b.png", &big);
    b.meta.as_mut().unwrap().bucket_name = "logs".into();
    let objects = vec![
        encode_object(&s, &object("a.png", b"hello")).unwrap(),
        encode_object(&s, &b).unwrap(),
    ];
    let listed: Vec<(String, u64, [u8; 32])> = ["photos", "logs"]
        .iter()
        .zip(&objects)
        .map(|(b, o)| ((*b).to_string(), u64::try_from(o.len()).unwrap(), sha256(o)))
        .collect();
    let m = manifest_body(&s, &header, &listed, 5 + u64::try_from(big.len()).unwrap()).unwrap();
    let body = m.encode_to_vec();
    let t = trailer(kp, &manifest_signing_input(&sha256(&body)));
    let manifest = encode_manifest(&s, body.clone(), t).unwrap();
    Package {
        header,
        objects,
        manifest,
        body,
    }
}

fn code(r: Result<impl core::fmt::Debug, BakError>) -> nv_stx_errors::ErrorCode {
    r.expect_err("refused").code()
}

#[test]
fn allow_a_package_round_trips_and_its_manifest_verifies_under_the_anchor() {
    let kp = key();
    let p = package(&kp);
    assert_eq!(decode_header(&p.header).unwrap(), header_body());
    let o = decode_object(&p.objects[1]).unwrap();
    assert_eq!(o.frames.len(), 2);
    assert_eq!(o.frames.concat(), vec![0xA5; FRAME_MAX + 17]);
    let pkg = verify_package(&p.manifest, &p.header, &spki(&kp)).unwrap();
    let v = pkg.manifest.clone();
    assert_eq!(v.export_id, scope().export_id);
    assert_eq!(v.count, 2);
    assert_eq!(v.entries[0].path, "obj/0000000000000000.xo");
    assert_eq!(v.entries[1].path, object_path(1));
    assert_eq!(v.entries[0].bucket_name, "photos");
    assert_eq!(v.entries[1].bucket_name, "logs");
    assert_eq!(v.buckets, vec!["logs".to_string(), "photos".to_string()]);
    // the header facts the signed manifest binds
    assert_eq!(pkg.header.export_id, scope().export_id);
    assert_eq!(pkg.header.tenant, scope().tenant);
    assert_eq!(pkg.header.namespace, scope().namespace);
    assert_eq!(pkg.header.trust_class, TRUST_CLASS_TRUSTED_INFRASTRUCTURE);
    assert_eq!(pkg.header.checkpoint_id, [0xC9; 16]);
    assert_eq!(
        (
            pkg.header.seq,
            pkg.header.barrier_ts,
            pkg.header.snapshot_ts
        ),
        (3, 100, 200)
    );
    assert_eq!(pkg.header.header, header_body());
    assert_eq!(v.digest, sha256(&p.body));
    check_listed(&v, HEADER_PATH, &p.header).unwrap();
    for (n, o) in p.objects.iter().enumerate() {
        check_listed(&v, &object_path(u64::try_from(n).unwrap()), o).unwrap();
    }
    // DENY: another object's bytes at a listed path
    assert_eq!(
        code(check_listed(&v, &object_path(0), &p.objects[1])),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

#[test]
fn deny_backup_manifest_and_seal_signatures_never_verify_as_an_export_manifest() {
    let kp = key();
    let p = package(&kp);
    let digest = sha256(&p.body);
    // the backup manifest's tag over the same digest, and the seal's tag over the same bytes
    for input in [
        crate::manifest::manifest_signing_input(&digest),
        [crate::manifest::SEAL_PREFIX, digest.as_slice()].concat(),
    ] {
        let forged = encode_manifest(&scope(), p.body.clone(), trailer(&kp, &input)).unwrap();
        assert_eq!(
            code(verify_manifest(&forged, &spki(&kp))),
            bak::BAK_REPOSITORY_INTEGRITY
        );
    }
}

#[test]
fn deny_an_export_signature_never_verifies_as_a_backup_manifest() {
    use crate::container::{Container, ContainerHeader};
    let kp = key();
    let m = crate::wire::Manifest {
        repository: vec![0x84; 16],
        checkpoint_id: vec![0xC9; 16],
        seq: 3,
        kind: 1,
        tenant: vec![0x11; 16],
        namespace: vec![0x22; 16],
        ..crate::wire::Manifest::default()
    };
    let commitment = crate::manifest::commitment(&crate::manifest::strip(&m), &sha256);
    let h = ContainerHeader {
        kind: ObjectKind::Manifest,
        flags: container::FLAG_SIGNED_TRAILER,
        tenant: scope().tenant,
        namespace: scope().namespace,
        subject: Id128::from_bytes([0x84; 16]).unwrap(),
        checkpoint_seq: 3,
        encryption_code: container::ENCRYPTION_NONE,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let stored = |input: &[u8]| {
        container::encode(
            &Container {
                header: h.clone(),
                body: m.encode_to_vec(),
                trailer: Some(trailer(&kp, input)),
            },
            &sha256,
        )
        .unwrap()
    };
    let anchor = TrustAnchor::from_spki_der(&spki(&kp)).unwrap();
    // PRESERVE: the backup tag verifies
    verify::verify_object(
        &stored(&crate::manifest::manifest_signing_input(&commitment)),
        &anchor,
        &AwsLc,
    )
    .unwrap();
    // DENY: the export tag over the same commitment does not
    assert_eq!(
        verify::verify_object(
            &stored(&manifest_signing_input(&commitment)),
            &anchor,
            &AwsLc
        ),
        Err(verify::Refused::BadSignature)
    );
}

#[test]
fn deny_another_key_a_flipped_signature_and_a_bad_anchor() {
    let kp = key();
    let p = package(&kp);
    assert_eq!(
        code(verify_manifest(&p.manifest, &spki(&key()))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    // a key that names the anchor but is not it
    let other = key();
    let mut t = trailer(&other, &manifest_signing_input(&sha256(&p.body)));
    t.signer_spki_sha256 = sha256(&spki(&kp));
    let forged = encode_manifest(&scope(), p.body.clone(), t).unwrap();
    assert_eq!(
        code(verify_manifest(&forged, &spki(&kp))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    assert_eq!(
        code(verify_manifest(&p.manifest, b"not a key")),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

/// The manifest of `p` with its body changed by `f`, re-signed by `kp` (so only the changed rule can refuse it).
fn resigned(kp: &EcdsaKeyPair, p: &Package, f: impl FnOnce(&mut ExportManifest)) -> Vec<u8> {
    let mut m = ExportManifest::decode(p.body.as_slice()).unwrap();
    f(&mut m);
    let body = m.encode_to_vec();
    let t = trailer(kp, &manifest_signing_input(&sha256(&body)));
    encode_manifest(&scope(), body, t).unwrap()
}

/// One change to a manifest body.
type Change = Box<dyn FnOnce(&mut ExportManifest)>;

#[test]
fn deny_a_changed_entry_root_count_or_path() {
    let kp = key();
    let p = package(&kp);
    let cases: Vec<Change> = vec![
        Box::new(|m| m.entries[0].sha256 = vec![0; 32]),
        Box::new(|m| m.merkle_root = vec![0; 32]),
        Box::new(|m| m.count = 3),
        Box::new(|m| {
            m.entries.pop();
        }),
        Box::new(|m| m.entries[1].path = object_path(7)),
        Box::new(|m| m.entries[0].sha256 = vec![0; 31]),
        // the bucket list: unsorted, duplicated, missing an entry's bucket, naming a bucket no entry has
        Box::new(|m| m.buckets.reverse()),
        Box::new(|m| m.buckets.insert(0, "logs".into())),
        Box::new(|m| {
            m.buckets.remove(0);
        }),
        Box::new(|m| m.buckets.push("zzz".into())),
        Box::new(|m| m.buckets.push(String::new())),
    ];
    for f in cases {
        assert_eq!(
            code(verify_manifest(&resigned(&kp, &p, f), &spki(&kp))),
            bak::BAK_REPOSITORY_INTEGRITY
        );
    }
    // PRESERVE: the unchanged body re-signed verifies
    verify_manifest(&resigned(&kp, &p, |_| {}), &spki(&kp)).unwrap();
}

/// The header the signed manifest commits to (`header_sha256`): one flipped header byte, another export's header and
/// a header of the same export with another body are each refused before the header is read; the matching pair
/// verifies.
#[test]
fn deny_a_flipped_or_swapped_header_allow_the_matching_pair() {
    let kp = key();
    let p = package(&kp);
    // DENY: one flipped byte (in the body, past the container header) of the stored kind-10 container
    for at in [0, p.header.len() / 2, p.header.len() - 1] {
        let mut flipped = p.header.clone();
        flipped[at] ^= 0x01;
        assert_eq!(
            code(verify_package(&p.manifest, &flipped, &spki(&kp))),
            bak::BAK_REPOSITORY_INTEGRITY
        );
    }
    // DENY: a valid header of another export (swapped in from its package)
    let mut other = scope();
    other.export_id = ExportId::from_bytes([0x85; 16]).unwrap();
    let mut h = header_body();
    h.export_id = vec![0x85; 16];
    let swapped = encode_header(&other, &h).unwrap();
    decode_header(&swapped).unwrap();
    assert_eq!(
        code(verify_package(&p.manifest, &swapped, &spki(&kp))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    // DENY: a valid header of the same export with another body (another snapshot)
    let mut h = header_body();
    h.provenance.as_mut().unwrap().snapshot_ts = 201;
    let resnapped = encode_header(&scope(), &h).unwrap();
    assert_eq!(
        code(verify_package(&p.manifest, &resnapped, &spki(&kp))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    // DENY: a manifest signed over a header naming another export (the digest matches, the scope does not)
    let manifest = resigned(&kp, &p, |m| {
        m.header_sha256 = sha256(&swapped).to_vec();
        m.header_size = u64::try_from(swapped.len()).unwrap();
    });
    assert_eq!(
        code(verify_package(&manifest, &swapped, &spki(&kp))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
    // ALLOW: the matching pair
    let v = verify_package(&p.manifest, &p.header, &spki(&kp)).unwrap();
    assert_eq!(v.header.export_id, scope().export_id);
    assert_eq!(
        v.manifest.header,
        (sha256(&p.header), u64::try_from(p.header.len()).unwrap())
    );
}

#[test]
fn deny_a_tampered_payload_or_a_short_frame_list() {
    let s = scope();
    let mut o = object("a.png", b"hello");
    o.frames = vec![b"hellO".to_vec()];
    // the encoder refuses what the decoder refuses
    assert_eq!(code(encode_object(&s, &o)), bak::BAK_REPOSITORY_INTEGRITY);
    let mut o = object("a.png", b"hello");
    o.frames.clear();
    assert_eq!(code(encode_object(&s, &o)), bak::BAK_REPOSITORY_INTEGRITY);
}

/// A kind-`kind` container of `body` with no trailer, written by the container codec directly (no body check).
fn raw(kind: ObjectKind, body: Vec<u8>, encryption: Option<u16>) -> Vec<u8> {
    let mut h = header_of(kind, &scope(), false).unwrap();
    if let Some(e) = encryption {
        h.encryption_code = e;
        h.flags |= container::FLAG_BODY_ENCRYPTED;
        h.ext.push(container::Tlv {
            ty: container::TLV_BACKUP_DEK_ENVELOPE,
            value: vec![1],
        });
    }
    container::encode(
        &Container {
            header: h,
            body,
            trailer: None,
        },
        &sha256,
    )
    .unwrap()
}

/// `b` with its `object_kind` byte set to `kind`, its header CRC and object digest recomputed (only the kind changes).
fn rekind(mut b: Vec<u8>, kind: u8) -> Vec<u8> {
    b[4] = kind;
    let hl = usize::from(u16::from_be_bytes([b[8], b[9]]));
    let crc = nv_stx_format::crc32c::crc32c(&b[..hl - 4]);
    b[hl - 4..hl].copy_from_slice(&crc.to_be_bytes());
    let n = b.len() - 32;
    let d = sha256(&b[..n]);
    b[n..].copy_from_slice(&d);
    b
}

#[test]
fn deny_an_unknown_field_kind_mode_or_encryption_as_schema_unsupported() {
    let unsupported = bak::BAK_SCHEMA_UNSUPPORTED;
    // an unknown body field (tag 99, varint 1), dropped by the decode
    let mut body = header_body().encode_to_vec();
    body.extend_from_slice(&[0x98, 0x06, 0x01]);
    assert_eq!(
        code(decode_header(&raw(ObjectKind::ExportHeader, body, None))),
        unsupported
    );
    let mut h = header_body();
    h.content_mode = 2;
    assert_eq!(
        code(decode_header(&raw(
            ObjectKind::ExportHeader,
            h.encode_to_vec(),
            None
        ))),
        unsupported
    );
    let mut h = header_body();
    h.export_encryption = 0x0203;
    assert_eq!(
        code(decode_header(&raw(
            ObjectKind::ExportHeader,
            h.encode_to_vec(),
            None
        ))),
        unsupported
    );
    // an encrypted container (the confidential layer's), never read as none
    assert_eq!(
        code(decode_header(&raw(
            ObjectKind::ExportHeader,
            header_body().encode_to_vec(),
            Some(container::ENCRYPTION_AES_256_GCM_SEG_V1)
        ))),
        unsupported
    );
    // an object kind byte this build does not know (the container's CRC and digest recomputed, so only the kind
    // decides; 13 is EnvelopePart since main's e-2, so 14 is the first unknown)
    let b = rekind(
        raw(
            ObjectKind::ExportHeader,
            header_body().encode_to_vec(),
            None,
        ),
        14,
    );
    assert_eq!(code(decode_header(&b)), unsupported);
    // PRESERVE: a known kind in the wrong place is integrity, not schema
    let p = package(&key());
    assert_eq!(
        code(decode_header(&p.objects[0])),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

#[test]
fn deny_an_unsigned_export_manifest() {
    let p = package(&key());
    // the manifest body in an unsigned container whose kind byte says 12: the container refuses it (no trailer)
    let unsigned = rekind(raw(ObjectKind::ExportHeader, p.body, None), 12);
    assert_eq!(
        code(verify_manifest(&unsigned, &spki(&key()))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

#[test]
fn deny_a_header_naming_another_scope() {
    let mut h = header_body();
    h.namespace = vec![0x23; 16];
    assert_eq!(
        code(encode_header(&scope(), &h)),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

/// CT-BAK-15, CT-BAK-29 (codec half): the stored package objects carry the logical fields and the payload only, no
/// field holding a record, envelope, key reference or RecordId exists in any body (every field is listed here).
#[test]
fn ct_bak_29_package_bodies_hold_only_logical_fields() {
    let p = package(&key());
    let o = decode_object(&p.objects[0]).unwrap();
    // a full re-encode of only the listed logical fields gives the stored body: there is nothing else in it
    let m = o.meta.clone().unwrap();
    let rebuilt = ExportObject {
        meta: Some(ExportObjectMeta {
            bucket_name: m.bucket_name,
            key: m.key,
            version_id: m.version_id,
            size: m.size,
            sha256: m.sha256,
            content_type: m.content_type,
            user_metadata: m.user_metadata,
            tags: m.tags,
            rich_metadata: m.rich_metadata,
            acl_descriptor_export: m.acl_descriptor_export,
            retention_info: m.retention_info,
        }),
        frames: o.frames.clone(),
    };
    assert_eq!(rebuilt, o);
    // the container header names the export, never a repository's encryption envelope
    let c = container::decode(&p.objects[0], &sha256).unwrap();
    assert!(c.header.ext.is_empty());
    assert_eq!(c.header.encryption_code, container::ENCRYPTION_NONE);
}

#[test]
fn paths_and_root() {
    assert_eq!(object_path(0x1f), "obj/000000000000001f.xo");
    assert_eq!(object_number("obj/000000000000001f.xo"), Some(0x1f));
    assert_eq!(object_number("obj/000000000000001F.xo"), None);
    assert_eq!(object_number("obj/1f.xo"), None);
    assert!(is_package_path(HEADER_PATH) && is_package_path(MANIFEST_PATH));
    assert!(!is_package_path("../manifest"));
    let id = scope().export_id;
    assert_eq!(export_root_in("", id), format!("nvstx-exp/v1/{id}/"));
    assert_eq!(export_root_in("a/b", id), format!("a/b/nvstx-exp/v1/{id}/"));
    assert_eq!(
        export_root("bk", "a/b", id),
        format!("bk/a/b/nvstx-exp/v1/{id}/")
    );
    assert_eq!(export_root("bk", "", id), format!("bk/nvstx-exp/v1/{id}/"));
}

/// S4.18 T5-1b: manifest field 11 (`skipped_delete_markers`). ALLOW: a manifest carrying a count verifies under the
/// anchor and is read back with it (one byte form), encoded last as tag 11. A count of 0 is not encoded (proto3), so a
/// T5-1 manifest body decodes and re-encodes to the same bytes.
#[test]
fn t51b_manifest_field_11_round_trips_and_zero_is_not_encoded() {
    let kp = key();
    let p = package(&kp);
    let m = ExportManifest::decode(p.body.as_slice()).unwrap();
    assert_eq!(m.skipped_delete_markers, 0);
    // proto3: a zero count adds no bytes, so the T5-1 body is exactly what it was
    assert_eq!(m.encode_to_vec(), p.body);
    let counted = resigned(&kp, &p, |m| m.skipped_delete_markers = 3);
    let v = verify_package(&counted, &p.header, &spki(&kp)).unwrap();
    assert_eq!(v.manifest.count, 2);
    let c = crate::container::decode(&counted, &sha256).unwrap();
    let back = ExportManifest::decode(c.body.as_slice()).unwrap();
    assert_eq!(back.skipped_delete_markers, 3);
    // the field is tag 11, varint: key byte 0x58 then the count
    assert!(c.body.ends_with(&[0x58, 3]));
}
