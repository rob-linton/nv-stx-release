//! SEAM-24 §3.16 export package codec (S4.18 T5-1). ALLOW: a package written by the encoders decodes, its manifest
//! verifies under the anchor and lists every object, and each stored object checks against its entry. DENY: a backup
//! manifest's signature (or a seal's) over the same digest never verifies as an export manifest, nor an export
//! signature as a backup manifest (the owner's ruling Q5); another key, a flipped signature, a changed entry, a wrong
//! Merkle root, a short count and a tampered payload are `BAK_REPOSITORY_INTEGRITY`; an unknown body field, kind,
//! content mode or encryption is `BAK_SCHEMA_UNSUPPORTED`. CT-BAK-15/CT-BAK-29 (codec half): the package bytes carry
//! nothing but the logical fields. S4.18 T5-1b (T5-1d folded): multi-container objects (`t51d_*`): a three-part round
//! trip through an importer's chain, a T5-1-shape package, and the DENY cases of the part rules at verify and import.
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
        part: 0,
        parts: 0,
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
        part: o.part,
        parts: o.parts,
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

// ---- S4.18 T5-1b, T5-1d folded (the SEAM-24 owner's ruling of 22 November 2026 (a)-(f)) ----

/// The product's default engine inline bound B4 (`nv-stx-object-io` `DEFAULT_INLINE_MAX`, 16 KiB), the export bound
/// `min(960 KiB, B4)` of a product host.
const PRODUCT_OBJECT_MAX: usize = 16 * 1024;

/// A package signed by `kp` of `objects` (whole objects as [`object`] gives them), each cut under `object_max`: every
/// container its own `obj/<n>` and manifest entry.
fn cut_package(kp: &EcdsaKeyPair, objects: &[ExportObject], object_max: usize) -> Package {
    let s = scope();
    let header = encode_header(&s, &header_body()).unwrap();
    let (mut stored, mut entries, mut payload) = (Vec::new(), Vec::new(), 0u64);
    for o in objects {
        let meta = o.meta.clone().unwrap();
        payload += meta.size;
        let parts = cut_parts(meta.clone(), &o.frames.concat(), object_max).unwrap();
        assert_eq!(
            u32::try_from(parts.len()).unwrap(),
            part_count(&meta, object_max).unwrap()
        );
        for p in parts {
            let bytes = encode_object(&s, &p).unwrap();
            assert!(bytes.len() <= object_max, "{} > {object_max}", bytes.len());
            entries.push(PackageEntry {
                bucket_name: meta.bucket_name.clone(),
                size: u64::try_from(bytes.len()).unwrap(),
                sha256: sha256(&bytes),
                part: p.part,
                parts: p.parts,
            });
            stored.push(bytes);
        }
    }
    let body = manifest_body_of(&s, &header, &entries, payload)
        .unwrap()
        .encode_to_vec();
    let t = trailer(kp, &manifest_signing_input(&sha256(&body)));
    let manifest = encode_manifest(&s, body.clone(), t).unwrap();
    Package {
        header,
        objects: stored,
        manifest,
        body,
    }
}

/// An importer's read of `p` (the T5-2 flow): verify under the anchor, then every listed container checked, decoded and
/// fed to one [`PartChain`] in manifest order; each object's meta and its payload reassembled from its parts' frames.
fn import(
    p: &Package,
    manifest: &[u8],
    kp: &EcdsaKeyPair,
) -> Result<Vec<(ExportObjectMeta, Vec<u8>)>, BakError> {
    let v = verify_package(manifest, &p.header, &spki(kp))?;
    let (mut chain, mut out, mut open) = (PartChain::new(), Vec::new(), None);
    for (e, raw) in v.manifest.entries.iter().zip(&p.objects) {
        check_listed(&v.manifest, &e.path, raw)?;
        let o = decode_object(raw)?;
        if let Some(m) = &o.meta {
            open = Some((m.clone(), Vec::new()));
        }
        if let Some((_, buf)) = open.as_mut() {
            buf.extend(o.frames.concat());
        }
        if chain.push_listed(e, &o)? {
            out.push(open.take().unwrap());
        }
    }
    let (objects, bytes) = chain.finish()?;
    assert_eq!(
        (objects, bytes),
        (v.manifest.count, v.manifest.payload_bytes)
    );
    Ok(out)
}

/// (f) ALLOW: an object cut into exactly three parts beside a whole one round-trips: every container is within the
/// bound, part 0 alone carries the meta, the manifest lists four containers and counts two objects (and their payload
/// bytes, never the containers'), and the importer's reassembled payloads are byte-equal under the whole-object digest.
#[test]
fn t51d_allow_a_three_part_object_round_trips() {
    let kp = key();
    let big: Vec<u8> = (0..40_000u32).map(|i| (i % 251) as u8).collect();
    let three = object("three.bin", &big);
    assert_eq!(
        part_count(three.meta.as_ref().unwrap(), PRODUCT_OBJECT_MAX),
        Some(3)
    );
    let p = cut_package(&kp, &[three, object("a.png", b"hello")], PRODUCT_OBJECT_MAX);
    let m = ExportManifest::decode(p.body.as_slice()).unwrap();
    assert_eq!(m.entries.len(), 4);
    assert_eq!((m.count, m.payload_bytes), (2, 40_005));
    let shape: Vec<(u32, u32)> = m.entries.iter().map(|e| (e.part, e.parts)).collect();
    assert_eq!(shape, [(0, 3), (1, 3), (2, 3), (0, 0)]);
    let parts: Vec<ExportObject> = p
        .objects
        .iter()
        .map(|b| decode_object(b).unwrap())
        .collect();
    assert!(parts[0].meta.is_some() && parts[1].meta.is_none() && parts[2].meta.is_none());
    let got = import(&p, &p.manifest, &kp).unwrap();
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].1, big);
    assert_eq!(got[1].1, b"hello");
    // the Merkle root covers every container entry
    assert_eq!(
        merkle_root(&m.entries).unwrap().to_vec(),
        m.merkle_root,
        "root over the four entries"
    );
}

/// (f) ALLOW: a T5-1-shape package (no `part`/`parts` anywhere) still verifies and imports: every entry reads as part 0
/// of 1, the count is its entries, and its bodies are the T5-1 bytes (the absent fields add none).
#[test]
fn t51d_allow_a_t51_shape_package_verifies_and_imports() {
    let kp = key();
    let p = package(&kp);
    let m = ExportManifest::decode(p.body.as_slice()).unwrap();
    assert!(m.entries.iter().all(|e| e.part == 0 && e.parts == 0));
    let v = verify_package(&p.manifest, &p.header, &spki(&kp)).unwrap();
    assert!(
        v.manifest
            .entries
            .iter()
            .all(|e| (e.part, e.parts) == (0, 1))
    );
    assert_eq!(v.manifest.count, 2);
    let got = import(&p, &p.manifest, &kp).unwrap();
    assert_eq!(got[1].1, vec![0xA5; FRAME_MAX + 17]);
    // a T5-1 body re-encodes to its own bytes: parts 0 is absent on the wire
    let o = decode_object(&p.objects[0]).unwrap();
    let c = container::decode(&p.objects[0], &sha256).unwrap();
    assert_eq!(o.encode_to_vec(), c.body);
}

/// One change to a manifest's entries.
type EntriesChange = Box<dyn FnOnce(&mut Vec<ExportManifestEntry>)>;

/// A three-part package and its manifest re-signed with `f` applied to the entries and the Merkle root recomputed, so
/// only the part rule can refuse it.
fn reparted(
    kp: &EcdsaKeyPair,
    p: &Package,
    f: impl FnOnce(&mut Vec<ExportManifestEntry>),
) -> Vec<u8> {
    resigned(kp, p, |m| {
        f(&mut m.entries);
        for (n, e) in m.entries.iter_mut().enumerate() {
            e.path = object_path(u64::try_from(n).unwrap());
        }
        m.merkle_root = merkle_root(&m.entries).unwrap().to_vec();
    })
}

/// (b), (f) DENY at verify (the manifest's entries, `entry_objects`): a missing, reordered or duplicated part, a part
/// of one object interleaved with another's, a missing last part, and a `parts` above the derived bound are each
/// `BAK_REPOSITORY_INTEGRITY` (paths renumbered and the root recomputed, so only the part rule decides). PRESERVE: the
/// unchanged entries verify.
#[test]
fn t51d_deny_missing_reordered_duplicated_or_interleaved_parts_at_verify() {
    let kp = key();
    let a: Vec<u8> = vec![0x3A; 40_000];
    let b: Vec<u8> = vec![0x3B; 20_000];
    let p = cut_package(
        &kp,
        &[object("a.bin", &a), object("b.bin", &b)],
        PRODUCT_OBJECT_MAX,
    );
    let m = ExportManifest::decode(p.body.as_slice()).unwrap();
    let shape: Vec<(u32, u32)> = m.entries.iter().map(|e| (e.part, e.parts)).collect();
    assert_eq!(shape, [(0, 3), (1, 3), (2, 3), (0, 2), (1, 2)]);
    let cases: Vec<EntriesChange> = vec![
        // missing: part 1 of a
        Box::new(|e| {
            e.remove(1);
        }),
        // reordered: parts 1 and 2 of a
        Box::new(|e| e.swap(1, 2)),
        // duplicated: part 1 of a twice
        Box::new(|e| {
            let d = e[1].clone();
            e.insert(2, d);
        }),
        // interleaved: b's part 0 between a's parts
        Box::new(|e| {
            let b0 = e.remove(3);
            e.insert(1, b0);
        }),
        // b's last part missing
        Box::new(|e| {
            e.pop();
        }),
        // a part count above the derived bound
        Box::new(|e| e[4].parts = PARTS_MAX + 1),
    ];
    for f in cases {
        assert_eq!(
            code(verify_package(&reparted(&kp, &p, f), &p.header, &spki(&kp))),
            bak::BAK_REPOSITORY_INTEGRITY
        );
    }
    verify_package(&reparted(&kp, &p, |_| {}), &p.header, &spki(&kp)).unwrap();
    // the count is the objects: naming the containers is refused
    let containers = resigned(&kp, &p, |m| m.count = 5);
    assert_eq!(
        code(verify_package(&containers, &p.header, &spki(&kp))),
        bak::BAK_REPOSITORY_INTEGRITY
    );
}

/// (b), (f) DENY at import (the containers through [`PartChain`], whatever the entries say): bodies fed missing,
/// reordered, duplicated or interleaved, and a chain that ends inside an object, are `BAK_REPOSITORY_INTEGRITY`.
#[test]
fn t51d_deny_a_part_chain_out_of_order() {
    let s = PRODUCT_OBJECT_MAX;
    let cut = |key: &str, n: usize| {
        let o = object(key, &vec![0x4C; n]);
        cut_parts(o.meta.clone().unwrap(), &o.frames.concat(), s).unwrap()
    };
    let a = cut("a", 40_000);
    let b = cut("b", 20_000);
    assert_eq!((a.len(), b.len()), (3, 2));
    let run = |seq: Vec<&ExportObject>| {
        let mut c = PartChain::new();
        for o in seq {
            c.push(o)?;
        }
        c.finish()
    };
    let denied = [
        vec![&a[0], &a[2]],               // missing
        vec![&a[0], &a[2], &a[1]],        // reordered
        vec![&a[0], &a[1], &a[1], &a[2]], // duplicated
        vec![&a[0], &b[0], &a[1], &a[2]], // interleaved
        vec![&a[1], &a[2]],               // no part 0
        vec![&a[0], &a[1]],               // the last part missing
    ];
    for seq in denied {
        assert_eq!(code(run(seq)), bak::BAK_REPOSITORY_INTEGRITY);
    }
    // ALLOW: in order
    assert_eq!(
        run(vec![&a[0], &a[1], &a[2], &b[0], &b[1]]).unwrap(),
        (2, 60_000)
    );
}

/// (b), (f) DENY: meta on part 1, and a part 0 without meta, are `BAK_REPOSITORY_INTEGRITY` at decode (a container the
/// codec wrote directly, so only the body rule refuses it), and at the encoder.
#[test]
fn t51d_deny_meta_on_part_1_or_part_0_without_meta() {
    let o = object("a", &vec![0x4D; 40_000]);
    let mut parts = cut_parts(
        o.meta.clone().unwrap(),
        &o.frames.concat(),
        PRODUCT_OBJECT_MAX,
    )
    .unwrap();
    let mut meta_on_1 = parts[1].clone();
    meta_on_1.meta.clone_from(&parts[0].meta);
    let mut no_meta = parts.remove(0);
    no_meta.meta = None;
    for bad in [meta_on_1, no_meta] {
        let stored = raw(ObjectKind::ExportObject, bad.encode_to_vec(), None);
        assert_eq!(code(decode_object(&stored)), bak::BAK_REPOSITORY_INTEGRITY);
        assert_eq!(
            code(encode_object(&scope(), &bad)),
            bak::BAK_REPOSITORY_INTEGRITY
        );
    }
}

/// (b), (f) DENY: parts whose lengths do not sum to part 0's meta size (one byte short in the last part, one byte more
/// in a middle part), and parts of the right length whose reassembled payload is not the meta's digest.
#[test]
fn t51d_deny_a_part_length_sum_not_the_meta_size_or_a_bad_whole_digest() {
    let o = object("a", &vec![0x4E; 40_000]);
    let parts = cut_parts(
        o.meta.clone().unwrap(),
        &o.frames.concat(),
        PRODUCT_OBJECT_MAX,
    )
    .unwrap();
    let chain = |ps: &[ExportObject]| {
        let mut c = PartChain::new();
        for p in ps {
            c.push(p)?;
        }
        c.finish()
    };
    let mut short = parts.clone();
    short[2].frames.last_mut().unwrap().pop();
    let mut long = parts.clone();
    long[1].frames.last_mut().unwrap().push(0x4E);
    let mut flipped = parts.clone();
    flipped[1].frames[0][0] ^= 1;
    for bad in [short, long, flipped] {
        assert_eq!(code(chain(&bad)), bak::BAK_REPOSITORY_INTEGRITY);
    }
    chain(&parts).unwrap();
}

/// (d): the parts bound is derived (`1 + ceil(OBJECT_PAYLOAD_MAX / PART_PAYLOAD_MIN)`, the minimum part payload being a
/// frames-only part's at the smallest bound an export runs at) and holds: the worst-case meta's object of exactly
/// `OBJECT_PAYLOAD_MAX` bytes at the smallest bound part 0 can carry a byte at is cut within it, every container within
/// that bound; a body or entry naming more is refused, and an object over the cap is not cut.
#[test]
fn t51d_parts_bound_is_derived_and_refused_above() {
    assert_eq!(
        PARTS_MAX as usize,
        1 + OBJECT_PAYLOAD_MAX.div_ceil(PART_PAYLOAD_MIN)
    );
    // the smallest bound an export runs at: part 0 of the worst-case meta carries one byte
    let mut floor = 1;
    while part0_payload_max(floor) == 0 {
        floor += 1;
    }
    assert_eq!(part0_payload_max(floor - 1), 0);
    let worst = ExportObjectMeta {
        bucket_name: "b".repeat(R3_BUCKET_NAME_MAX),
        key: vec![b'k'; ObjectKey::MAX_BYTES],
        version_id: format!("1{}", "7".repeat(26)),
        size: u64::try_from(OBJECT_PAYLOAD_MAX).unwrap(),
        sha256: vec![0; 32],
        content_type: "c".repeat(R3_CONTENT_TYPE_MAX),
        user_metadata: (0..R3_USER_METADATA_MAX)
            .map(|_| ExportMetaPair {
                name: "n".into(),
                value: String::new(),
            })
            .collect(),
        ..ExportObjectMeta::default()
    };
    assert!(worst.encoded_len() <= META_MAX);
    let payload = vec![0x5A; OBJECT_PAYLOAD_MAX];
    let parts = cut_parts(worst.clone(), &payload, floor).unwrap();
    assert!(parts.len() <= PARTS_MAX as usize, "{} parts", parts.len());
    assert!(
        parts
            .iter()
            .all(|p| p.encoded_len() + CONTAINER_OVERHEAD <= floor)
    );
    // over the cap: never cut
    let mut over = worst;
    over.size += 1;
    assert_eq!(
        cut_parts(over, &vec![0x5A; OBJECT_PAYLOAD_MAX + 1], floor),
        None
    );
    // a body naming more parts than the bound
    let mut body = parts[1].clone();
    body.parts = PARTS_MAX + 1;
    let stored = raw(ObjectKind::ExportObject, body.encode_to_vec(), None);
    assert_eq!(code(decode_object(&stored)), bak::BAK_REPOSITORY_INTEGRITY);
}

/// (b), (d): across bounds (the product's 16 KiB, the fallback, the repository object bound and the floor's
/// neighbourhood), every cut container is within the bound, an object that fits one container keeps the T5-1 shape,
/// and the cut is exactly `part_count` containers. Regression (f): at the product bound an object of 3.8 to 16 KiB is
/// 1 or 2 containers.
#[test]
fn t51d_cut_parts_holds_every_container_to_the_bound() {
    let s = scope();
    for x in [PRODUCT_OBJECT_MAX, OBJECT_MAX_FALLBACK, 960 * 1024, 20_000] {
        for n in [0, 1, 3_841, 3_842, 16_383, 16_384, 70_000, 300_000] {
            let o = object("k", &vec![0x6E; n]);
            let meta = o.meta.clone().unwrap();
            let parts = cut_parts(meta.clone(), &o.frames.concat(), x).unwrap();
            assert_eq!(parts.len(), part_count(&meta, x).unwrap() as usize);
            for p in &parts {
                let stored = encode_object(&s, p).unwrap();
                assert!(stored.len() <= x, "{x}/{n}: {} > {x}", stored.len());
            }
            if parts.len() == 1 {
                assert_eq!((parts[0].part, parts[0].parts), (0, 0), "{x}/{n}");
            }
            if x == PRODUCT_OBJECT_MAX && (3_800..=16_384).contains(&n) {
                assert!((1..=2).contains(&parts.len()), "{n}: {} parts", parts.len());
            }
        }
    }
}

/// The stored kind-12 container of a manifest of `n` entries in the widest form under `object_max` (every field at its
/// widest value: the longest bucket name, sizes of `object_max`, the widest `part`/`parts`, u64 counts) with the
/// longest signature a trailer takes.
fn widest_manifest(n: usize, object_max: usize) -> Vec<u8> {
    let bucket = "b".repeat(R3_BUCKET_NAME_MAX);
    let s = scope();
    let entries = (0..n)
        .map(|i| ExportManifestEntry {
            path: object_path(u64::try_from(i).unwrap()),
            sha256: vec![0xAB; 32],
            size: u64::try_from(object_max).unwrap(),
            bucket_name: bucket.clone(),
            part: PARTS_MAX - 1,
            parts: PARTS_MAX,
        })
        .collect();
    let body = ExportManifest {
        export_id: s.export_id.as_bytes().to_vec(),
        tenant: s.tenant.as_bytes().to_vec(),
        namespace: s.namespace.as_bytes().to_vec(),
        header_sha256: vec![0xCD; 32],
        header_size: u64::try_from(object_max).unwrap(),
        entries,
        count: u64::MAX,
        payload_bytes: u64::MAX,
        merkle_root: vec![0xEF; 32],
        buckets: vec![bucket],
        skipped_delete_markers: u64::MAX,
    };
    encode_manifest(
        &s,
        body.encode_to_vec(),
        SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: [0x11; 32],
            signature: vec![0x30; container::SIGNATURE_MAX],
        },
    )
    .unwrap()
}

/// S4.18 T5-1b, the SEAM-24 owner's manifest-capacity ruling (a): `manifest_capacity` is derived from the manifest
/// encoder's constants and exact. Through the encoder itself (the oracle), a manifest of exactly `capacity` entries in
/// the widest form is stored within the bound and one more entry is over it, at the product's 16 KiB, the 128 KiB
/// bound, 20,000 bytes and the repository object bound. Pinned for the MINOR-LOG: 114 containers at 16 KiB, 952 at
/// 128 KiB.
#[test]
fn t51b_manifest_capacity_is_derived_and_exact() {
    for x in [PRODUCT_OBJECT_MAX, OBJECT_MAX_FALLBACK, 20_000, 960 * 1024] {
        let cap = manifest_capacity(x);
        assert!(cap > 0, "{x}");
        let at = widest_manifest(cap, x);
        assert!(at.len() <= x, "{x}: {cap} entries are {} bytes", at.len());
        let over = widest_manifest(cap + 1, x);
        assert!(
            over.len() > x,
            "{x}: {} entries are {} bytes",
            cap + 1,
            over.len()
        );
    }
    // a longer bucket list leaves fewer entries; a bound the empty manifest does not fit lists none
    assert!(
        manifest_capacity_with(PRODUCT_OBJECT_MAX, 10 * field_len(R3_BUCKET_NAME_MAX))
            < manifest_capacity(PRODUCT_OBJECT_MAX)
    );
    assert_eq!(manifest_capacity(256), 0);
    assert_eq!(
        (manifest_capacity(16 * 1024), manifest_capacity(128 * 1024)),
        (114, 952)
    );
}
