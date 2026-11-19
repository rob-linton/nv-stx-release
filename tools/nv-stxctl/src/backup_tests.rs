//! `backup verify-object` (S4.18): one allow test (a manifest signed by the trust anchor verifies, offline, through
//! the verb) and the deny cases the brief names: a bad signature, the wrong anchor and a missing trailer, each refused
//! with `BAK_REPOSITORY_INTEGRITY` and exit 14; plus the usage refusals (no anchor, an anchor that is not P-256).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_backup::container::{
    ContainerHeader, ENCRYPTION_NONE, FLAG_SIGNED_TRAILER, SIG_ALG_ECDSA_P256_SHA256, SignedTrailer,
};
use nv_stx_types::id::{Id128, NamespaceId, TenantId};

const EXIT_INTEGRITY: u8 = 14;

fn key() -> EcdsaKeyPair {
    EcdsaKeyPair::generate(&ECDSA_P256_SHA256_ASN1_SIGNING).unwrap()
}

fn spki_der(kp: &EcdsaKeyPair) -> Vec<u8> {
    let mut der = P256_SPKI_PREFIX.to_vec();
    der.extend_from_slice(kp.public_key().as_ref());
    der
}

/// The `PUBLIC KEY` PEM of `der` (base64 with a 64-column wrap, as openssl writes it).
fn pem(der: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut b64 = String::new();
    for ch in der.chunks(3) {
        let n = (u32::from(ch[0]) << 16)
            | (u32::from(*ch.get(1).unwrap_or(&0)) << 8)
            | u32::from(*ch.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= ch.len() {
                b64.push(A[((n >> (18 - 6 * i)) & 63) as usize] as char);
            } else {
                b64.push('=');
            }
        }
    }
    let mut out = String::from("-----BEGIN PUBLIC KEY-----\n");
    for line in b64.as_bytes().chunks(64) {
        out.push_str(core::str::from_utf8(line).unwrap());
        out.push('\n');
    }
    out.push_str("-----END PUBLIC KEY-----\n");
    out
}

fn anchor(kp: &EcdsaKeyPair) -> Anchor {
    Anchor::from_pem(pem(&spki_der(kp)).as_bytes()).unwrap()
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

/// The body of a signed `kind` (S4.18 T2-1d-3a: a manifest or seal signs its domain-tagged input, so its body is the
/// canonical protobuf the signer decodes), written out by field from `schemas/rpc/bak/recovery.v1.proto`: a manifest
/// (repository 1, checkpoint_id 2, seq 3, kind 4, tenant 7, namespace 8) naming the test header's scope and seq 9, and
/// a seal's acceptance (checkpoint_id 1, seq 2).
fn body_of(kind: ObjectKind) -> Vec<u8> {
    let field = |tag: u8, v: &[u8]| [&[tag, 16][..], v].concat();
    match kind {
        ObjectKind::Manifest => [
            field(0x0a, &[0x33; 16]),
            field(0x12, &[0xC9; 16]),
            vec![0x18, 9, 0x20, 1],
            field(0x3a, &[0x11; 16]),
            field(0x42, &[0x22; 16]),
        ]
        .concat(),
        ObjectKind::Seal => [field(0x0a, &[0xC9; 16]), vec![0x10, 9]].concat(),
        _ => b"manifest body".to_vec(),
    }
}

/// A container of `kind` signed by `signer`, its trailer naming `named` (the signer's own SPKI unless a test forges it).
fn signed(kind: ObjectKind, signer: &EcdsaKeyPair, named: &[u8]) -> Container {
    let h = header(kind, FLAG_SIGNED_TRAILER);
    let body = body_of(kind);
    let input = container::signing_input(&h, &body, &sha256).unwrap();
    let sig = signer
        .sign(&aws_lc_rs::rand::SystemRandom::new(), &input)
        .unwrap();
    Container {
        header: h,
        body,
        trailer: Some(SignedTrailer {
            alg: SIG_ALG_ECDSA_P256_SHA256,
            signer_spki_sha256: sha256(named),
            signature: sig.as_ref().to_vec(),
        }),
    }
}

fn bytes(c: &Container) -> Vec<u8> {
    container::encode(c, &sha256).unwrap()
}

/// CRC32C (Castagnoli, reflected), bitwise: harness code to forge a header the encoder refuses to write.
fn crc32c(b: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &x in b {
        crc ^= u32::from(x);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0x82F6_3B78
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

/// Writes `files` into a fresh directory and runs the verb with `args` (`{dir}` replaced by the directory).
fn run(files: &[(&str, &[u8])], args: &[&str]) -> (u8, String, String) {
    static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("nvstx-ctl-bak-{}-{n}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (name, b) in files {
        std::fs::write(dir.join(name), b).unwrap();
    }
    let d = dir.to_str().unwrap().to_owned();
    let owned: Vec<String> = args.iter().map(|a| a.replace("{dir}", &d)).collect();
    let mut argv = vec!["backup", "verify-object"];
    argv.extend(owned.iter().map(String::as_str));
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let rc = cli(&argv, &mut out, &mut err);
    std::fs::remove_dir_all(&dir).unwrap();
    (
        rc,
        String::from_utf8(out).unwrap(),
        String::from_utf8(err).unwrap(),
    )
}

/// ALLOW: a manifest and a seal signed by the operator's key verify against that key as the trust anchor, through the
/// verb (exit 0, `verified: true`, `signed: true`); an unsigned segment (a kind with no trailer) verifies as unsigned.
#[test]
fn s418_a_manifest_signed_by_the_trust_anchor_verifies() {
    let op = key();
    let der = spki_der(&op);
    let anchor_pem = pem(&der);
    for kind in [ObjectKind::Manifest, ObjectKind::Seal] {
        let obj = bytes(&signed(kind, &op, &der));
        let (rc, out, err) = run(
            &[("obj", &obj), ("anchor.pem", anchor_pem.as_bytes())],
            &[
                "{dir}/obj",
                "--trust-anchor",
                "{dir}/anchor.pem",
                "--output",
                "json",
            ],
        );
        assert_eq!(rc, 0, "{kind:?}: {err}");
        let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["verified"], true);
        assert_eq!(v["signed"], true);
        assert_eq!(v["kind"], kind_name(kind));
        assert_eq!(v["checkpoint_seq"], "9");
    }
    let seg = Container {
        header: header(ObjectKind::Segment, 0),
        body: vec![7; 12],
        trailer: None,
    };
    let v = verify_object(&bytes(&seg), &anchor(&op)).unwrap();
    assert!(!v.signed);
    assert_eq!(v.kind, ObjectKind::Segment);
}

/// DENY: a bad signature, the wrong anchor and a missing trailer are each refused with BAK_REPOSITORY_INTEGRITY
/// (exit 14). The bad-signature cases include an object signed by another key whose trailer names the anchor's digest:
/// the anchor is the only key that is ever trusted, never a key the object names or carries.
#[test]
fn s418_a_bad_signature_wrong_anchor_or_missing_trailer_is_refused() {
    let op = key();
    let other = key();
    let der = spki_der(&op);
    let a = anchor(&op);

    // bad signature: one signature byte flipped (the object digest re-sealed over it by the encoder)
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    let t = c.trailer.as_mut().unwrap();
    let last = t.signature.len() - 1;
    t.signature[last] ^= 0x01;
    assert_eq!(verify_object(&bytes(&c), &a), Err(Refused::BadSignature));
    // bad signature: signed by another key, naming the anchor's digest
    let forged = signed(ObjectKind::Seal, &other, &der);
    assert_eq!(
        verify_object(&bytes(&forged), &a),
        Err(Refused::BadSignature)
    );
    // bad signature: the body changed after signing (the digest re-sealed, the signature kept)
    // (a byte of the checkpoint id, so the body stays a canonical manifest in scope)
    let mut c = signed(ObjectKind::Manifest, &op, &der);
    c.body[20] ^= 0x01;
    assert_eq!(verify_object(&bytes(&c), &a), Err(Refused::BadSignature));

    // wrong anchor: a correct signature by a key that is not the trust anchor
    let theirs = signed(ObjectKind::Manifest, &other, &spki_der(&other));
    assert_eq!(
        verify_object(&bytes(&theirs), &a),
        Err(Refused::NotTheAnchor)
    );

    // missing trailer (a): the trailer cut off, flag kept, digest re-sealed
    let full = bytes(&signed(ObjectKind::Manifest, &op, &der));
    let sig_len = signed(ObjectKind::Manifest, &op, &der)
        .trailer
        .unwrap()
        .signature
        .len();
    let cut = full.len() - 32 - (40 + sig_len);
    let mut stripped = full[..cut].to_vec();
    stripped.extend_from_slice(&sha256(&stripped));
    assert!(matches!(
        verify_object(&stripped, &a),
        Err(Refused::Container(_))
    ));
    // missing trailer (b): a manifest with the flag cleared, its CRC and digest forged to match
    let plain = bytes(&Container {
        header: header(ObjectKind::Repository, 0),
        body: b"manifest body".to_vec(),
        trailer: None,
    });
    let hl = usize::from(u16::from_be_bytes([plain[8], plain[9]]));
    let mut forged = plain[..plain.len() - 32].to_vec();
    forged[4] = ObjectKind::Manifest as u8;
    let crc = crc32c(&forged[..hl - 4]);
    forged[hl - 4..hl].copy_from_slice(&crc.to_be_bytes());
    forged.extend_from_slice(&sha256(&forged));
    assert_eq!(
        verify_object(&forged, &a),
        Err(Refused::Container(ContainerError::TrailerRequired))
    );

    // through the verb: each refusal is BAK_REPOSITORY_INTEGRITY, exit 14, nothing on stdout but the JSON verdict
    let anchor_pem = pem(&der);
    for obj in [
        bytes(&forged_sig(&op, &der)),
        bytes(&theirs),
        forged.clone(),
    ] {
        let (rc, out, err) = run(
            &[("obj", &obj), ("anchor.pem", anchor_pem.as_bytes())],
            &[
                "{dir}/obj",
                "--trust-anchor",
                "{dir}/anchor.pem",
                "--output",
                "json",
            ],
        );
        assert_eq!(rc, EXIT_INTEGRITY, "{err}");
        assert!(err.contains("BAK_REPOSITORY_INTEGRITY"), "{err}");
        let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
        assert_eq!(v["verified"], false);
        assert_eq!(v["code"], "BAK_REPOSITORY_INTEGRITY");
    }
}

fn forged_sig(op: &EcdsaKeyPair, der: &[u8]) -> Container {
    let mut c = signed(ObjectKind::Seal, op, der);
    c.trailer.as_mut().unwrap().signature[8] ^= 0x40;
    c
}

/// No anchor, an unreadable anchor, or an anchor that is not one P-256 PUBLIC KEY is a usage error (exit 2), never a
/// pass: there is no trust-on-first-use fallback.
#[test]
fn s418_a_missing_or_non_p256_anchor_is_a_usage_error() {
    let op = key();
    let der = spki_der(&op);
    let obj = bytes(&signed(ObjectKind::Manifest, &op, &der));
    let (rc, out, err) = run(&[("obj", &obj)], &["{dir}/obj"]);
    assert_eq!(rc, EXIT_USAGE, "{err}");
    assert!(out.is_empty());
    let (rc, _, _) = run(
        &[("obj", &obj)],
        &["{dir}/obj", "--trust-anchor", "{dir}/absent.pem"],
    );
    assert_eq!(rc, EXIT_USAGE);
    // a P-256 point under another algorithm OID (one byte of the id-ecPublicKey OID changed)
    let mut bad = der.clone();
    bad[12] ^= 0x01;
    let p = pem(&bad);
    let (rc, _, err) = run(
        &[("obj", &obj), ("a.pem", p.as_bytes())],
        &["{dir}/obj", "--trust-anchor", "{dir}/a.pem"],
    );
    assert_eq!(rc, EXIT_USAGE, "{err}");
    assert!(Anchor::from_pem(b"not a pem").is_err());
    assert!(Anchor::from_pem(pem(&der[..90]).as_bytes()).is_err());
    assert!(is_backup_verify(&["backup", "verify-object"]));
    assert!(!is_backup_verify(&["backup", "list"]));
}
