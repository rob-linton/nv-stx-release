//! `nv-stx-kms backup verify` process tests (S4.14 slice 1; SEAM-22 §3.21): the built binary run on a bundle that
//! `nv-stx-kms-core::backup`'s one encoder writes from a genesis state (ARR, SEK, canary, three officers, a manifest
//! signed by a fresh AuSK). ALLOW: it verifies with the pinned AuSK public key only, prints one VERIFIED line and
//! exits 0. DENY: a wrong key, a flipped header bit, a flipped section bit, a truncated file, an extra trailing byte,
//! bad magic and an unknown format version each print `verdict=REFUSED reason=<kind>` and exit 1; bad arguments
//! (a share flag included) exit 64; an unreadable input exits 78.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // test target; SEAM-01 §3.11

use std::ffi::OsStr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};
use nv_stx_kms_core::backup::{
    BundleEncodeError, BundleHeader, SCOPE_AUTHORITY, SCOPE_NAMESPACE, SECTION_ESCROW,
    SECTION_INFRA, SECTION_NAMESPACE, SectionEntry, assemble_bundle, seal_section,
};
use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, Id16, commitment, kwp_ctx_v1_wrap,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, OfficerEntry, RecordSignature, ReleaseFloor, SecretKind,
    UnsealManifest, WRAPPED_LEN,
};
use nv_stx_kms_proto::registry::SigAlg;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-kms");

fn tmp(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-kms-bv-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&p);
    std::fs::create_dir_all(&p).unwrap();
    p
}

fn rand32(rng: &SystemRandom) -> [u8; 32] {
    let mut k = [0u8; 32];
    rng.fill(&mut k).unwrap();
    k
}

fn id(rng: &SystemRandom) -> Id16 {
    let mut b = [0u8; 16];
    rng.fill(&mut b).unwrap();
    b[0] |= 1;
    Id16(b)
}

/// A genesis bundle: (bundle bytes, the pinned AuSK public key, its header).
fn genesis_bundle() -> (Vec<u8>, Vec<u8>, BundleHeader) {
    let rng = SystemRandom::new();
    let (arr, sek, canary) = (rand32(&rng), rand32(&rng), rand32(&rng));
    let (authority_id, epoch, recovery_generation) = (id(&rng), 1u32, 1u64);
    let ctx = |secret| EscrowContext {
        authority_id,
        authority_epoch: epoch,
        secret,
        recovery_generation,
    };
    let sek_ctx = ctx(EscrowSecret::Sek {
        generation: NonZeroU32::MIN,
    });
    let canary_ctx = ctx(EscrowSecret::Canary);
    let wrap = |c: &EscrowContext, k: &[u8]| -> [u8; WRAPPED_LEN] {
        kwp_ctx_v1_wrap(&arr, c, k).unwrap().try_into().unwrap()
    };
    let mut manifest = UnsealManifest {
        authority_id,
        epoch,
        recovery_generation,
        threshold: 2,
        share_count: 3,
        officers: (1..=3)
            .map(|x| OfficerEntry {
                officer_id: id(&rng),
                principal_id: id(&rng),
                share_x: x,
            })
            .collect(),
        arr_commitment: commitment(
            &arr,
            &ArrCommitContext {
                authority_id,
                authority_epoch: epoch,
                recovery_generation,
            },
        ),
        sek_escrows: vec![EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Sek,
            recovery_generation,
            secret_generation: Some(NonZeroU32::MIN),
            wrapped: wrap(&sek_ctx, &sek),
            commitment: commitment(&sek, &sek_ctx),
        }],
        canary_escrow: EscrowRecord {
            scope: EscrowScope::Authority,
            secret_kind: SecretKind::Canary,
            recovery_generation,
            secret_generation: None,
            wrapped: wrap(&canary_ctx, &canary),
            commitment: commitment(&canary, &canary_ctx),
        },
        min_software: ReleaseFloor {
            artifact_name: "nv-stx-kms".to_owned(),
            security_version: 1,
        },
        store_format: 1,
        signatures: Vec::new(),
    };
    let ausk = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    let key_id = id(&rng);
    manifest.sign_ecdsa_p384(&ausk, key_id, &rng).unwrap();
    let public = ausk.public_key().as_ref().to_vec();
    let entry = |kind, scope, tenant, namespace| SectionEntry {
        kind,
        scope,
        tenant,
        namespace,
        offset: 0,
        len: 0,
        sha256: [0; 32],
    };
    let mut header = BundleHeader {
        authority_id,
        epoch,
        backup_id: id(&rng),
        snapshot_term: 0,
        snapshot_index: 0,
        created_at: 1_793_000_000_000,
        // TimeQuality code 2: unqualified
        time_quality: 2,
        recovery_generation,
        sek_generation: 1,
        min_software: manifest.min_software.clone(),
        audit_anchor: None,
        signatures_offset: 0,
        sections: vec![
            entry(SECTION_ESCROW, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
            entry(SECTION_INFRA, SCOPE_AUTHORITY, Id16::ZERO, Id16::ZERO),
            entry(SECTION_NAMESPACE, SCOPE_NAMESPACE, id(&rng), id(&rng)),
        ],
    };
    let mut bodies = vec![manifest.to_cbe_bytes().unwrap()];
    for (e, plain) in header.sections[1..]
        .iter()
        .zip([&b"infrastructure layout 1"[..], &b"namespace layout 1"[..]])
    {
        let bk = rand32(&rng);
        bodies.push(seal_section(&arr, &bk, &header.section_context(e), plain, &rng).unwrap());
    }
    let bundle = assemble_bundle(&mut header, &bodies, move |input| {
        let sig = ausk
            .sign(&SystemRandom::new(), input)
            .map_err(|_| BundleEncodeError::new("bundle signing failed"))?;
        Ok(vec![RecordSignature {
            sig_alg: SigAlg::EcdsaP384Sha384,
            signer_key_id: key_id,
            signature: sig.as_ref().to_vec(),
        }])
    })
    .unwrap();
    (bundle, public, header)
}

fn s(v: &str) -> &OsStr {
    OsStr::new(v)
}

fn run(args: &[&OsStr]) -> Output {
    Command::new(BIN).args(args).env_clear().output().unwrap()
}

fn verify(dir: &Path, bundle: &[u8], public: &[u8]) -> Output {
    let (b, k) = (dir.join("bundle.v1"), dir.join("ausk.pub"));
    std::fs::write(&b, bundle).unwrap();
    std::fs::write(&k, public).unwrap();
    run(&[
        s("backup"),
        s("verify"),
        s("--in"),
        b.as_os_str(),
        s("--ausk-public"),
        k.as_os_str(),
    ])
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

/// Asserts exit 1 and exactly the one refusal line with this kind.
fn assert_refused(o: &Output, kind: &str) {
    assert_eq!(o.status.code(), Some(1), "{o:?}");
    assert_eq!(
        stdout(o),
        format!("backup verify verdict=REFUSED reason={kind}\n"),
        "{o:?}"
    );
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// ALLOW: the genesis bundle verifies with the pinned key only: one VERIFIED line naming the authority, backup ID,
/// recovery generation and section count; exit 0.
#[test]
fn backup_verify_allows_a_genesis_bundle() {
    let d = tmp("allow");
    let (bundle, public, h) = genesis_bundle();
    let o = verify(&d, &bundle, &public);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert_eq!(
        stdout(&o),
        format!(
            "backup verify authority={} backup_id={} recovery_generation=1 sections=3 \
             signatures=ecdsa-p384-sha384 verdict=VERIFIED\n",
            hex(&h.authority_id.0),
            hex(&h.backup_id.0)
        )
    );
    assert!(o.stderr.is_empty(), "{o:?}");
}

/// DENY: each tampering is refused with its kind and exit 1; the intact bundle still verifies afterwards.
#[test]
fn backup_verify_refuses_each_tampering_with_its_kind() {
    let d = tmp("deny");
    let (bundle, public, h) = genesis_bundle();
    let other = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    assert_refused(
        &verify(&d, &bundle, other.public_key().as_ref()),
        "bad-signature",
    );
    let mut b = bundle.clone();
    b[29] ^= 0x01; // the epoch, inside the signed header
    assert_refused(&verify(&d, &b, &public), "bad-signature");
    let mid = usize::try_from(h.sections[2].offset + h.sections[2].len / 2).unwrap();
    let mut b = bundle.clone();
    b[mid] ^= 0x01;
    assert_refused(&verify(&d, &b, &public), "section-digest");
    assert_refused(
        &verify(&d, &bundle[..bundle.len() - 1], &public),
        "truncated",
    );
    let mut b = bundle.clone();
    b.push(0);
    assert_refused(&verify(&d, &b, &public), "trailing-bytes");
    let mut b = bundle.clone();
    b[0] ^= 0x01;
    assert_refused(&verify(&d, &b, &public), "bad-magic");
    let mut b = bundle.clone();
    b[8..10].copy_from_slice(&2u16.to_be_bytes());
    assert_refused(&verify(&d, &b, &public), "unknown-format-version");
    assert_refused(&verify(&d, &[], &public), "truncated");
    let o = verify(&d, &bundle, &public);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
}

/// DENY: usage errors exit 64 with nothing on stdout, including a share flag (the CLI takes no share); an input that
/// cannot be read exits 78. ALLOW: an invocation that is not `backup` keeps the skeleton's exit 0.
#[test]
fn backup_verify_usage_and_unreadable_input() {
    let d = tmp("usage");
    let (bundle, public, _) = genesis_bundle();
    let (b, k) = (d.join("bundle.v1"), d.join("ausk.pub"));
    std::fs::write(&b, &bundle).unwrap();
    std::fs::write(&k, &public).unwrap();
    let (b, k) = (b.as_os_str(), k.as_os_str());
    for args in [
        vec![s("backup")],
        vec![s("backup"), s("restore")],
        vec![s("backup"), s("verify"), s("--in"), b],
        vec![
            s("backup"),
            s("verify"),
            s("--in"),
            b,
            s("--ausk-public"),
            k,
            s("--share-fd"),
            s("0"),
        ],
    ] {
        let o = run(&args);
        assert_eq!(o.status.code(), Some(64), "{args:?}: {o:?}");
        assert!(o.stdout.is_empty(), "{args:?}: {o:?}");
    }
    let missing = d.join("absent.v1");
    let o = run(&[
        s("backup"),
        s("verify"),
        s("--in"),
        missing.as_os_str(),
        s("--ausk-public"),
        k,
    ]);
    assert_eq!(o.status.code(), Some(78), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(0), "{o:?}");
    assert!(o.stdout.is_empty(), "{o:?}");
}
