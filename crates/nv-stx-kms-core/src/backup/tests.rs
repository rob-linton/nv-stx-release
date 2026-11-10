//! `KmsBackupBundle v1` verification (SEAM-22 §3.21; `backup-bundle.v1.md` §7): one ALLOW (a bundle built by this
//! module's one encoder from a genesis state verifies with the pinned AuSK public key only) and one DENY per refusal
//! class, plus every single-byte truncation and every single-byte flip of a valid bundle, each refused without a
//! panic. The feasibility tool's `kex_*` tests are the second oracle: they verify bundles its `export` writes from a
//! persisted genesis through this module.
#![allow(clippy::indexing_slicing)]

use std::num::NonZeroU32;

use aws_lc_rs::aead::{AES_256_GCM, Aad, LessSafeKey, Nonce, UnboundKey};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P384_SHA384_ASN1_SIGNING, EcdsaKeyPair, KeyPair};

use super::*;
use crate::hierarchy::{
    ArrCommitContext, EscrowContext, EscrowSecret, commitment, kwp_ctx_v1_unwrap,
};
use crate::seal::manifest::{EscrowRecord, EscrowScope, OfficerEntry, SecretKind};

/// A genesis state (ARR, SEK, canary, three officers, a signed manifest, the AuSK) and one bundle of it.
struct Genesis {
    arr: [u8; KEY_LEN],
    public: Vec<u8>,
    key_id: Id16,
    manifest: UnsealManifest,
    header: BundleHeader,
    bundle: Vec<u8>,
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

fn genesis() -> Genesis {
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
        time_quality: TimeQuality::Unqualified.code(),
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
    Genesis {
        arr,
        public,
        key_id,
        manifest,
        header,
        bundle,
    }
}

fn kind_of(bytes: &[u8], public: &[u8]) -> RefusalKind {
    verify_bundle(bytes, public).unwrap_err().kind()
}

/// The verification API takes the bundle and a public key and nothing else: no share, no ARR, no state handle.
#[test]
fn verify_takes_no_share_or_arr() {
    let _: fn(&[u8], &[u8]) -> Result<VerifiedBundle, BundleRefusal> = verify_bundle;
}

/// ALLOW: a genesis bundle verifies with the pinned AuSK public key only, and reports its header, signer and
/// escrow manifest.
#[test]
fn verify_allows_a_genesis_bundle_with_the_pinned_key_only() {
    let g = genesis();
    let v = verify_bundle(&g.bundle, &g.public).unwrap();
    assert_eq!(v.header, g.header);
    assert_eq!(v.signer_key_id, g.key_id);
    assert_eq!(v.manifest, g.manifest);
    assert_eq!(v.header.sections.len(), 3);
    assert_eq!(&g.bundle[..8], b"NVKMSBK1");
    assert_eq!(
        section_body(&g.bundle, &v.header.sections[0]).unwrap(),
        g.manifest.to_cbe_bytes().unwrap().as_slice(),
        "the escrow block is the manifest, verbatim"
    );
}

/// ALLOW: each wrapped section opens under ARR with its own context; DENY: never under another section's context.
#[test]
fn a_sealed_section_opens_only_under_its_own_context() {
    let g = genesis();
    let open = |e: &SectionEntry| -> Option<Vec<u8>> {
        let s = section_body(&g.bundle, e).unwrap();
        let ctx = g.header.section_context(e);
        let bk = kwp_ctx_v1_unwrap(&g.arr, &ctx, &s[..WRAPPED_LEN]).ok()?;
        let key = LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &bk).unwrap());
        let nonce: [u8; GCM_NONCE_LEN] = s[WRAPPED_LEN..WRAPPED_LEN + GCM_NONCE_LEN]
            .try_into()
            .unwrap();
        let mut plain = s[WRAPPED_LEN + GCM_NONCE_LEN..].to_vec();
        let n = key
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(ctx.encode().as_slice()),
                &mut plain,
            )
            .ok()?
            .len();
        plain.truncate(n);
        Some(plain)
    };
    assert_eq!(
        open(&g.header.sections[1]).unwrap(),
        b"infrastructure layout 1"
    );
    assert_eq!(open(&g.header.sections[2]).unwrap(), b"namespace layout 1");
    let mut other = g.header.sections[2].clone();
    other.kind = SECTION_INFRA;
    assert!(open(&other).is_none());
}

/// DENY: another authority's AuSK key, and a key that is not a SEC1 P-384 point. ALLOW: the pinned key.
#[test]
fn verify_refuses_a_wrong_ausk_public_key() {
    let g = genesis();
    let other = EcdsaKeyPair::generate(&ECDSA_P384_SHA384_ASN1_SIGNING).unwrap();
    assert_eq!(
        kind_of(&g.bundle, other.public_key().as_ref()),
        RefusalKind::BadSignature
    );
    assert_eq!(
        kind_of(&g.bundle, &g.public[..96]),
        RefusalKind::BadPublicKey
    );
    let mut compressed = g.public.clone();
    compressed[0] = 0x02;
    assert_eq!(kind_of(&g.bundle, &compressed), RefusalKind::BadPublicKey);
    assert!(verify_bundle(&g.bundle, &g.public).is_ok());
}

/// DENY: a flipped bit in the signed header (the epoch, bytes 26..30), and in the table's last digest. ALLOW: the
/// intact bundle.
#[test]
fn verify_refuses_a_flipped_header_bit() {
    let g = genesis();
    let mut bad = g.bundle.clone();
    bad[29] ^= 0x01;
    let err = verify_bundle(&bad, &g.public).unwrap_err();
    assert_eq!(err.kind(), RefusalKind::BadSignature, "{err}");
    assert!(err.to_string().contains("signature"), "{err}");
    let header_len = usize::try_from(g.header.sections[0].offset).unwrap();
    let mut bad = g.bundle.clone();
    bad[header_len - 1] ^= 0x80;
    assert_eq!(kind_of(&bad, &g.public), RefusalKind::SectionDigest);
    assert!(verify_bundle(&g.bundle, &g.public).is_ok());
}

/// DENY: a flipped bit at the first, middle and last byte of every section is a section-digest refusal.
#[test]
fn verify_refuses_a_flipped_section_bit() {
    let g = genesis();
    for e in &g.header.sections {
        for at in [e.offset, e.offset + e.len / 2, e.offset + e.len - 1] {
            let mut bad = g.bundle.clone();
            bad[usize::try_from(at).unwrap()] ^= 0x01;
            let err = verify_bundle(&bad, &g.public).unwrap_err();
            assert_eq!(
                err.kind(),
                RefusalKind::SectionDigest,
                "{} byte {at}: {err}",
                section_name(e.kind)
            );
            assert!(err.to_string().contains("SHA-256"), "{err}");
        }
    }
}

/// DENY: one byte short is truncated; every shorter prefix, down to the empty file, is refused, never a panic.
#[test]
fn verify_refuses_every_truncation() {
    let g = genesis();
    assert_eq!(
        kind_of(&g.bundle[..g.bundle.len() - 1], &g.public),
        RefusalKind::Truncated
    );
    for n in 0..g.bundle.len() {
        let r = std::panic::catch_unwind(|| verify_bundle(&g.bundle[..n], &g.public));
        let r = r.unwrap_or_else(|_| panic!("verify panicked on a {n}-byte prefix"));
        assert!(r.is_err(), "a {n}-byte prefix verified");
    }
}

/// DENY: every single-byte flip anywhere in the bundle is refused, never a panic.
#[test]
fn verify_refuses_every_single_byte_flip() {
    let g = genesis();
    for at in 0..g.bundle.len() {
        let mut bad = g.bundle.clone();
        bad[at] ^= 0x01;
        let r = std::panic::catch_unwind(|| verify_bundle(&bad, &g.public));
        let r = r.unwrap_or_else(|_| panic!("verify panicked on a flip at byte {at}"));
        assert!(r.is_err(), "a flip at byte {at} verified");
    }
}

/// DENY: bad magic.
#[test]
fn verify_refuses_bad_magic() {
    let g = genesis();
    let mut bad = g.bundle.clone();
    bad[..8].copy_from_slice(b"NVKMSBK2");
    assert_eq!(kind_of(&bad, &g.public), RefusalKind::BadMagic);
}

/// DENY: a format version other than 1 (2 and 0) is refused before any other field (INV-KMS-34).
#[test]
fn verify_refuses_an_unknown_format_version() {
    let g = genesis();
    for v in [0u16, 2, u16::MAX] {
        let mut bad = g.bundle.clone();
        bad[8..10].copy_from_slice(&v.to_be_bytes());
        let err = verify_bundle(&bad, &g.public).unwrap_err();
        assert_eq!(err.kind(), RefusalKind::UnknownFormatVersion, "{err}");
    }
}

/// DENY: one extra byte after the signature block.
#[test]
fn verify_refuses_an_extra_trailing_byte() {
    let g = genesis();
    let mut bad = g.bundle.clone();
    bad.push(0);
    assert_eq!(kind_of(&bad, &g.public), RefusalKind::TrailingBytes);
}

/// DENY: a table entry pointing outside the file (the last section and the signature offset moved together, so the
/// table still tiles), an entry that does not start where the previous ends, and an offset sum that overflows.
#[test]
fn verify_refuses_a_section_entry_outside_the_bundle() {
    let g = genesis();
    let header_len = usize::try_from(g.header.sections[0].offset).unwrap();
    let reheader = |h: &BundleHeader| -> Vec<u8> {
        let mut b = h.encode().unwrap();
        assert_eq!(b.len(), header_len);
        b.extend_from_slice(&g.bundle[header_len..]);
        b
    };
    let mut h = g.header.clone();
    h.sections[2].len += 1 << 20;
    h.signatures_offset += 1 << 20;
    assert_eq!(kind_of(&reheader(&h), &g.public), RefusalKind::OutsideFile);
    let mut h = g.header.clone();
    h.sections[1].offset += 1;
    assert_eq!(kind_of(&reheader(&h), &g.public), RefusalKind::Layout);
    let mut h = g.header.clone();
    h.sections[2].len = u64::MAX;
    assert_eq!(kind_of(&reheader(&h), &g.public), RefusalKind::Layout);
}

/// DENY: an ml-dsa-65 entry fails closed before M2; a signature block with no entry. ALLOW: the original block.
#[test]
fn verify_refuses_an_unverifiable_or_missing_signature() {
    let g = genesis();
    let cut = usize::try_from(g.header.signatures_offset).unwrap();
    let mut ml = g.bundle[..cut].to_vec();
    ml.extend(
        encode_signature_block(&[RecordSignature {
            sig_alg: SigAlg::MlDsa65,
            signer_key_id: g.key_id,
            signature: vec![0; 64],
        }])
        .unwrap(),
    );
    assert_eq!(kind_of(&ml, &g.public), RefusalKind::UnsupportedSignature);
    let mut none = g.bundle[..cut].to_vec();
    none.extend(0u32.to_be_bytes());
    assert_eq!(kind_of(&none, &g.public), RefusalKind::SignatureBlock);
    let sigs = decode_signature_block(&g.bundle[cut..]).unwrap();
    assert_eq!(sigs.len(), 1);
    assert_eq!(sigs[0].sig_alg, SigAlg::EcdsaP384Sha384);
}

/// DENY: a file larger than [`BUNDLE_MAX`] is refused before it is parsed.
#[test]
fn verify_refuses_an_oversized_file() {
    let g = genesis();
    let mut big = g.bundle.clone();
    big.resize(usize::try_from(BUNDLE_MAX).unwrap() + 1, 0);
    assert_eq!(kind_of(&big, &g.public), RefusalKind::TooLarge);
}

/// The encoder refuses a body list that does not match the table; every refusal kind has a distinct printed name.
#[test]
fn assemble_refuses_a_body_count_mismatch_and_kinds_are_distinct() {
    let g = genesis();
    let mut h = g.header.clone();
    assert!(assemble_bundle(&mut h, &[vec![1]], |_| Ok(Vec::new())).is_err());
    let kinds = [
        RefusalKind::TooLarge,
        RefusalKind::BadMagic,
        RefusalKind::UnknownFormatVersion,
        RefusalKind::Truncated,
        RefusalKind::HeaderField,
        RefusalKind::SectionTable,
        RefusalKind::Layout,
        RefusalKind::OutsideFile,
        RefusalKind::SectionDigest,
        RefusalKind::SignatureBlock,
        RefusalKind::TrailingBytes,
        RefusalKind::UnsupportedSignature,
        RefusalKind::BadPublicKey,
        RefusalKind::BadSignature,
        RefusalKind::EscrowBlock,
        RefusalKind::EscrowSignature,
        RefusalKind::SectionOpen,
        RefusalKind::SectionLayout,
        RefusalKind::MinSoftwareBelowFloor,
    ];
    let names: std::collections::BTreeSet<_> = kinds.iter().map(|k| k.as_str()).collect();
    assert_eq!(names.len(), kinds.len());
}
