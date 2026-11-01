//! CT-KMS-05 (contexts) and CT-KMS-35 (unknown struct, version or variant refused) for SEAM-22 0.9: the canonical
//! bytes of `EscrowRecord` 0x2205, `UnsealManifest` 0x22A0 and `ArrCommitContext` (NXK1 0x0102), against golden
//! vectors from the independent reference `tools/fixture-ref/escrow_manifest_ref.py`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::num::NonZeroU32;

use nv_stx_kms_core::hierarchy::{
    ArrCommitContext, Id16, NxkContext, commitment, kwp_ctx_v1_unwrap, kwp_ctx_v1_wrap,
    verify_commitment,
};
use nv_stx_kms_core::seal::manifest::{
    EscrowRecord, EscrowScope, ManifestCbeError, RecordSignature, SecretKind,
    UNSEAL_MANIFEST_SIGNING_PREFIX, UnsealManifest,
};
use nv_stx_kms_proto::registry::SigAlg;
use nv_stx_types::canon::Cbe;

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[derive(Default)]
struct Vectors {
    escrows: BTreeMap<String, Vec<u8>>,
    manifests: BTreeMap<String, Vec<u8>>,
    summaries: BTreeMap<String, String>,
    signing: BTreeMap<String, usize>,
    contexts: BTreeMap<String, Vec<u8>>,
    commitments: BTreeMap<String, (Vec<u8>, Vec<u8>)>,
    refused: Vec<(String, String, String, String, String)>,
}

fn vectors() -> Vectors {
    let text = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vectors/escrow-manifest-v1.txt"),
    )
    .unwrap();
    let mut v = Vectors::default();
    for line in text
        .lines()
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let f: Vec<&str> = line.splitn(7, ' ').collect();
        match f[0] {
            "escrow" => drop(v.escrows.insert(f[1].into(), unhex(f[2]))),
            "manifest" => drop(v.manifests.insert(f[1].into(), unhex(f[2]))),
            "summary" => drop(v.summaries.insert(f[1].into(), f[2].into())),
            "signing-input" => drop(v.signing.insert(f[1].into(), f[2].parse().unwrap())),
            "arr-context" => drop(v.contexts.insert(f[1].into(), unhex(f[2]))),
            "arr-commitment" => drop(
                v.commitments
                    .insert(f[1].into(), (unhex(f[2]), unhex(f[3]))),
            ),
            "refuse" => v.refused.push((
                f[1].into(),
                f[2].into(),
                f[3].into(),
                f[4].into(),
                f[5].into(),
            )),
            other => panic!("unknown vector line {other}"),
        }
    }
    v
}

fn patch(base: &[u8], p: &str) -> Vec<u8> {
    let mut b = base.to_vec();
    let (op, rest) = p.split_at(1);
    match op {
        "@" => {
            let (o, h) = rest.split_once(':').unwrap();
            let o: usize = o.parse().unwrap();
            let h = unhex(h);
            b[o..o + h.len()].copy_from_slice(&h);
        }
        "+" => b.extend_from_slice(&unhex(rest)),
        "-" => b.truncate(b.len() - rest.parse::<usize>().unwrap()),
        "^" => {
            let mut it = rest.splitn(3, ':');
            let o: usize = it.next().unwrap().parse().unwrap();
            let d: usize = it.next().unwrap().parse().unwrap();
            let h = unhex(it.next().unwrap());
            b.splice(o..o + d, h);
        }
        other => panic!("unknown patch op {other}"),
    }
    b
}

fn class(e: ManifestCbeError) -> &'static str {
    match e {
        ManifestCbeError::StructCode(_) => "StructCode",
        ManifestCbeError::SchemaVersion(_) => "SchemaVersion",
        ManifestCbeError::Malformed => "Malformed",
        ManifestCbeError::ItemCount => "ItemCount",
        ManifestCbeError::UnknownVariant { .. } => "UnknownVariant",
        ManifestCbeError::Invalid(_) => "Invalid",
    }
}

fn escrow_summary(e: &EscrowRecord) -> String {
    let scope = match e.scope {
        EscrowScope::Authority => "authority".to_owned(),
        EscrowScope::Namespace(s) => {
            let b = s.to_cbe_vec();
            format!("namespace:{}/{}", hex(&b[..16]), hex(&b[16..]))
        }
    };
    let kind = match e.secret_kind {
        SecretKind::Sek => "sek",
        SecretKind::Nsk => "nsk",
        SecretKind::Canary => "canary",
    };
    let sgen = e
        .secret_generation
        .map_or("none".to_owned(), |g| g.get().to_string());
    format!(
        "scope={scope};kind={kind};gen={};sgen={sgen}",
        e.recovery_generation
    )
}

fn manifest_summary(m: &UnsealManifest) -> String {
    format!(
        "epoch={};gen={};k={};n={};officers={};seks={};release={}@{};store={};sigs={}",
        m.epoch,
        m.recovery_generation,
        m.threshold,
        m.share_count,
        m.officers.len(),
        m.sek_escrows.len(),
        m.min_software.artifact_name,
        m.min_software.security_version,
        m.store_format,
        m.signatures.len()
    )
}

#[test]
fn ct_kms_05_valid_vectors_round_trip_with_the_reference_fields() {
    let v = vectors();
    assert_eq!((v.escrows.len(), v.manifests.len()), (4, 3));
    for (name, bytes) in &v.escrows {
        let e = EscrowRecord::from_cbe_bytes(bytes).unwrap();
        assert_eq!(&escrow_summary(&e), &v.summaries[name], "{name}");
        assert_eq!(
            &e.to_cbe_bytes().unwrap(),
            bytes,
            "{name} re-encodes byte-identically"
        );
    }
    for (name, bytes) in &v.manifests {
        let m = UnsealManifest::from_cbe_bytes(bytes).unwrap();
        assert_eq!(&manifest_summary(&m), &v.summaries[name], "{name}");
        assert_eq!(
            &m.to_cbe_bytes().unwrap(),
            bytes,
            "{name} re-encodes byte-identically"
        );
        // The signing input is the prefix and the bytes up to the signatures count (the reference's length).
        let mut expect = UNSEAL_MANIFEST_SIGNING_PREFIX.to_vec();
        expect.extend_from_slice(&bytes[..v.signing[name]]);
        assert_eq!(m.signing_input().unwrap(), expect, "{name} signing input");
    }
}

#[test]
fn ct_kms_05_arr_commit_context_and_commitment_match_the_reference() {
    let v = vectors();
    let auth = Id16(
        UnsealManifest::from_cbe_bytes(&v.manifests["prod-2of3"])
            .unwrap()
            .authority_id
            .0,
    );
    for (name, epoch, rgen) in [("dev", 1u32, 1u64), ("prod", 3, 7)] {
        let ctx = ArrCommitContext {
            authority_id: auth,
            authority_epoch: epoch,
            recovery_generation: rgen,
        };
        assert_eq!(ctx.encode(), v.contexts[name], "{name} context bytes");
        assert_eq!(ArrCommitContext::LEN, 34);
        let (arr, expected) = &v.commitments[name];
        assert_eq!(
            commitment(arr, &ctx).to_vec(),
            *expected,
            "{name} commitment"
        );
        let expected: [u8; 32] = expected.as_slice().try_into().unwrap();
        // PRESERVE: the right context verifies. DENY: another epoch or generation does not.
        assert!(verify_commitment(arr, &ctx, &expected));
        let other_epoch = ArrCommitContext {
            authority_epoch: epoch + 1,
            ..ctx
        };
        let other_gen = ArrCommitContext {
            recovery_generation: rgen + 1,
            ..ctx
        };
        assert!(!verify_commitment(arr, &other_epoch, &expected));
        assert!(!verify_commitment(arr, &other_gen, &expected));
    }
    // The prod manifest carries the reference's commitment under its own authority, epoch and generation.
    let m = UnsealManifest::from_cbe_bytes(&v.manifests["prod-2of3"]).unwrap();
    assert_eq!(m.arr_commitment.to_vec(), v.commitments["prod"].1);
}

#[test]
fn ct_kms_35_refused_vectors_are_refused_by_class() {
    let v = vectors();
    let mut seen = 0;
    for (ty, name, want, base, p) in &v.refused {
        let got = match ty.as_str() {
            "escrow" => EscrowRecord::from_cbe_bytes(&patch(&v.escrows[base], p)).map(|_| ()),
            "manifest" => UnsealManifest::from_cbe_bytes(&patch(&v.manifests[base], p)).map(|_| ()),
            other => panic!("unknown type {other}"),
        };
        match got {
            Err(e) => assert_eq!(class(e), want, "{ty} {name}: {e}"),
            Ok(()) => panic!("{ty} {name} was accepted"),
        }
        seen += 1;
    }
    assert_eq!(seen, 47, "the reference file holds 47 refused cases");
}

fn prod() -> UnsealManifest {
    UnsealManifest::from_cbe_bytes(&vectors().manifests["prod-2of3"]).unwrap()
}

#[test]
fn ct_kms_35_encoding_refuses_what_cannot_decode() {
    // PRESERVE: the in-bounds value encodes.
    let base = prod();
    assert!(base.to_cbe_bytes().is_ok());
    // DENY: 65 SEK escrows, three signatures, an empty signature, a duplicate officer ID.
    let mut m = base.clone();
    let tmpl = m.sek_escrows[0].clone();
    m.sek_escrows = (1..=65)
        .map(|g| EscrowRecord {
            secret_generation: NonZeroU32::new(g),
            ..tmpl.clone()
        })
        .collect();
    assert_eq!(m.to_cbe_bytes(), Err(ManifestCbeError::ItemCount));
    let mut m = base.clone();
    let s = m.signatures[0].clone();
    m.signatures = vec![
        s.clone(),
        RecordSignature {
            sig_alg: SigAlg::MlDsa65,
            ..s.clone()
        },
        RecordSignature {
            sig_alg: SigAlg::MlDsa65,
            ..s.clone()
        },
    ];
    assert_eq!(m.to_cbe_bytes(), Err(ManifestCbeError::ItemCount));
    let mut m = base.clone();
    m.signatures[0].signature.clear();
    assert!(matches!(
        m.to_cbe_bytes(),
        Err(ManifestCbeError::Invalid(_))
    ));
    let mut m = base.clone();
    m.officers[1].officer_id = m.officers[0].officer_id;
    assert!(matches!(
        m.to_cbe_bytes(),
        Err(ManifestCbeError::Invalid(_))
    ));
    // DENY at encode: an escrow whose scope, kind and generation disagree; PRESERVE: the consistent one.
    let sek = base.sek_escrows[0].clone();
    assert!(sek.to_cbe_bytes().is_ok());
    let bad = EscrowRecord {
        secret_generation: None,
        ..sek.clone()
    };
    assert!(matches!(
        bad.to_cbe_bytes(),
        Err(ManifestCbeError::Invalid(_))
    ));
    let bad = EscrowRecord {
        secret_kind: SecretKind::Canary,
        ..sek
    };
    assert!(matches!(
        bad.to_cbe_bytes(),
        Err(ManifestCbeError::Invalid(_))
    ));
}

#[test]
fn ct_kms_05_signing_input_covers_the_body_and_excludes_the_signatures() {
    let m = prod();
    let input = m.signing_input().unwrap();
    assert!(input.starts_with(UNSEAL_MANIFEST_SIGNING_PREFIX));
    // A different signature leaves the input unchanged; a second signature too.
    let mut other = m.clone();
    other.signatures[0].signature = vec![0xAA; 96];
    assert_eq!(other.signing_input().unwrap(), input);
    let mut two = m.clone();
    two.signatures.push(RecordSignature {
        sig_alg: SigAlg::MlDsa65,
        ..m.signatures[0].clone()
    });
    assert_eq!(two.signing_input().unwrap(), input);
    // Any body field changes it.
    for change in [
        |x: &mut UnsealManifest| x.epoch += 1,
        |x: &mut UnsealManifest| x.threshold = 3, // still valid: k ≤ n = 3
        |x: &mut UnsealManifest| x.arr_commitment[0] ^= 1,
        |x: &mut UnsealManifest| x.min_software.security_version += 1,
        |x: &mut UnsealManifest| x.store_format += 1,
        |x: &mut UnsealManifest| x.sek_escrows[0].wrapped[0] ^= 1,
    ] {
        let mut c = m.clone();
        change(&mut c);
        assert_ne!(c.signing_input().unwrap(), input);
    }
}

#[test]
fn ct_kms_05_escrow_context_binds_the_record_and_wraps_to_forty_bytes() {
    // M1: kms-kwp-ctx-v1 of a 32-byte secret is exactly 40 bytes (the fixed `wrapped` width).
    let arr = [7u8; 32];
    let secret = [9u8; 32];
    let m = prod();
    let rec = m.sek_escrows[0].clone();
    let ctx = rec.escrow_context(m.authority_id, m.epoch).unwrap();
    let wrapped = kwp_ctx_v1_wrap(&arr, &ctx, &secret).unwrap();
    assert_eq!(wrapped.len(), 40);
    // PRESERVE: the record's own context unwraps; DENY: the canary record's context does not.
    assert_eq!(
        kwp_ctx_v1_unwrap(&arr, &ctx, &wrapped).unwrap().as_slice(),
        &secret
    );
    let canary_ctx = m
        .canary_escrow
        .escrow_context(m.authority_id, m.epoch)
        .unwrap();
    assert!(kwp_ctx_v1_unwrap(&arr, &canary_ctx, &wrapped).is_err());
    // A record whose fields disagree yields no context at all.
    let bad = EscrowRecord {
        secret_generation: None,
        ..rec
    };
    assert!(bad.escrow_context(m.authority_id, m.epoch).is_err());
}
