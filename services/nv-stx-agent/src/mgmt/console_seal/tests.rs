//! R-S1 seal tests: the golden vectors of the independent `tools/fixture-ref/con_claim_seal_ref.py`, the key
//! derivation through a real file-backed key store, and both halves of the binding (DENY another key, another record,
//! another epoch, a flipped byte; ALLOW the round trip).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io::Write as _;
use std::os::unix::fs::OpenOptionsExt as _;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use aws_lc_rs::rand::SystemRandom;
use nv_stx_identity::keystore::{FileKeyStore, key_path};

use super::*;

const VECTORS: &str = include_str!("../../../tests/data/con-claim-seal-v1.txt");

fn vector(name: &str) -> Vec<u8> {
    let line = VECTORS
        .lines()
        .find(|l| l.split(' ').next() == Some(name))
        .unwrap_or_else(|| panic!("vector {name} missing"));
    let hex = line.split(' ').nth(1).unwrap();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

struct TmpDir(PathBuf);
impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn tmp(tag: &str) -> TmpDir {
    static N: AtomicU32 = AtomicU32::new(0);
    let p = std::env::temp_dir().join(format!(
        "nvstx-claim-seal-{}-{}-{tag}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = fs::remove_dir_all(&p);
    fs::create_dir_all(&p).unwrap();
    TmpDir(p)
}

/// A key store holding a freshly generated MK.
fn fresh_store(t: &TmpDir) -> FileKeyStore {
    let s = FileKeyStore::create(t.0.join("keys")).unwrap();
    s.generate(MK_KEY_NAME).unwrap();
    s
}

/// A key store holding the reference's published test MK.
fn reference_store(t: &TmpDir) -> FileKeyStore {
    let s = FileKeyStore::create(t.0.join("keys")).unwrap();
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(key_path(&s, MK_KEY_NAME))
        .unwrap();
    f.write_all(&vector("pkcs8")).unwrap();
    s
}

fn reference_ctx() -> SealContext {
    assert_eq!(vector("kind"), [1]);
    SealContext {
        kind: ConsoleClaimKind::ConsolePairing,
        node_id: arr(&vector("node_id")),
        claim_id: EnrollmentClaimId::from_bytes(arr(&vector("claim_id"))).unwrap(),
        binding_id: ConsoleBindingId::from_bytes(arr(&vector("binding_id"))).unwrap(),
        request_id: RequestId::from_bytes(arr(&vector("request_id"))).unwrap(),
    }
}

fn reference_epoch() -> u64 {
    u64::from_be_bytes(arr(&vector("key_epoch")))
}

fn reference_secrets() -> ClaimSecrets {
    ClaimSecrets {
        dz: arr(&vector("dz")),
        request_nonce: Zeroizing::new(arr(&vector("request_nonce"))),
        device_code: Zeroizing::new(arr(&vector("device_code"))),
    }
}

#[test]
fn the_key_store_derives_the_reference_k() {
    let t = tmp("derive");
    let s = reference_store(&t);
    let k = s.derive_secret(MK_KEY_NAME, SEAL_KEY_INFO).unwrap();
    assert_eq!(&k[..], &vector("k")[..]);
}

#[test]
fn the_aad_and_the_plaintext_equal_the_reference() {
    assert_eq!(
        &aad(&reference_ctx(), reference_epoch())[..],
        &vector("aad")[..]
    );
    assert_eq!(
        &plaintext(&reference_secrets())[..],
        &vector("plaintext")[..]
    );
    assert_eq!(SEAL_AAD_LABEL.len(), 24);
}

#[test]
fn the_seal_equals_the_reference_bytes_at_its_fixed_nonce() {
    let key = gcm_key_from(&arr(&vector("k"))).unwrap();
    let sealed = seal_with(
        &key,
        arr(&vector("nonce")),
        &reference_ctx(),
        reference_epoch(),
        &reference_secrets(),
    )
    .unwrap();
    assert_eq!(sealed, vector("sealed"));
}

#[test]
fn the_reference_seal_opens_through_the_key_store() {
    let t = tmp("open-ref");
    let s = reference_store(&t);
    let sealed = SealedSecrets {
        sealed: vector("sealed"),
        seal_key_epoch: reference_epoch(),
    };
    let got = open(&s, &reference_ctx(), reference_epoch(), &sealed).unwrap();
    assert_eq!(got.dz, reference_secrets().dz);
    assert_eq!(*got.request_nonce, *reference_secrets().request_nonce);
    assert_eq!(*got.device_code, *reference_secrets().device_code);
}

#[test]
fn allow_a_seal_round_trips_under_the_same_mk_record_and_epoch() {
    let t = tmp("rt");
    let s = fresh_store(&t);
    let sealed = seal(
        &s,
        &reference_ctx(),
        5,
        &reference_secrets(),
        &SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(sealed.sealed.len(), SEALED_LEN);
    assert_eq!(sealed.seal_key_epoch, 5);
    let got = open(&s, &reference_ctx(), 5, &sealed).unwrap();
    assert_eq!(*got.device_code, *reference_secrets().device_code);
    // two seals of the same secrets never share a nonce
    let again = seal(
        &s,
        &reference_ctx(),
        5,
        &reference_secrets(),
        &SystemRandom::new(),
    )
    .unwrap();
    assert_ne!(sealed.sealed[..12], again.sealed[..12]);
    assert_ne!(sealed.sealed, again.sealed);
}

#[test]
fn deny_a_seal_does_not_open_under_another_mk() {
    let (ta, tb) = (tmp("mk-a"), tmp("mk-b"));
    let (a, b) = (fresh_store(&ta), fresh_store(&tb));
    let sealed = seal(
        &a,
        &reference_ctx(),
        1,
        &reference_secrets(),
        &SystemRandom::new(),
    )
    .unwrap();
    assert_eq!(
        open(&b, &reference_ctx(), 1, &sealed).unwrap_err(),
        SealError::NotOpenable
    );
    // the paired ALLOW: the sealing store opens it
    assert!(open(&a, &reference_ctx(), 1, &sealed).is_ok());
}

#[test]
fn deny_a_seal_does_not_open_for_another_record_or_epoch() {
    let t = tmp("aad");
    let s = fresh_store(&t);
    let ctx = reference_ctx();
    let sealed = seal(&s, &ctx, 2, &reference_secrets(), &SystemRandom::new()).unwrap();
    let other_claim = SealContext {
        claim_id: EnrollmentClaimId::from_bytes([0x41; 16]).unwrap(),
        ..ctx
    };
    let other_binding = SealContext {
        binding_id: ConsoleBindingId::from_bytes([0x42; 16]).unwrap(),
        ..ctx
    };
    let other_request = SealContext {
        request_id: RequestId::from_bytes([0x43; 16]).unwrap(),
        ..ctx
    };
    let other_node = SealContext {
        node_id: [0x44; 16],
        ..ctx
    };
    let other_kind = SealContext {
        kind: ConsoleClaimKind::Transfer,
        ..ctx
    };
    for c in [
        other_claim,
        other_binding,
        other_request,
        other_node,
        other_kind,
    ] {
        assert_eq!(
            open(&s, &c, 2, &sealed).unwrap_err(),
            SealError::NotOpenable
        );
    }
    // the stored epoch rewritten to the current one: the AAD no longer matches
    let rewritten = SealedSecrets {
        sealed: sealed.sealed.clone(),
        seal_key_epoch: 3,
    };
    assert_eq!(
        open(&s, &ctx, 3, &rewritten).unwrap_err(),
        SealError::NotOpenable
    );
    // a newer current epoch than the seal's: never opened
    assert_eq!(
        open(&s, &ctx, 3, &sealed).unwrap_err(),
        SealError::NotOpenable
    );
    // the paired ALLOW
    assert!(open(&s, &ctx, 2, &sealed).is_ok());
}

#[test]
fn deny_every_flipped_byte_and_every_wrong_length() {
    let t = tmp("flip");
    let s = fresh_store(&t);
    let ctx = reference_ctx();
    let sealed = seal(&s, &ctx, 1, &reference_secrets(), &SystemRandom::new()).unwrap();
    for i in 0..SEALED_LEN {
        let mut bad = sealed.clone();
        bad.sealed[i] ^= 0x01;
        assert_eq!(
            open(&s, &ctx, 1, &bad).unwrap_err(),
            SealError::NotOpenable,
            "byte {i}"
        );
    }
    for len in [0, 12, 116, 118] {
        let mut bad = sealed.clone();
        bad.sealed.resize(len, 0);
        assert_eq!(open(&s, &ctx, 1, &bad).unwrap_err(), SealError::NotOpenable);
    }
    assert!(open(&s, &ctx, 1, &sealed).is_ok());
}

#[test]
fn the_secrets_debug_names_no_byte() {
    let d = format!("{:?}", reference_secrets());
    assert_eq!(d, "ClaimSecrets(<redacted>)");
}
