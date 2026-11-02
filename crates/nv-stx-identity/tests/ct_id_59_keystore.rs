//! CT-ID-59 (SEAM-13 0.14): the file-backed `ServiceKeyStore` baseline and activation key material (§3.5 baseline
//! items 1–4; INV-ID-13, INV-ID-14; OD-ID-14). Unit level; the real-card store qualification stays with OD-ID-14's
//! WP-D0-05 card run.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code; clippy.toml's allow-in-tests covers only #[test] bodies

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

use aws_lc_rs::signature::{ECDSA_P256_SHA256_ASN1, UnparsedPublicKey};
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore, key_path};
use nv_stx_identity::node::{ActivationError, MK_KEY_NAME, NodeFingerprint, activate};

/// A fresh, not yet existing directory path for one test.
fn fresh(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("nvstx-ct-id-59-{}-{tag}", std::process::id()));
    let _ = fs::remove_dir_all(&d);
    d
}

fn verifies(spki: &[u8], msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, spki)
        .verify(msg, sig)
        .is_ok()
}

#[test]
fn ct_id_59_a_key_is_created_once_survives_and_signs() {
    let dir = fresh("once");
    let store = FileKeyStore::create(&dir).unwrap();
    let spki = store.generate("svc").unwrap();
    // DENY: a second generate of the same name is refused and leaves the first key unchanged.
    assert!(matches!(store.generate("svc"), Err(KeyStoreError::Exists)));
    assert_eq!(store.public_key_spki("svc").unwrap(), spki);
    // PRESERVE: a new handle over the same directory sees the same key, and its signatures verify.
    let again = FileKeyStore::open(&dir).unwrap();
    assert_eq!(again.public_key_spki("svc").unwrap(), spki);
    let sig = again.sign("svc", b"hello").unwrap();
    assert!(
        verifies(&spki, b"hello", &sig),
        "the signature verifies under the SPKI"
    );
    assert!(
        !verifies(&spki, b"hellO", &sig),
        "and only over the signed message"
    );
    // The key file is 0600 and no staging file is left behind.
    let mode = fs::metadata(key_path(&store, "svc"))
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o600);
    let names: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(names, ["svc.p8"]);
    assert!(matches!(
        store.sign("absent", b"x"),
        Err(KeyStoreError::NotFound)
    ));
    assert!(matches!(
        store.generate("Bad/Name"),
        Err(KeyStoreError::BadName)
    ));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ct_id_59_a_store_or_key_that_is_not_private_is_refused_never_read() {
    let dir = fresh("private");
    let store = FileKeyStore::create(&dir).unwrap();
    store.generate("svc").unwrap();
    let key = key_path(&store, "svc");
    // DENY: group/other bits on the key file.
    fs::set_permissions(&key, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        store.sign("svc", b"x"),
        Err(KeyStoreError::Insecure(_))
    ));
    assert!(matches!(
        store.derive_secret("svc", b"i"),
        Err(KeyStoreError::Insecure(_))
    ));
    // PRESERVE: back at 0600 the key works again (the store refused, it did not repair or delete).
    fs::set_permissions(&key, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(store.sign("svc", b"x").is_ok());
    // DENY: a symlinked key file, even to a valid 0600 key.
    std::os::unix::fs::symlink(&key, key_path(&store, "link")).unwrap();
    assert!(matches!(
        store.public_key_spki("link"),
        Err(KeyStoreError::Insecure(_))
    ));
    // DENY: a store directory with group or other bits.
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        FileKeyStore::open(&dir),
        Err(KeyStoreError::Insecure(_))
    ));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(FileKeyStore::open(&dir).is_ok());
    // DENY: a key file that is not a P-256 PKCS#8 document.
    fs::write(key_path(&store, "junk"), b"not a key").unwrap();
    fs::set_permissions(key_path(&store, "junk"), fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        store.sign("junk", b"x"),
        Err(KeyStoreError::Malformed)
    ));
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ct_id_59_derived_secrets_are_deterministic_and_separated() {
    let dir = fresh("derive");
    let store = FileKeyStore::create(&dir).unwrap();
    store.generate("a").unwrap();
    store.generate("b").unwrap();
    let a1 = store
        .derive_secret("a", b"nv-stx/identity-floors-mac/v1")
        .unwrap();
    let a2 = FileKeyStore::open(&dir)
        .unwrap()
        .derive_secret("a", b"nv-stx/identity-floors-mac/v1")
        .unwrap();
    assert_eq!(*a1, *a2, "deterministic per key and info");
    assert_ne!(
        *a1,
        *store.derive_secret("a", b"other-info").unwrap(),
        "info separates"
    );
    assert_ne!(
        *a1,
        *store
            .derive_secret("b", b"nv-stx/identity-floors-mac/v1")
            .unwrap(),
        "keys separate"
    );
    assert_ne!(*a1, [0u8; 32]);
    fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn ct_id_59_activation_is_once_per_card_and_prints_no_private_bytes() {
    let d1 = fresh("act1");
    let d2 = fresh("act2");
    let s1 = FileKeyStore::create(&d1).unwrap();
    let s2 = FileKeyStore::create(&d2).unwrap();
    let a = activate(&s1).unwrap();
    let b = activate(&s2).unwrap();
    // PRESERVE: random, non-zero NodeIds; key epoch 1; the fingerprint binds this NodeId to this MK.
    assert_ne!(a.node_id, [0u8; 16]);
    assert_ne!(a.node_id, b.node_id);
    assert_eq!(a.key_epoch, 1);
    assert_eq!(a.algorithm, "ecdsa-p256-sha256");
    assert_eq!(a.mk_spki_der, s1.public_key_spki(MK_KEY_NAME).unwrap());
    assert!(a.fingerprint == NodeFingerprint::compute(&a.node_id, &a.mk_spki_der).unwrap());
    // DENY: a second activation over an existing MK creates nothing new and leaves MK unchanged (INV-ID-13).
    assert!(matches!(
        activate(&s1),
        Err(ActivationError::AlreadyActivated)
    ));
    assert_eq!(s1.public_key_spki(MK_KEY_NAME).unwrap(), a.mk_spki_der);
    // DENY: Debug of the store and of the activation result shows no key bytes (INV-ID-14).
    let file = fs::read(key_path(&s1, MK_KEY_NAME)).unwrap();
    let shown = format!("{s1:?} {a:?}");
    for w in file.windows(6) {
        assert!(
            !shown.contains(&format!("{w:?}")[1..12]),
            "a run of key-file bytes is printed"
        );
    }
    assert!(
        shown.contains("nvfp1:"),
        "the public fingerprint is shown: {shown}"
    );
    fs::remove_dir_all(&d1).unwrap();
    fs::remove_dir_all(&d2).unwrap();
}
