//! nv-stx3's SEAM-23 ruling of 7 November 2026 (the 3a review's item (d)): `serve` creates the device-management CA
//! key or the desired-state key only while no registered device holds a stored credential chain; once one does, a
//! missing key refuses `serve` (exit 78, naming the key and the key store's path) and is never re-created, because a
//! new key would silently break every bound card (the CA identified by SPKI, the desired-state key pinned).
//!
//! - DENY: a device with a stored chain, then the CA key (or the desired-state key) removed: `serve` refuses with 78,
//!   names that key and the path, and the key is still absent afterwards.
//! - ALLOW: a store with no device (a fresh one, or one initialised before 3a) creates both keys at `serve`; a
//!   device whose record predates 3a (no chain) does not count as bound; a normal restart with both keys present
//!   keeps both public keys.

use std::net::SocketAddr;

use nv_stx_auth::local::PasswordPolicy;
use nv_stx_identity::keystore::{FileKeyStore, KeyStoreError, ServiceKeyStore, key_path};

use super::PASSWORD;
use crate::api::issuer::{DESIRED_STATE_KEY, DEVICE_CA_KEY};
use crate::store::tests::scratch;
use crate::store::{ConsoleStore, Rec, RegisteredDevice, TxnError};
use crate::{EX_CONFIG, Failure, KEYS_DIR, init, prepare};

/// `prepare` binds nothing, so any non-zero port does.
fn addr() -> SocketAddr {
    "127.0.0.1:18443".parse().unwrap()
}

fn keys(d: &std::path::Path) -> FileKeyStore {
    FileKeyStore::open(d.join(KEYS_DIR)).unwrap()
}

/// A console in a fresh state directory, with one registered device holding `chain` (hex DER) when `Some`.
fn console_with_device(tag: &str, chain: Option<Vec<String>>) -> std::path::PathBuf {
    let d = scratch(tag);
    init(&d, "root-admin", PASSWORD.as_bytes(), PasswordPolicy::FLOOR).unwrap();
    if let Some(chain) = chain {
        let store = ConsoleStore::open(&d).unwrap();
        let device = RegisteredDevice {
            node_id: "nd_test".to_owned(),
            mk_spki_hex: "00".to_owned(),
            fingerprint: "nvfp1:test".to_owned(),
            binding_generation: 1,
            credential_generation: 1,
            delegation_revision: 1,
            delegated_actions: Vec::new(),
            state: "registered".to_owned(),
            device_authorization_id: "dz_test".to_owned(),
            registered_unix_ms: 1,
            credential_chain_der_hex: chain,
            credential_not_after_unix_s: 0,
            binding_id: None,
            previous_credential_generation: None,
            overlap_until_unix_ms: None,
            last_renew_operation_key: None,
            previous_leaf_sha256_hex: None,
            labels: std::collections::BTreeMap::new(),
            groups: Vec::new(),
            revision: 0,
            revoked_credential_floor: 0,
            pending_delegation: None,
            desired: None,
            desired_receipt: None,
            desired_state_revision_seen: None,
            observed_roles: Vec::new(),
            role_assignment: false,
            roles_as_of_unix_ms: None,
            key_epoch: 1,
        };
        let r: Result<(), TxnError<()>> = store.transact(|_| Ok((vec![Rec::Device(device)], ())));
        assert!(r.is_ok(), "the device record is written");
    }
    d
}

/// `prepare`'s refusal, or `None` when it served.
fn refusal(d: &std::path::Path) -> Option<(u8, String)> {
    match prepare(d, addr(), None, PasswordPolicy::FLOOR) {
        Ok(_) => None,
        Err(Failure(code, msg)) => Some((code, msg)),
    }
}

#[test]
fn a_missing_issuer_key_with_a_bound_device_refuses_serve_and_is_never_re_created() {
    for key in [DEVICE_CA_KEY, DESIRED_STATE_KEY] {
        let d = console_with_device("keys-deny", Some(vec!["3082".to_owned()]));
        let file = key_path(&keys(&d), key);
        std::fs::remove_file(&file).unwrap();
        let (code, msg) = refusal(&d).expect("serve refuses");
        assert_eq!(code, EX_CONFIG, "{key}: exit 78");
        assert!(
            msg.contains(&format!("the {key} key is missing")),
            "{key}: names the key: {msg}"
        );
        let dir = d.join(KEYS_DIR);
        assert!(
            msg.contains(&dir.display().to_string()),
            "{key}: names the path: {msg}"
        );
        // never re-created, by this serve or a second one
        assert!(!file.exists(), "{key}: not re-created");
        assert!(refusal(&d).is_some(), "{key}: a second serve refuses too");
        assert!(matches!(
            keys(&d).public_key_spki(key),
            Err(KeyStoreError::NotFound)
        ));
        let _ = std::fs::remove_dir_all(&d);
    }
}

#[test]
fn a_store_with_no_bound_device_creates_both_keys_and_a_restart_keeps_them() {
    // a store with no device, or with one recorded before 3a (no chain), and neither key: serve creates both
    for chain in [None, Some(Vec::new())] {
        let d = console_with_device("keys-allow", chain.clone());
        let ks = keys(&d);
        for key in [DEVICE_CA_KEY, DESIRED_STATE_KEY] {
            std::fs::remove_file(key_path(&ks, key)).unwrap();
        }
        assert_eq!(refusal(&d), None, "{chain:?}: serve creates the keys");
        let ca = ks.public_key_spki(DEVICE_CA_KEY).unwrap();
        let ds = ks.public_key_spki(DESIRED_STATE_KEY).unwrap();
        assert_ne!(ca, ds, "separate roots");
        let _ = std::fs::remove_dir_all(&d);
    }
    // a bound device and both keys present: a normal restart serves and keeps both public keys
    let d = console_with_device("keys-restart", Some(vec!["3082".to_owned()]));
    let ks = keys(&d);
    let before = [
        ks.public_key_spki(DEVICE_CA_KEY).unwrap(),
        ks.public_key_spki(DESIRED_STATE_KEY).unwrap(),
    ];
    assert_eq!(refusal(&d), None, "first serve");
    assert_eq!(refusal(&d), None, "restart");
    let after = [
        ks.public_key_spki(DEVICE_CA_KEY).unwrap(),
        ks.public_key_spki(DESIRED_STATE_KEY).unwrap(),
    ];
    assert_eq!(before, after, "a restart keeps both keys");
    let _ = std::fs::remove_dir_all(&d);
}
