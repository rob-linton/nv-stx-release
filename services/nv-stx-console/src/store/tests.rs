use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

use nv_stx_auth::local::{
    CredentialState, LocalCredentialStore, LoginName, PasswordPolicy, PhcString, Recorded,
    SecretBytes,
};
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{ConsoleId, CredentialId, PrincipalId, RealmId};

use super::{
    Accounts, Admin, ConsoleRole, ConsoleStore, ConsoleStoreError, Identity, JOURNAL_FILE,
    ROLE_PDK, decode_admin, encode_admin,
};

/// A fresh private directory under the system temp dir.
pub(crate) fn scratch(tag: &str) -> PathBuf {
    static N: AtomicU32 = AtomicU32::new(0);
    let d = std::env::temp_dir().join(format!(
        "nvstx-console-{tag}-{}-{}",
        std::process::id(),
        N.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn id<T>(b: u8, f: fn([u8; 16]) -> Result<T, nv_stx_types::DomainError>) -> T {
    f([b; 16]).unwrap()
}

fn identity() -> Identity {
    Identity {
        role: ROLE_PDK,
        console_id: id(1, ConsoleId::from_bytes),
        realm: id(2, RealmId::from_bytes),
    }
}

fn admin() -> Admin {
    let verifier = PasswordPolicy::FLOOR
        .hash(&SecretBytes::new_password(b"correct horse battery").unwrap())
        .unwrap();
    Admin {
        principal_id: id(3, PrincipalId::from_bytes),
        login: LoginName::new("root-admin").unwrap(),
        credential_id: id(4, CredentialId::from_bytes),
        verifier,
        generation: CredentialGeneration::FIRST,
        must_change: false,
        state: CredentialState::Active,
        role: ConsoleRole::Admin,
    }
}

#[test]
fn the_store_survives_a_reopen_and_answers_only_its_realm() {
    let d = scratch("store");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(s.identity(), identity());
    let a = Accounts(s.clone());
    let login = LoginName::new("root-admin").unwrap();
    let rec = a
        .lookup(identity().realm, &login)
        .unwrap()
        .expect("the first admin");
    assert_eq!(rec.principal_id, admin().principal_id);
    assert_eq!(rec.credential_id, admin().credential_id);
    // another realm's lookup finds nothing (SEAM-14 INV-AUZ-04)
    assert!(
        a.lookup(id(9, RealmId::from_bytes), &login)
            .unwrap()
            .is_none()
    );
    assert!(
        s.active_admin(admin().principal_id)
            .unwrap()
            .is_some_and(|(l, g)| l == login && g == CredentialGeneration::FIRST)
    );
    // init never overwrites a console
    assert!(matches!(
        ConsoleStore::create(&d, identity(), admin()),
        Err(ConsoleStoreError::Exists)
    ));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_rehash_is_durable_and_a_stale_generation_writes_nothing() {
    let d = scratch("rehash");
    let s = ConsoleStore::create(&d, identity(), admin()).unwrap();
    let a = Accounts(s);
    let before = std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len();
    let stale = CredentialGeneration::FIRST.next().unwrap();
    assert_eq!(
        a.record_verified(
            admin().credential_id,
            stale,
            Some(PhcString::from_stored("x".into()))
        )
        .unwrap(),
        Recorded::Stale
    );
    assert_eq!(
        std::fs::metadata(d.join(JOURNAL_FILE)).unwrap().len(),
        before
    );
    let new = PasswordPolicy::FLOOR
        .hash(&SecretBytes::new_password(b"correct horse battery").unwrap())
        .unwrap();
    assert_eq!(
        a.record_verified(
            admin().credential_id,
            CredentialGeneration::FIRST,
            Some(new.clone())
        )
        .unwrap(),
        Recorded::Current
    );
    drop(a);
    let s = ConsoleStore::open(&d).unwrap();
    let rec = Accounts(s)
        .lookup(identity().realm, &LoginName::new("root-admin").unwrap())
        .unwrap()
        .unwrap();
    assert!(rec.verifier == new, "the rehash replayed");
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn a_torn_or_damaged_journal_fails_the_open() {
    let d = scratch("damaged");
    drop(ConsoleStore::create(&d, identity(), admin()).unwrap());
    let path = d.join(JOURNAL_FILE);
    let good = std::fs::read(&path).unwrap();
    // a torn final frame
    std::fs::write(&path, &good[..good.len() - 3]).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Damaged(_))
    ));
    // a flipped payload byte
    let mut bad = good.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    std::fs::write(&path, &bad).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Damaged(_))
    ));
    // no journal at all
    std::fs::remove_file(&path).unwrap();
    assert!(matches!(
        ConsoleStore::open(&d),
        Err(ConsoleStoreError::Io(_))
    ));
    // PRESERVE: the intact journal opens
    std::fs::write(&path, &good).unwrap();
    assert!(ConsoleStore::open(&d).is_ok());
    let _ = std::fs::remove_dir_all(&d);
}

/// WP-D1-01 T3 (nv-stx7's condition 1): every admin record carries its role byte; only a legacy record without one is
/// `console.admin`; an unknown code is kept as unknown (no console action), never read as admin; more is damage.
#[test]
fn the_admin_role_round_trips_and_only_a_legacy_record_without_it_is_admin() {
    let a = admin();
    let bytes = encode_admin(&a).unwrap();
    assert_eq!(
        bytes.last(),
        Some(&1),
        "console.admin is written explicitly"
    );
    assert_eq!(decode_admin(&bytes), Some(a.clone()));
    // a record written before T3: the same bytes without the role byte
    let legacy = &bytes[..bytes.len() - 1];
    assert_eq!(decode_admin(legacy).unwrap().role, ConsoleRole::Admin);
    for role in [
        ConsoleRole::ReadOnly,
        ConsoleRole::Unknown(0),
        ConsoleRole::Unknown(9),
    ] {
        let r = Admin { role, ..a.clone() };
        let b = encode_admin(&r).unwrap();
        assert_eq!(decode_admin(&b).unwrap().role, role);
    }
    assert_eq!(ConsoleRole::from_code(9), ConsoleRole::Unknown(9));
    assert_eq!(ConsoleRole::Unknown(9).name(), "unknown");
    // a second trailing byte is no record this build wrote
    let mut extra = bytes.clone();
    extra.push(1);
    assert_eq!(decode_admin(&extra), None);
    // and the role survives a reopen
    let d = scratch("role");
    let s = ConsoleStore::create(&d, identity(), a.clone()).unwrap();
    s.set_role(a.principal_id, ConsoleRole::ReadOnly).unwrap();
    drop(s);
    let s = ConsoleStore::open(&d).unwrap();
    assert_eq!(
        s.admin_role(a.principal_id).unwrap(),
        Some(ConsoleRole::ReadOnly)
    );
    let _ = std::fs::remove_dir_all(&d);
}
