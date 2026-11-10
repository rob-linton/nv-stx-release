//! R-CRED: the first owner's S3 secret sealed to the statement's v2 key 11 (`nv_stx_identity::first_owner`; nv-stx7's
//! SEAM-13 ruling of 10 November 2026, A2-A4; SEAM-03 point 1). Every DENY departs from the legitimate case by one
//! input and ends with that case still opening.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

use nv_stx_identity::first_owner::{
    OWNER_SECRET_LEN, OwnerBinding, OwnerDelivery, OwnerSealError, SEALED_OWNER_LEN,
    open_owner_secret, seal_owner_secret,
};
use nv_stx_identity::keystore::{FileKeyStore, ServiceKeyStore};

const SECRET: [u8; OWNER_SECRET_LEN] = [0xA7; OWNER_SECRET_LEN];

struct Keys {
    store: FileKeyStore,
    owner_spki: Vec<u8>,
    dir: PathBuf,
}

impl Drop for Keys {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn keys(tag: &str) -> Keys {
    let dir = std::env::temp_dir().join(format!("nvstx-first-owner-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    let store = FileKeyStore::create(dir.join("keys")).unwrap();
    let owner_spki = store.generate("owner").unwrap();
    store.generate("other").unwrap();
    Keys {
        store,
        owner_spki,
        dir,
    }
}

fn binding() -> OwnerBinding<'static> {
    OwnerBinding {
        statement_digest: [0xD1; 32],
        tenant: [0x71; 16],
        namespace: [0x72; 16],
        principal: [0x73; 16],
        credential: [0x74; 16],
        access_key_id: "NXAAAAAAAAAAAAAAAAAA",
    }
}

/// ALLOW: a sealed secret is exactly 111 bytes, opens with the owner key under the same binding, and survives the
/// delivery record's round trip; its Debug form shows no sealed byte.
#[test]
fn allow_seal_open_and_delivery_round_trip() {
    let k = keys("allow");
    let sealed = seal_owner_secret(&k.owner_spki, &binding(), &SECRET).unwrap();
    assert_eq!(sealed.len(), SEALED_OWNER_LEN);
    assert_eq!(SEALED_OWNER_LEN, 111);
    let opened = open_owner_secret(&k.store, "owner", &binding(), &sealed).unwrap();
    assert_eq!(*opened, SECRET);
    // a fresh ephemeral key per seal
    assert_ne!(
        seal_owner_secret(&k.owner_spki, &binding(), &SECRET).unwrap(),
        sealed
    );

    let b = binding();
    let d = OwnerDelivery {
        statement_digest: b.statement_digest,
        tenant: b.tenant,
        namespace: b.namespace,
        principal: b.principal,
        credential: b.credential,
        access_key_id: b.access_key_id.to_owned(),
        sealed,
    };
    let back = OwnerDelivery::decode(&d.encode().unwrap()).unwrap();
    assert_eq!(back, d);
    let opened = open_owner_secret(&k.store, "owner", &back.binding(), &back.sealed).unwrap();
    assert_eq!(*opened, SECRET);
    let dbg = format!("{d:?}");
    assert!(dbg.contains("sealed_len: 111"));
    assert!(!dbg.contains("sealed:"));
}

/// DENY: another key in the same store, and each binding field changed (digest, tenant, namespace, principal,
/// credential, access key ID), refuse to open.
#[test]
fn deny_the_wrong_key_or_a_moved_blob() {
    let k = keys("deny-bind");
    let sealed = seal_owner_secret(&k.owner_spki, &binding(), &SECRET).unwrap();
    assert!(matches!(
        open_owner_secret(&k.store, "other", &binding(), &sealed).unwrap_err(),
        OwnerSealError::OpenFailed
    ));
    let moved: [fn(&mut OwnerBinding<'static>); 6] = [
        |b| b.statement_digest[0] ^= 1,
        |b| b.tenant[0] ^= 1,
        |b| b.namespace[0] ^= 1,
        |b| b.principal[0] ^= 1,
        |b| b.credential[0] ^= 1,
        |b| b.access_key_id = "NXBBBBBBBBBBBBBBBBBB",
    ];
    for m in moved {
        let mut b = binding();
        m(&mut b);
        assert!(matches!(
            open_owner_secret(&k.store, "owner", &b, &sealed).unwrap_err(),
            OwnerSealError::OpenFailed
        ));
    }
    open_owner_secret(&k.store, "owner", &binding(), &sealed).unwrap();
}

/// DENY: a blob one byte short or long is refused before any open (nv-stx7, A4); a flipped byte does not open; a
/// recipient that is not a P-256 key is refused at seal; a delivery record with a wrong-length sealed field, an
/// unknown key or a missing key does not decode.
#[test]
fn deny_wrong_lengths_flips_bad_recipients_and_bad_records() {
    let k = keys("deny-len");
    let sealed = seal_owner_secret(&k.owner_spki, &binding(), &SECRET).unwrap();
    let short = &sealed[..SEALED_OWNER_LEN - 1];
    let mut long = sealed.to_vec();
    long.push(0);
    for b in [short, long.as_slice(), &[]] {
        assert!(matches!(
            open_owner_secret(&k.store, "owner", &binding(), b).unwrap_err(),
            OwnerSealError::BadLength
        ));
    }
    let mut flipped = sealed;
    flipped[SEALED_OWNER_LEN - 1] ^= 1;
    assert!(matches!(
        open_owner_secret(&k.store, "owner", &binding(), &flipped).unwrap_err(),
        OwnerSealError::OpenFailed
    ));
    let mut bad = k.owner_spki.clone();
    bad.pop();
    assert!(matches!(
        seal_owner_secret(&bad, &binding(), &SECRET).unwrap_err(),
        OwnerSealError::BadRecipient
    ));

    let b = binding();
    let d = OwnerDelivery {
        statement_digest: b.statement_digest,
        tenant: b.tenant,
        namespace: b.namespace,
        principal: b.principal,
        credential: b.credential,
        access_key_id: b.access_key_id.to_owned(),
        sealed,
    };
    let enc = d.encode().unwrap();
    let nv_stx_dcbor::DValue::Map(m) = nv_stx_dcbor::decode(&enc, 512).unwrap() else {
        unreachable!()
    };
    type Entries = Vec<(nv_stx_dcbor::DValue, nv_stx_dcbor::DValue)>;
    let with = |f: &dyn Fn(&mut Entries)| {
        let mut m = m.clone();
        f(&mut m);
        nv_stx_dcbor::encode(&nv_stx_dcbor::DValue::Map(m)).unwrap()
    };
    let short_sealed = with(&|m| m[7].1 = nv_stx_dcbor::DValue::Bytes(vec![0; 110]));
    assert!(matches!(
        OwnerDelivery::decode(&short_sealed).unwrap_err(),
        OwnerSealError::BadLength
    ));
    let missing = with(&|m| {
        m.pop();
    });
    assert!(matches!(
        OwnerDelivery::decode(&missing).unwrap_err(),
        OwnerSealError::BadRecord
    ));
    let unknown = with(&|m| m[7].0 = nv_stx_dcbor::DValue::Uint(9));
    assert!(matches!(
        OwnerDelivery::decode(&unknown).unwrap_err(),
        OwnerSealError::BadRecord
    ));
    open_owner_secret(&k.store, "owner", &binding(), &sealed).unwrap();
    assert_eq!(OwnerDelivery::decode(&enc).unwrap(), d);
}
