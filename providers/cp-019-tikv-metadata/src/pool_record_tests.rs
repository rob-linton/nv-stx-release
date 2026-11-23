//! q192 G5 PR3 (part A): the Pool `0x08` writer over the in-memory store of `infra_registry`'s tests (one map under
//! one lock, so a `read_write` is one transaction). The oracle is the stored bytes, read back through the registration
//! source and decoded by the record codec.
//!
//! - ALLOW: the storage identity's write of its own node's pool is stored and read back; an identical re-insert is a
//!   no-op that writes nothing.
//! - DENY, each with the stored bytes unchanged: a write naming another node, a write by every non-storage role
//!   (`MD_SCOPE_VIOLATION`, refused before any read); a differing re-insert, field by field (`MD_CONFLICT`); a stored
//!   value that does not decode (`MD_VALUE_MALFORMED`, never overwritten); a key outside the Pool family (the port's
//!   purpose check).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use nv_stx_format::desc::AttachmentClass;
use nv_stx_metadata::records::pool::pool_key;

use super::*;
use crate::infra_registry::tests::{MemInfra, block, pool_row};
use crate::infra_registry::{FamilyRead, read_infra_records};

const OWN: u8 = 2;

fn storage() -> PoolCaller {
    PoolCaller::for_test(ServiceRole::Storage, NodeId::from_bytes([OWN; 16]).unwrap())
}

fn stored(m: &MemInfra) -> BTreeMap<Vec<u8>, Vec<u8>> {
    m.rows.lock().unwrap().clone()
}

fn read_back(m: &MemInfra) -> Vec<PoolRow> {
    block(read_infra_records(m, &[FamilyRead::of::<PoolFamily>()]))
        .unwrap()
        .rows::<PoolFamily>()
        .unwrap()
}

#[test]
fn q192_allow_the_storage_identitys_write_is_stored_and_read_back() {
    let m = MemInfra::default();
    let row = pool_row(1, OWN);
    assert_eq!(
        block(insert_pool_record(&m, &storage(), &row)).unwrap(),
        PoolInsert::Inserted
    );
    assert_eq!(read_back(&m), vec![row.clone()]);
    // the stored key is the pool's own
    assert!(stored(&m).contains_key(&pool_key(&row.pool).unwrap()));
}

#[test]
fn q192_allow_an_identical_reinsert_is_a_noop() {
    let m = MemInfra::default();
    let row = pool_row(1, OWN);
    block(insert_pool_record(&m, &storage(), &row)).unwrap();
    let before = stored(&m);
    assert_eq!(
        block(insert_pool_record(&m, &storage(), &row)).unwrap(),
        PoolInsert::AlreadyPresent
    );
    assert_eq!(stored(&m), before, "nothing written");
}

#[test]
fn q192_deny_a_write_naming_another_node_is_refused() {
    let m = MemInfra::default();
    let theirs = pool_row(1, 9);
    let e = block(insert_pool_record(&m, &storage(), &theirs)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert!(stored(&m).is_empty(), "nothing written");
    // PRESERVE: the same pool named for the caller's own node is written
    assert_eq!(
        block(insert_pool_record(&m, &storage(), &pool_row(1, OWN))).unwrap(),
        PoolInsert::Inserted
    );
}

#[test]
fn q192_deny_a_non_storage_identity_writing_a_pool_is_refused() {
    let m = MemInfra::default();
    let row = pool_row(1, OWN);
    for role in ServiceRole::ALL {
        if role == ServiceRole::Storage {
            continue;
        }
        let caller = PoolCaller::for_test(role, NodeId::from_bytes([OWN; 16]).unwrap());
        let e = block(insert_pool_record(&m, &caller, &row)).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{role:?}");
    }
    assert!(stored(&m).is_empty(), "nothing written by any other role");
}

#[test]
fn q192_deny_a_differing_reinsert_is_refused_field_by_field() {
    let m = MemInfra::default();
    let row = pool_row(1, OWN);
    block(insert_pool_record(&m, &storage(), &row)).unwrap();
    let before = stored(&m);
    let variants = [
        PoolRow {
            mount: PathBuf::from("/pools/elsewhere"),
            ..row.clone()
        },
        PoolRow {
            fs_uuid: [0x77; 16],
            ..row.clone()
        },
        PoolRow {
            attachment: AttachmentClass::HostExported,
            ..row.clone()
        },
        PoolRow {
            pool_generation: 2,
            ..row.clone()
        },
    ];
    for v in variants {
        let e = block(insert_pool_record(&m, &storage(), &v)).unwrap_err();
        assert_eq!(e.code(), md::MD_CONFLICT, "{v:?}");
        assert_eq!(stored(&m), before, "nothing written for {v:?}");
    }
    assert_eq!(read_back(&m), vec![row]);
}

#[test]
fn q192_deny_a_stored_value_that_does_not_decode_is_never_overwritten() {
    let m = MemInfra::default();
    let row = pool_row(1, OWN);
    let key = pool_key(&row.pool).unwrap();
    m.rows
        .lock()
        .unwrap()
        .insert(key.clone(), b"garbage".to_vec());
    let e = block(insert_pool_record(&m, &storage(), &row)).unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    assert_eq!(stored(&m)[&key], b"garbage".to_vec());
}

#[test]
fn q192_deny_the_port_admits_only_one_pool_records_key() {
    let key = pool_key(&pool_row(1, OWN).pool).unwrap();
    assert!(pool_key_admitted(&key));
    // another infrastructure family with the same tuple (Node 0x07), the bare family prefix, a trailing byte, and the
    // namespace-domain 0x08 (S3Credential) are all refused
    let mut node = key.clone();
    node[2] = 0x07;
    assert!(!pool_key_admitted(&node));
    assert!(!pool_key_admitted(&pool_prefix()));
    let mut long = key.clone();
    long.push(0);
    assert!(!pool_key_admitted(&long));
    let mut ns = key;
    ns[1] = 0x20;
    assert!(!pool_key_admitted(&ns));
    // the in-memory store applies the same check, so the writer itself never reaches another family
    let m = MemInfra::default();
    let e = block(m.read_write(node, |_| Ok((Some(vec![1]), ())))).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert!(stored(&m).is_empty());
    assert_eq!(m.snapshots.load(Ordering::SeqCst), 0);
}
