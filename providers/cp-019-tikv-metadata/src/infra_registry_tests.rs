//! q192 G5 PR3 (part A): the registration source over an in-memory store ([`MemInfra`]: one map under one lock, so a
//! snapshot is one state and a `read_write` one transaction). The oracle is the rows built here, compared with what
//! the record codec decodes from the stored bytes.
//!
//! - ALLOW: every Pool record is read in one snapshot and handed over as checked rows in key order.
//! - DENY: a family outside the registration list, or named twice, is `MD_SCOPE_VIOLATION` with no snapshot taken; a
//!   family over its bound is `MD_BOUND_EXCEEDED` (never a truncated list); a record that does not decode refuses the
//!   whole family; a family the read did not name is `MD_SCOPE_VIOLATION`; a store failure is its class, never an empty
//!   registration.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use nv_stx_format::desc::AttachmentClass;
use nv_stx_metadata::records::pool::{PoolRow, encode_pool_record, pool_key};
use nv_stx_types::id::{NodeId, PoolId};

use super::*;
use crate::pool_record::{PoolFamily, PoolRecordStore};
use crate::test_doubles::mem_scan;

/// key -> stored value; a snapshot copies the map, a `read_write` holds the lock from its read to its write.
#[derive(Default)]
pub(crate) struct MemInfra {
    pub(crate) rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    pub(crate) down: AtomicBool,
    pub(crate) snapshots: AtomicUsize,
}

pub(crate) struct MemInfraSnap(BTreeMap<Vec<u8>, Vec<u8>>);

impl PolicySnapshot for MemInfraSnap {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        Ok(self.0.get(&key).cloned())
    }
    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<ScanPairs, MdError> {
        Ok(mem_scan(&self.0, start, end, limit))
    }
}

impl PolicyStateStore for MemInfra {
    type Snapshot = MemInfraSnap;
    async fn snapshot(&self) -> Result<MemInfraSnap, MdError> {
        self.snapshots.fetch_add(1, Ordering::SeqCst);
        if self.down.load(Ordering::SeqCst) {
            return Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build());
        }
        Ok(MemInfraSnap(self.rows.lock().unwrap().clone()))
    }
}

impl PoolRecordStore for MemInfra {
    async fn read_write<T, F>(
        &self,
        caller: &crate::pool_record::PoolCaller,
        key: Vec<u8>,
        decide: F,
    ) -> Result<T, MdError>
    where
        T: Send,
        F: FnOnce(Option<&[u8]>) -> Result<(Option<Vec<u8>>, T), MdError> + Send,
    {
        // the product port's seal (role, family, body and node), so a test reaching past it fails as the product would
        let decide = crate::pool_record::seal_pool_write(caller, &key, decide)?;
        let mut rows = self.rows.lock().unwrap();
        let (write, answer) = decide(rows.get(&key).map(Vec::as_slice))?;
        if let Some(v) = write {
            rows.insert(key, v);
        }
        Ok(answer)
    }
}

pub(crate) fn block<F: core::future::Future>(f: F) -> F::Output {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(f)
}

/// A pool row of node `node`.
pub(crate) fn pool_row(pool: u8, node: u8) -> PoolRow {
    PoolRow {
        pool: PoolId::from_bytes([pool; 16]).unwrap(),
        node: NodeId::from_bytes([node; 16]).unwrap(),
        mount: PathBuf::from(format!("/pools/p{pool}")),
        fs_uuid: [pool.wrapping_add(100); 16],
        attachment: AttachmentClass::DpuPcie,
        pool_generation: 1,
    }
}

fn store_with(rows: &[PoolRow]) -> MemInfra {
    let m = MemInfra::default();
    for r in rows {
        let (k, v) = encode_pool_record(r).unwrap();
        m.rows.lock().unwrap().insert(k, v);
    }
    m
}

fn code(e: &MdError) -> nv_stx_errors::ErrorCode {
    e.code()
}

/// The Node 0x07 family: an infrastructure family that is not a registration family.
struct NodeFamily;
impl InfraFamily for NodeFamily {
    const FAMILY: u8 = 0x07;
    const MAX_RECORDS: u32 = 16;
    type Row = ();
    fn decode(_: &[u8], _: &[u8]) -> Result<(), MdError> {
        Ok(())
    }
}

/// The Pool family with a bound of 2 (a registration family, so only the bound differs).
struct TwoPools;
impl InfraFamily for TwoPools {
    const FAMILY: u8 = FAMILY_POOL;
    const MAX_RECORDS: u32 = 2;
    type Row = PoolRow;
    fn decode(key: &[u8], value: &[u8]) -> Result<PoolRow, MdError> {
        PoolFamily::decode(key, value)
    }
}

/// The Pool family with a bound above the ceiling.
struct HugePools;
impl InfraFamily for HugePools {
    const FAMILY: u8 = FAMILY_POOL;
    const MAX_RECORDS: u32 = MAX_FAMILY_RECORDS + 1;
    type Row = ();
    fn decode(_: &[u8], _: &[u8]) -> Result<(), MdError> {
        Ok(())
    }
}

#[test]
fn q192_allow_the_registration_source_reads_every_pool_record_in_one_snapshot() {
    let rows = [pool_row(3, 2), pool_row(1, 2), pool_row(2, 9)];
    let m = store_with(&rows);
    // another infrastructure family's row beside them is never read as a pool
    let mut other = pool_key(&rows[0].pool).unwrap();
    other[2] = 0x07;
    m.rows.lock().unwrap().insert(other, b"node".to_vec());
    let got = block(read_infra_records(&m, &[FamilyRead::of::<PoolFamily>()])).unwrap();
    assert_eq!(m.snapshots.load(Ordering::SeqCst), 1, "one snapshot");
    let read = got.rows::<PoolFamily>().unwrap();
    // key order, every node's records (the consumer picks its own)
    assert_eq!(read, vec![pool_row(1, 2), pool_row(2, 9), pool_row(3, 2)]);
}

#[test]
fn q192_allow_an_empty_family_is_an_empty_registration() {
    let m = MemInfra::default();
    let got = block(read_infra_records(&m, &[FamilyRead::of::<PoolFamily>()])).unwrap();
    assert!(got.rows::<PoolFamily>().unwrap().is_empty());
}

#[test]
fn q192_deny_a_family_outside_the_registration_list_or_named_twice_reads_nothing() {
    let m = store_with(&[pool_row(1, 2)]);
    let e = block(read_infra_records(&m, &[FamilyRead::of::<NodeFamily>()])).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    let twice = [FamilyRead::of::<PoolFamily>(), FamilyRead::of::<TwoPools>()];
    let e = block(read_infra_records(&m, &twice)).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    let e = block(read_infra_records(&m, &[FamilyRead::of::<HugePools>()])).unwrap_err();
    assert_eq!(code(&e), md::MD_BOUND_EXCEEDED);
    assert_eq!(
        m.snapshots.load(Ordering::SeqCst),
        0,
        "refused before any read"
    );
}

#[test]
fn q192_deny_a_family_over_its_bound_is_refused_never_truncated() {
    let m = store_with(&[pool_row(1, 2), pool_row(2, 2)]);
    // ALLOW at the bound
    let got = block(read_infra_records(&m, &[FamilyRead::of::<TwoPools>()])).unwrap();
    assert_eq!(got.rows::<TwoPools>().unwrap().len(), 2);
    // DENY one over it
    let (k, v) = encode_pool_record(&pool_row(3, 2)).unwrap();
    m.rows.lock().unwrap().insert(k, v);
    let e = block(read_infra_records(&m, &[FamilyRead::of::<TwoPools>()])).unwrap_err();
    assert_eq!(code(&e), md::MD_BOUND_EXCEEDED);
}

#[test]
fn q192_deny_one_malformed_record_refuses_the_whole_family() {
    let m = store_with(&[pool_row(1, 2), pool_row(2, 2)]);
    let k = pool_key(&pool_row(2, 2).pool).unwrap();
    m.rows
        .lock()
        .unwrap()
        .insert(k, b"not a pool record".to_vec());
    let got = block(read_infra_records(&m, &[FamilyRead::of::<PoolFamily>()])).unwrap();
    let e = got.rows::<PoolFamily>().unwrap_err();
    assert_eq!(code(&e), md::MD_VALUE_MALFORMED);
}

#[test]
fn q192_deny_a_family_the_read_did_not_name_and_a_failed_store() {
    let m = store_with(&[pool_row(1, 2)]);
    let got = block(read_infra_records(&m, &[])).unwrap();
    assert_eq!(
        code(&got.rows::<PoolFamily>().unwrap_err()),
        md::MD_SCOPE_VIOLATION
    );
    m.down.store(true, Ordering::SeqCst);
    let e = block(read_infra_records(&m, &[FamilyRead::of::<PoolFamily>()])).unwrap_err();
    assert_eq!(
        code(&e),
        md::MD_QUORUM_UNAVAILABLE,
        "never an empty registration"
    );
}
