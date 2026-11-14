//! S1.18 (C) slice 1: `append_admin_audit` over an in-memory store whose transactions ask the real `ScopeGate` before
//! every read and write (as `TikvTxn` does), write values with CP-019's own `header_of` and read them back through
//! CP-019's `decode_record` (the §3.5 owner check), and commit all or nothing with CP-019's `next_revision` rule. Unit
//! evidence only, never integration evidence (INV-MD-46): the real-TiKV half (the reverse scan, lock waits) is owed to
//! the `tikv-pd-fit` scenarios with the sealer slice.
//!
//! The head-lag bound (budget 1024, SEAM-18 §3.9 tiers): lag 921 (warn) is admitted, lag 922 (mutation-floor), 1003 and
//! 1004 (recovery-floor) are refused with `TEL_AUDIT_RESERVE_FULL` and nothing written. The draft bound (M5), the purpose
//! (M2), a batch sealed past the head (L2), a stale batch read (fails closed), gap-free seqs, insert-if-absent onto an
//! existing row, the scopes' isolation and the sealers' race on the first batch.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::authority::{Expect, decode_record, header_of, next_revision};
use crate::bucket_admin::tests::block_on;
use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use nv_stx_errors::{Deadline, ErrorCode, err};
use nv_stx_metadata::admin_audit::{admin_audit_batch_range, admin_audit_event_range};
use nv_stx_metadata::authority::{CommitOutcome, Guard, MarkerPut, Record, RecordKey, Versioned};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::KeyRange;
use nv_stx_metadata::records::admin_audit::{AdminAuditBatch, MAX_ADMIN_AUDIT_EVENT_BODY};
use nv_stx_metadata::records::audit_batch::AuditBatchBody;
use nv_stx_metadata::scope_gate::ScopeGate;
use nv_stx_metadata::value::{ValueHeader, decode_value, encode_value};
use nv_stx_telemetry::audit::batch::{
    HeadRange, SealHeader, SealedBy, SourceRange, encode_batch, seal,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, TelemetryScope,
};
use nv_stx_types::generation::NamespaceEpoch;
use nv_stx_types::id::{CommitId, NamespaceId, TenantId};
use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub(crate) const TA: [u8; 16] = [0xA1; 16];
pub(crate) const TB: [u8; 16] = [0xB2; 16];

/// The in-memory store: encoded values by key.
#[derive(Default)]
pub(crate) struct Store {
    rows: Mutex<BTreeMap<Vec<u8>, Vec<u8>>>,
    /// When set, the `0x22` reverse read sees these rows instead of the live ones: a read snapshot older than the
    /// store (the stale-read case).
    stale: Mutex<Option<BTreeMap<Vec<u8>, Vec<u8>>>>,
    /// Point reads and range reads through a transaction.
    reads: AtomicUsize,
    /// (Slice 2, the kill test) When set, every read and the commit are pending once before they finish, and the
    /// commit once more after it applied, so a dropped future can stop between any two store steps (#2319's `Pace`).
    yields: AtomicBool,
}

pub(crate) struct Write {
    pub(crate) key: Vec<u8>,
    value: Option<(ValueHeader, Vec<u8>)>,
    expect: Expect,
}

pub(crate) struct StoreTxn<'a> {
    store: &'a Store,
    scope: MetadataScope,
    gate: ScopeGate,
    pub(crate) writes: Vec<Write>,
}

/// Pending once (waking itself), then ready.
async fn yield_once() {
    let mut done = false;
    core::future::poll_fn(|cx| {
        if done {
            core::task::Poll::Ready(())
        } else {
            done = true;
            cx.waker().wake_by_ref();
            core::task::Poll::Pending
        }
    })
    .await;
}

impl Store {
    /// Sets the store's pacing ([`Store::yields`]).
    pub(crate) fn set_yields(&self, on: bool) {
        self.yields.store(on, Ordering::SeqCst);
    }
    async fn pace(&self) {
        if self.yields.load(Ordering::SeqCst) {
            yield_once().await;
        }
    }
    pub(crate) fn txn(&self, scope: &MetadataScope) -> StoreTxn<'_> {
        StoreTxn {
            store: self,
            scope: scope.clone(),
            gate: ScopeGate::new(scope).unwrap(),
            writes: Vec::new(),
        }
    }
    pub(crate) fn snapshot(&self) -> BTreeMap<Vec<u8>, Vec<u8>> {
        self.rows.lock().unwrap().clone()
    }
    pub(crate) fn reads(&self) -> usize {
        self.reads.load(Ordering::SeqCst)
    }
    /// Every stored row of `family` (an Administrative family byte after the header) under `scope`.
    pub(crate) fn family_rows(&self, scope: &MetadataScope, family: u8) -> Vec<Vec<u8>> {
        let probe = AdminAuditHeadKey { partition: 0 }.encode(scope).unwrap();
        let header = &probe[..probe.len() - 3];
        self.snapshot()
            .into_keys()
            .filter(|k| k.starts_with(header) && k.get(header.len()) == Some(&family))
            .collect()
    }
    pub(crate) fn head(&self, scope: &MetadataScope) -> Option<u64> {
        let key = AdminAuditHeadKey { partition: 0 }.encode(scope).unwrap();
        let bytes = self.snapshot().get(&key).cloned()?;
        Some(
            decode_record::<AdminAuditHead>(&key, &bytes)
                .unwrap()
                .record
                .next_seq,
        )
    }
}

impl StoreTxn<'_> {
    fn read<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.store.reads.fetch_add(1, Ordering::SeqCst);
        let key = k.encode(&self.scope)?;
        // TikvTxn's order: the purpose's gate before the store is asked
        self.gate.get::<R>(&key)?;
        let bytes = self.store.rows.lock().unwrap().get(&key).cloned();
        let got = bytes.map(|b| decode_record::<R>(&key, &b)).transpose()?;
        self.gate.read::<R>(&key, got.as_ref());
        Ok(got)
    }

    fn queue<R: Record>(
        &mut self,
        k: &R::Key,
        v: Option<&R>,
        expect: Expect,
    ) -> Result<(), MdError> {
        let key = k.encode(&self.scope)?;
        let value = match v {
            Some(v) => {
                self.gate.put(
                    &key,
                    v,
                    match expect {
                        Expect::Any => None,
                        Expect::Absent => Some(None),
                        Expect::Revision(r) => Some(Some(r)),
                    },
                )?;
                let mut body = Vec::new();
                v.encode_body(&mut body)?;
                // CP-019's own value header (the owner stamp of the scope)
                Some((header_of::<R>(&self.scope)?, body))
            }
            None => {
                self.gate.delete::<R>(&key)?;
                None
            }
        };
        self.writes.push(Write { key, value, expect });
        Ok(())
    }

    /// Harness only: the caller's own row in this transaction (its administrative mutation, written under the mutator's
    /// own purpose once one is wired; slice 1 has none, so it is staged here, past the gate), inserted if absent.
    fn stage_caller_row(&mut self, key: Vec<u8>, header: ValueHeader, body: Vec<u8>) {
        self.writes.push(Write {
            key,
            value: Some((header, body)),
            expect: Expect::Absent,
        });
    }

    fn range_rows(&self, r: &KeyRange, stale: bool) -> Vec<(Vec<u8>, Vec<u8>)> {
        self.store.reads.fetch_add(1, Ordering::SeqCst);
        let snap = if stale {
            self.store.stale.lock().unwrap().clone()
        } else {
            None
        };
        let rows = snap.unwrap_or_else(|| self.store.snapshot());
        rows.range(r.start.clone()..r.end.clone())
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }
}

impl GuardedTxn for StoreTxn<'_> {
    fn start_ts(&self) -> u64 {
        1
    }
    async fn get<R: Record>(&mut self, k: &R::Key) -> Result<Option<Versioned<R>>, MdError> {
        self.store.pace().await;
        self.read(k)
    }
    async fn get_for_update<R: Record>(
        &mut self,
        k: &R::Key,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.store.pace().await;
        self.read(k)
    }
    fn put<R: Record>(&mut self, k: &R::Key, v: &R) -> Result<(), MdError> {
        self.queue(k, Some(v), Expect::Any)
    }
    fn put_if_revision<R: Record>(
        &mut self,
        k: &R::Key,
        v: &R,
        expected: Option<u64>,
    ) -> Result<(), MdError> {
        self.queue(
            k,
            Some(v),
            expected.map_or(Expect::Absent, Expect::Revision),
        )
    }
    fn delete<R: Record>(&mut self, k: &R::Key) -> Result<(), MdError> {
        self.queue::<R>(k, None, Expect::Any)
    }
    async fn guard(&mut self, _g: Guard) -> Result<(), MdError> {
        self.gate.unchecked()?;
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    async fn get_fenced<R: Record>(
        &mut self,
        _k: &R::Key,
        _expected: NamespaceEpoch,
    ) -> Result<Option<Versioned<R>>, MdError> {
        self.gate.unchecked()?;
        Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build())
    }
    // TikvTxn's shape: the scope's own partition range, the gate's bound, newest first, one row, key then owner check
    async fn last_admin_audit_batch(
        &mut self,
        partition: u16,
    ) -> Result<Option<(AdminAuditBatchKey, AdminAuditBatch)>, MdError> {
        let r = admin_audit_batch_range(&self.scope, partition)?;
        self.gate.scan_range::<AdminAuditBatch>(&r)?;
        self.store.pace().await;
        let Some((k, v)) = self.range_rows(&r, true).pop() else {
            return Ok(None);
        };
        let key = AdminAuditBatchKey::decode_under(&self.scope, &k)?;
        Ok(Some((
            key,
            decode_record::<AdminAuditBatch>(&k, &v)?.record,
        )))
    }
    async fn admin_audit_events_after(
        &mut self,
        partition: u16,
        after: u64,
        limit: u32,
    ) -> Result<Vec<(AdminAuditEventKey, AdminAuditEvent)>, MdError> {
        let r = admin_audit_event_range(&self.scope, partition, after)?;
        self.gate.scan_range::<AdminAuditEvent>(&r)?;
        self.store.pace().await;
        self.range_rows(&r, false)
            .into_iter()
            .take(limit as usize)
            .map(|(k, v)| {
                Ok((
                    AdminAuditEventKey::decode_under(&self.scope, &k)?,
                    decode_record::<AdminAuditEvent>(&k, &v)?.record,
                ))
            })
            .collect()
    }
    async fn commit(self, marker: Option<MarkerPut>) -> Result<CommitOutcome, MdError> {
        if let Some(m) = &marker {
            self.gate.marker(m)?;
        }
        // CP-019's rule: a write commit needs a reconcile identity; both audit scopes are self-marked
        if marker.is_none() && self.scope.self_marked_commit().is_none() && !self.writes.is_empty()
        {
            return Err(NvStxError::builder(err::ERR_FEATURE_DISABLED).build());
        }
        let store = self.store;
        store.pace().await;
        // every expectation against the stored state before anything is applied (all or nothing)
        {
            let mut rows = store.rows.lock().unwrap();
            let mut staged = rows.clone();
            for w in self.writes {
                let (kh, _) = validate_key(&w.key)?;
                let current = staged
                    .get(&w.key)
                    .map(|b| decode_value(&kh, b, &[]).map(|v| v.header.record_revision))
                    .transpose()?;
                let next = next_revision(current, w.expect)?;
                match w.value {
                    Some((mut h, body)) => {
                        h.record_revision = next;
                        staged.insert(w.key, encode_value(&kh, &h, &body)?);
                    }
                    None => {
                        staged.remove(&w.key);
                    }
                }
            }
            *rows = staged;
        }
        // applied, and not yet seen by the caller: a dropped future can stop here
        store.pace().await;
        Ok(CommitOutcome::Committed { commit_ts: 2 })
    }
    async fn rollback(self) -> Result<(), MdError> {
        Ok(())
    }
}

pub(crate) fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn commit_id() -> CommitId {
    CommitId::from_bytes([0xC7; 16]).unwrap()
}
pub(crate) fn tid(t: [u8; 16]) -> TenantId {
    TenantId::from_bytes(t).unwrap()
}
pub(crate) fn audit(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit(t.map(tid), commit_id(), deadline())
}
pub(crate) fn sealer(t: Option<[u8; 16]>) -> MetadataScope {
    MetadataScope::for_test_admin_audit_seal(t.map(tid), commit_id(), deadline())
}
pub(crate) fn code<T: core::fmt::Debug>(r: Result<T, MdError>) -> ErrorCode {
    r.unwrap_err().code()
}
pub(crate) fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().try_into().unwrap()
}
pub(crate) fn draft(n: usize) -> AdminAuditDraft {
    AdminAuditDraft::new(vec![0x5E; n])
}

/// A sealed T2 batch of `tenant`'s stream (the system's for `None`): batch `batch_seq`, one event at head seq `last`, so
/// its `last_audit_seq` (the reader's `sealed_through`) is `last`.
pub(crate) fn t2_batch(tenant: Option<[u8; 16]>, batch_seq: u64, last: u64) -> AdminAuditBatch {
    let scope = match tenant {
        Some(t) => TelemetryScope {
            kind: ScopeKind::Tenant as i32,
            tenant_id: t.to_vec(),
            ..Default::default()
        },
        None => TelemetryScope {
            kind: ScopeKind::System as i32,
            ..Default::default()
        },
    };
    let h = SealHeader {
        stream: AuditStreamRef {
            scope: Some(scope),
            stream_kind: StreamKind::T2 as i32,
            partition: 0u16.to_be_bytes().to_vec(),
        },
        batch_seq,
        first_audit_seq: last,
        source_range: SourceRange {
            range: Some(source_range::Range::Head(HeadRange {
                partition: 0,
                first_seq: last,
                last_seq: last,
            })),
        },
        prev_batch_digest: if batch_seq == 1 { [0; 32] } else { [0x9D; 32] },
        sealed_by: SealedBy {
            node_id: vec![1; 16],
            role: 3,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns: 1,
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    };
    let b = seal(h, vec![vec![0x5E; 40]], sha).unwrap();
    AdminAuditBatch(AuditBatchBody::new(encode_batch(&b).unwrap()).unwrap())
}

/// Writes `tenant`'s head as `next_seq`, through an AdminAudit transaction (get for update, then put).
pub(crate) fn plant_head(store: &Store, tenant: Option<[u8; 16]>, next_seq: u64) {
    let s = audit(tenant);
    let mut t = store.txn(&s);
    let k = AdminAuditHeadKey { partition: 0 };
    let cur = block_on(t.get_for_update::<AdminAuditHead>(&k)).unwrap();
    t.put_if_revision(&k, &AdminAuditHead { next_seq }, cur.map(|v| v.revision))
        .unwrap();
    block_on(t.commit(None)).unwrap();
}

/// Inserts `batch` as `tenant`'s batch `batch_seq`, through an AdminAuditSeal transaction (insert-if-absent).
pub(crate) fn plant_batch(
    store: &Store,
    tenant: Option<[u8; 16]>,
    batch_seq: u64,
    batch: &AdminAuditBatch,
) {
    let s = sealer(tenant);
    let mut t = store.txn(&s);
    t.put_if_revision(
        &AdminAuditBatchKey {
            partition: 0,
            batch_seq,
        },
        batch,
        None,
    )
    .unwrap();
    block_on(t.commit(None)).unwrap();
}

/// A store whose `tenant` stream has `next_seq - 1` events appended and `sealed_through` sealed (one batch).
fn store_with_lag(tenant: Option<[u8; 16]>, next_seq: u64, sealed_through: u64) -> Store {
    let store = Store::default();
    plant_head(&store, tenant, next_seq);
    if sealed_through > 0 {
        plant_batch(&store, tenant, 1, &t2_batch(tenant, 1, sealed_through));
    }
    store
}

/// One append in its own transaction, committed when it succeeds and rolled back when it fails.
pub(crate) fn append_and_commit(
    store: &Store,
    s: &MetadataScope,
    d: AdminAuditDraft,
) -> Result<AdminAuditPosition, MdError> {
    let mut t = store.txn(s);
    match block_on(append_admin_audit(&mut t, s, d)) {
        Ok(p) => {
            block_on(t.commit(None))?;
            Ok(p)
        }
        Err(e) => {
            block_on(t.rollback()).unwrap();
            Err(e)
        }
    }
}

/// The caller's own row: a tenant-scope administrative AdminIdempotency 0x0B key (any administrative family the
/// mutator would write), valued with a header of that family.
fn caller_row(tenant: [u8; 16]) -> (Vec<u8>, ValueHeader, Vec<u8>) {
    let mut k = nv_stx_metadata::key::KeyBuf::administrative(
        nv_stx_metadata::key::AdminScope::Tenant(tenant),
        0x0B,
    )
    .unwrap();
    k.id(&[0x0B; 16]).unwrap().esc(b"idem");
    let header = ValueHeader {
        domain: nv_stx_metadata::key::DomainClass::Administrative,
        family: 0x0B,
        protection: nv_stx_metadata::value::ValueProtection::None,
        schema_id: 0x032E,
        schema_version: 1,
        flags: 0,
        owner_tenant: tenant,
        owner_namespace: [0; 16],
        record_revision: 0,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    (k.finish().unwrap(), header, vec![0x01])
}

/// ALLOW, the warn tier: lag 921 (head 1000, sealed through 78) is admitted. After the commit the head is 1001, exactly
/// one AuditEvent row exists, at the old next_seq 1000, holding the draft verbatim.
#[test]
fn t2_append_lag_921_warn_is_admitted_head_advances_one_event_row() {
    let s = audit(Some(TA));
    let store = store_with_lag(Some(TA), 1000, 78);
    let p = append_and_commit(&store, &s, draft(64)).unwrap();
    assert_eq!(
        p,
        AdminAuditPosition {
            partition: 0,
            seq: 1000,
            lag: 921,
            tier: ReserveTier::Warn,
        }
    );
    assert_eq!(store.head(&s), Some(1001));
    let events = store.family_rows(&s, 0x20);
    assert_eq!(
        events,
        vec![
            AdminAuditEventKey {
                partition: 0,
                seq: 1000
            }
            .encode(&s)
            .unwrap()
        ]
    );
    let v = decode_record::<AdminAuditEvent>(&events[0], &store.snapshot()[&events[0]]).unwrap();
    assert_eq!(v.record.as_bytes(), vec![0x5E; 64].as_slice());
    // the owner stamp is the tenant's (CP-019's header_of, tenant-scope administrative)
    let (kh, _) = validate_key(&events[0]).unwrap();
    let raw = decode_value(&kh, &store.snapshot()[&events[0]], &[]).unwrap();
    assert_eq!(
        (raw.header.owner_tenant, raw.header.owner_namespace),
        (TA, [0; 16])
    );
}

/// DENY, the mutation floor: lag 922 (head 1001, sealed through 78) is refused with TEL_AUDIT_RESERVE_FULL. The append
/// queued nothing (the caller's own row is the transaction's only write), and after the caller's rollback the head is
/// unchanged, no AuditEvent row exists and the caller's row is absent.
#[test]
fn t2_append_lag_922_mutation_floor_is_refused_nothing_written_caller_row_rolled_back() {
    let s = audit(Some(TA));
    let store = store_with_lag(Some(TA), 1001, 78);
    let before = store.snapshot();
    let mut t = store.txn(&s);
    let (ck, ch, cb) = caller_row(TA);
    t.stage_caller_row(ck.clone(), ch, cb);
    let e = block_on(append_admin_audit(&mut t, &s, draft(64))).unwrap_err();
    assert_eq!(e.code(), tel::TEL_AUDIT_RESERVE_FULL);
    // nothing written by the append: the caller's row is still the only queued write
    assert_eq!(t.writes.len(), 1);
    assert_eq!(t.writes[0].key, ck);
    // the caller propagates the refusal and rolls back
    block_on(t.rollback()).unwrap();
    assert_eq!(store.snapshot(), before);
    assert_eq!(store.head(&s), Some(1001));
    assert!(store.family_rows(&s, 0x20).is_empty());
    assert!(!store.snapshot().contains_key(&ck));
    // PRESERVE pair: the same caller row commits with an admitted append (lag 921)
    let ok = store_with_lag(Some(TA), 1000, 78);
    let mut t = ok.txn(&s);
    let (ck, ch, cb) = caller_row(TA);
    t.stage_caller_row(ck.clone(), ch, cb);
    block_on(append_admin_audit(&mut t, &s, draft(64))).unwrap();
    block_on(t.commit(None)).unwrap();
    assert!(ok.snapshot().contains_key(&ck));
    assert_eq!(ok.head(&s), Some(1001));
}

/// DENY, the floors' far side: lag 1003 (still mutation-floor) and lag 1004 (recovery-floor) are refused alike; slice 1
/// exempts no caller at either floor. Nothing written.
#[test]
fn t2_append_lag_1003_and_1004_recovery_floor_are_refused() {
    let s = audit(Some(TA));
    for (next_seq, lag) in [(1082, 1003), (1083, 1004), (5000, 4921)] {
        let store = store_with_lag(Some(TA), next_seq, 78);
        let before = store.snapshot();
        assert_eq!(
            code(append_and_commit(&store, &s, draft(64))),
            tel::TEL_AUDIT_RESERVE_FULL,
            "lag {lag}"
        );
        assert_eq!(store.snapshot(), before, "lag {lag}");
    }
}

/// ALLOW: an empty stream (no head, no batch) appends at seq 1 with lag 0 (normal); two appends in turn take 1 and 2,
/// with no gap and no duplicate; the system scope's stream behaves the same.
#[test]
fn t2_append_empty_scope_takes_seq_1_and_two_appends_take_1_then_2() {
    for tenant in [Some(TA), None] {
        let s = audit(tenant);
        let store = Store::default();
        let p1 = append_and_commit(&store, &s, draft(10)).unwrap();
        assert_eq!((p1.seq, p1.lag, p1.tier), (1, 0, ReserveTier::Normal));
        assert_eq!(store.head(&s), Some(2));
        let p2 = append_and_commit(&store, &s, draft(11)).unwrap();
        assert_eq!((p2.seq, p2.lag), (2, 1));
        assert_eq!(store.head(&s), Some(3));
        let want: Vec<Vec<u8>> = [1, 2]
            .iter()
            .map(|seq| {
                AdminAuditEventKey {
                    partition: 0,
                    seq: *seq,
                }
                .encode(&s)
                .unwrap()
            })
            .collect();
        assert_eq!(store.family_rows(&s, 0x20), want);
        // the sealer reads them back in order, each the draft verbatim
        let sl = sealer(tenant);
        let mut t = store.txn(&sl);
        let got = block_on(t.admin_audit_events_after(0, 0, 256)).unwrap();
        assert_eq!(
            got.iter()
                .map(|(k, e)| (k.seq, e.as_bytes().len()))
                .collect::<Vec<_>>(),
            vec![(1, 10), (2, 11)]
        );
    }
}

/// DENY (gap-free): two concurrent appends that both read the same head both claim the same seq; the second commit is
/// a conflict, never a second row at that seq or a lost head update.
#[test]
fn t2_append_two_concurrent_appends_never_share_a_seq() {
    let s = audit(Some(TA));
    let store = Store::default();
    let mut a = store.txn(&s);
    let mut b = store.txn(&s);
    assert_eq!(
        block_on(append_admin_audit(&mut a, &s, draft(10)))
            .unwrap()
            .seq,
        1
    );
    assert_eq!(
        block_on(append_admin_audit(&mut b, &s, draft(12)))
            .unwrap()
            .seq,
        1
    );
    block_on(a.commit(None)).unwrap();
    assert_eq!(code(block_on(b.commit(None))), md::MD_CONFLICT);
    assert_eq!(store.head(&s), Some(2));
    assert_eq!(store.family_rows(&s, 0x20).len(), 1);
}

/// DENY (M2): a scope whose purpose is not AdminAudit (the sealer's, a namespace ObjectIo scope, the audit purpose on a
/// namespace scope) is refused with MD_SCOPE_VIOLATION before anything is read or queued.
#[test]
fn t2_append_wrong_purpose_is_refused_before_any_read() {
    let store = store_with_lag(Some(TA), 5, 0);
    let ns = |p| {
        MetadataScope::for_grant_test(
            tid(TA),
            NamespaceId::from_bytes([2; 16]).unwrap(),
            p,
            None,
            deadline(),
        )
    };
    let reads = store.reads();
    for wrong in [
        sealer(Some(TA)),
        ns(ScopePurpose::ObjectIo),
        ns(ScopePurpose::AdminAudit),
    ] {
        // the transaction's own scope is the audit scope: only the purpose check can refuse
        let own = audit(Some(TA));
        let mut t = store.txn(&own);
        assert_eq!(
            code(block_on(append_admin_audit(&mut t, &wrong, draft(10)))),
            md::MD_SCOPE_VIOLATION,
            "{:?}",
            wrong.purpose()
        );
        assert!(t.writes.is_empty());
    }
    assert_eq!(store.reads(), reads);
    // and a namespace-domain audit scope's own transaction reaches nothing either
    let wrong = ns(ScopePurpose::AdminAudit);
    let mut t = store.txn(&wrong);
    assert_eq!(
        code(block_on(append_admin_audit(
            &mut t,
            &audit(Some(TA)),
            draft(10)
        ))),
        md::MD_SCOPE_VIOLATION
    );
}

/// DENY (M5): an empty draft and a draft above the bound are refused before any read, nothing queued; the bound is the
/// smaller of the batch budget less 4 and SEAM-18's 12 KiB event bound. ALLOW pair: a draft exactly at the bound.
#[test]
fn t2_append_oversized_draft_is_refused_before_any_read_nothing_written() {
    assert_eq!(MAX_ADMIN_AUDIT_DRAFT, 12 * 1024);
    const { assert!(MAX_ADMIN_AUDIT_DRAFT < MAX_ADMIN_AUDIT_EVENT_BODY) };
    let s = audit(Some(TA));
    let store = Store::default();
    for (n, want) in [
        (MAX_ADMIN_AUDIT_DRAFT + 1, md::MD_BOUND_EXCEEDED),
        (MAX_ADMIN_AUDIT_EVENT_BODY, md::MD_BOUND_EXCEEDED),
        (MAX_ADMIN_AUDIT_EVENT_BODY + 1, md::MD_BOUND_EXCEEDED),
        (0, md::MD_VALUE_MALFORMED),
    ] {
        let mut t = store.txn(&s);
        assert_eq!(
            code(block_on(append_admin_audit(&mut t, &s, draft(n)))),
            want,
            "{n}"
        );
        assert!(t.writes.is_empty());
    }
    assert_eq!(store.reads(), 0);
    assert!(store.snapshot().is_empty());
    let p = append_and_commit(&store, &s, draft(MAX_ADMIN_AUDIT_DRAFT)).unwrap();
    assert_eq!(p.seq, 1);
}

/// DENY (L2): a newest batch that seals past the head (sealed through 10, head 5) is corruption, MD_VALUE_MALFORMED,
/// nothing queued; so is a batch row that is not this stream's (another tenant's stream, or a T2 batch numbered other
/// than its row).
#[test]
fn t2_append_sealed_through_above_head_is_corruption() {
    let s = audit(Some(TA));
    let store = store_with_lag(Some(TA), 5, 10);
    let mut t = store.txn(&s);
    assert_eq!(
        code(block_on(append_admin_audit(&mut t, &s, draft(10)))),
        md::MD_VALUE_MALFORMED
    );
    assert!(t.writes.is_empty());
    // exactly at the head (sealed through 4, head 5): lag 0, admitted
    let at = store_with_lag(Some(TA), 5, 4);
    assert_eq!(append_and_commit(&at, &s, draft(10)).unwrap().lag, 0);
    // another tenant's batch stored under this tenant's row
    let foreign = Store::default();
    plant_head(&foreign, Some(TA), 5);
    plant_batch(&foreign, Some(TA), 1, &t2_batch(Some(TB), 1, 2));
    let mut t = foreign.txn(&s);
    assert_eq!(
        code(block_on(append_admin_audit(&mut t, &s, draft(10)))),
        md::MD_VALUE_MALFORMED
    );
    // a batch whose own batch_seq is not its row's
    let renumbered = Store::default();
    plant_head(&renumbered, Some(TA), 5);
    plant_batch(&renumbered, Some(TA), 2, &t2_batch(Some(TA), 1, 2));
    let mut t = renumbered.txn(&s);
    assert_eq!(
        code(block_on(append_admin_audit(&mut t, &s, draft(10)))),
        md::MD_VALUE_MALFORMED
    );
}

/// Fail closed: with the newest batch (sealed through 200) the lag is 921 and the append is admitted; a stale snapshot
/// that still sees only the older batch (sealed through 100) reads lag 1021 and refuses. A stale read refuses earlier,
/// never later.
#[test]
fn t2_append_stale_older_batch_reads_a_larger_lag_and_fails_closed() {
    let s = audit(Some(TA));
    let store = Store::default();
    plant_head(&store, Some(TA), 1122);
    plant_batch(&store, Some(TA), 1, &t2_batch(Some(TA), 1, 100));
    let older = store.snapshot();
    plant_batch(&store, Some(TA), 2, &t2_batch(Some(TA), 2, 200));
    // the stale snapshot: the store before batch 2
    *store.stale.lock().unwrap() = Some(older);
    let before = store.snapshot();
    assert_eq!(
        code(append_and_commit(&store, &s, draft(10))),
        tel::TEL_AUDIT_RESERVE_FULL
    );
    assert_eq!(store.snapshot(), before);
    // the fresh read sees batch 2 and admits
    *store.stale.lock().unwrap() = None;
    let p = append_and_commit(&store, &s, draft(10)).unwrap();
    assert_eq!((p.seq, p.lag, p.tier), (1122, 921, ReserveTier::Warn));
}

/// DENY (nv-stx5's condition 3): insert-if-absent onto an existing AuditEvent row (a corrupt stream whose head lags its
/// events) and onto an existing AuditBatch row is refused at commit (MD_CONFLICT), never an overwrite: the stored rows
/// are unchanged.
#[test]
fn t2_append_insert_if_absent_onto_existing_rows_is_refused() {
    let s = audit(Some(TA));
    let store = Store::default();
    // an event at seq 1 with no head
    let mut t = store.txn(&s);
    t.put_if_revision(
        &AdminAuditEventKey {
            partition: 0,
            seq: 1,
        },
        &AdminAuditEvent::new(vec![0x01; 8]).unwrap(),
        None,
    )
    .unwrap();
    block_on(t.commit(None)).unwrap();
    let before = store.snapshot();
    assert_eq!(
        code(append_and_commit(&store, &s, draft(10))),
        md::MD_CONFLICT
    );
    assert_eq!(store.snapshot(), before);
    // a batch onto an existing batch
    plant_batch(&store, Some(TA), 1, &t2_batch(Some(TA), 1, 1));
    let before = store.snapshot();
    let sl = sealer(Some(TA));
    let mut t = store.txn(&sl);
    t.put_if_revision(
        &AdminAuditBatchKey {
            partition: 0,
            batch_seq: 1,
        },
        &t2_batch(Some(TA), 1, 2),
        None,
    )
    .unwrap();
    assert_eq!(code(block_on(t.commit(None))), md::MD_CONFLICT);
    assert_eq!(store.snapshot(), before);
}

/// The race on an empty chain: two AdminAuditSeal transactions both insert batch_seq 1; one commits and the other
/// conflicts, never both. ALLOW: the sealer's `batch_seq + 1` insert after its locking read of the newest batch.
#[test]
fn t2_seal_two_sealers_race_on_batch_1_one_commits() {
    let store = Store::default();
    let sl = sealer(Some(TA));
    let k1 = AdminAuditBatchKey {
        partition: 0,
        batch_seq: 1,
    };
    let mut a = store.txn(&sl);
    let mut b = store.txn(&sl);
    a.put_if_revision(&k1, &t2_batch(Some(TA), 1, 1), None)
        .unwrap();
    b.put_if_revision(&k1, &t2_batch(Some(TA), 1, 2), None)
        .unwrap();
    block_on(a.commit(None)).unwrap();
    assert_eq!(code(block_on(b.commit(None))), md::MD_CONFLICT);
    assert_eq!(store.family_rows(&sl, 0x22).len(), 1);
    // ALLOW: batch_seq + 1 after reading batch 1 for update
    let mut t = store.txn(&sl);
    let cur = block_on(t.get_for_update::<AdminAuditBatch>(&k1))
        .unwrap()
        .unwrap();
    assert_eq!(cur.revision, 1);
    t.put_if_revision(
        &AdminAuditBatchKey {
            partition: 0,
            batch_seq: 2,
        },
        &t2_batch(Some(TA), 2, 3),
        None,
    )
    .unwrap();
    block_on(t.commit(None)).unwrap();
    assert_eq!(store.family_rows(&sl, 0x22).len(), 2);
    // the append now reads the newest batch (sealed through 3)
    plant_head(&store, Some(TA), 4);
    let p = append_and_commit(&store, &audit(Some(TA)), draft(10)).unwrap();
    assert_eq!((p.seq, p.lag), (4, 0));
}

/// Isolation: tenant A's stream never sees tenant B's head or batches, nor the system's, and the reverse. B at the
/// floor does not refuse A; A's append touches only A's rows.
#[test]
fn t2_append_scopes_are_isolated_from_each_other() {
    let store = Store::default();
    plant_head(&store, Some(TB), 2000);
    plant_head(&store, None, 3000);
    let before_b = store.head(&audit(Some(TB)));
    let p = append_and_commit(&store, &audit(Some(TA)), draft(10)).unwrap();
    assert_eq!((p.seq, p.lag), (1, 0));
    assert_eq!(store.head(&audit(Some(TA))), Some(2));
    assert_eq!(store.head(&audit(Some(TB))), before_b);
    assert_eq!(store.head(&audit(None)), Some(3000));
    // B and the system are at the floor: refused, without touching A
    for other in [Some(TB), None] {
        assert_eq!(
            code(append_and_commit(&store, &audit(other), draft(10))),
            tel::TEL_AUDIT_RESERVE_FULL
        );
    }
    assert_eq!(store.family_rows(&audit(Some(TA)), 0x20).len(), 1);
    assert!(store.family_rows(&audit(Some(TB)), 0x20).is_empty());
    assert!(store.family_rows(&audit(None), 0x20).is_empty());
}

/// The commit rule of the audit scopes: self-marked, so a marker is refused by the gate.
#[test]
fn t2_append_scope_writes_no_marker() {
    let s = audit(Some(TA));
    let store = Store::default();
    let mut t = store.txn(&s);
    block_on(append_admin_audit(&mut t, &s, draft(10))).unwrap();
    let m = MarkerPut::standalone(nv_stx_metadata::records::publication::PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![3; 16],
        key: b"k".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    })
    .unwrap();
    assert_eq!(code(block_on(t.commit(Some(m)))), md::MD_SCOPE_VIOLATION);
    assert!(store.snapshot().is_empty());
}

/// The tiers at the budget's edges, from SEAM-18's classifier (an independent restatement of the note's table).
#[test]
fn t2_append_budget_tiers_match_the_note() {
    let tier = |lag| tier_of(lag, T2_HEAD_BUDGET);
    assert_eq!(tier(767), ReserveTier::Normal);
    assert_eq!(tier(768), ReserveTier::Warn);
    assert_eq!(tier(921), ReserveTier::Warn);
    assert_eq!(tier(922), ReserveTier::MutationFloor);
    assert_eq!(tier(1003), ReserveTier::MutationFloor);
    assert_eq!(tier(1004), ReserveTier::RecoveryFloor);
}
