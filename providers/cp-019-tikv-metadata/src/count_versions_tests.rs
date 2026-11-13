//! S4.2 task 8b: `count_bucket_versions` against a versioned in-memory store (CT-MD-61's count half, unit part).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use core::pin::pin;
use core::task::{Context, Poll, Waker};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nv_stx_errors::{Deadline, ErrorCode};
use nv_stx_metadata::authority::{ObjectVersionOrderKey, Record, RecordKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::deployment_gc::{InstanceRef, LeaseKind, ProtectedTimestampLease};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{InternalGenerationId, NamespaceId, TenantId};
use nv_stx_types::name::ObjectKey;

fn block_on<F: Future>(f: F) -> F::Output {
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
            return v;
        }
    }
}

fn code(e: &MdError) -> ErrorCode {
    e.code()
}

/// Every key's committed values, oldest first, each with its commit timestamp.
type Versions = BTreeMap<Vec<u8>, Vec<(u64, Vec<u8>)>>;

#[derive(Default)]
struct Store {
    rows: Mutex<Versions>,
    ts: Mutex<u64>,
    scans: AtomicUsize,
    /// Layout 4: answer every stored grouped head row under its logical `0x10` key, as `PlacedSnap` does.
    heads_grouped: bool,
}

impl Store {
    fn commit(&self, writes: Vec<(Vec<u8>, Vec<u8>)>) -> u64 {
        let mut ts = self.ts.lock().unwrap();
        *ts += 1;
        let mut rows = self.rows.lock().unwrap();
        for (k, v) in writes {
            rows.entry(k).or_default().push((*ts, v));
        }
        *ts
    }
}

#[derive(Clone, Default)]
struct Source(Arc<Store>);

struct Raw {
    store: Arc<Store>,
    ts: u64,
}

impl Raw {
    fn at(&self, vs: &[(u64, Vec<u8>)]) -> Option<Vec<u8>> {
        vs.iter()
            .rev()
            .find(|(at, _)| *at <= self.ts)
            .map(|(_, v)| v.clone())
    }
}

impl PolicySnapshot for Raw {
    async fn get(&mut self, key: Vec<u8>) -> Result<Option<Vec<u8>>, MdError> {
        let rows = self.store.rows.lock().unwrap();
        Ok(rows.get(&key).and_then(|vs| self.at(vs)))
    }

    async fn scan(
        &mut self,
        start: Vec<u8>,
        end: Vec<u8>,
        limit: u32,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, MdError> {
        self.store.scans.fetch_add(1, Ordering::SeqCst);
        let place = if self.store.heads_grouped {
            Placement::HEADS_GROUPED
        } else {
            Placement::default()
        };
        let rows = self.store.rows.lock().unwrap();
        Ok(rows
            .range(start..end)
            .filter_map(|(k, vs)| self.at(vs).map(|v| (place.logical_key(k.clone()), v)))
            .take(limit as usize)
            .collect())
    }
}

impl SnapshotSource for Source {
    type Raw = Raw;
    async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, Raw), MdError> {
        let ts = at.unwrap_or_else(|| *self.0.ts.lock().unwrap());
        Ok((
            ts,
            Raw {
                store: Arc::clone(&self.0),
                ts,
            },
        ))
    }
}

const BUCKET: u8 = 0x30;
const LEASE: u8 = 0x51;

fn tenant() -> TenantId {
    TenantId::from_bytes([1; 16]).unwrap()
}
fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}
fn lease_id(l: u8) -> MvccLeaseId {
    MvccLeaseId::from_bytes([l; 16]).unwrap()
}
fn scope_for(purpose: ScopePurpose, n: u8, budget: Duration) -> MetadataScope {
    MetadataScope::for_grant_test(
        tenant(),
        ns(n),
        purpose,
        None,
        Deadline::after(Instant::now(), budget),
    )
}
fn metering(n: u8) -> MetadataScope {
    scope_for(ScopePurpose::MeteringReconcile, n, Duration::from_secs(5))
}

/// The stored value of `body` under `key`, stamped as owned by `owner`, revision 1.
fn value<R: Record>(owner: &MetadataScope, key: &[u8], body: &R) -> Vec<u8> {
    let (kh, _) = validate_key(key).unwrap();
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *owner.tenant_id().unwrap().as_bytes(),
        owner_namespace: *owner.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let v = encode_value(&kh, &h, &b).unwrap();
    decode_record::<R>(key, &v).unwrap();
    v
}

/// ObjectVersionOrder `0x19` row `seq` of `key` in bucket `b` of `owner`'s namespace.
fn order(owner: &MetadataScope, b: u8, key: &str, seq: u64, kind: EntryKind) -> (Vec<u8>, Vec<u8>) {
    let k = ObjectVersionOrderKey {
        bucket: bucket(b),
        key: ObjectKey::from_wire_bytes(key.as_bytes()).unwrap(),
        version_seq: seq,
    }
    .encode(owner)
    .unwrap();
    let body = ObjectVersionOrder {
        generation: InternalGenerationId::from_bytes([u8::try_from(seq % 250 + 1).unwrap(); 16])
            .unwrap()
            .as_bytes()
            .to_vec(),
        kind: kind as i32,
    };
    let v = value(owner, &k, &body);
    (k, v)
}

/// A row of logical family `family` in `key`'s object group whose value is no record at all: a count that decoded
/// it would fail, so its presence proves the count never reads a non-`0x19` body.
fn junk(owner: &MetadataScope, b: u8, key: &str, family: u8) -> (Vec<u8>, Vec<u8>) {
    let mut k = KeyBuf::object_group(
        owner.tenant_id().unwrap().as_bytes(),
        owner.namespace_id().unwrap().as_bytes(),
        bucket(b).as_bytes(),
        key.as_bytes(),
        family,
    )
    .unwrap();
    k.id(&[0x77; 16]).unwrap();
    (k.as_bytes().to_vec(), b"not a record".to_vec())
}

fn lease_row(id: u8, owner_ns: u8, protected_ts: u64, state: LeaseState) -> (Vec<u8>, Vec<u8>) {
    let key = dg::lease_key(lease_id(id).as_bytes()).unwrap();
    let body = ProtectedTimestampLease {
        lease_id: vec![id; 16],
        owner_scope: OwnerScopeKind::Namespace as i32,
        owner_tenant: tenant().as_bytes().to_vec(),
        owner_namespace: ns(owner_ns).as_bytes().to_vec(),
        kind: LeaseKind::SnapshotInventory as i32,
        protected_ts,
        registered_ts: protected_ts,
        expires_at_tso_ms: 1_000,
        max_until_tso_ms: 2_000,
        holder_instance: Some(InstanceRef {
            instance_id: vec![7; 16],
            generation: 1,
        }),
        holder_epoch: 1,
        state: state as i32,
        ..ProtectedTimestampLease::default()
    };
    let v = dg::encode_record(&key, &body, 1).unwrap();
    (key, v)
}

fn safe_point_row(ts: u64) -> (Vec<u8>, Vec<u8>) {
    let key = dg::safe_point_key().unwrap();
    let body = SafePoint {
        safe_point_ts: ts,
        coordinator_epoch: 1,
        last_gc_call_outcome: nv_stx_metadata::records::deployment_gc::GcCallOutcome::NoneYet
            as i32,
        ..SafePoint::default()
    };
    let v = dg::encode_record(&key, &body, 1).unwrap();
    (key, v)
}

/// The fixture of CT-MD-61: in namespace 2's bucket, key `a` has two versions and a delete marker, key `b` one
/// version, and key `c` two successive null-version rows; each group also holds a head and a version row that are not
/// records. Bucket 0x31 of namespace 2 and bucket 0x30 of namespace 3 hold rows that are not counted. The lease of
/// namespace 2 protects that state, and one more version of `b` and one more delete marker of `c` are published after
/// it.
fn fixture() -> (Source, u64) {
    fixture_in(Source::default())
}

/// A layout-4 head row of `key` in bucket `b` of `owner`'s namespace, stored where layout 4 stores it: the group
/// prefix, then the head's family byte with an empty tail (`head_place.rs`). Its value is no record (never decoded).
fn grouped_head(owner: &MetadataScope, b: u8, key: &str) -> (Vec<u8>, Vec<u8>) {
    let k = KeyBuf::object_group(
        owner.tenant_id().unwrap().as_bytes(),
        owner.namespace_id().unwrap().as_bytes(),
        bucket(b).as_bytes(),
        key.as_bytes(),
        0x10,
    )
    .unwrap();
    let stored = k.as_bytes().to_vec();
    // the store answers it under its logical 0x10 key, and maps that back to this stored key
    let logical = Placement::HEADS_GROUPED.logical_key(stored.clone());
    assert_eq!(logical[34], 0x10);
    assert_eq!(Placement::HEADS_GROUPED.store_key(logical), stored);
    (stored, b"a head".to_vec())
}

/// The CT-MD-61 fixture on a layout-4 store: every object of namespace 2's bucket also has its head in its group.
fn layout4_fixture() -> (Source, u64) {
    let src = Source(Arc::new(Store {
        heads_grouped: true,
        ..Store::default()
    }));
    let s2 = metering(2);
    src.0.commit(vec![
        grouped_head(&s2, BUCKET, "a"),
        grouped_head(&s2, BUCKET, "b"),
        grouped_head(&s2, BUCKET, "c"),
        grouped_head(&s2, 0x31, "a"),
    ]);
    fixture_in(src)
}

fn fixture_in(src: Source) -> (Source, u64) {
    let s2 = metering(2);
    let s3 = metering(3);
    src.0.commit(vec![
        order(&s2, BUCKET, "a", 1, EntryKind::Object),
        order(&s2, BUCKET, "a", 2, EntryKind::Object),
        order(&s2, BUCKET, "a", 3, EntryKind::DeleteMarker),
        order(&s2, BUCKET, "b", 1, EntryKind::Object),
        order(&s2, BUCKET, "c", 1, EntryKind::Object),
        order(&s2, BUCKET, "c", 2, EntryKind::Object),
        junk(&s2, BUCKET, "a", 0x10),
        junk(&s2, BUCKET, "a", 0x11),
        junk(&s2, BUCKET, "c", 0x11),
        order(&s2, 0x31, "a", 1, EntryKind::Object),
        order(&s3, BUCKET, "a", 1, EntryKind::DeleteMarker),
        order(&s3, BUCKET, "z", 1, EntryKind::Object),
    ]);
    // no SafePoint row yet (a stored SafePoint is never 0): the lease's timestamp is the next commit's
    let leased = src.0.commit(Vec::new());
    src.0.commit(vec![
        lease_row(LEASE, 2, leased, LeaseState::Active),
        lease_row(0x52, 3, leased, LeaseState::Active),
        lease_row(0x53, 2, leased, LeaseState::Fenced),
        lease_row(0x54, 2, leased, LeaseState::Released),
        lease_row(0x55, 2, leased, LeaseState::Expired),
    ]);
    src.0.commit(vec![
        order(&s2, BUCKET, "b", 2, EntryKind::Object),
        order(&s2, BUCKET, "c", 3, EntryKind::DeleteMarker),
    ]);
    (src, leased)
}

fn run(
    src: &Source,
    scope: &MetadataScope,
    lease: u8,
    b: u8,
    batch: u32,
) -> Result<BucketVersionCount, MdError> {
    block_on(count(src, scope, &lease_id(lease), bucket(b), batch))
}

/// ALLOW: a MeteringReconcile scope under its own namespace's Active lease gets exactly the bucket's version and
/// delete-marker rows at the lease's timestamp. The later version and delete marker are not counted, and nothing of
/// another bucket or namespace is. The counts are the same in reads of 2 keys as in one read, and the junk rows
/// (no records) were never decoded.
#[test]
fn s42_8b_counts_the_buckets_order_rows_at_the_lease_timestamp() {
    let (src, leased) = fixture();
    let want = BucketVersionCount {
        bucket_id: bucket(BUCKET),
        snapshot_ts: leased,
        versions: 5,
        delete_markers: 1,
    };
    assert_eq!(
        run(&src, &metering(2), LEASE, BUCKET, COUNT_SCAN_BATCH).unwrap(),
        want
    );
    let before = src.0.scans.load(Ordering::SeqCst);
    assert_eq!(run(&src, &metering(2), LEASE, BUCKET, 2).unwrap(), want);
    // 9 rows in the bucket's group range at the lease timestamp, 2 per read: 5 reads
    assert_eq!(src.0.scans.load(Ordering::SeqCst) - before, 5);
    // the same scope's other bucket: its own rows only
    let other = run(&src, &metering(2), LEASE, 0x31, COUNT_SCAN_BATCH).unwrap();
    assert_eq!((other.versions, other.delete_markers), (1, 0));
}

/// A foreign bucket ID (one that exists only in namespace 3) and a bucket ID that exists nowhere both answer zero
/// counts: the answer says nothing about other namespaces.
#[test]
fn s42_8b_a_foreign_and_a_missing_bucket_both_count_zero() {
    let (src, leased) = fixture();
    let s3 = metering(3);
    src.0
        .commit(vec![order(&s3, 0x44, "q", 1, EntryKind::Object)]);
    for b in [0x44, 0x45] {
        let c = run(&src, &metering(2), LEASE, b, COUNT_SCAN_BATCH).unwrap();
        assert_eq!(
            c,
            BucketVersionCount {
                bucket_id: bucket(b),
                snapshot_ts: leased,
                versions: 0,
                delete_markers: 0,
            }
        );
    }
}

/// DENY: any purpose other than MeteringReconcile is MD_SCOPE_VIOLATION before any read, and so is namespace 3's
/// lease under namespace 2's scope. ALLOW: namespace 3's scope under its own lease counts its own rows.
#[test]
fn s42_8b_other_purposes_and_other_owners_leases_are_refused() {
    let (src, _) = fixture();
    for p in [
        ScopePurpose::ObjectIo,
        ScopePurpose::LbAdapter,
        ScopePurpose::Management,
        ScopePurpose::BackupRead,
        ScopePurpose::GcPlanning,
        ScopePurpose::OutboxScan,
    ] {
        let before = src.0.scans.load(Ordering::SeqCst);
        let e = run(
            &src,
            &scope_for(p, 2, Duration::from_secs(5)),
            LEASE,
            BUCKET,
            COUNT_SCAN_BATCH,
        )
        .unwrap_err();
        assert_eq!(code(&e), md::MD_SCOPE_VIOLATION, "{p:?}");
        assert_eq!(src.0.scans.load(Ordering::SeqCst), before, "{p:?} read");
    }
    let e = run(&src, &metering(2), 0x52, BUCKET, COUNT_SCAN_BATCH).unwrap_err();
    assert_eq!(code(&e), md::MD_SCOPE_VIOLATION);
    let own = run(&src, &metering(3), 0x52, BUCKET, COUNT_SCAN_BATCH).unwrap();
    assert_eq!((own.versions, own.delete_markers), (1, 1));
}

/// A lease that is absent, Fenced, Released or Expired, or whose protected timestamp is at or below the SafePoint,
/// is MD_LEASE_FENCED with no count.
#[test]
fn s42_8b_a_lease_that_no_longer_protects_is_fenced() {
    let (src, leased) = fixture();
    for l in [0x60, 0x53, 0x54, 0x55] {
        let e = run(&src, &metering(2), l, BUCKET, COUNT_SCAN_BATCH).unwrap_err();
        assert_eq!(code(&e), md::MD_LEASE_FENCED, "lease {l:#x}");
    }
    src.0.commit(vec![safe_point_row(leased)]);
    let e = run(&src, &metering(2), LEASE, BUCKET, COUNT_SCAN_BATCH).unwrap_err();
    assert_eq!(code(&e), md::MD_LEASE_FENCED);
}

/// A lease fenced while the count reads (here, after its first read of 2 keys) fails the call with
/// MD_LEASE_FENCED, never a short count.
#[test]
fn s42_8b_a_lease_fenced_during_the_scan_is_no_count() {
    struct Fencing(Source, u64);
    impl SnapshotSource for Fencing {
        type Raw = Raw;
        async fn raw_snapshot(&self, at: Option<u64>) -> Result<(u64, Raw), MdError> {
            if at.is_some() {
                // the pinned scan snapshot: the coordinator fences the lease and advances past it meanwhile
                self.0.0.commit(vec![
                    lease_row(LEASE, 2, self.1, LeaseState::Fenced),
                    safe_point_row(self.1),
                ]);
            }
            self.0.raw_snapshot(at).await
        }
    }
    let (src, leased) = fixture();
    let e = block_on(count(
        &Fencing(src, leased),
        &metering(2),
        &lease_id(LEASE),
        bucket(BUCKET),
        2,
    ))
    .unwrap_err();
    assert_eq!(code(&e), md::MD_LEASE_FENCED);
}

/// Past the scope's deadline the call is MD_DEADLINE, never a partial count.
#[test]
fn s42_8b_past_the_deadline_is_md_deadline() {
    let (src, _) = fixture();
    let s = scope_for(ScopePurpose::MeteringReconcile, 2, Duration::ZERO);
    std::thread::sleep(Duration::from_millis(2));
    let e = run(&src, &s, LEASE, BUCKET, 2).unwrap_err();
    assert_eq!(code(&e), md::MD_DEADLINE);
}

/// M1 (review of #2132): on a layout-4 store, a non-empty bucket counts exactly as on layout 3. Its heads are stored
/// in the group but answered under their logical 0x10 key, and are not counted. Every read size from 1 to 5 rows
/// (so reads that end on a head row) gives the same counts, with no row read twice and no read outside the group
/// range: 3 heads + 9 rows = 12 rows, so a 1-row read takes 12 reads plus the empty one.
#[test]
fn s42_c1_m1_a_layout4_bucket_counts_its_rows_and_skips_its_heads() {
    let (src, leased) = layout4_fixture();
    let want = BucketVersionCount {
        bucket_id: bucket(BUCKET),
        snapshot_ts: leased,
        versions: 5,
        delete_markers: 1,
    };
    for batch in 1..=5 {
        let before = src.0.scans.load(Ordering::SeqCst);
        assert_eq!(
            run(&src, &metering(2), LEASE, BUCKET, batch).unwrap(),
            want,
            "batch {batch}"
        );
        let reads = src.0.scans.load(Ordering::SeqCst) - before;
        assert_eq!(reads, 12 / batch as usize + 1, "batch {batch}");
    }
    assert_eq!(
        run(&src, &metering(2), LEASE, BUCKET, COUNT_SCAN_BATCH).unwrap(),
        want
    );
    // the other bucket's head is its own; its one version row is still counted
    let other = run(&src, &metering(2), LEASE, 0x31, 1).unwrap();
    assert_eq!((other.versions, other.delete_markers), (1, 0));
}

/// M2 (review of #2132): one read's largest possible answer (every row a largest key and a largest stored value, an
/// inline ObjectVersion) stays within CP-019's batch answer budget below the 4 MiB client cap, and within §3.23's
/// 10,000 examined keys.
#[test]
fn s42_c1_m2_one_read_fits_the_client_answer_cap() {
    const ROW: usize = MAX_KEY_LEN + MAX_STORED_VALUE_LEN + PAIR_FRAMING;
    const {
        assert!(COUNT_SCAN_BATCH >= 1);
        assert!(COUNT_SCAN_BATCH <= COUNT_EXAMINED_MAX);
        assert!(BATCH_ANSWER_BUDGET < 4 << 20);
    }
    let batch = usize::try_from(COUNT_SCAN_BATCH).unwrap();
    assert!(batch * ROW <= BATCH_ANSWER_BUDGET);
    // and it is the most that fit: one more row would not
    assert!((batch + 1) * ROW > BATCH_ANSWER_BUDGET);
}
