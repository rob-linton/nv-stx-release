//! S6.27 engine half: the per-drive workers' parallelism, buffers, routing and fail-closed latch.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, GatherBatch, PfError, ReadRequest, StoreOps, StoreScope,
    WriteBatch, WriteIo,
};
use nv_stx_errors::{ErrorCode, NvStxError, err, pf};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::record::RecordKind;
use nv_stx_format::segment::LaneClass;
use nv_stx_object_io::pipeline::drive_io::{DriveId, DriveIo, OwnedRecord, WriteJob};
use nv_stx_object_io::pipeline::put::RAW;
use nv_stx_types::id::{
    AllocationId, NamespaceId, RecordId, ScopedCapabilityId, SecurityDomainId, StagingLeaseId,
    TenantId,
};

use super::{DriveConfig, DriveSet, PoolIdOf};

const A: DriveId = [0xA1; 16];
const B: DriveId = [0xB2; 16];

/// Holds every arriving writer until `want` have arrived, or `timeout` passes (then it reports false).
struct Gate {
    arrived: Mutex<usize>,
    cv: Condvar,
    want: usize,
    timeout: Duration,
}

impl Gate {
    fn new(want: usize, timeout: Duration) -> Arc<Self> {
        Arc::new(Self {
            arrived: Mutex::new(0),
            cv: Condvar::new(),
            want,
            timeout,
        })
    }

    fn arrive_and_wait(&self) -> bool {
        let mut n = self.arrived.lock().unwrap();
        *n += 1;
        self.cv.notify_all();
        let (n, _) = self
            .cv
            .wait_timeout_while(n, self.timeout, |n| *n < self.want)
            .unwrap();
        *n >= self.want
    }
}

#[derive(Default)]
struct Fake {
    id: DriveId,
    gate: Mutex<Option<Arc<Gate>>>,
    fail: Mutex<Option<ErrorCode>>,
    read_answer: Mutex<Option<ErrorCode>>,
    panic: AtomicBool,
    writes: AtomicUsize,
    reads: AtomicUsize,
    payload_ptrs: Mutex<Vec<usize>>,
    /// S6.27: each gathered record's parts as (address, length), in order.
    gathered_parts: Mutex<Vec<Vec<(usize, usize)>>>,
    /// S6.29 q121: every batch the store was handed, flat or gathered, as (its record count, its write hint).
    hints: Mutex<Vec<(usize, WriteIo)>>,
}

/// The test's handle and the set's pool share one [`Fake`].
struct Pool(Arc<Fake>);

impl PoolIdOf for Pool {
    fn pool_id(&self) -> DriveId {
        self.0.id
    }
}

fn refusal(code: ErrorCode) -> PfError {
    NvStxError::builder(code).build()
}

impl EncodedStore for Pool {
    #[allow(clippy::panic, reason = "the test's injected worker panic")]
    async fn write_records(
        &self,
        _: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        let f = &self.0;
        f.writes.fetch_add(1, Ordering::SeqCst);
        f.hints
            .lock()
            .unwrap()
            .push((batch.records.len(), batch.io));
        f.payload_ptrs
            .lock()
            .unwrap()
            .extend(batch.records.iter().map(|r| r.payload.as_ptr() as usize));
        if f.panic.load(Ordering::SeqCst) {
            panic!("injected worker panic");
        }
        let gate = f.gate.lock().unwrap().clone();
        // the other drive's batch never started while this one waited: the writes were serialized
        if let Some(g) = gate
            && !g.arrive_and_wait()
        {
            return Err(refusal(err::ERR_INTERNAL));
        }
        if let Some(code) = *f.fail.lock().unwrap() {
            return Err(refusal(code));
        }
        Ok(Vec::new())
    }

    // S6.27: records the parts it is handed (their memory, not their bytes); never joins them
    async fn write_records_gathered(
        &self,
        _: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        self.0
            .hints
            .lock()
            .unwrap()
            .push((batch.records.len(), batch.io));
        self.0
            .gathered_parts
            .lock()
            .unwrap()
            .extend(batch.records.iter().map(|r| {
                r.parts
                    .iter()
                    .map(|p| (p.as_ptr() as usize, p.len()))
                    .collect()
            }));
        Ok(Vec::new())
    }

    async fn read_record<'b>(
        &self,
        _: &StoreScope,
        _: ReadRequest,
        _: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        self.0.reads.fetch_add(1, Ordering::SeqCst);
        // a marker answer (never a device-class code) that shows the read reached this pool's store
        Err(refusal(
            self.0
                .read_answer
                .lock()
                .unwrap()
                .unwrap_or(pf::PF_CHECKSUM_MISMATCH),
        ))
    }
}

fn fake(id: DriveId) -> Arc<Fake> {
    Arc::new(Fake {
        id,
        ..Fake::default()
    })
}

fn set(fakes: &[&Arc<Fake>]) -> DriveSet<Pool> {
    DriveSet::new(
        fakes.iter().map(|f| Pool(Arc::clone(f))).collect(),
        DriveConfig::GENERIC,
    )
    .unwrap()
}

fn scope(allocation: u8) -> StoreScope {
    StoreScope {
        capability: ScopedCapabilityId::from_bytes([20; 16]).unwrap(),
        tenant: TenantId::from_bytes([1; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([2; 16]).unwrap(),
        allocation: AllocationId::from_bytes([allocation; 16]).unwrap(),
        allocation_generation: 1,
        ops: StoreOps::WRITE,
        writer_epoch: Some(1),
    }
}

fn job(records: usize) -> WriteJob {
    WriteJob {
        scope: scope(21),
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records: (0..records)
            .map(|i| OwnedRecord {
                record_id: RecordId::from_bytes([u8::try_from(i).unwrap() + 1; 16]).unwrap(),
                kind: RecordKind::DataChunk,
                security_domain: SecurityDomainId::from_bytes([3; 16]).unwrap(),
                representation: RAW,
                logical_length: 4096,
                payload: vec![0x5A; 4096],
                parts: Vec::new(),
                tlvs: Vec::new(),
                staging_lease: StagingLeaseId::from_bytes([4; 16]).unwrap(),
            })
            .collect(),
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    }
}

fn read_on(pool: DriveId) -> ReadRequest {
    ReadRequest {
        record_id: RecordId::from_bytes([9; 16]).unwrap(),
        security_domain: SecurityDomainId::from_bytes([3; 16]).unwrap(),
        locator: RecordLocatorV1 {
            span_len: 8192,
            offset: 8192,
            segment_generation: 1,
            pool_id: pool,
            allocation_id: [21; 16],
            segment_id: [0x33; 16],
            prefix_crc: 7,
        },
        range: None,
    }
}

async fn read_code(s: &DriveSet<Pool>, pool: DriveId) -> ErrorCode {
    let mut buf = vec![0u8; 16];
    match s.read_record(&scope(21), read_on(pool), &mut buf).await {
        Ok(_) => err::ERR_INTERNAL,
        Err(e) => e.code(),
    }
}

/// ALLOW (the point of S6.27's workers): two drives' batches of one PUT are in their `fdatasync` at the same time.
/// Each store holds its batch until both have started, so the test passes only if the batches really overlap. The
/// control shows the gate catches serialization: the same two stores' `write_records` joined on one task (what a
/// striped PUT could do without the workers) cannot overlap and time out.
#[tokio::test]
async fn s627_two_drives_write_their_batches_at_the_same_time() {
    // control: CP-014-style stores block inline, so joining their futures on one task runs them one after another
    let (ca, cb) = (fake(A), fake(B));
    let gate = Gate::new(2, Duration::from_millis(300));
    *ca.gate.lock().unwrap() = Some(Arc::clone(&gate));
    *cb.gate.lock().unwrap() = Some(gate);
    let (pa, pb) = (Pool(ca), Pool(cb));
    let j = job(1);
    let recs: Vec<_> = j
        .records
        .iter()
        .map(|r| nv_stx_encoded_store::store::RecordWrite {
            record_id: r.record_id,
            kind: r.kind,
            security_domain: r.security_domain,
            representation: r.representation,
            logical_length: r.logical_length,
            payload: &r.payload,
            tlvs: &r.tlvs,
            staging_lease: r.staging_lease,
        })
        .collect();
    let batch = || WriteBatch {
        lane: LaneClass::LargeSequential,
        media: MediaClass::Nvme,
        records: &recs,
        stream: None,
        io: nv_stx_encoded_store::store::WriteIo::Pool,
    };
    let (x, y) = tokio::join!(
        pa.write_records(&j.scope, batch()),
        pb.write_records(&j.scope, batch())
    );
    assert!(
        x.is_err() || y.is_err(),
        "control: inline store futures joined on one task must not overlap"
    );

    // the drives: each batch on its own drive's threads
    let (a, b) = (fake(A), fake(B));
    let gate = Gate::new(2, Duration::from_secs(10));
    *a.gate.lock().unwrap() = Some(Arc::clone(&gate));
    *b.gate.lock().unwrap() = Some(gate);
    let s = set(&[&a, &b]);
    assert_eq!(s.pools(), &[A, B]);
    let (x, y) = tokio::join!(s.write(A, job(2)), s.write(B, job(2)));
    assert!(x.receipts.is_ok(), "{:?}", x.receipts);
    assert!(y.receipts.is_ok(), "{:?}", y.receipts);
    assert_eq!(
        (
            a.writes.load(Ordering::SeqCst),
            b.writes.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
}

/// ALLOW: a job hands back exactly the buffers it was given (the same allocations, in order), and the store wrote
/// from those buffers, never a copy.
#[tokio::test]
async fn s627_a_job_hands_its_buffers_back_uncopied() {
    let a = fake(A);
    let s = set(&[&a]);
    let j = job(4);
    let given: Vec<usize> = j
        .records
        .iter()
        .map(|r| r.payload.as_ptr() as usize)
        .collect();
    let done = s.write(A, j).await;
    assert!(done.receipts.is_ok());
    let back: Vec<usize> = done.payloads.iter().map(|p| p.as_ptr() as usize).collect();
    assert_eq!(back, given, "the same buffers come back, in record order");
    assert_eq!(
        *a.payload_ptrs.lock().unwrap(),
        given,
        "the store wrote from them"
    );
}

/// S6.27 (the PUT copy-cut, item b): a job whose records hold their bytes as parts (the received windows' `Bytes`)
/// reaches the pool's store as those same parts: every part the store is handed is the very memory of the job's part,
/// at the same length, in order, and nothing goes through the flat `write_records` (which would need them joined).
/// A copy anywhere between the job and the store moves an address and fails this.
#[tokio::test]
async fn s627_a_job_of_parts_reaches_the_store_as_the_same_memory() {
    let a = fake(A);
    let s = set(&[&a]);
    let mut j = job(2);
    let windows: Vec<prost::bytes::Bytes> = (0..3u8)
        .map(|i| prost::bytes::Bytes::from(vec![i; 61_440]))
        .collect();
    for (k, r) in j.records.iter_mut().enumerate() {
        r.payload = Vec::new();
        // record 0: the first window and half the second; record 1: the rest (a window split at a record cut)
        r.parts = if k == 0 {
            vec![windows[0].clone(), windows[1].slice(..30_000)]
        } else {
            vec![windows[1].slice(30_000..), windows[2].clone()]
        };
        r.logical_length = r.parts.iter().map(|p| p.len() as u64).sum();
    }
    let given: Vec<Vec<(usize, usize)>> = j
        .records
        .iter()
        .map(|r| {
            r.parts
                .iter()
                .map(|p| (p.as_ptr() as usize, p.len()))
                .collect()
        })
        .collect();
    let done = s.write(A, j).await;
    assert!(done.receipts.is_ok());
    assert_eq!(
        *a.gathered_parts.lock().unwrap(),
        given,
        "the store got the job's own parts"
    );
    assert_eq!(a.writes.load(Ordering::SeqCst), 0, "no flat (joined) write");
    // the parts were the windows' memory to begin with
    assert_eq!(given[0][0].0, windows[0].as_ptr() as usize);
    assert_eq!(given[1][0].0, windows[1].as_ptr() as usize + 30_000);
}

/// S6.29 q121 (SEAM-04 owner's condition 2): the drive writer never merges jobs, so jobs of different write hints in
/// flight at once on one drive each reach the store as their own batch under their own hint, flat and gathered: the
/// store sees exactly the (record count, hint) pairs it was sent, each once, and no batch under another's hint.
#[tokio::test]
async fn s629_jobs_of_different_hints_each_reach_the_store_under_their_own() {
    let a = fake(A);
    let s = set(&[&a]);
    let hinted = |records: usize, io: WriteIo, gathered: bool| {
        let mut j = job(records);
        j.io = io;
        if gathered {
            for r in &mut j.records {
                r.parts = vec![prost::bytes::Bytes::from(core::mem::take(&mut r.payload))];
            }
        }
        j
    };
    let sent = [
        (1, WriteIo::Direct, false),
        (2, WriteIo::Buffered, false),
        (3, WriteIo::Pool, false),
        (4, WriteIo::Direct, true),
        (5, WriteIo::Buffered, true),
        (6, WriteIo::Pool, true),
    ];
    let (d1, d2, d3, d4, d5, d6) = tokio::join!(
        s.write(A, hinted(sent[0].0, sent[0].1, sent[0].2)),
        s.write(A, hinted(sent[1].0, sent[1].1, sent[1].2)),
        s.write(A, hinted(sent[2].0, sent[2].1, sent[2].2)),
        s.write(A, hinted(sent[3].0, sent[3].1, sent[3].2)),
        s.write(A, hinted(sent[4].0, sent[4].1, sent[4].2)),
        s.write(A, hinted(sent[5].0, sent[5].1, sent[5].2)),
    );
    for d in [d1, d2, d3, d4, d5, d6] {
        assert!(d.receipts.is_ok());
    }
    let mut got = a.hints.lock().unwrap().clone();
    got.sort_by_key(|(n, _)| *n);
    let want: Vec<(usize, WriteIo)> = sent.iter().map(|(n, io, _)| (*n, *io)).collect();
    assert_eq!(
        got, want,
        "each job once, as its own batch, under its own hint"
    );
    assert_eq!(
        a.gathered_parts.lock().unwrap().len(),
        4 + 5 + 6,
        "harness: the last three went gathered"
    );
}

/// DENY (S6.27 R2): a device-class failure on one drive stops the node's writes on every drive before any I/O and
/// refuses reads on that pool before the store is asked; ALLOW: reads on the live pool still reach its store.
#[tokio::test]
async fn s627_a_failed_drive_stops_every_write_and_its_pools_reads() {
    let (a, b) = (fake(A), fake(B));
    *a.fail.lock().unwrap() = Some(pf::PF_FLUSH_FAILED);
    let s = set(&[&a, &b]);
    let failed = s.write(A, job(1)).await;
    assert_eq!(failed.receipts.unwrap_err().code(), pf::PF_FLUSH_FAILED);
    assert!(s.writes_stopped());

    // DENY: the other drive takes no write, through either entry point, and its store is never called
    let refused = s.write(B, job(3)).await;
    assert_eq!(refused.receipts.unwrap_err().code(), pf::PF_POOL_READ_ONLY);
    assert_eq!(
        refused.payloads.len(),
        3,
        "a refused job hands its buffers back"
    );
    s.bind_allocation([21; 16], B).unwrap();
    let j = job(1);
    let recs: Vec<_> = j
        .records
        .iter()
        .map(|r| nv_stx_encoded_store::store::RecordWrite {
            record_id: r.record_id,
            kind: r.kind,
            security_domain: r.security_domain,
            representation: r.representation,
            logical_length: r.logical_length,
            payload: &r.payload,
            tlvs: &r.tlvs,
            staging_lease: r.staging_lease,
        })
        .collect();
    let inline = s
        .write_records(
            &j.scope,
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        )
        .await;
    assert_eq!(inline.unwrap_err().code(), pf::PF_POOL_READ_ONLY);
    assert_eq!(b.writes.load(Ordering::SeqCst), 0);

    // DENY: a read on the failed pool is refused before its store is asked
    assert_eq!(read_code(&s, A).await, pf::PF_POOL_UNAVAILABLE);
    assert_eq!(a.reads.load(Ordering::SeqCst), 0);
    // ALLOW: a read on the live pool reaches that pool's store (its marker answer)
    assert_eq!(read_code(&s, B).await, pf::PF_CHECKSUM_MISMATCH);
    assert_eq!(b.reads.load(Ordering::SeqCst), 1);
}

/// Arm main red (XO MAJOR) and the operator order (19 November 2026). ALLOW: a read that failed at the process's fd
/// limit after CP-014's own release and retry (a plain `ERR_INTERNAL`) latches no drive: writes continue on every
/// drive, the next read (the fds freed) reaches the store, and the request renders S3 500 `InternalError`, never a
/// `SlowDown` throttle or a backoff hint. DENY: a read's device error (`PF_IO`, as EIO) still latches its drive and
/// stops the node's writes, unchanged.
#[tokio::test]
async fn arm_red_an_fd_limit_read_latches_no_drive_and_a_device_error_still_does() {
    use nv_stx_errors::map::s3::{S3Resource, to_s3};
    let (a, b) = (fake(A), fake(B));
    *a.read_answer.lock().unwrap() = Some(err::ERR_INTERNAL);
    let s = set(&[&a, &b]);
    assert_eq!(read_code(&s, A).await, err::ERR_INTERNAL);
    assert!(!s.writes_stopped(), "an fd limit fails no drive");
    let s3 = to_s3(&refusal(err::ERR_INTERNAL), S3Resource::Object);
    assert_eq!(
        (s3.code, s3.http),
        ("InternalError", 500),
        "never a throttle"
    );
    *a.read_answer.lock().unwrap() = None;
    assert_eq!(read_code(&s, A).await, pf::PF_CHECKSUM_MISMATCH);
    assert_eq!(
        a.reads.load(Ordering::SeqCst),
        2,
        "the next read reached the store"
    );
    assert!(s.write(A, job(1)).await.receipts.is_ok());
    assert!(s.write(B, job(1)).await.receipts.is_ok());

    // DENY: the same read failing as the device (EIO) latches drive A, as S6.27 R2 says
    let (c, d) = (fake(A), fake(B));
    *c.read_answer.lock().unwrap() = Some(pf::PF_IO);
    let s = set(&[&c, &d]);
    assert_eq!(read_code(&s, A).await, pf::PF_IO);
    assert!(s.writes_stopped());
    assert_eq!(read_code(&s, A).await, pf::PF_POOL_UNAVAILABLE);
    assert_eq!(c.reads.load(Ordering::SeqCst), 1);
    assert_eq!(
        s.write(B, job(1)).await.receipts.unwrap_err().code(),
        pf::PF_POOL_READ_ONLY
    );
}

/// ALLOW: a refusal that is the request's, not the drive's (an ownership mismatch), stops nothing.
#[tokio::test]
async fn s627_a_request_refusal_does_not_stop_the_node() {
    let (a, b) = (fake(A), fake(B));
    *a.fail.lock().unwrap() = Some(pf::PF_OWNERSHIP_MISMATCH);
    let s = set(&[&a, &b]);
    let r = s.write(A, job(1)).await;
    assert_eq!(r.receipts.unwrap_err().code(), pf::PF_OWNERSHIP_MISMATCH);
    assert!(!s.writes_stopped());
    assert!(s.write(B, job(1)).await.receipts.is_ok());
    assert_eq!(read_code(&s, A).await, pf::PF_CHECKSUM_MISMATCH);
}

/// DENY: a read whose locator names a pool this node did not open, or a write to one, is refused and runs nothing.
#[tokio::test]
async fn s627_an_unknown_pool_is_refused_and_nothing_runs() {
    let a = fake(A);
    let s = set(&[&a]);
    let r = s.write(B, job(2)).await;
    assert_eq!(r.receipts.unwrap_err().code(), pf::PF_POOL_UNAVAILABLE);
    assert_eq!(r.payloads.len(), 2);
    assert_eq!(read_code(&s, B).await, pf::PF_POOL_UNAVAILABLE);
    assert_eq!(
        (
            a.writes.load(Ordering::SeqCst),
            a.reads.load(Ordering::SeqCst)
        ),
        (0, 0)
    );
    assert!(!s.writes_stopped());
    assert_eq!(
        s.bind_allocation([21; 16], B).unwrap_err().code(),
        pf::PF_POOL_UNAVAILABLE
    );
}

/// ALLOW (N = 1 unchanged): with one pool every scope routes to it, as today. With two, an allocation is routed only
/// once bound to its pool (DENY before).
#[tokio::test]
async fn s627_scope_routing_one_pool_and_bound_allocations() {
    async fn inline(s: &DriveSet<Pool>, allocation: u8) -> Result<(), PfError> {
        let j = job(1);
        let recs: Vec<_> = j
            .records
            .iter()
            .map(|r| nv_stx_encoded_store::store::RecordWrite {
                record_id: r.record_id,
                kind: r.kind,
                security_domain: r.security_domain,
                representation: r.representation,
                logical_length: r.logical_length,
                payload: &r.payload,
                tlvs: &r.tlvs,
                staging_lease: r.staging_lease,
            })
            .collect();
        s.write_records(
            &scope(allocation),
            WriteBatch {
                lane: LaneClass::LargeSequential,
                media: MediaClass::Nvme,
                records: &recs,
                stream: None,
                io: nv_stx_encoded_store::store::WriteIo::Pool,
            },
        )
        .await
        .map(|_| ())
    }
    let one = fake(A);
    let s1 = set(&[&one]);
    assert!(inline(&s1, 77).await.is_ok());
    assert_eq!(one.writes.load(Ordering::SeqCst), 1);
    assert_eq!(read_code(&s1, A).await, pf::PF_CHECKSUM_MISMATCH);

    let (a, b) = (fake(A), fake(B));
    let s2 = set(&[&a, &b]);
    assert_eq!(
        inline(&s2, 77).await.unwrap_err().code(),
        pf::PF_POOL_UNAVAILABLE
    );
    s2.bind_allocation([77; 16], B).unwrap();
    assert!(inline(&s2, 77).await.is_ok());
    assert_eq!(
        (
            a.writes.load(Ordering::SeqCst),
            b.writes.load(Ordering::SeqCst)
        ),
        (0, 1)
    );
}

/// DENY: a worker panic fails its job (`ERR_PANIC_CONTAINED`), never the caller, and stops the node's writes; the
/// drive's other threads keep answering (with the refusal).
#[tokio::test]
async fn s627_a_worker_panic_fails_its_job_and_stops_writes() {
    let a = fake(A);
    a.panic.store(true, Ordering::SeqCst);
    let s = set(&[&a]);
    let r = s.write(A, job(1)).await;
    assert_eq!(r.receipts.unwrap_err().code(), err::ERR_PANIC_CONTAINED);
    assert_eq!(r.payloads.len(), 1);
    assert!(s.writes_stopped());
    let next = s.write(A, job(1)).await;
    assert_eq!(next.receipts.unwrap_err().code(), pf::PF_POOL_READ_ONLY);
}

/// A set with two pools of one ID, or no pool, is refused; dropping a set joins its threads.
#[test]
fn s627_a_set_refuses_duplicate_or_no_pools_and_joins_on_drop() {
    let (a, a2) = (fake(A), fake(A));
    assert!(
        DriveSet::new(vec![Pool(a), Pool(a2)], DriveConfig::BLUEFIELD).is_err(),
        "two pools with one ID"
    );
    assert!(DriveSet::<Pool>::new(Vec::new(), DriveConfig::GENERIC).is_err());
    drop(set(&[&fake(B)]));
}

/// D36 #110 follow-up (measurement only): a job written through a drive records, in the caller's open Dispatch, its
/// admission wait, its queue wait and its run as one call each (`drive.admit`, `drive.queue`, `drive.run`), and the
/// write itself is unchanged; a second job folds into the same three lines.
#[tokio::test]
async fn d36_a_drive_job_records_its_admit_queue_and_run_lines() {
    let a = fake(A);
    let s = set(&[&a]);
    crate::exec::spans::open();
    assert!(s.write(A, job(2)).await.receipts.is_ok());
    assert!(s.write(A, job(1)).await.receipts.is_ok());
    let lines = crate::exec::spans::close();
    let mut ops: Vec<(&str, u32, u32)> = lines.iter().map(|c| (c.op, c.calls, c.failed)).collect();
    ops.sort_unstable();
    assert_eq!(
        ops,
        vec![
            ("drive.admit", 2, 0),
            ("drive.queue", 2, 0),
            ("drive.run", 2, 0)
        ]
    );
    // outside a Dispatch nothing is recorded and the write still succeeds
    assert!(s.write(A, job(1)).await.receipts.is_ok());
    assert!(crate::exec::spans::close().is_empty());
}
