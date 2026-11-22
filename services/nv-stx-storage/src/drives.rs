//! S6.27 (multi-drive striping within one node), the engine half: one [`Drive`] per open pool, each with its own
//! bounded queue and OS threads (SEAM-04 OD-PF-05's worker pool, made per device; §3.22 submission depth 64).
//!
//! - **Why threads.** CP-014's `write_records` runs its `pwritev` and lane `fdatasync` inline in an `async fn` with no
//!   await point (`cp-014-xfs-store/src/store.rs` `write_records`), so N batches joined on one task sync one after
//!   another. [`DriveSet`]'s [`DriveIo::write`] runs each pool's batch on that pool's threads, so the batches of one PUT
//!   sync on different drives at the same time. CP-014's lane group commit is unchanged: concurrent jobs on one lane
//!   still share its `fdatasync`.
//! - **Owned buffers.** A job owns its payloads and hands them back with its result ([`WriteDone::payloads`]), never
//!   copied (D36: lend, don't copy).
//! - **Reads (S6.27 R6′, proposed to the XO and nv-stx6, 12 November 2026).** [`DriveSet`] is also the node's
//!   [`EncodedStore`]: a read goes inline, on the GET engine's own blocking read threads, to the pool its locator names
//!   (`locator.pool_id`, SEAM-04 §3.14). A read gets no extra thread hop (object-io `get.rs`, D37's hop cost).
//! - **Fail closed (S6.27 R2).** A device-class failure (`PF_FLUSH_FAILED`, `PF_IO`, `PF_POOL_UNAVAILABLE`) or a
//!   worker panic on any pool marks that pool failed and stops the node's writes: every later write, queued or new, on
//!   every pool is refused `PF_POOL_READ_ONLY` before any I/O, and every read on the failed pool is refused
//!   `PF_POOL_UNAVAILABLE` before any byte. Reads on live pools continue. Nothing un-latches it but a restart (the pool
//!   returns to `active` only after verification and a recovery scan, SEAM-04 INV-PF-48). `fdatasync` is never retried
//!   (CP-014 poisons the lane, SEAM-04 §3.15 step 8).
//! - **Unknown pool.** A write or read naming a pool this node did not open is refused `PF_POOL_UNAVAILABLE`, and no
//!   job runs. CP-014 refuses a foreign locator itself too (defence in depth).
//! - **Shutdown.** Dropping the set stops admission, lets every queued job run and answer, then joins the threads.

use std::collections::HashMap;
use std::future::Future;
use std::panic::AssertUnwindSafe;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::sync::{Arc, Mutex, PoisonError, RwLock};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedRecord, EncodedStore, GatherBatch, GatherWrite, PfError, ReadRequest, RecordWrite,
    ScannedSegment, SegmentRef, StoreScope, WriteBatch,
};
use nv_stx_errors::{ErrorCode, NvStxError, err, pf};
use nv_stx_object_io::pipeline::drive_io::{DriveId, DriveIo, WriteDone, WriteJob};
use nv_stx_types::id::{RecordId, StagingLeaseId};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

use crate::exec::spans;

/// Jobs admitted per drive at once (SEAM-04 §3.22 "submission depth per device": 64).
pub(crate) const DRIVE_DEPTH: usize = 64;

/// A drive's thread count and depth.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct DriveConfig {
    pub(crate) threads: usize,
    pub(crate) depth: usize,
}

impl DriveConfig {
    /// The `generic-host` profile: 4 threads per drive. Buffered `pwritev` plus `fdatasync` is synchronous, so one
    /// thread is queue depth 1 on its drive; writeback stays asynchronous until the sync, so a few threads suffice.
    /// A starting value: S6.27 step 0 measures 2, 4 and 8. The storage key `drive_threads` (absent: this value) sets
    /// the thread count the GET host starts with ([`DriveConfig::with_threads`]).
    pub(crate) const GENERIC: Self = Self {
        threads: 4,
        depth: DRIVE_DEPTH,
    };

    /// This profile with `threads` threads per drive (S6.27, the `drive_threads` key; the depth is unchanged).
    pub(crate) const fn with_threads(self, threads: usize) -> Self {
        Self {
            threads,
            depth: self.depth,
        }
    }
    /// The `bluefield` profile: 2 threads per drive (8 cores, one data disk on fsp01 today).
    #[allow(
        dead_code,
        reason = "S6.27: the GET host starts GENERIC until step 0 measures the bluefield profile"
    )]
    pub(crate) const BLUEFIELD: Self = Self {
        threads: 2,
        depth: DRIVE_DEPTH,
    };
}

/// A pool's `POOL.desc` identity, as every kind-1 locator names it (SEAM-04 §3.14).
pub(crate) trait PoolIdOf {
    fn pool_id(&self) -> DriveId;
    /// s627q C1: the pool's CP-014 data-I/O counters, for the drain log (`pools::DataIoDrainLog`); `None` for a pool
    /// that has none (the test doubles).
    #[cfg(feature = "provider-cp-014")]
    fn data_io_stats(&self) -> Option<nv_stx_cp_014_xfs_store::data_io::DataIoStats> {
        None
    }
}

#[cfg(feature = "provider-cp-014")]
impl PoolIdOf for nv_stx_cp_014_xfs_store::lifecycle::OpenPool {
    fn pool_id(&self) -> DriveId {
        self.store().config().pool_id
    }
    fn data_io_stats(&self) -> Option<nv_stx_cp_014_xfs_store::data_io::DataIoStats> {
        Some(self.store().data_io_stats())
    }
}

/// S1.19 B5-11 (SEAM-04 §3.19 step 3): the torn tail a start scan found, on the pool that holds `scope`'s allocation.
/// CP-014's own calls, outside [`EncodedStore`] (no seam change): the reclaimer's pass reaches them through this.
pub(crate) trait TornTails {
    /// The torn record's unverified ID at `offset` of `segment`, `None` when its bytes hold none (cp-014
    /// `XfsStore::torn_record_id`, READ).
    fn torn_record_id(
        &self,
        scope: &StoreScope,
        segment: &[u8; 16],
        offset: u64,
    ) -> Result<Option<RecordId>, PfError>;
    /// Truncates `segment` at `cut` and seals it there; `true` when this call sealed it, `false` when it was already
    /// sealed (cp-014 `XfsStore::seal_torn_tail`, RECLAIM).
    fn seal_torn_tail(
        &self,
        scope: &StoreScope,
        segment: &[u8; 16],
        cut: u64,
    ) -> Result<bool, PfError>;
}

/// The CP-014 store behind a drive's pool (an open pool's, or a bare store's in tests).
#[cfg(feature = "provider-cp-014")]
pub(crate) trait AsXfs {
    fn xfs(&self) -> &nv_stx_cp_014_xfs_store::store::XfsStore;
}

#[cfg(feature = "provider-cp-014")]
impl AsXfs for nv_stx_cp_014_xfs_store::lifecycle::OpenPool {
    fn xfs(&self) -> &nv_stx_cp_014_xfs_store::store::XfsStore {
        self.store()
    }
}

#[cfg(feature = "provider-cp-014")]
impl AsXfs for nv_stx_cp_014_xfs_store::store::XfsStore {
    fn xfs(&self) -> &nv_stx_cp_014_xfs_store::store::XfsStore {
        self
    }
}

#[cfg(feature = "provider-cp-014")]
impl<P: EncodedStore + PoolIdOf + AsXfs> TornTails for DriveSet<P> {
    fn torn_record_id(
        &self,
        scope: &StoreScope,
        segment: &[u8; 16],
        offset: u64,
    ) -> Result<Option<RecordId>, PfError> {
        self.by_allocation(scope)?
            .store
            .xfs()
            .torn_record_id(scope, segment, offset)
    }

    fn seal_torn_tail(
        &self,
        scope: &StoreScope,
        segment: &[u8; 16],
        cut: u64,
    ) -> Result<bool, PfError> {
        use nv_stx_cp_014_xfs_store::lane::TornSeal;
        // a relocation writes, and so does a seal: refused alike once writes are stopped
        if self.writes_stopped() {
            return Err(refusal(pf::PF_POOL_READ_ONLY));
        }
        let sealed = self
            .by_allocation(scope)?
            .store
            .xfs()
            .seal_torn_tail(scope, segment, cut)?;
        Ok(matches!(sealed, TornSeal::Sealed(_)))
    }
}

/// One queued write, with the admission it holds until answered.
struct Job {
    job: WriteJob,
    reply: oneshot::Sender<(WriteDone, JobTimes)>,
    _permit: OwnedSemaphorePermit,
    /// When the job was queued (D36 #110 follow-up: its `drive.queue` span line).
    queued: Instant,
}

/// What a worker measured of one job, for the caller's spans (D36 #110 follow-up; measurement only): the time it sat
/// in the queue, and the time `run` took (the store's write, its lane and its `fdatasync`).
#[derive(Clone, Copy, Debug, Default)]
struct JobTimes {
    queue: Duration,
    run: Duration,
}

/// One pool: its store, its queue and its threads.
struct Drive<P> {
    id: DriveId,
    store: Arc<P>,
    tx: Mutex<Option<SyncSender<Job>>>,
    admit: Arc<Semaphore>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    failed: AtomicBool,
}

/// The node's open pools, one [`Drive`] each.
pub(crate) struct DriveSet<P> {
    drives: Vec<Arc<Drive<P>>>,
    ids: Vec<DriveId>,
    index: HashMap<DriveId, usize>,
    /// Which pool holds an allocation (SEAM-04 §3.6: `ALLOC.desc` names one pool), for the [`EncodedStore`] calls that
    /// carry only a scope. With one pool every allocation is on it.
    allocations: RwLock<HashMap<[u8; 16], usize>>,
    /// S6.27 R2: set once a drive failed; the node takes no more writes.
    writes_stopped: Arc<AtomicBool>,
}

fn refusal(code: ErrorCode) -> PfError {
    NvStxError::builder(code).build()
}

/// A device-class failure: the drive, not the request, is at fault.
fn device_lost(e: &PfError) -> bool {
    let c = e.code();
    c == pf::PF_FLUSH_FAILED || c == pf::PF_IO || c == pf::PF_POOL_UNAVAILABLE
}

/// Runs `f` to completion on this thread. CP-014's store futures never yield; one that does is woken by unparking.
fn block_on<F: Future>(f: F) -> F::Output {
    struct Unpark(std::thread::Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(std::thread::current())));
    let mut cx = Context::from_waker(&waker);
    let mut f = pin!(f);
    loop {
        if let Poll::Ready(v) = f.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::park();
    }
}

impl<P: EncodedStore + PoolIdOf> DriveSet<P> {
    /// One drive per pool, in the given order. Refuses (`PF_POOL_UNAVAILABLE`) an empty set, two pools with one ID, or
    /// a config with no thread or no depth; a thread that cannot be spawned refuses the whole set (`ERR_INTERNAL`).
    pub(crate) fn new(pools: Vec<P>, cfg: DriveConfig) -> Result<Self, PfError> {
        if pools.is_empty() || cfg.threads == 0 || cfg.depth == 0 {
            return Err(refusal(pf::PF_POOL_UNAVAILABLE));
        }
        let mut set = Self {
            drives: Vec::with_capacity(pools.len()),
            ids: Vec::with_capacity(pools.len()),
            index: HashMap::with_capacity(pools.len()),
            allocations: RwLock::new(HashMap::new()),
            writes_stopped: Arc::new(AtomicBool::new(false)),
        };
        // a refusal part-way drops `set`, whose `Drop` stops and joins the drives already started
        for (i, pool) in pools.into_iter().enumerate() {
            let id = pool.pool_id();
            if set.index.insert(id, i).is_some() {
                return Err(refusal(pf::PF_POOL_UNAVAILABLE));
            }
            set.ids.push(id);
            set.drives.push(Drive::start(
                id,
                pool,
                cfg,
                Arc::clone(&set.writes_stopped),
            )?);
        }
        Ok(set)
    }

    /// Records that `allocation` lives on `pool` (its `ALLOC.desc`). Refused for a pool this node did not open.
    pub(crate) fn bind_allocation(
        &self,
        allocation: [u8; 16],
        pool: DriveId,
    ) -> Result<(), PfError> {
        let i = *self
            .index
            .get(&pool)
            .ok_or_else(|| refusal(pf::PF_POOL_UNAVAILABLE))?;
        self.allocations
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(allocation, i);
        Ok(())
    }

    /// Every open pool's ID and store, in [`DriveIo::pools`] order: start replay, the replay floor and the reclaimer
    /// run over each.
    pub(crate) fn each(&self) -> impl Iterator<Item = (DriveId, &P)> {
        self.drives.iter().map(|d| (d.id, &*d.store))
    }

    /// The writer threads each drive started, in [`DriveSet::each`] order (tests: the `drive_threads` key's effect).
    #[cfg(test)]
    pub(crate) fn threads_per_drive(&self) -> Vec<usize> {
        self.drives
            .iter()
            .map(|d| d.threads.lock().map_or(0, |t| t.len()))
            .collect()
    }

    /// Whether the node has stopped taking writes after a drive failed (S6.27 R2).
    pub(crate) fn writes_stopped(&self) -> bool {
        self.writes_stopped.load(Ordering::Acquire)
    }

    fn by_pool(&self, pool: &DriveId) -> Result<&Arc<Drive<P>>, PfError> {
        self.index
            .get(pool)
            .map(|&i| &self.drives[i])
            .ok_or_else(|| refusal(pf::PF_POOL_UNAVAILABLE))
    }

    fn by_allocation(&self, scope: &StoreScope) -> Result<&Arc<Drive<P>>, PfError> {
        if let [only] = self.drives.as_slice() {
            return Ok(only);
        }
        let i = self
            .allocations
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .get(scope.allocation.as_bytes())
            .copied()
            .ok_or_else(|| refusal(pf::PF_POOL_UNAVAILABLE))?;
        Ok(&self.drives[i])
    }

    /// Marks `drive` failed and stops the node's writes when `e` is a device-class failure.
    fn note(&self, drive: &Drive<P>, e: &PfError) {
        if device_lost(e) {
            drive.fail(&self.writes_stopped, e.code());
        }
    }

    /// A read's drive: the pool its locator names, refused when unknown or failed. The scope is the kernel's, chosen by
    /// the GET from its per-pool set (S6.27, the SEAM-04 owner's Q1); the set never mints or rewrites one, and CP-014
    /// refuses a scope whose allocation is not the locator's (INV-PF-09).
    fn readable(&self, req: &ReadRequest) -> Result<&Arc<Drive<P>>, PfError> {
        let d = self.by_pool(&req.locator.pool_id)?;
        if d.failed.load(Ordering::Acquire) {
            return Err(refusal(pf::PF_POOL_UNAVAILABLE));
        }
        Ok(d)
    }
}

impl<P: EncodedStore + PoolIdOf> Drive<P> {
    fn start(
        id: DriveId,
        pool: P,
        cfg: DriveConfig,
        writes_stopped: Arc<AtomicBool>,
    ) -> Result<Arc<Self>, PfError> {
        let (tx, rx) = sync_channel::<Job>(cfg.depth);
        let drive = Arc::new(Self {
            id,
            store: Arc::new(pool),
            tx: Mutex::new(Some(tx)),
            admit: Arc::new(Semaphore::new(cfg.depth)),
            threads: Mutex::new(Vec::with_capacity(cfg.threads)),
            failed: AtomicBool::new(false),
        });
        let rx = Arc::new(Mutex::new(rx));
        for n in 0..cfg.threads {
            let (d, rx, stop) = (
                Arc::clone(&drive),
                Arc::clone(&rx),
                Arc::clone(&writes_stopped),
            );
            let spawned = std::thread::Builder::new()
                .name(format!("storage-drive-{n}"))
                .spawn(move || d.serve(&rx, &stop));
            let Ok(h) = spawned else {
                // the threads already started exit once their queue is closed and empty
                drive.close_and_join();
                return Err(refusal(err::ERR_INTERNAL));
            };
            drive
                .threads
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(h);
        }
        Ok(drive)
    }

    fn fail(&self, writes_stopped: &AtomicBool, code: ErrorCode) {
        let first = !self.failed.swap(true, Ordering::AcqRel);
        writes_stopped.store(true, Ordering::Release);
        if first {
            tracing::error!(
                err.code = ?code,
                pool = %hex16(&self.id),
                "storage: a data drive failed; this node takes no more writes and refuses reads on that pool until a restart (S6.27 R2)"
            );
        }
    }

    /// One worker thread: answers jobs until the queue is closed and empty.
    fn serve(&self, rx: &Mutex<Receiver<Job>>, writes_stopped: &AtomicBool) {
        loop {
            let next = rx.lock().unwrap_or_else(PoisonError::into_inner).recv();
            let Ok(Job {
                job,
                reply,
                _permit,
                queued,
            }) = next
            else {
                return;
            };
            let started = Instant::now();
            let queue = started.saturating_duration_since(queued);
            let done = self.run(job, writes_stopped);
            let times = JobTimes {
                queue,
                run: started.elapsed(),
            };
            // a caller that went away gets nothing; its records are durable and unreferenced, as a PUT abandoned
            // mid-write leaves them today (reclaimed with its stream, SEAM-04 §3.18)
            let _ = reply.send((done, times));
        }
    }

    fn run(&self, job: WriteJob, writes_stopped: &AtomicBool) -> WriteDone {
        if writes_stopped.load(Ordering::Acquire) {
            return refused(job, pf::PF_POOL_READ_ONLY);
        }
        let out = std::panic::catch_unwind(AssertUnwindSafe(|| {
            // S6.27 (the PUT copy-cut): records held as parts are written from their parts, never joined
            if job.records.iter().any(|r| !r.parts.is_empty()) {
                return Self::run_gathered(&self.store, &job);
            }
            let records: Vec<RecordWrite<'_>> = job
                .records
                .iter()
                .map(|r| RecordWrite {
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
            // S6.29 q121: one job is one PUT's batch, written under that PUT's hint only (SEAM-04 owner's condition 2:
            // the drive writer never merges jobs, so no two hints share a write)
            let batch = WriteBatch {
                lane: job.lane,
                media: job.media,
                records: &records,
                stream: job.stream,
                io: job.io,
            };
            block_on(self.store.write_records(&job.scope, batch))
        }));
        let receipts = match out {
            Ok(r) => r,
            Err(_) => {
                // panic containment (SEAM-01 §3.12 Policy::Service): the panic ends this job, never the node; the drive is not trusted after it
                self.fail(writes_stopped, err::ERR_PANIC_CONTAINED);
                Err(refusal(err::ERR_PANIC_CONTAINED))
            }
        };
        if let Err(e) = &receipts
            && device_lost(e)
        {
            self.fail(writes_stopped, e.code());
        }
        WriteDone {
            receipts,
            payloads: payloads(job),
        }
    }
}

impl<P: EncodedStore + PoolIdOf> Drive<P> {
    /// S6.27 (the PUT copy-cut): a job whose records hold their bytes as parts (`OwnedRecord::parts`, the received
    /// windows), written through `write_records_gathered`: the parts are borrowed as they are, never joined. A record
    /// without parts is its one `payload` part.
    fn run_gathered(store: &P, job: &WriteJob) -> Result<Vec<DurabilityReceipt>, PfError> {
        let parts: Vec<Vec<&[u8]>> = job
            .records
            .iter()
            .map(|r| {
                if r.parts.is_empty() {
                    vec![r.payload.as_slice()]
                } else {
                    r.parts.iter().map(|b| &b[..]).collect()
                }
            })
            .collect();
        let records: Vec<GatherWrite<'_>> = job
            .records
            .iter()
            .zip(&parts)
            .map(|(r, p)| GatherWrite {
                record_id: r.record_id,
                kind: r.kind,
                security_domain: r.security_domain,
                representation: r.representation,
                logical_length: r.logical_length,
                parts: p,
                tlvs: &r.tlvs,
                staging_lease: r.staging_lease,
            })
            .collect();
        let batch = GatherBatch {
            lane: job.lane,
            media: job.media,
            records: &records,
            stream: job.stream,
            io: job.io,
        };
        block_on(store.write_records_gathered(&job.scope, batch))
    }
}

fn payloads(job: WriteJob) -> Vec<Vec<u8>> {
    job.records.into_iter().map(|r| r.payload).collect()
}

fn refused(job: WriteJob, code: ErrorCode) -> WriteDone {
    WriteDone {
        receipts: Err(refusal(code)),
        payloads: payloads(job),
    }
}

fn hex16(b: &[u8; 16]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl<P> Drive<P> {
    /// Stops admission and closes the queue: the threads answer what is queued, then exit.
    fn close(&self) {
        self.admit.close();
        self.tx
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    fn join(&self) {
        let hs = std::mem::take(&mut *self.threads.lock().unwrap_or_else(PoisonError::into_inner));
        for h in hs {
            let _ = h.join();
        }
    }

    fn close_and_join(&self) {
        self.close();
        self.join();
    }
}

impl<P> Drop for DriveSet<P> {
    fn drop(&mut self) {
        // closing every queue first lets each drive's threads finish their queued jobs while the others do
        for d in &self.drives {
            d.close();
        }
        for d in &self.drives {
            d.join();
        }
    }
}

impl<P: EncodedStore + PoolIdOf> DriveIo for DriveSet<P> {
    fn pools(&self) -> &[DriveId] {
        &self.ids
    }

    async fn write(&self, pool: DriveId, job: WriteJob) -> WriteDone {
        let Ok(d) = self.by_pool(&pool) else {
            return refused(job, pf::PF_POOL_UNAVAILABLE);
        };
        if self.writes_stopped() {
            return refused(job, pf::PF_POOL_READ_ONLY);
        }
        // D36 #110 follow-up (measurement only): the wait for the drive's admission, then the job's queue wait and run
        // as its worker measured them, each a span line of the caller's Dispatch
        let t = spans::Timer::start();
        let admitted = Arc::clone(&d.admit).acquire_owned().await;
        t.end("drive.admit", admitted.is_ok());
        let Ok(permit) = admitted else {
            return refused(job, pf::PF_POOL_UNAVAILABLE);
        };
        let (reply, answer) = oneshot::channel();
        let sent = {
            let tx = d.tx.lock().unwrap_or_else(PoisonError::into_inner);
            match tx.as_ref() {
                // never blocks: the queue holds `depth` jobs and the permit is one of `depth`
                Some(tx) => tx
                    .send(Job {
                        job,
                        reply,
                        _permit: permit,
                        queued: Instant::now(),
                    })
                    .map_err(|e| e.0.job),
                None => Err(job),
            }
        };
        if let Err(job) = sent {
            return refused(job, pf::PF_POOL_UNAVAILABLE);
        }
        match answer.await {
            Ok((done, times)) => {
                let ok = done.receipts.is_ok();
                spans::record_elapsed("drive.queue", times.queue, ok);
                spans::record_elapsed("drive.run", times.run, ok);
                done
            }
            Err(_) => WriteDone {
                // a job dropped unanswered is a bug: never a silent success
                receipts: Err(refusal(err::ERR_INTERNAL)),
                payloads: Vec::new(),
            },
        }
    }
}

impl<P: EncodedStore + PoolIdOf> EncodedStore for DriveSet<P> {
    async fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        let d = self.by_allocation(scope)?;
        if self.writes_stopped() {
            return Err(refusal(pf::PF_POOL_READ_ONLY));
        }
        // D36 #110 follow-up (measurement only): a write on the caller's own thread (the held last record's)
        let t = spans::Timer::start();
        let out = d.store.write_records(scope, batch).await;
        t.end("drive.inline", out.is_ok());
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }

    // S6.27: forwarded like `write_records`, so a payload in parts reaches the pool's store as parts (the trait's
    // default would join them)
    async fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> Result<Vec<DurabilityReceipt>, PfError> {
        let d = self.by_allocation(scope)?;
        if self.writes_stopped() {
            return Err(refusal(pf::PF_POOL_READ_ONLY));
        }
        let t = spans::Timer::start();
        let out = d.store.write_records_gathered(scope, batch).await;
        t.end("drive.inline", out.is_ok());
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }

    async fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        let d = self.readable(&req)?;
        let out = d.store.read_record(scope, req, buf).await;
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }

    async fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> Result<EncodedRecord<&'b mut [u8]>, PfError> {
        let d = self.readable(&req)?;
        let out = d.store.read_record_for_seal(scope, req, buf).await;
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }

    async fn release_stream(
        &self,
        scope: &StoreScope,
        stream: StagingLeaseId,
        reclaim: &[SegmentRef],
    ) -> Result<(), PfError> {
        self.by_allocation(scope)?
            .store
            .release_stream(scope, stream, reclaim)
            .await
    }

    async fn scan_segments(&self, scope: &StoreScope) -> Result<Vec<ScannedSegment>, PfError> {
        self.by_allocation(scope)?.store.scan_segments(scope).await
    }

    async fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: SegmentRef,
        dead: &[RecordId],
    ) -> Result<(), PfError> {
        self.by_allocation(scope)?
            .store
            .reclaim_dead_segment(scope, segment, dead)
            .await
    }

    // S4.3: forwarded to the allocation's pool, refused like a write once writes are stopped (a relocation writes)
    async fn relocate(
        &self,
        scope: &StoreScope,
        plan: &nv_stx_encoded_store::store::RelocationPlan,
    ) -> Result<Vec<nv_stx_encoded_store::store::RelocatedRecord>, PfError> {
        let d = self.by_allocation(scope)?;
        if self.writes_stopped() {
            return Err(refusal(pf::PF_POOL_READ_ONLY));
        }
        let out = d.store.relocate(scope, plan).await;
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }

    // S4.12b R1-S: forwarded like a relocation (a repair writes)
    async fn rewrite_record(
        &self,
        scope: &StoreScope,
        rec: nv_stx_encoded_store::store::RewriteRecord<'_>,
    ) -> Result<nv_stx_encoded_store::store::RelocatedRecord, PfError> {
        let d = self.by_allocation(scope)?;
        if self.writes_stopped() {
            return Err(refusal(pf::PF_POOL_READ_ONLY));
        }
        let out = d.store.rewrite_record(scope, rec).await;
        if let Err(e) = &out {
            self.note(d, e);
        }
        out
    }
}

#[cfg(test)]
mod tests;
