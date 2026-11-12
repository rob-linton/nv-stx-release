//! `nv-stx-cuobject-rdma`: the cuObject direct-client RDMA provider (XO ruling (b), 7 November 2026). A trusted L5
//! plugin provider that speaks the cuObject wire protocol itself over rdma-core verbs: GET by RDMA_WRITE into the
//! client's registered region, over a DC initiator (DCI) through `mlx5dv`, addressed by the client's P-5 descriptor
//! (`x-amz-rdma-token`). No proprietary library. It implements nv-stx-transport's [`DirectClientWriter`]; the lb
//! links it only under its off-by-default feature `provider-cuobject-rdma`, and the core links no verbs (SEAM-01
//! INV-WS-60 R1): this crate `dlopen`s `libibverbs.so.1` and `libmlx5.so.1` at run time.
//!
//! DEVELOPMENT-ONLY, not M0-qualified (SEAM-07 OD-S3-24/29, XO ruling of 7 November 2026). Wire compatibility with
//! NVIDIA's own `cuObjClient` is a HYPOTHESIS until one talks to it. The DC access key defaults to cuObject's
//! documented default (`cuObjRDMATunable` `dc_key` = `0xffeeddcc`, cuObjServer API §1.6.5); the P-5 descriptor does
//! not carry one.
//!
//! The drop fence (SEAM-16 OD-EXT-39 (a), the XO's M3 contract): a [`WriteFuture`] this provider returns, when
//! dropped, never lets a byte land in the client's region after the drop returns. A write still queued is cancelled
//! and never posted; a write already posted makes the drop block until its completion is reaped, or, if no
//! completion comes, until the QP is destroyed and the bounce region deregistered ([`verbs`]).
#![deny(unsafe_code)]

use std::collections::VecDeque;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

pub use nv_stx_transport::cuobject::{
    Descriptor, DirectClientReader, DirectClientWriter, DirectError, ReadFuture, WriteFuture,
};

// SEAM-01 INV-WS-05: the only module of this crate where `unsafe` is allowed (schemas/workspace/unsafe-allowlist.toml).
#[allow(unsafe_code)]
mod verbs;

#[cfg(feature = "client")]
pub use verbs::HostRegion;

/// cuObject's documented default DC access key (cuObjServer API §1.6.5, `dc_key`).
pub const DEFAULT_DC_KEY: u64 = 0xffee_ddcc;
/// `IBV_MTU_1024`: the active MTU the fsp01 probe read on the card's port (evidence/runs/rdma-probe-fsp01-20261107).
pub const MTU_1024: i32 = 3;

/// Where and how the provider reaches clients.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// The RDMA device (`ibv_get_device_name`), e.g. `mlx5_2`.
    pub device: String,
    /// The device port (1-based).
    pub port: u8,
    /// The local GID index (RoCEv2: the IPv4-mapped GID of the interface the client reaches).
    pub gid_index: u8,
    /// The DC access key the client's DCT was created with.
    pub dc_key: u64,
    /// `enum ibv_mtu` of the path.
    pub path_mtu: i32,
    /// The QP's local ACK timeout exponent (cuObject default 16).
    pub timeout: u8,
    /// The QP's retry count (7, the verbs maximum).
    pub retry_cnt: u8,
    /// The GRH hop limit (cuObject default 4).
    pub hop_limit: u8,
    /// One bounce slot's size; larger writes are split into writes of this size.
    pub bounce_bytes: usize,
    /// S5.13 slice 2: the bounce slots, one registration of `bounce_slots × bounce_bytes`: up to this many RDMA writes
    /// are posted at once, across every connection's writes (held to 1..=[`MAX_BOUNCE_SLOTS`]; 1 is the old one
    /// write at a time).
    pub bounce_slots: usize,
}

/// The most bounce slots: half the DCI's send queue and CQ (64 each).
pub const MAX_BOUNCE_SLOTS: usize = 32;

impl Config {
    /// The defaults for `device`, `port` and `gid_index`.
    pub fn new(device: String, port: u8, gid_index: u8) -> Self {
        Self {
            device,
            port,
            gid_index,
            dc_key: DEFAULT_DC_KEY,
            path_mtu: MTU_1024,
            timeout: 16,
            retry_cnt: 7,
            hop_limit: 4,
            bounce_bytes: 1 << 20,
            bounce_slots: 4,
        }
    }
}

/// Why the provider did not open.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenError {
    /// `dlopen` or `dlsym` failed (the `dlerror` text: library and symbol names only).
    Library(String),
    /// No RDMA device has this name.
    NoDevice(String),
    /// A verbs step failed, with its errno or return code.
    Device(&'static str, i32),
    /// The worker thread could not start or died during the open.
    Worker,
}

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Library(e) => write!(f, "rdma-core library: {e}"),
            Self::NoDevice(d) => write!(f, "no RDMA device named {d}"),
            Self::Device(step, rc) => write!(f, "{step} failed ({rc})"),
            Self::Worker => f.write_str("the RDMA worker thread did not start"),
        }
    }
}

impl std::error::Error for OpenError {}

/// One device's writes, posted into bounce slots and reaped as they complete, and its synchronous reads:
/// [`verbs::DciEngine`] in the product, a fake in the tests. The fence (OD-EXT-39 (a)) is split across the two halves
/// of a write: a slot is reused only after its post was reaped, and [`Engine::reap_next`] returns `Err` only once no
/// write still posted can land.
pub(crate) trait Engine {
    /// The bounce slots: how many writes may be posted at once.
    fn slots(&self) -> usize;
    /// One slot's size: a write is posted in chunks of at most this many bytes.
    fn slot_bytes(&self) -> usize;
    /// Copies `bytes` (at most [`Engine::slot_bytes`]) into slot `slot` and posts one RDMA write of them to `offset`
    /// of `region`; returns the post's id. On `Err` nothing was posted.
    fn post_write(
        &mut self,
        slot: usize,
        region: &Descriptor,
        offset: u64,
        bytes: &[u8],
    ) -> Result<u64, DirectError>;
    /// Waits for the next completion of a posted write: `Ok(id)` once that write's bytes have landed. `Err`: the
    /// engine failed, and every write still posted completed in error, was flushed or can no longer move a byte (its
    /// QP and registration are gone); none of their ids is returned later.
    fn reap_next(&mut self) -> Result<u64, DirectError>;
    /// [`Engine::reap_next`] without waiting: `Ok(None)` when no completion is ready yet (and the engine's completion
    /// deadline has not passed). The serve loop uses it while a slot is free, so a write that arrives meanwhile is
    /// posted at once instead of waiting behind a completion (#2030 review M2).
    fn try_reap(&mut self) -> Result<Option<u64>, DirectError>;
    /// Runs alone (no write posted): returns once the bytes are in the engine's own buffer and copied out, or can no
    /// longer arrive.
    fn read(&mut self, region: &Descriptor, offset: u64, len: u32) -> Result<Vec<u8>, DirectError>;
}

enum State {
    Queued,
    Running,
    /// A write's result carries no bytes; a read's carries the bytes read.
    Done(Result<Vec<u8>, DirectError>),
    Cancelled,
    Taken,
}

struct Slot {
    m: Mutex<(State, Option<Waker>)>,
    cv: Condvar,
}

impl Slot {
    fn lock(&self) -> MutexGuard<'_, (State, Option<Waker>)> {
        self.m.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

enum Op {
    Write(Vec<u8>),
    Read(u32),
}

struct Job {
    slot: Arc<Slot>,
    region: Descriptor,
    offset: u64,
    op: Op,
}

/// The provider: a worker thread owning the device resources; it keeps up to [`Config::bounce_slots`] writes posted.
pub struct CuObjectRdma {
    jobs: Mutex<mpsc::Sender<Job>>,
}

impl fmt::Debug for CuObjectRdma {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CuObjectRdma").finish_non_exhaustive()
    }
}

impl CuObjectRdma {
    /// Opens the device and brings up the DCI; the resources live on the provider's own worker thread.
    pub fn open(cfg: Config) -> Result<Self, OpenError> {
        Self::start(move || verbs::DciEngine::open(&cfg))
    }

    pub(crate) fn start<E, F>(make: F) -> Result<Self, OpenError>
    where
        E: Engine,
        F: FnOnce() -> Result<E, OpenError> + Send + 'static,
    {
        let (tx, rx) = mpsc::channel::<Job>();
        let (ready_tx, ready_rx) = mpsc::sync_channel::<Result<(), OpenError>>(1);
        std::thread::Builder::new()
            .name("cuobject-rdma".to_owned())
            .spawn(move || {
                let mut engine = match make() {
                    Ok(e) => {
                        let _ = ready_tx.send(Ok(()));
                        e
                    }
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                serve(&mut engine, &rx);
            })
            .map_err(|_| OpenError::Worker)?;
        ready_rx.recv().map_err(|_| OpenError::Worker)??;
        Ok(Self {
            jobs: Mutex::new(tx),
        })
    }
}

/// Marks a picked-up job running; `false` if its future was dropped while it was queued (it is never posted).
fn begin(slot: &Slot) -> bool {
    let mut g = slot.lock();
    if matches!(g.0, State::Cancelled) {
        return false;
    }
    g.0 = State::Running;
    true
}

/// Hands a job its result and wakes its future (and a drop waiting on it).
fn finish(slot: &Slot, r: Result<Vec<u8>, DirectError>) {
    let waker = {
        let mut g = slot.lock();
        g.0 = State::Done(r);
        g.1.take()
    };
    slot.cv.notify_all();
    if let Some(w) = waker {
        w.wake();
    }
}

/// A write job being posted: its bytes go out in slot-sized chunks; it is done once none is left to post (or it
/// failed) and none is still posted.
struct Active {
    job: Job,
    seq: u64,
    /// Bytes posted so far.
    next: usize,
    /// Posted chunks not yet reaped.
    outstanding: usize,
    failed: Option<DirectError>,
}

impl Active {
    fn bytes(&self) -> &[u8] {
        match &self.job.op {
            Op::Write(b) => b,
            Op::Read(_) => &[],
        }
    }

    fn to_post(&self) -> bool {
        self.failed.is_none() && self.next < self.bytes().len()
    }

    fn done(&self) -> bool {
        self.outstanding == 0 && !self.to_post()
    }
}

/// One posted chunk: its post id, its bounce slot and its job.
struct Posted {
    id: u64,
    slot: usize,
    seq: u64,
}

/// The worker (S5.13 slice 2): keeps up to [`Engine::slots`] chunks posted, oldest job first, and reaps them as they
/// complete. A write is done only when every chunk of it was reaped; an engine failure fails every write in flight,
/// and only after the engine reported that none of their posts can still land (the fence). A read runs alone, once
/// every write picked up before it is done. The worker blocks on the queue only when nothing is posted.
fn serve<E: Engine>(engine: &mut E, rx: &mpsc::Receiver<Job>) {
    let chunk = engine.slot_bytes().max(1);
    let mut free: Vec<usize> = (0..engine.slots().max(1)).rev().collect();
    let mut active: VecDeque<Active> = VecDeque::new();
    let mut posted: Vec<Posted> = Vec::new();
    let mut read: Option<Job> = None;
    let mut seq: u64 = 0;
    let mut open = true;
    loop {
        // post the oldest write's next chunk into each free slot; take a new job only when no picked-up write has a
        // chunk left to post
        while let Some(&slot) = free.last() {
            if let Some(a) = active.iter_mut().find(|a| a.to_post()) {
                let end = a.bytes().len().min(a.next.saturating_add(chunk));
                let offset = a.job.offset.saturating_add(a.next as u64);
                let r = engine.post_write(slot, &a.job.region, offset, &a.bytes()[a.next..end]);
                match r {
                    Ok(id) => {
                        free.pop();
                        posted.push(Posted {
                            id,
                            slot,
                            seq: a.seq,
                        });
                        a.outstanding += 1;
                        a.next = end;
                    }
                    Err(e) => a.failed = Some(e),
                }
                continue;
            }
            if read.is_some() || !open {
                break;
            }
            let job = if active.is_empty() && posted.is_empty() {
                match rx.recv() {
                    Ok(j) => j,
                    Err(_) => {
                        open = false;
                        break;
                    }
                }
            } else {
                match rx.try_recv() {
                    Ok(j) => j,
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        open = false;
                        break;
                    }
                }
            };
            if !begin(&job.slot) {
                continue;
            }
            match &job.op {
                Op::Write(_) => {
                    active.push_back(Active {
                        job,
                        seq,
                        next: 0,
                        outstanding: 0,
                        failed: None,
                    });
                    seq = seq.wrapping_add(1);
                }
                Op::Read(_) => read = Some(job),
            }
        }
        // hand every finished write its result
        while let Some(i) = active.iter().position(Active::done) {
            if let Some(a) = active.remove(i) {
                finish(&a.job.slot, a.failed.map_or(Ok(Vec::new()), Err));
            }
        }
        if posted.is_empty() {
            if !active.is_empty() {
                continue;
            }
            if let Some(job) = read.take() {
                let r = match job.op {
                    Op::Read(len) => engine.read(&job.region, job.offset, len),
                    Op::Write(_) => Err(DirectError::Failed),
                };
                finish(&job.slot, r);
                continue;
            }
            if !open {
                return;
            }
            continue;
        }
        // a free slot and an open queue: never block on a completion a new write could be posted beside (review M2)
        let reaped = if !free.is_empty() && open && read.is_none() {
            match engine.try_reap() {
                Ok(None) => {
                    std::thread::yield_now();
                    continue;
                }
                Ok(Some(id)) => Ok(id),
                Err(e) => Err(e),
            }
        } else {
            engine.reap_next()
        };
        match reaped {
            Ok(id) => {
                if let Some(i) = posted.iter().position(|p| p.id == id) {
                    let p = posted.swap_remove(i);
                    free.push(p.slot);
                    if let Some(a) = active.iter_mut().find(|a| a.seq == p.seq) {
                        a.outstanding -= 1;
                    }
                }
            }
            Err(e) => {
                // nothing posted can land any more: every write in flight fails, its unposted chunks never go out
                for p in posted.drain(..) {
                    free.push(p.slot);
                }
                for a in &mut active {
                    a.outstanding = 0;
                    a.failed.get_or_insert(e);
                }
            }
        }
    }
}

/// The future of one write or read (the drop fence is its `Drop`); `map` turns the bytes into the output.
struct Pending<T> {
    slot: Arc<Slot>,
    map: fn(Vec<u8>) -> T,
}

impl<T> Future for Pending<T> {
    type Output = Result<T, DirectError>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut g = self.slot.lock();
        match std::mem::replace(&mut g.0, State::Taken) {
            State::Done(r) => Poll::Ready(r.map(self.map)),
            State::Taken | State::Cancelled => Poll::Ready(Err(DirectError::Failed)),
            other => {
                g.0 = other;
                g.1 = Some(cx.waker().clone());
                Poll::Pending
            }
        }
    }
}

impl<T> Drop for Pending<T> {
    fn drop(&mut self) {
        let mut g = self.slot.lock();
        loop {
            match g.0 {
                State::Queued => {
                    g.0 = State::Cancelled;
                    return;
                }
                State::Running => {
                    g = self.slot.cv.wait(g).unwrap_or_else(PoisonError::into_inner);
                }
                State::Done(_) | State::Cancelled | State::Taken => return,
            }
        }
    }
}

impl CuObjectRdma {
    /// Queues `op`; `None` when the worker is gone.
    fn submit(&self, region: &Descriptor, offset: u64, op: Op) -> Option<Arc<Slot>> {
        let slot = Arc::new(Slot {
            m: Mutex::new((State::Queued, None)),
            cv: Condvar::new(),
        });
        let job = Job {
            slot: Arc::clone(&slot),
            region: region.clone(),
            offset,
            op,
        };
        self.jobs
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .send(job)
            .is_ok()
            .then_some(slot)
    }
}

impl DirectClientWriter for CuObjectRdma {
    fn write(&self, region: &Descriptor, offset: u64, bytes: Vec<u8>) -> WriteFuture {
        let fits = u64::try_from(bytes.len()).is_ok_and(|n| region.holds(offset, n));
        if !fits {
            return Box::pin(std::future::ready(Err(DirectError::OutOfRegion)));
        }
        match self.submit(region, offset, Op::Write(bytes)) {
            Some(slot) => Box::pin(Pending { slot, map: |_| () }),
            None => Box::pin(std::future::ready(Err(DirectError::Unavailable))),
        }
    }
}

impl DirectClientReader for CuObjectRdma {
    fn read(&self, region: &Descriptor, offset: u64, len: u32) -> ReadFuture {
        if len == 0 || !region.holds(offset, u64::from(len)) {
            return Box::pin(std::future::ready(Err(DirectError::OutOfRegion)));
        }
        match self.submit(region, offset, Op::Read(len)) {
            Some(slot) => Box::pin(Pending {
                slot,
                map: |bytes| bytes,
            }),
            None => Box::pin(std::future::ready(Err(DirectError::Unavailable))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    const GOOD: &str =
        "00007f0000001000:00100000:0000abcd:0000:00012a:1:00000000000000000000ffffc0a86201";

    /// A fake device. A posted write signals `started` with its offset and waits in `pending`; each reap takes one
    /// permit from `release` (the DMA in flight), sleeps 20 ms, then lands the oldest pending write's bytes in `region`
    /// (the client's memory). With `fail` set, the next reap lands nothing, drops every pending write (a flush) and
    /// returns `Err`. A read waits for a permit the same way.
    struct Fake {
        started: mpsc::Sender<u64>,
        release: Gate,
        region: Arc<Mutex<Vec<u8>>>,
        slots: usize,
        slot_bytes: usize,
        pending: VecDeque<(u64, usize, u64, Vec<u8>)>,
        busy: Arc<Mutex<Vec<bool>>>,
        fail: Arc<AtomicBool>,
        next: u64,
    }

    impl Fake {
        fn permit(&self) {
            let (m, cv) = &*self.release;
            let mut n = m.lock().unwrap();
            while *n == 0 {
                n = cv.wait(n).unwrap();
            }
            *n -= 1;
            drop(n);
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    impl Engine for Fake {
        fn slots(&self) -> usize {
            self.slots
        }

        fn slot_bytes(&self) -> usize {
            self.slot_bytes
        }

        fn post_write(
            &mut self,
            slot: usize,
            _: &Descriptor,
            offset: u64,
            bytes: &[u8],
        ) -> Result<u64, DirectError> {
            assert!(bytes.len() <= self.slot_bytes, "a chunk fits its slot");
            let mut busy = self.busy.lock().unwrap();
            assert!(!busy[slot], "slot {slot} reused before its post was reaped");
            busy[slot] = true;
            drop(busy);
            self.next += 1;
            self.pending
                .push_back((self.next, slot, offset, bytes.to_vec()));
            let _ = self.started.send(offset);
            Ok(self.next)
        }

        fn reap_next(&mut self) -> Result<u64, DirectError> {
            self.permit();
            self.reap_permitted()
        }

        fn try_reap(&mut self) -> Result<Option<u64>, DirectError> {
            {
                let mut n = self.release.0.lock().unwrap();
                if *n == 0 {
                    return Ok(None);
                }
                *n -= 1;
            }
            self.reap_permitted().map(Some)
        }

        fn read(&mut self, _: &Descriptor, offset: u64, len: u32) -> Result<Vec<u8>, DirectError> {
            assert!(self.pending.is_empty(), "a read runs alone");
            let _ = self.started.send(offset);
            self.permit();
            let r = self.region.lock().unwrap();
            let o = usize::try_from(offset).unwrap();
            Ok(r[o..o + len as usize].to_vec())
        }
    }

    impl Fake {
        /// One reap, its permit already taken.
        fn reap_permitted(&mut self) -> Result<u64, DirectError> {
            if self.fail.swap(false, Ordering::SeqCst) {
                let mut busy = self.busy.lock().unwrap();
                for (_, slot, _, _) in self.pending.drain(..) {
                    busy[slot] = false;
                }
                return Err(DirectError::Failed);
            }
            let (id, slot, offset, bytes) = self.pending.pop_front().unwrap();
            let o = usize::try_from(offset).unwrap();
            self.region.lock().unwrap()[o..o + bytes.len()].copy_from_slice(&bytes);
            self.busy.lock().unwrap()[slot] = false;
            Ok(id)
        }
    }

    /// Reap permits: `u64::MAX` is an open gate.
    type Gate = Arc<(Mutex<u64>, Condvar)>;

    struct Fixture {
        p: CuObjectRdma,
        started: mpsc::Receiver<u64>,
        release: Gate,
        region: Arc<Mutex<Vec<u8>>>,
        fail: Arc<AtomicBool>,
    }

    fn fake_with(slots: usize, slot_bytes: usize) -> Fixture {
        let (tx, rx) = mpsc::channel();
        let release: Gate = Arc::new((Mutex::new(0), Condvar::new()));
        let region = Arc::new(Mutex::new(vec![0u8; 64]));
        let fail = Arc::new(AtomicBool::new(false));
        let (r2, g2, f2) = (Arc::clone(&release), Arc::clone(&region), Arc::clone(&fail));
        let p = CuObjectRdma::start(move || {
            Ok(Fake {
                started: tx,
                release: r2,
                region: g2,
                slots,
                slot_bytes,
                pending: VecDeque::new(),
                busy: Arc::new(Mutex::new(vec![false; slots])),
                fail: f2,
                next: 0,
            })
        })
        .unwrap();
        Fixture {
            p,
            started: rx,
            release,
            region,
            fail,
        }
    }

    /// One slot of 64 bytes: the old one-write-at-a-time engine.
    fn fake() -> (CuObjectRdma, mpsc::Receiver<u64>, Gate, Arc<Mutex<Vec<u8>>>) {
        let f = fake_with(1, 64);
        (f.p, f.started, f.release, f.region)
    }

    fn open_gate(release: &(Mutex<u64>, Condvar)) {
        *release.0.lock().unwrap() = u64::MAX;
        release.1.notify_all();
    }

    fn permit(release: &(Mutex<u64>, Condvar), n: u64) {
        *release.0.lock().unwrap() += n;
        release.1.notify_all();
    }

    fn ready<T>(f: &mut Pin<Box<dyn Future<Output = T> + Send>>) -> T {
        let mut cx = Context::from_waker(Waker::noop());
        let t0 = std::time::Instant::now();
        loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                return r;
            }
            assert!(
                t0.elapsed() < Duration::from_secs(10),
                "the future never resolved"
            );
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    fn pending<T>(f: &mut Pin<Box<dyn Future<Output = T> + Send>>) -> bool {
        let mut cx = Context::from_waker(Waker::noop());
        f.as_mut().poll(&mut cx).is_pending()
    }

    /// S5.13 slice 2: with K slots, K writes from different connections are posted before the first is reaped, and a
    /// (K+1)th waits for a slot; every write still lands and resolves.
    #[test]
    fn up_to_k_writes_are_posted_at_once_and_the_next_waits_for_a_slot() {
        let f = fake_with(3, 8);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut ws: Vec<_> = (0..5u8)
            .map(|k| f.p.write(&d, u64::from(k) * 8, vec![k + 1; 4]))
            .collect();
        let mut seen: Vec<u64> = (0..3)
            .map(|_| f.started.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        seen.sort_unstable();
        assert_eq!(seen, [0, 8, 16], "the first three are posted together");
        assert!(
            f.started.recv_timeout(Duration::from_millis(150)).is_err(),
            "the fourth waits: every slot is posted and none was reaped"
        );
        assert!(ws.iter_mut().all(pending), "nothing resolved before a reap");
        open_gate(&f.release);
        for w in &mut ws {
            assert_eq!(ready(w), Ok(()));
        }
        let r = f.region.lock().unwrap();
        for k in 0..5u8 {
            let o = usize::from(k) * 8;
            assert_eq!(&r[o..o + 4], &[k + 1; 4], "write {k} landed");
        }
    }

    /// #2030 review M2: with a write posted and unreaped and a slot free, a write that arrives later is posted at once,
    /// not after the first one's completion. DENY (the old blocking reap): the second write's post waits for the gate.
    /// ALLOW: both land once the gate opens.
    #[test]
    fn a_write_arriving_while_a_slot_is_free_is_posted_before_any_reap() {
        let f = fake_with(2, 8);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut a = f.p.write(&d, 0, vec![1; 4]);
        assert_eq!(f.started.recv_timeout(Duration::from_secs(5)), Ok(0));
        // the worker is now waiting for a's completion, with one slot free and nothing reaped
        std::thread::sleep(Duration::from_millis(50));
        let mut b = f.p.write(&d, 8, vec![2; 4]);
        assert_eq!(
            f.started.recv_timeout(Duration::from_secs(2)),
            Ok(8),
            "b is posted while a is still unreaped"
        );
        assert!(
            pending(&mut a) && pending(&mut b),
            "nothing resolved before a reap"
        );
        open_gate(&f.release);
        assert_eq!(ready(&mut a), Ok(()));
        assert_eq!(ready(&mut b), Ok(()));
        let r = f.region.lock().unwrap();
        assert_eq!((&r[0..4], &r[8..12]), (&[1u8; 4][..], &[2u8; 4][..]));
    }

    /// A write larger than a slot goes out in slot-sized chunks, several posted at once, and resolves only once every
    /// chunk was reaped.
    #[test]
    fn a_write_resolves_only_when_every_chunk_was_reaped() {
        let f = fake_with(2, 4);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut w = f.p.write(&d, 0, (1..=10u8).collect());
        let mut first: Vec<u64> = (0..2)
            .map(|_| f.started.recv_timeout(Duration::from_secs(5)).unwrap())
            .collect();
        first.sort_unstable();
        assert_eq!(first, [0, 4], "two chunks posted at once");
        permit(&f.release, 1);
        assert_eq!(
            f.started.recv_timeout(Duration::from_secs(5)),
            Ok(8),
            "the third chunk takes the freed slot"
        );
        std::thread::sleep(Duration::from_millis(60));
        assert!(pending(&mut w), "one chunk reaped of three: not done");
        permit(&f.release, 1);
        std::thread::sleep(Duration::from_millis(60));
        assert!(pending(&mut w), "two chunks reaped of three: not done");
        permit(&f.release, 1);
        assert_eq!(ready(&mut w), Ok(()));
        assert_eq!(
            &f.region.lock().unwrap()[..10],
            &(1..=10u8).collect::<Vec<_>>()[..]
        );
    }

    /// An engine failure fails every write in flight, posted or waiting for a slot, and none of their bytes lands; the
    /// next write after it works.
    #[test]
    fn an_engine_failure_fails_every_write_in_flight_and_the_next_works() {
        let f = fake_with(2, 8);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut a = f.p.write(&d, 0, vec![1; 8]);
        let mut b = f.p.write(&d, 8, vec![2; 16]); // two chunks: one posted, one waiting for a slot
        for _ in 0..2 {
            f.started.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        f.fail.store(true, Ordering::SeqCst);
        permit(&f.release, 1);
        assert_eq!(ready(&mut a), Err(DirectError::Failed));
        assert_eq!(ready(&mut b), Err(DirectError::Failed));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(
            *f.region.lock().unwrap(),
            vec![0u8; 64],
            "no byte of a failed write landed"
        );
        assert!(
            f.started.try_recv().is_err(),
            "the failed write's last chunk was never posted"
        );
        open_gate(&f.release);
        let mut c = f.p.write(&d, 32, vec![3; 4]);
        assert_eq!(ready(&mut c), Ok(()));
        assert_eq!(&f.region.lock().unwrap()[32..36], &[3; 4]);
    }

    /// OD-EXT-39 (a) with K slots: a future dropped while its write is posted beside another's blocks until its own
    /// bytes have landed, and nothing of it lands after the drop returns.
    #[test]
    fn a_write_dropped_while_posted_beside_others_still_fences() {
        let f = fake_with(2, 8);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut first = f.p.write(&d, 0, vec![5; 8]);
        let second = f.p.write(&d, 8, vec![6; 8]);
        for _ in 0..2 {
            f.started.recv_timeout(Duration::from_secs(5)).unwrap();
        }
        let gate = Arc::clone(&f.release);
        let opener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            open_gate(&gate);
        });
        drop(second);
        let at_drop = f.region.lock().unwrap().clone();
        assert_eq!(
            &at_drop[8..16],
            &[6; 8],
            "the dropped write had landed when the drop returned"
        );
        assert_eq!(ready(&mut first), Ok(()));
        std::thread::sleep(Duration::from_millis(60));
        assert_eq!(&f.region.lock().unwrap()[8..16], &at_drop[8..16]);
        opener.join().unwrap();
    }

    #[test]
    fn a_write_resolves_once_its_bytes_landed() {
        let (p, _started, release, region) = fake();
        open_gate(&release);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut f = p.write(&d, 8, vec![7u8; 4]);
        let w = Waker::noop();
        let mut cx = Context::from_waker(w);
        let r = loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                break r;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(r, Ok(()));
        assert_eq!(&region.lock().unwrap()[8..12], &[7, 7, 7, 7]);
    }

    /// OD-EXT-39 (a): a future dropped while its write is posted fences before the drop returns, so no byte lands
    /// after it; a future dropped while still queued is never posted.
    #[test]
    fn a_dropped_write_fences_and_no_byte_lands_after_the_drop_returns() {
        let (p, started, release, region) = fake();
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let posted = p.write(&d, 0, vec![1u8; 8]);
        let queued = p.write(&d, 16, vec![2u8; 8]);
        assert_eq!(
            started.recv_timeout(Duration::from_secs(5)),
            Ok(0),
            "the first write is in flight"
        );
        drop(queued); // still queued: cancelled, never posted
        let gate = Arc::clone(&release);
        let opened = Arc::new(AtomicBool::new(false));
        let o2 = Arc::clone(&opened);
        let opener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            o2.store(true, Ordering::SeqCst);
            open_gate(&gate);
        });
        drop(posted); // in flight: blocks until the fake's bytes landed
        assert!(
            opened.load(Ordering::SeqCst),
            "the drop waited for the in-flight write"
        );
        let at_drop = region.lock().unwrap().clone();
        assert_eq!(
            &at_drop[0..8],
            &[1u8; 8],
            "the posted write had landed when the drop returned"
        );
        std::thread::sleep(Duration::from_millis(200));
        assert_eq!(
            *region.lock().unwrap(),
            at_drop,
            "no byte landed after the drop returned"
        );
        assert_eq!(
            &at_drop[16..24],
            &[0u8; 8],
            "the cancelled write never landed"
        );
        assert!(
            started.try_recv().is_err(),
            "the cancelled write was never posted"
        );
        opener.join().unwrap();
    }

    #[test]
    fn a_read_resolves_with_exactly_the_bytes_asked() {
        let (p, _started, release, region) = fake();
        region.lock().unwrap()[4..8].copy_from_slice(&[9, 8, 7, 6]);
        open_gate(&release);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut f = DirectClientReader::read(&p, &d, 4, 4);
        let mut cx = Context::from_waker(Waker::noop());
        let r = loop {
            if let Poll::Ready(r) = f.as_mut().poll(&mut cx) {
                break r;
            }
            std::thread::sleep(Duration::from_millis(5));
        };
        assert_eq!(r, Ok(vec![9, 8, 7, 6]));
    }

    /// OD-EXT-39 (a) for reads (RDMA R3): a read dropped while posted fences before the drop returns (the engine's
    /// buffer is no longer being written); a read dropped while queued is never posted; a read past the region or of
    /// zero bytes is refused before any post.
    #[test]
    fn a_dropped_read_fences_and_a_queued_one_is_never_posted() {
        let (p, started, release, _region) = fake();
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let posted = DirectClientReader::read(&p, &d, 0, 8);
        let queued = DirectClientReader::read(&p, &d, 16, 8);
        assert_eq!(started.recv_timeout(Duration::from_secs(5)), Ok(0));
        drop(queued);
        let gate = Arc::clone(&release);
        let opened = Arc::new(AtomicBool::new(false));
        let o2 = Arc::clone(&opened);
        let opener = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(100));
            o2.store(true, Ordering::SeqCst);
            open_gate(&gate);
        });
        drop(posted);
        assert!(
            opened.load(Ordering::SeqCst),
            "the drop waited for the in-flight read"
        );
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            started.try_recv().is_err(),
            "the cancelled read was never posted"
        );
        opener.join().unwrap();
        let mut cx = Context::from_waker(Waker::noop());
        for (off, len) in [(u64::from(d.size) - 2, 4), (0, 0)] {
            let mut f = DirectClientReader::read(&p, &d, off, len);
            assert_eq!(
                f.as_mut().poll(&mut cx),
                Poll::Ready(Err(DirectError::OutOfRegion))
            );
        }
    }

    #[test]
    fn a_write_outside_the_region_is_refused_before_any_post() {
        let (p, started, release, _region) = fake();
        open_gate(&release);
        let d = Descriptor::parse(GOOD.as_bytes()).unwrap();
        let mut f = p.write(&d, u64::from(d.size) - 2, vec![0u8; 4]);
        let mut cx = Context::from_waker(Waker::noop());
        assert_eq!(
            f.as_mut().poll(&mut cx),
            Poll::Ready(Err(DirectError::OutOfRegion))
        );
        assert!(started.recv_timeout(Duration::from_millis(100)).is_err());
    }

    #[test]
    fn a_failed_open_is_returned_and_starts_nothing() {
        let r = CuObjectRdma::start::<Fake, _>(|| Err(OpenError::NoDevice("mlx5_9".to_owned())));
        assert_eq!(r.err(), Some(OpenError::NoDevice("mlx5_9".to_owned())));
    }
}
