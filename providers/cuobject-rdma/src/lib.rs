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
    /// The registered bounce buffer's size; larger writes are split into writes of this size.
    pub bounce_bytes: usize,
}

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

/// One synchronous writer and reader over one device: [`verbs::DciEngine`] in the product, a fake in the tests.
/// `write` returns only once the write's bytes have landed or can no longer land, and `read` only once the read's
/// bytes are in the engine's own buffer and copied out, or can no longer arrive (the fence, OD-EXT-39 (a)).
pub(crate) trait Engine {
    fn write(&mut self, region: &Descriptor, offset: u64, bytes: &[u8]) -> Result<(), DirectError>;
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

/// The provider: a worker thread owning the device resources, fed one write at a time.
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
                for job in rx {
                    run(&mut engine, job);
                }
            })
            .map_err(|_| OpenError::Worker)?;
        ready_rx.recv().map_err(|_| OpenError::Worker)??;
        Ok(Self {
            jobs: Mutex::new(tx),
        })
    }
}

fn run<E: Engine>(engine: &mut E, job: Job) {
    {
        let mut g = job.slot.lock();
        if matches!(g.0, State::Cancelled) {
            return;
        }
        g.0 = State::Running;
    }
    let r = match &job.op {
        Op::Write(bytes) => engine
            .write(&job.region, job.offset, bytes)
            .map(|()| Vec::new()),
        Op::Read(len) => engine.read(&job.region, job.offset, *len),
    };
    let waker = {
        let mut g = job.slot.lock();
        g.0 = State::Done(r);
        g.1.take()
    };
    job.slot.cv.notify_all();
    if let Some(w) = waker {
        w.wake();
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

    /// A fake device: each write signals `started`, waits for `release` (the DMA in flight), then lands its bytes in
    /// `region` (the client's memory).
    struct Fake {
        started: mpsc::Sender<u64>,
        release: Arc<(Mutex<bool>, Condvar)>,
        region: Arc<Mutex<Vec<u8>>>,
    }

    impl Engine for Fake {
        fn write(&mut self, _: &Descriptor, offset: u64, bytes: &[u8]) -> Result<(), DirectError> {
            let _ = self.started.send(offset);
            let (m, cv) = &*self.release;
            let mut go = m.lock().unwrap();
            while !*go {
                go = cv.wait(go).unwrap();
            }
            drop(go);
            std::thread::sleep(Duration::from_millis(50));
            let mut r = self.region.lock().unwrap();
            let o = usize::try_from(offset).unwrap();
            r[o..o + bytes.len()].copy_from_slice(bytes);
            Ok(())
        }

        /// The read's DMA into the engine's own buffer is in flight until `release`, then 50 ms more.
        fn read(&mut self, _: &Descriptor, offset: u64, len: u32) -> Result<Vec<u8>, DirectError> {
            let _ = self.started.send(offset);
            let (m, cv) = &*self.release;
            let mut go = m.lock().unwrap();
            while !*go {
                go = cv.wait(go).unwrap();
            }
            drop(go);
            std::thread::sleep(Duration::from_millis(50));
            let r = self.region.lock().unwrap();
            let o = usize::try_from(offset).unwrap();
            Ok(r[o..o + len as usize].to_vec())
        }
    }

    type Gate = Arc<(Mutex<bool>, Condvar)>;
    type Fixture = (CuObjectRdma, mpsc::Receiver<u64>, Gate, Arc<Mutex<Vec<u8>>>);

    fn fake() -> Fixture {
        let (tx, rx) = mpsc::channel();
        let release = Arc::new((Mutex::new(false), Condvar::new()));
        let region = Arc::new(Mutex::new(vec![0u8; 64]));
        let (r2, g2) = (Arc::clone(&release), Arc::clone(&region));
        let p = CuObjectRdma::start(move || {
            Ok(Fake {
                started: tx,
                release: r2,
                region: g2,
            })
        })
        .unwrap();
        (p, rx, release, region)
    }

    fn open_gate(release: &(Mutex<bool>, Condvar)) {
        *release.0.lock().unwrap() = true;
        release.1.notify_all();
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
