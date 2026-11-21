//! Multi-buffer MD5: the ETag MD5 of many PUT bodies hashed side by side (MASTER_PLAN S6.13 follow-on).
//!
//! MD5 is serial within one message, so one body cannot go faster than one core's scalar MD5. Independent bodies can:
//! [`compress`] (crate nv-stx-md5x) runs the MD5 block function over `N` messages at once, one 64-byte block per lane.
//! [`Level`] runs it compiled for the widest instruction set the CPU has, chosen once per process (S6.27 b1): 16 lanes
//! on AVX-512, 8 on AVX2, 16 on aarch64 NEON (S6.27 b2), 4 on the portable baseline. The `unsafe` of that dispatch lives in nv-stx-md5x,
//! so this crate stays `forbid(unsafe_code)`. [`compress`] with `N = 1` is the scalar block function; padding and the
//! length block go through it too, so a digest is the same function of the same bytes whatever lane, batch, level or
//! worker hashed it (checked against the `md-5` crate in the tests here and in nv-stx-md5x).
//!
//! [`Md5Pool`] is the lb-wide batching hasher: worker threads take up to [`Level::lanes`] bodies that have a window
//! waiting and hash their windows in lockstep; a body is in at most one batch at a time, so its windows are hashed in
//! order. The pool counts how full its batches are and logs it every [`FILL_LOG_EVERY`] (`lb: md5 batch fill`).

use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

pub(crate) use nv_stx_md5x::{INIT, Level, MAX_LANES, compress};

/// The widest batch at any level (array sizes); a batch holds at most [`Level::lanes`] of the detected level. Measured
/// on the block function (12 November 2026, one core, 16 bodies in 64 KiB windows): Xeon 8488C 4 lanes baseline 1,552
/// MiB/s, 8 lanes AVX2 3,410, 16 lanes AVX-512 5,873; Graviton4 4 lanes 1,304, and wider portable lanes lose there (8:
/// 1,167, 16: 1,021); the hand-written NEON function through this module's `hash_runs` on Graviton4 (MB/s): 16 lanes on
/// four chains 2,894, 8 on two 1,663, the portable 4 lanes 1,377.
pub(crate) const LANES: usize = MAX_LANES;

/// The posted windows a body may have waiting before its relay waits for the pool: about 1 MiB per PUT.
pub(crate) const BODY_DEPTH: usize = 16;

/// One message's MD5 state: the chaining value, the byte count so far, and the bytes of an unfinished block.
#[derive(Clone)]
pub(crate) struct Md5State {
    h: [u32; 4],
    len: u64,
    buf: [u8; 64],
    buf_len: usize,
}

impl Default for Md5State {
    fn default() -> Self {
        Self {
            h: INIT,
            len: 0,
            buf: [0; 64],
            buf_len: 0,
        }
    }
}

impl Md5State {
    fn compress1(&mut self, block: &[u8; 64]) {
        let mut st = [[self.h[0]], [self.h[1]], [self.h[2]], [self.h[3]]];
        compress::<1>(&mut st, [block]);
        self.h = [st[0][0], st[1][0], st[2][0], st[3][0]];
    }

    /// Absorbs the head of `data` that completes an unfinished block (scalar) and returns the rest, which then
    /// starts on a block boundary.
    fn prelude<'a>(&mut self, data: &'a [u8]) -> &'a [u8] {
        if self.buf_len == 0 {
            return data;
        }
        let take = (64 - self.buf_len).min(data.len());
        self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
        self.buf_len += take;
        self.len += take as u64;
        if self.buf_len == 64 {
            let block = self.buf;
            self.compress1(&block);
            self.buf_len = 0;
        }
        &data[take..]
    }

    /// Keeps a tail shorter than one block for the next window (or the padding).
    fn keep_tail(&mut self, tail: &[u8]) {
        // an empty tail leaves an unfinished block that `prelude` could not complete as it is
        if tail.is_empty() {
            return;
        }
        debug_assert!(self.buf_len == 0 && tail.len() < 64);
        self.buf[..tail.len()].copy_from_slice(tail);
        self.buf_len = tail.len();
        self.len += tail.len() as u64;
    }

    /// Scalar update: the reference path, and a body's path when the pool could not start.
    pub(crate) fn update(&mut self, data: &[u8]) {
        let rest = self.prelude(data);
        let (blocks, tail) = rest.as_chunks::<64>();
        for block in blocks {
            self.compress1(block);
            self.len += 64;
        }
        self.keep_tail(tail);
    }

    /// RFC 1321 padding (0x80, zeros, the bit length little-endian) and the digest.
    pub(crate) fn finalize(mut self) -> [u8; 16] {
        let bits = self.len.wrapping_mul(8);
        let mut pad = [0u8; 128];
        let n = self.buf_len;
        pad[..n].copy_from_slice(&self.buf[..n]);
        pad[n] = 0x80;
        let total = if n < 56 { 64 } else { 128 };
        pad[total - 8..total].copy_from_slice(&bits.to_le_bytes());
        for block in pad[..total].as_chunks::<64>().0 {
            self.compress1(block);
        }
        let mut out = [0u8; 16];
        for (k, w) in self.h.iter().enumerate() {
            out[4 * k..4 * k + 4].copy_from_slice(&w.to_le_bytes());
        }
        out
    }
}

/// Hashes messages' block-aligned runs side by side at the detected [`Level`]: `runs[l]` (whole blocks only) into
/// `states[l]`. Runs of different lengths are fine: a lane that runs out leaves the batch and the others go on. The
/// pool's workers call [`hash_runs_at`] with the level they read once.
#[cfg(test)]
pub(crate) fn hash_runs(states: &mut [&mut Md5State], runs: &[&[u8]]) {
    hash_runs_at(Level::detected(), states, runs);
}

/// [`hash_runs`] at `level`, in batches of at most [`Level::lanes`] messages.
pub(crate) fn hash_runs_at(level: Level, states: &mut [&mut Md5State], runs: &[&[u8]]) {
    debug_assert!(states.len() == runs.len());
    debug_assert!(runs.iter().all(|r| r.len() % 64 == 0));
    for (states, runs) in states
        .chunks_mut(level.lanes())
        .zip(runs.chunks(level.lanes()))
    {
        // the batch's width follows the bodies in it: a body hashed alone runs the scalar function, not four lanes of
        // which three hash zeros (arm64 A/B, 7 November 2026: 64 MiB PUT c1 on four lanes cost the lb +26 % CPU/GiB)
        match level.width(states.len()) {
            0 => {}
            1 => hash_runs_w::<1>(level, states, runs),
            2 => hash_runs_w::<2>(level, states, runs),
            4 => hash_runs_w::<4>(level, states, runs),
            8 => hash_runs_w::<8>(level, states, runs),
            _ => hash_runs_w::<LANES>(level, states, runs),
        }
    }
}

fn hash_runs_w<const W: usize>(level: Level, states: &mut [&mut Md5State], runs: &[&[u8]]) {
    let n = states.len();
    let zero = [0u8; 64];
    let mut st = [[0u32; W]; 4];
    let mut left = [0usize; W];
    let mut at = [0usize; W];
    for l in 0..n {
        for (row, h) in st.iter_mut().zip(states[l].h) {
            row[l] = h;
        }
        left[l] = runs[l].len() / 64;
        states[l].len += runs[l].len() as u64;
    }
    // Every lane runs every block (unused and finished lanes hash a zero block into a value nobody reads); a lane's
    // chaining value is written back to its message the moment its run ends.
    while let Some(k) = left[..n].iter().copied().filter(|&b| b > 0).min() {
        for _ in 0..k {
            let mut blocks = [&zero; W];
            for l in 0..n {
                if left[l] > 0 {
                    blocks[l] = runs[l][at[l]..at[l] + 64].try_into().unwrap_or(&zero);
                    at[l] += 64;
                }
            }
            level.compress::<W>(&mut st, blocks);
        }
        for l in 0..n {
            if left[l] == 0 {
                continue;
            }
            left[l] -= k;
            if left[l] == 0 {
                for (h, row) in states[l].h.iter_mut().zip(&st) {
                    *h = row[l];
                }
            }
        }
    }
}

/// One body's place in the pool.
pub(crate) struct Slot {
    inner: Mutex<SlotInner>,
    /// Woken whenever a window of this body has been hashed (or the body failed): `push` waits on it for room,
    /// `finish` for the last window.
    hashed: tokio::sync::Notify,
}

#[derive(Default)]
struct SlotInner {
    queue: VecDeque<Vec<u8>>,
    state: Md5State,
    /// In the ready queue or in a worker's batch. Only the worker that holds a scheduled slot touches `state`.
    scheduled: bool,
    /// The relay stopped early: drop what is queued.
    abandoned: bool,
    /// A worker failed while hashing this body: its digest is unknown.
    failed: bool,
}

struct Shared {
    ready: Mutex<Ready>,
    /// Idle workers wait here for a ready body (and for no other worker to be filling a batch).
    wake: Condvar,
    /// s627lv md5fill (LAB-ONLY, never pushed): the one worker filling a batch waits here for more ready bodies.
    more: Condvar,
    /// s627lv md5fill (LAB-ONLY): how long a worker that holds fewer than [`Level::lanes`] bodies waits for more.
    fill_wait: Duration,
    /// s627lv md5fill (LAB-ONLY): the fullest batch this pool hashed (the tests read it).
    max_fill: std::sync::atomic::AtomicUsize,
}

/// s627lv md5fill (LAB-ONLY, never pushed): the ready queue, and whether one worker is filling a batch from it.
#[derive(Default)]
struct Ready {
    q: VecDeque<Arc<Slot>>,
    filling: bool,
}

/// s627lv md5fill (LAB-ONLY, never pushed): the default fill wait of this lab build, in microseconds.
pub(crate) const LAB_FILL_WAIT_US_DEFAULT: u64 = 200;
/// s627lv md5fill (LAB-ONLY): the longest fill wait the env may ask for, in microseconds.
pub(crate) const LAB_FILL_WAIT_US_MAX: u64 = 10_000;

/// s627lv md5fill (LAB-ONLY, never pushed): the fill wait from `NVSTX_LAB_MD5_FILL_WAIT_US` (microseconds, 0 = main's
/// take-what-is-ready), else [`LAB_FILL_WAIT_US_DEFAULT`]; held to [`LAB_FILL_WAIT_US_MAX`]. Read once per process.
pub(crate) fn lab_fill_wait_us() -> u64 {
    static W: OnceLock<u64> = OnceLock::new();
    *W.get_or_init(|| {
        parse_fill_wait_us(std::env::var("NVSTX_LAB_MD5_FILL_WAIT_US").ok().as_deref())
    })
}

/// s627lv md5fill (LAB-ONLY): the env value as a fill wait in microseconds (unset or unreadable: the default).
pub(crate) fn parse_fill_wait_us(v: Option<&str>) -> u64 {
    v.and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(LAB_FILL_WAIT_US_DEFAULT)
        .min(LAB_FILL_WAIT_US_MAX)
}

/// The lb-wide batching hasher: a few worker threads that hash up to [`LANES`] bodies' windows side by side.
pub(crate) struct Md5Pool {
    shared: Arc<Shared>,
}

static POOL: OnceLock<Option<Md5Pool>> = OnceLock::new();

/// The most MD5 workers the pool starts.
pub(crate) const MAX_WORKERS: usize = crate::config::MAX_MD5_WORKERS;

/// The `md5_workers` config key, set once at start before the first PUT ([`configure_workers`]).
static CONFIGURED_WORKERS: OnceLock<usize> = OnceLock::new();

/// S6.27: records the lb's `md5_workers` key (`None`: the pool sizes itself, [`workers_for`]). Called once at start,
/// before any PUT starts the pool; a later call changes nothing.
pub(crate) fn configure_workers(n: Option<usize>) {
    if let Some(n) = n {
        let _ = CONFIGURED_WORKERS.set(n);
    }
}

/// The pool's worker count: the configured count if any (held to 1..=[`MAX_WORKERS`]), else [`workers_for`] `cpus`.
pub(crate) fn pool_workers(configured: Option<usize>, cpus: usize) -> usize {
    configured.map_or_else(|| workers_for(cpus), |n| n.clamp(1, MAX_WORKERS))
}

/// S6.27: the pool's worker count for an lb that may run on `cpus` CPUs: one per two CPUs, 1..=[`MAX_WORKERS`].
///
/// The old `cpus / 16` (1..=4) gave an lb pinned to 16 CPUs one worker. That one worker, at 99.96% of a core, capped
/// every 64 MiB PUT c32 cell at about 1 GiB/s on an i4i.16xlarge (12 November 2026, lane nv-stx6, diagnosis runs): the
/// pool, not the drives, set the PUT rate. With the lb pinned to 16 CPUs and four drives, 1 / 4 / 8 workers gave 990 /
/// 3,041 / 4,359 MiB/s, every worker near 100% each time; on one drive 4 workers reached the drive (2,224 MiB/s, as
/// MinIO's 2,223) at about 74% each. An idle worker only waits on the pool's condvar, so a worker per two CPUs costs
/// nothing until there are bodies to hash, and leaves the other half to the lb's runtime.
pub(crate) fn workers_for(cpus: usize) -> usize {
    (cpus / 2).clamp(1, MAX_WORKERS)
}

impl Md5Pool {
    /// The process's pool, started on first use: the `md5_workers` key's count, else [`workers_for`] the CPUs this
    /// process may run on ([`pool_workers`]).
    /// `available_parallelism` on Linux is the calling thread's affinity count (`sched_getaffinity`), lowered by a
    /// cgroup CPU quota, so a pinned or quota-limited lb sizes from the cores it may use, not the host's. `None` if no
    /// worker could start; a body then hashes inline (the same digest).
    pub(crate) fn get() -> Option<&'static Md5Pool> {
        POOL.get_or_init(|| {
            let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
            Self::start_with(
                pool_workers(CONFIGURED_WORKERS.get().copied(), cpus),
                Duration::from_micros(lab_fill_wait_us()),
            )
        })
        .as_ref()
    }

    /// s627lv md5fill (LAB-ONLY): a pool of `workers` threads whose workers wait up to `fill_wait` for a fuller batch
    /// (zero: main's take-what-is-ready). `None` if no worker could start.
    pub(crate) fn start_with(workers: usize, fill_wait: Duration) -> Option<Md5Pool> {
        let shared = Arc::new(Shared {
            ready: Mutex::new(Ready::default()),
            wake: Condvar::new(),
            more: Condvar::new(),
            fill_wait,
            max_fill: std::sync::atomic::AtomicUsize::new(0),
        });
        let mut started = 0;
        for n in 0..workers {
            let s = Arc::clone(&shared);
            if std::thread::Builder::new()
                .name(format!("lb-md5-{n}"))
                .spawn(move || worker(&s))
                .is_ok()
            {
                started += 1;
            }
        }
        (started > 0).then_some(Md5Pool { shared })
    }

    fn schedule(&self, slot: Arc<Slot>) {
        push_ready(&self.shared, slot);
    }
}

/// Queues a ready body and wakes one waiter: the filling worker if one is filling a batch (s627lv md5fill), else an
/// idle worker.
fn push_ready(shared: &Shared, slot: Arc<Slot>) {
    let mut r = shared
        .ready
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    r.q.push_back(slot);
    let filling = r.filling;
    drop(r);
    if filling {
        shared.more.notify_one();
    } else {
        shared.wake.notify_one();
    }
}

/// Moves ready bodies, one window each, into `batch` until it holds `lanes` (bodies with nothing left, or abandoned,
/// are handed back unscheduled).
fn take_ready(
    q: &mut VecDeque<Arc<Slot>>,
    batch: &mut Vec<(Arc<Slot>, Vec<u8>, Md5State)>,
    lanes: usize,
) {
    while batch.len() < lanes {
        let Some(slot) = q.pop_front() else { break };
        let mut s = lock(&slot);
        match s.queue.pop_front() {
            Some(w) if !s.abandoned => {
                let st = std::mem::take(&mut s.state);
                drop(s);
                batch.push((slot, w, st));
            }
            _ => {
                s.queue.clear();
                s.scheduled = false;
                drop(s);
                slot.hashed.notify_waiters();
            }
        }
    }
}

fn lock(slot: &Slot) -> std::sync::MutexGuard<'_, SlotInner> {
    slot.inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// How often the pool logs its batch fill (`lb: md5 batch fill`), at most.
pub(crate) const FILL_LOG_EVERY: Duration = Duration::from_secs(10);

/// S6.27 b1: how full the pool's batches are, so a run shows whether wider lanes are used. `batches[k]` counts the
/// batches of `k` bodies since the last log line; one worker at a time takes and logs them.
struct Fill {
    batches: [AtomicU64; MAX_LANES + 1],
    /// Milliseconds after `start` of the last log line.
    logged_ms: AtomicU64,
    start: Instant,
}

static FILL: OnceLock<Fill> = OnceLock::new();

fn fill() -> &'static Fill {
    FILL.get_or_init(|| Fill {
        batches: std::array::from_fn(|_| AtomicU64::new(0)),
        logged_ms: AtomicU64::new(0),
        start: Instant::now(),
    })
}

impl Fill {
    /// Counts one batch of `bodies` bodies, then logs the counts if [`FILL_LOG_EVERY`] has passed since the last line.
    fn record(&self, level: Level, bodies: usize) {
        if let Some(c) = self.batches.get(bodies) {
            c.fetch_add(1, Ordering::Relaxed);
        }
        let now = u64::try_from(self.start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = self.logged_ms.load(Ordering::Relaxed);
        let every = u64::try_from(FILL_LOG_EVERY.as_millis()).unwrap_or(u64::MAX);
        if now.saturating_sub(last) < every
            || self
                .logged_ms
                .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
                .is_err()
        {
            return;
        }
        let (batches, bodies, hist) = self.take();
        if batches == 0 {
            return;
        }
        #[allow(clippy::cast_precision_loss)] // counts of batches in ten seconds
        let mean_fill = bodies as f64 / batches as f64;
        tracing::info!(
            md5_level = level.name(),
            md5_lanes = level.lanes(),
            batches,
            bodies,
            mean_fill,
            fill_hist = %hist,
            "lb: md5 batch fill"
        );
    }

    /// Takes the counts since the last line: (batches, bodies over them, the non-zero `k:count` pairs).
    fn take(&self) -> (u64, u64, String) {
        let (mut batches, mut bodies, mut hist) = (0u64, 0u64, String::new());
        for (k, c) in self.batches.iter().enumerate() {
            let n = c.swap(0, Ordering::Relaxed);
            if n == 0 {
                continue;
            }
            batches += n;
            bodies += n * k as u64;
            if !hist.is_empty() {
                hist.push(' ');
            }
            hist.push_str(&format!("{k}:{n}"));
        }
        (batches, bodies, hist)
    }
}

/// A worker: takes up to [`Level::lanes`] ready bodies, one window from each, hashes them side by side, hands each
/// body back (scheduled again if it has more windows) and wakes its waiters.
///
/// s627lv md5fill (LAB-ONLY, never pushed): after the first ready body, a worker holding fewer than [`Level::lanes`]
/// bodies waits up to the pool's `fill_wait` on the `more` condvar for further ready bodies before it hashes. One
/// worker fills at a time (`Ready::filling`); idle workers wait until it is done. The digests do not depend on how
/// the bodies were batched (`md5x_tests`).
fn worker(shared: &Shared) {
    let level = Level::detected();
    let lanes = level.lanes();
    loop {
        let mut batch: Vec<(Arc<Slot>, Vec<u8>, Md5State)> = Vec::with_capacity(lanes);
        {
            let mut r = shared
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while r.q.is_empty() || r.filling {
                r = shared
                    .wake
                    .wait(r)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            take_ready(&mut r.q, &mut batch, lanes);
            if !shared.fill_wait.is_zero() && !batch.is_empty() && batch.len() < lanes {
                r.filling = true;
                let deadline = Instant::now() + shared.fill_wait;
                while batch.len() < lanes {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    if r.q.is_empty() {
                        r = shared
                            .more
                            .wait_timeout(r, deadline - now)
                            .unwrap_or_else(std::sync::PoisonError::into_inner)
                            .0;
                    }
                    take_ready(&mut r.q, &mut batch, lanes);
                }
                r.filling = false;
                // the next worker may fill now: wake one idle worker if bodies are still waiting
                if !r.q.is_empty() {
                    shared.wake.notify_one();
                }
            }
        }
        if batch.is_empty() {
            continue;
        }
        shared.max_fill.fetch_max(batch.len(), Ordering::Relaxed);
        fill().record(level, batch.len());
        let hashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hash_batch(level, &mut batch);
        }))
        .is_ok();
        for (slot, _, st) in batch {
            let mut s = lock(&slot);
            s.state = st;
            s.failed |= !hashed;
            if s.abandoned || s.failed {
                s.queue.clear();
            }
            let more = !s.queue.is_empty();
            s.scheduled = more;
            drop(s);
            slot.hashed.notify_waiters();
            if more {
                push_ready(shared, slot);
            }
        }
    }
}

/// One window per body: the unfinished block completed scalar, the aligned run hashed in lanes, the tail kept.
fn hash_batch(level: Level, batch: &mut [(Arc<Slot>, Vec<u8>, Md5State)]) {
    debug_assert!(batch.len() <= level.lanes());
    let mut cuts = [(0usize, 0usize); LANES];
    for (k, (_, w, st)) in batch.iter_mut().enumerate() {
        let start = w.len() - st.prelude(w).len();
        let end = start + (w.len() - start) / 64 * 64;
        cuts[k] = (start, end);
    }
    {
        let mut states: Vec<&mut Md5State> = Vec::with_capacity(LANES);
        let mut runs: Vec<&[u8]> = Vec::with_capacity(LANES);
        for (k, (_, w, st)) in batch.iter_mut().enumerate() {
            states.push(st);
            runs.push(&w[cuts[k].0..cuts[k].1]);
        }
        hash_runs_at(level, &mut states, &runs);
    }
    for (k, (_, w, st)) in batch.iter_mut().enumerate() {
        st.keep_tail(&w[cuts[k].1..]);
    }
}

/// One body's MD5 over the windows given to it, in order: on the pool, or inline when the pool could not start.
pub(crate) enum Md5Body {
    Pooled {
        slot: Arc<Slot>,
        pool: &'static Md5Pool,
    },
    Inline(Md5State),
}

/// Why a body has no digest.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Md5Failed;

impl Md5Body {
    /// s627lv md5fill (LAB-ONLY): a body on the given pool (the tests' private pools).
    #[cfg(test)]
    pub(crate) fn start_on(pool: &'static Md5Pool) -> Self {
        Self::Pooled {
            slot: Arc::new(Slot {
                inner: Mutex::new(SlotInner::default()),
                hashed: tokio::sync::Notify::new(),
            }),
            pool,
        }
    }

    pub(crate) fn start() -> Self {
        match Md5Pool::get() {
            Some(pool) => Self::Pooled {
                slot: Arc::new(Slot {
                    inner: Mutex::new(SlotInner::default()),
                    hashed: tokio::sync::Notify::new(),
                }),
                pool,
            },
            None => Self::Inline(Md5State::default()),
        }
    }

    /// Hands over the next window; waits while [`BODY_DEPTH`] windows of this body are still unhashed.
    pub(crate) async fn push(&mut self, window: Vec<u8>) -> Result<(), Md5Failed> {
        let (slot, pool) = match self {
            Self::Inline(st) => {
                st.update(&window);
                return Ok(());
            }
            Self::Pooled { slot, pool } => (slot, *pool),
        };
        loop {
            let room = slot.hashed.notified();
            {
                let mut s = lock(slot);
                if s.failed {
                    return Err(Md5Failed);
                }
                if s.queue.len() < BODY_DEPTH {
                    s.queue.push_back(window);
                    let start = !s.scheduled;
                    s.scheduled = true;
                    drop(s);
                    if start {
                        pool.schedule(Arc::clone(slot));
                    }
                    return Ok(());
                }
            }
            room.await;
        }
    }

    /// The digest of every window pushed, once the pool has hashed the last one.
    pub(crate) async fn finish(mut self) -> Result<[u8; 16], Md5Failed> {
        let slot = match &mut self {
            Self::Inline(st) => return Ok(std::mem::take(st).finalize()),
            Self::Pooled { slot, .. } => Arc::clone(slot),
        };
        loop {
            let done = slot.hashed.notified();
            {
                let mut s = lock(&slot);
                if s.failed {
                    return Err(Md5Failed);
                }
                if !s.scheduled && s.queue.is_empty() {
                    return Ok(std::mem::take(&mut s.state).finalize());
                }
            }
            done.await;
        }
    }
}

impl Drop for Md5Body {
    /// A relay that stops early drops its body: whatever is still queued is discarded, never hashed.
    fn drop(&mut self) {
        if let Self::Pooled { slot, .. } = self {
            let mut s = lock(slot);
            s.abandoned = true;
            s.queue.clear();
        }
    }
}

#[cfg(test)]
#[path = "md5x_tests.rs"]
mod tests;
