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
    /// s627mp LAB-ONLY: each ready slot carries the instant it was scheduled (its wait until a worker takes it).
    ready: Mutex<VecDeque<(Arc<Slot>, Instant)>>,
    wake: Condvar,
}

/// s627mp LAB-ONLY instrumentation (lane nv-stx6, 21 Nov 2026; a scratch branch, never shipped or merged): the ready
/// queue's depth at each take, each slot's wait from schedule() to its take by width (bodies in the batch that took
/// it), worker idle (condvar wait), ready-lock acquire and hash time, and the batch width histogram, logged as
/// `lb-instr: md5 ...` WARN lines every [`FILL_LOG_EVERY`] at most.
mod instr {
    use super::{FILL_LOG_EVERY, Level, MAX_LANES};
    use std::sync::OnceLock;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::time::{Duration, Instant};

    /// Exact depth buckets 0..DEPTH_EXACT-1, then one bucket for DEPTH_EXACT and above.
    const DEPTH_EXACT: usize = 128;
    /// Wait buckets: 0..15 ns exact, then four per power of two (25 % steps) up to 2^44 ns.
    const WAIT_BUCKETS: usize = 16 + 41 * 4;

    pub(super) fn wait_bucket(ns: u64) -> usize {
        if ns < 16 {
            return usize::try_from(ns).unwrap_or(0);
        }
        let e = 63 - u64::from(ns.leading_zeros());
        let sub = (ns >> (e - 2)) & 3;
        usize::try_from(16 + (e - 4) * 4 + sub)
            .unwrap_or(WAIT_BUCKETS - 1)
            .min(WAIT_BUCKETS - 1)
    }

    /// The lower bound (ns) of a wait bucket.
    pub(super) fn bucket_lo(b: usize) -> u64 {
        if b < 16 {
            return b as u64;
        }
        let e = (b as u64 - 16) / 4 + 4;
        let sub = (b as u64 - 16) % 4;
        (1u64 << e) + (sub << (e - 2))
    }

    pub(super) struct Instr {
        depth: Vec<AtomicU64>,
        depth_sum: AtomicU64,
        /// waits[width][bucket], width = bodies in the batch (1..=MAX_LANES); width 0 is unused
        waits: Vec<Vec<AtomicU64>>,
        wait_sum_ns: Vec<AtomicU64>,
        batches: Vec<AtomicU64>,
        idle_ns: AtomicU64,
        idle_waits: AtomicU64,
        lock_ns: AtomicU64,
        hash_ns: AtomicU64,
        logged_ms: AtomicU64,
        start: Instant,
        workers: AtomicU64,
    }

    static INSTR: OnceLock<Instr> = OnceLock::new();

    pub(super) fn get() -> &'static Instr {
        INSTR.get_or_init(|| Instr {
            depth: (0..=DEPTH_EXACT).map(|_| AtomicU64::new(0)).collect(),
            depth_sum: AtomicU64::new(0),
            waits: (0..=MAX_LANES)
                .map(|_| (0..WAIT_BUCKETS).map(|_| AtomicU64::new(0)).collect())
                .collect(),
            wait_sum_ns: (0..=MAX_LANES).map(|_| AtomicU64::new(0)).collect(),
            batches: (0..=MAX_LANES).map(|_| AtomicU64::new(0)).collect(),
            idle_ns: AtomicU64::new(0),
            idle_waits: AtomicU64::new(0),
            lock_ns: AtomicU64::new(0),
            hash_ns: AtomicU64::new(0),
            logged_ms: AtomicU64::new(0),
            start: Instant::now(),
            workers: AtomicU64::new(0),
        })
    }

    fn ns(d: Duration) -> u64 {
        u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
    }

    /// The `p` quantile's bucket lower bound (ns) of a bucket histogram with `n` entries.
    fn quantile_ns(h: &[u64], n: u64, p: f64) -> u64 {
        #[allow(
            clippy::cast_possible_truncation,
            clippy::cast_sign_loss,
            clippy::cast_precision_loss
        )]
        let rank = ((n as f64) * p).ceil().max(1.0) as u64;
        let mut acc = 0u64;
        for (b, c) in h.iter().enumerate() {
            acc += c;
            if acc >= rank {
                return bucket_lo(b);
            }
        }
        bucket_lo(h.len() - 1)
    }

    /// The non-zero buckets of a wait histogram as `<bucket lower bound ns>:<count>` pairs (exact aggregation off host).
    fn wait_hist(h: &[u64]) -> String {
        h.iter()
            .enumerate()
            .filter(|(_, c)| **c > 0)
            .map(|(b, c)| format!("{}:{c}", bucket_lo(b)))
            .collect::<Vec<_>>()
            .join(" ")
    }

    impl Instr {
        pub(super) fn started(&self, workers: usize, cpus: usize, configured: Option<usize>) {
            self.workers.store(workers as u64, Ordering::Relaxed);
            tracing::warn!(
                workers,
                cpus,
                configured = ?configured,
                "lb-instr: md5 pool started"
            );
        }

        pub(super) fn idle(&self, d: Duration) {
            self.idle_ns.fetch_add(ns(d), Ordering::Relaxed);
            self.idle_waits.fetch_add(1, Ordering::Relaxed);
        }

        pub(super) fn lock(&self, d: Duration) {
            self.lock_ns.fetch_add(ns(d), Ordering::Relaxed);
        }

        pub(super) fn hash(&self, d: Duration) {
            self.hash_ns.fetch_add(ns(d), Ordering::Relaxed);
        }

        /// One take: the ready queue's depth when the worker took from it, and each taken slot's wait.
        pub(super) fn take(&self, depth: usize, waits_ns: &[u64]) {
            self.depth[depth.min(DEPTH_EXACT)].fetch_add(1, Ordering::Relaxed);
            self.depth_sum.fetch_add(depth as u64, Ordering::Relaxed);
            let w = waits_ns.len();
            if w == 0 || w > MAX_LANES {
                return;
            }
            self.batches[w].fetch_add(1, Ordering::Relaxed);
            for &x in waits_ns {
                self.waits[w][wait_bucket(x)].fetch_add(1, Ordering::Relaxed);
                self.wait_sum_ns[w].fetch_add(x, Ordering::Relaxed);
            }
        }

        /// Logs and resets the counts when [`FILL_LOG_EVERY`] has passed since the last lines (one worker wins).
        #[allow(clippy::cast_precision_loss, clippy::too_many_lines)]
        pub(super) fn maybe_log(&self, level: Level) {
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
            let window_ms = now - last;
            let workers = self.workers.load(Ordering::Relaxed);
            // the take depth
            let dh: Vec<u64> = self
                .depth
                .iter()
                .map(|c| c.swap(0, Ordering::Relaxed))
                .collect();
            let dsum = self.depth_sum.swap(0, Ordering::Relaxed);
            let takes: u64 = dh.iter().sum();
            let depth_hist = dh
                .iter()
                .enumerate()
                .filter(|(_, c)| **c > 0)
                .map(|(d, c)| format!("{d}{}:{c}", if d == DEPTH_EXACT { "+" } else { "" }))
                .collect::<Vec<_>>()
                .join(" ");
            tracing::warn!(
                window_ms,
                takes,
                mean_depth = if takes > 0 { dsum as f64 / takes as f64 } else { 0.0 },
                depth_hist = %depth_hist,
                "lb-instr: md5 take depth"
            );
            // the wait by width, and over every width (width 0)
            let mut all = vec![0u64; WAIT_BUCKETS];
            let (mut all_n, mut all_sum) = (0u64, 0u64);
            let mut bh = vec![0u64; MAX_LANES + 1];
            for w in 1..=MAX_LANES {
                bh[w] = self.batches[w].swap(0, Ordering::Relaxed);
                let h: Vec<u64> = self.waits[w]
                    .iter()
                    .map(|c| c.swap(0, Ordering::Relaxed))
                    .collect();
                let sum = self.wait_sum_ns[w].swap(0, Ordering::Relaxed);
                let n: u64 = h.iter().sum();
                if n == 0 {
                    continue;
                }
                for (a, c) in all.iter_mut().zip(&h) {
                    *a += c;
                }
                all_n += n;
                all_sum += sum;
                tracing::warn!(
                    window_ms,
                    width = w,
                    lane_width = level.width(w),
                    batches = bh[w],
                    slots = n,
                    mean_us = sum as f64 / n as f64 / 1e3,
                    p50_us = quantile_ns(&h, n, 0.50) as f64 / 1e3,
                    p90_us = quantile_ns(&h, n, 0.90) as f64 / 1e3,
                    p99_us = quantile_ns(&h, n, 0.99) as f64 / 1e3,
                    wait_hist = %wait_hist(&h),
                    "lb-instr: md5 wait by width"
                );
            }
            if all_n > 0 {
                tracing::warn!(
                    window_ms,
                    width = 0,
                    lane_width = 0,
                    batches = bh.iter().sum::<u64>(),
                    slots = all_n,
                    mean_us = all_sum as f64 / all_n as f64 / 1e3,
                    p50_us = quantile_ns(&all, all_n, 0.50) as f64 / 1e3,
                    p90_us = quantile_ns(&all, all_n, 0.90) as f64 / 1e3,
                    p99_us = quantile_ns(&all, all_n, 0.99) as f64 / 1e3,
                    "lb-instr: md5 wait by width"
                );
            }
            // worker idle, ready-lock acquire and hash time
            let idle = self.idle_ns.swap(0, Ordering::Relaxed);
            let idle_waits = self.idle_waits.swap(0, Ordering::Relaxed);
            let lock = self.lock_ns.swap(0, Ordering::Relaxed);
            let hash = self.hash_ns.swap(0, Ordering::Relaxed);
            let cap = (workers.max(1) * window_ms.max(1)) as f64 * 1e6;
            tracing::warn!(
                window_ms,
                workers,
                idle_ms = idle as f64 / 1e6,
                idle_waits,
                idle_frac = idle as f64 / cap,
                lock_ms = lock as f64 / 1e6,
                lock_frac = lock as f64 / cap,
                hash_ms = hash as f64 / 1e6,
                hash_frac = hash as f64 / cap,
                "lb-instr: md5 worker idle"
            );
            // the batch width histogram: bodies per batch, and the lane width each ran at
            let batches: u64 = bh.iter().sum();
            let bodies: u64 = bh.iter().enumerate().map(|(w, c)| w as u64 * c).sum();
            let mut lanes = vec![0u64; MAX_LANES + 1];
            for (w, c) in bh.iter().enumerate().skip(1) {
                lanes[level.width(w).min(MAX_LANES)] += c;
            }
            let hist = |h: &[u64]| {
                h.iter()
                    .enumerate()
                    .filter(|(_, c)| **c > 0)
                    .map(|(k, c)| format!("{k}:{c}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            };
            tracing::warn!(
                window_ms,
                md5_level = level.name(),
                md5_lanes = level.lanes(),
                batches,
                bodies,
                mean_fill = if batches > 0 { bodies as f64 / batches as f64 } else { 0.0 },
                width_hist = %hist(&bh),
                lane_hist = %hist(&lanes),
                "lb-instr: md5 batch width"
            );
        }
    }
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
            let shared = Arc::new(Shared {
                ready: Mutex::new(VecDeque::new()),
                wake: Condvar::new(),
            });
            let mut started = 0;
            let configured = CONFIGURED_WORKERS.get().copied();
            let want = pool_workers(configured, cpus);
            for n in 0..want {
                let s = Arc::clone(&shared);
                if std::thread::Builder::new()
                    .name(format!("lb-md5-{n}"))
                    .spawn(move || worker(&s))
                    .is_ok()
                {
                    started += 1;
                }
            }
            instr::get().started(started, cpus, configured);
            (started > 0).then_some(Md5Pool { shared })
        })
        .as_ref()
    }

    fn schedule(&self, slot: Arc<Slot>) {
        let mut q = self
            .shared
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.push_back((slot, Instant::now()));
        drop(q);
        self.shared.wake.notify_one();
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
fn worker(shared: &Shared) {
    let level = Level::detected();
    loop {
        let mut batch: Vec<(Arc<Slot>, Vec<u8>, Md5State)> = Vec::with_capacity(level.lanes());
        let mut waits = [0u64; LANES];
        let depth;
        {
            let tl = Instant::now();
            let mut q = shared
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            instr::get().lock(tl.elapsed());
            if q.is_empty() {
                let ti = Instant::now();
                while q.is_empty() {
                    q = shared
                        .wake
                        .wait(q)
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                }
                instr::get().idle(ti.elapsed());
            }
            depth = q.len();
            let now = Instant::now();
            while batch.len() < level.lanes() {
                let Some((slot, at)) = q.pop_front() else {
                    break;
                };
                let mut s = lock(&slot);
                match s.queue.pop_front() {
                    Some(w) if !s.abandoned => {
                        let st = std::mem::take(&mut s.state);
                        drop(s);
                        waits[batch.len()] =
                            u64::try_from(now.saturating_duration_since(at).as_nanos())
                                .unwrap_or(u64::MAX);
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
        instr::get().take(depth, &waits[..batch.len()]);
        if batch.is_empty() {
            continue;
        }
        fill().record(level, batch.len());
        instr::get().maybe_log(level);
        let th = Instant::now();
        let hashed = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            hash_batch(level, &mut batch);
        }))
        .is_ok();
        instr::get().hash(th.elapsed());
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
                let mut q = shared
                    .ready
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.push_back((slot, Instant::now()));
                drop(q);
                shared.wake.notify_one();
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
