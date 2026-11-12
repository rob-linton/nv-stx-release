//! Multi-buffer MD5: the ETag MD5 of many PUT bodies hashed side by side (MASTER_PLAN S6.13 follow-on).
//!
//! MD5 is serial within one message, so one body cannot go faster than one core's scalar MD5. Independent bodies can:
//! [`compress`] runs the MD5 block function over `N` messages at once, one 64-byte block per lane, with every step
//! written as a loop over the lanes' `u32` words. The compiler turns those loops into vector instructions of the
//! target's baseline (NEON on aarch64, SSE2 on x86-64), so this module needs no `unsafe` and no runtime feature
//! detection. [`compress`] with `N = 1` is the scalar block function; padding and the length block go through it too,
//! so a digest is the same function of the same bytes whatever lane, batch or worker hashed it (checked against the
//! `md-5` crate in the tests).
//!
//! [`Md5Pool`] is the lb-wide batching hasher: worker threads take up to [`LANES`] bodies that have a window waiting
//! and hash their windows in lockstep; a body is in at most one batch at a time, so its windows are hashed in order.

use std::collections::VecDeque;
use std::sync::{Arc, Condvar, Mutex, OnceLock};

/// Lanes per batch: four `u32` words, one 128-bit vector (NEON, SSE2) per MD5 word. Measured on the block function
/// alone (7 November 2026, aggregate over the lanes vs the `md-5` crate's one stream): x86-64 (b1) 4 lanes 1,656 MB/s,
/// 8 lanes 1,410, 16 lanes 1,116, crate 646; aarch64 (c8g, Graviton4) 4 lanes 1,367, 8 lanes 1,226, 16 lanes 1,097,
/// crate 602. Wider batches lose: four is the fastest on both.
pub(crate) const LANES: usize = 4;

/// The posted windows a body may have waiting before its relay waits for the pool: about 1 MiB per PUT.
pub(crate) const BODY_DEPTH: usize = 16;

/// RFC 1321 per-step additive constants `floor(abs(sin(i + 1)) * 2^32)`, eight to a line as the RFC prints them.
#[rustfmt::skip]
const K: [u32; 64] = [
    0xd76a_a478, 0xe8c7_b756, 0x2420_70db, 0xc1bd_ceee, 0xf57c_0faf, 0x4787_c62a, 0xa830_4613, 0xfd46_9501,
    0x6980_98d8, 0x8b44_f7af, 0xffff_5bb1, 0x895c_d7be, 0x6b90_1122, 0xfd98_7193, 0xa679_438e, 0x49b4_0821,
    0xf61e_2562, 0xc040_b340, 0x265e_5a51, 0xe9b6_c7aa, 0xd62f_105d, 0x0244_1453, 0xd8a1_e681, 0xe7d3_fbc8,
    0x21e1_cde6, 0xc337_07d6, 0xf4d5_0d87, 0x455a_14ed, 0xa9e3_e905, 0xfcef_a3f8, 0x676f_02d9, 0x8d2a_4c8a,
    0xfffa_3942, 0x8771_f681, 0x6d9d_6122, 0xfde5_380c, 0xa4be_ea44, 0x4bde_cfa9, 0xf6bb_4b60, 0xbebf_bc70,
    0x289b_7ec6, 0xeaa1_27fa, 0xd4ef_3085, 0x0488_1d05, 0xd9d4_d039, 0xe6db_99e5, 0x1fa2_7cf8, 0xc4ac_5665,
    0xf429_2244, 0x432a_ff97, 0xab94_23a7, 0xfc93_a039, 0x655b_59c3, 0x8f0c_cc92, 0xffef_f47d, 0x8584_5dd1,
    0x6fa8_7e4f, 0xfe2c_e6e0, 0xa301_4314, 0x4e08_11a1, 0xf753_7e82, 0xbd3a_f235, 0x2ad7_d2bb, 0xeb86_d391,
];

/// RFC 1321 initial chaining value.
pub(crate) const INIT: [u32; 4] = [0x6745_2301, 0xefcd_ab89, 0x98ba_dcfe, 0x1032_5476];

#[inline(always)]
fn f(b: u32, c: u32, d: u32) -> u32 {
    d ^ (b & (c ^ d))
}
#[inline(always)]
fn g(b: u32, c: u32, d: u32) -> u32 {
    c ^ (d & (b ^ c))
}
#[inline(always)]
fn h(b: u32, c: u32, d: u32) -> u32 {
    b ^ c ^ d
}
#[inline(always)]
fn i(b: u32, c: u32, d: u32) -> u32 {
    c ^ (b | !d)
}

/// One MD5 step on every lane: `a = b + rotl(a + fun(b, c, d) + k + m, s)`.
macro_rules! step {
    ($fun:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:expr, $k:expr, $s:expr) => {
        for l in 0..N {
            // `a + k + m` does not wait for the previous step (a is four steps old), so only `fun` and one add sit
            // on the step-to-step dependency chain before the rotate
            let t = $a[l]
                .wrapping_add($k.wrapping_add($m[l]))
                .wrapping_add($fun($b[l], $c[l], $d[l]));
            $a[l] = $b[l].wrapping_add(t.rotate_left($s));
        }
    };
}

/// Four steps with the (a, b, c, d) roles rotated, as RFC 1321 writes each line of a round.
macro_rules! four {
    ($fun:ident, $a:ident, $b:ident, $c:ident, $d:ident, $m:ident, $i:expr,
     [$g0:expr, $g1:expr, $g2:expr, $g3:expr], [$s0:expr, $s1:expr, $s2:expr, $s3:expr]) => {
        step!($fun, $a, $b, $c, $d, $m[$g0], K[$i], $s0);
        step!($fun, $d, $a, $b, $c, $m[$g1], K[$i + 1], $s1);
        step!($fun, $c, $d, $a, $b, $m[$g2], K[$i + 2], $s2);
        step!($fun, $b, $c, $d, $a, $m[$g3], K[$i + 3], $s3);
    };
}

/// The MD5 block function on `N` lanes: lane `l`'s chaining value (`state[0..4][l]`) absorbs `blocks[l]`.
#[inline(always)]
pub(crate) fn compress<const N: usize>(state: &mut [[u32; N]; 4], blocks: [&[u8; 64]; N]) {
    let mut m = [[0u32; N]; 16];
    for (w, word) in m.iter_mut().enumerate() {
        for (l, block) in blocks.iter().enumerate() {
            word[l] = u32::from_le_bytes([
                block[4 * w],
                block[4 * w + 1],
                block[4 * w + 2],
                block[4 * w + 3],
            ]);
        }
    }
    let [mut a, mut b, mut c, mut d] = *state;
    four!(f, a, b, c, d, m, 0, [0, 1, 2, 3], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 4, [4, 5, 6, 7], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 8, [8, 9, 10, 11], [7, 12, 17, 22]);
    four!(f, a, b, c, d, m, 12, [12, 13, 14, 15], [7, 12, 17, 22]);
    four!(g, a, b, c, d, m, 16, [1, 6, 11, 0], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 20, [5, 10, 15, 4], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 24, [9, 14, 3, 8], [5, 9, 14, 20]);
    four!(g, a, b, c, d, m, 28, [13, 2, 7, 12], [5, 9, 14, 20]);
    four!(h, a, b, c, d, m, 32, [5, 8, 11, 14], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 36, [1, 4, 7, 10], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 40, [13, 0, 3, 6], [4, 11, 16, 23]);
    four!(h, a, b, c, d, m, 44, [9, 12, 15, 2], [4, 11, 16, 23]);
    four!(i, a, b, c, d, m, 48, [0, 7, 14, 5], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 52, [12, 3, 10, 1], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 56, [8, 15, 6, 13], [6, 10, 15, 21]);
    four!(i, a, b, c, d, m, 60, [4, 11, 2, 9], [6, 10, 15, 21]);
    for l in 0..N {
        state[0][l] = state[0][l].wrapping_add(a[l]);
        state[1][l] = state[1][l].wrapping_add(b[l]);
        state[2][l] = state[2][l].wrapping_add(c[l]);
        state[3][l] = state[3][l].wrapping_add(d[l]);
    }
}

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

/// Hashes up to [`LANES`] messages' block-aligned runs side by side: `runs[l]` (whole blocks only) into `states[l]`.
/// Runs of different lengths are fine: a lane that runs out leaves the batch and the others go on.
pub(crate) fn hash_runs(states: &mut [&mut Md5State], runs: &[&[u8]]) {
    debug_assert!(states.len() == runs.len() && states.len() <= LANES);
    debug_assert!(runs.iter().all(|r| r.len() % 64 == 0));
    // the batch's width follows the bodies in it: a body hashed alone runs the scalar function, not four lanes of
    // which three hash zeros (arm64 A/B, 7 November 2026: 64 MiB PUT c1 on four lanes cost the lb +26 % CPU/GiB)
    match states.len() {
        0 => {}
        1 => hash_runs_w::<1>(states, runs),
        2 => hash_runs_w::<2>(states, runs),
        _ => hash_runs_w::<LANES>(states, runs),
    }
}

fn hash_runs_w<const W: usize>(states: &mut [&mut Md5State], runs: &[&[u8]]) {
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
            compress::<W>(&mut st, blocks);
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
    ready: Mutex<VecDeque<Arc<Slot>>>,
    wake: Condvar,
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
            for n in 0..pool_workers(CONFIGURED_WORKERS.get().copied(), cpus) {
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
        })
        .as_ref()
    }

    fn schedule(&self, slot: Arc<Slot>) {
        let mut q = self
            .shared
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        q.push_back(slot);
        drop(q);
        self.shared.wake.notify_one();
    }
}

fn lock(slot: &Slot) -> std::sync::MutexGuard<'_, SlotInner> {
    slot.inner
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// A worker: takes up to [`LANES`] ready bodies, one window from each, hashes them side by side, hands each body back
/// (scheduled again if it has more windows) and wakes its waiters.
fn worker(shared: &Shared) {
    loop {
        let mut batch: Vec<(Arc<Slot>, Vec<u8>, Md5State)> = Vec::with_capacity(LANES);
        {
            let mut q = shared
                .ready
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            while q.is_empty() {
                q = shared
                    .wake
                    .wait(q)
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
            }
            while batch.len() < LANES {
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
        if batch.is_empty() {
            continue;
        }
        let hashed =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| hash_batch(&mut batch)))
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
                let mut q = shared
                    .ready
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                q.push_back(slot);
                drop(q);
                shared.wake.notify_one();
            }
        }
    }
}

/// One window per body: the unfinished block completed scalar, the aligned run hashed in lanes, the tail kept.
fn hash_batch(batch: &mut [(Arc<Slot>, Vec<u8>, Md5State)]) {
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
        hash_runs(&mut states, &runs);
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
