//! Differential tests: every digest equals the `md-5` crate's over the same bytes, for random lengths, window splits
//! and lane mixes. The PRNG is a fixed-seed xorshift so a failure reproduces.

use super::*;
use md5::{Digest as _, Md5};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n.max(1) as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
}

fn reference(data: &[u8]) -> [u8; 16] {
    Md5::digest(data).into()
}

/// S6.27: an lb pinned to 16 CPUs (the bench's `taskset -c 16-23,48-55`) sizes its MD5 pool past one worker. The count
/// comes from this thread's affinity, read the way `Md5Pool::get` reads it on the first PUT (`available_parallelism`);
/// main's `cpus / 16` gave such an lb one worker, which capped every PUT at about 1 GiB/s.
#[test]
fn a_pinned_sixteen_cpu_lb_gets_more_than_one_md5_worker() {
    use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};
    std::thread::spawn(|| {
        let all = sched_getaffinity(None).expect("harness: this thread's affinity");
        let mut pinned = CpuSet::new();
        let mut n = 0;
        for cpu in 0..CpuSet::MAX_CPU {
            if n == 16 {
                break;
            }
            if all.is_set(cpu) {
                pinned.set(cpu);
                n += 1;
            }
        }
        assert!(n >= 4, "harness: this host offers {n} CPUs");
        sched_setaffinity(None, &pinned).expect("harness: pin this thread");
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        assert_eq!(cpus, n, "the count is the pinned affinity, not the host's");
        let workers = pool_workers(None, cpus);
        assert!(workers > 1, "{cpus} CPUs got {workers} worker(s)");
        if n == 16 {
            assert_eq!(workers, 8, "16 pinned CPUs give 8 workers");
        }
    })
    .join()
    .expect("the pinned thread");
    // the sizes the bench and the T1-100 hosts see, and the bounds
    assert_eq!(workers_for(16), 8);
    assert_eq!(workers_for(8), 4);
    assert_eq!(workers_for(1), 1);
    assert_eq!(workers_for(0), 1);
    assert_eq!(workers_for(72), MAX_WORKERS);
    assert_eq!(workers_for(96), MAX_WORKERS);
}

/// S6.27: the `md5_workers` key overrides the formula, either way, and stays within 1..=MAX_WORKERS.
#[test]
fn the_md5_workers_key_overrides_the_cpu_formula() {
    assert_eq!(pool_workers(None, 16), 8);
    assert_eq!(pool_workers(Some(2), 16), 2);
    assert_eq!(pool_workers(Some(12), 8), 12);
    assert_eq!(pool_workers(Some(0), 16), 1);
    assert_eq!(pool_workers(Some(99), 16), MAX_WORKERS);
}

#[test]
fn rfc_1321_vectors() {
    let cases: [(&[u8], &str); 7] = [
        (b"", "d41d8cd98f00b204e9800998ecf8427e"),
        (b"a", "0cc175b9c0f1b6a831c399e269772661"),
        (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
        (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            b"abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ];
    for (input, want) in cases {
        let mut s = Md5State::default();
        s.update(input);
        let got: String = s.finalize().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, want, "{:?}", String::from_utf8_lossy(input));
    }
}

/// The scalar path over every length across the padding boundaries, and random lengths split at random points.
#[test]
fn scalar_equals_md5_crate_for_any_length_and_split() {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let data = r.bytes(5000);
    for len in (0..=200).chain([255, 256, 257, 1000, 4095, 4096, 4097, 5000]) {
        let mut s = Md5State::default();
        s.update(&data[..len]);
        assert_eq!(s.finalize(), reference(&data[..len]), "len {len}");
    }
    for _ in 0..500 {
        let len = r.below(5000);
        let mut s = Md5State::default();
        let mut at = 0;
        while at < len {
            let n = (r.below(300) + 1).min(len - at);
            s.update(&data[at..at + n]);
            at += n;
        }
        assert_eq!(s.finalize(), reference(&data[..len]), "len {len}");
    }
}

/// Feeds one window of a message the way the pool does: the unfinished block completed scalar, the aligned run
/// collected for a batch, the tail kept.
fn split_window(s: &mut Md5State, w: &[u8]) -> (usize, usize) {
    let rest = s.prelude(w);
    let start = w.len() - rest.len();
    let aligned = rest.len() / 64 * 64;
    (start, start + aligned)
}

/// Lane mixes at every level this CPU runs (S6.27 b1), the forced baseline included: 1..=LANES + 3 messages of random
/// lengths (more than one batch at every level), cut into random windows, hashed in batches of random subsets (so
/// lanes start, run out and restart at different blocks), each digest equal to the md-5 crate's.
#[test]
fn batches_equal_md5_crate_for_random_lane_mixes() {
    let levels = Level::supported();
    assert!(levels.contains(&Level::BASELINE));
    for level in levels {
        lane_mixes(level);
    }
}

fn lane_mixes(level: Level) {
    let mut r = Rng(0x2545_f491_4f6c_dd1d);
    for round in 0..200 {
        let n = r.below(LANES + 3) + 1;
        let msgs: Vec<Vec<u8>> = (0..n)
            .map(|_| {
                let len = r.below(20_000);
                r.bytes(len)
            })
            .collect();
        let mut states: Vec<Md5State> = (0..n).map(|_| Md5State::default()).collect();
        let mut pos = vec![0usize; n];
        while pos.iter().zip(&msgs).any(|(p, m)| *p < m.len()) {
            // a random subset of the messages with bytes left gives one window each to this batch
            let mut runs: Vec<(usize, Vec<u8>, usize, usize)> = Vec::new();
            for l in 0..n {
                if pos[l] < msgs[l].len() && r.below(3) != 0 {
                    let len = (r.below(3000) + 1).min(msgs[l].len() - pos[l]);
                    let w = msgs[l][pos[l]..pos[l] + len].to_vec();
                    pos[l] += len;
                    let (a, b) = split_window(&mut states[l], &w);
                    runs.push((l, w, a, b));
                }
            }
            {
                let idx: Vec<usize> = runs.iter().map(|x| x.0).collect();
                let mut refs: Vec<&mut Md5State> = Vec::new();
                for (l, s) in states.iter_mut().enumerate() {
                    if idx.contains(&l) {
                        refs.push(s);
                    }
                }
                let slices: Vec<&[u8]> = runs.iter().map(|(_, w, a, b)| &w[*a..*b]).collect();
                hash_runs_at(level, &mut refs, &slices);
            }
            for (l, w, _, b) in &runs {
                states[*l].keep_tail(&w[*b..]);
            }
        }
        for l in 0..n {
            assert_eq!(
                states[l].clone().finalize(),
                reference(&msgs[l]),
                "{} round {round} lane {l}",
                level.name()
            );
        }
    }
}

/// S6.27 b1: the fill counts are per batch size, and taking them empties them.
#[test]
fn fill_counts_batches_by_their_size_and_take_resets_them() {
    let f = Fill {
        batches: std::array::from_fn(|_| AtomicU64::new(0)),
        logged_ms: AtomicU64::new(0),
        start: Instant::now(),
    };
    for k in [1, 4, 4, 16, MAX_LANES + 1] {
        // MAX_LANES + 1 cannot happen; it is dropped, never a panic
        f.record(Level::BASELINE, k);
    }
    assert_eq!(f.take(), (4, 25, "1:1 4:2 16:1".to_owned()));
    assert_eq!(f.take(), (0, 0, String::new()));
}

/// `compress::<LANES>` lane `l` equals `compress::<1>` on lane `l`'s block alone, for random chaining values.
#[test]
fn every_lane_equals_the_scalar_block_function() {
    let mut r = Rng(0x0123_4567_89ab_cdef);
    for _ in 0..200 {
        let blocks: Vec<[u8; 64]> = (0..LANES)
            .map(|_| r.bytes(64).try_into().unwrap_or([0; 64]))
            .collect();
        let mut st = [[0u32; LANES]; 4];
        for v in st.iter_mut().flatten() {
            *v = r.next() as u32;
        }
        let before = st;
        let refs: [&[u8; 64]; LANES] = std::array::from_fn(|l| &blocks[l]);
        compress::<LANES>(&mut st, refs);
        for l in 0..LANES {
            let mut one = [
                [before[0][l]],
                [before[1][l]],
                [before[2][l]],
                [before[3][l]],
            ];
            compress::<1>(&mut one, [&blocks[l]]);
            for w in 0..4 {
                assert_eq!(st[w][l], one[w][0], "lane {l} word {w}");
            }
        }
    }
}

/// Throughput (not a gate): the md-5 crate on one stream, the scalar path, and LANES streams side by side.
/// `cargo test -p nv-stx-lb --release ... md5x_throughput -- --ignored --nocapture`
#[test]
#[ignore = "measurement, run by hand"]
fn md5x_throughput() {
    const MIB: usize = 32;
    let mut r = Rng(7);
    let bufs: Vec<Vec<u8>> = (0..LANES).map(|_| r.bytes(MIB << 20)).collect();
    let t = std::time::Instant::now();
    let d = reference(&bufs[0]);
    let crate_s = t.elapsed().as_secs_f64();
    let t = std::time::Instant::now();
    let mut s = Md5State::default();
    s.update(&bufs[0]);
    let scalar = s.finalize();
    let scalar_s = t.elapsed().as_secs_f64();
    assert_eq!(scalar, d);
    let t = std::time::Instant::now();
    let mut states: Vec<Md5State> = (0..LANES).map(|_| Md5State::default()).collect();
    {
        let mut refs: Vec<&mut Md5State> = states.iter_mut().collect();
        let slices: Vec<&[u8]> = bufs.iter().map(|b| &b[..]).collect();
        hash_runs(&mut refs, &slices);
    }
    let lanes_s = t.elapsed().as_secs_f64();
    assert_eq!(states[0].clone().finalize(), d);
    let mb = (MIB << 20) as f64 / 1e6;
    // the bare block function at other lane counts (no scheduling): MB/s aggregate over 8 MiB per lane
    fn bare<const N: usize>(bufs: &[Vec<u8>]) -> f64 {
        let blocks = (8 << 20) / 64;
        let mut st = [[0u32; N]; 4];
        let t = std::time::Instant::now();
        for b in 0..blocks {
            let refs: [&[u8; 64]; N] = std::array::from_fn(|l| {
                bufs[l % bufs.len()][b * 64..b * 64 + 64]
                    .try_into()
                    .unwrap_or(&[0; 64])
            });
            compress::<N>(&mut st, refs);
        }
        std::hint::black_box(st);
        (8 << 20) as f64 * N as f64 / 1e6 / t.elapsed().as_secs_f64()
    }
    // a measurement printed for the person who ran it (`--nocapture`), not a log line
    use std::io::Write as _;
    let mut err = std::io::stderr().lock();
    let _ = writeln!(
        err,
        "md5x_throughput bare: 1 lane {:.0} | 4 lanes {:.0} | 8 lanes {:.0} | 16 lanes {:.0} MB/s aggregate",
        bare::<1>(&bufs),
        bare::<4>(&bufs),
        bare::<8>(&bufs),
        bare::<16>(&bufs)
    );
    let _ = writeln!(
        err,
        "md5x_throughput: md-5 crate {:.0} MB/s | scalar {:.0} MB/s | {} lanes {:.0} MB/s aggregate ({:.2}x the crate)",
        mb / crate_s,
        mb / scalar_s,
        LANES,
        mb * LANES as f64 / lanes_s,
        (mb * LANES as f64 / lanes_s) / (mb / crate_s)
    );
}

/// Both `md5_self_requeue` modes: off (every requeue wakes a worker, main's behaviour) and on (S6.27 (e) D1).
const MODES: [bool; 2] = [false, true];

/// A private pool of `workers` threads at `level`, leaked (its idle workers wait on its condvar until the test binary
/// exits). Its fill line never fires, so a test reads its batch counts whole.
fn test_pool(workers: usize, level: Level, self_requeue: bool) -> &'static Md5Pool {
    let pool = Md5Pool::start(workers, level, self_requeue).expect("harness: the test pool starts");
    pool.shared
        .fill
        .logged_ms
        .store(u64::MAX, Ordering::Relaxed);
    Box::leak(Box::new(pool))
}

/// The process's pool starts, and the existing pool tests run on private pools of 8 workers in both modes.
#[test]
fn pooled_bodies_equal_md5_crate_under_concurrency() {
    assert!(
        matches!(Md5Body::start(), Md5Body::Pooled { .. }),
        "the pool started"
    );
    for on in MODES {
        pooled_bodies_under_concurrency(test_pool(8, Level::detected(), on));
    }
}

#[test]
fn an_abandoned_body_does_not_stall_the_pool() {
    for on in MODES {
        abandoned_body(test_pool(8, Level::detected(), on));
    }
}

/// The pool under concurrency: 48 bodies of random lengths, each cut into random windows (more than BODY_DEPTH for
/// the long ones, so pushes wait for room), pushed from concurrent tasks; every digest equals the md-5 crate's.
fn pooled_bodies_under_concurrency(pool: &'static Md5Pool) {
    let mut r = Rng(0x5851_f42d_4c95_7f2d);
    let bodies: Vec<(Vec<u8>, Vec<usize>)> = (0..48)
        .map(|_| {
            let len = r.below(600_000);
            let data = r.bytes(len);
            let mut cuts = Vec::new();
            let mut at = 0;
            while at < len {
                let n = (r.below(70_000) + 1).min(len - at);
                cuts.push(n);
                at += n;
            }
            (data, cuts)
        })
        .collect();
    let got: Vec<[u8; 16]> = crate::session::harness::rt().block_on(async {
        let tasks: Vec<_> = bodies
            .iter()
            .cloned()
            .map(|(data, cuts)| {
                tokio::spawn(async move {
                    let mut body = Md5Body::on(pool);
                    let mut at = 0;
                    for n in cuts {
                        body.push(data[at..at + n].to_vec()).await.expect("push");
                        at += n;
                        tokio::task::yield_now().await;
                    }
                    body.finish().await.expect("finish")
                })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.expect("task"));
        }
        out
    });
    for (k, ((data, _), d)) in bodies.iter().zip(&got).enumerate() {
        assert_eq!(*d, reference(data), "body {k} of {} bytes", data.len());
    }
}

/// A body dropped mid-stream (a relay that stops early) leaves the pool working: its queued windows are discarded,
/// and bodies before and after it still get their digests.
fn abandoned_body(pool: &'static Md5Pool) {
    let mut r = Rng(42);
    let data = r.bytes(300_000);
    crate::session::harness::rt().block_on(async {
        let mut keep = Md5Body::on(pool);
        let mut drop_me = Md5Body::on(pool);
        for w in data.chunks(60 * 1024) {
            keep.push(w.to_vec()).await.expect("push");
            drop_me.push(w.to_vec()).await.expect("push");
        }
        drop(drop_me);
        assert_eq!(keep.finish().await.expect("finish"), reference(&data));
        let mut after = Md5Body::on(pool);
        after.push(data[..1000].to_vec()).await.expect("push");
        assert_eq!(
            after.finish().await.expect("finish"),
            reference(&data[..1000])
        );
        // an empty body: MD5("")
        assert_eq!(
            Md5Body::on(pool).finish().await.expect("finish"),
            reference(b"")
        );
    });
}

/// A random body for the width test: 0, 1, 63, 64 or 65 bytes, a multiple of 64, or an odd length, up to 300 KiB; cut
/// into windows of 1-64 bytes, a multiple of 64, or 1 B to 70 KiB.
fn random_body(r: &mut Rng) -> (Vec<u8>, Vec<usize>) {
    const SPECIAL: [usize; 5] = [0, 1, 63, 64, 65];
    let len = match r.below(4) {
        0 => SPECIAL[r.below(SPECIAL.len())],
        1 => 64 * r.below(300 * 16 + 1),
        _ => r.below(300 * 1024) | 1,
    };
    let data = r.bytes(len);
    let mut cuts = Vec::new();
    let mut at = 0;
    while at < len {
        let n = match r.below(4) {
            0 => r.below(64) + 1,
            1 => 64 * (r.below(70 * 16) + 1),
            _ => r.below(70 * 1024) + 1,
        }
        .min(len - at);
        cuts.push(n);
        at += n;
    }
    (data, cuts)
}

fn windows(data: &[u8], cuts: &[usize]) -> VecDeque<Vec<u8>> {
    let mut at = 0;
    cuts.iter()
        .map(|&n| {
            at += n;
            data[at - n..at].to_vec()
        })
        .collect()
}

/// The bodies through `pool` (one worker), every body's first windows (up to BODY_DEPTH) made ready in one hold of the
/// queue's lock as `push` makes them ready, so the worker's first batch holds every body with bytes. The rest are pushed
/// from concurrent tasks. Asserts the oracle that the wide path ran: the pool counted a batch of all of them.
fn wide_batches_on(pool: &'static Md5Pool, bodies: &[(Vec<u8>, Vec<usize>)]) -> Vec<[u8; 16]> {
    let live = bodies.iter().filter(|(d, _)| !d.is_empty()).count();
    let before = pool.shared.fill.batches[live].load(Ordering::Relaxed);
    let mut lanes: Vec<(Md5Body, VecDeque<Vec<u8>>)> = bodies
        .iter()
        .map(|(d, cuts)| (Md5Body::on(pool), windows(d, cuts)))
        .collect();
    {
        let mut q = pool
            .shared
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (body, rest) in &mut lanes {
            let Md5Body::Pooled { slot, .. } = body else {
                panic!("harness: a pooled body");
            };
            let mut s = lock(slot);
            while s.queue.len() < BODY_DEPTH {
                let Some(w) = rest.pop_front() else { break };
                s.queue.push_back(w);
            }
            if !s.queue.is_empty() {
                s.scheduled = true;
                drop(s);
                q.push_back(Arc::clone(slot));
            }
        }
    }
    pool.shared.wake.notify_one();
    let got = crate::session::harness::rt().block_on(async {
        let tasks: Vec<_> = lanes
            .into_iter()
            .map(|(mut body, rest)| {
                tokio::spawn(async move {
                    for w in rest {
                        body.push(w).await.expect("push");
                    }
                    body.finish().await.expect("finish")
                })
            })
            .collect();
        let mut out = Vec::new();
        for t in tasks {
            out.push(t.await.expect("task"));
        }
        out
    });
    if live > 0 {
        assert!(
            pool.shared.fill.batches[live].load(Ordering::Relaxed) > before,
            "a batch of all {live} bodies ran"
        );
    }
    got
}

/// The ETag as S3 renders it: the digest in quoted lowercase hex.
fn etag(d: &[u8; 16]) -> String {
    let hex: String = d.iter().map(|b| format!("{b:02x}")).collect();
    format!("\"{hex}\"")
}

/// S6.27 lever (e) D1 (PLAN §6, with no forced gather: D1 has none). At every level this CPU runs and every width
/// 1..=`lanes`, random bodies (0, 1, 63, 64, 65 bytes, multiples of 64 and odd lengths up to 300 KiB) cut into random
/// windows (1 B to 70 KiB) go through a one-worker pool in batches of all of them, so bodies finish mid-batch. In both
/// `md5_self_requeue` modes each digest equals `Md5State::update` over the same windows (the single-lane path) and the
/// md-5 crate's, and the two modes render the same ETag strings.
#[test]
fn no_wait_batches_equal_single_lane_for_every_width() {
    for level in Level::supported() {
        let pools = MODES.map(|on| test_pool(1, level, on));
        let mut r = Rng(0x6a09_e667_f3bc_c908);
        for w in 1..=level.lanes() {
            let bodies: Vec<(Vec<u8>, Vec<usize>)> = (0..w).map(|_| random_body(&mut r)).collect();
            let by_mode: Vec<Vec<[u8; 16]>> =
                pools.iter().map(|&p| wide_batches_on(p, &bodies)).collect();
            for (k, (data, cuts)) in bodies.iter().enumerate() {
                let mut single = Md5State::default();
                for win in windows(data, cuts) {
                    single.update(&win);
                }
                let single = single.finalize();
                let at = format!("{} width {w} body {k} ({} bytes)", level.name(), data.len());
                assert_eq!(single, reference(data), "single lane vs md-5: {at}");
                for (on, got) in MODES.iter().zip(&by_mode) {
                    assert_eq!(got[k], single, "self_requeue {on} vs single lane: {at}");
                }
                assert_eq!(
                    etag(&by_mode[0][k]),
                    etag(&by_mode[1][k]),
                    "ETag off vs on: {at}"
                );
                assert_eq!(
                    etag(&by_mode[1][k]),
                    etag(&reference(data)),
                    "ETag on vs md-5: {at}"
                );
            }
        }
    }
}

/// One thread's bodies for the liveness test: `n` small bodies in small windows, each window followed by a random
/// pause (none, a task yield, a thread yield or a sleep of up to 50 us), about one body in five dropped part way. Every
/// other body must finish within 60 s with the md-5 crate's digest.
fn drive(pool: &'static Md5Pool, seed: u64, n: usize) {
    /// A body's bytes, its steps (window length, pause code) and the step it is dropped before, if any.
    type Driven = (Vec<u8>, Vec<(usize, usize)>, Option<usize>);
    let mut r = Rng(seed | 1);
    let bodies: Vec<Driven> = (0..n)
        .map(|_| {
            let len = r.below(6_000);
            let data = r.bytes(len);
            let mut steps = Vec::new();
            let mut at = 0;
            while at < len {
                let w = (r.below(1_500) + 1).min(len - at);
                steps.push((w, r.below(4) * 1_000 + r.below(50)));
                at += w;
            }
            let abandon = (r.below(5) == 0).then(|| r.below(steps.len() + 1));
            (data, steps, abandon)
        })
        .collect();
    let got = crate::session::harness::rt().block_on(async {
        tokio::time::timeout(Duration::from_secs(60), async {
            let tasks: Vec<_> = bodies
                .iter()
                .cloned()
                .map(|(data, steps, abandon)| {
                    tokio::spawn(async move {
                        let mut body = Md5Body::on(pool);
                        let mut at = 0;
                        for (k, (w, pause)) in steps.into_iter().enumerate() {
                            if abandon == Some(k) {
                                return None;
                            }
                            body.push(data[at..at + w].to_vec()).await.expect("push");
                            at += w;
                            match pause / 1_000 {
                                0 => {}
                                1 => tokio::task::yield_now().await,
                                2 => std::thread::yield_now(),
                                _ => std::thread::sleep(Duration::from_micros(
                                    (pause % 1_000) as u64,
                                )),
                            }
                        }
                        if abandon.is_some() {
                            return None;
                        }
                        Some(body.finish().await.expect("finish"))
                    })
                })
                .collect();
            let mut out = Vec::new();
            for t in tasks {
                out.push(t.await.expect("task"));
            }
            out
        })
        .await
        .expect("every body finished within 60 s (a lost wakeup stalls a PUT)")
    });
    for (k, ((data, _, _), d)) in bodies.iter().zip(&got).enumerate() {
        if let Some(d) = d {
            assert_eq!(*d, reference(data), "body {k} of {} bytes", data.len());
        }
    }
}

/// S6.27 lever (e) D1, the pool's liveness invariant (`worker`): whenever the ready queue is non-empty, at least one
/// worker is running or has been notified, so no ready body sits without a taker. Many rounds of 4 threads x 8 bodies
/// with random window timing (and some bodies dropped part way) through pools of 1, 2 and 8 workers, in both
/// `md5_self_requeue` modes: every body finishes within the timeout with the right digest.
#[test]
fn every_body_finishes_with_1_2_and_8_workers_in_both_requeue_modes() {
    for on in MODES {
        for workers in [1, 2, 8] {
            let pool = test_pool(workers, Level::detected(), on);
            for round in 0..100u64 {
                let threads: Vec<_> = (0..4u64)
                    .map(|t| {
                        let seed =
                            ((round << 8) | (t << 4) | workers as u64) ^ 0x9e37_79b9_7f4a_7c15;
                        std::thread::spawn(move || drive(pool, seed, 8))
                    })
                    .collect();
                for t in threads {
                    t.join().unwrap_or_else(|_| {
                        panic!("self_requeue {on} workers {workers} round {round}: a body failed or stalled")
                    });
                }
            }
        }
    }
}
