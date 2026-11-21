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

/// The pool under concurrency: 48 bodies of random lengths, each cut into random windows (more than BODY_DEPTH for
/// the long ones, so pushes wait for room), pushed from concurrent tasks; every digest equals the md-5 crate's.
#[test]
fn pooled_bodies_equal_md5_crate_under_concurrency() {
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
                    let mut body = Md5Body::start();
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
    assert!(
        matches!(Md5Body::start(), Md5Body::Pooled { .. }),
        "the pool started"
    );
    for (k, ((data, _), d)) in bodies.iter().zip(&got).enumerate() {
        assert_eq!(*d, reference(data), "body {k} of {} bytes", data.len());
    }
}

/// A body dropped mid-stream (a relay that stops early) leaves the pool working: its queued windows are discarded,
/// and bodies before and after it still get their digests.
#[test]
fn an_abandoned_body_does_not_stall_the_pool() {
    let mut r = Rng(42);
    let data = r.bytes(300_000);
    crate::session::harness::rt().block_on(async {
        let mut keep = Md5Body::start();
        let mut drop_me = Md5Body::start();
        for w in data.chunks(60 * 1024) {
            keep.push(w.to_vec()).await.expect("push");
            drop_me.push(w.to_vec()).await.expect("push");
        }
        drop(drop_me);
        assert_eq!(keep.finish().await.expect("finish"), reference(&data));
        let mut after = Md5Body::start();
        after.push(data[..1000].to_vec()).await.expect("push");
        assert_eq!(
            after.finish().await.expect("finish"),
            reference(&data[..1000])
        );
        // an empty body: MD5("")
        assert_eq!(
            Md5Body::start().finish().await.expect("finish"),
            reference(b"")
        );
    });
}

/// s627lv md5fill (LAB-ONLY, never pushed): the env value as a fill wait: unset or unreadable is the lab default,
/// 0 is main's take-what-is-ready, and a large value is held to the cap.
#[test]
fn lab_fill_wait_env_parses_with_a_default_and_a_cap() {
    assert_eq!(parse_fill_wait_us(None), LAB_FILL_WAIT_US_DEFAULT);
    assert_eq!(parse_fill_wait_us(Some("")), LAB_FILL_WAIT_US_DEFAULT);
    assert_eq!(parse_fill_wait_us(Some("x")), LAB_FILL_WAIT_US_DEFAULT);
    assert_eq!(parse_fill_wait_us(Some("0")), 0);
    assert_eq!(parse_fill_wait_us(Some(" 150 ")), 150);
    assert_eq!(parse_fill_wait_us(Some("99999999")), LAB_FILL_WAIT_US_MAX);
}

/// The bodies of the md5fill test: the PUT sizes the s627lv kit runs (4 KiB, 1 MiB, 64 MiB cut short to 4 MiB here)
/// and edge lengths around a block and a window, in the lb's window sizes plus random cuts.
fn md5fill_bodies() -> Vec<(Vec<u8>, Vec<usize>)> {
    let mut r = Rng(0x9e37_79b9_7f4a_7c15);
    let lens = [
        0usize,
        1,
        55,
        56,
        63,
        64,
        65,
        127,
        128,
        4096,
        65_535,
        65_536,
        65_537,
        1 << 20,
        (1 << 20) + 3,
        4 << 20,
    ];
    let mut out = Vec::new();
    for (k, &len) in lens.iter().enumerate() {
        let data = r.bytes(len);
        let mut cuts = Vec::new();
        let mut at = 0;
        while at < len {
            // even bodies in 64 KiB windows (the lb's), odd ones in random windows
            let n = if k % 2 == 0 {
                64 * 1024
            } else {
                r.below(90_000) + 1
            }
            .min(len - at);
            cuts.push(n);
            at += n;
        }
        out.push((data, cuts));
    }
    out
}

/// Pushes every body concurrently on `pool` and returns each digest.
fn digests_on(pool: &'static Md5Pool, bodies: &[(Vec<u8>, Vec<usize>)]) -> Vec<[u8; 16]> {
    crate::session::harness::rt().block_on(async {
        let tasks: Vec<_> = bodies
            .iter()
            .cloned()
            .map(|(data, cuts)| {
                tokio::spawn(async move {
                    let mut body = Md5Body::start_on(pool);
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
    })
}

/// s627lv md5fill (LAB-ONLY, never pushed): the same digests (the ETag's MD5) as main's path. Main's take-what-is-ready
/// pool (fill wait 0), the lab pool at its default wait and at a long wait, with 1 and 4 workers, and the scalar
/// reference all give md-5's digest for every body, so batching more bodies changes no ETag.
#[test]
fn md5fill_digests_equal_mains_path_on_varied_sizes() {
    let bodies = md5fill_bodies();
    let want: Vec<[u8; 16]> = bodies.iter().map(|(d, _)| reference(d)).collect();
    for (k, (d, _)) in bodies.iter().enumerate() {
        let mut s = Md5State::default();
        s.update(d);
        assert_eq!(
            s.finalize(),
            want[k],
            "scalar, body {k} of {} bytes",
            d.len()
        );
    }
    let pool = |w: usize, us: u64| -> &'static Md5Pool {
        Box::leak(Box::new(
            Md5Pool::start_with(w, Duration::from_micros(us)).expect("harness: the pool starts"),
        ))
    };
    let main_path = digests_on(pool(4, 0), &bodies);
    assert_eq!(main_path, want, "main's take-what-is-ready path");
    for (w, us) in [
        (1, LAB_FILL_WAIT_US_DEFAULT),
        (4, LAB_FILL_WAIT_US_DEFAULT),
        (4, 5_000),
        (1, 5_000),
    ] {
        let got = digests_on(pool(w, us), &bodies);
        for (k, (d, _)) in bodies.iter().enumerate() {
            assert_eq!(
                got[k],
                main_path[k],
                "{w} worker(s), fill wait {us} us: body {k} of {} bytes",
                d.len()
            );
        }
    }
}

/// s627lv md5fill (LAB-ONLY, never pushed): the wait does fill batches. One worker with a long fill wait, eight
/// bodies each handed one window back to back: the worker that takes the first waits and hashes several together.
#[test]
fn md5fill_one_worker_with_a_wait_hashes_bodies_together() {
    let pool: &'static Md5Pool = Box::leak(Box::new(
        Md5Pool::start_with(1, Duration::from_millis(50)).expect("harness: the pool starts"),
    ));
    let mut r = Rng(7);
    let data: Vec<Vec<u8>> = (0..8).map(|_| r.bytes(64 * 1024)).collect();
    let got = crate::session::harness::rt().block_on(async {
        let mut bodies: Vec<Md5Body> = (0..8).map(|_| Md5Body::start_on(pool)).collect();
        for (b, d) in bodies.iter_mut().zip(&data) {
            b.push(d.clone()).await.expect("push");
        }
        let mut out = Vec::new();
        for b in bodies {
            out.push(b.finish().await.expect("finish"));
        }
        out
    });
    for (k, d) in data.iter().enumerate() {
        assert_eq!(got[k], reference(d), "body {k}");
    }
    let fill = pool.shared.max_fill.load(Ordering::Relaxed);
    assert!(
        fill >= 2.min(Level::detected().lanes()),
        "the fullest batch held {fill} bodies"
    );
}
