//! Hook-overhead harness (WP-M0-15 task 5; design note §5.1-§5.3). Test tooling: an example target, built off card,
//! never packaged. This slice measures M3, the empty-plan overhead: the per-request cost of a `PlanCache` lookup that
//! lands on the shared empty plan for a bucket with no binding, plus its `is_empty` branch (SEAM-16 INV-EXT-38,
//! CT-EXT-43 M0 measure), against the same request-path stand-in without the call.
//!
//! - `hook_overhead m3 [--batches N] [--batch-size K] [--out FILE]`: a JSON summary on stdout; raw per-batch
//!   per-call nanoseconds, one `arm,ns` line each, to `FILE`.
//! - `hook_overhead m3c [--batches N] [--batch-size K] [--max-threads T] [--context builder|card]`: M3 under
//!   concurrency (design note OP-5): the empty-plan lookup through today's shared cache, an `Arc` clone and a borrow,
//!   on 1, 2, 4, ... threads; a JSON summary on stdout (module `m3c`). `--context card` (the card window) changes
//!   only the report's label and evidence strings.
//! - `hook_overhead selftest`: checks the statistics functions against known values; non-zero exit on a mismatch.
//!
//! Method (§5.2, §5.3): batches of K calls timed with `Instant` (per call = batch time / K, the clock-pair overhead
//! subtracted); 10 % warm-up discarded; nearest-rank percentiles; 95 % bootstrap CIs (fixed-seed xorshift64, so a
//! run is reproducible); a difference counts only when the CIs do not overlap. A harness self-test runs before and
//! after the arms, and a falsification arm adds a 1 µs busy-wait that must show up as +1 µs ± 20 % at p50; either
//! failing makes the run `NoData` for performance. A debug build is a smoke run and always `NoData`.
//!
//! M3's zero-allocation half (T5-02): the example installs the counting allocator (`nv-stx-alloc-count`, SEAM-01 0.18,
//! CT-WS-56) as its global allocator. After the timed arms, with the cache primed, it counts the same empty-plan calls
//! on this thread, between a positive control (a 4096-byte `Vec` must count) before and after. The report's
//! `zero_allocation.verdict` is `pass`, `FAIL (allocates)`, or `NoData (counter not live)` when a control fails. The
//! counter adds work only to allocations, and the timed arms make none, so their timings are unaffected. The example
//! is never packaged (INV-WS-50).
//!
//! Not here (open points, design note §5.2): CPU pinning (the window pins with `taskset`) and M1/M4-M6 (a sandboxed
//! spawn from outside the crate needs a plan type the public API does not offer).
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // test tooling reports on stdout and stderr (SEAM-01 §3.11)

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nv_stx_alloc_count::{CountingAlloc, count};
use nv_stx_extension::resolver::PlanCache;

#[global_allocator]
static ALLOC: CountingAlloc = CountingAlloc;

/// Empty-plan calls counted for the zero-allocation half (T5-02).
const ZERO_ALLOC_CALLS: usize = 10_000;

/// The counter's positive control: a 4096-byte `Vec` must count at least one allocation and 4096 bytes.
fn counter_live() -> bool {
    let (v, s) = count(|| vec![0u8; 4096]);
    black_box(&v);
    s.allocs >= 1 && s.bytes >= 4096
}

/// SEAM-16 §8 [PROPOSED] target for the empty-plan path.
const TARGET_P99_ADDED_NS: f64 = 1000.0;
const SPIN: Duration = Duration::from_micros(1);
const BOOTSTRAP_RESAMPLES: usize = 1000;
const SEED: u64 = 0x5EED_0015;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("m3") => match Options::parse(&args[1..]) {
            Ok(o) => m3(&o),
            Err(e) => usage(&e),
        },
        Some("m3c") => match M3cOptions::parse(&args[1..]) {
            Ok(o) => m3c::run(&o),
            Err(e) => usage(&e),
        },
        Some("selftest") => stats::selftest(),
        _ => usage("missing subcommand"),
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!(
        "hook_overhead: {e}\nusage: hook_overhead m3 [--batches N] [--batch-size K] [--out FILE] \
         | m3c [--batches N] [--batch-size K] [--max-threads T] [--context builder|card] | selftest"
    );
    ExitCode::from(2)
}

/// `m3c` options: the empty-plan lookup under concurrency.
struct M3cOptions {
    batches: usize,
    batch_size: usize,
    max_threads: usize,
    /// `--context card`: the caller runs this on the card under card-guard, pinned with `taskset`, so the report's
    /// label says so; the default `builder` keeps the builder label. The run record's level stays the authority.
    card: bool,
}

impl M3cOptions {
    fn parse(a: &[String]) -> Result<M3cOptions, String> {
        let mut o = M3cOptions {
            batches: 200,
            batch_size: 1_000,
            max_threads: usize::MAX,
            card: false,
        };
        let mut it = a.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or(format!("{flag} needs a value"))?;
            if flag == "--context" {
                o.card = match v.as_str() {
                    "card" => true,
                    "builder" => false,
                    _ => return Err("--context is builder or card".to_owned()),
                };
                continue;
            }
            let n: usize = v.parse().map_err(|_| format!("bad {flag}"))?;
            match flag.as_str() {
                "--batches" => o.batches = n,
                "--batch-size" => o.batch_size = n,
                "--max-threads" => o.max_threads = n,
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        if o.batches < 10 || o.batch_size == 0 || o.max_threads == 0 {
            return Err(
                "need --batches >= 10, --batch-size >= 1 and --max-threads >= 1".to_owned(),
            );
        }
        Ok(o)
    }
}

struct Options {
    batches: usize,
    batch_size: usize,
    out: Option<String>,
}

impl Options {
    fn parse(a: &[String]) -> Result<Options, String> {
        let mut o = Options {
            batches: 10_000,
            batch_size: 1_000,
            out: None,
        };
        let mut it = a.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or(format!("{flag} needs a value"))?;
            match flag.as_str() {
                "--batches" => o.batches = v.parse().map_err(|_| format!("bad {flag}"))?,
                "--batch-size" => o.batch_size = v.parse().map_err(|_| format!("bad {flag}"))?,
                "--out" => o.out = Some(v.clone()),
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        if o.batches < 100 || o.batch_size == 0 {
            return Err("need --batches >= 100 and --batch-size >= 1".to_owned());
        }
        Ok(o)
    }
}

/// Median cost of one `Instant::now()` pair, in ns.
fn clock_pair_ns() -> f64 {
    let mut v: Vec<f64> = (0..10_000)
        .map(|_| {
            let t0 = Instant::now();
            let t1 = Instant::now();
            nanos(t1 - t0)
        })
        .collect();
    stats::sort(&mut v);
    stats::percentile(&v, 0.5)
}

fn nanos(d: Duration) -> f64 {
    // a run never approaches 2^53 ns (104 days), so the conversion is exact for every value seen here
    d.as_nanos() as f64
}

/// Harness self-test (§5.3): the same fixed no-op loop, timed twice (median of 11 each), must agree within ±10 %.
fn self_test() -> (bool, f64, f64) {
    let loop_ns = || {
        let mut v: Vec<f64> = (0..11)
            .map(|_| {
                let t0 = Instant::now();
                for i in 0..100_000u64 {
                    black_box(i);
                }
                nanos(t0.elapsed())
            })
            .collect();
        stats::sort(&mut v);
        stats::percentile(&v, 0.5)
    };
    let a = loop_ns();
    let b = loop_ns();
    (a > 0.0 && (b - a).abs() <= 0.10 * a, a, b)
}

/// Per-call ns of `batches` batches of `k` calls (after a 10 % warm-up), the clock-pair cost subtracted.
fn time_arm(batches: usize, k: usize, clock: f64, mut f: impl FnMut()) -> Vec<f64> {
    let per = |f: &mut dyn FnMut()| {
        let t0 = Instant::now();
        for _ in 0..k {
            f();
        }
        (nanos(t0.elapsed()) - clock).max(0.0) / k as f64
    };
    for _ in 0..batches / 10 {
        black_box(per(&mut f));
    }
    (0..batches).map(|_| per(&mut f)).collect()
}

fn spin(d: Duration) {
    let t0 = Instant::now();
    while t0.elapsed() < d {
        std::hint::spin_loop();
    }
}

fn m3(o: &Options) -> ExitCode {
    let debug = cfg!(debug_assertions);
    let (pre_ok, pre_a, pre_b) = self_test();
    let clock = clock_pair_ns();

    // a bucket with no binding: its key resolves to the empty plan (`PlanRef::Empty`) after the first lookup
    let cache: PlanCache<u64, ()> = PlanCache::new(nv_stx_extension::resolver::DEFAULT_CAPACITY);
    let mut lookup_failed = false;
    let empty_plan = |c: &PlanCache<u64, ()>, failed: &mut bool| {
        let key = black_box(7u64);
        match c.get_or_build(&key, Vec::new) {
            Ok(plan) => {
                black_box(plan.is_empty());
            }
            Err(_) => *failed = true,
        }
    };

    let baseline = time_arm(o.batches, o.batch_size, clock, || {
        let key = black_box(7u64);
        black_box(key == 0);
    });
    let empty = time_arm(o.batches, o.batch_size, clock, || {
        empty_plan(&cache, &mut lookup_failed)
    });
    let spun = time_arm(o.batches, o.batch_size, clock, || {
        empty_plan(&cache, &mut lookup_failed);
        spin(SPIN);
    });
    let (post_ok, post_a, post_b) = self_test();

    // T5-02's zero-allocation half: the same empty-plan calls, counted on this thread with the cache primed
    let control_pre = counter_live();
    let ((), za) = count(|| {
        for _ in 0..ZERO_ALLOC_CALLS {
            empty_plan(&cache, &mut lookup_failed);
        }
    });
    let control_post = counter_live();
    let control_ok = control_pre && control_post;
    let za_verdict = if !control_ok {
        "NoData (counter not live)"
    } else if za.allocs == 0 && za.reallocs == 0 && za.bytes == 0 {
        "pass"
    } else {
        "FAIL (allocates)"
    };

    let b = stats::Arm::new(baseline, SEED);
    let e = stats::Arm::new(empty, SEED ^ 1);
    let s = stats::Arm::new(spun, SEED ^ 2);
    let added_p50 = e.p50 - b.p50;
    let added_p99 = e.p99 - b.p99;
    let verdict_p50 = stats::ci_verdict(e.p50_ci, b.p50_ci);
    let verdict_p99 = stats::ci_verdict(e.p99_ci, b.p99_ci);
    let spin_shift = s.p50 - e.p50;
    let spin_ns = nanos(SPIN);
    let falsification_detected = (spin_shift - spin_ns).abs() <= 0.2 * spin_ns;
    let healthy = pre_ok && post_ok && !lookup_failed;
    let performance_outcome = if debug || !healthy || !falsification_detected {
        "NoData"
    } else {
        "Measured"
    };

    let mut j = String::new();
    let _ = write!(
        j,
        "{{\"schema\":\"nv-stx.wp-m0-15.hook-overhead.m3.v0\",\"quantity\":\"M3\",\
         \"build\":\"{}\",\"batches\":{},\"batch_size\":{},\"warmup_batches\":{},\
         \"clock_pair_ns\":{clock:.1},\
         \"self_test\":{{\"pre\":{{\"ok\":{pre_ok},\"a_ns\":{pre_a:.0},\"b_ns\":{pre_b:.0}}},\
         \"post\":{{\"ok\":{post_ok},\"a_ns\":{post_a:.0},\"b_ns\":{post_b:.0}}}}},\
         \"lookup_failed\":{lookup_failed},\
         \"arms\":{{\"baseline\":{},\"empty_plan\":{},\"falsify_spin_1us\":{}}},\
         \"added_ns\":{{\"p50\":{added_p50:.2},\"p50_verdict\":\"{verdict_p50}\",\
         \"p99\":{added_p99:.2},\"p99_verdict\":\"{verdict_p99}\"}},\
         \"falsification\":{{\"spin_ns\":{spin_ns:.0},\"p50_shift_ns\":{spin_shift:.1},\"detected\":{falsification_detected}}},\
         \"target_p99_added_ns\":{TARGET_P99_ADDED_NS:.0},\"zero_allocation\":{{\"calls\":{ZERO_ALLOC_CALLS},\"allocs\":{},\"reallocs\":{},\"bytes\":{},\
         \"control_ok\":{control_ok},\"verdict\":\"{za_verdict}\"}},\
         \"cpu_pinning\":\"not set by the harness (window pins with taskset)\",\
         \"performance_outcome\":\"{performance_outcome}\"}}",
        if debug { "debug" } else { "release" },
        o.batches,
        o.batch_size,
        o.batches / 10,
        b.json(),
        e.json(),
        s.json(),
        za.allocs,
        za.reallocs,
        za.bytes,
    );
    println!("{j}");

    if let Some(path) = &o.out {
        let mut raw = String::new();
        for (name, arm) in [
            ("baseline", &b),
            ("empty_plan", &e),
            ("falsify_spin_1us", &s),
        ] {
            for v in &arm.samples {
                let _ = writeln!(raw, "{name},{v:.3}");
            }
        }
        if let Err(err) = std::fs::write(path, raw) {
            eprintln!("hook_overhead: cannot write {path}: {err}");
            return ExitCode::FAILURE;
        }
    }
    if lookup_failed {
        eprintln!("hook_overhead: a plan lookup failed");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// M3c (design note OP-5): the empty-plan lookup under concurrency. Every request on a zero-plugin cluster resolves to
/// the same empty plan, so the arms run on 1, 2, 4, ... threads started together and measure what the shared state
/// costs per request:
/// - `plan_cache`: SEAM-16 0.14's `PlanCache` (per-thread LRU, `PlanRef::Empty` as a value) on four cached unbound
///   buckets, the arm CT-EXT-43's concurrency criterion judges (INV-EXT-77);
/// - `mutex_cache`: 0.13's design, emulated (one shared map behind a `Mutex`, returning an `Arc` of the shared empty
///   plan), kept as the reference the change is measured against;
/// - `arc_clone`: an `Arc::clone` of a shared empty plan, which 0.13's `plan() -> Arc<PipelinePlan>` added per
///   request even with a lock-free cache;
/// - `borrowed`: a borrow of the plan, the floor (no shared write);
/// - `falsify_spin_1us`: the borrow plus a 1 µs busy-wait, which must show at p50 as 1 µs ± 20 % or that thread
///   count's row is NoData.
///
/// Per-call time per batch as in M3; p50 and p99 over every thread's batches. `added_p99` is an arm's p99 minus the
/// borrow's, judged against SEAM-16 §8's 1 µs. Not card evidence: run on a builder or workstation, unpinned and
/// possibly shared; the top thread count may share physical cores (SMT). A debug build is always NoData.
mod m3c {
    use std::collections::HashMap;
    use std::fmt::Write as _;
    use std::hint::black_box;
    use std::process::ExitCode;
    use std::sync::{Arc, Barrier, Mutex, PoisonError};
    use std::time::Instant;

    use nv_stx_extension::resolver::{DEFAULT_CAPACITY, PipelinePlan, PlanCache};

    use super::{
        M3cOptions, SPIN, TARGET_P99_ADDED_NS, clock_pair_ns, nanos, self_test, spin, stats,
    };

    type Lookup = Arc<dyn Fn(u64) + Send + Sync>;

    const ARMS: [&str; 5] = [
        "plan_cache",
        "mutex_cache",
        "arc_clone",
        "borrowed",
        "falsify_spin_1us",
    ];
    const PLAN_CACHE: usize = 0;
    const ARC: usize = 2;
    const FLOOR: usize = 3;
    const SPUN: usize = 4;
    /// CT-EXT-43 (SEAM-16 0.14): the concurrency criterion is checked at 1-32 threads off card.
    const CT_MAX_THREADS: usize = 32;

    /// `f` on `threads` threads started together: every thread's per-call ns per batch, the first 10 % dropped.
    /// `None` when a thread panicked (the run is then NoData).
    fn time_concurrent(threads: usize, o: &M3cOptions, clock: f64, f: &Lookup) -> Option<Vec<f64>> {
        let barrier = Arc::new(Barrier::new(threads));
        let (batches, k) = (o.batches, o.batch_size);
        let handles: Vec<_> = (0..threads)
            .map(|t| {
                let (b, f) = (Arc::clone(&barrier), Arc::clone(f));
                std::thread::spawn(move || {
                    let mut out = Vec::with_capacity(batches);
                    b.wait();
                    for _ in 0..batches {
                        let s = Instant::now();
                        for _ in 0..k {
                            f(black_box(t as u64 % 4));
                        }
                        out.push(((nanos(s.elapsed()) - clock) / k as f64).max(0.0));
                    }
                    out.drain(..batches / 10);
                    out
                })
            })
            .collect();
        let mut all = Vec::with_capacity(threads * batches);
        for h in handles {
            all.extend(h.join().ok()?);
        }
        stats::sort(&mut all);
        Some(all)
    }

    /// The first field of `/proc/loadavg`, best effort (Linux only).
    fn loadavg() -> String {
        std::fs::read_to_string("/proc/loadavg")
            .ok()
            .and_then(|s| s.split_whitespace().next().map(str::to_owned))
            .unwrap_or_else(|| "\"unavailable\"".to_owned())
    }

    pub(crate) fn run(o: &M3cOptions) -> ExitCode {
        let debug = cfg!(debug_assertions);
        let parallelism = std::thread::available_parallelism().map_or(1, |n| n.get());
        let load_pre = loadavg();
        let (pre_ok, _, _) = self_test();
        let clock = clock_pair_ns();

        // four unbound buckets, as a zero-plugin service would see them; each thread caches them on first use (the
        // first 10 % of batches, which hold those misses, are dropped)
        let cache = Arc::new(PlanCache::<u64, u32>::new(DEFAULT_CAPACITY));
        let mut warmed = true;
        for k in 0..4u64 {
            warmed &= cache.get_or_build(&k, Vec::new).is_ok_and(|p| p.is_empty());
        }
        // 0.13's shape: one shared map of `Arc`s behind a lock, every unbound bucket pointing at one shared empty plan
        let empty: Arc<PipelinePlan<u32>> = Arc::new(PipelinePlan::default());
        let legacy: Arc<Mutex<HashMap<u64, Arc<PipelinePlan<u32>>>>> = Arc::new(Mutex::new(
            (0..4u64).map(|k| (k, Arc::clone(&empty))).collect(),
        ));
        let arms: [Lookup; 5] = [
            {
                let c = Arc::clone(&cache);
                Arc::new(move |k| {
                    if let Ok(p) = c.get_or_build(&k, Vec::new) {
                        black_box(p.is_empty());
                    }
                })
            },
            {
                let m = Arc::clone(&legacy);
                Arc::new(move |k| {
                    let g = m.lock().unwrap_or_else(PoisonError::into_inner);
                    if let Some(p) = g.get(&k).map(Arc::clone) {
                        black_box(p.is_empty());
                    }
                })
            },
            {
                let e = Arc::clone(&empty);
                Arc::new(move |_| {
                    let p = Arc::clone(&e);
                    black_box(p.is_empty());
                })
            },
            {
                let e = Arc::clone(&empty);
                Arc::new(move |_| {
                    black_box(e.is_empty());
                })
            },
            {
                let e = Arc::clone(&empty);
                Arc::new(move |_| {
                    black_box(e.is_empty());
                    spin(SPIN);
                })
            },
        ];

        let mut rows = String::new();
        let mut harness_ok = warmed;
        // every thread count's method must see the 1 µs spin, or the run as a whole is NoData
        let mut all_detected = true;
        let (mut arc_first, mut arc_last) = (None, None);
        // CT-EXT-43 (0.14) off card: `plan_cache` within 1 µs at every thread count up to 32, every such row detected
        let (mut ct_rows, mut ct_within, mut ct_16) = (Vec::new(), true, None);
        let counts: Vec<usize> = std::iter::successors(Some(1usize), |t| t.checked_mul(2))
            .take_while(|t| *t <= o.max_threads.min(parallelism))
            .collect();
        for &threads in &counts {
            let mut p = [(0.0f64, 0.0f64); 5];
            for (i, f) in arms.iter().enumerate() {
                let Some(v) = time_concurrent(threads, o, clock, f) else {
                    harness_ok = false;
                    continue;
                };
                p[i] = (stats::percentile(&v, 0.5), stats::percentile(&v, 0.99));
            }
            let floor = p[FLOOR];
            let shift = p[SPUN].0 - floor.0;
            let detected = (shift - 1000.0).abs() <= 200.0;
            all_detected &= detected;
            if arc_first.is_none() {
                arc_first = Some(p[ARC].0);
            }
            arc_last = Some(p[ARC].0);
            let plan_added = p[PLAN_CACHE].1 - floor.1;
            if threads <= CT_MAX_THREADS {
                ct_rows.push(threads);
                ct_within &= detected && plan_added <= TARGET_P99_ADDED_NS;
            }
            if threads == 16 {
                ct_16 = Some(detected && plan_added <= TARGET_P99_ADDED_NS);
            }
            if !rows.is_empty() {
                rows.push(',');
            }
            let _ = write!(
                rows,
                "{{\"threads\":{threads},\"falsification_detected\":{detected},\"spin_p50_shift_ns\":{shift:.1},\"arms\":{{"
            );
            for (i, name) in ARMS.iter().enumerate() {
                let added = p[i].1 - floor.1;
                let verdict = if !detected {
                    "NoData"
                } else if added <= TARGET_P99_ADDED_NS {
                    "within"
                } else {
                    "over"
                };
                let sep = if i == 0 { "" } else { "," };
                let _ = write!(
                    rows,
                    "{sep}\"{name}\":{{\"p50\":{:.2},\"p99\":{:.2},\"added_p99\":{added:.2},\"verdict\":\"{verdict}\"}}",
                    p[i].0, p[i].1
                );
            }
            rows.push_str("}}");
        }
        let (post_ok, _, _) = self_test();
        let load_post = loadavg();
        // recorded, never asserted: contention on the shared refcount is expected to raise the arc arm's cost
        let arc_scales = matches!((arc_first, arc_last), (Some(a), Some(b)) if b >= a);
        let outcome = if debug || !(pre_ok && post_ok && harness_ok && all_detected) {
            "NoData"
        } else {
            "Measured"
        };
        let ct_threads = ct_rows
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(",");
        let ct_16 = ct_16.map_or_else(|| "null".to_owned(), |b| b.to_string());
        // a verdict only from a measured release run; otherwise the criterion has no data
        let ct_verdict = if outcome != "Measured" {
            "NoData"
        } else if ct_within {
            "pass"
        } else {
            "fail"
        };
        // the caller states the context (`--context`); the run record's level decides the evidence class
        let (label, evidence) = if o.card {
            (
                "card run: under card-guard, pinned by the caller with taskset; the run record's level governs",
                "card evidence only with a real-card run record",
            )
        } else {
            (
                "not card evidence: builder or workstation, unpinned, possibly shared",
                "builder evidence, not card evidence",
            )
        };
        println!(
            "{{\"schema\":\"nv-stx.wp-m0-15.hook-overhead.m3c.v0\",\"quantity\":\"M3c\",\"build\":\"{}\",\
             \"host\":{{\"available_parallelism\":{parallelism},\"target\":\"{}-{}\"}},\
             \"label\":\"{label}\",\
             \"batches\":{},\"batch_size\":{},\"clock_pair_ns\":{clock:.1},\
             \"self_test\":{{\"pre\":{pre_ok},\"post\":{post_ok}}},\"loadavg\":{{\"pre\":{load_pre},\"post\":{load_post}}},\
             \"rows\":[{rows}],\"arc_clone_cost_rises_with_threads\":{arc_scales},\
             \"ct_ext_43_concurrency\":{{\"arm\":\"plan_cache\",\"threads\":[{ct_threads}],\"within_at_16\":{ct_16},\
             \"verdict\":\"{ct_verdict}\",\"evidence\":\"{evidence}\"}},\
             \"target_p99_added_ns\":{TARGET_P99_ADDED_NS:.0},\"performance_outcome\":\"{outcome}\"}}",
            if debug { "debug" } else { "release" },
            std::env::consts::ARCH,
            std::env::consts::OS,
            o.batches,
            o.batch_size,
        );
        if harness_ok {
            ExitCode::SUCCESS
        } else {
            eprintln!("hook_overhead: an m3c thread failed or the cache did not warm");
            ExitCode::FAILURE
        }
    }
}

/// Pure statistics, checked by `selftest` against known values.
mod stats {
    use std::fmt::Write as _;
    use std::process::ExitCode;

    pub(crate) fn sort(v: &mut [f64]) {
        v.sort_by(f64::total_cmp);
    }

    /// Nearest-rank percentile of a sorted, non-empty slice (`q` in 0..=1).
    pub(crate) fn percentile(sorted: &[f64], q: f64) -> f64 {
        let n = sorted.len();
        if n == 0 {
            return f64::NAN;
        }
        let rank = (q * n as f64).ceil() as usize;
        sorted[rank.clamp(1, n) - 1]
    }

    /// xorshift64 (Marsaglia); deterministic for a seed.
    pub(crate) struct XorShift(u64);

    impl XorShift {
        pub(crate) fn new(seed: u64) -> XorShift {
            XorShift(seed.max(1))
        }

        pub(crate) fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    /// 95 % bootstrap CIs of the p50 and p99 of `v` (one resample feeds both).
    pub(crate) fn bootstrap(v: &[f64], resamples: usize, seed: u64) -> ((f64, f64), (f64, f64)) {
        let n = v.len();
        if n == 0 || resamples == 0 {
            return ((f64::NAN, f64::NAN), (f64::NAN, f64::NAN));
        }
        let mut rng = XorShift::new(seed);
        let mut p50s = Vec::with_capacity(resamples);
        let mut p99s = Vec::with_capacity(resamples);
        let mut buf = vec![0.0; n];
        for _ in 0..resamples {
            for slot in buf.iter_mut() {
                *slot = v[(rng.next() % n as u64) as usize];
            }
            sort(&mut buf);
            p50s.push(percentile(&buf, 0.50));
            p99s.push(percentile(&buf, 0.99));
        }
        sort(&mut p50s);
        sort(&mut p99s);
        (
            (percentile(&p50s, 0.025), percentile(&p50s, 0.975)),
            (percentile(&p99s, 0.025), percentile(&p99s, 0.975)),
        )
    }

    /// "distinct" when the two CIs do not overlap, otherwise "inconclusive" (design note §5.2).
    pub(crate) fn ci_verdict(a: (f64, f64), b: (f64, f64)) -> &'static str {
        if a.0 > b.1 || b.0 > a.1 {
            "distinct"
        } else {
            "inconclusive"
        }
    }

    /// One arm's samples and summary.
    pub(crate) struct Arm {
        pub(crate) samples: Vec<f64>,
        min: f64,
        pub(crate) p50: f64,
        p95: f64,
        pub(crate) p99: f64,
        p999: f64,
        max: f64,
        pub(crate) p50_ci: (f64, f64),
        pub(crate) p99_ci: (f64, f64),
    }

    impl Arm {
        pub(crate) fn new(samples: Vec<f64>, seed: u64) -> Arm {
            let mut s = samples.clone();
            sort(&mut s);
            let (p50_ci, p99_ci) = bootstrap(&s, super::BOOTSTRAP_RESAMPLES, seed);
            Arm {
                min: percentile(&s, 0.0),
                p50: percentile(&s, 0.50),
                p95: percentile(&s, 0.95),
                p99: percentile(&s, 0.99),
                p999: percentile(&s, 0.999),
                max: percentile(&s, 1.0),
                p50_ci,
                p99_ci,
                samples,
            }
        }

        pub(crate) fn json(&self) -> String {
            let mut j = String::new();
            let _ = write!(
                j,
                "{{\"min\":{:.2},\"p50\":{:.2},\"p95\":{:.2},\"p99\":{:.2},\"p999\":{:.2},\"max\":{:.2},\
                 \"p50_ci\":[{:.2},{:.2}],\"p99_ci\":[{:.2},{:.2}]}}",
                self.min,
                self.p50,
                self.p95,
                self.p99,
                self.p999,
                self.max,
                self.p50_ci.0,
                self.p50_ci.1,
                self.p99_ci.0,
                self.p99_ci.1
            );
            j
        }
    }

    /// Known-value checks; non-zero exit on the first mismatch.
    pub(crate) fn selftest() -> ExitCode {
        let hundred: Vec<f64> = (1..=100).map(f64::from).collect();
        let mut rng = XorShift::new(1);
        let constant = vec![5.0; 100];
        let ((c50a, c50b), (c99a, c99b)) = bootstrap(&constant, 200, 9);
        let ((e50, _), _) = bootstrap(&[], 10, 9);
        let checks: [(&str, bool); 11] = [
            (
                "bootstrap of an empty sample is NaN, not a panic",
                e50.is_nan(),
            ),
            ("p0 of 1..=100 is 1", percentile(&hundred, 0.0) == 1.0),
            ("p50 of 1..=100 is 50", percentile(&hundred, 0.50) == 50.0),
            ("p99 of 1..=100 is 99", percentile(&hundred, 0.99) == 99.0),
            (
                "p99.9 of 1..=100 is 100",
                percentile(&hundred, 0.999) == 100.0,
            ),
            ("p100 of 1..=100 is 100", percentile(&hundred, 1.0) == 100.0),
            ("xorshift64(1) first output", rng.next() == 1_082_269_761),
            (
                "bootstrap CI of a constant is a point",
                (c50a, c50b, c99a, c99b) == (5.0, 5.0, 5.0, 5.0),
            ),
            (
                "disjoint CIs are distinct",
                ci_verdict((1.0, 2.0), (3.0, 4.0)) == "distinct",
            ),
            (
                "overlapping CIs are inconclusive",
                ci_verdict((1.0, 3.0), (2.0, 4.0)) == "inconclusive",
            ),
            (
                "empty slice has no percentile",
                percentile(&[], 0.5).is_nan(),
            ),
        ];
        let mut ok = true;
        for (name, pass) in checks {
            println!("{} {name}", if pass { "ok  " } else { "FAIL" });
            ok &= pass;
        }
        if ok {
            ExitCode::SUCCESS
        } else {
            ExitCode::FAILURE
        }
    }
}
