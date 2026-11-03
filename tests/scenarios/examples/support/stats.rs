//! Timing and statistics for `provider_dispatch` (S0.15 PR-3). `sort`, `percentile`, `XorShift`, `bootstrap`,
//! `ci_verdict`, `Arm`, `clock_pair_ns`, `nanos`, `self_test`, `spin` and the selftest checks are copied unchanged
//! from `crates/nv-stx-extension/examples/hook_overhead.rs` (WP-M0-15 task 5, design note §5.2-§5.3), so that
//! harness stays untouched; `derived` is new.
//!
//! Method: nearest-rank percentiles; 95 % bootstrap CIs from a fixed-seed xorshift64, so a run is reproducible; a
//! difference counts only when the CIs do not overlap.
// `ci_verdict` is copied with the rest but the harness judges the derived statistic's CI directly; the attribute keeps
// it from failing clippy -D warnings
#![allow(dead_code)]

use std::fmt::Write as _;
use std::hint::black_box;
use std::process::ExitCode;
use std::time::{Duration, Instant};

pub(crate) const BOOTSTRAP_RESAMPLES: usize = 1000;

pub(crate) fn nanos(d: Duration) -> f64 {
    // a run never approaches 2^53 ns (104 days), so the conversion is exact for every value seen here
    d.as_nanos() as f64
}

/// Median cost of one `Instant::now()` pair, in ns.
pub(crate) fn clock_pair_ns() -> f64 {
    let mut v: Vec<f64> = (0..10_000)
        .map(|_| {
            let t0 = Instant::now();
            let t1 = Instant::now();
            nanos(t1 - t0)
        })
        .collect();
    sort(&mut v);
    percentile(&v, 0.5)
}

/// Harness self-test (§5.3): the same fixed no-op loop, timed twice (median of 11 each), must agree within ±10 %.
pub(crate) fn self_test() -> (bool, f64, f64) {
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
        sort(&mut v);
        percentile(&v, 0.5)
    };
    let a = loop_ns();
    let b = loop_ns();
    (a > 0.0 && (b - a).abs() <= 0.10 * a, a, b)
}

pub(crate) fn spin(d: Duration) {
    let t0 = Instant::now();
    while t0.elapsed() < d {
        std::hint::spin_loop();
    }
}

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

fn resampled_p50(v: &[f64], rng: &mut XorShift, buf: &mut Vec<f64>) -> f64 {
    buf.clear();
    let n = v.len() as u64;
    buf.extend((0..v.len()).map(|_| v[(rng.next() % n) as usize]));
    sort(buf);
    percentile(buf, 0.50)
}

/// The derived statistics of one configuration, each with a 95 % bootstrap CI of the statistic itself (each arm
/// resampled, the statistic recomputed per resample), never by adding or subtracting the arms' CIs:
/// - `call = p50(cdylib) − p50(static) − p50(copy)`, a difference of percentiles, not a percentile of the overhead;
/// - `ratio = (p50(cdylib) − p50(static)) / p50(static)`, the M7 / SEAM-16 §3.19.3 overhead;
/// - `call_ratio = call / p50(static)`, the same overhead without the prototype loader's staging copies (a loader that
///   lends the caller's buffers would not make them).
pub(crate) struct Derived {
    pub(crate) call: f64,
    pub(crate) call_ci: (f64, f64),
    pub(crate) ratio: f64,
    pub(crate) ratio_ci: (f64, f64),
    pub(crate) call_ratio: f64,
    pub(crate) call_ratio_ci: (f64, f64),
}

pub(crate) fn derived(
    stat: &[f64],
    copy: &[f64],
    cdylib: &[f64],
    resamples: usize,
    seed: u64,
) -> Derived {
    let p50 = |v: &[f64]| {
        let mut s = v.to_vec();
        sort(&mut s);
        percentile(&s, 0.50)
    };
    let (s, c, d) = (p50(stat), p50(copy), p50(cdylib));
    if stat.is_empty() || copy.is_empty() || cdylib.is_empty() || resamples == 0 {
        return Derived {
            call: f64::NAN,
            call_ci: (f64::NAN, f64::NAN),
            ratio: f64::NAN,
            ratio_ci: (f64::NAN, f64::NAN),
            call_ratio: f64::NAN,
            call_ratio_ci: (f64::NAN, f64::NAN),
        };
    }
    let over = |num: f64, den: f64| if den > 0.0 { num / den } else { f64::NAN };
    let mut rng = XorShift::new(seed);
    let mut buf = Vec::new();
    let mut calls = Vec::with_capacity(resamples);
    let mut ratios = Vec::with_capacity(resamples);
    let mut call_ratios = Vec::with_capacity(resamples);
    for _ in 0..resamples {
        let rs = resampled_p50(stat, &mut rng, &mut buf);
        let rc = resampled_p50(copy, &mut rng, &mut buf);
        let rd = resampled_p50(cdylib, &mut rng, &mut buf);
        calls.push(rd - rs - rc);
        ratios.push(over(rd - rs, rs));
        call_ratios.push(over(rd - rs - rc, rs));
    }
    sort(&mut calls);
    sort(&mut ratios);
    sort(&mut call_ratios);
    Derived {
        call: d - s - c,
        call_ci: (percentile(&calls, 0.025), percentile(&calls, 0.975)),
        ratio: over(d - s, s),
        ratio_ci: (percentile(&ratios, 0.025), percentile(&ratios, 0.975)),
        call_ratio: over(d - s - c, s),
        call_ratio_ci: (
            percentile(&call_ratios, 0.025),
            percentile(&call_ratios, 0.975),
        ),
    }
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
        let (p50_ci, p99_ci) = bootstrap(&s, BOOTSTRAP_RESAMPLES, seed);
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
    // derived(): constant arms 10, 2, 13 give call = 13 - 10 - 2 = 1, ratio = 0.3 and call_ratio = 0.1, as points
    let d = derived(&[10.0; 50], &[2.0; 50], &[13.0; 50], 200, 9);
    let checks: [(&str, bool); 14] = [
        (
            "derived call-only ratio of constant arms is a point at 0.1",
            (d.call_ratio - 0.1).abs() < 1e-12
                && (d.call_ratio_ci.0 - 0.1).abs() < 1e-12
                && (d.call_ratio_ci.1 - 0.1).abs() < 1e-12,
        ),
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
        (
            "derived call overhead of constant arms is a point at 1",
            d.call == 1.0 && d.call_ci == (1.0, 1.0),
        ),
        (
            "derived ratio of constant arms is a point at 0.3",
            (d.ratio - 0.3).abs() < 1e-12
                && (d.ratio_ci.0 - 0.3).abs() < 1e-12
                && (d.ratio_ci.1 - 0.3).abs() < 1e-12,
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
