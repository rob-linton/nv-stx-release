//! Metadata-gate overhead harness, M4 (WP-M0-15 task 4; design note §5.1 M4, §5.2, §5.3, §5.4). Test tooling: an
//! example target, built off card with the `local-launch` feature, never packaged (SEAM-01 INV-WS-50).
//!
//! `gate_overhead m4 --worker EXE [--falsify-worker FIX] [--cpus auto|B,W] [--invocations N] [--warmup W]
//! [--deadline-ms D] [--scratch DIR] [--context builder|card] [--out FILE] [--out-falsify FILE]`: starts the worker
//! executable `EXE` (on
//! the card, the package-API-delivered `m0-sample-validator` from its installed release; off card, its build or the
//! `seccomp_worker` fixture, which has the same gate) under tier U, and times `W + N` round trips of one `put.admit`
//! returning `Continue`, each measured around the broker session's `invoke` (the dispatcher's call). A JSON summary
//! goes to stdout; the raw per-invocation nanoseconds of the measured arm, one per line, to `FILE`; the falsification
//! pairs in run order, `base,delayed` per line, to the `--out-falsify` file.
//!
//! - **Tier U** (design note §3.2) is `SpawnPlan::local_dev` through `sandbox::local_dev::launch`: the production
//!   seccomp program, Landlock, rlimits, no-new-privs, fd hygiene and parent death, as the unprivileged development
//!   account; no namespace, private mount, uid map or cgroup (those are tier P). It is never isolation evidence.
//! - **The input** is fixed: 16 user-metadata entries, `dataset-id` among them, at most 2 KiB of keys and values
//!   (design note §5.1 M4), and content type `application/octet-stream`. The map is cloned before each timed call, so
//!   the clone is outside the timed region.
//! - **Method (§5.2):** one `Instant` pair per invocation, the median clock-pair cost subtracted; a 10 % warm-up by
//!   default, discarded; nearest-rank min/p50/p95/p99/p99.9/max with 95 % bootstrap CIs of p50 and p99 (fixed-seed
//!   xorshift64, so a run is reproducible). Every timed invocation must answer `Continue`; any other answer or a gate
//!   failure makes the run fail (exit 1). A deny probe after the timed run (the same map without `dataset-id`) must
//!   answer `Deny`, so a vacuous `Continue` cannot pass.
//! - **Placement (§5.2):** `--cpus B,W` pins the broker (this thread) to core `B` and the worker to core `W` with
//!   `sched_setaffinity` (the worker inherits the spawning thread's mask, so the thread is on `W` for the launch and
//!   moves to `B` after it); `auto` takes the first two cores of the allowed set. Both masks are read back from the
//!   kernel (`sched_getaffinity` of the worker's pid) after the run, and the pinned cores' cpufreq governor,
//!   `scaling_max_freq` and `scaling_cur_freq` are recorded read-only before and after, never changed, as are their
//!   cpuidle counters before the run and after each arm.
//! - **Health and falsification (§5.3):** the no-op-loop self-test runs before and after (±10 %). The falsification
//!   arm is a second launch, of `FIX` (the `seccomp_worker` fixture: the sample's gate plus a test-only busy-wait of
//!   `m4-spin-us` microseconds), alternating a 0 µs and a 100 µs request on the same worker; the p50 shift must be
//!   100 µs ± 20 % with non-overlapping p50 CIs, or the method cannot see the effect and the run is `NoData`.
//! - `performance_outcome` is `Measured` only for a release build with a complete run, the deny probe, both
//!   self-tests, the falsification and the pinning all good; otherwise `NoData`, with `nodata_reasons`. `--context
//!   card` changes only the report's label: the card run's record, under card-guard, is the authority.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // test tooling reports on stdout and stderr (SEAM-01 §3.11)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nv_stx_extension::sandbox::local_dev::{self, GateOutcome, HookId, LocalDevWorker};
use rustix::process::Pid;
use rustix::thread::{CpuSet, sched_getaffinity, sched_setaffinity};

/// The metadata the M4 input carries (design note §5.1 M4): 16 entries.
const ENTRIES: usize = 16;
/// At most this many bytes of keys and values in the M4 input.
const MAX_METADATA_BYTES: usize = 2048;
/// The gate deadline when `--deadline-ms` is absent: today's default (OD-EXT-14).
const DEFAULT_DEADLINE: Duration = Duration::from_millis(50);
/// The `seccomp_worker` fixture's test-only busy-wait, in microseconds (the falsification arm's knob).
const SPIN_KEY: &str = "m4-spin-us";
/// §5.3 M4: the injected gate delay that must show at p50.
const FALSIFY_SPIN_US: u64 = 100;
const BOOTSTRAP_RESAMPLES: usize = 1000;
const SEED: u64 = 0x5EED_0004;
const CONTENT_TYPE: &str = "application/octet-stream";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("m4") => match Options::parse(&args[1..]) {
            Ok(o) => m4(&o),
            Err(e) => usage(&e),
        },
        _ => usage("missing subcommand"),
    }
}

fn usage(e: &str) -> ExitCode {
    eprintln!(
        "gate_overhead: {e}\nusage: gate_overhead m4 --worker EXE [--falsify-worker FIX] [--cpus auto|B,W] \
         [--invocations N] [--warmup W] [--deadline-ms D] [--scratch DIR] [--context builder|card] [--out FILE] \
         [--out-falsify FILE]"
    );
    ExitCode::from(2)
}

#[derive(Clone, Copy)]
enum Cpus {
    Auto,
    Pair(usize, usize),
}

struct Options {
    worker: PathBuf,
    falsify_worker: Option<PathBuf>,
    cpus: Option<Cpus>,
    invocations: usize,
    warmup: usize,
    deadline: Duration,
    scratch: Option<PathBuf>,
    card: bool,
    out: Option<String>,
    out_falsify: Option<String>,
}

impl Options {
    fn parse(a: &[String]) -> Result<Options, String> {
        let mut worker = None;
        let mut warmup = None;
        let mut o = Options {
            worker: PathBuf::new(),
            falsify_worker: None,
            cpus: None,
            invocations: 10_000,
            warmup: 0,
            deadline: DEFAULT_DEADLINE,
            scratch: None,
            card: false,
            out: None,
            out_falsify: None,
        };
        let mut it = a.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or(format!("{flag} needs a value"))?;
            let n = || v.parse::<usize>().map_err(|_| format!("bad {flag}"));
            match flag.as_str() {
                "--worker" => worker = Some(PathBuf::from(v)),
                "--falsify-worker" => o.falsify_worker = Some(PathBuf::from(v)),
                "--cpus" => o.cpus = Some(parse_cpus(v)?),
                "--invocations" => o.invocations = n()?,
                "--warmup" => warmup = Some(n()?),
                "--deadline-ms" => o.deadline = Duration::from_millis(n()? as u64),
                "--scratch" => o.scratch = Some(PathBuf::from(v)),
                "--out" => o.out = Some(v.clone()),
                "--out-falsify" => o.out_falsify = Some(v.clone()),
                "--context" => {
                    o.card = match v.as_str() {
                        "card" => true,
                        "builder" => false,
                        _ => return Err("--context is builder or card".to_owned()),
                    }
                }
                _ => return Err(format!("unknown option {flag}")),
            }
        }
        o.worker = worker.ok_or("--worker is required")?;
        if o.invocations < 100 || o.deadline.is_zero() {
            return Err("need --invocations >= 100 and --deadline-ms >= 1".to_owned());
        }
        // §5.2 "Sampling": a 10 % warm-up unless the caller says otherwise
        o.warmup = warmup.unwrap_or(o.invocations / 10);
        Ok(o)
    }
}

fn parse_cpus(v: &str) -> Result<Cpus, String> {
    if v == "auto" {
        return Ok(Cpus::Auto);
    }
    let bad = || "--cpus is auto or B,W (two different cores)".to_owned();
    let (b, w) = v.split_once(',').ok_or_else(bad)?;
    let b: usize = b.parse().map_err(|_| bad())?;
    let w: usize = w.parse().map_err(|_| bad())?;
    if b == w || b >= CpuSet::MAX_CPU || w >= CpuSet::MAX_CPU {
        return Err(bad());
    }
    Ok(Cpus::Pair(b, w))
}

/// The fixed M4 input: `dataset-id` and 15 more entries. With `spin_us`, the 16th entry is the fixture's
/// `m4-spin-us` (three digits, so both falsification arms carry the same bytes); otherwise one more filler entry.
fn metadata(spin_us: Option<u64>) -> BTreeMap<String, String> {
    let mut md = BTreeMap::new();
    md.insert("dataset-id".to_owned(), "ds-m4-0001".to_owned());
    for i in 1..ENTRIES - 1 {
        md.insert(format!("m4-key-{i:02}"), "v".repeat(96));
    }
    match spin_us {
        Some(us) => md.insert(SPIN_KEY.to_owned(), format!("{us:03}")),
        None => md.insert(format!("m4-key-{:02}", ENTRIES - 1), "v".repeat(96)),
    };
    md
}

fn metadata_bytes(md: &BTreeMap<String, String>) -> usize {
    md.iter().map(|(k, v)| k.len() + v.len()).sum()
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

fn hex(d: &[u8; 32]) -> String {
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn cores_of(set: &CpuSet) -> Vec<usize> {
    (0..CpuSet::MAX_CPU).filter(|&c| set.is_set(c)).collect()
}

fn pin_self(core: usize) -> Result<(), String> {
    let mut s = CpuSet::new();
    s.set(core);
    sched_setaffinity(None, &s).map_err(|e| format!("sched_setaffinity({core}): {e}"))
}

/// The kernel's mask for `pid` (`None` = this thread), as a list of cores; empty when it cannot be read.
fn affinity(pid: Option<i32>) -> Vec<usize> {
    let pid = match pid {
        Some(raw) => match Pid::from_raw(raw) {
            Some(p) => Some(p),
            None => return Vec::new(),
        },
        None => None,
    };
    sched_getaffinity(pid)
        .map(|s| cores_of(&s))
        .unwrap_or_default()
}

/// Resolves `--cpus` against this thread's allowed set: `(broker, worker)`.
fn resolve_cpus(c: Cpus) -> Result<(usize, usize), String> {
    let allowed = affinity(None);
    let (b, w) = match c {
        Cpus::Auto => match allowed.as_slice() {
            [b, w, ..] => (*b, *w),
            _ => {
                return Err(format!(
                    "--cpus auto needs two allowed cores, have {allowed:?}"
                ));
            }
        },
        Cpus::Pair(b, w) => (b, w),
    };
    if !allowed.contains(&b) || !allowed.contains(&w) {
        return Err(format!(
            "cores {b},{w} are not both in the allowed set {allowed:?}"
        ));
    }
    Ok((b, w))
}

/// The pinned core's cpufreq record, read-only (§5.2 "Placement"); `null` for a file the host does not have.
fn cpufreq(core: usize) -> String {
    let read = |f: &str| {
        std::fs::read_to_string(format!("/sys/devices/system/cpu/cpu{core}/cpufreq/{f}"))
            .map(|s| format!("\"{}\"", s.trim().replace(['"', '\\'], "")))
            .unwrap_or_else(|_| "null".to_owned())
    };
    format!(
        "{{\"core\":{core},\"governor\":{},\"scaling_max_freq\":{},\"scaling_cur_freq\":{}}}",
        read("scaling_governor"),
        read("scaling_max_freq"),
        read("scaling_cur_freq")
    )
}

/// The core's cpuidle states with their exit latency, entry counts and residency, read-only; `[]` when the host
/// exposes none (fsp01's card has none). Read before and after each arm, it shows how deep a core idled while an arm
/// ran: on an x86 builder with C6, the falsification arm's 100 µs waits send both pinned cores into C6, whose wake-up
/// adds to the shift, so that arm fails the ±20 % test there while the method still separates the arms.
fn cpuidle(core: usize) -> String {
    let base = format!("/sys/devices/system/cpu/cpu{core}/cpuidle");
    let read = |p: String| std::fs::read_to_string(p).map(|s| s.trim().replace(['"', '\\'], ""));
    let mut states = Vec::new();
    for i in 0..16 {
        let Ok(name) = read(format!("{base}/state{i}/name")) else {
            break;
        };
        let num = |f: &str| {
            read(format!("{base}/state{i}/{f}"))
                .ok()
                .and_then(|s| s.parse::<u64>().ok())
                .map_or("null".to_owned(), |n| n.to_string())
        };
        states.push(format!(
            "{{\"name\":\"{name}\",\"exit_latency_us\":{},\"usage\":{},\"time_us\":{}}}",
            num("latency"),
            num("usage"),
            num("time")
        ));
    }
    format!("{{\"core\":{core},\"states\":[{}]}}", states.join(","))
}

/// The cpuidle driver and both pinned cores' idle counters, at one point of the run.
fn idle_snapshot(pin: Option<(usize, usize)>) -> String {
    match pin {
        Some((b, w)) => {
            let driver = std::fs::read_to_string("/sys/devices/system/cpu/cpuidle/current_driver")
                .map(|s| format!("\"{}\"", s.trim().replace(['"', '\\'], "")))
                .unwrap_or_else(|_| "null".to_owned());
            format!(
                "{{\"driver\":{driver},\"broker\":{},\"worker\":{}}}",
                cpuidle(b),
                cpuidle(w)
            )
        }
        None => "null".to_owned(),
    }
}

/// Launches `exe` with the worker on `pin.1` and this thread back on `pin.0` afterwards.
fn launch(
    exe: &Path,
    scratch: &Path,
    pin: Option<(usize, usize)>,
) -> Result<LocalDevWorker, String> {
    if let Some((_, w)) = pin {
        pin_self(w)?;
    }
    let launched = local_dev::launch(exe, scratch).map_err(|e| format!("launch failed: {e}"));
    if let Some((b, _)) = pin {
        pin_self(b)?;
    }
    launched
}

/// One timed `put.admit`: `Some(ns)` for a `Continue`, `Err` for anything else.
fn timed(
    w: &mut LocalDevWorker,
    hook: HookId,
    md: &BTreeMap<String, String>,
    deadline: Duration,
    clock: f64,
) -> Result<f64, String> {
    let input = md.clone();
    let t0 = Instant::now();
    let r = w.invoke(hook, input, CONTENT_TYPE, deadline);
    let t1 = Instant::now();
    match r {
        Ok(GateOutcome::Continue) => Ok((nanos(t1 - t0) - clock).max(0.0)),
        other => Err(format!("{other:?}")),
    }
}

struct Falsification {
    base: stats::Arm,
    delayed: stats::Arm,
    shift_ns: f64,
    detected: bool,
    worker_cores: Vec<usize>,
}

/// §5.3 M4: on a fresh `fix` worker, alternate a 0 µs and a 100 µs request, `warmup + n` pairs.
fn falsify(
    fix: &Path,
    scratch: &Path,
    pin: Option<(usize, usize)>,
    hook: HookId,
    o: &Options,
    clock: f64,
) -> Result<Falsification, String> {
    let mut w = launch(fix, scratch, pin)?;
    let (zero, spin) = (metadata(Some(0)), metadata(Some(FALSIFY_SPIN_US)));
    let (mut a, mut b) = (
        Vec::with_capacity(o.invocations),
        Vec::with_capacity(o.invocations),
    );
    let mut result = Ok(());
    for i in 0..o.warmup + o.invocations {
        match (
            timed(&mut w, hook, &zero, o.deadline, clock),
            timed(&mut w, hook, &spin, o.deadline, clock),
        ) {
            (Ok(x), Ok(y)) => {
                if i >= o.warmup {
                    a.push(x);
                    b.push(y);
                }
            }
            (Err(e), _) | (_, Err(e)) => {
                result = Err(format!("falsification arm: {e}"));
                break;
            }
        }
    }
    let worker_cores = affinity(Some(w.pid()));
    let exit = w.finish(Duration::from_secs(2));
    result?;
    if !matches!(exit, Ok(ref e) if format!("{e:?}") == "Exited(0)") {
        return Err(format!("falsification worker exit: {exit:?}"));
    }
    let base = stats::Arm::new(a, SEED);
    let delayed = stats::Arm::new(b, SEED ^ 1);
    let want = (FALSIFY_SPIN_US * 1000) as f64;
    let shift_ns = delayed.p50 - base.p50;
    let detected = (shift_ns - want).abs() <= 0.2 * want
        && stats::ci_verdict(base.p50_ci, delayed.p50_ci) == "distinct";
    Ok(Falsification {
        base,
        delayed,
        shift_ns,
        detected,
        worker_cores,
    })
}

fn m4(o: &Options) -> ExitCode {
    let debug = cfg!(debug_assertions);
    let Some(put_admit) = HookId::from_name("put.admit") else {
        eprintln!("gate_overhead: put.admit is not in the hook catalogue");
        return ExitCode::FAILURE;
    };
    let md = metadata(None);
    let md_bytes = metadata_bytes(&md);
    let fix_bytes = metadata_bytes(&metadata(Some(FALSIFY_SPIN_US)));
    if md.len() != ENTRIES || md_bytes > MAX_METADATA_BYTES || fix_bytes > MAX_METADATA_BYTES {
        eprintln!(
            "gate_overhead: the M4 input is {} entries, {md_bytes} bytes",
            md.len()
        );
        return ExitCode::FAILURE;
    }
    let pin = match o.cpus.map(resolve_cpus).transpose() {
        Ok(p) => p,
        Err(e) => {
            eprintln!("gate_overhead: {e}");
            return ExitCode::FAILURE;
        }
    };
    // a default scratch is new (create_dir refuses one that exists) and removed afterwards; a given one is the
    // caller's and is kept
    let own_scratch = o.scratch.is_none();
    let made = match &o.scratch {
        Some(dir) => std::fs::create_dir_all(dir).map(|()| dir.clone()),
        None => new_scratch(),
    };
    let scratch = match made {
        Ok(dir) => dir,
        Err(e) => {
            eprintln!("gate_overhead: cannot create a scratch directory: {e}");
            return ExitCode::FAILURE;
        }
    };
    let code = run(o, put_admit, &md, md_bytes, pin, &scratch, debug);
    if own_scratch {
        let _ = std::fs::remove_dir_all(&scratch);
    }
    code
}

/// A scratch directory this run creates (`create_dir` refuses one that already exists, someone else's included).
fn new_scratch() -> std::io::Result<PathBuf> {
    let mut last = None;
    for i in 0..100u32 {
        let dir = std::env::temp_dir().join(format!("nvstx-m4-{}-{i}", std::process::id()));
        match std::fs::create_dir(&dir) {
            Ok(()) => return Ok(dir),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => last = Some(e),
            Err(e) => return Err(e),
        }
    }
    Err(last.unwrap_or_else(|| std::io::Error::other("no free scratch name")))
}

#[allow(clippy::too_many_lines)] // one report, assembled in order
fn run(
    o: &Options,
    put_admit: HookId,
    md: &BTreeMap<String, String>,
    md_bytes: usize,
    pin: Option<(usize, usize)>,
    scratch: &Path,
    debug: bool,
) -> ExitCode {
    let freq_pre: Vec<String> = pin
        .map(|(b, w)| vec![cpufreq(b), cpufreq(w)])
        .unwrap_or_default();
    let (pre_ok, pre_a, pre_b) = self_test();
    let clock = clock_pair_ns();
    let idle_pre = idle_snapshot(pin);

    // the worker's parent-death signal follows this thread, which also finishes it
    let mut w = match launch(&o.worker, scratch, pin) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("gate_overhead: {e}");
            return ExitCode::FAILURE;
        }
    };
    let digest = hex(&w.digest());
    let mut samples = Vec::with_capacity(o.invocations);
    let mut failures: Vec<String> = Vec::new();
    for i in 0..o.warmup + o.invocations {
        match timed(&mut w, put_admit, md, o.deadline, clock) {
            Ok(ns) => {
                if i >= o.warmup {
                    samples.push(ns);
                }
            }
            Err(e) => {
                failures.push(e);
                break;
            }
        }
    }
    // the gate is live: the same input without dataset-id is denied
    let mut probe = md.clone();
    probe.remove("dataset-id");
    let deny_probe = w.invoke(put_admit, probe, CONTENT_TYPE, o.deadline);
    let deny_ok = matches!(deny_probe, Ok(GateOutcome::Deny { .. }));
    let worker_cores = affinity(Some(w.pid()));
    let exit = w.finish(Duration::from_secs(2));
    let idle_mid = idle_snapshot(pin);

    let fals = match &o.falsify_worker {
        Some(fix) if failures.is_empty() => Some(falsify(fix, scratch, pin, put_admit, o, clock)),
        _ => None,
    };
    let idle_post = idle_snapshot(pin);
    let broker_cores = affinity(None);
    let (post_ok, post_a, post_b) = self_test();
    let freq_post: Vec<String> = pin
        .map(|(b, w)| vec![cpufreq(b), cpufreq(w)])
        .unwrap_or_default();

    let complete = failures.is_empty() && samples.len() == o.invocations;
    let pinned_ok = match pin {
        Some((b, w)) => {
            broker_cores == [b]
                && worker_cores == [w]
                && matches!(&fals, Some(Ok(f)) if f.worker_cores == [w])
        }
        None => false,
    };
    let fals_ok = matches!(&fals, Some(Ok(f)) if f.detected);
    let mut reasons: Vec<&str> = Vec::new();
    for (bad, why) in [
        (debug, "debug-build"),
        (!complete, "incomplete"),
        (!deny_ok, "deny-probe"),
        (!(pre_ok && post_ok), "self-test"),
        (o.falsify_worker.is_none(), "no-falsify-worker"),
        (
            o.falsify_worker.is_some() && !fals_ok,
            "falsification-not-detected",
        ),
        (pin.is_none(), "not-pinned"),
        (pin.is_some() && !pinned_ok, "pinning-not-confirmed"),
    ] {
        if bad {
            reasons.push(why);
        }
    }
    let performance_outcome = if reasons.is_empty() {
        "Measured"
    } else {
        "NoData"
    };
    let (label, evidence) = if o.card {
        (
            "card run: under card-guard; tier U",
            "card evidence only with a real-card run record",
        )
    } else {
        (
            "not card evidence: builder or workstation, possibly shared; tier U",
            "builder evidence only",
        )
    };
    let arm = stats::Arm::new(samples, SEED);
    let fals_json = match &fals {
        Some(Ok(f)) => format!(
            "{{\"spin_us\":{FALSIFY_SPIN_US},\"base\":{},\"delayed\":{},\"p50_shift_ns\":{:.0},\"detected\":{}}}",
            f.base.json(),
            f.delayed.json(),
            f.shift_ns,
            f.detected
        ),
        Some(Err(e)) => format!("{{\"error\":\"{}\"}}", e.replace(['"', '\\'], "'")),
        None => "null".to_owned(),
    };
    let list = |v: &[usize]| {
        v.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(",")
    };
    let placement = match pin {
        Some((b, w)) => format!(
            "{{\"broker_core\":{b},\"worker_core\":{w},\"broker_mask_read\":[{}],\"worker_mask_read\":[{}],\
             \"confirmed\":{pinned_ok},\"cpufreq_pre\":[{}],\"cpufreq_post\":[{}],\
             \"cpuidle\":{{\"pre\":{idle_pre},\"after_m4\":{idle_mid},\"after_falsification\":{idle_post}}}}}",
            list(&broker_cores),
            list(&worker_cores),
            freq_pre.join(","),
            freq_post.join(",")
        ),
        None => "null".to_owned(),
    };
    let j = format!(
        "{{\"quantity\":\"M4\",\"build\":\"{}\",\"tier\":\"U (local_dev plan: seccomp, Landlock, rlimits, \
         no-new-privs; no namespace, mount, uid map or cgroup)\",\"label\":\"{label}\",\"evidence\":\"{evidence}\",\
         \"worker_sha256\":\"{digest}\",\"hook\":\"put.admit\",\"metadata_entries\":{},\"metadata_bytes\":{md_bytes},\
         \"deadline_ms\":{},\"warmup\":{},\"invocations\":{},\"timed\":{},\"clock_pair_ns\":{clock:.2},\
         \"ns\":{},\"failures\":{},\"deny_probe_ok\":{deny_ok},\"worker_exit\":\"{}\",\
         \"self_test\":{{\"pre\":{{\"ok\":{pre_ok},\"a_ns\":{pre_a:.0},\"b_ns\":{pre_b:.0}}},\
         \"post\":{{\"ok\":{post_ok},\"a_ns\":{post_a:.0},\"b_ns\":{post_b:.0}}}}},\
         \"falsification\":{fals_json},\"placement\":{placement},\
         \"performance_outcome\":\"{performance_outcome}\",\"nodata_reasons\":[{}]}}",
        if debug { "debug" } else { "release" },
        md.len(),
        o.deadline.as_millis(),
        o.warmup,
        o.invocations,
        arm.samples.len(),
        arm.json(),
        failures.len(),
        match &exit {
            Ok(e) => format!("{e:?}"),
            Err(e) => format!("error: {e}"),
        },
        reasons
            .iter()
            .map(|r| format!("\"{r}\""))
            .collect::<Vec<_>>()
            .join(","),
    );
    println!("{j}");
    // the falsification pairs in run order, `base,delayed` ns per line
    if let (Some(path), Some(Ok(f))) = (&o.out_falsify, &fals) {
        let mut text = String::new();
        for (x, y) in f.base.samples.iter().zip(&f.delayed.samples) {
            let _ = writeln!(text, "{x:.0},{y:.0}");
        }
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("gate_overhead: cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    if let Some(path) = &o.out {
        let mut text = String::new();
        for v in &arm.samples {
            let _ = writeln!(text, "{v:.0}");
        }
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("gate_overhead: cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    let fals_failed = matches!(&fals, Some(Err(_)));
    if !complete || !deny_ok || fals_failed {
        for f in &failures {
            eprintln!("gate_overhead: a timed invocation did not continue: {f}");
        }
        if !deny_ok {
            eprintln!("gate_overhead: the deny probe did not deny: {deny_probe:?}");
        }
        if let Some(Err(e)) = &fals {
            eprintln!("gate_overhead: {e}");
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// Pure statistics (the same functions as `hook_overhead`'s, which its `selftest` checks against known values).
mod stats {
    use std::fmt::Write as _;

    pub(crate) fn sort(v: &mut [f64]) {
        v.sort_by(f64::total_cmp);
    }

    /// Nearest-rank percentile of a sorted slice (`q` in 0..=1); NaN when empty.
    pub(crate) fn percentile(sorted: &[f64], q: f64) -> f64 {
        let n = sorted.len();
        if n == 0 {
            return f64::NAN;
        }
        let rank = (q * n as f64).ceil() as usize;
        sorted[rank.clamp(1, n) - 1]
    }

    /// xorshift64 (Marsaglia); deterministic for a seed.
    struct XorShift(u64);

    impl XorShift {
        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }
    }

    /// 95 % bootstrap CIs of the p50 and p99 of `v` (one resample feeds both).
    fn bootstrap(v: &[f64], resamples: usize, seed: u64) -> ((f64, f64), (f64, f64)) {
        let n = v.len();
        if n == 0 || resamples == 0 {
            return ((f64::NAN, f64::NAN), (f64::NAN, f64::NAN));
        }
        let mut rng = XorShift(seed.max(1));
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

    /// One arm's samples (in run order) and summary.
    pub(crate) struct Arm {
        pub(crate) samples: Vec<f64>,
        min: f64,
        pub(crate) p50: f64,
        p95: f64,
        p99: f64,
        p999: f64,
        max: f64,
        pub(crate) p50_ci: (f64, f64),
        p99_ci: (f64, f64),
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

        /// The summary in ns; an empty arm's NaN values are written as `null`, so the report stays JSON.
        pub(crate) fn json(&self) -> String {
            let f = |x: f64| {
                if x.is_finite() {
                    format!("{x:.0}")
                } else {
                    "null".to_owned()
                }
            };
            let mut j = String::new();
            let _ = write!(
                j,
                "{{\"min\":{},\"p50\":{},\"p95\":{},\"p99\":{},\"p999\":{},\"max\":{},\"p50_ci\":[{},{}],\
                 \"p99_ci\":[{},{}]}}",
                f(self.min),
                f(self.p50),
                f(self.p95),
                f(self.p99),
                f(self.p999),
                f(self.max),
                f(self.p50_ci.0),
                f(self.p50_ci.1),
                f(self.p99_ci.0),
                f(self.p99_ci.1)
            );
            j
        }
    }
}
