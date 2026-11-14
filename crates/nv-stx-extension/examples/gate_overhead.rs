//! Metadata-gate overhead harness, M4 (WP-M0-15 task 4; design note §5.1 M4, §5.4). Test tooling: an example target,
//! built off card with the `local-launch` feature, never packaged (SEAM-01 INV-WS-50).
//!
//! `gate_overhead m4 --worker EXE [--invocations N] [--warmup W] [--deadline-ms D] [--scratch DIR]
//! [--context builder|card] [--out FILE]`: starts the worker executable `EXE` (on the card, the package-API-delivered
//! `m0-sample-validator` from its installed release; off card, its build or the `seccomp_worker` fixture, which has
//! the same gate) under tier U, and times `W + N` round trips of one `put.admit` returning `Continue`, each measured
//! around the broker session's `invoke` (the dispatcher's call). A JSON summary goes to stdout; the raw per-invocation
//! nanoseconds, one per line, to `FILE`.
//!
//! - **Tier U** (design note §3.2) is `SpawnPlan::local_dev` through `sandbox::local_dev::launch`: the production
//!   seccomp program, Landlock, rlimits, no-new-privs, fd hygiene and parent death, as the unprivileged development
//!   account; no namespace, private mount, uid map or cgroup (those are tier P). It is never isolation evidence.
//! - **The input** is fixed: 16 user-metadata entries, `dataset-id` among them, at most 2 KiB of keys and values
//!   (design note §5.1 M4), and content type `application/octet-stream`. The map is cloned before each timed call, so
//!   the clone is outside the timed region.
//! - **Method:** one `Instant` pair per invocation, the median clock-pair cost subtracted; the first `W` discarded;
//!   nearest-rank p50/p95/p99/p99.9. Every timed invocation must answer `Continue`; any other answer or a gate
//!   failure makes the run fail (exit 1). A deny probe after the timed run (the same map without `dataset-id`) must
//!   answer `Deny`, so a vacuous `Continue` cannot pass.
//! - A debug build is a smoke run: its `performance_outcome` is always `NoData`. `--context card` changes only the
//!   report's label: the card run's record, under card-guard and pinned with `taskset`, is the authority.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // test tooling reports on stdout and stderr (SEAM-01 §3.11)

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use nv_stx_extension::sandbox::local_dev::{self, GateOutcome, HookId};

/// The metadata the M4 input carries (design note §5.1 M4): 16 entries.
const ENTRIES: usize = 16;
/// At most this many bytes of keys and values in the M4 input.
const MAX_METADATA_BYTES: usize = 2048;
/// The gate deadline when `--deadline-ms` is absent: today's default (OD-EXT-14).
const DEFAULT_DEADLINE: Duration = Duration::from_millis(50);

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
        "gate_overhead: {e}\nusage: gate_overhead m4 --worker EXE [--invocations N] [--warmup W] \
         [--deadline-ms D] [--scratch DIR] [--context builder|card] [--out FILE]"
    );
    ExitCode::from(2)
}

struct Options {
    worker: PathBuf,
    invocations: usize,
    warmup: usize,
    deadline: Duration,
    scratch: Option<PathBuf>,
    card: bool,
    out: Option<String>,
}

impl Options {
    fn parse(a: &[String]) -> Result<Options, String> {
        let mut worker = None;
        let mut o = Options {
            worker: PathBuf::new(),
            invocations: 10_000,
            warmup: 100,
            deadline: DEFAULT_DEADLINE,
            scratch: None,
            card: false,
            out: None,
        };
        let mut it = a.iter();
        while let Some(flag) = it.next() {
            let v = it.next().ok_or(format!("{flag} needs a value"))?;
            let n = || v.parse::<usize>().map_err(|_| format!("bad {flag}"));
            match flag.as_str() {
                "--worker" => worker = Some(PathBuf::from(v)),
                "--invocations" => o.invocations = n()?,
                "--warmup" => o.warmup = n()?,
                "--deadline-ms" => o.deadline = Duration::from_millis(n()? as u64),
                "--scratch" => o.scratch = Some(PathBuf::from(v)),
                "--out" => o.out = Some(v.clone()),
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
        Ok(o)
    }
}

/// The fixed M4 input: `dataset-id` and 15 more entries, every value the same length.
fn metadata() -> BTreeMap<String, String> {
    let mut md = BTreeMap::new();
    md.insert("dataset-id".to_owned(), "ds-m4-0001".to_owned());
    for i in 1..ENTRIES {
        md.insert(format!("m4-key-{i:02}"), "v".repeat(96));
    }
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
    v.sort_by(f64::total_cmp);
    percentile(&v, 0.5)
}

fn nanos(d: Duration) -> f64 {
    // a run never approaches 2^53 ns (104 days), so the conversion is exact for every value seen here
    d.as_nanos() as f64
}

/// Nearest-rank percentile of a sorted slice (`q` in 0..=1); NaN when empty.
fn percentile(sorted: &[f64], q: f64) -> f64 {
    let n = sorted.len();
    if n == 0 {
        return f64::NAN;
    }
    let rank = (q * n as f64).ceil() as usize;
    sorted[rank.clamp(1, n) - 1]
}

fn hex(d: &[u8; 32]) -> String {
    d.iter().fold(String::with_capacity(64), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn m4(o: &Options) -> ExitCode {
    let debug = cfg!(debug_assertions);
    let Some(put_admit) = HookId::from_name("put.admit") else {
        eprintln!("gate_overhead: put.admit is not in the hook catalogue");
        return ExitCode::FAILURE;
    };
    let md = metadata();
    let md_bytes = metadata_bytes(&md);
    if md.len() != ENTRIES || md_bytes > MAX_METADATA_BYTES {
        eprintln!(
            "gate_overhead: the M4 input is {} entries, {md_bytes} bytes",
            md.len()
        );
        return ExitCode::FAILURE;
    }
    let scratch = o
        .scratch
        .clone()
        .unwrap_or_else(|| std::env::temp_dir().join(format!("nvstx-m4-{}", std::process::id())));
    if let Err(e) = std::fs::create_dir_all(&scratch) {
        eprintln!("gate_overhead: cannot create {}: {e}", scratch.display());
        return ExitCode::FAILURE;
    }
    let clock = clock_pair_ns();

    // the worker's parent-death signal follows this thread, which also finishes it
    let mut w = match local_dev::launch(&o.worker, &scratch) {
        Ok(w) => w,
        Err(e) => {
            eprintln!("gate_overhead: launch failed: {e}");
            return ExitCode::FAILURE;
        }
    };
    let digest = hex(&w.digest());
    let mut samples = Vec::with_capacity(o.invocations);
    let mut failures: Vec<String> = Vec::new();
    for i in 0..o.warmup + o.invocations {
        let input = md.clone();
        let t0 = Instant::now();
        let r = w.invoke(put_admit, input, "application/octet-stream", o.deadline);
        let t1 = Instant::now();
        match r {
            Ok(GateOutcome::Continue) => {
                if i >= o.warmup {
                    samples.push((nanos(t1 - t0) - clock).max(0.0));
                }
            }
            other => {
                failures.push(format!("{other:?}"));
                break;
            }
        }
    }
    // the gate is live: the same input without dataset-id is denied
    let mut probe = md.clone();
    probe.remove("dataset-id");
    let deny_probe = w.invoke(put_admit, probe, "application/octet-stream", o.deadline);
    let deny_ok = matches!(deny_probe, Ok(GateOutcome::Deny { .. }));
    let exit = w.finish(Duration::from_secs(2));
    let _ = std::fs::remove_dir(&scratch);

    let raw = samples.clone();
    samples.sort_by(f64::total_cmp);
    let complete = failures.is_empty() && samples.len() == o.invocations;
    let performance_outcome = if debug || !complete || !deny_ok {
        "NoData"
    } else {
        "Measured"
    };
    let (label, evidence) = if o.card {
        (
            "card run: under card-guard, pinned with taskset; tier U",
            "card evidence only with a real-card run record",
        )
    } else {
        (
            "not card evidence: builder or workstation, unpinned, possibly shared; tier U",
            "builder evidence only",
        )
    };
    let j = format!(
        "{{\"quantity\":\"M4\",\"build\":\"{}\",\"tier\":\"U (local_dev plan: seccomp, Landlock, rlimits, \
         no-new-privs; no namespace, mount, uid map or cgroup)\",\"label\":\"{label}\",\"evidence\":\"{evidence}\",\
         \"worker_sha256\":\"{digest}\",\"hook\":\"put.admit\",\"metadata_entries\":{},\"metadata_bytes\":{md_bytes},\
         \"deadline_ms\":{},\"warmup\":{},\"invocations\":{},\"timed\":{},\"clock_pair_ns\":{clock:.2},\
         \"ns\":{{\"min\":{:.0},\"p50\":{:.0},\"p95\":{:.0},\"p99\":{:.0},\"p999\":{:.0},\"max\":{:.0}}},\
         \"failures\":{},\"deny_probe_ok\":{deny_ok},\"worker_exit\":\"{}\",\
         \"performance_outcome\":\"{performance_outcome}\"}}",
        if debug { "debug" } else { "release" },
        md.len(),
        o.deadline.as_millis(),
        o.warmup,
        o.invocations,
        samples.len(),
        percentile(&samples, 0.0),
        percentile(&samples, 0.50),
        percentile(&samples, 0.95),
        percentile(&samples, 0.99),
        percentile(&samples, 0.999),
        percentile(&samples, 1.0),
        failures.len(),
        match &exit {
            Ok(e) => format!("{e:?}"),
            Err(e) => format!("error: {e}"),
        },
    );
    println!("{j}");
    if let Some(path) = &o.out {
        let mut text = String::new();
        for v in &raw {
            let _ = writeln!(text, "{v:.0}");
        }
        if let Err(e) = std::fs::write(path, text) {
            eprintln!("gate_overhead: cannot write {path}: {e}");
            return ExitCode::FAILURE;
        }
    }
    if !complete || !deny_ok {
        for f in &failures {
            eprintln!("gate_overhead: a timed invocation did not continue: {f}");
        }
        if !deny_ok {
            eprintln!("gate_overhead: the deny probe did not deny: {deny_probe:?}");
        }
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
