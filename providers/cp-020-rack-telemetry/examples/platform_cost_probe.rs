//! WP-M0-14 task 4, P-40: telemetry CPU and memory beside the platform baseline (WP-M0-14 design note, P-40). Test
//! tooling, std only. It reads `/proc` and nothing else, and changes nothing on the card.
//!
//! **Windows:** `pre`, `during` and `post`.
//! - `pre` and `post` sample the platform baseline before and after.
//! - `during` runs either nothing more (`--observe-seconds S`: the baseline-only run that P-40 needs, so a difference
//!   is attributed, never assumed) or the rack publisher prototype of the same build
//!   (`--run ./rack_publisher_proto --producers K --seconds S`).
//!
//! **What it reports:**
//! - per platform group (OVS, kubelet, containerd, the DTS pod, DMS, BMC daemon): the CPU ticks and the RSS of
//!   matching processes, and the system total;
//! - for the prototype: per stage, from its named threads (`tel-prod-*`, `tel-sampler`, `tel-collector`,
//!   `tel-wire`), plus its RSS, PSS and context switches.
//!
//! **Ceilings:** compared with SEAM-18 §8 [PROPOSED] (sampler ≤ 1 % of a core, collector ≤ 5 %, publisher ≤ 1 core
//! and ≤ 256 MiB) and reported as `within` or `breach`. A breach is a measurement, never a failure, and never tuned
//! away.
//!
//! **Outcomes:** `nv-stx-p40-done` (exit 0).
//! - Exit 1, `nv-stx-p40-fail:<what>`: the prototype failed, or bad arguments.
//! - Exit 2, `nv-stx-p40-unhealthy:<reason>`: `/proc` unreadable, a spawn failure, or the prototype unhealthy. This is
//!   NO DATA.
//! - A platform group with no process (a workstation has no kubelet) is reported `absent`, never as a failure.

#![forbid(unsafe_code)]
#![allow(clippy::print_stdout)] // a command-line probe reports its result lines on stdout (SEAM-01 §3.11)

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, PoisonError};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use serde_json::{Value, json};

type Error = Box<dyn std::error::Error + Send + Sync>;

const RUN: &str = "./rack_publisher_proto"; // the only program this probe starts
const GROUPS: [&str; 6] = [
    "ovs",
    "kubelet",
    "containerd",
    "dts-pod",
    "dmsd",
    "mlx_ipmid",
];
const ROLES: [&str; 5] = [
    "tel-prod",
    "tel-sampler",
    "tel-collector",
    "tel-wire",
    "other",
];
// [PROPOSED] SEAM-18 §8: sampler ≤ 1 % of one core, collector ≤ 5 %, publisher ≤ 1 core and ≤ 256 MiB RSS
const CEIL_SAMPLER_CORES: f64 = 0.01;
const CEIL_COLLECTOR_CORES: f64 = 0.05;
const CEIL_PUBLISHER_CORES: f64 = 1.0;
const CEIL_PUBLISHER_RSS_KIB: u64 = 256 * 1024;
const CHILD_GRACE: Duration = Duration::from_secs(30);

#[derive(Debug)]
struct Unhealthy(String);
impl std::fmt::Display for Unhealthy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p40-unhealthy:{}", self.0)
    }
}
impl std::error::Error for Unhealthy {}

#[derive(Debug)]
struct Failed(String);
impl std::fmt::Display for Failed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "nv-stx-p40-fail:{}", self.0)
    }
}
impl std::error::Error for Failed {}

fn unhealthy(r: &str) -> Error {
    Box::new(Unhealthy(r.to_owned()))
}
fn failed(r: &str) -> Error {
    Box::new(Failed(r.to_owned()))
}

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("{e}");
            if e.downcast_ref::<Unhealthy>().is_some() {
                std::process::ExitCode::from(2)
            } else {
                std::process::ExitCode::FAILURE
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// /proc parsing (pure, unit-tested)
// ---------------------------------------------------------------------------------------------------------------

/// `(comm, utime + stime, starttime)` from `/proc/<pid>/stat`. The comm is between the first `(` and the last `)`,
/// so a comm with spaces or parentheses parses correctly.
fn parse_pid_stat(s: &str) -> Option<(String, u64, u64)> {
    let open = s.find('(')?;
    let close = s.rfind(')')?;
    let comm = s.get(open.checked_add(1)?..close)?.to_owned();
    let f: Vec<&str> = s.get(close.checked_add(1)?..)?.split_whitespace().collect();
    // after the comm: state is index 0; utime is field 14 overall (index 11), stime 15 (12), starttime 22 (19)
    let utime: u64 = f.get(11)?.parse().ok()?;
    let stime: u64 = f.get(12)?.parse().ok()?;
    let start: u64 = f.get(19)?.parse().ok()?;
    Some((comm, utime.checked_add(stime)?, start))
}

/// Busy and steal ticks of the aggregate `cpu` line of `/proc/stat`. Busy is user, nice, system, irq and softirq.
/// Steal is a hypervisor taking the CPU away (0 on the card, which has no hypervisor), not work done here, so it is
/// reported apart and never counted as load.
fn parse_system_cpu(s: &str) -> Option<(u64, u64)> {
    let line = s.lines().find(|l| l.starts_with("cpu "))?;
    let f: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .map(|v| v.parse().ok())
        .collect::<Option<_>>()?;
    let pick = |i: usize| f.get(i).copied().unwrap_or(0);
    // user nice system idle iowait irq softirq steal
    let busy = pick(0)
        .saturating_add(pick(1))
        .saturating_add(pick(2))
        .saturating_add(pick(5))
        .saturating_add(pick(6));
    Some((busy, pick(7)))
}

/// Total task runtime in nanoseconds over every CPU: the `rq_cpu_time` field (7th value after `cpuN`) of
/// `/proc/schedstat`, versions 15 to 17. This is the same nanosecond runtime that per-task times are scaled to.
/// `/proc/stat` is not always: on the aarch64 builder (6.8.0-1063-aws, `NO_HZ_FULL`, `VIRT_CPU_ACCOUNTING_GEN`) it
/// read 2.376 busy cores where `rq_cpu_time` read 3.107, during a 64-producer prototype whose own ticks and task
/// schedstat agreed at 1.038 cores (lane nv-stx3, 1 Nov 2026). `None` for an unknown version or a missing file:
/// the window then falls back to `/proc/stat`, labelled.
fn parse_schedstat_ns(s: &str) -> Option<u64> {
    let version: u32 = s
        .lines()
        .next()?
        .strip_prefix("version ")?
        .trim()
        .parse()
        .ok()?;
    if !(15..=17).contains(&version) {
        return None;
    }
    let mut total = 0u64;
    let mut cpus = 0u32;
    for l in s.lines().filter(|l| {
        l.strip_prefix("cpu")
            .is_some_and(|r| r.starts_with(|c: char| c.is_ascii_digit()))
    }) {
        let v: u64 = l.split_whitespace().nth(7)?.parse().ok()?;
        total = total.saturating_add(v);
        cpus += 1;
    }
    (cpus > 0).then_some(total)
}

/// `during − mean(pre, post)` in cores for each platform group and for `other` (design note P-40): the change seen
/// while the prototype ran, attributed against the windows around it rather than assumed. A group absent in any
/// window, or an `other` lost to an accounting mismatch, has no difference (`null`), never a 0.
fn attributed_differences(pre: &Value, during: &Value, post: &Value) -> Value {
    let diff = |f: &dyn Fn(&Value) -> Option<f64>| -> Value {
        match (f(pre), f(during), f(post)) {
            (Some(a), Some(d), Some(b)) => json!(d - (a + b) / 2.0),
            _ => Value::Null,
        }
    };
    let mut m = serde_json::Map::new();
    for g in GROUPS {
        m.insert(
            g.to_owned(),
            diff(&|w: &Value| w["groups"][g]["cores"].as_f64()),
        );
    }
    m.insert(
        "other".to_owned(),
        diff(&|w: &Value| w["other_cores"].as_f64()),
    );
    Value::Object(m)
}

/// Nanoseconds to `clk_tck` ticks (floored), so runtime subtracts like the per-task tick figures.
fn ns_to_ticks(ns: u64, clk_tck: u64) -> u64 {
    u64::try_from(u128::from(ns).saturating_mul(u128::from(clk_tck)) / 1_000_000_000)
        .unwrap_or(u64::MAX)
}

/// `other` = system busy minus the platform groups and the excluded processes (this probe and its child). The
/// system figure and the per-task times come from different accounting, so the subtraction can go negative. That
/// case is a mismatch and is reported as one (`Err(ticks)`), never clamped to a zero "other".
fn other_ticks(system: u64, groups: u64, excluded: u64) -> Result<u64, u64> {
    let attributed = groups.saturating_add(excluded);
    if attributed > system {
        Err(attributed - system)
    } else {
        Ok(system - attributed)
    }
}

/// A `Key:   N kB` (or plain `N`) field of `/proc/<pid>/status`, `smaps_rollup` or `meminfo`.
fn kv_field(s: &str, key: &str) -> Option<u64> {
    s.lines()
        .find_map(|l| l.strip_prefix(key))
        .and_then(|r| r.split_whitespace().next())
        .and_then(|v| v.parse().ok())
}

/// The platform group of a process, from its comm and its cgroup file.
fn classify(comm: &str, cgroup: &str) -> Option<&'static str> {
    match comm {
        "ovs-vswitchd" | "ovsdb-server" => return Some("ovs"),
        "kubelet" => return Some("kubelet"),
        "dmsd" => return Some("dmsd"),
        "mlx_ipmid" => return Some("mlx_ipmid"),
        _ => {}
    }
    if cgroup.contains("kubepods") {
        return Some("dts-pod");
    }
    if comm == "containerd" || comm.starts_with("containerd-shim") {
        return Some("containerd");
    }
    None
}

/// The stage of a prototype thread, from its name.
fn role(comm: &str) -> &'static str {
    ROLES
        .iter()
        .copied()
        .find(|r| *r != "other" && comm.starts_with(r))
        .unwrap_or("other")
}

/// One process at one sample: cumulative ticks, its start time (PID reuse detection), RSS and context switches.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ProcPoint {
    ticks: u64,
    start: u64,
    rss_kib: u64,
}

/// Ticks a group spent between two samples: per PID, the delta if it is the same process (same start time);
/// a process that started inside the window counts all its ticks; one that exited loses its last interval
/// (counted in `exited`).
fn group_delta(a: &BTreeMap<u32, ProcPoint>, b: &BTreeMap<u32, ProcPoint>) -> (u64, u64) {
    let mut ticks = 0u64;
    for (pid, pb) in b {
        let d = match a.get(pid) {
            Some(pa) if pa.start == pb.start => pb.ticks.saturating_sub(pa.ticks),
            _ => pb.ticks, // new process (or a reused PID): everything it used is inside the window
        };
        ticks = ticks.saturating_add(d);
    }
    let exited = a
        .iter()
        .filter(|(pid, pa)| b.get(pid).is_none_or(|pb| pb.start != pa.start))
        .count();
    (ticks, u64::try_from(exited).unwrap_or(u64::MAX))
}

fn cores(ticks: u64, clk_tck: u64, secs: f64) -> f64 {
    if clk_tck == 0 || secs <= 0.0 {
        return 0.0;
    }
    // ticks and clk_tck are small enough that f64 is exact here
    #[allow(clippy::cast_precision_loss)]
    let t = ticks as f64;
    #[allow(clippy::cast_precision_loss)]
    let c = clk_tck as f64;
    t / c / secs
}

/// `resolution` is one tick in cores over the window. Tick counts are floored, so the true figure lies in
/// `[value, value + resolution)`. It is "within" only if that whole interval is at or below the ceiling, "breach" if
/// even the floor is above, and otherwise "unresolved": a short window can never pass as "within".
fn verdict(value: f64, ceiling: f64, resolution: f64) -> &'static str {
    if value > ceiling {
        "breach"
    } else if value + resolution <= ceiling {
        "within"
    } else {
        "unresolved"
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Sampling
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default, Clone)]
struct Sample {
    system_busy: u64,
    system_steal: u64,
    /// total task runtime from `/proc/schedstat`, when readable (see `parse_schedstat_ns`)
    system_run_ns: Option<u64>,
    /// this probe's own cumulative ticks (`/proc/self/stat`), excluded from `other`
    self_ticks: u64,
    groups: BTreeMap<&'static str, BTreeMap<u32, ProcPoint>>,
    mem_available_kib: u64,
}

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok()
}

/// Samples the system and every platform-group process. `exclude` (this probe and its child) is never counted in a
/// group; it is subtracted from `other` instead.
fn sample(exclude: &[u32]) -> Result<Sample, Error> {
    let stat = read("/proc/stat").ok_or_else(|| unhealthy("proc-stat"))?;
    let (system_busy, system_steal) =
        parse_system_cpu(&stat).ok_or_else(|| unhealthy("proc-stat-parse"))?;
    let self_ticks = read("/proc/self/stat")
        .and_then(|s| parse_pid_stat(&s))
        .map(|(_, t, _)| t)
        .ok_or_else(|| unhealthy("proc-self-stat"))?;
    let mut s = Sample {
        system_busy,
        system_steal,
        system_run_ns: read("/proc/schedstat").and_then(|s| parse_schedstat_ns(&s)),
        self_ticks,
        mem_available_kib: read("/proc/meminfo")
            .and_then(|m| kv_field(&m, "MemAvailable:"))
            .unwrap_or(0),
        ..Sample::default()
    };
    let dir = std::fs::read_dir("/proc").map_err(|e| unhealthy(&format!("proc:{e}")))?;
    for e in dir.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
            continue;
        };
        if exclude.contains(&pid) {
            continue;
        }
        // a process can exit between the listing and the read: skipped, never an error
        let Some((comm, ticks, start)) =
            read(&format!("/proc/{pid}/stat")).and_then(|t| parse_pid_stat(&t))
        else {
            continue;
        };
        let cgroup = read(&format!("/proc/{pid}/cgroup")).unwrap_or_default();
        let Some(group) = classify(&comm, &cgroup) else {
            continue;
        };
        let rss_kib = read(&format!("/proc/{pid}/status"))
            .and_then(|t| kv_field(&t, "VmRSS:"))
            .unwrap_or(0);
        s.groups.entry(group).or_default().insert(
            pid,
            ProcPoint {
                ticks,
                start,
                rss_kib,
            },
        );
    }
    Ok(s)
}

/// One thread's role, cumulative ticks and context switches at its latest sample.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ThreadPoint {
    role: &'static str,
    ticks: u64,
    ctx: u64,
}

/// Every thread seen across the samples, keyed by thread ID, at its highest reading. A thread that exits before the
/// last sample keeps its ticks, so its role never reads a vacuous zero. Ticks and context switches only grow while a
/// thread lives, so the maximum is its latest reading.
#[derive(Default)]
struct ThreadLedger(BTreeMap<u32, ThreadPoint>);

impl ThreadLedger {
    fn merge(&mut self, threads: &BTreeMap<u32, ThreadPoint>) {
        for (tid, t) in threads {
            let e = self.0.entry(*tid).or_insert(*t);
            e.ticks = e.ticks.max(t.ticks);
            e.ctx = e.ctx.max(t.ctx);
        }
    }

    fn role_ticks(&self) -> BTreeMap<&'static str, u64> {
        let mut m = BTreeMap::new();
        for t in self.0.values() {
            let r = m.entry(t.role).or_insert(0u64);
            *r = r.saturating_add(t.ticks);
        }
        m
    }

    fn ctx_switches(&self) -> u64 {
        self.0.values().fold(0u64, |a, t| a.saturating_add(t.ctx))
    }

    /// Context switches (voluntary + non-voluntary: the wakeups of the design note) per stage.
    fn role_ctx(&self) -> BTreeMap<&'static str, u64> {
        let mut m = BTreeMap::new();
        for t in self.0.values() {
            let r = m.entry(t.role).or_insert(0u64);
            *r = r.saturating_add(t.ctx);
        }
        m
    }

    /// The first measured stage with no thread seen at all: an unnamed (older) prototype build, or a stage that never
    /// started. Its figure would be a vacuous zero, so the run is NO DATA rather than "within".
    fn missing_role(&self) -> Option<&'static str> {
        ROLES
            .iter()
            .copied()
            .filter(|r| *r != "other")
            .find(|r| !self.0.values().any(|t| t.role == *r))
    }
}

/// Cumulative ticks of a process's threads by stage, plus its memory and context switches.
#[derive(Default, Clone)]
struct ChildPoint {
    roles: BTreeMap<&'static str, u64>,
    threads: BTreeMap<u32, ThreadPoint>,
    ticks: u64,
    rss_kib: u64,
    hwm_kib: u64,
    pss_kib: Option<u64>,
    ctx_switches: u64,
    at: Option<Instant>,
}

impl ChildPoint {
    /// A sample of a live process: it has threads and resident memory. A zombie or a vanished process has neither.
    fn is_live(&self) -> bool {
        !self.roles.is_empty() && self.rss_kib > 0
    }
}

fn child_point(pid: u32) -> Option<ChildPoint> {
    let mut p = ChildPoint::default();
    let tasks = std::fs::read_dir(format!("/proc/{pid}/task")).ok()?;
    for t in tasks.flatten() {
        let path = t.path();
        let Some((_, ticks, _)) = std::fs::read_to_string(path.join("stat"))
            .ok()
            .and_then(|s| parse_pid_stat(&s))
        else {
            continue;
        };
        let comm = std::fs::read_to_string(path.join("comm")).unwrap_or_default();
        let thread_role = role(comm.trim());
        let r = p.roles.entry(thread_role).or_insert(0);
        *r = r.saturating_add(ticks);
        // context switches are per thread: /proc/<pid>/status alone covers only the main thread
        let ts = std::fs::read_to_string(path.join("status")).unwrap_or_default();
        let ctx = kv_field(&ts, "voluntary_ctxt_switches:")
            .unwrap_or(0)
            .saturating_add(kv_field(&ts, "nonvoluntary_ctxt_switches:").unwrap_or(0));
        p.ctx_switches = p.ctx_switches.saturating_add(ctx);
        if let Some(tid) = t.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) {
            p.threads.insert(
                tid,
                ThreadPoint {
                    role: thread_role,
                    ticks,
                    ctx,
                },
            );
        }
    }
    let (_, ticks, _) = read(&format!("/proc/{pid}/stat")).and_then(|s| parse_pid_stat(&s))?;
    let status = read(&format!("/proc/{pid}/status")).unwrap_or_default();
    p.ticks = ticks;
    p.rss_kib = kv_field(&status, "VmRSS:").unwrap_or(0);
    p.hwm_kib = kv_field(&status, "VmHWM:").unwrap_or(0);
    p.pss_kib = read(&format!("/proc/{pid}/smaps_rollup")).and_then(|s| kv_field(&s, "Pss:"));
    p.at = Some(Instant::now());
    Some(p)
}

struct Window {
    secs: f64,
    start: Sample,
    end: Sample,
    rss_max: BTreeMap<&'static str, u64>,
}

impl Window {
    fn json(&self, clk_tck: u64, excluded_ticks: u64) -> Value {
        let mut groups = serde_json::Map::new();
        let mut group_ticks = 0u64;
        for g in GROUPS {
            let empty = BTreeMap::new();
            let a = self.start.groups.get(g).unwrap_or(&empty);
            let b = self.end.groups.get(g).unwrap_or(&empty);
            if a.is_empty() && b.is_empty() {
                groups.insert(g.to_owned(), json!("absent"));
                continue;
            }
            let (ticks, exited) = group_delta(a, b);
            group_ticks = group_ticks.saturating_add(ticks);
            groups.insert(
                g.to_owned(),
                json!({"processes": b.len(), "ticks": ticks, "cores": cores(ticks, clk_tck, self.secs),
                       "rss_max_kib": self.rss_max.get(g).copied().unwrap_or(0), "exited": exited,
                       "pss": "unavailable"}),
            );
        }
        let system = self.end.system_busy.saturating_sub(self.start.system_busy);
        let steal = self
            .end
            .system_steal
            .saturating_sub(self.start.system_steal);
        let me = self.end.self_ticks.saturating_sub(self.start.self_ticks);
        // the runtime source, when both samples have it, in ticks so it subtracts like the per-task figures
        let runtime_ticks = match (self.start.system_run_ns, self.end.system_run_ns) {
            (Some(a), Some(b)) => Some(ns_to_ticks(b.saturating_sub(a), clk_tck)),
            _ => None,
        };
        let mut out = json!({"seconds": self.secs,
               "proc_stat_busy_ticks": system, "proc_stat_busy_cores": cores(system, clk_tck, self.secs),
               "steal_ticks": steal, "steal_cores": cores(steal, clk_tck, self.secs),
               "probe_ticks": me, "groups": groups,
               "mem_available_kib_end": self.end.mem_available_kib});
        let base = match runtime_ticks {
            Some(r) => {
                out["system_source"] = json!("schedstat-runtime");
                out["runtime_ticks"] = json!(r);
                out["runtime_cores"] = json!(cores(r, clk_tck, self.secs));
                r
            }
            None => {
                out["system_source"] = json!("proc-stat");
                system
            }
        };
        match other_ticks(base, group_ticks, excluded_ticks.saturating_add(me)) {
            Ok(o) => {
                out["other_ticks"] = json!(o);
                out["other_cores"] = json!(cores(o, clk_tck, self.secs));
            }
            Err(over) => {
                out["other_ticks"] = Value::Null;
                out["other_cores"] = Value::Null;
                out["accounting_mismatch_ticks"] = json!(over);
            }
        }
        out
    }
}

/// Samples once per second for `secs` (or until `until` says stop), tracking the per-group RSS maximum.
fn window(
    exclude: &[u32],
    secs: u64,
    mut until: impl FnMut() -> bool,
    mut on_tick: impl FnMut(),
) -> Result<Window, Error> {
    let t0 = Instant::now();
    let start = sample(exclude)?;
    let mut rss_max: BTreeMap<&'static str, u64> = BTreeMap::new();
    let mut last = start.clone();
    loop {
        for (g, procs) in &last.groups {
            let sum = procs
                .values()
                .fold(0u64, |a, p| a.saturating_add(p.rss_kib));
            let m = rss_max.entry(g).or_insert(0);
            *m = (*m).max(sum);
        }
        if t0.elapsed() >= Duration::from_secs(secs) || until() {
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
        on_tick();
        last = sample(exclude)?;
    }
    Ok(Window {
        secs: t0.elapsed().as_secs_f64(),
        start,
        end: last,
        rss_max,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// The prototype child
// ---------------------------------------------------------------------------------------------------------------

#[derive(Default)]
struct Seen {
    done: bool,
    unhealthy: bool,
    failed: bool,
}

struct Prototype {
    child: Child,
    seen: Arc<Mutex<Seen>>,
    reader: Option<JoinHandle<()>>,
}

impl Drop for Prototype {
    /// Every exit path leaves no prototype process behind.
    fn drop(&mut self) {
        if matches!(self.child.try_wait(), Ok(None)) {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

fn spawn_prototype(producers: u64, seconds: u64) -> Result<Prototype, Error> {
    let mut child = Command::new(RUN)
        .args([
            "--seconds",
            &seconds.to_string(),
            "--producers",
            &producers.to_string(),
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| unhealthy(&format!("spawn:{e}")))?;
    let out = child
        .stdout
        .take()
        .ok_or_else(|| unhealthy("child-stdout"))?;
    let seen = Arc::new(Mutex::new(Seen::default()));
    let s2 = Arc::clone(&seen);
    let reader = std::thread::Builder::new()
        .name("p40-reader".to_owned())
        .spawn(move || {
            for line in BufReader::new(out).lines().map_while(Result::ok) {
                println!("child| {line}");
                let mut g = s2.lock().unwrap_or_else(PoisonError::into_inner);
                g.done |= line == "nv-stx-proto-done";
                g.unhealthy |= line.starts_with("nv-stx-proto-unhealthy:");
                g.failed |= line.starts_with("nv-stx-proto-fail:");
            }
        })
        .ok();
    Ok(Prototype {
        child,
        seen,
        reader,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------------------------------------------

struct Args {
    pre: u64,
    post: u64,
    observe: Option<u64>,
    run: Option<(u64, u64)>, // (producers, seconds)
    clk_tck: u64,
}

fn parse_args(args: &[String]) -> Result<Args, Error> {
    let mut map: BTreeMap<&str, &str> = BTreeMap::new();
    let mut it = args.iter();
    while let Some(k) = it.next() {
        let v = it
            .next()
            .ok_or_else(|| failed(&format!("{k} needs a value")))?;
        let known = [
            "--pre-seconds",
            "--post-seconds",
            "--observe-seconds",
            "--run",
            "--producers",
            "--seconds",
            "--clk-tck",
        ];
        if !known.contains(&k.as_str()) {
            return Err(failed(&format!("unknown argument {k}")));
        }
        map.insert(k.as_str(), v.as_str());
    }
    let num = |k: &str, default: u64, min: u64, max: u64| -> Result<u64, Error> {
        let v = match map.get(k) {
            Some(s) => s
                .parse()
                .map_err(|_| failed(&format!("{k}: not a number")))?,
            None => default,
        };
        if !(min..=max).contains(&v) {
            return Err(failed(&format!("{k} must be {min}..={max}")));
        }
        Ok(v)
    };
    let observe = map.contains_key("--observe-seconds");
    let run = match map.get("--run") {
        Some(&RUN) => Some((num("--producers", 1, 1, 64)?, num("--seconds", 60, 10, 60)?)),
        Some(_) => return Err(failed("--run accepts only ./rack_publisher_proto")),
        None => None,
    };
    if observe == run.is_some() {
        return Err(failed("give exactly one of --observe-seconds or --run"));
    }
    Ok(Args {
        pre: num("--pre-seconds", 10, 5, 30)?,
        post: num("--post-seconds", 10, 5, 30)?,
        observe: if observe {
            Some(num("--observe-seconds", 60, 10, 90)?)
        } else {
            None
        },
        run,
        clk_tck: num("--clk-tck", 100, 1, 10_000)?,
    })
}

fn run() -> Result<(), Error> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a = parse_args(&args)?;
    // harness gate: without /proc there is no number to report
    read("/proc/stat").ok_or_else(|| unhealthy("proc-stat"))?;
    std::fs::read_dir("/proc/self/task").map_err(|e| unhealthy(&format!("proc-task:{e}")))?;
    let me = std::process::id();

    let pre = window(&[me], a.pre, || false, || {})?;
    let (during, child_json) = match a.run {
        None => (
            window(&[me], a.observe.unwrap_or(60), || false, || {})?,
            Value::Null,
        ),
        Some((producers, seconds)) => {
            let mut proto = spawn_prototype(producers, seconds)?;
            let cpid = proto.child.id();
            let mut last: Option<ChildPoint> = None;
            let mut ledger = ThreadLedger::default();
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(seconds).saturating_add(CHILD_GRACE))
                .unwrap_or_else(Instant::now);
            let exited = std::cell::Cell::new(false);
            let w = window(
                &[me, cpid],
                seconds.saturating_add(CHILD_GRACE.as_secs()),
                || exited.get() || Instant::now() >= deadline,
                || {
                    // sample only a running child: an exited (zombie) one shows no threads and no memory, and
                    // keeping that sample would turn every figure into a vacuous zero
                    if !matches!(proto.child.try_wait(), Ok(None)) {
                        exited.set(true);
                        return;
                    }
                    if let Some(p) = child_point(cpid).filter(ChildPoint::is_live) {
                        ledger.merge(&p.threads);
                        last = Some(p);
                    }
                },
            )?;
            if !exited.get() {
                return Err(failed("prototype-timeout"));
            }
            let status = proto
                .child
                .wait()
                .map_err(|e| unhealthy(&format!("wait:{e}")))?;
            if let Some(r) = proto.reader.take() {
                let _ = r.join();
            }
            let seen = proto.seen.lock().unwrap_or_else(PoisonError::into_inner);
            if seen.unhealthy || status.code() == Some(2) {
                return Err(unhealthy("prototype-unhealthy"));
            }
            if seen.failed || !status.success() || !seen.done {
                return Err(failed("prototype-failed"));
            }
            drop(seen);
            let p = last.ok_or_else(|| unhealthy("prototype-never-sampled"))?;
            if let Some(r) = ledger.missing_role() {
                return Err(unhealthy(&format!("prototype-role-missing:{r}")));
            }
            let role_ticks = ledger.role_ticks();
            let role_ctx = ledger.role_ctx();
            let secs = w.secs;
            let rc = |r: &str| cores(role_ticks.get(r).copied().unwrap_or(0), a.clk_tck, secs);
            let (sampler, collector, wire) =
                (rc("tel-sampler"), rc("tel-collector"), rc("tel-wire"));
            // one tick over the window: below this a stage's figure is not measured, only bounded
            let res = cores(1, a.clk_tck, secs);
            let child = json!({
                "producers": producers,
                "roles": ROLES.iter().map(|r| (r.to_string(), json!({
                    "ticks": role_ticks.get(r).copied().unwrap_or(0), "cores": rc(r),
                    "ctx_switches": role_ctx.get(r).copied().unwrap_or(0)}))).collect::<serde_json::Map<_, _>>(),
                "threads_seen": ledger.0.len(),
                "process_ticks": p.ticks,
                "rss_kib": p.rss_kib, "hwm_kib": p.hwm_kib, "pss_kib": p.pss_kib,
                "ctx_switches": ledger.ctx_switches(),
                "last_sample_age_ms": p.at.map(|t| t.elapsed().as_millis()),
                // the [PROPOSED] ceilings of SEAM-18 §8: reported, never enforced or tuned away
                "resolution_cores": res,
                "ceilings": {
                    "sampler_cores": {"value": sampler, "ceiling": CEIL_SAMPLER_CORES,
                                      "verdict": verdict(sampler, CEIL_SAMPLER_CORES, res)},
                    "collector_cores": {"value": collector, "ceiling": CEIL_COLLECTOR_CORES,
                                        "verdict": verdict(collector, CEIL_COLLECTOR_CORES, res)},
                    "publisher_cores": {"value": wire, "ceiling": CEIL_PUBLISHER_CORES,
                                        "verdict": verdict(wire, CEIL_PUBLISHER_CORES, res),
                                        "note": "tel-wire also hosts the in-process subscriber: an over-estimate"},
                    "publisher_rss_kib": {"value": p.hwm_kib, "ceiling": CEIL_PUBLISHER_RSS_KIB,
                                          "verdict": if p.hwm_kib <= CEIL_PUBLISHER_RSS_KIB { "within" } else { "breach" },
                                          "note": "peak RSS of the whole prototype process (producers included): an over-estimate"},
                },
            });
            (w, child)
        }
    };
    let post = window(&[me], a.post, || false, || {})?;
    let child_ticks = child_json
        .get("process_ticks")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let (pre, during, post) = (
        pre.json(a.clk_tck, 0),
        during.json(a.clk_tck, child_ticks),
        post.json(a.clk_tck, 0),
    );
    let attributed = attributed_differences(&pre, &during, &post);
    println!(
        "{}",
        json!({
            "probe": "P-40",
            "clk_tck": a.clk_tck,
            "mode": if a.run.is_some() { "prototype" } else { "baseline-only" },
            "pre": pre,
            "during": during,
            "post": post,
            // reported, never asserted: the baseline-only run gives the same figure with nothing running
            "during_minus_mean_pre_post_cores": attributed,
            "prototype": child_json,
        })
    );
    println!("nv-stx-p40-done");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn p40_pid_stat_with_spaces_and_parens_in_comm() {
        // fields 3..22: state, ppid..cmajflt (10 values), utime 120, stime 30, cutime, cstime, priority, nice,
        // num_threads, itrealvalue, starttime 7777
        let line = "4242 (tel (odd) name) S 1 2 3 4 5 6 7 8 9 10 120 30 0 0 20 0 9 0 7777 0 0";
        assert_eq!(
            parse_pid_stat(line),
            Some(("tel (odd) name".to_owned(), 150, 7777))
        );
        assert_eq!(parse_pid_stat("garbage"), None);
    }

    #[test]
    fn p40_system_busy_and_kv_fields() {
        let stat = "cpu  10 1 5 1000 7 2 3 4 0 0\ncpu0 1 1 1 1 1 1 1 1 0 0\n";
        // busy = user + nice + system + irq + softirq; idle and iowait excluded; steal (4) apart, never load
        assert_eq!(parse_system_cpu(stat), Some((10 + 1 + 5 + 2 + 3, 4)));
        // other: what is left after the groups and the excluded processes; a negative remainder is a mismatch
        assert_eq!(other_ticks(100, 30, 50), Ok(20));
        assert_eq!(other_ticks(100, 30, 70), Ok(0));
        assert_eq!(other_ticks(100, 30, 90), Err(20), "never a clamped zero");
        // schedstat: rq_cpu_time is the 7th value after cpuN; domain lines and the timestamp are not CPUs
        let ss = "version 15\ntimestamp 99\ncpu0 0 0 0 0 0 0 1500000000 7 3\n\
                  domain0 MC 3f 0 0 0 0 0 0 0 0 0\ncpu1 0 0 0 0 0 0 500000000 7 3\n";
        assert_eq!(parse_schedstat_ns(ss), Some(2_000_000_000));
        assert_eq!(
            parse_schedstat_ns(&ss.replace("version 15", "version 17")),
            Some(2_000_000_000)
        );
        // an unknown layout version is not guessed at: fall back to /proc/stat, labelled
        assert_eq!(
            parse_schedstat_ns(&ss.replace("version 15", "version 99")),
            None
        );
        assert_eq!(parse_schedstat_ns("version 15\ntimestamp 1\n"), None);
        assert_eq!(parse_schedstat_ns("cpu0 1 2 3\n"), None);
        assert_eq!(ns_to_ticks(2_000_000_000, 100), 200);
        assert_eq!(ns_to_ticks(9_999_999, 100), 0, "floored");
        // during − mean(pre, post): 0.30 − (0.10 + 0.20)/2 = 0.15; an absent group or a mismatch gives null, not 0
        let w = |ovs: Value, other: Value| json!({"groups": {"ovs": ovs, "kubelet": "absent"}, "other_cores": other});
        let d = attributed_differences(
            &w(json!({"cores": 0.10}), json!(1.0)),
            &w(json!({"cores": 0.30}), json!(1.5)),
            &w(json!({"cores": 0.20}), Value::Null),
        );
        assert!((d["ovs"].as_f64().unwrap() - 0.15).abs() < 1e-9);
        assert_eq!(d["kubelet"], Value::Null);
        assert_eq!(d["other"], Value::Null);
        // the widest input does not overflow: computed in u128
        assert_eq!(ns_to_ticks(u64::MAX, 10_000), 184_467_440_737_095);
        let status =
            "Name:\tx\nVmHWM:\t  2048 kB\nVmRSS:\t  1024 kB\nvoluntary_ctxt_switches:\t5\n";
        assert_eq!(kv_field(status, "VmRSS:"), Some(1024));
        assert_eq!(kv_field(status, "VmHWM:"), Some(2048));
        assert_eq!(kv_field(status, "voluntary_ctxt_switches:"), Some(5));
        assert_eq!(kv_field("Rss: 1 kB\nPss:   77 kB\n", "Pss:"), Some(77));
        assert_eq!(kv_field(status, "VmSwap:"), None);
    }

    #[test]
    fn p40_classification() {
        assert_eq!(classify("ovs-vswitchd", ""), Some("ovs"));
        assert_eq!(classify("ovsdb-server", ""), Some("ovs"));
        assert_eq!(classify("kubelet", ""), Some("kubelet"));
        assert_eq!(
            classify("containerd", "0::/system.slice/containerd.service"),
            Some("containerd")
        );
        assert_eq!(
            classify("dts", "0::/kubepods.slice/kubepods-besteffort.slice/x"),
            Some("dts-pod")
        );
        assert_eq!(classify("sshd", "0::/system.slice/ssh.service"), None);
        assert_eq!(role("tel-prod-12"), "tel-prod");
        assert_eq!(role("tel-wire"), "tel-wire");
        assert_eq!(role("rack_publisher_"), "other");
    }

    #[test]
    fn p40_group_delta_detects_restarts_and_new_processes() {
        let p = |ticks, start| ProcPoint {
            ticks,
            start,
            rss_kib: 0,
        };
        let a: BTreeMap<u32, ProcPoint> = [(1, p(100, 10)), (2, p(50, 20)), (3, p(70, 30))].into();
        // pid 1 grew by 25; pid 2 restarted (new start time, lower ticks) and used 5 since; pid 3 exited; pid 4 is new
        let b: BTreeMap<u32, ProcPoint> = [(1, p(125, 10)), (2, p(5, 99)), (4, p(9, 40))].into();
        assert_eq!(group_delta(&a, &b), (25 + 5 + 9, 2));
        // falsification: a restart is never a negative or a huge (wrapped) delta
        let c: BTreeMap<u32, ProcPoint> = [(1, p(3, 11))].into();
        assert_eq!(group_delta(&a, &c).0, 3);
    }

    #[test]
    fn p40_a_zombie_sample_is_not_live() {
        // the defect the first local run showed: an exited child's sample (no threads, no RSS) must never be kept
        assert!(!ChildPoint::default().is_live());
        let mut p = ChildPoint {
            rss_kib: 4_096,
            ..ChildPoint::default()
        };
        assert!(!p.is_live(), "no threads");
        p.roles.insert("tel-wire", 7);
        assert!(p.is_live());
        p.rss_kib = 0;
        assert!(!p.is_live(), "no memory");
    }

    #[test]
    fn p40_cores_and_ceiling_verdicts() {
        assert!((cores(100, 100, 1.0) - 1.0).abs() < 1e-9);
        assert!((cores(50, 100, 10.0) - 0.05).abs() < 1e-9);
        assert_eq!(cores(10, 0, 1.0), 0.0);
        // a 60 s card window at CLK_TCK 100: one tick is 1/6000 of a core, well below every ceiling
        let card = cores(1, 100, 60.0);
        assert_eq!(verdict(0.009, CEIL_SAMPLER_CORES, card), "within");
        assert_eq!(verdict(0.0, CEIL_SAMPLER_CORES, card), "within");
        // a planted breach is reported as one
        assert_eq!(verdict(0.02, CEIL_SAMPLER_CORES, card), "breach");
        assert_eq!(verdict(0.049, CEIL_COLLECTOR_CORES, card), "within");
        // 0.0499 + one tick (0.000167) passes the ceiling: not proven within
        assert_eq!(verdict(0.0499, CEIL_COLLECTOR_CORES, card), "unresolved");
        // at the ceiling the floored figure may hide up to one more tick: not proven within
        assert_eq!(verdict(0.05, CEIL_COLLECTOR_CORES, card), "unresolved");
        // a 0.5 s window at CLK_TCK 100: one tick (0.02 core) is above the sampler ceiling, so zero ticks proves nothing
        let coarse = cores(1, 100, 0.5);
        assert_eq!(verdict(0.0, CEIL_SAMPLER_CORES, coarse), "unresolved");
        // zero ticks bound the true figure strictly below one tick, so a tick equal to the ceiling still proves within
        assert_eq!(
            verdict(0.0, CEIL_SAMPLER_CORES, cores(1, 100, 1.0)),
            "within"
        );
        assert_eq!(verdict(0.02, CEIL_SAMPLER_CORES, coarse), "breach");
    }

    #[test]
    fn p40_arguments_are_bounded_and_run_is_literal() {
        assert!(parse_args(&s(&["--observe-seconds", "60"])).is_ok());
        let r = parse_args(&s(&["--run", RUN, "--producers", "64", "--seconds", "60"])).unwrap();
        assert_eq!(r.run, Some((64, 60)));
        for bad in [
            s(&["--run", "/bin/sh"]),
            s(&["--run", RUN, "--producers", "65"]),
            s(&["--observe-seconds", "60", "--run", RUN]),
            s(&[]),
            s(&["--observe-seconds", "5"]),
            s(&["--observe-seconds", "60", "--evil", "1"]),
        ] {
            assert!(parse_args(&bad).is_err(), "{bad:?}");
        }
    }

    fn tp(role: &'static str, ticks: u64, ctx: u64) -> ThreadPoint {
        ThreadPoint { role, ticks, ctx }
    }

    #[test]
    fn p40_ledger_keeps_exited_threads_and_refuses_missing_roles() {
        let first = BTreeMap::from([
            (10, tp("other", 5, 1)),
            (11, tp("tel-prod", 40, 9)),
            (12, tp("tel-sampler", 3, 30)),
            (13, tp("tel-collector", 2, 20)),
            (14, tp("tel-wire", 7, 70)),
        ]);
        let mut l = ThreadLedger::default();
        l.merge(&first);
        assert_eq!(l.missing_role(), None, "every stage was seen");
        // the last sample comes after the sampler thread exited: its ticks are kept, not lost to a vacuous zero
        let last = BTreeMap::from([
            (10, tp("other", 6, 1)),
            (11, tp("tel-prod", 50, 12)),
            (13, tp("tel-collector", 4, 25)),
            (14, tp("tel-wire", 9, 80)),
        ]);
        l.merge(&last);
        let r = l.role_ticks();
        assert_eq!(r.get("tel-sampler"), Some(&3));
        assert_eq!(r.get("tel-prod"), Some(&50));
        assert_eq!(r.get("tel-wire"), Some(&9));
        assert_eq!(l.ctx_switches(), 1 + 12 + 30 + 25 + 80);
        // per-stage wakeups keep the exited sampler's count too
        let rc = l.role_ctx();
        assert_eq!(rc.get("tel-sampler"), Some(&30));
        assert_eq!(rc.get("tel-wire"), Some(&80));
        // an older prototype build with unnamed threads: every stage would read 0 and the ceilings "within", so the
        // run is NO DATA instead
        let mut unnamed = ThreadLedger::default();
        unnamed.merge(&BTreeMap::from([
            (10, tp("other", 90, 5)),
            (11, tp("other", 9, 5)),
        ]));
        assert_eq!(unnamed.missing_role(), Some("tel-prod"));
        let mut no_wire = ThreadLedger::default();
        no_wire.merge(&BTreeMap::from([
            (11, tp("tel-prod", 1, 0)),
            (12, tp("tel-sampler", 1, 0)),
            (13, tp("tel-collector", 1, 0)),
        ]));
        assert_eq!(no_wire.missing_role(), Some("tel-wire"));
    }
}
