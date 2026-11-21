//! `card-guard`: the card-side run wrapper of WP-M0-03 task 3 (M0 plan §6.5; operator decision, 1 November 2026
//! (D25)). Test tooling, built off card for aarch64 and copied to the run's scratch directory; never a product
//! binary.
//!
//! `card-guard run --def <run.json>` spawns the workload in its own process group and samples once per second.
//! Thermal run control is throttle-only (D25), amended by the critical rule (operator decision, 5 November 2026
//! (D40); SEAM-19 INV-DEP-68): temperatures are recorded, a throttle signal pulls the run back (label `throttled`), and
//! on a card a reading within `thermal_margin_c` of a sensor's own critical threshold, or its crit alarm, kills the
//! workload's group at once (`Aborted` `thermal-abort`, NoData) and leaves a re-entry marker that only
//! `card-guard thermal-clear` lifts, after every watched sensor stayed below its warning point for 10 min. NVMe loss or reset, mlx5 fatal errors, the F32 memory/disk/service triggers, a source stale for
//! more than 2 s, a missed heartbeat on stdin and the definition's maximum duration stop the run. The process group
//! is killed with a syscall (no exec, V09) before any unit is stopped. `result.json` and `samples.jsonl` go to the
//! scratch directory; the result is also printed on stdout.
//!
//! `card-guard probe --def <run.json>` prints the card-side pre/post health probes (SEAM-01 §3.20 `ProbeRecord`).
//! `card-guard thermal-clear --def <run.json>` waits out D40's re-entry and removes the marker (exit 0 when cleared).
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

mod sys;

use nv_stx_testkit::evidence::{ProbeRecord, ProbeResult};
use nv_stx_testkit::guard::{
    self, EndReason, GUARD_RESULT, GuardProfile, GuardResult, KlogClass, NvmeThermal, OnThrottle,
    RunDefinition, Sample, THERMAL_ABORT, ThermalClearResult, ThermalRecord, ThermalSensorPlan,
    ThermalTrip,
};
use rustix::process::{Pid, Signal};
use std::collections::BTreeMap;
#[cfg(test)]
use std::io::Read;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use sys::Root;

/// Commands and filesystem root the guard uses; the defaults are the card's.
#[derive(Debug, Clone)]
struct Env {
    root: Root,
    journalctl: Vec<String>,
    nvme_loop: Vec<String>,
    devlink: Vec<String>,
    systemctl_show: Vec<String>,
    /// `systemctl show -p` [`guard::IP_ACCOUNTING_PROPERTIES`]; one unit is appended per call.
    systemctl_ip: Vec<String>,
    systemctl_stop: Vec<String>,
    lock_memory: bool,
    /// Where the D40 thermal-abort marker lives across runs (`thermal-abort.json`): `$HOME/.local/state/nv-stx-card-guard`
    /// on the card, `<fixture root>/state/nv-stx-card-guard` in a fixture run.
    thermal_state: PathBuf,
    /// Holds the reader's first sweep back: zero except in a test.
    reader_first_delay: Duration,
    /// The post-loop bound on each stop unit's `systemctl stop`: [`POST_UNIT_STOP`] except in a test.
    unit_stop_limit: Duration,
}

/// The D40 re-entry marker's file name in [`Env::thermal_state`].
const THERMAL_MARKER: &str = "thermal-abort.json";
/// The start-time write probe's file name in [`Env::thermal_state`] (written, then removed).
const THERMAL_PROBE: &str = "write-probe";

/// One IP accounting reading per unit (one `systemctl show` call each, so no block is attributed to another unit). A
/// failed call is `unreadable:systemctl`, never a guard abort: the counters are a measurement, not a guard source.
fn ip_readings(env: &Env, units: &[String]) -> Vec<guard::IpSample> {
    units
        .iter()
        .map(|u| {
            match capture_bounded(&env.systemctl_ip, std::slice::from_ref(u), IP_CAPTURE_LIMIT) {
                Some(out) => guard::parse_ip_sample(&out),
                None => guard::IpSample::Unavailable {
                    reason: "unreadable:systemctl".into(),
                },
            }
        })
        .collect()
}

/// The privileged smart-log loop on `dev`: `card-guard` cannot signal a root process, so the loop ends itself when
/// the guard's read end of its stdout closes (the next write fails). `dev` is `/dev/nvme0` on a card, or a validated
/// `/dev/nvme<N>n<M>` guard device on a host (no shell metacharacters can reach the string).
fn nvme_loop(dev: &str) -> String {
    format!("while :; do nvme smart-log -o json {dev} || exit 3; echo -- || exit 4; sleep 1; done")
}

/// The smart-log device of a definition: `nvme0` on a card, the guard device on a host.
fn smart_device(def: &RunDefinition) -> String {
    match def.guard_profile {
        GuardProfile::Card => "/dev/nvme0".into(),
        GuardProfile::Host => def.guard_device.clone().unwrap_or_default(),
    }
}

/// The definition's guard device is present: `nvme0` on a card, the configured device on a host.
fn guard_device_ok(def: &RunDefinition, r: &Root) -> bool {
    match def.guard_profile {
        GuardProfile::Card => sys::nvme0_present(r),
        GuardProfile::Host => def
            .guard_device
            .as_deref()
            .and_then(guard::nvme_namespace)
            .is_some_and(|(_, n)| sys::guard_device_present(r, &n)),
    }
}

/// The abort trigger when the guard device is missing.
fn device_missing_trigger(def: &RunDefinition) -> &'static str {
    match def.guard_profile {
        GuardProfile::Card => "nvme0-missing",
        GuardProfile::Host => "guard-device-missing",
    }
}

fn strs(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_owned()).collect()
}

impl Env {
    /// The card's commands, or the host profile's: the same sources with no `devlink` (SEAM-19 §3.28.3).
    // SEAM-19 INV-DEP-59: the card environment is unchanged; the host one only drops devlink and moves the device.
    fn for_def(def: &RunDefinition) -> Self {
        let mut env = Env::card(def);
        if def.guard_profile == GuardProfile::Host {
            env.devlink = Vec::new();
        }
        env
    }

    fn card(def: &RunDefinition) -> Self {
        Env {
            root: Root(PathBuf::from(def.fixture_root.as_deref().unwrap_or("/"))),
            journalctl: strs(&[
                "journalctl",
                "-k",
                "-f",
                "-n",
                "0",
                "-o",
                "cat",
                "--no-pager",
            ]),
            nvme_loop: vec![
                "sudo".into(),
                "-n".into(),
                "sh".into(),
                "-c".into(),
                nvme_loop(&smart_device(def)),
            ],
            devlink: strs(&["devlink", "-j", "health", "show"]),
            systemctl_show: strs(&["systemctl", "show", "-p", "NRestarts,ActiveEnterTimestamp"]),
            systemctl_ip: strs(&["systemctl", "show", "-p", guard::IP_ACCOUNTING_PROPERTIES]),
            systemctl_stop: strs(&["sudo", "-n", "systemctl", "stop"]),
            lock_memory: true,
            thermal_state: match def.fixture_root.as_deref() {
                Some(f) => Path::new(f).join("state/nv-stx-card-guard"),
                None => Path::new(&std::env::var("HOME").unwrap_or_else(|_| "/nonexistent".into()))
                    .join(".local/state/nv-stx-card-guard"),
            },
            reader_first_delay: Duration::ZERO,
            unit_stop_limit: POST_UNIT_STOP,
        }
    }
}

enum Ev {
    Klog(String),
    KlogEnded,
    Smart(Option<NvmeThermal>),
    SmartEnded,
    Heartbeat,
    HeartbeatEof,
}

/// Kills and reaps the kernel-log reader. Every end of a run calls it, the early returns included, so no `journalctl
/// -f` (or a fixture's stand-in) outlives the guard.
fn end_kernel_log(klog: &mut Option<Child>) {
    if let Some(mut k) = klog.take() {
        let _ = k.kill();
        let _ = k.wait();
    }
}

fn spawn_piped(cmd: &[String]) -> Option<Child> {
    let (prog, args) = cmd.split_first()?;
    Command::new(prog)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()
}

/// The bound on one guard capture (`devlink`, `systemctl show`; nv-stx's L2 on #703, SEAM-19 0.49: "Kill it after about
/// 2 s"). A capture still running at the bound is killed and counts as unreadable.
const CAPTURE_LIMIT: Duration = Duration::from_secs(2);
/// The bound on one IP accounting reading (`systemctl show -p IP…`, SEAM-19 INV-DEP-67): a measurement, not a guard
/// source, so it is not held to the 2 s source rule, only kept from outliving card-guard.
const IP_CAPTURE_LIMIT: Duration = Duration::from_secs(10);

/// The in-flight capture of a [`CaptureReader`]: `(stopped, pgid)`. A capture is spawned only under this lock and only
/// while `stopped` is unset, and its pgid is cleared under it once the child is reaped, so the reader's `Drop` (which
/// sets `stopped` and kills the recorded group under the same lock) never signals a reaped, possibly reused, pgid
/// (#703 follow-up plan R2).
type Inflight = Arc<Mutex<(bool, Option<i32>)>>;

/// [`capture_in`] with no reader slot.
fn capture_bounded(cmd: &[String], extra: &[String], limit: Duration) -> Option<String> {
    capture_in(cmd, extra, limit, None)
}

/// Runs `cmd extra…` in its own process group with stdout read on a helper thread, and returns its stdout when it
/// exits 0 within `limit`. At the bound the whole group is killed (SIGKILL) and the child reaped: `None`, as for a
/// failed or unreadable capture (SEAM-19 0.49, L2). With `slot`, the spawn and every reap run under its lock.
fn capture_in(
    cmd: &[String],
    extra: &[String],
    limit: Duration,
    slot: Option<&Inflight>,
) -> Option<String> {
    let (prog, args) = cmd.split_first()?;
    let mut c = Command::new(prog);
    c.args(args)
        .args(extra)
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = match slot {
        Some(s) => {
            let mut g = s.lock().ok()?;
            if g.0 {
                return None;
            }
            let child = c.spawn().ok()?;
            g.1 = i32::try_from(child.id()).ok();
            child
        }
        None => c.spawn().ok()?,
    };
    let pgid = Pid::from_child(&child);
    let out = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        if let Some(mut o) = out {
            let _ = std::io::Read::read_to_end(&mut o, &mut buf);
        }
        buf
    });
    // One reap, under the slot's lock when there is one (R2): `try_wait` that clears the slot when the child is gone.
    let reap = |child: &mut Child, kill: bool| -> Option<std::process::ExitStatus> {
        let mut g = slot.and_then(|s| s.lock().ok());
        if kill {
            // SEAM-19 INV-DEP-68: (L2, 0.49) the bound: the whole group, so no `devlink` child outlives it.
            let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
        }
        let st = if kill {
            child.wait().ok()
        } else {
            child.try_wait().ok().flatten()
        };
        if (kill || st.is_some())
            && let Some(g) = g.as_mut()
        {
            g.1 = None;
        }
        st
    };
    let t = Instant::now();
    let status = loop {
        if let Some(st) = reap(&mut child, false) {
            break st;
        }
        if t.elapsed() >= limit {
            let _ = reap(&mut child, true);
            return None;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The output, within what is left of the bound (a pipe held open past the leader's exit is unreadable, and the
    // helper thread is left behind).
    while !reader.is_finished() {
        if t.elapsed() >= limit {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let buf = reader.join().ok()?;
    status
        .success()
        .then(|| String::from_utf8_lossy(&buf).into_owned())
}

/// Kernel-log reader: one event per line, `KlogEnded` when journalctl exits.
fn klog_thread(child: &mut Child, tx: Sender<Ev>, stop: Arc<AtomicBool>) {
    let Some(out) = child.stdout.take() else {
        let _ = tx.send(Ev::KlogEnded);
        return;
    };
    std::thread::spawn(move || {
        for line in BufReader::new(out).lines() {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            match line {
                Ok(l) => {
                    if tx.send(Ev::Klog(l)).is_err() {
                        return;
                    }
                }
                Err(_) => break,
            }
        }
        if !stop.load(Ordering::SeqCst) {
            let _ = tx.send(Ev::KlogEnded);
        }
    });
}

/// Smart-log reader. On `stop` it returns and drops the pipe, so the privileged loop's next write fails and it exits.
fn smart_thread(child: &mut Child, tx: Sender<Ev>, stop: Arc<AtomicBool>) {
    let Some(out) = child.stdout.take() else {
        let _ = tx.send(Ev::SmartEnded);
        return;
    };
    std::thread::spawn(move || {
        let mut r = BufReader::new(out);
        let mut buf = String::new();
        loop {
            if stop.load(Ordering::SeqCst) {
                return;
            }
            let mut line = String::new();
            match r.read_line(&mut line) {
                Ok(0) | Err(_) => break,
                Ok(_) => buf.push_str(&line),
            }
            while let Some(doc) = sys::take_smart_doc(&mut buf) {
                if tx.send(Ev::Smart(doc)).is_err() {
                    return;
                }
            }
        }
        if !stop.load(Ordering::SeqCst) {
            let _ = tx.send(Ev::SmartEnded);
        }
    });
}

fn heartbeat_thread(hb: Box<dyn BufRead + Send>, tx: Sender<Ev>) {
    std::thread::spawn(move || {
        for line in hb.lines() {
            if line.is_err() || tx.send(Ev::Heartbeat).is_err() {
                break;
            }
        }
        let _ = tx.send(Ev::HeartbeatEof);
    });
}

/// A D25 throttle signal. `Stop` pulls the run back; `Label` records the first occurrence of each trigger and keeps
/// going, so a functional CT keeps its outcome and the run is only excluded from statistics.
fn on_signal(
    mode: OnThrottle,
    seen: &mut Vec<String>,
    trigger: String,
    source: &str,
) -> Option<EndReason> {
    match mode {
        OnThrottle::Stop => Some(EndReason::PulledBack {
            trigger,
            source: source.to_owned(),
        }),
        OnThrottle::Label => {
            let k = format!("{trigger}@{source}");
            if !seen.contains(&k) {
                seen.push(k);
            }
            None
        }
    }
}

fn group_alive(pgid: Pid) -> bool {
    !sys::group_members(pgid.as_raw_pid()).is_empty()
}

/// SIGTERM to the group, wait `grace`, SIGKILL; syscalls only, no exec (V09). Returns the survivors. `escalate` is
/// asked every 50 ms of the grace: `true` (D40 watch: a trip or a stale sensor during the grace, #703 SEC LOW-2) sends
/// SIGKILL at once.
fn stop_group_watched(
    child: &mut Child,
    pgid: Pid,
    grace: Duration,
    escalate: &mut dyn FnMut() -> bool,
) -> Vec<u32> {
    let _ = rustix::process::kill_process_group(pgid, Signal::TERM);
    let wait = |d: Duration, child: &mut Child, escalate: &mut dyn FnMut() -> bool| {
        let t = Instant::now();
        while t.elapsed() < d {
            let _ = child.try_wait();
            if !group_alive(pgid) {
                return true;
            }
            if escalate() {
                return false;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        false
    };
    if !wait(grace, child, escalate) {
        let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
        wait(Duration::from_secs(2), child, &mut || false);
    }
    let _ = child.try_wait();
    sys::group_members(pgid.as_raw_pid())
}

fn write_atomic(dir: &Path, name: &str, body: &str) -> std::io::Result<()> {
    let tmp = dir.join(format!(".{name}.tmp"));
    let mut f = std::fs::File::create(&tmp)?;
    f.write_all(body.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, dir.join(name))?;
    // #703 LOW-4: the rename is durable only once the directory is (the D40 re-entry marker must survive a crash).
    std::fs::File::open(dir)?.sync_all()
}

struct Watch {
    last_ok: f64,
}

/// SEAM-19 INV-DEP-68 (#703 review HIGH): the temperature sensors are read off the control loop, so a sysfs read that
/// is slow or never returns cannot stop the loop from judging staleness, the heartbeat, the maximum duration and every
/// abort. The thread sweeps every sensor (`sys::sweep`, each input read once and stamped with the start of its read),
/// publishes the sweep, and sleeps 250 ms. It is never joined: a thread wedged in a read is left behind at exit.
struct ThermalReader {
    latest: Arc<Mutex<Option<sys::Sweep>>>,
    stop: Arc<AtomicBool>,
    max_sweep_us: Arc<AtomicU64>,
    /// Per sensor, when the latest good read that ended a stretch of more than 2 s without one was published (#703
    /// round-6 SEC LOW-1). The reader sees every sweep, so a stretch that ended while the main thread was not looking
    /// (inside one slow loop pass, the SIGKILL wait, the IP readings) is still seen; the main thread's own view would
    /// also count its own pauses. Since SEAM-19 0.49 (L4) every stretch recorded since the reader's start counts.
    /// The stretch is measured as the main thread's rule sees it (round-7 GAPS F1): from the previous good read's start
    /// to the publication of the next one, so a read that starts in time but completes late, or a sweep published
    /// late, counts too.
    recovered: Arc<Mutex<BTreeMap<String, f64>>>,
    /// The reader's start (seconds from `t0`, taken before its thread starts): the freshness baseline of every sensor
    /// before its first good read, for the main thread and for `recovered` alike.
    started: f64,
}

/// SEAM-19 INV-DEP-68 (#703 re-review, nv-stx MED): one capture (`devlink`, or `systemctl show` of the platform units)
/// run off the control loop, so a slow or hung capture can never delay the thermal check. One thread per kind (a slow
/// `show` must not age `devlink`). Each cycle starts 1 s after the last one started (at once when a capture took
/// longer), stamps the capture with the start of its read and publishes it only when it succeeded. The loop sets the
/// source's freshness to that stamp, so a capture outstanding, never returning or completing late ages its source
/// until `source-stale` (2 s): with one cycle a second, a capture over about 1 s fails closed. Never joined.
///
/// SEAM-19 0.49 (nv-stx's L2): each capture is bounded at [`CAPTURE_LIMIT`] (its group killed and reaped there), and
/// dropping the reader kills the capture in flight, so a hung `devlink` never outlives its bound or card-guard.
struct CaptureReader {
    latest: Arc<Mutex<Option<(String, f64)>>>,
    stop: Arc<AtomicBool>,
    max_us: Arc<AtomicU64>,
    inflight: Inflight,
}

impl CaptureReader {
    fn spawn(cmd: Vec<String>, extra: Vec<String>, t0: Instant) -> CaptureReader {
        let latest = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let max_us = Arc::new(AtomicU64::new(0));
        let inflight: Inflight = Arc::new(Mutex::new((false, None)));
        let (l, s, m, inf) = (
            latest.clone(),
            stop.clone(),
            max_us.clone(),
            inflight.clone(),
        );
        std::thread::spawn(move || {
            while !s.load(Ordering::SeqCst) {
                let began = Instant::now();
                let at = t0.elapsed().as_secs_f64();
                let out = capture_in(&cmd, &extra, CAPTURE_LIMIT, Some(&inf));
                let took = u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
                if let Some(o) = out {
                    m.fetch_max(took, Ordering::SeqCst);
                    if let Ok(mut g) = l.lock() {
                        *g = Some((o, at));
                    }
                }
                std::thread::sleep(Duration::from_secs(1).saturating_sub(began.elapsed()));
            }
        });
        CaptureReader {
            latest,
            stop,
            max_us,
            inflight,
        }
    }

    /// The last successful capture and the start of its read (`t0` seconds), if newer than `seen`.
    fn newer(&self, seen: f64) -> Option<(String, f64)> {
        self.latest
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .filter(|(_, at)| *at > seen)
    }

    /// The longest successful capture so far, in seconds.
    fn max_s(&self) -> Option<f64> {
        let us = self.max_us.load(Ordering::SeqCst);
        (us > 0).then(|| us as f64 / 1e6)
    }
}

impl Drop for CaptureReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        // SEAM-19 INV-DEP-68: (L2, 0.49) no capture child outlives the loop that dropped its reader. Under the slot's
        // lock: no new capture spawns after this, and a recorded pgid is never one already reaped (R2); the reader's
        // thread still reaps the killed child, so no zombie keeps it.
        if let Ok(mut g) = self.inflight.lock() {
            g.0 = true;
            if let Some(pgid) = g.1.and_then(Pid::from_raw) {
                let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
            }
        }
    }
}

impl ThermalReader {
    /// `first_delay` holds the first sweep back (zero on the card; a test uses it to make the first tick come before
    /// the first sweep, #703 check-gaps 42).
    fn spawn(root: Root, t0: Instant, first_delay: Duration) -> ThermalReader {
        let latest = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let max_sweep_us = Arc::new(AtomicU64::new(0));
        let recovered = Arc::new(Mutex::new(BTreeMap::new()));
        let started = t0.elapsed().as_secs_f64();
        let (l, s, m, rc) = (
            latest.clone(),
            stop.clone(),
            max_sweep_us.clone(),
            recovered.clone(),
        );
        std::thread::spawn(move || {
            std::thread::sleep(first_delay);
            // The start of each sensor's latest good read seen by this thread; before its first, the reader's start.
            let mut good: BTreeMap<String, f64> = BTreeMap::new();
            while !s.load(Ordering::SeqCst) {
                let began = Instant::now();
                let sw = sys::sweep(&root, &|| t0.elapsed().as_secs_f64());
                let took = u64::try_from(began.elapsed().as_micros()).unwrap_or(u64::MAX);
                m.fetch_max(took, Ordering::SeqCst);
                // This sweep's publication: the main thread first sees its readings now.
                let published = t0.elapsed().as_secs_f64();
                for (rdg, at) in &sw.readings {
                    if rdg.input_mc.is_none() {
                        continue;
                    }
                    let prev = good.get(&rdg.key).copied().unwrap_or(started);
                    if guard::stale(prev, published)
                        && let Ok(mut g) = rc.lock()
                    {
                        g.insert(rdg.key.clone(), published);
                    }
                    good.insert(rdg.key.clone(), prev.max(*at));
                }
                if let Ok(mut g) = l.lock() {
                    *g = Some(sw);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        });
        ThermalReader {
            latest,
            stop,
            max_sweep_us,
            recovered,
            started,
        }
    }

    /// Whether one of `keys` came back after more than 2 s without a good read, with the good read published after
    /// `since` (seconds from `t0`; the run passes the reader's start, SEAM-19 0.49 L4). An unreadable record counts as
    /// yes (fail closed).
    fn recovered_after<'a>(&self, mut keys: impl Iterator<Item = &'a String>, since: f64) -> bool {
        match self.recovered.lock() {
            Ok(g) => keys.any(|k| g.get(k).is_some_and(|at| *at > since)),
            Err(_) => true,
        }
    }

    /// The longest completed sweep so far, in seconds (`None` before the first one).
    fn max_sweep_s(&self) -> Option<f64> {
        let us = self.max_sweep_us.load(Ordering::SeqCst);
        (us > 0).then(|| us as f64 / 1e6)
    }

    /// The last completed sweep (`None` before the first one completes).
    fn latest(&self) -> Option<sys::Sweep> {
        self.latest.lock().ok().and_then(|g| g.clone())
    }
}

impl Drop for ThermalReader {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// The readings of a sweep, after moving each watched sensor's freshness (`good_at`) forward to the start of the read
/// that gave it a value (#703 review HIGH): a read still outstanding, or one without a value, never moves it.
fn refresh(
    good_at: &mut BTreeMap<String, f64>,
    readings: Vec<(guard::ThermalReading, f64)>,
) -> Vec<guard::ThermalReading> {
    for (rdg, at) in &readings {
        if rdg.input_mc.is_some()
            && let Some(g) = good_at.get_mut(&rdg.key)
            && *at > *g
        {
            *g = *at;
        }
    }
    readings.into_iter().map(|(rdg, _)| rdg).collect()
}

/// The run's thermal statistics (hottest reading, smallest headroom) and the sample's thermal fields, from one pass's
/// readings (per tick, and once more on a trip).
fn thermal_stats(
    plan: &[ThermalSensorPlan],
    rd: &[guard::ThermalReading],
    rec: Option<&mut ThermalRecord>,
    s: &mut Sample,
) {
    let (hot, head) = guard::thermal_headroom(plan, rd);
    if let Some(rec) = rec {
        if let Some((k, v)) = &hot
            && rec.max_mc.is_none_or(|m| *v > m)
        {
            rec.max_mc = Some(*v);
            rec.hottest = Some(k.clone());
        }
        if let Some(h) = head {
            rec.min_headroom_mc = Some(rec.min_headroom_mc.map_or(h, |m| m.min(h)));
        }
    }
    s.thermal_max_mc = hot.as_ref().map(|h| h.1);
    s.thermal_hottest = hot.map(|h| h.0);
    s.thermal_headroom_mc = head;
}

/// Runs `cmd unit` with a bound (#703 SEC MED-1: the dead man's stop units must not hang it in turn): `stopped`,
/// `failed:<status>`, `timeout` (the command killed) or `not-run`.
/// `watch` runs at every poll (the post-loop phase keeps judging the temperatures while a unit stops). A `timeout` kills
/// only the stop command (`sudo`), so it means "not confirmed stopped": after the loop, [`confirm_stopped`] reads the
/// unit, and a `Completed` end with a unit still unconfirmed becomes `unit-stop-unconfirmed` (SEAM-19 0.49, L1).
fn run_unit_cmd(cmd: &[String], unit: &str, limit: Duration, watch: &mut dyn FnMut()) -> String {
    let Some((p, a)) = cmd.split_first() else {
        return "not-run".to_owned();
    };
    let Ok(mut c) = Command::new(p)
        .args(a)
        .arg(unit)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
    else {
        return "not-run".to_owned();
    };
    let t = Instant::now();
    loop {
        match c.try_wait() {
            Ok(Some(s)) if s.success() => return "stopped".to_owned(),
            Ok(Some(s)) => return format!("failed:{s}"),
            Ok(None) if t.elapsed() < limit => {
                watch();
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => {
                let _ = c.kill();
                let _ = c.wait();
                return "timeout".to_owned();
            }
        }
    }
}

/// The end trigger of a `Completed` run with a stop unit not confirmed stopped (source `units`; SEAM-19 0.49, L1).
const UNIT_STOP_UNCONFIRMED: &str = "unit-stop-unconfirmed";

/// Confirms a stop unit whose `systemctl stop` did not report `stopped` (SEAM-19 0.49, nv-stx's L1, "not confirmed
/// stopped"): one unprivileged `systemctl show -p LoadState,ActiveState <unit>`, bounded at [`CAPTURE_LIMIT`].
/// `LoadState=not-found` is `stopped:not-loaded` (a transient unit already collected: `systemctl stop` then exits 5),
/// `ActiveState=inactive` or `failed` is `stopped:inactive`. Anything else, or an unreadable show, keeps `value`.
fn confirm_stopped(env: &Env, unit: &str, value: String) -> String {
    if value == "stopped" {
        return value;
    }
    let extra = [
        "-p".to_owned(),
        "LoadState,ActiveState".to_owned(),
        unit.to_owned(),
    ];
    let Some(out) = capture_bounded(&env.systemctl_show, &extra, CAPTURE_LIMIT) else {
        return value;
    };
    let prop = |k: &str| {
        out.lines()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
            .map(str::trim)
    };
    match (prop("LoadState"), prop("ActiveState")) {
        (Some("not-found"), _) => "stopped:not-loaded".to_owned(),
        (_, Some("inactive" | "failed")) => "stopped:inactive".to_owned(),
        _ => value,
    }
}

/// The marker's directory, created if absent, with the parent of every directory it created synced so the new path
/// survives a crash (#703 re-review INFO, round-5 gates; `write_atomic` syncs the directory itself after the rename).
fn state_dir(env: &Env) -> std::io::Result<()> {
    if env.thermal_state.is_dir() {
        return Ok(());
    }
    // The directories this call creates, deepest first: every ancestor that does not exist yet.
    let created: Vec<&std::path::Path> = env
        .thermal_state
        .ancestors()
        .take_while(|a| !a.as_os_str().is_empty() && !a.exists())
        .collect();
    std::fs::create_dir_all(&env.thermal_state)?;
    for d in created {
        if let Some(p) = d.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::File::open(p)?.sync_all()?;
        }
    }
    Ok(())
}

/// The re-entry hold after a `guard-stalled` end (#703 CYW A2): the temperatures went unjudged for up to
/// GUARD_STALL_MS with a live workload, so the next run waits for `thermal-clear` as after a trip.
fn mark_stalled(env: &Env, run_id: &str, t_s: f64) -> std::io::Result<()> {
    state_dir(env)?;
    let body =
        serde_json::json!({ "run_id": run_id, "stalled": GUARD_STALLED, "t_s": t_s }).to_string();
    write_atomic(&env.thermal_state, THERMAL_MARKER, &body)
}

/// SEAM-19 INV-DEP-68 (#703 review HIGH): a control-loop pass that has not completed for this long (a `devlink` or
/// `systemctl show` capture that never returns, a sysfs read of the pressure, cooling, cpufreq or data-disk sources)
/// ends the run `guard-stalled`: the dead man kills the workload's group, writes and reports the result. It is armed
/// for the loop only; the post-loop phase (grace, stop units, sampler wait) is bounded by the runner's outer cut.
const GUARD_STALL_MS: u64 = 5_000;
/// The `Aborted` trigger of the dead man (source `card-guard`).
const GUARD_STALLED: &str = "guard-stalled";
/// The dead man's bound on each stop unit's `systemctl stop`.
const DEAD_MAN_UNIT_STOP: Duration = Duration::from_secs(10);
/// The post-loop bound on each stop unit's `systemctl stop` (#703 re-review LOW), under the runner's
/// `RUNNER_STOP_UNIT_S` (30 s) per unit.
const POST_UNIT_STOP: Duration = Duration::from_secs(25);

/// Production delivery of a dead man's result: the result line on stdout, then exit, since the control loop is wedged
/// and will never print it. A test build keeps the process (the wedged loop then returns the same end).
fn stall_exit(r: GuardResult) {
    if let Ok(s) = serde_json::to_string(&r) {
        println!("{s}");
    }
    let _ = std::io::stdout().flush();
    // card-guard is a test tool, not a service (clippy.toml's rule is "services exit through nv-stx-runtime"): its
    // control loop is wedged and will never return to `main`, so the process ends here, after the result line.
    #[cfg(not(test))]
    #[allow(clippy::disallowed_methods)]
    std::process::exit(0);
}

/// The not-run IP windows a run reports when it ends without its own readings (SEAM-19 INV-DEP-67).
fn not_run_ip(def: &RunDefinition) -> BTreeMap<String, guard::IpWindow> {
    let not_run = || guard::IpSample::Unavailable {
        reason: "not-run".into(),
    };
    def.ip_accounting_units
        .iter()
        .map(|u| (u.clone(), guard::ip_window(not_run(), not_run())))
        .collect()
}

/// The pending D40 thermal abort: `Ok(true)` when the marker exists, `Err` when its directory cannot be read (fail
/// closed: an unknown state is never "no abort pending").
fn thermal_pending(env: &Env) -> Result<bool, String> {
    match std::fs::symlink_metadata(env.thermal_state.join(THERMAL_MARKER)) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(format!("thermal-state-unreadable:{}", e.kind())),
    }
}

/// SEAM-19 INV-DEP-68: the marker directory must take a write before the workload starts. A trip whose marker cannot be
/// written would leave no re-entry hold, so an unwritable directory refuses the start (fail closed), never at trip time.
fn thermal_state_writable(env: &Env) -> Result<(), String> {
    let probe = |e: std::io::Error| format!("thermal-state-unwritable:{}", e.kind());
    state_dir(env).map_err(probe)?;
    write_atomic(&env.thermal_state, THERMAL_PROBE, "").map_err(probe)?;
    std::fs::remove_file(env.thermal_state.join(THERMAL_PROBE)).map_err(probe)
}

/// Writes the D40 re-entry marker; a fresh run refuses to start until `thermal-clear` removes it.
fn mark_thermal_abort(env: &Env, run_id: &str, trip: &ThermalTrip) -> std::io::Result<()> {
    state_dir(env)?;
    let body = serde_json::json!({ "run_id": run_id, "trip": trip }).to_string();
    write_atomic(&env.thermal_state, THERMAL_MARKER, &body)
}

/// SEAM-19 INV-DEP-68: the card's thermal plan at start (D40). Every sensor is resolved against the rules, and the
/// start is refused when a pending thermal abort exists, a watched sensor has no critical threshold or no reading, or a
/// reading is already at its cut. The applied plan is recorded in `rec` in every case it could be built.
fn thermal_start(
    def: &RunDefinition,
    env: &Env,
    rec: &mut Option<ThermalRecord>,
) -> Result<Vec<ThermalSensorPlan>, EndReason> {
    let failed = |reason: String| EndReason::StartFailed { reason };
    match thermal_pending(env) {
        Ok(false) => {}
        Ok(true) => return Err(failed("thermal-reentry-pending".into())),
        Err(e) => return Err(failed(e)),
    }
    thermal_state_writable(env).map_err(failed)?;
    let Some(margin_c) = def.thermal_margin_c else {
        return Err(failed("thermal_margin_c missing".into()));
    };
    let rd = sys::thermal_readings(&env.root);
    let plan = guard::resolve_thermal(&rd, &def.thermal_rules, &def.thermal_required, margin_c)
        .map_err(|e| failed(e.join("; ")))?;
    let (hot, head) = guard::thermal_headroom(&plan, &rd);
    *rec = Some(ThermalRecord {
        margin_c,
        sensors: plan.clone(),
        max_mc: hot.as_ref().map(|h| h.1),
        hottest: hot.map(|h| h.0),
        min_headroom_mc: head,
        max_sweep_s: None,
        trip: None,
    });
    if !guard::thermal_unread(&plan, &rd).is_empty() {
        return Err(EndReason::Aborted {
            trigger: "source-unreadable".into(),
            source: "temperatures".into(),
        });
    }
    if let Some(t) = guard::thermal_trip(&plan, &rd, 0.0) {
        return Err(failed(format!("thermal-at-start:{}", t.sensor)));
    }
    Ok(plan)
}

/// The D32 critical-composite-time abort as a D40 trip (the drive's own CCTEMP is the threshold).
fn nvme_crit_time_trip(plan: &[ThermalSensorPlan], t_s: f64) -> ThermalTrip {
    let p = plan.iter().find(|p| p.key == "nvme:nvme0:Composite");
    ThermalTrip {
        trigger: "nvme-critical-composite-time".into(),
        sensor: "nvme:nvme0:Composite".into(),
        reading_mc: None,
        crit_mc: p.and_then(|p| p.crit_mc).unwrap_or_default(),
        cut_mc: p.and_then(|p| p.cut_mc).unwrap_or_default(),
        t_s,
    }
}

/// Runs one guarded workload. `hb` is the heartbeat stream (stdin on the card).
fn run(def: &RunDefinition, env: &Env, hb: Box<dyn BufRead + Send>) -> GuardResult {
    run_with(def, env, hb, Arc::new(stall_exit))
}

/// [`run`] with the dead man's delivery injected (`on_stall` gets the `guard-stalled` result; production prints it
/// and exits).
fn run_with(
    def: &RunDefinition,
    env: &Env,
    hb: Box<dyn BufRead + Send>,
    on_stall: Arc<dyn Fn(GuardResult) + Send + Sync>,
) -> GuardResult {
    let out_dir = PathBuf::from(&def.out_dir);
    let t0 = Instant::now();
    let now = || t0.elapsed().as_secs_f64();
    let mut result = GuardResult {
        schema: GUARD_RESULT.to_owned(),
        run_id: def.run_id.clone(),
        end: EndReason::StartFailed {
            reason: String::new(),
        },
        labels: Vec::new(),
        duration_s: 0.0,
        sources: BTreeMap::new(),
        survivors: Vec::new(),
        units_stopped: BTreeMap::new(),
        memory_locked: false,
        privileged_sampler_exited: None,
        throttle_signals: Vec::new(),
        nvme_t2: None,
        nvme_warning: None,
        nvme_critical_warning: None,
        fixture_root: def.fixture_root.clone(),
        last_samples: Vec::new(),
        ip_accounting: BTreeMap::new(),
        thermal: None,
        capture_max_s: BTreeMap::new(),
    };
    let finish = |mut r: GuardResult, end: EndReason, d: f64| {
        // SEAM-19 INV-DEP-67: a run that ends before the workload ran still answers for every listed unit, with a
        // `not-run` window, so the runner can tell this NoData or harness end from a guard that lost a window.
        if r.ip_accounting.is_empty() {
            let not_run = || guard::IpSample::Unavailable {
                reason: "not-run".into(),
            };
            r.ip_accounting = def
                .ip_accounting_units
                .iter()
                .map(|u| (u.clone(), guard::ip_window(not_run(), not_run())))
                .collect();
        }
        r.labels = GuardResult::labels_for(&end, &r.throttle_signals);
        r.end = end;
        r.duration_s = d;
        if let Ok(body) = serde_json::to_string_pretty(&r) {
            let _ = std::fs::create_dir_all(&out_dir);
            let _ = write_atomic(&out_dir, "result.json", &body);
        }
        r
    };
    if let Err(e) = guard::validate_definition(def) {
        return finish(
            result,
            EndReason::StartFailed {
                reason: e.join("; "),
            },
            0.0,
        );
    }
    if std::fs::create_dir_all(&out_dir).is_err() {
        return finish(
            result,
            EndReason::StartFailed {
                reason: "cannot create out_dir".into(),
            },
            0.0,
        );
    }
    if env.lock_memory {
        let lim = rustix::process::getrlimit(rustix::process::Resource::Memlock);
        // Lock only with headroom: MCL_FUTURE under a small limit would make later allocations fail.
        if lim.current.is_none_or(|c| c >= 256 << 20) {
            result.memory_locked = rustix::mm::mlockall(
                rustix::mm::MlockAllFlags::CURRENT | rustix::mm::MlockAllFlags::FUTURE,
            )
            .is_ok();
        }
    }
    let r = &env.root;
    // Abort before the workload starts when a required device is already missing (F09 (d)).
    if !guard_device_ok(def, r) {
        return finish(
            result,
            EndReason::Aborted {
                trigger: device_missing_trigger(def).into(),
                source: "sysfs".into(),
            },
            0.0,
        );
    }
    // SEAM-19 INV-DEP-60: on a host the guard device is the data device the run writes to, and only a device
    // positively classified as instance store by its own model (read through the block device) may be one (fail closed).
    if def.guard_profile == GuardProfile::Host {
        let ns = def
            .guard_device
            .as_deref()
            .and_then(guard::nvme_namespace)
            .map(|(_, n)| n)
            .unwrap_or_default();
        let class = guard::classify_nvme_model(
            sys::nvme_model(r, &ns).as_deref(),
            &def.instance_store_models,
        );
        if class != guard::DeviceClass::InstanceStore {
            return finish(
                result,
                EndReason::StartFailed {
                    reason: format!("data-device-not-instance-store:{}", class.name()),
                },
                0.0,
            );
        }
    }
    if def.guard_profile == GuardProfile::Card
        && def.uses_data_disk
        && !sys::data_disk_present(r, def.data_nqn.as_deref().unwrap_or_default())
    {
        return finish(
            result,
            EndReason::Aborted {
                trigger: "data-disk-missing".into(),
                source: "sysfs".into(),
            },
            0.0,
        );
    }
    let Some(_) = sys::pressure(r, def.data_mount.as_deref()) else {
        return finish(
            result,
            EndReason::Aborted {
                trigger: "source-unreadable".into(),
                source: "pressure".into(),
            },
            0.0,
        );
    };
    // SEAM-19 INV-DEP-68: on a card the critical rule (operator decision, 5 November 2026 (D40)) is a required source;
    // it is resolved before any sampler or the workload starts, so a refusal leaves nothing to clean up.
    let thermal_plan = if def.guard_profile == GuardProfile::Card {
        match thermal_start(def, env, &mut result.thermal) {
            Ok(p) => Some(p),
            Err(end) => return finish(result, end, 0.0),
        }
    } else {
        None
    };
    let src = &mut result.sources;
    let cool0 = sys::cooling(r);
    src.insert(
        "cooling".into(),
        match &cool0 {
            None => "unreadable".into(),
            Some(c) if c.is_empty() => "not-exposed".into(),
            Some(c) if c.iter().all(|d| d.max == 0) => "cannot-signal".into(),
            Some(_) => "ok".into(),
        },
    );
    let mut cpu_prev = sys::cpu_times(r);
    src.insert(
        "cpufreq".into(),
        if sys::cpufreq(r, &cpu_prev, &cpu_prev).is_empty() {
            "not-exposed".into()
        } else {
            "ok".into()
        },
    );
    src.insert(
        "temperatures".into(),
        if thermal_plan.is_some() {
            "ok".into()
        } else if sys::temps(r).is_empty() {
            "not-exposed".into()
        } else {
            "ok".into()
        },
    );
    src.insert("pressure".into(), "ok".into());
    // SEAM-19 INV-DEP-59: devlink and the mlx5 fw_fatal abort are card rules; the host profile records no devlink
    // source at all (never an `ok` it did not read).
    let fw0 = if def.guard_profile == GuardProfile::Card {
        // SEAM-19 INV-DEP-68: (L2, R5, 0.49) bounded at 2 s like the loop's captures: a slower start records
        // `unreadable`, so the run can never be a Pass (fail closed).
        let fw0 = capture_bounded(&env.devlink, &[], CAPTURE_LIMIT)
            .and_then(|j| sys::devlink_fw_fatal(&j));
        src.insert(
            "devlink".into(),
            if fw0.is_some() {
                "ok".into()
            } else {
                "unreadable".into()
            },
        );
        fw0
    } else {
        None
    };
    let units0 = capture_bounded(&env.systemctl_show, &def.platform_units, CAPTURE_LIMIT)
        .and_then(|o| sys::unit_states(&o, &def.platform_units));
    src.insert(
        "units".into(),
        if units0.is_some() {
            "ok".into()
        } else {
            "unreadable".into()
        },
    );

    let (tx, rx): (Sender<Ev>, Receiver<Ev>) = channel();
    let stop = Arc::new(AtomicBool::new(false));
    let mut klog = spawn_piped(&env.journalctl);
    match &mut klog {
        Some(c) => klog_thread(c, tx.clone(), stop.clone()),
        None => {
            return finish(
                result,
                EndReason::Aborted {
                    trigger: "source-unreadable".into(),
                    source: "kernel-log".into(),
                },
                0.0,
            );
        }
    }
    result.sources.insert("kernel-log".into(), "ok".into());
    let mut smart = spawn_piped(&env.nvme_loop);
    if let Some(c) = &mut smart {
        smart_thread(c, tx.clone(), stop.clone());
    }
    // Wait up to 3 s for the first smart-log document: the throttle baseline.
    let mut smart0: Option<NvmeThermal> = None;
    // When the baseline was read: the T2 allowance is measured from here, not from workload start (up to 3 s later).
    let mut smart0_at = 0.0f64;
    let mut early = Vec::new();
    let tw = Instant::now();
    while smart.is_some() && smart0.is_none() && tw.elapsed() < Duration::from_secs(3) {
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Ev::Smart(Some(t))) => {
                smart0 = Some(t);
                smart0_at = now();
            }
            Ok(Ev::SmartEnded) => break,
            Ok(e) => early.push(e),
            Err(_) => {}
        }
    }
    // Fail closed (D25's abort "a guard source unsampled > 2 s = NoData"; retro gate of #137/#158/#175): with no
    // baseline the drive rules (T1/T2, D32, D33, D34) could not run, so the workload never starts, as for the kernel
    // log. A readable baseline makes the source required, so going stale mid-run aborts below (`source-stale`).
    let smart_required = smart0.is_some();
    // Host profile (SEAM-19 §3.28.3): a guard device with no smart-log may proceed only when the definition says so,
    // and the record then carries `nvme-smart-log-not-exposed` (no NVMe thermal rule applies). Every other case aborts.
    let smart_not_exposed =
        !smart_required && def.guard_profile == GuardProfile::Host && def.smart_log_not_exposed_ok;
    if !smart_required && !smart_not_exposed {
        result
            .sources
            .insert("nvme-smart-log".into(), "unreadable".into());
        stop.store(true, Ordering::SeqCst);
        end_kernel_log(&mut klog);
        return finish(
            result,
            EndReason::Aborted {
                trigger: "source-unreadable".into(),
                source: "nvme-smart-log".into(),
            },
            0.0,
        );
    }
    result.sources.insert(
        "nvme-smart-log".into(),
        if smart_not_exposed {
            guard::SMART_LOG_NOT_EXPOSED.into()
        } else {
            "ok".into()
        },
    );
    heartbeat_thread(hb, tx.clone());
    drop(tx);

    // D33: the critical_warning field is recorded from the baseline sample on; a drive already reporting a
    // drive-failure bit is not run on (the same abort as during the run, before the workload starts).
    if let Some(s0) = &smart0 {
        let mut cw = guard::NvmeCriticalWarning::default();
        cw.add(s0);
        result.nvme_critical_warning = Some(cw);
        if let Some(trigger) = guard::nvme_drive_failure(s0) {
            stop.store(true, Ordering::SeqCst);
            end_kernel_log(&mut klog);
            return finish(
                result,
                EndReason::Aborted {
                    trigger: trigger.into(),
                    source: "nvme-smart-log".into(),
                },
                0.0,
            );
        }
        // D34: a run never starts while the boot SSD reports over-temperature (bit 1), in either mode; the
        // runner's set waits for it to clear.
        if guard::nvme_over_temperature(s0) {
            stop.store(true, Ordering::SeqCst);
            end_kernel_log(&mut klog);
            return finish(
                result,
                EndReason::StartFailed {
                    reason: format!("{} at start", guard::BIT1_TRIGGER),
                },
                0.0,
            );
        }
    }

    // SEAM-19 INV-DEP-67: the window's first IP accounting reading, taken before the workload exists.
    let ip_start = ip_readings(env, &def.ip_accounting_units);
    // SEAM-19 INV-DEP-68: the sensors are read off the loop from here on (#703 review HIGH). Every watched sensor's
    // freshness starts at this instant (never at `thermal_start`'s read, which the smart-log baseline wait can leave
    // more than 2 s behind the first tick; #703 plan check HIGH-1).
    let reader = ThermalReader::spawn(env.root.clone(), t0, env.reader_first_delay);
    // The one baseline of both freshness views: the reader's own record counts from it too (round-8 gates, CYW HIGH-1).
    let reader_started = reader.started;
    let mut good_at: BTreeMap<String, f64> = thermal_plan
        .iter()
        .flatten()
        .filter(|p| p.action == guard::ThermalAction::Watch)
        .map(|p| (p.key.clone(), reader_started))
        .collect();
    // The workload, in its own process group.
    let spawned = def.workload.split_first().and_then(|(p, a)| {
        let so = std::fs::File::create(out_dir.join("workload.stdout")).ok()?;
        let se = std::fs::File::create(out_dir.join("workload.stderr")).ok()?;
        Command::new(p)
            .args(a)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(so)
            .stderr(se)
            .spawn()
            .ok()
    });
    let Some(mut child) = spawned else {
        stop.store(true, Ordering::SeqCst);
        end_kernel_log(&mut klog);
        return finish(
            result,
            EndReason::StartFailed {
                reason: "workload spawn failed".into(),
            },
            0.0,
        );
    };
    let pgid = Pid::from_child(&child);
    let w0 = Instant::now();
    let mut samples = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(out_dir.join("samples.jsonl"))
        .ok();
    let mut last: Vec<Sample> = Vec::new();
    let mut last_hb = 0.0f64;
    let mut smart_watch = Watch { last_ok: now() };
    let mut dev_watch = Watch { last_ok: now() };
    let mut unit_watch = Watch { last_ok: now() };
    let mut pres_watch = Watch { last_ok: now() };
    // #703 re-review (nv-stx MED): the captures run off the loop, one thread per kind, only when a baseline exists.
    let dev_reader = fw0
        .as_ref()
        .map(|_| CaptureReader::spawn(env.devlink.clone(), Vec::new(), t0));
    let unit_reader = units0
        .as_ref()
        .map(|_| CaptureReader::spawn(env.systemctl_show.clone(), def.platform_units.clone(), t0));
    let (mut dev_seen, mut unit_seen) = (f64::NEG_INFINITY, f64::NEG_INFINITY);
    let mut last_fw = Default::default();
    let mut last_units = Default::default();
    // A D40 end: the workload's group is killed at once (no SIGTERM grace) and the re-entry marker is written.
    let mut thermal_stop: Option<ThermalTrip> = None;
    let mut smart_now = smart0;
    let mut smart_now_at = smart0_at;
    let mut next_tick = 0.0f64;
    let mut pending = early;
    let mut throttle_signals: Vec<String> = Vec::new();
    // The dead man (GUARD_STALL_MS), armed here for the loop only (#703 plan check HIGH-2). Exactly one side reports
    // the end: whoever wins `claimed`. The loop claims it the moment it breaks, before the post-loop phase.
    let pass_ms = Arc::new(AtomicU64::new(0));
    let claimed = Arc::new(AtomicBool::new(false));
    // Set once the dead man has written its marker, stopped the units and reported (a test build; in production it
    // exits first). A wedged pass that comes back meanwhile waits for it (#703 gates round 2, CYW HIGH-1).
    let dead_man_done = Arc::new(AtomicBool::new(false));
    {
        let (pass_ms, claimed, on_stall) = (pass_ms.clone(), claimed.clone(), on_stall.clone());
        let (done, sweep_us) = (dead_man_done.clone(), reader.max_sweep_us.clone());
        let capture_us: Vec<(&'static str, Arc<AtomicU64>)> =
            [("devlink", &dev_reader), ("units", &unit_reader)]
                .into_iter()
                .filter_map(|(k, cr)| cr.as_ref().map(|c| (k, c.max_us.clone())))
                .collect();
        let mut skel = result.clone();
        skel.ip_accounting = not_run_ip(def);
        let out_dir = out_dir.clone();
        let (env2, units, run_id) = (env.clone(), def.stop_units.clone(), def.run_id.clone());
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(100));
                if claimed.load(Ordering::SeqCst) {
                    return;
                }
                let at = u64::try_from(w0.elapsed().as_millis()).unwrap_or(u64::MAX);
                if at.saturating_sub(pass_ms.load(Ordering::SeqCst)) <= GUARD_STALL_MS {
                    continue;
                }
                if claimed
                    .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
                    .is_err()
                {
                    return;
                }
                let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
                let t = Instant::now();
                while t.elapsed() < Duration::from_secs(2) && group_alive(pgid) {
                    std::thread::sleep(Duration::from_millis(50));
                }
                let end = EndReason::Aborted {
                    trigger: GUARD_STALLED.into(),
                    source: "card-guard".into(),
                };
                skel.labels = GuardResult::labels_for(&end, &[]);
                skel.end = end;
                skel.duration_s = w0.elapsed().as_secs_f64();
                skel.survivors = sys::group_members(pgid.as_raw_pid());
                // #703 CYW A2: no run starts again before `thermal-clear`. Written first, right after the kill, so
                // nothing that follows (a slow unit stop) can delay the hold.
                if mark_stalled(&env2, &run_id, skel.duration_s).is_err() {
                    skel.sources
                        .insert("thermal-state".into(), "unwritable".into());
                }
                // #703 SEC MED-1: the units this run created (load outside the workload's group) are stopped too,
                // each within a bound so a hung stop never keeps the result back.
                for u in &units {
                    let s = run_unit_cmd(&env2.systemctl_stop, u, DEAD_MAN_UNIT_STOP, &mut || {});
                    skel.units_stopped.insert(u.clone(), s);
                }
                let us = sweep_us.load(Ordering::SeqCst);
                if let Some(rec) = skel.thermal.as_mut()
                    && us > 0
                {
                    rec.max_sweep_s = Some(us as f64 / 1e6);
                }
                for (k, m) in &capture_us {
                    let us = m.load(Ordering::SeqCst);
                    if us > 0 {
                        skel.capture_max_s.insert((*k).into(), us as f64 / 1e6);
                    }
                }
                if let Ok(body) = serde_json::to_string_pretty(&skel) {
                    let _ = write_atomic(&out_dir, "result.json", &body);
                }
                on_stall(skel);
                done.store(true, Ordering::SeqCst);
                return;
            }
        });
    }
    let mut end: EndReason = 'run: loop {
        // The dead man's clock: the start of every pass (a pass that never ends never stores the next one).
        pass_ms.store(
            u64::try_from(w0.elapsed().as_millis()).unwrap_or(u64::MAX),
            Ordering::SeqCst,
        );
        if claimed.load(Ordering::SeqCst) {
            // The dead man ended the run while a pass was wedged; nothing here may report another end.
            break 'run EndReason::Aborted {
                trigger: GUARD_STALLED.into(),
                source: "card-guard".into(),
            };
        }
        // Events first: aborts and throttle signals as they arrive.
        let mut evs: Vec<Ev> = std::mem::take(&mut pending);
        if let Ok(e) = rx.recv_timeout(Duration::from_millis(100)) {
            evs.push(e);
            while let Ok(e) = rx.try_recv() {
                evs.push(e);
            }
        }
        for e in evs {
            match e {
                Ev::Klog(l) => match guard::klog_class(&l, &def.klog_throttle_patterns) {
                    KlogClass::NvmeReset => {
                        break 'run EndReason::Aborted {
                            trigger: "nvme-reset-or-timeout".into(),
                            source: "kernel-log".into(),
                        };
                    }
                    KlogClass::Mlx5Fatal => {
                        break 'run EndReason::Aborted {
                            trigger: "mlx5-fatal".into(),
                            source: "kernel-log".into(),
                        };
                    }
                    KlogClass::Oom => {
                        break 'run EndReason::Aborted {
                            trigger: "oom-kill".into(),
                            source: "kernel-log".into(),
                        };
                    }
                    KlogClass::Throttle => {
                        if let Some(e) = on_signal(
                            def.on_throttle,
                            &mut throttle_signals,
                            "kernel-thermal-message".into(),
                            "kernel-log",
                        ) {
                            break 'run e;
                        }
                    }
                    KlogClass::Other => {}
                },
                Ev::KlogEnded => {
                    break 'run EndReason::Aborted {
                        trigger: "source-lost".into(),
                        source: "kernel-log".into(),
                    };
                }
                Ev::Smart(Some(t)) => {
                    smart_watch.last_ok = now();
                    smart_now = Some(t);
                    smart_now_at = now();
                    // D33: record the critical_warning field (bit 1, over-temperature, is information only) and
                    // abort on a drive-failure bit in every on_throttle mode, before every other rule.
                    if let Some(cw) = &mut result.nvme_critical_warning {
                        cw.add(&t);
                    }
                    if let Some(trigger) = guard::nvme_drive_failure(&t) {
                        break 'run EndReason::Aborted {
                            trigger: trigger.into(),
                            source: "nvme-smart-log".into(),
                        };
                    }
                    // D34: the boot SSD's over-temperature bit is a throttle signal (stop pulls back, label labels).
                    if guard::nvme_over_temperature(&t)
                        && let Some(e) = on_signal(
                            def.on_throttle,
                            &mut throttle_signals,
                            guard::BIT1_TRIGGER.into(),
                            "nvme-smart-log",
                        )
                    {
                        break 'run e;
                    }
                    // Drive protection (D32): critical-temperature time ends the run in every on_throttle mode. On a card
                    // it is also a D40 thermal end (CCTEMP reached): killed at once, re-entry marker written.
                    if let Some(s0) = &smart0
                        && guard::nvme_critical(s0, &t)
                    {
                        if let Some(plan) = thermal_plan.as_ref() {
                            thermal_stop = Some(nvme_crit_time_trip(plan, now()));
                        }
                        break 'run EndReason::Aborted {
                            trigger: "nvme-critical-temperature-time".into(),
                            source: "nvme-smart-log".into(),
                        };
                    }
                    // Operator decision, 1 November 2026 (13:28): T2-time growth against the pre-window idle rate.
                    let t2 = def.nvme_t2_idle_rate.map(|idle_rate| guard::T2Allowance {
                        idle_rate,
                        margin: def.nvme_t2_rate_margin,
                        elapsed_s: smart_now_at - smart0_at,
                    });
                    if let (Some(s0), Some(t1)) = (&smart0, &smart_now)
                        && let Some(trig) = guard::nvme_throttled(
                            s0,
                            t1,
                            w0.elapsed().as_secs_f64(),
                            def.nvme_t1_idle_rate,
                            t2,
                        )
                        && let Some(e) = on_signal(
                            def.on_throttle,
                            &mut throttle_signals,
                            trig.into(),
                            "nvme-smart-log",
                        )
                    {
                        break 'run e;
                    }
                }
                Ev::Smart(None) => {}
                Ev::SmartEnded if smart_required => {
                    break 'run EndReason::Aborted {
                        trigger: "source-lost".into(),
                        source: "nvme-smart-log".into(),
                    };
                }
                Ev::SmartEnded => {}
                Ev::Heartbeat => last_hb = w0.elapsed().as_secs_f64(),
                Ev::HeartbeatEof => break 'run EndReason::HeartbeatLost {},
            }
        }
        let t = w0.elapsed().as_secs_f64();
        if t - last_hb > def.heartbeat_timeout_s as f64 {
            break 'run EndReason::HeartbeatLost {};
        }
        if t >= def.max_duration_s as f64 {
            break 'run EndReason::MaxDuration {};
        }
        if let Ok(Some(st)) = child.try_wait() {
            break 'run EndReason::Completed {
                exit_code: st.code(),
            };
        }
        // SEAM-19 INV-DEP-68: D40, every watched sensor, every pass (about 100 ms, the event wait above), in every
        // on_throttle mode (#703 re-review, nv-stx MED: no capture runs on the loop, so nothing but the per-tick sysfs
        // reads lies between two checks; a hung one is the dead man's). A watched sensor unread for more than 2 s aborts.
        // A trip's `t_s` is `tnow`, seconds since card-guard started (`t0`, the stale clock's base); a sample's `t_s` is
        // `t`, seconds since the workload started (`w0`). #703 review HIGH: the readings come from the reader thread's
        // last sweep. Each watched sensor's freshness is the start of the read that last gave it a value (`good_at`), so
        // a read still outstanding, or one that completed late, ages its sensor until it is stale.
        let tnow = now();
        let snap = reader.latest();
        let temps_mc = snap.as_ref().map(|x| x.temps.clone()).unwrap_or_default();
        let rd: Vec<guard::ThermalReading> = snap
            .map(|x| refresh(&mut good_at, x.readings))
            .unwrap_or_default();
        if let Some(plan) = thermal_plan.as_ref() {
            if let Some(trip) = guard::thermal_trip(plan, &rd, tnow) {
                thermal_stop = Some(trip);
                let mut s = Sample {
                    t_s: t,
                    temps_mc,
                    nvme: smart_now,
                    ..Default::default()
                };
                thermal_stats(plan, &rd, result.thermal.as_mut(), &mut s);
                if let Some(f) = samples.as_mut()
                    && let Ok(line) = serde_json::to_string(&s)
                {
                    let _ = writeln!(f, "{line}");
                }
                last.push(s);
                break 'run EndReason::Aborted {
                    trigger: THERMAL_ABORT.into(),
                    source: "temperatures".into(),
                };
            }
            if good_at.values().any(|g| guard::stale(*g, tnow)) {
                break 'run EndReason::Aborted {
                    trigger: "source-stale".into(),
                    source: "temperatures".into(),
                };
            }
        }
        if t < next_tick {
            continue;
        }
        next_tick = t + 1.0;
        // One sample per second.
        let mut s = Sample {
            t_s: t,
            temps_mc,
            nvme: smart_now,
            ..Default::default()
        };
        if let Some(plan) = thermal_plan.as_ref() {
            thermal_stats(plan, &rd, result.thermal.as_mut(), &mut s);
        }
        // On a host `nvme0_present` records the guard device (the sample field predates the host profile).
        s.nvme0_present = guard_device_ok(def, r);
        if !s.nvme0_present {
            break 'run EndReason::Aborted {
                trigger: device_missing_trigger(def).into(),
                source: "sysfs".into(),
            };
        }
        if def.guard_profile == GuardProfile::Card && def.uses_data_disk {
            let p = sys::data_disk_present(r, def.data_nqn.as_deref().unwrap_or_default());
            s.data_disk_present = Some(p);
            if !p {
                break 'run EndReason::Aborted {
                    trigger: "data-disk-missing".into(),
                    source: "sysfs".into(),
                };
            }
        }
        if let Some(p) = sys::pressure(r, def.data_mount.as_deref()) {
            pres_watch.last_ok = tnow;
            s.pressure = Some(p);
            if let Some(trig) = guard::f32_abort(def, &p) {
                break 'run EndReason::Aborted {
                    trigger: trig.into(),
                    source: "pressure".into(),
                };
            }
        }
        if let Some(c) = sys::cooling(r) {
            if let Some(d) = guard::cooling_signal(&c)
                && let Some(e) = on_signal(
                    def.on_throttle,
                    &mut throttle_signals,
                    format!("cooling-device-active:{}", d.name),
                    "cooling",
                )
            {
                break 'run e;
            }
            s.cooling = c;
        }
        let cpu_now = sys::cpu_times(r);
        s.cpufreq = sys::cpufreq(r, &cpu_prev, &cpu_now);
        cpu_prev = cpu_now;
        if let Some(f) = guard::cpufreq_signal(&s.cpufreq)
            && let Some(e) = on_signal(
                def.on_throttle,
                &mut throttle_signals,
                format!("cpufreq-below-max-under-load:{}", f.cpu),
                "cpufreq",
            )
        {
            break 'run e;
        }
        // #703 re-review: the last published capture, its freshness the start of its read (never the moment the loop
        // sees it), so a slow capture ages its source to `source-stale` below.
        if let (Some(fw), Some(cr)) = (fw0.as_ref(), dev_reader.as_ref())
            && let Some((j, at)) = cr.newer(dev_seen)
        {
            dev_seen = at;
            if let Some(now_fw) = sys::devlink_fw_fatal(&j) {
                dev_watch.last_ok = dev_watch.last_ok.max(at);
                if now_fw.iter().any(|(k, v)| fw.get(k).is_some_and(|b| v > b)) {
                    break 'run EndReason::Aborted {
                        trigger: "mlx5-fw-fatal-error".into(),
                        source: "devlink".into(),
                    };
                }
                last_fw = now_fw;
            }
        }
        s.mlx5_fw_fatal = last_fw.clone();
        if let (Some(u0), Some(cr)) = (units0.as_ref(), unit_reader.as_ref())
            && let Some((o, at)) = cr.newer(unit_seen)
        {
            unit_seen = at;
            if let Some(u) = sys::unit_states(&o, &def.platform_units) {
                unit_watch.last_ok = unit_watch.last_ok.max(at);
                if let Some(k) = u
                    .iter()
                    .find(|(k, v)| u0.get(*k) != Some(*v))
                    .map(|(k, _)| k.clone())
                {
                    break 'run EndReason::Aborted {
                        trigger: format!("platform-unit-restarted:{k}"),
                        source: "units".into(),
                    };
                }
                last_units = u;
            }
        }
        s.units = last_units.clone();
        // M0 F09 (e): a source readable at start and unsampled for more than 2 s aborts the run.
        for (name, w, req) in [
            ("nvme-smart-log", &smart_watch, smart_required),
            ("devlink", &dev_watch, fw0.is_some()),
            ("units", &unit_watch, units0.is_some()),
            ("pressure", &pres_watch, true),
        ] {
            if req && guard::stale(w.last_ok, tnow) {
                break 'run EndReason::Aborted {
                    trigger: "source-stale".into(),
                    source: name.into(),
                };
            }
        }
        if let Some(f) = samples.as_mut()
            && let Ok(line) = serde_json::to_string(&s)
        {
            let _ = writeln!(f, "{line}");
        }
        last.push(s);
        if last.len() > 5 {
            last.remove(0);
        }
    };
    let duration = w0.elapsed().as_secs_f64();
    // The captures are the loop's: none runs during the grace or the unit stops. Each kind's longest is recorded.
    // Dropping the readers kills a capture still in flight (SEAM-19 0.49, L2).
    for (k, cr) in [("devlink", &dev_reader), ("units", &unit_reader)] {
        if let Some(s) = cr.as_ref().and_then(CaptureReader::max_s) {
            result.capture_max_s.insert(k.into(), s);
        }
    }
    drop(dev_reader);
    drop(unit_reader);
    // The loop ended: disarm the dead man by claiming the report. If it already claimed it, a pass outran
    // GUARD_STALL_MS and the dead man killed the group and reported `guard-stalled`; that is this run's end.
    if claimed
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        // #703 SEC LOW-1: the dead man claims before it kills; the kill is repeated here (idempotent), so the group
        // never outlives a `guard-stalled` end however the two threads interleave.
        let _ = rustix::process::kill_process_group(pgid, Signal::KILL);
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(2) && group_alive(pgid) {
            std::thread::sleep(Duration::from_millis(50));
        }
        // #703 gates round 2 (CYW HIGH-1, SEC MED-1): returning ends the process, and with it a dead man still
        // stopping units or writing the hold. Wait for it, bounded by its own work: its group wait, each unit's stop,
        // and slack for the marker and result writes. In production it exits from `stall_exit` before this ends.
        let bound = Duration::from_secs(7).saturating_add(
            DEAD_MAN_UNIT_STOP
                .saturating_mul(u32::try_from(def.stop_units.len()).unwrap_or(u32::MAX)),
        );
        let t = Instant::now();
        while t.elapsed() < bound && !dead_man_done.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(50));
        }
        drop(reader);
        stop.store(true, Ordering::SeqCst);
        end_kernel_log(&mut klog);
        let end = EndReason::Aborted {
            trigger: GUARD_STALLED.into(),
            source: "card-guard".into(),
        };
        result.labels = GuardResult::labels_for(&end, &[]);
        result.end = end;
        result.duration_s = duration;
        result.survivors = sys::group_members(pgid.as_raw_pid());
        result.ip_accounting = not_run_ip(def);
        return result;
    }
    // D40: "stop the workload at once": a thermal end skips the SIGTERM grace.
    let grace = if thermal_stop.is_some() {
        Duration::ZERO
    } else {
        Duration::from_secs(def.grace_s)
    };
    // #703 SEC LOW-2: the watch goes on through the SIGTERM grace. A trip there, or a watched sensor going stale,
    // escalates to SIGKILL at once; a trip ends the run `thermal-abort` with its marker, whatever ended the loop.
    let mut grace_trip: Option<ThermalTrip> = None;
    // A watched sensor stale in the grace escalates to SIGKILL and, like one stale during the unit stops, turns a
    // `Completed` end into `source-stale` (#703 round-5 gates: one staleness rule for every post-loop phase).
    let mut post_stale = false;
    result.survivors = stop_group_watched(&mut child, pgid, grace, &mut || {
        let Some(plan) = thermal_plan.as_ref() else {
            return false;
        };
        let rd = reader
            .latest()
            .map(|x| refresh(&mut good_at, x.readings))
            .unwrap_or_default();
        let tnow = now();
        if let Some(trip) = guard::thermal_trip(plan, &rd, tnow) {
            grace_trip = Some(trip);
            return true;
        }
        let stale = good_at.values().any(|g| guard::stale(*g, tnow));
        post_stale |= stale;
        stale
    });
    // A trip in the loop or the grace: the end and its marker now, before the IP readings and the unit stops.
    if thermal_stop.is_none()
        && let Some(trip) = grace_trip
    {
        thermal_stop = Some(trip);
        end = EndReason::Aborted {
            trigger: THERMAL_ABORT.into(),
            source: "temperatures".into(),
        };
    }
    let tripped = thermal_stop.is_some();
    if let (Some(trip), Some(rec)) = (thermal_stop, result.thermal.as_mut()) {
        let marked = mark_thermal_abort(env, &def.run_id, &trip);
        rec.trip = Some(trip);
        if marked.is_err() {
            result
                .sources
                .insert("thermal-state".into(), "unwritable".into());
        }
    }
    // The last reading: after the workload's group, before any stop unit ends an invocation.
    let ip_end = ip_readings(env, &def.ip_accounting_units);
    result.ip_accounting = def
        .ip_accounting_units
        .iter()
        .cloned()
        .zip(ip_start.into_iter().zip(ip_end))
        .map(|(u, (s, e))| (u, guard::ip_window(s, e)))
        .collect();
    // #703 re-review LOW: each stop is bounded (POST_UNIT_STOP, under the runner's 30 s per unit), and the temperatures
    // are still judged while the units stop: a trip there ends the run `thermal-abort` with its marker, written once; a
    // watched sensor going stale there (round-4 gates, SEC MED-1) turns an end that could count into `source-stale`.
    let mut late_trip: Option<ThermalTrip> = None;
    {
        let mut judge = || {
            if tripped || late_trip.is_some() {
                return;
            }
            let Some(plan) = thermal_plan.as_ref() else {
                return;
            };
            let rd = reader
                .latest()
                .map(|x| refresh(&mut good_at, x.readings))
                .unwrap_or_default();
            let tnow = now();
            late_trip = guard::thermal_trip(plan, &rd, tnow);
            post_stale |= good_at.values().any(|g| guard::stale(*g, tnow));
        };
        for u in &def.stop_units {
            let ok = run_unit_cmd(&env.systemctl_stop, u, env.unit_stop_limit, &mut judge);
            // SEAM-19 INV-DEP-68: (L1, 0.49) a stop not reported `stopped` is read once; only a unit found not loaded
            // or inactive counts as confirmed stopped.
            let ok = confirm_stopped(env, u, ok);
            // Once more after the stop returned (it may return before the first poll).
            judge();
            result.units_stopped.insert(u.clone(), ok);
        }
        // Once after the last stop, or after the IP readings when there is none: the SIGKILL wait and the IP readings
        // judge nothing themselves (#703 round-6 SEC LOW-1).
        judge();
    }
    // SEAM-19 INV-DEP-68: (L1, 0.49) a stop unit not confirmed stopped leaves load the run created, so a `Completed` end
    // never counts. After the stops, before the post-loop stale turn (which then keeps its trace only); a late trip
    // below still wins, and an end that already never counts keeps its cause.
    if matches!(end, EndReason::Completed { .. })
        && result.units_stopped.values().any(|v| {
            !matches!(
                v.as_str(),
                "stopped" | "stopped:not-loaded" | "stopped:inactive"
            )
        })
    {
        end = EndReason::Aborted {
            trigger: UNIT_STOP_UNCONFIRMED.into(),
            source: "units".into(),
        };
    }
    // SEAM-19 INV-DEP-68: (L4, 0.49) every blind stretch the reader recorded during the run counts, from the reader's
    // start: one inside a single slow loop pass, which the loop never judged, as well as one in the SIGKILL wait or
    // the IP readings. A stretch the loop saw has already ended the run, and only `Completed` is turned below. The
    // reader judges at each publication and the loop at its pass, so a stretch of a little over 2 s can also fall
    // between two passes of a healthy loop; counting it errs towards failing closed (plan R3).
    post_stale |= reader.recovered_after(good_at.keys(), reader_started);
    // Recorded for every end (round-6 GAPS A2), not only the `Completed` end it turns below. It is a trace: the
    // runner's guard-sources probe runs only on a completed workload, and that end is already turned into an abort.
    if post_stale {
        result
            .sources
            .insert("temperatures".into(), "stale-after-loop".into());
    }
    // Only an end that could count is turned: an abort, a pull-back or a lost heartbeat never counts already and
    // keeps its own cause (#703 round-5 gates).
    if late_trip.is_none() && post_stale && matches!(end, EndReason::Completed { .. }) {
        end = EndReason::Aborted {
            trigger: "source-stale".into(),
            source: "temperatures".into(),
        };
    }
    if let (Some(trip), Some(rec)) = (late_trip, result.thermal.as_mut()) {
        end = EndReason::Aborted {
            trigger: THERMAL_ABORT.into(),
            source: "temperatures".into(),
        };
        let marked = mark_thermal_abort(env, &def.run_id, &trip);
        rec.trip = Some(trip);
        if marked.is_err() {
            result
                .sources
                .insert("thermal-state".into(), "unwritable".into());
        }
    }
    if let (Some(rec), Some(s)) = (result.thermal.as_mut(), reader.max_sweep_s()) {
        rec.max_sweep_s = Some(s);
    }
    drop(reader);
    // Stop the samplers: the kernel-log reader is ours to kill; the privileged loop must end by itself.
    stop.store(true, Ordering::SeqCst);
    end_kernel_log(&mut klog);
    if let Some(mut c) = smart {
        drop(rx);
        let t = Instant::now();
        let mut exited = false;
        while t.elapsed() < Duration::from_secs(4) {
            if let Ok(Some(_)) = c.try_wait() {
                exited = true;
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        result.privileged_sampler_exited = Some(exited);
    }
    result.last_samples = last;
    result.throttle_signals = throttle_signals;
    // The window record states the idle and in-window T2 rates (operator decision, 1 November 2026).
    if let (Some(s0), Some(sn)) = (&smart0, &smart_now) {
        result.nvme_t2 = Some(guard::NvmeT2Rates::new(
            def.nvme_t2_idle_rate,
            def.nvme_t2_rate_margin,
            s0,
            sn,
            smart_now_at - smart0_at,
        ));
        // Warning-temperature time: recorded, never a pull-back (D32).
        result.nvme_warning = Some(guard::NvmeWarningTime::new(
            s0,
            sn,
            smart_now_at - smart0_at,
        ));
    }
    finish(result, end, duration)
}

/// `card-guard thermal-clear --def <run.json>`: D40's re-entry (operator decision, 5 November 2026). With a pending
/// thermal abort it samples every watched sensor four times per second and removes the marker only after all of them stayed
/// below their warning points for `thermal_reentry_s` without a break; an unread sensor breaks the count. It gives up
/// after three times that long, or when stdin closes (the caller is gone). Read-only apart from the marker.
fn thermal_clear(
    def: &RunDefinition,
    env: &Env,
    hb: Box<dyn BufRead + Send>,
) -> ThermalClearResult {
    let t0 = Instant::now();
    let done =
        |cleared: bool, reason: Option<String>, hottest: Option<String>| ThermalClearResult {
            schema: guard::THERMAL_CLEAR.to_owned(),
            cleared,
            waited_s: t0.elapsed().as_secs_f64(),
            reason,
            hottest,
        };
    if let Err(e) = guard::validate_definition(def) {
        return done(false, Some(e.join("; ")), None);
    }
    if def.guard_profile != GuardProfile::Card {
        return done(false, Some("thermal-clear is a card command".into()), None);
    }
    match thermal_pending(env) {
        Ok(true) => {}
        Ok(false) => return done(true, None, None),
        Err(e) => return done(false, Some(e), None),
    }
    let margin_c = def.thermal_margin_c.unwrap_or_default();
    let plan = match guard::resolve_thermal(
        &sys::thermal_readings(&env.root),
        &def.thermal_rules,
        &def.thermal_required,
        margin_c,
    ) {
        Ok(p) => p,
        Err(e) => return done(false, Some(e.join("; ")), None),
    };
    let closed = Arc::new(AtomicBool::new(false));
    {
        let closed = closed.clone();
        std::thread::spawn(move || {
            let mut hb = hb;
            let mut line = String::new();
            while matches!(hb.read_line(&mut line), Ok(n) if n > 0) {
                line.clear();
            }
            closed.store(true, Ordering::SeqCst);
        });
    }
    let need = Duration::from_secs(def.thermal_reentry_s);
    let mut below_since: Option<Instant> = None;
    let mut hottest = None;
    loop {
        let rd = sys::thermal_readings(&env.root);
        hottest = guard::thermal_headroom(&plan, &rd)
            .0
            .map(|(k, v)| format!("{k}={v}"))
            .or(hottest);
        if guard::thermal_below_warning(&plan, &rd) {
            let since = *below_since.get_or_insert_with(Instant::now);
            if since.elapsed() >= need {
                return match std::fs::remove_file(env.thermal_state.join(THERMAL_MARKER)) {
                    Ok(()) => done(true, None, hottest),
                    Err(e) => done(
                        false,
                        Some(format!("thermal-state-unwritable:{}", e.kind())),
                        hottest,
                    ),
                };
            }
        } else {
            below_since = None;
        }
        if closed.load(Ordering::SeqCst) {
            return done(false, Some("stdin-closed".into()), hottest);
        }
        if t0.elapsed() >= need * 3 {
            return done(false, Some("thermal-reentry-timeout".into()), hottest);
        }
        std::thread::sleep(Duration::from_millis(250));
    }
}

/// Card-side pre/post health probes (WP-M0-03 task 2). Temperature is not a probe any more (D25).
fn probes(def: &RunDefinition, env: &Env) -> Vec<ProbeRecord> {
    let r = &env.root;
    let mut v = Vec::new();
    let mut add = |name: &str, ok: bool, why: String| {
        v.push(ProbeRecord {
            name: name.to_owned(),
            result: if ok {
                ProbeResult::Healthy {}
            } else {
                ProbeResult::Unhealthy { reason: why }
            },
        });
    };
    match def.guard_profile {
        GuardProfile::Card => add(
            "boot-nvme-present",
            sys::nvme0_present(r),
            "nvme0 or nvme0n1 missing".into(),
        ),
        GuardProfile::Host => add(
            "guard-device-present",
            guard_device_ok(def, r),
            "the guard device or its controller is missing".into(),
        ),
    }
    if def.guard_profile == GuardProfile::Card && def.uses_data_disk {
        add(
            "data-disk-present",
            sys::data_disk_present(r, def.data_nqn.as_deref().unwrap_or_default()),
            "NVMe-oF controller with the run's NQN missing".into(),
        );
    }
    match sys::pressure(r, def.data_mount.as_deref()) {
        Some(p) => {
            add(
                "mem-headroom",
                p.mem_available_kib >= def.mem_floor_kib,
                format!("MemAvailable {} KiB", p.mem_available_kib),
            );
            add(
                "psi-memory",
                p.psi_full_avg10 <= def.psi_full_avg10_max,
                format!("full avg10 {}", p.psi_full_avg10),
            );
            add(
                "root-free",
                p.root_free_pct >= def.root_free_floor_pct,
                format!("{:.1} % free", p.root_free_pct),
            );
            if let (Some(f), Some(floor)) = (p.data_free_pct, def.data_free_floor_pct) {
                add("data-free", f >= floor, format!("{f:.1} % free"));
            }
        }
        None => add(
            "pressure-readable",
            false,
            "meminfo or PSI unreadable".into(),
        ),
    }
    let units = capture_bounded(&env.systemctl_show, &def.platform_units, CAPTURE_LIMIT)
        .and_then(|o| sys::unit_states(&o, &def.platform_units));
    add(
        "platform-units",
        units.is_some(),
        "systemctl show failed".into(),
    );
    let klog_ok = env.journalctl.split_first().is_some_and(|(p, _)| {
        Command::new(p)
            .args(["-k", "-n", "1", "--no-pager", "-q"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    });
    add(
        "kernel-log-readable",
        klog_ok,
        "journalctl -k failed".into(),
    );
    let smart_ok = spawn_piped(&env.nvme_loop).is_some_and(|mut c| {
        let mut buf = String::new();
        let got = c.stdout.take().map(|o| {
            let mut r = BufReader::new(o);
            let mut doc = None;
            let t = Instant::now();
            while doc.is_none() && t.elapsed() < Duration::from_secs(3) {
                let mut l = String::new();
                if r.read_line(&mut l).unwrap_or(0) == 0 {
                    break;
                }
                buf.push_str(&l);
                doc = sys::take_smart_doc(&mut buf);
            }
            doc.flatten().is_some()
        });
        let t = Instant::now();
        while t.elapsed() < Duration::from_secs(4) && !matches!(c.try_wait(), Ok(Some(_))) {
            std::thread::sleep(Duration::from_millis(100));
        }
        got.unwrap_or(false)
    });
    // A host definition that declared the guard device has no smart-log (§3.28.3) is not unhealthy for it.
    add(
        "nvme-smart-readable",
        smart_ok || (def.guard_profile == GuardProfile::Host && def.smart_log_not_exposed_ok),
        "nvme smart-log unreadable".into(),
    );
    let strays: Vec<u32> =
        sys::procs_matching(&format!("nvme smart-log -o json {}", smart_device(def)))
            .into_iter()
            .chain(sys::procs_matching(&def.out_dir))
            .collect();
    add(
        "no-stray-processes",
        strays.is_empty(),
        format!("stray PIDs {strays:?}"),
    );
    v
}

fn main() -> std::process::ExitCode {
    use std::process::ExitCode;
    let usage = || {
        eprintln!("usage: card-guard run|probe|thermal-clear --def <run.json>");
        ExitCode::from(2)
    };
    let args: Vec<String> = std::env::args().collect();
    let (Some(cmd), Some(flag), Some(path)) = (args.get(1), args.get(2), args.get(3)) else {
        return usage();
    };
    if flag != "--def" {
        return usage();
    }
    let def: RunDefinition = match std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|s| serde_json::from_str(&s).map_err(|e| e.to_string()))
    {
        Ok(d) => d,
        Err(e) => {
            eprintln!("card-guard: definition: {e}");
            return ExitCode::from(2);
        }
    };
    let env = Env::for_def(&def);
    let out = match cmd.as_str() {
        "run" => {
            serde_json::to_string(&run(&def, &env, Box::new(BufReader::new(std::io::stdin()))))
        }
        "probe" => serde_json::to_string(&probes(&def, &env)),
        "thermal-clear" => {
            let c = thermal_clear(&def, &env, Box::new(BufReader::new(std::io::stdin())));
            let code = if c.cleared {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            };
            return match serde_json::to_string(&c) {
                Ok(s) => {
                    println!("{s}");
                    code
                }
                Err(e) => {
                    eprintln!("card-guard: {e}");
                    ExitCode::from(1)
                }
            };
        }
        _ => return usage(),
    };
    match out {
        Ok(s) => {
            println!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("card-guard: {e}");
            ExitCode::from(1)
        }
    }
}

/// A heartbeat stream for tests: a line every `every`, then EOF after `count` lines (`None` = never ends).
#[cfg(test)]
struct Ticker {
    every: Duration,
    count: Option<usize>,
    pending: Vec<u8>,
}

#[cfg(test)]
impl Read for Ticker {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pending.is_empty() {
            match self.count {
                Some(0) => return Ok(0),
                Some(ref mut n) => *n -= 1,
                None => {}
            }
            std::thread::sleep(self.every);
            self.pending = b"hb\n".to_vec();
        }
        let n = self.pending.len().min(buf.len());
        buf[..n].copy_from_slice(&self.pending[..n]);
        self.pending.drain(..n);
        Ok(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    const SMART: &str = r#"{"critical_warning":0,"warning_temp_time":578,"critical_comp_time":0,"thm_temp1_trans_count":86774,"thm_temp2_trans_count":20922,"thm_temp1_total_time":1056803,"thm_temp2_total_time":292610}"#;

    /// PF0's ASIC for the pre-D40 tests (D25, D31-D34 rules). They used to run it at 88-99 °C to show that no
    /// temperature aborts; under D40 that is at or over the ASIC's cut (91 − 2 = 89 °C) and would end every one of them
    /// as a thermal abort before the rule they test. 85 °C keeps it hot and 4 °C below the cut; the D40 tests set
    /// their own readings.
    const ASIC_BELOW_CUT: i64 = 85_000;

    struct Fx {
        dir: PathBuf,
    }

    impl Fx {
        /// A fixture card shaped like fsp01's sensor tree on 5 November 2026 (D40 thresholds): nvme0 (boot) and nvme1
        /// (data disk) in sysfs, meminfo, PSI, the acpitz hwmon and 16 thermal zones with critical trips, the nvme0
        /// hwmon (Composite with crit and max, Sensor 1 with the sentinel max), two mlx5 hwmons (ASIC and module, with
        /// crit), nvme1's hwmon (excluded by rule), and one cooling device that cannot signal. `temp_mc` is PF0's ASIC
        /// reading; every other sensor sits well below its warning point.
        fn new(name: &str, temp_mc: i64) -> Fx {
            let dir =
                std::env::temp_dir().join(format!("card-guard-{}-{name}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            let w = |p: &str, s: &str| {
                let f = dir.join(p);
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                fs::write(f, s).unwrap();
            };
            w("sys/class/nvme/nvme0/subsysnqn", "nqn.local.boot\n");
            w("dev/nvme0n1", "");
            w(
                "sys/class/nvme/nvme1/subsysnqn",
                "nqn.2026-07.example.invalid.bf3:kingston1tb\n",
            );
            w("sys/class/nvme/nvme1/state", "live\n");
            w(
                "proc/meminfo",
                "MemTotal: 32000000 kB\nMemAvailable: 20000000 kB\n",
            );
            w(
                "proc/pressure/memory",
                "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1\n",
            );
            // The fsp01 card's sensor tree as read on 5 November 2026 (D40 thresholds): `temp_mc` is PF0's ASIC.
            let link = |p: &str, to: &str| {
                let f = dir.join(p);
                fs::create_dir_all(f.parent().unwrap()).unwrap();
                std::os::unix::fs::symlink(to, f).unwrap();
            };
            w("sys/class/hwmon/hwmon0/name", "acpitz\n");
            link(
                "sys/class/hwmon/hwmon0/device",
                "../../thermal/thermal_zone0",
            );
            for n in 1..=16 {
                w(&format!("sys/class/hwmon/hwmon0/temp{n}_input"), "65000\n");
            }
            w("sys/class/hwmon/hwmon1/name", "nvme\n");
            link("sys/class/hwmon/hwmon1/device", "../../nvme/nvme0");
            for (f, v) in [
                ("temp1_label", "Composite"),
                ("temp1_input", "59850"),
                ("temp1_crit", "85850"),
                ("temp1_max", "81850"),
                ("temp1_alarm", "0"),
                ("temp2_label", "Sensor 1"),
                ("temp2_input", "59850"),
                ("temp2_max", "65261850"),
            ] {
                w(&format!("sys/class/hwmon/hwmon1/{f}"), &format!("{v}\n"));
            }
            for (h, pf, asic, module, mt) in [
                ("hwmon2", "0000:03:00.0", temp_mc, "Module0", 53_000),
                ("hwmon3", "0000:03:00.1", 70_000, "Module1", 49_000),
            ] {
                w(&format!("sys/class/hwmon/{h}/name"), "mlx5\n");
                link(
                    &format!("sys/class/hwmon/{h}/device"),
                    &format!("../../../devices/{pf}"),
                );
                for (f, v) in [
                    ("temp1_label", "asic".to_owned()),
                    ("temp1_input", asic.to_string()),
                    ("temp1_crit", "91000".into()),
                    ("temp2_label", module.into()),
                    ("temp2_input", mt.to_string()),
                    ("temp2_crit", "70000".into()),
                ] {
                    w(&format!("sys/class/hwmon/{h}/{f}"), &format!("{v}\n"));
                }
            }
            w("sys/class/hwmon/hwmon5/name", "nvme\n");
            link("sys/class/hwmon/hwmon5/device", "../../nvme/nvme1");
            w("sys/class/hwmon/hwmon5/temp1_label", "Composite\n");
            w("sys/class/hwmon/hwmon5/temp1_input", "-273150\n");
            for z in 0..16 {
                let base = format!("sys/class/thermal/thermal_zone{z}");
                w(&format!("{base}/type"), "acpitz\n");
                w(&format!("{base}/temp"), "65000\n");
                w(&format!("{base}/trip_point_0_type"), "critical\n");
                w(
                    &format!("{base}/trip_point_0_temp"),
                    if z == 15 { "105000\n" } else { "115000\n" },
                );
            }
            w("sys/class/thermal/cooling_device0/type", "Processor\n");
            w("sys/class/thermal/cooling_device0/cur_state", "0\n");
            w("sys/class/thermal/cooling_device0/max_state", "0\n");
            fs::create_dir_all(dir.join("out")).unwrap();
            Fx { dir }
        }
        fn script(&self, name: &str, body: &str) -> Vec<String> {
            let p = self.dir.join(name);
            fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
            vec!["/bin/sh".into(), p.to_string_lossy().into_owned()]
        }
        /// A fake `systemctl show -p <IP properties> <unit>`: the n-th call for a unit reports n × (10, 20, 1000, 2000).
        /// The invocation is `late` if a first reading sees the workload's `ran` file, `after-stop` once a stop unit
        /// ran (`stopped`), and `nv-stx-gone.service` is not loaded, so a wrong order cannot pass as `Measured`.
        fn ip_script(&self) -> Vec<String> {
            let d = self.dir.to_string_lossy();
            self.script(
                "sysip",
                &format!(
                    "f='{d}/ip-'\"$1\"; n=$(cat \"$f\" 2>/dev/null || echo 0); n=$((n+1)); echo $n > \"$f\"\n\
                     if [ \"$1\" = nv-stx-gone.service ]; then echo LoadState=not-found; echo InvocationID=; \
                     echo IPAccounting=no; exit 0; fi\n\
                     inv=inv-\"$1\"; if [ $n = 1 ] && [ -e '{d}/ran' ]; then inv=late; fi\n\
                     if [ -e '{d}/stopped' ]; then inv=after-stop; fi\n\
                     echo LoadState=loaded; echo InvocationID=$inv; echo IPAccounting=yes\n\
                     echo IPEgressPackets=$((n*10)); echo IPIngressPackets=$((n*20))\n\
                     echo IPEgressBytes=$((n*1000)); echo IPIngressBytes=$((n*2000))"
                ),
            )
        }
        fn def(&self, workload: &[&str], max: u64) -> RunDefinition {
            serde_json::from_value(serde_json::json!({
                "schema": guard::RUN_DEFINITION, "run_id": "fx", "workload": workload,
                "out_dir": self.dir.join("out"), "max_duration_s": max, "heartbeat_timeout_s": 5, "grace_s": 1,
                "mem_floor_kib": 1024, "root_free_floor_pct": 0.0, "fixture_root": self.dir,
                "platform_units": ["ssh"], "thermal_margin_c": 2.0,
                "thermal_rules": guard::default_thermal_rules(),
                "thermal_required": guard::default_thermal_required(), "thermal_reentry_s": 2
            }))
            .unwrap()
        }
        /// Env with quiet fake sources: an empty kernel log, steady smart-log counters, healthy devlink and units.
        fn env(&self) -> Env {
            Env {
                root: Root(self.dir.clone()),
                journalctl: self.script("klog", "exec sleep 600"),
                nvme_loop: self.script(
                    "smart",
                    &format!(
                        "while :; do echo '{SMART}' || exit 3; echo -- || exit 4; sleep 0.3; done"
                    ),
                ),
                devlink: self.script(
                    "devlink",
                    r#"echo '{"health":{"pci/0000:03:00.0":[{"reporter":"fw_fatal","error":0}]}}'"#,
                ),
                systemctl_show: self
                    .script("sysshow", "echo NRestarts=0; echo ActiveEnterTimestamp=t0"),
                systemctl_ip: self.ip_script(),
                systemctl_stop: self.script("sysstop", "exit 0"),
                lock_memory: false,
                thermal_state: self.dir.join("state/nv-stx-card-guard"),
                reader_first_delay: Duration::ZERO,
                unit_stop_limit: POST_UNIT_STOP,
            }
        }
    }

    impl Drop for Fx {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    fn hb() -> Box<dyn BufRead + Send> {
        Box::new(BufReader::new(Ticker {
            every: Duration::from_millis(300),
            count: None,
            pending: Vec::new(),
        }))
    }

    #[test]
    fn f09_a_kernel_thermal_message_pulls_back_paired_with_clean_run() {
        let fx = Fx::new("a", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.journalctl = fx.script("klog-hot", "sleep 1; echo 'mlx5_core 0000:03:00.0: temp_warn:165: High temperature on sensors with bit set 0 1'; exec sleep 600");
        let r = run(&fx.def(&["sleep", "30"], 30), &env, hb());
        assert_eq!(
            r.end,
            EndReason::PulledBack {
                trigger: "kernel-thermal-message".into(),
                source: "kernel-log".into()
            },
            "{r:?}"
        );
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
        assert!(r.survivors.is_empty());
        let r = run(&fx.def(&["sleep", "2"], 30), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert!(r.labels.is_empty());
    }

    /// SEAM-19 INV-DEP-67 (WP-D0-04 task 11): the guard reads each listed unit's IP counters before the workload and
    /// after its process group, before the stop units, and records the delta within one invocation. The fake reports
    /// another invocation if either reading moves past those points, so a wrong order is not `Measured`.
    #[test]
    fn ip_accounting_is_read_before_the_workload_and_before_the_stop_units() {
        let fx = Fx::new("ip", 80_000);
        let mut env = fx.env();
        env.systemctl_stop = fx.script(
            "sysstop-mark",
            &format!("touch '{}/stopped'", fx.dir.display()),
        );
        let ran = format!("touch '{}/ran'; sleep 1", fx.dir.display());
        let mut d = fx.def(&["/bin/sh", "-c", &ran], 30);
        d.ip_accounting_units = vec!["nvstx.slice".into(), "nv-stx-gone.service".into()];
        d.stop_units = vec!["nv-stx-agent.service".into()];
        let r = run(&d, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(
            r.units_stopped
                .get("nv-stx-agent.service")
                .map(String::as_str),
            Some("stopped")
        );
        let slice = &r.ip_accounting["nvstx.slice"];
        assert_eq!(
            slice.delta,
            guard::IpDelta::Measured {
                counters: guard::IpCounters {
                    egress_packets: 10,
                    ingress_packets: 20,
                    egress_bytes: 1000,
                    ingress_bytes: 2000
                }
            },
            "{slice:?}"
        );
        // A unit that is not loaded is Unavailable, never 0.
        assert_eq!(
            r.ip_accounting["nv-stx-gone.service"].delta,
            guard::IpDelta::Unavailable {
                reason: "start:not-loaded".into()
            }
        );
        // The result carries the window, and a definition without units writes no field (older runners parse it).
        let text = serde_json::to_string(&r).unwrap();
        assert!(text.contains("\"ip_accounting\""), "{text}");
        let r = run(&fx.def(&["true"], 30), &fx.env(), hb());
        assert!(r.ip_accounting.is_empty());
        assert!(!serde_json::to_string(&r).unwrap().contains("ip_accounting"));
    }

    /// SEAM-19 INV-DEP-67: a guard that aborts before the workload still answers for every listed unit, with a
    /// `not-run` window, so the runner keeps the abort's NoData instead of reporting a lost window as a harness failure.
    #[test]
    fn a_pre_workload_abort_reports_not_run_windows() {
        let fx = Fx::new("ip-abort", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = fx.script("smart-fails", "exit 1");
        let marker = fx.dir.join("ran");
        let mut d = fx.def(&["touch", marker.to_str().unwrap()], 30);
        d.ip_accounting_units = vec!["nvstx.slice".into()];
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-unreadable".into(),
                source: "nvme-smart-log".into()
            },
            "{r:?}"
        );
        assert!(!marker.exists(), "the workload ran");
        let w = &r.ip_accounting["nvstx.slice"];
        let not_run = guard::IpSample::Unavailable {
            reason: "not-run".into(),
        };
        assert_eq!((&w.start, &w.end), (&not_run, &not_run), "{w:?}");
        assert_eq!(
            w.delta,
            guard::IpDelta::Unavailable {
                reason: "start:not-run".into()
            }
        );
        assert!(guard::ip_window_errors("nvstx.slice", w).is_empty());
    }

    #[test]
    fn on_throttle_label_keeps_a_functional_run_going_and_labels_it() {
        // The #47 owner re-review: a throttled functional run keeps going and keeps its outcome.
        let fx = Fx::new("l", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.journalctl = fx.script("klog-hot-l", "sleep 1; echo 'mlx5_core 0000:03:00.0: temp_warn:165: High temperature on sensors'; exec sleep 600");
        let mut d = fx.def(&["sleep", "3"], 30);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: keeps going: {r:?}"
        );
        assert_eq!(
            r.labels,
            vec!["throttled".to_owned()],
            "and is labelled for the statistics exclusion"
        );
        assert_eq!(
            r.throttle_signals,
            vec!["kernel-thermal-message@kernel-log".to_owned()]
        );
        // DENY: the default (stop) pulls the same run back.
        let r = run(&fx.def(&["sleep", "3"], 30), &env, hb());
        assert!(matches!(r.end, EndReason::PulledBack { .. }), "{r:?}");
    }

    #[test]
    fn f09_b_nvme_counter_pulls_back_and_temperature_alone_never_does() {
        // Above the D3 interim and every old BMC limit's lower half, one degree below the D40 cut (ASIC crit 91 − 2).
        let fx = Fx::new("b", 88_000);
        let mut env = fx.env();
        let hot = SMART.replace("20922", "20923");
        env.nvme_loop = fx.script("smart-t2", &format!("echo '{SMART}'; echo --; sleep 1; while :; do echo '{hot}' || exit 3; echo -- || exit 4; sleep 0.3; done"));
        let r = run(&fx.def(&["sleep", "30"], 30), &env, hb());
        assert_eq!(
            r.end,
            EndReason::PulledBack {
                trigger: "nvme-t2-transition".into(),
                source: "nvme-smart-log".into()
            },
            "{r:?}"
        );
        let r = run(&fx.def(&["sleep", "3"], 30), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE, 88 °C below the D40 cut with no throttle signal (D25): {r:?}"
        );
        assert!(
            r.last_samples
                .iter()
                .any(|s| s.temps_mc.values().any(|t| *t == 88_000)),
            "temperatures are recorded"
        );
        // The D40 twin: one degree more is at the cut and terminates.
        let fx = Fx::new("b-cut", 89_000);
        let r = run(&fx.def(&["sleep", "3"], 30), &fx.env(), hb());
        assert!(
            matches!(&r.end, EndReason::StartFailed { reason } if reason == "thermal-at-start:mlx5:0000:03:00.0:asic"),
            "DENY, 89 °C at the cut (D40): {r:?}"
        );
    }

    /// A smart-log loop whose T2 total time grows 1 s per second, as on fsp01 in window 4 with the card idle.
    fn t2_growing(fx: &Fx, name: &str) -> Vec<String> {
        let prefix = SMART.trim_end_matches("292610}");
        fx.script(
            name,
            &format!(
                "i=292610; while :; do printf '%s%s}}\\n' '{prefix}' \"$i\" || exit 3; echo -- || exit 4; sleep 1; i=$((i+1)); done"
            ),
        )
    }

    /// A smart-log loop whose warning-temperature time grows by one every second and whose T2 time grows 1 s per
    /// second (window 5's idle card); with `critical_after = Some(n)` the critical-temperature time steps to 1 after
    /// `n` reads.
    fn warning_series(fx: &Fx, name: &str, critical_after: Option<u32>) -> Vec<String> {
        let crit = critical_after.unwrap_or(1_000_000);
        fx.script(
            name,
            &format!(
                "i=292610; w=578; k=0; while :; do c=0; [ $k -ge {crit} ] && c=1; \
                 printf '{{\"critical_warning\":0,\"warning_temp_time\":%s,\"critical_comp_time\":%s,\"thm_temp1_trans_count\":86774,\"thm_temp2_trans_count\":20922,\"thm_temp1_total_time\":1056803,\"thm_temp2_total_time\":%s}}\\n' \"$w\" \"$c\" \"$i\" || exit 3; \
                 echo -- || exit 4; sleep 1; i=$((i+1)); w=$((w+1)); k=$((k+1)); done"
            ),
        )
    }

    /// A smart-log loop like [`warning_series`] whose `critical_warning` is `base` on every read, switching to `then`
    /// after `after` reads when given (D33).
    fn cw_series(fx: &Fx, name: &str, base: u64, then: Option<(u32, u64)>) -> Vec<String> {
        let (after, to) = then.unwrap_or((1_000_000, base));
        fx.script(
            name,
            &format!(
                "i=292610; w=578; k=0; while :; do cw={base}; [ $k -ge {after} ] && cw={to}; \
                 printf '{{\"critical_warning\":%s,\"warning_temp_time\":%s,\"critical_comp_time\":0,\"thm_temp1_trans_count\":86774,\"thm_temp2_trans_count\":20922,\"thm_temp1_total_time\":1056803,\"thm_temp2_total_time\":%s}}\\n' \"$cw\" \"$w\" \"$i\" || exit 3; \
                 echo -- || exit 4; sleep 1; i=$((i+1)); w=$((w+1)); k=$((k+1)); done"
            ),
        )
    }

    #[test]
    fn an_unreadable_smart_log_never_runs_the_workload() {
        // Fail closed (retro gate of #137/#158/#175; D25's source abort): no baseline document → no drive rules →
        // the workload never starts, in either mode. The workload would leave a marker if it ran.
        for mode in [OnThrottle::Stop, OnThrottle::Label] {
            for (name, body) in [
                ("smart-fails", "exit 1".to_owned()),
                (
                    "smart-garbage",
                    "while :; do echo 'not json'; echo --; sleep 0.3; done".to_owned(),
                ),
            ] {
                let fx = Fx::new(&format!("{name}-{mode:?}"), ASIC_BELOW_CUT);
                let mut env = fx.env();
                env.nvme_loop = fx.script(name, &body);
                let marker = fx.dir.join("ran");
                let mut d = fx.def(&["touch", marker.to_str().unwrap()], 30);
                d.on_throttle = mode;
                let r = run(&d, &env, hb());
                assert_eq!(
                    r.end,
                    EndReason::Aborted {
                        trigger: "source-unreadable".into(),
                        source: "nvme-smart-log".into()
                    },
                    "DENY ({name}, {mode:?}): {r:?}"
                );
                assert_eq!(
                    r.sources.get("nvme-smart-log").map(String::as_str),
                    Some("unreadable")
                );
                assert!(!marker.exists(), "{name}: the workload ran");
            }
        }
        // PRESERVE: a readable smart-log runs the workload (the default fixture source).
        let fx = Fx::new("smart-ok", ASIC_BELOW_CUT);
        let env = fx.env();
        let marker = fx.dir.join("ran");
        let d = fx.def(&["touch", marker.to_str().unwrap()], 30);
        let r = run(&d, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert!(marker.exists());
        assert_eq!(
            r.sources.get("nvme-smart-log").map(String::as_str),
            Some("ok")
        );
    }

    #[test]
    fn d34_bit1_is_a_throttle_signal_and_refuses_a_start() {
        // Operator decision, 1 November 2026 (D34): the boot SSD's over-temperature bit pulls back in `stop`,
        // labels in `label`, and a run never starts while it is set.
        for mode in [OnThrottle::Stop, OnThrottle::Label] {
            // Bit 1 already set at the baseline: no start, either mode.
            let fx = Fx::new(&format!("bit1-start-{mode:?}"), ASIC_BELOW_CUT);
            let mut env = fx.env();
            env.nvme_loop = cw_series(&fx, "smart-bit1-start", 2, None);
            let mut d = fx.def(&["sleep", "5"], 30);
            d.on_throttle = mode;
            let r = run(&d, &env, hb());
            assert_eq!(
                r.end,
                EndReason::StartFailed {
                    reason: format!("{} at start", guard::BIT1_TRIGGER)
                },
                "refused at start ({mode:?}): {r:?}"
            );
            assert_eq!(r.nvme_critical_warning.map(|c| c.baseline), Some(2));
        }
        // Bit 1 set after two reads.
        let fx = Fx::new("bit1-mid-stop", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = cw_series(&fx, "smart-bit1-mid", 0, Some((2, 2)));
        let mut d = fx.def(&["sleep", "20"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::PulledBack {
                trigger: guard::BIT1_TRIGGER.into(),
                source: "nvme-smart-log".into()
            },
            "DENY (stop): {r:?}"
        );
        let cw = r.nvme_critical_warning.expect("recorded");
        assert_eq!((cw.baseline, cw.seen_bits), (0, 2), "{cw:?}");
        let fx = Fx::new("bit1-mid-label", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = cw_series(&fx, "smart-bit1-mid-l", 0, Some((2, 2)));
        let mut d = fx.def(&["sleep", "5"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "label mode keeps going: {r:?}"
        );
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
        // PRESERVE: a series that never sets bit 1 completes unlabelled.
        let fx = Fx::new("bit1-never", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = cw_series(&fx, "smart-bit1-never", 0, None);
        let mut d = fx.def(&["sleep", "3"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        let r = run(&d, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert!(r.labels.is_empty(), "{r:?}");
    }

    #[test]
    fn d33_drive_failure_bits_abort_in_stop_and_label_modes() {
        // D33: every critical_warning bit other than bit 1 (here 2, 3, 0, 4 and a reserved bit) stops the run in every mode,
        // during the run and at the baseline sample.
        let cases = [
            (0b100_u64, "nvme-critical-warning-reliability"),
            (0b1000, "nvme-critical-warning-read-only"),
            (0b1, "nvme-critical-warning-spare"),
            // Every bit other than bit 1 aborts (SEAM-19 owner review of #175): bit 4 and a reserved bit.
            (1 << 4, "nvme-critical-warning-volatile-backup"),
            (1 << 6, "nvme-critical-warning-unknown-bit"),
        ];
        for mode in [OnThrottle::Stop, OnThrottle::Label] {
            for (bits, trigger) in cases {
                let fx = Fx::new(&format!("cw-{bits}-{mode:?}"), ASIC_BELOW_CUT);
                let mut env = fx.env();
                // Clear at the start; after two reads the failure bit arrives together with bit 1, and the abort
                // wins over the bit-1 pull-back (D33 before D34).
                env.nvme_loop = cw_series(&fx, "smart-cw", 0, Some((2, 2 | bits)));
                let mut d = fx.def(&["sleep", "20"], 30);
                d.nvme_t2_idle_rate = Some(1.0);
                d.on_throttle = mode;
                let r = run(&d, &env, hb());
                assert_eq!(
                    r.end,
                    EndReason::Aborted {
                        trigger: trigger.into(),
                        source: "nvme-smart-log".into()
                    },
                    "DENY ({mode:?}, {bits:#b}): {r:?}"
                );
                assert!(r.survivors.is_empty());
                assert_eq!(r.nvme_critical_warning.map(|c| c.seen_bits), Some(2 | bits));
            }
        }
        // A drive that already reports reliability degraded at the baseline is not run on.
        let fx = Fx::new("cw-baseline", ASIC_BELOW_CUT);
        let mut env = fx.env();
        // The kernel-log reader records its PID: an early abort must still end it (no `journalctl -f` left behind).
        // It publishes the PID by rename, so the file is whole or absent, and the smart-log stand-in gives the
        // baseline only once the file exists: the abort always comes after the reader is known to run. Under load the
        // abort could otherwise kill the reader before `echo` wrote the file, and `/proc/` of an empty PID always
        // exists (backstop-20261109T010005Z).
        let pid_file = fx.dir.join("klog.pid");
        let p = pid_file.display();
        env.journalctl = fx.script(
            "klog-pid",
            &format!("echo $$ > '{p}.tmp' && mv '{p}.tmp' '{p}'; exec sleep 600"),
        );
        let smart = cw_series(&fx, "smart-cw-base", 0b100, None);
        env.nvme_loop = fx.script(
            "smart-after-klog",
            &format!(
                "while [ ! -e '{p}' ]; do sleep 0.01; done; exec '{}' '{}'",
                smart[0], smart[1]
            ),
        );
        let mut d = fx.def(&["sleep", "20"], 30);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "nvme-critical-warning-reliability".into(),
                source: "nvme-smart-log".into()
            },
            "DENY at the baseline: {r:?}"
        );
        let raw = fs::read_to_string(&pid_file)
            .expect("the reader published its PID before the baseline");
        let pid: u32 = raw
            .trim()
            .parse()
            .unwrap_or_else(|e| panic!("the reader's PID file holds {raw:?}: {e}"));
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "kernel-log reader {pid} outlived the guard"
        );
        // PRESERVE: in label mode an ordinary throttle signal (a kernel temp_warn) still only labels the run.
        let fx = Fx::new("cw-label-keep", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.journalctl = fx.script(
            "klog-warn-cw",
            "sleep 1; echo 'mlx5_core 0000:03:00.0: temp_warn:165: High temperature'; exec sleep 600",
        );
        let mut d = fx.def(&["sleep", "3"], 30);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
    }

    #[test]
    fn d32_a_warning_time_series_alone_does_not_trip() {
        // Operator decision, 1 November 2026 (D32): warning-temperature time is recorded, never a pull-back.
        let fx = Fx::new("warn", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = warning_series(&fx, "smart-warn", None);
        let mut d = fx.def(&["sleep", "6"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert!(r.labels.is_empty() && r.throttle_signals.is_empty());
        let w = r.nvme_warning.expect("warning time is recorded");
        assert!(w.end > w.baseline, "{w:?}");
        let rate = w.window_rate.expect("a rate");
        assert!(
            (30.0..=90.0).contains(&rate),
            "about 60 per minute in this fixture: {w:?}"
        );
    }

    #[test]
    fn d32_critical_time_aborts_in_stop_and_label_modes() {
        // Drive protection (D32, XO answer of 1 November 2026): critical time stops the run in every mode.
        for mode in [OnThrottle::Stop, OnThrottle::Label] {
            let fx = Fx::new(&format!("crit-{mode:?}"), ASIC_BELOW_CUT);
            let mut env = fx.env();
            env.nvme_loop = warning_series(&fx, "smart-crit", Some(2));
            let mut d = fx.def(&["sleep", "20"], 30);
            d.nvme_t2_idle_rate = Some(1.0);
            d.on_throttle = mode;
            let r = run(&d, &env, hb());
            assert_eq!(
                r.end,
                EndReason::Aborted {
                    trigger: "nvme-critical-temperature-time".into(),
                    source: "nvme-smart-log".into()
                },
                "DENY ({mode:?}): {r:?}"
            );
            assert!(r.survivors.is_empty());
            // D40: reaching the drive's CCTEMP is also a thermal end: recorded as the trip, with the re-entry marker.
            assert_eq!(
                r.thermal
                    .as_ref()
                    .and_then(|t| t.trip.as_ref())
                    .map(|t| t.trigger.as_str()),
                Some("nvme-critical-composite-time"),
                "{r:?}"
            );
            assert!(
                fx.dir
                    .join("state/nv-stx-card-guard")
                    .join(THERMAL_MARKER)
                    .exists()
            );
        }
        // PRESERVE: in label mode an ordinary throttle signal (a kernel temp_warn) still only labels the run.
        let fx = Fx::new("crit-label-keep", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.journalctl = fx.script("klog-warn-l", "sleep 1; echo 'mlx5_core 0000:03:00.0: temp_warn:165: High temperature'; exec sleep 600");
        let mut d = fx.def(&["sleep", "3"], 30);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
    }

    #[test]
    fn t2_idle_rate_series_does_not_trip() {
        // Operator decision, 1 November 2026 (13:28): T2-time growth at the pre-window idle rate is not throttling.
        let fx = Fx::new("t2idle", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = t2_growing(&fx, "smart-t2-idle");
        let mut d = fx.def(&["sleep", "6"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert!(r.labels.is_empty());
        let t2 = r.nvme_t2.expect("the T2 rates are recorded");
        assert_eq!(t2.idle_rate, Some(1.0));
        assert_eq!(t2.margin, guard::DEFAULT_T2_RATE_MARGIN);
        let rate = t2.window_rate.expect("an in-window rate");
        assert!(
            (0.5..=1.2).contains(&rate),
            "the in-window rate is about 1 s/s: {t2:?}"
        );
        assert!(t2.end_t2_time > t2.baseline_t2_time);
    }

    #[test]
    fn t2_above_idle_rate_series_trips() {
        let fx = Fx::new("t2above", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = t2_growing(&fx, "smart-t2-above");
        let mut d = fx.def(&["sleep", "20"], 30);
        d.nvme_t2_idle_rate = Some(0.1); // measured idle rate well below the 1 s/s the series grows at
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::PulledBack {
                trigger: "nvme-t2-time-above-idle-rate".into(),
                source: "nvme-smart-log".into()
            },
            "DENY: {r:?}"
        );
        assert_eq!(r.labels, vec!["throttled".to_owned()]);
        assert!(r.survivors.is_empty());
        assert_eq!(r.nvme_t2.and_then(|t| t.idle_rate), Some(0.1));
    }

    #[test]
    fn temp_warn_still_trips_with_an_idle_rate_set() {
        // Every other trigger is unchanged: a new mlx5 temp_warn pulls back at once, idle rate or not.
        let fx = Fx::new("t2warn", ASIC_BELOW_CUT);
        let mut env = fx.env();
        env.nvme_loop = t2_growing(&fx, "smart-t2-warn");
        env.journalctl = fx.script("klog-hot-t2", "sleep 1; echo 'mlx5_core 0000:03:00.0: temp_warn:165: High temperature on sensors with bit set 0 1'; exec sleep 600");
        let mut d = fx.def(&["sleep", "20"], 30);
        d.nvme_t2_idle_rate = Some(1.0);
        let r = run(&d, &env, hb());
        assert_eq!(
            r.end,
            EndReason::PulledBack {
                trigger: "kernel-thermal-message".into(),
                source: "kernel-log".into()
            },
            "DENY: {r:?}"
        );
    }

    #[test]
    fn f09_c_kernel_nvme_reset_aborts() {
        let fx = Fx::new("c", 80_000);
        let mut env = fx.env();
        env.journalctl = fx.script(
            "klog-reset",
            "sleep 1; echo 'nvme nvme0: I/O 12 QID 3 timeout, reset controller'; exec sleep 600",
        );
        let r = run(&fx.def(&["sleep", "30"], 30), &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "nvme-reset-or-timeout".into(),
                source: "kernel-log".into()
            },
            "{r:?}"
        );
        assert!(r.labels.is_empty(), "an abort is not a pull-back");
    }

    #[test]
    fn f09_d_missing_devices_abort() {
        let fx = Fx::new("d", 80_000);
        let mut d = fx.def(&["sleep", "2"], 30);
        d.uses_data_disk = true;
        d.data_nqn = Some("nqn.2026-07.example.invalid.bf3:kingston1tb".into());
        let r = run(&d, &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: both devices present: {r:?}"
        );
        d.data_nqn = Some("nqn.other".into());
        let r = run(&d, &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "data-disk-missing".into(),
                source: "sysfs".into()
            }
        );
        fs::remove_dir_all(fx.dir.join("sys/class/nvme/nvme0")).unwrap();
        let r = run(&fx.def(&["sleep", "2"], 30), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "nvme0-missing".into(),
                source: "sysfs".into()
            }
        );
    }

    #[test]
    fn f09_e_stale_source_aborts_within_four_seconds() {
        let fx = Fx::new("e", 80_000);
        let mut env = fx.env();
        env.nvme_loop = fx.script("smart-once", &format!("echo '{SMART}'; echo --; sleep 8"));
        let t = Instant::now();
        let r = run(&fx.def(&["sleep", "30"], 30), &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-stale".into(),
                source: "nvme-smart-log".into()
            },
            "{r:?}"
        );
        assert!(
            t.elapsed() < Duration::from_secs(8),
            "stale after > 2 s, well before the 30 s workload"
        );
    }

    #[test]
    fn f08_max_duration_kills_the_whole_group() {
        let fx = Fx::new("f", 80_000);
        let r = run(
            &fx.def(&["/bin/sh", "-c", "sleep 100 & sleep 100"], 2),
            &fx.env(),
            hb(),
        );
        assert_eq!(r.end, EndReason::MaxDuration {}, "{r:?}");
        assert!(
            r.survivors.is_empty(),
            "no process of the group survives: {:?}",
            r.survivors
        );
        assert!((2.0..6.0).contains(&r.duration_s), "{}", r.duration_s);
    }

    #[test]
    fn f08_heartbeat_eof_kills_and_heartbeats_keep_it_running() {
        let fx = Fx::new("h", 80_000);
        let eof: Box<dyn BufRead + Send> = Box::new(BufReader::new(Ticker {
            every: Duration::from_millis(10),
            count: Some(0),
            pending: Vec::new(),
        }));
        let r = run(&fx.def(&["sleep", "30"], 30), &fx.env(), eof);
        assert_eq!(r.end, EndReason::HeartbeatLost {}, "{r:?}");
        let r = run(&fx.def(&["sleep", "2"], 30), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
    }

    #[test]
    fn privileged_sampler_ends_itself_after_the_guard() {
        let fx = Fx::new("p", 80_000);
        let r = run(&fx.def(&["sleep", "1"], 30), &fx.env(), hb());
        assert_eq!(
            r.privileged_sampler_exited,
            Some(true),
            "the loop exits on its broken pipe: {r:?}"
        );
    }

    #[test]
    fn result_and_samples_written_and_fixture_marked() {
        let fx = Fx::new("w", 80_000);
        let r = run(&fx.def(&["sleep", "2"], 30), &fx.env(), hb());
        let body = fs::read_to_string(fx.dir.join("out/result.json")).unwrap();
        let back: GuardResult = serde_json::from_str(&body).unwrap();
        // Field-wise: f64 samples may differ in the last bit through JSON.
        assert_eq!(
            (&back.end, &back.labels, &back.sources, &back.survivors),
            (&r.end, &r.labels, &r.sources, &r.survivors)
        );
        assert_eq!(back.last_samples.len(), r.last_samples.len());
        assert!(back.fixture_root.is_some(), "a fixture run is marked");
        assert_eq!(
            back.sources.get("cooling").map(String::as_str),
            Some("cannot-signal")
        );
        assert_eq!(
            back.sources.get("cpufreq").map(String::as_str),
            Some("not-exposed")
        );
        assert!(
            fs::read_to_string(fx.dir.join("out/samples.jsonl"))
                .unwrap()
                .lines()
                .count()
                >= 1
        );
    }

    #[test]
    fn bad_definition_never_starts() {
        let fx = Fx::new("x", 80_000);
        let mut d = fx.def(&["sleep", "1"], 30);
        d.stop_units = vec!["ovs-vswitchd.service".into()];
        let r = run(&d, &fx.env(), hb());
        assert!(matches!(r.end, EndReason::StartFailed { .. }), "{r:?}");
    }

    #[test]
    fn probes_report_each_check() {
        let fx = Fx::new("q", 80_000);
        let mut env = fx.env();
        env.journalctl = vec!["/bin/true".into()];
        let p = probes(&fx.def(&["sleep", "1"], 30), &env);
        let get = |n: &str| p.iter().find(|x| x.name == n).map(|x| x.result.clone());
        assert_eq!(get("boot-nvme-present"), Some(ProbeResult::Healthy {}));
        assert_eq!(
            get("nvme-smart-readable"),
            Some(ProbeResult::Healthy {}),
            "{p:?}"
        );
        assert_eq!(get("kernel-log-readable"), Some(ProbeResult::Healthy {}));
        assert!(
            p.iter().all(|x| x.name != "thermal-below-limit"),
            "no temperature probe (D25)"
        );
        fs::remove_file(fx.dir.join("dev/nvme0n1")).unwrap();
        let p = probes(&fx.def(&["sleep", "1"], 30), &env);
        assert!(
            matches!(p[0].result, ProbeResult::Unhealthy { .. }),
            "DENY: nvme0 namespace gone"
        );
    }

    /// A qualified instance-store model string for the host fixtures (a test value, not a claim about EC2).
    const IS_MODEL: &str = "Fixture Instance Storage";

    /// A host fixture: no `nvme0` at all, the guard device `nvme1n1` with controller model `model`.
    fn host_fx(name: &str, model: Option<&str>) -> Fx {
        let fx = Fx::new(name, 60_000);
        fs::remove_dir_all(fx.dir.join("sys/class/nvme/nvme0")).unwrap();
        fs::remove_file(fx.dir.join("dev/nvme0n1")).unwrap();
        fs::write(fx.dir.join("dev/nvme1n1"), "").unwrap();
        fs::create_dir_all(fx.dir.join("sys/block/nvme1n1/device")).unwrap();
        // Without multipath the block device's and the same-index controller's models agree; the mismatch case
        // overrides the controller's.
        if let Some(m) = model {
            for p in [
                "sys/block/nvme1n1/device/model",
                "sys/class/nvme/nvme1/model",
            ] {
                fs::write(fx.dir.join(p), format!("{m}\n")).unwrap();
            }
        }
        fx
    }

    fn host_def(fx: &Fx, workload: &[&str], models: &[&str]) -> RunDefinition {
        let mut d = fx.def(workload, 30);
        d.guard_profile = GuardProfile::Host;
        d.guard_device = Some("/dev/nvme1n1".into());
        d.instance_store_models = models.iter().map(|m| (*m).to_owned()).collect();
        d
    }

    /// The host profile's environment: the fixture's sources with no devlink command (as `Env::for_def` builds it).
    fn host_env(fx: &Fx) -> Env {
        let mut env = fx.env();
        env.devlink = Vec::new();
        env
    }

    /// CT-DEP-73 (SEAM-19 INV-DEP-59): the guard profiles stay separate.
    #[test]
    fn ct_dep_73_guard_profiles_stay_separate() {
        use nv_stx_testkit::runner::guard_sources_probe;
        let healthy = |p: &ProbeRecord| matches!(p.result, ProbeResult::Healthy {});
        // PRESERVE (card): the card profile reads devlink and completes; its sources pass the card probe.
        let fx = Fx::new("ct73-card", 60_000);
        let card = fx.def(&["sleep", "2"], 30);
        let r = run(&card, &fx.env(), hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(r.sources.get("devlink").map(String::as_str), Some("ok"));
        assert!(healthy(&guard_sources_probe(&card, &r.sources)));
        // PRESERVE (card): a synthetic mlx5 fw_fatal increment still aborts (the baseline reads 0, later samples 1).
        let mut env = fx.env();
        let n = fx.dir.join("devlink-calls");
        env.devlink = fx.script(
            "devlink-rising",
            &format!(
                r#"if [ -f '{0}' ]; then e=1; else e=0; touch '{0}'; fi; echo "{{\"health\":{{\"pci/0000:03:00.0\":[{{\"reporter\":\"fw_fatal\",\"error\":$e}}]}}}}""#,
                n.display()
            ),
        );
        let r = run(&fx.def(&["sleep", "30"], 30), &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "mlx5-fw-fatal-error".into(),
                source: "devlink".into()
            },
            "{r:?}"
        );
        // DENY (card): devlink unreadable → recorded `unreadable`, and the card probe is unhealthy (no Pass).
        let mut env = fx.env();
        env.devlink = fx.script("devlink-broken", "exit 1");
        let r = run(&card, &env, hb());
        assert_eq!(
            r.sources.get("devlink").map(String::as_str),
            Some("unreadable")
        );
        assert!(
            !healthy(&guard_sources_probe(&card, &r.sources)),
            "DENY: card without devlink"
        );
        drop(fx);

        // PRESERVE (host): no nvme0, no devlink command, guard device nvme1n1 → completes, no devlink source.
        let fx = host_fx("ct73-host", Some(IS_MODEL));
        let host = host_def(&fx, &["sleep", "2"], &[IS_MODEL]);
        let r = run(&host, &host_env(&fx), hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert!(!r.sources.contains_key("devlink"), "{:?}", r.sources);
        assert!(healthy(&guard_sources_probe(&host, &r.sources)));
        // DENY: the same host sources graded as a card run are unhealthy (devlink absent): the profiles never mix.
        assert!(!healthy(&guard_sources_probe(&card, &r.sources)));
        // DENY (host): an unreadable required source aborts `source-unreadable` before the workload.
        let mut env = host_env(&fx);
        env.journalctl = vec!["/nonexistent/journalctl".into()];
        let r = run(&host, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-unreadable".into(),
                source: "kernel-log".into()
            },
            "{r:?}"
        );
        let mut env = host_env(&fx);
        env.nvme_loop = fx.script("smart-none", "exit 3");
        let r = run(&host, &env, hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-unreadable".into(),
                source: "nvme-smart-log".into()
            },
            "DENY: no smart-log without smart_log_not_exposed_ok: {r:?}"
        );
        // PRESERVE (host): a declared no-smart-log guard device proceeds, recording the marker.
        let mut nx = host.clone();
        nx.smart_log_not_exposed_ok = true;
        let r = run(&nx, &env, hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(
            r.sources.get("nvme-smart-log").map(String::as_str),
            Some(guard::SMART_LOG_NOT_EXPOSED)
        );
        assert!(healthy(&guard_sources_probe(&nx, &r.sources)));
        // ... and only with the declaration: the same sources under `host` without it are unhealthy.
        assert!(!healthy(&guard_sources_probe(&host, &r.sources)));
    }

    /// CT-DEP-74 (SEAM-19 INV-DEP-60): the host data device is classified by its controller model and fails closed.
    #[test]
    fn ct_dep_74_data_device_classification_fails_closed() {
        let not_is = |r: &GuardResult, class: &str| {
            r.end
                == EndReason::StartFailed {
                    reason: format!("data-device-not-instance-store:{class}"),
                }
        };
        // PRESERVE: a listed model proceeds.
        let fx = host_fx("ct74-ok", Some(IS_MODEL));
        let r = run(
            &host_def(&fx, &["sleep", "1"], &[IS_MODEL]),
            &host_env(&fx),
            hb(),
        );
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        drop(fx);
        // DENY: EBS, even when the list names it.
        let fx = host_fx("ct74-ebs", Some(guard::EBS_NVME_MODEL));
        let r = run(
            &host_def(&fx, &["sleep", "1"], &[guard::EBS_NVME_MODEL, IS_MODEL]),
            &host_env(&fx),
            hb(),
        );
        assert!(not_is(&r, "ebs"), "{r:?}");
        drop(fx);
        // DENY: an unknown model, an unreadable model, and an empty list.
        let fx = host_fx("ct74-unknown", Some("Some Other NVMe"));
        let r = run(
            &host_def(&fx, &["sleep", "1"], &[IS_MODEL]),
            &host_env(&fx),
            hb(),
        );
        assert!(not_is(&r, "unknown"), "{r:?}");
        drop(fx);
        let fx = host_fx("ct74-unreadable", None);
        let r = run(
            &host_def(&fx, &["sleep", "1"], &[IS_MODEL]),
            &host_env(&fx),
            hb(),
        );
        assert!(not_is(&r, "unknown"), "{r:?}");
        drop(fx);
        // DENY (mismatched index, native multipath): the namespace nvme1n1's own device is EBS while the controller
        // named after its index, nvme1, reports an instance-store model. The block device's model decides.
        let fx = host_fx("ct74-mismatch", Some(guard::EBS_NVME_MODEL));
        fs::write(
            fx.dir.join("sys/class/nvme/nvme1/model"),
            format!("{IS_MODEL}\n"),
        )
        .unwrap();
        let r = run(
            &host_def(&fx, &["sleep", "1"], &[IS_MODEL]),
            &host_env(&fx),
            hb(),
        );
        assert!(
            not_is(&r, "ebs"),
            "DENY: the namespace's own model, not nvme<index>'s: {r:?}"
        );
        drop(fx);
        let fx = host_fx("ct74-empty", Some(IS_MODEL));
        let r = run(&host_def(&fx, &["sleep", "1"], &[]), &host_env(&fx), hb());
        assert!(
            not_is(&r, "unknown"),
            "DENY: empty list makes nothing eligible: {r:?}"
        );
        // The workload never started in any DENY case.
        assert!(!fx.dir.join("out/workload.stdout").exists());
    }

    /// The host profile's probes check the guard device, never nvme0.
    #[test]
    fn host_probes_check_the_guard_device() {
        let fx = host_fx("hprobe", Some(IS_MODEL));
        let d = host_def(&fx, &["sleep", "1"], &[IS_MODEL]);
        let p = probes(&d, &host_env(&fx));
        assert_eq!(p[0].name, "guard-device-present");
        assert!(matches!(p[0].result, ProbeResult::Healthy {}), "{p:?}");
        fs::remove_file(fx.dir.join("dev/nvme1n1")).unwrap();
        let p = probes(&d, &host_env(&fx));
        assert!(
            matches!(p[0].result, ProbeResult::Unhealthy { .. }),
            "DENY: guard device gone"
        );
    }

    /// A workload that writes `value` to the fixture file `rel` after one second, then runs `tail` (a shell
    /// fragment). `ran` is created first, so a test can tell whether the workload started.
    fn heat(fx: &Fx, rel: &str, value: &str, tail: &str) -> Vec<String> {
        let d = fx.dir.display();
        fx.script(
            &format!("heat-{}", rel.replace('/', "_")),
            &format!("touch '{d}/ran'; sleep 1; printf '%s\\n' '{value}' > '{d}/{rel}'; {tail}"),
        )
    }

    fn marker(fx: &Fx) -> PathBuf {
        fx.dir.join("state/nv-stx-card-guard").join(THERMAL_MARKER)
    }

    const ASIC0: &str = "sys/class/hwmon/hwmon2/temp1_input";

    /// CT-DEP-88 (SEAM-19 INV-DEP-68; operator decision, 5 November 2026 (D40), margin 2 °C, q5): the ASIC reaching
    /// crit − 2 = 89 °C mid-run kills the workload's group at once (a TERM-ignoring workload with a 20 s grace dies in
    /// well under that), records the reading and leaves the re-entry marker; 88 °C (crit − 3) completes with the series
    /// and headroom recorded.
    #[test]
    fn ct_dep_88_the_cut_terminates_at_once_and_one_degree_below_completes() {
        let fx = Fx::new("d40-cut", 70_000);
        let w = heat(&fx, ASIC0, "89000", "trap '' TERM; sleep 30; sleep 30");
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.grace_s = 20;
        let t = Instant::now();
        let r = run(&d, &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert!(
            t.elapsed() < Duration::from_secs(10),
            "killed at once, no SIGTERM grace: {:?}",
            t.elapsed()
        );
        assert!(r.survivors.is_empty(), "{r:?}");
        let th = r.thermal.as_ref().expect("the thermal record");
        let trip = th.trip.as_ref().expect("the trip");
        assert_eq!(
            (
                trip.trigger.as_str(),
                trip.sensor.as_str(),
                trip.reading_mc,
                trip.crit_mc,
                trip.cut_mc
            ),
            (
                "thermal-critical-margin",
                "mlx5:0000:03:00.0:asic",
                Some(89_000),
                91_000,
                89_000
            )
        );
        assert_eq!(th.max_mc, Some(89_000));
        assert_eq!(th.min_headroom_mc, Some(0));
        assert_eq!(th.margin_c, 2.0);
        assert!(marker(&fx).exists(), "the re-entry marker");
        let series = fs::read_to_string(fx.dir.join("out/samples.jsonl")).unwrap();
        assert!(
            series
                .lines()
                .last()
                .unwrap()
                .contains("\"thermal_max_mc\":89000"),
            "{series}"
        );

        // PRESERVE: 88 °C, one degree below the cut, completes; nothing is marked.
        let fx = Fx::new("d40-below", 70_000);
        let w = heat(&fx, ASIC0, "88000", "sleep 3");
        let r = run(
            &fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60),
            &fx.env(),
            hb(),
        );
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let th = r.thermal.as_ref().expect("the thermal record");
        assert_eq!(
            (
                th.max_mc,
                th.hottest.as_deref(),
                th.min_headroom_mc,
                th.trip.as_ref()
            ),
            (
                Some(88_000),
                Some("mlx5:0000:03:00.0:asic"),
                Some(1_000),
                None
            )
        );
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("ok")
        );
        assert!(!marker(&fx).exists());
        assert!(
            r.last_samples
                .iter()
                .all(|s| s.thermal_headroom_mc.is_some()),
            "{r:?}"
        );
    }

    /// A different margin moves the cut (D40: the margin is the definition's): with 3 °C the ASIC at 87 °C runs on and
    /// 88 °C (which margin 2 lets run) terminates.
    #[test]
    fn ct_dep_88_the_margin_moves_the_cut() {
        let fx = Fx::new("d40-m3", 70_000);
        let w = heat(&fx, ASIC0, "87000", "sleep 3");
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.thermal_margin_c = Some(3.0);
        let r = run(&d, &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let fx = Fx::new("d40-m3-cut", 70_000);
        let w = heat(&fx, ASIC0, "88000", "sleep 30");
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.thermal_margin_c = Some(3.0);
        let r = run(&d, &fx.env(), hb());
        assert!(
            matches!(&r.end, EndReason::Aborted { trigger, .. } if trigger == THERMAL_ABORT),
            "DENY: {r:?}"
        );
    }

    /// A crit alarm terminates in label mode too (the rule is not a throttle signal); a watched sensor that goes
    /// unread aborts as a stale source; the excluded NVMe-oF controller going unread does not.
    #[test]
    fn ct_dep_88_crit_alarm_and_stale_sensor() {
        let fx = Fx::new("d40-alarm", 70_000);
        let w = heat(
            &fx,
            "sys/class/hwmon/hwmon3/temp2_crit_alarm",
            "1",
            "sleep 30",
        );
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.on_throttle = OnThrottle::Label;
        let r = run(&d, &fx.env(), hb());
        assert!(
            matches!(&r.end, EndReason::Aborted { trigger, .. } if trigger == THERMAL_ABORT),
            "DENY: {r:?}"
        );
        let trip = r.thermal.and_then(|t| t.trip).expect("the trip");
        assert_eq!(
            (trip.trigger.as_str(), trip.sensor.as_str()),
            ("thermal-crit-alarm", "mlx5:0000:03:00.1:Module1")
        );

        let fx = Fx::new("d40-stale", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "gone",
            &format!("sleep 1; rm '{d0}/sys/class/thermal/thermal_zone7/temp'; sleep 30"),
        );
        let r = run(
            &fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60),
            &fx.env(),
            hb(),
        );
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-stale".into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert!(r.duration_s < 6.0, "{r:?}");
        assert!(
            !marker(&fx).exists(),
            "a stale sensor is NoData, not a thermal abort"
        );

        let fx = Fx::new("d40-excluded", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "gone-x",
            &format!("sleep 1; rm '{d0}/sys/class/hwmon/hwmon5/temp1_input'; sleep 4"),
        );
        let r = run(
            &fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60),
            &fx.env(),
            hb(),
        );
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let th = r.thermal.expect("the thermal record");
        let x = th
            .sensors
            .iter()
            .find(|p| p.key == "nvme:nvme1:Composite")
            .expect("recorded");
        assert_eq!(x.action, guard::ThermalAction::Exclude);
        assert!(x.reason.contains("NVMe-oF"), "{x:?}");
    }

    /// The start refusals, each paired with the healthy start: a watched sensor without its crit, no rules (the
    /// NVMe-oF controller is then watched and has none), no margin, a reading already at the cut, a pending marker.
    #[test]
    fn ct_dep_88_refusals_at_start() {
        let fx = Fx::new("d40-start", 70_000);
        let ok = fx.def(&["sleep", "1"], 30);
        let r = run(&ok, &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let n = r.thermal.as_ref().map(|t| t.sensors.len());
        assert_eq!(
            n,
            Some(2 + 4 + 1 + 16 + 16),
            "every sensor with its rule: {r:?}"
        );
        let w = fx.script("w-ran", &format!("touch '{}/ran'", fx.dir.display()));
        let wd = |d: &RunDefinition| {
            let mut d = d.clone();
            d.workload = w.clone();
            d
        };
        let refused = |d: &RunDefinition, want: &str| {
            let r = run(&wd(d), &fx.env(), hb());
            assert!(
                matches!(&r.end, EndReason::StartFailed { reason } if reason.contains(want)),
                "DENY {want}: {r:?}"
            );
            assert!(
                !fx.dir.join("ran").exists(),
                "the workload never started ({want})"
            );
        };
        let mut d = ok.clone();
        d.thermal_rules.clear();
        refused(&d, "thermal-threshold-missing:nvme:nvme1:Composite");
        let mut d = ok.clone();
        d.thermal_margin_c = None;
        refused(&d, "thermal_margin_c");
        fs::remove_file(fx.dir.join("sys/class/hwmon/hwmon2/temp2_crit")).unwrap();
        refused(&ok, "thermal-threshold-missing:mlx5:0000:03:00.0:Module0");
        fs::write(fx.dir.join("sys/class/hwmon/hwmon2/temp2_crit"), "70000\n").unwrap();
        fs::write(
            fx.dir.join("sys/class/thermal/thermal_zone15/temp"),
            "103000\n",
        )
        .unwrap();
        refused(&ok, "thermal-at-start:thermal_zone15");
        fs::write(
            fx.dir.join("sys/class/thermal/thermal_zone15/temp"),
            "65000\n",
        )
        .unwrap();
        fs::create_dir_all(marker(&fx).parent().unwrap()).unwrap();
        fs::write(marker(&fx), "{}").unwrap();
        refused(&ok, "thermal-reentry-pending");
        fs::remove_file(marker(&fx)).unwrap();
        let r = run(&wd(&ok), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE again: {r:?}"
        );
        assert!(
            !marker(&fx).parent().unwrap().join(THERMAL_PROBE).exists(),
            "the write probe is removed after a good start"
        );
        // A marker directory that takes no write refuses the start: a trip could not leave its re-entry hold.
        use std::os::unix::fs::PermissionsExt;
        let state = marker(&fx).parent().unwrap().to_path_buf();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(
            fs::write(state.join("oracle"), "").is_err(),
            "harness: the 0500 directory must refuse this uid's write (a root test run proves nothing here)"
        );
        fs::remove_file(fx.dir.join("ran")).unwrap();
        refused(&ok, "thermal-state-unwritable:permission denied");
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        let r = run(&wd(&ok), &fx.env(), hb());
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE once writable again: {r:?}"
        );
    }

    /// D40's re-entry: `thermal-clear` lifts the marker only after every watched sensor stayed below its warning
    /// point for `thermal_reentry_s` (2 s in the fixture); still hot, it gives up and keeps the marker; a closed stdin
    /// ends it; with no marker it has nothing to do.
    #[test]
    fn ct_dep_88_thermal_clear_waits_out_the_reentry() {
        let fx = Fx::new("d40-clear", 70_000);
        let d = fx.def(&["sleep", "1"], 30);
        let c = thermal_clear(&d, &fx.env(), hb());
        assert!(c.cleared && c.waited_s < 1.0, "nothing pending: {c:?}");
        fs::create_dir_all(marker(&fx).parent().unwrap()).unwrap();
        fs::write(marker(&fx), "{}").unwrap();
        // Hot: the ASIC at its cut (the mlx5 sensors expose no warning point, so the cut is it).
        fs::write(fx.dir.join(ASIC0), "89000\n").unwrap();
        let c = thermal_clear(&d, &fx.env(), hb());
        assert_eq!(
            (c.cleared, c.reason.as_deref()),
            (false, Some("thermal-reentry-timeout")),
            "{c:?}"
        );
        assert!(c.waited_s >= 6.0, "{c:?}");
        assert!(marker(&fx).exists(), "DENY: still hot, the marker stays");
        let eof: Box<dyn BufRead + Send> = Box::new(BufReader::new(Ticker {
            every: Duration::from_millis(1),
            count: Some(0),
            pending: Vec::new(),
        }));
        let c = thermal_clear(&d, &fx.env(), eof);
        assert_eq!(
            (c.cleared, c.reason.as_deref()),
            (false, Some("stdin-closed")),
            "{c:?}"
        );
        assert!(marker(&fx).exists());
        // Cooled: below every warning point for 2 s → cleared, and a fresh run starts.
        fs::write(fx.dir.join(ASIC0), "70000\n").unwrap();
        let c = thermal_clear(&d, &fx.env(), hb());
        assert!(c.cleared, "PRESERVE: {c:?}");
        assert!(c.waited_s >= 2.0, "the full re-entry time: {c:?}");
        assert!(!marker(&fx).exists());
        let r = run(&d, &fx.env(), hb());
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
    }

    /// Runs card-guard on its own thread and waits at most `limit`: a guard that never returns fails the test instead
    /// of hanging it (#703 HIGH: a hung read blinded the whole guard).
    fn run_bounded(d: RunDefinition, env: Env, limit: Duration) -> GuardResult {
        let (tx, rx) = std::sync::mpsc::channel();
        let stalls = Arc::new(AtomicU64::new(0));
        let s = stalls.clone();
        std::thread::spawn(move || {
            let on_stall: Arc<dyn Fn(GuardResult) + Send + Sync> = Arc::new(move |_| {
                s.fetch_add(1, Ordering::SeqCst);
            });
            let _ = tx.send(run_with(&d, &env, hb(), on_stall));
        });
        let r = rx
            .recv_timeout(limit)
            .expect("card-guard never ended: a sensor read blinded the guard");
        assert_eq!(
            stalls.load(Ordering::SeqCst),
            0,
            "the dead man never fires on a loop that keeps passing: {r:?}"
        );
        r
    }

    /// A workload that, one second in, replaces PF0's ASIC input with a FIFO (`ran` first, `swapped` after), then runs
    /// `tail`.
    fn fifo_swap(fx: &Fx, tail: &str) -> Vec<String> {
        let d = fx.dir.display();
        fx.script(
            "fifo-swap",
            &format!(
                "touch '{d}/ran'; sleep 1; rm -f '{d}/{ASIC0}'; mkfifo '{d}/{ASIC0}'; touch '{d}/swapped'; {tail}"
            ),
        )
    }

    /// Lets a reader still blocked on the FIFO go (a harness tidy-up; never part of a verdict).
    fn release_fifo(fx: &Fx) {
        let _ = Command::new("timeout")
            .args([
                "2",
                "sh",
                "-c",
                &format!("printf '70000\\n' > '{}/{ASIC0}'", fx.dir.display()),
            ])
            .status();
    }

    fn stale_temperatures() -> EndReason {
        EndReason::Aborted {
            trigger: "source-stale".into(),
            source: "temperatures".into(),
        }
    }

    /// CT-DEP-88 (#703 review HIGH; XO, 5 November 2026): a watched read that never returns ends the run
    /// `source-stale` (`temperatures`) within 4 s of the swap, and the workload's group is gone. The swap is 1 s after
    /// the workload starts, so `duration_s` (from the workload start) stays under 5 s.
    #[test]
    fn ct_dep_88_a_sensor_read_that_never_returns_ends_source_stale() {
        let fx = Fx::new("d40-fifo", 70_000);
        let w = fifo_swap(&fx, "sleep 30");
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 20);
        let r = run_bounded(d, fx.env(), Duration::from_secs(30));
        release_fifo(&fx);
        assert!(fx.dir.join("swapped").exists(), "harness: the swap ran");
        assert_eq!(r.end, stale_temperatures(), "DENY: {r:?}");
        assert!(r.duration_s < 5.0, "within 4 s of the swap: {r:?}");
        assert!(r.survivors.is_empty(), "{r:?}");
    }

    /// CT-DEP-88 (#703 review HIGH, nv-stx's probe slice 1105-201131-d21d3d): a sensor fed only every 8 s (each read
    /// completes, late) ends `source-stale` within 4 s of the swap, never `MaxDuration` (20 s) with a reset clock.
    #[test]
    fn ct_dep_88_an_eight_second_sensor_feed_ends_source_stale() {
        let fx = Fx::new("d40-feed", 70_000);
        let d0 = fx.dir.display();
        let w = fifo_swap(
            &fx,
            &format!("(while :; do sleep 8; printf '70000\\n' > '{d0}/{ASIC0}'; done) & sleep 30"),
        );
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 20);
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        release_fifo(&fx);
        assert_eq!(r.end, stale_temperatures(), "DENY: {r:?}");
        assert!(r.duration_s < 5.0, "within 4 s of the swap: {r:?}");
        assert!(r.survivors.is_empty(), "{r:?}");
    }

    /// SEAM-19 INV-DEP-68 (#703; XO: "staleness counts from the timestamp of the last good sample, not from when a
    /// read completes"): a sensor fed every 1.8 s answers each read in under 2 s, but just before each answer its last
    /// good value comes from a read that started about 3.3 s earlier, so it is stale. A clock taken at completion, or
    /// when the loop sees the value, would let it run to `MaxDuration`.
    #[test]
    fn ct_dep_88_freshness_is_the_start_of_the_read() {
        let fx = Fx::new("d40-start-stamp", 70_000);
        let d0 = fx.dir.display();
        let w = fifo_swap(
            &fx,
            &format!(
                "(while :; do sleep 1.8; printf '70000\\n' > '{d0}/{ASIC0}'; done) & sleep 30"
            ),
        );
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 15);
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        release_fifo(&fx);
        assert_eq!(r.end, stale_temperatures(), "DENY: {r:?}");
        assert!(r.duration_s < 10.0, "{r:?}");
    }

    /// The sweep's stamp is the start of each read (#703; XO): an input that answers only after about 1 s still carries
    /// the instant its read began, and the value it delivered. Deterministic: one sweep, no loop timing involved.
    #[test]
    fn ct_dep_88_a_sweep_stamps_each_reading_at_the_start_of_its_read() {
        let fx = Fx::new("d40-sweep-stamp", 70_000);
        let fifo = fx.dir.join(ASIC0);
        fs::remove_file(&fifo).unwrap();
        let st = Command::new("mkfifo").arg(&fifo).status().unwrap();
        assert!(st.success(), "harness: mkfifo");
        let f2 = fifo.clone();
        let writer = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(1000));
            fs::write(&f2, "71000\n").unwrap();
        });
        let t = Instant::now();
        let sw = sys::sweep(&Root(fx.dir.clone()), &|| t.elapsed().as_secs_f64());
        writer.join().unwrap();
        assert!(
            t.elapsed() >= Duration::from_millis(900),
            "harness: the read waited"
        );
        let (rd, at) = sw
            .readings
            .iter()
            .find(|(r, _)| r.key == "mlx5:0000:03:00.0:asic")
            .expect("the ASIC");
        assert_eq!(
            rd.input_mc,
            Some(71_000),
            "the value the slow read delivered"
        );
        assert!(
            *at < 0.5,
            "stamped at the read's start, not its end ({at} s)"
        );
        // Readings after the slow one were read later and carry later stamps.
        let (_, later) = sw
            .readings
            .iter()
            .find(|(r, _)| r.key == "thermal_zone0")
            .unwrap();
        assert!(*later >= 0.9, "{later}");
    }

    /// #703 LOW-3: a watched reading at or below 0 m°C mid-run is unread (stale), never a fresh cool reading.
    #[test]
    fn ct_dep_88_a_reading_at_or_below_zero_is_unread() {
        let fx = Fx::new("d40-zero", 70_000);
        let w = heat(&fx, ASIC0, "0", "sleep 30");
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 12);
        let r = run_bounded(d, fx.env(), Duration::from_secs(30));
        assert_eq!(r.end, stale_temperatures(), "DENY: {r:?}");
        assert!(r.duration_s < 6.0, "{r:?}");
    }

    /// #703 LOW-6: a crit lowered mid-run moves the cut (the lower of the start plan's and the current one): the ASIC
    /// at 79 °C, its crit dropping from 91 to 80 °C, trips at the new cut 78 °C. The existing tests are the PRESERVE
    /// half (an unchanged crit keeps the start cut).
    #[test]
    fn ct_dep_88_a_crit_lowered_mid_run_moves_the_cut() {
        let fx = Fx::new("d40-crit-drop", 79_000);
        let w = heat(&fx, "sys/class/hwmon/hwmon2/temp1_crit", "80000", "sleep 6");
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 30);
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        let trip = r.thermal.and_then(|t| t.trip).expect("the trip");
        assert_eq!(
            (
                trip.sensor.as_str(),
                trip.reading_mc,
                trip.crit_mc,
                trip.cut_mc
            ),
            ("mlx5:0000:03:00.0:asic", Some(79_000), 80_000, 78_000)
        );
    }

    /// CT-DEP-88 (#703 review MED; XO, 5 November 2026): a definition whose rules leave nothing watched, or that
    /// covers the ASICs by the ACPI zones, refuses the start before the workload; the fsp01 rules start (PRESERVE).
    #[test]
    fn ct_dep_88_an_empty_or_misdirected_watch_set_refuses_the_start() {
        let fx = Fx::new("d40-watchset", 70_000);
        let w = fx.script("w-ran2", &format!("touch '{}/ran'", fx.dir.display()));
        let mut ok = fx.def(&["true"], 30);
        ok.workload = w;
        let refused = |d: &RunDefinition, want: &str| {
            let _ = fs::remove_file(fx.dir.join("ran"));
            let r = run_bounded(d.clone(), fx.env(), Duration::from_secs(30));
            assert!(
                matches!(&r.end, EndReason::StartFailed { reason } if reason.contains(want)),
                "DENY {want}: {r:?}"
            );
            assert!(
                !fx.dir.join("ran").exists(),
                "the workload never started ({want})"
            );
            assert_ne!(
                r.sources.get("temperatures").map(String::as_str),
                Some("ok"),
                "never `temperatures: ok` with nothing watched ({want}): {r:?}"
            );
        };
        let mut d = ok.clone();
        d.thermal_rules = vec![guard::ThermalRule {
            sensor: "*".into(),
            action: guard::ThermalAction::Exclude,
            covered_by: None,
            reason: "everything excluded".into(),
        }];
        refused(&d, "thermal-no-watched-sensor");
        let mut d = ok.clone();
        d.thermal_rules.insert(
            0,
            guard::ThermalRule {
                sensor: "mlx5:*".into(),
                action: guard::ThermalAction::CoveredBy,
                covered_by: Some("thermal_zone*".into()),
                reason: "the ASICs covered by the ACPI zones".into(),
            },
        );
        refused(&d, "thermal-required-unwatched:mlx5:*:asic");
        let r = run_bounded(ok.clone(), fx.env(), Duration::from_secs(30));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: the fsp01 rules start: {r:?}"
        );
        assert!(fx.dir.join("ran").exists());
    }

    /// The fixture's memory PSI file (read by `sys::pressure` in every tick).
    const PSI: &str = "proc/pressure/memory";

    /// Lets a tick blocked opening the PSI FIFO go, with a valid PSI document (a harness tidy-up and the comes-back
    /// release; never part of a verdict).
    fn release_psi(fx: &Fx) {
        let _ = Command::new("timeout")
            .args([
                "3",
                "sh",
                "-c",
                &format!(
                    "printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=1\\nfull avg10=0.00 avg60=0.00 \
                     avg300=0.00 total=1\\n' > '{}/{PSI}'",
                    fx.dir.display()
                ),
            ])
            .status();
    }

    /// #703 review HIGH (H2): a control-loop pass that never ends (here the memory PSI read, replaced 0.5 s into the
    /// workload by a FIFO with no writer: an in-loop sysfs read; the captures run off the loop since the re-review)
    /// ends the run `guard-stalled` within the stall limit: the dead man kills the workload's group, writes
    /// `result.json` and reports the end, while the loop is still wedged. A card definition without the classes D40
    /// must watch never starts (M1).
    #[test]
    fn ct_dep_88_a_wedged_control_loop_ends_guard_stalled() {
        let fx = Fx::new("d40-stall", 70_000);
        let mut env = fx.env();
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-pid",
            &format!(
                "echo $$ > '{d0}/wpid'; trap '' TERM; sleep 0.5; rm -f '{d0}/{PSI}'; mkfifo '{d0}/{PSI}'; \
                 sleep 30; sleep 30"
            ),
        );
        env.systemctl_stop = fx.script(
            "sysstop-mark",
            &format!("echo \"$1\" >> '{d0}/units-stopped'"),
        );
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let (tx, rx) = std::sync::mpsc::channel();
        let t = Instant::now();
        std::thread::spawn(move || {
            let tx2 = tx.clone();
            let _ = run_with(
                &d,
                &env,
                hb(),
                Arc::new(move |r| {
                    let _ = tx2.send(("dead-man", r));
                }),
            );
        });
        let (who, r) = rx
            .recv_timeout(Duration::from_secs(20))
            .expect("the dead man reports while the loop is wedged");
        assert_eq!(who, "dead-man");
        assert!(t.elapsed() < Duration::from_secs(12), "{:?}", t.elapsed());
        // The hang starts at the first tick after the swap (about 1.1 s in): the dead man fires 5 s later, so 7.5 s
        // pins the limit.
        assert!(r.duration_s < 7.5, "{r:?}");
        // #703 SEC MED-1: the run's units are stopped; CYW A2: the next run waits for `thermal-clear`.
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("stopped"),
            "{r:?}"
        );
        assert_eq!(
            fs::read_to_string(fx.dir.join("units-stopped"))
                .unwrap()
                .trim(),
            "nv-stx-fx.service"
        );
        assert!(marker(&fx).exists(), "the re-entry hold after a stall");
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: GUARD_STALLED.into(),
                source: "card-guard".into()
            },
            "DENY: {r:?}"
        );
        assert!(r.survivors.is_empty(), "{r:?}");
        let pid: i32 = fs::read_to_string(fx.dir.join("wpid"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists()
                || fs::read_to_string(format!("/proc/{pid}/stat"))
                    .is_ok_and(|s| s.contains(") Z ")),
            "the workload is gone"
        );
        let written: GuardResult =
            serde_json::from_str(&fs::read_to_string(fx.dir.join("out/result.json")).unwrap())
                .unwrap();
        assert_eq!(written.end, r.end, "result.json carries the dead man's end");
        // The loop unwedges when the PSI read returns, and must then report the same end, not overwrite it.
        release_psi(&fx);
        std::thread::sleep(Duration::from_secs(3));
        let written: GuardResult =
            serde_json::from_str(&fs::read_to_string(fx.dir.join("out/result.json")).unwrap())
                .unwrap();
        assert_eq!(written.end, r.end, "the unwedged loop never overwrites it");

        assert!(
            written
                .thermal
                .as_ref()
                .and_then(|t| t.max_sweep_s)
                .is_some(),
            "the dead man's result records the longest sweep: {written:?}"
        );

        // M1: no `thermal_required` on a card refuses the start; the PRESERVE runs are every other test here.
        let fx = Fx::new("d40-noreq", 70_000);
        let mut d = fx.def(&["true"], 30);
        d.thermal_required.clear();
        let r = run(&d, &fx.env(), hb());
        assert!(
            matches!(&r.end, EndReason::StartFailed { reason } if reason.contains("thermal_required missing")),
            "DENY: {r:?}"
        );
    }

    /// #703 gates round 2 (CYW HIGH-1, SEC MED-1): a wedged pass that comes back (the PSI read blocked on a FIFO from
    /// about 1.1 s in and released by the test at 8 s; the dead man fires at about 6 s) while the dead man is still
    /// stopping a slow unit (4 s) must not end the run before the dead man has written the re-entry hold, stopped the
    /// unit and reported: in production returning from `run_with` ends the process.
    #[test]
    fn ct_dep_88_a_stall_that_comes_back_keeps_the_dead_mans_work() {
        let fx = Fx::new("d40-stall-back", 70_000);
        let mut env = fx.env();
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-sleep",
            &format!(
                "trap '' TERM; sleep 0.5; rm -f '{d0}/{PSI}'; mkfifo '{d0}/{PSI}'; touch '{d0}/swapped'; sleep 30; \
                 sleep 30"
            ),
        );
        // The writer comes from outside the workload's group (the dead man kills the group).
        let psi = fx.dir.join(PSI);
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(8));
            let _ = Command::new("timeout")
                .args([
                    "3",
                    "sh",
                    "-c",
                    &format!(
                        "printf 'some avg10=0.00 avg60=0.00 avg300=0.00 total=1\\nfull avg10=0.00 avg60=0.00 \
                         avg300=0.00 total=1\\n' > '{}'",
                        psi.display()
                    ),
                ])
                .status();
        });
        env.systemctl_stop = fx.script(
            "sysstop-slow",
            &format!("sleep 4; echo \"$1\" >> '{d0}/units-stopped'"),
        );
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 60);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let (tx, rx) = std::sync::mpsc::channel();
        let tx2 = tx.clone();
        let (env2, d2) = (env.clone(), d.clone());
        std::thread::spawn(move || {
            let r = run_with(
                &d2,
                &env2,
                hb(),
                Arc::new(move |r| {
                    let _ = tx2.send(("dead-man", r));
                }),
            );
            let _ = tx.send(("returned", r));
        });
        let (first, r1) = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("an end within 30 s");
        // What a returning `run_with` would leave behind if the process ended now.
        let hold = marker(&fx).exists();
        let stopped = fs::read_to_string(fx.dir.join("units-stopped")).unwrap_or_default();
        assert_eq!(
            first, "dead-man",
            "the dead man reports before the run returns: {r1:?}"
        );
        assert!(
            hold,
            "DENY: the re-entry hold is written before the run returns"
        );
        assert_eq!(
            stopped.trim(),
            "nv-stx-fx.service",
            "the unit is stopped before the run returns"
        );
        assert_eq!(
            r1.units_stopped
                .get("nv-stx-fx.service")
                .map(String::as_str),
            Some("stopped"),
            "{r1:?}"
        );
        let (second, r2) = rx
            .recv_timeout(Duration::from_secs(30))
            .expect("the unwedged run returns");
        assert_eq!(second, "returned");
        for r in [&r1, &r2] {
            assert_eq!(
                r.end,
                EndReason::Aborted {
                    trigger: GUARD_STALLED.into(),
                    source: "card-guard".into()
                },
                "{r:?}"
            );
        }
        assert!(fx.dir.join("swapped").exists(), "the PSI read was swapped");
    }

    /// A capture double that answers `body` and, from its second call on (the first is the baseline before the loop),
    /// takes `secs` first.
    fn slow_from_second(fx: &Fx, name: &str, secs: &str, body: &str) -> Vec<String> {
        let d0 = fx.dir.display();
        fx.script(
            name,
            &format!(
                "n=$(cat '{d0}/{name}-n' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{d0}/{name}-n'\n\
                 if [ $n -ge 2 ]; then sleep {secs}; fi\n{body}"
            ),
        )
    }

    const DEVLINK_OK: &str =
        r#"echo '{"health":{"pci/0000:03:00.0":[{"reporter":"fw_fatal","error":0}]}}'"#;

    /// #703 re-review (nv-stx MED, red first): a `devlink` capture of 1.8 s (nv-stx measured 4.5 s holding the kill
    /// back 4.1 s) never delays the thermal kill: the ASIC written to its cut 0.5 s in is killed within 1 s on the
    /// workload's own clock (the last `alive` stamp after `heated_at`), and the end is `thermal-abort` with its trip.
    #[test]
    fn ct_dep_88_a_slow_capture_never_delays_the_thermal_kill() {
        let fx = Fx::new("d40-slow-cap-trip", 70_000);
        let mut env = fx.env();
        env.devlink = slow_from_second(&fx, "devlink-slow", "1.8", DEVLINK_OK);
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-heat-alive",
            &format!(
                "trap '' TERM; sleep 0.5; printf '89000\\n' > '{d0}/{ASIC0}'; date +%s.%N > '{d0}/heated_at'; \
                 while :; do date +%s.%N >> '{d0}/alive'; sleep 0.05; done"
            ),
        );
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 20);
        let r = run_bounded(d, env, Duration::from_secs(30));
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert!(
            r.thermal.as_ref().and_then(|t| t.trip.as_ref()).is_some(),
            "{r:?}"
        );
        let f = |p: &str| -> f64 {
            fs::read_to_string(fx.dir.join(p))
                .unwrap()
                .lines()
                .last()
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        let late = f("alive") - f("heated_at");
        assert!(
            late < 1.0,
            "killed {late:.2} s after the cut (workload clock): {r:?}"
        );
        assert!(r.duration_s < 2.0, "{r:?}");
        assert!(r.survivors.is_empty(), "{r:?}");
    }

    /// #703 re-review: the temperatures are judged every loop pass, not once per 1 s tick. The workload heats the ASIC
    /// to its cut 50 ms after the first tick's sample line lands (so the next tick is about 0.95 s away) and is killed
    /// within 0.7 s on its own clock (sweep ≤ 250 ms plus one pass).
    #[test]
    fn ct_dep_88_the_temperatures_are_judged_every_pass() {
        let fx = Fx::new("d40-every-pass", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-heat-after-tick",
            &format!(
                "trap '' TERM; while [ ! -s '{d0}/out/samples.jsonl' ]; do sleep 0.01; done; sleep 0.05; \
                 printf '89000\\n' > '{d0}/{ASIC0}'; date +%s.%N > '{d0}/heated_at'; \
                 while :; do date +%s.%N >> '{d0}/alive'; sleep 0.02; done"
            ),
        );
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 20);
        let r = run_bounded(d, fx.env(), Duration::from_secs(30));
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "{r:?}"
        );
        let f = |p: &str| -> f64 {
            fs::read_to_string(fx.dir.join(p))
                .unwrap()
                .lines()
                .last()
                .unwrap()
                .trim()
                .parse()
                .unwrap()
        };
        let late = f("alive") - f("heated_at");
        assert!(
            late < 0.7,
            "killed {late:.2} s after the cut, one tick late: {r:?}"
        );
    }

    /// #703 re-review (plan check C'-HIGH-1): a capture is stamped at the start of its read and stale after 2 s, one
    /// cycle a second, so its budget is about 1 s. DENY: a 1.5 s `devlink` ends `source-stale` on `devlink`, and a
    /// 1.5 s `systemctl show` on `units` (one thread per kind: the slow one never ages the other); PRESERVE: 0.5 s
    /// captures complete, and the longest capture is recorded.
    #[test]
    fn ct_dep_88_a_capture_over_its_budget_is_stale() {
        let stale = |source: &str| EndReason::Aborted {
            trigger: "source-stale".into(),
            source: source.into(),
        };
        let fx = Fx::new("d40-cap-dev", 70_000);
        let mut env = fx.env();
        env.devlink = slow_from_second(&fx, "devlink-1500", "1.5", DEVLINK_OK);
        let r = run_bounded(fx.def(&["sleep", "10"], 20), env, Duration::from_secs(30));
        assert_eq!(r.end, stale("devlink"), "DENY: {r:?}");
        assert!(r.duration_s < 4.5, "{r:?}");

        let fx = Fx::new("d40-cap-units", 70_000);
        let mut env = fx.env();
        env.systemctl_show = slow_from_second(
            &fx,
            "sysshow-1500",
            "1.5",
            "echo NRestarts=0; echo ActiveEnterTimestamp=t0",
        );
        let r = run_bounded(fx.def(&["sleep", "10"], 20), env, Duration::from_secs(30));
        assert_eq!(r.end, stale("units"), "DENY: {r:?}");
        assert!(r.duration_s < 4.5, "{r:?}");

        let fx = Fx::new("d40-cap-ok", 70_000);
        let mut env = fx.env();
        env.devlink = slow_from_second(&fx, "devlink-500", "0.5", DEVLINK_OK);
        env.systemctl_show = slow_from_second(
            &fx,
            "sysshow-500",
            "0.5",
            "echo NRestarts=0; echo ActiveEnterTimestamp=t0",
        );
        let r = run_bounded(fx.def(&["sleep", "4"], 20), env, Duration::from_secs(30));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let dev = r.capture_max_s.get("devlink").copied().unwrap_or_default();
        assert!((0.4..1.5).contains(&dev), "{r:?}");
        assert!(r.capture_max_s.contains_key("units"), "{r:?}");
    }

    /// #703 re-review LOW: after a normal end each stop unit is bounded (POST_UNIT_STOP, 25 s; `timeout` means "not
    /// confirmed stopped") and the temperatures are still judged while it stops: a unit whose stop heats the ASIC to
    /// its cut and then hangs ends the run `thermal-abort` with its trip and marker, `units_stopped` `timeout`.
    #[test]
    fn ct_dep_88_a_unit_stop_is_bounded_and_still_watched() {
        let fx = Fx::new("d40-unit-stop", 70_000);
        let mut env = fx.env();
        let d0 = fx.dir.display();
        env.systemctl_stop = fx.script(
            "sysstop-hot-hang",
            &format!(
                "date +%s.%N > '{d0}/stop_started'; printf '89000\\n' > '{d0}/{ASIC0}'; exec sleep 40"
            ),
        );
        let mut d = fx.def(&["true"], 20);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let r = run_bounded(d, env, Duration::from_secs(45));
        // From the stop's start to the run's return: the 25 s bound plus the sampler wait (≤ 4 s); 30 s fails it.
        let started: f64 = fs::read_to_string(fx.dir.join("stop_started"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        // The same wall clock as the stub's stamp (`date`), read the moment the run returned.
        let back: f64 =
            String::from_utf8(Command::new("date").arg("+%s.%N").output().unwrap().stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
        assert!(back - started < 29.5, "{:.2} s", back - started);
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("timeout"),
            "{r:?}"
        );
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert!(
            r.thermal.as_ref().and_then(|t| t.trip.as_ref()).is_some(),
            "{r:?}"
        );
        assert!(marker(&fx).exists(), "the re-entry hold");
    }

    /// #703 round-4 gates (SEC MED-1, SEC LOW-2): staleness is judged during the unit stops too. DENY: a stop that
    /// replaces the ASIC input with a FIFO (the reader blocks) and takes 4 s turns a completed run into `source-stale`;
    /// PRESERVE: a cool stop of 3 s (many polls) leaves `Completed` and `stopped`.
    #[test]
    fn ct_dep_88_a_stale_sensor_during_the_unit_stops_never_counts() {
        let fx = Fx::new("d40-stop-stale", 70_000);
        let mut env = fx.env();
        let d0 = fx.dir.display();
        env.systemctl_stop = fx.script(
            "sysstop-fifo",
            &format!("rm -f '{d0}/{ASIC0}'; mkfifo '{d0}/{ASIC0}'; sleep 4"),
        );
        let mut d = fx.def(&["true"], 20);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let r = run_bounded(d, env, Duration::from_secs(40));
        release_fifo(&fx);
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-stale".into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("stopped"),
            "{r:?}"
        );
        // Stale is no trip: no re-entry hold is written for it (round-5 gates).
        assert!(!marker(&fx).exists(), "{r:?}");

        let fx = Fx::new("d40-stop-cool", 70_000);
        let mut env = fx.env();
        env.systemctl_stop = fx.script("sysstop-slow-cool", "sleep 3");
        let mut d = fx.def(&["true"], 20);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let r = run_bounded(d, env, Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("stopped"),
            "{r:?}"
        );
        assert!(!marker(&fx).exists());
    }

    /// #703 round-5 gates (check-gaps): the post-loop staleness rule turns only a `Completed` end. A run cut at its
    /// maximum duration (never counted: the runner's guard probe makes it NO DATA) whose stop unit freezes the reader
    /// for 4 s keeps `MaxDuration`, its own cause, and writes no marker.
    #[test]
    fn ct_dep_88_a_stale_sensor_after_an_end_that_never_counts_keeps_its_cause() {
        let fx = Fx::new("d40-stop-stale-max", 70_000);
        let mut env = fx.env();
        let d0 = fx.dir.display();
        env.systemctl_stop = fx.script(
            "sysstop-fifo",
            &format!("rm -f '{d0}/{ASIC0}'; mkfifo '{d0}/{ASIC0}'; sleep 4"),
        );
        let mut d = fx.def(&["sleep", "30"], 2);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let r = run_bounded(d, env, Duration::from_secs(40));
        release_fifo(&fx);
        assert_eq!(r.end, EndReason::MaxDuration {}, "PRESERVE: {r:?}");
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("stopped"),
            "{r:?}"
        );
        assert!(!marker(&fx).exists(), "{r:?}");
    }

    /// #703 round-5 gates: one staleness rule for every post-loop phase. DENY: the workload's leader exits 0 at once
    /// and leaves a TERM-ignoring child that swaps the ASIC input for a FIFO (the reader blocks); the sensor goes stale
    /// inside the 15 s SIGTERM grace, which escalates to SIGKILL at once (back within 9 s of the swap), and the
    /// `Completed` end becomes `source-stale` (no stop units, so only the grace can see it), with no re-entry hold.
    /// PRESERVE: the same child exiting by itself after 2 s with the sensor fresh leaves `Completed`.
    #[test]
    fn ct_dep_88_a_stale_sensor_during_the_grace_never_counts() {
        let fx = Fx::new("d40-grace-stale", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "grace-fifo",
            &format!(
                "( trap '' TERM; sleep 0.3; rm -f '{d0}/{ASIC0}'; mkfifo '{d0}/{ASIC0}'; \
                 date +%s.%N > '{d0}/swapped_at'; exec sleep 60 ) & exit 0"
            ),
        );
        let wr: Vec<&str> = w.iter().map(String::as_str).collect();
        let mut d = fx.def(&wr, 20);
        // Long enough that a guard that only waits it out (no escalation) cannot meet the bound below.
        d.grace_s = 15;
        let r = run_bounded(d, fx.env(), Duration::from_secs(50));
        // The same wall clock as the child's stamp (`date`), read the moment the run returned (#703 round-6 CYW
        // HIGH-1: `duration_s` ends with the loop, before the grace, so it cannot time the escalation).
        let back: f64 =
            String::from_utf8(Command::new("date").arg("+%s.%N").output().unwrap().stdout)
                .unwrap()
                .trim()
                .parse()
                .unwrap();
        release_fifo(&fx);
        let swapped: f64 = fs::read_to_string(fx.dir.join("swapped_at"))
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(r.end, stale_temperatures(), "DENY: {r:?}");
        // Stale about 2 s after the swap, SIGKILL at once, then the sampler wait (≤ 4 s); waiting out the 15 s grace
        // fails it.
        assert!(
            back - swapped < 9.0,
            "SIGKILL before the grace ran out: {:.2} s after the swap",
            back - swapped
        );
        assert!(!marker(&fx).exists(), "{r:?}");

        let fx = Fx::new("d40-grace-cool", 70_000);
        let w = fx.script("grace-cool", "( trap '' TERM; exec sleep 2 ) & exit 0");
        let wr: Vec<&str> = w.iter().map(String::as_str).collect();
        let mut d = fx.def(&wr, 20);
        d.grace_s = 6;
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert!(!marker(&fx).exists());
    }

    /// #703 round-6 SEC LOW-1: the SIGKILL wait and the IP readings judge nothing themselves. A `systemctl show` of the
    /// IP accounting (after the workload ran) that zeroes the ASIC input (no reading) for 3 s:
    /// - DENY, the input restored before it returns: the reader saw the blind stretch, so `Completed` becomes
    ///   `source-stale` and `temperatures` reads `stale-after-loop`, with no marker;
    /// - DENY, the input left at 0: the last judge after the stops sees it stale;
    /// - DENY, a late read: no reading for 1.2 s, then a read that starts in time but completes 1.3 s later;
    /// - PRESERVE, a 3 s IP reading with the input untouched stays `Completed` (the main thread's own pause is no
    ///   blind sensor).
    #[test]
    fn ct_dep_88_a_blind_stretch_in_the_ip_readings_never_counts() {
        // `workload` runs after `ran` is touched; `first_delay` holds the reader's first sweep back.
        let case_with = |name: &str, body: &str, workload: &str, first_delay: Duration| {
            let fx = Fx::new(name, 70_000);
            let d0 = fx.dir.display();
            let mut env = fx.env();
            env.reader_first_delay = first_delay;
            env.systemctl_ip = fx.script(
                "sysip-blind",
                &format!(
                    "if [ -e '{d0}/ran' ]; then {}; fi\n\
                     echo LoadState=loaded; echo InvocationID=inv; echo IPAccounting=yes\n\
                     echo IPEgressPackets=1; echo IPIngressPackets=1; echo IPEgressBytes=1; echo IPIngressBytes=1",
                    body.replace("@D", &d0.to_string())
                ),
            );
            let w = fx.script(
                "w-ran",
                &format!(
                    "touch '{d0}/ran'; {}",
                    workload.replace("@D", &d0.to_string())
                ),
            );
            let wr: Vec<&str> = w.iter().map(String::as_str).collect();
            let mut d = fx.def(&wr, 20);
            d.ip_accounting_units = vec!["nv-stx-fx.service".into()];
            let r = run_bounded(d, env, Duration::from_secs(40));
            let marked = marker(&fx).exists();
            (r, marked)
        };
        let case = |name: &str, body: &str| case_with(name, body, "true", Duration::ZERO);
        let (r, marked) = case(
            "d40-ip-blind-back",
            // 1 s after the restore before returning: the reader has swept fresh readings, so the last judge sees the
            // sensor fresh and only the reader's record of the blind stretch can turn the end (mutant m33).
            &format!(
                "printf '0\\n' > '@D/{ASIC0}'; sleep 3; printf '70000\\n' > '@D/{ASIC0}'; sleep 1"
            ),
        );
        assert_eq!(r.end, stale_temperatures(), "DENY (came back): {r:?}");
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("stale-after-loop"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");

        let (r, marked) = case(
            "d40-ip-blind-still",
            &format!("printf '0\\n' > '@D/{ASIC0}'; sleep 3"),
        );
        assert_eq!(r.end, stale_temperatures(), "DENY (still blind): {r:?}");
        assert!(!marked, "{r:?}");

        // Round-7 GAPS F1: no reading for 1.2 s, then one read that starts in time and completes 1.3 s later (a FIFO
        // fed then), then a regular file again, held 1 s. No two good-read starts are more than 2 s apart, but the
        // sensor was blind for more than 2 s as the main thread's rule sees it (until that read was published).
        let (r, marked) = case(
            "d40-ip-late-read",
            &format!(
                "printf '0\\n' > '@D/{ASIC0}'; sleep 1.2; rm -f '@D/{ASIC0}'; mkfifo '@D/{ASIC0}'; sleep 1.3; \
                 printf '70000\\n' > '@D/{ASIC0}'; rm -f '@D/{ASIC0}'; printf '70000\\n' > '@D/{ASIC0}'; sleep 1"
            ),
        );
        assert_eq!(r.end, stale_temperatures(), "DENY (late read): {r:?}");
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("stale-after-loop"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");

        // Round-8 gates (CYW HIGH-1, GAPS F2, SEC LOW-1): blind from the reader's start. The reader's first sweep is
        // held back 0.5 s and the workload zeroes the input and exits at once, so the reader never sees a good read
        // before the loop ends (well inside 2 s, so the loop never judges it stale); the input comes back 2.5 s into
        // the IP reading, held 1 s, so the last judge sees it fresh. The reader's first good read counts from its own
        // start, the main thread's baseline.
        let (r, marked) = case_with(
            "d40-ip-blind-from-start",
            &format!("sleep 2.5; printf '70000\\n' > '@D/{ASIC0}'; sleep 1"),
            &format!("printf '0\\n' > '@D/{ASIC0}'"),
            Duration::from_millis(500),
        );
        assert_eq!(
            r.end,
            stale_temperatures(),
            "DENY (blind from the start): {r:?}"
        );
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("stale-after-loop"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");

        let (r, marked) = case("d40-ip-slow-fresh", "sleep 3");
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("ok"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");
    }

    /// PRESERVE (#703 plan check HIGH-1): the first smart-log document arriving 2.5 s after start (inside the 3 s
    /// baseline wait) delays the workload, and the first thermal tick must not count that wait as staleness.
    #[test]
    fn ct_dep_88_a_slow_smart_baseline_is_no_stale_sensor() {
        let fx = Fx::new("d40-slow-smart", 70_000);
        let mut env = fx.env();
        env.nvme_loop = fx.script(
            "smart-slow",
            &format!(
                "sleep 2.5; while :; do echo '{SMART}' || exit 3; echo -- || exit 4; sleep 0.3; done"
            ),
        );
        // The reader's first sweep is held back 1.2 s, so the first tick (about 2.6 s after card-guard's start) comes
        // before any sweep: only freshness counted from the reader's start (just before the workload) keeps it alive;
        // counted from card-guard's start or from `thermal_start` it is already more than 2 s old (#703 check-gaps 42).
        env.reader_first_delay = Duration::from_millis(1200);
        let r = run_bounded(fx.def(&["sleep", "3"], 30), env, Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
    }

    /// PRESERVE (#703 plan check MED-1, check-gaps 40): a sensor that answers each read after about 0.55 s (a FIFO fed
    /// every 0.8 s) keeps every watched sensor inside the 2 s rule, the run completes, and the result records the
    /// longest sweep.
    #[test]
    fn ct_dep_88_a_slow_but_healthy_sweep_completes() {
        let fx = Fx::new("d40-slow-sweep", 70_000);
        let d0 = fx.dir.display();
        let w = fifo_swap(
            &fx,
            &format!(
                "(while :; do sleep 0.8; printf '70000\\n' > '{d0}/{ASIC0}'; done) & sleep 6; kill $!"
            ),
        );
        let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 30);
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        release_fifo(&fx);
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        let s = r
            .thermal
            .and_then(|t| t.max_sweep_s)
            .expect("the longest sweep");
        assert!((0.3..2.0).contains(&s), "{s}");
    }

    /// #703 SEC LOW-2: the watch goes on through the SIGTERM grace: a TERM-ignoring workload at its maximum duration
    /// that heats the ASIC to its cut one second into an 8 s grace is killed at once, and the run ends `thermal-abort`
    /// with its trip and marker; the cool case (`ct_dep_88_a_long_post_loop_phase_keeps_the_real_end`) still ends
    /// `MaxDuration`.
    #[test]
    fn ct_dep_88_a_trip_during_the_grace_kills_at_once() {
        let fx = Fx::new("d40-grace-trip", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-grace-hot",
            &format!("trap '' TERM; sleep 4; printf '89000\\n' > '{d0}/{ASIC0}'; sleep 30"),
        );
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 3);
        d.grace_s = 8;
        let t = Instant::now();
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "DENY: {r:?}"
        );
        assert!(
            t.elapsed() < Duration::from_secs(9),
            "killed in the grace, not after it: {:?}",
            t.elapsed()
        );
        assert!(r.survivors.is_empty(), "{r:?}");
        assert!(r.thermal.and_then(|t| t.trip).is_some());
        assert!(marker(&fx).exists());
    }

    /// #703 SEC MED-3: `thermal-clear` needs every required class watched and present: with the modules' inputs gone
    /// it refuses and keeps the marker; with them back it clears (PRESERVE: the existing clear test).
    #[test]
    fn ct_dep_88_thermal_clear_needs_the_required_classes() {
        let fx = Fx::new("d40-clear-req", 70_000);
        let d = fx.def(&["sleep", "1"], 30);
        fs::create_dir_all(marker(&fx).parent().unwrap()).unwrap();
        fs::write(marker(&fx), "{}").unwrap();
        for h in ["hwmon2", "hwmon3"] {
            fs::remove_file(fx.dir.join(format!("sys/class/hwmon/{h}/temp2_input"))).unwrap();
        }
        let c = thermal_clear(&d, &fx.env(), hb());
        assert!(!c.cleared, "DENY: {c:?}");
        assert!(
            c.reason
                .as_deref()
                .is_some_and(|x| x.contains("thermal-required-unwatched:mlx5:*:Module*")),
            "{c:?}"
        );
        assert!(marker(&fx).exists());
        for h in ["hwmon2", "hwmon3"] {
            fs::write(
                fx.dir.join(format!("sys/class/hwmon/{h}/temp2_input")),
                "50000\n",
            )
            .unwrap();
        }
        let c = thermal_clear(&d, &fx.env(), hb());
        assert!(c.cleared, "PRESERVE: {c:?}");
    }

    /// PRESERVE (#703 plan check HIGH-2): the post-loop phase may take longer than the loop's stall limit. A
    /// TERM-ignoring workload at its maximum duration with an 8 s grace still ends `MaxDuration`, and a thermal trip
    /// whose stop unit takes 6 s still ends `thermal-abort` with its trip.
    #[test]
    fn ct_dep_88_a_long_post_loop_phase_keeps_the_real_end() {
        let fx = Fx::new("d40-post", 70_000);
        let w = fx.script("w-term", "trap '' TERM; sleep 30; sleep 30");
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 3);
        d.grace_s = 8;
        let r = run_bounded(d, fx.env(), Duration::from_secs(40));
        assert_eq!(r.end, EndReason::MaxDuration {}, "PRESERVE: {r:?}");
        assert!(r.survivors.is_empty(), "{r:?}");

        let fx = Fx::new("d40-post-trip", 70_000);
        let mut env = fx.env();
        env.systemctl_stop = fx.script("sysstop-slow", "sleep 6; exit 0");
        let w = heat(&fx, ASIC0, "89000", "sleep 30");
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 30);
        d.stop_units = vec!["nv-stx-fx.service".into()];
        let r = run_bounded(d, env, Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: THERMAL_ABORT.into(),
                source: "temperatures".into()
            },
            "PRESERVE: {r:?}"
        );
        assert!(r.thermal.and_then(|t| t.trip).is_some());
        assert_eq!(
            r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
            Some("stopped")
        );
    }

    // ---- SEAM-19 0.49: nv-stx's rulings (1) and (2), L1, L2 and L4 on #703, and #703's two owed tests ----

    /// SEAM-19 0.49 (nv-stx's ruling (2): "Apply the same check at thermal-clear"): with a marker pending, a definition
    /// that excludes a module with a plausible crit (70 °C) refuses to clear and keeps the marker, naming both the
    /// exclude refusal and the per-match one. PRESERVE: the default definition clears (as in
    /// `ct_dep_88_thermal_clear_waits_out_the_reentry`).
    #[test]
    fn ct_dep_88_thermal_clear_applies_the_required_class_check() {
        let fx = Fx::new("d40-clear-excl", 70_000);
        let d = fx.def(&["sleep", "1"], 30);
        fs::create_dir_all(marker(&fx).parent().unwrap()).unwrap();
        fs::write(marker(&fx), "{}").unwrap();
        let mut bad = d.clone();
        bad.thermal_rules.insert(
            0,
            guard::ThermalRule {
                sensor: "mlx5:0000:03:00.1:Module1".into(),
                action: guard::ThermalAction::Exclude,
                covered_by: None,
                reason: "a plausible-crit module excluded".into(),
            },
        );
        let c = thermal_clear(&bad, &fx.env(), hb());
        assert!(!c.cleared, "DENY: {c:?}");
        let why = c.reason.clone().unwrap_or_default();
        for want in [
            "thermal-exclude-plausible-crit:mlx5:0000:03:00.1:Module1",
            "thermal-required-unwatched:mlx5:*:Module*:mlx5:0000:03:00.1:Module1",
        ] {
            assert!(why.contains(want), "DENY {want}: {c:?}");
        }
        assert!(marker(&fx).exists(), "DENY: the marker stays");
        let c = thermal_clear(&d, &fx.env(), hb());
        assert!(c.cleared, "PRESERVE: {c:?}");
        assert!(!marker(&fx).exists());
    }

    /// SEAM-19 0.49 §3.27 (nv-stx's L1: "A cool stop unit that times out still counts as Completed"; the follow-up
    /// plan's H4): a stop unit counts only when confirmed stopped. The stop's bound is shortened to 1 s through
    /// `Env::unit_stop_limit`. The `systemctl show` double answers the confirmation read (`-p LoadState,ActiveState`)
    /// with `show`, and the platform-unit read as usual.
    /// - DENY: a stop past its bound with an unreadable show (`timeout`), a stop exiting 1 with no LoadState in the show
    ///   (`failed:…`), and a stop exiting 5 whose unit is still `active` each end `unit-stop-unconfirmed` (`units`).
    /// - PRESERVE: a stop exiting 5 on a unit that is not loaded (`stopped:not-loaded`), or loaded and inactive
    ///   (`stopped:inactive`), and a stop exiting 0 (`stopped`) complete.
    ///
    /// None writes a marker.
    #[test]
    fn ct_dep_88_a_stop_unit_not_confirmed_never_counts() {
        let unconfirmed = EndReason::Aborted {
            trigger: UNIT_STOP_UNCONFIRMED.into(),
            source: "units".into(),
        };
        let done = EndReason::Completed { exit_code: Some(0) };
        for (name, stop, show, want_unit, want_end) in [
            (
                "l1-timeout",
                "exec sleep 5",
                Some("exit 1"),
                "timeout",
                &unconfirmed,
            ),
            (
                "l1-exit1",
                "exit 1",
                None,
                "failed:exit status: 1",
                &unconfirmed,
            ),
            (
                "l1-exit5-active",
                "exit 5",
                Some("echo LoadState=loaded; echo ActiveState=active; exit 0"),
                "failed:exit status: 5",
                &unconfirmed,
            ),
            (
                "l1-exit5-not-found",
                "exit 5",
                Some("echo LoadState=not-found; echo ActiveState=inactive; exit 0"),
                "stopped:not-loaded",
                &done,
            ),
            (
                "l1-exit5-inactive",
                "exit 5",
                Some("echo LoadState=loaded; echo ActiveState=inactive; exit 0"),
                "stopped:inactive",
                &done,
            ),
            ("l1-exit0", "exit 0", Some("exit 1"), "stopped", &done),
        ] {
            let fx = Fx::new(name, 70_000);
            let mut env = fx.env();
            env.systemctl_stop = fx.script("sysstop-l1", stop);
            if let Some(s) = show {
                env.systemctl_show = fx.script(
                    "sysshow-l1",
                    &format!(
                        "case \"$*\" in *LoadState*) {s};; esac\necho NRestarts=0; echo ActiveEnterTimestamp=t0"
                    ),
                );
            }
            env.unit_stop_limit = Duration::from_secs(1);
            let mut d = fx.def(&["true"], 20);
            d.stop_units = vec!["nv-stx-fx.service".into()];
            let r = run_bounded(d, env, Duration::from_secs(40));
            assert_eq!(
                r.sources.get("units").map(String::as_str),
                Some("ok"),
                "harness: the platform-unit read still works ({name}): {r:?}"
            );
            assert_eq!(
                r.units_stopped.get("nv-stx-fx.service").map(String::as_str),
                Some(want_unit),
                "{name}: {r:?}"
            );
            assert_eq!(&r.end, want_end, "{name}: {r:?}");
            assert!(!marker(&fx).exists(), "{name}: {r:?}");
        }
    }

    /// A capture double that writes its pid (appended to `<dir>/<name>-pids`) and then hangs from its `from`-th call
    /// on; earlier calls answer [`DEVLINK_OK`].
    fn hang_from(fx: &Fx, name: &str, from: u32) -> Vec<String> {
        let d0 = fx.dir.display();
        fx.script(
            name,
            &format!(
                "n=$(cat '{d0}/{name}-n' 2>/dev/null || echo 0); n=$((n+1)); echo $n > '{d0}/{name}-n'\n\
                 if [ $n -ge {from} ]; then echo $$ >> '{d0}/{name}-pids'; exec sleep 600; fi\n{DEVLINK_OK}"
            ),
        )
    }

    /// The pids a [`hang_from`] double recorded.
    fn hung_pids(fx: &Fx, name: &str) -> Vec<i32> {
        fs::read_to_string(fx.dir.join(format!("{name}-pids")))
            .unwrap_or_default()
            .lines()
            .filter_map(|l| l.trim().parse().ok())
            .collect()
    }

    /// Polls up to `limit` for every pid in `pids` to be gone from `/proc`; the ones still there.
    fn alive_after(pids: &[i32], limit: Duration) -> Vec<i32> {
        let t = Instant::now();
        loop {
            let alive: Vec<i32> = pids
                .iter()
                .copied()
                .filter(|p| Path::new(&format!("/proc/{p}")).exists())
                .collect();
            if alive.is_empty() || t.elapsed() >= limit {
                return alive;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// SEAM-19 0.49 (nv-stx's L2, c08): `capture_bounded` alone, with no reader and no Drop. A capture that hangs
    /// returns `None` at its 2 s bound, in under 3 s, with its child already reaped when the call returns (no
    /// `/proc/<pid>`); `echo ok` returns its output and a failing command `None`.
    #[test]
    fn ct_dep_88_capture_bounded_kills_and_reaps_at_its_bound() {
        let fx = Fx::new("l2-bound", 70_000);
        let hang = hang_from(&fx, "cap-hang", 1);
        let t = Instant::now();
        let out = capture_bounded(&hang, &[], CAPTURE_LIMIT);
        let took = t.elapsed();
        let pids = hung_pids(&fx, "cap-hang");
        assert_eq!(pids.len(), 1, "harness: the capture started: {pids:?}");
        assert_eq!(out, None, "DENY: a hung capture is unreadable");
        assert!(
            took >= Duration::from_millis(1900),
            "harness: ended by the bound, not early: {took:?}"
        );
        assert!(
            took < Duration::from_secs(3),
            "DENY: the capture outlived its bound: {took:?}"
        );
        assert_eq!(
            alive_after(&pids, Duration::ZERO),
            Vec::<i32>::new(),
            "DENY: killed and reaped by the return"
        );
        assert_eq!(
            capture_bounded(&strs(&["echo", "ok"]), &[], CAPTURE_LIMIT).as_deref(),
            Some("ok\n"),
            "PRESERVE"
        );
        assert_eq!(
            capture_bounded(&strs(&["false"]), &[], CAPTURE_LIMIT),
            None,
            "a failed capture is unreadable"
        );
    }

    /// SEAM-19 0.49 (nv-stx's L2, plan R2, c09): the Drop kill alone. A `CaptureReader` whose first capture hangs is
    /// dropped as soon as the capture has written its pid; the child is gone (killed and reaped by the reader's
    /// thread, so no zombie) within 0.5 s of the drop, well under the 2 s bound, so the bound cannot be what removed
    /// it. A spawn-to-drop time over 1 s is NO DATA (`HARNESS:`), never a pass.
    #[test]
    fn ct_dep_88_capture_reader_drop_kills_the_inflight_capture() {
        let fx = Fx::new("l2-drop", 70_000);
        let hang = hang_from(&fx, "drop-hang", 1);
        let t = Instant::now();
        let cr = CaptureReader::spawn(hang, Vec::new(), t);
        let mut pids = Vec::new();
        while pids.is_empty() && t.elapsed() < Duration::from_secs(1) {
            std::thread::sleep(Duration::from_millis(5));
            pids = hung_pids(&fx, "drop-hang");
        }
        let spawn_to_drop = t.elapsed();
        drop(cr);
        let alive = alive_after(&pids, Duration::from_millis(500));
        assert_eq!(pids.len(), 1, "HARNESS: the capture never started: NO DATA");
        assert!(
            spawn_to_drop < Duration::from_secs(1),
            "HARNESS: spawn-to-drop {spawn_to_drop:?} is over 1 s: NO DATA"
        );
        assert_eq!(
            alive,
            Vec::<i32>::new(),
            "DENY: the in-flight capture outlived its reader (spawn-to-drop {spawn_to_drop:?})"
        );
    }

    /// SEAM-19 0.49 (nv-stx's L2: "A hung devlink child outlives card-guard. Kill it after about 2 s"), end to end. A
    /// `devlink` that hangs from its second call on (the first, at start, answers):
    /// - DENY: the run ends `source-stale` (`devlink`), and every hung child is gone within 3 s of the return;
    /// - DENY: card-guard ends first (the workload exits 0.3 s after the hang starts, `Completed`), and the hung child
    ///   is still gone within 3 s of the return.
    ///
    /// Each kill path covers for the other inside the 3 s window (the follow-up plan's H3), so these are end-to-end
    /// checks; `ct_dep_88_capture_bounded_kills_and_reaps_at_its_bound` and
    /// `ct_dep_88_capture_reader_drop_kills_the_inflight_capture` kill each path's mutant.
    #[test]
    fn ct_dep_88_a_hung_capture_never_outlives_its_bound_or_the_guard() {
        let fx = Fx::new("l2-run-stale", 70_000);
        let mut env = fx.env();
        env.devlink = hang_from(&fx, "dl-hang", 2);
        let r = run_bounded(fx.def(&["sleep", "10"], 20), env, Duration::from_secs(30));
        let pids = hung_pids(&fx, "dl-hang");
        assert_eq!(
            r.end,
            EndReason::Aborted {
                trigger: "source-stale".into(),
                source: "devlink".into()
            },
            "DENY: {r:?}"
        );
        assert!(!pids.is_empty(), "harness: the capture hung");
        assert_eq!(
            alive_after(&pids, Duration::from_secs(3)),
            Vec::<i32>::new(),
            "DENY: a hung devlink outlived card-guard"
        );

        let fx = Fx::new("l2-run-first", 70_000);
        let mut env = fx.env();
        env.devlink = hang_from(&fx, "dl-hang", 2);
        let r = run_bounded(fx.def(&["sleep", "0.3"], 20), env, Duration::from_secs(30));
        let pids = hung_pids(&fx, "dl-hang");
        assert_eq!(r.end, EndReason::Completed { exit_code: Some(0) }, "{r:?}");
        assert_eq!(pids.len(), 1, "harness: one capture hung: {pids:?}");
        assert_eq!(
            alive_after(&pids, Duration::from_secs(3)),
            Vec::<i32>::new(),
            "DENY: the in-flight devlink outlived card-guard"
        );
    }

    /// Releases a loop pass blocked opening the PSI FIFO, and puts a regular PSI file back at the path first, so the
    /// next tick reads a file and the loop does not wedge again (harness; never part of a verdict). The writer opens
    /// the FIFO (the rendezvous with the blocked reader), renames a regular file over the path, then writes the
    /// document through the FIFO. Bounded at 3 s.
    fn release_psi_to_file(psi: &Path) {
        let p = psi.display();
        let doc = "some avg10=0.00 avg60=0.00 avg300=0.00 total=1\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=1";
        let _ = Command::new("timeout")
            .args([
                "3",
                "sh",
                "-c",
                &format!(
                    "exec 3> '{p}'; printf '%s\\n' '{doc}' > '{p}.new'; mv '{p}.new' '{p}'; \
                     printf '%s\\n' '{doc}' >&3"
                ),
            ])
            .status();
    }

    /// A timeline driven from outside the workload's group, from the moment the workload has swapped the PSI file for a
    /// FIFO (`swapped`): each `(offset, action)` runs at that offset; `None` writes the ASIC input (`Some(v)`) or
    /// releases the PSI read. Returns the thread and the instants (from the swap) each action had ended (`None` if the
    /// swap never came). Every step runs at its absolute offset, except a step whose index is in `keep`: it keeps its
    /// gap to the step before it ([`due`]), however late that one ended. Absolute offsets let lateness cancel out, which
    /// is what a check on a total span needs; `keep` is for a check on one gap.
    fn timeline(
        fx: &Fx,
        steps: Vec<(f64, Option<&'static str>)>,
        keep: &'static [usize],
    ) -> std::thread::JoinHandle<Option<Vec<f64>>> {
        let (swapped, asic, psi) = (fx.dir.join("swapped"), fx.dir.join(ASIC0), fx.dir.join(PSI));
        std::thread::spawn(move || {
            let t = Instant::now();
            while !swapped.exists() {
                if t.elapsed() > Duration::from_secs(10) {
                    return None;
                }
                std::thread::sleep(Duration::from_millis(2));
            }
            let s = Instant::now();
            let mut done = Vec::new();
            let mut last = None;
            for (i, (at, what)) in steps.into_iter().enumerate() {
                let when = if keep.contains(&i) { due(at, last) } else { at };
                let wait = Duration::from_secs_f64(when).saturating_sub(s.elapsed());
                std::thread::sleep(wait);
                match what {
                    Some(v) => fs::write(&asic, format!("{v}\n")).unwrap(),
                    None => release_psi_to_file(&psi),
                }
                let end = s.elapsed().as_secs_f64();
                done.push(end);
                last = Some((at, end));
            }
            Some(done)
        })
    }

    /// When a kept timeline step at offset `at` runs, given the previous step's `(offset, end)`: at its offset, or later
    /// by as much as the previous step ended late (its late wake-up plus its action's own run time), so the gap between
    /// the two ends is never shorter than `at - offset`. Merge-
    /// queue units u1204 (20 Nov) and u1943 (21 Nov): a wake-up 0.13-0.18 s late under load put the 1.3 s step at
    /// 1.43/1.48 s while the 3.8 s step ran on time, a 2.32-2.37 s stretch under the 2.4 s the blind-stretch test needs.
    fn due(at: f64, last: Option<(f64, f64)>) -> f64 {
        last.map_or(at, |(prev_at, prev_end)| at.max(prev_end + (at - prev_at)))
    }

    #[test]
    fn a_late_timeline_step_moves_the_steps_after_it() {
        assert_eq!(due(1.3, None), 1.3);
        // on time: the offsets stand
        assert_eq!(due(3.8, Some((1.3, 1.3))), 3.8);
        // u1943's late first step (1.482 s): the second follows it by the full 2.5 s
        assert!((due(3.8, Some((1.3, 1.482))) - 3.982).abs() < 1e-9);
        // a step never runs before its own offset
        assert_eq!(due(4.4, Some((3.8, 3.7))), 4.4);
    }

    /// The slow path under load: the timeline's thread competes with busy threads (two per CPU) for 25 timelines, and
    /// every gap between two consecutive steps ends at least as long as its offsets give it, however late a step woke.
    /// Ignored in the suite (it loads every CPU, which would slow the tests beside it); run it alone on the builder:
    /// `cargo test -p nv-stx-testkit --example card-guard -- --ignored a_timeline_keeps_its_gaps_under_cpu_load`.
    #[test]
    #[ignore = "CPU-load stress: run alone with --ignored (it would load the tests beside it)"]
    fn a_timeline_keeps_its_gaps_under_cpu_load() {
        let fx = Fx::new("timeline-load", 70_000);
        fs::write(fx.dir.join("swapped"), "").unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let n = 2 * std::thread::available_parallelism().map_or(2, |n| n.get());
        let hogs: Vec<_> = (0..n)
            .map(|_| {
                let stop = stop.clone();
                std::thread::spawn(move || {
                    let mut x = 0u64;
                    while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                        x = std::hint::black_box(
                            x.wrapping_mul(6364136223846793005).wrapping_add(1),
                        );
                    }
                })
            })
            .collect();
        let offsets = [0.02, 0.12, 0.15];
        for i in 0..25 {
            let done = timeline(
                &fx,
                offsets.iter().map(|&at| (at, Some("70000"))).collect(),
                &[1, 2],
            )
            .join()
            .unwrap()
            .expect("the swap file exists");
            for k in 1..offsets.len() {
                let (gap, want) = (done[k] - done[k - 1], offsets[k] - offsets[k - 1]);
                assert!(
                    gap >= want - 1e-9,
                    "timeline {i}: gap {k} {gap} < {want}: {done:?}"
                );
            }
        }
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        hogs.into_iter().for_each(|h| h.join().unwrap());
    }

    /// SEAM-19 0.49 §3.27 (nv-stx's L4: "A 2-5 s blind stretch inside one slow pass is not recorded"). Timeline, from
    /// the workload's PSI swap (about 0.01 s after the workload starts):
    /// - the loop's next tick (about 1.0 s) blocks opening the PSI FIFO, until the release at 4.4 s (a 3.4 s pass, under
    ///   the 5 s dead man);
    /// - DENY: ASIC0 reads 0 (no reading) from 1.3 s and 70 °C again from 3.8 s, inside the wedge. The reader sees a
    ///   stretch of at least 2.5 s (more than 2) and records it at about 3.8-4.1 s. When the loop comes back, the latest
    ///   sweep (published by about 4.1 s) is good, so the loop sees the sensor fresh and never judges it stale; the
    ///   workload exits at about 5.4 s, 1 s after the release. Only the reader's record, counted from the reader's
    ///   start (not from the loop's end, at about 5.4 s), can turn the `Completed` end: `source-stale` with
    ///   `stale-after-loop`, and no marker. Mutant c05 (counted from the loop's end) ends it `Completed`.
    /// - PRESERVE: the same wedge with ASIC0 untouched completes, `temperatures: ok`.
    #[test]
    fn ct_dep_88_a_blind_stretch_inside_one_slow_pass_counts() {
        let case = |name: &str, steps: Vec<(f64, Option<&'static str>)>| {
            let fx = Fx::new(name, 70_000);
            let d0 = fx.dir.display();
            let w = fx.script(
                "w-wedge",
                &format!(
                    "rm -f '{d0}/{PSI}'; mkfifo '{d0}/{PSI}'; touch '{d0}/swapped'; sleep 5.4"
                ),
            );
            let d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 30);
            // only the 70 °C step keeps its gap (the >= 2.4 s check); the release stays absolute (`done[2] < 4.9`)
            let tl = timeline(&fx, steps, &[1]);
            let r = run_bounded(d, fx.env(), Duration::from_secs(40));
            let done = tl.join().ok().flatten().expect("harness: the timeline ran");
            (r, done, marker(&fx).exists())
        };
        let (r, done, marked) = case(
            "l4-slow-pass",
            vec![(1.3, Some("0")), (3.8, Some("70000")), (4.4, None)],
        );
        assert!(
            done[1] - done[0] >= 2.4 && done[2] < 4.9,
            "harness: the timeline kept its offsets: {done:?}"
        );
        assert_eq!(r.end, stale_temperatures(), "DENY: {done:?} {r:?}");
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("stale-after-loop"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");

        let (r, done, marked) = case("l4-slow-pass-cool", vec![(4.4, None)]);
        assert!(done[0] < 4.9, "harness: {done:?}");
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("ok"),
            "{r:?}"
        );
        assert!(!marked, "{r:?}");
    }

    /// #703's owed test, case (B) of its round-8 falsification row: a slow loop pass hides a published sweep, so only the
    /// grace's own stale flag sees the stretch (it kills mutant m29, the grace's flag dropped). Timeline, from the
    /// workload's PSI swap (about 0.01 s after the workload starts):
    /// - the loop's tick at about 1.0 s blocks on the PSI FIFO; its last thermal judge, just before, leaves the main
    ///   thread's freshness for ASIC0 at no later than about 1.1 s;
    /// - ASIC0 reads 0 from 3.3 s and 70 °C again from 4.4 s. The reader's stretch, from its last good read's start
    ///   (at least 3.04 s) to its next good publication (at most about 4.7 s), stays under 2 s, so it records nothing;
    /// - the workload's main process exits at about 3.6 s and leaves a TERM-ignoring child; the PSI read is released at
    ///   4.0 s (a 3 s pass, under the 5 s dead man). The pass that comes back ends the loop on the main process's exit
    ///   before any thermal judge (the exit check runs before the temperatures in every pass);
    /// - the grace starts at about 4.0 s: the latest sweep is blank (published after 3.3 s), so the main thread's
    ///   freshness is still about 1.1 s old: at least 2.9 s, so stale. The grace escalates to SIGKILL and sets its flag;
    /// - the IP reading after the workload's group holds about 1.5 s (judging nothing), so the last judge, after
    ///   about 5.5 s, sees ASIC0 fresh (restored at 4.4 s).
    ///
    /// Only the grace's flag sees the stretch: `source-stale` with `stale-after-loop`, and no marker.
    #[test]
    fn ct_dep_88_a_slow_pass_that_hides_a_sweep_is_seen_by_the_grace() {
        let fx = Fx::new("m29-case-b", 70_000);
        let d0 = fx.dir.display();
        let w = fx.script(
            "w-wedge-child",
            &format!(
                "rm -f '{d0}/{PSI}'; mkfifo '{d0}/{PSI}'; touch '{d0}/swapped'; \
                 ( trap '' TERM; exec sleep 20 ) & sleep 3.6"
            ),
        );
        let mut env = fx.env();
        env.systemctl_ip = fx.script(
            "sysip-slow",
            &format!(
                "if [ -e '{d0}/swapped' ]; then sleep 1.5; fi\n\
                 echo LoadState=loaded; echo InvocationID=inv; echo IPAccounting=yes\n\
                 echo IPEgressPackets=1; echo IPIngressPackets=1; echo IPEgressBytes=1; echo IPIngressBytes=1"
            ),
        );
        let mut d = fx.def(&w.iter().map(String::as_str).collect::<Vec<_>>(), 30);
        d.ip_accounting_units = vec!["nv-stx-fx.service".into()];
        // absolute offsets: the check is on the span `done[2] - done[0]`, where lateness cancels out
        let tl = timeline(
            &fx,
            vec![(3.3, Some("0")), (4.0, None), (4.4, Some("70000"))],
            &[],
        );
        let r = run_bounded(d, env, Duration::from_secs(40));
        let done = tl.join().ok().flatten().expect("harness: the timeline ran");
        assert!(
            done[0] >= 3.3 && done[1] < 4.3 && done[2] - done[0] < 1.3,
            "harness: the timeline kept its offsets: {done:?}"
        );
        assert_eq!(r.end, stale_temperatures(), "DENY: {done:?} {r:?}");
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("stale-after-loop"),
            "{r:?}"
        );
        assert!(r.survivors.is_empty(), "{r:?}");
        assert!(!marker(&fx).exists(), "{r:?}");
    }

    /// #703's owed PRESERVE for the shared baseline seed (both freshness views count from the reader's start): the
    /// reader's first sweep held back 1.4 s, with a 3 s workload. The first publication lands at about 1.4 s plus one
    /// sweep, under 2 s from the reader's start, so neither the loop nor the reader's record calls it stale: `Completed`,
    /// `temperatures: ok`. It pairs with #703's DENY "blind from the start" (first delay 0.5 s, ASIC0 zeroed until
    /// after the loop) in `ct_dep_88_a_blind_stretch_in_the_ip_readings_never_counts`.
    #[test]
    fn ct_dep_88_a_first_read_inside_two_seconds_of_the_reader_start_counts() {
        let fx = Fx::new("d40-seed-1400", 70_000);
        let mut env = fx.env();
        env.reader_first_delay = Duration::from_millis(1400);
        let r = run_bounded(fx.def(&["sleep", "3"], 30), env, Duration::from_secs(40));
        assert_eq!(
            r.end,
            EndReason::Completed { exit_code: Some(0) },
            "PRESERVE: {r:?}"
        );
        assert_eq!(
            r.sources.get("temperatures").map(String::as_str),
            Some("ok"),
            "{r:?}"
        );
        let s = r.thermal.and_then(|t| t.max_sweep_s).unwrap_or(f64::MAX);
        assert!(
            s < 0.5,
            "harness: a fast sweep, so the first publication is near 1.4 s: {s}"
        );
    }
}
