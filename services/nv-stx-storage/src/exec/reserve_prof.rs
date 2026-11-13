//! measurement-only: the T1 audit reserve's drain profile. Under sustained one-sync 64 KiB PUTs (one namespace, c32,
//! arm64) storage refused PUTs with `TEL_AUDIT_RESERVE_FULL` while the reading's `used` held at 49-59k of 65,536: the
//! reserve drained at about the accepted rate. This profile tells the three suspects apart: (A) the one audit-sealer
//! thread sealing outbox events, (B) the one-sync publication drain (`BenchAck` places), (C) the reserve's reload
//! cadence (`RELOAD_AFTER`, `read_parts`) holding the reading high.
//!
//! Off unless `NV_STX_PROF_RESERVE=1` when the process starts ([`start`], read once). Off, each site costs one relaxed
//! load and records nothing. On, each site adds a few relaxed atomics (no lock, no allocation; the per-namespace
//! readings ride the reserve's own lock, which the site already holds), and one thread of its own writes ONE
//! `nvstx.prof` INFO line (`prof="storage.reserve"`) every [`INTERVAL`] ([`emit`]), resetting the interval's counters.
//! No behaviour changes: no verdict, seal, load or publication reads anything recorded here.
//!
//! Fields of the line: 31, so the record (with its `target`) stays within `nvstx.log.v1`'s 32 fields. Counts and
//! nanosecond sums over the interval unless marked; `a/b` fields are one string. No name has a `seal` segment (the
//! log encoder redacts such a field as secret-bearing), hence `sealer_`.
//! - (A) the sealer, one pass = one `AuditSealer::run_once`:
//!   - `sealer_loops`: passes; `sealer_idle_loops`: passes that committed no batch;
//!   - `sealer_sleep_ns`: the sealer thread's `SEAL_TICK` sleeps; `sealer_pass_ns` = `sum/max`: the passes;
//!   - `sealer_idle_ns`: no work: the sleeps plus the passes that committed no batch;
//!   - `sealer_commits`: batches committed; `sealer_events`: events sealed (sum of batch sizes);
//!   - `sealer_ns` = `sum/max`: the seal transactions that committed a batch;
//!   - `sealer_empty` = `n/ns`: seal transactions that committed nothing (nothing to seal, or paused at the skip cap);
//!     `sealer_failed`: seal transactions that failed (retried next pass);
//!   - `pass_parts` = `sum/max`: outbox partitions a pass visited (queued dirty); `pass_sealed` = `sum/max`: partitions
//!     a pass committed at least one batch in (mean per pass: sum / `sealer_loops`);
//!   - `kicks`: sealer kicks (each queues all 256 partitions: a refusal at a floor, or a commit at an unknown position).
//! - (B) the one-sync publication drain:
//!   - `places`: one-sync places taken (the one-sync arrival); `places_done`: places released (published, lost, or
//!     refused before the answer);
//!   - `pub_ok`: background publications committed; `pub_lost`: those that did not (deltas of `BenchAck::counts`);
//!   - `fallbacks`: eligible PUTs that took no early place (window full, a fence, an Unknown reserve, a refusal at a
//!     floor; the delta of `BenchAck::fallbacks`);
//!   - `pend` = `last/max`: `BenchAck::pending_all` at the end of the interval, and its peak in the interval (the
//!     places held after each place taken, and every pending sum a verdict read).
//! - (C) the reserve:
//!   - `rsv_arrived`: events counted by the sealer's `committed` hook (the reserve's arrival); `rsv_ambiguous`: commits
//!     at an unknown position (the namespace turns Unknown);
//!   - `rsv_loads` = `n/ns/max_ns/failed`: reserve loads (`read_parts` plus `end_load`; failed: did not land known);
//!   - `rsv_load_move` = `up_max/down_max`: the largest rise and fall of a namespace's unsealed count across one landed
//!     load (a reload raising the reading is suspect C);
//!   - `rsv_checks`: verdicts; `rsv_floor`: verdicts at mutation-floor or worse, each one refused PUT or Complete
//!     (`TEL_AUDIT_RESERVE_FULL`); `rsv_unknown`: Unknown verdicts (two-sync);
//!   - `rsv_budget`: the budget in events (a level);
//!   - `rsv_ns_n`: namespaces whose reading was observed in the interval; `rsv_ns`: the top 4 of them by max `used`,
//!     `<namespace>=<min>/<max>/<last>` joined by `,` (`used` = unsealed + pending, as the tier reads it).
//!
//! This module exists in every `data-path` build; the reserve's sites record only in a `bed-config-source` build, as
//! the reserve itself does.
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use super::audit_sealer::AuditSealer;
use super::bench_ack::BenchAck;

/// measurement-only: the switch, read once at process start.
pub(crate) const KNOB: &str = "NV_STX_PROF_RESERVE";
/// measurement-only: one summary line per interval.
pub(crate) const INTERVAL: Duration = Duration::from_secs(10);
/// Namespaces named on the line.
const TOP_NS: usize = 4;

static ON: AtomicBool = AtomicBool::new(false);

/// measurement-only: whether the profile records (one relaxed load).
#[inline]
pub(crate) fn on() -> bool {
    ON.load(Relaxed)
}

fn wanted(v: Option<&std::ffi::OsStr>) -> bool {
    v.is_some_and(|v| v == "1")
}

/// measurement-only: reads [`KNOB`] once; when it is `1`, switches the profile on and starts the reporter thread.
pub(crate) fn start() {
    if !wanted(std::env::var_os(KNOB).as_deref()) {
        return;
    }
    ON.store(true, Relaxed);
    let spawned = std::thread::Builder::new()
        .name("nvstx-prof-rsv".into())
        .spawn(|| {
            loop {
                std::thread::sleep(INTERVAL);
                emit();
            }
        });
    if spawned.is_ok() {
        tracing::info!(target: "nvstx.prof", knob = KNOB, interval_s = INTERVAL.as_secs(), "storage: reserve drain profile on (measurement-only)");
    } else {
        ON.store(false, Relaxed);
        tracing::warn!(target: "nvstx.prof", "storage: the reserve drain profile's reporter thread did not start; the profile stays off");
    }
}

/// A stamp when the profile records.
#[inline]
pub(crate) fn stamp() -> Option<Instant> {
    on().then(Instant::now)
}

/// Nanoseconds since `t`, saturating.
fn since(t: Instant) -> u64 {
    u64::try_from(t.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

/// The process's interval counters (module doc names each field).
struct Counters {
    seal_loops: AtomicU64,
    seal_idle_loops: AtomicU64,
    seal_sleep_ns: AtomicU64,
    seal_pass_ns: AtomicU64,
    seal_pass_max_ns: AtomicU64,
    seal_idle_pass_ns: AtomicU64,
    seal_commits: AtomicU64,
    seal_events: AtomicU64,
    seal_ns: AtomicU64,
    seal_max_ns: AtomicU64,
    seal_empty: AtomicU64,
    seal_empty_ns: AtomicU64,
    seal_failed: AtomicU64,
    pass_parts_sum: AtomicU64,
    pass_parts_max: AtomicU64,
    pass_sealed_sum: AtomicU64,
    pass_sealed_max: AtomicU64,
    kicks: AtomicU64,
    /// `BenchAck::counts` and `fallbacks` at the last emit (the reporter's own, for the deltas).
    pub_ok_seen: AtomicU64,
    pub_lost_seen: AtomicU64,
    fallbacks_seen: AtomicU64,
    pend_max: AtomicU64,
    places: AtomicU64,
    places_done: AtomicU64,
    rsv_arrived: AtomicU64,
    rsv_ambiguous: AtomicU64,
    rsv_loads: AtomicU64,
    rsv_load_ns: AtomicU64,
    rsv_load_max_ns: AtomicU64,
    rsv_load_failed: AtomicU64,
    rsv_load_up_max: AtomicU64,
    rsv_load_down_max: AtomicU64,
    rsv_checks: AtomicU64,
    rsv_floor: AtomicU64,
    rsv_unknown: AtomicU64,
}

impl Counters {
    const fn new() -> Self {
        Self {
            seal_loops: AtomicU64::new(0),
            seal_idle_loops: AtomicU64::new(0),
            seal_sleep_ns: AtomicU64::new(0),
            seal_pass_ns: AtomicU64::new(0),
            seal_pass_max_ns: AtomicU64::new(0),
            seal_idle_pass_ns: AtomicU64::new(0),
            seal_commits: AtomicU64::new(0),
            seal_events: AtomicU64::new(0),
            seal_ns: AtomicU64::new(0),
            seal_max_ns: AtomicU64::new(0),
            seal_empty: AtomicU64::new(0),
            seal_empty_ns: AtomicU64::new(0),
            seal_failed: AtomicU64::new(0),
            pass_parts_sum: AtomicU64::new(0),
            pass_parts_max: AtomicU64::new(0),
            pass_sealed_sum: AtomicU64::new(0),
            pass_sealed_max: AtomicU64::new(0),
            kicks: AtomicU64::new(0),
            pub_ok_seen: AtomicU64::new(0),
            pub_lost_seen: AtomicU64::new(0),
            fallbacks_seen: AtomicU64::new(0),
            pend_max: AtomicU64::new(0),
            places: AtomicU64::new(0),
            places_done: AtomicU64::new(0),
            rsv_arrived: AtomicU64::new(0),
            rsv_ambiguous: AtomicU64::new(0),
            rsv_loads: AtomicU64::new(0),
            rsv_load_ns: AtomicU64::new(0),
            rsv_load_max_ns: AtomicU64::new(0),
            rsv_load_failed: AtomicU64::new(0),
            rsv_load_up_max: AtomicU64::new(0),
            rsv_load_down_max: AtomicU64::new(0),
            rsv_checks: AtomicU64::new(0),
            rsv_floor: AtomicU64::new(0),
            rsv_unknown: AtomicU64::new(0),
        }
    }
}

static C: Counters = Counters::new();

/// The sealer whose reserve readings the line names (set once its thread starts; the last one set wins).
static SEALER: Mutex<Option<Weak<AuditSealer>>> = Mutex::new(None);
/// The one-sync state whose publications and places the line reads (set at the exec host's start; the last one wins).
static ACK: Mutex<Option<Weak<BenchAck>>> = Mutex::new(None);

fn add(a: &AtomicU64, v: u64) {
    a.fetch_add(v, Relaxed);
}

fn take(a: &AtomicU64) -> u64 {
    a.swap(0, Relaxed)
}

/// measurement-only: the sealer whose per-namespace readings [`emit`] reports (when the profile is on).
pub(crate) fn register(sealer: &Arc<AuditSealer>) {
    if !on() {
        return;
    }
    if let Ok(mut s) = SEALER.lock() {
        *s = Some(Arc::downgrade(sealer));
    }
}

/// The sealer thread slept one `SEAL_TICK`, from `t`.
pub(crate) fn slept(t: Option<Instant>) {
    if let Some(t) = t {
        add(&C.seal_sleep_ns, since(t));
    }
}

/// One pass's partitions: visited (queued dirty) and those it committed a batch in.
#[derive(Debug, Default)]
pub(crate) struct Pass {
    pub(crate) parts: u64,
    pub(crate) sealed: u64,
}

/// One sealer pass, begun at `t`, committed `batches` batches.
pub(crate) fn pass(t: Option<Instant>, batches: usize, p: &Pass) {
    let Some(t) = t else { return };
    let ns = since(t);
    add(&C.seal_loops, 1);
    add(&C.seal_pass_ns, ns);
    C.seal_pass_max_ns.fetch_max(ns, Relaxed);
    if batches == 0 {
        add(&C.seal_idle_loops, 1);
        add(&C.seal_idle_pass_ns, ns);
    }
    add(&C.pass_parts_sum, p.parts);
    C.pass_parts_max.fetch_max(p.parts, Relaxed);
    add(&C.pass_sealed_sum, p.sealed);
    C.pass_sealed_max.fetch_max(p.sealed, Relaxed);
}

/// What one seal transaction, begun at `t`, did.
#[derive(Clone, Copy, Debug)]
pub(crate) enum Seal {
    /// A batch of this many events committed.
    Batch(usize),
    /// Nothing committed (nothing to seal, or paused).
    Empty,
    Failed,
}

/// One seal transaction, begun at `t`.
pub(crate) fn seal(t: Option<Instant>, s: Seal) {
    let Some(t) = t else { return };
    let ns = since(t);
    match s {
        Seal::Batch(n) => {
            add(&C.seal_commits, 1);
            add(&C.seal_events, u64::try_from(n).unwrap_or(u64::MAX));
            add(&C.seal_ns, ns);
            C.seal_max_ns.fetch_max(ns, Relaxed);
        }
        Seal::Empty => {
            add(&C.seal_empty, 1);
            add(&C.seal_empty_ns, ns);
        }
        Seal::Failed => add(&C.seal_failed, 1),
    }
}

/// A sealer kick (every partition of a namespace queued).
pub(crate) fn kicked() {
    if on() {
        add(&C.kicks, 1);
    }
}

/// measurement-only: the one-sync state whose publications and places [`emit`] reads (when the profile is on).
pub(crate) fn register_ack(ack: &Arc<BenchAck>) {
    if !on() {
        return;
    }
    if let Ok(mut s) = ACK.lock() {
        *s = Some(Arc::downgrade(ack));
    }
}

/// A verdict read `pending` places (`BenchAck::pending_all`).
pub(crate) fn pending_seen(pending: u64) {
    if on() {
        C.pend_max.fetch_max(pending, Relaxed);
    }
}

/// A one-sync place was taken (`taken`) or released, leaving `total` places in the process (`BenchAck`'s state lock).
pub(crate) fn places(taken: bool, total: usize) {
    if !on() {
        return;
    }
    add(if taken { &C.places } else { &C.places_done }, 1);
    C.pend_max
        .fetch_max(u64::try_from(total).unwrap_or(u64::MAX), Relaxed);
}

/// The sealer's `committed` hook counted one event.
pub(crate) fn arrived() {
    if on() {
        add(&C.rsv_arrived, 1);
    }
}

/// A commit at an unknown position marked a namespace Unknown.
pub(crate) fn ambiguous() {
    if on() {
        add(&C.rsv_ambiguous, 1);
    }
}

/// One reserve load, begun at `t`, landed known (`ok`) or not.
pub(crate) fn loaded(t: Option<Instant>, ok: bool) {
    let Some(t) = t else { return };
    let ns = since(t);
    add(&C.rsv_loads, 1);
    add(&C.rsv_load_ns, ns);
    C.rsv_load_max_ns.fetch_max(ns, Relaxed);
    if !ok {
        add(&C.rsv_load_failed, 1);
    }
}

/// A landed load moved a namespace's unsealed count from `before` to `after`.
pub(crate) fn load_moved(before: u64, after: u64) {
    if !on() {
        return;
    }
    if after >= before {
        C.rsv_load_up_max.fetch_max(after - before, Relaxed);
    } else {
        C.rsv_load_down_max.fetch_max(before - after, Relaxed);
    }
}

/// One verdict: at a floor (a refusal), Unknown, or below.
pub(crate) fn verdict(floor: bool, unknown: bool) {
    if !on() {
        return;
    }
    add(&C.rsv_checks, 1);
    if floor {
        add(&C.rsv_floor, 1);
    }
    if unknown {
        add(&C.rsv_unknown, 1);
    }
}

/// One namespace's `used` over the interval (kept in its reading, under the reserve's lock).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct Used {
    seen: bool,
    min: u64,
    max: u64,
    last: u64,
}

impl Used {
    /// Records `used` (only while the profile is on).
    pub(crate) fn record(&mut self, used: u64) {
        if !on() {
            return;
        }
        if self.seen {
            self.min = self.min.min(used);
            self.max = self.max.max(used);
        } else {
            *self = Self {
                seen: true,
                min: used,
                max: used,
                last: used,
            };
        }
        self.last = used;
    }

    /// The interval's values, if any were recorded, and a reset.
    pub(crate) fn take(&mut self) -> Option<(u64, u64, u64)> {
        let out = self.seen.then_some((self.min, self.max, self.last));
        self.seen = false;
        out
    }
}

/// The interval's per-namespace readings: `(names observed, the top line, the budget)`.
fn namespaces() -> (usize, String, u64) {
    let sealer = SEALER
        .lock()
        .ok()
        .and_then(|s| s.as_ref().and_then(Weak::upgrade));
    let Some(sealer) = sealer else {
        return (0, String::new(), 0);
    };
    let mut all = sealer.reserve().prof_take();
    all.sort_by_key(|u| std::cmp::Reverse(u.2));
    let n = all.len();
    let line = all
        .iter()
        .take(TOP_NS)
        .map(|(ns, min, max, last)| format!("{ns}={min}/{max}/{last}"))
        .collect::<Vec<_>>()
        .join(",");
    (n, line, sealer.reserve().budget())
}

/// measurement-only: writes the interval's ONE `nvstx.prof` line and resets the interval counters.
pub(crate) fn emit() {
    let (rsv_ns_n, rsv_ns, rsv_budget) = namespaces();
    let pair = |a: &AtomicU64, b: &AtomicU64| format!("{}/{}", take(a), take(b));
    let sleep = take(&C.seal_sleep_ns);
    let idle_pass = take(&C.seal_idle_pass_ns);
    let seal_pass_ns = pair(&C.seal_pass_ns, &C.seal_pass_max_ns);
    let seal_ns = pair(&C.seal_ns, &C.seal_max_ns);
    let seal_empty = pair(&C.seal_empty, &C.seal_empty_ns);
    let pass_parts = pair(&C.pass_parts_sum, &C.pass_parts_max);
    let pass_sealed = pair(&C.pass_sealed_sum, &C.pass_sealed_max);
    let ack = ACK
        .lock()
        .ok()
        .and_then(|a| a.as_ref().and_then(Weak::upgrade));
    // the reporter alone moves the `_seen` marks: each delta is since the last line
    let delta = |seen: &AtomicU64, now: u64| now.saturating_sub(seen.swap(now, Relaxed));
    let (pub_ok, pub_lost, fallbacks, pend_last) = ack.as_ref().map_or((0, 0, 0, 0), |a| {
        let (ok, lost) = a.counts();
        (
            delta(&C.pub_ok_seen, ok),
            delta(&C.pub_lost_seen, lost),
            delta(&C.fallbacks_seen, a.fallbacks()),
            a.pending_all(),
        )
    });
    let pend = format!("{pend_last}/{}", take(&C.pend_max).max(pend_last));
    let rsv_loads = format!(
        "{}/{}/{}/{}",
        take(&C.rsv_loads),
        take(&C.rsv_load_ns),
        take(&C.rsv_load_max_ns),
        take(&C.rsv_load_failed)
    );
    let rsv_load_move = pair(&C.rsv_load_up_max, &C.rsv_load_down_max);
    tracing::info!(
        target: "nvstx.prof",
        prof = "storage.reserve",
        interval_s = INTERVAL.as_secs(),
        sealer_loops = take(&C.seal_loops),
        sealer_idle_loops = take(&C.seal_idle_loops),
        sealer_sleep_ns = sleep,
        sealer_idle_ns = sleep.saturating_add(idle_pass),
        sealer_pass_ns = seal_pass_ns.as_str(),
        sealer_commits = take(&C.seal_commits),
        sealer_events = take(&C.seal_events),
        sealer_ns = seal_ns.as_str(),
        sealer_empty = seal_empty.as_str(),
        sealer_failed = take(&C.seal_failed),
        pass_parts = pass_parts.as_str(),
        pass_sealed = pass_sealed.as_str(),
        kicks = take(&C.kicks),
        places = take(&C.places),
        places_done = take(&C.places_done),
        pub_ok,
        pub_lost,
        fallbacks,
        pend = pend.as_str(),
        rsv_arrived = take(&C.rsv_arrived),
        rsv_ambiguous = take(&C.rsv_ambiguous),
        rsv_loads = rsv_loads.as_str(),
        rsv_load_move = rsv_load_move.as_str(),
        rsv_checks = take(&C.rsv_checks),
        rsv_floor = take(&C.rsv_floor),
        rsv_unknown = take(&C.rsv_unknown),
        rsv_budget,
        rsv_ns_n = u64::try_from(rsv_ns_n).unwrap_or(u64::MAX),
        rsv_ns = rsv_ns.as_str(),
        "prof"
    );
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use super::*;

    /// The knob is `1` only; and with the profile off (the process default: no test switches it on) no site records.
    #[test]
    fn off_records_nothing() {
        assert!(wanted(Some(std::ffi::OsStr::new("1"))));
        assert!(!wanted(Some(std::ffi::OsStr::new("true"))));
        assert!(!wanted(None));
        assert!(!on());
        assert!(stamp().is_none());
        let t = stamp();
        slept(t);
        pass(
            t,
            0,
            &Pass {
                parts: 3,
                sealed: 1,
            },
        );
        seal(t, Seal::Batch(5));
        kicked();
        pending_seen(7);
        places(true, 7);
        arrived();
        ambiguous();
        loaded(t, true);
        verdict(true, false);
        let mut u = Used::default();
        u.record(9);
        assert!(u.take().is_none());
        for a in [
            &C.seal_loops,
            &C.seal_events,
            &C.kicks,
            &C.pend_max,
            &C.places,
            &C.rsv_arrived,
            &C.rsv_ambiguous,
            &C.rsv_loads,
            &C.rsv_checks,
            &C.rsv_floor,
        ] {
            assert_eq!(a.load(Relaxed), 0);
        }
    }

    const FIELDS: [&str; 31] = [
        "prof",
        "interval_s",
        "sealer_loops",
        "sealer_idle_loops",
        "sealer_sleep_ns",
        "sealer_idle_ns",
        "sealer_pass_ns",
        "sealer_commits",
        "sealer_events",
        "sealer_ns",
        "sealer_empty",
        "sealer_failed",
        "pass_parts",
        "pass_sealed",
        "kicks",
        "places",
        "places_done",
        "pub_ok",
        "pub_lost",
        "fallbacks",
        "pend",
        "rsv_arrived",
        "rsv_ambiguous",
        "rsv_loads",
        "rsv_load_move",
        "rsv_checks",
        "rsv_floor",
        "rsv_unknown",
        "rsv_budget",
        "rsv_ns_n",
        "rsv_ns",
    ];

    /// The interval's summary is ONE whole `nvstx.log.v1` line under the target `nvstx.prof`, through the subscriber
    /// `main` installs: every field kept (no truncation) and none written `[redacted]`.
    #[test]
    fn the_summary_is_one_whole_line_with_every_field() {
        #[derive(Clone, Default)]
        struct Buf(Arc<Mutex<Vec<u8>>>);
        impl crate::log::LineSink for Buf {
            fn write_line(&self, line: &[u8]) {
                if let Ok(mut b) = self.0.lock() {
                    b.extend_from_slice(line);
                }
            }
        }
        // harness (the lb's R-FLAKE-1): a second dispatcher registered, so the scoped one is asked about each callsite
        static SECOND: std::sync::LazyLock<tracing::Dispatch> = std::sync::LazyLock::new(|| {
            tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default())
        });
        std::sync::LazyLock::force(&SECOND);
        let buf = Buf::default();
        let sub = crate::log::subscriber(buf.clone(), tracing_subscriber::EnvFilter::new("info"));
        tracing::subscriber::with_default(sub, || {
            tracing::callsite::rebuild_interest_cache();
            emit();
        });
        let text = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 1, "{text}");
        let r: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(r["f"]["target"], "nvstx.prof", "{text}");
        assert_eq!(r["f"]["prof"], "storage.reserve", "{text}");
        assert!(r.get("trunc").is_none(), "{text}");
        for name in FIELDS {
            assert!(!r["f"][name].is_null(), "{name}: {text}");
            assert_ne!(r["f"][name], "[redacted]", "{name}: {text}");
        }
    }
}
