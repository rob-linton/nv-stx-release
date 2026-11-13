//! measurement-only (P5): the storage side of the lb→storage relay profile. P4 held a 64 MiB PUT at about 5.4 GiB/s
//! per server with no CPU, NIC, disk or reclaim saturated; this profile measures storage's half of the window credit
//! loop (each window's arrival to its release and next grant, the ingest queue, the durable waits) to tell a
//! credit-bound relay from a serialized one.
//!
//! Off unless `NV_STX_PROF_RELAY=1` when the process starts ([`start`], read once). Off, each site costs one relaxed
//! load and records nothing. On, each site adds a few relaxed atomics (no lock, no allocation), and one thread of its
//! own writes ONE `nvstx.prof` INFO line every [`INTERVAL`] ([`emit`]), resetting the interval's counters.
//!
//! Histograms are log2 buckets of nanoseconds ([`Hist`]): bucket `i` holds `[2^(i-1), 2^i)`, bucket 0 holds 0; a
//! quantile is the upper bound of its bucket (clamped to the interval's max).

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

// measurement-only (P6): the PUT write profile, its own knob NV_STX_PROF_WRITE (it reuses this module's Hist and Gauge)
pub(crate) mod write;

/// measurement-only (P5): the switch, read once at process start.
pub(crate) const KNOB: &str = "NV_STX_PROF_RELAY";
/// measurement-only (P5): one summary line per interval.
pub(crate) const INTERVAL: Duration = Duration::from_secs(10);

static ON: AtomicBool = AtomicBool::new(false);

/// measurement-only (P5): whether the profile records (one relaxed load).
#[inline]
pub(crate) fn on() -> bool {
    ON.load(Relaxed)
}

fn wanted(v: Option<&std::ffi::OsStr>) -> bool {
    v.is_some_and(|v| v == "1")
}

/// measurement-only (P5): reads [`KNOB`] once; when it is `1`, switches the profile on and starts the reporter thread.
pub(crate) fn start() {
    if !wanted(std::env::var_os(KNOB).as_deref()) {
        return;
    }
    ON.store(true, Relaxed);
    let spawned = std::thread::Builder::new()
        .name("nvstx-prof".into())
        .spawn(|| {
            loop {
                std::thread::sleep(INTERVAL);
                emit();
            }
        });
    if spawned.is_ok() {
        tracing::info!(target: "nvstx.prof", knob = KNOB, interval_s = INTERVAL.as_secs(), "storage: relay profile on (measurement-only, P5)");
    } else {
        ON.store(false, Relaxed);
        tracing::warn!(target: "nvstx.prof", "storage: the relay profile's reporter thread did not start; the profile stays off");
    }
}

/// `d` in nanoseconds, saturating.
pub(crate) fn nanos(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

/// Nanoseconds since `t`, when the site took a stamp.
pub(crate) fn since(t: Option<Instant>) -> Option<u64> {
    t.map(|t| nanos(t.elapsed()))
}

/// log2 buckets: 0, then one per bit length of the value (1..=64).
pub(crate) const BUCKETS: usize = 65;

/// measurement-only (P5): a lock-free log2 histogram with count, sum and max.
pub(crate) struct Hist {
    b: [AtomicU64; BUCKETS],
    n: AtomicU64,
    sum: AtomicU64,
    max: AtomicU64,
}

impl Hist {
    pub(crate) const fn new() -> Hist {
        Hist {
            b: [const { AtomicU64::new(0) }; BUCKETS],
            n: AtomicU64::new(0),
            sum: AtomicU64::new(0),
            max: AtomicU64::new(0),
        }
    }

    /// The bucket of `v`: its bit length.
    pub(crate) fn bucket(v: u64) -> usize {
        usize::try_from(u64::BITS.saturating_sub(v.leading_zeros())).unwrap_or(BUCKETS - 1)
    }

    pub(crate) fn record(&self, v: u64) {
        if let Some(b) = self.b.get(Self::bucket(v)) {
            b.fetch_add(1, Relaxed);
        }
        self.n.fetch_add(1, Relaxed);
        self.sum.fetch_add(v, Relaxed);
        self.max.fetch_max(v, Relaxed);
    }

    /// Records the nanoseconds since `t`, when the site took a stamp.
    pub(crate) fn since(&self, t: Option<Instant>) {
        if let Some(ns) = since(t) {
            self.record(ns);
        }
    }

    /// The interval's values, and a reset to zero.
    pub(crate) fn take(&self) -> Snap {
        let mut b = [0u64; BUCKETS];
        for (out, a) in b.iter_mut().zip(self.b.iter()) {
            *out = a.swap(0, Relaxed);
        }
        Snap {
            b,
            n: self.n.swap(0, Relaxed),
            sum: self.sum.swap(0, Relaxed),
            max: self.max.swap(0, Relaxed),
        }
    }
}

/// One interval of a [`Hist`].
#[derive(Debug)]
pub(crate) struct Snap {
    pub(crate) b: [u64; BUCKETS],
    pub(crate) n: u64,
    pub(crate) sum: u64,
    pub(crate) max: u64,
}

/// The largest value bucket `i` holds.
fn upper(i: usize) -> u64 {
    u32::try_from(i)
        .ok()
        .and_then(|i| 1u64.checked_shl(i))
        .map_or(u64::MAX, |v| v.saturating_sub(1))
}

impl Snap {
    pub(crate) fn mean(&self) -> u64 {
        self.sum.checked_div(self.n).unwrap_or(0)
    }

    /// The upper bound of the bucket holding the `permille` quantile, at most the max; 0 with no sample.
    pub(crate) fn quantile(&self, permille: u64) -> u64 {
        if self.n == 0 {
            return 0;
        }
        let rank = self.n.saturating_mul(permille).div_ceil(1000).max(1);
        let mut seen = 0u64;
        for (i, c) in self.b.iter().enumerate() {
            seen = seen.saturating_add(*c);
            if seen >= rank {
                return upper(i).min(self.max);
            }
        }
        self.max
    }

    /// `n=.. sum=.. mean=.. p50=.. p90=.. p99=.. max=.. b=i:c,i:c` (the non-empty buckets).
    pub(crate) fn line(&self) -> String {
        use std::fmt::Write as _;
        let mut s = format!(
            "n={} sum={} mean={} p50={} p90={} p99={} max={} b=",
            self.n,
            self.sum,
            self.mean(),
            self.quantile(500),
            self.quantile(900),
            self.quantile(990),
            self.max
        );
        let mut first = true;
        for (i, c) in self.b.iter().enumerate().filter(|(_, c)| **c > 0) {
            let _ = write!(s, "{}{i}:{c}", if first { "" } else { "," });
            first = false;
        }
        s
    }
}

/// measurement-only (P5): a sampled level (count, sum, max), for a mean and a max.
pub(crate) struct Gauge {
    n: AtomicU64,
    sum: AtomicU64,
    max: AtomicU64,
}

impl Gauge {
    pub(crate) const fn new() -> Gauge {
        Gauge {
            n: AtomicU64::new(0),
            sum: AtomicU64::new(0),
            max: AtomicU64::new(0),
        }
    }

    pub(crate) fn record(&self, v: u64) {
        self.n.fetch_add(1, Relaxed);
        self.sum.fetch_add(v, Relaxed);
        self.max.fetch_max(v, Relaxed);
    }

    /// `n=.. mean=.. max=..` (mean to 0.01), and a reset to zero.
    pub(crate) fn line(&self) -> String {
        let (n, sum, max) = (
            self.n.swap(0, Relaxed),
            self.sum.swap(0, Relaxed),
            self.max.swap(0, Relaxed),
        );
        let hundredths = sum.saturating_mul(100).checked_div(n).unwrap_or(0);
        format!(
            "n={n} mean={}.{:02} max={max}",
            hundredths / 100,
            hundredths % 100
        )
    }
}

/// An ingest write at least this long waited on durability (a record batch's write and its `fdatasync`, its own or
/// one it joined): a window's copy into the gather buffer takes microseconds.
pub(crate) const DURABLE_NS: u64 = 1_000_000;

/// measurement-only (P5): the storage process's interval counters.
pub(crate) struct Storage {
    /// PUT bodies that ended with every window written (StreamEnd in hand), and those that did not.
    pub(crate) puts: AtomicU64,
    pub(crate) put_failed: AtomicU64,
    /// Windows received.
    pub(crate) windows: AtomicU64,
    /// Per window: the last grant sent (`Accepted` for the first) to this window's arrival: storage waiting on the lb.
    pub(crate) win_gap: Hist,
    /// Per window: its arrival to its `WindowReleased` + `WindowGrant` sent (check, queue, two event sends).
    pub(crate) win_grant: Hist,
    /// Per window: the ingest thread's write of it.
    pub(crate) ingest_write: Hist,
    /// Per window, at arrival: grants outstanding (granted, not yet received).
    pub(crate) win_out: Gauge,
    /// Per window, once queued: windows queued for the ingest thread and not yet written (itself included).
    pub(crate) ingest_q: Gauge,
    /// Per PUT: time the session thread blocked on a full ingest queue (holding the window's release back).
    pub(crate) put_qfull: Hist,
    /// Per PUT: the Dispatch's early windows.
    pub(crate) put_early: Gauge,
    /// Per PUT: windows granted over the PUT (the plan's credits plus one per window received).
    pub(crate) put_granted: Gauge,
    /// Per PUT: windows received.
    pub(crate) put_windows: Gauge,
    /// Per PUT: ingest writes that waited on durability ([`DURABLE_NS`]), and their total time.
    pub(crate) put_durable: Gauge,
    pub(crate) put_durable_ns: Hist,
    /// Per PUT: the body's first non-window event (StreamEnd) to every queued window written.
    pub(crate) put_tail: Hist,
    /// Per PUT: the whole body, `Accepted` sent to every window written.
    pub(crate) put_body: Hist,
}

impl Storage {
    const fn new() -> Storage {
        Storage {
            puts: AtomicU64::new(0),
            put_failed: AtomicU64::new(0),
            windows: AtomicU64::new(0),
            win_gap: Hist::new(),
            win_grant: Hist::new(),
            ingest_write: Hist::new(),
            win_out: Gauge::new(),
            ingest_q: Gauge::new(),
            put_qfull: Hist::new(),
            put_early: Gauge::new(),
            put_granted: Gauge::new(),
            put_windows: Gauge::new(),
            put_durable: Gauge::new(),
            put_durable_ns: Hist::new(),
            put_tail: Hist::new(),
            put_body: Hist::new(),
        }
    }
}

/// measurement-only (P5): the process's counters.
pub(crate) static ST: Storage = Storage::new();

/// measurement-only (P5): writes the interval's ONE `nvstx.prof` line and resets the interval counters.
pub(crate) fn emit() {
    let s = &ST;
    let win_gap_ns = s.win_gap.take().line();
    let win_grant_ns = s.win_grant.take().line();
    let ingest_write_ns = s.ingest_write.take().line();
    let win_out = s.win_out.line();
    let ingest_q = s.ingest_q.line();
    let put_qfull_ns = s.put_qfull.take().line();
    let put_early = s.put_early.line();
    let put_granted = s.put_granted.line();
    let put_windows = s.put_windows.line();
    let put_durable = s.put_durable.line();
    let put_durable_ns = s.put_durable_ns.take().line();
    let put_tail_ns = s.put_tail.take().line();
    let put_body_ns = s.put_body.take().line();
    tracing::info!(
        target: "nvstx.prof",
        prof = "storage.relay",
        interval_s = INTERVAL.as_secs(),
        puts = s.puts.swap(0, Relaxed),
        put_failed = s.put_failed.swap(0, Relaxed),
        windows = s.windows.swap(0, Relaxed),
        win_gap_ns = win_gap_ns.as_str(),
        win_grant_ns = win_grant_ns.as_str(),
        ingest_write_ns = ingest_write_ns.as_str(),
        win_out = win_out.as_str(),
        ingest_q = ingest_q.as_str(),
        put_qfull_ns = put_qfull_ns.as_str(),
        put_early = put_early.as_str(),
        put_granted = put_granted.as_str(),
        put_windows = put_windows.as_str(),
        put_durable = put_durable.as_str(),
        put_durable_ns = put_durable_ns.as_str(),
        put_tail_ns = put_tail_ns.as_str(),
        put_body_ns = put_body_ns.as_str(),
        "prof"
    );
}

/// measurement-only (P5): the ingest thread's half of one PUT's profile (shared with the session thread by reference).
#[derive(Debug, Default)]
pub(crate) struct IngestProf {
    on: bool,
    queued: AtomicU64,
    durable: AtomicU64,
    durable_ns: AtomicU64,
}

impl IngestProf {
    /// The ingest thread wrote one window, which took `ns` (`None`: the profile is off).
    pub(crate) fn wrote(&self, ns: Option<u64>) {
        let Some(ns) = ns else { return };
        ST.ingest_write.record(ns);
        self.queued.fetch_sub(1, Relaxed);
        if ns >= DURABLE_NS {
            self.durable.fetch_add(1, Relaxed);
            self.durable_ns.fetch_add(ns, Relaxed);
        }
    }

    /// Whether the profile records (the stream's own flag, taken once).
    pub(crate) fn on(&self) -> bool {
        self.on
    }
}

/// measurement-only (P5): the session thread's half of one PUT's profile (plain fields).
#[derive(Debug, Default)]
pub(crate) struct PutProf {
    on: bool,
    early: u32,
    start: Option<Instant>,
    last_grant: Option<Instant>,
    granted: u64,
    received: u64,
    qfull_ns: u64,
    stopped: Option<Instant>,
}

impl PutProf {
    /// The body starts (`Accepted` just sent) with `early` windows declared and `credits` granted in all.
    pub(crate) fn begin(early: u32, credits: u32) -> (PutProf, IngestProf) {
        if !on() {
            return (PutProf::default(), IngestProf::default());
        }
        let now = Some(Instant::now());
        (
            PutProf {
                on: true,
                early,
                start: now,
                last_grant: now,
                granted: u64::from(credits),
                ..PutProf::default()
            },
            IngestProf {
                on: true,
                ..IngestProf::default()
            },
        )
    }

    /// A window arrived: the stamp its grant is measured from.
    pub(crate) fn arrived(&mut self) -> Option<Instant> {
        if !self.on {
            return None;
        }
        let now = Instant::now();
        if let Some(g) = self.last_grant {
            ST.win_gap.record(nanos(now.saturating_duration_since(g)));
        }
        ST.win_out
            .record(self.granted.saturating_sub(self.received));
        self.received = self.received.saturating_add(1);
        ST.windows.fetch_add(1, Relaxed);
        Some(now)
    }

    /// The window is about to be queued for the ingest thread: counted queued first (so the ingest thread's write never
    /// counts it out before it is counted in), the depth sampled; the stamp the queue send starts at.
    pub(crate) fn queueing(&self, ingest: &IngestProf) -> Option<Instant> {
        if !self.on {
            return None;
        }
        let depth = ingest.queued.fetch_add(1, Relaxed).saturating_add(1);
        ST.ingest_q.record(depth);
        Some(Instant::now())
    }

    /// The window was queued; the queue send started at `t` ([`Self::queueing`]).
    pub(crate) fn queued(&mut self, t: Option<Instant>) {
        if let Some(ns) = since(t) {
            self.qfull_ns = self.qfull_ns.saturating_add(ns);
        }
    }

    /// A stamp when the profile records.
    pub(crate) fn stamp(&self) -> Option<Instant> {
        self.on.then(Instant::now)
    }

    /// The window that arrived at `arrived` is released and the next one granted.
    pub(crate) fn regranted(&mut self, arrived: Option<Instant>) {
        let Some(a) = arrived else { return };
        let now = Instant::now();
        ST.win_grant.record(nanos(now.saturating_duration_since(a)));
        self.last_grant = Some(now);
        self.granted = self.granted.saturating_add(1);
    }

    /// The session stopped handing windows to the ingest thread.
    pub(crate) fn stopped(&mut self) {
        self.stopped = self.stamp();
    }

    /// Every queued window is written (`ok`: the body ended on its first non-window event).
    pub(crate) fn done(&self, ingest: &IngestProf, ok: bool) {
        if !self.on {
            return;
        }
        if !ok {
            ST.put_failed.fetch_add(1, Relaxed);
            return;
        }
        ST.puts.fetch_add(1, Relaxed);
        ST.put_early.record(u64::from(self.early));
        ST.put_granted.record(self.granted);
        ST.put_windows.record(self.received);
        ST.put_qfull.record(self.qfull_ns);
        ST.put_durable.record(ingest.durable.load(Relaxed));
        ST.put_durable_ns.record(ingest.durable_ns.load(Relaxed));
        ST.put_tail.since(self.stopped);
        ST.put_body.since(self.start);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_bit_lengths_and_take_resets() {
        assert_eq!(Hist::bucket(0), 0);
        assert_eq!(Hist::bucket(1), 1);
        assert_eq!(Hist::bucket(3), 2);
        assert_eq!(Hist::bucket(1024), 11);
        assert_eq!(Hist::bucket(u64::MAX), 64);
        assert_eq!(upper(10), 1023);
        let h = Hist::new();
        for v in [0, 1, 1000, 1000, 1500, 5_000_000] {
            h.record(v);
        }
        let s = h.take();
        assert_eq!((s.n, s.sum, s.max), (6, 5_003_501, 5_000_000));
        assert_eq!(s.quantile(500), 1023);
        assert_eq!(s.quantile(990), 5_000_000);
        assert!(
            s.line().ends_with("max=5000000 b=0:1,1:1,10:2,11:1,23:1"),
            "{}",
            s.line()
        );
        let again = h.take();
        assert_eq!((again.n, again.sum, again.max), (0, 0, 0));
        assert!(again.b.iter().all(|c| *c == 0));
        let g = Gauge::new();
        g.record(3);
        assert_eq!(g.line(), "n=1 mean=3.00 max=3");
        assert_eq!(g.line(), "n=0 mean=0.00 max=0");
    }

    /// The knob is `1` only; and with the profile off (the process default: no test switches it on) no site records.
    #[test]
    fn off_records_nothing() {
        assert!(wanted(Some(std::ffi::OsStr::new("1"))));
        assert!(!wanted(Some(std::ffi::OsStr::new("true"))));
        assert!(!wanted(None));
        assert!(!on());
        let (mut p, ingest) = PutProf::begin(2, 4);
        assert!(!ingest.on());
        let a = p.arrived();
        assert!(a.is_none());
        let t = p.queueing(&ingest);
        assert!(t.is_none());
        p.queued(t);
        ingest.wrote(t.map(|_| 5_000_000));
        p.regranted(a);
        p.stopped();
        p.done(&ingest, true);
        p.done(&ingest, false);
        assert_eq!(ingest.queued.load(Relaxed), 0);
        assert_eq!(ST.puts.load(Relaxed), 0);
        assert_eq!(ST.put_failed.load(Relaxed), 0);
        assert_eq!(ST.windows.load(Relaxed), 0);
        assert_eq!(ST.win_gap.n.load(Relaxed), 0);
        assert_eq!(ST.ingest_write.n.load(Relaxed), 0);
        assert_eq!(ST.put_early.n.load(Relaxed), 0);
        assert_eq!(ST.ingest_q.n.load(Relaxed), 0);
    }

    const FIELDS: [&str; 18] = [
        "prof",
        "interval_s",
        "puts",
        "put_failed",
        "windows",
        "win_gap_ns",
        "win_grant_ns",
        "ingest_write_ns",
        "win_out",
        "ingest_q",
        "put_qfull_ns",
        "put_early",
        "put_granted",
        "put_windows",
        "put_durable",
        "put_durable_ns",
        "put_tail_ns",
        "put_body_ns",
    ];

    /// The interval's summary is ONE whole `nvstx.log.v1` line under the target `nvstx.prof`, through the subscriber
    /// `main` installs: every field kept (no truncation) and none written `[redacted]`.
    #[test]
    fn the_summary_is_one_whole_line_with_every_field() {
        #[derive(Clone, Default)]
        struct Buf(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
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
        assert!(r.get("trunc").is_none(), "{text}");
        for name in FIELDS {
            assert!(!r["f"][name].is_null(), "{name}: {text}");
            assert_ne!(r["f"][name], "[redacted]", "{name}: {text}");
        }
    }
}
