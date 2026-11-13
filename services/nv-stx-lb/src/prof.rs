//! measurement-only (P5): the lb side of the lb→storage relay profile. P4 held a 64 MiB PUT at about 5.4 GiB/s per
//! server with no CPU, NIC, disk or reclaim saturated; this profile measures the two suspects: the session's send
//! (one write lock held across the TLS encrypt, the socket write and the ciphertext wipe) and the PUT's window credits.
//!
//! Off unless `NV_STX_PROF_RELAY=1` when the process starts ([`start`], read once). Off, each site costs one relaxed
//! load and records nothing. On, each site adds a few relaxed atomics (no lock, no allocation), and one thread of its
//! own writes ONE `nvstx.prof` INFO line every [`INTERVAL`] ([`emit`]), resetting the interval's counters.
//!
//! Histograms are log2 buckets of nanoseconds ([`Hist`]): bucket `i` holds `[2^(i-1), 2^i)`, bucket 0 holds 0; a
//! quantile is the upper bound of its bucket (clamped to the interval's max).

use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// measurement-only (P5): the switch, read once at process start.
pub(crate) const KNOB: &str = "NV_STX_PROF_RELAY";
/// measurement-only (P5): one summary line per interval.
pub(crate) const INTERVAL: Duration = Duration::from_secs(10);

static ON: AtomicBool = AtomicBool::new(false);
/// The interval number, bumped by the reporter: a session counts once per interval in [`Lb::sessions`].
static EPOCH: AtomicU64 = AtomicU64::new(0);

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
                EPOCH.fetch_add(1, Relaxed);
                emit();
            }
        });
    if spawned.is_ok() {
        tracing::info!(target: "nvstx.prof", knob = KNOB, interval_s = INTERVAL.as_secs(), "lb: relay profile on (measurement-only, P5)");
    } else {
        ON.store(false, Relaxed);
        tracing::warn!(target: "nvstx.prof", "lb: the relay profile's reporter thread did not start; the profile stays off");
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

/// measurement-only (P5): the lb process's interval counters.
pub(crate) struct Lb {
    /// Session send: the wait for the TLS write lock.
    pub(crate) send_wait: Hist,
    /// Session send: the write lock held (TLS), or the whole send (`rpc.sock`).
    pub(crate) send_hold: Hist,
    /// TLS send, under the write lock: the rustls lock and the encrypt into the ciphertext buffer.
    pub(crate) send_enc: Hist,
    /// Session send: the socket write.
    pub(crate) send_write: Hist,
    /// TLS send, under the write lock: the `Zeroizing` wipe and free of the ciphertext buffer.
    pub(crate) send_wipe: Hist,
    /// Session send: plaintext frame bytes.
    pub(crate) send_bytes: AtomicU64,
    /// Session send: the sends in flight on its session when one starts (itself included).
    pub(crate) send_conc: Gauge,
    /// Distinct sessions with at least one send this interval.
    pub(crate) sessions: AtomicU64,
    /// `rpc.sock` sends that found the socket full (the blocking-pool path).
    pub(crate) seq_full: AtomicU64,
    /// PUT streams that completed this interval, and those that failed after their first window.
    pub(crate) puts: AtomicU64,
    pub(crate) put_failed: AtomicU64,
    /// Per PUT: time waiting for window grants (and `Accepted` once the early windows ran out).
    pub(crate) put_grant_wait: Hist,
    /// Per PUT: time waiting for the previous window's send to be confirmed, and queueing this one.
    pub(crate) put_send: Hist,
    /// Per PUT: the first window posted to the finish (client read, validation and the two above).
    pub(crate) put_body: Hist,
    /// Per PUT: the finish (StreamEnd, permit) to storage's Completed.
    pub(crate) put_finish: Hist,
    /// Posts that found no grant held and waited for one.
    pub(crate) put_stalls: AtomicU64,
    /// Per PUT: windows posted.
    pub(crate) put_windows: Gauge,
    /// Per Dispatch (single-shot PUT): early windows declared.
    pub(crate) put_early: Gauge,
    /// Per post: windows posted and not yet seen released (the lb reads releases only while it waits for a grant).
    pub(crate) put_win_out: Gauge,
    /// Per post: grants held when the post went ahead (0: it had waited).
    pub(crate) put_grants_held: Gauge,
}

impl Lb {
    const fn new() -> Lb {
        Lb {
            send_wait: Hist::new(),
            send_hold: Hist::new(),
            send_enc: Hist::new(),
            send_write: Hist::new(),
            send_wipe: Hist::new(),
            send_bytes: AtomicU64::new(0),
            send_conc: Gauge::new(),
            sessions: AtomicU64::new(0),
            seq_full: AtomicU64::new(0),
            puts: AtomicU64::new(0),
            put_failed: AtomicU64::new(0),
            put_grant_wait: Hist::new(),
            put_send: Hist::new(),
            put_body: Hist::new(),
            put_finish: Hist::new(),
            put_stalls: AtomicU64::new(0),
            put_windows: Gauge::new(),
            put_early: Gauge::new(),
            put_win_out: Gauge::new(),
            put_grants_held: Gauge::new(),
        }
    }
}

/// measurement-only (P5): the process's counters.
pub(crate) static LB: Lb = Lb::new();

/// measurement-only (P5): writes the interval's ONE `nvstx.prof` line and resets the interval counters.
pub(crate) fn emit() {
    let l = &LB;
    let send_wait_ns = l.send_wait.take().line();
    let send_hold_ns = l.send_hold.take().line();
    let send_enc_ns = l.send_enc.take().line();
    let send_write_ns = l.send_write.take().line();
    let send_wipe_ns = l.send_wipe.take().line();
    let send_conc = l.send_conc.line();
    let put_grant_wait_ns = l.put_grant_wait.take().line();
    let put_send_ns = l.put_send.take().line();
    let put_body_ns = l.put_body.take().line();
    let put_finish_ns = l.put_finish.take().line();
    let put_windows = l.put_windows.line();
    let put_early = l.put_early.line();
    let put_win_out = l.put_win_out.line();
    let put_grants_held = l.put_grants_held.line();
    tracing::info!(
        target: "nvstx.prof",
        prof = "lb.relay",
        interval_s = INTERVAL.as_secs(),
        send_bytes = l.send_bytes.swap(0, Relaxed),
        sessions = l.sessions.swap(0, Relaxed),
        seq_full = l.seq_full.swap(0, Relaxed),
        send_wait_ns = send_wait_ns.as_str(),
        send_hold_ns = send_hold_ns.as_str(),
        send_enc_ns = send_enc_ns.as_str(),
        send_write_ns = send_write_ns.as_str(),
        send_wipe_ns = send_wipe_ns.as_str(),
        send_conc = send_conc.as_str(),
        puts = l.puts.swap(0, Relaxed),
        put_failed = l.put_failed.swap(0, Relaxed),
        put_stalls = l.put_stalls.swap(0, Relaxed),
        put_grant_wait_ns = put_grant_wait_ns.as_str(),
        put_send_ns = put_send_ns.as_str(),
        put_body_ns = put_body_ns.as_str(),
        put_finish_ns = put_finish_ns.as_str(),
        put_windows = put_windows.as_str(),
        put_early = put_early.as_str(),
        put_win_out = put_win_out.as_str(),
        put_grants_held = put_grants_held.as_str(),
        "prof"
    );
}

/// measurement-only (P5): one session's send state: its sends in flight and the interval it last counted in.
#[derive(Debug)]
pub(crate) struct SessionProf {
    inflight: AtomicU32,
    epoch: AtomicU64,
}

impl SessionProf {
    pub(crate) const fn new() -> SessionProf {
        SessionProf {
            inflight: AtomicU32::new(0),
            epoch: AtomicU64::new(u64::MAX),
        }
    }

    /// A send starts: `None` when the profile is off (the site's one load); else the send is counted in flight on
    /// this session until the guard drops, and the session counts once in this interval's [`Lb::sessions`].
    pub(crate) fn enter(&self) -> Option<InFlight<'_>> {
        if !on() {
            return None;
        }
        let now = self.inflight.fetch_add(1, Relaxed).saturating_add(1);
        LB.send_conc.record(u64::from(now));
        let e = EPOCH.load(Relaxed);
        if self.epoch.load(Relaxed) != e {
            self.epoch.store(e, Relaxed);
            LB.sessions.fetch_add(1, Relaxed);
        }
        Some(InFlight(self))
    }
}

/// measurement-only (P5): a send in flight on its session ([`SessionProf::enter`]).
pub(crate) struct InFlight<'a>(&'a SessionProf);

impl Drop for InFlight<'_> {
    fn drop(&mut self) {
        self.0.inflight.fetch_sub(1, Relaxed);
    }
}

/// measurement-only (P5): one PUT stream's profile, plain fields on the stream (no atomics, no allocation).
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct PutProf {
    on: bool,
    first: Option<Instant>,
    grant_wait_ns: u64,
    send_ns: u64,
    posted: u64,
    released: u64,
}

impl PutProf {
    /// The stream starts with `early` windows declared on its Dispatch (`part`: an UploadPart, which has none).
    pub(crate) fn begin(early: u32, part: bool) -> PutProf {
        if !on() {
            return PutProf::default();
        }
        if !part {
            LB.put_early.record(u64::from(early));
        }
        PutProf {
            on: true,
            ..PutProf::default()
        }
    }

    /// A stamp when the profile records.
    pub(crate) fn stamp(&self) -> Option<Instant> {
        self.on.then(Instant::now)
    }

    /// The send side of a post (the previous window confirmed, this one queued) took since `t`.
    pub(crate) fn sent(&mut self, t: Option<Instant>) {
        if let Some(ns) = since(t) {
            self.send_ns = self.send_ns.saturating_add(ns);
        }
    }

    /// A post's grant wait took since `t`; `stalled`: it found no grant held.
    pub(crate) fn granted(&mut self, t: Option<Instant>, stalled: bool) {
        if let Some(ns) = since(t) {
            self.grant_wait_ns = self.grant_wait_ns.saturating_add(ns);
            if stalled {
                LB.put_stalls.fetch_add(1, Relaxed);
            }
        }
    }

    /// Storage released a window.
    pub(crate) fn released(&mut self) {
        self.released = self.released.saturating_add(1);
    }

    /// A window is posted with `held` grants in hand (this one's included); `t`: the post's first stamp.
    pub(crate) fn posting(&mut self, t: Option<Instant>, held: usize) {
        if !self.on {
            return;
        }
        if self.first.is_none() {
            self.first = t;
        }
        self.posted = self.posted.saturating_add(1);
        LB.put_win_out
            .record(self.posted.saturating_sub(self.released));
        LB.put_grants_held
            .record(u64::try_from(held).unwrap_or(u64::MAX));
    }

    /// The stream's finish started at `fin` and ended (`ok`: Completed).
    pub(crate) fn done(&self, fin: Option<Instant>, ok: bool) {
        if !self.on {
            return;
        }
        if !ok {
            LB.put_failed.fetch_add(1, Relaxed);
            return;
        }
        LB.puts.fetch_add(1, Relaxed);
        LB.put_grant_wait.record(self.grant_wait_ns);
        LB.put_send.record(self.send_ns);
        LB.put_windows.record(self.posted);
        if let (Some(first), Some(fin)) = (self.first, fin) {
            LB.put_body
                .record(nanos(fin.saturating_duration_since(first)));
        }
        LB.put_finish.since(fin);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_are_bit_lengths_and_take_resets() {
        assert_eq!(Hist::bucket(0), 0);
        assert_eq!(Hist::bucket(1), 1);
        assert_eq!(Hist::bucket(2), 2);
        assert_eq!(Hist::bucket(3), 2);
        assert_eq!(Hist::bucket(1023), 10);
        assert_eq!(Hist::bucket(1024), 11);
        assert_eq!(Hist::bucket(u64::MAX), 64);
        assert_eq!(upper(0), 0);
        assert_eq!(upper(11), 2047);
        assert_eq!(upper(64), u64::MAX);
        let h = Hist::new();
        for v in [0, 1, 1000, 1000, 1500, 5_000_000] {
            h.record(v);
        }
        let s = h.take();
        assert_eq!((s.n, s.sum, s.max), (6, 5_003_501, 5_000_000));
        assert_eq!((s.b[0], s.b[1], s.b[10], s.b[11], s.b[23]), (1, 1, 2, 1, 1));
        assert_eq!(s.quantile(500), 1023, "the 3rd of 6 is in bucket 10");
        assert_eq!(s.quantile(990), 5_000_000, "clamped to the max");
        assert!(
            s.line()
                .starts_with("n=6 sum=5003501 mean=833916 p50=1023 "),
            "{}",
            s.line()
        );
        assert!(
            s.line().ends_with("b=0:1,1:1,10:2,11:1,23:1"),
            "{}",
            s.line()
        );
        let again = h.take();
        assert_eq!((again.n, again.sum, again.max), (0, 0, 0));
        assert!(again.b.iter().all(|c| *c == 0));
        assert_eq!(again.quantile(500), 0);
        let g = Gauge::new();
        g.record(1);
        g.record(2);
        assert_eq!(g.line(), "n=2 mean=1.50 max=2");
        assert_eq!(g.line(), "n=0 mean=0.00 max=0");
    }

    /// The knob is `1` only; and with the profile off (the process default: no test switches it on) no site records.
    #[test]
    fn off_records_nothing() {
        assert!(wanted(Some(std::ffi::OsStr::new("1"))));
        assert!(!wanted(Some(std::ffi::OsStr::new("0"))));
        assert!(!wanted(Some(std::ffi::OsStr::new("yes"))));
        assert!(!wanted(None));
        assert!(!on());
        let s = SessionProf::new();
        assert!(s.enter().is_none());
        let mut p = PutProf::begin(4, false);
        let t = p.stamp();
        assert!(t.is_none());
        p.sent(t);
        p.granted(t, true);
        p.released();
        p.posting(t, 3);
        p.done(t, true);
        p.done(t, false);
        assert_eq!(s.inflight.load(Relaxed), 0);
        assert_eq!(LB.sessions.load(Relaxed), 0);
        assert_eq!(LB.puts.load(Relaxed), 0);
        assert_eq!(LB.put_failed.load(Relaxed), 0);
        assert_eq!(LB.put_stalls.load(Relaxed), 0);
        assert_eq!(LB.send_conc.n.load(Relaxed), 0);
        assert_eq!(LB.put_early.n.load(Relaxed), 0);
        assert_eq!(LB.put_win_out.n.load(Relaxed), 0);
        assert_eq!(LB.put_grant_wait.n.load(Relaxed), 0);
    }

    const FIELDS: [&str; 22] = [
        "prof",
        "interval_s",
        "send_bytes",
        "sessions",
        "seq_full",
        "send_wait_ns",
        "send_hold_ns",
        "send_enc_ns",
        "send_write_ns",
        "send_wipe_ns",
        "send_conc",
        "puts",
        "put_failed",
        "put_stalls",
        "put_grant_wait_ns",
        "put_send_ns",
        "put_body_ns",
        "put_finish_ns",
        "put_windows",
        "put_early",
        "put_win_out",
        "put_grants_held",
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
