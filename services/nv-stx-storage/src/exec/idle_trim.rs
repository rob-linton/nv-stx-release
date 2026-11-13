//! S6.27 (operator decision of 13 November 2026, NOSTROMO-q116, "idle malloc_trim"): once the exec server has served
//! no `Dispatch` for `idle_trim_after_s` seconds, storage calls `malloc_trim(0)` once, so glibc returns the free arena
//! memory a PUT burst left behind (with `put_zero_copy` on, about 1 GiB after a 64 MiB PUT c32 burst; one trim at idle
//! took VmRSS from 1840 to 217 MiB, evidence PR #2139). The next `Dispatch` re-arms it. On by default after 60 s
//! (operator ruling q118, 13 November 2026); 0 is off (`config::IDLE_TRIM_AFTER_S_KEY`).
//!
//! The request path pays only atomics: a `Dispatch` bumps two relaxed counters as it starts ([`Activity::begin`]) and
//! one as it ends ([`Busy`]'s drop); no clock, lock, allocation or log. A watcher thread reads them once a [`TICK`]
//! and decides with [`IdleWatch`]. The counters are relaxed because a stale read only moves a trim by a tick: a trim
//! is always safe (glibc serialises it with every arena's allocations), so the decision is a heuristic, never a guard.
//! Activity is the exec server's Dispatches only; a C2 META call, a credit reservation and the background threads
//! (feed, sealer, reclaimer) neither count nor wait.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// How often the watcher reads the activity counters.
pub(crate) const TICK: Duration = Duration::from_secs(1);

/// The exec server's request activity, as the idle watcher sees it.
#[derive(Debug, Default)]
pub(crate) struct Activity {
    /// Dispatches started and not yet ended.
    in_flight: AtomicU64,
    /// Dispatches ever started: a change between two reads is activity even if it began and ended between them.
    started: AtomicU64,
}

impl Activity {
    /// A `Dispatch` starts; it ends when the returned guard drops.
    pub(crate) fn begin(self: &Arc<Self>) -> Busy {
        self.started.fetch_add(1, Ordering::Relaxed);
        self.in_flight.fetch_add(1, Ordering::Relaxed);
        Busy(Arc::clone(self))
    }

    /// (in flight, started) now.
    fn read(&self) -> (u64, u64) {
        (
            self.in_flight.load(Ordering::Relaxed),
            self.started.load(Ordering::Relaxed),
        )
    }
}

/// One `Dispatch` in flight ([`Activity::begin`]).
#[derive(Debug)]
pub(crate) struct Busy(Arc<Activity>);

impl Drop for Busy {
    fn drop(&mut self) {
        self.0.in_flight.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The idle decision: trim once when no `Dispatch` is in flight and none has started for `after`, then not again until
/// a new one starts. Before the first `Dispatch` nothing is armed: the trim returns what requests left behind.
#[derive(Debug)]
pub(crate) struct IdleWatch {
    after: Duration,
    /// The `started` count last read.
    seen: u64,
    /// The last read that saw activity (a new start, or one in flight), or the watch's start.
    quiet_since: Instant,
    /// A `Dispatch` started since the last trim.
    armed: bool,
}

impl IdleWatch {
    pub(crate) fn new(after: Duration, now: Instant, started: u64) -> Self {
        Self {
            after,
            seen: started,
            quiet_since: now,
            armed: false,
        }
    }

    /// One read of the counters at `now`; true when this is the moment to trim (and the trim is then disarmed).
    pub(crate) fn observe(&mut self, now: Instant, in_flight: u64, started: u64) -> bool {
        if started != self.seen {
            self.seen = started;
            self.armed = true;
            self.quiet_since = now;
            return false;
        }
        if in_flight > 0 {
            self.quiet_since = now;
            return false;
        }
        if self.armed && now.saturating_duration_since(self.quiet_since) >= self.after {
            self.armed = false;
            return true;
        }
        false
    }
}

/// Starts the watcher thread for `after_s` seconds of idle and returns the activity the exec server feeds; `None` when
/// `after_s` is 0 (off: no thread, no counter) or the thread did not start (then nothing is trimmed, logged).
pub(crate) fn start(after_s: u32) -> Option<Arc<Activity>> {
    if after_s == 0 {
        return None;
    }
    let activity = Arc::new(Activity::default());
    let weak = Arc::downgrade(&activity);
    let after = Duration::from_secs(u64::from(after_s));
    let spawned = std::thread::Builder::new()
        .name("nvstx-idle-trim".into())
        .spawn(move || {
            watch(
                &weak,
                after,
                Instant::now,
                std::thread::sleep,
                nv_stx_malloc_trim::trim,
            );
        });
    if spawned.is_err() {
        tracing::error!(
            key = crate::config::IDLE_TRIM_AFTER_S_KEY,
            "exec: the idle-trim thread did not start; storage never trims at idle"
        );
        return None;
    }
    // INFO, not WARN: on by default since q118 (60 s), so every start says it
    tracing::info!(
        key = crate::config::IDLE_TRIM_AFTER_S_KEY,
        idle_after_s = after_s,
        "exec: storage calls malloc_trim once after each idle period (S6.27 q116)"
    );
    Some(activity)
}

/// The watcher: every [`TICK`] (`sleep`) it reads `activity` and, when [`IdleWatch`] says so, calls `trim` once and
/// logs its outcome. It returns when the exec server (the last strong holder of `activity`) is gone. `now` and `sleep`
/// are the clock, injected so the loop runs under a test clock.
pub(crate) fn watch(
    activity: &Weak<Activity>,
    after: Duration,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
    mut trim: impl FnMut() -> Option<bool>,
) {
    let Some(started) = activity.upgrade().map(|a| a.read().1) else {
        return;
    };
    let mut idle = IdleWatch::new(after, now(), started);
    loop {
        sleep(TICK);
        let Some((in_flight, started)) = activity.upgrade().map(|a| a.read()) else {
            return;
        };
        if idle.observe(now(), in_flight, started) {
            trim_once(&mut trim, after);
        }
    }
}

/// One trim and its one INFO line: the outcome and its duration. No tenant data. (The resident memory it returns is
/// read from outside the process: product code never opens the process's own status file, SEAM-13 INV-ID-58.)
fn trim_once(trim: &mut impl FnMut() -> Option<bool>, after: Duration) {
    let t = Instant::now();
    let outcome = match trim() {
        Some(true) => "released",
        Some(false) => "nothing_released",
        None => "unsupported",
    };
    let took_us = u64::try_from(t.elapsed().as_micros()).unwrap_or(u64::MAX);
    tracing::info!(
        key = crate::config::IDLE_TRIM_AFTER_S_KEY,
        idle_after_s = after.as_secs(),
        outcome,
        took_us,
        "storage: idle malloc_trim"
    );
}

#[cfg(test)]
mod tests {
    use std::cell::{Cell, RefCell};

    use super::*;

    const N: Duration = Duration::from_secs(30);

    fn at(t0: Instant, s: u64) -> Instant {
        t0 + Duration::from_secs(s)
    }

    /// Nothing is trimmed before the first Dispatch, however long the process idles.
    #[test]
    fn s627_no_trim_before_any_activity() {
        let t0 = Instant::now();
        let mut w = IdleWatch::new(N, t0, 0);
        for s in 1..=600 {
            assert!(!w.observe(at(t0, s), 0, 0), "{s}");
        }
    }

    /// After activity: one trim once N s have passed with nothing in flight and nothing new, not one second earlier,
    /// and not again while the idle period lasts.
    #[test]
    fn s627_trims_once_after_n_idle_seconds() {
        let t0 = Instant::now();
        let mut w = IdleWatch::new(N, t0, 0);
        assert!(!w.observe(at(t0, 1), 0, 3), "activity seen");
        for s in 2..31 {
            assert!(!w.observe(at(t0, s), 0, 3), "{s}: under N s idle");
        }
        assert!(w.observe(at(t0, 31), 0, 3), "N s idle: trim");
        for s in 32..=900 {
            assert!(
                !w.observe(at(t0, s), 0, 3),
                "{s}: the same idle period trims once"
            );
        }
    }

    /// The next Dispatch re-arms it: a second idle period trims once more, counted from that Dispatch.
    #[test]
    fn s627_new_activity_re_arms_the_trim() {
        let t0 = Instant::now();
        let mut w = IdleWatch::new(N, t0, 0);
        assert!(!w.observe(at(t0, 1), 0, 1));
        assert!(w.observe(at(t0, 31), 0, 1));
        assert!(!w.observe(at(t0, 100), 0, 2), "new activity");
        assert!(!w.observe(at(t0, 129), 0, 2));
        assert!(w.observe(at(t0, 130), 0, 2), "the second idle period trims");
        assert!(!w.observe(at(t0, 500), 0, 2));
    }

    /// Never while a Dispatch is in flight, however long it runs; the idle wait counts from the last read that saw it.
    #[test]
    fn s627_never_trims_while_a_dispatch_is_in_flight() {
        let t0 = Instant::now();
        let mut w = IdleWatch::new(N, t0, 0);
        assert!(!w.observe(at(t0, 1), 1, 1), "a long PUT starts");
        for s in 2..=600 {
            assert!(!w.observe(at(t0, s), 1, 1), "{s}: in flight");
        }
        assert!(!w.observe(at(t0, 601), 0, 1), "it ended");
        assert!(!w.observe(at(t0, 629), 0, 1));
        assert!(w.observe(at(t0, 630), 0, 1), "N s after the last busy read");
    }

    /// 0 is off: no watcher and no counter, so the exec server pays nothing.
    #[test]
    fn s627_zero_starts_no_watcher() {
        assert!(start(0).is_none());
    }

    /// The counters: begin bumps both, the guard's drop ends only the in-flight one.
    #[test]
    fn s627_activity_counts_starts_and_in_flight() {
        let a = Arc::new(Activity::default());
        let one = a.begin();
        let two = a.begin();
        assert_eq!(a.read(), (2, 2));
        drop(one);
        assert_eq!(a.read(), (1, 2));
        drop(two);
        assert_eq!(a.read(), (0, 2));
    }

    /// The watcher loop under a test clock: a burst at tick 5, idle after; one trim N s later; a request in flight from
    /// tick 100 to 200 re-arms it and holds it off; one more trim N s after it ends; the loop ends when the exec server
    /// drops its activity.
    #[test]
    fn s627_the_watcher_trims_once_per_idle_period_and_ends_with_the_host() {
        let t0 = Instant::now();
        let clock = Cell::new(t0);
        let ticks = Cell::new(0u64);
        let trims = RefCell::new(Vec::new());
        let host = RefCell::new(Some(Arc::new(Activity::default())));
        let weak = Arc::downgrade(host.borrow().as_ref().expect("the host"));
        let held = RefCell::new(None);
        watch(
            &weak,
            N,
            || clock.get(),
            |d| {
                clock.set(clock.get() + d);
                let k = ticks.get() + 1;
                ticks.set(k);
                let begin = || host.borrow().as_ref().map(Activity::begin);
                match k {
                    5 => drop(begin()),
                    100 => *held.borrow_mut() = begin(),
                    200 => *held.borrow_mut() = None,
                    300 => *host.borrow_mut() = None,
                    _ => {}
                }
            },
            || {
                trims.borrow_mut().push(ticks.get());
                Some(true)
            },
        );
        // trims at tick 35 (N s after the burst at 5) and at 229 (N s after the read at 199, the last that saw tick
        // 100's request in flight); none between 35 and 229
        assert_eq!(*trims.borrow(), vec![35, 229]);
        assert_eq!(ticks.get(), 300, "the loop ends when the host is gone");
    }
}
