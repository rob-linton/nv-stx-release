//! PILOT (XO item 2, 7 November 2026; adaptive, D36 q66, 9 November 2026): keep one main-runtime worker awake while a
//! write's session thread waits on a metadata reply.
//!
//! A PUT's session thread waits in `Handle::block_on` on CP-019 gRPC calls the runtime's workers drive; with every
//! worker parked, each reply first pays a futex wake (the park profile: 34 % of storage-rt's context switches at
//! 64 KiB c32 were idle-worker futex parks). One task here only yields, so one worker keeps polling the I/O driver
//! instead of parking. The bed A/B of an always-hot worker gave PUT c1 +13.1 % and c32 +3.1 % obj/s, GET flat, so
//! reads do not count. On aarch64 it gains nothing measurable, so it is off there by default ([`DEFAULT_ON`]).
//!
//! D36 (q66): the first form spun for a write's whole life (admission, body, record sync, permit wait, publication)
//! plus a 1 ms tail, and at c32 it never parked: 64 KiB c1 storage 309 CPU-s/GiB against 49 off, and 1 MiB c32 6.95
//! against 4.21 for no throughput (nv-stx5's A/B, booking #83). The spin now runs only while a metadata reply is
//! awaited ([`awaiting`], taken around the write's CP-019 `block_on` calls on its session thread, [`WarmWorker::arm`]):
//! - exactly one reply awaited: with two or more, other sessions already keep the workers awake;
//! - for at most the wait's budget: the running mean of reply times, capped at [`BUDGET_CAP`]; a reply that came
//!   after its budget ran out halves the next one (down to [`BUDGET_FLOOR`]), one inside it restores it. The bed's
//!   [`BUDGET_ENV`] `=0` drops the budget (the whole wait spins), for the A/B;
//! - no tail: with no reply awaited the spinner parks at once, and the next wait wakes it.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::Notify;

/// The most one wait spins.
pub(crate) const BUDGET_CAP: Duration = Duration::from_millis(1);
/// The least a wait's budget falls to after misses.
pub(crate) const BUDGET_FLOOR: Duration = Duration::from_micros(50);
/// The bed's budget switch: `0` spins for the whole wait (no budget); any other value keeps the adaptive budget.
pub(crate) const BUDGET_ENV: &str = "NVSTX_BED_WARM_BUDGET";

fn ns(d: Duration) -> u64 {
    u64::try_from(d.as_nanos()).unwrap_or(u64::MAX)
}

struct Inner {
    /// Metadata replies awaited now, over every armed session.
    awaiting: AtomicUsize,
    /// When the wait that took `awaiting` from 0 to 1 began, in nanoseconds since `base`.
    wait_start_ns: AtomicU64,
    /// The current wait's spin budget (ns); `u64::MAX` with the budget off.
    budget_ns: AtomicU64,
    /// The running mean of reply times (ns), 1/8 weight per reply; 0 before the first.
    mean_ns: AtomicU64,
    /// The adaptive budget is on.
    bounded: bool,
    base: Instant,
    wake: Notify,
    /// The spinner is parked on `wake` (read by the tests).
    parked: AtomicBool,
}

impl Inner {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Whether the spinner should yield now (else park): exactly one reply awaited, inside its budget.
    fn spin_now(&self) -> bool {
        self.awaiting.load(Ordering::Acquire) == 1
            && self
                .now_ns()
                .saturating_sub(self.wait_start_ns.load(Ordering::Acquire))
                < self.budget_ns.load(Ordering::Acquire)
    }

    /// A reply that took `took_ns` arrived: the mean moves, and the budget is restored (a hit) or halved (a miss).
    fn replied(&self, took_ns: u64) {
        let old = self.mean_ns.load(Ordering::Relaxed);
        let mean = if old == 0 {
            took_ns
        } else {
            old - old / 8 + took_ns / 8
        };
        self.mean_ns.store(mean, Ordering::Relaxed);
        if !self.bounded {
            return;
        }
        let budget = self.budget_ns.load(Ordering::Relaxed);
        let next = if took_ns <= budget {
            mean.clamp(ns(BUDGET_FLOOR), ns(BUDGET_CAP))
        } else {
            (budget / 2).max(ns(BUDGET_FLOOR))
        };
        self.budget_ns.store(next, Ordering::Release);
    }
}

/// The awaited count and the one spinner task on the main runtime.
pub(crate) struct WarmWorker(Arc<Inner>);

/// The bed's switch: `NVSTX_BED_WARM_WORKER=0` spawns no spinner (the `NVSTX_BED_READ_LEASES=0` precedent), `=1`
/// spawns it whatever [`DEFAULT_ON`] says.
pub(crate) const OFF_ENV: &str = "NVSTX_BED_WARM_WORKER";

/// The spinner's default when [`OFF_ENV`] is neither `0` nor `1`: on for x86_64 (bed A/B: PUT c1 +11.0 %, c32 +3.3 %),
/// off for aarch64, where nv-stx7's arm64-2 A/B of 7 November 2026 found no gain beyond noise (c1 +0.9 %, c32 +0.3 %)
/// at 2.6 times the storage CPU per GiB at c1 (XO ruling).
pub(crate) const DEFAULT_ON: bool = !cfg!(target_arch = "aarch64");

/// Whether the spinner runs for [`OFF_ENV`]'s value `value`, given the target's default `default_on`.
fn wanted(value: Option<&str>, default_on: bool) -> bool {
    match value {
        Some("0") => false,
        Some("1") => true,
        _ => default_on,
    }
}

thread_local! {
    /// The worker this thread's current write Dispatch keeps awake ([`WarmWorker::arm`]).
    static ARMED: RefCell<Option<Arc<Inner>>> = const { RefCell::new(None) };
}

impl WarmWorker {
    /// [`Self::start`] when [`OFF_ENV`] asks for it, else as [`DEFAULT_ON`] says; bounded unless [`BUDGET_ENV`] is `0`.
    pub(crate) fn from_env(rt: &Handle) -> Option<Self> {
        let value = std::env::var(OFF_ENV).ok();
        if !wanted(value.as_deref(), DEFAULT_ON) {
            tracing::warn!(
                env = value.as_deref().unwrap_or("unset"),
                default_on = DEFAULT_ON,
                "exec: the warm worker is off ({OFF_ENV})"
            );
            return None;
        }
        let bounded = std::env::var(BUDGET_ENV).ok().as_deref() != Some("0");
        if !bounded {
            tracing::warn!(
                "exec: the warm worker spins for each whole metadata wait ({BUDGET_ENV}=0)"
            );
        }
        Some(Self::start(rt, bounded))
    }

    /// Spawns the spinner on `rt`; it runs until the runtime shuts down.
    pub(crate) fn start(rt: &Handle, bounded: bool) -> Self {
        let inner = Arc::new(Inner {
            awaiting: AtomicUsize::new(0),
            wait_start_ns: AtomicU64::new(0),
            budget_ns: AtomicU64::new(if bounded { ns(BUDGET_CAP) } else { u64::MAX }),
            mean_ns: AtomicU64::new(0),
            bounded,
            base: Instant::now(),
            wake: Notify::new(),
            parked: AtomicBool::new(false),
        });
        rt.spawn(spin(inner.clone()));
        Self(inner)
    }

    /// Arms this thread for one write Dispatch until the guard drops: its [`awaiting`] waits count.
    pub(crate) fn arm(&self) -> Armed {
        Armed(ARMED.with(|a| a.replace(Some(self.0.clone()))))
    }

    #[cfg(test)]
    fn parked(&self) -> bool {
        self.0.parked.load(Ordering::Acquire)
    }

    #[cfg(test)]
    fn budget(&self) -> Duration {
        Duration::from_nanos(self.0.budget_ns.load(Ordering::Acquire))
    }
}

/// This thread's arming for one write Dispatch; the previous one comes back on drop.
pub(crate) struct Armed(Option<Arc<Inner>>);

impl Drop for Armed {
    fn drop(&mut self) {
        let prev = self.0.take();
        ARMED.with(|a| *a.borrow_mut() = prev);
    }
}

/// One metadata reply awaited on an armed thread, until the guard drops (`None` on a thread no write armed).
pub(crate) fn awaiting() -> Option<Awaiting> {
    ARMED.with(|a| a.borrow().clone()).map(Awaiting::begin)
}

/// One awaited metadata reply.
pub(crate) struct Awaiting {
    inner: Arc<Inner>,
    start_ns: u64,
}

impl Awaiting {
    fn begin(inner: Arc<Inner>) -> Self {
        let start_ns = inner.now_ns();
        if inner.awaiting.fetch_add(1, Ordering::AcqRel) == 0 {
            inner.wait_start_ns.store(start_ns, Ordering::Release);
            // with no waiter this stores the one permit, so a spinner about to park returns at once
            inner.wake.notify_one();
        }
        Self { inner, start_ns }
    }
}

impl Drop for Awaiting {
    fn drop(&mut self) {
        self.inner
            .replied(self.inner.now_ns().saturating_sub(self.start_ns));
        self.inner.awaiting.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn spin(inner: Arc<Inner>) {
    loop {
        if inner.spin_now() {
            // hands the worker back to the scheduler each turn: the driver and every other task still run on it
            tokio::task::yield_now().await;
        } else {
            inner.parked.store(true, Ordering::Release);
            inner.wake.notified().await;
            inner.parked.store(false, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn until(what: &str, mut f: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while !f() {
            assert!(Instant::now() < deadline, "timed out waiting: {what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime")
    }

    /// DENY: no spin outside a metadata wait (an armed write between waits, or a wait on a thread no write armed),
    /// none while two replies are awaited, none past the budget. ALLOW: one awaited reply wakes it.
    #[test]
    fn the_worker_spins_only_while_one_metadata_reply_is_awaited_within_its_budget() {
        let rt = rt();
        // no budget here, so a spin lasts as long as its wait and the checks below cannot race it
        let w = WarmWorker::start(rt.handle(), false);
        until("idle at start parks", || w.parked());
        // a wait on a thread no write armed counts nothing
        assert!(awaiting().is_none());
        let armed = w.arm();
        // armed, no wait: the body and the sync spin nothing
        std::thread::sleep(Duration::from_millis(5));
        assert!(w.parked(), "spun with no reply awaited");
        let one = awaiting().expect("armed");
        until("one awaited reply wakes it", || !w.parked());
        std::thread::sleep(Duration::from_millis(5));
        assert!(!w.parked(), "parked while its one reply is awaited");
        // a second awaited reply (another session): it parks
        let two = awaiting().expect("armed");
        until("two awaited replies park it", || w.parked());
        drop(two);
        drop(one);
        drop(armed);
        assert!(awaiting().is_none(), "disarmed at the Dispatch's end");
        // the budget (1 ms at first) runs out within one long wait: it parks while the reply is still awaited
        let b = WarmWorker::start(rt.handle(), true);
        until("idle at start parks", || b.parked());
        let armed = b.arm();
        let long = awaiting().expect("armed");
        until("it parks once the budget is spent", || b.parked());
        std::thread::sleep(Duration::from_millis(2));
        drop(long);
        // the reply came after the budget: the next is halved
        assert_eq!(b.budget(), BUDGET_CAP / 2);
        drop(armed);
    }

    /// A miss halves the budget down to the floor; a reply inside it restores it to the running mean, capped.
    #[test]
    fn the_budget_halves_on_a_miss_and_comes_back_on_a_hit() {
        let rt = rt();
        let w = WarmWorker::start(rt.handle(), true);
        let inner = &w.0;
        for _ in 0..10 {
            inner.replied(ns(Duration::from_millis(5)));
        }
        assert_eq!(w.budget(), BUDGET_FLOOR);
        inner.replied(ns(Duration::from_micros(20)));
        let mean = Duration::from_nanos(inner.mean_ns.load(Ordering::Relaxed));
        assert_eq!(w.budget(), mean.clamp(BUDGET_FLOOR, BUDGET_CAP));
        // the budget switch off: the whole wait spins, whatever the replies took
        let open = WarmWorker::start(rt.handle(), false);
        open.0.replied(ns(Duration::from_millis(5)));
        assert_eq!(open.0.budget_ns.load(Ordering::Acquire), u64::MAX);
    }

    /// The per-arch default (XO ruling of 7 November 2026): on for x86_64, off for aarch64; `0` and `1` override it
    /// either way, and any other value keeps the default.
    #[test]
    fn the_warm_worker_defaults_on_for_x86_64_and_off_for_aarch64() {
        #[cfg(target_arch = "x86_64")]
        const {
            assert!(DEFAULT_ON, "x86_64 keeps the warm worker on")
        };
        #[cfg(target_arch = "aarch64")]
        const {
            assert!(!DEFAULT_ON, "aarch64 runs without the warm worker")
        };
        for default_on in [true, false] {
            assert!(!wanted(Some("0"), default_on));
            assert!(wanted(Some("1"), default_on));
            assert_eq!(wanted(None, default_on), default_on);
            assert_eq!(wanted(Some("yes"), default_on), default_on);
        }
    }
}
