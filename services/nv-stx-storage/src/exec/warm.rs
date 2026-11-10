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
//! - for the whole wait, up to [`SPIN_CEILING`]: a reply that never comes (a hung TiKV) cannot hold a core. A budget
//!   of about the mean reply time capped at 1 ms lost the c1 gain on the bed (the waits are about 2 ms for the view and
//!   6 ms for the publication, so every one ran out: 80.1 obj/s against 86.4, warm110 round 1), so the ceiling sits
//!   well above them instead (XO ruling, 9 November 2026);
//! - then for [`SPIN_TAIL`] after the last reply, with none awaited, so the next wait finds the worker awake (the bed
//!   put the rest of the c1 gap at the start of each wait: view +0.12 ms and publication +0.13 ms against the always-hot
//!   worker, warm114 spans). Tails of 0, 1 and 3 ms gave 82.0, 83.1 and 85.5 obj/s at 64 KiB c1 against 85.5 always
//!   hot and 78.3 off, with 1 MiB c32 storage CPU 4.08, 4.07 and 4.05 CPU-s/GiB against 6.91 always hot and 4.07 off
//!   (warm116, 3 rounds, MinIO paired; XO ruling, 9 November 2026). With two or more replies awaited it still parks,
//!   so at depth the tail spends nothing.

use std::cell::RefCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::Notify;

/// The most one wait spins before the spinner parks (a safety ceiling, well above the 6 ms publication wait).
pub(crate) const SPIN_CEILING: Duration = Duration::from_millis(50);
/// How long the spinner keeps spinning after the last awaited reply, by default: it bridges a c1 PUT's 2.4 ms body
/// between the view and the publication, and the gap to the client's next PUT.
pub(crate) const SPIN_TAIL: Duration = Duration::from_millis(3);
/// The bed's tail switch: microseconds instead of [`SPIN_TAIL`] (`0` parks at once); unset or unparsable keeps the
/// default.
pub(crate) const TAIL_ENV: &str = "NVSTX_BED_WARM_TAIL_US";

/// The tail for [`TAIL_ENV`]'s value `value`.
fn tail_for(value: Option<&str>) -> Duration {
    value
        .and_then(|v| v.parse::<u64>().ok())
        .map_or(SPIN_TAIL, Duration::from_micros)
}

struct Inner {
    /// Metadata replies awaited now, over every armed session.
    awaiting: AtomicUsize,
    /// When the wait that took `awaiting` from 0 to 1 began, in nanoseconds since `base`.
    wait_start_ns: AtomicU64,
    /// How long one wait may spin, in nanoseconds ([`SPIN_CEILING`]; shorter in tests).
    ceiling_ns: u64,
    /// When the last awaited reply arrived, in nanoseconds since `base`.
    last_end_ns: AtomicU64,
    /// How long the spinner keeps spinning after the last awaited reply ([`SPIN_TAIL`], or [`TAIL_ENV`]).
    tail_ns: u64,
    base: Instant,
    wake: Notify,
    /// The spinner is parked on `wake` (read by the tests).
    parked: AtomicBool,
    /// Awaited replies begun so far (read by the tests: which paths count their metadata wait).
    #[cfg(test)]
    begun: AtomicUsize,
}

impl Inner {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }

    /// Whether the spinner should yield now (else park): exactly one reply awaited, for less than the ceiling, or
    /// none awaited within the tail after the last.
    fn spin_now(&self) -> bool {
        let now = self.now_ns();
        match self.awaiting.load(Ordering::Acquire) {
            0 => now.saturating_sub(self.last_end_ns.load(Ordering::Acquire)) < self.tail_ns,
            1 => now.saturating_sub(self.wait_start_ns.load(Ordering::Acquire)) < self.ceiling_ns,
            _ => false,
        }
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
    /// [`Self::start`] with the default ceiling and tail when [`DEFAULT_ON`] says so: a product host's (P3b-2 S4, F5),
    /// which reads no environment variable.
    pub(crate) fn product(rt: &Handle) -> Option<Self> {
        wanted(None, DEFAULT_ON).then(|| Self::start(rt, SPIN_CEILING, SPIN_TAIL))
    }

    /// [`Self::start`] when [`OFF_ENV`] asks for it, else as [`DEFAULT_ON`] says, with [`TAIL_ENV`]'s tail. A bed build
    /// only.
    #[cfg(feature = "bed-config-source")]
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
        let value = std::env::var(TAIL_ENV).ok();
        let tail = tail_for(value.as_deref());
        if tail != SPIN_TAIL {
            tracing::warn!(
                tail_us = tail.as_micros(),
                "exec: the warm worker's tail is not the default ({TAIL_ENV})"
            );
        }
        Some(Self::start(rt, SPIN_CEILING, tail))
    }

    /// Spawns the spinner on `rt`, spinning at most `ceiling` per wait and `tail` after the last; it runs until the
    /// runtime shuts down.
    pub(crate) fn start(rt: &Handle, ceiling: Duration, tail: Duration) -> Self {
        let ns = |d: Duration| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX);
        let inner = Arc::new(Inner {
            awaiting: AtomicUsize::new(0),
            wait_start_ns: AtomicU64::new(0),
            ceiling_ns: ns(ceiling),
            last_end_ns: AtomicU64::new(0),
            tail_ns: ns(tail),
            base: Instant::now(),
            wake: Notify::new(),
            parked: AtomicBool::new(false),
            #[cfg(test)]
            begun: AtomicUsize::new(0),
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

    /// How many awaited replies armed threads have begun on this worker (tests: which paths count their wait).
    #[cfg(test)]
    pub(crate) fn begun(&self) -> usize {
        self.0.begun.load(Ordering::Acquire)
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
pub(crate) struct Awaiting(Arc<Inner>);

impl Awaiting {
    fn begin(inner: Arc<Inner>) -> Self {
        #[cfg(test)]
        inner.begun.fetch_add(1, Ordering::AcqRel);
        if inner.awaiting.fetch_add(1, Ordering::AcqRel) == 0 {
            inner.wait_start_ns.store(inner.now_ns(), Ordering::Release);
            // with no waiter this stores the one permit, so a spinner about to park returns at once
            inner.wake.notify_one();
        }
        Self(inner)
    }
}

impl Drop for Awaiting {
    fn drop(&mut self) {
        // the end time is stored before the count falls, so a spinner that reads 0 reads this end
        self.0.last_end_ns.store(self.0.now_ns(), Ordering::Release);
        self.0.awaiting.fetch_sub(1, Ordering::AcqRel);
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
    /// none while two replies are awaited. ALLOW: one awaited reply wakes it, and it spins through the whole wait.
    #[test]
    fn the_worker_spins_only_while_one_metadata_reply_is_awaited() {
        let rt = rt();
        let w = WarmWorker::start(rt.handle(), Duration::from_secs(3600), Duration::ZERO);
        until("idle at start parks", || w.parked());
        // a wait on a thread no write armed counts nothing
        assert!(awaiting().is_none());
        let armed = w.arm();
        // armed, no wait: the body and the sync spin nothing
        std::thread::sleep(Duration::from_millis(5));
        assert!(w.parked(), "spun with no reply awaited");
        let one = awaiting().expect("armed");
        until("one awaited reply wakes it", || !w.parked());
        // past a 6 ms publication wait it still spins: no per-wait budget below the ceiling
        std::thread::sleep(Duration::from_millis(10));
        assert!(!w.parked(), "parked while its one reply is awaited");
        // a second awaited reply (another session): it parks
        let two = awaiting().expect("armed");
        until("two awaited replies park it", || w.parked());
        // only a wait that takes the count from 0 to 1 wakes it (the form the bed measured): with one left after
        // two, the spinner stays parked until the next first wait
        drop(two);
        drop(one);
        std::thread::sleep(Duration::from_millis(5));
        assert!(w.parked(), "spun with no reply awaited");
        let again = awaiting().expect("armed");
        until("the next first wait wakes it", || !w.parked());
        drop(again);
        until("no reply awaited parks it", || w.parked());
        drop(armed);
        assert!(awaiting().is_none(), "disarmed at the Dispatch's end");
    }

    /// DENY: a reply that never comes (a hung TiKV) spins only up to the ceiling, then the spinner parks while it is
    /// still awaited; ALLOW: the next wait wakes it again.
    #[test]
    fn a_reply_that_never_comes_parks_the_spinner_after_the_ceiling() {
        let rt = rt();
        // a ceiling long enough that a loaded builder's 1 ms poll still sees the spinner awake (review L3)
        let ceiling = Duration::from_millis(500);
        let w = WarmWorker::start(rt.handle(), ceiling, Duration::ZERO);
        until("idle at start parks", || w.parked());
        let armed = w.arm();
        let started = Instant::now();
        let hung = awaiting().expect("armed");
        until("one awaited reply wakes it", || !w.parked());
        until("it parks once the ceiling is spent", || w.parked());
        assert!(started.elapsed() >= ceiling, "parked before the ceiling");
        std::thread::sleep(Duration::from_millis(20));
        assert!(w.parked(), "spun again on the same hung wait");
        drop(hung);
        let next = awaiting().expect("armed");
        until("the next wait wakes it", || !w.parked());
        drop(next);
        drop(armed);
    }

    /// ALLOW: with a tail it keeps spinning after the last reply; DENY: it parks once the tail is spent.
    #[test]
    fn with_a_tail_it_spins_on_after_the_last_reply_then_parks() {
        let rt = rt();
        let tail = Duration::from_secs(1);
        let w = WarmWorker::start(rt.handle(), Duration::from_secs(3600), tail);
        until("idle at start parks", || w.parked());
        let armed = w.arm();
        let one = awaiting().expect("armed");
        until("one awaited reply wakes it", || !w.parked());
        let ended = Instant::now();
        drop(one);
        std::thread::sleep(Duration::from_millis(20));
        // `parked` is read before `elapsed`: parked now is allowed only once the tail had passed (review L2)
        let parked = w.parked();
        assert!(!parked || ended.elapsed() >= tail, "parked inside the tail");
        until("it parks once the tail is spent", || w.parked());
        assert!(ended.elapsed() >= tail, "parked before the tail");
        drop(armed);
    }

    /// The tail is [`SPIN_TAIL`] unless [`TAIL_ENV`] names microseconds; `0` parks at once, junk keeps the default.
    #[test]
    fn the_tail_defaults_to_3_ms_and_the_bed_switch_overrides_it() {
        assert_eq!(tail_for(None), Duration::from_millis(3));
        assert_eq!(tail_for(Some("0")), Duration::ZERO);
        assert_eq!(tail_for(Some("1000")), Duration::from_millis(1));
        assert_eq!(tail_for(Some("3ms")), SPIN_TAIL);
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
