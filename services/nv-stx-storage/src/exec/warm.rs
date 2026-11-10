//! PILOT (XO item 2, 7 November 2026): keep one main-runtime worker awake while a PUT is in flight.
//!
//! A PUT's session thread waits in `Handle::block_on` on CP-019 gRPC calls the runtime's workers drive; with every
//! worker parked, each reply first pays a futex wake (the park profile: 34 % of storage-rt's context switches at
//! 64 KiB c32 were idle-worker futex parks). While at least one PUT or part Dispatch is in flight, one task here
//! only yields, so one worker keeps polling the I/O driver instead of parking. It keeps spinning for [`SPIN_TAIL`]
//! after the last one ends, then parks on a [`Notify`] until the next one starts: an idle storage spends nothing.
//! The bed A/B of an always-hot worker gave PUT c1 +13.1 % and c32 +3.1 % obj/s, GET flat, so reads do not count.
//! On aarch64 it gains nothing measurable, so it is off there by default ([`DEFAULT_ON`]).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use tokio::runtime::Handle;
use tokio::sync::Notify;

/// How long the worker keeps spinning after the last in-flight PUT ends, so the next PUT of a client at depth 1
/// (whose gap between PUTs is one lb round trip) still finds it awake.
pub(crate) const SPIN_TAIL: Duration = Duration::from_millis(1);

struct Inner {
    in_flight: AtomicUsize,
    /// When the last PUT ended, in nanoseconds since `base`.
    last_end_ns: AtomicU64,
    base: Instant,
    wake: Notify,
    /// The spinner is parked on `wake` (read by the tests).
    parked: AtomicBool,
}

impl Inner {
    fn now_ns(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_nanos()).unwrap_or(u64::MAX)
    }
}

/// The in-flight count and the one spinner task on the main runtime.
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

impl WarmWorker {
    /// [`Self::start`] when [`DEFAULT_ON`] says so: a product host's (P3b-2 S4, F5), which reads no environment variable.
    pub(crate) fn product(rt: &Handle, tail: Duration) -> Option<Self> {
        wanted(None, DEFAULT_ON).then(|| Self::start(rt, tail))
    }

    /// [`Self::start`] when [`OFF_ENV`] asks for it, else as [`DEFAULT_ON`] says. A bed build only.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_env(rt: &Handle, tail: Duration) -> Option<Self> {
        let value = std::env::var(OFF_ENV).ok();
        if !wanted(value.as_deref(), DEFAULT_ON) {
            tracing::warn!(
                env = value.as_deref().unwrap_or("unset"),
                default_on = DEFAULT_ON,
                "exec: the warm worker is off ({OFF_ENV})"
            );
            return None;
        }
        Some(Self::start(rt, tail))
    }

    /// Spawns the spinner on `rt`; it runs until the runtime shuts down.
    pub(crate) fn start(rt: &Handle, tail: Duration) -> Self {
        let inner = Arc::new(Inner {
            in_flight: AtomicUsize::new(0),
            last_end_ns: AtomicU64::new(0),
            base: Instant::now(),
            wake: Notify::new(),
            parked: AtomicBool::new(false),
        });
        rt.spawn(spin(inner.clone(), tail));
        Self(inner)
    }

    /// Marks one PUT in flight until the guard drops; the first one wakes the spinner.
    pub(crate) fn busy(&self) -> Busy {
        if self.0.in_flight.fetch_add(1, Ordering::AcqRel) == 0 {
            // with no waiter this stores the one permit, so a spinner about to park returns at once
            self.0.wake.notify_one();
        }
        Busy(self.0.clone())
    }

    #[cfg(test)]
    fn parked(&self) -> bool {
        self.0.parked.load(Ordering::Acquire)
    }
}

/// One in-flight PUT.
pub(crate) struct Busy(Arc<Inner>);

impl Drop for Busy {
    fn drop(&mut self) {
        // the end time is stored before the count falls, so a spinner that reads 0 reads this end
        self.0.last_end_ns.store(self.0.now_ns(), Ordering::Release);
        self.0.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

async fn spin(inner: Arc<Inner>, tail: Duration) {
    let tail_ns = u64::try_from(tail.as_nanos()).unwrap_or(u64::MAX);
    loop {
        let idle = inner.in_flight.load(Ordering::Acquire) == 0
            && inner
                .now_ns()
                .saturating_sub(inner.last_end_ns.load(Ordering::Acquire))
                >= tail_ns;
        if idle {
            inner.parked.store(true, Ordering::Release);
            inner.wake.notified().await;
            inner.parked.store(false, Ordering::Release);
        } else {
            // hands the worker back to the scheduler each turn: the driver and every other task still run on it
            tokio::task::yield_now().await;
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

    #[test]
    fn the_worker_spins_only_while_a_put_is_in_flight_plus_the_tail() {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("runtime");
        let tail = Duration::from_millis(20);
        let w = WarmWorker::start(rt.handle(), tail);
        until("idle at start parks", || w.parked());
        let one = w.busy();
        until("a PUT wakes it", || !w.parked());
        drop(w.busy());
        // one PUT still in flight: well past the tail it keeps spinning
        std::thread::sleep(tail * 3);
        assert!(!w.parked(), "parked with a PUT in flight");
        // taken before the last end, so the tail runs from no earlier than this
        let ended = Instant::now();
        drop(one);
        until("parks after the tail", || w.parked());
        assert!(ended.elapsed() >= tail, "parked before the tail ran out");
        // and wakes again for the next one
        let _again = w.busy();
        until("the next PUT wakes it", || !w.parked());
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
