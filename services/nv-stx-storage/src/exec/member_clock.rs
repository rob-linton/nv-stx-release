//! S6.23 M9-1: the clock the writer lease and the membership join run on, and the window read lease's length they
//! bound themselves by, split out of the bed-only `node_window` so a product build runs the membership protocol
//! without the cross-node window (`node_window` re-exports all three, so its users are unchanged).

use std::time::Duration;

/// q90 Q4: how long a published refresh lets reads pass from the cache, from the refresh's `t0`.
pub(crate) const LEASE: Duration = Duration::from_millis(500);

/// q90 Q4 (XO plan-check F3): the clock of the read lease and the handshake. CLOCK_BOOTTIME keeps counting through a
/// suspend or a VM pause, so a resumed node never believes a stale lease is live.
pub(crate) trait WindowClock: Send + Sync {
    /// The clock's reading.
    fn now(&self) -> Duration;
    /// Blocks the calling thread for `d`.
    fn sleep(&self, d: Duration);
}

/// [`WindowClock`] on this node's CLOCK_BOOTTIME (as nv-stx-lb's `BoottimeClock`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Boottime;

impl WindowClock for Boottime {
    fn now(&self) -> Duration {
        let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
        Duration::new(
            u64::try_from(t.tv_sec).unwrap_or(0),
            u32::try_from(t.tv_nsec).unwrap_or(0),
        )
    }
    fn sleep(&self, d: Duration) {
        std::thread::sleep(d);
    }
}
