//! S1.23 P3b-2 S2 (XO ruling, 10 November 2026): the clock of every informational stamp the exec path writes
//! (a record's creation time, `Last-Modified` with option (A) off, a multipart upload's initiation, a DELETE's
//! `now_ns`, a consumer cursor's `updated_ns`) and of the background ticks (reclaim, feeds, sealer, jobs).
//!
//! - [`StampClock::Bed`] (a `bed-file-identity` build only) is the bed's system clock, unchanged
//!   ([`crate::acceptor::bed_system_clock`], SEAM-13 §3.15a): the bed path stamps exactly what it stamped before.
//! - [`StampClock::Synced`] is the product's: one `nv_stx_kernel_clock` reading per stamp, and its realtime only while
//!   the kernel calls the clock synchronised within [`crate::product_start::SYNC_MAX_ERROR_US`] (the start's own gate,
//!   [`crate::product_start::synced`]). The point, not the upper bound: a stamp is informational and no decision
//!   reads it (SEAM-06 INV-LK-31). Otherwise there is no stamp (`None`), never a fallback: a request that needs one
//!   is refused retryable (`AuthorityUnavailable` + `AUZ_TIME_UNTRUSTED`) before any metadata write, and a background
//!   tick skips ([`TickStamp`]).
//!
//! Neither is SEAM-06 trusted time: retention, legal hold and writer locks are refused in a product build until
//! `TrustedClock` exists ([`StampClock::trusted_time`]). PD's TSO keeps ordering commits (option (A)).
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};

use nv_stx_errors::{NvStxError, auz};
use nv_stx_kernel_clock::KernelClockReading;

/// One kernel clock read (`nv_stx_kernel_clock::read` in a product; a test injects a reading).
pub(crate) type ReadKernelClock = fn() -> io::Result<KernelClockReading>;

/// Where an informational stamp comes from.
#[derive(Clone, Copy, Debug)]
pub(crate) enum StampClock {
    /// The bed's system clock (SEAM-13 §3.15a), the bed's stand-in for SEAM-06 trusted time.
    #[cfg(feature = "bed-file-identity")]
    Bed,
    /// The synchronised kernel clock, through `read`.
    #[cfg_attr(
        feature = "bed-config-source",
        allow(
            dead_code,
            reason = "a product ExecHost takes it from P3b-2 S4; tests inject it now"
        )
    )]
    Synced { read: ReadKernelClock },
}

impl StampClock {
    /// The product's clock: the real kernel clock.
    #[allow(dead_code, reason = "a product ExecHost takes it from P3b-2 S4")]
    pub(crate) const PRODUCT: Self = Self::Synced {
        read: nv_stx_kernel_clock::read,
    };

    /// A stamp in Unix nanoseconds; `None` when the clock is not synchronised within the bound.
    pub(crate) fn unix_ns(self) -> Option<i64> {
        match self {
            #[cfg(feature = "bed-file-identity")]
            Self::Bed => {
                let (ms, _) = crate::acceptor::bed_system_clock();
                Some(i64::try_from(ms).map_or(i64::MAX, |ms| ms.saturating_mul(1_000_000)))
            }
            Self::Synced { read } => synced_ns(read),
        }
    }

    /// A stamp in Unix milliseconds; `None` when the clock is not synchronised within the bound.
    pub(crate) fn unix_ms(self) -> Option<u64> {
        match self {
            #[cfg(feature = "bed-file-identity")]
            Self::Bed => Some(crate::acceptor::bed_system_clock().0),
            Self::Synced { read } => {
                synced_ns(read).and_then(|ns| u64::try_from(ns.div_euclid(1_000_000)).ok())
            }
        }
    }

    /// Whether this clock stands for SEAM-06 trusted time: the bed's (its §3.15a stand-in) only. The synced kernel
    /// clock is unauthenticated, so a product build refuses everything that needs trusted time.
    pub(crate) fn trusted_time(self) -> bool {
        match self {
            #[cfg(feature = "bed-file-identity")]
            Self::Bed => true,
            Self::Synced { .. } => false,
        }
    }
}

/// The reading's realtime when it is synchronised within the bound and after the epoch.
fn synced_ns(read: ReadKernelClock) -> Option<i64> {
    // SEAM-06 OD-LK-25: (widened by the XO's ruling) unauthenticated time, informational only, gated as the start is
    let r = read().ok()?;
    if !crate::product_start::synced(&r) {
        return None;
    }
    i64::try_from(r.realtime_ns).ok().filter(|ns| *ns > 0)
}

/// The refusal of a request that needs a stamp the clock cannot give (`AuthorityUnavailable` + this, retryable).
pub(crate) fn time_untrusted() -> NvStxError {
    NvStxError::builder(auz::AUZ_TIME_UNTRUSTED).build()
}

/// A background loop's clock: a tick with no stamp skips (nothing is stamped or written) and is retried on the next
/// tick; the move into and out of that state is logged once each way, never every tick.
#[derive(Debug)]
pub(crate) struct TickStamp {
    clock: StampClock,
    what: &'static str,
    unsynced: AtomicBool,
}

impl TickStamp {
    pub(crate) const fn new(clock: StampClock, what: &'static str) -> Self {
        Self {
            clock,
            what,
            unsynced: AtomicBool::new(false),
        }
    }

    /// Whether a tick may run now. The bed's clock always may, without a read; the synced clock reads once.
    pub(crate) fn ready(&self) -> bool {
        match self.clock {
            #[cfg(feature = "bed-file-identity")]
            StampClock::Bed => true,
            StampClock::Synced { read } => self.note(synced_ns(read).is_some()),
        }
    }

    /// A stamp in Unix milliseconds for this tick; `None`: skip it.
    pub(crate) fn unix_ms(&self) -> Option<u64> {
        let v = self.clock.unix_ms();
        self.note(v.is_some());
        v
    }

    /// A stamp in Unix nanoseconds for this tick's write; `None`: the write is refused (`AUZ_TIME_UNTRUSTED`).
    pub(crate) fn unix_ns(&self) -> Result<i64, NvStxError> {
        let v = self.clock.unix_ns();
        self.note(v.is_some());
        v.ok_or_else(time_untrusted)
    }

    /// Logs a transition; returns `ok`.
    fn note(&self, ok: bool) -> bool {
        let was_unsynced = self.unsynced.swap(!ok, Ordering::Relaxed);
        if !ok && !was_unsynced {
            tracing::warn!(
                what = self.what,
                "no synchronised kernel clock: background ticks skip and nothing is stamped until it syncs"
            );
        } else if ok && was_unsynced {
            tracing::info!(
                what = self.what,
                "the kernel clock is synchronised again: background ticks resume"
            );
        }
        ok
    }
}

#[cfg(test)]
pub(crate) mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use nv_stx_kernel_clock::{STA_UNSYNC, TIME_ERROR};

    /// 2026-11-10T00:00:00.123456789Z.
    pub(crate) const AT_NS: i128 = 1_794_268_800_123_456_789;

    /// A synchronised reading at [`AT_NS`] with `max_error_us`.
    pub(crate) fn reading(max_error_us: i64) -> KernelClockReading {
        KernelClockReading {
            realtime_ns: AT_NS,
            state: 0,
            status: 0,
            max_error_us,
            est_error_us: 0,
        }
    }

    pub(crate) fn synced() -> io::Result<KernelClockReading> {
        Ok(reading(1_000))
    }

    /// A synchronised reading at the system's wall clock (P3b-2 S4): a product build's stand-in for the bed's clock in
    /// a test that is not about the clock (its stamps still advance as the bed's do).
    #[allow(
        clippy::disallowed_methods,
        reason = "a unit test's stand-in for the bed clock, never product code"
    )]
    #[cfg_attr(
        feature = "bed-file-identity",
        allow(dead_code, reason = "a bed build's tests stamp with the bed clock")
    )]
    pub(crate) fn synced_now() -> io::Result<KernelClockReading> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(io::Error::other)?;
        Ok(KernelClockReading {
            realtime_ns: i128::try_from(now.as_nanos()).map_err(io::Error::other)?,
            ..reading(1_000)
        })
    }

    /// The clock of a unit test that is not about the clock: the bed's in a bed build, else [`synced_now`].
    #[cfg(feature = "bed-file-identity")]
    pub(crate) const ANY: StampClock = StampClock::Bed;
    /// The clock of a unit test that is not about the clock: the bed's in a bed build, else [`synced_now`].
    #[cfg(not(feature = "bed-file-identity"))]
    pub(crate) const ANY: StampClock = StampClock::Synced { read: synced_now };
    pub(crate) fn unsync_status() -> io::Result<KernelClockReading> {
        Ok(KernelClockReading {
            status: STA_UNSYNC,
            ..reading(1_000)
        })
    }
    fn time_error() -> io::Result<KernelClockReading> {
        Ok(KernelClockReading {
            state: TIME_ERROR,
            ..reading(1_000)
        })
    }
    fn wide_error() -> io::Result<KernelClockReading> {
        Ok(reading(crate::product_start::SYNC_MAX_ERROR_US + 1))
    }
    fn negative_error() -> io::Result<KernelClockReading> {
        Ok(reading(-1))
    }
    fn at_bound() -> io::Result<KernelClockReading> {
        Ok(reading(crate::product_start::SYNC_MAX_ERROR_US))
    }
    fn failed() -> io::Result<KernelClockReading> {
        Err(io::Error::from(io::ErrorKind::PermissionDenied))
    }

    /// ALLOW (XO ruling): a synchronised reading within the start's bound (inclusive) gives the reading's realtime,
    /// the point and not the upper bound, in both units.
    #[test]
    fn a_synced_reading_gives_its_realtime() {
        let at = i64::try_from(AT_NS).unwrap();
        for read in [synced as ReadKernelClock, at_bound] {
            let c = StampClock::Synced { read };
            assert_eq!(c.unix_ns(), Some(at));
            assert_eq!(c.unix_ms(), Some(1_794_268_800_123));
            assert!(!c.trusted_time(), "the kernel clock is never trusted time");
        }
    }

    /// DENY (XO ruling: never a silent fallback): an unsynchronised clock (`STA_UNSYNC`, `TIME_ERROR`), a maximum
    /// error past the start's bound or negative, and a failed read each give no stamp in either unit.
    #[test]
    fn an_unsynced_or_wide_error_reading_gives_no_stamp() {
        for read in [
            unsync_status as ReadKernelClock,
            time_error,
            wide_error,
            negative_error,
            failed,
        ] {
            let c = StampClock::Synced { read };
            assert_eq!(c.unix_ns(), None);
            assert_eq!(c.unix_ms(), None);
            let t = TickStamp::new(c, "test");
            assert!(!t.ready());
            assert_eq!(t.unix_ms(), None);
            assert_eq!(
                t.unix_ns().unwrap_err().code(),
                auz::AUZ_TIME_UNTRUSTED,
                "a tick's write is refused time-untrusted"
            );
        }
        // the start's gate and the stamps share the predicate: the start refuses exactly what gives no stamp
        for r in [
            reading(-1),
            reading(crate::product_start::SYNC_MAX_ERROR_US + 1),
        ] {
            assert!(!crate::product_start::synced(&r));
        }
        assert!(crate::product_start::synced(&reading(0)));
    }

    /// The tick state follows the clock: unsynced, then synced again resumes.
    #[test]
    fn a_tick_resumes_when_the_clock_syncs_again() {
        let t = TickStamp::new(
            StampClock::Synced {
                read: unsync_status,
            },
            "test",
        );
        assert!(!t.ready());
        assert!(t.unsynced.load(Ordering::Relaxed));
        let t = TickStamp {
            clock: StampClock::Synced { read: synced },
            ..t
        };
        assert!(t.ready());
        assert!(!t.unsynced.load(Ordering::Relaxed));
    }
}
