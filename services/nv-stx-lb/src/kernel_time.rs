//! The product's qualified time (SEAM-06 OD-LK-25 widened to product builds, XO ruling on q89 option A, 10 November
//! 2026): the kernel clock through one read-only `adjtimex(2)` (`nv_stx_kernel_clock`), while the kernel calls it
//! synchronised within [`SYNC_MAX_ERROR_US`]. The source is not authenticated (SEAM-06 Step 7), so the time gates only
//! the head-time uses that refuse: the SigV4 skew check and credential validity. Here that is the S3 front end's
//! `pipeline::clock::SyncedClock` and, in a product start, the identity checks' clock ([`identity_now`]): the lb's own
//! decision, its endpoint certificate and storage's credentials at HELLO_ACK, each refused at or past their bound.
//! Retention, leases, Object Lock and writer locks never read it. A bed start never reads it (its time is the bed
//! clock, SEAM-13 §3.15a); the module is built for a product build and for the bed's P8 tests only.

#[cfg(not(feature = "bed-file-identity"))]
use nv_stx_identity::cert::UnixTime;
use nv_stx_kernel_clock::KernelClockReading;

/// The kernel clock reader ([`nv_stx_kernel_clock::read`] in the product; tests feed readings).
pub(crate) type KernelRead = fn() -> std::io::Result<KernelClockReading>;

/// SEAM-06 OD-LK-25 (widened): the largest kernel maximum error the product producer accepts, 5 s. It is well inside
/// SigV4's 15 min skew window. A credential is refused at most this much early, never late. systemd-timesyncd resets
/// `maxerror` at each poll and the kernel grows it by 500 ppm (about 1 s over a 2,048 s poll); chrony keeps it at the
/// root distance.
pub(crate) const SYNC_MAX_ERROR_US: i64 = 5_000_000;
/// The clock source the product producer names in its log line.
pub(crate) const SYNC_CLOCK_SOURCE: &str = "kernel-synced";

/// `[now - maxerror, now + maxerror]` in Unix milliseconds from one kernel reading; `None` when the read fails, the
/// kernel calls the clock unsynchronised (`TIME_ERROR` or `STA_UNSYNC`), or the maximum error is negative or over
/// [`SYNC_MAX_ERROR_US`].
pub(crate) fn interval(read: KernelRead) -> Option<(i64, i64)> {
    // SEAM-06 OD-LK-25: unauthenticated time, gated on the kernel's own sync state and bound (widened, q89 A)
    let r = read().ok()?;
    if !r.synchronised() || !(0..=SYNC_MAX_ERROR_US).contains(&r.max_error_us) {
        return None;
    }
    let ms = i64::try_from(r.realtime_ns.div_euclid(1_000_000)).ok()?;
    // the bound in whole milliseconds, rounded up: the interval never claims more precision than the kernel's
    let err_ms = (r.max_error_us + 999) / 1_000;
    Some((ms.checked_sub(err_ms)?, ms.checked_add(err_ms + 1)?))
}

/// The identity checks' clock on `read`: the interval's upper end, the protective side for a check that refuses at or
/// past a bound (`not_after`), as Unix milliseconds and webpki's time; `None` without synchronised time or before the
/// epoch.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn identity_now(read: KernelRead) -> Option<(u64, UnixTime)> {
    let (_, upper) = interval(read)?;
    let ms = u64::try_from(upper).ok()?;
    Some((
        ms,
        UnixTime::since_unix_epoch(core::time::Duration::from_millis(ms)),
    ))
}

/// [`identity_now`] on the kernel clock: the product identity's `admission::Clock`.
#[cfg(not(feature = "bed-file-identity"))]
pub(crate) fn kernel_identity_now() -> Option<(u64, UnixTime)> {
    identity_now(nv_stx_kernel_clock::read)
}

#[cfg(all(test, not(feature = "bed-file-identity")))]
mod tests {
    use super::*;
    use nv_stx_kernel_clock::{STA_UNSYNC, TIME_ERROR};

    const AT_MS: i128 = 1_800_000_000_000;

    fn at(state: i32, status: i32, max_error_us: i64) -> std::io::Result<KernelClockReading> {
        Ok(KernelClockReading {
            realtime_ns: AT_MS * 1_000_000,
            state,
            status,
            max_error_us,
            est_error_us: 0,
        })
    }

    /// ALLOW: a synchronised reading gives the identity checks the interval's upper end (`now + maxerror + 1 ms`, the
    /// protective side of a `not_after` check). DENY: unsynchronised (either kernel signal), over the bound, or an
    /// unreadable clock give no time.
    #[test]
    fn the_identity_clock_is_the_synced_interval_upper_end_or_nothing() {
        let ok: KernelRead = || at(0, 0, 20_000);
        let (ms, t) = identity_now(ok).expect("ALLOW: synchronised");
        assert_eq!(ms, 1_800_000_000_021);
        assert_eq!(t.as_secs(), 1_800_000_000);
        let denies: [KernelRead; 4] = [
            || at(0, STA_UNSYNC, 20_000),
            || at(TIME_ERROR, 0, 20_000),
            || at(0, 0, SYNC_MAX_ERROR_US + 1),
            || Err(std::io::Error::from_raw_os_error(1)),
        ];
        for (i, r) in denies.into_iter().enumerate() {
            assert!(identity_now(r).is_none(), "DENY case {i}");
        }
    }
}
