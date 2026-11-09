//! The kernel's view of the realtime clock: one read-only `adjtimex(2)` call (`modes` 0, so nothing is set), which
//! returns the clock state, the NTP status bits, the kernel's maximum and estimated error and `CLOCK_REALTIME` in one
//! snapshot.
//!
//! This is the input of the product `QualifiedNow` producer that SEAM-06 OD-LK-25 (widened, XO ruling on q89 option A,
//! 10 November 2026) allows for two head-time uses only: the SigV4 clock-skew check and credential validity. The
//! source is not authenticated (SEAM-06 Step 7): a reading says only that some time daemon disciplines the clock and
//! how large the kernel believes the error is. Retention, leases, Object Lock and writer locks never read it. The
//! decision (synchronised, error bound) is the consumer's; this module only reads.
//!
//! The two `unsafe` blocks are the zeroed `timex` and the FFI call into the C library (allowlist row
//! `nv-stx-kernel-clock` / `adjtimex`).
use std::io;

/// `adjtimex`'s clock state for an unsynchronised clock (`TIME_ERROR`, `<sys/timex.h>`).
pub const TIME_ERROR: i32 = 5;
/// The status bit a time daemon clears once it disciplines the clock, and the kernel sets again when the maximum error
/// passes 16 s (`STA_UNSYNC`).
pub const STA_UNSYNC: i32 = 0x0040;
/// The status bit that says `time.tv_usec` holds nanoseconds (`STA_NANO`).
pub const STA_NANO: i32 = 0x2000;

const _: () = assert!(libc::TIME_ERROR == TIME_ERROR);
const _: () = assert!(libc::STA_UNSYNC == STA_UNSYNC);
const _: () = assert!(libc::STA_NANO == STA_NANO);

/// One `adjtimex` snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KernelClockReading {
    /// `CLOCK_REALTIME` at the snapshot, in nanoseconds since the Unix epoch.
    pub realtime_ns: i128,
    /// The call's return value: `TIME_OK` (0) to `TIME_ERROR` (5).
    pub state: i32,
    /// The NTP status bits (`STA_*`).
    pub status: i32,
    /// The kernel's maximum error, in microseconds.
    pub max_error_us: i64,
    /// The kernel's estimated error, in microseconds.
    pub est_error_us: i64,
}

impl KernelClockReading {
    /// True when the kernel says the clock is disciplined: the state is not `TIME_ERROR` and `STA_UNSYNC` is clear.
    #[must_use]
    pub fn synchronised(&self) -> bool {
        self.state != TIME_ERROR && self.status & STA_UNSYNC == 0
    }
}

/// Reads the kernel clock once, setting nothing.
///
/// # Errors
/// The OS error when the call fails.
pub fn read() -> io::Result<KernelClockReading> {
    // SAFETY: ownership: the value is a new local, owned here. bounds: `libc::timex` is a plain C struct of integers
    // and padding, for which all-zero bytes are a valid value. aliasing: nothing else refers to it. lifetime: it lives
    // until the end of this function.
    let mut tx: libc::timex = unsafe { core::mem::zeroed() };
    // SAFETY: ownership: `tx` is a local the call only borrows for its duration. bounds: it is a whole `libc::timex`,
    // the exact struct the kernel ABI expects; `modes` 0 asks for a read and nothing is written to the clock.
    // aliasing: the only pointer to `tx` is the one passed, and no reference to it exists during the call. lifetime:
    // the kernel writes `tx` before returning and keeps no pointer.
    let state = unsafe { libc::adjtimex(&raw mut tx) };
    if state < 0 {
        return Err(io::Error::last_os_error());
    }
    let sub = i128::from(tx.time.tv_usec);
    let sub_ns = if tx.status & STA_NANO != 0 {
        sub
    } else {
        sub * 1_000
    };
    #[allow(
        clippy::useless_conversion,
        reason = "c_long is i64 here but i32 on 32-bit targets"
    )]
    let reading = KernelClockReading {
        realtime_ns: i128::from(tx.time.tv_sec) * 1_000_000_000 + sub_ns,
        state,
        status: tx.status,
        max_error_us: i64::from(tx.maxerror),
        est_error_us: i64::from(tx.esterror),
    };
    Ok(reading)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The read sets nothing and returns a plausible snapshot on the build host (any sync state).
    #[test]
    fn a_read_returns_the_realtime_clock_and_an_error_bound() {
        let r = read().expect("adjtimex reads");
        assert!((0..=5).contains(&r.state), "{r:?}");
        assert!(r.max_error_us >= 0 && r.est_error_us >= 0, "{r:?}");
        // after 1 January 2026 and before 2100: a realtime value, not a monotonic one
        assert!(r.realtime_ns > 1_767_225_600 * 1_000_000_000, "{r:?}");
        assert!(r.realtime_ns < 4_102_444_800 * 1_000_000_000, "{r:?}");
    }

    #[test]
    fn synchronised_needs_no_time_error_and_no_unsync_bit() {
        let ok = KernelClockReading {
            realtime_ns: 0,
            state: 0,
            status: 0,
            max_error_us: 10,
            est_error_us: 1,
        };
        assert!(ok.synchronised());
        assert!(
            !KernelClockReading {
                state: TIME_ERROR,
                ..ok
            }
            .synchronised()
        );
        assert!(
            !KernelClockReading {
                status: STA_UNSYNC,
                ..ok
            }
            .synchronised()
        );
    }
}
