//! The lb's count of the S3 responses it answered, by status class, every build (XO, 12 November 2026: a client such as
//! warp 1.3.1 retries a 503 silently, so 56 of 170 PUTs answered 503 while warp reported 0 errors; only the server can
//! count them). Each final response head the lb frames is counted once ([`note`]): the S3 front end's
//! (`pipeline::render::frame`) and the not-ready 503 (`serve::respond::render`). An interim `100 Continue` is not a
//! response and is not counted. Beside the classes it counts the streamed GETs whose client ended its connection during
//! the body ([`StatusCounts::note_client_abort`], `client_aborts`): a client abort, logged at INFO, not a server fault
//! (XO, 12 November 2026), and still a number a run can read.
//!
//! The counts run from the process start. Once the lb serves (`READY=1`) they are written as one `nvstx.log.v1` line
//! (target [`TARGET`], message [`MESSAGE`]) every [`SUMMARY_EVERY`] and once more as the process exits
//! ([`log_final`]), so a run reads the 503s of its window as the difference of two lines. A start refused before
//! READY writes none.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::time::Duration;

/// How often the summary line is written.
pub(crate) const SUMMARY_EVERY: Duration = Duration::from_secs(10);

/// The summary line's tracing target.
pub(crate) const TARGET: &str = "nvstx.lb.status";

/// The summary line's message.
pub(crate) const MESSAGE: &str = "lb response status counts since start";

/// The counts, one atomic per class. `503` is counted on its own as well as in `5xx`; a status outside 200-599 is
/// `other`.
#[derive(Debug)]
pub(crate) struct StatusCounts {
    s2xx: AtomicU64,
    s3xx: AtomicU64,
    s4xx: AtomicU64,
    s5xx: AtomicU64,
    s503: AtomicU64,
    other: AtomicU64,
    client_aborts: AtomicU64,
}

/// One read of [`StatusCounts`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) s2xx: u64,
    pub(crate) s3xx: u64,
    pub(crate) s4xx: u64,
    pub(crate) s5xx: u64,
    pub(crate) s503: u64,
    pub(crate) other: u64,
    pub(crate) client_aborts: u64,
}

impl StatusCounts {
    pub(crate) const fn new() -> Self {
        Self {
            s2xx: AtomicU64::new(0),
            s3xx: AtomicU64::new(0),
            s4xx: AtomicU64::new(0),
            s5xx: AtomicU64::new(0),
            s503: AtomicU64::new(0),
            other: AtomicU64::new(0),
            client_aborts: AtomicU64::new(0),
        }
    }

    /// Counts one response of `status`.
    pub(crate) fn note(&self, status: u16) {
        let class = match status {
            200..=299 => &self.s2xx,
            300..=399 => &self.s3xx,
            400..=499 => &self.s4xx,
            500..=599 => &self.s5xx,
            _ => &self.other,
        };
        class.fetch_add(1, Relaxed);
        if status == 503 {
            self.s503.fetch_add(1, Relaxed);
        }
    }

    /// Counts one streamed GET whose client ended its connection during the body (its response head was counted).
    pub(crate) fn note_client_abort(&self) {
        self.client_aborts.fetch_add(1, Relaxed);
    }

    pub(crate) fn snapshot(&self) -> Snapshot {
        Snapshot {
            s2xx: self.s2xx.load(Relaxed),
            s3xx: self.s3xx.load(Relaxed),
            s4xx: self.s4xx.load(Relaxed),
            s5xx: self.s5xx.load(Relaxed),
            s503: self.s503.load(Relaxed),
            other: self.other.load(Relaxed),
            client_aborts: self.client_aborts.load(Relaxed),
        }
    }
}

/// The process's counts.
pub(crate) static COUNTS: StatusCounts = StatusCounts::new();

/// Counts one final response of `status` in [`COUNTS`].
pub(crate) fn note(status: u16) {
    COUNTS.note(status);
}

/// Writes `s` as the summary line; `last` marks the exit's line.
pub(crate) fn log_summary(s: Snapshot, last: bool) {
    tracing::info!(
        target: TARGET,
        status_2xx = s.s2xx,
        status_3xx = s.s3xx,
        status_4xx = s.s4xx,
        status_5xx = s.s5xx,
        status_503 = s.s503,
        status_other = s.other,
        client_aborts = s.client_aborts,
        last,
        "{MESSAGE}"
    );
}

/// Set once the lb serves (READY): from then on the counts are written, and the exit writes the last line.
static SERVING: AtomicBool = AtomicBool::new(false);

/// Starts the thread that writes [`COUNTS`] every [`SUMMARY_EVERY`] for the life of the process, once (a second call
/// starts nothing). A thread that cannot be started is logged and the lb serves on (the exit's line is still written).
pub(crate) fn spawn_summary() {
    if SERVING.swap(true, Relaxed) {
        return;
    }
    let started = std::thread::Builder::new()
        .name("lb-status-count".to_owned())
        .spawn(|| {
            loop {
                std::thread::sleep(SUMMARY_EVERY);
                log_summary(COUNTS.snapshot(), false);
            }
        });
    if let Err(e) = started {
        tracing::warn!(error = %e, "the response status summary thread cannot be started");
    }
}

/// Writes [`COUNTS`] once more as the process exits, if it served ([`spawn_summary`] ran): a start refused before READY
/// answered no request and writes no count line.
pub(crate) fn log_final() {
    if SERVING.load(Relaxed) {
        log_summary(COUNTS.snapshot(), true);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 503 counts in `503` and `5xx`; a 200 counts in `2xx` only; other classes land in their own counts.
    #[test]
    fn a_503_counts_in_503_and_5xx_and_a_200_does_not() {
        let c = StatusCounts::new();
        c.note(200);
        assert_eq!(
            c.snapshot(),
            Snapshot {
                s2xx: 1,
                ..Snapshot::default()
            }
        );
        c.note(503);
        assert_eq!(
            c.snapshot(),
            Snapshot {
                s2xx: 1,
                s5xx: 1,
                s503: 1,
                ..Snapshot::default()
            }
        );
        for s in [204, 304, 404, 500, 100, 600] {
            c.note(s);
        }
        assert_eq!(
            c.snapshot(),
            Snapshot {
                s2xx: 2,
                s3xx: 1,
                s4xx: 1,
                s5xx: 2,
                s503: 1,
                other: 2,
                client_aborts: 0,
            }
        );
    }

    /// The summary line is one `nvstx.log.v1` record under the lb's subscriber and default filter, carrying every count.
    #[cfg(not(feature = "bed-file-identity"))]
    #[test]
    fn the_summary_line_carries_the_counts() {
        let s = Snapshot {
            s2xx: 7,
            s3xx: 1,
            s4xx: 2,
            s5xx: 5,
            s503: 4,
            other: 0,
            client_aborts: 3,
        };
        let ((), lines) = crate::log::capture::logged(|| log_summary(s, true));
        let r = crate::log::capture::one_record(&lines, MESSAGE);
        let f = &r["f"];
        assert_eq!(f["target"], TARGET, "{r}");
        for (name, want) in [
            ("status_2xx", 7),
            ("status_3xx", 1),
            ("status_4xx", 2),
            ("status_5xx", 5),
            ("status_503", 4),
            ("status_other", 0),
            ("client_aborts", 3),
        ] {
            assert_eq!(f[name], want, "{name}: {r}");
        }
        assert_eq!(f["last"], true, "{r}");
    }
}
