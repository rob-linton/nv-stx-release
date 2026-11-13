//! LAB ONLY (S6.29 instrumented PUT-path A/B, lane nv-stx6, 13 November 2026; XO order after the x86 i4i.16xlarge read
//! of Rob's defaults): process-wide counters of the record writes and the group-commit sync, so the 64 MiB c32 PUT
//! loss under `data_write_direct` can be attributed (write time vs sync time vs wait) instead of guessed. Never in a PR
//! to main: the branch is a bench build only.
//!
//! Cost on the hot path: two `Instant::now()` per 4 MiB record write and per `fdatasync`, three relaxed atomic adds
//! each, and one relaxed load per call of [`maybe_emit`]. The values are cumulative since the process started; the
//! line is emitted at most once a second per process (one compare-and-swap decides which caller emits), outside every
//! lock, at INFO with target `nvstx_lab_putpath`. Nothing here changes a byte on disk, an order, a sync or a receipt.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::Instant;

/// A count, the bytes it moved and the nanoseconds it took.
pub(crate) struct Counter {
    n: AtomicU64,
    bytes: AtomicU64,
    ns: AtomicU64,
}

impl Counter {
    const fn new() -> Self {
        Counter {
            n: AtomicU64::new(0),
            bytes: AtomicU64::new(0),
            ns: AtomicU64::new(0),
        }
    }

    /// One event of `bytes` that started at `since`.
    pub(crate) fn add(&self, bytes: u64, since: Instant) {
        let ns = u64::try_from(since.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.n.fetch_add(1, Relaxed);
        self.bytes.fetch_add(bytes, Relaxed);
        self.ns.fetch_add(ns, Relaxed);
    }

    fn get(&self) -> (u64, u64, u64) {
        (
            self.n.load(Relaxed),
            self.bytes.load(Relaxed),
            self.ns.load(Relaxed),
        )
    }
}

/// Record spans written `O_DIRECT` (bytes = the span).
pub(crate) static DIRECT: Counter = Counter::new();
/// Record spans written through the page cache (bytes = the span).
pub(crate) static BUFFERED: Counter = Counter::new();
/// Group-commit `fdatasync`s that succeeded (bytes = the segment bytes each newly covered).
pub(crate) static SYNC: Counter = Counter::new();
/// Calls of `LaneSync::wait_durable` that returned a sequence (time = the whole wait, sync included; bytes 0).
pub(crate) static WAIT: Counter = Counter::new();

static T0: OnceLock<Instant> = OnceLock::new();
static LAST_MS: AtomicU64 = AtomicU64::new(0);

/// Emits the cumulative counters if a second has passed since the last emission; one caller wins the second.
pub(crate) fn maybe_emit() {
    let t0 = *T0.get_or_init(Instant::now);
    let ms = u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX);
    let last = LAST_MS.load(Relaxed);
    if ms < last.saturating_add(1000) {
        return;
    }
    if LAST_MS
        .compare_exchange(last, ms, Relaxed, Relaxed)
        .is_err()
    {
        return;
    }
    let (dn, db, dns) = DIRECT.get();
    let (bn, bb, bns) = BUFFERED.get();
    let (sn, sb, sns) = SYNC.get();
    let (wn, _, wns) = WAIT.get();
    tracing::info!(
        target: "nvstx_lab_putpath",
        lab_ms = ms,
        direct_n = dn,
        direct_bytes = db,
        direct_ns = dns,
        buffered_n = bn,
        buffered_bytes = bb,
        buffered_ns = bns,
        sync_n = sn,
        sync_bytes = sb,
        sync_ns = sns,
        wait_n = wn,
        wait_ns = wns,
        "LAB put-path counters (cumulative)"
    );
}
