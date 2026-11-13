//! measurement-only (P6): per-thread timings of the §3.21a write path, for nv-stx-storage's write profile
//! (`NV_STX_PROF_WRITE=1`). SEAM-04: counters only. No byte on disk, receipt, order or sync changes.
//!
//! Off unless the host calls [`set_on`]. Off, a write call costs one relaxed load and records nothing. On, each lane
//! group's phases add their nanoseconds to the calling thread's [`WriteTimes`] (a thread-local cell, so there is no
//! atomic read-modify-write, no lock and no allocation). The host takes them with [`take_thread`] on the thread that
//! wrote, after the write returns.

use std::cell::Cell;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Instant;

static ON: AtomicBool = AtomicBool::new(false);

/// measurement-only (P6): switches the timings on or off (the host does this once, at start).
pub fn set_on(on: bool) {
    ON.store(on, Relaxed);
}

/// measurement-only (P6): whether the timings record (one relaxed load).
#[inline]
pub fn on() -> bool {
    ON.load(Relaxed)
}

/// measurement-only (P6): one thread's write timings since its last [`take_thread`], in nanoseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct WriteTimes {
    /// Lane groups written (each is one `Lane` write followed by one durable wait).
    pub groups: u64,
    /// Finding the group's lane, including opening a new segment (its header sync and directory syncs) and a full
    /// segment's refused attempt and replacement.
    pub lane_ns: u64,
    /// Waiting for the lane's lock while another writer appends to the same lane.
    pub lock_ns: u64,
    /// The records' encode and writes under the lane's lock (`pwritev`).
    pub write_ns: u64,
    /// The durable wait (`LaneSync::wait_durable`): this thread's own `fdatasync`, or one it joined or queued behind.
    pub sync_ns: u64,
    /// The `fdatasync`s this thread ran itself in a durable wait.
    pub fsyncs: u64,
    /// Their time.
    pub fsync_ns: u64,
}

const ZERO: WriteTimes = WriteTimes {
    groups: 0,
    lane_ns: 0,
    lock_ns: 0,
    write_ns: 0,
    sync_ns: 0,
    fsyncs: 0,
    fsync_ns: 0,
};

thread_local! {
    static TIMES: Cell<WriteTimes> = const { Cell::new(ZERO) };
}

/// measurement-only (P6): the calling thread's timings since its last call, reset to zero.
pub fn take_thread() -> WriteTimes {
    TIMES.with(|c| c.replace(ZERO))
}

fn ns(from: Instant, to: Instant) -> u64 {
    u64::try_from(to.saturating_duration_since(from).as_nanos()).unwrap_or(u64::MAX)
}

fn add(f: impl FnOnce(&mut WriteTimes)) {
    TIMES.with(|c| {
        let mut t = c.get();
        f(&mut t);
        c.set(t);
    });
}

/// A lane group was written: the lane looked up at `lane`, the lock asked for at `lock`, held at `write`, and the
/// records written now. Records nothing when a stamp is absent (the timings are off).
pub(crate) fn wrote(lane: Option<Instant>, lock: Option<Instant>, write: Option<Instant>) {
    let (Some(lane), Some(lock), Some(write)) = (lane, lock, write) else {
        return;
    };
    let now = Instant::now();
    add(|t| {
        t.groups = t.groups.saturating_add(1);
        t.lane_ns = t.lane_ns.saturating_add(ns(lane, lock));
        t.lock_ns = t.lock_ns.saturating_add(ns(lock, write));
        t.write_ns = t.write_ns.saturating_add(ns(write, now));
    });
}

/// A durable wait that started at `at` returned.
pub(crate) fn synced(at: Option<Instant>) {
    let Some(at) = at else { return };
    let d = ns(at, Instant::now());
    add(|t| t.sync_ns = t.sync_ns.saturating_add(d));
}

/// A stamp when the timings record.
pub(crate) fn stamp() -> Option<Instant> {
    on().then(Instant::now)
}

/// An `fdatasync` this thread ran, started at `at`, returned.
pub(crate) fn fsynced(at: Option<Instant>) {
    let Some(at) = at else { return };
    let d = ns(at, Instant::now());
    add(|t| {
        t.fsyncs = t.fsyncs.saturating_add(1);
        t.fsync_ns = t.fsync_ns.saturating_add(d);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Absent stamps (the timings off) record nothing; present ones accumulate on this thread until taken.
    #[test]
    fn stamps_accumulate_per_thread_and_take_resets() {
        let _ = take_thread();
        wrote(None, None, None);
        synced(None);
        fsynced(None);
        assert_eq!(take_thread(), WriteTimes::default());
        let t = Some(Instant::now());
        wrote(t, t, t);
        wrote(t, t, t);
        synced(t);
        fsynced(t);
        let got = take_thread();
        assert_eq!((got.groups, got.fsyncs), (2, 1));
        assert_eq!(take_thread(), WriteTimes::default());
        // another thread's timings are its own
        wrote(t, t, t);
        let other = std::thread::spawn(take_thread).join().expect("thread");
        assert_eq!(other, WriteTimes::default());
        assert_eq!(take_thread().groups, 1);
    }
}
