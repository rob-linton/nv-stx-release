//! Zero-ahead for a lane's segment: written zeros ahead of the records, made durable off the PUT path (D36, XO GO of
//! 7 November 2026; SEAM-04 §3.7 preallocation, [PROPOSED] text with the SEAM-04 owner).
//!
//! Why written zeros and not `fallocate`: an append changes the file size (and allocates), so a record's `fdatasync`
//! also commits the filesystem journal; an overwrite inside written extents below EOF needs no metadata, so its
//! `fdatasync` is data and device only. `fallocate` leaves unwritten extents whose conversion still logs. Measured on
//! EC2 gp3 ext4 (`fdatasync` p50 after one record write): append 4.37 ms, `fallocate` 4.23 ms, pre-zeroed 1.66 ms at
//! 64 KiB; 6.94, 6.80 and 3.48 ms at 1 MiB.
//!
//! - **What it costs.** Every byte a record lands on was written once as a zero: zero-ahead trades device bytes (one
//!   per record byte) for a cheaper `fdatasync` (no journal commit). The gain is per sync, the cost per byte.
//! - **Who triggers it** ([`wants_zeros`]). Never a batch with a span over [`ZERO_AHEAD_MAX_SPAN`] (writeback-bound).
//!   A batch of at most [`SMALL_BATCH_BYTES`] always: the saved journal commit is most of its sync, and the fan-out
//!   lanes (store.rs) gain only on pre-zeroed space. A larger batch (the 1 MiB class) only while the store's writes
//!   run one at a time ([`WriteLoad::single_flight`]): at c1 the device is idle between PUTs and the zeros are free,
//!   while under concurrent load (1 MiB PUT c32, device-bandwidth-bound: evidence d37-k2-page-directory-ab-x86, 2,164
//!   KiB written per PUT against MinIO's 1,098) zeros would halve the record rate.
//! - **How far.** One step ahead of the reserved end: 4 MiB ([`FIRST_STEP`]), capped at the segment's
//!   `target_size_bytes`, so less than two steps of zeros sit ahead of a lane's records. The step may double only
//!   when a writer had to wait for a zero step, and only to [`MAX_STEP`], which now equals [`FIRST_STEP`]: a grown
//!   step stalled concurrent small PUTs behind its write and sync. Earlier still, every step doubled the next by
//!   itself, and one small record drove 124 MiB of zeros per lane (4 lanes, 496 MiB, in a 15 s run of 81 MiB of
//!   records). Nothing is written before the lane's first triggering write (lazy: a
//!   dormant namespace holds no zeros).
//! - **How.** A thread per lane, started on the first trigger, writes one step of zeros through its own `O_DIRECT`
//!   descriptor (no dirty page that a record's `fdatasync` would have to carry; buffered when the filesystem refuses
//!   `O_DIRECT`), then `fdatasync`s it. Only then does the step count as zeroed.
//! - **Never over a record.** The zeroer claims its range before writing; a writer whose spans would reach into a
//!   claimed range waits until the claim ends, and a claim always starts at or after every span reserved so far. So
//!   zeros never overwrite a record and a record never races the zeroer's bytes.
//! - **Failure.** A zeroing error stops zero-ahead for the lane, with no retry. The zeros are not records: nothing is
//!   poisoned, no receipt depends on them (SEAM-04 INV-PF-11 is the record's own `fdatasync`), and the lane appends as
//!   before.
//! - **Recovery.** The file length is the written-ahead end. A scan reads an all-zero run from the first undecodable
//!   prefix to EOF as the end of the log ([`crate::lane::scan_segment`]); any non-zero byte after it is not clean.

use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use nv_stx_errors::{NvStxError, pf};
use rustix::fs::fdatasync;
use rustix::io::{Errno, pwrite};

/// The largest record span that triggers zero-ahead (larger records are writeback-bound).
pub const ZERO_AHEAD_MAX_SPAN: u64 = 2 << 20;
/// A batch of at most this many span bytes triggers zero-ahead under any load (64 KiB PUTs, c1 and c32); a larger one
/// only while the store's writes run one at a time ([`wants_zeros`]).
pub const SMALL_BATCH_BYTES: u64 = 256 << 10;
/// Consecutive store writes that each started with no other write in flight before the store counts as single-flight
/// ([`WriteLoad::single_flight`]); one overlapping write resets the count.
pub const SINGLE_FLIGHT_STREAK: u32 = 8;
/// The zero-ahead step: less than two of them sit ahead of a lane's records.
pub const FIRST_STEP: u64 = 4 << 20;
/// The largest zero-ahead step: the step doubles toward it only when a writer waited for a zero step. It equals
/// [`FIRST_STEP`] (D36, XO GO of 9 November 2026), so the step never grows: each step is one extending `O_DIRECT`
/// write plus its `fdatasync`. On the bed's ext4, 64 KiB PUT c32 with grown steps stalled periodically (about 33 ms
/// every 30 MiB written, p99 35 ms against MinIO's 25-26; a D-state sampler saw session threads in
/// `ext4_buffered_write_iter` and `jbd2_log_wait_commit` and the zeroer in `blk_io_schedule` during the stalls). With
/// the cap, stalls over 30 ms fell from about 170 to about 13 per 30 s and p99 to 25 ms; about 20 ms stalls remain.
/// That record writes wait behind a step's write and sync is the working hypothesis, not yet split.
pub const MAX_STEP: u64 = FIRST_STEP;

/// Whether a batch wakes the zeroer: its largest span `max_span`, its total span bytes `batch_bytes`, and whether the
/// store's writes run one at a time. Zeros cost one device byte per record byte and save one journal commit per sync,
/// so they are worth it for small batches always, and for larger ones only while the device is otherwise idle.
#[must_use]
pub fn wants_zeros(max_span: u64, batch_bytes: u64, single_flight: bool) -> bool {
    max_span <= ZERO_AHEAD_MAX_SPAN && (batch_bytes <= SMALL_BATCH_BYTES || single_flight)
}

/// Whether the zeroer should write another step: less than one `step` of zeros lies past `reserved_to`, and the
/// segment's `limit` is not reached.
fn wants_more(zeroed_to: u64, reserved_to: u64, step: u64, limit: u64) -> bool {
    zeroed_to < limit && zeroed_to.saturating_sub(reserved_to) < step
}

/// The step after a writer had to wait for a zero step: doubled, at most [`MAX_STEP`].
fn grown(step: u64) -> u64 {
    step.saturating_mul(2).min(MAX_STEP)
}

/// A store's write load, shared by its lanes: how many writes (a lane write and its sync) are in flight, and how many
/// writes in a row started with none other in flight. One per store, so one per pool and device.
#[derive(Debug, Default)]
pub struct WriteLoad {
    inflight: AtomicUsize,
    alone: AtomicU32,
}

/// One write in flight on a [`WriteLoad`]; dropping it ends the write.
#[must_use = "the write counts as in flight only while the guard lives"]
pub struct WriteLoadGuard<'a> {
    load: &'a WriteLoad,
}

impl WriteLoad {
    /// Starts a write (before the lane write, ended after its sync): a write that starts with no other in flight
    /// extends the single-flight streak, any other resets it.
    pub fn enter(&self) -> WriteLoadGuard<'_> {
        let before = self.inflight.fetch_add(1, Ordering::AcqRel);
        if before == 0 {
            let _ = self
                .alone
                .fetch_update(Ordering::AcqRel, Ordering::Acquire, |a| {
                    Some(a.saturating_add(1))
                });
        } else {
            self.alone.store(0, Ordering::Release);
        }
        WriteLoadGuard { load: self }
    }

    /// Whether the last [`SINGLE_FLIGHT_STREAK`] writes each started with no other write in flight (a c1 load).
    #[must_use]
    pub fn single_flight(&self) -> bool {
        self.alone.load(Ordering::Acquire) >= SINGLE_FLIGHT_STREAK
    }
}

impl Drop for WriteLoadGuard<'_> {
    fn drop(&mut self) {
        let _ = self
            .load
            .inflight
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| {
                Some(n.saturating_sub(1))
            });
    }
}
/// `O_DIRECT` alignment of the zeroer's offsets, lengths and buffer.
const DIRECT_ALIGN: u64 = 4096;
/// Bytes per zero write.
const CHUNK: usize = 1 << 20;

/// The zero source, page-aligned for `O_DIRECT`.
#[repr(C, align(4096))]
struct AlignedZeros([u8; CHUNK]);
static ZERO_CHUNK: AlignedZeros = AlignedZeros([0; CHUNK]);

struct State {
    /// End of the zeros the zeroer has made durable; every byte below it is a record span or durable zeros.
    zeroed_to: u64,
    /// The range the zeroer is writing now.
    claim: Option<(u64, u64)>,
    /// End of every record span a writer has reserved.
    reserved_to: u64,
    step: u64,
    /// More zeros are wanted.
    want: bool,
    stop: bool,
    /// The errno that stopped zero-ahead (0 for a missing thread).
    failed: Option<i32>,
    /// Durable zero steps completed.
    steps: u64,
}

struct Shared {
    st: Mutex<State>,
    cv: Condvar,
    /// The zeroer's own open of the segment (`None`: zero-ahead is off for this lane).
    fd: Option<OwnedFd>,
    limit: u64,
}

/// What a lane's zero-ahead has done (tests and evidence).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ZeroProgress {
    /// End of the durable zeros.
    pub zeroed_to: u64,
    /// Durable zero steps completed.
    pub steps: u64,
    /// The errno that stopped zero-ahead, if any (0: no thread could be started).
    pub failed: Option<i32>,
    /// Whether the zeroer writes with `O_DIRECT`.
    pub direct: bool,
    /// The current step: less than two of them lie past the reserved end once the zeroer is idle.
    pub step: u64,
}

/// A lane's zero-ahead. Dropping it stops and joins its thread.
pub struct ZeroAhead {
    shared: Arc<Shared>,
    direct: bool,
    thread: Option<JoinHandle<()>>,
}

fn lock_failed() -> NvStxError {
    NvStxError::builder(pf::PF_IO).build()
}

impl ZeroAhead {
    /// A zero-ahead for a segment whose records start at `first`, never zeroing at or past `limit`
    /// (`target_size_bytes`). `fd` is the zeroer's own open of the segment (a separate open file description, never a
    /// dup of the lane's), `O_DIRECT` when `direct`; `None` turns zero-ahead off.
    pub fn new(fd: Option<OwnedFd>, direct: bool, first: u64, limit: u64) -> Self {
        let off = fd.is_none();
        ZeroAhead {
            shared: Arc::new(Shared {
                st: Mutex::new(State {
                    zeroed_to: first,
                    claim: None,
                    reserved_to: first,
                    step: FIRST_STEP,
                    want: false,
                    stop: off,
                    failed: None,
                    steps: 0,
                }),
                cv: Condvar::new(),
                fd,
                limit,
            }),
            direct,
            thread: None,
        }
    }

    /// Segment recycling: the bytes below `zeroed` (a recycled file's old length) are already written, so the zeroer
    /// starts there, never below the records' start and never past the segment's limit. A record's `fdatasync` below
    /// it is an overwrite of written extents, as over zeros.
    #[must_use]
    pub fn already_zeroed_to(self, zeroed: u64) -> Self {
        if let Ok(mut st) = self.shared.st.lock() {
            st.zeroed_to = st.zeroed_to.max(zeroed.min(self.shared.limit));
        }
        self
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>, NvStxError> {
        self.shared.st.lock().map_err(|_| lock_failed())
    }

    /// Called by the lane's writer, before any record I/O, for the spans `[start, end)` it is about to write: waits
    /// while the zeroer's claim reaches into them (and then grows the step, at most to [`MAX_STEP`]), reserves them,
    /// and wakes the zeroer when `trigger` ([`wants_zeros`]) and less than one step of zeros lies ahead of `end`.
    ///
    /// # Errors
    /// `PF_IO` when the state is unreadable (a panic held it): the writer must not write without knowing the claim.
    pub fn reserve(&mut self, start: u64, end: u64, trigger: bool) -> Result<(), NvStxError> {
        let mut st = self.lock()?;
        // a record never lands in a range the zeroer is writing
        let mut waited = false;
        while st.claim.is_some_and(|(z0, z1)| start < z1 && z0 < end) {
            waited = true;
            st = self.shared.cv.wait(st).map_err(|_| lock_failed())?;
        }
        if waited {
            st.step = grown(st.step);
        }
        st.reserved_to = st.reserved_to.max(end);
        let wake = trigger
            && st.failed.is_none()
            && !st.stop
            && wants_more(st.zeroed_to, end, st.step, self.shared.limit);
        if !wake {
            return Ok(());
        }
        st.want = true;
        drop(st);
        self.shared.cv.notify_all();
        if self.thread.is_none() {
            let shared = Arc::clone(&self.shared);
            self.thread = std::thread::Builder::new()
                .name("cp014-zero-ahead".into())
                .spawn(move || run(&shared))
                .ok();
            if self.thread.is_none() {
                // no thread: no zero-ahead, the lane appends as before
                let mut st = self.lock()?;
                st.failed = Some(0);
                st.want = false;
            }
        }
        Ok(())
    }

    /// Sets the step before any write (tests that need a zero tail longer than the default distance).
    #[cfg(test)]
    pub(crate) fn set_step(&self, step: u64) {
        if let Ok(mut st) = self.shared.st.lock() {
            st.step = step;
        }
    }

    /// Turns zero-ahead off for good (a stream lane: its records are one object's, never zeroed ahead of). Nothing has
    /// been zeroed yet when the store calls it, right after the lane is created.
    pub fn disable(&self) {
        self.stop();
    }

    /// Stops zeroing (a closed lane takes no more records); a step in flight finishes.
    pub fn stop(&self) {
        if let Ok(mut st) = self.shared.st.lock() {
            st.stop = true;
        }
        self.shared.cv.notify_all();
    }

    /// Stops zeroing and waits for the zeroer to exit, so no zero write lands after this returns (the seal truncates
    /// the segment behind it; SEAM-04 §3.7 OD-PF-16).
    pub fn stop_and_join(&mut self) {
        self.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }

    /// What zero-ahead has done so far.
    pub fn progress(&self) -> ZeroProgress {
        let (zeroed_to, steps, failed, step) =
            self.shared.st.lock().map_or((0, 0, Some(0), 0), |s| {
                (s.zeroed_to, s.steps, s.failed, s.step)
            });
        ZeroProgress {
            zeroed_to,
            steps,
            failed,
            direct: self.direct,
            step,
        }
    }

    /// Waits until no step is wanted or in flight.
    pub fn quiesce(&self) {
        let Ok(mut st) = self.shared.st.lock() else {
            return;
        };
        while (st.want || st.claim.is_some()) && st.failed.is_none() && !st.stop {
            let Ok(s) = self.shared.cv.wait(st) else {
                return;
            };
            st = s;
        }
    }
}

impl Drop for ZeroAhead {
    fn drop(&mut self) {
        self.stop();
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// `x` rounded down to a multiple of [`DIRECT_ALIGN`].
fn align_down(x: u64) -> u64 {
    x.checked_div(DIRECT_ALIGN)
        .and_then(|q| q.checked_mul(DIRECT_ALIGN))
        .unwrap_or(0)
}

/// `x` rounded up to a multiple of [`DIRECT_ALIGN`].
fn align_up(x: u64) -> Option<u64> {
    x.checked_add(DIRECT_ALIGN.saturating_sub(1))
        .map(align_down)
}

/// The zeroer: one step per wake, claimed before it is written, counted only after its `fdatasync`.
fn run(sh: &Shared) {
    loop {
        let Ok(mut st) = sh.st.lock() else {
            return;
        };
        while !st.stop && !st.want {
            let Ok(s) = sh.cv.wait(st) else {
                return;
            };
            st = s;
        }
        if st.stop {
            return;
        }
        // a claim starts at or after every span reserved so far; aligned for O_DIRECT (a gap below it is a hole that a
        // later record fills, reading as zeros meanwhile)
        let z0 = align_up(st.zeroed_to.max(st.reserved_to));
        let z1 = z0.map(|z| align_down(z.saturating_add(st.step).min(sh.limit)));
        let (Some(z0), Some(z1)) = (z0, z1) else {
            st.want = false;
            continue;
        };
        if z1 <= z0 {
            st.want = false;
            drop(st);
            sh.cv.notify_all();
            continue;
        }
        st.claim = Some((z0, z1));
        drop(st);
        let r = match sh.fd.as_ref() {
            Some(fd) => write_zeros(fd, z0, z1).and_then(|()| fdatasync(fd)),
            None => Err(Errno::BADF),
        };
        let Ok(mut st) = sh.st.lock() else {
            return;
        };
        st.claim = None;
        match r {
            Ok(()) => {
                st.zeroed_to = st.zeroed_to.max(z1);
                st.steps = st.steps.saturating_add(1);
                // the step never grows here: a step that fed the next one ran 124 MiB ahead of one small record
                st.want = wants_more(st.zeroed_to, st.reserved_to, st.step, sh.limit);
            }
            // zeros are not records: a failure ends zero-ahead for this lane, never retried, nothing poisoned
            Err(e) => {
                st.failed = Some(e.raw_os_error());
                st.want = false;
            }
        }
        drop(st);
        sh.cv.notify_all();
    }
}

fn write_zeros(fd: &OwnedFd, mut off: u64, end: u64) -> Result<(), Errno> {
    let chunk = u64::try_from(CHUNK).map_err(|_| Errno::OVERFLOW)?;
    while off < end {
        let n = usize::try_from(end.saturating_sub(off).min(chunk)).map_err(|_| Errno::OVERFLOW)?;
        let buf = ZERO_CHUNK.0.get(..n).ok_or(Errno::INVAL)?;
        let w = pwrite(fd.as_fd(), buf, off)?;
        if w == 0 {
            return Err(Errno::IO);
        }
        off = off.saturating_add(u64::try_from(w).map_err(|_| Errno::OVERFLOW)?);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn alignment_rounds_to_pages() {
        assert_eq!(align_up(0), Some(0));
        assert_eq!(align_up(1), Some(4096));
        assert_eq!(align_up(4096), Some(4096));
        assert_eq!(align_down(8191), 4096);
        assert_eq!(align_up(u64::MAX), None);
    }

    /// The trigger: a span over 2 MiB never; a small batch (64 KiB PUTs) under any load; a larger batch (the 1 MiB
    /// class) only single-flight. Falsifier: before, every batch of spans up to 2 MiB triggered whatever the load.
    #[test]
    fn policy_small_batches_always_larger_only_single_flight_large_never() {
        let k = 1u64 << 10;
        let mib = 1u64 << 20;
        // small: 64 KiB + framing, at c1 and at c32
        assert!(wants_zeros(68 * k, 68 * k, true));
        assert!(wants_zeros(68 * k, 68 * k, false));
        assert!(wants_zeros(SMALL_BATCH_BYTES, SMALL_BATCH_BYTES, false));
        // the 1 MiB class: zeros at c1 (single-flight) keep the c1 sync gain, none under concurrent load
        assert!(wants_zeros(mib + 4 * k, mib + 4 * k, true));
        assert!(!wants_zeros(mib + 4 * k, mib + 4 * k, false));
        assert!(!wants_zeros(
            SMALL_BATCH_BYTES + 1,
            SMALL_BATCH_BYTES + 1,
            false
        ));
        // many small records in one batch are bytes like one larger record
        assert!(!wants_zeros(68 * k, 16 * 68 * k, false));
        assert!(wants_zeros(68 * k, 16 * 68 * k, true));
        // writeback-bound records never, whatever the load
        assert!(wants_zeros(ZERO_AHEAD_MAX_SPAN, ZERO_AHEAD_MAX_SPAN, true));
        assert!(!wants_zeros(
            ZERO_AHEAD_MAX_SPAN + 1,
            ZERO_AHEAD_MAX_SPAN + 1,
            true
        ));
        assert!(!wants_zeros(4 * mib, 4 * mib, true));
    }

    /// The load: writes that each start alone build the streak to single-flight; one write that starts beside another
    /// resets it; a guard's drop ends its write.
    #[test]
    fn write_load_single_flight_needs_a_streak_of_lone_writes_and_one_overlap_resets_it() {
        let load = WriteLoad::default();
        assert!(!load.single_flight(), "a fresh store is not yet c1");
        for i in 1..SINGLE_FLIGHT_STREAK {
            drop(load.enter());
            assert!(!load.single_flight(), "{i} lone writes");
        }
        let g = load.enter();
        assert!(load.single_flight(), "the streak's last lone write");
        // a second write while the first is in flight: concurrent load
        let g2 = load.enter();
        assert!(!load.single_flight());
        drop(g);
        drop(g2);
        assert_eq!(load.inflight.load(Ordering::Acquire), 0);
        // the streak rebuilds from zero
        for _ in 1..SINGLE_FLIGHT_STREAK {
            drop(load.enter());
        }
        assert!(!load.single_flight());
        drop(load.enter());
        assert!(load.single_flight());
    }

    /// A load where writes always overlap (c32) never reaches single-flight, however many writes it sees.
    #[test]
    fn write_load_overlapping_writes_never_reach_single_flight() {
        let load = WriteLoad::default();
        let mut held = load.enter();
        for _ in 0..(4 * SINGLE_FLIGHT_STREAK) {
            let next = load.enter();
            drop(held);
            held = next;
            assert!(!load.single_flight());
        }
        drop(held);
        assert_eq!(load.inflight.load(Ordering::Acquire), 0);
    }

    /// The distance: the zeroer stops once one step lies past the reserved end, so less than two steps ever sit ahead;
    /// the step grows only by `grown` (a writer that waited), to `MAX_STEP` (= `FIRST_STEP`) and no further.
    #[test]
    fn zeros_stay_within_two_steps_and_the_step_grows_only_when_asked() {
        let limit = 1u64 << 30;
        assert!(wants_more(0, 0, FIRST_STEP, limit));
        assert!(wants_more(FIRST_STEP - 1, 0, FIRST_STEP, limit));
        assert!(!wants_more(FIRST_STEP, 0, FIRST_STEP, limit));
        // records consumed some: top up
        assert!(wants_more(
            2 * FIRST_STEP,
            FIRST_STEP + 1,
            FIRST_STEP,
            limit
        ));
        // records outran the zeros: top up
        assert!(wants_more(FIRST_STEP, 3 * FIRST_STEP, FIRST_STEP, limit));
        // never at or past the segment's target
        assert!(!wants_more(limit, limit, FIRST_STEP, limit));
        // simulate the zeroer's loop after one small record: it stops below two steps (the old doubling loop wrote
        // 4 + 8 + 16 + 32 + 64 = 124 MiB here)
        let (mut zeroed, reserved, step) = (4096u64, 4096 + (68 << 10), FIRST_STEP);
        while wants_more(zeroed, reserved, step, limit) {
            zeroed = zeroed.max(reserved) + step;
        }
        assert!(zeroed - reserved < 2 * step, "{zeroed}");
        // the step is capped at the first step: a writer that waited never grows it (a grown step stalled 64 KiB PUT
        // c32 behind its write and sync on the bed)
        assert_eq!(MAX_STEP, FIRST_STEP);
        assert_eq!(grown(FIRST_STEP), FIRST_STEP);
        assert_eq!(grown(FIRST_STEP / 2), FIRST_STEP);
        assert_eq!(grown(MAX_STEP), MAX_STEP);
    }
}
