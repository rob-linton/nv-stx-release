//! Zero-ahead for a lane's segment: written zeros ahead of the records, made durable off the PUT path (D36, XO GO of
//! 7 November 2026; SEAM-04 §3.7 preallocation, [PROPOSED] text with the SEAM-04 owner).
//!
//! Why written zeros and not `fallocate`: an append changes the file size (and allocates), so a record's `fdatasync`
//! also commits the filesystem journal; an overwrite inside written extents below EOF needs no metadata, so its
//! `fdatasync` is data and device only. `fallocate` leaves unwritten extents whose conversion still logs. Measured on
//! EC2 gp3 ext4 (`fdatasync` p50 after one record write): append 4.37 ms, `fallocate` 4.23 ms, pre-zeroed 1.66 ms at
//! 64 KiB; 6.94, 6.80 and 3.48 ms at 1 MiB.
//!
//! - **Who triggers it.** Only a batch whose every span is at most [`ZERO_AHEAD_MAX_SPAN`]: large records are
//!   writeback-bound, so zeroing ahead of them would double their bytes for no gain.
//! - **How far.** One step ahead of the reserved end: 4 MiB, doubling to 64 MiB ([`MAX_STEP`]), capped at the
//!   segment's `target_size_bytes`, so at most two steps (128 MiB) of zeros sit ahead of a lane's records. Nothing is
//!   written before the lane's first small write (lazy: a dormant namespace holds no zeros).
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
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread::JoinHandle;

use nv_stx_errors::{NvStxError, pf};
use rustix::fs::fdatasync;
use rustix::io::{Errno, pwrite};

/// The largest record span that triggers zero-ahead (larger records are writeback-bound).
pub const ZERO_AHEAD_MAX_SPAN: u64 = 2 << 20;
/// The first zero-ahead step.
pub const FIRST_STEP: u64 = 4 << 20;
/// The largest zero-ahead step (SEAM-04 §3.7: 4 MiB doubling to 64 MiB).
pub const MAX_STEP: u64 = 64 << 20;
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

    fn lock(&self) -> Result<MutexGuard<'_, State>, NvStxError> {
        self.shared.st.lock().map_err(|_| lock_failed())
    }

    /// Called by the lane's writer, before any record I/O, for the spans `[start, end)` it is about to write: waits
    /// while the zeroer's claim reaches into them, reserves them, and wakes the zeroer when `small` (every span at most
    /// [`ZERO_AHEAD_MAX_SPAN`]) and less than one step of zeros lies ahead of `end`.
    ///
    /// # Errors
    /// `PF_IO` when the state is unreadable (a panic held it): the writer must not write without knowing the claim.
    pub fn reserve(&mut self, start: u64, end: u64, small: bool) -> Result<(), NvStxError> {
        let mut st = self.lock()?;
        // a record never lands in a range the zeroer is writing
        while st.claim.is_some_and(|(z0, z1)| start < z1 && z0 < end) {
            st = self.shared.cv.wait(st).map_err(|_| lock_failed())?;
        }
        st.reserved_to = st.reserved_to.max(end);
        let ahead = st.zeroed_to.saturating_sub(end);
        let wake = small
            && st.failed.is_none()
            && !st.stop
            && ahead < st.step
            && st.zeroed_to < self.shared.limit;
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

    /// What zero-ahead has done so far.
    pub fn progress(&self) -> ZeroProgress {
        let (zeroed_to, steps, failed) = self
            .shared
            .st
            .lock()
            .map_or((0, 0, Some(0)), |s| (s.zeroed_to, s.steps, s.failed));
        ZeroProgress {
            zeroed_to,
            steps,
            failed,
            direct: self.direct,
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
                st.step = st.step.saturating_mul(2).min(MAX_STEP);
                st.want = st.zeroed_to < sh.limit
                    && st.zeroed_to.saturating_sub(st.reserved_to) < st.step;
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
}
