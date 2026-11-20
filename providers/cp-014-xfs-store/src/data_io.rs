//! S6.29 (XO-approved design, Captain's order: bypass the page cache for large objects): how CP-014 reads and writes
//! data files.
//!
//! Under rt=4 PUT/GET load the host reclaimed directly (allocstall, pgscan_direct) while every GET read its segment
//! through the page cache. Three storage keys select the I/O, per pool ([`DataIo`]):
//! - `data_read_mode` ([`ReadMode`]):
//!   - `buffered` (the default, [`DataIo::default`], since Rob's correction of 13 November 2026: GETs keep the page
//!     cache): the read as before; the segment is opened `O_NOATIME` (without it on `EPERM`).
//!   - `dontneed`: the same read, then `posix_fadvise(DONTNEED)` over the span just read. The pages are clean: a
//!     record is readable only after its `fdatasync`. An advice error is ignored and counted.
//!   - `direct` (the default from 12 to 13 November 2026): a second, lazily opened `O_DIRECT` descriptor of the segment; the
//!     aligned superset of the span is read into a thread-local bounce buffer of 4096-aligned pages, and only the exact
//!     span is copied out ([`read_direct_exact`]). The CRC checks then run on the caller's bytes exactly as on a buffered read
//!     (SEAM-04 §3.17: verify before release is unchanged).
//! - `data_direct_min_bytes`: only a read of at least this many bytes uses `dontneed` or `direct`; smaller reads stay
//!   buffered in every mode.
//! - `data_write_dontneed` (on by default): after a batch's covering `fdatasync` returned OK, and before its receipts,
//!   the batch's span is advised `DONTNEED` (advisory: an error is ignored and counted; never on a failed sync).
//! - `data_read_advice` ([`ReadAdvice`]; q121, XO order of 13 November 2026): `sequential` advises every segment reader
//!   `SEQUENTIAL` at open in the page-cache read modes; `random` advises it `RANDOM` (no readahead through that
//!   descriptor: S6.18 L2, the A/B lever for small GETs larger than memory); `none` gives no advice. Absent, the build's
//!   architecture decides ([`ReadAdvice::platform_default`]: `sequential` on aarch64, `none` elsewhere).
//! - `data_random_below_bytes` (S6.18 L2 size gate, 1 MiB by default, 0 off): a reader opened for a record whose span on
//!   disk is below it is advised `RANDOM` whatever `data_read_advice` says, so a small object's GET reads only its own
//!   pages and a large object's records keep their readahead ([`DEFAULT_RANDOM_BELOW_BYTES`] has the measurements).
//! - `data_read_prefetch_bytes` (S6.27 read depth, XO order of 17 November 2026; 4 MiB on x86_64 by default, off
//!   elsewhere, 0 off): every segment reader is opened anew for each window, so the kernel's readahead restarts at
//!   every window and, at the default `read_ahead_kb` of 128, never ramps. A window read of a record longer than one
//!   window therefore advises `WILLNEED` that many bytes past itself first ([`prefetch_range`]): the GET keeps its
//!   drive reads in flight without depending on the helper's `read_ahead_kb` ([`DEFAULT_READ_PREFETCH_BYTES`]).
//!
//! - `data_write_direct` (S6.27 c); on by default since Rob's correction of 13 November 2026, "bypass page cache"
//!   meaning PUTs): a record whose payload is at least `data_direct_min_bytes`, and whose span starts
//!   and ends on a 4096-byte boundary, is written through a second, lazily opened `O_DIRECT` descriptor of the segment
//!   ([`write_direct_at`]): the span's bytes (prefix, payload, padding, trailer) are copied into the thread's bounce pages
//!   and written with `pwritev` over whole pages. That copy is one user-space copy in place of the kernel's copy into
//!   the page cache (and its folio zeroing); it is not zero-copy. The bytes, offsets and padding on disk are the
//!   buffered path's: a large record whose span is not page-aligned (a `record_alignment` below 4096) is written
//!   buffered and counted, never re-laid out. Smaller records, the segment header and seal blocks stay buffered. The
//!   covering `fdatasync` still runs before any receipt (SEAM-04 INV-PF-11): `O_DIRECT` does not flush the device
//!   cache.
//!
//! Direct I/O refusal (MinIO's `checkODirectDiskSupport` idea): an `O_DIRECT` open or read refused with `EINVAL` or
//! `EOPNOTSUPP`, or a direct I/O alignment above 4096, latches the pool to buffered reads for its life, with one WARN;
//! the read that met the refusal is served buffered, never an error to the client. Writes have their own latch: an
//! `O_DIRECT` open or write refused the same way latches the pool to buffered writes, with one WARN, and the record
//! that met the refusal is written buffered.
//!
//! Page-cache coherence: a direct span covers whole pages ([`direct_aligned`]), and the spans of a segment are disjoint
//! (the header block ends where the first record starts), so no page holds bytes of both a direct record and a buffered
//! one.
//!
//! Tenancy: the aligned superset can hold a neighbouring record's bytes (another tenant's, with a record alignment
//! below 4096). Only the requested span ever leaves the bounce buffer; nothing returns or logs the rest.

use std::cell::RefCell;
use std::io::{IoSlice, IoSliceMut};
use std::num::NonZeroU64;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};

use nv_stx_encoded_store::store::{MAX_READ_WINDOW, WriteIo};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::FormatError;
use rustix::fs::{Advice, AtFlags, Mode, OFlags, StatxFlags, fadvise, fstat, openat2, statx};
use rustix::io::{Errno, preadv, pwritev};

use crate::lane::{err, hex, open_err, resolve};

/// How a pool reads its data files (`data_read_mode`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ReadMode {
    /// Through the page cache, as before S6.29.
    #[default]
    Buffered,
    /// Through the page cache, then `DONTNEED` over the span read.
    DontNeed,
    /// `O_DIRECT` through an aligned bounce buffer.
    Direct,
}

impl ReadMode {
    /// Every mode, in config-word order.
    pub const ALL: [ReadMode; 3] = [ReadMode::Buffered, ReadMode::DontNeed, ReadMode::Direct];

    /// The config word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReadMode::Buffered => "buffered",
            ReadMode::DontNeed => "dontneed",
            ReadMode::Direct => "direct",
        }
    }

    /// The mode with this exact config word.
    #[must_use]
    pub fn parse(word: &str) -> Option<ReadMode> {
        Self::ALL.into_iter().find(|m| m.as_str() == word)
    }
}

/// The file advice a segment reader takes at open (`data_read_advice`), for the page-cache read modes (`buffered` and
/// `dontneed`; never `direct`, which bypasses readahead). Linux applies `SEQUENTIAL` to the open file: twice the
/// device's readahead window for every read through that descriptor. Nothing on disk, no order, sync or receipt
/// changes, and a failed advice is ignored and counted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadAdvice {
    /// No advice: the kernel's default readahead.
    None,
    /// `POSIX_FADV_SEQUENTIAL` on every segment reader.
    Sequential,
    /// `POSIX_FADV_RANDOM` on every segment reader: Linux reads only the pages a read asks for through that descriptor
    /// (S6.18 L2: small random GETs larger than memory read about two bytes from the disk per byte served without it).
    Random,
}

impl ReadAdvice {
    /// Every advice, in config-word order.
    pub const ALL: [ReadAdvice; 3] = [ReadAdvice::None, ReadAdvice::Sequential, ReadAdvice::Random];

    /// The config word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            ReadAdvice::None => "none",
            ReadAdvice::Sequential => "sequential",
            ReadAdvice::Random => "random",
        }
    }

    /// The advice with this exact config word.
    #[must_use]
    pub fn parse(word: &str) -> Option<ReadAdvice> {
        Self::ALL.into_iter().find(|a| a.as_str() == word)
    }

    /// The default for the build's architecture: `sequential` on aarch64, `none` elsewhere. The rwx3 GET A/B
    /// (`evidence/runs/rwx3-get-readahead-ab-20261113/`, XO order of 13 November 2026) measured sequential faster on
    /// arm64 cold 1 GiB GETs at c32; x86 takes the device readahead instead (`read_ahead_kb`, a separate change).
    #[must_use]
    pub const fn platform_default() -> ReadAdvice {
        if cfg!(target_arch = "aarch64") {
            ReadAdvice::Sequential
        } else {
            ReadAdvice::None
        }
    }
}

/// The smallest `data_direct_min_bytes`: one direct I/O page.
pub const DIRECT_MIN_BYTES_FLOOR: u64 = 4096;
/// The largest `data_direct_min_bytes`: 64 MiB.
pub const DIRECT_MIN_BYTES_CEILING: u64 = 64 << 20;
/// `data_direct_min_bytes` when absent: 1 MiB.
pub const DEFAULT_DIRECT_MIN_BYTES: u64 = 1 << 20;
/// The largest `data_random_below_bytes`: 64 MiB (0 is off).
pub const RANDOM_BELOW_BYTES_CEILING: u64 = 64 << 20;
/// `data_random_below_bytes` when absent: 1 MiB. S6.18 L2 A/B (14 November 2026; q121, the measured-fastest setting per
/// cell): GET 64 KiB c32 larger than memory read 2.0-2.2 disk bytes per byte served without it and 1.0 with it, +7.6 %
/// (x86_64) and +6.3 % (aarch64) GET throughput; large-object GETs were slower under RANDOM in every rwx3 cell (64 MiB and
/// 1 GiB, 13 November 2026), so only small records take it. Records from 64 KiB to 64 MiB in between are unmeasured.
pub const DEFAULT_RANDOM_BELOW_BYTES: u64 = 1 << 20;
/// The largest `data_read_prefetch_bytes`: 64 MiB (0 is off).
pub const READ_PREFETCH_BYTES_CEILING: u64 = 64 << 20;
/// `data_read_prefetch_bytes` when absent, on x86_64: 4 MiB, the read depth the S6.27 GET-evict bed reached at
/// `read_ahead_kb` 4096 (block C0, 0.97 of MinIO, `evidence/runs/s627z-get-evict-readahead-x86-20261117/`); the kernel's
/// 128 KiB default kept about 21 drive reads in flight against MinIO's 114 (0.75-0.77).
pub const DEFAULT_READ_PREFETCH_BYTES: u64 = 4 << 20;
/// One `WILLNEED` call's reach: the kernel reads at most `max(io_pages, ra_pages)` per call (128 KiB under the default
/// `read_ahead_kb`), so a prefetch is issued in steps of this size.
const PREFETCH_STEP: u64 = 128 << 10;

/// `data_read_prefetch_bytes` when absent: [`DEFAULT_READ_PREFETCH_BYTES`] on x86_64, off elsewhere (aarch64 keeps its
/// `sequential` advice until its own A/B, q133).
#[must_use]
pub const fn platform_read_prefetch_bytes() -> u64 {
    if cfg!(target_arch = "x86_64") {
        DEFAULT_READ_PREFETCH_BYTES
    } else {
        0
    }
}

/// The file range a window read of `[start, start + len)` in a record at segment offset `rec_off` prefetches, `ahead`
/// bytes past the window's end: all of it for the record's first window, else only the part the previous window (which
/// ended where this one starts) did not reach. `None` when there is nothing to prefetch, or on overflow. The offsets
/// ignore the record prefix's few bytes: a page left short is one the read itself then reads.
#[must_use]
pub(crate) fn prefetch_range(rec_off: u64, start: u64, len: u64, ahead: u64) -> Option<(u64, u64)> {
    let pos = rec_off.checked_add(start)?;
    let end = pos.checked_add(len)?;
    let to = end.checked_add(ahead)?;
    let from = if start == 0 {
        pos
    } else {
        end.max(pos.checked_add(ahead)?)
    };
    (from < to).then_some((from, to))
}

/// A pool's data-file I/O ([`crate::store::XfsStore::with_data_io`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DataIo {
    pub read_mode: ReadMode,
    pub write_dontneed: bool,
    /// Only a read of at least this many bytes uses `dontneed` or `direct`.
    pub direct_min_bytes: u64,
    /// S6.27 c) (`data_write_direct`): records of at least `direct_min_bytes` written `O_DIRECT` ([`write_direct_at`]);
    /// on by default (13 November 2026).
    pub write_direct: bool,
    /// DIAGNOSTIC (S6.28 P1, XO GO of 13 November 2026: a measurement switch, not a lever): `false` keeps every new
    /// lane's zero-ahead off ([`crate::zero_ahead`]), for the on/off A/B on the card. On by default; nothing else
    /// changes (a record's own `fdatasync` still precedes its receipt either way).
    pub zero_ahead: bool,
    /// `data_read_advice`: the advice every segment reader takes at open ([`ReadAdvice::platform_default`] when
    /// absent), except one that `random_below_bytes` gates.
    pub read_advice: ReadAdvice,
    /// `data_random_below_bytes` (S6.18 L2 size gate, [`DEFAULT_RANDOM_BELOW_BYTES`] when absent; 0 is off): a reader
    /// opened for a record whose span on disk is below this many bytes is advised `RANDOM`, whatever `read_advice` says.
    pub random_below_bytes: u64,
    /// `data_read_prefetch_bytes` (S6.27 read depth, [`platform_read_prefetch_bytes`] when absent; 0 is off): a window
    /// read of a record longer than one window, in a page-cache read mode, first advises `WILLNEED` this many bytes past
    /// its window, so a GET's drive reads stay in flight whatever the drive's `read_ahead_kb` is.
    pub read_prefetch_bytes: u64,
}

impl Default for DataIo {
    fn default() -> Self {
        DataIo {
            // Rob's correction (13 Nov 2026, via the orchestrator): "bypass page cache" was meant for PUTs, not GETs.
            // So GETs read through the page cache, and large records are written `O_DIRECT`. Write-side DONTNEED
            // stays on (S6.29 p1ab, 12 Nov 2026), and both directions remain config keys.
            read_mode: ReadMode::Buffered,
            write_dontneed: true,
            direct_min_bytes: DEFAULT_DIRECT_MIN_BYTES,
            write_direct: true,
            zero_ahead: true,
            read_advice: ReadAdvice::platform_default(),
            random_below_bytes: DEFAULT_RANDOM_BELOW_BYTES,
            read_prefetch_bytes: platform_read_prefetch_bytes(),
        }
    }
}

/// What a pool's data I/O did (tests and evidence).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DataIoStats {
    /// `O_DIRECT` descriptors opened (one at most per segment reader, only in `direct` mode).
    pub direct_opens: u64,
    /// Reads served by `O_DIRECT`.
    pub direct_reads: u64,
    /// Reads followed by a successful `DONTNEED`.
    pub dontneed_reads: u64,
    /// Written batches advised `DONTNEED` after their sync.
    pub write_dontneed_batches: u64,
    /// Failed advice calls (ignored).
    pub fadvise_errors: u64,
    /// Segment readers advised `SEQUENTIAL` at open (`data_read_advice`).
    pub sequential_readers: u64,
    /// Segment readers advised `RANDOM` at open (`data_read_advice`).
    pub random_readers: u64,
    /// Window reads that advised `WILLNEED` ahead of themselves (`data_read_prefetch_bytes`).
    pub prefetches: u64,
    /// The pool is latched to buffered reads.
    pub direct_refused: bool,
    /// The direct I/O alignment in use (0 until the first direct open).
    pub dio_align: u32,
    /// The kernel reported `STATX_DIOALIGN` for the segment.
    pub dio_align_reported: bool,
    /// S6.27 c): `O_DIRECT` write descriptors opened (one at most per segment writer).
    pub direct_write_opens: u64,
    /// S6.27 c): records written `O_DIRECT`.
    pub direct_writes: u64,
    /// S6.27 c): records over the threshold written buffered because their span is not page-aligned.
    pub direct_write_unaligned: u64,
    /// S6.27 c): the pool is latched to buffered writes.
    pub direct_write_refused: bool,
    /// S6.27 c): the write-refusal WARNs logged (one at most per pool).
    pub direct_write_refusal_warns: u64,
    /// S6.27 C1 instrument: records written buffered with direct writes on, because they are below
    /// `direct_min_bytes`.
    pub buffered_below_min: u64,
    /// S6.27 C1 instrument: records written buffered because direct writes are off for their batch (the pool's
    /// `data_write_direct`, or the batch's hint).
    pub buffered_direct_off: u64,
    /// S6.27 C1 instrument: records written buffered for any other reason (the pool latched to buffered writes, no
    /// direct descriptor, or this record's direct write refused). Unaligned records are `direct_write_unaligned`.
    pub buffered_other: u64,
    /// S6.27 C1 instrument: stored bytes of the records written `O_DIRECT`.
    pub direct_write_bytes: u64,
    /// S6.27 C1 instrument: stored bytes of the records written buffered, whatever the reason.
    pub buffered_write_bytes: u64,
    /// S6.27 C1 instrument: records written, by stored length; bucket `i` counts lengths in
    /// `[WRITE_SIZE_BOUNDS[i - 1], WRITE_SIZE_BOUNDS[i])` (0 below the first bound, the last at or above the last).
    pub write_size_hist: [u64; WRITE_SIZE_BUCKETS],
}

/// S6.27 C1 instrument: the write-size histogram's bucket bounds in stored bytes: 4 KiB, 64 KiB, 256 KiB, 1 MiB,
/// 4 MiB, 16 MiB, 64 MiB.
pub const WRITE_SIZE_BOUNDS: [u64; 7] = [
    4096,
    64 << 10,
    256 << 10,
    1 << 20,
    4 << 20,
    16 << 20,
    64 << 20,
];
/// S6.27 C1 instrument: the histogram's bucket count, one more than its bounds.
pub const WRITE_SIZE_BUCKETS: usize = 8;

/// S6.27 C1 instrument: the histogram bucket of a record of `stored` bytes.
pub(crate) fn write_size_bucket(stored: u64) -> usize {
    WRITE_SIZE_BOUNDS.partition_point(|&b| b <= stored)
}

/// S6.27 C1 instrument: how one record was written, for the per-reason counters.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WriteWay {
    /// `O_DIRECT`.
    Direct,
    /// Buffered: over the threshold but its span is not page-aligned (counted in `direct_write_unaligned`).
    Unaligned,
    /// Buffered: below `direct_min_bytes` with direct writes on.
    BelowMin,
    /// Buffered: direct writes off for the batch.
    Off,
    /// Buffered: latched, no descriptor, or this record's direct write refused.
    Other,
}

/// One direct I/O page, the bounce buffer's unit: each iovec gets an aligned base and length with no unsafe.
const PAGE: usize = 4096;
const PAGE_U64: u64 = 4096;
const PAGE_MASK: u64 = !4095;
/// Pages per `preadv`: 1 MiB.
const CHUNK_PAGES: usize = 256;

#[repr(C, align(4096))]
#[derive(Clone, Copy)]
struct Page([u8; PAGE]);

thread_local! {
    /// The calling thread's bounce pages, grown to the largest chunk it read and reused.
    static BOUNCE: RefCell<Vec<Page>> = const { RefCell::new(Vec::new()) };
}

/// One pool's data I/O state, shared by its store and segment readers.
pub(crate) struct PoolIo {
    pub(crate) cfg: DataIo,
    pool_id: [u8; 16],
    /// Latched for the pool's life on the first refusal.
    refused: AtomicBool,
    /// Test hook ([`crate::store::XfsStore::refuse_direct_io_for_tests`]): the next direct open is refused.
    inject_refusal: AtomicBool,
    /// 0 until the first direct open read it.
    align: AtomicU32,
    align_reported: AtomicBool,
    direct_opens: AtomicU64,
    direct_reads: AtomicU64,
    dontneed_reads: AtomicU64,
    write_batches: AtomicU64,
    fadvise_errors: AtomicU64,
    sequential_readers: AtomicU64,
    random_readers: AtomicU64,
    prefetches: AtomicU64,
    /// S6.27 c): the write side's own latch, set for the pool's life on the first refused direct open or write.
    write_refused: AtomicBool,
    /// Test hook ([`crate::store::XfsStore::refuse_direct_writes_for_tests`]): the next direct write is refused.
    inject_write_refusal: AtomicBool,
    direct_write_opens: AtomicU64,
    direct_writes: AtomicU64,
    direct_write_unaligned: AtomicU64,
    write_refusal_warns: AtomicU64,
    buffered_below_min: AtomicU64,
    buffered_direct_off: AtomicU64,
    buffered_other: AtomicU64,
    direct_write_bytes: AtomicU64,
    buffered_write_bytes: AtomicU64,
    write_size_hist: [AtomicU64; WRITE_SIZE_BUCKETS],
}

/// A direct read that did not complete: refused by the filesystem (serve it buffered and latch), or failed.
pub(crate) enum DirectFail {
    Refused(Errno),
    Failed(NvStxError),
}

pub(crate) fn refusal(e: Errno) -> bool {
    e == Errno::INVAL || e == Errno::OPNOTSUPP
}

/// S6.27 c): whether the span `[off, off + len)` may be written `O_DIRECT`: it starts and ends on a page (4096; a pool
/// whose direct I/O alignment is larger never writes direct, [`PoolIo::open_direct_write`]). Such a span covers whole
/// pages, and a segment's spans are disjoint, so no page it touches holds a byte of any other record or of the header.
pub(crate) fn direct_aligned(off: u64, len: u64) -> bool {
    let low = PAGE_U64.saturating_sub(1);
    len > 0 && off & low == 0 && len & low == 0
}

impl PoolIo {
    pub(crate) fn new(cfg: DataIo, pool_id: [u8; 16]) -> Self {
        PoolIo {
            cfg,
            pool_id,
            refused: AtomicBool::new(false),
            inject_refusal: AtomicBool::new(false),
            align: AtomicU32::new(0),
            align_reported: AtomicBool::new(false),
            direct_opens: AtomicU64::new(0),
            direct_reads: AtomicU64::new(0),
            dontneed_reads: AtomicU64::new(0),
            write_batches: AtomicU64::new(0),
            fadvise_errors: AtomicU64::new(0),
            sequential_readers: AtomicU64::new(0),
            random_readers: AtomicU64::new(0),
            prefetches: AtomicU64::new(0),
            write_refused: AtomicBool::new(false),
            inject_write_refusal: AtomicBool::new(false),
            direct_write_opens: AtomicU64::new(0),
            direct_writes: AtomicU64::new(0),
            direct_write_unaligned: AtomicU64::new(0),
            write_refusal_warns: AtomicU64::new(0),
            buffered_below_min: AtomicU64::new(0),
            buffered_direct_off: AtomicU64::new(0),
            buffered_other: AtomicU64::new(0),
            direct_write_bytes: AtomicU64::new(0),
            buffered_write_bytes: AtomicU64::new(0),
            write_size_hist: core::array::from_fn(|_| AtomicU64::new(0)),
        }
    }

    /// S6.27 c): whether a record of `stored` payload bytes is to be written `O_DIRECT`: its batch's hint chooses
    /// (S6.29 q121: [`WriteIo::Pool`] is the key, `Direct` on, `Buffered` off), then at least the threshold and the pool
    /// not latched; its span must still be page-aligned ([`direct_aligned`]). A `Direct` hint below the threshold, on
    /// a latched pool or on an unaligned span writes buffered, never an error (SEAM-04 owner's condition 1).
    pub(crate) fn writes_direct(&self, stored: u64, hint: WriteIo) -> bool {
        let on = match hint {
            WriteIo::Pool => self.cfg.write_direct,
            WriteIo::Direct => true,
            WriteIo::Buffered => false,
        };
        on && stored >= self.cfg.direct_min_bytes && !self.write_refused.load(Ordering::Acquire)
    }

    /// S6.27 c): latches the pool to buffered writes; the first latch logs the one WARN.
    pub(crate) fn refuse_write(&self, e: Errno, at: &'static str) {
        if !self.write_refused.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                pool = %hex(&self.pool_id),
                errno = e.raw_os_error(),
                at,
                "direct write refused by the filesystem; this pool writes buffered"
            );
            self.write_refusal_warns.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(crate) fn inject_write_refusal(&self) {
        self.inject_write_refusal.store(true, Ordering::Release);
    }

    /// Whether a test armed a refusal of this direct write (consumed).
    pub(crate) fn take_injected_write_refusal(&self) -> bool {
        self.inject_write_refusal.swap(false, Ordering::AcqRel)
    }

    pub(crate) fn counted_direct_write(&self) {
        self.direct_writes.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn counted_unaligned_write(&self) {
        self.direct_write_unaligned.fetch_add(1, Ordering::Relaxed);
    }

    /// S6.27 C1 instrument: why a record [`Self::writes_direct`] refused goes buffered (checked in its order).
    pub(crate) fn buffered_why(&self, stored: u64, hint: WriteIo) -> WriteWay {
        let on = match hint {
            WriteIo::Pool => self.cfg.write_direct,
            WriteIo::Direct => true,
            WriteIo::Buffered => false,
        };
        if !on {
            WriteWay::Off
        } else if stored < self.cfg.direct_min_bytes {
            WriteWay::BelowMin
        } else {
            WriteWay::Other
        }
    }

    /// S6.27 C1 instrument: one record of `stored` bytes written `way`, after its write returned; counters only.
    pub(crate) fn counted_write(&self, stored: u64, way: WriteWay) {
        if let Some(b) = self.write_size_hist.get(write_size_bucket(stored)) {
            b.fetch_add(1, Ordering::Relaxed);
        }
        let reason = match way {
            WriteWay::Direct => {
                self.direct_write_bytes.fetch_add(stored, Ordering::Relaxed);
                return;
            }
            WriteWay::Unaligned => None,
            WriteWay::BelowMin => Some(&self.buffered_below_min),
            WriteWay::Off => Some(&self.buffered_direct_off),
            WriteWay::Other => Some(&self.buffered_other),
        };
        if let Some(c) = reason {
            c.fetch_add(1, Ordering::Relaxed);
        }
        self.buffered_write_bytes
            .fetch_add(stored, Ordering::Relaxed);
    }

    /// The mode a read of `len` bytes takes: below the threshold, or on a latched pool for `direct`, buffered.
    pub(crate) fn mode_for(&self, len: u64) -> ReadMode {
        match self.cfg.read_mode {
            _ if len < self.cfg.direct_min_bytes => ReadMode::Buffered,
            ReadMode::Direct if self.refused.load(Ordering::Acquire) => ReadMode::Buffered,
            m => m,
        }
    }

    /// Latches the pool to buffered reads; the first latch logs the one WARN.
    pub(crate) fn refuse(&self, e: Errno, at: &'static str) {
        if !self.refused.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                pool = %hex(&self.pool_id),
                errno = e.raw_os_error(),
                at,
                "direct I/O refused by the filesystem; this pool reads buffered"
            );
        }
    }

    pub(crate) fn inject_refusal(&self) {
        self.inject_refusal.store(true, Ordering::Release);
    }

    pub(crate) fn counted_direct_read(&self) {
        self.direct_reads.fetch_add(1, Ordering::Relaxed);
    }

    /// `DONTNEED` over `[off, off + len)` of a span just read; an error is ignored and counted.
    pub(crate) fn advise_read(&self, fd: BorrowedFd<'_>, off: u64, len: u64) {
        match fadvise(fd, off, NonZeroU64::new(len), Advice::DontNeed) {
            Ok(()) => self.dontneed_reads.fetch_add(1, Ordering::Relaxed),
            Err(_) => self.fadvise_errors.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// `data_read_advice` and `data_random_below_bytes`: advises a segment reader just opened on `fd` for a record of
    /// `span` bytes on disk, whole file, when its read mode goes through the page cache: `RANDOM` when the span is below
    /// the size gate, else the pool's advice (`sequential`, `random` or none); an error is ignored and counted.
    pub(crate) fn advise_reader(&self, fd: BorrowedFd<'_>, span: u64) {
        let small = span < self.cfg.random_below_bytes;
        let (advice, count) = match self.cfg.read_advice {
            _ if self.cfg.read_mode == ReadMode::Direct => return,
            _ if small => (Advice::Random, &self.random_readers),
            ReadAdvice::None => return,
            ReadAdvice::Sequential => (Advice::Sequential, &self.sequential_readers),
            ReadAdvice::Random => (Advice::Random, &self.random_readers),
        };
        match fadvise(fd, 0, None, advice) {
            Ok(()) => count.fetch_add(1, Ordering::Relaxed),
            Err(_) => self.fadvise_errors.fetch_add(1, Ordering::Relaxed),
        };
    }

    /// Whether a reader of a record of `span` bytes on disk prefetches (`data_read_prefetch_bytes`): the key is on, the
    /// pool reads through the page cache, the record takes more than one window, and its reader is not advised `RANDOM`
    /// ([`PoolIo::advise_reader`]).
    pub(crate) fn prefetches(&self, span: u64) -> bool {
        self.cfg.read_prefetch_bytes > 0
            && self.cfg.read_mode != ReadMode::Direct
            && span > MAX_READ_WINDOW
            && span >= self.cfg.random_below_bytes
            && self.cfg.read_advice != ReadAdvice::Random
    }

    /// S6.27 read depth (`data_read_prefetch_bytes`): before a window read of `[start, start + len)` of the record at
    /// segment offset `rec_off`, advises `WILLNEED` up to `read_prefetch_bytes` past the window ([`prefetch_range`]), in
    /// [`PREFETCH_STEP`] calls. The kernel starts those drive reads and returns; the reads that follow find their pages.
    /// Advisory: an error stops this prefetch and is counted, never failing the read.
    pub(crate) fn prefetch_window(&self, fd: BorrowedFd<'_>, rec_off: u64, start: u64, len: u64) {
        let Some((from, to)) = prefetch_range(rec_off, start, len, self.cfg.read_prefetch_bytes)
        else {
            return;
        };
        let mut off = from;
        while off < to {
            let n = PREFETCH_STEP.min(to.saturating_sub(off));
            if fadvise(fd, off, NonZeroU64::new(n), Advice::WillNeed).is_err() {
                self.fadvise_errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
            off = off.saturating_add(n);
        }
        self.prefetches.fetch_add(1, Ordering::Relaxed);
    }

    /// `DONTNEED` over `[start, end)` of a batch whose covering `fdatasync` returned OK; an error is ignored and
    /// counted.
    pub(crate) fn advise_written(&self, r: Result<(), Errno>) {
        match r {
            Ok(()) => self.write_batches.fetch_add(1, Ordering::Relaxed),
            Err(_) => self.fadvise_errors.fetch_add(1, Ordering::Relaxed),
        };
    }

    pub(crate) fn stats(&self) -> DataIoStats {
        DataIoStats {
            direct_opens: self.direct_opens.load(Ordering::Relaxed),
            direct_reads: self.direct_reads.load(Ordering::Relaxed),
            dontneed_reads: self.dontneed_reads.load(Ordering::Relaxed),
            write_dontneed_batches: self.write_batches.load(Ordering::Relaxed),
            fadvise_errors: self.fadvise_errors.load(Ordering::Relaxed),
            sequential_readers: self.sequential_readers.load(Ordering::Relaxed),
            random_readers: self.random_readers.load(Ordering::Relaxed),
            prefetches: self.prefetches.load(Ordering::Relaxed),
            direct_refused: self.refused.load(Ordering::Acquire),
            dio_align: self.align.load(Ordering::Acquire),
            dio_align_reported: self.align_reported.load(Ordering::Acquire),
            direct_write_opens: self.direct_write_opens.load(Ordering::Relaxed),
            direct_writes: self.direct_writes.load(Ordering::Relaxed),
            direct_write_unaligned: self.direct_write_unaligned.load(Ordering::Relaxed),
            direct_write_refused: self.write_refused.load(Ordering::Acquire),
            direct_write_refusal_warns: self.write_refusal_warns.load(Ordering::Relaxed),
            buffered_below_min: self.buffered_below_min.load(Ordering::Relaxed),
            buffered_direct_off: self.buffered_direct_off.load(Ordering::Relaxed),
            buffered_other: self.buffered_other.load(Ordering::Relaxed),
            direct_write_bytes: self.direct_write_bytes.load(Ordering::Relaxed),
            buffered_write_bytes: self.buffered_write_bytes.load(Ordering::Relaxed),
            write_size_hist: core::array::from_fn(|i| {
                self.write_size_hist
                    .get(i)
                    .map_or(0, |c| c.load(Ordering::Relaxed))
            }),
        }
    }

    /// The pool's direct I/O alignment, read once from the first direct descriptor: `max(reported, 4096)` of the
    /// memory and offset alignments of `STATX_DIOALIGN`, 4096 when the kernel does not report them. `Err(EINVAL)` above
    /// 4096: the bounce pages are 4096-aligned, so such a pool reads buffered (never a 512 assumption either way).
    fn check_alignment(&self, fd: BorrowedFd<'_>) -> Result<(), Errno> {
        let mut a = self.align.load(Ordering::Acquire);
        if a == 0 {
            let (got, reported) = match statx(fd, "", AtFlags::EMPTY_PATH, StatxFlags::DIOALIGN) {
                Ok(st)
                    if StatxFlags::from_bits_retain(st.stx_mask).contains(StatxFlags::DIOALIGN) =>
                {
                    (
                        st.stx_dio_mem_align.max(st.stx_dio_offset_align).max(4096),
                        true,
                    )
                }
                _ => (4096, false),
            };
            self.align_reported.store(reported, Ordering::Release);
            self.align.store(got, Ordering::Release);
            a = got;
        }
        if u64::from(a) > PAGE_U64 {
            return Err(Errno::INVAL);
        }
        Ok(())
    }

    /// Opens segment `path` beneath `root` `O_DIRECT` for a reader whose verified descriptor is `main`. `Ok(None)` when
    /// the filesystem refuses direct I/O: the pool is latched to buffered reads.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a missing or symlinked path or another file than `main`; `PF_IO`.
    pub(crate) fn open_direct(
        &self,
        root: BorrowedFd<'_>,
        path: &str,
        main: BorrowedFd<'_>,
    ) -> Result<Option<OwnedFd>, NvStxError> {
        if self.inject_refusal.swap(false, Ordering::AcqRel) {
            self.refuse(Errno::INVAL, "open (injected)");
            return Ok(None);
        }
        // SEAM-04 INV-PF-10: the same resolution beneath the verified pool root as the reader's own open
        let open = |noatime: OFlags| {
            openat2(
                root,
                path,
                OFlags::RDONLY | OFlags::DIRECT | OFlags::CLOEXEC | OFlags::NOFOLLOW | noatime,
                Mode::empty(),
                resolve(),
            )
        };
        let fd = match open(OFlags::NOATIME) {
            Err(Errno::PERM) => open(OFlags::empty()),
            r => r,
        };
        let fd = match fd {
            Ok(fd) => fd,
            Err(e) if refusal(e) => {
                self.refuse(e, "open");
                return Ok(None);
            }
            // operator order (19 November 2026): at the fd limit this one read is served buffered through the
            // descriptor it already holds; the pool is not latched and no client sees an error
            Err(e @ (Errno::MFILE | Errno::NFILE)) => {
                tracing::warn!(
                    errno = e.raw_os_error(),
                    "cp-014: the process is at its fd limit; this read is served buffered without its O_DIRECT descriptor"
                );
                return Ok(None);
            }
            Err(e) => return Err(open_err(e)),
        };
        let (a, b) = (
            fstat(main).map_err(|e| err(pf::PF_IO, e))?,
            fstat(&fd).map_err(|e| err(pf::PF_IO, e))?,
        );
        // SEAM-04 INV-PF-09: the direct descriptor reads the very file whose header the reader verified
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
            return Err(
                FormatError::OwnershipMismatch("segment replaced while it was opened").into(),
            );
        }
        if let Err(e) = self.check_alignment(fd.as_fd()) {
            self.refuse(e, "alignment");
            return Ok(None);
        }
        self.direct_opens.fetch_add(1, Ordering::Relaxed);
        Ok(Some(fd))
    }

    /// S6.27 c): opens segment `path` beneath `root` write-only `O_DIRECT` for the lane whose descriptor is `main`.
    /// `Ok(None)` when the filesystem refuses direct I/O (or its alignment is above 4096): the pool is latched to
    /// buffered writes.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for a missing or symlinked path or another file than `main`; `PF_IO`.
    pub(crate) fn open_direct_write(
        &self,
        root: BorrowedFd<'_>,
        path: &str,
        main: BorrowedFd<'_>,
    ) -> Result<Option<OwnedFd>, NvStxError> {
        // SEAM-04 INV-PF-10: the same resolution beneath the verified pool root as every segment open
        let fd = match openat2(
            root,
            path,
            OFlags::WRONLY | OFlags::DIRECT | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            resolve(),
        ) {
            Ok(fd) => fd,
            Err(e) if refusal(e) => {
                self.refuse_write(e, "open");
                return Ok(None);
            }
            Err(e) => return Err(open_err(e)),
        };
        let (a, b) = (
            fstat(main).map_err(|e| err(pf::PF_IO, e))?,
            fstat(&fd).map_err(|e| err(pf::PF_IO, e))?,
        );
        // SEAM-04 INV-PF-09: the direct descriptor writes the very segment the lane created, never another at its path
        if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
            return Err(
                FormatError::OwnershipMismatch("segment replaced while it was opened").into(),
            );
        }
        if let Err(e) = self.check_alignment(fd.as_fd()) {
            self.refuse_write(e, "alignment");
            return Ok(None);
        }
        self.direct_write_opens.fetch_add(1, Ordering::Relaxed);
        Ok(Some(fd))
    }
}

fn overflow() -> DirectFail {
    DirectFail::Failed(FormatError::LengthOverflow("offset").into())
}

/// Reads exactly `dst.len()` bytes at `file_off` from `fd`, an `O_DIRECT` descriptor: the aligned superset
/// `[floor(file_off, 4096), ceil(file_off + len, 4096))` in `preadv` chunks of up to 1 MiB into the thread's bounce
/// pages, copying only `[file_off, file_off + len)` out. A short read at the end of the file that still covers the span
/// is complete; one that does not is torn, as [`crate::lane::read_exact_at`] reports it.
///
/// # Errors
/// [`DirectFail::Refused`] for `EINVAL`/`EOPNOTSUPP` (the caller latches and reads buffered); otherwise `PF_IO`,
/// `PF_TORN_RECORD` or `PF_LENGTH_OVERFLOW`.
pub(crate) fn read_direct_exact(
    fd: BorrowedFd<'_>,
    dst: &mut [u8],
    file_off: u64,
) -> Result<(), DirectFail> {
    let len = u64::try_from(dst.len()).map_err(|_| overflow())?;
    if len == 0 {
        return Ok(());
    }
    let end = file_off.checked_add(len).ok_or_else(overflow)?;
    let aligned_end = end
        .checked_add(PAGE_U64.saturating_sub(1))
        .ok_or_else(overflow)?
        & PAGE_MASK;
    let chunk = u64::try_from(CHUNK_PAGES.saturating_mul(PAGE)).map_err(|_| overflow())?;
    BOUNCE.with(|bounce| {
        let mut bounce = bounce
            .try_borrow_mut()
            .map_err(|_| DirectFail::Failed(NvStxError::builder(pf::PF_IO).build()))?;
        let mut pos = file_off & PAGE_MASK;
        while pos < aligned_end {
            let want = aligned_end.saturating_sub(pos).min(chunk);
            let pages = usize::try_from(want.checked_div(PAGE_U64).ok_or_else(overflow)?)
                .map_err(|_| overflow())?;
            if bounce.len() < pages {
                bounce.resize(pages, Page([0; PAGE]));
            }
            let got = {
                let mut it = bounce.iter_mut().take(pages);
                let mut iov: [IoSliceMut<'_>; CHUNK_PAGES] = std::array::from_fn(|_| {
                    IoSliceMut::new(it.next().map(|p| &mut p.0[..]).unwrap_or_default())
                });
                let iov = iov.get_mut(..pages).ok_or_else(overflow)?;
                match preadv(fd, iov, pos) {
                    Ok(n) => n,
                    Err(e) if refusal(e) => return Err(DirectFail::Refused(e)),
                    Err(e) => return Err(DirectFail::Failed(err(pf::PF_IO, e))),
                }
            };
            let got_end = pos
                .checked_add(u64::try_from(got).map_err(|_| overflow())?)
                .ok_or_else(overflow)?;
            copy_span(
                bounce.get(..pages).unwrap_or(&[]),
                pos,
                got_end,
                file_off,
                end,
                dst,
            )?;
            if got_end >= end {
                return Ok(());
            }
            if got == 0 || got.checked_rem(PAGE) != Some(0) {
                // the file ends before the span the locator names: length evidence of an incomplete record
                return Err(DirectFail::Failed(
                    FormatError::Torn("segment ends inside the record").into(),
                ));
            }
            pos = got_end;
        }
        Ok(())
    })
}

/// Copies the part of `[file_off, end)` that bounce pages read from `[pos, got_end)` hold into `dst` (indexed from
/// `file_off`). Nothing else of the pages leaves them.
fn copy_span(
    pages: &[Page],
    pos: u64,
    got_end: u64,
    file_off: u64,
    end: u64,
    dst: &mut [u8],
) -> Result<(), DirectFail> {
    let mut page_start = pos;
    for page in pages {
        let page_end = page_start.saturating_add(PAGE_U64).min(got_end);
        let (lo, hi) = (page_start.max(file_off), page_end.min(end));
        if lo < hi {
            let at =
                |x: u64, base: u64| usize::try_from(x.saturating_sub(base)).map_err(|_| overflow());
            let src = page
                .0
                .get(at(lo, page_start)?..at(hi, page_start)?)
                .ok_or_else(overflow)?;
            dst.get_mut(at(lo, file_off)?..at(hi, file_off)?)
                .ok_or_else(overflow)?
                .copy_from_slice(src);
        }
        if page_end >= got_end {
            break;
        }
        page_start = page_end;
    }
    Ok(())
}

/// S6.27 c): writes the span `[prefix, parts.., tail..]` (`span` bytes in all) at `off` through `fd`, an `O_DIRECT`
/// descriptor: the bytes are copied, in chunks of up to 1 MiB, into the thread's bounce pages (4096-aligned, so every
/// iovec base and length is aligned with no unsafe) and written with `pwritev`, looping on short page-multiple writes.
/// The bytes written are exactly the span's, the buffered path's bytes. No allocation once the thread's pages have
/// grown to a chunk.
///
/// # Errors
/// The `pwritev` errno (`EINVAL`/`EOPNOTSUPP` is the filesystem's refusal: [`refusal`]). `EIO`, never a refusal, for
/// this function's own checks: a span that is not page-aligned ([`direct_aligned`]) or whose slices do not add up to
/// `span` (before any write), and a write that returns 0 or a part of a page.
pub(crate) fn write_direct_at(
    fd: BorrowedFd<'_>,
    prefix: &[u8],
    parts: &[&[u8]],
    tail: [&[u8]; 2],
    off: u64,
    span: u64,
) -> Result<(), Errno> {
    let total = core::iter::once(prefix)
        .chain(parts.iter().copied())
        .chain(tail)
        .try_fold(0u64, |n, s| n.checked_add(u64::try_from(s.len()).ok()?));
    if total != Some(span) || !direct_aligned(off, span) {
        return Err(Errno::IO);
    }
    let chunk = u64::try_from(CHUNK_PAGES.saturating_mul(PAGE)).map_err(|_| Errno::OVERFLOW)?;
    let mut src = core::iter::once(prefix)
        .chain(parts.iter().copied())
        .chain(tail);
    let mut cur: &[u8] = &[];
    BOUNCE.with(|bounce| {
        let mut bounce = bounce.try_borrow_mut().map_err(|_| Errno::BUSY)?;
        let mut done = 0u64;
        while done < span {
            let want = span.saturating_sub(done).min(chunk);
            let pages = usize::try_from(want.checked_div(PAGE_U64).ok_or(Errno::OVERFLOW)?)
                .map_err(|_| Errno::OVERFLOW)?;
            if bounce.len() < pages {
                bounce.resize(pages, Page([0; PAGE]));
            }
            fill_pages(
                bounce.get_mut(..pages).ok_or(Errno::IO)?,
                &mut src,
                &mut cur,
            )?;
            let at = off.checked_add(done).ok_or(Errno::OVERFLOW)?;
            write_pages(fd, bounce.get(..pages).ok_or(Errno::IO)?, at)?;
            done = done.saturating_add(want);
        }
        // every slice went out, and nothing was left over
        if !cur.is_empty() || src.any(|s| !s.is_empty()) {
            return Err(Errno::IO);
        }
        Ok(())
    })
}

/// Fills `pages` from the slices `src` yields (`cur`: the rest of the slice being copied).
fn fill_pages<'a>(
    pages: &mut [Page],
    src: &mut impl Iterator<Item = &'a [u8]>,
    cur: &mut &'a [u8],
) -> Result<(), Errno> {
    for page in pages {
        let mut at = 0usize;
        while at < PAGE {
            if cur.is_empty() {
                // the span's slices ended inside a page: their lengths disagree with the span
                *cur = src.next().ok_or(Errno::IO)?;
                continue;
            }
            let n = cur.len().min(PAGE.saturating_sub(at));
            let end = at.saturating_add(n);
            page.0
                .get_mut(at..end)
                .ok_or(Errno::IO)?
                .copy_from_slice(cur.get(..n).ok_or(Errno::IO)?);
            *cur = cur.get(n..).unwrap_or(&[]);
            at = end;
        }
    }
    Ok(())
}

/// Writes whole `pages` at `off` with `pwritev`, resuming after a short write of whole pages.
fn write_pages(fd: BorrowedFd<'_>, pages: &[Page], mut off: u64) -> Result<(), Errno> {
    let mut from = 0usize;
    while from < pages.len() {
        let rest = pages.get(from..).ok_or(Errno::IO)?;
        let mut it = rest.iter();
        let iov: [IoSlice<'_>; CHUNK_PAGES] =
            std::array::from_fn(|_| IoSlice::new(it.next().map(|p| &p.0[..]).unwrap_or_default()));
        let n = pwritev(fd, iov.get(..rest.len()).ok_or(Errno::IO)?, off)?;
        if n == 0 || n.checked_rem(PAGE) != Some(0) {
            return Err(Errno::IO);
        }
        from = from.saturating_add(n.checked_div(PAGE).ok_or(Errno::IO)?);
        off = off
            .checked_add(u64::try_from(n).map_err(|_| Errno::OVERFLOW)?)
            .ok_or(Errno::OVERFLOW)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::cast_possible_truncation
    )]
    use super::*;
    use std::io::Write;

    /// Beside the test binary (the build's target dir, a real disk; `/tmp` may be a tmpfs without `O_DIRECT`).
    fn scratch(tag: &str) -> std::path::PathBuf {
        let exe = std::env::current_exe().unwrap();
        let d = exe
            .parent()
            .unwrap()
            .join(format!("cp014-dio-{}-{tag}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn bytes(len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| (i.wrapping_mul(131) % 251) as u8)
            .collect()
    }

    /// A file of `len` bytes and its `O_DIRECT` descriptor. A filesystem that refuses `O_DIRECT` is a harness
    /// failure here (never a pass): the store's fallback has its own injected-refusal test.
    fn direct_file(tag: &str, len: usize) -> (std::path::PathBuf, OwnedFd, Vec<u8>) {
        let d = scratch(tag);
        let p = d.join("f");
        let data = bytes(len);
        let mut f = std::fs::File::create(&p).unwrap();
        f.write_all(&data).unwrap();
        f.sync_all().unwrap();
        let fd = rustix::fs::open(
            p.as_path(),
            OFlags::RDONLY | OFlags::DIRECT | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .unwrap_or_else(|e| panic!("harness: no O_DIRECT on {}: {e}", d.display()));
        (d, fd, data)
    }

    fn read(fd: &OwnedFd, off: u64, len: usize) -> Result<Vec<u8>, NvStxError> {
        let mut out = vec![0u8; len];
        match read_direct_exact(fd.as_fd(), &mut out, off) {
            Ok(()) => Ok(out),
            Err(DirectFail::Failed(e)) => Err(e),
            Err(DirectFail::Refused(e)) => panic!("harness: O_DIRECT read refused here ({e:?})"),
        }
    }

    /// Unaligned starts and lengths, a multi-chunk read over 1 MiB, and a superset past an unaligned EOF that still
    /// covers the span: byte-exact. A span past EOF is torn, as `read_exact_at` reports it.
    #[test]
    fn direct_reads_are_byte_exact_and_a_span_past_eof_is_torn() {
        let len = (3 << 20) + 10_001;
        let (d, fd, data) = direct_file("exact", len);
        for (off, n) in [
            (0usize, 4096usize),
            (1, 5000),
            (4095, 70_000),
            (12_345, (2 << 20) + 777),
            (0, len),
            (len - 9_000, 9_000),
            (len - 1, 1),
        ] {
            assert_eq!(
                read(&fd, off as u64, n).unwrap(),
                data[off..off + n],
                "{off}+{n}"
            );
        }
        let torn = read(&fd, (len - 100) as u64, 200).unwrap_err();
        assert_eq!(torn.code(), pf::PF_TORN_RECORD);
        let _ = std::fs::remove_dir_all(d);
    }

    #[test]
    fn the_read_mode_words_round_trip_and_nothing_else_parses() {
        for m in ReadMode::ALL {
            assert_eq!(ReadMode::parse(m.as_str()), Some(m));
        }
        for w in ["", "Buffered", "DIRECT", "mmap", "dont-need"] {
            assert_eq!(ReadMode::parse(w), None, "{w}");
        }
        // Rob, 13 Nov 2026: GETs through the page cache, large PUT records O_DIRECT
        assert_eq!(DataIo::default().read_mode, ReadMode::Buffered);
        assert!(DataIo::default().write_direct);
        assert!(DataIo::default().write_dontneed);
        assert_eq!(DataIo::default().direct_min_bytes, 1 << 20);
    }

    /// q121 (XO order of 13 November 2026): `data_read_advice` defaults by architecture, `sequential` on aarch64 and
    /// `none` elsewhere; its words parse exactly.
    #[test]
    fn the_read_advice_defaults_by_architecture_and_parses_exactly() {
        let want = if cfg!(target_arch = "aarch64") {
            ReadAdvice::Sequential
        } else {
            ReadAdvice::None
        };
        assert_eq!(DataIo::default().read_advice, want);
        assert_eq!(ReadAdvice::platform_default(), want);
        for a in ReadAdvice::ALL {
            assert_eq!(ReadAdvice::parse(a.as_str()), Some(a));
        }
        assert_eq!(
            ReadAdvice::parse("sequential"),
            Some(ReadAdvice::Sequential)
        );
        assert_eq!(ReadAdvice::parse("none"), Some(ReadAdvice::None));
        assert_eq!(ReadAdvice::parse("random"), Some(ReadAdvice::Random));
        for w in ["", "Sequential", "SEQUENTIAL", "Random", "noreuse", "seq"] {
            assert_eq!(ReadAdvice::parse(w), None, "{w}");
        }
    }

    #[test]
    fn below_the_threshold_and_on_a_latched_pool_a_read_is_buffered() {
        let io = PoolIo::new(
            DataIo {
                read_mode: ReadMode::Direct,
                write_dontneed: false,
                direct_min_bytes: 8192,
                write_direct: false,
                zero_ahead: true,
                read_advice: ReadAdvice::None,
                random_below_bytes: 0,
                read_prefetch_bytes: 0,
            },
            [0xD1; 16],
        );
        assert_eq!(io.mode_for(8191), ReadMode::Buffered);
        assert_eq!(io.mode_for(8192), ReadMode::Direct);
        io.refuse(Errno::INVAL, "test");
        assert_eq!(io.mode_for(1 << 20), ReadMode::Buffered);
        assert!(io.stats().direct_refused);
    }

    /// S6.18 L2 size gate: a record span below `random_below_bytes` takes `RANDOM` whatever the pool's advice; at or
    /// above it the pool's advice applies (none advises nothing); 0 turns the gate off; `direct` never advises. The
    /// oracle is each call's expected advice, counted by kind (the kernel's own file mode is not visible to a test).
    #[test]
    fn small_records_take_random_and_large_ones_keep_the_pool_advice() {
        let path = std::env::temp_dir().join(format!("nvstx-cp014-gate-{}", std::process::id()));
        let file = std::fs::File::create(&path).unwrap();
        let io = |read_advice, random_below_bytes, read_mode| {
            PoolIo::new(
                DataIo {
                    read_mode,
                    random_below_bytes,
                    read_advice,
                    ..DataIo::default()
                },
                [0xD2; 16],
            )
        };
        let mib = 1u64 << 20;
        let (seq, none, rand) = (ReadAdvice::Sequential, ReadAdvice::None, ReadAdvice::Random);
        let (buf, dn, direct) = (ReadMode::Buffered, ReadMode::DontNeed, ReadMode::Direct);
        for (advice, gate, mode, span, want_rand, want_seq) in [
            (seq, mib, buf, 69_632, 1, 0),
            (seq, mib, buf, mib - 1, 1, 0),
            (seq, mib, buf, mib, 0, 1),
            (seq, mib, buf, 4 * mib, 0, 1),
            (none, mib, buf, 69_632, 1, 0),
            (none, mib, buf, 4 * mib, 0, 0),
            (seq, 0, buf, 69_632, 0, 1),
            (none, 0, buf, 69_632, 0, 0),
            (rand, mib, buf, 4 * mib, 1, 0),
            (seq, mib, dn, 69_632, 1, 0),
            (seq, mib, direct, 69_632, 0, 0),
        ] {
            let p = io(advice, gate, mode);
            p.advise_reader(file.as_fd(), span);
            let s = p.stats();
            assert_eq!(
                (s.random_readers, s.sequential_readers, s.fadvise_errors),
                (want_rand, want_seq, 0),
                "{advice:?} gate {gate} {mode:?} span {span}"
            );
        }
        assert_eq!(DataIo::default().random_below_bytes, 1 << 20);
        drop(file);
        let _ = std::fs::remove_file(path);
    }

    /// S6.27 read depth: a record's first window prefetches from its own start to `ahead` past its end; each later
    /// window in order prefetches only the next window's worth past where the previous one reached, so a sequential
    /// GET covers its record and `ahead` beyond it with no hole and no repeat. The oracle is the arithmetic by hand.
    #[test]
    fn prefetch_ranges_cover_a_sequential_read_without_holes_or_repeats() {
        let (mib, ahead) = (1u64 << 20, 4u64 << 20);
        let rec = 8192u64;
        assert_eq!(
            prefetch_range(rec, 0, mib, ahead),
            Some((rec, rec + mib + ahead))
        );
        let mut reached = rec + mib + ahead;
        for w in 1..4u64 {
            let (from, to) = prefetch_range(rec, w * mib, mib, ahead).unwrap();
            assert_eq!(
                (from, to),
                (reached, rec + (w + 1) * mib + ahead),
                "window {w}"
            );
            reached = to;
        }
        // a window longer than `ahead` prefetches from its own end
        assert_eq!(
            prefetch_range(0, mib, mib, 4096),
            Some((2 * mib, 2 * mib + 4096))
        );
        assert_eq!(prefetch_range(rec, mib, mib, 0), None);
        assert_eq!(prefetch_range(u64::MAX - 1, 0, mib, ahead), None);
        assert_eq!(
            platform_read_prefetch_bytes(),
            DataIo::default().read_prefetch_bytes
        );
    }
}
