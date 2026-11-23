//! One write lane of one segment, and verified range reads (SEAM-04 §3.7, §3.15, §3.17; D36 WP-D0-15 slice S4a).
//!
//! The synchronous core that the OD-PF-05 worker pool and the `EncodedStore` impl (slice S4b) drive, and that S5's
//! `pool-bench` measures against `fio` stage A.
//!
//! - [`Lane::create`] resolves `a/<aa>/<allocation>/s/<ss>/<segment>.seg` with `openat2` beneath the verified pool root
//!   (RESOLVE_BENEATH | NO_XDEV | NO_SYMLINKS | NO_MAGICLINKS). The allocation directory must already exist: it is
//!   created with its `ALLOC.desc` by allocation creation (§3.6), never by a lane. The segment header is made durable
//!   before any record (`fdatasync`, then `fsync` of every directory that gained an entry; §3.15 step 6).
//! - [`Lane::append`] encodes and checks the whole batch first, with no I/O. It then writes each span with
//!   `pwritev([prefix, payload, padding, trailer])` from the caller's payload buffer (no copy), and issues one
//!   `fdatasync` for the batch. Receipts are emitted only after that sync succeeds (§3.15 steps 5 and 7). Any write or
//!   sync failure poisons the lane: no receipt, every later append refused, `fdatasync` never retried (step 8).
//! - [`SegmentReader::read_range`] checks the segment owner on open, then for each read: the locator against the
//!   segment, the prefix CRC against the locator, and the record's identity. It reads only the check blocks covering
//!   the range, verifies them, and copies the range out. A full read also checks the trailer and the payload CRC.
//!   Bytes that fail are never returned (§3.17).
//! - [`SegmentReader::read_window`] (SEAM-04 0.12 §3.17 step 4, D36 X5-c4) makes the same checks, reads the range's
//!   covering block window straight into the caller's buffer, verifies it in place, and returns the window with its
//!   CRCs copied from the decoded, prefix-CRC-protected block table (INV-PF-50). A window longer than
//!   `MAX_READ_WINDOW` or the buffer is refused before the payload is read.
//!
//! In steady state neither path allocates: the prefix, block table, pending list, receipts and read buffers are
//! reused scratch (D36: allocation-free body path; proven with the CT-WS-56 counting allocator in
//! `tests/lane_alloc.rs`).
//!
//! Not here (D36 S4a dependency table): the `StoreScope` capability check and the SEAM-04 `DurabilityReceipt` (S4b,
//! with the SEAM-09 buffer traits), the OD-PF-15 group-commit window and the worker pool (S4b), sealing and recovery
//! (S8). Preallocation is written zeros ahead of the records ([`crate::zero_ahead`], D36). Payload buffers are in-process `&[u8]` borrows, which nothing can mutate during the call. A
//! buffer that another process or a remote peer can write (SEAM-09) is copied into a store-owned buffer first
//! (§3.15 step 2) when S4b admits one.

use std::io::IoSlice;
use std::os::fd::{AsFd, BorrowedFd, OwnedFd};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock};

use nv_stx_encoded_store::store::{
    MAX_READ_WINDOW, MAX_VERIFIED_BLOCKS, StoredRange, VerifiedBlocks, WriteIo,
};
use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::FormatError;
use nv_stx_format::crc32c::crc32c_append;
use nv_stx_format::crc32c::{crc32c, crc32c_of_blocks};
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::record::RECORD_MAGIC;
use nv_stx_format::record::{
    CHECKSUM_CRC32C_BLOCKED, DecodeOptions, DecodedPrefix, RecordHeaderV1, RecordKind,
    ReprRegistry, TRAILER_LEN, block_crcs, block_crcs_into, decode_record_prefix_into,
    encode_record_prefix, encode_record_prefix_into, encode_trailer, n_blocks, span_len,
    verify_blocks, verify_payload, verify_trailer,
};
use nv_stx_format::segment::{
    SEG_REQ_RECYCLED, SealBlockV1, SealIndexEntry, SegmentHeaderV1, decode_seal_block,
    decode_seal_index, decode_segment_header, encode_seal_block, encode_seal_index,
    encode_segment_header, first_record_offset, verify_seal,
};
use nv_stx_types::repr::{CHUNKING_RAW_FRAMING as CHUNKING_RAW, COMPRESSION_NONE, ENCRYPTION_NONE};
use rustix::fs::{
    AtFlags, Mode, OFlags, ResolveFlags, fdatasync, fstat, fsync, ftruncate, mkdirat, openat2,
    unlinkat,
};
use rustix::io::{Errno, pread, pwritev};

use crate::data_io::{
    DirectFail, PoolIo, ReadMode, WriteWay, direct_aligned, read_direct_exact, refusal,
    write_direct_at,
};
use crate::zero_ahead::{WriteLoad, ZeroAhead, ZeroProgress, wants_zeros};

/// The segment header block (§3.7).
const SEGMENT_HEADER_LEN: usize = 4096;
/// The largest record prefix: 8 KiB of header and TLVs (`MAX_TOTAL_HEADER_LEN`) plus one 4-byte block CRC per
/// 4 KiB block (the minimum `check_block_size`) of a 16 MiB payload (`MAX_RECORD_PAYLOAD`), padded to 8:
/// 8192 + 16384 + 8 (`max_prefix_len_matches_the_codec_bounds` checks it).
pub const MAX_PREFIX_LEN: usize = 24_584;
/// Zero padding source between a payload and its trailer; padding is below the record alignment (≤ 64 KiB, §3.22).
static ZEROS: [u8; 65_536] = [0; 65_536];

pub(crate) fn resolve() -> ResolveFlags {
    ResolveFlags::BENEATH
        | ResolveFlags::NO_XDEV
        | ResolveFlags::NO_SYMLINKS
        | ResolveFlags::NO_MAGICLINKS
}

pub(crate) fn err(code: nv_stx_errors::ErrorCode, e: Errno) -> NvStxError {
    NvStxError::builder(code).source(e).build()
}

/// A failed `openat2` beneath the pool root. A missing allocation directory, a symlink or a mount crossing is an
/// isolation alarm (`PF_OWNERSHIP_MISMATCH`), never followed or created; any other failure is [`fd_err`]'s.
pub(crate) fn open_err(e: Errno) -> NvStxError {
    match e {
        Errno::NOENT | Errno::LOOP | Errno::XDEV | Errno::NOTDIR => {
            err(pf::PF_OWNERSHIP_MISMATCH, e)
        }
        e => fd_err(e),
    }
}

/// A failed call that takes a file descriptor (an open, a `dup`, a directory read's own open): at the process's or the
/// system's fd limit a plain `ERR_INTERNAL` carrying the errno ([`is_fd_limit`]), otherwise `PF_IO`. An fd limit is
/// never the device's, so no drive latches failed on it (`PF_IO` is device-class, arm main red, 19 November 2026), and
/// never a throttle a client sees (operator order, 19 November 2026: no `SlowDown`, no backoff hint): the store
/// releases its idle descriptors and retries inside the call ([`crate::store::XfsStore`]), and what still fails is an
/// internal error, logged with the fd count.
pub(crate) fn fd_err(e: Errno) -> NvStxError {
    match e {
        Errno::MFILE | Errno::NFILE => err(nv_stx_errors::err::ERR_INTERNAL, e),
        e => err(pf::PF_IO, e),
    }
}

/// Whether `e` is [`fd_err`]'s fd-limit answer: `ERR_INTERNAL` whose source is `EMFILE` or `ENFILE`.
pub(crate) fn is_fd_limit(e: &NvStxError) -> bool {
    e.code() == nv_stx_errors::err::ERR_INTERNAL
        && std::error::Error::source(e)
            .and_then(|s| s.downcast_ref::<Errno>())
            .is_some_and(|n| matches!(*n, Errno::MFILE | Errno::NFILE))
}

pub(crate) fn hex(id: &[u8; 16]) -> String {
    id.iter().map(|b| format!("{b:02x}")).collect()
}

/// `a/<aa>/<allocation-hex>`: opaque hex IDs only (§3.4).
pub fn allocation_dir(allocation: &[u8; 16]) -> String {
    let [aa, ..] = *allocation;
    format!("a/{aa:02x}/{}", hex(allocation))
}

/// Reads and decodes an allocation's `ALLOC.desc` (§3.6) beneath the verified pool root.
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing allocation or descriptor, or a symlinked or cross-mount path; the codec's
/// errors for an image that is not a valid v1 descriptor; `PF_IO`.
pub(crate) fn read_allocation_descriptor(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
) -> Result<nv_stx_format::desc::AllocationDescriptorV1, NvStxError> {
    let path = format!("{}/ALLOC.desc", allocation_dir(allocation));
    // SEAM-04 INV-PF-10: resolved beneath the verified root, never through a symlink or another mount
    let fd = openat2(
        pool_root,
        path.as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    )
    .map_err(open_err)?;
    let mut image = vec![0u8; nv_stx_format::desc::IMAGE_LEN];
    read_exact_at(fd.as_fd(), &mut image, 0)?;
    Ok(nv_stx_format::desc::decode_allocation_descriptor(
        &image,
        DecodeOptions::default(),
    )?)
}

/// `a/<aa>/<allocation-hex>/s/<ss>/<segment-hex>.seg` (§3.4).
pub fn segment_path(allocation: &[u8; 16], segment: &[u8; 16]) -> String {
    let [ss, ..] = *segment;
    format!(
        "{}/s/{ss:02x}/{}.seg",
        allocation_dir(allocation),
        hex(segment)
    )
}

pub(crate) fn open_dir(parent: BorrowedFd<'_>, path: &str) -> Result<OwnedFd, NvStxError> {
    // SEAM-04 INV-PF-10: every path resolves beneath the verified root, never through a symlink or another mount
    openat2(
        parent,
        path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    )
    .map_err(open_err)
}

/// Opens `name` under `parent`, creating it (0700) if absent. Returns whether this call created it.
pub(crate) fn ensure_dir(parent: &OwnedFd, name: &str) -> Result<(OwnedFd, bool), NvStxError> {
    let created = match mkdirat(parent, name, Mode::RWXU) {
        Ok(()) => true,
        Err(Errno::EXIST) => false,
        Err(e) => return Err(err(pf::PF_IO, e)),
    };
    Ok((open_dir(parent.as_fd(), name)?, created))
}

pub(crate) fn write_all_at(fd: BorrowedFd<'_>, mut buf: &[u8], mut off: u64) -> Result<(), Errno> {
    while !buf.is_empty() {
        let n = rustix::io::pwrite(fd, buf, off)?;
        if n == 0 {
            return Err(Errno::IO);
        }
        buf = buf.get(n..).unwrap_or(&[]);
        off = off
            .checked_add(u64::try_from(n).map_err(|_| Errno::OVERFLOW)?)
            .ok_or(Errno::OVERFLOW)?;
    }
    Ok(())
}

/// The slices one [`write_gather_at`] call hands `pwritev` (a 4 MiB record of 60 KiB windows is about 70 parts plus
/// prefix, padding and trailer: one call; the kernel's `IOV_MAX` is 1,024).
const GATHER_IOV: usize = 128;

/// S6.27: [`write_parts_at`] for a payload in parts: `[prefix, parts.., padding, trailer]` back to back at `off`, at most
/// [`GATHER_IOV`] slices a call, looping on short `pwritev` returns. No allocation: the slices live on the stack.
fn write_gather_at(
    fd: BorrowedFd<'_>,
    prefix: &[u8],
    parts: &[&[u8]],
    tail: [&[u8]; 2],
    mut off: u64,
) -> Result<(), Errno> {
    let all = || {
        core::iter::once(prefix)
            .chain(parts.iter().copied())
            .chain(tail)
    };
    let total = all().map(<[u8]>::len).fold(0usize, usize::saturating_add);
    let mut done = 0usize;
    while done < total {
        let mut slices: [IoSlice<'_>; GATHER_IOV] = core::array::from_fn(|_| IoSlice::new(&[]));
        let mut k = 0usize;
        let mut skip = done;
        for p in all() {
            if k >= GATHER_IOV {
                break;
            }
            if skip >= p.len() {
                skip = skip.saturating_sub(p.len());
                continue;
            }
            if let Some(slot) = slices.get_mut(k) {
                *slot = IoSlice::new(p.get(skip..).unwrap_or(&[]));
            }
            skip = 0;
            k = k.saturating_add(1);
        }
        let n = pwritev(fd, slices.get(..k).unwrap_or(&[]), off)?;
        if n == 0 {
            return Err(Errno::IO);
        }
        done = done.saturating_add(n);
        off = off
            .checked_add(u64::try_from(n).map_err(|_| Errno::OVERFLOW)?)
            .ok_or(Errno::OVERFLOW)?;
    }
    Ok(())
}

/// Writes the parts back to back at `off`, looping on short `pwritev` returns. No allocation: the slices live on the
/// stack.
fn write_parts_at(fd: BorrowedFd<'_>, parts: &[&[u8]; 4], mut off: u64) -> Result<(), Errno> {
    let total = parts
        .iter()
        .map(|p| p.len())
        .fold(0usize, usize::saturating_add);
    let mut done = 0usize;
    while done < total {
        let mut slices = [
            IoSlice::new(&[]),
            IoSlice::new(&[]),
            IoSlice::new(&[]),
            IoSlice::new(&[]),
        ];
        let mut k = 0usize;
        let mut skip = done;
        for p in parts {
            if skip >= p.len() {
                skip = skip.saturating_sub(p.len());
                continue;
            }
            if let Some(slot) = slices.get_mut(k) {
                *slot = IoSlice::new(p.get(skip..).unwrap_or(&[]));
            }
            skip = 0;
            k = k.saturating_add(1);
        }
        let n = pwritev(fd, slices.get(..k).unwrap_or(&[]), off)?;
        if n == 0 {
            return Err(Errno::IO);
        }
        done = done.saturating_add(n);
        off = off
            .checked_add(u64::try_from(n).map_err(|_| Errno::OVERFLOW)?)
            .ok_or(Errno::OVERFLOW)?;
    }
    Ok(())
}

pub(crate) fn read_exact_at(
    fd: BorrowedFd<'_>,
    mut buf: &mut [u8],
    mut off: u64,
) -> Result<(), NvStxError> {
    while !buf.is_empty() {
        let n = pread(fd, &mut *buf, off).map_err(|e| err(pf::PF_IO, e))?;
        if n == 0 {
            // the file ends before the span the locator names: length evidence of an incomplete record
            return Err(FormatError::Torn("segment ends inside the record").into());
        }
        buf = buf.get_mut(n..).unwrap_or(&mut []);
        off = off
            .checked_add(u64::try_from(n).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
    }
    Ok(())
}

fn overflow() -> NvStxError {
    FormatError::LengthOverflow("offset").into()
}

fn mismatch(why: &'static str) -> NvStxError {
    FormatError::OwnershipMismatch(why).into()
}

/// One record of a batch: the caller's header (its identity, kind, codes, TLVs and lengths) and its stored payload.
/// The lane sets the physical fields (`record_sequence`, `segment_generation`, `check_block_size`, `stored_length`)
/// and refuses a record whose owner fields differ from the segment's.
pub struct RecordWrite<'a> {
    pub header: RecordHeaderV1,
    pub payload: &'a [u8],
}

/// S6.27 (the PUT copy-cut): one record of a [`Lane::write_gathered`] batch, its stored payload in `parts` (the
/// concatenation, in order). The same span as a [`RecordWrite`] of the joined payload: the same prefix, block table,
/// padding and trailer, written with one `pwritev` over the parts as they are, never joined.
pub struct GatherRecord<'a> {
    pub header: RecordHeaderV1,
    pub parts: &'a [&'a [u8]],
}

/// A batch record of either form: its header, mutable for the lane's physical fields, and its payload in parts (one
/// part for a [`RecordWrite`]).
trait LaneRecord {
    fn split(&mut self) -> (&mut RecordHeaderV1, &[&[u8]]);
    fn parts(&self) -> &[&[u8]];
}

impl LaneRecord for RecordWrite<'_> {
    fn split(&mut self) -> (&mut RecordHeaderV1, &[&[u8]]) {
        (&mut self.header, core::slice::from_ref(&self.payload))
    }

    fn parts(&self) -> &[&[u8]] {
        core::slice::from_ref(&self.payload)
    }
}

impl LaneRecord for GatherRecord<'_> {
    fn split(&mut self) -> (&mut RecordHeaderV1, &[&[u8]]) {
        (&mut self.header, self.parts)
    }

    fn parts(&self) -> &[&[u8]] {
        self.parts
    }
}

/// The payload length of `parts`, checked.
fn parts_len(parts: &[&[u8]]) -> Option<usize> {
    parts.iter().try_fold(0usize, |n, p| n.checked_add(p.len()))
}

/// [`block_crcs_into`] over a payload in parts: the CRC-32C of each `check_block_size` block of the joined payload, the
/// last one possibly short. One part is exactly `block_crcs_into`; a block that spans parts is continued across them
/// ([`crc32c_append`]), so the table equals the joined payload's.
fn block_crcs_parts_into(
    parts: &[&[u8]],
    check_block_size: u32,
    out: &mut Vec<u32>,
) -> Result<(), FormatError> {
    if let [one] = parts {
        return block_crcs_into(one, check_block_size, out);
    }
    let b = usize::try_from(check_block_size).map_err(|_| FormatError::LengthOverflow("block"))?;
    if b == 0 {
        // the same refusal as the one-part form
        return block_crcs_into(&[], check_block_size, out);
    }
    out.clear();
    let (mut crc, mut fill) = (0u32, 0usize);
    for part in parts {
        let mut p: &[u8] = part;
        while !p.is_empty() {
            let take = b.saturating_sub(fill).min(p.len());
            let (head, rest) = p.split_at(take);
            crc = crc32c_append(crc, head);
            fill = fill.saturating_add(take);
            p = rest;
            if fill == b {
                out.push(crc);
                (crc, fill) = (0, 0);
            }
        }
    }
    if fill > 0 {
        out.push(crc);
    }
    Ok(())
}

/// What CP-014 knows when a record is durable: the PF-local fields of SEAM-04 §3.16. The SEAM-04 `DurabilityReceipt`
/// (with node, flush profile, provider digest and scope capability) is assembled from it in slice S4b.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LaneReceipt {
    pub record_id: [u8; 16],
    pub record_sequence: u64,
    pub locator: RecordLocatorV1,
    pub logical_length: u64,
    pub stored_length: u64,
    pub prefix_crc32c: u32,
    pub payload_crc32c: u32,
    /// The lane's successful `fdatasync` count that made this record durable.
    pub sync_seq: u64,
}

#[derive(Clone, Copy)]
struct Pending {
    prefix_start: usize,
    prefix_len: usize,
    offset: u64,
    span: u64,
    trailer: [u8; TRAILER_LEN],
    receipt: LaneReceipt,
}

/// A lane's group commit (§3.15 step 5). Writers append under the lane's lock ([`Lane::write`]) and then wait here,
/// without it, for an `fdatasync` that covers their records ([`LaneSync::wait_durable`]): one writer runs the sync
/// and every writer whose spans were written before that sync started shares it. The window closes as soon as the
/// previous sync returns (no added wait at one writer; OD-PF-15's ≤ 2 ms bound holds at once), and the records
/// written during a sync go out together in the next.
pub struct LaneSync {
    state: Mutex<SyncState>,
    done: Condvar,
    /// The segment's pool, for the fault points armed on it.
    #[cfg(feature = "failpoints")]
    pool: [u8; 16],
}

struct SyncState {
    /// A descriptor of the segment (a duplicate of the lane's), so a sync runs while other writers append.
    fd: Arc<OwnedFd>,
    /// `completed_len`: the end of the contiguous run of written spans (writes run one at a time under the lane's
    /// lock, so every byte below it has been written).
    written: u64,
    synced: u64,
    seq: u64,
    syncing: bool,
    failed: bool,
}

impl LaneSync {
    fn new(
        fd: OwnedFd,
        first: u64,
        #[cfg_attr(not(feature = "failpoints"), allow(unused_variables))] pool: [u8; 16],
    ) -> Self {
        LaneSync {
            #[cfg(feature = "failpoints")]
            pool,
            state: Mutex::new(SyncState {
                fd: Arc::new(fd),
                written: first,
                synced: first,
                seq: 0,
                syncing: false,
                failed: false,
            }),
            done: Condvar::new(),
        }
    }

    fn lock(&self) -> Result<MutexGuard<'_, SyncState>, NvStxError> {
        // a panic while the state was held: fail closed, never issue a receipt from unknown state
        self.state
            .lock()
            .map_err(|_| NvStxError::builder(pf::PF_FLUSH_FAILED).build())
    }

    /// Bytes from the segment start that a successful `fdatasync` covers.
    fn synced(&self) -> u64 {
        self.state.lock().map_or(0, |s| s.synced)
    }

    /// Whether a write or sync of the lane failed (a poisoned lane, fail closed on an unreadable state).
    fn failed(&self) -> bool {
        self.state.lock().map_or(true, |s| s.failed)
    }

    /// Records the end of a span run whose writes returned.
    fn wrote(&self, end: u64) -> Result<(), NvStxError> {
        let mut s = self.lock()?;
        s.written = s.written.max(end);
        Ok(())
    }

    /// The lane failed: no later sync and no later receipt (§3.15 step 8). Every waiter is woken and refused.
    fn fail(&self) {
        if let Ok(mut s) = self.state.lock() {
            s.failed = true;
        }
        self.done.notify_all();
    }

    /// Waits until a successful `fdatasync` covers every byte from the segment start to `end`, running the sync itself
    /// when none is in flight, and returns that sync's `sync_seq`.
    ///
    /// # Errors
    /// `PF_FLUSH_FAILED` once any write or sync of the lane failed, including a sync that would have covered `end`:
    /// every writer it covered is refused, and `fdatasync` is never retried to manufacture success.
    pub fn wait_durable(&self, end: u64) -> Result<u64, NvStxError> {
        let flush_failed = || NvStxError::builder(pf::PF_FLUSH_FAILED).build();
        let mut s = self.lock()?;
        loop {
            // SEAM-04 INV-PF-12: after a failure the lane issues no receipt, for the records written before it too
            if s.failed {
                return Err(flush_failed());
            }
            // SEAM-04 INV-PF-11: durable only below a synced length sampled before its sync started
            // SEAM-04 INV-PF-43: that sync covers every byte from the segment start to the record's end
            if s.synced >= end {
                return Ok(s.seq);
            }
            if s.syncing {
                s = self.done.wait(s).map_err(|_| flush_failed())?;
                continue;
            }
            s.syncing = true;
            let target = s.written;
            let fd = Arc::clone(&s.fd);
            drop(s);
            let r = self.fdatasync(&fd);
            s = self.lock()?;
            s.syncing = false;
            match r {
                Ok(()) => {
                    s.synced = s.synced.max(target);
                    s.seq = s.seq.saturating_add(1);
                }
                Err(_) => s.failed = true,
            }
            self.done.notify_all();
        }
    }

    /// S6.29 `data_write_dontneed`: advises `DONTNEED` over `[start, end)` of the segment, a span a successful
    /// [`LaneSync::wait_durable`] already covers (so its pages are clean). Advisory: the caller ignores the error.
    ///
    /// # Errors
    /// The `posix_fadvise` errno.
    pub fn advise_dontneed(&self, start: u64, end: u64) -> Result<(), Errno> {
        let fd = self
            .state
            .lock()
            .map(|s| Arc::clone(&s.fd))
            .map_err(|_| Errno::IO)?;
        match std::num::NonZeroU64::new(end.saturating_sub(start)) {
            Some(len) => rustix::fs::fadvise(&*fd, start, Some(len), rustix::fs::Advice::DontNeed),
            None => Ok(()),
        }
    }

    /// The shared sync; in a `failpoints` build an armed `pf.lane.fdatasync` fails it (`EIO`) without running it.
    fn fdatasync(&self, fd: &OwnedFd) -> Result<(), Errno> {
        #[cfg(feature = "failpoints")]
        if crate::failpoints::hit(&self.pool, crate::failpoints::Failpoint::Fdatasync) {
            return Err(Errno::IO);
        }
        fdatasync(fd)
    }

    /// Test hook: the next `fdatasync` fails (`EINVAL`: `/dev/null` has no sync), as a device failure would.
    #[cfg(test)]
    fn break_sync(&self) {
        let null = std::fs::File::open("/dev/null").expect("/dev/null");
        if let Ok(mut s) = self.state.lock() {
            s.fd = Arc::new(OwnedFd::from(null));
        }
    }
}

/// One open, writable segment of one allocation (single writer: `&mut self`; the sync is shared, [`LaneSync`]).
pub struct Lane {
    seg: OwnedFd,
    header: SegmentHeaderV1,
    /// End of the last written span (`LaneSync::written`); a sync brings the synced length up to it.
    end: u64,
    sync: Arc<LaneSync>,
    next_sequence: u64,
    poisoned: bool,
    /// (WP-D0-13 task 6) Ended by a dead-segment reclaim: every later append refuses before any I/O.
    closed: bool,
    one_prefix: Vec<u8>,
    prefixes: Vec<u8>,
    crcs: Vec<u32>,
    pending: Vec<Pending>,
    /// (D36, XO GO 7 Nov 2026) Written zeros ahead of the records, off the PUT path ([`crate::zero_ahead`]).
    zero: ZeroAhead,
    /// The write load zero-ahead reads to decide on a larger batch: the store's, shared by its lanes and entered around
    /// each lane write and its sync ([`Lane::set_write_load`]). A lane outside a store keeps a load nobody enters, so it
    /// is never single-flight: a larger batch there never zeros ahead, small batches do.
    load: Arc<WriteLoad>,
    /// S6.27 c): the pool's data I/O ([`Lane::with_io`]); `None` (a lane outside a store) writes every record buffered.
    io: Option<WriterIo>,
    /// S6.29 q121: the hint of the next write only ([`Lane::set_write_io`]); taken by that write.
    write_io: WriteIo,
    /// OD-PF-16: when the lane was opened or last took a record ([`Lane::idle_for`]); monotonic, never on disk.
    last_write: std::time::Instant,
}

/// S6.27 c): a lane's share of its pool's data I/O ([`crate::data_io`]).
struct WriterIo {
    pool: Arc<PoolIo>,
    /// The verified pool root, for the direct descriptor's open beneath it.
    root: Arc<OwnedFd>,
    /// The `O_DIRECT` descriptor, opened before the first batch with a record that writes direct.
    direct: Option<OwnedFd>,
}

impl Lane {
    /// Creates a new segment in an existing allocation directory and makes its header durable (§3.15 step 6).
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` if the allocation directory is missing or any path component is a symlink or crosses a
    /// mount; `PF_FORMAT_UNSUPPORTED` for a header that breaks a §3.7 rule (an alignment outside 512..=65536
    /// included); `PF_IO` for a filesystem failure.
    pub fn create(pool_root: BorrowedFd<'_>, header: SegmentHeaderV1) -> Result<Self, NvStxError> {
        let image = encode_segment_header(&header)?;
        // §3.7 (0.9): the first record starts at max(4096, record_alignment); for an alignment above 4096 the gap
        // after the header block is never written, and the file stays sparse there
        let first = first_record_offset(header.record_alignment);
        let alloc = open_dir(pool_root, &allocation_dir(&header.allocation_id))?;
        let (s, s_created) = ensure_dir(&alloc, "s")?;
        let [ss_byte, ..] = header.segment_id;
        let (ss, ss_created) = ensure_dir(&s, &format!("{ss_byte:02x}"))?;
        let name = format!("{}.seg", hex(&header.segment_id));
        // SEAM-04 INV-PF-10: created beneath the verified root, exclusive (a fresh segment ID never reuses a file)
        let seg = openat2(
            &ss,
            name.as_str(),
            OFlags::RDWR | OFlags::CREATE | OFlags::EXCL | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::RUSR | Mode::WUSR,
            resolve(),
        )
        .map_err(open_err)?;
        write_all_at(seg.as_fd(), &image, 0).map_err(|e| err(pf::PF_IO, e))?;
        // SEAM-04 INV-PF-11: the segment header and every new directory entry are durable before any record is
        fdatasync(&seg).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        fsync(&ss).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        if ss_created {
            fsync(&s).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        }
        if s_created {
            fsync(&alloc).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
        }
        Self::open_written(seg, &ss, &name, header, first)
    }

    /// Opens a lane on a segment taken from its allocation's free list ([`crate::recycle`]): a reclaimed file of the
    /// same pool, tenant, namespace, allocation, allocation generation and security domain, checked from its own
    /// header (nv-stx7 C1). `header` gets the `RECYCLED` bit; it is written over the old header and made durable, the
    /// file is renamed into `s/` and the directories synced, all before any record (INV-PF-11, INV-PF-43). Zero-ahead
    /// starts past the file's old length: the extents below it are already written.
    ///
    /// `Ok(None)` when the free list holds no fitting file (each unfit one is unlinked, never reused): the caller
    /// creates a fresh segment with [`Lane::create`].
    ///
    /// # Errors
    /// As [`Lane::create`].
    pub fn create_recycled(
        pool_root: BorrowedFd<'_>,
        mut header: SegmentHeaderV1,
    ) -> Result<Option<Self>, NvStxError> {
        header.required_features |= SEG_REQ_RECYCLED;
        let image = encode_segment_header(&header)?;
        let Some(taken) = crate::recycle::take(pool_root, &header, &image)? else {
            return Ok(None);
        };
        let first = first_record_offset(header.record_alignment);
        // the old life's extents are written to its length: zeros are owed only past it (O_DIRECT-aligned down)
        let zeroed = first.max(taken.old_len & !4095);
        Self::open_written(taken.seg, &taken.ss, &taken.name, header, zeroed).map(Some)
    }

    /// The lane over segment file `seg` (named `name` in directory `ss`), whose header is durable; zero-ahead may
    /// start writing at `zeroed`.
    fn open_written(
        seg: OwnedFd,
        ss: &OwnedFd,
        name: &str,
        header: SegmentHeaderV1,
        zeroed: u64,
    ) -> Result<Self, NvStxError> {
        let first = first_record_offset(header.record_alignment);
        // the `dup` at the fd limit is the store's internal fd-limit error, never device-class (`fd_err`)
        let clone_err = |e: std::io::Error| fd_err(Errno::from_io_error(&e).unwrap_or(Errno::IO));
        let sync_fd = seg.try_clone().map_err(clone_err)?;
        // the zeroer's own open file description, never a dup of the lane's: Linux reports a write-back error once per
        // open file description, so a shared one could let the zeroer's fdatasync consume a record's error and the
        // lane's next sync succeed (SEAM-04 INV-PF-11, INV-PF-12). O_DIRECT, so its zeros leave no dirty page for a
        // record's fdatasync to carry; a filesystem that refuses O_DIRECT gets a separate buffered open; with neither,
        // the lane runs without zero-ahead
        let open = |flags: OFlags| {
            openat2(
                ss,
                name,
                OFlags::WRONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | flags,
                Mode::empty(),
                resolve(),
            )
        };
        let opened = match open(OFlags::DIRECT) {
            Ok(fd) => Some((fd, true)),
            Err(_) => open(OFlags::empty()).ok().map(|fd| (fd, false)),
        };
        let zero = match opened {
            Some((zero_fd, direct)) => {
                // SEAM-04 INV-PF-09: the zeroer writes the very file this lane created, never another one at its name
                let (a, b) = (
                    fstat(&seg).map_err(|e| err(pf::PF_IO, e))?,
                    fstat(&zero_fd).map_err(|e| err(pf::PF_IO, e))?,
                );
                if (a.st_dev, a.st_ino) != (b.st_dev, b.st_ino) {
                    return Err(mismatch("segment replaced while it was opened"));
                }
                ZeroAhead::new(Some(zero_fd), direct, first, header.target_size_bytes)
                    .already_zeroed_to(zeroed)
            }
            None => ZeroAhead::new(None, false, first, header.target_size_bytes),
        };
        let pool = header.pool_id;
        Ok(Self {
            seg,
            header,
            end: first,
            sync: Arc::new(LaneSync::new(sync_fd, first, pool)),
            next_sequence: 1,
            poisoned: false,
            closed: false,
            one_prefix: Vec::with_capacity(MAX_PREFIX_LEN),
            prefixes: Vec::new(),
            crcs: Vec::new(),
            pending: Vec::new(),
            zero,
            load: Arc::new(WriteLoad::default()),
            io: None,
            write_io: WriteIo::Pool,
            last_write: std::time::Instant::now(),
        })
    }

    /// S6.27 c): this lane takes `pool`'s `data_write_direct`; `root` is the pool root its segment lies beneath. With
    /// the key off the lane keeps writing every record buffered.
    pub(crate) fn with_io(&mut self, pool: Arc<PoolIo>, root: Arc<OwnedFd>) {
        // S6.29 q121: held whatever the pool's key, so a batch hinted `Direct` can write direct on a pool whose key is
        // off; the direct descriptor still opens only for a batch with a record that writes direct
        self.io = Some(WriterIo {
            pool,
            root,
            direct: None,
        });
    }

    /// S6.29 q121 (SEAM-04 owner's OK, 13 November 2026): the write path of the NEXT [`Lane::write`] /
    /// [`Lane::write_gathered`] / [`Lane::append`] only ([`WriteIo`]); that call takes it and the lane returns to
    /// [`WriteIo::Pool`], so a hint never outlives its batch. Advisory: it chooses the descriptor and nothing else.
    pub fn set_write_io(&mut self, io: WriteIo) {
        self.write_io = io;
    }

    /// Makes the lane read `load` (its store's, shared by every lane of the pool) when it decides whether a batch
    /// larger than [`crate::zero_ahead::SMALL_BATCH_BYTES`] zeros ahead. The store enters it around each lane write
    /// and its sync.
    pub fn set_write_load(&mut self, load: Arc<WriteLoad>) {
        self.load = load;
    }

    /// The write load this lane reads ([`Lane::set_write_load`]).
    pub fn write_load(&self) -> Arc<WriteLoad> {
        Arc::clone(&self.load)
    }

    /// What the lane's zero-ahead has done (tests and evidence).
    pub fn zero_progress(&self) -> ZeroProgress {
        self.zero.progress()
    }

    /// Turns zero-ahead off for this lane (a stream lane: one chunked object's records, never zeroed ahead of, so its
    /// segment holds no zero tail; called right after [`Lane::create`], before any write).
    pub fn disable_zero_ahead(&self) {
        self.zero.disable();
    }

    /// Waits until the lane's zero-ahead has no step wanted or in flight (tests and evidence).
    pub fn quiesce_zero(&self) {
        self.zero.quiesce();
    }

    /// The segment header this lane writes under.
    pub fn header(&self) -> &SegmentHeaderV1 {
        &self.header
    }

    /// Bytes from the segment start that a successful `fdatasync` covers.
    pub fn synced_len(&self) -> u64 {
        self.sync.synced()
    }

    /// The lane's group commit, for a writer that waits for its sync after releasing the lane ([`Lane::write`]).
    pub fn sync(&self) -> Arc<LaneSync> {
        Arc::clone(&self.sync)
    }

    /// (WP-D0-13 task 6) Ends the lane: every later [`Lane::write`] (and so [`Lane::append`]) refuses `PF_NO_CAPACITY`
    /// before any I/O. Called with the lane's lock held, so a write in flight has put its bytes in the segment before
    /// it (its group-commit sync may still be pending, and a rescan sees its record), and none starts after.
    pub fn close(&mut self) {
        self.closed = true;
        self.zero.stop();
    }

    /// How long the lane has taken no record (since it was opened, or since its last write).
    pub fn idle_for(&self) -> std::time::Duration {
        self.last_write.elapsed()
    }

    /// OD-PF-16 (SEAM-04 §3.7 "open → sealing → sealed"): ends the lane and seals its segment. The lane is closed (every
    /// later write refuses `PF_NO_CAPACITY`, so a writer rolls to a fresh segment), its zeroer stopped and joined, and
    /// every written record made durable. Then the seal index record (kind 5) over the records read back from the
    /// segment, and the seal block after it, are written at the end of the log, the file is truncated to end with the
    /// seal block (releasing the zero-ahead tail), and one `fdatasync` covers it all. `seal_record_id` is the kind-5
    /// record's ID: a random `Id128` from the caller's CSPRNG source (INV-PF-34), never zero.
    ///
    /// Returns the sealed file length. A RECYCLED segment is sealed the same way: its seal names this life's segment ID
    /// and generation, so it is told from an earlier life's seal block ([`sealed_tail`]).
    ///
    /// # Errors
    /// `PF_FLUSH_FAILED` for a poisoned lane, and for a write, truncate or sync failure of the seal, which poisons the
    /// lane (the segment stays open on disk and recovery owns it, §3.19); `PF_IO` or a codec error when a record read
    /// back does not verify (nothing written).
    pub fn seal(
        &mut self,
        reg: &dyn ReprRegistry,
        seal_record_id: [u8; 16],
    ) -> Result<u64, NvStxError> {
        let flush_failed = || NvStxError::builder(pf::PF_FLUSH_FAILED).build();
        // SEAM-04 INV-PF-12: a poisoned lane is not sealed here (its truncate-to-synced seal is recovery's)
        if self.poisoned || self.sync.failed() {
            return Err(flush_failed());
        }
        self.closed = true;
        // the zeroer writes through its own descriptor: it has exited before the truncate below
        self.zero.stop_and_join();
        if seal_record_id == [0; 16] {
            return Err(mismatch("seal index record_id is zero"));
        }
        // SEAM-04 INV-PF-11: the seal follows only records a successful fdatasync covers
        self.sync.wait_durable(self.end)?;
        let (entries, _) = index_entries_at(self.seg.as_fd(), &self.header, self.end, reg)?;
        match Self::write_seal(
            self.seg.as_fd(),
            &self.header,
            self.end,
            self.next_sequence,
            &entries,
            reg,
            seal_record_id,
        ) {
            Ok(file_len) => Ok(file_len),
            Err(SealError::Encode(e)) => Err(e),
            Err(SealError::Io(e)) => {
                // SEAM-04 INV-PF-12: never retried; the segment stays open (or torn at its tail) for recovery
                self.poisoned = true;
                self.sync.fail();
                Err(err(pf::PF_FLUSH_FAILED, e))
            }
        }
    }

    /// The seal of a segment whose log ends at `sealed_length` (§3.7 "sealing"): the seal index record (kind 5) over
    /// `entries`, written at `sealed_length` and made durable, then the seal block after it, the file truncated to end with
    /// the block, and one more `fdatasync`. `next_sequence` is the seal record's `record_sequence`; `seal_record_id` its ID,
    /// a random `Id128` (INV-PF-34). Shared by [`Lane::seal`] and recovery's [`seal_torn_segment`] (§3.19 step 3).
    /// Returns the sealed file length.
    fn write_seal(
        seg: BorrowedFd<'_>,
        h: &SegmentHeaderV1,
        sealed_length: u64,
        next_sequence: u64,
        entries: &[SealIndexEntry],
        reg: &dyn ReprRegistry,
        seal_record_id: [u8; 16],
    ) -> Result<u64, SealError> {
        let payload = encode_seal_index(
            h.segment_id,
            h.segment_generation,
            sealed_length,
            entries,
            &sha256,
        )?;
        let stored = u64::try_from(payload.len()).map_err(|_| overflow())?;
        let rh = RecordHeaderV1 {
            required_features: 0,
            optional_features: 0,
            kind: RecordKind::SegmentSealIndex,
            representation_version: 1,
            chunking_code: CHUNKING_RAW,
            chunking_version: 1,
            checksum_code: CHECKSUM_CRC32C_BLOCKED,
            compression_code: COMPRESSION_NONE,
            compression_version: 1,
            encryption_code: ENCRYPTION_NONE,
            encryption_version: 1,
            tenant: h.tenant_id,
            namespace: h.namespace_id,
            security_domain: h.security_domain_id,
            record_id: seal_record_id,
            allocation_id: h.allocation_id,
            allocation_generation: h.allocation_generation,
            segment_generation: h.segment_generation,
            logical_length: stored,
            stored_length: stored,
            check_block_size: h.check_block_size,
            record_sequence: next_sequence,
            // SEAM-04 INV-PF-34: no header carries a zero ID; the seal record belongs to no upload, so it names its own
            // random ID, which no StagingLease row has (recovery never publishes a kind-5 record)
            staging_lease_id: seal_record_id,
            tlvs: h.tlvs.clone(),
        };
        let crcs = block_crcs(&payload, h.check_block_size)?;
        let (prefix, prefix_crc) = encode_record_prefix(&rh, &crcs, reg)?;
        let n = u32::try_from(crcs.len()).map_err(|_| overflow())?;
        let span = span_len(
            u64::try_from(prefix.len()).map_err(|_| overflow())?,
            stored,
            h.record_alignment,
        )?;
        let mut rec = Vec::with_capacity(usize::try_from(span).map_err(|_| overflow())?);
        rec.extend_from_slice(&prefix);
        rec.extend_from_slice(&payload);
        rec.resize(
            usize::try_from(span)
                .ok()
                .and_then(|s| s.checked_sub(TRAILER_LEN))
                .ok_or_else(overflow)?,
            0,
        );
        rec.extend_from_slice(&encode_trailer(&rh, prefix_crc, crc32c(&payload), n));
        let block = encode_seal_block(&SealBlockV1 {
            seal_index_offset: sealed_length,
            seal_index_span: u32::try_from(span).map_err(|_| overflow())?,
            sealed_length,
            segment_id: h.segment_id,
            segment_generation: h.segment_generation,
        })?;
        let block_at = sealed_length.checked_add(span).ok_or_else(overflow)?;
        let file_len = block_at
            .checked_add(u64::try_from(block.len()).map_err(|_| overflow())?)
            .ok_or_else(overflow)?;
        // the seal index record is durable before the seal block is written: a crash never leaves a valid seal block
        // over index bytes that did not reach the medium (no loss window; the block, if present, names a whole index)
        write_all_at(seg, &rec, sealed_length)
            .and_then(|()| fdatasync(seg))
            .and_then(|()| write_all_at(seg, &block, block_at))
            .and_then(|()| ftruncate(seg, file_len))
            .and_then(|()| fdatasync(seg))
            .map_err(SealError::Io)?;
        Ok(file_len)
    }

    /// Writes `batch` and makes it durable with an `fdatasync` covering it, then appends one receipt per record to
    /// `out` (cleared first). On error `out` holds no receipt of this batch. [`Lane::write`], then
    /// [`LaneSync::wait_durable`].
    ///
    /// # Errors
    /// As [`Lane::write`]; and `PF_FLUSH_FAILED` when the sync fails, which poisons the lane.
    pub fn append(
        &mut self,
        batch: &mut [RecordWrite<'_>],
        reg: &dyn ReprRegistry,
        out: &mut Vec<LaneReceipt>,
    ) -> Result<(), NvStxError> {
        let end = self.write(batch, reg, out)?;
        match self.sync.wait_durable(end) {
            Ok(seq) => {
                durable(out, seq);
                Ok(())
            }
            Err(e) => {
                out.clear();
                self.poisoned = true;
                Err(e)
            }
        }
    }

    /// Writes `batch` (no sync) and appends one not-yet-durable receipt per record to `out` (cleared first). Returns the
    /// end offset its records are durable at: the caller waits for `self.sync().wait_durable(end)` (after releasing the
    /// lane, so other writers append meanwhile) and only then stamps the receipts with that sync ([`durable`]).
    ///
    /// # Errors
    /// Before any I/O (the lane stays usable): `PF_OWNERSHIP_MISMATCH` for a record of another owner,
    /// `PF_NO_CAPACITY` when the batch would pass the segment's `target_size_bytes`, codec errors for a header that
    /// breaks a §3.8-§3.10 rule. After I/O began: `PF_FLUSH_FAILED`, and the lane is poisoned. A poisoned lane refuses.
    pub fn write(
        &mut self,
        batch: &mut [RecordWrite<'_>],
        reg: &dyn ReprRegistry,
        out: &mut Vec<LaneReceipt>,
    ) -> Result<u64, NvStxError> {
        self.write_any(batch, reg, out)
    }

    /// S6.27 (the PUT copy-cut): [`Lane::write`] for records whose payload is in parts ([`GatherRecord`]). The same
    /// checks, spans, receipts and bytes as `write` of the joined payloads; each span is one `pwritev` over the prefix,
    /// the parts as they are, the padding and the trailer.
    ///
    /// # Errors
    /// As [`Lane::write`].
    pub fn write_gathered(
        &mut self,
        batch: &mut [GatherRecord<'_>],
        reg: &dyn ReprRegistry,
        out: &mut Vec<LaneReceipt>,
    ) -> Result<u64, NvStxError> {
        self.write_any(batch, reg, out)
    }

    fn write_any<W: LaneRecord>(
        &mut self,
        batch: &mut [W],
        reg: &dyn ReprRegistry,
        out: &mut Vec<LaneReceipt>,
    ) -> Result<u64, NvStxError> {
        out.clear();
        // S6.29 q121: this batch's hint, taken first so that no exit leaves it for the next batch
        let hint = core::mem::take(&mut self.write_io);
        // SEAM-04 INV-PF-12: a lane whose write or sync failed is sealed, never resumed
        if self.poisoned || self.sync.failed() {
            return Err(NvStxError::builder(pf::PF_FLUSH_FAILED).build());
        }
        // WP-D0-13 task 6: a lane ended for a dead-segment reclaim takes no record; the refusal is the full-segment
        // one, before any I/O, so the writer opens a fresh segment and retries (never a failed PUT)
        if self.closed {
            return Err(NvStxError::builder(pf::PF_NO_CAPACITY).build());
        }
        if batch.is_empty() {
            return Ok(0);
        }
        self.prepare(batch, reg)?;
        // S6.27 c): the direct descriptor, opened by the first batch with a record that writes direct; before any I/O
        // and before zero-ahead's reservation, so an open error leaves the lane usable
        if let Some(io) = self.io.as_mut()
            && io.direct.is_none()
            && self.pending.iter().any(|p| {
                io.pool.writes_direct(p.receipt.stored_length, hint)
                    && direct_aligned(p.offset, p.span)
            })
        {
            let path = segment_path(&self.header.allocation_id, &self.header.segment_id);
            io.direct = io
                .pool
                .open_direct_write(io.root.as_fd(), &path, self.seg.as_fd())?;
        }
        // zero-ahead: wait out a zeroer claim on these spans, reserve them, and wake the zeroer when the policy wants
        // zeros for this batch (small, or larger while the store's writes run one at a time); before any I/O, so a
        // refusal leaves the lane usable
        let new_end = self
            .pending
            .last()
            .map_or(self.end, |p| p.offset.saturating_add(p.span));
        let max_span = self.pending.iter().map(|p| p.span).max().unwrap_or(0);
        let trigger = wants_zeros(
            max_span,
            new_end.saturating_sub(self.end),
            self.load.single_flight(),
        );
        self.zero.reserve(self.end, new_end, trigger)?;
        // I/O: from here a failure poisons the lane (§3.15 step 8)
        if let Err(e) = self.write_pending(batch, hint) {
            self.poisoned = true;
            // SEAM-04 INV-PF-12: a write failure also refuses the writers waiting on this lane's next sync
            self.sync.fail();
            return Err(err(pf::PF_FLUSH_FAILED, e));
        }
        let end = self
            .pending
            .last()
            .map_or(self.end, |p| p.offset.saturating_add(p.span));
        self.end = end;
        let count = u64::try_from(self.pending.len()).unwrap_or(u64::MAX);
        self.next_sequence = self.next_sequence.saturating_add(count);
        self.sync.wrote(end)?;
        self.last_write = std::time::Instant::now();
        out.extend(self.pending.iter().map(|p| p.receipt));
        Ok(end)
    }

    /// Pass 1, no I/O: owner checks, physical fields, block table, prefix and trailer for every record.
    fn prepare<W: LaneRecord>(
        &mut self,
        batch: &mut [W],
        reg: &dyn ReprRegistry,
    ) -> Result<(), NvStxError> {
        self.pending.clear();
        self.prefixes.clear();
        let h = &self.header;
        let mut off = self.end;
        let mut seq = self.next_sequence;
        for r in batch.iter_mut() {
            let (rh, parts) = r.split();
            // SEAM-04 INV-PF-06: one namespace and one security domain per segment; a record of another owner is
            // refused before anything is written
            if rh.tenant != h.tenant_id
                || rh.namespace != h.namespace_id
                || rh.security_domain != h.security_domain_id
                || rh.allocation_id != h.allocation_id
                || rh.allocation_generation != h.allocation_generation
            {
                return Err(mismatch("record owner differs from the segment"));
            }
            // SEAM-04 INV-PF-18: (nv-stx7 C2) a record of a recycled segment carries the segment's CSPRNG ID in its
            // CRC'd prefix, so no earlier life's bytes, forged or not, verify as this life's; the store sets it, a
            // caller never does
            let binding = nv_stx_format::record::TLV_SEGMENT_BINDING;
            rh.tlvs.retain(|t| t.typ != binding);
            if h.is_recycled() {
                rh.tlvs.push(h.binding_tlv());
            }
            let stored = parts_len(parts)
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(overflow)?;
            rh.stored_length = stored;
            rh.check_block_size = h.check_block_size;
            rh.segment_generation = h.segment_generation;
            rh.record_sequence = seq;
            block_crcs_parts_into(parts, h.check_block_size, &mut self.crcs)?;
            // one CRC pass per record: payload_crc32c (the CRC32C of the whole payload, §3.8) is combined from the
            // block table just computed over the same bytes, not a second pass over a payload gone cold by now (a
            // batch gathers several 4 MiB records); the value is identical, and a full read still checks it with its
            // own pass over the bytes
            let payload_crc = crc32c_of_blocks(&self.crcs, u64::from(h.check_block_size), stored)
                .ok_or(FormatError::LengthOverflow(
                "block table does not tile the payload",
            ))?;
            let prefix_crc = encode_record_prefix_into(rh, &self.crcs, reg, &mut self.one_prefix)?;
            let prefix_len = self.one_prefix.len();
            let span = span_len(
                u64::try_from(prefix_len).map_err(|_| overflow())?,
                stored,
                h.record_alignment,
            )?;
            let end = off.checked_add(span).ok_or_else(overflow)?;
            if end > h.target_size_bytes {
                // sealing and rolling to a new segment is S4b/S8; the batch is refused before any write
                return Err(NvStxError::builder(pf::PF_NO_CAPACITY).build());
            }
            let n = n_blocks(stored, h.check_block_size)?;
            let span_u32 = u32::try_from(span).map_err(|_| overflow())?;
            let prefix_start = self.prefixes.len();
            self.prefixes.extend_from_slice(&self.one_prefix);
            self.pending.push(Pending {
                prefix_start,
                prefix_len,
                offset: off,
                span,
                trailer: encode_trailer(rh, prefix_crc, payload_crc, n),
                receipt: LaneReceipt {
                    record_id: rh.record_id,
                    record_sequence: seq,
                    locator: RecordLocatorV1 {
                        span_len: span_u32,
                        offset: off,
                        segment_generation: h.segment_generation,
                        pool_id: h.pool_id,
                        allocation_id: h.allocation_id,
                        segment_id: h.segment_id,
                        prefix_crc,
                    },
                    logical_length: rh.logical_length,
                    stored_length: stored,
                    prefix_crc32c: prefix_crc,
                    payload_crc32c: payload_crc,
                    sync_seq: 0,
                },
            });
            off = end;
            seq = seq.checked_add(1).ok_or_else(overflow)?;
        }
        Ok(())
    }

    /// Pass 2: each span as `[prefix, payload, zero padding, trailer]`.
    fn write_pending<W: LaneRecord>(&self, batch: &[W], hint: WriteIo) -> Result<(), Errno> {
        #[cfg(feature = "failpoints")]
        let tear =
            crate::failpoints::hit(&self.header.pool_id, crate::failpoints::Failpoint::TornTail);
        #[cfg(feature = "failpoints")]
        let last = self.pending.len().saturating_sub(1);
        for (i, (p, r)) in self.pending.iter().zip(batch).enumerate() {
            #[cfg(not(feature = "failpoints"))]
            let _ = i;
            let prefix = self
                .prefixes
                .get(p.prefix_start..p.prefix_start.saturating_add(p.prefix_len))
                .ok_or(Errno::INVAL)?;
            let parts = r.parts();
            let stored = parts_len(parts).ok_or(Errno::OVERFLOW)?;
            let body = u64::try_from(prefix.len().saturating_add(stored))
                .map_err(|_| Errno::OVERFLOW)?
                .saturating_add(u64::try_from(TRAILER_LEN).map_err(|_| Errno::OVERFLOW)?);
            let pad = usize::try_from(p.span.checked_sub(body).ok_or(Errno::INVAL)?)
                .map_err(|_| Errno::OVERFLOW)?;
            let zeros = ZEROS.get(..pad).ok_or(Errno::INVAL)?;
            // pf.lane.torn_tail: the prefix and half the payload reach the file, the trailer never does
            #[cfg(feature = "failpoints")]
            if tear && i == last {
                if let [payload] = parts {
                    let half = payload
                        .get(..payload.len().checked_div(2).unwrap_or(0))
                        .unwrap_or(&[]);
                    write_parts_at(self.seg.as_fd(), &[prefix, half, &[], &[]], p.offset)?;
                } else {
                    Self::write_half_gathered(self.seg.as_fd(), prefix, parts, stored, p.offset)?;
                }
                return Err(Errno::IO);
            }
            // S6.27 c): a large record whose span is page-aligned goes out O_DIRECT (the same bytes at the same offset);
            // one that is not stays buffered, never re-laid out
            // S6.27 C1 instrument: the reason this record goes buffered, counted once its write returned
            let mut way = WriteWay::Other;
            if let Some(io) = &self.io {
                if !io.pool.writes_direct(p.receipt.stored_length, hint) {
                    way = io.pool.buffered_why(p.receipt.stored_length, hint);
                } else if !direct_aligned(p.offset, p.span) {
                    io.pool.counted_unaligned_write();
                    way = WriteWay::Unaligned;
                } else if let Some(fd) = &io.direct {
                    let wrote = if io.pool.take_injected_write_refusal() {
                        Err(Errno::INVAL)
                    } else {
                        write_direct_at(
                            fd.as_fd(),
                            prefix,
                            parts,
                            [zeros, &p.trailer],
                            p.offset,
                            p.span,
                        )
                    };
                    match wrote {
                        Ok(()) => {
                            io.pool.counted_direct_write();
                            io.pool
                                .counted_write(p.receipt.stored_length, WriteWay::Direct);
                            continue;
                        }
                        // latched for the pool; this record is written buffered below, over the same span
                        Err(e) if refusal(e) => io.pool.refuse_write(e, "pwritev"),
                        Err(e) => return Err(e),
                    }
                }
            }
            if let [payload] = parts {
                write_parts_at(
                    self.seg.as_fd(),
                    &[prefix, payload, zeros, &p.trailer],
                    p.offset,
                )?;
            } else {
                // S6.27: the parts as they are, in one pwritev
                write_gather_at(
                    self.seg.as_fd(),
                    prefix,
                    parts,
                    [zeros, &p.trailer],
                    p.offset,
                )?;
            }
            if let Some(io) = &self.io {
                io.pool.counted_write(p.receipt.stored_length, way);
            }
        }
        Ok(())
    }

    /// pf.lane.torn_tail for a payload in parts: the prefix and the first half of the joined payload.
    #[cfg(feature = "failpoints")]
    fn write_half_gathered(
        fd: BorrowedFd<'_>,
        prefix: &[u8],
        parts: &[&[u8]],
        stored: usize,
        off: u64,
    ) -> Result<(), Errno> {
        let mut left = stored.checked_div(2).unwrap_or(0);
        let mut kept: Vec<&[u8]> = Vec::new();
        for &p in parts {
            if left == 0 {
                break;
            }
            let take = p.len().min(left);
            kept.push(p.get(..take).unwrap_or(&[]));
            left = left.saturating_sub(take);
        }
        write_gather_at(fd, prefix, &kept, [&[], &[]], off)
    }
}

/// Stamps receipts written by [`Lane::write`] with the `sync_seq` that [`LaneSync::wait_durable`] returned for them.
/// SEAM-04 INV-PF-43: called only after that sync covered every record of `out`.
pub fn durable(out: &mut [LaneReceipt], seq: u64) {
    for r in out {
        r.sync_seq = seq;
    }
}

/// The owner a reader expects of a segment: the allocation it was granted, as the scope and descriptors name it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentOwner {
    pub pool_id: [u8; 16],
    pub allocation_id: [u8; 16],
    pub tenant_id: [u8; 16],
    pub namespace_id: [u8; 16],
    pub security_domain_id: [u8; 16],
    pub allocation_generation: u64,
}

/// Reusable read buffers: once warm, reads of records with the same shape allocate nothing.
#[derive(Default)]
pub struct ReadScratch {
    buf: Vec<u8>,
    prefix: Option<DecodedPrefix>,
}

impl ReadScratch {
    /// The header of the record the last successful [`SegmentReader::read_range`] verified, if any.
    pub fn header(&self) -> Option<&RecordHeaderV1> {
        self.prefix.as_ref().map(|d| &d.header)
    }
}

/// Why [`Lane::write_seal`] failed: before any byte was written (a codec error), or in its I/O (the segment stays open,
/// or torn at its tail, for recovery; SEAM-04 INV-PF-12: never retried).
enum SealError {
    Encode(NvStxError),
    Io(Errno),
}

impl From<NvStxError> for SealError {
    fn from(e: NvStxError) -> Self {
        Self::Encode(e)
    }
}

impl From<FormatError> for SealError {
    fn from(e: FormatError) -> Self {
        Self::Encode(e.into())
    }
}

/// The seal index entries of every record in `[first_record_offset, end)` of segment `seg` (header `h`), read back
/// from the file: each record's prefix (CRC-verified, this segment's owner) and its trailer (verified), in file order,
/// and the `record_sequence` after the last one (1 when there is none, as [`Lane::create`] starts). The records must
/// end exactly at `end`.
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a record of another owner or a log that does not end at `end`; the codec's errors for a
/// record that does not verify; `PF_IO`.
fn index_entries_at(
    seg: BorrowedFd<'_>,
    h: &SegmentHeaderV1,
    end: u64,
    reg: &dyn ReprRegistry,
) -> Result<(Vec<SealIndexEntry>, u64), NvStxError> {
    let max_prefix = u64::try_from(MAX_PREFIX_LEN).map_err(|_| overflow())?;
    let mut off = first_record_offset(h.record_alignment);
    let mut entries = Vec::new();
    let mut next_sequence = 1u64;
    let mut buf = Vec::new();
    let mut scratch: Option<DecodedPrefix> = None;
    while off < end {
        let n = usize::try_from(end.saturating_sub(off).min(max_prefix)).map_err(|_| overflow())?;
        buf.clear();
        buf.resize(n, 0);
        read_exact_at(seg, &mut buf, off)?;
        let d = decode_record_prefix_into(&buf, reg, DecodeOptions::default(), &mut scratch)?;
        // SEAM-04 INV-PF-09: every record the seal names is this segment's
        if !h.owns_record(&d.header) {
            return Err(mismatch("record owner differs from the segment"));
        }
        let prefix_len = u64::try_from(d.prefix_len).map_err(|_| overflow())?;
        let span = span_len(prefix_len, d.header.stored_length, h.record_alignment)?;
        // §3.8: the trailer is the span's last 48 bytes
        let mut t = [0u8; TRAILER_LEN];
        let at = off
            .checked_add(span)
            .and_then(|x| x.checked_sub(u64::try_from(TRAILER_LEN).ok()?))
            .ok_or_else(overflow)?;
        read_exact_at(seg, &mut t, at)?;
        let tr = verify_trailer(&d.header, d.prefix_crc, &t)?;
        entries.push(SealIndexEntry {
            record_id: d.header.record_id,
            offset: off,
            span: u32::try_from(span).map_err(|_| overflow())?,
            kind: d.header.kind.code(),
            flags: 0,
            prefix_crc: d.prefix_crc,
            payload_crc: tr.payload_crc,
        });
        next_sequence = next_sequence.max(d.header.record_sequence.saturating_add(1));
        off = off.checked_add(span).ok_or_else(overflow)?;
    }
    // a record that runs past `end` is not inside the log the seal names (nothing is written over it)
    if off != end {
        return Err(mismatch("the log does not end at the seal's offset"));
    }
    Ok((entries, next_sequence))
}

/// What [`seal_torn_segment`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TornSeal {
    /// Truncated to the cut and sealed there; the sealed file length.
    Sealed(u64),
    /// The segment already ends with a seal block (verified, or an interrupted seal whose log ends cleanly): left
    /// as it is, nothing written.
    AlreadySealed,
}

/// SEAM-04 §3.19 step 3 (S1.19 B5-11, CT-PF-12): recovery of an open segment whose log a crash left torn at `cut`, the
/// start of its first incomplete record. Opens segment `segment_id` beneath the pool root, checks its header against
/// `owner` (INV-PF-09), and leaves it untouched unless it is open. Every record in `[first_record_offset, cut)` must
/// verify and end exactly at `cut`; then the file is truncated to `cut`, `fdatasync`ed, and sealed there (seal index
/// at `cut`, seal block, `fdatasync`; [`Lane::write_seal`]). Records beyond `cut` never had receipts (INV-PF-43), so the
/// truncation loses nothing acknowledged. The caller (the storage kernel) truncates only an offset no live
/// RecordDirectory entry references ("Torn tail as absent"), and no lane of this process writes the segment.
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing segment, an owner disagreement, a zero `seal_record_id`, a cut outside the log,
/// or a log that does not end at `cut` (nothing written); the seal probe's unsupported code for a seal this reader
/// cannot accept (§3.19: reported, never resealed); `PF_FLUSH_FAILED` for a truncate, write or sync failure (never
/// retried, INV-PF-12); `PF_IO`.
pub fn seal_torn_segment(
    pool_root: BorrowedFd<'_>,
    segment_id: &[u8; 16],
    owner: &SegmentOwner,
    cut: u64,
    reg: &dyn ReprRegistry,
    seal_record_id: [u8; 16],
) -> Result<TornSeal, NvStxError> {
    if seal_record_id == [0; 16] {
        return Err(mismatch("seal index record_id is zero"));
    }
    let seg = openat2(
        pool_root,
        segment_path(&owner.allocation_id, segment_id).as_str(),
        OFlags::RDWR | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    )
    .map_err(open_err)?;
    let mut image = vec![0u8; SEGMENT_HEADER_LEN];
    read_exact_at(seg.as_fd(), &mut image, 0)?;
    let h = decode_segment_header(&image, DecodeOptions::default())?;
    // SEAM-04 INV-PF-09: the file is the segment its path names, of the allocation the caller was granted
    if h.segment_id != *segment_id
        || h.pool_id != owner.pool_id
        || h.allocation_id != owner.allocation_id
        || h.tenant_id != owner.tenant_id
        || h.namespace_id != owner.namespace_id
        || h.security_domain_id != owner.security_domain_id
        || h.allocation_generation > owner.allocation_generation
    {
        return Err(mismatch("segment owner differs from the recovery's grant"));
    }
    let len = u64::try_from(fstat(&seg).map_err(|e| err(pf::PF_IO, e))?.st_size)
        .map_err(|_| overflow())?;
    match sealed_tail(seg.as_fd(), &h, len, reg)? {
        SealedTail::Open => {}
        SealedTail::Sealed(_) | SealedTail::IndexTorn(_) => return Ok(TornSeal::AlreadySealed),
        // §3.19 step 3: a seal this reader cannot accept is reported and left as it is, never resealed
        SealedTail::Unsupported(code) => return Err(NvStxError::builder(code).build()),
    }
    if cut < first_record_offset(h.record_alignment) || cut > len {
        return Err(mismatch("the cut is outside the segment's log"));
    }
    let (entries, next_sequence) = index_entries_at(seg.as_fd(), &h, cut, reg)?;
    // §3.19 step 3: ftruncate to the end of the last complete record and fdatasync, then the seal
    ftruncate(&seg, cut)
        .and_then(|()| fdatasync(&seg))
        .map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    match Lane::write_seal(
        seg.as_fd(),
        &h,
        cut,
        next_sequence,
        &entries,
        reg,
        seal_record_id,
    ) {
        Ok(n) => Ok(TornSeal::Sealed(n)),
        Err(SealError::Encode(e)) => Err(e),
        Err(SealError::Io(e)) => Err(err(pf::PF_FLUSH_FAILED, e)),
    }
}

/// The unverified `record_id` of the torn record at `offset` of segment `segment_id` (SEAM-04 §3.19 "Torn tail as
/// absent": the key of the RecordDirectory check before a truncation), or `None` when its bytes do not hold one
/// (`nv_stx_format::record::torn_record_id`).
///
/// # Errors
/// As [`SegmentReader::open`]; `PF_IO`.
pub fn torn_record_id_at(
    pool_root: BorrowedFd<'_>,
    segment_id: &[u8; 16],
    owner: &SegmentOwner,
    offset: u64,
) -> Result<Option<[u8; 16]>, NvStxError> {
    let r = SegmentReader::open(pool_root, segment_id, owner)?;
    let len = u64::try_from(fstat(&r.seg).map_err(|e| err(pf::PF_IO, e))?.st_size)
        .map_err(|_| overflow())?;
    let want =
        u64::try_from(nv_stx_format::record::RECORD_ID_OFFSET + 16).map_err(|_| overflow())?;
    let n = usize::try_from(len.saturating_sub(offset).min(want)).map_err(|_| overflow())?;
    let mut buf = vec![0u8; n];
    read_exact_at(r.seg.as_fd(), &mut buf, offset)?;
    Ok(nv_stx_format::record::torn_record_id(&buf))
}

/// (SEAM-04 0.14, §3.18 "Abandoned stream segments") Unlinks one segment named by a RECLAIM scope: opens it beneath
/// the pool root, checks its header against `owner` and `generation`, unlinks it and makes the removal durable
/// (`fsync` of its directory).
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing segment, an owner disagreement or another generation (nothing is unlinked);
/// `PF_IO`; `PF_FLUSH_FAILED` if the directory sync fails after the unlink.
pub fn reclaim_segment(
    pool_root: BorrowedFd<'_>,
    segment_id: &[u8; 16],
    owner: &SegmentOwner,
    generation: u64,
) -> Result<(), NvStxError> {
    let r = SegmentReader::open(pool_root, segment_id, owner)?;
    // SEAM-04 INV-PF-21: the generation the scope names is rechecked on disk before the unlink
    if r.header().segment_generation != generation {
        return Err(mismatch(
            "segment generation differs from the reclaim scope's",
        ));
    }
    drop(r);
    let [ss, ..] = *segment_id;
    let dir = open_dir(
        pool_root,
        &format!("{}/s/{ss:02x}", allocation_dir(&owner.allocation_id)),
    )?;
    let name = format!("{}.seg", hex(segment_id));
    unlinkat(&dir, name.as_str(), AtFlags::empty()).map_err(|e| err(pf::PF_IO, e))?;
    fsync(&dir).map_err(|e| err(pf::PF_FLUSH_FAILED, e))?;
    Ok(())
}

/// (WP-D0-13 task 6) One record a segment scan found: its identity from the decoded prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScannedSpan {
    pub record_id: [u8; 16],
    pub staging_lease_id: [u8; 16],
}

/// Option (A):the facts of a record carrying an OBJECT_META that its receipt repeats, read back from its
/// CRC-verified prefix and its verified trailer (crash replay rebuilds the receipt from them).
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CarrierFacts {
    pub logical_length: u64,
    pub stored_length: u64,
    pub payload_crc32c: u32,
    pub representation: nv_stx_encoded_store::store::Representation,
}

/// Option (A) (S6.20 E5): one complete record carrying an OBJECT_META that [`scan_segment_for_replay`] found.
#[cfg(feature = "object-meta")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReplayCarrier {
    pub record_id: [u8; 16],
    pub staging_lease_id: [u8; 16],
    /// The record's OBJECT_META TLV value (its commit mark).
    pub object_meta: Vec<u8>,
    /// The record's locator, from the segment header and the decoded prefix (what replay's manifest names for a
    /// 1-sync carrier).
    pub locator: RecordLocatorV1,
    /// What its receipt repeats from its verified prefix and trailer.
    pub carrier: CarrierFacts,
}

/// Option (A) (S6.20 E5): where [`scan_segment_for_replay`] stopped.
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReplayEnd {
    /// The end of the log: EOF on a record boundary, or only zeros from the first undecodable prefix to EOF.
    Clean,
    /// A silent tail tear at `offset` (`code`): the file ends before the span of the record there ends (its verified
    /// prefix, or the length evidence of a prefix the file's end cuts, locates a span past EOF). That record is absent
    /// (SEAM-04 §3.19 step 3). Never acknowledged: a segment's acknowledged records are a contiguous synced prefix
    /// (one writer per lane, each receipt after an `fdatasync` covering everything before it), and a synced span is
    /// whole on disk.
    Torn {
        offset: u64,
        code: nv_stx_errors::ErrorCode,
    },
    /// Non-zero bytes at `offset`, after the last record of the chain, that do not form a verified prefix (`code`), and
    /// no resync hit after them. A torn in-flight write cannot be told from a damaged acknowledged prefix here, so it is
    /// reported, never published and never cut, and the segment is never settled.
    TailUnverified {
        offset: u64,
        code: nv_stx_errors::ErrorCode,
    },
    /// A record at `offset` that this reader cannot accept although its framing verified (`code`): a newer writer's
    /// or a corrupt one. SEAM-04 §3.19 step 3: the scan stops, the segment is reported and left as it is, never cut.
    Unsupported {
        offset: u64,
        code: nv_stx_errors::ErrorCode,
    },
    /// A RECYCLED segment's end of log at `offset`: the first bytes that are not a record of this life (the earlier
    /// life's, or a record of this life torn at the crash). Silent like [`ReplayEnd::Clean`]: a receipt covers only a
    /// synced prefix (nv-stx R1), so nothing past it was acknowledged. A locator MD published at or past it is a
    /// corruption alarm, never an absence: its read is refused (the prefix CRC or binding differs).
    RecycledEnd { offset: u64 },
}

/// Option (A) (S6.20 E5): what [`scan_segment_for_replay`] read of one segment.
#[cfg(feature = "object-meta")]
#[derive(Clone, Debug)]
pub struct ReplaySegmentScan {
    /// `None` when the header block itself is torn (the segment was created but its header never became durable, so
    /// it holds no acknowledged record) or [`ReplayEnd::Unsupported`] at offset 0 (a CRC-valid header that does not
    /// decode or names another segment or allocation).
    pub header: Option<SegmentHeaderV1>,
    /// The complete OBJECT_META carriers of the trusted chain, in file order (the only ones replay may publish).
    pub carriers: Vec<ReplayCarrier>,
    /// The complete records of the trusted chain (carriers or not).
    pub records: usize,
    /// Damage: a record whose prefix verified and whose whole span is on disk but whose trailer or payload does not
    /// verify (wherever it stands, the segment's last record included), and the gap before a resync hit. A media fault,
    /// or a record in flight at the crash. `record_id` only when the damaged record's prefix verified.
    pub damaged: Vec<ReplayRegion>,
    /// Records reached only by resync, after a damaged prefix of unknown span, and every record after them in the
    /// segment: not provable as ours (their bytes could be a client's payload shaped like a record), so reported and
    /// never published.
    pub quarantined: Vec<ReplayRegion>,
    pub end: ReplayEnd,
    /// S6.26: the offset the walk stopped at (the bytes of the segment it read through; 0 when it read no record).
    pub bytes: u64,
}

/// Option (A) (S6.20 E5): a byte range of a segment that [`scan_segment_for_replay`] reports.
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReplayRegion {
    pub offset: u64,
    pub len: u64,
    /// The record ID from a CRC-verified prefix, if the range starts at one.
    pub record_id: Option<[u8; 16]>,
}

/// (WP-D0-13 task 6) What [`scan_segment`] read of one segment.
#[derive(Clone, Debug)]
pub struct SegmentScan {
    pub header: SegmentHeaderV1,
    /// Every record from the first record offset up to where the scan stopped, in file order.
    pub records: Vec<ScannedSpan>,
    /// The scan reached the end of the log: EOF on a record boundary, or a pure zero-ahead tail (every byte from the
    /// first undecodable prefix to EOF zero). `false`: a record did not decode over non-zero bytes (torn, unsupported,
    /// or past a zero gap), named another owner or generation, or ran past EOF; the records after it are unknown.
    pub clean: bool,
}

/// SHA-256 for the seal index digest (§3.7).
fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// What the last 4 KiB of a segment say about its seal (SEAM-04 §3.7 "What makes a seal block valid").
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SealedTail {
    /// No seal block of this segment: its probe (CRC and magic) fails, the file is too short for one, or a RECYCLED
    /// segment's file ends with an earlier life's seal block. The log ends as for an open segment.
    Open,
    /// A verified seal (`verify_seal` over the header, the seal block and the seal index record): the log of records
    /// ends at this offset, where the seal index record starts.
    Sealed(u64),
    /// A seal block whose probe holds over a seal index record that fails its own framing as torn: a seal a crash
    /// interrupted (defence: the sealer syncs the index before the block). Not sealed, but the log of synced records
    /// ends at this offset, cleanly: no acknowledged record is lost or withheld.
    IndexTorn(u64),
    /// A seal block whose probe holds, but whose seal index or cross-checks do not: written so by a sealing writer, so
    /// unsupported, never torn; the segment is reported and left alone (§3.19).
    Unsupported(nv_stx_errors::ErrorCode),
}

/// Reads and checks the seal of segment `seg` (`len` bytes, header `h`): [`SealedTail`].
///
/// # Errors
/// `PF_IO` for a failed read.
pub fn sealed_tail(
    seg: BorrowedFd<'_>,
    h: &SegmentHeaderV1,
    len: u64,
    reg: &dyn ReprRegistry,
) -> Result<SealedTail, NvStxError> {
    let block_len = u64::try_from(SEGMENT_HEADER_LEN).map_err(|_| overflow())?;
    let first = first_record_offset(h.record_alignment);
    if len < first.saturating_add(block_len) {
        return Ok(SealedTail::Open);
    }
    let mut image = vec![0u8; SEGMENT_HEADER_LEN];
    read_exact_at(seg, &mut image, len.saturating_sub(block_len))?;
    let b = match decode_seal_block(&image) {
        Ok(b) => b,
        Err(e) => {
            let code = e.error_code();
            // the probe (CRC and magic) failing means no seal block: an open segment
            return Ok(
                if code == pf::PF_TORN_RECORD || code == pf::PF_CHECKSUM_MISMATCH {
                    SealedTail::Open
                } else {
                    SealedTail::Unsupported(code)
                },
            );
        }
    };
    // SEAM-04 INV-PF-18: a RECYCLED file may still end with an earlier life's seal block, which names that life's
    // segment ID (a new life binds a fresh one) or generation: not this life's seal, so the segment is open
    if h.is_recycled()
        && (b.segment_id != h.segment_id || b.segment_generation != h.segment_generation)
    {
        return Ok(SealedTail::Open);
    }
    let unsupported = |e: NvStxError| SealedTail::Unsupported(e.code());
    // SEAM-04 INV-PF-04: from here every disagreement was written by a sealing writer: unsupported, never torn
    let span = u64::from(b.seal_index_span);
    let max_span = u64::try_from(MAX_PREFIX_LEN)
        .ok()
        .and_then(|p| p.checked_add(nv_stx_format::record::MAX_RECORD_PAYLOAD))
        .and_then(|p| p.checked_add(u64::try_from(TRAILER_LEN).ok()?))
        .and_then(|p| p.checked_add(u64::from(h.record_alignment)))
        .ok_or_else(overflow)?;
    let ends_file = b
        .seal_index_offset
        .checked_add(span)
        .and_then(|x| x.checked_add(block_len))
        == Some(len);
    if span > max_span || span < u64::try_from(TRAILER_LEN).map_err(|_| overflow())? || !ends_file {
        return Ok(SealedTail::Unsupported(pf::PF_FORMAT_UNSUPPORTED));
    }
    let mut rec = vec![0u8; usize::try_from(span).map_err(|_| overflow())?];
    read_exact_at(seg, &mut rec, b.seal_index_offset)?;
    // the seal index record's own framing failing as torn (prefix, trailer or payload CRC): the bytes did not all reach
    // the medium. The block names the end of the synced records, so the log ends there (never a refusal: no
    // acknowledged record is withheld); the sealer syncs the index before it writes the block, so this is defence only
    let framing = |e: NvStxError| {
        let code = e.code();
        if code == pf::PF_TORN_RECORD || code == pf::PF_CHECKSUM_MISMATCH {
            SealedTail::IndexTorn(b.seal_index_offset)
        } else {
            SealedTail::Unsupported(code)
        }
    };
    let check = || -> Result<(), SealedTail> {
        let d = nv_stx_format::record::decode_record_prefix(&rec, reg, DecodeOptions::default())
            .map_err(|e| framing(e.into()))?;
        if d.header.kind != RecordKind::SegmentSealIndex || !h.owns_record(&d.header) {
            return Err(unsupported(mismatch(
                "seal index record of another kind or owner",
            )));
        }
        let t: &[u8; TRAILER_LEN] = rec
            .get(rec.len().saturating_sub(TRAILER_LEN)..)
            .and_then(|s| s.try_into().ok())
            .ok_or_else(|| unsupported(overflow()))?;
        let tr = verify_trailer(&d.header, d.prefix_crc, t).map_err(|e| framing(e.into()))?;
        let end = usize::try_from(d.header.stored_length)
            .ok()
            .and_then(|n| d.prefix_len.checked_add(n))
            .filter(|e| *e <= rec.len().saturating_sub(TRAILER_LEN))
            .ok_or_else(|| unsupported(overflow()))?;
        let payload = rec
            .get(d.prefix_len..end)
            .ok_or_else(|| unsupported(overflow()))?;
        verify_payload(&d, &tr, payload).map_err(|e| framing(e.into()))?;
        let ix = decode_seal_index(payload, &sha256).map_err(|e| unsupported(e.into()))?;
        verify_seal(h, &b, &ix, len).map_err(|e| unsupported(e.into()))?;
        Ok(())
    };
    Ok(match check() {
        Ok(()) => SealedTail::Sealed(b.seal_index_offset),
        Err(t) => t,
    })
}

/// Whether every byte of `[off, len)` is zero (the zero-ahead tail of a segment).
fn zero_to_eof(fd: BorrowedFd<'_>, mut off: u64, len: u64) -> Result<bool, NvStxError> {
    let mut buf = vec![0u8; ZEROS.len()];
    while off < len {
        let n = usize::try_from(
            len.saturating_sub(off)
                .min(u64::try_from(buf.len()).map_err(|_| overflow())?),
        )
        .map_err(|_| overflow())?;
        let chunk = buf.get_mut(..n).ok_or_else(overflow)?;
        read_exact_at(fd, chunk, off)?;
        if chunk.iter().any(|&b| b != 0) {
            return Ok(false);
        }
        off = off.saturating_add(u64::try_from(n).map_err(|_| overflow())?);
    }
    Ok(true)
}

/// (WP-D0-13 task 6) Reads every record prefix of segment `segment_id` of `allocation`, from the first record offset
/// to the end of the log, and no payload byte. The file's length is the written-ahead end: past the last record lie
/// only the zero-ahead's zeros ([`crate::zero_ahead`]), so the log ends at the first undecodable prefix exactly when
/// every byte from there to EOF is zero. The caller reclaims a segment only from a `clean` scan, so a segment it could
/// not read whole is never reclaimed (INV-PF-21's exact naming covers every record in it).
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing or symlinked segment, or a header naming another segment or allocation; the
/// header codec's errors; `PF_IO`.
pub fn scan_segment(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
    segment_id: &[u8; 16],
    reg: &dyn ReprRegistry,
) -> Result<SegmentScan, NvStxError> {
    let seg = openat2(
        pool_root,
        segment_path(allocation, segment_id).as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    )
    .map_err(open_err)?;
    let mut image = vec![0u8; SEGMENT_HEADER_LEN];
    read_exact_at(seg.as_fd(), &mut image, 0)?;
    let header = decode_segment_header(&image, DecodeOptions::default())?;
    // SEAM-04 INV-PF-09: the file is the segment its path names, of the allocation the caller was granted
    if header.segment_id != *segment_id || header.allocation_id != *allocation {
        return Err(mismatch(
            "segment header names another segment or allocation",
        ));
    }
    let len = u64::try_from(fstat(&seg).map_err(|e| err(pf::PF_IO, e))?.st_size)
        .map_err(|_| overflow())?;
    // OD-PF-16: a sealed segment's log ends where its seal index record starts; a seal this reader cannot accept
    // leaves the scan not clean, so the segment is never reclaimed (§3.7, §3.19)
    let len = match sealed_tail(seg.as_fd(), &header, len, reg)? {
        SealedTail::Open => len,
        SealedTail::Sealed(log_end) | SealedTail::IndexTorn(log_end) => log_end,
        SealedTail::Unsupported(_) => {
            return Ok(SegmentScan {
                header,
                records: Vec::new(),
                clean: false,
            });
        }
    };
    let max_prefix = u64::try_from(MAX_PREFIX_LEN).map_err(|_| overflow())?;
    let mut off = first_record_offset(header.record_alignment);
    let mut records = Vec::new();
    let mut buf = Vec::new();
    let mut scratch: Option<DecodedPrefix> = None;
    let mut clean = true;
    while off < len {
        let n = usize::try_from(len.saturating_sub(off).min(max_prefix)).map_err(|_| overflow())?;
        buf.clear();
        buf.resize(n, 0);
        read_exact_at(seg.as_fd(), &mut buf, off)?;
        let Ok(d) = decode_record_prefix_into(&buf, reg, DecodeOptions::default(), &mut scratch)
        else {
            // SEAM-04 INV-PF-13: only a pure zero-ahead tail ends the log (owner's ruling for the reclaim scan, 7 Nov
            // 2026); any non-zero byte from here to EOF (a torn or unsupported record, or a record past a zero gap)
            // leaves the scan not clean, so the segment is reported and never reclaimed. Torn-tail-as-absent is
            // recovery's (§3.19, with the RecordDirectory cross-check), never this scan's. In a RECYCLED segment the
            // log ends at the first offset that is not a complete record of this life (plan item 5, nv-stx R1: a
            // receipt covers only a synced prefix, so nothing after it was ever acknowledged). A CRC-valid prefix bound
            // to this segment that this reader cannot decode (a later writer's feature) is this life's record, so the
            // scan is not clean and the segment is never reclaimed past it (XO ruling on #1900)
            clean = if header.is_recycled() {
                !bound_to(&buf, &header.segment_id)
            } else {
                zero_to_eof(seg.as_fd(), off, len)?
            };
            break;
        };
        let h = &d.header;
        // SEAM-04 INV-PF-09: this segment's owner and generation, and in a recycled one its binding (INV-PF-18)
        if !header.owns_record(h) {
            clean = header.is_recycled() && !bound_to(&buf, &header.segment_id);
            break;
        }
        // OD-PF-16: this segment's seal index record ends the log (written only after a sync covering every record),
        // also when a crash left its seal block unwritten or its payload torn
        if h.kind == RecordKind::SegmentSealIndex {
            break;
        }
        let span = u64::try_from(d.prefix_len)
            .ok()
            .and_then(|p| span_len(p, h.stored_length, header.record_alignment).ok());
        let Some(end) = span.and_then(|s| off.checked_add(s)).filter(|e| *e <= len) else {
            clean = header.is_recycled();
            break;
        };
        records.push(ScannedSpan {
            record_id: h.record_id,
            staging_lease_id: h.staging_lease_id,
        });
        off = end;
    }
    Ok(SegmentScan {
        header,
        records,
        clean,
    })
}

/// Option (A) (S6.20 E5): whether a codec error is evidence of an incomplete write (SEAM-04 §3.8: only a CRC, length
/// or trailer failure), which recovery treats as absent; anything else is a record this reader cannot accept.
#[cfg(feature = "object-meta")]
fn is_torn(code: nv_stx_errors::ErrorCode) -> bool {
    code == pf::PF_TORN_RECORD || code == pf::PF_CHECKSUM_MISMATCH
}

/// What the length evidence of the bytes at a record start locates ([`prefix_span`]).
enum PrefixSpan {
    /// The magic matches as far as the bytes reach, which end before a length field needed to locate the prefix.
    Unreadable,
    /// Not a locatable prefix: bad magic, or a length out of its bounds.
    Bad,
    /// The prefix (fixed header, TLVs, block table, padding) ends here, relative to the record start.
    End(usize),
}

/// Option (A) (S6.20 E5): the end of the record prefix at the start of `bytes`, located only by the length evidence
/// SEAM-04 §3.8 lets a reader use before the CRC (the one structure that locates the checksummed span): the record
/// magic, `total_header_len` (u32 at 12) inside its bounds, `stored_length` (u64 at 136) and `check_block_size`
/// (u32 at 152), which fix the block table. Never used to accept a record.
fn prefix_span(bytes: &[u8]) -> PrefixSpan {
    use nv_stx_format::record::{FIXED_HEADER_LEN, MAX_TOTAL_HEADER_LEN};
    let u32_at = |at: usize| {
        bytes
            .get(at..at.checked_add(4)?)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
    };
    let u64_at = |at: usize| {
        bytes
            .get(at..at.checked_add(8)?)
            .and_then(|b| <[u8; 8]>::try_from(b).ok())
            .map(u64::from_le_bytes)
    };
    let m = bytes.len().min(RECORD_MAGIC.len());
    if bytes.get(..m) != RECORD_MAGIC.get(..m) {
        return PrefixSpan::Bad;
    }
    let Some(total) = u32_at(12).and_then(|t| usize::try_from(t).ok()) else {
        return PrefixSpan::Unreadable;
    };
    if !(FIXED_HEADER_LEN..=MAX_TOTAL_HEADER_LEN).contains(&total) || !total.is_multiple_of(8) {
        return PrefixSpan::Bad;
    }
    let (Some(stored), Some(cbs)) = (u64_at(136), u32_at(152)) else {
        // the fixed header itself is cut: total ≥ 192 > what is left
        return PrefixSpan::Unreadable;
    };
    n_blocks(stored, cbs)
        .ok()
        .and_then(|n| usize::try_from(n).ok()?.checked_mul(4)?.checked_add(total))
        .and_then(|e| e.checked_add(7).map(|x| x & !7))
        .map_or(PrefixSpan::Bad, PrefixSpan::End)
}

/// Option (A) (S6.20 E5): whether `tail`, every byte from a record start to EOF, is cut short of the prefix its own
/// length evidence locates ([`prefix_span`]): the file ends before the span ends (a silent tear). Anything else (bad
/// magic, out-of-bound lengths, a prefix that fits and still failed) is not a cut.
#[cfg(feature = "object-meta")]
fn cut_by_eof(tail: &[u8]) -> bool {
    match prefix_span(tail) {
        PrefixSpan::Unreadable => true,
        PrefixSpan::Bad => false,
        PrefixSpan::End(end) => tail.len() < end,
    }
}

/// The end of the record at `off` whose prefix (at the start of `bytes`) verified its CRC though the codec refused it
/// ([`prefix_crc_verifies`]): its span from the CRC-covered length evidence ([`prefix_span`], `stored_length` at 136),
/// when that span lies inside the file of `len` bytes; `None` otherwise. Used only to skip a quarantined record.
#[cfg(feature = "object-meta")]
fn raw_span_end(bytes: &[u8], off: u64, len: u64, align: u32) -> Option<u64> {
    let PrefixSpan::End(prefix) = prefix_span(bytes) else {
        return None;
    };
    let stored = u64::from_le_bytes(bytes.get(136..144)?.try_into().ok()?);
    let span = span_len(u64::try_from(prefix).ok()?, stored, align).ok()?;
    off.checked_add(span).filter(|e| *e <= len)
}

/// Option (A) (S6.20 E5): whether the record prefix at the start of `bytes` verifies its prefix CRC (u32 at 184, over
/// the prefix with that field taken as zero) over the span its length evidence locates ([`prefix_span`]). The scan-local
/// pre-check that tells a CRC-valid record breaking a field rule (unsupported: stop with a report) from garbage that
/// broke a field the codec checks before its CRC (`header_format_version`, `fixed_header_len`): the codec's answer
/// for those is unsupported, but SEAM-04 §3.8 lets nothing but the span-locating length evidence precede the CRC, so
/// bytes whose CRC does not verify are no record, whatever field failed first.
fn prefix_crc_verifies(bytes: &[u8]) -> bool {
    let PrefixSpan::End(end) = prefix_span(bytes) else {
        return false;
    };
    let (Some(head), Some(stored), Some(rest)) =
        (bytes.get(..184), bytes.get(184..188), bytes.get(188..end))
    else {
        return false;
    };
    let crc = crc32c_append(crc32c_append(crc32c(head), &[0; 4]), rest);
    stored == crc.to_le_bytes()
}

/// The first SEAM-04 `SEGMENT_BINDING` value in the TLV area of the record prefix at the start of `bytes`, walked by
/// the v1 layout (TLVs from byte 192 to `total_header_len`; each type u16, flags u16, length u32, value, zero pad to
/// 8) without decoding anything else. Read only from a prefix whose CRC verified ([`bound_to`]), never to accept a
/// record.
fn raw_binding(bytes: &[u8]) -> Option<[u8; 16]> {
    use nv_stx_format::record::{FIXED_HEADER_LEN, TLV_SEGMENT_BINDING};
    let u32_at = |at: usize| {
        bytes
            .get(at..at.checked_add(4)?)
            .and_then(|b| <[u8; 4]>::try_from(b).ok())
            .map(u32::from_le_bytes)
    };
    let total = usize::try_from(u32_at(12)?).ok()?;
    let mut at = FIXED_HEADER_LEN;
    while at < total {
        let typ = bytes
            .get(at..at.checked_add(2)?)
            .and_then(|b| <[u8; 2]>::try_from(b).ok())
            .map(u16::from_le_bytes)?;
        let len = usize::try_from(u32_at(at.checked_add(4)?)?).ok()?;
        let value = at.checked_add(8)?;
        let end = value.checked_add(len)?;
        if typ == TLV_SEGMENT_BINDING {
            return bytes
                .get(value..end)
                .and_then(|v| <[u8; 16]>::try_from(v).ok());
        }
        at = end.checked_add(7)? & !7;
    }
    None
}

/// Whether the record prefix at the start of `bytes` is bound to segment `segment_id`: its prefix CRC verifies over
/// the span its length evidence locates, and its raw `SEGMENT_BINDING` is that ID. Such bytes are this life's record
/// in a RECYCLED segment even when this reader cannot decode them (a later writer's feature): they never end the log
/// (XO ruling on #1900: a recycled log ends only where the raw binding is not this segment's).
fn bound_to(bytes: &[u8], segment_id: &[u8; 16]) -> bool {
    prefix_crc_verifies(bytes) && raw_binding(bytes).as_ref() == Some(segment_id)
}

/// Option (A) (S6.20 E5): reads segment `segment_id` of `allocation` the way SEAM-04 §3.19 step 3 recovery reads an
/// unsealed segment, and lists the OBJECT_META carriers replay may publish. Each record is decoded (CRC first), its
/// owner checked against the header, its span located inside the file, its trailer verified and, for a carrier, its
/// whole payload checked against the block table and `payload_crc32c` (unsynced writes can reach the medium out of
/// order, so a valid prefix and trailer do not prove the bytes between them). A non-carrier record's payload is not
/// read: replay publishes only carriers. Read-only: nothing is cut, rewritten or sealed (the S8 recovery owns those).
///
/// The trusted chain, and how a failure is classified (XO HIGHs on 08b3bc098 and c4efe4d8c). The scan never tries to
/// tell a torn in-flight write from a damaged acknowledged record (it cannot); it only refuses to be silent about
/// anything that could be the latter:
/// - **Trusted chain.** The records reached from the first record offset by following CRC-verified prefix lengths.
///   No payload byte is ever parsed as a record there, so a client cannot forge a chain record. Only chain carriers
///   are listed.
/// - **Silent only** when the file ends before the span of the record at the end of the chain ends (its verified
///   prefix's span, or a prefix the file's end cuts, by the length evidence that locates it: [`ReplayEnd::Torn`]),
///   or every byte after the chain's last record is zero ([`ReplayEnd::Clean`]). A synced span is whole on disk, so
///   neither can hide an acknowledged record.
/// - **Span known** (the prefix verifies and the whole span is on disk, the trailer or carrier payload does not):
///   exactly that span is skipped, the chain goes on, and it is damage ([`ReplaySegmentScan::damaged`], with its
///   record ID) wherever it stands, the last record included. Never published; every valid carrier after it is.
/// - **Prefix fails** over bytes that are not all zero (and the file's end does not cut it): the span is unknown, so
///   the scan resyncs, looking for a record verified whole at each record-alignment boundary up to EOF. None:
///   [`ReplayEnd::TailUnverified`], reported, never published, never cut. One found: the
///   gap is damage (no record ID), and that record and every record after it in this segment are
///   [`ReplaySegmentScan::quarantined`]: reported and NEVER published. A resync can land inside an object's payload,
///   and CRC32C is not a MAC, so a client could upload bytes shaped like a record (valid magic, prefix CRC and trailer)
///   naming another bucket or key; nothing a client cannot forge proves such a record ours. The exit is that proof: a
///   keyed tag over the prefix (a pool-local MAC, a format change) or an independent registration of the pending
///   record (after a crash the in-memory pending window is gone and TiKV holds no unpublished entry, so neither exists
///   today). The cost until then, stated plainly: an acknowledged record after a damaged PREFIX is reported but not
///   replayed.
/// - **Unsupported** (a CRC-valid chain record this reader cannot accept): the scan stops ([`ReplayEnd::Unsupported`];
///   the caller stops the start with a report), unchanged. Past a resync, such a record is not provable either, so it
///   resyncs again instead of stopping the start. "CRC-valid" is checked, not assumed: the codec answers unsupported
///   for `header_format_version` and `fixed_header_len` before its CRC, so an unsupported answer stops the scan only
///   when the prefix CRC verifies over the span the length evidence locates ([`prefix_crc_verifies`]); otherwise the
///   bytes are a prefix that does not verify (crash garbage over bytes 8..12 included) and resync as above, ending in
///   an unverified tail or a quarantine, never a refused start. The price: a genuine newer writer's record (after a
///   downgrade) whose prefix this reader cannot verify by the v1 layout is reported and never published instead of
///   stopping the start. That fails closed for data and is visible, never silent; one whose v1 prefix CRC verifies
///   still stops the start.
///
/// Residual: a crash can leave an earlier in-flight record of the last unsynced batch torn while a later in-flight
/// record of the same batch reached the medium whole (out-of-order writeback). With the earlier record's prefix intact,
/// that is reported as damage ("damaged, or in flight at the crash") and the later record is replayed: it was never
/// acknowledged, so its outcome was unknown to the client and publishing it is allowed. With the earlier prefix torn,
/// the later record is quarantined instead.
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing or symlinked segment; `PF_IO`.
#[cfg(feature = "object-meta")]
pub fn scan_segment_for_replay(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
    segment_id: &[u8; 16],
    reg: &dyn ReprRegistry,
) -> Result<ReplaySegmentScan, NvStxError> {
    scan_segment_for_replay_quarantining(pool_root, allocation, segment_id, reg, &[])
}

/// [`scan_segment_for_replay`], except at the record offsets in `quarantined_here` (stops the caller's replay refused on
/// consecutive start attempts; XO follow-up to the promotion's review M3, and its HIGH on 78bda90b7). There an
/// **Unsupported** chain record does not stop the scan:
/// - its span known (its prefix CRC verifies and the span its length evidence locates lies inside the file): exactly
///   that span is [`ReplaySegmentScan::quarantined`] and the trusted chain goes on at the next record, so every
///   acknowledged carrier after it is still listed (no payload byte is parsed as a record);
/// - its span unknown (a length out of bounds): the scan resyncs past it as for a prefix that does not verify, and
///   what resync finds is quarantined, as before.
///
/// # Errors
/// As [`scan_segment_for_replay`].
#[cfg(feature = "object-meta")]
pub fn scan_segment_for_replay_quarantining(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
    segment_id: &[u8; 16],
    reg: &dyn ReprRegistry,
    quarantined_here: &[u64],
) -> Result<ReplaySegmentScan, NvStxError> {
    let seg = openat2(
        pool_root,
        segment_path(allocation, segment_id).as_str(),
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
        Mode::empty(),
        resolve(),
    )
    .map_err(open_err)?;
    let len = u64::try_from(fstat(&seg).map_err(|e| err(pf::PF_IO, e))?.st_size)
        .map_err(|_| overflow())?;
    let stop = |end: ReplayEnd| ReplaySegmentScan {
        header: None,
        carriers: Vec::new(),
        records: 0,
        damaged: Vec::new(),
        quarantined: Vec::new(),
        end,
        bytes: 0,
    };
    // SEAM-04 INV-PF-13: a header block shorter than 4 KiB never became durable (Lane::create syncs it before any
    // record), so the segment holds no acknowledged record: absent
    if len < u64::try_from(SEGMENT_HEADER_LEN).map_err(|_| overflow())? {
        return Ok(stop(ReplayEnd::Torn {
            offset: 0,
            code: pf::PF_TORN_RECORD,
        }));
    }
    let mut image = vec![0u8; SEGMENT_HEADER_LEN];
    read_exact_at(seg.as_fd(), &mut image, 0)?;
    let header = match decode_segment_header(&image, DecodeOptions::default()) {
        Ok(h) => h,
        Err(e) => {
            let code = e.error_code();
            return Ok(stop(if is_torn(code) {
                ReplayEnd::Torn { offset: 0, code }
            } else {
                ReplayEnd::Unsupported { offset: 0, code }
            }));
        }
    };
    // SEAM-04 INV-PF-09: the file is the segment its path names, of the allocation the caller was granted; a CRC-valid
    // header naming another is reported, never read for data (§3.19 step 4)
    if header.segment_id != *segment_id || header.allocation_id != *allocation {
        return Ok(stop(ReplayEnd::Unsupported {
            offset: 0,
            code: pf::PF_OWNERSHIP_MISMATCH,
        }));
    }
    // OD-PF-16: a sealed segment's log ends where its seal index record starts (that end is a clean one); a seal this
    // reader cannot accept is reported at the seal block and the segment left alone (§3.7, §3.19 step 3)
    let len = match sealed_tail(seg.as_fd(), &header, len, reg)? {
        SealedTail::Open => len,
        SealedTail::Sealed(log_end) | SealedTail::IndexTorn(log_end) => log_end,
        SealedTail::Unsupported(code) => {
            return Ok(stop(ReplayEnd::Unsupported {
                offset: len
                    .saturating_sub(u64::try_from(SEGMENT_HEADER_LEN).map_err(|_| overflow())?),
                code,
            }));
        }
    };
    let mut p = Prober {
        seg: seg.as_fd(),
        len,
        header: &header,
        reg,
        buf: Vec::new(),
        payload: Vec::new(),
        scratch: None,
        full: false,
        verified: None,
    };
    let align = u64::from(header.record_alignment);
    let mut off = first_record_offset(header.record_alignment);
    let mut carriers = Vec::new();
    let mut records = 0usize;
    let mut damaged: Vec<ReplayRegion> = Vec::new();
    let mut quarantined: Vec<ReplayRegion> = Vec::new();
    // set once a record was reached by resync: from there on nothing in this segment is trusted
    let mut quarantine = false;
    let mut end = ReplayEnd::Clean;
    while off < len {
        let examined = p.examine(off)?;
        // SEAM-04 INV-PF-18: (plan item 5, nv-stx R1) in a RECYCLED segment the log ends at the first offset that is
        // not a record of this life: a prefix that does not verify, or a CRC-valid one without this segment's binding
        // or of another generation (the earlier life's bytes, or a forgery inside its payloads). Nothing is resynced
        // past it, so no earlier byte is ever read as a record, and no such byte refuses the start. A receipt covers
        // only a synced prefix, so nothing past the end was acknowledged
        // a CRC-valid prefix bound to this segment never ends the log, decodable or not: it is this life's record, and
        // one this reader cannot accept stops the start with a report below (XO ruling on #1900)
        if header.is_recycled()
            && ends_recycled_log(&examined)
            && !bound_to(&p.buf, &header.segment_id)
        {
            end = ReplayEnd::RecycledEnd { offset: off };
            break;
        }
        match examined {
            Examined::ZerosToEof | Examined::SealIndex => break,
            Examined::Complete {
                end: rec_end,
                record_id,
                carrier,
            } => {
                if quarantine {
                    // SEAM-04 INV-PF-09: a record reached only by resync may be a client's payload shaped like one;
                    // reported, never published
                    quarantined.push(ReplayRegion {
                        offset: off,
                        len: rec_end.saturating_sub(off),
                        record_id: Some(record_id),
                    });
                } else {
                    if let Some(c) = carrier {
                        carriers.push(*c);
                    }
                    records = records.saturating_add(1);
                }
                off = rec_end;
            }
            // the caller quarantined this chain record (refused on consecutive start attempts), its span known from
            // a CRC-verified prefix: exactly that span is quarantined and the trusted chain goes on (XO HIGH on
            // 78bda90b7: one bad record never withholds the acknowledged records after it)
            Examined::Unsupported {
                end: Some(rec_end),
                record_id,
                ..
            } if !quarantine && quarantined_here.contains(&off) => {
                quarantined.push(ReplayRegion {
                    offset: off,
                    len: rec_end.saturating_sub(off),
                    record_id,
                });
                off = rec_end;
            }
            Examined::Unsupported { code, .. }
                if !quarantine && !quarantined_here.contains(&off) =>
            {
                // SEAM-04 INV-PF-13: a CRC-valid record of the trusted chain this reader cannot accept stops the scan
                // with a report (§3.19 step 3)
                end = ReplayEnd::Unsupported { offset: off, code };
                break;
            }
            Examined::SpanKnown {
                end: rec_end,
                record_id,
                ..
            } => {
                // SEAM-04 INV-PF-13: the whole span is on disk and does not verify. A synced span would have, so this
                // is a media fault or a write in flight at the crash, and the scan cannot tell which: damage, never
                // silent, never published. The span comes from a CRC-verified prefix: skip exactly it (no payload byte
                // is parsed as a record)
                damaged.push(ReplayRegion {
                    offset: off,
                    len: rec_end.saturating_sub(off),
                    record_id: Some(record_id),
                });
                off = rec_end;
            }
            // SEAM-04 INV-PF-13: the file ends before the span at `off` ends (a verified prefix's span, or the length
            // evidence of a prefix the end cuts): an incomplete write, never a synced one, so absent and silent
            Examined::PastEof { code } => {
                end = ReplayEnd::Torn { offset: off, code };
                break;
            }
            // a prefix that does not verify (or, past a resync, one this reader cannot accept; or a quarantined chain
            // record whose span is unknown): its span is unknown
            Examined::PrefixTorn { code } | Examined::Unsupported { code, .. } => {
                let from = off.checked_add(align).ok_or_else(overflow)?;
                match p.resync(from)? {
                    Some(next) => {
                        damaged.push(ReplayRegion {
                            offset: off,
                            len: next.saturating_sub(off),
                            record_id: None,
                        });
                        quarantine = true;
                        off = next;
                    }
                    None => {
                        // non-zero bytes no verified prefix explains, nothing whole after them: a torn write and a
                        // damaged acknowledged prefix look alike here, so reported, never silent (XO HIGH)
                        end = ReplayEnd::TailUnverified { offset: off, code };
                        break;
                    }
                }
            }
        }
    }
    Ok(ReplaySegmentScan {
        header: Some(header),
        carriers,
        records,
        damaged,
        quarantined,
        end,
        bytes: off,
    })
}

/// Whether `e`, in a RECYCLED segment, ends the log: bytes that are not a record of this life. A prefix that does not
/// verify, a CRC-valid one the segment does not own ([`SegmentHeaderV1::owns_record`]: no binding, another binding,
/// another generation or owner), or one the codec refused before its identity could be checked. A record this life
/// owns that this reader cannot accept still stops the start with a report (§3.19 step 3).
#[cfg(feature = "object-meta")]
fn ends_recycled_log(e: &Examined) -> bool {
    match e {
        Examined::PrefixTorn { .. } => true,
        Examined::Unsupported {
            code, record_id, ..
        } => *code == pf::PF_OWNERSHIP_MISMATCH || record_id.is_none(),
        _ => false,
    }
}

/// What [`Prober::examine`] found at one offset.
#[cfg(feature = "object-meta")]
enum Examined {
    /// Every byte from here to EOF is zero (the zero-ahead tail): the end of the log.
    ZerosToEof,
    /// This segment's seal index record (OD-PF-16): the end of the log, whatever follows it (a seal block, or the
    /// remains of a seal a crash interrupted).
    SealIndex,
    /// A record verified whole: CRC-valid prefix of this segment's owner, span inside the file, trailer and (for a
    /// carrier) payload. `carrier` is its OBJECT_META carrier, if it is one.
    Complete {
        end: u64,
        record_id: [u8; 16],
        carrier: Option<Box<ReplayCarrier>>,
    },
    /// A CRC-valid prefix whose trailer or payload fails as torn (`code`): its span (to `end`) is known from verified
    /// bytes.
    SpanKnown {
        end: u64,
        record_id: [u8; 16],
        code: nv_stx_errors::ErrorCode,
    },
    /// The file ends before the span here ends: a CRC-valid prefix whose span runs past EOF, or a prefix the file's end
    /// cuts ([`cut_by_eof`]).
    PastEof { code: nv_stx_errors::ErrorCode },
    /// A prefix that does not verify (`code`: torn or checksum), over bytes that are not all zero.
    PrefixTorn { code: nv_stx_errors::ErrorCode },
    /// A CRC-valid record this reader cannot accept (`code`): another owner, an unsupported field, an unlocatable span.
    /// `end` is its span's end when the CRC-verified length evidence locates it inside the file (`None`: unknown);
    /// `record_id` is its ID when the codec decoded the prefix.
    Unsupported {
        code: nv_stx_errors::ErrorCode,
        end: Option<u64>,
        record_id: Option<[u8; 16]>,
    },
}

/// Option (A) (S6.20 E5): one segment's reader for [`scan_segment_for_replay`], with reused buffers.
#[cfg(feature = "object-meta")]
struct Prober<'a> {
    seg: BorrowedFd<'a>,
    len: u64,
    header: &'a SegmentHeaderV1,
    reg: &'a dyn ReprRegistry,
    buf: Vec<u8>,
    payload: Vec<u8>,
    scratch: Option<DecodedPrefix>,
    /// S4.4 slice 2 (scrub): every record's payload is verified, not only a carrier's.
    full: bool,
    /// S4.4 slice 3: the ID of the record [`Self::examine`] is reading, once its prefix verified and its owner holds.
    verified: Option<[u8; 16]>,
}

#[cfg(feature = "object-meta")]
impl Prober<'_> {
    /// Classifies the bytes at `off` (module rules: CRC first, then owner, span, trailer, carrier payload).
    fn examine(&mut self, off: u64) -> Result<Examined, NvStxError> {
        self.verified = None;
        let max_prefix = u64::try_from(MAX_PREFIX_LEN).map_err(|_| overflow())?;
        let n = usize::try_from(self.len.saturating_sub(off).min(max_prefix))
            .map_err(|_| overflow())?;
        self.buf.clear();
        self.buf.resize(n, 0);
        read_exact_at(self.seg, &mut self.buf, off)?;
        let d = match decode_record_prefix_into(
            &self.buf,
            self.reg,
            DecodeOptions::default(),
            &mut self.scratch,
        ) {
            Ok(d) => d,
            Err(e) => {
                // SEAM-04 INV-PF-13: an unsupported answer counts only from a prefix whose CRC verified. The codec
                // checks header_format_version and fixed_header_len before its CRC; garbage over them is no record
                // (scan-local pre-check, the codec's answers unchanged for its other readers)
                let code = match e.error_code() {
                    c if is_torn(c) => c,
                    c if prefix_crc_verifies(&self.buf) => c,
                    _ => pf::PF_CHECKSUM_MISMATCH,
                };
                // `buf` holds every byte to EOF when it is shorter than the prefix bound
                let to_eof = u64::try_from(n).map_err(|_| overflow())? < max_prefix;
                return Ok(if zero_to_eof(self.seg, off, self.len)? {
                    Examined::ZerosToEof
                } else if is_torn(code) && to_eof && cut_by_eof(&self.buf) {
                    Examined::PastEof { code }
                } else if is_torn(code) {
                    Examined::PrefixTorn { code }
                } else {
                    // the CRC verified over the span the length evidence locates: that span is trusted
                    Examined::Unsupported {
                        code,
                        end: raw_span_end(&self.buf, off, self.len, self.header.record_alignment),
                        record_id: None,
                    }
                });
            }
        };
        let h = &d.header;
        let header = self.header;
        let span = u64::try_from(d.prefix_len)
            .map_err(|_| overflow())
            .and_then(|p| {
                span_len(p, h.stored_length, header.record_alignment).map_err(Into::into)
            });
        // SEAM-04 INV-PF-09: a CRC-valid record of another owner or generation, or (recycled, INV-PF-18) without this
        // segment's binding, is never read for data
        if !header.owns_record(h) {
            return Ok(Examined::Unsupported {
                code: pf::PF_OWNERSHIP_MISMATCH,
                end: span
                    .as_ref()
                    .ok()
                    .and_then(|s| off.checked_add(*s))
                    .filter(|e| *e <= self.len),
                record_id: Some(h.record_id),
            });
        }
        self.verified = Some(h.record_id);
        // OD-PF-16: this segment's seal index record (CRC-valid prefix, this owner) ends the log, whole or torn: the
        // sealer writes it only after a sync covering every record, so nothing after it is a record
        if h.kind == RecordKind::SegmentSealIndex {
            return Ok(Examined::SealIndex);
        }
        let Ok(span) = span else {
            return Ok(Examined::Unsupported {
                code: pf::PF_LENGTH_OVERFLOW,
                end: None,
                record_id: Some(h.record_id),
            });
        };
        // SEAM-04 INV-PF-13: a span the file's end cuts is length evidence of an incomplete write
        let Some(rec_end) = off.checked_add(span).filter(|e| *e <= self.len) else {
            return Ok(Examined::PastEof {
                code: pf::PF_TORN_RECORD,
            });
        };
        let Ok(span_u32) = u32::try_from(span) else {
            return Ok(Examined::Unsupported {
                code: pf::PF_LENGTH_OVERFLOW,
                end: Some(rec_end),
                record_id: Some(h.record_id),
            });
        };
        let known = |e: FormatError| {
            let code = e.error_code();
            if is_torn(code) {
                Examined::SpanKnown {
                    end: rec_end,
                    record_id: h.record_id,
                    code,
                }
            } else {
                Examined::Unsupported {
                    code,
                    end: Some(rec_end),
                    record_id: Some(h.record_id),
                }
            }
        };
        let mut tr = [0u8; TRAILER_LEN];
        let trailer_len = u64::try_from(TRAILER_LEN).map_err(|_| overflow())?;
        read_exact_at(
            self.seg,
            &mut tr,
            rec_end.checked_sub(trailer_len).ok_or_else(overflow)?,
        )?;
        // SEAM-04 INV-PF-13: a record is complete only when its trailer verifies and repeats its header
        let trailer = match verify_trailer(h, d.prefix_crc, &tr) {
            Ok(t) => t,
            Err(e) => return Ok(known(e)),
        };
        let carrier = h
            .tlvs
            .iter()
            .find(|t| t.typ == nv_stx_format::object_meta::TLV_OBJECT_META);
        // SEAM-04 INV-PF-13: a mark counts only on a record verified whole, payload included (§3.19 step 3's full
        // verification); an answered PUT's whole span was synced before its answer, so it always verifies. A scrub
        // verifies every record so (§3.19 step 3)
        if carrier.is_some() || self.full {
            // `pf.scrub.read_eio` (failpoints builds): the scrub's armed payload read fails as the device would; replay
            // (`full` false) never reaches it
            #[cfg(feature = "failpoints")]
            if self.full
                && crate::failpoints::last_hit(
                    &header.segment_id,
                    crate::failpoints::Failpoint::ScrubReadEio,
                )
            {
                return Err(err(pf::PF_IO, Errno::IO));
            }
            let at = off
                .checked_add(u64::try_from(d.prefix_len).map_err(|_| overflow())?)
                .ok_or_else(overflow)?;
            if let Err(e) = verify_payload_at(self.seg, d, &trailer, at, &mut self.payload)? {
                return Ok(known(e));
            }
        }
        let Some(t) = carrier else {
            return Ok(Examined::Complete {
                end: rec_end,
                record_id: h.record_id,
                carrier: None,
            });
        };
        Ok(Examined::Complete {
            end: rec_end,
            record_id: h.record_id,
            carrier: Some(Box::new(ReplayCarrier {
                record_id: h.record_id,
                staging_lease_id: h.staging_lease_id,
                object_meta: t.value.clone(),
                locator: RecordLocatorV1 {
                    span_len: span_u32,
                    offset: off,
                    segment_generation: header.segment_generation,
                    pool_id: header.pool_id,
                    allocation_id: header.allocation_id,
                    segment_id: header.segment_id,
                    prefix_crc: d.prefix_crc,
                },
                carrier: CarrierFacts {
                    logical_length: h.logical_length,
                    stored_length: h.stored_length,
                    payload_crc32c: trailer.payload_crc,
                    representation: nv_stx_encoded_store::store::Representation::of(h),
                },
            })),
        })
    }

    /// The first record-alignment boundary at or after `from` that holds a record verified whole
    /// ([`Examined::Complete`]), searching to EOF in 1 MiB reads and decoding only where the record magic stands.
    fn resync(&mut self, from: u64) -> Result<Option<u64>, NvStxError> {
        const CHUNK: u64 = 1 << 20;
        let align = u64::from(self.header.record_alignment);
        if align == 0 {
            return Ok(None);
        }
        let mut base = from
            .div_ceil(align)
            .checked_mul(align)
            .ok_or_else(overflow)?;
        let mut chunk = Vec::new();
        while base < self.len {
            // CHUNK is a multiple of every record alignment (512..=65536), so `base` stays aligned
            let n = usize::try_from(self.len.saturating_sub(base).min(CHUNK))
                .map_err(|_| overflow())?;
            chunk.clear();
            chunk.resize(n, 0);
            read_exact_at(self.seg, &mut chunk, base)?;
            let step = usize::try_from(align).map_err(|_| overflow())?;
            let mut at = 0usize;
            while at < n {
                if chunk.get(at..at.saturating_add(8)) == Some(&RECORD_MAGIC[..]) {
                    let cand = base
                        .checked_add(u64::try_from(at).map_err(|_| overflow())?)
                        .ok_or_else(overflow)?;
                    if matches!(self.examine(cand)?, Examined::Complete { .. }) {
                        return Ok(Some(cand));
                    }
                }
                at = at.saturating_add(step);
            }
            base = base
                .checked_add(u64::try_from(n).map_err(|_| overflow())?)
                .ok_or_else(overflow)?;
        }
        Ok(None)
    }
}

/// [`verify_payload`]'s checks (every block CRC of the table, and `payload_crc32c` over the whole payload) on the
/// `stored_length` payload bytes at `at`, read into `buf` in windows of whole check blocks of at most
/// [`MAX_READ_WINDOW`], so no buffer holds a whole 16 MiB payload (§3.22). Outer error: I/O; inner: the record's failure.
#[cfg(feature = "object-meta")]
fn verify_payload_at(
    seg: BorrowedFd<'_>,
    d: &DecodedPrefix,
    t: &nv_stx_format::record::Trailer,
    at: u64,
    buf: &mut Vec<u8>,
) -> Result<Result<(), FormatError>, NvStxError> {
    // the codec bounds check_block_size to 4 KiB..1 MiB, so the window holds at least one whole block
    let cbs = u64::from(d.header.check_block_size).max(1);
    let window = MAX_READ_WINDOW
        .checked_div(cbs)
        .unwrap_or(1)
        .max(1)
        .saturating_mul(cbs);
    let stored = d.header.stored_length;
    let (mut done, mut crc) = (0u64, 0u32);
    while done < stored {
        let n = window.min(stored.saturating_sub(done));
        buf.clear();
        buf.resize(usize::try_from(n).map_err(|_| overflow())?, 0);
        read_exact_at(seg, buf, at.checked_add(done).ok_or_else(overflow)?)?;
        let first = done
            .checked_div(cbs)
            .and_then(|b| u32::try_from(b).ok())
            .ok_or_else(overflow)?;
        if let Err(e) = verify_blocks(d, first, buf) {
            return Ok(Err(e));
        }
        crc = crc32c_append(crc, buf);
        done = done.saturating_add(n);
    }
    Ok(if crc == t.payload_crc {
        Ok(())
    } else {
        Err(FormatError::ChecksumMismatch("payload_crc32c"))
    })
}

/// S4.4 slice 2 (WP-D3-04 task 1): what [`verify_segment`] found in one segment. It holds no payload byte.
#[cfg(feature = "object-meta")]
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SegmentVerify {
    /// The segment ends with a seal block (its probe holds). An open segment's tail is recovery's (§3.19), so nothing
    /// past its header is read.
    pub sealed: bool,
    /// The seal verified: the seal block, the seal index record whole and its SHA-256 digest, and `verify_seal`'s
    /// cross-checks (§3.19 step 3, "verify seal index digest lazily (scrub)").
    pub seal_ok: bool,
    /// Records verified whole: prefix CRC, owner, span, trailer, every block CRC and `payload_crc32c`.
    pub records_ok: usize,
    /// Bytes of the segment the walk covered.
    pub bytes_read: u64,
    /// Every record that failed, in file order.
    pub corrupt: Vec<CorruptRecord>,
    /// S4.4 slice 3 (M2): the walk found damage, but the file under the segment's name is no longer the one it read
    /// (gone, another inode, or other header bytes: recycled or reclaimed meanwhile), so nothing is reported and
    /// `corrupt` is empty.
    pub changed: bool,
}

/// One record [`verify_segment`] found corrupt.
#[cfg(feature = "object-meta")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CorruptRecord {
    /// From a CRC-verified prefix only: `None` for a prefix that failed or could not be read (the rest of the segment
    /// is unverifiable, so the walk stops there), for the segment header and for a seal that did not verify or read.
    pub record_id: Option<[u8; 16]>,
    pub offset: u64,
    pub code: nv_stx_errors::ErrorCode,
}

/// S4.4 slice 2 (WP-D3-04 task 1, CT-PF-19): verifies sealed segment `segment_id` of `allocation`, owned by `tenant`
/// and `namespace`, through recovery's own record walk ([`scan_segment_for_replay`]'s prober, every payload checked)
/// and its seal check ([`sealed_tail`]). Read-only: nothing is cut, rewritten or sealed. Records are walked from the
/// first record offset to the seal index; a record whose prefix verifies but whose blocks, payload CRC or trailer do
/// not is corrupt and skipped by its verified span; after a prefix that does not verify the walk stops.
///
/// S4.4 slice 3: a media or format finding inside this segment is a [`CorruptRecord`], never an `Err`: a failed read
/// (`PF_IO`) of the header, a record or the seal, and a header that fails its codec (offset 0); the walk stops there.
/// Before any is reported the name is re-opened: a file that is gone, another inode or other header bytes than the walk
/// read gives [`SegmentVerify::changed`] and no finding (M2: recycled or reclaimed under the walk).
///
/// # Errors
/// `PF_OWNERSHIP_MISMATCH` for a missing or symlinked segment, or a header naming another segment, allocation or
/// owner; `PF_IO` for a failed open or `fstat`.
#[cfg(feature = "object-meta")]
pub fn verify_segment(
    pool_root: BorrowedFd<'_>,
    allocation: &[u8; 16],
    segment_id: &[u8; 16],
    owner: (&[u8; 16], &[u8; 16]),
    reg: &dyn ReprRegistry,
) -> Result<SegmentVerify, NvStxError> {
    let path = segment_path(allocation, segment_id);
    let open = || {
        let fd = openat2(
            pool_root,
            path.as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW,
            Mode::empty(),
            resolve(),
        )
        .map_err(open_err)?;
        let st = fstat(&fd).map_err(|e| err(pf::PF_IO, e))?;
        let len = u64::try_from(st.st_size).map_err(|_| overflow())?;
        Ok::<_, NvStxError>((fd, (st.st_dev, st.st_ino), len))
    };
    let read_header = |fd: BorrowedFd<'_>| {
        let mut image = vec![0u8; SEGMENT_HEADER_LEN];
        read_exact_at(fd, &mut image, 0).map(|()| image)
    };
    let (seg, ident, len) = open()?;
    // SEAM-04 INV-PF-13: Lane::create makes the header block durable before any record, so a file shorter than the
    // header block, or a torn header with only zeros after it, is a create a crash cut short. It holds no record and
    // replay settles it as absent; scrub reports nothing for it, so no restart raises a false alarm or a hold.
    let block = u64::try_from(SEGMENT_HEADER_LEN).map_err(|_| overflow())?;
    if len < block {
        return Ok(SegmentVerify::default());
    }
    let image = read_header(seg.as_fd());
    if let Ok(img) = &image
        && decode_segment_header(img, DecodeOptions::default())
            .is_err_and(|e| is_torn(e.error_code()))
        && zero_to_eof(seg.as_fd(), block, len).unwrap_or(false)
    {
        return Ok(SegmentVerify::default());
    }
    let out = match &image {
        Ok(image) => walk_segment(seg.as_fd(), image, len, allocation, segment_id, owner, reg)?,
        Err(e) => SegmentVerify {
            corrupt: vec![CorruptRecord {
                record_id: None,
                offset: 0,
                code: e.code(),
            }],
            ..SegmentVerify::default()
        },
    };
    if out.corrupt.is_empty() {
        return Ok(out);
    }
    #[cfg(feature = "failpoints")]
    crate::failpoints::run_before_scrub_recheck(segment_id);
    // SEAM-04 INV-PF-18: the name may have been recycled or reclaimed while the walk held the old file, whose old header
    // then met a new life's bytes; report only for the same inode with the same header bytes (or the same failed read)
    let same = open().is_ok_and(|(fd, id, _)| {
        id == ident && read_header(fd.as_fd()).ok().as_deref() == image.as_deref().ok()
    });
    Ok(if same {
        out
    } else {
        SegmentVerify {
            changed: true,
            bytes_read: out.bytes_read,
            ..SegmentVerify::default()
        }
    })
}

/// [`verify_segment`]'s walk of the open segment `seg` (`len` bytes, header block `image`). `Err` only for a header
/// naming another segment, allocation or owner; every other finding is a [`CorruptRecord`].
#[cfg(feature = "object-meta")]
fn walk_segment(
    seg: BorrowedFd<'_>,
    image: &[u8],
    len: u64,
    allocation: &[u8; 16],
    segment_id: &[u8; 16],
    owner: (&[u8; 16], &[u8; 16]),
    reg: &dyn ReprRegistry,
) -> Result<SegmentVerify, NvStxError> {
    let block = u64::try_from(SEGMENT_HEADER_LEN).map_err(|_| overflow())?;
    let mut out = SegmentVerify {
        bytes_read: block,
        ..SegmentVerify::default()
    };
    let corrupt = |record_id, offset, code| CorruptRecord {
        record_id,
        offset,
        code,
    };
    let header = match decode_segment_header(image, DecodeOptions::default()) {
        Ok(h) => h,
        Err(e) => {
            out.corrupt.push(corrupt(None, 0, e.error_code()));
            return Ok(out);
        }
    };
    // SEAM-04 INV-PF-09: the file is the segment its path names, of the allocation and owner the caller was granted
    if header.segment_id != *segment_id
        || header.allocation_id != *allocation
        || header.tenant_id != *owner.0
        || header.namespace_id != *owner.1
    {
        return Err(mismatch(
            "segment header names another segment, allocation or owner",
        ));
    }
    let tail = match sealed_tail(seg, &header, len, reg) {
        Ok(t) => t,
        // a failed read of the seal block or index: a media finding, reported at the seal block
        Err(e) => {
            out.corrupt
                .push(corrupt(None, len.saturating_sub(block), e.code()));
            return Ok(out);
        }
    };
    let log_end = match tail {
        SealedTail::Open => return Ok(out),
        SealedTail::Sealed(end) => {
            out.seal_ok = true;
            end
        }
        // the seal block's probe holds over a seal index whose framing fails: its bytes changed after the sealer
        // synced them (it syncs the index before the block)
        SealedTail::IndexTorn(end) => {
            out.corrupt
                .push(corrupt(None, end, pf::PF_CHECKSUM_MISMATCH));
            end
        }
        SealedTail::Unsupported(code) => {
            out.sealed = true;
            out.corrupt
                .push(corrupt(None, len.saturating_sub(block), code));
            return Ok(out);
        }
    };
    out.sealed = true;
    // the seal index record and the seal block, read by `sealed_tail`
    out.bytes_read = out.bytes_read.saturating_add(len.saturating_sub(log_end));
    let mut p = Prober {
        seg,
        len: log_end,
        header: &header,
        reg,
        buf: Vec::new(),
        payload: Vec::new(),
        scratch: None,
        full: true,
        verified: None,
    };
    let first = first_record_offset(header.record_alignment);
    let mut off = first;
    while off < log_end {
        // a failed read (EIO) at `off`: that record (its ID once its prefix verified) is unreadable and nothing after
        // it is verified, so the walk stops
        let found = match p.examine(off) {
            Ok(f) => f,
            Err(e) => {
                out.corrupt.push(corrupt(p.verified, off, e.code()));
                break;
            }
        };
        // SEAM-04 INV-PF-13: a record counts only verified whole; one whose span is known from a verified prefix is
        // skipped by it, anything else stops the walk (no unverified byte is ever parsed as a record)
        let next = match found {
            Examined::Complete { end, .. } => {
                out.records_ok = out.records_ok.saturating_add(1);
                Some(end)
            }
            Examined::SpanKnown {
                end,
                record_id,
                code,
            } => {
                out.corrupt.push(corrupt(Some(record_id), off, code));
                Some(end)
            }
            Examined::Unsupported {
                code,
                end,
                record_id,
            } => {
                out.corrupt.push(corrupt(record_id, off, code));
                end
            }
            // a sealed log holds records up to its seal index: zeros, a seal index or a tear before it are damage
            Examined::ZerosToEof => {
                out.corrupt.push(corrupt(None, off, pf::PF_TORN_RECORD));
                None
            }
            Examined::SealIndex => {
                out.corrupt
                    .push(corrupt(None, off, pf::PF_FORMAT_UNSUPPORTED));
                None
            }
            Examined::PastEof { code } | Examined::PrefixTorn { code } => {
                out.corrupt.push(corrupt(None, off, code));
                None
            }
        };
        match next {
            Some(end) if end > off => off = end,
            _ => break,
        }
    }
    out.bytes_read = out
        .bytes_read
        .saturating_add(off.min(log_end).saturating_sub(first));
    Ok(out)
}

/// An open segment, verified against its expected owner (§3.17 step 2).
pub struct SegmentReader {
    seg: OwnedFd,
    header: SegmentHeaderV1,
    /// S6.29: the pool's `dontneed` or `direct` read mode; `None` reads buffered ([`SegmentReader::open`] alone).
    io: Option<ReaderIo>,
}

/// S6.29: a reader's share of its pool's data I/O ([`crate::data_io`]).
pub(crate) struct ReaderIo {
    pool: Arc<PoolIo>,
    /// The verified pool root, for the direct descriptor's open beneath it.
    root: Arc<OwnedFd>,
    /// The `O_DIRECT` descriptor, opened on the first read that takes `direct` (never in the other modes).
    direct: OnceLock<OwnedFd>,
}

impl SegmentReader {
    /// Opens a segment beneath the pool root and checks its header against `owner`.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` for any owner disagreement, a missing file or a symlinked path; header decode errors;
    /// `PF_IO`.
    pub fn open(
        pool_root: BorrowedFd<'_>,
        segment_id: &[u8; 16],
        owner: &SegmentOwner,
    ) -> Result<Self, NvStxError> {
        let path = segment_path(&owner.allocation_id, segment_id);
        let open = |noatime: OFlags| {
            openat2(
                pool_root,
                path.as_str(),
                OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | noatime,
                Mode::empty(),
                resolve(),
            )
        };
        // S6.29: a read never updates the segment's atime; storage that does not own the file (EPERM) opens without
        let seg = match open(OFlags::NOATIME) {
            Err(Errno::PERM) => open(OFlags::empty()),
            r => r,
        }
        .map_err(open_err)?;
        let mut image = vec![0u8; SEGMENT_HEADER_LEN];
        read_exact_at(seg.as_fd(), &mut image, 0)?;
        let header = decode_segment_header(&image, DecodeOptions::default())?;
        // SEAM-04 INV-PF-09: ownership is verified on every open, against what the caller was granted
        if header.segment_id != *segment_id
            || header.pool_id != owner.pool_id
            || header.allocation_id != owner.allocation_id
            || header.tenant_id != owner.tenant_id
            || header.namespace_id != owner.namespace_id
            || header.security_domain_id != owner.security_domain_id
            || header.allocation_generation > owner.allocation_generation
        {
            return Err(mismatch("segment owner differs from the reader's grant"));
        }
        Ok(Self {
            seg,
            header,
            io: None,
        })
    }

    /// S6.29: this reader takes `pool`'s read mode; `root` is the pool root it was opened beneath. A `buffered` pool
    /// keeps the plain reader.
    pub(crate) fn with_io(mut self, pool: Arc<PoolIo>, root: Arc<OwnedFd>) -> Self {
        if pool.cfg.read_mode != ReadMode::Buffered {
            self.io = Some(ReaderIo {
                pool,
                root,
                direct: OnceLock::new(),
            });
        }
        self
    }

    /// The segment's read descriptor (`data_read_advice`, [`PoolIo::advise_reader`]).
    pub(crate) fn fd(&self) -> BorrowedFd<'_> {
        self.seg.as_fd()
    }

    /// The verified segment header.
    pub fn header(&self) -> &SegmentHeaderV1 {
        &self.header
    }

    /// Reads exactly `dst.len()` payload bytes at `off` in the pool's read mode ([`crate::data_io`]); every check after
    /// it runs on `dst` as on a buffered read.
    fn read_payload(&self, dst: &mut [u8], off: u64) -> Result<(), NvStxError> {
        let Some(io) = &self.io else {
            return read_exact_at(self.seg.as_fd(), dst, off);
        };
        let len = u64::try_from(dst.len()).map_err(|_| overflow())?;
        match io.pool.mode_for(len) {
            ReadMode::Buffered => read_exact_at(self.seg.as_fd(), dst, off),
            ReadMode::DontNeed => {
                read_exact_at(self.seg.as_fd(), dst, off)?;
                // the pages are clean: a record is readable only after its fdatasync
                io.pool.advise_read(self.seg.as_fd(), off, len);
                Ok(())
            }
            ReadMode::Direct => {
                if let Some(fd) = self.direct_fd(io)? {
                    match read_direct_exact(fd, dst, off) {
                        Ok(()) => {
                            io.pool.counted_direct_read();
                            return Ok(());
                        }
                        Err(DirectFail::Failed(e)) => return Err(e),
                        Err(DirectFail::Refused(e)) => io.pool.refuse(e, "preadv"),
                    }
                }
                // refused (now latched for the pool): this read is served buffered, never an error to the client
                read_exact_at(self.seg.as_fd(), dst, off)
            }
        }
    }

    /// The reader's `O_DIRECT` descriptor, opened on first use; `None` once the pool is refused.
    fn direct_fd<'a>(&'a self, io: &'a ReaderIo) -> Result<Option<BorrowedFd<'a>>, NvStxError> {
        if let Some(fd) = io.direct.get() {
            return Ok(Some(fd.as_fd()));
        }
        let path = segment_path(&self.header.allocation_id, &self.header.segment_id);
        let Some(fd) = io
            .pool
            .open_direct(io.root.as_fd(), &path, self.seg.as_fd())?
        else {
            return Ok(None);
        };
        // a reader is used from one thread; a lost race only drops the second descriptor
        let _ = io.direct.set(fd);
        Ok(io.direct.get().map(AsFd::as_fd))
    }

    /// Reads `out.len()` payload bytes of the record at `loc` from payload offset `start` into `out`, verifying every
    /// check block the range touches. A read of the whole payload also verifies the trailer and the payload CRC.
    ///
    /// # Errors
    /// `PF_OWNERSHIP_MISMATCH` (locator, segment or record identity disagree), `PF_STALE_GENERATION`,
    /// `PF_CHECKSUM_MISMATCH` (no byte of a failing block is returned), `PF_TORN_RECORD`, `PF_LENGTH_OVERFLOW` for a
    /// range past the payload, `PF_IO`.
    pub fn read_range(
        &self,
        loc: &RecordLocatorV1,
        record_id: &[u8; 16],
        start: u64,
        out: &mut [u8],
        reg: &dyn ReprRegistry,
        scratch: &mut ReadScratch,
    ) -> Result<(), NvStxError> {
        let len = u64::try_from(out.len()).map_err(|_| overflow())?;
        let p = self.plan_window(loc, record_id, start, len, reg, scratch)?;
        let win_len = usize::try_from(p.window.len).map_err(|_| overflow())?;
        // the decoded prefix lives in `prefix`; `buf` is reused for the block window
        let ReadScratch { buf, prefix } = scratch;
        buf.clear();
        buf.resize(win_len, 0);
        self.read_payload(buf, p.file_off)?;
        let d = prefix.as_ref().ok_or_else(overflow)?;
        self.check_window(d, &p, buf)?;
        let from = usize::try_from(start.saturating_sub(p.window.start)).map_err(|_| overflow())?;
        let src = buf
            .get(from..from.saturating_add(out.len()))
            .ok_or_else(overflow)?;
        out.copy_from_slice(src);
        Ok(())
    }

    /// Reads the covering block window of payload range `[start, start + len)` of the record at `loc` straight into
    /// `out[.. window.len]`, verifying every block of it (and, for the whole payload, the trailer and the payload CRC),
    /// and returns the window with its CRCs from the record's block table (SEAM-04 0.12 §3.17 step 4).
    ///
    /// # Errors
    /// As [`SegmentReader::read_range`]; `PF_LENGTH_OVERFLOW` also for a window longer than `MAX_READ_WINDOW` or than
    /// `out`, decided before any payload byte is read.
    #[allow(
        clippy::too_many_arguments,
        reason = "the read_range arguments plus the range length"
    )]
    pub fn read_window(
        &self,
        loc: &RecordLocatorV1,
        record_id: &[u8; 16],
        start: u64,
        len: u64,
        out: &mut [u8],
        reg: &dyn ReprRegistry,
        scratch: &mut ReadScratch,
    ) -> Result<WindowInfo, NvStxError> {
        let p = self.plan_window(loc, record_id, start, len, reg, scratch)?;
        let win_len = usize::try_from(p.window.len).map_err(|_| overflow())?;
        // SEAM-04 INV-PF-50: a window longer than MAX_READ_WINDOW or the buffer is refused before the payload is read
        if p.window.len > MAX_READ_WINDOW || win_len > out.len() {
            return Err(
                FormatError::LengthOverflow("covering window longer than the read bound").into(),
            );
        }
        let window = out.get_mut(..win_len).ok_or_else(overflow)?;
        self.read_payload(window, p.file_off)?;
        let d = scratch.prefix.as_ref().ok_or_else(overflow)?;
        self.check_window(d, &p, window)?;
        let cbs = d.header.check_block_size;
        let first = usize::try_from(p.first).map_err(|_| overflow())?;
        let count =
            usize::try_from(p.window.len.div_ceil(u64::from(cbs))).map_err(|_| overflow())?;
        // SEAM-04 INV-PF-50: the window's CRCs are copied from the decoded, prefix-CRC-protected block table that
        // verified the bytes above, never computed from the bytes read
        let crcs = d
            .block_crcs
            .get(first..first.saturating_add(count))
            .ok_or_else(overflow)?;
        Ok(WindowInfo {
            window: p.window,
            blocks: VerifiedBlocks::from_table(cbs, p.first, crcs)?,
        })
    }

    /// Rule (SEAM-04 §3.17, the sealed whole read; `EncodedStore::read_record_for_seal`): reads the record's whole
    /// payload straight into `out[.. stored_length]` and returns the stored length with, when this read made no data
    /// pass, every block's CRC from the record's table. The prefix and its CRC, the record's identity and span, and the
    /// trailer are checked as on every read, each with its own error. With 1 to `MAX_VERIFIED_BLOCKS` blocks the bytes
    /// are not read again here: the table must tile the payload, its combined CRC-32C must equal the trailer's
    /// `payload_crc32c`, and the caller verifies every byte against the returned CRCs before using any. A longer
    /// table takes the full checks of `read_range` and returns `None`.
    ///
    /// # Errors
    /// As [`SegmentReader::read_range`]; `PF_LENGTH_OVERFLOW` for an `out` shorter than the payload, before it is read.
    pub fn read_whole_for_seal(
        &self,
        loc: &RecordLocatorV1,
        record_id: &[u8; 16],
        out: &mut [u8],
        reg: &dyn ReprRegistry,
        scratch: &mut ReadScratch,
    ) -> Result<(u64, Option<VerifiedBlocks>), NvStxError> {
        // SEAM-04 INV-PF-09: the prefix, its CRC and the record's identity and span, before any payload byte
        let p = self.plan_window(loc, record_id, 0, 0, reg, scratch)?;
        let d = scratch.prefix.as_ref().ok_or_else(overflow)?;
        let stored = d.header.stored_length;
        let len = usize::try_from(stored).map_err(|_| overflow())?;
        let payload = out.get_mut(..len).ok_or_else(|| {
            NvStxError::from(FormatError::LengthOverflow(
                "buffer shorter than the payload",
            ))
        })?;
        self.read_payload(payload, p.file_off)?;
        let mut t = [0u8; TRAILER_LEN];
        read_exact_at(self.seg.as_fd(), &mut t, p.trailer_off)?;
        let tr = verify_trailer(&d.header, d.prefix_crc, &t)?;
        let cbs = d.header.check_block_size;
        if (1..=MAX_VERIFIED_BLOCKS).contains(&d.block_crcs.len()) {
            // SEAM-04 INV-PF-13: no data pass here; the table (protected by the prefix CRC the locator names) must tile
            // the payload and agree with the trailer, and the caller's sealed verifier checks every block against it
            // before any byte is used. The payload_crc32c check is a consistency check of the table, not of the bytes
            let whole = crc32c_of_blocks(&d.block_crcs, u64::from(cbs), stored)
                .ok_or(FormatError::Torn("block table does not tile the payload"))?;
            if whole != tr.payload_crc {
                return Err(FormatError::ChecksumMismatch("payload_crc32c").into());
            }
            return Ok((
                stored,
                Some(VerifiedBlocks::from_table(cbs, 0, &d.block_crcs)?),
            ));
        }
        // SEAM-04 INV-PF-13: a table too long to return: every block and the payload CRC verify here, as read_range
        verify_blocks(d, 0, payload)?;
        if crc32c(payload) != tr.payload_crc {
            return Err(FormatError::ChecksumMismatch("payload_crc32c").into());
        }
        Ok((stored, None))
    }

    /// §3.17 steps 3-4 before any payload byte: the locator against the segment, the prefix and its CRC, the record's
    /// identity and span, and the covering window of `[start, start + len)`.
    fn plan_window(
        &self,
        loc: &RecordLocatorV1,
        record_id: &[u8; 16],
        start: u64,
        len: u64,
        reg: &dyn ReprRegistry,
        scratch: &mut ReadScratch,
    ) -> Result<WindowPlan, NvStxError> {
        loc.check_segment(&self.header)?;
        let ReadScratch { buf, prefix } = scratch;
        let span = u64::from(loc.span_len);
        let head = usize::try_from(span.min(u64::try_from(MAX_PREFIX_LEN).unwrap_or(u64::MAX)))
            .map_err(|_| overflow())?;
        buf.clear();
        buf.resize(head, 0);
        read_exact_at(self.seg.as_fd(), buf, loc.offset)?;
        let d = decode_record_prefix_into(buf, reg, DecodeOptions::default(), prefix)?;
        loc.check_prefix_crc(d.prefix_crc)?;
        let h = &d.header;
        // SEAM-04 INV-PF-09: the record is the one the caller resolved, of this segment's owner and life (INV-PF-18)
        if h.record_id != *record_id || !self.header.owns_record(h) {
            return Err(mismatch("record identity differs from the locator's"));
        }
        let prefix_len = u64::try_from(d.prefix_len).map_err(|_| overflow())?;
        if span_len(prefix_len, h.stored_length, self.header.record_alignment)? != span {
            return Err(FormatError::Torn("locator span differs from the record").into());
        }
        let stored = h.stored_length;
        let end = start.checked_add(len).ok_or_else(overflow)?;
        if end > stored {
            return Err(FormatError::LengthOverflow("range past the payload").into());
        }
        let window = StoredRange { start, len }.covering_window(h.check_block_size, stored)?;
        let first = window
            .start
            .checked_div(u64::from(h.check_block_size))
            .ok_or_else(overflow)?;
        let file_off = loc
            .offset
            .checked_add(prefix_len)
            .and_then(|x| x.checked_add(window.start))
            .ok_or_else(overflow)?;
        let trailer_off = loc
            .offset
            .checked_add(span)
            .and_then(|x| x.checked_sub(u64::try_from(TRAILER_LEN).ok()?))
            .ok_or_else(overflow)?;
        Ok(WindowPlan {
            window,
            first,
            file_off,
            full: start == 0 && end == stored,
            ends: end == stored,
            trailer_off,
        })
    }

    /// Verifies a window read for plan `p` against the decoded prefix `d`: every block; for a full read the trailer and
    /// the payload CRC; for a window that ends the record the trailer and its payload CRC against the block table.
    fn check_window(
        &self,
        d: &DecodedPrefix,
        p: &WindowPlan,
        window: &[u8],
    ) -> Result<(), NvStxError> {
        let first = u32::try_from(p.first).map_err(|_| overflow())?;
        // SEAM-04 INV-PF-13: every block the range touches verifies before any byte is returned (§3.17 steps 4, 6)
        verify_blocks(d, first, window)?;
        if p.full || p.ends {
            let mut t = [0u8; TRAILER_LEN];
            read_exact_at(self.seg.as_fd(), &mut t, p.trailer_off)?;
            let tr = verify_trailer(&d.header, d.prefix_crc, &t)?;
            if p.full {
                if crc32c(window) != tr.payload_crc {
                    return Err(FormatError::ChecksumMismatch("payload_crc32c").into());
                }
            } else {
                // SEAM-04 INV-PF-13: a window that ends the record checks the trailer too (a whole read in pieces is
                // never released with a torn or foreign trailer); its payload CRC against the table, the consistency
                // check the sealed whole read makes, with no data pass
                let whole = crc32c_of_blocks(
                    &d.block_crcs,
                    u64::from(d.header.check_block_size),
                    d.header.stored_length,
                )
                .ok_or(FormatError::Torn("block table does not tile the payload"))?;
                if whole != tr.payload_crc {
                    return Err(FormatError::ChecksumMismatch("payload_crc32c").into());
                }
            }
        }
        Ok(())
    }
}

/// Where a range's covering window lies, decided from the verified prefix before any payload byte is read.
struct WindowPlan {
    /// The covering block window, in payload offsets.
    window: StoredRange,
    /// The window's first block.
    first: u64,
    /// The window's file offset.
    file_off: u64,
    /// The request is the whole payload: the trailer and the payload CRC are checked too.
    full: bool,
    /// The request ends at the payload's end: the trailer is checked too, and its payload CRC against the table.
    ends: bool,
    trailer_off: u64,
}

/// What [`SegmentReader::read_window`] read: the covering window and its CRCs from the record's block table.
#[derive(Clone, Copy, Debug)]
pub struct WindowInfo {
    pub window: StoredRange,
    pub blocks: VerifiedBlocks,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use super::*;
    use nv_stx_format::record::{MAX_RECORD_PAYLOAD, MAX_TOTAL_HEADER_LEN};

    /// Arm main red (XO MAJOR, 19 November 2026): every fd-taking call's errno mapping. ALLOW: at the process's or the
    /// system's fd limit (`EMFILE`, `ENFILE`) an open (`open_err`), the lane's `dup` (its `std::io::Error`, as
    /// `try_clone` returns it), the repair's `O_PATH` open and a directory read's own open (`fd_err`) are all a plain
    /// `ERR_INTERNAL` that `is_fd_limit` recognises (no drive latches on it, no client sees a throttle). DENY: a device
    /// error stays `PF_IO`, and an isolation alarm stays `PF_OWNERSHIP_MISMATCH`.
    #[test]
    fn an_fd_limit_is_a_plain_internal_error_on_every_fd_taking_path_and_a_device_error_stays_pf_io()
     {
        // (operator order, 19 November 2026) the fd limit is a plain internal error the store recognises, never
        // `PF_BACKPRESSURE` (a client-visible SlowDown) and never device-class
        for e in [Errno::MFILE, Errno::NFILE] {
            for got in [fd_err(e), open_err(e)] {
                assert_eq!(got.code(), nv_stx_errors::err::ERR_INTERNAL, "{e:?}");
                assert!(is_fd_limit(&got), "{e:?}");
            }
            let io = std::io::Error::from_raw_os_error(e.raw_os_error());
            let dup = fd_err(Errno::from_io_error(&io).unwrap_or(Errno::IO));
            assert!(is_fd_limit(&dup), "the dup's {e:?}");
        }
        for e in [Errno::IO, Errno::NOSPC, Errno::ACCESS] {
            assert_eq!(fd_err(e).code(), pf::PF_IO, "{e:?}");
            assert_eq!(open_err(e).code(), pf::PF_IO, "{e:?}");
            assert!(!is_fd_limit(&fd_err(e)), "{e:?}");
        }
        assert!(
            !is_fd_limit(&NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build()),
            "another internal error is not the fd limit"
        );
        assert_eq!(
            open_err(Errno::NOENT).code(),
            pf::PF_OWNERSHIP_MISMATCH,
            "a missing file is still an isolation alarm"
        );
    }

    #[test]
    fn max_prefix_len_matches_the_codec_bounds() {
        let table = usize::try_from(MAX_RECORD_PAYLOAD / 4096).unwrap() * 4;
        assert_eq!(MAX_PREFIX_LEN, MAX_TOTAL_HEADER_LEN + table + 8);
    }

    /// T5 (§3.15 step 8): a write failure poisons the lane. No receipt is emitted, the synced length does not move,
    /// and every later append is refused, even a valid one. `fdatasync` is never retried to manufacture success.
    #[test]
    fn t5_a_failed_write_poisons_the_lane() {
        use nv_stx_format::desc::MediaClass;
        use nv_stx_format::record::{
            CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, ENCRYPTION_NONE, RecordKind, ReprField,
            TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
        };
        use nv_stx_format::segment::LaneClass;

        struct Raw;
        impl ReprRegistry for Raw {
            fn accepts(&self, f: ReprField, c: u16, v: u16) -> bool {
                v == 1
                    && match f {
                        ReprField::Compression => c == COMPRESSION_NONE,
                        ReprField::Encryption => c == ENCRYPTION_NONE,
                        ReprField::Chunking => c == 0x0301,
                    }
            }
        }
        let mut pc = vec![0u8; 40];
        pc.get_mut(..16).unwrap().copy_from_slice(&[0x77; 16]);
        pc.get_mut(16..24)
            .unwrap()
            .copy_from_slice(&1u64.to_le_bytes());
        pc.get_mut(24..26)
            .unwrap()
            .copy_from_slice(&1u16.to_le_bytes());
        let tlv = Tlv {
            typ: TLV_PROFILE_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: pc,
        };
        let id = |b: u8| [b; 16];
        let dir = std::env::temp_dir().join(format!("cp014-t5-{}", std::process::id()));
        let alloc = id(0x72);
        std::fs::create_dir_all(dir.join(allocation_dir(&alloc))).unwrap();
        let root = OwnedFd::from(std::fs::File::open(&dir).unwrap());
        let sh = SegmentHeaderV1 {
            required_features: 0,
            optional_features: 0,
            record_alignment: 4096,
            check_block_size: 4096,
            segment_id: id(0x70),
            pool_id: id(0x71),
            allocation_id: alloc,
            tenant_id: id(0x73),
            namespace_id: id(0x74),
            security_domain_id: id(0x75),
            segment_generation: 1,
            allocation_generation: 1,
            target_size_bytes: 1 << 30,
            media_class: MediaClass::Nvme,
            lane_class: LaneClass::LargeSequential,
            created_by_node_id: id(0x76),
            writer_epoch: 1,
            tlvs: vec![tlv.clone()],
        };
        let mut lane = Lane::create(root.as_fd(), sh).unwrap();
        let payload = vec![0x5Au8; 9000];
        let header = RecordHeaderV1 {
            required_features: 0,
            optional_features: 0,
            kind: RecordKind::DataChunk,
            representation_version: 1,
            chunking_code: 0x0301,
            chunking_version: 1,
            checksum_code: CHECKSUM_CRC32C_BLOCKED,
            compression_code: COMPRESSION_NONE,
            compression_version: 1,
            encryption_code: ENCRYPTION_NONE,
            encryption_version: 1,
            tenant: id(0x73),
            namespace: id(0x74),
            security_domain: id(0x75),
            record_id: id(0x78),
            allocation_id: alloc,
            allocation_generation: 1,
            segment_generation: 0,
            logical_length: 9000,
            stored_length: 0,
            check_block_size: 0,
            record_sequence: 0,
            staging_lease_id: id(0x79),
            tlvs: vec![tlv],
        };
        let mut out = Vec::new();
        // PRESERVE: a healthy lane writes and receipts
        let mut ok = [RecordWrite {
            header: header.clone(),
            payload: &payload,
        }];
        lane.append(&mut ok, &Raw, &mut out).unwrap();
        assert_eq!(out.len(), 1);
        let synced = lane.synced_len();
        // WP-D0-13 task 6: a closed lane (a dead-segment reclaim ended it) refuses the next append as a full segment,
        // before any I/O, so the writer rolls to a fresh one; the scan sees exactly the records written before
        {
            let mut other = Lane::create(
                root.as_fd(),
                SegmentHeaderV1 {
                    segment_id: id(0x6F),
                    ..lane.header().clone()
                },
            )
            .unwrap();
            let mut first = [RecordWrite {
                header: RecordHeaderV1 {
                    record_id: id(0x7B),
                    ..header.clone()
                },
                payload: &payload,
            }];
            other.append(&mut first, &Raw, &mut out).unwrap();
            #[cfg(feature = "object-meta")]
            let receipted = out.first().map(|r| r.locator).unwrap();
            let before = other.synced_len();
            other.close();
            let mut late = [RecordWrite {
                header: RecordHeaderV1 {
                    record_id: id(0x7C),
                    ..header.clone()
                },
                payload: &payload,
            }];
            let e = other.append(&mut late, &Raw, &mut out).unwrap_err();
            assert_eq!(e.code(), pf::PF_NO_CAPACITY);
            assert!(out.is_empty());
            assert_eq!(other.synced_len(), before);
            let scan = scan_segment(root.as_fd(), &alloc, &id(0x6F), &Raw).unwrap();
            assert!(scan.clean);
            assert_eq!(
                scan.records,
                vec![ScannedSpan {
                    record_id: id(0x7B),
                    staging_lease_id: id(0x79),
                }]
            );
            // option (A), E5: the replay scan reads the same record complete, ends clean, and lists no carrier (it
            // carries no OBJECT_META); its locator is the one the append receipted
            #[cfg(feature = "object-meta")]
            {
                let r = scan_segment_for_replay(root.as_fd(), &alloc, &id(0x6F), &Raw).unwrap();
                assert_eq!(r.end, ReplayEnd::Clean);
                assert_eq!(r.records, 1);
                assert!(r.carriers.is_empty());
                assert_eq!(
                    receipted.offset,
                    first_record_offset(other.header().record_alignment)
                );
            }
        }
        // DENY: swap in a read-only descriptor of the same segment; the pwritev fails (EBADF)
        let ro = openat2(
            root.as_fd(),
            segment_path(&alloc, &id(0x70)).as_str(),
            OFlags::RDONLY | OFlags::CLOEXEC,
            Mode::empty(),
            resolve(),
        )
        .unwrap();
        lane.seg = ro;
        let mut again = [RecordWrite {
            header: RecordHeaderV1 {
                record_id: id(0x7A),
                ..header.clone()
            },
            payload: &payload,
        }];
        let e = lane.append(&mut again, &Raw, &mut out).unwrap_err();
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
        assert!(out.is_empty(), "no receipt after a failed write");
        assert_eq!(lane.synced_len(), synced);
        assert!(lane.poisoned);
        // still refused even with a valid descriptor back: a poisoned lane is sealed, never resumed (§3.15 step 8)
        lane.seg = openat2(
            root.as_fd(),
            segment_path(&alloc, &id(0x70)).as_str(),
            OFlags::RDWR | OFlags::CLOEXEC,
            Mode::empty(),
            resolve(),
        )
        .unwrap();
        let e = lane.append(&mut again, &Raw, &mut out).unwrap_err();
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
        assert!(out.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A lane in a fresh temp pool directory, and a raw 1 MiB record header for it (`record_id` = `[b; 16]`).
    struct GroupFixture {
        dir: std::path::PathBuf,
        lane: Lane,
        header: RecordHeaderV1,
    }

    struct RawCodes;
    impl ReprRegistry for RawCodes {
        fn accepts(&self, f: nv_stx_format::record::ReprField, c: u16, v: u16) -> bool {
            use nv_stx_format::record::{COMPRESSION_NONE, ENCRYPTION_NONE, ReprField};
            v == 1
                && match f {
                    ReprField::Compression => c == COMPRESSION_NONE,
                    ReprField::Encryption => c == ENCRYPTION_NONE,
                    ReprField::Chunking => c == 0x0301,
                }
        }
    }

    fn group_fixture(tag: &str) -> GroupFixture {
        group_fixture_aligned(tag, 4096)
    }

    fn group_fixture_aligned(tag: &str, record_alignment: u32) -> GroupFixture {
        use nv_stx_format::desc::MediaClass;
        use nv_stx_format::record::{
            CHECKSUM_CRC32C_BLOCKED, COMPRESSION_NONE, ENCRYPTION_NONE, RecordKind, TLV_CRITICAL,
            TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv,
        };
        use nv_stx_format::segment::LaneClass;
        let mut pc = vec![0u8; 40];
        pc.get_mut(..16).unwrap().copy_from_slice(&[0x77; 16]);
        pc.get_mut(16..24)
            .unwrap()
            .copy_from_slice(&1u64.to_le_bytes());
        pc.get_mut(24..26)
            .unwrap()
            .copy_from_slice(&1u16.to_le_bytes());
        let tlv = Tlv {
            typ: TLV_PROFILE_CONTEXT,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value: pc,
        };
        let id = |b: u8| [b; 16];
        let dir = std::env::temp_dir().join(format!("cp014-{tag}-{}", std::process::id()));
        let alloc = id(0x82);
        std::fs::create_dir_all(dir.join(allocation_dir(&alloc))).unwrap();
        let root = OwnedFd::from(std::fs::File::open(&dir).unwrap());
        let sh = SegmentHeaderV1 {
            required_features: 0,
            optional_features: 0,
            record_alignment,
            check_block_size: 4096,
            segment_id: id(0x80),
            pool_id: id(0x81),
            allocation_id: alloc,
            tenant_id: id(0x83),
            namespace_id: id(0x84),
            security_domain_id: id(0x85),
            segment_generation: 1,
            allocation_generation: 1,
            target_size_bytes: 1 << 30,
            media_class: MediaClass::Nvme,
            lane_class: LaneClass::LargeSequential,
            created_by_node_id: id(0x86),
            writer_epoch: 1,
            tlvs: vec![tlv.clone()],
        };
        let lane = Lane::create(root.as_fd(), sh).unwrap();
        let header = RecordHeaderV1 {
            required_features: 0,
            optional_features: 0,
            kind: RecordKind::DataChunk,
            representation_version: 1,
            chunking_code: 0x0301,
            chunking_version: 1,
            checksum_code: CHECKSUM_CRC32C_BLOCKED,
            compression_code: COMPRESSION_NONE,
            compression_version: 1,
            encryption_code: ENCRYPTION_NONE,
            encryption_version: 1,
            tenant: id(0x83),
            namespace: id(0x84),
            security_domain: id(0x85),
            record_id: id(0x90),
            allocation_id: alloc,
            allocation_generation: 1,
            segment_generation: 0,
            logical_length: 1 << 20,
            stored_length: 0,
            check_block_size: 0,
            record_sequence: 0,
            staging_lease_id: id(0x89),
            tlvs: vec![tlv],
        };
        GroupFixture { dir, lane, header }
    }

    /// One PUT's 1 MiB record, written on the lane without its sync (as `XfsStore::write_blocking` does under the
    /// lane's lock): its end offset and its not-yet-durable receipt.
    fn put_record(f: &mut GroupFixture, id: u8, payload: &[u8]) -> (u64, Vec<LaneReceipt>) {
        let mut out = Vec::new();
        let mut w = [RecordWrite {
            header: RecordHeaderV1 {
                record_id: [id; 16],
                ..f.header.clone()
            },
            payload,
        }];
        let end = f.lane.write(&mut w, &RawCodes, &mut out).unwrap();
        (end, out)
    }

    /// §3.15 step 5 group commit (XO, 6 November 2026: 1 MiB PUT c32): two PUTs written before a sync share it. The
    /// first waiter runs one `fdatasync` covering both records, the second finds them covered and runs none (same
    /// `sync_seq`); a PUT written after that sync needs the next one.
    #[test]
    fn preserve_records_written_before_a_sync_share_it() {
        let mut f = group_fixture("gc-share");
        let payload = vec![0x3Cu8; 1 << 20];
        let (end_a, mut a) = put_record(&mut f, 0x91, &payload);
        let (end_b, mut b) = put_record(&mut f, 0x92, &payload);
        assert!(end_b > end_a);
        let sync = f.lane.sync();
        assert!(f.lane.synced_len() < end_a, "nothing durable before a sync");
        let seq_a = sync.wait_durable(end_a).unwrap();
        assert_eq!(
            f.lane.synced_len(),
            end_b,
            "the sync covered every record written before it"
        );
        let seq_b = sync.wait_durable(end_b).unwrap();
        assert_eq!(
            (seq_a, seq_b),
            (1, 1),
            "one fdatasync for both PUTs of the group"
        );
        durable(&mut a, seq_a);
        durable(&mut b, seq_b);
        assert_eq!(
            a.iter().chain(&b).map(|r| r.sync_seq).collect::<Vec<_>>(),
            vec![1, 1]
        );
        let (end_c, _) = put_record(&mut f, 0x93, &payload);
        assert_eq!(
            sync.wait_durable(end_c).unwrap(),
            2,
            "a record written after a sync needs the next one"
        );
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// nv-stx R1 (segment recycling's precondition): receipts are prefix-ordered. Three records in flight on one lane;
    /// the LAST one's writer waits first. Its receipt is issued only once the synced length covers every byte from the
    /// first record offset to its end, so the two records before it are durable too: an acknowledged record never
    /// stands behind an unsynced (tearable) one, and a recycled segment's end of log never hides an acknowledged
    /// record.
    #[test]
    fn r1_a_receipt_covers_every_earlier_record_of_its_segment() {
        let mut f = group_fixture("r1-prefix");
        let payload = vec![0x3Du8; 64 << 10];
        let (end_a, _) = put_record(&mut f, 0x94, &payload);
        let (end_b, _) = put_record(&mut f, 0x95, &payload);
        let (end_c, _) = put_record(&mut f, 0x96, &payload);
        assert!(end_a < end_b && end_b < end_c);
        let sync = f.lane.sync();
        assert!(f.lane.synced_len() < end_a, "nothing durable before a sync");
        sync.wait_durable(end_c).unwrap();
        let synced = f.lane.synced_len();
        assert!(
            synced >= end_c,
            "the last record's receipt covers the whole prefix: {synced} < {end_c}"
        );
        // the earlier records' waits find them covered: no second sync, the same sync_seq
        assert_eq!(
            sync.wait_durable(end_a).unwrap(),
            sync.wait_durable(end_c).unwrap()
        );
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// §3.15 step 8 for a group (XO's durability rules): two PUTs in one group, and the group's `fdatasync` fails.
    /// Both PUTs are refused with `PF_FLUSH_FAILED` (no receipt for either, nothing durable past the last good sync),
    /// the sync is not retried, and the lane refuses every later write.
    #[test]
    fn deny_a_failed_group_sync_fails_every_put_in_the_group() {
        let mut f = group_fixture("gc-fail");
        let payload = vec![0x4Du8; 1 << 20];
        let (end_a, _) = put_record(&mut f, 0x94, &payload);
        let (end_b, _) = put_record(&mut f, 0x95, &payload);
        let synced = f.lane.synced_len();
        let sync = f.lane.sync();
        sync.break_sync();
        // the two PUTs wait at once, as two ingest workers would; one runs the sync and both see it fail
        let waiters: Vec<_> = [end_a, end_b]
            .into_iter()
            .map(|end| {
                let s = Arc::clone(&sync);
                std::thread::spawn(move || s.wait_durable(end))
            })
            .collect();
        for w in waiters {
            let e = w.join().unwrap().unwrap_err();
            assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
        }
        assert_eq!(
            f.lane.synced_len(),
            synced,
            "nothing became durable in the failed group"
        );
        // never retried: a later waiter for the same records is refused without another sync
        assert_eq!(
            sync.wait_durable(end_a).unwrap_err().code(),
            pf::PF_FLUSH_FAILED
        );
        let mut out = Vec::new();
        let mut later = [RecordWrite {
            header: RecordHeaderV1 {
                record_id: [0x96; 16],
                ..f.header.clone()
            },
            payload: &payload,
        }];
        let e = f.lane.write(&mut later, &RawCodes, &mut out).unwrap_err();
        assert_eq!(e.code(), pf::PF_FLUSH_FAILED);
        assert!(out.is_empty(), "a poisoned lane writes nothing");
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    #[test]
    fn paths_are_opaque_hex_ids() {
        let a = [0xABu8; 16];
        let s = [0x01u8; 16];
        assert_eq!(
            segment_path(&a, &s),
            format!("a/ab/{}/s/01/{}.seg", "ab".repeat(16), "01".repeat(16))
        );
    }

    // ---- zero-ahead (D36, XO GO 7 Nov 2026; SEAM-04 §3.7 preallocation, §3.19 end of log) ----

    const ZA_ALLOC: [u8; 16] = [0x82; 16];
    const ZA_SEG: [u8; 16] = [0x80; 16];

    fn za_root(f: &GroupFixture) -> OwnedFd {
        OwnedFd::from(std::fs::File::open(&f.dir).unwrap())
    }

    fn za_file(f: &GroupFixture) -> std::path::PathBuf {
        f.dir.join(segment_path(&ZA_ALLOC, &ZA_SEG))
    }

    fn za_owner() -> SegmentOwner {
        SegmentOwner {
            pool_id: [0x81; 16],
            allocation_id: ZA_ALLOC,
            tenant_id: [0x83; 16],
            namespace_id: [0x84; 16],
            security_domain_id: [0x85; 16],
            allocation_generation: 1,
        }
    }

    /// One record written and made durable (the receipt after its fdatasync).
    fn put_durable(f: &mut GroupFixture, id: u8, payload: &[u8]) -> LaneReceipt {
        let (end, mut r) = put_record(f, id, payload);
        let seq = f.lane.sync().wait_durable(end).unwrap();
        durable(&mut r, seq);
        r.into_iter().next().unwrap()
    }

    fn span_end(r: &LaneReceipt) -> u64 {
        r.locator
            .offset
            .checked_add(u64::from(r.locator.span_len))
            .unwrap()
    }

    fn za_ids(scan: &SegmentScan) -> Vec<[u8; 16]> {
        scan.records.iter().map(|r| r.record_id).collect()
    }

    fn za_write_at(f: &GroupFixture, bytes: &[u8], off: u64) {
        use std::os::unix::fs::FileExt;
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(za_file(f))
            .unwrap();
        file.write_all_at(bytes, off).unwrap();
        file.sync_data().unwrap();
    }

    fn za_read(f: &GroupFixture, off: u64, len: u64) -> Vec<u8> {
        use std::os::unix::fs::FileExt;
        let file = std::fs::File::open(za_file(f)).unwrap();
        let mut b = vec![0u8; usize::try_from(len).unwrap()];
        file.read_exact_at(&mut b, off).unwrap();
        b
    }

    /// PRESERVE: a small record wakes the zeroer; its zeros are durable past the record (the file length is the
    /// written-ahead end, every byte past the record is zero); the next record lands inside them; after a crash (the
    /// lane dropped) a rescan is clean and finds exactly the committed records, whose payloads read back intact.
    #[test]
    fn zero_ahead_preserve_records_on_durable_zeros_and_a_rescan_finds_exactly_them() {
        let mut f = group_fixture("za-preserve");
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        let p = f.lane.zero_progress();
        assert_eq!(p.failed, None, "{p:?}");
        assert!(p.steps >= 1, "{p:?}");
        assert!(
            p.zeroed_to >= span_end(&a) + crate::zero_ahead::FIRST_STEP,
            "{p:?}"
        );
        let len = std::fs::metadata(za_file(&f)).unwrap().len();
        assert_eq!(len, p.zeroed_to, "the file length is the written-ahead end");
        assert!(
            za_read(&f, span_end(&a), len - span_end(&a))
                .iter()
                .all(|&b| b == 0),
            "only zeros past the record"
        );
        let b = put_durable(&mut f, 0xA2, &small);
        assert!(
            span_end(&b) <= p.zeroed_to,
            "the next record lands on the zeros"
        );
        // crash: the lane goes away (its zeroer is joined) and the segment is rescanned
        let GroupFixture { dir, lane, .. } = f;
        drop(lane);
        let root = OwnedFd::from(std::fs::File::open(&dir).unwrap());
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(scan.clean, "records then zeros is a clean end of log");
        assert_eq!(za_ids(&scan), vec![[0xA1; 16], [0xA2; 16]]);
        let reader = SegmentReader::open(root.as_fd(), &ZA_SEG, &za_owner()).unwrap();
        let mut scratch = ReadScratch::default();
        for r in [a, b] {
            let mut out = vec![0u8; small.len()];
            reader
                .read_range(
                    &r.locator,
                    &r.record_id,
                    0,
                    &mut out,
                    &RawCodes,
                    &mut scratch,
                )
                .unwrap();
            assert_eq!(out, small);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// OD-PF-16 ALLOW: a sealed lane's file ends with its seal (the zero-ahead tail released), the tail reads `Sealed`
    /// at the end of its two records, the reclaim scan is clean with exactly them, and the lane takes no more records.
    #[test]
    fn od_pf_16_a_sealed_lane_ends_with_its_seal() {
        let mut f = group_fixture("seal-lane");
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        let b = put_durable(&mut f, 0xA2, &small);
        let len = f.lane.seal(&RawCodes, [0x5E; 16]).unwrap();
        assert_eq!(std::fs::metadata(za_file(&f)).unwrap().len(), len);
        let GroupFixture { dir, mut lane, .. } = f;
        let root = OwnedFd::from(std::fs::File::open(&dir).unwrap());
        let seg = std::fs::File::open(dir.join(segment_path(&ZA_ALLOC, &ZA_SEG))).unwrap();
        assert_eq!(
            sealed_tail(seg.as_fd(), lane.header(), len, &RawCodes).unwrap(),
            SealedTail::Sealed(span_end(&b))
        );
        assert!(span_end(&a) < span_end(&b));
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(scan.clean);
        assert_eq!(za_ids(&scan), vec![[0xA1; 16], [0xA2; 16]]);
        let mut out = Vec::new();
        let e = lane.write(&mut [], &RawCodes, &mut out).unwrap_err();
        assert_eq!(e.code(), pf::PF_NO_CAPACITY, "a sealed lane is closed");
        drop(lane);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// OD-PF-16, crash points inside the seal (XO: never a loss window): each state a power cut can leave between the
    /// seal index record and the seal block, emulated on a sealed lane's file, is read by the replay scan as a clean end
    /// after the two acknowledged records, never refused, and by the reclaim scan as clean; both records still read.
    /// 0: the index synced, the block never written (zeros there). 1: the block written over index bytes that never
    /// reached the medium (defence: the sealer syncs the index first). 2: the block torn half-way.
    #[cfg(feature = "object-meta")]
    #[test]
    fn od_pf_16_a_crash_inside_the_seal_never_refuses_the_segment() {
        for state in 0..3u8 {
            let mut f = group_fixture(&format!("seal-crash-{state}"));
            let small = vec![0x5Au8; 64 << 10];
            let a = put_durable(&mut f, 0xA1, &small);
            let b = put_durable(&mut f, 0xA2, &small);
            let len = f.lane.seal(&RawCodes, [0x5E; 16]).unwrap();
            let (ix, block_at) = (span_end(&b), len - 4096);
            match state {
                0 => za_write_at(&f, &[0u8; 4096], block_at),
                1 => za_write_at(&f, &vec![0u8; usize::try_from(block_at - ix).unwrap()], ix),
                _ => za_write_at(&f, &[0xABu8; 2048], block_at + 2048),
            }
            let GroupFixture { dir, lane, .. } = f;
            drop(lane);
            let root = OwnedFd::from(std::fs::File::open(&dir).unwrap());
            let rep = scan_segment_for_replay(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
            assert_eq!(rep.end, ReplayEnd::Clean, "state {state}");
            assert_eq!(rep.records, 2, "state {state}");
            let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
            assert!(scan.clean, "state {state}");
            assert_eq!(za_ids(&scan), vec![[0xA1; 16], [0xA2; 16]], "state {state}");
            let reader = SegmentReader::open(root.as_fd(), &ZA_SEG, &za_owner()).unwrap();
            let mut scratch = ReadScratch::default();
            for r in [a, b] {
                let mut out = vec![0u8; small.len()];
                reader
                    .read_range(
                        &r.locator,
                        &r.record_id,
                        0,
                        &mut out,
                        &RawCodes,
                        &mut scratch,
                    )
                    .unwrap();
                assert_eq!(out, small, "state {state}");
            }
            let _ = std::fs::remove_dir_all(&dir);
        }
    }

    /// DENY (SEAM-04 owner's ruling for the reclaim scan, 7 Nov 2026): a torn record (the first bytes of its prefix
    /// reached the medium, the rest did not) before the zeros keeps the scan not clean, as a torn tail does today; only
    /// recovery (§3.19, with the RecordDirectory cross-check) may treat it as absent, so the segment is never reclaimed
    /// on it.
    #[test]
    fn zero_ahead_reclaim_scan_keeps_a_torn_record_before_the_zeros_not_clean() {
        let mut f = group_fixture("za-torn");
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        let torn = za_read(&f, a.locator.offset, 64);
        za_write_at(&f, &torn, span_end(&a));
        let root = za_root(&f);
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(
            !scan.clean,
            "a torn record never ends the reclaim scan's log"
        );
        assert_eq!(za_ids(&scan), vec![[0xA1; 16]]);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// DENY: a CRC-valid record the reader does not support (a newer writer's), followed by zeros, is never dropped as
    /// a torn tail: the scan is not clean and the segment is reported (SEAM-04 §3.19: an unsupported tail record stops
    /// recovery with a report).
    #[test]
    fn zero_ahead_an_unsupported_record_before_the_zeros_is_not_clean() {
        struct NoCodes;
        impl ReprRegistry for NoCodes {
            fn accepts(&self, _: nv_stx_format::record::ReprField, _: u16, _: u16) -> bool {
                false
            }
        }
        let mut f = group_fixture("za-unsup");
        let small = vec![0x5Au8; 64 << 10];
        put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        assert!(f.lane.zero_progress().steps >= 1, "a zero tail exists");
        let root = za_root(&f);
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &NoCodes).unwrap();
        assert!(!scan.clean, "an unsupported record is reported, never cut");
        assert!(scan.records.is_empty());
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// A disabled lane (the store's stream lanes) writes no zeros: its segment ends at its last record.
    #[test]
    fn zero_ahead_disabled_lane_writes_no_zeros() {
        let mut f = group_fixture("za-off");
        f.lane.disable_zero_ahead();
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        assert_eq!(f.lane.zero_progress().steps, 0);
        assert_eq!(std::fs::metadata(za_file(&f)).unwrap().len(), span_end(&a));
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// DENY: after a torn record, a non-zero byte past the largest span that record could have is not part of it: the
    /// scan is not clean (the segment is reported, never cut short) and lists only the committed record.
    #[test]
    fn zero_ahead_deny_bytes_past_a_torn_records_extent_make_the_scan_unclean() {
        let mut f = group_fixture("za-past");
        // the zero tail must reach past the largest span a torn record could have (16 MiB payload): less than two
        // default steps (8 MiB) do not, so this lane zeros in 32 MiB steps
        f.lane.zero.set_step(32 << 20);
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        let torn = za_read(&f, a.locator.offset, 64);
        za_write_at(&f, &torn, span_end(&a));
        let max_prefix = u64::try_from(MAX_PREFIX_LEN).unwrap();
        let past = span_end(&a) + span_len(max_prefix, MAX_RECORD_PAYLOAD, 4096).unwrap() + 4096;
        assert!(
            past < std::fs::metadata(za_file(&f)).unwrap().len(),
            "inside the zero tail"
        );
        za_write_at(&f, &[0xFF], past);
        let root = za_root(&f);
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(
            !scan.clean,
            "bytes past a torn record's extent are reported"
        );
        assert_eq!(za_ids(&scan), vec![[0xA1; 16]]);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// Falsifier (SEAM-04 owner's condition 4): a valid record after a zero gap is reported (scan not clean), never
    /// silently dropped as part of a zero tail.
    #[test]
    fn zero_ahead_falsifier_a_valid_record_after_a_zero_gap_is_reported() {
        let mut f = group_fixture("za-gap");
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xA1, &small);
        f.lane.quiesce_zero();
        let whole = za_read(&f, a.locator.offset, u64::from(a.locator.span_len));
        za_write_at(&f, &whole, span_end(&a) + (1 << 20));
        let root = za_root(&f);
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(
            !scan.clean,
            "a record past a zero gap is reported, never dropped"
        );
        assert_eq!(za_ids(&scan), vec![[0xA1; 16]]);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// A large record (span above ZERO_AHEAD_MAX_SPAN) never wakes the zeroer: writeback-bound records are not doubled.
    #[test]
    fn zero_ahead_is_not_triggered_by_large_records() {
        let mut f = group_fixture("za-large");
        let large = vec![0x5Au8; 4 << 20];
        let a = put_durable(&mut f, 0xA1, &large);
        f.lane.quiesce_zero();
        let p = f.lane.zero_progress();
        assert_eq!(p.steps, 0, "{p:?}");
        assert_eq!(std::fs::metadata(za_file(&f)).unwrap().len(), span_end(&a));
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// No zero ever lands on a record: 200 small records on a 512-byte-aligned lane, sized so their spans end mid-page
    /// (the O_DIRECT zeroer's claims start on the next 4 KiB boundary, so no page is shared with the buffered records:
    /// SEAM-04 owner's amendment B), written while the zeroer runs ahead in growing steps, all read back intact, and the
    /// rescan is clean and lists each of them in order.
    #[test]
    fn zero_ahead_never_overwrites_a_record_while_it_runs_ahead() {
        let mut f = group_fixture_aligned("za-race", 512);
        let mut receipts = Vec::new();
        let mut mid_page = 0;
        for i in 1..=200u8 {
            let payload = vec![i; (64 << 10) + 100 * usize::from(i)];
            let r = put_durable(&mut f, i, &payload);
            if !span_end(&r).is_multiple_of(4096) {
                mid_page += 1;
            }
            receipts.push((r, payload));
        }
        assert!(mid_page > 100, "spans end mid-page: {mid_page}");
        let p = f.lane.zero_progress();
        assert_eq!(p.failed, None, "{p:?}");
        assert!(p.steps >= 2, "{p:?}");
        let root = za_root(&f);
        let scan = scan_segment(root.as_fd(), &ZA_ALLOC, &ZA_SEG, &RawCodes).unwrap();
        assert!(scan.clean);
        assert_eq!(
            za_ids(&scan),
            (1..=200u8).map(|i| [i; 16]).collect::<Vec<_>>()
        );
        let reader = SegmentReader::open(root.as_fd(), &ZA_SEG, &za_owner()).unwrap();
        let mut scratch = ReadScratch::default();
        for (r, payload) in &receipts {
            let mut out = vec![0u8; payload.len()];
            reader
                .read_range(
                    &r.locator,
                    &r.record_id,
                    0,
                    &mut out,
                    &RawCodes,
                    &mut scratch,
                )
                .unwrap();
            assert_eq!(&out, payload);
        }
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// Bounded distance (falsifier of the start-up ramp): one small record leaves less than two steps of zeros past
    /// it once the zeroer is idle (the doubling loop wrote 4 + 8 + 16 + 32 + 64 = 124 MiB here, per lane), and after
    /// 96 records (about 6.4 MiB) the zeros still end less than two steps past the last record.
    #[test]
    fn zero_ahead_stays_within_two_steps_of_the_records() {
        let mut f = group_fixture("za-bound");
        let small = vec![0x5Au8; 64 << 10];
        let a = put_durable(&mut f, 0xC1, &small);
        f.lane.quiesce_zero();
        let p = f.lane.zero_progress();
        assert_eq!(p.failed, None, "{p:?}");
        assert_eq!(p.step, crate::zero_ahead::FIRST_STEP, "{p:?}");
        assert!(p.zeroed_to >= span_end(&a) + p.step, "{p:?}");
        assert!(p.zeroed_to < span_end(&a) + 2 * p.step, "{p:?}");
        assert_eq!(std::fs::metadata(za_file(&f)).unwrap().len(), p.zeroed_to);
        let mut last = a;
        for i in 1..=96u8 {
            last = put_durable(&mut f, i, &small);
        }
        f.lane.quiesce_zero();
        let p = f.lane.zero_progress();
        assert_eq!(p.failed, None, "{p:?}");
        assert!(p.steps >= 2, "{p:?}");
        assert!(p.zeroed_to >= span_end(&last), "{p:?}");
        assert!(p.zeroed_to < span_end(&last) + 2 * p.step, "{p:?}");
        assert_eq!(std::fs::metadata(za_file(&f)).unwrap().len(), p.zeroed_to);
        let _ = std::fs::remove_dir_all(&f.dir);
    }

    /// The load gate for a larger batch (1 MiB records), both halves:
    /// - DENY: written while another write is in flight (concurrent load), it wakes no zeroer: the file ends at the
    ///   record, so the device writes its bytes once.
    /// - PRESERVE: once [`crate::zero_ahead::SINGLE_FLIGHT_STREAK`] writes in a row ran alone (c1), the next one zeros
    ///   ahead (the c1 sync gain stays); the ones before it did not.
    /// - Under concurrent load again, a 1 MiB record lands on the zeros and adds none, while a small record still
    ///   tops them up.
    #[test]
    fn zero_ahead_a_larger_batch_zeros_only_while_writes_run_one_at_a_time() {
        use crate::zero_ahead::SINGLE_FLIGHT_STREAK;
        let mut f = group_fixture("za-load");
        let load = f.lane.write_load();
        let medium = vec![0x6Bu8; 1 << 20];
        let len = |f: &GroupFixture| std::fs::metadata(za_file(f)).unwrap().len();
        let r = {
            let _other = load.enter();
            let _me = load.enter();
            put_durable(&mut f, 0xD0, &medium)
        };
        f.lane.quiesce_zero();
        assert_eq!(f.lane.zero_progress().steps, 0);
        assert_eq!(
            len(&f),
            span_end(&r),
            "concurrent: no zeros past the record"
        );
        for i in 1..=SINGLE_FLIGHT_STREAK {
            let g = load.enter();
            let r = put_durable(&mut f, 0xD0 + u8::try_from(i).unwrap(), &medium);
            drop(g);
            f.lane.quiesce_zero();
            let p = f.lane.zero_progress();
            if i < SINGLE_FLIGHT_STREAK {
                assert_eq!(p.steps, 0, "lone write {i} of the streak: {p:?}");
                assert_eq!(len(&f), span_end(&r));
            } else {
                assert_eq!(p.failed, None, "{p:?}");
                assert!(p.steps >= 1, "single-flight: zeros ahead: {p:?}");
                assert!(p.zeroed_to >= span_end(&r) + p.step, "{p:?}");
                assert_eq!(len(&f), p.zeroed_to);
            }
        }
        let before = f.lane.zero_progress();
        let r = {
            let _other = load.enter();
            let _me = load.enter();
            put_durable(&mut f, 0xE0, &medium)
        };
        f.lane.quiesce_zero();
        let p = f.lane.zero_progress();
        assert!(span_end(&r) <= before.zeroed_to, "it lands on the zeros");
        assert_eq!(p.steps, before.steps, "and adds none under load: {p:?}");
        assert!(
            p.zeroed_to - span_end(&r) < p.step,
            "less than a step is left"
        );
        {
            let _other = load.enter();
            let _me = load.enter();
            put_durable(&mut f, 0xE1, &vec![0x6Cu8; 64 << 10]);
        }
        f.lane.quiesce_zero();
        assert!(
            f.lane.zero_progress().steps > p.steps,
            "a small record tops the zeros up under any load"
        );
        let _ = std::fs::remove_dir_all(&f.dir);
    }
}
