//! SEAM-04 §3.21a (0.10): the write/read subset of `EncodedStore` (D36 WP-D0-15 S4b-1). 0.12 (D36 X5-c4): a range
//! read returns its covering block window and the window's table CRCs ([`VerifiedBlocks`], §3.17 step 4).
//!
//! Each name §3.16/§3.21 used but no seam defined is mapped onto its owner's type:
//! - `PfError` is SEAM-20 `NvStxError` with `PF_*` codes.
//! - `EncodedBuf<'a>` is `&'a [u8]`, the bytes of a SEAM-09 kernel `HostLease` or another in-process buffer the caller
//!   borrows for the whole call (§3.15 step 2).
//! - `AlignedBufMut` is `&mut [u8]`.
//! - `Representation` uses SEAM-02 `ReprTag`.
//!
//! 0.14: stream lanes ([`WriteBatch::stream`]) and [`EncodedStore::release_stream`], which reclaims exactly the named
//! segments of a stream whose publication never began (§3.7, §3.18 "Abandoned stream segments").
//!
//! Deferred by §3.21a and never stood in for:
//! - `descriptor`, `verify`, the general `reclaim`, `seal_lanes`, `recover`, `inspect`, `capacity`, and their ops
//!   (`relocate` exists since S4.3, WP-D3-03: [`EncodedStore::relocate`], one source segment per plan);
//! - the rest of `PoolLifecycle` (its `open` subset is in `pool`, since 0.13) and `ProtectionProvider`;
//! - the receipt's encoding;
//! - the OD-PF-05 worker pool (v1's futures run their blocking I/O on the polling thread);
//! - the OD-PF-15 window.

use core::future::Future;

use nv_stx_errors::{NvStxError, pf};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::locator::RecordLocatorV1;
use nv_stx_format::record::{RecordHeaderV1, RecordKind, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::id::{
    AllocationId, NamespaceId, RecordId, ScopedCapabilityId, SecurityDomainId, StagingLeaseId,
    TenantId,
};
use nv_stx_types::repr::ReprTag;

use crate::receipt::DurabilityReceipt;

/// §3.21a `PfError`: SEAM-20 `NvStxError` carrying a registered `PF_*` code.
pub type PfError = NvStxError;

/// §3.21 `StoreOps`, the §3.21a subset: `WRITE`, `READ` and (0.14) `RECLAIM`, for a stream's own segments
/// ([`EncodedStore::release_stream`]) and (WP-D0-13 task 6) a segment whose every record is dead
/// ([`EncodedStore::reclaim_dead_segment`]). Any other bit is reserved and refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreOps(u8);

impl StoreOps {
    pub const WRITE: Self = Self(1);
    pub const READ: Self = Self(2);
    /// (0.14) Unlink exactly the named segments of an abandoned stream (§3.18 "Abandoned stream segments").
    pub const RECLAIM: Self = Self(4);
    /// (S4.3, WP-D3-03 task 2) Copy named records of one segment, verified, into the scope's allocation (§3.18
    /// relocation, [`EncodedStore::relocate`]). The copy also needs READ and WRITE.
    pub const RELOCATE: Self = Self(8);
    /// The bits the subset defines.
    const KNOWN: u8 = 0b1111;

    /// Ops from raw bits, unchecked; [`StoreOps::check`] refuses a reserved bit.
    pub const fn from_bits(bits: u8) -> Self {
        Self(bits)
    }
    pub const fn bits(self) -> u8 {
        self.0
    }
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
    pub const fn contains(self, other: Self) -> bool {
        self.0 & other.0 == other.0
    }

    /// `PF_OWNERSHIP_MISMATCH` unless every bit is a defined op and `needed` is granted.
    ///
    /// # Errors
    /// A reserved bit, or `needed` missing.
    pub fn check(self, needed: Self) -> Result<(), PfError> {
        // SEAM-04 INV-PF-09: a scope grants only the ops it names, and a reserved op bit is never ignored
        if self.0 & !Self::KNOWN != 0 || !self.contains(needed) {
            return Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build());
        }
        Ok(())
    }
}

/// §3.21 `StoreScope`, the §3.21a subset. It is the in-process value of a SEAM-14 `ScopedCapability` of kind
/// `StoreScope`, issued by the kernel. CP-014 re-verifies it against on-disk descriptors and headers (INV-PF-09).
/// `exact_generations` is deferred with RELOCATE/RECLAIM.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreScope {
    pub capability: ScopedCapabilityId,
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub allocation: AllocationId,
    pub allocation_generation: u64,
    pub ops: StoreOps,
    /// Required for WRITE: the holder node's placement epoch (SEAM-11 row of the SEAM-06 §3.3 registry).
    pub writer_epoch: Option<u64>,
}

/// §3.21a `Representation`: the codes actually applied to this payload, echoed from the written header (INV-PF-30).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Representation {
    pub representation_version: u16,
    pub chunking: ReprTag,
    pub checksum_code: u16,
    pub compression: ReprTag,
    pub encryption: ReprTag,
}

impl Representation {
    /// The representation a record header carries.
    pub fn of(h: &RecordHeaderV1) -> Self {
        Self {
            representation_version: h.representation_version,
            chunking: ReprTag {
                code: h.chunking_code,
                version: h.chunking_version,
            },
            checksum_code: h.checksum_code,
            compression: ReprTag {
                code: h.compression_code,
                version: h.compression_version,
            },
            encryption: ReprTag {
                code: h.encryption_code,
                version: h.encryption_version,
            },
        }
    }
}

/// §3.21 `RecordWrite`, with `payload` as §3.21a's `&[u8]`. The tenant, namespace and allocation of the written header
/// come from the scope, never from the record.
#[derive(Clone, Copy, Debug)]
pub struct RecordWrite<'a> {
    /// A fresh CSPRNG ID from the issuing authority (SEAM-02); never content-derived (INV-PF-34).
    pub record_id: RecordId,
    pub kind: RecordKind,
    pub security_domain: SecurityDomainId,
    /// What was actually applied to this payload (INV-PF-30).
    pub representation: Representation,
    pub logical_length: u64,
    /// The stored bytes, borrowed for the whole call (§3.21a `EncodedBuf`).
    pub payload: &'a [u8],
    /// PROFILE_CONTEXT always; KEY_CONTEXT/WRAPPED_DEK/AEAD_PARAMS only if encrypted (§3.9).
    pub tlvs: &'a [Tlv],
    pub staging_lease: StagingLeaseId,
}

/// S6.27 (the PUT copy-cut): a [`RecordWrite`] whose stored bytes are the concatenation of `parts`, in order, each
/// borrowed for the whole call (the received windows of a PUT, never gathered into one buffer by the caller). Every
/// other field means what it means on `RecordWrite`; the bytes written are those of the `RecordWrite` whose `payload`
/// is `parts` joined.
#[derive(Clone, Copy, Debug)]
pub struct GatherWrite<'a> {
    pub record_id: RecordId,
    pub kind: RecordKind,
    pub security_domain: SecurityDomainId,
    pub representation: Representation,
    pub logical_length: u64,
    /// The stored bytes, in order.
    pub parts: &'a [&'a [u8]],
    pub tlvs: &'a [Tlv],
    pub staging_lease: StagingLeaseId,
}

impl<'a> GatherWrite<'a> {
    /// The stored length: the parts' lengths summed; `None` on overflow.
    pub fn stored_len(&self) -> Option<usize> {
        self.parts
            .iter()
            .try_fold(0usize, |n, p| n.checked_add(p.len()))
    }

    /// This record's fields with `payload` as its bytes.
    pub fn with_payload<'b>(&self, payload: &'b [u8]) -> RecordWrite<'b>
    where
        'a: 'b,
    {
        RecordWrite {
            record_id: self.record_id,
            kind: self.kind,
            security_domain: self.security_domain,
            representation: self.representation,
            logical_length: self.logical_length,
            payload,
            tlvs: self.tlvs,
            staging_lease: self.staging_lease,
        }
    }
}

/// S6.29 (Rob's ruling q121, "ship whatever is fastest"; SEAM-04 owner's OK, 13 November 2026): how a batch's record
/// bytes reach the file. Advisory only: it chooses the descriptor a write goes through and nothing else; the bytes,
/// offsets, framing and receipts are the same in every variant, and the covering `fdatasync` still precedes every
/// receipt (INV-PF-11). A store that cannot honour it writes as [`WriteIo::Pool`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum WriteIo {
    /// The pool's own setting (CP-014: `data_write_direct`); every internal writer and every caller that does not
    /// choose.
    #[default]
    Pool,
    /// Large records `O_DIRECT` where the store's other conditions allow it (CP-014: at least `data_direct_min_bytes`,
    /// page-aligned, the pool not latched to buffered); otherwise buffered, never an error.
    Direct,
    /// Every record through the page cache.
    Buffered,
}

/// S6.27: a [`WriteBatch`] of [`GatherWrite`]s.
#[derive(Clone, Copy, Debug)]
pub struct GatherBatch<'a> {
    pub lane: LaneClass,
    pub media: MediaClass,
    pub records: &'a [GatherWrite<'a>],
    /// As [`WriteBatch::stream`].
    pub stream: Option<StagingLeaseId>,
    /// As [`WriteBatch::io`].
    pub io: WriteIo,
}

/// §3.21 `WriteBatch`.
#[derive(Clone, Copy, Debug)]
pub struct WriteBatch<'a> {
    pub lane: LaneClass,
    pub media: MediaClass,
    pub records: &'a [RecordWrite<'a>],
    /// (0.14, §3.7 "Stream lanes") `Some` puts the batch on a lane of its own for this stream (the writer's staging
    /// lease), so the stream's segments hold only its records and [`EncodedStore::release_stream`] can reclaim them
    /// whole. Every record must carry this lease. `None` is the shared lane.
    pub stream: Option<StagingLeaseId>,
    /// S6.29 q121: the batch's write path ([`WriteIo`]); one hint for the whole batch, which is one writer's (one PUT's)
    /// records. A store never writes a batch's records under another batch's hint.
    pub io: WriteIo,
}

/// (0.14) One segment a stream wrote, named exactly as its receipts' locators name it: the kernel's RECLAIM scope
/// names exact generations (INV-PF-21).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SegmentRef {
    pub segment_id: [u8; 16],
    pub segment_generation: u64,
}

impl SegmentRef {
    /// The segment `receipt` names.
    pub fn of(receipt: &DurabilityReceipt) -> Self {
        Self {
            segment_id: receipt.locator.segment_id,
            segment_generation: receipt.locator.segment_generation,
        }
    }
}

/// §3.21a `StoredRange`: a range of the stored payload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoredRange {
    pub start: u64,
    pub len: u64,
}

impl StoredRange {
    /// The exclusive end, if it is inside `stored_length`.
    ///
    /// # Errors
    /// `PF_LENGTH_OVERFLOW` for an overflowing range or one past `stored_length`.
    pub fn end_within(self, stored_length: u64) -> Result<u64, PfError> {
        match self.start.checked_add(self.len) {
            Some(end) if end <= stored_length => Ok(end),
            _ => Err(NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build()),
        }
    }

    /// §3.17 step 4 (0.12): the covering block window of this range in a `stored_length`-byte record with
    /// `check_block_size` blocks, `[⌊start / cbs⌋ × cbs, min(⌈end / cbs⌉ × cbs, stored_length))`. An empty range has
    /// an empty window at its block's start. The one definition the store, its doubles and the GET's window check use.
    ///
    /// # Errors
    /// `PF_LENGTH_OVERFLOW` for a range past `stored_length`, an overflow, or a zero block size.
    pub fn covering_window(
        self,
        check_block_size: u32,
        stored_length: u64,
    ) -> Result<StoredRange, PfError> {
        let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
        let end = self.end_within(stored_length)?;
        let cbs = u64::from(check_block_size);
        let start = self
            .start
            .checked_div(cbs)
            .and_then(|b| b.checked_mul(cbs))
            .ok_or_else(overflow)?;
        if self.len == 0 {
            return Ok(StoredRange { start, len: 0 });
        }
        let win_end = end
            .div_ceil(cbs)
            .checked_mul(cbs)
            .ok_or_else(overflow)?
            .min(stored_length);
        Ok(StoredRange {
            start,
            len: win_end.checked_sub(start).ok_or_else(overflow)?,
        })
    }
}

/// §3.22 (0.12): the longest covering window one range read returns. It equals the largest `check_block_size`, so
/// every record admits a one-block window; it is not coupled to any reader's slot.
pub const MAX_READ_WINDOW: u64 = 1 << 20;

/// §3.22 (0.12): `MAX_READ_WINDOW` / the smallest `check_block_size` (4 KiB).
pub const MAX_VERIFIED_BLOCKS: usize = 256;

/// §3.21a `VerifiedBlocks` (0.12): the CRC-32Cs of the blocks a range read's `verified` window covers, copied from the
/// record's decoded block table, which the prefix CRC protects (INV-PF-50). Fixed-size and `Copy` (1 KiB inline), so a
/// reader carries it with its lease without allocating. Fields are private: [`VerifiedBlocks::from_table`] is the one
/// constructor, and [`VerifiedBlocks::crcs`] returns exactly `count` entries.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct VerifiedBlocks {
    check_block_size: u32,
    first_block: u64,
    count: u32,
    crcs: [u32; MAX_VERIFIED_BLOCKS],
}

impl VerifiedBlocks {
    /// Copies `table_slice`, the block-table entries `first_block .. first_block + table_slice.len()` of a record with
    /// `check_block_size` blocks.
    ///
    /// # Errors
    /// `PF_LENGTH_OVERFLOW` for more than [`MAX_VERIFIED_BLOCKS`] entries: refused, never truncated.
    pub fn from_table(
        check_block_size: u32,
        first_block: u64,
        table_slice: &[u32],
    ) -> Result<Self, PfError> {
        let overflow = || NvStxError::builder(pf::PF_LENGTH_OVERFLOW).build();
        let mut crcs = [0u32; MAX_VERIFIED_BLOCKS];
        // SEAM-04 INV-PF-50: at most MAX_VERIFIED_BLOCKS CRCs, copied from the table, never computed here
        let dst = crcs.get_mut(..table_slice.len()).ok_or_else(overflow)?;
        dst.copy_from_slice(table_slice);
        Ok(Self {
            check_block_size,
            first_block,
            count: u32::try_from(table_slice.len()).map_err(|_| overflow())?,
            crcs,
        })
    }

    /// The record's `check_block_size`.
    pub fn check_block_size(&self) -> u32 {
        self.check_block_size
    }

    /// The window's first block.
    pub fn first_block(&self) -> u64 {
        self.first_block
    }

    /// The number of blocks in the window.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// Exactly `count` CRCs, in block order.
    pub fn crcs(&self) -> &[u32] {
        let n = usize::try_from(self.count).unwrap_or(0);
        self.crcs.get(..n).unwrap_or(&[])
    }
}

impl core::fmt::Debug for VerifiedBlocks {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("VerifiedBlocks")
            .field("check_block_size", &self.check_block_size)
            .field("first_block", &self.first_block)
            .field("count", &self.count)
            .finish_non_exhaustive()
    }
}

/// (WP-D0-13 task 6, basic CP-017) One record a segment scan found, from its decoded prefix.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ScannedRecord {
    pub record_id: RecordId,
    pub staging_lease: StagingLeaseId,
}

/// (WP-D0-13 task 6) One segment of the scope's allocation, as [`EncodedStore::scan_segments`] read it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ScannedSegment {
    /// The segment, at the generation its header carries.
    pub segment: SegmentRef,
    /// Every record from the first record offset to where the scan stopped, in file order.
    pub records: Vec<ScannedRecord>,
    /// The scan read the whole file on record boundaries. A segment scanned unclean is never reclaimed.
    pub clean: bool,
}

/// The most records one [`EncodedStore::relocate`] call copies (one batch, one `fdatasync` per lane).
pub const MAX_RELOCATE_RECORDS: usize = 1024;

/// (S4.3, WP-D3-03 task 2) One record [`EncodedStore::relocate`] is to copy: its identity and where it lives now.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocateRecord {
    pub record_id: RecordId,
    pub security_domain: SecurityDomainId,
    /// Must name the plan's source segment at its generation, in the scope's allocation.
    pub locator: RecordLocatorV1,
}

/// (S4.3) §3.21 `RelocationPlan`, the v1 subset: live records of ONE source segment, named by the kernel after its
/// §3.18 guards, copied to the scope's own allocation (relocation never crosses a namespace or security domain).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocationPlan {
    /// The segment the records are copied out of, at the exact generation the kernel checked (INV-PF-21).
    pub source: SegmentRef,
    /// 1..=[`MAX_RELOCATE_RECORDS`], each record once.
    pub records: Vec<RelocateRecord>,
    /// The media of the target lane.
    pub media: MediaClass,
}

/// (S4.3) One entry of §3.21 `RelocationReceipt`: a record copied, its old locator, and the durability receipt of
/// the copy, issued only after the copy's covering `fdatasync` (INV-PF-11). The record ID, representation and every
/// non-physical TLV are the source's (INV-PF-19).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelocatedRecord {
    pub record_id: RecordId,
    pub from: RecordLocatorV1,
    pub copy: DurabilityReceipt,
}

/// (S4.12b R1-S; §3.18 relocation, SEAM-04 owner ruling of 16 November 2026) A repair's rewrite of ONE record whose
/// stored copy at `replaces` no longer reads, from bytes the caller rebuilt (an EC member from k others): the same
/// record ID, kind, domain, representation, logical length, staging lease and non-physical TLVs as the lost copy, so
/// a relocation in all but its source (INV-PF-20). `expected_payload_crc32c` is the CRC the caller holds for the record
/// (the stripe descriptor's fragment CRC); the store recomputes it over `payload` and refuses a mismatch, so the same
/// ID always means the same bytes.
#[derive(Clone, Copy, Debug)]
pub struct RewriteRecord<'a> {
    pub record_id: RecordId,
    pub kind: RecordKind,
    pub security_domain: SecurityDomainId,
    pub representation: Representation,
    pub logical_length: u64,
    pub payload: &'a [u8],
    pub tlvs: &'a [Tlv],
    pub staging_lease: StagingLeaseId,
    /// The lost copy: in the scope's allocation, never a stream's segment.
    pub replaces: RecordLocatorV1,
    pub expected_payload_crc32c: u32,
    /// The media of the target lane.
    pub media: MediaClass,
}

/// §3.21a `ReadRequest`: §3.21's form plus the record's security domain, which CP-014 checks on every open
/// (INV-PF-07, INV-PF-09).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadRequest {
    pub record_id: RecordId,
    pub security_domain: SecurityDomainId,
    pub locator: RecordLocatorV1,
    /// `None` reads the whole stored payload.
    pub range: Option<StoredRange>,
}

/// §3.21 `EncodedRecord`, with the buffer as the caller's `&mut [u8]` (§3.21a `AlignedBufMut`).
#[derive(Debug)]
pub struct EncodedRecord<B> {
    pub header: RecordHeaderV1,
    /// The bytes read: the whole payload, or (a range read, 0.12) exactly the covering window `verified` names.
    pub payload: B,
    /// §3.21a `VerifiedExtent`: the range of the stored payload that was read and verified: `[0, stored_length)` for a
    /// whole read, the covering block window of the requested range for a range read (§3.17 step 4, INV-PF-50).
    pub verified: StoredRange,
    /// 0.12: `Some` for a range read: the CRCs of the blocks `verified` covers, from the record's table. Also `Some`,
    /// with every block from block 0, for a whole read through [`EncodedStore::read_record_for_seal`] that skipped the
    /// store's own data pass; `None` for every other whole read.
    pub blocks: Option<VerifiedBlocks>,
}

/// §3.21 `EncodedStore`, the §3.21a subset. Static dispatch on the hot path (MVP §4 L343). Until the OD-PF-05 worker
/// pool, an implementation's futures may do blocking file I/O on the polling thread: drive them from a
/// blocking-capable thread.
pub trait EncodedStore: Send + Sync + 'static {
    /// Writes `batch` durably. Every receipt follows the `fdatasync` that covers its record (INV-PF-11).
    fn write_records(
        &self,
        scope: &StoreScope,
        batch: WriteBatch<'_>,
    ) -> impl Future<Output = Result<Vec<DurabilityReceipt>, PfError>> + Send;

    /// S6.27 (the PUT copy-cut): [`EncodedStore::write_records`] for records whose bytes arrive in parts
    /// ([`GatherWrite`]). Same contract, same receipts and the same bytes on disk as `write_records` of the joined
    /// payloads; a store that writes from the parts themselves (CP-014: one `pwritev` over them) never joins them.
    ///
    /// The default is for stores without a gathered writer: it joins each record's parts into one buffer (a copy) and
    /// calls `write_records`.
    fn write_records_gathered(
        &self,
        scope: &StoreScope,
        batch: GatherBatch<'_>,
    ) -> impl Future<Output = Result<Vec<DurabilityReceipt>, PfError>> + Send {
        async move {
            let joined: Vec<Vec<u8>> = batch.records.iter().map(|r| r.parts.concat()).collect();
            let records: Vec<RecordWrite<'_>> = batch
                .records
                .iter()
                .zip(&joined)
                .map(|(r, p)| r.with_payload(p))
                .collect();
            self.write_records(
                scope,
                WriteBatch {
                    lane: batch.lane,
                    media: batch.media,
                    records: &records,
                    stream: batch.stream,
                    io: batch.io,
                },
            )
            .await
        }
    }

    /// Reads `req` into `buf[0 ..]`, verifying every check block it touches. A whole read (`range: None`) needs `buf`
    /// at least `stored_length` long and returns `blocks: None`. A range read (0.12, §3.17 step 4) reads the range's
    /// covering block window, needs `buf` at least that long and returns the window as `payload` and `verified` and its
    /// table CRCs as `blocks`; a window longer than [`MAX_READ_WINDOW`] or `buf` is `PF_LENGTH_OVERFLOW` before any
    /// payload byte is read.
    fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send;

    /// Rule (SEAM-04 §3.17, the sealed whole read; opt-in): [`EncodedStore::read_record`] for a caller that checks
    /// every returned byte itself, with the SEAM-09 sealed record verifier over `blocks`, before any byte is used (the
    /// GET's read path, and nothing else). A range read is exactly `read_record`. For a whole read the store may skip
    /// its own data pass: it still checks the prefix and its CRC, the record's identity and span, and the trailer;
    /// refuses a block table that does not tile `[0, stored_length)`; checks the table's combined CRC-32C against the
    /// trailer's `payload_crc32c`; and returns every block's table CRC in `blocks` (`first_block` 0), which the caller
    /// must verify the bytes against. A store that makes its own pass returns `blocks: None`, as `read_record` does.
    /// The default is `read_record`.
    fn read_record_for_seal<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send {
        self.read_record(scope, req, buf)
    }

    /// (0.14) Ends `stream`'s lanes (written with [`WriteBatch::stream`]). An empty `reclaim` keeps every segment
    /// (needs WRITE). A non-empty one unlinks exactly those segments (needs RECLAIM): each must be a segment this store
    /// opened for `stream` in the scope's allocation, and its on-disk generation must equal the named one, or the call
    /// refuses `PF_OWNERSHIP_MISMATCH` before any unlink (INV-PF-21). The caller names only segments nothing in
    /// metadata references: a stream whose publication never began.
    ///
    /// The default is for stores without stream lanes: they hold no stream segment, so they keep everything and
    /// reclaim nothing.
    fn release_stream(
        &self,
        scope: &StoreScope,
        stream: StagingLeaseId,
        reclaim: &[SegmentRef],
    ) -> impl Future<Output = Result<(), PfError>> + Send {
        let _ = (scope, stream);
        let refused = !reclaim.is_empty();
        async move {
            if refused {
                return Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build());
            }
            Ok(())
        }
    }

    /// (WP-D0-13 task 6, basic CP-017) Lists every segment of the scope's allocation with the identity of each record
    /// in it, read from the record prefixes (no payload byte). Needs READ. CP-017 decides from metadata which records
    /// are dead; the store decides nothing.
    ///
    /// The default is for stores with no segments: it finds none.
    fn scan_segments(
        &self,
        scope: &StoreScope,
    ) -> impl Future<Output = Result<Vec<ScannedSegment>, PfError>> + Send {
        let checked = scope.ops.check(StoreOps::READ);
        async move {
            checked?;
            Ok(Vec::new())
        }
    }

    /// (WP-D0-13 task 6, basic CP-017; §3.18 whole-segment reclaim) Unlinks `segment`, every one of whose records the
    /// kernel found dead in metadata. Needs RECLAIM. The store first ends any lane still writing the segment (an
    /// append in flight finishes first; none starts after), then re-reads the segment and refuses
    /// `PF_OWNERSHIP_MISMATCH`, unlinking nothing, unless the scan is clean, the on-disk generation is the named one
    /// and its records are exactly `dead` (INV-PF-21): a record written after the caller's scan, or one the caller did
    /// not name, keeps the segment.
    ///
    /// The default is for stores with no segments: it refuses.
    fn reclaim_dead_segment(
        &self,
        scope: &StoreScope,
        segment: SegmentRef,
        dead: &[RecordId],
    ) -> impl Future<Output = Result<(), PfError>> + Send {
        let _ = (scope, segment, dead);
        async move { Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build()) }
    }

    /// (S4.3, WP-D3-03 task 2; §3.18 relocation) Copies the records `plan` names out of `plan.source` into a
    /// compaction lane of the scope's allocation, verbatim except physical fields: each source span is read and
    /// verified before it is written, and record ID, representation, payload and every non-physical TLV are kept
    /// (INV-PF-19). Copies go through buffers (INV-PF-08). Needs RELOCATE, READ and WRITE (with `writer_epoch`).
    /// Answers one [`RelocatedRecord`] per planned record, in plan order, only after the copies' `fdatasync`. The
    /// source is not touched: the kernel switches locators in metadata, then reclaims it under RECLAIM.
    ///
    /// The default is for stores with no segments: it refuses.
    fn relocate(
        &self,
        scope: &StoreScope,
        plan: &RelocationPlan,
    ) -> impl Future<Output = Result<Vec<RelocatedRecord>, PfError>> + Send {
        let _ = (scope, plan);
        async move { Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build()) }
    }

    /// (S4.12b R1-S, a repair's relocation without a readable source) Writes `rec` into a compaction lane of the
    /// scope's allocation, in a segment other than the lost copy's, and answers its [`RelocatedRecord`] only after the
    /// copy's `fdatasync` (INV-PF-11). Before any write: the scope's checks as for [`EncodedStore::relocate`] (RELOCATE,
    /// READ and WRITE; INV-PF-09), `replaces` in the scope's allocation, the recomputed payload CRC equal to
    /// `expected_payload_crc32c` (INV-PF-20), when the lost copy's header still verifies its kind, representation,
    /// logical length, staging lease and TLVs equal to `rec`'s (else `PF_OWNERSHIP_MISMATCH`), and the copy at
    /// `replaces` must NOT read: if it opens and verifies, there
    /// is nothing to repair and the call is refused `PF_REPAIR_NOT_NEEDED`, writing nothing. Only a missing segment
    /// or pool, an I/O error or a failed checksum counts as lost; any other refusal of that read (another owner,
    /// domain or format) is returned as it is. Copies go through buffers (INV-PF-08).
    ///
    /// The default is for stores with no segments: it refuses.
    fn rewrite_record(
        &self,
        scope: &StoreScope,
        rec: RewriteRecord<'_>,
    ) -> impl Future<Output = Result<RelocatedRecord, PfError>> + Send {
        let _ = (scope, rec);
        async move { Err(NvStxError::builder(pf::PF_OWNERSHIP_MISMATCH).build()) }
    }
}
