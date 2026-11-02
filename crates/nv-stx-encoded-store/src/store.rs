//! SEAM-04 §3.21a (0.10): the write/read subset of `EncodedStore` (D36 WP-D0-15 S4b-1).
//!
//! Each name §3.16/§3.21 used but no seam defined is mapped onto its owner's type:
//! - `PfError` is SEAM-20 `NvStxError` with `PF_*` codes.
//! - `EncodedBuf<'a>` is `&'a [u8]`, the bytes of a SEAM-09 kernel `HostLease` or another in-process buffer the caller
//!   borrows for the whole call (§3.15 step 2).
//! - `AlignedBufMut` is `&mut [u8]`.
//! - `Representation` uses SEAM-02 `ReprTag`.
//!
//! Deferred by §3.21a and never stood in for:
//! - `descriptor`, `verify`, `relocate`, `reclaim`, `seal_lanes`, `recover`, `inspect`, `capacity`, and their ops;
//! - `PoolLifecycle` and `ProtectionProvider`;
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

/// §3.21 `StoreOps`, the §3.21a subset: `WRITE` and `READ`. Any other bit is reserved and refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreOps(u8);

impl StoreOps {
    pub const WRITE: Self = Self(1);
    pub const READ: Self = Self(2);
    /// The bits the subset defines.
    const KNOWN: u8 = 0b11;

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

/// §3.21 `WriteBatch`.
#[derive(Clone, Copy, Debug)]
pub struct WriteBatch<'a> {
    pub lane: LaneClass,
    pub media: MediaClass,
    pub records: &'a [RecordWrite<'a>],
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
    pub payload: B,
    /// §3.21a `VerifiedExtent`: the range of the stored payload that was read and verified.
    pub verified: StoredRange,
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

    /// Reads `req`'s range into `buf` (exactly the range's length), verifying every check block it touches.
    fn read_record<'b>(
        &self,
        scope: &StoreScope,
        req: ReadRequest,
        buf: &'b mut [u8],
    ) -> impl Future<Output = Result<EncodedRecord<&'b mut [u8]>, PfError>> + Send;
}
