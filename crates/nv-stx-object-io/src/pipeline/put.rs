//! The PUT session (WP-D0-13 X5-b2; SEAM-05 W2-W4): windows to durable records, with the engine's own running SHA-256
//! and length, which the exec layer matches against nv-stx-lb's permit (SEAM-05 INV-IO-19; SEAM-08 §3.6 rule 14).
//!
//! The session admits the request against its kernel-minted context ([`super::engine::admit_put`]) and binds the
//! store scope ([`super::engine::bind_store_scope`]) before any I/O. The records the [`RecordCutter`] completes are
//! written in batches of up to [`BATCH_RECORDS`], each one `EncodedStore::write_records` call, which returns only after
//! that batch's `fdatasync` (SEAM-04 INV-PF-11); a PUT that gets no [`GatherBudget`] writes one record per call. The
//! body's last batch is written inside the `write` that completes its last record, so every record is durable before
//! the body ends. [`PutSession::finish`] hands back a [`PutReady`]: the length, the digest and the receipts.
//! [`PutReady::verdict`] compares them with the permit and is the only constructor of a [`PermitVerdict`] (SEAM-05
//! §3.12, guard G12); publication ([`super::publication::publish`]) takes that verdict. A store error ends the session,
//! and nothing is ever published from a session that saw one. The session mints nothing: the record IDs come from the
//! caller's [`RecordIds`], and the generation is the [`PutRequest`]'s (SEAM-02 INV-DM-32).
//!
//! `PutReady` and `PermitVerdict` have private fields, so no caller can build one with a digest of its choosing (a
//! client checksum relayed through the permit never stands in for the engine's own digest). ObjectVersion field 21
//! (`payload_sha256`, SEAM-03 0.24 R19) is written only from `PublishRequest::verdict`, so its only source is
//! `PutReady::sha256`.
//!
//! q143 = B (16 November 2026): the whole-body SHA-256 is opt-in. A session hashes every byte unless its caller bounds
//! it before the first byte ([`PutSession::bound_whole_digest`]), which the exec layer does only for a CRC-32C permit
//! with no pre-publish gate; a bounded session still hashes while its running byte total stays within the inline and
//! one-stripe ceiling, so every inline and one-stripe erasure-coded body keeps its digest, whatever length it declared.
//! "No whole digest" is `None` from the session to the verdict and the version (field 21 left empty), never 32 zero
//! bytes. The read surface compiles (the paired positive of the refusals below):
//!
//! ```
//! use nv_stx_object_io::pipeline::publication::PublishRequest;
//! use nv_stx_object_io::pipeline::put::{PermitVerdict, PutReady};
//! fn reads(r: &PutReady, v: &PermitVerdict, p: &PublishRequest<'_>) {
//!     let _: Option<&[u8; 32]> = r.sha256();
//!     let _: Option<&[u8; 32]> = v.digest();
//!     let _: Option<&[u8; 32]> = p.verdict.digest();
//! }
//! ```
//!
//! These must not compile outside this module:
//!
//! ```compile_fail
//! // D11b: a PutReady is built only by PutSession::finish
//! let _ = nv_stx_object_io::pipeline::put::PutReady {
//!     logical_length: 0,
//!     sha256: None,
//!     receipts: Vec::new(),
//! };
//! ```
//!
//! ```compile_fail
//! // D11b: the engine's digest cannot be overwritten
//! fn f(r: &mut nv_stx_object_io::pipeline::put::PutReady) {
//!     r.sha256 = Some([0; 32]);
//! }
//! ```
//!
//! ```compile_fail
//! // D11b: a PermitVerdict is built only by PutReady::verdict
//! let _ = nv_stx_object_io::pipeline::put::PermitVerdict {
//!     commit_id: nv_stx_types::id::CommitId::from_bytes([1; 16]).unwrap(),
//!     permit_id: [2; 16],
//!     actual_len: 0,
//!     digest: None,
//! };
//! ```
//!
//! ```compile_fail
//! // D11b: a matched verdict's digest cannot be overwritten
//! fn f(v: &mut nv_stx_object_io::pipeline::put::PermitVerdict) {
//!     v.digest = Some([0; 32]);
//! }
//! ```
//!
//! ```compile_fail
//! // q143: an inline body always carries the engine's digest; it cannot be dropped
//! fn f(b: &mut nv_stx_object_io::pipeline::put::InlineBody) {
//!     b.sha256 = [0; 32];
//! }
//! ```
//!
//! ```compile_fail
//! // D11b: a publication takes no digest input beside its verdict
//! fn f(r: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>) {
//!     let _ = &r.digest;
//! }
//! ```
//!
//! ```compile_fail
//! // D11b: a publication takes no digest input beside its verdict
//! fn f(r: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>) {
//!     let _ = &r.sha256;
//! }
//! ```
//!
//! ```compile_fail
//! // D11b: a publication takes no digest input beside its verdict
//! fn f(r: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>) {
//!     let _ = &r.payload_sha256;
//! }
//! ```
//!
//! ```compile_fail
//! // D11b: a publication takes no client checksum set (S3 x-amz-checksum-* values never reach field 21)
//! fn f(r: &nv_stx_object_io::pipeline::publication::PublishRequest<'_>) {
//!     let _ = &r.checksums;
//! }
//! ```

use aws_lc_rs::digest::{Context, SHA256};
use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{
    EncodedStore, GatherBatch, GatherWrite, RecordWrite, Representation, StoreOps, StoreScope,
    WriteBatch, WriteIo,
};
use nv_stx_errors::{NvStxError, err};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::record::{RecordKind, TLV_CRITICAL, TLV_IN_AAD, TLV_PROFILE_CONTEXT, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_metadata::value::INLINE_PAYLOAD_MAX;
use nv_stx_types::context::{EncryptionSummary, RequestContext};
use nv_stx_types::id::{CommitId, RecordId, SecurityDomainId, StagingLeaseId};
use nv_stx_types::profile::{Selection, TrustClass};
use nv_stx_types::repr::ReprTag;

use super::codec::{Encoded, RecordCodec};
use super::drive_io::{DriveFuture, DriveId, DynDriveIo, OwnedRecord, WriteDone, WriteJob};
#[cfg(feature = "object-meta")]
use super::engine::MAX_INLINE_RECORDS;
use super::engine::{EngineLimits, PutRequest, RecordCutter, admit_put, bind_store_scope};
#[cfg(feature = "object-meta")]
use super::publication::{ChunkIds, chunk_count};
use super::seal::{KEY_REF_LEN, RecordSealer, check_sealed};
#[cfg(feature = "object-meta")]
use nv_stx_format::object_meta::{EntryCheck, MetaEarlierRecord};

/// The records a PUT gathers into one `EncodedStore::write_records` batch, so one `fdatasync`. Each sync pays a fixed
/// commit latency: on b1's ext4 pool a 64 MiB object took 161 ms synced per 4 MiB and 89 ms per 16 MiB.
pub const BATCH_RECORDS: usize = 4;
/// The bytes all PUT sessions of this process may hold gathered beyond the one record a session always holds: a PUT
/// takes up to `(BATCH_RECORDS - 1) × record_size` of it at `begin`, or writes record by record when none is left.
pub const GATHER_BUDGET_BYTES: u64 = 384 << 20;

/// The longest an erasure-coded PUT waits for gather budget before it is refused `IO_ADMISSION_REJECTED` (S3 `503
/// SlowDown`), never written plain ([`PutSession::set_ec`]); the request's own deadline, when sooner, bounds it too. A
/// hold returns its bytes when its session ends, which for a 16 MiB stripe is well under this bound.
pub const EC_BUDGET_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// A process-wide budget of gathered record bytes. A hold returns its bytes when its session ends, and wakes the
/// sessions waiting for budget ([`Self::take_within`]).
#[derive(Debug)]
pub struct GatherBudget {
    left: core::sync::atomic::AtomicU64,
    /// The sessions inside [`Self::take_within`]'s wait; a returned hold notifies only when there is one.
    waiters: core::sync::atomic::AtomicUsize,
    lock: std::sync::Mutex<()>,
    freed: std::sync::Condvar,
}

impl GatherBudget {
    /// A budget of `bytes`.
    pub const fn new(bytes: u64) -> Self {
        Self {
            left: core::sync::atomic::AtomicU64::new(bytes),
            waiters: core::sync::atomic::AtomicUsize::new(0),
            lock: std::sync::Mutex::new(()),
            freed: std::sync::Condvar::new(),
        }
    }

    /// Takes `bytes`, or nothing when fewer are left.
    fn take(&'static self, bytes: u64) -> Option<GatherHold> {
        // SeqCst with `GatherHold::drop`: a waiter that misses the bytes a hold returns is seen by that hold's notify
        use core::sync::atomic::Ordering::SeqCst;
        self.left
            .fetch_update(SeqCst, SeqCst, |l| l.checked_sub(bytes))
            .ok()
            .map(|_| GatherHold {
                budget: self,
                bytes,
            })
    }

    /// [`Self::take`], waiting up to `wait` for holds to return enough bytes (blocks the calling thread; the PUT
    /// session's thread, never an async worker). Nothing when `wait` passes first.
    #[cfg(feature = "ec-provisional")]
    fn take_within(&'static self, bytes: u64, wait: std::time::Duration) -> Option<GatherHold> {
        use core::sync::atomic::Ordering::SeqCst;
        if let Some(h) = self.take(bytes) {
            return Some(h);
        }
        let until = std::time::Instant::now().checked_add(wait)?;
        let mut g = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        self.waiters.fetch_add(1, SeqCst);
        let got = loop {
            if let Some(h) = self.take(bytes) {
                break Some(h);
            }
            let left = until.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                break None;
            }
            g = self
                .freed
                .wait_timeout(g, left)
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0;
        };
        self.waiters.fetch_sub(1, SeqCst);
        drop(g);
        got
    }
}

/// The process's budget (every [`PutSession::begin`]).
static GATHER: GatherBudget = GatherBudget::new(GATHER_BUDGET_BYTES);

/// S6.27: the bytes all PUT sessions of this process may hold in a stripe's extra batches in flight (variant (ii),
/// beyond the one batch [`GATHER_BUDGET_BYTES`] pays for). A budget of its own, so pipelining never takes the base
/// batch's budget from a later PUT (which would then write record by record: 16 syncs per 64 MiB instead of 4).
pub const INFLIGHT_BUDGET_BYTES: u64 = 384 << 20;

/// The process's in-flight budget (every [`PutSession::begin`] that draws on [`GATHER`]).
static INFLIGHT: GatherBudget = GatherBudget::new(INFLIGHT_BUDGET_BYTES);

/// Bytes taken from a [`GatherBudget`], returned on drop.
#[derive(Debug)]
struct GatherHold {
    budget: &'static GatherBudget,
    bytes: u64,
}

impl Drop for GatherHold {
    fn drop(&mut self) {
        use core::sync::atomic::Ordering::SeqCst;
        let b = self.budget;
        b.left.fetch_add(self.bytes, SeqCst);
        // a waiter holds the lock from its count to its wait, so this notify, taken under it, is never lost
        if b.waiters.load(SeqCst) > 0 {
            let _g = b
                .lock
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            b.freed.notify_all();
        }
    }
}

/// The skeleton's raw representation (SEAM-04 §3.21a; SEAM-02 §3.11): fixed raw framing, CRC32C-blocked checks,
/// compression `none`, encryption `none`. A selected transform is refused before any write (X5 plan; INV-IO-09).
pub const RAW: Representation = Representation {
    representation_version: 1,
    chunking: ReprTag {
        code: 0x0301,
        version: 1,
    },
    checksum_code: 1,
    compression: ReprTag {
        code: 0x0101,
        version: 1,
    },
    encryption: ReprTag {
        code: 0x0201,
        version: 1,
    },
};

/// Kernel-issued IDs for the session's records (the caller wraps `nv_stx_kernel::ids::mint`; object-io mints nothing).
pub trait RecordIds {
    /// A fresh record ID.
    ///
    /// # Errors
    /// The minter's entropy error, unchanged; never a fallback.
    fn record_id(&mut self) -> Result<RecordId, NvStxError>;

    /// S4.12 slice 1: a fresh stripe ID (SEAM-02 `EcGroupId`, from the OS CSPRNG through the kernel's mint, SEAM-04
    /// INV-PF-34) for an erasure-coded PUT. A minter that draws none refuses (`ERR_INTERNAL`), and the PUT fails before
    /// any record of its stripe is written.
    ///
    /// # Errors
    /// The minter's entropy error, unchanged; `ERR_INTERNAL` from a minter that draws no stripe ID.
    fn ec_group_id(&mut self) -> Result<nv_stx_types::id::EcGroupId, NvStxError> {
        Err(refuse(err::ERR_INTERNAL))
    }
}

/// What a finished body hands to permit matching and publication. Built only by [`PutSession::finish`]; its fields are
/// private, so its digest is always the engine's own running SHA-256 of the bytes it received (INV-IO-19), or `None`
/// when the session computed none (q143, [`PutSession::bound_whole_digest`]).
#[derive(Debug)]
pub struct PutReady {
    logical_length: u64,
    sha256: Option<[u8; 32]>,
    receipts: Vec<DurabilityReceipt>,
    inline: Option<InlineBody>,
    /// S4.12 slice 1: an erasure-coded PUT's stripe rows (descriptor and parity records); `None` for every other body.
    ec: Option<super::ec::EcRows>,
    /// Rob q125: a copied PUT's copies beyond its receipts (`m + 1` copies under an EC layout); `None` for every other
    /// body.
    copies: Option<super::ec::CopyRows>,
    /// (S4.3 PR-B) Each sealed record's `KeyRef v1`, in write order (empty for every raw body).
    key_refs: Vec<(RecordId, [u8; KEY_REF_LEN])>,
    /// (S4.3 C2, R-S43C1-c) The oldest `CLOCK_BOOTTIME` local deadline of the DEK leases its sealed records came from
    /// ([`RecordSealer::last_lease_deadline_boottime_ns`]); `None` for a raw body or a sealer without leases. In
    /// process only.
    oldest_lease_deadline_ns: Option<u64>,
    /// S4.9 slice 1: a dedup PUT's reused and fresh records ([`super::dedup::DedupRows`]); `None` for every other body.
    dedup: Option<super::dedup::DedupRows>,
}

/// B4: a small object's whole body, carried inline in its ObjectVersion instead of written as a record. Built only by
/// [`PutSession::finish`] of a session begun with [`PutSession::begin_object`], so its bytes are exactly the bytes
/// the engine received and its `sha256` the engine's own digest of them (INV-IO-19); publication refuses one whose
/// digest is not the verdict's. The digest is not optional: an inline body is always hashed (q143 = B, rule 2), which
/// keeps SEAM-03 R19's inline rule (field 22 only with field 21) and the inline GET's check unchanged.
pub struct InlineBody {
    bytes: Vec<u8>,
    sha256: [u8; 32],
}

impl core::fmt::Debug for InlineBody {
    // never the bytes
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("InlineBody")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl InlineBody {
    /// The object's bytes.
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    /// The engine's SHA-256 of them.
    pub fn sha256(&self) -> &[u8; 32] {
        &self.sha256
    }
}

/// B4: whether a PUT of `len` bytes planned as `records` records carries its body inline: a whole object of
/// 1..=[`INLINE_PAYLOAD_MAX`] bytes in one record (MinIO keeps up to 128 KiB inside `xl.meta`).
fn inline_eligible(len: u64, records: usize) -> bool {
    records == 1 && len >= 1 && usize::try_from(len).is_ok_and(|n| n <= INLINE_PAYLOAD_MAX)
}

/// What a [`PermitVerdict`] matched (SEAM-08 §3.14 rule 14 (a); q143 = B), kept in the permit's own algorithm: a
/// CRC-32C verdict is never relabelled or widened into a SHA-256 one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Matched {
    /// A SHA-256 permit, equal to the engine's own SHA-256 of the bytes it received ([`PutReady::verdict`]).
    Sha256,
    /// A CRC-32C permit (SEAM-08 bit 18), equal to the CRC-32C of the windows the worker verified
    /// ([`PutReady::verdict_crc32c`]).
    Crc32c(u32),
    /// No permit: bytes the storage kernel itself produced ([`PutReady::kernel_verdict`]).
    Kernel,
    /// No permit: the crash replay of an answered PUT, whose G12 ran before its answer
    /// ([`PutReady::recovered_records`]).
    Recovered,
}

/// SEAM-05 §3.12 `PermitVerdict`: the values the worker matched against the permit (INV-IO-19, INV-IO-20). Built only
/// by [`PutReady::verdict`] and its siblings, so `actual_len` is the engine's own count and `matched` what the permit
/// matched, never a value the caller or the permit supplied. `digest` is storage's own SHA-256 of the logical bytes it
/// received, whichever permit kind matched (q143 = B; never derived from a CRC-32C), and `None` when the session
/// computed none. (WP-D2-05 slice 1) [`PutReady::kernel_verdict`] builds the one verdict no permit covers, for bytes
/// the storage kernel itself produced, which publishes only under a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PermitVerdict {
    commit_id: CommitId,
    permit_id: [u8; 16],
    actual_len: u64,
    digest: Option<[u8; 32]>,
    matched: Matched,
}

impl PermitVerdict {
    /// Whether this is a [`PutReady::kernel_verdict`]: no permit was matched (its `permit_id` is zeros).
    pub fn is_kernel(&self) -> bool {
        self.matched == Matched::Kernel
    }
    /// What the verdict matched, in the permit's own algorithm.
    pub fn matched(&self) -> Matched {
        self.matched
    }
    /// The commit this verdict is for.
    pub fn commit_id(&self) -> CommitId {
        self.commit_id
    }
    /// The matched permit's identity.
    pub fn permit_id(&self) -> [u8; 16] {
        self.permit_id
    }
    /// The engine's own byte count.
    pub fn actual_len(&self) -> u64 {
        self.actual_len
    }
    /// The engine's own SHA-256 of the received bytes; `None` when the session computed none (q143), which the
    /// version records as no `payload_sha256` (never 32 zero bytes).
    pub fn digest(&self) -> Option<&[u8; 32]> {
        self.digest.as_ref()
    }

    /// The publication unit tests' verdict, with no session behind it (compiled only for this crate's tests).
    #[cfg(test)]
    pub(crate) fn for_test(commit_id: CommitId, actual_len: u64) -> Self {
        Self {
            commit_id,
            permit_id: [0x5A; 16],
            actual_len,
            digest: Some([0xAB; 32]),
            matched: Matched::Sha256,
        }
    }

    /// [`Self::for_test`] as a [`PutReady::kernel_verdict`] (this crate's tests only).
    #[cfg(test)]
    pub(crate) fn for_test_kernel(commit_id: CommitId, actual_len: u64) -> Self {
        Self {
            permit_id: [0; 16],
            matched: Matched::Kernel,
            ..Self::for_test(commit_id, actual_len)
        }
    }
}

impl PutReady {
    /// The bytes received.
    pub fn logical_length(&self) -> u64 {
        self.logical_length
    }
    /// Their SHA-256, the engine's own (INV-IO-19); `None` when the session computed none (q143).
    pub fn sha256(&self) -> Option<&[u8; 32]> {
        self.sha256.as_ref()
    }
    /// The records' durability receipts, in object order.
    pub fn receipts(&self) -> &[DurabilityReceipt] {
        &self.receipts
    }
    /// (S4.3 PR-B) Each sealed record's `KeyRef v1` (its directory entry's `key_ref`); empty for a raw body.
    pub fn key_refs(&self) -> &[(RecordId, [u8; KEY_REF_LEN])] {
        &self.key_refs
    }
    /// S4.9 slice 1: a dedup PUT's reused and fresh records, for its publication ([`PublishRequest::dedup`]) and its
    /// post-commit index append; `None` for every other body.
    ///
    /// [`PublishRequest::dedup`]: super::publication::PublishRequest::dedup
    pub fn dedup(&self) -> Option<&super::dedup::DedupRows> {
        self.dedup.as_ref()
    }
    /// (S4.3 C2, R-S43C1-c) The oldest `CLOCK_BOOTTIME` local deadline (ns) of the DEK leases its sealed records came
    /// from, for the publication guard ([`super::publication::LeaseGuard::for_ready`]); `None` for a raw body, a sealer
    /// without leases or a recovered body. In process only.
    pub fn oldest_lease_deadline_ns(&self) -> Option<u64> {
        self.oldest_lease_deadline_ns
    }
    /// S4.12 slice 1: an erasure-coded PUT's stripe rows (descriptor and parity receipts), which its publication
    /// writes beside the data records' rows ([`super::publication::PublishRequest::ec`]); `None` for every other body.
    pub fn ec(&self) -> Option<&super::ec::EcRows> {
        self.ec.as_ref()
    }
    /// Rob q125: a copied PUT's copies beyond its receipts, which its publication writes as more placements of each
    /// record's RecordDirectory entry ([`super::publication::PublishRequest::copies`]); `None` for every other body.
    pub fn copies(&self) -> Option<&super::ec::CopyRows> {
        self.copies.as_ref()
    }
    /// B4: the body when it is carried inline (then there are no receipts).
    pub fn inline(&self) -> Option<&InlineBody> {
        self.inline.as_ref()
    }

    /// Guard G12 (SEAM-05 §3.12; SEAM-08 §3.6 rule 14): the permit's `actual_len` and `received_digest` must equal the
    /// engine's own length and SHA-256. `None` is a mismatch, which the exec layer answers with SEAM-08
    /// `PERMIT_MISMATCH`; nothing is published from it (INV-IO-20). The returned verdict carries the engine's values.
    /// A session that computed no SHA-256 (q143) never matches a SHA-256 permit: there is nothing to compare, and the
    /// permit's word is never taken for the engine's.
    pub fn verdict(
        &self,
        commit_id: CommitId,
        permit_id: [u8; 16],
        permit_actual_len: u64,
        permit_digest: &[u8; 32],
    ) -> Option<PermitVerdict> {
        // SEAM-05 INV-IO-19: the worker matches its own length and digest, never the permit's word for them
        (permit_actual_len == self.logical_length && self.sha256.as_ref() == Some(permit_digest))
            .then_some(PermitVerdict {
                commit_id,
                permit_id,
                actual_len: self.logical_length,
                digest: self.sha256,
                matched: Matched::Sha256,
            })
    }

    /// (WP-D2-05 slice 1) The S3 ETag of an inline body this session ingested, computed over its own bytes (SEAM-07
    /// INV-S3-34: a derived output's ETag is never its source's): `"` + lower-case hex MD5 + `"`, the single-part form a
    /// PUT answers. `None` for a body written as records (a derived output is inline in slice 1).
    pub fn inline_etag(&self) -> Option<Vec<u8>> {
        use md5::{Digest as _, Md5};
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let md5 = Md5::digest(self.inline.as_ref()?.bytes());
        let mut out = Vec::with_capacity(34);
        out.push(b'"');
        for b in md5 {
            out.push(HEX[usize::from(b >> 4)]);
            out.push(HEX[usize::from(b & 0x0F)]);
        }
        out.push(b'"');
        Some(out)
    }

    /// (WP-D2-05 slice 1; SEAM-05 `PublishDerivedOutput`) The verdict of bytes the storage kernel itself holds, a
    /// derived output: no nv-stx-lb permit exists, so nothing is matched, and the length and SHA-256 are the engine's own
    /// count of what it ingested (INV-IO-19: never a caller's word). The publication accepts it only under a
    /// [`super::publication::PublishJob`] or (S4.18 T2-1c-1) a [`super::publication::PublishBackup`], and refuses either
    /// without it, so no client PUT can use it.
    pub fn kernel_verdict(&self, commit_id: CommitId) -> PermitVerdict {
        PermitVerdict {
            commit_id,
            permit_id: [0; 16],
            actual_len: self.logical_length,
            digest: self.sha256,
            matched: Matched::Kernel,
        }
    }

    /// Guard G12 for a CRC-32C permit (SEAM-08 §3.14 rule 14, bit 18): the permit's `actual_len` must equal the
    /// engine's own length, and its CRC-32C the worker's `received_crc32c`, the combine of the window CRC-32Cs the
    /// worker verified over the bytes it received, in posting order. `None` is a mismatch, as for [`PutReady::verdict`].
    /// The verdict's digest is the engine's own SHA-256 when the session computed one, the version's `payload_sha256`;
    /// `None` when it computed none (q143: a CRC-32C permit's PUT unless it is inline, one-stripe erasure-coded or
    /// pre-publish gated), and the version then records no `payload_sha256`.
    pub fn verdict_crc32c(
        &self,
        commit_id: CommitId,
        permit_id: [u8; 16],
        permit_actual_len: u64,
        permit_crc32c: u32,
        received_crc32c: u32,
    ) -> Option<PermitVerdict> {
        // SEAM-05 INV-IO-19: the worker matches its own length and the CRC of the bytes it verified, never the permit's
        // word for them
        (permit_actual_len == self.logical_length && permit_crc32c == received_crc32c).then_some(
            PermitVerdict {
                commit_id,
                permit_id,
                actual_len: self.logical_length,
                // storage's own SHA-256 of the bytes when the session computed one (q143 rule 2), never a value derived
                // from the CRC-32C, which stays in `matched`
                digest: self.sha256,
                matched: Matched::Crc32c(received_crc32c),
            },
        )
    }
}

/// S6.27 (bed knob `bed_stripe`): how a striped PUT spreads its records over the node's pools. Record `k` of the object,
/// or batch `b`, goes to pool `(h + k) mod N`, or `(h + b) mod N`, where `h` is the PUT's home index.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StripeMode {
    /// Variant (i): every record is its own one-record job, so its own `fdatasync` on its own pool; the jobs of one
    /// gathered batch run at the same time and are all answered before the next batch is taken.
    Record,
    /// Variant (ii): every gathered batch is one job on one pool; up to N batches are in flight at once.
    Batch,
}

/// S6.27: what a PUT stripes through ([`PutSession::set_stripe`]): the node's drives, one kernel-minted WRITE scope per
/// pool (each the same namespace's allocation on that pool), the home index `h` into `scopes`, and the variant.
pub struct StripePlan<'s> {
    pub drives: &'s dyn DynDriveIo,
    /// `(pool, scope)` in stripe order: index `i` is pool `i` of the `(h + k) mod N` rule.
    pub scopes: Vec<(DriveId, StoreScope)>,
    /// `h`: the home pool's index into `scopes`, whose scope is the session's own.
    pub start: usize,
    pub mode: StripeMode,
}

impl core::fmt::Debug for StripePlan<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("StripePlan")
            .field("pools", &self.scopes.len())
            .field("start", &self.start)
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// One write job on its way: its future until answered, then its answer; the pool, allocation and record IDs its
/// receipts must name.
struct InFlight<'s> {
    fut: Option<DriveFuture<'s>>,
    done: Option<WriteDone>,
    pool: DriveId,
    allocation: [u8; 16],
    ids: Vec<RecordId>,
    /// (S4.32 S5 part 3) The job is written where its target chooses ([`DynDriveIo::target_chosen`]).
    target_chosen: bool,
}

impl<'s> InFlight<'s> {
    fn issue(drives: &'s dyn DynDriveIo, pool: DriveId, job: WriteJob) -> Self {
        let allocation = *job.scope.allocation.as_bytes();
        let ids = job.records.iter().map(|r| r.record_id).collect();
        let target_chosen = drives.target_chosen(pool);
        Self {
            fut: Some(drives.write_job(pool, job)),
            done: None,
            pool,
            allocation,
            ids,
            target_chosen,
        }
    }

    /// Polls the job once; whether it is answered.
    fn step(&mut self, cx: &mut core::task::Context<'_>) -> bool {
        if self.done.is_none()
            && let Some(f) = self.fut.as_mut()
            && let core::task::Poll::Ready(d) = f.as_mut().poll(cx)
        {
            self.done = Some(d);
            self.fut = None;
        }
        self.done.is_some()
    }

    /// The answered job's receipts: the store's refusal unchanged, else exactly one receipt per record, in order, each
    /// naming the record, the pool and the allocation the job was sent to.
    fn receipts(self) -> Result<Vec<DurabilityReceipt>, NvStxError> {
        let done = self.done.ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let receipts = done.receipts?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, or the job is not durable
        if receipts.len() != self.ids.len()
            || receipts
                .iter()
                .zip(&self.ids)
                .any(|(r, id)| r.record_id != *id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // (S4.32 S5 part 3) a target-chosen job's receipts name the target's own location, which is the location of
        // record: every record of the job at ONE pool, allocation and allocation generation (a job whose receipts
        // disagree is not durable); any other job's name the pool and the allocation it was sent to
        let here = |r: &DurabilityReceipt| match receipts.first() {
            Some(f) if self.target_chosen => {
                r.locator.pool_id == f.locator.pool_id
                    && r.locator.allocation_id == f.locator.allocation_id
                    && r.allocation_generation == f.allocation_generation
            }
            _ => r.locator.pool_id == self.pool && r.locator.allocation_id == self.allocation,
        };
        if !receipts.iter().all(here) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        Ok(receipts)
    }
}

/// Polls every job of `jobs` until all are answered.
async fn answered_all(jobs: &mut [InFlight<'_>]) {
    core::future::poll_fn(|cx| {
        let mut all = true;
        for j in jobs.iter_mut() {
            all &= j.step(cx);
        }
        if all {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
}

/// Polls every job of `jobs` once (a first poll enqueues the job on its pool), and waits until the first is answered.
async fn answered_front(jobs: &mut std::collections::VecDeque<InFlight<'_>>, wait: bool) {
    core::future::poll_fn(|cx| {
        let mut front = !wait;
        for (i, j) in jobs.iter_mut().enumerate() {
            let ready = j.step(cx);
            if i == 0 {
                front |= ready;
            }
        }
        if front || jobs.is_empty() {
            core::task::Poll::Ready(())
        } else {
            core::task::Poll::Pending
        }
    })
    .await;
}

/// An active stripe (S6.27): the plan and, for variant (ii), the batches in flight in record order.
struct Stripe<'s> {
    drives: &'s dyn DynDriveIo,
    scopes: Vec<(DriveId, StoreScope)>,
    start: usize,
    mode: StripeMode,
    /// Whether records spread over the pools; otherwise every job goes to the home pool `scopes[start]`.
    spread: bool,
    inflight: std::collections::VecDeque<InFlight<'s>>,
    /// Variant (ii): the batches allowed in flight at once (`max(N, 2)`, or fewer, down to 1 without gather budget).
    depth: usize,
    /// Variant (ii): the batches issued so far (the `b` of `(h + b) mod N`).
    batches: usize,
    /// Variant (ii): the gather budget the extra batches in flight hold.
    _hold: Option<GatherHold>,
}

impl Stripe<'_> {
    /// The records issued and not yet answered.
    fn in_flight(&self) -> usize {
        self.inflight.iter().map(|j| j.ids.len()).sum()
    }

    /// The pool and scope of record or batch `i`: `(h + i) mod N` when spreading, else the home pool.
    fn at(&self, i: usize) -> Option<&(DriveId, StoreScope)> {
        if !self.spread {
            return self.scopes.get(self.start);
        }
        let n = self.scopes.len();
        self.scopes.get(self.start.checked_add(i)? % n)
    }
}

/// A cut record's stored bytes: one buffer ([`PutSession::write`]), or (S6.27, [`PutSession::write_shared`]) the
/// received windows' slices, in order, never copied.
#[derive(Debug)]
enum Payload {
    Flat(Vec<u8>),
    Parts(Vec<bytes::Bytes>),
}

impl Payload {
    fn len(&self) -> Option<usize> {
        match self {
            Self::Flat(v) => Some(v.len()),
            Self::Parts(p) => p.iter().try_fold(0usize, |n, b| n.checked_add(b.len())),
        }
    }

    /// The bytes as one buffer (a copy for parts): for a record held for the caller, which a shared session never
    /// holds ([`PutSession::write_shared`]), and for an erasure-coded stripe's data fragments (S4.12 slice 1), whose
    /// parity is computed over whole buffers. Its callers are all `object-meta` (the held-record paths) or
    /// `ec-provisional` (the stripe write) code, so the default build compiles it only with one of them.
    #[cfg(any(feature = "object-meta", feature = "ec-provisional"))]
    fn into_flat(self) -> Vec<u8> {
        match self {
            Self::Flat(v) => v,
            Self::Parts(p) => p.concat(),
        }
    }
}

/// q143 = B (16 November 2026): what a PUT session does with its body's whole SHA-256.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WholeDigest {
    /// Hash every byte: a SHA-256 permit (G12 matches this digest), a pre-publish gate (its receipt binds it), and
    /// every session no caller bounded.
    Always,
    /// Hash while the running total stays within [`PutSession::keep_bound`] (q143 rule 2), then drop the context.
    Bounded,
    /// The running total passed the bound: no context and no digest.
    Dropped,
}

/// One PUT's ingest. Not `Clone`; dropped on any error.
pub struct PutSession<'s, St: EncodedStore> {
    store: &'s St,
    scope: StoreScope,
    /// S6.27: the stripe over the node's pools, when [`Self::set_stripe`] made one; `None` writes through `store`.
    stripe: Option<Stripe<'s>>,
    /// The budget a stripe's extra batches in flight draw on: [`INFLIGHT`] beside the process's [`GATHER`], or the
    /// test's own budget, so the base batch's budget is never spent on pipelining.
    budget: &'static GatherBudget,
    cutter: RecordCutter,
    /// The running whole-body SHA-256, created at the first hashed byte; `None` again once a bounded digest passed its
    /// bound (q143 = B).
    sha: Option<Context>,
    /// q143 = B: what this session does with its body's whole SHA-256 ([`WholeDigest`]).
    digest: WholeDigest,
    /// The bytes hashed so far under [`WholeDigest::Bounded`] (checked u64, INV-IO-40).
    hashed: u64,
    receipts: Vec<DurabilityReceipt>,
    /// Cut records not yet written: fewer than `batch`, and none once the last planned record is cut.
    pending: Vec<Payload>,
    /// Records per `write_records` call: [`BATCH_RECORDS`] with a gather hold, else 1.
    batch: usize,
    /// The plan's record count.
    planned: usize,
    /// The plan's record size.
    record_size: u64,
    _gather: Option<GatherHold>,
    profile_context: Tlv,
    security_domain: SecurityDomainId,
    staging_lease: StagingLeaseId,
    /// (SEAM-04 0.14 stream lanes) `Some(staging_lease)` for a PUT of more records than one page holds: its records go
    /// to segments of their own, which storage reclaims whole if the PUT is abandoned before publication.
    stream: Option<StagingLeaseId>,
    /// S6.29 q121: the write path of every data-record batch this PUT writes ([`PutSession::set_write_io`]); the
    /// manifest pages and commit mark stay [`WriteIo::Pool`].
    write_io: WriteIo,
    /// B4: `Some` for an inline body ([`PutSession::begin_object`]): the bytes received so far; no record is written.
    inline: Option<Vec<u8>>,
    failed: bool,
    /// BENCH ARM (A) 1-sync ONLY ([`PutSession::defer_single_record`]): the body's one record is gathered, never
    /// written here; [`PutSession::finish_deferred`] hands it to the caller, which writes it after the verdict.
    #[cfg(feature = "object-meta")]
    defer: bool,
    /// q79 slice 2 ([`PutSession::defer_last_record`]): a body of 2..=16 records writes its earlier records as usual
    /// and holds its last one, which [`PutSession::finish_deferred`] hands to the caller once every earlier record is
    /// durable; the caller writes it after the verdict as the carrier of the OBJECT_META v5 commit mark.
    #[cfg(feature = "object-meta")]
    defer_last: bool,
    /// q79 slice 2: the held last record, once cut.
    #[cfg(feature = "object-meta")]
    last: Option<Payload>,
    /// q79 C2 ([`PutSession::defer_chained`]): a chunked body's chain while its link records are written (the chunk
    /// identities, and the last link written).
    #[cfg(feature = "object-meta")]
    chain: Option<ChainHold>,
    /// S4.12 slice 1: the stripe of an erasure-coded PUT, when [`Self::set_ec`] made one.
    #[cfg(feature = "ec-provisional")]
    ec: Option<ec_session::EcState<'s>>,
    /// Rob q125: the copy pools of a PUT written as `m + 1` full copies under an EC layout, when [`Self::set_copies`]
    /// made them, and the copies written so far.
    #[cfg(feature = "ec-provisional")]
    copies: Option<copy_session::CopyState<'s>>,
    /// WP-M0-20 4c slice 2b: the sealer of an encrypted bucket's PUT ([`Self::begin_sealed`]); `None` for every raw PUT.
    /// A sealed session writes each record from its own buffer through `store`, sealed in place: never inline, never
    /// held, striped, erasure-coded or gathered from shared windows.
    sealer: Option<Box<dyn RecordSealer + 's>>,
    /// (S4.3 PR-B) The `KeyRef v1` the sealer reported for each record it sealed ([`RecordSealer::last_key_ref`]).
    key_refs: Vec<(RecordId, [u8; KEY_REF_LEN])>,
    /// (S4.3 C2, R-S43C1-c) The oldest lease deadline the sealer reported over the records it sealed
    /// ([`RecordSealer::last_lease_deadline_boottime_ns`]), kept next to `key_refs`.
    oldest_lease_deadline_ns: Option<u64>,
    /// S4.8 task 3: the codec of a compressed bucket's PUT ([`Self::begin_compressed`]); `None` for every other PUT. A
    /// compressed session writes each record from its own buffer through `store`, compressed when that shrinks it and
    /// raw otherwise: never inline, chained, striped, erasure-coded, copied or gathered from shared windows. S6.21 T1:
    /// its single or last record may be held one-sync, and is compressed through this codec when it is handed over.
    codec: Option<std::sync::Arc<dyn RecordCodec>>,
    /// S4.9 slice 1: the deduplication state of a dedup bucket's PUT ([`Self::begin_deduped`]); `None` for every other
    /// PUT. A dedup session writes each record from its own buffer (never inline, chained, striped, erasure-coded,
    /// copied or gathered; held only for S6.21 3f(i)'s all-miss decision, [`Self::allow_dedup_miss_carrier`]),
    /// fingerprints it under storage's key and reuses a byte-identical record of its bucket when one is pinned for it.
    dedup: Option<DedupState<'s>>,
}

/// S4.9 slice 1: a dedup session's fingerprinter, reuse lookup and what it decided per record.
struct DedupState<'s> {
    fingerprinter: std::sync::Arc<dyn super::dedup::RecordFingerprinter>,
    lookup: Box<dyn super::dedup::ReuseLookup + 's>,
    /// The bucket whose records may be reused (slice 1: the PUT's own).
    bucket: nv_stx_types::id::BucketId,
    /// The namespace whose fingerprint key MACs the records.
    ns: nv_stx_types::scope::NamespaceScope,
    /// The records decided so far, in object order (the next record's position).
    position: usize,
    rows: super::dedup::DedupRows,
    /// S6.21 3f(i) ([`PutSession::allow_dedup_miss_carrier`]): the single or last record may be held as the one-sync
    /// carrier, and is only while every record of the body is a clean miss.
    #[cfg(feature = "object-meta")]
    one_sync: bool,
    /// S6.21 3f(i): no record so far was reused and no lookup failed (every record a clean miss).
    #[cfg(feature = "object-meta")]
    all_miss: bool,
    /// S6.21 3f(i): the held record's fingerprint and `DEDUP_FINGERPRINT` TLV, once its own lookup was a clean miss
    /// after every earlier record's ([`PutSession::decide_held_dedup`]); `None` while undecided or when it was not.
    #[cfg(feature = "object-meta")]
    held: Option<(super::dedup::Fingerprint, Tlv)>,
}

/// Which transform a session applies to every record it writes ([`PutSession::begin_inner`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum SessionKind {
    /// Raw records: the bucket selects no transform.
    Raw,
    /// Sealed records: the bucket selects encryption only.
    Sealed,
    /// Compressed records: the bucket selects compression only.
    Compressed,
    /// S4.9 slice 1: deduplicated records: the bucket selects deduplication only.
    Deduped,
}

/// S4.12 slice 1: the session half of one-stripe erasure coding (`set_ec`, the stripe's write, its rows).
#[cfg(feature = "ec-provisional")]
#[path = "put_ec.rs"]
mod ec_session;

/// Rob q125: the session half of a body written as `m + 1` full copies under an EC layout (`set_copies`, the copies'
/// writes, their rows).
#[cfg(feature = "ec-provisional")]
#[path = "put_copies.rs"]
mod copy_session;

impl<St: EncodedStore> core::fmt::Debug for PutSession<'_, St> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("PutSession")
            .field("received", &self.cutter.received())
            .field("records", &self.receipts.len())
            .field("pending", &self.pending.len())
            .field("batch", &self.batch)
            .field("failed", &self.failed)
            .finish_non_exhaustive()
    }
}

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).build()
}

/// S4.8 task 3: one record of a compressed session as it is written: its stored bytes under `codec`'s tag when they are
/// shorter than its logical bytes, or its logical bytes raw (`compression = none`) when the codec cannot shrink it. The
/// one encoding of every record a compressed session writes, the held one-sync carrier included (S6.21 T1), so a
/// carrier's bytes are exactly what the two-sync path writes for the same record.
///
/// # Errors
/// `ERR_INTERNAL` for a codec failure or an output that is not shorter than its input; nothing is written.
fn encode_record(
    codec: &dyn RecordCodec,
    buf: Vec<u8>,
) -> Result<(Representation, Vec<u8>), NvStxError> {
    // SEAM-05 INV-IO-09: the representation is the one applied to this record, never the bucket's selection alone: a
    // record the codec cannot shrink says `none`
    match codec.encode(&buf) {
        Ok(Encoded::Compressed(c)) if c.len() < buf.len() && !c.is_empty() => Ok((
            Representation {
                compression: codec.tag(),
                ..RAW
            },
            c,
        )),
        Ok(Encoded::Incompressible) => Ok((RAW, buf)),
        Ok(Encoded::Compressed(_)) => {
            tracing::error!(
                err.code = "ERR_INTERNAL",
                "io.put: the record codec's output is not shorter than its input; nothing is written"
            );
            Err(refuse(err::ERR_INTERNAL))
        }
        Err(e) => {
            tracing::warn!(error = ?e, "io.put: the record codec failed; the PUT fails, nothing is written");
            Err(refuse(err::ERR_INTERNAL))
        }
    }
}

/// S6.21 T1: a held record as it is written (its representation, logical length and stored bytes): compressed through
/// `codec`, the session's, as [`PutSession::write_compressed`] writes every other record of a compressed session, or raw
/// for a raw session (`None`). A codec failure refuses here, before the carrier is written.
///
/// # Errors
/// [`encode_record`]'s; `ERR_INTERNAL` for a length that does not fit `u64`.
#[cfg(feature = "object-meta")]
fn held_record(
    codec: Option<&dyn RecordCodec>,
    payload: Vec<u8>,
) -> Result<(Representation, u64, Vec<u8>), NvStxError> {
    let logical_length = u64::try_from(payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let (representation, payload) = match codec {
        // SEAM-05 INV-IO-09: the held record takes the codec every other record of the session takes, never raw in its
        // place; INV-IO-11: `none` when the codec cannot shrink it
        Some(codec) => encode_record(codec, payload)?,
        None => (RAW, payload),
    };
    Ok((representation, logical_length, payload))
}

/// The 40-byte SEAM-04 §3.9 PROFILE_CONTEXT value: profile ID, profile version (u64 LE), trust class (u16 LE, 1 for
/// `trusted-infrastructure`), 6 reserved zero bytes, and the request's policy generation (u64 LE, ≥ 1 by SEAM-02
/// INV-DM-22). The value is IN_AAD, so the generation the record was written under is bound into an encrypted
/// record's associated data from its own stored bytes (§3.11); a reader never compares it with its own generation.
fn profile_context(ctx: &RequestContext) -> Result<Tlv, NvStxError> {
    let p = ctx.profile();
    let trust: u16 = match p.trust_class {
        TrustClass::TrustedInfrastructure => 1,
        // SEAM-02 INV-DM-11: a baseline build serves trusted-infrastructure only
        TrustClass::ConfidentialNamespace => return Err(refuse(err::ERR_UNSUPPORTED)),
    };
    let mut v = vec![0u8; 40];
    v[..16].copy_from_slice(p.profile_id.as_bytes());
    v[16..24].copy_from_slice(&p.profile_version.get().to_le_bytes());
    v[24..26].copy_from_slice(&trust.to_le_bytes());
    // Per SEAM-04 §3.9, `policy_generation` is at bytes 32..40 (it was left 0 before 7 November 2026).
    v[32..40].copy_from_slice(&ctx.policy_generation().get().to_le_bytes());
    Ok(Tlv {
        typ: TLV_PROFILE_CONTEXT,
        flags: TLV_CRITICAL | TLV_IN_AAD,
        value: v,
    })
}

impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// Admits `req` under `ctx` and binds `scope`, before any I/O. The session adopts nothing it would mint: the
    /// generation stays in `req` for publication, and the record IDs come from the caller's [`RecordIds`].
    ///
    /// # Errors
    /// `admit_put`'s and `bind_store_scope`'s errors; `ERR_UNSUPPORTED` for a selected transform (the skeleton writes
    /// raw records only) or a confidential profile.
    pub fn begin(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
    ) -> Result<Self, NvStxError> {
        Self::begin_with(ctx, store, scope, req, limits, staging_lease, &GATHER)
    }

    /// [`Self::begin`] for a whole-object PUT (never a multipart part): a body of 1..=[`INLINE_PAYLOAD_MAX`] bytes in
    /// one record is carried inline (B4), buffered here and published inside its ObjectVersion, with no record write;
    /// any other body is written as `begin` writes it.
    ///
    /// # Errors
    /// As [`Self::begin`].
    pub fn begin_object(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
    ) -> Result<Self, NvStxError> {
        let mut s = Self::begin_with(ctx, store, scope, req, limits, staging_lease, &GATHER)?;
        // SEAM-04 INV-PF-05: only a raw body is inline (also INV-PF-16). `begin_with` refuses every selected
        // transform today; this keeps an encrypted or compressed body out of TiKV as plaintext once transforms are served
        let raw = ctx.bucket().is_some_and(|b| {
            matches!(b.deduplication, Selection::None)
                && matches!(b.compression, Selection::None)
                && matches!(b.encryption.mode, EncryptionSummary::None)
        });
        if raw
            && s.stream.is_none()
            && req.len <= limits.inline_max
            && inline_eligible(req.len, s.planned)
        {
            // SEAM-05 INV-IO-40: the buffer is bounded by INLINE_PAYLOAD_MAX, never the object's declared size alone
            s.inline = Some(Vec::with_capacity(
                usize::try_from(req.len).map_err(|_| refuse(err::ERR_INTERNAL))?,
            ));
        }
        Ok(s)
    }

    /// WP-M0-20 4c slice 2b: [`Self::begin`] for a whole PUT or a part into an encrypted bucket (encryption the only
    /// selected transform), whose every record `sealer` seals in place before it is written (SEAM-05 W3 "encrypt";
    /// SEAM-04 §3.10: the record carries the suite's code, the ENCRYPTED bit and its KEY_CONTEXT, AEAD_PARAMS and
    /// WRAPPED_DEK). Nothing is inline: an encrypted body never lands in TiKV as plaintext (SEAM-04 INV-PF-05).
    ///
    /// # Errors
    /// As [`Self::begin`]; `ERR_UNSUPPORTED` for a bucket that is not encrypted, or that also selects dedup or
    /// compression (not served yet), or a confidential profile.
    pub fn begin_sealed(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
        sealer: Box<dyn RecordSealer + 's>,
    ) -> Result<Self, NvStxError> {
        let mut s = Self::begin_inner(
            ctx,
            store,
            scope,
            req,
            limits,
            staging_lease,
            &GATHER,
            SessionKind::Sealed,
        )?;
        s.sealer = Some(sealer);
        Ok(s)
    }

    /// S4.8 task 3: [`Self::begin`] for a whole PUT into a compressed bucket (compression the only selected transform),
    /// whose every record `codec` compresses before it is written, or writes raw when compression would not shrink it
    /// (SEAM-05 W3 "compress"; SEAM-02 §3.11: the record says what was applied). Nothing is inline: a compressed
    /// bucket's body is always written as records (SEAM-04 INV-PF-05). A part is never compressed (the multipart
    /// carrier is raw), so storage never begins one for an UploadPart.
    ///
    /// # Errors
    /// As [`Self::begin`]; `ERR_UNSUPPORTED` for a bucket that does not select compression, that selects it with
    /// another codec tag than `codec`'s, or that also selects dedup or encryption.
    pub fn begin_compressed(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
        codec: std::sync::Arc<dyn RecordCodec>,
    ) -> Result<Self, NvStxError> {
        // SEAM-05 INV-IO-09: the bucket's selected codec is the one this session writes, never another tag
        let selected = ctx.bucket().and_then(|b| match &b.compression {
            Selection::Selected(c) => Some(c.codec()),
            Selection::None => None,
        });
        if selected != Some(codec.tag()) {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let mut s = Self::begin_inner(
            ctx,
            store,
            scope,
            req,
            limits,
            staging_lease,
            &GATHER,
            SessionKind::Compressed,
        )?;
        s.codec = Some(codec);
        Ok(s)
    }

    /// S4.9 slice 1: [`Self::begin`] for a whole PUT into a dedup bucket (deduplication the only selected transform,
    /// the built-in CP-009 at fixed-size v1), of at most one inline page of records (chunk = record). Each record is
    /// fingerprinted by `fingerprinter` under the namespace's current fingerprint key and, when `lookup` pins a
    /// byte-identical record of the same bucket for it, reused instead of written; every other record is written fresh
    /// with its `DEDUP_FINGERPRINT` TLV. Nothing is inline, and nothing takes the one-sync path unless storage allows an
    /// all-miss body's carrier ([`Self::allow_dedup_miss_carrier`], S6.21 3f(i)): a PUT whose every record was reused
    /// writes no record at all. The fingerprint key is asked for here, so a refused or unreachable
    /// key fails the PUT before any byte is written.
    ///
    /// # Errors
    /// As [`Self::begin`]; `ERR_UNSUPPORTED` for a bucket that does not select dedup, selects another provider or
    /// chunking, or also selects compression or encryption, and for a PUT of more records than one inline page (slice
    /// 2's); the fingerprinter's refusal (`ERR_DEPENDENCY_UNAVAILABLE`, `ERR_FEATURE_NOT_INSTALLED`).
    #[allow(
        clippy::too_many_arguments,
        reason = "begin's inputs and the two dedup collaborators"
    )]
    pub fn begin_deduped(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
        fingerprinter: std::sync::Arc<dyn super::dedup::RecordFingerprinter>,
        lookup: Box<dyn super::dedup::ReuseLookup + 's>,
    ) -> Result<Self, NvStxError> {
        // SEAM-05 INV-IO-09: the bucket's selected dedup is the one this session applies, never another provider
        let selected = ctx.bucket().and_then(|b| match &b.deduplication {
            Selection::Selected(d) => Some((*d.provider(), d.chunking())),
            Selection::None => None,
        });
        if selected
            != Some((
                nv_stx_types::profile::BUILTIN_CP009_PROVIDER,
                nv_stx_types::profile::BUILTIN_CP009_CHUNKING,
            ))
        {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let mut s = Self::begin_inner(
            ctx,
            store,
            scope,
            req,
            limits,
            staging_lease,
            &GATHER,
            SessionKind::Deduped,
        )?;
        // fixed-size v1, chunk = record: one inline page of records at most (a chunked PUT is slice 2's)
        if s.stream.is_some() {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        let ns = *ctx.scope();
        // SEAM-15 INV-KEY-03: the key is asked for before any byte is written; no key, no PUT (never written raw as
        // if the bucket did not dedup)
        fingerprinter.current_key_version(&ns)?;
        s.dedup = Some(DedupState {
            fingerprinter,
            lookup,
            bucket: req.bucket,
            ns,
            position: 0,
            rows: super::dedup::DedupRows::default(),
            #[cfg(feature = "object-meta")]
            one_sync: false,
            #[cfg(feature = "object-meta")]
            all_miss: true,
            #[cfg(feature = "object-meta")]
            held: None,
        });
        Ok(s)
    }

    /// S4.9 slice 1: whether this session deduplicates its records ([`Self::begin_deduped`]).
    pub fn deduped(&self) -> bool {
        self.dedup.is_some()
    }

    /// S6.21 3f(i) (SEAM-05 owner ruling A of 23 November 2026, storage's key `object_meta_one_sync_dedup_miss`): lets
    /// this dedup session's single or last record be held as the one-sync carrier ([`Self::defer_single_record`],
    /// [`Self::defer_last_record`]), asked before either. The hold is kept only for an ALL-MISS body: every earlier
    /// record's lookup and then the held record's own one a clean miss (condition 1, [`Self::decide_held_dedup`]); any
    /// hit, failed lookup or fingerprint-key version change releases it before anything of the held record is flushed,
    /// and the PUT takes two-sync. Returns whether this is a dedup session (nothing changes otherwise).
    #[cfg(feature = "object-meta")]
    pub fn allow_dedup_miss_carrier(&mut self) -> bool {
        match self.dedup.as_mut() {
            Some(d) => {
                d.one_sync = true;
                true
            }
            None => false,
        }
    }

    /// [`Self::begin`] against `budget`, which then serves both the base batch and a stripe's extra buffers (tests,
    /// here and in nv-stx-storage, give a budget of their own).
    ///
    /// # Errors
    /// As [`Self::begin`].
    pub fn begin_with(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
        budget: &'static GatherBudget,
    ) -> Result<Self, NvStxError> {
        Self::begin_inner(
            ctx,
            store,
            scope,
            req,
            limits,
            staging_lease,
            budget,
            SessionKind::Raw,
        )
    }

    /// The session of `kind`: a raw session refuses every selected transform; a sealed one requires an encrypted bucket
    /// that selects no other transform, and a compressed one a compressed bucket that selects no other transform.
    #[allow(
        clippy::too_many_arguments,
        reason = "begin_with's inputs and the one switch"
    )]
    fn begin_inner(
        ctx: &RequestContext,
        store: &'s St,
        scope: StoreScope,
        req: &PutRequest,
        limits: &EngineLimits,
        staging_lease: StagingLeaseId,
        budget: &'static GatherBudget,
        kind: SessionKind,
    ) -> Result<Self, NvStxError> {
        let plan = admit_put(ctx, req, limits)?;
        bind_store_scope(ctx, &scope, StoreOps::WRITE)?;
        let bucket = ctx
            .bucket()
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        let encrypted = !matches!(bucket.encryption.mode, EncryptionSummary::None);
        let compressed = !matches!(bucket.compression, Selection::None);
        // SEAM-05 INV-IO-09: a selected transform is never silently written raw; only a sealed session writes an
        // encrypted bucket and only a compressed one a compressed bucket, each writing nothing else (S4.8 task 3:
        // compression together with encryption is not served)
        // S4.9 slice 1: only a deduped session writes a dedup bucket, and dedup with compression or encryption is
        // refused (slice 3's)
        let deduped = !matches!(bucket.deduplication, Selection::None);
        if deduped != (kind == SessionKind::Deduped)
            || encrypted != (kind == SessionKind::Sealed)
            || compressed != (kind == SessionKind::Compressed)
        {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        // a chunked PUT (more records than one inline page) writes on its own stream (SEAM-04 0.14 §3.7)
        let stream = (plan.count > limits.max_inline_records).then_some(staging_lease);
        let planned = usize::try_from(plan.count).map_err(|_| refuse(err::ERR_INTERNAL))?;
        // the records a batch holds beyond the one every session holds, for a PUT of more than one record
        let extra = BATCH_RECORDS.min(planned).saturating_sub(1);
        let gather = u64::try_from(extra)
            .ok()
            .and_then(|n| n.checked_mul(plan.record_size))
            .filter(|&bytes| bytes > 0)
            .and_then(|bytes| budget.take(bytes));
        let batch = if gather.is_some() { extra + 1 } else { 1 };
        let record_size = plan.record_size;
        // S6.27: the process's sessions pipeline on INFLIGHT, never on GATHER (a test's own budget serves both)
        let budget = if core::ptr::eq(budget, &GATHER) {
            &INFLIGHT
        } else {
            budget
        };
        Ok(Self {
            store,
            scope,
            stripe: None,
            budget,
            stream,
            // S6.29 q121: the size gate, from the declared length (a part's own length for a part)
            write_io: limits.write_io_for(req.len),
            cutter: RecordCutter::new(plan),
            sha: None,
            digest: WholeDigest::Always,
            hashed: 0,
            receipts: Vec::new(),
            pending: Vec::new(),
            batch,
            planned,
            record_size,
            _gather: gather,
            profile_context: profile_context(ctx)?,
            security_domain: bucket.encryption.security_domain,
            staging_lease,
            inline: None,
            failed: false,
            #[cfg(feature = "object-meta")]
            defer: false,
            #[cfg(feature = "object-meta")]
            defer_last: false,
            #[cfg(feature = "object-meta")]
            last: None,
            #[cfg(feature = "object-meta")]
            chain: None,
            #[cfg(feature = "ec-provisional")]
            ec: None,
            #[cfg(feature = "ec-provisional")]
            copies: None,
            sealer: None,
            key_refs: Vec::new(),
            oldest_lease_deadline_ns: None,
            codec: None,
            dedup: None,
        })
    }

    /// Whether this session seals its records (WP-M0-20 4c slice 2b, [`Self::begin_sealed`]).
    pub fn sealed(&self) -> bool {
        self.sealer.is_some()
    }

    /// S4.8 task 3: whether this session compresses its records ([`Self::begin_compressed`]).
    pub fn compressed(&self) -> bool {
        self.codec.is_some()
    }

    /// Whether this session transforms its records (sealed or compressed): each is then written from its own buffer,
    /// never inline, held, chained, striped or gathered from shared windows.
    fn transformed(&self) -> bool {
        self.sealer.is_some() || self.codec.is_some() || self.dedup.is_some()
    }

    /// S6.21 T1 (SEAM-05 ruling of the seam owner, 22 November 2026): whether this session's single or last record may
    /// be held as the one-sync carrier of its OBJECT_META. A raw session's may, and a compressed one's (compression the
    /// only transform: [`Self::begin_inner`] refuses dedup always and encryption with compression), whose held record
    /// is compressed through the session's codec when it is handed over ([`Self::finish_deferred`]). A sealed session's
    /// never is: its carrier would be keyed (SEAM-04 INV-PF-05), so encryption stays two-sync. Erasure coding, copies,
    /// streams and chains keep their own exclusions at each hold.
    #[cfg(feature = "object-meta")]
    fn holds_as_carrier(&self) -> bool {
        // S4.9 slice 1: nor a dedup session's (a PUT whose every record was reused writes no record to carry its
        // OBJECT_META), unless S6.21 3f(i) allowed it ([`Self::allow_dedup_miss_carrier`]): its held record is then
        // the carrier only of an all-miss body ([`Self::decide_held_dedup`])
        self.sealer.is_none() && self.dedup.as_ref().is_none_or(|d| d.one_sync)
    }

    /// The stream this session writes on (SEAM-04 0.14): `Some` exactly for a PUT of more records than one page, unless
    /// it is erasure-coded (S4.12b A2: its stripes go to each pool's shared lane, `set_ec`).
    pub fn stream(&self) -> Option<StagingLeaseId> {
        self.stream
    }

    /// The records this session writes per `write_records` call, so per `fdatasync`: [`BATCH_RECORDS`] (at most its
    /// planned count) with a gather hold, else 1. S6.18: storage sizes the PUT's window queue by it, so the lb keeps
    /// streaming while a batch syncs.
    pub fn batch(&self) -> usize {
        self.batch
    }

    /// The plan's record count (q79 slice 3: storage sizes a held body's OBJECT_META v5 by it before holding).
    pub fn planned(&self) -> usize {
        self.planned
    }

    /// The receipts of the records written so far, in object order.
    pub fn receipts(&self) -> &[DurabilityReceipt] {
        &self.receipts
    }

    /// q143 = B: the running total up to which a [`WholeDigest::Bounded`] session hashes: the larger of the inline
    /// ceiling ([`INLINE_PAYLOAD_MAX`]) and, for an erasure-coded session, the largest one-stripe body (`k` records of
    /// at most [`nv_stx_format::record::MAX_RECORD_PAYLOAD`]). Both are constants of the node and its EC layout, never
    /// the request's declared length: a body that ends within the bound always has its digest, whatever it claimed.
    fn keep_bound(&self) -> u64 {
        let inline = u64::try_from(INLINE_PAYLOAD_MAX).unwrap_or(u64::MAX);
        #[cfg(feature = "ec-provisional")]
        let stripe = self.ec.as_ref().map_or(0, |e| {
            ec_session::data_members(e).saturating_mul(nv_stx_format::record::MAX_RECORD_PAYLOAD)
        });
        #[cfg(not(feature = "ec-provisional"))]
        let stripe = 0;
        inline.max(stripe)
    }

    /// q143 = B: this body's whole SHA-256 is no longer required by its permit (a CRC-32C permit, and no pre-publish
    /// gate): the session hashes while its running byte total stays within [`Self::keep_bound`] and drops the context
    /// once the total passes it, after which [`PutReady::sha256`] and the verdict's digest are `None` and the version
    /// records no `payload_sha256`. A body that ends within the bound (every inline body and every one-stripe
    /// erasure-coded body, q143 rule 2) keeps its digest. Applies only before the first byte; returns whether it did.
    pub fn bound_whole_digest(&mut self) -> bool {
        if self.cutter.received() > 0 || self.digest != WholeDigest::Always {
            return false;
        }
        self.digest = WholeDigest::Bounded;
        true
    }

    /// q143 = B: this body's whole SHA-256 is required (a pre-publish gate's receipt binds it). A no-op on a session
    /// that hashes every byte; a bounded session that has hashed every byte so far hashes the rest too.
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the session already dropped its digest: the whole body can no longer be hashed, so the PUT
    /// fails (and the session with it) rather than publish without it.
    pub fn need_whole_digest(&mut self) -> Result<(), NvStxError> {
        if self.digest == WholeDigest::Dropped {
            self.failed = true;
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.digest = WholeDigest::Always;
        Ok(())
    }

    /// The window into the whole digest (the context is created at the first hashed byte). Under
    /// [`WholeDigest::Bounded`], a window that takes the running total past [`Self::keep_bound`] drops the context
    /// instead, for good.
    fn digest_window(&mut self, window: &[u8]) {
        match self.digest {
            WholeDigest::Dropped => return,
            WholeDigest::Always => {}
            WholeDigest::Bounded => {
                let total = u64::try_from(window.len())
                    .ok()
                    .and_then(|n| self.hashed.checked_add(n));
                match total {
                    Some(t) if t <= self.keep_bound() => self.hashed = t,
                    _ => {
                        self.sha = None;
                        self.digest = WholeDigest::Dropped;
                        return;
                    }
                }
            }
        }
        self.sha
            .get_or_insert_with(|| Context::new(&SHA256))
            .update(window);
    }

    /// The whole digest at the body's end: `None` once dropped; otherwise the SHA-256 of the bytes received (of nothing,
    /// for an empty body).
    fn take_whole_digest(&mut self) -> Option<[u8; 32]> {
        if self.digest == WholeDigest::Dropped {
            return None;
        }
        let d = self
            .sha
            .take()
            .unwrap_or_else(|| Context::new(&SHA256))
            .finish();
        let mut sha256 = [0u8; 32];
        sha256.copy_from_slice(d.as_ref());
        Some(sha256)
    }

    /// Whether this session holds a whole-digest context (this crate's tests: q143 (a), none once dropped).
    #[cfg(test)]
    pub(crate) fn sha_held(&self) -> bool {
        self.sha.is_some()
    }

    /// Feeds one window. Completed records are gathered and written durably a batch at a time; the window that
    /// completes the last planned record writes every record still gathered before this returns.
    ///
    /// # Errors
    /// The cutter's refusals (an over-length body), the minter's error, or the store's error. Any error ends the
    /// session: every later call is refused with `ERR_INTERNAL`.
    pub async fn write(
        &mut self,
        window: &[u8],
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.digest_window(window);
        let mut done: Vec<Payload> = Vec::new();
        let inline = self.inline.is_some();
        let fed = self.cutter.feed(window, |_, r| {
            if !inline {
                done.push(Payload::Flat(r.to_vec()));
            }
            Ok(())
        });
        if let Err(e) = fed {
            self.failed = true;
            return Err(e);
        }
        if let Some(buf) = self.inline.as_mut() {
            // the cutter accepted the window, so the body is still within its declared (inline-sized) length
            buf.extend_from_slice(window);
            return Ok(());
        }
        self.cut(done, ids).await
    }

    /// S6.27 (the PUT copy-cut): [`Self::write`] for a window held as `Bytes` (a slice of the frame it arrived in). The
    /// same digest pass (`self.sha` over the window, once, when the whole digest is on), the same cuts, batches, receipts and bytes on disk; but each
    /// record is kept as its windows' slices and written from them ([`EncodedStore::write_records_gathered`], or a
    /// drive job's `OwnedRecord::parts`): the payload bytes are never copied between the window and the store's
    /// `pwritev`. An inline body (B4) or a held record (the 1-sync bench arm) is buffered as `write` buffers it: its
    /// bytes go to TiKV or to a deferred record, so this delegates to `write`.
    ///
    /// # Errors
    /// As [`Self::write`]. A session fed by both `write` and `write_shared` mid-record refuses (`ERR_INTERNAL`).
    pub async fn write_shared(
        &mut self,
        window: bytes::Bytes,
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // a sealed record is encrypted in place, so it is cut into its own buffer as `write` cuts it (the windows'
        // frames are never written to)
        if self.inline.is_some() || self.holds_record() || self.transformed() {
            return self.write(&window, ids).await;
        }
        self.digest_window(&window);
        let mut done: Vec<Payload> = Vec::new();
        let fed = self.cutter.feed_shared(window, |_, parts| {
            done.push(Payload::Parts(parts));
            Ok(())
        });
        if let Err(e) = fed {
            self.failed = true;
            return Err(e);
        }
        self.cut(done, ids).await
    }

    /// The records a window completed: gathered, and written a batch at a time.
    async fn cut(
        &mut self,
        done: Vec<Payload>,
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        for payload in done {
            // q79 slice 3 option (a): no per-record digest here; a held body's entries take each record's length and
            // payload CRC-32C from its receipt (`earlier_entry`), so each PUT byte is hashed once (the object digest)
            self.pending.push(payload);
            let cut = self.issued().saturating_add(self.pending.len());
            // q79 C2: the last record of every chunk but the final one is a link record, written alone once its chunk's
            // earlier records and the previous link have receipts (SEAM-05 order (a) along the chain)
            #[cfg(feature = "object-meta")]
            if self.chain.is_some() && cut < self.planned && cut.checked_rem(CHUNK_WIDTH) == Some(0)
            {
                if let Err(e) = self.write_link(cut, ids).await {
                    self.failed = true;
                    return Err(e);
                }
                continue;
            }
            // q79 slice 2: the last record is held, and the write that cuts it returns once every earlier one is durable
            #[cfg(feature = "object-meta")]
            if self.defer_last && cut >= self.planned {
                // S6.21 3f(i): a dedup body's held last record takes its own lookup now, after every earlier record's
                // (written by `hold_last`) and before it is handed over (SEAM-05 owner condition 1)
                let held = match self.hold_last(ids).await {
                    Ok(()) if self.dedup.is_some() => self.decide_held_dedup(ids).await,
                    r => r,
                };
                if let Err(e) = held {
                    self.failed = true;
                    return Err(e);
                }
                continue;
            }
            // S6.21 3f(i): a dedup body's held single record takes its lookup as soon as it is cut (condition 1)
            #[cfg(feature = "object-meta")]
            if self.defer && cut >= self.planned && self.dedup.is_some() {
                if let Err(e) = self.decide_held_dedup(ids).await {
                    self.failed = true;
                    return Err(e);
                }
                continue;
            }
            // SEAM-05 INV-IO-01: the body's last record is never left gathered (no StreamEnd finds it undurable),
            // except under the 1-sync bench arm, whose caller writes it after the verdict (`finish_deferred`)
            if (self.pending.len() >= self.batch || cut >= self.planned)
                && !self.holds_record()
                && let Err(e) = self.write_pending(ids).await
            {
                self.failed = true;
                return Err(e);
            }
        }
        Ok(())
    }

    /// Rob q125: whether this session writes its records as `m + 1` copies ([`Self::set_copies`]).
    pub fn copied(&self) -> bool {
        #[cfg(feature = "ec-provisional")]
        return self.copies.is_some();
        #[cfg(not(feature = "ec-provisional"))]
        false
    }

    /// Rob q125: whether this session writes any record: not an inline body (B4) and not empty. Only such a session
    /// needs copies under an EC layout.
    pub fn writes_records(&self) -> bool {
        self.inline.is_none() && self.planned > 0
    }

    /// Whether the body's record is held for the caller (BENCH ARM (A) 1-sync only; always `false` otherwise).
    fn holds_record(&self) -> bool {
        #[cfg(feature = "object-meta")]
        return self.defer;
        #[cfg(not(feature = "object-meta"))]
        false
    }

    /// q79 slice 4: drops a last-record hold taken before any byte (an erasure-coded plan supersedes it).
    #[cfg(feature = "ec-provisional")]
    fn release_last(&mut self) {
        #[cfg(feature = "object-meta")]
        {
            self.defer_last = false;
        }
    }

    /// The records written or in flight: every record cut so far that is no longer gathered.
    fn issued(&self) -> usize {
        self.receipts
            .len()
            .saturating_add(self.stripe.as_ref().map_or(0, Stripe::in_flight))
    }

    /// S6.27: writes this PUT's records through `plan`'s drives ([`DynDriveIo`]: each pool's own worker threads, never
    /// inline on the caller's task), the XO's default write path at any pool count, N = 1 included. It applies to a
    /// body written as records (no inline body, no held record, at least one record) before any record is cut;
    /// otherwise the session stays as it is and this returns `Ok(false)`. Every scope must be bound to `ctx` for
    /// WRITE, the pools distinct and open in `plan.drives`, and the home scope (`scopes[start]`) the session's own;
    /// anything else refuses (`ERR_INTERNAL`) and the session is unchanged.
    ///
    /// Only a multi-record PUT on the shared lane spreads over more than one pool (record `k` or batch `b` on pool
    /// `(h + k)` or `(h + b) mod N`); a one-record PUT and a stream-lane PUT write wholly on the home pool (its stream
    /// segments stay on one pool, reclaimed under its RECLAIM scope). Variant (ii) holds up to `max(N, 2)` batches in
    /// flight (a stream-lane PUT one, in order on its stream); the batches beyond the first take `(depth - 1) × batch ×
    /// record_size` of the gather budget, and without it the PUT keeps one batch in flight. A stream-lane PUT always
    /// runs as (ii), never as concurrent per-record jobs on its one stream.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a plan that is not as above; `bind_store_scope`'s refusal of a scope.
    pub fn set_stripe(
        &mut self,
        ctx: &RequestContext,
        plan: StripePlan<'s>,
    ) -> Result<bool, NvStxError> {
        let n = plan.scopes.len();
        if self.stripe.is_some()
            || self.inline.is_some()
            || self.holds_record()
            // WP-M0-20 4c slice 2b: a sealed PUT writes through its own store, record by record (S4.8 task 3: a
            // compressed one too)
            || self.transformed()
            || self.planned == 0
            || n == 0
            || self.cutter.received() > 0
        {
            return Ok(false);
        }
        let open = plan.drives.pool_ids();
        for (i, (pool, scope)) in plan.scopes.iter().enumerate() {
            // SEAM-05 INV-IO-14: every pool's scope is this request's own namespace, under WRITE with its epoch
            bind_store_scope(ctx, scope, StoreOps::WRITE)?;
            if !open.contains(pool) || plan.scopes[..i].iter().any(|(p, _)| p == pool) {
                return Err(refuse(err::ERR_INTERNAL));
            }
        }
        if plan.scopes.get(plan.start).map(|(_, s)| s) != Some(&self.scope) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // a stream-lane PUT writes its stream one job at a time, in order, on its home pool
        let mode = if self.stream.is_some() {
            StripeMode::Batch
        } else {
            plan.mode
        };
        let spread = self.stream.is_none() && self.planned > 1 && n > 1;
        let (depth, hold) = match mode {
            StripeMode::Record => (1, None),
            StripeMode::Batch if self.stream.is_some() => (1, None),
            StripeMode::Batch => {
                let batches = self.planned.div_ceil(self.batch.max(1));
                let depth = n.max(2).min(batches).max(1);
                let extra = u64::try_from(depth - 1)
                    .ok()
                    .and_then(|d| d.checked_mul(u64::try_from(self.batch).ok()?))
                    .and_then(|r| r.checked_mul(self.record_size))
                    .filter(|&bytes| bytes > 0);
                match extra.map(|bytes| self.budget.take(bytes)) {
                    None => (depth, None),
                    Some(Some(h)) => (depth, Some(h)),
                    Some(None) => {
                        tracing::debug!(
                            depth,
                            "io.put: no gather budget for the stripe's batches in flight; one at a time"
                        );
                        (1, None)
                    }
                }
            }
        };
        self.stripe = Some(Stripe {
            drives: plan.drives,
            scopes: plan.scopes,
            start: plan.start,
            mode,
            spread,
            inflight: std::collections::VecDeque::new(),
            depth,
            batches: 0,
            _hold: hold,
        });
        Ok(true)
    }

    /// Whether this session writes through the drives (S6.27, [`Self::set_stripe`]).
    pub fn on_drives(&self) -> bool {
        self.stripe.is_some()
    }

    /// Whether this session spreads its records over more than one pool (S6.27).
    pub fn striped(&self) -> bool {
        self.stripe.as_ref().is_some_and(|s| s.spread)
    }

    /// The gathered records as owned job records, each with a fresh ID, in object order.
    fn owned_records(&mut self, ids: &mut impl RecordIds) -> Result<Vec<OwnedRecord>, NvStxError> {
        let payloads = core::mem::take(&mut self.pending);
        let mut records = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let logical_length = payload
                .len()
                .and_then(|n| u64::try_from(n).ok())
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            // S6.27: a shared session's record goes to the drive as its parts, never joined
            let (payload, parts) = match payload {
                Payload::Flat(v) => (v, Vec::new()),
                Payload::Parts(p) => (Vec::new(), p),
            };
            records.push(OwnedRecord {
                record_id: ids.record_id()?,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation: RAW,
                logical_length,
                payload,
                parts,
                tlvs: vec![self.profile_context.clone()],
                staging_lease: self.staging_lease,
            });
        }
        Ok(records)
    }

    /// S6.27: writes the gathered records through the drives, on their workers' threads. Variant (i): one job per
    /// record on pool `(h + k) mod N`, all of them answered before this returns. Variant (ii): one job for the batch
    /// on pool `(h + b) mod N`, left in flight while fewer than `depth` are. (Without spreading, every job is on the
    /// home pool.) Either way the receipts join the body's in record order, each job's checked on its own (SEAM-04
    /// INV-PF-11: each from the `fdatasync` of its own file), and the write that cuts the last planned record returns
    /// only once every job is answered (SEAM-05 INV-IO-01). A failed job fails the PUT; the jobs still in flight are
    /// dropped (their workers finish them, and their records are orphans for the reclaimer, as an abandoned PUT's are).
    /// S6.29 q121 (Rob's "ship whatever is fastest"): the write path of this PUT's data records, chosen by the caller
    /// from the object's (or part's) declared length; [`WriteIo::Pool`] until set. Advisory (SEAM-04 owner's OK, 13
    /// November 2026): it changes the descriptor the bytes go through, never the bytes, the receipts or when a receipt
    /// is issued (the covering `fdatasync` still precedes every receipt, SEAM-04 INV-PF-11).
    pub fn set_write_io(&mut self, io: WriteIo) {
        self.write_io = io;
    }

    /// This PUT's data-record write path ([`PutSession::set_write_io`]).
    #[must_use]
    pub fn write_io(&self) -> WriteIo {
        self.write_io
    }

    async fn write_striped(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let records = self.owned_records(ids)?;
        let planned = self.planned;
        let stream = self.stream;
        let io = self.write_io;
        let Self {
            stripe, receipts, ..
        } = self;
        let Some(s) = stripe.as_mut() else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        // S6.29 q121: every job of this PUT carries its one hint; a job is one PUT's records, never another's
        let job = |scope: &StoreScope, records: Vec<OwnedRecord>| WriteJob {
            scope: scope.clone(),
            lane: LaneClass::LargeSequential,
            media: MediaClass::Nvme,
            records,
            stream,
            io,
        };
        let out: Result<(), NvStxError> = async {
            match s.mode {
                StripeMode::Record => {
                    // nothing is left in flight between calls under (i), so record k's index is the receipts so far
                    let base = receipts.len();
                    let mut jobs = Vec::with_capacity(records.len());
                    for (j, r) in records.into_iter().enumerate() {
                        let (pool, scope) = s
                            .at(base.saturating_add(j))
                            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                        jobs.push(InFlight::issue(s.drives, *pool, job(scope, vec![r])));
                    }
                    answered_all(&mut jobs).await;
                    for j in jobs {
                        receipts.extend(j.receipts()?);
                    }
                }
                StripeMode::Batch => {
                    let (pool, scope) = s.at(s.batches).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                    let next = InFlight::issue(s.drives, *pool, job(scope, records));
                    s.batches = s.batches.saturating_add(1);
                    s.inflight.push_back(next);
                    // the first poll enqueues the new job (and any earlier one still waiting for its drive's admission)
                    answered_front(&mut s.inflight, false).await;
                    loop {
                        let last = receipts.len().saturating_add(s.in_flight()) >= planned;
                        if s.inflight.is_empty() || (s.inflight.len() < s.depth && !last) {
                            break;
                        }
                        answered_front(&mut s.inflight, true).await;
                        let front = s
                            .inflight
                            .pop_front()
                            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                        receipts.extend(front.receipts()?);
                    }
                }
            }
            Ok(())
        }
        .await;
        if out.is_err() {
            s.inflight.clear();
        }
        out
    }

    /// Writes every gathered record in one `write_records` call (one `fdatasync`), or over the stripe (S6.27).
    async fn write_pending(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        #[cfg(feature = "ec-provisional")]
        if self.ec.is_some() {
            return self.write_ec(ids).await;
        }
        // Rob q125: every copy of the batch on its own pool, sealed once when the session seals
        #[cfg(feature = "ec-provisional")]
        if self.copies.is_some() {
            return self.write_copies(ids).await;
        }
        if self.sealer.is_some() {
            return self.write_sealed(ids).await;
        }
        if self.codec.is_some() {
            return self.write_compressed(ids).await;
        }
        if self.dedup.is_some() {
            return self.write_deduped(ids).await;
        }
        if self.stripe.is_some() {
            return self.write_striped(ids).await;
        }
        let payloads = core::mem::take(&mut self.pending);
        if payloads.iter().any(|p| matches!(p, Payload::Parts(_))) {
            return self.write_pending_gathered(payloads, ids).await;
        }
        let tlvs = [self.profile_context.clone()];
        let mut records = Vec::with_capacity(payloads.len());
        for payload in &payloads {
            let Payload::Flat(payload) = payload else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            records.push(RecordWrite {
                record_id: ids.record_id()?,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation: RAW,
                logical_length: u64::try_from(payload.len())
                    .map_err(|_| refuse(err::ERR_INTERNAL))?,
                payload,
                tlvs: &tlvs,
                staging_lease: self.staging_lease,
            });
        }
        let receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: self.stream,
                    io: self.write_io,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, or the batch is not durable
        if receipts.len() != records.len()
            || receipts
                .iter()
                .zip(&records)
                .any(|(r, w)| r.record_id != w.record_id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.receipts.extend(receipts);
        Ok(())
    }

    /// WP-M0-20 4c slice 2b: seals one record's buffer in place with the session's sealer: its representation, the
    /// sealed bytes and its TLVs (the PROFILE_CONTEXT and the key TLVs the sealer added). Rob q125: a copied sealed PUT
    /// seals each record once and writes the same sealed bytes to every copy pool.
    ///
    /// # Errors
    /// The sealer's refusal, or `check_sealed`'s (SEAM-05 INV-IO-09: never written raw).
    fn seal_record(
        &mut self,
        record_id: RecordId,
        buf: Vec<u8>,
    ) -> Result<(Representation, Vec<u8>, Vec<Tlv>), NvStxError> {
        let sealer = self
            .sealer
            .as_mut()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let sealed = seal_record_with(
            sealer.as_mut(),
            &self.scope,
            self.security_domain,
            &self.profile_context,
            record_id,
            buf,
        )?;
        // S4.3 PR-B (SEAM-03 §3.6.3 L809): the creation envelope's key, for the record's directory entry
        if let Some(k) = sealer.last_key_ref() {
            self.key_refs.push((record_id, k));
        }
        // S4.3 C2 (R-S43C1-c): the oldest lease deadline over the session's records, for the publication guard
        oldest_deadline(
            &mut self.oldest_lease_deadline_ns,
            sealer.last_lease_deadline_boottime_ns(),
        );
        Ok(sealed)
    }
}

/// (S4.3 C2, R-S43C1-c) Folds one sealed record's lease deadline into the session's oldest; a record with none (a
/// sealer without leases) leaves it as it was.
pub(super) fn oldest_deadline(oldest: &mut Option<u64>, record: Option<u64>) {
    if let Some(d) = record {
        *oldest = Some(oldest.map_or(d, |o| o.min(d)));
    }
}

/// [`PutSession::seal_record`] on the session's parts (S4.12b C1: the EC writer holds them borrowed apart): seals one
/// record's buffer in place with `sealer` under the record's own header, checks the sealer's word, and returns the
/// record's representation, its sealed bytes and its TLVs.
///
/// # Errors
/// The sealer's refusal, or `check_sealed`'s (SEAM-05 INV-IO-09: never written raw).
pub(super) fn seal_record_with(
    sealer: &mut (dyn RecordSealer + '_),
    scope: &StoreScope,
    security_domain: SecurityDomainId,
    profile_context: &Tlv,
    record_id: RecordId,
    mut buf: Vec<u8>,
) -> Result<(Representation, Vec<u8>, Vec<Tlv>), NvStxError> {
    let len = u64::try_from(buf.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
    let before = data_header(
        *scope.tenant.as_bytes(),
        *scope.namespace.as_bytes(),
        *security_domain.as_bytes(),
        *record_id.as_bytes(),
        len,
        vec![profile_context.clone()],
    );
    let mut header = before.clone();
    // SEAM-05 INV-IO-09: the record is sealed before any byte of it is written, or the PUT fails
    sealer.seal(&mut header, &mut buf)?;
    check_sealed(&before, &header)?;
    let representation = Representation {
        encryption: ReprTag {
            code: header.encryption_code,
            version: header.encryption_version,
        },
        ..RAW
    };
    Ok((representation, buf, header.tlvs))
}

/// The header of a raw kind-1 data record of `len` bytes as a sealer receives it (every AAD field set, the physical
/// fields zero). S4.12b C1: a sealed stripe's rebuilt member is framed from it too, with the escrowed suite and TLVs, so
/// the open binds the AAD its seal bound (SEAM-04 §3.11).
pub(super) fn data_header(
    tenant: [u8; 16],
    namespace: [u8; 16],
    security_domain: [u8; 16],
    record_id: [u8; 16],
    len: u64,
    tlvs: Vec<Tlv>,
) -> nv_stx_format::record::RecordHeaderV1 {
    nv_stx_format::record::RecordHeaderV1 {
        required_features: 0,
        optional_features: 0,
        kind: RecordKind::DataChunk,
        representation_version: RAW.representation_version,
        chunking_code: RAW.chunking.code,
        chunking_version: RAW.chunking.version,
        checksum_code: RAW.checksum_code,
        compression_code: RAW.compression.code,
        compression_version: RAW.compression.version,
        encryption_code: RAW.encryption.code,
        encryption_version: RAW.encryption.version,
        tenant,
        namespace,
        security_domain,
        record_id,
        allocation_id: [0; 16],
        allocation_generation: 0,
        segment_generation: 0,
        logical_length: len,
        stored_length: len,
        check_block_size: 0,
        record_sequence: 0,
        staging_lease_id: [0; 16],
        tlvs,
    }
}

impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// WP-M0-20 4c slice 2b: [`Self::write_pending`] for a sealed session. Each gathered record is sealed in its own
    /// buffer by the session's sealer, then the batch is written in one `write_records` call (one `fdatasync`), each
    /// record under the suite the sealer applied and with its key TLVs. A failure of any seal fails the session before
    /// anything of the batch is written (SEAM-05 INV-IO-09: never written raw).
    async fn write_sealed(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let payloads = core::mem::take(&mut self.pending);
        let mut sealed: Vec<(RecordId, Representation, Vec<u8>, Vec<Tlv>)> =
            Vec::with_capacity(payloads.len());
        for payload in payloads {
            // a sealed session is fed by `write` only (`write_shared` delegates), so each record is one owned buffer
            let Payload::Flat(buf) = payload else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            let record_id = ids.record_id()?;
            let (representation, buf, tlvs) = self.seal_record(record_id, buf)?;
            sealed.push((record_id, representation, buf, tlvs));
        }
        let records: Vec<RecordWrite<'_>> = sealed
            .iter()
            .map(|(record_id, representation, buf, tlvs)| {
                Ok(RecordWrite {
                    record_id: *record_id,
                    kind: RecordKind::DataChunk,
                    security_domain: self.security_domain,
                    representation: *representation,
                    logical_length: u64::try_from(buf.len())
                        .map_err(|_| refuse(err::ERR_INTERNAL))?,
                    payload: buf,
                    tlvs,
                    staging_lease: self.staging_lease,
                })
            })
            .collect::<Result<_, NvStxError>>()?;
        let receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: self.stream,
                    io: self.write_io,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, or the batch is not durable
        if receipts.len() != records.len()
            || receipts
                .iter()
                .zip(&records)
                .any(|(r, w)| r.record_id != w.record_id || r.representation != w.representation)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.receipts.extend(receipts);
        Ok(())
    }

    /// S4.8 task 3: [`Self::write_pending`] for a compressed session. Each gathered record is compressed from its own
    /// buffer by the session's codec and written under the codec's tag when that shrinks it, or raw (`compression =
    /// none`, stored bytes = logical bytes) when it does not; the batch is then written in one `write_records` call (one
    /// `fdatasync`). The record's `logical_length` is always its logical bytes'. A codec failure fails the session
    /// before anything of the batch is written.
    async fn write_compressed(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let codec = self
            .codec
            .clone()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let payloads = core::mem::take(&mut self.pending);
        let mut encoded: Vec<(RecordId, Representation, u64, Vec<u8>)> =
            Vec::with_capacity(payloads.len());
        for payload in payloads {
            // a compressed session is fed by `write` only (`write_shared` delegates), so each record is one owned buffer
            let Payload::Flat(buf) = payload else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            let logical = u64::try_from(buf.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
            let record_id = ids.record_id()?;
            let (representation, stored) = encode_record(&*codec, buf)?;
            encoded.push((record_id, representation, logical, stored));
        }
        let tlvs = [self.profile_context.clone()];
        let records: Vec<RecordWrite<'_>> = encoded
            .iter()
            .map(|(record_id, representation, logical, buf)| RecordWrite {
                record_id: *record_id,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation: *representation,
                logical_length: *logical,
                payload: buf,
                tlvs: &tlvs,
                staging_lease: self.staging_lease,
            })
            .collect();
        let receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: self.stream,
                    io: self.write_io,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, each as written, or the batch is not
        // durable
        if receipts.len() != records.len()
            || receipts.iter().zip(&records).any(|(r, w)| {
                r.record_id != w.record_id
                    || r.representation != w.representation
                    || r.logical_length != w.logical_length
                    || u64::try_from(w.payload.len()).ok() != Some(r.stored_length)
            })
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.receipts.extend(receipts);
        Ok(())
    }

    /// S4.9 slice 1: [`Self::write_pending`] for a dedup session. Each gathered record (one owned buffer, chunk =
    /// record) is fingerprinted under the namespace's current fingerprint key; a byte-identical record of the bucket
    /// that the lookup pins `Staging` for this PUT takes its place in object order and is not written; every other
    /// record is written fresh, raw, with its `DEDUP_FINGERPRINT` TLV, in one `write_records` call (one `fdatasync`).
    /// A fingerprint failure fails the session before anything of the batch is written; a lookup failure writes the
    /// record fresh (a missed dedup, never a failed PUT).
    async fn write_deduped(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let payloads = core::mem::take(&mut self.pending);
        let mut fresh: Vec<(RecordId, Vec<u8>, super::dedup::Fingerprint, Tlv)> =
            Vec::with_capacity(payloads.len());
        for payload in payloads {
            // a dedup session is fed by `write` only (`write_shared` delegates), so each record is one owned buffer
            let Payload::Flat(buf) = payload else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            let state = self
                .dedup
                .as_mut()
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let position = state.position;
            state.position = position
                .checked_add(1)
                .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            // SEAM-15 INV-KEY-41: the fingerprint is storage's keyed MAC under the CURRENT key; a key failure fails the
            // PUT (never a plain hash, never written as if the bucket did not dedup)
            let fp = state
                .fingerprinter
                .fingerprint(&state.ns, self.security_domain, &buf)?;
            let skip: Vec<RecordId> = state.rows.reused.iter().map(|(_, r)| r.record_id).collect();
            let q = super::dedup::ReuseQuery {
                bucket: state.bucket,
                security_domain: self.security_domain,
                fingerprint: &fp,
                chunk: &buf,
                staging: self.staging_lease,
                skip: &skip,
            };
            let reused = match state.lookup.reuse(q).await {
                Ok(r) => r,
                Err(e) => {
                    tracing::info!(
                        code = %e.code(),
                        "io.put: the dedup lookup failed; the record is written fresh"
                    );
                    // S6.21 3f(i) (SEAM-05 owner condition 1): a failed lookup is no clean miss: two-sync
                    #[cfg(feature = "object-meta")]
                    {
                        state.all_miss = false;
                    }
                    None
                }
            };
            if let Some(r) = reused {
                // SEAM-05 INV-IO-13: the reused record is exactly this record's bytes (checked by the lookup)
                if u64::try_from(buf.len()).ok() != Some(r.logical_length) {
                    return Err(refuse(err::ERR_INTERNAL));
                }
                state.rows.reused.push((position, r));
                // S6.21 3f(i): a partial hit is never one-sync
                #[cfg(feature = "object-meta")]
                {
                    state.all_miss = false;
                }
                continue;
            }
            let tlv = Tlv {
                typ: nv_stx_format::record::TLV_DEDUP_FINGERPRINT,
                flags: 0,
                value: state.fingerprinter.tlv_value(&fp),
            };
            fresh.push((ids.record_id()?, buf, fp, tlv));
        }
        self.write_fresh(fresh).await
    }

    /// S4.9 slice 1: writes a dedup session's `fresh` records (each with its fingerprint and `DEDUP_FINGERPRINT` TLV)
    /// raw, in one `write_records` call (one `fdatasync`), and notes each as fresh for the publication's self-pin.
    async fn write_fresh(
        &mut self,
        fresh: Vec<(RecordId, Vec<u8>, super::dedup::Fingerprint, Tlv)>,
    ) -> Result<(), NvStxError> {
        if fresh.is_empty() {
            return Ok(());
        }
        let tlvs: Vec<[Tlv; 2]> = fresh
            .iter()
            .map(|(_, _, _, t)| [self.profile_context.clone(), t.clone()])
            .collect();
        let records: Vec<RecordWrite<'_>> = fresh
            .iter()
            .zip(&tlvs)
            .map(|((record_id, buf, _, _), tlvs)| {
                Ok(RecordWrite {
                    record_id: *record_id,
                    kind: RecordKind::DataChunk,
                    security_domain: self.security_domain,
                    representation: RAW,
                    logical_length: u64::try_from(buf.len())
                        .map_err(|_| refuse(err::ERR_INTERNAL))?,
                    payload: buf,
                    tlvs,
                    staging_lease: self.staging_lease,
                })
            })
            .collect::<Result<_, NvStxError>>()?;
        let receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: self.stream,
                    io: self.write_io,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, each raw as written, or the batch is not
        // durable
        if receipts.len() != records.len()
            || receipts.iter().zip(&records).any(|(r, w)| {
                r.record_id != w.record_id
                    || r.representation != RAW
                    || r.logical_length != w.logical_length
            })
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        drop(records);
        let state = self
            .dedup
            .as_mut()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        state
            .rows
            .fresh
            .extend(fresh.into_iter().map(|(id, _, fp, _)| (id, fp)));
        self.receipts.extend(receipts);
        Ok(())
    }

    /// S6.27: [`Self::write_pending`] for records held as parts: one `write_records_gathered` call (one `fdatasync`),
    /// the parts handed to the store as they are.
    async fn write_pending_gathered(
        &mut self,
        payloads: Vec<Payload>,
        ids: &mut impl RecordIds,
    ) -> Result<(), NvStxError> {
        // a one-part slice for a flat record (none is mixed in today: a session feeds one way)
        let parts: Vec<Vec<&[u8]>> = payloads
            .iter()
            .map(|p| match p {
                Payload::Flat(v) => vec![v.as_slice()],
                Payload::Parts(ps) => ps.iter().map(|b| &b[..]).collect(),
            })
            .collect();
        let tlvs = [self.profile_context.clone()];
        let mut records = Vec::with_capacity(payloads.len());
        for (payload, parts) in payloads.iter().zip(&parts) {
            records.push(GatherWrite {
                record_id: ids.record_id()?,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation: RAW,
                logical_length: payload
                    .len()
                    .and_then(|n| u64::try_from(n).ok())
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                parts,
                tlvs: &tlvs,
                staging_lease: self.staging_lease,
            });
        }
        let receipts = self
            .store
            .write_records_gathered(
                &self.scope,
                GatherBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: self.stream,
                    io: self.write_io,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: exactly one receipt per written record, in order, or the batch is not durable
        if receipts.len() != records.len()
            || receipts
                .iter()
                .zip(&records)
                .any(|(r, w)| r.record_id != w.record_id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.receipts.extend(receipts);
        Ok(())
    }

    /// Ends the body: every planned record is durable. Returns the engine's own length and digest for the permit
    /// match, and the receipts for publication.
    ///
    /// # Errors
    /// `ERR_MALFORMED_MESSAGE` for a short body; `ERR_INTERNAL` after an earlier error.
    pub fn finish(mut self) -> Result<PutReady, NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let sha256 = self.take_whole_digest();
        let logical_length = self.cutter.finish()?;
        if let Some(bytes) = self.inline {
            // SEAM-05 INV-IO-01: an inline body is durable only with its version (the publication's commit); it
            // carries exactly the bytes received and no record. q143 = B rule 2: and always its whole digest
            let (true, true, true, Some(digest)) = (
                self.receipts.is_empty(),
                self.pending.is_empty(),
                u64::try_from(bytes.len()).ok() == Some(logical_length),
                sha256,
            ) else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            return Ok(PutReady {
                logical_length,
                sha256,
                receipts: Vec::new(),
                inline: Some(InlineBody {
                    bytes,
                    sha256: digest,
                }),
                ec: None,
                copies: None,
                key_refs: Vec::new(),
                oldest_lease_deadline_ns: None,
                dedup: None,
            });
        }
        // S4.9 slice 1: a dedup session's planned records are its receipts plus the records it reuses
        let reused = self.dedup.as_ref().map_or(0, |d| d.rows.reused.len());
        // SEAM-05 INV-IO-01: no verdict while any planned record lacks its receipt (a stripe's job in flight included)
        if !self.pending.is_empty()
            || self.receipts.len().checked_add(reused) != Some(self.planned)
            || self.stripe.as_ref().is_some_and(|s| !s.inflight.is_empty())
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // S4.12 slice 1: an erasure-coded PUT's stripe rows, from the stripe it wrote and the engine's own digest
        #[cfg(feature = "ec-provisional")]
        let ec = ec_session::rows(
            self.ec.as_ref(),
            self.sealer.is_some(),
            &self.scope,
            self.security_domain,
            self.record_size,
            sha256.as_ref(),
            logical_length,
        )?;
        #[cfg(not(feature = "ec-provisional"))]
        let ec = None;
        // Rob q125: a copied PUT's copies, one set per record receipt (SEAM-05 INV-IO-01: every copy is durable)
        #[cfg(feature = "ec-provisional")]
        let copies = copy_session::rows(self.copies, self.receipts.len())?;
        #[cfg(not(feature = "ec-provisional"))]
        let copies = None;
        Ok(PutReady {
            logical_length,
            sha256,
            receipts: self.receipts,
            inline: None,
            ec,
            copies,
            key_refs: self.key_refs,
            oldest_lease_deadline_ns: self.oldest_lease_deadline_ns,
            dedup: self.dedup.map(|d| d.rows),
        })
    }
}

/// Option (A) (cargo feature `object-meta`; small-put-parity.md option (A) = F2): what writes a PUT's
/// OBJECT_META record after its verdict, on the shared lane class its data records took (same store, scope,
/// PROFILE_CONTEXT, security domain and staging lease; CP-014's small-record fan-out may pick another lane of it). The record's durability is the commit mark: a PUT whose verdict never passed
/// has none, so recovery never replays it (INV-IO-02).
#[cfg(feature = "object-meta")]
pub struct CommitLane<'s, St: EncodedStore> {
    store: &'s St,
    scope: StoreScope,
    profile_context: Tlv,
    security_domain: SecurityDomainId,
    staging_lease: StagingLeaseId,
}

#[cfg(feature = "object-meta")]
impl<St: EncodedStore> core::fmt::Debug for CommitLane<'_, St> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommitLane").finish_non_exhaustive()
    }
}

#[cfg(feature = "object-meta")]
impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// [`Self::finish`], keeping the [`CommitLane`] of a body written as records on the shared lane (`None` for an
    /// inline body or a stream-lane PUT, which keep the synchronous publication).
    ///
    /// # Errors
    /// [`Self::finish`]'s.
    pub fn finish_keeping_lane(self) -> Result<(PutReady, Option<CommitLane<'s, St>>), NvStxError> {
        // SEAM-04 INV-PF-05: the commit lane writes raw carriers, so a sealed PUT keeps none
        let lane =
            (self.inline.is_none() && self.stream.is_none() && !self.transformed()).then(|| {
                CommitLane {
                    store: self.store,
                    scope: self.scope.clone(),
                    profile_context: self.profile_context.clone(),
                    security_domain: self.security_domain,
                    staging_lease: self.staging_lease,
                }
            });
        Ok((self.finish()?, lane))
    }

    /// BENCH ARM (A) 1-sync ONLY: holds the body's record for the caller when the body is exactly one record on the
    /// shared lane (not inline, no stream lane), the session is raw or compressed (never sealed, S6.21 T1) and nothing
    /// is gathered or written yet. Returns whether it holds.
    pub fn defer_single_record(&mut self) -> bool {
        // S6.21 (q79): an inline body (B4) is held too: its bytes are also written as the one record that carries the
        // OBJECT_META, so it is durable under one fdatasync before the answer, and it is still published inline
        if self.stream.is_none()
            // S6.21 T1 (SEAM-05 owner ruling, 22 Nov 2026): a raw or compressed-only session holds its one record, a
            // compressed one written through the session's codec; a sealed PUT never holds one (stays two-sync)
            && self.holds_as_carrier()
            // Rob q125: a copied PUT is never held (its held record would be written on one pool only)
            && !self.copied()
            && self.planned == 1
            && self.receipts.is_empty()
            && self.pending.is_empty()
            // S6.27: never once shared windows hold part of the record (it would be cut from parts, not held)
            && !self.cutter.holds_parts()
        {
            self.defer = true;
        }
        self.defer
    }

    /// q79 slice 2 (one-sync for a multi-record body, design note S6.19-q79-design-multirecord, SEAM-05 ruling (a)):
    /// holds the body's LAST record for the caller when the body is 2..=16 records on the shared lane (not inline, no
    /// stream lane, not erasure-coded, not sealed (S6.21 T1: a compressed session is held too), no single-record hold)
    /// and no record is cut yet. The earlier records
    /// are written as usual (batched, or over the stripe); the write that cuts the last record writes the earlier ones
    /// still gathered and then waits for every earlier write still in flight, all at once, so [`Self::finish_deferred`]
    /// hands the last record over only once every earlier record has its receipt. A body of one record is never held
    /// here (its path is [`Self::defer_single_record`]). Returns whether it holds.
    pub fn defer_last_record(&mut self) -> bool {
        #[cfg(feature = "ec-provisional")]
        let coded = self.ec.is_some();
        #[cfg(not(feature = "ec-provisional"))]
        let coded = false;
        let max = nv_stx_format::object_meta::MAX_EARLIER_RECORDS.saturating_add(1);
        // q79 slice 3 option (a) (lane nv-stx's SEAM-05 ruling, condition 1: raw carriers only; S6.21 T1, the owner's
        // ruling of 22 Nov 2026: compressed carriers too, never keyed): a sealed session is never held, so no
        // OBJECT_META v7 entry ever names a keyed record (and its last record is never written raw); a compressed
        // session's earlier records and its held last record all take the session's codec
        if !self.defer
            && self.holds_as_carrier()
            && !coded
            && !self.copied()
            && self.stream.is_none()
            && self.inline.is_none()
            && (2..=max).contains(&self.planned)
            && self.issued() == 0
            && self.pending.is_empty()
            && self.cutter.received() == 0
        {
            self.defer_last = true;
        }
        self.defer_last
    }

    /// q79 slice 2: takes the last record out of the gathered ones, writes the rest, and waits for every earlier write
    /// still in flight (SEAM-05 ruling (a): one parallel wait set; each job's receipt from its own `fdatasync`).
    async fn hold_last(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let last = self
            .pending
            .pop()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        self.last = Some(last);
        if !self.pending.is_empty() {
            self.write_pending(ids).await?;
        }
        self.drain_inflight().await
    }

    /// S6.21 3f(i) (SEAM-05 owner ruling A, condition 1: "all miss" is decided before the held last record flushes,
    /// INCLUDING the held record's own lookup): the held (single, or last) record of a dedup session, decided once
    /// every earlier record was written (each looked up first, `write_deduped`), before it is handed over
    /// ([`Self::finish_deferred`]) and so before any write of it. It is fingerprinted under the namespace's current key
    /// and looked up like every other record:
    /// - a clean miss, with every earlier record a clean miss under the same key version: it stays held, with its
    ///   fingerprint and `DEDUP_FINGERPRINT` TLV, as the one-sync carrier of an all-miss body;
    /// - a hit: it is reused (its `Staging` pin taken by the lookup), never written, exactly as today, and the hold is
    ///   released (two-sync);
    /// - a failed lookup (an error or a timeout), a miss after any earlier hit or failed lookup, or a fingerprint key
    ///   version other than the earlier records': it is written fresh now, plainly (no OBJECT_META), and the hold is
    ///   released (two-sync).
    ///
    /// A fingerprint failure fails the PUT before anything of the held record is written (as `write_deduped`).
    ///
    /// # Errors
    /// The fingerprinter's refusal; `ERR_INTERNAL` with no held record in hand; the fresh write's.
    async fn decide_held_dedup(&mut self, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let single = self.defer;
        let held = if single {
            self.pending.pop()
        } else {
            self.last.take()
        };
        // a dedup session is fed by `write` only, so the held record is one owned buffer
        let Some(Payload::Flat(buf)) = held else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let (security_domain, staging) = (self.security_domain, self.staging_lease);
        let state = self
            .dedup
            .as_mut()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let position = state.position;
        state.position = position
            .checked_add(1)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        // SEAM-15 INV-KEY-41: storage's keyed MAC under the CURRENT key; a key failure fails the PUT
        let fp = state
            .fingerprinter
            .fingerprint(&state.ns, security_domain, &buf)?;
        let skip: Vec<RecordId> = state.rows.reused.iter().map(|(_, r)| r.record_id).collect();
        let q = super::dedup::ReuseQuery {
            bucket: state.bucket,
            security_domain,
            fingerprint: &fp,
            chunk: &buf,
            staging,
            skip: &skip,
        };
        let (reused, looked_up) = match state.lookup.reuse(q).await {
            Ok(r) => (r, true),
            Err(e) => {
                tracing::info!(
                    code = %e.code(),
                    "io.put: the dedup lookup of a held record failed; it is written fresh and the PUT takes two-sync"
                );
                (None, false)
            }
        };
        if let Some(r) = reused {
            // SEAM-05 INV-IO-13: the reused record is exactly this record's bytes (checked by the lookup)
            if u64::try_from(buf.len()).ok() != Some(r.logical_length) {
                return Err(refuse(err::ERR_INTERNAL));
            }
            state.rows.reused.push((position, r));
            state.all_miss = false;
            self.release_hold(single);
            tracing::debug!(
                "io.put: a dedup PUT's held record is reused (never written); the PUT takes two-sync"
            );
            return Ok(());
        }
        let tlv = Tlv {
            typ: nv_stx_format::record::TLV_DEDUP_FINGERPRINT,
            flags: 0,
            value: state.fingerprinter.tlv_value(&fp),
        };
        // the carrier records ONE fingerprint key version for every record of the body (OBJECT_META dedup section)
        let one_key = state
            .rows
            .fresh
            .iter()
            .all(|(_, f)| f.key_version() == fp.key_version());
        // SEAM-05 INV-IO-01: S6.21 3f(i) condition 1, only an all-miss body keeps its held record as the carrier
        if looked_up && state.all_miss && one_key && state.rows.reused.is_empty() {
            state.held = Some((fp, tlv));
            let back = Payload::Flat(buf);
            if single {
                self.pending.push(back);
            } else {
                self.last = Some(back);
            }
            return Ok(());
        }
        state.all_miss = false;
        self.release_hold(single);
        tracing::debug!(
            looked_up,
            one_key,
            "io.put: a dedup PUT is not all-miss; its held record is written plainly and the PUT takes two-sync"
        );
        let id = ids.record_id()?;
        self.write_fresh(vec![(id, buf, fp, tlv)]).await
    }

    /// S6.21 3f(i): releases this session's one-sync hold (the single record's, or the last record's) once its held
    /// record is reused or written plainly: [`Self::finish_deferred`] then hands nothing over.
    fn release_hold(&mut self, single: bool) {
        if single {
            self.defer = false;
        } else {
            self.defer_last = false;
        }
    }

    /// q79 slice 2: waits for every write still in flight (one parallel wait set), joining their receipts in record
    /// order.
    async fn drain_inflight(&mut self) -> Result<(), NvStxError> {
        let Self {
            stripe, receipts, ..
        } = self;
        let Some(s) = stripe.as_mut() else {
            return Ok(());
        };
        let out: Result<(), NvStxError> = async {
            // every poll steps every job, so the jobs still in flight sync concurrently; receipts join in record order
            while !s.inflight.is_empty() {
                answered_front(&mut s.inflight, true).await;
                let front = s
                    .inflight
                    .pop_front()
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
                receipts.extend(front.receipts()?);
            }
            Ok(())
        }
        .await;
        if out.is_err() {
            s.inflight.clear();
        }
        out
    }

    /// BENCH ARM (A) 1-sync ONLY: [`Self::finish`] for a held record: the [`PutReady`] (no receipt yet) and the
    /// [`DeferredRecord`] that writes it. `None` for the second when the session holds nothing (then this is
    /// [`Self::finish_keeping_lane`]'s ready body).
    ///
    /// # Errors
    /// [`Self::finish`]'s; `ERR_INTERNAL` when a held body is not exactly its one gathered record.
    pub fn finish_deferred(
        mut self,
    ) -> Result<(PutReady, Option<DeferredRecord<'s, St>>), NvStxError> {
        if self.defer_last {
            return self.finish_last();
        }
        if !self.defer {
            return self.finish().map(|r| (r, None));
        }
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let sha256 = self.take_whole_digest();
        let logical_length = self.cutter.finish()?;
        if let Some(bytes) = self.inline.take() {
            // S6.21 (q79): an inline body is published inline (GET reads it from its version, as B4 does), and its
            // bytes are also the held record, which carries only the commit mark and the crash replay's copy (it gets
            // no RecordDirectory row; CP-017's orphan sweep reclaims it once published). q143 = B rule 2: an inline
            // body always has its whole digest
            let (true, true, true, Some(digest)) = (
                self.receipts.is_empty(),
                self.pending.is_empty(),
                u64::try_from(bytes.len()).ok() == Some(logical_length),
                sha256,
            ) else {
                return Err(refuse(err::ERR_INTERNAL));
            };
            let lane = CommitLane {
                store: self.store,
                scope: self.scope,
                profile_context: self.profile_context,
                security_domain: self.security_domain,
                staging_lease: self.staging_lease,
            };
            return Ok((
                PutReady {
                    logical_length,
                    sha256,
                    receipts: Vec::new(),
                    inline: Some(InlineBody {
                        bytes: bytes.clone(),
                        sha256: digest,
                    }),
                    ec: None,
                    copies: None,
                    key_refs: Vec::new(),
                    oldest_lease_deadline_ns: None,
                    dedup: None,
                },
                Some(DeferredRecord {
                    lane,
                    // SEAM-04 INV-PF-05: only a raw body is inline (`begin_object`), so its record is raw
                    representation: RAW,
                    logical_length,
                    payload: bytes,
                    earlier: Vec::new(),
                    chain: None,
                    io: self.write_io,
                    // a dedup body is never inline
                    dedup: None,
                }),
            ));
        }
        // a held record is always one buffer: a shared session buffers a held body as `write` does (`write_shared`)
        let payload = self.pending.pop().map(Payload::into_flat);
        // SEAM-05 INV-IO-01: the one record is still in hand, so no receipt may exist yet
        let (Some(payload), true, true) =
            (payload, self.pending.is_empty(), self.receipts.is_empty())
        else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        if u64::try_from(payload.len()).ok() != Some(logical_length) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // S6.21 3f(i): a dedup session hands over only a held record decided a clean miss (with its fingerprint)
        let (dedup, held_dedup) = held_dedup_of(self.dedup.take())?;
        // S6.21 T1: a compressed session's one record, through its codec (before any carrier write)
        let (representation, record_length, payload) = held_record(self.codec.as_deref(), payload)?;
        Ok((
            PutReady {
                logical_length,
                sha256,
                receipts: Vec::new(),
                inline: None,
                ec: None,
                copies: None,
                key_refs: Vec::new(),
                oldest_lease_deadline_ns: None,
                dedup,
            },
            Some(DeferredRecord {
                lane: CommitLane {
                    store: self.store,
                    scope: self.scope,
                    profile_context: self.profile_context,
                    security_domain: self.security_domain,
                    staging_lease: self.staging_lease,
                },
                representation,
                logical_length: record_length,
                payload,
                earlier: Vec::new(),
                chain: None,
                io: self.write_io,
                dedup: held_dedup,
            }),
        ))
    }
}

/// S6.21 3f(i): a finished session's dedup rows and its held record's fingerprint and TLV. A dedup session whose held
/// record was not decided a clean miss holds nothing to hand over ([`PutSession::decide_held_dedup`] released it), so
/// reaching a handover without one is a wiring fault: `ERR_INTERNAL`, never a carrier without its fingerprint.
#[cfg(feature = "object-meta")]
#[allow(
    clippy::type_complexity,
    reason = "the rows and the held fingerprint, each optional"
)]
fn held_dedup_of(
    state: Option<DedupState<'_>>,
) -> Result<
    (
        Option<super::dedup::DedupRows>,
        Option<(super::dedup::Fingerprint, Tlv)>,
    ),
    NvStxError,
> {
    match state {
        None => Ok((None, None)),
        Some(mut d) => match d.held.take() {
            // SEAM-05 INV-IO-01: S6.21 3f(i) condition 1, only an all-miss body's held record is handed over
            Some(h) if d.all_miss && d.rows.reused.is_empty() => Ok((Some(d.rows), Some(h))),
            _ => Err(refuse(err::ERR_INTERNAL)),
        },
    }
}

#[cfg(feature = "object-meta")]
impl<'s, St: EncodedStore> PutSession<'s, St> {
    /// q79 C2 (design note S6.19-q79-design-chunked; SEAM-05 order (a) along the chain, lane nv-stx's ruling on #2200):
    /// holds a chunked body (a stream-lane PUT of more than one page of records) as a chain. The last record of every
    /// chunk but the final one is a link record: it is written alone, with its `CHUNK_LINK` TLV naming the chunk's
    /// earlier records and the previous link, only once both have receipts. The final record is held, as
    /// [`Self::defer_last_record`] holds a short body's last record, and [`Self::finish_deferred`] hands it over with
    /// the chain's tail ([`DeferredRecord::chain`]). `chunks` are the chunk identities the kernel minted at admit, one
    /// per chunk. A stream lane writes one job at a time, so at most one link record is in flight (the note's bound N
    /// is 1 here). Returns whether it holds: never for a short body, a sealed session, an erasure-coded or
    /// single-record hold, a wrong identity count, or once a byte was received.
    pub fn defer_chained(&mut self, chunks: Vec<ChunkIds>) -> bool {
        #[cfg(feature = "ec-provisional")]
        let coded = self.ec.is_some();
        #[cfg(not(feature = "ec-provisional"))]
        let coded = false;
        let n = chunk_count(self.planned);
        // q79 slice 3 option (a), ruling condition 1: raw carriers only, so a sealed session is never chained either
        if !self.defer
            && !self.defer_last
            && !self.transformed()
            && !coded
            && !self.copied()
            && self.stream.is_some()
            && self.inline.is_none()
            && n >= 2
            && n <= nv_stx_format::object_meta::MAX_CHUNKS as usize
            && chunks.len() == n
            && self.issued() == 0
            && self.pending.is_empty()
            && self.cutter.received() == 0
        {
            self.defer_last = true;
            self.chain = Some(ChainHold {
                ids: chunks,
                prev: None,
            });
            true
        } else {
            false
        }
    }

    /// q79 C2: writes the link record that `cut` (its 1-based record count, a multiple of [`CHUNK_WIDTH`]) completes:
    /// the chunk's other gathered records first, then a wait for every write in flight, then the link alone, with a
    /// `CHUNK_LINK` built from the receipts it waited for.
    async fn write_link(&mut self, cut: usize, ids: &mut impl RecordIds) -> Result<(), NvStxError> {
        let link = self
            .pending
            .pop()
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        if !self.pending.is_empty() {
            self.write_pending(ids).await?;
        }
        self.drain_inflight().await?;
        // write order (a): the chunk's earlier records and the previous link are durable (all have receipts)
        let at = cut.saturating_sub(1);
        let index = cut.checked_div(CHUNK_WIDTH).unwrap_or(0).saturating_sub(1);
        let start = index.saturating_mul(CHUNK_WIDTH);
        let (Some(chain), true, Some(rs)) = (
            self.chain.as_ref(),
            self.receipts.len() == at,
            self.receipts.get(start..at),
        ) else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        // q79 slice 3 option (a): CHUNK_LINK v2 entries, from the receipts just waited for
        let earlier = rs.iter().map(earlier_entry).collect();
        let ChunkIds {
            commit_id,
            manifest_id,
        } = *chain
            .ids
            .get(index)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let value = nv_stx_format::object_meta::ChunkLink {
            chunk_index: u32::try_from(index).map_err(|_| refuse(err::ERR_INTERNAL))?,
            commit_id: *commit_id.as_bytes(),
            manifest_id: *manifest_id.as_bytes(),
            prev: chain.prev.clone(),
            earlier,
        }
        .encode()
        .map_err(|_| refuse(err::ERR_INTERNAL))?;
        let tlv = Tlv {
            typ: nv_stx_format::object_meta::TLV_CHUNK_LINK,
            flags: TLV_CRITICAL | TLV_IN_AAD,
            value,
        };
        let r = self.write_one(link, tlv, ids).await?;
        let prev = earlier_entry(&r);
        self.receipts.push(r);
        if let Some(c) = self.chain.as_mut() {
            c.prev = Some(prev);
        }
        Ok(())
    }

    /// q79 C2: writes one record with `extra` beside its PROFILE_CONTEXT, on this session's stream (through the drives
    /// when striped), and returns its receipt once its own `fdatasync` returned (SEAM-04 INV-PF-11).
    async fn write_one(
        &mut self,
        payload: Payload,
        extra: Tlv,
        ids: &mut impl RecordIds,
    ) -> Result<DurabilityReceipt, NvStxError> {
        let payload = payload.into_flat();
        let record_id = ids.record_id()?;
        let logical_length = u64::try_from(payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let tlvs = vec![self.profile_context.clone(), extra];
        let mut receipts = if let Some(s) = self.stripe.as_mut() {
            let (pool, scope) = s.at(s.batches).ok_or_else(|| refuse(err::ERR_INTERNAL))?;
            let mut job = InFlight::issue(
                s.drives,
                *pool,
                WriteJob {
                    scope: scope.clone(),
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: vec![OwnedRecord {
                        record_id,
                        kind: RecordKind::DataChunk,
                        security_domain: self.security_domain,
                        representation: RAW,
                        logical_length,
                        payload,
                        parts: Vec::new(),
                        tlvs,
                        staging_lease: self.staging_lease,
                    }],
                    stream: self.stream,
                    io: self.write_io,
                },
            );
            s.batches = s.batches.saturating_add(1);
            answered_all(core::slice::from_mut(&mut job)).await;
            job.receipts()?
        } else {
            let records = [RecordWrite {
                record_id,
                kind: RecordKind::DataChunk,
                security_domain: self.security_domain,
                representation: RAW,
                logical_length,
                payload: &payload,
                tlvs: &tlvs,
                staging_lease: self.staging_lease,
            }];
            self.store
                .write_records(
                    &self.scope,
                    WriteBatch {
                        lane: LaneClass::LargeSequential,
                        media: MediaClass::Nvme,
                        records: &records,
                        stream: self.stream,
                        io: self.write_io,
                    },
                )
                .await?
        };
        // SEAM-04 INV-PF-11: exactly one receipt, for this record, or it is not durable
        match (receipts.pop(), receipts.is_empty()) {
            (Some(r), true) if r.record_id == record_id && r.logical_length == logical_length => {
                Ok(r)
            }
            _ => Err(refuse(err::ERR_INTERNAL)),
        }
    }

    /// q79 slice 2: [`Self::finish_deferred`] for a held last record: the [`PutReady`] with every earlier record's
    /// receipt in object order, and the [`DeferredRecord`] that writes the last one.
    fn finish_last(mut self) -> Result<(PutReady, Option<DeferredRecord<'s, St>>), NvStxError> {
        if self.failed {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let sha256 = self.take_whole_digest();
        let logical_length = self.cutter.finish()?;
        // SEAM-05 INV-IO-01: every earlier record has its receipt (none gathered or in flight), the last is in hand
        let in_flight = self.stripe.as_ref().is_some_and(|s| !s.inflight.is_empty());
        let payload = self.last.take().map(Payload::into_flat);
        let (Some(payload), true, false) = (payload, self.pending.is_empty(), in_flight) else {
            return Err(refuse(err::ERR_INTERNAL));
        };
        let earlier = self
            .receipts
            .iter()
            .try_fold(0u64, |n, r| n.checked_add(r.logical_length));
        let total = earlier.and_then(|n| n.checked_add(u64::try_from(payload.len()).ok()?));
        if self.receipts.len().checked_add(1) != Some(self.planned) || total != Some(logical_length)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        // the last record is no entry: the carrier is checked by its CRCs and by the object's digest
        // q79 C2: a chained body's carrier lists only the final chunk's earlier records, and names the chain's tail
        let (chain, start) = match self.chain.take() {
            None => (None, 0),
            Some(c) => {
                let chunks = c.ids.len();
                let start = chunks.saturating_sub(1).saturating_mul(CHUNK_WIDTH);
                let (Some(final_ids), Some(prev), true) =
                    (c.ids.last().copied(), c.prev, start <= self.receipts.len())
                else {
                    return Err(refuse(err::ERR_INTERNAL));
                };
                let chain = HeldChain {
                    chunks: u32::try_from(chunks).map_err(|_| refuse(err::ERR_INTERNAL))?,
                    final_ids,
                    prev,
                };
                (Some(chain), start)
            }
        };
        // q79 slice 3 option (a): the carrier's entries (OBJECT_META v7/v8), each from its record's receipt
        let earlier = self
            .receipts
            .get(start..)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?
            .iter()
            .map(earlier_entry)
            .collect();
        // S6.21 3f(i): a dedup session hands over only a held last record decided a clean miss after every earlier
        // record's
        let (dedup, held_dedup) = held_dedup_of(self.dedup.take())?;
        // S6.21 T1: a compressed session's last record, through its codec as its earlier records were (before any
        // carrier write)
        let (representation, record_length, payload) = held_record(self.codec.as_deref(), payload)?;
        Ok((
            PutReady {
                logical_length,
                sha256,
                receipts: self.receipts,
                inline: None,
                ec: None,
                copies: None,
                key_refs: self.key_refs,
                oldest_lease_deadline_ns: self.oldest_lease_deadline_ns,
                dedup,
            },
            Some(DeferredRecord {
                lane: CommitLane {
                    store: self.store,
                    scope: self.scope,
                    profile_context: self.profile_context,
                    security_domain: self.security_domain,
                    staging_lease: self.staging_lease,
                },
                representation,
                logical_length: record_length,
                payload,
                earlier,
                chain,
                io: self.write_io,
                dedup: held_dedup,
            }),
        ))
    }
}

/// BENCH ARM (A) 1-sync ONLY: a PUT's one record, held past its verdict ([`PutSession::finish_deferred`]).
#[cfg(feature = "object-meta")]
pub struct DeferredRecord<'s, St: EncodedStore> {
    lane: CommitLane<'s, St>,
    /// S6.21 T1: the representation the held record is written under: raw, or (a compressed session) the codec's tag
    /// when it shrank the record and `none` when it did not (SEAM-05 INV-IO-11).
    representation: Representation,
    /// The held record's logical length (its bytes before any compression).
    logical_length: u64,
    /// The held record's stored bytes: its logical bytes, or their compressed form.
    payload: Vec<u8>,
    /// q79 slice 3 option (a): a held last record's earlier records as OBJECT_META v7/v8 entries, in object order, each
    /// from its receipt ([`earlier_entry`]; empty for a single record; a chained body's final chunk only, q79 C2).
    earlier: Vec<MetaEarlierRecord>,
    /// q79 C2: a chained body's tail, for the carrier's OBJECT_META v6 chain section (`None` for v5 and single records).
    chain: Option<HeldChain>,
    /// S6.29 q121 (i), XO 20 Nov 2026: the PUT's data-record write path ([`PutSession::write_io`]), so the held record
    /// is written the way its earlier records were (it was always [`WriteIo::Pool`]: one direct record per gated
    /// object, s627w3).
    io: WriteIo,
    /// S6.21 3f(i): a dedup body's held record's fingerprint and its `DEDUP_FINGERPRINT` TLV (decided a clean miss,
    /// [`PutSession::decide_held_dedup`]); written beside the PROFILE_CONTEXT whether the record carries the
    /// OBJECT_META or not, and joined to the body's fresh rows by [`PutReady::push_deferred_record`]. `None` for every
    /// other held record.
    dedup: Option<(super::dedup::Fingerprint, Tlv)>,
}

/// q79 C2: what a chained body's carrier names besides its final chunk's earlier records (OBJECT_META v6's chain
/// section).
#[cfg(feature = "object-meta")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeldChain {
    /// The body's chunk count (2..=509).
    pub chunks: u32,
    /// The final chunk's identities.
    pub final_ids: ChunkIds,
    /// The last link record (chunk `chunks - 2`'s): its ID, locator, logical length and payload CRC-32C (v8's `prev`).
    pub prev: MetaEarlierRecord,
}

/// q79 C2: a chained body's identities and the last link record written.
#[cfg(feature = "object-meta")]
struct ChainHold {
    ids: Vec<ChunkIds>,
    prev: Option<MetaEarlierRecord>,
}

/// q79 C2: the records of one chunk (a chunk sub-manifest's [`MAX_INLINE_RECORDS`]).
#[cfg(feature = "object-meta")]
const CHUNK_WIDTH: usize = MAX_INLINE_RECORDS as usize;

/// q79 slice 3 option (a) (lane nv-stx's SEAM-05 ruling: the entry binds the record ID, the locator, the logical
/// length and the whole-payload CRC-32C): a durable record as an OBJECT_META v7/v8 or CHUNK_LINK v2 entry, all from its
/// receipt, so no pass over the bytes. `payload_crc32c` is the CRC of the record's WHOLE stored payload (SEAM-04 §3.8,
/// CP-014's lane), never a block's; `logical_length` is the record's logical length (for a compressed record, S6.21 T1,
/// its stored payload is shorter). Only an unkeyed, unsealed, not erasure-coded record, raw or compressed, is ever an
/// entry: the held paths that build these refuse every other plan.
#[cfg(feature = "object-meta")]
#[must_use]
pub fn earlier_entry(r: &DurabilityReceipt) -> MetaEarlierRecord {
    MetaEarlierRecord {
        record_id: *r.record_id.as_bytes(),
        locator: r.locator,
        check: EntryCheck::Crc {
            logical_length: r.logical_length,
            payload_crc32c: r.payload_crc32c,
        },
    }
}

#[cfg(feature = "object-meta")]
impl<St: EncodedStore> core::fmt::Debug for DeferredRecord<'_, St> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("DeferredRecord")
            .field("len", &self.payload.len())
            .finish_non_exhaustive()
    }
}

/// BENCH ARM (A) 1-sync ONLY: a failed [`DeferredRecord::write`].
#[cfg(feature = "object-meta")]
#[derive(Debug)]
pub struct DeferredWriteFailed {
    /// The error.
    pub error: NvStxError,
    /// The store answered the write as done, but its receipts do not name exactly this record: the record, and an
    /// OBJECT_META mark it carries, may be durable.
    pub written: bool,
}

#[cfg(feature = "object-meta")]
impl<St: EncodedStore> DeferredRecord<'_, St> {
    /// q79 slice 3 option (a): the earlier records' OBJECT_META v7/v8 entries, in object order, each from its receipt
    /// (empty for a held single record; a chained body's final chunk only).
    pub fn earlier(&self) -> &[MetaEarlierRecord] {
        &self.earlier
    }

    /// q79 C2: a chained body's tail (`None` unless [`PutSession::defer_chained`] held it).
    pub fn chain(&self) -> Option<&HeldChain> {
        self.chain.as_ref()
    }

    /// S6.21 3f(i): a dedup body's fingerprint key version (every record of it was fingerprinted under it,
    /// [`PutSession::decide_held_dedup`]), for the carrier's OBJECT_META dedup section; `None` for every other held
    /// record.
    pub fn dedup_key_version(&self) -> Option<u64> {
        self.dedup.as_ref().map(|(fp, _)| fp.key_version())
    }

    /// Writes the record, with `meta` (an encoded `ObjectMetaV1` whose carrier is this record) as its critical,
    /// IN_AAD OBJECT_META TLV when `Some` (the early path: the commit mark rides the data's own `fdatasync`), or as a
    /// plain data record when `None` (a fallback to the synchronous publication, which carries no mark). The receipt
    /// comes after the `fdatasync` (INV-PF-11); [`PutReady::push_deferred_receipt`] adds it to the body.
    ///
    /// # Errors
    /// The store's (`written` false); `ERR_INTERNAL` for anything but exactly one receipt naming the record (`written`
    /// true: the store reported it written).
    pub async fn write(
        &self,
        record_id: RecordId,
        meta: Option<Vec<u8>>,
    ) -> Result<DurabilityReceipt, DeferredWriteFailed> {
        let failed = |error, written| DeferredWriteFailed { error, written };
        let mut tlvs = vec![self.lane.profile_context.clone()];
        // S6.21 3f(i): a dedup body's held record is written fresh as every fresh dedup record is, with its non-critical
        // DEDUP_FINGERPRINT (covered by the record's prefix CRC, SEAM-04 §3.8), carrier or not
        if let Some((_, tlv)) = &self.dedup {
            tlvs.push(tlv.clone());
        }
        if let Some(value) = meta {
            tlvs.push(Tlv {
                typ: nv_stx_format::object_meta::TLV_OBJECT_META,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value,
            });
        }
        // S6.21 T1: a compressed session's held record is written as its session encoded it (`held_record`); its
        // OBJECT_META TLV goes in the header exactly as a raw carrier's, never keyed, under the same one fdatasync
        let records = [RecordWrite {
            record_id,
            kind: RecordKind::DataChunk,
            security_domain: self.lane.security_domain,
            representation: self.representation,
            logical_length: self.logical_length,
            payload: &self.payload,
            tlvs: &tlvs,
            staging_lease: self.lane.staging_lease,
        }];
        let mut receipts = self
            .lane
            .store
            .write_records(
                &self.lane.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: None,
                    io: self.io,
                },
            )
            .await
            .map_err(|e| failed(e, false))?;
        // SEAM-04 INV-PF-11: one receipt for the one record, after its fdatasync, under the representation written
        match (receipts.pop(), receipts.is_empty()) {
            (Some(r), true)
                if r.record_id == record_id && r.representation == self.representation =>
            {
                Ok(r)
            }
            _ => Err(failed(refuse(err::ERR_INTERNAL), true)),
        }
    }
}

#[cfg(feature = "object-meta")]
impl PutReady {
    /// BENCH ARM (A) 1-sync ONLY: adds the held record's receipt once [`DeferredRecord::write`] returned it, after the
    /// earlier records' receipts (q79 slice 2: a held last record; none for a held single record).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the body is inline, the receipt is empty, or the earlier receipts' lengths and this one's do
    /// not add up to the body's.
    pub fn push_deferred_receipt(&mut self, r: DurabilityReceipt) -> Result<(), NvStxError> {
        let earlier = self
            .receipts
            .iter()
            .try_fold(0u64, |n, x| n.checked_add(x.logical_length));
        if self.inline.is_some()
            || r.logical_length == 0
            || earlier.and_then(|n| n.checked_add(r.logical_length)) != Some(self.logical_length)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.receipts.push(r);
        Ok(())
    }

    /// [`Self::push_deferred_receipt`] for the receipt `r` of `held`, once [`DeferredRecord::write`] returned it. S6.21
    /// 3f(i): a dedup body's held record also joins the body's fresh rows with its fingerprint, so the publication
    /// self-pins it and writes its directory entry's fingerprint, and the index learns it after the commit.
    ///
    /// # Errors
    /// [`Self::push_deferred_receipt`]'s; `ERR_INTERNAL` for a fingerprinted held record of a body with no dedup rows.
    pub fn push_deferred_record<St: EncodedStore>(
        &mut self,
        held: &DeferredRecord<'_, St>,
        r: DurabilityReceipt,
    ) -> Result<(), NvStxError> {
        if held.dedup.is_some() && self.dedup.is_none() {
            return Err(refuse(err::ERR_INTERNAL));
        }
        let id = r.record_id;
        self.push_deferred_receipt(r)?;
        if let (Some((fp, _)), Some(rows)) = (&held.dedup, self.dedup.as_mut()) {
            rows.fresh.push((id, *fp));
        }
        Ok(())
    }

    /// S6.21 3f(i) crash replay ONLY: a recovered dedup body ([`Self::recovered_records`]) with its `rows`, every record
    /// fresh (an all-miss body: no reuse), one per receipt in object order, each with the fingerprint the replay read
    /// from that record's verified header and the carrier's key version.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for a reuse row, or fresh rows that are not exactly the receipts' records in order.
    pub fn with_recovered_dedup(
        mut self,
        rows: super::dedup::DedupRows,
    ) -> Result<Self, NvStxError> {
        if !rows.reused.is_empty()
            || rows.fresh.len() != self.receipts.len()
            || rows
                .fresh
                .iter()
                .zip(&self.receipts)
                .any(|((id, _), r)| *id != r.record_id)
        {
            return Err(refuse(err::ERR_INTERNAL));
        }
        self.dedup = Some(rows);
        Ok(self)
    }

    /// BENCH ARM (A) crash replay ONLY (`small-put-parity-replay.md` §5): the body of an answered 1-sync PUT rebuilt
    /// from its blocks, with its verdict. `receipt` is the one record's, which CP-014 rebuilt from the verified record
    /// (`XfsStore::scan_object_meta_blocking`); `logical_length` and `sha256` are what the record's OBJECT_META
    /// recorded, the engine's own values at the PUT (INV-IO-19). The PUT's permit check (G12) ran before its answer, so
    /// the verdict names no permit (zero; the publication reads only its commit, length and digest). q143 = B: `sha256`
    /// is `None` for a v9 OBJECT_META whose whole-SHA flag is clear, and the replayed version then records no
    /// `payload_sha256` (never 32 zero bytes).
    ///
    /// # Errors
    /// `ERR_INTERNAL` when the receipt's length is not `logical_length`.
    pub fn recovered(
        commit_id: CommitId,
        logical_length: u64,
        sha256: Option<[u8; 32]>,
        receipt: DurabilityReceipt,
    ) -> Result<(Self, PermitVerdict), NvStxError> {
        Self::recovered_records(commit_id, logical_length, sha256, vec![receipt])
    }

    /// q79 slice 4: [`Self::recovered`] for a body of several records (an OBJECT_META v5 carrier and the earlier records
    /// it lists, each checked against its own digest by the replay), in object order: their lengths must add up to the
    /// body's.
    ///
    /// # Errors
    /// `ERR_INTERNAL` for no receipt, or lengths that do not add up to `logical_length`.
    pub fn recovered_records(
        commit_id: CommitId,
        logical_length: u64,
        sha256: Option<[u8; 32]>,
        receipts: Vec<DurabilityReceipt>,
    ) -> Result<(Self, PermitVerdict), NvStxError> {
        let total = receipts
            .iter()
            .try_fold(0u64, |n, r| n.checked_add(r.logical_length));
        if receipts.is_empty() || total != Some(logical_length) {
            return Err(refuse(err::ERR_INTERNAL));
        }
        Ok((
            Self {
                logical_length,
                sha256,
                receipts,
                inline: None,
                ec: None,
                copies: None,
                // a recovered PUT's records were sealed before the crash; their key_ref is not recovered
                key_refs: Vec::new(),
                // R-S43C1-c: nor their lease; a recovered PUT was acknowledged, so its publication is never guarded
                oldest_lease_deadline_ns: None,
                dedup: None,
            },
            PermitVerdict {
                commit_id,
                permit_id: [0; 16],
                actual_len: logical_length,
                digest: sha256,
                // a recovered client PUT, never a derived publication (WP-D2-05)
                matched: Matched::Recovered,
            },
        ))
    }
}

#[cfg(feature = "object-meta")]
impl<'s, St: EncodedStore> CommitLane<'s, St> {
    /// q87 MP2b: the lane of a record no PUT stream wrote (a one-sync Complete's carrier, whose payload is its pinned
    /// ASSEMBLY root page), on `scope` (a kernel WRITE scope) under `staging_lease`, with the request's PROFILE_CONTEXT
    /// and its bucket's security domain, as [`PutSession`]'s.
    ///
    /// # Errors
    /// The concealed `ERR_CONCEALED_NOT_FOUND` with no bucket; `ERR_UNSUPPORTED` for a bucket that selects a
    /// transform (SEAM-04 INV-PF-05: the carrier is raw); `profile_context`'s errors.
    pub fn for_record(
        store: &'s St,
        scope: StoreScope,
        ctx: &RequestContext,
        staging_lease: StagingLeaseId,
    ) -> Result<Self, NvStxError> {
        let bucket = ctx
            .bucket()
            .ok_or_else(|| refuse(err::ERR_CONCEALED_NOT_FOUND))?;
        // SEAM-04 INV-PF-05: a raw record carries no key TLV, so a bucket that selects any transform is refused
        if !matches!(bucket.deduplication, Selection::None)
            || !matches!(bucket.compression, Selection::None)
            || !matches!(bucket.encryption.mode, EncryptionSummary::None)
        {
            return Err(refuse(err::ERR_UNSUPPORTED));
        }
        Ok(Self {
            store,
            scope,
            profile_context: profile_context(ctx)?,
            security_domain: bucket.encryption.security_domain,
            staging_lease,
        })
    }
}

#[cfg(feature = "object-meta")]
impl<St: EncodedStore> CommitLane<'_, St> {
    /// Writes one empty data record carrying `meta` (an encoded `nv_stx_format::object_meta::ObjectMetaV1`) as its
    /// critical, IN_AAD `OBJECT_META` TLV, and returns its receipt once its `fdatasync` returned (INV-PF-11).
    ///
    /// # Errors
    /// The store's; `ERR_INTERNAL` for anything but exactly one receipt.
    pub async fn write_commit(
        &self,
        record_id: RecordId,
        meta: Vec<u8>,
    ) -> Result<DurabilityReceipt, NvStxError> {
        self.write_payload(record_id, &[], meta).await
    }

    /// [`Self::write_commit`] with `payload` as the record's raw payload (q87 MP2b: a Complete's root page).
    ///
    /// # Errors
    /// As [`Self::write_commit`]; `ERR_INTERNAL` for a payload whose length does not fit `u64`.
    pub async fn write_payload(
        &self,
        record_id: RecordId,
        payload: &[u8],
        meta: Vec<u8>,
    ) -> Result<DurabilityReceipt, NvStxError> {
        let logical_length = u64::try_from(payload.len()).map_err(|_| refuse(err::ERR_INTERNAL))?;
        let tlvs = [
            self.profile_context.clone(),
            Tlv {
                typ: nv_stx_format::object_meta::TLV_OBJECT_META,
                flags: TLV_CRITICAL | TLV_IN_AAD,
                value: meta,
            },
        ];
        let records = [RecordWrite {
            record_id,
            kind: RecordKind::DataChunk,
            security_domain: self.security_domain,
            representation: RAW,
            logical_length,
            payload,
            tlvs: &tlvs,
            staging_lease: self.staging_lease,
        }];
        let mut receipts = self
            .store
            .write_records(
                &self.scope,
                WriteBatch {
                    lane: LaneClass::LargeSequential,
                    media: MediaClass::Nvme,
                    records: &records,
                    stream: None,
                    io: WriteIo::Pool,
                },
            )
            .await?;
        // SEAM-04 INV-PF-11: one receipt for the one record, after its fdatasync, or the commit mark is not durable
        match (receipts.pop(), receipts.is_empty()) {
            (Some(r), true) if r.record_id == record_id => Ok(r),
            _ => Err(refuse(err::ERR_INTERNAL)),
        }
    }
}

#[cfg(test)]
#[path = "put_tests.rs"]
mod tests;
