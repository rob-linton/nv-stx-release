//! S6.27 (multi-drive striping within one node; the per-drive submission workers of SEAM-04 OD-PF-05, made per
//! device): what the write path hands a node's drives.
//!
//! CP-014's `EncodedStore::write_records` is an `async fn` that runs its `pwritev` and lane `fdatasync` inline, with no
//! await point, so N of its futures joined on one task run one after another. A striped write therefore goes to a
//! [`DriveIo`], whose implementation (storage's `drives::DriveSet`) runs each pool's batch on that pool's own OS threads,
//! so the batches of one PUT sync on different drives at the same time.
//!
//! A job **owns** its payloads ([`OwnedRecord::payload`]): a borrowed buffer cannot cross to a worker thread from a
//! future that may be dropped while the worker still reads it. The payloads come back with the result
//! ([`WriteDone::payloads`]), unchanged and uncopied, for the caller to reuse.

use core::future::Future;
use core::pin::Pin;

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_encoded_store::store::{PfError, Representation, StoreScope, WriteIo};
use nv_stx_format::desc::MediaClass;
use nv_stx_format::record::{RecordKind, Tlv};
use nv_stx_format::segment::LaneClass;
use nv_stx_types::id::{RecordId, SecurityDomainId, StagingLeaseId};

/// A pool's identity: `POOL.desc`'s `pool_id`, the bytes every kind-1 locator carries (SEAM-04 §3.14).
pub type DriveId = [u8; 16];

/// One record of a [`WriteJob`]: `RecordWrite`'s fields, with the payload and TLVs owned.
#[derive(Clone, Debug)]
pub struct OwnedRecord {
    pub record_id: RecordId,
    pub kind: RecordKind,
    pub security_domain: SecurityDomainId,
    pub representation: Representation,
    pub logical_length: u64,
    pub payload: Vec<u8>,
    /// S6.27 (the PUT copy-cut): when not empty, the record's stored bytes are these parts in order (the received
    /// windows, owned by reference count, never copied) and `payload` is empty; the worker writes them through
    /// `EncodedStore::write_records_gathered`.
    pub parts: Vec<bytes::Bytes>,
    pub tlvs: Vec<Tlv>,
    pub staging_lease: StagingLeaseId,
}

/// One `write_records` batch for one pool: the pool's scope (its allocation is on that pool, SEAM-04 §3.6) and the
/// batch's fields, owned.
#[derive(Clone, Debug)]
pub struct WriteJob {
    pub scope: StoreScope,
    pub lane: LaneClass,
    pub media: MediaClass,
    pub records: Vec<OwnedRecord>,
    pub stream: Option<StagingLeaseId>,
    /// S6.29 q121: the batch's write path (`WriteBatch::io`); a job is one PUT's records, so one hint.
    pub io: WriteIo,
}

/// A [`WriteJob`]'s outcome and its payloads, handed back in job order.
#[derive(Debug)]
pub struct WriteDone {
    /// One receipt per record, in order, each after the `fdatasync` that covers it (SEAM-04 INV-PF-11), or the
    /// refusal. The caller still checks count and order.
    pub receipts: Result<Vec<DurabilityReceipt>, PfError>,
    /// The job's payloads, in record order: the same buffers it was given (never copied).
    pub payloads: Vec<Vec<u8>>,
}

/// A node's data drives, one pool each.
pub trait DriveIo: Send + Sync + 'static {
    /// The open pools, in a fixed order (a stripe's index `k mod N` names `pools()[k mod N]`).
    fn pools(&self) -> &[DriveId];

    /// Writes `job` on `pool`'s own workers. Refused, with the payloads handed back and no I/O, when `pool` is not
    /// open on this node (`PF_POOL_UNAVAILABLE`) or the node has stopped accepting writes after a drive failed
    /// (`PF_POOL_READ_ONLY`; S6.27 R2).
    fn write(&self, pool: DriveId, job: WriteJob) -> impl Future<Output = WriteDone> + Send;
}

/// A [`DynDriveIo::write_job`] future: [`DriveIo::write`]'s, boxed.
pub type DriveFuture<'a> = Pin<Box<dyn Future<Output = WriteDone> + Send + 'a>>;

/// [`DriveIo`] made dyn-compatible (its `write` returns `impl Future`), so a striped PUT holds `&dyn DynDriveIo` and
/// `PutSession` keeps its one store parameter. Every [`DriveIo`] is one.
pub trait DynDriveIo: Send + Sync {
    /// [`DriveIo::pools`].
    fn pool_ids(&self) -> &[DriveId];

    /// [`DriveIo::write`], boxed. As there, the job is enqueued on `pool`'s workers when the future is first polled
    /// and runs whether or not the future is polled again; its answer waits in the future.
    fn write_job(&self, pool: DriveId, job: WriteJob) -> DriveFuture<'_>;

    /// (S4.32 S5 part 3) Whether a job on `pool` is written where its TARGET chooses (a peer storage node staging the
    /// records into its own current allocation, SEAM-08's target-chosen marker): its receipts then name the target's
    /// pool and allocation, never `pool` and the job's scope, and are held to one location for the whole job instead.
    /// `false` (the default, every local drive): the receipts must name `pool` and the job's allocation.
    fn target_chosen(&self, pool: DriveId) -> bool {
        let _ = pool;
        false
    }
}

impl<T: DriveIo> DynDriveIo for T {
    fn pool_ids(&self) -> &[DriveId] {
        DriveIo::pools(self)
    }

    fn write_job(&self, pool: DriveId, job: WriteJob) -> DriveFuture<'_> {
        Box::pin(DriveIo::write(self, pool, job))
    }
}
