//! S4.18 T5-1: a namespace export opened, read and closed (SEAM-24 §3.16, §3.3 ExportRecord `0xB0` kind `0x07`; SEAM-03
//! §3.14 `Export` snapshot lease, §3.21 export reads).
//!
//! **Open** ([`TikvAuthority::open_export`]), the shape of the checkpoint ticket's open (`crate::backup_ticket`):
//! 1. Only a self-marked [`ScopePurpose::BackupTicket`] scope whose actor is the request's (`MD_SCOPE_VIOLATION`).
//! 2. An `Export` snapshot lease of the scope's namespace is registered at one fresh timestamp `T` (the live snapshot,
//!    the SEAM-24 owner's ruling Q7(b)), for [`EXPORT_LEASE_TTL`] and never renewed.
//! 3. At `T`, before anything is written: XO R6 as narrowed by S4.18 T5-1b: an export reads unencrypted namespaces
//!    only: a live encrypted or keyed RecordDirectory `0x22` row, or any SupersedingEnvelope `0x26` row, is
//!    `ERR_FEATURE_PLANNED` (nothing written, the lease released) until T5-1c. Unencrypted pool records (replica and
//!    erasure-coded) are allowed: storage reads their payloads through the GET engine.
//! 4. One transaction: a replay of the request's Idempotency `0x0B` key answers the first export (another binding digest
//!    is `ERR_IDEMPOTENCY_KEY_REUSED`); the source Checkpoint `0x04` must be there and of the request's policy
//!    (`ERR_CONCEALED_NOT_FOUND`) and `Accepted` (`ERR_FAILED_PREREQUISITE`); the ExportRecord is inserted `Open`
//!    (insert-if-absent), the caller's audit row emitted (partition 0) and the `0x0B` record written naming the export
//!    (status 202), all in one commit.
//! 5. The lease is kept by a newly opened export and released on every other answer.
//!
//! **Read** ([`export_page`]): one page of the export's logical objects at `T`, under the lease (checked to protect
//! exactly `T` before and after the reads, `MD_LEASE_FENCED` otherwise, as the checkpoint page). It walks the namespace's
//! ObjectHead `0x10` rows (top level and in object groups) in key order, keeps each head whose current entry is an
//! object, and reads that version `0x11` at `T` (the current version only, the SEAM-24 owner's ruling Q2: a versioned
//! bucket's older versions are not exported). A head whose current entry is a delete marker is skipped and counted
//! (`skipped_delete_markers`), never exported. Every row passes the §3.5 owner check (`decode_record`). It answers the
//! bucket's ID and name, the object key, the version's generation and the version body: the caller decodes the payload
//! (an inline one from the body, a pool one through the GET engine at `T`, [`export_snapshot`]); no record byte,
//! RecordId, envelope or key reference leaves here (SEAM-03 §3.21 export read set; SEAM-24 INV-BAK-20).
//!
//! **Size pass** ([`export_oversize`], S4.18 T5-1b, the SEAM-24 owner's ruling Q1 (a) and follow-up (1)): one walk of
//! the same heads at the same `T`, under the same lease checks, counting the current objects over a limit, so storage
//! refuses the whole export before its first package object is written.
//!
//! **Snapshot** ([`export_snapshot`], S4.18 T5-1b, the SEAM-24 owner's design condition (a)/(b)): a raw snapshot at the
//! export's own `T` only, taken from its live, owner-checked ExportRecord and opened only while its lease protects
//! exactly `T` (and, with a broker lease, above the safe point); a fenced or expired lease is `MD_LEASE_FENCED`, never an
//! empty read (TiKV answers EMPTY below its GC safe point).
//!
//! **Close** ([`TikvAuthority::close_export`]): the export's `Open` record moves to `Completed` (digest and counts) or
//! `Failed` (code) by compare-and-set, then its lease is released; a record that is not `Open` is [`ExportClose::NotOpen`]
//! and nothing is written.
//!
//! The export ID is the storage kernel's (SEAM-24 §3.3: "Kernel at export creation"), passed in by the caller.

use core::future::Future;
use std::collections::BTreeMap;
use std::time::Duration;

use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_metadata::authority::{
    CheckpointKey, ExportRecordKey, FAMILY_BUCKET_RECORD, FAMILY_OBJECT_HEAD, GuardedTxn,
    IdempotencyRecordKey, MdError, MetadataAuthority, MetadataScope, NamespaceKey as _,
    ObjectHeadKey, ObjectVersionKey, OutboxEventDraft, OutboxPosition, RecordKey as _, ScanKey,
    TxnOptions,
};
use nv_stx_metadata::key::{FAMILY_OBJECT_GROUP, ScopeHeader, read_header, strinc};
use nv_stx_metadata::records::backup_state::{
    Checkpoint, CheckpointState, ExportRecord, ExportState,
};
use nv_stx_metadata::records::deployment_gc::LeaseKind;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::{EntryKind, ObjectHead, ObjectVersion};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{
    BackupPolicyId, BucketId, CheckpointId, ExportId, InternalGenerationId, MvccLeaseId,
    NamespaceId, TenantId,
};

use crate::authority::{TikvAuthority, decode_record};
use crate::backup_snapshot::{has_encrypted_record, has_superseding_envelope, ticket_ns, walk};
use crate::backup_ticket::{ReaderLeases, release};
use crate::count_versions::{leased_ts, within};
use crate::gc_safepoint::{NamespaceLease, physical_ms};
use crate::head_place::Placement;
use crate::namespace_profile::ProfileIdempotency;
use crate::read_snapshot::SnapshotSource;

/// How long an export's `Export` lease protects `T`; it is never renewed (an export is read within it).
pub const EXPORT_LEASE_TTL: Duration = Duration::from_secs(300);

/// The most objects one [`export_page`] answers.
pub const EXPORT_PAGE_MAX_OBJECTS: u32 = 256;

/// The most key and payload bytes one [`export_page`] answers (a hard bound, as the checkpoint page's).
pub const EXPORT_PAGE_MAX_BYTES: usize = 4 << 20;

/// Registers an export's namespace snapshot lease (`TikvAuthority` through its `BrokerLease`, an in-memory store in unit
/// tests); its release is [`ReaderLeases::release_reader`] (any namespace lease).
pub(crate) trait ExportLeases: ReaderLeases {
    /// An `Export` lease of `(t, n)` at one fresh timestamp, for [`EXPORT_LEASE_TTL`], registered within `deadline`.
    fn register_export(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        deadline: Deadline,
    ) -> impl Future<Output = Result<NamespaceLease, MdError>> + Send;
}

impl ExportLeases for TikvAuthority {
    async fn register_export(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        deadline: Deadline,
    ) -> Result<NamespaceLease, MdError> {
        let gc = self
            .gc_lease()
            .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
        // SEAM-24 INV-BAK-20: the export reads under its own lease kind, inside the source namespace only
        gc.register_namespace(
            self.client(),
            t.as_bytes(),
            n.as_bytes(),
            LeaseKind::Export,
            EXPORT_LEASE_TTL,
            deadline,
        )
        .await
    }
}

/// What one export open asks for.
#[derive(Clone, Copy, Debug)]
pub struct ExportRequest<'a> {
    /// The kernel-minted export ID (`xp`).
    pub export: ExportId,
    /// The source checkpoint (provenance; it must be Accepted).
    pub checkpoint: CheckpointId,
    /// Its policy, whose Destination the package is written to.
    pub policy: BackupPolicyId,
    /// The export root under that Destination's bucket.
    pub export_root: &'a str,
    /// The request's idempotency facts (its actor is the scope's and the record's `requested_by`).
    pub idem: &'a ProfileIdempotency,
}

/// What the caller's audit row of an export open names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ExportFacts {
    pub export: ExportId,
    pub checkpoint: CheckpointId,
    pub seq: u64,
    /// `T`.
    pub snapshot_ts: u64,
}

/// An opened export.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenedExport {
    pub export: ExportId,
    pub checkpoint: CheckpointId,
    pub seq: u64,
    pub barrier_ts: u64,
    /// `T`.
    pub snapshot_ts: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// A replay of a committed open under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// How an export ends.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExportOutcome {
    /// The kernel read the signed manifest back: its digest and the counts.
    Completed {
        manifest_digest: [u8; 32],
        objects: u64,
        bytes: u64,
    },
    /// No package: the SEAM-20 code name.
    Failed { code: String },
}

/// The answer of a close.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExportClose {
    /// The record moved and the lease was released.
    Closed,
    /// The record is not there or not `Open`; nothing was written.
    NotOpen,
}

/// One exported object as read at `T`: its bucket's ID and name, its key, and its current version and that version's
/// generation (the GET engine reads a pool payload by `VersionSelector::Generation` at `T`, never the latest).
#[derive(Clone, Debug, PartialEq)]
pub struct ExportedObject {
    pub bucket: BucketId,
    pub bucket_name: Vec<u8>,
    pub key: Vec<u8>,
    pub generation: InternalGenerationId,
    pub version: ObjectVersion,
}

/// One page of an export's objects.
#[derive(Clone, Debug, PartialEq)]
pub struct ExportPageRows {
    /// `T`.
    pub snapshot_ts: u64,
    pub objects: Vec<ExportedObject>,
    /// Where the next page starts (`after`); `None`: the export is complete.
    pub next: Option<Vec<u8>>,
    /// The heads this page walked whose current entry is a delete marker: skipped, never exported (the SEAM-24 owner's
    /// ruling Q2). A head walked again by the next page (one that did not fit) is counted there, not here.
    pub skipped_delete_markers: u64,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn fenced() -> MdError {
    NvStxError::builder(md::MD_LEASE_FENCED).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b).map_err(|_| malformed(why))
}

impl TikvAuthority {
    /// Opens the export `req.export` of the accepted checkpoint `req.checkpoint` (module docs "Open").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_FEATURE_PLANNED` (XO R6); `ERR_CONCEALED_NOT_FOUND`; `ERR_FAILED_PREREQUISITE`;
    /// `ERR_IDEMPOTENCY_KEY_REUSED`; the audit closure's refusal; `MD_AUTHORITY_UNAVAILABLE` without a broker lease;
    /// `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn open_export<F>(
        &self,
        scope: &MetadataScope,
        req: ExportRequest<'_>,
        audit: F,
    ) -> Result<OpenedExport, MdError>
    where
        F: FnOnce(&ExportFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
    {
        open_export(self, scope, req, audit).await
    }

    /// Closes the open export `export` with `outcome` (module docs "Close").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for an outcome the record refuses; `MD_DEADLINE`; the store's class.
    pub async fn close_export(
        &self,
        scope: &MetadataScope,
        export: ExportId,
        outcome: ExportOutcome,
    ) -> Result<ExportClose, MdError> {
        close_export(self, scope, export, outcome).await
    }

    /// The export record `export` now, in one fresh snapshot ([`export_record`]).
    ///
    /// # Errors
    /// As [`export_record`].
    pub async fn export_record(
        &self,
        scope: &MetadataScope,
        export: ExportId,
    ) -> Result<Option<ExportRecord>, MdError> {
        export_record(self, scope, export).await
    }

    /// One page of the export's objects ([`export_page`]).
    ///
    /// # Errors
    /// As [`export_page`].
    pub async fn export_page(
        &self,
        scope: &MetadataScope,
        export: ExportId,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<ExportPageRows, MdError> {
        export_page(self, scope, export, after, limit, max_bytes).await
    }

    /// (S4.18 T5-1b) The export's current objects over `limit` at its `T` ([`export_oversize`]).
    ///
    /// # Errors
    /// As [`export_oversize`].
    pub async fn export_oversize<F>(
        &self,
        scope: &MetadataScope,
        export: ExportId,
        limit: u64,
        skip: F,
    ) -> Result<u64, MdError>
    where
        F: Fn(&[u8], &[u8]) -> bool + Sync,
    {
        export_oversize(self, scope, export, limit, skip).await
    }

    /// (S4.18 T5-1b) Whether the export's lease still protects its `T` ([`export_leased`]).
    ///
    /// # Errors
    /// As [`export_leased`].
    pub async fn export_leased(
        &self,
        scope: &MetadataScope,
        export: ExportId,
    ) -> Result<u64, MdError> {
        export_leased(self, scope, export).await
    }
}

/// [`TikvAuthority::open_export`] over any store.
pub(crate) async fn open_export<A, F>(
    store: &A,
    scope: &MetadataScope,
    req: ExportRequest<'_>,
    audit: F,
) -> Result<OpenedExport, MdError>
where
    A: MetadataAuthority + SnapshotSource + ExportLeases,
    F: FnOnce(&ExportFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let (t, n) = ticket_ns(scope)?;
    // SEAM-03 INV-MD-02: only the ticket scope, with its own reconcile identity and the request's actor
    if scope.self_marked_commit().is_none() || scope.profile_actor() != Some(&req.idem.actor) {
        return Err(violation());
    }
    within(scope.deadline())?;
    let lease = store.register_export(&t, &n, scope.deadline()).await.inspect_err(|e| {
        tracing::warn!(step = "register_export", code = %e.code(), "cp-019: an export open failed");
    })?;
    let r = opened_under(store, scope, &t, &n, &lease, req, audit).await;
    // SEAM-24 INV-BAK-05: only a newly opened export keeps its lease; every other answer releases it now
    if !matches!(&r, Ok(o) if !o.replayed) {
        release(store, &t, &n, &lease).await;
    }
    r
}

async fn opened_under<A, F>(
    store: &A,
    scope: &MetadataScope,
    t: &TenantId,
    n: &NamespaceId,
    lease: &NamespaceLease,
    req: ExportRequest<'_>,
    audit: F,
) -> Result<OpenedExport, MdError>
where
    A: MetadataAuthority + SnapshotSource,
    F: FnOnce(&ExportFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let at = lease.protected_ts;
    let deadline = scope.deadline();
    let (_, mut snap) = store.raw_snapshot(Some(at)).await?;
    // SEAM-24 INV-BAK-20: (XO R6, narrowed by T5-1b) an export reads unencrypted namespaces only, until T5-1c: any 0x26
    // (a re-wrapped record) or a live encrypted or keyed 0x22 row refuses before any write. Unencrypted pool records,
    // replica and erasure-coded, are read through the GET engine (storage), so the shared probe's stripe refusal (a
    // backup's raw copy has no EC codec) does not apply here
    if has_superseding_envelope(&mut snap, t, n, deadline).await?
        || has_encrypted_record(&mut snap, t, n, deadline).await?
    {
        return Err(code(err::ERR_FEATURE_PLANNED));
    }
    drop(snap);
    let mut txn = store
        .begin(scope, TxnOptions::publication(deadline))
        .await?;
    match stage(&mut txn, scope, at, lease, req, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(o) if !o.replayed => txn.commit(None).await.map(|_| o).inspect_err(|e| {
            tracing::warn!(step = "commit", code = %e.code(), "cp-019: an export open failed");
        }),
        Ok(o) => {
            let _ = txn.rollback().await;
            Ok(o)
        }
        Err(e) => {
            tracing::warn!(step = "stage", code = %e.code(), "cp-019: an export open failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: GuardedTxn, F>(
    txn: &mut T,
    scope: &MetadataScope,
    at: u64,
    lease: &NamespaceLease,
    req: ExportRequest<'_>,
    audit: F,
) -> Result<OpenedExport, MdError>
where
    F: FnOnce(&ExportFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let idem = req.idem;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first export, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    // SEAM-24 INV-BAK-20: the source is this namespace's own checkpoint (another's is not under its key), accepted
    let c = txn
        .get::<Checkpoint>(&CheckpointKey {
            checkpoint: req.checkpoint,
        })
        .await?
        .ok_or_else(|| code(err::ERR_CONCEALED_NOT_FOUND))?
        .record;
    if c.policy_id.as_slice() != req.policy.as_bytes().as_slice() {
        return Err(code(err::ERR_CONCEALED_NOT_FOUND));
    }
    if c.state != CheckpointState::Accepted as i32 {
        return Err(code(err::ERR_FAILED_PREREQUISITE));
    }
    let barrier_ts = c.barrier.as_ref().map_or(0, |b| b.barrier_ts);
    let record = ExportRecord {
        export_id: req.export.as_bytes().to_vec(),
        checkpoint_id: req.checkpoint.as_bytes().to_vec(),
        policy_id: req.policy.as_bytes().to_vec(),
        seq: c.seq,
        barrier_ts,
        snapshot_ts: at,
        snapshot_lease: lease.lease_id.to_vec(),
        expires_at_tso_ms: physical_ms(at)
            .saturating_add(u64::try_from(EXPORT_LEASE_TTL.as_millis()).unwrap_or(u64::MAX)),
        state: ExportState::Open as i32,
        code: String::new(),
        export_root: req.export_root.to_owned(),
        manifest_digest: None,
        objects: None,
        bytes: None,
        requested_by: idem.actor.as_bytes().to_vec(),
    };
    // SEAM-03 INV-MD-12: insert-if-absent (the export ID is the kernel's, fresh per request)
    txn.put_if_revision(&ExportRecordKey { export: req.export }, &record, None)?;
    // SEAM-18 INV-TEL-02: the request's T1 audit row commits with the export or not at all
    let (draft, audit_event_id) = audit(&ExportFacts {
        export: req.export,
        checkpoint: req.checkpoint,
        seq: c.seq,
        snapshot_ts: at,
    })?;
    let pos = txn
        .emit_all(vec![draft])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, naming the export a replay answers (field 12)
    txn.put_if_revision(
        &key,
        &IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 202,
            etag_revision: None,
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(pos.partition),
            audit_commit_order: pos.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.export.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(OpenedExport {
        export: req.export,
        checkpoint: req.checkpoint,
        seq: c.seq,
        barrier_ts,
        snapshot_ts: at,
        audit: pos,
        audit_event_id,
        replayed: false,
    })
}

/// The first open's answer, from its idempotency record and ExportRecord row.
async fn replay<T: GuardedTxn>(
    txn: &mut T,
    r: &IdempotencyRecord,
    idem: &ProfileIdempotency,
) -> Result<OpenedExport, MdError> {
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let export = ExportId::from_bytes(id16(&r.resource_id, "idempotency resource_id")?)
        .map_err(|_| malformed("idempotency resource_id is not an ExportId"))?;
    let partition =
        u16::try_from(r.audit_partition).map_err(|_| malformed("audit partition above u16"))?;
    let e = txn
        .get::<ExportRecord>(&ExportRecordKey { export })
        .await?
        .ok_or_else(|| malformed("idempotency record names an export that is not there"))?
        .record;
    let checkpoint = CheckpointId::from_bytes(id16(&e.checkpoint_id, "export checkpoint_id")?)
        .map_err(|_| malformed("export checkpoint_id is not a CheckpointId"))?;
    Ok(OpenedExport {
        export,
        checkpoint,
        seq: e.seq,
        barrier_ts: e.barrier_ts,
        snapshot_ts: e.snapshot_ts,
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id: id16(&r.audit_event_id, "idempotency audit_event_id")?,
        replayed: true,
    })
}

/// [`TikvAuthority::close_export`] over any store.
pub(crate) async fn close_export<A>(
    store: &A,
    scope: &MetadataScope,
    export: ExportId,
    outcome: ExportOutcome,
) -> Result<ExportClose, MdError>
where
    A: MetadataAuthority + ReaderLeases,
{
    let (t, n) = ticket_ns(scope)?;
    // SEAM-03 INV-MD-02: only the ticket scope, with its own reconcile identity
    if scope.self_marked_commit().is_none() {
        return Err(violation());
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let key = ExportRecordKey { export };
    let staged = async {
        let Some(row) = txn.get_for_update::<ExportRecord>(&key).await? else {
            return Ok(None);
        };
        if row.record.state != ExportState::Open as i32 {
            return Ok(None);
        }
        let mut next = row.record.clone();
        match &outcome {
            ExportOutcome::Completed {
                manifest_digest,
                objects,
                bytes,
            } => {
                next.state = ExportState::Completed as i32;
                next.manifest_digest = Some(manifest_digest.to_vec());
                next.objects = Some(*objects);
                next.bytes = Some(*bytes);
            }
            ExportOutcome::Failed { code } => {
                next.state = ExportState::Failed as i32;
                next.code.clone_from(code);
            }
        }
        // SEAM-03 INV-MD-12: by compare-and-set at the revision read (a concurrent close conflicts)
        txn.put_if_revision(&key, &next, Some(row.revision))?;
        Ok::<_, MdError>(Some(next))
    }
    .await;
    match staged {
        Ok(Some(next)) => {
            txn.commit(None).await?;
            let lease =
                MvccLeaseId::from_bytes(id16(&next.snapshot_lease, "export snapshot_lease")?)
                    .map_err(|_| malformed("export snapshot_lease is not an MvccLeaseId"))?;
            // SEAM-24 INV-BAK-05: the export's lease ends once its outcome is recorded
            let held = NamespaceLease {
                lease_id: *lease.as_bytes(),
                protected_ts: next.snapshot_ts,
            };
            // SEAM-24 INV-BAK-05: (nv-stx5's ask (a), 22 Nov 2026) a failed release is visible: the lease then holds
            // the safe point until its TTL; the Failed or Completed record already fences the export's reads
            if let Err(e) = store.release_reader(&t, &n, &held).await {
                tracing::warn!(
                    export = ?export,
                    lease = ?lease,
                    code = %e.code(),
                    "cp-019: an export's snapshot lease was not released after its close; it expires at its TTL"
                );
            }
            Ok(ExportClose::Closed)
        }
        Ok(None) => {
            let _ = txn.rollback().await;
            Ok(ExportClose::NotOpen)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The export record `export` of the scope's namespace now, in one fresh snapshot (read-only; `None` when absent).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose; `MD_VALUE_MALFORMED` for a row that does not decode; `MD_DEADLINE`; the
/// store's class.
pub(crate) async fn export_record<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
) -> Result<Option<ExportRecord>, MdError> {
    ticket_ns(scope)?;
    within(scope.deadline())?;
    let (_, mut snap) = src.raw_snapshot(None).await?;
    let key = ExportRecordKey { export }.encode(scope)?;
    let Some(v) = crate::lb_adapter::PolicySnapshot::get(&mut snap, key.clone()).await? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: the row decodes under the scope's own key, so its owner is this tenant and namespace
    Ok(Some(decode_record::<ExportRecord>(&key, &v)?.record))
}

/// The open export's `T` and lease, the lease checked to protect exactly `T`.
async fn leased<S: SnapshotSource>(
    src: &S,
    t: &TenantId,
    n: &NamespaceId,
    e: &ExportRecord,
) -> Result<(u64, MvccLeaseId), MdError> {
    if e.state != ExportState::Open as i32 {
        return Err(fenced());
    }
    let lease = MvccLeaseId::from_bytes(id16(&e.snapshot_lease, "export snapshot_lease")?)
        .map_err(|_| malformed("export snapshot_lease is not an MvccLeaseId"))?;
    // SEAM-03 OD-MD-35: the lease still protects T, or nothing read at T is trusted
    if leased_ts(src, t, n, &lease).await? != e.snapshot_ts {
        return Err(fenced());
    }
    Ok((e.snapshot_ts, lease))
}

/// `[H(f), strinc(H(f)))` of family `f` in the scope header `h`.
fn family_range(h: &ScopeHeader, f: u8) -> Result<(Vec<u8>, Vec<u8>), MdError> {
    let lo = h.family(f);
    let hi = strinc(&lo)?;
    Ok((lo, hi))
}

/// The namespace's bucket names at `T`, by bucket ID.
async fn bucket_names<P: crate::lb_adapter::PolicySnapshot>(
    snap: &mut P,
    h: &ScopeHeader,
    deadline: Deadline,
) -> Result<BTreeMap<[u8; 16], Vec<u8>>, MdError> {
    let (lo, hi) = family_range(h, FAMILY_BUCKET_RECORD)?;
    let mut names = BTreeMap::new();
    walk(snap, lo, hi, deadline, |k, v| {
        // SEAM-03 INV-MD-05: every bucket row passes the owner check
        let b = decode_record::<BucketRecord>(k, v)?.record;
        names.insert(id16(&b.bucket_id, "bucket_id")?, b.name);
        Ok(true)
    })
    .await?;
    Ok(names)
}

/// One page of `export`'s logical objects after `after` (module docs "Read").
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose, or an `after` outside the scope's namespace; `MD_LEASE_FENCED` for an
/// export that is not open or a lease that no longer protects `T`, before or after the reads; `ERR_LIMIT_EXCEEDED`
/// for one object past `max_bytes`; `MD_VALUE_MALFORMED` for a row that fails the owner check, names an unknown bucket,
/// or a version that is not the head's object; `MD_DEADLINE`; the store's class.
pub(crate) async fn export_page<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
    after: Option<&[u8]>,
    limit: u32,
    max_bytes: usize,
) -> Result<ExportPageRows, MdError> {
    let (t, n) = ticket_ns(scope)?;
    let deadline = scope.deadline();
    within(deadline)?;
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    // SEAM-03 INV-MD-07: a resume point outside the scope's own namespace is refused before the store is asked
    let resume = match after {
        Some(a) if a.starts_with(h.as_bytes()) && a.len() > h.as_bytes().len() => {
            Some([a, &[0x00]].concat())
        }
        Some(_) => return Err(violation()),
        None => None,
    };
    let limit = usize::try_from(limit.clamp(1, EXPORT_PAGE_MAX_OBJECTS)).unwrap_or(1);
    let max_bytes = max_bytes.clamp(1, EXPORT_PAGE_MAX_BYTES);
    let e = export_record(src, scope, export)
        .await?
        .ok_or_else(fenced)?;
    let (at, lease) = leased(src, &t, &n, &e).await?;
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let names = bucket_names(&mut snap, &h, deadline).await?;
    let ns = NamespaceScope {
        tenant: t,
        namespace: n,
    };
    // the heads live in their objects' groups (0xE7, the head-grouped placement every walk assumes, as the checkpoint
    // snapshot's); each kept head's version is read after the walk
    let mut heads: Vec<(ObjectHeadKey, InternalGenerationId, Vec<u8>)> = Vec::new();
    let (mut bytes, mut next, mut before) = (0usize, None, false);
    // delete markers walked, and of them those before the last kept head (a page that stops before a head that does
    // not fit resumes after the last kept one, so the markers between are walked, and counted, again by the next page)
    let (mut markers, mut markers_kept) = (0u64, 0u64);
    for f in [FAMILY_OBJECT_GROUP] {
        let (lo, hi) = family_range(&h, f)?;
        let start = match &resume {
            Some(r) if r.as_slice() >= hi.as_slice() => continue,
            Some(r) if r.as_slice() > lo.as_slice() => r.clone(),
            _ => lo,
        };
        let stopped = walk(&mut snap, start, hi, deadline, |stored, v| {
            // a grouped head row reads under its logical 0x10 key (a placed snapshot already answers it so)
            let logical = Placement::HEADS_GROUPED.logical_key(stored.to_vec());
            let k = logical.as_slice();
            let (kh, mut tail) = read_header(k)?;
            if kh.record_family != FAMILY_OBJECT_HEAD {
                return Ok(true);
            }
            // SEAM-03 INV-MD-05: every head passes the owner check
            let head = decode_record::<ObjectHead>(k, v)?.record;
            // SEAM-24 INV-BAK-20: (the owner's ruling Q2) a current delete marker is omitted and counted, never exported
            if head.current_kind == EntryKind::DeleteMarker as i32 {
                markers = markers
                    .checked_add(1)
                    .ok_or_else(|| malformed("marker count"))?;
                return Ok(true);
            }
            if head.current_kind != EntryKind::Object as i32 {
                return Ok(true);
            }
            let hk = ObjectHeadKey::decode_tail(&mut tail)?;
            let generation = head_generation(&head)?;
            let size = k
                .len()
                .saturating_add(usize::try_from(head_len(&head)).unwrap_or(usize::MAX));
            // SEAM-03 INV-MD-08: a page never passes `max_bytes` (an object that alone passes it is never sent)
            if bytes.saturating_add(size) > max_bytes {
                if heads.is_empty() {
                    return Err(code(err::ERR_LIMIT_EXCEEDED));
                }
                before = true;
                return Ok(false);
            }
            bytes = bytes.saturating_add(size);
            heads.push((
                hk,
                generation,
                Placement::HEADS_GROUPED.store_key(k.to_vec()),
            ));
            markers_kept = markers;
            Ok(heads.len() < limit)
        })
        .await?;
        if before {
            next = heads.last().map(|(_, _, stored)| stored.clone());
            break;
        }
        if stopped.is_some() {
            next = stopped;
            break;
        }
    }
    let skipped_delete_markers = if before { markers_kept } else { markers };
    let mut objects = Vec::with_capacity(heads.len());
    for (hk, generation, _) in heads {
        within(deadline)?;
        let name = names
            .get(hk.bucket.as_bytes())
            .ok_or_else(|| malformed("an object of a bucket the namespace does not hold"))?;
        let version = version_at(&mut snap, &ns, &hk, generation).await?;
        // SEAM-24 INV-BAK-20: (T5-1b) the current version of any kind of payload, inline or in pool records, null or
        // versioned; storage decodes a pool payload through the GET engine at T, by this generation
        objects.push(ExportedObject {
            bucket: hk.bucket,
            bucket_name: name.clone(),
            key: hk.key.as_bytes().to_vec(),
            generation,
            version,
        });
    }
    // the lease protected T for the whole page: a fence mid-read is MD_LEASE_FENCED, never a short page
    if leased_ts(src, &t, &n, &lease).await? != at {
        return Err(fenced());
    }
    within(deadline)?;
    Ok(ExportPageRows {
        snapshot_ts: at,
        objects,
        next,
        skipped_delete_markers,
    })
}

/// The generation a head's current entry names.
fn head_generation(head: &ObjectHead) -> Result<InternalGenerationId, MdError> {
    InternalGenerationId::from_bytes(id16(&head.current, "head current")?)
        .map_err(|_| malformed("head current is not a generation"))
}

/// The object version `generation` of head `hk` in `snap`, owner-checked, and required to be that object's version.
async fn version_at<P: crate::lb_adapter::PolicySnapshot>(
    snap: &mut P,
    ns: &NamespaceScope,
    hk: &ObjectHeadKey,
    generation: InternalGenerationId,
) -> Result<ObjectVersion, MdError> {
    let vk = ObjectVersionKey {
        bucket: hk.bucket,
        key: hk.key.clone(),
        generation,
    }
    .encode_in(ns)?;
    let raw = crate::lb_adapter::PolicySnapshot::get(snap, vk.clone())
        .await?
        .ok_or_else(|| malformed("a head names a version that is not there"))?;
    let version = decode_record::<ObjectVersion>(&vk, &raw)?.record;
    // the head's current entry is an object, so its version is one, of that generation (never a marker's body)
    if version.kind != EntryKind::Object as i32
        || version.generation.as_slice() != generation.as_bytes()
    {
        return Err(malformed("a head's current version is not its object"));
    }
    Ok(version)
}

/// The bytes a head's object adds to a page: its logical length (the page answers every payload, decoded).
fn head_len(head: &ObjectHead) -> u64 {
    head.summary.as_ref().map_or(0, |s| s.logical_length)
}

/// The open export's `T` and lease from its own record, read under `scope` (its namespace's key only, owner-checked):
/// `MD_LEASE_FENCED` for a record that is absent (another namespace's is never under this key), not `Open`, or whose
/// lease no longer protects exactly `T`.
async fn export_lease<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
) -> Result<(TenantId, NamespaceId, u64, MvccLeaseId), MdError> {
    let (t, n) = ticket_ns(scope)?;
    within(scope.deadline())?;
    // SEAM-24 INV-BAK-20: (design (b)) T and the namespace come only from the export's own live, owner-checked record
    let e = export_record(src, scope, export)
        .await?
        .ok_or_else(fenced)?;
    let (at, lease) = leased(src, &t, &n, &e).await?;
    Ok((t, n, at, lease))
}

/// (S4.18 T5-1b) Whether `export`'s lease still protects exactly its `T` now (storage re-checks it after the payload
/// reads of every page): `T`, or `MD_LEASE_FENCED`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose; `MD_LEASE_FENCED`; `MD_DEADLINE`; the store's class.
pub(crate) async fn export_leased<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
) -> Result<u64, MdError> {
    export_lease(src, scope, export)
        .await
        .map(|(_, _, at, _)| at)
}

/// (S4.18 T5-1b) A raw snapshot at `export`'s own `T` (module docs "Snapshot"): the GET engine reads a pool payload in
/// it, so a version published after the export opened is never seen.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for another purpose; `MD_LEASE_FENCED` for an absent, closed or fenced export (before any
/// pinned read), or a `T` at or below this broker's SafePoint; `MD_DEADLINE`; the store's class.
pub(crate) async fn export_snapshot<S: SnapshotSource>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
) -> Result<(u64, S::Raw), MdError> {
    let (_, _, at, _) = export_lease(src, scope, export).await?;
    // SEAM-03 OD-MD-35: (design (a)) a pinned read at or below the SafePoint answers EMPTY: fenced, never "absent"
    if let Some(gc) = src.gc_lease() {
        gc.check_read_ts(at).map_err(|_| fenced())?;
    }
    let (ts, raw) = src.raw_snapshot(Some(at)).await?;
    if ts != at {
        return Err(fenced());
    }
    Ok((at, raw))
}

/// (S4.18 T5-1b) The current objects of `export` at its `T` whose logical length is over `limit` (module docs "Size
/// pass"), counted; an object `skip` names by its bucket name and key (storage's destination repository and package
/// keys, never exported) is not counted. Delete markers are not objects.
///
/// # Errors
/// As [`export_page`]: `MD_SCOPE_VIOLATION`; `MD_LEASE_FENCED` before or after the walk; `MD_VALUE_MALFORMED`;
/// `MD_DEADLINE`; the store's class.
pub(crate) async fn export_oversize<S, F>(
    src: &S,
    scope: &MetadataScope,
    export: ExportId,
    limit: u64,
    skip: F,
) -> Result<u64, MdError>
where
    S: SnapshotSource,
    F: Fn(&[u8], &[u8]) -> bool + Sync,
{
    let (t, n, at, lease) = export_lease(src, scope, export).await?;
    let deadline = scope.deadline();
    let h = ScopeHeader::namespace(t.as_bytes(), n.as_bytes())?;
    // SEAM-24 INV-BAK-20: (the owner's follow-up (1)) the same snapshot the pages read: the export's T, under its lease
    let (_, mut snap) = src.raw_snapshot(Some(at)).await?;
    let names = bucket_names(&mut snap, &h, deadline).await?;
    let mut over = 0u64;
    let (lo, hi) = family_range(&h, FAMILY_OBJECT_GROUP)?;
    walk(&mut snap, lo, hi, deadline, |stored, v| {
        let logical = Placement::HEADS_GROUPED.logical_key(stored.to_vec());
        let k = logical.as_slice();
        let (kh, mut tail) = read_header(k)?;
        if kh.record_family != FAMILY_OBJECT_HEAD {
            return Ok(true);
        }
        // SEAM-03 INV-MD-05: every head passes the owner check
        let head = decode_record::<ObjectHead>(k, v)?.record;
        if head.current_kind != EntryKind::Object as i32 {
            return Ok(true);
        }
        let hk = ObjectHeadKey::decode_tail(&mut tail)?;
        let name = names
            .get(hk.bucket.as_bytes())
            .ok_or_else(|| malformed("an object of a bucket the namespace does not hold"))?;
        if skip(name, hk.key.as_bytes()) {
            return Ok(true);
        }
        // the head's summary is its current version's (the §3.6 codec refuses a head with a current and no summary);
        // the page re-checks each version's own length (storage's defence in depth)
        if head_len(&head) > limit {
            over = over
                .checked_add(1)
                .ok_or_else(|| malformed("oversize count"))?;
        }
        Ok(true)
    })
    .await?;
    // the count is of T only while the lease protected it for the whole walk
    if leased_ts(src, &t, &n, &lease).await? != at {
        return Err(fenced());
    }
    within(deadline)?;
    Ok(over)
}
