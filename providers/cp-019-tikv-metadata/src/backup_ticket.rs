//! S4.18 T2-1b: a namespace's checkpoint ticket, opened and abandoned (SEAM-24 §3.7.2, §3.3; SEAM-03 §3.14).
//!
//! **Open** ([`TikvAuthority::open_backup_ticket`]):
//! 1. Only a self-marked [`ScopePurpose::BackupTicket`] scope whose actor is the request's (`MD_SCOPE_VIOLATION`).
//! 2. A `BackupReader` snapshot lease of the scope's namespace is registered at one fresh timestamp `T`, for
//!    [`TICKET_LEASE_TTL`] and never renewed (`BrokerLease::register_namespace`).
//! 3. At `T`, before anything is written: XO R6 as narrowed by S4.18 T2-1e-2b (`backup_snapshot::probe`). A live
//!    striped RecordDirectory `0x22` row or any SupersedingEnvelope `0x26` row is `ERR_FEATURE_PLANNED`; nothing is
//!    written and the lease is released. Encrypted and keyed `0x22` rows, `0xC0` and `0xC1` rows open. Then the barrier:
//!    each outbox partition's last committed order at `T` (`backup_snapshot::barrier_at`).
//! 4. One transaction: a replay of the request's Idempotency `0x0B` key answers the first ticket (another binding
//!    digest is `ERR_IDEMPOTENCY_KEY_REUSED`); the policy must be there (`ERR_CONCEALED_NOT_FOUND`; a v1 policy row
//!    is always `Active` and unencrypted, its record rule); the BackupState `0xB0` kind `0x03` is read
//!    for update, and an open ticket answers [`TicketOpen::Busy`] (`BAK_CHECKPOINT_OPEN`, rendered by the caller).
//!    Otherwise the ticket (seq = accepted + 1, `Full`, the barrier, the lease, the builder fence as stored) is put
//!    by compare-and-set, the Checkpoint `0x04` row inserted `Open`, the caller's audit row emitted (partition 0) and
//!    the `0x0B` record written naming the checkpoint (status 202), all in one commit.
//! 5. The lease is kept by an opened ticket (it is the ticket's snapshot) and released on every other answer.
//!
//! The ticket IDs (`ck`, `bt`) are the storage kernel's (`nv_stx_kernel::protection::recovery::mint_ticket_ids`),
//! passed in by the caller; CP-019 never chooses one.
//!
//! **Abandon** ([`TikvAuthority::abandon_backup_ticket`]): the open ticket of the caller's checkpoint is cleared by
//! compare-and-set, its Checkpoint row moves `Open` → `Abandoned` with a code, and the caller's audit row
//! (`bak.checkpoint.abandoned`) is emitted, in one commit; then the lease is released. [`AbandonCause::Expired`]
//! needs the ticket's lease to be over (its `expires_at_tso_ms` reached at the transaction's start, or its lease row
//! no longer protecting `T`), else [`TicketClose::StillLeased`]; a ticket that is not open is [`TicketClose::NotOpen`].
//! Nothing is written for either.

use core::future::Future;
use std::time::Duration;

use nv_stx_errors::{Deadline, NvStxError, err, md};
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, CheckpointKey, GuardedTxn, IdempotencyRecordKey, MdError,
    MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS, OutboxEventDraft, OutboxPosition,
    TxnOptions,
};
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::backup_state::{
    BackupState, BarrierBody, Checkpoint, CheckpointState, ENCRYPTION_NONE, KIND_FULL, TicketBody,
};
use nv_stx_metadata::records::deployment_gc::LeaseKind;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_types::id::{BackupAttemptId, BackupPolicyId, CheckpointId, NamespaceId, TenantId};

use crate::authority::TikvAuthority;
use crate::backup_snapshot::{barrier_at, probe, ticket_ns};
use crate::count_versions::{leased_ts, within};
use crate::gc_safepoint::{NamespaceLease, physical_ms};
use crate::namespace_profile::ProfileIdempotency;
use crate::read_snapshot::SnapshotSource;

/// How long a ticket's `BackupReader` lease protects `T`; it is never renewed (SEAM-03 owner ruling, T2 plan).
pub const TICKET_LEASE_TTL: Duration = Duration::from_secs(60);

/// The code an expired ticket's Checkpoint row records (SEAM-24 §6.1 `BAK_SNAPSHOT_FENCED`).
pub const CODE_SNAPSHOT_FENCED: &str = "BAK_SNAPSHOT_FENCED";

/// The attempt ordinal the T2-1 audit rows carry: each open mints a fresh checkpoint, so a checkpoint has exactly one.
pub const T21_ATTEMPT: u32 = 1;

/// Registers and releases a ticket's namespace snapshot lease: `TikvAuthority` through its `BrokerLease`, an
/// in-memory store in unit tests.
pub(crate) trait ReaderLeases: Send + Sync {
    /// A `BackupReader` lease of `(t, n)` at one fresh timestamp, for [`TICKET_LEASE_TTL`], registered within
    /// `deadline`.
    fn register_reader(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        deadline: Deadline,
    ) -> impl Future<Output = Result<NamespaceLease, MdError>> + Send;
    /// Ends `lease` (a lease already gone is done).
    fn release_reader(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        lease: &NamespaceLease,
    ) -> impl Future<Output = Result<(), MdError>> + Send;
}

impl ReaderLeases for TikvAuthority {
    async fn register_reader(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        deadline: Deadline,
    ) -> Result<NamespaceLease, MdError> {
        let gc = self
            .gc_lease()
            .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
        gc.register_namespace(
            self.client(),
            t.as_bytes(),
            n.as_bytes(),
            LeaseKind::BackupReader,
            TICKET_LEASE_TTL,
            deadline,
        )
        .await
    }

    async fn release_reader(
        &self,
        t: &TenantId,
        n: &NamespaceId,
        lease: &NamespaceLease,
    ) -> Result<(), MdError> {
        let gc = self
            .gc_lease()
            .ok_or_else(|| NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build())?;
        gc.release_namespace(self.client(), t.as_bytes(), n.as_bytes(), lease)
            .await
    }
}

/// What one open asks for.
#[derive(Clone, Copy, Debug)]
pub struct TicketRequest<'a> {
    /// The policy whose next checkpoint opens.
    pub policy: BackupPolicyId,
    /// The kernel-minted checkpoint ID (`ck`).
    pub checkpoint: CheckpointId,
    /// The kernel-minted attempt ID (`bt`).
    pub attempt: BackupAttemptId,
    /// The request's idempotency facts (its actor is the scope's).
    pub idem: &'a ProfileIdempotency,
}

/// What the caller's audit row of an open names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenFacts {
    pub checkpoint: CheckpointId,
    pub seq: u64,
    pub barrier_ts: u64,
}

/// The caller's audit row of one open (partition 0) and its 16-byte SEAM-18 event ID. A refusal commits nothing.
pub trait TicketAudit:
    FnOnce(&OpenFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send
{
}
impl<F: FnOnce(&OpenFacts) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send> TicketAudit
    for F
{
}

/// An opened ticket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenedTicket {
    pub checkpoint: CheckpointId,
    pub attempt: BackupAttemptId,
    pub seq: u64,
    /// `T`.
    pub barrier_ts: u64,
    /// The audit row's outbox position.
    pub audit: OutboxPosition,
    pub audit_event_id: [u8; 16],
    /// A replay of a committed open under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// The answer of an open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketOpen {
    Opened(OpenedTicket),
    /// Another ticket of the policy is open (`BAK_CHECKPOINT_OPEN`); nothing was written.
    Busy {
        open: CheckpointId,
    },
}

/// Why a ticket is abandoned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AbandonCause {
    /// CP-005's `AbandonCheckpoint`, with its SEAM-20 code.
    Requested { code: String },
    /// The ticket's lease is over ([`CODE_SNAPSHOT_FENCED`]).
    Expired,
}

/// What the caller's `bak.checkpoint.abandoned` row names (SEAM-18 R35 fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClosedFacts {
    pub checkpoint: CheckpointId,
    pub policy: BackupPolicyId,
    pub seq: u64,
    pub attempt: u32,
    pub code: String,
}

/// The answer of an abandon.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TicketClose {
    Abandoned {
        audit: OutboxPosition,
    },
    /// The checkpoint's ticket is not the policy's open one; nothing was written.
    NotOpen,
    /// An `Expired` abandon of a ticket whose lease still protects it; nothing was written.
    StillLeased,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b).map_err(|_| malformed(why))
}

/// Releases `lease`, logging a failure: the row expires after [`TICKET_LEASE_TTL`] and is swept.
pub(crate) async fn release<A: ReaderLeases>(
    a: &A,
    t: &TenantId,
    n: &NamespaceId,
    lease: &NamespaceLease,
) {
    if let Err(e) = a.release_reader(t, n, lease).await {
        tracing::warn!(code = %e.code(), "cp-019: a backup ticket's lease was not released; it expires");
    }
}

impl TikvAuthority {
    /// Opens `req.policy`'s next checkpoint ticket (module docs "Open").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_FEATURE_PLANNED` (XO R6, or an encrypted policy); `ERR_CONCEALED_NOT_FOUND`;
    /// `ERR_IDEMPOTENCY_KEY_REUSED`; the audit closure's refusal; `MD_AUTHORITY_UNAVAILABLE` without a broker lease;
    /// `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn open_backup_ticket<F: TicketAudit>(
        &self,
        scope: &MetadataScope,
        req: TicketRequest<'_>,
        audit: F,
    ) -> Result<TicketOpen, MdError> {
        open(self, scope, req, audit).await
    }

    /// Abandons `checkpoint`'s open ticket of `policy` (module docs "Abandon").
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `MD_VALUE_MALFORMED` for a code the Checkpoint record refuses; the audit closure's
    /// refusal; `MD_DEADLINE`; the store's class. Nothing is written on any of them.
    pub async fn abandon_backup_ticket<F>(
        &self,
        scope: &MetadataScope,
        policy: BackupPolicyId,
        checkpoint: CheckpointId,
        cause: AbandonCause,
        audit: F,
    ) -> Result<TicketClose, MdError>
    where
        F: FnOnce(&ClosedFacts) -> Result<OutboxEventDraft, MdError> + Send,
    {
        abandon(self, scope, policy, checkpoint, cause, audit).await
    }
}

/// [`TikvAuthority::open_backup_ticket`] over any store.
pub(crate) async fn open<A, F>(
    store: &A,
    scope: &MetadataScope,
    req: TicketRequest<'_>,
    audit: F,
) -> Result<TicketOpen, MdError>
where
    A: MetadataAuthority + SnapshotSource + ReaderLeases,
    F: TicketAudit,
{
    let (t, n) = ticket_ns(scope)?;
    // SEAM-03 INV-MD-02: only the ticket scope, with its own reconcile identity and the request's actor
    if scope.self_marked_commit().is_none() || scope.profile_actor() != Some(&req.idem.actor) {
        return Err(violation());
    }
    within(scope.deadline())?;
    let lease = store.register_reader(&t, &n, scope.deadline()).await.inspect_err(|e| {
        tracing::warn!(step = "register_reader", code = %e.code(), err = ?e, "cp-019: a backup ticket open failed");
    })?;
    let r = opened_under(store, scope, &t, &n, &lease, req, audit).await;
    // SEAM-24 INV-BAK-05: only a newly opened ticket keeps its lease; every other answer releases it now
    if !matches!(r, Ok(TicketOpen::Opened(o)) if !o.replayed) {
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
    req: TicketRequest<'_>,
    audit: F,
) -> Result<TicketOpen, MdError>
where
    A: MetadataAuthority + SnapshotSource,
    F: TicketAudit,
{
    let at = lease.protected_ts;
    let deadline = scope.deadline();
    let (_, mut snap) = store.raw_snapshot(Some(at)).await?;
    // SEAM-24 INV-BAK-28: (XO R6, narrowed by T2-1e-2b) a striped record or any 0x26 is refused before any write
    let p = probe(&mut snap, t, n, deadline).await?;
    if p.planned {
        return Err(NvStxError::builder(err::ERR_FEATURE_PLANNED).build());
    }
    let barrier = barrier_at(&mut snap, t, n, at, deadline).await?;
    drop(snap);
    let ticket = TicketBody {
        attempt: req.attempt.as_bytes().to_vec(),
        checkpoint_id: req.checkpoint.as_bytes().to_vec(),
        barrier: Some(BarrierBody {
            barrier_ts: at,
            partitions: u32::from(OUTBOX_PARTITIONS),
            last_order: barrier.last_order,
        }),
        snapshot_lease: lease.lease_id.to_vec(),
        encryption: ENCRYPTION_NONE,
        expires_at_tso_ms: physical_ms(at)
            .saturating_add(u64::try_from(TICKET_LEASE_TTL.as_millis()).unwrap_or(u64::MAX)),
        profile_version: p.profile_version,
        ..TicketBody::default()
    };
    let mut txn = store
        .begin(scope, TxnOptions::publication(deadline))
        .await?;
    match stage(&mut txn, scope, ticket, req, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(TicketOpen::Opened(o)) if !o.replayed => txn
            .commit(None)
            .await
            .map(|_| TicketOpen::Opened(o))
            .inspect_err(|e| {
                tracing::warn!(step = "commit", code = %e.code(), err = ?e, "cp-019: a backup ticket open failed");
            }),
        Ok(o) => {
            let _ = txn.rollback().await;
            Ok(o)
        }
        Err(e) => {
            tracing::warn!(step = "stage", code = %e.code(), err = ?e, "cp-019: a backup ticket open failed");
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: GuardedTxn, F: TicketAudit>(
    txn: &mut T,
    scope: &MetadataScope,
    mut ticket: TicketBody,
    req: TicketRequest<'_>,
    audit: F,
) -> Result<TicketOpen, MdError> {
    let idem = req.idem;
    let key = IdempotencyRecordKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first ticket, or refuses a changed request
    if let Some(prior) = txn.get::<IdempotencyRecord>(&key).await? {
        return replay(txn, &prior.record, idem).await;
    }
    let Some(policy) = txn
        .get::<BackupPolicy>(&BackupPolicyKey { policy: req.policy })
        .await?
    else {
        return Err(NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build());
    };
    // SEAM-24 INV-BAK-28: (XO R6 (i)) a v1 BackupPolicy decodes only `Active` and unencrypted (its record rule), so
    // a paused or encrypted policy never reaches here; `BAK_POLICY_PAUSED` arrives with the Paused state
    let policy = policy.record;
    let sk = BackupStateKey { policy: req.policy };
    let (state, rev) = match txn.get_for_update::<BackupState>(&sk).await? {
        Some(v) => (v.record, Some(v.revision)),
        None => (
            BackupState {
                policy_id: req.policy.as_bytes().to_vec(),
                ..BackupState::default()
            },
            None,
        ),
    };
    // SEAM-24 INV-BAK-03: one open ticket per policy; a second open writes nothing
    if let Some(open) = &state.open {
        let ck = CheckpointId::from_bytes(id16(&open.checkpoint_id, "open checkpoint_id")?)
            .map_err(|_| malformed("open checkpoint_id is not a CheckpointId"))?;
        return Ok(TicketOpen::Busy { open: ck });
    }
    let seq = state
        .accepted
        .as_ref()
        .map_or(Some(1), |a| a.seq.checked_add(1))
        .ok_or_else(|| malformed("checkpoint seq exhausted"))?;
    ticket.policy_generation = policy.generation;
    ticket.repository_id = policy.repository_id.clone();
    ticket.seq = seq;
    ticket.kind = KIND_FULL;
    ticket.base_seq = seq;
    ticket.prev = state.accepted.clone();
    ticket.builder_fence = state.builder_fence;
    let barrier = ticket.barrier.clone();
    let barrier_ts = barrier.as_ref().map_or(0, |b| b.barrier_ts);
    let next = BackupState {
        open: Some(ticket),
        ..state
    };
    // SEAM-03 INV-MD-12: the state by compare-and-set (a concurrent open conflicts), the Checkpoint insert-if-absent
    txn.put_if_revision(&sk, &next, rev)?;
    txn.put_if_revision(
        &CheckpointKey {
            checkpoint: req.checkpoint,
        },
        &Checkpoint {
            checkpoint_id: req.checkpoint.as_bytes().to_vec(),
            attempt: req.attempt.as_bytes().to_vec(),
            policy_id: req.policy.as_bytes().to_vec(),
            seq,
            kind: KIND_FULL,
            base_seq: seq,
            barrier,
            manifest_digest: None,
            state: CheckpointState::Open as i32,
            code: String::new(),
            bytes: None,
            accepted_commit_ts: None,
        },
        None,
    )?;
    // SEAM-18 INV-TEL-02: the request's T1 audit row commits with the ticket or not at all
    let (draft, audit_event_id) = audit(&OpenFacts {
        checkpoint: req.checkpoint,
        seq,
        barrier_ts,
    })?;
    let at = txn
        .emit_all(vec![draft])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let commit = scope.self_marked_commit().ok_or_else(violation)?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, naming the checkpoint a replay answers (field 12)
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
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.checkpoint.as_bytes().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok(TicketOpen::Opened(OpenedTicket {
        checkpoint: req.checkpoint,
        attempt: req.attempt,
        seq,
        barrier_ts,
        audit: at,
        audit_event_id,
        replayed: false,
    }))
}

/// The first open's answer, from its idempotency record and Checkpoint row.
async fn replay<T: GuardedTxn>(
    txn: &mut T,
    r: &IdempotencyRecord,
    idem: &ProfileIdempotency,
) -> Result<TicketOpen, MdError> {
    if r.binding_digest.as_slice() != idem.binding_digest {
        return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
    }
    let checkpoint = CheckpointId::from_bytes(id16(&r.resource_id, "idempotency resource_id")?)
        .map_err(|_| malformed("idempotency resource_id is not a CheckpointId"))?;
    let partition =
        u16::try_from(r.audit_partition).map_err(|_| malformed("audit partition above u16"))?;
    let c = txn
        .get::<Checkpoint>(&CheckpointKey { checkpoint })
        .await?
        .ok_or_else(|| malformed("idempotency record names a checkpoint that is not there"))?
        .record;
    let attempt = BackupAttemptId::from_bytes(id16(&c.attempt, "checkpoint attempt")?)
        .map_err(|_| malformed("checkpoint attempt is not a BackupAttemptId"))?;
    Ok(TicketOpen::Opened(OpenedTicket {
        checkpoint,
        attempt,
        seq: c.seq,
        barrier_ts: c.barrier.as_ref().map_or(0, |b| b.barrier_ts),
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id: id16(&r.audit_event_id, "idempotency audit_event_id")?,
        replayed: true,
    }))
}

/// [`TikvAuthority::abandon_backup_ticket`] over any store.
pub(crate) async fn abandon<A, F>(
    store: &A,
    scope: &MetadataScope,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
    cause: AbandonCause,
    audit: F,
) -> Result<TicketClose, MdError>
where
    A: MetadataAuthority + SnapshotSource + ReaderLeases,
    F: FnOnce(&ClosedFacts) -> Result<OutboxEventDraft, MdError> + Send,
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
    let staged = stage_abandon(store, &mut txn, &t, &n, policy, checkpoint, cause, audit).await;
    match staged {
        Ok(Closing::Written { audit, lease }) => {
            txn.commit(None).await?;
            // SEAM-24 INV-BAK-05: (AbandonCheckpoint) the lease is released once Abandoned is recorded
            release(store, &t, &n, &lease).await;
            Ok(TicketClose::Abandoned { audit })
        }
        Ok(Closing::Nothing(close)) => {
            let _ = txn.rollback().await;
            Ok(close)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// What an abandon's transaction did.
enum Closing {
    /// The writes are staged; the lease is released after the commit.
    Written {
        audit: OutboxPosition,
        lease: NamespaceLease,
    },
    /// Nothing is written.
    Nothing(TicketClose),
}

#[allow(clippy::too_many_arguments)]
async fn stage_abandon<A, T, F>(
    store: &A,
    txn: &mut T,
    t: &TenantId,
    n: &NamespaceId,
    policy: BackupPolicyId,
    checkpoint: CheckpointId,
    cause: AbandonCause,
    audit: F,
) -> Result<Closing, MdError>
where
    A: SnapshotSource,
    T: GuardedTxn,
    F: FnOnce(&ClosedFacts) -> Result<OutboxEventDraft, MdError> + Send,
{
    let sk = BackupStateKey { policy };
    let Some(v) = txn.get_for_update::<BackupState>(&sk).await? else {
        return Ok(Closing::Nothing(TicketClose::NotOpen));
    };
    let (mut state, rev) = (v.record, v.revision);
    // SEAM-24 INV-BAK-03: only the policy's open ticket of this checkpoint is closed
    let Some(open) = state
        .open
        .take()
        .filter(|o| o.checkpoint_id.as_slice() == checkpoint.as_bytes())
    else {
        return Ok(Closing::Nothing(TicketClose::NotOpen));
    };
    let at = open
        .barrier
        .as_ref()
        .ok_or_else(|| malformed("open ticket has no barrier"))?
        .barrier_ts;
    let lease_id = id16(&open.snapshot_lease, "ticket snapshot_lease")?;
    let code = match cause {
        AbandonCause::Requested { code } => code,
        AbandonCause::Expired => {
            // SEAM-24 INV-BAK-05: (BC2) a ticket is abandoned for expiry only once its lease no longer protects T
            let timed_out = physical_ms(txn.start_ts()) >= open.expires_at_tso_ms;
            let lease = nv_stx_types::id::MvccLeaseId::from_bytes(lease_id)
                .map_err(|_| malformed("ticket snapshot_lease is not an MvccLeaseId"))?;
            let protected = match leased_ts(store, t, n, &lease).await {
                Ok(ts) => ts == at,
                Err(e) if e.code() == md::MD_LEASE_FENCED => false,
                Err(e) => return Err(e),
            };
            if protected && !timed_out {
                return Ok(Closing::Nothing(TicketClose::StillLeased));
            }
            CODE_SNAPSHOT_FENCED.to_owned()
        }
    };
    let ck = CheckpointKey { checkpoint };
    let row = txn
        .get_for_update::<Checkpoint>(&ck)
        .await?
        .ok_or_else(|| malformed("an open ticket's Checkpoint row is not there"))?;
    let mut c = row.record;
    if c.state != CheckpointState::Open as i32 {
        return Err(malformed("an open ticket's Checkpoint row is not Open"));
    }
    c.state = CheckpointState::Abandoned as i32;
    c.code.clone_from(&code);
    // SEAM-03 INV-MD-12: both by compare-and-set; the Checkpoint record refuses a code of the wrong shape
    txn.put_if_revision(&sk, &state, Some(rev))?;
    txn.put_if_revision(&ck, &c, Some(row.revision))?;
    // SEAM-18 INV-TEL-02: bak.checkpoint.abandoned commits with the Abandoned row or not at all
    let draft = audit(&ClosedFacts {
        checkpoint,
        policy,
        seq: c.seq,
        attempt: T21_ATTEMPT,
        code,
    })?;
    let audit = txn
        .emit_all(vec![draft])
        .await?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    Ok(Closing::Written {
        audit,
        lease: NamespaceLease {
            lease_id,
            protected_ts: at,
        },
    })
}
