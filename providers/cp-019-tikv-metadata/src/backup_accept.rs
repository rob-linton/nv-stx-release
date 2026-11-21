//! S4.18 T2-1b-3: a checkpoint's ACCEPT transaction (SEAM-24 §3.8 A-commit; SEAM-03 §3.21).
//!
//! [`TikvAuthority::accept_backup_checkpoint`] runs ONE transaction under the ticket's `BackupTicket` scope:
//! 1. **Reads.** The policy row (absent: `ERR_CONCEALED_NOT_FOUND`) and its Destination `0x0E` (the receipt
//!    durability class); the proposal's Checkpoint `0x04` and the policy's BackupState `0x03`, both **for update**.
//!    When the open ticket is the proposal's: its lease (protecting `T`, and `expires_at_tso_ms` not reached at the
//!    transaction's start) and A13's recount at `T` (`backup_snapshot::recount_at`: `T` is fixed and the lease is
//!    re-checked after the reads, so the count is the one this transaction would read). A3's current profile version
//!    is read at the transaction's start timestamp. These are the kernel's [`MdReads`].
//! 2. **The kernel decides.** [`CheckpointAcceptance::accept`] is the storage kernel's
//!    `protection::recovery::accept_checkpoint` (A1..A13 over those reads and the session's facts). CP-019 does not
//!    depend on the kernel (the caller passes it in) and never decides acceptance itself.
//! 3. **Accept:** BackupState `accepted = {seq, barrier, manifest_digest}` with `open` cleared (compare-and-set); the
//!    Checkpoint `Open` → `Accepted` with the digest and the repository bytes; the namespace's BackupCoverage `0x0C`
//!    moved to accepted (written ONCE per accept) and one BackupKeyDependency `0x0B` per listed key version, each
//!    recording that version's own provider (`nv_stx_metadata::authority::upsert_key_dependencies`); the caller's
//!    `bak.checkpoint.accepted` row; all in the A-commit's ONE transaction (S4.18 T2-1e-2b, nv-stx8's K2: a committed
//!    checkpoint never exists without its rows, and a failed commit leaves none); commit, then the ticket's lease is
//!    released. No outbox acknowledgement here (T2-1 has no `bak:` consumer). Nothing here removes a `0x0B` row: only
//!    SEAM-24 thinning does (K3). A13's reads also carry every live `0x22` row's non-empty `key_ref` at `T`
//!    (`MdReads::key_refs`), which the kernel parses and holds to the listed versions.
//! 4. **A refusal that ends the attempt** ([`ends_attempt`]: barrier, gap, chain, receipt, protection): the
//!    Checkpoint → `Rejected` with the code, `open` cleared, the caller's `bak.checkpoint.rejected` row; commit, then
//!    the lease is released. **Any other refusal** (fenced or stale: A1, A3, A4; scope A2; paused A12; not durable A9;
//!    planned) writes nothing and is answered [`CheckpointAccept::Refused`]; the ticket and its lease stay.
//! 5. **Idempotence.** A Checkpoint already `Accepted` for the proposal's attempt whose stored digest equals the
//!    kernel's readback commitment answers [`CheckpointAccept::Replayed`] and writes nothing; any other closed
//!    Checkpoint (`Accepted` with another digest, `Rejected`, `Abandoned`) is `Refused` (A4 `BAK_PROPOSAL_STALE`).

use core::num::NonZeroU64;

use nv_stx_backup::barrier::BarrierVector;
use nv_stx_backup::destination::DurabilityClass;
use nv_stx_backup::destination_codec;
use nv_stx_backup::proposal::{
    AcceptedRef, BackupEncryption, BackupState as StateView, BakCode, BakRefusal, Check,
    CheckpointKind, CheckpointProposal, CheckpointTicket, MdReads, PolicyView, Recount, SyncScope,
};
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    BackupKeyDependencyKey, BackupPolicyKey, BackupStateKey, CheckpointKey, DestinationKey,
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, OutboxEventDraft, OutboxPosition,
    TxnOptions, upsert_key_dependencies,
};
use nv_stx_metadata::records::backup::{
    BackupKeyDependency, RepositoryDependency, RepositoryState,
};
use nv_stx_metadata::records::backup_policy::{BackupPolicy, STATE_ACTIVE};
use nv_stx_metadata::records::backup_state::{
    AcceptedRefBody, BackupState, BarrierBody, Checkpoint, CheckpointState, ENCRYPTION_NONE,
    KIND_FULL, TicketBody,
};
use nv_stx_metadata::records::destination::Destination;
use nv_stx_types::id::{
    BackupAttemptId, BackupPolicyId, CheckpointId, MvccLeaseId, NamespaceId, RepositoryId, TenantId,
};

use crate::authority::TikvAuthority;
use crate::backup_snapshot::{LiveRecords, profile_version_at, recount_at, ticket_ns};
use crate::backup_ticket::{ClosedFacts, ReaderLeases, T21_ATTEMPT, release};
use crate::count_versions::within;
use crate::gc_safepoint::{NamespaceLease, physical_ms};
use crate::read_snapshot::SnapshotSource;

/// The storage kernel's acceptance, bound to one proposal and its session's facts (A1, A2's scope, A8's MAC, A9's
/// readback). Storage implements it over `nv_stx_kernel::protection::recovery`.
pub trait CheckpointAcceptance: Send + Sync {
    /// `accept_checkpoint` over `md`: the manifest commitment, or the first refusal of A1..A13.
    ///
    /// # Errors
    /// The kernel's [`BakRefusal`].
    fn accept(&self, md: &MdReads) -> Result<[u8; 32], BakRefusal>;
    /// `readback_commitment`: the commitment of the kernel's own readback (`None`: nothing was read).
    fn readback_commitment(&self) -> Option<[u8; 32]>;
}

/// What one accept asks for.
#[derive(Clone, Copy, Debug)]
pub struct AcceptRequest<'a> {
    /// The proposal (its policy, checkpoint and attempt name the ticket; each listed key version's `provider` is the one
    /// its `0x0B` row records).
    pub proposal: &'a CheckpointProposal,
}

/// What the caller's `bak.checkpoint.accepted` row names (SEAM-18 R35 fields).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AcceptedFacts {
    pub checkpoint: CheckpointId,
    pub policy: BackupPolicyId,
    pub seq: u64,
    /// [`KIND_FULL`].
    pub kind: u32,
    pub barrier_ts: u64,
    /// The barrier vector's digest (A4 checked it is the ticket's).
    pub vector_digest: [u8; 32],
    pub manifest_digest: [u8; 32],
    /// The repository bytes the checkpoint wrote.
    pub bytes: u64,
    /// PD TSO physical milliseconds from `T` to the transaction's start (never a wall clock).
    pub lag_ms: u64,
}

/// The verdict the caller's audit row records, in the verdict's transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Accepted(AcceptedFacts),
    Rejected(ClosedFacts),
}

/// The answer of an accept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointAccept {
    /// The A-commit is written; the lease is released.
    Accepted {
        manifest_digest: [u8; 32],
        audit: OutboxPosition,
        /// The A-commit transaction's start TSO, written to both rows (the SEAM-24 owner's ruling, 17 November 2026).
        accepted_commit_ts: u64,
    },
    /// The checkpoint was already accepted with this digest; nothing was written. `accepted_commit_ts` is the stored
    /// Checkpoint's, so every answer of the checkpoint carries the same one.
    Replayed {
        manifest_digest: [u8; 32],
        accepted_commit_ts: u64,
    },
    /// The refusal ended the attempt: `Rejected` is recorded and the lease released.
    Rejected {
        refusal: BakRefusal,
        audit: OutboxPosition,
    },
    /// The refusal wrote nothing; the ticket and its lease stay.
    Refused(BakRefusal),
}

/// Whether a refusal ends the attempt (Checkpoint `Rejected`, ticket closed): the SEAM-20 `integrity_failure` codes
/// (barrier, gap, chain, receipt) and `BAK_PROTECTION_INCOMPLETE`. The `fenced`/`stale_generation` codes (A1, A3, A4)
/// are refresh-class, the scope mismatch is concealed, a paused policy or a manifest not read back yet may still be
/// accepted, and a planned feature is no verdict on the proposal: none of them writes.
#[must_use]
pub const fn ends_attempt(code: BakCode) -> bool {
    matches!(
        code,
        BakCode::BarrierInvalid
            | BakCode::ProposalGap
            | BakCode::ChainBroken
            | BakCode::ReceiptInvalid
            | BakCode::ProtectionIncomplete
    )
}

/// The closed-ticket refusal: the proposal names no open ticket of its policy.
pub const STALE: BakRefusal = BakRefusal {
    check: Check::A4,
    code: BakCode::ProposalStale,
};

const NO_RECOUNT: LiveRecords = LiveRecords {
    recount: Recount {
        records: 0,
        stored_bytes: 0,
    },
    key_refs: Vec::new(),
};

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Logs which step of an accept failed (the error keeps no reason text), and passes the error on.
fn at(step: &'static str) -> impl Fn(MdError) -> MdError {
    move |e| {
        tracing::warn!(step, code = %e.code(), err = ?e, "cp-019: a checkpoint accept failed");
        e
    }
}

fn id16(b: &[u8], why: &'static str) -> Result<[u8; 16], MdError> {
    <[u8; 16]>::try_from(b).map_err(|_| malformed(why))
}

impl TikvAuthority {
    /// Accepts or rejects `req.proposal` in one transaction (module docs).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION`; `ERR_CONCEALED_NOT_FOUND`; `MD_VALUE_MALFORMED` for a stored row the transaction cannot
    /// read; the audit closure's refusal; `MD_DEADLINE`; the store's class (`MD_CONFLICT` for a concurrent accept).
    /// Nothing is written on any of them.
    pub async fn accept_backup_checkpoint<C, F>(
        &self,
        scope: &MetadataScope,
        req: AcceptRequest<'_>,
        acceptance: &C,
        audit: F,
    ) -> Result<CheckpointAccept, MdError>
    where
        C: CheckpointAcceptance,
        F: FnOnce(&Verdict) -> Result<OutboxEventDraft, MdError> + Send,
    {
        accept(self, scope, req, acceptance, audit).await
    }
}

/// What the transaction staged.
enum Accepting {
    /// The verdict's writes; the lease is released after the commit.
    Written {
        answer: CheckpointAccept,
        lease: NamespaceLease,
    },
    /// Nothing.
    Nothing(CheckpointAccept),
}

/// [`TikvAuthority::accept_backup_checkpoint`] over any store.
pub(crate) async fn accept<A, C, F>(
    store: &A,
    scope: &MetadataScope,
    req: AcceptRequest<'_>,
    acceptance: &C,
    audit: F,
) -> Result<CheckpointAccept, MdError>
where
    A: MetadataAuthority + SnapshotSource + ReaderLeases,
    C: CheckpointAcceptance,
    F: FnOnce(&Verdict) -> Result<OutboxEventDraft, MdError> + Send,
{
    let (t, n) = ticket_ns(scope)?;
    // SEAM-03 INV-MD-02: only the ticket scope, with its own reconcile identity
    if scope.self_marked_commit().is_none() {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    within(scope.deadline())?;
    let mut txn = store
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await
        .map_err(at("begin"))?;
    match stage(store, &mut txn, scope, (&t, &n), req, acceptance, audit).await {
        Ok(Accepting::Written { answer, lease }) => {
            txn.commit(None).await.map_err(at("commit"))?;
            // SEAM-24 INV-BAK-04: the lease is released only after the verdict has committed
            release(store, &t, &n, &lease).await;
            Ok(answer)
        }
        Ok(Accepting::Nothing(answer)) => {
            let _ = txn.rollback().await;
            Ok(answer)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<A, T, C, F>(
    store: &A,
    txn: &mut T,
    scope: &MetadataScope,
    (t, n): (&TenantId, &NamespaceId),
    req: AcceptRequest<'_>,
    acceptance: &C,
    audit: F,
) -> Result<Accepting, MdError>
where
    A: SnapshotSource,
    T: GuardedTxn,
    C: CheckpointAcceptance,
    F: FnOnce(&Verdict) -> Result<OutboxEventDraft, MdError> + Send,
{
    let p = req.proposal;
    let deadline = scope.deadline();
    // SEAM-03 INV-MD-05: another namespace's policy is not there under this scope (concealed)
    let Some(policy) = txn
        .get::<BackupPolicy>(&BackupPolicyKey { policy: p.policy })
        .await?
    else {
        return Err(NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build());
    };
    let policy = policy.record;
    let ck = CheckpointKey {
        checkpoint: p.checkpoint_id,
    };
    let row = txn.get_for_update::<Checkpoint>(&ck).await?;
    if let Some(r) = row
        .as_ref()
        .filter(|r| r.record.state != CheckpointState::Open as i32)
    {
        return Ok(Accepting::Nothing(closed(&r.record, p, acceptance)));
    }
    let sk = BackupStateKey { policy: p.policy };
    let (state, rev) = match txn.get_for_update::<BackupState>(&sk).await? {
        Some(v) => (v.record, Some(v.revision)),
        None => (BackupState::default(), None),
    };
    let dest = txn
        .get::<Destination>(&DestinationKey {
            dest_id: id16(&policy.dest_id, "policy dest_id")?,
        })
        .await?
        .ok_or_else(|| malformed("the policy's destination is not there"))?
        .record;
    let durability = destination_codec::decode(&dest.backup_profile)
        .map_err(|_| malformed("destination backup_profile"))?
        .durability;
    // the open ticket, when it is the proposal's (its Checkpoint row is the Open one read above)
    let ours = state
        .open
        .clone()
        .filter(|o| row.is_some() && o.checkpoint_id.as_slice() == p.checkpoint_id.as_bytes());
    let start = txn.start_ts();
    // SEAM-24 INV-BAK-05: a lease past its expiry or no longer protecting T fails A4; nothing is read at a newer T
    let (lease_active, live) = match &ours {
        Some(o) if physical_ms(start) < o.expires_at_tso_ms => {
            match recount_at(store, t, n, o, deadline).await {
                Ok(r) => (true, r),
                Err(e) if e.code() == md::MD_LEASE_FENCED => (false, NO_RECOUNT),
                Err(e) => return Err(at("recount")(e)),
            }
        }
        _ => (false, NO_RECOUNT),
    };
    let reads = MdReads {
        state: state_view(t, n, p.policy, &state)?,
        policy: policy_view(n, p.policy, &policy, durability)?,
        profile_version: profile_version_at(store, t, n, start, deadline)
            .await
            .map_err(at("profile_version"))?,
        // none is recorded in MD yet (the ticket stored 0 too)
        provider_profile_generation: 0,
        lease_active,
        recount: live.recount,
        // the served records' keys are the kernel's; MD names none beyond them
        needed_keys: Vec::new(),
        // SEAM-24 INV-BAK-28: (T2-1e-2b) every live row's non-empty key_ref at T, verbatim: the kernel parses each
        // strictly (an unparseable one refuses, A13) and holds it to the listed key versions
        key_refs: live.key_refs,
    };
    // SEAM-24 INV-BAK-01: the kernel alone decides, over what this transaction read
    let verdict = acceptance.accept(&reads);
    let (Some(open), Some(row)) = (ours, row) else {
        // no open ticket of this checkpoint: whatever the kernel answers, nothing is written
        return Ok(Accepting::Nothing(CheckpointAccept::Refused(
            verdict.err().unwrap_or(STALE),
        )));
    };
    let barrier_ts = open
        .barrier
        .as_ref()
        .ok_or_else(|| malformed("open ticket has no barrier"))?
        .barrier_ts;
    let lease = NamespaceLease {
        lease_id: id16(&open.snapshot_lease, "ticket snapshot_lease")?,
        protected_ts: barrier_ts,
    };
    let mut c = row.record;
    let facts = match verdict {
        Ok(digest) => {
            let bytes = repository_bytes(p)?;
            // SEAM-24 INV-BAK-04: (the owner's ruling, 17 November 2026) accepted_commit_ts is this transaction's start
            // TSO: a lower bound of its commit ts, above the barrier, unique and increasing per namespace because every
            // A-commit compare-and-sets the one BackupState row; never 0 or a wall clock
            if start == 0 {
                return Err(malformed("the A-commit transaction has no start ts"));
            }
            let next = BackupState {
                accepted: Some(AcceptedRefBody {
                    seq: open.seq,
                    barrier: open.barrier.clone(),
                    manifest_digest: digest.to_vec(),
                    accepted_commit_ts: start,
                }),
                open: None,
                ..state
            };
            txn.put_if_revision(&sk, &next, rev)?;
            c.state = CheckpointState::Accepted as i32;
            c.manifest_digest = Some(digest.to_vec());
            c.bytes = Some(bytes);
            c.accepted_commit_ts = Some(start);
            txn.put_if_revision(&ck, &c, Some(row.revision))?;
            // SEAM-24 INV-BAK-28: (nv-stx8's K2) the coverage and every 0x0B row are staged in THIS transaction, so
            // they commit with the Accepted rows or not at all
            cover(txn, *n, &policy, p, open.seq)
                .await
                .map_err(at("cover"))?;
            Verdict::Accepted(AcceptedFacts {
                checkpoint: p.checkpoint_id,
                policy: p.policy,
                seq: open.seq,
                kind: KIND_FULL,
                barrier_ts,
                vector_digest: p.barrier_digest,
                manifest_digest: digest,
                bytes,
                lag_ms: physical_ms(start).saturating_sub(physical_ms(barrier_ts)),
            })
        }
        // SEAM-24 INV-BAK-02: only a refusal that ends the attempt is recorded; any other changes no row or lease
        Err(r) if !ends_attempt(r.code) => {
            return Ok(Accepting::Nothing(CheckpointAccept::Refused(r)));
        }
        Err(r) => {
            let code = r.code.name().to_owned();
            let next = BackupState {
                open: None,
                ..state
            };
            txn.put_if_revision(&sk, &next, rev)?;
            c.state = CheckpointState::Rejected as i32;
            c.code.clone_from(&code);
            txn.put_if_revision(&ck, &c, Some(row.revision))?;
            Verdict::Rejected(ClosedFacts {
                checkpoint: p.checkpoint_id,
                policy: p.policy,
                seq: open.seq,
                attempt: T21_ATTEMPT,
                code,
            })
        }
    };
    // SEAM-18 INV-TEL-02: the verdict's A1 audit row commits with it or not at all
    let draft = audit(&facts)?;
    let audit = txn
        .emit_all(vec![draft])
        .await
        .map_err(at("emit"))?
        .into_iter()
        .next()
        .ok_or_else(|| malformed("outbox emit gave no position"))?;
    let answer = match verdict {
        Ok(manifest_digest) => CheckpointAccept::Accepted {
            manifest_digest,
            audit,
            accepted_commit_ts: start,
        },
        Err(refusal) => CheckpointAccept::Rejected { refusal, audit },
    };
    Ok(Accepting::Written { answer, lease })
}

/// The answer for a Checkpoint that is no longer `Open`.
fn closed<C: CheckpointAcceptance>(
    c: &Checkpoint,
    p: &CheckpointProposal,
    acceptance: &C,
) -> CheckpointAccept {
    // SEAM-24 INV-BAK-04: idempotent by (checkpoint_id, manifest_digest): the same attempt, the same commitment
    match (acceptance.readback_commitment(), c.accepted_commit_ts) {
        (Some(d), Some(accepted_commit_ts))
            if c.state == CheckpointState::Accepted as i32
                && c.attempt.as_slice() == p.attempt.as_bytes()
                && c.manifest_digest.as_deref() == Some(d.as_slice()) =>
        {
            // SEAM-24 INV-BAK-04: the stored A-commit's ts, so a resend's seal signs the first answer's value
            CheckpointAccept::Replayed {
                manifest_digest: d,
                accepted_commit_ts,
            }
        }
        _ => CheckpointAccept::Refused(STALE),
    }
}

/// The repository bytes the proposal's receipts name (the Checkpoint's `bytes`).
fn repository_bytes(p: &CheckpointProposal) -> Result<u64, MdError> {
    std::iter::once(&p.manifest)
        .chain(&p.snapshot_parts)
        .chain(&p.inventory.parts)
        .chain(p.segments.iter().map(|s| &s.object))
        .map(|r| r.size)
        .chain(std::iter::once(p.data.bytes))
        .try_fold(0u64, u64::checked_add)
        .ok_or_else(|| malformed("checkpoint bytes overflow"))
}

/// The namespace's BackupCoverage moved to accepted (one write), and each listed key version's `0x0B` row naming this
/// repository through `seq`, its provider the version's own (SEAM-24 §3.12.1).
async fn cover<T: GuardedTxn>(
    txn: &mut T,
    n: NamespaceId,
    policy: &BackupPolicy,
    p: &CheckpointProposal,
    seq: u64,
) -> Result<(), MdError> {
    let accepted = NonZeroU64::new(seq).ok_or_else(|| malformed("accepted seq is 0"))?;
    let mut rows = Vec::with_capacity(p.key_dependencies.len());
    for k in &p.key_dependencies {
        let dk = BackupKeyDependencyKey {
            key_id: k.key_id,
            key_version: k.key_version,
        };
        let (mut dep, rev) = match txn.get_for_update::<BackupKeyDependency>(&dk).await? {
            Some(v) => (v.record, Some(v.revision)),
            None => (
                BackupKeyDependency {
                    security_domain: k.security_domain.to_vec(),
                    purpose: u32::from(k.purpose),
                    // SEAM-24 INV-BAK-28: (F2) the provider of THIS key version, from its served header
                    provider: k.provider.to_vec(),
                    repositories: Vec::new(),
                },
                None,
            ),
        };
        // a key version has one authority: a stored row naming another is a fault, never overwritten
        if dep.provider.as_slice() != k.provider.as_slice() {
            return Err(malformed("a 0x0B row names another provider"));
        }
        match dep
            .repositories
            .iter_mut()
            .find(|r| r.repository_id == policy.repository_id)
        {
            Some(r) => r.last_seq = r.last_seq.max(seq),
            None => {
                dep.repositories.push(RepositoryDependency {
                    repository_id: policy.repository_id.clone(),
                    first_seq: seq,
                    last_seq: seq,
                    state: RepositoryState::Live as i32,
                });
                dep.repositories
                    .sort_by(|a, b| a.repository_id.cmp(&b.repository_id));
            }
        }
        rows.push((dk, dep, rev));
    }
    let rows: Vec<_> = rows.iter().map(|(k, d, r)| (*k, d, *r)).collect();
    // SEAM-24 INV-BAK-28: (F3) the coverage says accepted, written ONCE, even with no key listed (so an empty 0x0B range
    // is authoritative); SEAM-03 INV-MD-02: every 0xB0 row by compare-and-set at the revision this transaction read, or
    // insert-if-absent, never a plain put
    upsert_key_dependencies(txn, n, &rows, accepted).await
}

fn barrier_view(b: Option<&BarrierBody>) -> Result<BarrierVector, MdError> {
    let b = b.ok_or_else(|| malformed("barrier absent"))?;
    Ok(BarrierVector {
        barrier_ts: b.barrier_ts,
        partitions: u16::try_from(b.partitions).map_err(|_| malformed("barrier partitions"))?,
        last_order: b.last_order.clone(),
    })
}

fn accepted_view(a: &AcceptedRefBody) -> Result<AcceptedRef, MdError> {
    Ok(AcceptedRef {
        seq: a.seq,
        barrier: barrier_view(a.barrier.as_ref())?,
        manifest_digest: <[u8; 32]>::try_from(a.manifest_digest.as_slice())
            .map_err(|_| malformed("accepted manifest_digest"))?,
    })
}

/// The stored ticket as the kernel's [`CheckpointTicket`] (the tenant and namespace are the scope's: INV-MD-05).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a field the record check should have refused.
pub fn ticket_view(
    t: &TenantId,
    n: &NamespaceId,
    policy: BackupPolicyId,
    o: &TicketBody,
) -> Result<CheckpointTicket, MdError> {
    let bad = |_: nv_stx_types::DomainError| malformed("ticket id");
    if o.kind != KIND_FULL || o.encryption != ENCRYPTION_NONE {
        return Err(malformed("ticket is not a v1 Full, none-encrypted ticket"));
    }
    Ok(CheckpointTicket {
        attempt: BackupAttemptId::from_bytes(id16(&o.attempt, "ticket attempt")?).map_err(bad)?,
        checkpoint_id: CheckpointId::from_bytes(id16(&o.checkpoint_id, "ticket checkpoint")?)
            .map_err(bad)?,
        tenant: *t,
        namespace: *n,
        policy,
        policy_generation: o.policy_generation,
        repository: RepositoryId::from_bytes(id16(&o.repository_id, "ticket repository")?)
            .map_err(bad)?,
        seq: o.seq,
        kind: CheckpointKind::Full,
        base_seq: o.base_seq,
        barrier: barrier_view(o.barrier.as_ref())?,
        prev: o.prev.as_ref().map(accepted_view).transpose()?,
        snapshot_lease: MvccLeaseId::from_bytes(id16(&o.snapshot_lease, "ticket lease")?)
            .map_err(bad)?,
        builder_fence: o.builder_fence,
        encryption: BackupEncryption::None,
        expires_at_tso_ms: o.expires_at_tso_ms,
        profile_version: o.profile_version,
        provider_profile_generation: o.provider_profile_generation,
    })
}

fn state_view(
    t: &TenantId,
    n: &NamespaceId,
    policy: BackupPolicyId,
    s: &BackupState,
) -> Result<StateView, MdError> {
    Ok(StateView {
        builder_fence: s.builder_fence,
        accepted: s.accepted.as_ref().map(accepted_view).transpose()?,
        open: s
            .open
            .as_ref()
            .map(|o| ticket_view(t, n, policy, o))
            .transpose()?,
    })
}

fn policy_view(
    n: &NamespaceId,
    id: BackupPolicyId,
    p: &BackupPolicy,
    durability: DurabilityClass,
) -> Result<PolicyView, MdError> {
    Ok(PolicyView {
        policy: id,
        generation: p.generation,
        repository: RepositoryId::from_bytes(id16(&p.repository_id, "policy repository")?)
            .map_err(|_| malformed("policy repository"))?,
        // one repository per policy, bound to the namespace the policy row is stored in (SEAM-24 INV-BAK-07)
        repository_namespace: *n,
        active: p.state == STATE_ACTIVE,
        // the v1 policy has no sync scope and stores only the explicit none encryption (its record rule)
        sync_scope: SyncScope::None,
        encryption: BackupEncryption::None,
        durability,
    })
}
