//! S4.6 writer locks: the acquire, heartbeat, release, reconcile and break transactions (SEAM-06 §3.7, §3.11, §3.13;
//! nv-stx5's SEAM-03 OK of 9 November 2026, `/var/tmp/nvstx-nv-stx8/s46-locks-nvstx5-ok.md`, and its slice 3 interim OK
//! of use-site orphaning).
//!
//! Slice 3, orphaning at the use site (§3.11 steps 2-4, INV-LK-36): a reconcile or break of an active lock first
//! applies `nv_stx_locks::writer::orphan` in the same transaction, with the observation the caller (one storage
//! process) passed in. It orphans only when that observation names the `heartbeat_seq` and `record_revision` read here
//! and is at least `orphan_after_ms` old on the caller's monotonic clock; otherwise the answer is `LK_LOCK_HELD` with
//! nothing written, and the caller refreshes its observation ([`observe`]). The orphaning and the transition are one
//! write at the revision read, so a heartbeat that commits in between conflicts it.
//!
//! Each operation is one CP-019 transaction. It reads the bucket record fenced at the context's namespace epoch
//! (`LK_NAMESPACE_EPOCH_STALE` first) with the WriterLock `0x12` key locked in the same step
//! (`get_fenced_lock_ahead`), reads the lock record locked, applies the one `nv_stx_locks::writer` transition, and
//! writes `0x12` at the revision it read (expected absent for a first acquire). A state change also deletes the old
//! WriterLockStateIndex `0x18` row and puts the new one in the same transaction; a heartbeat touches `0x12` only.
//!
//! The caller (nv-stx-storage) has already verified the kind 15 capability, compared the token fingerprint and opened
//! the presented token; the payload is checked here against the record read in this transaction, so a counter,
//! session or owner that changed since is refused (§3.9 rows 4-8). Nothing here draws randomness: the acquire's
//! session is the caller's.
//!
//! S6.25 slice 2b: with a [`WindowGuard`] (more than one storage node), the same transaction also reads the other
//! nodes' NodeWindow `0x1B` rows locked and refuses while one lists the bucket, so a lock change never overtakes another
//! node's answered, unpublished one-sync PUT. S6.23 M3: with a [`FreshWindows`] source it then locks the bucket record
//! and scans every row of the namespace at one fresh snapshot, so a node the caller's set does not name (a joiner) is
//! drained too.
//!
//! Slice 3 step 2: every state or ownership change also writes its `lock.changed` outbox event and its T1
//! `lk.writer_lock.*` audit record in the same transaction ([`super::writer_lock_events`]); a heartbeat writes neither.
//!
//! Pilot scope: no lock-policy record exists yet, so the built-in §3.10 defaults apply (generation 1, a 10 s heartbeat
//! interval, 60 s to orphan); the orphan sweeper job and the PUT/DELETE token check are owed.

use nv_stx_errors::{NvStxError, err, lk, md};
use nv_stx_locks::time::UnixMillis;
use nv_stx_locks::token::LockTokenPayload;
use nv_stx_locks::writer::{
    AcquireRequest, ClientSessionLabel, IdempotencyEntry, LockAction, LockKind, ReconcileRequest,
    Transition, WriterLockRecord, WriterLockState, acquire, break_lock, heartbeat, orphan,
    reconcile, release,
};
use nv_stx_metadata::authority::{
    BucketRecordKey, GuardedTxn, MarkerPut, MetadataAuthority, MetadataScope, NamespaceFenceKey,
    NodeWindowKey, ObjectHeadKey, ScopePurpose, TxnOptions, WriterLockKey, WriterLockStateIndexKey,
};
use nv_stx_metadata::records::namespace_fence::NamespaceFence;
use nv_stx_metadata::records::node_window::NodeWindow;
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::{
    EntryKind, MarkerOutcome, ObjectHead, PublicationMarker,
};
use nv_stx_metadata::records::writer_lock::{
    IdempotencyEntry as BodyEntry, WriterLock, WriterLockStateIndexEntry,
};
use nv_stx_types::context::RequestContext;
use nv_stx_types::generation::{
    FencingCounter, LockPolicyGeneration, LockTokenKeyGeneration, NamespaceEpoch,
};
use nv_stx_types::id::{
    BucketId, CommitId, InternalGenerationId, LockSessionId, NodeId, PrincipalId,
};
use nv_stx_types::name::ObjectKey;

use super::publication::{PUBLISH_CONFLICT_RETRIES, bucket_accepts_writes};
use super::writer_lock_events::{LockEventIds, changes, drafts};
use nv_stx_locks::LockTransition;

const ORIGIN: &str = "nv-stx-object-io/pipeline.writer_lock";

/// SEAM-06 §3.10 built-in defaults while no lock-policy record exists (pilot).
pub const DEFAULT_HEARTBEAT_INTERVAL_MS: u32 = 10_000;
/// SEAM-06 §3.10 `orphan_after_ms` default.
pub const DEFAULT_ORPHAN_AFTER_MS: u32 = 60_000;

fn refuse(code: nv_stx_errors::ErrorCode) -> NvStxError {
    NvStxError::builder(code).origin(ORIGIN).build()
}

/// One lock operation on `(bucket, key)` in the context's namespace. `Copy`: storage re-issues it with a
/// [`WindowGuard`] borrowed for one call.
#[derive(Clone, Copy, Debug)]
pub struct LockRequest<'a> {
    /// The kernel-minted context (its scope, bucket and namespace epoch).
    pub ctx: &'a RequestContext,
    /// The bucket the request names; must be the context's.
    pub bucket: BucketId,
    /// The exact key.
    pub key: &'a ObjectKey,
    /// The authenticated caller (the capability's principal).
    pub caller: PrincipalId,
    /// Informational time for the record (never a decision input).
    pub now: UnixMillis,
    /// This write's own commit identity, storage-minted and fresh (SEAM-20 INV-ERR-13: a write commit carries a
    /// reconcile identity). Its marker is standalone: a lock operation publishes no object.
    pub commit_id: CommitId,
    /// A fresh storage-minted generation for the marker body, which names no object version.
    pub marker_generation: InternalGenerationId,
    /// When the operation happens, for its events' `time_ns` and audit `occurred_unix_ns` (≥ 1); informational, never a
    /// decision (SEAM-06 INV-LK-31).
    pub occurred_at_ns: i64,
    /// The IDs of the change's `lock.changed` and `audit.required` events (slice 3 step 2), kernel-minted by the caller.
    pub events: LockEventIds,
    /// S6.25 slice 2b: the other storage nodes whose one-sync windows this change must not overtake ([`WindowGuard`]).
    /// `None` (one storage node, no window, or a heartbeat): no window row is read, today's transaction exactly.
    pub window: Option<WindowGuard<'a>>,
}

/// S6.25 slice 2b (q90 #1830 review M2 shape, as DeleteBucket's `delete_bucket_fenced`): the lock transaction reads
/// every other holder's NodeWindow `0x1B` row locked, absent rows included, and refuses with nothing written while one
/// lists the request's bucket.
///
/// Why it is sound: a node lists a bucket in a committed row before it takes the order TSO `T` of a one-sync PUT there,
/// and that PUT reads its permit view at `T` (`nv-stx-storage`, `BenchPut::start` then `view_for_put`). So a PUT another
/// node answers is listed in a row this transaction reads (refused here), or its listing write meets this transaction's
/// lock on the row (a conflict, retried), or it is listed after this commit, so its view is read after the lock and
/// sees it (`KeyLock::Refuses`, the normal path). The rule is "lists", not `NodeWindow::holds` at the start timestamp:
/// CP-019's later locking reads return the newest row (a fresh `for_update_ts`), and a newer row that is settled past
/// the start timestamp can still list the bucket for a PUT whose view is read before this commit.
///
/// S6.23 M3 (design rev 2 §3 M3, J1b's pattern): with `fresh`, the transaction then locks the bucket record
/// (`get_for_update`) and only after that lock reads every NodeWindow row of the namespace at one fresh snapshot
/// ([`FreshWindows::rows`]), refusing while a row of any node but `own` lists the bucket. A node outside `others` (a
/// joiner) lists the bucket only in a transaction that also reads the bucket record for update (S6.23 J1a), so its
/// listing either committed before this lock was granted (the fresh scan sees it), or its commit waits on this lock and
/// lands after this change (its PUT's permit view, read later, sees the lock).
#[derive(Clone, Copy, Debug)]
pub struct WindowGuard<'a> {
    /// This node: its own row is never read (its answered PUTs are the caller's local fence).
    pub own: NodeId,
    /// The other storage nodes the caller knows of (S6.23 M3: every other node with a row, read dynamically by the
    /// caller; never a static list): their rows are read locked.
    pub others: &'a [NodeId],
    /// S6.23 M3: the namespace's rows at a fresh snapshot, read after the bucket record's lock. `None`: no scan (the
    /// slice 2b check over `others` alone).
    pub fresh: Option<&'a dyn FreshWindows>,
    /// S6.29-P4b (a multi-holder product node; `false` on a bed, whose fence counts every row): the transaction also
    /// point-reads the ClusterMembership `0x22` record LOCKED ([`GuardedTxn::cluster_membership_for_update`]), after
    /// the bucket record's lock and before the fresh scan, and skips the rows of members in a state that holds no ack
    /// (`nv_stx_metadata::records::cluster_membership::window_row_counts`: Fenced, Removed, Drained, Declared-api). No
    /// record: every row counts.
    pub membership: bool,
}

/// S6.23 M3: every NodeWindow `0x1B` row of the lock's namespace at ONE FRESH snapshot taken by the call (never the
/// transaction's start timestamp: the publication transaction is pessimistic, and its locking reads take later
/// `for_update_ts`, so its start-timestamp view can miss a row committed before its lock; CP-019's `bed_node_windows`
/// on the bed). Implementations are bounded and never answer a short list in place of a failure (SEAM-03 INV-MD-19).
pub trait FreshWindows: Send + Sync + core::fmt::Debug {
    /// The rows.
    ///
    /// # Errors
    /// The store's failure class; the lock change then fails with it, nothing written.
    fn rows(
        &self,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<Vec<NodeWindow>, NvStxError>> + Send + '_>,
    >;
}

/// Which transition, with what it needs.
#[derive(Debug)]
pub enum LockOp<'a> {
    /// A new lock (or a re-acquire of a released one).
    Acquire {
        /// A fresh CSPRNG session drawn by the caller.
        session: LockSessionId,
        /// SHA-256 of the request's idempotency identity.
        idempotency_key_digest: [u8; 32],
        /// The ring key the caller will seal the new token under.
        token_key_generation: LockTokenKeyGeneration,
    },
    /// `heartbeat_seq` + 1 under the presented, opened token.
    Heartbeat {
        /// The opened token payload.
        presented: &'a LockTokenPayload,
    },
    /// `active → released` under the presented, opened token.
    Release {
        /// The opened token payload.
        presented: &'a LockTokenPayload,
    },
    /// (slice 3) The owner's `reconcile(reactivate)` of an orphaned lock under its presented, opened old token: active,
    /// counter + 1, the new session. An active lock is first orphaned in the same transaction when `observed` says so.
    Reconcile {
        /// The opened old token's payload.
        presented: &'a LockTokenPayload,
        /// A fresh CSPRNG session drawn by the caller.
        session: LockSessionId,
        /// SHA-256 of the request's idempotency identity.
        idempotency_key_digest: [u8; 32],
        /// The ring key the caller will seal the new token under.
        token_key_generation: LockTokenKeyGeneration,
        /// The caller's observation of this lock, if it has one.
        observed: Option<Observed>,
    },
    /// (slice 3) The administrative break of an orphaned lock naming its counter: released, counter + 1. An active lock
    /// is first orphaned in the same transaction when `observed` says so.
    Break {
        /// The request's expected fencing counter (already equal to the capability's at admission).
        expected_counter: u64,
        /// The request's reason (1..=1,024 printable ASCII bytes, checked at the lb and the worker), carried in the
        /// break's `lock.changed` event.
        reason: &'a str,
        /// The caller's observation of this lock, if it has one.
        observed: Option<Observed>,
    },
}

/// What the caller (one nv-stx-storage process) last saw of an active lock, and how long ago on its own monotonic
/// clock (SEAM-06 §3.11 step 2): the input of the use-site orphaning ([`nv_stx_locks::writer::orphan`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Observed {
    /// The `heartbeat_seq` seen.
    pub heartbeat_seq: u64,
    /// The `record_revision` seen.
    pub record_revision: u64,
    /// Local elapsed milliseconds since it was seen.
    pub elapsed_ms: u64,
}

/// The lock record the operation left, and its commit timestamp (`None` for an idempotent replay, which writes
/// nothing).
#[derive(Debug)]
pub struct LockOutcome {
    /// The record after the operation.
    pub record: WriterLockRecord,
    /// The commit timestamp, when something was written.
    pub commit_ts: Option<u64>,
}

/// Runs one lock operation (module documentation), retrying a store conflict up to [`PUBLISH_CONFLICT_RETRIES`] times.
///
/// # Errors
/// - `ERR_CONCEALED_NOT_FOUND`: the bucket is not the context's, or is absent or not accepting writes.
/// - `LK_NAMESPACE_EPOCH_STALE`: the namespace fence refuses the context's epoch.
/// - The transition's refusal (`LK_LOCK_HELD`, `LK_LOCK_ORPHANED`, `LK_LOCK_RECOVERY_BLOCKED`, `LK_FENCED`,
///   `LK_UNSUPPORTED_RECORD`), with nothing written.
/// - `LK_FENCED` for a heartbeat or release of a key with no lock record.
/// - `MD_AUTHORITY_UNAVAILABLE` (retryable, nothing written): with a [`WindowGuard`], another node's window row lists
///   the bucket.
/// - A stored record that does not decode keeps its MD class; any other store error unchanged.
pub async fn writer_lock<Md: MetadataAuthority>(
    md: &Md,
    req: &LockRequest<'_>,
    op: &LockOp<'_>,
) -> Result<LockOutcome, NvStxError> {
    // SEAM-05 INV-IO-14: the lock never leaves the context's bucket, so never its namespace
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    // SEAM-03 INV-MD-02: the scope comes from the kernel-minted context only
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let marker = MarkerPut::standalone(PublicationMarker {
        commit_id: req.commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: req.bucket.as_bytes().to_vec(),
        key: req.key.as_bytes().to_vec(),
        generation: req.marker_generation.as_bytes().to_vec(),
        expires_after_ns: 0,
    })?;
    let mut retries = 0u32;
    loop {
        let mut txn = md
            .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
            .await?;
        match attempt(&mut txn, req, op).await {
            Ok((record, false)) => {
                let _ = txn.rollback().await;
                return Ok(LockOutcome {
                    record,
                    commit_ts: None,
                });
            }
            Ok((record, true)) => match txn.commit(Some(marker.clone())).await {
                Ok(nv_stx_metadata::authority::CommitOutcome::Committed { commit_ts }) => {
                    return Ok(LockOutcome {
                        record,
                        commit_ts: Some(commit_ts),
                    });
                }
                Err(e) if e.code() == md::MD_CONFLICT => {}
                Err(e) => return Err(e),
            },
            Err(e) => {
                let _ = txn.rollback().await;
                if e.code() != md::MD_CONFLICT {
                    return Err(e);
                }
            }
        }
        if retries >= PUBLISH_CONFLICT_RETRIES {
            tracing::warn!(
                attempts = retries + 1,
                "io.writer_lock: the lock operation still conflicting after its retries"
            );
            return Err(refuse(nv_stx_errors::io::IO_PUBLISH_CONFLICT));
        }
        retries += 1;
    }
}

/// One attempt: the reads, the transition and the buffered writes. Returns the record and whether anything was
/// written.
async fn attempt<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &LockRequest<'_>,
    op: &LockOp<'_>,
) -> Result<(WriterLockRecord, bool), NvStxError> {
    let epoch: NamespaceEpoch = req.ctx.fencing().namespace_epoch;
    let lock_key = WriterLockKey {
        bucket: req.bucket,
        key: req.key.clone(),
    };
    // SEAM-06 INV-LK-04: the fence first, from the bucket record's snapshot read, with the lock key locked in the same
    // step (nv-stx5: get_fenced_lock_ahead)
    let bucket = txn
        .get_fenced_lock_ahead::<BucketRecord>(
            &BucketRecordKey { bucket: req.bucket },
            epoch,
            &[&lock_key],
        )
        .await?;
    if bucket.is_none() {
        return Err(refuse(err::ERR_CONCEALED_NOT_FOUND));
    }
    bucket_accepts_writes(bucket.as_ref())?;
    if let Some(w) = req.window {
        windows_clear(txn, req.bucket, w).await?;
    }
    // SEAM-06 INV-LK-04: the lock record read inside the transaction, locked, never from a cache
    let stored = txn.get_for_update::<WriterLock>(&lock_key).await?;
    let existing = stored
        .as_ref()
        .map(|v| to_record(&v.record, v.revision))
        .transpose()?;
    // the use-site orphaning a reconcile or break applied first in this transaction (slice 3 step 2: its own change)
    let mut orphaned: Option<WriterLockRecord> = None;
    let t: Transition = match op {
        LockOp::Acquire {
            session,
            idempotency_key_digest,
            token_key_generation,
        } => {
            let base = base_generation(txn, req).await?;
            // SEAM-06 INV-LK-03: the counter starts above the namespace's floor (raised by tombstone GC and restore)
            let floor = txn
                .get::<NamespaceFence>(&NamespaceFenceKey)
                .await?
                .map_or(0, |f| f.record.lock_counter_floor);
            acquire(
                existing.as_ref(),
                floor,
                &AcquireRequest {
                    principal: req.caller,
                    session: *session,
                    client_session_label: None,
                    idempotency_key_digest: *idempotency_key_digest,
                    namespace_epoch: epoch,
                    lock_policy_generation: LockPolicyGeneration::new(1)
                        .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                    token_key_generation: *token_key_generation,
                    base_generation: base,
                    heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
                    orphan_after_ms: DEFAULT_ORPHAN_AFTER_MS,
                    now: req.now,
                },
            )
            .map_err(|r| refuse(r.code()))?
        }
        LockOp::Heartbeat { presented } | LockOp::Release { presented } => {
            // a heartbeat or release of a key with no lock is a stale token (§3.9 row 4)
            let Some(rec) = existing.as_ref() else {
                return Err(refuse(nv_stx_errors::lk::LK_FENCED));
            };
            let step = if matches!(op, LockOp::Heartbeat { .. }) {
                heartbeat
            } else {
                release
            };
            step(rec, presented, req.caller, epoch, req.now).map_err(|r| refuse(r.code()))?
        }
        LockOp::Reconcile {
            presented,
            session,
            idempotency_key_digest,
            token_key_generation,
            observed,
        } => {
            // a reconcile of a key with no lock is a stale token (§3.9 row 4)
            let Some(rec) = existing.as_ref() else {
                return Err(refuse(nv_stx_errors::lk::LK_FENCED));
            };
            let rr = ReconcileRequest {
                caller: req.caller,
                presented,
                session: *session,
                idempotency_key_digest: *idempotency_key_digest,
                namespace_epoch: epoch,
                lock_policy_generation: LockPolicyGeneration::new(1)
                    .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
                token_key_generation: *token_key_generation,
                now: req.now,
            };
            // an active lock reconciled again with the same key is the earlier reconcile's replay; any other answer on
            // an active lock tries the use-site orphaning first
            if rec.state == WriterLockState::Active
                && let Ok(t) = reconcile(rec, &rr)
            {
                return Ok((t.record, false));
            }
            let base = orphaned_now(rec, *observed, req.now)?;
            let t = one_write(rec, reconcile(&base, &rr).map_err(|r| refuse(r.code()))?)?;
            orphaned = Some(base);
            t
        }
        LockOp::Break {
            expected_counter,
            observed,
            ..
        } => {
            // a break of a key with no lock names a counter that is not current
            let Some(rec) = existing.as_ref() else {
                return Err(refuse(nv_stx_errors::lk::LK_FENCED));
            };
            let base = orphaned_now(rec, *observed, req.now)?;
            let t = one_write(
                rec,
                break_lock(&base, *expected_counter, req.now).map_err(|r| refuse(r.code()))?,
            )?;
            orphaned = Some(base);
            t
        }
    };
    if !t.changed {
        return Ok((t.record, false));
    }
    // SEAM-03 INV-MD-16: written only at the revision read here (expected absent for a first acquire)
    txn.put_if_revision(
        &lock_key,
        &to_body(&t.record),
        stored.as_ref().map(|v| v.revision),
    )?;
    // nv-stx5's condition (2): a state change moves the 0x18 row in the same transaction; a heartbeat does not
    let old_state = existing.as_ref().map(|r| r.state.code());
    let new_state = t.record.state.code();
    if old_state != Some(new_state) {
        if let Some(s) = old_state {
            txn.delete::<WriterLockStateIndexEntry>(&WriterLockStateIndexKey {
                state: s,
                bucket: req.bucket,
                key: req.key.clone(),
            })?;
        }
        txn.put(
            &WriterLockStateIndexKey {
                state: new_state,
                bucket: req.bucket,
                key: req.key.clone(),
            },
            &WriterLockStateIndexEntry {},
        )?;
    }
    // SEAM-06 INV-LK-41: every state or ownership change writes its lock.changed event and its A1 lk.* audit record in
    // this transaction, so the change and its record commit together or not at all; a heartbeat that only advances
    // heartbeat_seq writes neither (§3.11, §3.18)
    let (final_transition, reason) = match op {
        LockOp::Acquire { .. } => (Some(LockTransition::Acquired), ""),
        LockOp::Heartbeat { .. } => (None, ""),
        LockOp::Release { .. } => (Some(LockTransition::Released), ""),
        LockOp::Reconcile { .. } => (Some(LockTransition::Reconciled), ""),
        LockOp::Break { reason, .. } => (Some(LockTransition::Broken), *reason),
    };
    if let Some(ft) = final_transition {
        let evs = drafts(
            req,
            &changes(ft, existing.as_ref(), orphaned.as_ref(), &t.record),
            reason,
        )?;
        txn.emit_all(evs).await?;
    }
    Ok((t.record, true))
}

/// [`WindowGuard`]'s check: the other holders' rows read locked in one batch (absent rows included, so a concurrent first
/// listing conflicts), and `MD_AUTHORITY_UNAVAILABLE` (retryable, nothing written) when one lists `bucket`; with
/// [`WindowGuard::fresh`], then the bucket record locked and every row's fresh scan, refused the same way.
///
/// S6.29-P4b, with [`WindowGuard::membership`]: the listing check of the locked rows waits until the bucket record is
/// locked and the ClusterMembership `0x22` record is point-read locked right after it, in this transaction; then both
/// checks skip the rows of members whose entry holds no ack (`window_row_counts`), and every other row counts.
async fn windows_clear<T: GuardedTxn + Send>(
    txn: &mut T,
    bucket: BucketId,
    w: WindowGuard<'_>,
) -> Result<(), NvStxError> {
    use nv_stx_metadata::records::cluster_membership::window_row_counts;
    let keys: Vec<NodeWindowKey> = w
        .others
        .iter()
        .filter(|n| **n != w.own)
        .map(|n| NodeWindowKey { node: *n })
        .collect();
    // SEAM-06 INV-LK-04: an answered PUT on another node is never overtaken by a lock change: its listing is read
    // here under lock, inside the lock transaction, never from the barrier's earlier read
    let held = if keys.is_empty() {
        Vec::new()
    } else {
        txn.get_many::<NodeWindow>(&keys, true).await?
    };
    let refused = |listing: usize| {
        tracing::info!(
            listing_nodes = listing,
            holders = keys.len(),
            membership = w.membership,
            "io.writer_lock: another node's one-sync window lists the bucket; the lock change is refused (retryable)"
        );
        refuse(md::MD_AUTHORITY_UNAVAILABLE)
    };
    if !w.membership {
        let listing = held
            .iter()
            .flatten()
            .filter(|r| r.record.lists(bucket.as_bytes()))
            .count();
        if listing > 0 {
            return Err(refused(listing));
        }
        if w.fresh.is_none() {
            return Ok(());
        }
    }
    // SEAM-06 INV-LK-04: the bucket record locked first (S6.23 M3), so every later listing of the bucket commits after
    // this change; then every row, a joiner's included, at a snapshot taken after that lock
    txn.get_for_update::<BucketRecord>(&BucketRecordKey { bucket })
        .await?;
    // S6.29-P4b: the membership record locked in this transaction, after the bucket's lock and before the scan, so a
    // release or rejoin committing it serialises with this change; never a cached view
    let members = if w.membership {
        Some(txn.cluster_membership_for_update().await?)
    } else {
        None
    };
    let counts = |node: &[u8]| {
        members
            .as_ref()
            .is_none_or(|m| window_row_counts(m.as_ref(), node))
    };
    if members.is_some() {
        let listing = held
            .iter()
            .flatten()
            .filter(|r| r.record.lists(bucket.as_bytes()) && counts(&r.record.node))
            .count();
        if listing > 0 {
            return Err(refused(listing));
        }
    }
    let Some(fresh) = w.fresh else {
        return Ok(());
    };
    let rows = fresh.rows().await?;
    let own = w.own.as_bytes().as_slice();
    let listing = rows
        .iter()
        .filter(|r| r.node.as_slice() != own && r.lists(bucket.as_bytes()) && counts(&r.node))
        .count();
    if listing > 0 {
        tracing::info!(
            listing_nodes = listing,
            rows = rows.len(),
            "io.writer_lock: a node's one-sync window in the fresh scan lists the bucket; the lock change is refused \
             (retryable)"
        );
        return Err(refuse(md::MD_AUTHORITY_UNAVAILABLE));
    }
    Ok(())
}

/// SEAM-06 §3.11 steps 2-4 at the use site (slice 3; nv-stx5's interim OK of 9 November 2026): an active lock is
/// orphaned in this transaction only when the caller's observation names the `heartbeat_seq` and `record_revision`
/// read here (the CAS: a heartbeat or any other write since makes it fail) and is at least `orphan_after_ms` old on the
/// caller's own monotonic clock; otherwise `LK_LOCK_HELD`, with nothing written. A lock that is not active is returned
/// as read, and its own transition decides.
fn orphaned_now(
    rec: &WriterLockRecord,
    observed: Option<Observed>,
    now: UnixMillis,
) -> Result<WriterLockRecord, NvStxError> {
    if rec.state != WriterLockState::Active {
        return Ok(rec.clone());
    }
    // SEAM-06 INV-LK-36: no observation (a first sight, or a restart) only starts the caller's clock; never early
    let Some(o) = observed else {
        return Err(refuse(lk::LK_LOCK_HELD));
    };
    let t = orphan(rec, o.heartbeat_seq, o.record_revision, o.elapsed_ms, now)
        .map_err(|r| refuse(r.code()))?;
    if !t.changed {
        return Err(refuse(lk::LK_LOCK_HELD));
    }
    Ok(t.record)
}

/// The orphaning and the reconcile or break it serves are one write at the revision read (`put_if_revision`), so the
/// stored revision becomes the read one + 1, as the store assigns it, never + 2. The `0x18` row then moves from the
/// read state to the final one: no orphaned row is left behind.
fn one_write(read: &WriterLockRecord, mut t: Transition) -> Result<Transition, NvStxError> {
    if t.changed {
        t.record.record_revision = read
            .record_revision
            .checked_add(1)
            .ok_or_else(|| refuse(lk::LK_UNSUPPORTED_RECORD))?;
    }
    Ok(t)
}

/// What one storage process records of a lock after an operation, or after a refusal that left it active (SEAM-06
/// §3.11 step 2): the record's current state, `heartbeat_seq` and `record_revision`, read from a fresh snapshot. A
/// read only: nothing is written, nothing is locked. `None` when the key has no lock record.
///
/// # Errors
/// As [`writer_lock`]'s reads: `ERR_CONCEALED_NOT_FOUND` for a bucket that is not the context's; a stored record that
/// does not decode keeps its MD class; any other store error unchanged.
pub async fn observe<Md: MetadataAuthority>(
    md: &Md,
    req: &LockRequest<'_>,
) -> Result<Option<WriterLockRecord>, NvStxError> {
    match req.ctx.bucket() {
        Some(b) if b.bucket == req.bucket => {}
        _ => return Err(refuse(err::ERR_CONCEALED_NOT_FOUND)),
    }
    let scope = MetadataScope::from_verified(req.ctx, ScopePurpose::ObjectIo)?;
    let mut txn = md
        .begin(&scope, TxnOptions::publication(req.ctx.deadline()))
        .await?;
    let read = txn
        .get::<WriterLock>(&WriterLockKey {
            bucket: req.bucket,
            key: req.key.clone(),
        })
        .await;
    let _ = txn.rollback().await;
    read?
        .as_ref()
        .map(|v| to_record(&v.record, v.revision))
        .transpose()
}

/// The key's current object version, read in this transaction: `None` when there is no head, no current version or a
/// current delete marker (SEAM-06 §3.6 `base_generation`, informational).
async fn base_generation<T: GuardedTxn + Send>(
    txn: &mut T,
    req: &LockRequest<'_>,
) -> Result<Option<InternalGenerationId>, NvStxError> {
    let head = txn
        .get::<ObjectHead>(&ObjectHeadKey {
            bucket: req.bucket,
            key: req.key.clone(),
        })
        .await?;
    Ok(match head {
        Some(h)
            if !h.record.current.is_empty()
                && h.record.current_kind == EntryKind::Object as i32 =>
        {
            Some(id16(&h.record.current)?)
        }
        _ => None,
    })
}

fn malformed(what: &'static str) -> NvStxError {
    tracing::error!(
        field = what,
        "io.writer_lock: a stored writer-lock field does not convert"
    );
    refuse(md::MD_VALUE_MALFORMED)
}

fn id16<K: nv_stx_types::id::IdKind>(v: &[u8]) -> Result<nv_stx_types::id::TypedId<K>, NvStxError> {
    let b: [u8; 16] = v.try_into().map_err(|_| malformed("id"))?;
    nv_stx_types::id::TypedId::from_bytes(b).map_err(|_| malformed("id"))
}

/// The stored body as the SEAM-06 record; `revision` is the §3.5 header's `record_revision`. An unknown format, kind
/// or state is carried as such, and the transition refuses it `LK_UNSUPPORTED_RECORD` (INV-LK-47).
fn to_record(b: &WriterLock, revision: u64) -> Result<WriterLockRecord, NvStxError> {
    let opt = |v: &[u8]| -> Result<Option<InternalGenerationId>, NvStxError> {
        if v.is_empty() {
            Ok(None)
        } else {
            id16(v).map(Some)
        }
    };
    let code = |v: u32| u8::try_from(v).unwrap_or(u8::MAX);
    Ok(WriterLockRecord {
        format_version: u16::try_from(b.format_version).unwrap_or(u16::MAX),
        kind: LockKind::from_code(code(b.kind)),
        state: WriterLockState::from_code(code(b.state)),
        owner_principal: id16(&b.owner_principal)?,
        owner_session: id16(&b.owner_session)?,
        client_session_label: if b.client_session_label.is_empty() {
            None
        } else {
            Some(
                ClientSessionLabel::new(&b.client_session_label)
                    .ok_or_else(|| malformed("client_session_label"))?,
            )
        },
        fencing_counter: FencingCounter::new(b.fencing_counter)
            .ok_or_else(|| malformed("fencing_counter"))?,
        acquired_epoch: NamespaceEpoch::new(b.acquired_epoch)
            .ok_or_else(|| malformed("acquired_epoch"))?,
        base_generation: opt(&b.base_generation)?,
        last_published_generation: opt(&b.last_published_generation)?,
        lock_policy_generation: LockPolicyGeneration::new(b.lock_policy_generation)
            .ok_or_else(|| malformed("lock_policy_generation"))?,
        token_key_generation: LockTokenKeyGeneration::new(b.token_key_generation)
            .ok_or_else(|| malformed("token_key_generation"))?,
        heartbeat_seq: b.heartbeat_seq,
        heartbeat_interval_ms: b.heartbeat_interval_ms,
        orphan_after_ms: b.orphan_after_ms,
        acquired_at: UnixMillis::from_millis(b.acquired_at_ms),
        last_heartbeat_at: UnixMillis::from_millis(b.last_heartbeat_at_ms),
        state_changed_at: UnixMillis::from_millis(b.state_changed_at_ms),
        idempotency: b
            .idempotency
            .iter()
            .map(|e| {
                let key_digest: [u8; 32] = e
                    .key_digest
                    .as_slice()
                    .try_into()
                    .map_err(|_| malformed("idempotency.key_digest"))?;
                match e.op {
                    1 => Ok(IdempotencyEntry {
                        key_digest,
                        op: LockAction::Acquire,
                    }),
                    4 => Ok(IdempotencyEntry {
                        key_digest,
                        op: LockAction::Reconcile,
                    }),
                    _ => Err(malformed("idempotency.op")),
                }
            })
            .collect::<Result<_, _>>()?,
        record_revision: revision,
    })
}

/// The SEAM-06 record as the stored body (the revision travels in the §3.5 header).
fn to_body(r: &WriterLockRecord) -> WriterLock {
    WriterLock {
        format_version: u32::from(r.format_version),
        kind: u32::from(r.kind.code()),
        state: u32::from(r.state.code()),
        owner_principal: r.owner_principal.as_bytes().to_vec(),
        owner_session: r.owner_session.as_bytes().to_vec(),
        client_session_label: r
            .client_session_label
            .as_ref()
            .map(|l| l.as_str().to_owned())
            .unwrap_or_default(),
        fencing_counter: r.fencing_counter.get(),
        acquired_epoch: r.acquired_epoch.get(),
        base_generation: r
            .base_generation
            .map(|g| g.as_bytes().to_vec())
            .unwrap_or_default(),
        last_published_generation: r
            .last_published_generation
            .map(|g| g.as_bytes().to_vec())
            .unwrap_or_default(),
        lock_policy_generation: r.lock_policy_generation.get(),
        token_key_generation: r.token_key_generation.get(),
        heartbeat_seq: r.heartbeat_seq,
        heartbeat_interval_ms: r.heartbeat_interval_ms,
        orphan_after_ms: r.orphan_after_ms,
        acquired_at_ms: r.acquired_at.as_millis(),
        last_heartbeat_at_ms: r.last_heartbeat_at.as_millis(),
        state_changed_at_ms: r.state_changed_at.as_millis(),
        idempotency: r
            .idempotency
            .iter()
            .map(|e| BodyEntry {
                key_digest: e.key_digest.to_vec(),
                op: match e.op {
                    LockAction::Acquire => 1,
                    // slice 3: the SEAM-03 0x0602 action code 4
                    LockAction::Reconcile => 4,
                },
            })
            .collect(),
    }
}

#[cfg(test)]
#[path = "writer_lock_tests.rs"]
mod tests;
