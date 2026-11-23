//! WP-D0-13 task 6 (basic CP-017), the bed's reclaimer. Every transaction that leaves records for CP-017 (an
//! unversioned overwrite, a DELETE, an Abort, a chunked PUT's first chunk staging) commits a durable `gc.handoff`
//! outbox event with it (object-io `gc_handoff`; the XO's ruling of 7 November 2026). Every [`RECLAIM_TICK`] a
//! background thread ([`Reclaimer::run_once`]) consumes each partition of each namespace it has seen on its persisted
//! OutboxConsumer cursor (object-io `reclaim::consume_handoffs`: the rechecked retire paths, in order, the cursor
//! advanced after them), then sweeps the namespace: a segment whose every record has been `Retiring` for
//! [`RECLAIM_DELAY`] is unlinked by CP-014 under the kernel's RECLAIM scope (object-io `reclaim::{plan_sweep,
//! apply_sweep}`). Nothing is queued in memory: a lost reply, a restart or a burst no longer drops a handoff.
//!
//! The delay is SEAM-05 §3.23's conservative reclamation delay (default 1 hour): a GET that resolved the old version
//! before the overwrite finishes long before its records go. `NVSTX_BED_RECLAIM_DELAY_S` shortens it on a bed only
//! ([`Reclaimer::from_env`], `bed-config-source`; the module compiles in every `data-path` build since P3b-2 S4, and a
//! product host takes [`Reclaimer::product`], which reads no environment variable).
//!
//! The namespace's scope comes from the latest request context and capability noted for it (the kernel minted both;
//! the maintenance scope changes only the deadline, `MetadataScope::for_maintenance`). Residual: after a restart a
//! namespace's handoffs and sweep resume once any request in it notes it (the cursor then picks up where it stood).
//!
//! Orphans: every PUT and UploadPart notes its namespace and holds its staging lease in [`Reclaimer::live`] while it
//! runs; the sweep also takes a record with no RecordDirectory row once no request holds its lease and the namespace's
//! in-memory clock has seen it absent for the same delay (object-io `reclaim::Orphans`). A chunked PUT's staged chunks
//! are retired from its handoff only once no request holds its lease and no version of its generation exists.
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_cp_017_gc::compaction::{AllocationPlanners, Candidate, CompactionPolicy};
use nv_stx_encoded_store::store::{EncodedStore, StoreScope};
use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_OUTBOX_READ, MetadataAuthority, MetadataScope, OUTBOX_PARTITIONS,
    OutboxClassPage, OutboxEventKey, ScopePurpose, TxnOptions, outbox_classes_page,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::OutboxEvent;
use nv_stx_object_io::pipeline::ec::ParityCoder;
use nv_stx_object_io::pipeline::get::scrub_stripe;
use nv_stx_object_io::pipeline::reclaim::{
    COMPACTION_OPS, LiveLeases, OUTBOX_RETENTION_NS, OrphanClock, Orphans, RECLAIM_CONSUMER,
    REPAIR_OPS, TRIM_BATCH, apply_compaction, apply_migration, apply_sweep, consume_handoffs,
    plan_migration, plan_pass_from, trim_outbox,
};
use nv_stx_object_io::pipeline::repair::{
    Admit, CopyIntent, Marked, REPAIR_QUEUE_CAP, RepairQueue, Repaired, Suspect,
    mark_under_protected, repair_copy, repair_member,
};
use nv_stx_object_io::pipeline::scrub_open::{
    MintedOpen, SCRUB_OPENS_PER_PASS, ScrubOpen, ScrubOpenBudget, ScrubOpenMint,
};
use nv_stx_object_io::pipeline::seal::RecordOpener;
use nv_stx_object_io::pipeline::stripe_auth::DescriptorAuth;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{CommitId, CommitKind, RecordId};

use super::entropy::OsEntropy;

/// SEAM-05 §3.23: the conservative reclamation delay, default 1 hour.
pub(crate) const RECLAIM_DELAY: Duration = Duration::from_secs(3_600);
/// SEAM-05 §3.25: the reclaimer runs every 60 s.
pub(crate) const RECLAIM_TICK: Duration = Duration::from_secs(60);
/// S4.4 task 5b: the shortest window in which a move is remembered (no move back; its bytes counted as shed).
pub(crate) const REBALANCE_MIN_WINDOW: Duration = Duration::from_secs(60);
/// S4.4 task 5b (XO MAJOR): the default of `[rebalance] bytes_per_pass`, the bytes one reclaimer pass may move.
pub(crate) const REBALANCE_BYTES_PER_PASS: u64 = 1 << 30;

/// S4.4 task 5b (WP-D3-04 task 5, rebalance): which pools a rebalance may move a namespace's data from and to, from the
/// data path's capacity readings (serve.rs). CP-013 proposes the destination and the kernel guard validates it.
pub(crate) trait Rebalance: Send + Sync {
    /// The pool holding `allocation`.
    fn pool_of(&self, allocation: [u8; 16]) -> Option<[u8; 16]>;
    /// Whether the pool holding `allocation` is past high-water on its fresh capacity reading once `shed` bytes, moved
    /// off it and not yet reclaimed, are counted as free: a rebalance source.
    fn past_high_water(&self, allocation: [u8; 16], shed: u64) -> bool;
    /// The allocation of `ns`, with its pool, that `need` bytes of `ns`'s data in `allocation` move to: another pool
    /// that stays at or below its high-water line after the move, so a rebalance never fills its repair reserve.
    fn destination(
        &self,
        allocation: [u8; 16],
        ns: ([u8; 16], [u8; 16]),
        need: u64,
    ) -> Option<([u8; 16], [u8; 16])>;
}
/// Outbox pages one partition's consumer reads per pass (each its own transactions), so one busy partition never
/// holds the pass; the rest is read on the next pass.
const PAGES_PER_PASS: usize = 16;
/// Namespaces remembered for the sweep.
const NAMESPACES_CAP: usize = 1_024;
/// Each reclamation step's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(30);

/// Outbox retention (SEAM-03 §3.12): the consumers whose cursors hold the outbox trim. The audit sealer must seal every
/// `audit.required` event, and CP-017 must act on every `gc.handoff` (a dropped one leaks its records).
pub(crate) const MANDATORY_CONSUMERS: [&str; 2] = [super::audit_sealer::CONSUMER, RECLAIM_CONSUMER];

/// One WARN per namespace per this long when a mandatory consumer holds the trim.
const HELD_WARN_EVERY: Duration = Duration::from_secs(3_600);

/// Optional outbox consumers (the committed feed, the content-type index) reset past a trimmed prefix.
static FEED_GAP_RESETS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// How many times an optional consumer reset past a trimmed prefix since start.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn feed_gap_resets() -> u64 {
    FEED_GAP_RESETS.load(core::sync::atomic::Ordering::Relaxed)
}

/// An optional consumer's read of `partition` after its cursor `acked` (SEAM-03 `outbox_after`). On `MD_FEED_GAP`
/// (the retention trim passed the cursor) it reads from the first retained event instead, with one WARN and the
/// [`feed_gap_resets`] counter; the caller's cursor then advances past the gap with the page. The events it missed are
/// gone for this consumer (FPC §4.1).
///
/// # Errors
/// As `outbox_after`, other than `MD_FEED_GAP`.
pub(crate) async fn outbox_after_or_reset<T: GuardedTxn + Send>(
    t: &mut T,
    consumer: &str,
    partition: u16,
    acked: u64,
    limit: u32,
) -> Result<Vec<(OutboxEventKey, OutboxEvent)>, NvStxError> {
    match t.outbox_after(partition, acked, limit).await {
        Err(e) if e.code() == nv_stx_errors::md::MD_FEED_GAP => {
            let rows = t.outbox_from(partition, 1, limit).await?;
            FEED_GAP_RESETS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                consumer,
                partition,
                acked,
                first_retained = rows.first().map(|(k, _)| k.commit_order),
                "exec: an optional outbox consumer is behind the retained history; it resets to the first retained event"
            );
            Ok(rows)
        }
        r => r,
    }
}

/// [`outbox_after_or_reset`] with SEAM-03's class filter (`outbox_class_after`): an optional consumer of one event class
/// that the retention trim has passed reads from the first retained event instead (one WARN, [`feed_gap_resets`]),
/// and its page still says how far the read went, so its cursor moves past the other classes.
///
/// # Errors
/// As `outbox_class_after`, other than `MD_FEED_GAP`.
pub(crate) async fn outbox_class_after_or_reset<T: GuardedTxn + Send>(
    t: &mut T,
    consumer: &str,
    partition: u16,
    acked: u64,
    limit: u32,
    class: EventClass,
) -> Result<OutboxClassPage, NvStxError> {
    outbox_classes_after_or_reset(t, consumer, partition, acked, limit, &[class]).await
}

/// [`outbox_class_after_or_reset`] over a set of classes (S4.2 (h): the built-in index reads `object.committed` and
/// the removal classes in one page); SEAM-03's `outbox_classes_page` over the same `outbox_after` read.
///
/// # Errors
/// As `outbox_after`, other than `MD_FEED_GAP`.
pub(crate) async fn outbox_classes_after_or_reset<T: GuardedTxn + Send>(
    t: &mut T,
    consumer: &str,
    partition: u16,
    acked: u64,
    limit: u32,
    classes: &[EventClass],
) -> Result<OutboxClassPage, NvStxError> {
    match t.outbox_after(partition, acked, limit).await {
        Ok(run) => Ok(outbox_classes_page(run, acked, limit, classes)),
        Err(e) if e.code() == nv_stx_errors::md::MD_FEED_GAP => {
            let rows = t.outbox_from(partition, 1, limit).await?;
            FEED_GAP_RESETS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            tracing::warn!(
                consumer,
                partition,
                acked,
                first_retained = rows.first().map(|(k, _)| k.commit_order),
                "exec: an optional outbox consumer is behind the retained history; it resets to the first retained event"
            );
            Ok(outbox_classes_page(rows, acked, limit, classes))
        }
        Err(e) => Err(e),
    }
}

/// A namespace's (tenant, namespace) bytes.
type NamespaceKey = ([u8; 16], [u8; 16]);

struct Inner {
    /// Each namespace's latest kernel-minted context and capability, and its orphans' first sightings.
    namespaces: HashMap<NamespaceKey, Space>,
}

#[derive(Clone)]
struct Space {
    ctx: RequestContext,
    capability: [u8; 16],
    clock: Arc<OrphanClock>,
}

impl Inner {
    fn note(&mut self, ctx: &RequestContext, capability: [u8; 16]) {
        let scope = ctx.scope();
        let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
        if let Some(space) = self.namespaces.get_mut(&ns) {
            space.ctx = ctx.clone();
            space.capability = capability;
        } else if self.namespaces.len() < NAMESPACES_CAP {
            self.namespaces.insert(
                ns,
                Space {
                    ctx: ctx.clone(),
                    capability,
                    clock: Arc::new(OrphanClock::monotonic()),
                },
            );
        }
    }
}

/// q87 MP2c: the low-water mark of one pass, for CP-017's upload gate (object-io `reclaim_upload`): a TSO taken
/// before the pass consumes anything. Until MP2b no one-sync Complete exists (Complete and Abort are two-sync, each
/// published before its answer), so every write ordered before it is published; and every stamp the gate writes during
/// the pass is later, so an upload is reclaimed on a later pass, never in the pass that stamps it. [`Reclaimer::pass_floor`]
/// lowers it to the local one-sync window's floor (q87 MP2b). A store error is 0 (nothing due this pass; the cursor holds and the next pass retries).
async fn pass_lwm<M: MetadataAuthority>(md: &M, scope: &MetadataScope) -> u64 {
    match md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await
    {
        Ok(txn) => {
            let ts = txn.start_ts();
            let _ = txn.rollback().await;
            ts
        }
        Err(e) => {
            tracing::warn!(code = %e.code(), "exec: no TSO for the reclaim pass's low-water mark; nothing is due");
            0
        }
    }
}

/// (S4.18 T4-3f-2b) A namespace's open restore as the reclaimer reads it ([`open_restore_lease`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenRestore {
    pub(crate) restore: nv_stx_types::id::RestoreId,
    pub(crate) state: nv_stx_metadata::records::restore::RestoreRecordState,
    /// Its stage generation (field 17; 0 for none yet).
    pub(crate) generation: u64,
    /// Its record lease (field 32).
    pub(crate) lease: nv_stx_types::id::StagingLeaseId,
}

impl OpenRestore {
    /// A completed restore awaiting promotion (Verified, or Promoting): held by its state alone, until a committed
    /// promotion or abort ends it (nv-stx's condition C2), never on age.
    pub(crate) fn held_by_state(&self) -> bool {
        use nv_stx_metadata::records::restore::RestoreRecordState::{Promoting, Verified};
        matches!(self.state, Verified | Promoting)
    }
}

/// (S4.18 T4-3f-2a; nv-stx's Q-S05-1 ruling) The record lease (RestoreRecord field 32) of the namespace's open restore,
/// read once per pass per namespace (condition (c)) in one read-only transaction: `Some` only while the namespace's
/// RestoreHead names a restore that is not terminal (Staging, Staged, Verified or Promoting) and carries a lease;
/// `None` for no open restore, a terminal one (Failed or Aborted, even with its discard pending) or one with no lease
/// yet. The caller holds it by state (Verified, Promoting) or while the restore's driver renews it (Staging, Staged;
/// condition (a)).
///
/// # Errors
/// The store's error, `MD_VALUE_MALFORMED` for a head naming a missing restore or a lease that is not an ID: the caller
/// takes no orphan in that namespace this pass (condition (b), fail closed).
pub(crate) async fn open_restore_lease<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
) -> Result<Option<OpenRestore>, nv_stx_metadata::authority::MdError> {
    use nv_stx_metadata::authority::{RestoreHeadKey, RestoreRecordKey};
    use nv_stx_metadata::records::restore::{RestoreHead, RestoreRecord, RestoreRecordState};
    let malformed = |why: &'static str| {
        nv_stx_metadata::authority::MdError::from(
            nv_stx_metadata::error::MdCodecError::ValueMalformed(why),
        )
    };
    let namespace = scope
        .namespace_id()
        .ok_or_else(|| malformed("reclaim scope names no namespace"))?;
    let mut txn = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let answer = async {
        let Some(open) = txn
            .get::<RestoreHead>(&RestoreHeadKey { namespace })
            .await?
            .and_then(|h| h.record.open)
        else {
            return Ok(None);
        };
        let restore = <[u8; 16]>::try_from(open.as_slice())
            .ok()
            .and_then(|b| nv_stx_types::id::RestoreId::from_bytes(b).ok())
            .ok_or_else(|| malformed("restore head open is not a RestoreId"))?;
        let held = txn
            .get::<RestoreRecord>(&RestoreRecordKey { restore })
            .await?
            .ok_or_else(|| malformed("the restore head names a restore that is not there"))?
            .record;
        let state = match RestoreRecordState::try_from(held.state) {
            Ok(
                s @ (RestoreRecordState::Staging
                | RestoreRecordState::Staged
                | RestoreRecordState::Verified
                | RestoreRecordState::Promoting),
            ) => s,
            _ => return Ok(None),
        };
        if held.record_lease.is_empty() {
            return Ok(None);
        }
        let lease = <[u8; 16]>::try_from(held.record_lease.as_slice())
            .ok()
            .and_then(|b| nv_stx_types::id::StagingLeaseId::from_bytes(b).ok())
            .ok_or_else(|| malformed("restore record_lease is not a StagingLeaseId"))?;
        Ok(Some(OpenRestore {
            restore,
            state,
            generation: held.stage_generation,
            lease,
        }))
    }
    .await;
    let _ = txn.rollback().await;
    answer
}

/// (S4.18 T4-3f-2a) Namespace passes that took no orphan because their open restore could not be read
/// ([`open_restore_lease`] failed). Process-wide.
pub(crate) static RESTORE_LEASE_READ_SKIPS: core::sync::atomic::AtomicU64 =
    core::sync::atomic::AtomicU64::new(0);

/// What one [`Reclaimer::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ReclaimRun {
    pub(crate) retired_rows: usize,
    pub(crate) unlinked_segments: usize,
    /// S4.3 slice 2: live records compaction relocated (their rows switched to the copies).
    pub(crate) relocated_records: usize,
    /// S4.4 slice 1: mostly-dead segments the sweep proposed for compaction.
    pub(crate) compact_candidates: usize,
    /// S4.4 slice 1: candidates the CP-017 planner held back for the pass's segment budget or its byte rate.
    pub(crate) compact_deferred: usize,
    /// S4.4 task 5b: live records a rebalance moved to another pool (their rows switched to the copies there).
    pub(crate) migrated_records: usize,
    /// Outbox events the retention trim deleted.
    pub(crate) trimmed: usize,
    /// S4.12b R1a: lost erasure-coded data members (R1b: and parity members; R1c: and copies of copied records)
    /// rewritten and switched to their new copies.
    pub(crate) repaired_members: usize,
    /// S4.12b R1e: stripe members, data and parity (R1e-2), the scrub found unreadable (each offered for repair,
    /// repaired by a later pass).
    pub(crate) scrub_bad: usize,
    /// S4.4 slice 3 (WP-D3-04 task 1): records CP-016's segment scrub found corrupt that this pass routed to repair (an
    /// EC member's stripe scrubbed, or a copy queued from another copy); a single copy is not counted.
    pub(crate) scrub_routed: usize,
    /// S4.12b R1d: queued lost members whose pool is not open (a lost pool, no spare): reported under-protected
    /// (`nvstx_storage_underprotected_stripes`), never repaired onto another member's pool.
    pub(crate) under_protected: usize,
    /// S4.12b R1d-2: of those, members whose stripe now has more members lost than parity (it can no longer be
    /// rebuilt; logged at ERROR).
    pub(crate) unrecoverable: usize,
    /// S3.4 (SEAM-21 F7): expired quota reservations released (an abandoned PUT's bytes no longer counted).
    pub(crate) quota_released: usize,
    /// S4.19 metering-on follow-up (C3): usage delta rows folded into their buckets' shard 0.
    pub(crate) deltas_folded: usize,
    /// S4.12b part (b): lost data members of sealed stripes the scrub could not verify this pass (its budget or hold, the
    /// mint, a KMS refusal, a moved revocation sequence), and (arm main red, 19 November 2026) members of a namespace with
    /// a scrub opener whose read failed for a drive-class reason (an fd limit, a device error, a drive latched failed):
    /// not offered, not in `scrub_bad`, retried next pass.
    pub(crate) scrub_unverifiable: usize,
}

/// The namespaces CP-017's consumer and sweep visit, and the staging leases of the requests in flight.
pub(crate) struct Reclaimer {
    delay_ms: u64,
    inner: Mutex<Inner>,
    live: LiveLeases,
    /// Option (A): segments the start's replay left holding an answered PUT it did not publish (quarantined, refused,
    /// damaged or unverified): never reclaimed by this process, so their bytes are kept (XO follow-up to the
    /// promotion's review M3; review H2 on 78bda90b7). Every start finds them again: they stay off the replay floor.
    held: Mutex<std::collections::HashSet<[u8; 16]>>,
    /// C0b (XO ruling, 13 November 2026): namespaces whose start scan quarantined a region ([`Self::hold_orphans`]):
    /// their sweep takes no row-less record for the life of the process.
    held_orphans: Mutex<std::collections::HashSet<NamespaceKey>>,
    /// q87 MP2b: the process's one-sync window (`bench_ack::BenchAck`), set once when option (A) or the bench is on;
    /// each pass's low-water mark is lowered to its floor ([`Reclaimer::pass_floor`]).
    window: std::sync::OnceLock<Arc<super::bench_ack::BenchAck>>,
    /// Outbox retention (SEAM-03 §3.12): events trimmed, and trims a lagging mandatory consumer held, since start.
    trimmed: core::sync::atomic::AtomicU64,
    trim_held: core::sync::atomic::AtomicU64,
    /// When each namespace last warned of a held trim.
    held_warned: Mutex<HashMap<NamespaceKey, Instant>>,
    /// The pass's clock (P3b-2 S2: the bed's system clock, or the synced kernel clock): it times only the reclamation
    /// delay, never anything on disk (SEAM-04 INV-PF-41). A pass with no reading skips, reclaiming nothing.
    clock: crate::stamp::TickStamp,
    /// S4.4 slice 1 (WP-D3-04 task 3): CP-017's compaction planners, one per allocation (keyed by its ID), each picking
    /// which of its allocation's proposed segments a pass compacts (most dead first, its own per-pass segment budget
    /// and byte bucket, timed by the monotonic clock; pilot review HIGH and MED). Never held across an await.
    compaction: Mutex<AllocationPlanners<[u8; 16]>>,
    /// S4.12b R1a: the GET engine's repair queue ([`Reclaimer::set_repair_queue`]); each pass repairs the queued data
    /// members of each allocation it holds a compaction scope for, in the same task as the sweep (so a sweep never runs
    /// between a repair's rewrite and its row switch in this process; the switch re-reads the copy under its lock).
    repair: std::sync::OnceLock<Arc<RepairQueue>>,
    /// S4.12b R1e: the engine's parity coder ([`Reclaimer::set_parity_coder`]); with the repair queue, each pass scrubs
    /// the parity of the stripes its sample names.
    coder: std::sync::OnceLock<Arc<dyn ParityCoder>>,
    /// S4.12b C2 with the R1 fold: the engine's manifest-auth authenticator ([`Reclaimer::set_descriptor_auth`]); the
    /// scrub checks a sealed stripe's descriptor tag with it, and without it a sealed stripe's scrub is refused.
    descriptor_auth: std::sync::OnceLock<Arc<dyn DescriptorAuth>>,
    /// S4.12b R1e (XO M1): each allocation's scrub cursor, where its next pass's sample starts (object-io
    /// `scrub_window`); in memory, so a restart starts every allocation again from its first record.
    scrub_cursor: Mutex<HashMap<[u8; 16], usize>>,
    /// S4.12b M3 (XO ruling option A): the kernel's scrub mint and the namespaces with pools it seeds
    /// ([`Reclaimer::set_scrub_mint`]), so a namespace no request has noted is scrubbed too.
    scrub_mint: std::sync::OnceLock<Box<dyn ScrubMint>>,
    /// S1.19 B5-11: the torn tails the start scans found ([`Reclaimer::note_torn`]), each waiting for a pass that holds
    /// its namespace's RECLAIM scope ([`Reclaimer::seal_torn`]).
    torn: Mutex<Vec<TornTail>>,
    /// S4.4 slice 3 (WP-D3-04 task 1): the records CP-016's segment scrub found corrupt, by allocation
    /// ([`Reclaimer::suspect`]), each waiting for a pass that holds a scope of that allocation to route it to repair
    /// (an EC member to its stripe's scrub, a copy to the repair queue). In memory and bounded
    /// ([`SUSPECTS_PER_ALLOCATION`]); a restart's scrub finds the record again.
    suspects: Mutex<HashMap<[u8; 16], Vec<RecordId>>>,
    /// S4.12b part (b): the GET engine's record opener (CP-011's; [`Reclaimer::set_record_opener`]); with the scrub mint,
    /// the scrub verifies and offers a sealed stripe's lost data member. Without it such a member is found, not offered.
    opener: std::sync::OnceLock<Arc<dyn RecordOpener>>,
    /// S4.12b part (b): passes run since start (nv-stx7's R2 counts "the next full pass" by it).
    passes: core::sync::atomic::AtomicU64,
    /// S4.12b part (b) (nv-stx7's R2): each namespace whose scrub opens a busy KMS answer stopped, with the pass and the
    /// monotonic time of the stop: not opened again until a later full pass at least [`Reclaimer::open_hold`] on.
    open_holds: Mutex<HashMap<NamespaceKey, (u64, Instant)>>,
    /// (S4.18 T4-3f-2b) Each namespace whose last pass held a completed restore by its state, with that restore and
    /// when a pass first held it ([`Reclaimer::note_held_by_state`]).
    held_by_state: Mutex<HashMap<NamespaceKey, ([u8; 16], Instant)>>,
    /// (S4.18 T4-3f-2b) The restores this process started and stages (the process's `open_stages()`; a test's own):
    /// a staging restore's record lease is renewed only while its stage lease here is live.
    stages: Arc<crate::recovery_methods::stage::OpenStages>,
    /// S4.12b part (b): [`SCRUB_OPEN_HOLD`] (tests shorten it).
    open_hold: Mutex<Duration>,
    /// (S3.9 slice 5b) Whether this process runs the `job.requested` feed ([`Reclaimer::hold_requested`]): only then is
    /// its consumer one of the trim's holders ([`Reclaimer::held_consumers`]).
    requested_held: core::sync::atomic::AtomicBool,
    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): a pass's scrub sample named an erasure-coded stripe and this reclaimer has no
    /// parity coder, so its members are neither scrubbed nor repaired ([`Reclaimer::uncoded_stripes_seen`]); ERROR once.
    uncoded_stripes: core::sync::atomic::AtomicBool,
    /// S4.4 task 5b: where a rebalance may move data, and the bytes one pass may move ([`Reclaimer::set_rebalance`]);
    /// none, no rebalance.
    rebalance: std::sync::OnceLock<(Arc<dyn Rebalance>, u64)>,
    /// S4.4 task 5b: the moves of the last [`Reclaimer::rebalance_window`]: no move goes back against one (XO L2), and
    /// each one's bytes count as shed by its source until the sweep has reclaimed them.
    moves: Mutex<Vec<Move>>,
}

/// S4.4 task 5b: one segment a rebalance moved, `bytes` from pool `from` to pool `to`, at `at`.
#[derive(Clone, Copy, Debug)]
struct Move {
    from: [u8; 16],
    to: [u8; 16],
    bytes: u64,
    at: Instant,
}

/// S4.4 task 5b (XO MAJOR): one reclaimer pass's rebalance budget: the bytes it may still move, and those it moved.
#[derive(Clone, Copy, Debug)]
pub(crate) struct PassBudget {
    pub(crate) left: u64,
    pub(crate) moved: u64,
}

/// (S3.9 slice 5b; SEAM-03 owner nv-stx5's condition 1 of 18 November 2026) The `job.requested` feed's consumer as a
/// trim holder of its one class: an unacknowledged request event (and so everything after it in its partition) waits
/// for it, as `cp023.metering` holds `metering.evidence`. Class-held, never in [`MANDATORY_CONSUMERS`]: a mandatory
/// consumer with no cursor row holds its partition at order 0 (object-io `trim_outbox`), so every namespace this feed
/// never drained would stop trimming; a class-held one with no row holds only from its class's first event.
pub(crate) const REQUESTED_HELD: (&str, nv_stx_metadata::outbox::EventClass) = (
    super::committed_feed::FeedKind::REQUESTED.consumer,
    nv_stx_metadata::outbox::EventClass::JobRequested,
);

/// S4.12b part (b) (nv-stx7's R2): after a `RATE_LIMITED` or `UNAVAILABLE` answer to a scrub's unwrap, the namespace's
/// scrub opens wait for the next full pass and at least this long.
pub(crate) const SCRUB_OPEN_HOLD: Duration = Duration::from_secs(60);

/// S4.12b part (b): one namespace's per-stripe scrub-open mint, over the host's [`ScrubMint`] (the kernel's
/// `mint_scrub_open_context`); never a noted request context (nv-stx's (b)).
struct NamespaceOpenMint<'a> {
    mint: &'a dyn ScrubMint,
    scope: nv_stx_types::scope::NamespaceScope,
}

impl ScrubOpenMint for NamespaceOpenMint<'_> {
    fn mint(&self, bucket: nv_stx_types::id::BucketId) -> MintedOpen<'_, Arc<RequestContext>> {
        self.mint.mint_open(self.scope, bucket)
    }
}

/// S4.4 slice 3: the most corrupt records one allocation keeps waiting for a pass ([`Reclaimer::suspect`]); a record
/// over the bound stays reported and held only: the scrub skips a held segment, so it is routed again only after a
/// restart (or by a GET that finds it lost).
pub(crate) const SUSPECTS_PER_ALLOCATION: usize = 64;

/// S1.19 B5-11 (SEAM-04 §3.19 step 3): a torn tail the start's scan found in `segment` of `allocation` at `offset`, of
/// namespace `ns`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct TornTail {
    pub(crate) ns: ([u8; 16], [u8; 16]),
    pub(crate) allocation: [u8; 16],
    pub(crate) segment: [u8; 16],
    pub(crate) offset: u64,
}

/// What one [`Reclaimer::seal_torn`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct TornRun {
    /// Torn tails truncated and sealed by this pass.
    pub(crate) sealed: usize,
    /// Torn offsets a RecordDirectory entry references: corruption, alarmed, bytes kept, segment held.
    pub(crate) referenced: usize,
    /// Seals CP-014 refused (the bytes before the cut do not end there, another owner): alarmed, kept, held.
    pub(crate) refused: usize,
    /// Tails left for a later pass (no request has noted the namespace yet, or a read failed).
    pub(crate) waiting: usize,
}

/// One namespace's scrub authority for one pass: the kernel's scrub context and the capability its store scopes name.
pub(crate) struct ScrubSpace {
    pub(crate) ctx: Arc<RequestContext>,
    pub(crate) capability: [u8; 16],
}

/// S4.4 slice 3: where one pass routes the corrupt records CP-016's scrub found ([`Reclaimer::route_suspect`]): the
/// repair queue and parity coder, the namespace's context and the capability its scopes name, and its READ scopes.
struct Route<'a> {
    queue: &'a Arc<RepairQueue>,
    coder: &'a Arc<dyn ParityCoder>,
    origin: &'a Arc<RequestContext>,
    reads: &'a [Arc<StoreScope>],
    cap: [u8; 16],
    /// S4.12b part (b): the namespace's scrub-open state for this pass (the same opener, per-stripe mint and budget,
    /// with its hold, as the sampled scrub's), so a suspect's stripe scrub verifies a sealed lost data member under
    /// the same rules; `None` when the pass has no opener or mint.
    open: Option<&'a ScrubOpen<'a>>,
}

/// What [`ScrubMint::mint`] answers.
pub(crate) type ScrubMinted<'a> =
    std::pin::Pin<Box<dyn std::future::Future<Output = Option<ScrubSpace>> + Send + 'a>>;

/// S4.12b M3 (XO ruling option A; SEAM-14 owner nv-stx7's ruling, 16 November 2026): the namespaces with pools on this
/// node, and the read-only scrub context the kernel mints for one of them from a live view read now
/// (`nv_stx_kernel::authority::mint_scrub_context`). Each pass mints afresh, so a revoked or retired namespace is
/// refused and skipped, and nothing is held between passes.
pub(crate) trait ScrubMint: Send + Sync {
    /// The (tenant, namespace) of every allocation on an open pool.
    fn seeds(&self) -> Vec<nv_stx_types::scope::NamespaceScope>;
    /// The kernel's scrub context for `scope` and a fresh capability; `None` when the view is not read or the kernel
    /// refuses the mint (logged by the port).
    fn mint(&self, scope: nv_stx_types::scope::NamespaceScope) -> ScrubMinted<'_>;
    /// S4.12b part (b) (SEAM-14/SEAM-15 owner nv-stx7's conditions 1-3): the kernel's scrub-open context for `bucket` of
    /// `scope` (`nv_stx_kernel::authority::mint_scrub_open_context`), minted now from a live view read now, with a fresh
    /// request ID and a bounded deadline, for one stripe's open. `None` (the default) when there is none: no sealed
    /// member is opened, and it stays unverifiable.
    fn mint_open(
        &self,
        scope: nv_stx_types::scope::NamespaceScope,
        bucket: nv_stx_types::id::BucketId,
    ) -> MintedOpen<'_, Arc<RequestContext>> {
        let _ = (scope, bucket);
        Box::pin(async { None })
    }
}

/// S4.4 task 4 (WP-D3-04; SEAM-16 INV-EXT-64, CT-EXT-68): admits a planner's selection (CP-017's compaction `chosen`,
/// CP-016's scrub picks) only as positions in the list the host built for it, from its own scoped scan of one
/// allocation in this pass: each index in range, once, in the planner's order. A planner sees counts and sizes only and
/// returns indices, so it cannot name another allocation, a locator or a generation; an index out of range or repeated
/// is dropped here, and what is applied is rechecked row by row under lock at use (`apply_compaction`, the repair's
/// switch).
pub(crate) fn admit_selection(chosen: &[usize], len: usize) -> Vec<usize> {
    let mut seen = std::collections::HashSet::with_capacity(chosen.len());
    let admitted: Vec<usize> = chosen
        .iter()
        .copied()
        .filter(|&i| i < len && seen.insert(i))
        .collect();
    if admitted.len() != chosen.len() {
        tracing::warn!(
            chosen = chosen.len(),
            admitted = admitted.len(),
            candidates = len,
            "exec: a planner's selection named positions out of range or more than once; dropped"
        );
    }
    admitted
}

fn mint() -> Result<CommitId, NvStxError> {
    // SEAM-02 INV-DM-24: kernel-issued and random; an entropy failure is an error, never a substitute
    ids::mint::<Storage, CommitKind>(&mut OsEntropy::new())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

impl Reclaimer {
    /// A reclaimer whose rows become reclaimable `delay` after they are retired, timed by `clock`.
    pub(crate) fn new(delay: Duration, clock: crate::stamp::StampClock) -> Self {
        Self {
            delay_ms: u64::try_from(delay.as_millis()).unwrap_or(u64::MAX),
            inner: Mutex::new(Inner {
                namespaces: HashMap::new(),
            }),
            live: LiveLeases::default(),
            held: Mutex::new(std::collections::HashSet::new()),
            held_orphans: Mutex::new(std::collections::HashSet::new()),
            window: std::sync::OnceLock::new(),
            trimmed: core::sync::atomic::AtomicU64::new(0),
            trim_held: core::sync::atomic::AtomicU64::new(0),
            held_warned: Mutex::new(HashMap::new()),
            clock: crate::stamp::TickStamp::new(clock, "reclaim"),
            compaction: Mutex::new(AllocationPlanners::new(CompactionPolicy::default())),
            repair: std::sync::OnceLock::new(),
            coder: std::sync::OnceLock::new(),
            descriptor_auth: std::sync::OnceLock::new(),
            scrub_cursor: Mutex::new(HashMap::new()),
            scrub_mint: std::sync::OnceLock::new(),
            torn: Mutex::new(Vec::new()),
            rebalance: std::sync::OnceLock::new(),
            moves: Mutex::new(Vec::new()),
            suspects: Mutex::new(HashMap::new()),
            opener: std::sync::OnceLock::new(),
            passes: core::sync::atomic::AtomicU64::new(0),
            open_holds: Mutex::new(HashMap::new()),
            held_by_state: Mutex::new(HashMap::new()),
            stages: crate::recovery_methods::stage::open_stages(),
            open_hold: Mutex::new(SCRUB_OPEN_HOLD),
            requested_held: core::sync::atomic::AtomicBool::new(false),
            uncoded_stripes: core::sync::atomic::AtomicBool::new(false),
        }
    }

    /// S4.32 S4e-3 (SEAM-04 OD-PF-14 (b)): whether a pass found an erasure-coded stripe on this node with no parity coder
    /// to scrub or repair it (set by [`Self::run_once`]; never cleared).
    pub(crate) fn uncoded_stripes_seen(&self) -> bool {
        self.uncoded_stripes
            .load(core::sync::atomic::Ordering::Acquire)
    }

    /// Records [`Self::uncoded_stripes_seen`], at ERROR the first time: the node holds stripes it cannot repair.
    fn uncoded_stripes(&self, stripes: usize) {
        if !self
            .uncoded_stripes
            .swap(true, core::sync::atomic::Ordering::AcqRel)
        {
            tracing::error!(
                stripes,
                key = crate::ec::EC_PROVIDER_KEY,
                "exec: this node holds erasure-coded stripes and loaded no parity coder: their members are not \
                 scrubbed or repaired and a lost member fails its read; set [ec_provider] (the CP-012 library) to \
                 decode them (SEAM-04 OD-PF-14 (b))"
            );
        }
    }

    /// (S3.9 slice 5b) This process runs the `job.requested` feed (`[jobs] requested_events` on): from now on its
    /// consumer holds the trim of its class ([`REQUESTED_HELD`]). Never called with the switch off, so then the consumer
    /// is neither registered nor counted.
    pub(crate) fn hold_requested(&self) {
        self.requested_held
            .store(true, core::sync::atomic::Ordering::Release);
    }

    /// The trim's class-held consumers: `cp023.metering` always, and the `job.requested` feed's while it runs.
    pub(crate) fn held_consumers(
        &self,
    ) -> Vec<(&'static str, nv_stx_metadata::outbox::EventClass)> {
        let mut held = super::metering_consumer::HELD.to_vec();
        if self
            .requested_held
            .load(core::sync::atomic::Ordering::Acquire)
        {
            held.push(REQUESTED_HELD);
        }
        held
    }

    /// S4.12b part (b): the record opener the scrub verifies a sealed stripe's lost data member with (the GET engine's,
    /// CP-011's). Set once; whether this call set it.
    pub(crate) fn set_record_opener(&self, opener: Arc<dyn RecordOpener>) -> bool {
        self.opener.set(opener).is_ok()
    }

    /// The hold after a busy KMS answer ([`SCRUB_OPEN_HOLD`]; tests shorten it).
    #[cfg(test)]
    pub(crate) fn set_open_hold(&self, hold: Duration) {
        *self
            .open_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = hold;
    }

    fn open_hold(&self) -> Duration {
        *self
            .open_hold
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// S4.12b part (b) (nv-stx7's R2): namespace `ns`'s scrub-open budget for pass `pass`: held (no open) until a later
    /// full pass at least [`Self::open_hold`] after a busy KMS answer, else [`SCRUB_OPENS_PER_PASS`] opens.
    fn open_budget(&self, ns: &NamespaceKey, pass: u64) -> ScrubOpenBudget {
        let mut holds = self
            .open_holds
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(&(held_pass, at)) = holds.get(ns) {
            if pass <= held_pass || at.elapsed() < self.open_hold() {
                return ScrubOpenBudget::held();
            }
            holds.remove(ns);
        }
        ScrubOpenBudget::new(SCRUB_OPENS_PER_PASS)
    }

    /// S4.12b part (b) (nv-stx7's R2): records the end of namespace `ns`'s pass `pass` over `budget`: a busy answer
    /// holds the namespace from now.
    fn close_budget(&self, ns: NamespaceKey, pass: u64, budget: &ScrubOpenBudget) {
        if budget.busy_answered() {
            tracing::warn!(
                held_s = self.open_hold().as_secs(),
                "exec: a busy KMS answer stopped a namespace's scrub opens; they wait for a later pass"
            );
            self.open_holds
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(ns, (pass, Instant::now()));
        }
    }

    /// S4.4 slice 3 (WP-D3-04 task 1): CP-016's scrub found `record` corrupt in `allocation`. The next pass that holds a
    /// scope of that allocation routes it to repair (object-io `repair::suspects`). Whether it was kept (a record
    /// already waiting, or one over [`SUSPECTS_PER_ALLOCATION`], is not).
    pub(crate) fn suspect(&self, allocation: [u8; 16], record: RecordId) -> bool {
        let mut s = self
            .suspects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = s.entry(allocation).or_default();
        if list.contains(&record) || list.len() >= SUSPECTS_PER_ALLOCATION {
            return false;
        }
        list.push(record);
        true
    }

    /// S4.4 task 5a (XO condition; review M2): an intent the repair queue evicted, kept for routing whatever the
    /// allocation's [`SUSPECTS_PER_ALLOCATION`] bound (the queue's own bound, object-io `REPAIR_EVICTED_CAP`, limits
    /// how many come back per pass), so an evicted repair is never dropped.
    fn suspect_evicted(&self, allocation: [u8; 16], record: RecordId) {
        let mut s = self
            .suspects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let list = s.entry(allocation).or_default();
        if !list.contains(&record) {
            list.push(record);
        }
    }

    /// S4.4 slice 3: takes the records waiting in `allocation` ([`Reclaimer::suspect`]).
    fn take_suspects(&self, allocation: &[u8; 16]) -> Vec<RecordId> {
        self.suspects
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(allocation)
            .unwrap_or_default()
    }

    /// S4.4 slice 3 (WP-D3-04 task 1): routes one corrupt `record` CP-016's scrub found, as `s` classified it.
    /// - An EC member: its stripe is scrubbed now (once a pass, `scrubbed`), which queues every unreadable member as
    ///   R1e-2 does; the next pass's drain repairs it.
    /// - A copy: a [`CopyIntent`] from the first other copy one of the pass's READ scopes reaches; the next pass's drain
    ///   reads that copy whole, checks it against the row and rewrites the corrupt one (R1c).
    /// - A single copy: nothing to repair from; the segment stays held and the record reported.
    ///
    /// Review MED-1 (XO, 17 November 2026: durability), with S4.4 task 5a: the repair queue admits an intent by urgency
    /// (object-io `RepairQueue::admit_copy`; a full queue evicts a less urgent one, which comes back through
    /// `take_evicted`), and this answers `true` when the record was NOT routed and must wait for a later pass (refused
    /// by a full queue, a stripe scrub that failed or left a member unqueued, a copy with no readable source now); the
    /// caller puts it back
    /// ([`Reclaimer::suspect`]). The scrub never re-reads a held segment, so a record dropped here would wait for a
    /// restart.
    #[allow(clippy::too_many_arguments)] // the pass's state the routing reads and counts into
    async fn route_suspect<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        to: &Route<'_>,
        scrubbed: &mut Vec<nv_stx_types::id::EcGroupId>,
        run: &mut ReclaimRun,
        record: RecordId,
        s: Suspect,
    ) -> bool {
        match s {
            Suspect::Stripe(t) => {
                // S4.4 task 5a: scrubbed again even when this pass's sample already did (its offers may have been
                // refused by a full queue); the queue drops duplicates, and only a first scrub counts its findings
                let first = !scrubbed.contains(&t.stripe);
                if first {
                    scrubbed.push(t.stripe);
                }
                let scope = MetadataScope::for_maintenance(
                    to.origin,
                    Deadline::after(Instant::now(), STEP_DEADLINE),
                );
                match scrub_stripe(
                    md,
                    store,
                    &scope,
                    to.coder,
                    to.queue,
                    to.origin,
                    to.reads,
                    t.bucket,
                    &t.key,
                    t.stripe,
                    self.descriptor_auth.get().map(|a| &**a),
                    to.open,
                )
                .await
                {
                    Ok(None) => false,
                    Ok(Some(bad)) => {
                        if first {
                            run.scrub_bad += bad.len();
                        }
                        // routed when every unreadable member is now queued; one left out while the queue is full was
                        // refused by more urgent intents (retried next pass); one left out with room was never
                        // offerable (a sealed member, no verified sibling: review M1), so it is not retried
                        let queued = bad.iter().all(|&m| {
                            u32::try_from(m).is_ok_and(|m| to.queue.holds_member(t.stripe, m))
                        });
                        if queued {
                            run.scrub_routed += 1;
                        }
                        !queued && to.queue.len() >= REPAIR_QUEUE_CAP
                    }
                    Err(e) => {
                        tracing::warn!(
                            code = %e.code(),
                            stripe = ?t.stripe,
                            "exec: the stripe of a corrupt record the scrub found was not scrubbed; retried next pass"
                        );
                        true
                    }
                }
            }
            Suspect::Copy {
                bucket,
                key,
                security_domain,
                replaces,
                sources,
                crc,
                stored_length,
            } => {
                let group_width =
                    u32::try_from(sources.len().saturating_add(1)).unwrap_or(u32::MAX);
                let Some(source) = sources.into_iter().find(|l| {
                    to.reads
                        .iter()
                        .any(|r| *r.allocation.as_bytes() == l.allocation_id)
                }) else {
                    tracing::warn!(
                        record = ?record,
                        "exec: a corrupt copy the scrub found has no other copy on an open pool here; held, retried next pass"
                    );
                    return true;
                };
                // S4.4 task 5a: a full queue admits it only over a less urgent intent (evicted and handed back)
                let admitted = to.queue.admit_copy(CopyIntent {
                    ctx: Arc::clone(to.origin),
                    capability: to.cap,
                    bucket,
                    key,
                    record_id: record,
                    security_domain,
                    replaces,
                    source,
                    crc,
                    stored_length,
                    group_width,
                });
                match admitted {
                    Admit::Refused => true,
                    Admit::Queued | Admit::Duplicate => {
                        run.scrub_routed += 1;
                        if admitted == Admit::Queued {
                            tracing::warn!(
                                record = ?record,
                                "exec: a corrupt copy the scrub found is queued for repair from another copy"
                            );
                        }
                        false
                    }
                }
            }
            Suspect::Single => {
                tracing::info!(
                    record = ?record,
                    "exec: a corrupt record the scrub found is the only copy; held, not repaired"
                );
                false
            }
        }
    }

    /// S4.4 task 5b: the data path's pools for rebalance, and the bytes one pass may move (`[rebalance]
    /// bytes_per_pass`; 0 is no rebalance). Set once; whether this call set it.
    pub(crate) fn set_rebalance(&self, rebalance: Arc<dyn Rebalance>, bytes_per_pass: u64) -> bool {
        self.rebalance.set((rebalance, bytes_per_pass)).is_ok()
    }

    /// S4.4 task 5b: how long a move is remembered: the reclamation delay, so its source's old copies are reclaimed (and
    /// the source's reading shows the room) before its bytes stop counting as shed, and at least
    /// [`REBALANCE_MIN_WINDOW`].
    pub(crate) fn rebalance_window(&self) -> Duration {
        Duration::from_millis(self.delay_ms).max(REBALANCE_MIN_WINDOW)
    }

    /// S4.4 task 5b: the moves of the window before `now` (older ones are dropped).
    fn recent_moves(&self, now: Instant) -> Vec<Move> {
        let window = self.rebalance_window();
        let mut m = self
            .moves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        m.retain(|mv| now.saturating_duration_since(mv.at) < window);
        m.clone()
    }

    /// S4.4 task 5b (XO L2, no ping-pong): whether a move from `from` to `to` would go back against a move from `to` to
    /// `from` within the window before `now`. Only the reverse direction is blocked: a source sheds as much as it must.
    pub(crate) fn moves_back(&self, from: &[u8; 16], to: &[u8; 16], now: Instant) -> bool {
        self.recent_moves(now)
            .iter()
            .any(|m| m.from == *to && m.to == *from)
    }

    /// S4.4 task 5b: the bytes moved off pool `from` within the window before `now`: not yet reclaimed by the sweep, so
    /// counted as free when the source is weighed again.
    fn shed(&self, from: &[u8; 16], now: Instant) -> u64 {
        self.recent_moves(now)
            .iter()
            .filter(|m| m.from == *from)
            .fold(0u64, |a, m| a.saturating_add(m.bytes))
    }

    /// S4.4 task 5b: notes a move of `bytes` from pool `from` to pool `to` at `at`.
    pub(crate) fn note_move(&self, from: [u8; 16], to: [u8; 16], bytes: u64, at: Instant) {
        self.moves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(Move {
                from,
                to,
                bytes,
                at,
            });
    }

    /// S4.4 task 5b: a new pass's rebalance budget (`[rebalance] bytes_per_pass`); `None` with no rebalance.
    pub(crate) fn pass_budget(&self) -> Option<PassBudget> {
        let (_, bytes) = self.rebalance.get()?;
        (*bytes > 0).then_some(PassBudget {
            left: *bytes,
            moved: 0,
        })
    }

    /// S4.4 task 5b (WP-D3-04 task 5, rebalance; XO L2 and MAJOR of 17 November 2026): moves segments of namespace `ns`
    /// off each of its pools (`pairs`, the (READ, relocation) scope pair per pool) that is past high-water, one whole-live
    /// segment at a time, until the pool is no longer past it (its moved bytes counted as shed until the sweep reclaims
    /// them) or the pass's byte `budget` is spent. Each segment goes to the destination [`Rebalance::destination`] gives
    /// (CP-013's proposal, validated by the kernel) with room below its high-water line for it and for every byte this
    /// pass already moved, so a rebalance never fills a repair reserve. XO L2:
    /// - no ping-pong: no move goes back against a move of the window ([`Reclaimer::moves_back`]);
    /// - no loss window: object-io `apply_migration` reads and verifies every source first, switches the rows only after
    ///   the copies' `fdatasync`, and never touches the source; the sweep reclaims it after the grace.
    ///
    /// Returns the records moved.
    #[allow(clippy::too_many_arguments)] // the pass's inputs plus its clock (the migration floor read)
    pub(crate) async fn rebalance_namespace<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        ctx: &RequestContext,
        ns: ([u8; 16], [u8; 16]),
        pairs: &[(StoreScope, StoreScope)],
        budget: &mut PassBudget,
        now: u64,
    ) -> usize {
        let Some((rb, _)) = self.rebalance.get() else {
            return 0;
        };
        let deadline = || Deadline::after(Instant::now(), STEP_DEADLINE);
        let mut moved = 0;
        for (read, _) in pairs {
            let source = *read.allocation.as_bytes();
            let Some(from) = rb.pool_of(source) else {
                continue;
            };
            while budget.left > 0 && rb.past_high_water(source, self.shed(&from, Instant::now())) {
                let scope = MetadataScope::for_maintenance(ctx, deadline());
                let c =
                    match plan_migration(md, store, &scope, read, |s| self.is_held(s), now).await {
                        Ok(Some(c)) => c,
                        Ok(None) => break,
                        Err(e) => {
                            tracing::warn!(code = %e.code(), "exec: a rebalance could not plan");
                            break;
                        }
                    };
                if c.live_bytes > budget.left {
                    break;
                }
                // room for this segment and for everything this pass moved: the readings lag the moves
                let need = c.live_bytes.saturating_add(budget.moved);
                let Some((target, to)) = rb.destination(source, ns, need) else {
                    tracing::info!(
                        bytes = c.live_bytes,
                        "exec: a pool is past high-water and no other pool of the namespace takes its segment below high-water; nothing is moved"
                    );
                    break;
                };
                if to == from || self.moves_back(&from, &to, Instant::now()) {
                    break;
                }
                // the destination allocation's own relocation scope, as the kernel minted it (RELOCATE, READ, WRITE)
                let Some((_, write)) = pairs.iter().find(|(_, w)| {
                    *w.allocation.as_bytes() == target && w.ops.contains(COMPACTION_OPS)
                }) else {
                    break;
                };
                let scope = MetadataScope::for_maintenance(ctx, deadline());
                match apply_migration(md, store, &scope, read, write, &c, &mut mint, now).await {
                    Ok(0) => break,
                    Ok(n) => {
                        moved += n;
                        budget.left = budget.left.saturating_sub(c.live_bytes);
                        budget.moved = budget.moved.saturating_add(c.live_bytes);
                        self.note_move(from, to, c.live_bytes, Instant::now());
                    }
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "exec: a segment was not rebalanced");
                        break;
                    }
                }
            }
        }
        moved
    }

    /// S4.4 task 5b test hook: ages every remembered move by `by`.
    #[cfg(test)]
    pub(crate) fn age_moves(&self, by: Duration) {
        for m in self
            .moves
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter_mut()
        {
            m.at = m.at.checked_sub(by).unwrap_or(m.at);
        }
    }

    /// S4.12b M3: the kernel's scrub mint over this node's namespaces with pools. Set once; whether this call set it.
    pub(crate) fn set_scrub_mint(&self, mint: Box<dyn ScrubMint>) -> bool {
        self.scrub_mint.set(mint).is_ok()
    }

    /// S4.12b R1a: the queue the GET engine offers lost data members to (the same `Arc` as the engine's). Set once;
    /// whether this call set it.
    pub(crate) fn set_repair_queue(&self, queue: Arc<RepairQueue>) -> bool {
        self.repair.set(queue).is_ok()
    }

    /// S4.12b R1e: the parity coder the scrub re-encodes a lost parity member with (the engine's). Set once; whether
    /// this call set it.
    pub(crate) fn set_parity_coder(&self, coder: Arc<dyn ParityCoder>) -> bool {
        self.coder.set(coder).is_ok()
    }

    /// S4.12b C2 with the R1 fold: the authenticator the scrub checks a sealed stripe's descriptor with (the engine's,
    /// `GetEngine::set_descriptor_auth`). Set once; whether this call set it.
    pub(crate) fn set_descriptor_auth(&self, auth: Arc<dyn DescriptorAuth>) -> bool {
        self.descriptor_auth.set(auth).is_ok()
    }

    /// Puts every allocation's planner under compaction policy `policy`, each bucket full (tests).
    #[cfg(test)]
    pub(crate) fn set_compaction(&self, policy: CompactionPolicy) {
        *self
            .compaction
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = AllocationPlanners::new(policy);
    }

    /// Option (A): `segments` hold answered PUTs the start's replay did not publish; the sweep never unlinks them.
    pub(crate) fn hold(&self, segments: impl IntoIterator<Item = [u8; 16]>) {
        let mut held = self
            .held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        held.extend(segments);
    }

    /// Whether the sweep must keep `segment` ([`Self::hold`]).
    pub(crate) fn is_held(&self, segment: &[u8; 16]) -> bool {
        self.held
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(segment)
    }

    /// C0b (XO ruling, 13 November 2026; q79 C0 review MED): the start's scan of a pool quarantined a region of
    /// `tenant`/`namespace`'s allocation, such as a carrier this build cannot decode (`PF_FORMAT_UNSUPPORTED`: a newer
    /// build's OBJECT_META after a rollback) or records reached only by resync after damage. Such a carrier may list
    /// earlier records on other segments and pools that no scanned meta names and that have no row, so the namespace's
    /// sweep takes no row-less record for the life of the process. Its `Retiring` rows still reclaim. A later start
    /// that reads the carrier publishes it with its earlier records intact.
    pub(crate) fn hold_orphans(&self, tenant: [u8; 16], namespace: [u8; 16]) {
        self.held_orphans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert((tenant, namespace));
    }

    /// Whether `ns`'s row-less records are held ([`Self::hold_orphans`]).
    fn holds_orphans(&self, ns: &NamespaceKey) -> bool {
        self.held_orphans
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(ns)
    }

    /// S1.19 B5-11: a torn tail the start's scan found ([`Self::seal_torn`] seals it, or alarms). Once per tail.
    pub(crate) fn note_torn(&self, tail: TornTail) {
        let mut torn = self
            .torn
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !torn.contains(&tail) {
            torn.push(tail);
        }
    }

    /// S1.19 B5-11 (SEAM-04 §3.19 step 3, XO ruling option (a) of 16 November 2026): each torn tail the start found is
    /// truncated and sealed at its cut, only when no RecordDirectory entry references the torn offset (object-io
    /// `torn_tail_referenced`, keyed by the torn record's unverified ID). When one does, it is corruption: an ERROR
    /// alarm, the bytes kept, the segment held (never reclaimed by this process). Each needs the RECLAIM store scope
    /// and the metadata scope of a context a request of its namespace noted ([`Self::note`]; a scrub context never
    /// carries RECLAIM), so a tail waits for the first pass after its namespace's first request. A torn record whose ID
    /// bytes are gone (the cut inside its first 96 bytes) is looked up by nothing and sealed: by SEAM-04 INV-PF-43 a
    /// referenced record was synced whole before its receipt, so a shorter file at its offset is filesystem damage,
    /// not a torn write.
    pub(crate) async fn seal_torn<M: MetadataAuthority, S: crate::drives::TornTails>(
        &self,
        md: &M,
        store: &S,
        scopes_of: impl Fn(&RequestContext, [u8; 16]) -> Vec<(StoreScope, StoreScope)>,
    ) -> TornRun {
        use nv_stx_encoded_store::store::StoreOps;
        let mut run = TornRun::default();
        let pending = std::mem::take(
            &mut *self
                .torn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        if pending.is_empty() {
            return run;
        }
        let spaces: HashMap<NamespaceKey, Space> = match self.inner.lock() {
            Ok(inner) => inner.namespaces.clone(),
            Err(_) => HashMap::new(),
        };
        let mut keep = Vec::new();
        for t in pending {
            let seg: String = t.segment.iter().map(|b| format!("{b:02x}")).collect();
            let pair = spaces.get(&t.ns).and_then(|s| {
                scopes_of(&s.ctx, s.capability)
                    .into_iter()
                    .find(|(_, rc)| {
                        *rc.allocation.as_bytes() == t.allocation
                            && rc.ops.contains(StoreOps::RECLAIM)
                    })
                    .map(|p| (s, p))
            });
            let Some((space, (read, rc))) = pair else {
                run.waiting += 1;
                keep.push(t);
                continue;
            };
            let referenced = match store.torn_record_id(&read, &t.segment, t.offset) {
                Ok(Some(record)) => {
                    let scope = MetadataScope::for_maintenance(
                        &space.ctx,
                        Deadline::after(Instant::now(), STEP_DEADLINE),
                    );
                    match nv_stx_object_io::pipeline::reclaim::torn_tail_referenced(
                        md,
                        &scope,
                        record,
                        t.allocation,
                        t.segment,
                        t.offset,
                    )
                    .await
                    {
                        Ok(r) => r,
                        Err(e) => {
                            tracing::warn!(segment = %seg, offset = t.offset, code = %e.code(), "exec: a torn tail's RecordDirectory check was not read; retried next pass");
                            run.waiting += 1;
                            keep.push(t);
                            continue;
                        }
                    }
                }
                Ok(None) => false,
                Err(e) => {
                    tracing::warn!(segment = %seg, offset = t.offset, code = %e.code(), "exec: a torn tail's record ID was not read; retried next pass");
                    run.waiting += 1;
                    keep.push(t);
                    continue;
                }
            };
            if referenced {
                run.referenced += 1;
                self.hold([t.segment]);
                tracing::error!(
                    segment = %seg,
                    offset = t.offset,
                    "exec: CORRUPTION: a RecordDirectory entry references the torn tail's offset (an answered record is \
                     not whole on disk); not truncated, the bytes are kept and the segment is never reclaimed"
                );
                continue;
            }
            match store.seal_torn_tail(&rc, &t.segment, t.offset) {
                Ok(now) => {
                    run.sealed += usize::from(now);
                    tracing::warn!(
                        segment = %seg,
                        cut = t.offset,
                        sealed_now = now,
                        "exec: a torn tail (an incomplete write, never answered) was truncated at its last complete \
                         record and the segment sealed there (SEAM-04 §3.19 step 3)"
                    );
                }
                Err(e) => {
                    run.refused += 1;
                    self.hold([t.segment]);
                    tracing::error!(
                        segment = %seg,
                        offset = t.offset,
                        code = %e.code(),
                        "exec: a torn tail's truncate-and-seal was refused; the bytes are kept and the segment is never \
                         reclaimed"
                    );
                }
            }
        }
        if !keep.is_empty() {
            self.torn
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .extend(keep);
        }
        run
    }

    /// (PR-2) The leases of the PUTs and UploadParts in flight: each holds its own from before its first record until
    /// it returns, so the sweep never takes a live upload's records as orphans.
    pub(crate) fn live(&self) -> &LiveLeases {
        &self.live
    }

    /// Puts the request's namespace on the consumer and the sweep (every PUT, UploadPart, DELETE and Abort calls it), so
    /// its handoffs are consumed and its orphans found. Never fails the request.
    pub(crate) fn note(&self, ctx: &RequestContext, capability: [u8; 16]) {
        if let Ok(mut inner) = self.inner.lock() {
            inner.note(ctx, capability);
        }
    }

    /// (S4.18 T4-3f-2b; the XO's durability ruling, nv-stx's conditions C1-C5) This namespace pass's hold of `open`'s
    /// record lease, from the pass's single RestoreHead read:
    /// - Verified or Promoting: renewed and held by its state alone, so a completed restore awaiting promotion keeps its
    ///   copies with no driver running until a committed promotion or abort ends it (C2), never on age;
    /// - Staging or Staged: renewed only while its stage lease is live in this process (its `StageRestore` dispatch
    ///   runs: `OpenStages::live`), and held while renewed within [`RESTORE_LEASE_TTL`] (by this pass or the driver's
    ///   own steps). A stall with no driver lapses one TTL after its last renewal, and its copies go one grace after the
    ///   first pass that sees the lapse (object-io keeps no sighting while held).
    ///
    /// [`RESTORE_LEASE_TTL`]: nv_stx_object_io::pipeline::reclaim::RESTORE_LEASE_TTL
    fn hold_restore(
        &self,
        ns: &NamespaceKey,
        ctx: &RequestContext,
        open: OpenRestore,
    ) -> Option<nv_stx_object_io::pipeline::reclaim::LeaseHold<'_>> {
        let by_state = open.held_by_state();
        // SEAM-05 INV-IO-23: (nv-stx's Q-S05-1 (a)) a stalled restore is not pinned forever: only a live stage lease
        // (a running driver on this node) renews one still staging
        let driven = !by_state
            && core::num::NonZeroU64::new(open.generation)
                .is_some_and(|g| self.stages.live(&open.restore, g));
        if by_state || driven {
            self.live.renew_restore(open.lease);
        }
        self.note_held_by_state(ns, ctx, by_state.then_some(open.restore));
        // SEAM-24 INV-BAK-12: a completed restore's copies are held by its state (C2), so a Verified restore never loses
        // a record before T4-4's promotion or its abort
        (by_state || self.live.restore_alive(open.lease)).then(|| self.live.hold(open.lease))
    }

    /// (S4.18 T4-3f-2b; nv-stx's condition C4) Notes whether this namespace's pass held a completed restore by its state
    /// (`Some`: the restore) and, if so, warns once for the pass with the count and the age of the oldest such hold on
    /// this process's monotonic clock (one per namespace: at most one restore is open there, SEAM-24 INV-BAK-12). No
    /// metric; the hold never ends by age.
    fn note_held_by_state(
        &self,
        ns: &NamespaceKey,
        ctx: &RequestContext,
        held: Option<nv_stx_types::id::RestoreId>,
    ) {
        let Ok(mut m) = self.held_by_state.lock() else {
            return;
        };
        let Some(restore) = held else {
            m.remove(ns);
            return;
        };
        let now = Instant::now();
        let since = match m.get(ns) {
            Some((r, at)) if r == restore.as_bytes() => *at,
            _ => {
                m.insert(*ns, (*restore.as_bytes(), now));
                now
            }
        };
        tracing::warn!(
            tenant = %ctx.scope().tenant,
            namespace = %ctx.scope().namespace,
            restore = %restore.to_text(),
            held_by_state = 1u32,
            oldest_held_s = now.saturating_duration_since(since).as_secs(),
            "exec: a completed restore awaiting promotion holds its copies (only its promotion or abort ends the hold)"
        );
    }

    /// (S4.18 T4-3f-2b) This reclaimer reading `stages` instead of the process's (tests).
    #[cfg(test)]
    pub(crate) fn with_stages(
        mut self,
        stages: Arc<crate::recovery_methods::stage::OpenStages>,
    ) -> Self {
        self.stages = stages;
        self
    }

    /// The reclamation delay in milliseconds (tests).
    #[cfg(test)]
    pub(crate) fn delay_ms(&self) -> u64 {
        self.delay_ms
    }

    /// [`RECLAIM_DELAY`]: a product host's (P3b-2 S4, F5).
    pub(crate) fn product(clock: crate::stamp::StampClock) -> Self {
        Self::new(RECLAIM_DELAY, clock)
    }

    /// [`RECLAIM_DELAY`], or the bed's `NVSTX_BED_RECLAIM_DELAY_S` (whole seconds). A bed build only: a product host
    /// takes [`Self::product`].
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn from_env(clock: crate::stamp::StampClock) -> Self {
        let delay = std::env::var("NVSTX_BED_RECLAIM_DELAY_S")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .map_or(RECLAIM_DELAY, Duration::from_secs);
        tracing::info!(
            delay_s = delay.as_secs(),
            "exec: reclaimer ready (basic CP-017: whole dead segments)"
        );
        Self::new(delay, clock)
    }

    /// q87 MP2b: sets the one-sync window whose floor bounds every later pass's low-water mark (the first call wins).
    pub(crate) fn set_window(&self, window: Arc<super::bench_ack::BenchAck>) {
        let _ = self.window.set(window);
    }

    /// q87 MP2b: a pass's low-water mark from its TSO `now` (0: none, nothing due): with a one-sync window, its floor
    /// (`BenchAck::window_floor`: an answered Complete still unpublished holds it below its order stamp, so the upload
    /// gate never reclaims a part that Complete names); without one, `now` (every Complete is two-sync).
    fn pass_floor(&self, now: u64) -> u64 {
        if now == 0 {
            return 0;
        }
        self.window.get().map_or(now, |w| w.window_floor(now))
    }

    /// The pass interval: [`RECLAIM_TICK`], or the delay when a bed shortens it below that (at least 1 s).
    pub(crate) fn tick(&self) -> Duration {
        RECLAIM_TICK
            .min(Duration::from_millis(self.delay_ms))
            .max(Duration::from_secs(1))
    }

    /// One pass: consume every partition's handoffs of every namespace seen (object-io `consume_handoffs`), then sweep
    /// each. `scopes_of` is the kernel's (READ, RECLAIM) store scope pair of a context and capability on every pool
    /// that holds its namespace's allocation (S6.27: one pair per pool; with one pool, at most one); each pair is swept.
    pub(crate) async fn run_once<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        scopes_of: impl Fn(&RequestContext, [u8; 16]) -> Vec<(StoreScope, StoreScope)>,
    ) -> ReclaimRun {
        // clippy large_futures: the pass's state is over 16 KiB, so its body is boxed here once (one allocation per
        // pass, one pass per tick) instead of at every caller (#3184's pattern)
        Box::pin(self.run_once_inner(md, store, scopes_of)).await
    }

    /// The body of [`Self::run_once`].
    async fn run_once_inner<M: MetadataAuthority, S: EncodedStore>(
        &self,
        md: &M,
        store: &S,
        scopes_of: impl Fn(&RequestContext, [u8; 16]) -> Vec<(StoreScope, StoreScope)>,
    ) -> ReclaimRun {
        // P3b-2 S2: no reading, no pass (nothing is retired or unlinked); the next tick retries
        let Some(now) = self.clock.unix_ms() else {
            return ReclaimRun::default();
        };
        // S4.12b part (b) (nv-stx7's R2): this pass's number
        let pass = self
            .passes
            .fetch_add(1, core::sync::atomic::Ordering::AcqRel)
            .saturating_add(1);
        let spaces = match self.inner.lock() {
            Ok(inner) => inner.namespaces.values().cloned().collect::<Vec<_>>(),
            Err(_) => return ReclaimRun::default(),
        };
        let mut run = ReclaimRun::default();
        // S4.4 slice 1 (pilot review MED): the planners' buckets refill on the monotonic clock, never the wall clock
        // `now` above, so a backward wall-clock step never stalls compaction
        let pass_at = Instant::now();
        // S4.4 task 5b (XO MAJOR): the pass's rebalance budget, shared by every namespace
        let mut rb_budget = self.pass_budget();
        let deadline = || Deadline::after(Instant::now(), STEP_DEADLINE);
        for space in &spaces {
            // the cursor advance's marker names a bucket of the namespace: the latest request's
            let Some(bucket) = space.ctx.bucket().map(|b| b.bucket) else {
                continue;
            };
            let lwm = self.pass_floor(
                pass_lwm(md, &MetadataScope::for_maintenance(&space.ctx, deadline())).await,
            );
            for p in 0..OUTBOX_PARTITIONS {
                for _ in 0..PAGES_PER_PASS {
                    let scope = MetadataScope::for_maintenance(&space.ctx, deadline());
                    match consume_handoffs(md, &scope, p, bucket, &self.live, lwm, now, mint).await
                    {
                        Ok(c) => {
                            run.retired_rows += c.retired_rows;
                            if c.stopped || c.events < MAX_OUTBOX_READ as usize {
                                break;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(partition = p, code = %e.code(), "exec: a partition's handoffs were not read");
                            break;
                        }
                    }
                }
            }
        }
        // outbox retention (SEAM-03 §3.12), after the handoffs were consumed
        let now_ns = super::route_put::COMMIT_CLOCK.latest();
        for space in &spaces {
            run.trimmed += self.trim(md, &space.ctx, now_ns).await;
        }
        // S3.4 (SEAM-21 F7; Rob q134: no operator): each noted namespace's expired quota reservations, a killed or
        // crashed PUT's, are released (object-io `quota::sweep_expired`; the time is the TSO's). Every PUT notes its
        // namespace before its W1, so after a restart the first request into a namespace puts it on the next pass
        for space in &spaces {
            run.quota_released += self.sweep_quota(md, &space.ctx).await;
        }
        // S4.19 metering-on follow-up (C3): each noted namespace's unfolded usage deltas (a metered unlimited bucket's
        // growth, one row per commit) fold into their buckets' shard 0, one transaction per bucket, off the PUT path
        // (object-io `quota::fold_deltas`); a conflict waits for the next pass
        for space in &spaces {
            run.deltas_folded += self.fold_usage(md, &space.ctx).await;
        }
        // S4.12b R1a (XO MAJOR, 16 November 2026): every queued data-member repair, whatever namespaces this pass has
        // noted (a namespace that only serves GETs is never noted, and after a restart none is), under the relocation
        // scope the kernel mints for the intent's own context and capability on the lost copy's allocation; an intent
        // with no such scope now (no current placement gate, no open pool) is dropped with a warn, never held, and the
        // member's next degraded GET offers it again
        if let Some(queue) = self.repair.get() {
            // S4.4 task 5a (XO condition, 17 November 2026): an intent the queue evicted for a more urgent one goes back
            // to the suspect map, so this pass's routing (or a later one's) queues it again; never left to a scrub that
            // skips held segments
            for (allocation, record) in queue.take_evicted() {
                self.suspect_evicted(allocation, record);
            }
            for i in queue.take_all() {
                let allocation = i.replaces.allocation_id;
                let pairs = scopes_of(&i.ctx, i.capability);
                // S4.12b R1d (plan S4.12b R1): the lost member's allocation is on no open pool (a lost pool) and R1
                // has no spare: a member is only ever repaired on its own pool, never moved onto a pool another member
                // of the stripe uses, so the stripe stays under-protected. R1d-2 (SEAM-03 ruling, nv-stx5, 16 November
                // 2026): the member's own row is marked UnderProtected under the reclaimer's GcPlanning scope (c); a
                // member a scrub found (its context's ParityScrub scope never takes a second actor's write) is
                // reported only. A stripe with more than m members marked can no longer be rebuilt: logged at ERROR
                // and counted apart (b), never hidden among the under-protected
                if pairs
                    .iter()
                    .all(|(_, rc)| *rc.allocation.as_bytes() != allocation)
                {
                    run.under_protected += 1;
                    let scope = MetadataScope::for_maintenance(&i.ctx, deadline());
                    let marked = if scope.purpose() == ScopePurpose::GcPlanning {
                        mark_under_protected(md, &scope, &i, &mut mint).await
                    } else {
                        Ok(Marked::Gone)
                    };
                    match marked {
                        Ok(Marked::Marked { lost, m } | Marked::Already { lost, m })
                            if lost > m =>
                        {
                            run.unrecoverable += 1;
                            tracing::error!(
                                metric = "nvstx_storage_underprotected_stripes",
                                stripe = ?i.stripe,
                                member = i.member_index,
                                lost,
                                m,
                                "exec: more members of an erasure-coded stripe are lost than it has parity; it can no longer be rebuilt"
                            );
                        }
                        Ok(marked) => tracing::warn!(
                            metric = "nvstx_storage_underprotected_stripes",
                            stripe = ?i.stripe,
                            member = i.member_index,
                            ?marked,
                            "exec: a lost erasure-coded member's pool is not open and there is no spare; the stripe is under-protected"
                        ),
                        Err(e) => tracing::warn!(
                            code = %e.code(),
                            stripe = ?i.stripe,
                            member = i.member_index,
                            "exec: a lost erasure-coded member was not marked under-protected"
                        ),
                    }
                    continue;
                }
                let Some(rc) = pairs.into_iter().map(|(_, rc)| rc).find(|rc| {
                    *rc.allocation.as_bytes() == allocation && rc.ops.contains(REPAIR_OPS)
                }) else {
                    tracing::warn!(
                        stripe = ?i.stripe,
                        member = i.member_index,
                        "exec: a queued data-member repair has no relocation scope now (no current placement gate or open pool); dropped"
                    );
                    continue;
                };
                let scope = MetadataScope::for_maintenance(&i.ctx, deadline());
                match repair_member(md, store, &scope, &rc, &i, &mut mint).await {
                    Ok(Repaired::Switched) => run.repaired_members += 1,
                    Ok(Repaired::NotSwitched) => {}
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "exec: a lost data member was not repaired")
                    }
                }
            }
            // S4.12b R1c: every queued lost copy, read from the copy its GET verified (under the READ scope of that
            // copy's allocation) and rewritten under the relocation scope of the lost copy's; the same drop rule
            for c in queue.take_copies() {
                let pairs = scopes_of(&c.ctx, c.capability);
                let read = pairs
                    .iter()
                    .find(|(r, _)| *r.allocation.as_bytes() == c.source.allocation_id)
                    .map(|(r, _)| r);
                let rc = pairs.iter().map(|(_, rc)| rc).find(|rc| {
                    *rc.allocation.as_bytes() == c.replaces.allocation_id
                        && rc.ops.contains(REPAIR_OPS)
                });
                let (Some(read), Some(rc)) = (read, rc) else {
                    tracing::warn!(
                        record = ?c.record_id,
                        "exec: a queued copy repair has no read or relocation scope now (no current placement gate or open pool); dropped"
                    );
                    continue;
                };
                let scope = MetadataScope::for_maintenance(&c.ctx, deadline());
                match repair_copy(md, store, &scope, read, rc, &c, &mut mint).await {
                    Ok(Repaired::Switched) => run.repaired_members += 1,
                    Ok(Repaired::NotSwitched) => {}
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "exec: a lost copy was not repaired")
                    }
                }
            }
        }
        // S4.12b R1e: the stripes this pass has scrubbed (each once a pass, whichever pool's sample named it)
        let mut scrubbed: Vec<nv_stx_types::id::EcGroupId> = Vec::new();
        // S4.12b M3 (XO ruling option A, 16 November 2026): every namespace with pools that no request has noted (an
        // archival one, a GET-only one after a restart) is scrubbed too, under the read-only context the kernel mints for
        // it this pass from a live view read now; such a namespace is scrubbed only (no compaction, sweep or orphans:
        // nv-stx7's condition 3, parity verify and rewrite only)
        let mut seeded: Vec<Space> = Vec::new();
        if let (Some(m), Some(_), Some(_)) =
            (self.scrub_mint.get(), self.repair.get(), self.coder.get())
        {
            let key = |c: &RequestContext| {
                (
                    *c.scope().tenant.as_bytes(),
                    *c.scope().namespace.as_bytes(),
                )
            };
            for scope in m.seeds() {
                let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
                if spaces.iter().chain(&seeded).any(|s| key(&s.ctx) == ns) {
                    continue;
                }
                if let Some(ScrubSpace { ctx, capability }) = m.mint(scope).await {
                    seeded.push(Space {
                        ctx: (*ctx).clone(),
                        capability,
                        clock: Arc::new(OrphanClock::monotonic()),
                    });
                }
            }
        }
        let all = spaces
            .into_iter()
            .map(|s| (s, false))
            .chain(seeded.into_iter().map(|s| (s, true)));
        for (
            Space {
                ctx,
                capability: cap,
                clock,
            },
            scrub_only,
        ) in all
        {
            // a row-less record is an orphan after the same delay, counted from this process's first sighting; C0b: none
            // in a namespace whose start scan quarantined a region (`hold_orphans`)
            let ns = (
                *ctx.scope().tenant.as_bytes(),
                *ctx.scope().namespace.as_bytes(),
            );
            let mut orphans = (!scrub_only && !self.holds_orphans(&ns)).then_some(Orphans {
                live: &self.live,
                clock: &clock,
                grace_ms: self.delay_ms,
            });
            let pairs = scopes_of(&ctx, cap);
            // SEAM-05 INV-IO-23: (S4.18 T4-3f-2a, nv-stx's Q-S05-1) an open restore is a live request: its record lease
            // is held for this namespace's whole pass (plan and unlink recheck alike) while its driver renews it; a
            // restore whose driver stopped renewing lapses and its records go after the grace like an abandoned PUT's.
            // (T4-3f-2b) The same single read renews it: by state for a completed restore, while its stage lease is
            // live for one still staging ([`Reclaimer::hold_restore`])
            let _restore_hold = if orphans.is_some() {
                let scope = MetadataScope::for_maintenance(&ctx, deadline());
                match open_restore_lease(md, &scope).await {
                    Ok(Some(open)) => self.hold_restore(&ns, &ctx, open),
                    Ok(None) => {
                        self.note_held_by_state(&ns, &ctx, None);
                        None
                    }
                    Err(e) => {
                        // condition (b): this namespace only takes no orphan this pass; the others proceed
                        orphans = None;
                        let n = RESTORE_LEASE_READ_SKIPS
                            .fetch_add(1, core::sync::atomic::Ordering::Relaxed)
                            .saturating_add(1);
                        tracing::warn!(
                            tenant = %ctx.scope().tenant,
                            namespace = %ctx.scope().namespace,
                            code = %e.code(),
                            allocations_skipped = pairs.len(),
                            skips_total = n,
                            "exec: the namespace's open restore could not be read; no orphan is taken in it this pass"
                        );
                        None
                    }
                }
            } else {
                None
            };
            if pairs.is_empty() {
                tracing::warn!(
                    "exec: a namespace seen by the reclaimer has no allocation on an open pool"
                );
                continue;
            }
            // S4.12b R1e: the scrub reads under the namespace's READ scope on every pool (a stripe spans pools), lending
            // the noted context for its namespace only
            let reads: Vec<Arc<StoreScope>> =
                pairs.iter().map(|(r, _)| Arc::new(r.clone())).collect();
            let origin = Arc::new(ctx.clone());
            // S4.4 task 5b: the namespace's pools, kept for the rebalance after the sweep
            let rebalance_pairs = (!scrub_only && rb_budget.is_some()).then(|| pairs.clone());
            // S4.12b part (b) (XO MAJOR): with the engine's opener and the kernel's scrub mint, a sealed stripe's lost data
            // member is verified by one open under the kernel's scrub-open context, minted per stripe (never this noted
            // context, nv-stx7's condition 2), within this namespace's budget for the pass (condition 6, R2)
            let budget = (self.opener.get().is_some() && self.scrub_mint.get().is_some())
                .then(|| self.open_budget(&ns, pass));
            let open_mint = self.scrub_mint.get().map(|m| NamespaceOpenMint {
                mint: &**m,
                scope: *ctx.scope(),
            });
            let open = match (self.opener.get(), &open_mint, &budget) {
                (Some(opener), Some(mint), Some(budget)) => Some(ScrubOpen {
                    opener: Arc::clone(opener),
                    mint,
                    budget,
                }),
                _ => None,
            };
            for (read, rc) in pairs {
                let scope = MetadataScope::for_maintenance(&ctx, deadline());
                // S4.3 slice 2: compaction only under a scope the kernel minted with the relocation ops
                let compact = !scrub_only && rc.ops.contains(COMPACTION_OPS);
                // S4.12b R1e (XO M1): the allocation's scrub cursor, advanced by each pass's sample
                let allocation = *read.allocation.as_bytes();
                let scrub_from = self
                    .scrub_cursor
                    .lock()
                    .map(|c| c.get(&allocation).copied().unwrap_or(0))
                    .unwrap_or(0);
                let plan = match plan_pass_from(
                    md,
                    store,
                    &scope,
                    &read,
                    now,
                    self.delay_ms,
                    orphans,
                    compact,
                    scrub_from,
                )
                .await
                {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "exec: the reclaim sweep could not plan");
                        continue;
                    }
                };
                if let Ok(mut c) = self.scrub_cursor.lock() {
                    c.insert(allocation, plan.scrub_next);
                }
                // S4.12b R1e (XO MAJOR, 16 November 2026): the parity scrub of the stripes this pool's sample names; a
                // parity member found unreadable is re-encoded and queued, and a later pass's drain repairs it
                if let (Some(queue), Some(coder)) = (self.repair.get(), self.coder.get()) {
                    for t in &plan.scrub {
                        if scrubbed.contains(&t.stripe) {
                            continue;
                        }
                        scrubbed.push(t.stripe);
                        let scope = MetadataScope::for_maintenance(&ctx, deadline());
                        match scrub_stripe(
                            md,
                            store,
                            &scope,
                            coder,
                            queue,
                            &origin,
                            &reads,
                            t.bucket,
                            &t.key,
                            t.stripe,
                            self.descriptor_auth.get().map(|a| &**a),
                            open.as_ref(),
                        )
                        .await
                        {
                            Ok(Some(bad)) => run.scrub_bad += bad.len(),
                            Ok(None) => {}
                            Err(e) => tracing::warn!(
                                code = %e.code(),
                                stripe = ?t.stripe,
                                "exec: a stripe's parity scrub failed"
                            ),
                        }
                    }
                    // S4.4 slice 3 (WP-D3-04 task 1, XO order of 17 November 2026): the records CP-016's segment scrub
                    // found corrupt in this allocation, routed to the S4.12b repair: an EC member's stripe is scrubbed
                    // now (its unreadable members queued as R1e-2 queues them), a copy is queued from another copy
                    // (R1c), and a single copy stays reported and held
                    let waiting = self.take_suspects(&allocation);
                    if !waiting.is_empty() {
                        let scope = MetadataScope::for_maintenance(&ctx, deadline());
                        match nv_stx_object_io::pipeline::repair::suspects(
                            md, &scope, allocation, &waiting,
                        )
                        .await
                        {
                            Ok(found) => {
                                for (record, s) in found {
                                    let to = Route {
                                        queue,
                                        coder,
                                        origin: &origin,
                                        reads: &reads,
                                        cap,
                                        // S4.12b part (b): the same opener, mint, budget and hold as the
                                        // sampled scrub above, never a second budget
                                        open: open.as_ref(),
                                    };
                                    let retry = self
                                        .route_suspect(
                                            md,
                                            store,
                                            &to,
                                            &mut scrubbed,
                                            &mut run,
                                            record,
                                            s,
                                        )
                                        .await;
                                    // review MED-1: a record not routed waits for a later pass
                                    if retry {
                                        self.suspect(allocation, record);
                                    }
                                }
                            }
                            Err(e) => {
                                tracing::warn!(
                                    code = %e.code(),
                                    records = waiting.len(),
                                    "exec: the scrub's corrupt records were not looked up; retried next pass"
                                );
                                for record in waiting {
                                    self.suspect(allocation, record);
                                }
                            }
                        }
                    }
                } else if !plan.scrub.is_empty() && self.coder.get().is_none() {
                    // SEAM-04 OD-PF-14: ruling (b), stripes on this node and no decoder is never silent (ERROR once);
                    // nothing is rebuilt without one
                    self.uncoded_stripes(plan.scrub.len());
                }
                // S4.12b M3: a seeded namespace is scrubbed only
                if scrub_only {
                    continue;
                }
                // Option (A): a segment the start's replay holds keeps its bytes where they are (never a candidate)
                let proposed: Vec<_> = plan
                    .compact
                    .iter()
                    .filter(|c| !self.is_held(&c.segment.segment_id))
                    .collect();
                // S4.4 slice 1 (WP-D3-04 task 3): this allocation's CP-017 planner chooses which of its proposals this
                // pass compacts, under its own budget and bucket (pilot review HIGH: no namespace takes another's); it
                // proposes only, and each chosen one is rechecked row by row under lock in apply_compaction (SEAM-05
                // INV-IO-33)
                let selection = {
                    let candidates: Vec<Candidate> = proposed
                        .iter()
                        .map(|c| Candidate {
                            live_records: c.live.len(),
                            dead_records: c.dead,
                            live_bytes: c.live_bytes,
                        })
                        .collect();
                    self.compaction
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .select(*rc.allocation.as_bytes(), pass_at, &candidates)
                };
                run.compact_candidates += proposed.len();
                run.compact_deferred += selection.deferred;
                // S4.4 task 4 (CT-EXT-68): the planner's indices admitted as positions in this list only
                let admitted = admit_selection(&selection.chosen, proposed.len());
                for c in admitted.iter().filter_map(|&i| proposed.get(i)) {
                    let scope = MetadataScope::for_maintenance(&ctx, deadline());
                    match apply_compaction(md, store, &scope, &rc, c, &mut mint).await {
                        Ok(n) => run.relocated_records += n,
                        Err(e) => {
                            tracing::warn!(code = %e.code(), "exec: a mostly-dead segment was not compacted")
                        }
                    }
                }
                for d in &plan.dead {
                    // Option (A): a segment holding an answered PUT the replay did not publish keeps its bytes
                    if self.is_held(&d.segment.segment_id) {
                        tracing::debug!(
                            "exec: a dead-looking segment the start's replay holds is kept"
                        );
                        continue;
                    }
                    let scope = MetadataScope::for_maintenance(&ctx, deadline());
                    match apply_sweep(md, store, &scope, &rc, d, now, self.delay_ms, orphans).await
                    {
                        Ok(true) => run.unlinked_segments += 1,
                        Ok(false) => {}
                        Err(e) => {
                            tracing::warn!(code = %e.code(), "exec: a dead segment was not reclaimed")
                        }
                    }
                }
            }
            // S4.12b part (b): the namespace's unverifiable members, and (R2) its hold after a busy KMS answer
            drop(open);
            if let Some(budget) = &budget {
                run.scrub_unverifiable += budget.unverifiable();
                self.close_budget(ns, pass, budget);
            }
            if let (Some(pairs), Some(b)) = (rebalance_pairs, rb_budget.as_mut()) {
                run.migrated_records += self
                    .rebalance_namespace(md, store, &ctx, ns, &pairs, b, now)
                    .await;
            }
        }
        if run != ReclaimRun::default() {
            tracing::info!(
                trimmed = run.trimmed,
                retired_rows = run.retired_rows,
                unlinked_segments = run.unlinked_segments,
                relocated_records = run.relocated_records,
                migrated_records = run.migrated_records,
                compact_candidates = run.compact_candidates,
                compact_deferred = run.compact_deferred,
                under_protected = run.under_protected,
                unrecoverable = run.unrecoverable,
                scrub_bad = run.scrub_bad,
                scrub_unverifiable = run.scrub_unverifiable,
                "exec: reclaim pass"
            );
        }
        run
    }

    /// Outbox retention (SEAM-03 §3.12) over every partition of `ctx`'s namespace (object-io `trim_outbox`, at most
    /// `PAGES_PER_PASS` transactions per partition). `now_ns` is the process's commit clock (TSO-stamped with option
    /// (A)): it never runs ahead of the commit times it stamped and lags while idle, so the trim errs late; it is never
    /// the node's wall clock. Before the clock has issued a time nothing is trimmed. Returns the events deleted.
    /// S3.4 (SEAM-21 F7): releases `ctx`'s namespace's expired quota reservations under the maintenance scope
    /// (object-io `quota::sweep_expired`); the count released. A failure is logged and the next pass retries.
    pub(crate) async fn sweep_quota<M: MetadataAuthority>(
        &self,
        md: &M,
        ctx: &RequestContext,
    ) -> usize {
        let scope =
            MetadataScope::for_maintenance(ctx, Deadline::after(Instant::now(), STEP_DEADLINE));
        match nv_stx_object_io::pipeline::quota::sweep_expired(md, &scope, mint).await {
            Ok(s) => s.released,
            Err(e) => {
                tracing::warn!(code = %e.code(), "exec: a namespace's expired quota reservations were not swept");
                0
            }
        }
    }

    /// S4.19 metering-on follow-up (C3): folds `ctx`'s namespace's usage deltas into their buckets' shard 0 under the
    /// maintenance scope (object-io `quota::fold_deltas`, at most its page bound and within this step's deadline); the
    /// rows folded. A failure is logged and the next pass retries.
    pub(crate) async fn fold_usage<M: MetadataAuthority>(
        &self,
        md: &M,
        ctx: &RequestContext,
    ) -> usize {
        let scope =
            MetadataScope::for_maintenance(ctx, Deadline::after(Instant::now(), STEP_DEADLINE));
        match nv_stx_object_io::pipeline::quota::fold_deltas(md, &scope, mint).await {
            Ok(f) => {
                // the A/B's backlog oracle: rows folded per pass against the PUTs metered (one INFO line per pass that
                // read a row, never per PUT)
                if f.scanned > 0 {
                    tracing::info!(
                        scanned = f.scanned,
                        folded = f.folded,
                        bytes = f.bytes,
                        failed = f.failed,
                        "exec: usage deltas folded into their buckets' shard 0"
                    );
                }
                f.folded
            }
            Err(e) => {
                tracing::warn!(code = %e.code(), "exec: a namespace's usage deltas were not folded");
                0
            }
        }
    }

    pub(crate) async fn trim<M: MetadataAuthority>(
        &self,
        md: &M,
        ctx: &RequestContext,
        now_ns: i64,
    ) -> usize {
        let Some(bucket) = ctx.bucket().map(|b| b.bucket) else {
            return 0;
        };
        if now_ns <= OUTBOX_RETENTION_NS {
            return 0;
        }
        let mut trimmed = 0;
        let mut held = None;
        let class_held = self.held_consumers();
        for p in 0..OUTBOX_PARTITIONS {
            for _ in 0..PAGES_PER_PASS {
                let scope = MetadataScope::for_maintenance(
                    ctx,
                    Deadline::after(Instant::now(), STEP_DEADLINE),
                );
                match trim_outbox(
                    md,
                    &scope,
                    p,
                    &MANDATORY_CONSUMERS,
                    &class_held,
                    bucket,
                    now_ns,
                    mint,
                )
                .await
                {
                    Ok(t) => {
                        trimmed += t.trimmed;
                        if let Some(c) = t.held_by {
                            self.trim_held
                                .fetch_add(1, core::sync::atomic::Ordering::Relaxed);
                            held.get_or_insert((p, c));
                        }
                        if t.trimmed < TRIM_BATCH as usize {
                            break;
                        }
                    }
                    Err(e) => {
                        tracing::warn!(partition = p, code = %e.code(), "exec: a partition's outbox was not trimmed");
                        break;
                    }
                }
            }
        }
        self.trimmed.fetch_add(
            u64::try_from(trimmed).unwrap_or(u64::MAX),
            core::sync::atomic::Ordering::Relaxed,
        );
        if let Some((partition, consumer)) = held {
            let scope = ctx.scope();
            let ns = (*scope.tenant.as_bytes(), *scope.namespace.as_bytes());
            let mut warned = self
                .held_warned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let due = warned
                .get(&ns)
                .is_none_or(|at| at.elapsed() >= HELD_WARN_EVERY);
            if due {
                warned.insert(ns, Instant::now());
                tracing::warn!(
                    partition,
                    consumer = consumer.as_str(),
                    held_total = self.trim_held(),
                    "exec: a mandatory outbox consumer is more than 24 h behind; it holds the retention trim"
                );
            }
        }
        trimmed
    }

    /// Outbox events trimmed since start.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn trimmed(&self) -> u64 {
        self.trimmed.load(core::sync::atomic::Ordering::Relaxed)
    }

    /// Trims a lagging mandatory consumer held (one per partition pass) since start.
    pub(crate) fn trim_held(&self) -> u64 {
        self.trim_held.load(core::sync::atomic::Ordering::Relaxed)
    }
}

#[cfg(test)]
mod quota_sweep_tests;
#[cfg(test)]
mod trim_tests;

/// WP-D3-04 (XO ruling of 16 November 2026, "24 h / 32"): object-io sizes the scrub rate for one pass every
/// `SCRUB_PASS_INTERVAL_S`; that must be this reclaimer's tick, or every sweep misses (or overshoots) its target.
/// S4.4 task 4 (WP-D3-04, CT-EXT-68 (a); SEAM-16 INV-EXT-64): a planner's selection is admitted only as positions in
/// the host's own list.
#[cfg(test)]
mod admit_selection_tests {
    use super::admit_selection;

    /// DENY: a hostile or broken planner's indices out of range and repeated are dropped, so no candidate is applied
    /// twice and nothing outside the list is reached; an empty list admits nothing whatever is named.
    #[test]
    fn ct_ext_68_a_out_of_range_and_repeated_picks_are_dropped() {
        assert_eq!(
            admit_selection(&[3, 9, 1, 3, usize::MAX, 1, 0], 4),
            vec![3, 1, 0]
        );
        assert_eq!(admit_selection(&[0, 0, 0], 1), vec![0]);
        assert!(admit_selection(&[0, 1, 2], 0).is_empty());
    }

    /// ALLOW: a well-formed selection (in range, once each) is admitted unchanged, in the planner's order (best first).
    #[test]
    fn ct_ext_68_a_a_well_formed_selection_is_admitted_unchanged() {
        assert_eq!(admit_selection(&[2, 0, 3], 4), vec![2, 0, 3]);
        assert!(admit_selection(&[], 4).is_empty());
    }
}

#[cfg(test)]
mod scrub_rate_tests {
    #[test]
    fn the_scrub_rate_is_sized_for_this_reclaimers_tick() {
        assert_eq!(
            super::RECLAIM_TICK.as_secs(),
            nv_stx_object_io::pipeline::reclaim::SCRUB_PASS_INTERVAL_S
        );
    }
}
