//! Early answers with background publication, used by two switches (`PLANS/architecture/proposals/small-put-parity.md`):
//! - Option (A) 1-sync (data path, every `data-path` build since P3b-2 S4, configured by a bed's or (P3b-2 S6) a product
//!   start; XO, 9 November 2026): the config key
//!   [`crate::config::OBJECT_META_ONE_SYNC_KEY`] ([`object_meta_gate`]). An eligible PUT's data record carries its
//!   OBJECT_META (metadata + commit mark) and is answered after that record's one fdatasync; a crash before its
//!   publication commits is replayed at the next start before anything is served (`super::bench_replay`). Single
//!   storage node (q90: a bed with more than one, under its cross-node window, [`cluster_window`]; a product start on
//!   more than one takes two-sync) and unversioned buckets only: elsewhere PUTs take two-sync automatically
//!   ([`OneSyncFallback`], [`versioned_buckets`]; S6.19, never a refused start).
//! - BENCH CEILING ONLY, NOT CRASH-SAFE (XO GO, 8 November 2026; §4 item 1): the answer before publication with no
//!   OBJECT_META. Compiled only with the cargo feature `bench-ack-before-publish`, which neither `default` nor
//!   `generic` reaches (`main.rs` `bench_ack_feature_is_never_in_a_release_set`) and which `xtask dist` refuses in every
//!   artifact graph; active only when the config sets `bench_ack_before_publish` AND the environment carries
//!   `NV_STX_BENCH_MARKER=ceiling-not-crash-safe` (`gate`); a build without the feature refuses the key (exit 78).
//!
//! What it does once active: an eligible whole PutObject (`PutExec::early_eligible`: unconditional, written as records,
//! one publication, no transform) is answered as soon as its records are durable and its permit passed every check that
//! runs before a publication today (`PutExec::permit_early`: steps 1-4, the SEAM-14 re-run over the permit's own view
//! included). Its publication, object-io's unchanged `publish` over the same request (less the folded gate, whose
//! re-run already ran), then runs on a thread of its own ([`BenchPut::start`]). A publication that fails after the
//! answer is the named loss: one `tracing::warn!` with the bucket, generation and code, and a count ([`BenchAck::lost`]).
//! A crash, or a lost metadata store, before it commits loses the PUT as well.
//!
//! Order: a one-sync PUT takes its place ([`BenchAck::admit`], through [`BenchPut::start`]) BEFORE its permit view is
//! read, then reads the view (its TSO), then takes its commit time from that TSO under the state lock
//! ([`BenchAck::issue`], through [`Slot::issue`]). So every drain or gate that checks this process's places after a
//! change committed at C (a DeleteBucket's [`delete_bucket_gate`], a key writer's [`fence_key_writer`]) either sees the
//! PUT's place, or the PUT's view TSO is later than C (E3b-2 HIGH-2 fix). The publications of one key run in the order
//! their commit times were issued (the issue moves the place to the back of its key's queue), never later than their
//! answers, so a PUT answered after another was answered publishes after it. A key writer that takes a commit time of its own (a PUT on the normal path,
//! a CompleteMultipartUpload) first fences the key ([`fence_key_writer`]): no new early place for the key, then the
//! key's earlier places settle, then its time is issued, so an answered PUT is never superseded before its publication
//! (E3b-2 HIGH fix). Different keys of a bucket publish concurrently; behind the read barrier no reader of this
//! process can tell that from bucket order.
//!
//! Read barrier: the background publications not yet finished, per key and per bucket. A read waits only for those
//! answered before it arrived (E4: steady ingest cannot starve it) of the keys it reads, at most [`READ_BARRIER`], then
//! is refused with the retryable `MD_AUTHORITY_UNAVAILABLE`: a GET, DELETE or Complete on this process's exec server
//! ([`read_barrier`]) and the lb's `ResolveRead` (GET, HEAD) wait for their key only, a `ListObjects` for the keys under
//! its prefix after its `start-after`, and `ListUploads`/`ListParts` for the bucket ([`BenchAck::meta_barrier`], S6.25).
//! Reads served by any other process do not see it (single node only).

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::future::Future;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_cp_019_tikv_metadata::catalog::ProductStandIns;
use nv_stx_errors::{Effect, NvStxError, err, io};
use nv_stx_kernel::resources::admission::QuotaCommit;
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_object_io::pipeline::gc_handoff::AnsweredChunks;
use nv_stx_object_io::pipeline::multipart::{
    CompleteFate, OrderedComplete, PartCommitRequest, PartFate, PartOutcome,
};
use nv_stx_object_io::pipeline::publication::{ChunkIds, PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::put::{PermitVerdict, PutReady};
use nv_stx_object_io::pipeline::versioning::{PublishDisposition, UNVERSIONED_PUBLISH};
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, ManifestId, OutboxEventId, StagingLeaseId, UploadId,
};

use super::put::{Publish, Reconciled};
use super::reclaim::Reclaimer;

/// The environment variable the ceiling's start requires beside its config key.
#[cfg(feature = "bench-ack-before-publish")]
pub(crate) const MARKER_ENV: &str = "NV_STX_BENCH_MARKER";
/// Its one accepted value: whoever starts the process states that it is not crash-safe.
#[cfg(feature = "bench-ack-before-publish")]
pub(crate) const MARKER: &str = "ceiling-not-crash-safe";
/// The longest a read waits for the bucket's background publications before it is refused as unavailable.
pub(crate) const READ_BARRIER: Duration = Duration::from_secs(5);
/// The most background publications in flight in this process; past it a PUT takes the normal path.
pub(crate) const MAX_PENDING: usize = 256;

/// The start's bench gate: `Ok(None)` when the config does not ask for the ceiling; `Ok(Some(_))`, with one WARN line,
/// when it does and `marker` (the environment's [`MARKER_ENV`]) is [`MARKER`].
///
/// # Errors
/// The config asks for the ceiling without the marker (or with another value): the start is refused (exit 78).
#[cfg(feature = "bench-ack-before-publish")]
pub(crate) fn gate(
    configured: bool,
    marker: Option<&str>,
) -> Result<Option<Arc<BenchAck>>, String> {
    if !configured {
        return Ok(None);
    }
    if marker != Some(MARKER) {
        return Err(format!(
            "`{}` is set but the environment does not carry {MARKER_ENV}={MARKER}: refusing a start that \
             acknowledges PUTs before publication (not crash-safe)",
            crate::config::BENCH_ACK_KEY
        ));
    }
    tracing::warn!(
        marker = MARKER,
        "BENCH CEILING: PUTs are acknowledged before publication; not crash-safe"
    );
    Ok(Some(Arc::new(BenchAck::default())))
}

/// A key's place in its bucket.
type KeyRef = (BucketId, Vec<u8>);

/// The most keys whose highest answered stamp [`State`] keeps for [`KeyWriterFence::issue`]'s check (a bed process
/// writes many keys; the map never grows past this). A key evicted from it has no place and no writer, so every one of
/// its answered stamps was issued before any later writer's fence was granted and is below that writer's TSO by PD's
/// strict monotonicity alone.
const ANSWERED_STAMPS: usize = 16 * MAX_PENDING;

#[derive(Debug, Default)]
struct State {
    /// The tickets of each bucket's unfinished background publications (the read barrier; E4: a reader waits only for
    /// the tickets taken before it arrived, never for the bucket to drain to zero).
    buckets: HashMap<BucketId, BTreeSet<u64>>,
    /// The tickets of each key's unfinished publications, which is their publication order: the issued ones in order of
    /// their raw stamps ([`BenchAck::issue`]), each behind every ticket not yet issued that was placed before its issue.
    /// Not sorted by ticket number.
    keys: HashMap<KeyRef, VecDeque<u64>>,
    /// The raw stamp ([`super::route_put::tso_ns`]) of each issued ticket still queued in [`Self::keys`].
    stamps: HashMap<u64, i64>,
    /// SEAM-05 ruling (b), item 3: each key's highest answered stamp, for [`KeyWriterFence::issue`]'s fail-closed check.
    /// Bounded: at most [`ANSWERED_STAMPS`] keys, the oldest-entered key with no place and no writer evicted first
    /// ([`State::remember_answered`]).
    answered: HashMap<KeyRef, i64>,
    /// The keys of [`Self::answered`] in the order they entered it.
    answered_order: VecDeque<KeyRef>,
    /// E1: the DeleteBuckets in flight, per bucket ([`DeleteFence`]); a PUT of such a bucket takes no early place.
    deleting: HashMap<BucketId, usize>,
    /// S6.19 (automatic fallback, §9.12.4 item 2): the buckets whose PUTs take two-sync (versioned at the start's read;
    /// option (A)'s replay rule serves unversioned buckets only until S6.24).
    two_sync_buckets: HashSet<BucketId>,
    /// S6.24 slice 1 (every data-path build since slice 2's gate flip): the Enabled buckets whose PUTs keep one-sync at this start
    /// ([`versioning_split`]), and (slice 2) those [`VersioningChange::lift`] lifted; their Completes take two-sync
    /// ([`BenchAck::puts_only`]): a one-sync Complete names no version. A membership demotion lists each two-sync
    /// again ([`BenchAck::demote_lifted`]).
    puts_only: HashSet<BucketId>,
    /// S6.24 slice 2: the PutBucketVersioning changes in flight, per bucket ([`VersioningChange`], from
    /// [`versioning_drain`] until its commit outcome): `(in flight, epoch)`, the epoch moving at every change's start
    /// and end, so [`VersioningChange::lift`] sees whether any other change of the bucket overlapped its own.
    versioning_changes: HashMap<BucketId, (usize, u64)>,
    /// E3b-2 HIGH fix: the key writers ([`fence_key_writer`]) in flight, per key; while a key has one, a PUT of it takes
    /// no early place ([`BenchAck::admit`] answers `None`), as E1's [`DeleteFence`] does for a bucket.
    writers: HashMap<KeyRef, usize>,
    /// S6.21 gap 3e: the key writers of [`Self::writers`] whose wait has passed ([`fence_writer`]) and whose commit has
    /// not ended, per key. A conditional PUT decides only once none is left ([`fence_conditional`]).
    granted: HashMap<KeyRef, usize>,
    /// S6.21 gap 3e: the keys a conditional PUT is deciding ([`ConditionalFence`], from its grant until its early place
    /// and commit time are taken, or it gives up). While a key is here no other key writer's wait passes, so nothing
    /// changes the key's head between the decision's view and its place.
    deciding: HashSet<KeyRef>,
    /// S6.24 slice 3 (XO MAJOR ruling on #3253): the keys whose versioned answered PUT a writer lock refused and
    /// [`settle_in_order`] is retrying, per key. Lock operations of such a key pass [`fence_lock_op`] (the lock holder's
    /// heartbeat and release must never wait behind a retry that waits on that lock); every other key writer still waits.
    parked: HashMap<KeyRef, usize>,
    /// q90 Q2: each unfinished place's bucket and floor (`node_window::floor_now` when it was taken).
    floors: HashMap<u64, (BucketId, u64)>,
    total: usize,
    next: u64,
    /// q87 MP2b: the latest TSO [`BenchAck::window_floor`] observed (0 before the first).
    seen_tso: u64,
    /// q87 MP2b: each unfinished ticket's floor, `seen_tso` when it was admitted. Its write's order stamp is a TSO taken
    /// after its admission, so it is above its floor. (Not q90's `floors`, which a bed's node window lists.)
    lwm_floors: BTreeMap<u64, u64>,
    /// S6.23: the (tenant, namespace) of every answered PUT whose live publication a writer lock refused in this
    /// process ([`BenchAck::floor_holds`]): their closed segments never join the replay floor until a restart.
    floor_held: BTreeSet<([u8; 16], [u8; 16])>,
    /// S4.3 C2 (SEAM-03 ruling R-S43C1-b): the keys of each answered, unfinished ticket's sealed records, noted when
    /// its job is handed over ([`Slot::send`], [`Slot::hold`]) and dropped when it finishes; the retirement census reads
    /// it ([`BenchAck::pending_sealed_under`]). A ticket whose records are all raw has no entry.
    sealed: HashMap<u64, PendingSeal>,
}

/// S4.3 C2: what one answered publication's sealed records are under (never logged: key bytes stay in process).
#[derive(Debug, Clone)]
struct PendingSeal {
    /// The namespace the PUT writes into (a key is of one namespace's domain).
    namespace: NamespaceScope,
    /// The `KeyRef v1` of each sealed record whose key the sealer reported.
    keys: Vec<[u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN]>,
    /// A sealed record names no key (it could be under any version of its namespace's keys).
    unknown: bool,
}

impl PendingSeal {
    /// `job`'s entry: its records' keys, and whether a sealed one (by its receipt's representation) names none; `None`
    /// when every record is raw.
    fn of(job: &Job) -> Option<Self> {
        let refs = job.ready.key_refs();
        let unknown = job.ready.receipts().iter().any(|r| {
            u32::from(r.representation.encryption.code)
                != u32::from(nv_stx_format::record::ENCRYPTION_NONE)
                && !refs.iter().any(|(id, _)| *id == r.record_id)
        });
        let keys: Vec<_> = refs.iter().map(|(_, k)| *k).collect();
        (unknown || !keys.is_empty()).then(|| Self {
            namespace: *job.ctx.scope(),
            keys,
            unknown,
        })
    }
}

/// S6.23 (q81, eventual cross-node visibility): the publication lag, from a one-sync PUT's answer to its background
/// publication's commit, over every committed publication since the start. Bounded and lock-free: power-of-two
/// buckets of microseconds (bucket `i` counts lags below `2^(i+1)` µs and at least `2^i`, bucket 0 everything under 2
/// µs, the last everything from `2^(LAG_BUCKETS-1)` µs, about 36 min, up), so a quantile is answered as its bucket's
/// upper bound (at most 2x high, never low). Read through `BenchAck::log_counts`'s `lag_*` fields.
#[derive(Debug, Default)]
pub(crate) struct PublicationLag {
    buckets: [AtomicU64; LAG_BUCKETS],
    max_us: AtomicU64,
}

/// The buckets of [`PublicationLag`].
const LAG_BUCKETS: usize = 32;

impl PublicationLag {
    /// Counts one publication that became visible `lag` after its answer.
    pub(crate) fn record(&self, lag: Duration) {
        let us = u64::try_from(lag.as_micros()).unwrap_or(u64::MAX);
        let i = (u64::BITS - us.leading_zeros()).saturating_sub(1) as usize;
        self.buckets[i.min(LAG_BUCKETS - 1)].fetch_add(1, Ordering::Relaxed);
        self.max_us.fetch_max(us, Ordering::Relaxed);
    }

    /// How many publications were counted.
    pub(crate) fn count(&self) -> u64 {
        self.buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .fold(0, u64::saturating_add)
    }

    /// The largest lag counted, in µs.
    pub(crate) fn max_us(&self) -> u64 {
        self.max_us.load(Ordering::Relaxed)
    }

    /// An upper bound, in µs, of the `permille`/1000 quantile (500 the median, 990 p99): the upper edge of the bucket
    /// holding it, capped at [`PublicationLag::max_us`]. `None` before any publication.
    pub(crate) fn quantile_us(&self, permille: u64) -> Option<u64> {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|b| b.load(Ordering::Relaxed))
            .collect();
        let n = counts.iter().copied().fold(0, u64::saturating_add);
        if n == 0 {
            return None;
        }
        // the rank of the quantile, 1-based: ceil(n * permille / 1000), at least 1
        let rank = (u128::from(n) * u128::from(permille.min(1000)))
            .div_ceil(1000)
            .max(1);
        let mut seen = 0u128;
        for (i, c) in counts.iter().enumerate() {
            seen += u128::from(*c);
            if seen >= rank {
                let upper = if i + 1 >= 64 {
                    u64::MAX
                } else {
                    (1u64 << (i + 1)) - 1
                };
                return Some(upper.min(self.max_us()));
            }
        }
        Some(self.max_us())
    }
}

impl State {
    /// Records `stamp` as an answered stamp of `k` (its highest one is kept), then evicts down to [`ANSWERED_STAMPS`]
    /// keys, oldest-entered first, never a key that still has a place or a writer (those are re-queued).
    fn remember_answered(&mut self, k: &KeyRef, stamp: i64) {
        match self.answered.get_mut(k) {
            Some(at) => *at = (*at).max(stamp),
            None => {
                self.answered.insert(k.clone(), stamp);
                self.answered_order.push_back(k.clone());
            }
        }
        let mut turns = self.answered_order.len();
        while self.answered.len() > ANSWERED_STAMPS && turns > 0 {
            turns -= 1;
            let Some(old) = self.answered_order.pop_front() else {
                break;
            };
            if self.keys.contains_key(&old) || self.writers.contains_key(&old) {
                self.answered_order.push_back(old);
            } else {
                self.answered.remove(&old);
            }
        }
    }
}

/// The process's background publications (one per active start).
#[derive(Debug, Default)]
pub(crate) struct BenchAck {
    state: Mutex<State>,
    changed: Condvar,
    /// The async side of `changed`, for the META host's tasks.
    cleared: tokio::sync::Notify,
    published: AtomicU64,
    lost: AtomicU64,
    /// Eligible PUTs that found no early place and took the normal path (review M1).
    fallbacks: AtomicU64,
    /// S6.23 (q81): how long each committed background publication took from its PUT's answer, the time another node
    /// may still miss the write (the "small delay" q81 accepts).
    lag: PublicationLag,
    /// E3b-2 HIGH safety net: answered PUTs whose live publication found a newer version current (superseded after
    /// their answer). On a single node each is also an integrity alarm ([`publish_answered`]), unreachable while every
    /// key writer takes [`fence_key_writer`]; the name stays generic because a cluster build (S6.23) makes it a
    /// counted normal outcome. Never counted for the crash replay's Superseded.
    answered_publications_superseded: AtomicU64,
    /// S6.22 slice A2: eligible PUTs over a head with no raw TSO stamp (`HeadOrder::PreTso`), taken two-sync once.
    pre_tso: AtomicU64,
    /// S6.25 slice 1 item 1: eligible PUTs whose permit view held a writer lock on the key (`KeyLock::Refuses`),
    /// taken two-sync.
    locked: AtomicU64,
    /// S4.6 Object Lock slice 2 step 2d (OL2 D1): eligible PUTs whose permit view held the bucket's field 64 (a
    /// lock-enabled bucket), taken two-sync.
    lock_enabled: AtomicU64,
    /// S6.25 slice 1 (note 1, S6.22 v5 §8): answered PUTs whose publication a writer lock refused after the answer;
    /// each is an integrity alarm ([`publish_answered`]), unreachable while every writer of the key's lock record fences
    /// the key first ([`fence_key_writer`]) and the permit view reads the lock.
    answered_publications_lock_refused: AtomicU64,
    /// S6.24 slice 1: eligible PUTs whose permit view (at their `T`) found a bucket versioning one-sync does not serve
    /// in this build ([`enabled_one_sync`]), taken two-sync.
    versioned_two_sync: AtomicU64,
    /// S6.24 slice 1 (c): answered PUTs of a versioned bucket whose live publication found a newer version current; each
    /// is kept unpublished for the next start (never dropped) with an ERROR alarm ([`publish_answered`]).
    answered_versioned_kept: AtomicU64,
    /// S6.19 (automatic fallback): every PUT of this process takes two-sync (more than one storage node, or the
    /// buckets' versioning could not be read at the start), never a refused start.
    process_two_sync: std::sync::atomic::AtomicBool,
    /// S6.24 slice 2: the start's fallback ([`OneSyncFallback::apply`]) found exactly this node in `holders[]` (or none)
    /// and no process fallback, so a committed change to Enabled may lift its bucket's two-sync
    /// ([`VersioningChange::lift`]). `false` until a start applies its fallback (fail-safe: no lift).
    single_holder: std::sync::atomic::AtomicBool,
    /// Option (A) ([`object_meta_gate`]): 0 off; 2 the 1-sync form (an eligible one-record PUT holds its record and
    /// writes it with its OBJECT_META after the verdict, one fdatasync). 1 (the removed bench 2-sync form) is never set.
    object_meta: std::sync::atomic::AtomicU8,
    /// Option (A): the start's crash replay finished (`super::bench_replay`). Until it has, every META read of
    /// a bucket is refused as unavailable (R4: no LIST or lookup misses an answered PUT); a failed replay never sets it.
    replayed: std::sync::atomic::AtomicBool,
    /// S6.20 E3b-3: the T1 audit sealer whose reserve a one-sync PUT reads before its place and before its answer
    /// (`super::audit_reserve`); set once by the exec host (`ExecHost::with_bench`). Unset: no reserve check (tests
    /// of the bench path alone).
    sealer: std::sync::OnceLock<Arc<super::audit_sealer::AuditSealer>>,
    /// S6.23 (review M4): the exec host's registry of answered PUTs kept unpublished for a later start
    /// (`bench_replay::GivenUp`), where a live writer-lock refusal is noted for its key's DELETE on this node; set once
    /// by the exec host (`ExecHost::with_bench`), in every build. Unset: nothing noted (tests of the bench path alone).
    given_up: std::sync::OnceLock<Arc<super::bench_replay::GivenUp>>,
    /// SEAM-21 slice 2 R6 (flag F1: per process, so one storage node's in-process admissions are not seen by
    /// another's W1): each limited bucket's in-process admitted bytes `P`, behind its own gate; every W1 of the bucket
    /// runs holding it ([`Self::quota_gate`]).
    quota_pending: Mutex<HashMap<BucketId, Arc<Mutex<u64>>>>,
    /// q90 Q2: this node's NodeWindow rows, set by every bed start (S6.23 M1) and (S6.29-P4a) by a product start on a
    /// multi-holder catalog; unset (a single-holder product start): no NodeWindow call anywhere.
    window: std::sync::OnceLock<Arc<super::node_window::NodeWindows>>,
    /// SEAM-05 S6.29-P4d: this process's cross-node read barrier needs its window ([`BenchAck::require_window`]): set
    /// by a multi-holder product start behind [`product_read_gate`], before any read is served (S6.29-P4e: multi-holder
    /// as the exec start counts it, membership included: `node_window::product_holders`). Set and no window (no
    /// node identity at the window start): [`cross_node_barrier_within`] and [`BenchAck::meta_barrier`] refuse
    /// (retryable), never pass. Unset (a bed, a lone product node, every product start while
    /// [`product_cluster_one_sync_ready`] is false): a node with no window passes as before.
    window_required: std::sync::atomic::AtomicBool,
    /// S6.23 C1: this process's writer lease (`super::writer_lease`), set at the start of a bed naming more than one
    /// storage node, before any PUT is served; S6.23 M9-1: also at a product start whose ClusterMembership record
    /// names this node. Unset (one storage node, or an undeclared product start): every lease check passes.
    lease: std::sync::OnceLock<Arc<super::writer_lease::WriterLease>>,
    /// S6.23 MAJOR-B: this process's held carriers after a release (`super::held_keys`): the per-key write gate and
    /// the own-key not-found check.
    pub(crate) held: Arc<super::held_keys::HeldKeys>,
    /// SKEW-STALE-READ: a windowless (product) process's read gate and settled check ([`Self::set_windowless`]);
    /// unset on a bed (every node keeps a window), where reads are never gated on it.
    windowless: std::sync::OnceLock<Arc<super::membership::Windowless>>,
    /// S6.23 C1: eligible PUTs and Completes that found the writer lease not held at admission and took two-sync.
    no_lease_two_sync: AtomicU64,
    /// q162 C2: eligible PUTs and Completes of a windowless process that took two-sync because their bucket could not be
    /// listed before the ack, or the flag period of their listing ended before it ([`Ticket::listed_still`]).
    unlisted_two_sync: AtomicU64,
    /// S6.28 L0: the threads background publications run on, kept and reused ([`PublisherPool`]).
    pool: PublisherPool,
    /// S6.28 L1: the answered PUTs whose publications wait to share one transaction ([`Grouper`]).
    groups: Grouper,
    /// S6.28 L1: whether [`Grouper`] is used at all (`object_meta_group_publication`; off by default).
    group_publication: std::sync::atomic::AtomicBool,
    /// E5b tail run (bed only): the hold file ([`BenchAck::set_publication_hold`]); unset holds nothing.
    #[cfg(feature = "bed-config-source")]
    hold_file: std::sync::OnceLock<std::path::PathBuf>,
    /// q79 slice 3: whether a PutObject of 2..=16 records is held one-sync (`object_meta_one_sync_multi_record`, set at
    /// start; the process default before that is off).
    multi_record: std::sync::atomic::AtomicBool,
    /// q79 C4: whether a PutObject of more than 16 records is held one-sync as a chain (`object_meta_one_sync_chained`,
    /// set at start; off until the start's replay reads v6 carriers, C5, review HIGH on C4).
    chained: std::sync::atomic::AtomicBool,
    /// S6.21 gap 3d': whether an UploadPart of 2..=16 records is held one-sync too (`object_meta_one_sync_multipart_parts`,
    /// set at start; off by default).
    multipart_parts: std::sync::atomic::AtomicBool,
    /// S6.21 gap 3e: whether a whole PutObject with `If-None-Match: *` is answered one-sync on a single node
    /// (`object_meta_one_sync_conditional`, set at start; off by default).
    conditional: std::sync::atomic::AtomicBool,
    /// S6.21 gap 3f(i) A: whether a whole PutObject into a dedup bucket whose records all missed is answered one-sync on
    /// a single node (`object_meta_one_sync_dedup_miss`, set at start; off by default).
    dedup_miss: std::sync::atomic::AtomicBool,
    /// S6.21 gap 3f(i) A (SEAM-05 owner condition 1): dedup PUTs held for the all-miss decision that took two-sync (a
    /// hit, a lookup error, a timeout, or a body that could not carry the decision), one per PUT.
    dedup_two_sync: AtomicU64,
    /// S4.32 S9: the cluster's `protection.ack_mode` (0 `two-sync`, the default; 1 `one-sync-holders`), set by the
    /// start from the bed source or the signed catalog ([`Self::set_ack_mode`]) and read by every PUT at its W1 pin
    /// ([`Self::ack_mode_two_sync`]), so a change applies to the next PUT.
    ack_mode: std::sync::atomic::AtomicU8,
    /// S4.32 S9: this process's writes are copies bound across servers, the writes `one-sync-holders` governs
    /// ([`ack_mode_effect`]). S4.32 S5's start sets it when it wires storage peers over a bound bed source
    /// ([`Self::set_bound_copies`]); a PUT whose own W1 placement is resolved reads its own facts instead
    /// ([`Self::ack_mode_two_sync_at`]).
    bound_copies: std::sync::atomic::AtomicBool,
    /// S4.32 S9 (§7 Q11, ruling 5(a)): the EC override's INFO is logged (once per process).
    ack_mode_ec_logged: std::sync::atomic::AtomicBool,
    /// S4.32 S9: writes over bound copies that took two-sync because `protection.ack_mode` is `one-sync-holders` and
    /// the S6.26 cross-server gate is closed ([`cross_server_one_sync_open`]), one per write.
    ack_mode_two_sync: AtomicU64,
    /// S4.32 S5 (nv-stx7's ruling (1)): writes over bound copies below policy (D2) that took two-sync under
    /// `one-sync-holders`, counted apart from the gate-closed fallback.
    below_policy_two_sync: AtomicU64,
    /// S6.23 slice G: bound writes under `one-sync-holders` with the gate open that took two-sync for fewer than two
    /// holder nodes ([`AckModeEffect::TooFewHolders`]), one per write.
    too_few_holders_two_sync: AtomicU64,
    /// S6.23 slice G: bound writes under `one-sync-holders` with the gate open into a versioned bucket that took
    /// two-sync ([`AckModeEffect::Versioned`]), one per write.
    versioned_holders_two_sync: AtomicU64,
    /// S4.32 S5 part 3 (item 1, nv-stx5's slice G MED): bound writes (C3/D2) whose permit view at COMMIT time read a
    /// versioned bucket (Enabled or Suspended), whatever the W1 view held; each took two-sync
    /// ([`Self::bound_versioned_at_commit`]), counted apart from G's W1 `Versioned` reason.
    bound_versioned_at_commit_two_sync: AtomicU64,
    /// S6.23 slice G (H5): the bed's opener of the S6.26 cross-server gate, set once at start from the bed config
    /// (`one_sync.cross_server_gate = "open"`, [`Self::open_cross_server_gate_on_bed`]); never closed again. Exists only in
    /// a bed build: a product build has no way to open the gate.
    #[cfg(feature = "bed-config-source")]
    bed_cross_server_gate: std::sync::atomic::AtomicBool,
}

/// E5b tail run: how often a held publication looks at its hold file again.
#[cfg(feature = "bed-config-source")]
const HOLD_POLL: Duration = Duration::from_millis(20);

/// One background publication's whole run on a publisher thread ([`BenchPut::start`]'s body).
type PublishTask = Box<dyn FnOnce() + Send>;

/// S6.28 L0 (card profile of 12 November 2026: one OS thread was created and torn down per answered one-sync PUT, ~510
/// a second at c32 on 8 cores): the publication threads are kept and reused. Each task still runs on a thread of its
/// own, never queued behind another, because a task blocks in its key's turn ([`BenchAck::wait_turn`]) on an earlier
/// task of the same key; queueing could leave every thread waiting on a task that has none. The cap is
/// [`MAX_PENDING`]: `admit` holds at most that many places, and each task holds one, so a place never lacks a thread
/// except in the instant a finished thread takes to report itself idle (the PUT then takes the normal path, as when a
/// thread could not be spawned before).
#[derive(Debug)]
struct PublisherPool {
    /// The idle threads' inboxes (a thread puts its own back after each task).
    idle: Arc<Mutex<Vec<mpsc::SyncSender<PublishTask>>>>,
    /// Threads alive (spawned, not yet ended).
    alive: Arc<std::sync::atomic::AtomicUsize>,
    /// Threads ever spawned (tests: reuse).
    spawned: std::sync::atomic::AtomicUsize,
    /// The most threads alive at once.
    cap: usize,
}

impl Default for PublisherPool {
    fn default() -> Self {
        Self::with_cap(MAX_PENDING)
    }
}

/// Counts a publisher thread out however it ends (a panicking task included).
struct Alive(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for Alive {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// S6.28 L1 (group publication): answered PUTs at the front of their key's queue publish together, several in ONE
/// metadata transaction (`publication::publish_group_in`: one transaction and one commit for the group; each member still takes its own
/// lock request inside it). Leader and followers,
/// with no thread of its own and no wait added: each publication thread queues its job; while no group is in flight,
/// one of them leads, takes the queued jobs that may share a transaction ([`Grouper::take`]) and publishes them, then
/// hands the lead on. So jobs group only while an earlier group is committing: at low concurrency every group is one
/// job, which takes the single path unchanged. A member the group gives back (its own refusal, a group that did not
/// commit or whose outcome is unknown) also takes the single path, whose own marker read settles it.
#[derive(Debug, Default)]
pub(crate) struct Grouper {
    state: Mutex<GroupState>,
    changed: Condvar,
    /// Members published in a group, and the groups that committed.
    pub(crate) grouped: AtomicU64,
    pub(crate) groups: AtomicU64,
}

#[derive(Debug, Default)]
struct GroupState {
    next: u64,
    queue: VecDeque<(u64, Arc<Job>)>,
    /// Each decided job: `true` when its group committed it.
    done: HashMap<u64, bool>,
    leading: bool,
}

/// Removes a publication thread's own job from the queue (and any decision for it) when its call ends.
struct Own<'a> {
    grouper: &'a Grouper,
    id: u64,
}

impl Drop for Own<'_> {
    fn drop(&mut self) {
        let mut s = self.grouper.lock();
        s.queue.retain(|(i, _)| *i != self.id);
        s.done.remove(&self.id);
    }
}

/// Ends a lead, panicking or not: every member still undecided is given back (`false`), and the lead is handed on.
struct Lead<'a> {
    grouper: &'a Grouper,
    ids: Vec<u64>,
    results: Vec<bool>,
}

impl Drop for Lead<'_> {
    fn drop(&mut self) {
        let mut s = self.grouper.lock();
        for (i, id) in self.ids.iter().enumerate() {
            s.done
                .insert(*id, self.results.get(i).copied().unwrap_or(false));
        }
        s.leading = false;
        drop(s);
        self.grouper.changed.notify_all();
    }
}

impl Grouper {
    fn lock(&self) -> MutexGuard<'_, GroupState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Tests: queues `job` as a publication thread waiting for its group would (its ID).
    #[cfg(test)]
    pub(crate) fn queue_for_test(&self, job: Arc<Job>) -> u64 {
        let mut s = self.lock();
        let id = s.next;
        s.next = s.next.wrapping_add(1);
        s.queue.push_back((id, job));
        id
    }

    /// Tests: the decision of queued job `id`, once its group decided it.
    #[cfg(test)]
    pub(crate) fn decided(&self, id: u64) -> Option<bool> {
        self.lock().done.get(&id).copied()
    }

    /// Tests: the jobs still queued.
    #[cfg(test)]
    pub(crate) fn queued(&self) -> usize {
        self.lock().queue.len()
    }

    /// Whether `job` may publish in a group: group publication is on (`object_meta_group_publication`), and `job` is a
    /// plain answered PUT (no part, no Complete) whose answer settles (C1).
    pub(crate) fn eligible(ack: &BenchAck, job: &Job) -> bool {
        ack.group_publication.load(Ordering::Relaxed)
            && ack.settles().is_some()
            && job.part.is_none()
            && job.complete.is_none()
            // q79 C4: a chunked job stages its chunks in transactions of their own: never in a group
            && job.chunks.is_empty()
            // S6.21 gap 3e: a conditional job publishes alone, so its guard's refusal reaches its own settle
            && !job.conditional()
            // S6.21 gap 3f(i) A: a dedup job publishes alone, so its fresh records are indexed after its own commit
            // (condition 4, `settle_held`)
            && job.ready.dedup().is_none()
    }

    /// Whether `a` and `b` may share a group transaction: one scope (INV-MD-04), distinct keys and distinct outbox
    /// partitions (`publication::may_group`).
    pub(crate) fn compatible(a: &Job, b: &Job) -> bool {
        use nv_stx_metadata::authority::MetadataScope;
        use nv_stx_object_io::pipeline::committed_event::partition_of;
        let d = super::bench_replay::deadline();
        (a.put.bucket, &a.put.key) != (b.put.bucket, &b.put.key)
            && partition_of(a.put.bucket, &a.put.key) != partition_of(b.put.bucket, &b.put.key)
            && MetadataScope::for_maintenance(&a.ctx, d)
                .same_authority(&MetadataScope::for_maintenance(&b.ctx, d))
    }

    /// The group a lead publishes: the front job and, in queue order, every queued job compatible with all taken so
    /// far, at most `MAX_GROUP`. The others stay queued, in order.
    fn take(queue: &mut VecDeque<(u64, Arc<Job>)>) -> Vec<(u64, Arc<Job>)> {
        use nv_stx_object_io::pipeline::publication::MAX_GROUP;
        let mut taken: Vec<(u64, Arc<Job>)> = Vec::new();
        let mut left = VecDeque::with_capacity(queue.len());
        while let Some(e) = queue.pop_front() {
            if taken.len() < MAX_GROUP && taken.iter().all(|t| Self::compatible(&t.1, &e.1)) {
                taken.push(e);
            } else {
                left.push_back(e);
            }
        }
        *queue = left;
        taken
    }

    /// Publishes `job` in a group: `true` when a group transaction committed it (its own CommitId and generation),
    /// `false` when it was given back (the caller publishes it alone). Blocks until it is decided.
    pub(crate) fn publish(
        &self,
        publisher: &dyn BgPublish,
        rt: &tokio::runtime::Handle,
        job: &Arc<Job>,
    ) -> bool {
        let id = {
            let mut s = self.lock();
            let id = s.next;
            s.next = s.next.wrapping_add(1);
            s.queue.push_back((id, Arc::clone(job)));
            id
        };
        // review M3: however this call ends (a panic while leading included), its job leaves the queue with it: no
        // later lead publishes a job whose thread, read barrier and record hold are gone. Declared before the lock
        // below, so it drops after it
        let _own = Own { grouper: self, id };
        let mut s = self.lock();
        loop {
            if let Some(r) = s.done.remove(&id) {
                return r;
            }
            if s.leading {
                s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
                continue;
            }
            s.leading = true;
            let group = Self::take(&mut s.queue);
            drop(s);
            let mut lead = Lead {
                grouper: self,
                ids: group.iter().map(|g| g.0).collect(),
                results: Vec::new(),
            };
            lead.results = self.publish_group(publisher, rt, &group);
            drop(lead);
            s = self.lock();
        }
    }

    /// One lead's publication of `group`: each member's decision, in order. A group of one is given back (the single
    /// path, unchanged); a member the group refuses on its own is given back and the rest are grouped again.
    fn publish_group(
        &self,
        publisher: &dyn BgPublish,
        rt: &tokio::runtime::Handle,
        group: &[(u64, Arc<Job>)],
    ) -> Vec<bool> {
        use nv_stx_object_io::pipeline::publication::GroupOutcome;
        let mut results = vec![false; group.len()];
        // last writer wins, as `settle_with` publishes each answered PUT: G3 on the locked head (a conditional job is
        // never grouped, `Self::eligible`; were one here it would carry its own guard)
        let guarded: Vec<PutRequest> = group
            .iter()
            .map(|(_, j)| PutRequest {
                conditional: answered_guard(j),
                ..j.put.clone()
            })
            .collect();
        let mut live: Vec<usize> = (0..group.len()).collect();
        while live.len() > 1 {
            let reqs: Vec<PublishRequest<'_>> = live
                .iter()
                .map(|&i| publish_request(&group[i].1, &guarded[i]))
                .collect();
            match publisher.publish_group_until_on(rt, &reqs, super::bench_replay::deadline()) {
                GroupOutcome::Committed(outs) => {
                    let mut n = 0u64;
                    for (o, &i) in outs.iter().zip(&live) {
                        let j = &group[i].1;
                        // only this job's own commit counts as its publication
                        results[i] = o.commit_id == j.commit_id && o.generation == j.put.generation;
                        n += u64::from(results[i]);
                    }
                    self.grouped.fetch_add(n, Ordering::Relaxed);
                    self.groups.fetch_add(1, Ordering::Relaxed);
                    break;
                }
                GroupOutcome::Member(k, e) => {
                    tracing::debug!(code = %e.code(), "S6.28 L1: a group member was refused on its own; it publishes alone");
                    live.remove(k);
                }
                GroupOutcome::Failed(e) => {
                    tracing::debug!(code = %e.code(), members = live.len(), "S6.28 L1: a group did not commit; each member publishes alone");
                    break;
                }
            }
        }
        results
    }
}

impl PublisherPool {
    fn with_cap(cap: usize) -> Self {
        Self {
            idle: Arc::default(),
            alive: Arc::default(),
            spawned: std::sync::atomic::AtomicUsize::new(0),
            cap,
        }
    }

    /// Runs `task` on an idle thread, else on a new one while fewer than `cap` are alive.
    ///
    /// # Errors
    /// The task back, not run, when every thread is busy at the cap or none could be spawned.
    fn run(&self, task: PublishTask) -> Result<(), PublishTask> {
        let mut task = task;
        loop {
            let next = self
                .idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .pop();
            let Some(inbox) = next else { break };
            // a thread that ended (a panicked task) left its inbox closed: try the next
            match inbox.send(task) {
                Ok(()) => return Ok(()),
                Err(mpsc::SendError(t)) => task = t,
            }
        }
        if self
            .alive
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < self.cap).then_some(n + 1)
            })
            .is_err()
        {
            return Err(task);
        }
        let (inbox, tasks) = mpsc::sync_channel::<PublishTask>(1);
        let idle = Arc::clone(&self.idle);
        let alive = Alive(Arc::clone(&self.alive));
        let first = Arc::new(Mutex::new(Some(task)));
        let first_in = Arc::clone(&first);
        let spawned = std::thread::Builder::new()
            .name("bench-publish".into())
            .spawn(move || {
                let _alive = alive;
                let first = first_in
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(t) = first {
                    t();
                }
                loop {
                    idle.lock()
                        .unwrap_or_else(PoisonError::into_inner)
                        .push(inbox.clone());
                    let Ok(t) = tasks.recv() else { return };
                    t();
                }
            });
        match spawned {
            Ok(_) => {
                self.spawned.fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            // the closure (and its Alive) is dropped unrun: the count is back, and the task is still in `first`
            Err(_) => Err(first
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
                .unwrap_or_else(|| Box::new(|| {}))),
        }
    }
}

/// R6: one in-process admission's bytes, counted in its bucket's pending total until dropped (after its publication
/// ends, committed or not; with the PUT when it never reached one).
#[derive(Debug)]
pub(crate) struct QuotaHold {
    gate: Arc<Mutex<u64>>,
    len: u64,
}

impl QuotaHold {
    /// Counts `len` in `pending`, the value behind `gate`, whose lock the caller holds.
    pub(crate) fn take(gate: &Arc<Mutex<u64>>, pending: &mut u64, len: u64) -> Self {
        *pending = pending.saturating_add(len);
        Self {
            gate: Arc::clone(gate),
            len,
        }
    }
}

impl Drop for QuotaHold {
    fn drop(&mut self) {
        let mut p = self.gate.lock().unwrap_or_else(PoisonError::into_inner);
        *p = p.saturating_sub(self.len);
    }
}

impl super::node_window::PendingPlaces for BenchAck {
    fn pending_in(&self, buckets: &BTreeSet<BucketId>) -> (BTreeSet<BucketId>, Option<u64>) {
        let s = self.lock();
        let mut busy = BTreeSet::new();
        let mut floor: Option<u64> = None;
        for (b, f) in s.floors.values() {
            if buckets.contains(b) {
                busy.insert(*b);
                floor = Some(floor.map_or(*f, |x| x.min(*f)));
            }
        }
        (busy, floor)
    }
}

impl BenchAck {
    /// S6.28 L1: turns group publication on or off (`object_meta_group_publication`, read at start); one WARN when on.
    pub(crate) fn set_group_publication(&self, on: bool) {
        self.group_publication.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_GROUP_PUBLICATION_KEY,
                "S6.28 L1: answered one-sync PUTs that wait while a group commits publish several per metadata \
                 transaction (up to 8); off by default until the card and arm64 A/Bs"
            );
        }
    }

    /// E5b tail run (XO ruling 3, 12 November 2026; `metadata.bench_publication_hold_file`, bed builds only): while
    /// `file` exists, every answered PUT's background publication waits before it starts ([`BenchAck::hold`]). Set
    /// once at start; one WARN when set.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_publication_hold(&self, file: Option<std::path::PathBuf>) {
        let Some(file) = file else { return };
        tracing::warn!(
            key = crate::config::BENCH_PUBLICATION_HOLD_FILE_KEY,
            file = %file.display(),
            "BENCH HOLD: while this file exists, answered PUTs' background publications wait (a bed's power-cut test \
             of the start-up replay; never in a product build)"
        );
        let _ = self.hold_file.set(file);
    }

    /// E5b tail run: waits while the hold file exists (one WARN per held publication); returns at once when no file
    /// is set or it is absent. `true` when it waited. A product build (no `bed-config-source`) never waits.
    pub(crate) fn hold(&self) -> bool {
        #[cfg(feature = "bed-config-source")]
        if let Some(f) = self.hold_file.get()
            && f.exists()
        {
            tracing::warn!(file = %f.display(), "BENCH HOLD: an answered PUT's publication waits for the hold file");
            while f.exists() {
                std::thread::sleep(HOLD_POLL);
            }
            tracing::warn!(file = %f.display(), "BENCH HOLD: the hold file is gone; the publication goes on");
            return true;
        }
        false
    }

    /// q79 slice 3: turns multi-record one-sync on or off (`object_meta_one_sync_multi_record`, read at start; on by
    /// default since slice 4); one WARN when on.
    pub(crate) fn set_multi_record(&self, on: bool) {
        self.multi_record.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_ONE_SYNC_MULTI_RECORD_KEY,
                parts_key = crate::config::OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY,
                "q79: a PutObject of 2 to 16 records is answered one-sync, its last record carrying the OBJECT_META v5 \
                 once every earlier record is durable; the start's replay checks each earlier record's SHA-256. An \
                 UploadPart of 2 to 16 records is one-sync only with object_meta_one_sync_multipart_parts on, otherwise \
                 two-sync"
            );
        }
    }

    /// q79 slice 3: whether the start turned multi-record one-sync on (with one-sync itself).
    pub(crate) fn multi_record(&self) -> bool {
        self.one_sync() && self.multi_record.load(Ordering::Relaxed)
    }

    /// q79 C4: turns chained one-sync on or off (`object_meta_one_sync_chained`, read at start; ON by default since C10);
    /// one WARN when on.
    pub(crate) fn set_chained(&self, on: bool) {
        self.chained.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_ONE_SYNC_CHAINED_KEY,
                "q79: a PutObject or UploadPart of more than 16 records is answered one-sync as a chain (OBJECT_META v6); \
                 the start's replay walks each unpublished chain and publishes it whole"
            );
        }
    }

    /// q79 C4: whether the start turned chained one-sync on (with multi-record one-sync).
    pub(crate) fn chained(&self) -> bool {
        self.multi_record() && self.chained.load(Ordering::Relaxed)
    }

    /// S6.21 gap 3d': turns multi-record one-sync for an UploadPart on or off (`object_meta_one_sync_multipart_parts`,
    /// read at start; off by default); one WARN when on.
    pub(crate) fn set_multipart_parts(&self, on: bool) {
        self.multipart_parts.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_ONE_SYNC_MULTIPART_PARTS_KEY,
                "S6.21 gap 3d': an UploadPart of 2 to 16 records is answered one-sync, its last record carrying the \
                 OBJECT_META v5 with the part section once every earlier record is durable"
            );
        }
    }

    /// S6.21 gap 3d': whether the start turned multi-record one-sync for parts on (with one-sync and multi-record
    /// one-sync).
    pub(crate) fn multipart_parts(&self) -> bool {
        self.multi_record() && self.multipart_parts.load(Ordering::Relaxed)
    }

    /// S6.21 gap 3e: turns conditional one-sync on or off (`object_meta_one_sync_conditional`, read at start; off by
    /// default); one WARN when on.
    pub(crate) fn set_conditional(&self, on: bool) {
        self.conditional.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_ONE_SYNC_CONDITIONAL_KEY,
                "S6.21 gap 3e: a whole PutObject with If-None-Match: * is answered one-sync on a single node, decided \
                 under the key writer's fence against the published head and the key's pending answered writes; its \
                 carrier records the condition and its publication and replay are guarded by it. A cluster keeps every \
                 conditional PUT two-sync"
            );
        }
    }

    /// S6.21 gap 3e (SEAM-05 owner condition 1): whether the start turned conditional one-sync on (with one-sync).
    pub(crate) fn conditional(&self) -> bool {
        self.one_sync() && self.conditional.load(Ordering::Relaxed)
    }

    /// S6.21 gap 3e (SEAM-05 owner condition 1, design §10: "decided at T against the head and the local window"): a
    /// conditional PUT may be answered one-sync only with [`Self::conditional`] on a single-holder start
    /// ([`OneSyncFallback::apply`]: one storage node in `holders[]` or the membership, no process fallback; cleared by
    /// [`Self::demote_lifted`]). Every other node keeps every conditional PUT two-sync: its fence sees only this process's
    /// answered writes.
    pub(crate) fn conditional_one_sync(&self) -> bool {
        self.conditional() && self.single_holder.load(Ordering::Acquire)
    }

    /// S6.21 gap 3f(i) A: turns dedup all-miss one-sync on or off (`object_meta_one_sync_dedup_miss`, read at start; off
    /// by default); one WARN when on.
    pub(crate) fn set_dedup_miss(&self, on: bool) {
        self.dedup_miss.store(on, Ordering::Relaxed);
        if on {
            tracing::warn!(
                key = crate::config::OBJECT_META_ONE_SYNC_DEDUP_MISS_KEY,
                "S6.21 gap 3f(i) A: a whole PutObject into a dedup bucket is answered one-sync on a single node when \
                 every record, the carrier included, missed the reuse index before the carrier's flush; its carrier \
                 holds the DEDUP_FINGERPRINT and the key version, and its publication and replay index the records only \
                 after the commit. Any hit, lookup error or timeout keeps the PUT two-sync; a cluster keeps every dedup \
                 PUT two-sync"
            );
        }
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner ruling): whether the start turned dedup all-miss one-sync on (with one-sync).
    pub(crate) fn dedup_miss(&self) -> bool {
        self.one_sync() && self.dedup_miss.load(Ordering::Relaxed)
    }

    /// S6.21 gap 3f(i) A: a dedup PUT may be held for the all-miss decision only with [`Self::dedup_miss`] on a
    /// single-holder start ([`OneSyncFallback::apply`]; cleared by [`Self::demote_lifted`]); a cluster keeps every dedup
    /// PUT two-sync per `ack_mode`.
    pub(crate) fn dedup_miss_one_sync(&self) -> bool {
        self.dedup_miss() && self.single_holder.load(Ordering::Acquire)
    }

    /// S6.21 gap 3f(i) A (SEAM-05 owner condition 1): a dedup PUT held for the all-miss decision took two-sync (counted,
    /// one DEBUG line).
    pub(crate) fn dedup_two_sync(&self) {
        let n = self
            .dedup_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(
            n,
            "S6.21 gap 3f(i) A: a dedup PUT did not miss on every record (a hit, a lookup error or timeout, or no \
             carrier); it takes two-sync"
        );
    }

    /// The count of [`Self::dedup_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn dedup_two_sync_count(&self) -> u64 {
        self.dedup_two_sync.load(Ordering::Relaxed)
    }
}

/// Option (A) 1-sync (small-put-parity.md option (A) = F2; XO, 9 November 2026): the start's gate of the config key
/// [`crate::config::OBJECT_META_ONE_SYNC_KEY`]. Off: `ack` as given (the ceiling's, or `None`). On: the ceiling's
/// `BenchAck` if it is active, else a new one, set to the 1-sync form, with one WARN line. No marker: (A) is crash-safe
/// (its answer waits for the fdatasync of the record that carries the OBJECT_META, and the start replays it).
pub(crate) fn object_meta_gate(
    ack: Option<Arc<BenchAck>>,
    one_sync: bool,
) -> Option<Arc<BenchAck>> {
    if !one_sync {
        return ack;
    }
    let ack = ack.unwrap_or_default();
    ack.object_meta.store(2, Ordering::Relaxed);
    tracing::warn!(
        form = "1-sync",
        "OPTION (A): each eligible PUT's data record carries its OBJECT_META (metadata + commit mark) and is answered \
         after its fdatasync; the index is published in the background and replayed at start; with more than one \
         storage node under the q90 cross-node window"
    );
    Some(ack)
}

/// Option (A) on more than one storage node (q90, XO ruling under the operator's standing order, 10 November 2026,
/// amending MASTER_PLAN §9.12 A3; Rob may reverse). The per-process read barrier ([`BenchAck::wait_bucket`],
/// [`BenchAck::meta_barrier`]) cannot see another node's answered PUTs, so with more than one storage node (`holders`,
/// the bed source's `holders[]` rows, CP-019 `BedConfigSource::holder_count`) this node keeps its NodeWindow rows
/// (`super::node_window`) and every read, DELETE, Complete and DeleteBucket also waits on the other nodes' rows
/// ([`cross_node_barrier`]). `true` means that window is needed. Until q90 Q3 this was S6.19's automatic two-sync
/// fallback, which still applies on a bed whose window serves no cross-node one-sync ([`OneSyncFallback::of_holders`]).
/// A product start (S6.29-P4a) keeps its rows when its membership-aware holder count is more than one, and since q150
/// P3-2 its one-sync peers are decided by the ClusterMembership record, not by its catalog's `holders[]`
/// ([`OneSyncFallback::of_membership`]: it answers one-sync only as the record's sole ack-capable member,
/// `super::membership::windowless_pass`). Every one-sync write is single-holder: an eligible PUT holds
/// exactly one record, on this node's pool (`PutExec::early_eligible`); a replicated profile (S6.22 slices B and C) has
/// no one-sync writer.
pub(crate) fn cluster_window(one_sync: bool, holders: usize) -> bool {
    one_sync && holders > 1
}

/// S6.29-P4a: the product predicate for WINDOW-backed multi-node one-sync: several ack-capable members answering
/// one-sync at once, each listed in its NodeWindow rows. `false`: a product node's window does not serve one-sync (its
/// reads still wait on the other nodes' rows), a product Complete's window does not count
/// (`complete_sync::complete_window`), and the start requires neither a window for its reads ([`product_read_gate`])
/// nor a holders floor. Since q150 P3-2 a product node's PUTs are decided by the ClusterMembership record
/// ([`catalog_fallback`] through [`OneSyncFallback::of_membership`]): the sole ack-capable member answers one-sync
/// under its windowless flag, and a node with another ack-capable member is demoted to two-sync
/// (`super::membership::windowless_pass`). Window-backed multi-node one-sync needs the cross-node fences on DeleteBucket
/// and writer-lock changes (P4b: wired, [`product_fences`]) and CP-017's cross-node reclaim barrier, C8d, in a product
/// build (P4c: installed on every start); both are in, and this stays `false` until the flip lands on its own. Flipping
/// it alone does not admit a second member's one-sync: the membership demotion must also learn to let a window-keeping
/// member ack. A gate of its own: it is not "the C8d hook is installed" (q79 C10 reads that hook separately).
pub(crate) const fn product_cluster_one_sync_ready() -> bool {
    false
}

/// q90 (nv-stx8's finding on #1869, 10 November 2026): whether this process starts its window at the start. S6.23 M1
/// (universal participation, design rev 2 §3 M1): the answer is yes on every node of a bed, whatever `holders` counts
/// (one node included: "1 -> n" is then exactly "n -> n+1", every acked, unpublished write of the cluster is listed in
/// some row, so a newcomer's reads are safe through the barrier from its first request) and whatever this node's own
/// write mode. A lone node lingers its listings so this costs it no per-PUT round trip (`node_window::ALONE_LINGER`).
/// A node
/// whose PUTs all take two-sync still serves reads, DELETEs, Completes and DeleteBucket that must wait on another
/// node's answered, unpublished PUTs. That node may have hit the start's automatic fallback (unreadable versioning,
/// writer-lock acquire) or have one-sync off. Without a window, [`cross_node_barrier`] and [`fence_nodes`] would pass
/// those requests: a stale read, or a DeleteBucket over a pending PUT. Such a node's row lists nothing ([`BenchAck::admit`]
/// gives it no place), so it never holds another node.
#[cfg(feature = "bed-config-source")]
pub(crate) fn starts_window(_ack: &BenchAck, _holders: usize) -> bool {
    true
}

/// q90 (pilot review HIGH on the windowless fix): a node with one-sync off has no `BenchAck` ([`object_meta_gate`]
/// answers `None`), so it would wait on no other node. It gets a reader-only one instead: every PUT of the process takes
/// two-sync (no place, so its row never lists a bucket, and no early answer), and the exec start sets its window
/// ([`starts_window`]). S6.23 M1: on every bed (`bed`), a lone node too, since another node may join at any time; a
/// product start (no bed), or a `BenchAck` already present, is left as is.
#[cfg(feature = "bed-config-source")]
pub(crate) fn reader_only(ack: Option<Arc<BenchAck>>, bed: bool) -> Option<Arc<BenchAck>> {
    if ack.is_some() || !bed {
        return ack;
    }
    let ack = Arc::new(BenchAck::default());
    ack.two_sync_process(
        "one-sync is off on a bed: this node's PUTs take two-sync and its reads wait on the other nodes' windows",
    );
    Some(ack)
}

/// SEAM-05 S6.29-P4d: THE read-barrier gate of a product node, apart from the const so it is testable (`ready`:
/// [`product_cluster_one_sync_ready`] in production; `eligible`: the exec start's multi-holder rule). S6.29-P4e (pilot
/// review M1): its one caller is the exec start (`ExecHost::start_product_window`), which reads membership and passes
/// `node_window::starts_product_window` over `node_window::product_holders`, so it alone decides, from the
/// membership-aware count, whether a window is started and required ([`BenchAck::require_window`]). The product
/// node's `BenchAck` does not depend on it: a one-sync-off node's reader-only one is unconditional on product
/// ([`product_reader_only`], SKEW-STALE-READ, XO ruling 19 Nov). `true`: once multi-node product one-sync is on,
/// another node may hold answered, unpublished writes, so a node the exec start counts more than one holder for
/// refuses its cross-node barrier while it has no window. `false` (a lone product node, and every product start while
/// the predicate is false): unchanged. A bed never calls it ([`reader_only`], [`starts_window`]).
pub(crate) const fn product_read_gate(ready: bool, eligible: bool) -> bool {
    ready && eligible
}

/// SKEW-STALE-READ (pilot review HIGH-2): a product start with one-sync off has no `BenchAck` ([`object_meta_gate`]
/// answers `None`), so it would run no membership and no read gate: it would never add itself (no lone one-sync node
/// would demote for it) and would read past such a node's unpublished acks. It gets a reader-only one instead, as the
/// bed's [`reader_only`]: every PUT of the process takes two-sync (no place), and the start sets its gate and runs
/// membership with the flag never set. A `BenchAck` already present is left as is. SEAM-05 S6.29-P4d (XO ruling 19
/// Nov, reconciled with SKEW-STALE-READ): unconditional on product, the superset of P4d's gated twin; behind
/// [`product_read_gate`] the exec start also requires a window ([`BenchAck::require_window`]), so on a multi-holder
/// node its reads wait on the other nodes' windows as well as the membership gate.
pub(crate) fn product_reader_only(ack: Option<Arc<BenchAck>>) -> Option<Arc<BenchAck>> {
    if ack.is_some() {
        return ack;
    }
    let ack = Arc::new(BenchAck::default());
    ack.two_sync_process(
        "one-sync is off on a product node: its PUTs take two-sync and its reads wait on the cluster membership gate",
    );
    Some(ack)
}

/// Option (A)'s versioning rule (XO, 9 November 2026): the crash replay calls a mark whose head holds a newer generation
/// Superseded and does not publish it, which loses nothing only in an unversioned bucket (under S3 versioning that
/// acknowledged PUT must stay readable as a noncurrent version). S6.19 (automatic fallback): the start goes on, and the
/// PUTs of every bucket (`(bucket_id, BucketRecord.versioning)`) that is anything but Unversioned take two-sync
/// ([`BenchAck::two_sync_bucket`]). Returns those buckets; `None` when a bucket ID does not parse (the caller then
/// turns one-sync off for the whole process, fail-safe). S4.6's PutBucketVersioning drains the bucket's pending
/// publications and sends the bucket to two-sync before it commits ([`versioning_drain`], S6.25); S6.24 slice 2 lifts
/// that after a known commit to Enabled on a single-holder start with no overlapping change, in a build that answers
/// Enabled one-sync ([`VersioningChange::lift`]).
pub(crate) fn versioned_buckets(buckets: &[(Vec<u8>, i32)]) -> Option<Vec<BucketId>> {
    versioning_split(buckets).map(|(two_sync, _)| two_sync)
}

/// S6.24 slice 1: [`versioned_buckets`]'s read split in two: the buckets whose PUTs take two-sync, and the Enabled
/// buckets whose PUTs keep one-sync ([`enabled_one_sync`]). Every
/// bucket that is not Unversioned must parse, whichever list it goes to; `None` otherwise (fail-safe, as before).
pub(crate) fn versioning_split(
    buckets: &[(Vec<u8>, i32)],
) -> Option<(Vec<BucketId>, Vec<BucketId>)> {
    use nv_stx_metadata::records::policy_state::Versioning;
    let mut two_sync = Vec::new();
    let mut puts_only = Vec::new();
    for (b, v) in buckets {
        if *v == Versioning::Unversioned as i32 {
            continue;
        }
        let id = <[u8; 16]>::try_from(b.as_slice())
            .ok()
            .and_then(|b| BucketId::from_bytes(b).ok())?;
        if enabled_one_sync(*v) {
            puts_only.push(id);
        } else {
            two_sync.push(id);
        }
    }
    Some((two_sync, puts_only))
}

/// S6.24: whether a PUT of a bucket whose stored versioning is `state` (not Unversioned) may be answered one-sync.
/// Slice 2's gate flip (XO R0 kept: it merges only once S6.26's 1-node versioned case is green): Enabled in every
/// data-path build (bed, product, default and generic), where the single-holder rule holds (a multi-holder start keeps
/// Enabled two-sync, [`OneSyncFallback::read_versioning`], and a membership change demotes it,
/// [`BenchAck::demote_lifted`]); Suspended (and anything else) takes two-sync in every build.
pub(crate) fn enabled_one_sync(state: i32) -> bool {
    state == nv_stx_metadata::records::policy_state::Versioning::Enabled as i32
}

/// S6.23 slice G (G1): the production half of the S6.26 cross-server gate. `false` until the S6.26 3- and 8-node runs
/// PASS (G2 flips it, citing their OUTCOME rows).
pub(crate) const PRODUCTION_OPEN: bool = false;

/// S4.32 S9 (DESIGN §3.8), S6.23 slice G: the S6.26 gate for one-sync over cross-server copies in a build with no bed
/// opener, [`PRODUCTION_OPEN`]. While it is closed, a write over bound copies under
/// `protection.ack_mode = one-sync-holders` runs two-sync ([`ack_mode_effect`]). A bed build may also open it for its
/// own process at start (`BenchAck::open_cross_server_gate_on_bed`); [`BenchAck::cross_server_gate_open`] is the
/// gate a W1 read uses.
pub(crate) const fn cross_server_one_sync_open() -> bool {
    PRODUCTION_OPEN
}

/// S6.23 slice G: the holder count of a write whose W1 placement is not resolved (no `ResolvedPlacement` at this
/// read): unknown, so fewer than two (fail closed: [`AckModeEffect::TooFewHolders`]).
pub(crate) const HOLDERS_UNRESOLVED: usize = 0;

/// S4.32 S9: what `protection.ack_mode` does to one write's one-sync decision at its W1 pin.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AckModeEffect {
    /// Nothing: the decision is the one the write makes without the key (a single-node or case U write keeps main's
    /// q90 single-copy one-sync under every mode; an EC write is two-sync already).
    Unchanged,
    /// S4.32 S5 (nv-stx5 MED-2): a write over bound copies under `two-sync`, the default: two-sync. The q90
    /// single-copy one-sync ends for bound clusters; case U keeps it.
    BoundTwoSync,
    /// S4.32 S5 (nv-stx7's ruling (1)): a write over bound copies BELOW policy (D2) under `one-sync-holders`: two-sync,
    /// counted apart, decided before the gate-closed reason.
    BelowPolicy,
    /// An EC layout under `one-sync-holders`: always two-sync and no held marker (§7 Q11, nv-stx5 rulings 5(a)-(c)).
    /// An EC write takes two-sync under every mode already (`PutExec::early_eligible`); this only names the override.
    EcTwoSync,
    /// A write over bound copies under `one-sync-holders` with the S6.26 cross-server gate closed: two-sync, counted.
    GateClosed,
    /// S6.23 slice G: a write over bound copies under `one-sync-holders`, gate open, whose W1 placement names fewer than
    /// two holder nodes (`ResolvedPlacement::one_sync_holders`; [`HOLDERS_UNRESOLVED`] when no placement is resolved):
    /// two-sync, counted.
    TooFewHolders,
    /// S6.23 slice G: a write over bound copies under `one-sync-holders`, gate open, at least two holders, into a
    /// versioned bucket: two-sync, counted (H5 lifts the fallback for unversioned buckets only; S6.24's rules stand).
    Versioned,
}

/// S4.32 S9/S5, S6.23 slice G: [`AckModeEffect`] of `mode` for a write whose layout is EC (`ec_layout`), or copies
/// bound across servers (`bound`), below the cluster's target policy or not (`below_policy`, the W1 placement's
/// `ResolvedPlacement::below_policy`), held on `holders` distinct nodes (`ResolvedPlacement::one_sync_holders`), into a
/// versioned bucket or not (`versioned`), under the gate's state (`gate_open`: [`BenchAck::cross_server_gate_open`]).
/// Not bound (a single node, or case U: an unbound multi-member cluster, nv-stx7's ruling (2)): unchanged under every
/// mode. Bound under `two-sync`: two-sync (S5, nv-stx5 MED-2). Bound under `one-sync-holders`, in this order: below
/// policy (ruling (1)), the closed gate, fewer than two holders, a versioned bucket; only a write past all four keeps
/// its own one-sync decision.
pub(crate) const fn ack_mode_effect(
    mode: nv_stx_metadata::catalog::AckMode,
    ec_layout: bool,
    bound: bool,
    below_policy: bool,
    holders: usize,
    versioned: bool,
    gate_open: bool,
) -> AckModeEffect {
    use nv_stx_metadata::catalog::AckMode;
    match mode {
        AckMode::TwoSync if bound && !ec_layout => AckModeEffect::BoundTwoSync,
        AckMode::TwoSync => AckModeEffect::Unchanged,
        AckMode::OneSyncHolders if ec_layout => AckModeEffect::EcTwoSync,
        AckMode::OneSyncHolders if !bound => AckModeEffect::Unchanged,
        // SEAM-05 INV-IO-17: (S5, ruling (1)) a write below policy is two-sync before the gate is even asked
        AckMode::OneSyncHolders if below_policy => AckModeEffect::BelowPolicy,
        AckMode::OneSyncHolders if !gate_open => AckModeEffect::GateClosed,
        // SEAM-05 INV-IO-17: (S6.23 slice G, H5) one-sync over cross-server copies needs at least two durable holder
        // nodes at the ack, and an unversioned bucket; anything else is two-sync
        AckMode::OneSyncHolders if holders < 2 => AckModeEffect::TooFewHolders,
        AckMode::OneSyncHolders if versioned => AckModeEffect::Versioned,
        AckMode::OneSyncHolders => AckModeEffect::Unchanged,
    }
}

/// S6.19 (automatic fallback, MASTER_PLAN §9.12.4 item 2): where option (A)'s one-sync cannot serve safely yet. Never a
/// refused start: the PUTs concerned take two-sync. S1.23 P3b-2 S6: computed by the bed's start (`meta_host::build`,
/// from the bed source, [`Self::of_holders`]) and by a product start ([`catalog_fallback`], from the signed catalog,
/// [`Self::of_membership`]), then the versioning rule shared by both ([`Self::read_versioning`]).
#[derive(Debug, Default)]
pub(crate) struct OneSyncFallback {
    /// Every PUT of the process takes two-sync, for this reason.
    pub(crate) process: Option<String>,
    /// The PUTs of these (versioned) buckets take two-sync.
    pub(crate) buckets: Vec<BucketId>,
    /// S6.24 slice 1 (every data-path build since slice 2's gate flip): these Enabled buckets' PUTs keep one-sync; their
    /// Completes take two-sync ([`BenchAck::puts_only`]). Empty when `holders`
    /// names more than one storage node ([`Self::multi_holder`]).
    pub(crate) puts_only: Vec<BucketId>,
    /// More than one storage node in `holders[]` ([`Self::of_holders`], [`Self::of_membership`]). S6.24 slice 1 is
    /// single-node only (XO,
    /// 17 November 2026): another node may commit a versioning change while this one holds an answered version, so
    /// every versioned bucket's PUTs take two-sync here.
    pub(crate) multi_holder: bool,
}

impl OneSyncFallback {
    /// The multi-node rule ([`cluster_window`]; q90 Q3): with one-sync on and more than one storage node in
    /// `source`'s `holders[]`, a start whose window serves cross-node one-sync (`window`: a bed's, whose exec host
    /// installs its rows and CP-017's barrier) goes on one-sync under the cross-node barrier, and any other sends every
    /// PUT of the process to two-sync (S6.19's fallback, never a refused start). S6.23 M1: a bed keeps its window on any
    /// number of nodes (`starts_window`), so a bed never takes this fallback. A product start does not use this rule
    /// since q150 P3-2 ([`Self::of_membership`]).
    pub(crate) fn of_holders(one_sync: bool, holders: usize, source: &str, window: bool) -> Self {
        let multi = cluster_window(one_sync, holders);
        if one_sync && window {
            tracing::info!(
                key = crate::config::OBJECT_META_ONE_SYNC_KEY,
                holders,
                "one-sync on a bed: this node keeps its window rows and every read waits on the other nodes' rows"
            );
        }
        let process = (multi && !window).then(|| {
            format!(
                "{}: {source} names {holders} storage nodes (holders[]) and this start runs no cross-node one-sync \
                 (its NodeWindow rows, if any, serve no cross-node one-sync)",
                crate::config::OBJECT_META_ONE_SYNC_KEY
            )
        });
        Self {
            process,
            buckets: Vec::new(),
            puts_only: Vec::new(),
            multi_holder: holders > 1,
        }
    }

    /// q150 P3-2: a product start's multi-node rule. A product start keeps no NodeWindow rows, so it answers one-sync
    /// only as the ClusterMembership record's sole ack-capable member, under its own windowless flag
    /// (`super::membership::joined_record_as`, demoted by `super::membership::windowless_pass` when another member
    /// appears, the lease checked at every admission). The record decides who is a one-sync peer, not the catalog's
    /// `holders[]` count: no process fallback here. `holders` (the catalog's count) still keeps every versioned bucket's
    /// PUTs on two-sync when more than one (S6.24 slice 1's single-node rule, [`Self::multi_holder`]).
    pub(crate) fn of_membership(holders: usize) -> Self {
        Self {
            process: None,
            buckets: Vec::new(),
            puts_only: Vec::new(),
            multi_holder: holders > 1,
        }
    }

    /// The versioning rule ([`versioned_buckets`]), unless the process already takes two-sync: the versioning of every
    /// bucket of `namespaces`, each read through `read` (CP-019 `TikvAuthority::bucket_versioning`) within `bound`.
    /// The versioned buckets' PUTs take two-sync; a read that fails, does not answer within `bound`, or answers a bucket
    /// ID that does not parse sends every PUT of the process to two-sync (fail-safe, never a refused start).
    pub(crate) async fn read_versioning<F, Fut>(
        &mut self,
        one_sync: bool,
        namespaces: &[NamespaceScope],
        bound: Duration,
        mut read: F,
    ) where
        F: FnMut(NamespaceScope) -> Fut,
        Fut: Future<Output = Result<Vec<(Vec<u8>, i32)>, NvStxError>>,
    {
        if !one_sync || self.process.is_some() {
            return;
        }
        let mut states = Vec::new();
        for ns in namespaces {
            match tokio::time::timeout(bound, read(*ns)).await {
                Ok(Ok(v)) => states.extend(v),
                Ok(Err(e)) => {
                    self.process = Some(format!(
                        "the buckets' versioning could not be read ({})",
                        e.code()
                    ));
                    return;
                }
                Err(_) => {
                    self.process = Some(format!(
                        "the buckets' versioning was not read within {} s",
                        bound.as_secs()
                    ));
                    return;
                }
            }
        }
        match versioning_split(&states) {
            Some((mut two_sync, puts_only)) => {
                // S6.24 slice 1 (XO, 17 Nov 2026): single-node only; with more than one holder Enabled stays two-sync
                if self.multi_holder {
                    two_sync.extend(puts_only);
                } else {
                    self.puts_only = puts_only;
                }
                self.buckets = two_sync;
            }
            None => self.process = Some("a bucket record's ID did not parse".to_owned()),
        }
    }

    /// Applies the fallback to the process's `BenchAck`.
    pub(crate) fn apply(&self, ack: &BenchAck) {
        if let Some(why) = &self.process {
            ack.two_sync_process(why);
        }
        // S6.24 slice 2 (XO, 17 Nov 2026: single node only): only a single-holder start lifts a bucket at run time
        ack.single_holder.store(
            !self.multi_holder && self.process.is_none(),
            Ordering::Release,
        );
        for b in &self.buckets {
            ack.two_sync_bucket(*b);
        }
        for b in &self.puts_only {
            ack.puts_only_bucket(*b);
        }
        if !self.puts_only.is_empty() {
            tracing::info!(
                buckets = self.puts_only.len(),
                reason = "single-holder start: Enabled at the start's versioning read",
                "S6.24: Enabled buckets keep one-sync for their PUTs (versioned at their T); their Completes take two-sync"
            );
        }
    }
}

/// S1.23 P3b-2 S6: a product start's one-sync fallback, from its signed catalog (`stand_ins`): q150 P3-2's multi-node
/// rule ([`OneSyncFallback::of_membership`]: no process fallback over the catalog's `holders[]`, since the
/// ClusterMembership record decides who is a one-sync peer, whether or not the start keeps S6.29-P4a's window; more
/// than one holder still keeps versioned buckets on two-sync), then the versioning rule over every namespace the
/// catalog lists (`Catalog::namespaces`, the superset, as the bed's start reads every namespace of its source), each read
/// through `read` within `bound`. No catalog: every PUT takes two-sync (fail-safe; a product start without a catalog
/// has no `holders[]` row and builds no exec server). No writer-lock rule: S6.29 P5 serves a product acquire only on
/// SEAM-06 trusted time with the switch on, and changes a lock only while this node's membership gate is Clear (no
/// other member declares windowless acks, `exec::serve::writer_lock_peer_gate`), so no PUT needs to leave one-sync.
pub(crate) async fn catalog_fallback<F, Fut>(
    one_sync: bool,
    stand_ins: &ProductStandIns,
    bound: Duration,
    read: F,
) -> OneSyncFallback
where
    F: FnMut(NamespaceScope) -> Fut,
    Fut: Future<Output = Result<Vec<(Vec<u8>, i32)>, NvStxError>>,
{
    let ProductStandIns::Catalog(catalog) = stand_ins else {
        return OneSyncFallback {
            process: one_sync.then(|| "no signed metadata catalog".to_owned()),
            buckets: Vec::new(),
            puts_only: Vec::new(),
            multi_holder: false,
        };
    };
    // SEAM-05 INV-IO-01: (q150 P3-2) the membership record, not holders[], decides; a product start's window (S6.29-P4a)
    // adds waits only
    let mut f = OneSyncFallback::of_membership(catalog.holder_count());
    f.read_versioning(one_sync, &catalog.namespaces(), bound, read)
        .await;
    f
}

#[cfg(test)]
thread_local! {
    /// TEST ONLY (E3b-2 HIGH-2 DENY tests): run once, on the PUT's thread, right after `PutExec::permit_early_with`
    /// read its permit view and before the PUT's commit time is issued, so a test can hold a one-sync PUT in that
    /// window while a DeleteBucket or a drain runs. Never compiled outside `cfg(test)`.
    pub(crate) static AFTER_PERMIT_VIEW: core::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { core::cell::RefCell::new(None) };
}

#[cfg(test)]
thread_local! {
    /// TEST ONLY (E3b-3 thread-gone test): when set, the next [`Slot::send`] on this thread finds its background
    /// publication thread gone. The slot's job channel is closed (the thread's `recv` fails and it ends with nothing
    /// published, as a panicked one has), so the real send fails and the job comes back. Never compiled outside
    /// `cfg(test)`.
    pub(crate) static PUBLISHER_THREAD_GONE: core::cell::Cell<bool> = const { core::cell::Cell::new(false) };
}

/// TEST ONLY: [`PUBLISHER_THREAD_GONE`]'s effect on a slot's job channel (cleared once taken).
#[cfg(test)]
fn thread_gone(
    jobs: mpsc::SyncSender<(Instant, Box<Job>, Pending)>,
) -> mpsc::SyncSender<(Instant, Box<Job>, Pending)> {
    if !PUBLISHER_THREAD_GONE.with(|g| g.replace(false)) {
        return jobs;
    }
    // the thread's only sender: dropping it ends the thread before it takes a job
    drop(jobs);
    let (dead, _) = mpsc::sync_channel(1);
    dead
}

/// TEST ONLY: runs and clears this thread's [`AFTER_PERMIT_VIEW`] hook, if one is set.
#[cfg(test)]
pub(crate) fn after_permit_view() {
    if let Some(hook) = AFTER_PERMIT_VIEW.with(|h| h.borrow_mut().take()) {
        hook();
    }
}

/// One background publication's place in its key's order.
#[derive(Debug)]
pub(crate) struct Ticket {
    bucket: BucketId,
    key: Vec<u8>,
    seq: u64,
    /// q162 C2: on a windowless process, its gate and the flag period the bucket's listing was made in (`None`: no
    /// windowless gate, nothing to recheck).
    listed: Option<(Arc<super::membership::Windowless>, u64)>,
}

impl Ticket {
    /// SEAM-05 INV-IO-01: (q162 C2, the SEAM-05 owner's condition 2) whether this place's one-sync ack may still be sent:
    /// on a windowless process, only while the flag period its bucket was listed in lasts (else the write takes the full
    /// two-sync path, published before its answer). Always without a windowless gate.
    pub(crate) fn listed_still(&self) -> bool {
        self.listed.as_ref().is_none_or(|(w, p)| w.list.holds(*p))
    }
}

impl BenchAck {
    /// R6: `bucket`'s quota gate, holding its in-process admitted bytes.
    pub(crate) fn quota_gate(&self, bucket: BucketId) -> Arc<Mutex<u64>> {
        let mut gates = self
            .quota_pending
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Arc::clone(gates.entry(bucket).or_default())
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the next place in `(bucket, key)`'s order and counts it against the bucket's barrier; `None` at
    /// [`MAX_PENDING`], while a DeleteBucket of the bucket is in flight (E1, [`DeleteFence`]), while a key writer of
    /// `(bucket, key)` is in flight ([`fence_key_writer`]), and under an automatic two-sync fallback (S6.19). No clock
    /// turns it off (S6.22 slice A: order and `Last-Modified` come from the TSO). The place takes no commit time
    /// ([`Self::issue`] does, later).
    ///
    /// E3b-2 HIGH-2 fix: a one-sync PUT calls this (through [`BenchPut::start`]) BEFORE it reads its permit view, so the
    /// order is place, then view (its TSO), then [`Self::issue`] under the lock. A refusal here means no early place:
    /// the PUT takes the normal path without reading a view for the early one.
    ///
    /// S6.23 C1 (check 1 of 2): on a cluster, a node that does not hold its writer lease takes no place (checked
    /// before the lock): the PUT takes two-sync, counted ([`Self::no_lease_two_sync`]).
    pub(crate) fn admit(&self, bucket: BucketId, key: &[u8]) -> Option<Ticket> {
        self.admit_as(bucket, key, false)
    }

    /// S6.21 gap 3e: [`Self::admit`] for the holder of `(bucket, key)`'s [`ConditionalFence`]: the one place taken for the
    /// key while that fence lives (its own writer mark does not refuse it; every other refusal of [`Self::admit`]
    /// stands). `None` when `fence` is not this process's fence of this key.
    pub(crate) fn admit_fenced(&self, fence: &ConditionalFence) -> Option<Ticket> {
        let (bucket, key) = &fence.key;
        if !core::ptr::eq(Arc::as_ptr(&fence.ack), self)
            || !self.lock().deciding.contains(&fence.key)
        {
            return None;
        }
        self.admit_as(*bucket, key, true)
    }

    fn admit_as(&self, bucket: BucketId, key: &[u8], fenced: bool) -> Option<Ticket> {
        // SEAM-05 INV-IO-01: nothing is acked one-sync on a cluster without a held writer lease; S6.23 M9-2b: nor once
        // this node's own membership entry is Draining (two-sync, counted with the no-lease PUTs)
        if !self.lease_held() || self.draining() {
            self.no_lease_two_sync();
            return None;
        }
        let mut s = self.lock();
        // S6.23 M9-2b (the SEAM-03 owner's condition 3a): read again under the state lock `pending_all` takes, so a
        // drain pass that set the flag before its count either sees this place or this PUT sees the flag
        if self.draining() {
            drop(s);
            self.no_lease_two_sync();
            return None;
        }
        let mut ticket = self.place_as(&mut s, bucket, key, fenced)?;
        drop(s);
        // SEAM-05 INV-IO-01: (q162 C2, the SEAM-05 owner's conditions 1, 3 and 5) a windowless process lists the bucket on
        // its own membership entry before any one-sync ack in it, AFTER its place is taken (the post-reconcile shrink waits
        // until no place is held, so it sees this one), waiting on the CAS commit; no listing, no one-sync: the full
        // two-sync path
        match self.list_before_ack(bucket) {
            Some(listed) => {
                ticket.listed = listed;
                Some(ticket)
            }
            None => {
                self.finish(&ticket);
                self.unlisted_two_sync();
                None
            }
        }
    }

    /// q162 C2: the listing of `bucket` before a one-sync ack ([`super::membership::PendingList::list`]): `Some(None)`
    /// without a windowless gate (a bed: its window rows list the bucket) or without a writer lease (no membership: no
    /// join, so no windowless flag; a product start without one takes two-sync for every PUT, `two_sync_process`),
    /// `Some(Some(..))` with the flag period it was made in, `None` when it failed (the listing's reasons).
    fn list_before_ack(
        &self,
        bucket: BucketId,
    ) -> Option<Option<(Arc<super::membership::Windowless>, u64)>> {
        let (Some(w), Some(lease)) = (self.windowless.get(), self.lease.get()) else {
            return Some(None);
        };
        let node = lease.node();
        let period = w.list.list(node, bucket)?;
        Some(Some((Arc::clone(w), period)))
    }

    /// q162 C2: an eligible write took two-sync, its bucket not listed before its ack (counted, one DEBUG line).
    pub(crate) fn unlisted_two_sync(&self) {
        let n = self
            .unlisted_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(
            n,
            "q162 C2: the bucket was not listed before the ack (or its flag period ended); this write takes two-sync"
        );
    }

    /// The count of [`Self::unlisted_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn unlisted_count(&self) -> u64 {
        self.unlisted_two_sync.load(Ordering::Relaxed)
    }

    /// S6.23 M9-2b: this node's own membership entry is Draining or Drained
    /// ([`super::writer_lease::WriterLease::draining`]); SKEW-STALE-READ: or this windowless node is not (or no longer)
    /// the cluster's only member ([`super::writer_lease::WriterLease::one_sync_off`]); never when no lease is set.
    fn draining(&self) -> bool {
        self.lease
            .get()
            .is_some_and(|l| l.draining() || l.one_sync_off())
    }

    /// SKEW-STALE-READ: sets this windowless process's gate and settled check (once; a second call is ignored). Set at
    /// a product start, before any META read is served.
    pub(crate) fn set_windowless(&self, w: Arc<super::membership::Windowless>) {
        let _ = self.windowless.set(w);
    }

    /// SKEW-STALE-READ: whether no other member may hold one-sync acks this node's barriers cannot see: always when no
    /// gate is set (a bed, whose every node keeps a window), else the gate's Clear.
    pub(crate) fn peers_clear(&self) -> bool {
        self.windowless.get().is_none_or(|w| w.gate.clear())
    }

    /// q162 C: [`Self::peers_clear`] narrowed to `bucket`: always when no gate is set, else the gate serves it (Clear,
    /// or Listed with `bucket` not listed by another member).
    pub(crate) fn peers_clear_for(&self, bucket: BucketId) -> bool {
        self.peers_clear()
            || self
                .windowless
                .get()
                .is_some_and(|w| w.gate.serves(bucket.as_bytes()))
    }

    /// SKEW-STALE-READ: this windowless process's gate and settled check, once set.
    pub(crate) fn windowless(&self) -> Option<Arc<super::membership::Windowless>> {
        self.windowless.get().cloned()
    }

    /// S6.23 C1: sets this process's writer lease (once; a second call is ignored). Set at the start, before any PUT
    /// is served, on a bed naming more than one storage node or (S6.23 M9-1) a declared product node.
    pub(crate) fn set_lease(&self, lease: Arc<super::writer_lease::WriterLease>) {
        let _ = self.lease.set(lease);
    }

    /// S6.23 M4: this process's writer lease, once set (the start gates its window's barrier on it). Every build: the
    /// start's second pass, the stamp gate and the held keys read it (a product start sets it too, M9-1).
    pub(crate) fn lease(&self) -> Option<Arc<super::writer_lease::WriterLease>> {
        self.lease.get().cloned()
    }

    /// S6.23 C1: whether this process may ack a one-sync write now ([`super::writer_lease::WriterLease::held_for_ack`]);
    /// always when no lease is set (one storage node, or an undeclared product node).
    pub(crate) fn lease_held(&self) -> bool {
        if let Some(l) = self.lease.get() {
            return l.held_for_ack();
        }
        true
    }

    /// S6.23 C1 (check 2 of 2): an answer about to ack one-sync found the lease lapsed since its admission (counted with
    /// the lease's lapses, one WARN).
    pub(crate) fn note_ack_lapse(&self) {
        if let Some(l) = self.lease.get() {
            l.note_ack_lapse();
        }
    }

    /// S6.23 C1: an eligible PUT or Complete found no writer lease at admission and took two-sync.
    fn no_lease_two_sync(&self) {
        let n = self
            .no_lease_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(n, "S6.23 C1: no writer lease; this write takes two-sync");
        if n % 100 == 1 {
            self.log_counts();
        }
    }

    /// The count of [`Self::no_lease_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn no_lease_count(&self) -> u64 {
        self.no_lease_two_sync.load(Ordering::Relaxed)
    }

    /// The commit time of the one-sync PUT holding `ticket`, whose permit view (read after its place was taken,
    /// [`Self::admit`]) carried TSO `order_ts`: its raw stamp `tso_ns(order_ts)`, never lifted (SEAM-05 owner ruling
    /// (b) over main's A2, q85), which `COMMIT_CLOCK` only observes. It is recorded under the state lock, which is also
    /// the lock a key writer's time is issued under ([`KeyWriterFence::issue`]). Only the record runs under the lock,
    /// never the TSO read (an RPC).
    ///
    /// The ticket moves to its stamp's position in its key's queue: in front of the first issued ticket with a later
    /// stamp, else to the back. Tickets not issued yet are passed over, never overtaken from behind: one placed before
    /// this issue either stays ahead of this ticket or reads a later TSO than every issued ticket ahead of it. So a
    /// key's publications run in stamp order even when two PUTs of the key issue out of stamp order, and an answered PUT
    /// is never superseded by a lower-stamped later publication (SEAM-18 INV-TEL-02). Requires a ticket, which only
    /// [`Self::admit`] makes; a ticket already finished is no longer queued, and only gets its stamp.
    pub(crate) fn issue(&self, ticket: &Ticket, order_ts: u64) -> i64 {
        let stamp = super::route_put::ordered_at_ns(order_ts);
        let mut s = self.lock();
        let k = (ticket.bucket, ticket.key.clone());
        let State { keys, stamps, .. } = &mut *s;
        if let Some(q) = keys.get_mut(&k)
            && let Some(i) = q.iter().position(|x| *x == ticket.seq)
        {
            q.remove(i);
            // SEAM-05 INV-IO-45: a key's answered versions publish in the order of their raw stamps
            let at = q
                .iter()
                .position(|x| stamps.get(x).is_some_and(|later| *later > stamp))
                .unwrap_or(q.len());
            q.insert(at, ticket.seq);
            stamps.insert(ticket.seq, stamp);
        }
        s.remember_answered(&k, stamp);
        stamp
    }

    /// The next place in `(bucket, key)`'s order ([`Self::admit`]'s refusals); `fenced`: the caller holds the key's
    /// [`ConditionalFence`] (checked by [`Self::admit_fenced`]), so the key's writer mark, that fence's own, does not
    /// refuse it.
    fn place_as(
        &self,
        s: &mut State,
        bucket: BucketId,
        key: &[u8],
        fenced: bool,
    ) -> Option<Ticket> {
        let k = (bucket, key.to_vec());
        if s.total >= MAX_PENDING
            || s.deleting.contains_key(&bucket)
            || (s.writers.contains_key(&k) && !fenced)
            || self.process_two_sync.load(Ordering::Acquire)
            || s.two_sync_buckets.contains(&bucket)
        {
            return None;
        }
        let seq = s.next;
        s.next = s.next.wrapping_add(1);
        s.total = s.total.saturating_add(1);
        super::reserve_prof::places(true, s.total); // measurement-only (NV_STX_PROF_RESERVE)
        let floor = s.seen_tso;
        s.lwm_floors.insert(seq, floor);
        s.buckets.entry(bucket).or_default().insert(seq);
        s.keys.entry(k).or_default().push_back(seq);
        // q90 Q2 (H4): the place's floor, a TSO completed before it was taken, so at most its own order TSO
        s.floors
            .insert(seq, (bucket, super::node_window::floor_now()));
        Some(Ticket {
            bucket,
            key: key.to_vec(),
            seq,
            listed: None,
        })
    }

    /// q87 MP2b: the local window's floor (CP-017's low-water mark on one node) for a pass that took the TSO `now`: every
    /// one-sync write answered with an order stamp below it is published. That is `now`, lowered to the floor of the
    /// oldest unfinished ticket (an answered or answering write, whose stamp lies above its floor but may lie below
    /// `now`). `now` is remembered, so a ticket admitted later floors at it: its own stamp is a later TSO. The start's
    /// replay publishes every acked record before the first pass, so none is outside the window.
    pub(crate) fn window_floor(&self, now: u64) -> u64 {
        let mut s = self.lock();
        s.seen_tso = s.seen_tso.max(now);
        s.lwm_floors
            .values()
            .copied()
            .min()
            .map_or(now, |f| f.min(now))
    }

    /// Blocks until every earlier publication of the ticket's key has finished.
    pub(crate) fn wait_turn(&self, t: &Ticket) {
        let k = (t.bucket, t.key.clone());
        let mut s = self.lock();
        while s
            .keys
            .get(&k)
            .and_then(|q| q.front())
            .is_some_and(|f| *f != t.seq)
        {
            s = self.changed.wait(s).unwrap_or_else(PoisonError::into_inner);
        }
    }

    /// TEST ONLY: whether [`Self::wait_turn`] would return for `t` now (its key's front is `t`).
    #[cfg(test)]
    pub(crate) fn is_turn(&self, t: &Ticket) -> bool {
        let k = (t.bucket, t.key.clone());
        self.lock()
            .keys
            .get(&k)
            .and_then(|q| q.front())
            .is_none_or(|f| *f == t.seq)
    }

    /// The ticket's publication finished (committed or not): its place and its barrier count are released.
    pub(crate) fn finish(&self, t: &Ticket) {
        let mut s = self.lock();
        let k = (t.bucket, t.key.clone());
        let empty = s.keys.get_mut(&k).is_some_and(|q| {
            q.retain(|x| *x != t.seq);
            q.is_empty()
        });
        if empty {
            s.keys.remove(&k);
        }
        s.stamps.remove(&t.seq);
        s.sealed.remove(&t.seq);
        let zero = s.buckets.get_mut(&t.bucket).is_some_and(|q| {
            q.remove(&t.seq);
            q.is_empty()
        });
        if zero {
            s.buckets.remove(&t.bucket);
        }
        s.total = s.total.saturating_sub(1);
        super::reserve_prof::places(false, s.total); // measurement-only (NV_STX_PROF_RESERVE)
        s.lwm_floors.remove(&t.seq);
        s.floors.remove(&t.seq);
        drop(s);
        self.changed.notify_all();
        self.cleared.notify_waiters();
        // q90 Q2: the row's next rewrite reflects it (never under the state lock: the rows lock is taken first elsewhere)
        if let Some(w) = self.window.get() {
            w.finished();
        }
    }

    /// S6.23 (review M4): the exec host's kept-write registry, where [`Self::hold_lock_refused`] notes a live writer-lock
    /// refusal for its key's DELETE. Set once, before any PUT is served.
    pub(crate) fn set_given_up(&self, given_up: Arc<super::bench_replay::GivenUp>) {
        let _ = self.given_up.set(given_up);
    }

    /// q90 Q2: this node's window rows; listing runs in [`BenchPut::start`] from now on. Set once, at the start, after
    /// the crash replay.
    pub(crate) fn set_window(&self, w: Arc<super::node_window::NodeWindows>) {
        let _ = self.window.set(w);
    }

    /// S6.23 M9-1 (part 3 guard): whether this process keeps a cross-node window (NodeWindow rows). S6.29-P4a: a product
    /// start keeps one only when its membership-aware holder count is more than one (or not known yet); the window
    /// serves no one-sync ([`product_cluster_one_sync_ready`]) and its writes follow the membership record (q150 P3-2).
    pub(crate) fn window_kept(&self) -> bool {
        self.window.get().is_some()
    }

    /// SEAM-05 S6.29-P4d: from now on this process's cross-node read barrier refuses while it keeps no window (fail
    /// closed). Set once, at a multi-holder product start behind [`product_read_gate`], before any read is served.
    pub(crate) fn require_window(&self) {
        self.window_required.store(true, Ordering::Release);
    }

    /// SEAM-05 S6.29-P4d: whether a read that finds no window here is refused ([`Self::require_window`]).
    fn windowless_refuses(&self) -> bool {
        self.window.get().is_none() && self.window_required.load(Ordering::Acquire)
    }

    /// S4.32 S9: the cluster's `protection.ack_mode` from now on (the start sets it from the bed source or the signed
    /// catalog). Every later W1 pin reads it ([`Self::ack_mode_two_sync`]). A change to `one-sync-holders` while the
    /// S6.26 cross-server gate is not open in production ([`PRODUCTION_OPEN`]) logs ONE ERROR (per change of the value,
    /// never per write) naming the gate's source, production closed or bed-opened ([`Self::cross_server_gate_source`]),
    /// and never stops the process.
    pub(crate) fn set_ack_mode(&self, mode: nv_stx_metadata::catalog::AckMode) {
        use nv_stx_metadata::catalog::AckMode;
        let v = match mode {
            AckMode::TwoSync => 0,
            AckMode::OneSyncHolders => 1,
        };
        if self.ack_mode.swap(v, Ordering::AcqRel) != v
            && mode == AckMode::OneSyncHolders
            && !cross_server_one_sync_open()
        {
            if self.cross_server_gate_open() {
                tracing::error!(
                    key = "protection.ack_mode",
                    value = mode.as_str(),
                    gate = self.cross_server_gate_source(),
                    "S6.23 slice G: protection.ack_mode one-sync-holders: S6.26 cross-server gate closed in production \
                     but bed-opened (one_sync.cross_server_gate = open, not a product state); writes over bound copies \
                     take one-sync only at or above policy, on at least two holder nodes, into an unversioned bucket \
                     (every other is two-sync, counted by reason); the process keeps serving"
                );
            } else {
                tracing::error!(
                    key = "protection.ack_mode",
                    value = mode.as_str(),
                    gate = self.cross_server_gate_source(),
                    "S4.32 S9: protection.ack_mode one-sync-holders: S6.26 cross-server gate production closed; \
                     two-sync is used for writes over bound copies (counted as ack_mode_two_sync); single-node and \
                     case U writes keep q90 one-sync; the process keeps serving"
                );
            }
        }
    }

    /// S6.23 slice G (H5): the S6.26 cross-server gate a W1 read uses: [`PRODUCTION_OPEN`], or this bed process's own
    /// opener (`Self::open_cross_server_gate_on_bed`, bed builds only). A build without `bed-config-source` has only
    /// the first.
    pub(crate) fn cross_server_gate_open(&self) -> bool {
        // SEAM-05 INV-IO-17: (S6.23 slice G, H5) closed in production until S6.26 PASS; only a bed build can open it
        cross_server_one_sync_open() || self.bed_opened()
    }

    /// S6.23 slice G: the gate's source, for the [`Self::set_ack_mode`] ERROR.
    pub(crate) fn cross_server_gate_source(&self) -> &'static str {
        if cross_server_one_sync_open() {
            "production-open"
        } else if self.bed_opened() {
            "bed-opened"
        } else {
            "production-closed"
        }
    }

    #[cfg(feature = "bed-config-source")]
    fn bed_opened(&self) -> bool {
        self.bed_cross_server_gate.load(Ordering::Acquire)
    }

    /// A build without `bed-config-source` has no opener.
    #[cfg(not(feature = "bed-config-source"))]
    const fn bed_opened(&self) -> bool {
        false
    }

    /// S6.23 slice G (H5): opens the S6.26 cross-server gate for this process. Called once at a bed start whose config
    /// says `one_sync.cross_server_gate = "open"` (`crate::config::ONE_SYNC_CROSS_SERVER_GATE_KEY`), before the
    /// start sets `protection.ack_mode`; never closed again. Exists only in a `bed-config-source` build.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn open_cross_server_gate_on_bed(&self) {
        // SEAM-05 INV-IO-17: (S6.23 slice G, H5) a bed-only opener, so the S6.26 multi-node runs exercise the gate
        if !self.bed_cross_server_gate.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                key = "one_sync.cross_server_gate",
                value = "open",
                "S6.23 slice G: the S6.26 cross-server one-sync gate is bed-opened for this process (not a product \
                 state)"
            );
        }
    }

    /// S4.32 S9: this process's writes are copies bound across servers (the `bound_copies` field), set by S5's start
    /// when it wires storage peers over a bound bed source.
    pub(crate) fn set_bound_copies(&self, bound: bool) {
        self.bound_copies.store(bound, Ordering::Release);
    }

    /// S4.32 S9: the `protection.ack_mode` in force.
    pub(crate) fn ack_mode(&self) -> nv_stx_metadata::catalog::AckMode {
        use nv_stx_metadata::catalog::AckMode;
        match self.ack_mode.load(Ordering::Acquire) {
            0 => AckMode::TwoSync,
            _ => AckMode::OneSyncHolders,
        }
    }

    /// S4.32 S9 (DESIGN §3.8): read at a write's W1 pin, whether `protection.ack_mode` sends this write to two-sync.
    /// `two-sync` (the default): `false`, nothing else happens. `one-sync-holders`: a write over bound copies with the
    /// S6.26 cross-server gate closed is `true` and counted (the ERROR is [`Self::set_ack_mode`]'s); a single-node or
    /// case U write is `false` (q90 one-sync unchanged); an EC layout (`ec_layout`) is `true`, with one INFO per
    /// process (§7 Q11; an EC write is two-sync and holds no record anyway). S6.23 slice G: no W1 placement is resolved
    /// here, so the holder count is [`HOLDERS_UNRESOLVED`] (a bound write past the gate is two-sync, fail closed);
    /// `versioned` is the bucket's versioning as this process already holds it ([`Self::bucket_versioned`]).
    pub(crate) fn ack_mode_two_sync(&self, ec_layout: bool, versioned: bool) -> bool {
        let bound = self.bound_copies.load(Ordering::Acquire);
        self.ack_mode_two_sync_at(ec_layout, bound, false, HOLDERS_UNRESOLVED, versioned)
    }

    /// S4.32 S5, S6.23 slice G: [`Self::ack_mode_two_sync`] for a PUT whose W1 placement is resolved: `bound`,
    /// `below_policy` and `holders` are that placement's own facts (`ResolvedPlacement::bound_copies`,
    /// `ResolvedPlacement::below_policy`, `ResolvedPlacement::one_sync_holders`); `versioned` is the bucket's.
    pub(crate) fn ack_mode_two_sync_at(
        &self,
        ec_layout: bool,
        bound: bool,
        below_policy: bool,
        holders: usize,
        versioned: bool,
    ) -> bool {
        let mode = self.ack_mode();
        match ack_mode_effect(
            mode,
            ec_layout,
            bound,
            below_policy,
            holders,
            versioned,
            self.cross_server_gate_open(),
        ) {
            AckModeEffect::Unchanged => false,
            AckModeEffect::BoundTwoSync => true,
            AckModeEffect::BelowPolicy => {
                self.below_policy_two_sync.fetch_add(1, Ordering::Relaxed);
                true
            }
            AckModeEffect::EcTwoSync => {
                if !self.ack_mode_ec_logged.swap(true, Ordering::AcqRel) {
                    tracing::info!(
                        key = "protection.ack_mode",
                        value = mode.as_str(),
                        "S4.32 S9: an EC-layout write is always two-sync whatever protection.ack_mode says (all piece \
                         receipts durable before the ack, no held marker)"
                    );
                }
                true
            }
            AckModeEffect::GateClosed => {
                self.ack_mode_two_sync.fetch_add(1, Ordering::Relaxed);
                true
            }
            AckModeEffect::TooFewHolders => {
                self.too_few_holders_two_sync
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
            AckModeEffect::Versioned => {
                self.versioned_holders_two_sync
                    .fetch_add(1, Ordering::Relaxed);
                true
            }
        }
    }

    /// S4.32 S9: the count of [`Self::ack_mode_two_sync`]'s gate-closed fallbacks.
    pub(crate) fn ack_mode_two_sync_count(&self) -> u64 {
        self.ack_mode_two_sync.load(Ordering::Relaxed)
    }

    /// S4.32 S5: the count of bound writes below policy that `one-sync-holders` sent to two-sync.
    pub(crate) fn below_policy_two_sync_count(&self) -> u64 {
        self.below_policy_two_sync.load(Ordering::Relaxed)
    }

    /// S6.23 slice G: the count of bound writes past the open gate with fewer than two holder nodes.
    pub(crate) fn too_few_holders_two_sync_count(&self) -> u64 {
        self.too_few_holders_two_sync.load(Ordering::Relaxed)
    }

    /// S6.23 slice G: the count of bound writes past the open gate into a versioned bucket.
    pub(crate) fn versioned_holders_two_sync_count(&self) -> u64 {
        self.versioned_holders_two_sync.load(Ordering::Relaxed)
    }

    /// S4.32 S5 part 3 (item 1): a bound write's permit view at commit time read a versioned bucket, so it took
    /// two-sync (never acked one-sync), whatever its W1 view held. One DEBUG line per write and a count.
    pub(crate) fn bound_versioned_at_commit(&self) {
        let n = self
            .bound_versioned_at_commit_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(
            n,
            "S4.32 S5: a bound write read a versioned bucket at commit time; it takes two-sync"
        );
    }

    /// S4.32 S5 part 3 (item 1): the count of [`Self::bound_versioned_at_commit`].
    pub(crate) fn bound_versioned_at_commit_count(&self) -> u64 {
        self.bound_versioned_at_commit_two_sync
            .load(Ordering::Relaxed)
    }

    /// S6.23 slice G: whether `bucket` is versioned as this process already holds it, with no metadata read: listed
    /// two-sync by the start's versioning read or a run-time versioning change ([`Self::two_sync_bucket`],
    /// `VersioningChange`), or an Enabled bucket whose PUTs keep one-sync ([`Self::puts_only_bucket`]).
    pub(crate) fn bucket_versioned(&self, bucket: BucketId) -> bool {
        let s = self.lock();
        s.two_sync_buckets.contains(&bucket) || s.puts_only.contains(&bucket)
    }

    /// Whether every PUT of this process takes two-sync (S6.19's process fallback, [`Self::two_sync_process`]).
    pub(crate) fn two_sync_everywhere(&self) -> bool {
        self.process_two_sync.load(Ordering::Acquire)
    }

    /// S6.19 (automatic fallback): every PUT of this process takes two-sync from now on (no early place), with one WARN
    /// naming `why`; the start is never refused for it.
    pub(crate) fn two_sync_process(&self, why: &str) {
        // S6.24 slice 2: no run-time lift outlives a process fallback
        self.demote_lifted(why);
        if !self.process_two_sync.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                why,
                "OPTION (A): one-sync is off for this process; every PUT takes two-sync (automatic, no operator action)"
            );
        }
    }

    /// S6.24 slice 2 (SEAM-05 owner, V2 (2)): a membership change past the start's single holder (the SKEW membership
    /// pass: another member that may hold an ack, this node's own entry draining or unflagged, the record gone), or a
    /// process fallback. This process is no longer single-holder (no further lift) and every bucket lifted at run time
    /// ([`VersioningChange::lift`]) takes two-sync again until the next start reads it; so does every Enabled bucket
    /// the start's read kept one-sync ([`Self::puts_only_bucket`]; V3 (a): versioned one-sync only where the
    /// single-holder rule holds). Idempotent; one WARN when it moves a bucket.
    pub(crate) fn demote_lifted(&self, why: &str) {
        let mut s = self.lock();
        self.single_holder.store(false, Ordering::Release);
        let State {
            puts_only,
            two_sync_buckets,
            ..
        } = &mut *s;
        let demoted: Vec<BucketId> = puts_only
            .iter()
            .copied()
            .filter(|b| two_sync_buckets.insert(*b))
            .collect();
        drop(s);
        if !demoted.is_empty() {
            tracing::warn!(
                why,
                buckets = demoted.len(),
                "S6.24: the Enabled buckets whose PUTs kept one-sync (read at the start or changed at run time) take \
                 two-sync again: this node is no longer its start's single holder (automatic, no operator action)"
            );
        }
    }

    /// Whether `bucket` is listed two-sync (tests: the lift and the demotion, apart from the lease's own refusals).
    #[cfg(test)]
    pub(crate) fn two_sync_listed(&self, bucket: BucketId) -> bool {
        self.lock().two_sync_buckets.contains(&bucket)
    }

    /// S6.19 (automatic fallback): the PUTs of `bucket` take two-sync from now on (no early place).
    pub(crate) fn two_sync_bucket(&self, bucket: BucketId) {
        if self.lock().two_sync_buckets.insert(bucket) {
            tracing::info!(
                "OPTION (A): a bucket's PUTs take two-sync (versioned; automatic, no operator action)"
            );
        }
    }

    /// S6.24 slice 1 (every data-path build since slice 2's gate flip): `bucket` is Enabled and its PUTs keep one-sync, versioned at
    /// their `T`; its Completes take two-sync ([`Self::puts_only`]).
    pub(crate) fn puts_only_bucket(&self, bucket: BucketId) {
        if self.lock().puts_only.insert(bucket) {
            tracing::info!(
                "S6.24: an Enabled bucket's PUTs keep one-sync (single holder); its Completes take two-sync"
            );
        }
    }

    /// S6.24 slice 1: whether `bucket`'s Completes take two-sync while its PUTs keep one-sync
    /// ([`Self::puts_only_bucket`]).
    #[cfg(any(test, feature = "bed-config-source"))]
    pub(crate) fn puts_only(&self, bucket: BucketId) -> bool {
        self.lock().puts_only.contains(&bucket)
    }

    /// The bucket's background publications not yet finished.
    pub(crate) fn pending(&self, bucket: BucketId) -> usize {
        self.lock().buckets.get(&bucket).map_or(0, BTreeSet::len)
    }

    /// S6.20 E3b-3 (nv-stx5, exact pending): [`Self::pending`] summed over EVERY bucket this process holds places
    /// for, in one pass under one lock. Not restricted to the buckets a namespace's reading has seen, so a place of a
    /// bucket the reserve never noted counts at once (other namespaces' places count too: an overcount, the safe
    /// direction).
    pub(crate) fn pending_all(&self) -> u64 {
        self.lock().buckets.values().fold(0u64, |n, q| {
            n.saturating_add(u64::try_from(q.len()).unwrap_or(u64::MAX))
        })
    }

    /// S4.3 C2 (R-S43C1-b): notes the sealed records of `job`, answered under `ticket`, until the ticket finishes.
    fn note_sealed(&self, ticket: &Ticket, job: &Job) {
        if let Some(p) = PendingSeal::of(job) {
            self.lock().sealed.insert(ticket.seq, p);
        }
    }

    /// TEST ONLY: notes `ticket`'s sealed records as [`Slot::send`] would for a job of them (a live job's keys come only
    /// from an object-io sealed session, which a census test cannot build).
    #[cfg(test)]
    pub(crate) fn note_sealed_for_test(
        &self,
        ticket: &Ticket,
        namespace: NamespaceScope,
        keys: Vec<[u8; nv_stx_object_io::pipeline::seal::KEY_REF_LEN]>,
        unknown: bool,
    ) {
        self.lock().sealed.insert(
            ticket.seq,
            PendingSeal {
                namespace,
                keys,
                unknown,
            },
        );
    }

    /// S4.3 C2 (SEAM-03 ruling R-S43C1-b), the retirement census's read: whether this node's acknowledged, unpublished
    /// one-sync writes may hold a record sealed under the key version whose `KeyRef v1` is `key` (of `namespace`): a
    /// live answered publication with a record under it, or with a sealed record of `namespace` that names no key.
    /// Unknown counts as under it: while the start's crash replay has not settled the answered writes on disk (after a
    /// restart their keys are not known), or while any answered write is kept unpublished for a later start
    /// ([`super::bench_replay::GivenUp`], which records no key). Read only.
    pub(crate) fn pending_sealed_under(&self, key: &[u8], namespace: &NamespaceScope) -> bool {
        if self.replay_pending() {
            tracing::warn!(
                "storage: retirement census: the start's one-sync replay has not finished; pending keys unknown"
            );
            return true;
        }
        if self.given_up.get().is_some_and(|g| !g.is_empty()) {
            tracing::warn!(
                "storage: retirement census: an answered one-sync write is kept for a later start; its key is unknown"
            );
            return true;
        }
        let s = self.lock();
        let (under, unknown) = s.sealed.values().fold((0u64, 0u64), |(u, n), p| {
            (
                u + u64::from(p.keys.iter().any(|k| k.as_slice() == key)),
                n + u64::from(p.unknown && p.namespace == *namespace),
            )
        });
        if under + unknown > 0 {
            tracing::warn!(
                under,
                unknown,
                "storage: retirement census: answered one-sync writes under the key are not published yet"
            );
        }
        under + unknown > 0
    }

    /// S6.20 E3b-3: sets the T1 audit sealer whose reserve one-sync PUTs read (once; a second call is ignored).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn set_sealer(&self, sealer: Arc<super::audit_sealer::AuditSealer>) {
        let _ = self.sealer.set(sealer);
    }

    /// S6.20 E3b-3: the T1 audit sealer, when the host set one.
    pub(crate) fn sealer(&self) -> Option<&Arc<super::audit_sealer::AuditSealer>> {
        self.sealer.get()
    }

    /// Review M1, S6.20 E3b-3: the eligible PUTs that took no early place (a full window, a fence, an Unknown reserve,
    /// or a refusal at a reserve floor).
    pub(crate) fn fallbacks(&self) -> u64 {
        self.fallbacks.load(Ordering::Relaxed)
    }

    /// (published, lost): the background publications that committed, and those that did not after their answer.
    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.published.load(Ordering::Relaxed),
            self.lost.load(Ordering::Relaxed),
        )
    }

    /// Review M1: an eligible PUT found no early place ([`MAX_PENDING`] reached) and took the normal path. S6.20
    /// E3b-3: also an eligible PUT refused at a T1 reserve floor, or sent to two-sync by an Unknown reserve.
    pub(crate) fn fell_back(&self) {
        let n = self
            .fallbacks
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n % 100 == 1 {
            self.log_counts();
        }
    }

    /// S6.22 slice A2: an eligible PUT found its key's head stamped before raw TSO ordering and took two-sync once.
    pub(crate) fn pre_tso_two_sync(&self) {
        let n = self
            .pre_tso
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(n, "S6.22 A2: a pre-TSO head; this PUT takes two-sync once");
        if n % 100 == 1 {
            self.log_counts();
        }
    }

    /// The count of [`Self::pre_tso_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn pre_tso_count(&self) -> u64 {
        self.pre_tso.load(Ordering::Relaxed)
    }

    /// S4.6 Object Lock slice 2 step 2d (OL2 D1): an eligible PUT's permit view held its bucket's field 64, so it took
    /// two-sync (one-sync is off for lock-enabled buckets).
    pub(crate) fn lock_enabled_two_sync(&self) {
        let n = self
            .lock_enabled
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(n, "OL2 D1: a lock-enabled bucket; this PUT takes two-sync");
    }

    /// The count of [`Self::lock_enabled_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn lock_enabled_count(&self) -> u64 {
        self.lock_enabled.load(Ordering::Relaxed)
    }

    /// S6.24 slice 1: an eligible PUT's permit view found its bucket's versioning not served one-sync in this build
    /// ([`enabled_one_sync`]), so it took two-sync.
    pub(crate) fn versioned_two_sync(&self) {
        let n = self
            .versioned_two_sync
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(
            n,
            "S6.24: a versioned bucket not served one-sync here; this PUT takes two-sync"
        );
    }

    /// The count of [`Self::versioned_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn versioned_two_sync_count(&self) -> u64 {
        self.versioned_two_sync.load(Ordering::Relaxed)
    }

    /// S6.24 slice 1 (c): the answered versioned PUTs kept unpublished after their live publication met a newer head.
    #[cfg(test)]
    pub(crate) fn answered_versioned_kept(&self) -> u64 {
        self.answered_versioned_kept.load(Ordering::Relaxed)
    }

    /// S6.25 slice 1 item 1: an eligible PUT's permit view held a writer lock on its key that the publication guard
    /// refuses (`code`), so it took two-sync.
    pub(crate) fn locked_two_sync(&self, code: nv_stx_errors::ErrorCode) {
        let n = self
            .locked
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::debug!(n, code = %code, "S6.25: a writer lock on the key; this PUT takes two-sync");
        if n % 100 == 1 {
            self.log_counts();
        }
    }

    /// The count of [`Self::locked_two_sync`] (tests).
    #[cfg(test)]
    pub(crate) fn locked_count(&self) -> u64 {
        self.locked.load(Ordering::Relaxed)
    }

    /// S6.25 slice 1 (note 1): the answered PUTs whose publication a writer lock refused after the answer (each an
    /// integrity alarm, [`publish_answered`]; tests).
    #[cfg(test)]
    pub(crate) fn answered_publications_lock_refused(&self) -> u64 {
        self.answered_publications_lock_refused
            .load(Ordering::Relaxed)
    }

    /// One INFO line with the cumulative counts (published early, lost, fallen back to the normal path, superseded
    /// after the answer, pre-TSO, locked keys taken two-sync, lock-refused after the answer).
    pub(crate) fn log_counts(&self) {
        tracing::info!(
            published = self.published.load(Ordering::Relaxed),
            lost = self.lost.load(Ordering::Relaxed),
            fallbacks = self.fallbacks.load(Ordering::Relaxed),
            lag_n = self.lag.count(),
            lag_p50_us = self.lag.quantile_us(500).unwrap_or(0),
            lag_p99_us = self.lag.quantile_us(990).unwrap_or(0),
            lag_max_us = self.lag.max_us(),
            answered_publications_superseded = self
                .answered_publications_superseded
                .load(Ordering::Relaxed),
            pre_tso = self.pre_tso.load(Ordering::Relaxed),
            locked = self.locked.load(Ordering::Relaxed),
            answered_publications_lock_refused = self
                .answered_publications_lock_refused
                .load(Ordering::Relaxed),
            versioned_two_sync = self.versioned_two_sync.load(Ordering::Relaxed),
            answered_versioned_kept = self.answered_versioned_kept.load(Ordering::Relaxed),
            orphaned_parts = ORPHANED_PARTS.load(Ordering::Relaxed),
            conditional_publications_refused =
                CONDITIONAL_PUBLICATIONS_REFUSED.load(Ordering::Relaxed),
            no_lease_two_sync = self.no_lease_two_sync.load(Ordering::Relaxed),
            unlisted_two_sync = self.unlisted_two_sync.load(Ordering::Relaxed),
            dedup_two_sync = self.dedup_two_sync.load(Ordering::Relaxed),
            ack_mode_two_sync = self.ack_mode_two_sync_count(),
            too_few_holders_two_sync = self.too_few_holders_two_sync_count(),
            versioned_holders_two_sync = self.versioned_holders_two_sync_count(),
            bound_versioned_at_commit_two_sync = self.bound_versioned_at_commit_count(),
            grouped = self.groups.grouped.load(Ordering::Relaxed),
            groups = self.groups.groups.load(Ordering::Relaxed),
            "BENCH CEILING counts"
        );
    }

    /// S6.23 (q81): the publication lag so far (cumulative since the start).
    #[cfg(test)]
    pub(crate) fn lag(&self) -> &PublicationLag {
        &self.lag
    }

    /// E3b-2 HIGH safety net: the answered PUTs whose live publication was superseded after their answer (on a single
    /// node each is an integrity alarm, [`publish_answered`]).
    pub(crate) fn answered_publications_superseded(&self) -> u64 {
        self.answered_publications_superseded
            .load(Ordering::Relaxed)
    }

    /// Option (A): whether the start passed [`object_meta_gate`] with the key set.
    pub(crate) fn object_meta(&self) -> bool {
        self.object_meta.load(Ordering::Relaxed) != 0
    }

    /// S6.20 E3b-2 (SEAM-05 owner condition C1): the token that a PUT answered early under this start is published by
    /// [`publish_settled`], which never withdraws its own commit. Exactly when [`Self::object_meta`] holds, the same
    /// predicate [`publish_answered`] chooses the arm by; `object_meta` is set once, at the start, by
    /// [`object_meta_gate`], and never cleared. Only a holder of the token can build a T1 carried `AuditRef`
    /// (`put::carried_evidence`), so a carried ref is never minted for a publication [`publish_job`] could withdraw.
    pub(crate) fn settles(&self) -> Option<Settles> {
        self.object_meta().then_some(Settles(()))
    }

    /// Option (A): the crash replay finished; META reads are served from now on.
    pub(crate) fn mark_replayed(&self) {
        self.replayed.store(true, Ordering::Release);
        self.cleared.notify_waiters();
    }

    /// Option (A): whether a META read must still wait for the crash replay (the arm is on and it has not
    /// finished).
    pub(crate) fn replay_pending(&self) -> bool {
        self.object_meta() && !self.replayed.load(Ordering::Acquire)
    }

    /// SKEW-STALE-READ / q162 C2 (`membership::Windowless::settled`): every one-sync ack this process answered is
    /// published or withdrawn: none in flight ([`Self::pending_all`] 0), the start replay done, and (q163 review M1)
    /// no answered write kept unpublished for a later start ([`super::bench_replay::GivenUp`]): a kept ack's only copy
    /// is on this node, so its bucket stays listed and its member is not released by silence.
    pub(crate) fn windowless_settled(&self) -> bool {
        self.pending_all() == 0
            && !self.replay_pending()
            && self.given_up.get().is_none_or(|g| g.is_empty())
    }

    /// Option (A): whether the start chose the 1-sync form.
    pub(crate) fn one_sync(&self) -> bool {
        self.object_meta.load(Ordering::Relaxed) == 2
    }

    /// S6.21 gap 3e: [`Self::wait_until`], then `claim` under the same lock hold that saw `ready` (so nothing changes the
    /// state between the check and the claim); whether it held (nothing is claimed when it did not).
    fn wait_claim(
        &self,
        bound: Duration,
        ready: impl Fn(&State) -> bool,
        claim: impl FnOnce(&mut State),
    ) -> bool {
        let deadline = Instant::now().checked_add(bound);
        let mut s = self.lock();
        loop {
            if ready(&s) {
                claim(&mut s);
                return true;
            }
            let left = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()),
                None => bound,
            };
            if left.is_zero() {
                return false;
            }
            s = match self.changed.wait_timeout(s, left) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
    }

    /// Blocks until `ready` holds over the state, at most `bound`; whether it held.
    fn wait_until(&self, bound: Duration, ready: impl Fn(&State) -> bool) -> bool {
        let deadline = Instant::now().checked_add(bound);
        let mut s = self.lock();
        loop {
            if ready(&s) {
                return true;
            }
            let left = match deadline {
                Some(d) => d.saturating_duration_since(Instant::now()),
                None => bound,
            };
            if left.is_zero() {
                return false;
            }
            s = match self.changed.wait_timeout(s, left) {
                Ok((g, _)) => g,
                Err(e) => e.into_inner().0,
            };
        }
    }

    /// The next ticket's number: every PUT answered before this call holds a lower one (E4's epoch).
    fn epoch(&self) -> u64 {
        self.lock().next
    }

    /// Whether every background publication of `bucket` answered before `epoch` has finished (later ones do not
    /// count: E4, a reader is never starved by PUTs answered after it arrived).
    fn bucket_done_before(s: &State, bucket: BucketId, epoch: u64) -> bool {
        s.buckets
            .get(&bucket)
            .and_then(BTreeSet::first)
            .is_none_or(|first| *first >= epoch)
    }

    /// Option (A), S6.20 E5: the replay floor's epoch. Every PUT whose record carries an OBJECT_META takes its ticket
    /// ([`Self::admit`]) before that record is written, so a record already in a segment when this is read holds a
    /// lower ticket.
    pub(crate) fn floor_epoch(&self) -> u64 {
        self.epoch()
    }

    /// S6.23 (review MED-3, raised to HIGH: never a loss window): whether the closed segments of the allocation of
    /// (`tenant`, `namespace`) must stay off the replay floor for the rest of this process, after
    /// [`Self::settled_before`] passed: a writer lock refused the live publication of an answered PUT of that namespace
    /// ([`Self::hold_lock_refused`]). Its ticket was released (the barrier passes), but its carrier is unpublished, so
    /// the next start's replay must read it again.
    pub(crate) fn floor_holds(&self, tenant: &[u8; 16], namespace: &[u8; 16]) -> bool {
        self.lock().floor_held.contains(&(*tenant, *namespace))
    }

    /// S6.23 (review MED-3, raised to HIGH): a writer lock refused `job`'s live publication after its answer (the marker
    /// absent and unwritten). Its namespace's closed segments stay off the replay floor ([`Self::floor_holds`]), so the
    /// next start's replay publishes it once the lock is gone (or leaves it again, S6.23 restart replay); on a cluster
    /// node its bucket stays listed in this node's window rows for the life of the process
    /// (`NodeWindows::hold_refused`), as a start's replay keeps what it left unpublished. Called before the job's ticket
    /// is released, so a floor pass that saw the ticket settle sees this too (both under the state lock).
    /// S6.23 M6a (review HIGH-2): `job`'s publication was refused by CP-019's membership fence (this node was released):
    /// its namespace's segments stay off the replay floor (its record kept for M6b), but its bucket is not held in the
    /// window rows (the fence keeps it unpublished; the release let the other nodes go on) and no DELETE withdraws it.
    fn keep_fenced(&self, job: &Job) {
        let scope = job.ctx.scope();
        self.lock()
            .floor_held
            .insert((*scope.tenant.as_bytes(), *scope.namespace.as_bytes()));
    }

    fn hold_lock_refused(&self, job: &Job) {
        let scope = job.ctx.scope();
        self.lock()
            .floor_held
            .insert((*scope.tenant.as_bytes(), *scope.namespace.as_bytes()));
        // SEAM-05 INV-IO-44: S6.23 (review M4), noted before the ticket is released, so a DELETE of the key on this
        // node (its read barrier waits for the ticket) withdraws it with the DELETE and the next start never publishes
        // it over that DELETE
        if let Some(g) = self.given_up.get() {
            g.note_kept(job);
        }
        if let Some(w) = self.window.get() {
            w.hold_refused(job.put.bucket);
        }
    }

    /// S6.24 slice 1 (c): `job`, an answered PUT of a versioned bucket, met a newer head at its live publication (G3
    /// `HeadOlderThan` refused it; nothing was written, its marker stays absent). It is kept, never dropped: its
    /// namespace's closed segments stay off the replay floor ([`Self::floor_holds`]), so the next start's replay reads
    /// its carrier again (and keeps it again with its own alarm until slice 2 publishes it noncurrent); on a cluster node
    /// its bucket stays listed in this node's window rows. Unlike [`Self::hold_lock_refused`] it is not noted for a
    /// DELETE of its key to withdraw: under versioning that DELETE adds a delete marker, and the acked version must stay.
    /// Called before the job's ticket is released (as [`Self::hold_lock_refused`]).
    fn hold_versioned_kept(&self, job: &Job) {
        let scope = job.ctx.scope();
        self.lock()
            .floor_held
            .insert((*scope.tenant.as_bytes(), *scope.namespace.as_bytes()));
        #[cfg(feature = "bed-config-source")]
        if let Some(w) = self.window.get() {
            w.hold_refused(job.put.bucket);
        }
    }

    /// Option (A), S6.20 E5: blocks until every background publication holding a ticket below `epoch` (of any bucket)
    /// has finished, at most `bound`; whether it did. Finished means settled (committed, superseded, or given up as
    /// the named loss): a process whose answered PUT did not settle stops before this can see it.
    pub(crate) fn settled_before(&self, epoch: u64, bound: Duration) -> bool {
        self.wait_until(bound, |s| {
            s.buckets
                .values()
                .all(|q| q.first().is_none_or(|first| *first >= epoch))
        })
    }

    /// The read barrier: blocks until every background publication of `bucket` answered before this call has
    /// finished, at most `bound`; `false` when the bound ran out first. E4: publications answered after the call are not
    /// waited for, so steady ingest cannot starve it.
    pub(crate) fn wait_bucket(&self, bucket: BucketId, bound: Duration) -> bool {
        let epoch = self.epoch();
        self.wait_until(bound, |s| Self::bucket_done_before(s, bucket, epoch))
    }

    /// Blocks until every background publication of `(bucket, key)` answered before this call has finished, at most
    /// `bound` (a normal-path PUT, GET, DELETE or Complete of the key orders after the earlier answered ones; E4: later
    /// ones are not waited for).
    pub(crate) fn wait_key(&self, bucket: BucketId, key: &[u8], bound: Duration) -> bool {
        let epoch = self.epoch();
        let k = (bucket, key.to_vec());
        // a key's queue is in issue order, not ticket order ([`Self::issue`]), so every ticket is compared
        self.wait_until(bound, |s| {
            s.keys.get(&k).is_none_or(|q| q.iter().all(|t| *t >= epoch))
        })
    }

    /// Waits on a task on the runtime (no thread is blocked) until `done` holds, at most `bound`; whether it did.
    async fn wait_async(&self, bound: Duration, done: impl Fn(&State) -> bool) -> bool {
        let check = || done(&self.lock());
        let deadline = tokio::time::Instant::now() + bound;
        loop {
            // registered before the check: a finish between the check and the wait still wakes it
            let notified = self.cleared.notified();
            if check() {
                return true;
            }
            if tokio::time::timeout_at(deadline, notified).await.is_err() {
                return check();
            }
        }
    }

    /// [`Self::wait_bucket`] for a task on the runtime (no thread is blocked).
    pub(crate) async fn wait_bucket_async(&self, bucket: BucketId, bound: Duration) -> bool {
        let epoch = self.epoch();
        self.wait_async(bound, |s| Self::bucket_done_before(s, bucket, epoch))
            .await
    }

    /// S6.25 (q77): the read barrier of what one META call reads, on the runtime: every background publication
    /// answered before this call (E4: later ones are not waited for, so steady ingest cannot starve it) of a key the
    /// read can see has finished, at most `bound`; `false` when it ran out. A `ResolveRead` (GET, HEAD) waits for its
    /// own key only, a listing for the keys it could list, never for the whole bucket to drain (MASTER_PLAN §9.12.4
    /// item 3: read-after-write per key).
    pub(crate) async fn wait_read_async(&self, read: &MetaRead, bound: Duration) -> bool {
        let epoch = self.epoch();
        let before = |q: &VecDeque<u64>| q.front().is_none_or(|front| *front >= epoch);
        match read {
            // a key's queue is in answer order, so its front is its oldest unfinished ticket
            MetaRead::Key(k) => {
                self.wait_async(bound, |s| s.keys.get(k).is_none_or(before))
                    .await
            }
            MetaRead::Listing { .. } => {
                self.wait_async(bound, |s| {
                    s.keys
                        .iter()
                        .filter(|(k, _)| read.covers(k))
                        .all(|(_, q)| before(q))
                })
                .await
            }
            MetaRead::Bucket(b) => {
                self.wait_async(bound, |s| Self::bucket_done_before(s, *b, epoch))
                    .await
            }
        }
    }

    /// The read barrier of one C2 META call ([`meta_read`]): it waits, at most `bound` (and [`READ_BARRIER`]), for
    /// the earlier background publications of the keys it reads ([`Self::wait_read_async`]); `false` when it ran out.
    /// Other methods, and a body that does not decode (the adapter refuses it), do not wait.
    pub(crate) async fn meta_barrier(&self, method: u16, body: &[u8], bound: Duration) -> bool {
        match meta_read(method, body) {
            // option (A): before the crash replay finished, the index may lack answered PUTs: refused (retryable)
            Some(_) if self.replay_pending() => false,
            // SKEW-STALE-READ: another member may hold one-sync acks no window lists in this bucket (q162 C: a listed
            // bucket, or any while the gate is Blocked or this node's membership is not judged yet): refused as the
            // replay's (retryable), never a stale answer
            Some(r) if !self.peers_clear_for(r.bucket()) => false,
            Some(r) => {
                let bound = bound.min(READ_BARRIER);
                // S6.25 (q77): this node's pending publications of the keys the read names, never the whole bucket
                if !self.wait_read_async(&r, bound).await {
                    return false;
                }
                // S6.29-P4d: a multi-holder product node that should keep a window and has none refuses
                if self.windowless_refuses() {
                    return false;
                }
                // q90 Q3: then every other node's window for the bucket (its rows are read on a blocking thread); a bed's,
                // and (S6.29-P4a) a multi-holder product start's; a single-holder product start keeps none: no call
                if let (Some(w), Some(ns)) = (self.window.get(), meta_scope(method, body)) {
                    let b = r.bucket();
                    // q90 Q4: a bucket no other node lists, under a live cache lease: no blocking thread, no call
                    if w.fast_pass(&ns, b) {
                        return true;
                    }
                    let w = Arc::clone(w);
                    return tokio::task::spawn_blocking(move || {
                        w.hold_for(&ns, b, bound, &std::thread::sleep)
                    })
                    .await
                    .unwrap_or(false);
                }
                true
            }
            None => true,
        }
    }
}

/// E1 (promotion, XO HIGH): a DeleteBucket's hold on its bucket, from its gate ([`delete_bucket_gate`]) until CP-019's
/// DeleteBucket transaction has ended. While it lives no PUT of the bucket takes an early place ([`BenchAck::admit`]
/// answers `None`, so the PUT takes the normal path and is answered only after its own publication): no PUT can be
/// answered in the window between the gate's pending check and the DeleteBucket's commit.
#[derive(Debug)]
pub(crate) struct DeleteFence {
    ack: Arc<BenchAck>,
    bucket: BucketId,
}

impl Drop for DeleteFence {
    fn drop(&mut self) {
        let mut s = self.ack.lock();
        let gone = s.deleting.get_mut(&self.bucket).is_some_and(|n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
        if gone {
            s.deleting.remove(&self.bucket);
        }
    }
}

/// G2 (SEAM-05 OD-IO-05 option 2) for option (A): a bucket policy change is answered only once every background
/// publication of `bucket` answered before this call has finished. Such a PUT was answered under the old policy, and
/// its publication transaction starts after its answer, so CP-019's writer drain (`drain_writers_before`, which waits
/// only for transactions started before the policy commit) cannot see it. The caller runs this after the policy
/// commit and that drain, under the same deadline. No background publications (`None`) waits for nothing.
///
/// # Errors
/// `MD_DEADLINE` with effect `committed` when one is still pending at `deadline`: the change is committed and in
/// effect, but not answered as drained (never a false "drained").
pub(crate) async fn policy_drain(
    ack: Option<&BenchAck>,
    bucket: BucketId,
    deadline: nv_stx_errors::Deadline,
) -> Result<(), NvStxError> {
    let Some(ack) = ack else {
        return Ok(());
    };
    let bound = deadline.remaining(Instant::now()).unwrap_or(Duration::ZERO);
    if ack.wait_bucket_async(bucket, bound).await {
        return Ok(());
    }
    tracing::warn!(
        pending = ack.pending(bucket),
        "exec: a bucket policy change committed, but PUTs answered under the old policy are still publishing at its deadline"
    );
    Err(NvStxError::builder(nv_stx_errors::md::MD_DEADLINE)
        .effect(Effect::Committed)
        .build())
}

/// S6.25 slice 1 (the [`versioned_buckets`] rule, XO MAJOR 15 November 2026): the exec server's gate in front of a
/// PutBucketVersioning, run BEFORE its commit. A one-sync PUT answered while the bucket was unversioned may still be
/// publishing in the background; if the change committed first, a later PUT of the key could publish before it, and the
/// late publication (or its crash replay) would be called Superseded and dropped, losing an acknowledged version that S3
/// versioning keeps as noncurrent. So, in this order:
/// - before the start's crash replay finished (`replayed` false), refused as unavailable (retryable
///   `MD_AUTHORITY_UNAVAILABLE`): the replay may still hold answered PUTs of the bucket that are not in the window yet;
/// - the bucket's PUTs take two-sync from now on ([`BenchAck::two_sync_bucket`]), so no new early answer starts; this
///   holds even when the change is then refused (slower, never unsafe), and the next start keeps it from the record;
/// - every background publication of the bucket answered before this call must finish within `deadline`.
///
/// S6.24 slice 2: a pass returns the change's [`VersioningChange`], taken in the same step as the two-sync above and
/// held until the commit outcome is known; only [`VersioningChange::lift`] after a committed change to Enabled ends
/// the two-sync before the next start. Dropping it (a refusal, an error or an unknown outcome) keeps the bucket
/// two-sync. No background publications (`None`) passes at once, with no change to hold.
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` before the replay finished; `MD_DEADLINE` with effect `none` when a publication of the
/// bucket is still pending at `deadline`: nothing was committed, and the client retries.
pub(crate) async fn versioning_drain(
    ack: Option<&Arc<BenchAck>>,
    replayed: bool,
    bucket: BucketId,
    deadline: nv_stx_errors::Deadline,
) -> Result<Option<VersioningChange>, NvStxError> {
    let Some(ack) = ack else {
        return Ok(None);
    };
    if !replayed {
        return Err(
            NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE)
                .effect(Effect::None)
                .build(),
        );
    }
    let change = VersioningChange::begin(ack, bucket);
    let bound = deadline.remaining(Instant::now()).unwrap_or(Duration::ZERO);
    if ack.wait_bucket_async(bucket, bound).await {
        return Ok(Some(change));
    }
    tracing::warn!(
        pending = ack.pending(bucket),
        "exec: a bucket versioning change refused uncommitted: one-sync PUTs answered before it are still publishing at \
         its deadline"
    );
    Err(NvStxError::builder(nv_stx_errors::md::MD_DEADLINE)
        .effect(Effect::None)
        .build())
}

/// S6.24 slice 2: one PutBucketVersioning's hold on its bucket, from [`versioning_drain`] (which takes it in the same
/// step as the bucket's two-sync) until its commit outcome is known. Dropped (any refusal, error or unknown outcome),
/// it only releases the hold: the bucket stays two-sync until the next start reads its record.
#[derive(Debug)]
pub(crate) struct VersioningChange {
    ack: Arc<BenchAck>,
    bucket: BucketId,
    /// The bucket's change epoch right after this change began ([`State::versioning_changes`]).
    epoch: u64,
    released: bool,
}

impl VersioningChange {
    fn begin(ack: &Arc<BenchAck>, bucket: BucketId) -> Self {
        let mut s = ack.lock();
        let e = s.versioning_changes.entry(bucket).or_insert((0, 0));
        e.0 = e.0.saturating_add(1);
        e.1 = e.1.wrapping_add(1);
        let epoch = e.1;
        // under the same lock: no lift can run between this change's start and its two-sync
        let fresh = s.two_sync_buckets.insert(bucket);
        drop(s);
        if fresh {
            tracing::info!(
                "OPTION (A): a bucket's PUTs take two-sync (versioned; automatic, no operator action)"
            );
        }
        Self {
            ack: Arc::clone(ack),
            bucket,
            epoch,
            released: false,
        }
    }

    fn release(&mut self, s: &mut State) {
        if core::mem::replace(&mut self.released, true) {
            return;
        }
        if let Some(e) = s.versioning_changes.get_mut(&self.bucket) {
            e.0 = e.0.saturating_sub(1);
            e.1 = e.1.wrapping_add(1);
            if e.0 == 0 {
                s.versioning_changes.remove(&self.bucket);
            }
        }
    }

    /// S6.24 slice 2 (XO V2, 19 November 2026): the change committed `to` with a KNOWN outcome (CP-019 answered `Ok`).
    /// The bucket's PUTs leave two-sync, versioned at their `T` by the permit view's read, only when all hold:
    /// - `to` is Enabled and this build answers an Enabled bucket's PUTs one-sync ([`enabled_one_sync`]); Suspended
    ///   stays two-sync;
    /// - the start was single-holder ([`OneSyncFallback::apply`]) and no membership change has demoted it since
    ///   ([`BenchAck::demote_lifted`], the writer lease's one-sync off or draining): another node could change the
    ///   versioning while this one holds an answered version;
    /// - no other versioning change of the bucket overlapped this one (the epoch did not move): an overlapping
    ///   Enabled -> Suspended may have committed after this change, and the lift never undoes its two-sync.
    ///
    /// A lifted bucket's Completes still take two-sync ([`BenchAck::puts_only_bucket`]: a one-sync Complete names no
    /// version). Returns whether it lifted. The hold is released either way. An explicit step after the commit returned
    /// (SEAM-05 owner, V2 (1)): never run from a `Drop`, so a handler cancelled between its commit and this call leaves
    /// the bucket two-sync. A PUT that takes its place after this reads the bucket's versioning at its `T`.
    pub(crate) fn lift(mut self, to: nv_stx_metadata::records::policy_state::Versioning) -> bool {
        let ack = Arc::clone(&self.ack);
        let mut s = ack.lock();
        let alone = s
            .versioning_changes
            .get(&self.bucket)
            .is_some_and(|(n, epoch)| *n == 1 && *epoch == self.epoch);
        // single holder as the START read it (never a run-time guess); a later membership change only demotes
        let enabled = enabled_one_sync(to as i32);
        let single = ack.single_holder.load(Ordering::Acquire);
        let draining = ack.draining();
        let lift = alone && enabled && single && !draining;
        // the reason named from the same reads the decision uses (nv-stx3, SEAM-11 co-owner)
        let reason = if lift {
            "single-holder start, this change's own known commit to Enabled"
        } else if !enabled {
            "not Enabled (or this build keeps Enabled two-sync)"
        } else if !alone {
            "another versioning change of the bucket overlapped"
        } else if draining {
            "drain: this node is draining"
        } else {
            "not the start's single holder (or demoted by a membership change)"
        };
        if lift {
            s.two_sync_buckets.remove(&self.bucket);
            s.puts_only.insert(self.bucket);
        }
        self.release(&mut s);
        drop(s);
        if lift {
            tracing::info!(
                reason,
                "S6.24: a bucket changed to Enabled keeps one-sync for its PUTs (versioned at their T); its Completes take \
                 two-sync"
            );
        } else {
            tracing::info!(
                reason,
                alone,
                to = to as i32,
                "S6.24: a committed versioning change leaves its bucket's PUTs on two-sync until the next start"
            );
        }
        lift
    }
}

impl Drop for VersioningChange {
    fn drop(&mut self) {
        let ack = Arc::clone(&self.ack);
        let mut s = ack.lock();
        self.release(&mut s);
    }
}

/// S6.24 V4 (found by nv-stx5): the exec server's gates in front of a PutBucketVersioning, in order. First the
/// cross-node barrier a DeleteBucket takes (q90 Q3, [`cross_node_barrier`], run here before `rt` is entered, as it
/// waits on this thread): while another node may still hold answered one-sync PUTs of the bucket, the change is
/// refused as unavailable before anything is drained or committed, so no ack another member holds is superseded and
/// dropped under the new versioning. Then [`versioning_drain`] on `rt`. With no background publications (`ack` `None`)
/// both pass. Answers [`versioning_drain`]'s hold on the bucket (S6.24 slice 2).
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` (effect `none`, retryable, as DeleteBucket's) when the barrier refuses; otherwise
/// [`versioning_drain`]'s.
pub(crate) fn versioning_gates(
    rt: &tokio::runtime::Handle,
    ack: Option<&Arc<BenchAck>>,
    replayed: bool,
    scope: &nv_stx_types::NamespaceScope,
    bucket: BucketId,
    deadline: nv_stx_errors::Deadline,
) -> Result<Option<VersioningChange>, NvStxError> {
    if let Some(a) = ack
        && !cross_node_barrier(a, scope, bucket)
    {
        tracing::warn!(
            "exec: a bucket versioning change refused uncommitted (retryable): another node's answered one-sync PUTs \
             of the bucket are not yet published past it"
        );
        return Err(
            NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE)
                .effect(Effect::None)
                .build(),
        );
    }
    rt.block_on(versioning_drain(ack, replayed, bucket, deadline))
}

/// E1 (promotion, XO HIGH): the exec server's gate in front of a DeleteBucket. CP-019's emptiness probe reads published
/// heads only, so a bucket whose objects are all answered but not yet published would look empty and become `Deleting`;
/// their publications would then be refused (the bucket no longer `Active`), the process would stop, and the next
/// start's replay could mint no context for them (a non-`Active` bucket has none): the answered PUTs lost. So:
/// - before the start's crash replay finished (`replayed` false), every DeleteBucket is refused as unavailable
///   (retryable `MD_AUTHORITY_UNAVAILABLE`), as META reads are: the replay may still have answered PUTs of the bucket to
///   publish, which CP-019 cannot see yet. This holds whatever `object_meta_one_sync` says now (the replay runs at every
///   start);
/// - while any background publication of the bucket is pending in this process, it is refused `MD_BUCKET_NOT_EMPTY`
///   (409 BucketNotEmpty): an answered PUT is pending, so the bucket holds an object (an unversioned bucket's pending
///   PUT is current or superseded by a later write of its key, and a DELETE waits on the read barrier), which is the
///   answer CP-019 gives once it is published;
/// - otherwise it passes with a [`DeleteFence`] held until the DeleteBucket ends (`None` with no background
///   publications at all).
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` before the replay finished; `MD_BUCKET_NOT_EMPTY` while a publication of the bucket is
/// pending.
pub(crate) fn delete_bucket_gate(
    ack: Option<&Arc<BenchAck>>,
    replayed: bool,
    bucket: BucketId,
) -> Result<Option<DeleteFence>, NvStxError> {
    use nv_stx_errors::md;
    if !replayed {
        return Err(NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build());
    }
    let Some(ack) = ack else {
        return Ok(None);
    };
    let mut s = ack.lock();
    if s.buckets.get(&bucket).is_some_and(|q| !q.is_empty()) {
        return Err(NvStxError::builder(md::MD_BUCKET_NOT_EMPTY).build());
    }
    let n = s.deleting.entry(bucket).or_insert(0);
    *n = n.saturating_add(1);
    drop(s);
    Ok(Some(DeleteFence {
        ack: Arc::clone(ack),
        bucket,
    }))
}

/// E3b-2 HIGH fix (option (b), SEAM-05 owner nv-stx, 9 November 2026): a key writer's hold on `(bucket, key)`, from
/// [`fence_key_writer`] until the writer's commit has ended (committed, refused, failed or panicked: it is a Drop
/// guard). While it lives no PUT of the key takes an early place ([`BenchAck::admit`] answers `None`, so such a PUT
/// takes the normal path and fences the key itself), and the writer's commit time is issued through it
/// ([`Self::issue`]), under the state lock that also issues a one-sync PUT's ([`BenchAck::issue`]).
#[derive(Debug)]
pub(crate) struct KeyWriterFence {
    ack: Arc<BenchAck>,
    key: KeyRef,
    /// S6.21 gap 3e: its wait passed, so it is counted in [`State::granted`] until it drops.
    granted: bool,
}

/// Where a key writer's commit time comes from: the caller says so, because a raw TSO stamp and a wall-clock time are
/// issued differently (SEAM-05 owner ruling (b)).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CommitAt {
    /// A PD TSO (option (A) configured): the raw [`super::route_put::tso_ns`] stamp, never lifted; the commit clock
    /// only observes it.
    Tso(u64),
    /// The bed's wall clock in ns (option (A) off): `COMMIT_CLOCK.issue`, the only path that still lifts.
    Wall(i64),
}

/// SEAM-05 owner ruling (b), item 3: [`KeyWriterFence::issue`] refused a commit time that is not strictly later than
/// the key's highest answered stamp. Reachable only through a bug (see [`KeyWriterFence::issue`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct KeyWriterTimeRefused {
    /// The writer's commit time.
    pub(crate) at: i64,
    /// The key's highest answered stamp.
    pub(crate) answered: i64,
}

impl KeyWriterTimeRefused {
    /// The refusal as the writer's internal error (`ERR_INTERNAL`: nothing written), logged once at ERROR.
    pub(crate) fn into_error(self) -> NvStxError {
        tracing::error!(
            at = self.at,
            answered = self.answered,
            "storage: a key writer's commit time is not later than the key's answered stamp; the write is refused \
             (a bug: PD's TSO is strictly increasing and the fence's TSO is read after the grant)"
        );
        NvStxError::builder(nv_stx_errors::err::ERR_INTERNAL).build()
    }
}

impl KeyWriterFence {
    /// The writer's commit time from `at`, decided under the state lock, so no one-sync PUT of the key takes a time
    /// after it while the fence lives. The caller reads the TSO (an RPC) before, outside the lock.
    /// - [`CommitAt::Tso`]: the raw stamp `tso_ns(ts)`, observed by `COMMIT_CLOCK`, never lifted (SEAM-05 owner ruling
    ///   (b) over main's A2, q85);
    /// - [`CommitAt::Wall`]: `COMMIT_CLOCK.issue(wall)` (option (A) off), as `route_put::committed_at_ns`.
    ///
    /// # Errors
    /// SEAM-05 INV-IO-45 (fail closed): the time is not strictly later than the key's highest answered stamp
    /// ([`BenchAck::issue`]). This is reachable only through a bug: every answered PUT of the key issued its stamp from a
    /// TSO read before this fence was granted (a place asked for after the mark is refused, and one taken before it is
    /// waited for), the writer reads its TSO after the grant, and PD's TSO is strictly increasing. Refused rather than
    /// lifted, because a lifted stamp is no longer PD's order on other nodes.
    pub(crate) fn issue(&self, at: CommitAt) -> Result<i64, KeyWriterTimeRefused> {
        let s = self.ack.lock();
        let at = match at {
            CommitAt::Tso(ts) => super::route_put::ordered_at_ns(ts),
            CommitAt::Wall(wall) => super::route_put::COMMIT_CLOCK.issue(wall),
        };
        // SEAM-05 INV-IO-45: a fenced writer is strictly later than every answered PUT of its key, or it is refused
        match s.answered.get(&self.key) {
            Some(&answered) if at <= answered => Err(KeyWriterTimeRefused { at, answered }),
            _ => Ok(at),
        }
    }
}

impl Drop for KeyWriterFence {
    fn drop(&mut self) {
        let mut s = self.ack.lock();
        let gone = s.writers.get_mut(&self.key).is_some_and(|n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
        if gone {
            s.writers.remove(&self.key);
        }
        if self.granted {
            release_count(&mut s.granted, &self.key);
        }
        drop(s);
        // S6.21 gap 3e: a conditional PUT waiting for the key's granted writers wakes
        self.ack.changed.notify_all();
    }
}

/// One count of `key` released in `counts`, the entry removed at zero.
fn release_count(counts: &mut HashMap<KeyRef, usize>, key: &KeyRef) {
    let gone = counts.get_mut(key).is_some_and(|n| {
        *n = n.saturating_sub(1);
        *n == 0
    });
    if gone {
        counts.remove(key);
    }
}

/// S6.21 gap 3e (SEAM-05 owner conditions 2 and 3a): a conditional PUT's hold on `(bucket, key)` while it decides, from
/// [`fence_conditional`] until it drops (after the PUT's early place and commit time were taken, or it gave up).
/// While it lives no PUT of the key takes an early place except through it ([`BenchAck::admit_fenced`]), and no other
/// key writer's wait passes ([`State::deciding`]); it was granted only after the key's earlier places settled and no
/// other granted key writer was left, so the view the PUT reads under it holds every write of the key ordered before
/// it, and every later writer of the key waits for the place it takes.
#[derive(Debug)]
pub(crate) struct ConditionalFence {
    ack: Arc<BenchAck>,
    key: KeyRef,
}

impl Drop for ConditionalFence {
    fn drop(&mut self) {
        let mut s = self.ack.lock();
        s.deciding.remove(&self.key);
        release_count(&mut s.writers, &self.key);
        drop(s);
        self.ack.changed.notify_all();
    }
}

/// S6.21 gap 3e: the key writer's fence for a conditional (`If-None-Match: *`) PUT that would be answered one-sync, in
/// order:
/// 1. under the state lock, once no other conditional PUT of the key is deciding, the key is marked deciding and as a
///    key writer (from now on no early place is taken for it except through the returned fence, and no other key
///    writer's wait passes, [`fence_writer`]);
/// 2. the PUT waits until every place the key holds has settled (pending answered writes count as the head: once
///    published they are in the view it reads next) and every key writer granted before step 1 has ended its commit.
///
/// Then the PUT takes its early place through the fence ([`BenchPut::start_fenced`]), reads its permit view, decides
/// (`PutExec::permit_early_with`: only a key with no head row is answered one-sync) and issues its commit time; the
/// caller drops the fence after that. Every later writer of the key (PUT, DELETE, Complete, a writer-lock change, a
/// derived output) fences and waits for the place to settle. Both waits together take at most `min(READ_BARRIER, the
/// request's remaining deadline)`.
///
/// `None`: the wait ran out (the PUT takes the two-sync path, which fences again); every mark was cleared.
pub(crate) fn fence_conditional(
    ack: &Arc<BenchAck>,
    bucket: BucketId,
    key: &[u8],
    deadline: nv_stx_errors::Deadline,
) -> Option<ConditionalFence> {
    let bound = deadline
        .remaining(Instant::now())
        .map_or(Duration::ZERO, |left| left.min(READ_BARRIER));
    let until = Instant::now().checked_add(bound);
    let k: KeyRef = (bucket, key.to_vec());
    let claimed = ack.wait_claim(
        bound,
        |s| !s.deciding.contains(&k),
        |s| {
            s.deciding.insert(k.clone());
            let n = s.writers.entry(k.clone()).or_insert(0);
            *n = n.saturating_add(1);
        },
    );
    if !claimed {
        return None;
    }
    // from here the Drop guard clears both marks on every exit, the timeout below included
    let fence = ConditionalFence {
        ack: Arc::clone(ack),
        key: k,
    };
    let left = until.map_or(Duration::ZERO, |u| {
        u.saturating_duration_since(Instant::now())
    });
    // SEAM-05 INV-IO-45: decided only after every earlier place of the key settled and every earlier key writer ended
    if ack.wait_until(left, |s| {
        !s.keys.contains_key(&fence.key) && !s.granted.contains_key(&fence.key)
    }) {
        return Some(fence);
    }
    tracing::warn!(
        bound_ms = bound.as_millis(),
        "S6.21 gap 3e: a conditional PUT waited out the key's earlier writes; it takes the two-sync path"
    );
    None
}

/// E3b-2 HIGH fix (option (b)): the one gate every writer of an object key calls before it takes a commit time.
///
/// Why: an answered one-sync PUT A is published in the background under the head-age guard
/// (`HeadOlderThan(T_A)`, [`publish_settled`]). A writer C of the same key that takes a later commit time T_C and
/// commits first would make A's publication find a newer head: A superseded after its 200, never audited (SEAM-18
/// INV-TEL-02) and its carried `AuditRef` Pending for ever. So, in order:
/// 1. the key is marked under the state lock: from now on a PUT of it takes no early place (it takes the normal path
///    and calls this gate itself), so the wait below never starves under a hot key (never "wait until the queue is
///    empty" while new places keep arriving);
/// 2. the writer waits until every place the key already holds has settled (its publication committed, superseded or
///    given up), at most `min(READ_BARRIER, the request's remaining deadline)`;
/// 3. only then does the writer take its commit time, through the returned fence ([`KeyWriterFence::issue`]); the
///    mark lives until the fence is dropped, after the writer's commit ended.
///
/// E3b-2 HIGH-2 fix: a one-sync PUT takes its place before its permit view and its commit time after it
/// ([`BenchAck::admit`], then [`BenchAck::issue`]). A place registered before the mark stays in the key's queue until
/// its publication finished, which is after its issue, so step 2 waits for that issue too and T_A < T_C (PD's strictly
/// increasing TSO, both raw; a T_C that is not later is refused, [`KeyWriterFence::issue`]); a place asked for after
/// the mark is refused. No place exists between a view read and its issue that this
/// gate cannot see.
///
/// Callers today: the normal-path PUT (`route_put::bench_permit`), CompleteMultipartUpload (`ExecHost`'s Complete
/// arm) and, S6.25 slice 1, every writer-lock transaction of the key (`serve::fenced_lock_txn`: acquire, heartbeat and
/// release, the only writers of its WriterLock `0x12` record; it takes no commit time, so never calls
/// [`KeyWriterFence::issue`]). Every future key writer that takes a commit time must call it too: a DELETE once S6.23 gives it one (its
/// `Deleted{order_ts}` tombstone; DELETE takes none today, so it is out of this race), a CopyObject destination, a
/// WP-D2-05 derived-output publication, and a restore promotion.
///
/// Scope: this storage node. The marks, places and commit clock this gate orders are this process's; with more than
/// one storage node (q90, [`cluster_window`]) the other nodes' answered PUTs are ordered by [`cross_node_barrier`],
/// which callers run after this fence (a writer-lock change also checks the other nodes' window rows inside its
/// transaction, S6.25 slice 2b: `super::writer_lock::lock_change`). The start's crash replay runs before anything is
/// served ([`replay_write_gate`]), so no writer races it.
///
/// `Ok(None)` with no `ack` (no early answers: nothing to order against).
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` (retryable 503, effect none: nothing was written) when the key's places did not settle
/// within the bound; the mark is cleared then.
pub(crate) fn fence_key_writer(
    ack: Option<&Arc<BenchAck>>,
    bucket: BucketId,
    key: &[u8],
    deadline: nv_stx_errors::Deadline,
) -> Result<Option<KeyWriterFence>, NvStxError> {
    fence_writer(ack, bucket, key, deadline, false)
}

/// S6.24 slice 3 (XO MAJOR ruling on #3253): [`fence_key_writer`] for a writer-lock transaction of the key
/// (`serve::fenced_lock_txn`: acquire, heartbeat, release, break). It also passes while one of the key's pending
/// answered PUTs is one [`settle_in_order`] is retrying after a writer lock refused it ([`State::parked`]): that retry waits on
/// the lock, so the holder's heartbeat or release must not wait on the retry (a heartbeat refused for its whole bound
/// could let the lock be orphaned). A lock change takes no commit time, and the parked publication is re-checked
/// against the lock in its own transaction, so nothing publishes out of order.
///
/// # Errors
/// As [`fence_key_writer`].
pub(crate) fn fence_lock_op(
    ack: Option<&Arc<BenchAck>>,
    bucket: BucketId,
    key: &[u8],
    deadline: nv_stx_errors::Deadline,
) -> Result<Option<KeyWriterFence>, NvStxError> {
    fence_writer(ack, bucket, key, deadline, true)
}

fn fence_writer(
    ack: Option<&Arc<BenchAck>>,
    bucket: BucketId,
    key: &[u8],
    deadline: nv_stx_errors::Deadline,
    lock_op: bool,
) -> Result<Option<KeyWriterFence>, NvStxError> {
    let Some(ack) = ack else {
        return Ok(None);
    };
    let bound = deadline
        .remaining(Instant::now())
        .map_or(Duration::ZERO, |left| left.min(READ_BARRIER));
    let k: KeyRef = (bucket, key.to_vec());
    {
        let mut s = ack.lock();
        let n = s.writers.entry(k.clone()).or_insert(0);
        *n = n.saturating_add(1);
    }
    // from here the Drop guard clears the mark on every exit, the timeout below included
    let mut fence = KeyWriterFence {
        ack: Arc::clone(ack),
        key: k,
        granted: false,
    };
    // SEAM-05 INV-IO-45: the writer's commit time is taken only after every answered PUT of the key settled
    // SEAM-05 INV-IO-45: S6.21 gap 3e (owner condition 3a), and never while a conditional PUT of the key is deciding:
    // it passes only after that PUT's place was taken (then waited for, above) or the PUT gave up; a writer that passes
    // is counted granted until its commit ended, so a conditional PUT never decides beside it. A lock operation passing
    // a parked retry passes a deciding PUT too: that PUT cannot decide before the parked place settles, and then waits
    // for this granted writer
    let key = fence.key.clone();
    if ack.wait_claim(
        bound,
        |s| {
            let parked = lock_op && s.parked.contains_key(&key);
            (!s.keys.contains_key(&key) || parked) && (!s.deciding.contains(&key) || parked)
        },
        |s| {
            let n = s.granted.entry(key.clone()).or_insert(0);
            *n = n.saturating_add(1);
        },
    ) {
        fence.granted = true;
        return Ok(Some(fence));
    }
    tracing::warn!(
        bound_ms = bound.as_millis(),
        "OPTION (A): a key writer waited out the key's answered publications; refused as unavailable (retryable)"
    );
    Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build())
}

/// Residual (b) (option (A) promotion, XO HIGH): the exec server's gate in front of every Dispatch that writes. Exec
/// sessions are accepted from READY, before the start's crash replay has run (`ExecHost::hosted`), and only the GET and
/// PUT/UploadPart arms need the data path the replay opens. A write served before the replay ended would act on heads
/// the replay has not published yet (a DELETE then undone by it) and take a commit time the replay's scan has not
/// seeded (a Complete then replaced by the replay's older answered PUT under a stepped-back clock). So until the replay
/// ended (`replayed`, set by `hosted` whatever `object_meta_one_sync` says), every kind but a GET is refused with the
/// retryable `MD_AUTHORITY_UNAVAILABLE`, as the META reads and DeleteBucket are: PUT, UploadPart, Complete, Create and
/// Abort upload, DELETE, bucket ops, CreateTenantPrincipal, the identity-mapping operations (their get and list too)
/// and the folder-security operations (their get too; no CopyObject target exists: `exec.proto` reserves it). A
/// GET is not held here: its arm refuses without the data path, which is set only after the replay.
///
/// # Errors
/// `MD_AUTHORITY_UNAVAILABLE` for a write kind (or no target) before the replay ended.
pub(crate) fn replay_write_gate(
    target: Option<&px::target_identity::Kind>,
    replayed: bool,
) -> Result<(), NvStxError> {
    use px::target_identity::Kind;
    if replayed || matches!(target, Some(Kind::Read(_))) {
        return Ok(());
    }
    Err(NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build())
}

/// What one C2 META call reads objects of, for its read barrier (S6.25, q77).
#[derive(Clone, PartialEq, Eq)]
pub(crate) enum MetaRead {
    /// `ResolveRead` (GET, HEAD): one key.
    Key(KeyRef),
    /// `ListObjects`: the keys under `prefix` after `start_after`, which is empty when the request carries a
    /// continuation token (the token, not `start_after`, decides where its page starts).
    Listing {
        bucket: BucketId,
        prefix: Vec<u8>,
        start_after: Vec<u8>,
    },
    /// `ListUploads`, `ListParts`: the bucket.
    Bucket(BucketId),
}

impl core::fmt::Debug for MetaRead {
    // SEAM-02 INV-DM-34: keys and prefixes are customer data; only their lengths are rendered
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            MetaRead::Key((b, k)) => write!(f, "Key({b:?}, {} B)", k.len()),
            MetaRead::Listing {
                bucket,
                prefix,
                start_after,
            } => write!(
                f,
                "Listing({bucket:?}, prefix {} B, start_after {} B)",
                prefix.len(),
                start_after.len()
            ),
            MetaRead::Bucket(b) => write!(f, "Bucket({b:?})"),
        }
    }
}

impl MetaRead {
    /// The bucket it reads (q90's cross-node barrier holds on it, [`BenchAck::meta_barrier`]).
    pub(crate) fn bucket(&self) -> BucketId {
        match self {
            MetaRead::Key((b, _)) | MetaRead::Bucket(b) => *b,
            MetaRead::Listing { bucket, .. } => *bucket,
        }
    }

    /// Whether a pending publication of `key` can change what it answers.
    pub(crate) fn covers(&self, key: &KeyRef) -> bool {
        match self {
            MetaRead::Key(k) => k == key,
            MetaRead::Listing {
                bucket,
                prefix,
                start_after,
            } => {
                key.0 == *bucket
                    && key.1.starts_with(prefix)
                    && key.1.as_slice() > start_after.as_slice()
            }
            MetaRead::Bucket(b) => key.0 == *b,
        }
    }
}

/// What a C2 META call reads objects of: `ResolveRead`, `ListObjects`, `ListUploads` and `ListParts`.
pub(crate) fn meta_read(method: u16, body: &[u8]) -> Option<MetaRead> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    use nv_stx_metadata::lb_adapter::wire;
    match method {
        m::RESOLVE_READ => wire::decode_resolve_read(body)
            .ok()
            .map(|r| MetaRead::Key((r.bucket, r.key))),
        m::LIST_OBJECTS => wire::decode_list_objects(body)
            .ok()
            .map(|r| MetaRead::Listing {
                bucket: r.bucket,
                prefix: r.prefix,
                // a continuation token wins over start-after (SEAM-07 §3.13; CP-019 `lb_adapter_list`), and the
                // client chooses both: with one, the page may resume anywhere under the prefix (S6.25 review HIGH-1)
                start_after: if r.continuation.is_some() {
                    Vec::new()
                } else {
                    r.start_after
                },
            }),
        m::LIST_UPLOADS => wire::decode_list_uploads(body)
            .ok()
            .map(|r| MetaRead::Bucket(r.bucket)),
        m::LIST_PARTS => wire::decode_list_parts(body)
            .ok()
            .map(|r| MetaRead::Bucket(r.bucket)),
        _ => None,
    }
}

/// The bucket a C2 META call reads objects of ([`meta_read`]).
#[cfg(test)]
pub(crate) fn meta_bucket(method: u16, body: &[u8]) -> Option<BucketId> {
    meta_read(method, body).map(|r| r.bucket())
}

/// q90 Q3: the namespace a bucket-scoped META read names (its verified context's scope), for the cross-node barrier.
pub(crate) fn meta_scope(method: u16, body: &[u8]) -> Option<nv_stx_types::NamespaceScope> {
    use nv_stx_cp_019_tikv_metadata::lb_adapter::method as m;
    use nv_stx_metadata::lb_adapter::wire;
    match method {
        m::RESOLVE_READ => wire::decode_resolve_read(body).ok().map(|r| r.ctx.scope),
        m::LIST_OBJECTS => wire::decode_list_objects(body).ok().map(|r| r.ctx.scope),
        m::LIST_UPLOADS => wire::decode_list_uploads(body).ok().map(|r| r.ctx.scope),
        m::LIST_PARTS => wire::decode_list_parts(body).ok().map(|r| r.ctx.scope),
        _ => None,
    }
}

/// q90 Q3: the cross-node half of a barrier on this node: `true` when no other node's window holds `bucket` past the
/// request's arrival, or when there is no window (a single-holder product start, which keeps none: no call). SEAM-05
/// S6.29-P4d: `false` with no window on a node that requires one ([`BenchAck::require_window`], a multi-holder product
/// node behind [`product_read_gate`]): fail closed, refused by the caller as for a barrier that ran out.
pub(crate) fn cross_node_barrier(
    ack: &BenchAck,
    scope: &nv_stx_types::NamespaceScope,
    bucket: BucketId,
) -> bool {
    cross_node_barrier_within(ack, scope, bucket, READ_BARRIER)
}

/// [`cross_node_barrier`] bounded by `bound` (at most [`READ_BARRIER`]): S6.25 slice 2b's lock change spends one bound,
/// `min(READ_BARRIER, its deadline)`, over all its barrier rounds.
pub(crate) fn cross_node_barrier_within(
    ack: &BenchAck,
    scope: &nv_stx_types::NamespaceScope,
    bucket: BucketId,
    bound: Duration,
) -> bool {
    // S6.29-P4d: a multi-holder product node that should keep a window and has none never passes. SKEW-STALE-READ
    // (pilot review HIGH-1): a windowless product node's peer gate: while another member may hold one-sync acks no
    // window lists (or this node's membership is not judged), every Dispatch barrier refuses (a read, a DELETE, a
    // Complete, a conditional PUT, a DeleteBucket, a lock change), retryable as the bed's window's; q162 C: only for a
    // bucket another member lists while the gate is Listed. Either alone refuses (XO ruling 19 Nov: the stricter of the
    // two)
    if ack.windowless_refuses() || !ack.peers_clear_for(bucket) {
        return false;
    }
    ack.window
        .get()
        .is_none_or(|w| w.hold_for(scope, bucket, bound.min(READ_BARRIER), &std::thread::sleep))
}

/// q79 C10 (XO must-fix (1)): whether every member that can hold a one-sync ack advertises CP-017's cross-node barrier
/// in a fresh NodeWindow row of `scope` ([`super::node_window::NodeWindows::holders_advertise`]). S6.23 M3 (design rev 2
/// §3 M3, M8 condition 3): the threshold is the ack-capable member count of the ClusterMembership record, from the
/// snapshot the `writer-lease` thread caches (advisory use only; [`super::writer_lease::WriterLease::ack_members`]),
/// never `holders[]`. `false` without a window of this node's own, or without a lease or a readable record (fail
/// closed: two-sync). S6.29-P4c: a multi-holder product start's rows advertise the barrier too (every start installs
/// it); its Complete still takes two-sync until `product_cluster_one_sync_ready` (`complete_sync::complete_window`).
pub(crate) fn holders_advertise_barrier(
    ack: &BenchAck,
    scope: &nv_stx_types::NamespaceScope,
) -> bool {
    #[cfg(feature = "bed-config-source")]
    {
        let Some(members) = ack.lease.get().and_then(|l| l.ack_members()) else {
            return false;
        };
        ack.window
            .get()
            .is_some_and(|w| w.holders_advertise(scope, members))
    }
    #[cfg(not(feature = "bed-config-source"))]
    {
        let _ = (ack, scope);
        false
    }
}

/// S6.25 slice 2b, S6.23 M3: the nodes a writer-lock change drains across, `(this node, every other node with a row in
/// `rows`)`, from the namespace's NodeWindow rows read now, never the bed's static `holders[]`. `own` is this node's
/// service identity, never its window: a node with no window of its own (two-sync at its start, or one-sync off) still
/// drains the others, whose answered one-sync PUTs it cannot see (pilot review HIGH-1). A row whose node bytes are not
/// a node ID is skipped here; the transaction's fresh scan still refuses on its listing.
pub(crate) fn lock_window(
    own: nv_stx_types::id::NodeId,
    rows: &[nv_stx_metadata::records::node_window::NodeWindow],
) -> (nv_stx_types::id::NodeId, Vec<nv_stx_types::id::NodeId>) {
    let others = rows
        .iter()
        .filter_map(|r| <[u8; 16]>::try_from(r.node.as_slice()).ok())
        .filter_map(|b| nv_stx_types::id::NodeId::from_bytes(b).ok())
        .filter(|n| *n != own)
        .collect();
    (own, others)
}

/// q90 Q3 (XO ruling on review M2): the nodes whose window rows a DeleteBucket fences in its own transaction, the bed's
/// `holders` but this one; `None` without a window (one node, or two-sync), where nothing is fenced.
///
/// S6.23 M3: this static list is NOT the guard against a node outside `holders[]`. CP-019's `delete_bucket_fenced` also
/// locks the bucket record and scans every NodeWindow row of the namespace fresh (J1b, `bucket_admin::scan_windows`),
/// which refuses on a joiner's listing; this list only adds locked reads of the rows it names.
#[cfg(feature = "bed-config-source")]
pub(crate) fn fence_nodes(
    ack: &BenchAck,
    holders: Vec<nv_stx_types::id::NodeId>,
) -> Option<Vec<nv_stx_types::id::NodeId>> {
    let me = ack.window.get()?.node();
    Some(holders.into_iter().filter(|n| *n != me).collect())
}

/// S6.29-P4b: whether this start's cross-node fences (DeleteBucket, a writer-lock change) run as a multi-holder product
/// node's: a product start (`bed` false) on a multi-holder catalog (`multi_holder`, `node_window::product_multi_holder`:
/// the decision `node_window::starts_product_window` makes). Those fences read the other nodes' NodeWindow rows and
/// point-read the ClusterMembership `0x22` record inside the change's own CP-019 transaction (CP-019
/// `delete_bucket_member_fenced`, object-io `WindowGuard::membership`). S6.29-P4c (P4b review M3): never gated on this
/// node's own window, so a multi-holder node that keeps none (one-sync off, a failed window start, no node identity)
/// still fences; with no node identity the change is refused retryably (fail closed). `false` for a bed (its own
/// fences, unchanged) and for a lone product node: its DeleteBucket and lock changes take no fence and make no
/// NodeWindow or `0x22` call.
pub(crate) fn product_fences(multi_holder: bool, bed: bool) -> bool {
    !bed && multi_holder
}

/// The exec server's read barrier for one Dispatch: a GET, DELETE or Complete of a key waits for that key's background
/// publications answered before it arrived ([`READ_BARRIER`]; E4: never for the whole bucket, and never for PUTs
/// answered after it); `false` when the bound ran out (refused as unavailable). Other kinds do not wait. Called before
/// the Dispatch reads its view, so the snapshot it reads at is taken after the publications.
pub(crate) fn read_barrier(
    ack: &BenchAck,
    target: Option<&px::target_identity::Kind>,
    bucket: Option<BucketId>,
    scope: &nv_stx_types::NamespaceScope,
) -> bool {
    use px::target_identity::Kind;
    // E4: a key's reads and writes wait for that key's earlier answered PUTs only, never for the bucket to drain
    let key = match target {
        Some(Kind::Read(t)) => &t.key,
        Some(Kind::Delete(t)) => &t.key,
        Some(Kind::Complete(t)) => &t.key,
        _ => return true,
    };
    match bucket {
        // q90 Q3: then the cross-node half (a DELETE commits only after the writer's mark passed its arrival)
        Some(b) => ack.wait_key(b, key, READ_BARRIER) && cross_node_barrier(ack, scope, b),
        None => true,
    }
}

/// The background publication of an early-answered PUT: the request `PutExec::publish_prepared` would publish.
#[derive(Debug)]
pub(crate) struct Job {
    pub(crate) ctx: Arc<RequestContext>,
    pub(crate) put: PutRequest,
    pub(crate) verdict: PermitVerdict,
    pub(crate) ready: PutReady,
    pub(crate) commit_id: CommitId,
    pub(crate) manifest_id: ManifestId,
    pub(crate) etag: Vec<u8>,
    pub(crate) committed_at_ns: i64,
    /// S6.23 A2: `committed_at_ns` is a raw TSO stamp of this process (a live early answer); `false` for a replayed
    /// carrier, whose stamp may predate A2 (lifted), so its head reads pre-TSO and the key's next PUT takes two-sync.
    pub(crate) tso_ordered: bool,
    pub(crate) placement_generation: u64,
    /// SEAM-21 slice 2: the W1 decision (an in-process admission, or none) its publication carries to E8.
    pub(crate) quota: Option<QuotaCommit>,
    /// R6: the bytes the PUT holds in its bucket's pending total, released when the job is dropped.
    pub(crate) hold: Option<QuotaHold>,
    pub(crate) audit_event_id: AuditEventId,
    pub(crate) outbox_event_id: OutboxEventId,
    pub(crate) handoff_event_id: OutboxEventId,
    /// q79 C4: a chained body's chunk identities (minted at admit, named by its link records and its v6 carrier):
    /// published chunked and answered (CP-017 retires its chunks only under its `Abandoned` marker), never in a group.
    /// Empty for every other job.
    pub(crate) chunks: Vec<ChunkIds>,
    /// q79 C4: the `gc.handoff` event ID of a chained body's first chunk transaction (`Some` exactly when `chunks` is
    /// not empty).
    pub(crate) staged_event_id: Option<OutboxEventId>,
    /// q87 MP1: `Some` for an early-answered UploadPart, whose publication is the order-ruled part commit
    /// (`multipart::commit_part_ordered`), never a version.
    pub(crate) part: Option<JobPart>,
    /// q87 MP2b: `Some` for an early-answered CompleteMultipartUpload, whose publication is the order-ruled
    /// `multipart::complete_upload_ordered` over its pinned root page (never `put`'s version, never a part).
    pub(crate) complete: Option<JobComplete>,
    /// S6.24 slice 1: the versioning a live early-answered PUT was answered under, decided at its `T` by the bound
    /// provider on the bucket's state in its permit view (`put::version_policy().on_publish`). `None` for a job not
    /// decided at an ack (a part, a Complete, a replayed carrier: slice 3 carries it on the record).
    pub(crate) disposition: Option<PublishDisposition>,
}

impl Job {
    /// S6.24 slice 1: the job was answered under a versioned disposition (anything but the unversioned row), so a
    /// newer head never makes it superseded: S3 versioning keeps it as a version ([`publish_answered`]).
    pub(crate) fn versioned(&self) -> bool {
        self.disposition.is_some_and(|d| d != UNVERSIONED_PUBLISH)
    }

    /// S6.21 gap 3e: the job is a conditional PUT's (`If-None-Match: *`, decided absent at its answer, or a replayed
    /// carrier recording `ExpectAbsent`): it publishes under that condition too ([`answered_guard`]).
    pub(crate) fn conditional(&self) -> bool {
        matches!(
            self.put.conditional,
            nv_stx_object_io::pipeline::engine::PutCondition::IfNoneMatchAny
        )
    }
}

/// q87 MP2b: the Complete a [`Job`] publishes. `Job.put` names its key and token-bound generation, `Job.manifest_id`
/// its assembly manifest, `Job.etag` the multipart ETag and `Job.committed_at_ns` its order stamp `T_c`.
#[derive(Clone, Debug)]
pub(crate) struct JobComplete {
    pub(crate) upload_id: UploadId,
    /// The ASSEMBLY root page pinned before the answer (the carrier record's payload).
    pub(crate) root_page: Vec<u8>,
    /// The assembled object's length.
    pub(crate) logical_length: u64,
    /// q79 C8a (nv-stx's SEAM-05 ruling (iii)): this process's hold of the answered, unpublished Complete, taken before
    /// its plan pinned the parts and released when the job is dropped (published, given up or failed): CP-017's kind 7
    /// and kind 8 for the upload wait meanwhile, since the pinned ASSEMBLY is not in metadata until the publication.
    /// `None` for a replayed Complete (the replay publishes or quarantines it before the reclaimer starts).
    pub(crate) pending: Option<Arc<nv_stx_object_io::pipeline::reclaim::CompleteHold>>,
}

/// q87 MP1: the part a [`Job`] commits.
#[derive(Clone, Debug)]
pub(crate) struct JobPart {
    pub(crate) upload_id: UploadId,
    pub(crate) part_number: u16,
    /// `PartTarget.checksum_alg` (0 = none).
    pub(crate) checksum_alg: u32,
    /// The checksum value the lb matched, kept with the part for the Complete.
    pub(crate) checksum: Option<Vec<u8>>,
}

/// q87 MP1: early-answered parts whose publication found their upload closed (aborted or completed first): committed
/// as their marker alone, never visible (`PartFate::Orphaned`; `nvstx_multipart_orphaned_parts_total` when SEAM-18
/// registers it). Process-wide, logged with the counts.
pub(crate) static ORPHANED_PARTS: AtomicU64 = AtomicU64::new(0);

/// S6.24 V3 (c) (SEAM-05 owner, 19 November 2026): this process's answered versioned PUTs kept unpublished after their
/// live publication met a newer version ([`versioned_kept_alarm`], the per-`BenchAck` count
/// `answered_versioned_kept` mirrored), each holding its namespace off the replay floor for the process.
pub(crate) static ANSWERED_VERSIONED_KEPT: AtomicU64 = AtomicU64::new(0);
/// S6.24 V3 (c): the versioned carriers this process's start replay kept unpublished (`Replayed::kept_versioned`,
/// summed over its namespaces), each holding its namespace's replay floor.
pub(crate) static REPLAY_KEPT_VERSIONED: AtomicU64 = AtomicU64::new(0);

/// S6.24 V3 (c): the `STATUS=` part that shows the operator a replay floor held by a kept version: empty while nothing
/// is kept, else `; answered_versioned_kept=<n> replay_kept_versioned=<m> replay_floor=held` (counts only, never a key;
/// display text, it never changes readiness). The fault kit asserts it absent (both counts 0).
pub(crate) fn kept_floor_status() -> String {
    kept_floor_part(
        ANSWERED_VERSIONED_KEPT.load(Ordering::Relaxed),
        REPLAY_KEPT_VERSIONED.load(Ordering::Relaxed),
    )
}

/// S6.24 slice 2: the membership pass's demotion hook for `ack` (`membership::Join::demote`): a weak reference,
/// so the pass never keeps the `BenchAck` alive.
pub(crate) fn demote_hook(ack: &Arc<BenchAck>) -> super::membership::DemoteHook {
    let weak = Arc::downgrade(ack);
    Arc::new(move |why: &str| {
        if let Some(a) = weak.upgrade() {
            a.demote_lifted(why);
        }
    })
}

/// [`kept_floor_status`]'s text for `live` and `replay` (pure).
pub(crate) fn kept_floor_part(live: u64, replay: u64) -> String {
    if live == 0 && replay == 0 {
        return String::new();
    }
    format!("; answered_versioned_kept={live} replay_kept_versioned={replay} replay_floor=held")
}

/// The publication port as a background thread drives it: blocking on the runtime `rt`.
pub(crate) trait BgPublish: Send + Sync {
    /// [`Publish::publish`], run to its end on `rt`.
    ///
    /// # Errors
    /// The publication's.
    fn publish_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PublishRequest<'_>,
    ) -> Result<PublishOutcome, NvStxError>;

    /// [`Publish::reconcile`], run to its end on `rt`.
    ///
    /// # Errors
    /// The marker read's.
    fn reconcile_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError>;

    /// q79 C4: [`Publish::reconcile_chunked`], run to its end on `rt`.
    ///
    /// # Errors
    /// The reconcile's.
    fn reconcile_chunked_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: &AnsweredChunks,
    ) -> Result<Reconciled, NvStxError>;

    /// Option (A): [`Publish::marker`], run to its end on `rt`.
    ///
    /// # Errors
    /// The marker read's.
    fn marker_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>;

    /// q87 MP1: [`Publish::commit_part_ordered`], run to its end on `rt`.
    ///
    /// # Errors
    /// The part commit's.
    fn commit_part_ordered_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PartCommitRequest<'_>,
    ) -> Result<(PartOutcome, PartFate), NvStxError>;

    /// q87 MP2b: [`Publish::complete_upload_ordered`], run to its end on `rt`.
    ///
    /// # Errors
    /// The ordered Complete's.
    fn complete_upload_ordered_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &OrderedComplete<'_>,
    ) -> Result<(CompleteFate, bool), NvStxError>;

    /// Option (A): [`Publish::publish_until`], run to its end on `rt`.
    ///
    /// # Errors
    /// The publication's.
    #[cfg(feature = "data-path")]
    fn publish_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PublishRequest<'_>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<PublishOutcome, NvStxError>;

    /// S6.28 L1: [`Publish::publish_group_until`], run to its end on `rt`.
    #[cfg(feature = "data-path")]
    fn publish_group_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        reqs: &[PublishRequest<'_>],
        deadline: nv_stx_errors::Deadline,
    ) -> nv_stx_object_io::pipeline::publication::GroupOutcome;

    /// Option (A): [`Publish::marker_until`], run to its end on `rt`.
    ///
    /// # Errors
    /// The marker read's.
    #[cfg(feature = "data-path")]
    fn marker_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>;

    /// S6.21 gap 3f(i) A: [`Publish::index_fresh`], run to its end on `rt` (best effort: answers how many entries it
    /// wrote).
    fn index_fresh_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        fresh: &[(
            nv_stx_types::id::RecordId,
            nv_stx_object_io::pipeline::dedup::Fingerprint,
        )],
    ) -> usize;
}

impl<P: Publish + Send + Sync> BgPublish for P {
    fn commit_part_ordered_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PartCommitRequest<'_>,
    ) -> Result<(PartOutcome, PartFate), NvStxError> {
        rt.block_on(self.commit_part_ordered(req))
    }

    fn complete_upload_ordered_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &OrderedComplete<'_>,
    ) -> Result<(CompleteFate, bool), NvStxError> {
        rt.block_on(self.complete_upload_ordered(req))
    }

    fn publish_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PublishRequest<'_>,
    ) -> Result<PublishOutcome, NvStxError> {
        rt.block_on(self.publish(req))
    }

    fn reconcile_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        rt.block_on(self.reconcile(ctx, put, commit_id))
    }

    fn reconcile_chunked_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        chunks: &AnsweredChunks,
    ) -> Result<Reconciled, NvStxError> {
        rt.block_on(self.reconcile_chunked(ctx, put, commit_id, chunks))
    }

    fn marker_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        rt.block_on(self.marker(ctx, put, commit_id))
    }

    #[cfg(feature = "data-path")]
    fn publish_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        req: &PublishRequest<'_>,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<PublishOutcome, NvStxError> {
        rt.block_on(self.publish_until(req, deadline))
    }

    #[cfg(feature = "data-path")]
    fn publish_group_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        reqs: &[PublishRequest<'_>],
        deadline: nv_stx_errors::Deadline,
    ) -> nv_stx_object_io::pipeline::publication::GroupOutcome {
        rt.block_on(self.publish_group_until(reqs, deadline))
    }

    #[cfg(feature = "data-path")]
    fn marker_until_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
        deadline: nv_stx_errors::Deadline,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        rt.block_on(self.marker_until(ctx, put, commit_id, deadline))
    }

    fn index_fresh_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        fresh: &[(
            nv_stx_types::id::RecordId,
            nv_stx_object_io::pipeline::dedup::Fingerprint,
        )],
    ) -> usize {
        rt.block_on(self.index_fresh(ctx, fresh))
    }
}

/// Option (A): how long [`publish_settled`] retries before a failure that retrying cannot fix is given up (a TiKV
/// leader election or a PD blip is a few seconds). A transient failure (a lost quorum, an ambiguous commit) is never
/// given up: past this budget it is retried without end, with one WARN (S6.22, XO ruling of 9 November 2026 under q79
/// and q82: storage never exits on a long quorum loss; no new write is acked meanwhile, and it resumes by itself).
pub(crate) const SETTLE_BUDGET: Duration = Duration::from_secs(20);

/// Option (A): the pause before [`publish_settled`]'s `attempt`-th try (from 1): 100 ms doubling to 2 s.
pub(crate) fn settle_pause(attempt: u32) -> Duration {
    Duration::from_millis(
        100u64
            .saturating_mul(1u64 << attempt.saturating_sub(1).min(5))
            .min(2_000),
    )
}

/// Option (A): the pause before the start replay's `attempt`-th retry (from 1): 1 s doubling to 30 s.
pub(crate) fn start_replay_pause(attempt: u32) -> Duration {
    Duration::from_secs(
        1u64.saturating_mul(1u64 << attempt.saturating_sub(1).min(5))
            .min(30),
    )
}

/// Option (A): how many consecutive start-replay attempts one record must fail permanently before it is quarantined.
pub(crate) const POISON_ATTEMPTS: u32 = 3;

/// Option (A), S6.22 slice A (review MED-1; A2: no margin): records the start's TSO `ts` on the commit clock (its
/// `latest`, the replay floor's bound) and answers it, the lock sweeps' bound too. Order stamps are raw TSOs
/// (`route_put::ordered_at_ns`), so no seed lifts them: every TSO-stamped head is below a later TSO, and a head without
/// a TSO stamp takes two-sync at its next PUT (the permit view reads its stamp source at `T`). No TSO is a failed start attempt
/// naming no record ([`replay_until_done`] retries it, writes stay at 503): with the skew guard retired, a start never
/// serves a write with an unseeded clock, which could stamp an acked overwrite below an existing head.
///
/// # Errors
/// The timestamp read's error, naming no record.
pub(crate) fn seed_commit_clock(
    ts: Result<u64, NvStxError>,
) -> Result<u64, super::bench_replay::ReplayFailure> {
    let ts = ts.inspect_err(|e| {
        tracing::warn!(
            code = %e.code(),
            "BENCH REPLAY: no TSO at start; the commit clock is not seeded, nothing is served yet (retried)"
        );
    })?;
    super::route_put::COMMIT_CLOCK.observe(super::route_put::tso_ns(ts));
    Ok(ts)
}

/// Option (A), S6.22 (XO, review M3 raised to HIGH): runs the start's crash replay until one attempt succeeds and
/// answers its value; never gives up. Each failure logs one ERROR with its code and attempt, then waits
/// `pause(attempt)`.
///
/// Until it returns, the data path is not served: every write is refused with the retryable
/// `MD_AUTHORITY_UNAVAILABLE` (`replay_write_gate`, a 503 as during a quorum loss), and META reads refuse too. A storage
/// that reported READY therefore never sits with a replay given up: a TiKV or PD blip at start only delays the data
/// path.
///
/// The retry is split (XO follow-up to review M3: one poison record must never hold a node's writes for ever). Each
/// attempt runs with the set of records quarantined so far. A failure that names one record (`ReplayFailure::record`:
/// intrinsic to that record, an allow-list, XO HIGH on 35393c40c) on [`POISON_ATTEMPTS`] consecutive attempts
/// quarantines that record: the next attempt,
/// run at once, reports it and never publishes it, its bytes stay on the pool, its segment stays off the replay floor
/// (so every later start reports it again), and the replay goes on. Any other failure (transient, or a fault of the
/// node, the namespace or the store, such as an RNG failure or a guard refusal) keeps the backoff and resets the count,
/// so it never quarantines a record: writes stay at 503 until it clears.
pub(crate) fn replay_until_done<T>(
    mut attempt: impl FnMut(
        &super::bench_replay::Quarantine,
    ) -> Result<T, super::bench_replay::ReplayFailure>,
    pause: impl Fn(u32) -> Duration,
) -> T {
    let mut quarantine = super::bench_replay::Quarantine::new();
    let mut streak: Option<(super::bench_replay::RecordAt, u32)> = None;
    let mut n = 0u32;
    loop {
        match attempt(&quarantine) {
            Ok(v) => {
                if n > 0 {
                    tracing::info!(
                        failed_attempts = n,
                        quarantined = quarantine.len(),
                        "BENCH REPLAY: the crash replay finished after a retry; the data path is served now"
                    );
                }
                return v;
            }
            Err(f) => {
                n = n.saturating_add(1);
                streak = match (f.record, streak) {
                    (Some(at), Some((prev, k))) if prev == at => Some((at, k.saturating_add(1))),
                    (Some(at), _) => Some((at, 1)),
                    (None, _) => None,
                };
                if let Some((at, k)) = streak
                    && k >= POISON_ATTEMPTS
                {
                    quarantine.insert(at, f.error.code());
                    streak = None;
                    tracing::error!(
                        code = %f.error.code(),
                        segment = %at.0.iter().map(|b| format!("{b:02x}")).collect::<String>(),
                        offset = at.1,
                        attempts = k,
                        "BENCH REPLAY: a record refused permanently on consecutive start attempts is quarantined: \
                         never published, its bytes kept, its segment off the replay floor; the replay goes on"
                    );
                    continue;
                }
                let wait = pause(n);
                tracing::error!(
                    code = %f.error.code(),
                    attempt = n,
                    retry_in_ms = wait.as_millis(),
                    "BENCH REPLAY: the crash replay failed; no write or META read is served until it succeeds \
                     (writes answer a retryable 503); retrying"
                );
                std::thread::sleep(wait);
            }
        }
    }
}

/// Whether `e` is a failure retrying can fix (a lost quorum, an unavailable authority, an ambiguous commit): it is
/// retried without end by [`publish_settled`].
///
/// The broker's own MVCC lease is also transient here, though its codes are `after_change`: after a long quorum loss
/// the coordinator fences the lapsed lease (`MD_LEASE_FENCED`, or `MD_SNAPSHOT_TOO_OLD` for a snapshot taken under
/// it), and the broker's renewal thread re-registers it by itself within one renewal period. No operator change is
/// needed, so a recovered quorum never ends the publication (XO: storage never exits on a long quorum loss).
pub(crate) fn transient(e: &NvStxError) -> bool {
    use nv_stx_errors::{RetryClass, md};
    matches!(
        e.retry(),
        RetryClass::Backoff | RetryClass::Reconcile | RetryClass::Reselect
    ) || e.code() == md::MD_LEASE_FENCED
        || e.code() == md::MD_SNAPSHOT_TOO_OLD
}

/// Option (A): publishes `job` until its own commit is settled, never withdrawing it, and only over an older
/// head (the head-age guard, `PutCondition::HeadOlderThan(committed_at_ns)`: a newer current version means this answer
/// was superseded, which is `Ok`). An answered PUT's durable
/// OBJECT_META is its authority, so a failed or ambiguous commit is not abandoned (as [`publish_job`]'s reconcile
/// would, by CAS on an absent marker): the marker is only read, never CASed or withdrawn; a `Committed` one settles it,
/// an absent one is published again (the marker is written expected absent, so at most one commit lands), with a
/// growing pause between ([`settle_pause`]); a failed marker read is retried the same way. A [`transient`] failure is
/// retried without end (one WARN once [`SETTLE_BUDGET`] has passed, one INFO when it then settles), so a long quorum
/// loss stalls the publication and the process stays up; any other failure ends it once the budget has passed. S6.25
/// note 1: a writer lock's refusal is never retried; over an absent marker it is an ERROR alarm and the job is dropped
/// for this process (`Ok`, the marker still absent; the next start's replay retries it: S6.23, the live arm keeps the
/// namespace's segments off the replay floor, [`publish_answered`]).
/// Each attempt runs within a fresh deadline under the PUT's kernel-minted scope (`Publish::publish_until`): the
/// PUT's own deadline is spent once a stall outlasts it, and the store refuses a transaction past it.
///
/// # Errors
/// The last publication or marker-read error once [`SETTLE_BUDGET`] has passed while the marker stays absent and that
/// error is not [`transient`] (the next start's replay publishes it); `IO_INTEGRITY_FAILURE` for an `Abandoned` marker
/// (withdrawn elsewhere: the commit can never land) or an outcome that is not this job's.
pub(crate) fn publish_settled(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
) -> Result<(), NvStxError> {
    publish_settled_with(publisher, rt, job, SETTLE_BUDGET, settle_pause)
}

/// [`publish_settled`] with its budget and pause given (tests shorten both).
///
/// # Errors
/// As [`publish_settled`].
pub(crate) fn publish_settled_with(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: impl Fn(u32) -> Duration,
) -> Result<(), NvStxError> {
    settle_with(publisher, rt, job, budget, pause, true).map(|_| ())
}

/// S6.23 restart replay: [`publish_settled`] for the start's replay, except that a writer lock's refusal over an absent
/// marker (the job dropped, nothing written) answers the lock's code as an error. The replay then counts the answered
/// PUT as left unpublished, never as published, so its segments stay off the replay floor and every later start
/// replays it, as the alarm says (`super::bench_replay`'s publish step). S6.23 (XO design B): answers how it settled,
/// so a superseded write is never counted published.
///
/// # Errors
/// As [`publish_settled`]; the writer lock's code ([`writer_lock_refusal`]) for a refusal over an absent marker.
pub(crate) fn publish_replayed(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
) -> Result<Published, NvStxError> {
    // S6.23 MAJOR-B: a replayed publication resolves its key, so it deletes the key's HeldKeyMarker in its commit
    // (alarm: as main's replay publication, `true`)
    match settle_held(publisher, rt, job, SETTLE_BUDGET, settle_pause, true, true)? {
        Settled::Committed => Ok(Published::Committed),
        Settled::Superseded => Ok(Published::Superseded),
        Settled::Unordered => Ok(Published::Unordered),
        Settled::ConditionRefused => Ok(Published::ConditionRefused),
        Settled::LockRefused(code) => Err(NvStxError::builder(code).build()),
    }
}

/// S6.23 (XO design B): how a replayed publication settled ([`publish_replayed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Published {
    /// This job's own commit landed (or its marker says it did).
    Committed,
    /// A newer version, or a later DELETE's order stamp, won (G3): nothing was written.
    Superseded,
    /// A released node's held write (`PutCondition::HeadOrderedBefore`) met an emptied head with no DELETE order stamp
    /// (an older binary's DELETE): it cannot be ordered against that DELETE, so nothing was written and its record is
    /// kept (`held_unresolved`).
    Unordered,
    /// S6.21 gap 3e: a conditional answered PUT (`If-None-Match: *`, decided absent at its answer) met a current object
    /// version (G3 `IfNoneMatchAnyOlderThan` refused it `IO_SELECTION_MOVED`): the key's head changed between its answer
    /// and its publication, a fence hole. Nothing was written and it is never published; the caller alarms
    /// ([`condition_refused_alarm`]) and gives it up.
    ConditionRefused,
}

/// How [`settle_with`] settled a job.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Settled {
    /// This job's own commit landed (or its marker says it did).
    Committed,
    /// A newer version of the key was current: nothing was written.
    Superseded,
    /// S6.23 (XO design B): [`Published::Unordered`], nothing written (a replayed release-era job only).
    Unordered,
    /// S6.21 gap 3e: [`Published::ConditionRefused`], nothing written (a conditional job only).
    ConditionRefused,
    /// S6.25 slice 1 (note 1, S6.22 v5 §8): a writer lock on the key refused the publication (its code) and the
    /// marker, read only, is absent. The job is dropped for this process: nothing was written (the marker stays absent,
    /// never CASed), the head is untouched, and the next start's replay retries it: S6.23, the live arm keeps its
    /// namespace's segments off the replay floor ([`BenchAck::floor_holds`]), the replay's counts it refused.
    LockRefused(nv_stx_errors::ErrorCode),
}

/// S6.25 slice 1 (note 1): whether `e` is a refusal of the publication's `Guard::NoWriterLock` (SEAM-06 §3.9 rows 9-13,
/// `WriterLock::publish_refusal`'s codes). `LK_LOCK_HELD` and `LK_LOCK_ORPHANED` are `backoff`, so without this an
/// answered PUT under a lock would be retried without end ([`transient`]).
pub(crate) fn writer_lock_refusal(e: &NvStxError) -> bool {
    use nv_stx_errors::lk;
    let c = e.code();
    c == lk::LK_LOCK_HELD
        || c == lk::LK_LOCK_ORPHANED
        || c == lk::LK_LOCK_RECOVERY_BLOCKED
        || c == lk::LK_UNSUPPORTED_RECORD
}

/// S6.23 M6a (review HIGH-2): whether `e` is CP-019's membership fence (`MD_INSTANCE_FENCED`): this process's node was
/// released, so no write of it commits (nothing was written). Never retried here: its record is kept off the replay
/// floor and a later start replays it (refused again until M6b reconciles it); its bucket is not held (the fence keeps
/// it unpublished, and the release let the other nodes go on).
pub(crate) fn member_fenced(e: &NvStxError) -> bool {
    e.code() == nv_stx_errors::md::MD_INSTANCE_FENCED
}

/// S6.24 slice 3 (XO ruling (B), 19 November 2026): how long [`settle_in_order`] retries a versioned answered PUT a
/// writer lock refused, holding its key's turn, before it falls back to keeping it (the existing settle bound).
pub(crate) const VERSIONED_ORDER_BUDGET: Duration = SETTLE_BUDGET;

/// S6.24 slice 3 (XO ruling (B)): [`settle_with`] for the live publication of an answered PUT, never letting a newer
/// version of a versioned bucket's key overtake an older answered one. A versioned job refused by a writer lock
/// ([`Settled::LockRefused`], not the membership fence: nothing of this node commits then) is re-published after a
/// pause until it settles or `budget` is spent. Its caller holds its key's turn throughout ([`BenchAck::wait_turn`];
/// each publication runs on its own thread), so a later job of the same key waits and other keys go on. Once the
/// budget is spent it answers the refusal as today (fail closed: kept off the replay floor for the next start, with
/// the alarm), and the key is released. Every other outcome, and every unversioned job, is [`settle_with`]'s first
/// answer. The start replay never retries (lock changes are refused until it ends): it holds a refused key's later
/// records behind it instead (`bench_replay::replay_one`).
///
/// # Errors
/// As [`settle_with`].
pub(crate) fn settle_in_order(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: fn(u32) -> Duration,
    ack: &BenchAck,
) -> Result<Settled, NvStxError> {
    if !job.versioned() {
        return settle_with(publisher, rt, job, SETTLE_BUDGET, pause, true);
    }
    let started = Instant::now();
    let mut retries = 0u32;
    // the key is parked from its first refusal until this returns (its lock operations pass `fence_lock_op`)
    let mut parked: Option<Parked<'_>> = None;
    loop {
        let settled = settle_with(publisher, rt, job, SETTLE_BUDGET, pause, false)?;
        let Settled::LockRefused(code) = settled else {
            if retries > 0 {
                tracing::info!(
                    retries,
                    waited_ms = started.elapsed().as_millis(),
                    "S6.24 slice 3: a versioned answered PUT a writer lock refused settled in its key's order"
                );
            }
            return Ok(settled);
        };
        // the membership fence is never retried (its own ERROR was logged by the settle)
        if code == nv_stx_errors::md::MD_INSTANCE_FENCED {
            return Ok(settled);
        }
        if started.elapsed() >= budget {
            // SEAM-05 INV-IO-45: the bound is spent; kept as before (fail closed), and its key's later versions go on
            tracing::error!(
                commit_id = ?job.commit_id,
                bucket = ?job.put.bucket,
                generation = ?job.put.generation,
                code = %code,
                audit_kind = "0x00020003",
                committed_at_ns = job.committed_at_ns,
                retries,
                waited_ms = started.elapsed().as_millis(),
                "OPTION (A) INTEGRITY ALARM: a writer lock refused a versioned answered PUT's publication after its \
                 answer through its in-order retry bound; dropped for this process (marker absent and unwritten, head \
                 untouched), its key released to later versions; its namespace's segments are kept off the replay \
                 floor, so the next start's replay retries it"
            );
            return Ok(settled);
        }
        retries = retries.saturating_add(1);
        if parked.is_none() {
            parked = Some(Parked::new(
                ack,
                (job.put.bucket, job.put.key.as_bytes().to_vec()),
            ));
        }
        if retries == 1 {
            tracing::warn!(
                code = %code,
                "S6.24 slice 3: a writer lock refused a versioned answered PUT's publication; retried in its key's \
                 order (later versions of the key wait, other keys go on)"
            );
        }
        std::thread::sleep(pause(retries));
    }
}

/// S6.24 slice 3: one [`State::parked`] count of a key, released on every exit of [`settle_in_order`].
struct Parked<'a> {
    ack: &'a BenchAck,
    key: KeyRef,
}

impl<'a> Parked<'a> {
    fn new(ack: &'a BenchAck, key: KeyRef) -> Self {
        {
            let mut s = ack.lock();
            let n = s.parked.entry(key.clone()).or_insert(0);
            *n = n.saturating_add(1);
        }
        // a lock operation waiting in `fence_lock_op` may pass now
        ack.changed.notify_all();
        Self { ack, key }
    }
}

impl Drop for Parked<'_> {
    fn drop(&mut self) {
        let mut s = self.ack.lock();
        let gone = s.parked.get_mut(&self.key).is_some_and(|n| {
            *n = n.saturating_sub(1);
            *n == 0
        });
        if gone {
            s.parked.remove(&self.key);
        }
    }
}

/// [`publish_settled_with`], answering whether the job committed or was superseded.
fn settle_with(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: impl Fn(u32) -> Duration,
    alarm: bool,
) -> Result<Settled, NvStxError> {
    settle_held(publisher, rt, job, budget, pause, alarm, false)
}

/// [`settle_with`]; `held_marker`: the publication also deletes the key's HeldKeyMarker `0x1D` (S6.23 MAJOR-B, a
/// restart replay's publication: `PublishRequest::held_marker`). S6.21 gap 3f(i) A: a dedup job's fresh records join
/// the FingerprintIndex once it settled [`Settled::Committed`] ([`index_after_commit`]), never before.
fn settle_held(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: impl Fn(u32) -> Duration,
    alarm: bool,
    held_marker: bool,
) -> Result<Settled, NvStxError> {
    let settled = settle_held_once(publisher, rt, job, budget, pause, alarm, held_marker)?;
    if settled == Settled::Committed {
        index_after_commit(publisher, rt, job);
    }
    Ok(settled)
}

/// S6.21 gap 3f(i) A (SEAM-05 owner condition 4: the index runs only after the publication commits, in replay too):
/// called only once `job`'s own commit landed (or its marker says it did). Its fresh records join their fingerprints'
/// FingerprintIndex entries under the job's context (condition 3: the carrier's namespace; the bucket's security
/// domain), best effort as on the synchronous path: a miss costs a future dedup only. Nothing for a job without dedup
/// rows.
fn index_after_commit(publisher: &dyn BgPublish, rt: &tokio::runtime::Handle, job: &Job) {
    if let Some(rows) = job.ready.dedup()
        && !rows.fresh.is_empty()
    {
        let indexed = publisher.index_fresh_on(rt, &job.ctx, &rows.fresh);
        tracing::debug!(
            commit_id = ?job.commit_id,
            fresh = rows.fresh.len(),
            indexed,
            "S6.21 gap 3f(i) A: an answered dedup PUT's fresh records indexed after its commit"
        );
    }
}

/// [`settle_held`]'s publication, without the index step.
fn settle_held_once(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: impl Fn(u32) -> Duration,
    alarm: bool,
    held_marker: bool,
) -> Result<Settled, NvStxError> {
    use nv_stx_object_io::pipeline::engine::PutCondition;
    use nv_stx_object_io::pipeline::reconcile::MarkerState;
    // last writer wins (small-put-parity-replay.md §3): evaluated as G3 on the head the publication locks, so an older
    // answer published late (after a newer PUT of the key committed) never replaces the newer version. S6.23 (XO design
    // B): a released node's held write (the replay sets `HeadOrderedBefore` on a release-era job) is also never
    // published over an emptied head it cannot order (no DELETE stamp), nor over an absent head the md.cleared_at gate
    // does not vouch for (its `absent_after`, kept as the replay set it), nor (S6.23 (b2)) while its bucket's
    // UnstampedDeleteMark is within `mark_window` of the answer
    let absent_after = match job.put.conditional {
        PutCondition::HeadOrderedBefore {
            absent_after,
            mark_window,
            ..
        } => Some((absent_after, mark_window)),
        _ => None,
    };
    let ordered = absent_after.is_some();
    // S6.21 gap 3e: a conditional job publishes under the guard its condition names AND the order guard
    let conditional = job.conditional();
    let guarded = PutRequest {
        conditional: match absent_after {
            Some((absent_after, mark_window)) => PutCondition::HeadOrderedBefore {
                at: job.committed_at_ns,
                absent_after,
                mark_window,
            },
            None => answered_guard(job),
        },
        ..job.put.clone()
    };
    let started = Instant::now();
    let mut attempt = 0u32;
    let mut stalled = false;
    let mut last: NvStxError;
    let settled = |stalled: bool, attempt: u32| {
        if stalled {
            tracing::info!(
                attempt,
                waited_ms = started.elapsed().as_millis(),
                "OPTION (A): a stalled publication of an answered PUT settled; the metadata store is back"
            );
        }
    };
    loop {
        if attempt > 0 {
            std::thread::sleep(pause(attempt));
        }
        attempt = attempt.saturating_add(1);
        // the PUT's own deadline is spent once a stall outlasts it (it has answered): each attempt gets a fresh one (a
        // replayed publication's bound), or the store would refuse every transaction after the outage (MD_DEADLINE)
        let deadline = super::bench_replay::deadline();
        let req = PublishRequest {
            held_marker,
            ..publish_request(job, &guarded)
        };
        // q87 MP2b: a Complete publishes by order over its pinned root; whatever its fate, its marker committed
        if let Some(c) = &job.complete {
            match complete_job(publisher, rt, job, c) {
                Ok(()) => {
                    settled(stalled, attempt);
                    return Ok(Settled::Committed);
                }
                Err(e) => last = e,
            }
        } else if let Some(part) = &job.part {
            match commit_part_job(publisher, rt, job, &req, part) {
                Ok(()) => {
                    settled(stalled, attempt);
                    return Ok(Settled::Committed);
                }
                Err(e) => last = e,
            }
        } else {
            match publisher.publish_until_on(rt, &req, deadline) {
                Ok(o) if o.commit_id == job.commit_id && o.generation == job.put.generation => {
                    settled(stalled, attempt);
                    return Ok(Settled::Committed);
                }
                Ok(_) => return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build()),
                // a newer version of the key is current: this answer was superseded, and nothing was written
                Err(e) if e.code() == io::IO_PRECONDITION_FAILED => {
                    tracing::debug!(
                        "OPTION (A): a late publication found a newer version current; superseded"
                    );
                    settled(stalled, attempt);
                    return Ok(Settled::Superseded);
                }
                // SEAM-05 INV-IO-07: S6.21 gap 3e (owner condition 3), a conditional job's head moved since its answer (a
                // current object version where it was decided absent): a fence hole. Never published, never retried,
                // nothing written; the caller alarms and gives it up
                Err(e) if conditional && e.code() == io::IO_SELECTION_MOVED => {
                    settled(stalled, attempt);
                    return Ok(Settled::ConditionRefused);
                }
                // S6.23 (XO design B): a held write over an emptied head with no DELETE stamp: never published, never
                // retried (the head stays unorderable), the record kept by the replay
                Err(e) if ordered && e.code() == io::IO_SELECTION_MOVED => {
                    settled(stalled, attempt);
                    return Ok(Settled::Unordered);
                }
                // SEAM-06 INV-LK-04: S6.25 note 1 (S6.22 v5 §8), a writer lock refused the publication inside its
                // transaction; every retry would meet the same lock, so it is never retried without end. SEAM-05
                // INV-IO-21: settled by the marker under this CommitId, read only (one transaction that writes nothing).
                // SEAM-05 INV-IO-44: the marker is never CASed or withdrawn here (C1, SEAM-05 owner ruling (c)): an absent
                // one stays absent, so the next start's replay retries the publication (and alarms again if it is refused).
                Err(e) if writer_lock_refusal(&e) => {
                    let absent = |read_failure: Option<&NvStxError>| {
                        // S6.24 slice 3: a versioned job's refusal is retried in order first ([`settle_in_order`]),
                        // which raises this alarm itself once its bound is spent
                        if !alarm {
                            return Ok(Settled::LockRefused(e.code()));
                        }
                        tracing::error!(
                            commit_id = ?job.commit_id,
                            bucket = ?job.put.bucket,
                            generation = ?job.put.generation,
                            code = %e.code(),
                            audit_kind = "0x00020003",
                            committed_at_ns = job.committed_at_ns,
                            marker_read_failure = ?read_failure.map(|r| r.code()),
                            "OPTION (A) INTEGRITY ALARM: a writer lock refused an answered PUT's publication after its \
                             answer; dropped for this process (marker absent and unwritten, head untouched, never \
                             retried here; its namespace's segments are kept off the replay floor (on a cluster node its \
                             bucket stays held in this node's window rows), so the next start's replay retries it)"
                        );
                        Ok(Settled::LockRefused(e.code()))
                    };
                    let mut reads = 0u32;
                    loop {
                        match publisher.marker_on(rt, &job.ctx, &job.put, job.commit_id) {
                            // an earlier attempt of this job landed (the read checks its bucket, key and generation)
                            Ok(MarkerState::Committed) => {
                                settled(stalled, attempt);
                                return Ok(Settled::Committed);
                            }
                            Ok(MarkerState::Absent) => return absent(None),
                            Ok(MarkerState::Abandoned) => {
                                tracing::error!(
                                    commit_id = ?job.commit_id,
                                    bucket = ?job.put.bucket,
                                    generation = ?job.put.generation,
                                    code = %e.code(),
                                    audit_kind = "0x00020003",
                                    committed_at_ns = job.committed_at_ns,
                                    "OPTION (A) INTEGRITY ALARM: integrity breach, an answered PUT's marker is Abandoned (it \
                                     was withdrawn) and a writer lock refused its publication; nothing written"
                                );
                                return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build());
                            }
                            // a marker naming another candidate (the read's own check)
                            Err(r) if r.code() == io::IO_INTEGRITY_FAILURE => return Err(r),
                            // SEAM-05 INV-IO-44: (owner condition on ruling (c)) a failed read is only re-read, never
                            // re-published or CASed, within the settle budget, transient or not; once it is spent the job
                            // ends as an absent marker does (alarm, count, dropped), never an endless hold on the slot
                            Err(r) => {
                                if started.elapsed() >= budget {
                                    return absent(Some(&r));
                                }
                                reads = reads.saturating_add(1);
                                std::thread::sleep(pause(reads));
                            }
                        }
                    }
                }
                Err(e) => last = e,
            }
        }
        // S6.23 M6a (review HIGH-2): this node was released (any arm: publication, part, Complete); nothing was written
        let fenced = member_fenced(&last);
        // SEAM-05 INV-IO-21: settled by the marker under this CommitId, read only
        match publisher.marker_until_on(rt, &job.ctx, &job.put, job.commit_id, deadline) {
            Ok(MarkerState::Committed) => {
                settled(stalled, attempt);
                return Ok(Settled::Committed);
            }
            Ok(MarkerState::Abandoned) => {
                return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build());
            }
            Ok(MarkerState::Absent) => {}
            Err(e) => last = e,
        }
        if fenced {
            use nv_stx_errors::md;
            // never retried, never withdrawn: the record stays on this node's pool, off the replay floor (a later start's
            // replay is refused the same way until M6b reconciles it)
            tracing::error!(
                commit_id = ?job.commit_id,
                bucket = ?job.put.bucket,
                generation = ?job.put.generation,
                code = %md::MD_INSTANCE_FENCED,
                "S6.23 M6a: this node was released; an answered PUT's publication is refused (nothing written, marker \
                 absent, its record kept for M6b)"
            );
            return Ok(Settled::LockRefused(md::MD_INSTANCE_FENCED));
        }
        if started.elapsed() >= budget {
            if !transient(&last) {
                return Err(last);
            }
            // S6.22 (XO, q79/q82): a lost quorum is waited out, never turned into an exit; new writes are refused
            // retryable meanwhile (no TSO, no view, and a full window sends PUTs to the two-sync path, which needs
            // TiKV), reads are served where they can be, and this publication lands when the store is back
            if !stalled {
                stalled = true;
                tracing::warn!(
                    code = %last.code(),
                    attempt,
                    budget_ms = budget.as_millis(),
                    "OPTION (A): an answered PUT's publication is stalled on a transient metadata failure; retrying \
                     until it settles (no exit, no new acks while the store is unavailable)"
                );
            }
        }
    }
}

/// S6.20 E3b-2 (SEAM-05 owner condition C1): proof that the background publication of an early-answered PUT is
/// [`publish_settled`]. Built only by [`BenchAck::settles`] (its field is private to this module); `put::carried_evidence`
/// takes one, so only the never-withdrawing arm (its marker only read, never CASed or withdrawn, a writer lock's
/// refusal included) can reach the carried-ref builder.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Settles(());

/// The one arm an early-answered PUT's publication runs on, for every caller (the background thread and the request's
/// own fallback when that thread is gone): [`publish_settled`] when `ack` [`BenchAck::settles`], else [`publish_job`]
/// (the ceiling, whose reconcile may withdraw its commit). A PUT answered with a T1 carried `AuditRef` held a
/// [`Settles`] token, so its commit is never withdrawn here (C1): its marker is only read, never CASed or withdrawn.
///
/// # Errors
/// The arm's.
pub(crate) fn publish_answered(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    ack: &BenchAck,
) -> Result<(), NvStxError> {
    publish_answered_within(publisher, rt, job, ack, VERSIONED_ORDER_BUDGET)
}

/// [`publish_answered`] with the in-order retry bound given (tests shorten it).
///
/// # Errors
/// As [`publish_answered`].
pub(crate) fn publish_answered_within(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    ack: &BenchAck,
    order_budget: Duration,
) -> Result<(), NvStxError> {
    // SEAM-05 INV-IO-44: an answer carrying a T1 carried ref is never withdrawn (C1): the marker is only read, never CASed
    if ack.settles().is_some() {
        return match settle_in_order(publisher, rt, job, order_budget, settle_pause, ack)? {
            Settled::Committed => Ok(()),
            // SEAM-05 INV-IO-01: S6.24 slice 1 (c), an acked version is never dropped: a versioned job meeting a newer
            // head is kept unpublished for the next start, with an ERROR alarm
            Settled::Superseded if job.versioned() => {
                versioned_kept_alarm(ack, job);
                Ok(())
            }
            Settled::Superseded => {
                superseded_alarm(ack, job);
                Ok(())
            }
            // S6.23 (XO design B): only a replayed release-era job is ordered strictly, never a live one; were one to
            // reach here it is kept as a refused one is (never published over an unorderable DELETE, never dropped)
            // SEAM-05 INV-IO-07: S6.21 gap 3e, a conditional answered PUT whose head moved since its answer: the fence
            // hole alarm; given up as a lock-refused one is (marker absent, never published here, its key's DELETE on
            // this node withdraws it), never published over the head it was not decided against
            Settled::ConditionRefused => {
                condition_refused_alarm(job, "live");
                ack.hold_lock_refused(job);
                Ok(())
            }
            Settled::Unordered => {
                tracing::error!(
                    commit_id = ?job.commit_id,
                    "S6.23: a live answered PUT met an emptied head with no DELETE stamp under the strict guard; kept \
                     unpublished for the next start"
                );
                ack.hold_lock_refused(job);
                Ok(())
            }
            // S6.25 note 1: counted; the ERROR alarm was logged by the settle. Dropped: terminal for this process (no
            // retry, no re-queue), and `Ok` for the same reason as a superseded one (the client has its answer; an
            // `Err` would stop the process). S6.23: the marker stays absent and its namespace's segments stay off the
            // replay floor, so the next start's replay retries it; its bucket stays held in the window rows
            // S6.23 M6a (review HIGH-2): the membership fence's refusal keeps the record, never the bucket
            Settled::LockRefused(code) if code == nv_stx_errors::md::MD_INSTANCE_FENCED => {
                ack.keep_fenced(job);
                ack.answered_publications_lock_refused
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
            Settled::LockRefused(_) => {
                ack.hold_lock_refused(job);
                ack.answered_publications_lock_refused
                    .fetch_add(1, Ordering::Relaxed);
                Ok(())
            }
        };
    }
    publish_job(publisher, rt, job)
}

/// E3b-2 HIGH safety net, live path only (never the crash replay, whose Superseded is its own decision): an answered
/// PUT's publication found a newer version of its key current, so it was superseded after its 200 and its T1 event
/// will never commit (its carried `AuditRef` stays Pending). Every key writer fences the key before it takes a commit
/// time ([`fence_key_writer`]), so this is unreachable; reaching it is an integrity alarm: one ERROR with the code
/// `IO_INTEGRITY_FAILURE` and a count ([`BenchAck::answered_publications_superseded`]). The job is terminal: it is not
/// retried and nothing is withdrawn ([`settle_with`] already returned, and it never CASes the marker). The caller still
/// gets `Ok`: the client has its answer, and an `Err` would be counted as the ceiling's named loss or, under option (A),
/// stop the process.
fn superseded_alarm(ack: &BenchAck, job: &Job) {
    let n = ack
        .answered_publications_superseded
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    tracing::error!(
        code = %io::IO_INTEGRITY_FAILURE,
        bucket = ?job.put.bucket,
        generation = ?job.put.generation,
        committed_at_ns = job.committed_at_ns,
        answered_publications_superseded = n,
        "OPTION (A) INTEGRITY ALARM: an answered PUT's publication was superseded after its answer; its audit event \
         never commits (a key writer took a later commit time without the key fence)"
    );
}

/// S6.24 slice 1 (c): an answered PUT of a versioned bucket whose live publication found a newer version current. Under
/// S3 versioning it must stay readable as a noncurrent version, so it is never dropped: it is kept unpublished for the
/// next start ([`BenchAck::hold_versioned_kept`], its marker absent and never CASed), counted
/// ([`BenchAck::answered_versioned_kept`]) and logged at ERROR naming its bucket, key (in its redacted form, SEAM-18
/// INV-TEL-10) and generation. Unreachable on one node while every key writer fences the key and publications run in
/// stamp order; S6.24 slice 3 (XO ruling (B)) retries a writer lock's refusal of an older version in its key's order
/// ([`settle_in_order`]), so a newer one overtakes it only after that bound is spent (this fail-closed state).
fn versioned_kept_alarm(ack: &BenchAck, job: &Job) {
    ack.hold_versioned_kept(job);
    let n = ack
        .answered_versioned_kept
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    // S6.24 V3 (c): on the STATUS line too ([`kept_floor_status`])
    ANSWERED_VERSIONED_KEPT.fetch_add(1, Ordering::Relaxed);
    tracing::error!(
        code = %io::IO_INTEGRITY_FAILURE,
        bucket = ?job.put.bucket,
        key = %redacted_key(job.put.key.as_bytes()),
        generation = ?job.put.generation,
        commit_id = ?job.commit_id,
        committed_at_ns = job.committed_at_ns,
        answered_versioned_kept = n,
        "S6.24 INTEGRITY ALARM: an answered PUT of a versioned bucket met a newer version at its publication; kept \
         unpublished (marker absent, never dropped), its namespace's segments off the replay floor, so the next start \
         reads it again"
    );
}

/// S6.21 gap 3e: conditional answered PUTs whose publication (live or replayed) found their key's head moved since the
/// answer ([`Settled::ConditionRefused`]), process-wide. Each is a fence hole: on one node every writer of the key fences
/// it or waits for its place, so this stays 0; non-zero is an integrity alarm (logged with the counts).
pub(crate) static CONDITIONAL_PUBLICATIONS_REFUSED: AtomicU64 = AtomicU64::new(0);

/// S6.21 gap 3e (SEAM-05 owner condition 3, the replay guard as backstop): one ERROR naming the job's bucket, key (in
/// its redacted form, SEAM-18 INV-TEL-10), generation and condition, and a count ([`CONDITIONAL_PUBLICATIONS_REFUSED`]).
/// `arm` is `live` or `replay`.
pub(crate) fn condition_refused_alarm(job: &Job, arm: &'static str) {
    let n = CONDITIONAL_PUBLICATIONS_REFUSED
        .fetch_add(1, Ordering::Relaxed)
        .saturating_add(1);
    tracing::error!(
        code = %io::IO_INTEGRITY_FAILURE,
        arm,
        bucket = ?job.put.bucket,
        key = %redacted_key(job.put.key.as_bytes()),
        generation = ?job.put.generation,
        commit_id = ?job.commit_id,
        committed_at_ns = job.committed_at_ns,
        condition = "if-none-match",
        conditional_publications_refused = n,
        "S6.21 3e INTEGRITY ALARM: a conditional PUT answered one-sync found its key's head changed since its answer (a \
         fence hole); not published, given up (marker absent, its key's DELETE withdraws it)"
    );
}

/// S6.21 gap 3e: the guard an answered job's background publication or replay holds on the head it locks: the order
/// guard (`HeadOlderThan(committed_at_ns)`: last writer wins), AND for a conditional job (`If-None-Match: *`, decided
/// absent at its answer) the condition it was decided under (`IfNoneMatchAnyOlderThan`).
pub(crate) fn answered_guard(job: &Job) -> nv_stx_object_io::pipeline::engine::PutCondition {
    use nv_stx_object_io::pipeline::engine::PutCondition;
    if job.conditional() {
        PutCondition::IfNoneMatchAnyOlderThan(job.committed_at_ns)
    } else {
        PutCondition::HeadOlderThan(job.committed_at_ns)
    }
}

/// An object key in the S3-class redacted form a system log may carry (SEAM-18 INV-TEL-10: no key bytes).
pub(crate) fn redacted_key(key: &[u8]) -> String {
    format!("<redacted len={}>", key.len())
}

/// Publishes `job` once, on the calling thread: `Ok` only when this job's commit is the one that committed. An
/// ambiguous outcome is settled by its `CommitId` and never replayed.
///
/// # Errors
/// The publication's error (for an ambiguous one that the marker did not settle as committed, the ambiguity), or
/// `IO_INTEGRITY_FAILURE` for an outcome that is not this job's.
pub(crate) fn publish_job(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
) -> Result<(), NvStxError> {
    publish_job_once(publisher, rt, job)?;
    // S6.21 gap 3f(i) A (condition 4): indexed only once this job's own commit is known
    index_after_commit(publisher, rt, job);
    Ok(())
}

/// [`publish_job`]'s publication, without the index step.
fn publish_job_once(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
) -> Result<(), NvStxError> {
    if let Some(c) = &job.complete {
        return complete_job(publisher, rt, job, c);
    }
    let req = publish_request(job, &job.put);
    if let Some(part) = &job.part {
        return commit_part_job(publisher, rt, job, &req, part);
    }
    match publisher.publish_on(rt, &req) {
        Ok(o) if o.commit_id == job.commit_id && o.generation == job.put.generation => Ok(()),
        Ok(_) => Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build()),
        // SEAM-05 INV-IO-21: an ambiguous background commit is settled by its CommitId through the marker, never replayed
        Err(e) if e.code() == io::IO_COMMIT_AMBIGUOUS || e.effect() == Effect::Unknown => {
            // q79 C4 (C3b condition 2): a chained body's withdrawal hands its chunks to CP-017 in the same transaction
            let settled = if job.chunks.is_empty() {
                publisher.reconcile_on(rt, &job.ctx, &job.put, job.commit_id)
            } else {
                match answered_chunks(job) {
                    Some(c) => {
                        publisher.reconcile_chunked_on(rt, &job.ctx, &job.put, job.commit_id, &c)
                    }
                    None => Err(NvStxError::builder(err::ERR_INTERNAL).build()),
                }
            };
            match settled {
                Ok(Reconciled::Committed {
                    version_commit,
                    generation,
                    ..
                }) if version_commit == job.commit_id && generation == job.put.generation => Ok(()),
                _ => Err(e),
            }
        }
        Err(e) => Err(e),
    }
}

/// q87 MP1: `job`'s part, committed by order once. `Ok` for every fate (stored, superseded by a later part of its number,
/// or orphaned under a closed upload: counted in [`ORPHANED_PARTS`]); the marker committed in each.
///
/// # Errors
/// The part commit's.
fn commit_part_job(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    staged: &PublishRequest<'_>,
    part: &JobPart,
) -> Result<(), NvStxError> {
    // the part is never a version and carries no head-age guard (`HeadOlderThan`): its own request, unguarded
    // q79 C8b: a chained part (more than 16 records) stages its chain's chunks as leaf pages of its one manifest, each
    // under its chunk's commit identity (minted at admit, carried in its CHUNK_LINK); its chunk manifests are unused,
    // and the part request names no chunk
    let leaves: Vec<CommitId> = job.chunks.iter().map(|c| c.commit_id).collect();
    let unguarded = PublishRequest {
        put: &job.put,
        chunks: &[],
        ..staged.clone()
    };
    let req = PartCommitRequest {
        leaves: &leaves,
        staged: &unguarded,
        upload_id: part.upload_id,
        part_number: part.part_number,
        checksum_alg: part.checksum_alg,
        checksum: part.checksum.as_deref(),
    };
    let (_, fate) = publisher.commit_part_ordered_on(rt, &req)?;
    match fate {
        PartFate::Stored => {}
        PartFate::Superseded => {
            tracing::debug!(
                "q87 MP1: an answered part found a later part of its number; superseded"
            );
        }
        PartFate::Orphaned => {
            let n = ORPHANED_PARTS
                .fetch_add(1, Ordering::Relaxed)
                .saturating_add(1);
            tracing::warn!(
                upload_id = %part.upload_id.to_text(),
                part_number = part.part_number,
                orphaned_parts = n,
                "q87 MP1: an answered part published after its upload closed (aborted or completed); an orphan, \
                 never visible, its records left to CP-017"
            );
        }
    }
    Ok(())
}

/// q87 MP2b: the ordered publication of `job`'s Complete `c` (object-io `complete_upload_ordered`, which settles its
/// own ambiguity through its marker). Every fate commits that marker, so each is settled: `Published` (the head),
/// `Superseded` (a later write is current; its completion recorded), `Repeated` (a Complete of the same parts was
/// published first). An override of an Abort in the Complete's lag is counted by object-io.
fn complete_job(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    c: &JobComplete,
) -> Result<(), NvStxError> {
    let req = OrderedComplete {
        ctx: &job.ctx,
        bucket: job.put.bucket,
        key: &job.put.key,
        upload_id: c.upload_id,
        generation: job.put.generation,
        commit_id: job.commit_id,
        manifest_id: job.manifest_id,
        order_ns: job.committed_at_ns,
        placement_generation: job.placement_generation,
        root_page: &c.root_page,
        logical_length: c.logical_length,
        etag: &job.etag,
        handoff_event_id: job.handoff_event_id,
        // the publication port draws the object.committed event's ID when a feed or an index is on (as a PUT's)
        committed_event_id: None,
        // S6.25: the T1 record's IDs are the ones the acked answer's carrier named (a replay re-run settles through the
        // marker as Repeated and writes no second record)
        audit: nv_stx_object_io::pipeline::multipart::CompleteAudit {
            audit_event_id: job.audit_event_id,
            outbox_event_id: job.outbox_event_id,
        },
    };
    let (fate, overrode) = publisher.complete_upload_ordered_on(rt, &req)?;
    tracing::debug!(
        upload_id = %c.upload_id.to_text(),
        fate = ?fate,
        overrode,
        "q87 MP2b: an answered Complete published by order"
    );
    Ok(())
}

/// q79 C4: a chained job's chunks as the writer of its `Abandoned` marker hands them to CP-017, under a kernel-minted
/// event ID; `None` with no receipt or on an entropy failure (never a substitute ID, SEAM-02 INV-DM-24).
fn answered_chunks(job: &Job) -> Option<AnsweredChunks> {
    use nv_stx_kernel::ids::{self, Storage};
    use nv_stx_types::id::OutboxEventKind;
    Some(AnsweredChunks {
        commit: job.commit_id,
        lease: job.ready.receipts().first()?.staging_lease_id,
        chunks: job.chunks.iter().map(|c| c.manifest_id).collect(),
        event_id: ids::mint::<Storage, OutboxEventKind>(&mut super::entropy::OsEntropy::new())
            .ok()?,
        time_ns: job.committed_at_ns,
        part: None,
    })
}

/// The publication request of `job`, for `put` (the job's own, or with the arm's head-age guard).
pub(crate) fn publish_request<'a>(job: &'a Job, put: &'a PutRequest) -> PublishRequest<'a> {
    PublishRequest {
        // S4.3 C2 (R-S43C1-c): an answered PUT is never refused for its lease (`answered` below); the census blocks on
        // it instead while it is pending ([`BenchAck::pending_sealed_under`])
        lease_guard: None,
        ctx: &job.ctx,
        put,
        verdict: &job.verdict,
        commit_id: job.commit_id,
        manifest_id: job.manifest_id,
        receipts: job.ready.receipts(),
        key_refs: job.ready.key_refs(),
        // S6.21 (q79): a small PUT is published inline, its held record being only the commit mark (q79 C4: a chained
        // body is never inline)
        inline: job.ready.inline(),
        // S4.6 slice 2a: the bound provider decides as for a two-sync PUT; a bucket that became versioned since the
        // ack fails closed rather than taking the unversioned row
        versioning: super::put::version_policy(),
        // S4.6 Object Lock slice 2 step 2d (OL2 D1): G11 was decided at the PUT's order stamp, on the permit view that
        // admitted it one-sync with no field 64 (`PutExec::permit_early_with`); never re-judged after the answer
        retention: nv_stx_object_io::pipeline::publication::RetentionJudgement::DecidedAtStamp,
        etag: job.etag.clone(),
        committed_at_ns: job.committed_at_ns,
        tso_ordered: job.tso_ordered,
        placement_generation: job.placement_generation,
        // R6: an in-process admission commits as AdmittedLocal (never refused: the PUT was answered)
        quota: job.quota,
        chunks: &job.chunks,
        audit_event_id: job.audit_event_id,
        outbox_event_id: job.outbox_event_id,
        handoff_event_id: job.handoff_event_id,
        staged_event_id: job.staged_event_id,
        answered: true,
        // the publisher with an object.committed feed names it (`MdPublisher`)
        committed_event_id: None,
        // S6.25 item 1(b): the publisher with metering on names it (`MdPublisher`, which `MdBackground` is)
        metering_event_id: None,
        // the SEAM-14 re-run ran before the answer (`PutExec::permit_early`)
        gate: None,
        // a client PUT, never a derived output (WP-D2-05)
        job: None,
        backup: None,
        // S4.6 slice 3: a PUT presenting a writer-lock token is never eligible (`PutExec::early_eligible`), so an
        // early-answered one holds no lock and publishes under NoWriterLock
        writer: None,
        ec: None,
        // Rob q125: a copied PUT is never answered early (`PutExec::early_eligible`); its copies go with it regardless
        copies: job.ready.copies(),
        release: None,
        // S6.23 MAJOR-B: set by a restart replay's publication only (`publish_replayed`)
        held_marker: false,
        // S6.21 gap 3f(i) A: an all-miss dedup PUT's rows (every record fresh, the carrier's included): its directory
        // entries are fingerprinted and self-pinned in the version transaction (`publish_pins`); `None` for every other
        // job (S4.9 slice 1: no other dedup PUT is answered early)
        dedup: job.ready.dedup(),
    }
}

/// What one early-answered PUT's background publication runs with, besides its [`Job`].
pub(crate) struct BenchPut {
    /// The process's background publications.
    pub(crate) ack: Arc<BenchAck>,
    /// The publication port (in the product `route_put::MdBackground`, the PUT arm's `MdPublisher`, owned).
    pub(crate) publisher: Arc<dyn BgPublish>,
    /// The live staging leases CP-017's sweep respects; `None` holds nothing (tests without a reclaimer).
    pub(crate) live: Option<Arc<Reclaimer>>,
    /// The runtime the publication runs on.
    pub(crate) rt: tokio::runtime::Handle,
    /// E3: the bed failpoints, for `io.w7.after_ack` (`dev-failpoints` builds only).
    #[cfg(feature = "dev-failpoints")]
    pub(crate) failpoints: Arc<super::failpoint::Failpoints>,
}

impl core::fmt::Debug for BenchPut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BenchPut").finish_non_exhaustive()
    }
}

/// A started background publication waiting for its [`Job`], holding the PUT's place. Dropped without one, its thread
/// publishes nothing and the place is released.
#[derive(Debug)]
pub(crate) struct Slot {
    /// The job, with the instant it was handed over (its PUT's answer, S6.23 publication lag) and its place.
    jobs: mpsc::SyncSender<(Instant, Box<Job>, Pending)>,
    /// E3b-2 HIGH fix: the request holds its key's place until the job is handed to the thread, so a dead thread
    /// never lets the place go before the inline fallback has published ([`Unsent`]).
    place: Pending,
}

impl Slot {
    /// E3b-2 HIGH-2 fix: the PUT's commit time from `order_ts`, its permit view's TSO, read after this place was taken
    /// ([`BenchPut::start`]): [`BenchAck::issue`] under the state lock. Only a held place can issue (this slot holds
    /// it until the job is handed over or the slot is dropped, which releases it).
    pub(crate) fn issue(&self, order_ts: u64) -> i64 {
        self.place.ack.issue(&self.place.ticket, order_ts)
    }

    /// q162 C2: [`Ticket::listed_still`], right before the one-sync ack; `false` (counted) sends the write down the full
    /// two-sync path ([`Self::hold`], then [`Unsent::publish_inline`] before the answer).
    pub(crate) fn listed_still(&self) -> bool {
        let still = self.place.ticket.listed_still();
        if !still {
            self.place.ack.unlisted_two_sync();
        }
        still
    }

    /// Hands `job` and the place to its thread.
    ///
    /// # Errors
    /// The job back, its place still held, when the thread is gone (it never is unless it panicked); the caller then
    /// publishes it itself ([`Unsent::publish_inline`]).
    pub(crate) fn send(self, job: Box<Job>) -> Result<(), Unsent> {
        let Self { jobs, place } = self;
        // S4.3 C2 (R-S43C1-b): from its answer on, the census sees the job's sealed records until its ticket finishes
        place.ack.note_sealed(&place.ticket, &job);
        #[cfg(test)]
        let jobs = thread_gone(jobs);
        jobs.send((Instant::now(), job, place))
            .map_err(|mpsc::SendError((_, job, place))| Unsent { job, place })
    }

    /// S6.20 E3b-3: keeps `job` and the place on the request (the thread ends with nothing published), so the caller
    /// publishes it before the answer ([`Unsent::publish_inline`]): the T1 reserve turned Unknown between the place
    /// and the answer, and an Unknown reserve never answers one-sync.
    pub(crate) fn hold(self, job: Box<Job>) -> Unsent {
        self.place.ack.note_sealed(&self.place.ticket, &job);
        Unsent {
            job,
            place: self.place,
        }
    }
}

/// A job its thread could not take, with the PUT's place still held.
#[derive(Debug)]
pub(crate) struct Unsent {
    job: Box<Job>,
    place: Pending,
}

impl Unsent {
    /// The inline fallback: publishes the job on the calling thread as its thread would have (its key's turn first,
    /// then [`publish_answered`]), holding the place until the publication returned, so no key writer
    /// ([`fence_key_writer`]) takes a commit time meanwhile.
    ///
    /// # Errors
    /// [`publish_answered`]'s.
    pub(crate) fn publish_inline(
        self,
        publisher: &dyn BgPublish,
        rt: &tokio::runtime::Handle,
    ) -> Result<(), NvStxError> {
        self.place.ack.wait_turn(&self.place.ticket);
        let out = publish_answered(publisher, rt, &self.job, &self.place.ack);
        // the place is released only now (Pending's Drop)
        drop(self.place);
        out
    }
}

/// Releases a ticket however its holder ends (a panic included), so no barrier waits on a dead publication.
#[derive(Debug)]
struct Pending {
    ack: Arc<BenchAck>,
    ticket: Ticket,
}

impl Drop for Pending {
    fn drop(&mut self) {
        self.ack.finish(&self.ticket);
    }
}

impl BenchPut {
    /// Takes `(bucket, key)`'s next place ([`BenchAck::admit`]) and starts the publication's thread, which holds `lease`
    /// live before this returns, so CP-017 never takes the records as orphans between the request's return and the
    /// commit. E3b-2 HIGH-2 fix: called BEFORE the PUT reads its permit view; the commit time is issued after that read,
    /// from its TSO, through the returned slot ([`Slot::issue`]). `None` (nothing started, nothing counted): no early
    /// place ([`BenchAck::admit`]'s reasons) or no thread; the PUT takes the normal path, and reads no view for the
    /// early one.
    ///
    /// q90 Q2: with this node's window rows set, the bucket is listed in `scope`'s row (a committed write) after the
    /// place is taken and before the caller reads its order TSO; a failed listing releases the place and returns `None`.
    pub(crate) fn start(
        &self,
        scope: &nv_stx_types::NamespaceScope,
        bucket: BucketId,
        key: &[u8],
        lease: StagingLeaseId,
    ) -> Option<Slot> {
        let ticket = self.ack.admit(bucket, key)?;
        self.start_ticket(scope, bucket, ticket, lease)
    }

    /// S6.21 gap 3e: [`Self::start`] for a conditional PUT holding its key's [`ConditionalFence`]: its place is the one
    /// the fence admits ([`BenchAck::admit_fenced`]), taken while the fence lives, before the PUT reads the permit view
    /// it decides on. `None` as [`Self::start`].
    pub(crate) fn start_fenced(
        &self,
        scope: &nv_stx_types::NamespaceScope,
        fence: &ConditionalFence,
        lease: StagingLeaseId,
    ) -> Option<Slot> {
        let ticket = self.ack.admit_fenced(fence)?;
        self.start_ticket(scope, fence.key.0, ticket, lease)
    }

    fn start_ticket(
        &self,
        scope: &nv_stx_types::NamespaceScope,
        bucket: BucketId,
        ticket: Ticket,
        lease: StagingLeaseId,
    ) -> Option<Slot> {
        let place = Pending {
            ack: Arc::clone(&self.ack),
            ticket,
        };
        // q90 Q2: listed before the stamp; the place (taken above) keeps the bucket in every rewrite until it finishes
        if let Some(w) = self.ack.window.get()
            && !w.ensure_listed(scope, bucket, &*self.ack)
        {
            return None;
        }
        let (held_tx, held_rx) = mpsc::sync_channel::<()>(1);
        let (jobs, rx) = mpsc::sync_channel::<(Instant, Box<Job>, Pending)>(1);
        let publisher = Arc::clone(&self.publisher);
        let live = self.live.clone();
        let rt = self.rt.clone();
        // S2.10 b1: the Dispatch's publication parent (on its thread, here), so the commit below records its span line
        let span = super::spans::publish_parent();
        // S6.28 L0: on a reused publisher thread ([`PublisherPool`]), still one thread per publication while it runs
        let spawned = self.ack.pool.run(Box::new(move || {
                // SEAM-05 INV-IO-23: the records stay referenced-in-flight until this publication ends, never orphans
                let _hold = live.as_ref().map(|r| r.live().hold(lease));
                let _ = held_tx.send(());
                // the job is handed over as its PUT is answered (`route_put`), stamped on the sending side, so the lag
                // runs from the answer, never from this thread's wake-up; the place arrives with the job, and a slot
                // dropped without one released it already
                let Ok((answered, job, pending)) = rx.recv() else {
                    return;
                };
                // E5b tail run (bed builds only): an answered PUT, its publication held while the hold file exists
                pending.ack.hold();
                pending.ack.wait_turn(&pending.ticket);
                let job: Arc<Job> = Arc::from(job);
                let (span_start, span_t0) = (
                    span.as_ref().map(|_| super::spans::now_unix_ns()),
                    Instant::now(),
                );
                // S6.28 L1: at the front of its key's queue, the job may publish in a group transaction; given back,
                // it takes the single path below
                let grouped = Grouper::eligible(&pending.ack, &job)
                    && pending.ack.groups.publish(&*publisher, &rt, &job);
                // option (A): an answered PUT's durable OBJECT_META is its authority, so its commit is never
                // withdrawn (an unsettled one is left to the next start's replay); one arm selector (C1)
                let published = if grouped {
                    Ok(())
                } else {
                    publish_answered(&*publisher, &rt, &job, &pending.ack)
                };
                if let (Some(s), Some(start)) = (&span, span_start) {
                    let op = if grouped {
                        "cp019.publish_group"
                    } else if job.part.is_some() {
                        "cp019.commit_part"
                    } else if job.complete.is_some() {
                        "cp019.complete_ordered"
                    } else {
                        "cp019.publish"
                    };
                    let took = u64::try_from(span_t0.elapsed().as_nanos()).unwrap_or(u64::MAX);
                    // S3.7: the committed version, the join to its object.committed deliveries (a part's commit
                    // publishes no version)
                    let version = job.part.is_none().then(|| *job.put.generation.as_bytes());
                    s.record(op, start, took, published.is_ok(), version);
                }
                match published {
                    Ok(()) => {
                        // S6.23 (q81): visible on every node from now on
                        pending.ack.lag.record(answered.elapsed());
                        let n = pending
                            .ack
                            .published
                            .fetch_add(1, Ordering::Relaxed)
                            .saturating_add(1);
                        tracing::debug!("BENCH CEILING: a background publication committed");
                        // review M1: the cumulative counts every 100 publications, so a run reads its early-acked
                        // and fallen-back shares from the last line (a rotated log keeps its tail)
                        if n.is_multiple_of(100) {
                            pending.ack.log_counts();
                        }
                    }
                    // option (A), review H1: an answered PUT whose publication failed in a way retrying cannot fix
                    // is never let go (its read barrier and lease released, its records then orphans): the process
                    // stops as a crash does, and the next start's replay publishes it before anything is served. A
                    // transient failure (a lost quorum) never gets here: publish_settled waits it out (S6.22, q79)
                    Err(e)
                        if pending.ack.object_meta() && e.code() != io::IO_INTEGRITY_FAILURE =>
                    {
                        tracing::error!(
                            bucket = ?job.put.bucket,
                            generation = ?job.put.generation,
                            code = %e.code(),
                            "OPTION (A): an answered PUT's publication failed in a way retrying cannot fix; the \
                             process stops so the start's replay publishes it (fail closed)"
                        );
                        std::process::abort();
                    }
                    Err(e) => {
                        let lost = pending
                            .ack
                            .lost
                            .fetch_add(1, Ordering::Relaxed)
                            .saturating_add(1);
                        tracing::warn!(
                            bucket = ?job.put.bucket,
                            generation = ?job.put.generation,
                            code = %e.code(),
                            lost,
                            "BENCH CEILING: a PUT answered before its publication was not published (the named \
                             not-crash-safe loss)"
                        );
                    }
                }
            }));
        match spawned {
            // the thread holds the lease (or ended); the request holds the place until it hands the job over
            Ok(()) => {
                let _ = held_rx.recv();
                Some(Slot { jobs, place })
            }
            // the place is released here (it took no commit time)
            Err(_) => {
                tracing::warn!(
                    "BENCH CEILING: no background publication thread; the PUT takes the normal path"
                );
                None
            }
        }
    }
}

#[cfg(test)]
mod publisher_pool_tests {
    use super::*;

    /// Runs `n` tasks one after the other on `pool`, each waited for until its thread is idle again (a thread reports
    /// itself idle only after its task returns, so the next `run` must not race that report).
    fn run_waited(pool: &PublisherPool, n: usize) {
        for _ in 0..n {
            let (done, wait) = mpsc::sync_channel::<()>(1);
            assert!(
                pool.run(Box::new(move || {
                    let _ = done.send(());
                }))
                .is_ok()
            );
            wait.recv().unwrap();
            while pool.idle.lock().unwrap().len() < pool.alive.load(Ordering::SeqCst) {
                std::thread::yield_now();
            }
        }
    }

    /// S6.28 L0: publications one after another reuse one thread; none is created per publication.
    #[test]
    fn sequential_publications_reuse_one_thread() {
        let pool = PublisherPool::with_cap(8);
        run_waited(&pool, 50);
        assert_eq!(pool.spawned.load(Ordering::Relaxed), 1);
    }

    /// S6.28 L0: the cap bounds the threads. With `cap` tasks running, one more is refused (handed back unrun: the PUT
    /// takes the normal path), and once they end, `cap` more run on the same threads, none spawned.
    #[test]
    fn the_pool_size_caps_the_thread_count() {
        let cap = 3;
        let pool = PublisherPool::with_cap(cap);
        let (release_tx, release_rx) = mpsc::channel::<()>();
        let release_rx = Arc::new(Mutex::new(release_rx));
        let (started_tx, started_rx) = mpsc::channel::<()>();
        for _ in 0..cap {
            let (rx, started) = (Arc::clone(&release_rx), started_tx.clone());
            assert!(
                pool.run(Box::new(move || {
                    started.send(()).unwrap();
                    let _ = rx.lock().unwrap().recv();
                }))
                .is_ok()
            );
        }
        for _ in 0..cap {
            started_rx.recv().unwrap();
        }
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = Arc::clone(&ran);
        assert!(
            pool.run(Box::new(move || flag.store(true, Ordering::SeqCst)))
                .is_err(),
            "at the cap: refused"
        );
        assert!(!ran.load(Ordering::SeqCst), "a refused task never runs");
        assert_eq!(pool.alive.load(Ordering::SeqCst), cap);
        for _ in 0..cap {
            release_tx.send(()).unwrap();
        }
        // every thread reports itself idle again
        while pool.idle.lock().unwrap().len() < cap {
            std::thread::yield_now();
        }
        run_waited(&pool, cap);
        assert_eq!(
            pool.spawned.load(Ordering::Relaxed),
            cap,
            "no thread beyond the cap"
        );
        assert!(pool.alive.load(Ordering::SeqCst) <= cap);
    }

    /// A task that panics ends its thread only: the thread is counted out and the next task runs on a new one.
    #[test]
    fn a_panicking_publication_frees_its_slot() {
        let pool = PublisherPool::with_cap(1);
        assert!(
            pool.run(Box::new(|| panic!("a publication panicked")))
                .is_ok()
        );
        while pool.alive.load(Ordering::SeqCst) != 0 {
            std::thread::yield_now();
        }
        run_waited(&pool, 1);
        assert_eq!(pool.spawned.load(Ordering::Relaxed), 2);
    }
}
