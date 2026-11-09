//! Early answers with background publication, used by two switches (`PLANS/architecture/proposals/small-put-parity.md`):
//! - Option (A) 1-sync (data path, every `bed-config-source` build; XO, 9 November 2026): the config key
//!   [`crate::config::OBJECT_META_ONE_SYNC_KEY`] ([`object_meta_gate`]). An eligible PUT's data record carries its
//!   OBJECT_META (metadata + commit mark) and is answered after that record's one fdatasync; a crash before its
//!   publication commits is replayed at the next start before anything is served (`super::bench_replay`). Single
//!   storage node and unversioned buckets only: elsewhere PUTs take two-sync automatically ([`single_node_fallback`],
//!   [`versioned_buckets`]; S6.19, never a refused start).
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
//! Order: the publications of one key run in the order their permits took a place, which is never later than their
//! answers (so a PUT answered after another was answered publishes after it); a key's PUT on the normal path waits for
//! the key's earlier places too. Different keys of a bucket publish concurrently; behind the read barrier no reader of
//! this process can tell that from bucket order.
//!
//! Read barrier: the background publications not yet finished, per key and per bucket. A read waits only for those
//! answered before it arrived (E4: steady ingest cannot starve it) of the keys it reads, at most [`READ_BARRIER`], then
//! is refused with the retryable `MD_AUTHORITY_UNAVAILABLE`: a GET, DELETE or Complete on this process's exec server
//! ([`read_barrier`]) and the lb's `ResolveRead` (GET, HEAD) wait for their key only, a `ListObjects` for the keys under
//! its prefix after its `start-after`, and `ListUploads`/`ListParts` for the bucket ([`BenchAck::meta_barrier`], S6.25).
//! Reads served by any other process do not see it (single node only).

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use nv_stx_errors::{Effect, NvStxError, io};
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_object_io::pipeline::publication::{PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::put::{PermitVerdict, PutReady};
use nv_stx_rpc::proto::exec as px;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventId, BucketId, CommitId, ManifestId, OutboxEventId, StagingLeaseId,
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
/// Residual (a) (option (A) promotion, XO ruling): the most storage's wall clock may be behind the TSO's physical time
/// while one-sync is on ([`BenchAck::observe_skew`]), and the margin the start's commit-clock seed adds to the TSO
/// (`route_put::tso_seed_ns`).
pub(crate) const TSO_SKEW_MARGIN: Duration = Duration::from_secs(2);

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

#[derive(Debug, Default)]
struct State {
    /// The tickets of each bucket's unfinished background publications (the read barrier; E4: a reader waits only for
    /// the tickets taken before it arrived, never for the bucket to drain to zero).
    buckets: HashMap<BucketId, BTreeSet<u64>>,
    /// The tickets of each key's unfinished publications, in answer order.
    keys: HashMap<KeyRef, VecDeque<u64>>,
    /// E1: the DeleteBuckets in flight, per bucket ([`DeleteFence`]); a PUT of such a bucket takes no early place.
    deleting: HashMap<BucketId, usize>,
    /// S6.19 (automatic fallback, §9.12.4 item 2): the buckets whose PUTs take two-sync (versioned at the start's read;
    /// option (A)'s replay rule serves unversioned buckets only until S6.24).
    two_sync_buckets: HashSet<BucketId>,
    total: usize,
    next: u64,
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
    /// Residual (a): the skew guard turned one-sync off ([`BenchAck::observe_skew`]); no PUT takes an early place.
    skewed: std::sync::atomic::AtomicBool,
    /// Residual (a): how many times it did.
    skew_suspensions: AtomicU64,
    /// S6.19 (automatic fallback): every PUT of this process takes two-sync (more than one storage node, or the
    /// buckets' versioning could not be read at the start), never a refused start.
    process_two_sync: std::sync::atomic::AtomicBool,
    /// Option (A) ([`object_meta_gate`]): 0 off; 2 the 1-sync form (an eligible one-record PUT holds its record and
    /// writes it with its OBJECT_META after the verdict, one fdatasync). 1 (the removed bench 2-sync form) is never set.
    #[cfg(feature = "bed-config-source")]
    object_meta: std::sync::atomic::AtomicU8,
    /// Option (A): the start's crash replay finished (`super::bench_replay`). Until it has, every META read of
    /// a bucket is refused as unavailable (R4: no LIST or lookup misses an answered PUT); a failed replay never sets it.
    #[cfg(feature = "bed-config-source")]
    replayed: std::sync::atomic::AtomicBool,
}

/// Option (A) 1-sync (small-put-parity.md option (A) = F2; XO, 9 November 2026): the start's gate of the config key
/// [`crate::config::OBJECT_META_ONE_SYNC_KEY`]. Off: `ack` as given (the ceiling's, or `None`). On: the ceiling's
/// `BenchAck` if it is active, else a new one, set to the 1-sync form, with one WARN line. No marker: (A) is crash-safe
/// (its answer waits for the fdatasync of the record that carries the OBJECT_META, and the start replays it).
#[cfg(feature = "bed-config-source")]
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
         after its fdatasync; the index is published in the background and replayed at start; single storage node only"
    );
    Some(ack)
}

/// Option (A)'s single-node rule (XO, 9 November 2026). The read barrier that hides an answered PUT's background
/// publication ([`BenchAck::wait_bucket`], [`BenchAck::meta_barrier`]) lives in this process only: a GET or LIST that
/// another storage node serves does not wait for it, so with more than one storage node a client could miss an
/// acknowledged PUT until its publication commits. So `object_meta_one_sync` is refused (exit 78) whenever the bed
/// source names more than one storage node: `holders` is the count of its `holders[]` rows, the storage nodes whose
/// records a read may be sent to (CP-019 `BedConfigSource::holder_count`). S6.19 (XO GO 9 November 2026; MASTER_PLAN
/// §9.12.4 item 2, transparent: no knob, no refused start): with the switch on and more than one storage node, the
/// start goes on and every PUT of the process takes two-sync ([`BenchAck::two_sync_process`]) until multi-node
/// one-sync (S6.23); `true` means that fallback applies.
#[cfg(feature = "bed-config-source")]
pub(crate) fn single_node_fallback(one_sync: bool, holders: usize) -> bool {
    one_sync && holders > 1
}

/// Option (A)'s versioning rule (XO, 9 November 2026): the crash replay calls a mark whose head holds a newer generation
/// Superseded and does not publish it, which loses nothing only in an unversioned bucket (under S3 versioning that
/// acknowledged PUT must stay readable as a noncurrent version). S6.19 (automatic fallback): the start goes on, and the
/// PUTs of every bucket (`(bucket_id, BucketRecord.versioning)`) that is anything but Unversioned take two-sync
/// ([`BenchAck::two_sync_bucket`]). Returns those buckets; `None` when a bucket ID does not parse (the caller then
/// turns one-sync off for the whole process, fail-safe). S4.6's PutBucketVersioning must drain the bucket's pending
/// publications and call [`BenchAck::two_sync_bucket`] before it commits (S6.24 lifts this).
#[cfg(feature = "bed-config-source")]
pub(crate) fn versioned_buckets(buckets: &[(Vec<u8>, i32)]) -> Option<Vec<BucketId>> {
    use nv_stx_metadata::records::policy_state::Versioning;
    buckets
        .iter()
        .filter(|(_, v)| *v != Versioning::Unversioned as i32)
        .map(|(b, _)| {
            <[u8; 16]>::try_from(b.as_slice())
                .ok()
                .and_then(|b| BucketId::from_bytes(b).ok())
        })
        .collect()
}

/// One background publication's place in its key's order.
#[derive(Debug)]
pub(crate) struct Ticket {
    bucket: BucketId,
    key: Vec<u8>,
    seq: u64,
}

impl BenchAck {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Takes the next place in `(bucket, key)`'s order and counts it against the bucket's barrier; `None` at
    /// [`MAX_PENDING`], while a DeleteBucket of the bucket is in flight (E1, [`DeleteFence`]), and while the skew guard
    /// holds one-sync off (residual (a), [`Self::early_open`]).
    pub(crate) fn admit(&self, bucket: BucketId, key: &[u8]) -> Option<Ticket> {
        let mut s = self.lock();
        if s.total >= MAX_PENDING
            || s.deleting.contains_key(&bucket)
            || !self.early_open()
            || self.process_two_sync.load(Ordering::Acquire)
            || s.two_sync_buckets.contains(&bucket)
        {
            return None;
        }
        let seq = s.next;
        s.next = s.next.wrapping_add(1);
        s.total = s.total.saturating_add(1);
        s.buckets.entry(bucket).or_default().insert(seq);
        s.keys
            .entry((bucket, key.to_vec()))
            .or_default()
            .push_back(seq);
        Some(Ticket {
            bucket,
            key: key.to_vec(),
            seq,
        })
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
        let zero = s.buckets.get_mut(&t.bucket).is_some_and(|q| {
            q.remove(&t.seq);
            q.is_empty()
        });
        if zero {
            s.buckets.remove(&t.bucket);
        }
        s.total = s.total.saturating_sub(1);
        drop(s);
        self.changed.notify_all();
        self.cleared.notify_waiters();
    }

    /// S6.19 (automatic fallback): every PUT of this process takes two-sync from now on (no early place), with one WARN
    /// naming `why`; the start is never refused for it.
    pub(crate) fn two_sync_process(&self, why: &str) {
        if !self.process_two_sync.swap(true, Ordering::AcqRel) {
            tracing::warn!(
                why,
                "OPTION (A): one-sync is off for this process; every PUT takes two-sync (automatic, no operator action)"
            );
        }
    }

    /// S6.19 (automatic fallback): the PUTs of `bucket` take two-sync from now on (no early place).
    pub(crate) fn two_sync_bucket(&self, bucket: BucketId) {
        if self.lock().two_sync_buckets.insert(bucket) {
            tracing::info!(
                "OPTION (A): a bucket's PUTs take two-sync (versioned; automatic, no operator action)"
            );
        }
    }

    /// The bucket's background publications not yet finished.
    pub(crate) fn pending(&self, bucket: BucketId) -> usize {
        self.lock().buckets.get(&bucket).map_or(0, BTreeSet::len)
    }

    /// (published, lost): the background publications that committed, and those that did not after their answer.
    pub(crate) fn counts(&self) -> (u64, u64) {
        (
            self.published.load(Ordering::Relaxed),
            self.lost.load(Ordering::Relaxed),
        )
    }

    /// Review M1: an eligible PUT found no early place ([`MAX_PENDING`] reached) and took the normal path.
    pub(crate) fn fell_back(&self) {
        let n = self
            .fallbacks
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        if n % 100 == 1 {
            self.log_counts();
        }
    }

    /// One INFO line with the cumulative counts (published early, lost, fallen back to the normal path).
    pub(crate) fn log_counts(&self) {
        tracing::info!(
            published = self.published.load(Ordering::Relaxed),
            lost = self.lost.load(Ordering::Relaxed),
            fallbacks = self.fallbacks.load(Ordering::Relaxed),
            skew_suspensions = self.skew_suspensions.load(Ordering::Relaxed),
            "BENCH CEILING counts"
        );
    }

    /// Residual (a) (option (A) promotion, XO ruling), the skew guard: one comparison of storage's wall clock with a
    /// fresh TSO's physical time (at start, and on every MVCC lease renewal, `exec::serve::spawn_gc`). Behind it by more
    /// than [`TSO_SKEW_MARGIN`], one-sync is off for this process ([`Self::early_open`]: every eligible PUT takes the
    /// normal path, whose order does not depend on the clock); back within the margin, it is on again. One WARN with the
    /// skew and one count per suspension ([`Self::skew_suspensions`], in the counts line); one INFO per resumption.
    pub(crate) fn observe_skew(&self, wall_ms: u64, tso_physical_ms: u64) {
        let behind = i128::from(tso_physical_ms) - i128::from(wall_ms);
        let margin = i128::try_from(TSO_SKEW_MARGIN.as_millis()).unwrap_or(i128::MAX);
        let skew_ms = i64::try_from(behind).unwrap_or(i64::MAX);
        if behind > margin {
            self.suspend(Some(skew_ms));
        } else if self.skewed.swap(false, Ordering::AcqRel) {
            tracing::info!(
                skew_ms,
                margin_ms = TSO_SKEW_MARGIN.as_millis(),
                "OPTION (A): storage's wall clock is back within the margin of the TSO; one-sync is on again"
            );
        }
    }

    /// Residual (a): no TSO could be read, so the skew is unknown: one-sync is off until a later comparison (fail
    /// closed).
    pub(crate) fn tso_unavailable(&self) {
        self.suspend(None);
    }

    fn suspend(&self, skew_ms: Option<i64>) {
        if self.skewed.swap(true, Ordering::AcqRel) {
            return;
        }
        let n = self
            .skew_suspensions
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(1);
        tracing::warn!(
            skew_ms,
            margin_ms = TSO_SKEW_MARGIN.as_millis(),
            suspensions = n,
            "OPTION (A): storage's wall clock is behind the TSO by more than the margin (or no TSO was read); \
             one-sync is off for this process: eligible PUTs take the normal path"
        );
        self.log_counts();
    }

    /// Residual (a): whether PUTs may take an early place (the skew guard has not turned one-sync off).
    pub(crate) fn early_open(&self) -> bool {
        !self.skewed.load(Ordering::Acquire)
    }

    /// Residual (a): the times the skew guard turned one-sync off.
    pub(crate) fn skew_suspensions(&self) -> u64 {
        self.skew_suspensions.load(Ordering::Relaxed)
    }

    /// Option (A): whether the start passed [`object_meta_gate`] with the key set.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn object_meta(&self) -> bool {
        self.object_meta.load(Ordering::Relaxed) != 0
    }

    /// Option (A): the crash replay finished; META reads are served from now on.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn mark_replayed(&self) {
        self.replayed.store(true, Ordering::Release);
        self.cleared.notify_waiters();
    }

    /// Option (A): whether a META read must still wait for the crash replay (the arm is on and it has not
    /// finished).
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn replay_pending(&self) -> bool {
        self.object_meta() && !self.replayed.load(Ordering::Acquire)
    }

    /// Option (A): whether the start chose the 1-sync form.
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn one_sync(&self) -> bool {
        self.object_meta.load(Ordering::Relaxed) == 2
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
    #[cfg(feature = "bed-config-source")]
    pub(crate) fn floor_epoch(&self) -> u64 {
        self.epoch()
    }

    /// Option (A), S6.20 E5: blocks until every background publication holding a ticket below `epoch` (of any bucket)
    /// has finished, at most `bound`; whether it did. Finished means settled (committed, superseded, or given up as
    /// the named loss): a process whose answered PUT did not settle stops before this can see it.
    #[cfg(feature = "bed-config-source")]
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
        // a key's queue is in answer order, so its front is its oldest unfinished ticket
        self.wait_until(bound, |s| {
            s.keys
                .get(&k)
                .and_then(VecDeque::front)
                .is_none_or(|front| *front >= epoch)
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
            #[cfg(feature = "bed-config-source")]
            Some(_) if self.replay_pending() => false,
            Some(r) => self.wait_read_async(&r, bound.min(READ_BARRIER)).await,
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

/// Residual (b) (option (A) promotion, XO HIGH): the exec server's gate in front of every Dispatch that writes. Exec
/// sessions are accepted from READY, before the start's crash replay has run (`ExecHost::hosted`), and only the GET and
/// PUT/UploadPart arms need the data path the replay opens. A write served before the replay ended would act on heads
/// the replay has not published yet (a DELETE then undone by it) and take a commit time the replay's scan has not
/// seeded (a Complete then replaced by the replay's older answered PUT under a stepped-back clock). So until the replay
/// ended (`replayed`, set by `hosted` whatever `object_meta_one_sync` says), every kind but a GET is refused with the
/// retryable `MD_AUTHORITY_UNAVAILABLE`, as the META reads and DeleteBucket are: PUT, UploadPart, Complete, Create and
/// Abort upload, DELETE, bucket ops and CreateTenantPrincipal (no CopyObject target exists: `exec.proto` reserves it). A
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
    /// The bucket it reads.
    #[cfg(test)]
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

/// The exec server's read barrier for one Dispatch: a GET, DELETE or Complete of a key waits for that key's background
/// publications answered before it arrived ([`READ_BARRIER`]; E4: never for the whole bucket, and never for PUTs
/// answered after it); `false` when the bound ran out (refused as unavailable). Other kinds do not wait. Called before
/// the Dispatch reads its view, so the snapshot it reads at is taken after the publications.
pub(crate) fn read_barrier(
    ack: &BenchAck,
    target: Option<&px::target_identity::Kind>,
    bucket: Option<BucketId>,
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
        Some(b) => ack.wait_key(b, key, READ_BARRIER),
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
    pub(crate) placement_generation: u64,
    pub(crate) audit_event_id: AuditEventId,
    pub(crate) outbox_event_id: OutboxEventId,
    pub(crate) handoff_event_id: OutboxEventId,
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

    /// Option (A): [`Publish::marker`], run to its end on `rt`.
    ///
    /// # Errors
    /// The marker read's.
    #[cfg(feature = "bed-config-source")]
    fn marker_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError>;
}

impl<P: Publish + Send + Sync> BgPublish for P {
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

    #[cfg(feature = "bed-config-source")]
    fn marker_on(
        &self,
        rt: &tokio::runtime::Handle,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<nv_stx_object_io::pipeline::reconcile::MarkerState, NvStxError> {
        rt.block_on(self.marker(ctx, put, commit_id))
    }
}

/// Option (A): how long [`publish_settled`] retries before a failure that retrying cannot fix is given up (a TiKV
/// leader election or a PD blip is a few seconds). A transient failure (a lost quorum, an ambiguous commit) is never
/// given up: past this budget it is retried without end, with one WARN (S6.22, XO ruling of 9 November 2026 under q79
/// and q82: storage never exits on a long quorum loss; no new write is acked meanwhile, and it resumes by itself).
#[cfg(feature = "bed-config-source")]
pub(crate) const SETTLE_BUDGET: Duration = Duration::from_secs(20);

/// Option (A): the pause before [`publish_settled`]'s `attempt`-th try (from 1): 100 ms doubling to 2 s.
#[cfg(feature = "bed-config-source")]
pub(crate) fn settle_pause(attempt: u32) -> Duration {
    Duration::from_millis(
        100u64
            .saturating_mul(1u64 << attempt.saturating_sub(1).min(5))
            .min(2_000),
    )
}

/// Option (A): the pause before the start replay's `attempt`-th retry (from 1): 1 s doubling to 30 s.
#[cfg(feature = "bed-config-source")]
pub(crate) fn start_replay_pause(attempt: u32) -> Duration {
    Duration::from_secs(
        1u64.saturating_mul(1u64 << attempt.saturating_sub(1).min(5))
            .min(30),
    )
}

/// Option (A): how many consecutive start-replay attempts one record must fail permanently before it is quarantined.
#[cfg(feature = "bed-config-source")]
pub(crate) const POISON_ATTEMPTS: u32 = 3;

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
#[cfg(feature = "bed-config-source")]
pub(crate) fn replay_until_done<T>(
    mut attempt: impl FnMut(
        &std::collections::BTreeSet<super::bench_replay::RecordAt>,
    ) -> Result<T, super::bench_replay::ReplayFailure>,
    pause: impl Fn(u32) -> Duration,
) -> T {
    let mut quarantine = std::collections::BTreeSet::new();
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
                    quarantine.insert(at);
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
#[cfg(feature = "bed-config-source")]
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
/// would, by CAS on an absent marker): the marker is read only, a `Committed` one settles it, an absent one is
/// published again (the marker is written expected absent, so at most one commit lands), with a growing pause between
/// ([`settle_pause`]); a failed marker read is retried the same way. A [`transient`] failure is retried without end
/// (one WARN once [`SETTLE_BUDGET`] has passed, one INFO when it then settles), so a long quorum loss stalls the
/// publication and the process stays up; any other failure ends it once the budget has passed.
///
/// # Errors
/// The last publication or marker-read error once [`SETTLE_BUDGET`] has passed while the marker stays absent and that
/// error is not [`transient`] (the next start's replay publishes it); `IO_INTEGRITY_FAILURE` for an `Abandoned` marker
/// (withdrawn elsewhere: the commit can never land) or an outcome that is not this job's.
#[cfg(feature = "bed-config-source")]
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
#[cfg(feature = "bed-config-source")]
pub(crate) fn publish_settled_with(
    publisher: &dyn BgPublish,
    rt: &tokio::runtime::Handle,
    job: &Job,
    budget: Duration,
    pause: impl Fn(u32) -> Duration,
) -> Result<(), NvStxError> {
    use nv_stx_object_io::pipeline::engine::PutCondition;
    use nv_stx_object_io::pipeline::reconcile::MarkerState;
    // last writer wins (small-put-parity-replay.md §3): evaluated as G3 on the head the publication locks, so an older
    // answer published late (after a newer PUT of the key committed) never replaces the newer version
    let guarded = PutRequest {
        conditional: PutCondition::HeadOlderThan(job.committed_at_ns),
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
        let req = publish_request(job, &guarded);
        match publisher.publish_on(rt, &req) {
            Ok(o) if o.commit_id == job.commit_id && o.generation == job.put.generation => {
                settled(stalled, attempt);
                return Ok(());
            }
            Ok(_) => return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build()),
            // a newer version of the key is current: this answer was superseded, and nothing was written
            Err(e) if e.code() == io::IO_PRECONDITION_FAILED => {
                tracing::debug!(
                    "OPTION (A): a late publication found a newer version current; superseded"
                );
                settled(stalled, attempt);
                return Ok(());
            }
            Err(e) => last = e,
        }
        // SEAM-05 INV-IO-21: settled by the marker under this CommitId, read only
        match publisher.marker_on(rt, &job.ctx, &job.put, job.commit_id) {
            Ok(MarkerState::Committed) => {
                settled(stalled, attempt);
                return Ok(());
            }
            Ok(MarkerState::Abandoned) => {
                return Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build());
            }
            Ok(MarkerState::Absent) => {}
            Err(e) => last = e,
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
    let req = publish_request(job, &job.put);
    match publisher.publish_on(rt, &req) {
        Ok(o) if o.commit_id == job.commit_id && o.generation == job.put.generation => Ok(()),
        Ok(_) => Err(NvStxError::builder(io::IO_INTEGRITY_FAILURE).build()),
        // SEAM-05 INV-IO-21: an ambiguous background commit is settled by its CommitId through the marker, never replayed
        Err(e) if e.code() == io::IO_COMMIT_AMBIGUOUS || e.effect() == Effect::Unknown => {
            match publisher.reconcile_on(rt, &job.ctx, &job.put, job.commit_id) {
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

/// The publication request of `job`, for `put` (the job's own, or with the arm's head-age guard).
fn publish_request<'a>(job: &'a Job, put: &'a PutRequest) -> PublishRequest<'a> {
    PublishRequest {
        ctx: &job.ctx,
        put,
        verdict: &job.verdict,
        commit_id: job.commit_id,
        manifest_id: job.manifest_id,
        receipts: job.ready.receipts(),
        // eligible PUTs are never inline and never chunked (`PutExec::early_eligible`)
        inline: None,
        etag: job.etag.clone(),
        committed_at_ns: job.committed_at_ns,
        placement_generation: job.placement_generation,
        chunks: &[],
        audit_event_id: job.audit_event_id,
        outbox_event_id: job.outbox_event_id,
        handoff_event_id: job.handoff_event_id,
        staged_event_id: None,
        // the publisher with an object.committed feed names it (`MdPublisher`)
        committed_event_id: None,
        // the SEAM-14 re-run ran before the answer (`PutExec::permit_early`)
        gate: None,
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
}

impl core::fmt::Debug for BenchPut {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("BenchPut").finish_non_exhaustive()
    }
}

/// A started background publication waiting for its [`Job`]. Dropped without one, its thread publishes nothing and
/// releases its place.
#[derive(Debug)]
pub(crate) struct Slot {
    jobs: mpsc::SyncSender<Box<Job>>,
}

impl Slot {
    /// Hands `job` to its thread.
    ///
    /// # Errors
    /// The job back when the thread is gone (it never is unless it panicked); the caller then publishes it itself.
    pub(crate) fn send(self, job: Box<Job>) -> Result<(), Box<Job>> {
        self.jobs.send(job).map_err(|mpsc::SendError(job)| job)
    }
}

/// Releases a ticket however its thread ends (a panic included), so no barrier waits on a dead publication.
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
    /// Takes `(bucket, key)`'s next place (answer order) and starts the publication's thread, which holds `lease` live
    /// before this returns, so CP-017 never takes the records as orphans between the request's return and the commit.
    /// `None` (nothing started, nothing counted): [`MAX_PENDING`] reached or no thread; the PUT takes the normal path.
    pub(crate) fn start(
        &self,
        bucket: BucketId,
        key: &[u8],
        lease: StagingLeaseId,
    ) -> Option<Slot> {
        let ticket = self.ack.admit(bucket, key)?;
        let pending = Pending {
            ack: Arc::clone(&self.ack),
            ticket,
        };
        let (held_tx, held_rx) = mpsc::sync_channel::<()>(1);
        let (jobs, rx) = mpsc::sync_channel::<Box<Job>>(1);
        let publisher = Arc::clone(&self.publisher);
        let live = self.live.clone();
        let rt = self.rt.clone();
        let spawned = std::thread::Builder::new()
            .name("bench-publish".into())
            .spawn(move || {
                let pending = pending;
                // SEAM-05 INV-IO-23: the records stay referenced-in-flight until this publication ends, never orphans
                let _hold = live.as_ref().map(|r| r.live().hold(lease));
                let _ = held_tx.send(());
                let Ok(job) = rx.recv() else {
                    return;
                };
                pending.ack.wait_turn(&pending.ticket);
                // option (A): an answered PUT's durable OBJECT_META is its authority, so its commit is never
                // withdrawn (an unsettled one is left to the next start's replay)
                #[cfg(feature = "bed-config-source")]
                let published = if pending.ack.object_meta() {
                    publish_settled(&*publisher, &rt, &job)
                } else {
                    publish_job(&*publisher, &rt, &job)
                };
                #[cfg(not(feature = "bed-config-source"))]
                let published = publish_job(&*publisher, &rt, &job);
                match published {
                    Ok(()) => {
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
                    #[cfg(feature = "bed-config-source")]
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
            });
        match spawned {
            // the thread holds the lease (or ended, its place released)
            Ok(_) => {
                let _ = held_rx.recv();
                Some(Slot { jobs })
            }
            Err(_) => {
                tracing::warn!(
                    "BENCH CEILING: no background publication thread; the PUT takes the normal path"
                );
                None
            }
        }
    }
}
