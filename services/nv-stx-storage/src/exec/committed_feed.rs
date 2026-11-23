//! WP-D1-07 task 5 slice 2: the bed's `object.committed` outbox consumer (SEAM-16 §3.18.4; SEAM-05 §3.28). With a
//! feed configured, every PutObject publication and every CompleteMultipartUpload writes its version's
//! `object.committed` event in its own transaction ([`CommittedFeed::event_id`],
//! `nv_stx_object_io::pipeline::committed_event`), so the event commits with the version or not at all. After the
//! commit the PUT (or Complete) arm hands the namespace and partition here
//! ([`CommittedFeed::committed`]), as it does to the audit sealer. Every [`FEED_TICK`] a background thread
//! ([`CommittedFeed::run_once`]) drains each queued partition:
//! 1. one metadata transaction reads the consumer row [`CONSUMER`] (OutboxConsumer `0x72`), the partition's outbox
//!    `object.committed` events after its `acked_order` (at most 256 read, SEAM-03 `outbox_class_after`: the broker
//!    answers only that class and how far it read, so other classes are passed unseen), and for each event the
//!    bucket's name (BucketRecord `0x05`) and the version's `Content-Type` and user metadata (ObjectVersion `0x11`);
//!    it is rolled back, never held across a delivery;
//! 2. each event is delivered in commit order through the [`Deliver`] port, outside any transaction, as one
//!    HookDelivery job (WP-D2-04 task 2, [`super::jobs`]): the event is enqueued as a Job `0x82` (once per event while
//!    this process runs), claimed under a lease, heartbeated (`running`) before the observer is called, checkpointed
//!    with the observer's answer and finished `succeeded`; a refused step (a lease another holder holds, or one that
//!    expired while the observer ran) is an undelivered event, and the job is claimed again on a later tick (a
//!    `retryable` job once its `ext.job` backoff is due). Before this process first drains a namespace, it reads the
//!    namespace's unfinished jobs from the JobQueueIndex, so after
//!    a restart an event is delivered as the job it already has (taken over once a dead holder's lease lapsed);
//! 3. a second transaction advances `acked_order` to the last event delivered (guarded by the row's revision) and
//!    commits.
//!
//! At least once (SEAM-16 INV-EXT-34): a delivery the observer answered (an ack or its own error) counts as delivered;
//! a failed one (no provider, a broken session, a timeout) stops the partition at that event, which is delivered
//! again on the next tick, and so is every event delivered before a crash between steps 2 and 3. (S4.23 piece C) An
//! answered delivery whose webhook was not delivered, or during which the binding's state failed a state call on the
//! host side (both the session's `EXT_DEPENDENCY_UNAVAILABLE`), is a failed one,
//! recorded as [`EGRESS_UNDELIVERED`]: retried on the job's `ext.job` backoff and dead-lettered after its attempts, and
//! that dead-letter is never replayed automatically (the code is not in `jobs::REPLAYABLE`), so a delivered or
//! dead-lettered webhook event is not sent again, after a restart either. Nothing here reaches
//! a PUT: the event is read only after its PUT committed and was answered (INV-EXT-24), and the deliverer is its own
//! provider session, never the one `put.admit` uses, so a slow, crashed or wedged observer cannot delay or refuse a
//! gate (the XO's slice 2 condition, 8 November 2026).
//!
//! An event whose version is gone (deleted since) or whose bucket record is missing is delivered with what the event
//! holds (no `Content-Type`, no metadata, the bucket ID in hex for its name); a payload that does not decode is
//! skipped and logged. Residuals, as the sealer's: a namespace is drained again only after a PUT notes it in this
//! process (the first note of a namespace queues all its partitions, the resume after a restart); the cursor commit's
//! PublicationMarker names the noting PUT's bucket, the key [`MARKER_KEY`] and a fresh generation.
//!
//! S6.25 (F) (SEAM-14 rulings of 9 and 10 November 2026): an idle namespace (one no PUT notes after a restart) is
//! drained under a sealed [`OutboxScanGrant`] instead ([`CommittedFeed::scan_idle`], `super::outbox_scan`). After the
//! start replay its namespaces are handed here; on the next pass each is granted by the kernel from a fresh live view,
//! probed read-only for owed partitions (`OutboxScan`), and only those are queued under the grant. Every page under a
//! grant (the resume read, each delivery page with its jobs and cursor advance) first revalidates the grant against a
//! fresh live view and runs under that page's own `FeedDelivery` scope. A PUT that notes the namespace replaces the
//! grant with its context. Under a grant: no dead-letter replay (it moves the cursor backwards, which `FeedDelivery`
//! refuses: it waits for a commit's context), and the cursor commit's marker names the page's first event's bucket.
//! A full page with no `object.committed` event looks ahead, in the same read, at most [`LOOKAHEAD_PAGES`] further
//! pages for the first one and names its bucket, so the page's other events are consumed as under a context; with
//! none up to the end of the outbox the page is left unadvanced (nothing to deliver), and with none within the bound
//! the partition is looked at again next pass. A grant lives [`GRANT_TTL`].
//!
//! S3.4 (WP-D2-04 task 1, at least once, SEAM-03 INV-MD-30): a namespace whose grant was not minted (its live view not
//! read, the mint refused), whose probe failed, or whose grant was refused at a page (expired, epoch or policy
//! generation moved, admission stale, namespace not Active) leaves the table and goes back to the idle list; it is
//! re-adopted from a NEW grant, minted from a fresh live view, once its backoff passed ([`IDLE_BACKOFF_MS`] doubling to
//! [`IDLE_BACKOFF_CAP_MS`], so a namespace refused for good costs one live-view read a minute). The backoff starts
//! again after a successful mint and probe. A namespace a commit notes meanwhile runs under that context instead.
//!
//! (S3.9 slice 5b; SEAM-03 owner nv-stx5's conditions 1-3 and SEAM-14 owner nv-stx7's conditions 3 and 5, 18 November
//! 2026) The `job.requested` feed ([`FeedKind::REQUESTED`]) acknowledges a request event once its job row is committed
//! (enqueue), not when the job ends: step 2 enqueues each event's job, whose ID is the request's own CommitId (the ID
//! the POST answered), and step 3 advances the cursor past them. The job is then owed, and delivered from its row and
//! the event it names, read together in one transaction ([`CommittedFeed::deliver_owed`]): a job whose event the
//! retention trim removed, or whose row and event do not name each other, is refused for good (dead-lettered with
//! `MD_FEED_GAP` or `EXT_CAPABILITY_DENIED`), never run without its event. Its dead-letter replay moves no cursor (under
//! a context or a grant), and a dead-letter whose event was trimmed is not replayed: the replay fails with `MD_FEED_GAP`
//! and one WARN naming the job. While it runs (only with `[jobs] requested_events` on) its consumer holds the outbox
//! trim of its class (`reclaim::REQUESTED_HELD`), so a request is never trimmed before its job exists.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use nv_stx_errors::{Deadline, NvStxError, err};
use nv_stx_extension_api::publication::{
    DerivedOutput, DerivedOutputProposal, JobFence, OutputGrant, PublicationSink, PublishFailure,
};
use nv_stx_kernel::authority::OutboxScanGrant;
use nv_stx_kernel::ids::{self, Storage};
use nv_stx_metadata::authority::{
    BucketRecordKey, DestinationGrantKey, GuardedTxn, MAX_OUTBOX_READ, MarkerPut,
    MetadataAuthority, MetadataScope, ObjectVersionKey, OutboxConsumerKey, OutboxEventKey,
    TxnOptions, commit_placed,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::destination_grant::DestinationGrant;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent, class_of};
use nv_stx_metadata::records::policy_state::BucketRecord;
use nv_stx_metadata::records::publication::{MarkerOutcome, ObjectVersion, PublicationMarker};
use nv_stx_object_io::pipeline::committed_event::Committed;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    BucketId, CommitKind, InternalGenerationKind, OutboxEventId, OutboxEventKind,
};
use nv_stx_types::scope::NamespaceScope;

use super::binding_gate::{
    Bound, JOB_REQUESTED, OBJECT_COMMITTED, Plan, Serves, committed_plan_in,
    committed_plan_resolved_in,
};
use super::entropy::OsEntropy;
use super::gate_buckets::GateBuckets;
use super::jobs::{AuditNode, Finish, JobInput, Jobs, Lease};
use super::outbox_scan::{self, GrantLive, Minted, ProbeStop};
use super::spans::{self, ExecSpans};
use nv_stx_extension::broker::job::{CatalogPage, JobLease};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_metadata::records::job::JobState;

/// How often the feed thread looks for queued partitions.
pub(crate) const FEED_TICK: Duration = Duration::from_millis(200);
/// (S3.9 slice 5b; the SEAM-14 owner's bounded-interval condition, nv-stx7 19 Nov) How often the `job.requested`
/// feed's thread re-reads this node's namespace list ([`CommittedFeed::rescan`]): a POST N/jobs commits its request in
/// another process and never wakes this one, so a namespace created after the start, or one whose partitions drained,
/// is re-adopted under a fresh grant and probed. Worst case from a request's commit to its delivery:
/// `REQUESTED_RESCAN` (5 s) + one [`FEED_TICK`] (200 ms) + one pass (the adopting pass, which enqueues and delivers
/// it), stretched only by a pass still running when the interval ends (the thread runs one pass at a time) and, past
/// [`ADOPT_PER_PASS`] namespaces due at once, by one pass per further `ADOPT_PER_PASS`.
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
pub(crate) const REQUESTED_RESCAN: Duration = Duration::from_secs(5);
/// The consumer ID of the feed's cursor rows (SEAM-03 §3.12; 1..=64 printable ASCII).
pub(crate) const CONSUMER: &str = "dev-gate/object.committed";
/// One step's metadata deadline.
const STEP_DEADLINE: Duration = Duration::from_secs(10);
/// (S3.4, review H1) What a page of a port that delivers jobs ([`Deliver::takes_job`]) adds to [`STEP_DEADLINE`]: one job
/// delivery, during which every heartbeat and checkpoint of its worker runs under the page's scope. Such a page delivers
/// one event, so each job gets a fresh scope. At least the longest such delivery (`WorkerDeliver::DEADLINE`).
const JOB_PAGE_EXTRA: Duration = Duration::from_secs(60);
/// The most namespaces the feed tracks.
const NAMESPACES_CAP: usize = 1_024;
const PARTITIONS: u16 = nv_stx_metadata::authority::OUTBOX_PARTITIONS;
/// The PublicationMarker key of a cursor commit.
const MARKER_KEY: &[u8] = b"object-committed-feed";
/// The most events whose job this process remembers until it succeeds (one page per partition in flight is far less).
const PENDING_CAP: usize = 4_096;
/// (Slice 6) A lagging namespace logs its `ext.feed.lag` line at most this often.
const LAG_LOG_EVERY_MS: u64 = 60_000;
/// (Slice 5) The most dead-letter jobs one look replays.
const REVIVE_CAP: usize = 64;
/// (S3.9 slice 5b) The most owed jobs of one partition one pass delivers ([`CommittedFeed::deliver_owed`]).
const OWED_PER_PASS: usize = 16;
/// The hook a delivery job of the `object.committed` feed delivers.
const HOOK: &str = "object.committed";

/// (S3.9 slice 5a) Which outbox class a feed consumes and the hook its jobs deliver. The feed's whole machinery (pages,
/// cursor, jobs, resume, publication) is the same for each; only these differ, so two consumers never share a cursor, a
/// job or a hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct FeedKind {
    /// The one class its pages read (SEAM-03 INV-MD-31: the class-filtered read) and its cursor registers.
    pub(crate) class: EventClass,
    /// The hook its jobs deliver (SEAM-16 hook catalogue name) and its code.
    pub(crate) hook: &'static str,
    pub(crate) hook_code: u32,
    /// Its OutboxConsumer `0x72` consumer ID (1..=64 printable ASCII).
    pub(crate) consumer: &'static str,
    /// The PublicationMarker key of its cursor commits.
    pub(crate) marker: &'static [u8],
}

impl FeedKind {
    /// Each committed object version, delivered once to `object.committed`.
    pub(crate) const COMMITTED: Self = Self {
        class: EventClass::ObjectCommitted,
        hook: HOOK,
        hook_code: OBJECT_COMMITTED,
        consumer: CONSUMER,
        marker: MARKER_KEY,
    };
    /// (S3.9 slice 5a) Each authorised explicit reprocessing request (`job.requested` event, the pinned version's
    /// `object.committed` data), delivered to `job.requested` (0x0016).
    pub(crate) const REQUESTED: Self = Self {
        class: EventClass::JobRequested,
        hook: "job.requested",
        hook_code: JOB_REQUESTED,
        consumer: "dev-gate/job.requested",
        marker: b"job-requested-feed",
    };

    /// The SEAM-16 §3.18.3 key of the job delivering `ev` in namespace `ns`. `object.committed`: one per version, never
    /// the event's ID or order (a crash replay resolves to the first attempt's job). `job.requested`: one per request,
    /// so a rerun of a version already summarised is a new job and a new output version, never a dedupe to the
    /// original: the action is the hook and the processing revision the low 64 bits of the request's own commit ID
    /// (the event carries it; a replay of the same request event keeps it).
    pub(crate) fn idempotency(self, ns: &[u8; 16], ev: &CommittedEvent) -> Option<[u8; 32]> {
        let revision = if self.class == EventClass::JobRequested {
            u64::try_from(ev.operation_id & u128::from(u64::MAX)).ok()?
        } else {
            0
        };
        super::jobs::idempotency_key(ns, None, Some(&ev.generation), revision, self.hook)
    }
}
/// (S6.25 (F)) How long an idle namespace's grant lives (its deadline; every page revalidates it).
pub(crate) const GRANT_TTL: Duration = Duration::from_secs(3_600);
/// (S3.4) The first wait before an idle namespace with no grant (not minted, probe failed, refused) is tried again.
const IDLE_BACKOFF_MS: u64 = 1_000;
/// (S3.4) The longest such wait, the backoff doubling up to it: one live-view read per namespace a minute at worst.
const IDLE_BACKOFF_CAP_MS: u64 = 60_000;
/// (S3.4) The most further pages a grant page with no `object.committed` event reads for one, in its own read.
const LOOKAHEAD_PAGES: usize = 64;
/// (S3.4) The most idle namespaces one pass mints and probes: the earliest due first, so every namespace on the list is
/// reached in turn however many there are (round-robin past the cap of one pass; INV-MD-30).
const ADOPT_PER_PASS: usize = 64;

type NsKey = ([u8; 16], [u8; 16]);

/// (S3.4) An idle namespace waiting for its grant: tried once the feed's clock reaches `due` (Unix ms); `backoff` is the
/// wait that set `due` (0: not failed yet); `seq` orders entries due at the same time (first queued, first tried).
/// (P3b-2 S2) `due` is `None` when it was queued with no clock reading: the first pass that has one stamps it one
/// `backoff` after that reading (never a made-up time, never dropped).
#[derive(Clone, Copy)]
struct Idle {
    scope: NamespaceScope,
    due: Option<u64>,
    backoff: u64,
    seq: u64,
}

/// (S3.4) The idle list: one entry per namespace (a namespace of this storage instance's pool), so it is bounded by the
/// pool's namespaces and never refuses one (a refused namespace's owed event would wait for a commit).
#[derive(Default)]
struct IdleList {
    entries: HashMap<NsKey, Idle>,
    next_seq: u64,
}

/// (S3.4) The wait after one more failure of a namespace whose last wait was `prev`.
fn next_backoff(prev: u64) -> u64 {
    if prev == 0 {
        IDLE_BACKOFF_MS
    } else {
        prev.saturating_mul(2).min(IDLE_BACKOFF_CAP_MS)
    }
}

impl IdleList {
    /// Adds `scope`, due at `due` after a wait of `backoff` (`None`: stamped at the next pass with a clock reading),
    /// unless its namespace is already on the list.
    fn push(&mut self, scope: NamespaceScope, due: Option<u64>, backoff: u64) {
        let seq = self.next_seq;
        if let std::collections::hash_map::Entry::Vacant(v) = self.entries.entry(ns_key(&scope)) {
            v.insert(Idle {
                scope,
                due,
                backoff,
                seq,
            });
            self.next_seq = seq.wrapping_add(1);
        }
    }

    /// Takes the at most [`ADOPT_PER_PASS`] entries due at `now` (a clock reading), the earliest due (then the first
    /// queued) first. An entry queued with no reading is first stamped due one `backoff` after `now`.
    fn take_due(&mut self, now: u64) -> Vec<Idle> {
        for i in self.entries.values_mut() {
            if i.due.is_none() {
                i.due = Some(now.saturating_add(i.backoff));
            }
        }
        let mut due: Vec<Idle> = self
            .entries
            .values()
            .filter(|i| i.due.is_some_and(|d| d <= now))
            .copied()
            .collect();
        due.sort_unstable_by_key(|i| (i.due, i.seq));
        due.truncate(ADOPT_PER_PASS);
        for i in &due {
            self.entries.remove(&ns_key(&i.scope));
        }
        due
    }
}

/// One `object.committed` event as the observer receives it (SEAM-16 `CommittedInput`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct CommittedEvent {
    /// The dispatch's correlation: the publication's `CommitId` (SEAM-20 `ReconcileRef::Operation`, never 0).
    pub(crate) operation_id: u128,
    pub(crate) bucket: Vec<u8>,
    pub(crate) key: Vec<u8>,
    pub(crate) size: u64,
    pub(crate) content_type: Vec<u8>,
    /// `x-amz-meta-*` (name without the prefix, value), ascending by name.
    pub(crate) user_metadata: Vec<(Vec<u8>, Vec<u8>)>,
    /// (Slice 5) The version's InternalGenerationId: the source of the job's idempotency key.
    pub(crate) generation: [u8; 16],
    /// (WP-D2-05 slice 1) The version's bucket, as its event names it: the one bucket a derived output may go to.
    pub(crate) bucket_id: BucketId,
    /// (S4.23 slice 1b) The bucket's binding the delivery runs under, with its settings; `None` when the bucket has no
    /// binding records (the bed's list decides, and the port's own key and `{}` settings serve it).
    pub(crate) binding: Option<Arc<Bound>>,
    /// (S4.23 piece B) The namespace whose outbox the event was read from: the binding's, so the worker's egress is
    /// scoped to it.
    pub(crate) namespace: [u8; 16],
    /// (S4.7, SEAM-14 §3.16) The invoking principal: the source version's `owner_principal`, read with the page (the
    /// principal whose PUT, COPY or Complete published it); `None` when the version row is absent or names no valid
    /// principal. A derived output in a bucket with folders is decided for it.
    pub(crate) invoker: Option<nv_stx_types::id::PrincipalId>,
    /// (S3.9 slice 2) The version's place in its key's version order: the version row's `version_seq`, else the
    /// event's (>= 1); 0 when neither names one.
    pub(crate) version_seq: u64,
    /// (S3.9 slice 2) The version row's `PublicVersionKind` (1 null, 2 versioned); 0 when the row is absent.
    pub(crate) version_kind: u32,
}

/// (S3.9 P5) `ev`'s source version as its public S3 `versionId` (SEAM-02 OD-DM-02 (a): `null`, or the token of its
/// own generation), from the version row's kind; `None` when the row was absent when the page was read (deleted before
/// the job) or names another kind.
pub(crate) fn source_version(
    ev: &CommittedEvent,
) -> Option<nv_stx_types::version::PublicVersionId> {
    use nv_stx_types::version::{PublicVersionId, VersionToken};
    match ev.version_kind {
        1 => Some(PublicVersionId::Null),
        2 => nv_stx_types::id::InternalGenerationId::from_bytes(ev.generation)
            .ok()
            .map(|g| PublicVersionId::Versioned(VersionToken::of(g))),
        _ => None,
    }
}

/// What one delivery came to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery {
    /// The observer answered (its ack, or its own error) and every host call it made was served: the event is consumed.
    Delivered,
    /// Not delivered (no provider, a broken session, a timeout; S4.23 piece C: a webhook the observer sent that was not
    /// delivered; a state call the binding's state failed on the host side): the event is delivered again later.
    Retry,
    /// (WP-D2-04 slice 5) The provider refused it for good (a denial, a suspended or revoked binding, a call outside
    /// its capabilities): its job is dead-lettered with that code at once and never replayed automatically.
    Refused,
}

/// The feed's delivery port: one provider session of its own.
pub(crate) trait Deliver: Send + Sync {
    /// Delivers `ev`; the outcome names what came of it, for the `ext.hook` span: [`ACK`], [`OBSERVER_ERROR`] (the
    /// observer answered its own error; consumed), or the registered code of the failure that kept the event from it.
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str);

    /// (WP-D2-05 slice 1) As [`Self::deliver`], with the one inline output the observer answered, if any (SEAM-16
    /// §3.15). The feed calls only this; a port that cannot carry an output answers none.
    fn deliver_output(
        &self,
        ev: &CommittedEvent,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        let (d, o) = self.deliver(ev);
        (d, o, None)
    }

    /// The release digest of the package the port delivers to (the one its `HELLO` must pin), named on each delivery's
    /// `ext.hook` span; `None` records no span.
    fn package(&self) -> Option<[u8; 32]> {
        None
    }

    /// (S4.23 task 5) The release `ev` is delivered to, named on its `ext.hook` span: the port's own
    /// ([`Self::package`]), or, on a resolving port, the release of the event's own binding.
    fn package_of(&self, ev: &CommittedEvent) -> Option<[u8; 32]> {
        let _ = ev;
        self.package()
    }

    /// (S4.23 task 5) Whether the port resolves each event's binding to its own release's worker (a product start's
    /// [`ResolverDeliver`]): the feed then reads each bucket's plan over every release, keyed to the event's namespace,
    /// and a bucket with no records is delivered nothing ([`super::binding_gate::committed_plan_resolved_in`]).
    fn resolves(&self) -> bool {
        false
    }

    /// (S3.4) Whether the port delivers an event as a job, so that its worker can heartbeat and checkpoint through the
    /// event's lease ([`Self::deliver_job`]). The feed then calls the port on a thread of its own and serves the lease
    /// from the job coordinator meanwhile.
    fn takes_job(&self) -> bool {
        false
    }

    /// (S3.4) As [`Self::deliver_output`], for an event delivered as a job under `lease`: the worker's heartbeats and
    /// checkpoints reach the coordinator through it, and (S3.2 output methods) its output port reads the destination
    /// grant's record through it. Called only when [`Self::takes_job`]; it runs on a thread that is not the runtime's,
    /// and `lease` blocks it until the feed's task answers.
    fn deliver_job(
        &self,
        ev: &CommittedEvent,
        lease: &dyn FeedLease,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        let _ = lease;
        self.deliver_output(ev)
    }
}

/// (S3.2 output methods) The lease a job delivery's port is handed: the broker's [`JobLease`] steps, and a read of a
/// DestinationGrant `0x44` record under the job's own namespace scope, which the output port checks at `begin_output`
/// and again at `finish_output` (SEAM-16 owner's ruling Q1). A pointer read only: the sink still rechecks the record in
/// the publication transaction.
pub(crate) trait FeedLease: JobLease {
    /// The grant's record as the job's namespace scope reads it now; `None` when absent (or another tenant's, which the
    /// scoped read conceals). A failed read is `EXT_DEPENDENCY_UNAVAILABLE`, never a pass.
    fn destination_grant(
        &self,
        grant: nv_stx_types::id::DestinationGrantId,
    ) -> Result<Option<DestinationGrant>, ExtError>;

    /// (S3.9, CT-EXT-38) Whether the job's lease is still served, writing nothing (`Jobs::check_lease`: the job record's
    /// holder, fence and expiry, and its binding's generation against Job field 21). `Err(EXT_LEASE_FENCED)` once it is
    /// not (a cancel committed, a takeover); any other `Err` is the coordinator's own failure, never a pass.
    fn fence(&self) -> Result<(), ExtError>;
}

/// (S3.9 slice 3) Why a job's source read gave no bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SourceReadError {
    /// Refused for good: the generation is gone or unknown, not this bucket's or namespace's, not released, or the job
    /// context was not minted. The worker gets no bytes (`EXT_HANDLE_INVALID`).
    Refused,
    /// Not readable now (no source context under an outbox grant, the data path not open, a metadata or store outage):
    /// the worker gets no bytes (`EXT_DEPENDENCY_UNAVAILABLE`) and the event is delivered again.
    Retry,
}

/// (S3.9 slice 3) Where a job's `read_range` reads its source (SEAM-16 INV-EXT-32/33): exactly the committed generation
/// the event names (`CommittedEvent::generation`), at the event's key in the event's own bucket, as a context the host
/// mints for this job from `source` (the page's kernel-minted context: only its tenant, namespace and epoch carry over),
/// never the key's current version and never another version on a miss. `offset + len` is within the event's size (the
/// broker checked it). `source` is `None` under an outbox grant (no source context): a reader answers
/// [`SourceReadError::Retry`].
pub(crate) trait SourceRead: Send + Sync {
    /// `len` bytes at `offset` of `ev`'s committed version, exactly, or why not.
    fn read<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        ev: &'a CommittedEvent,
        offset: u64,
        len: u32,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<Vec<u8>, SourceReadError>> + Send + 'a>,
    >;
}

/// (S4.24 slice 1) Why a catalog page was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CatalogReadError {
    /// The snapshot's metadata hold ended (`MD_SNAPSHOT_TOO_OLD`): the worker gets `ERR_SNAPSHOT_EXPIRED` (SEAM-20
    /// owner's condition 1: never the MD code).
    Expired,
    /// Refused for good (the job's context was not minted for its bucket, a malformed cursor or row): no rows.
    Refused,
    /// Not readable now (no source context under an outbox grant, the data path not open, a metadata outage).
    Retry,
}

/// (S4.24 slice 2) One catalog page's bounds: at most `limit` rows and `max_bytes` bytes, read under a context that
/// ends at `until` (the snapshot's own end).
#[derive(Clone, Copy, Debug)]
pub(crate) struct PageBound {
    pub(crate) limit: u32,
    pub(crate) max_bytes: usize,
    pub(crate) until: std::time::Instant,
}

/// (S4.25 sweep) The current version a catalog page read for one of its rows: its InternalGenerationId and whether it
/// is the key's null version. Host-side only (SEAM-03 owner's condition C6): never in a [`CatalogPage`] row, never sent
/// to the worker, logged or persisted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RowVersion {
    pub(crate) generation: [u8; 16],
    pub(crate) null_version: bool,
}

/// (S4.25 sweep) A catalog page as the host reads it: the page the worker is answered, and `versions`, the current
/// version of each of its rows, in row order (one per row), which the feed's snapshot keeps for the job's delete
/// proposals and never answers.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HostPage {
    pub(crate) page: CatalogPage,
    pub(crate) versions: Vec<RowVersion>,
}

/// (S4.25 sweep) The most served rows a snapshot keeps the versions of (16 full pages of `MAX_CATALOG_ROWS`); past it
/// the lowest keys go first (a snapshot's pages ascend), and a proposal for a key no longer kept is absent: nothing
/// deleted.
const MAX_SERVED_ROWS: usize = 4096;

/// (S4.24 slice 1) Where a job's `catalog_snapshot` reads (SEAM-16 §3.12.4 0x0010; SEAM-03 owner's conditions C1-C6 of
/// 19 November 2026): one page of the current objects of the job's own bucket `bucket` (the event's), as a context
/// the host mints for this job from `source` (only its tenant, namespace and epoch carry over), at `at` (`None` on the
/// first page: a fresh timestamp, which the page answers so later pages pin it; never a fresh one mid-snapshot,
/// rider (a)). Rows are strictly after `after` (a key an earlier page of this snapshot answered), at most `limit`
/// rows and `max_bytes` bytes (`CatalogRow::size`); only heads whose current version is an object (no delete
/// marker, no cleared head); every row decodes with the §3.5 owner check or fails the page (C4). (S4.24 slice 2) The
/// job's context is minted to end at `until`, the snapshot's own end, so the first page's timestamp is held exactly as
/// long as the snapshot the worker was told of (min(SEAM-03's hold, the job's lease)); a page scans at most
/// `MAX_SCAN_READ` heads and names [`CatalogPage::resume`] when it ended past its last row.
pub(crate) trait CatalogRead: Send + Sync {
    /// The page (with, host-side only, each row's current version), the timestamp it read at and whether it is the
    /// last.
    #[allow(clippy::type_complexity)]
    fn page<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        bucket: BucketId,
        at: Option<nv_stx_metadata::authority::ReadTs>,
        after: Option<&'a [u8]>,
        bound: PageBound,
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<
                    Output = Result<
                        (nv_stx_metadata::authority::ReadTs, HostPage),
                        CatalogReadError,
                    >,
                > + Send
                + 'a,
        >,
    >;

    /// (S4.25 task 2) The current version of `key` in `bucket` at the snapshot timestamp `at`, under the same job
    /// context and scope a page reads under: its generation and whether it is the key's null version, or `None` when
    /// the key has no current object there (no head, a delete marker, a cleared head). The default reads nothing and
    /// refuses.
    #[allow(clippy::type_complexity)]
    fn current_at<'a>(
        &'a self,
        source: Option<&'a RequestContext>,
        bucket: BucketId,
        at: nv_stx_metadata::authority::ReadTs,
        key: &'a [u8],
    ) -> core::pin::Pin<
        Box<
            dyn core::future::Future<Output = Result<Option<([u8; 16], bool)>, CatalogReadError>>
                + Send
                + 'a,
        >,
    > {
        let _ = (source, bucket, at, key);
        Box::pin(async { Err(CatalogReadError::Refused) })
    }
}

/// (S3.4) One step a job's worker asks of its lease, from the delivery thread to the feed's coordinator.
enum LeaseStep {
    Heartbeat,
    Checkpoint(Vec<u8>),
    /// (S3.2 output methods) A read of a DestinationGrant record ([`FeedLease::destination_grant`]).
    Grant(nv_stx_types::id::DestinationGrantId),
    /// (S3.9 slice 3) A read of the job's source version ([`JobLease::read_source`]).
    Read {
        offset: u64,
        len: u32,
    },
    /// (S4.24 slice 1) The catalog snapshot's open ([`JobLease::catalog_open`]).
    CatalogOpen,
    /// (S4.24 slice 1) A catalog page ([`JobLease::catalog_scan`]).
    CatalogScan {
        after: Option<Vec<u8>>,
        limit: u32,
        max_bytes: usize,
    },
    /// (S4.24 slice 1) The catalog snapshot's close ([`JobLease::catalog_close`]).
    CatalogClose,
    /// (S4.25 task 2) A delete proposal against the open snapshot ([`JobLease::propose_delete`]).
    ProposeDelete(Vec<u8>),
    /// (S3.9, CT-EXT-38) A check that the lease is still served ([`FeedLease::fence`]).
    Fence,
}

/// (S3.4) What a lease step answers: a lease step nothing, the grant read its record, a source read its bytes.
enum StepAnswer {
    Done,
    Grant(Option<DestinationGrant>),
    Bytes(Vec<u8>),
    /// (S4.24 slice 1) The catalog snapshot's lease.
    Ttl(std::time::Duration),
    /// (S4.24 slice 1) A catalog page.
    Page(CatalogPage),
    /// (S4.25 task 2) A decided proposal.
    Proposal(nv_stx_extension::broker::job::ProposalAnswer),
}

/// (S3.4) A step and where its answer goes.
type LeaseCall = (
    LeaseStep,
    std::sync::mpsc::Sender<Result<StepAnswer, ExtError>>,
);

/// (S3.4) The [`JobLease`] a delivery thread hands the port: each step goes to the feed's task, which runs it through the
/// job coordinator under the event's lease and answers from the coordinator's record (module docs of `jobs`: holder,
/// fence and an unexpired lease on every step). A feed task that is gone answers `EXT_DEPENDENCY_UNAVAILABLE`.
struct ChannelLease {
    tx: tokio::sync::mpsc::Sender<LeaseCall>,
}

impl ChannelLease {
    fn ask(&self, step: LeaseStep) -> Result<StepAnswer, ExtError> {
        let (reply, answer) = std::sync::mpsc::channel();
        self.tx
            .blocking_send((step, reply))
            .map_err(|_| ExtError::DependencyUnavailable)?;
        answer.recv().map_err(|_| ExtError::DependencyUnavailable)?
    }
}

impl JobLease for ChannelLease {
    fn heartbeat(&self) -> Result<(), ExtError> {
        self.ask(LeaseStep::Heartbeat).map(|_| ())
    }

    fn checkpoint(&self, progress: &[u8]) -> Result<(), ExtError> {
        self.ask(LeaseStep::Checkpoint(progress.to_vec()))
            .map(|_| ())
    }

    fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
        match self.ask(LeaseStep::Read { offset, len })? {
            StepAnswer::Bytes(b) => Ok(b),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }

    fn catalog_open(&self) -> Result<std::time::Duration, ExtError> {
        match self.ask(LeaseStep::CatalogOpen)? {
            StepAnswer::Ttl(t) => Ok(t),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }

    fn catalog_scan(
        &self,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<CatalogPage, ExtError> {
        match self.ask(LeaseStep::CatalogScan {
            after: after.map(<[u8]>::to_vec),
            limit,
            max_bytes,
        })? {
            StepAnswer::Page(p) => Ok(p),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }

    fn catalog_close(&self) {
        let _ = self.ask(LeaseStep::CatalogClose);
    }

    fn propose_delete(
        &self,
        key: &[u8],
    ) -> Result<nv_stx_extension::broker::job::ProposalAnswer, ExtError> {
        match self.ask(LeaseStep::ProposeDelete(key.to_vec()))? {
            StepAnswer::Proposal(a) => Ok(a),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }
}

impl FeedLease for ChannelLease {
    fn destination_grant(
        &self,
        grant: nv_stx_types::id::DestinationGrantId,
    ) -> Result<Option<DestinationGrant>, ExtError> {
        match self.ask(LeaseStep::Grant(grant))? {
            StepAnswer::Grant(g) => Ok(g),
            _ => Err(ExtError::DependencyUnavailable),
        }
    }

    fn fence(&self) -> Result<(), ExtError> {
        self.ask(LeaseStep::Fence).map(|_| ())
    }
}

/// (S3.2 output methods) `grant`'s DestinationGrant record, read under `scope` in a snapshot of its own (the job's
/// namespace: the output's, since a derived output goes to the source version's bucket).
async fn read_destination_grant<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    grant: nv_stx_types::id::DestinationGrantId,
) -> Result<Option<DestinationGrant>, NvStxError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let got = t
        .get::<DestinationGrant>(&DestinationGrantKey { grant })
        .await;
    let _ = t.rollback().await;
    Ok(got?.map(|v| v.record))
}

/// (S4.24 slice 1) A job's open catalog snapshot, kept by the feed task for its one delivery.
struct Snapshot {
    expires: std::time::Instant,
    at: Option<nv_stx_metadata::authority::ReadTs>,
    last: Option<Vec<u8>>,
    /// (S4.25 sweep) The current version of each row this snapshot's pages served, by key (at most
    /// [`MAX_SERVED_ROWS`]): what a delete proposal for a served key targets. Dropped with the snapshot; never
    /// persisted, logged or sent to the worker.
    served: BTreeMap<Vec<u8>, RowVersion>,
}

impl Snapshot {
    /// (S4.25 sweep) Keeps the versions of `page`'s rows, served now; past [`MAX_SERVED_ROWS`] the lowest keys go.
    fn serve(&mut self, page: &HostPage) {
        for (row, v) in page.page.rows.iter().zip(&page.versions) {
            self.served.insert(row.key.clone(), *v);
        }
        while self.served.len() > MAX_SERVED_ROWS {
            self.served.pop_first();
        }
    }

    /// Whether a scan naming the cursor `after` may read at `now`: the cursor must be the last key this snapshot
    /// answered (SEAM-03 owner's condition C2: never a worker's, or a broker's, choice; else `EXT_HANDLE_INVALID`), and
    /// the snapshot's lease must not have ended (`ERR_SNAPSHOT_EXPIRED`).
    fn check(&self, after: Option<&[u8]>, now: std::time::Instant) -> Result<(), ExtError> {
        if after != self.last.as_deref() {
            tracing::warn!(
                "object.committed feed: a catalog scan named a cursor this snapshot did not answer; refused"
            );
            return Err(ExtError::HandleInvalid);
        }
        if now >= self.expires {
            return Err(ExtError::SnapshotExpired);
        }
        Ok(())
    }
}

/// (S4.24 slice 1) A catalog snapshot's lease: SEAM-03's hold (`MAX_SNAPSHOT_HOLD`), and never longer than what a
/// successful heartbeat guarantees of the job's lease (`LEASE_MS - RENEW_MIN_MS`: a renewal may be skipped within
/// `RENEW_MIN_MS` of the last write), so a snapshot never outlives its job's lease.
pub(crate) fn snapshot_ttl() -> std::time::Duration {
    let lease = std::time::Duration::from_millis(
        super::jobs::LEASE_MS.saturating_sub(super::jobs::RENEW_MIN_MS),
    );
    lease.min(nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD)
}

/// (S4.24 slice 1) A refused lease check during a catalog snapshot, as the worker sees it: the job's lease gone is the
/// snapshot's end (`ERR_SNAPSHOT_EXPIRED`, SEAM-20 owner's condition 1); any other failure is the coordinator's own.
fn snapshot_refusal(e: &NvStxError) -> ExtError {
    match lease_refusal(e) {
        ExtError::LeaseFenced => {
            tracing::warn!(
                "object.committed feed: a job's lease ended during its catalog snapshot"
            );
            ExtError::SnapshotExpired
        }
        other => other,
    }
}

/// (S3.4) The coordinator's refusal of a worker's step, as the worker sees it: a lease the coordinator no longer holds
/// (`MD_LEASE_FENCED`, SEAM-03's code, which the coordinator keeps) is `EXT_LEASE_FENCED`; any other failure is the coordinator's own
/// (`EXT_DEPENDENCY_UNAVAILABLE`), never a pass.
fn lease_refusal(e: &NvStxError) -> ExtError {
    if e.code() == nv_stx_errors::md::MD_LEASE_FENCED {
        ExtError::LeaseFenced
    } else {
        ExtError::DependencyUnavailable
    }
}

/// (S3.4) A refused lease step, logged, as the worker sees it ([`lease_refusal`]).
fn step_refused(e: &NvStxError) -> ExtError {
    tracing::warn!(code = %e.code(), "object.committed feed: a job worker's lease step was refused");
    lease_refusal(e)
}

/// (S3.4) What a job delivery's lease steps run under: the coordinator, the page's metadata, scope and bucket, and the
/// event's lease; (S3.9 slice 3) and the page's source context a source read mints the job's context from (`None`
/// under an outbox grant).
struct JobStep<'a, M> {
    jobs: &'a Jobs,
    md: &'a M,
    scope: &'a MetadataScope,
    bucket: BucketId,
    lease: &'a Lease,
    ctx: Option<&'a RequestContext>,
}

/// The outcome of a delivery the observer acknowledged.
pub(crate) const ACK: &str = "ack";
/// The outcome of a delivery the observer answered with its own error (`EXT_HOOK_ERROR` is not registered yet).
pub(crate) const OBSERVER_ERROR: &str = "error";
/// (S4.23 piece C) The recorded outcome of a delivery the observer answered after a webhook it sent was not delivered
/// (a non-2xx answer, no answer, or the broker's refusal; the session answers it `EXT_DEPENDENCY_UNAVAILABLE`): retried
/// on the `ext.job` backoff and dead-lettered once its attempts are spent. A registered SEAM-20 code (kind
/// `dependency_unavailable`, retry `backoff`) that is not in [`super::jobs::REPLAYABLE`], so such a dead-letter is never
/// replayed automatically: a dead-lettered webhook event is not sent again. A delivery during which the binding's state
/// failed a state call on the host side is answered the same way by the session and recorded with this outcome.
#[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
pub(crate) const EGRESS_UNDELIVERED: &str = "ERR_DEPENDENCY_UNAVAILABLE";

/// What a namespace's pages run under.
#[derive(Clone)]
enum FeedAuthority {
    /// The latest kernel-minted context and bucket a commit handed over (each page's maintenance scope).
    Live {
        ctx: Box<RequestContext>,
        bucket: BucketId,
    },
    /// (S6.25 (F)) An idle namespace's grant: each page revalidates it and runs under its own `FeedDelivery` scope.
    /// Shared within this feed only (never copied: the grant is not `Clone`).
    Grant(Arc<OutboxScanGrant>),
}

/// One namespace's share of a [`CommittedFeed::run_once`] pass, taken under the table's lock.
struct Work {
    ns: NsKey,
    auth: FeedAuthority,
    partitions: Vec<u16>,
    resumed: bool,
    revive: bool,
}

/// What one page runs under ([`CommittedFeed::page_scope`]).
enum PageScope {
    /// The page's scope, and the bucket its commits' markers name (`None` under a grant: the page's own events').
    /// (boxed: a scope is over 200 bytes since the bootstrap scope's CommitId, P9 9b-1)
    Ready(Box<MetadataScope>, Option<BucketId>),
    /// The grant was refused at revalidation: the namespace is dropped.
    Dropped,
    /// The live view was not read: retried next tick.
    Failed(NvStxError),
}

/// A namespace the feed has seen, with what its pages run under.
struct Space {
    auth: FeedAuthority,
    dirty: BTreeSet<u16>,
    /// (WP-D2-04 task 2, slice 2) Whether this process has loaded the namespace's unfinished jobs into `pending`.
    resumed: bool,
    /// (Slice 5) When to look for dead-letter jobs to replay (Unix ms); `None` when none is known.
    revive_at: Option<u64>,
    /// (Slice 6) When the namespace's last `ext.feed.lag` line was logged (Unix ms); `None` while it has no backlog.
    lag_logged: Option<u64>,
}

/// What one [`CommittedFeed::run_once`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct FeedRun {
    pub(crate) delivered: usize,
    pub(crate) retried: usize,
    pub(crate) failed: usize,
    /// (Slice 5) Dead-letter jobs replayed (their partition's cursor moved back to them).
    pub(crate) revived: usize,
    /// (Slice 6, report-lag) `object.committed` events left undelivered behind a stopped partition this pass.
    pub(crate) backlog_events: usize,
    /// (Slice 6) Whether a stopped partition had more events beyond the page read, so the backlog is larger.
    pub(crate) backlog_more: bool,
    /// (Slice 6) The publication time (`time_ns`) of the oldest undelivered event.
    pub(crate) backlog_oldest_ns: Option<i64>,
    /// (Slice 6) Namespaces that logged an `ext.feed.lag` line this pass.
    pub(crate) lag_reported: usize,
    /// (Slice 6) Namespaces that logged their `ext.feed.lag: caught up` line this pass.
    pub(crate) caught_up: usize,
    /// (Slice 4) Events whose job ended with a recorded outcome other than success (dead-letter, cancelled): consumed
    /// and accounted for by the job, not delivered.
    pub(crate) recorded: usize,
    /// (WP-D1-07 task 3 part 2) Events of a bucket whose stored binding records observe nothing now: consumed with no
    /// job and no delivery.
    pub(crate) skipped: usize,
    /// (S3.9 slice 5b) Request events whose job this pass enqueued (and so acknowledged) on the `job.requested` feed.
    pub(crate) enqueued: usize,
    /// (S3.9 slice 5b) Dead-letter `job.requested` jobs whose replay was refused because the retention trim removed
    /// their request event (`MD_FEED_GAP`).
    pub(crate) replay_refused: usize,
    /// (S3.7, WP-D2-07 task 3) Settled events delivered a second time by the `ext.outbox.duplicate` failpoint (0 in a
    /// build without `dev-failpoints`).
    pub(crate) duplicated: usize,
}

/// What came of one event's job ([`CommittedFeed::deliver_job`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Settled {
    /// Its job succeeded: delivered.
    Delivered,
    /// Its bucket's binding records observe nothing now: consumed with no job.
    Skipped,
    /// Its job ended `dead-letter` or `cancelled`: the outcome is on the durable job, and the cursor moves past it.
    Recorded,
    /// Not settled: delivered again later.
    Retry,
}

/// The `object.committed` consumer: the namespaces and partitions queued for delivery and the delivery port.
pub(crate) struct CommittedFeed {
    deliver: Arc<dyn Deliver>,
    spaces: Mutex<HashMap<NsKey, Space>>,
    /// The storage span spool, shared with the exec host: one `ext.hook` root line per delivery (WP-D1-07 task 6).
    spans: Arc<ExecSpans>,
    /// WP-D1-07 task 3, interim: the buckets bound to the observer; `None` binds every bucket.
    only: Option<Arc<GateBuckets>>,
    /// (WP-D2-04 task 2) The job coordinator each delivery runs under; `None` when its holder token could not be drawn,
    /// and then nothing is delivered (every event is retried).
    jobs: Option<Jobs>,
    /// The job of each event enqueued here and not yet succeeded, by namespace, partition and commit order.
    pending: Mutex<HashMap<(NsKey, u16, u64), nv_stx_types::id::JobId>>,
    /// (WP-D2-05 slice 1) Where an observer's derived output is published; `None` refuses every output
    /// (`EXT_CAPABILITY_DENIED`, the job dead-lettered, never `Done`).
    sink: Option<Arc<dyn PublicationSink>>,
    /// (S3.9 slice 3) Where a job's worker reads its source version (`read_range`); `None`: every source read answers
    /// `EXT_UNSUPPORTED`.
    source: Option<Arc<dyn SourceRead>>,
    /// (S4.24 slice 1) Where the job workers' catalog snapshots read; `None`: `EXT_UNSUPPORTED`.
    catalog: Option<Arc<dyn CatalogRead>>,
    /// (P3b-2 S2) The cursor's `updated_ns` clock: a tick with no reading skips, delivering and writing nothing.
    stamp: crate::stamp::TickStamp,
    /// (S6.25 (F)) The live view grants are minted and revalidated against; `None`: no namespace is granted.
    grant_live: Option<Box<dyn GrantLive>>,
    /// (S6.25 (F)) Namespaces handed over after the start replay, granted and probed on the next pass; (S3.4) and
    /// those whose grant was not minted or was refused, each tried again once its backoff passed.
    idle: Mutex<IdleList>,
    /// (S3.4) The lifetime of the grants this feed mints, in ms: [`GRANT_TTL`] (a test shortens it).
    grant_ttl_ms: AtomicU64,
    /// (S3.9 slice 5a) The class this feed consumes and the hook it delivers: [`FeedKind::COMMITTED`] unless built
    /// [`Self::with_kind`].
    kind: FeedKind,
    /// (S3.9 slice 5b) Dead-letter jobs whose replay was refused for a trimmed request event: not looked at again by
    /// this process (each was logged once).
    unreplayable: Mutex<std::collections::HashSet<nv_stx_types::id::JobId>>,
    /// (S3.9 slice 5b B2) How a `job.requested` job's source context is minted before it is delivered:
    /// [`RequestedMint::Off`] (the default) delivers none.
    requested_mint: RequestedMint,
    /// (S3.9 slice 5b) The node's namespace list [`Self::rescan`] reads every [`REQUESTED_RESCAN`]: set once, at the
    /// start replay's hand-over, on the `job.requested` feed only; unset, no re-scan runs.
    namespace_list: std::sync::OnceLock<NamespaceList>,
    /// (S3.7, WP-D2-07 task 3) The object-key prefixes `ext.outbox.duplicate` is armed for ([`Self::with_duplicates`]).
    #[cfg(feature = "dev-failpoints")]
    duplicate: Vec<Vec<u8>>,
}

/// (S3.9 slice 5b) A read of the node's namespace list: the namespaces of its pools' active allocations, as the start
/// replay hands them over.
pub(crate) type NamespaceList = Box<dyn Fn() -> std::io::Result<Vec<NamespaceScope>> + Send + Sync>;

/// (S3.9 slice 5b B2) How the `job.requested` feed mints each owed job's source context (`requested_mint`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RequestedMint {
    /// No mint: a requested job is never delivered (fail closed; logged, tried again).
    #[default]
    Off,
    /// The kernel's mint in its own purpose-45 transaction, as this process names it.
    #[cfg(feature = "dev-gate")]
    Host(requested_mint::MintIdentity),
    /// A test of another rule: the page's own source context stands in for the minted one (harness only).
    #[cfg(test)]
    Pass,
}

/// (S3.9 slice 5b B2) One owed requested job's mint step.
enum MintStep {
    /// The job's minted source context.
    Context(Arc<RequestContext>),
    /// (tests only) The page's own source context.
    #[cfg(test)]
    PageSource,
    /// Refused: the job ends refused with this code.
    Refused(&'static str),
    /// Not now.
    Retry,
}

impl core::fmt::Debug for CommittedFeed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CommittedFeed").finish_non_exhaustive()
    }
}

impl CommittedFeed {
    pub(crate) fn new(
        deliver: Box<dyn Deliver>,
        spans: Arc<ExecSpans>,
        stamp: crate::stamp::StampClock,
    ) -> Self {
        Self {
            deliver: Arc::from(deliver),
            spaces: Mutex::new(HashMap::new()),
            spans,
            only: None,
            jobs: Jobs::new(stamp),
            pending: Mutex::new(HashMap::new()),
            sink: None,
            source: None,
            catalog: None,
            stamp: crate::stamp::TickStamp::new(stamp, "object.committed feed"),
            grant_live: None,
            idle: Mutex::new(IdleList::default()),
            grant_ttl_ms: AtomicU64::new(GRANT_TTL.as_secs().saturating_mul(1_000)),
            kind: FeedKind::COMMITTED,
            unreplayable: Mutex::new(std::collections::HashSet::new()),
            requested_mint: RequestedMint::Off,
            namespace_list: std::sync::OnceLock::new(),
            #[cfg(feature = "dev-failpoints")]
            duplicate: Vec::new(),
        }
    }

    /// (S3.9 slice 5a) This feed consuming `kind`'s class under its own cursor and delivering its hook.
    pub(crate) fn with_kind(mut self, kind: FeedKind) -> Self {
        self.kind = kind;
        self
    }

    /// (S3.7, WP-D2-07 task 3; SEAM-20 §3.28 `ext.outbox.duplicate`, CT-ERR-30) This feed with the failpoint armed for
    /// the object keys starting with any of `prefixes` (from [`super::failpoint::outbox_duplicates_from_env`]): each
    /// such event this feed settles is delivered once more at the end of its page, after the events behind it, so the
    /// consumer sees it twice and out of order. A job port's second delivery finds the event's job already ended and
    /// calls no provider (applied once); a port without jobs is called again, and must itself apply it once.
    #[cfg(feature = "dev-failpoints")]
    pub(crate) fn with_duplicates(mut self, prefixes: Vec<Vec<u8>>) -> Self {
        self.duplicate = prefixes;
        self
    }

    /// Whether `ext.outbox.duplicate` is armed for `ev`'s key.
    #[cfg(feature = "dev-failpoints")]
    fn duplicated(&self, ev: &CommittedEvent) -> bool {
        self.duplicate.iter().any(|p| ev.key.starts_with(p))
    }

    /// (S3.4) The feed's clock (Unix ms): its job coordinator's, its tick stamp's without one; `None`: no reading
    /// (P3b-2 S2: the caller skips, nothing is dropped).
    fn clock(&self) -> Option<u64> {
        match self.jobs.as_ref() {
            Some(jobs) => jobs.clock(),
            None => self.stamp.unix_ms(),
        }
    }

    /// (S3.4) This feed's grants live `ttl` from their mint (a test's expiring grant).
    #[cfg(test)]
    pub(crate) fn set_grant_ttl(&self, ttl: Duration) {
        self.grant_ttl_ms.store(
            u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
            Ordering::Relaxed,
        );
    }

    /// (S6.25 (F)) This feed with `port` as the live view its idle namespaces' grants are minted and revalidated
    /// against.
    pub(crate) fn with_grant_live(mut self, port: Box<dyn GrantLive>) -> Self {
        self.grant_live = Some(port);
        self
    }

    /// (S3.9 slice 5b B2) This `job.requested` feed minting each owed job's source context as `mint` says.
    pub(crate) fn with_requested_mint(mut self, mint: RequestedMint) -> Self {
        self.requested_mint = mint;
        self
    }

    /// (S3.9 slice 5b B2) The source context the owed `job` of `request` (its event at `event`) runs under, minted under
    /// `scope`'s page by the kernel (`requested_mint`), or why not. Only the `job.requested` feed calls it.
    #[cfg_attr(not(feature = "dev-gate"), allow(unused_variables))]
    async fn mint_owed<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        job: nv_stx_types::id::JobId,
        request: Option<&(OutboxEventKey, super::requested_event::RequestedEvent)>,
    ) -> MintStep {
        // nv-stx7's condition 2: a requested job is never run without its event's binding
        let Some((event, request)) = request else {
            return MintStep::Refused(code_name(nv_stx_errors::ext::EXT_CAPABILITY_DENIED));
        };
        match self.requested_mint {
            RequestedMint::Off => {
                tracing::warn!(job = %job.to_text(), "job.requested feed: no source mint on this process; not delivered");
                MintStep::Retry
            }
            #[cfg(feature = "dev-gate")]
            RequestedMint::Host(id) => {
                let Some(port) = self.grant_live.as_deref() else {
                    return MintStep::Retry;
                };
                match requested_mint::mint(
                    md,
                    scope,
                    port,
                    id,
                    *event,
                    job,
                    request,
                    self.deliver.package(),
                )
                .await
                {
                    requested_mint::Minted::Context(c) => MintStep::Context(c),
                    requested_mint::Minted::Refused(code) => MintStep::Refused(code),
                    requested_mint::Minted::Retry => MintStep::Retry,
                }
            }
            #[cfg(test)]
            RequestedMint::Pass => {
                let _ = (event, request);
                MintStep::PageSource
            }
        }
    }

    /// (S6.25 (F)) After the start replay: `scopes` (the replay's namespaces) are granted and probed on the next pass;
    /// each one with an undelivered event is then drained under its grant until a commit hands over a context.
    pub(crate) fn scan_idle(&self, scopes: &[NamespaceScope]) {
        if self.grant_live.is_none() {
            return;
        }
        let Ok(mut idle) = self.idle.lock() else {
            return;
        };
        for &scope in scopes {
            // due at the first pass with a clock reading
            idle.push(scope, None, 0);
        }
    }

    /// (S3.9 slice 5b) Installs the node's namespace list [`Self::rescan`] reads, once (a second call is ignored). Only
    /// the `job.requested` feed takes one: its requests are committed by another process and wake no pass here.
    pub(crate) fn set_namespace_list(&self, list: NamespaceList) {
        if self.acks_at_enqueue() {
            let _ = self.namespace_list.set(list);
        }
    }

    /// (S3.9 slice 5b) The periodic re-scan, every [`REQUESTED_RESCAN`] from the feed's thread: reads the namespace
    /// list once and hands it to [`Self::rescan_listed`]. Nothing when no list was installed (any feed but
    /// `job.requested`, or before the start replay's hand-over).
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn rescan(&self) {
        if let Some(list) = self.namespace_list.get() {
            self.rescan_listed(list());
        }
    }

    /// (S3.9 slice 5b) One re-scan of `listed`, the namespace list just read: each listed namespace this feed does not
    /// hold or list as idle, and each it holds drained (no queued partition), goes on the idle list, due at the next
    /// pass, which mints its grant from a fresh live view and probes its partitions read-only (`adopt_idle`): only the
    /// owed ones are queued, never every partition. A namespace still queued, or already waiting on the idle list (its
    /// backoff kept), is left as it is. A failed read changes nothing (one WARN line). Returns how many it queued.
    #[cfg_attr(not(feature = "dev-gate"), allow(dead_code))]
    pub(crate) fn rescan_listed(&self, listed: std::io::Result<Vec<NamespaceScope>>) -> usize {
        let scopes = match listed {
            Ok(scopes) => scopes,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    "job.requested feed: the namespace list was not read; the namespaces it holds are kept, read again at the next re-scan"
                );
                return 0;
            }
        };
        if self.grant_live.is_none() || !self.acks_at_enqueue() {
            return 0;
        }
        // the lock order of `adopt_idle`: the idle list, then the table
        let queued = match (self.idle.lock(), self.spaces.lock()) {
            (Ok(mut idle), Ok(mut spaces)) => {
                let mut queued = 0usize;
                for &scope in &scopes {
                    let ns = ns_key(&scope);
                    if idle.entries.contains_key(&ns) {
                        continue;
                    }
                    match spaces.get(&ns) {
                        Some(s) if !s.dirty.is_empty() => continue,
                        // drained: re-adopted under a fresh grant (the dead-letter look and the job-queue resume come
                        // with it, as at the start)
                        Some(_) => {
                            spaces.remove(&ns);
                        }
                        None => {}
                    }
                    idle.push(scope, None, 0);
                    queued = queued.saturating_add(1);
                }
                queued
            }
            _ => return 0,
        };
        tracing::debug!(
            namespaces = scopes.len(),
            queued,
            "job.requested feed: namespace re-scan"
        );
        queued
    }

    /// (S3.4) `scope` had no grant this time (not minted, probe failed, refused at a page): back on the idle list, due
    /// after one more backoff step from `prev`.
    fn idle_again(&self, scope: NamespaceScope, prev: u64) {
        let backoff = next_backoff(prev);
        // P3b-2 S2: with no clock reading the namespace stays listed (never dropped), and the first pass that has one
        // stamps it due one backoff after that reading (`IdleList::take_due`), so the backoff is kept
        let due = self.clock().map(|now| now.saturating_add(backoff));
        if let Ok(mut idle) = self.idle.lock() {
            idle.push(scope, due, backoff);
        }
    }

    /// (S6.25 (F)) The idle namespaces that are due: each one no commit noted meanwhile is granted from a fresh live
    /// view, probed read-only, and its owed partitions queued under the grant. (S3.4) One whose mint failed or was
    /// refused, or whose probe failed or was refused, goes back on the idle list with its next backoff.
    async fn adopt_idle<M: MetadataAuthority>(&self, md: &M) {
        let Some(port) = self.grant_live.as_deref() else {
            return;
        };
        // P3b-2 S2: no reading, no adoption this pass (the idle list is kept for the next)
        let Some(now) = self.clock() else {
            return;
        };
        let due: Vec<Idle> = match (self.idle.lock(), self.spaces.lock()) {
            (Ok(mut idle), Ok(spaces)) => {
                // a namespace a commit noted meanwhile runs under its context
                idle.entries.retain(|ns, _| !spaces.contains_key(ns));
                idle.take_due(now)
            }
            _ => return,
        };
        if due.is_empty() {
            return;
        }
        let scopes: Vec<NamespaceScope> = due.iter().map(|i| i.scope).collect();
        let ttl = Duration::from_millis(self.grant_ttl_ms.load(Ordering::Relaxed));
        let deadline = Deadline::after(Instant::now(), ttl);
        let minted = outbox_scan::mint_grants(port, &scopes, deadline).await;
        for (entry, minted) in due.iter().zip(minted) {
            let grant = match minted {
                Minted::Grant(g) => g,
                // logged by the mint (namespace, code)
                Minted::Retry(scope) => {
                    self.idle_again(scope, entry.backoff);
                    continue;
                }
            };
            match outbox_scan::owed_partitions(md, port, &grant, self.kind.consumer).await {
                // (S3.9 slice 5b) the job.requested feed acknowledged its events at enqueue, so a namespace with no new
                // event may still owe jobs: it is adopted all the same, and its first pass resumes them from the job
                // queue (and looks for dead-letters to replay)
                Ok(owed) if owed.is_empty() && !self.acks_at_enqueue() => {}
                Ok(owed) => {
                    if entry.backoff > 0 {
                        tracing::info!(
                            namespace = %grant.namespace(),
                            namespace_epoch = grant.namespace_epoch().get(),
                            actor = ?grant.minted_by(),
                            "object.committed feed: a dropped idle namespace is re-adopted under a new grant"
                        );
                    }
                    let scope = grant.scope();
                    if !self.granted(grant, owed) {
                        self.idle_again(scope, entry.backoff);
                    }
                }
                // logged by the probe (namespace, epoch, actor)
                Err(ProbeStop::Dropped(_)) => self.idle_again(grant.scope(), entry.backoff),
                Err(ProbeStop::Failed(e)) => {
                    tracing::warn!(
                        namespace = %grant.namespace(),
                        actor = ?grant.minted_by(),
                        code = %e.code(),
                        "object.committed feed: an idle namespace's probe failed; retried after a backoff"
                    );
                    self.idle_again(grant.scope(), entry.backoff);
                }
            }
        }
    }

    /// (S6.25 (F)) Queues `owed` of `grant`'s namespace under the grant, unless a commit noted the namespace meanwhile
    /// (its context wins). (S3.4) `false` when the namespace table is full: the caller puts it back on the idle list.
    fn granted(&self, grant: OutboxScanGrant, owed: Vec<u16>) -> bool {
        let Ok(mut spaces) = self.spaces.lock() else {
            return false;
        };
        let ns = ns_key(&grant.scope());
        if spaces.contains_key(&ns) {
            return true;
        }
        if spaces.len() >= NAMESPACES_CAP {
            tracing::warn!(
                namespace = %grant.namespace(),
                "object.committed feed: namespace table full; this idle namespace is retried after a backoff"
            );
            return false;
        }
        if owed.is_empty() {
            // (S3.9 slice 5b) a job.requested namespace adopted with no new event (at the start, or at every re-scan
            // while it stays drained): no INFO line each time
            tracing::debug!(
                namespace = %grant.namespace(),
                namespace_epoch = grant.namespace_epoch().get(),
                "object.committed feed: an idle namespace is adopted under its outbox grant with nothing owed"
            );
        } else {
            tracing::info!(
                namespace = %grant.namespace(),
                namespace_epoch = grant.namespace_epoch().get(),
                actor = ?grant.minted_by(),
                partitions = owed.len(),
                "object.committed feed: an idle namespace's undelivered events are delivered under its outbox grant"
            );
        }
        spaces.insert(
            ns,
            Space {
                auth: FeedAuthority::Grant(Arc::new(grant)),
                dirty: owed.into_iter().collect(),
                resumed: false,
                // no dead-letter replay under a grant (module doc); (S3.9 slice 5b) but the job.requested feed's moves
                // no cursor, so it looks on its first pass
                revive_at: self.acks_at_enqueue().then_some(0),
                lag_logged: None,
            },
        );
        true
    }

    /// (S6.25 (F)) `ns`'s grant was refused: the namespace leaves the table (unless a commit replaced the grant), and
    /// (S3.4) goes back on the idle list, re-adopted under a new grant after its first backoff (its mint and probe
    /// succeeded, so the backoff starts again).
    fn drop_grant(&self, ns: NsKey) {
        let scope = {
            let Ok(mut spaces) = self.spaces.lock() else {
                return;
            };
            let Some(FeedAuthority::Grant(g)) = spaces.get(&ns).map(|s| &s.auth) else {
                return;
            };
            let scope = g.scope();
            spaces.remove(&ns);
            scope
        };
        self.idle_again(scope, 0);
    }

    /// The scope of one page of a namespace under `auth`: a live context's maintenance scope, or under a grant the
    /// `FeedDelivery` scope of this page's own revalidation against a fresh live view (ruling condition 1).
    async fn page_scope(&self, auth: &FeedAuthority) -> PageScope {
        // S3.4 (review H1): a job's lease steps run under this scope while its worker runs, so a job port's page gets one
        // delivery's time more
        let budget = if self.deliver.takes_job() {
            STEP_DEADLINE + JOB_PAGE_EXTRA
        } else {
            STEP_DEADLINE
        };
        let deadline = Deadline::after(Instant::now(), budget);
        match auth {
            FeedAuthority::Live { ctx, bucket } => PageScope::Ready(
                Box::new(MetadataScope::for_maintenance(ctx, deadline)),
                Some(*bucket),
            ),
            FeedAuthority::Grant(grant) => {
                let Some(port) = self.grant_live.as_deref() else {
                    return PageScope::Dropped;
                };
                let live = match port.live(grant.scope()).await {
                    Ok(l) => l,
                    Err(e) => return PageScope::Failed(e),
                };
                // SEAM-14 INV-AUZ-30: S6.25 (F) condition 1, revalidated before every page; a refusal is logged there
                match outbox_scan::delivery_scope(
                    &*live,
                    &port.local(),
                    grant,
                    self.kind.consumer,
                    deadline,
                ) {
                    Ok(s) => PageScope::Ready(Box::new(s), None),
                    Err(_) => PageScope::Dropped,
                }
            }
        }
    }

    /// (WP-D2-05 slice 1) This feed publishing its observer's derived outputs through `sink`.
    pub(crate) fn with_sink(mut self, sink: Arc<dyn PublicationSink>) -> Self {
        self.sink = Some(sink);
        self
    }

    /// (S3.9 slice 3) This feed answering its job workers' source reads through `source`.
    pub(crate) fn with_source(mut self, source: Arc<dyn SourceRead>) -> Self {
        self.source = Some(source);
        self
    }

    /// (S4.24 slice 1) This feed answering its job workers' catalog snapshots through `catalog`.
    pub(crate) fn with_catalog(mut self, catalog: Arc<dyn CatalogRead>) -> Self {
        self.catalog = Some(catalog);
        self
    }

    /// WP-D1-07 task 3, interim: only the buckets `only` lists are delivered; another bucket's event is consumed with no
    /// provider call, no span and no job (the empty plan, SEAM-16 INV-EXT-38), and so is an event whose bucket record is
    /// gone (its name is then unknown). `None` delivers every bucket's events.
    pub(crate) fn with_buckets(mut self, only: Option<Arc<GateBuckets>>) -> Self {
        self.only = only;
        self
    }

    /// This feed with `jobs` as its job coordinator (a test's clock and holder).
    #[cfg(test)]
    pub(crate) fn with_jobs(mut self, jobs: Jobs) -> Self {
        self.jobs = Some(jobs);
        self
    }

    /// (S3.9 slice 5b) How many namespaces the feed holds (its table) and lists idle.
    #[cfg(test)]
    pub(crate) fn tracked(&self) -> (usize, usize) {
        (
            self.spaces.lock().map_or(0, |s| s.len()),
            self.idle.lock().map_or(0, |i| i.entries.len()),
        )
    }

    /// The job of the event at (`ns`'s tenant and namespace, `partition`, `order`), while it has not succeeded.
    #[cfg(test)]
    pub(crate) fn pending_job(
        &self,
        ns: NsKey,
        partition: u16,
        order: u64,
    ) -> Option<nv_stx_types::id::JobId> {
        self.pending
            .lock()
            .ok()
            .and_then(|p| p.get(&(ns, partition, order)).copied())
    }

    /// The registered code name a refused lease step names on its span line (S3.7), `None` when it was not refused.
    fn refused<T>(r: &Result<T, nv_stx_errors::NvStxError>) -> Option<&'static str> {
        r.as_ref().err().and_then(|e| e.code().name())
    }

    /// Records one step `ev`'s job took under `lease` as an `ext.job.<step>` root line (S3.7, WP-D2-07 task 1), timed
    /// from `at`; only when the port names its package, as [`Self::deliver_one`] records the delivery itself. `code` is
    /// the registered code name of a refusal.
    fn lease_step(
        &self,
        ev: &CommittedEvent,
        lease: &super::jobs::Lease,
        at: (u64, Instant),
        ok: bool,
        step: spans::JobStepSpan,
    ) {
        if self.deliver.package().is_none() {
            return;
        }
        let took = u64::try_from(at.1.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if let Some(span) = spans::span_id() {
            self.spans.record(&spans::job_line(
                span,
                ev.operation_id,
                at.0,
                took,
                ok,
                step,
                ev.generation,
                spans::JobSpan {
                    job: lease.job,
                    fence: lease.fence,
                    attempt: lease.attempt,
                },
            ));
        }
    }

    /// Delivers `ev` and, when the port names its package, records the call as an `ext.hook` root line (WP-D1-07 task
    /// 6; SEAM-18 §3.14): hook `object.committed`, mode `async`, the outcome, and the commit as its correlation. A
    /// failed delivery is a `failed` span, and so is an observer's own error; each retry of an event is its own line.
    async fn deliver_one<M: MetadataAuthority>(
        &self,
        ev: &CommittedEvent,
        job: JobStep<'_, M>,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        let Some(package) = self.deliver.package_of(ev) else {
            return self.call_port(ev, job).await;
        };
        // S3.7 (WP-D2-07 task 4): the lease this attempt runs under, named on its line; the binding generation is the
        // one the worker runs under, the bucket's binding the event carries (`observe`'s `WorkerKey`), null for a bucket
        // with no binding records. Never the lease's: the feed enqueues its jobs with no binding, so that reads 0.
        let lease = job.lease;
        let delivered = spans::Delivered {
            version: ev.generation,
            job: Some(spans::JobSpan {
                job: lease.job,
                fence: lease.fence,
                attempt: lease.attempt,
            }),
        };
        let binding_generation = ev.binding.as_deref().map(|b| b.generation);
        let (start_ns, started) = (spans::now_unix_ns(), Instant::now());
        let (delivery, outcome, output) = self.call_port(ev, job).await;
        let took = u64::try_from(started.elapsed().as_nanos()).unwrap_or(u64::MAX);
        if let Some(span) = spans::span_id() {
            self.spans.record(&spans::hook_line(
                span,
                ev.operation_id,
                start_ns,
                took,
                outcome == ACK,
                &spans::HookSpan {
                    hook: "object.committed",
                    package,
                    mode: "async",
                    outcome,
                    binding_generation,
                    receipt: None,
                    release: None,
                },
                Some(&delivered),
            ));
        }
        (delivery, outcome, output)
    }

    /// (S3.4) Calls the port for `ev`. A port that takes jobs runs on a thread of its own with a [`ChannelLease`], while
    /// this task runs each heartbeat and checkpoint its worker asks for through the coordinator under `job`'s lease, so a
    /// worker learns of a cancel or a takeover from the coordinator's record. The coordinator checks that record again
    /// when the feed ends the job, whatever the worker asked or saw (owner constraint of 12 November 2026). Any other port
    /// is called in place.
    async fn call_port<M: MetadataAuthority>(
        &self,
        ev: &CommittedEvent,
        job: JobStep<'_, M>,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        if !self.deliver.takes_job() {
            return self.deliver.deliver_output(ev);
        }
        let (tx, mut steps) = tokio::sync::mpsc::channel::<LeaseCall>(1);
        let (done_tx, mut done) = tokio::sync::oneshot::channel();
        let (port, event) = (Arc::clone(&self.deliver), ev.clone());
        let spawned = std::thread::Builder::new()
            .name("ext-committed-job".into())
            .spawn(move || {
                let lease = ChannelLease { tx };
                let _ = done_tx.send(port.deliver_job(&event, &lease));
            });
        if spawned.is_err() {
            tracing::warn!(
                "object.committed feed: the job delivery thread did not start; delivered again"
            );
            return (Delivery::Retry, "ERR_INTERNAL", None);
        }
        // S3.9 slice 3: a source read that was not answered now (retryable) makes the delivery a retry, whatever the
        // worker answered without those bytes, so a summary is never lost to an outage
        let mut read_retry = false;
        // S3.9 slice 3 (#2987 review M2, XO MAJOR): a source read refused for good, after which the worker answered
        // with no output, ends the job refused (dead-lettered), never `succeeded` with its output missing
        let mut read_refused = false;
        // S4.24 slice 1: the job's catalog snapshot, kept here (never the worker's): when its lease ends, the timestamp
        // its first page read at (rider (a): every later page pins it) and the last key it answered (C2: the cursor
        // a scan names must be this one)
        let mut snapshot: Option<Snapshot> = None;
        loop {
            tokio::select! {
                r = &mut done => {
                    let r = r.unwrap_or((Delivery::Retry, "ERR_INTERNAL", None));
                    if read_retry && r.0 == Delivery::Delivered {
                        tracing::warn!("object.committed feed: a job's source read was not answered now; delivered again");
                        return (Delivery::Retry, "EXT_DEPENDENCY_UNAVAILABLE", None);
                    }
                    if read_refused && r.0 == Delivery::Delivered && r.2.is_none() {
                        tracing::warn!("object.committed feed: a job's source read was refused and it answered no output; dead-lettered");
                        return (Delivery::Refused, "EXT_HANDLE_INVALID", None);
                    }
                    return r;
                }
                Some((step, reply)) = steps.recv() => {
                    let at = (spans::now_unix_ns(), Instant::now());
                    // the span line of a step under the lease: (step, ok, refusal code); a read has none
                    let mut span: Option<(&'static str, bool, Option<&'static str>)> = None;
                    let r = match step {
                        LeaseStep::Heartbeat => {
                            let b = job
                                .jobs
                                .heartbeat(job.md, job.scope, job.bucket, job.lease)
                                .await;
                            span = Some(("heartbeat", b.is_ok(), Self::refused(&b)));
                            b.map(|_| StepAnswer::Done).map_err(|e| step_refused(&e))
                        }
                        LeaseStep::Checkpoint(p) => {
                            // slice 5b: the worker's checkpoint is rate bounded; the feed's own outcome write is not
                            let c = job
                                .jobs
                                .worker_checkpoint(job.md, job.scope, job.bucket, job.lease, &p)
                                .await;
                            span = Some(("checkpoint", c.is_ok(), Self::refused(&c)));
                            c.map(|_| StepAnswer::Done).map_err(|e| step_refused(&e))
                        }
                        // S3.2 output methods: the output port's grant read, under the job's own namespace scope; a
                        // read, not a step under the lease, so it has no span line
                        LeaseStep::Grant(g) => read_destination_grant(job.md, job.scope, g)
                            .await
                            .map(StepAnswer::Grant)
                            .map_err(|e| step_refused(&e)),
                        // S3.9 slice 3: the event's own committed generation, read as the job (never the key's current)
                        LeaseStep::CatalogOpen => self.catalog_open(&job, &mut snapshot).await,
                        LeaseStep::CatalogScan { after, limit, max_bytes } => {
                            self.catalog_scan(&job, ev, &mut snapshot, after, limit, max_bytes).await
                        }
                        LeaseStep::CatalogClose => {
                            snapshot = None;
                            Ok(StepAnswer::Done)
                        }
                        // S4.25 task 2: a delete proposal, resolved at the open snapshot and rechecked by the sink
                        LeaseStep::ProposeDelete(key) => {
                            self.propose_delete(&job, ev, snapshot.as_ref(), key).await
                        }
                        // S3.9 (CT-EXT-38): the output port's lease check, a read of the job record and its binding's
                        // rows; no write, so no span line
                        LeaseStep::Fence => job
                            .jobs
                            .check_lease(job.md, job.scope, job.lease)
                            .await
                            .map(|()| StepAnswer::Done)
                            .map_err(|e| step_refused(&e)),
                        LeaseStep::Read { offset, len } => match self.source.as_ref() {
                            None => Err(ExtError::Unsupported),
                            Some(source) => match source.read(job.ctx, ev, offset, len).await {
                                Ok(b) => Ok(StepAnswer::Bytes(b)),
                                Err(SourceReadError::Refused) => {
                                    read_refused = true;
                                    tracing::warn!("object.committed feed: a job worker's source read was refused");
                                    Err(ExtError::HandleInvalid)
                                }
                                Err(SourceReadError::Retry) => {
                                    read_retry = true;
                                    tracing::warn!("object.committed feed: a job worker's source read is not available now");
                                    Err(ExtError::DependencyUnavailable)
                                }
                            },
                        },
                    };
                    // S3.7 (WP-D2-07 task 1): the worker's step under the job's lease
                    if let Some((name, ok, code)) = span {
                        self.lease_step(
                            ev,
                            job.lease,
                            at,
                            ok,
                            spans::JobStepSpan {
                                step: name,
                                by: "worker",
                                code,
                            },
                        );
                    }
                    let _ = reply.send(r);
                }
            }
        }
    }

    /// (S4.25 task 2; SEAM-16 §3.12.4 0x000E, §3.15 `MutationProposal::Delete`) A job's proposal to delete `key` of its
    /// own bucket as its open catalog snapshot sees it. The snapshot must have read a page and be within its lease
    /// (else `ERR_SNAPSHOT_EXPIRED`), and the job's lease is checked (and renewed) through the coordinator first. The
    /// version is the event's own for the event's key, or (S4.25 sweep) for another key the one this snapshot's page
    /// served it at (a key not served: absent; that version no longer current at the delete: absent); the sink
    /// rechecks and applies the delete of exactly that version. A refusal is answered to the worker; a deferral (the sink's `Retry`, or no
    /// source context to apply under) is `EXT_DEPENDENCY_UNAVAILABLE`, nothing deleted; no catalog or no sink:
    /// `EXT_UNSUPPORTED`.
    async fn propose_delete<M: MetadataAuthority>(
        &self,
        job: &JobStep<'_, M>,
        ev: &CommittedEvent,
        snapshot: Option<&Snapshot>,
        key: Vec<u8>,
    ) -> Result<StepAnswer, ExtError> {
        use nv_stx_extension::broker::job::ProposalAnswer;
        use nv_stx_extension_api::publication::{
            MutationOutcome, MutationProposal, MutationRequest,
        };
        let (true, Some(sink)) = (self.catalog.is_some(), self.sink.as_ref()) else {
            return Err(ExtError::Unsupported);
        };
        let Some(snap) = snapshot else {
            return Err(ExtError::HandleInvalid);
        };
        if snap.at.is_none() {
            return Err(ExtError::SnapshotExpired);
        }
        if std::time::Instant::now() >= snap.expires {
            return Err(ExtError::SnapshotExpired);
        }
        // as publish_output: a namespace delivered under an outbox grant has no source context to apply under
        let Some(ctx) = job.ctx else {
            tracing::warn!(
                "object.committed feed: a delete proposal under an outbox grant (no source context); deferred"
            );
            return Err(ExtError::DependencyUnavailable);
        };
        if let Err(e) = job
            .jobs
            .heartbeat(job.md, job.scope, job.bucket, job.lease)
            .await
        {
            return Err(step_refused(&e));
        }
        // HARD RULE (XO, 23 Nov 2026): the target is the event's own version, fixed across redeliveries, never one
        // resolved afresh at a redelivery's snapshot (that would find a client's later write, or the next version)
        let sweep = key != ev.key;
        let (generation, null_version) = if sweep {
            // (S4.25 sweep, SEAM-03 owner's conditions) another key: only one this snapshot's pages served, at the
            // version that page read (the delete's transaction requires it still current); a key never served is
            // absent, nothing deleted, never resolved at the live head
            match snap.served.get(&key) {
                Some(v) => (v.generation, v.null_version),
                None => {
                    tracing::info!(
                        "object.committed feed: a job's delete proposal names a key its snapshot did not serve; absent"
                    );
                    return Ok(StepAnswer::Proposal(ProposalAnswer::Absent));
                }
            }
        } else {
            // the version row was absent when the event was read: nothing of it to delete
            if ev.version_kind == 0 {
                return Ok(StepAnswer::Proposal(ProposalAnswer::Absent));
            }
            (ev.generation, ev.version_kind == 1)
        };
        let req = MutationRequest {
            proposal: MutationProposal::Delete {
                bucket: ev.bucket_id,
                key,
                generation,
                null_version,
            },
            job: JobFence {
                job: *job.lease.job.as_bytes(),
                fence: job.lease.fence,
            },
            invoker: ev.invoker,
            grant: output_grant(ev.binding.as_deref()),
        };
        match sink.apply_mutation(ctx, &req).await {
            Ok(MutationOutcome::Applied) => {
                tracing::info!("object.committed feed: a job's delete proposal applied");
                Ok(StepAnswer::Proposal(ProposalAnswer::Applied))
            }
            Ok(MutationOutcome::Absent) => Ok(StepAnswer::Proposal(ProposalAnswer::Absent)),
            // (S4.25 sweep) the served version is no longer the key's current one (a client's write since the page):
            // nothing deleted, and the proposal is absent, never a delete of the newer version
            Err(PublishFailure::Refused(code))
                if sweep && code == nv_stx_errors::io::IO_PRECONDITION_FAILED =>
            {
                tracing::info!(
                    "object.committed feed: a job's delete proposal names a version no longer current; absent"
                );
                Ok(StepAnswer::Proposal(ProposalAnswer::Absent))
            }
            Err(PublishFailure::Fenced) => Err(ExtError::LeaseFenced),
            Err(PublishFailure::Refused(code)) => {
                tracing::info!(code = %code, "object.committed feed: a job's delete proposal refused; nothing deleted");
                Ok(StepAnswer::Proposal(ProposalAnswer::Refused(code_name(
                    code,
                ))))
            }
            Err(PublishFailure::Retry(code)) => {
                tracing::warn!(code = %code, "object.committed feed: a job's delete proposal deferred; nothing deleted");
                Err(ExtError::DependencyUnavailable)
            }
        }
    }

    /// (S4.24 slice 1) Opens the job's catalog snapshot: the job's lease is checked (and renewed) through the
    /// coordinator first, then the snapshot's lease is the earlier of SEAM-03's hold (`MAX_SNAPSHOT_HOLD`) and what a
    /// renewal guarantees of the job's lease (`LEASE_MS - RENEW_MIN_MS`), so it never outlives the job's lease. Its
    /// timestamp is pinned by its first page. No catalog: `EXT_UNSUPPORTED`; a lease the coordinator no longer holds:
    /// `ERR_SNAPSHOT_EXPIRED` (SEAM-20 owner's condition 1).
    async fn catalog_open<M: MetadataAuthority>(
        &self,
        job: &JobStep<'_, M>,
        snapshot: &mut Option<Snapshot>,
    ) -> Result<StepAnswer, ExtError> {
        if self.catalog.is_none() {
            return Err(ExtError::Unsupported);
        }
        if let Err(e) = job
            .jobs
            .heartbeat(job.md, job.scope, job.bucket, job.lease)
            .await
        {
            return Err(snapshot_refusal(&e));
        }
        let ttl = snapshot_ttl();
        *snapshot = Some(Snapshot {
            expires: std::time::Instant::now() + ttl,
            at: None,
            last: None,
            served: BTreeMap::new(),
        });
        Ok(StepAnswer::Ttl(ttl))
    }

    /// (S4.24 slice 1) One page of the open catalog snapshot: past its lease, or with the job's lease gone,
    /// `ERR_SNAPSHOT_EXPIRED` and no rows (the snapshot is dropped); a cursor that is not the last key this snapshot
    /// answered is refused (`EXT_HANDLE_INVALID`, C2); then the page through [`CatalogRead`] at the pinned timestamp.
    async fn catalog_scan<M: MetadataAuthority>(
        &self,
        job: &JobStep<'_, M>,
        ev: &CommittedEvent,
        snapshot: &mut Option<Snapshot>,
        after: Option<Vec<u8>>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<StepAnswer, ExtError> {
        let Some(catalog) = self.catalog.as_ref() else {
            return Err(ExtError::Unsupported);
        };
        let Some(snap) = snapshot.as_mut() else {
            return Err(ExtError::HandleInvalid);
        };
        if let Err(e) = snap.check(after.as_deref(), std::time::Instant::now()) {
            if e == ExtError::SnapshotExpired {
                *snapshot = None;
            }
            return Err(e);
        }
        // the job's lease, on every page (renewed through the coordinator; gone: the snapshot ends)
        if let Err(e) = job
            .jobs
            .heartbeat(job.md, job.scope, job.bucket, job.lease)
            .await
        {
            *snapshot = None;
            return Err(snapshot_refusal(&e));
        }
        let page = catalog
            .page(
                job.ctx,
                ev.bucket_id,
                snap.at,
                after.as_deref(),
                PageBound {
                    limit,
                    max_bytes,
                    until: snap.expires,
                },
            )
            .await;
        match page {
            Ok((at, host)) => {
                // (S4.25 sweep) one version per row, or the page is not served (fail closed: nothing deletable)
                if host.versions.len() != host.page.rows.len() {
                    tracing::warn!(
                        "object.committed feed: a catalog page without one version per row; refused"
                    );
                    *snapshot = None;
                    return Err(ExtError::HandleInvalid);
                }
                snap.serve(&host);
                let page = host.page;
                snap.at = Some(at);
                // (S4.24 slice 2) the next page's cursor: the host's resume key when the page ended past its last row
                // (the broker checks it is after that row), else the last row
                if let Some(k) = page
                    .resume
                    .clone()
                    .or_else(|| page.rows.last().map(|r| r.key.clone()))
                {
                    snap.last = Some(k);
                }
                Ok(StepAnswer::Page(page))
            }
            Err(CatalogReadError::Expired) => {
                *snapshot = None;
                Err(ExtError::SnapshotExpired)
            }
            Err(CatalogReadError::Refused) => {
                *snapshot = None;
                Err(ExtError::HandleInvalid)
            }
            Err(CatalogReadError::Retry) => Err(ExtError::DependencyUnavailable),
        }
    }

    /// (WP-D2-05 slice 1) Publishes the observer's `output` for `ev` under the job's `lease` (SEAM-16 §3.15,
    /// INV-EXT-26/33): through the sink, in the source version's bucket, under the job's fence. `None` when the lease
    /// was lost (the job's fence moved: nothing was published and the event is delivered again); otherwise how the
    /// delivery ends. With no sink every output is refused for good.
    async fn publish_output(
        &self,
        ctx: Option<&RequestContext>,
        ns: NsKey,
        lease: &super::jobs::Lease,
        ev: &CommittedEvent,
        output: DerivedOutput,
    ) -> Option<(Delivery, &'static str)> {
        // merge of WP-D2-05 with S6.25 (F): a namespace delivered under an outbox grant has no source context, and the
        // sink publishes only under one. Nothing is published and the event is delivered again (the job is not ended,
        // no attempt is spent) until a commit hands the namespace a context.
        let Some(ctx) = ctx else {
            tracing::warn!(
                "object.committed feed: a derived output under an outbox grant (no source context); not published, delivered again"
            );
            return None;
        };
        let Some(sink) = self.sink.as_ref() else {
            tracing::warn!(
                "object.committed feed: an output with no publication sink; refused (dead-lettered)"
            );
            return Some((Delivery::Refused, "EXT_CAPABILITY_DENIED"));
        };
        let Some(idempotency) = self.kind.idempotency(&ns.1, ev) else {
            return Some((Delivery::Retry, "ERR_INTERNAL"));
        };
        let proposal = DerivedOutputProposal {
            bucket: ev.bucket_id,
            source_key: ev.key.clone(),
            // S3.5 slice 3b-ii: the committed version's own generation, the exact source a lineage record names
            source_generation: ev.generation,
            // SEAM-16 INV-EXT-15: (S3.9 P5, nv-stx6's ruling (c)) the source's public versionId and kind come from the
            // version row this page read, never from the worker
            source_version: source_version(ev),
            output,
            idempotency,
            job: JobFence {
                job: *lease.job.as_bytes(),
                fence: lease.fence,
            },
            invoker: ev.invoker,
            // S3.5 part (c): the grant pointer of the binding this job runs under, as the page read it
            grant: output_grant(ev.binding.as_deref()),
        };
        match sink.publish_derived(ctx, &proposal).await {
            Ok(v) => {
                tracing::info!(
                    replayed = v.replayed,
                    length = v.length,
                    "object.committed feed: derived output published"
                );
                Some((Delivery::Delivered, ACK))
            }
            Err(PublishFailure::Fenced) => {
                tracing::warn!(
                    "object.committed feed: the job's fence moved; nothing published, delivered again"
                );
                None
            }
            Err(PublishFailure::Refused(code)) => {
                tracing::warn!(code = %code, "object.committed feed: derived output refused; dead-lettered (the PUT stands)");
                Some((Delivery::Refused, code_name(code)))
            }
            Err(PublishFailure::Retry(code)) => {
                tracing::warn!(code = %code, "object.committed feed: derived output not published; retried");
                Some((Delivery::Retry, code_name(code)))
            }
        }
    }

    /// WP-D2-04 task 2: `ev`, at `order` of `partition`, delivered as one HookDelivery job (module doc, step 2). The
    /// event is delivered only once its job is `running` under this holder's lease, and counts as delivered only when the
    /// job finished `succeeded` under that lease. (Slice 4) A job that ended `dead-letter` (its attempts spent, or
    /// refused for good) or `cancelled` is [`Settled::Recorded`]: the event is accounted for by that durable job and the
    /// partition moves past it. Every other refused or failed step leaves it to be delivered again.
    #[allow(
        clippy::too_many_arguments,
        reason = "one call site; the page's scope, bucket and position"
    )]
    async fn deliver_job<M: MetadataAuthority>(
        &self,
        md: &M,
        (ctx, node): (Option<&RequestContext>, AuditNode),
        scope: &MetadataScope,
        bucket: BucketId,
        ns: NsKey,
        partition: u16,
        order: u64,
        (plan, ev): (Plan, &CommittedEvent),
    ) -> Settled {
        let at = (ns, partition, order);
        let known = self.pending.lock().ok().and_then(|p| p.get(&at).copied());
        // part 2: an event whose job exists is recorded work and runs on; a new one follows its bucket's records
        // (`plan`, read with the page), and only a bucket without records keeps the list's answer
        let bound = known.is_some()
            || match plan {
                Plan::Run => true,
                Plan::NoRecords => false,
                Plan::Empty => return Settled::Skipped,
                Plan::Refuse(code) => {
                    // SEAM-16 INV-EXT-18: a binding that must observe the event cannot now; it is held, never dropped
                    tracing::warn!(code = %code, "object.committed feed: the bucket's binding cannot take the event now; held");
                    return Settled::Retry;
                }
            };
        if !bound && self.only.as_deref().is_some_and(|g| !g.lists(&ev.bucket)) {
            return Settled::Delivered;
        }
        let Some(jobs) = self.jobs.as_ref() else {
            tracing::warn!("object.committed feed: no job coordinator; not delivered");
            return Settled::Retry;
        };
        // S4.23 slice 1c (review M1/M2 on #2282, promoted by the XO): a recorded job of a bucket with records runs only
        // under its own binding (`binding_gate::bound_from` names an active one, or one disabled with drain). With none:
        // `Refuse` (a binding that must see it cannot now) holds it (SEAM-16 INV-EXT-18); otherwise no binding may run it
        // (removed, disabled with cancel, suspended or revoked), so the job is cancelled durably (§3.18.1) and recorded:
        // never delivered under the port's own key and `{}`, and never left to stop the partition
        if let Some(j) = known
            && plan != Plan::NoRecords
            && ev.binding.is_none()
        {
            if let Plan::Refuse(code) = plan {
                tracing::warn!(code = %code, "object.committed feed: a recorded job's binding cannot run it now; held");
                return Settled::Retry;
            }
            tracing::warn!(job = ?j, "object.committed feed: no binding may run a recorded job any more; cancelled");
            return cancel_recorded(jobs, md, scope, bucket, j, node).await;
        }
        // S3.9 (CT-EXT-34/38, the existing fence path): a recorded job of an earlier generation of its binding runs on
        // under the binding's current one, rebound first (Job field 21 moved, its old lease fenced) so a fresh worker
        // of that generation claims it; a recorded job of another binding (its own was removed) is one no binding may
        // run, cancelled as above. A job recorded with no binding (before S3.9) runs as before
        if let (Some(j), Some(b)) = (known, ev.binding.as_deref())
            && let Ok(Some(r)) = jobs.read(md, scope, j).await
            && !r.binding_id.is_empty()
        {
            if r.binding_id.as_slice() != b.binding.as_slice() {
                tracing::warn!(job = ?j, "object.committed feed: a recorded job's binding is gone; cancelled");
                return cancel_recorded(jobs, md, scope, bucket, j, node).await;
            }
            if r.binding_generation < b.generation
                && let Err(e) = jobs
                    .rebind(md, scope, bucket, j, &b.binding, b.generation)
                    .await
            {
                // an ended job settles at its claim below; a live lease elsewhere refuses the claim too
                tracing::warn!(code = %e.code(), job = ?j, "object.committed feed: a recorded job was not rebound");
            }
        }
        let job = match known {
            Some(j) => j,
            None => {
                // slice 5: the §3.18.3 key of this version's delivery; never the event's ID or order
                let Some(idempotency) = self.kind.idempotency(&ns.1, ev) else {
                    return Settled::Retry;
                };
                let input = JobInput {
                    // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the job records the binding and generation it runs under
                    // (Job fields 20/21), the fence a cancel's generation bump moves past
                    binding: ev.binding.as_deref().map(|b| (b.binding, b.generation)),
                    hook: self.kind.hook,
                    partition,
                    order,
                    commit_id: Some(ev.operation_id.to_be_bytes()),
                    idempotency,
                };
                match jobs.enqueue(md, scope, bucket, input).await {
                    Ok(j) => {
                        if let Ok(mut p) = self.pending.lock()
                            && p.len() < PENDING_CAP
                        {
                            p.insert(at, j);
                        }
                        j
                    }
                    Err(e) => {
                        tracing::warn!(code = %e.code(), "object.committed feed: the event's job was not enqueued");
                        return Settled::Retry;
                    }
                }
            }
        };
        // S3.7 (WP-D2-07 task 1): each step the job takes under its lease is a span line (`lease_step`); a claim that
        // was refused has no lease to name, so only a granted lease is recorded
        let feed = |step: &'static str, code: Option<&'static str>| spans::JobStepSpan {
            step,
            by: "feed",
            code,
        };
        let at = (spans::now_unix_ns(), Instant::now());
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) a job recorded with no binding (a requested job enqueued before its
        // binding was read, or before S3.9) is bound to the binding this delivery runs under in the claim's own
        // transaction, before any worker holds its lease, so every job that can reach a publication carries fields 20/21
        let binding = ev.binding.as_deref().map(|b| (b.binding, b.generation));
        let lease = match jobs.claim_bound(md, scope, bucket, job, binding).await {
            Ok(l) => {
                self.lease_step(ev, &l, at, true, feed("lease", None));
                // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) the lease of a job under a binding checks that binding's
                // generation at every checkpoint and output call: its rows live in the event's bucket
                match ev.binding {
                    Some(_) => l.bound_in(ev.bucket_id),
                    None => l,
                }
            }
            Err(_) => {
                // a job whose finish committed although its commit answered an error is not claimable again: it is
                // delivered, so the partition moves on instead of stopping at it (review M1)
                let ended = match jobs.read(md, scope, job).await {
                    Ok(Some(j)) => match j.job_state() {
                        Some(JobState::Succeeded) => Some(Settled::Delivered),
                        // slice 4: a recorded outcome, not a lost event
                        Some(JobState::DeadLetter | JobState::Cancelled) => Some(Settled::Recorded),
                        _ => None,
                    },
                    _ => None,
                };
                if let Some(settled) = ended {
                    return settled;
                }
                return Settled::Retry;
            }
        };
        let at = (spans::now_unix_ns(), Instant::now());
        let beat = jobs.heartbeat(md, scope, bucket, &lease).await;
        self.lease_step(
            ev,
            &lease,
            at,
            beat.is_ok(),
            feed("heartbeat", Self::refused(&beat)),
        );
        if beat.is_err() {
            return Settled::Retry;
        }
        let step = JobStep {
            jobs,
            md,
            scope,
            bucket,
            lease: &lease,
            ctx,
        };
        let (delivery, outcome, output) = self.deliver_one(ev, step).await;
        // WP-D2-05 slice 1: an output is published under this lease before the job ends; an answer that was not a
        // delivery never publishes
        let (delivery, outcome) = match (delivery, output) {
            (Delivery::Delivered, Some(o)) => {
                // the output proposal: published (OK), refused for good or for now (its code), or the fence moved
                // (FAILED with no code: nothing was published)
                let at = (spans::now_unix_ns(), Instant::now());
                let published = self.publish_output(ctx, ns, &lease, ev, o).await;
                let (ok, code) = match published {
                    Some((Delivery::Delivered, _)) => (true, None),
                    Some((_, code)) => (false, Some(code)),
                    None => (false, None),
                };
                self.lease_step(ev, &lease, at, ok, feed("output", code));
                match published {
                    Some(d) => d,
                    None => return Settled::Retry,
                }
            }
            (d, _) => (d, outcome),
        };
        // the checkpoint records what the observer answered; a lease lost meanwhile refuses it, and the event is then
        // delivered again (at least once, SEAM-16 INV-EXT-34)
        let at = (spans::now_unix_ns(), Instant::now());
        let checkpoint = jobs
            .checkpoint(md, scope, bucket, &lease, outcome.as_bytes())
            .await;
        self.lease_step(
            ev,
            &lease,
            at,
            checkpoint.is_ok(),
            feed("checkpoint", Self::refused(&checkpoint)),
        );
        if checkpoint.is_err() {
            return Settled::Retry;
        }
        let how = match delivery {
            Delivery::Delivered => Finish::Done,
            Delivery::Retry => Finish::Retry(outcome),
            // slice 5: a refusal is recorded once, never retried or replayed
            Delivery::Refused => Finish::Refused(outcome),
        };
        let at = (spans::now_unix_ns(), Instant::now());
        let finished = jobs.finish(md, scope, bucket, &lease, how, node).await;
        self.lease_step(
            ev,
            &lease,
            at,
            finished.is_ok(),
            feed("finish", Self::refused(&finished)),
        );
        let settled = match finished {
            Ok(JobState::Succeeded) => Settled::Delivered,
            Ok(JobState::DeadLetter) => Settled::Recorded,
            Ok(_) | Err(_) => return Settled::Retry,
        };
        // the event's job stays in `pending` until the cursor has moved past it ([`Self::drain_page`]), so a failed
        // cursor commit settles it again from its durable job and never enqueues a second one (review M4)
        settled
    }

    /// (S3.9 slice 5b) Whether this feed acknowledges an event once its job is durably enqueued, not once the job ends:
    /// the `job.requested` feed (SEAM-03 owner nv-stx5's condition 2 of 18 November 2026). Its jobs are then delivered
    /// from the job rows ([`Self::deliver_owed`]), never from the page that enqueued them.
    fn acks_at_enqueue(&self) -> bool {
        self.kind.class == EventClass::JobRequested
    }

    /// (S3.9 slice 5b) Step 2 of a feed that acknowledges at enqueue: the request event `ev` at `order` of `partition`
    /// becomes its job, whose ID is the request's own CommitId (the job ID the POST answered; nv-stx's ruling: one event,
    /// one job), and the job is remembered as owed for [`Self::deliver_owed`]. `true` once the job row is committed
    /// (the event may then be acknowledged); `false` leaves the event unacknowledged (read again next pass): the job was
    /// not enqueued, or this process tracks [`PENDING_CAP`] owed jobs already, so the cursor never passes a job it does
    /// not track.
    #[allow(
        clippy::too_many_arguments,
        reason = "one call site; the page's scope, bucket and position"
    )]
    async fn enqueue_requested<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        ns: NsKey,
        partition: u16,
        order: u64,
        ev: &CommittedEvent,
    ) -> bool {
        let at = (ns, partition, order);
        let Ok((known, full)) = self
            .pending
            .lock()
            .map(|p| (p.contains_key(&at), p.len() >= PENDING_CAP))
        else {
            return false;
        };
        if known {
            return true;
        }
        if full {
            tracing::warn!(
                partition,
                order,
                "job.requested feed: owed jobs at their cap; the request is enqueued on a later pass"
            );
            return false;
        }
        let Some(jobs) = self.jobs.as_ref() else {
            tracing::warn!("job.requested feed: no job coordinator; not enqueued");
            return false;
        };
        let commit = ev.operation_id.to_be_bytes();
        let (Ok(id), Some(idempotency)) = (
            nv_stx_types::id::JobId::from_bytes(commit),
            self.kind.idempotency(&ns.1, ev),
        ) else {
            return false;
        };
        let input = JobInput {
            // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) a requested job records the binding and generation its page read
            // (Job fields 20/21) as a committed job does, so a cancel fences it; one enqueued with none is bound at
            // its claim (`Jobs::claim_bound`)
            binding: ev.binding.as_deref().map(|b| (b.binding, b.generation)),
            hook: self.kind.hook,
            partition,
            order,
            commit_id: Some(commit),
            idempotency,
        };
        match jobs.enqueue_as(md, scope, bucket, input, id).await {
            Ok(j) => {
                // a request met again (its key resolved to its job) is owed once, at the position its row names
                if let Ok(mut p) = self.pending.lock()
                    && !p.values().any(|v| *v == j)
                {
                    p.insert(at, j);
                }
                true
            }
            Err(e) => {
                tracing::warn!(code = %e.code(), job = %id.to_text(), "job.requested feed: the request's job was not enqueued");
                false
            }
        }
    }

    /// (S3.9 slice 5b) Delivers the owed jobs of `ns`'s `partition` (enqueued, resumed or replayed and not yet settled), in
    /// commit order, each from its own job row and the request event it names, read together in one transaction
    /// ([`owed_read`]), and each under a fresh page scope. At most [`OWED_PER_PASS`] a pass; the first one not settled
    /// stops the partition until the next pass. A job whose event the retention trim removed, or whose row and event do
    /// not name each other, is refused for good (dead-lettered with its reason), never delivered without its event.
    async fn deliver_owed<M: MetadataAuthority>(
        &self,
        md: &M,
        auth: &FeedAuthority,
        ns: NsKey,
        partition: u16,
        run: &mut FeedRun,
    ) -> Result<(), Option<NvStxError>> {
        let owed: Vec<(u64, nv_stx_types::id::JobId)> = match self.pending.lock() {
            Ok(p) => {
                let mut o: Vec<_> = p
                    .iter()
                    .filter(|((n, q, _), _)| *n == ns && *q == partition)
                    .map(|((_, _, o), j)| (*o, *j))
                    .collect();
                o.sort_unstable_by_key(|(o, _)| *o);
                o.truncate(OWED_PER_PASS);
                o
            }
            Err(_) => return Ok(()),
        };
        let node = audit_node(auth);
        for (order, job) in owed {
            let (scope, bucket) = match self.page_scope(auth).await {
                PageScope::Ready(scope, bucket) => (scope, bucket),
                PageScope::Dropped => return Err(None),
                PageScope::Failed(e) => return Err(Some(e)),
            };
            let source = match auth {
                FeedAuthority::Live { ctx, .. } => Some(&**ctx),
                FeedAuthority::Grant(_) => None,
            };
            let mut t = md
                .begin(&scope, TxnOptions::publication(scope.deadline()))
                .await
                .map_err(Some)?;
            let read = owed_read(
                &mut t,
                job,
                partition,
                order,
                self.deliver.package(),
                ns.1,
                self.kind,
            )
            .await;
            let _ = t.rollback().await;
            let at = (ns, partition, order);
            let settled = match read.map_err(Some)? {
                Owed::Gone => {
                    tracing::warn!(job = %job.to_text(), "job.requested feed: an owed job has no row; forgotten");
                    Settled::Recorded
                }
                Owed::Ended(JobState::Succeeded) => Settled::Delivered,
                Owed::Ended(_) => Settled::Recorded,
                Owed::Trimmed => {
                    // (SEAM-14 nv-stx7's condition 5; nv-stx5's SEAM-03 condition 3) fail closed, explicitly
                    tracing::warn!(
                        job = %job.to_text(),
                        code = "MD_FEED_GAP",
                        "job.requested feed: the job's request event was trimmed from the outbox; refused, never run without it"
                    );
                    self.refuse_owed(
                        md,
                        &scope,
                        bucket,
                        job,
                        code_name(nv_stx_errors::md::MD_FEED_GAP),
                        node,
                    )
                    .await
                }
                Owed::Mismatch => {
                    // (SEAM-14 nv-stx7's condition 3) one event backs at most one job context
                    tracing::warn!(
                        job = %job.to_text(),
                        "job.requested feed: the job's row and its request event do not name each other; refused"
                    );
                    self.refuse_owed(
                        md,
                        &scope,
                        bucket,
                        job,
                        code_name(nv_stx_errors::ext::EXT_CAPABILITY_DENIED),
                        node,
                    )
                    .await
                }
                Owed::Event(plan, ev, request) => {
                    let bucket = bucket.unwrap_or(ev.bucket_id);
                    // S3.9 slice 5b B2: a requested job runs only under the source context the kernel mints for it
                    let minted = if self.kind.class == EventClass::JobRequested {
                        Some(self.mint_owed(md, &scope, job, request.as_deref()).await)
                    } else {
                        None
                    };
                    match minted {
                        Some(MintStep::Refused(code)) => {
                            self.refuse_owed(md, &scope, Some(bucket), job, code, node)
                                .await
                        }
                        Some(MintStep::Retry) => Settled::Retry,
                        Some(MintStep::Context(c)) => {
                            self.deliver_job(
                                md,
                                (Some(&*c), node),
                                &scope,
                                bucket,
                                ns,
                                partition,
                                order,
                                (plan, &*ev),
                            )
                            .await
                        }
                        #[cfg(test)]
                        Some(MintStep::PageSource) | None => {
                            self.deliver_job(
                                md,
                                (source, node),
                                &scope,
                                bucket,
                                ns,
                                partition,
                                order,
                                (plan, &*ev),
                            )
                            .await
                        }
                        #[cfg(not(test))]
                        None => {
                            self.deliver_job(
                                md,
                                (source, node),
                                &scope,
                                bucket,
                                ns,
                                partition,
                                order,
                                (plan, &*ev),
                            )
                            .await
                        }
                    }
                }
            };
            match settled {
                Settled::Delivered => run.delivered = run.delivered.saturating_add(1),
                Settled::Recorded => {
                    run.recorded = run.recorded.saturating_add(1);
                    self.note_recorded(ns);
                }
                Settled::Skipped => run.skipped = run.skipped.saturating_add(1),
                Settled::Retry => {
                    run.retried = run.retried.saturating_add(1);
                    self.requeue(ns, partition);
                    return Ok(());
                }
            }
            if let Ok(mut p) = self.pending.lock() {
                p.remove(&at);
            }
        }
        // more owed than one pass delivers: the partition is looked at again
        if self
            .pending
            .lock()
            .is_ok_and(|p| p.keys().any(|(n, q, _)| *n == ns && *q == partition))
        {
            self.requeue(ns, partition);
        }
        Ok(())
    }

    /// (S3.9 slice 5b) Ends the owed `job` refused with `code` (dead-lettered, never replayed automatically: `code` is not
    /// in `jobs::REPLAYABLE`), under a lease of its own. With no bucket to name the commit's marker (an outbox grant
    /// whose event is gone), or a claim refused (another holder's live lease), it is tried again on a later pass.
    async fn refuse_owed<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: Option<BucketId>,
        job: nv_stx_types::id::JobId,
        code: &'static str,
        node: AuditNode,
    ) -> Settled {
        let (Some(jobs), Some(bucket)) = (self.jobs.as_ref(), bucket) else {
            return Settled::Retry;
        };
        let Ok(lease) = jobs.claim(md, scope, bucket, job).await else {
            return Settled::Retry;
        };
        match jobs
            .finish(md, scope, bucket, &lease, Finish::Refused(code), node)
            .await
        {
            Ok(_) => Settled::Recorded,
            Err(_) => Settled::Retry,
        }
    }

    /// (S3.9 slice 5b) The `job.requested` feed's dead-letter replay (as [`Self::revive`], under a context or a grant):
    /// its jobs are delivered from their rows, so no cursor moves back; each due job is queued again and owed. A job
    /// whose request event the retention trim removed is never replayed and never rebuilt: the replay fails explicitly
    /// (`MD_FEED_GAP`, one WARN naming the job), the job stays dead-letter, and this process does not look at it again
    /// (SEAM-03 owner nv-stx5's condition 3).
    async fn revive_requested<M: MetadataAuthority>(
        &self,
        md: &M,
        auth: &FeedAuthority,
        ns: NsKey,
        run: &mut FeedRun,
    ) {
        let Some(jobs) = self.jobs.as_ref() else {
            return;
        };
        let Some(now) = jobs.clock() else {
            return;
        };
        let retry_at = now.saturating_add(super::jobs::REVIVE_BASE_MS);
        let scope = match self.page_scope(auth).await {
            PageScope::Ready(scope, _) => scope,
            PageScope::Dropped | PageScope::Failed(_) => {
                self.set_revive(ns, Some(retry_at));
                return;
            }
        };
        let found = match jobs.replayable(md, &scope, REVIVE_CAP).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(code = %e.code(), "job.requested feed: dead-letters not read; retried later");
                self.set_revive(ns, Some(retry_at));
                return;
            }
        };
        let refused = self
            .unreplayable
            .lock()
            .map(|u| u.clone())
            .unwrap_or_default();
        let (due, later): (Vec<_>, Vec<_>) = found
            .into_iter()
            .filter(|(job, j)| j.hook == self.kind.hook && !refused.contains(job))
            .partition(|(_, j)| super::jobs::revive_due_ms(j) <= now);
        let next = later
            .iter()
            .map(|(_, j)| super::jobs::revive_due_ms(j))
            .min();
        let mut revived = 0usize;
        for (job, j) in &due {
            let Ok(partition) = u16::try_from(j.input_partition) else {
                continue;
            };
            match replay_requested(
                md,
                &scope,
                jobs,
                *job,
                j,
                partition,
                (self.kind, audit_node(auth)),
            )
            .await
            {
                Ok(()) => {
                    if let Ok(mut p) = self.pending.lock() {
                        p.insert((ns, partition, j.input_order), *job);
                    }
                    self.requeue(ns, partition);
                    revived = revived.saturating_add(1);
                }
                Err(e) if e.code() == nv_stx_errors::md::MD_FEED_GAP => {
                    tracing::warn!(
                        job = %job.to_text(),
                        code = %e.code(),
                        "job.requested feed: a dead-letter's request event was trimmed; it cannot be replayed (stays dead-letter)"
                    );
                    run.replay_refused = run.replay_refused.saturating_add(1);
                    if let Ok(mut u) = self.unreplayable.lock() {
                        u.insert(*job);
                    }
                }
                Err(e) => {
                    tracing::warn!(job = %job.to_text(), code = %e.code(), "job.requested feed: a dead-letter was not replayed; retried later");
                }
            }
        }
        run.revived = run.revived.saturating_add(revived);
        if revived > 0 {
            tracing::info!(
                jobs = revived,
                "job.requested feed: dead-letter jobs replayed"
            );
        }
        self.set_revive(
            ns,
            if due.is_empty() {
                next
            } else {
                Some(next.map_or(retry_at, |n| n.min(retry_at)))
            },
        );
    }

    /// A fresh `object.committed` event ID for one publication (SEAM-02 0x0022, the storage kernel's); `None` when the
    /// entropy source fails, and the PUT then refuses (`ERR_INTERNAL`) rather than commit without its event.
    pub(crate) fn event_id(&self) -> Option<OutboxEventId> {
        ids::mint::<Storage, OutboxEventKind>(&mut OsEntropy::new()).ok()
    }

    /// After a PUT publication committed its events in `partition`: queue the partition. A namespace seen for the
    /// first time queues all its partitions (the resume after a restart).
    pub(crate) fn committed(&self, ctx: &RequestContext, bucket: BucketId, partition: u16) {
        let Ok(mut spaces) = self.spaces.lock() else {
            return;
        };
        let ns = ns_key(ctx.scope());
        let auth = FeedAuthority::Live {
            ctx: Box::new(ctx.clone()),
            bucket,
        };
        if let Some(space) = spaces.get_mut(&ns) {
            // S6.25 (F): a commit's context replaces a grant; the dead-letter look the grant skipped is due now
            if matches!(space.auth, FeedAuthority::Grant(_)) {
                space.revive_at.get_or_insert(0);
            }
            space.auth = auth;
            space.dirty.insert(partition);
        } else if spaces.len() < NAMESPACES_CAP {
            spaces.insert(
                ns,
                Space {
                    auth,
                    dirty: (0..PARTITIONS).collect(),
                    resumed: false,
                    // a dead-letter a previous process left is looked for on the first pass
                    revive_at: Some(0),
                    lag_logged: None,
                },
            );
        } else {
            tracing::warn!(
                "object.committed feed: namespace table full; this namespace is not delivered"
            );
        }
    }

    /// After a publication whose outbox position is not known committed (a reconcile settled it): queue every
    /// partition of its namespace.
    pub(crate) fn committed_somewhere(&self, ctx: &RequestContext, bucket: BucketId) {
        for p in 0..PARTITIONS {
            self.committed(ctx, bucket, p);
        }
    }

    /// After a publication failed with `e`: an error that names a reconcile (the commit may have landed) queues every
    /// partition, so a committed event is delivered even when no reconcile settles it.
    pub(crate) fn publish_failed(&self, ctx: &RequestContext, bucket: BucketId, e: &NvStxError) {
        if e.reconcile().is_some() {
            self.committed_somewhere(ctx, bucket);
        }
    }

    /// Drains every queued partition once (page after page while a partition has more), and re-queues one that
    /// stopped at an undelivered event or failed.
    pub(crate) async fn run_once<M: MetadataAuthority>(&self, md: &M) -> FeedRun {
        // P3b-2 S2: no reading, no tick (the queued partitions stay queued for the next)
        if !self.stamp.ready() {
            return FeedRun::default();
        }
        let Some(now) = self.jobs.as_ref().map_or(Some(0), Jobs::clock) else {
            return FeedRun::default();
        };
        // S6.25 (F): the idle namespaces handed over after the start replay are granted and probed first
        self.adopt_idle(md).await;
        // no dead-letter replay under a grant (module doc); (S3.9 slice 5b) the job.requested feed's replay moves no
        // cursor, so it replays under a grant too
        let revive_due = |s: &Space| {
            self.jobs.is_some()
                && (matches!(s.auth, FeedAuthority::Live { .. }) || self.acks_at_enqueue())
                && s.revive_at.is_some_and(|t| now >= t)
        };
        let work: Vec<Work> = match self.spaces.lock() {
            Ok(mut spaces) => spaces
                .iter_mut()
                .filter(|(_, s)| !s.dirty.is_empty() || revive_due(s))
                .map(|(ns, s)| Work {
                    ns: *ns,
                    revive: revive_due(s),
                    auth: s.auth.clone(),
                    partitions: std::mem::take(&mut s.dirty).into_iter().collect(),
                    resumed: s.resumed,
                })
                .collect(),
            Err(_) => return FeedRun::default(),
        };
        let mut run = FeedRun::default();
        for Work {
            ns,
            auth,
            mut partitions,
            resumed,
            revive,
        } in work
        {
            // slice 6: this namespace's backlog is what its partitions add to the run's
            let (events_before, oldest_before) = (run.backlog_events, run.backlog_oldest_ns.take());
            let more_before = std::mem::take(&mut run.backlog_more);
            // slice 2: before this process first drains a namespace, the jobs a restart left unfinished are taken up
            // again, so their events are delivered as those jobs, never enqueued a second time
            if !resumed {
                let resumed = match self.page_scope(&auth).await {
                    PageScope::Ready(scope, _) => self.resume(md, ns, &scope).await,
                    PageScope::Dropped => {
                        self.drop_grant(ns);
                        run.backlog_oldest_ns = oldest_before;
                        run.backlog_more |= more_before;
                        continue;
                    }
                    PageScope::Failed(e) => {
                        tracing::warn!(code = %e.code(), "object.committed feed: the live view was not read; retried next tick");
                        false
                    }
                };
                if !resumed {
                    run.failed = run.failed.saturating_add(1);
                    for p in partitions {
                        self.requeue(ns, p);
                    }
                    run.backlog_oldest_ns = oldest_before;
                    run.backlog_more |= more_before;
                    continue;
                }
                // (S3.9 slice 5b) the owed jobs a restart left are delivered from their partitions this pass
                if self.acks_at_enqueue() {
                    let owed: BTreeSet<u16> = self.pending.lock().map_or_else(
                        |_| BTreeSet::new(),
                        |p| {
                            p.keys()
                                .filter(|(n, _, _)| *n == ns)
                                .map(|(_, q, _)| *q)
                                .collect()
                        },
                    );
                    for q in owed {
                        if !partitions.contains(&q) {
                            partitions.push(q);
                        }
                    }
                }
            }
            // a failed page leaves this namespace's backlog unknown: it is neither reported nor caught up
            let mut errored = false;
            let mut dropped = false;
            'partitions: for p in partitions {
                loop {
                    let (scope, bucket) = match self.page_scope(&auth).await {
                        PageScope::Ready(scope, bucket) => (scope, bucket),
                        PageScope::Dropped => {
                            dropped = true;
                            break 'partitions;
                        }
                        PageScope::Failed(e) => {
                            tracing::warn!(partition = p, code = %e.code(), "object.committed feed: the live view was not read; retried next tick");
                            run.failed = run.failed.saturating_add(1);
                            self.requeue(ns, p);
                            errored = true;
                            break;
                        }
                    };
                    // a derived output needs the source context a commit handed over; a grant has none
                    let source = match &auth {
                        FeedAuthority::Live { ctx, .. } => Some(&**ctx),
                        FeedAuthority::Grant(_) => None,
                    };
                    // (S3.7 task 4a) a job's ext.job.finished event names this storage instance as its source: the
                    // context's issuer, or the grant's minter (SEAM-14 condition 2: never a principal)
                    let node = AuditNode(match &auth {
                        FeedAuthority::Live { ctx, .. } => ctx.issuer().node,
                        FeedAuthority::Grant(g) => g.minted_by().node,
                    });
                    match self
                        .drain_page(md, (source, node), &scope, bucket, ns, p, &mut run)
                        .await
                    {
                        Ok(Drained::More) => {}
                        Ok(Drained::Done) => break,
                        // S3.4: no bucket within the lookahead's bound; looked at again next pass, never this one
                        Ok(Drained::Later) => {
                            self.requeue(ns, p);
                            break;
                        }
                        Ok(Drained::Stopped) => {
                            run.retried = run.retried.saturating_add(1);
                            self.requeue(ns, p);
                            break;
                        }
                        Err(e) => {
                            tracing::warn!(partition = p, code = %e.code(), "object.committed feed: a page failed; retried next tick");
                            run.failed = run.failed.saturating_add(1);
                            self.requeue(ns, p);
                            errored = true;
                            break;
                        }
                    }
                }
                // (S3.9 slice 5b) the job.requested feed delivers its owed jobs from their rows, after the pages that
                // enqueued them (a stopped page leaves its earlier jobs owed all the same)
                if self.acks_at_enqueue() {
                    match self.deliver_owed(md, &auth, ns, p, &mut run).await {
                        Ok(()) => {}
                        Err(None) => {
                            dropped = true;
                            break 'partitions;
                        }
                        Err(Some(e)) => {
                            tracing::warn!(partition = p, code = %e.code(), "job.requested feed: an owed job was not read; retried next tick");
                            run.failed = run.failed.saturating_add(1);
                            self.requeue(ns, p);
                            errored = true;
                        }
                    }
                }
            }
            if dropped {
                // the grant was refused: the namespace's backlog is unknown, and it leaves the table
                self.drop_grant(ns);
                errored = true;
            } else if revive && self.acks_at_enqueue() {
                self.revive_requested(md, &auth, ns, &mut run).await;
            } else if revive && let FeedAuthority::Live { ctx, bucket } = &auth {
                self.revive(md, ns, ctx, *bucket, &mut run).await;
            }
            let oldest = run.backlog_oldest_ns;
            run.backlog_oldest_ns = match (oldest_before, oldest) {
                (Some(a), Some(b)) => Some(a.min(b)),
                (a, b) => a.or(b),
            };
            let more = run.backlog_more;
            run.backlog_more |= more_before;
            if errored {
                continue;
            }
            match self.report_lag(ns, run.backlog_events - events_before, more, oldest, now) {
                Some(Lag::Reported) => run.lag_reported = run.lag_reported.saturating_add(1),
                Some(Lag::CaughtUp) => run.caught_up = run.caught_up.saturating_add(1),
                None => {}
            }
        }
        run
    }

    /// (Slice 6) SEAM-16 §3.18.6 `report-lag`, the default backlog policy: a namespace whose feed left events
    /// undelivered logs one `ext.feed.lag` line with their count and the oldest one's age, at most once a
    /// [`LAG_LOG_EVERY_MS`], and one line when its backlog is delivered. The storage log is its read surface until the
    /// management API serves it. No source is throttled (`throttle-source` needs a required-gate binding, OD-EXT-21).
    fn report_lag(
        &self,
        ns: NsKey,
        events: usize,
        more: bool,
        oldest_ns: Option<i64>,
        now: u64,
    ) -> Option<Lag> {
        let Ok(mut spaces) = self.spaces.lock() else {
            return None;
        };
        let s = spaces.get_mut(&ns)?;
        // the namespace's opaque ID (hex), never its name: which of a node's namespaces is held
        let namespace = String::from_utf8_lossy(&hex(&ns.1)).into_owned();
        if events == 0 {
            s.lag_logged.take()?;
            tracing::info!(%namespace, backlog_events = 0, "ext.feed.lag: caught up");
            return Some(Lag::CaughtUp);
        }
        if s.lag_logged
            .is_some_and(|t| now < t.saturating_add(LAG_LOG_EVERY_MS))
        {
            return None;
        }
        s.lag_logged = Some(now);
        let age_ms = oldest_ns.map_or(0, |t| {
            now.saturating_sub(u64::try_from(t).unwrap_or(0) / 1_000_000)
        });
        // `backlog_more`: a stopped partition had more events than one page, so the count is a lower bound
        tracing::info!(
            %namespace,
            backlog_events = events,
            backlog_more = more,
            backlog_age_ms = age_ms,
            "ext.feed.lag"
        );
        Some(Lag::Reported)
    }

    /// (Slice 5) The automatic dead-letter replay (XO, M1 of slice 4): the namespace's replayable dead-letter jobs
    /// (spent attempts on an availability failure, never a refusal) whose [`super::jobs::revive_due_ms`] passed are
    /// queued again, after each one's partition cursor is moved back to just before its event. The partition is then
    /// drained again from there: the replayed job delivers on the normal claim path (backoff, attempts, dead-letter),
    /// and every event between that already settled resolves by its idempotency key to its ended job, so the observer
    /// never sees it twice. The cursor moves back first: if the process stops between the two writes, the events are
    /// read again and settle as recorded, and the next look replays them. Until a look finds none, the namespace is
    /// looked at again at the earliest due time, or [`super::jobs::REVIVE_BASE_MS`] after a failed look.
    async fn revive<M: MetadataAuthority>(
        &self,
        md: &M,
        ns: NsKey,
        ctx: &RequestContext,
        bucket: BucketId,
        run: &mut FeedRun,
    ) {
        let Some(jobs) = self.jobs.as_ref() else {
            return;
        };
        // P3b-2 S2: no reading, no look (the next tick's look retries)
        let Some(now) = jobs.clock() else {
            return;
        };
        let retry_at = now.saturating_add(super::jobs::REVIVE_BASE_MS);
        let scope =
            MetadataScope::for_maintenance(ctx, Deadline::after(Instant::now(), STEP_DEADLINE));
        let found = match jobs.replayable(md, &scope, REVIVE_CAP).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(code = %e.code(), "object.committed feed: dead-letters not read; retried later");
                self.set_revive(ns, Some(retry_at));
                return;
            }
        };
        let (due, later): (Vec<_>, Vec<_>) = found
            .into_iter()
            .filter(|(_, j)| j.hook == self.kind.hook)
            .partition(|(_, j)| super::jobs::revive_due_ms(j) <= now);
        let next = later
            .iter()
            .map(|(_, j)| super::jobs::revive_due_ms(j))
            .min();
        if due.is_empty() {
            self.set_revive(ns, next);
            return;
        }
        // each partition's cursor goes back to just before its earliest replayed event, before any job is queued
        let mut back: BTreeMap<u16, u64> = BTreeMap::new();
        for (_, j) in &due {
            let Ok(p) = u16::try_from(j.input_partition) else {
                continue;
            };
            let to = j.input_order.saturating_sub(1);
            back.entry(p)
                .and_modify(|o| *o = (*o).min(to))
                .or_insert(to);
        }
        for (&p, &to) in &back {
            if let Err(e) = self.rewind(md, &scope, bucket, p, to).await {
                tracing::warn!(partition = p, code = %e.code(), "object.committed feed: no dead-letter replayed");
                self.set_revive(ns, Some(retry_at));
                return;
            }
        }
        // (SEAM-18 ruling R45) a replay's ext.job.replayed event names this storage instance, the context's issuer, as
        // its source; the actor is the system service (the timed revive), never a principal
        let node = AuditNode(ctx.issuer().node);
        let mut revived = 0usize;
        for (job, j) in &due {
            if u16::try_from(j.input_partition).is_ok_and(|p| back.contains_key(&p))
                && jobs.replay(md, &scope, bucket, *job, node).await.is_ok()
            {
                revived = revived.saturating_add(1);
            }
        }
        for &p in back.keys() {
            self.requeue(ns, p);
        }
        run.revived = run.revived.saturating_add(revived);
        tracing::info!(
            jobs = revived,
            "object.committed feed: dead-letter jobs replayed"
        );
        // look again: more may be beyond the cap, and a replayed job may dead-letter again
        self.set_revive(ns, Some(next.map_or(retry_at, |n| n.min(retry_at))));
    }

    fn set_revive(&self, ns: NsKey, at: Option<u64>) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.revive_at = at;
        }
    }

    /// (Slice 5) A job of `ns` ended dead-letter or cancelled: look for replayable dead-letters once the first could be
    /// due.
    fn note_recorded(&self, ns: NsKey) {
        let Some(jobs) = self.jobs.as_ref() else {
            return;
        };
        // P3b-2 S2: no reading, no revive scheduled (the next recorded job schedules it)
        let Some(at) = jobs
            .clock()
            .map(|c| c.saturating_add(super::jobs::REVIVE_BASE_MS))
        else {
            return;
        };
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.revive_at = Some(s.revive_at.map_or(at, |t| t.min(at)));
        }
    }

    /// (Slice 5) Moves `partition`'s cursor back to `to` when it is past it (a cursor at or before `to` stays).
    async fn rewind<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        partition: u16,
        to: u64,
    ) -> Result<(), NvStxError> {
        let ck = OutboxConsumerKey {
            consumer_id: self.kind.consumer.into(),
            partition,
        };
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let acked = t
            .get::<OutboxConsumer>(&ck)
            .await
            .map(|c| c.map_or(0, |c| c.record.acked_order));
        let _ = t.rollback().await;
        let acked = acked?;
        if acked > to {
            self.advance(md, scope, bucket, &ck, acked, to).await?;
        }
        Ok(())
    }

    /// Loads `ns`'s unfinished jobs into `pending` by their event's partition and commit order (the first one found
    /// for an event), and marks the namespace resumed; `false` when the queue could not be read (retried next tick).
    async fn resume<M: MetadataAuthority>(&self, md: &M, ns: NsKey, scope: &MetadataScope) -> bool {
        let Some(jobs) = self.jobs.as_ref() else {
            return false;
        };
        let found = match jobs.unfinished(md, scope, PENDING_CAP).await {
            Ok(f) => f,
            Err(e) => {
                tracing::warn!(code = %e.code(), "object.committed feed: unfinished jobs not read; retried next tick");
                return false;
            }
        };
        let mut taken = 0usize;
        if let Ok(mut p) = self.pending.lock() {
            for (job, j) in found {
                let Ok(partition) = u16::try_from(j.input_partition) else {
                    continue;
                };
                if j.hook != self.kind.hook || p.len() >= PENDING_CAP {
                    continue;
                }
                if let std::collections::hash_map::Entry::Vacant(v) =
                    p.entry((ns, partition, j.input_order))
                {
                    v.insert(job);
                    taken = taken.saturating_add(1);
                }
            }
        }
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.resumed = true;
        }
        if taken > 0 {
            tracing::info!(
                jobs = taken,
                "object.committed feed: unfinished jobs resumed"
            );
        }
        true
    }

    fn requeue(&self, ns: NsKey, partition: u16) {
        if let Ok(mut spaces) = self.spaces.lock()
            && let Some(s) = spaces.get_mut(&ns)
        {
            s.dirty.insert(partition);
        }
    }

    /// Steps 1-3 of the module doc for one page of `partition`. `bucket` names the cursor and job commits' markers;
    /// `None` (under a grant): the page's first `object.committed` event's bucket, or (S3.4) for a full page with none
    /// the first one's behind it ([`bucket_ahead`]). `ctx` is the source context a commit handed over; `None` under a
    /// grant, where a derived output cannot be published (see `publish_output`).
    #[allow(
        clippy::too_many_arguments,
        reason = "one call site; the page's source context, scope, bucket and position"
    )]
    async fn drain_page<M: MetadataAuthority>(
        &self,
        md: &M,
        (ctx, node): (Option<&RequestContext>, AuditNode),
        scope: &MetadataScope,
        bucket: Option<BucketId>,
        ns: NsKey,
        partition: u16,
        run: &mut FeedRun,
    ) -> Result<Drained, NvStxError> {
        let ck = OutboxConsumerKey {
            consumer_id: self.kind.consumer.into(),
            partition,
        };
        // step 1: read, then roll back; no transaction is open while the observer runs
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let serves = if self.deliver.resolves() {
            Serves::Resolved
        } else {
            Serves::One(self.deliver.package())
        };
        let page = read_page(&mut t, &ck, partition, serves, ns.1, self.kind).await;
        // S3.4: under a grant a full page with no object.committed event looks ahead in the same read for one; the
        // bucket is this namespace's own, read from its outbox under the page's FeedDelivery scope
        let ahead = match &page {
            Ok(p) if bucket.is_none() && p.first_bucket.is_none() && p.full => {
                // from the last order the page's read covered (its other classes included)
                Some(bucket_ahead(&mut t, partition, p.through, self.kind.class).await)
            }
            _ => None,
        };
        let _ = t.rollback().await;
        let Page {
            acked,
            events,
            through,
            times,
            full,
            first_bucket,
        } = page?;
        let ahead = ahead.transpose()?;
        if through == acked {
            return Ok(Drained::Done);
        }
        let found = match ahead {
            Some(Ahead::Bucket(b)) => Some(b),
            _ => None,
        };
        // S6.25 (F): under a grant a page with no object.committed event up to the end of the outbox names no bucket:
        // left unadvanced (nothing to deliver; module doc); (S3.4) past the lookahead's bound, looked at next pass
        let Some(bucket) = bucket.or(first_bucket).or(found) else {
            return Ok(if matches!(ahead, Some(Ahead::Bound)) {
                Drained::Later
            } else {
                Drained::Done
            });
        };
        // step 2: deliver in commit order, stopping at the first event not delivered; the orders are gap-free
        // (INV-MD-31), so stopping at `order` consumes everything before it, other classes included
        let mut last = through;
        let mut stopped = None;
        let mut one_job = false;
        // (S3.7, WP-D2-07 task 3) the settled events `ext.outbox.duplicate` delivers again after the loop
        #[cfg(feature = "dev-failpoints")]
        let mut again = Vec::new();
        for (i, (order, ev)) in events.iter().enumerate() {
            let Some((plan, ev)) = ev else { continue };
            // (S3.9 slice 5b, SEAM-03 nv-stx5's condition 2) the job.requested feed acknowledges an event once its job
            // row is committed; the job is delivered from that row ([`Self::deliver_owed`]), never at its finish
            if self.acks_at_enqueue() {
                if self
                    .enqueue_requested(md, scope, bucket, ns, partition, *order, ev)
                    .await
                {
                    run.enqueued = run.enqueued.saturating_add(1);
                    continue;
                }
                stopped = Some(i);
                last = order.saturating_sub(1);
                break;
            }
            match self
                .deliver_job(
                    md,
                    (ctx, node),
                    scope,
                    bucket,
                    ns,
                    partition,
                    *order,
                    (*plan, ev),
                )
                .await
            {
                Settled::Delivered => run.delivered = run.delivered.saturating_add(1),
                Settled::Recorded => {
                    run.recorded = run.recorded.saturating_add(1);
                    self.note_recorded(ns);
                }
                Settled::Skipped => {
                    run.skipped = run.skipped.saturating_add(1);
                    continue;
                }
                Settled::Retry => {
                    stopped = Some(i);
                    last = order.saturating_sub(1);
                    break;
                }
            }
            #[cfg(feature = "dev-failpoints")]
            if self.duplicated(ev) {
                again.push((*order, *plan, ev));
            }
            // S3.4 (review H1): a job port's page settles one event, so the next job runs under a fresh page scope
            if self.deliver.takes_job() && i + 1 < events.len() {
                last = *order;
                one_job = true;
                break;
            }
        }
        // (S3.7, WP-D2-07 task 3; SEAM-20 §3.28, CT-ERR-30) `ext.outbox.duplicate`: each armed event settled above is
        // delivered once more, after the events behind it and before the cursor moves. What it settles to is only
        // counted: the first delivery already settled the event, so a duplicate never stops the partition
        #[cfg(feature = "dev-failpoints")]
        for (order, plan, ev) in again {
            tracing::warn!(
                partition,
                order,
                "bed failpoint hit: ext.outbox.duplicate delivers a settled object.committed event again"
            );
            let settled = self
                .deliver_job(
                    md,
                    (ctx, node),
                    scope,
                    bucket,
                    ns,
                    partition,
                    order,
                    (plan, ev),
                )
                .await;
            tracing::info!(
                ?settled,
                order,
                "ext.outbox.duplicate: the duplicate delivery settled"
            );
            run.duplicated = run.duplicated.saturating_add(1);
        }
        // step 3: advance the cursor past what was delivered (or consumed: other classes, undecodable payloads); only
        // once that commits are the settled events' jobs forgotten
        if last > acked {
            self.advance(md, scope, bucket, &ck, acked, last).await?;
            // (S3.9 slice 5b) an acknowledged request's job stays owed until it settles
            if !self.acks_at_enqueue()
                && let Ok(mut p) = self.pending.lock()
            {
                p.retain(|&(n, q, o), _| !(n == ns && q == partition && o > acked && o <= last));
            }
        }
        // slice 6 (report-lag, SEAM-16 §3.18.6): what is left behind the stop is the partition's backlog: its
        // object.committed events from the stopped one on (more beyond a full page), the oldest published first
        if let Some(i) = stopped {
            let left = events
                .get(i..)
                .map_or(0, |r| r.iter().filter(|(_, e)| e.is_some()).count());
            run.backlog_events = run.backlog_events.saturating_add(left);
            run.backlog_more |= full;
            if let Some(&t) = times.get(i) {
                run.backlog_oldest_ns = Some(run.backlog_oldest_ns.map_or(t, |o| o.min(t)));
            }
        }
        Ok(if stopped.is_some() {
            Drained::Stopped
        } else if full || one_job {
            Drained::More
        } else {
            Drained::Done
        })
    }

    /// Moves `ck`'s `acked_order` from `from` to `to`, refusing (`ERR_INTERNAL`, retried) when the row moved meanwhile.
    async fn advance<M: MetadataAuthority>(
        &self,
        md: &M,
        scope: &MetadataScope,
        bucket: BucketId,
        ck: &OutboxConsumerKey,
        from: u64,
        to: u64,
    ) -> Result<(), NvStxError> {
        let mut t = md
            .begin(scope, TxnOptions::publication(scope.deadline()))
            .await?;
        let queued = async {
            // SEAM-03 INV-MD-16: the cursor row is locked before it is written
            let cursor = t.get_for_update::<OutboxConsumer>(ck).await?;
            let (acked, revision, fence) = cursor.as_ref().map_or((0, None, 1), |c| {
                (
                    c.record.acked_order,
                    Some(c.revision),
                    c.record.consumer_fence,
                )
            });
            if acked != from {
                return Err(internal("the cursor moved while its events were delivered"));
            }
            let now_ns = self.stamp.unix_ns()?;
            t.put_if_revision(
                ck,
                &OutboxConsumer {
                    bytes_acked: None,
                    consumer_id: self.kind.consumer.into(),
                    // (S3.9 slice 5b) the job.requested feed runs only with its switch on, and then holds the trim of
                    // its class (`reclaim::REQUESTED_HELD`)
                    mandatory: self.acks_at_enqueue(),
                    class_filter: vec![self.kind.class.as_str().into()],
                    max_evidence_version: 0,
                    acked_order: to,
                    consumer_fence: fence,
                    updated_ns: now_ns,
                },
                revision,
            )?;
            Ok::<_, NvStxError>(())
        }
        .await;
        if let Err(e) = queued {
            let _ = t.rollback().await;
            return Err(e);
        }
        // SEAM-20 INV-ERR-13: a writing commit carries its reconcile identity
        let marker = PublicationMarker {
            commit_id: mint_bytes::<CommitKind>()?.to_vec(),
            outcome: MarkerOutcome::Committed as i32,
            bucket_id: bucket.as_bytes().to_vec(),
            key: self.kind.marker.to_vec(),
            generation: mint_bytes::<InternalGenerationKind>()?.to_vec(),
            expires_after_ns: 0,
        };
        // D37 K1: a cursor advance publishes no object; its marker stays at `0x16 commit_id`
        commit_placed(t, MarkerPut::standalone, marker).await?;
        Ok(())
    }
}

/// (Slice 6) What [`CommittedFeed::report_lag`] logged.
enum Lag {
    /// An `ext.feed.lag` line with the backlog.
    Reported,
    /// The `caught up` line.
    CaughtUp,
}

/// What one [`CommittedFeed::drain_page`] came to.
enum Drained {
    /// A full page was consumed: read the next.
    More,
    /// Nothing more to read.
    Done,
    /// An event was not delivered; the partition is queued again.
    Stopped,
    /// (S3.4) Under a grant, a full page with no `object.committed` event within [`LOOKAHEAD_PAGES`] further pages: the
    /// partition is queued again for the next pass (never re-read in this one).
    Later,
}

/// (S3.4) What [`bucket_ahead`] found behind a full page with no `object.committed` event.
enum Ahead {
    /// The first decodable `object.committed` event's bucket.
    Bucket(BucketId),
    /// None: the outbox ends first.
    End,
    /// None within [`LOOKAHEAD_PAGES`] pages, and more events beyond.
    Bound,
}

/// (S3.4) The bucket of the first decodable `object.committed` event of `partition` after `after`, read in `t` (the
/// page's own read) at most [`LOOKAHEAD_PAGES`] pages ahead.
/// (S4.23 slice 1c; S3.9) A recorded job no binding may run any more, cancelled durably (§3.18.1) and recorded; a job
/// that already ended settles as its record says, and anything else is tried again.
async fn cancel_recorded<M: MetadataAuthority>(
    jobs: &Jobs,
    md: &M,
    scope: &MetadataScope,
    bucket: BucketId,
    j: nv_stx_types::id::JobId,
    node: AuditNode,
) -> Settled {
    if jobs.cancel(md, scope, bucket, j, node).await.is_ok() {
        return Settled::Recorded;
    }
    match jobs.read(md, scope, j).await {
        Ok(Some(r)) => match r.job_state() {
            Some(JobState::Succeeded) => Settled::Delivered,
            Some(JobState::DeadLetter | JobState::Cancelled) => Settled::Recorded,
            _ => Settled::Retry,
        },
        _ => Settled::Retry,
    }
}

async fn bucket_ahead<T: GuardedTxn + Send>(
    t: &mut T,
    partition: u16,
    mut after: u64,
    class: EventClass,
) -> Result<Ahead, NvStxError> {
    for _ in 0..LOOKAHEAD_PAGES {
        // SEAM-03 INV-MD-31: the same class-filtered read as the page's own; the other classes are passed unseen
        let rows = t
            .outbox_class_after(partition, after, MAX_OUTBOX_READ, class)
            .await?;
        if let Some(c) = rows
            .events
            .iter()
            .filter(|(_, ev)| of_class(ev, class))
            .find_map(|(_, ev)| source_of(class, &ev.data).map(|(c, _)| c))
        {
            return Ok(Ahead::Bucket(c.bucket));
        }
        if !rows.more {
            return Ok(Ahead::End);
        }
        after = rows.through;
    }
    Ok(Ahead::Bound)
}

/// (S3.9 slice 5b) What [`owed_read`] found for one owed job.
enum Owed {
    /// The job has no row.
    Gone,
    /// The job already ended (succeeded, dead-letter or cancelled).
    Ended(JobState),
    /// The request event the job names is no longer in the outbox: the retention trim passed it.
    Trimmed,
    /// The job row and the event at its position do not name each other.
    Mismatch,
    /// The event to deliver the job with, and its bucket's binding plan; (S3.9 slice 5b B2) for a `job.requested` job
    /// also the event's outbox key and its decoded request (source and binding), the mint's pins.
    Event(
        Plan,
        Box<CommittedEvent>,
        Option<Box<(OutboxEventKey, super::requested_event::RequestedEvent)>>,
    ),
}

/// (S3.9 slice 5b) The owed `job` of a feed of `kind` and the request event at `order` of `partition` it names, read
/// together in `t` (one snapshot). One event backs one job (SEAM-14, nv-stx7's condition 3): the event must be of the
/// feed's class with a valid binding, at exactly the job's input position, and its request CommitId must be both the job's
/// ID and its recorded input commit; anything else is [`Owed::Mismatch`]. An event gone from that position is
/// [`Owed::Trimmed`] (only the retention trim deletes an outbox event).
async fn owed_read<T: GuardedTxn + Send>(
    t: &mut T,
    job: nv_stx_types::id::JobId,
    partition: u16,
    order: u64,
    package: Option<[u8; 32]>,
    namespace: [u8; 16],
    kind: FeedKind,
) -> Result<Owed, NvStxError> {
    use nv_stx_metadata::authority::JobKey;
    use nv_stx_metadata::records::job::Job;
    let Some(row) = t.get::<Job>(&JobKey { job }).await? else {
        return Ok(Owed::Gone);
    };
    let row = row.record;
    if let Some(s @ (JobState::Succeeded | JobState::DeadLetter | JobState::Cancelled)) =
        row.job_state()
    {
        return Ok(Owed::Ended(s));
    }
    let Some((key, ev)) = t
        .outbox_from(partition, order.max(1), 1)
        .await?
        .into_iter()
        .find(|(k, _)| k.commit_order == order)
    else {
        return Ok(Owed::Trimmed);
    };
    let commit = source_of(kind.class, &ev.data).map(|(c, _)| *c.commit_id.as_bytes());
    let names_it = of_class(&ev, kind.class)
        && row.hook == kind.hook
        && row.input_partition == u32::from(partition)
        && row.input_order == order
        && commit.is_some_and(|c| c == *job.as_bytes() && row.input_commit_id == c);
    if !names_it {
        return Ok(Owed::Mismatch);
    }
    let got = delivery_of(
        t,
        partition,
        order,
        &ev,
        Serves::One(package),
        namespace,
        kind,
        &mut PageReads::default(),
    )
    .await?;
    // S3.9 slice 5b B2: the request's own key and binding, the mint's pins (a requested event without them names none)
    let request = (kind.class == EventClass::JobRequested)
        .then(|| super::requested_event::RequestedEvent::decode(&ev.data))
        .flatten()
        .map(|r| Box::new((key, r)));
    Ok(got.map_or(Owed::Mismatch, |(plan, e)| {
        Owed::Event(plan, Box::new(e), request)
    }))
}

/// (S3.7 task 4a; SEAM-14 condition 2: never a principal) The storage instance a job's audit event names as its source:
/// the live context's issuer, or the grant's minter.
fn audit_node(auth: &FeedAuthority) -> AuditNode {
    AuditNode(match auth {
        FeedAuthority::Live { ctx, .. } => ctx.issuer().node,
        FeedAuthority::Grant(g) => g.minted_by().node,
    })
}

/// (S3.9 slice 5b) Replays the dead-letter `job` (row `j`) of a feed of `kind`, at `partition`: its request event is
/// read first, under `scope`; one the retention trim removed refuses the replay with `MD_FEED_GAP` and nothing written
/// (never a rebuild of the event, never a replay without it); otherwise the job is queued again
/// ([`super::jobs::Jobs::replay`]), its commit's marker naming the event's bucket.
async fn replay_requested<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    jobs: &Jobs,
    job: nv_stx_types::id::JobId,
    j: &nv_stx_metadata::records::job::Job,
    partition: u16,
    (kind, node): (FeedKind, AuditNode),
) -> Result<(), NvStxError> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let read = t.outbox_from(partition, j.input_order.max(1), 1).await;
    let _ = t.rollback().await;
    let Some((_, ev)) = read?
        .into_iter()
        .find(|(k, _)| k.commit_order == j.input_order)
    else {
        return Err(NvStxError::builder(nv_stx_errors::md::MD_FEED_GAP).build());
    };
    // an event that is not this job's request is never replayed (its delivery would refuse it: `owed_read`)
    let bucket = Some(&ev)
        .filter(|ev| of_class(ev, kind.class))
        .and_then(|ev| source_of(kind.class, &ev.data))
        .map(|(c, _)| c.bucket)
        .ok_or_else(|| internal("a dead-letter's position holds no request event of its class"))?;
    jobs.replay(md, scope, bucket, job, node).await
}

/// (S3.9 slice 5a) Whether `ev`'s `type` names exactly `class` (a feed decodes only its own class's events).
fn of_class(ev: &OutboxEvent, class: EventClass) -> bool {
    class_of(&ev.r#type) == Some(class)
}

/// (S3.9 slice 5) The source version `data` names for a feed of `class`: an `object.committed` event's payload, or a
/// `job.requested` event's source with the POST decision's binding (`super::requested_event`). A requested event without
/// a valid binding names nothing (nv-stx7's condition 2: never run unbound).
fn source_of(
    class: EventClass,
    data: &[u8],
) -> Option<(Committed, Option<super::requested_event::JobBinding>)> {
    if class == EventClass::JobRequested {
        super::requested_event::RequestedEvent::decode(data).map(|r| (r.source, Some(r.binding)))
    } else {
        Committed::decode(data).map(|c| (c, None))
    }
}

/// One page read in step 1: the cursor, each `object.committed` event's commit order with its bucket's binding plan
/// (part 2, read once per bucket in the same transaction) and its delivery (`None`: its payload does not decode,
/// consumed unseen), the last order the read covered (other classes up to it are consumed unseen), and whether the page
/// was full.
struct Page {
    acked: u64,
    events: Vec<(u64, Option<(Plan, CommittedEvent)>)>,
    through: u64,
    /// (Slice 6) Each event's `time_ns`, by the index of `events`: when its publication committed.
    times: Vec<i64>,
    full: bool,
    /// (S6.25 (F)) The bucket of the page's first `object.committed` event.
    first_bucket: Option<BucketId>,
}

/// What one read transaction already read for its events: each bucket's name and binding plan, read once.
#[derive(Default)]
struct PageReads {
    names: HashMap<[u8; 16], Vec<u8>>,
    plans: HashMap<[u8; 16], (Plan, Option<Arc<Bound>>)>,
}

/// The delivery of the outbox event `ev` at `order` of `partition` for a feed of `kind`, read in `t`: its bucket's
/// binding plan and the [`CommittedEvent`] the observer receives, or `None` for an event the feed consumes unseen
/// (another class, a derived output, a payload that does not decode).
#[allow(
    clippy::too_many_arguments,
    reason = "the page's transaction, position, event, port release, namespace, kind and per-read cache"
)]
async fn delivery_of<T: GuardedTxn + Send>(
    t: &mut T,
    partition: u16,
    order: u64,
    ev: &OutboxEvent,
    serves: Serves,
    namespace: [u8; 16],
    kind: FeedKind,
    seen: &mut PageReads,
) -> Result<Option<(Plan, CommittedEvent)>, NvStxError> {
    // (S3.9 slice 5a) the class is checked before the shared data shape is decoded: the read is class-filtered, and
    // this holds without it, so the object.committed feed never delivers a job.requested event, nor the reverse (each
    // consumes the other's events unseen)
    if !of_class(ev, kind.class) {
        return Ok(None);
    }
    // WP-D2-05 slice 1 (SEAM-16 INV-EXT-35): an extension's own output never re-triggers the hook. Only a derived
    // publication writes the v2 origin byte (nothing a client sends reaches it), so a client's object under the
    // generated prefix is still delivered
    if Committed::is_derived(&ev.data) {
        return Ok(None);
    }
    let Some((c, _binding)) = source_of(kind.class, &ev.data) else {
        tracing::warn!(
            partition,
            order,
            "object.committed feed: an event payload does not decode; skipped"
        );
        return Ok(None);
    };
    let name = match seen.names.get(c.bucket.as_bytes()) {
        Some(n) => n.clone(),
        None => {
            let n = t
                .get::<BucketRecord>(&BucketRecordKey { bucket: c.bucket })
                .await?
                .map_or_else(|| hex(c.bucket.as_bytes()), |b| b.record.name);
            seen.names.insert(*c.bucket.as_bytes(), n.clone());
            n
        }
    };
    // part 2: a read failure fails the page, so its events are held and read again (never guessed, INV-EXT-18)
    let (plan, binding) = match seen.plans.get(c.bucket.as_bytes()) {
        Some(p) => p.clone(),
        None => {
            let (p, b) = match serves {
                Serves::One(package) => {
                    committed_plan_in(t, c.bucket, package, kind.hook_code).await?
                }
                Serves::Resolved => committed_plan_resolved_in(t, c.bucket, namespace).await?,
            };
            let p = (p, b.map(Arc::new));
            seen.plans.insert(*c.bucket.as_bytes(), p.clone());
            p
        }
    };
    let version = t
        .get::<ObjectVersion>(&ObjectVersionKey {
            bucket: c.bucket,
            key: c.key.clone(),
            generation: c.generation,
        })
        .await?;
    // per SEAM-14 §3.16: the version's own owner, the principal whose request published it (never a provider's word)
    let invoker = version.as_ref().and_then(|v| {
        <[u8; 16]>::try_from(v.record.owner_principal.as_slice())
            .ok()
            .and_then(|p| nv_stx_types::id::PrincipalId::from_bytes(p).ok())
    });
    // S3.9 slice 2: the version's place in its key's version order and its public kind, from the row the publication
    // wrote (the event's own sequence when the row is absent; kind then unknown)
    let (version_seq, version_kind) = version.as_ref().map_or((c.version_seq, 0), |v| {
        (
            v.record.version_seq,
            u32::try_from(v.record.public_version).unwrap_or(0),
        )
    });
    let (content_type, user_metadata) = version.map_or_else(Default::default, |v| {
        (
            v.record.content_type,
            v.record
                .user_metadata
                .into_iter()
                .map(|e| (e.name, e.value))
                .collect(),
        )
    });
    Ok(Some((
        plan,
        CommittedEvent {
            operation_id: u128::from_be_bytes(*c.commit_id.as_bytes()),
            bucket: name,
            key: c.key.as_bytes().to_vec(),
            size: c.length,
            content_type,
            user_metadata,
            generation: *c.generation.as_bytes(),
            bucket_id: c.bucket,
            binding,
            namespace,
            invoker,
            version_seq,
            version_kind,
        },
    )))
}

/// Step 1 for `partition`; `serves` is the release the feed's port delivers to (`binding_gate::committed_plan_in`), or
/// (S4.23 task 5) every release, resolved per binding (`binding_gate::committed_plan_resolved_in`); `namespace` the
/// namespace whose outbox `t` reads (each event carries it).
async fn read_page<T: GuardedTxn + Send>(
    t: &mut T,
    ck: &OutboxConsumerKey,
    partition: u16,
    serves: Serves,
    namespace: [u8; 16],
    kind: FeedKind,
) -> Result<Page, NvStxError> {
    let acked = t
        .get::<OutboxConsumer>(ck)
        .await?
        .map_or(0, |c| c.record.acked_order);
    // SEAM-03 INV-MD-31: the broker answers only object.committed and how far it read; the other classes are passed.
    // A trimmed prefix resets to the first retained event (§3.12 retention).
    let rows = super::reclaim::outbox_class_after_or_reset(
        t,
        &ck.consumer_id,
        partition,
        acked,
        MAX_OUTBOX_READ,
        kind.class,
    )
    .await?;
    let (through, full) = (rows.through, rows.more);
    let mut seen = PageReads::default();
    let mut events = Vec::with_capacity(rows.events.len());
    let mut times = Vec::with_capacity(rows.events.len());
    let mut first_bucket = None;
    for (k, ev) in rows.events {
        times.push(ev.time_ns);
        let got = delivery_of(
            t,
            partition,
            k.commit_order,
            &ev,
            serves,
            namespace,
            kind,
            &mut seen,
        )
        .await?;
        if let Some((_, e)) = got.as_ref() {
            first_bucket = first_bucket.or(Some(e.bucket_id));
        }
        events.push((k.commit_order, got));
    }
    Ok(Page {
        acked,
        events,
        through,
        times,
        full,
        first_bucket,
    })
}

/// (S3.5 part (c)) The DestinationGrant pointer of a derived output whose job runs under `binding`: that PluginBinding's
/// field 17 `output.destination_grant` (`None`: the binding publishes no derived output), or with no binding record the
/// host's own (a development bed's configured pointer; a product sink has none).
pub(crate) fn output_grant(binding: Option<&Bound>) -> OutputGrant {
    match binding {
        // SEAM-16 INV-EXT-14: a bound job's pointer is its binding's alone; the host's never stands in for it
        // S4.23 t5 slice 2 (nv-stx6's ruling): with the binding and release the job's own record names, never the
        // worker's
        Some(b) => OutputGrant::Binding {
            grant: b.output,
            binding: b.binding,
            release_digest: b.release,
        },
        None => OutputGrant::Host,
    }
}

/// The registered name of `code`, for a job's outcome; `ERR_INTERNAL` for a code the registry lacks.
fn code_name(code: nv_stx_errors::ErrorCode) -> &'static str {
    nv_stx_errors::registry::lookup(code).map_or("ERR_INTERNAL", |c| c.name())
}

/// The table key of a namespace.
fn ns_key(s: &NamespaceScope) -> NsKey {
    (*s.tenant.as_bytes(), *s.namespace.as_bytes())
}

fn hex(b: &[u8]) -> Vec<u8> {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut out = Vec::with_capacity(b.len() * 2);
    for x in b {
        out.push(D[usize::from(x >> 4)]);
        out.push(D[usize::from(x & 0x0F)]);
    }
    out
}

fn internal(why: &'static str) -> NvStxError {
    tracing::warn!(why, "object.committed feed: a step was refused");
    NvStxError::builder(err::ERR_INTERNAL).build()
}

/// A fresh storage-kernel ID of kind `K` (SEAM-02 INV-DM-24: random, never derived; an entropy failure is an error).
fn mint_bytes<K: ids::IssuedBy<Storage>>() -> Result<[u8; 16], NvStxError> {
    ids::mint::<Storage, K>(&mut OsEntropy::new())
        .map(|id| *id.as_bytes())
        .map_err(|_| NvStxError::builder(err::ERR_INTERNAL).build())
}

/// The development gate as the feed's delivery port: its own `DevGate`, so its own `nvpv/1` session to
/// `nv-stx-plugin dev --serve`, which serves each session on its own worker (bed `dev-gate` builds only).
#[cfg(feature = "dev-gate")]
pub(crate) struct GateDeliver {
    gate: nv_stx_dev_gate::DevGate,
    hook: nv_stx_extension_api::hooks::HookId,
    /// The release digest `cfg` pins, named on each delivery's `ext.hook` span.
    package: [u8; 32],
}

#[cfg(feature = "dev-gate")]
impl GateDeliver {
    /// How long one delivery may take.
    pub(crate) const DEADLINE: Duration = Duration::from_secs(2);

    /// A deliverer with a session of its own to `cfg`'s socket; `None` if the catalogue lacks the hook.
    pub(crate) fn new(cfg: nv_stx_dev_gate::DevGateConfig) -> Option<Self> {
        Some(Self {
            package: cfg.release_digest,
            gate: nv_stx_dev_gate::DevGate::new(cfg),
            hook: nv_stx_extension_api::hooks::HookId::from_name("object.committed")?,
        })
    }
}

/// The registered code name of a failed delivery, as `put.admit` refuses with it (`EXT_*`).
fn failure_name(e: ExtError) -> &'static str {
    nv_stx_errors::registry::lookup(super::put_admit::gate_failure(e))
        .map_or("ERR_INTERNAL", |c| c.name())
}

#[cfg(feature = "dev-gate")]
impl Deliver for GateDeliver {
    fn package(&self) -> Option<[u8; 32]> {
        Some(self.package)
    }

    /// Never drops an output: an observer that answered one through this method is refused (the feed calls
    /// [`Deliver::deliver_output`]).
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        match self.deliver_output(ev) {
            (Delivery::Delivered, _, Some(_)) => (Delivery::Refused, "EXT_CAPABILITY_DENIED"),
            (d, o, _) => (d, o),
        }
    }

    fn deliver_output(
        &self,
        ev: &CommittedEvent,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        let md: Vec<(&[u8], &[u8])> = ev
            .user_metadata
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        let view = nv_stx_extension_api::provider_channel::dev_gate::CommittedView {
            bucket: &ev.bucket,
            key: &ev.key,
            size: ev.size,
            content_type: &ev.content_type,
            user_metadata: &md,
        };
        delivered(
            self.gate
                .committed(ev.operation_id, self.hook, view, Self::DEADLINE),
        )
    }
}

/// What a port's answer for one event comes to (the development gate's and, S3.4, the supervised worker's): the
/// observer's acknowledgement (with its output), its own error (consumed), a provider's refusal for good
/// (dead-lettered), or any other failure (delivered again; the PUT stands either way, SEAM-16 INV-EXT-24).
fn delivered(
    r: Result<Option<DerivedOutput>, ExtError>,
) -> (Delivery, &'static str, Option<DerivedOutput>) {
    match r {
        Ok(output) => {
            tracing::debug!(
                output = output.is_some(),
                "object.committed feed: acknowledged"
            );
            (Delivery::Delivered, ACK, output)
        }
        Err(ExtError::HookError) => {
            tracing::warn!("object.committed feed: the observer answered an error (consumed)");
            (Delivery::Delivered, OBSERVER_ERROR, None)
        }
        Err(
            e @ (ExtError::HookDenied
            | ExtError::BindingSuspended
            | ExtError::BindingRevoked
            | ExtError::CapabilityDenied),
        ) => {
            tracing::warn!(error = ?e, "object.committed feed: the provider refused the delivery; dead-lettered (the PUT stands)");
            let name = if e == ExtError::HookDenied {
                "EXT_HOOK_DENIED"
            } else {
                failure_name(e)
            };
            (Delivery::Refused, name, None)
        }
        // S4.23 piece C: the observer answered, but a webhook it sent was not delivered, or the binding's state failed
        // one of its state calls on the host side: retried, never replayed
        Err(ExtError::DependencyUnavailable) => {
            tracing::warn!(
                "object.committed feed: a webhook or a state call of the delivery failed; retried (the PUT stands, SEAM-16 INV-EXT-24)"
            );
            (Delivery::Retry, EGRESS_UNDELIVERED, None)
        }
        Err(e) => {
            tracing::warn!(error = ?e, "object.committed feed: not delivered; retried (the PUT stands, SEAM-16 INV-EXT-24)");
            (Delivery::Retry, failure_name(e), None)
        }
    }
}

/// (S3.4) The supervised dev-worker's `object.committed` delivery (`nv_stx_extension::supervisor::SupervisedGate`),
/// as the committed feed's port needs it: one event, as a job under `lease` when one is given.
#[cfg(feature = "dev-worker")]
pub(crate) trait Observe: Send + Sync {
    /// Delivers one event; `Ok` is the observer's `Ack`.
    fn observe(
        &self,
        hook: nv_stx_extension_api::hooks::HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError>;

    /// (S4.23 slice 1b) As [`Self::observe`], on the worker of the binding `key` names, launched with its settings
    /// `config`. (WP-D2-04 task 7) The delivery is charged to `charge` in the broker's plugin-work counters.
    #[allow(clippy::too_many_arguments)]
    fn observe_bound(
        &self,
        key: &nv_stx_extension::supervisor::WorkerKey,
        config: &nv_stx_extension::supervisor::BindingConfigOffer,
        charge: &nv_stx_extension::supervisor::InvocationCharge,
        hook: nv_stx_extension_api::hooks::HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError>;
}

#[cfg(feature = "dev-worker")]
impl<L: nv_stx_extension::supervisor::WorkerLauncher> Observe
    for nv_stx_extension::supervisor::SupervisedGate<L>
{
    fn observe(
        &self,
        hook: nv_stx_extension_api::hooks::HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError> {
        nv_stx_extension::supervisor::SupervisedGate::observe(self, hook, object, deadline, lease)
    }

    fn observe_bound(
        &self,
        key: &nv_stx_extension::supervisor::WorkerKey,
        config: &nv_stx_extension::supervisor::BindingConfigOffer,
        charge: &nv_stx_extension::supervisor::InvocationCharge,
        hook: nv_stx_extension_api::hooks::HookId,
        object: nv_stx_extension::supervisor::ObservedObject<'_>,
        deadline: Duration,
        lease: Option<&dyn JobLease>,
    ) -> Result<(), ExtError> {
        nv_stx_extension::supervisor::SupervisedGate::observe_bound(
            self, key, config, charge, hook, object, deadline, lease,
        )
    }
}

/// (S3.4, bed `dev-worker` builds with `[dev_worker] committed = true`) The supervised worker as the feed's delivery
/// port: each event is delivered as a job, and the worker's heartbeats and checkpoints reach the job coordinator
/// through the event's lease ([`Deliver::deliver_job`]). The same worker process serves the binding's `put.admit`.
#[cfg(feature = "dev-worker")]
pub(crate) struct WorkerDeliver {
    worker: Arc<dyn Observe>,
    hook: nv_stx_extension_api::hooks::HookId,
    /// The release digest the worker is pinned to, named on each delivery's `ext.hook` span.
    package: [u8; 32],
    /// (S3.2 output methods) What the worker's derived output is published under (`[dev_worker] output_grant`, with
    /// the sink's inline bound). `None`: the worker's output calls answer `EXT_UNSUPPORTED` and nothing is staged.
    output: Option<OutputPort>,
}

/// (S3.2 output methods) The default `[worker_resources] output_ratio`, in permille, of a plugin that requests
/// `derived.create` (SEAM-16 §3.4.1 and §3.30: ratio 8). [DESIGN] the dev worker's manifest and binding limits are not
/// plumbed to the feed, so its `max_output_ratio` is this default; a worker calling the output methods holds
/// `derived.create` (its allowlist refuses them otherwise).
#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
pub(crate) const DEFAULT_OUTPUT_RATIO_PERMILLE: u64 = 8000;

/// (S3.2 output methods) The worker port's output terms: the grant its outputs are published under and what bounds
/// them.
#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct OutputPort {
    /// The DestinationGrant `[dev_worker] output_grant` names (S3.5 part (c): for a job under a binding record, that
    /// binding's `output.destination_grant` instead): the only grant the worker's `begin_output` may name. A pointer
    /// only: the port reads its record at begin and at finish, and the sink again in the publication.
    pub(crate) grant: nv_stx_types::id::DestinationGrantId,
    /// The sink's inline bound (`EngineLimits::inline_max`, `namespace_profiles.inline_max_bytes`): slice 1 publishes
    /// inline only, so a larger output could never be published.
    pub(crate) inline_max: u64,
    /// `max_output_ratio` in permille (output bytes per 1000 source bytes).
    pub(crate) ratio_permille: u64,
    /// The grant check's clock, Unix ms (the sink's: `derived::grant_clock` of the host's stamp clock).
    pub(crate) now_ms: fn() -> u64,
}

#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
impl OutputPort {
    /// The terms of a port publishing under `grant` with the sink's `inline_max`, the default ratio and the grant
    /// check's clock `now_ms` (S4.23 t5 slice 2: the host's [`super::derived::grant_clock`], the sink's own, so a
    /// product port never reads the bed's system clock).
    pub(crate) fn new(
        grant: nv_stx_types::id::DestinationGrantId,
        inline_max: u64,
        now_ms: fn() -> u64,
    ) -> Self {
        Self {
            grant,
            inline_max,
            ratio_permille: DEFAULT_OUTPUT_RATIO_PERMILLE,
            now_ms,
        }
    }

    /// SEAM-16 §3.12.4 (owner's ruling Q4): the most bytes an output of a `source_len`-byte source may have:
    /// min(sink inline bound, 1 MiB, max_output_ratio × input), rounded down.
    pub(crate) fn bound(&self, source_len: u64) -> usize {
        let by_ratio =
            u128::from(source_len).saturating_mul(u128::from(self.ratio_permille)) / 1000;
        let bound = by_ratio
            .min(u128::from(self.inline_max))
            .min(nv_stx_extension_api::publication::MAX_OUTPUT_BODY as u128);
        usize::try_from(bound).unwrap_or(0)
    }
}

// S3.4 (review H1): a job delivery ends within its page's extra budget
#[cfg(feature = "dev-worker")]
const _: () = assert!(WorkerDeliver::DEADLINE.as_secs() < JOB_PAGE_EXTRA.as_secs());

#[cfg(feature = "dev-worker")]
impl WorkerDeliver {
    /// How long one delivery may take: a job's worker heartbeats through it, so it is longer than a gate's. Within the
    /// page budget a job port's page adds ([`JOB_PAGE_EXTRA`]).
    pub(crate) const DEADLINE: Duration = Duration::from_secs(30);

    /// A deliverer over `worker`; `None` if the catalogue lacks the hook.
    pub(crate) fn new(worker: Arc<dyn Observe>, package: [u8; 32]) -> Option<Self> {
        Some(Self {
            worker,
            hook: nv_stx_extension_api::hooks::HookId::from_name("object.committed")?,
            package,
            output: None,
        })
    }

    /// (S3.9 slice 5a) This port delivering `kind`'s hook (the `job.requested` feed's: 0x0016) instead of
    /// `object.committed`; `None` if the catalogue lacks it.
    pub(crate) fn for_kind(mut self, kind: FeedKind) -> Option<Self> {
        self.hook = nv_stx_extension_api::hooks::HookId::from_name(kind.hook)?;
        Some(self)
    }

    /// (S3.2 output methods) This port with the worker's derived output published on `output`'s terms (`[dev_worker]
    /// output_grant`): a job's worker may stage one output under exactly that grant, which the feed then publishes
    /// through its sink. `None` keeps every output call `EXT_UNSUPPORTED`.
    pub(crate) fn with_output(mut self, output: Option<OutputPort>) -> Self {
        self.output = output;
        self
    }

    fn observe(
        &self,
        ev: &CommittedEvent,
        lease: Option<&dyn FeedLease>,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        // S3.2 output methods: the job's lease, answering the host's grant, checking it at begin and finish, and holding
        // the one output the worker stages. S3.5 part (c): under a binding record the port answers that binding's own
        // output grant, the very pointer the sink publishes under (`output_grant`), and no port when it names none
        let port = match output_grant(ev.binding.as_deref()) {
            OutputGrant::Binding { grant, .. } => self
                .output
                .and_then(|p| grant.map(|grant| OutputPort { grant, ..p })),
            OutputGrant::Host => self.output,
        };
        let staging = lease.map(|l| OutputLease::new(l, port, ev, self.package));
        let lease = staging.as_ref().map(|l| l as &dyn JobLease);
        let md: Vec<(&[u8], &[u8])> = ev
            .user_metadata
            .iter()
            .map(|(n, v)| (n.as_slice(), v.as_slice()))
            .collect();
        let object = nv_stx_extension::supervisor::ObservedObject {
            bucket: &ev.bucket,
            key: &ev.key,
            size: ev.size,
            content_type: &ev.content_type,
            user_metadata: &md,
            version_seq: ev.version_seq,
            version_kind: ev.version_kind,
        };
        // S4.23 slice 1b: under the bucket's own binding, its worker launched with the binding's settings (`{}` for a
        // configless one); a bucket with no records keeps the port's own key
        let r = match ev.binding.as_deref() {
            Some(b) => {
                let key = nv_stx_extension::supervisor::WorkerKey {
                    binding: b.binding,
                    generation: b.generation,
                    digest: self.package,
                    namespace: Some(ev.namespace),
                };
                let config = b.settings.clone().map_or_else(
                    nv_stx_extension::supervisor::BindingConfigOffer::default,
                    |settings_json| nv_stx_extension::supervisor::BindingConfigOffer {
                        settings_json,
                    },
                );
                // WP-D2-04 task 7 (SEAM-16 §3.25): charged to the event's bucket and invoking principal, as the broker
                // read them with the page, never from the worker
                let charge = nv_stx_extension::supervisor::InvocationCharge {
                    bucket: Some(ev.bucket_id),
                    principal: ev.invoker,
                };
                self.worker.observe_bound(
                    &key,
                    &config,
                    &charge,
                    self.hook,
                    object,
                    Self::DEADLINE,
                    lease,
                )
            }
            None => self
                .worker
                .observe(self.hook, object, Self::DEADLINE, lease),
        };
        // S3.2 output methods: only an acknowledged job answers its staged output, which the feed then publishes
        // through its sink (SEAM-16 INV-EXT-26: staging is a proposal; the sink rechecks the grant and the job fence)
        delivered(r.map(|()| staging.and_then(OutputLease::take)))
    }
}

/// (S3.2 output methods) The lease a [`WorkerDeliver`] job hands its worker, the output port of SEAM-16's rulings of
/// 16 November 2026: heartbeat and checkpoint go to the feed's lease unchanged; it names the port's output grant,
/// checks the grant's record at `begin_output` and again before staging at `finish_output`, bounds the output, and
/// keeps the one output the worker stages (INV-EXT-35, [DESIGN] min(max_fanout, 1): the feed publishes one output per
/// job), refusing a second.
#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
struct OutputLease<'a> {
    inner: &'a dyn FeedLease,
    port: Option<OutputPort>,
    /// The source version's bucket: where a derived output goes unless (CT-AUZ-34) the grant is a second bucket's bound
    /// to [`Self::binding`] (`derived::output_bucket`).
    bucket: BucketId,
    /// (CT-AUZ-34) The binding the job runs under, as its own record names it (`None`: no binding record), which a
    /// second bucket's grant must name.
    binding: Option<[u8; 16]>,
    /// The source's length, which bounds the output by `max_output_ratio`.
    source_len: u64,
    /// The worker's release, which the grant must name.
    release: [u8; 32],
    /// (S4.23 t5 slice 2, nv-stx6's SEAM-16 condition 1) The job's binding record pins this worker's release (or the
    /// job runs under no binding). `false`: every output call is `EXT_CAPABILITY_DENIED` and nothing is staged, so a
    /// worker never publishes under a binding pinned to another release.
    pinned: bool,
    /// What `begin_output`'s check read of the grant, which `finish_output` rechecks.
    begun: Mutex<Option<GrantSeen>>,
    staged: Mutex<Option<DerivedOutput>>,
}

/// (S3.2 output methods) What the port read of the grant at `begin_output` (SEAM-16 owner's ruling Q1: at finish the
/// grant must still be live with the same generation and binding), and the output's bound.
#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
#[derive(Clone, Debug, PartialEq, Eq)]
struct GrantSeen {
    generation: u64,
    binding_id: Vec<u8>,
    binding_generation: u64,
    bound: usize,
}

#[cfg_attr(
    not(feature = "dev-worker"),
    allow(
        dead_code,
        reason = "S4.23 t5 slice 2: the output port of the product job port (ResolverDeliver) and the bed worker port; a build with neither has none"
    )
)]
impl<'a> OutputLease<'a> {
    fn new(
        inner: &'a dyn FeedLease,
        port: Option<OutputPort>,
        ev: &CommittedEvent,
        release: [u8; 32],
    ) -> Self {
        let (pinned, binding) = match output_grant(ev.binding.as_deref()) {
            OutputGrant::Binding {
                release_digest,
                binding,
                ..
            } => (release_digest == release, Some(binding)),
            OutputGrant::Host => (true, None),
        };
        if !pinned {
            tracing::warn!(
                "object.committed feed: the job's binding pins another release than its worker's; its outputs are refused"
            );
        }
        Self {
            inner,
            port,
            bucket: ev.bucket_id,
            binding,
            source_len: ev.size,
            release,
            pinned,
            begun: Mutex::new(None),
            staged: Mutex::new(None),
        }
    }

    /// The output the worker staged, if any.
    fn take(self) -> Option<DerivedOutput> {
        self.staged.into_inner().ok().flatten()
    }

    /// The grant's record, read now through the feed's lease, if it covers this job's output now (live, unexpired,
    /// this bucket, or (CT-AUZ-34) the second bucket of a grant naming this job's binding, and release,
    /// `nvstx:derived.create`); otherwise `EXT_CAPABILITY_DENIED`. A failed read is the read's own refusal, never a pass.
    fn covering_grant(
        &self,
        port: &OutputPort,
        at: &'static str,
    ) -> Result<DestinationGrant, ExtError> {
        let Some(row) = self.inner.destination_grant(port.grant)? else {
            tracing::warn!(
                at,
                "object.committed feed: a job worker's destination grant has no record; refused"
            );
            return Err(ExtError::CapabilityDenied);
        };
        // SEAM-14 INV-AUZ-36: (CT-AUZ-34) the output's bucket: the source's own, or a second bucket of the namespace whose
        // grant names this job's binding; any other bucket's grant covers nothing here
        let Some(target) = super::derived::output_bucket(&row, self.bucket, self.binding) else {
            tracing::warn!(
                at,
                "object.committed feed: a job worker's destination grant is another bucket's and not bound to its binding; refused"
            );
            return Err(ExtError::CapabilityDenied);
        };
        if let Err(why) = row.covers(target.as_bytes(), &self.release, (port.now_ms)()) {
            tracing::warn!(at, why = ?why, "object.committed feed: a job worker's destination grant does not cover its output; refused");
            return Err(ExtError::CapabilityDenied);
        }
        Ok(row)
    }
}

impl JobLease for OutputLease<'_> {
    fn heartbeat(&self) -> Result<(), ExtError> {
        self.inner.heartbeat()
    }

    fn checkpoint(&self, progress: &[u8]) -> Result<(), ExtError> {
        self.inner.checkpoint(progress)
    }

    // S3.9 slice 3: the job's source version, read by the feed (the broker checked the call first)
    fn read_source(&self, offset: u64, len: u32) -> Result<Vec<u8>, ExtError> {
        self.inner.read_source(offset, len)
    }

    // S4.24 slice 1: the job's catalog snapshot, read by the feed (the broker checked the call first)
    fn catalog_open(&self) -> Result<std::time::Duration, ExtError> {
        self.inner.catalog_open()
    }

    fn catalog_scan(
        &self,
        after: Option<&[u8]>,
        limit: u32,
        max_bytes: usize,
    ) -> Result<CatalogPage, ExtError> {
        self.inner.catalog_scan(after, limit, max_bytes)
    }

    fn catalog_close(&self) {
        self.inner.catalog_close();
    }

    fn output_grant(&self) -> Option<[u8; 16]> {
        self.port.map(|p| *p.grant.as_bytes())
    }

    fn open_output(
        &self,
        grant: [u8; 16],
        key: &[u8],
        content_type: &[u8],
    ) -> Result<usize, ExtError> {
        let _ = content_type;
        // S4.23 t5 slice 2: a worker serving a binding pinned to another release opens nothing
        if !self.pinned {
            return Err(ExtError::CapabilityDenied);
        }
        // no grant: nothing may be opened (the broker refuses begin_output first; this holds without it)
        let Some(port) = self.port else {
            return Err(ExtError::Unsupported);
        };
        // SEAM-16 INV-EXT-14: only the port's own grant, whatever the caller names (SEAM-14 INV-AUZ-36)
        if grant != *port.grant.as_bytes() {
            return Err(ExtError::CapabilityDenied);
        }
        let mut begun = self
            .begun
            .lock()
            .map_err(|_| ExtError::DependencyUnavailable)?;
        // SEAM-16 INV-EXT-35: one output per job ([DESIGN] min(max_fanout, 1)); the broker dedupes a repeat first
        if begun.is_some() {
            return Err(ExtError::WorkerResourceExceeded);
        }
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) a stale worker opens nothing: its lease and its binding's generation
        // are checked on the coordinator's record first (EXT_LEASE_FENCED once a cancel committed)
        self.inner.fence()?;
        // SEAM-16 INV-EXT-14: (ruling Q1) the OutputPort checks the grant's record at begin
        let row = self.covering_grant(&port, "begin_output")?;
        // SEAM-16 INV-EXT-14: (ruling Q3, §3.12.4) besides DerivedOutput::check (at finish), the key must sit inside the
        // grant's folder prefix whenever the grant names one. The DestinationGrant 0x44 record (SEAM-03
        // `destination_grant`, SEAM-14 §3.16) carries no folder or key prefix today (bucket, release, binding, actions,
        // expiry, generation, state), so it never names one and only the generated prefix applies; when the record
        // gains a prefix, refuse here (and in the finish recheck) unless `key.starts_with(prefix)`.
        let _ = key;
        let seen = GrantSeen {
            generation: row.generation,
            binding_id: row.binding_id,
            binding_generation: row.binding_generation,
            // §3.12.4 of SEAM-16 (ruling Q4): min(sink inline bound, 1 MiB, max_output_ratio × input)
            bound: port.bound(self.source_len),
        };
        let bound = seen.bound;
        *begun = Some(seen);
        Ok(bound)
    }

    fn stage_output(&self, out: DerivedOutput) -> Result<(), ExtError> {
        // no grant: nothing may be staged (the broker refuses begin_output first; this holds without it)
        let Some(port) = self.port else {
            return Err(ExtError::Unsupported);
        };
        let begun = self
            .begun
            .lock()
            .map_err(|_| ExtError::DependencyUnavailable)?
            .clone();
        // nothing is staged without begin's grant check
        let Some(begun) = begun else {
            return Err(ExtError::CapabilityDenied);
        };
        // §3.12.4 of SEAM-16 (ruling Q4): the broker refused every chunk past the bound; this holds without it
        if out.body.len() > begun.bound {
            return Err(ExtError::WorkerResourceExceeded);
        }
        let mut staged = self
            .staged
            .lock()
            .map_err(|_| ExtError::DependencyUnavailable)?;
        // SEAM-16 INV-EXT-35: one output per job ([DESIGN] min(max_fanout, 1))
        if staged.is_some() {
            tracing::warn!(
                "object.committed feed: a job worker staged a second derived output; refused"
            );
            return Err(ExtError::WorkerResourceExceeded);
        }
        // SEAM-16 INV-EXT-33: (S3.9, CT-EXT-38) a stale worker stages nothing: the lease and the binding's generation
        // again, before the grant (EXT_LEASE_FENCED once a cancel committed); the publication rechecks both in its
        // own transaction
        self.inner.fence()?;
        // SEAM-16 INV-EXT-14: (ruling Q1, with INV-EXT-26) the grant is checked again at finish, before anything is
        // staged and so before the PublicationSink can publish: still live, the same generation, the same binding. A
        // grant revoked (or reissued) between begin and finish is EXT_CAPABILITY_DENIED and nothing is staged
        let row = self.covering_grant(&port, "finish_output")?;
        if (row.generation, &row.binding_id, row.binding_generation)
            != (
                begun.generation,
                &begun.binding_id,
                begun.binding_generation,
            )
        {
            tracing::warn!(
                "object.committed feed: a job worker's destination grant changed between begin_output and finish_output; refused"
            );
            return Err(ExtError::CapabilityDenied);
        }
        *staged = Some(out);
        Ok(())
    }
}

#[cfg(feature = "dev-worker")]
impl Deliver for WorkerDeliver {
    fn package(&self) -> Option<[u8; 32]> {
        Some(self.package)
    }

    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        let (d, o, _) = self.observe(ev, None);
        (d, o)
    }

    fn takes_job(&self) -> bool {
        true
    }

    fn deliver_job(
        &self,
        ev: &CommittedEvent,
        lease: &dyn FeedLease,
    ) -> (Delivery, &'static str, Option<DerivedOutput>) {
        self.observe(ev, Some(lease))
    }
}

// S3.9 slice 5b B2: the requested job's source mint, the one call site of the kernel's mint and of purpose 45
#[cfg(feature = "dev-gate")]
pub(crate) mod requested_mint;
#[cfg(feature = "dev-gate")]
pub(crate) use requested_mint::MintIdentity;
// S4.23 task 5 slice 1c: the product port, each event on its own binding's supervised worker
mod resolver_deliver;
pub(crate) use resolver_deliver::ResolverDeliver;

// the run loop over an in-memory metadata double: deliver, stop and resume, advance the cursor
#[cfg(test)]
mod tests;

#[cfg(test)]
mod catalog_step_tests {
    #![allow(clippy::unwrap_used)] // unit tests; SEAM-01 §3.11

    use super::*;

    /// (S4.24 slice 1, the XO's lease condition) A catalog snapshot never outlives its job's lease: its lease is at most
    /// what a successful heartbeat guarantees of the job's lease (`LEASE_MS - RENEW_MIN_MS`) and at most SEAM-03's hold.
    #[test]
    fn s424_the_snapshot_lease_never_outlives_the_job_lease() {
        let ttl = snapshot_ttl();
        assert!(ttl <= Duration::from_millis(super::super::jobs::LEASE_MS));
        assert!(
            ttl <= Duration::from_millis(
                super::super::jobs::LEASE_MS - super::super::jobs::RENEW_MIN_MS
            )
        );
        assert!(ttl <= nv_stx_metadata::authority::MAX_SNAPSHOT_HOLD);
        assert!(ttl > Duration::ZERO);
    }

    /// (S4.24 slice 1, SEAM-03 owner's condition C2; SEAM-20 owner's conditions 1 and 3) DENY: a scan naming a cursor
    /// this snapshot never answered (a foreign or forged cursor, or a first page that names one) is `EXT_HANDLE_INVALID`;
    /// a scan past the snapshot's lease is `ERR_SNAPSHOT_EXPIRED`; the job's lease gone is `ERR_SNAPSHOT_EXPIRED` too,
    /// never the MD code. ALLOW: the snapshot's own last key, within its lease, may be read.
    #[test]
    fn s424_a_scan_needs_the_snapshots_own_cursor_within_its_lease() {
        let now = Instant::now();
        let snap = Snapshot {
            expires: now + Duration::from_secs(10),
            at: None,
            last: Some(b"obj-1".to_vec()),
            served: BTreeMap::new(),
        };
        // ALLOW
        assert_eq!(snap.check(Some(b"obj-1"), now), Ok(()));
        // DENY: another cursor (another bucket's key, a forged one), or none after a page was answered
        assert_eq!(
            snap.check(Some(b"obj-0"), now),
            Err(ExtError::HandleInvalid)
        );
        assert_eq!(snap.check(Some(b"zzz"), now), Err(ExtError::HandleInvalid));
        assert_eq!(snap.check(None, now), Err(ExtError::HandleInvalid));
        let fresh = Snapshot {
            expires: now + Duration::from_secs(10),
            at: None,
            last: None,
            served: BTreeMap::new(),
        };
        assert_eq!(fresh.check(None, now), Ok(()));
        assert_eq!(fresh.check(Some(b"a"), now), Err(ExtError::HandleInvalid));
        // DENY: past the lease
        assert_eq!(
            snap.check(Some(b"obj-1"), now + Duration::from_secs(10)),
            Err(ExtError::SnapshotExpired)
        );
        // DENY: the job's lease gone (the coordinator's MD_LEASE_FENCED) is the snapshot's end
        let fenced = NvStxError::builder(nv_stx_errors::md::MD_LEASE_FENCED).build();
        assert_eq!(snapshot_refusal(&fenced), ExtError::SnapshotExpired);
        let outage = NvStxError::builder(nv_stx_errors::md::MD_AUTHORITY_UNAVAILABLE).build();
        assert_eq!(snapshot_refusal(&outage), ExtError::DependencyUnavailable);
    }
}
