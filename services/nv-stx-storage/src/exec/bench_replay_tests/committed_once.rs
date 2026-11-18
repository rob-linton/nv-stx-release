//! MASTER_PLAN S6.25 (§9.12.4 items 1 and 8): exactly one `object.committed` event (outbox 0x70, counted by its
//! `commit_id`) and exactly one job (one JobIdempotencyIndex 0x86 row) per acked one-sync PUT, across a crash and the
//! start replay, and none of either for a PUT that never committed. The publication is the REAL one
//! ([`crate::exec::route_put::MdPublisher`] with an `object.committed` feed, so object-io's `publication::publish` mints
//! the event ID per attempt and commits it in the version's own transaction) over the storage tests' in-memory
//! `MetadataAuthority` ([`Mem`]), because the commit-id exclusion inside that transaction is the guard under test; the
//! feed is the real [`CommittedFeed`] with its job coordinator. A crash is a new node (feed, coordinator, port) over the
//! same store: everything in memory is lost, only what the store committed survives. Test-only, never integration
//! evidence (the real-TiKV half is the bed).

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use nv_stx_encoded_store::receipt::DurabilityReceipt;
use nv_stx_errors::{Deadline, NvStxError};
use nv_stx_format::object_meta::ObjectMetaV1;
use nv_stx_metadata::authority::{
    MetadataScope, ObjectHeadKey, ObjectVersionKey, OutboxEventKey, ScopePurpose,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::job::Job as JobRecord;
use nv_stx_metadata::records::outbox::{OutboxConsumer, OutboxEvent, event_type};
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
use nv_stx_object_io::pipeline::committed_event::partition_of;
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_object_io::pipeline::publication::{PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::reconcile::MarkerState;
use nv_stx_types::context::RequestContext;
use nv_stx_types::id::{
    AuditEventKind, BucketId, CommitId, InternalGenerationId, OutboxEventId, OutboxEventKind,
};
use nv_stx_types::name::ObjectKey;

use super::{BUCKET, OTHER_BUCKET, gen_id, job_of, live, meta, tid};
use crate::exec::audit_sealer::run_tests::{Mem, block_on};
use crate::exec::bench_ack::Job;
use crate::exec::bench_replay::{EventIds, Head, ReplayPort, Replayed, replay_namespace};
use crate::exec::committed_feed::{ACK, CommittedEvent, CommittedFeed, Deliver, Delivery};
use crate::exec::jobs::Jobs;
use crate::exec::put::{Publish, Reconciled};

/// The observer: takes every event, and counts the calls.
struct Observer(Arc<AtomicUsize>);

impl Deliver for Observer {
    fn deliver(&self, _: &CommittedEvent) -> (Delivery, &'static str) {
        self.0.fetch_add(1, Ordering::SeqCst);
        (Delivery::Delivered, ACK)
    }
}

fn now() -> u64 {
    10_000_000
}

/// One storage process: its feed (with its job coordinator, holder `holder`) and its observer's call count.
struct Node {
    feed: CommittedFeed,
    observed: Arc<AtomicUsize>,
}

fn node(holder: u8) -> Node {
    let observed = Arc::new(AtomicUsize::new(0));
    let feed = CommittedFeed::new(
        Box::new(Observer(observed.clone())),
        Arc::default(),
        crate::stamp::tests::ANY,
    )
    .with_jobs(Jobs::with_holder([holder; 16], now));
    Node { feed, observed }
}

impl Node {
    fn port<'a>(&'a self, mem: &'a Mem) -> Port<'a> {
        Port {
            mem,
            feed: &self.feed,
        }
    }

    /// The observer calls this process made.
    fn observed(&self) -> usize {
        self.observed.load(Ordering::SeqCst)
    }

    /// One feed pass over what the store committed. The double keeps committed outbox rows with every other row, and
    /// the feed's `outbox_after` reads its typed outbox, so the rows are mirrored there first (harness only).
    fn drain(&self, mem: &Mem) -> usize {
        for e in mem.rows_of::<OutboxEvent>() {
            let p = u16::try_from(e.partition).unwrap();
            let k = OutboxEventKey {
                partition: p,
                commit_order: e.commit_order,
                event: OutboxEventId::from_bytes(<[u8; 16]>::try_from(e.id.as_slice()).unwrap())
                    .unwrap(),
            };
            mem.outbox
                .lock()
                .unwrap()
                .insert((p, e.commit_order), (k, e));
        }
        block_on(self.feed.run_once(mem)).delivered
    }

    /// After a restart the feed knows a namespace only once a commit in it is handed over: the next commit there
    /// (any PUT's) queues all its partitions. A replay that publishes nothing hands none over, so the test stands in
    /// for that next commit.
    fn next_commit_in_namespace(&self, job: &Job) {
        self.feed.committed(
            &job.ctx,
            job.put.bucket,
            partition_of(job.put.bucket, &job.put.key),
        );
    }
}

/// The replay and background publication port of one process: the product publication with its feed over [`Mem`].
struct Port<'a> {
    mem: &'a Mem,
    feed: &'a CommittedFeed,
}

impl Publish for Port<'_> {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        crate::exec::route_put::MdPublisher(
            self.mem,
            None,
            None,
            None,
            Some(self.feed),
            None,
            nv_stx_kernel::resources::metering::Metering::Disabled,
        )
        .publish(req)
        .await
    }

    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &PutRequest,
        _: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        panic!("the one-sync arm never reconciles (an absent marker would be withdrawn)");
    }

    async fn marker(
        &self,
        _: &RequestContext,
        _: &PutRequest,
        commit_id: CommitId,
    ) -> Result<MarkerState, NvStxError> {
        // every publication commit writes its marker (INV-MD-60); the double keeps the committed ones
        let committed = self
            .mem
            .markers
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.key().commit() == commit_id);
        Ok(if committed {
            MarkerState::Committed
        } else {
            MarkerState::Absent
        })
    }
}

impl ReplayPort for Port<'_> {
    fn head(
        &self,
        ctx: &RequestContext,
        bucket: BucketId,
        key: &ObjectKey,
    ) -> Result<Option<Head>, NvStxError> {
        let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo)?;
        let head_key = ObjectHeadKey {
            bucket,
            key: key.clone(),
        };
        let Some(head) = self.mem.get::<ObjectHead>(&scope, &head_key) else {
            return Ok(None);
        };
        let generation = <[u8; 16]>::try_from(head.current.as_slice()).unwrap();
        let version_key = ObjectVersionKey {
            bucket,
            key: key.clone(),
            generation: InternalGenerationId::from_bytes(generation).unwrap(),
        };
        let version = self.mem.get::<ObjectVersion>(&scope, &version_key);
        Ok(Some(Head {
            generation,
            committed_at_ns: version.map(|v| v.committed_at_ns),
        }))
    }

    /// The background thread's (and the replay's) `publish_settled`.
    fn publish(&self, job: &Job) -> Result<crate::exec::bench_ack::Published, NvStxError> {
        // with a timer: the real publication's conflict backoff sleeps on it (SEAM-05 INV-IO-52)
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()
            .unwrap();
        crate::exec::bench_ack::publish_settled(self, rt.handle(), job)
            .map(|()| crate::exec::bench_ack::Published::Committed)
    }

    /// S6.25 (P): the product's hand-off, as `MdReplay` makes it (the committed feed; no index feed here).
    fn seen(&self, ctx: &RequestContext, bucket: BucketId, key: &ObjectKey) {
        crate::exec::bench_replay::queue_settled(Some(self.feed), None, ctx, bucket, key);
    }

    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        block_on(<Self as Publish>::marker(
            self,
            &job.ctx,
            &job.put,
            job.commit_id,
        ))
    }
}

/// The start replay of `carriers` through `port`, drawing its event IDs from `base` up.
fn replay(port: &Port<'_>, carriers: Vec<(ObjectMetaV1, DurabilityReceipt)>, base: u8) -> Replayed {
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = base;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    replay_namespace(port, &live(), carriers, &dl, &mut ids, &mut |_| false).unwrap()
}

/// The committed `object.committed` outbox events of `commit` (by the event's `commit_id`).
fn events_of(mem: &Mem, commit: CommitId) -> usize {
    let class = event_type(EventClass::ObjectCommitted);
    mem.rows_of::<OutboxEvent>()
        .iter()
        .filter(|e| e.r#type == class && e.commit_id == commit.as_bytes())
        .count()
}

/// Every committed `object.committed` outbox event.
fn events(mem: &Mem) -> usize {
    let class = event_type(EventClass::ObjectCommitted);
    mem.rows_of::<OutboxEvent>()
        .iter()
        .filter(|e| e.r#type == class)
        .count()
}

/// The stored rows of the registry family `name` (the generated registry, an oracle independent of the feed).
fn family_rows(mem: &Mem, name: &str) -> usize {
    mem.rows
        .lock()
        .unwrap()
        .keys()
        .filter(|k| nv_stx_metadata::families::validate_key(k).unwrap().1.name == name)
        .count()
}

/// (JobIdempotencyIndex 0x86 rows, Job 0x82 rows) in the store.
fn jobs(mem: &Mem) -> (usize, usize) {
    (
        family_rows(mem, "JobIdempotencyIndex"),
        family_rows(mem, "Job"),
    )
}

/// The Job rows holding the §3.18.3 key of generation `g`'s `object.committed` delivery in the live namespace.
fn jobs_of(mem: &Mem, g: u8) -> usize {
    let ns = *live().scope.namespace.as_bytes();
    let key =
        crate::exec::jobs::idempotency_key(&ns, None, Some(&gen_id(g)), 0, "object.committed")
            .unwrap();
    mem.rows_of::<JobRecord>()
        .iter()
        .filter(|j| j.idempotency_key == key.to_vec())
        .count()
}

/// MASTER_PLAN S6.25 item 1 (ALLOW; §9.12.4 items 1 and 8): an acked one-sync PUT whose background publication
/// completes commits exactly one `object.committed` event for its commit and the feed makes exactly one job of it (one
/// 0x86 row, one Job row, the observer called once).
#[test]
fn an_acked_one_sync_put_yields_one_committed_event_and_one_job() {
    let mem = Mem::default();
    let n1 = node(0xA1);
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    ReplayPort::publish(&n1.port(&mem), &job).unwrap();
    assert_eq!(n1.drain(&mem), 1, "delivered");
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(events(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(jobs_of(&mem, 1), 1);
    assert_eq!(n1.observed(), 1);
    // a second pass finds nothing more
    assert_eq!(n1.drain(&mem), 0);
    assert_eq!(jobs(&mem), (1, 1));
}

/// MASTER_PLAN S6.25 item 2 (DENY; §9.12.4 items 1 and 8): the process crashes after the publication commit, before
/// its settle and before the feed ran. The start replay re-drives the PUT: its marker is `Committed` and its head is
/// its own version, so nothing republishes; the event count stays 1 and the restarted feed makes one job. A second
/// crash that loses the feed's cursor commit (the job finished, the cursor not moved) redelivers the event: it resolves
/// to the same 0x86 row and job, and the observer is not called again.
#[test]
fn an_acked_one_sync_put_crash_after_commit_replay_republishes_nothing() {
    let mem = Mem::default();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    {
        let n1 = node(0xA1);
        ReplayPort::publish(&n1.port(&mem), &job).unwrap();
        // crash: the feed never ran
    }
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(jobs(&mem), (0, 0));

    let n2 = node(0xA2);
    let port = n2.port(&mem);
    assert_eq!(
        ReplayPort::marker(&port, &job).unwrap(),
        MarkerState::Committed
    );
    let r = replay(&port, vec![meta(BUCKET, b"k", 1, 100)], 10);
    assert_eq!((r.published, r.current), (0, 1), "nothing republished");
    assert_eq!(events_of(&mem, job.commit_id), 1);
    n2.next_commit_in_namespace(&job);
    assert_eq!(n2.drain(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(jobs_of(&mem, 1), 1);
    assert_eq!(n2.observed(), 1);
    drop(n2);

    // crash with the cursor commit lost: the event is read again
    assert_eq!(mem.remove_all::<OutboxConsumer>(), 1, "harness: one cursor");
    let n3 = node(0xA3);
    let r = replay(&n3.port(&mem), vec![meta(BUCKET, b"k", 1, 100)], 20);
    assert_eq!((r.published, r.current), (0, 1));
    n3.next_commit_in_namespace(&job);
    assert_eq!(n3.drain(&mem), 1, "settled by its succeeded job");
    assert_eq!(n3.observed(), 0, "the observer is not called again");
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(events(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
}

/// MASTER_PLAN S6.25 item 2, the in-transaction guard (DENY; §9.12.4 items 1 and 8): a publication of a PUT whose
/// commit already landed (the background thread's retry after a lost reply, or any replay that got past the head
/// check) mints a fresh event ID for its attempt, and the version's commit-id exclusion inside the publication
/// transaction refuses it; the marker settles it. One version, one marker, one event, one job.
#[test]
fn a_retried_publication_of_a_committed_put_commits_no_second_event() {
    let mem = Mem::default();
    let n1 = node(0xA1);
    let port = n1.port(&mem);
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    ReplayPort::publish(&port, &job).unwrap();
    let (_, commits, _) = mem.counts();
    assert_eq!(commits, 1, "harness: the first publication committed");
    ReplayPort::publish(&port, &job).unwrap();
    ReplayPort::publish(&port, &job).unwrap();
    // the retries ran the publication transaction (an oracle beside the counts below) and none committed
    let (begins, commits, _) = mem.counts();
    assert!(begins >= 2, "each retry began its transaction: {begins}");
    assert_eq!(commits, 0, "no retry committed");
    assert_eq!(mem.rows_of::<ObjectVersion>().len(), 1);
    assert_eq!(mem.markers.lock().unwrap().len(), 1);
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(n1.drain(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(n1.observed(), 1);
}

/// The most feed passes a restarted feed gets to deliver what it owes: [`FEED_PASSES`] x
/// [`crate::exec::committed_feed::FEED_TICK`] (1 s) of simulated time after the restart.
const FEED_PASSES: usize = 5;

/// MASTER_PLAN S6.25 (§9.12.4 item 1, XO order 9 November 2026: the idle-namespace delivery gap): the process crashes
/// after the publication commit and before the feed delivered the event. The start replay publishes nothing (the
/// marker is `Committed`), and NO new commit lands in the namespace afterwards. The restarted feed delivers the event
/// within [`FEED_PASSES`] passes anyway: one job, the observer called once.
#[test]
fn an_undelivered_event_in_an_idle_namespace_is_delivered_after_restart() {
    let mem = Mem::default();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    {
        let n1 = node(0xA1);
        ReplayPort::publish(&n1.port(&mem), &job).unwrap();
        // crash: the feed never ran
    }
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(jobs(&mem), (0, 0));

    // restart: the start replay, then the feed's passes; nothing else is committed in the namespace
    let n2 = node(0xA2);
    let port = n2.port(&mem);
    assert_eq!(
        ReplayPort::marker(&port, &job).unwrap(),
        MarkerState::Committed
    );
    let r = replay(&port, vec![meta(BUCKET, b"k", 1, 100)], 10);
    assert_eq!((r.published, r.current), (0, 1), "nothing republished");
    let mut delivered = 0;
    for _ in 0..FEED_PASSES {
        delivered += n2.drain(&mem);
    }
    assert_eq!(
        delivered, 1,
        "the undelivered event is delivered within {FEED_PASSES} feed passes of the restart"
    );
    assert_eq!(n2.observed(), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(jobs_of(&mem, 1), 1);
    assert_eq!(events(&mem), 1);
}

/// MASTER_PLAN S6.25 (P) PRESERVE (XO order, 9 November 2026): the start replay's hand-off never redelivers what a
/// feed's cursor has passed. The idle-namespace event is delivered after the first restart; two more restarts replay
/// the same carrier (its marker `Committed`, the head current) and hand the namespace to a fresh feed each time: no
/// delivery, the observer never called, still one event and one job.
#[test]
fn the_replay_hand_off_never_redelivers_what_the_cursor_passed() {
    let mem = Mem::default();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    {
        let n1 = node(0xA1);
        ReplayPort::publish(&n1.port(&mem), &job).unwrap();
    }
    let n2 = node(0xA2);
    let r = replay(&n2.port(&mem), vec![meta(BUCKET, b"k", 1, 100)], 10);
    assert_eq!((r.published, r.current), (0, 1));
    let delivered: usize = (0..FEED_PASSES).map(|_| n2.drain(&mem)).sum();
    assert_eq!(delivered, 1, "the first restart delivers it");
    assert_eq!(n2.observed(), 1);
    for (base, id) in [(20, 0xA3), (30, 0xA4)] {
        let n = node(id);
        let port = n.port(&mem);
        assert_eq!(
            ReplayPort::marker(&port, &job).unwrap(),
            MarkerState::Committed
        );
        let r = replay(&port, vec![meta(BUCKET, b"k", 1, 100)], base);
        assert_eq!((r.published, r.current), (0, 1), "nothing republished");
        let again: usize = (0..FEED_PASSES).map(|_| n.drain(&mem)).sum();
        assert_eq!(again, 0, "the cursor passed it: nothing is delivered again");
        assert_eq!(n.observed(), 0);
    }
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(events(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(jobs_of(&mem, 1), 1);
}

/// MASTER_PLAN S6.25 item 3 (DENY; §9.12.4 items 1 and 8): the process crashes after the answer, before the
/// publication commit. The start replay publishes it once: one event, one job. A second crash after the replay's commit
/// (before the floor advanced) replays it again: it is current, nothing republishes, and the counts stay 1 and 1.
#[test]
fn an_acked_one_sync_put_crash_before_commit_replay_publishes_once() {
    let mem = Mem::default();
    let job = job_of(meta(BUCKET, b"k", 1, 100));
    // crash before the background publication ran
    assert_eq!(events(&mem), 0);

    let n2 = node(0xA2);
    let port = n2.port(&mem);
    assert_eq!(
        ReplayPort::marker(&port, &job).unwrap(),
        MarkerState::Absent
    );
    let r = replay(&port, vec![meta(BUCKET, b"k", 1, 100)], 10);
    assert_eq!((r.published, r.current), (1, 0));
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(n2.drain(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
    assert_eq!(jobs_of(&mem, 1), 1);
    assert_eq!(n2.observed(), 1);
    drop(n2);

    let n3 = node(0xA3);
    let r = replay(&n3.port(&mem), vec![meta(BUCKET, b"k", 1, 100)], 20);
    assert_eq!((r.published, r.current), (0, 1));
    n3.next_commit_in_namespace(&job);
    n3.drain(&mem);
    assert_eq!(n3.observed(), 0);
    assert_eq!(events_of(&mem, job.commit_id), 1);
    assert_eq!(events(&mem), 1);
    assert_eq!(jobs(&mem), (1, 1));
}

/// MASTER_PLAN S6.25 item 3b (DENY, XO 9 November 2026; §9.12.4 items 1 and 8): a PUT refused before its publication
/// commit (its carrier names a bucket its namespace does not own, so the kernel refuses its context) yields no event
/// and no job, also after a second replay. PRESERVE: the namespace's own PUT in the same replays yields one of each.
#[test]
fn a_put_that_never_committed_yields_no_event_and_no_job_even_after_replay() {
    let mem = Mem::default();
    let carriers = || vec![meta(OTHER_BUCKET, b"x", 1, 100), meta(BUCKET, b"y", 2, 101)];
    let mut x_commit = [0xC0u8; 16];
    x_commit[15] = 1;
    let x_commit = CommitId::from_bytes(x_commit).unwrap();
    for (holder, base) in [(0xA2, 10), (0xA3, 20)] {
        let n = node(holder);
        let r = replay(&n.port(&mem), carriers(), base);
        assert_eq!(
            r.refused, 1,
            "the foreign carrier is refused at every start"
        );
        n.next_commit_in_namespace(&job_of(meta(BUCKET, b"y", 2, 101)));
        n.drain(&mem);
        assert_eq!(events_of(&mem, x_commit), 0);
        assert_eq!(jobs_of(&mem, 1), 0);
        // PRESERVE
        assert_eq!(events(&mem), 1);
        assert_eq!(jobs_of(&mem, 2), 1);
        assert_eq!(jobs(&mem), (1, 1));
    }
}

/// MASTER_PLAN S6.25 item 3b (DENY, XO 9 November 2026; §9.12.4 items 1 and 8): an acked PUT refused at its publication
/// commit (a newer PUT of the key is current, so the head-age guard refuses it inside the transaction and its event
/// never commits) yields no event and no job, also after a crash and the start replay (superseded, never published).
/// PRESERVE: the newer PUT has exactly one of each.
#[test]
fn a_put_refused_at_the_publication_commit_yields_no_event_and_no_job_even_after_replay() {
    let mem = Mem::default();
    let older = job_of(meta(BUCKET, b"k", 1, 100));
    let newer = job_of(meta(BUCKET, b"k", 2, 200));
    {
        let n1 = node(0xA1);
        let port = n1.port(&mem);
        ReplayPort::publish(&port, &newer).unwrap();
        // the older answer's late background publication: superseded, nothing written
        ReplayPort::publish(&port, &older).unwrap();
        assert_eq!(n1.drain(&mem), 1);
        assert_eq!(events_of(&mem, older.commit_id), 0);
        assert_eq!(jobs_of(&mem, 1), 0);
    }
    let n2 = node(0xA2);
    let r = replay(
        &n2.port(&mem),
        vec![meta(BUCKET, b"k", 1, 100), meta(BUCKET, b"k", 2, 200)],
        10,
    );
    assert_eq!((r.published, r.superseded, r.current), (0, 1, 1));
    n2.next_commit_in_namespace(&newer);
    n2.drain(&mem);
    assert_eq!(events_of(&mem, older.commit_id), 0);
    assert_eq!(jobs_of(&mem, 1), 0);
    // PRESERVE
    assert_eq!(events_of(&mem, newer.commit_id), 1);
    assert_eq!(events(&mem), 1);
    assert_eq!(jobs_of(&mem, 2), 1);
    assert_eq!(jobs(&mem), (1, 1));
}

/// S4.23 piece C (T4): a silent or failing webhook sink never holds a foreground call. The feed thread is held inside a
/// delivery whose sink never answers (the port blocks, as a worker waits on a destination that does not answer) while
/// the foreground runs 20 one-sync PUT publications (the REAL `MdPublisher` with this feed, which commits each event and
/// hands it to the feed) and, for each, the metadata reads of a GET (head and version). ALLOW: every foreground call
/// completes within [`FOREGROUND_BOUND`] and all 20 commit their events, while the sink still holds the feed thread: no
/// foreground call waited on it. The released sink then fails (an undelivered webhook): its event's job is retried, not
/// consumed. Test-only, a unit-level stand-in for S3 latency (no lb, no wire, no worker process; the bed is the real
/// half).
#[test]
fn s423c_a_silent_or_failing_sink_never_holds_a_foreground_put_or_get() {
    use std::sync::Mutex;
    use std::sync::mpsc;

    use crate::exec::committed_feed::EGRESS_UNDELIVERED;

    /// How long the sink holds at most (so a test that regressed ends instead of hanging).
    const HOLD: Duration = Duration::from_secs(20);
    /// The most one foreground call may take: far below [`HOLD`].
    const FOREGROUND_BOUND: Duration = Duration::from_secs(2);

    /// A sink that never answers until released, then fails.
    struct Silent {
        entered: Mutex<mpsc::Sender<()>>,
        release: Mutex<mpsc::Receiver<()>>,
    }

    impl Deliver for Silent {
        fn deliver(&self, _: &CommittedEvent) -> (Delivery, &'static str) {
            let _ = self.entered.lock().unwrap().send(());
            let _ = self.release.lock().unwrap().recv_timeout(HOLD);
            (Delivery::Retry, EGRESS_UNDELIVERED)
        }
    }

    let mem = Mem::default();
    let (entered_tx, entered) = mpsc::channel();
    let (release, release_rx) = mpsc::channel();
    let n = Node {
        feed: CommittedFeed::new(
            Box::new(Silent {
                entered: Mutex::new(entered_tx),
                release: Mutex::new(release_rx),
            }),
            Arc::default(),
            crate::stamp::tests::ANY,
        )
        .with_jobs(Jobs::with_holder([0xA5; 16], now)),
        observed: Arc::new(AtomicUsize::new(0)),
    };
    let first = job_of(meta(BUCKET, b"t4-0", 1, 100));
    ReplayPort::publish(&n.port(&mem), &first).unwrap();
    std::thread::scope(|s| {
        let feed = s.spawn(|| n.drain(&mem));
        entered
            .recv_timeout(HOLD)
            .expect("the feed thread reached the silent sink");
        let port = n.port(&mem);
        let mut slowest = Duration::ZERO;
        for i in 1..=20u8 {
            let job = job_of(meta(
                BUCKET,
                format!("t4-{i}").as_bytes(),
                i + 1,
                100 + i64::from(i),
            ));
            let t = Instant::now();
            ReplayPort::publish(&port, &job).unwrap();
            let head = port.head(&job.ctx, job.put.bucket, &job.put.key).unwrap();
            slowest = slowest.max(t.elapsed());
            assert_eq!(
                head.map(|h| h.generation),
                Some(gen_id(i + 1)),
                "the GET's reads see the PUT"
            );
            assert_eq!(
                events_of(&mem, job.commit_id),
                1,
                "PUT {i} committed its event"
            );
        }
        assert!(
            !feed.is_finished(),
            "the sink still holds the feed thread: no foreground call waited on it"
        );
        assert!(
            slowest < FOREGROUND_BOUND,
            "the slowest foreground PUT and GET took {slowest:?}"
        );
        release.send(()).unwrap();
        assert_eq!(feed.join().unwrap(), 0, "the failed send is not a delivery");
    });
    // the failing sink's event is retried as its job, never consumed
    let j = mem.rows_of::<JobRecord>();
    assert_eq!(j.len(), 1);
    assert_eq!(
        (j[0].job_state(), j[0].outcome.as_str()),
        (
            Some(nv_stx_metadata::records::job::JobState::Retryable),
            EGRESS_UNDELIVERED
        )
    );
    assert_eq!(events(&mem), 21);
}
