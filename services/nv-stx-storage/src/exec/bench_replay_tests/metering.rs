//! S6.25 item 1(b) (SEAM-25 §3.8; owner rulings STOP-4, STOP-5): storage's PUT publishers carry the node's metering
//! switch, so a two-sync PUT ([`MdPublisher`]), the one-sync background publication and the start's replay (both
//! [`MdBackground`]) write the version's `metering.evidence` event in its own publication transaction, once per
//! CommitId.
//!
//! Oracle: the rows the storage tests' in-memory `MetadataAuthority` committed
//! ([`crate::exec::audit_sealer::run_tests::Mem`]), decoded with SEAM-03's outbox codec and SEAM-25's own evidence
//! decoder; never a publisher's return value. The publication itself is the real one (object-io's
//! `publication::publish_metered`). Test-only, never integration evidence (the real-TiKV half is the bed's, S4).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use nv_stx_billing::evidence as bil;
use nv_stx_errors::{Deadline, Effect, NvStxError, ReconcileRef, err, io};
use nv_stx_kernel::resources::metering::Metering;
use nv_stx_metadata::authority::{
    BucketRecordKey, MetadataScope, ObjectHeadKey, ObjectVersionKey, Record, RecordKey,
    ScopePurpose,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::{ObjectHead, ObjectVersion};
use nv_stx_object_io::pipeline::engine::PutRequest;
use nv_stx_object_io::pipeline::publication::{PublishOutcome, PublishRequest};
use nv_stx_object_io::pipeline::versioning::{
    DeleteDisposition, PublicVersion, PublishDisposition, Supersede, UNVERSIONED_PUBLISH,
    VersionPolicy,
};
use nv_stx_types::id::{CommitId, InternalGenerationId};

use super::*;
use crate::exec::audit_sealer::AuditSealer;
use crate::exec::audit_sealer::run_tests::Mem;
use crate::exec::bench_ack::{BenchAck, publish_job, publish_settled_with, versioned_buckets};
use crate::exec::put::{Publish, Reconciled};
use crate::exec::reclaim::Reclaimer;
use crate::exec::route_put::{BackgroundAuthority, MdBackground, MdPublisher, metering_at_start};

impl BackgroundAuthority for Arc<Mem> {
    type Md = Mem;
    fn authority(&self) -> &Mem {
        self
    }
}

fn rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

/// `IO_COMMIT_AMBIGUOUS` as the publication answers it: effect unknown, reconciled by `commit_id` (INV-ERR-13).
fn ambiguous(commit_id: CommitId) -> NvStxError {
    NvStxError::builder(io::IO_COMMIT_AMBIGUOUS)
        .effect(Effect::Unknown)
        .reconcile(ReconcileRef::Commit {
            commit_id: u128::from_be_bytes(*commit_id.as_bytes()),
        })
        .build()
}

/// The background port over `mem`, as the exec host builds it, with `metering`.
fn background(mem: &Arc<Mem>, metering: Metering) -> MdBackground<Arc<Mem>> {
    MdBackground {
        meta: Arc::clone(mem),
        reclaim: Arc::new(Reclaimer::new(
            Duration::from_secs(3600),
            crate::stamp::tests::ANY,
        )),
        cap: [0x5C; 16],
        sealer: Arc::new(AuditSealer::new(
            [1; 16],
            None,
            None,
            crate::stamp::tests::ANY,
        )),
        feed: None,
        index: None,
        metering,
    }
}

/// The two-sync publisher over `mem`, with `metering` (no feed, sealer or reclaimer: none bears on the evidence).
fn two_sync(mem: &Mem, metering: Metering) -> MdPublisher<'_, Mem> {
    MdPublisher(mem, None, None, None, None, None, metering)
}

fn scope_of(job: &Job) -> MetadataScope {
    MetadataScope::from_verified(&job.ctx, ScopePurpose::ObjectIo).unwrap()
}

/// Writes BUCKET's record (owner `[6; 16]`, `Active`, `versioning`) in `job`'s namespace.
fn seed_bucket(mem: &Mem, job: &Job, versioning: Versioning) {
    let b = bucket_ctx(BUCKET);
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"meter".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: versioning as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    let key = BucketRecordKey { bucket: b.bucket }
        .encode(&scope_of(job))
        .unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    mem.rows.lock().unwrap().insert(key, (1, body));
}

/// Every committed `metering.evidence` payload, decoded through SEAM-25's own decoder.
fn evidence(mem: &Mem) -> Vec<bil::LifecycleDelta> {
    let ty = event_type(EventClass::MeteringEvidence);
    mem.rows_of::<OutboxEvent>()
        .into_iter()
        .filter(|e| e.r#type == ty)
        .map(|e| match bil::decode(&e.data).unwrap().body {
            Some(bil::Body::Lifecycle(l)) => l,
            other => panic!("not a lifecycle body: {other:?}"),
        })
        .collect()
}

fn versions(mem: &Mem) -> Vec<Vec<u8>> {
    mem.rows_of::<ObjectVersion>()
        .into_iter()
        .map(|v| v.commit_id)
        .collect()
}

fn job(key: &[u8], g: u8, at: i64) -> Job {
    job_of(meta(BUCKET, key, g, at))
}

/// `commit_id`'s marker as the double committed it: the double keeps each commit's marker in [`Mem::markers`], not in
/// its rows, so the product's marker read (a row read) never sees one; answered from there, as the E3 port does.
fn marker_of(mem: &Mem, commit_id: CommitId) -> MarkerState {
    use nv_stx_metadata::records::publication::MarkerOutcome;
    let markers = mem.markers.lock().unwrap();
    match markers.iter().find(|m| m.key().commit() == commit_id) {
        None => MarkerState::Absent,
        Some(m) if m.body().outcome == MarkerOutcome::Abandoned as i32 => MarkerState::Abandoned,
        Some(_) => MarkerState::Committed,
    }
}

// ---------------------------------------------------------------- the two-sync publisher

/// CT-BIL-06 ALLOW / PRESERVE (two-sync): with metering on, the PUT's publication commits exactly one evidence row (the
/// bucket owner, the PUT's actor, `+L`/`+1`, its CommitId); with it off (the default), the same PUT commits none.
#[test]
fn ct_bil_06_a_two_sync_put_is_metered_once_when_on_and_never_when_off() {
    let rt = rt();
    for (m, rows) in [(Metering::Enabled, 1), (Metering::Disabled, 0)] {
        let mem = Mem::default();
        let job = job(b"k", 1, 100);
        seed_bucket(&mem, &job, Versioning::Unversioned);
        publish_job(&two_sync(&mem, m), rt.handle(), &job).unwrap();
        assert_eq!(versions(&mem).len(), 1, "{m:?}");
        let ev = evidence(&mem);
        assert_eq!(ev.len(), rows, "{m:?}");
        if let Some(l) = ev.first() {
            assert_eq!(l.owner_principal, vec![6; 16]);
            assert_eq!(l.actor_principal, principal().principal.as_bytes().to_vec());
            assert_eq!(l.commit_ref, job.commit_id.as_bytes().to_vec());
            assert_eq!(l.transition, 1);
            assert_eq!(l.time_quality, 2);
        }
    }
}

/// The S3 versioning rows as a test-bound version-lifecycle provider (the reference provider is in no bed build): an
/// Enabled bucket's publication is a version of its own, a Suspended one's the key's null version, and an Unversioned
/// one's the unversioned row.
#[derive(Debug)]
struct S3Rows;

static S3_ROWS: S3Rows = S3Rows;

impl VersionPolicy for S3Rows {
    fn on_publish(&self, state: Versioning) -> PublishDisposition {
        match state {
            Versioning::Enabled => PublishDisposition {
                version: PublicVersion::Versioned,
                supersede: Supersede::NullOnly,
            },
            Versioning::Suspended => PublishDisposition {
                version: PublicVersion::Null,
                supersede: Supersede::NullOnly,
            },
            Versioning::Unversioned | Versioning::Unspecified => UNVERSIONED_PUBLISH,
        }
    }
    fn on_delete(&self, state: Versioning) -> DeleteDisposition {
        match state {
            Versioning::Enabled => DeleteDisposition::Marker(PublicVersion::Versioned),
            Versioning::Suspended => DeleteDisposition::Marker(PublicVersion::Null),
            Versioning::Unversioned | Versioning::Unspecified => DeleteDisposition::RemoveCurrent,
        }
    }
    fn writes_attachment(&self) -> bool {
        false
    }
    fn available(&self) -> bool {
        true
    }
}

/// Owner ruling STOP-5 (accepted by the SEAM-05 owner). DENY: with metering on, a Suspended bucket takes no one-sync
/// place (its PUT is never answered before its publication, so no background job is ever made for it) and its
/// publication is refused `ERR_FEATURE_DISABLED` with no version and no evidence. PRESERVE: metering off, the same PUT
/// publishes as before, with no evidence. ALLOW: Enabled and Unversioned buckets with metering on publish with their
/// one evidence row.
#[test]
fn deny_a_suspended_bucket_is_refused_with_metering_on_and_takes_no_one_sync_place() {
    let rt = rt();
    let bucket = bucket_ctx(BUCKET).bucket;
    // the start's versioning rule sends a Suspended bucket's PUTs to two-sync: no early place, so no background job
    let two =
        versioned_buckets(&[(bucket.as_bytes().to_vec(), Versioning::Suspended as i32)]).unwrap();
    assert_eq!(two, vec![bucket]);
    let ack = BenchAck::default();
    for b in two {
        ack.two_sync_bucket(b);
    }
    assert!(ack.admit(bucket, b"k").is_none(), "no one-sync place");
    // PRESERVE pair of the rule: an Unversioned bucket keeps its one-sync place
    assert!(
        versioned_buckets(&[(bucket.as_bytes().to_vec(), Versioning::Unversioned as i32)])
            .unwrap()
            .is_empty()
    );
    assert!(BenchAck::default().admit(bucket, b"k").is_some());

    // a versioned record publishes only under a bound provider (none: ERR_FEATURE_NOT_INSTALLED), and the bed's build
    // installs none, so the test binds the S3 rows itself
    let _bound = crate::exec::versioning::bind_for_test(&S3_ROWS);
    let mem = Mem::default();
    let j = job(b"k", 1, 100);
    seed_bucket(&mem, &j, Versioning::Suspended);
    let e = publish_job(&two_sync(&mem, Metering::Enabled), rt.handle(), &j).unwrap_err();
    assert_eq!(e.code(), err::ERR_FEATURE_DISABLED);
    assert_eq!(e.effect(), Effect::None);
    assert!(versions(&mem).is_empty());
    assert!(evidence(&mem).is_empty());
    assert!(mem.markers.lock().unwrap().is_empty(), "nothing committed");

    let mem = Mem::default();
    seed_bucket(&mem, &j, Versioning::Suspended);
    publish_job(&two_sync(&mem, Metering::Disabled), rt.handle(), &j).unwrap();
    assert_eq!(versions(&mem).len(), 1);
    assert!(evidence(&mem).is_empty());

    for v in [Versioning::Enabled, Versioning::Unversioned] {
        let mem = Mem::default();
        seed_bucket(&mem, &j, v);
        publish_job(&two_sync(&mem, Metering::Enabled), rt.handle(), &j).unwrap();
        assert_eq!(evidence(&mem).len(), 1, "{v:?}");
        assert_eq!(versions(&mem).len(), 1, "{v:?}");
    }
}

/// A publisher whose publications never reach the store and answer `IO_COMMIT_AMBIGUOUS` (a commit the store failed
/// before applying, the answer lost); the reconcile is the real one.
struct NothingApplied<'a>(MdPublisher<'a, Mem>);

impl Publish for NothingApplied<'_> {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        Err(ambiguous(req.commit_id))
    }
    async fn reconcile(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        self.0.reconcile(ctx, put, commit_id).await
    }
    async fn marker(
        &self,
        ctx: &RequestContext,
        put: &PutRequest,
        commit_id: CommitId,
    ) -> Result<MarkerState, NvStxError> {
        self.0.marker(ctx, put, commit_id).await
    }
}

/// DENY: a background publication whose commit is undetermined and whose reconcile abandons it (CAS `Abandoned` on the
/// absent marker) counts nothing: no version, no evidence.
#[test]
fn deny_an_abandoned_background_commit_counts_nothing() {
    let rt = rt();
    let mem = Mem::default();
    let j = job(b"k", 1, 100);
    seed_bucket(&mem, &j, Versioning::Unversioned);
    let e = publish_job(
        &NothingApplied(two_sync(&mem, Metering::Enabled)),
        rt.handle(),
        &j,
    )
    .unwrap_err();
    assert_eq!(e.code(), io::IO_COMMIT_AMBIGUOUS);
    assert!(versions(&mem).is_empty());
    assert!(evidence(&mem).is_empty());
    assert_eq!(
        mem.markers.lock().unwrap().len(),
        1,
        "the reconcile's Abandoned marker"
    );
}

// ---------------------------------------------------------------- the one-sync background publication

/// ALLOW (one-sync, `publish_settled` through the real [`MdBackground`] port): an answered PUT's background
/// publication commits exactly one evidence row with the PUT's actor; PRESERVE: metering off, none.
#[test]
fn a_one_sync_background_publication_is_metered_through_its_own_port() {
    let rt = rt();
    for (m, rows) in [(Metering::Enabled, 1), (Metering::Disabled, 0)] {
        let mem = Arc::new(Mem::default());
        let j = job(b"k", 1, 100);
        seed_bucket(&mem, &j, Versioning::Unversioned);
        publish_settled_with(
            &background(&mem, m),
            rt.handle(),
            &j,
            Duration::from_secs(5),
            |_| Duration::ZERO,
        )
        .unwrap();
        assert_eq!(versions(&mem).len(), 1, "{m:?}");
        let ev = evidence(&mem);
        assert_eq!(ev.len(), rows, "{m:?}");
        if let Some(l) = ev.first() {
            assert_eq!(l.actor_principal, principal().principal.as_bytes().to_vec());
            assert_eq!(l.commit_ref, j.commit_id.as_bytes().to_vec());
        }
    }
}

/// The background port, with its first publication's answer lost after the store applied it, and its first marker
/// read answering absent (a read that raced the commit), so `publish_settled` publishes the same job again.
struct LostAnswer {
    inner: MdBackground<Arc<Mem>>,
    lost: AtomicBool,
    absent_once: AtomicBool,
}

impl Publish for LostAnswer {
    async fn publish(&self, req: &PublishRequest<'_>) -> Result<PublishOutcome, NvStxError> {
        let out = self.inner.publish(req).await;
        if !self.lost.swap(true, Ordering::SeqCst) {
            out?;
            return Err(ambiguous(req.commit_id));
        }
        out
    }
    async fn reconcile(
        &self,
        _: &RequestContext,
        _: &PutRequest,
        _: CommitId,
    ) -> Result<Reconciled, NvStxError> {
        panic!("publish_settled never reconciles");
    }
    async fn marker(
        &self,
        _: &RequestContext,
        _: &PutRequest,
        commit_id: CommitId,
    ) -> Result<MarkerState, NvStxError> {
        if !self.absent_once.swap(true, Ordering::SeqCst) {
            return Ok(MarkerState::Absent);
        }
        Ok(marker_of(&self.inner.meta, commit_id))
    }
}

/// Once per CommitId (one-sync): the first attempt commits but answers ambiguous, the marker read then misses it, the
/// job is published again (refused as its own committed version, `IO_COMMIT_AMBIGUOUS`) and settles on the marker:
/// one version, one evidence row.
#[test]
fn a_committed_but_ambiguous_first_attempt_settles_with_exactly_one_row() {
    let rt = rt();
    let mem = Arc::new(Mem::default());
    let j = job(b"k", 1, 100);
    seed_bucket(&mem, &j, Versioning::Unversioned);
    let port = LostAnswer {
        inner: background(&mem, Metering::Enabled),
        lost: AtomicBool::new(false),
        absent_once: AtomicBool::new(false),
    };
    publish_settled_with(&port, rt.handle(), &j, Duration::from_secs(5), |_| {
        Duration::ZERO
    })
    .unwrap();
    assert!(port.absent_once.load(Ordering::SeqCst), "published twice");
    assert_eq!(versions(&mem).len(), 1);
    assert_eq!(evidence(&mem).len(), 1);
}

/// DENY (one-sync): a late older answer superseded by a newer version of the key (`HeadOlderThan`) publishes nothing
/// and counts nothing; the newer version's one row stays the only one.
#[test]
fn a_superseded_late_publication_counts_nothing() {
    let rt = rt();
    let mem = Arc::new(Mem::default());
    let newer = job(b"k", 2, 200);
    let older = job(b"k", 1, 100);
    seed_bucket(&mem, &newer, Versioning::Unversioned);
    let port = background(&mem, Metering::Enabled);
    for j in [&newer, &older] {
        publish_settled_with(&port, rt.handle(), j, Duration::from_secs(5), |_| {
            Duration::ZERO
        })
        .unwrap();
    }
    assert_eq!(versions(&mem), vec![newer.commit_id.as_bytes().to_vec()]);
    let ev = evidence(&mem);
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].commit_ref, newer.commit_id.as_bytes().to_vec());
}

// ---------------------------------------------------------------- the start's replay

/// The replay's port over the real background publisher and the in-memory store.
struct ReplayOver {
    mem: Arc<Mem>,
    port: MdBackground<Arc<Mem>>,
    rt: tokio::runtime::Runtime,
}

impl ReplayPort for ReplayOver {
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
    fn publish(&self, job: &Job) -> Result<crate::exec::bench_ack::Published, NvStxError> {
        publish_settled_with(
            &self.port,
            self.rt.handle(),
            job,
            Duration::from_secs(5),
            |_| Duration::ZERO,
        )
        .map(|()| crate::exec::bench_ack::Published::Committed)
    }
    fn marker(&self, job: &Job) -> Result<MarkerState, NvStxError> {
        Ok(marker_of(&self.mem, job.commit_id))
    }
}

/// Once per CommitId (replay): an answered PUT whose publication never ran (a crash before it) is published by the
/// start's replay with one evidence row naming the meta's own actor; a second start (the version is its key's head)
/// publishes nothing and the row stays one.
#[test]
fn a_replayed_publication_is_metered_once_with_the_metas_actor() {
    let mem = Arc::new(Mem::default());
    seed_bucket(&mem, &job(b"k1", 1, 100), Versioning::Unversioned);
    let port = ReplayOver {
        mem: Arc::clone(&mem),
        port: background(&mem, Metering::Enabled),
        rt: rt(),
    };
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    let mut n = 0u8;
    let mut ids = || -> Result<EventIds, NvStxError> {
        n += 1;
        Ok((
            tid::<AuditEventKind>(n),
            tid::<OutboxEventKind>(n),
            tid::<OutboxEventKind>(n + 100),
        ))
    };
    for (start, published) in [(1, 1), (2, 0)] {
        let r = replay_namespace(
            &port,
            &live(),
            vec![meta(BUCKET, b"k1", 1, 100)],
            &dl,
            &mut ids,
            &mut |_| false,
        )
        .unwrap();
        assert_eq!(r.published, published, "start {start}");
        let ev = evidence(&mem);
        assert_eq!(ev.len(), 1, "start {start}: one row");
        assert_eq!(
            ev[0].actor_principal,
            principal().principal.as_bytes().to_vec()
        );
        assert_eq!(
            ev[0].commit_ref,
            meta(BUCKET, b"k1", 1, 100).0.commit_id.to_vec()
        );
    }
    assert_eq!(versions(&mem).len(), 1);
}

/// RED (XO MAJOR 24 Nov, durability; SEAM-05 INV-IO-01): an acknowledged one-sync PUT answered while its bucket was
/// Enabled must still be published after the bucket's versioning became Suspended before that publication ran. The
/// live path is drained (`versioning_gates`), but a crash before the publication leaves the change to commit through a
/// node with no one-sync window, and the start's replay then meets a Suspended bucket. Today, with metering on, the
/// publication re-reads the bucket at its own snapshot and refuses it (`metered_bucket`, STOP-5,
/// `ERR_FEATURE_DISABLED`), so the acked PUT is never readable. PRESERVE pair: metering off, the same replay publishes.
#[test]
fn red_an_acked_put_replayed_into_a_bucket_suspended_after_its_answer_is_published() {
    let _bound = crate::exec::versioning::bind_for_test(&S3_ROWS);
    let dl = || Deadline::after(Instant::now(), Duration::from_secs(5));
    for m in [Metering::Disabled, Metering::Enabled] {
        let mem = Arc::new(Mem::default());
        // the PUT was answered one-sync while the bucket was Enabled; the change to Suspended committed before its
        // publication ran (the holder crashed first): the replay reads the bucket as it is now
        seed_bucket(&mem, &job(b"k1", 1, 100), Versioning::Suspended);
        let port = ReplayOver {
            mem: Arc::clone(&mem),
            port: background(&mem, m),
            rt: rt(),
        };
        let mut n = 0u8;
        let mut ids = || -> Result<EventIds, NvStxError> {
            n += 1;
            Ok((
                tid::<AuditEventKind>(n),
                tid::<OutboxEventKind>(n),
                tid::<OutboxEventKind>(n + 100),
            ))
        };
        let r = replay_namespace(
            &port,
            &live(),
            vec![meta(BUCKET, b"k1", 1, 100)],
            &dl,
            &mut ids,
            &mut |_| false,
        );
        tracing::warn!(metering = ?m, replay = ?r.as_ref().map(|r| r.published), "red: replay outcome");
        assert_eq!(
            versions(&mem).len(),
            1,
            "{m:?}: the acked PUT was not published by the replay (outcome {:?})",
            r.map(|r| r.published)
        );
    }
}

/// RED (same MAJOR, the live background half): the answered PUT's own background publication, if it runs after the
/// bucket became Suspended, must publish it. Today, with metering on, it is refused `ERR_FEATURE_DISABLED`.
#[test]
fn red_an_acked_puts_background_publication_after_a_suspend_is_published() {
    let _bound = crate::exec::versioning::bind_for_test(&S3_ROWS);
    let rt = rt();
    let mem = Arc::new(Mem::default());
    let j = job(b"k", 1, 100);
    seed_bucket(&mem, &j, Versioning::Suspended);
    let out = publish_settled_with(
        &background(&mem, Metering::Enabled),
        rt.handle(),
        &j,
        Duration::from_secs(5),
        |_| Duration::ZERO,
    );
    tracing::warn!(outcome = ?out.as_ref().map(|_| ()).map_err(|e| e.code()), "red: background outcome");
    assert_eq!(
        versions(&mem).len(),
        1,
        "the acked PUT was not published (outcome {:?})",
        out.map(|_| ()).map_err(|e| e.code())
    );
}

// ---------------------------------------------------------------- the start switch

/// Owner ruling STOP-4: `metering_enabled = true` turns metering on with one WARN naming the development-only state;
/// `false` (the default) leaves it off and logs nothing.
#[test]
fn the_start_switch_warns_once_when_on_and_is_silent_when_off() {
    let (on, text) = logged(|| metering_at_start(true));
    assert_eq!(on, Metering::Enabled);
    assert_eq!(text.matches("WARN").count(), 1, "{text}");
    assert!(text.contains("DEVELOPMENT-ONLY"), "{text}");
    assert!(text.contains("billing.metering_enabled"), "{text}");
    let (off, text) = logged(|| metering_at_start(false));
    assert_eq!(off, Metering::Disabled);
    assert!(text.is_empty(), "{text}");
}

// ---------------------------------------------------------------- the exec host's wiring (review MED-1)

/// `src` with every comment removed (string and char literals copied whole, so a `//` inside one is kept), whitespace
/// kept.
fn strip_comments(src: &str) -> String {
    let c: Vec<char> = src.chars().collect();
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let mut out = String::with_capacity(src.len());
    let mut i = 0;
    while i < c.len() {
        let at = |k: usize| c.get(i + k).copied();
        if at(0) == Some('/') && at(1) == Some('/') {
            while i < c.len() && c[i] != '\n' {
                i += 1;
            }
        } else if at(0) == Some('/') && at(1) == Some('*') {
            // block comments nest in Rust
            let mut depth = 0usize;
            while i < c.len() {
                if c[i] == '/' && c.get(i + 1) == Some(&'*') {
                    depth += 1;
                    i += 2;
                } else if c[i] == '*' && c.get(i + 1) == Some(&'/') {
                    depth -= 1;
                    i += 2;
                    if depth == 0 {
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            out.push(' ');
        } else if at(0) == Some('\'') && (at(1) == Some('\\') || at(2) == Some('\'')) {
            // a char literal ('x', '"', '\n', '\''); anything else after a quote is a lifetime
            let end = (i + 2..c.len())
                .find(|&k| c[k] == '\'' && (c[k - 1] != '\\' || c[k - 2] == '\\'))
                .unwrap();
            out.extend(&c[i..=end]);
            i = end + 1;
        } else if at(0) == Some('r')
            && matches!(at(1), Some('"' | '#'))
            && (i == 0 || !ident(c[i - 1]))
            && c[i + 1..].iter().find(|&&h| h != '#') == Some(&'"')
        {
            // a raw string: r"…", r#"…"# (a raw identifier, r#type, is copied as ordinary text)
            let hashes = c[i + 1..].iter().take_while(|&&h| h == '#').count();
            let body = i + 1 + hashes;
            let close = format!("\"{}", "#".repeat(hashes));
            let rest: String = c[body + 1..].iter().collect();
            let end = body + 1 + rest[..rest.find(&close).unwrap()].chars().count() + close.len();
            out.extend(&c[i..end]);
            i = end;
        } else if at(0) == Some('"') {
            let mut k = i + 1;
            while c[k] != '"' {
                k += if c[k] == '\\' { 2 } else { 1 };
            }
            out.extend(&c[i..=k]);
            i = k + 1;
        } else {
            out.push(c[i]);
            i += 1;
        }
    }
    out
}

/// The product functions of the Rust file `src` (its trailing cfg(test) `mod tests { … }` cut off): each `fn`'s
/// name and its text up to the next `fn`, comments removed and every whitespace character dropped, so a needle
/// matches across rustfmt's line breaks and no comment can supply one.
fn product_fns(src: &str) -> Vec<(String, String)> {
    let cut = src.rfind("\nmod tests {").map_or(src.len(), |m| {
        // `#[cfg(test)]` or `#[cfg(all(test, …))]`, possibly followed by more attributes
        let attr = src[..m].rfind("\n#[cfg(").unwrap() + 1;
        assert!(
            m - attr < 200 && src[attr..m].contains("test"),
            "a trailing tests module is cfg(test): {}",
            &src[attr..m]
        );
        attr
    });
    let s = strip_comments(&src[..cut]);
    let ident = |ch: char| ch.is_alphanumeric() || ch == '_';
    let starts: Vec<usize> = s
        .match_indices("fn ")
        .map(|(k, _)| k)
        .filter(|&k| k == 0 || !s[..k].chars().next_back().is_some_and(ident))
        .collect();
    starts
        .iter()
        .enumerate()
        .map(|(n, &k)| {
            let end = starts.get(n + 1).copied().unwrap_or(s.len());
            let name: String = s[k + 3..].chars().take_while(|&ch| ident(ch)).collect();
            let code: String = s[k..end].chars().filter(|ch| !ch.is_whitespace()).collect();
            (name, code)
        })
        .collect()
}

/// The text between the bracket at `open` in `code` and its match.
fn bracketed(code: &str, open: usize) -> &str {
    let b = code.as_bytes();
    let close = match b[open] {
        b'(' => b')',
        b'{' => b'}',
        other => panic!("not an opening bracket: {}", other as char),
    };
    let mut depth = 0usize;
    for (k, &ch) in b.iter().enumerate().skip(open) {
        if ch == b[open] {
            depth += 1;
        } else if ch == close {
            depth -= 1;
            if depth == 0 {
                return &code[open + 1..k];
            }
        }
    }
    panic!("unbalanced at {open}")
}

/// `args` split at its top-level commas (an empty trailing item dropped).
fn top_level(args: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut from) = (0i32, 0usize);
    for (k, ch) in args.char_indices() {
        match ch {
            '(' | '[' | '{' => depth += 1,
            ')' | ']' | '}' => depth -= 1,
            ',' if depth == 0 => {
                out.push(&args[from..k]);
                from = k + 1;
            }
            _ => {}
        }
    }
    if from < args.len() {
        out.push(&args[from..]);
    }
    out
}

/// Every PUT publisher the storage product code constructs, as (file, enclosing fn, the publisher's argument list or
/// field list), over every non-test source file under `src/`.
fn publisher_sites() -> Vec<(String, String, &'static str, String)> {
    fn rs_files(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                rs_files(&p, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                out.push(p);
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut files = Vec::new();
    rs_files(&root, &mut files);
    files.sort();
    let mut sites = Vec::new();
    for f in files {
        let rel = f
            .strip_prefix(&root)
            .unwrap()
            .to_string_lossy()
            .into_owned();
        // a test file: `tests.rs`, `*_tests.rs`, or anything under a `*_tests/` directory
        if rel.split('/').any(|p| {
            let p = p.trim_end_matches(".rs");
            p == "tests" || p.ends_with("_tests")
        }) {
            continue;
        }
        for (name, code) in product_fns(&std::fs::read_to_string(&f).unwrap()) {
            for (needle, kind) in [
                ("MdPublisher(", "MdPublisher"),
                ("MdBackground{", "MdBackground"),
            ] {
                for (k, _) in code.match_indices(needle) {
                    let open = k + needle.len() - 1;
                    sites.push((
                        rel.clone(),
                        name.clone(),
                        kind,
                        bracketed(&code, open).to_owned(),
                    ));
                }
            }
        }
    }
    sites
}

/// Review MED-1 (S6.25 item 1(b)): the exec host's own wiring of the metering switch. An `ExecHost` cannot be built in a
/// unit test: it is concrete over `SharedAuthority(Arc<TikvAuthority>)`, whose `TransactionClient` connects to a live
/// PD, and `ExecHost::new` spawns its sealer, lease keeper and GC over it; making it generic is a product change. So
/// this test READS the host's source: it proves that the switch `with_metering` stores is the one value every PUT
/// publisher the host builds carries, and `metering_at_start(cfg.metering_enabled)` is what the start stores. The
/// behaviour of each publisher under that value is the tests above (an independent oracle: the double's committed
/// rows). A reading check, not a run: it is green only while each site names the host's field in these spellings.
///
/// Sites: `ExecHost::replay_scanned`'s `MdBackground` (the start's crash replay), `SessionExec::put`'s two-sync
/// `MdPublisher` and its bench `MdBackground` (the one-sync background publication), and `MdBackground::port`'s
/// `MdPublisher` (route_put.rs), and (S4.18 T2-1c-1) `RepositoryWriter::put`'s `MdPublisher` (repository_write.rs, a
/// backup writer's repository object, E10 under the writer's switch), and (S4.18 T5-1) the export port's `put_object`
/// `MdPublisher` (recovery_methods/export/product.rs, over the same writer's switch). A new site fails the count until it is added here. PRESERVE: `ExecHost::build` (behind
/// `new` and `product`) stores `Disabled`, the only `Metering::` constant in the host, so a host built without
/// `with_metering` meters nothing.
#[test]
fn host_wiring_every_exec_host_publisher_carries_the_hosts_metering_switch() {
    let sites = publisher_sites();
    let at: Vec<(&str, &str, &str)> = sites
        .iter()
        .map(|(f, n, k, _)| (f.as_str(), n.as_str(), *k))
        .collect();
    assert_eq!(
        at,
        [
            ("exec/derived.rs", "publish", "MdPublisher"),
            ("exec/repository_write.rs", "put", "MdPublisher"),
            ("exec/route_put.rs", "port", "MdPublisher"),
            ("exec/serve.rs", "replay_scanned", "MdBackground"),
            ("exec/serve.rs", "put", "MdPublisher"),
            ("exec/serve.rs", "put", "MdBackground"),
            ("exec/serve.rs", "complete_one_sync", "MdBackground"),
            (
                "recovery_methods/export/product.rs",
                "put_object",
                "MdPublisher"
            ),
        ],
        "every PUT publisher the product builds, in file order"
    );
    // (d) a derived output's publication (main's WP-D2-05): not metered, its switch a constant `Disabled`
    let derived = top_level(&sites[0].3);
    assert_eq!(derived.len(), 7, "{derived:?}");
    assert_eq!(
        derived[6], "nv_stx_kernel::resources::metering::Metering::Disabled",
        "DerivedSink::publish's MdPublisher is deliberately unmetered"
    );
    let metering_field = |body: &str| -> String {
        top_level(body)
            .into_iter()
            .find(|f| f.starts_with("metering:"))
            .unwrap_or("<no metering field>")
            .to_owned()
    };
    // (e) the one-sync Complete's background publication
    assert_eq!(
        metering_field(&sites[6].3),
        "metering:self.host.metering",
        "SessionExec::complete_one_sync's MdBackground must carry the host's switch"
    );
    // (c) the start's crash replay
    assert_eq!(
        metering_field(&sites[3].3),
        "metering:self.metering",
        "ExecHost::bench_replay's MdBackground (the start's replay) must carry the host's switch"
    );
    // (a) the two-sync PUT
    let two_sync = top_level(&sites[4].3);
    assert_eq!(two_sync.len(), 7, "{two_sync:?}");
    assert_eq!(
        two_sync[6], "self.host.metering",
        "SessionExec::put's two-sync MdPublisher must carry the host's switch"
    );
    // (b) the one-sync background publication
    assert_eq!(
        metering_field(&sites[5].3),
        "metering:self.host.metering",
        "SessionExec::put's bench MdBackground (one-sync) must carry the host's switch"
    );
    // the background port hands its own switch on (the tests above drive it with each value)
    let port = top_level(&sites[2].3);
    assert_eq!(port.len(), 7, "{port:?}");
    assert_eq!(
        port[6], "self.metering",
        "MdBackground::port must carry its switch"
    );
    // (f) S4.18 T2-1c-1: a repository object's publication carries the writer's own switch (E10), never a constant
    let repository = top_level(&sites[1].3);
    assert_eq!(repository.len(), 7, "{repository:?}");
    assert_eq!(
        repository[6], "self.metering",
        "RepositoryWriter::put's MdPublisher must carry its switch"
    );
    // (g) S4.18 T5-1: an export package object's publication carries its RepositoryWriter's switch, never a constant
    let export = top_level(&sites[7].3);
    assert_eq!(export.len(), 7, "{export:?}");
    assert_eq!(
        export[6], "w.metering",
        "the export port's put_object MdPublisher must carry its writer's switch"
    );

    // the host's field: Disabled when built, written only by with_metering, never a constant at a site
    fn code_of<'h>(host: &'h [(String, String)], name: &str) -> &'h str {
        let found: Vec<&(String, String)> = host.iter().filter(|(n, _)| n == name).collect();
        assert_eq!(found.len(), 1, "one fn {name} in exec/serve.rs");
        &found[0].1
    }
    let host = product_fns(include_str!("../serve.rs"));
    let all: String = host.iter().map(|(_, c)| c.as_str()).collect();
    // main's P3b-2 S4 moved the fields into `ExecHost::build`, which both `new` (the bed) and `product` call
    assert!(
        code_of(&host, "build")
            .contains("metering:nv_stx_kernel::resources::metering::Metering::Disabled,"),
        "PRESERVE: ExecHost::build (behind new and product) must store Disabled"
    );
    assert_eq!(
        all.matches("Metering::").count(),
        1,
        "no site names a Metering constant"
    );
    assert!(
        code_of(&host, "with_metering").contains("self.metering=metering;"),
        "with_metering must store its argument"
    );
    assert_eq!(
        all.matches(".metering=").count(),
        1,
        "only with_metering writes the field"
    );

    // both starts: the host is built with `[billing] metering_enabled` through `metering_at_start` (S4.19: the
    // product start too, so a product build honours the switch)
    let start: String = product_fns(include_str!("../../serve.rs"))
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    for ctor in [
        "crate::exec::serve::ExecHost::new(",
        "crate::exec::serve::ExecHost::product(",
    ] {
        let new = start
            .find(ctor)
            .unwrap_or_else(|| panic!("the start builds the exec host with {ctor}"));
        let chain = &start[new..new + start[new..].find(';').unwrap()];
        assert!(
            chain.contains(
                ".with_metering(crate::exec::route_put::metering_at_start(cfg.metering_enabled"
            ),
            "{ctor}: the start must build the host with metering_at_start(cfg.metering_enabled): {chain}"
        );
    }
}

/// S6.27: both starts hand `drive_writers` to the exec host. Without it a product PUT never takes a drive plan
/// (`ExecHost::build` leaves the switch off), so its records are written inline on one pool and never striped,
/// whatever the key says. The bed start always passed it; the product start did not until this test.
#[test]
fn s627_both_starts_build_the_exec_host_with_drive_writers() {
    let start: String = product_fns(include_str!("../../serve.rs"))
        .into_iter()
        .map(|(_, c)| c)
        .collect();
    for ctor in [
        "crate::exec::serve::ExecHost::new(",
        "crate::exec::serve::ExecHost::product(",
    ] {
        let at = start
            .find(ctor)
            .unwrap_or_else(|| panic!("the start builds the exec host with {ctor}"));
        let chain = &start[at..at + start[at..].find(';').unwrap()];
        assert!(
            chain.contains(".with_drive_writers(cfg.drive_writers)"),
            "{ctor}: the start must build the host with with_drive_writers(cfg.drive_writers): {chain}"
        );
    }
}
