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
        reclaim: Arc::new(Reclaimer::new(Duration::from_secs(3600))),
        cap: [0x5C; 16],
        sealer: Arc::new(AuditSealer::new([1; 16], None, None)),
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
    fn publish(&self, job: &Job) -> Result<(), NvStxError> {
        publish_settled_with(
            &self.port,
            self.rt.handle(),
            job,
            Duration::from_secs(5),
            |_| Duration::ZERO,
        )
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
