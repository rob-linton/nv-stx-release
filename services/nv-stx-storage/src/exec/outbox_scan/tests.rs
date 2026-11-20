//! S6.25 (F) over the in-memory metadata double (`audit_sealer::run_tests::Mem`, whose transaction asks the same
//! `ScopeGate` CP-019's does): grants minted by the kernel from a storage live view, the per-page revalidation, the
//! read-only probe, the per-page `FeedDelivery` scope, and the committed feed delivering an idle namespace under its
//! grant, each against the scope gate. Test-only, never integration evidence (the real-TiKV half is the bed).
// the kernel's `outbox-scan-mint` is enabled by the bed's build only (SEAM-01 layers.toml)
#![cfg(feature = "bed-config-source")]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use crate::exec::jobs::test_audit_node;
use nv_stx_errors::md;
use nv_stx_kernel::authority::LiveNamespace;
use nv_stx_metadata::authority::{BucketRecordKey, ObjectVersionKey, RecordKey};
use nv_stx_metadata::authority::{
    JobKey, MarkerPut, MdError, OutboxEventKey, ScopePurpose, Versioned,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::job::Job;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, ManifestRootRef, MarkerOutcome, MetadataEntry, ObjectVersion, PublicationMarker,
    Representation,
};
use nv_stx_object_io::pipeline::committed_event::Committed;
use nv_stx_types::canon::Cbe as _;
use nv_stx_types::context::{
    AdmissionRef, BucketContext, BucketEncryptionSummary, EncryptionSummary, StorageFormatVersion,
};
use nv_stx_types::generation::{
    AdmissionGeneration, BucketGeneration, NamespaceEpoch, PipelineGeneration, PolicyGeneration,
    ProfileVersion,
};
use nv_stx_types::id::{CommitId, InternalGenerationId, OutboxEventId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{NamespaceProfileRef, Selection, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope, tid};
use crate::exec::bench_replay::RecoveryLive;
use crate::exec::committed_feed::{
    ACK, CONSUMER, CommittedEvent, CommittedFeed, Deliver, Delivery, FeedRun, GRANT_TTL,
};
use crate::exec::jobs::{Finish, JobInput, Jobs};
use nv_stx_metadata::records::job::JobState;

const P: u16 = 2;

/// The namespace of `ctx()` (tenant 0x01, namespace 0x02).
fn ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x02),
    }
}

fn other_ns() -> NamespaceScope {
    NamespaceScope {
        tenant: tid(0x01),
        namespace: tid(0x03),
    }
}

/// This storage instance, admitted (the instance `ctx()` was minted by).
fn local() -> LocalService {
    let issuer = ServiceInstanceRef {
        node: tid(0x1E),
        role: ServiceRole::Storage,
    };
    LocalService {
        issuer,
        admission: AdmissionRef {
            admission: tid(0x1F),
            generation: AdmissionGeneration::new(2).unwrap(),
            service: issuer,
        },
    }
}

/// The namespace's live values (those `ctx()` carries), at `epoch`.
fn live_ns(epoch: u64) -> LiveNamespace {
    LiveNamespace {
        profile: NamespaceProfileRef {
            profile_id: tid(0x09),
            profile_version: ProfileVersion::new(3).unwrap(),
            trust_class: TrustClass::TrustedInfrastructure,
        },
        policy_generation: PolicyGeneration::new(4).unwrap(),
        storage_format: StorageFormatVersion(1),
        namespace_epoch: NamespaceEpoch::new(epoch).unwrap(),
    }
}

/// The live view of `scope` as `recovery_live` answers it: `None` for a namespace that is unknown or not Active.
fn live(scope: NamespaceScope, namespace: Option<LiveNamespace>) -> RecoveryLive {
    RecoveryLive {
        local: local(),
        admission: Some(local().admission),
        scope,
        namespace,
        buckets: HashMap::new(),
        versioned: Default::default(),
    }
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}

/// What one live read answers for a namespace: its values (`None`: unknown or not Active), or a failed read.
type Answer = Result<Option<LiveNamespace>, NvStxError>;

/// How the double answers a read: `(scope, nth read)` to its answer.
type AnswerFn = dyn Fn(&NamespaceScope, usize) -> Answer + Send + Sync;

/// The [`GrantLive`] double: `local` (the minter) and, for each read, `answer(scope, nth read)`; counts its reads.
struct Views {
    local: LocalService,
    answer: Box<AnswerFn>,
    reads: AtomicUsize,
}

impl GrantLive for Views {
    fn local(&self) -> LocalService {
        self.local
    }

    fn live(&self, scope: NamespaceScope) -> LiveFuture<'_> {
        let n = self.reads.fetch_add(1, Ordering::SeqCst);
        let r = (self.answer)(&scope, n).map(|namespace| {
            let mut l = live(scope, namespace);
            l.local = self.local;
            Box::new(l) as Box<dyn LiveAuthority + Send>
        });
        Box::pin(async move { r })
    }
}

fn views(answer: impl Fn(&NamespaceScope, usize) -> Answer + Send + Sync + 'static) -> Views {
    Views {
        local: local(),
        answer: Box::new(answer),
        reads: AtomicUsize::new(0),
    }
}

/// Every read answers the namespace Active at epoch 1 (the values `ctx()` carries).
fn steady() -> Views {
    views(|_, _| Ok(Some(live_ns(1))))
}

/// The grants of `minted`, in order.
fn granted(minted: Vec<Minted>) -> Vec<OutboxScanGrant> {
    minted
        .into_iter()
        .filter_map(|m| match m {
            Minted::Grant(g) => Some(g),
            Minted::Retry(_) => None,
        })
        .collect()
}

fn grant() -> OutboxScanGrant {
    let mut grants = granted(block_on(mint_grants(&steady(), &[ns()], deadline())));
    assert_eq!(grants.len(), 1);
    grants.pop().unwrap()
}

/// An `object.committed` event at `order` of `p`, as a publication commits it (its own transaction, not this test's).
fn emitted(mem: &Mem, p: u16, order: u64) {
    let id = OutboxEventId::from_bytes([u8::try_from(order).unwrap() + 1; 16]).unwrap();
    mem.outbox.lock().unwrap().insert(
        (p, order),
        (
            OutboxEventKey {
                partition: p,
                commit_order: order,
                event: id,
            },
            OutboxEvent {
                id: id.as_bytes().to_vec(),
                r#type: event_type(EventClass::ObjectCommitted),
                time_ns: 1,
                partition: u32::from(p),
                commit_order: order,
                commit_id: vec![0x33; 16],
                policy_generation: 4,
                trace_id: Vec::new(),
                data: vec![1; 8],
                bytes_through: None,
            },
        ),
    );
}

fn cursor(consumer: &str, acked: u64) -> OutboxConsumer {
    OutboxConsumer {
        consumer_id: consumer.into(),
        mandatory: false,
        class_filter: vec![EventClass::ObjectCommitted.as_str().into()],
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
        bytes_acked: None,
    }
}

fn cursor_key(consumer: &str, p: u16) -> OutboxConsumerKey {
    OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition: p,
    }
}

fn marker() -> MarkerPut {
    MarkerPut::standalone(PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: bucket().as_bytes().to_vec(),
        key: b"object-committed-feed".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    })
    .unwrap()
}

/// The feed's cursor moved to `acked` under a live context's maintenance scope (the delivering commit's path).
fn cursor_at(mem: &Mem, acked: u64) {
    let s = scope(&ctx());
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        let rev = t
            .get_for_update::<OutboxConsumer>(&cursor_key(CONSUMER, P))
            .await
            .unwrap()
            .map(|c| c.revision);
        t.put_if_revision(&cursor_key(CONSUMER, P), &cursor(CONSUMER, acked), rev)
            .unwrap();
        t.commit(Some(marker())).await.unwrap();
    });
}

fn violation<T: core::fmt::Debug>(r: Result<T, MdError>, what: &str) {
    assert_eq!(r.unwrap_err().code(), md::MD_SCOPE_VIOLATION, "{what}");
}

/// ALLOW and DENY (d) at the storage call site: one grant per namespace whose live view answers it Active; a namespace
/// the view does not answer (unknown or not Active) and one whose view could not be read are skipped (S3.4: answered
/// `Retry`, in order); an instance that is not storage mints none.
#[test]
fn s625f_one_grant_per_live_namespace_and_a_refused_one_is_skipped() {
    let minted = block_on(mint_grants(
        &views(|s, _| {
            if s.namespace == tid(0x04) {
                Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build())
            } else if *s == ns() {
                Ok(Some(live_ns(1)))
            } else {
                Ok(None)
            }
        }),
        &[
            ns(),
            other_ns(),
            NamespaceScope {
                tenant: tid(0x01),
                namespace: tid(0x04),
            },
        ],
        deadline(),
    ));
    let retried: Vec<NamespaceScope> = minted
        .iter()
        .filter_map(|m| match m {
            Minted::Retry(s) => Some(*s),
            Minted::Grant(_) => None,
        })
        .collect();
    assert_eq!(
        retried,
        vec![
            other_ns(),
            NamespaceScope {
                tenant: tid(0x01),
                namespace: tid(0x04),
            },
        ]
    );
    let grants = granted(minted);
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope(), ns());
    assert_eq!(grants[0].minted_by(), local().issuer);
    // an lb instance (not storage) mints nothing, though its view answers the namespace
    let mut lb = local();
    lb.issuer.role = ServiceRole::Lb;
    lb.admission.service = lb.issuer;
    let mut lb_views = steady();
    lb_views.local = lb;
    let none = block_on(mint_grants(&lb_views, &[ns()], deadline()));
    assert!(matches!(none.as_slice(), [Minted::Retry(s)] if *s == ns()));
}

/// ALLOW, the read-only probe: an idle namespace's undelivered event (no cursor yet) is found in its partition and
/// nowhere else, and nothing is written; once the cursor is past it, nothing is owed.
#[test]
fn s625f_the_probe_finds_an_undelivered_event_and_writes_nothing() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    let g = grant();
    let _ = mem.counts();
    let owed = block_on(owed_partitions(&mem, &steady(), &g, CONSUMER)).unwrap();
    assert_eq!(owed, vec![P]);
    let (begins, commits, _) = mem.counts();
    assert_eq!(
        begins,
        usize::from(OUTBOX_PARTITIONS),
        "one page per partition"
    );
    assert_eq!(commits, 0, "the probe writes nothing");
    cursor_at(&mem, 1);
    let owed = block_on(owed_partitions(&mem, &steady(), &g, CONSUMER)).unwrap();
    assert!(owed.is_empty(), "delivered: nothing owed");
}

/// DENY (e) at the storage call site: once the namespace epoch advanced (or the namespace is no longer Active) the
/// next page's revalidation refuses the grant, the probe stops with `Dropped`, and no page is read.
#[test]
fn s625f_e_the_probe_drops_the_grant_when_the_namespace_moved() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    let g = grant();
    let _ = mem.counts();
    for (what, view) in [("epoch advanced", Some(live_ns(2))), ("not Active", None)] {
        let r = block_on(owed_partitions(
            &mem,
            &views(move |_, _| Ok(view)),
            &g,
            CONSUMER,
        ));
        assert!(matches!(r, Err(ProbeStop::Dropped(_))), "{what}: {r:?}");
        assert_eq!(mem.counts(), (0, 0, 0), "{what}: nothing read");
    }
}

/// DENY (h): a `FeedDelivery` scope is never built from a grant whose revalidation failed (epoch advanced, policy
/// generation advanced, namespace not Active), and nothing is begun or written. PRESERVE: the unmoved view builds it.
#[test]
fn s625f_h_no_delivery_scope_from_a_grant_that_failed_revalidation() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    let g = grant();
    let before = mem.rows.lock().unwrap().clone();
    let _ = mem.counts();
    let mut policy = live_ns(1);
    policy.policy_generation = PolicyGeneration::new(5).unwrap();
    for (what, view) in [
        ("epoch advanced", Some(live_ns(2))),
        ("policy generation advanced", Some(policy)),
        ("not Active", None),
    ] {
        let r = delivery_scope(&live(ns(), view), &local(), &g, CONSUMER, deadline());
        assert!(r.is_err(), "{what}");
    }
    assert_eq!(mem.counts(), (0, 0, 0), "nothing begun");
    assert_eq!(*mem.rows.lock().unwrap(), before, "nothing written");
    let s = delivery_scope(
        &live(ns(), Some(live_ns(1))),
        &local(),
        &g,
        CONSUMER,
        deadline(),
    )
    .unwrap();
    assert_eq!(s.purpose(), ScopePurpose::FeedDelivery);
    assert!(s.principal().is_none(), "a grant scope names no principal");
}

/// DENY (a), (b) through the storage double, under the real grant's `OutboxScan` scope: a job row, the job queue and the
/// heads are refused; the cursor is read but never written, and the commit's marker is refused. PRESERVE: the outbox
/// page and the cursor read.
#[test]
fn s625f_a_b_outbox_scan_through_the_storage_double() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    cursor_at(&mem, 0);
    let g = grant();
    let s = MetadataScope::for_outbox_scan(&g, deadline());
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        violation(
            t.get::<Job>(&JobKey { job: tid(0x51) }).await,
            "(a) a job row",
        );
        violation(t.job_queue_after(1, None, 8).await, "(a) the job queue");
        violation(t.heads_after(bucket(), None, 8).await, "(a) the heads");
        assert_eq!(t.outbox_after(P, 0, 8).await.unwrap().len(), 1);
        let c = t
            .get::<OutboxConsumer>(&cursor_key(CONSUMER, P))
            .await
            .unwrap()
            .unwrap();
        violation(
            t.put_if_revision(
                &cursor_key(CONSUMER, P),
                &cursor(CONSUMER, 1),
                Some(c.revision),
            ),
            "(b) the cursor",
        );
        violation(t.commit(Some(marker())).await, "(b) the marker");
    });
}

/// DENY (g) and PRESERVE through the storage double, under one page's `FeedDelivery` scope: another consumer's cursor
/// (the index feed's) and a backwards cursor write are refused; the own cursor moves forward by CAS and commits with
/// its marker.
#[test]
fn s625f_g_feed_delivery_through_the_storage_double() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    emitted(&mem, P, 2);
    cursor_at(&mem, 1);
    let g = grant();
    let page = || {
        delivery_scope(
            &live(ns(), Some(live_ns(1))),
            &local(),
            &g,
            CONSUMER,
            deadline(),
        )
        .unwrap()
    };
    let s = page();
    block_on(async {
        let mut t = mem
            .begin(&s, TxnOptions::publication(s.deadline()))
            .await
            .unwrap();
        violation(
            t.put_if_revision(
                &cursor_key(crate::exec::index_feed::CONSUMER, P),
                &cursor(crate::exec::index_feed::CONSUMER, 2),
                None,
            ),
            "another consumer's cursor",
        );
        let c: Versioned<OutboxConsumer> = t
            .get_for_update::<OutboxConsumer>(&cursor_key(CONSUMER, P))
            .await
            .unwrap()
            .unwrap();
        violation(
            t.put_if_revision(
                &cursor_key(CONSUMER, P),
                &cursor(CONSUMER, 0),
                Some(c.revision),
            ),
            "backwards",
        );
        t.put_if_revision(
            &cursor_key(CONSUMER, P),
            &cursor(CONSUMER, 2),
            Some(c.revision),
        )
        .unwrap();
        t.commit(Some(marker())).await.unwrap();
    });
    let s = page();
    assert_eq!(
        mem.get::<OutboxConsumer>(&s, &cursor_key(CONSUMER, P))
            .unwrap()
            .acked_order,
        2
    );
}

/// Ruling condition 3 at the job layer: one event's HookDelivery job enqueued, claimed and finished under a page's
/// `FeedDelivery` scope (the grant) and under a live context's maintenance scope gives Job rows equal field by field,
/// apart from the job's own fresh ID: nothing of the grant reaches the job, and no principal.
#[test]
fn s625f_condition_3_a_job_under_the_grant_equals_one_under_a_live_context() {
    fn now() -> u64 {
        90_000_000
    }
    let input = JobInput {
        binding: None,
        hook: "object.committed",
        partition: P,
        order: 1,
        commit_id: Some([0x33; 16]),
        idempotency: [0x5A; 32],
    };
    let run = |mem: &Mem, s: &MetadataScope| {
        let jobs = Jobs::with_holder([0xA1; 16], now);
        block_on(async {
            let job = jobs.enqueue(mem, s, bucket(), input).await.unwrap();
            let lease = jobs.claim(mem, s, bucket(), job).await.unwrap();
            jobs.heartbeat(mem, s, bucket(), &lease).await.unwrap();
            jobs.checkpoint(mem, s, bucket(), &lease, b"ack")
                .await
                .unwrap();
            assert_eq!(
                jobs.finish(mem, s, bucket(), &lease, Finish::Done, test_audit_node())
                    .await
                    .unwrap(),
                JobState::Succeeded
            );
        });
        let mut rows = mem.rows_of::<Job>();
        assert_eq!(rows.len(), 1);
        let mut j = rows.pop().unwrap();
        j.job_id.clear();
        j
    };
    let g = grant();
    let (granted, live_ctx) = (Mem::default(), Mem::default());
    let under_grant = run(
        &granted,
        &delivery_scope(
            &live(ns(), Some(live_ns(1))),
            &local(),
            &g,
            CONSUMER,
            deadline(),
        )
        .unwrap(),
    );
    let under_ctx = run(&live_ctx, &scope(&ctx()));
    assert_eq!(under_grant, under_ctx);
}

/// S3.7 task 4a (rulings of 18 November 2026: SEAM-03 nv-stx5, SEAM-14 nv-stx7, SEAM-18 nv-stx3), through the gated
/// double. ALLOW: a job ended under a page's `FeedDelivery` scope (the grant) by `finish` done, `finish` refused or
/// `cancel` commits with exactly one `ext.job.finished` event in partition 0, by the system actor `storage`, sourced at
/// the given node, naming that job and its outcome (the refusal's code for a dead-letter). DENY: the same finish or
/// cancel run again is refused and writes no second event.
#[test]
fn s37_4a_a_job_ended_under_the_grant_writes_one_audit_event_and_a_rerun_none() {
    use nv_stx_telemetry::audit::proto::{
        ExtJobOutcome, actor::Actor, audit_details::Details, audit_source::Source,
    };
    fn now() -> u64 {
        90_000_000
    }
    let g = grant();
    let node = test_audit_node();
    for case in 0..3u8 {
        let mem = Mem::default();
        let s = delivery_scope(
            &live(ns(), Some(live_ns(1))),
            &local(),
            &g,
            CONSUMER,
            deadline(),
        )
        .unwrap();
        let jobs = Jobs::with_holder([0xA1; 16], now);
        let input = JobInput {
            binding: None,
            hook: "object.committed",
            partition: P,
            order: 1,
            commit_id: Some([0x33; 16]),
            idempotency: [0x5A + case; 32],
        };
        let job = block_on(async {
            let job = jobs.enqueue(&mem, &s, bucket(), input).await.unwrap();
            let lease = jobs.claim(&mem, &s, bucket(), job).await.unwrap();
            jobs.heartbeat(&mem, &s, bucket(), &lease).await.unwrap();
            match case {
                0 => {
                    jobs.finish(&mem, &s, bucket(), &lease, Finish::Done, node)
                        .await
                        .unwrap();
                    let again = jobs.finish(&mem, &s, bucket(), &lease, Finish::Done, node);
                    assert!(again.await.is_err(), "a re-run finish is refused");
                }
                1 => {
                    let how = || Finish::Refused("EXT_HOOK_DENIED");
                    jobs.finish(&mem, &s, bucket(), &lease, how(), node)
                        .await
                        .unwrap();
                    let again = jobs.finish(&mem, &s, bucket(), &lease, how(), node);
                    assert!(again.await.is_err(), "a re-run finish is refused");
                }
                _ => {
                    jobs.cancel(&mem, &s, bucket(), job, node).await.unwrap();
                    let again = jobs.cancel(&mem, &s, bucket(), job, node);
                    assert!(again.await.is_err(), "a second cancel is refused");
                }
            }
            job
        });
        let audits: Vec<(u16, Vec<u8>)> = mem
            .outbox
            .lock()
            .unwrap()
            .iter()
            .filter(|(_, (_, e))| e.r#type == event_type(EventClass::AuditRequired))
            .map(|(&(p, _), (_, e))| (p, e.data.clone()))
            .collect();
        assert_eq!(audits.len(), 1, "case {case}: one event per job end");
        assert_eq!(audits[0].0, 0, "partition 0");
        let d = nv_stx_telemetry::audit::decode(&audits[0].1).unwrap();
        let ev = d.event();
        assert!(matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(Actor::System(a)) if a.service == "storage"
        ));
        assert!(matches!(
            ev.source.as_ref().and_then(|x| x.source.as_ref()),
            Some(Source::Live(l)) if l.node_id == node.0.as_bytes().to_vec()
        ));
        let Some(Details::ExtJobFinished(x)) = ev.details.as_ref().and_then(|x| x.details.clone())
        else {
            panic!("case {case}: not ext.job.finished");
        };
        assert_eq!(x.job_id, job.as_bytes().to_vec());
        let want = match case {
            0 => (ExtJobOutcome::Succeeded as i32, ""),
            1 => (ExtJobOutcome::DeadLetter as i32, "EXT_HOOK_DENIED"),
            _ => (ExtJobOutcome::Cancelled as i32, ""),
        };
        assert_eq!((x.outcome, x.outcome_code.as_str()), want, "case {case}");
    }
}

/// The bucket the delivered events name, and its record's name.
const BUCKET_NAME: &[u8] = b"photos-s625f";

/// `bucket()`'s BucketRecord `0x03`, as its create committed it.
fn bucket_row(mem: &Mem) {
    let ctx_bytes = BucketContext {
        bucket: bucket(),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(1).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: tid(0x0E),
            mode: EncryptionSummary::None,
            security_domain: tid(0x0F),
        },
    }
    .to_cbe_vec();
    let b = BucketRecord {
        bucket_id: bucket().as_bytes().to_vec(),
        name: BUCKET_NAME.to_vec(),
        owner_principal: vec![0x50; 16],
        created_at_ns: 1,
        versioning: Versioning::Enabled as i32,
        encryption_profile: tid::<nv_stx_types::id::BucketEncryptionProfileKind>(0x0E)
            .as_bytes()
            .to_vec(),
        pipeline_generation: 1,
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: ctx_bytes,
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
    };
    put_row(mem, &BucketRecordKey { bucket: bucket() }, &b);
}

/// The ObjectVersion `0x11` of `key` at generation 0x45, with a `Content-Type` and one user metadata entry.
fn version_row(mem: &Mem, key: &[u8]) {
    let v = ObjectVersion {
        generation: vec![0x45; 16],
        version_seq: 1,
        public_version: 2,
        kind: EntryKind::Object as i32,
        commit_id: vec![0x46; 16],
        committed_at_ns: 1,
        logical_length: 5,
        etag: b"\"e\"".to_vec(),
        checksums: vec![],
        content_type: b"image/png".to_vec(),
        system_metadata: vec![],
        user_metadata: vec![MetadataEntry {
            name: b"colour".to_vec(),
            value: b"blue".to_vec(),
        }],
        manifest_root: Some(ManifestRootRef {
            manifest_id: vec![0x34; 16],
            page_count: 1,
            root_digest: vec![0x35; 32],
            page_format_version: 1,
        }),
        representation: Some(Representation {
            encryption_profile: vec![0x36; 16],
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        pipeline_generation: 0,
        placement_generation: 0,
        binding_set_generation: 0,
        owner_principal: vec![6; 16],
        payload_sha256: vec![],
        inline_payload: vec![],
        upload_id: vec![],
        lineage_ref: vec![],
        provider_attachment: vec![],
    };
    put_row(
        mem,
        &ObjectVersionKey {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(key).unwrap(),
            generation: InternalGenerationId::from_bytes([0x45; 16]).unwrap(),
        },
        &v,
    );
}

/// Stores `v` at `k` in `ctx()`'s namespace, as the record's own publication wrote it.
fn put_row<R: nv_stx_metadata::authority::Record>(mem: &Mem, k: &R::Key, v: &R) {
    let mut body = Vec::new();
    v.encode_body(&mut body).unwrap();
    mem.rows
        .lock()
        .unwrap()
        .insert(k.encode(&scope(&ctx())).unwrap(), (1, body));
}

/// What a two-sync PUT of `key` left behind once its reply was lost (S6.25 (F)'s case): its publication committed the
/// version and its `object.committed` event (at order 1 of `P`) in one transaction, and no OBJECT_META mark carries it
/// into the start replay, so nothing re-drives it and no PUT notes the namespace after the restart. The bucket record
/// is the bucket's.
fn two_sync_put_left(mem: &Mem, key: &[u8]) {
    two_sync_put_at(mem, key, 1);
}

/// [`two_sync_put_left`] with its event at `order` of `P`.
fn two_sync_put_at(mem: &Mem, key: &[u8], order: u64) {
    bucket_row(mem);
    version_row(mem, key);
    let data = Committed {
        bucket: bucket(),
        key: ObjectKey::from_wire_bytes(key).unwrap(),
        generation: InternalGenerationId::from_bytes([0x45; 16]).unwrap(),
        commit_id: CommitId::from_bytes([0x46; 16]).unwrap(),
        version_seq: 1,
        length: 5,
    }
    .encode()
    .unwrap();
    event_at(mem, order, EventClass::ObjectCommitted, data);
}

/// An outbox event of `class` at `order` of `P` (any order: its ID is the order's bytes), as its own commit wrote it.
fn event_at(mem: &Mem, order: u64, class: EventClass, data: Vec<u8>) {
    let mut b = [0x7E; 16];
    b[8..].copy_from_slice(&order.to_be_bytes());
    let id = OutboxEventId::from_bytes(b).unwrap();
    mem.outbox.lock().unwrap().insert(
        (P, order),
        (
            OutboxEventKey {
                partition: P,
                commit_order: order,
                event: id,
            },
            OutboxEvent {
                id: id.as_bytes().to_vec(),
                r#type: event_type(class),
                time_ns: 1,
                partition: u32::from(P),
                commit_order: order,
                commit_id: vec![0x33; 16],
                policy_generation: 4,
                trace_id: Vec::new(),
                data,
                bytes_through: None,
            },
        ),
    );
}

/// The observer double: takes every event and keeps what it was handed.
#[derive(Default)]
struct Seen(Mutex<Vec<CommittedEvent>>);

struct Port(Arc<Seen>);

impl Deliver for Port {
    fn deliver(&self, ev: &CommittedEvent) -> (Delivery, &'static str) {
        self.0.0.lock().unwrap().push(ev.clone());
        (Delivery::Delivered, ACK)
    }
}

fn now() -> u64 {
    90_000_000
}

/// A fresh committed feed (a started process: nothing of a previous one's table or jobs in memory), its job holder,
/// and `port` as its grants' live view (`None`: no grant path, the feed before S6.25 (F)).
fn feed(port: Option<Views>) -> (CommittedFeed, Arc<Seen>) {
    feed_at(port, now)
}

/// [`feed`] with `clock` as its clock (Unix ms; S3.4's backoff runs on it).
fn feed_at(port: Option<Views>, clock: fn() -> u64) -> (CommittedFeed, Arc<Seen>) {
    let seen = Arc::new(Seen::default());
    let mut f = CommittedFeed::new(
        Box::new(Port(seen.clone())),
        Arc::default(),
        crate::stamp::tests::ANY,
    )
    .with_jobs(Jobs::with_holder([0xA1; 16], clock));
    if let Some(p) = port {
        f = f.with_grant_live(Box::new(p));
    }
    (f, seen)
}

/// The feed passes the acceptance allows (S6.25 (F)): the event is delivered within them, and never again after.
const FEED_PASSES: usize = 3;

fn passes(f: &CommittedFeed, mem: &Mem) -> FeedRun {
    let mut total = FeedRun::default();
    for _ in 0..FEED_PASSES {
        let r = block_on(f.run_once(mem));
        total.delivered += r.delivered;
        total.failed += r.failed;
        total.retried += r.retried;
    }
    total
}

/// The Job rows, each with its own fresh ID cleared (the only field two deliveries may differ in).
fn jobs(mem: &Mem) -> Vec<Job> {
    mem.rows_of::<Job>()
        .into_iter()
        .map(|mut j| {
            j.job_id.clear();
            j
        })
        .collect()
}

fn acked(mem: &Mem) -> u64 {
    mem.get::<OutboxConsumer>(&scope(&ctx()), &cursor_key(CONSUMER, P))
        .map_or(0, |c| c.acked_order)
}

/// Ruling condition 3, end to end through the feed: the same event delivered under a grant (an idle namespace after a
/// restart) and under a live context (a PUT noted it) hands the observer EQUAL `CommittedEvent`s, the bucket's name and
/// the version's `Content-Type` and user metadata included (read under `FeedDelivery`'s 0x03 and 0x11 reads), and
/// leaves equal Job rows (apart from the job's own ID) and the same cursor. The event carries no trace or time.
#[test]
fn s625f_condition_3_end_to_end_a_delivery_under_the_grant_equals_one_under_a_live_context() {
    let (granted, noted) = (Mem::default(), Mem::default());
    two_sync_put_left(&granted, b"k");
    two_sync_put_left(&noted, b"k");
    let (fg, under_grant) = feed(Some(steady()));
    fg.scan_idle(&[ns()]);
    assert_eq!(block_on(fg.run_once(&granted)).delivered, 1);
    let (fc, under_ctx) = feed(None);
    fc.committed(&ctx(), bucket(), P);
    assert_eq!(block_on(fc.run_once(&noted)).delivered, 1);
    let (g, c) = (
        under_grant.0.lock().unwrap().clone(),
        under_ctx.0.lock().unwrap().clone(),
    );
    assert_eq!(g, c);
    assert_eq!(
        g,
        vec![CommittedEvent {
            operation_id: u128::from_be_bytes([0x46; 16]),
            bucket: BUCKET_NAME.to_vec(),
            key: b"k".to_vec(),
            size: 5,
            content_type: b"image/png".to_vec(),
            user_metadata: vec![(b"colour".to_vec(), b"blue".to_vec())],
            generation: [0x45; 16],
            bucket_id: bucket(),
            binding: None,
            namespace: *ctx().scope().namespace.as_bytes(),
            // (S4.7, SEAM-14 §3.16) the source version's own owner, read with the page
            invoker: Some(nv_stx_types::id::PrincipalId::from_bytes([6; 16]).unwrap()),
            // (S3.9 slice 2) the version row's own sequence and public kind (versioned)
            version_seq: 1,
            version_kind: 2,
        }]
    );
    let (jg, jc) = (jobs(&granted), jobs(&noted));
    assert_eq!(jg.len(), 1);
    assert_eq!(jg, jc);
    assert_eq!((acked(&granted), acked(&noted)), (1, 1));
}

/// ACCEPTANCE (S6.25 (F)), committed-once style: an idle namespace whose only undelivered event came from a two-sync
/// PUT (no replay carrier) is delivered after a restart with NO new commit (no PUT notes the namespace, no event is
/// added), within [`FEED_PASSES`]: one job, the observer called once, the cursor past it. A further restart redelivers
/// nothing and adds no job. Control: the feed without the grant path delivers nothing in the same passes.
#[test]
fn s625f_acceptance_an_idle_namespaces_two_sync_event_is_delivered_once_after_restart_without_a_commit()
 {
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    // control: the feed before S6.25 (F): no commit notes the namespace, so nothing is delivered
    let (before, seen) = feed(None);
    before.scan_idle(&[ns()]);
    assert_eq!(passes(&before, &mem).delivered, 0);
    assert!(seen.0.lock().unwrap().is_empty());
    assert!(jobs(&mem).is_empty());
    // restart: the start replay hands over its namespaces; no PUT follows
    let (f, seen) = feed(Some(steady()));
    f.scan_idle(&[ns()]);
    let run = passes(&f, &mem);
    assert_eq!((run.delivered, run.failed, run.retried), (1, 0, 0));
    assert_eq!(
        seen.0.lock().unwrap().len(),
        1,
        "the observer is called once"
    );
    assert_eq!(seen.0.lock().unwrap()[0].key, b"k".to_vec());
    let j = mem.rows_of::<Job>();
    assert_eq!(j.len(), 1, "one job");
    assert_eq!(
        j[0].job_state(),
        Some(nv_stx_metadata::records::job::JobState::Succeeded)
    );
    assert_eq!(acked(&mem), 1);
    only_the_job_audit_added(&mem, 1);
    // a further restart: nothing is owed, nothing is redelivered, no job is added
    let (again, seen) = feed(Some(steady()));
    again.scan_idle(&[ns()]);
    assert_eq!(passes(&again, &mem).delivered, 0);
    assert!(seen.0.lock().unwrap().is_empty(), "never delivered twice");
    assert_eq!(mem.rows_of::<Job>().len(), 1);
}

/// DENY (e) in the feed: the grant is minted and the probe finds the event, then the namespace's epoch advances before
/// the first delivery page; that page's revalidation refuses the grant, so nothing is delivered, no job is enqueued
/// and nothing is committed, and the namespace leaves the table (later passes do nothing). PRESERVE: a PUT that notes
/// the namespace afterwards delivers the event under its own context.
#[test]
fn s625f_e_the_feed_drops_a_grant_refused_at_a_delivery_page() {
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    // the mint (1 read) and the probe (one read per partition) see epoch 1; every later read sees epoch 2
    let probe_reads = 1 + usize::from(OUTBOX_PARTITIONS);
    let (f, seen) = feed(Some(views(move |_, n| {
        Ok(Some(live_ns(if n < probe_reads { 1 } else { 2 })))
    })));
    f.scan_idle(&[ns()]);
    let _ = mem.counts();
    let run = passes(&f, &mem);
    assert_eq!(run.delivered, 0);
    assert!(seen.0.lock().unwrap().is_empty());
    assert!(mem.rows_of::<Job>().is_empty(), "no job enqueued");
    assert_eq!(mem.counts().1, 0, "nothing committed");
    assert_eq!(acked(&mem), 0);
    // PRESERVE: the namespace's next PUT hands over a context, which delivers it
    f.committed(&ctx(), bucket(), P);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
    assert_eq!(seen.0.lock().unwrap().len(), 1);
}

/// The live-view double of the S3.4 tests: `answer(nth read)`, the number of reads kept in `reads`.
fn counted(
    reads: &Arc<AtomicUsize>,
    answer: impl Fn(usize) -> Answer + Send + Sync + 'static,
) -> Views {
    let r = reads.clone();
    views(move |_, n| {
        r.store(n + 1, Ordering::SeqCst);
        answer(n)
    })
}

/// What one delivery of the two-sync PUT's `k` leaves: the observer called once with it, one job that succeeded, the
/// cursor at `acked`, and no event added (no commit).
fn delivered_once(mem: &Mem, seen: &Seen, acked_at: u64, events: usize) {
    let s = seen.0.lock().unwrap();
    assert_eq!(s.len(), 1, "the observer is called once");
    assert_eq!(s[0].key, b"k".to_vec());
    let j = mem.rows_of::<Job>();
    assert_eq!(j.len(), 1, "one job");
    assert_eq!(j[0].job_state(), Some(JobState::Succeeded));
    assert_eq!(acked(mem), acked_at);
    only_the_job_audit_added(mem, events);
}

/// (S3.7 task 4a; rulings of 18 November 2026) The one event a delivery under the grant adds: its finished job's
/// `ext.job.finished` audit event in partition 0. Nothing else is emitted (no publication, no other class or kind).
fn only_the_job_audit_added(mem: &Mem, events: usize) {
    let outbox = mem.outbox.lock().unwrap();
    let audits: Vec<&OutboxEvent> = outbox
        .values()
        .map(|(_, e)| e)
        .filter(|e| {
            e.r#type == event_type(EventClass::AuditRequired)
                && nv_stx_telemetry::audit::decode(&e.data).is_ok_and(|d| {
                    d.event().kind_code == nv_stx_telemetry::audit::kinds::EXT_JOB_FINISHED
                })
        })
        .collect();
    assert_eq!(audits.len(), 1, "one ext.job.finished for the finished job");
    assert_eq!(audits[0].partition, 0, "in partition 0");
    assert_eq!(outbox.len(), events + 1, "no other new event");
}

/// S3.4 G1 ALLOW (INV-MD-30, at least once): the namespace's first live-view read (its mint's) fails, so no grant and
/// nothing delivered on that pass. It is not tried again before its first backoff (1 s) and is then delivered with NO
/// new commit: one job, the observer called once. Later passes deliver nothing more.
#[test]
fn s34_g1_a_namespace_whose_mint_failed_is_delivered_on_a_later_pass_without_a_commit() {
    static CLOCK: AtomicU64 = AtomicU64::new(90_000_000);
    fn clock() -> u64 {
        CLOCK.load(Ordering::SeqCst)
    }
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    let reads = Arc::new(AtomicUsize::new(0));
    let (f, seen) = feed_at(
        Some(counted(&reads, |n| {
            if n == 0 {
                Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build())
            } else {
                Ok(Some(live_ns(1)))
            }
        })),
        clock,
    );
    f.scan_idle(&[ns()]);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 0);
    assert_eq!(reads.load(Ordering::SeqCst), 1, "one mint attempt");
    assert!(mem.rows_of::<Job>().is_empty());
    CLOCK.fetch_add(999, Ordering::SeqCst);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 0);
    assert_eq!(
        reads.load(Ordering::SeqCst),
        1,
        "not tried again before 1 s"
    );
    CLOCK.fetch_add(1, Ordering::SeqCst);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.failed, run.retried), (1, 0, 0));
    CLOCK.fetch_add(600_000, Ordering::SeqCst);
    assert_eq!(passes(&f, &mem).delivered, 0, "never delivered twice");
    delivered_once(&mem, &seen, 1, 1);
}

/// S3.4 G2 ALLOW (INV-ERR-28): the grant is minted and the probe finds the event; the first delivery page's live read is
/// slow and the grant's deadline passes meanwhile (nothing else moved: the view stays Active at epoch 1), so its
/// revalidation refuses it: nothing delivered, nothing committed. After its backoff (1 s) the namespace is re-adopted
/// under a NEW grant, minted from a fresh view, and delivered once with no new commit.
#[test]
fn s34_g2_a_grant_that_expired_mid_delivery_is_re_minted_and_the_event_delivered() {
    static CLOCK: AtomicU64 = AtomicU64::new(90_000_000);
    fn clock() -> u64 {
        CLOCK.load(Ordering::SeqCst)
    }
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    // the mint (1 read) and the probe (one per partition); the next read is the first delivery page's
    let page_read = 1 + usize::from(OUTBOX_PARTITIONS);
    let reads = Arc::new(AtomicUsize::new(0));
    let (f, seen) = feed_at(
        Some(counted(&reads, move |n| {
            if n == page_read {
                std::thread::sleep(Duration::from_millis(400));
            }
            Ok(Some(live_ns(1)))
        })),
        clock,
    );
    f.set_grant_ttl(Duration::from_millis(200));
    f.scan_idle(&[ns()]);
    let _ = mem.counts();
    assert_eq!(block_on(f.run_once(&mem)).delivered, 0);
    assert!(
        reads.load(Ordering::SeqCst) > page_read,
        "a delivery page was revalidated"
    );
    assert!(seen.0.lock().unwrap().is_empty());
    assert!(mem.rows_of::<Job>().is_empty(), "no job enqueued");
    assert_eq!(mem.counts().1, 0, "nothing committed");
    assert_eq!(acked(&mem), 0);
    // not re-adopted before its backoff
    let reads_dropped = reads.load(Ordering::SeqCst);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 0);
    assert_eq!(
        reads.load(Ordering::SeqCst),
        reads_dropped,
        "no read before 1 s"
    );
    f.set_grant_ttl(GRANT_TTL);
    CLOCK.fetch_add(1_000, Ordering::SeqCst);
    let run = block_on(f.run_once(&mem));
    assert_eq!((run.delivered, run.failed, run.retried), (1, 0, 0));
    assert_eq!(passes(&f, &mem).delivered, 0, "never delivered twice");
    delivered_once(&mem, &seen, 1, 1);
}

/// S3.4 G2 DENY: a namespace the live view answers not Active is never granted, never delivered, and nothing is begun or
/// written; its view is read once per backoff, the wait doubling from 1 s to the 60 s cap (proved on the test clock
/// over 200 passes one second apart), never once per pass.
#[test]
fn s34_g2_deny_a_namespace_not_active_is_never_delivered_and_its_view_is_read_once_per_backoff() {
    static CLOCK: AtomicU64 = AtomicU64::new(90_000_000);
    fn clock() -> u64 {
        CLOCK.load(Ordering::SeqCst)
    }
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    let rows = mem.rows.lock().unwrap().clone();
    let reads = Arc::new(AtomicUsize::new(0));
    let (f, seen) = feed_at(Some(counted(&reads, |_| Ok(None))), clock);
    f.scan_idle(&[ns()]);
    let _ = mem.counts();
    let mut read_at = Vec::new();
    for second in 0..200u64 {
        let before = reads.load(Ordering::SeqCst);
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.failed, run.retried), (0, 0, 0));
        let now = reads.load(Ordering::SeqCst);
        assert!(now - before <= 1, "at most one read a pass");
        if now > before {
            read_at.push(second);
        }
        CLOCK.fetch_add(1_000, Ordering::SeqCst);
    }
    // waits of 1, 2, 4, 8, 16, 32 s, then 60 s (the cap)
    assert_eq!(read_at, vec![0, 1, 3, 7, 15, 31, 63, 123, 183]);
    assert_eq!(reads.load(Ordering::SeqCst), 9);
    assert!(seen.0.lock().unwrap().is_empty());
    assert_eq!(mem.counts(), (0, 0, 0), "nothing begun or written");
    assert_eq!(*mem.rows.lock().unwrap(), rows);
    assert_eq!(acked(&mem), 0);
}

/// S3.4 G3 ALLOW: an idle namespace whose partition holds 257 events of other classes (audit, gc hand-off) before its
/// one undelivered `object.committed` event: the first, full page names no bucket, so it looks ahead in the same read,
/// names the event's bucket on its cursor commit and moves past the other events; the event is then delivered after
/// the restart with NO new commit. One job, the observer called once, the cursor past it (258), and every cursor
/// commit's marker names the event's bucket (this namespace's own).
#[test]
fn s34_g3_an_event_behind_a_full_page_of_other_classes_is_delivered_without_a_commit() {
    let mem = Mem::default();
    for order in 1..=257u64 {
        let class = if order % 2 == 0 {
            EventClass::GcHandoff
        } else {
            EventClass::AuditRequired
        };
        event_at(&mem, order, class, vec![1; 8]);
    }
    two_sync_put_at(&mem, b"k", 258);
    let (f, seen) = feed(Some(steady()));
    f.scan_idle(&[ns()]);
    let run = passes(&f, &mem);
    assert_eq!((run.delivered, run.failed, run.retried), (1, 0, 0));
    delivered_once(&mem, &seen, 258, 258);
    let markers = mem.markers.lock().unwrap();
    let cursor_commits: Vec<_> = markers
        .iter()
        .filter(|m| m.body().key == b"object-committed-feed".to_vec())
        .collect();
    assert_eq!(
        cursor_commits.len(),
        2,
        "one per page: past the 256, then past 258"
    );
    for m in cursor_commits {
        assert_eq!(m.body().bucket_id, bucket().as_bytes().to_vec());
    }
}

/// S3.4 G3 PRESERVE: a full page of only other classes with no `object.committed` event behind it (256 events: the
/// page alone; 300: the lookahead reaches the end) ends the pass (no spin) unadvanced, delivering and writing nothing,
/// as before; the partition is not queued again, so the next pass reads nothing.
#[test]
fn s34_g3_preserve_a_full_page_of_other_classes_with_nothing_behind_ends_the_pass_and_writes_nothing()
 {
    for n in [256u64, 300] {
        let mem = Mem::default();
        bucket_row(&mem);
        for order in 1..=n {
            event_at(&mem, order, EventClass::AuditRequired, vec![1; 8]);
        }
        let rows = mem.rows.lock().unwrap().clone();
        let (f, seen) = feed(Some(steady()));
        f.scan_idle(&[ns()]);
        let _ = mem.counts();
        let run = block_on(f.run_once(&mem));
        assert_eq!((run.delivered, run.failed, run.retried), (0, 0, 0), "{n}");
        assert_eq!(mem.counts().1, 0, "{n}: nothing committed");
        assert_eq!(*mem.rows.lock().unwrap(), rows, "{n}: nothing written");
        assert!(mem.markers.lock().unwrap().is_empty(), "{n}");
        assert_eq!(acked(&mem), 0, "{n}");
        let _ = block_on(f.run_once(&mem));
        assert_eq!(
            mem.counts(),
            (0, 0, 0),
            "{n}: the partition is not queued again"
        );
        assert!(seen.0.lock().unwrap().is_empty(), "{n}");
        assert!(mem.rows_of::<Job>().is_empty(), "{n}");
    }
}

/// S3.4 (XO must-fix on #1777's review M2; INV-MD-30, at least once): more idle namespaces than one pass adopts, and more
/// than the namespace table holds (1,024), are all reached in turn. 1,024 namespaces that get no grant are queued AHEAD
/// of the one with an undelivered two-sync event, which comes 1,025th: it is reached, and its event delivered with no new
/// commit, once. (Before the fix the list refused every namespace past 1,024.)
#[test]
fn s34_m2_the_1025th_idle_namespace_is_probed_and_its_event_delivered_without_a_commit() {
    let mem = Mem::default();
    two_sync_put_left(&mem, b"k");
    let mut scopes: Vec<NamespaceScope> = (0..1_024u16)
        .map(|i| {
            let mut b = [0u8; 16];
            b[0] = 0x7E;
            b[14..].copy_from_slice(&i.to_be_bytes());
            NamespaceScope {
                tenant: tid(0x01),
                namespace: nv_stx_types::id::TypedId::from_bytes(b).unwrap(),
            }
        })
        .collect();
    assert!(!scopes.contains(&ns()));
    scopes.push(ns());
    let probed = Arc::new(Mutex::new(std::collections::HashSet::new()));
    let p = probed.clone();
    // the double's outbox is not separated by namespace: the 1,024 ahead have no namespace (the mint refuses), so only
    // `ns()` can deliver, and only once it is reached
    let (f, seen) = feed(Some(views(move |s, _| {
        p.lock().unwrap().insert(*s);
        Ok((*s == ns()).then(|| live_ns(1)))
    })));
    f.scan_idle(&scopes);
    let mut delivered = 0;
    let mut passes_run = 0;
    while delivered == 0 && passes_run < 64 {
        delivered += block_on(f.run_once(&mem)).delivered;
        passes_run += 1;
    }
    assert_eq!(delivered, 1, "the 1,025th namespace's event is delivered");
    assert_eq!(
        probed.lock().unwrap().len(),
        1_025,
        "every idle namespace was probed"
    );
    assert_eq!(passes(&f, &mem).delivered, 0, "never delivered twice");
    delivered_once(&mem, &seen, 1, 1);
}

/// (S3.9 slice 5b) A `job.requested` event at `order` of `P`, as a POST N/jobs commits it in another process: a job on
/// `k`'s version whose CommitId (the job's ID) is `commit`.
fn requested_at(mem: &Mem, order: u64, commit: u8) {
    use crate::exec::requested_event::{JobBinding, RequestedEvent};
    bucket_row(mem);
    version_row(mem, b"k");
    let data = RequestedEvent {
        source: Committed {
            bucket: bucket(),
            key: ObjectKey::from_wire_bytes(b"k").unwrap(),
            generation: InternalGenerationId::from_bytes([commit.wrapping_sub(1); 16]).unwrap(),
            commit_id: CommitId::from_bytes([commit; 16]).unwrap(),
            version_seq: 1,
            length: 5,
        },
        binding: JobBinding {
            principal: nv_stx_types::id::PrincipalId::from_bytes([0x5A; 16]).unwrap(),
            policy_generation: 1,
            target_digest: [0x0D; 32],
            action: "s3:GetObjectVersion".into(),
            audit_event_id: [0xAE; 16],
            credential_id: nv_stx_types::id::CredentialId::from_bytes([0xCE; 16]).unwrap(),
            credential_generation: 1,
            principal_state_generation: 1,
            namespace_epoch: 1,
            null_version: false,
            grant: nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap(),
        },
    }
    .encode()
    .unwrap();
    event_at(mem, order, EventClass::JobRequested, data);
}

/// (S3.9 slice 5b) A started process's `job.requested` feed with the grant path (every view Active at epoch 1); the
/// page's own source stands in for the mint (the mint has its own tests).
fn requested_feed() -> (CommittedFeed, Arc<Seen>) {
    use crate::exec::committed_feed::{FeedKind, RequestedMint};
    let (f, seen) = feed(Some(steady()));
    (
        f.with_kind(FeedKind::REQUESTED)
            .with_requested_mint(RequestedMint::Pass),
        seen,
    )
}

/// (S3.9 slice 5b; the SEAM-14 owner's bounded-interval condition) ALLOW: a request POSTed after its namespace's
/// partitions drained wakes no pass here (control: [`FEED_PASSES`] deliver nothing), and is delivered by the FIRST pass
/// after one re-scan (`CommittedFeed::rescan_listed`, every `REQUESTED_RESCAN` on the feed thread), with no restart:
/// the bound REQUESTED_RESCAN + one tick + one pass. A namespace already waiting is not queued twice, and a further
/// re-scan redelivers nothing.
#[test]
fn s39_5b_rescan_a_request_after_its_namespace_drained_is_delivered_without_a_restart() {
    let mem = Mem::default();
    requested_at(&mem, 1, 0x46);
    let (f, seen) = requested_feed();
    f.scan_idle(&[ns()]);
    assert_eq!(passes(&f, &mem).delivered, 1);
    assert_eq!(f.tracked(), (1, 0), "held, drained");
    // the second POST, committed by another process
    requested_at(&mem, 2, 0x56);
    assert_eq!(
        passes(&f, &mem).delivered,
        0,
        "control: no pass alone picks up a request in a drained namespace"
    );
    assert_eq!(f.rescan_listed(Ok(vec![ns()])), 1);
    assert_eq!(f.tracked(), (0, 1), "re-adopted under a fresh grant");
    assert_eq!(
        f.rescan_listed(Ok(vec![ns()])),
        0,
        "already waiting: not queued twice"
    );
    assert_eq!(
        block_on(f.run_once(&mem)).delivered,
        1,
        "delivered by the first pass after the re-scan"
    );
    let s = seen.0.lock().unwrap().clone();
    assert_eq!(
        s.iter().map(|e| e.operation_id).collect::<Vec<_>>(),
        vec![
            u128::from_be_bytes([0x46; 16]),
            u128::from_be_bytes([0x56; 16])
        ]
    );
    assert_eq!(mem.rows_of::<Job>().len(), 2, "one job per request");
    // a further re-scan of the drained namespace delivers nothing again
    assert_eq!(f.rescan_listed(Ok(vec![ns()])), 1);
    assert_eq!(passes(&f, &mem).delivered, 0, "never delivered twice");
    assert_eq!(mem.rows_of::<Job>().len(), 2);
}

/// (S3.9 slice 5b) ALLOW: a namespace created after the start (not in the start replay's hand-over) is picked up by
/// the next re-scan that lists it, and its request delivered by the first pass after it, with no restart.
#[test]
fn s39_5b_rescan_a_namespace_created_after_the_start_is_picked_up() {
    let mem = Mem::default();
    let (f, seen) = requested_feed();
    // the start handed over no namespace (the double's outbox is not separated by namespace, so none other is listed)
    f.scan_idle(&[]);
    requested_at(&mem, 1, 0x46);
    assert_eq!(
        passes(&f, &mem).delivered,
        0,
        "control: a namespace the feed never heard of is not read"
    );
    assert_eq!(f.tracked(), (0, 0));
    assert_eq!(f.rescan_listed(Ok(vec![ns()])), 1);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
    assert_eq!(seen.0.lock().unwrap().len(), 1);
    assert_eq!(mem.rows_of::<Job>().len(), 1);
}

/// (S3.9 slice 5b; the owner's condition (b)) A namespace-list read that fails changes nothing: the namespace the
/// feed holds stays held (never cleared), nothing is queued, and the next good read re-adopts it as usual.
#[test]
fn s39_5b_rescan_a_list_read_error_keeps_the_set() {
    let mem = Mem::default();
    requested_at(&mem, 1, 0x46);
    let (f, _seen) = requested_feed();
    f.scan_idle(&[ns()]);
    assert_eq!(passes(&f, &mem).delivered, 1);
    assert_eq!(f.tracked(), (1, 0));
    requested_at(&mem, 2, 0x56);
    assert_eq!(
        f.rescan_listed(Err(std::io::Error::other(
            "allocation directory unreadable"
        ))),
        0
    );
    assert_eq!(f.tracked(), (1, 0), "the held namespace is kept");
    assert_eq!(passes(&f, &mem).delivered, 0);
    assert_eq!(f.rescan_listed(Ok(vec![ns()])), 1);
    assert_eq!(block_on(f.run_once(&mem)).delivered, 1);
}
