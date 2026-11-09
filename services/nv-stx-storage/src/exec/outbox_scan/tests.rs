//! S6.25 (F) over the in-memory metadata double (`audit_sealer::run_tests::Mem`, whose transaction asks the same
//! `ScopeGate` CP-019's does): grants minted by the kernel from a storage live view, the per-page revalidation, the
//! read-only probe, and the per-page `FeedDelivery` scope, each against the scope gate. Test-only, never integration
//! evidence (the real-TiKV half is the bed).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::collections::HashMap;

use nv_stx_errors::md;
use nv_stx_kernel::authority::LiveNamespace;
use nv_stx_metadata::authority::{
    JobKey, MarkerPut, MdError, OutboxEventKey, ScopePurpose, Versioned,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::job::Job;
use nv_stx_metadata::records::outbox::{OutboxEvent, event_type};
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::context::{AdmissionRef, StorageFormatVersion};
use nv_stx_types::generation::{
    AdmissionGeneration, NamespaceEpoch, PolicyGeneration, ProfileVersion,
};
use nv_stx_types::id::OutboxEventId;
use nv_stx_types::profile::{NamespaceProfileRef, TrustClass};
use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope, tid};
use crate::exec::bench_replay::RecoveryLive;
use crate::exec::committed_feed::CONSUMER;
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
        scope,
        namespace,
        buckets: HashMap::new(),
    }
}

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}

fn grant() -> OutboxScanGrant {
    let mut grants = mint_grants(
        &[ns()],
        &local(),
        &mut |s| Ok(live(*s, Some(live_ns(1)))),
        deadline(),
    );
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
/// the view does not answer (unknown or not Active) and one whose view could not be read are skipped; an instance that
/// is not storage mints none.
#[test]
fn s625f_one_grant_per_live_namespace_and_a_refused_one_is_skipped() {
    let grants = mint_grants(
        &[
            ns(),
            other_ns(),
            NamespaceScope {
                tenant: tid(0x01),
                namespace: tid(0x04),
            },
        ],
        &local(),
        &mut |s| {
            if s.namespace == tid(0x04) {
                Err(NvStxError::builder(md::MD_QUORUM_UNAVAILABLE).build())
            } else if *s == ns() {
                Ok(live(*s, Some(live_ns(1))))
            } else {
                Ok(live(*s, None))
            }
        },
        deadline(),
    );
    assert_eq!(grants.len(), 1);
    assert_eq!(grants[0].scope(), ns());
    assert_eq!(grants[0].minted_by(), local().issuer);
    // an lb instance (not storage) mints nothing, though its view answers the namespace
    let mut lb = local();
    lb.issuer.role = ServiceRole::Lb;
    lb.admission.service = lb.issuer;
    let none = mint_grants(
        &[ns()],
        &lb,
        &mut |s| {
            let mut l = live(*s, Some(live_ns(1)));
            l.local = lb;
            Ok(l)
        },
        deadline(),
    );
    assert!(none.is_empty());
}

/// ALLOW, the read-only probe: an idle namespace's undelivered event (no cursor yet) is found in its partition and
/// nowhere else, and nothing is written; once the cursor is past it, nothing is owed.
#[test]
fn s625f_the_probe_finds_an_undelivered_event_and_writes_nothing() {
    let mem = Mem::default();
    emitted(&mem, P, 1);
    let g = grant();
    let _ = mem.counts();
    let owed = block_on(owed_partitions(
        &mem,
        &mut || Ok(live(ns(), Some(live_ns(1)))),
        &local(),
        &g,
        CONSUMER,
    ))
    .unwrap();
    assert_eq!(owed, vec![P]);
    let (begins, commits, _) = mem.counts();
    assert_eq!(
        begins,
        usize::from(OUTBOX_PARTITIONS),
        "one page per partition"
    );
    assert_eq!(commits, 0, "the probe writes nothing");
    cursor_at(&mem, 1);
    let owed = block_on(owed_partitions(
        &mem,
        &mut || Ok(live(ns(), Some(live_ns(1)))),
        &local(),
        &g,
        CONSUMER,
    ))
    .unwrap();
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
            &mut || Ok(live(ns(), view)),
            &local(),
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
        hook: "object.committed",
        partition: P,
        order: 1,
        commit_id: Some([0x33; 16]),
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
                jobs.finish(mem, s, bucket(), &lease, Finish::Done)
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
