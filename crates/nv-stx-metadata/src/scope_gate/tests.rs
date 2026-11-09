//! S6.25 (F) D3 (SEAM-14 ruling of 9 November 2026): the gate's table and its cursor rules. The expected allow-lists
//! are written out by hand here (family codes as literals), never derived from the gate's own table, so a wrong entry
//! in `family_admitted` fails this test (the independent oracle the ruling asks for).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::authority::{
    BucketRecordKey, JobKey, JobQueueIndexKey, ObjectHeadKey, OutboxEventKey,
    OutboxPartitionHeadKey,
};
use crate::records::job::{Job, JobQueueEntry};
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::BucketRecord;
use crate::records::publication::ObjectHead;
use nv_stx_errors::Deadline;
use nv_stx_types::id::{BucketId, JobId, NamespaceId, OutboxEventId, TenantId};
use nv_stx_types::name::ObjectKey;
use std::time::{Duration, Instant};

use FamilyOp::{Delete, Get, Put, Scan};

/// OutboxScan: OutboxEvent 0x70 get and range read, OutboxConsumer 0x72 get. Nothing else, no write.
const OUTBOX_SCAN_ALLOWS: &[(u8, FamilyOp)] = &[(0x70, Get), (0x70, Scan), (0x72, Get)];

/// FeedDelivery: the scan's reads, the own cursor's compare-and-set, Job 0x82, JobQueueIndex 0x83 (its row moves with
/// the job's state, so put and delete), JobIdempotencyIndex 0x86.
const FEED_DELIVERY_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x70, Get),
    (0x70, Scan),
    (0x72, Get),
    (0x72, Put),
    (0x82, Get),
    (0x82, Put),
    (0x83, Get),
    (0x83, Scan),
    (0x83, Put),
    (0x83, Delete),
    (0x86, Get),
    (0x86, Put),
];

const DOMAINS: [DomainClass; 5] = [
    DomainClass::Infrastructure,
    DomainClass::Administrative,
    DomainClass::Namespace,
    DomainClass::NamespaceStaging,
    DomainClass::Deployment,
];
const OPS: [FamilyOp; 4] = [Get, Scan, Put, Delete];

/// Every purpose that existed before S6.25 (F): none of them is restricted by the gate.
const UNRESTRICTED: [ScopePurpose; 11] = [
    ScopePurpose::ObjectIo,
    ScopePurpose::LbAdapter,
    ScopePurpose::Catalog,
    ScopePurpose::Management,
    ScopePurpose::BackupRead,
    ScopePurpose::Export,
    ScopePurpose::Restore,
    ScopePurpose::GcPlanning,
    ScopePurpose::MeteringReconcile,
    ScopePurpose::BucketAdmin,
    ScopePurpose::PrincipalAdmin,
];

const OWN: &str = "dev-gate/object.committed";
const OTHER: &str = "audit-sealer";

fn tenant() -> TenantId {
    TenantId::from_bytes([1; 16]).unwrap()
}
fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn scope(purpose: ScopePurpose, n: u8) -> MetadataScope {
    let consumer = (purpose == ScopePurpose::FeedDelivery).then_some(OWN);
    MetadataScope::for_grant_test(tenant(), ns(n), purpose, consumer, deadline())
}
fn scope_violation(r: Result<(), MdError>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}");
}
fn cursor_key(consumer: &str, partition: u16) -> OutboxConsumerKey {
    OutboxConsumerKey {
        consumer_id: consumer.into(),
        partition,
    }
}
fn cursor(consumer: &str, acked: u64) -> OutboxConsumer {
    OutboxConsumer {
        consumer_id: consumer.into(),
        mandatory: false,
        class_filter: vec!["object.committed".into()],
        max_evidence_version: 0,
        acked_order: acked,
        consumer_fence: 1,
        updated_ns: 1,
    }
}
fn job_id() -> JobId {
    JobId::from_bytes([7; 16]).unwrap()
}

/// D3: every family code (all 256, in each of the five domains) × {OutboxScan, FeedDelivery} × {get, scan, put,
/// delete} against the hand-written allow-lists; and every pre-existing purpose still admits all of them (PRESERVE).
#[test]
fn s625f_d3_every_family_code_by_purpose_and_op_matches_the_hand_written_allow_list() {
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                for (purpose, allows) in [
                    (ScopePurpose::OutboxScan, OUTBOX_SCAN_ALLOWS),
                    (ScopePurpose::FeedDelivery, FEED_DELIVERY_ALLOWS),
                ] {
                    let want = domain == DomainClass::Namespace && allows.contains(&(family, op));
                    assert_eq!(
                        family_admitted(purpose, domain, family, op),
                        want,
                        "{purpose:?} {domain:?} family {family:#04x} {op:?}"
                    );
                    allowed += usize::from(want);
                }
                for purpose in UNRESTRICTED {
                    assert!(
                        family_admitted(purpose, domain, family, op),
                        "PRESERVE {purpose:?} {domain:?} {family:#04x} {op:?}"
                    );
                }
            }
        }
    }
    // the two lists, exactly once each: nothing outside them was admitted
    assert_eq!(
        allowed,
        OUTBOX_SCAN_ALLOWS.len() + FEED_DELIVERY_ALLOWS.len()
    );
    // the same answers by registry name: every registered namespace family outside the lists is refused
    for f in crate::families::all()
        .iter()
        .filter(|f| f.domain == crate::families::Domain::Namespace)
    {
        for op in OPS {
            assert_eq!(
                family_admitted(
                    ScopePurpose::FeedDelivery,
                    DomainClass::Namespace,
                    f.tag,
                    op
                ),
                FEED_DELIVERY_ALLOWS.contains(&(f.tag, op)),
                "{} {op:?}",
                f.name
            );
        }
    }
}

/// DENY (a): an OutboxScan scope reading any non-outbox family through the gate's typed entry is
/// `MD_SCOPE_VIOLATION`: ObjectHead 0x10, BucketRecord 0x03, Job 0x82, OutboxPartitionHead 0x71, and the range reads
/// of heads, index definitions, the job queue and audit batches. PRESERVE: the outbox event and the cursor.
#[test]
fn s625f_a_outbox_scan_reads_only_the_outbox_and_its_cursors() {
    let s = scope(ScopePurpose::OutboxScan, 2);
    let g = ScopeGate::new(&s).unwrap();
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<ObjectHead>(&head), "ObjectHead");
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "BucketRecord");
    let job = JobKey { job: job_id() }.encode(&s).unwrap();
    scope_violation(g.get::<Job>(&job), "Job");
    let ph = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    scope_violation(g.get::<OutboxPartitionHead>(&ph), "OutboxPartitionHead");
    for family in [0x10, 0x51, 0x83, 0x90] {
        scope_violation(g.scan(family), "range read");
    }
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    // PRESERVE on the same scope
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 1,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<OutboxEvent>(&ev).unwrap();
    g.scan(0x70).unwrap();
    g.get::<OutboxConsumer>(&cursor_key(OWN, 1).encode(&s).unwrap())
        .unwrap();
}

/// DENY (b): every write under OutboxScan is `MD_SCOPE_VIOLATION`, the cursor included (a compare-and-set after its
/// own read, forward), an outbox event, a job row, a delete, and the commit's marker.
#[test]
fn s625f_b_outbox_scan_writes_nothing_not_even_its_cursor() {
    let s = scope(ScopePurpose::OutboxScan, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let ck = cursor_key(OWN, 1).encode(&s).unwrap();
    g.get::<OutboxConsumer>(&ck).unwrap();
    let v = Versioned {
        record: cursor(OWN, 4),
        revision: 3,
    };
    g.read::<OutboxConsumer>(&ck, Some(&v));
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(Some(3))),
        "cursor CAS forward",
    );
    scope_violation(g.put(&ck, &cursor(OWN, 9), None), "cursor put");
    scope_violation(g.delete::<OutboxConsumer>(&ck), "cursor delete");
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 5,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&ev, &OutboxEvent::default(), Some(None)),
        "outbox put",
    );
    let job = JobKey { job: job_id() }.encode(&s).unwrap();
    scope_violation(g.put(&job, &Job::default(), Some(None)), "job put");
    scope_violation(g.marker(), "commit marker");
}

/// DENY (g), and the FeedDelivery outbox rules: under FeedDelivery a cursor of another consumer (read or write), a job
/// row of another namespace (a key forged under another scope), a cursor written backwards or not forward, a plain put
/// or a CAS at another revision or without this transaction's read, and any outbox write or delete are each
/// `MD_SCOPE_VIOLATION`. PRESERVE on the same gate: the own cursor read then moved forward by CAS, a job row and its
/// queue row written, the queue row deleted, and the commit's marker.
#[test]
fn s625f_g_feed_delivery_writes_only_its_own_cursor_forward_and_its_own_namespace_jobs() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other_ns = scope(ScopePurpose::FeedDelivery, 3);
    let mut g = ScopeGate::new(&s).unwrap();
    // another consumer's cursor
    let theirs = cursor_key(OTHER, 1).encode(&s).unwrap();
    scope_violation(
        g.get::<OutboxConsumer>(&theirs),
        "another consumer's cursor read",
    );
    scope_violation(
        g.put(&theirs, &cursor(OTHER, 9), Some(None)),
        "another consumer's cursor write",
    );
    // another namespace's job row
    let job = JobKey { job: job_id() };
    scope_violation(
        g.put(&job.encode(&other_ns).unwrap(), &Job::default(), Some(None)),
        "another namespace's job row",
    );
    scope_violation(
        g.get::<Job>(&job.encode(&other_ns).unwrap()),
        "another namespace's job row read",
    );
    // the own cursor: unread, then read at acked 4 revision 3
    let ck = cursor_key(OWN, 1).encode(&s).unwrap();
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(None)),
        "a cursor write without this transaction's read",
    );
    g.get::<OutboxConsumer>(&ck).unwrap();
    g.read::<OutboxConsumer>(
        &ck,
        Some(&Versioned {
            record: cursor(OWN, 4),
            revision: 3,
        }),
    );
    scope_violation(g.put(&ck, &cursor(OWN, 2), Some(Some(3))), "backwards");
    scope_violation(g.put(&ck, &cursor(OWN, 4), Some(Some(3))), "not forward");
    scope_violation(g.put(&ck, &cursor(OWN, 9), None), "plain put");
    scope_violation(
        g.put(&ck, &cursor(OWN, 9), Some(Some(2))),
        "another revision",
    );
    scope_violation(g.delete::<OutboxConsumer>(&ck), "cursor delete");
    // any outbox write or delete
    let ev = OutboxEventKey {
        partition: 1,
        commit_order: 5,
        event: OutboxEventId::from_bytes([9; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put(&ev, &OutboxEvent::default(), Some(None)),
        "outbox put",
    );
    scope_violation(g.delete::<OutboxEvent>(&ev), "outbox delete");
    let ph = OutboxPartitionHeadKey { partition: 1 }.encode(&s).unwrap();
    scope_violation(
        g.put(&ph, &OutboxPartitionHead::default(), Some(None)),
        "outbox head put",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    // PRESERVE on the same gate
    g.put(&ck, &cursor(OWN, 9), Some(Some(3))).unwrap();
    g.put(&job.encode(&s).unwrap(), &Job::default(), Some(None))
        .unwrap();
    let q = JobQueueIndexKey {
        state: 1,
        due_ns: 1,
        job: job_id(),
    }
    .encode(&s)
    .unwrap();
    g.put(&q, &JobQueueEntry::default(), None).unwrap();
    g.delete::<JobQueueEntry>(&q).unwrap();
    g.marker().unwrap();
    // an absent cursor moves forward from 0, expected absent
    let mut g = ScopeGate::new(&s).unwrap();
    let ck2 = cursor_key(OWN, 2).encode(&s).unwrap();
    g.read::<OutboxConsumer>(&ck2, None);
    scope_violation(
        g.put(&ck2, &cursor(OWN, 1), Some(Some(1))),
        "absent read, CAS at a revision",
    );
    g.put(&ck2, &cursor(OWN, 1), Some(None)).unwrap();
}

/// PRESERVE: a gate of every pre-existing purpose admits what the grant purposes refuse (behaviour unchanged).
#[test]
fn s625f_other_purposes_are_not_restricted_by_the_gate() {
    let s =
        MetadataScope::for_grant_test(tenant(), ns(2), ScopePurpose::ObjectIo, None, deadline());
    let g = ScopeGate::new(&s).unwrap();
    let head = ObjectHeadKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.get::<ObjectHead>(&head).unwrap();
    g.put(&head, &ObjectHead::default(), None).unwrap();
    g.delete::<ObjectHead>(&head).unwrap();
    g.scan(0x10).unwrap();
    g.unchecked().unwrap();
    g.marker().unwrap();
    refuse_grant_scope(&s).unwrap();
}
