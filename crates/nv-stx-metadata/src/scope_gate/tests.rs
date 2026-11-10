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
    BucketRecordKey, JobKey, JobQueueIndexKey, ObjectHeadKey, ObjectVersionKey, OutboxEventKey,
    OutboxPartitionHeadKey,
};
use crate::records::job::{Job, JobQueueEntry};
use crate::records::outbox::{OutboxEvent, OutboxPartitionHead};
use crate::records::policy_state::BucketRecord;
use crate::records::publication::{ObjectHead, ObjectVersion, PublicationMarker};
use nv_stx_errors::Deadline;
use nv_stx_types::id::{
    BucketId, InternalGenerationId, JobId, NamespaceId, OutboxEventId, TenantId,
};
use nv_stx_types::name::ObjectKey;
use std::time::{Duration, Instant};

use FamilyOp::{Delete, Get, Put, Scan};

/// OutboxScan: OutboxEvent 0x70 get and range read, OutboxConsumer 0x72 get. Nothing else, no write.
const OUTBOX_SCAN_ALLOWS: &[(u8, FamilyOp)] = &[(0x70, Get), (0x70, Scan), (0x72, Get)];

/// FeedDelivery (ruling 2): the scan's reads, the own cursor's compare-and-set, Job 0x82, JobQueueIndex 0x83 (its row
/// moves with the job's state, so put and delete), JobIdempotencyIndex 0x86, and BucketRecord 0x03 and ObjectVersion
/// 0x11 read only, and PluginBinding 0x80 get and range read only (WP-D1-07 task 3 part 2: the event's bucket's binding
/// plan). PublicationMarker 0x16 is in no list: no typed get, put or delete (the commit's own marker is
/// `ScopeGate::marker`'s, tested below).
const FEED_DELIVERY_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x03, Get),
    (0x11, Get),
    (0x70, Get),
    (0x70, Scan),
    (0x72, Get),
    (0x72, Put),
    (0x80, Get),
    (0x80, Scan),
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
    scope_violation(g.marker(&standalone()), "commit marker");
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
    // Q3(a): no marker before an admitted write (every write above was refused)
    scope_violation(g.marker(&standalone()), "a marker-only commit");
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
    // Q3(a): after an admitted write, the commit's own standalone marker only, never an object-grouped one
    scope_violation(g.marker(&object_marker()), "an object-grouped marker");
    g.marker(&standalone()).unwrap();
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
    let mut g = ScopeGate::new(&s).unwrap();
    // a marker-only commit and an object-grouped marker stay admitted outside the grant purposes
    g.marker(&standalone()).unwrap();
    g.marker(&object_marker()).unwrap();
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
    refuse_grant_scope(&s).unwrap();
}

fn marker_body() -> PublicationMarker {
    PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![3; 16],
        key: b"k".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    }
}

fn standalone() -> MarkerPut {
    MarkerPut::standalone(marker_body()).unwrap()
}

fn object_marker() -> MarkerPut {
    MarkerPut::object(marker_body()).unwrap()
}

fn bucket_key() -> BucketRecordKey {
    BucketRecordKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
    }
}

fn version_key() -> ObjectVersionKey {
    ObjectVersionKey {
        bucket: BucketId::from_bytes([3; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        generation: InternalGenerationId::from_bytes([0x45; 16]).unwrap(),
    }
}

/// DENY (i): under FeedDelivery a put or delete of BucketRecord 0x03 or ObjectVersion 0x11 (with or without a
/// revision), and the commit marker after only those refused writes, are `MD_SCOPE_VIOLATION`. PRESERVE: the same gate
/// reads both in its own namespace (the 0x11 key is grouped under its object, 0xE7).
#[test]
fn s625f_i_feed_delivery_reads_the_bucket_and_version_and_writes_neither() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let bk = bucket_key().encode(&s).unwrap();
    let vk = version_key().encode(&s).unwrap();
    scope_violation(g.put(&bk, &BucketRecord::default(), None), "0x03 put");
    scope_violation(
        g.put(&bk, &BucketRecord::default(), Some(Some(1))),
        "0x03 CAS put",
    );
    scope_violation(g.delete::<BucketRecord>(&bk), "0x03 delete");
    scope_violation(g.put(&vk, &ObjectVersion::default(), None), "0x11 put");
    scope_violation(
        g.put(&vk, &ObjectVersion::default(), Some(None)),
        "0x11 CAS put",
    );
    scope_violation(g.delete::<ObjectVersion>(&vk), "0x11 delete");
    scope_violation(g.scan(0x03), "0x03 range read");
    scope_violation(g.scan(0x11), "0x11 range read");
    scope_violation(
        g.marker(&standalone()),
        "a marker after only refused writes",
    );
    // PRESERVE
    g.get::<BucketRecord>(&bk).unwrap();
    g.get::<ObjectVersion>(&vk).unwrap();
}

/// DENY (j): under FeedDelivery a read of another namespace's BucketRecord 0x03 or ObjectVersion 0x11 (keys built
/// under the other namespace's scope and handed to this gate), or a key of one family read as the other, is
/// `MD_SCOPE_VIOLATION` before the store is asked. PRESERVE: the own namespace's keys read. OutboxScan reads neither.
#[test]
fn s625f_j_feed_delivery_reads_no_other_namespaces_bucket_or_version() {
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other = scope(ScopePurpose::FeedDelivery, 3);
    let g = ScopeGate::new(&s).unwrap();
    let theirs_b = bucket_key().encode(&other).unwrap();
    let theirs_v = version_key().encode(&other).unwrap();
    scope_violation(g.get::<BucketRecord>(&theirs_b), "another namespace's 0x03");
    scope_violation(
        g.get::<ObjectVersion>(&theirs_v),
        "another namespace's 0x11",
    );
    let bk = bucket_key().encode(&s).unwrap();
    let vk = version_key().encode(&s).unwrap();
    scope_violation(g.get::<ObjectVersion>(&bk), "a 0x03 key read as 0x11");
    scope_violation(g.get::<BucketRecord>(&vk), "a 0x11 key read as 0x03");
    g.get::<BucketRecord>(&bk).unwrap();
    g.get::<ObjectVersion>(&vk).unwrap();
    let scan = scope(ScopePurpose::OutboxScan, 2);
    let gs = ScopeGate::new(&scan).unwrap();
    scope_violation(gs.get::<BucketRecord>(&bk), "0x03 under OutboxScan");
    scope_violation(gs.get::<ObjectVersion>(&vk), "0x11 under OutboxScan");
}

/// WP-D1-07 task 3 part 2 (SEAM-14 and SEAM-03 owner rulings, 10 November 2026), PluginBinding 0x80 under the grant
/// purposes. DENY: under FeedDelivery a put (with or without a revision) or delete of a binding row or of the head row,
/// a read of another namespace's head or row (keys built under its scope), and a 0x80 key read as BucketRecord 0x03;
/// under OutboxScan every 0x80 get and range read. PRESERVE: under FeedDelivery the own namespace's head and row get,
/// and the 0x80 range read.
#[test]
fn wp_d1_07_feed_delivery_reads_its_own_bindings_and_writes_none() {
    use crate::authority::PluginBindingKey;
    use crate::records::plugin_binding::{BindingSetHead, PluginBinding};
    use nv_stx_types::id::BindingId;
    let bucket = BucketId::from_bytes([3; 16]).unwrap();
    let row = |s: &MetadataScope| {
        PluginBindingKey::binding(bucket, BindingId::from_bytes([7; 16]).unwrap(), 1)
            .unwrap()
            .encode(s)
            .unwrap()
    };
    let head = |s: &MetadataScope| PluginBindingKey::head(bucket).encode(s).unwrap();
    let s = scope(ScopePurpose::FeedDelivery, 2);
    let other = scope(ScopePurpose::FeedDelivery, 3);
    let mut g = ScopeGate::new(&s).unwrap();
    let (hk, rk) = (head(&s), row(&s));
    scope_violation(g.put(&rk, &PluginBinding::default(), None), "0x80 row put");
    scope_violation(
        g.put(&rk, &PluginBinding::default(), Some(None)),
        "0x80 row CAS put",
    );
    scope_violation(
        g.put(&hk, &BindingSetHead::default(), None),
        "0x80 head put",
    );
    scope_violation(
        g.put(&hk, &BindingSetHead::default(), Some(Some(1))),
        "0x80 head CAS put",
    );
    scope_violation(g.delete::<PluginBinding>(&rk), "0x80 row delete");
    scope_violation(g.delete::<BindingSetHead>(&hk), "0x80 head delete");
    scope_violation(
        g.get::<BindingSetHead>(&head(&other)),
        "another namespace's 0x80 head",
    );
    scope_violation(
        g.get::<PluginBinding>(&row(&other)),
        "another namespace's 0x80 row",
    );
    scope_violation(g.get::<BucketRecord>(&rk), "a 0x80 key read as 0x03");
    // PRESERVE
    g.get::<BindingSetHead>(&hk).unwrap();
    g.get::<PluginBinding>(&rk).unwrap();
    g.scan(0x80).unwrap();
    let gs = ScopeGate::new(&scope(ScopePurpose::OutboxScan, 2)).unwrap();
    scope_violation(gs.get::<BindingSetHead>(&hk), "0x80 head under OutboxScan");
    scope_violation(gs.get::<PluginBinding>(&rk), "0x80 row under OutboxScan");
    scope_violation(gs.scan(0x80), "0x80 range read under OutboxScan");
}

/// (R-CRED; nv-stx5's and nv-stx's SEAM-03 rulings of 10 November 2026, points 3-5) The owner-mint bootstrap scope.
/// ALLOW: the latch, the mirror, `0x08` and `0x45` of the scope's own pair, each once, insert-only, one credential.
/// DENY: a second row of a family; a plain put or a compare-and-set (an overwrite); a mirror homed in another tenant or
/// the system, or not a LocalUser; a `0x08` or `0x45` naming another credential than the latch; another namespace's
/// key; a policy stripe that is not the mirror's; a delete or a scan.
#[test]
fn rcred_owner_mint_gate_admits_the_four_rows_once() {
    use crate::authority::{
        ClusterBootstrapKey, PrincipalMirrorKey, S3CredentialByIdKey, S3CredentialKey,
    };
    use crate::records::cluster_bootstrap::ClusterBootstrap;
    use crate::records::credential::S3CredentialBody;
    use crate::records::policy_state::S3CredentialById;
    use crate::records::principal_mirror::PrincipalMirror;
    use nv_stx_types::NamespaceScope;
    use nv_stx_types::id::{CommitId, CredentialId, PrincipalId};
    use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

    let commit = CommitId::from_bytes([0xC1; 16]).unwrap();
    let pair = NamespaceScope {
        tenant: tenant(),
        namespace: ns(2),
    };
    let s = MetadataScope::for_test_cluster_bootstrap_owner(pair, deadline(), commit);
    let p = PrincipalId::from_bytes([0x61; 16]).unwrap();
    let c = CredentialId::from_bytes([0x62; 16]).unwrap();
    let akid = b"NXAAAAAAAAAAAAAAAAAA".to_vec();
    let mirror = |kind, home| PrincipalMirror::new(&p, 1, kind, home, true);
    let own_mirror = mirror(PrincipalKind::LocalUser, PrincipalHome::Tenant(tenant()));
    let cred = S3CredentialBody {
        credential_id: c.as_bytes().to_vec(),
        access_key_id: akid.clone(),
        principal_id: p.as_bytes().to_vec(),
        ..S3CredentialBody::default()
    };
    let by_id = S3CredentialById {
        access_key_id: akid.clone(),
    };
    let latch = ClusterBootstrap {
        statement_digest: vec![0xD5; 32],
        tenant_id: tenant().as_bytes().to_vec(),
        namespace_id: ns(2).as_bytes().to_vec(),
        commit_id: commit.as_bytes().to_vec(),
        principal_id: p.as_bytes().to_vec(),
        credential_id: c.as_bytes().to_vec(),
        access_key_id: "NXAAAAAAAAAAAAAAAAAA".to_owned(),
        owner_secret_sealed: vec![0x5E; 111],
    };
    let mk = PrincipalMirrorKey { principal: p }.encode(&s).unwrap();
    let ck = S3CredentialKey {
        access_key_id: akid.clone(),
    }
    .encode(&s)
    .unwrap();
    let ik = S3CredentialByIdKey { credential: c }.encode(&s).unwrap();
    let lk = ClusterBootstrapKey.encode(&s).unwrap();
    assert_eq!(lk, vec![0x01, 0x20, 0x00, 0x2B]);
    let fresh = || ScopeGate::new(&s).unwrap();

    // ALLOW: the latch's own transaction
    let mut g = fresh();
    g.get::<ClusterBootstrap>(&lk).unwrap();
    g.get::<S3CredentialBody>(&ck).unwrap();
    g.put(&mk, &own_mirror, Some(None)).unwrap();
    g.put(&ck, &cred, Some(None)).unwrap();
    g.put(&ik, &by_id, Some(None)).unwrap();
    g.put(&lk, &latch, Some(None)).unwrap();
    // DENY: a second row of any family (at most four rows)
    scope_violation(g.put(&ik, &by_id, Some(None)), "a second 0x45");
    scope_violation(g.put(&lk, &latch, Some(None)), "a second latch");

    // DENY: an overwrite (plain put, compare-and-set) of an owner row
    scope_violation(fresh().put(&ck, &cred, None), "a plain 0x08 put");
    scope_violation(fresh().put(&ck, &cred, Some(Some(3))), "a 0x08 CAS");
    scope_violation(fresh().put(&mk, &own_mirror, None), "a plain mirror put");
    // DENY: the mirror's value (home, kind)
    let elsewhere = TenantId::from_bytes([9; 16]).unwrap();
    for (bad, what) in [
        (
            mirror(PrincipalKind::LocalUser, PrincipalHome::Tenant(elsewhere)),
            "a mirror homed in another tenant",
        ),
        (
            mirror(PrincipalKind::LocalUser, PrincipalHome::System),
            "a system-homed mirror",
        ),
        (
            mirror(
                PrincipalKind::ServiceAccount,
                PrincipalHome::Tenant(tenant()),
            ),
            "a service-account mirror",
        ),
    ] {
        scope_violation(fresh().put(&mk, &bad, Some(None)), what);
    }
    // DENY: 0x08 or 0x45 naming another credential than the latch
    let mut g2 = fresh();
    g2.put(&lk, &latch, Some(None)).unwrap();
    let other_cred = S3CredentialBody {
        credential_id: vec![0x63; 16],
        ..cred.clone()
    };
    scope_violation(
        g2.put(&ck, &other_cred, Some(None)),
        "0x08 names another credential",
    );
    let ik_other = S3CredentialByIdKey {
        credential: CredentialId::from_bytes([0x63; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g2.put(&ik_other, &by_id, Some(None)),
        "0x45 names another credential",
    );
    // DENY: another namespace's key, and a policy stripe that is not the mirror's
    let other = MetadataScope::for_test_cluster_bootstrap_owner(
        NamespaceScope {
            tenant: tenant(),
            namespace: ns(3),
        },
        deadline(),
        commit,
    );
    let ck_other = S3CredentialKey {
        access_key_id: akid.clone(),
    }
    .encode(&other)
    .unwrap();
    scope_violation(
        fresh().put(&ck_other, &cred, Some(None)),
        "another namespace's 0x08",
    );
    scope_violation(
        fresh().get::<S3CredentialBody>(&ck_other),
        "another namespace's 0x08 read",
    );
    let kind_at = mk.len() - 19;
    assert_eq!(mk[kind_at], 0x03);
    let mut stripe = mk.clone();
    stripe[kind_at] = 0x01;
    scope_violation(
        fresh().put(&stripe, &own_mirror, Some(None)),
        "a policy stripe that is not the mirror",
    );
    // DENY: delete and scan
    scope_violation(fresh().delete::<S3CredentialBody>(&ck), "a 0x08 delete");
    scope_violation(fresh().scan(0x08), "a 0x08 scan");
    scope_violation(fresh().marker(&standalone()), "a marker row");
    // PRESERVE: the four rows in another order on a fresh transaction
    let mut g3 = fresh();
    g3.put(&lk, &latch, Some(None)).unwrap();
    g3.put(&ik, &by_id, Some(None)).unwrap();
    g3.put(&ck, &cred, Some(None)).unwrap();
    g3.put(&mk, &own_mirror, Some(None)).unwrap();
}

/// (P9 9b-1; nv-stx5's SEAM-03 ruling Q1) The ClusterBootstrap gate, against a hand-written oracle: get and put of
/// the system-scope administrative ClusterBootstrap `0x2B` latch only. DENY: every other family, domain and op; a
/// delete, scan, marker or unchecked op; the latch family under a tenant-scope administrative header. ALLOW: get and
/// put of `01 20 00 2B`.
#[test]
fn p9_cluster_bootstrap_gate_admits_only_the_latch() {
    use crate::authority::ClusterBootstrapKey;
    use crate::key::{AdminScope, KeyBuf};
    use crate::records::cluster_bootstrap::ClusterBootstrap;
    use nv_stx_types::generation::CredentialGeneration;
    use nv_stx_types::id::{ClusterId, CommitId, CredentialId, PrincipalId};
    use nv_stx_types::principal::{
        AuthorityScope, CredentialRef, PrincipalContext, PrincipalHome, PrincipalKind,
    };

    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                // (R-CRED, point 4) plus the owner-mint form's namespace rows: 0x05 mirror, 0x08, 0x45
                let want = matches!(op, Get | Put)
                    && ((domain == DomainClass::Administrative && family == 0x2B)
                        || (domain == DomainClass::Namespace
                            && matches!(family, 0x05 | 0x08 | 0x45)));
                assert_eq!(
                    family_admitted(ScopePurpose::ClusterBootstrap, domain, family, op),
                    want,
                    "{domain:?} family {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, 8);

    let principal = PrincipalContext {
        principal: PrincipalId::from_bytes([0x61; 16]).unwrap(),
        kind: PrincipalKind::LocalUser,
        home: PrincipalHome::Tenant(tenant()),
        credential: CredentialRef {
            id: CredentialId::from_bytes([7; 16]).unwrap(),
            generation: CredentialGeneration::new(1).unwrap(),
        },
        authority: AuthorityScope::Cluster(ClusterId::from_bytes([18; 16]).unwrap()),
    };
    let s = MetadataScope::for_test_cluster_bootstrap(
        principal,
        deadline(),
        CommitId::from_bytes([0xC1; 16]).unwrap(),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let latch = ClusterBootstrapKey.encode(&s).unwrap();
    assert_eq!(latch, vec![0x01, 0x20, 0x00, 0x2B]);
    let row = ClusterBootstrap {
        statement_digest: vec![0xD5; 32],
        tenant_id: vec![0x0A; 16],
        namespace_id: vec![0x0B; 16],
        commit_id: vec![0xC1; 16],
        ..ClusterBootstrap::default()
    };
    g.get::<ClusterBootstrap>(&latch).unwrap();
    g.put(&latch, &row, Some(None)).unwrap();
    scope_violation(g.delete::<ClusterBootstrap>(&latch), "a latch delete");
    scope_violation(g.scan(0x2B), "a scan");
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(g.unchecked(), "an unchecked op");
    let tenant_form = KeyBuf::administrative(AdminScope::Tenant([1; 16]), 0x2B)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(
        g.get::<ClusterBootstrap>(&tenant_form),
        "the latch family under a tenant header",
    );
    scope_violation(refuse_grant_scope(&s), "a restricted purpose");
}

/// DENY (k): the typed range read (`GuardedTxn::scan`) asks the gate by the record's own family, as the named range
/// reads do: under either grant purpose ObjectHead 0x10, ObjectVersion 0x11 and Job 0x82 (point reads only) are
/// `MD_SCOPE_VIOLATION`, and PluginBinding 0x80 under OutboxScan. PRESERVE: OutboxEvent 0x70 under both, JobQueueIndex
/// 0x83 and PluginBinding 0x80 (WP-D1-07 task 3 part 2) under FeedDelivery only, and every family under an ungated
/// purpose.
#[test]
fn s625f_k_the_typed_scan_is_gated_by_its_records_family() {
    use crate::records::plugin_binding::PluginBinding;
    for purpose in [ScopePurpose::OutboxScan, ScopePurpose::FeedDelivery] {
        let g = ScopeGate::new(&scope(purpose, 2)).unwrap();
        scope_violation(g.scan_of::<ObjectHead>(), "0x10 scan");
        scope_violation(g.scan_of::<ObjectVersion>(), "0x11 scan");
        scope_violation(g.scan_of::<Job>(), "0x82 scan");
        g.scan_of::<OutboxEvent>().unwrap();
    }
    let feed = ScopeGate::new(&scope(ScopePurpose::FeedDelivery, 2)).unwrap();
    feed.scan_of::<JobQueueEntry>().unwrap();
    feed.scan_of::<PluginBinding>().unwrap();
    let outbox = ScopeGate::new(&scope(ScopePurpose::OutboxScan, 2)).unwrap();
    scope_violation(
        outbox.scan_of::<JobQueueEntry>(),
        "0x83 scan under OutboxScan",
    );
    scope_violation(
        outbox.scan_of::<PluginBinding>(),
        "0x80 scan under OutboxScan",
    );
    let io = ScopeGate::new(&scope(ScopePurpose::ObjectIo, 2)).unwrap();
    io.scan_of::<ObjectHead>().unwrap();
    io.scan_of::<PluginBinding>().unwrap();
}
