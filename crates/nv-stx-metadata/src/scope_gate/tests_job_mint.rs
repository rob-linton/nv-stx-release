//! S3.9 slice 5b B2 (nv-stx5's SEAM-03 rulings of 18 and 19 November 2026, purpose 45): the `JobRequestedMint` scope.
//! Its family table is checked against a hand-written list (family codes as literals, never the gate's own table). ALLOW:
//! the pinned point reads (the event's 0x70, its Job 0x82, the named 0x44, the requester's 0x04, its tenant's 0x01, its
//! session's 0x28, the event's one dedupe marker 0x0B) and the audit write (an `audit.required` event inserted in
//! partition 0, the head by compare-and-set, the marker inserted). DENY: another namespace's 0x44 read by its correct
//! grant ID, another principal's 0x04, another tenant's 0x01, another session, job, grant, event or marker; any put of
//! 0x80, 0x44, 0x04, 0x01, 0x28 or 0x82; an overwrite of the marker; another class or partition; any scan or delete; the
//! purpose from any page scope that is not a feed page's.

use super::*;
use crate::authority::{
    ClusterSessionKey, DestinationGrantKey, IdempotencyRecordKey, JobMintPins, JobMintRecorded,
    PluginBindingKey, PrincipalKey, TenantRecordKey, job_mint_marker_key, job_mint_operation,
    job_mint_recorded,
};
use crate::records::cluster_session::{ClusterSessionRecord, PrincipalRecord};
use crate::records::destination_grant::DestinationGrant;
use crate::records::idempotency::IdempotencyRecord;
use crate::records::outbox::event_type;
use crate::records::plugin_binding::PluginBinding;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{BindingId, CommitId, CredentialId, DestinationGrantId, PrincipalId};

/// JobRequestedMint, namespace domain: OutboxEvent 0x70 get (its one event) and put (the audit insert),
/// OutboxPartitionHead 0x71 get and put (compare-and-set), Job 0x82 and DestinationGrant 0x44 get, Idempotency 0x0B get
/// and put (the marker, insert-if-absent). No scan, no delete, nothing else.
const JOB_MINT_ALLOWS: &[(u8, FamilyOp)] = &[
    (0x0B, Get),
    (0x0B, Put),
    (0x44, Get),
    (0x70, Get),
    (0x70, Put),
    (0x71, Get),
    (0x71, Put),
    (0x82, Get),
];
/// JobRequestedMint, administrative domain: TenantRecord 0x01, Principal 0x04 and Session 0x28 point gets only.
const JOB_MINT_ADMIN_ALLOWS: &[(u8, FamilyOp)] = &[(0x01, Get), (0x04, Get), (0x28, Get)];

fn requester() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn pins() -> JobMintPins {
    JobMintPins {
        event: OutboxEventKey {
            partition: 0,
            commit_order: 9,
            event: OutboxEventId::from_bytes([0xE9; 16]).unwrap(),
        },
        job: job_id(),
        principal: requester(),
        session: CredentialId::from_bytes([0x5E; 16]).unwrap(),
        grant: DestinationGrantId::from_bytes([0x44; 16]).unwrap(),
    }
}
fn mint_scope_of(n: u8, p: JobMintPins) -> MetadataScope {
    MetadataScope::for_job_requested_mint(
        &scope(ScopePurpose::FeedDelivery, n),
        p,
        CommitId::from_bytes([0x78; 16]).unwrap(),
    )
    .unwrap()
}
fn mint_scope(n: u8) -> MetadataScope {
    mint_scope_of(n, pins())
}
fn event_of(class: EventClass) -> OutboxEvent {
    OutboxEvent {
        id: vec![0xE1; 16],
        r#type: event_type(class),
        time_ns: 1,
        partition: 0,
        commit_order: 10,
        commit_id: vec![0x78; 16],
        policy_generation: 1,
        ..OutboxEvent::default()
    }
}
/// `r` is refused: by the key codec (the scope names no such key) or by the gate, both `MD_SCOPE_VIOLATION`.
fn refused<T: core::fmt::Debug>(r: Result<T, MdError>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}");
}

/// The family table of purpose 45, every family code in each of the five domains and each op, against the lists.
#[test]
fn s39b2_job_mint_family_table_matches_the_hand_written_lists() {
    let mut allowed = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = match domain {
                    DomainClass::Namespace => JOB_MINT_ALLOWS.contains(&(family, op)),
                    DomainClass::Administrative => JOB_MINT_ADMIN_ALLOWS.contains(&(family, op)),
                    _ => false,
                };
                assert_eq!(
                    family_admitted(ScopePurpose::JobRequestedMint, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                allowed += usize::from(want);
            }
        }
    }
    assert_eq!(allowed, JOB_MINT_ALLOWS.len() + JOB_MINT_ADMIN_ALLOWS.len());
    assert!(restricts(ScopePurpose::JobRequestedMint));
}

/// ALLOW: every pinned read and the audit write; the commit is self-marked (no standalone marker row).
#[test]
fn s39b2_allow_the_pinned_reads_and_the_audit_write() {
    let s = mint_scope(2);
    let p = pins();
    let mut g = ScopeGate::new(&s).unwrap();
    let tenant_key = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    let principal_key = PrincipalKey {
        home: Some(tenant()),
        principal: requester(),
    }
    .encode(&s)
    .unwrap();
    let session_key = ClusterSessionKey {
        session_id: p.session,
    }
    .encode(&s)
    .unwrap();
    let marker = job_mint_marker_key(&p).encode(&s).unwrap();
    g.get::<OutboxEvent>(&p.event.encode(&s).unwrap()).unwrap();
    g.get::<Job>(&JobKey { job: p.job }.encode(&s).unwrap())
        .unwrap();
    g.get::<DestinationGrant>(&DestinationGrantKey { grant: p.grant }.encode(&s).unwrap())
        .unwrap();
    g.get::<TenantRecord>(&tenant_key).unwrap();
    g.get::<PrincipalRecord>(&principal_key).unwrap();
    g.get::<ClusterSessionRecord>(&session_key).unwrap();
    g.get::<IdempotencyRecord>(&marker).unwrap();
    let head = OutboxPartitionHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<OutboxPartitionHead>(&head).unwrap();
    let audit_key = OutboxEventKey {
        partition: 0,
        commit_order: 10,
        event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    g.put::<OutboxEvent>(&audit_key, &event_of(EventClass::AuditRequired), Some(None))
        .unwrap();
    g.put::<OutboxPartitionHead>(&head, &OutboxPartitionHead::default(), Some(Some(3)))
        .unwrap();
    g.put::<IdempotencyRecord>(&marker, &IdempotencyRecord::default(), Some(None))
        .unwrap();
    scope_violation(g.marker(&standalone()), "a standalone marker");
}

/// DENY: another namespace's DestinationGrant read by its correct grant ID (and another grant of its own namespace),
/// another principal's or home's 0x04, another tenant's 0x01, another session, job, event or marker.
#[test]
fn s39b2_deny_rows_of_another_namespace_principal_tenant_or_key() {
    let s = mint_scope(2);
    let p = pins();
    let g = ScopeGate::new(&s).unwrap();
    // nv-stx5's ruling (2): the grant row of another namespace, by its own correct ID (its key built under that
    // namespace's scope), never reaches the store; neither does another grant of this namespace
    let other_ns = mint_scope(3);
    let foreign_grant = DestinationGrantKey { grant: p.grant }
        .encode(&other_ns)
        .unwrap();
    scope_violation(
        g.get::<DestinationGrant>(&foreign_grant),
        "another namespace's 0x44 by its correct grant_id",
    );
    let other_grant = DestinationGrantKey {
        grant: DestinationGrantId::from_bytes([0x45; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<DestinationGrant>(&other_grant), "another 0x44");
    // another principal, the requester at another home, another tenant's 0x01
    refused(
        PrincipalKey {
            home: Some(tenant()),
            principal: PrincipalId::from_bytes([0x5B; 16]).unwrap(),
        }
        .encode(&s),
        "another principal's 0x04",
    );
    refused(
        PrincipalKey {
            home: None,
            principal: requester(),
        }
        .encode(&s),
        "the requester's system-home 0x04",
    );
    refused(
        TenantRecordKey {
            tenant: TenantId::from_bytes([2; 16]).unwrap(),
        }
        .encode(&s),
        "another tenant's 0x01",
    );
    // the other namespace's own 0x04 and 0x01 (the same tenant) are the same rows; another tenant's scope names its own
    let other_tenant = MetadataScope::for_job_requested_mint(
        &MetadataScope::for_grant_test(
            TenantId::from_bytes([2; 16]).unwrap(),
            ns(2),
            ScopePurpose::FeedDelivery,
            Some(OWN),
            deadline(),
        ),
        p,
        CommitId::from_bytes([0x78; 16]).unwrap(),
    )
    .unwrap();
    let foreign_principal = PrincipalKey {
        home: Some(TenantId::from_bytes([2; 16]).unwrap()),
        principal: requester(),
    }
    .encode(&other_tenant)
    .unwrap();
    scope_violation(
        g.get::<PrincipalRecord>(&foreign_principal),
        "another tenant's 0x04",
    );
    let foreign_tenant = TenantRecordKey {
        tenant: TenantId::from_bytes([2; 16]).unwrap(),
    }
    .encode(&other_tenant)
    .unwrap();
    scope_violation(
        g.get::<TenantRecord>(&foreign_tenant),
        "another tenant's 0x01",
    );
    // nv-stx5's ruling 1 of 19 November 2026: another session (a forged binding naming another principal's session)
    refused(
        ClusterSessionKey {
            session_id: CredentialId::from_bytes([0x5F; 16]).unwrap(),
        }
        .encode(&s),
        "another session",
    );
    let forged = mint_scope_of(
        2,
        JobMintPins {
            session: CredentialId::from_bytes([0x5F; 16]).unwrap(),
            ..p
        },
    );
    let forged_session = ClusterSessionKey {
        session_id: CredentialId::from_bytes([0x5F; 16]).unwrap(),
    }
    .encode(&forged)
    .unwrap();
    scope_violation(
        g.get::<ClusterSessionRecord>(&forged_session),
        "a session another scope pinned",
    );
    let other_job = JobKey {
        job: JobId::from_bytes([8; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<Job>(&other_job), "another job");
    let other_event = OutboxEventKey {
        commit_order: 8,
        ..p.event
    }
    .encode(&s)
    .unwrap();
    scope_violation(g.get::<OutboxEvent>(&other_event), "another event");
    let other_marker = IdempotencyRecordKey {
        actor_id: [0xE8; 16],
        ..job_mint_marker_key(&p)
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<IdempotencyRecord>(&other_marker),
        "another event's marker",
    );
    // the same pinned keys under another namespace's scope are other rows
    let job_elsewhere = JobKey { job: p.job }.encode(&other_ns).unwrap();
    scope_violation(g.get::<Job>(&job_elsewhere), "the job in another namespace");
}

/// DENY: any put of the families it reads (PluginBinding 0x80, DestinationGrant 0x44, Principal 0x04, TenantRecord
/// 0x01, Session 0x28, Job 0x82); an overwrite or plain put of the marker; a `job.requested` or other class; an event
/// outside partition 0; any scan and any delete.
#[test]
fn s39b2_deny_every_other_write_any_scan_and_any_delete() {
    let s = mint_scope(2);
    let p = pins();
    let mut g = ScopeGate::new(&s).unwrap();
    let bucket = BucketId::from_bytes([0xB0; 16]).unwrap();
    let binding = PluginBindingKey::binding(bucket, BindingId::from_bytes([0xBB; 16]).unwrap(), 1)
        .unwrap()
        .encode(&s)
        .unwrap();
    scope_violation(
        g.put::<PluginBinding>(&binding, &PluginBinding::default(), Some(None)),
        "a put of 0x80",
    );
    let grant = DestinationGrantKey { grant: p.grant }.encode(&s).unwrap();
    for expected in [None, Some(None), Some(Some(1))] {
        scope_violation(
            g.put::<DestinationGrant>(&grant, &DestinationGrant::default(), expected),
            "a put of 0x44",
        );
    }
    let principal = PrincipalKey {
        home: Some(tenant()),
        principal: requester(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put::<PrincipalRecord>(&principal, &PrincipalRecord::default(), Some(Some(1))),
        "a put of 0x04",
    );
    let tenant_key = TenantRecordKey { tenant: tenant() }.encode(&s).unwrap();
    scope_violation(
        g.put::<TenantRecord>(&tenant_key, &TenantRecord::default(), Some(Some(1))),
        "a put of 0x01",
    );
    let session = ClusterSessionKey {
        session_id: p.session,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.put::<ClusterSessionRecord>(&session, &ClusterSessionRecord::default(), Some(Some(1))),
        "a put of 0x28",
    );
    let job = JobKey { job: p.job }.encode(&s).unwrap();
    scope_violation(
        g.put::<Job>(&job, &Job::default(), Some(Some(1))),
        "a put of 0x82",
    );
    let marker = job_mint_marker_key(&p).encode(&s).unwrap();
    for expected in [None, Some(Some(1))] {
        scope_violation(
            g.put::<IdempotencyRecord>(&marker, &IdempotencyRecord::default(), expected),
            "an overwrite of the marker",
        );
    }
    let audit_key = |partition: u16| {
        OutboxEventKey {
            partition,
            commit_order: 10,
            event: OutboxEventId::from_bytes([0xE1; 16]).unwrap(),
        }
        .encode(&s)
        .unwrap()
    };
    for class in [EventClass::JobRequested, EventClass::ObjectCommitted] {
        scope_violation(
            g.put::<OutboxEvent>(&audit_key(0), &event_of(class), Some(None)),
            class.as_str(),
        );
    }
    scope_violation(
        g.put::<OutboxEvent>(
            &audit_key(3),
            &event_of(EventClass::AuditRequired),
            Some(None),
        ),
        "an audit row outside partition 0",
    );
    scope_violation(
        g.put::<OutboxEvent>(&audit_key(0), &event_of(EventClass::AuditRequired), None),
        "a plain put of an event",
    );
    // no range read of any family, no delete of any
    for family in [0x0B, 0x44, 0x70, 0x71, 0x80, 0x82, 0x83] {
        scope_violation(g.scan(family), "a scan");
    }
    scope_violation(g.scan_of::<OutboxEvent>(), "an outbox scan");
    scope_violation(g.delete::<IdempotencyRecord>(&marker), "a marker delete");
    scope_violation(g.delete::<Job>(&job), "a job delete");
    scope_violation(
        g.delete::<OutboxEvent>(&p.event.encode(&s).unwrap()),
        "an event delete",
    );
    scope_violation(g.unchecked(), "an unchecked operation");
}

/// DENY: purpose 45 from any page scope that is not a feed page (every other purpose, restricted or not), and from a
/// feed page with an event outside partition 0. ALLOW: the FeedDelivery page and the maintenance (GcPlanning) page.
#[test]
fn s39b2_deny_the_purpose_from_a_non_feed_constructor() {
    let commit = CommitId::from_bytes([0x78; 16]).unwrap();
    let mut denied = 0usize;
    for p in EVERY_PURPOSE {
        let page = scope(p, 2);
        let got = MetadataScope::for_job_requested_mint(&page, pins(), commit);
        if matches!(p, ScopePurpose::FeedDelivery | ScopePurpose::GcPlanning) {
            let s = got.unwrap_or_else(|e| panic!("ALLOW {p:?}: {e:?}"));
            assert_eq!(s.purpose(), ScopePurpose::JobRequestedMint);
            assert_eq!(s.job_mint(), Some(&pins()));
            assert_eq!(s.self_marked_commit(), Some(&commit));
        } else {
            refused(got, &format!("{p:?} page"));
            denied += 1;
        }
    }
    assert_eq!(denied, EVERY_PURPOSE.len() - 2);
    let off_partition = JobMintPins {
        event: OutboxEventKey {
            partition: 1,
            ..pins().event
        },
        ..pins()
    };
    refused(
        MetadataScope::for_job_requested_mint(
            &scope(ScopePurpose::FeedDelivery, 2),
            off_partition,
            commit,
        ),
        "an event outside partition 0",
    );
    // a scope of purpose 45 built any other way has no pins and opens no gate
    refused(
        ScopeGate::new(&MetadataScope::for_grant_test(
            tenant(),
            ns(2),
            ScopePurpose::JobRequestedMint,
            None,
            deadline(),
        )),
        "purpose 45 without its pins",
    );
    // a mint scope is not a feed page either: purpose 45 never builds from itself
    refused(
        MetadataScope::for_job_requested_mint(
            &scope(ScopePurpose::JobRequestedMint, 2),
            pins(),
            commit,
        ),
        "a mint scope as the page",
    );
}

/// nv-stx5's ruling 2 of 19 November 2026: one marker per event (never per outcome), recording the outcome.
#[test]
fn s39b2_the_marker_is_keyed_by_the_event_alone_and_records_the_outcome() {
    let p = pins();
    let k = job_mint_marker_key(&p);
    assert_eq!(k.actor_id, [0xE9; 16]);
    // independent oracle: the hex of "jobmint1"
    assert_eq!(k.idem_key, "6a6f626d696e7431");
    assert_eq!(
        job_mint_marker_key(&JobMintPins {
            job: JobId::from_bytes([8; 16]).unwrap(),
            ..p
        }),
        k
    );
    for outcome in [JobMintRecorded::Minted, JobMintRecorded::Refused(7)] {
        assert_eq!(
            job_mint_recorded(&job_mint_operation(outcome)),
            Some(outcome)
        );
    }
    assert_eq!(
        job_mint_operation(JobMintRecorded::Refused(8)),
        "ext.job.requested_mint.refused.8"
    );
    for bad in [
        "ext.job.requested_mint.refused.0",
        "ext.job.requested_mint.refused.x",
        "ext.job.requested_mint",
        "namespaces.jobs.create",
    ] {
        assert_eq!(job_mint_recorded(bad), None, "{bad}");
    }
}
