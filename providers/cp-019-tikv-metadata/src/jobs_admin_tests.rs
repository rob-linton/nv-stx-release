//! S3.9 slice 5: `write_job_request` over the in-memory double, with the profile tests' fixtures (this module is their
//! child). ALLOW: one request commits exactly one idempotency record, one T1 audit row and one `job.requested` event
//! (partition 0, the request's own commit), and answers the job whose ID is the request's CommitId. A replay under the
//! same key and digest answers the same job and writes nothing (no second audit row). DENY, nothing written: the same
//! key with another digest; drafts of another class, partition or commit; a scope of another purpose or actor.

use super::*;
use crate::jobs_admin::{
    CapabilityRows, JobCapability, JobRequestDrafts, JobRequested, write_job_request,
};
use nv_stx_types::id::{BucketId, JobId};

fn job_scope(ns: u8) -> MetadataScope {
    MetadataScope::for_test_job_request_admin(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x77),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    )
}

fn job_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "namespaces.jobs.create".into(),
        ..idem(fp, d)
    }
}

fn draft(id: u8, class: EventClass, partition: u16, commit_byte: u8) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([id; 16]).unwrap(),
        class,
        partition,
        time_ns: 1,
        commit_id: Some(commit(commit_byte)),
        policy_generation: 1,
        trace_id: None,
        data: vec![id],
    }
}

fn drafts() -> Result<JobRequestDrafts, MdError> {
    Ok(JobRequestDrafts {
        audit: draft(0xE1, EventClass::AuditRequired, 0, 0x77),
        audit_event_id: [0xAE; 16],
        requested: draft(0xE2, EventClass::JobRequested, 0, 0x77),
    })
}

fn bucket() -> BucketId {
    BucketId::from_bytes([0xB0; 16]).unwrap()
}

/// A capability check that admits, having seen no binding head and no grant (none named).
fn capable() -> JobCapability<impl FnOnce(&CapabilityRows) -> bool + Send> {
    JobCapability {
        bucket: bucket(),
        grant: None,
        covers: |r: &CapabilityRows| r.bindings.is_none() && r.grant.is_none(),
    }
}

fn write(mem: &Mem, s: &MetadataScope, i: &ProfileIdempotency) -> Result<JobRequested, MdError> {
    block_on(write_job_request(mem, s, i, capable(), drafts))
}

#[test]
fn s39_5_allow_one_request_writes_its_record_audit_row_and_event_and_a_replay_writes_nothing() {
    // the actor is the tenant's Active root: it passes the action check (5b review HIGH)
    let mem = owned();
    let s = job_scope(A);
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let w = write(&mem, &s, &job_idem(fp, 0xD1)).unwrap();
    assert_eq!(w.job, JobId::from_bytes([0x77; 16]).unwrap());
    assert!(!w.replayed);
    assert_eq!(w.audit.1, [0xAE; 16]);
    // exactly: two events in partition 0 (audit first), their head, one idempotency record; no Job row
    assert_eq!(rows_of(&mem, 0x70), 2);
    assert_eq!(rows_of(&mem, 0x71), 1);
    assert_eq!(rows_of(&mem, 0x0B), 1);
    // (the store also holds the owner check's two seeded rows, the tenant's 0x01 and the actor's 0x04)
    assert_eq!(
        mem.snapshot().len(),
        4 + 2,
        "nothing else: no Job row (option (a))"
    );
    let ev = mem
        .get::<OutboxEvent>(
            &s,
            &OutboxEventKey {
                partition: 0,
                commit_order: 2,
                event: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        ev.r#type,
        nv_stx_metadata::records::outbox::event_type(EventClass::JobRequested)
    );
    assert_eq!(ev.commit_id, vec![0x77; 16]);
    let rec = mem
        .get::<IdempotencyRecord>(
            &s,
            &IdempotencyRecordKey {
                actor_id: [0x5A; 16],
                idem_key: nv_stx_metadata::records::idempotency::idem_key_of(&fp.to_be_bytes()),
            },
        )
        .unwrap()
        .record;
    assert_eq!(
        (
            rec.status,
            rec.resource_id.clone(),
            rec.audit_event_id.clone()
        ),
        (201, vec![0x77; 16], vec![0xAE; 16])
    );
    assert_eq!((rec.audit_partition, rec.audit_commit_order), (0, 1));
    // REPLAY: the same key and digest answers the same job and its audit row, and writes nothing
    let before = mem.snapshot();
    let never = JobCapability {
        bucket: bucket(),
        grant: None,
        covers: |_: &CapabilityRows| -> bool { panic!("a replay is never re-judged") },
    };
    let again = block_on(write_job_request(
        &mem,
        &s,
        &job_idem(fp, 0xD1),
        never,
        || panic!("a replay never builds drafts"),
    ))
    .unwrap();
    assert_eq!(
        (again.job, again.audit, again.replayed),
        (w.job, w.audit, true)
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s39_5_deny_a_reused_key_or_drafts_outside_the_shape_write_nothing() {
    let mem = owned();
    let s = job_scope(A);
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    write(&mem, &s, &job_idem(fp, 0xD1)).unwrap();
    let before = mem.snapshot();
    // the same key with another digest
    let e = write(&mem, &s, &job_idem(fp, 0xD2)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::err::ERR_IDEMPOTENCY_KEY_REUSED);
    // drafts of another class, another partition, another commit (the source version's), each under a fresh key
    for bad in [
        JobRequestDrafts {
            audit: draft(0xE1, EventClass::AuditRequired, 0, 0x77),
            audit_event_id: [0xAE; 16],
            requested: draft(0xE2, EventClass::ObjectCommitted, 0, 0x77),
        },
        JobRequestDrafts {
            audit: draft(0xE1, EventClass::AuditRequired, 0, 0x77),
            audit_event_id: [0xAE; 16],
            requested: draft(0xE2, EventClass::JobRequested, 3, 0x77),
        },
        JobRequestDrafts {
            audit: draft(0xE1, EventClass::AuditRequired, 0, 0x77),
            audit_event_id: [0xAE; 16],
            requested: draft(0xE2, EventClass::JobRequested, 0, 0x31),
        },
    ] {
        let fresh = NEXT_FP.fetch_add(1, Ordering::SeqCst);
        let e = block_on(write_job_request(
            &mem,
            &s,
            &job_idem(fresh, 0xD1),
            capable(),
            || Ok(bad),
        ))
        .unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::md::MD_VALUE_MALFORMED);
    }
    // a scope of another purpose (the profile grant's) or of another actor
    let fresh = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let e = write(&mem, &grant_scope(A), &job_idem(fresh, 0xD1)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION);
    let other = ProfileIdempotency {
        actor: PrincipalId::from_bytes(OTHER).unwrap(),
        ..job_idem(fresh, 0xD1)
    };
    let e = write(&mem, &s, &other).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::md::MD_SCOPE_VIOLATION);
    assert_eq!(mem.snapshot(), before);
}

/// The route's 403: a new request whose capability check refuses is `EXT_CAPABILITY_DENIED` and writes nothing (no
/// record, no audit row, no event); drafts are never built. The check sees the named grant's row as read in the
/// transaction (absent here: `None`).
#[test]
fn s39_5_deny_no_covering_binding_is_capability_denied_and_writes_nothing() {
    let mem = owned();
    let s = job_scope(A);
    let before = mem.snapshot();
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let refused = JobCapability {
        bucket: bucket(),
        grant: Some(nv_stx_types::id::DestinationGrantId::from_bytes([0xD8; 16]).unwrap()),
        covers: |r: &CapabilityRows| {
            assert!(r.bindings.is_none() && r.grant.is_none());
            false
        },
    };
    let e = block_on(write_job_request(
        &mem,
        &s,
        &job_idem(fp, 0xD1),
        refused,
        || panic!("a refused request never builds drafts"),
    ))
    .unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::ext::EXT_CAPABILITY_DENIED);
    assert_eq!(mem.snapshot(), before);
}

/// 5b review HIGH (nv-stx7's SEAM-14 ruling of 19 November 2026): the route's own action, `mgmt:namespaces.jobs.create`,
/// is decided first in the write's transaction, on role bindings read locked. DENY (`AUZ_DENIED`, nothing written: no
/// idempotency record, no audit row, no `job.requested` event; the capability check and the drafts are never reached):
/// an Active member who holds no binding (a source reader only), a member whose namespace.admin is on another namespace
/// (by its scope, or stored there), a member holding namespace.key-admin. ALLOW: a member holding namespace.admin on
/// this namespace queues the job; (PRESERVE) the tenant's Active root still does.
#[test]
fn s39_5b_deny_a_caller_without_jobs_create_allow_namespace_admin_and_the_root() {
    use nv_stx_auth::catalogue::{ROLE_NAMESPACE_ADMIN, ROLE_NAMESPACE_KEY_ADMIN};
    use nv_stx_metadata::records::role_binding::binding_subject::Subject;
    let me = || Subject::PrincipalId(actor().as_bytes().to_vec());
    let s = job_scope(A);
    let deny = |mem: &Mem, case: &str| {
        let before = mem.snapshot();
        let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
        let never = JobCapability {
            bucket: bucket(),
            grant: None,
            covers: |_: &CapabilityRows| -> bool {
                panic!("a denied request never reaches the capability check")
            },
        };
        let e = block_on(write_job_request(
            mem,
            &s,
            &job_idem(fp, 0xD1),
            never,
            || panic!("a denied request never builds drafts"),
        ))
        .unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::auz::AUZ_DENIED, "{case}");
        assert_eq!(mem.snapshot(), before, "{case}: nothing written");
    };
    deny(&member(), "a member with no binding");
    for (stored_in, b, case) in [
        (
            A,
            binding(0xB1, me(), ROLE_NAMESPACE_ADMIN, B),
            "namespace.admin scoped to another namespace",
        ),
        (
            B,
            binding(0xB1, me(), ROLE_NAMESPACE_ADMIN, B),
            "namespace.admin stored in another namespace",
        ),
        (
            A,
            binding(0xB1, me(), ROLE_NAMESPACE_KEY_ADMIN, A),
            "namespace.key-admin",
        ),
    ] {
        let mem = member();
        plant_binding(&mem, stored_in, &b);
        deny(&mem, case);
    }

    // ALLOW: the member holding namespace.admin on this namespace
    let mem = member();
    plant_binding(&mem, A, &binding(0xB1, me(), ROLE_NAMESPACE_ADMIN, A));
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let w = write(&mem, &s, &job_idem(fp, 0xD1)).unwrap();
    assert!(!w.replayed);
    assert_eq!(rows_of(&mem, 0x70), 2);
    assert_eq!(rows_of(&mem, 0x0B), 1);

    // ALLOW (PRESERVE): the tenant's Active root, with no binding at all
    let mem = owned();
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    assert!(!write(&mem, &s, &job_idem(fp, 0xD1)).unwrap().replayed);
}
