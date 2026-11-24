//! S3.9 slice 5b B2: `mint_job_requested` over the in-memory double, with the profile tests' fixtures (this module is
//! their child). ALLOW: a matching mint reads every pinned row (the session, principal, tenant and grant locked) and
//! commits exactly one T1 audit row and one marker recording `minted`; a refused mint commits exactly one audit row and
//! one marker recording the refusal. A retry after a refusal answers the recorded refusal and writes nothing, even
//! after the principal is reactivated (nv-stx5's ruling 2 of 19 November 2026); a retry after a mint writes nothing and
//! re-decides on fresh rows. DENY, nothing written: a scope of another purpose, an audit draft of another class,
//! partition or commit, a refusal code of 0.

use std::sync::atomic::AtomicBool;

use super::*;
use crate::job_mint::{JobMintRows, JobMintWrite, mint_job_requested};
use crate::jobs_admin::{CapabilityRows, JobCapability, JobRequestDrafts, write_job_request};
use nv_stx_metadata::authority::{
    ClusterSessionKey, DestinationGrantKey, JobKey, JobMintPins, JobMintRecorded,
};
use nv_stx_metadata::records::cluster_session::{ClusterSessionRecord, STATE_ACTIVE};
use nv_stx_metadata::records::destination_grant::{
    ACTION_DERIVED_CREATE, DestinationGrant, GrantState,
};
use nv_stx_metadata::records::job::{JOB_KIND_HOOK_DELIVERY, Job, JobState};
use nv_stx_types::id::{BucketId, CredentialId, DestinationGrantId, JobId};

const SESSION: [u8; 16] = [0x5E; 16];
const GRANT: [u8; 16] = [0x44; 16];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn tenant_id() -> TenantId {
    TenantId::from_bytes(TENANT).unwrap()
}
fn ns_id() -> NamespaceId {
    NamespaceId::from_bytes([A; 16]).unwrap()
}
fn job() -> JobId {
    JobId::from_bytes([0x77; 16]).unwrap()
}
/// The pins of the request [`seeded`] writes: its `job.requested` event is the second of partition 0.
fn pins() -> JobMintPins {
    JobMintPins {
        event: OutboxEventKey {
            partition: 0,
            commit_order: 2,
            event: OutboxEventId::from_bytes([0xE2; 16]).unwrap(),
        },
        job: job(),
        principal: actor(),
        session: CredentialId::from_bytes(SESSION).unwrap(),
        grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
    }
}
fn mint_scope() -> MetadataScope {
    let page = MetadataScope::for_grant_test(
        tenant_id(),
        ns_id(),
        ScopePurpose::FeedDelivery,
        Some("dev-gate/job.requested"),
        deadline(),
    );
    MetadataScope::for_job_requested_mint(&page, pins(), commit(0x78)).unwrap()
}

/// Stores namespace-`A` `record` at `key` as CP-019 stores a namespace row, read back through its own decoder.
fn plant_ns<R: Record>(mem: &Mem, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: TENANT,
        owner_namespace: [A; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}

fn session_row(mem: &Mem, state: u32, generation: u64) {
    let key = ClusterSessionKey {
        session_id: CredentialId::from_bytes(SESSION).unwrap(),
    }
    .encode(&MetadataScope::for_test_cluster_session_read(deadline()))
    .unwrap();
    let t0 = 1_800_000_000_000;
    let record = ClusterSessionRecord {
        session_id: SESSION.to_vec(),
        principal_id: actor().as_bytes().to_vec(),
        home_tenant_id: TENANT.to_vec(),
        cluster_id: vec![0xC1; 16],
        realm_id: vec![0x71; 16],
        provider_instance_id: vec![],
        provider_generation: 0,
        aal: 2,
        factors: 3,
        auth_time_ms: t0,
        principal_state_generation: generation,
        access_hash: vec![0xA5; 32],
        access_expires_at_ms: t0 + 15 * 60_000,
        refresh_hash: vec![0xB6; 32],
        refresh_seq: 0,
        prior_refresh: vec![],
        idle_expires_at_ms: t0 + 60 * 60_000,
        absolute_expires_at_ms: t0 + 12 * 3_600_000,
        state,
        revoke_reason: 0,
        restriction: 0,
        mapped_groups: vec![],
        commit_id: Vec::new(),
    };
    plant_admin(mem, key, &record, [0; 16]);
}

/// A store holding one committed request (its audit row and its `job.requested` event in partition 0), its queued Job
/// row, the tenant (root: the actor) and the actor Active at [`GEN`], its session at [`GEN`] and the named grant.
fn seeded() -> Mem {
    let mem = owned();
    let s = MetadataScope::for_test_job_request_admin(
        tenant_id(),
        ns_id(),
        commit(0x77),
        deadline(),
        actor(),
    );
    let draft = |id: u8, class: EventClass| OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([id; 16]).unwrap(),
        class,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x77)),
        policy_generation: 1,
        trace_id: None,
        data: vec![id],
    };
    let i = ProfileIdempotency {
        operation: "namespaces.jobs.create".into(),
        ..idem(NEXT_FP.fetch_add(1, Ordering::SeqCst), 0xD1)
    };
    block_on(write_job_request(
        &mem,
        &s,
        &i,
        JobCapability {
            bucket: BucketId::from_bytes([0xB0; 16]).unwrap(),
            grant: None,
            covers: |_: &CapabilityRows| true,
        },
        || {
            Ok(JobRequestDrafts {
                audit: draft(0xE1, EventClass::AuditRequired),
                audit_event_id: [0xAE; 16],
                requested: draft(0xE2, EventClass::JobRequested),
            })
        },
    ))
    .unwrap();
    let m = mint_scope();
    plant_ns(
        &mem,
        JobKey { job: job() }.encode(&m).unwrap(),
        &Job {
            job_id: job().as_bytes().to_vec(),
            kind: JOB_KIND_HOOK_DELIVERY,
            hook: "job.requested".into(),
            state: u32::from(JobState::Queued.code()),
            input_partition: 0,
            input_order: 2,
            input_commit_id: vec![0x77; 16],
            updated_ns: 1,
            ..Job::default()
        },
    );
    plant_ns(
        &mem,
        DestinationGrantKey {
            grant: DestinationGrantId::from_bytes(GRANT).unwrap(),
        }
        .encode(&m)
        .unwrap(),
        &DestinationGrant {
            grant_id: GRANT.to_vec(),
            bucket: vec![0xB0; 16],
            release_digest: vec![0xD7; 32],
            binding_id: Vec::new(),
            binding_generation: 0,
            actions: vec![ACTION_DERIVED_CREATE.to_owned()],
            granted_by: actor().as_bytes().to_vec(),
            created_ms: 1,
            expires_at_ms: 0,
            generation: 1,
            state: u32::from(GrantState::Active.code()),
            revoked_ms: 0,
            source_bucket: Vec::new(),
            grantee: Vec::new(),
        },
    );
    session_row(&mem, STATE_ACTIVE, GEN);
    mem
}

/// The first attempt's audit row of `outcome` (event `0xF1`, the mint scope's commit).
fn write_of(outcome: JobMintRecorded) -> Result<JobMintWrite, MdError> {
    Ok(JobMintWrite {
        audit: OutboxEventDraft {
            event_id: OutboxEventId::from_bytes([0xF1; 16]).unwrap(),
            class: EventClass::AuditRequired,
            partition: 0,
            time_ns: 1,
            commit_id: Some(commit(0x78)),
            policy_generation: 1,
            trace_id: None,
            data: format!("{outcome:?}").into_bytes(),
        },
        audit_event_id: [0xAF; 16],
        binding_digest: [0xBD; 32],
        committed_unix_ms: 1_800_000_000_000,
    })
}

/// A decision that mints while the principal and session are Active at [`GEN`], else refuses 7 or 8.
fn judge(r: &JobMintRows) -> Result<Result<u8, u8>, MdError> {
    let (Some(p), Some(s)) = (&r.principal, &r.session) else {
        return Ok(Err(7));
    };
    if p.state != PRINCIPAL_ACTIVE || s.state != STATE_ACTIVE {
        return Ok(Err(7));
    }
    if p.state_generation != GEN || s.principal_state_generation != GEN {
        return Ok(Err(8));
    }
    Ok(Ok(1))
}

fn counts(mem: &Mem) -> (usize, usize, usize) {
    (rows_of(mem, 0x70), rows_of(mem, 0x71), rows_of(mem, 0x0B))
}

/// ALLOW: every pinned row is read, and one audit row and one marker recording `minted` commit.
#[test]
fn s39b2_allow_a_matching_mint_reads_every_pin_and_commits_one_audit_row_and_marker() {
    let mem = seeded();
    let before = counts(&mem);
    let a = block_on(mint_job_requested(
        &mem,
        &mint_scope(),
        |r: &JobMintRows| {
            assert!(r.event.is_some() && r.job.is_some(), "event and job");
            assert!(r.principal.is_some() && r.tenant.is_some(), "0x04 and 0x01");
            assert!(r.session.is_some() && r.grant.is_some(), "0x28 and 0x44");
            judge(r)
        },
        write_of,
    ))
    .unwrap();
    assert_eq!(a.outcome, JobMintRecorded::Minted);
    assert_eq!(a.value, Some(1));
    assert_eq!(
        a.audit.map(|(at, id)| (at.commit_order, id)),
        Some((3, [0xAF; 16]))
    );
    assert_eq!(counts(&mem), (before.0 + 1, before.1, before.2 + 1));
}

/// A refused attempt commits one audit row and one marker; a retry after the principal is reactivated answers the
/// recorded refusal, never decides again, and writes nothing (nv-stx5's ruling 2).
#[test]
fn s39b2_a_refusal_is_recorded_once_and_a_retry_after_reactivation_writes_nothing() {
    let mem = seeded();
    actor_row(&mem, Some(TENANT), PRINCIPAL_SUSPENDED, GEN);
    let before = counts(&mem);
    let a = block_on(mint_job_requested(&mem, &mint_scope(), judge, write_of)).unwrap();
    assert_eq!(a.outcome, JobMintRecorded::Refused(7));
    assert!(a.value.is_none() && a.audit.is_some());
    let refused = counts(&mem);
    assert_eq!(refused, (before.0 + 1, before.1, before.2 + 1));
    // reactivated: the rows would mint now, but the recorded refusal stands and nothing is decided or written
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    let decided = AtomicBool::new(false);
    let again = block_on(mint_job_requested(
        &mem,
        &mint_scope(),
        |r: &JobMintRows| {
            decided.store(true, Ordering::SeqCst);
            judge(r)
        },
        |_| panic!("a retry writes nothing"),
    ))
    .unwrap();
    assert_eq!(again.outcome, JobMintRecorded::Refused(7));
    assert!(again.audit.is_none() && again.value.is_none());
    assert!(!decided.load(Ordering::SeqCst));
    assert_eq!(counts(&mem), refused);
}

/// A retried mint writes nothing (no second audit row) and re-decides on fresh rows: the credential changed since is
/// no context, still no write.
#[test]
fn s39b2_a_retried_mint_never_double_audits_and_redecides_on_fresh_rows() {
    let mem = seeded();
    block_on(mint_job_requested(&mem, &mint_scope(), judge, write_of)).unwrap();
    let minted = counts(&mem);
    let again = block_on(mint_job_requested(&mem, &mint_scope(), judge, |_| {
        panic!("a retry writes nothing")
    }))
    .unwrap();
    assert_eq!(again.outcome, JobMintRecorded::Minted);
    assert_eq!(again.value, Some(1));
    assert!(again.audit.is_none());
    session_row(&mem, STATE_ACTIVE, GEN + 1);
    let changed = block_on(mint_job_requested(&mem, &mint_scope(), judge, |_| {
        panic!("a retry writes nothing")
    }))
    .unwrap();
    assert_eq!(changed.outcome, JobMintRecorded::Minted);
    assert!(changed.value.is_none() && changed.audit.is_none());
    assert_eq!(counts(&mem), minted);
}

/// DENY, nothing written: a scope of another purpose; an audit draft of another class, partition or commit; a refusal
/// code of 0.
#[test]
fn s39b2_deny_another_scope_a_foreign_draft_and_code_zero() {
    let mem = seeded();
    let before = counts(&mem);
    let other = MetadataScope::for_test_job_request_admin(
        tenant_id(),
        ns_id(),
        commit(0x78),
        deadline(),
        actor(),
    );
    let e = block_on(mint_job_requested(&mem, &other, judge, write_of)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let bads: [fn(&mut OutboxEventDraft); 3] = [
        |d| d.class = EventClass::JobRequested,
        |d| d.partition = 3,
        |d| d.commit_id = Some(commit(0x79)),
    ];
    for bad in bads {
        let e = block_on(mint_job_requested(&mem, &mint_scope(), judge, |o| {
            let mut w = write_of(o)?;
            bad(&mut w.audit);
            Ok(w)
        }))
        .unwrap_err();
        assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    }
    let e = block_on(mint_job_requested(
        &mem,
        &mint_scope(),
        |_: &JobMintRows| Ok(Err::<u8, u8>(0)),
        write_of,
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    // an aborted decision writes nothing and returns its error
    let e = block_on(mint_job_requested(
        &mem,
        &mint_scope(),
        |_: &JobMintRows| {
            Err::<Result<u8, u8>, MdError>(
                NvStxError::builder(md::MD_AUTHORITY_UNAVAILABLE).build(),
            )
        },
        write_of,
    ))
    .unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(counts(&mem), before);
}
