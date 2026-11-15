//! S4.18 B4: the backup-policy create, `create_backup_policy`, over the in-memory double. ALLOW: one create commits
//! exactly one BackupPolicy `0xB0`, one Destination `0x0E`, two T1 audit rows and one Idempotency `0x0B` record naming
//! the policy (field 12); a replay under the same key and digest answers that policy and writes nothing. DENY, each
//! with nothing written: another caller than the tenant's active root (`AUZ_DENIED`), the same key with another digest,
//! a scope that is not the grant's (or names another actor), a pair that is not one backup create, a second create of
//! the same IDs, and a refused audit event.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::atomic::AtomicU64;

use super::*;
use crate::backup_policy::{BackupPolicyCreated, PolicyAuditDrafts, create_backup_policy};
use crate::namespace_profile::ProfileIdempotency;
use nv_stx_metadata::authority::{BackupPolicyKey, DestinationKey, OutboxEventDraft};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::destination::{
    CREDENTIAL_INJECTED, Destination, METHOD_GET, METHOD_HEAD, OWNER_PROVIDER, PURPOSE_E11_BACKUP,
};
use nv_stx_metadata::records::idempotency::IdempotencyRecord;
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_types::id::{BackupPolicyId, OutboxEventId, PrincipalId};

use super::namespace_profile::{GEN, TENANT, actor, actor_row, idem, owned, rows_of, tenant_row};

/// The grant scope of namespace `ns` for `who`, as `MetadataScope::for_backup_policy` builds it.
fn grant_scope_as(ns: u8, who: PrincipalId) -> MetadataScope {
    MetadataScope::for_test_backup_policy_as(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn grant_scope(ns: u8) -> MetadataScope {
    grant_scope_as(ns, actor())
}

/// The CP-005 `DevelopmentLoopback` Destination of id byte `d`.
fn destination(d: u8) -> Destination {
    Destination {
        dest_id: vec![d; 16],
        egress_grant: vec![0x49; 16],
        owner_kind: OWNER_PROVIDER,
        owner_provider: "cp-005".into(),
        owner_binding: Vec::new(),
        purpose: PURPOSE_E11_BACKUP,
        methods: METHOD_GET | METHOD_HEAD,
        path_prefix: "/backups/ns-a/".into(),
        account: None,
        credential: None,
        credential_mode: CREDENTIAL_INJECTED,
        max_request_bytes: 1 << 20,
        max_response_bytes: 4 << 20,
        timeout_ms: 30_000,
        generation: 1,
        backup_profile: vec![0x0A, 0x01, 0x03],
    }
}

/// The policy `p` naming destination `d`.
fn policy(p: u8, d: u8) -> BackupPolicy {
    BackupPolicy {
        policy_id: vec![p; 16],
        generation: 1,
        dest_id: vec![d; 16],
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
}

fn draft(event: u8, data: String) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([event; 16]).unwrap(),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x78)),
        policy_generation: 1,
        trace_id: None,
        data: data.into_bytes(),
    }
}

fn audit_of(p: &BackupPolicyId) -> Result<PolicyAuditDrafts, MdError> {
    let b = p.as_bytes()[0];
    Ok(PolicyAuditDrafts {
        policy: (draft(0xE2, format!("policy created {b:02x}")), [0xAF; 16]),
        destination: draft(0xE3, format!("destination granted {b:02x}")),
    })
}

static NEXT_FP: AtomicU64 = AtomicU64::new(1 << 40);

fn create_with(
    mem: &Mem,
    s: &MetadataScope,
    d: Destination,
    p: BackupPolicy,
    id: &ProfileIdempotency,
) -> Result<BackupPolicyCreated, MdError> {
    block_on(create_backup_policy(mem, s, d, p, id, audit_of))
}

/// One create under a fresh key.
fn create(mem: &Mem, d: Destination, p: BackupPolicy) -> Result<BackupPolicyCreated, MdError> {
    let fp = NEXT_FP.fetch_add(1, Ordering::SeqCst);
    let id = ProfileIdempotency {
        operation: "metadata.backup_policy.create".into(),
        ..idem(fp, 0xD2)
    };
    create_with(mem, &grant_scope(A), d, p, &id)
}

#[test]
fn s418_allow_one_create_commits_the_pair_one_audit_row_and_one_record_and_replays() {
    let mem = owned();
    let id = ProfileIdempotency {
        operation: "metadata.backup_policy.create".into(),
        ..idem(7, 0xD2)
    };
    let s = grant_scope(A);
    let c = create_with(&mem, &s, destination(0xD5), policy(0xB1, 0xD5), &id).unwrap();
    assert!(!c.replayed);
    assert_eq!(c.policy_id.as_bytes(), &[0xB1; 16]);
    assert_eq!(c.repository_id.as_bytes(), &[0xB2; 16]);
    assert_eq!(c.audit_event_id, [0xAF; 16]);
    assert_eq!(rows_of(&mem, 0xB0), 1);
    assert_eq!(rows_of(&mem, 0x0E), 1);
    assert_eq!(rows_of(&mem, 0x0B), 1);
    // two T1 rows: the policy created, the destination granted (SEAM-24 §3.19)
    assert_eq!(rows_of(&mem, 0x70), 2);
    let pk = BackupPolicyKey {
        policy: c.policy_id,
    };
    let dk = DestinationKey {
        dest_id: [0xD5; 16],
    };
    let p = mem.get::<BackupPolicy>(&s, &pk).unwrap();
    assert_eq!(p.record, policy(0xB1, 0xD5));
    let d = mem.get::<Destination>(&s, &dk).unwrap();
    assert_eq!(d.record, destination(0xD5));
    let rec = mem
        .snapshot()
        .into_iter()
        .find(|(k, _)| nv_stx_metadata::key::read_header(k).is_ok_and(|(h, _)| h.family == 0x0B))
        .unwrap();
    let rec = crate::authority::decode_record::<IdempotencyRecord>(&rec.0, &rec.1)
        .unwrap()
        .record;
    assert_eq!(rec.resource_id, vec![0xB1; 16]);
    assert_eq!(rec.status, 201);
    // the 0x0B record names the policy event's row, committed in the same transaction (nv-stx3's SEAM-18 ask)
    assert_eq!(rec.audit_event_id, c.audit_event_id.to_vec());
    assert_eq!(rec.audit_partition, u32::from(c.audit.partition));
    assert_eq!(rec.audit_commit_order, c.audit.commit_order);
    // a replay under the same key and digest answers the first policy, even when the body names another: nothing written
    let before = mem.snapshot();
    // (S4.18 B4 step 7) and the first create's repository, read from its row, never the replayed body's
    let replayed_body = BackupPolicy {
        repository_id: vec![0xB3; 16],
        ..policy(0xB9, 0xD6)
    };
    let again = create_with(&mem, &s, destination(0xD6), replayed_body, &id).unwrap();
    assert!(again.replayed);
    assert_eq!(again.policy_id, c.policy_id);
    assert_eq!(again.repository_id, c.repository_id);
    assert_eq!(again.audit, c.audit);
    assert_eq!(mem.snapshot(), before);
    // another namespace of the tenant sees neither row
    let other = grant_scope(A + 1);
    assert!(mem.get::<BackupPolicy>(&other, &pk).is_none());
}

#[test]
fn s418_deny_every_caller_but_the_active_root_and_a_reused_key() {
    // the tenant's root is someone else: the one concealed denial, nothing written
    let mem = Mem::default();
    tenant_row(&mem, TENANT, [0x99; 16], TENANT_ACTIVE);
    actor_row(&mem, Some(TENANT), PRINCIPAL_ACTIVE, GEN);
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, destination(0xD5), policy(0xB1, 0xD5))),
        nv_stx_errors::auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
    // the same key with another digest: refused, nothing written
    let mem = owned();
    let id = |d| ProfileIdempotency {
        operation: "metadata.backup_policy.create".into(),
        ..idem(9, d)
    };
    let s = grant_scope(A);
    create_with(&mem, &s, destination(0xD5), policy(0xB1, 0xD5), &id(0xD2)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(create_with(
            &mem,
            &s,
            destination(0xD6),
            policy(0xB3, 0xD6),
            &id(0xD3)
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s418_deny_any_scope_but_the_grant_scope_of_the_actor() {
    let mem = owned();
    let before = mem.snapshot();
    let id = idem(11, 0xD2);
    let profile = MetadataScope::for_test_namespace_profile_as(
        TenantId::from_bytes(TENANT).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x78),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        actor(),
    );
    let someone = grant_scope_as(A, PrincipalId::from_bytes([0x5B; 16]).unwrap());
    for (s, what) in [
        (profile, "a profile scope"),
        (someone, "another actor's scope"),
    ] {
        assert_eq!(
            code(create_with(
                &mem,
                &s,
                destination(0xD5),
                policy(0xB1, 0xD5),
                &id
            )),
            md::MD_SCOPE_VIOLATION,
            "{what}"
        );
    }
    let zero_gen = ProfileIdempotency {
        principal_state_generation: 0,
        ..idem(12, 0xD2)
    };
    assert_eq!(
        code(create_with(
            &mem,
            &grant_scope(A),
            destination(0xD5),
            policy(0xB1, 0xD5),
            &zero_gen
        )),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn s418_deny_a_pair_that_is_not_one_backup_create() {
    let mem = owned();
    let before = mem.snapshot();
    type Edit = fn(&mut Destination, &mut BackupPolicy);
    let cases: &[(&str, Edit)] = &[
        ("another dest_id", |_, p| p.dest_id = vec![0xD7; 16]),
        ("another egress grant", |_, p| {
            p.egress_grant = vec![0x4A; 16]
        }),
        ("another provider", |d, _| {
            d.owner_provider = "cp-023".into()
        }),
        ("another purpose", |d, _| d.purpose = 12),
        ("destination generation 2", |d, _| d.generation = 2),
        ("policy generation 2", |_, p| p.generation = 2),
        ("a body the record refuses", |_, p| p.interval_s = 1),
    ];
    for (what, edit) in cases {
        let (mut d, mut p) = (destination(0xD5), policy(0xB1, 0xD5));
        edit(&mut d, &mut p);
        assert_eq!(code(create(&mem, d, p)), md::MD_VALUE_MALFORMED, "{what}");
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
    }
}

#[test]
fn s418_deny_a_second_create_of_the_same_ids_and_a_refused_audit() {
    let mem = owned();
    create(&mem, destination(0xD5), policy(0xB1, 0xD5)).unwrap();
    let before = mem.snapshot();
    // a fresh key, the same IDs: a conflict, never an overwrite
    assert!(create(&mem, destination(0xD5), policy(0xB1, 0xD5)).is_err());
    assert!(create(&mem, destination(0xD5), policy(0xB4, 0xD5)).is_err());
    assert_eq!(mem.snapshot(), before);
    // a refused audit event commits nothing
    let refuse = |_: &BackupPolicyId| -> Result<PolicyAuditDrafts, MdError> {
        Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build())
    };
    let r = block_on(create_backup_policy(
        &mem,
        &grant_scope(A),
        destination(0xD8),
        policy(0xB8, 0xD8),
        &idem(13, 0xD2),
        refuse,
    ));
    assert!(r.is_err());
    assert_eq!(mem.snapshot(), before);
}
