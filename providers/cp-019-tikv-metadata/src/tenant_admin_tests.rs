//! S3.6 slice 1a unit half: `create_tenant` over the TEST-ONLY in-memory `MetadataAuthority` of `bucket_admin::tests`
//! (never integration evidence, INV-MD-46), whose TenantCreate transactions ask the real `ScopeGate` before every read
//! and write. Security-relevant (SEAM-14 INV-AUZ-17): every DENY is paired with the ALLOW on the same fixture, and every
//! DENY writes nothing (store byte-identical). The decision is a test oracle in place of storage's (whose own tests hold
//! `decide_timed`): the actor Active at its session's generation, else `AUZ_POLICY_CHANGED`; an Active System
//! super-admin binding of its own, allowed; anyone else `AUZ_DENIED`.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::cell::Cell;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use nv_stx_errors::Deadline;
use nv_stx_metadata::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{
    PrincipalKey, Record, RecordKey as _, RoleBindingKey, TenantNameIndexKey, TenantRecordKey,
};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::RoleBindingId;

/// A super administrator.
const P: [u8; 16] = [0x5C; 16];
/// A system-home principal holding `system.infrastructure-admin` only.
const I: [u8; 16] = [0x5E; 16];
/// A system-home principal holding the read-only System role only.
const R: [u8; 16] = [0x5F; 16];
const GEN: u64 = 3;
const SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];
const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02];
const INFRA_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn tid(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
/// The scope storage's kernel grant yields: tenant `[t; 16]`, root `[root; 16]`, actor `actor`, commit `c`.
fn create_scope(t: u8, root: u8, actor: [u8; 16], c: u8) -> MetadataScope {
    MetadataScope::for_test_tenant_create(
        tid(t),
        pid([root; 16]),
        pid(actor),
        commit(c),
        deadline(),
    )
}
fn name(n: &str) -> TenantName {
    TenantName::parse(n).unwrap()
}
fn idem(who: [u8; 16], fp: u64, d: u8) -> ProfileIdempotency {
    idem_at(who, fp, d, GEN)
}
fn idem_at(who: [u8; 16], fp: u64, d: u8, psg: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: pid(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "tenants.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: psg,
    }
}

/// Stores `record` at `key` system-owned (all-zero owner), read back through CP-019's own decoder.
fn plant_system<Rec: Record>(mem: &Mem, key: Vec<u8>, record: &Rec) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: Rec::DOMAIN,
        family: Rec::FAMILY,
        protection: ValueProtection::None,
        schema_id: Rec::SCHEMA_ID,
        schema_version: Rec::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<Rec>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// `who`'s system-home Principal `0x04`, Active at [`GEN`], and one Active System binding of `role` (binding `[b; 16]`).
fn plant_system_holder(mem: &Mem, who: [u8; 16], role: [u8; 16], b: u8) {
    let s = create_scope(0x01, 0x02, who, 0x01);
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    }
    .encode(&s)
    .unwrap();
    let record = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: GEN,
    };
    plant_system(mem, key, &record);
    let binding = RoleBindingId::from_bytes([b; 16]).unwrap();
    let row = RoleBinding {
        binding_id: binding.as_bytes().to_vec(),
        subject: Some(Subject::PrincipalId(who.to_vec())),
        role_id: role.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: [0x52; 16].to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    plant_system(mem, RoleBindingKey { binding }.encode(&s).unwrap(), &row);
}
/// The super administrator `P`, the infrastructure administrator `I` and the read-only `R`, each Active.
fn store() -> Mem {
    let mem = Mem::default();
    plant_system_holder(&mem, P, SUPER_ADMIN, 0xB1);
    plant_system_holder(&mem, I, INFRA_ADMIN, 0xB2);
    plant_system_holder(&mem, R, READ_ONLY, 0xB3);
    mem
}

/// The test's decision (module docs); counts its calls in `asked`.
fn oracle(asked: &Cell<u32>) -> impl FnOnce(&SystemAuthzFacts) -> Result<(), ErrorCode> + '_ {
    move |f| {
        asked.set(asked.get() + 1);
        let p = f.principal.as_ref().ok_or(auz::AUZ_DENIED)?;
        if p.record.state != PRINCIPAL_ACTIVE || p.record.state_generation != GEN {
            return Err(auz::AUZ_POLICY_CHANGED);
        }
        let held = f.bindings.iter().any(|b| {
            b.record.state == RoleBindingState::Active as i32
                && b.record.role_id.as_slice() == SUPER_ADMIN
                && matches!(&b.record.subject, Some(Subject::PrincipalId(s)) if s.as_slice() == p.record.principal_id.as_slice())
        });
        if held { Ok(()) } else { Err(auz::AUZ_DENIED) }
    }
}
fn audit(a: &TenantCreateAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("tenant {:?}", a.tenant.as_bytes()).into_bytes()),
        [0xAE; 16],
    ))
}
/// `actor` creates tenant `[t; 16]` with root `[t + 1; 16]` named `n` under commit `t` and key `fp`, decided by
/// [`oracle`]; `asked` counts the decisions.
fn create_with(
    mem: &Mem,
    actor: [u8; 16],
    t: u8,
    n: &str,
    key: &ProfileIdempotency,
    asked: &Cell<u32>,
) -> Result<TenantWritten, MdError> {
    block_on(create_tenant(
        mem,
        &create_scope(t, t + 1, actor, t),
        &name(n),
        key,
        oracle(asked),
        audit,
    ))
}
fn create(mem: &Mem, actor: [u8; 16], t: u8, n: &str, fp: u64) -> Result<TenantWritten, MdError> {
    create_with(
        mem,
        actor,
        t,
        n,
        &idem(actor, fp, 0xD0 + fp as u8),
        &Cell::new(0),
    )
}
fn tenant_row(mem: &Mem, t: u8) -> Option<TenantRecord> {
    mem.get::<TenantRecord>(
        &create_scope(t, t + 1, P, 0x01),
        &TenantRecordKey { tenant: tid(t) },
    )
    .map(|v| v.record)
}
fn root_row(mem: &Mem, t: u8) -> Option<PrincipalRecord> {
    mem.get::<PrincipalRecord>(
        &create_scope(t, t + 1, P, 0x01),
        &PrincipalKey {
            home: Some(tid(t)),
            principal: pid([t + 1; 16]),
        },
    )
    .map(|v| v.record)
}
fn name_row(mem: &Mem, n: &str) -> Option<TenantNameIndex> {
    mem.get::<TenantNameIndex>(
        &create_scope(0x01, 0x02, P, 0x01),
        &TenantNameIndexKey { name: name(n) },
    )
    .map(|v| v.record)
}
fn t2_events(mem: &Mem) -> usize {
    let s = create_scope(0x01, 0x02, P, 0x01);
    (1..=8)
        .filter(|seq| {
            mem.get::<AdminAuditEvent>(
                &s,
                &AdminAuditEventKey {
                    partition: 0,
                    seq: *seq,
                },
            )
            .is_some()
        })
        .count()
}

/// ALLOW: a super administrator creates tenant `acme`: its Active TenantRecord naming the drawn root, the system name
/// row, the root's tenant-home Principal, one T2 event on the System stream and one AdminIdempotency record (201, the
/// tenant as its resource), with the system rows stamped all-zero. A replay answers the same tenant (no root) and writes
/// nothing; the same key under another digest is refused, nothing written.
#[test]
fn s36_a_super_admin_creates_a_tenant_with_its_root_t2_event_and_record() {
    let mem = store();
    let w = create(&mem, P, 0x41, "acme", 1).unwrap();
    assert!(!w.replayed);
    assert_eq!(w.tenant, tid(0x41));
    assert_eq!(w.root, Some(pid([0x42; 16])));
    assert_eq!((w.audit_seq, w.audit_event_id), (1, [0xAE; 16]));
    let t = tenant_row(&mem, 0x41).unwrap();
    assert_eq!(
        (t.tenant_id, t.root_principal, t.state, t.name.as_str()),
        (vec![0x41; 16], vec![0x42; 16], TENANT_ACTIVE, "acme")
    );
    let r = root_row(&mem, 0x41).unwrap();
    assert_eq!(
        (r.principal_id, r.home_tenant_id, r.state),
        (vec![0x42; 16], vec![0x41; 16], PRINCIPAL_ACTIVE)
    );
    assert_eq!(name_row(&mem, "acme").unwrap().tenant_id, vec![0x41; 16]);
    assert_eq!(t2_events(&mem), 1);
    let s = create_scope(0x01, 0x02, P, 0x01);
    assert_eq!(
        mem.get::<AdminAuditHead>(&s, &AdminAuditHeadKey { partition: 0 })
            .unwrap()
            .record
            .next_seq,
        2
    );
    let rec = mem
        .get::<AdminIdempotencyRecord>(
            &s,
            &AdminIdempotencyKey {
                actor_id: P,
                idem_key: idem_key_of(&1u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.as_slice()),
        (201, &[0x41; 16][..])
    );
    assert_eq!((rec.audit_partition, rec.audit_commit_order), (0, 1));
    // the retry draws another tenant and root under the same key and digest: the first tenant answered, nothing written
    let before = mem.snapshot();
    let replay = create(&mem, P, 0x61, "acme", 1).unwrap();
    assert!(replay.replayed);
    assert_eq!((replay.tenant, replay.root), (tid(0x41), None));
    assert_eq!(mem.snapshot(), before);
    // the same key under another digest is refused, nothing written
    assert_eq!(
        code(create_with(
            &mem,
            P,
            0x63,
            "acme",
            &idem(P, 1, 0xEE),
            &Cell::new(0)
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: the root of tenant A, a tenant-home principal with no system-home `0x04`, never creates a tenant:
/// `AUZ_DENIED` before the decision is asked, nothing written. PRESERVE: the super administrator then creates one.
#[test]
fn s36_a_tenant_root_never_creates_a_tenant() {
    let mem = store();
    create(&mem, P, 0x41, "tenant-a", 1).unwrap();
    let root_of_a = [0x42; 16];
    assert!(root_row(&mem, 0x41).is_some());
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let r = create_with(
        &mem,
        root_of_a,
        0x51,
        "tenant-b",
        &idem(root_of_a, 2, 0xD2),
        &asked,
    );
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(
        asked.get(),
        0,
        "no decision is asked for a tenant-home actor"
    );
    assert_eq!(mem.snapshot(), before);
    assert!(tenant_row(&mem, 0x51).is_none() && root_row(&mem, 0x51).is_none());
    // PRESERVE
    create(&mem, P, 0x51, "tenant-b", 3).unwrap();
    assert!(tenant_row(&mem, 0x51).is_some());
}

/// DENY: a System principal holding `system.infrastructure-admin` or the read-only System role only is refused by the
/// decision, and by CP-019's own check when a decision wrongly allows it (no super-admin binding of its own on the
/// locked rows); a super administrator whose session generation is stale is refused too. Nothing written each time.
/// PRESERVE: the super administrator creates the same tenant afterwards.
#[test]
fn s36_infra_admin_and_read_only_system_principals_never_create_a_tenant() {
    let mem = store();
    let before = mem.snapshot();
    for who in [I, R] {
        assert_eq!(code(create(&mem, who, 0x41, "acme", 1)), auz::AUZ_DENIED);
        assert_eq!(mem.snapshot(), before);
        // a decision that allows anyone is still refused on the locked rows
        let r = block_on(create_tenant(
            &mem,
            &create_scope(0x41, 0x42, who, 0x41),
            &name("acme"),
            &idem(who, 2, 0xD2),
            |_: &SystemAuthzFacts| Ok(()),
            audit,
        ));
        assert_eq!(code(r), auz::AUZ_DENIED);
        assert_eq!(mem.snapshot(), before);
    }
    // the super administrator at another session generation than its row's
    let r = block_on(create_tenant(
        &mem,
        &create_scope(0x41, 0x42, P, 0x41),
        &name("acme"),
        &idem_at(P, 3, 0xD3, GEN + 1),
        |_: &SystemAuthzFacts| Ok(()),
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    // PRESERVE
    create(&mem, P, 0x41, "acme", 4).unwrap();
    assert!(tenant_row(&mem, 0x41).is_some());
}

/// DENY: a name the system index maps to another tenant is `MD_TENANT_NAME_TAKEN` and writes nothing (no tenant row, no
/// root row, no T2 event, no 0x0B record). PRESERVE: another name creates the tenant.
#[test]
fn s36_a_taken_name_is_refused_and_writes_nothing() {
    let mem = store();
    create(&mem, P, 0x41, "acme", 1).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        code(create(&mem, P, 0x51, "acme", 2)),
        md::MD_TENANT_NAME_TAKEN
    );
    assert_eq!(mem.snapshot(), before);
    assert!(tenant_row(&mem, 0x51).is_none() && root_row(&mem, 0x51).is_none());
    assert_eq!(t2_events(&mem), 1);
    // PRESERVE
    create(&mem, P, 0x51, "acme-two", 3).unwrap();
    assert_eq!(
        name_row(&mem, "acme-two").unwrap().tenant_id,
        vec![0x51; 16]
    );
}

/// DENY (XO's addition): a create that fails after its tenant rows were staged leaves NEITHER the tenant rows NOR the
/// root principal behind: (a) the audit closure refuses; (b) the commit itself fails (a concurrent T2 event took the
/// head, so the head's insert conflicts). PRESERVE: the same create then commits.
#[test]
fn s36_a_failed_create_leaves_neither_the_tenant_rows_nor_the_root() {
    let mem = store();
    let before = mem.snapshot();
    // (a) the audit closure refuses after insert_tenant staged the three rows
    let r = block_on(create_tenant(
        &mem,
        &create_scope(0x41, 0x42, P, 0x41),
        &name("acme"),
        &idem(P, 1, 0xD1),
        oracle(&Cell::new(0)),
        |_: &TenantCreateAudit| Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build()),
    ));
    assert_eq!(code(r), md::MD_VALUE_MALFORMED);
    assert_eq!(mem.snapshot(), before);
    assert!(tenant_row(&mem, 0x41).is_none() && root_row(&mem, 0x41).is_none());
    assert!(name_row(&mem, "acme").is_none());
    // (b) the commit fails: inside the stage, after the rows were staged, a concurrent request under the same key
    // commits its AdminIdempotency record first, so this one's insert-if-absent conflicts at the commit
    let idem_row = AdminIdempotencyKey {
        actor_id: P,
        idem_key: idem_key_of(&2u64.to_be_bytes()),
    }
    .encode(&create_scope(0x01, 0x02, P, 0x01))
    .unwrap();
    let concurrent = AdminIdempotencyRecord(IdempotencyRecord {
        actor_id: P.to_vec(),
        key_fingerprint: 2u64.to_be_bytes().to_vec(),
        binding_digest: vec![0xD2; 32],
        operation: "tenants.create".into(),
        status: 201,
        etag_revision: Some(1),
        commit_id: vec![0x77; 16],
        audit_event_id: vec![0xAF; 16],
        audit_partition: 0,
        audit_commit_order: 9,
        committed_unix_ms: 1_800_000_000_000,
        resource_id: vec![0x77; 16],
        answer: Vec::new(),
    });
    let r = block_on(create_tenant(
        &mem,
        &create_scope(0x41, 0x42, P, 0x41),
        &name("acme"),
        &idem(P, 2, 0xD2),
        oracle(&Cell::new(0)),
        |a: &TenantCreateAudit| {
            plant_system(&mem, idem_row.clone(), &concurrent);
            audit(a)
        },
    ));
    assert_eq!(code(r), md::MD_CONFLICT, "the commit conflicts");
    assert!(tenant_row(&mem, 0x41).is_none(), "no tenant row");
    assert!(root_row(&mem, 0x41).is_none(), "no root principal row");
    assert!(name_row(&mem, "acme").is_none(), "no name row");
    assert_eq!(t2_events(&mem), 0, "no T2 event");
    // PRESERVE: the same create under a fresh key commits
    create(&mem, P, 0x41, "acme", 3).unwrap();
    assert!(tenant_row(&mem, 0x41).is_some() && root_row(&mem, 0x41).is_some());
}

/// DENY: only the exact self-marked TenantCreate scope of the dispatch's actor is served: another actor's key, and a
/// session generation of 0, are refused before anything is read. PRESERVE: the matching call commits.
#[test]
fn s36_only_the_tenant_create_scope_of_the_dispatch_actor_is_served() {
    let mem = store();
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let r = block_on(create_tenant(
        &mem,
        &create_scope(0x41, 0x42, P, 0x41),
        &name("acme"),
        &idem(I, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    let r = create_with(&mem, P, 0x41, "acme", &idem_at(P, 1, 0xD1, 0), &asked);
    assert_eq!(code(r), err::ERR_MALFORMED_MESSAGE);
    assert_eq!((asked.get(), mem.begins()), (0, 0));
    assert_eq!(mem.snapshot(), before);
    // PRESERVE
    create(&mem, P, 0x41, "acme", 1).unwrap();
}
