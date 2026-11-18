//! S4.2-C unit half: `create_system_role_binding` over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), whose System grant transactions ask the real
//! `ScopeGate` before every read and write. Security-relevant (SEAM-14 INV-AUZ-17, nv-stx7's ruling of 18 November
//! 2026, item 5): every DENY is paired with the ALLOW on the same fixture, and every DENY writes nothing (store
//! byte-identical). The decision is a test oracle in place of storage's (whose own tests hold `decide_timed` and
//! `may_grant`): the actor Active at its session's generation, else `AUZ_POLICY_CHANGED`; an Active super-admin binding
//! of its own, `SuperAdmin`; the root without one, `FirstGrant`; anyone else `AUZ_DENIED`.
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
use crate::scope_limits::tests::owner_rows;
use nv_stx_admission::{BurstPolicy, DimensionCode, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_errors::Deadline;
use nv_stx_metadata::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{Record, RecordKey as _};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::TenantId;

const ROOT: [u8; 16] = [0x52; 16];
const P: [u8; 16] = [0x5C; 16];
const Q: [u8; 16] = [0x5D; 16];
/// A tenant-home principal: the root of tenant `[1; 16]`.
const TP: [u8; 16] = [0x7E; 16];
const GEN: u64 = 3;
const SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];
const INFRA_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];
/// `namespace.admin` (row 11) and another system row (2): roles outside the two grantable ones.
const NS_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0B];
const OTHER_SYSTEM: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02];

fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn grant_scope(actor: [u8; 16], subject: [u8; 16], c: u8) -> MetadataScope {
    MetadataScope::for_test_system_role_binding_admin(
        pid(subject),
        pid(actor),
        commit(c),
        deadline(),
    )
}
fn system_scope() -> BindingScope {
    BindingScope {
        kind: BindingScopeKind::System as i32,
        tenant_id: Vec::new(),
        namespace_id: Vec::new(),
        bucket_id: Vec::new(),
        prefix: Vec::new(),
    }
}
fn spec(not_after_ns: Option<u64>) -> SystemGrantSpec {
    SystemGrantSpec {
        role: RoleId::from_bytes(SUPER_ADMIN).unwrap(),
        scope: Some(system_scope()),
        conditions: Vec::new(),
        not_after_ns,
    }
}
fn idem(who: [u8; 16], fp: u64, d: u8) -> ProfileIdempotency {
    idem_at(who, fp, d, GEN)
}
fn idem_at(who: [u8; 16], fp: u64, d: u8, psg: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: pid(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "system.role_bindings.create".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: psg,
    }
}

/// Stores `record` at `key` system-owned (all-zero owner), read back through CP-019's own decoder.
fn plant_system<R: Record>(mem: &Mem, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// `who`'s system-home Principal `0x04`, Active at [`GEN`].
fn plant_system_principal(mem: &Mem, who: [u8; 16]) {
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    }
    .encode(&grant_scope(who, ROOT, 0x01))
    .unwrap();
    let record = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: GEN,
    };
    plant_system(mem, key, &record);
}
/// The root and the system principals `P` and `Q`, all Active; the tenant `[1; 16]` with its root `TP` (tenant-home).
fn store() -> Mem {
    let mem = Mem::default();
    for who in [ROOT, P, Q] {
        plant_system_principal(&mem, who);
    }
    owner_rows(&mem, pid(TP), TENANT_ACTIVE, pid(TP), PRINCIPAL_ACTIVE, GEN);
    mem
}

/// The test's decision (module docs); counts its calls in `asked`.
fn oracle(
    asked: &Cell<u32>,
) -> impl FnOnce(&SystemAuthzFacts) -> Result<SystemGrantGrounds, ErrorCode> + '_ {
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
        if held {
            Ok(SystemGrantGrounds::SuperAdmin)
        } else if p.record.principal_id.as_slice() == ROOT {
            Ok(SystemGrantGrounds::FirstGrant)
        } else {
            Err(auz::AUZ_DENIED)
        }
    }
}
fn audit(a: &SystemGrantAudit) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("grant first={}", a.first_grant).into_bytes()),
        [0xAE; 16],
    ))
}
/// `actor` grants `subject` under commit `c` and key `fp` (digest `0xD0 + fp`), decided by [`oracle`].
fn grant_with(
    mem: &Mem,
    actor: [u8; 16],
    subject: [u8; 16],
    c: u8,
    key: &ProfileIdempotency,
    sp: &SystemGrantSpec,
) -> Result<SystemBindingWritten, MdError> {
    let asked = Cell::new(0);
    block_on(create_system_role_binding(
        mem,
        &grant_scope(actor, subject, c),
        sp,
        key,
        oracle(&asked),
        audit,
    ))
}
fn grant(
    mem: &Mem,
    actor: [u8; 16],
    subject: [u8; 16],
    c: u8,
    fp: u64,
) -> Result<SystemBindingWritten, MdError> {
    grant_with(
        mem,
        actor,
        subject,
        c,
        &idem(actor, fp, 0xD0 + fp as u8),
        &spec(None),
    )
}
fn binding_row(mem: &Mem, c: u8) -> Option<RoleBinding> {
    mem.get::<RoleBinding>(
        &grant_scope(ROOT, P, 0x01),
        &RoleBindingKey {
            binding: RoleBindingId::from_bytes([c; 16]).unwrap(),
        },
    )
    .map(|v| v.record)
}
fn marker(mem: &Mem) -> Option<SystemFirstGrant> {
    mem.get::<SystemFirstGrant>(&grant_scope(ROOT, P, 0x01), &SystemFirstGrantKey)
        .map(|v| v.record)
}
fn system_bindings(mem: &Mem) -> usize {
    mem.snapshot()
        .keys()
        .filter(|k| k.starts_with(&[0x01, 0x20, 0x00, 0x06]))
        .count()
}
fn t2_events(mem: &Mem) -> usize {
    let s = grant_scope(ROOT, P, 0x01);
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

/// ALLOW (ruling item 5): the root's first grant to `P` writes exactly one Active, delegable, unexpiring System
/// super-admin binding granted by the root, the marker naming it, one T2 event and one AdminIdempotency record (201, the
/// binding as its resource); a replay answers the same binding and writes nothing.
#[test]
fn s42c_the_root_grants_the_first_super_admin_with_its_marker_and_t2_event() {
    let mem = store();
    let w = grant(&mem, ROOT, P, 0xC1, 1).unwrap();
    assert!(w.first_grant && !w.replayed);
    assert_eq!(w.binding.as_bytes(), &[0xC1; 16]);
    assert_eq!((w.audit_seq, w.audit_event_id), (1, [0xAE; 16]));
    let b = binding_row(&mem, 0xC1).unwrap();
    assert_eq!(b.subject, Some(Subject::PrincipalId(P.to_vec())));
    assert_eq!(b.role_id, SUPER_ADMIN.to_vec());
    assert_eq!(b.scope, Some(system_scope()));
    assert_eq!(b.granted_by, ROOT.to_vec());
    assert_eq!(
        (b.generation, b.state),
        (1, RoleBindingState::Active as i32)
    );
    assert!(b.delegable && b.conditions.is_empty() && b.not_after_ns.is_none());
    let m = marker(&mem).unwrap();
    assert_eq!(
        (m.binding_id, m.principal_id, m.granted_by),
        (vec![0xC1; 16], P.to_vec(), ROOT.to_vec())
    );
    assert_eq!(t2_events(&mem), 1);
    let s = grant_scope(ROOT, P, 0x01);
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
                actor_id: ROOT,
                idem_key: idem_key_of(&1u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (rec.status, rec.resource_id.as_slice()),
        (201, &[0xC1; 16][..])
    );
    assert_eq!((rec.audit_partition, rec.audit_commit_order), (0, 1));
    // the replay: same key and digest, another commit drawn; the first binding answered, nothing written
    let before = mem.snapshot();
    let r = grant(&mem, ROOT, P, 0xC9, 1).unwrap();
    assert!(r.replayed);
    assert_eq!(r.binding.as_bytes(), &[0xC1; 16]);
    assert_eq!(mem.snapshot(), before);
    // the same key under another digest is refused, nothing written
    let changed = idem(ROOT, 1, 0xEE);
    assert_eq!(
        code(grant_with(&mem, ROOT, P, 0xCA, &changed, &spec(None))),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY (ruling items 2 and 5): once the marker exists the root's gate stays shut: a second first grant is `AUZ_DENIED`
/// with the first binding still there, and again after that binding's row is dropped and no super-admin binding is
/// left. Nothing written either time. PRESERVE: the first grant committed on the same fixture.
#[test]
fn s42c_the_root_gate_never_reopens_even_with_no_super_admin_left() {
    let mem = store();
    grant(&mem, ROOT, P, 0xC1, 1).unwrap();
    let before = mem.snapshot();
    assert_eq!(code(grant(&mem, ROOT, Q, 0xC2, 2)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    // every super-admin binding gone (the fixture drops the row; no route deletes one)
    let key = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xC1; 16]).unwrap(),
    }
    .encode(&grant_scope(ROOT, P, 0x01))
    .unwrap();
    mem.remove_value(&key);
    assert_eq!(system_bindings(&mem), 0);
    let before = mem.snapshot();
    assert_eq!(code(grant(&mem, ROOT, Q, 0xC3, 3)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    assert!(marker(&mem).is_some(), "the marker is never removed");
}

/// DENY (ruling item 5): a tenant-home caller, the tenant's root, has no system-home `0x04`: `AUZ_DENIED` before the
/// decision is asked; a tenant-home TARGET has no system-home row: `AUZ_NOT_FOUND`. Nothing written, the gate still open.
/// PRESERVE: the root then grants a system-home principal.
#[test]
fn s42c_tenant_home_principals_neither_grant_nor_are_granted() {
    let mem = store();
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let r = block_on(create_system_role_binding(
        &mem,
        &grant_scope(TP, P, 0xC1),
        &spec(None),
        &idem(TP, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(asked.get(), 0, "refused before the decision");
    assert_eq!(mem.snapshot(), before);
    assert_eq!(code(grant(&mem, ROOT, TP, 0xC2, 2)), auz::AUZ_NOT_FOUND);
    assert_eq!(mem.snapshot(), before);
    assert!(marker(&mem).is_none());
    grant(&mem, ROOT, P, 0xC3, 3).unwrap();
}

/// DENY (ruling items 3 and 5): through the gate, a role other than `system.super-admin`, a non-System scope, a System
/// scope naming a tenant, conditions, and the root naming itself are `AUZ_ESCALATION_REJECTED` before anything is read;
/// a first grant carrying `not_after` is `AUZ_ESCALATION_REJECTED` after the decision. Nothing written; PRESERVE: the
/// plain first grant commits after them.
#[test]
fn s42c_the_first_grant_takes_only_its_one_shape() {
    let mem = store();
    let before = mem.snapshot();
    let mut other_role = spec(None);
    other_role.role = RoleId::from_bytes(NS_ADMIN).unwrap();
    let mut tenant_scope = spec(None);
    tenant_scope.scope = Some(BindingScope {
        kind: BindingScopeKind::Tenant as i32,
        tenant_id: [1; 16].to_vec(),
        ..system_scope()
    });
    let mut system_with_tenant = spec(None);
    system_with_tenant.scope = Some(BindingScope {
        tenant_id: [1; 16].to_vec(),
        ..system_scope()
    });
    let mut no_scope = spec(None);
    no_scope.scope = None;
    let mut conditioned = spec(None);
    conditioned.conditions = vec![BindingCondition::default()];
    for (n, sp) in [
        other_role,
        tenant_scope,
        system_with_tenant,
        no_scope,
        conditioned,
    ]
    .iter()
    .enumerate()
    {
        let (reads, begins) = (mem.reads(), mem.begins());
        let key = idem(ROOT, 10 + n as u64, 0xD1);
        assert_eq!(
            code(grant_with(&mem, ROOT, P, 0xC1, &key, sp)),
            auz::AUZ_ESCALATION_REJECTED,
            "shape {n}"
        );
        assert_eq!(
            (mem.reads(), mem.begins()),
            (reads, begins),
            "shape {n}: nothing read"
        );
    }
    // the root naming itself
    let (reads, begins) = (mem.reads(), mem.begins());
    assert_eq!(
        code(grant(&mem, ROOT, ROOT, 0xC1, 20)),
        auz::AUZ_ESCALATION_REJECTED
    );
    assert_eq!((mem.reads(), mem.begins()), (reads, begins));
    // a first grant with an expiry
    let key = idem(ROOT, 21, 0xD1);
    assert_eq!(
        code(grant_with(
            &mem,
            ROOT,
            P,
            0xC1,
            &key,
            &spec(Some(1_900_000_000_000_000_000))
        )),
        auz::AUZ_ESCALATION_REJECTED
    );
    assert_eq!(mem.snapshot(), before);
    assert!(marker(&mem).is_none());
    grant(&mem, ROOT, P, 0xC1, 22).unwrap();
}

/// DENY (ruling items 2 and 5): two concurrent first grants: both stage against an absent marker, the first commits,
/// the second's commit is `AUZ_POLICY_CHANGED`; and a first grant whose transaction began before another committed reads
/// the marker absent at its start and present when locked: `AUZ_POLICY_CHANGED` before anything is written. Exactly one
/// binding, one marker naming it and one T2 event.
#[test]
fn s42c_of_two_concurrent_first_grants_exactly_one_commits() {
    use nv_stx_metadata::authority::MetadataAuthority as _;
    let mem = store();
    let (sa, sb) = (grant_scope(ROOT, P, 0xC1), grant_scope(ROOT, Q, 0xC2));
    let (ka, kb) = (idem(ROOT, 1, 0xD1), idem(ROOT, 2, 0xD2));
    let (asked_a, asked_b) = (Cell::new(0), Cell::new(0));
    let mut ta = block_on(mem.begin(&sa, TxnOptions::publication(sa.deadline()))).unwrap();
    let mut tb = block_on(mem.begin(&sb, TxnOptions::publication(sb.deadline()))).unwrap();
    let a = block_on(stage(
        &mut ta,
        &sa,
        pid(P),
        &spec(None),
        &ka,
        oracle(&asked_a),
        audit,
    ));
    let b = block_on(stage(
        &mut tb,
        &sb,
        pid(Q),
        &spec(None),
        &kb,
        oracle(&asked_b),
        audit,
    ));
    assert!(a.as_ref().unwrap().first_grant && b.as_ref().unwrap().first_grant);
    block_on(finish(ta, a)).unwrap();
    assert_eq!(code(block_on(finish(tb, b))), auz::AUZ_POLICY_CHANGED);
    assert_eq!(system_bindings(&mem), 1);
    assert_eq!(marker(&mem).unwrap().binding_id, vec![0xC1; 16]);
    assert_eq!(t2_events(&mem), 1);

    // the second shape: the loser's snapshot predates the winner's commit
    let mem = store();
    let mut tb = block_on(mem.begin(&sb, TxnOptions::publication(sb.deadline()))).unwrap();
    mem.freeze();
    grant(&mem, ROOT, P, 0xC1, 1).unwrap();
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let b = block_on(stage(
        &mut tb,
        &sb,
        pid(Q),
        &spec(None),
        &kb,
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(block_on(finish(tb, b))), auz::AUZ_POLICY_CHANGED);
    mem.thaw();
    assert_eq!(mem.snapshot(), before);
}

/// ALLOW (ruling items 4 and 5): the first super administrator `P` grants `Q` (time-bounded) on its own binding, not the
/// root's gate: the marker is unchanged, `Q`'s binding is granted by `P`. And `P` sets a tenant's limits through the
/// #2923 write, whose locked facts now hold `P`'s binding. DENY: `P` naming itself; `P` at a moved generation
/// (`AUZ_POLICY_CHANGED`); grounds the locked rows do not hold (`AUZ_DENIED`). Nothing written by any DENY.
#[test]
fn s42c_the_first_super_admin_grants_a_second_and_sets_tenant_limits() {
    let mem = store();
    grant(&mem, ROOT, P, 0xC1, 1).unwrap();
    let m = marker(&mem).unwrap();
    let before = mem.snapshot();
    // DENY: P grants itself
    assert_eq!(
        code(grant(&mem, P, P, 0xC2, 2)),
        auz::AUZ_ESCALATION_REJECTED
    );
    // DENY: P's session at another generation
    // (the decision compares the row with the session's generation, as storage's does)
    let moved = idem_at(P, 3, 0xD3, GEN + 1);
    let r = block_on(create_system_role_binding(
        &mem,
        &grant_scope(P, Q, 0xC2),
        &spec(None),
        &moved,
        |f: &SystemAuthzFacts| {
            let p = f.principal.as_ref().unwrap();
            if p.record.state_generation == GEN + 1 {
                Ok(SystemGrantGrounds::SuperAdmin)
            } else {
                Err(auz::AUZ_POLICY_CHANGED)
            }
        },
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_POLICY_CHANGED);
    // DENY: a decision naming grounds the locked rows do not hold (Q has no binding; Q is not the root's session)
    let r = block_on(create_system_role_binding(
        &mem,
        &grant_scope(Q, P, 0xC2),
        &spec(None),
        &idem(Q, 4, 0xD4),
        |_: &SystemAuthzFacts| Ok(SystemGrantGrounds::SuperAdmin),
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    let r = block_on(create_system_role_binding(
        &mem,
        &grant_scope(Q, P, 0xC2),
        &spec(None),
        &idem_at(Q, 5, 0xD5, GEN + 1),
        |_: &SystemAuthzFacts| Ok(SystemGrantGrounds::FirstGrant),
        audit,
    ));
    assert_eq!(code(r), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), before);
    // ALLOW: P grants Q, time-bounded
    let key = idem(P, 6, 0xD6);
    let w = grant_with(
        &mem,
        P,
        Q,
        0xC2,
        &key,
        &spec(Some(1_900_000_000_000_000_000)),
    )
    .unwrap();
    assert!(!w.first_grant);
    let b = binding_row(&mem, 0xC2).unwrap();
    assert_eq!(b.subject, Some(Subject::PrincipalId(Q.to_vec())));
    assert_eq!(b.granted_by, P.to_vec());
    assert_eq!(b.not_after_ns, Some(1_900_000_000_000_000_000));
    assert_eq!(
        marker(&mem).unwrap(),
        m,
        "a super administrator's grant leaves the marker as it was"
    );
    assert_eq!(t2_events(&mem), 2);
    // ALLOW: P's tenant limits change (the #2923 write), decided on P's locked binding
    let tenant = TenantId::from_bytes([1; 16]).unwrap();
    let s =
        MetadataScope::for_test_limits_admin(tenant, None, commit(0x71), deadline(), Some(pid(P)));
    let registry = DimensionRegistry::production();
    let patch = nv_stx_admission::bucket::LimitsPatch {
        set: vec![(
            DimensionCode::LOGICAL_TOTAL_BYTES,
            LimitTerms {
                ceiling: LimitValue::Max(1 << 40),
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    };
    let mut limits_key = idem(P, 7, 0xD7);
    limits_key.operation = "tenants.limits.update".into();
    let written = block_on(crate::scope_limits::put_tenant_limits(
        &mem,
        &crate::scope_limits::PutScopeLimitsRequest {
            scope: &s,
            expected_generation: 0,
            patch: &patch,
            registry: &registry,
            idem: &limits_key,
        },
        |f: &SystemAuthzFacts| {
            let own = f
                .bindings
                .iter()
                .any(|b| own_super_admin(&b.record, pid(P)));
            if own { Ok(()) } else { Err(auz::AUZ_DENIED) }
        },
        |_, _| Ok((AdminAuditDraft::new(b"limits".to_vec()), [0xAF; 16])),
    ))
    .unwrap();
    assert_eq!(written.generation, 1);
}

/// DENY: only the System grant's scope of the dispatch's own actor, with a subject and a session generation, reaches the
/// write (`MD_SCOPE_VIOLATION` / `ERR_MALFORMED_MESSAGE` before any transaction). PRESERVE: the grant's own scope.
#[test]
fn s42c_only_the_grant_scope_of_the_actor_reaches_the_write() {
    let mem = store();
    let asked = Cell::new(0);
    let other_actor = block_on(create_system_role_binding(
        &mem,
        &grant_scope(P, Q, 0xC1),
        &spec(None),
        &idem(ROOT, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(other_actor), md::MD_SCOPE_VIOLATION);
    let limits = MetadataScope::for_test_limits_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        None,
        commit(0x71),
        deadline(),
        Some(pid(ROOT)),
    );
    let r = block_on(create_system_role_binding(
        &mem,
        &limits,
        &spec(None),
        &idem(ROOT, 1, 0xD1),
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    let no_gen = idem_at(ROOT, 1, 0xD1, 0);
    let r = block_on(create_system_role_binding(
        &mem,
        &grant_scope(ROOT, P, 0xC1),
        &spec(None),
        &no_gen,
        oracle(&asked),
        audit,
    ));
    assert_eq!(code(r), err::ERR_MALFORMED_MESSAGE);
    assert_eq!((mem.begins(), asked.get()), (0, 0));
    grant(&mem, ROOT, P, 0xC1, 1).unwrap();
}

fn infra_spec(not_after_ns: Option<u64>) -> SystemGrantSpec {
    SystemGrantSpec {
        role: RoleId::from_bytes(INFRA_ADMIN).unwrap(),
        ..spec(not_after_ns)
    }
}

/// S5.8 slice 3. ALLOW: a super administrator grants another principal `system.infrastructure-admin`: the row carries
/// that role at the System scope, granted by the actor, and the audit closure is told the role. DENY (each writes
/// nothing, the store byte-identical): a caller with no super-admin binding (`AUZ_DENIED`), a caller naming itself
/// and a role outside the two grantable ones (`AUZ_ESCALATION_REJECTED`, before anything is read).
#[test]
fn s58_a_super_admin_grants_infrastructure_admin_and_every_other_shape_is_refused() {
    let mem = store();
    grant(&mem, ROOT, P, 0xC1, 1).unwrap();
    let before = mem.snapshot();
    // DENY: Q holds no binding
    let key = idem(Q, 2, 0xD2);
    assert_eq!(
        code(grant_with(&mem, Q, P, 0xC2, &key, &infra_spec(None))),
        auz::AUZ_DENIED
    );
    // DENY: P names itself
    let key = idem(P, 3, 0xD3);
    assert_eq!(
        code(grant_with(&mem, P, P, 0xC2, &key, &infra_spec(None))),
        auz::AUZ_ESCALATION_REJECTED
    );
    // DENY: other roles
    for (n, role) in [NS_ADMIN, OTHER_SYSTEM].into_iter().enumerate() {
        let mut sp = infra_spec(None);
        sp.role = RoleId::from_bytes(role).unwrap();
        let (reads, begins) = (mem.reads(), mem.begins());
        let key = idem(P, 4 + n as u64, 0xD4);
        assert_eq!(
            code(grant_with(&mem, P, Q, 0xC2, &key, &sp)),
            auz::AUZ_ESCALATION_REJECTED,
            "role {n}"
        );
        assert_eq!((mem.reads(), mem.begins()), (reads, begins), "role {n}");
    }
    assert_eq!(mem.snapshot(), before);
    // ALLOW: P grants Q infrastructure-admin
    let seen = Cell::new(None);
    let asked = Cell::new(0);
    let w = block_on(create_system_role_binding(
        &mem,
        &grant_scope(P, Q, 0xC2),
        &infra_spec(None),
        &idem(P, 8, 0xD8),
        oracle(&asked),
        |a: &SystemGrantAudit| {
            seen.set(Some((a.role, a.first_grant)));
            audit(a)
        },
    ))
    .unwrap();
    assert!(!w.first_grant);
    assert_eq!(
        seen.get(),
        Some((RoleId::from_bytes(INFRA_ADMIN).unwrap(), false))
    );
    let b = binding_row(&mem, 0xC2).unwrap();
    assert_eq!(b.role_id, INFRA_ADMIN.to_vec());
    assert_eq!(b.subject, Some(Subject::PrincipalId(Q.to_vec())));
    assert_eq!(b.granted_by, P.to_vec());
    assert_eq!(b.state, RoleBindingState::Active as i32);
    assert_eq!(
        b.scope.and_then(|s| s.scope_kind()),
        Some(BindingScopeKind::System)
    );
    // Q now holds infrastructure-admin only, which is no super-admin binding: Q grants nothing
    let key = idem(Q, 9, 0xD9);
    assert_eq!(
        code(grant_with(&mem, Q, ROOT, 0xC3, &key, &spec(None))),
        auz::AUZ_DENIED
    );
}

/// The infrastructure-admin first-grant marker (the role-suffixed key of the same family).
fn infra_marker(mem: &Mem) -> Option<RoleFirstGrant> {
    mem.get::<RoleFirstGrant>(
        &grant_scope(ROOT, P, 0x01),
        &SystemFirstGrantRoleKey::new(INFRA_ADMIN).unwrap(),
    )
    .map(|v| v.record)
}

/// S5.8 slice 3, one first grant per role. ALLOW: the root's first grant of infrastructure-admin commits with its own
/// suffixed marker (body role = key suffix), the bare marker untouched, and the root's first grant of super-admin is
/// still open afterwards (the two markers are independent). DENY (nothing written): the root again for either role
/// (`AUZ_DENIED`), a first grant with an expiry (`AUZ_ESCALATION_REJECTED`), and a non-root actor with no binding
/// naming infrastructure-admin (`AUZ_DENIED`), whose first grant never touches the marker.
#[test]
fn s58_the_root_first_grants_infrastructure_admin_once_with_its_own_marker() {
    let mem = store();
    let before = mem.snapshot();
    // DENY: a first grant with an expiry; a non-root actor with no binding
    let key = idem(ROOT, 1, 0xD1);
    assert_eq!(
        code(grant_with(
            &mem,
            ROOT,
            P,
            0xC1,
            &key,
            &infra_spec(Some(1_900_000_000_000_000_000))
        )),
        auz::AUZ_ESCALATION_REJECTED
    );
    let key = idem(Q, 2, 0xD2);
    assert_eq!(
        code(grant_with(&mem, Q, P, 0xC1, &key, &infra_spec(None))),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
    assert!(infra_marker(&mem).is_none() && marker(&mem).is_none());
    // ALLOW: the root's first infrastructure-admin grant
    let key = idem(ROOT, 3, 0xD3);
    let w = grant_with(&mem, ROOT, P, 0xC1, &key, &infra_spec(None)).unwrap();
    assert!(w.first_grant);
    let m = infra_marker(&mem).unwrap();
    assert_eq!(m.0.role_id, INFRA_ADMIN.to_vec());
    assert_eq!(m.0.binding_id, vec![0xC1; 16]);
    assert!(marker(&mem).is_none(), "the bare marker is super-admin's");
    assert_eq!(
        binding_row(&mem, 0xC1).unwrap().role_id,
        INFRA_ADMIN.to_vec()
    );
    let after = mem.snapshot();
    // DENY: the root's second infrastructure-admin first grant
    let key = idem(ROOT, 4, 0xD4);
    assert_eq!(
        code(grant_with(&mem, ROOT, Q, 0xC2, &key, &infra_spec(None))),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), after);
    // ALLOW: super-admin's own first grant is still open (its marker is the bare key)
    grant(&mem, ROOT, Q, 0xC3, 5).unwrap();
    assert!(marker(&mem).is_some());
    assert_eq!(
        infra_marker(&mem).unwrap(),
        m,
        "super-admin's grant leaves the other marker alone"
    );
    // DENY: the root after both
    let after = mem.snapshot();
    let key = idem(ROOT, 6, 0xD6);
    assert_eq!(
        code(grant_with(&mem, ROOT, P, 0xC4, &key, &infra_spec(None))),
        auz::AUZ_DENIED
    );
    assert_eq!(code(grant(&mem, ROOT, P, 0xC4, 7)), auz::AUZ_DENIED);
    assert_eq!(mem.snapshot(), after);
}

/// Mirror of `s42c_of_two_concurrent_first_grants_exactly_one_commits` for infrastructure-admin: both stage against an
/// absent suffixed marker, the first commits, the second's commit is `AUZ_POLICY_CHANGED`; and a grant whose
/// transaction began before another committed reads the marker absent at its start and present when locked:
/// `AUZ_POLICY_CHANGED` before anything is written. Exactly one binding, one marker naming it, one T2 event.
#[test]
fn s58_of_two_concurrent_infrastructure_admin_first_grants_exactly_one_commits() {
    use nv_stx_metadata::authority::MetadataAuthority as _;
    let mem = store();
    let (sa, sb) = (grant_scope(ROOT, P, 0xC1), grant_scope(ROOT, Q, 0xC2));
    let (ka, kb) = (idem(ROOT, 1, 0xD1), idem(ROOT, 2, 0xD2));
    let sp = infra_spec(None);
    let (asked_a, asked_b) = (Cell::new(0), Cell::new(0));
    let mut ta = block_on(mem.begin(&sa, TxnOptions::publication(sa.deadline()))).unwrap();
    let mut tb = block_on(mem.begin(&sb, TxnOptions::publication(sb.deadline()))).unwrap();
    let a = block_on(stage(
        &mut ta,
        &sa,
        pid(P),
        &sp,
        &ka,
        oracle(&asked_a),
        audit,
    ));
    let b = block_on(stage(
        &mut tb,
        &sb,
        pid(Q),
        &sp,
        &kb,
        oracle(&asked_b),
        audit,
    ));
    assert!(a.as_ref().unwrap().first_grant && b.as_ref().unwrap().first_grant);
    block_on(finish(ta, a)).unwrap();
    assert_eq!(code(block_on(finish(tb, b))), auz::AUZ_POLICY_CHANGED);
    assert_eq!(system_bindings(&mem), 1);
    assert_eq!(infra_marker(&mem).unwrap().0.binding_id, vec![0xC1; 16]);
    assert!(marker(&mem).is_none());
    assert_eq!(t2_events(&mem), 1);

    let mem = store();
    let mut tb = block_on(mem.begin(&sb, TxnOptions::publication(sb.deadline()))).unwrap();
    mem.freeze();
    grant_with(&mem, ROOT, P, 0xC1, &ka, &sp).unwrap();
    let before = mem.snapshot();
    let asked = Cell::new(0);
    let b = block_on(stage(&mut tb, &sb, pid(Q), &sp, &kb, oracle(&asked), audit));
    assert_eq!(code(block_on(finish(tb, b))), auz::AUZ_POLICY_CHANGED);
    mem.thaw();
    assert_eq!(mem.snapshot(), before);
}

/// Ownership in key and value at the store: a suffixed marker planted under another role's key, and a role body under
/// the bare key, are refused on read (`MD_VALUE_MALFORMED`), never released; the same body under its own key reads.
#[test]
fn s58_a_marker_body_under_another_roles_key_is_refused_on_read() {
    let mem = store();
    let s = grant_scope(ROOT, P, 0x01);
    let body = RoleFirstGrant(SystemFirstGrant {
        binding_id: vec![0xB1; 16],
        principal_id: P.to_vec(),
        granted_by: ROOT.to_vec(),
        commit_id: vec![0xC1; 16],
        role_id: INFRA_ADMIN.to_vec(),
    });
    let ns_admin_key = SystemFirstGrantRoleKey::new(NS_ADMIN)
        .unwrap()
        .encode(&s)
        .unwrap();
    let bare_key = SystemFirstGrantKey.encode(&s).unwrap();
    let own_key = SystemFirstGrantRoleKey::new(INFRA_ADMIN)
        .unwrap()
        .encode(&s)
        .unwrap();
    plant_system(&mem, ns_admin_key.clone(), &body);
    plant_system(&mem, bare_key.clone(), &body);
    plant_system(&mem, own_key, &body);
    assert!(infra_marker(&mem).is_some());
    // the stored bytes decode (the owner stamp is the system's), and `owns_key`, the hook `check_self_key` and the
    // snapshot reads refuse a mismatch with (`MD_VALUE_MALFORMED`), says no for the two planted under a wrong key
    for key in [&ns_admin_key, &bare_key] {
        let stored = mem.snapshot().get(key).cloned().unwrap();
        let v = crate::authority::decode_record::<RoleFirstGrant>(key, &stored).unwrap();
        assert!(!v.record.owns_key(key).unwrap(), "{key:02x?}");
    }
    let own = SystemFirstGrantRoleKey::new(INFRA_ADMIN)
        .unwrap()
        .encode(&s)
        .unwrap();
    assert!(body.owns_key(&own).unwrap());
}

/// The two Id constants nv-stx-metadata keeps (it has no nv-stx-auth edge) equal the catalogue's.
#[test]
fn s58_the_metadata_crates_role_ids_are_the_catalogues() {
    assert_eq!(
        nv_stx_metadata::records::system_first_grant::SUPER_ADMIN_ROLE_ID,
        nv_stx_auth::catalogue::ROLE_SYSTEM_SUPER_ADMIN
    );
    assert_eq!(
        nv_stx_metadata::records::system_first_grant::INFRASTRUCTURE_ADMIN_ROLE_ID,
        nv_stx_auth::catalogue::ROLE_SYSTEM_INFRASTRUCTURE_ADMIN
    );
    assert_eq!(GRANTABLE_ROLES[0], SUPER_ADMIN);
    assert_eq!(GRANTABLE_ROLES[1], INFRA_ADMIN);
}
