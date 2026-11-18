//! S5.8 slice 2 part D: `write_ingress_group` over the TEST-ONLY in-memory `MetadataAuthority` of `bucket_admin::tests`
//! (never integration evidence, INV-MD-46), whose `IngressGroupsWrite` transactions ask the real `ScopeGate` (and the
//! joined AdminAudit scope's own gate) before every read and write, as `TikvTxn` does. nv-stx5's SEAM-03 rulings (A),
//! (B), (D) and the 0x04 guard; nv-stx7's binding lock. Security-relevant: every DENY is paired with the ALLOW on the
//! same fixture, and every DENY writes nothing (the store byte-identical, no audit row).
//!
//! - ALLOW: a create (`If-Match "0"`, expected absent) stores the group at record revision 1 with exactly one T2 event
//!   in the system's stream (seq 1); a replace at revision 1 moves it to 2 with exactly one more (seq 2); each reads
//!   back through slice 1's `read_ingress_group`; the IngressRevision is server-owned (1, then 2).
//! - DENY: create-only on an existing group, a stale revision and a revision on an absent group are
//!   `ERR_REVISION_CONFLICT`; the principal's generation moved, the principal disabled or absent, the binding revoked
//!   (its row revision bumped) or at another revision, are `AUZ_POLICY_CHANGED`; another purpose's scope or an audit
//!   scope not built of the write's is `MD_SCOPE_VIOLATION` before any transaction; a body naming another group is
//!   refused; two transactions with the same If-Match: exactly one commits.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::time::{Duration, Instant};

use super::tests::group;
use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code};
use nv_stx_errors::Deadline;
use nv_stx_metadata::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{IngressWriteFacts, Record, RecordKey as _};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::role_binding::BindingScope;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{CommitId, PrincipalId, RoleBindingId};

const G1: [u8; 16] = [0x1B; 16];
const ACTOR: [u8; 16] = [0x5A; 16];
const BINDING: [u8; 16] = [0xB1; 16];
const GEN: u64 = 3;
/// The binding row's record revision the evaluation read.
const BREV: u64 = 2;
/// The built-in `system.infrastructure-admin` RoleId (SEAM-14 §3.9 row 3).
const INFRA_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn gid(g: [u8; 16]) -> IngressGroupId {
    IngressGroupId::from_bytes(g).unwrap()
}
fn facts() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: PrincipalId::from_bytes(ACTOR).unwrap(),
        principal_state_generation: GEN,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: BREV,
    }
}
fn write_scope(c: u8) -> MetadataScope {
    MetadataScope::for_test_ingress_groups_write(
        facts(),
        CommitId::from_bytes([c; 16]).unwrap(),
        deadline(),
    )
}

/// Stores `record` at `key` system-owned (all-zero owner) at `rev`, read back through CP-019's own decoder.
fn plant<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, rev: u64) {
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
        record_revision: rev,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    let bytes = encode_value(&kh, &header, &body).unwrap();
    crate::authority::decode_record::<R>(&key, &bytes).unwrap();
    mem.insert_value(key, bytes);
}
/// The actor's system-home Principal `0x04` in `state` at `generation`.
fn plant_principal(mem: &Mem, state: u32, generation: u64) {
    let key = PrincipalKey {
        home: None,
        principal: facts().principal,
    }
    .encode(&write_scope(1))
    .unwrap();
    let record = PrincipalRecord {
        principal_id: ACTOR.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state,
        state_generation: generation,
    };
    plant(mem, key, &record, 1);
}
/// The granting System binding of `subject` in `state`, stored at record revision `rev`.
fn plant_binding(mem: &Mem, subject: [u8; 16], state: RoleBindingState, rev: u64) {
    let b = RoleBinding {
        binding_id: BINDING.to_vec(),
        subject: Some(Subject::PrincipalId(subject.to_vec())),
        role_id: INFRA_ADMIN.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: [0x6B; 16].to_vec(),
        generation: rev,
        state: state as i32,
        not_after_ns: None,
    };
    let key = RoleBindingKey {
        binding: facts().binding,
    }
    .encode(&write_scope(1))
    .unwrap();
    plant(mem, key, &b, rev);
}
/// A store where the actor stands as evaluated: Active at `GEN`, its binding Active at `BREV`.
fn standing() -> Mem {
    let mem = Mem::default();
    plant_principal(&mem, PRINCIPAL_ACTIVE, GEN);
    plant_binding(&mem, ACTOR, RoleBindingState::Active, BREV);
    mem
}

/// The audit draft builder: records each `(prior, next, created)` it was asked for.
fn drafts(
    seen: &RefCell<Vec<(u64, u64, bool)>>,
) -> impl FnOnce(u64, u64, bool) -> Result<(AdminAuditDraft, [u8; 16]), MdError> + '_ {
    move |prior, next, created| {
        seen.borrow_mut().push((prior, next, created));
        Ok((AdminAuditDraft::new(vec![0x5E; 32]), [0xAE; 16]))
    }
}

fn write(
    mem: &Mem,
    c: u8,
    body: &IngressGroup,
    expected: u64,
) -> Result<IngressGroupWritten, MdError> {
    let scope = write_scope(c);
    let audit = MetadataScope::for_admin_audit(&scope).unwrap();
    let seen = RefCell::new(Vec::new());
    block_on(write_ingress_group(
        mem,
        &WriteIngressGroup {
            scope: &scope,
            audit: &audit,
            group: gid(G1),
            body,
            expected_revision: expected,
        },
        drafts(&seen),
    ))
}

/// The system stream's audit events and its head `next_seq` (0: no head).
fn audit_rows(mem: &Mem) -> (usize, u64) {
    let audit = MetadataScope::for_admin_audit(&write_scope(1)).unwrap();
    let events = (1..=8u64)
        .filter(|seq| {
            mem.get::<AdminAuditEvent>(
                &audit,
                &AdminAuditEventKey {
                    partition: 0,
                    seq: *seq,
                },
            )
            .is_some()
        })
        .count();
    let head = mem
        .get::<AdminAuditHead>(&audit, &AdminAuditHeadKey { partition: 0 })
        .map_or(0, |v| v.record.next_seq);
    (events, head)
}

fn read_back(mem: &Mem) -> Option<(IngressGroup, u64)> {
    let s = MetadataScope::for_test_ingress_groups(deadline());
    block_on(read_ingress_group(mem, &s, gid(G1))).unwrap()
}

/// ALLOW: create, then a replace at revision 1; one event per write; GET reads each revision back.
#[test]
fn s58w_a_create_then_a_replace_each_commit_with_exactly_one_event() {
    let mem = standing();
    let w = write(&mem, 0x71, &group(G1, 99), 0).unwrap();
    assert_eq!(
        (w.prior_revision, w.revision, w.created, w.audit_seq),
        (0, 1, true, 1)
    );
    assert_eq!(audit_rows(&mem), (1, 2));
    let (body, rev) = read_back(&mem).unwrap();
    assert_eq!(rev, 1);
    assert_eq!(
        body.revision, 1,
        "the IngressRevision is server-owned, never the caller's 99"
    );
    assert_eq!(
        w.ingress_revision, 1,
        "the answer carries the stored IngressRevision"
    );
    assert_eq!(body.members, group(G1, 1).members);

    let mut next = group(G1, 1);
    next.slow_start_s = 30;
    let seen = RefCell::new(Vec::new());
    let scope = write_scope(0x72);
    let audit = MetadataScope::for_admin_audit(&scope).unwrap();
    let w = block_on(write_ingress_group(
        &mem,
        &WriteIngressGroup {
            scope: &scope,
            audit: &audit,
            group: gid(G1),
            body: &next,
            expected_revision: 1,
        },
        drafts(&seen),
    ))
    .unwrap();
    assert_eq!(*seen.borrow(), vec![(1, 2, false)]);
    assert_eq!(
        (w.prior_revision, w.revision, w.created, w.audit_seq),
        (1, 2, false, 2)
    );
    assert_eq!(audit_rows(&mem), (2, 3));
    let (body, rev) = read_back(&mem).unwrap();
    assert_eq!((rev, body.revision, body.slow_start_s), (2, 2, 30));
    assert_eq!(w.ingress_revision, 2);
}

/// DENY (ruling (D), nv-stx3's 412 cases): create-only on an existing group, a stale revision, a revision on an absent
/// group. Each writes nothing and no event; the matching write on the same store then commits (PRESERVE).
#[test]
fn s58w_a_mismatched_if_match_writes_nothing() {
    let mem = standing();
    assert_eq!(
        code(write(&mem, 0x71, &group(G1, 1), 3)),
        err::ERR_REVISION_CONFLICT,
        "a revision on an absent group"
    );
    assert_eq!(audit_rows(&mem), (0, 0));
    write(&mem, 0x72, &group(G1, 1), 0).unwrap();
    let before = mem.snapshot();
    for (expected, what) in [
        (0, "create-only on an existing group"),
        (2, "a stale revision"),
    ] {
        assert_eq!(
            code(write(&mem, 0x73, &group(G1, 1), expected)),
            err::ERR_REVISION_CONFLICT,
            "{what}"
        );
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
    }
    assert_eq!(audit_rows(&mem), (1, 2));
    write(&mem, 0x74, &group(G1, 1), 1).unwrap();
}

/// DENY (the 0x04 guard, nv-stx7's binding lock): the generation moved, the principal disabled or absent, the binding
/// revoked (row revision bumped), the binding at another revision, another subject's binding. Each writes nothing.
#[test]
fn s58w_a_principal_or_binding_moved_since_the_evaluation_writes_nothing() {
    /// What one case changes in the store after the evaluation.
    type Move = Box<dyn Fn(&Mem)>;
    let disabled: u32 = PRINCIPAL_ACTIVE + 1;
    let cases: [(&str, Move); 6] = [
        (
            "generation moved",
            Box::new(|m| plant_principal(m, PRINCIPAL_ACTIVE, GEN + 1)),
        ),
        (
            "principal disabled",
            Box::new(move |m| plant_principal(m, disabled, GEN)),
        ),
        (
            "binding revoked",
            Box::new(|m| plant_binding(m, ACTOR, RoleBindingState::Revoked, BREV + 1)),
        ),
        (
            "binding at another revision",
            Box::new(|m| plant_binding(m, ACTOR, RoleBindingState::Active, BREV + 1)),
        ),
        (
            "another subject's binding",
            Box::new(|m| plant_binding(m, [0x6B; 16], RoleBindingState::Active, BREV)),
        ),
        (
            "binding revoked at the same revision",
            Box::new(|m| plant_binding(m, ACTOR, RoleBindingState::Revoked, BREV)),
        ),
    ];
    for (what, moved) in cases {
        let mem = standing();
        moved(&mem);
        let before = mem.snapshot();
        assert_eq!(
            code(write(&mem, 0x71, &group(G1, 1), 0)),
            auz::AUZ_POLICY_CHANGED,
            "{what}"
        );
        assert_eq!(mem.snapshot(), before, "{what}: nothing written");
        assert_eq!(audit_rows(&mem), (0, 0), "{what}: no event");
    }
    // the principal absent
    let mem = Mem::default();
    plant_binding(&mem, ACTOR, RoleBindingState::Active, BREV);
    assert_eq!(
        code(write(&mem, 0x71, &group(G1, 1), 0)),
        auz::AUZ_POLICY_CHANGED
    );
    // PRESERVE: unchanged state commits
    write(&standing(), 0x71, &group(G1, 1), 0).unwrap();
}

/// DENY: another purpose's scope, an audit scope that is not the write's (a tenant's, another commit's), a body naming
/// another group. Nothing begins or is written.
#[test]
fn s58w_only_the_write_scope_with_its_own_audit_scope_writes() {
    let mem = standing();
    let read = MetadataScope::for_test_ingress_groups(deadline());
    let scope = write_scope(0x71);
    let audit = MetadataScope::for_admin_audit(&scope).unwrap();
    let begins = mem.begins();
    let body = group(G1, 1);
    let run = |scope: &MetadataScope, audit: &MetadataScope, body: &IngressGroup| {
        let seen = RefCell::new(Vec::new());
        block_on(write_ingress_group(
            &mem,
            &WriteIngressGroup {
                scope,
                audit,
                group: gid(G1),
                body,
                expected_revision: 0,
            },
            drafts(&seen),
        ))
    };
    assert_eq!(code(run(&read, &audit, &body)), md::MD_SCOPE_VIOLATION);
    let tenant_audit = MetadataScope::for_test_admin_audit(
        Some(nv_stx_types::id::TenantId::from_bytes([1; 16]).unwrap()),
        CommitId::from_bytes([0x71; 16]).unwrap(),
        deadline(),
    );
    assert_eq!(
        code(run(&scope, &tenant_audit, &body)),
        md::MD_SCOPE_VIOLATION
    );
    let other_commit = MetadataScope::for_admin_audit(&write_scope(0x72)).unwrap();
    assert_eq!(
        code(run(&scope, &other_commit, &body)),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(mem.begins(), begins, "refused before any transaction");
    let before = mem.snapshot();
    let mut foreign = group(G1, 1);
    foreign.group_id = vec![0x2B; 16];
    assert!(
        run(&scope, &audit, &foreign).is_err(),
        "a body naming another group"
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE
    run(&scope, &audit, &body).unwrap();
}

/// ruling (D): two transactions with the same If-Match; exactly one commits, and only its event is stored.
#[test]
fn s58w_two_writes_at_the_same_revision_commit_exactly_once() {
    let mem = standing();
    write(&mem, 0x70, &group(G1, 1), 0).unwrap();
    let staged = |c: u8| {
        let scope = write_scope(c);
        let audit = MetadataScope::for_admin_audit(&scope).unwrap();
        let mut txn =
            block_on(mem.begin(&scope, TxnOptions::publication(scope.deadline()))).unwrap();
        let seen = RefCell::new(Vec::new());
        let body = group(G1, 1);
        block_on(stage_write_ingress_group(
            &mut txn,
            &WriteIngressGroup {
                scope: &scope,
                audit: &audit,
                group: gid(G1),
                body: &body,
                expected_revision: 1,
            },
            drafts(&seen),
        ))
        .unwrap();
        txn
    };
    let (a, b) = (staged(0x71), staged(0x72));
    let first = block_on(a.commit(None));
    let second = block_on(b.commit(None));
    assert_eq!(
        usize::from(first.is_ok()) + usize::from(second.is_ok()),
        1,
        "exactly one commits: {first:?} {second:?}"
    );
    assert_eq!(read_back(&mem).unwrap().1, 2);
    assert_eq!(
        audit_rows(&mem),
        (2, 3),
        "the create's event and one replace's"
    );
}
