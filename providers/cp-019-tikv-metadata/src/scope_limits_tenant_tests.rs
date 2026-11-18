//! S4.2-B (WP-D3-02 task 5) unit half: `put_tenant_limits` over the TEST-ONLY in-memory `MetadataAuthority` of
//! `bucket_admin::tests` (never integration evidence, INV-MD-46), whose tenant-target `LimitsAdmin` transactions ask the
//! real `ScopeGate` before every read and write. Security-relevant (SEAM-21 INV-ADM-19, SEAM-14 INV-AUZ-17): every
//! DENY is paired with the ALLOW on the same fixture, and every DENY writes nothing (store byte-identical).
//!
//! - ALLOW: an actor with an Active System-scope `system.super-admin` binding and an Active system-home `0x04` at its
//!   session's generation sets the tenant's ceiling: generation 1, exactly one T2 event (head seq 1, head moved to 2),
//!   one AdminIdempotency record naming that seq; a replay answers the stored outcome and writes nothing; the decision
//!   saw exactly the actor's own locked bindings.
//! - DENY: the tenant's Active root (a tenant-home principal, no system-home `0x04`), `AUZ_DENIED` before the decision
//!   is asked; a binding revoked after the range read (the locked row is the one decided on), `AUZ_DENIED`; a principal
//!   moved since its session (the decision's `AUZ_POLICY_CHANGED`, nv-stx7's ruling F; its retry at the new generation
//!   commits, or is `AUZ_DENIED` once the binding is revoked); a `system.infrastructure-admin` binding only and
//!   another principal's super-admin binding, `AUZ_DENIED`; a stale `If-Match`, `ERR_REVISION_CONFLICT`; a namespace
//!   target or another actor's scope, `MD_SCOPE_VIOLATION` before any transaction; an unknown or suspended tenant,
//!   `ERR_CONCEALED_NOT_FOUND` (review M1); a System row that does not stand, `AUZ_DEPENDENCY_UNAVAILABLE` with the
//!   decision never asked (ruling D (c)); another actor's same Idempotency-Key never replays the first actor's outcome.
//! - `append_admin_audit` admits the tenant target's `LimitsAdmin` scope and refuses a namespace target's and another
//!   purpose's, before anything is read.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use std::cell::RefCell;
use std::time::{Duration, Instant};

use super::*;
use crate::bucket_admin::tests::{Mem, block_on, code, commit};
use crate::scope_limits::tests::owner_rows;
use nv_stx_admission::{BurstPolicy, LimitValue};
use nv_stx_errors::Deadline;
use nv_stx_metadata::admin_audit::{AdminAuditEventKey, AdminAuditHeadKey};
use nv_stx_metadata::authority::{Record, RecordKey as _, RoleBindingKey};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::cluster_session::PRINCIPAL_ACTIVE;
use nv_stx_metadata::records::role_binding::{BindingScope, BindingScopeKind, RoleBindingState};
use nv_stx_metadata::records::tenant_record::TENANT_ACTIVE;
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::id::{RoleBindingId, TenantId};

use crate::namespace_profile::ProfileIdempotency;

const T: [u8; 16] = [1; 16];
const ACTOR: [u8; 16] = [0x5A; 16];
const OTHER: [u8; 16] = [0x6B; 16];
const GEN: u64 = 3;
/// The built-in `system.super-admin` RoleId (SEAM-14 §3.9 row 1: fourteen zero bytes, `01 01`).
const SUPER_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01];
/// The built-in `system.infrastructure-admin` RoleId (row 3).
const INFRA_ADMIN: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x03];
const BINDING: [u8; 16] = [0xB1; 16];

fn tenant() -> TenantId {
    TenantId::from_bytes(T).unwrap()
}
fn pid(b: [u8; 16]) -> PrincipalId {
    PrincipalId::from_bytes(b).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(5))
}
fn tenant_scope(who: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_limits_admin(tenant(), None, commit(0x71), deadline(), Some(pid(who)))
}
fn bytes(max: u64) -> LimitsPatch {
    LimitsPatch {
        set: vec![(
            DimensionCode::LOGICAL_TOTAL_BYTES,
            LimitTerms {
                ceiling: LimitValue::Max(max),
                guaranteed: 0,
                burst: BurstPolicy::None,
            },
        )],
        unset: vec![],
    }
}
fn idem(who: [u8; 16], fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        actor: pid(who),
        key_fingerprint: fp.to_be_bytes(),
        binding_digest: [d; 32],
        operation: "tenants.limits.update".into(),
        committed_unix_ms: 1_800_000_000_000,
        principal_state_generation: GEN,
    }
}

/// Stores `record` at `key` system-owned (all-zero owner) at `rev`, read back through CP-019's own decoder.
fn plant_system<R: Record>(mem: &Mem, key: Vec<u8>, record: &R, rev: u64) {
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
/// `who`'s system-home Principal `0x04`, Active at `generation`.
fn plant_system_principal(mem: &Mem, who: [u8; 16], generation: u64) {
    let key = PrincipalKey {
        home: None,
        principal: pid(who),
    }
    .encode(&tenant_scope(who))
    .unwrap();
    let record = PrincipalRecord {
        principal_id: who.to_vec(),
        kind: 1,
        home_tenant_id: Vec::new(),
        state: PRINCIPAL_ACTIVE,
        state_generation: generation,
    };
    plant_system(mem, key, &record, 1);
}
/// A System-scope binding `id` of `who` to `role`, in `state`, stored at `rev`.
fn plant_binding(
    mem: &Mem,
    id: [u8; 16],
    who: [u8; 16],
    role: [u8; 16],
    state: RoleBindingState,
    rev: u64,
) {
    let b = RoleBinding {
        binding_id: id.to_vec(),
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
        granted_by: OTHER.to_vec(),
        generation: rev,
        state: state as i32,
        not_after_ns: None,
    };
    let key = RoleBindingKey {
        binding: RoleBindingId::from_bytes(id).unwrap(),
    }
    .encode(&tenant_scope(ACTOR))
    .unwrap();
    plant_system(mem, key, &b, rev);
}
/// A store holding the tenant (its root `OTHER`) and a super administrator `ACTOR`.
fn super_admin_store() -> Mem {
    let mem = Mem::default();
    owner_rows(
        &mem,
        pid(OTHER),
        TENANT_ACTIVE,
        pid(OTHER),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    plant_system_principal(&mem, ACTOR, GEN);
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    mem
}

/// The test's SEAM-14 oracle in place of storage's `decide_timed` (whose own tests hold its rules): the subject Active
/// at its session's generation, else `AUZ_POLICY_CHANGED` (nv-stx7's ruling F); an Active System binding of its own to
/// `system.super-admin`, else `AUZ_DENIED`. It records the facts it was given.
fn oracle(
    seen: &RefCell<Option<SystemAuthzFacts>>,
) -> impl Fn(&SystemAuthzFacts) -> Result<(), ErrorCode> + '_ {
    oracle_at(seen, GEN)
}
/// [`oracle`] for a session verified at `psg`.
fn oracle_at(
    seen: &RefCell<Option<SystemAuthzFacts>>,
    psg: u64,
) -> impl Fn(&SystemAuthzFacts) -> Result<(), ErrorCode> + '_ {
    move |f| {
        *seen.borrow_mut() = Some(f.clone());
        let p = f.principal.as_ref().ok_or(auz::AUZ_DENIED)?;
        if p.record.state != PRINCIPAL_ACTIVE || p.record.state_generation != psg {
            return Err(auz::AUZ_POLICY_CHANGED);
        }
        let granted = f.bindings.iter().any(|b| {
            b.record.state == RoleBindingState::Active as i32
                && b.record.role_id.as_slice() == SUPER_ADMIN
                && matches!(&b.record.subject, Some(Subject::PrincipalId(s)) if s.as_slice() == p.record.principal_id.as_slice())
        });
        if granted {
            Ok(())
        } else {
            Err(auz::AUZ_DENIED)
        }
    }
}
fn audit(from: u64, to: u64) -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
    Ok((
        AdminAuditDraft::new(format!("tenant limits {from}->{to}").into_bytes()),
        [0xAE; 16],
    ))
}
/// (S4.19 envelope refresh) The envelope-refresh scope of `who`'s tenant change: its own CommitId, never the doc
/// write's.
fn refresh_scope(who: [u8; 16]) -> MetadataScope {
    MetadataScope::for_test_budget_envelope_refresh(tenant(), pid(who), commit(0x7E), deadline())
}
/// The ENVELOPE step's scope and record facts.
fn refresh_of(s: &MetadataScope) -> crate::budget_grant::EnvelopeRefresh<'_> {
    crate::budget_grant::EnvelopeRefresh {
        scope: s,
        audit: crate::budget_grant::IssueAuditContext {
            event_id: nv_stx_types::id::AuditEventId::from_bytes([0xA8; 16]).unwrap(),
            occurred_ns: 1_800_000_000_000_000_000,
            node: [0x0D; 16],
            boot_epoch: 1,
            request_id: [0x52; 16],
            idempotency_digest: None,
        },
    }
}
fn put(
    mem: &Mem,
    who: [u8; 16],
    expected: u64,
    key: &ProfileIdempotency,
    seen: &RefCell<Option<SystemAuthzFacts>>,
) -> Result<TenantLimitsWritten, MdError> {
    put_patch(mem, who, expected, key, &bytes(1 << 40), seen)
}
/// [`put`] of `patch`.
fn put_patch(
    mem: &Mem,
    who: [u8; 16],
    expected: u64,
    key: &ProfileIdempotency,
    patch: &LimitsPatch,
    seen: &RefCell<Option<SystemAuthzFacts>>,
) -> Result<TenantLimitsWritten, MdError> {
    let s = tenant_scope(who);
    let r = refresh_scope(who);
    let registry = DimensionRegistry::production();
    block_on(put_tenant_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: expected,
            patch,
            registry: &registry,
            idem: key,
        },
        &refresh_of(&r),
        oracle(seen),
        audit,
    ))
}
fn doc_generation(mem: &Mem) -> u64 {
    mem.get::<LimitsConfigDocument>(&tenant_scope(ACTOR), &LimitsConfigKey::tenant(tenant()))
        .map_or(0, |v| v.record.configured_generation)
}
fn t2_events(mem: &Mem) -> usize {
    let s = tenant_scope(ACTOR);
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

/// ALLOW: the super administrator's change commits its document, exactly one T2 event and one AdminIdempotency record;
/// the decision saw exactly the actor's own locked binding; a replay answers the first outcome and writes nothing.
#[test]
fn s42b_a_super_administrator_sets_the_tenants_limits_with_one_t2_event() {
    let mem = super_admin_store();
    // another principal's super-admin binding is read by the range, never handed to the decision
    plant_binding(
        &mem,
        [0xB2; 16],
        OTHER,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let seen = RefCell::new(None);
    let w = put(&mem, ACTOR, 0, &idem(ACTOR, 7, 0xD1), &seen).unwrap();
    assert_eq!(w.generation, 1);
    assert_eq!(w.audit_seq, 1);
    assert_eq!(w.audit_event_id, [0xAE; 16]);
    assert!(!w.replayed);
    assert_eq!(doc_generation(&mem), 1);
    assert_eq!(t2_events(&mem), 1, "exactly one T2 event in the commit");
    let s = tenant_scope(ACTOR);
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
                actor_id: ACTOR,
                idem_key: idem_key_of(&7u64.to_be_bytes()),
            },
        )
        .unwrap()
        .record
        .0;
    assert_eq!(
        (
            rec.etag_revision,
            rec.audit_partition,
            rec.audit_commit_order
        ),
        (Some(1), 0, 1)
    );
    let facts = seen.borrow().clone().unwrap();
    assert_eq!(
        facts.bindings.len(),
        1,
        "only the actor's own binding is decided on"
    );
    assert_eq!(facts.bindings[0].record.binding_id, BINDING.to_vec());
    // the replay: the stored outcome, nothing written
    let before = mem.snapshot();
    let r = put(&mem, ACTOR, 0, &idem(ACTOR, 7, 0xD1), &RefCell::new(None)).unwrap();
    assert_eq!((r.generation, r.audit_seq, r.replayed), (1, 1, true));
    assert_eq!(mem.snapshot(), before, "a replay writes nothing");
    // a second change moves the generation and appends the second event
    let w2 = put(&mem, ACTOR, 1, &idem(ACTOR, 8, 0xD2), &RefCell::new(None)).unwrap();
    assert_eq!((w2.generation, w2.audit_seq), (2, 2));
    assert_eq!(t2_events(&mem), 2);
    // the same key with another digest
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            2,
            &idem(ACTOR, 7, 0xEE),
            &RefCell::new(None)
        )),
        err::ERR_IDEMPOTENCY_KEY_REUSED
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: the tenant's Active root (TenantAdministrator, tenant-home, no system-home `0x04`) is `AUZ_DENIED` before the
/// decision is asked, with no document, no T2 event and no AdminIdempotency record. PRESERVE: the super administrator
/// on the same store succeeds.
#[test]
fn s42b_the_tenant_root_is_refused_and_nothing_is_written() {
    let mem = super_admin_store();
    let before = mem.snapshot();
    let seen = RefCell::new(None);
    assert_eq!(
        code(put(&mem, OTHER, 0, &idem(OTHER, 9, 0xD1), &seen)),
        auz::AUZ_DENIED
    );
    assert!(
        seen.borrow().is_none(),
        "the decision is never asked for a tenant-home principal"
    );
    assert_eq!(mem.snapshot(), before, "no 0x09, no T2 event, no 0x0B");
    assert_eq!((doc_generation(&mem), t2_events(&mem)), (0, 0));
    put(&mem, ACTOR, 0, &idem(ACTOR, 9, 0xD1), &RefCell::new(None)).unwrap();
}

/// DENY: a binding revoked after the range read and before the write: the range sees it Active (the frozen snapshot),
/// the locking read sees it Revoked, and the decision is taken on the locked row: `AUZ_DENIED`, nothing written.
/// PRESERVE: once the store holds an Active binding again (a new one), the change commits.
#[test]
fn s42b_a_binding_revoked_between_the_read_and_the_write_is_refused() {
    let mem = super_admin_store();
    mem.freeze();
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Revoked,
        2,
    );
    let before = mem.snapshot();
    let seen = RefCell::new(None);
    assert_eq!(
        code(put(&mem, ACTOR, 0, &idem(ACTOR, 11, 0xD1), &seen)),
        auz::AUZ_DENIED
    );
    let facts = seen.borrow().clone().unwrap();
    assert_eq!(
        facts.bindings[0].revision, 2,
        "the locked row, not the snapshot's"
    );
    assert_eq!(mem.snapshot(), before);
    mem.thaw();
    plant_binding(
        &mem,
        [0xB3; 16],
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    put(&mem, ACTOR, 0, &idem(ACTOR, 11, 0xD1), &RefCell::new(None)).unwrap();
}

/// DENY: a principal moved since its session (the decision's `AUZ_POLICY_CHANGED`, nv-stx7's ruling F; it was
/// `AUZ_TOKEN_INVALID` before the ruling), a `system.infrastructure-admin` binding only, and an empty System scope
/// (`AUZ_DENIED`); each writes nothing.
#[test]
fn s42b_no_super_admin_binding_or_a_moved_principal_is_refused() {
    let mem = super_admin_store();
    plant_system_principal(&mem, ACTOR, GEN + 1);
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 12, 0xD1),
            &RefCell::new(None)
        )),
        auz::AUZ_POLICY_CHANGED
    );
    assert_eq!(mem.snapshot(), before);

    let mem = Mem::default();
    plant_system_principal(&mem, ACTOR, GEN);
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        INFRA_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 13, 0xD1),
            &RefCell::new(None)
        )),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);

    let mem = Mem::default();
    plant_system_principal(&mem, ACTOR, GEN);
    plant_binding(
        &mem,
        [0xB2; 16],
        OTHER,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 14, 0xD1),
            &RefCell::new(None)
        )),
        auz::AUZ_DENIED,
        "another principal's binding grants nothing"
    );
    assert_eq!(mem.snapshot(), before);
}

/// DENY: a stale or future `If-Match` is `ERR_REVISION_CONFLICT` and writes nothing; PRESERVE: the right one commits.
#[test]
fn s42b_an_if_match_mismatch_is_a_revision_conflict() {
    let mem = super_admin_store();
    let before = mem.snapshot();
    for wrong in [1, 5] {
        assert_eq!(
            code(put(
                &mem,
                ACTOR,
                wrong,
                &idem(ACTOR, 20 + wrong, 0xD1),
                &RefCell::new(None)
            )),
            err::ERR_REVISION_CONFLICT
        );
    }
    assert_eq!(mem.snapshot(), before);
    put(&mem, ACTOR, 0, &idem(ACTOR, 30, 0xD1), &RefCell::new(None)).unwrap();
}

/// DENY before any transaction: a namespace target's scope, a scope of another actor and a session generation of 0.
/// PRESERVE: `put_namespace_limits` still refuses a tenant target `ERR_FEATURE_PLANNED`.
#[test]
fn s42b_only_a_tenant_target_scope_of_the_actor_reaches_the_write() {
    let mem = super_admin_store();
    let registry = DimensionRegistry::production();
    let patch = bytes(1 << 30);
    let key = idem(ACTOR, 40, 0xD1);
    let ns_scope = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap()),
        commit(0x71),
        deadline(),
        Some(pid(ACTOR)),
    );
    let other = tenant_scope(OTHER);
    for s in [&ns_scope, &other] {
        let r = block_on(put_tenant_limits(
            &mem,
            &PutScopeLimitsRequest {
                scope: s,
                expected_generation: 0,
                patch: &patch,
                registry: &registry,
                idem: &key,
            },
            &refresh_of(&refresh_scope(ACTOR)),
            |_: &SystemAuthzFacts| Ok(()),
            audit,
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    }
    let mut zero = idem(ACTOR, 41, 0xD1);
    zero.principal_state_generation = 0;
    let s = tenant_scope(ACTOR);
    let r = block_on(put_tenant_limits(
        &mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: 0,
            patch: &patch,
            registry: &registry,
            idem: &zero,
        },
        &refresh_of(&refresh_scope(ACTOR)),
        |_: &SystemAuthzFacts| Ok(()),
        audit,
    ));
    assert_eq!(code(r), err::ERR_MALFORMED_MESSAGE);
    assert_eq!(mem.begins(), 0, "every refusal came before a transaction");
}

/// [`put`] for `key`'s session generation, with `decide` as the decision.
fn put_deciding<D>(
    mem: &Mem,
    who: [u8; 16],
    expected: u64,
    key: &ProfileIdempotency,
    decide: D,
) -> Result<TenantLimitsWritten, MdError>
where
    D: Fn(&SystemAuthzFacts) -> Result<(), ErrorCode>,
{
    let s = tenant_scope(who);
    let registry = DimensionRegistry::production();
    block_on(put_tenant_limits(
        mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: expected,
            patch: &bytes(1 << 40),
            registry: &registry,
            idem: key,
        },
        &refresh_of(&refresh_scope(who)),
        decide,
        audit,
    ))
}
fn idem_record(mem: &Mem, who: [u8; 16], fp: u64) -> Option<IdempotencyRecord> {
    mem.get::<AdminIdempotencyRecord>(
        &tenant_scope(who),
        &AdminIdempotencyKey {
            actor_id: who,
            idem_key: idem_key_of(&fp.to_be_bytes()),
        },
    )
    .map(|v| v.record.0)
}

/// Review M1: the tenant must exist and be Active. DENY with `ERR_CONCEALED_NOT_FOUND` (the namespace route's code for
/// an unknown or inactive namespace) and nothing written: a super administrator's change of an unknown tenant ID, and of
/// a suspended tenant. A principal that is no super administrator learns nothing of the tenant: it is `AUZ_DENIED`
/// first. PRESERVE: the Active tenant's change commits.
#[test]
fn s42b_m1_an_unknown_or_inactive_tenant_is_not_found_and_nothing_is_written() {
    use nv_stx_metadata::records::tenant_record::TENANT_SUSPENDED;
    // no TenantRecord at all: an unknown tenant ID
    let mem = Mem::default();
    plant_system_principal(&mem, ACTOR, GEN);
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 60, 0xD1),
            &RefCell::new(None)
        )),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before, "no 0x09, no T2 event, no 0x0B");
    assert_eq!((doc_generation(&mem), t2_events(&mem)), (0, 0));
    assert!(idem_record(&mem, ACTOR, 60).is_none());
    // not a super administrator: the deny, never the tenant's absence
    assert_eq!(
        code(put_deciding(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 61, 0xD1),
            |_: &SystemAuthzFacts| Err(auz::AUZ_DENIED)
        )),
        auz::AUZ_DENIED
    );
    // a suspended tenant
    let mem = Mem::default();
    owner_rows(
        &mem,
        pid(OTHER),
        TENANT_SUSPENDED,
        pid(OTHER),
        PRINCIPAL_ACTIVE,
        GEN,
    );
    plant_system_principal(&mem, ACTOR, GEN);
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 62, 0xD1),
            &RefCell::new(None)
        )),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(mem.snapshot(), before);
    // PRESERVE: the Active tenant
    let mem = super_admin_store();
    put(&mem, ACTOR, 0, &idem(ACTOR, 63, 0xD1), &RefCell::new(None)).unwrap();
    assert_eq!(doc_generation(&mem), 1);
}

/// nv-stx7's ruling F: the principal's generation bumped after its session was validated and inside the write's
/// transaction (the locked `0x04` read sees the bump while unlocked reads are frozen) is `AUZ_POLICY_CHANGED`, nothing
/// written. The retry, on a session verified at the new generation, is decided fresh: it commits while the binding
/// stands, and is `AUZ_DENIED` once the move came with the binding's revocation.
#[test]
fn s42b_f_a_generation_bump_inside_the_transaction_is_policy_changed_and_the_retry_is_decided_fresh()
 {
    let mem = super_admin_store();
    mem.freeze();
    plant_system_principal(&mem, ACTOR, GEN + 1);
    let before = mem.snapshot();
    let seen = RefCell::new(None);
    assert_eq!(
        code(put_deciding(
            &mem,
            ACTOR,
            0,
            &idem(ACTOR, 70, 0xD1),
            oracle_at(&seen, GEN)
        )),
        auz::AUZ_POLICY_CHANGED
    );
    assert_eq!(
        seen.borrow()
            .as_ref()
            .unwrap()
            .principal
            .as_ref()
            .unwrap()
            .record
            .state_generation,
        GEN + 1,
        "decided on the locked row"
    );
    assert_eq!(mem.snapshot(), before);
    mem.thaw();
    // the retry at the new generation passes
    let mut again = idem(ACTOR, 71, 0xD1);
    again.principal_state_generation = GEN + 1;
    let w = put_deciding(
        &mem,
        ACTOR,
        0,
        &again,
        oracle_at(&RefCell::new(None), GEN + 1),
    )
    .unwrap();
    assert_eq!((w.generation, w.replayed), (1, false));
    // a bump that came with the binding's revocation: the retry is denied for that reason
    plant_system_principal(&mem, ACTOR, GEN + 2);
    plant_binding(
        &mem,
        BINDING,
        ACTOR,
        SUPER_ADMIN,
        RoleBindingState::Revoked,
        2,
    );
    let mut third = idem(ACTOR, 72, 0xD1);
    third.principal_state_generation = GEN + 2;
    let before = mem.snapshot();
    assert_eq!(
        code(put_deciding(
            &mem,
            ACTOR,
            1,
            &third,
            oracle_at(&RefCell::new(None), GEN + 2)
        )),
        auz::AUZ_DENIED
    );
    assert_eq!(mem.snapshot(), before);
}

/// nv-stx3's ruling I: an Idempotency-Key replayed under a DIFFERENT actor never matches the first actor's
/// AdminIdempotency `0x0B` entry (the record is keyed by its actor). Two super administrators send the same key
/// fingerprint and binding digest: the second is not answered the first's outcome; at the first's `If-Match` it is a
/// revision conflict, at the current one it commits its own generation, T2 event and record, and the first actor's
/// record is untouched. The first actor's own replay still answers its stored outcome.
#[test]
fn s42b_i_another_actors_same_idempotency_key_never_replays_the_first() {
    const SECOND: [u8; 16] = [0x7C; 16];
    let mem = super_admin_store();
    plant_system_principal(&mem, SECOND, GEN);
    plant_binding(
        &mem,
        [0xB4; 16],
        SECOND,
        SUPER_ADMIN,
        RoleBindingState::Active,
        1,
    );
    let first = put(&mem, ACTOR, 0, &idem(ACTOR, 80, 0xD1), &RefCell::new(None)).unwrap();
    assert_eq!((first.generation, first.audit_seq), (1, 1));
    // the same key and digest under SECOND, at ACTOR's If-Match: not a replay, a revision conflict
    let before = mem.snapshot();
    assert_eq!(
        code(put(
            &mem,
            SECOND,
            0,
            &idem(SECOND, 80, 0xD1),
            &RefCell::new(None)
        )),
        err::ERR_REVISION_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    // at the current If-Match: its own commit
    let second = put(
        &mem,
        SECOND,
        1,
        &idem(SECOND, 80, 0xD1),
        &RefCell::new(None),
    )
    .unwrap();
    assert_eq!(
        (second.generation, second.audit_seq, second.replayed),
        (2, 2, false)
    );
    assert_eq!(t2_events(&mem), 2);
    let a = idem_record(&mem, ACTOR, 80).unwrap();
    let b = idem_record(&mem, SECOND, 80).unwrap();
    assert_eq!((a.etag_revision, a.audit_commit_order), (Some(1), 1));
    assert_eq!((b.etag_revision, b.audit_commit_order), (Some(2), 2));
    assert_eq!(b.actor_id, SECOND.to_vec());
    // ACTOR's replay still answers its own first outcome
    let r = put(&mem, ACTOR, 0, &idem(ACTOR, 80, 0xD1), &RefCell::new(None)).unwrap();
    assert_eq!((r.generation, r.audit_seq, r.replayed), (1, 1, true));
}

/// nv-stx7's ruling D (c): a System read that fails or stops short is never decided on. A System `0x06` row stored
/// under another binding's key fails the read: `AUZ_DEPENDENCY_UNAVAILABLE`, the decision never asked, nothing
/// written. The mapping keeps `MD_QUORUM_UNAVAILABLE` on quorum loss and turns the scan bound and a malformed row into
/// `AUZ_DEPENDENCY_UNAVAILABLE`, never an allow or a deny.
#[test]
fn s42b_d_a_system_read_that_does_not_stand_is_never_decided_on() {
    let mem = super_admin_store();
    let stray = RoleBinding {
        binding_id: BINDING.to_vec(),
        subject: Some(Subject::PrincipalId(ACTOR.to_vec())),
        role_id: SUPER_ADMIN.to_vec(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::System as i32,
            tenant_id: Vec::new(),
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: OTHER.to_vec(),
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    let key = RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB9; 16]).unwrap(),
    }
    .encode(&tenant_scope(ACTOR))
    .unwrap();
    plant_system(&mem, key, &stray, 1);
    let before = mem.snapshot();
    let seen = RefCell::new(None);
    assert_eq!(
        code(put(&mem, ACTOR, 0, &idem(ACTOR, 90, 0xD1), &seen)),
        auz::AUZ_DEPENDENCY_UNAVAILABLE
    );
    assert!(seen.borrow().is_none(), "no decision on a partial read");
    assert_eq!(mem.snapshot(), before);
    for (from, to) in [
        (md::MD_QUORUM_UNAVAILABLE, md::MD_QUORUM_UNAVAILABLE),
        (md::MD_BOUND_EXCEEDED, auz::AUZ_DEPENDENCY_UNAVAILABLE),
        (md::MD_VALUE_MALFORMED, auz::AUZ_DEPENDENCY_UNAVAILABLE),
    ] {
        assert_eq!(
            super::system_rows_unread(NvStxError::builder(from).build()).code(),
            to
        );
    }
}

/// `append_admin_audit`: ALLOW under a tenant target's `LimitsAdmin` scope (seq 1); DENY under a namespace target's
/// `LimitsAdmin` scope and an `ObjectIo` scope, before anything is read.
#[test]
fn s42b_append_admin_audit_admits_a_tenant_limits_scope_only() {
    use nv_stx_metadata::authority::MetadataAuthority as _;
    let mem = Mem::default();
    let tenant_s = tenant_scope(ACTOR);
    let mut txn =
        block_on(mem.begin(&tenant_s, TxnOptions::publication(tenant_s.deadline()))).unwrap();
    let at = block_on(append_admin_audit(
        &mut txn,
        &tenant_s,
        AdminAuditDraft::new(vec![0x5E; 32]),
    ))
    .unwrap();
    assert_eq!((at.partition, at.seq), (0, 1));
    let ns_s = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(nv_stx_types::id::NamespaceId::from_bytes([2; 16]).unwrap()),
        commit(0x71),
        deadline(),
        Some(pid(ACTOR)),
    );
    let io = crate::bucket_admin::tests::scope(2, 0x5A, None);
    for s in [&ns_s, &io] {
        let reads = mem.reads();
        let mut txn = block_on(mem.begin(s, TxnOptions::publication(s.deadline()))).unwrap();
        assert_eq!(
            code(block_on(append_admin_audit(
                &mut txn,
                s,
                AdminAuditDraft::new(vec![0x5E; 32])
            ))),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(mem.reads(), reads, "refused before any read");
    }
}

// (S4.19 envelope refresh) the tenant change's ENVELOPE step, on this file's fixture
#[cfg(test)]
#[path = "scope_limits_envelope_tests.rs"]
mod envelope_tests;
