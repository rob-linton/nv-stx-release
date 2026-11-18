//! S4.19 envelope refresh (SEAM-21 §3.8.3 enforced-first for a TENANT limits change; owed by T3): `put_tenant_limits`
//! brings the tenant envelope to the candidate document's ceilings in its own `BudgetGrantAdmin` transaction before the
//! document is written. Over the TEST-ONLY in-memory `MetadataAuthority` (never integration evidence, INV-MD-46), whose
//! transactions ask the real `ScopeGate`. Security-relevant (SEAM-21 INV-ADM-04, tenancy): every DENY is paired with an
//! ALLOW on the same fixture, and every DENY leaves the store byte-identical.
//!
//! The fixture: the super administrator's first change sets the tenant ceiling (`logical_total_bytes`) to 10 000 with
//! no envelope yet; then the envelope as the tenant's first namespace grant would have bootstrapped it from that
//! document, and three NamespaceGrants: namespace 2 `Accepted` 4000, namespace 3 `Issued` 3000 (Σ counted 7000) and
//! namespace 4 `Reclaimed` 9000 (not counted).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use super::*;
use crate::budget_grant::{EnvelopeRefresh, envelope_amounts};
use nv_stx_metadata::authority::{
    BudgetGrantKey, InfraAuditEventKey, InfraAuditEventRow, Versioned,
};
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::budget_grant::{
    BudgetGrant, GRANT_KIND_NAMESPACE, GRANT_KIND_TENANT_ENVELOPE, GRANT_STATE_ACCEPTED,
    GRANT_STATE_ISSUED, GRANT_STATE_RECLAIMED, GrantAmount,
};
use nv_stx_telemetry::audit::kinds::ADM_BUDGET_GRANT_ISSUED;
use nv_stx_telemetry::audit::proto::audit_details::Details;
use nv_stx_types::id::NamespaceId;

const ENVELOPE_ID: [u8; 16] = [0xE7; 16];

fn max_of(n: u64) -> Vec<u8> {
    LimitValue::Max(n).to_bytes()
}
/// The envelope's `logical_total_bytes` (0x0004) amount.
fn bytes_amount(g: &BudgetGrant) -> Vec<u8> {
    g.amounts
        .iter()
        .find(|a| a.dimension == 4)
        .map(|a| a.amount.clone())
        .unwrap()
}
fn envelope(mem: &Mem) -> Option<Versioned<BudgetGrant>> {
    mem.get::<BudgetGrant>(
        &refresh_scope(ACTOR),
        &BudgetGrantKey::tenant_envelope(tenant()),
    )
}
fn tenant_doc(mem: &Mem) -> LimitsConfigDocument {
    mem.get::<LimitsConfigDocument>(&tenant_scope(ACTOR), &LimitsConfigKey::tenant(tenant()))
        .unwrap()
        .record
}
/// Infrastructure AuditEvent `0x12` rows.
fn infra_events(mem: &Mem) -> usize {
    mem.count_rows(DomainClass::Infrastructure, 0x12)
}
/// Stores an infrastructure BudgetGrant `0x0A` row (owner all zero) at `revision`.
fn plant_grant(mem: &Mem, g: &BudgetGrant, revision: u64) {
    let key = BudgetGrantKey {
        tenant: tenant(),
        grant_kind: u8::try_from(g.grant_kind).unwrap(),
        namespace: NamespaceId::from_bytes(
            <[u8; 16]>::try_from(g.namespace_id.as_slice()).unwrap(),
        )
        .ok(),
        user: None,
    }
    .encode(&refresh_scope(ACTOR))
    .unwrap();
    plant_system(mem, key, g, revision);
}
fn namespace_grant(n: u8, amount: u64, state: u32) -> BudgetGrant {
    BudgetGrant {
        grant_id: [n; 16].to_vec(),
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        tenant_id: T.to_vec(),
        namespace_id: [n; 16].to_vec(),
        user_id: vec![0; 16],
        amounts: vec![GrantAmount {
            dimension: 4,
            amount: max_of(amount),
        }],
        grant_generation: 1,
        fence: 1,
        state,
        ..BudgetGrant::default()
    }
}
/// The super administrator's tenant change of the ceiling to `max` at `If-Match` `expected`, under key `fp`.
fn set(mem: &Mem, expected: u64, max: u64, fp: u64) -> Result<TenantLimitsWritten, MdError> {
    put_patch(
        mem,
        ACTOR,
        expected,
        &idem(ACTOR, fp, 0xD1),
        &bytes(max),
        &RefCell::new(None),
    )
}
/// The fixture (module docs): document generation 1 at 10 000, the envelope bootstrapped from it, three grants.
fn fixture() -> Mem {
    let mem = super_admin_store();
    set(&mem, 0, 10_000, 1).unwrap();
    let registry = DimensionRegistry::production();
    let env = BudgetGrant {
        grant_id: ENVELOPE_ID.to_vec(),
        grant_kind: u32::from(GRANT_KIND_TENANT_ENVELOPE),
        tenant_id: T.to_vec(),
        namespace_id: vec![0; 16],
        user_id: vec![0; 16],
        amounts: envelope_amounts(Some(&tenant_doc(&mem)), &registry).unwrap(),
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ACCEPTED,
        source_generation: 1,
        ..BudgetGrant::default()
    };
    plant_grant(&mem, &env, 1);
    plant_grant(&mem, &namespace_grant(2, 4000, GRANT_STATE_ACCEPTED), 1);
    plant_grant(&mem, &namespace_grant(3, 3000, GRANT_STATE_ISSUED), 1);
    plant_grant(&mem, &namespace_grant(4, 9000, GRANT_STATE_RECLAIMED), 1);
    assert_eq!(
        bytes_amount(&envelope(&mem).unwrap().record),
        max_of(10_000)
    );
    mem
}

/// (d) ALLOW with no envelope yet: the tenant change writes nothing to the infrastructure domain (no BudgetGrant, no
/// infrastructure audit row; the first namespace grant bootstraps the envelope) and its document is written.
#[test]
fn s419_env_d_no_envelope_writes_nothing_infrastructure_and_the_document() {
    let mem = super_admin_store();
    let w = set(&mem, 0, 10_000, 1).unwrap();
    assert_eq!((w.generation, w.replayed), (1, false));
    assert_eq!(tenant_doc(&mem).configured_generation, 1);
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x0A), 0);
    assert_eq!(infra_events(&mem), 0);
    assert!(envelope(&mem).is_none());
}

/// (a) ALLOW a raise: the envelope is rewritten to the new document's ceilings (the bootstrap's own function), at the
/// next generation by compare-and-set, its source the document's new generation; Σ counted grants (7000) fits; the
/// document is written. (g) the rewrite carries exactly one infrastructure `adm.budget_grant.issued` record naming the
/// envelope grant at its new generation and no namespace (16 zero bytes).
#[test]
fn s419_env_a_g_a_raise_rewrites_the_envelope_with_one_record_and_writes_the_document() {
    let mem = fixture();
    let before = envelope(&mem).unwrap();
    let w = set(&mem, 1, 20_000, 2).unwrap();
    assert_eq!((w.generation, w.replayed), (2, false));
    let doc = tenant_doc(&mem);
    assert_eq!(doc.configured_generation, 2);
    let after = envelope(&mem).unwrap();
    let registry = DimensionRegistry::production();
    assert_eq!(
        after.record.amounts,
        envelope_amounts(Some(&doc), &registry).unwrap()
    );
    assert_eq!(bytes_amount(&after.record), max_of(20_000));
    assert_eq!(after.record.grant_generation, 2);
    assert_eq!(after.record.source_generation, 2);
    assert_eq!(after.record.grant_id, ENVELOPE_ID.to_vec());
    assert_eq!(after.record.state, GRANT_STATE_ACCEPTED);
    assert_eq!(after.revision, before.revision + 1);
    // (g) one record, the issue's own kind, for the envelope grant
    assert_eq!(infra_events(&mem), 1);
    let ev = mem
        .get::<InfraAuditEventRow>(
            &refresh_scope(ACTOR),
            &InfraAuditEventKey {
                partition: 0,
                seq: 1,
            },
        )
        .unwrap()
        .record;
    let d = nv_stx_telemetry::audit::decode(ev.0.as_bytes()).unwrap();
    assert_eq!(d.event().kind_code, ADM_BUDGET_GRANT_ISSUED);
    let Some(Details::AdmBudgetGrantIssued(g)) =
        d.event().details.as_ref().and_then(|x| x.details.as_ref())
    else {
        panic!("not adm.budget_grant.issued");
    };
    assert_eq!(g.grant_id, ENVELOPE_ID.to_vec());
    assert_eq!(g.grant_generation, 2);
    assert_eq!(g.tenant_id, T.to_vec());
    assert_eq!(g.namespace_id, vec![0; 16]);
    assert_eq!(g.grant_kind, u32::from(GRANT_KIND_TENANT_ENVELOPE));
    assert_eq!(g.actor, ACTOR.to_vec());
}

/// (b) DENY a decrease below Σ counted grants (5000 < 7000): `ADM_PARENT_LIMIT`, never clamped; the envelope AND the
/// document are byte-identical (the whole store is). PRESERVE: (c) below.
#[test]
fn s419_env_b_a_decrease_below_the_grants_is_refused_and_writes_nothing() {
    let mem = fixture();
    let before = mem.snapshot();
    assert_eq!(code(set(&mem, 1, 5_000, 2)), adm::ADM_PARENT_LIMIT);
    assert_eq!(mem.snapshot(), before, "neither envelope nor document");
    assert_eq!(tenant_doc(&mem).configured_generation, 1);
    assert_eq!(
        bytes_amount(&envelope(&mem).unwrap().record),
        max_of(10_000)
    );
    // one below the sum is refused too; the Reclaimed grant (9000) was never counted, or 7000 would also be refused
    assert_eq!(code(set(&mem, 1, 6_999, 3)), adm::ADM_PARENT_LIMIT);
    assert_eq!(mem.snapshot(), before);
}

/// (c) ALLOW a decrease that still fits (exactly Σ counted = 7000): applied the same way, the envelope first.
#[test]
fn s419_env_c_a_decrease_that_fits_is_applied() {
    let mem = fixture();
    let w = set(&mem, 1, 7_000, 2).unwrap();
    assert_eq!(w.generation, 2);
    let after = envelope(&mem).unwrap().record;
    assert_eq!(bytes_amount(&after), max_of(7_000));
    assert_eq!(after.grant_generation, 2);
    assert_eq!(tenant_doc(&mem).configured_generation, 2);
    assert_eq!(infra_events(&mem), 1);
}

/// (e) Equal amounts: a change that leaves the ceilings as they are (10 000 again) writes no envelope and no record;
/// the document moves to its next generation.
#[test]
fn s419_env_e_equal_amounts_write_no_envelope() {
    let mem = fixture();
    let env = envelope(&mem).unwrap();
    let w = set(&mem, 1, 10_000, 2).unwrap();
    assert_eq!((w.generation, w.replayed), (2, false));
    let again = envelope(&mem).unwrap();
    assert_eq!(again.record, env.record);
    assert_eq!(again.revision, env.revision, "no envelope write");
    assert_eq!(infra_events(&mem), 0);
    assert_eq!(tenant_doc(&mem).configured_generation, 2);
}

/// (f) A replay of the same PUT (same key and digest) answers the first outcome: no second envelope write and no second
/// record (the store is byte-identical). And a doc write that fails after the envelope committed (its audit builder
/// refuses) leaves the envelope ahead; the retry under the same key finds it equal: no envelope write, no second
/// record, and the document is written.
#[test]
fn s419_env_f_a_replay_or_a_retry_refreshes_once() {
    let mem = fixture();
    set(&mem, 1, 20_000, 2).unwrap();
    let before = mem.snapshot();
    let r = set(&mem, 1, 20_000, 2).unwrap();
    assert!(r.replayed);
    assert_eq!(mem.snapshot(), before, "a replay writes nothing");
    assert_eq!(infra_events(&mem), 1);
    // the doc write fails after the envelope committed
    let s = tenant_scope(ACTOR);
    let rs = refresh_scope(ACTOR);
    let registry = DimensionRegistry::production();
    let key = idem(ACTOR, 3, 0xD1);
    let patch = bytes(30_000);
    let failing = |_: u64, _: u64| -> Result<(AdminAuditDraft, [u8; 16]), MdError> {
        Err(refuse(err::ERR_INTERNAL))
    };
    let r = block_on(put_tenant_limits(
        &mem,
        &PutScopeLimitsRequest {
            scope: &s,
            expected_generation: 2,
            patch: &patch,
            registry: &registry,
            idem: &key,
        },
        &refresh_of(&rs),
        oracle(&RefCell::new(None)),
        failing,
    ));
    assert_eq!(code(r), err::ERR_INTERNAL);
    let ahead = envelope(&mem).unwrap();
    assert_eq!(bytes_amount(&ahead.record), max_of(30_000));
    assert_eq!(tenant_doc(&mem).configured_generation, 2, "no document");
    assert_eq!(infra_events(&mem), 2);
    // the retry: the envelope is equal, only the document is written
    let w = put_patch(&mem, ACTOR, 2, &key, &patch, &RefCell::new(None)).unwrap();
    assert_eq!((w.generation, w.replayed), (3, false));
    let after = envelope(&mem).unwrap();
    assert_eq!(after.revision, ahead.revision, "no second envelope write");
    assert_eq!(after.record, ahead.record);
    assert_eq!(infra_events(&mem), 2, "no second record");
    assert_eq!(tenant_doc(&mem).configured_generation, 3);
}

/// DENY before any transaction: an ENVELOPE step under a scope that is not this change's envelope-refresh scope (the
/// namespace-kind issue scope, another actor's refresh scope, or one that reuses the doc write's CommitId) is
/// `MD_SCOPE_VIOLATION` and nothing is read or written. PRESERVE: the change's own refresh scope commits.
#[test]
fn s419_env_only_this_changes_refresh_scope_reaches_the_envelope() {
    let mem = fixture();
    let before = mem.snapshot();
    let begins = mem.begins();
    let s = tenant_scope(ACTOR);
    let registry = DimensionRegistry::production();
    let key = idem(ACTOR, 2, 0xD1);
    let patch = bytes(20_000);
    let namespace_kind = MetadataScope::for_test_budget_grant_admin(
        tenant(),
        NamespaceId::from_bytes([2; 16]).unwrap(),
        GRANT_KIND_NAMESPACE,
        pid(ACTOR),
        commit(0x7E),
        deadline(),
    );
    let other_actor = refresh_scope(OTHER);
    let same_commit = MetadataScope::for_test_budget_envelope_refresh(
        tenant(),
        pid(ACTOR),
        commit(0x71),
        deadline(),
    );
    let other_tenant = MetadataScope::for_test_budget_envelope_refresh(
        nv_stx_types::id::TenantId::from_bytes([9; 16]).unwrap(),
        pid(ACTOR),
        commit(0x7E),
        deadline(),
    );
    for wrong in [&namespace_kind, &other_actor, &same_commit, &other_tenant] {
        let r = block_on(put_tenant_limits(
            &mem,
            &PutScopeLimitsRequest {
                scope: &s,
                expected_generation: 1,
                patch: &patch,
                registry: &registry,
                idem: &key,
            },
            &EnvelopeRefresh {
                scope: wrong,
                audit: refresh_of(wrong).audit,
            },
            |_: &SystemAuthzFacts| Ok(()),
            audit,
        ));
        assert_eq!(code(r), md::MD_SCOPE_VIOLATION);
    }
    assert_eq!(mem.begins(), begins, "refused before any transaction");
    assert_eq!(mem.snapshot(), before);
    set(&mem, 1, 20_000, 2).unwrap();
    assert_eq!(
        bytes_amount(&envelope(&mem).unwrap().record),
        max_of(20_000)
    );
}
