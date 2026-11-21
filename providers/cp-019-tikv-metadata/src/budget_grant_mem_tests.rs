//! S4.19 T3 (BudgetGrant issuance foundation): the in-memory double `Mem` under a `BudgetGrantAdmin` scope, through the
//! real `ScopeGate` (as `TikvTxn`): a grant, its tenant envelope and the partition-0 infrastructure audit rows are
//! written by the generic typed path with an all-zero owner and read back by CP-019's decoder; the tenant prefix scan
//! honours its cap; an injected commit failure applies nothing; the gate refuses an unconditional put and a delete.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use nv_stx_metadata::authority::{
    BudgetGrantKey, InfraAuditEventKey, InfraAuditEventRow, InfraAuditHeadKey, InfraAuditHeadRow,
    MAX_BUDGET_GRANT_SCAN, ScopePurpose, ScopedRange, TxnOptions,
};
use nv_stx_metadata::key::DomainClass;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::budget_grant::{
    BudgetGrant, GRANT_KIND_NAMESPACE, GRANT_KIND_TENANT_ENVELOPE, GRANT_STATE_ACCEPTED,
    GRANT_STATE_ISSUED, GrantAmount,
};
use nv_stx_metadata::records::infra_audit::{decode_infra_audit_event, decode_infra_audit_head};
use nv_stx_types::id::PrincipalId;

fn tenant() -> TenantId {
    TenantId::from_bytes([1; 16]).unwrap()
}
fn ns() -> NamespaceId {
    NamespaceId::from_bytes([2; 16]).unwrap()
}
fn budget_scope() -> MetadataScope {
    MetadataScope::for_test_budget_grant_admin(
        tenant(),
        ns(),
        GRANT_KIND_NAMESPACE,
        PrincipalId::from_bytes([0x5A; 16]).unwrap(),
        commit(0xB1),
        Deadline::after(Instant::now(), Duration::from_secs(30)),
    )
}
fn body(kind: u8, namespace: Option<NamespaceId>) -> BudgetGrant {
    BudgetGrant {
        grant_id: vec![0x47; 16],
        grant_kind: u32::from(kind),
        tenant_id: tenant().as_bytes().to_vec(),
        namespace_id: namespace.map_or(vec![0; 16], |n| n.as_bytes().to_vec()),
        user_id: vec![0; 16],
        amounts: vec![GrantAmount {
            dimension: 4,
            amount: [vec![3], 4096u64.to_be_bytes().to_vec()].concat(),
        }],
        grant_generation: 1,
        fence: 1,
        state: GRANT_STATE_ISSUED,
        ..BudgetGrant::default()
    }
}
fn opts() -> TxnOptions {
    TxnOptions::publication(Deadline::after(Instant::now(), Duration::from_secs(30)))
}

/// ALLOW: issue (insert-if-absent grant + envelope + audit event + head), read back through CP-019's decoder with an
/// all-zero owner; the stored audit bytes decode with `records::infra_audit`; the tenant prefix scan sees both rows;
/// accept moves the grant by compare-and-set at the revision read. DENY: an unconditional put, a delete, a scan above
/// the cap; an injected commit failure applies nothing.
#[test]
fn s419_t3_budget_grant_admin_through_the_double() {
    let mem = Mem::default();
    let s = budget_scope();
    assert_eq!(s.purpose(), ScopePurpose::BudgetGrantAdmin);
    let grant_key = BudgetGrantKey::namespace_grant(tenant(), ns());
    let env_key = BudgetGrantKey::tenant_envelope(tenant());
    let event = AdminAuditEvent::new(vec![0xA5; 24]).unwrap();
    // issue: insert-if-absent everywhere, committed self-marked (no marker)
    block_on(async {
        let mut t = mem.begin(&s, opts()).await.unwrap();
        assert!(t.get::<BudgetGrant>(&grant_key).await.unwrap().is_none());
        t.put_if_revision(&grant_key, &body(GRANT_KIND_NAMESPACE, Some(ns())), None)
            .unwrap();
        t.put_if_revision(&env_key, &body(GRANT_KIND_TENANT_ENVELOPE, None), None)
            .unwrap();
        t.put_if_revision(
            &InfraAuditEventKey {
                partition: 0,
                seq: 1,
            },
            &InfraAuditEventRow(event.clone()),
            None,
        )
        .unwrap();
        t.put_if_revision(
            &InfraAuditHeadKey { partition: 0 },
            &InfraAuditHeadRow(AdminAuditHead { next_seq: 2 }),
            None,
        )
        .unwrap();
        t.commit(None).await.unwrap();
    });
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x0A), 2);
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x12), 1);
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x13), 1);
    let rows = mem.snapshot();
    let ek = InfraAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&s)
    .unwrap();
    assert_eq!(
        decode_infra_audit_event(&ek, &rows[&ek]).unwrap(),
        (event, 1)
    );
    let hk = InfraAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    assert_eq!(
        decode_infra_audit_head(&hk, &rows[&hk]).unwrap().0.next_seq,
        2
    );
    let gk = grant_key.encode(&s).unwrap();
    let (kh, _) = validate_key(&gk).unwrap();
    let v = decode_value(&kh, &rows[&gk], &[]).unwrap();
    assert_eq!(
        (v.header.owner_tenant, v.header.owner_namespace),
        ([0; 16], [0; 16])
    );
    // the tenant prefix: both rows, in key order (kind 0x01 before 0x03); a limit above the cap is refused
    block_on(async {
        let mut t = mem.begin(&s, opts()).await.unwrap();
        let page = t
            .scan(
                &ScopedRange::<BudgetGrant>::tenant_budgets(),
                MAX_BUDGET_GRANT_SCAN + 1,
            )
            .await
            .unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0].0, grant_key);
        assert_eq!(page[1].0, env_key);
        assert_eq!(
            code(
                t.scan(
                    &ScopedRange::<BudgetGrant>::tenant_budgets(),
                    MAX_BUDGET_GRANT_SCAN + 2
                )
                .await
            ),
            md::MD_SCOPE_VIOLATION
        );
        assert_eq!(
            code(t.scan(&ScopedRange::<BudgetGrant>::family(), 2).await),
            md::MD_SCOPE_VIOLATION,
            "a family range has no infrastructure bounds"
        );
        t.rollback().await.unwrap();
    });
    // accept: CAS at the revision read; an unconditional put and a delete are refused
    block_on(async {
        let mut t = mem.begin(&s, opts()).await.unwrap();
        let read = t
            .get_for_update::<BudgetGrant>(&grant_key)
            .await
            .unwrap()
            .unwrap();
        let mut accepted = read.record.clone();
        accepted.state = GRANT_STATE_ACCEPTED;
        assert_eq!(code(t.put(&grant_key, &accepted)), md::MD_SCOPE_VIOLATION);
        assert_eq!(
            code(t.delete::<BudgetGrant>(&grant_key)),
            md::MD_SCOPE_VIOLATION
        );
        t.put_if_revision(&grant_key, &accepted, Some(read.revision))
            .unwrap();
        t.commit(None).await.unwrap();
    });
    assert_eq!(
        mem.get::<BudgetGrant>(&s, &grant_key).unwrap().record.state,
        GRANT_STATE_ACCEPTED
    );
    // an injected commit failure applies nothing
    let before = mem.snapshot();
    mem.fail_next_commit(md::MD_AUTHORITY_UNAVAILABLE);
    block_on(async {
        let mut t = mem.begin(&s, opts()).await.unwrap();
        t.put_if_revision(
            &InfraAuditEventKey {
                partition: 0,
                seq: 2,
            },
            &InfraAuditEventRow(AdminAuditEvent::new(vec![0xA6; 8]).unwrap()),
            None,
        )
        .unwrap();
        assert_eq!(code(t.commit(None).await), md::MD_AUTHORITY_UNAVAILABLE);
    });
    assert_eq!(mem.snapshot(), before);
    assert_eq!(mem.count_rows(DomainClass::Infrastructure, 0x12), 1);
}
