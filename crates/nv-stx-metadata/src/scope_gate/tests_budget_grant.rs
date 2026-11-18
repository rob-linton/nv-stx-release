//! (S4.19, WP-D3-19 task 3; nv-stx5's SEAM-03 C5) The `BudgetGrantAdmin` gate and the namespace-target `LimitsAdmin`
//! install: every ALLOW (issue, accept, the tenant-prefix scan, the install) is paired with the DENY a forged, widened or
//! foreign key, a delete, an unconditional put, a foreign or oversized scan, or a bucket shard gets. Forged keys are
//! written out from their layout (never derived from the gate).

use super::*;
use crate::authority::{
    BudgetGrantKey, GrantInstanceKey, InfraAuditEventRow, InfraAuditHeadKey, InfraAuditHeadRow,
    LimitsConfigKey, MAX_BUDGET_GRANT_SCAN, PrincipalKey, ScopedRange, TenantRecordKey,
    UsageCounterShardKey,
};
use crate::key::KeyBuf;
use crate::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use crate::records::budget_grant::{BudgetGrant, GrantAmount, GrantInstance};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::infra_audit::infra_audit_event_key;
use crate::records::limits_config::LimitsConfigDocument;
use crate::records::quota::UsageCounterShard;
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{CommitId, GrantId, PrincipalId};

fn actor() -> PrincipalId {
    PrincipalId::from_bytes([0x5A; 16]).unwrap()
}
fn commit() -> CommitId {
    CommitId::from_bytes([0xC4; 16]).unwrap()
}
fn budget() -> MetadataScope {
    MetadataScope::for_test_budget_grant_admin(tenant(), ns(2), 0x01, actor(), commit(), deadline())
}
/// A `0x0A` key written from its layout: `01 10 0A ‖ tenant ‖ kind ‖ namespace|zero ‖ user|zero`.
fn grant_key_bytes(t: [u8; 16], kind: u8, n: Option<[u8; 16]>) -> Vec<u8> {
    let mut k = KeyBuf::infrastructure(0x0A);
    k.id(&t)
        .unwrap()
        .u8(kind)
        .id_or_zero(n.as_ref())
        .unwrap()
        .id_or_zero(None)
        .unwrap();
    k.finish().unwrap()
}
fn tenant_range(t: [u8; 16]) -> KeyRange {
    let mut p = KeyBuf::infrastructure(0x0A);
    p.id(&t).unwrap();
    let start = p.as_bytes().to_vec();
    KeyRange {
        end: crate::key::strinc(&start).unwrap(),
        start,
    }
}

/// ALLOW issue: point gets of the scope's grant and envelope, insert-if-absent of both, the partition-0 audit event and
/// head; the three administrative point gets; the envelope's unchanged rewrite at its read revision. DENY: another
/// tenant's or namespace's grant, a principal grant, a prefix or widened key, a delete, an unconditional put, an
/// envelope compare-and-set that changes its body or is at another revision, a compare-and-set at an unread revision,
/// another partition, an audit event overwrite, any administrative write, a marker and an unchecked operation.
#[test]
fn s419_t3_budget_grant_admin_issue_allow_and_deny() {
    let s = budget();
    let mut g = ScopeGate::new(&s).unwrap();
    assert!(g.restricted());
    let t = *tenant().as_bytes();
    let grant = BudgetGrantKey::namespace_grant(tenant(), ns(2))
        .encode(&s)
        .unwrap();
    let env = BudgetGrantKey::tenant_envelope(tenant())
        .encode(&s)
        .unwrap();
    assert_eq!(grant, grant_key_bytes(t, 0x01, Some([2; 16])));
    let v = BudgetGrant::default();
    // ALLOW issue
    g.get::<BudgetGrant>(&grant).unwrap();
    g.get::<BudgetGrant>(&env).unwrap();
    g.read::<BudgetGrant>(&grant, None);
    g.put(&grant, &v, Some(None)).unwrap();
    g.put(&env, &v, Some(None)).unwrap();
    let event = infra_audit_event_key(0, 1).unwrap();
    g.put(
        &event,
        &InfraAuditEventRow(AdminAuditEvent::new(vec![1; 8]).unwrap()),
        Some(None),
    )
    .unwrap();
    let head = InfraAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<InfraAuditHeadRow>(&head).unwrap();
    g.put(
        &head,
        &InfraAuditHeadRow(AdminAuditHead { next_seq: 2 }),
        Some(None),
    )
    .unwrap();
    g.get::<LimitsConfigDocument>(&LimitsConfigKey::tenant(tenant()).encode(&s).unwrap())
        .unwrap();
    g.get::<TenantRecord>(&TenantRecordKey { tenant: tenant() }.encode(&s).unwrap())
        .unwrap();
    let principal = PrincipalKey {
        home: Some(tenant()),
        principal: actor(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&principal).unwrap();
    // DENY: keys
    scope_violation(
        g.get::<BudgetGrant>(&grant_key_bytes([9; 16], 0x01, Some([2; 16]))),
        "another tenant's grant",
    );
    scope_violation(
        g.put(&grant_key_bytes([9; 16], 0x03, None), &v, Some(None)),
        "another tenant's envelope",
    );
    let other_ns = BudgetGrantKey::namespace_grant(tenant(), ns(3))
        .encode(&s)
        .unwrap();
    scope_violation(g.get::<BudgetGrant>(&other_ns), "another namespace's grant");
    scope_violation(
        g.put(&other_ns, &v, Some(None)),
        "another namespace's grant put",
    );
    let mut principal_grant = grant.clone();
    let last = principal_grant.len() - 1;
    principal_grant[last - 15..].copy_from_slice(&[0x5A; 16]);
    principal_grant[last - 32] = 0x02;
    scope_violation(g.get::<BudgetGrant>(&principal_grant), "a principal grant");
    scope_violation(
        g.get::<BudgetGrant>(&tenant_range(t).start),
        "the tenant prefix as a key",
    );
    let mut widened = grant.clone();
    widened.push(0);
    scope_violation(g.get::<BudgetGrant>(&widened), "a widened key");
    // DENY: writes
    scope_violation(g.delete::<BudgetGrant>(&grant), "a delete");
    scope_violation(g.put(&grant, &v, None), "an unconditional put");
    scope_violation(g.put(&env, &v, None), "an unconditional envelope put");
    // SEAM-21 INV-ADM-04: (pilot review HIGH) the envelope's compare-and-set rewrite is only its own read body at its
    // read revision, the issuers' serialization point; a changed body (amounts), another revision or an unencodable
    // body is refused
    let read_env = BudgetGrant {
        grant_id: vec![0x47; 16],
        grant_kind: 0x03,
        tenant_id: t.to_vec(),
        namespace_id: vec![0; 16],
        user_id: vec![0; 16],
        amounts: vec![GrantAmount {
            dimension: 0x0004,
            amount: [vec![3], 1000u64.to_be_bytes().to_vec()].concat(),
        }],
        grant_generation: 1,
        fence: 1,
        state: 2,
        ..BudgetGrant::default()
    };
    g.read::<BudgetGrant>(
        &env,
        Some(&Versioned {
            record: read_env.clone(),
            revision: 3,
        }),
    );
    let mut widened_env = read_env.clone();
    widened_env.amounts[0].amount = [vec![3], 2000u64.to_be_bytes().to_vec()].concat();
    scope_violation(
        g.put(&env, &widened_env, Some(Some(3))),
        "an envelope compare-and-set that changes its amounts",
    );
    scope_violation(
        g.put(&env, &read_env, Some(Some(2))),
        "an envelope rewrite at another revision",
    );
    scope_violation(
        g.put(&env, &v, Some(Some(3))),
        "an envelope compare-and-set with another (unencodable) body",
    );
    g.put(&env, &read_env, Some(Some(3))).unwrap();
    scope_violation(
        g.put(&grant, &v, Some(Some(7))),
        "a compare-and-set at a revision this transaction never read",
    );
    scope_violation(
        g.put(
            &event,
            &InfraAuditEventRow(AdminAuditEvent::new(vec![1; 8]).unwrap()),
            None,
        ),
        "an audit event overwrite",
    );
    scope_violation(
        g.put(
            &infra_audit_event_key(1, 1).unwrap(),
            &InfraAuditEventRow(AdminAuditEvent::new(vec![1; 8]).unwrap()),
            Some(None),
        ),
        "another audit partition",
    );
    scope_violation(
        g.put(
            &head,
            &InfraAuditHeadRow(AdminAuditHead { next_seq: 2 }),
            None,
        ),
        "an unconditional head put",
    );
    scope_violation(
        g.put(
            &TenantRecordKey { tenant: tenant() }.encode(&s).unwrap(),
            &TenantRecord::default(),
            Some(None),
        ),
        "an administrative write",
    );
    scope_violation(
        g.get::<TenantRecord>(
            &TenantRecordKey { tenant: tenant() }
                .encode(&budget())
                .unwrap()[..19],
        ),
        "a truncated administrative key",
    );
    scope_violation(g.marker(&standalone()), "a marker row");
    scope_violation(g.unchecked(), "an unchecked op");
    scope_violation(refuse_grant_scope(&s), "a restricted purpose");
    // no other family or domain at all
    for (domain, family) in [
        (DomainClass::Infrastructure, 0x0B),
        (DomainClass::Infrastructure, 0x14),
        (DomainClass::Namespace, 0x61),
        (DomainClass::Namespace, 0x62),
        (DomainClass::Administrative, 0x0A),
    ] {
        for op in OPS {
            assert!(
                !family_admitted(ScopePurpose::BudgetGrantAdmin, domain, family, op),
                "{domain:?} {family:#04x} {op:?}"
            );
        }
    }
    assert!(!family_admitted(
        ScopePurpose::BudgetGrantAdmin,
        DomainClass::Infrastructure,
        0x0A,
        Delete
    ));
}

/// ALLOW accept: a compare-and-set of the scope's grant at the revision this transaction read there; the head moves by
/// compare-and-set the same way. DENY: the same compare-and-set at another revision.
#[test]
fn s419_t3_budget_grant_admin_accept_is_a_compare_and_set_at_the_read_revision() {
    let s = budget();
    let mut g = ScopeGate::new(&s).unwrap();
    let grant = BudgetGrantKey::namespace_grant(tenant(), ns(2))
        .encode(&s)
        .unwrap();
    g.get::<BudgetGrant>(&grant).unwrap();
    g.read::<BudgetGrant>(
        &grant,
        Some(&Versioned {
            record: BudgetGrant::default(),
            revision: 5,
        }),
    );
    scope_violation(
        g.put(&grant, &BudgetGrant::default(), Some(Some(4))),
        "another revision",
    );
    g.put(&grant, &BudgetGrant::default(), Some(Some(5)))
        .unwrap();
    let head = InfraAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    g.read::<InfraAuditHeadRow>(
        &head,
        Some(&Versioned {
            record: InfraAuditHeadRow(AdminAuditHead { next_seq: 9 }),
            revision: 2,
        }),
    );
    g.put(
        &head,
        &InfraAuditHeadRow(AdminAuditHead { next_seq: 10 }),
        Some(Some(2)),
    )
    .unwrap();
}

/// ALLOW: the tenant-prefix scan within the cap (MAX_BUDGET_GRANT_SCAN + 1), resumed inside the prefix. DENY: another
/// tenant's prefix, a range wider than the prefix, a limit above the cap, a range read of any other family.
#[test]
fn s419_t3_budget_grant_admin_scan_is_the_tenant_prefix_within_the_cap() {
    let s = budget();
    let g = ScopeGate::new(&s).unwrap();
    g.scan_of::<BudgetGrant>().unwrap();
    let own = ScopedRange::<BudgetGrant>::tenant_budgets()
        .bounds(&s)
        .unwrap();
    assert_eq!(own, tenant_range(*tenant().as_bytes()));
    g.scan_bounded::<BudgetGrant>(&own, MAX_BUDGET_GRANT_SCAN + 1)
        .unwrap();
    let resumed = ScopedRange::<BudgetGrant>::tenant_budgets()
        .after(BudgetGrantKey::namespace_grant(tenant(), ns(2)))
        .bounds(&s)
        .unwrap();
    g.scan_bounded::<BudgetGrant>(&resumed, 1).unwrap();
    // DENY
    scope_violation(
        g.scan_bounded::<BudgetGrant>(&tenant_range([9; 16]), 10),
        "another tenant's prefix",
    );
    let wide = KeyRange {
        start: own.start.clone(),
        end: crate::key::strinc(&own.start[..3]).unwrap(),
    };
    scope_violation(g.scan_bounded::<BudgetGrant>(&wide, 10), "the whole family");
    scope_violation(
        g.scan_bounded::<BudgetGrant>(&own, MAX_BUDGET_GRANT_SCAN + 2),
        "a scan above the cap",
    );
    scope_violation(g.scan_bounded::<BudgetGrant>(&own, 0), "a zero limit");
    scope_violation(g.scan_of::<InfraAuditHeadRow>(), "a head range read");
    scope_violation(g.scan_of::<TenantRecord>(), "an administrative range read");
    // PRESERVE: another purpose's typed scan is unchanged by the new check
    let io = ScopeGate::new(&scope(ScopePurpose::ObjectIo, 2)).unwrap();
    io.scan_bounded::<BudgetGrant>(&wide, crate::authority::MAX_SCAN_READ)
        .unwrap();
}

/// ALLOW the install under a namespace target's LimitsAdmin: GrantInstance 0x62 get and insert-if-absent and its OWN
/// namespace's 0x03 shard get, insert and compare-and-set. DENY: a 0x04 bucket shard put, another namespace's 0x03
/// shard (get or put), an unconditional 0x62 or shard put, and a tenant target installing anything.
#[test]
fn s419_t3_limits_admin_installs_its_own_namespace_grant_only() {
    let s = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(ns(2)),
        commit(),
        deadline(),
        Some(actor()),
    );
    let mut g = ScopeGate::new(&s).unwrap();
    let instance = GrantInstanceKey {
        grant_kind: 0x01,
        grant: GrantId::from_bytes([0x47; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    let own = UsageCounterShardKey::namespace(ns(2), 4, 0)
        .encode(&s)
        .unwrap();
    // ALLOW
    g.get::<GrantInstance>(&instance).unwrap();
    g.put(&instance, &GrantInstance::default(), Some(None))
        .unwrap();
    g.get::<UsageCounterShard>(&own).unwrap();
    g.put(&own, &UsageCounterShard::default(), Some(None))
        .unwrap();
    g.put(&own, &UsageCounterShard::default(), Some(Some(3)))
        .unwrap();
    // PRESERVE: a bucket shard is still readable
    let bucket = UsageCounterShardKey::bucket(
        nv_stx_types::id::BucketId::from_bytes([0x30; 16]).unwrap(),
        4,
        0,
    )
    .encode(&s)
    .unwrap();
    g.get::<UsageCounterShard>(&bucket).unwrap();
    // DENY
    scope_violation(
        g.put(&bucket, &UsageCounterShard::default(), Some(None)),
        "a bucket shard put",
    );
    let other = UsageCounterShardKey::namespace(ns(3), 4, 0)
        .encode(&s)
        .unwrap();
    scope_violation(
        g.get::<UsageCounterShard>(&other),
        "another namespace's shard read",
    );
    scope_violation(
        g.put(&other, &UsageCounterShard::default(), Some(None)),
        "another namespace's shard put",
    );
    scope_violation(
        g.put(&instance, &GrantInstance::default(), None),
        "an unconditional instance put",
    );
    scope_violation(
        g.put(&own, &UsageCounterShard::default(), None),
        "an unconditional shard put",
    );
    scope_violation(g.delete::<GrantInstance>(&instance), "an instance delete");
    let foreign = GrantInstanceKey {
        grant_kind: 0x01,
        grant: GrantId::from_bytes([0x47; 16]).unwrap(),
    }
    .encode(&scope(ScopePurpose::ObjectIo, 3))
    .unwrap();
    scope_violation(
        g.put(&foreign, &GrantInstance::default(), Some(None)),
        "another namespace's instance",
    );
    // a tenant target installs nothing in a namespace
    let tenant_target =
        MetadataScope::for_test_limits_admin(tenant(), None, commit(), deadline(), Some(actor()));
    let mut tg = ScopeGate::new(&tenant_target).unwrap();
    scope_violation(
        tg.put(&instance, &GrantInstance::default(), Some(None)),
        "a tenant target's instance",
    );
    scope_violation(
        tg.put(&own, &UsageCounterShard::default(), Some(None)),
        "a tenant target's shard",
    );
}

/// (S4.19 T3 orchestration) ALLOW: a namespace target's LimitsAdmin range-reads its own GrantInstance 0x62 rows (the
/// `/limits` enforced generation). DENY: a tenant target's LimitsAdmin, and a BudgetGrantAdmin scope, range-read none;
/// the namespace target still range-reads no other namespace family it was not ruled (its NsPolicy stripes).
#[test]
fn s419_t3_limits_admin_range_reads_its_own_grant_instances_only() {
    let ns_target = MetadataScope::for_test_limits_admin(
        tenant(),
        Some(ns(2)),
        commit(),
        deadline(),
        Some(actor()),
    );
    // ALLOW
    ScopeGate::new(&ns_target)
        .unwrap()
        .scan_of::<GrantInstance>()
        .unwrap();
    // DENY
    let tenant_target =
        MetadataScope::for_test_limits_admin(tenant(), None, commit(), deadline(), Some(actor()));
    scope_violation(
        ScopeGate::new(&tenant_target)
            .unwrap()
            .scan_of::<GrantInstance>(),
        "a tenant target's instance range read",
    );
    scope_violation(
        ScopeGate::new(&budget())
            .unwrap()
            .scan_of::<GrantInstance>(),
        "a BudgetGrantAdmin instance range read",
    );
    scope_violation(
        ScopeGate::new(&ns_target)
            .unwrap()
            .scan_of::<UsageCounterShard>(),
        "a namespace target's shard range read",
    );
}

/// The tenant envelope as a transaction read it at `revision`, with a `logical_total_bytes` ceiling of `max`.
fn envelope_body(t: [u8; 16], max: u64) -> BudgetGrant {
    BudgetGrant {
        grant_id: vec![0x47; 16],
        grant_kind: 0x03,
        tenant_id: t.to_vec(),
        namespace_id: vec![0; 16],
        user_id: vec![0; 16],
        amounts: vec![GrantAmount {
            dimension: 0x0004,
            amount: [vec![3], max.to_be_bytes().to_vec()].concat(),
        }],
        grant_generation: 1,
        fence: 1,
        state: 2,
        ..BudgetGrant::default()
    }
}

/// S4.19 envelope refresh ALLOW: the envelope-refresh scope (tenant, no namespace, kind 0x03) scans its tenant's prefix,
/// point-reads its own envelope and rewrites it by compare-and-set at the revision read with a CHANGED body (new
/// amounts, next generation), and appends the partition-0 audit event and head. DENY: another tenant's envelope (get
/// and put), a namespace grant key (get and put, insert or compare-and-set), an unconditional envelope put, an envelope
/// compare-and-set at another revision, an envelope insert, and every administrative read the issue scope may make.
#[test]
fn s419_envelope_refresh_allows_a_changed_body_cas_of_its_own_envelope_only() {
    let s =
        MetadataScope::for_test_budget_envelope_refresh(tenant(), actor(), commit(), deadline());
    assert_eq!(s.purpose(), ScopePurpose::BudgetGrantAdmin);
    let mut g = ScopeGate::new(&s).unwrap();
    assert!(g.restricted());
    let t = *tenant().as_bytes();
    let env = BudgetGrantKey::tenant_envelope(tenant())
        .encode(&s)
        .unwrap();
    assert_eq!(env, grant_key_bytes(t, 0x03, None));
    // ALLOW: the one tenant scan
    let own = ScopedRange::<BudgetGrant>::tenant_budgets()
        .bounds(&s)
        .unwrap();
    assert_eq!(own, tenant_range(t));
    g.scan_of::<BudgetGrant>().unwrap();
    g.scan_bounded::<BudgetGrant>(&own, MAX_BUDGET_GRANT_SCAN + 1)
        .unwrap();
    // ALLOW: the envelope's locked read, then its changed-body compare-and-set at that revision
    g.get::<BudgetGrant>(&env).unwrap();
    let read_env = envelope_body(t, 1000);
    g.read::<BudgetGrant>(
        &env,
        Some(&Versioned {
            record: read_env.clone(),
            revision: 3,
        }),
    );
    let raised = BudgetGrant {
        grant_generation: 2,
        ..envelope_body(t, 5000)
    };
    // DENY first (the gate keeps no write state that would mask them)
    scope_violation(
        g.put(&env, &raised, Some(Some(2))),
        "an envelope compare-and-set at another revision",
    );
    scope_violation(g.put(&env, &raised, None), "an unconditional envelope put");
    scope_violation(g.put(&env, &raised, Some(None)), "an envelope insert");
    let other_env = grant_key_bytes([9; 16], 0x03, None);
    scope_violation(
        g.get::<BudgetGrant>(&other_env),
        "another tenant's envelope read",
    );
    scope_violation(
        g.put(&other_env, &raised, Some(Some(3))),
        "another tenant's envelope compare-and-set",
    );
    let ns_grant = grant_key_bytes(t, 0x01, Some([2; 16]));
    scope_violation(g.get::<BudgetGrant>(&ns_grant), "a namespace grant read");
    scope_violation(
        g.put(&ns_grant, &BudgetGrant::default(), Some(None)),
        "a namespace grant insert",
    );
    scope_violation(
        g.put(&ns_grant, &BudgetGrant::default(), Some(Some(3))),
        "a namespace grant compare-and-set",
    );
    scope_violation(
        g.get::<LimitsConfigDocument>(
            &LimitsConfigKey::tenant(tenant()).encode(&budget()).unwrap(),
        ),
        "the tenant's document read",
    );
    scope_violation(
        g.get::<TenantRecord>(
            &TenantRecordKey { tenant: tenant() }
                .encode(&budget())
                .unwrap(),
        ),
        "the TenantRecord read",
    );
    scope_violation(
        g.get::<PrincipalRecord>(
            &PrincipalKey {
                home: Some(tenant()),
                principal: actor(),
            }
            .encode(&budget())
            .unwrap(),
        ),
        "the actor's Principal read",
    );
    scope_violation(
        g.scan_bounded::<BudgetGrant>(&tenant_range([9; 16]), 10),
        "another tenant's prefix",
    );
    scope_violation(g.delete::<BudgetGrant>(&env), "an envelope delete");
    // ALLOW: the changed body at the read revision, then the audit append
    g.put(&env, &raised, Some(Some(3))).unwrap();
    let event = infra_audit_event_key(0, 1).unwrap();
    g.put(
        &event,
        &InfraAuditEventRow(AdminAuditEvent::new(vec![1; 8]).unwrap()),
        Some(None),
    )
    .unwrap();
    let head = InfraAuditHeadKey { partition: 0 }.encode(&s).unwrap();
    g.get::<InfraAuditHeadRow>(&head).unwrap();
    g.read::<InfraAuditHeadRow>(
        &head,
        Some(&Versioned {
            record: InfraAuditHeadRow(AdminAuditHead { next_seq: 1 }),
            revision: 4,
        }),
    );
    g.put(
        &head,
        &InfraAuditHeadRow(AdminAuditHead { next_seq: 2 }),
        Some(Some(4)),
    )
    .unwrap();
}

/// S4.19 envelope refresh REGRESSION: the namespace-kind issue scope keeps exactly its rule for the envelope: the
/// compare-and-set rewrite of the body it read is admitted, and a changed body at the same revision is still refused.
#[test]
fn s419_envelope_refresh_namespace_scope_still_denies_a_changed_envelope_body() {
    let s = budget();
    let mut g = ScopeGate::new(&s).unwrap();
    let t = *tenant().as_bytes();
    let env = BudgetGrantKey::tenant_envelope(tenant())
        .encode(&s)
        .unwrap();
    g.get::<BudgetGrant>(&env).unwrap();
    let read_env = envelope_body(t, 1000);
    g.read::<BudgetGrant>(
        &env,
        Some(&Versioned {
            record: read_env.clone(),
            revision: 3,
        }),
    );
    let raised = BudgetGrant {
        grant_generation: 2,
        ..envelope_body(t, 5000)
    };
    scope_violation(
        g.put(&env, &raised, Some(Some(3))),
        "a namespace-kind scope's changed-body envelope compare-and-set",
    );
    g.put(&env, &read_env, Some(Some(3))).unwrap();
}
