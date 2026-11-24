//! S5.8 slice 2 (nv-stx5's SEAM-03 rulings (A), (B), (D) and the 0x04 guard; nv-stx7's binding-lock ruling): the
//! `IngressGroupsWrite` (46) scope and the product `AdminAudit` scope of the system's administrative stream. The table is
//! written out by hand (family codes as literals), then one deny per refused class and one allow per admitted operation:
//! - `IngressGroupsWrite`: infrastructure IngressGroup 0x0B point get and compare-and-put of one group's exact key, and
//!   point gets of exactly two administrative keys (the grant principal's system-home 0x04, the decided System 0x06);
//!   never the audit families 0x20-0x22.
//! - `MetadataScope::for_admin_audit`: built only of an `IngressGroupsWrite` scope (system authority); every tenant,
//!   namespace or other-purpose scope is refused. Its gate never reaches an IngressGroup 0x0B row.

use super::*;
use crate::admin_audit::{AdminAuditBatchKey, AdminAuditEventKey, AdminAuditHeadKey};
use crate::authority::{IngressGroupKey, IngressWriteFacts, RoleBindingKey, ScopedRange};
use crate::key::KeyBuf;
use crate::records::admin_audit::{AdminAuditBatch, AdminAuditEvent, AdminAuditHead};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::ingress_group::IngressGroup;
use crate::records::role_binding::RoleBinding;
use nv_stx_types::id::{CommitId, IngressGroupId, PrincipalId, RoleBindingId};

/// IngressGroupsWrite's whole table: infrastructure 0x0B get and put; administrative 0x04 and 0x06 get. Nothing else.
const WRITE_ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Infrastructure, 0x0B, Get),
    (DomainClass::Infrastructure, 0x0B, Put),
    (DomainClass::Administrative, 0x04, Get),
    (DomainClass::Administrative, 0x06, Get),
];

const PRINCIPAL: [u8; 16] = [0xA1; 16];
/// Not the slice-1 read tests' 0xB6, whose every-purpose deny of that binding's key holds for this scope too.
const BINDING: [u8; 16] = [0xB8; 16];

fn commit() -> CommitId {
    CommitId::from_bytes([0xC9; 16]).unwrap()
}
fn facts() -> IngressWriteFacts {
    IngressWriteFacts {
        principal: PrincipalId::from_bytes(PRINCIPAL).unwrap(),
        principal_state_generation: 3,
        binding: RoleBindingId::from_bytes(BINDING).unwrap(),
        binding_revision: 2,
    }
}
/// The write scope as its product constructor builds it (also `tests::scope`'s for this purpose).
pub(in crate::scope_gate) fn write_scope() -> MetadataScope {
    MetadataScope::for_test_ingress_groups_write(facts(), commit(), deadline())
}
fn group_key(s: &MetadataScope, g: u8) -> Vec<u8> {
    IngressGroupKey {
        group: IngressGroupId::from_bytes([g; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn principal_at(home: Option<[u8; 16]>, principal: [u8; 16]) -> Vec<u8> {
    let scope = match home {
        None => crate::key::AdminScope::System,
        Some(t) => crate::key::AdminScope::Tenant(t),
    };
    let mut k = KeyBuf::administrative(scope, 0x04).unwrap();
    k.id(&principal).unwrap();
    k.finish().unwrap()
}
fn binding_at(scope: crate::key::AdminScope, binding: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, 0x06).unwrap();
    k.id(&binding).unwrap();
    k.finish().unwrap()
}

#[test]
fn s58w_the_write_table_is_exactly_the_ruled_set() {
    // the number: 33-44 are held on main or by open branches (19 November 2026), 45 by nv-stx6's JobRequestMint
    // (nv-stx5's SEAM-03 ledger)
    assert_eq!(ScopePurpose::IngressGroupsWrite as u8, 46);
    assert!(restricts(ScopePurpose::IngressGroupsWrite));
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = WRITE_ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::IngressGroupsWrite, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, WRITE_ALLOWS.len());
}

/// ALLOW (ruling (D)): a point read of one group's key, a create expected absent and a replace at a revision. DENY: a
/// plain put, a delete, range reads, a marker and the unchecked operations.
#[test]
fn s58w_a_group_is_read_and_written_by_compare_and_put_only() {
    let s = write_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let k = group_key(&s, 0x1B);
    // independent oracle: the key bytes, `01 10 0B ‖ group_id`
    assert_eq!(k, [[0x01, 0x10, 0x0B].as_slice(), &[0x1B; 16]].concat());
    g.get::<IngressGroup>(&k).unwrap();
    let body = IngressGroup::default();
    g.put(&k, &body, Some(None)).unwrap();
    g.put(&k, &body, Some(Some(4))).unwrap();
    scope_violation(g.put(&k, &body, None), "a plain put");
    scope_violation(g.delete::<IngressGroup>(&k), "delete");
    scope_violation(g.scan_of::<IngressGroup>(), "typed range read");
    scope_violation(g.scan(0x0B), "named range read");
    scope_violation(g.marker(&standalone()), "commit marker (self-marked)");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    let mut tail = k.clone();
    tail.push(0);
    scope_violation(g.get::<IngressGroup>(&tail), "a key with a trailing byte");
    let time_policy = KeyBuf::infrastructure(0x0F).finish().unwrap();
    scope_violation(
        g.get::<IngressGroup>(&time_policy),
        "another infrastructure family",
    );
    // PRESERVE on the same gate after every refusal
    g.get::<IngressGroup>(&group_key(&s, 0x2B)).unwrap();
}

/// ALLOW (the 0x04 guard, the binding lock): the grant principal's system-home 0x04 and the decided System 0x06 by
/// point get. DENY: another principal's 0x04 (MD_SCOPE_VIOLATION, the guard's named test), the principal under a tenant
/// home, another binding, a tenant's 0x06, a range read of 0x06, and any write of either row.
#[test]
fn s58w_exactly_the_two_guard_rows_are_read() {
    let s = write_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let own = principal_at(None, PRINCIPAL);
    let bind = binding_at(crate::key::AdminScope::System, BINDING);
    // the codec builds exactly those keys under the scope
    assert_eq!(
        PrincipalKey {
            home: None,
            principal: facts().principal,
        }
        .encode(&s)
        .unwrap(),
        own
    );
    assert_eq!(
        RoleBindingKey {
            binding: facts().binding,
        }
        .encode(&s)
        .unwrap(),
        bind
    );
    g.get::<PrincipalRecord>(&own).unwrap();
    g.get::<RoleBinding>(&bind).unwrap();

    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(None, [0xA2; 16])),
        "another principal's 0x04",
    );
    scope_violation(
        PrincipalKey {
            home: None,
            principal: PrincipalId::from_bytes([0xA2; 16]).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 key",
    );
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(Some([1; 16]), PRINCIPAL)),
        "the principal under a tenant home",
    );
    scope_violation(
        g.get::<RoleBinding>(&binding_at(crate::key::AdminScope::System, [0xB6; 16])),
        "another System binding",
    );
    scope_violation(
        RoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
        }
        .encode(&s)
        .map(|_| ()),
        "another binding's key",
    );
    scope_violation(
        g.get::<RoleBinding>(&binding_at(
            crate::key::AdminScope::Tenant([1; 16]),
            BINDING,
        )),
        "a tenant's 0x06",
    );
    scope_violation(g.scan_of::<RoleBinding>(), "a 0x06 range read");
    scope_violation(
        ScopedRange::<RoleBinding>::family().bounds(&s).map(|_| ()),
        "the 0x06 range bounds",
    );
    scope_violation(
        g.put(&own, &PrincipalRecord::default(), Some(Some(1))),
        "a 0x04 write",
    );
    scope_violation(
        g.put(&bind, &RoleBinding::default(), Some(Some(2))),
        "a 0x06 write",
    );
    scope_violation(g.delete::<RoleBinding>(&bind), "a 0x06 delete");
    // PRESERVE
    g.get::<PrincipalRecord>(&own).unwrap();
}

/// DENY (ruling (A)): the write purpose never touches the audit families 0x20-0x22 (keys forged under the scope that
/// builds them), and it builds none of their keys.
#[test]
fn s58w_the_write_scope_never_reaches_the_audit_rows() {
    let s = write_scope();
    let mut g = ScopeGate::new(&s).unwrap();
    let audit = MetadataScope::for_admin_audit(&s).unwrap();
    let ev = AdminAuditEventKey {
        partition: 0,
        seq: 1,
    }
    .encode(&audit)
    .unwrap();
    let head = AdminAuditHeadKey { partition: 0 }.encode(&audit).unwrap();
    let batch = AdminAuditBatchKey {
        partition: 0,
        batch_seq: 1,
    }
    .encode(&audit)
    .unwrap();
    let event = AdminAuditEvent::new(vec![0x5E; 32]).unwrap();
    scope_violation(g.put(&ev, &event, Some(None)), "0x20 insert");
    scope_violation(g.get::<AdminAuditHead>(&head), "0x21 get");
    scope_violation(
        g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None)),
        "0x21 put",
    );
    scope_violation(g.get::<AdminAuditBatch>(&batch), "0x22 get");
    let r = crate::admin_audit::admin_audit_batch_range(&audit, 0).unwrap();
    scope_violation(g.scan_range::<AdminAuditBatch>(&r), "0x22 range read");
    scope_violation(
        AdminAuditHeadKey { partition: 0 }.encode(&s).map(|_| ()),
        "an audit key built under the write scope",
    );
    for family in [0x20u8, 0x21, 0x22] {
        for op in OPS {
            assert!(!family_admitted(
                ScopePurpose::IngressGroupsWrite,
                DomainClass::Administrative,
                family,
                op
            ));
        }
    }
}

/// DENY (ruling (A)): the AdminAudit scope never touches an IngressGroup 0x0B row, and builds no 0x0B key.
#[test]
fn s58w_the_audit_scope_never_reaches_a_group() {
    let audit = MetadataScope::for_admin_audit(&write_scope()).unwrap();
    let mut g = ScopeGate::new(&audit).unwrap();
    let k = group_key(&write_scope(), 0x1B);
    scope_violation(g.get::<IngressGroup>(&k), "0x0B get");
    scope_violation(g.put(&k, &IngressGroup::default(), Some(None)), "0x0B put");
    scope_violation(
        IngressGroupKey {
            group: IngressGroupId::from_bytes([0x1B; 16]).unwrap(),
        }
        .encode(&audit)
        .map(|_| ()),
        "a 0x0B key under the audit scope",
    );
    for op in OPS {
        assert!(!family_admitted(
            ScopePurpose::AdminAudit,
            DomainClass::Infrastructure,
            0x0B,
            op
        ));
    }
    // PRESERVE: the audit scope appends under the system header (`01 20 00`)
    let head = AdminAuditHeadKey { partition: 0 }.encode(&audit).unwrap();
    assert!(head.starts_with(&[0x01, 0x20, 0x00, 0x21]));
    g.get::<AdminAuditHead>(&head).unwrap();
    g.put(&head, &AdminAuditHead { next_seq: 2 }, Some(None))
        .unwrap();
}

/// ruling (B). ALLOW: `for_admin_audit` of the write scope is the system's AdminAudit scope (no tenant, no namespace),
/// self-marked with the write's CommitId, and joins it. DENY: no tenant or namespace authority builds it (every other
/// purpose's scope, a tenant AdminAudit scope, a tenant LimitsAdmin scope, the write purpose without its facts), and a
/// scope of another commit or tenant does not join.
#[test]
fn s58w_the_system_audit_scope_is_built_only_from_system_authority() {
    let w = write_scope();
    let a = MetadataScope::for_admin_audit(&w).unwrap();
    assert_eq!(a.purpose(), ScopePurpose::AdminAudit);
    assert_eq!(a.domain(), DomainClass::Administrative);
    assert!(a.tenant_id().is_none() && a.namespace_id().is_none());
    assert_eq!(a.self_marked_commit(), Some(&commit()));
    MetadataScope::check_admin_audit_join(&w, &a).unwrap();

    let mut refused = 0usize;
    for p in EVERY_PURPOSE {
        if matches!(
            p,
            ScopePurpose::IngressGroupsWrite | ScopePurpose::CredentialReset
        ) {
            continue;
        }
        let s = scope(p, 2);
        let what = format!("{p:?}");
        scope_violation(MetadataScope::for_admin_audit(&s).map(|_| ()), &what);
        scope_violation(MetadataScope::check_admin_audit_join(&s, &a), &what);
        refused += 1;
    }
    assert_eq!(refused, EVERY_PURPOSE.len() - 2);
    // (S4.10 P2 (c)) ALLOW: a redeem scope (purpose 61) builds the system's audit scope of its own commit and joins it;
    // DENY: it never joins the ingress write's
    let r = scope(ScopePurpose::CredentialReset, 2);
    let ra = MetadataScope::for_admin_audit(&r).unwrap();
    assert!(ra.tenant_id().is_none() && ra.purpose() == ScopePurpose::AdminAudit);
    assert_eq!(ra.self_marked_commit(), r.self_marked_commit());
    MetadataScope::check_admin_audit_join(&r, &ra).unwrap();
    scope_violation(
        MetadataScope::check_admin_audit_join(&r, &a),
        "a redeem joining another commit's audit",
    );
    let t = TenantId::from_bytes([1; 16]).unwrap();
    let tenant_audit = MetadataScope::for_test_admin_audit(Some(t), commit(), deadline());
    scope_violation(
        MetadataScope::for_admin_audit(&tenant_audit).map(|_| ()),
        "a tenant AdminAudit scope",
    );
    let tenant_limits = MetadataScope::for_test_limits_admin(
        t,
        None,
        commit(),
        deadline(),
        Some(facts().principal),
    );
    scope_violation(
        MetadataScope::for_admin_audit(&tenant_limits).map(|_| ()),
        "a tenant LimitsAdmin scope",
    );
    // a join of another commit's or a tenant's audit scope is refused
    let other_commit = MetadataScope::for_test_admin_audit(
        None,
        CommitId::from_bytes([0xCA; 16]).unwrap(),
        deadline(),
    );
    scope_violation(
        MetadataScope::check_admin_audit_join(&w, &other_commit),
        "another commit's audit scope",
    );
    scope_violation(
        MetadataScope::check_admin_audit_join(&w, &tenant_audit),
        "a tenant's audit scope",
    );
    scope_violation(
        MetadataScope::check_admin_audit_join(&w, &w),
        "the write scope as its own audit scope",
    );
}
