//! S5.8 slice 1 (nv-stx5's SEAM-03 ruling of 15 November 2026, items 3 and 4): the `IngressGroups` (32) and
//! `RoleBindingRead` (25) scopes. Each table written out by hand (family codes as literals), then one deny per refused
//! class and one allow per admitted read:
//! - `IngressGroups`: infrastructure IngressGroup 0x0B point gets only, each exactly one group's key.
//! - `RoleBindingRead`: System administrative RoleBinding 0x06 point gets and the one range read (bounds the System
//!   0x06 header), and the subject's system-home Principal 0x04 point get; never a tenant's 0x06.

use super::*;
use crate::authority::{IngressGroupKey, RoleBindingKey, ScanKey, ScopedRange};
use crate::key::KeyBuf;
use crate::records::cluster_session::PrincipalRecord;
use crate::records::ingress_group::IngressGroup;
use crate::records::role_binding::{
    BindingScope, BindingScopeKind, RoleBinding, binding_subject::Subject,
};
use crate::records::tenant_record::TenantRecord;
use nv_stx_types::id::{IngressGroupId, PrincipalId, RoleBindingId};

/// IngressGroups' whole table: infrastructure 0x0B point get. Nothing else in any domain.
const INGRESS_ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[(DomainClass::Infrastructure, 0x0B, Get)];
/// RoleBindingRead's whole table: administrative 0x06 point get and range read, administrative 0x04 point get.
const ROLE_BINDING_READ_ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Administrative, 0x04, Get),
    (DomainClass::Administrative, 0x06, Get),
    (DomainClass::Administrative, 0x06, Scan),
];

fn ingress() -> MetadataScope {
    MetadataScope::for_test_ingress_groups(deadline())
}
fn group_key(s: &MetadataScope, g: u8) -> Vec<u8> {
    IngressGroupKey {
        group: IngressGroupId::from_bytes([g; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn subject() -> PrincipalId {
    PrincipalId::from_bytes([0xA1; 16]).unwrap()
}
fn rb_read() -> MetadataScope {
    MetadataScope::for_test_role_binding_read(subject(), deadline())
}
fn binding_key(s: &MetadataScope) -> Vec<u8> {
    RoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
/// A key the codec builds for no scope of this purpose: `01 20 01 ‖ tenant ‖ 06 ‖ binding_id`.
fn tenant_binding_key() -> Vec<u8> {
    let mut k = KeyBuf::administrative(crate::key::AdminScope::Tenant([1; 16]), 0x06).unwrap();
    k.id(&[0xB6; 16]).unwrap();
    k.finish().unwrap()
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
fn system_binding(kind: BindingScopeKind) -> RoleBinding {
    RoleBinding {
        binding_id: vec![0xB6; 16],
        subject: Some(Subject::PrincipalId(vec![0xA1; 16])),
        role_id: [[0; 14].as_slice(), &[0x01, 0x01]].concat(),
        scope: Some(BindingScope {
            kind: kind as i32,
            tenant_id: if kind == BindingScopeKind::Tenant {
                vec![1; 16]
            } else {
                Vec::new()
            },
            namespace_id: Vec::new(),
            bucket_id: Vec::new(),
            prefix: Vec::new(),
        }),
        conditions: Vec::new(),
        delegable: false,
        granted_by: vec![0x5A; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    }
}

fn table_is(purpose: ScopePurpose, allows: &[(DomainClass, u8, FamilyOp)]) {
    assert!(restricts(purpose));
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = allows.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(purpose, domain, family, op),
                    want,
                    "{purpose:?} {domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, allows.len());
}

#[test]
fn s58_both_tables_are_exactly_the_ruled_sets() {
    assert_eq!(ScopePurpose::IngressGroups as u8, 32);
    assert_eq!(ScopePurpose::RoleBindingRead as u8, 25);
    table_is(ScopePurpose::IngressGroups, INGRESS_ALLOWS);
    table_is(ScopePurpose::RoleBindingRead, ROLE_BINDING_READ_ALLOWS);
}

/// ALLOW (item 3): a point read of one group's key. DENY (item 3 (b), (c)): a range read (typed and named), an insert,
/// an overwrite, a compare-and-set, a delete, a marker and the unchecked operations.
#[test]
fn s58_ingress_point_read_passes_and_everything_else_is_refused() {
    let s = ingress();
    let mut g = ScopeGate::new(&s).unwrap();
    let k = group_key(&s, 0x1B);
    // independent oracle: the key bytes, `01 10 0B ‖ group_id`
    assert_eq!(k, [[0x01, 0x10, 0x0B].as_slice(), &[0x1B; 16]].concat());
    g.get::<IngressGroup>(&k).unwrap();
    scope_violation(g.scan_of::<IngressGroup>(), "typed range read");
    scope_violation(g.scan(0x0B), "named range read");
    let body = IngressGroup::default();
    scope_violation(g.put(&k, &body, Some(None)), "insert");
    scope_violation(g.put(&k, &body, None), "overwrite");
    scope_violation(g.put(&k, &body, Some(Some(1))), "compare-and-set");
    scope_violation(g.delete::<IngressGroup>(&k), "delete");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    // PRESERVE on the same gate after every refusal
    g.get::<IngressGroup>(&group_key(&s, 0x2B)).unwrap();
}

/// DENY (item 3 (b)): a forged key of another infrastructure family, a group key with a trailing byte, and keys of
/// other domains (an administrative and a namespace row, forged under scopes that may build them).
#[test]
fn s58_ingress_other_families_and_domains_are_refused() {
    let s = ingress();
    let g = ScopeGate::new(&s).unwrap();
    let time_policy = KeyBuf::infrastructure(0x0F).finish().unwrap();
    scope_violation(
        g.get::<IngressGroup>(&time_policy),
        "another infrastructure family's key",
    );
    let mut tail = group_key(&s, 0x1B);
    tail.push(0);
    scope_violation(g.get::<IngressGroup>(&tail), "a key with a trailing byte");
    let prefix = KeyBuf::infrastructure(0x0B).finish().unwrap();
    scope_violation(g.get::<IngressGroup>(&prefix), "the family prefix");
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(None, [0xA1; 16])),
        "an administrative row",
    );
    let ns_scope = scope(ScopePurpose::ObjectIo, 2);
    let bucket = bucket_key().encode(&ns_scope).unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "a namespace row");
    // the scope builds no administrative or namespace key at all
    scope_violation(
        PrincipalKey {
            home: None,
            principal: subject(),
        }
        .encode(&s)
        .map(|_| ()),
        "a 0x04 key under IngressGroups",
    );
    scope_violation(bucket_key().encode(&s).map(|_| ()), "a namespace key");
}

/// DENY (item 3 (a)): no scope of another purpose builds an ingress-group key, and every other restricting purpose's
/// gate refuses the read scope's exact key.
#[test]
fn s58_only_the_ingress_scope_names_a_group() {
    let k = group_key(&ingress(), 0x1B);
    let mut others = 0usize;
    for p in EVERY_PURPOSE {
        if p == ScopePurpose::IngressGroups {
            continue;
        }
        others += 1;
        let s = scope(p, 2);
        let what = format!("{p:?}");
        // (S5.8 slice 2, nv-stx5's ruling (A)) the one ruled exception, asserted rather than skipped: the write scope
        // names the same exact key and its gate reads it (its own table is `tests_s58_writes.rs`)
        if p == ScopePurpose::IngressGroupsWrite {
            let own = IngressGroupKey {
                group: IngressGroupId::from_bytes([0x1B; 16]).unwrap(),
            }
            .encode(&s)
            .unwrap();
            assert_eq!(own, k);
            ScopeGate::new(&s).unwrap().get::<IngressGroup>(&k).unwrap();
            continue;
        }
        scope_violation(
            IngressGroupKey {
                group: IngressGroupId::from_bytes([0x1B; 16]).unwrap(),
            }
            .encode(&s)
            .map(|_| ()),
            &what,
        );
        if restricts(p) {
            scope_violation(ScopeGate::new(&s).unwrap().get::<IngressGroup>(&k), &what);
        }
    }
    assert_eq!(others, EVERY_PURPOSE.len() - 1);
}

/// ALLOW (item 4 (d)): a System admin binding read for the subject (point get and the range read, whose bounds are the
/// System 0x06 header exactly, paged by `after`), and the subject's 0x04 point read at the system home. DENY: a write
/// of each, a delete, a marker and the unchecked operations.
#[test]
fn s58_role_binding_reads_pass_and_every_write_is_refused() {
    let s = rb_read();
    let mut g = ScopeGate::new(&s).unwrap();
    let k = binding_key(&s);
    // independent oracle: `01 20 00 06 ‖ binding_id`
    assert_eq!(
        k,
        [[0x01, 0x20, 0x00, 0x06].as_slice(), &[0xB6; 16]].concat()
    );
    g.get::<RoleBinding>(&k).unwrap();
    g.scan_of::<RoleBinding>().unwrap();
    let r = ScopedRange::<RoleBinding>::family().bounds(&s).unwrap();
    assert_eq!(
        (r.start.as_slice(), r.end.as_slice()),
        (
            [0x01, 0x20, 0x00, 0x06].as_slice(),
            [0x01, 0x20, 0x00, 0x07].as_slice()
        )
    );
    let page = ScopedRange::<RoleBinding>::family()
        .after(RoleBindingKey {
            binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
        })
        .bounds(&s)
        .unwrap();
    assert_eq!(page.start, [k.as_slice(), &[0x00]].concat());
    assert_eq!(page.end, r.end);
    let parsed = <RoleBindingKey as ScanKey>::decode_under(&s, &k).unwrap();
    assert_eq!(parsed.binding.as_bytes(), &[0xB6; 16]);
    let own = principal_at(None, [0xA1; 16]);
    assert_eq!(
        PrincipalKey {
            home: None,
            principal: subject(),
        }
        .encode(&s)
        .unwrap(),
        own
    );
    g.get::<PrincipalRecord>(&own).unwrap();

    let b = system_binding(BindingScopeKind::System);
    scope_violation(g.put(&k, &b, Some(None)), "0x06 insert");
    scope_violation(g.put(&k, &b, None), "0x06 overwrite");
    scope_violation(g.put(&k, &b, Some(Some(1))), "0x06 compare-and-set");
    scope_violation(g.delete::<RoleBinding>(&k), "0x06 delete");
    scope_violation(
        g.put(&own, &PrincipalRecord::default(), Some(None)),
        "0x04 insert",
    );
    scope_violation(g.delete::<PrincipalRecord>(&own), "0x04 delete");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
    scope_violation(g.scan(0x06), "a named namespace-domain range read");
    // PRESERVE on the same gate after every refusal
    g.get::<RoleBinding>(&k).unwrap();
}

/// DENY (item 4 (b)): a tenant's 0x06 row, by key (forged) and by range (no lead or tenant range exists; a leaded
/// range is refused), and a scanned key under the tenant header; the read scope's bounds under any other scope.
#[test]
fn s58_a_tenant_binding_is_not_reachable() {
    let s = rb_read();
    let g = ScopeGate::new(&s).unwrap();
    let tk = tenant_binding_key();
    scope_violation(g.get::<RoleBinding>(&tk), "a tenant's 0x06 row");
    let mut tail = binding_key(&s);
    tail.push(0);
    scope_violation(
        g.get::<RoleBinding>(&tail),
        "a 0x06 key with a trailing byte",
    );
    assert!(<RoleBindingKey as ScanKey>::decode_under(&s, &tk).is_err());
    scope_violation(
        ScopedRange::<RoleBinding>::lead_byte(0x00)
            .bounds(&s)
            .map(|_| ()),
        "a leaded 0x06 range",
    );
    for p in EVERY_PURPOSE {
        // (S4.2-C) the System grant's scope reads and inserts System 0x06 rows by ruling; its own pairs are in
        // tests_system_grant.rs; (S3.6 slice 1a) the tenant create's reads them for its decision, its pairs in
        // tests_tenant_create.rs
        // (S3.6 slice 1b) and the namespace create's likewise, its pairs in tests_namespace_create.rs
        // (S4.10 P2 (b)) and the credential-reset issue's likewise (read only, System header), its pairs in
        // tests_credential_reset.rs
        if p == ScopePurpose::RoleBindingRead
            || p == ScopePurpose::SystemRoleBindingAdmin
            || p == ScopePurpose::TenantCreate
            || p == ScopePurpose::NamespaceCreate
            || p == ScopePurpose::CredentialResetIssue
        {
            continue;
        }
        let other = scope(p, 2);
        let what = format!("{p:?}");
        scope_violation(
            ScopedRange::<RoleBinding>::family()
                .bounds(&other)
                .map(|_| ()),
            &what,
        );
        scope_violation(
            RoleBindingKey {
                binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
            }
            .encode(&other)
            .map(|_| ()),
            &what,
        );
        assert!(<RoleBindingKey as ScanKey>::decode_under(&other, &binding_key(&s)).is_err());
    }
}

/// DENY (item 4 (c)): another principal's 0x04 at the system home, the subject's 0x04 under a tenant home (both by a
/// refused key build and by a forged key), and every other administrative family (TenantRecord 0x01).
#[test]
fn s58_only_the_subjects_system_0x04_is_read() {
    let s = rb_read();
    let g = ScopeGate::new(&s).unwrap();
    let other = PrincipalId::from_bytes([0xA2; 16]).unwrap();
    scope_violation(
        PrincipalKey {
            home: None,
            principal: other,
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 key",
    );
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(None, [0xA2; 16])),
        "another principal's 0x04",
    );
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: subject(),
        }
        .encode(&s)
        .map(|_| ()),
        "the subject under a tenant home",
    );
    scope_violation(
        g.get::<PrincipalRecord>(&principal_at(Some([1; 16]), [0xA1; 16])),
        "the subject's forged tenant-home 0x04",
    );
    let tenant_row = KeyBuf::administrative(crate::key::AdminScope::Tenant([1; 16]), 0x01)
        .unwrap()
        .finish()
        .unwrap();
    scope_violation(g.get::<TenantRecord>(&tenant_row), "a TenantRecord 0x01");
    assert!(TenantRecordKey { tenant: tenant() }.encode(&s).is_err());
    // PRESERVE: the subject's own row
    g.get::<PrincipalRecord>(&principal_at(None, [0xA1; 16]))
        .unwrap();
}

/// DENY (item 4 (d)): namespace and staging rows. A namespace role binding (forged under a scope that may build it) and
/// a namespace bucket record are refused by the gate; the scope builds no namespace key.
#[test]
fn s58_role_binding_read_reaches_no_namespace_row() {
    let s = rb_read();
    let g = ScopeGate::new(&s).unwrap();
    let ns_scope = scope(ScopePurpose::ObjectIo, 2);
    let bucket = bucket_key().encode(&ns_scope).unwrap();
    scope_violation(g.get::<BucketRecord>(&bucket), "a namespace bucket record");
    let authz =
        MetadataScope::for_test_namespace_authz_read(tenant(), ns(2), subject(), deadline());
    let nrb = crate::authority::NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB6; 16]).unwrap(),
    }
    .encode(&authz)
    .unwrap();
    scope_violation(
        g.get::<NamespaceRoleBinding>(&nrb),
        "a namespace role binding",
    );
    scope_violation(
        g.scan_of::<NamespaceRoleBinding>(),
        "a namespace binding range",
    );
    scope_violation(bucket_key().encode(&s).map(|_| ()), "a namespace key");
    for family in 0..=u8::MAX {
        for op in OPS {
            assert!(
                !family_admitted(
                    ScopePurpose::RoleBindingRead,
                    DomainClass::NamespaceStaging,
                    family,
                    op
                ),
                "staging {family:#04x} {op:?}"
            );
        }
    }
}

/// INV-MD-05: a binding is released only under the administrative scope its body names: a System binding owns the
/// System key, a Tenant binding does not.
#[test]
fn s58_a_binding_owns_only_its_own_scopes_key() {
    let s = rb_read();
    let k = binding_key(&s);
    assert!(
        system_binding(BindingScopeKind::System)
            .owns_key(&k)
            .unwrap()
    );
    assert!(
        !system_binding(BindingScopeKind::Tenant)
            .owns_key(&k)
            .unwrap()
    );
    assert!(
        system_binding(BindingScopeKind::Tenant)
            .owns_key(&tenant_binding_key())
            .unwrap()
    );
    let self_key = system_binding(BindingScopeKind::System)
        .self_key()
        .unwrap()
        .unwrap();
    assert_eq!(self_key.encode(&s).unwrap(), k);
}
