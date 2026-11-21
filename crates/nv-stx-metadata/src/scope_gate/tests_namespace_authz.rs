//! S4.21 `internal.auz.evaluate` (nv-stx5's SEAM-03 ruling of 14 November 2026, items 2-5): the `NamespaceAuthzRead`
//! scope (purpose 28). Its table written out by hand (family codes as literals), then one deny and one allow per rule:
//! read only; its own namespace's 0x43 only; its NsPolicy stripe 0 only; its subject's 0x04 under its tenant or the
//! system home only; no marker, no unchecked operation.

use super::*;
use crate::authority::{NamespaceRoleBindingKey, PolicyStripeKey, StripeScope};
use crate::records::cluster_session::PrincipalRecord;
use crate::records::publication::PolicyStripe;
use crate::records::role_binding::{BindingScope, BindingScopeKind, binding_subject::Subject};
use nv_stx_types::id::{PrincipalId, RoleBindingId};

/// The purpose's whole table: 0x43 get and range read, NsPolicy 0x05 get (namespace domain), Principal 0x04 get
/// (administrative domain), and (S3.6 slice 1b, nv-stx5's read-side condition) its own pair's NamespaceOwnership 0x02
/// get (infrastructure domain). Nothing else in any domain.
const ALLOWS: &[(DomainClass, u8, FamilyOp)] = &[
    (DomainClass::Namespace, 0x05, Get),
    (DomainClass::Namespace, 0x43, Get),
    (DomainClass::Namespace, 0x43, Scan),
    (DomainClass::Administrative, 0x04, Get),
    (DomainClass::Infrastructure, 0x02, Get),
];

fn subject() -> PrincipalId {
    PrincipalId::from_bytes([0xA1; 16]).unwrap()
}
fn authz(n: u8) -> MetadataScope {
    MetadataScope::for_test_namespace_authz_read(tenant(), ns(n), subject(), deadline())
}
fn binding_key(s: &MetadataScope) -> Vec<u8> {
    NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    }
    .encode(s)
    .unwrap()
}
fn stripe_key(s: &MetadataScope, stripe: u16) -> Vec<u8> {
    PolicyStripeKey {
        scope: StripeScope::Namespace,
        stripe,
    }
    .encode(s)
    .unwrap()
}
fn row() -> NamespaceRoleBinding {
    NamespaceRoleBinding {
        binding_id: vec![0xB1; 16],
        subject: Some(Subject::PrincipalId(vec![0xA1; 16])),
        role_id: [[0; 14].as_slice(), &[0x01, 0x0B]].concat(),
        scope: Some(BindingScope {
            kind: BindingScopeKind::Namespace as i32,
            tenant_id: vec![1; 16],
            namespace_id: vec![2; 16],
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

#[test]
fn s421_the_namespace_authz_table_is_exactly_the_ruled_set() {
    assert!(restricts(ScopePurpose::NamespaceAuthzRead));
    let mut admitted = 0usize;
    for domain in DOMAINS {
        for family in 0..=u8::MAX {
            for op in OPS {
                let want = ALLOWS.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::NamespaceAuthzRead, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, ALLOWS.len());
}

/// ALLOW (item 5): the subject's binding read (point get and range read) and the namespace's stripe 0 and the
/// subject's 0x04 (both homes) in one transaction's gate. DENY: a write of each, a delete, a marker and the unchecked
/// operations.
#[test]
fn s421_reads_pass_and_every_write_is_refused() {
    let s = authz(2);
    let mut g = ScopeGate::new(&s).unwrap();
    g.get::<NamespaceRoleBinding>(&binding_key(&s)).unwrap();
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    g.scan(0x43).unwrap();
    g.get::<PolicyStripe>(&stripe_key(&s, 0)).unwrap();
    for home in [Some(tenant()), None] {
        let k = PrincipalKey {
            home,
            principal: subject(),
        }
        .encode(&s)
        .unwrap();
        g.get::<PrincipalRecord>(&k).unwrap();
    }
    scope_violation(g.put(&binding_key(&s), &row(), Some(None)), "0x43 insert");
    scope_violation(g.put(&binding_key(&s), &row(), None), "0x43 overwrite");
    scope_violation(
        g.delete::<NamespaceRoleBinding>(&binding_key(&s)),
        "0x43 delete",
    );
    scope_violation(
        g.put(
            &stripe_key(&s, 0),
            &PolicyStripe {
                policy_generation: 2,
            },
            None,
        ),
        "stripe put",
    );
    scope_violation(g.unchecked(), "lock ahead / guard / fenced read");
    scope_violation(g.marker(&standalone()), "commit marker");
    scope_violation(refuse_grant_scope(&s), "resolve / read snapshot");
}

/// DENY (item 5): another namespace's 0x43 row (a forged key from a scope of namespace 3) and its stripe; a stripe
/// other than 0; another family of the own namespace (a bucket record).
#[test]
fn s421_another_namespace_stripe_or_family_is_refused() {
    let s = authz(2);
    let other = authz(3);
    let g = ScopeGate::new(&s).unwrap();
    scope_violation(
        g.get::<NamespaceRoleBinding>(&binding_key(&other)),
        "another namespace's 0x43",
    );
    scope_violation(
        g.get::<PolicyStripe>(&stripe_key(&other, 0)),
        "another namespace's stripe 0",
    );
    scope_violation(
        g.get::<PolicyStripe>(&stripe_key(&s, 1)),
        "stripe 1 of the own namespace",
    );
    let bucket = BucketRecordKey {
        bucket: BucketId::from_bytes([0x0B; 16]).unwrap(),
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<BucketRecord>(&bucket),
        "a bucket record of the own namespace",
    );
    scope_violation(g.scan(0x03), "a bucket range read");
    // PRESERVE on the same gate: the own namespace's binding still reads
    g.get::<NamespaceRoleBinding>(&binding_key(&s)).unwrap();
}

/// nv-stx5's condition 1 on purpose 28's NsPolicy `0x05` read (owner conditions on PR/auz-evaluate): only the own
/// namespace's `StripeScope::Namespace` stripe 0, by point get. DENY: the own namespace's bucket stripe (stripe 0 of a
/// `StripeScope::Bucket`), a range read of the stripe family, and a stripe put and delete. ALLOW on the same gate (one
/// transaction's): the stripe-0 get beside the `0x43` range read.
#[test]
fn s421_c1_only_the_namespace_stripe_0_is_read_by_point_get() {
    let s = authz(2);
    let mut g = ScopeGate::new(&s).unwrap();
    let bucket_stripe = PolicyStripeKey {
        scope: StripeScope::Bucket(BucketId::from_bytes([0x0B; 16]).unwrap()),
        stripe: 0,
    }
    .encode(&s)
    .unwrap();
    scope_violation(
        g.get::<PolicyStripe>(&bucket_stripe),
        "a bucket stripe of the own namespace",
    );
    scope_violation(g.scan(0x05), "a range read of the stripe family");
    scope_violation(g.scan_of::<PolicyStripe>(), "a typed stripe range read");
    let bump = PolicyStripe {
        policy_generation: 2,
    };
    scope_violation(g.put(&stripe_key(&s, 0), &bump, None), "stripe 0 put");
    scope_violation(
        g.put(&stripe_key(&s, 0), &bump, Some(Some(1))),
        "stripe 0 compare-and-set",
    );
    scope_violation(
        g.delete::<PolicyStripe>(&stripe_key(&s, 0)),
        "stripe 0 delete",
    );
    // ALLOW: the 0x43 range read and the stripe-0 point get, both admitted by this one transaction's gate
    g.scan_of::<NamespaceRoleBinding>().unwrap();
    g.get::<PolicyStripe>(&stripe_key(&s, 0)).unwrap();
}

/// DENY (item 3): another principal's 0x04 is not even encodable under the scope, and a forged key of it (built under
/// another subject's scope) is refused by the gate, as is the subject's row under another tenant's home. ALLOW: the
/// subject's own row.
#[test]
fn s421_only_the_subjects_0x04_is_read() {
    let s = authz(2);
    let g = ScopeGate::new(&s).unwrap();
    let other = PrincipalId::from_bytes([0xA2; 16]).unwrap();
    scope_violation(
        PrincipalKey {
            home: Some(tenant()),
            principal: other,
        }
        .encode(&s)
        .map(|_| ()),
        "another principal's 0x04 key",
    );
    let other_scope =
        MetadataScope::for_test_namespace_authz_read(tenant(), ns(2), other, deadline());
    let forged = PrincipalKey {
        home: Some(tenant()),
        principal: other,
    }
    .encode(&other_scope)
    .unwrap();
    scope_violation(
        g.get::<PrincipalRecord>(&forged),
        "another principal's 0x04",
    );
    let other_tenant = TenantId::from_bytes([9; 16]).unwrap();
    scope_violation(
        PrincipalKey {
            home: Some(other_tenant),
            principal: subject(),
        }
        .encode(&s)
        .map(|_| ()),
        "the subject under another tenant's home",
    );
    let own = PrincipalKey {
        home: Some(tenant()),
        principal: subject(),
    }
    .encode(&s)
    .unwrap();
    g.get::<PrincipalRecord>(&own).unwrap();
    // the profile scope's administrative rows are not this purpose's
    let tenant_row = TenantRecordKey { tenant: tenant() }.encode(&s);
    assert!(
        tenant_row.is_err(),
        "a TenantRecord key under NamespaceAuthzRead"
    );
}
