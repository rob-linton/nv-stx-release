//! S4.7 S1: `authz_read::bindings` over the TEST-ONLY in-memory double of `bucket_admin::tests` (never integration
//! evidence, INV-MD-46), whose scan applies the scope gate and CP-019's value reader (`decode_record`, owner stamp
//! included). Rows are planted as stored bytes, keys spelled through the key codec's builders.
//!
//! ALLOW: the three ranges in one transaction, with one read timestamp; the rows feed `effective_permission`, which
//! grants a namespace-scope and a tenant-scope `namespace.key-admin` binding. DENY: a scope that is not the grant's or
//! another target; a foreign-owner row; a row naming another namespace; a range over the cap (503, never partial); a
//! group-subject binding alone; any write and another family through the policy-read scope.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::bucket_admin::tests::{Mem, block_on};
use nv_stx_auth::catalogue::{ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE, ROLE_NAMESPACE_KEY_ADMIN};
use nv_stx_auth::rbac::{AuthzTarget, Grounds, Permission, PrincipalView, effective_permission};
use nv_stx_errors::Deadline;
use nv_stx_metadata::authority::Record;
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_metadata::records::namespace_security_profile::NamespaceSecurityProfile;
use nv_stx_metadata::records::role_binding::{BindingCondition, RoleBindingState};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_types::principal::PrincipalHome;
use std::time::{Duration, Instant};

const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];
const P: [u8; 16] = [0x50; 16];
const NOW: u64 = 1_800_000_000_000_000_000;

fn target() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(T).unwrap(),
        namespace: NamespaceId::from_bytes(N).unwrap(),
    }
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn authz() -> MetadataScope {
    let t = target();
    MetadataScope::for_test_authz_policy_read(t.tenant, t.namespace, deadline())
}
fn code<V: core::fmt::Debug>(r: Result<V, MdError>) -> nv_stx_errors::ErrorCode {
    r.unwrap_err().code()
}

fn scope_body(kind: BindingScopeKind, t: &[u8], n: &[u8]) -> Option<BindingScope> {
    Some(BindingScope {
        kind: kind as i32,
        tenant_id: t.to_vec(),
        namespace_id: n.to_vec(),
        bucket_id: Vec::new(),
        prefix: Vec::new(),
    })
}

macro_rules! body {
    ($ty:ident, $id:expr, $subject:expr, $scope:expr) => {
        $ty {
            binding_id: vec![$id; 16],
            subject: Some($subject),
            role_id: ROLE_NAMESPACE_KEY_ADMIN.to_vec(),
            scope: $scope,
            conditions: Vec::<BindingCondition>::new(),
            delegable: false,
            granted_by: vec![0x08; 16],
            generation: 1,
            state: RoleBindingState::Active as i32,
            not_after_ns: None,
        }
    };
}

/// `body` stored at `key`, stamped for `owner`.
fn stored<R: Record>(key: &[u8], body: &R, owner: ([u8; 16], [u8; 16])) -> Vec<u8> {
    let (kh, _) = read_header(key).unwrap();
    let mut b = Vec::new();
    body.encode_body(&mut b).unwrap();
    let h = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner.0,
        owner_namespace: owner.1,
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &b).unwrap()
}

fn admin_key(a: AdminScope, id: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(a, 0x06).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}
fn ns_key(t: [u8; 16], n: [u8; 16], id: u8) -> Vec<u8> {
    let mut k = KeyBuf::namespace(&t, &n, 0x43).unwrap();
    k.id(&[id; 16]).unwrap();
    k.finish().unwrap()
}

fn plant_system(m: &Mem, id: u8, who: [u8; 16]) {
    let b = body!(
        RoleBinding,
        id,
        Subject::PrincipalId(who.to_vec()),
        scope_body(BindingScopeKind::System, &[], &[])
    );
    let k = admin_key(AdminScope::System, id);
    m.insert_value(k.clone(), stored(&k, &b, ([0; 16], [0; 16])));
}
fn plant_tenant(m: &Mem, t: [u8; 16], id: u8, who: [u8; 16]) {
    let b = body!(
        RoleBinding,
        id,
        Subject::PrincipalId(who.to_vec()),
        scope_body(BindingScopeKind::Tenant, &t, &[])
    );
    let k = admin_key(AdminScope::Tenant(t), id);
    m.insert_value(k.clone(), stored(&k, &b, (t, [0; 16])));
}
fn plant_ns(m: &Mem, t: [u8; 16], n: [u8; 16], id: u8, subject: Subject) {
    let b = body!(
        NamespaceRoleBinding,
        id,
        subject,
        scope_body(BindingScopeKind::Namespace, &t, &n)
    );
    let k = ns_key(t, n, id);
    m.insert_value(k.clone(), stored(&k, &b, (t, n)));
}

fn member() -> PrincipalView {
    PrincipalView {
        id: PrincipalId::from_bytes(P).unwrap(),
        home: PrincipalHome::Tenant(TenantId::from_bytes(T).unwrap()),
        active: true,
        assurance: 2,
        active_tenant_root_of: None,
    }
}
fn authz_target() -> AuthzTarget {
    AuthzTarget {
        action: ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE.parse().unwrap(),
        tenant: target().tenant,
        namespace: target().namespace,
        reason_given: false,
    }
}

/// ALLOW: one transaction reads the system range, the target tenant's and the target namespace's, at one timestamp;
/// rows of another tenant's administrative range and of another namespace are not in any range read. The namespace-
/// scope binding and (separately) the tenant-scope binding each grant the profile update.
#[test]
fn s47_bindings_reads_the_three_ranges_in_one_transaction() {
    let m = Mem::default();
    plant_system(&m, 0xA1, [0x60; 16]);
    plant_tenant(&m, T, 0xA2, P);
    plant_ns(&m, T, N, 0xA3, Subject::PrincipalId(P.to_vec()));
    // PRESERVE neighbours: another tenant's administrative binding and another namespace's binding of the same principal
    plant_tenant(&m, [0x12; 16], 0xA4, P);
    plant_ns(&m, T, [0x23; 16], 0xA5, Subject::PrincipalId(P.to_vec()));
    let got = block_on(bindings(&m, &authz(), &target())).unwrap();
    assert_eq!(m.begins(), 1, "one transaction");
    assert_eq!(got.read_ts, 1, "the transaction's one start timestamp");
    let ids: Vec<u8> = got
        .bindings
        .iter()
        .map(|b| b.binding.as_bytes()[0])
        .collect();
    assert_eq!(ids, vec![0xA1, 0xA2, 0xA3]);
    assert_eq!(got.skipped_groups, 0);
    assert_eq!(got.bindings[0].scope, ResourceScope::System);
    assert_eq!(
        got.bindings[1].scope,
        ResourceScope::Tenant(target().tenant)
    );
    assert_eq!(
        got.bindings[2].scope,
        ResourceScope::Namespace(target().tenant, target().namespace)
    );
    // each grant alone is effective
    for one in [&got.bindings[1], &got.bindings[2]] {
        assert_eq!(
            effective_permission(&member(), &authz_target(), core::slice::from_ref(one), NOW),
            Permission::Allow(Grounds::Binding(one.binding))
        );
    }
}

/// DENY: a scope of another purpose, and a policy-read scope of another namespace than the target; nothing is read.
#[test]
fn s47_bindings_refuses_another_scope_or_target() {
    let m = Mem::default();
    let other = MetadataScope::for_test_authz_policy_read(
        target().tenant,
        NamespaceId::from_bytes([0x23; 16]).unwrap(),
        deadline(),
    );
    assert_eq!(
        code(block_on(bindings(&m, &other, &target()))),
        md::MD_SCOPE_VIOLATION
    );
    let profile = MetadataScope::for_test_namespace_profile(
        target().tenant,
        target().namespace,
        nv_stx_types::id::CommitId::from_bytes([0xC0; 16]).unwrap(),
        deadline(),
    );
    assert_eq!(
        code(block_on(bindings(&m, &profile, &target()))),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(m.begins(), 0);
}

/// DENY (owner stamp, INV-MD-05): a row in the target tenant's range holding bytes another tenant's writer stamped
/// fails the whole read; DENY (range, INV-AUZ-16): a namespace row whose body names another namespace fails it too.
/// Neither is ever skipped.
#[test]
fn s47_bindings_fails_closed_on_a_foreign_owner_or_scope() {
    let m = Mem::default();
    plant_ns(&m, T, N, 0xA3, Subject::PrincipalId(P.to_vec()));
    let other = [0x12; 16];
    let b = body!(
        RoleBinding,
        0xA2,
        Subject::PrincipalId(P.to_vec()),
        scope_body(BindingScopeKind::Tenant, &other, &[])
    );
    let theirs = stored(
        &admin_key(AdminScope::Tenant(other), 0xA2),
        &b,
        (other, [0; 16]),
    );
    m.insert_value(admin_key(AdminScope::Tenant(T), 0xA2), theirs);
    assert_eq!(
        code(block_on(bindings(&m, &authz(), &target()))),
        md::MD_OWNERSHIP_MISMATCH
    );

    let m = Mem::default();
    let b = body!(
        NamespaceRoleBinding,
        0xA3,
        Subject::PrincipalId(P.to_vec()),
        scope_body(BindingScopeKind::Namespace, &T, &[0x23; 16])
    );
    let k = ns_key(T, N, 0xA3);
    m.insert_value(k.clone(), stored(&k, &b, (T, N)));
    assert_eq!(
        code(block_on(bindings(&m, &authz(), &target()))),
        md::MD_VALUE_MALFORMED
    );
}

/// The hard cap per range. ALLOW: exactly the cap. DENY: one more fails the whole read 503-class
/// (`MD_AUTHORITY_UNAVAILABLE`, authority unavailable, retryable), never a partial set.
#[test]
fn s47_bindings_past_the_cap_is_503_never_partial() {
    let cap = u8::try_from(AUTHZ_POLICY_READ_RANGE_CAP).unwrap();
    let m = Mem::default();
    for i in 0..cap {
        plant_ns(
            &m,
            T,
            N,
            i.wrapping_add(1),
            Subject::PrincipalId(P.to_vec()),
        );
    }
    let got = block_on(bindings(&m, &authz(), &target())).unwrap();
    assert_eq!(got.bindings.len(), usize::from(cap));
    plant_ns(
        &m,
        T,
        N,
        cap.wrapping_add(1),
        Subject::PrincipalId(P.to_vec()),
    );
    let e = block_on(bindings(&m, &authz(), &target())).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(e.kind(), nv_stx_errors::ErrorKind::AuthorityUnavailable);
    // the same in an administrative range
    let m = Mem::default();
    for i in 0..=cap {
        plant_system(&m, i.wrapping_add(1), [0x60; 16]);
    }
    assert_eq!(
        code(block_on(bindings(&m, &authz(), &target()))),
        md::MD_AUTHORITY_UNAVAILABLE
    );
}

/// DENY (ruling item 3): a group-subject binding alone grants nothing: it is skipped and counted, and the evaluator
/// then refuses. ALLOW on the same fixture: the principal's own binding beside it.
#[test]
fn s47_a_group_subject_binding_alone_grants_nothing() {
    let m = Mem::default();
    plant_ns(&m, T, N, 0xA3, Subject::GroupId(vec![0x47; 16]));
    let got = block_on(bindings(&m, &authz(), &target())).unwrap();
    assert!(got.bindings.is_empty());
    assert_eq!(got.skipped_groups, 1);
    assert_eq!(
        effective_permission(&member(), &authz_target(), &got.bindings, NOW),
        Permission::Deny(nv_stx_auth::rbac::Denied::NotPermitted)
    );
    plant_ns(&m, T, N, 0xA4, Subject::PrincipalId(P.to_vec()));
    let got = block_on(bindings(&m, &authz(), &target())).unwrap();
    assert_eq!(got.skipped_groups, 1);
    assert!(matches!(
        effective_permission(&member(), &authz_target(), &got.bindings, NOW),
        Permission::Allow(_)
    ));
}

/// DENY through the policy-read scope: a write of either binding family (put, insert-if-absent, delete) and a range
/// read of another family (NamespaceSecurityProfile `0xC0`), each `MD_SCOPE_VIOLATION` before the store.
#[test]
fn s47_the_policy_read_scope_writes_nothing_and_reads_no_other_family() {
    use nv_stx_metadata::authority::{AdminBindingScope, NamespaceRoleBindingKey, RoleBindingKey};
    let m = Mem::default();
    let s = authz();
    let mut txn = block_on(m.begin(
        &s,
        TxnOptions {
            mode: TxnMode::Optimistic,
            max_mutations: 0,
            max_write_bytes: 0,
            deadline: deadline(),
        },
    ))
    .unwrap();
    let rk = RoleBindingKey {
        scope: AdminBindingScope::Tenant(target().tenant),
        binding: RoleBindingId::from_bytes([0xA2; 16]).unwrap(),
    };
    let nk = NamespaceRoleBindingKey {
        binding: RoleBindingId::from_bytes([0xA3; 16]).unwrap(),
    };
    let rb = body!(
        RoleBinding,
        0xA2,
        Subject::PrincipalId(P.to_vec()),
        scope_body(BindingScopeKind::Tenant, &T, &[])
    );
    let nrb = body!(
        NamespaceRoleBinding,
        0xA3,
        Subject::PrincipalId(P.to_vec()),
        scope_body(BindingScopeKind::Namespace, &T, &N)
    );
    assert_eq!(code(txn.put(&rk, &rb)), md::MD_SCOPE_VIOLATION);
    assert_eq!(
        code(txn.put_if_revision(&nk, &nrb, None)),
        md::MD_SCOPE_VIOLATION
    );
    assert_eq!(code(txn.delete::<RoleBinding>(&rk)), md::MD_SCOPE_VIOLATION);
    assert_eq!(
        code(block_on(
            txn.scan::<NamespaceSecurityProfile>(&ScopedRange::family(), 1)
        )),
        md::MD_SCOPE_VIOLATION
    );
    block_on(txn.rollback()).unwrap();
}
