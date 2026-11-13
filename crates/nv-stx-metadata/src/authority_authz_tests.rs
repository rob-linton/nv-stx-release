//! S4.7 S1: the role-binding keys and the administrative `ScopedRange` bounds. Byte strings are spelled by hand.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use super::*;
use crate::authority::{AdminRange, ScopedRange};
use nv_stx_errors::Deadline;
use nv_stx_types::id::NamespaceId;
use std::time::{Duration, Instant};

fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn authz() -> MetadataScope {
    MetadataScope::for_test_authz_policy_read(tenant(1), ns(2), deadline())
}
fn object_io() -> MetadataScope {
    MetadataScope::from_parts(
        super::super::ScopeParts {
            tenant: tenant(1),
            namespace: ns(2),
            principal: None,
            policy_generation: nv_stx_types::generation::PolicyGeneration::FIRST,
            namespace_epoch: nv_stx_types::generation::NamespaceEpoch::FIRST,
            deadline: deadline(),
        },
        ScopePurpose::ObjectIo,
    )
    .unwrap()
}
fn code<T: core::fmt::Debug>(r: Result<T, MdError>) -> nv_stx_errors::ErrorCode {
    r.unwrap_err().code()
}
fn rb(b: u8) -> RoleBindingId {
    RoleBindingId::from_bytes([b; 16]).unwrap()
}

/// ALLOW: the policy-read scope builds the system's and its own tenant's RoleBinding keys, and parses them back.
/// DENY: another tenant's key, and any RoleBinding key under another purpose (ObjectIo).
#[test]
fn s47_role_binding_keys_only_for_the_policy_read_scope_and_its_own_tenant() {
    let s = authz();
    let sys = RoleBindingKey {
        scope: AdminBindingScope::System,
        binding: rb(0xB1),
    };
    let own = RoleBindingKey {
        scope: AdminBindingScope::Tenant(tenant(1)),
        binding: rb(0xB2),
    };
    let mut want = vec![0x01, 0x20, 0x00, 0x06];
    want.extend_from_slice(&[0xB1; 16]);
    assert_eq!(sys.encode(&s).unwrap(), want);
    let k = own.encode(&s).unwrap();
    assert_eq!(&k[..3], &[0x01, 0x20, 0x01]);
    assert_eq!(&k[3..19], &[1; 16]);
    assert_eq!(k[19], 0x06);
    assert_eq!(RoleBindingKey::decode_under(&s, &k).unwrap(), own);
    assert_eq!(RoleBindingKey::decode_under(&s, &want).unwrap(), sys);

    let foreign = RoleBindingKey {
        scope: AdminBindingScope::Tenant(tenant(9)),
        binding: rb(0xB2),
    };
    assert_eq!(code(foreign.encode(&s)), md::MD_SCOPE_VIOLATION);
    assert_eq!(code(sys.encode(&object_io())), md::MD_SCOPE_VIOLATION);
    // another tenant's key read back under this scope is not parsed as one of its own
    let other = MetadataScope::for_test_authz_policy_read(tenant(9), ns(2), deadline());
    let theirs = foreign.encode(&other).unwrap();
    assert!(RoleBindingKey::decode_under(&s, &theirs).is_err());
}

/// ALLOW: the three range bounds of a policy-read scope, each exactly its family prefix to `strinc` of it.
/// DENY: an administrative range under ObjectIo, an administrative family's namespace-style range, and an
/// administrative range of a namespace family.
#[test]
fn s47_admin_ranges_only_for_the_policy_read_scope() {
    use crate::records::role_binding::{NamespaceRoleBinding, RoleBinding};
    let s = authz();
    let sys = ScopedRange::<RoleBinding>::admin(AdminRange::System)
        .bounds(&s)
        .unwrap();
    assert_eq!(sys.start, vec![0x01, 0x20, 0x00, 0x06]);
    assert_eq!(sys.end, vec![0x01, 0x20, 0x00, 0x07]);
    let own = ScopedRange::<RoleBinding>::admin(AdminRange::ScopeTenant)
        .bounds(&s)
        .unwrap();
    let mut p = vec![0x01, 0x20, 0x01];
    p.extend_from_slice(&[1; 16]);
    p.push(0x06);
    assert_eq!(own.start, p);
    let n = ScopedRange::<NamespaceRoleBinding>::family()
        .bounds(&s)
        .unwrap();
    assert_eq!(n.start.last(), Some(&0x43));
    assert_eq!(&n.start[2..18], &[1; 16]);
    assert_eq!(&n.start[18..34], &[2; 16]);

    let violation = md::MD_SCOPE_VIOLATION;
    assert_eq!(
        code(ScopedRange::<RoleBinding>::admin(AdminRange::System).bounds(&object_io())),
        violation
    );
    assert_eq!(
        code(ScopedRange::<RoleBinding>::family().bounds(&s)),
        violation
    );
    assert_eq!(
        code(ScopedRange::<NamespaceRoleBinding>::admin(AdminRange::System).bounds(&s)),
        violation
    );
    // a resume key outside the range is refused, never clamped
    let other_tenant = RoleBindingKey {
        scope: AdminBindingScope::System,
        binding: rb(0xB1),
    };
    let after = ScopedRange::<RoleBinding>::admin(AdminRange::ScopeTenant)
        .after(other_tenant)
        .bounds(&s);
    assert_eq!(code(after), md::MD_KEY_MALFORMED);
}
