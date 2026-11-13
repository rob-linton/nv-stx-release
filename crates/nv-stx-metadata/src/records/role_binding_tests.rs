//! S4.7 S1: the role-binding bodies against the golden fixtures of `tools/fixture-ref/md_role_binding_body.py` (an
//! independent encoder), their rules (each refusal on the writer's and the reader's path), and [`decode_stored`]'s
//! owner-stamp and R9 checks.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::path::PathBuf;

use super::binding_condition::Condition as C;
use super::binding_subject::Subject;
use super::*;
use crate::key::{KeyBuf, read_header};
use crate::records::publication::encode_body;
use crate::value::{ValueHeader, encode_value};

fn fixture(name: &str) -> Vec<u8> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/md/fixtures/role-binding-bodies/v1")
        .join(name);
    let hex = std::fs::read_to_string(p).unwrap();
    let hex = hex.trim();
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
        .collect()
}

const KEY_ADMIN_ROLE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x0D];
const T: [u8; 16] = [0x11; 16];
const N: [u8; 16] = [0x22; 16];

fn scope(kind: BindingScopeKind, t: &[u8], n: &[u8], b: &[u8], p: &[u8]) -> Option<BindingScope> {
    Some(BindingScope {
        kind: kind as i32,
        tenant_id: t.to_vec(),
        namespace_id: n.to_vec(),
        bucket_id: b.to_vec(),
        prefix: p.to_vec(),
    })
}

fn cond(c: C) -> BindingCondition {
    BindingCondition { condition: Some(c) }
}

/// The value `admin-tenant-key-admin.hex` lays, built here independently.
fn admin_tenant() -> RoleBinding {
    RoleBinding {
        binding_id: vec![0xB1; 16],
        subject: Some(Subject::PrincipalId(vec![0x50; 16])),
        role_id: KEY_ADMIN_ROLE.to_vec(),
        scope: scope(BindingScopeKind::Tenant, &T, &[], &[], &[]),
        conditions: vec![cond(C::NotBeforeMs(1_000)), cond(C::MinAssurance(2))],
        delegable: true,
        granted_by: vec![0x08; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: Some(1_800_000_000_000_000_000),
    }
}

/// The value `namespace-revoked.hex` lays.
fn namespace_revoked() -> NamespaceRoleBinding {
    NamespaceRoleBinding {
        binding_id: vec![0xB2; 16],
        subject: Some(Subject::PrincipalId(vec![0x50; 16])),
        role_id: KEY_ADMIN_ROLE.to_vec(),
        scope: scope(BindingScopeKind::Namespace, &T, &N, &[], &[]),
        conditions: vec![cond(C::RequireReason(true)), cond(C::NotAfterMs(9_000))],
        delegable: false,
        granted_by: vec![0x08; 16],
        generation: 2,
        state: RoleBindingState::Revoked as i32,
        not_after_ns: Some(5_000_000_000),
    }
}

/// ALLOW (golden, fixture-ref oracle): each fixture decodes to the value built here and re-encodes byte for byte.
#[test]
fn golden_bodies_round_trip_against_the_independent_encoder() {
    let bytes = fixture("admin-tenant-key-admin.hex");
    assert_eq!(decode_body::<RoleBinding>(&bytes).unwrap(), admin_tenant());
    assert_eq!(encode_body(&admin_tenant()).unwrap(), bytes);

    let system = RoleBinding {
        binding_id: vec![0xB3; 16],
        subject: Some(Subject::PrincipalId(vec![0x51; 16])),
        role_id: vec![0x77; 16],
        scope: scope(BindingScopeKind::System, &[], &[], &[], &[]),
        conditions: Vec::new(),
        delegable: false,
        granted_by: vec![0x09; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    let bytes = fixture("admin-system.hex");
    assert_eq!(decode_body::<RoleBinding>(&bytes).unwrap(), system);
    assert_eq!(encode_body(&system).unwrap(), bytes);

    let bytes = fixture("namespace-revoked.hex");
    assert_eq!(
        decode_body::<NamespaceRoleBinding>(&bytes).unwrap(),
        namespace_revoked()
    );
    assert_eq!(encode_body(&namespace_revoked()).unwrap(), bytes);
    assert_eq!(
        namespace_revoked().binding_state(),
        Some(RoleBindingState::Revoked)
    );
    // an unknown code is no state, never the default
    let mut unknown = namespace_revoked();
    unknown.state = 7;
    assert_eq!(unknown.binding_state(), None);

    let group = NamespaceRoleBinding {
        binding_id: vec![0xB4; 16],
        subject: Some(Subject::GroupId(vec![0x47; 16])),
        role_id: vec![0x78; 16],
        scope: scope(BindingScopeKind::Prefix, &T, &N, &[0x33; 16], b"docs/"),
        conditions: Vec::new(),
        delegable: false,
        granted_by: vec![0x08; 16],
        generation: 1,
        state: RoleBindingState::Active as i32,
        not_after_ns: None,
    };
    let bytes = fixture("namespace-group-prefix.hex");
    assert_eq!(decode_body::<NamespaceRoleBinding>(&bytes).unwrap(), group);
    assert_eq!(encode_body(&group).unwrap(), bytes);
}

/// DENY: the two families' scopes never cross: an administrative fixture does not decode as a namespace binding and
/// a namespace fixture does not decode as an administrative one (the scope kind is checked, not only the wire shape).
#[test]
fn deny_a_scope_kind_of_the_other_family() {
    assert!(decode_body::<NamespaceRoleBinding>(&fixture("admin-tenant-key-admin.hex")).is_err());
    assert!(decode_body::<RoleBinding>(&fixture("namespace-revoked.hex")).is_err());
    // R4: an unknown field (12, varint 1) appended to a valid body is refused, never stripped
    let mut extra = fixture("admin-system.hex");
    extra.extend_from_slice(&[0x60, 0x01]);
    assert!(decode_body::<RoleBinding>(&extra).is_err());
}

/// DENY: conditions past the count bound (9 small ones) and past the byte bound (8 of the largest form, 88 bytes) are
/// MD_VALUE_MALFORMED on both paths. ALLOW: 8 small conditions, and conditions just inside the byte bound.
#[test]
fn deny_conditions_past_the_count_or_byte_bound() {
    let with = |cs: Vec<BindingCondition>| {
        let mut b = admin_tenant();
        b.conditions = cs;
        b
    };
    let small = |n| {
        (0..n)
            .map(|_| cond(C::RequireReason(true)))
            .collect::<Vec<_>>()
    };
    assert!(encode_body(&with(small(8))).is_ok());
    let nine = with(small(9));
    assert!(matches!(nine.check(), Err(MdCodecError::ValueMalformed(_))));
    assert!(encode_body(&nine).is_err());
    let wide = with((0..8).map(|_| cond(C::NotBeforeMs(u64::MAX))).collect());
    assert_eq!(wide.conditions.len(), MAX_BINDING_CONDITIONS);
    assert!(matches!(wide.check(), Err(MdCodecError::ValueMalformed(_))));
    assert!(encode_body(&wide).is_err());
    // 5 conditions of 11 bytes and 4 of 2 would be 9; 5 of 11 plus 2 of 2 = 59 bytes, 7 conditions: inside both
    let mut inside: Vec<_> = (0..5).map(|_| cond(C::NotBeforeMs(u64::MAX))).collect();
    inside.extend(small(2));
    assert!(encode_body(&with(inside)).is_ok());
    // the reader refuses the encoder's bytes of an over-bound body too (a writer that skipped `check`)
    use prost::Message as _;
    assert!(decode_body::<RoleBinding>(&wide.encode_to_vec()).is_err());
    assert!(decode_body::<RoleBinding>(&nine.encode_to_vec()).is_err());
}

/// DENY: every other field rule, on the writer's path (`encode_body`) and the reader's (`decode_body` of the raw
/// encoding).
#[test]
fn deny_each_field_rule() {
    use prost::Message as _;
    type Break = fn(&mut RoleBinding);
    let cases: Vec<(&str, Break)> = vec![
        ("zero binding id", |b| b.binding_id = vec![0; 16]),
        ("short binding id", |b| b.binding_id = vec![1; 15]),
        ("no subject", |b| b.subject = None),
        ("short principal", |b| {
            b.subject = Some(Subject::PrincipalId(vec![1; 15]));
        }),
        ("zero group", |b| {
            b.subject = Some(Subject::GroupId(vec![0; 16]))
        }),
        ("zero role", |b| b.role_id = vec![0; 16]),
        ("no scope", |b| b.scope = None),
        ("scope kind 0", |b| {
            b.scope = scope(BindingScopeKind::Invalid, &[], &[], &[], &[]);
        }),
        ("namespace scope in 0x06", |b| {
            b.scope = scope(BindingScopeKind::Namespace, &T, &N, &[], &[]);
        }),
        ("system scope naming a tenant", |b| {
            b.scope = scope(BindingScopeKind::System, &T, &[], &[], &[]);
        }),
        ("tenant scope without a tenant", |b| {
            b.scope = scope(BindingScopeKind::Tenant, &[], &[], &[], &[]);
        }),
        ("tenant scope naming a namespace", |b| {
            b.scope = scope(BindingScopeKind::Tenant, &T, &N, &[], &[]);
        }),
        ("empty condition", |b| {
            b.conditions = vec![BindingCondition { condition: None }];
        }),
        ("not_before 0", |b| {
            b.conditions = vec![cond(C::NotBeforeMs(0))]
        }),
        ("assurance 0", |b| {
            b.conditions = vec![cond(C::MinAssurance(0))]
        }),
        ("assurance 4", |b| {
            b.conditions = vec![cond(C::MinAssurance(4))]
        }),
        ("require_reason false", |b| {
            b.conditions = vec![cond(C::RequireReason(false))];
        }),
        ("zero granted_by", |b| b.granted_by = vec![0; 16]),
        ("generation 0", |b| b.generation = 0),
        ("state 0", |b| b.state = 0),
        ("state 3", |b| b.state = 3),
        ("not_after 0", |b| b.not_after_ns = Some(0)),
    ];
    for (what, f) in cases {
        let mut b = admin_tenant();
        f(&mut b);
        assert!(encode_body(&b).is_err(), "{what}");
        assert!(
            decode_body::<RoleBinding>(&b.encode_to_vec()).is_err(),
            "{what}"
        );
    }
    // the namespace family: a prefix outside 1..=1024 bytes, a Tenant scope, a bucket scope without a bucket
    type BreakNs = fn(&mut NamespaceRoleBinding);
    let ns_cases: Vec<(&str, BreakNs)> = vec![
        ("tenant scope in 0x43", |b| {
            b.scope = scope(BindingScopeKind::Tenant, &T, &[], &[], &[]);
        }),
        ("bucket scope without a bucket", |b| {
            b.scope = scope(BindingScopeKind::Bucket, &T, &N, &[], &[]);
        }),
        ("empty prefix", |b| {
            b.scope = scope(BindingScopeKind::Prefix, &T, &N, &[0x33; 16], &[]);
        }),
        ("long prefix", |b| {
            b.scope = scope(BindingScopeKind::Prefix, &T, &N, &[0x33; 16], &[b'a'; 1025]);
        }),
        ("namespace scope with a prefix", |b| {
            b.scope = scope(BindingScopeKind::Namespace, &T, &N, &[], b"x");
        }),
    ];
    for (what, f) in ns_cases {
        let mut b = namespace_revoked();
        f(&mut b);
        assert!(encode_body(&b).is_err(), "{what}");
    }
}

/// The stored value of `body` at `key`, stamped for the owner `(tenant, namespace)` (all-zero for none).
fn stored<B: BindingBody>(key: &[u8], body: &B, owner: ([u8; 16], [u8; 16])) -> Vec<u8> {
    let (kh, _) = read_header(key).unwrap();
    let h = ValueHeader {
        domain: B::DOMAIN,
        family: B::FAMILY,
        protection: ValueProtection::None,
        schema_id: B::SCHEMA_ID,
        schema_version: ROLE_BINDING_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: owner.0,
        owner_namespace: owner.1,
        record_revision: 3,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body).unwrap()).unwrap()
}

fn admin_key(scope: AdminScope, id: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::administrative(scope, FAMILY_ROLE_BINDING).unwrap();
    k.id(&id).unwrap();
    k.finish().unwrap()
}

fn ns_key(t: [u8; 16], n: [u8; 16], id: [u8; 16]) -> Vec<u8> {
    let mut k = KeyBuf::namespace(&t, &n, FAMILY_NAMESPACE_ROLE_BINDING).unwrap();
    k.id(&id).unwrap();
    k.finish().unwrap()
}

/// ALLOW: a tenant's binding under its own key reads back with its revision; a namespace binding likewise.
/// DENY (owner stamp, INV-MD-05): the same bytes another tenant's writer stamped, found under this tenant's key, are
/// MD_OWNERSHIP_MISMATCH before any field is used; a namespace binding stamped for another namespace likewise.
/// DENY (R9): a body under another binding's key; a body read as the other family.
#[test]
fn deny_a_foreign_owner_stamp_and_another_bindings_key() {
    let other_t = [0x12; 16];
    let k = admin_key(AdminScope::Tenant(T), [0xB1; 16]);
    let own = stored(&k, &admin_tenant(), (T, [0; 16]));
    let (b, rev) = decode_stored::<RoleBinding>(&k, &own).unwrap();
    assert_eq!((b, rev), (admin_tenant(), 3));
    assert_eq!(
        admin_scope_of(&admin_tenant()).unwrap(),
        AdminScope::Tenant(T)
    );

    let ko = admin_key(AdminScope::Tenant(other_t), [0xB1; 16]);
    let foreign = stored(&ko, &admin_tenant(), (other_t, [0; 16]));
    assert_eq!(
        decode_stored::<RoleBinding>(&k, &foreign).unwrap_err(),
        MdCodecError::OwnershipMismatch
    );

    let kn = ns_key(T, N, [0xB2; 16]);
    let own_ns = stored(&kn, &namespace_revoked(), (T, N));
    assert!(decode_stored::<NamespaceRoleBinding>(&kn, &own_ns).is_ok());
    let kn_other = ns_key(T, [0x23; 16], [0xB2; 16]);
    let foreign_ns = stored(&kn_other, &namespace_revoked(), (T, [0x23; 16]));
    assert_eq!(
        decode_stored::<NamespaceRoleBinding>(&kn, &foreign_ns).unwrap_err(),
        MdCodecError::OwnershipMismatch
    );

    // R9: the body names 0xB1 but sits under 0xB9's key
    let k9 = admin_key(AdminScope::Tenant(T), [0xB9; 16]);
    let moved = stored(&k9, &admin_tenant(), (T, [0; 16]));
    assert!(matches!(
        decode_stored::<RoleBinding>(&k9, &moved),
        Err(MdCodecError::ValueMalformed(_))
    ));
    // another family under the same bytes
    assert!(decode_stored::<NamespaceRoleBinding>(&k, &own).is_err());
}
