//! S4.7 S1 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026, item 2): the `AuthzPolicyRead` gate. The allow-list
//! and the key bytes are written out by hand here (family codes and domain bytes as literals), never derived from the
//! gate's own table or prefixes, so a wrong entry fails these tests.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use super::*;
use crate::authority::{
    AdminBindingScope, DestinationGrantKey, NamespaceRoleBindingKey, RoleBindingKey,
};
use crate::records::destination_grant::DestinationGrant;
use crate::records::role_binding::{NamespaceRoleBinding, RoleBinding};
use nv_stx_errors::Deadline;
use nv_stx_types::id::{DestinationGrantId, NamespaceId, RoleBindingId, TenantId};
use std::time::{Duration, Instant};

use FamilyOp::{Delete, Get, Put, Scan};

const T: [u8; 16] = [1; 16];

fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn ns(n: u8) -> NamespaceId {
    NamespaceId::from_bytes([n; 16]).unwrap()
}
fn deadline() -> Deadline {
    Deadline::after(Instant::now(), Duration::from_secs(30))
}
fn authz(t: u8, n: u8) -> MetadataScope {
    MetadataScope::for_test_authz_policy_read(tenant(t), ns(n), deadline())
}
fn violation_of<T: core::fmt::Debug>(r: Result<T, MdError>, what: &str) {
    let e = r.expect_err(what);
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{what}");
}
fn binding(b: u8) -> RoleBindingId {
    RoleBindingId::from_bytes([b; 16]).unwrap()
}

/// The system range prefix `01 20 00 06`, the tenant's `01 20 01 ‖ T ‖ 06`, and the namespace's
/// `01 30 ‖ T ‖ N ‖ 43`, spelled out byte by byte.
fn system_prefix() -> Vec<u8> {
    vec![0x01, 0x20, 0x00, 0x06]
}
fn tenant_prefix(t: [u8; 16]) -> Vec<u8> {
    let mut p = vec![0x01, 0x20, 0x01];
    p.extend_from_slice(&t);
    p.push(0x06);
    p
}
fn ns_prefix(t: [u8; 16], n: [u8; 16]) -> Vec<u8> {
    let mut p = vec![0x01, 0x30];
    p.extend_from_slice(&t);
    p.extend_from_slice(&n);
    p.push(0x43);
    p
}
fn with_id(mut p: Vec<u8>, b: u8) -> Vec<u8> {
    p.extend_from_slice(&[b; 16]);
    p
}

/// The policy-read scope's whole table: every family code in each of the five domains × {get, scan, put, delete}.
/// ALLOW exactly administrative 0x06 and namespace 0x43, get and range read. DENY everything else, writes included.
#[test]
fn s47_authz_policy_read_admits_only_reads_of_the_two_binding_families() {
    let domains = [
        DomainClass::Infrastructure,
        DomainClass::Administrative,
        DomainClass::Namespace,
        DomainClass::NamespaceStaging,
        DomainClass::Deployment,
    ];
    let allows: &[(DomainClass, u8, FamilyOp)] = &[
        (DomainClass::Administrative, 0x06, Get),
        (DomainClass::Administrative, 0x06, Scan),
        (DomainClass::Namespace, 0x43, Get),
        (DomainClass::Namespace, 0x43, Scan),
    ];
    let mut admitted = 0usize;
    for domain in domains {
        for family in 0..=u8::MAX {
            for op in [Get, Scan, Put, Delete] {
                let want = allows.contains(&(domain, family, op));
                assert_eq!(
                    family_admitted(ScopePurpose::AuthzPolicyRead, domain, family, op),
                    want,
                    "{domain:?} {family:#04x} {op:?}"
                );
                admitted += usize::from(want);
            }
        }
    }
    assert_eq!(admitted, allows.len());
    assert!(restricts(ScopePurpose::AuthzPolicyRead));
}

/// ALLOW: a point get of one row of each of the three ranges (system, own tenant, own namespace).
/// DENY: another tenant's 0x06 row, another namespace's 0x43 row (same tenant) and another tenant's namespace, another
/// family's row (DestinationGrant 0x44) in the own namespace, a key with a trailing byte, a bare range prefix, an
/// all-zero binding ID, and a 0x43 key read as the administrative family.
#[test]
fn s47_authz_policy_read_gets_only_rows_of_its_three_ranges() {
    let s = authz(1, 2);
    let g = ScopeGate::new(&s).unwrap();
    // the typed keys build exactly the hand-spelled bytes
    let sys = RoleBindingKey {
        scope: AdminBindingScope::System,
        binding: binding(0xB1),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(sys, with_id(system_prefix(), 0xB1));
    let own_t = RoleBindingKey {
        scope: AdminBindingScope::Tenant(tenant(1)),
        binding: binding(0xB2),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(own_t, with_id(tenant_prefix(T), 0xB2));
    let own_n = NamespaceRoleBindingKey {
        binding: binding(0xB3),
    }
    .encode(&s)
    .unwrap();
    assert_eq!(own_n, with_id(ns_prefix(T, [2; 16]), 0xB3));
    g.get::<RoleBinding>(&sys).unwrap();
    g.get::<RoleBinding>(&own_t).unwrap();
    g.get::<NamespaceRoleBinding>(&own_n).unwrap();

    violation_of(
        g.get::<RoleBinding>(&with_id(tenant_prefix([9; 16]), 0xB2)),
        "another tenant's 0x06 row",
    );
    violation_of(
        g.get::<NamespaceRoleBinding>(&with_id(ns_prefix(T, [3; 16]), 0xB3)),
        "another namespace's 0x43 row",
    );
    violation_of(
        g.get::<NamespaceRoleBinding>(&with_id(ns_prefix([9; 16], [2; 16]), 0xB3)),
        "another tenant's namespace",
    );
    let grant = DestinationGrantKey {
        grant: DestinationGrantId::from_bytes([0xD8; 16]).unwrap(),
    };
    let grant_key = {
        let plain = MetadataScope::for_grant_test(
            tenant(1),
            ns(2),
            ScopePurpose::ObjectIo,
            None,
            deadline(),
        );
        grant.encode(&plain).unwrap()
    };
    violation_of(
        g.get::<DestinationGrant>(&grant_key),
        "another family in the own namespace",
    );
    let mut trailing = own_n.clone();
    trailing.push(0);
    violation_of(g.get::<NamespaceRoleBinding>(&trailing), "trailing byte");
    violation_of(g.get::<RoleBinding>(&system_prefix()), "a bare prefix");
    violation_of(
        g.get::<RoleBinding>(&with_id(system_prefix(), 0)),
        "a zero binding id",
    );
    violation_of(
        g.get::<RoleBinding>(&own_n),
        "a 0x43 key read as administrative 0x06",
    );
}

/// DENY (any write through AuthzPolicyRead): a put (plain, insert-if-absent or compare-and-set) or delete of an own
/// row of either family, a commit marker, the unchecked operations (lock ahead, guard, fenced read), `resolve` and read
/// snapshots, and the by-family range entry.
#[test]
fn s47_authz_policy_read_writes_nothing() {
    let s = authz(1, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    let sys = with_id(system_prefix(), 0xB1);
    let own_n = with_id(ns_prefix(T, [2; 16]), 0xB3);
    let rb = RoleBinding::default();
    let nrb = NamespaceRoleBinding::default();
    for expected in [None, Some(None), Some(Some(3))] {
        violation_of(g.put::<RoleBinding>(&sys, &rb, expected), "0x06 put");
        violation_of(
            g.put::<NamespaceRoleBinding>(&own_n, &nrb, expected),
            "0x43 put",
        );
    }
    violation_of(g.delete::<RoleBinding>(&sys), "0x06 delete");
    violation_of(g.delete::<NamespaceRoleBinding>(&own_n), "0x43 delete");
    let marker = MarkerPut::standalone(crate::records::publication::PublicationMarker {
        commit_id: vec![0x44; 16],
        outcome: 1,
        bucket_id: vec![3; 16],
        key: b"k".to_vec(),
        generation: vec![0x45; 16],
        expires_after_ns: 0,
    })
    .unwrap();
    violation_of(g.marker(&marker), "commit marker");
    violation_of(g.unchecked(), "lock ahead / guard / fenced read");
    violation_of(refuse_grant_scope(&s), "resolve / read snapshot");
    violation_of(g.scan(0x43), "the by-family range entry");
}

/// The cap (a hard cap per range, never paged around). ALLOW: each of the three ranges read once from its own
/// prefix at cap + 1 rows. DENY: a fourth read of a range already read, a limit of cap + 2, a resumed start (a row key
/// inside the range), another tenant's range, and a namespace prefix under the administrative family.
#[test]
fn s47_authz_policy_read_ranges_are_capped_and_read_once() {
    let cap = AUTHZ_POLICY_READ_RANGE_CAP + 1;
    let s = authz(1, 2);
    let mut g = ScopeGate::new(&s).unwrap();
    violation_of(
        g.range::<RoleBinding>(&system_prefix(), cap + 1),
        "a limit past the cap",
    );
    violation_of(
        g.range::<RoleBinding>(&with_id(system_prefix(), 0xB1), cap),
        "a resumed page",
    );
    violation_of(
        g.range::<RoleBinding>(&tenant_prefix([9; 16]), cap),
        "another tenant's range",
    );
    violation_of(
        g.range::<RoleBinding>(&ns_prefix(T, [2; 16]), cap),
        "the namespace range as 0x06",
    );
    g.range::<RoleBinding>(&system_prefix(), cap).unwrap();
    g.range::<RoleBinding>(&tenant_prefix(T), cap).unwrap();
    g.range::<NamespaceRoleBinding>(&ns_prefix(T, [2; 16]), cap)
        .unwrap();
    violation_of(
        g.range::<RoleBinding>(&system_prefix(), cap),
        "the system range again",
    );
    violation_of(
        g.range::<NamespaceRoleBinding>(&ns_prefix(T, [2; 16]), 1),
        "the namespace range again",
    );
    // PRESERVE: every other purpose is untouched by `range` (its family is `scan_of`'s question)
    let plain =
        MetadataScope::for_grant_test(tenant(1), ns(2), ScopePurpose::ObjectIo, None, deadline());
    let mut p = ScopeGate::new(&plain).unwrap();
    p.range::<NamespaceRoleBinding>(&[0x01], 256).unwrap();
}
