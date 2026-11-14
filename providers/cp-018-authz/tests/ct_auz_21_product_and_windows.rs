//! CT-AUZ-21 (SEAM-14 §10; §3.10 L2 ∧ L3; INV-AUZ-23): product policy allows and Windows denies, and the reverse:
//! both denied. Both allow: allowed. Windows not applicable: the product decision alone.
//!
//! Each layer's answer comes from the real evaluator, not a stub: L2 from `ProductPolicyEvaluator` over a snapshot,
//! L3 from `access_check` over the golden descriptors of `vectors/windows-access-v1.txt` (CT-AUZ-22's oracle output,
//! `tools/fixture-ref/windows_sd_ref.py`): `allow-then-deny` grants, `deny-then-allow` denies, on the same shape.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::num::NonZeroU64;

use nv_stx_auth::decision::{
    AuthorizationEvaluator, AuthzRequest, AuthzTarget, DecisionEffect, DenyReason, PolicySnapshot,
};
use nv_stx_auth::windows::{SecurityDescriptor, Sid};
use nv_stx_cp_018_authz::access::{AccessOutcome, SidToken, access_check};
use nv_stx_cp_018_authz::bucket_policy::ProductPolicyEvaluator;
use nv_stx_cp_018_authz::compose::{Composed, WindowsLayer, compose};
use nv_stx_types::ActionId;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::scope::NamespaceScope;

const VECTORS: &str = include_str!("vectors/windows-access-v1.txt");
const OWNER: u8 = 0x10;
const STRANGER: u8 = 0x13;

fn id16(b: u8) -> [u8; 16] {
    let mut a = [0u8; 16];
    a[0] = b;
    a[15] = 0x5a;
    a
}
fn scope() -> NamespaceScope {
    NamespaceScope {
        tenant: TenantId::from_bytes(id16(1)).unwrap(),
        namespace: NamespaceId::from_bytes(id16(0x20)).unwrap(),
    }
}
fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes(id16(b)).unwrap()
}
fn bucket() -> BucketId {
    BucketId::from_bytes(id16(0x30)).unwrap()
}
fn g(n: u64) -> NonZeroU64 {
    NonZeroU64::new(n).unwrap()
}

/// L2: the product decision for `p` reading an object in a bucket `OWNER` owns, with no bucket policy.
fn product(p: u8) -> DecisionEffect {
    let snap = PolicySnapshot {
        role_grants: None,
        scope: scope(),
        bucket: Some(bucket()),
        policy_generation: PolicyGeneration::new(7).unwrap(),
        bucket_owner: Some(principal(OWNER)),
        namespace_owner: Some(principal(0x12)),
        bucket_policy: None,
        namespace_member: Some(principal(p)),
        guards: PolicyGuardSet::new(vec![
            (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
            (PolicyGuardKey::BucketPolicy { bucket: bucket() }, g(5)),
            (
                PolicyGuardKey::PrincipalMirror {
                    principal: principal(p),
                },
                g(4),
            ),
            (PolicyGuardKey::TenantMirror, g(6)),
        ])
        .unwrap(),
    };
    let req = AuthzRequest {
        scope: scope(),
        principal: principal(p),
        action: "s3:GetObject".parse::<ActionId>().unwrap(),
        target: AuthzTarget::Object(bucket(), ObjectKey::from_wire_bytes(b"a/b").unwrap()),
    };
    ProductPolicyEvaluator.evaluate(&req, &snap).unwrap().effect
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
fn sid(s: &str) -> Sid {
    Sid::decode(&unhex(s)).unwrap().0
}

/// L3: the ordered DACL check of the named golden vector, asserted against the vector's own expected outcome.
fn windows(case: &str) -> AccessOutcome {
    let line = VECTORS
        .lines()
        .find(|l| l.split(' ').nth(1) == Some(case))
        .unwrap_or_else(|| panic!("vector {case} missing"));
    let t: Vec<&str> = line.split(' ').collect();
    let sd = SecurityDescriptor::from_self_relative(&unhex(t[2])).unwrap();
    let token = SidToken {
        user: sid(t[3]),
        groups: if t[4] == "-" {
            Vec::new()
        } else {
            t[4].split(',').map(sid).collect()
        },
    };
    let out = access_check(&sd, &token, u32::from_str_radix(t[5], 16).unwrap()).unwrap();
    let want_allow = t[6] == "allow";
    assert_eq!(matches!(out, AccessOutcome::Allowed), want_allow, "{case}");
    out
}

#[test]
fn ct_auz_21_deny_product_allows_and_windows_denies() {
    let (l2, l3) = (product(OWNER), windows("deny-then-allow"));
    assert_eq!(l2, DecisionEffect::Allow);
    let c = compose(l2, WindowsLayer::Checked(l3));
    assert!(
        matches!(c, Composed::WindowsDenied { ungranted: 1 }),
        "{c:?}"
    );
    assert!(!c.is_allowed());
}

#[test]
fn ct_auz_21_deny_windows_allows_and_product_denies() {
    let (l2, l3) = (product(STRANGER), windows("allow-then-deny"));
    assert_eq!(l3, AccessOutcome::Allowed);
    let c = compose(l2, WindowsLayer::Checked(l3));
    assert_eq!(c, Composed::ProductDenied(DenyReason::NotOwner));
    assert!(!c.is_allowed());
    // both deny: still denied, product reason first
    let c = compose(l2, WindowsLayer::Checked(windows("deny-then-allow")));
    assert_eq!(c, Composed::ProductDenied(DenyReason::NotOwner));
}

#[test]
fn ct_auz_21_allow_both_layers_allow() {
    let c = compose(
        product(OWNER),
        WindowsLayer::Checked(windows("allow-then-deny")),
    );
    assert_eq!(c, Composed::Allowed);
    assert!(c.is_allowed());
}

#[test]
fn ct_auz_21_not_in_windows_mode_the_product_decision_alone_decides() {
    assert_eq!(
        compose(product(OWNER), WindowsLayer::NotApplicable),
        Composed::Allowed
    );
    assert_eq!(
        compose(product(STRANGER), WindowsLayer::NotApplicable),
        Composed::ProductDenied(DenyReason::NotOwner)
    );
}
