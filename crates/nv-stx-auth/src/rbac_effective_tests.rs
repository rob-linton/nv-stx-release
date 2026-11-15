//! S4.7 S1: `effective_permission`, each refusal paired with the allow it is the boundary of (SEAM-14 INV-AUZ-16,
//! INV-AUZ-17; XO OD-AUZ-30).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::catalogue::{
    ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE, ACTIONS, ActionRow, BUILTIN_ROLES, BuiltinRole,
    ROLE_NAMESPACE_KEY_ADMIN, ScopeKind,
};

const NOW: u64 = 1_800_000_000_000_000_000;

fn tenant(b: u8) -> TenantId {
    TenantId::from_bytes([b; 16]).unwrap()
}
fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}
fn who(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}
fn key_admin() -> RoleId {
    RoleId::from_bytes(ROLE_NAMESPACE_KEY_ADMIN).unwrap()
}
fn member() -> PrincipalView {
    PrincipalView {
        id: who(0x50),
        home: PrincipalHome::Tenant(tenant(1)),
        active: true,
        assurance: 2,
        active_tenant_root_of: None,
    }
}
fn target() -> AuthzTarget {
    AuthzTarget {
        action: ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE.parse().unwrap(),
        tenant: tenant(1),
        namespace: ns(2),
        reason_given: false,
    }
}
fn held(scope: ResourceScope) -> HeldBinding {
    HeldBinding {
        binding: RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
        principal: who(0x50),
        role: key_admin(),
        scope,
        conditions: Vec::new(),
        active: true,
        not_after_ns: None,
    }
}
fn ns_scope() -> ResourceScope {
    ResourceScope::Namespace(tenant(1), ns(2))
}
fn allowed(p: &PrincipalView, b: &[HeldBinding]) -> Permission {
    effective_permission(p, &target(), b, NOW)
}
fn by_binding() -> Permission {
    Permission::Allow(Grounds::Binding(
        RoleBindingId::from_bytes([0xB1; 16]).unwrap(),
    ))
}
const DENIED: Permission = Permission::Deny(Denied::NotPermitted);

/// ALLOW: a Namespace-scope and a Tenant-scope `namespace.key-admin` binding each grant the profile update on the
/// target namespace. DENY on the same fixtures: no binding at all (a member that is not the root).
#[test]
fn allow_a_namespace_or_tenant_scope_key_admin_binding() {
    assert_eq!(allowed(&member(), &[held(ns_scope())]), by_binding());
    assert_eq!(
        allowed(&member(), &[held(ResourceScope::Tenant(tenant(1)))]),
        by_binding()
    );
    assert_eq!(allowed(&member(), &[]), DENIED);
}

/// DENY: a revoked binding; a binding at or past `not_after_ns` (ALLOW one nanosecond before it); another
/// principal's binding (the shape a group-subject binding would reach the evaluator in, were it not skipped).
#[test]
fn deny_revoked_expired_or_another_principals_binding() {
    let mut revoked = held(ns_scope());
    revoked.active = false;
    assert_eq!(allowed(&member(), &[revoked]), DENIED);
    let mut expiring = held(ns_scope());
    expiring.not_after_ns = Some(NOW);
    assert_eq!(allowed(&member(), &[expiring.clone()]), DENIED);
    expiring.not_after_ns = Some(NOW + 1);
    assert_eq!(allowed(&member(), &[expiring]), by_binding());
    let mut theirs = held(ns_scope());
    theirs.principal = who(0x51);
    assert_eq!(allowed(&member(), &[theirs]), DENIED);
}

/// DENY (INV-AUZ-16): a binding in another tenant (Tenant scope or a namespace of it), a binding on another namespace of
/// the same tenant, a narrower Bucket or Prefix scope, and a tenant-home principal of another tenant even holding a
/// Tenant-scope binding of the target's tenant.
#[test]
fn deny_another_tenants_or_namespaces_binding() {
    let b = nv_stx_types::id::BucketId::from_bytes([3; 16]).unwrap();
    for scope in [
        ResourceScope::Tenant(tenant(9)),
        ResourceScope::Namespace(tenant(9), ns(2)),
        ResourceScope::Namespace(tenant(1), ns(3)),
        ResourceScope::Bucket(tenant(1), ns(2), b),
        ResourceScope::Prefix(tenant(1), ns(2), b, "docs/".into()),
    ] {
        assert_eq!(
            allowed(&member(), &[held(scope.clone())]),
            DENIED,
            "{scope:?}"
        );
    }
    let mut foreigner = member();
    foreigner.home = PrincipalHome::Tenant(tenant(9));
    assert_eq!(
        allowed(&foreigner, &[held(ResourceScope::Tenant(tenant(1)))]),
        DENIED
    );
}

/// DENY (INV-AUZ-17): a System-scope binding of a tenant-home principal, and a system-only role (a test catalogue's)
/// held by a tenant-home principal on the target's own namespace. ALLOW on the same fixtures: a System-home principal
/// with either.
#[test]
fn deny_a_system_scope_or_system_only_role_for_a_tenant_home_principal() {
    let system_binding = held(ResourceScope::System);
    assert_eq!(
        allowed(&member(), core::slice::from_ref(&system_binding)),
        DENIED
    );
    let mut operator = member();
    operator.home = PrincipalHome::System;
    assert_eq!(allowed(&operator, &[system_binding]), by_binding());

    let sys_role: [u8; 16] = [0x77; 16];
    let roles = [BuiltinRole {
        id: sys_role,
        name: "system.test-only",
        scope_kind: ScopeKind::System,
        system_only: true,
        actions: &[ACTION_NAMESPACE_SECURITY_PROFILE_UPDATE],
        never_combined_with: &[],
    }];
    let mut b = held(ns_scope());
    b.role = RoleId::from_bytes(sys_role).unwrap();
    let run = |p: &PrincipalView| evaluate(false, ACTIONS, &roles, p, &target(), &[b.clone()], NOW);
    assert_eq!(run(&member()), DENIED);
    assert_eq!(run(&operator), by_binding());
}

/// DENY: conditions that do not hold now (not yet valid, already past, assurance too low, reason required and absent).
/// ALLOW: the same conditions when they hold.
#[test]
fn deny_a_binding_whose_conditions_do_not_hold() {
    let now_ms = NOW / 1_000_000;
    let with = |c: Condition| {
        let mut b = held(ns_scope());
        b.conditions = vec![c];
        b
    };
    let cases = [
        (
            Condition::NotBefore(now_ms + 1),
            Condition::NotBefore(now_ms),
        ),
        (Condition::NotAfter(now_ms), Condition::NotAfter(now_ms + 1)),
        (Condition::MinAssurance(3), Condition::MinAssurance(2)),
    ];
    for (deny, allow) in cases {
        assert_eq!(allowed(&member(), &[with(deny)]), DENIED, "{deny:?}");
        assert_eq!(
            allowed(&member(), &[with(allow)]),
            by_binding(),
            "{allow:?}"
        );
    }
    let reason = with(Condition::RequireReason);
    assert_eq!(allowed(&member(), core::slice::from_ref(&reason)), DENIED);
    let mut t = target();
    t.reason_given = true;
    assert_eq!(
        effective_permission(&member(), &t, &[reason], NOW),
        by_binding()
    );
}

/// DENY: an action outside the catalogue, a role outside the catalogue, a role without the action, and an inactive
/// principal.
#[test]
fn deny_unknown_action_or_role_and_an_inactive_principal() {
    let mut t = target();
    t.action = "mgmt:namespaces.key_policies.update".parse().unwrap();
    assert_eq!(
        effective_permission(&member(), &t, &[held(ns_scope())], NOW),
        Permission::Deny(Denied::UnknownAction)
    );
    let mut unknown_role = held(ns_scope());
    unknown_role.role = RoleId::from_bytes([0x99; 16]).unwrap();
    assert_eq!(allowed(&member(), &[unknown_role]), DENIED);
    let actions = [
        ACTIONS[0],
        ActionRow {
            id: "mgmt:namespaces.other.update",
            ..ACTIONS[0]
        },
    ];
    let mut other = target();
    other.action = "mgmt:namespaces.other.update".parse().unwrap();
    assert_eq!(
        evaluate(
            false,
            &actions,
            BUILTIN_ROLES,
            &member(),
            &other,
            &[held(ns_scope())],
            NOW
        ),
        DENIED
    );
    let mut inactive = member();
    inactive.active = false;
    assert_eq!(
        allowed(&inactive, &[held(ns_scope())]),
        Permission::Deny(Denied::Inactive)
    );
    // a step-up, never an allow, below the action's assurance
    let strict = [ActionRow {
        min_assurance: 3,
        ..ACTIONS[0]
    }];
    assert_eq!(
        evaluate(
            false,
            &strict,
            BUILTIN_ROLES,
            &member(),
            &target(),
            &[held(ns_scope())],
            NOW
        ),
        Permission::StepUp(3)
    );
}

/// XO OD-AUZ-30, both halves. ALLOW now (the switch is set): the target tenant's Active root, with no binding at all,
/// holds the implicit Tenant-scope `namespace.key-admin`. DENY with the switch flipped (S3): the same root, the same
/// empty binding set. DENY while set: a member that is not the root, the root of another tenant, an inactive root, and
/// an action outside `namespace.key-admin`.
#[test]
fn od_auz_30_the_implicit_tenant_root_key_admin_until_s3() {
    // the public entry point reads IMPLICIT_TENANT_ROOT_KEY_ADMIN: this allow is the switch being set
    let mut root = member();
    root.active_tenant_root_of = Some(tenant(1));
    assert_eq!(
        allowed(&root, &[]),
        Permission::Allow(Grounds::ImplicitTenantRoot)
    );
    let flipped =
        |p: &PrincipalView| evaluate(false, ACTIONS, BUILTIN_ROLES, p, &target(), &[], NOW);
    assert_eq!(flipped(&root), DENIED);
    // after the flip, the explicit bootstrap binding is what grants
    assert_eq!(
        evaluate(
            false,
            ACTIONS,
            BUILTIN_ROLES,
            &root,
            &target(),
            &[held(ResourceScope::Tenant(tenant(1)))],
            NOW
        ),
        by_binding()
    );

    assert_eq!(allowed(&member(), &[]), DENIED);
    let mut other_root = member();
    other_root.active_tenant_root_of = Some(tenant(9));
    assert_eq!(allowed(&other_root, &[]), DENIED);
    let mut inactive_root = root;
    inactive_root.active = false;
    assert_eq!(
        allowed(&inactive_root, &[]),
        Permission::Deny(Denied::Inactive)
    );
    let actions = [
        ACTIONS[0],
        ActionRow {
            id: "mgmt:namespaces.other.update",
            ..ACTIONS[0]
        },
    ];
    let mut other = target();
    other.action = "mgmt:namespaces.other.update".parse().unwrap();
    assert_eq!(
        evaluate(true, &actions, BUILTIN_ROLES, &root, &other, &[], NOW),
        DENIED
    );
}

/// nv-stx7's condition 3 on PR/auz-evaluate: `internal.auz.evaluate` decides at assurance 1. DENY: a synthetic action at
/// `min_assurance` 2, held by a namespace-scope role bound on the target namespace, is never permitted (a step-up is
/// not an allow). ALLOW: the same row at `min_assurance` 1, same role and binding, is; and the registered racks read
/// through `namespace.admin` is.
#[test]
fn s421_evaluate_refuses_an_action_above_assurance_1() {
    const SYNTHETIC: &str = "mgmt:namespaces.synthetic.step_up";
    const ROLE: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x7F, 0x01];
    let row = |min_assurance| ActionRow {
        id: SYNTHETIC,
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        requires_reason: false,
        min_assurance,
        separation_of_duties: false,
        data_access: false,
    };
    let roles = [BuiltinRole {
        id: ROLE,
        name: "namespace.synthetic",
        scope_kind: ScopeKind::Namespace,
        system_only: false,
        actions: &[SYNTHETIC],
        never_combined_with: &[],
    }];
    let mut t = target();
    t.action = SYNTHETIC.parse().unwrap();
    let mut b = held(ns_scope());
    b.role = RoleId::from_bytes(ROLE).unwrap();
    let m = member();
    assert_eq!(EVALUATE_ASSURANCE, 1);
    // DENY: min_assurance 2 against the evaluate's fixed assurance 1
    assert!(!evaluate_permits_over(
        &[row(2)],
        &roles,
        m.id,
        m.home,
        &t,
        std::slice::from_ref(&b),
        NOW
    ));
    // the evaluator's own answer is the step-up the evaluate path never counts
    let mut at_floor = m;
    at_floor.assurance = EVALUATE_ASSURANCE;
    assert_eq!(
        evaluate(
            false,
            &[row(2)],
            &roles,
            &at_floor,
            &t,
            std::slice::from_ref(&b),
            NOW
        ),
        Permission::StepUp(2)
    );
    // ALLOW: the same action at min_assurance 1
    assert!(evaluate_permits_over(
        &[row(1)],
        &roles,
        m.id,
        m.home,
        &t,
        std::slice::from_ref(&b),
        NOW
    ));
    // ALLOW: the registered catalogue's racks read, held by namespace.admin on the namespace
    let mut racks = target();
    racks.action = crate::catalogue::ACTION_NAMESPACE_RACKS_READ
        .parse()
        .unwrap();
    let mut admin = held(ns_scope());
    admin.role = RoleId::from_bytes(crate::catalogue::ROLE_NAMESPACE_ADMIN).unwrap();
    assert!(evaluate_permits(m.id, m.home, &racks, &[admin], NOW));
}
