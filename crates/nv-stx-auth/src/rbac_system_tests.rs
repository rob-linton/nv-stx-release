//! S5.8 slice 1, SEAM-14 part I (nv-stx7's owner ruling of 15 November 2026): [`system_permission`], each refusal
//! paired with the allow it is the boundary of (INV-AUZ-16, INV-AUZ-17). (S4.2-D; nv-stx7's SEAM-14 ruling of 18
//! November 2026, superseding OD-AUZ-30 part I) the system root's implicit set is closed: the first grant only.
//!
//! - ALLOW: an Active System-scope `system.infrastructure-admin` binding; the system-home root with no binding for
//!   `mgmt:system.role_bindings.create` only ([`Grounds::ImplicitSystemRoot`]); a time-limited binding inside its window.
//! - DENY: a tenant-home principal (with the binding, and flagged root: the tenant root included); a system principal
//!   with no binding, root or not, for any other action; a Revoked binding; an expired one; another principal's; a Tenant-scope binding; a
//!   namespace role bound at System; another action (a namespace action, an unknown one); a `RequireReason` or
//!   higher-assurance condition; a synthetic action above the evaluate's assurance is a step-up, never an allow.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::catalogue::{
    ACTION_NAMESPACE_RACKS_READ, ACTION_SYSTEM_INGRESS_GROUPS_READ,
    ACTION_SYSTEM_INGRESS_GROUPS_WRITE, ACTIONS, ActionRow, BUILTIN_ROLES, BuiltinRole,
    ROLE_NAMESPACE_ADMIN, ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ScopeKind,
};

const NOW: u64 = 1_800_000_000_000_000_000;

fn who(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}
fn read() -> ActionId {
    ACTION_SYSTEM_INGRESS_GROUPS_READ.parse().unwrap()
}
fn infra() -> RoleId {
    RoleId::from_bytes(ROLE_SYSTEM_INFRASTRUCTURE_ADMIN).unwrap()
}
fn held(scope: ResourceScope) -> HeldBinding {
    HeldBinding {
        binding: RoleBindingId::from_bytes([0xC1; 16]).unwrap(),
        principal: who(0x50),
        role: infra(),
        scope,
        conditions: Vec::new(),
        active: true,
        not_after_ns: None,
    }
}
fn by_binding() -> Permission {
    Permission::Allow(Grounds::Binding(
        RoleBindingId::from_bytes([0xC1; 16]).unwrap(),
    ))
}
const DENIED: Permission = Permission::Deny(Denied::NotPermitted);
const SYS: PrincipalHome = PrincipalHome::System;

fn ask(home: PrincipalHome, root: bool, action: &ActionId, b: &[HeldBinding]) -> Permission {
    system_permission(who(0x50), home, root, action, b, NOW)
}

/// ALLOW: an Active System-scope binding of `system.infrastructure-admin` grants the ingress-group read. DENY on the
/// same fixture: no binding, and the principal is not the system root.
#[test]
fn allow_a_system_scope_infrastructure_admin_binding_and_deny_without_one() {
    assert_eq!(
        ask(SYS, false, &read(), &[held(ResourceScope::System)]),
        by_binding()
    );
    assert_eq!(ask(SYS, false, &read(), &[]), DENIED);
}

/// (S4.2-D; nv-stx7's SEAM-14 ruling of 18 November 2026, superseding OD-AUZ-30 part I) DENY: the system-home root
/// with no binding no longer holds the read (its implicit set is the first grant only); nor does the same principal
/// not flagged root. ALLOW: the root with an explicit `system.infrastructure-admin` binding of its own.
#[test]
fn the_system_root_needs_a_binding_for_the_read() {
    assert_eq!(ask(SYS, true, &read(), &[]), DENIED);
    assert_eq!(
        ask(SYS, true, &read(), &[held(ResourceScope::System)]),
        by_binding()
    );
    assert_eq!(ask(SYS, false, &read(), &[]), DENIED);
}

/// (S4.2-D; the XO's least-privilege ruling and nv-stx7's SEAM-14 ruling of 18 November 2026) The root's implicit set
/// is CLOSED and exact. ALLOW: the root with no binding holds `mgmt:system.role_bindings.create` (the single-use first
/// grant; the marker is CP-019's) as [`Grounds::ImplicitSystemRoot`]. DENY on the same fixture: every other System
/// action in the catalogue, a synthetic System action held by `system.infrastructure-admin` and by
/// `system.super-admin` (no role's set stands behind the root), and the same principal not flagged root.
#[test]
fn s42d_the_system_roots_implicit_set_is_the_first_grant_only() {
    let grant: ActionId = crate::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE
        .parse()
        .unwrap();
    assert_eq!(
        ask(SYS, true, &grant, &[]),
        Permission::Allow(Grounds::ImplicitSystemRoot)
    );
    assert_eq!(ask(SYS, false, &grant, &[]), DENIED);
    assert_eq!(SYSTEM_ROOT_IMPLICIT_ACTIONS, [grant.as_str()]);
    let mut others = 0;
    for a in ACTIONS
        .iter()
        .filter(|a| a.scope_kind == ScopeKind::System && a.id != grant.as_str())
    {
        assert_eq!(
            ask(SYS, true, &a.id.parse().unwrap(), &[]),
            DENIED,
            "{}",
            a.id
        );
        others += 1;
    }
    assert!(others >= 2, "the ingress-group read and the limits update");
    const SYNTH: &str = "mgmt:system.role_bindings.list";
    let actions: Vec<ActionRow> = ACTIONS
        .iter()
        .copied()
        .chain([ActionRow {
            id: SYNTH,
            scope_kind: ScopeKind::System,
            system_only: true,
            requires_reason: false,
            min_assurance: 1,
            separation_of_duties: false,
            data_access: false,
        }])
        .collect();
    let roles: Vec<BuiltinRole> = BUILTIN_ROLES
        .iter()
        .map(|r| {
            if r.id == ROLE_SYSTEM_INFRASTRUCTURE_ADMIN
                || r.id == crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN
            {
                BuiltinRole {
                    actions: &[SYNTH],
                    ..*r
                }
            } else {
                *r
            }
        })
        .collect();
    assert_eq!(
        system_permission_over(
            &actions,
            &roles,
            who(0x50),
            SYS,
            true,
            &SYNTH.parse().unwrap(),
            &[],
            NOW
        ),
        DENIED
    );
}

/// DENY (INV-AUZ-17): a tenant-home principal never holds a System action: not with an Active System binding, and not
/// flagged as a root (the tenant root is a root of its tenant, never of the system). ALLOW: the same binding for a
/// System-home principal.
#[test]
fn deny_a_tenant_home_principal_the_tenant_root_included() {
    let home = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    let b = [held(ResourceScope::System)];
    assert_eq!(
        ask(home, false, &read(), &b),
        Permission::Deny(Denied::SystemOnly)
    );
    assert_eq!(
        ask(home, true, &read(), &[]),
        Permission::Deny(Denied::SystemOnly)
    );
    assert_eq!(ask(SYS, false, &read(), &b), by_binding());
}

/// DENY: a Revoked binding, one at or past `not_after_ns` (ALLOW one nanosecond before), another principal's, a
/// Tenant- or Namespace-scope binding of the role, and a namespace role bound at System.
#[test]
fn deny_a_revoked_expired_foreign_or_misscoped_binding() {
    let revoked = HeldBinding {
        active: false,
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &read(), &[revoked]), DENIED);
    let expiring = HeldBinding {
        not_after_ns: Some(NOW),
        ..held(ResourceScope::System)
    };
    assert_eq!(
        ask(SYS, false, &read(), std::slice::from_ref(&expiring)),
        DENIED
    );
    assert_eq!(
        system_permission(who(0x50), SYS, false, &read(), &[expiring], NOW - 1),
        by_binding()
    );
    let foreign = HeldBinding {
        principal: who(0x51),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &read(), &[foreign]), DENIED);
    let t = TenantId::from_bytes([0x61; 16]).unwrap();
    let n = NamespaceId::from_bytes([0x81; 16]).unwrap();
    for scope in [ResourceScope::Tenant(t), ResourceScope::Namespace(t, n)] {
        assert_eq!(ask(SYS, false, &read(), &[held(scope)]), DENIED);
    }
    let ns_role = HeldBinding {
        role: RoleId::from_bytes(ROLE_NAMESPACE_ADMIN).unwrap(),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &read(), &[ns_role]), DENIED);
}

/// DENY: another action: a namespace action held by a namespace role, even with an Active System binding and for the
/// root; an action the catalogue does not hold. ALLOW: the ruled action on the same fixture.
#[test]
fn deny_another_action() {
    let racks: ActionId = ACTION_NAMESPACE_RACKS_READ.parse().unwrap();
    let b = [held(ResourceScope::System)];
    assert_eq!(
        ask(SYS, true, &racks, &b),
        Permission::Deny(Denied::UnknownAction)
    );
    let update: ActionId = "mgmt:system.ingress_groups.update".parse().unwrap();
    assert_eq!(
        ask(SYS, true, &update, &b),
        Permission::Deny(Denied::UnknownAction)
    );
    assert_eq!(ask(SYS, true, &read(), &b), by_binding());
}

/// DENY: a `RequireReason` condition (the evaluate carries no reason), an assurance condition above the evaluate's,
/// and a window not yet open; ALLOW: an assurance condition at the evaluate's level and an open window.
#[test]
fn conditions_hold_at_the_evaluates_assurance_with_no_reason() {
    let with = |cs: Vec<Condition>| HeldBinding {
        conditions: cs,
        ..held(ResourceScope::System)
    };
    let now_ms = NOW / 1_000_000;
    for cs in [
        vec![Condition::RequireReason],
        vec![Condition::MinAssurance(EVALUATE_ASSURANCE + 1)],
        vec![Condition::NotBefore(now_ms + 1)],
        vec![Condition::NotAfter(now_ms)],
    ] {
        assert_eq!(
            ask(SYS, false, &read(), &[with(cs.clone())]),
            DENIED,
            "{cs:?}"
        );
    }
    assert_eq!(
        ask(
            SYS,
            false,
            &read(),
            &[with(vec![
                Condition::MinAssurance(EVALUATE_ASSURANCE),
                Condition::NotBefore(now_ms),
                Condition::NotAfter(now_ms + 1),
            ])]
        ),
        by_binding()
    );
}

/// A System action above the evaluate's assurance is a step-up, never an allow, for a binding (the root's included); a
/// `requires_reason` System action is refused (synthetic catalogue rows). (S4.2-D) The root with no binding holds neither
/// synthetic action, even when `system.infrastructure-admin` holds both.
#[test]
fn a_step_up_or_reason_action_is_never_an_allow() {
    const HIGH: &str = "mgmt:system.ingress_groups.high";
    const REASON: &str = "mgmt:system.ingress_groups.reason";
    let row = |id: &'static str, min_assurance: u8, requires_reason: bool| ActionRow {
        id,
        scope_kind: ScopeKind::System,
        system_only: true,
        requires_reason,
        min_assurance,
        separation_of_duties: false,
        data_access: false,
    };
    let actions: Vec<ActionRow> = ACTIONS
        .iter()
        .copied()
        .chain([row(HIGH, 3, false), row(REASON, 1, true)])
        .collect();
    let roles: Vec<BuiltinRole> = BUILTIN_ROLES
        .iter()
        .map(|r| {
            if r.id == ROLE_SYSTEM_INFRASTRUCTURE_ADMIN {
                BuiltinRole {
                    actions: &[HIGH, REASON],
                    ..*r
                }
            } else {
                *r
            }
        })
        .collect();
    let b = [held(ResourceScope::System)];
    // (S4.2-D) the root holds a synthetic action only through a binding: its closed implicit set holds neither
    assert_eq!(
        system_permission_over(
            &actions,
            &roles,
            who(0x50),
            SYS,
            true,
            &HIGH.parse().unwrap(),
            &[],
            NOW
        ),
        DENIED
    );
    for root in [false, true] {
        let bound: &[HeldBinding] = &b;
        assert_eq!(
            system_permission_over(
                &actions,
                &roles,
                who(0x50),
                SYS,
                root,
                &HIGH.parse().unwrap(),
                bound,
                NOW
            ),
            Permission::StepUp(3)
        );
        assert_eq!(
            system_permission_over(
                &actions,
                &roles,
                who(0x50),
                SYS,
                root,
                &REASON.parse().unwrap(),
                bound,
                NOW
            ),
            Permission::Deny(Denied::ReasonRequired)
        );
    }
}

/// The catalogue as ruled: the action is System, system-only, at assurance 1, held by `system.infrastructure-admin`
/// and (nv-stx7 SEAM-14 ruling 19 Nov: super-admin ⊇ infra-admin for §3.9-row areas) `system.super-admin`, by no other
/// role; the role is System, system-only, at its reserved ID, and holds exactly that action.
#[test]
fn the_catalogue_rows_are_as_ruled() {
    let a = crate::catalogue::action(ACTION_SYSTEM_INGRESS_GROUPS_READ).unwrap();
    assert_eq!(a.scope_kind, ScopeKind::System);
    assert!(a.system_only && !a.requires_reason && !a.data_access && !a.separation_of_duties);
    assert_eq!(a.min_assurance, 1);
    let holders: Vec<&str> = BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(ACTION_SYSTEM_INGRESS_GROUPS_READ))
        .map(|r| r.name)
        .collect();
    assert_eq!(
        holders,
        ["system.infrastructure-admin", "system.super-admin"]
    );
    let r = crate::catalogue::builtin_role(&infra()).unwrap();
    assert_eq!(r.name, "system.infrastructure-admin");
    assert_eq!(r.scope_kind, ScopeKind::System);
    assert!(r.system_only);
    // (S5.8 slice 2) the read and the write, exactly (nv-stx7's ruling (a)); (SEAM-06 §3.15.5) plus the time policy's
    // read, never its change (nv-stx7's ruling of 20 November 2026)
    assert_eq!(
        r.actions,
        [
            ACTION_SYSTEM_INGRESS_GROUPS_READ,
            ACTION_SYSTEM_INGRESS_GROUPS_WRITE,
            crate::catalogue::ACTION_SYSTEM_TIME_POLICY_READ,
        ]
    );
    assert!(
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN[..14]
            .iter()
            .all(|b| *b == 0)
    );
}

/// (S4.2-B; SEAM-21 INV-ADM-19, SEAM-14 INV-AUZ-17 INV-AUZ-59) `mgmt:tenants.limits.update`. ALLOW: an Active
/// System-scope `system.super-admin` binding. DENY on the same fixture: the same binding held by a tenant-home principal
/// (flagged root too: the tenant root), the system-home root with no binding (S4.2-D: its closed implicit set holds the
/// first grant only), a `system.infrastructure-admin` binding, a Revoked super-admin
/// binding, and a super-admin binding at Tenant scope.
#[test]
fn s42b_only_a_super_admin_binding_sets_a_tenants_limits() {
    let update: ActionId = crate::catalogue::ACTION_TENANT_LIMITS_UPDATE
        .parse()
        .unwrap();
    let sup = |scope| HeldBinding {
        role: RoleId::from_bytes(crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        ..held(scope)
    };
    assert_eq!(
        ask(SYS, false, &update, &[sup(ResourceScope::System)]),
        by_binding()
    );
    let tenant = PrincipalHome::Tenant(nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap());
    for root in [false, true] {
        assert_eq!(
            ask(tenant, root, &update, &[sup(ResourceScope::System)]),
            Permission::Deny(Denied::SystemOnly)
        );
    }
    assert_eq!(ask(SYS, true, &update, &[]), DENIED);
    assert_eq!(
        ask(SYS, false, &update, &[held(ResourceScope::System)]),
        DENIED
    );
    let revoked = HeldBinding {
        active: false,
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &update, &[revoked]), DENIED);
    let at_tenant = sup(ResourceScope::Tenant(
        nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap(),
    ));
    assert_eq!(ask(SYS, false, &update, &[at_tenant]), DENIED);
    // the catalogue as written: System, system-only, held by system.super-admin alone, at its reserved ID
    let a = crate::catalogue::action(crate::catalogue::ACTION_TENANT_LIMITS_UPDATE).unwrap();
    assert!(a.system_only && a.scope_kind == ScopeKind::System && !a.requires_reason);
    let holders: Vec<&str> = BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(crate::catalogue::ACTION_TENANT_LIMITS_UPDATE))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
    assert_eq!(
        crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN,
        [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x01]
    );
}

/// (S3.6 slice 1a, EN-D2-07; nv-stx7's SEAM-14 owner ruling of 19 November 2026, conditions 1 and 3)
/// `mgmt:tenants.create`. ALLOW: an Active System-scope `system.super-admin` binding. DENY on the same fixture: the same
/// binding held by a tenant-home principal (flagged root too: a tenant's root, which never creates a tenant), the
/// system-home root with no binding (its implicit `system.infrastructure-admin` does not hold it), a System principal
/// holding `system.infrastructure-admin` or `system.read-only` (row 2's reserved ID, not a catalogue role yet: it grants
/// nothing), a Revoked or expired super-admin binding, and a super-admin binding at Tenant scope.
#[test]
fn s36_only_a_super_admin_binding_creates_a_tenant() {
    let create: ActionId = crate::catalogue::ACTION_TENANTS_CREATE.parse().unwrap();
    let sup = |scope| HeldBinding {
        role: RoleId::from_bytes(crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        ..held(scope)
    };
    assert_eq!(
        ask(SYS, false, &create, &[sup(ResourceScope::System)]),
        by_binding()
    );
    let t = nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap();
    for root in [false, true] {
        assert_eq!(
            ask(
                PrincipalHome::Tenant(t),
                root,
                &create,
                &[sup(ResourceScope::System)]
            ),
            Permission::Deny(Denied::SystemOnly)
        );
    }
    assert_eq!(ask(SYS, true, &create, &[]), DENIED);
    assert_eq!(
        ask(SYS, false, &create, &[held(ResourceScope::System)]),
        DENIED
    );
    let read_only = HeldBinding {
        role: RoleId::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02]).unwrap(),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[read_only]), DENIED);
    let revoked = HeldBinding {
        active: false,
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[revoked]), DENIED);
    let expired = HeldBinding {
        not_after_ns: Some(NOW),
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[expired]), DENIED);
    assert_eq!(
        ask(SYS, false, &create, &[sup(ResourceScope::Tenant(t))]),
        DENIED
    );
    let holders: Vec<&str> = BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(crate::catalogue::ACTION_TENANTS_CREATE))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
}

/// (S3.6 slice 1b, EN-D2-07; XO ruling under the pilot of 19 November 2026, option (b))
/// `mgmt:tenants.namespaces.create`, decided as `mgmt:tenants.create` is. ALLOW: an Active System-scope
/// `system.super-admin` binding. DENY on the same fixture: a tenant-home principal of the target tenant (flagged root or
/// not: the tenant's own root) holding a `tenant.admin` binding (row 7's reserved ID `0x0107`, not a catalogue role
/// yet) or a super-admin binding at its own Tenant scope or at System (INV-AUZ-17: system-only); the system-home root
/// with no binding; a System principal holding `system.infrastructure-admin` or `system.read-only` (row 2's reserved
/// ID, grants nothing); a Revoked or expired super-admin binding; a super-admin binding at Tenant scope.
#[test]
fn s36_only_a_super_admin_binding_creates_a_namespace_in_a_tenant() {
    let create: ActionId = crate::catalogue::ACTION_TENANTS_NAMESPACES_CREATE
        .parse()
        .unwrap();
    let sup = |scope| HeldBinding {
        role: RoleId::from_bytes(crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        ..held(scope)
    };
    assert_eq!(
        ask(SYS, false, &create, &[sup(ResourceScope::System)]),
        by_binding()
    );
    let t = nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap();
    let tenant_admin = HeldBinding {
        role: RoleId::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x07]).unwrap(),
        ..held(ResourceScope::Tenant(t))
    };
    for root in [false, true] {
        for b in [
            tenant_admin.clone(),
            sup(ResourceScope::Tenant(t)),
            sup(ResourceScope::System),
        ] {
            assert_eq!(
                ask(PrincipalHome::Tenant(t), root, &create, &[b]),
                Permission::Deny(Denied::SystemOnly)
            );
        }
    }
    assert_eq!(ask(SYS, true, &create, &[]), DENIED);
    assert_eq!(
        ask(SYS, false, &create, &[held(ResourceScope::System)]),
        DENIED
    );
    let read_only = HeldBinding {
        role: RoleId::from_bytes([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x02]).unwrap(),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[read_only]), DENIED);
    let revoked = HeldBinding {
        active: false,
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[revoked]), DENIED);
    let expired = HeldBinding {
        not_after_ns: Some(NOW),
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &create, &[expired]), DENIED);
    assert_eq!(
        ask(SYS, false, &create, &[sup(ResourceScope::Tenant(t))]),
        DENIED
    );
    let holders: Vec<&str> = BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(crate::catalogue::ACTION_TENANTS_NAMESPACES_CREATE))
        .map(|r| r.name)
        .collect();
    assert_eq!(holders, ["system.super-admin"]);
}

fn write() -> ActionId {
    ACTION_SYSTEM_INGRESS_GROUPS_WRITE.parse().unwrap()
}

/// (S5.8 slice 2; nv-stx7's SEAM-14 ruling (a)) `mgmt:system.ingress_groups.write`. ALLOW: an Active System-scope
/// `system.infrastructure-admin` binding, named by its binding (the grounds the storage mint consumes), and (S5.8 slice
/// 3; SEAM-14 standing rule (a), super-admin ⊇ infra-admin, XO ruling 19 Nov) an Active System-scope
/// `system.super-admin` binding. DENY on the same fixture: a tenant-home principal (flagged root too), no binding, a
/// namespace role bound at System, a Revoked binding and a Tenant-scope one.
#[test]
fn s58w_an_infrastructure_or_super_admin_binding_writes_an_ingress_group() {
    let b = [held(ResourceScope::System)];
    assert_eq!(ask(SYS, false, &write(), &b), by_binding());
    let tenant = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    for root in [false, true] {
        assert_eq!(
            ask(tenant, root, &write(), &b),
            Permission::Deny(Denied::SystemOnly)
        );
    }
    assert_eq!(ask(SYS, false, &write(), &[]), DENIED);
    // ALLOW: an Active System-scope super-admin binding (standing rule (a)); DENY: a namespace role bound at System
    let super_admin = HeldBinding {
        role: RoleId::from_bytes(crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &write(), &[super_admin]), by_binding());
    let other = HeldBinding {
        role: RoleId::from_bytes(ROLE_NAMESPACE_ADMIN).unwrap(),
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &write(), &[other]), DENIED);
    let revoked = HeldBinding {
        active: false,
        ..held(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &write(), &[revoked]), DENIED);
    let t = TenantId::from_bytes([0x61; 16]).unwrap();
    assert_eq!(
        ask(SYS, false, &write(), &[held(ResourceScope::Tenant(t))]),
        DENIED
    );
    // S4.2-D (nv-stx7's SEAM-14 ruling of 18 November 2026): the system-home root's closed implicit set is the first
    // grant only, so with no binding of its own it never writes an ingress group
    assert_eq!(ask(SYS, true, &write(), &[]), DENIED);
    assert_eq!(ask(SYS, true, &write(), &b), by_binding());
}

/// (S5.8 slice 2; nv-stx7's ruling, the read-only deny) A principal bound to a System read-only role holding the
/// ingress-group read (`system.read-only`, §3.9 L1374: `*.get`/`*.list`; a synthetic row, since BUILTIN_ROLES does not
/// carry it on main) reads and never writes. On main, a binding of the §3.9 role's name at an ID the catalogue does not
/// hold writes nothing either.
#[test]
fn s58w_a_read_only_bound_principal_reads_and_never_writes() {
    const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x04];
    assert!(
        crate::catalogue::builtin_role(&RoleId::from_bytes(READ_ONLY).unwrap()).is_none(),
        "the fixture's ID is no built-in role on main"
    );
    let roles: Vec<BuiltinRole> = BUILTIN_ROLES
        .iter()
        .copied()
        .chain([BuiltinRole {
            id: READ_ONLY,
            name: "system.read-only",
            scope_kind: ScopeKind::System,
            system_only: true,
            actions: &[ACTION_SYSTEM_INGRESS_GROUPS_READ],
            never_combined_with: &[],
        }])
        .collect();
    let ro = [HeldBinding {
        role: RoleId::from_bytes(READ_ONLY).unwrap(),
        ..held(ResourceScope::System)
    }];
    let over = |action: &ActionId| {
        system_permission_over(ACTIONS, &roles, who(0x50), SYS, false, action, &ro, NOW)
    };
    assert_eq!(over(&read()), by_binding(), "PRESERVE: the read");
    assert_eq!(over(&write()), DENIED, "the write");
    // the shipped catalogue: the same binding is no grant at all
    assert_eq!(ask(SYS, false, &write(), &ro), DENIED);
    assert_eq!(ask(SYS, false, &read(), &ro), DENIED);
}

/// (S5.8 slice 2) The write row as ruled: System, system-only, no reason, assurance 1, no data access, held by
/// `system.infrastructure-admin` and (S5.8 slice 3; SEAM-14 standing rule (a), XO ruling 19 Nov) `system.super-admin`;
/// the slice-1 operation name stays an unknown action.
#[test]
fn s58w_the_write_row_is_as_ruled() {
    let a = crate::catalogue::action(ACTION_SYSTEM_INGRESS_GROUPS_WRITE).unwrap();
    assert_eq!(a.scope_kind, ScopeKind::System);
    assert!(a.system_only && !a.requires_reason && !a.data_access && !a.separation_of_duties);
    assert_eq!(a.min_assurance, 1);
    let holders: Vec<&str> = BUILTIN_ROLES
        .iter()
        .filter(|r| r.allows(ACTION_SYSTEM_INGRESS_GROUPS_WRITE))
        .map(|r| r.name)
        .collect();
    assert_eq!(
        holders,
        ["system.infrastructure-admin", "system.super-admin"]
    );
}

/// (S4.2-C; nv-stx7's SEAM-14 owner ruling of 18 November 2026, items 1 and 4) `mgmt:system.role_bindings.create`.
/// ALLOW: an Active System-scope `system.super-admin` binding (the later grants' grounds); (S4.2-D) the system-home
/// root, with no binding or with a `system.infrastructure-admin` one, as its closed implicit set's one member (the
/// single-use first grant; CP-019 opens it only while the marker is absent). DENY on the same fixture: a
/// `system.infrastructure-admin` binding of a principal that is not the root, a tenant-home principal holding the
/// super-admin binding (flagged root too), and a Revoked super-admin binding.
#[test]
fn s42c_only_a_super_admin_binding_or_the_roots_first_grant_holds_the_system_grant() {
    let grant: ActionId = crate::catalogue::ACTION_SYSTEM_ROLE_BINDINGS_CREATE
        .parse()
        .unwrap();
    let sup = |scope| HeldBinding {
        role: RoleId::from_bytes(crate::catalogue::ROLE_SYSTEM_SUPER_ADMIN).unwrap(),
        ..held(scope)
    };
    assert_eq!(
        ask(SYS, false, &grant, &[sup(ResourceScope::System)]),
        by_binding()
    );
    // (S4.2-D) the root with no binding holds it as its single-use first grant (its closed implicit set)
    assert_eq!(
        ask(SYS, true, &grant, &[]),
        Permission::Allow(Grounds::ImplicitSystemRoot)
    );
    assert_eq!(ask(SYS, false, &grant, &[]), DENIED);
    assert_eq!(
        ask(SYS, true, &grant, &[held(ResourceScope::System)]),
        Permission::Allow(Grounds::ImplicitSystemRoot)
    );
    assert_eq!(
        ask(SYS, false, &grant, &[held(ResourceScope::System)]),
        DENIED
    );
    let tenant = PrincipalHome::Tenant(nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap());
    for root in [false, true] {
        assert_eq!(
            ask(tenant, root, &grant, &[sup(ResourceScope::System)]),
            Permission::Deny(Denied::SystemOnly)
        );
    }
    let revoked = HeldBinding {
        active: false,
        ..sup(ResourceScope::System)
    };
    assert_eq!(ask(SYS, false, &grant, &[revoked]), DENIED);
}

fn system_binding(role: [u8; 16]) -> HeldBinding {
    HeldBinding {
        role: RoleId::from_bytes(role).unwrap(),
        ..held(ResourceScope::System)
    }
}

/// (S4.19 T1 slice 5; SEAM-14 §3.22, nv-stx7's yes of 18 November 2026, conditions 1-6) `mgmt:tenants.get` and
/// `mgmt:tenants.list` on the System target. ALLOW: an Active System-scope `system.super-admin` binding and an Active
/// System-scope `system.read-only` binding, each inside a time window. DENY on the same fixture (the system deny,
/// `NotPermitted`): no binding (the system-home root included: its implicit `system.infrastructure-admin` holds no
/// tenant read), a Revoked binding, an expired one (`not_after_ns` and a `NotAfter` condition), a not-yet-active one
/// (`NotBefore`), another principal's, one at Tenant scope, and the other System role
/// (`system.infrastructure-admin`); a tenant-home principal holding the binding (flagged root too: the tenant root) is
/// `SystemOnly`. (S4.19 T1 slice 6, conditions 5 and 8) The same, case for case, for the namespace reads
/// `mgmt:tenants.namespaces.list` and `mgmt:namespaces.get`.
#[test]
fn s419_t1e_only_super_admin_and_read_only_bindings_hold_the_tenant_reads() {
    use crate::catalogue::{
        ACTION_NAMESPACES_GET, ACTION_TENANT_NAMESPACES_LIST, ACTION_TENANTS_GET,
        ACTION_TENANTS_LIST, ROLE_SYSTEM_READ_ONLY, ROLE_SYSTEM_SUPER_ADMIN,
    };
    let now_ms = NOW / 1_000_000;
    for id in [
        ACTION_TENANTS_GET,
        ACTION_TENANTS_LIST,
        ACTION_TENANT_NAMESPACES_LIST,
        ACTION_NAMESPACES_GET,
    ] {
        let a: ActionId = id.parse().unwrap();
        for role in [ROLE_SYSTEM_SUPER_ADMIN, ROLE_SYSTEM_READ_ONLY] {
            let b = system_binding(role);
            assert_eq!(
                ask(SYS, false, &a, std::slice::from_ref(&b)),
                by_binding(),
                "{id}"
            );
            let windowed = HeldBinding {
                conditions: vec![
                    Condition::NotBefore(now_ms - 1),
                    Condition::NotAfter(now_ms + 1),
                ],
                not_after_ns: Some(NOW + 1),
                ..b.clone()
            };
            assert_eq!(ask(SYS, false, &a, &[windowed]), by_binding(), "{id}");
            let denied = [
                HeldBinding {
                    active: false,
                    ..b.clone()
                },
                HeldBinding {
                    not_after_ns: Some(NOW),
                    ..b.clone()
                },
                HeldBinding {
                    conditions: vec![Condition::NotAfter(now_ms)],
                    ..b.clone()
                },
                HeldBinding {
                    conditions: vec![Condition::NotBefore(now_ms + 1)],
                    ..b.clone()
                },
                HeldBinding {
                    principal: who(0x51),
                    ..b.clone()
                },
                HeldBinding {
                    scope: ResourceScope::Tenant(
                        nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap(),
                    ),
                    ..b.clone()
                },
            ];
            for d in denied {
                assert_eq!(
                    ask(SYS, false, &a, std::slice::from_ref(&d)),
                    DENIED,
                    "{id}: {d:?}"
                );
            }
            let tenant =
                PrincipalHome::Tenant(nv_stx_types::id::TenantId::from_bytes([7; 16]).unwrap());
            for root in [false, true] {
                assert_eq!(
                    ask(tenant, root, &a, std::slice::from_ref(&b)),
                    Permission::Deny(Denied::SystemOnly),
                    "{id}"
                );
            }
        }
        for root in [false, true] {
            assert_eq!(ask(SYS, root, &a, &[]), DENIED, "{id}: root {root}");
        }
        assert_eq!(
            ask(SYS, true, &a, &[held(ResourceScope::System)]),
            DENIED,
            "{id}: system.infrastructure-admin"
        );
    }
}

/// (S4.19 T1 slice 5) The closed sets. DENY: a custom role (a CSPRNG-shaped RoleId naming no built-in role, whatever it
/// was meant to be a preset of) grants no tenant read, and the namespace role bound at System grants nothing; a
/// super-admin binding reaches no Tenant-scope action outside `SYSTEM_TENANT_READ_ACTIONS` (the tenant user and bucket
/// reads are `UnknownAction` on the System target). `system.read-only` holds reads only: every action it
/// holds is a `.get` / `.list`, and its binding is refused every catalogue action that is not one of its reads.
/// (S4.19 T1 slice 6, condition 5: a deliberate change of the closed set, not a weakening) The set is exactly the tenant
/// reads and the namespace reads `mgmt:tenants.namespaces.list` / `mgmt:namespaces.get`, which a custom role cannot
/// grant either.
#[test]
fn s419_t1e_a_custom_role_cannot_widen_and_read_only_holds_no_write() {
    use crate::catalogue::{
        ACTION_NAMESPACES_GET, ACTION_TENANT_NAMESPACES_LIST, ACTION_TENANT_USERS_GET,
        ACTION_TENANTS_GET, ACTION_TENANTS_LIST, ROLE_SYSTEM_READ_ONLY, ROLE_SYSTEM_SUPER_ADMIN,
        SYSTEM_TENANT_READ_ACTIONS,
    };
    let custom = [
        0x8E, 0x21, 0x4F, 0x07, 0xA9, 0x33, 0x5D, 0xC2, 0x10, 0x9B, 0x66, 0x4E, 0xD1, 0x72, 0x01,
        0x05,
    ];
    assert!(crate::catalogue::builtin_role(&RoleId::from_bytes(custom).unwrap()).is_none());
    for id in [
        ACTION_TENANTS_GET,
        ACTION_TENANTS_LIST,
        ACTION_TENANT_NAMESPACES_LIST,
        ACTION_NAMESPACES_GET,
    ] {
        let a: ActionId = id.parse().unwrap();
        assert_eq!(
            ask(SYS, false, &a, &[system_binding(custom)]),
            DENIED,
            "{id}"
        );
        assert_eq!(
            ask(SYS, false, &a, &[system_binding(ROLE_NAMESPACE_ADMIN)]),
            DENIED,
            "{id}"
        );
    }
    assert_eq!(
        SYSTEM_TENANT_READ_ACTIONS,
        [
            ACTION_TENANTS_GET,
            ACTION_TENANTS_LIST,
            ACTION_TENANT_NAMESPACES_LIST,
            ACTION_NAMESPACES_GET
        ]
    );
    for id in [
        ACTION_TENANT_USERS_GET,
        crate::catalogue::ACTION_TENANT_USERS_LIST,
        crate::catalogue::ACTION_NAMESPACE_BUCKETS_GET,
        crate::catalogue::ACTION_NAMESPACE_BUCKETS_LIST,
    ] {
        let a: ActionId = id.parse().unwrap();
        assert_eq!(
            ask(SYS, false, &a, &[system_binding(ROLE_SYSTEM_SUPER_ADMIN)]),
            Permission::Deny(Denied::UnknownAction),
            "{id}"
        );
    }
    let ro = crate::catalogue::builtin_role(&RoleId::from_bytes(ROLE_SYSTEM_READ_ONLY).unwrap())
        .unwrap();
    assert_eq!(ro.name, "system.read-only");
    assert_eq!(ro.scope_kind, ScopeKind::System);
    assert!(ro.system_only);
    assert_eq!(
        ro.actions,
        [
            ACTION_TENANTS_GET,
            ACTION_TENANTS_LIST,
            ACTION_TENANT_NAMESPACES_LIST,
            ACTION_NAMESPACES_GET
        ]
    );
    assert!(
        ro.actions
            .iter()
            .all(|a| a.ends_with(".get") || a.ends_with(".list")),
        "reads only"
    );
    assert!(ROLE_SYSTEM_READ_ONLY[..14].iter().all(|b| *b == 0));
    assert_eq!(ROLE_SYSTEM_READ_ONLY[14..], [0x01, 0x05]);
    for row in ACTIONS {
        if ro.actions.contains(&row.id) {
            continue;
        }
        let a: ActionId = row.id.parse().unwrap();
        assert!(
            matches!(
                ask(SYS, false, &a, &[system_binding(ROLE_SYSTEM_READ_ONLY)]),
                Permission::Deny(_)
            ),
            "{}: read-only holds nothing else",
            row.id
        );
    }
}

/// (SEAM-06 §3.15.5; nv-stx7's SEAM-14 owner ruling of 20 November 2026) The time policy's two actions. The change:
/// ALLOW an Active System-scope `system.super-admin` binding, named by its binding (the grounds storage seals). DENY on
/// the same fixture: a `system.infrastructure-admin` binding (time policy is trust, not infrastructure), a read-only
/// role bound at System (`system.read-only`'s ID, no built-in on main: no grant), a namespace role at System, a
/// tenant-home principal holding the super-admin binding (flagged root too), a Revoked super-admin binding, and no
/// binding. The read: held by the infra-admin and the super-admin bindings alike, and by the root implicitly.
#[test]
fn ttp_only_a_super_admin_binding_changes_the_time_policy_and_both_admins_read_it() {
    use crate::catalogue::{
        ACTION_SYSTEM_TIME_POLICY_READ, ACTION_SYSTEM_TIME_POLICY_UPDATE, ROLE_SYSTEM_SUPER_ADMIN,
    };
    let update: ActionId = ACTION_SYSTEM_TIME_POLICY_UPDATE.parse().unwrap();
    let tp_read: ActionId = ACTION_SYSTEM_TIME_POLICY_READ.parse().unwrap();
    let bound = |role: [u8; 16]| HeldBinding {
        role: RoleId::from_bytes(role).unwrap(),
        ..held(ResourceScope::System)
    };
    let sup = [bound(ROLE_SYSTEM_SUPER_ADMIN)];
    assert_eq!(ask(SYS, false, &update, &sup), by_binding());
    const READ_ONLY: [u8; 16] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x01, 0x04];
    for role in [
        ROLE_SYSTEM_INFRASTRUCTURE_ADMIN,
        READ_ONLY,
        ROLE_NAMESPACE_ADMIN,
    ] {
        assert_eq!(
            ask(SYS, false, &update, &[bound(role)]),
            DENIED,
            "{role:02x?}"
        );
    }
    let tenant = PrincipalHome::Tenant(TenantId::from_bytes([0x61; 16]).unwrap());
    for root in [false, true] {
        assert_eq!(
            ask(tenant, root, &update, &sup),
            Permission::Deny(Denied::SystemOnly)
        );
    }
    let revoked = HeldBinding {
        active: false,
        ..bound(ROLE_SYSTEM_SUPER_ADMIN)
    };
    assert_eq!(ask(SYS, false, &update, &[revoked]), DENIED);
    assert_eq!(ask(SYS, false, &update, &[]), DENIED);
    // the root's implicit set is closed (SYSTEM_ROOT_IMPLICIT_ACTIONS, the first grant only): neither the change
    assert_eq!(ask(SYS, true, &update, &[]), DENIED);
    // the read: by binding only
    for role in [ROLE_SYSTEM_INFRASTRUCTURE_ADMIN, ROLE_SYSTEM_SUPER_ADMIN] {
        assert_eq!(ask(SYS, false, &tp_read, &[bound(role)]), by_binding());
    }
    // nor the read without a binding (nv-stx7's SEAM-14 ruling of 18 November 2026)
    assert_eq!(ask(SYS, true, &tp_read, &[]), DENIED);
    assert_eq!(
        ask(SYS, false, &tp_read, &[bound(ROLE_NAMESPACE_ADMIN)]),
        DENIED
    );
    // the holder lists, exactly
    let holders = |a: &str| -> Vec<&str> {
        BUILTIN_ROLES
            .iter()
            .filter(|r| r.allows(a))
            .map(|r| r.name)
            .collect()
    };
    assert_eq!(
        holders(ACTION_SYSTEM_TIME_POLICY_UPDATE),
        ["system.super-admin"]
    );
    assert_eq!(
        holders(ACTION_SYSTEM_TIME_POLICY_READ),
        ["system.infrastructure-admin", "system.super-admin"]
    );
    for a in [
        ACTION_SYSTEM_TIME_POLICY_READ,
        ACTION_SYSTEM_TIME_POLICY_UPDATE,
    ] {
        let row = crate::catalogue::action(a).unwrap();
        assert_eq!(row.scope_kind, ScopeKind::System);
        assert!(row.system_only && !row.requires_reason && !row.data_access);
        assert_eq!(row.min_assurance, 1);
    }
}
