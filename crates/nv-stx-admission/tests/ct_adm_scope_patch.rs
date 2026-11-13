//! SEAM-21 §3.5 "Who may set what" and "PATCH validation" at tenant and namespace scope (WP-D3-19 task 2, slice a;
//! INV-ADM-17, -18, -19). Security-relevant (who may change a limit): each rule has its deny and its allow case.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{AdminRole, LimitsScope, ScopePatchRefusal};
use nv_stx_admission::{
    BurstPolicy, Ceiling, DimensionCode, DimensionRegistry, LimitTerms, LimitValue,
};

const TOTAL: DimensionCode = DimensionCode::LOGICAL_TOTAL_BYTES;
/// `multipart_uploads`: a namespace, bucket and principal row, never a tenant one.
const UPLOADS: DimensionCode = DimensionCode(0x0008);
/// `physical_bytes`: a report-only row, never settable.
const PHYSICAL: DimensionCode = DimensionCode(0x0100);

const ROLES: [AdminRole; 2] = [
    AdminRole::TenantAdministrator,
    AdminRole::SuperAdministrator,
];

fn terms(ceiling: LimitValue) -> LimitTerms {
    LimitTerms {
        ceiling,
        guaranteed: 0,
        burst: BurstPolicy::None,
    }
}

fn set(d: DimensionCode, v: LimitValue) -> LimitsPatch {
    LimitsPatch {
        set: vec![(d, terms(v))],
        unset: Vec::new(),
    }
}

fn unset(d: DimensionCode) -> LimitsPatch {
    LimitsPatch {
        set: Vec::new(),
        unset: vec![d],
    }
}

fn parent(n: u64) -> BTreeMap<DimensionCode, Ceiling> {
    BTreeMap::from([(TOTAL, Ceiling::At(n))])
}

/// INV-ADM-19. DENY: a tenant administrator changes its own tenant's ceiling (raise, lower or unset alike), before
/// any dimension is looked at. ALLOW: a super administrator sets the tenant's ceiling in every tri-state form; a
/// tenant administrator sets a namespace ceiling of its tenant.
#[test]
fn only_a_super_administrator_sets_a_tenant_ceiling_and_tenant_administrators_set_namespaces() {
    let r = DimensionRegistry::production();
    let none = BTreeMap::new();
    for p in [
        set(TOTAL, LimitValue::Max(1 << 40)),
        set(TOTAL, LimitValue::Max(0)),
        set(TOTAL, LimitValue::UnlimitedWithinParent),
        unset(TOTAL),
        set(PHYSICAL, LimitValue::Max(1)),
    ] {
        assert_eq!(
            r.check_scope_patch(
                LimitsScope::Tenant,
                AdminRole::TenantAdministrator,
                &p,
                &none
            ),
            Err(ScopePatchRefusal::NotPermitted),
            "{p:?}"
        );
    }
    for v in [
        LimitValue::Disabled,
        LimitValue::UnlimitedWithinParent,
        LimitValue::Max(0),
        LimitValue::Max(u64::MAX),
    ] {
        assert_eq!(
            r.check_scope_patch(
                LimitsScope::Tenant,
                AdminRole::SuperAdministrator,
                &set(TOTAL, v),
                &none
            ),
            Ok(()),
            "{v:?}"
        );
    }
    for role in ROLES {
        assert_eq!(
            r.check_scope_patch(
                LimitsScope::Namespace,
                role,
                &set(TOTAL, LimitValue::Max(1 << 30)),
                &parent(1 << 40)
            ),
            Ok(()),
            "{role:?}"
        );
    }
}

/// INV-ADM-18. DENY: a namespace `Max` one above the tenant's effective ceiling, for either role. ALLOW: exactly the
/// parent's ceiling, `Max(0)`, a value under an unbounded (absent) parent, and `Disabled` / `UnlimitedWithinParent`
/// under a bounded parent (they stay bounded by it). A lowered value below usage is not this check's concern.
#[test]
fn a_namespace_ceiling_above_its_tenants_effective_ceiling_is_parent_limit() {
    let r = DimensionRegistry::production();
    for role in ROLES {
        let check = |v, p: &BTreeMap<_, _>| {
            r.check_scope_patch(LimitsScope::Namespace, role, &set(TOTAL, v), p)
        };
        assert_eq!(
            check(LimitValue::Max(1001), &parent(1000)),
            Err(ScopePatchRefusal::ParentLimit(TOTAL))
        );
        assert_eq!(
            check(LimitValue::Max(1), &parent(0)),
            Err(ScopePatchRefusal::ParentLimit(TOTAL))
        );
        for (v, p) in [
            (LimitValue::Max(1000), parent(1000)),
            (LimitValue::Max(0), parent(0)),
            (LimitValue::Max(u64::MAX), BTreeMap::new()),
            (LimitValue::Disabled, parent(0)),
            (LimitValue::UnlimitedWithinParent, parent(0)),
        ] {
            assert_eq!(check(v, &p), Ok(()), "{v:?} under {p:?}");
        }
    }
    // a tenant has no parent scope: a parent map, if given, is ignored
    assert_eq!(
        r.check_scope_patch(
            LimitsScope::Tenant,
            AdminRole::SuperAdministrator,
            &set(TOTAL, LimitValue::Max(5000)),
            &parent(1)
        ),
        Ok(())
    );
}

/// INV-ADM-17. DENY: a report-only row, a row of another scope, a settable row this binary does not enforce, and a
/// non-zero guarantee; an unset is checked like a set. ALLOW: a namespace-only row at namespace scope once enforced.
#[test]
fn only_an_enforced_row_of_the_scope_is_settable_and_no_guarantee_is_offered() {
    let production = DimensionRegistry::production();
    let wider = DimensionRegistry::enforcing(&[TOTAL, UPLOADS, PHYSICAL]);
    let su = AdminRole::SuperAdministrator;
    let none = BTreeMap::new();
    for (r, scope, p, want) in [
        (
            &wider,
            LimitsScope::Tenant,
            set(PHYSICAL, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(PHYSICAL),
        ),
        (
            &wider,
            LimitsScope::Tenant,
            set(UPLOADS, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &wider,
            LimitsScope::Tenant,
            unset(UPLOADS),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &production,
            LimitsScope::Namespace,
            set(UPLOADS, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &production,
            LimitsScope::Namespace,
            LimitsPatch {
                set: vec![(
                    TOTAL,
                    LimitTerms {
                        guaranteed: 1,
                        ..terms(LimitValue::Max(10))
                    },
                )],
                unset: Vec::new(),
            },
            ScopePatchRefusal::GuaranteeUnsupported(TOTAL),
        ),
    ] {
        assert_eq!(
            r.check_scope_patch(scope, su, &p, &none),
            Err(want),
            "{p:?}"
        );
    }
    assert_eq!(
        wider.check_scope_patch(
            LimitsScope::Namespace,
            su,
            &set(UPLOADS, LimitValue::Max(1)),
            &none
        ),
        Ok(())
    );
    assert_eq!(
        wider.check_scope_patch(LimitsScope::Namespace, su, &unset(UPLOADS), &none),
        Ok(())
    );
}
