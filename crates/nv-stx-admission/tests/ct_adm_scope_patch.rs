//! SEAM-21 §3.5 "Who may set what" and "PATCH validation" at tenant and namespace scope (WP-D3-19 task 2; INV-ADM-17,
//! -18, -19). Security-relevant (who may change a limit): each rule has its deny and its allow case.

use std::collections::BTreeMap;

use nv_stx_admission::bucket::LimitsPatch;
use nv_stx_admission::scope::{AdminRole, LimitsTarget, ParentCeilings, ScopePatchRefusal};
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

/// A tenant whose document sets `logical_total_bytes` to `v`.
fn tenant(v: LimitValue) -> ParentCeilings {
    ParentCeilings::of_tenant(&BTreeMap::from([(TOTAL, terms(v))]))
}

/// A tenant with no document (every dimension at its registry default).
fn bare_tenant() -> ParentCeilings {
    ParentCeilings::of_tenant(&BTreeMap::new())
}

/// The parent's ceilings come from its whole document: a `Max` is that bound, a default or tri-state value is
/// unbounded.
#[test]
fn a_tenants_ceilings_are_its_documents_values_and_unbounded_elsewhere() {
    assert_eq!(tenant(LimitValue::Max(7)).get(TOTAL), Ceiling::At(7));
    assert_eq!(tenant(LimitValue::Max(0)).get(TOTAL), Ceiling::At(0));
    for v in [LimitValue::Disabled, LimitValue::UnlimitedWithinParent] {
        assert_eq!(tenant(v).get(TOTAL), Ceiling::Unbounded);
    }
    assert_eq!(tenant(LimitValue::Max(7)).get(UPLOADS), Ceiling::Unbounded);
    assert_eq!(bare_tenant().get(TOTAL), Ceiling::Unbounded);
}

/// INV-ADM-19. DENY: a tenant administrator changes its own tenant's ceiling (raise, lower or unset alike), before
/// any dimension is looked at. ALLOW: a super administrator sets the tenant's ceiling in every tri-state form; either
/// role sets a namespace ceiling within its tenant.
#[test]
fn only_a_super_administrator_sets_a_tenant_ceiling_and_tenant_administrators_set_namespaces() {
    let r = DimensionRegistry::production();
    for p in [
        set(TOTAL, LimitValue::Max(1 << 40)),
        set(TOTAL, LimitValue::Max(0)),
        set(TOTAL, LimitValue::UnlimitedWithinParent),
        unset(TOTAL),
        set(PHYSICAL, LimitValue::Max(1)),
    ] {
        assert_eq!(
            r.check_scope_patch(LimitsTarget::Tenant, AdminRole::TenantAdministrator, &p),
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
                LimitsTarget::Tenant,
                AdminRole::SuperAdministrator,
                &set(TOTAL, v)
            ),
            Ok(()),
            "{v:?}"
        );
    }
    let parent = tenant(LimitValue::Max(1 << 40));
    for role in ROLES {
        assert_eq!(
            r.check_scope_patch(
                LimitsTarget::Namespace(&parent),
                role,
                &set(TOTAL, LimitValue::Max(1 << 30))
            ),
            Ok(()),
            "{role:?}"
        );
    }
}

/// INV-ADM-18. DENY: a namespace `Max` one above the tenant's ceiling, for either role. ALLOW: exactly the parent's
/// ceiling, `Max(0)`, a value under an unbounded parent (no document, or a tri-state value), and `Disabled` /
/// `UnlimitedWithinParent` under a bounded parent (they stay bounded by it).
#[test]
fn a_namespace_ceiling_above_its_tenants_ceiling_is_parent_limit() {
    let r = DimensionRegistry::production();
    for role in ROLES {
        let check = |v, p: &ParentCeilings| {
            r.check_scope_patch(LimitsTarget::Namespace(p), role, &set(TOTAL, v))
        };
        assert_eq!(
            check(LimitValue::Max(1001), &tenant(LimitValue::Max(1000))),
            Err(ScopePatchRefusal::ParentLimit(TOTAL))
        );
        assert_eq!(
            check(LimitValue::Max(1), &tenant(LimitValue::Max(0))),
            Err(ScopePatchRefusal::ParentLimit(TOTAL))
        );
        for (v, p) in [
            (LimitValue::Max(1000), tenant(LimitValue::Max(1000))),
            (LimitValue::Max(0), tenant(LimitValue::Max(0))),
            (LimitValue::Max(u64::MAX), bare_tenant()),
            (
                LimitValue::Max(u64::MAX),
                tenant(LimitValue::UnlimitedWithinParent),
            ),
            (LimitValue::Disabled, tenant(LimitValue::Max(0))),
            (
                LimitValue::UnlimitedWithinParent,
                tenant(LimitValue::Max(0)),
            ),
        ] {
            assert_eq!(check(v, &p), Ok(()), "{v:?} under {p:?}");
        }
    }
}

/// INV-ADM-17. DENY: a report-only row, a row of another scope, a settable row this binary does not enforce, and a
/// non-zero guarantee; an unset is checked like a set. ALLOW: a namespace-only row at namespace scope once enforced.
#[test]
fn only_an_enforced_row_of_the_scope_is_settable_and_no_guarantee_is_offered() {
    let production = DimensionRegistry::production();
    let wider = DimensionRegistry::enforcing(&[TOTAL, UPLOADS, PHYSICAL]);
    let su = AdminRole::SuperAdministrator;
    let parent = bare_tenant();
    let ns = LimitsTarget::Namespace(&parent);
    for (r, target, p, want) in [
        (
            &wider,
            LimitsTarget::Tenant,
            set(PHYSICAL, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(PHYSICAL),
        ),
        (
            &wider,
            LimitsTarget::Tenant,
            set(UPLOADS, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &wider,
            LimitsTarget::Tenant,
            unset(UPLOADS),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &production,
            ns,
            set(UPLOADS, LimitValue::Max(1)),
            ScopePatchRefusal::Unsupported(UPLOADS),
        ),
        (
            &production,
            ns,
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
        assert_eq!(r.check_scope_patch(target, su, &p), Err(want), "{p:?}");
    }
    assert_eq!(
        wider.check_scope_patch(ns, su, &set(UPLOADS, LimitValue::Max(1))),
        Ok(())
    );
    assert_eq!(wider.check_scope_patch(ns, su, &unset(UPLOADS)), Ok(()));
}

/// SEAM-21 OD-ADM-10 (owner ruling, 13 November 2026): the tenant and namespace `/limits` view never reports an applied
/// generation. PRESERVE: the configured generation, its ETag and a configured term (sourced to the scope) show; an
/// unconfigured row shows its default. DENY: `enforced_generation` is `"0"` and `apply_state` `"pending"`, whatever the
/// configured generation, and a tenant view lists no namespace-only row (`multipart_uploads`).
#[test]
fn ct_adm_scope_view_reports_configured_and_pending_never_applied() {
    use nv_stx_admission::scope::{LimitsScope, scope_view};
    let reg = DimensionRegistry::production();
    let mut configured = BTreeMap::new();
    configured.insert(TOTAL, terms(LimitValue::Max(7)));
    for (scope, name) in [
        (LimitsScope::Tenant, "tenant"),
        (LimitsScope::Namespace, "namespace"),
    ] {
        for g in [0u64, 5] {
            let v: serde_json::Value = serde_json::from_slice(
                &scope_view(
                    scope,
                    &reg,
                    g,
                    &configured,
                    None,
                    nv_stx_admission::scope::ApplyState::Pending,
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(v["scope"], name);
            assert_eq!(v["configured_generation"], g.to_string());
            assert_eq!(v["etag"], format!("\"lim-{g}\""));
            assert_eq!(v["enforced_generation"], "0");
            assert_eq!(v["apply_state"], "pending");
            let dims = v["dimensions"].as_array().unwrap();
            let total = dims
                .iter()
                .find(|d| d["dimension"] == "logical_total_bytes")
                .unwrap();
            assert_eq!(total["source"], name);
            assert!(dims.iter().any(|d| d["source"] == "default"));
            let uploads = dims.iter().any(|d| d["dimension"] == "multipart_uploads");
            assert_eq!(uploads, scope == LimitsScope::Namespace, "{name}");
        }
    }
}

/// S4.19 T3 (SEAM-21 §3.8.3): the view reports the configured generation and the enforced one side by side, with the
/// caller's `apply_state`. ALLOW: an accepted grant at generation 2 under configured generation 5 shows
/// `enforced_generation` `"2"`, `configured_generation` `"5"`, `apply_state` `"pending"`. DENY: no enforced record is
/// `"0"`, never the configured generation; every state renders its own word.
#[test]
fn s419_t3_scope_view_reports_both_generations_and_the_apply_state() {
    use nv_stx_admission::scope::{ApplyState, LimitsScope, scope_view};
    let reg = DimensionRegistry::production();
    let mut configured = BTreeMap::new();
    configured.insert(TOTAL, terms(LimitValue::Max(7)));
    let view = |enforced, state| -> serde_json::Value {
        serde_json::from_slice(
            &scope_view(
                LimitsScope::Namespace,
                &reg,
                5,
                &configured,
                enforced,
                state,
            )
            .unwrap(),
        )
        .unwrap()
    };
    let v = view(Some(2), ApplyState::Pending);
    assert_eq!(v["configured_generation"], "5");
    assert_eq!(v["enforced_generation"], "2");
    assert_eq!(v["apply_state"], "pending");
    assert_eq!(v["etag"], "\"lim-5\"");
    assert_eq!(view(None, ApplyState::Pending)["enforced_generation"], "0");
    assert_eq!(view(Some(5), ApplyState::Applied)["apply_state"], "applied");
    assert_eq!(view(Some(1), ApplyState::Failed)["apply_state"], "failed");
}

/// S4.19 slice (c), the SEAM-21 owner's ruling (B) of 14 November 2026, condition 1: the usage view lists the one
/// counted dimension with string decimals, `coverage` always present, `"complete"` only when no bucket is uncounted.
/// DENY: an uncounted bucket makes it `"partial"` (its sums a lower bound), never `"complete"`; ALLOW: none makes it
/// `"complete"`. No other dimension is listed (none is counted, so none is shown as 0).
#[test]
fn s419c_usage_view_coverage_is_complete_only_with_no_uncounted_bucket() {
    use nv_stx_admission::scope::{LimitsScope, usage_view};
    let doc = |c, r, u| -> serde_json::Value {
        serde_json::from_slice(&usage_view(LimitsScope::Namespace, c, r, u, None, None).unwrap())
            .unwrap()
    };
    let partial = doc(100, 5, 2);
    assert_eq!(partial["scope"], "namespace");
    let dims = partial["dimensions"].as_array().unwrap();
    assert_eq!(dims.len(), 1);
    assert_eq!(dims[0]["dimension"], "logical_total_bytes");
    assert_eq!(dims[0]["usage"]["committed"], "100");
    assert_eq!(dims[0]["usage"]["reserved"], "5");
    assert_eq!(dims[0]["usage"]["coverage"], "partial");
    assert_eq!(dims[0]["usage"]["uncounted_buckets"], "2");
    let complete = doc(0, 0, 0);
    assert_eq!(complete["dimensions"][0]["usage"]["coverage"], "complete");
    assert_eq!(complete["dimensions"][0]["usage"]["uncounted_buckets"], "0");
    // a namespace view never names unreadable namespaces
    assert!(
        complete["dimensions"][0]["usage"]
            .get("unreadable_namespaces")
            .is_none()
    );
    // a tenant's view: an unreadable namespace makes it partial even with no uncounted bucket (condition 4); none
    // unreadable and none uncounted is complete
    let tenant = |c, r, u, n| -> serde_json::Value {
        serde_json::from_slice(&usage_view(LimitsScope::Tenant, c, r, u, Some(n), None).unwrap())
            .unwrap()
    };
    let unread = tenant(0, 0, 0, 1);
    assert_eq!(unread["scope"], "tenant");
    assert_eq!(unread["dimensions"][0]["usage"]["coverage"], "partial");
    assert_eq!(
        unread["dimensions"][0]["usage"]["unreadable_namespaces"],
        "1"
    );
    let whole = tenant(0, 0, 0, 0);
    assert_eq!(whole["dimensions"][0]["usage"]["coverage"], "complete");
    assert_eq!(
        whole["dimensions"][0]["usage"]["unreadable_namespaces"],
        "0"
    );
}

/// S4.19 PR-A owners[] (SEAM-21 owner nv-stx8's condition (6)): a namespace view lists each owner's sums as string
/// decimals with its `counted` flag; ALLOW: an owner whose buckets are all counted is `counted: true`; DENY: one with
/// an uncounted bucket is `counted: false`, never shown as exact. A view with no owners list (the tenant view) has no
/// `owners` member, and an empty list is an empty array.
#[test]
fn s419a_usage_view_lists_owners_with_their_counted_flag() {
    use nv_stx_admission::scope::{LimitsScope, OwnerLevel, usage_view};
    let owners = [
        OwnerLevel {
            principal_id: "aa".into(),
            buckets: 2,
            committed: 300,
            reserved: 0,
            counted: true,
        },
        OwnerLevel {
            principal_id: "bb".into(),
            buckets: 1,
            committed: 7,
            reserved: 1,
            counted: false,
        },
    ];
    let v: serde_json::Value = serde_json::from_slice(
        &usage_view(LimitsScope::Namespace, 307, 1, 1, None, Some(&owners)).unwrap(),
    )
    .unwrap();
    let os = v["dimensions"][0]["owners"].as_array().unwrap();
    assert_eq!(os.len(), 2);
    assert_eq!(os[0]["principal_id"], "aa");
    assert_eq!(os[0]["buckets"], "2");
    assert_eq!(os[0]["committed"], "300");
    assert_eq!(os[0]["counted"], true);
    assert_eq!(os[1]["committed"], "7");
    assert_eq!(os[1]["reserved"], "1");
    assert_eq!(os[1]["counted"], false);
    let t: serde_json::Value =
        serde_json::from_slice(&usage_view(LimitsScope::Tenant, 0, 0, 0, Some(0), None).unwrap())
            .unwrap();
    assert!(t["dimensions"][0].get("owners").is_none());
    let e: serde_json::Value = serde_json::from_slice(
        &usage_view(LimitsScope::Namespace, 0, 0, 0, None, Some(&[])).unwrap(),
    )
    .unwrap();
    assert_eq!(e["dimensions"][0]["owners"], serde_json::json!([]));
}
