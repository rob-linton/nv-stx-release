//! CT-EXT-81 (SEAM-16 0.9, golden-fixture, M0), the Rust half: the committed hook catalogue loads through the typed
//! [`HookCatalogue`] that `nv-stx-plugin pack` and V10 use, and its policy sets keep every required gate fail-closed.
//! The comparison with the seam document's §3.9/§3.9.1/§3.10.4 tables is the independent half, in
//! `tools/fixture-ref/ext_manifest_ref.py check`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;

use nv_stx_package::extension::{FailurePolicy, HookCatalogue, HookClass, HookMode};

#[test]
fn ct_ext_81_the_catalogue_loads_with_every_hook_and_class() {
    let c = HookCatalogue::v1().unwrap();
    assert_eq!(c.seam, "SEAM-16");
    assert_eq!(c.hooks.len(), 27);
    let codes: Vec<u16> = c.hooks.iter().map(|h| h.code).collect();
    assert_eq!(
        codes,
        (1..=27).collect::<Vec<u16>>(),
        "codes 0x0001-0x001B in order"
    );
    let names: BTreeSet<&str> = c.hooks.iter().map(|h| h.name.as_str()).collect();
    assert_eq!(names.len(), 27, "names are distinct");
    let classes: BTreeSet<HookClass> = c.classes.keys().copied().collect();
    assert_eq!(
        classes,
        BTreeSet::from([
            HookClass::Gate,
            HookClass::Quarantine,
            HookClass::Async,
            HookClass::BestEffort
        ])
    );
    // every class a mode names exists
    for h in &c.hooks {
        for m in &h.modes {
            assert!(c.classes.contains_key(&m.class), "{} {:?}", h.name, m.class);
        }
    }
}

#[test]
fn ct_ext_81_every_default_is_allowed_and_no_required_declaration_fails_open() {
    let c = HookCatalogue::v1().unwrap();
    for (class, p) in &c.classes {
        assert!(
            p.optional.allowed.contains(&p.optional.default),
            "{class:?} optional"
        );
        if let Some(r) = &p.required {
            assert!(r.allowed.contains(&r.default), "{class:?} required");
            // a required declaration never skips or drops (§3.10.4 of SEAM-16)
            for bad in [FailurePolicy::SkipOnTimeout, FailurePolicy::BestEffort] {
                assert!(
                    !r.allowed.contains(&bad),
                    "{class:?} required allows {bad:?}"
                );
            }
        }
    }
    assert!(c.classes[&HookClass::BestEffort].required.is_none());
}

#[test]
fn ct_ext_81_policies_follow_hook_mode_and_required_flag() {
    let c = HookCatalogue::v1().unwrap();
    // paired positive: a required sync gate is offered exactly `deny`
    let p = c.policies("put.admit", HookMode::Sync, true).unwrap();
    assert_eq!(
        (p.default, p.allowed.as_slice()),
        (FailurePolicy::Deny, &[FailurePolicy::Deny][..])
    );
    // the same hook optional: only skip-on-timeout
    let p = c.policies("put.admit", HookMode::Sync, false).unwrap();
    assert_eq!(p.allowed, vec![FailurePolicy::SkipOnTimeout]);
    // object.validate as a job is quarantine: required => queue
    let p = c.policies("object.validate", HookMode::Job, true).unwrap();
    assert_eq!(p.allowed, vec![FailurePolicy::Queue]);
    // refusals: a mode the hook does not offer, the core-only hook, an unknown hook, a required best-effort
    assert!(c.policies("put.admit", HookMode::Async, false).is_none());
    assert!(
        c.policies("object.commit-check", HookMode::Sync, true)
            .is_none()
    );
    assert!(c.policies("put.admitted", HookMode::Sync, true).is_none());
    assert!(
        c.policies("request.failed", HookMode::BestEffort, true)
            .is_none()
    );
    let p = c
        .policies("request.failed", HookMode::BestEffort, false)
        .unwrap();
    assert_eq!(p.allowed, vec![FailurePolicy::BestEffort]);
}

#[test]
fn ct_ext_81_a_catalogue_with_an_unknown_field_or_value_does_not_load() {
    let good: serde_json::Value =
        serde_json::from_str(nv_stx_package::extension::HOOK_CATALOGUE_V1_JSON).unwrap();
    // paired positive: the committed text round-trips through the typed form
    assert!(serde_json::from_value::<HookCatalogue>(good.clone()).is_ok());
    let mut extra = good.clone();
    extra["hooks"][0]["deadline_ms"] = 50.into();
    assert!(serde_json::from_value::<HookCatalogue>(extra).is_err());
    let mut policy = good;
    policy["classes"]["gate"]["required"]["allowed"][0] = "allow".into();
    assert!(serde_json::from_value::<HookCatalogue>(policy).is_err());
}
