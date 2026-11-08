//! CT-NVP-14 (SEAM-26 §3.11, unit + golden fixture): descriptor validation. Required fields, immutable refs,
//! availability labels, platform entries, privilege ceilings and an unknown required feature, plus the XO ruling of 8
//! November 2026: a filled security-relevant sub-tree SEAM-26 has not typed yet is refused.
//!
//! Oracle: `schemas/records/nvp/fixtures/integration-descriptor/v1/cases.json`, whose verdicts are hand-labelled from
//! §3.11's rules (not produced by this crate), each an RFC 7396 merge patch over `valid-observe-only.json`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_platform::descriptor::{
    DESCRIPTOR_MAX, DescriptorError, InstallationCeiling, OPAQUE_MAX, SoftwareIntegrationDescriptor,
};
use serde_json::{Value, json};

fn fixture(name: &str) -> Value {
    let p = format!(
        "{}/../../schemas/records/nvp/fixtures/integration-descriptor/v1/{name}",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(&p).unwrap()).unwrap()
}

/// RFC 7396 JSON merge patch: objects merge key by key, `null` deletes, anything else replaces.
fn merge(target: &mut Value, patch: &Value) {
    if let Value::Object(p) = patch {
        if !target.is_object() {
            *target = json!({});
        }
        let t = target.as_object_mut().unwrap();
        for (k, v) in p {
            if v.is_null() {
                t.remove(k);
            } else {
                merge(t.entry(k.clone()).or_insert(Value::Null), v);
            }
        }
    } else {
        *target = patch.clone();
    }
}

fn verdict(doc: &Value, ceiling: InstallationCeiling) -> String {
    let bytes = serde_json::to_vec(doc).unwrap();
    let r = SoftwareIntegrationDescriptor::from_json(&bytes).and_then(|d| d.check_ceiling(ceiling));
    match r {
        Ok(()) => "ok".to_owned(),
        Err(DescriptorError::Syntax(_)) => "syntax".to_owned(),
        Err(DescriptorError::TooLarge(_)) => "too_large".to_owned(),
        Err(DescriptorError::Invalid(w)) => format!("invalid:{w}"),
        Err(DescriptorError::Duplicate(w)) => format!("duplicate:{w}"),
        Err(DescriptorError::UnknownRequiredFeature(n)) => format!("unknown_required_feature:{n}"),
        Err(DescriptorError::Untyped(w)) => format!("untyped:{w}"),
        Err(DescriptorError::Ceiling(w)) => format!("ceiling:{w}"),
    }
}

#[test]
fn ct_nvp_14_golden_cases() {
    let base = fixture("valid-observe-only.json");
    let cases = fixture("cases.json");
    let cases = cases["cases"].as_array().unwrap();
    assert!(cases.len() >= 30, "the golden set shrank: {}", cases.len());
    let (mut ok, mut refused) = (0, 0);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let ceiling = match c["ceiling"].as_str().unwrap() {
            "system" => InstallationCeiling::System,
            "bucket_plugin" => InstallationCeiling::BucketPlugin,
            other => panic!("{name}: unknown ceiling {other}"),
        };
        let mut doc = base.clone();
        merge(&mut doc, &c["patch"]);
        let want = c["expect"].as_str().unwrap();
        assert_eq!(verdict(&doc, ceiling), want, "case: {name}");
        if want == "ok" {
            ok += 1;
        } else {
            refused += 1;
        }
    }
    // both halves present: every refusal has accepted neighbours on the same base
    assert!(ok >= 5 && refused >= 20, "ok {ok}, refused {refused}");
}

/// The XO's five security-relevant untyped sub-trees each have their own refusal case in the golden set.
#[test]
fn ct_nvp_14_each_untyped_sub_tree_has_a_refusal_case() {
    let cases = fixture("cases.json");
    let expects: Vec<&str> = cases["cases"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["expect"].as_str().unwrap())
        .collect();
    for f in [
        "dependencies",
        "known_incompatibilities",
        "credentials",
        "tenant_projection",
        "extensions",
    ] {
        assert!(
            expects.contains(&format!("untyped:{f}").as_str()),
            "no refusal case for {f}"
        );
    }
}

/// The list bound is 32 (§3.11): 32 platform entries and 32 privileges pass, 33 are refused.
#[test]
fn ct_nvp_14_list_bounds() {
    let base = fixture("valid-observe-only.json");
    let entry = base["platforms"][0].clone();
    for (n, want) in [(32, "ok"), (33, "invalid:platforms")] {
        let mut doc = base.clone();
        doc["platforms"] = Value::Array(vec![entry.clone(); n]);
        assert_eq!(
            verdict(&doc, InstallationCeiling::System),
            want,
            "{n} platforms"
        );
    }
    let net = json!({ "kind": "net_admin" });
    for (n, want) in [(32, "ok"), (33, "invalid:privileges")] {
        let mut doc = base.clone();
        doc["privileges"] = Value::Array(vec![net.clone(); n]);
        assert_eq!(
            verdict(&doc, InstallationCeiling::System),
            want,
            "{n} privileges"
        );
    }
}

/// The file bound (64 KiB, checked before parsing) and the opaque sub-tree bound (8 KiB each).
#[test]
fn ct_nvp_14_size_bounds() {
    let base = fixture("valid-observe-only.json");
    let mut bytes = serde_json::to_vec(&base).unwrap();
    assert!(SoftwareIntegrationDescriptor::from_json(&bytes).is_ok());
    // JSON allows trailing whitespace: the same descriptor, padded to one byte over the bound
    bytes.resize(DESCRIPTOR_MAX + 1, b' ');
    assert_eq!(
        SoftwareIntegrationDescriptor::from_json(&bytes),
        Err(DescriptorError::TooLarge(DESCRIPTOR_MAX + 1))
    );
    bytes.truncate(DESCRIPTOR_MAX);
    assert!(
        SoftwareIntegrationDescriptor::from_json(&bytes).is_ok(),
        "exactly at the bound"
    );

    let mut doc = base.clone();
    doc["coverage"] = json!({ "note": "x".repeat(OPAQUE_MAX) });
    assert_eq!(
        verdict(&doc, InstallationCeiling::System),
        "invalid:coverage"
    );
    doc["coverage"] = json!({ "note": "x".repeat(OPAQUE_MAX - 20) });
    assert_eq!(verdict(&doc, InstallationCeiling::System), "ok");
}
