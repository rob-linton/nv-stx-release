//! CT-EXT-82 (SEAM-16 0.9, golden-fixture, M0), the Rust half: every valid package-manifest fixture under
//! `schemas/records/fixtures/ext/package-manifest/valid/` also passes this crate's existing V10 class consistency and
//! V12 error declarations, and its hooks and failure modes agree with the typed hook catalogue. Schema validation of
//! all fixtures (valid and invalid) is the independent half, in `tools/fixture-ref/ext_manifest_ref.py check`; the
//! typed `ExtensionManifest` against the same fixtures and the mutation corpus is `ct_ext_82_typed_manifest.rs`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::PathBuf;

use nv_stx_package::extension::{
    FailurePolicy, HookCatalogue, HookMode, check_class_consistency, check_error_declarations,
};
use nv_stx_package::manifest::{ArtifactKind, ExecutionClass};
use serde_json::{Map, Value};

fn fixtures(sub: &str) -> Vec<(String, Value)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/fixtures/ext/package-manifest")
        .join(sub);
    let mut out: Vec<(String, Value)> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| {
            p.extension().is_some_and(|x| x == "json")
                && !p.to_string_lossy().ends_with(".expect.json")
        })
        .map(|p| {
            let v = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
            (p.file_name().unwrap().to_string_lossy().into_owned(), v)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn obj(v: &Value) -> &Map<String, Value> {
    v.as_object().unwrap()
}

#[test]
fn ct_ext_82_valid_fixtures_pass_the_existing_v10_and_v12_checks() {
    let valid = fixtures("valid");
    assert_eq!(
        valid.len(),
        3,
        "harness: the three valid fixtures are present"
    );
    for (name, m) in &valid {
        let kind: ArtifactKind = serde_json::from_value(m["artifact_kind"].clone()).unwrap();
        let exec: ExecutionClass = serde_json::from_value(m["execution_class"].clone()).unwrap();
        check_class_consistency(
            kind,
            exec,
            obj(&m["privileges"]),
            Some(obj(&m["extension"])),
        )
        .unwrap_or_else(|e| panic!("{name}: V10 {e:?}"));
        check_error_declarations(obj(&m["extension"]))
            .unwrap_or_else(|e| panic!("{name}: V12 {e:?}"));
    }
}

#[test]
fn ct_ext_82_valid_fixture_hooks_and_failure_modes_agree_with_the_catalogue() {
    let c = HookCatalogue::v1().unwrap();
    let mut declared = 0;
    for (name, m) in fixtures("valid") {
        let ext = &m["extension"];
        let hooks = ext["hooks"].as_array().unwrap();
        let modes = ext["failure_modes"].as_array().unwrap();
        assert_eq!(
            hooks.len(),
            modes.len(),
            "{name}: one failure_modes entry per hook"
        );
        for h in hooks {
            let hook = h["hook"].as_str().unwrap();
            let mode: HookMode = serde_json::from_value(h["mode"].clone()).unwrap();
            let required = h["required"].as_bool().unwrap();
            let set = c.policies(hook, mode, required).unwrap_or_else(|| {
                panic!("{name}: {hook} {mode:?} required={required} not declarable")
            });
            let fm = modes.iter().find(|f| f["hook"] == h["hook"]).unwrap();
            for k in ["on_timeout", "on_error", "on_crash"] {
                let p: FailurePolicy = serde_json::from_value(fm[k].clone()).unwrap();
                assert!(set.allowed.contains(&p), "{name}: {hook} {k} {p:?}");
            }
            declared += 1;
        }
    }
    assert!(
        declared >= 4,
        "harness: the bucket-plugin fixture declares hooks"
    );
}

#[test]
fn ct_ext_82_a_fail_open_failure_mode_is_outside_the_catalogue_policies() {
    // the negative half the fixtures above cannot show: put.admit required with skip-on-timeout is not allowed
    let c = HookCatalogue::v1().unwrap();
    let set = c.policies("put.admit", HookMode::Sync, true).unwrap();
    assert!(!set.allowed.contains(&FailurePolicy::SkipOnTimeout));
    assert!(set.allowed.contains(&FailurePolicy::Deny));
}
