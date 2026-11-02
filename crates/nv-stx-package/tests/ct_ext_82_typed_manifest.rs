//! CT-EXT-82 (SEAM-16 0.9, golden-fixture, M0), the typed half: `ExtensionManifest::from_value` and
//! `Privileges::from_value` accept exactly what `schemas/records/ext-package-manifest.v1.schema.json` accepts.
//!
//! The oracle is independent of this crate: `schemas/records/fixtures/ext/package-manifest/mutations.v1.json` holds
//! boundary mutations of the valid fixtures whose verdicts were decided by the third-party `jsonschema` Draft 2020-12
//! validator, and `tools/fixture-ref/ext_manifest_ref.py check` re-decides every one. This test applies each patch
//! and requires the typed parser to agree. It also covers CT-EXT-03's typed half (unknown fields refused at every
//! object level) and V10's 0.9 cross-field rules (`check_consistency`), one negative per rule with the untouched
//! fixture as the paired positive.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::path::PathBuf;

use nv_stx_package::extension::HookCatalogue;
use nv_stx_package::extension::manifest::{
    ConsistencyProblem, DeclaredTextProblem, ExtensionManifest, HostingModeKind, Privileges,
    ShapeError,
};
use serde_json::{Value, json};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/records/fixtures/ext/package-manifest")
}

fn read(p: PathBuf) -> Value {
    serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap()
}

fn valid(name: &str) -> Value {
    read(dir().join("valid").join(format!("{name}.json")))
}

const VALID: [&str; 3] = [
    "bucket-plugin-full",
    "data-path-provider-static",
    "product-service-provider-process",
];

fn parse(target: &str, v: &Value) -> Result<(), ShapeError> {
    match target {
        "extension" => ExtensionManifest::from_value(v).map(|_| ()),
        "privileges" => Privileges::from_value(v).map(|_| ()),
        other => panic!("unknown target {other}"),
    }
}

/// RFC 6901 `pointer` with `op` `set` (replace or insert) or `remove`.
fn apply(doc: &Value, pointer: &str, op: &str, value: &Value) -> Value {
    let mut doc = doc.clone();
    if pointer.is_empty() {
        return value.clone();
    }
    let toks: Vec<String> = pointer[1..]
        .split('/')
        .map(|t| t.replace("~1", "/").replace("~0", "~"))
        .collect();
    let (last, parents) = toks.split_last().unwrap();
    let mut node = &mut doc;
    for t in parents {
        node = match node {
            Value::Array(a) => &mut a[t.parse::<usize>().unwrap()],
            Value::Object(o) => o.get_mut(t).unwrap(),
            _ => panic!("pointer {pointer} through a scalar"),
        };
    }
    match (node, op) {
        (Value::Array(a), "remove") => {
            a.remove(last.parse::<usize>().unwrap());
        }
        (Value::Array(a), _) => a[last.parse::<usize>().unwrap()] = value.clone(),
        (Value::Object(o), "remove") => {
            o.remove(last);
        }
        (Value::Object(o), _) => {
            o.insert(last.clone(), value.clone());
        }
        _ => panic!("pointer {pointer} into a scalar"),
    }
    doc
}

#[test]
fn ct_ext_82_valid_fixtures_parse_round_trip_and_project_their_privileges() {
    let cat = HookCatalogue::v1().unwrap();
    for name in VALID {
        let m = valid(name);
        let ext = ExtensionManifest::from_value(&m["extension"])
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        // serialising gives back the same value, so pack can build, check and write the struct
        assert_eq!(
            ext.to_value().unwrap(),
            m["extension"],
            "{name}: round trip"
        );
        let privileges = Privileges::from_value(&m["privileges"]).unwrap();
        assert_eq!(ext.privileges(), privileges, "{name}: V10 projection");
        ext.check_consistency(&cat)
            .unwrap_or_else(|e| panic!("{name}: V10 {e}"));
        ext.check_declared_text()
            .unwrap_or_else(|e| panic!("{name}: V12 {e}"));
    }
}

#[test]
fn ct_ext_82_invalid_fixtures_are_refused_where_the_schema_refuses_them() {
    let idir = dir().join("invalid");
    let mut n = 0;
    for entry in std::fs::read_dir(&idir).unwrap() {
        let p = entry.unwrap().path();
        let name = p.file_name().unwrap().to_string_lossy().into_owned();
        if !name.ends_with(".json") || name.ends_with(".expect.json") {
            continue;
        }
        let m = read(p.clone());
        let exp = read(idir.join(name.replace(".json", ".expect.json")));
        let target = exp["target"].as_str().unwrap();
        let err = parse(target, &m[target]).expect_err(&name);
        // a hand-checked refusal names the same instance and keyword as the schema validator
        if let ShapeError::Field { pointer, keyword } = &err {
            assert_eq!(pointer, exp["instance_path"].as_str().unwrap(), "{name}");
            assert_eq!(*keyword, exp["keyword"].as_str().unwrap(), "{name}");
        }
        // paired positive: the other target of the same file is valid
        let other = if target == "extension" {
            "privileges"
        } else {
            "extension"
        };
        parse(other, &m[other]).unwrap_or_else(|e| panic!("{name}: {other}: {e}"));
        n += 1;
    }
    // 20 since SEAM-16 0.11: native-dependency-missing-soname
    assert_eq!(n, 20, "harness: the invalid fixtures are present");
}

#[test]
fn ct_ext_82_the_typed_parser_agrees_with_jsonschema_on_every_mutation() {
    let corpus = read(dir().join("mutations.v1.json"));
    assert_eq!(corpus["schema"], "nv-stx.ext.manifest-mutations.v1");
    let entries = corpus["entries"].as_array().unwrap();
    let n_valid = entries.iter().filter(|e| e["valid"] == true).count();
    assert!(
        entries.len() >= 300 && n_valid > 0 && n_valid < entries.len(),
        "harness: NO DATA ({} entries, {n_valid} valid)",
        entries.len()
    );
    let bases: Vec<(&str, Value)> = VALID.iter().map(|n| (*n, valid(n))).collect();
    let mut disagreements = Vec::new();
    for e in entries {
        let base = e["base"].as_str().unwrap();
        let target = e["target"].as_str().unwrap();
        let doc = &bases.iter().find(|(n, _)| *n == base).unwrap().1[target];
        let inst = apply(
            doc,
            e["pointer"].as_str().unwrap(),
            e["op"].as_str().unwrap(),
            &e["value"],
        );
        let got = parse(target, &inst);
        if got.is_ok() != (e["valid"] == true) {
            disagreements.push(format!(
                "{base} {target} {} {} {} -> schema {}, typed {:?}",
                e["op"], e["pointer"], e["value"], e["valid"], got
            ));
        }
    }
    assert!(
        disagreements.is_empty(),
        "{} of {} entries disagree:\n{}",
        disagreements.len(),
        entries.len(),
        disagreements
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n")
    );
}

fn plugin() -> ExtensionManifest {
    ExtensionManifest::from_value(&valid("bucket-plugin-full")["extension"]).unwrap()
}

fn refused(m: &ExtensionManifest) -> ConsistencyProblem {
    m.check_consistency(&HookCatalogue::v1().unwrap())
        .expect_err("refused")
}

#[test]
fn ct_ext_82_v10_refuses_each_cross_field_inconsistency() {
    let cat = HookCatalogue::v1().unwrap();
    // paired positive
    assert!(plugin().check_consistency(&cat).is_ok());

    let mut m = plugin();
    m.product_service_kind = serde_json::from_value(json!("general")).unwrap();
    assert_eq!(refused(&m), ConsistencyProblem::ProductServiceKind);

    let mut m = plugin();
    m.worker_resources = None;
    assert_eq!(refused(&m), ConsistencyProblem::WorkerResources);

    let mut m = plugin();
    m.hosting.modes = vec![HostingModeKind::ProviderProcess];
    assert_eq!(
        refused(&m),
        ConsistencyProblem::HostingMode(HostingModeKind::ProviderProcess)
    );

    let mut m = plugin();
    m.hosting.service = serde_json::from_value(json!("storage")).unwrap();
    assert_eq!(refused(&m), ConsistencyProblem::HostingService);

    let mut m = plugin();
    m.processing_profiles.clear();
    assert_eq!(refused(&m), ConsistencyProblem::NoProcessingProfile);

    let mut m = plugin();
    m.provides = ExtensionManifest::from_value(&valid("data-path-provider-static")["extension"])
        .unwrap()
        .provides;
    assert_eq!(
        refused(&m),
        ConsistencyProblem::NotEmptyForClass("provides")
    );

    let mut m = plugin();
    let dup = m.hooks[0].clone();
    m.hooks.push(dup);
    assert_eq!(
        refused(&m),
        ConsistencyProblem::HookDeclaredTwice("put.admit".into())
    );

    // put.admit offers only sync
    let mut m = plugin();
    m.hooks[0].mode = serde_json::from_value(json!("async")).unwrap();
    assert_eq!(
        refused(&m),
        ConsistencyProblem::HookNotDeclarable("put.admit".into())
    );

    // a required best-effort declaration is refused (only optional observation may be lossy)
    let mut m = plugin();
    let i = m
        .hooks
        .iter()
        .position(|h| h.hook == "get.completed")
        .unwrap();
    m.hooks[i].required = true;
    assert_eq!(
        refused(&m),
        ConsistencyProblem::HookNotDeclarable("get.completed".into())
    );

    let mut m = plugin();
    m.hooks[0].bundle = "nowhere".into();
    assert_eq!(
        refused(&m),
        ConsistencyProblem::UnknownBundle("nowhere".into())
    );

    let mut m = plugin();
    let b = m.bundles[0].clone();
    m.bundles.push(b);
    assert_eq!(
        refused(&m),
        ConsistencyProblem::BundleDeclaredTwice("core".into())
    );

    let mut m = plugin();
    m.bundles[0].hooks.push("get.admit".into());
    assert_eq!(refused(&m), ConsistencyProblem::BundleHooks("core".into()));

    let mut m = plugin();
    m.failure_modes.pop();
    assert_eq!(
        refused(&m),
        ConsistencyProblem::FailureModes("get.completed".into())
    );

    // through V10 (§3.10.4 of SEAM-16): a required gate given skip-on-timeout is refused
    let mut m = plugin();
    m.failure_modes[0].on_timeout = serde_json::from_value(json!("skip-on-timeout")).unwrap();
    assert_eq!(
        refused(&m),
        ConsistencyProblem::FailurePolicyNotAllowed("put.admit".into())
    );

    // a data-path provider with hooks
    let mut d =
        ExtensionManifest::from_value(&valid("data-path-provider-static")["extension"]).unwrap();
    assert!(d.check_consistency(&cat).is_ok());
    d.hooks = plugin().hooks;
    assert_eq!(
        d.check_consistency(&cat).unwrap_err(),
        ConsistencyProblem::NotEmptyForClass("hooks")
    );
}

#[test]
fn ct_ext_82_v12_refuses_invisible_or_oversized_author_text() {
    let ok = plugin();
    assert!(ok.check_declared_text().is_ok());
    // a right-to-left override in a capability reason (Cf), and an over-long one
    for bad in ["read \u{202E}gnihtyna".to_owned(), "r".repeat(257)] {
        let mut m = plugin();
        m.capabilities[0].reason = bad;
        assert_eq!(
            m.check_declared_text(),
            Err(DeclaredTextProblem::CapabilityReason { index: 0 })
        );
    }
    // 256 bytes exactly is allowed
    let mut m = plugin();
    m.capabilities[0].reason = "r".repeat(256);
    assert!(m.check_declared_text().is_ok());
    // upgrade_guidance: LF allowed, CR and a zero-width space refused
    let mut m = plugin();
    m.upgrade_guidance = Some("line one\nline two".into());
    assert!(m.check_declared_text().is_ok());
    for bad in ["line\r", "zero\u{200B}width"] {
        m.upgrade_guidance = Some(bad.into());
        assert_eq!(
            m.check_declared_text(),
            Err(DeclaredTextProblem::UpgradeGuidance)
        );
    }
}

#[test]
fn ct_ext_82_null_is_refused_even_where_the_bare_schema_allows_any_value() {
    let mut v = valid("bucket-plugin-full")["extension"].clone();
    v["extensions"]["vendor.note"]["value"] = Value::Null;
    assert!(matches!(
        ExtensionManifest::from_value(&v),
        Err(ShapeError::Null { .. })
    ));
}
