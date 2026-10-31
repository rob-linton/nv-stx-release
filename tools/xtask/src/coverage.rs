//! `cargo xtask coverage-check` — API-coverage drift check whose rules SEAM-17 owns (SEAM-17 §3.26 "Drift check";
//! SEAM-01 §3.21; CT-MGT-35).
//!
//! Statically checkable now: rule 1 (every OpenAPI operation is listed under a feature and every listed operation
//! exists), rule 5 (a `qualified` feature has PASS evidence; Unsupported/NoData never satisfy it) and rule 6 (stale
//! aliases: one operationId on two paths, or two paths that normalize to the same template). Rules 2-4 and 7 need the
//! compiled route registry, CLI/console call sites and real-card capability runs (SEAM-17 work packages); they are
//! reported as not applicable, never as passed.

use crate::util::{Findings, read};
use anyhow::{Context, Result};
use regex::Regex;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Operations of one OpenAPI document: operationId → paths.
pub fn operations(openapi: &Value) -> BTreeMap<String, Vec<String>> {
    let mut ops: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (path, item) in openapi["paths"].as_object().into_iter().flatten() {
        for m in ["get", "put", "post", "delete", "patch", "head", "options"] {
            if let Some(id) = item.get(m).and_then(|o| o["operationId"].as_str()) {
                ops.entry(id.to_owned())
                    .or_default()
                    .push(format!("{} {path}", m.to_uppercase()));
            }
        }
    }
    ops
}

/// Runs rules 1, 5 and 6 over parsed documents.
pub fn check(openapis: &[Value], manifest: &Value) -> Findings {
    let mut f = Findings::default();
    let mut ops: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for d in openapis {
        for (k, v) in operations(d) {
            ops.entry(k).or_default().extend(v);
        }
    }
    let mut listed = BTreeSet::new();
    for feat in manifest["features"].as_array().into_iter().flatten() {
        let fid = feat["feature_id"].as_str().unwrap_or("?");
        for op in feat["operations"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
        {
            listed.insert(op.to_owned());
            if !ops.contains_key(op) {
                f.err(format!(
                    "CT-MGT-35 rule 1: {fid} lists {op}, which is not in the OpenAPI document"
                ));
            }
        }
        if feat["state"].as_str() == Some("qualified") {
            let ev: Vec<&Value> = feat["evidence"].as_array().into_iter().flatten().collect();
            let tests = feat["tests"].as_array().map_or(0, Vec::len);
            if ev.is_empty()
                || tests == 0
                || ev.iter().any(|e| e["outcome"].as_str() != Some("PASS"))
            {
                f.err(format!(
                    "CT-MGT-35 rule 5: {fid} is qualified without PASS evidence for its tests"
                ));
            }
        }
    }
    for (op, paths) in &ops {
        if !listed.contains(op) {
            f.err(format!(
                "CT-MGT-35 rule 1: operation {op} is not listed under any feature"
            ));
        }
        if paths.len() > 1 {
            f.err(format!("CT-MGT-35 rule 6: operation {op} is served by several paths {paths:?} (stale alias)"));
        }
    }
    let Ok(param) = Regex::new(r"\{[^}]*\}") else {
        return f;
    };
    let mut seen: BTreeMap<String, String> = BTreeMap::new();
    for paths in ops.values() {
        for p in paths {
            let norm = param.replace_all(p, "{}").into_owned();
            if let Some(prev) = seen.insert(norm, p.clone())
                && prev != *p
            {
                f.err(format!(
                    "CT-MGT-35 rule 6: {prev} and {p} serve the same resource (stale alias)"
                ));
            }
        }
    }
    f
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path) -> Result<bool> {
    let dir = root.join("schemas/openapi");
    let manifest_path = dir.join("coverage-manifest.json");
    let docs: Vec<std::path::PathBuf> = std::fs::read_dir(&dir)
        .map(|rd| {
            rd.flatten()
                .map(|e| e.path())
                .filter(|p| p.to_string_lossy().ends_with(".openapi.json"))
                .collect()
        })
        .unwrap_or_default();
    if docs.is_empty() && !manifest_path.exists() {
        println!(
            "coverage-check: no OpenAPI document and no coverage manifest yet (SEAM-17 artifacts); nothing to compare"
        );
        println!("coverage-check: pass (0 operations)");
        return Ok(true);
    }
    let mut f = Findings::default();
    if docs.is_empty() || !manifest_path.exists() {
        f.err("CT-MGT-35: an OpenAPI document and schemas/openapi/coverage-manifest.json must exist together");
        return Ok(f.report("coverage-check"));
    }
    let openapis = docs
        .iter()
        .map(|p| serde_json::from_str(&read(p)?).with_context(|| p.display().to_string()))
        .collect::<Result<Vec<Value>>>()?;
    let manifest: Value = serde_json::from_str(&read(&manifest_path)?)?;
    let f2 = check(&openapis, &manifest);
    f.extend(f2);
    println!(
        "coverage-check: rules 2, 3, 4, 7 not applicable yet (no compiled route registry, CLI or real-card run)"
    );
    Ok(f.report("coverage-check"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn api() -> Value {
        json!({"paths": {"/v1/capabilities": {"get": {"operationId": "discovery.capabilities.get"}}}})
    }

    #[test]
    fn rule1_unmapped_and_missing_operations() {
        let m = json!({"features": [{"feature_id": "API-B24", "operations": ["discovery.capabilities.get"], "state": "planned"}]});
        assert!(check(&[api()], &m).ok());
        let unmapped = json!({"features": []});
        assert!(check(&[api()], &unmapped).has("not listed under any feature"));
        let missing = json!({"features": [{"feature_id": "X", "operations": ["discovery.capabilities.get", "nope"]}]});
        assert!(check(&[api()], &missing).has("nope"));
    }

    #[test]
    fn rule5_qualified_needs_pass() {
        let m = |outcome: &str| {
            json!({"features": [{"feature_id": "F", "operations": ["discovery.capabilities.get"], "state": "qualified",
                "tests": ["CT-MGT-01"], "evidence": [{"run_record": "r", "outcome": outcome}]}]})
        };
        assert!(check(&[api()], &m("PASS")).ok());
        assert!(check(&[api()], &m("NoData")).has("rule 5"));
    }

    #[test]
    fn rule6_stale_alias() {
        let a = json!({"paths": {"/v1/x/{id}": {"get": {"operationId": "x.get"}}, "/v1/x/{name}": {"get": {"operationId": "x.get2"}}}});
        let m = json!({"features": [{"feature_id": "F", "operations": ["x.get", "x.get2"]}]});
        assert!(check(&[a], &m).has("rule 6"));
    }
}
