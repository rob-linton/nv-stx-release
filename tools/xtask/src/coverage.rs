//! `cargo xtask coverage-check` — API-coverage drift check whose rules SEAM-17 owns (SEAM-17 §3.26 "Drift check";
//! SEAM-01 §3.21; CT-MGT-35).
//!
//! Statically checkable now: rule 1 (every OpenAPI operation is listed under a feature and every listed operation
//! exists), rule 2 (every operation an `nv-stxctl` command reaches, the `CLI_CALLS` rows between the
//! `coverage:cli-calls` markers of `tools/nv-stxctl/src/remote.rs`, is in the OpenAPI document and the route registry;
//! nv-stxctl's own test proves those rows against the requests the commands build), rule 3 (every row of the compiled
//! route registry, `schemas/openapi/route-registry.v1.json`, the source of `nv_stx_mgmt_api::ROUTES`, is the same
//! method, path and operationId in the management OpenAPI document, and that document has no operation the registry
//! lacks), rule 5 (a `qualified` feature has PASS evidence; Unsupported/NoData never satisfy it) and rule 6 (stale
//! aliases: one operationId on two paths, or two paths that normalize to the same template). Rule 2 has no console
//! call sites yet (the console calls no node route in-tree). Rules 4 and 7 need real-card capability runs and the
//! cluster authority (SEAM-17 work packages); they are reported as not applicable, never as passed.
//!
//! The manifest's layout is checked too ([`layout`]): one array element per line, keys sorted with the schema header
//! first, the order-free lists (`operations`, `tests`, `cli_commands`, `requirement_refs`) sorted, plus a final newline, and each `notes` is a list, so two PRs that each add a test or
//! a note to one feature merge line by line. `tools/openapi/coverage_manifest.py --write` writes that form, and its
//! `--resolve` merges a conflicted manifest in it.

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

/// The `(command, operation)` rows between the `coverage:cli-calls` markers of nv-stxctl's `remote.rs` text; `None`
/// without both markers.
pub fn cli_calls(source: &str) -> Option<Vec<(String, String)>> {
    let (_, rest) = source.split_once("// coverage:cli-calls:begin")?;
    let (block, _) = rest.split_once("// coverage:cli-calls:end")?;
    let row = Regex::new(r#"\(\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,?\s*\)"#).ok()?;
    Some(
        row.captures_iter(block)
            .filter_map(|c| Some((c.get(1)?.as_str().to_owned(), c.get(2)?.as_str().to_owned())))
            .collect(),
    )
}

/// The registry rows as `operation → "METHOD path"`.
fn registry_rows(registry: &Value) -> BTreeMap<String, String> {
    registry["routes"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|r| {
            Some((
                r["operation"].as_str()?.to_owned(),
                format!("{} {}", r["method"].as_str()?, r["path_template"].as_str()?),
            ))
        })
        .collect()
}

/// Rule 2: every CLI call's operation is in the OpenAPI documents and the route registry. No row at all fails: a
/// missing table is never a pass.
pub fn check_cli(openapis: &[Value], registry: &Value, calls: &[(String, String)]) -> Findings {
    let mut f = Findings::default();
    if calls.is_empty() {
        f.err("CT-MGT-35 rule 2: no nv-stxctl call rows (CLI_CALLS) to check");
    }
    let mut ops = BTreeSet::new();
    for d in openapis {
        ops.extend(operations(d).into_keys());
    }
    let rows = registry_rows(registry);
    for (cmd, op) in calls {
        if !ops.contains(op) {
            f.err(format!(
                "CT-MGT-35 rule 2: `nv-stxctl {cmd}` reaches {op}, which is not in the OpenAPI document"
            ));
        }
        if !rows.contains_key(op) {
            f.err(format!(
                "CT-MGT-35 rule 2: `nv-stxctl {cmd}` reaches {op}, which is not a route-registry row"
            ));
        }
    }
    f
}

/// The operations of the registry's off-network rows (`local_only` and `recovery`), as a document of their own
/// (`paths` → method → `operationId`). They are served only on `agent.mgmt.local` or `agent.recovery.local`, so the
/// network management document has none of them, yet the coverage manifest lists them (rule 1) like every other row.
pub fn local_only_document(registry: &Value) -> Value {
    let mut paths = serde_json::Map::new();
    for r in registry["routes"].as_array().into_iter().flatten() {
        if !crate::route_registry::OFF_NETWORK
            .iter()
            .any(|k| r["class"]["kind"].as_str() == Some(k))
        {
            continue;
        }
        let (Some(op), Some(m), Some(p)) = (
            r["operation"].as_str(),
            r["method"].as_str(),
            r["path_template"].as_str(),
        ) else {
            continue;
        };
        if let Some(item) = paths
            .entry(p.to_owned())
            .or_insert_with(|| Value::Object(serde_json::Map::new()))
            .as_object_mut()
        {
            item.insert(
                m.to_ascii_lowercase(),
                serde_json::json!({ "operationId": op }),
            );
        }
    }
    serde_json::json!({ "paths": paths })
}

/// Rule 3: the registry rows other than `local_only` and the management document's operations are the same set of
/// (operationId, method, path); a `local_only` row (served on `agent.mgmt.local` only) is absent from the document.
pub fn check_registry(management: &Value, registry: &Value) -> Findings {
    let mut f = Findings::default();
    let rows = registry_rows(registry);
    if rows.is_empty() {
        f.err("CT-MGT-35 rule 3: the route registry has no rows");
    }
    let local = operations(&local_only_document(registry));
    let ops = operations(management);
    for (op, at) in &rows {
        if local.contains_key(op) {
            if ops.contains_key(op) {
                f.err(format!(
                    "CT-MGT-35 rule 3: LocalOnly row {op} ({at}) is in the network OpenAPI document"
                ));
            }
            continue;
        }
        if !ops.get(op).is_some_and(|ps| ps.contains(at)) {
            f.err(format!(
                "CT-MGT-35 rule 3: registry row {op} ({at}) is absent from the OpenAPI document"
            ));
        }
    }
    for (op, paths) in &ops {
        for p in paths {
            if rows.get(op) != Some(p) {
                f.err(format!(
                    "CT-MGT-35 rule 3: OpenAPI operation {op} ({p}) is not a route-registry row"
                ));
            }
        }
    }
    f
}

/// The manifest's line layout: `text` must be [`pretty`] of its value plus a newline, and every feature's
/// `notes` a list of strings, so additions to one feature merge line by line.
pub fn layout(text: &str) -> Findings {
    let mut f = Findings::default();
    let value: Value = match serde_json::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            f.err(format!("coverage manifest layout: not JSON: {e}"));
            return f;
        }
    };
    for feature in value["features"].as_array().into_iter().flatten() {
        if feature.get("notes").is_some_and(|n| !n.is_array()) {
            f.err(format!(
                "coverage manifest layout: feature {} has a notes string; notes is a list of sentences (run tools/openapi/coverage_manifest.py --write)",
                feature["feature_id"]
            ));
        }
    }
    let mut want = String::new();
    match pretty(&value, 0, true, &mut want) {
        Ok(()) if text.strip_suffix('\n') == Some(want.as_str()) => {}
        Ok(()) => f.err(
            "coverage manifest layout: not one array element per line with sorted keys, header first (run tools/openapi/coverage_manifest.py --write)",
        ),
        Err(e) => f.err(format!("coverage manifest layout: {e}")),
    }
    f
}

/// The schema header keys, first at the top level so check-schemas' 15-line header window sees them (SEAM-01 §3.18).
const HEADER: [&str; 2] = ["x-nv-stx-seam", "x-nv-stx-seam-version"];

/// A feature's order-free string lists, rendered sorted.
const SORTED_LISTS: [&str; 4] = ["cli_commands", "operations", "requirement_refs", "tests"];

/// The canonical rendering of `v` at `depth`: two-space indent, one array element or object member per line, keys
/// sorted (the top level's [`HEADER`] keys first), the [`SORTED_LISTS`] sorted, scalars as serde_json writes them;
/// `{}` and `[]` when empty.
fn pretty(v: &Value, depth: usize, top: bool, out: &mut String) -> serde_json::Result<()> {
    let pad = |out: &mut String, d: usize| out.extend(std::iter::repeat_n(' ', d * 2));
    match v {
        Value::Object(m) if !m.is_empty() => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            if top {
                keys.sort_by_key(|k| HEADER.iter().position(|h| h == k).unwrap_or(HEADER.len()));
            }
            out.push_str("{\n");
            for (i, k) in keys.iter().enumerate() {
                pad(out, depth + 1);
                out.push_str(&serde_json::to_string(k)?);
                out.push_str(": ");
                let member = &m[k.as_str()];
                match member.as_array() {
                    // the order-free lists, sorted so two additions land apart instead of both after the last line
                    Some(a)
                        if SORTED_LISTS.contains(&k.as_str()) && a.iter().all(Value::is_string) =>
                    {
                        let mut sorted = a.clone();
                        sorted.sort_by(|x, y| x.as_str().cmp(&y.as_str()));
                        pretty(&Value::Array(sorted), depth + 1, false, out)?;
                    }
                    _ => pretty(member, depth + 1, false, out)?,
                }
                out.push_str(if i + 1 < keys.len() { ",\n" } else { "\n" });
            }
            pad(out, depth);
            out.push('}');
        }
        Value::Array(a) if !a.is_empty() => {
            out.push_str("[\n");
            for (i, e) in a.iter().enumerate() {
                pad(out, depth + 1);
                pretty(e, depth + 1, false, out)?;
                out.push_str(if i + 1 < a.len() { ",\n" } else { "\n" });
            }
            pad(out, depth);
            out.push(']');
        }
        _ => out.push_str(&serde_json::to_string(v)?),
    }
    Ok(())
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
    let manifest_text = read(&manifest_path)?;
    f.extend(layout(&manifest_text));
    let manifest: Value = serde_json::from_str(&manifest_text)?;
    let registry: Value = serde_json::from_str(&read(&dir.join("route-registry.v1.json"))?)
        .context("route registry")?;
    // rule 1 also covers the LocalOnly rows, which no network document carries
    let mut documented = openapis.clone();
    documented.push(local_only_document(&registry));
    let f2 = check(&documented, &manifest);
    f.extend(f2);
    let management: Value =
        serde_json::from_str(&read(&dir.join("nv-stx-management.v1.openapi.json"))?)
            .context("management OpenAPI document")?;
    let remote = root.join("tools/nv-stxctl/src/remote.rs");
    match cli_calls(&read(&remote)?) {
        Some(calls) => {
            println!(
                "coverage-check: rule 2 over {} nv-stxctl call row(s)",
                calls.len()
            );
            f.extend(check_cli(&openapis, &registry, &calls));
        }
        None => f.err(format!(
            "CT-MGT-35 rule 2: {} has no coverage:cli-calls markers",
            remote.display()
        )),
    }
    f.extend(check_registry(&management, &registry));
    println!(
        "coverage-check: rules 4, 7 not applicable yet (no real-card capability run, no cluster authority); rule 2 has no console call sites yet"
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

    fn registry() -> Value {
        json!({"routes": [{"operation": "discovery.capabilities.get", "method": "GET", "path_template": "/v1/capabilities"}]})
    }

    #[test]
    fn rule2_cli_calls_reach_documented_operations() {
        let src = "x\n// coverage:cli-calls:begin\nconst C: &[(&str, &str)] = &[\n    (\"capabilities show\", \"discovery.capabilities.get\"),\n];\n// coverage:cli-calls:end\n";
        let calls = cli_calls(src).unwrap();
        assert_eq!(
            calls,
            vec![(
                "capabilities show".to_owned(),
                "discovery.capabilities.get".to_owned()
            )]
        );
        assert!(check_cli(&[api()], &registry(), &calls).ok());
        // doctored: a command reaching an operation neither the document nor the registry has
        let stray = vec![("api get /v1/x".to_owned(), "x.get".to_owned())];
        let f = check_cli(&[api()], &registry(), &stray);
        assert!(
            f.has("rule 2")
                && f.has("not in the OpenAPI document")
                && f.has("not a route-registry row")
        );
        // no table, or an empty one, is never a pass
        assert_eq!(cli_calls("no markers"), None);
        assert!(check_cli(&[api()], &registry(), &[]).has("rule 2"));
    }

    #[test]
    fn rule3_registry_and_document_agree() {
        assert!(check_registry(&api(), &registry()).ok());
        // doctored: a registry row the document lacks, and a document operation the registry lacks
        let more = json!({"routes": [{"operation": "discovery.capabilities.get", "method": "GET", "path_template": "/v1/capabilities"},
            {"operation": "operations.list", "method": "GET", "path_template": "/v1/operations"}]});
        assert!(check_registry(&api(), &more).has("is absent from the OpenAPI document"));
        let doc = json!({"paths": {"/v1/capabilities": {"get": {"operationId": "discovery.capabilities.get"}},
            "/v1/extra": {"get": {"operationId": "extra.get"}}}});
        assert!(check_registry(&doc, &registry()).has("is not a route-registry row"));
        // the same operation on another method is a mismatch both ways
        let moved = json!({"paths": {"/v1/capabilities": {"post": {"operationId": "discovery.capabilities.get"}}}});
        let f = check_registry(&moved, &registry());
        assert!(f.has("absent") && f.has("not a route-registry row"));
    }

    /// A LocalOnly row is absent from the network document (present there is a finding), its operation is known to
    /// rule 1 through [`local_only_document`], and a builtin row is still required in the document.
    #[test]
    fn rule3_a_local_only_row_is_absent_from_the_network_document() {
        let reg = json!({"routes": [
            {"operation": "discovery.capabilities.get", "method": "GET", "path_template": "/v1/capabilities",
             "class": {"kind": "builtin"}},
            {"operation": "local.node.claim", "method": "POST", "path_template": "/local/v1/node/claim",
             "class": {"kind": "local_only"}}]});
        assert!(check_registry(&api(), &reg).ok());
        let with_local = json!({"paths": {
            "/v1/capabilities": {"get": {"operationId": "discovery.capabilities.get"}},
            "/local/v1/node/claim": {"post": {"operationId": "local.node.claim"}}}});
        assert!(check_registry(&with_local, &reg).has("is in the network OpenAPI document"));
        assert!(
            check_registry(&json!({"paths": {}}), &reg).has("is absent from the OpenAPI document")
        );
        let local = local_only_document(&reg);
        assert_eq!(
            local,
            json!({"paths": {"/local/v1/node/claim": {"post": {"operationId": "local.node.claim"}}}})
        );
        let m = json!({"features": [{"feature_id": "F", "operations": ["discovery.capabilities.get", "local.node.claim"]}]});
        assert!(check(&[api()], &m).has("local.node.claim"));
        assert!(check(&[api(), local.clone()], &m).ok());
        // deny: a LocalOnly row with no coverage row is still a rule 1 finding
        let uncovered = json!({"features": [{"feature_id": "F", "operations": ["discovery.capabilities.get"]}]});
        assert!(
            check(&[api(), local], &uncovered)
                .has("operation local.node.claim is not listed under any feature")
        );
    }

    #[test]
    fn rules_2_and_3_pass_on_the_tree() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let load =
            |p: &str| -> Value { serde_json::from_str(&read(&root.join(p)).unwrap()).unwrap() };
        let doc = load("schemas/openapi/nv-stx-management.v1.openapi.json");
        let reg = load("schemas/openapi/route-registry.v1.json");
        let calls = cli_calls(&read(&root.join("tools/nv-stxctl/src/remote.rs")).unwrap()).unwrap();
        assert!(calls.len() >= 10, "{calls:?}");
        assert!(check_cli(std::slice::from_ref(&doc), &reg, &calls).ok());
        assert!(check_registry(&doc, &reg).ok());
    }

    /// The manifest on the tree is in the line layout; an inline array, unsorted keys, a missing final newline and a
    /// notes string are each refused.
    #[test]
    fn the_manifest_layout_is_one_element_per_line() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let text = read(&root.join("schemas/openapi/coverage-manifest.json")).unwrap();
        assert!(layout(&text).ok(), "{:?}", layout(&text).errors);
        let good = "{\n  \"features\": [\n    {\n      \"feature_id\": \"F\",\n      \"notes\": [\n        \"a.\",\n        \"b.\"\n      ],\n      \"tests\": [\n        \"t1\",\n        \"t2\"\n      ]\n    }\n  ]\n}\n";
        assert!(layout(good).ok(), "{:?}", layout(good).errors);
        let inline = good.replace(
            "[\n        \"t1\",\n        \"t2\"\n      ]",
            "[\"t1\", \"t2\"]",
        );
        assert!(layout(&inline).has("one array element per line"));
        let unsorted_tests = good.replace("\"t1\",\n        \"t2\"", "\"t2\",\n        \"t1\"");
        assert!(layout(&unsorted_tests).has("one array element per line"));
        let unsorted = "{\n  \"x\": 1,\n  \"features\": []\n}\n";
        assert!(layout(unsorted).has("sorted keys"));
        let header_last = "{\n  \"features\": [],\n  \"x-nv-stx-seam\": \"SEAM-17\"\n}\n";
        assert!(layout(header_last).has("header first"));
        let header_first = "{\n  \"x-nv-stx-seam\": \"SEAM-17\",\n  \"features\": []\n}\n";
        assert!(
            layout(header_first).ok(),
            "{:?}",
            layout(header_first).errors
        );
        assert!(layout(good.trim_end()).has("one array element per line"));
        let notes = good.replace("[\n        \"a.\",\n        \"b.\"\n      ]", "\"a. b.\"");
        assert!(layout(&notes).has("notes string"));
    }

    #[test]
    fn rule6_stale_alias() {
        let a = json!({"paths": {"/v1/x/{id}": {"get": {"operationId": "x.get"}}, "/v1/x/{name}": {"get": {"operationId": "x.get2"}}}});
        let m = json!({"features": [{"feature_id": "F", "operations": ["x.get", "x.get2"]}]});
        assert!(check(&[a], &m).has("rule 6"));
    }
}
