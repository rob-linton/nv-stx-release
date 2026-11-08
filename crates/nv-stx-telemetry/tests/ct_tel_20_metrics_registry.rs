//! CT-TEL-20 (SEAM-18 §10; §3.11; INV-TEL-47): every emitted metric name exists in `schemas/telemetry/metrics.v1.yaml`,
//! and the registry passes its lint (names, units and suffixes, instruments, histogram sets, label domains, scope
//! classes).
//!
//! Three independent sources, none derived from the registry: the §3.11 rules (the lint, written here from the seam
//! text), the seam document's own §3.12 catalogue and §3.27 list (every explicitly named metric must be registered),
//! and the product source tree (every `nvstx_<subsystem>_<name>` a crate, service, provider, plugin or tool emits, as
//! a tracing field or a string literal that is not a JSON key, must be registered; the `tests/` scenario kits are not
//! emitters and use `nvstx_storage_*` JSON field names of their own). The registry is JSON, a YAML 1.2 subset, so it is
//! read with a JSON parser.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::Value;

const REGISTRY: &str = include_str!("../../../schemas/telemetry/metrics.v1.yaml");
const SEAM18: &str = include_str!("../../../PLANS/architecture/seams/SEAM-18-telemetry-audit.md");

/// §3.11 subsystem tokens.
const SUBSYSTEMS: &[&str] = &[
    "s3",
    "lb",
    "storage",
    "rpc",
    "transport",
    "native",
    "io",
    "md",
    "pf",
    "lk",
    "topo",
    "net",
    "id",
    "auth",
    "kms",
    "ext",
    "plugin",
    "mgmt",
    "core",
    "tel",
    "rack",
    "adm",
    "backup",
    "billing",
    "platform",
    "console",
    "err",
];
/// §3.11 "Labels": the keys with registry-wide domains, and the scope classes each may appear in.
const REGISTRY_KEYS: &[(&str, &[&str])] = &[
    ("service", &["ns", "sys", "opq"]),
    ("node", &["sys"]),
    ("site", &["ns", "sys"]),
    ("rack", &["ns", "sys"]),
    ("op", &["ns", "sys", "opq"]),
    ("outcome", &["ns", "sys", "opq"]),
    ("class", &["ns", "sys"]),
    ("purpose", &["ns", "sys"]),
    ("transport", &["ns", "sys"]),
    ("basis", &["ns", "sys"]),
    ("hook", &["ns"]),
    ("binding", &["ns"]),
    ("bucket", &["ns"]),
];
/// INV-TEL-08 and §3.11 (MVP §16 L1087, L1097, L1129, L1137): never a label.
const FORBIDDEN_KEYS: &[&str] = &[
    "request_id",
    "transfer_id",
    "trace_id",
    "object_key",
    "key",
    "key_id",
    "chunk_id",
    "upload_id",
    "client_ip",
    "ip",
    "user",
    "principal",
    "tenant",
    "namespace",
    "le",
];
const UNITS: &[&str] = &["bytes_per_second", "seconds", "bytes", "ratio"];

/// The registry: `#` header comment lines (the SEAM-01 INV-WS-20 header), then a JSON body, a YAML 1.2 subset.
fn registry() -> Value {
    let body: String = REGISTRY
        .lines()
        .skip_while(|l| l.starts_with('#'))
        .collect::<Vec<_>>()
        .join("\n");
    assert!(REGISTRY.starts_with("# x-nv-stx-seam: SEAM-18\n"));
    serde_json::from_str(&body)
        .expect("below its header comments metrics.v1.yaml is JSON (a YAML 1.2 subset)")
}

fn subsystem(name: &str) -> Option<&str> {
    let rest = name.strip_prefix("nvstx_")?;
    let (sub, tail) = rest.split_once('_')?;
    (SUBSYSTEMS.contains(&sub) && !tail.is_empty()).then_some(sub)
}

fn ident_ok(s: &str) -> bool {
    let mut b = s.bytes();
    matches!(b.next(), Some(c) if c.is_ascii_lowercase())
        && b.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

/// The §3.11 lint over one row; returns every rule it breaks.
fn lint(r: &Value) -> Vec<String> {
    let mut e = Vec::new();
    let name = r["name"].as_str().unwrap_or("");
    let ty = r["type"].as_str().unwrap_or("");
    let unit = r["unit"].as_str().unwrap_or("");
    let scope: Vec<&str> = r["scope"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    if subsystem(name).is_none() || !ident_ok(name) || name.len() > 96 {
        e.push(
            "name: nvstx_<subsystem>_<name>, a registered subsystem, [a-z0-9_], at most 96 bytes"
                .into(),
        );
    }
    if !["counter", "gauge", "histogram", "info"].contains(&ty) {
        e.push(format!("type `{ty}`"));
    }
    let total = name.ends_with("_total");
    if (ty == "counter") != total {
        e.push("a counter, and only a counter, ends in _total".into());
    }
    let base = name.strip_suffix("_total").unwrap_or(name);
    let suffix_unit = UNITS
        .iter()
        .find(|u| base.ends_with(&format!("_{u}")))
        .copied()
        .unwrap_or("none");
    if suffix_unit != unit {
        e.push(format!(
            "unit `{unit}` but the name's suffix says `{suffix_unit}`"
        ));
    }
    if ["_milliseconds", "_ms", "_percent", "_pct"]
        .iter()
        .any(|s| base.ends_with(s))
    {
        e.push("no milliseconds or percentages in names".into());
    }
    if unit == "ratio" && ty != "gauge" {
        e.push("_ratio is for gauges only".into());
    }
    if ty == "info" && unit != "none" {
        e.push("an info metric has no unit".into());
    }
    match (ty, r.get("histogram_set").and_then(Value::as_str)) {
        ("histogram", Some(set)) => match registry()["histogram_sets"][set].as_str() {
            Some(set_unit) if set_unit == unit => {}
            Some(set_unit) => e.push(format!(
                "histogram set `{set}` is in {set_unit}, the metric in {unit}"
            )),
            None => e.push(format!("unknown histogram set `{set}`")),
        },
        ("histogram", None) => e.push("a histogram names its set".into()),
        (_, Some(_)) => e.push("only a histogram names a set".into()),
        _ => {}
    }
    if scope.is_empty() || scope.iter().any(|s| !["ns", "sys", "opq"].contains(s)) {
        e.push("scope: one or more of ns, sys, opq".into());
    }
    for (k, dom) in r["labels"].as_object().into_iter().flatten() {
        if !ident_ok(k) || FORBIDDEN_KEYS.contains(&k.as_str()) {
            e.push(format!("label key `{k}` is not allowed"));
            continue;
        }
        match REGISTRY_KEYS.iter().find(|(rk, _)| rk == k) {
            Some((_, allowed)) => {
                if dom != "registry" {
                    e.push(format!(
                        "`{k}` has a registry-wide domain: another domain needs another key"
                    ));
                }
                if let Some(s) = scope.iter().find(|s| !allowed.contains(s)) {
                    e.push(format!("`{k}` is not allowed in scope {s}"));
                }
            }
            None => match dom {
                Value::Array(vals) => {
                    let set: BTreeSet<&str> = vals.iter().filter_map(Value::as_str).collect();
                    let cap = if k == "op" { 64 } else { 32 };
                    if set.is_empty() || set.len() != vals.len() || set.len() > cap {
                        e.push(format!("`{k}`: 1..={cap} unique values"));
                    }
                    if set.iter().any(|v| v.is_empty() || v.len() > 64) {
                        e.push(format!("`{k}`: values are 1..=64 bytes"));
                    }
                }
                Value::String(s) if s.strip_prefix("interned:").is_some_and(|d| !d.is_empty()) => {}
                _ => e.push(format!("`{k}`: a closed enum or a bounded interned domain")),
            },
        }
    }
    for p in r["pending_labels"].as_array().into_iter().flatten() {
        if r["labels"].get(p.as_str().unwrap_or("")).is_some() {
            e.push(format!("`{p}` is both declared and pending"));
        }
    }
    if !r["owner_seam"].as_str().is_some_and(|s| {
        s.strip_prefix("SEAM-")
            .is_some_and(|n| n.len() == 2 && n.bytes().all(|c| c.is_ascii_digit()))
    }) {
        e.push("owner_seam is SEAM-NN".into());
    }
    if r["basis"].as_str().is_none_or(str::is_empty)
        || r["source"].as_str().is_none_or(str::is_empty)
    {
        e.push("source and basis are required".into());
    }
    e
}

#[test]
fn ct_tel_20_every_registry_row_passes_the_lint() {
    let reg = registry();
    assert_eq!(reg["schema"], "nv-stx.telemetry.metrics.v1");
    let rows = reg["metrics"].as_array().unwrap();
    assert!(rows.len() >= 100, "{} rows", rows.len());
    let mut seen = BTreeSet::new();
    let mut bad = BTreeMap::new();
    for r in rows {
        let name = r["name"].as_str().unwrap().to_owned();
        assert!(seen.insert(name.clone()), "{name} is declared twice");
        let e = lint(r);
        if !e.is_empty() {
            bad.insert(name, e);
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    let subs: Vec<&str> = reg["subsystems"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(Value::as_str)
        .collect();
    assert_eq!(subs, SUBSYSTEMS, "the file's subsystem list is §3.11's");
}

#[test]
fn ct_tel_20_the_lint_refuses_what_section_3_11_forbids() {
    let good = serde_json::json!({"name": "nvstx_io_x_bytes_total", "type": "counter", "unit": "bytes",
        "labels": {"op": "registry", "mode": ["a", "b"]}, "scope": ["ns"], "owner_seam": "SEAM-18",
        "source": "storage", "basis": "MVP §16 L1093"});
    assert_eq!(lint(&good), Vec::<String>::new());
    let cases: &[(&str, Value)] = &[
        (
            "unknown subsystem",
            serde_json::json!({"name": "nvstx_foo_x_total"}),
        ),
        (
            "counter without _total",
            serde_json::json!({"name": "nvstx_io_x_bytes", "type": "counter"}),
        ),
        (
            "gauge with _total",
            serde_json::json!({"name": "nvstx_io_x_bytes_total", "type": "gauge"}),
        ),
        ("unit mismatch", serde_json::json!({"unit": "seconds"})),
        (
            "milliseconds",
            serde_json::json!({"name": "nvstx_io_x_ms_total", "unit": "none"}),
        ),
        (
            "request id label",
            serde_json::json!({"labels": {"request_id": ["a"]}}),
        ),
        (
            "namespace label",
            serde_json::json!({"labels": {"namespace": "interned:ns"}}),
        ),
        (
            "registry key with own domain",
            serde_json::json!({"labels": {"op": ["encode", "decode"]}}),
        ),
        (
            "hook outside ns",
            serde_json::json!({"labels": {"hook": "registry"}, "scope": ["sys"]}),
        ),
        (
            "unbounded label",
            serde_json::json!({"labels": {"mode": "free"}}),
        ),
        (
            "33 values",
            serde_json::json!({"labels": {"mode": (0..33).map(|i| format!("v{i}")).collect::<Vec<_>>()}}),
        ),
        (
            "histogram without set",
            serde_json::json!({"type": "histogram", "name": "nvstx_io_x_bytes", "unit": "bytes"}),
        ),
        ("bad scope", serde_json::json!({"scope": ["global"]})),
    ];
    for (what, patch) in cases {
        let mut r = good.clone();
        for (k, v) in patch.as_object().unwrap() {
            r[k] = v.clone();
        }
        assert!(!lint(&r).is_empty(), "the lint must refuse: {what}");
    }
}

/// Every metric name the seam spells out in §3.12 (outside the wildcard families and the row whose types SEAM-03 §3.24
/// owns) and in §3.27.
fn seam_names() -> BTreeSet<String> {
    let cat = &SEAM18[SEAM18.find("### 3.12 Required metric catalogue").unwrap()..];
    let cat = &cat[..cat.find("### 3.13 ").unwrap()];
    let s327 = &SEAM18[SEAM18.find("### 3.27 Self-observability").unwrap()..];
    let s327 = &s327[..s327.find("### 3.28 ").unwrap()];
    let mut out = BTreeSet::new();
    for line in cat.lines().chain(s327.lines()) {
        if line.starts_with("| SEAM-03 §3.24 rows") {
            continue; // typed by SEAM-03 §3.24, contributed with SEAM-03's own rows
        }
        for (i, _) in line.match_indices("`nvstx_") {
            let name: String = line[i + 1..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !name.ends_with('_') && subsystem(&name).is_some() {
                out.insert(name);
            }
        }
    }
    out
}

fn registered() -> BTreeSet<String> {
    registry()["metrics"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn ct_tel_20_every_metric_the_seam_names_is_registered() {
    let names = seam_names();
    assert!(names.len() >= 100, "{} names", names.len());
    let reg = registered();
    let missing: Vec<_> = names.difference(&reg).collect();
    assert!(
        missing.is_empty(),
        "named in SEAM-18 §3.12/§3.27 but not registered: {missing:?}"
    );
}

fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    for e in rd.flatten() {
        let p = e.path();
        let n = e.file_name();
        if p.is_dir() && n != "target" && n != ".git" {
            rust_files(&p, out);
        } else if p.extension().is_some_and(|x| x == "rs") {
            out.push(p);
        }
    }
}

#[test]
fn ct_tel_20_every_metric_name_in_the_source_tree_is_registered() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let mut files = Vec::new();
    for d in ["crates", "services", "providers", "plugins", "tools"] {
        rust_files(&root.join(d), &mut files);
    }
    assert!(files.len() > 100, "the walk found the tree");
    let reg = registered();
    let this = Path::new(file!()).file_name().unwrap();
    let mut found = BTreeMap::<String, String>::new();
    for f in files.iter().filter(|f| f.file_name() != Some(this)) {
        let text = std::fs::read_to_string(f).unwrap_or_default();
        for (i, _) in text.match_indices("nvstx_") {
            if i > 0 && text.as_bytes()[i - 1].is_ascii_alphanumeric() {
                continue;
            }
            let name: String = text[i..]
                .chars()
                .take_while(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if subsystem(&name).is_none() || name.ends_with('_') {
                continue;
            }
            // an emission position: a tracing field `name = value` (not a `let` binding, not `==`), or a string
            // literal `"name"` that is not a JSON object key (`"name":`); prose and doc comments are not emissions
            let before = text[..i].trim_end();
            let after = text[i + name.len()..].trim_start();
            let quoted = before.ends_with('"') && after.starts_with('"');
            let field =
                after.starts_with('=') && !after.starts_with("==") && !before.ends_with("let");
            let json_key = quoted && after[1..].trim_start().starts_with(':');
            if (field || quoted) && !json_key {
                found.entry(name).or_insert_with(|| f.display().to_string());
            }
        }
    }
    // the bed loggers' drop counters are real emitters today (SEAM-18 §3.3, §3.13)
    assert!(
        found.contains_key("nvstx_tel_log_dropped_total"),
        "{found:?}"
    );
    let missing: BTreeMap<_, _> = found.iter().filter(|(n, _)| !reg.contains(*n)).collect();
    assert!(
        missing.is_empty(),
        "named in code but not registered: {missing:?}"
    );
}
