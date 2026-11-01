//! The committed WP-M0-10 crypto run plans (`tests/benchmarks/m0/crypto/runs/`, benchmark.v1 definitions
//! `tests/benchmarks/m0/crypto/{kms40,bench}/benchmark.toml`) are valid definitions, and each plan's expected output
//! lines are the lines its tool actually prints, checked both ways against the tool's source. A marker the tool cannot
//! print would turn a correct run into a ProductFailure; a check the plan misses would go unasserted.
//!
//! Off card only; this is not a card run and never evidence of one.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_testkit::guard::{OnThrottle, validate_definition};
use nv_stx_testkit::runner::{AssertionSpec, RunPlan, Target, validate_plan};
use std::collections::BTreeSet;
use std::path::PathBuf;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn read(rel: &str) -> String {
    std::fs::read_to_string(root().join(rel)).unwrap_or_else(|e| panic!("{rel}: {e}"))
}

fn plan(name: &str) -> RunPlan {
    serde_json::from_str(&read(&format!(
        "tests/benchmarks/m0/crypto/runs/{name}.plan.json"
    )))
    .unwrap()
}

fn markers(p: &RunPlan) -> BTreeSet<String> {
    p.assertions
        .iter()
        .filter_map(|a| match a {
            AssertionSpec::StdoutContains { text, .. } => Some(text.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn every_crypto_plan_is_a_valid_definition() {
    let dir = root().join("tests/benchmarks/m0/crypto/runs");
    let mut n = 0;
    for e in std::fs::read_dir(&dir).unwrap() {
        let path = e.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy().into_owned();
        assert!(
            name.ends_with(".plan.json"),
            "{name}: only <run_id>.plan.json here"
        );
        let p: RunPlan = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(format!("{}.plan.json", p.run_id), name);
        validate_plan(&p, Target::OffCardDryRun).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        // A definition carries no provenance; the window operator adds it, and the card target refuses it until then.
        assert!(
            p.provenance.is_none(),
            "{name}: provenance is added at the window"
        );
        let e = validate_plan(&p, Target::Card).unwrap_err();
        assert!(
            e.iter().any(|m| m.contains("needs build provenance")),
            "{name}: {e:?}"
        );
        let mut g = p.guard.clone();
        g.out_dir = format!("{}/out", p.scratch_dir);
        validate_definition(&g).unwrap_or_else(|e| panic!("{name}: guard: {e:?}"));
        assert!(
            !p.guard.uses_data_disk,
            "{name}: these runs write nothing on the data disk"
        );
        n += 1;
    }
    assert_eq!(n, 3, "the three crypto plans");
}

/// `crypto-probe kat` prints `kat <name> PASS` for each `("<name>", kat_…)` entry of `run_kats`, then
/// `kat-summary failed=<n>`.
#[test]
fn kat_plan_markers_are_the_crypto_probe_check_table() {
    let src = read("crates/nv-stx-identity/examples/crypto-probe.rs");
    let body = src
        .split("fn run_kats()")
        .nth(1)
        .and_then(|s| s.split("\n}\n").next())
        .expect("run_kats body");
    let table: BTreeSet<String> = body
        .lines()
        .filter_map(|l| {
            let l = l.trim();
            l.strip_prefix("(\"")
                .and_then(|r| r.split_once("\", kat_"))
                .map(|(n, _)| format!("kat {n} PASS"))
        })
        .collect();
    assert_eq!(
        table.len(),
        6,
        "crypto-probe has six known-answer checks: {table:?}"
    );
    assert!(body.contains("println!(\"kat {name} PASS\")"));
    assert!(body.contains("println!(\"kat-summary failed={failed}\")"));
    let mut want = table;
    want.insert("kat-summary failed=0".to_owned());
    assert_eq!(markers(&plan("m0-kms-ct40-crypto-probe-kat-1")), want);
}

/// The conformance test binary prints `test <fn> ... ok` for each `#[test] fn` and `test result: ok. <n> passed; 0
/// failed` (libtest).
#[test]
fn conformance_plan_markers_are_the_ct_kms_40_tests() {
    let src = read("crates/nv-stx-kms-core/tests/ct_kms_40_pq_conformance.rs");
    let lines: Vec<&str> = src.lines().collect();
    let tests: BTreeSet<String> = lines
        .windows(2)
        .filter(|w| w[0].trim() == "#[test]")
        .filter_map(|w| {
            w[1].trim()
                .strip_prefix("fn ")
                .and_then(|r| r.split_once('('))
                .map(|(n, _)| n.to_owned())
        })
        .collect();
    assert!(!tests.is_empty());
    let mut want: BTreeSet<String> = tests.iter().map(|t| format!("test {t} ... ok")).collect();
    want.insert(format!("test result: ok. {} passed; 0 failed", tests.len()));
    assert_eq!(markers(&plan("m0-kms-ct40-pq-conformance-1")), want);
}

/// crypto-bench prints a `"kind":"kat"` line with `"failed":[…]` first, then one `"case":"…"` line per case; the plan
/// asserts the kat line, an empty failure list and the **last** case, so a run that stopped early does not pass.
#[test]
fn bench_plan_markers_match_crypto_bench_output() {
    let src = read("crates/nv-stx-identity/examples/crypto-bench.rs");
    assert!(src.contains("{{\\\"kind\\\":\\\"kat\\\",\\\"checks\\\":{},\\\"failed\\\":[{}]"));
    let run_cases = src
        .split("fn run_cases(")
        .nth(1)
        .and_then(|s| s.split("\nfn ").next())
        .expect("run_cases body");
    let last_case = run_cases
        .match_indices("measure_with(o, \"")
        .chain(run_cases.match_indices("measure(o, \""))
        .max_by_key(|(i, _)| *i)
        .map(|(i, m)| {
            let rest = &run_cases[i + m.len()..];
            rest[..rest.find('"').unwrap()].to_owned()
        })
        .expect("a measured case");
    let want: BTreeSet<String> = [
        "\"kind\":\"kat\"".to_owned(),
        "\"failed\":[]".to_owned(),
        format!("\"case\":\"{last_case}\""),
    ]
    .into_iter()
    .collect();
    let p = plan("m0-crypto-bench-1");
    assert_eq!(markers(&p), want);
    // a measurement under throttle is NO DATA, never a number (D25 pull-back)
    assert_eq!(p.guard.on_throttle, OnThrottle::Stop);
}
