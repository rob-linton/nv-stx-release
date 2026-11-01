//! `benchmark.v1` definitions (`tests/benchmarks/<profile>/**/benchmark.toml`, schema ID
//! `nv-stx.evidence.benchmark.v1`, `schemas/evidence/benchmark.v1.schema.json`; SEAM-01 §3.20, CT-WS-45), validated by
//! `cargo xtask evidence validate`.
//!
//! A benchmark names the run plans it consists of. Each must exist, pass the runner's plan validation and carry the
//! benchmark's purpose and the same CT IDs or qualification references; a `multi-card` benchmark is refused over a
//! one-card topology (D24: fsp01 is one card), and a threshold is never `achieved` without a run record.

use crate::util::{Findings, read};
use nv_stx_testkit::evidence::{Purpose, purpose_errors};
use nv_stx_testkit::runner::{RunPlan, Target, validate_plan};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::path::Path;

/// Schema ID of a benchmark definition.
pub const BENCHMARK: &str = "nv-stx.evidence.benchmark.v1";

/// One threshold: `proposed` until set from the measured baseline (SEAM-01 §3.20 "Thresholds").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Threshold {
    /// Metric name (one of `metrics`).
    pub metric: String,
    /// Comparison, for example `<= 2.0`.
    pub bound: String,
    /// `proposed` or `achieved`.
    pub state: String,
    /// Repository path of the run record that achieved it (required for `achieved`).
    #[serde(default)]
    pub record: Option<String>,
}

/// `nv-stx.evidence.benchmark.v1`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Benchmark {
    /// Schema ID.
    pub schema: String,
    /// Benchmark ID.
    pub id: String,
    /// `ct` or `qualification` (SEAM-01 INV-WS-48).
    #[serde(default)]
    pub purpose: Purpose,
    /// CT IDs (purpose `ct`).
    #[serde(default)]
    pub ct_ids: Vec<String>,
    /// Qualification references (purpose `qualification`).
    #[serde(default)]
    pub qualifies: Vec<String>,
    /// Methodology profile (§3.20 names, or `m0-lab`).
    pub profile: String,
    /// Card SKUs (`bf3`, `bf4`), reported separately.
    pub cards: Vec<String>,
    /// Node count.
    pub nodes: u32,
    /// `real-card` or `multi-card`.
    pub level: String,
    /// Metric names (counting rules are SEAM-18's).
    pub metrics: Vec<String>,
    /// Thresholds.
    #[serde(default)]
    pub thresholds: Vec<Threshold>,
    /// Repository paths of the run plans the benchmark consists of.
    pub runs: Vec<String>,
}

/// A repository-relative path: not absolute, no `..` or empty component (a benchmark never reads outside the tree).
fn repo_relative(p: &str) -> bool {
    !p.is_empty() && !p.starts_with('/') && p.split('/').all(|c| !c.is_empty() && c != "..")
}

fn sorted(v: &[String]) -> BTreeSet<String> {
    v.iter().cloned().collect()
}

/// Checks a parsed benchmark against the repository at `root`; errors are prefixed with `at`.
pub fn check(root: &Path, at: &str, b: &Benchmark, f: &mut Findings) {
    let mut err = |m: String| f.err(format!("CT-WS-45: {at}: {m}"));
    if b.schema != BENCHMARK {
        err(format!("schema `{}` is not {BENCHMARK}", b.schema));
    }
    if b.id.trim().is_empty() {
        err("id is empty".into());
    }
    for e in purpose_errors(b.purpose, &b.ct_ids, &b.qualifies) {
        err(e);
    }
    if b.cards.is_empty() || b.cards.iter().any(|c| c != "bf3" && c != "bf4") {
        err("cards must list bf3 and/or bf4".into());
    }
    if b.nodes == 0 {
        err("nodes must be at least 1".into());
    }
    if b.level != "real-card" && b.level != "multi-card" {
        err(format!(
            "level `{}` is not real-card or multi-card",
            b.level
        ));
    }
    if b.metrics.is_empty() {
        err("metrics is empty".into());
    }
    for t in &b.thresholds {
        if !b.metrics.contains(&t.metric) {
            err(format!("threshold metric `{}` is not in metrics", t.metric));
        }
        match (t.state.as_str(), &t.record) {
            ("proposed", _) => {}
            ("achieved", Some(r)) if repo_relative(r) && root.join(r).is_file() => {}
            ("achieved", _) => err(format!(
                "threshold `{}` is achieved without an existing run record",
                t.metric
            )),
            (s, _) => err(format!("threshold state `{s}` is not proposed or achieved")),
        }
    }
    if b.runs.is_empty() {
        err("runs is empty".into());
    }
    for r in &b.runs {
        if !repo_relative(r) {
            err(format!("run plan {r} is not a repository-relative path"));
            continue;
        }
        let p = root.join(r);
        let text = match read(&p) {
            Ok(t) => t,
            Err(_) => {
                err(format!("run plan {r} does not exist"));
                continue;
            }
        };
        let plan: RunPlan = match serde_json::from_str(&text) {
            Ok(x) => x,
            Err(e) => {
                err(format!("run plan {r}: not a run plan: {e}"));
                continue;
            }
        };
        if let Err(es) = validate_plan(&plan, Target::OffCardDryRun) {
            err(format!("run plan {r}: {}", es.join("; ")));
        }
        if plan.purpose != b.purpose {
            err(format!(
                "run plan {r}: purpose differs from the benchmark's"
            ));
        }
        if sorted(&plan.ct_ids) != sorted(&b.ct_ids) {
            err(format!("run plan {r}: ct_ids differ from the benchmark's"));
        }
        if sorted(&plan.qualifies) != sorted(&b.qualifies) {
            err(format!(
                "run plan {r}: qualifies differ from the benchmark's"
            ));
        }
        let cards: BTreeSet<&str> = plan.topology.iter().map(|n| n.card.as_str()).collect();
        if b.level == "multi-card" && cards.len() < 2 {
            err(format!(
                "run plan {r}: a multi-card benchmark over a {}-card topology (D24: report NOT_AVAILABLE)",
                cards.len()
            ));
        }
    }
}

/// Parses and checks one `benchmark.toml`.
pub fn validate_file(root: &Path, at: &str, text: &str, f: &mut Findings) {
    let v: toml::Value = match toml::from_str(text) {
        Ok(v) => v,
        Err(e) => {
            f.err(format!("{at}: not TOML: {e}"));
            return;
        }
    };
    match v.get("schema").and_then(|s| s.as_str()) {
        None => f.err(format!("CT-WS-40: {at}: no `schema` ID; rejected")),
        Some(BENCHMARK) => match v.try_into::<Benchmark>() {
            Ok(b) => check(root, at, &b, f),
            Err(e) => f.err(format!("{at}: not a valid {BENCHMARK}: {e}")),
        },
        Some(other) => f.err(format!(
            "CT-WS-40: {at}: unknown schema `{other}`; rejected"
        )),
    }
}

/// Validates every `benchmark.toml` under `path` (run plans and other files there are not records).
pub fn run(root: &Path, path: &str) -> anyhow::Result<bool> {
    let mut f = Findings::default();
    let mut n = 0;
    for p in crate::util::walk(&root.join(path))
        .iter()
        .filter(|p| p.file_name().is_some_and(|x| x == "benchmark.toml"))
    {
        n += 1;
        validate_file(root, &crate::util::rel(root, p), &read(p)?, &mut f);
    }
    #[allow(clippy::print_stdout)]
    {
        println!("benchmark validate: {n} definition(s) under {path}");
    }
    if n == 0 {
        f.err(format!("CT-WS-45: no benchmark.toml under {path}"));
    }
    Ok(f.report("benchmark validate"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> &'static Path {
        Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../.."))
    }

    fn errs(text: &str) -> Findings {
        let mut f = Findings::default();
        validate_file(root(), "b", text, &mut f);
        f
    }

    const COMMITTED: &str = "tests/benchmarks/m0/cg-qual/benchmark.toml";

    fn committed() -> String {
        std::fs::read_to_string(root().join(COMMITTED)).unwrap()
    }

    #[test]
    fn ct_ws_45_committed_benchmark_is_valid() {
        let f = errs(&committed());
        assert!(f.ok(), "{f:?}");
    }

    #[test]
    fn ct_ws_45_benchmark_rules_deny() {
        let base = committed();
        let cases: [(&str, String); 8] = [
            (
                "repository-relative",
                base.replace(
                    "tests/benchmarks/m0/runs/cg-qual-r2-ssh-cut.json",
                    "../outside.json",
                ),
            ),
            (
                "does not exist",
                base.replace("cg-qual-r2-ssh-cut.json", "missing.json"),
            ),
            (
                "purpose",
                base.replace(
                    "purpose = \"qualification\"",
                    "purpose = \"ct\"\nct_ids = [\"CT-WS-15\"]",
                )
                .replace("qualifies = [\"WP-M0-03\", \"M0-F08\"]", "qualifies = []"),
            ),
            (
                "qualifies differ",
                base.replace("\"M0-F08\"]", "\"M0-F09\"]"),
            ),
            (
                "multi-card",
                base.replace("level = \"real-card\"", "level = \"multi-card\""),
            ),
            (
                "achieved without",
                base.replace("state = \"proposed\"", "state = \"achieved\""),
            ),
            (
                "unknown schema",
                base.replace("benchmark.v1", "benchmark.v9"),
            ),
            ("not a valid", format!("{base}\nsurprise = 1\n")),
        ];
        for (want, text) in cases {
            let f = errs(&text);
            assert!(f.has(want), "{want}: {f:?}");
        }
        assert!(errs("id = \"x\"").has("no `schema`"));
    }
}
