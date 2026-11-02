//! `cargo xtask evidence validate <path>` (SEAM-01 §3.20, §5; INV-WS-27; CT-WS-16, CT-WS-40) and the build-record
//! type `xtask dist` writes (SEAM-01 §3.16, `schemas/workspace/build-record.v1.schema.json`).
//!
//! Every record is dispatched on its in-band `schema` ID; a missing or unknown ID is rejected and never read as
//! another major. Run records (`nv-stx.evidence.run.v1`) are validated by `nv-stx-testkit::evidence` (SEAM-01
//! §3.20 classification rules, WP-M0-03 task 1).

use crate::util::{Findings, read, rel, walk};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::path::Path;

/// The build record and its field checks live in `nv-stx-testkit::build_record` since SEAM-01 0.6 (the runner binds
/// run-plan artifacts to them, INV-WS-49); re-exported here for `dist` and `dist-compare`.
pub use nv_stx_testkit::build_record::{
    ArtifactKind, BUILD_RECORD, Binary, BuildRecord, Builder, Debug, Digest, Source, Toolchain,
    build_record_errors,
};
/// Schema ID of the verification manifest.
pub const VERIFICATION_MANIFEST: &str = "nv-stx.evidence.verification-manifest.v1";
/// The evidence-bundle manifest and its linter (SEAM-01 0.20 §3.20, CT-WS-57) live in `nv-stx-testkit::evidence`.
pub use nv_stx_testkit::evidence::{BUNDLE, validate_bundle};
/// Schema ID of a run record (validator in `nv-stx-testkit::evidence`).
pub const RUN_RECORD: &str = nv_stx_testkit::evidence::RUN_RECORD;

/// One consumer of a changed symbol.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Consumer {
    /// Symbol.
    pub symbol: String,
    /// Command that found the consumers.
    pub command: String,
    /// Files.
    pub files: Vec<String>,
}

/// One consumer rerun.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsumerRun {
    /// Test or command.
    pub test: String,
    /// Run identifier (log path or run record).
    pub run_id: String,
    /// One of the five outcomes.
    pub outcome: String,
}

/// Pre/post harness health.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HarnessHealth {
    /// Before the runs.
    pub pre: String,
    /// After the runs.
    pub post: String,
}

/// One falsification step.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Falsification {
    /// Assertion or check falsified.
    pub assertion: String,
    /// BrokenDouble | DeliberateOmission | KnownInvalid.
    pub method: String,
    /// The check detected the seeded fault.
    pub detected: bool,
}

/// `nv-stx.evidence.verification-manifest.v1` (SEAM-01 §3.20).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationManifest {
    /// Schema ID.
    pub schema: String,
    /// Commit or PR.
    pub change_id: String,
    /// Seams touched.
    pub seams_touched: Vec<String>,
    /// Modified files.
    pub modified_files: Vec<String>,
    /// New tests.
    pub new_tests: Vec<String>,
    /// Existing consumers found.
    pub existing_consumers: Vec<Consumer>,
    /// Consumer reruns.
    pub consumer_runs: Vec<ConsumerRun>,
    /// Harness health around the runs.
    pub harness_health: HarnessHealth,
    /// Falsification steps.
    pub falsification: Vec<Falsification>,
}

const OUTCOMES: &[&str] = &[
    "Pass",
    "ProductFailure",
    "HarnessFailure",
    "Unsupported",
    "NoData",
];
const HEALTH: &[&str] = &["Healthy", "Unhealthy", "Unreachable"];

/// Semantic checks on a parsed build record (`nv-stx-testkit::build_record::build_record_errors`).
pub fn check_build_record(r: &BuildRecord, f: &mut Findings, at: &str) {
    for e in build_record_errors(r) {
        f.err(format!("{at}: {e}"));
    }
}

/// Validates one JSON record by its schema ID.
pub fn validate_value(at: &str, v: &serde_json::Value, f: &mut Findings) {
    match v.get("schema").and_then(|s| s.as_str()) {
        None => f.err(format!("CT-WS-40: {at}: no `schema` ID; rejected")),
        Some(BUILD_RECORD) => match serde_json::from_value::<BuildRecord>(v.clone()) {
            Ok(r) => check_build_record(&r, f, at),
            Err(e) => f.err(format!("{at}: not a valid {BUILD_RECORD}: {e}")),
        },
        Some(VERIFICATION_MANIFEST) => {
            match serde_json::from_value::<VerificationManifest>(v.clone()) {
                Ok(m) => {
                    for r in &m.consumer_runs {
                        if !OUTCOMES.contains(&r.outcome.as_str()) {
                            f.err(format!(
                                "{at}: consumer run {} outcome {} is not one of {OUTCOMES:?}",
                                r.test, r.outcome
                            ));
                        }
                    }
                    for h in [&m.harness_health.pre, &m.harness_health.post] {
                        if !HEALTH.contains(&h.as_str()) {
                            f.err(format!("{at}: harness health {h} is not one of {HEALTH:?}"));
                        }
                    }
                    if m.harness_health.pre != "Healthy" || m.harness_health.post != "Healthy" {
                        f.warn(format!("{at}: harness not healthy before and after: its runs are NO DATA (INV-WS-24)"));
                    }
                    for x in &m.falsification {
                        if !["BrokenDouble", "DeliberateOmission", "KnownInvalid"]
                            .contains(&x.method.as_str())
                        {
                            f.err(format!("{at}: falsification method {}", x.method));
                        }
                        if !x.detected {
                            f.err(format!(
                                "{at}: falsification of {} was not detected: the check cannot fail",
                                x.assertion
                            ));
                        }
                    }
                    if m.seams_touched.iter().any(|s| !s.starts_with("SEAM-")) {
                        f.err(format!("{at}: seams_touched must be SEAM-NN IDs"));
                    }
                }
                Err(e) => f.err(format!("{at}: not a valid {VERIFICATION_MANIFEST}: {e}")),
            }
        }
        // SEAM-01 INV-WS-26: the §3.20 classification rules (nv-stx-testkit::evidence) decide whether a run record is valid.
        Some(RUN_RECORD) => match nv_stx_testkit::evidence::parse(v) {
            Ok(r) => {
                let verdict = nv_stx_testkit::evidence::validate(&r);
                for e in verdict.errors {
                    f.err(format!("{at}: {e}"));
                }
            }
            Err(e) => f.err(format!("{at}: {e}")),
        },
        // a bundle is only checkable with its files: `run` reads them relative to the manifest (SEAM-01 §3.20)
        Some(BUNDLE) => f.err(format!(
            "{at}: a {BUNDLE} manifest is validated with its files (`cargo xtask evidence validate <bundle dir>`)"
        )),
        Some(other) => f.err(format!(
            "CT-WS-40: {at}: unknown schema `{other}`; rejected, never read as another major"
        )),
    }
}

/// CT-WS-16: a change touching Rust, native code, schemas, manifests or seam documents carries a verification manifest.
pub fn manifest_required(changed: &[String]) -> bool {
    changed.iter().any(|p| {
        p.ends_with(".rs")
            || p.ends_with("Cargo.toml")
            || p.ends_with("Cargo.lock")
            || p.starts_with("schemas/")
            || p.starts_with("native/")
            || p.starts_with("PLANS/architecture/seams/")
    })
}

/// True when `changed` adds or modifies a verification manifest.
pub fn has_manifest(changed: &[String]) -> bool {
    changed
        .iter()
        .any(|p| p.starts_with("evidence/verification/") && p.ends_with(".json"))
}

/// One named exemption from `schemas/workspace/evidence-exemptions.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exemption {
    /// Exact repository path of the record.
    pub path: String,
    /// Exact in-band schema ID it carries.
    pub schema: String,
    /// Why it cannot be validated yet.
    pub reason: String,
    /// What removes the exemption.
    pub until: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Exemptions {
    #[serde(default)]
    exempt: Vec<Exemption>,
}

/// Loads the named exemptions (none when the file is absent).
pub fn load_exemptions(root: &Path) -> Result<Vec<Exemption>> {
    let p = root.join("schemas/workspace/evidence-exemptions.toml");
    if !p.exists() {
        return Ok(Vec::new());
    }
    let e: Exemptions = toml::from_str(&read(&p)?)?;
    Ok(e.exempt)
}

/// Validates one record unless a named exemption matches its exact path and schema ID.
pub fn validate_or_exempt(
    at: &str,
    v: &serde_json::Value,
    exemptions: &[Exemption],
    f: &mut Findings,
) {
    let schema = v.get("schema").and_then(|s| s.as_str()).unwrap_or_default();
    if let Some(e) = exemptions
        .iter()
        .find(|e| e.path == at && e.schema == schema)
    {
        f.warn(format!(
            "{at}: named exemption ({}); until {}",
            e.reason, e.until
        ));
        return;
    }
    validate_value(at, v, f);
}

/// SEAM-01 INV-WS-39: committed files over `LFS_THRESHOLD_BYTES` that are not under an `lfs/` directory.
pub fn large_outside_lfs(root: &Path, files: &[std::path::PathBuf]) -> Vec<String> {
    let limit = nv_stx_testkit::publish::LFS_THRESHOLD_BYTES;
    let mut e = Vec::new();
    for p in files {
        // Only the repository-relative part counts: a checkout under a directory named `lfs` must not exempt
        // every file.
        let r = rel(root, p);
        if r.split('/').any(|c| c == "lfs") {
            continue;
        }
        match std::fs::metadata(p) {
            Ok(m) if m.len() > limit => e.push(format!(
                "INV-WS-39: {r} is {} bytes, over {limit}, and not under an lfs/ directory (Git LFS, OD-WS-10)",
                m.len()
            )),
            Ok(_) => {}
            // fail closed: a file whose size cannot be read is not assumed small
            Err(err) => e.push(format!("INV-WS-39: {r}: size unreadable: {err}")),
        }
    }
    e
}

/// Entry point: validates every `.json` (and `benchmark.toml`) under `path`, and the INV-WS-39 size rule.
pub fn run(root: &Path, path: &str) -> Result<bool> {
    let exemptions = load_exemptions(root)?;
    let base = root.join(path);
    let files = if base.is_file() {
        vec![base.clone()]
    } else {
        walk(&base)
    };
    let mut f = Findings::default();
    let mut n = 0;
    for p in files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        n += 1;
        let at = rel(root, p);
        match serde_json::from_str::<serde_json::Value>(&read(p)?) {
            // SEAM-01 §3.20 (0.20): a bundle manifest is checked with its files, read relative to its directory
            Ok(v) if v.get("schema").and_then(|s| s.as_str()) == Some(BUNDLE) => {
                let dir = p.parent().unwrap_or(root).to_path_buf();
                let verdict =
                    validate_bundle(&v, &|rel_path| std::fs::read(dir.join(rel_path)).ok());
                for e in verdict.errors {
                    f.err(format!("{at}: {e}"));
                }
            }
            Ok(v) => validate_or_exempt(&at, &v, &exemptions, &mut f),
            Err(e) => f.err(format!("{at}: not JSON: {e}")),
        }
    }
    // SEAM-01 INV-WS-39: a large committed file lives under an `lfs/` directory, which `.gitattributes` routes to Git
    // LFS (OD-WS-10 closed (c)); one placed elsewhere would go into plain git unnoticed.
    let every = if base.is_file() {
        vec![base.clone()]
    } else {
        crate::util::walk_all(&base)
    };
    for e in large_outside_lfs(root, &every) {
        f.err(e);
    }
    // Benchmark definitions (CT-WS-45, SEAM-01 0.6) are TOML, dispatched on their `schema` ID like the JSON records.
    for p in files
        .iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "benchmark.toml"))
    {
        n += 1;
        crate::benchmark::validate_file(root, &rel(root, p), &read(p)?, &mut f);
    }
    #[allow(clippy::print_stdout)]
    {
        println!("evidence validate: {n} record(s) under {path}");
    }
    Ok(f.report("evidence validate"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture(name: &str) -> serde_json::Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/evidence/fixtures")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    fn ws_fixture(name: &str) -> serde_json::Value {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/workspace/fixtures")
            .join(name);
        serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap()
    }
    fn errs(v: &serde_json::Value) -> Findings {
        let mut f = Findings::default();
        validate_value("x", v, &mut f);
        f
    }

    #[test]
    fn ct_ws_40_unknown_or_missing_schema_rejected() {
        assert!(errs(&fixture("verification-manifest.valid.json")).ok());
        assert!(errs(&fixture("verification-manifest.unknown-schema.json")).has("unknown schema"));
        assert!(errs(&fixture("verification-manifest.missing-schema.json")).has("no `schema`"));
        assert!(
            errs(&ws_fixture("build-record.valid.json")).ok(),
            "{:?}",
            errs(&ws_fixture("build-record.valid.json"))
        );
        assert!(errs(&ws_fixture("build-record.unknown-schema.json")).has("unknown schema"));
        assert!(
            errs(&fixture("run-record.valid.json")).ok(),
            "{:?}",
            errs(&fixture("run-record.valid.json"))
        );
        assert!(errs(&fixture("run-record.unknown-schema.json")).has("unknown schema"));
        assert!(errs(&fixture("run-record.missing-schema.json")).has("no `schema`"));
    }

    #[test]
    fn build_record_rules() {
        let mut v = ws_fixture("build-record.valid.json");
        v["source"]["dirty"] = serde_json::json!(true);
        assert!(errs(&v).has("dirty"));
        let mut v = ws_fixture("build-record.valid.json");
        v["builder"]["network"] = serde_json::json!("cargo-offline");
        assert!(errs(&v).has("network isolation"));
        let mut v = ws_fixture("build-record.valid.json");
        v["checks"]["check-layers"] = serde_json::json!("fail");
        assert!(errs(&v).has("never writes a record after a failed gate"));
        let mut v = ws_fixture("build-record.valid.json");
        v["surprise"] = serde_json::json!(1);
        assert!(!errs(&v).ok(), "unknown fields are rejected");
    }

    #[test]
    fn ct_ws_45_large_file_outside_lfs_is_refused_inside_lfs_accepted() {
        // The checkout itself sits under a directory named `lfs`: only repository-relative components may exempt.
        let top = std::env::temp_dir().join(format!("nvstx-inv-ws-39-{}", std::process::id()));
        let root = top.join("lfs/repo");
        let _ = std::fs::remove_dir_all(&top);
        let big = vec![b'x'; (nv_stx_testkit::publish::LFS_THRESHOLD_BYTES + 1) as usize];
        let out = root.join("evidence/runs/r1/raw.bin");
        let inl = root.join("evidence/runs/r1/lfs/raw.bin");
        let small = root.join("evidence/runs/r1/small.txt");
        for p in [&out, &inl, &small] {
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        }
        std::fs::write(&inl, &big).unwrap();
        std::fs::write(&small, b"ok").unwrap();
        // PRESERVE: the large file under lfs/ and a small file elsewhere pass
        let files = crate::util::walk_all(&root.join("evidence"));
        assert!(large_outside_lfs(&root, &files).is_empty());
        // DENY: the same bytes outside lfs/
        std::fs::write(&out, &big).unwrap();
        let files = crate::util::walk_all(&root.join("evidence"));
        let e = large_outside_lfs(&root, &files);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("evidence/runs/r1/raw.bin"));
        // the boundary: exactly the threshold is not over it
        std::fs::write(&out, &big[1..]).unwrap();
        let files = crate::util::walk_all(&root.join("evidence"));
        assert!(large_outside_lfs(&root, &files).is_empty());
        std::fs::remove_dir_all(&top).unwrap();
    }

    #[test]
    fn ct_ws_44_artifact_kind_accepted_values_only() {
        // PRESERVE: a record without the field (pre-0.6) and each enum value are valid
        assert!(errs(&ws_fixture("build-record.valid.json")).ok());
        let ex = ws_fixture("build-record.example.json");
        assert!(errs(&ex).ok(), "{:?}", errs(&ex));
        let mut v = ws_fixture("build-record.valid.json");
        v["artifact_kind"] = serde_json::json!("bin");
        assert!(errs(&v).ok());
        // DENY: any other value
        v["artifact_kind"] = serde_json::json!("cdylib");
        assert!(!errs(&v).ok(), "an unknown artifact_kind is rejected");
    }

    #[test]
    fn named_exemption_matches_exact_path_and_schema_only() {
        let ex = vec![Exemption {
            path: "evidence/runs/a/r.json".into(),
            schema: "nv-stx.m0.probe.v0".into(),
            reason: "r".into(),
            until: "u".into(),
        }];
        let v = serde_json::json!({"schema": "nv-stx.m0.probe.v0"});
        let mut f = Findings::default();
        validate_or_exempt("evidence/runs/a/r.json", &v, &ex, &mut f);
        assert!(
            f.ok() && f.warnings.len() == 1,
            "exempt records are reported, not skipped silently"
        );
        let mut f = Findings::default();
        validate_or_exempt("evidence/runs/b/r.json", &v, &ex, &mut f);
        assert!(f.has("unknown schema"), "another path is not covered");
        let mut f = Findings::default();
        validate_or_exempt(
            "evidence/runs/a/r.json",
            &serde_json::json!({"schema": "nv-stx.m0.probe.v1"}),
            &ex,
            &mut f,
        );
        assert!(!f.ok(), "another schema ID is not covered");
    }

    /// The SEAM-01 owner's #47 reproduction through `evidence validate`: healthy probes, the expected guard reached and
    /// one failed positive assertion. ProductFailure is accepted; HarnessFailure and Unsupported are rejected.
    #[test]
    fn ct_ws_15_product_failure_not_relabelled_through_xtask() {
        let rec = |outcome: &str| {
            let mut v = fixture("run-record.valid.json");
            v["assertions"].as_array_mut().unwrap().push(
                serde_json::json!({"id": "a-extra", "polarity": "positive", "passed": false}),
            );
            v["outcome"] = serde_json::json!(outcome);
            v
        };
        assert!(
            errs(&rec("ProductFailure")).ok(),
            "{:?}",
            errs(&rec("ProductFailure"))
        );
        assert!(errs(&rec("HarnessFailure")).has("never relabelled"));
        assert!(errs(&rec("Unsupported")).has("absent capability"));
    }

    #[test]
    fn ct_ws_15_run_record_validated_by_testkit() {
        assert!(
            errs(&serde_json::json!({"schema": RUN_RECORD})).has("not a valid"),
            "a bare ID is rejected"
        );
        let mut v = fixture("run-record.valid.json");
        v["health_post"] = serde_json::json!([]);
        assert!(
            errs(&v).has("NoData"),
            "Pass without post-health is rejected through xtask"
        );
        v["outcome"] = serde_json::json!("NoData");
        assert!(errs(&v).ok(), "the same record as NoData is accepted");
    }

    #[test]
    fn manifest_falsification_must_detect() {
        let mut v = fixture("verification-manifest.valid.json");
        v["falsification"][0]["detected"] = serde_json::json!(false);
        assert!(errs(&v).has("cannot fail"));
    }

    #[test]
    fn ct_ws_16_manifest_required_for_contract_changes() {
        let rust = vec!["crates/nv-stx-types/src/lib.rs".to_owned()];
        assert!(manifest_required(&rust) && !has_manifest(&rust));
        let mut with = rust.clone();
        with.push("evidence/verification/2026/x.json".into());
        assert!(has_manifest(&with));
        assert!(!manifest_required(&["README.md".to_owned()]));
    }

    /// CT-WS-57 golden half: `evidence validate` checks the committed valid bundle with its files, and refuses a
    /// manifest that reaches the value dispatch without them.
    #[test]
    fn ct_ws_57_golden_bundle_validates_with_its_files() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        assert!(run(&root, "schemas/evidence/fixtures/bundle/valid").unwrap());
        let p = root.join("schemas/evidence/fixtures/bundle/valid/bundle.json");
        let v: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let f = errs(&v);
        assert!(
            f.errors
                .iter()
                .any(|e| e.contains("validated with its files")),
            "{:?}",
            f.errors
        );
    }
}
