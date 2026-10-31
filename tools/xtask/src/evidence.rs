//! `cargo xtask evidence validate <path>` (SEAM-01 §3.20, §5; INV-WS-27; CT-WS-16, CT-WS-40) and the build-record
//! type `xtask dist` writes (SEAM-01 §3.16, `schemas/workspace/build-record.v1.schema.json`).
//!
//! Every record is dispatched on its in-band `schema` ID; a missing or unknown ID is rejected and never read as
//! another major. Run records (`nv-stx.evidence.run.v1`) are validated by `nv-stx-testkit::evidence` (SEAM-01
//! §3.20 classification rules, WP-M0-03 task 1).

use crate::util::{Findings, read, rel, walk};
use anyhow::Result;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

/// Schema ID of the build record.
pub const BUILD_RECORD: &str = "nv-stx.workspace.build-record.v1";
/// Schema ID of the verification manifest.
pub const VERIFICATION_MANIFEST: &str = "nv-stx.evidence.verification-manifest.v1";
/// Schema ID of a run record (validator in `nv-stx-testkit::evidence`).
pub const RUN_RECORD: &str = nv_stx_testkit::evidence::RUN_RECORD;

/// `source` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    /// Git commit.
    pub revision: String,
    /// Uncommitted changes present (rejected for release).
    pub dirty: bool,
    /// SHA-256 of the tracked source tree.
    pub tree_sha256: String,
}

/// `toolchain` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Toolchain {
    /// Full `rustc -vV`.
    pub rustc: String,
    /// `cargo -V`.
    pub cargo: String,
    /// Host triple.
    pub host: String,
    /// First line of the linker's `--version`.
    pub linker: String,
}

/// `builder` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Builder {
    /// Builder image identity (AMI, OS release and package-list digest for the EC2 builders).
    pub image: String,
    /// `offline` (network namespace without interfaces plus `cargo --offline`) or `cargo-offline` (cargo only).
    pub network: String,
    /// `native-aarch64`, `x86_64-cross` or `x86_64-native`.
    pub kind: String,
}

/// `binary` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Binary {
    /// SHA-256 of the stripped executable.
    pub sha256: String,
    /// Size in bytes.
    pub size_bytes: u64,
    /// GNU build-id (hex).
    pub build_id: String,
    /// ELF machine.
    pub elf_machine: String,
    /// Highest GLIBC_x.y version needed.
    pub glibc_max: String,
    /// DT_NEEDED entries.
    pub needed: Vec<String>,
}

/// `debug` of a build record.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Debug {
    /// `.build-id/<2>/<38>.debug`.
    pub path: String,
    /// SHA-256 of the debug file.
    pub sha256: String,
}

/// A digest reference.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Digest {
    /// SHA-256 (hex).
    pub sha256: String,
}

/// `nv-stx.workspace.build-record.v1` (SEAM-01 §3.16).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct BuildRecord {
    /// Schema ID.
    pub schema: String,
    /// Binary name.
    pub artifact: String,
    /// Cargo package.
    pub package: String,
    /// Package version.
    pub version: String,
    /// `card` or `ws` (SEAM-01 §3.2 runs-on class the artifact was built for).
    pub artifact_class: String,
    /// `release` or `dev`.
    pub profile: String,
    /// Target triple.
    pub target: String,
    /// `target_feature` set from `rustc --print cfg`.
    pub cpu_baseline: String,
    /// Resolved features of the artifact package.
    pub features: Vec<String>,
    /// Source identity.
    pub source: Source,
    /// SHA-256 of Cargo.lock.
    pub lockfile_sha256: String,
    /// SHA-256 of the sorted `name version source` lines of the artifact's dependency closure (CT-WS-29).
    pub dependency_closure_sha256: String,
    /// Toolchain identity.
    pub toolchain: Toolchain,
    /// Builder identity.
    pub builder: Builder,
    /// Shim artifacts only (SEAM-10); `null` for Rust artifacts.
    pub native_sdk: Option<serde_json::Value>,
    /// Executable identity and ELF checks.
    pub binary: Binary,
    /// Debug file.
    pub debug: Debug,
    /// CycloneDX SBOM digest.
    pub sbom: Digest,
    /// Unsafe/FFI inventory digest.
    pub unsafe_inventory: Digest,
    /// Result of every gate run by dist.
    pub checks: BTreeMap<String, String>,
}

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

fn hex64(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// Semantic checks on a parsed build record.
pub fn check_build_record(r: &BuildRecord, f: &mut Findings, at: &str) {
    if !["release", "dev"].contains(&r.profile.as_str()) {
        f.err(format!("{at}: profile {}", r.profile));
    }
    if !["card", "ws"].contains(&r.artifact_class.as_str()) {
        f.err(format!("{at}: artifact_class {}", r.artifact_class));
    }
    if r.profile == "release" && r.source.dirty {
        f.err(format!(
            "{at}: a release record from a dirty tree is rejected (SEAM-01 §3.16)"
        ));
    }
    if !["offline", "cargo-offline"].contains(&r.builder.network.as_str()) {
        f.err(format!("{at}: builder.network {}", r.builder.network));
    }
    if r.profile == "release" && r.builder.network != "offline" {
        f.err(format!(
            "{at}: release builds need network isolation (INV-WS-29, CT-WS-17)"
        ));
    }
    if !["native-aarch64", "x86_64-cross", "x86_64-native"].contains(&r.builder.kind.as_str()) {
        f.err(format!("{at}: builder.kind {}", r.builder.kind));
    }
    for (k, v) in [
        ("source.tree_sha256", &r.source.tree_sha256),
        ("lockfile_sha256", &r.lockfile_sha256),
        ("dependency_closure_sha256", &r.dependency_closure_sha256),
        ("binary.sha256", &r.binary.sha256),
        ("debug.sha256", &r.debug.sha256),
        ("sbom.sha256", &r.sbom.sha256),
        ("unsafe_inventory.sha256", &r.unsafe_inventory.sha256),
    ] {
        if !hex64(v) {
            f.err(format!("{at}: {k} is not a lower-case SHA-256"));
        }
    }
    if r.binary.build_id.is_empty()
        || !r
            .debug
            .path
            .contains(&r.binary.build_id[2.min(r.binary.build_id.len())..])
    {
        f.err(format!(
            "{at}: debug.path must be the .build-id path of binary.build_id (INV-WS-32)"
        ));
    }
    for (k, v) in &r.checks {
        if v != "pass" {
            f.err(format!(
                "{at}: check {k} = {v}; dist never writes a record after a failed gate"
            ));
        }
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

/// Entry point: validates every `.json` under `path`.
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
            Ok(v) => validate_or_exempt(&at, &v, &exemptions, &mut f),
            Err(e) => f.err(format!("{at}: not JSON: {e}")),
        }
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
}
