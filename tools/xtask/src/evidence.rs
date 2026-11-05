//! `cargo xtask evidence validate <path>` (SEAM-01 §3.20, §5; INV-WS-27; CT-WS-16, CT-WS-40) and the build-record
//! type `xtask dist` writes (SEAM-01 §3.16, `schemas/workspace/build-record.v1.schema.json`).
//!
//! Every record is dispatched on its in-band `schema` ID; a missing or unknown ID is rejected and never read as
//! another major. Run records (`nv-stx.evidence.run.v1`) are validated by `nv-stx-testkit::evidence` (SEAM-01
//! §3.20 classification rules, WP-M0-03 task 1).

use crate::util::{Findings, read, rel, walk_all};
use anyhow::{Context, Result};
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
    for k in near_miss_keys(v) {
        f.err(format!(
            "CT-WS-40: {at}: key `{k}` is a near miss of `schema`; rejected"
        ));
    }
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
        Some(other) if schema_near_miss(other) => f.err(format!(
            "CT-WS-40: {at}: schema `{other}` is a near miss of a SEAM-01 record namespace (whitespace, invisible \
             characters or case); rejected"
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

/// CT-WS-16 with the pure-stamp exemption (SEAM-01 0.57, plan-check A4 as approved): a change whose every changed
/// line lies inside a `seam-derived.toml` region (`seam_stamp::only_derived_changes`, decided from content, not from
/// paths) needs no manifest; the stamp PR's evidence is the train's check-seams proof.
pub fn manifest_required_given(changed: &[String], pure_stamp: bool) -> bool {
    manifest_required(changed) && !pure_stamp
}

/// True when `changed` adds or modifies a verification manifest (`manifests_counted` is not empty).
pub fn has_manifest(root: &Path, changed: &[String]) -> bool {
    !manifests_counted(root, changed).is_empty()
}

/// The changed paths that are verification manifests: a `.json` under `evidence/verification/` with plain components,
/// present as a regular file reached through no symlink, that parses as JSON and carries exactly the manifest schema.
/// Anything else, including a run record there, a deleted path or an unreadable file, counts for nothing.
pub fn manifests_counted<'a>(root: &Path, changed: &'a [String]) -> Vec<&'a str> {
    // SEAM-01 INV-WS-27: a change records itself in a verification manifest, so only a real one satisfies CT-WS-16.
    let is_manifest = |p: &str| {
        p.ends_with(".json")
            && contained(root, "evidence/verification", p).is_ok()
            && std::fs::read(root.join(p))
                .ok()
                .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
                .is_some_and(|v| {
                    v.get("schema").and_then(|s| s.as_str()) == Some(VERIFICATION_MANIFEST)
                })
    };
    changed
        .iter()
        .map(String::as_str)
        .filter(|p| is_manifest(p))
        .collect()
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

/// The SEAM-01 record namespaces: a file whose `schema` starts with one is always read as a record, even when a run
/// record lists it as a raw file, so being listed never lets a malformed or future-major record skip CT-WS-40.
pub const RECORD_NAMESPACES: [&str; 2] = ["nv-stx.evidence.", "nv-stx.workspace."];

/// Characters that never belong in an ID and that a reader may not see: Unicode's `Default_Ignorable_Code_Point` set
/// (soft hyphen, the combining grapheme joiner, Hangul fillers, the Khmer inherent vowels, the Mongolian and other
/// variation selectors, zero-width space, joiners, every bidirectional mark, embedding, override and isolate, word
/// joiner, the invisible operators, the byte-order mark, the tag characters and the reserved ignorables) plus the
/// remaining format (`Cf`) characters (the Arabic and Syriac prepended marks, the interlinear annotation characters,
/// the Kaithi number signs, the Egyptian hieroglyph format controls), and every control (`Cc`: C0, DEL, C1; Python's
/// `str.strip` removes U+001C-U+001F, Rust's `trim` does not). `normalize_id` removes them anywhere.
pub fn is_invisible(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{00AD}'
                | '\u{034F}'
                | '\u{0600}'..='\u{0605}'
                | '\u{061C}'
                | '\u{06DD}'
                | '\u{070F}'
                | '\u{0890}'..='\u{0891}'
                | '\u{08E2}'
                | '\u{115F}'..='\u{1160}'
                | '\u{17B4}'..='\u{17B5}'
                | '\u{180B}'..='\u{180F}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{3164}'
                | '\u{FE00}'..='\u{FE0F}'
                | '\u{FEFF}'
                | '\u{FFA0}'
                | '\u{FFF0}'..='\u{FFFB}'
                | '\u{110BD}'
                | '\u{110CD}'
                | '\u{13430}'..='\u{1343F}'
                | '\u{1BCA0}'..='\u{1BCA3}'
                | '\u{1D173}'..='\u{1D17A}'
                | '\u{E0000}'..='\u{E0FFF}'
        )
}

/// An ID as a lenient reader would see it: the `is_invisible` characters removed anywhere, whitespace trimmed at
/// both ends, Unicode lower case.
pub fn normalize_id(s: &str) -> String {
    let kept: String = s.chars().filter(|c| !is_invisible(*c)).collect();
    kept.trim().to_lowercase()
}

/// True when the normalized `schema` lies in a SEAM-01 record namespace: such a file is always read as a record.
fn in_record_namespace(s: &str) -> bool {
    let n = normalize_id(s);
    RECORD_NAMESPACES.iter().any(|ns| n.starts_with(ns))
}

/// CT-WS-40: a `schema` that reaches a record namespace only after `normalize_id` (whitespace, invisible characters or
/// case). An exact spelling, known or an unknown major, is never a near miss.
pub fn schema_near_miss(s: &str) -> bool {
    in_record_namespace(s) && normalize_id(s) != s
}

/// CT-WS-40: the top-level keys that are a near miss of `schema` (`"Schema"`, `" schema"`).
fn near_miss_keys(v: &serde_json::Value) -> Vec<&str> {
    v.as_object()
        .map(|o| {
            o.keys()
                .filter(|k| k.as_str() != "schema" && normalize_id(k) == "schema")
                .map(String::as_str)
                .collect()
        })
        .unwrap_or_default()
}

/// One raw file a run record lists: the digest and size the record pins.
#[derive(Debug, Clone)]
struct Listed {
    sha256: String,
    bytes: u64,
}

/// Checks that `path` (repository-relative) lies inside `record_dir` with plain components, and that no component
/// from the repository root down to the file is a symlink and the file is a regular file.
fn contained(root: &Path, record_dir: &str, path: &str) -> Result<(), String> {
    if path.starts_with('/') {
        return Err("an absolute path".to_owned());
    }
    let Some(rest) = path.strip_prefix(&format!("{record_dir}/")) else {
        return Err(format!("not inside its run directory {record_dir}/"));
    };
    if let Some(c) = rest
        .split('/')
        .find(|c| c.is_empty() || *c == "." || *c == ".." || c.starts_with('.'))
    {
        return Err(format!("component `{c}` is not a plain name"));
    }
    let mut cur = root.to_path_buf();
    let parts: Vec<&str> = path.split('/').collect();
    for (i, c) in parts.iter().enumerate() {
        cur.push(c);
        let md = std::fs::symlink_metadata(&cur).map_err(|e| format!("missing: {e}"))?;
        if md.file_type().is_symlink() {
            return Err(format!("`{}` is a symlink", parts[..=i].join("/")));
        }
        if i + 1 == parts.len() && !md.file_type().is_file() {
            return Err("not a regular file".to_owned());
        }
    }
    Ok(())
}

/// The raw files the run records under `<root>/evidence` list, keyed by repository path. Only a valid, unexempted run
/// record at `evidence/runs/<run_id>/<file>.json` lists files, and only inside `evidence/runs/<run_id>/`; every entry
/// of such a record must be contained and present, and its bytes must match unless it is under `lfs/` (an unsmudged
/// Git LFS pointer differs; the raw grant in `run` still checks the digest of any file it grants).
fn listed_raw_files(
    root: &Path,
    exemptions: &[Exemption],
    f: &mut Findings,
) -> Result<std::collections::BTreeMap<String, Listed>> {
    let mut listed = std::collections::BTreeMap::new();
    for p in walk_all(&root.join("evidence"))
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        let at = rel(root, p);
        let parts: Vec<&str> = at.split('/').collect();
        let [ev, runs, dir, _file] = parts.as_slice() else {
            continue;
        };
        if *ev != "evidence" || *runs != "runs" {
            continue;
        }
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&std::fs::read(p)?) else {
            continue;
        };
        if v.get("schema").and_then(|s| s.as_str()) != Some(RUN_RECORD)
            || exemptions.iter().any(|e| e.path == at)
        {
            continue;
        }
        let Ok(r) = nv_stx_testkit::evidence::parse(&v) else {
            continue;
        };
        if !nv_stx_testkit::evidence::validate(&r).errors.is_empty() || r.run_id != *dir {
            continue;
        }
        let record_dir = format!("evidence/runs/{dir}");
        for b in &r.raw_results {
            // SEAM-01 INV-WS-39: a raw result stays in the repository, inside its run's directory, pinned by its digest.
            if let Err(why) = contained(root, &record_dir, &b.path) {
                f.err(format!("{at}: raw_result {}: {why}", b.path));
                continue;
            }
            if !b.path.split('/').any(|c| c == "lfs") {
                let data = std::fs::read(root.join(&b.path))?;
                if data.len() as u64 != b.bytes
                    || nv_stx_testkit::runner::sha256_hex(&data) != b.sha256
                {
                    f.err(format!(
                        "{at}: raw_result {}: bytes or sha256 differ from the file",
                        b.path
                    ));
                }
            }
            listed.insert(
                b.path.clone(),
                Listed {
                    sha256: b.sha256.clone(),
                    bytes: b.bytes,
                },
            );
        }
    }
    Ok(listed)
}

/// A `.json` file is a listed raw file, never read as a record, when it parses as one strict JSON value (no BOM, no
/// trailing bytes), has no near-miss `schema` key, its `schema` is absent or a string whose normalized form
/// (`normalize_id`) lies outside `RECORD_NAMESPACES`, and a run record lists its exact path with its exact bytes.
fn is_listed_raw(
    at: &str,
    data: &[u8],
    v: Option<&serde_json::Value>,
    listed: &std::collections::BTreeMap<String, Listed>,
) -> bool {
    // A file a strict parser refuses could still hold a record for a lenient reader: never raw (nv-stx5 LOW-1).
    let Some(v) = v else {
        return false;
    };
    if !near_miss_keys(v).is_empty() {
        return false;
    }
    let schema_allows = match v.get("schema") {
        None => true,
        Some(serde_json::Value::String(s)) => !in_record_namespace(s),
        Some(_) => false,
    };
    schema_allows
        && listed.get(at).is_some_and(|l| {
            data.len() as u64 == l.bytes && nv_stx_testkit::runner::sha256_hex(data) == l.sha256
        })
}

/// Why `path` (as given to `evidence validate`) is not read: an absolute path, a `..` component, or a component from
/// the repository root down that is a symlink. `None` for a plain path, present or not.
fn path_refusal(root: &Path, path: &str) -> Option<String> {
    if path.starts_with('/') || Path::new(path).is_absolute() {
        return Some("an absolute path".to_owned());
    }
    let parts: Vec<&str> = path
        .split('/')
        .filter(|c| !c.is_empty() && *c != ".")
        .collect();
    if parts.contains(&"..") {
        return Some("a `..` component".to_owned());
    }
    let mut cur = root.to_path_buf();
    for c in &parts {
        cur.push(c);
        match std::fs::symlink_metadata(&cur) {
            Ok(md) if md.file_type().is_symlink() => {
                return Some("the path is (or lies under) a symlink".to_owned());
            }
            Ok(_) => {}
            Err(_) => break,
        }
    }
    None
}

/// Validates every `.json` (and `benchmark.toml`) under `path`, and the INV-WS-39 size rule. A `.json` that a run
/// record lists as a raw file (`is_listed_raw`) is counted apart and not read as a record. Returns the findings, the
/// number of records read and the number of listed raw files.
pub fn collect(root: &Path, path: &str) -> Result<(Findings, usize, usize)> {
    let exemptions = load_exemptions(root)?;
    let mut f = Findings::default();
    let listed = listed_raw_files(root, &exemptions, &mut f)?;
    // CT-WS-40: the validated path itself is read only when it is a plain repository path reached through no symlink,
    // in both modes; the listing check above still runs.
    if let Some(why) = path_refusal(root, path) {
        f.err(format!("CT-WS-40: {path}: {why}; not read"));
        return Ok((f, 0, 0));
    }
    let base = root.join(path);
    let files = if base.is_file() {
        vec![base.clone()]
    } else {
        // CT-WS-40: a symlink under the path is never followed by the walk, so it is reported, never skipped silently.
        for s in crate::util::symlinks_under(&base) {
            f.err(format!(
                "CT-WS-40: {}: a symlink under {path} is never validated; rejected",
                rel(root, &s)
            ));
        }
        // Every directory name is walked (`walk` would skip `build`, `target` and the like).
        walk_all(&base)
    };
    let mut n = 0;
    let mut raw = 0;
    for p in files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "json"))
    {
        let at = rel(root, p);
        let data = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        let v = serde_json::from_slice::<serde_json::Value>(&data);
        if is_listed_raw(&at, &data, v.as_ref().ok(), &listed) {
            raw += 1;
            continue;
        }
        n += 1;
        match v {
            Ok(v) => validate_or_exempt(&at, &v, &exemptions, &mut f),
            Err(e) => f.err(format!("{at}: not JSON: {e}")),
        }
    }
    // SEAM-01 INV-WS-39: a large committed file lives under an `lfs/` directory, which `.gitattributes` routes to Git
    // LFS (OD-WS-10 closed (c)); one placed elsewhere would go into plain git unnoticed.
    let every = if base.is_file() {
        vec![base.clone()]
    } else {
        walk_all(&base)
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
    Ok((f, n, raw))
}

/// Entry point of `cargo xtask evidence validate <path>`: `collect`, then the summary and the report.
pub fn run(root: &Path, path: &str) -> Result<bool> {
    let (f, n, raw) = collect(root, path)?;
    #[allow(clippy::print_stdout)]
    {
        println!("evidence validate: {n} record(s), {raw} listed raw file(s) under {path}");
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
        let r = Repo::new("ws16-base");
        r.write(
            "evidence/verification/2026/x.json",
            &serde_json::to_vec(&fixture("verification-manifest.valid.json")).unwrap(),
        );
        let rust = vec!["crates/nv-stx-types/src/lib.rs".to_owned()];
        assert!(manifest_required(&rust) && !has_manifest(&r.root, &rust));
        let mut with = rust.clone();
        with.push("evidence/verification/2026/x.json".into());
        assert!(has_manifest(&r.root, &with));
        assert!(!manifest_required(&["README.md".to_owned()]));
    }

    // CT-WS-40, listed raw files (SEAM-01 0.65): a `.json` a valid run record lists with its exact bytes is a raw
    // file, never a record; everything else is still dispatched on its `schema` ID. Every case runs `collect`, the body
    // of `cargo xtask evidence validate`, on a temporary repository.

    const GUARD_RESULT: &[u8] =
        br#"{"schema":"nv-stx.m0.card-guard.result.v1","end":{"kind":"Completed"}}"#;
    const PROVENANCE: &[u8] = br#"{"source_revision":"0948fbc21"}"#;

    /// A temporary repository whose `evidence/runs/a/run-record.json` (run `a`) lists `result.json` and
    /// `build-provenance.json`.
    struct Repo {
        root: std::path::PathBuf,
    }

    impl Repo {
        fn new(tag: &str) -> Repo {
            let root =
                std::env::temp_dir().join(format!("nvstx-ws40-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            let r = Repo { root };
            r.write("evidence/runs/a/result.json", GUARD_RESULT);
            r.write("evidence/runs/a/build-provenance.json", PROVENANCE);
            r.record("evidence/runs/a/run-record.json", "a", &[]);
            let (f, n, raw) = collect(&r.root, "evidence").unwrap();
            assert!(
                f.ok(),
                "PRESERVE: the base repository passes: {:?}",
                f.errors
            );
            assert_eq!((n, raw), (1, 2), "one record, two listed raw files");
            r
        }

        fn write(&self, at: &str, bytes: &[u8]) {
            let p = self.root.join(at);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, bytes).unwrap();
        }

        /// Writes a valid run record at `at` listing the base files plus `extra` (path, bytes for its digest).
        fn record(&self, at: &str, run_id: &str, extra: &[(&str, &[u8])]) {
            let v = self.record_value(run_id, extra);
            self.write(at, serde_json::to_string_pretty(&v).unwrap().as_bytes());
        }

        fn record_value(&self, run_id: &str, extra: &[(&str, &[u8])]) -> serde_json::Value {
            let mut v = fixture("run-record.valid.json");
            v["run_id"] = serde_json::json!(run_id);
            let entry = |path: &str, b: &[u8]| {
                serde_json::json!({
                    "path": path,
                    "sha256": nv_stx_testkit::runner::sha256_hex(b),
                    "bytes": b.len(),
                })
            };
            let mut list = vec![
                entry("evidence/runs/a/result.json", GUARD_RESULT),
                entry("evidence/runs/a/build-provenance.json", PROVENANCE),
            ];
            list.extend(extra.iter().map(|(p, b)| entry(p, b)));
            v["raw_results"] = serde_json::Value::Array(list);
            v
        }

        fn findings(&self, path: &str) -> Findings {
            collect(&self.root, path).unwrap().0
        }
    }

    impl Drop for Repo {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn ct_ws_40_listed_raw_files_pass_and_are_not_read_as_records() {
        let r = Repo::new("preserve");
        assert!(
            run(&r.root, "evidence").unwrap(),
            "PRESERVE: the gate passes"
        );
        let (f, n, raw) = collect(&r.root, "evidence/runs/a/result.json").unwrap();
        assert!(
            f.ok() && n == 0 && raw == 1,
            "PRESERVE: single-file mode: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_unlisted_json_is_still_rejected() {
        let r = Repo::new("unlisted");
        r.write("evidence/runs/a/extra.json", PROVENANCE);
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/a/extra.json: no `schema` ID"),
            "{:?}",
            f.errors
        );
        assert!(!run(&r.root, "evidence").unwrap());
    }

    #[test]
    fn ct_ws_40_a_listed_file_whose_bytes_differ_is_rejected() {
        let r = Repo::new("digest");
        // Same length, one byte changed, still JSON with the same schema.
        let bad = String::from_utf8_lossy(GUARD_RESULT).replace("Completed", "Completex");
        assert_eq!(bad.len(), GUARD_RESULT.len());
        r.write("evidence/runs/a/result.json", bad.as_bytes());
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "not granted: {:?}",
            f.errors
        );
        assert!(
            f.has("raw_result evidence/runs/a/result.json: bytes or sha256 differ"),
            "the listing check names it: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_invalid_or_unknown_listing_record_grants_nothing() {
        let r = Repo::new("badrecord");
        let mut v = r.record_value("a", &[]);
        v["dev_limitations"] = serde_json::json!(["not-a-registered-limitation"]);
        r.write("evidence/runs/a/run-record.json", v.to_string().as_bytes());
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "{:?}",
            f.errors
        );
        assert!(f.has("evidence/runs/a/build-provenance.json: no `schema` ID"));

        let mut v = r.record_value("a", &[]);
        v["schema"] = serde_json::json!("nv-stx.evidence.run.v9");
        r.write("evidence/runs/a/run-record.json", v.to_string().as_bytes());
        let f = r.findings("evidence");
        assert!(f.has("evidence/runs/a/run-record.json: unknown schema"));
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_exempt_record_grants_nothing() {
        // The base record is valid, so only its named exemption can stop it listing: an exempt record is not
        // validated by `evidence validate`, and so it is never trusted as a listing record (§3.21 condition (2)).
        let r = Repo::new("exempt");
        r.write(
            "schemas/workspace/evidence-exemptions.toml",
            br#"[[exempt]]
path   = "evidence/runs/a/run-record.json"
schema = "nv-stx.evidence.run.v1"
reason = "test: an exempt listing record"
until  = "never"
"#,
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert!(
            f.warnings
                .iter()
                .any(|w| w.starts_with("evidence/runs/a/run-record.json: named exemption")),
            "the record itself is exempt: {:?}",
            f.warnings
        );
        assert_eq!((n, raw), (3, 0), "nothing is granted: {:?}", f.errors);
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "{:?}",
            f.errors
        );
        assert!(f.has("evidence/runs/a/build-provenance.json: no `schema` ID"));
        let f = r.findings("evidence/runs/a/result.json");
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "single-file mode: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_entry_outside_its_run_directory_grants_nothing() {
        // A sibling run directory with no record of its own.
        let r = Repo::new("sibling");
        r.write("evidence/runs/b/x.json", PROVENANCE);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/b/x.json", PROVENANCE)],
        );
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/b/x.json: no `schema` ID"),
            "{:?}",
            f.errors
        );
        assert!(f.has("raw_result evidence/runs/b/x.json: not inside its run directory"));

        // `..` and absolute paths: the run record itself is invalid, so it lists nothing.
        let abs = format!("{}/evidence/runs/b/x.json", r.root.display());
        for p in ["evidence/runs/a/../b/x.json", abs.as_str()] {
            r.record("evidence/runs/a/run-record.json", "a", &[(p, PROVENANCE)]);
            let f = r.findings("evidence");
            assert!(
                f.has("not a repository-relative path"),
                "{p}: {:?}",
                f.errors
            );
            assert!(f.has("evidence/runs/b/x.json: no `schema` ID"), "{p}");
            assert!(f.has("evidence/runs/a/result.json: unknown schema"), "{p}");
        }
    }

    #[test]
    fn ct_ws_40_only_a_record_in_its_own_run_directory_lists_files() {
        let r = Repo::new("hoist");
        r.write("evidence/runs/b/x.json", PROVENANCE);
        r.write("evidence/verification/2026/m.json", PROVENANCE);
        // Valid records one level up, and in a verification directory: still read as records, list nothing.
        r.record(
            "evidence/runs/hoist.json",
            "hoist",
            &[("evidence/runs/b/x.json", PROVENANCE)],
        );
        r.record(
            "evidence/verification/2026/r.json",
            "r",
            &[("evidence/verification/2026/m.json", PROVENANCE)],
        );
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/b/x.json: no `schema` ID"),
            "{:?}",
            f.errors
        );
        assert!(f.has("evidence/verification/2026/m.json: no `schema` ID"));

        // A record whose run_id is not its directory's name.
        let r = Repo::new("runid");
        r.record("evidence/runs/a/run-record.json", "b", &[]);
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/a/result.json: unknown schema"),
            "{:?}",
            f.errors
        );
    }

    #[cfg(unix)]
    #[test]
    fn ct_ws_40_a_symlink_never_becomes_a_listed_raw_file() {
        use std::os::unix::fs::symlink;
        // A listed symlinked file, checked in single-file mode.
        let r = Repo::new("symfile");
        r.write("outside/real.json", PROVENANCE);
        symlink(
            r.root.join("outside/real.json"),
            r.root.join("evidence/runs/a/link.json"),
        )
        .unwrap();
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/link.json", PROVENANCE)],
        );
        // Single-file mode refuses the symlinked path and never reads its target (since the hardening; it used to
        // validate the target); the listing check still runs.
        let f = r.findings("evidence/runs/a/link.json");
        assert!(
            f.has("CT-WS-40: evidence/runs/a/link.json: the path is (or lies under) a symlink; not read"),
            "{:?}",
            f.errors
        );
        assert!(!f.has("no `schema` ID"), "target not read: {:?}", f.errors);
        assert!(f.has("`evidence/runs/a/link.json` is a symlink"));

        // A listed file behind a symlinked directory: single-file mode, and walk mode (which never enters the link: it
        // reports the link itself, and the listing check names the listed entry).
        let r = Repo::new("symdir");
        r.write("outside/x.json", PROVENANCE);
        symlink(r.root.join("outside"), r.root.join("evidence/runs/a/sub")).unwrap();
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/sub/x.json", PROVENANCE)],
        );
        let f = r.findings("evidence/runs/a/sub/x.json");
        assert!(
            f.has("CT-WS-40: evidence/runs/a/sub/x.json: the path is (or lies under) a symlink; not read"),
            "{:?}",
            f.errors
        );
        assert!(!f.has("no `schema` ID"), "target not read: {:?}", f.errors);
        let f = r.findings("evidence");
        assert!(
            f.has("`evidence/runs/a/sub` is a symlink"),
            "walk mode: {:?}",
            f.errors
        );
        assert!(
            f.has("CT-WS-40: evidence/runs/a/sub: a symlink under evidence is never validated"),
            "walk mode: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_listed_entry_that_is_missing_is_rejected() {
        let r = Repo::new("missing");
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/gone.json", PROVENANCE)],
        );
        let f = r.findings("evidence");
        assert!(
            f.has("raw_result evidence/runs/a/gone.json: missing"),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_listed_seam_01_record_is_still_validated() {
        let r = Repo::new("namespaces");
        let cases: [(&str, &[u8], &str); 5] = [
            (
                "rr.json",
                br#"{"schema":"nv-stx.evidence.run.v1","x":1}"#,
                "rr.json: ",
            ),
            (
                "vm.json",
                br#"{"schema":"nv-stx.evidence.verification-manifest.v1"}"#,
                "vm.json: not a valid",
            ),
            (
                "br.json",
                br#"{"schema":"nv-stx.workspace.build-record.v1"}"#,
                "br.json: not a valid",
            ),
            (
                "br9.json",
                br#"{"schema":"nv-stx.workspace.build-record.v9"}"#,
                "br9.json: unknown schema",
            ),
            ("ns.json", br#"{"schema":["x"]}"#, "ns.json: no `schema` ID"),
        ];
        let extra: Vec<(String, &[u8])> = cases
            .iter()
            .map(|(n, b, _)| (format!("evidence/runs/a/{n}"), *b))
            .collect();
        for (p, b) in &extra {
            r.write(p, b);
        }
        let refs: Vec<(&str, &[u8])> = extra.iter().map(|(p, b)| (p.as_str(), *b)).collect();
        r.record("evidence/runs/a/run-record.json", "a", &refs);
        let f = r.findings("evidence");
        for (_, _, want) in cases {
            assert!(
                f.has(&format!("evidence/runs/a/{want}")),
                "{want}: {:?}",
                f.errors
            );
        }
    }

    // The evidence-gate hardening (XO rulings (1)-(3) of 5 November 2026; nv-stx5's review LOWs on #653): near-miss
    // schemas and keys, strict JSON for a raw grant, symlinks and skipped directories, and what counts as a
    // verification manifest. Plan PLANS/implementation/notes/WS-evidence-gate-hardening.md §3.

    const NEAR_MISSES: [&str; 18] = [
        " nv-stx.evidence.run.v1",
        "\tnv-stx.evidence.run.v1\n",
        "\u{FEFF}nv-stx.evidence.run.v1",
        "NV-STX.EVIDENCE.RUN.V1",
        "Nv-Stx.Evidence.run.v1",
        " NV-STX.workspace.build-record.v1",
        "nv\u{200B}-stx.evidence.run.v1",
        "nv-stx.evi\u{00AD}dence.run.v1",
        // bidirectional isolates and overrides, a tag character, a variation selector, the combining grapheme
        // joiner and a Hangul filler (/check-your-work advisory on the first list)
        "\u{2066}nv-stx.evidence.run.v1\u{2069}",
        "\u{202E}nv-stx.evidence.run.v1",
        "nv\u{E0020}-stx.evidence.run.v1",
        "nv-stx\u{FE0F}.evidence.run.v1",
        "\u{034F}nv-stx.evidence.run.v1",
        "\u{3164}nv-stx.evidence.run.v1",
        // controls: U+001C, which Python's str.strip removes and Rust's trim keeps, and an interior NUL
        // (/check-security LOW-1)
        "\u{001C}nv-stx.evidence.run.v1",
        "nv\u{0000}-stx.evidence.run.v1",
        // these two already start with a namespace, so the old code read them as records too; only the message is new
        "nv-stx.evidence.run.v1 ",
        "nv-stx.evidence.Run.v1",
    ];

    fn schema_bytes(s: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({ "schema": s, "x": 1 })).unwrap()
    }

    #[test]
    fn ct_ws_40_a_listed_near_miss_schema_is_read_as_a_record() {
        let r = Repo::new("nearmiss");
        let files: Vec<(String, Vec<u8>)> = NEAR_MISSES
            .iter()
            .enumerate()
            .map(|(i, s)| (format!("evidence/runs/a/n{i}.json"), schema_bytes(s)))
            .collect();
        for (p, b) in &files {
            r.write(p, b);
        }
        let refs: Vec<(&str, &[u8])> = files
            .iter()
            .map(|(p, b)| (p.as_str(), b.as_slice()))
            .collect();
        r.record("evidence/runs/a/run-record.json", "a", &refs);
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!(
            (n, raw),
            (1 + NEAR_MISSES.len(), 2),
            "DENY: every near miss is read as a record, none is raw: {:?}",
            f.errors
        );
        for (p, _) in &files {
            assert!(
                f.has(&format!("CT-WS-40: {p}: schema `"))
                    && f.has("is a near miss of a SEAM-01 record namespace"),
                "{p}: {:?}",
                f.errors
            );
        }
        // single-file mode
        let (f, n, raw) = collect(&r.root, "evidence/runs/a/n0.json").unwrap();
        assert!(
            (n, raw) == (1, 0)
                && f.has(
                    "evidence/runs/a/n0.json: schema ` nv-stx.evidence.run.v1` is a near miss"
                ),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_unlisted_near_miss_schema_is_named_a_near_miss() {
        let r = Repo::new("nearmiss-unlisted");
        for (i, s) in NEAR_MISSES.iter().enumerate() {
            r.write(&format!("evidence/runs/a/u{i}.json"), &schema_bytes(s));
        }
        let f = r.findings("evidence");
        for i in 0..NEAR_MISSES.len() {
            assert!(
                f.has(&format!("CT-WS-40: evidence/runs/a/u{i}.json: schema `")),
                "u{i}: {:?}",
                f.errors
            );
        }
        assert_eq!(
            f.errors
                .iter()
                .filter(|e| e.contains("is a near miss"))
                .count(),
            NEAR_MISSES.len(),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_near_miss_schema_key_is_read_as_a_record() {
        let r = Repo::new("nearmiss-key");
        let k1 = br#"{"Schema":"nv-stx.evidence.run.v1","x":1}"#;
        let k2 = br#"{" schema":"nv-stx.evidence.run.v1","x":1}"#;
        r.write("evidence/runs/a/k1.json", k1);
        r.write("evidence/runs/a/k2.json", k2);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[
                ("evidence/runs/a/k1.json", k1),
                ("evidence/runs/a/k2.json", k2),
            ],
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!((n, raw), (3, 2), "DENY: neither is raw: {:?}", f.errors);
        assert!(
            f.has("CT-WS-40: evidence/runs/a/k1.json: key `Schema` is a near miss of `schema`")
                && f.has(
                    "CT-WS-40: evidence/runs/a/k2.json: key ` schema` is a near miss of `schema`"
                ),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_foreign_schemas_stay_raw_and_exact_majors_keep_their_message() {
        let r = Repo::new("nearmiss-preserve");
        let cases: [&[u8]; 4] = [
            br#"{"schema":"acme.result.v1"}"#,
            br#"{"schema":"nv-stx.m0.card-guard.result.v1"}"#,
            br#"{"schema":"nv-stx-acme.v1"}"#,
            br#"{"x":1}"#,
        ];
        let files: Vec<(String, &[u8])> = cases
            .iter()
            .enumerate()
            .map(|(i, b)| (format!("evidence/runs/a/f{i}.json"), *b))
            .collect();
        for (p, b) in &files {
            r.write(p, b);
        }
        let refs: Vec<(&str, &[u8])> = files.iter().map(|(p, b)| (p.as_str(), *b)).collect();
        r.record("evidence/runs/a/run-record.json", "a", &refs);
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert!(
            f.ok() && (n, raw) == (1, 2 + cases.len()),
            "PRESERVE: foreign and schemaless listed files stay raw: {:?}",
            f.errors
        );
        // an exact unknown major is not a near miss
        r.write(
            "evidence/runs/a/v9.json",
            br#"{"schema":"nv-stx.evidence.run.v9"}"#,
        );
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/runs/a/v9.json: unknown schema `nv-stx.evidence.run.v9`")
                && !f.has("near miss"),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_listed_file_that_is_not_strict_json_is_never_raw() {
        let r = Repo::new("strict-json");
        let record = serde_json::to_vec(&fixture("run-record.valid.json")).unwrap();
        let bom = [b"\xEF\xBB\xBF".as_slice(), record.as_slice()].concat();
        let trailing = [record.as_slice(), b"\n{}"].concat();
        let garbage = [record.as_slice(), b" x"].concat();
        let files = [
            ("evidence/runs/a/bom.json", bom.as_slice()),
            ("evidence/runs/a/trailing.json", trailing.as_slice()),
            ("evidence/runs/a/garbage.json", garbage.as_slice()),
        ];
        for (p, b) in files {
            r.write(p, b);
        }
        r.record("evidence/runs/a/run-record.json", "a", &files);
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!((n, raw), (4, 2), "DENY: none is raw: {:?}", f.errors);
        for (p, _) in files {
            assert!(f.has(&format!("{p}: not JSON")), "{p}: {:?}", f.errors);
        }
    }

    #[test]
    fn ct_ws_40_a_listed_entry_with_a_dot_prefixed_component_grants_nothing() {
        let r = Repo::new("dotdir");
        r.write("evidence/runs/a/.h/x.json", PROVENANCE);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/.h/x.json", PROVENANCE)],
        );
        let (f, _, raw) = collect(&r.root, "evidence").unwrap();
        assert!(
            raw == 2
                && f.has(
                    "raw_result evidence/runs/a/.h/x.json: component `.h` is not a plain name"
                ),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_an_lfs_entry_is_checked_for_presence_only() {
        let listed: &[u8] = b"the real content";
        let pointer: &[u8] = b"version https://git-lfs.github.com/spec/v1";
        // PRESERVE: under a component named exactly `lfs`, other bytes (an unsmudged pointer) pass the whole run
        let r = Repo::new("lfs");
        r.write("evidence/runs/a/lfs/raw.bin", pointer);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/lfs/raw.bin", listed)],
        );
        let f = r.findings("evidence");
        assert!(f.ok(), "PRESERVE: {:?}", f.errors);
        // DENY: the same entry outside `lfs/`, and under a component that merely contains `lfs`
        for p in ["evidence/runs/a/raw.bin", "evidence/runs/a/xlfs/raw.bin"] {
            let r = Repo::new("nolfs");
            r.write(p, pointer);
            r.record("evidence/runs/a/run-record.json", "a", &[(p, listed)]);
            let f = r.findings("evidence");
            assert!(
                f.has(&format!("raw_result {p}: bytes or sha256 differ")),
                "{p}: {:?}",
                f.errors
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn ct_ws_40_walk_mode_reports_every_symlink_and_skips_no_directory() {
        use std::os::unix::fs::symlink;
        let bad: &[u8] = br#"{"schema":"nv-stx.evidence.run.v1","x":1}"#;
        // (a) a symlinked .json, (b) a symlinked directory holding one, (c) a dangling symlink
        let r = Repo::new("walk-sym");
        r.write("outside/bad.json", bad);
        symlink(
            r.root.join("outside/bad.json"),
            r.root.join("evidence/runs/a/l.json"),
        )
        .unwrap();
        symlink(r.root.join("outside"), r.root.join("evidence/runs/b")).unwrap();
        symlink(
            r.root.join("outside/none.json"),
            r.root.join("evidence/runs/a/d.json"),
        )
        .unwrap();
        let f = r.findings("evidence");
        for p in [
            "evidence/runs/a/l.json",
            "evidence/runs/b",
            "evidence/runs/a/d.json",
        ] {
            assert!(
                f.has(&format!(
                    "CT-WS-40: {p}: a symlink under evidence is never validated; rejected"
                )),
                "DENY {p}: {:?}",
                f.errors
            );
        }
        assert!(!run(&r.root, "evidence").unwrap());
        // (d) a directory `walk` would skip by name
        let r = Repo::new("walk-build");
        r.write("evidence/x/build/bad.json", bad);
        let f = r.findings("evidence");
        assert!(
            f.has("evidence/x/build/bad.json: "),
            "DENY build/: {:?}",
            f.errors
        );
        // (e) the validated path is itself a symlinked directory holding only a valid record: the refusal is the only
        // finding, so following the link would have passed
        let r = Repo::new("walk-base");
        r.write(
            "outside2/r.json",
            &serde_json::to_vec(&fixture("run-record.valid.json")).unwrap(),
        );
        symlink(r.root.join("outside2"), r.root.join("evidence/lnk")).unwrap();
        let f = r.findings("evidence/lnk");
        assert_eq!(
            f.errors,
            vec![
                "CT-WS-40: evidence/lnk: the path is (or lies under) a symlink; not read"
                    .to_owned()
            ],
            "DENY base"
        );
        // an absolute path and a `..` path are refused
        let f = r.findings("/etc");
        assert!(
            f.has("CT-WS-40: /etc: an absolute path; not read"),
            "{:?}",
            f.errors
        );
        let f = r.findings("evidence/../evidence");
        assert!(f.has("a `..` component; not read"), "{:?}", f.errors);
    }

    #[test]
    fn ct_ws_40_a_lister_in_a_directory_named_build_still_lists() {
        // PRESERVE: the listing check walks every directory name, as `collect` does
        let r = Repo::new("lister-build");
        r.write("evidence/runs/build/result.json", GUARD_RESULT);
        let mut v = r.record_value("build", &[]);
        v["raw_results"] = serde_json::json!([{
            "path": "evidence/runs/build/result.json",
            "sha256": nv_stx_testkit::runner::sha256_hex(GUARD_RESULT),
            "bytes": GUARD_RESULT.len(),
        }]);
        r.write(
            "evidence/runs/build/run-record.json",
            serde_json::to_string_pretty(&v).unwrap().as_bytes(),
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert!(f.ok() && (n, raw) == (2, 3), "{:?}", f.errors);
    }

    #[cfg(unix)]
    #[test]
    fn ct_ws_16_only_a_real_verification_manifest_counts() {
        use std::os::unix::fs::symlink;
        let r = Repo::new("ws16");
        let manifest = serde_json::to_vec(&fixture("verification-manifest.valid.json")).unwrap();
        let mut v9 = fixture("verification-manifest.valid.json");
        v9["schema"] = serde_json::json!("nv-stx.evidence.verification-manifest.v9");
        let mut near = fixture("verification-manifest.valid.json");
        near["schema"] = serde_json::json!(" nv-stx.evidence.verification-manifest.v1");
        r.write("evidence/verification/2026/m.json", &manifest);
        r.write(
            "evidence/verification/2026/rr.json",
            &serde_json::to_vec(&fixture("run-record.valid.json")).unwrap(),
        );
        r.write(
            "evidence/verification/2026/v9.json",
            &serde_json::to_vec(&v9).unwrap(),
        );
        r.write(
            "evidence/verification/2026/near.json",
            &serde_json::to_vec(&near).unwrap(),
        );
        r.write("evidence/verification/2026/bad.json", b"{ not json");
        r.write("outside3/m.json", &manifest);
        symlink(
            r.root.join("evidence/verification/2026/m.json"),
            r.root.join("evidence/verification/2026/link.json"),
        )
        .unwrap();
        symlink(
            r.root.join("outside3"),
            r.root.join("evidence/verification/lnk"),
        )
        .unwrap();
        for p in [
            "evidence/verification/2026/rr.json",
            "evidence/verification/2026/v9.json",
            "evidence/verification/2026/near.json",
            "evidence/verification/2026/gone.json",
            "evidence/verification/2026/link.json",
            "evidence/verification/lnk/m.json",
            "evidence/verification/2026/bad.json",
            "evidence/verification/../verification/2026/m.json",
            "evidence/runs/a/run-record.json",
        ] {
            assert!(
                !has_manifest(&r.root, &["crates/x/src/lib.rs".to_owned(), p.to_owned()]),
                "DENY: {p} is not a verification manifest"
            );
        }
        // PRESERVE: the real manifest counts, alone and among other changed paths
        assert!(has_manifest(
            &r.root,
            &["evidence/verification/2026/m.json".to_owned()]
        ));
        let changed = [
            "crates/x/src/lib.rs".to_owned(),
            "evidence/verification/2026/rr.json".to_owned(),
            "evidence/verification/2026/m.json".to_owned(),
        ];
        assert_eq!(
            manifests_counted(&r.root, &changed),
            vec!["evidence/verification/2026/m.json"]
        );
    }
}
