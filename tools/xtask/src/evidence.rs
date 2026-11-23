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
    /// Optional pin (SEAM-01 0.74): the SHA-256 of the file's bytes, lower-case hex. A pinned entry applies only to
    /// those bytes; any edit voids it, and the record is validated again.
    #[serde(default)]
    pub sha256: Option<String>,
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
    // Fail closed: a pin that is not 64 lower-case hex digits could never match, and would void its entry silently;
    // and a second entry for the same path and schema would shadow (or be shadowed by) a pinned one.
    let mut seen = std::collections::BTreeSet::new();
    for x in &e.exempt {
        if !seen.insert((x.path.as_str(), x.schema.as_str())) {
            anyhow::bail!(
                "{}: two exemptions for {} with schema {}; one entry per path and schema",
                p.display(),
                x.path,
                x.schema
            );
        }
        if let Some(pin) = &x.sha256
            && (pin.len() != 64
                || !pin
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        {
            anyhow::bail!(
                "{}: exemption for {}: sha256 `{pin}` is not 64 lower-case hex digits",
                p.display(),
                x.path
            );
        }
    }
    Ok(e.exempt)
}

/// Validates one record unless a named exemption matches its exact path and schema ID and, when the entry is pinned,
/// the SHA-256 of `data`. A pinned entry whose pin differs is void: that is an error, and the record is validated too.
pub fn validate_or_exempt(
    at: &str,
    v: &serde_json::Value,
    data: &[u8],
    exemptions: &[Exemption],
    f: &mut Findings,
) {
    let schema = v.get("schema").and_then(|s| s.as_str()).unwrap_or_default();
    if let Some(e) = exemptions
        .iter()
        .find(|e| e.path == at && e.schema == schema)
    {
        let actual = nv_stx_testkit::runner::sha256_hex(data);
        match &e.sha256 {
            // CT-WS-40: a pinned exemption covers only the bytes it was written for.
            Some(pin) if *pin != actual => f.err(format!(
                "CT-WS-40: {at}: exemption pin sha256 {pin} does not match the file ({actual}); the exemption is void"
            )),
            _ => {
                f.warn(format!(
                    "{at}: named exemption ({}); until {}",
                    e.reason, e.until
                ));
                return;
            }
        }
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

/// The kind of a file under `evidence/` (SEAM-01 0.74, §3.21), decided once, case-sensitively, from its file name.
/// Every file under `evidence/` has one; an `Unclassified` file is an error, and adding a kind is a SEAM-01 change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileKind {
    /// A `.json` record (or a listed raw `.json`).
    Json,
    /// A `.json.raw`: read as a record when it names one (`names_record`), else raw output.
    JsonRaw,
    /// A `benchmark.toml` definition (CT-WS-45).
    Benchmark,
    /// A `.nvx` package: binary, never read as text.
    Package,
    /// A `.md` document (a README): not content-scanned, since it may quote a record's `schema` line.
    Document,
    /// A digest list: a name ending in `SHA256SUMS`, or `.check`, `.redacted`, `.unredacted`.
    DigestList,
    /// Raw tool output of a listed extension.
    RawOutput,
    /// Anything else: an error.
    Unclassified,
}

/// The raw-output extensions (`FileKind::RawOutput`), exactly the kinds committed evidence holds (SEAM-01 0.74; the
/// bench kinds from `zst` on were committed by the 7 November 2026 A/B records while the train's pilot steps did not
/// run `evidence validate`).
pub const RAW_OUTPUT_EXTENSIONS: [&str; 23] = [
    "txt", "stdout", "stderr", "raw", "log", "tsv", "jsonl", "sh", "out", "py", "hex", "toml",
    "run", "yaml", "bin", "zst", "err", "diff", "patch", "disk", "t0", "deny", "allow",
];

/// Raw-output files known by their whole name, for tool output written to a dotfile with no stem (warp's host list).
pub const RAW_OUTPUT_NAMES: [&str; 1] = [".warp-hosts"];

impl FileKind {
    /// The kind of a file named `name` (the last path component), matched case-sensitively.
    pub fn of(name: &str) -> FileKind {
        if name == "benchmark.toml" {
            return FileKind::Benchmark;
        }
        if name.ends_with(".json.raw") {
            return FileKind::JsonRaw;
        }
        if name.ends_with(".json") {
            return FileKind::Json;
        }
        if name.ends_with(".nvx") {
            return FileKind::Package;
        }
        if name.ends_with(".md") {
            return FileKind::Document;
        }
        if name.ends_with("SHA256SUMS")
            || [".check", ".redacted", ".unredacted", ".sha256"]
                .iter()
                .any(|s| name.ends_with(s))
        {
            return FileKind::DigestList;
        }
        if RAW_OUTPUT_NAMES.contains(&name) {
            return FileKind::RawOutput;
        }
        match name.rsplit_once('.') {
            Some((stem, ext)) if !stem.is_empty() && RAW_OUTPUT_EXTENSIONS.contains(&ext) => {
                FileKind::RawOutput
            }
            _ => FileKind::Unclassified,
        }
    }
}

/// CT-WS-40 (SEAM-01 0.74): a JSON value names a SEAM-01 record when it is an object whose `schema` is a string in a
/// record namespace (after `normalize_id`), or a non-string `schema`, or that has a near-miss `schema` key.
fn names_record(v: &serde_json::Value) -> bool {
    let Some(o) = v.as_object() else {
        return false;
    };
    if !near_miss_keys(v).is_empty() {
        return true;
    }
    match o.get("schema") {
        None => false,
        Some(serde_json::Value::String(s)) => in_record_namespace(s),
        Some(_) => true,
    }
}

/// The first JSON value of `data` after an optional UTF-8 byte-order mark and leading whitespace, as a lenient reader
/// sees it.
fn lenient_first_value(data: &[u8]) -> Option<serde_json::Value> {
    let d = data.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(data);
    serde_json::Deserializer::from_slice(d)
        .into_iter::<serde_json::Value>()
        .next()?
        .ok()
}

/// A `schema` key whose value names a record namespace, on a line already lower-cased with the `is_invisible`
/// characters removed. Quotes may repeat (a TOML `"""` string).
/// `None` only if the constant pattern failed to compile; the scan then fails closed (every line is reported).
static RECORD_SCHEMA_LINE: std::sync::LazyLock<Option<regex::Regex>> =
    std::sync::LazyLock::new(|| {
        regex::Regex::new(r#"["']*schema["']*\s*[:=]\s*["']*\s*nv-stx\.(evidence|workspace)\."#)
            .ok()
    });

/// The longest line prefix the content scan keeps (1 MiB); the rest of a longer line is read and dropped, so memory
/// stays bounded on a binary file under `lfs/` with no newline.
const MAX_SCANNED_LINE: usize = 1 << 20;

/// The character the escape at the start of `s` (which starts with a backslash) names, and the escape's length in
/// bytes: `\u` and four hex digits (a UTF-16 surrogate pair as two such escapes, as JSON writes an astral character),
/// `\u{` one to six hex digits `}`, `\U` and eight hex digits, `\x` and two hex digits, a short escape naming a control
/// character (`\t \n \r \0 \b \f \a \v \e \N`), or `\"` (SEAM-01 0.76: a record serialised in a JSON string). `\\` is
/// deliberately not an escape here, so it is never paired: a nested key such as `\"\\u0073chema\"` then decodes to
/// `"\schema"`, which the unanchored `schema` pattern still finds (SEAM-01 0.76, §3.21's stated decoding). `None` when
/// it is none of these or names no character (a lone surrogate, a value past U+10FFFF).
fn escape_at(s: &str) -> Option<(char, usize)> {
    fn hex(s: &str, at: usize, n: usize) -> Option<u32> {
        let d = s.get(at..at.checked_add(n)?)?;
        if d.is_empty() || !d.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        u32::from_str_radix(d, 16).ok()
    }
    match s.as_bytes().get(1)? {
        b'u' if s.as_bytes().get(2) == Some(&b'{') => {
            // at most six digits, so the search for `}` is bounded (never the rest of a 1 MiB line). A byte search:
            // `str::get` on that window fails when byte 10 falls inside a later character (SEAM-01 0.76, nv-stx's LOW-6
            // on #690), and `}` is ASCII, so `3..3 + close` is on character boundaries
            let close = s
                .as_bytes()
                .get(3..s.len().min(10))?
                .iter()
                .position(|&b| b == b'}')?;
            if close > 6 {
                return None;
            }
            Some((char::from_u32(hex(s, 3, close)?)?, close + 4))
        }
        b'u' => {
            let v = hex(s, 2, 4)?;
            if (0xD800..0xDC00).contains(&v) && s.get(6..8) == Some("\\u") {
                let lo = hex(s, 8, 4)?;
                if (0xDC00..0xE000).contains(&lo) {
                    let c = 0x10000 + ((v - 0xD800) << 10) + (lo - 0xDC00);
                    return Some((char::from_u32(c)?, 12));
                }
            }
            Some((char::from_u32(v)?, 6))
        }
        b'U' => Some((char::from_u32(hex(s, 2, 8)?)?, 10)),
        b'x' => Some((char::from_u32(hex(s, 2, 2)?)?, 4)),
        // the short escapes of JSON, TOML and YAML that name a control character (/check-your-work advisory on
        // 74b0eed56): `"sche\tma"` is a key with a tab inside, and `is_invisible` removes it like a literal tab
        b't' => Some(('\t', 2)),
        b'n' => Some(('\n', 2)),
        b'r' => Some(('\r', 2)),
        b'0' => Some(('\0', 2)),
        b'b' => Some(('\u{8}', 2)),
        b'f' => Some(('\u{c}', 2)),
        b'a' => Some(('\u{7}', 2)),
        b'v' => Some(('\u{b}', 2)),
        b'e' => Some(('\u{1b}', 2)),
        b'N' => Some(('\u{85}', 2)),
        // CT-WS-40 (SEAM-01 0.76; nv-stx's LOW-7 on #690): `{\"schema\":\"nv-stx.evidence.run.v1\"}` in a log line
        b'"' => Some(('"', 2)),
        _ => None,
    }
}

/// CT-WS-40 (SEAM-01 0.74; nv-stx's MED-1 on #690): `text` with every `escape_at` escape decoded, as a JSON, TOML,
/// YAML or Rust string reader would decode it, so an escaped `schema` key or value is found on any line, not only on
/// a whole-line JSON value. An escape that names no character is kept as written, and so is every `\\` (unpaired, by
/// decision: SEAM-01 0.76); nothing else changes. One level is decoded: a nested record whose value carries its own
/// escape (`\"nv-stx\\u002eevidence…\"`) is not found (a stated, owed limit).
fn decode_escapes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(i) = rest.find('\\') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        match escape_at(rest) {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('\\');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

/// Whether one line of a non-record file holds a SEAM-01 record (`record_lines`). The `schema` pattern is tried on the
/// line as written and with its escapes decoded (`decode_escapes`), each with the `is_invisible` characters removed
/// and lower-cased.
fn is_record_line(line: &[u8]) -> bool {
    let text = String::from_utf8_lossy(line);
    let json_record = serde_json::from_str::<serde_json::Value>(&text)
        .ok()
        .is_some_and(|v| names_record(&v));
    let schema_line = |t: &str| {
        let kept: String = t.chars().filter(|c| !is_invisible(*c)).collect();
        RECORD_SCHEMA_LINE
            .as_ref()
            .is_none_or(|re| re.is_match(&kept.to_lowercase()))
    };
    json_record
        || schema_line(&text)
        || (text.contains('\\') && schema_line(&decode_escapes(&text)))
}

/// CT-WS-40 (SEAM-01 0.74): the 1-based numbers of the lines of a non-record file that hold a SEAM-01 record: a line
/// that is one strict JSON object naming a record (`names_record`, so `\u` escapes are decoded), or a line holding a
/// `schema` key whose value names a record namespace once the `is_invisible` characters are removed and the line is
/// lower-cased. The scan is per line: a key and its value on different lines are not found (a stated limit); only the
/// first `MAX_SCANNED_LINE` bytes of a line are scanned.
fn record_lines<R: std::io::BufRead>(mut r: R) -> std::io::Result<Vec<usize>> {
    let mut hits = Vec::new();
    let mut line = Vec::new();
    let mut no = 0usize;
    loop {
        let buf = r.fill_buf()?;
        if buf.is_empty() {
            if !line.is_empty() {
                no += 1;
                if is_record_line(&line) {
                    hits.push(no);
                }
            }
            return Ok(hits);
        }
        let (part, used, ends) = match buf.iter().position(|b| *b == b'\n') {
            Some(i) => (&buf[..i], i + 1, true),
            None => (buf, buf.len(), false),
        };
        let room = MAX_SCANNED_LINE.saturating_sub(line.len());
        line.extend_from_slice(&part[..part.len().min(room)]);
        r.consume(used);
        if ends {
            no += 1;
            if is_record_line(&line) {
                hits.push(no);
            }
            line.clear();
        }
    }
}

/// CT-WS-40 (SEAM-01 0.74): scans the non-record file `p` (shown as `at`, of kind `label`) and reports each record line.
fn scan_non_record(p: &Path, at: &str, label: &str, f: &mut Findings) -> Result<()> {
    let file = std::fs::File::open(p).with_context(|| format!("reading {}", p.display()))?;
    let lines = record_lines(std::io::BufReader::new(file))
        .with_context(|| format!("reading {}", p.display()))?;
    for l in lines {
        f.err(format!(
            "CT-WS-40: {at}:{l}: a SEAM-01 record schema in a .{label} file; a record lives in a .json file (or \
             benchmark.toml)"
        ));
    }
    Ok(())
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

/// Validates every `.json` (and `benchmark.toml`) under `path`, every `.json.raw` that names a record (`names_record`),
/// the kind and content of every file under `evidence/` (`FileKind`, SEAM-01 0.74), and the INV-WS-39 size rule. A
/// `.json` that a run record lists as a raw file (`is_listed_raw`) is counted apart and not read as a record. Returns
/// the findings, the number of records read and the number of listed raw files.
pub fn collect(root: &Path, path: &str) -> Result<(Findings, usize, usize)> {
    collect_gate(root, path, None)
}

/// The gates `cargo xtask evidence validate --gate <gate>` applies on top of validation (WP-D4-02 task 4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gate {
    /// Every run record under the path must be able to stand for a production-gate CT
    /// (`nv_stx_testkit::evidence::production_gate_errors`).
    Production,
}

impl Gate {
    /// The gate a `--gate` value names, if any.
    pub fn parse(s: &str) -> Option<Self> {
        (s == "production").then_some(Self::Production)
    }
}

/// WP-D4-02 task 4: the arguments of `evidence validate` after `validate`: at most one PATH (default `evidence`) and at
/// most one `--gate <gate>`, in either order. Anything else (an unknown flag, a second path, a repeated or missing
/// gate) is refused, so a gate is never silently dropped and the run never fails open.
pub fn validate_args(args: &[String]) -> Result<(Option<Gate>, String)> {
    let mut gate = None;
    let mut path: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == "--gate" {
            let g = it.next().and_then(|g| Gate::parse(g)).ok_or_else(|| {
                anyhow::anyhow!("evidence validate --gate needs a gate: production")
            })?;
            if gate.replace(g).is_some() {
                anyhow::bail!("evidence validate: --gate given twice");
            }
        } else if a.starts_with('-') {
            anyhow::bail!("evidence validate: unknown argument `{a}`");
        } else if path.replace(a.clone()).is_some() {
            anyhow::bail!("evidence validate: one PATH only (got a second: `{a}`)");
        }
    }
    Ok((gate, path.unwrap_or_else(|| "evidence".to_owned())))
}

/// WP-D4-02 task 4: applies `gate` to one JSON value; true when it was a run record (the only kind a gate reads).
pub fn gate_check(at: &str, v: &serde_json::Value, gate: Gate, f: &mut Findings) -> bool {
    if v.get("schema").and_then(|s| s.as_str()) != Some(RUN_RECORD) {
        return false;
    }
    match (gate, nv_stx_testkit::evidence::parse(v)) {
        (Gate::Production, Ok(r)) => {
            for e in nv_stx_testkit::evidence::production_gate_errors(&r) {
                f.err(format!("{at}: production gate: {e}"));
            }
        }
        (Gate::Production, Err(e)) => f.err(format!("{at}: production gate: {e}")),
    }
    true
}

/// `collect` with an optional gate: every run record is also checked against `gate`, and a gated path that holds
/// no run record is an error (nothing was gated, never a pass).
pub fn collect_gate(
    root: &Path,
    path: &str,
    gate: Option<Gate>,
) -> Result<(Findings, usize, usize)> {
    let mut gated = 0usize;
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
    // CT-WS-40 (SEAM-01 0.74): a path that does not exist validates nothing, and that is an error, never a pass.
    if std::fs::symlink_metadata(&base).is_err() {
        f.err(format!(
            "CT-WS-40: {path}: does not exist; nothing validated"
        ));
        return Ok((f, 0, 0));
    }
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
    for p in &files {
        let at = rel(root, p);
        // CT-WS-40 (SEAM-01 0.74): `FileKind::of` is the one place a file's kind is decided; a name that is not UTF-8
        // has no kind.
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        let in_evidence = at.starts_with("evidence/");
        match FileKind::of(name) {
            FileKind::Json => {
                let data = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                let v = serde_json::from_slice::<serde_json::Value>(&data);
                if is_listed_raw(&at, &data, v.as_ref().ok(), &listed) {
                    raw += 1;
                    continue;
                }
                n += 1;
                match v {
                    Ok(v) => {
                        validate_or_exempt(&at, &v, &data, &exemptions, &mut f);
                        if let Some(g) = gate {
                            gated += usize::from(gate_check(&at, &v, g, &mut f));
                        }
                    }
                    Err(e) => f.err(format!("{at}: not JSON: {e}")),
                }
            }
            // CT-WS-40: a `.json.raw` that names a record (strictly, or in the first value a lenient reader sees) is a
            // record, validated like a `.json`; being listed by a run record never makes it raw. Any other one is raw
            // output, content-scanned under `evidence/`.
            FileKind::JsonRaw => {
                let data = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
                let v = serde_json::from_slice::<serde_json::Value>(&data);
                let names = match &v {
                    Ok(v) => names_record(v),
                    Err(_) => lenient_first_value(&data).is_some_and(|v| names_record(&v)),
                };
                if names {
                    n += 1;
                    match v {
                        Ok(v) => {
                            validate_or_exempt(&at, &v, &data, &exemptions, &mut f);
                            if let Some(g) = gate {
                                gated += usize::from(gate_check(&at, &v, g, &mut f));
                            }
                        }
                        Err(e) => f.err(format!("{at}: not JSON: {e}")),
                    }
                } else if in_evidence {
                    scan_non_record(p, &at, "json.raw", &mut f)?;
                }
            }
            FileKind::DigestList | FileKind::RawOutput if in_evidence => {
                let label = name.rsplit_once('.').map_or(name, |(_, e)| e);
                scan_non_record(p, &at, label, &mut f)?;
            }
            FileKind::Unclassified if in_evidence => f.err(format!(
                "CT-WS-40: {at}: an unclassified file kind; a record lives in .json, raw output needs a kind SEAM-01 \
                 §3.21 lists"
            )),
            // Benchmarks are read below; packages and documents are never content-scanned (stated limits); outside
            // `evidence/` only `.json` and `.json.raw` are read.
            _ => {}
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
    if gate.is_some() && gated == 0 {
        f.err(format!(
            "{path}: --gate given but no run record found; nothing was gated"
        ));
    }
    Ok((f, n, raw))
}

/// Entry point of `cargo xtask evidence validate <path>`: `collect`, then the summary and the report.
pub fn run(root: &Path, path: &str) -> Result<bool> {
    run_gate(root, path, None)
}

/// `cargo xtask evidence validate [--gate production] <path>`: `run` with an optional gate (WP-D4-02 task 4).
pub fn run_gate(root: &Path, path: &str, gate: Option<Gate>) -> Result<bool> {
    let (f, n, raw) = collect_gate(root, path, gate)?;
    #[allow(clippy::print_stdout)]
    {
        println!("evidence validate: {n} record(s), {raw} listed raw file(s) under {path}");
    }
    Ok(f.report("evidence validate"))
}

/// Outcomes of a consumer run that carry data: a run that ended `NoData`, `HarnessFailure` or `Unsupported` reran
/// nothing (SEAM-01 INV-WS-25), so it never stands for a rerun.
const RERUN_OUTCOMES: &[&str] = &["Pass", "ProductFailure"];

/// The regression consumers (`consumers --since` entries, `{id, rerun, ...}`) that `m` does not rerun: none of its
/// `consumer_runs` with a data-bearing outcome ([`RERUN_OUTCOMES`]) names the consumer's `id` or its `rerun` command.
/// Returns each missing consumer's `(id, rerun)`.
pub fn missing_consumers(
    required: &[serde_json::Value],
    m: &VerificationManifest,
) -> Vec<(String, String)> {
    let field = |c: &serde_json::Value, k: &str| c[k].as_str().unwrap_or_default().to_owned();
    required
        .iter()
        .map(|c| (field(c, "id"), field(c, "rerun")))
        .filter(|(id, rerun)| {
            !m.consumer_runs.iter().any(|r| {
                RERUN_OUTCOMES.contains(&r.outcome.as_str())
                    && (r.test == *id || (!rerun.is_empty() && r.test == *rerun))
            })
        })
        .collect()
}

/// Entry point of `cargo xtask evidence validate <path> --since <rev>` (WP-D3-01, the plan's falsification row:
/// "removing a consumer from the manifest must fail the gate"): `run`'s checks, plus every verification manifest under
/// `path` must rerun each regression consumer `cargo xtask consumers --since <rev>` lists (SEAM-01 INV-WS-27). The
/// required set comes from the branch's own diff, not from the manifest's `modified_files`, so a manifest cannot
/// narrow it. A path holding no verification manifest is an error, never a pass.
pub fn run_since(root: &Path, path: &str, rev: &str) -> Result<bool> {
    let (mut f, n, raw) = collect(root, path)?;
    let required = crate::consumers::since(root, rev)?.consumers;
    let mut manifests = 0usize;
    let base = root.join(path);
    if path_refusal(root, path).is_none() && std::fs::symlink_metadata(&base).is_ok() {
        let files = if base.is_file() {
            vec![base.clone()]
        } else {
            walk_all(&base)
        };
        for p in files
            .iter()
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
        {
            let at = rel(root, p);
            let Some(v) = std::fs::read(p)
                .ok()
                .and_then(|d| serde_json::from_slice::<serde_json::Value>(&d).ok())
            else {
                continue;
            };
            if v.get("schema").and_then(|s| s.as_str()) != Some(VERIFICATION_MANIFEST) {
                continue;
            }
            // a manifest that does not parse is already an error from `collect`
            let Ok(m) = serde_json::from_value::<VerificationManifest>(v) else {
                continue;
            };
            manifests += 1;
            // SEAM-01 INV-WS-27: a change reruns every regression consumer its diff reaches
            for (id, rerun) in missing_consumers(&required, &m) {
                f.err(format!(
                    "INV-WS-27: {at}: regression consumer `{id}` is reached by the changes since {rev} but no \
                     consumer run with data names it (nor `{rerun}`); rerun it and record the run"
                ));
            }
        }
    }
    if manifests == 0 {
        f.err(format!(
            "evidence validate --since: no verification manifest under {path}; nothing checked against {rev}"
        ));
    }
    #[allow(clippy::print_stdout)]
    {
        println!(
            "evidence validate: {n} record(s), {raw} listed raw file(s) under {path}; {manifests} manifest(s) checked \
             against {} regression consumer(s) since {rev}",
            required.len()
        );
    }
    Ok(f.report("evidence validate"))
}

/// WP-D4-02 task 6: the group a run lands in when none of its `qualifies` entries names a stage work package.
pub const NO_GATE: &str = "no gate";

/// WP-D4-02 task 6: the gate a qualified work package counts for (`WP-D0-03` -> `G-D0`), from its stage code; `None`
/// for anything that is not `WP-<M0|D0..D4>-<digits>`.
pub fn gate_of(wp: &str) -> Option<String> {
    let (stage, num) = wp.strip_prefix("WP-")?.split_once('-')?;
    let known = matches!(stage, "M0" | "D0" | "D1" | "D2" | "D3" | "D4");
    (known && !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit()))
        .then(|| format!("G-{stage}"))
}

/// WP-D4-02 task 6: one NO DATA or harness-failure run, listed once per gate it qualifies for.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnscoredRun {
    pub gate: String,
    pub run_id: String,
    pub outcome: &'static str,
    pub path: String,
}

/// What [`run_records`] returns: the parsed records with their repository paths, the run records read, the unparsed.
pub type RunRecords = (
    Vec<(String, nv_stx_testkit::evidence::RunRecord)>,
    usize,
    Vec<String>,
);

/// The published run records (`.json`, schema `RUN_RECORD`) under `path`, as `(repository path, record)`, with the
/// count of run records read and the paths of those that do not parse (reported by the callers, never skipped). A
/// `.json.raw` is never read: an unpublished record is not evidence. `cmd` names the caller in errors.
pub fn run_records(root: &Path, path: &str, cmd: &str) -> Result<RunRecords> {
    if let Some(why) = path_refusal(root, path) {
        anyhow::bail!("{cmd}: {path}: {why}; not read");
    }
    let base = root.join(path);
    if std::fs::symlink_metadata(&base).is_err() {
        anyhow::bail!("{cmd}: {path}: does not exist; nothing listed");
    }
    let files = if base.is_file() {
        vec![base.clone()]
    } else {
        walk_all(&base)
    };
    let (mut out, mut records, mut unparsed) = (Vec::new(), 0usize, Vec::new());
    for p in &files {
        let name = p.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if FileKind::of(name) != FileKind::Json {
            continue;
        }
        let at = rel(root, p);
        let data = std::fs::read(p).with_context(|| format!("reading {}", p.display()))?;
        let Ok(v) = serde_json::from_slice::<serde_json::Value>(&data) else {
            continue; // not JSON: `evidence validate` reports it; these lists read run records only
        };
        if v.get("schema").and_then(|s| s.as_str()) != Some(RUN_RECORD) {
            continue;
        }
        records += 1;
        match nv_stx_testkit::evidence::parse(&v) {
            Ok(r) => out.push((at, r)),
            Err(_) => unparsed.push(at),
        }
    }
    Ok((out, records, unparsed))
}

/// WP-D4-02 task 5: one cell of the qualification matrix (CT x profile x gate x outcome), for one run.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatrixRow {
    /// The CT a `ct` run covers, or the item a qualification run qualifies.
    pub item: String,
    /// The test level, and for a card run its card model and mode (`real-card/BlueField-3/development`).
    pub profile: String,
    /// [`gate_of`] the run's `qualifies` work packages, or [`NO_GATE`].
    pub gate: String,
    /// The recorded outcome.
    pub outcome: String,
    /// The run.
    pub run_id: String,
}

/// The profile column of a run: its level, and for a run with a target, the card model and mode (`?` when absent).
pub fn profile_of(r: &nv_stx_testkit::evidence::RunRecord) -> String {
    let level = serde_json::to_value(r.level)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "?".to_owned());
    match &r.target {
        None => level,
        Some(t) => format!(
            "{level}/{}/{}",
            t.card_model.as_deref().unwrap_or("?"),
            t.mode.as_deref().unwrap_or("?")
        ),
    }
}

/// WP-D4-02 task 5 (§9.8.10; feeds the qualification manifest, OD-MGT-23): the rows of every run record under `path`:
/// one per (CT or qualified item) x gate. Returns the rows (sorted by item, profile, gate, outcome, run), the run
/// records read and the unparsed ones.
pub fn matrix_rows(root: &Path, path: &str) -> Result<(Vec<MatrixRow>, usize, Vec<String>)> {
    let (parsed, records, unparsed) = run_records(root, path, "evidence matrix")?;
    let mut rows = Vec::new();
    for (_, r) in parsed {
        let outcome = serde_json::to_value(r.outcome)
            .ok()
            .and_then(|v| v.as_str().map(str::to_owned))
            .unwrap_or_else(|| "?".to_owned());
        let profile = profile_of(&r);
        let mut gates: std::collections::BTreeSet<String> =
            r.qualifies.iter().filter_map(|w| gate_of(w)).collect();
        if gates.is_empty() {
            gates.insert(NO_GATE.to_owned());
        }
        let items: &[String] = if r.ct_ids.is_empty() {
            &r.qualifies
        } else {
            &r.ct_ids
        };
        for item in items {
            for gate in &gates {
                rows.push(MatrixRow {
                    item: item.clone(),
                    profile: profile.clone(),
                    gate: gate.clone(),
                    outcome: outcome.clone(),
                    run_id: r.run_id.clone(),
                });
            }
        }
    }
    rows.sort();
    Ok((rows, records, unparsed))
}

/// `cargo xtask evidence matrix [PATH]` (default `evidence/runs`): the qualification matrix as tab-separated
/// `item profile gate outcome run_id` rows, then the outcome counts per gate. Fails (exit 1) when a run record under
/// PATH does not parse.
pub fn run_matrix(root: &Path, args: &[String]) -> Result<bool> {
    let path = match args {
        [] => "evidence/runs".to_owned(),
        [p] if !p.starts_with('-') => p.clone(),
        _ => anyhow::bail!("evidence matrix: usage: evidence matrix [PATH]"),
    };
    let (rows, records, unparsed) = matrix_rows(root, &path)?;
    let mut per_gate: std::collections::BTreeMap<&str, std::collections::BTreeMap<&str, usize>> =
        std::collections::BTreeMap::new();
    #[allow(clippy::print_stdout)]
    {
        println!("item\tprofile\tgate\toutcome\trun_id");
        for r in &rows {
            println!(
                "{}\t{}\t{}\t{}\t{}",
                r.item, r.profile, r.gate, r.outcome, r.run_id
            );
            *per_gate
                .entry(&r.gate)
                .or_default()
                .entry(&r.outcome)
                .or_default() += 1;
        }
        for (gate, counts) in &per_gate {
            let c: Vec<String> = counts.iter().map(|(o, n)| format!("{o} {n}")).collect();
            println!("== {gate}: {}", c.join(", "));
        }
        for u in &unparsed {
            println!("UNPARSED\t{u}");
        }
        println!(
            "evidence matrix: {} row(s) from {records} run record(s) under {path}; {} unparsed",
            rows.len(),
            unparsed.len()
        );
    }
    let (links, broken) = platform_links(root)?;
    #[allow(clippy::print_stdout)]
    {
        println!("== platform matrix rows ({PLATFORM_ROWS}; SEAM-26 INV-NVP-10)");
        println!("row\tclaim\tverdict\trun");
        for l in &links {
            println!("{}\t{}\t{}\t{}", l.row, l.claim, l.verdict, l.run);
        }
        println!(
            "evidence matrix: {} platform claim link(s); {broken} broken",
            links.len()
        );
    }
    Ok(unparsed.is_empty() && broken == 0)
}

/// Where the platform matrix row instances live (SEAM-26 §3.13; `.json.raw`, read here as rows, never as run records).
pub const PLATFORM_ROWS: &str = "evidence/bom/matrix";

/// WP-D4-02 task 5, the PlatformMatrixRow half: one evidence link of a row's claim, or a claim with none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformLink {
    /// The row's slug (or its file name when the row does not parse).
    pub row: String,
    /// The claim.
    pub claim: String,
    /// `linked <outcome> <level>`, `unlinked`, or `broken: <why>`.
    pub verdict: String,
    /// The linked record's path, or `-`.
    pub run: String,
}

/// WP-D4-02 task 5 (§9.8.10: the matrix "links physical evidence to each PlatformMatrixRow claim", SEAM-26 INV-NVP-10):
/// every evidence link of every row under [`PLATFORM_ROWS`] resolved against the run record it names. A link is
/// `broken` when it has no path, the file is missing or outside the tree, its sha256 is not the link's `run_record`, it
/// is not a parsable run record, it claims `physical` for a record below card level, it backs a production row with a
/// record not recorded in production mode, or its claim is not on the row. A claim with no link is `unlinked`, and
/// broken on a `qualified` row. Returns the links (sorted) and the broken count.
pub fn platform_links(root: &Path) -> Result<(Vec<PlatformLink>, usize)> {
    let dir = root.join(PLATFORM_ROWS);
    let mut files: Vec<std::path::PathBuf> = match std::fs::read_dir(&dir) {
        Ok(rd) => rd
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.to_string_lossy().ends_with(".json.raw"))
            .collect(),
        Err(_) => Vec::new(),
    };
    files.sort();
    let mut out = Vec::new();
    for f in &files {
        let name = f
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("?")
            .to_owned();
        let row: Option<serde_json::Value> = std::fs::read(f)
            .ok()
            .and_then(|d| serde_json::from_slice(&d).ok())
            .filter(|v: &serde_json::Value| {
                v["schema"]
                    .as_str()
                    .is_some_and(|s| s.starts_with("nv-stx.platform.matrix-row/"))
            });
        let Some(row) = row else {
            out.push(PlatformLink {
                row: name,
                claim: "-".into(),
                verdict: "broken: not a platform matrix row".into(),
                run: "-".into(),
            });
            continue;
        };
        let slug = row["slug"].as_str().unwrap_or(&name).to_owned();
        let production = row["class"].as_str() == Some("production");
        let qualified = row["status"]["state"].as_str() == Some("qualified");
        let claims: Vec<String> = row["claims"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|c| c.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default();
        let links = row["evidence"].as_array().cloned().unwrap_or_default();
        for l in &links {
            let claim = l["claim"].as_str().unwrap_or("?").to_owned();
            let uri = l["uri"].as_str();
            let verdict = link_verdict(root, l, &claims, production);
            out.push(PlatformLink {
                row: slug.clone(),
                claim,
                verdict,
                run: uri.unwrap_or("-").to_owned(),
            });
        }
        for c in &claims {
            if !links
                .iter()
                .any(|l| l["claim"].as_str() == Some(c.as_str()))
            {
                out.push(PlatformLink {
                    row: slug.clone(),
                    claim: c.clone(),
                    verdict: if qualified {
                        "broken: a qualified row's claim has no evidence (INV-NVP-10)".into()
                    } else {
                        "unlinked".into()
                    },
                    run: "-".into(),
                });
            }
        }
    }
    out.sort_by(|a, b| (&a.row, &a.claim, &a.run).cmp(&(&b.row, &b.claim, &b.run)));
    let broken = out
        .iter()
        .filter(|l| l.verdict.starts_with("broken"))
        .count();
    Ok((out, broken))
}

/// The verdict of one evidence link (see [`platform_links`]).
fn link_verdict(root: &Path, l: &serde_json::Value, claims: &[String], production: bool) -> String {
    let claim = l["claim"].as_str().unwrap_or("");
    if !claims.iter().any(|c| c == claim) {
        return "broken: the claim is not on the row".into();
    }
    let Some(uri) = l["uri"].as_str() else {
        return "broken: no uri".into();
    };
    if let Some(why) = path_refusal(root, uri) {
        return format!("broken: {why}");
    }
    let Ok(data) = std::fs::read(root.join(uri)) else {
        return "broken: the record is missing".into();
    };
    if Some(crate::util::sha256_hex(&data).as_str()) != l["run_record"].as_str() {
        return "broken: sha256 is not the link's run_record".into();
    }
    let rec = serde_json::from_slice::<serde_json::Value>(&data)
        .ok()
        .filter(|v| v["schema"].as_str() == Some(RUN_RECORD))
        .and_then(|v| nv_stx_testkit::evidence::parse(&v).ok());
    let Some(r) = rec else {
        return "broken: not a parsable run record".into();
    };
    use nv_stx_testkit::evidence::Level;
    let card = matches!(r.level, Level::RealCard | Level::MultiCard);
    let level = serde_json::to_value(r.level)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "?".into());
    if l["physical"].as_bool() == Some(true) && !card {
        return format!("broken: a physical link to a {level} record");
    }
    let mode = r.target.as_ref().and_then(|t| t.mode.as_deref());
    if production && mode != Some("production") {
        return "broken: a production row backed by a record not in production mode (INV-NVP-10)"
            .into();
    }
    let outcome = serde_json::to_value(r.outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "?".into());
    format!("linked {outcome} {level}")
}

/// WP-D4-02 task 6 (§9.8.10: "publish NO DATA and harness-failure runs as their own list per gate"): every published
/// run record (`.json`, schema `RUN_RECORD`) under `path` whose outcome is `NoData` or `HarnessFailure`, grouped by the
/// gates its `qualifies` work packages name ([`NO_GATE`] when none does). Returns the runs (sorted by gate, then run
/// id), the run records read and the paths of run records that do not parse: the list is never shorter than the
/// records say, so an unreadable one is reported, not skipped. A `.json.raw` is never read: an unpublished record is
/// not evidence.
pub fn unscored_runs(root: &Path, path: &str) -> Result<(Vec<UnscoredRun>, usize, Vec<String>)> {
    let (parsed, records, unparsed) = run_records(root, path, "evidence nodata")?;
    let mut runs = Vec::new();
    for (at, r) in parsed {
        let outcome = match r.outcome {
            nv_stx_testkit::evidence::Outcome::NoData => "NoData",
            nv_stx_testkit::evidence::Outcome::HarnessFailure => "HarnessFailure",
            _ => continue,
        };
        let mut gates: std::collections::BTreeSet<String> =
            r.qualifies.iter().filter_map(|w| gate_of(w)).collect();
        if gates.is_empty() {
            gates.insert(NO_GATE.to_owned());
        }
        for gate in gates {
            runs.push(UnscoredRun {
                gate,
                run_id: r.run_id.clone(),
                outcome,
                path: at.clone(),
            });
        }
    }
    runs.sort();
    Ok((runs, records, unparsed))
}

/// `cargo xtask evidence nodata [PATH]` (default `evidence/runs`): the per-gate list of NO DATA and harness-failure
/// runs. Fails (exit 1) when a run record under PATH does not parse.
pub fn run_nodata(root: &Path, args: &[String]) -> Result<bool> {
    let path = match args {
        [] => "evidence/runs".to_owned(),
        [p] if !p.starts_with('-') => p.clone(),
        _ => anyhow::bail!("evidence nodata: usage: evidence nodata [PATH]"),
    };
    let (runs, records, unparsed) = unscored_runs(root, &path)?;
    #[allow(clippy::print_stdout)]
    {
        let mut gate = "";
        for r in &runs {
            if r.gate != gate {
                gate = &r.gate;
                let n = runs.iter().filter(|x| x.gate == r.gate).count();
                println!("== {gate}: {n} run(s)");
            }
            println!("  {:<15} {}  {}", r.outcome, r.run_id, r.path);
        }
        let mut seen = std::collections::BTreeSet::new();
        let (mut nodata, mut harness) = (0, 0);
        for r in runs.iter().filter(|r| seen.insert(&r.path)) {
            if r.outcome == "NoData" {
                nodata += 1
            } else {
                harness += 1
            }
        }
        for u in &unparsed {
            println!("  UNPARSED        {u}");
        }
        println!(
            "evidence nodata: {nodata} NoData and {harness} HarnessFailure run(s) of {records} run record(s) under {path}; {} unparsed",
            unparsed.len()
        );
    }
    Ok(unparsed.is_empty())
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
    /// WP-D4-02 task 4 DENY (XO, 15 Nov): `--gate` written after the path is honoured, never silently dropped, and the
    /// gated run over a development record fails; every other malformed argument list is refused before anything runs.
    #[test]
    fn validate_args_never_drop_the_gate() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let rec = "evidence/runs/dev0-wp-d0-04-t4-03-enable";
        for order in [
            a(&[rec, "--gate", "production"]),
            a(&["--gate", "production", rec]),
        ] {
            let (gate, path) = validate_args(&order).unwrap();
            assert_eq!(
                (gate, path.as_str()),
                (Some(Gate::Production), rec),
                "{order:?}"
            );
            let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
            let (f, _, _) = collect_gate(&root, &path, gate).unwrap();
            assert!(!f.ok() && f.has("production gate"), "{order:?}: {f:?}");
        }
        assert_eq!(
            validate_args(&a(&[])).unwrap(),
            (None, "evidence".to_owned())
        );
        assert_eq!(validate_args(&a(&[rec])).unwrap(), (None, rec.to_owned()));
        for bad in [
            a(&[rec, "--gate"]),
            a(&[rec, "--gate", "prod"]),
            a(&[rec, "--gate", "production", "--gate", "production"]),
            a(&[rec, "--gates", "production"]),
            a(&[rec, "evidence/runs/other"]),
            a(&["--gate", "production", rec, "x"]),
        ] {
            assert!(validate_args(&bad).is_err(), "{bad:?} was accepted");
        }
    }

    /// WP-D4-02 task 4 ALLOW: a production-mode card record passes the production gate; other record kinds are not
    /// read by it.
    #[test]
    fn production_gate_allow_a_production_record() {
        let mut v = fixture("run-record.valid.json");
        v["target"]["mode"] = serde_json::json!("production");
        v["dev_limitations"] = serde_json::json!(["single-card"]);
        let mut f = Findings::default();
        assert!(gate_check("x", &v, Gate::Production, &mut f));
        assert!(f.ok(), "{f:?}");
        let mut m = Findings::default();
        assert!(!gate_check(
            "m",
            &fixture("verification-manifest.valid.json"),
            Gate::Production,
            &mut m
        ));
        assert!(m.ok());
        assert_eq!(Gate::parse("production"), Some(Gate::Production));
        assert_eq!(Gate::parse("prod"), None);
    }

    /// WP-D4-02 task 4 DENY: the committed valid fixture (a development-mode fsp01 record with a dev-only DOCA) fails
    /// the production gate, while plain validation still passes it; a committed run record (no mode recorded) fails
    /// it through `collect_gate`; and a gated path with no run record is an error, never a pass.
    #[test]
    fn production_gate_deny_development_records_and_empty_paths() {
        let v = fixture("run-record.valid.json");
        assert!(errs(&v).ok());
        let mut f = Findings::default();
        assert!(gate_check("x", &v, Gate::Production, &mut f));
        assert!(f.has("target mode `development`"), "{f:?}");
        assert!(f.has("doca-3.5.0098-dev-only"), "{f:?}");
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let rec = "evidence/runs/dev0-wp-d0-04-t4-03-enable";
        let (plain, _, _) = collect(&root, rec).unwrap();
        let (gated, _, _) = collect_gate(&root, rec, Some(Gate::Production)).unwrap();
        assert!(gated.has("production gate"), "{gated:?}");
        assert!(plain.ok() || !gated.ok());
        let (empty, _, _) = collect_gate(
            &root,
            "schemas/evidence/fixtures/verification-manifest.valid.json",
            Some(Gate::Production),
        )
        .unwrap();
        assert!(empty.has("nothing was gated"), "{empty:?}");
    }

    fn errs(v: &serde_json::Value) -> Findings {
        let mut f = Findings::default();
        validate_value("x", v, &mut f);
        f
    }

    /// WP-D3-01's falsification row against the committed registry (the oracle `consumers --since` uses): a change to
    /// CP-007's own source reaches the `cp-007-validator` consumer, and a manifest passes only while it reruns it.
    #[test]
    fn wp_d3_01_a_manifest_must_rerun_every_consumer_the_diff_reaches() {
        let root = crate::root();
        let ws =
            crate::workspace::Workspace::load(&root).expect("workspace metadata loads (harness)");
        let reg =
            crate::consumers::load_registry(&ws, &root).expect("the committed registry is valid");
        let files = vec!["plugins/cp-007-validator/src/main.rs".to_owned()];
        let (pkgs, _) = crate::consumers::packages_of(&ws, &root, &files);
        let required = crate::consumers::for_changes(&ws, &root, &reg, &pkgs, &files);
        let rerun = required
            .iter()
            .find(|c| c["id"] == "cp-007-validator")
            .and_then(|c| c["rerun"].as_str())
            .expect("the diff reaches cp-007-validator")
            .to_owned();
        let manifest = |runs: serde_json::Value| -> VerificationManifest {
            let mut v = fixture("verification-manifest.valid.json");
            v["consumer_runs"] = runs;
            serde_json::from_value(v).expect("a valid manifest")
        };
        let run = |test: &str, outcome: &str| serde_json::json!({"test": test, "run_id": "r", "outcome": outcome});

        // ALLOW: the full set, named by ID or by its rerun command; a product failure is a rerun with data
        for runs in [
            serde_json::json!([
                run("cargo test -p xtask", "Pass"),
                run("cp-007-validator", "Pass")
            ]),
            serde_json::json!([run(&rerun, "Pass")]),
            serde_json::json!([run("cp-007-validator", "ProductFailure")]),
        ] {
            assert_eq!(
                missing_consumers(&required, &manifest(runs.clone())),
                vec![],
                "{runs}"
            );
        }
        // DENY: the consumer dropped from the manifest fails the gate, and so does a run that carried no data
        let want = vec![("cp-007-validator".to_owned(), rerun.clone())];
        for runs in [
            serde_json::json!([run("cargo test -p xtask", "Pass")]),
            serde_json::json!([]),
            serde_json::json!([run("cp-007-validator", "NoData")]),
            serde_json::json!([run("cp-007-validator", "HarnessFailure")]),
            serde_json::json!([run("cp-007-validato", "Pass")]),
        ] {
            assert_eq!(
                missing_consumers(&required, &manifest(runs.clone())),
                want,
                "{runs}"
            );
        }
        // a diff that reaches no consumer requires nothing
        assert_eq!(
            missing_consumers(&[], &manifest(serde_json::json!([]))),
            vec![]
        );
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
        // ALLOW: `cdylib` (an in-process provider library from `dist --cdylib`, packaged as a native-dependency)
        v["artifact_kind"] = serde_json::json!("cdylib");
        assert!(errs(&v).ok(), "{:?}", errs(&v));
        // DENY: any other value
        v["artifact_kind"] = serde_json::json!("staticlib");
        assert!(!errs(&v).ok(), "an unknown artifact_kind is rejected");
    }

    #[test]
    fn named_exemption_matches_exact_path_and_schema_only() {
        let ex = vec![Exemption {
            path: "evidence/runs/a/r.json".into(),
            schema: "nv-stx.m0.probe.v0".into(),
            reason: "r".into(),
            until: "u".into(),
            sha256: None,
        }];
        let v = serde_json::json!({"schema": "nv-stx.m0.probe.v0"});
        let data = br#"{"schema":"nv-stx.m0.probe.v0"}"#;
        let mut f = Findings::default();
        validate_or_exempt("evidence/runs/a/r.json", &v, data, &ex, &mut f);
        assert!(
            f.ok() && f.warnings.len() == 1,
            "exempt records are reported, not skipped silently"
        );
        let mut f = Findings::default();
        validate_or_exempt("evidence/runs/b/r.json", &v, data, &ex, &mut f);
        assert!(f.has("unknown schema"), "another path is not covered");
        let mut f = Findings::default();
        validate_or_exempt(
            "evidence/runs/a/r.json",
            &serde_json::json!({"schema": "nv-stx.m0.probe.v1"}),
            data,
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

    /// WP-D2-11 unit check (S3.11), through `evidence validate`'s own entry point: ALLOW a well-formed one-card
    /// `real-card` record labelled `single-card`, and the same record as a fault run whose precheck is its passing
    /// positive; DENY a negative without a paired positive, a fault run without a passing positive precheck, and a
    /// single-card record claiming `multi-card`.
    #[test]
    fn wp_d2_11_evidence_rules_allow_and_deny() {
        let valid = fixture("run-record.valid.json");
        assert!(errs(&valid).ok(), "{:?}", errs(&valid));
        let mut fault = valid.clone();
        fault["fault_injection"] = serde_json::json!({"fault": "storage stop mid-PUT", "positive_precheck": "a-permitted"});
        fault["assertions"][1]["pairing"] = serde_json::json!("InjectedFailureVsIntactRoundTrip");
        assert!(errs(&fault).ok(), "{:?}", errs(&fault));
        // DENY: the negative names no paired positive
        let mut unpaired = valid.clone();
        unpaired["assertions"][1]
            .as_object_mut()
            .unwrap()
            .remove("paired_positive");
        assert!(errs(&unpaired).has("no pairing or paired_positive"));
        // DENY: the fault run's precheck is the negative, then an assertion that does not exist
        for precheck in ["a-denied", "a-missing"] {
            let mut f = fault.clone();
            f["fault_injection"]["positive_precheck"] = serde_json::json!(precheck);
            assert!(
                errs(&f).has("fault run without a passing positive precheck"),
                "{precheck}: {:?}",
                errs(&f)
            );
        }
        // DENY: one card claiming multi-card, with and without the single-card label
        let mut multi = valid.clone();
        multi["level"] = serde_json::json!("multi-card");
        assert!(errs(&multi).has("level multi-card with 1 distinct card(s)"));
        assert!(errs(&multi).has("multi-card with the `single-card` dev limitation"));
        multi["dev_limitations"] =
            serde_json::json!(["doca-3.5.0098-dev-only", "development-mode"]);
        assert!(errs(&multi).has("level multi-card with 1 distinct card(s)"));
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

    /// A JSON object whose key is `schema` with U+200D (zero-width joiner) after `sche`, written as a JSON `\u` escape,
    /// holding `"<value>"` and `"x":1`.
    fn json_escaped_zwj_key(value: &str) -> Vec<u8> {
        format!(r#"{{"sche{}u200dma":"{value}","x":1}}"#, '\\').into_bytes()
    }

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
        // J8 (SEAM-01 0.74): a key holding an invisible character, written as a JSON `\u` escape of U+200D (built with
        // `format!` so the source stays ASCII), so the bytes are valid JSON.
        let k3 = json_escaped_zwj_key("nv-stx.evidence.run.v1");
        r.write("evidence/runs/a/k1.json", k1);
        r.write("evidence/runs/a/k2.json", k2);
        r.write("evidence/runs/a/k3.json", &k3);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[
                ("evidence/runs/a/k1.json", k1),
                ("evidence/runs/a/k2.json", k2),
                ("evidence/runs/a/k3.json", &k3),
            ],
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!((n, raw), (4, 2), "DENY: none is raw: {:?}", f.errors);
        assert!(
            f.has("CT-WS-40: evidence/runs/a/k1.json: key `Schema` is a near miss of `schema`")
                && f.has(
                    "CT-WS-40: evidence/runs/a/k2.json: key ` schema` is a near miss of `schema`"
                )
                && f.has(
                    "CT-WS-40: evidence/runs/a/k3.json: key `sche\u{200d}ma` is a near miss of `schema`"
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

    // CT-WS-40 (SEAM-01 0.74): a `.json.raw` that names a record is a record (E1), an exemption may pin its bytes (E2),
    // a missing path fails (E5), and every file under `evidence/` has a kind and is content-scanned (E7).

    const BOM: &[u8] = b"\xEF\xBB\xBF";

    fn with_bom(b: &[u8]) -> Vec<u8> {
        [BOM, b].concat()
    }

    #[test]
    fn ct_ws_40_a_json_raw_that_names_a_record_is_validated() {
        let r = Repo::new("jr-deny");
        let mut missing = r.record_value("a", &[]);
        missing.as_object_mut().unwrap().remove("run_id");
        let cases: Vec<(&str, Vec<u8>, String)> = vec![
            (
                "j1-missing",
                serde_json::to_vec_pretty(&missing).unwrap(),
                "evidence/runs/a/j1-missing.json.raw: ".into(),
            ),
            (
                "j1-v9",
                br#"{"schema":"nv-stx.evidence.run.v9"}"#.to_vec(),
                "CT-WS-40: evidence/runs/a/j1-v9.json.raw: unknown schema".into(),
            ),
            (
                "j1-space",
                br#"{"schema":" nv-stx.evidence.run.v1"}"#.to_vec(),
                "CT-WS-40: evidence/runs/a/j1-space.json.raw: schema ` nv-stx.evidence.run.v1` is a near miss"
                    .into(),
            ),
            (
                "j1-nonstr",
                br#"{"schema":["nv-stx.evidence.run.v1"]}"#.to_vec(),
                "CT-WS-40: evidence/runs/a/j1-nonstr.json.raw: no `schema` ID".into(),
            ),
            (
                "j1-key",
                json_escaped_zwj_key("nv-stx.m0.card-guard.result.v1"),
                "CT-WS-40: evidence/runs/a/j1-key.json.raw: key `sche\u{200d}ma` is a near miss".into(),
            ),
            (
                "j1-bom",
                with_bom(br#"{"schema":"nv-stx.evidence.run.v1"}"#),
                "evidence/runs/a/j1-bom.json.raw: not JSON".into(),
            ),
            (
                "j1-bomkey",
                with_bom(br#"{"Schema":"nv-stx.m0.card-guard.result.v1"}"#),
                "evidence/runs/a/j1-bomkey.json.raw: not JSON".into(),
            ),
        ];
        for (name, b, _) in &cases {
            r.write(&format!("evidence/runs/a/{name}.json.raw"), b);
        }
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!(
            (n, raw),
            (1 + cases.len(), 2),
            "DENY: every one is read as a record: {:?}",
            f.errors
        );
        for (name, _, want) in &cases {
            assert!(f.has(want), "{name}: want `{want}` in {:?}", f.errors);
        }
    }

    #[test]
    fn ct_ws_40_a_listed_json_raw_record_is_still_validated() {
        let r = Repo::new("jr-listed");
        let b = br#"{"schema":"nv-stx.evidence.run.v1","x":1}"#;
        r.write("evidence/runs/a/j2.json.raw", b);
        r.record(
            "evidence/runs/a/run-record.json",
            "a",
            &[("evidence/runs/a/j2.json.raw", b)],
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!(
            (n, raw),
            (2, 2),
            "DENY: listing never makes it raw: {:?}",
            f.errors
        );
        assert!(f.has("evidence/runs/a/j2.json.raw: "), "{:?}", f.errors);
    }

    #[test]
    fn ct_ws_40_valid_json_raw_records_pass_and_other_json_raw_stays_raw() {
        let r = Repo::new("jr-preserve");
        let rr = serde_json::to_vec_pretty(&r.record_value("a", &[])).unwrap();
        let br = serde_json::to_vec_pretty(&ws_fixture("build-record.valid.json")).unwrap();
        r.write("evidence/runs/a/rr.json.raw", &rr);
        r.write("evidence/runs/a/br.json.raw", &br);
        let raws: [(&str, &[u8]); 4] = [
            ("noschema", b"{\"x\":1}\n"),
            ("foreign", GUARD_RESULT),
            ("array", b"[1, 2, {\"x\": 3}]"),
            ("text", b"hello\nworld\n"),
        ];
        for (name, b) in raws {
            r.write(&format!("evidence/runs/a/{name}.json.raw"), b);
        }
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert!(f.ok(), "PRESERVE: {:?}", f.errors);
        assert_eq!(
            (n, raw),
            (3, 2),
            "two .json.raw records, the rest raw and uncounted"
        );
        // single-file mode, both ways (J3s)
        let (f, n, raw) = collect(&r.root, "evidence/runs/a/rr.json.raw").unwrap();
        assert!(f.ok() && (n, raw) == (1, 0), "{:?}", f.errors);
        let (f, n, raw) = collect(&r.root, "evidence/runs/a/foreign.json.raw").unwrap();
        assert!(f.ok() && (n, raw) == (0, 0), "{:?}", f.errors);
        r.write(
            "evidence/runs/a/bad.json.raw",
            br#"{"schema":"nv-stx.evidence.run.v1"}"#,
        );
        let (f, n, _) = collect(&r.root, "evidence/runs/a/bad.json.raw").unwrap();
        assert!(
            !f.ok() && n == 1,
            "DENY in single-file mode: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_json_raw_run_record_lists_nothing() {
        let r = Repo::new("jr-grant");
        let g: &[u8] =
            br#"{"schema":"nv-stx.m0.card-guard.result.v1","end":{"kind":"Completed"},"g":1}"#;
        r.write("evidence/runs/a/g.json", g);
        let lister = r.record_value("a", &[("evidence/runs/a/g.json", g)]);
        r.write(
            "evidence/runs/a/lister.json.raw",
            &serde_json::to_vec_pretty(&lister).unwrap(),
        );
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!((n, raw), (3, 2), "{:?}", f.errors);
        assert!(
            f.has("evidence/runs/a/g.json: unknown schema"),
            "a valid .json.raw run record grants nothing: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_a_pinned_exemption_covers_only_its_bytes() {
        let r = Repo::new("jr-pin");
        let p = br#"{"schema":"nv-stx.evidence.run.v1","x":1}"#;
        let pin = nv_stx_testkit::runner::sha256_hex(p);
        r.write("evidence/runs/a/p.json.raw", p);
        r.write("evidence/runs/a/q.json.raw", p);
        r.write(
            "schemas/workspace/evidence-exemptions.toml",
            format!(
                r#"[[exempt]]
path   = "evidence/runs/a/p.json.raw"
schema = "nv-stx.evidence.run.v1"
reason = "test: a pinned exemption"
until  = "never"
sha256 = "{pin}"

[[exempt]]
path   = "evidence/runs/a/q.json.raw"
schema = "nv-stx.evidence.run.v1"
reason = "test: an unpinned exemption"
until  = "never"
"#
            )
            .as_bytes(),
        );
        let (f, n, _) = collect(&r.root, "evidence").unwrap();
        assert!(
            f.ok() && n == 3,
            "PRESERVE: the pinned bytes pass: {:?}",
            f.errors
        );
        for w in ["p.json.raw: named exemption", "q.json.raw: named exemption"] {
            assert!(
                f.warnings.iter().any(|x| x.contains(w)),
                "{w}: {:?}",
                f.warnings
            );
        }
        // DENY: one byte edited re-opens validation and the void pin is named.
        r.write(
            "evidence/runs/a/p.json.raw",
            br#"{"schema":"nv-stx.evidence.run.v1","x":2}"#,
        );
        let f = r.findings("evidence");
        assert!(
            f.has(&format!(
                "CT-WS-40: evidence/runs/a/p.json.raw: exemption pin sha256 {pin} does not match the file"
            )),
            "{:?}",
            f.errors
        );
        assert!(
            f.errors
                .iter()
                .any(|e| e.starts_with("evidence/runs/a/p.json.raw: ")),
            "the record is validated too: {:?}",
            f.errors
        );
        // DENY: an edit that makes the record valid still fails, on the pin alone.
        r.write(
            "evidence/runs/a/p.json.raw",
            &serde_json::to_vec_pretty(&r.record_value("a", &[])).unwrap(),
        );
        let f = r.findings("evidence");
        assert!(
            f.errors.len() == 1 && f.has("p.json.raw: exemption pin sha256"),
            "{:?}",
            f.errors
        );
        // A malformed pin is a load error.
        r.write(
            "schemas/workspace/evidence-exemptions.toml",
            br#"[[exempt]]
path   = "evidence/runs/a/p.json.raw"
schema = "nv-stx.evidence.run.v1"
reason = "test"
until  = "never"
sha256 = "ABC"
"#,
        );
        let e = collect(&r.root, "evidence").unwrap_err();
        assert!(
            format!("{e:#}").contains("is not 64 lower-case hex digits"),
            "{e:#}"
        );
        // An unpinned duplicate cannot shadow a pinned entry: two entries for one path and schema fail the load.
        r.write(
            "schemas/workspace/evidence-exemptions.toml",
            format!(
                r#"[[exempt]]
path   = "evidence/runs/a/p.json.raw"
schema = "nv-stx.evidence.run.v1"
reason = "test: an unpinned duplicate"
until  = "never"

[[exempt]]
path   = "evidence/runs/a/p.json.raw"
schema = "nv-stx.evidence.run.v1"
reason = "test: the pinned entry"
until  = "never"
sha256 = "{pin}"
"#
            )
            .as_bytes(),
        );
        let e = collect(&r.root, "evidence").unwrap_err();
        assert!(
            format!("{e:#}").contains("two exemptions for evidence/runs/a/p.json.raw"),
            "{e:#}"
        );
    }

    #[test]
    fn ct_ws_40_a_missing_path_fails_and_an_empty_directory_passes() {
        let r = Repo::new("jr-missing");
        for p in ["evidence/runs/a/nope.json", "evidence/missing"] {
            let (f, n, raw) = collect(&r.root, p).unwrap();
            assert!(
                (n, raw) == (0, 0)
                    && f.has(&format!("CT-WS-40: {p}: does not exist; nothing validated")),
                "DENY {p}: {:?}",
                f.errors
            );
        }
        std::fs::create_dir_all(r.root.join("evidence/empty")).unwrap();
        let (f, n, raw) = collect(&r.root, "evidence/empty").unwrap();
        assert!(f.ok() && (n, raw) == (0, 0), "PRESERVE: {:?}", f.errors);
    }

    #[test]
    fn ct_ws_40_escapes_are_decoded_before_the_schema_scan() {
        // nv-stx's MED-1 on #690. Every backslash is `b`, so the source editor cannot decode an escape.
        let b = '\\';
        for l in [
            format!("schema = \"nv-stx{b}u002Eevidence.run.v1\""),
            format!("schema: nv-stx{b}x2Eworkspace.build-record.v1"),
            format!("{b}u0073chema: nv-stx.evidence.run.v1"),
            format!("[{{\"schema\": \"nv-stx{b}u002eevidence.run.v1\"}}]"),
            // /check-your-work advisory on 74b0eed56: a short escape naming a control character inside the key
            format!("\"sche{b}tma\" = \"nv-stx.evidence.run.v1\""),
            format!("sch{b}0ema: nv-stx.workspace.build-record.v1"),
        ] {
            assert!(is_record_line(l.as_bytes()), "DENY: {l}");
        }
        // the same advisory: a line of unclosed `\u{` escapes is scanned in linear time (the `}` search is bounded)
        let unclosed = format!("{b}u{{").repeat(200_000);
        let started = std::time::Instant::now();
        assert!(!is_record_line(unclosed.as_bytes()));
        assert!(
            started.elapsed() < std::time::Duration::from_secs(5),
            "{:?}",
            started.elapsed()
        );
        for l in [
            format!("schema = \"nv-stx{b}u002Eother.v1\""),
            format!("path: C:{b}x{b}users{b}u12 and schema"),
            format!("{b}uD800 lone, {b}u{{110000}} too big, {b}x2 short, {b}u{{1234567}} too long"),
            "a line with nothing escaped".to_string(),
        ] {
            assert!(!is_record_line(l.as_bytes()), "PRESERVE: {l}");
        }
        let smile = char::from_u32(0x1F600).unwrap();
        assert_eq!(
            decode_escapes(&format!(
                "a{b}u0041{b}x42{b}U00000043{b}u{{44}}{b}uD83D{b}uDE00{b}q{b}uD800{b}u0041"
            )),
            format!("aABCD{smile}{b}q{b}uD800A")
        );
    }

    #[test]
    fn ct_ws_40_076_braced_escapes_before_a_wide_character_and_escaped_quotes_are_decoded() {
        // CT-WS-40 (SEAM-01 0.76; nv-stx's LOW-6 and LOW-7 on #690). Every backslash is `b` and every invisible
        // character is built from its code point, so the source editor cannot decode or drop one. Each DENY has a
        // PRESERVE twin.
        let b = '\\';
        let (shy, zwsp) = (
            char::from_u32(0xAD).unwrap(),
            char::from_u32(0x200B).unwrap(),
        );
        for (deny, preserve) in [
            // LOW-6: byte 10 of `\u{2e}` + U+00AD + U+200B falls inside U+200B, so a window read with `str::get` failed
            // and the escape was kept as written
            (
                format!("schema: nv-stx{b}u{{2e}}{shy}{zwsp}evidence.run.v1"),
                format!("schema: nv-stx{b}u{{2e}}{shy}{zwsp}other.v1"),
            ),
            // LOW-7: a record serialised in a JSON string inside a log line
            (
                format!("log: {{{b}\"schema{b}\":{b}\"nv-stx.evidence.run.v1{b}\"}}"),
                format!("log: {{{b}\"schema{b}\":{b}\"nv-stx.other.v1{b}\"}}"),
            ),
            // `\\` stays unpaired, so a nested key with its own escape is still found (`"\schema"`)
            (
                format!("{{{b}\"{b}{b}u0073chema{b}\":{b}\"nv-stx.evidence.run.v1{b}\"}}"),
                format!("{{{b}\"{b}{b}u0073chema{b}\":{b}\"nv-stx.other.v1{b}\"}}"),
            ),
        ] {
            assert!(is_record_line(deny.as_bytes()), "DENY: {deny:?}");
            assert!(
                !is_record_line(preserve.as_bytes()),
                "PRESERVE: {preserve:?}"
            );
        }
        // exact output: `\"` decodes; `\\` is kept as two backslashes; the braced escape before a wide character decodes
        assert_eq!(
            decode_escapes(&format!("x{b}\"y{b}{b}z{b}u{{2e}}{shy}{zwsp}")),
            format!("x\"y{b}{b}z.{shy}{zwsp}")
        );
    }

    #[test]
    fn ct_ws_40_a_record_in_a_non_record_file_or_an_unknown_kind_is_refused() {
        let r = Repo::new("kind-deny");
        let line = serde_json::to_string(&r.record_value("a", &[])).unwrap();
        let cases: Vec<(&str, Vec<u8>, &str)> = vec![
            ("r.yaml", b"id: 1\nschema: nv-stx.evidence.run.v1\n".to_vec(), "r.yaml:2: a SEAM-01 record schema in a .yaml file"),
            ("s.jsonl", format!("{{\"x\":1}}\n{line}\n").into_bytes(), "s.jsonl:2: a SEAM-01 record schema in a .jsonl file"),
            (
                "e.jsonl",
                // Every `.` of the value written as the JSON escape for U+002E (built with `format!`: only the strict
                // JSON line check (a) decodes it).
                format!(
                    r#"{{"schema":"nv-stx{0}u002eevidence{0}u002erun{0}u002ev1"}}"#,
                    '\\'
                )
                .into_bytes(),
                "e.jsonl:1: a SEAM-01 record schema in a .jsonl file",
            ),
            ("t.toml", b"schema = \"NV-STX.evidence.run.v1\"\n".to_vec(), "t.toml:1: "),
            ("t3.toml", b"a = 1\nschema = \"\"\"nv-stx.workspace.build-record.v1\"\"\"\n".to_vec(), "t3.toml:2: "),
            ("n.txt", br#"{" schema":"nv-stx.m0.card-guard.result.v1"}"#.to_vec(), "n.txt:1: a SEAM-01 record schema in a .txt file"),
            ("z.log", "schema: nv\u{200b}-stx.evidence.run.v1\n".as_bytes().to_vec(), "z.log:1: "),
            // J9 (nv-stx's MED-1 on #690): an escaped `schema` key or value outside a whole-line JSON value. Every
            // backslash is the `format!` argument, so the source editor cannot decode the escape.
            ("e9.toml", format!("schema = \"nv-stx{0}u002Eevidence.run.v1\"\n", '\\').into_bytes(), "e9.toml:1: "),
            ("e9.yaml", format!("schema: \"nv-stx{0}x2eevidence.run.v1\"\n", '\\').into_bytes(), "e9.yaml:1: "),
            ("e9u.yaml", format!("sch{0}U00000065ma: nv-stx.evidence.run.v1\n", '\\').into_bytes(), "e9u.yaml:1: "),
            (
                "e9.jsonl",
                format!(r#"[{{"schema":"nv-stx{0}u002eevidence.run.v1"}}]"#, '\\').into_bytes(),
                "e9.jsonl:1: a SEAM-01 record schema in a .jsonl file",
            ),
            (
                "e9.txt",
                format!("{{\n  \"schema\": \"nv-stx{0}u002eworkspace.build-record.v1\",\n  \"x\": 1\n}}\n", '\\')
                    .into_bytes(),
                "e9.txt:2: a SEAM-01 record schema in a .txt file",
            ),
            // U+E0020 (a tag character) inside the key, as JSON writes it: a surrogate pair of two escapes
            ("e9s.log", format!("sche{0}uDB40{0}uDC20ma: nv-stx.evidence.run.v1\n", '\\').into_bytes(), "e9s.log:1: "),
            ("e9b.log", format!("schema: nv-stx{0}u{{2e}}evidence.run.v1\n", '\\').into_bytes(), "e9b.log:1: "),
            // CT-WS-40 (SEAM-01 0.76; nv-stx's LOW-7 on #690): a record serialised in a JSON string inside a log line
            (
                "e76.log",
                format!("ok\nresult {{{0}\"schema{0}\":{0}\"nv-stx.evidence.run.v1{0}\"}}\n", '\\').into_bytes(),
                "e76.log:2: a SEAM-01 record schema in a .log file",
            ),
            (
                "k.json.raw",
                b"{\n  \"schema\": \"nv-stx.m0.card-guard.result.v1\",\n  \"inner\": {\"schema\": \"nv-stx.evidence.run.v1\"}\n}\n"
                    .to_vec(),
                "k.json.raw:3: a SEAM-01 record schema in a .json.raw file",
            ),
            ("x.xyz", b"anything\n".to_vec(), "x.xyz: an unclassified file kind"),
            ("x.JSON", line.clone().into_bytes(), "x.JSON: an unclassified file kind"),
        ];
        for (name, b, _) in &cases {
            r.write(&format!("evidence/runs/a/{name}"), b);
        }
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert_eq!((n, raw), (1, 2), "none of them is a record: {:?}", f.errors);
        for (name, _, want) in &cases {
            assert!(
                f.has(&format!("CT-WS-40: evidence/runs/a/{want}")),
                "{name}: want `{want}` in {:?}",
                f.errors
            );
        }
        assert_eq!(
            f.errors.len(),
            cases.len(),
            "one error each: {:?}",
            f.errors
        );
        // single-file mode classifies the one file the same way
        let f = r.findings("evidence/runs/a/r.yaml");
        assert!(
            f.has("CT-WS-40: evidence/runs/a/r.yaml:2: "),
            "{:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_every_listed_kind_without_a_record_passes() {
        let r = Repo::new("kind-preserve");
        let files: [(&str, &[u8]); 18] = [
            ("pkg/a.nvx", b"\x00\x01NVX\xff\xfe\x00binary"),
            // A stated limit: a `.nvx` package is never read, so even a record schema inside one is not found.
            ("pkg/b.nvx", b"\x00schema: nv-stx.evidence.run.v1\xff"),
            (
                "user-data.yaml",
                b"#cloud-config\nusers:\n  - name: ubuntu\nruncmd:\n  - echo schema\n",
            ),
            (
                "out.txt",
                b"hello\nschema: nv-stx.m0.card-guard.result.v1\n",
            ),
            ("run.log", b"step 1 ok\n"),
            ("lfs/raw.bin", b"\x00\x01\x02\x03\xff"),
            (
                "README.md",
                b"Run record:\n\n```\nschema: nv-stx.evidence.run.v1\n```\n",
            ),
            ("SHA256SUMS", b"0000  out.txt\n"),
            ("x.SHA256SUMS", b"0000  run.log\n"),
            ("cmd.stdout", b"ok\n"),
            ("cmd.stderr", b""),
            ("probe.sh", b"#!/bin/sh\necho schema\n"),
            // The 7 November 2026 bench kinds: tool stderr, diffs and patches, compressed blobs, the warp host list.
            ("a1-tail-c1.err", b"warp: retrying\n"),
            ("scripts/kit.diff", b"--- a/x\n+++ b/x\n"),
            ("scripts/fix.patch", b"From 0 Mon\n"),
            ("m1.benchdata.json.zst", b"\x28\xb5\x2f\xfd\x00"),
            ("a1/.warp-hosts", b"127.0.0.1:9000\n"),
            ("binaries.sha256", b"0000  D4/nv-stx-lb\n"),
        ];
        for (name, b) in files {
            r.write(&format!("evidence/runs/a/{name}"), b);
        }
        let (f, n, raw) = collect(&r.root, "evidence").unwrap();
        assert!(f.ok(), "PRESERVE: {:?}", f.errors);
        assert_eq!((n, raw), (1, 2));
    }

    #[test]
    fn ct_ws_40_kinds_and_content_are_checked_only_under_evidence() {
        let r = Repo::new("kind-scope");
        let yaml: &[u8] = b"schema: nv-stx.evidence.run.v1\n";
        r.write("outside/x.xyz", b"anything\n");
        r.write("outside/r.yaml", yaml);
        let (f, n, raw) = collect(&r.root, ".").unwrap();
        assert!(
            f.ok() && (n, raw) == (1, 2),
            "PRESERVE: outside evidence/ only .json and .json.raw are read: {:?}",
            f.errors
        );
        r.write("evidence/runs/a/x.xyz", b"anything\n");
        r.write("evidence/runs/a/r.yaml", yaml);
        let f = r.findings(".");
        assert!(
            f.has("CT-WS-40: evidence/runs/a/x.xyz: an unclassified file kind")
                && f.has("CT-WS-40: evidence/runs/a/r.yaml:1: ")
                && f.errors.len() == 2,
            "DENY: the same files under evidence/ are refused, in a walk of `.`: {:?}",
            f.errors
        );
    }

    #[test]
    fn ct_ws_40_file_kinds_are_decided_by_one_case_sensitive_table() {
        use FileKind::*;
        for (name, kind) in [
            ("benchmark.toml", Benchmark),
            ("x.toml", RawOutput),
            ("x.json", Json),
            ("x.json.raw", JsonRaw),
            ("x.raw", RawOutput),
            ("x.nvx", Package),
            ("README.md", Document),
            ("SHA256SUMS", DigestList),
            ("a.SHA256SUMS", DigestList),
            ("a.check", DigestList),
            ("a.redacted", DigestList),
            ("a.unredacted", DigestList),
            ("a.bin", RawOutput),
            ("m1-64KiB-put-c32.benchdata.json.zst", RawOutput),
            ("a1-tail-c1.err", RawOutput),
            ("kit-lanes-env.diff", RawOutput),
            ("fix.patch", RawOutput),
            ("m1.disk", RawOutput),
            ("r1A-64KiB-put-c1.t0", RawOutput),
            ("r1A.deny", RawOutput),
            ("r1A.allow", RawOutput),
            (".warp-hosts", RawOutput),
            ("binaries.sha256", DigestList),
            ("x.JSON", Unclassified),
            ("x.Log", Unclassified),
            ("x.ZST", Unclassified),
            ("x.xyz", Unclassified),
            (".log", Unclassified),
            (".warp-hosts.bak", Unclassified),
            ("a.warp-hosts", Unclassified),
            ("noext", Unclassified),
        ] {
            assert_eq!(FileKind::of(name), kind, "{name}");
        }
    }

    #[test]
    fn ct_ws_40_the_line_scan_is_bounded_and_counts_lines() {
        let mut long = vec![b'a'; MAX_SCANNED_LINE * 2];
        long.extend_from_slice(
            b"\r\nschema = \"nv-stx.workspace.build-record.v1\"\r\nlast schema: nv-stx.evidence.x",
        );
        assert_eq!(
            record_lines(std::io::Cursor::new(long)).unwrap(),
            vec![2, 3]
        );
        // A record schema past the first MAX_SCANNED_LINE bytes of a line is not found (a stated limit).
        let mut tail = vec![b' '; MAX_SCANNED_LINE];
        tail.extend_from_slice(b"schema: nv-stx.evidence.run.v1\n");
        assert!(record_lines(std::io::Cursor::new(tail)).unwrap().is_empty());
        // UTF-16 text in the ASCII range: its NUL bytes are removed as control characters.
        let utf16: Vec<u8> = "schema: nv-stx.evidence.run.v1\n"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        assert_eq!(record_lines(std::io::Cursor::new(utf16)).unwrap(), vec![1]);
    }

    #[test]
    fn wp_d4_02_task_6_gate_of_maps_stage_work_packages_only() {
        assert_eq!(gate_of("WP-D0-03").as_deref(), Some("G-D0"));
        assert_eq!(gate_of("WP-M0-20").as_deref(), Some("G-M0"));
        assert_eq!(gate_of("WP-D4-02").as_deref(), Some("G-D4"));
        for not in [
            "WP-D5-01", "WP-D0-", "WP-D0-3a", "D0-03", "wp-d0-03", "WP-D0", "harness",
        ] {
            assert_eq!(gate_of(not), None, "{not}");
        }
    }

    /// WP-D4-02 task 5, the PlatformMatrixRow half (SEAM-26 INV-NVP-10): each row's evidence link is resolved against
    /// the run record it names. ALLOW: a physical link whose sha256 matches a card record. DENY: a sha256 mismatch, a
    /// physical link to a generic-host record, a production row backed by a development record, a claim not on the
    /// row, a missing record, and an unlinked claim on a qualified row are broken and fail the matrix; an unlinked
    /// claim on a measured row is listed only.
    #[test]
    fn wp_d4_02_task_5_platform_rows_link_each_claim_to_the_run_record_it_names() {
        let root = std::env::temp_dir().join(format!("nvstx-plat-links-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let runs = root.join("evidence/runs/x");
        let rows = root.join(PLATFORM_ROWS);
        std::fs::create_dir_all(&runs).unwrap();
        std::fs::create_dir_all(&rows).unwrap();
        let card = serde_json::to_vec(&fixture("run-record.valid.json")).unwrap(); // real-card, development
        let mut g = fixture("run-record.valid.json");
        g["run_id"] = serde_json::json!("generic");
        g["level"] = serde_json::json!("generic-host");
        let generic = serde_json::to_vec(&g).unwrap();
        std::fs::write(runs.join("card.json"), &card).unwrap();
        std::fs::write(runs.join("generic.json"), &generic).unwrap();
        let sha = |b: &[u8]| crate::util::sha256_hex(b);
        let link = |claim: &str, uri: &str, run_record: &str, physical: bool| {
            serde_json::json!({"claim": claim, "run_record": run_record, "scenarios": ["s"], "uri": uri,
                               "date": "2026-11-15", "physical": physical})
        };
        let row =
            |slug: &str, class: &str, state: &str, claims: &[&str], ev: Vec<serde_json::Value>| {
                serde_json::to_vec(
                    &serde_json::json!({"schema": "nv-stx.platform.matrix-row/1", "slug": slug,
                "class": class, "status": {"state": state}, "claims": claims, "evidence": ev}),
                )
                .unwrap()
            };
        let (c, gr) = ("evidence/runs/x/card.json", "evidence/runs/x/generic.json");
        std::fs::write(
            rows.join("a-dev.json.raw"),
            row(
                "a-dev",
                "development",
                "measured",
                &["ok", "bad-sha", "not-physical", "unlinked"],
                vec![
                    link("ok", c, &sha(&card), true),
                    link("bad-sha", c, &sha(b"other"), true),
                    link("not-physical", gr, &sha(&generic), true),
                    link("off-row", c, &sha(&card), true),
                ],
            ),
        )
        .unwrap();
        std::fs::write(
            rows.join("b-prod.json.raw"),
            row(
                "b-prod",
                "production",
                "qualified",
                &["p", "q"],
                vec![link("p", c, &sha(&card), true)],
            ),
        )
        .unwrap();
        std::fs::write(
            rows.join("c-missing.json.raw"),
            row(
                "c-missing",
                "development",
                "measured",
                &["m"],
                vec![link("m", "evidence/runs/x/gone.json", &sha(b""), true)],
            ),
        )
        .unwrap();
        let (links, broken) = platform_links(&root).unwrap();
        let got: Vec<(&str, &str, &str)> = links
            .iter()
            .map(|l| (l.row.as_str(), l.claim.as_str(), l.verdict.as_str()))
            .collect();
        assert_eq!(
            got,
            vec![
                (
                    "a-dev",
                    "bad-sha",
                    "broken: sha256 is not the link's run_record"
                ),
                (
                    "a-dev",
                    "not-physical",
                    "broken: a physical link to a generic-host record"
                ),
                ("a-dev", "off-row", "broken: the claim is not on the row"),
                ("a-dev", "ok", "linked Pass real-card"),
                ("a-dev", "unlinked", "unlinked"),
                (
                    "b-prod",
                    "p",
                    "broken: a production row backed by a record not in production mode (INV-NVP-10)"
                ),
                (
                    "b-prod",
                    "q",
                    "broken: a qualified row's claim has no evidence (INV-NVP-10)"
                ),
                ("c-missing", "m", "broken: the record is missing"),
            ]
        );
        assert_eq!(broken, 6);
        assert!(
            !run_matrix(&root, &[]).unwrap(),
            "a broken link fails the matrix"
        );
        // ALLOW: with only the good row, the matrix passes
        for f in ["b-prod.json.raw", "c-missing.json.raw"] {
            std::fs::remove_file(rows.join(f)).unwrap();
        }
        std::fs::write(
            rows.join("a-dev.json.raw"),
            row(
                "a-dev",
                "development",
                "measured",
                &["ok", "unlinked"],
                vec![link("ok", c, &sha(&card), true)],
            ),
        )
        .unwrap();
        assert_eq!(platform_links(&root).unwrap().1, 0);
        assert!(run_matrix(&root, &[]).unwrap());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wp_d4_02_task_5_the_matrix_has_one_row_per_item_and_gate_and_never_skips_an_unreadable_record()
     {
        let root = std::env::temp_dir().join(format!("nvstx-qual-matrix-{}", std::process::id()));
        let dir = root.join("evidence/runs/x");
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&dir).unwrap();
        // a CT run on the card (the fixture: CT-AUZ-01, real-card, BF3 B3220, development) with two CTs
        let mut ct = fixture("run-record.valid.json");
        ct["run_id"] = serde_json::json!("ct-run");
        ct["ct_ids"] = serde_json::json!(["CT-AUZ-01", "CT-AUZ-02"]);
        std::fs::write(dir.join("a.json"), serde_json::to_vec(&ct).unwrap()).unwrap();
        // a generic-host qualification run for two work packages and one other item, NO DATA
        let mut q = fixture("run-record.valid.json");
        q["run_id"] = serde_json::json!("q-run");
        q["purpose"] = serde_json::json!("qualification");
        q["ct_ids"] = serde_json::json!([]);
        q["qualifies"] = serde_json::json!(["WP-D0-03", "WP-D4-02", "OD-X-01"]);
        q["level"] = serde_json::json!("generic-host");
        q["outcome"] = serde_json::json!("NoData");
        q.as_object_mut().unwrap().remove("target");
        std::fs::write(dir.join("b.json"), serde_json::to_vec(&q).unwrap()).unwrap();
        // an unpublished record is never read
        std::fs::write(dir.join("c.json.raw"), serde_json::to_vec(&ct).unwrap()).unwrap();
        let (rows, records, unparsed) = matrix_rows(&root, "evidence/runs").unwrap();
        let got: Vec<(&str, &str, &str, &str)> = rows
            .iter()
            .map(|r| {
                (
                    r.item.as_str(),
                    r.profile.as_str(),
                    r.gate.as_str(),
                    r.outcome.as_str(),
                )
            })
            .collect();
        let card = "real-card/BF3 B3220/development";
        assert_eq!(
            got,
            vec![
                ("CT-AUZ-01", card, NO_GATE, "Pass"),
                ("CT-AUZ-02", card, NO_GATE, "Pass"),
                ("OD-X-01", "generic-host", "G-D0", "NoData"),
                ("OD-X-01", "generic-host", "G-D4", "NoData"),
                ("WP-D0-03", "generic-host", "G-D0", "NoData"),
                ("WP-D0-03", "generic-host", "G-D4", "NoData"),
                ("WP-D4-02", "generic-host", "G-D0", "NoData"),
                ("WP-D4-02", "generic-host", "G-D4", "NoData"),
            ]
        );
        assert_eq!((records, unparsed.len()), (2, 0));
        assert!(run_matrix(&root, &[]).unwrap());
        // DENY: a run record that does not parse fails the matrix, and an unknown flag is refused
        std::fs::write(
            dir.join("d.json"),
            br#"{"schema": "nv-stx.evidence.run.v1", "run_id": 7}"#,
        )
        .unwrap();
        assert!(!run_matrix(&root, &["evidence/runs".to_owned()]).unwrap());
        assert!(run_matrix(&root, &["--json".to_owned()]).is_err());
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn wp_d4_02_task_6_lists_nodata_and_harness_failures_per_gate_and_never_skips_an_unreadable_record()
     {
        let root = std::env::temp_dir().join(format!("nvstx-nodata-list-{}", std::process::id()));
        let dir = root.join("evidence/runs/x");
        std::fs::create_dir_all(&dir).unwrap();
        let rec = |id: &str, outcome: &str, qualifies: &[&str]| {
            let mut v = fixture("run-record.valid.json");
            v["run_id"] = serde_json::json!(id);
            v["outcome"] = serde_json::json!(outcome);
            v["qualifies"] = serde_json::json!(qualifies);
            serde_json::to_vec_pretty(&v).unwrap()
        };
        std::fs::write(
            dir.join("a.json"),
            rec("a-nodata", "NoData", &["WP-D0-03", "WP-D4-02", "harness"]),
        )
        .unwrap();
        std::fs::write(dir.join("b.json"), rec("b-pass", "Pass", &["WP-D0-03"])).unwrap();
        std::fs::write(dir.join("c.json"), rec("c-harness", "HarnessFailure", &[])).unwrap();
        std::fs::write(
            dir.join("d.json.raw"),
            rec("d-unpublished", "NoData", &["WP-D0-03"]),
        )
        .unwrap();
        std::fs::write(
            dir.join("e.json"),
            br#"{"schema": "nv-stx.evidence.run.v1", "run_id": 7}"#,
        )
        .unwrap();
        std::fs::write(
            dir.join("f.json"),
            br#"{"schema": "nv-stx.workspace.build-record.v1"}"#,
        )
        .unwrap();
        let (runs, records, unparsed) = unscored_runs(&root, "evidence/runs").unwrap();
        let got: Vec<(&str, &str, &str)> = runs
            .iter()
            .map(|r| (r.gate.as_str(), r.run_id.as_str(), r.outcome))
            .collect();
        // ALLOW: the NoData run once per gate it qualifies for; the HarnessFailure run with no work package in NO_GATE
        assert_eq!(
            got,
            vec![
                ("G-D0", "a-nodata", "NoData"),
                ("G-D4", "a-nodata", "NoData"),
                (NO_GATE, "c-harness", "HarnessFailure"),
            ]
        );
        // DENY: a Pass run and an unpublished `.json.raw` record are never listed; a run record that does not parse is
        // reported, never skipped; a non-run record is not counted
        assert_eq!(records, 4);
        assert_eq!(unparsed, vec!["evidence/runs/x/e.json".to_owned()]);
        assert!(
            !run_nodata(&root, &["evidence/runs".to_owned()]).unwrap(),
            "an unparsed record fails the list"
        );
        std::fs::remove_file(dir.join("e.json")).unwrap();
        assert!(run_nodata(&root, &[]).unwrap());
        assert!(
            run_nodata(&root, &["--json".to_owned()]).is_err(),
            "an unknown flag is refused"
        );
        assert!(
            unscored_runs(&root, "evidence/nowhere").is_err(),
            "a missing path lists nothing and fails"
        );
        std::fs::remove_dir_all(&root).unwrap();
    }
}
