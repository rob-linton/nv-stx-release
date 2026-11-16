//! `cargo xtask consumers <symbol>` (SEAM-01 §3.20, §3.21; INV-WS-27): the existing tests and reverse dependencies a
//! verification manifest must name and rerun (MVP §18 L1270), and the registered regression consumers
//! (`schemas/workspace/regression-consumers.toml`, WP-D3-01 task 1) whose closure the symbol reaches.

use crate::layers::rust_sources;
use crate::util::{rel, strip_rust_noncode};
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use serde_json::json;
use std::collections::BTreeSet;
use std::path::Path;

/// The regression-consumer registry, relative to the repository root.
pub const REGISTRY: &str = "schemas/workspace/regression-consumers.toml";

/// One registered regression consumer (SEAM-01 §3.20 "Regression consumers").
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegressionConsumer {
    /// Unique ID.
    pub id: String,
    /// `plugin`, `scenario` or `suite`.
    pub kind: String,
    /// First-party packages whose dependency closure the consumer exercises.
    pub packages: Vec<String>,
    /// Repository path of the consumer (required for a scenario).
    #[serde(default)]
    pub path: Option<String>,
    /// The command that reruns it.
    pub rerun: String,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Registry {
    #[serde(default)]
    consumer: Vec<RegressionConsumer>,
}

const KINDS: [&str; 3] = ["plugin", "scenario", "suite"];

/// Parses and checks a registry text against the workspace. Fails closed: a consumer the gate cannot resolve would
/// otherwise drop out of every manifest silently.
pub fn parse_registry(ws: &Workspace, root: &Path, text: &str) -> Result<Vec<RegressionConsumer>> {
    let r: Registry = toml::from_str(text).with_context(|| format!("parsing {REGISTRY}"))?;
    let mut ids = BTreeSet::new();
    for c in &r.consumer {
        if c.id.is_empty() || !ids.insert(c.id.as_str()) {
            bail!("{REGISTRY}: empty or duplicate consumer id {:?}", c.id);
        }
        if !KINDS.contains(&c.kind.as_str()) {
            bail!(
                "{REGISTRY}: consumer {}: unknown kind {:?} (one of {KINDS:?})",
                c.id,
                c.kind
            );
        }
        if c.packages.is_empty() {
            bail!("{REGISTRY}: consumer {}: no packages", c.id);
        }
        if let Some(p) = c
            .packages
            .iter()
            .find(|p| !ws.pkgs.contains_key(p.as_str()))
        {
            bail!(
                "{REGISTRY}: consumer {}: {p} is not a first-party package",
                c.id
            );
        }
        match &c.path {
            Some(p) if !root.join(p).exists() => {
                bail!("{REGISTRY}: consumer {}: path {p} does not exist", c.id)
            }
            None if c.kind == "scenario" => {
                bail!("{REGISTRY}: consumer {}: a scenario needs a path", c.id)
            }
            _ => {}
        }
        if c.rerun.trim().is_empty() {
            bail!("{REGISTRY}: consumer {}: empty rerun command", c.id);
        }
    }
    Ok(r.consumer)
}

/// Loads the registry at [`REGISTRY`]; a missing file is an error.
pub fn load_registry(ws: &Workspace, root: &Path) -> Result<Vec<RegressionConsumer>> {
    let p = root.join(REGISTRY);
    let text = std::fs::read_to_string(&p).with_context(|| format!("reading {}", p.display()))?;
    parse_registry(ws, root, &text)
}

/// Finds definitions, users and test users of `symbol`, the reverse dependencies of the defining packages, and the
/// registered regression consumers the symbol reaches.
pub fn find(
    ws: &Workspace,
    root: &Path,
    registry: &[RegressionConsumer],
    symbol: &str,
) -> Result<serde_json::Value> {
    let word = Regex::new(&format!(r"\b{}\b", regex::escape(symbol)))?;
    let def = Regex::new(&format!(
        r"\b(struct|enum|trait|fn|type|const|static|mod|union|macro_rules!)\s+{}\b",
        regex::escape(symbol)
    ))?;
    let mut defining = BTreeSet::new();
    let mut using = BTreeSet::new();
    let mut users = BTreeSet::new();
    let mut tests = BTreeSet::new();
    for p in ws.pkgs.values() {
        for (path, text) in rust_sources(&p.dir) {
            let code = strip_rust_noncode(&text);
            if !word.is_match(&code) {
                continue;
            }
            let r = rel(root, Path::new(&path));
            if def.is_match(&code) {
                defining.insert(p.name.clone());
            }
            if r.contains("/tests/") || r.contains("/benches/") || code.contains("#[cfg(test)]") {
                tests.insert(r.clone());
            }
            using.insert(p.name.clone());
            users.insert(r);
        }
    }
    let mut rdeps = BTreeSet::new();
    for d in &defining {
        for p in ws.pkgs.values() {
            if p.name != *d && ws.fp_closure(&p.name).contains(d) {
                rdeps.insert(p.name.clone());
            }
        }
    }
    let mut regression = Vec::new();
    for c in registry {
        let mut because = BTreeSet::new();
        for p in &c.packages {
            let closure = ws.fp_closure(p);
            for d in defining.iter().filter(|d| closure.contains(*d)) {
                because.insert(if d == p {
                    format!("{p} defines {symbol}")
                } else {
                    format!("{p} depends on {d}, which defines {symbol}")
                });
            }
            if using.contains(p) && !defining.contains(p) {
                because.insert(format!("{p} uses {symbol}"));
            }
        }
        if !because.is_empty() {
            regression.push(json!({
                "id": c.id,
                "kind": c.kind,
                "path": c.path,
                "rerun": c.rerun,
                "because": because,
            }));
        }
    }
    Ok(json!({
        "symbol": symbol,
        "command": format!("cargo xtask consumers {symbol}"),
        "defined_in": defining,
        "reverse_dependencies": rdeps,
        "test_files": tests,
        "files": users,
        "regression_consumers": regression,
    }))
}

/// Entry point: prints the JSON fragment for `existing_consumers`.
#[allow(clippy::print_stdout)] // CLI output
pub fn run(root: &Path, symbol: &str) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let registry = load_registry(&ws, root)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&find(&ws, root, &registry, symbol)?)?
    );
    Ok(true)
}

/// Maps repository-relative paths to the first-party package that owns each (the deepest package directory that
/// contains it); paths outside every package are returned apart.
pub fn packages_of(
    ws: &Workspace,
    root: &Path,
    files: &[String],
) -> (BTreeSet<String>, Vec<String>) {
    let dirs: Vec<(String, &str)> = ws
        .pkgs
        .values()
        .map(|p| (rel(root, &p.dir), p.name.as_str()))
        .collect();
    let mut pkgs = BTreeSet::new();
    let mut unowned = Vec::new();
    for f in files {
        let owner = dirs
            .iter()
            .filter(|(d, _)| {
                f.strip_prefix(d.as_str())
                    .is_some_and(|r| r.starts_with('/'))
            })
            .max_by_key(|(d, _)| d.len());
        match owner {
            Some((_, name)) => {
                pkgs.insert((*name).to_owned());
            }
            None => unowned.push(f.clone()),
        }
    }
    (pkgs, unowned)
}

/// Workspace-wide build inputs outside every package: a change to one rebuilds every package of that workspace (the
/// root, or the nested `plugins/` one with its own lockfile and toolchain pin).
const ROOT_WIDE: [&str; 4] = [
    "Cargo.lock",
    "Cargo.toml",
    "rust-toolchain.toml",
    ".cargo/config.toml",
];
const PLUGINS_WIDE: [&str; 3] = [
    "plugins/Cargo.lock",
    "plugins/Cargo.toml",
    "plugins/rust-toolchain.toml",
];

/// The registered regression consumers a set of changed files reaches: a changed package in one of its packages'
/// first-party closure, a workspace-wide build input of a workspace one of its packages belongs to, or a file under
/// its own `path`.
pub fn for_changes(
    ws: &Workspace,
    root: &Path,
    registry: &[RegressionConsumer],
    changed: &BTreeSet<String>,
    files: &[String],
) -> Vec<serde_json::Value> {
    let plugins = root.join("plugins");
    let mut out = Vec::new();
    for c in registry {
        let mut because = BTreeSet::new();
        for f in files {
            let own = c.path.as_deref().is_some_and(|p| {
                let p = p.trim_end_matches('/');
                f == p || f.strip_prefix(p).is_some_and(|r| r.starts_with('/'))
            });
            if own {
                because.insert(format!("its own file {f} changed"));
            }
            let in_plugins =
                |p: &String| ws.pkgs.get(p).is_some_and(|k| k.dir.starts_with(&plugins));
            if ROOT_WIDE.contains(&f.as_str()) && c.packages.iter().any(|p| !in_plugins(p)) {
                because.insert(format!("{f} changed (root workspace build input)"));
            }
            if PLUGINS_WIDE.contains(&f.as_str()) && c.packages.iter().any(in_plugins) {
                because.insert(format!("{f} changed (plugins workspace build input)"));
            }
        }
        for p in &c.packages {
            let closure = ws.fp_closure(p);
            for d in changed.iter().filter(|d| closure.contains(*d)) {
                because.insert(if d == p {
                    format!("{p} changed")
                } else {
                    format!("{p} depends on {d}, which changed")
                });
            }
        }
        if !because.is_empty() {
            out.push(json!({
                "id": c.id,
                "kind": c.kind,
                "path": c.path,
                "rerun": c.rerun,
                "because": because,
            }));
        }
    }
    out
}

/// `cargo xtask consumers --since REV`: the regression consumers a branch must rerun, from the files changed between
/// the merge base of `REV` and `HEAD` (committed changes only).
#[allow(clippy::print_stdout)] // CLI output
pub fn run_since(root: &Path, rev: &str) -> Result<bool> {
    let s = since(root, rev)?;
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "since": rev,
            "command": format!("cargo xtask consumers --since {rev}"),
            "changed_files": s.files.len(),
            "changed_packages": s.changed,
            "files_outside_packages": s.unowned,
            "regression_consumers": s.consumers,
        }))?
    );
    Ok(true)
}

/// What `consumers --since REV` finds: the changed files, the packages owning them, the files no package owns and the
/// registered regression consumers they reach (as [`for_changes`] reports them).
pub struct Since {
    /// Files changed between the merge base of `REV` and `HEAD`.
    pub files: Vec<String>,
    /// Their deepest owning packages.
    pub changed: BTreeSet<String>,
    /// Changed files no package owns.
    pub unowned: Vec<String>,
    /// The regression consumers reached, each `{id, kind, path, rerun, because}`.
    pub consumers: Vec<serde_json::Value>,
}

/// The regression consumers a branch must rerun since `rev` (the computation behind `consumers --since`, shared with
/// `evidence validate --since`, WP-D3-01).
///
/// # Errors
/// `rev` is not a revision (or starts with `-`), git fails, or the workspace or registry does not load.
pub fn since(root: &Path, rev: &str) -> Result<Since> {
    if rev.starts_with('-') {
        bail!("consumers --since: {rev:?} is not a revision");
    }
    let out = crate::util::run_capture(
        std::process::Command::new("git")
            .current_dir(root)
            .args(["diff", "--name-only", "--no-renames", "-z"])
            .arg(format!("{rev}...HEAD"))
            .arg("--"),
    )
    .with_context(|| format!("git diff --name-only {rev}...HEAD"))?;
    let files: Vec<String> = out
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    let ws = Workspace::load(root)?;
    let registry = load_registry(&ws, root)?;
    let (changed, unowned) = packages_of(&ws, root, &files);
    let consumers = for_changes(&ws, root, &registry, &changed, &files);
    Ok(Since {
        files,
        changed,
        unowned,
        consumers,
    })
}

/// Whether a recorded run's `test` text names the registered `rerun` command: every token of the command, other than
/// a `<placeholder>`, appears in the run's tokens in order (manifests record commands with extra flags such as
/// `--locked`, more `-p` packages and a result suffix). Tokens compare whole, after trailing `:`, `,`, `;` or `.` is
/// trimmed, so `-p a` never matches `-p ab`.
pub fn names_rerun(test: &str, rerun: &str) -> bool {
    let want = rerun_tokens(rerun);
    if want.is_empty() {
        return false;
    }
    let mut have = test
        .split_whitespace()
        .map(|t| t.trim_end_matches([':', ',', ';', '.']));
    want.iter().all(|w| have.any(|h| h == *w))
}

/// The required tokens of a registered `rerun` command: split on whitespace outside `<...>`, so a placeholder with
/// spaces (`<0600 file>`) stays one token, then every token holding a placeholder (`<b>`, `a=<ip:port>,<sni-a>,...`)
/// is dropped: a recorded run fills those in.
fn rerun_tokens(rerun: &str) -> Vec<String> {
    let (mut out, mut cur, mut depth) = (Vec::new(), String::new(), 0usize);
    for ch in rerun.chars() {
        match ch {
            '<' => {
                depth += 1;
                cur.push(ch);
            }
            '>' if depth > 0 => {
                depth -= 1;
                cur.push(ch);
            }
            c if c.is_whitespace() && depth == 0 => {
                if !cur.is_empty() {
                    out.push(std::mem::take(&mut cur));
                }
            }
            c => cur.push(c),
        }
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out.retain(|t| !t.contains('<'));
    out
}

/// The repository paths a manifest's `modified_files` names: the first whitespace token of each entry (entries on main
/// carry notes such as `Cargo.lock (bumped)`).
pub fn manifest_paths(m: &crate::evidence::VerificationManifest) -> Vec<String> {
    m.modified_files
        .iter()
        .filter_map(|e| e.split_whitespace().next())
        .map(|p| p.trim_end_matches([':', ',', ';']).to_owned())
        .filter(|p| !p.is_empty())
        .collect()
}

/// The rerun verdict of every registered regression consumer a manifest's own `modified_files` reach (WP-D4-02 task
/// 7), and the paths outside every package. The reach comes from the registry and the dependency graph, never from the
/// manifest's `existing_consumers`; its own file list keeps a train union from charging one member's change to another
/// member's manifest.
pub fn manifest_verdicts(
    ws: &Workspace,
    root: &Path,
    registry: &[RegressionConsumer],
    m: &crate::evidence::VerificationManifest,
) -> (Vec<serde_json::Value>, Vec<String>) {
    let files = manifest_paths(m);
    let (changed, unowned) = packages_of(ws, root, &files);
    let reached = for_changes(ws, root, registry, &changed, &files);
    (rerun_verdicts(&reached, &m.consumer_runs), unowned)
}

/// Whether a consumer verdict fails the gate (XO ruling N1 on #2619): only an off-card consumer, one whose registered
/// rerun is a cargo command (CP-007/CP-008, the hosted CP-007 run, pdk-probe). A consumer that needs a bed or the card
/// (the S3 scenarios, run by `nv-stx-scenarios`) is reported as owed, never failed.
pub fn fails_gate(v: &serde_json::Value) -> bool {
    v["rerun"]
        .as_str()
        .is_some_and(|r| r.split_whitespace().next() == Some("cargo"))
}

/// The `evidence validate` gate (ci; WP-D4-02 task 7): for each verification manifest the change adds or modifies
/// (`evidence::manifests_counted`, so manifests already on main are never judged), the reached regression consumers
/// with no `Pass` rerun, as `(manifest, verdict)`. No counted manifest: empty, and the workspace is not loaded. A
/// counted manifest that does not parse is left to `evidence validate`, which rejects it.
pub fn changed_manifest_gaps(
    root: &Path,
    changed: &[String],
) -> Result<Vec<(String, serde_json::Value)>> {
    let counted = crate::evidence::manifests_counted(root, changed);
    if counted.is_empty() {
        return Ok(Vec::new());
    }
    let ws = Workspace::load(root)?;
    let registry = load_registry(&ws, root)?;
    let mut gaps = Vec::new();
    for p in counted {
        let Some(m) = std::fs::read(root.join(p))
            .ok()
            .and_then(|d| serde_json::from_slice::<crate::evidence::VerificationManifest>(&d).ok())
        else {
            continue;
        };
        let (verdicts, _) = manifest_verdicts(&ws, root, &registry, &m);
        gaps.extend(
            verdicts
                .into_iter()
                .filter(|v| v["verdict"] != "rerun")
                .map(|v| (p.to_owned(), v)),
        );
    }
    Ok(gaps)
}

/// The rerun verdict of each reached regression consumer (WP-D4-02 task 7): `rerun` when a `consumer_runs` entry
/// names its registered `rerun` command ([`names_rerun`]) with outcome `Pass`; `not-pass` when one names it with any
/// other outcome (a NO DATA rerun is never a pass); `missing` when none names it. A bare consumer id names no command
/// and never counts (XO, #2619 L1).
pub fn rerun_verdicts(
    reached: &[serde_json::Value],
    runs: &[crate::evidence::ConsumerRun],
) -> Vec<serde_json::Value> {
    reached
        .iter()
        .map(|c| {
            let id = c["id"].as_str().unwrap_or_default();
            let rerun = c["rerun"].as_str().unwrap_or_default().trim();
            let named: Vec<&crate::evidence::ConsumerRun> = runs
                .iter()
                .filter(|r| names_rerun(&r.test, rerun))
                .collect();
            let pass = named.iter().find(|r| r.outcome == "Pass");
            let (verdict, run) = match (pass, named.first()) {
                (Some(r), _) => ("rerun", Some(*r)),
                (None, Some(r)) => ("not-pass", Some(*r)),
                (None, None) => ("missing", None),
            };
            json!({
                "id": id,
                "rerun": rerun,
                "because": c["because"],
                "verdict": verdict,
                "run_id": run.map(|r| r.run_id.as_str()),
                "outcome": run.map(|r| r.outcome.as_str()),
            })
        })
        .collect()
}

/// `cargo xtask consumers --manifest PATH` (WP-D4-02 task 7; MVP §18 L1270, L1274): the registered regression
/// consumers the manifest's `modified_files` reach, worked out from the registry and the dependency graph (not from
/// the manifest's own `existing_consumers`), each with its rerun verdict against `consumer_runs`. False when any is
/// `missing` or `not-pass`.
#[allow(clippy::print_stdout)] // CLI output
pub fn run_manifest(root: &Path, path: &str) -> Result<bool> {
    let p = Path::new(path);
    if p.is_absolute()
        || p.components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        bail!("consumers --manifest: {path:?} must be a path inside the repository, without `..`");
    }
    let text = std::fs::read_to_string(root.join(p)).with_context(|| format!("reading {path}"))?;
    let v: serde_json::Value =
        serde_json::from_str(&text).with_context(|| format!("{path}: not JSON"))?;
    if v.get("schema").and_then(|s| s.as_str()) != Some(crate::evidence::VERIFICATION_MANIFEST) {
        bail!(
            "{path}: not a {} record",
            crate::evidence::VERIFICATION_MANIFEST
        );
    }
    let m: crate::evidence::VerificationManifest = serde_json::from_value(v)
        .with_context(|| format!("{path}: not a valid verification manifest"))?;
    let ws = Workspace::load(root)?;
    let registry = load_registry(&ws, root)?;
    let (verdicts, unowned) = manifest_verdicts(&ws, root, &registry, &m);
    let gaps = verdicts.iter().filter(|v| v["verdict"] != "rerun").count();
    println!(
        "{}",
        serde_json::to_string_pretty(&json!({
            "manifest": path,
            "command": format!("cargo xtask consumers --manifest {path}"),
            "modified_files": m.modified_files.len(),
            "files_outside_packages": unowned,
            "regression_consumers": verdicts,
            "not_rerun": gaps,
        }))?
    );
    Ok(gaps == 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(test: &str, outcome: &str) -> crate::evidence::ConsumerRun {
        crate::evidence::ConsumerRun {
            test: test.to_owned(),
            run_id: format!("log/{test}"),
            outcome: outcome.to_owned(),
        }
    }

    // A recorded command names the registered one with extra flags, packages and a result suffix; a package whose
    // name only starts with the registered one, or a missing token, does not.
    #[test]
    fn wp_d4_02_task_7_a_recorded_command_names_the_registered_rerun_token_by_token() {
        let pdk = "cargo test --manifest-path plugins/Cargo.toml -p nv-stx-pdk-probe";
        assert!(names_rerun(
            "cargo test --locked --manifest-path plugins/Cargo.toml -p nv-stx-pdk-probe: 6 passed, exit 0",
            pdk
        ));
        assert!(names_rerun(
            "cargo test --manifest-path plugins/Cargo.toml -p nv-stx-cp-007-validator -p nv-stx-pdk-probe",
            pdk
        ));
        assert!(!names_rerun(
            "cargo test --manifest-path plugins/Cargo.toml -p nv-stx-pdk-probe-x",
            pdk
        ));
        assert!(!names_rerun("cargo test -p nv-stx-pdk-probe", pdk));
        assert!(names_rerun(
            "nv-stx-scenarios scenario run tests/scenarios/s3/a.toml --endpoint 127.0.0.1:9000",
            "nv-stx-scenarios scenario run tests/scenarios/s3/a.toml --endpoint <ip:port>"
        ));
        assert!(!names_rerun("anything", "<only-a-placeholder>"));
        // the registry's own scenario commands: placeholders with spaces or joined by commas are filled in by a run
        let two = "nv-stx-scenarios scenario run tests/scenarios/s3/two-namespace-isolation/scenario.toml --actor \
                   a=<ip:port>,<sni-a>,<creds-a 0600 file>,<bucket> --actor b=<ip:port>,<sni-b>,<creds-b 0600 file>,\
                   <bucket> --ca <ca.pem> --out <dir>";
        assert!(names_rerun(
            "nv-stx-scenarios scenario run tests/scenarios/s3/two-namespace-isolation/scenario.toml --actor \
             a=127.0.0.1:9000,a.s3,ca,bk --actor b=127.0.0.1:9001,b.s3,cb,bk --ca ca.pem --out o: Pass",
            two
        ));
        let one = "nv-stx-scenarios scenario run tests/scenarios/s3/put-get-head-delete/scenario.toml --endpoint \
                   <ip:port> --host <sni> --ca <ca.pem> --creds <0600 file> --bucket <b> --out <dir>";
        assert!(names_rerun(
            "nv-stx-scenarios scenario run tests/scenarios/s3/put-get-head-delete/scenario.toml --endpoint \
             127.0.0.1:9000 --host s3 --ca ca.pem --creds c --bucket b --out o",
            one
        ));
        assert!(!names_rerun(
            "nv-stx-scenarios scenario run tests/scenarios/s3/put-get-head-delete/scenario.toml --endpoint \
             127.0.0.1:9000 --ca ca.pem --creds c --bucket b --out o",
            one
        ));
    }

    // The ci `evidence validate` gate: a change with no verification manifest is never judged (the workspace is not
    // even loaded: this root has none), and a manifest's free-text entries name their path by the first token.
    #[test]
    fn wp_d4_02_task_7_the_gate_judges_only_manifests_the_change_adds() {
        let dir = std::env::temp_dir().join(format!("nvstx-consgate-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        let none = changed_manifest_gaps(&dir, &["crates/nv-stx-lb/src/lib.rs".to_owned()]);
        let _ = std::fs::remove_dir_all(&dir);
        assert!(none.expect("no manifest: no workspace load").is_empty());
        let m: crate::evidence::VerificationManifest = serde_json::from_value(json!({
            "schema": crate::evidence::VERIFICATION_MANIFEST, "change_id": "x", "seams_touched": [],
            "modified_files": ["Cargo.lock (bumped)", "plugins/cp-007-validator/src/main.rs: the fix", " "],
            "new_tests": [], "existing_consumers": [], "consumer_runs": [],
            "harness_health": {"pre": "Healthy", "post": "Healthy"}, "falsification": []
        }))
        .expect("manifest");
        assert_eq!(
            manifest_paths(&m),
            ["Cargo.lock", "plugins/cp-007-validator/src/main.rs"]
        );
    }

    // WP-D4-02 task 7: a reached consumer counts as rerun only with a Pass run naming its command; a bare id with
    // outcome Pass names no command and never counts (XO, #2619 L1).
    #[test]
    fn wp_d4_02_task_7_rerun_verdicts_need_a_pass_run_per_reached_consumer() {
        let reached = [
            json!({"id": "a", "rerun": "cargo test -p a", "because": ["a changed"]}),
            json!({"id": "b", "rerun": "cargo test -p b", "because": ["b changed"]}),
            json!({"id": "c", "rerun": "cargo test -p c", "because": ["c changed"]}),
            json!({"id": "d", "rerun": "cargo test -p d", "because": ["d changed"]}),
        ];
        let runs = [
            run(" cargo test -p a ", "Pass"),
            run("cargo test -p b: 3 failed", "ProductFailure"),
            run("c", "Pass"),
            run("d", "NoData"),
            run("cargo test -p d", "Pass"),
            run("cargo test -p cc", "Pass"),
        ];
        let got: Vec<(String, String)> = rerun_verdicts(&reached, &runs)
            .iter()
            .map(|v| {
                (
                    v["id"].as_str().expect("id").to_owned(),
                    v["verdict"].as_str().expect("verdict").to_owned(),
                )
            })
            .collect();
        let want = [
            ("a", "rerun"),
            ("b", "not-pass"),
            ("c", "missing"),
            ("d", "rerun"),
        ];
        assert_eq!(
            got,
            want.map(|(i, v)| (i.to_owned(), v.to_owned())).to_vec()
        );
    }

    // The reached set comes from the registry and the graph: a manifest that changes a CP-007 source but names no
    // consumer and reruns nothing still owes the CP-007 rerun; naming that rerun as Pass clears it.
    #[test]
    fn wp_d4_02_task_7_a_manifest_owes_the_cp_007_rerun_its_change_reaches() {
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let reg = load_registry(&ws, &root).expect("the committed registry is valid");
        let files = vec!["plugins/cp-007-validator/src/main.rs".to_owned()];
        let (pkgs, _) = packages_of(&ws, &root, &files);
        let reached = for_changes(&ws, &root, &reg, &pkgs, &files);
        let cmd = reached[0]["rerun"].as_str().expect("rerun").to_owned();
        let none = rerun_verdicts(&reached, &[]);
        assert_eq!(none.len(), 1, "{none:?}");
        assert_eq!(none[0]["id"], "cp-007-validator");
        assert_eq!(none[0]["verdict"], "missing");
        let done = rerun_verdicts(&reached, &[run(&cmd, "Pass")]);
        assert_eq!(done[0]["verdict"], "rerun", "{done:?}");

        // The gate's per-manifest form reads the manifest's own entries (free text after the path).
        let m: crate::evidence::VerificationManifest = serde_json::from_value(json!({
            "schema": crate::evidence::VERIFICATION_MANIFEST, "change_id": "x", "seams_touched": [],
            "modified_files": ["plugins/cp-007-validator/src/main.rs (the fix)", "PLANS/README.md"],
            "new_tests": [], "existing_consumers": [], "consumer_runs": [],
            "harness_health": {"pre": "Healthy", "post": "Healthy"}, "falsification": []
        }))
        .expect("manifest");
        let (v, unowned) = manifest_verdicts(&ws, &root, &reg, &m);
        assert_eq!(v.len(), 1, "{v:?}");
        assert_eq!(
            (v[0]["id"].as_str(), v[0]["verdict"].as_str()),
            (Some("cp-007-validator"), Some("missing"))
        );
        assert_eq!(unowned, ["PLANS/README.md"]);

        // XO ruling N1: on the committed registry, the cargo-rerun consumers fail the gate and the bed or card
        // scenarios are only owed.
        let as_json = |c: &RegressionConsumer| json!({"id": c.id, "rerun": c.rerun});
        for c in &reg {
            let off_card = c.rerun.trim_start().starts_with("cargo ");
            assert_eq!(fails_gate(&as_json(c)), off_card, "{}", c.id);
        }
        for id in [
            "cp-007-validator",
            "cp-008-derived-output",
            "cp-007-hosted",
            "pdk-probe",
        ] {
            let c = reg.iter().find(|c| c.id == id).expect(id);
            assert!(fails_gate(&as_json(c)), "{id} fails the gate");
        }
        for id in ["s3-put-get-head-delete", "s3-two-namespace-isolation"] {
            let c = reg.iter().find(|c| c.id == id).expect(id);
            assert!(!fails_gate(&as_json(c)), "{id} is only owed");
        }
        assert!(
            !fails_gate(&json!({"id": "x"})),
            "no rerun command: never failed"
        );
    }

    fn ids(v: &serde_json::Value) -> Vec<String> {
        v["regression_consumers"]
            .as_array()
            .expect("regression_consumers is an array")
            .iter()
            .map(|c| c["id"].as_str().expect("id").to_owned())
            .collect()
    }

    // One workspace load and registry parse for every case: the registry is checked against cargo metadata (an
    // oracle independent of the registry text), then the symbol cases run against it.
    #[test]
    fn regression_consumers_follow_the_registry_and_the_dependency_graph() {
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let reg = load_registry(&ws, &root).expect("the committed registry is valid");
        assert!(reg.iter().any(|c| c.id == "cp-007-validator"), "{reg:?}");

        // A plugin SDK contract reaches CP-007 and CP-008 through their only dependency.
        let sdk = find(&ws, &root, &reg, "CommittedEvent").expect("find");
        assert!(
            sdk["defined_in"]
                .as_array()
                .is_some_and(|d| d.iter().any(|x| x == "nv-stx-plugin-sdk")),
            "{sdk}"
        );
        let got = ids(&sdk);
        assert!(got.contains(&"cp-007-validator".to_owned()), "{got:?}");
        assert!(got.contains(&"cp-008-derived-output".to_owned()), "{got:?}");

        // An S3 contract reaches the raw S3 scenario through nv-stx-lb.
        let s3 = find(&ws, &root, &reg, "S3OperationId").expect("find");
        assert!(
            ids(&s3).contains(&"s3-put-get-head-delete".to_owned()),
            "{s3}"
        );

        // S3.13 (WP-D2-13 task 1): a host-side hook or receipt contract reaches the hosted CP-007 run (the plugin
        // crate itself never depends on the host).
        for symbol in ["HookDispatcher", "ProcessingReceipt"] {
            let host = find(&ws, &root, &reg, symbol).expect("find");
            assert!(ids(&host).contains(&"cp-007-hosted".to_owned()), "{host}");
        }

        // A symbol only xtask defines and uses reaches no registered consumer.
        let own = find(&ws, &root, &reg, "RegressionConsumer").expect("find");
        assert!(ids(&own).is_empty(), "{own}");

        // Fail closed on a registry the gate cannot resolve.
        let bad = |text: &str| parse_registry(&ws, &root, text).expect_err("refused");
        let one = |id: &str, kind: &str, pkg: &str, path: &str| {
            format!(
                "[[consumer]]\nid = \"{id}\"\nkind = \"{kind}\"\npackages = [\"{pkg}\"]\n{path}rerun = \"x\"\n"
            )
        };
        let ok = one("a", "plugin", "nv-stx-pdk-probe", "");
        assert!(parse_registry(&ws, &root, &ok).is_ok());
        assert!(bad(&format!("{ok}{ok}")).to_string().contains("duplicate"));
        assert!(
            bad(&one("a", "nope", "nv-stx-pdk-probe", ""))
                .to_string()
                .contains("unknown kind")
        );
        assert!(
            bad(&one("a", "plugin", "nv-stx-no-such", ""))
                .to_string()
                .contains("not a first-party package")
        );
        assert!(
            bad(&one("a", "scenario", "nv-stx-lb", ""))
                .to_string()
                .contains("needs a path")
        );
        assert!(
            bad(&one("a", "plugin", "nv-stx-lb", "path = \"no/such/dir\"\n"))
                .to_string()
                .contains("does not exist")
        );
    }

    // `--since`: changed files map to their deepest owning package, and the consumers follow the dependency graph.
    #[test]
    fn changed_files_select_the_consumers_that_import_them() {
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let reg = load_registry(&ws, &root).expect("the committed registry is valid");
        let pick = |files: &[&str]| {
            let files: Vec<String> = files.iter().map(|s| (*s).to_owned()).collect();
            let (pkgs, unowned) = packages_of(&ws, &root, &files);
            let ids: Vec<String> = for_changes(&ws, &root, &reg, &pkgs, &files)
                .iter()
                .map(|c| c["id"].as_str().expect("id").to_owned())
                .collect();
            (pkgs, unowned, ids)
        };

        // The plugin SDK reaches every registered plugin; a plugin's own file reaches only that plugin.
        let (pkgs, _, ids) = pick(&["crates/nv-stx-plugin-sdk/src/context.rs"]);
        assert_eq!(pkgs.iter().collect::<Vec<_>>(), ["nv-stx-plugin-sdk"]);
        for id in ["cp-007-validator", "cp-008-derived-output", "pdk-probe"] {
            assert!(ids.contains(&id.to_owned()), "{ids:?}");
        }
        let (pkgs, _, ids) = pick(&["plugins/cp-007-validator/src/main.rs"]);
        assert_eq!(pkgs.iter().collect::<Vec<_>>(), ["nv-stx-cp-007-validator"]);
        assert_eq!(ids, ["cp-007-validator"]);

        // An S3 contract reaches the raw S3 scenario through nv-stx-lb.
        let (_, _, ids) = pick(&["crates/nv-stx-s3/src/op.rs"]);
        assert!(
            ids.contains(&"s3-put-get-head-delete".to_owned()),
            "{ids:?}"
        );

        // xtask and plain documents reach no consumer; a document is reported outside every package, and a
        // sibling directory sharing a name prefix is not owned by the shorter one.
        let (pkgs, unowned, ids) = pick(&["tools/xtask/src/lib.rs", "PLANS/README.md"]);
        assert!(ids.is_empty(), "{ids:?}");
        assert!(!pkgs.contains("nv-stx-plugin-sdk"));
        assert_eq!(unowned, ["PLANS/README.md"]);
        let (pkgs, _, _) = pick(&["crates/nv-stx-plugin-sdk-macros/src/lib.rs"]);
        assert_eq!(
            pkgs.iter().collect::<Vec<_>>(),
            ["nv-stx-plugin-sdk-macros"]
        );

        // A root build input (outside every package) reaches the consumers built in the root workspace, not the
        // plugins, which have their own lockfile and pin; the plugins' build inputs reach only the plugins.
        let (pkgs, unowned, ids) = pick(&["Cargo.lock"]);
        assert!(
            pkgs.is_empty() && unowned == ["Cargo.lock"],
            "{pkgs:?} {unowned:?}"
        );
        // S3.13: the hosted CP-007 run is a root-workspace consumer (nv-stx-storage's closure), so the root lockfile
        // reaches it too.
        assert_eq!(
            ids,
            [
                "cp-007-hosted",
                "s3-put-get-head-delete",
                "s3-two-namespace-isolation"
            ]
        );
        let (_, _, ids) = pick(&["plugins/Cargo.lock"]);
        assert_eq!(
            ids,
            ["cp-007-validator", "cp-008-derived-output", "pdk-probe"]
        );

        // A consumer's own file (the S3 scenario belongs to nv-stx-scenarios, outside lb's closure) reaches it.
        let (_, _, ids) = pick(&["tests/scenarios/s3/put-get-head-delete/scenario.toml"]);
        assert_eq!(ids, ["s3-put-get-head-delete"]);
    }
}
