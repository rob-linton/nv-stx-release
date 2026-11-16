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

#[cfg(test)]
mod tests {
    use super::*;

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
