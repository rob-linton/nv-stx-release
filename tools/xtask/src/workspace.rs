//! The first-party package model read from `cargo metadata` (root workspace and the nested `plugins/` workspace).

use crate::util::run_capture;
use anyhow::{Context, Result};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Dependency kind as Cargo reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DepKind {
    /// `[dependencies]`
    Normal,
    /// `[dev-dependencies]`
    Dev,
    /// `[build-dependencies]`
    Build,
}

/// One declared dependency of a package.
#[derive(Debug, Clone)]
pub struct Dep {
    /// Package name of the dependency.
    pub name: String,
    /// Kind.
    pub kind: DepKind,
    /// `optional = true`.
    pub optional: bool,
    /// Features the edge enables directly.
    pub features: Vec<String>,
    /// A path dependency inside the repository (first-party), except vendored third-party source.
    pub first_party: bool,
    /// A path dependency into `vendor/rust/` (vendored third-party source, SEAM-01 INV-WS-51).
    pub vendored: bool,
}

/// Repository directory that holds vendored third-party Rust source (SEAM-01 §3.1, INV-WS-51).
pub const VENDOR_RUST: &str = "vendor/rust";

/// `cargo metadata` arguments (before `--manifest-path <file>`). `--all-features` makes the package set the whole
/// feature-gated graph, so the class, build-script, proc-macro, native and vendored checks also see crates that only a
/// non-default feature pulls in (SEAM-01 0.9, CT-WS-47; for example CP-020's `baseline` prototype). The first-party
/// dependency edges are unaffected: `dependencies` lists optional dependencies either way.
pub const METADATA_ARGS: [&str; 6] = [
    "metadata",
    "--format-version",
    "1",
    "--locked",
    "--all-features",
    "--manifest-path",
];

/// A build target of a package.
#[derive(Debug, Clone)]
pub struct Target {
    /// Target kinds (`lib`, `bin`, `proc-macro`, `custom-build`, `test`, ...).
    pub kind: Vec<String>,
    /// Target name.
    pub name: String,
    /// Root source file.
    pub src_path: PathBuf,
}

/// A first-party package.
#[derive(Debug, Clone)]
pub struct Pkg {
    /// Package name.
    pub name: String,
    /// Package version.
    pub version: String,
    /// Directory of its Cargo.toml.
    pub dir: PathBuf,
    /// Raw `[package.metadata.nv-stx]` table, if any.
    pub meta: Option<Value>,
    /// Declared dependencies.
    pub deps: Vec<Dep>,
    /// `[features]` table.
    pub features: BTreeMap<String, Vec<String>>,
    /// Build targets.
    pub targets: Vec<Target>,
    /// `links` key.
    pub links: Option<String>,
}

impl Pkg {
    /// Value of a string metadata key.
    pub fn meta_str(&self, key: &str) -> Option<&str> {
        self.meta.as_ref()?.get(key)?.as_str()
    }
    /// Values of a string-list metadata key.
    pub fn meta_list(&self, key: &str) -> Vec<String> {
        self.meta
            .as_ref()
            .and_then(|m| m.get(key))
            .and_then(|v| v.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    }
    /// Normal (non-dev, non-build) first-party dependency names.
    pub fn fp_normal_deps(&self) -> impl Iterator<Item = &Dep> {
        self.deps
            .iter()
            .filter(|d| d.first_party && d.kind == DepKind::Normal)
    }
    /// Root source files of the lib/bin/proc-macro targets.
    pub fn roots(&self) -> Vec<&Path> {
        self.targets
            .iter()
            .filter(|t| {
                t.kind
                    .iter()
                    .any(|k| k == "lib" || k == "bin" || k == "proc-macro")
            })
            .map(|t| t.src_path.as_path())
            .collect()
    }
    /// True when the package has a build script.
    pub fn has_build_script(&self) -> bool {
        self.targets
            .iter()
            .any(|t| t.kind.iter().any(|k| k == "custom-build"))
    }
}

/// Third-party package facts needed by check-deps and dist (from the same metadata call).
#[derive(Debug, Clone)]
pub struct ThirdParty {
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Has a build script.
    pub build_script: bool,
    /// Is a proc-macro.
    pub proc_macro: bool,
    /// `links` key (native library it builds or links).
    pub links: Option<String>,
    /// Manifest directory (registry source, or the vendored tree).
    pub dir: PathBuf,
    /// Vendored third-party source under `vendor/rust/` (a path package that is not first-party, INV-WS-51).
    pub vendored: bool,
}

/// The repository's first-party packages and the third-party packages they resolve to.
#[derive(Debug, Clone, Default)]
pub struct Workspace {
    /// Repository root.
    pub root: PathBuf,
    /// First-party packages by name (root workspace and `plugins/`).
    pub pkgs: BTreeMap<String, Pkg>,
    /// Third-party packages by `name version`.
    pub third_party: BTreeMap<String, ThirdParty>,
}

impl Workspace {
    /// Loads the root workspace and, when present, the nested `plugins/` workspace.
    pub fn load(root: &Path) -> Result<Workspace> {
        let mut ws = Workspace {
            root: root.to_path_buf(),
            ..Workspace::default()
        };
        ws.add_metadata(&root.join("Cargo.toml"))?;
        let plugins = root.join("plugins/Cargo.toml");
        if plugins.exists() {
            ws.add_metadata(&plugins)?;
        }
        Ok(ws)
    }

    /// First-party packages of the root workspace that declare `[features]` (the nested `plugins/` workspace
    /// excluded), sorted: the `xtask ci` "clippy (feature packages, all features)" step lints them with every
    /// feature on (SEAM-01 0.9, CT-WS-47).
    pub fn feature_packages(&self) -> Vec<String> {
        let plugins = self.root.join("plugins");
        let mut v: Vec<String> = self
            .pkgs
            .values()
            .filter(|p| !p.features.is_empty() && !p.dir.starts_with(&plugins))
            .map(|p| p.name.clone())
            .collect();
        v.sort();
        v
    }

    /// Adds the packages of the cargo workspace at `manifest` (the root and nested `plugins/` loads; tests add a
    /// rendered template's workspace the same way).
    pub(crate) fn add_metadata(&mut self, manifest: &Path) -> Result<()> {
        let out = run_capture(
            Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .args(METADATA_ARGS)
                .arg(manifest),
        )
        .with_context(|| format!("cargo metadata for {}", manifest.display()))?;
        let v: Value = serde_json::from_str(&out).context("parsing cargo metadata")?;
        for p in v["packages"].as_array().into_iter().flatten() {
            let name = p["name"].as_str().unwrap_or_default().to_owned();
            let version = p["version"].as_str().unwrap_or_default().to_owned();
            let manifest = PathBuf::from(p["manifest_path"].as_str().unwrap_or_default());
            let dir = manifest.parent().map(Path::to_path_buf).unwrap_or_default();
            let targets: Vec<Target> = p["targets"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|t| Target {
                    kind: strs(&t["kind"]),
                    name: t["name"].as_str().unwrap_or_default().to_owned(),
                    src_path: PathBuf::from(t["src_path"].as_str().unwrap_or_default()),
                })
                .collect();
            let links = p["links"].as_str().map(str::to_owned);
            let vendor = self.root.join(VENDOR_RUST);
            // SEAM-01 INV-WS-51: a path package under vendor/rust/ is third-party, never first-party.
            let vendored = p["source"].is_null() && dir.starts_with(&vendor);
            if p["source"].is_null() && dir.starts_with(&self.root) && !vendored {
                let deps = p["dependencies"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|d| Dep {
                        name: d["name"].as_str().unwrap_or_default().to_owned(),
                        kind: match d["kind"].as_str() {
                            Some("dev") => DepKind::Dev,
                            Some("build") => DepKind::Build,
                            _ => DepKind::Normal,
                        },
                        optional: d["optional"].as_bool().unwrap_or(false),
                        features: strs(&d["features"]),
                        first_party: d["path"].as_str().is_some_and(|x| {
                            Path::new(x).starts_with(&self.root)
                                && !Path::new(x).starts_with(&vendor)
                        }),
                        vendored: d["path"]
                            .as_str()
                            .is_some_and(|x| Path::new(x).starts_with(&vendor)),
                    })
                    .collect();
                let features = p["features"]
                    .as_object()
                    .map(|o| o.iter().map(|(k, v)| (k.clone(), strs(v))).collect())
                    .unwrap_or_default();
                let meta = p["metadata"].get("nv-stx").cloned();
                self.pkgs.insert(
                    name.clone(),
                    Pkg {
                        name,
                        version,
                        dir,
                        meta,
                        deps,
                        features,
                        targets,
                        links,
                    },
                );
            } else {
                let tp = ThirdParty {
                    build_script: targets
                        .iter()
                        .any(|t| t.kind.iter().any(|k| k == "custom-build")),
                    proc_macro: targets
                        .iter()
                        .any(|t| t.kind.iter().any(|k| k == "proc-macro")),
                    name: name.clone(),
                    version: version.clone(),
                    links,
                    dir,
                    vendored,
                };
                self.third_party.insert(format!("{name} {version}"), tp);
            }
        }
        Ok(())
    }

    /// Transitive first-party closure of `start` over normal dependencies (including `start`).
    pub fn fp_closure(&self, start: &str) -> BTreeSet<String> {
        let mut seen = BTreeSet::new();
        let mut stack = vec![start.to_owned()];
        while let Some(n) = stack.pop() {
            if !seen.insert(n.clone()) {
                continue;
            }
            if let Some(p) = self.pkgs.get(&n) {
                for d in p.fp_normal_deps() {
                    stack.push(d.name.clone());
                }
            }
        }
        seen
    }

    /// Bin output names that two or more bin targets of one cargo workspace share (the root workspace, or the nested
    /// `plugins/` one, which builds into its own target directory), each with its packages, sorted. Two such bins
    /// write one `target/<profile>/<name>` and race when one build compiles both (cargo #6313, "output filename
    /// collision"): on 14 Nov 2026 a train union lost its test step to `failed to remove file
    /// target/debug/nv-stx-worker-launch`, the storage and lb launchers' shared name.
    pub fn shared_bin_names(&self) -> Vec<(String, Vec<String>)> {
        let plugins = self.root.join("plugins");
        let mut by: BTreeMap<(bool, String), Vec<String>> = BTreeMap::new();
        for p in self.pkgs.values() {
            for t in p
                .targets
                .iter()
                .filter(|t| t.kind.iter().any(|k| k == "bin"))
            {
                by.entry((p.dir.starts_with(&plugins), t.name.clone()))
                    .or_default()
                    .push(p.name.clone());
            }
        }
        by.into_iter()
            .filter(|(_, v)| v.len() > 1)
            .map(|((_, name), mut v)| {
                v.sort();
                (name, v)
            })
            .collect()
    }
}

fn strs(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| {
            a.iter()
                .filter_map(|x| x.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

/// Test helper: a package with metadata and first-party normal dependencies.
#[cfg(test)]
pub fn test_pkg(name: &str, meta: Value, deps: &[&str]) -> Pkg {
    Pkg {
        name: name.to_owned(),
        version: "0.1.0".into(),
        dir: PathBuf::from(format!("/nonexistent/{name}")),
        meta: Some(meta),
        deps: deps
            .iter()
            .map(|d| {
                let (n, f) = d.split_once('/').unwrap_or((d, ""));
                Dep {
                    name: n.to_owned(),
                    kind: DepKind::Normal,
                    optional: false,
                    features: f
                        .split(',')
                        .filter(|x| !x.is_empty())
                        .map(str::to_owned)
                        .collect(),
                    first_party: n.starts_with("nv-stx") || n == "xtask",
                    vendored: false,
                }
            })
            .collect(),
        features: BTreeMap::new(),
        targets: vec![],
        links: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// CT-WS-47: the metadata the checks read is the all-features graph.
    #[test]
    fn ct_ws_47_metadata_reads_every_feature() {
        assert!(METADATA_ARGS.contains(&"--all-features"));
        assert!(METADATA_ARGS.contains(&"--locked"));
    }

    /// CT-WS-47: only root-workspace packages that declare `[features]` are linted with every feature on; a package
    /// without features and a `plugins/` package are not (paired, so an empty list cannot pass).
    #[test]
    fn ct_ws_47_feature_packages() {
        let mut ws = Workspace {
            root: PathBuf::from("/r"),
            ..Workspace::default()
        };
        let mut with = test_pkg("nv-stx-cp-020-rack-telemetry", json!({}), &[]);
        with.dir = PathBuf::from("/r/providers/cp-020-rack-telemetry");
        with.features
            .insert("quic".into(), vec!["dep:quinn".into()]);
        let mut without = test_pkg("nv-stx-errors", json!({}), &[]);
        without.dir = PathBuf::from("/r/crates/nv-stx-errors");
        let mut plugin = test_pkg("nv-stx-cp-007-validator", json!({}), &[]);
        plugin.dir = PathBuf::from("/r/plugins/cp-007-validator");
        plugin.features.insert("x".into(), vec![]);
        for p in [with, without, plugin] {
            ws.pkgs.insert(p.name.clone(), p);
        }
        assert_eq!(
            ws.feature_packages(),
            vec!["nv-stx-cp-020-rack-telemetry".to_owned()]
        );
    }

    fn bin(name: &str) -> Target {
        Target {
            kind: vec!["bin".into()],
            name: name.into(),
            src_path: PathBuf::from(format!("/r/src/bin/{name}.rs")),
        }
    }

    /// Two bins of one workspace with one output name are reported; the same name in the root and the `plugins/`
    /// workspace (separate target directories) and a lib of the same name are not (paired, so an empty answer cannot
    /// pass on its own).
    #[test]
    fn shared_bin_names_finds_one_output_name_built_twice() {
        let mut ws = Workspace {
            root: PathBuf::from("/r"),
            ..Workspace::default()
        };
        let mut storage = test_pkg("nv-stx-storage", json!({}), &[]);
        storage.dir = PathBuf::from("/r/services/nv-stx-storage");
        storage.targets = vec![bin("nv-stx-storage"), bin("nv-stx-worker-launch")];
        let mut lb = test_pkg("nv-stx-lb", json!({}), &[]);
        lb.dir = PathBuf::from("/r/services/nv-stx-lb");
        lb.targets = vec![bin("nv-stx-lb"), bin("nv-stx-worker-launch")];
        let mut plugin = test_pkg("nv-stx-cp-007-validator", json!({}), &[]);
        plugin.dir = PathBuf::from("/r/plugins/cp-007-validator");
        plugin.targets = vec![bin("nv-stx-lb")];
        let mut lib = test_pkg("nv-stx-storage-lib", json!({}), &[]);
        lib.dir = PathBuf::from("/r/crates/nv-stx-storage-lib");
        lib.targets = vec![Target {
            kind: vec!["lib".into()],
            name: "nv-stx-storage".into(),
            src_path: PathBuf::from("/r/crates/nv-stx-storage-lib/src/lib.rs"),
        }];
        for p in [storage, lb, plugin, lib] {
            ws.pkgs.insert(p.name.clone(), p);
        }
        assert_eq!(
            ws.shared_bin_names(),
            vec![(
                "nv-stx-worker-launch".to_owned(),
                vec!["nv-stx-lb".to_owned(), "nv-stx-storage".to_owned()]
            )]
        );
    }

    /// No two bins of the repository's workspaces share an output name (cargo #6313): the storage and lb trusted
    /// launchers are `nv-stx-worker-launch` and `nv-stx-lb-worker-launch` (packaging/README.md installs both as
    /// `nv-stx-worker-launch`, each under its own role).
    #[test]
    fn no_two_workspace_bins_share_an_output_name() {
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        assert!(
            ws.pkgs.get("nv-stx-lb").is_some_and(|p| p
                .targets
                .iter()
                .any(|t| t.name == "nv-stx-lb-worker-launch")),
            "the lb's launcher bin is loaded (harness: the metadata holds bin targets)"
        );
        assert_eq!(
            ws.shared_bin_names(),
            vec![],
            "bins sharing one output name"
        );
    }
}
