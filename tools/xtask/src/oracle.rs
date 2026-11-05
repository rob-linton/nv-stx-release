//! The compile oracle for the `[mint.dev-only]` seals (SEAM-01 0.75 §3.5 "Call sites: the compile oracle", INV-WS-66,
//! CT-WS-76): the `ci` step "compile oracle (product targets)" and `cargo xtask compile-oracle`.
//!
//! The call-site scans of `check-layers` read source text; the compiler reads the program. With `resolver = "3"`
//! and edition 2024, dev-dependency features never unify into a `--lib --bins` build, so there every sealed
//! constructor is compiled out and product code naming one does not compile. Two runs: (i) default features, (ii)
//! every member feature except the `[mint.dev-only]` keys. Never `--all-features`, which turns the sealed keys on.

use crate::layers::Layers;
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use serde_json::Value;
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

/// Which oracle run (SEAM-01 §3.5): both are needed, since `cfg(not(feature = "x"))` code compiles only in the
/// first and feature-gated code only in the second.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OracleRun {
    /// (i) default features.
    Default,
    /// (ii) every member feature except `default` and the `[mint.dev-only]` keys ([`non_sealed_features`]).
    NonSealed,
}

impl OracleRun {
    fn label(self) -> &'static str {
        match self {
            OracleRun::Default => "(i) default features",
            OracleRun::NonSealed => "(ii) every non-sealed member feature",
        }
    }
}

/// The message format of every oracle run: rustc's diagnostics as JSON (their primary spans locate an error; the
/// probe runner reads them too) and cargo's `compiler-artifact` records (the sealed-feature check). The rendered
/// text of each diagnostic is printed to stderr, so a human sees cargo's usual output.
pub(crate) const MESSAGE_FORMAT: &str = "--message-format=json";

/// The fixed head of both runs. SEAM-01 INV-WS-66: product targets only (`--lib --bins`: libraries, binaries and
/// what they need, build scripts and proc macros included), never a test, bench or example target, and never
/// `--all-features`.
const ORACLE_BASE: [&str; 6] = [
    "check",
    "--workspace",
    "--lib",
    "--bins",
    "--locked",
    "--keep-going",
];

/// The cargo arguments of one oracle run. The one place they live: the `ci` step, `compile-oracle` and the probe
/// runner all call it, and `ct_ws_76_oracle_arguments_are_pinned` pins it.
pub(crate) fn oracle_args(run: OracleRun, features: &[String]) -> Vec<String> {
    let mut v: Vec<String> = ORACLE_BASE.iter().map(|s| (*s).to_owned()).collect();
    v.push(MESSAGE_FORMAT.to_owned());
    if run == OracleRun::NonSealed {
        v.push("--features".to_owned());
        v.push(features.join(","));
    }
    v
}

/// SEAM-01 INV-WS-66: run (ii)'s feature list, `package/feature` for every feature of every root-workspace member
/// (the nested `plugins/` workspace excluded, as in `Workspace::feature_packages`) except `default` and the keys of
/// `layers.toml` `[mint.dev-only]`. Sorted.
pub(crate) fn non_sealed_features(ws: &Workspace, layers: &Layers) -> Vec<String> {
    let sealed: BTreeSet<String> = layers.dev_only_grants().into_keys().collect();
    let plugins = ws.root.join("plugins");
    let mut v: Vec<String> = ws
        .pkgs
        .values()
        .filter(|p| !p.dir.starts_with(&plugins))
        .flat_map(|p| {
            p.features
                .keys()
                .filter(|f| f.as_str() != "default")
                .map(|f| format!("{}/{f}", p.name))
                .collect::<Vec<_>>()
        })
        .filter(|k| !sealed.contains(k))
        .collect();
    v.sort();
    v
}

/// The target directory of the oracle's cargo runs, given the value of `CARGO_TARGET_DIR` (SEAM-01 §3.5): that
/// directory when set and not empty (relative to `root`, the cwd of every oracle command), else `<root>/target`. On
/// the builder remote-cargo exports the lane's warm target there, outside the synced tree, and its eviction and disk
/// floor account for it; a directory invented under the tree would be a second, cold target outside both.
pub(crate) fn target_dir_from(root: &Path, env: Option<OsString>) -> PathBuf {
    match env {
        Some(v) if !v.is_empty() => {
            let p = PathBuf::from(v);
            if p.is_absolute() { p } else { root.join(p) }
        }
        _ => root.join("target"),
    }
}

/// [`target_dir_from`] with this process's `CARGO_TARGET_DIR`.
pub(crate) fn target_dir(root: &Path) -> PathBuf {
    target_dir_from(root, std::env::var_os("CARGO_TARGET_DIR"))
}

/// One rustc diagnostic of a JSON cargo run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Diag {
    /// `error`, `warning`, ...
    pub(crate) level: String,
    /// The error code (`E0599`), if any.
    pub(crate) code: Option<String>,
    /// The primary span's file, as rustc names it.
    pub(crate) file: Option<String>,
    /// The primary span's first line (1-based).
    pub(crate) line: Option<u64>,
    /// The message.
    pub(crate) message: String,
}

impl Diag {
    fn is_error(&self) -> bool {
        self.level == "error"
    }
    /// One line for a report: `file:line [code] message`.
    pub(crate) fn short(&self) -> String {
        format!(
            "{}:{} [{}] {}",
            self.file.as_deref().unwrap_or("?"),
            self.line.map_or_else(|| "?".to_owned(), |l| l.to_string()),
            self.code.as_deref().unwrap_or("-"),
            self.message
        )
    }
}

/// One `compiler-artifact` record: the package's manifest and the features its unit was built with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Artifact {
    /// `manifest_path`.
    pub(crate) manifest: PathBuf,
    /// `features`.
    pub(crate) features: Vec<String>,
}

/// What one JSON cargo run reported.
#[derive(Debug, Clone, Default)]
pub(crate) struct Messages {
    /// Every `compiler-artifact` record.
    pub(crate) artifacts: Vec<Artifact>,
    /// Every rustc diagnostic.
    pub(crate) diags: Vec<Diag>,
}

impl Messages {
    /// The error diagnostics.
    pub(crate) fn errors(&self) -> Vec<&Diag> {
        self.diags.iter().filter(|d| d.is_error()).collect()
    }
}

/// Reads one line of cargo's JSON output into `m`; returns the diagnostic's rendered text, if any, for display.
pub(crate) fn read_message(line: &str, m: &mut Messages) -> Option<String> {
    let v: Value = serde_json::from_str(line).ok()?;
    match v["reason"].as_str()? {
        "compiler-artifact" => {
            m.artifacts.push(Artifact {
                manifest: PathBuf::from(v["manifest_path"].as_str().unwrap_or_default()),
                features: v["features"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(|f| f.as_str().map(str::to_owned))
                    .collect(),
            });
            None
        }
        "compiler-message" => {
            let msg = &v["message"];
            let primary = msg["spans"]
                .as_array()
                .into_iter()
                .flatten()
                .find(|s| s["is_primary"].as_bool() == Some(true));
            m.diags.push(Diag {
                level: msg["level"].as_str().unwrap_or_default().to_owned(),
                code: msg["code"]["code"].as_str().map(str::to_owned),
                file: primary.and_then(|s| s["file_name"].as_str().map(str::to_owned)),
                line: primary.and_then(|s| s["line_start"].as_u64()),
                message: msg["message"].as_str().unwrap_or_default().to_owned(),
            });
            msg["rendered"].as_str().map(str::to_owned)
        }
        _ => None,
    }
}

/// Runs one JSON cargo command from `root`: stdout is read line by line (diagnostics rendered to stderr as they
/// arrive), stderr passes through. Returns cargo's success and the messages.
pub(crate) fn run_json(cmd: &mut Command) -> Result<(bool, Messages)> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning cargo")?;
    let mut m = Messages::default();
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines() {
            let line = line.context("reading cargo's JSON output")?;
            if let Some(r) = read_message(&line, &mut m) {
                eprint!("{r}");
            }
        }
    }
    let status = child.wait().context("waiting for cargo")?;
    Ok((status.success(), m))
}

/// A cargo command run from `root`; `-j` (as `ci` passes it to its other compile steps) right after the subcommand.
pub(crate) fn cargo(root: &Path, args: &[String], jobs: &Option<String>) -> Command {
    let mut c = Command::new("cargo");
    c.current_dir(root);
    let mut it = args.iter();
    if let Some(sub) = it.next() {
        c.arg(sub);
    }
    if let Some(j) = jobs {
        c.args(["-j", j]);
    }
    c.args(it);
    c
}

/// One `[mint.dev-only]` owner and its sealed feature, for the sealed-feature check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SealedOwner {
    /// The `layers.toml` key, `package/feature`.
    pub(crate) key: String,
    /// The owner package.
    pub(crate) pkg: String,
    /// The owner's `Cargo.toml`.
    pub(crate) manifest: PathBuf,
    /// The sealed feature.
    pub(crate) feature: String,
}

/// The owners of every `[mint.dev-only]` key, located in `ws` (an owner that is not a first-party package fails).
pub(crate) fn sealed_owners(ws: &Workspace, layers: &Layers) -> Result<Vec<SealedOwner>> {
    let mut v = Vec::new();
    for key in layers.dev_only_grants().into_keys() {
        let Some((pkg, feature)) = key.split_once('/') else {
            bail!("INV-WS-66: [mint.dev-only] key {key:?} is not package/feature");
        };
        let p = ws
            .pkgs
            .get(pkg)
            .with_context(|| format!("INV-WS-66: [mint.dev-only] owner {pkg} is no package"))?;
        v.push(SealedOwner {
            key: key.clone(),
            pkg: pkg.to_owned(),
            manifest: p.dir.join("Cargo.toml"),
            feature: feature.to_owned(),
        });
    }
    Ok(v)
}

/// SEAM-01 INV-WS-66 (D2): the oracle's own check that the sealed features were off, read from what cargo built and
/// independent of the argument list. `Ok(n)`: every owner has at least one artifact and none lists its sealed
/// feature, over `n` owner artifacts. `Err`: each problem, an owner built with its sealed feature (the manifest seal
/// leaked) or an owner with no artifact (a vacuous pass).
pub(crate) fn sealed_features_off(
    artifacts: &[Artifact],
    owners: &[SealedOwner],
) -> std::result::Result<usize, Vec<String>> {
    let mut problems = Vec::new();
    let mut n = 0;
    for o in owners {
        let mine: Vec<&Artifact> = artifacts
            .iter()
            .filter(|a| a.manifest == o.manifest)
            .collect();
        if mine.is_empty() {
            problems.push(format!(
                "{}: no artifact of the owner {} in this run, so its seal was not observed",
                o.key, o.pkg
            ));
        }
        for a in &mine {
            if a.features.iter().any(|f| *f == o.feature) {
                problems.push(format!(
                    "{}: the owner {} was built with its sealed feature {:?} (features {:?})",
                    o.key, o.pkg, o.feature, a.features
                ));
            }
        }
        n += mine.len();
    }
    if problems.is_empty() {
        Ok(n)
    } else {
        Err(problems)
    }
}

/// The `ci` step "compile oracle (product targets)" (SEAM-01 INV-WS-66): both runs, each with its sealed-feature
/// check. `target`, when given, replaces the inherited target directory (`compile-oracle --target-dir`).
#[allow(clippy::print_stdout)] // CLI report
pub fn run_product(root: &Path, jobs: &Option<String>, target: Option<&Path>) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let features = non_sealed_features(&ws, &layers);
    let owners = sealed_owners(&ws, &layers)?;
    let target = target.map_or_else(|| target_dir(root), Path::to_path_buf);
    println!("compile oracle: target directory {}", target.display());
    let mut all = true;
    for run in [OracleRun::Default, OracleRun::NonSealed] {
        let args = oracle_args(run, &features);
        println!("compile oracle {}: cargo {}", run.label(), args.join(" "));
        if run == OracleRun::NonSealed {
            println!(
                "compile oracle {}: {} feature(s); sealed and left off: {:?}",
                run.label(),
                features.len(),
                owners.iter().map(|o| o.key.as_str()).collect::<Vec<_>>()
            );
        }
        let mut c = cargo(root, &args, jobs);
        c.env("CARGO_TARGET_DIR", &target);
        let (ok, m) = run_json(&mut c)?;
        let errors = m.errors();
        if !ok || !errors.is_empty() {
            all = false;
            println!(
                "  error: INV-WS-66 compile oracle {}: cargo failed with {} error(s); a product target does not compile without the sealed features",
                run.label(),
                errors.len()
            );
            for e in errors.iter().take(20) {
                println!("    {}", e.short());
            }
        }
        match sealed_features_off(&m.artifacts, &owners) {
            Ok(n) => println!(
                "compile oracle {}: sealed features off in {n} owner artifact(s)",
                run.label()
            ),
            Err(problems) => {
                all = false;
                for p in problems {
                    println!("  error: INV-WS-66 compile oracle {}: {p}", run.label());
                }
            }
        }
    }
    Ok(all)
}

/// `cargo xtask compile-oracle [--canary-only] [--target-dir DIR] [-j N]` (SEAM-01 §3.21).
pub fn run_command(root: &Path, args: &[String]) -> Result<bool> {
    let mut canary_only = false;
    let mut target: Option<PathBuf> = None;
    let mut jobs: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--canary-only" => canary_only = true,
            "--target-dir" => {
                let d = it
                    .next()
                    .context("compile-oracle: --target-dir needs a directory")?;
                target = Some(target_dir_from(root, Some(OsString::from(d))));
            }
            "-j" => {
                jobs = Some(
                    it.next()
                        .context("compile-oracle: -j needs a value")?
                        .clone(),
                )
            }
            other => bail!(
                "compile-oracle: unknown argument {other:?}; usage: compile-oracle [--canary-only] [--target-dir DIR] [-j N]"
            ),
        }
    }
    if canary_only {
        bail!(
            "compile-oracle: --canary-only: the seal canary is not built yet (SEAM-01 0.75 Part C)"
        );
    }
    run_product(root, &jobs, target.as_deref())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    /// The flags no oracle run may carry: each turns sealed features or test code on, or narrows the run.
    const NEVER: &[&str] = &[
        "--all-features",
        "--all-targets",
        "--tests",
        "--benches",
        "--examples",
        "--no-default-features",
        "-p",
        "--package",
    ];

    /// CT-WS-76 (INV-WS-66): the oracle's arguments are pinned (XO condition (b)). Run (i) is exactly the fixed
    /// arguments; no run carries a flag that turns a sealed feature or test code on; run (ii) carries exactly one
    /// `--features`, the list. On the real tree the list leaves out every `[mint.dev-only]` key (DENY) and holds every
    /// explicit feature of every root member manifest, read here with `toml` and not through cargo metadata (PRESERVE,
    /// a second source); a synthetic extra sealed key leaves the list.
    #[test]
    fn ct_ws_76_oracle_arguments_are_pinned() {
        let list = s(&["a/x", "b/y"]);
        let i = oracle_args(OracleRun::Default, &list);
        assert_eq!(
            i,
            s(&[
                "check",
                "--workspace",
                "--lib",
                "--bins",
                "--locked",
                "--keep-going",
                "--message-format=json",
            ])
        );
        let ii = oracle_args(OracleRun::NonSealed, &list);
        assert_eq!(
            &ii[..i.len()],
            i.as_slice(),
            "run (ii) is run (i) plus --features"
        );
        assert_eq!(ii.len(), i.len() + 2);
        assert_eq!(ii.iter().filter(|a| a.starts_with("--features")).count(), 1);
        assert_eq!(ii[i.len()], "--features");
        assert_eq!(ii[i.len() + 1], "a/x,b/y");
        for run in [&i, &ii] {
            for a in run.iter() {
                assert!(
                    !NEVER
                        .iter()
                        .any(|n| a == n || a.starts_with(&format!("{n}="))),
                    "the oracle never passes {a}"
                );
                assert!(!a.starts_with("-F"), "no short feature flag: {a}");
            }
        }

        // the real tree (harness: cargo metadata and layers.toml must load)
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let layers = Layers::load(&root).expect("layers.toml loads (harness)");
        let got = non_sealed_features(&ws, &layers);
        assert!(!got.is_empty(), "run (ii) enables member features");
        let mut sorted = got.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(got, sorted, "sorted, no duplicates");
        let sealed: BTreeSet<String> = layers.dev_only_grants().into_keys().collect();
        assert_eq!(
            sealed.len(),
            5,
            "the five [mint.dev-only] keys of the real tree"
        );
        // DENY: no sealed key is enabled
        for k in &sealed {
            assert!(!got.contains(k), "{k} is sealed and must stay off");
        }
        assert!(!got.iter().any(|k| k.ends_with("/default")));

        // PRESERVE, a second source: the root members and their [features] tables, read as TOML
        let read = |p: &Path| -> toml::Table {
            toml::from_str(&std::fs::read_to_string(p).expect("manifest readable (harness)"))
                .expect("manifest parses (harness)")
        };
        let rootm = read(&root.join("Cargo.toml"));
        let members: Vec<String> = rootm["workspace"]["members"]
            .as_array()
            .expect("an explicit members list (SEAM-01 §3.7)")
            .iter()
            .map(|m| m.as_str().expect("a member path").to_owned())
            .collect();
        assert!(
            members.len() > 40,
            "the real member list: {}",
            members.len()
        );
        let mut declared: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        for m in &members {
            let t = read(&root.join(m).join("Cargo.toml"));
            let name = t["package"]["name"]
                .as_str()
                .expect("package name")
                .to_owned();
            let feats: BTreeSet<String> = t
                .get("features")
                .and_then(|f| f.as_table())
                .map(|f| f.keys().cloned().collect())
                .unwrap_or_default();
            declared.insert(name, feats);
        }
        let mut explicit = 0;
        for (pkg, feats) in &declared {
            for f in feats {
                let k = format!("{pkg}/{f}");
                if f == "default" || sealed.contains(&k) {
                    continue;
                }
                explicit += 1;
                assert!(
                    got.contains(&k),
                    "{k} is a member feature and must be enabled in run (ii)"
                );
            }
        }
        assert!(
            explicit > 20,
            "the real tree declares member features: {explicit}"
        );
        // every entry names a root member and a real feature (implicit optional-dependency features appear only in
        // metadata, so this is a superset check against the manifests, an exact one against metadata)
        for k in &got {
            let (pkg, f) = k.split_once('/').expect("package/feature");
            assert!(
                declared.contains_key(pkg),
                "{k}: {pkg} is not a root member"
            );
            assert!(
                ws.pkgs.get(pkg).is_some_and(|p| p.features.contains_key(f)),
                "{k} is not a feature in cargo metadata"
            );
        }

        // DENY on a synthetic Layers: one more sealed key leaves the list
        let extra = "nv-stx-lb/generic";
        assert!(
            got.iter().any(|k| k == extra),
            "{extra} is a real, unsealed feature today"
        );
        let mut more = layers.clone();
        more.mint
            .get_mut("dev-only")
            .and_then(|t| t.as_table_mut())
            .expect("[mint.dev-only]")
            .insert(extra.to_owned(), toml::Value::Array(Vec::new()));
        let fewer = non_sealed_features(&ws, &more);
        assert!(
            !fewer.iter().any(|k| k == extra),
            "a newly sealed key leaves run (ii)"
        );
        assert_eq!(fewer.len() + 1, got.len());
    }

    /// CT-WS-76 (/check-your-plan HIGH-1): the oracle's target directory follows `CARGO_TARGET_DIR` (remote-cargo's
    /// lane target on the builder), and is `<root>/target` only when it is unset or empty.
    #[test]
    fn ct_ws_76_target_dir_follows_cargo_target_dir() {
        let root = Path::new("/trees/a");
        assert_eq!(
            target_dir_from(root, Some(OsString::from("/home/u/rc/nv-stx/target"))),
            PathBuf::from("/home/u/rc/nv-stx/target")
        );
        assert_eq!(
            target_dir_from(root, Some(OsString::from("tgt"))),
            PathBuf::from("/trees/a/tgt")
        );
        assert_eq!(
            target_dir_from(root, None),
            PathBuf::from("/trees/a/target")
        );
        assert_eq!(
            target_dir_from(root, Some(OsString::new())),
            PathBuf::from("/trees/a/target")
        );
    }

    fn owner(key: &str, dir: &str) -> SealedOwner {
        let (pkg, feature) = key.split_once('/').expect("key");
        SealedOwner {
            key: key.to_owned(),
            pkg: pkg.to_owned(),
            manifest: PathBuf::from(dir).join("Cargo.toml"),
            feature: feature.to_owned(),
        }
    }

    fn art(dir: &str, features: &[&str]) -> Artifact {
        Artifact {
            manifest: PathBuf::from(dir).join("Cargo.toml"),
            features: s(features),
        }
    }

    /// CT-WS-76 (INV-WS-66, D2): the sealed features are read off cargo's own `compiler-artifact` records. DENY: an
    /// owner artifact listing its sealed feature; an owner with no artifact. PRESERVE: owners built without it, and
    /// other packages with any features (the same feature name included).
    #[test]
    fn ct_ws_76_oracle_reads_sealed_features_off_from_the_artifacts() {
        let owners = vec![
            owner("nv-stx-metadata/test-doubles", "/r/crates/nv-stx-metadata"),
            owner("nv-stx-agent/bed-probe-root", "/r/services/nv-stx-agent"),
        ];
        // PRESERVE
        let good = vec![
            art("/r/crates/nv-stx-metadata", &["default", "serde"]),
            art("/r/services/nv-stx-agent", &[]),
            art("/r/services/nv-stx-agent", &["generic"]),
            art("/r/providers/cp-019", &["test-doubles", "bed-probe-root"]),
        ];
        assert_eq!(sealed_features_off(&good, &owners), Ok(3));
        // DENY: the seal leaked into an owner
        let mut leaked = good.clone();
        leaked.push(art("/r/crates/nv-stx-metadata", &["test-doubles"]));
        let e = sealed_features_off(&leaked, &owners).expect_err("leaked");
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("sealed feature \"test-doubles\""), "{e:?}");
        // DENY: an owner not built at all is a vacuous pass, refused
        let missing: Vec<Artifact> = good
            .iter()
            .filter(|a| !a.manifest.starts_with("/r/services/nv-stx-agent"))
            .cloned()
            .collect();
        let e = sealed_features_off(&missing, &owners).expect_err("no agent artifact");
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(
            e[0].contains("no artifact of the owner nv-stx-agent"),
            "{e:?}"
        );

        // the reader: cargo's JSON lines become artifacts and diagnostics
        let mut m = Messages::default();
        let a = r#"{"reason":"compiler-artifact","package_id":"path+file:///r/crates/nv-stx-metadata#0.1.0","manifest_path":"/r/crates/nv-stx-metadata/Cargo.toml","target":{"kind":["lib"],"name":"nv_stx_metadata"},"features":["default","test-doubles"],"fresh":true}"#;
        assert_eq!(read_message(a, &mut m), None);
        assert_eq!(
            m.artifacts,
            vec![art(
                "/r/crates/nv-stx-metadata",
                &["default", "test-doubles"]
            )]
        );
        let d = r#"{"reason":"compiler-message","message":{"level":"error","code":{"code":"E0599","explanation":null},"message":"no function or associated item named `for_test` found","spans":[{"file_name":"src/x.rs","line_start":9,"is_primary":false},{"file_name":"src/lib.rs","line_start":4,"is_primary":true}],"rendered":"error[E0599]: ...\n"}}"#;
        assert_eq!(
            read_message(d, &mut m).as_deref(),
            Some("error[E0599]: ...\n")
        );
        assert_eq!(m.errors().len(), 1);
        assert_eq!(m.diags[0].file.as_deref(), Some("src/lib.rs"));
        assert_eq!(m.diags[0].line, Some(4));
        assert_eq!(m.diags[0].code.as_deref(), Some("E0599"));
        assert_eq!(read_message("not json", &mut m), None);
        assert_eq!(
            read_message(r#"{"reason":"build-finished","success":true}"#, &mut m),
            None
        );
    }
}
