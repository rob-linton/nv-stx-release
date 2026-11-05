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

/// The probe runner (SEAM-01 0.75 §5.4; XO condition (a)): `compile-oracle --probes`.
pub(crate) mod probes;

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

/// One `compiler-artifact` record: the package's manifest, the features its unit was built with, and the unit's
/// target root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Artifact {
    /// `manifest_path`.
    pub(crate) manifest: PathBuf,
    /// `features`.
    pub(crate) features: Vec<String>,
    /// `target.src_path`: the crate root this unit compiled (the probe runner's "the host compiled").
    pub(crate) src_path: Option<PathBuf>,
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
                src_path: v["target"]["src_path"].as_str().map(PathBuf::from),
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

/// Runs one JSON cargo command from `root`: stdout is read line by line (with `show`, diagnostics rendered to stderr
/// as they arrive), stderr passes through. Returns cargo's success and the messages.
pub(crate) fn run_json(cmd: &mut Command, show: bool) -> Result<(bool, Messages)> {
    let mut child = cmd
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("spawning cargo")?;
    let mut m = Messages::default();
    if let Some(out) = child.stdout.take() {
        for line in BufReader::new(out).lines() {
            let line = line.context("reading cargo's JSON output")?;
            if let Some(r) = read_message(&line, &mut m)
                && show
            {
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
        let mine = artifacts
            .iter()
            .filter(|a| a.manifest == o.manifest)
            .count();
        if mine == 0 {
            problems.push(format!(
                "{}: no artifact of the owner {} in this run, so its seal was not observed",
                o.key, o.pkg
            ));
        }
        n += mine;
    }
    problems.extend(sealed_feature_leaks(artifacts, owners));
    if problems.is_empty() {
        Ok(n)
    } else {
        Err(problems)
    }
}

/// The leak half of [`sealed_features_off`]: each owner artifact that lists its sealed feature. The probe runner uses
/// it alone, because there an owner with a probe in it fails to compile and so has no artifact.
pub(crate) fn sealed_feature_leaks(artifacts: &[Artifact], owners: &[SealedOwner]) -> Vec<String> {
    let mut problems = Vec::new();
    for o in owners {
        for a in artifacts.iter().filter(|a| a.manifest == o.manifest) {
            if a.features.contains(&o.feature) {
                problems.push(format!(
                    "{}: the owner {} was built with its sealed feature {:?} (features {:?})",
                    o.key, o.pkg, o.feature, a.features
                ));
            }
        }
    }
    problems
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
        let (ok, m) = run_json(&mut c, true)?;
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

/// The usage line of `compile-oracle`.
const USAGE: &str = "usage: compile-oracle [--canary-only] [--target-dir DIR] [-j N] | compile-oracle --probes [--rev REV] [--keep] [--target-dir DIR] [-j N]";

/// `cargo xtask compile-oracle [--canary-only] [--target-dir DIR] [-j N]`, and the probe runner
/// `compile-oracle --probes [--rev REV] [--keep]` (SEAM-01 §3.21).
pub fn run_command(root: &Path, args: &[String]) -> Result<bool> {
    let mut canary_only = false;
    let mut probe_run = false;
    let mut keep = false;
    let mut rev: Option<String> = None;
    let mut target: Option<PathBuf> = None;
    let mut jobs: Option<String> = None;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--canary-only" => canary_only = true,
            "--probes" => probe_run = true,
            "--keep" => keep = true,
            "--rev" => {
                rev = Some(
                    it.next()
                        .context("compile-oracle: --rev needs a revision")?
                        .clone(),
                )
            }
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
            other => bail!("compile-oracle: unknown argument {other:?}; {USAGE}"),
        }
    }
    if probe_run {
        if canary_only {
            bail!("compile-oracle: --probes and --canary-only are separate runs; {USAGE}");
        }
        return probes::run(
            root,
            &probes::Opts {
                rev,
                keep,
                jobs,
                target,
            },
        );
    }
    if rev.is_some() || keep {
        bail!("compile-oracle: --rev and --keep belong to --probes; {USAGE}");
    }
    let mut ok = true;
    if !canary_only {
        ok &= run_product(root, &jobs, target.as_deref())?;
    }
    ok &= run_canary(root, &jobs, target.as_deref())?;
    Ok(ok)
}

// ---------------------------------------------------------------------------------------------------------------
// The seal canary (SEAM-01 0.75 §3.5, INV-WS-66; XO condition (c)): each owner still gates its constructor.
// ---------------------------------------------------------------------------------------------------------------

/// The cfg of the in-package canary rows (`BinPrivate`). No product build sets it; the root manifest's
/// `unexpected_cfgs` check-cfg list names it.
pub(crate) const CANARY_CFG: &str = "nvstx_seal_canary";

/// The generated canary package's name, and its directory under the repository root (never committed: `target/`).
pub(crate) const CANARY_PACKAGE: &str = "nvstx-seal-canary";
pub(crate) const CANARY_DIR: &str = "target/xtask/seal-canary";

/// The codes a sealed `Lib` row may fail with: an associated function or module the build does not have.
pub(crate) const LIB_CODES: &[&str] = &["E0599", "E0425", "E0432", "E0433"];
/// The codes a sealed `BinPrivate` row may fail with: its type is always there, only the constructor is gated.
pub(crate) const BIN_PRIVATE_CODES: &[&str] = &["E0599", "E0425"];

/// One canary row as one sealed run sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanaryRow {
    /// `feature Type::ctor`, for reports.
    pub(crate) label: String,
    /// The file names rustc may give the row's file (relative to its cwd, or absolute).
    pub(crate) files: Vec<String>,
    /// The row's line (1-based).
    pub(crate) line: u64,
    /// The codes its one sealed error may carry.
    pub(crate) codes: &'static [&'static str],
}

impl CanaryRow {
    fn holds(&self, d: &Diag) -> bool {
        d.line == Some(self.line) && d.file.as_ref().is_some_and(|f| self.files.contains(f))
    }
}

/// The seal canary's outcome, as the advisory canary's (CT-WS-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CanaryVerdict {
    /// Every row failed exactly once with the features off, with an allowed code, and nothing failed with them on.
    Pass,
    /// A row compiled with its feature off: the owner's gate is gone.
    ProductFailure(String),
    /// The runs prove nothing (NO DATA; the step still fails): an unsealed error, an error off the rows, two errors
    /// on a row, a foreign code, a code-less error, or cargo failing with no compiler error.
    HarnessFailure(String),
}

/// rustc's closing summary, an error with no code and no span that every failing crate prints.
fn is_closing_line(d: &Diag) -> bool {
    d.code.is_none()
        && d.file.is_none()
        && (d.message.starts_with("aborting due to") || d.message.starts_with("could not compile"))
}

/// Judges one canary's two runs: `sealed` (features off) and `unsealed` (features on), each (cargo's success, the
/// messages).
pub(crate) fn canary_verdict(
    rows: &[CanaryRow],
    sealed: (bool, &Messages),
    unsealed: (bool, &Messages),
) -> CanaryVerdict {
    let unsealed_errors: Vec<&Diag> = unsealed.1.errors();
    if !unsealed.0 || !unsealed_errors.is_empty() {
        return CanaryVerdict::HarnessFailure(format!(
            "the unsealed run (features on) failed, so a canary path is not real: {}",
            unsealed_errors
                .iter()
                .take(3)
                .map(|d| d.short())
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    let mut count = vec![0usize; rows.len()];
    let mut real = 0;
    for d in sealed.1.errors() {
        if is_closing_line(d) {
            continue;
        }
        real += 1;
        if d.code.is_none() {
            return CanaryVerdict::HarnessFailure(format!(
                "a sealed error with no code: {}",
                d.short()
            ));
        }
        let Some(i) = rows.iter().position(|r| r.holds(d)) else {
            return CanaryVerdict::HarnessFailure(format!(
                "a sealed error off the canary rows: {}",
                d.short()
            ));
        };
        if !d
            .code
            .as_deref()
            .is_some_and(|c| rows[i].codes.contains(&c))
        {
            return CanaryVerdict::HarnessFailure(format!(
                "row {}: code outside {:?}: {}",
                rows[i].label,
                rows[i].codes,
                d.short()
            ));
        }
        count[i] += 1;
    }
    if let Some(i) = count.iter().position(|n| *n > 1) {
        return CanaryVerdict::HarnessFailure(format!(
            "row {} failed {} times; each row must fail exactly once",
            rows[i].label, count[i]
        ));
    }
    if !sealed.0 && real == 0 {
        return CanaryVerdict::HarnessFailure(
            "the sealed run failed with no compiler error (resolution or the harness)".to_owned(),
        );
    }
    let open: Vec<&str> = rows
        .iter()
        .zip(&count)
        .filter(|(_, n)| **n == 0)
        .map(|(r, _)| r.label.as_str())
        .collect();
    if !open.is_empty() {
        return CanaryVerdict::ProductFailure(format!(
            "compiled with the sealed feature off, so the owner no longer gates it: {open:?}"
        ));
    }
    CanaryVerdict::Pass
}

/// One `[[package]]` of a lockfile: (name, version, source) and its checksum.
type LockEntry = ((String, String, Option<String>), Option<String>);

fn lock_entries(text: &str) -> std::result::Result<Vec<LockEntry>, String> {
    let t: toml::Table =
        toml::from_str(text).map_err(|e| format!("lockfile does not parse: {e}"))?;
    let s = |p: &toml::Value, k: &str| p.get(k).and_then(|v| v.as_str()).map(str::to_owned);
    Ok(t.get("package")
        .and_then(|p| p.as_array())
        .into_iter()
        .flatten()
        .map(|p| {
            (
                (
                    s(p, "name").unwrap_or_default(),
                    s(p, "version").unwrap_or_default(),
                    s(p, "source"),
                ),
                s(p, "checksum"),
            )
        })
        .collect())
}

/// SEAM-01 INV-WS-66: the canary resolves `--offline` from a copy of the root lockfile without `--locked` (it must
/// add its own root and drop the members it does not reach), so this is its locked guarantee: every package of the
/// canary's lock is in the root lock with the same name, version, source and checksum, and only the canary's own
/// root (no source) is extra. `Err` lists every difference.
pub(crate) fn lock_is_subset(
    root_lock: &str,
    canary_lock: &str,
) -> std::result::Result<(), Vec<String>> {
    let root = lock_entries(root_lock).map_err(|e| vec![format!("root {e}")])?;
    let canary = lock_entries(canary_lock).map_err(|e| vec![format!("canary {e}")])?;
    let root: std::collections::BTreeMap<_, _> = root.into_iter().collect();
    let mut problems = Vec::new();
    let mut own = 0;
    for (key, sum) in &canary {
        if key.0 == CANARY_PACKAGE && key.2.is_none() {
            own += 1;
            continue;
        }
        match root.get(key) {
            None => problems.push(format!(
                "{} {} ({}) is not in the root Cargo.lock",
                key.0,
                key.1,
                key.2.as_deref().unwrap_or("path")
            )),
            Some(r) if r != sum => problems.push(format!(
                "{} {}: checksum {:?} differs from the root Cargo.lock's {:?}",
                key.0, key.1, sum, r
            )),
            Some(_) => {}
        }
    }
    if own != 1 {
        problems.push(format!(
            "the canary's own root appears {own} times, not once"
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems)
    }
}

/// The generated canary crate for the `Lib` rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CanaryCrate {
    /// `Cargo.toml`.
    pub(crate) manifest: String,
    /// `src/lib.rs`.
    pub(crate) lib: String,
    /// Each `Lib` row: its `DEV_ONLY_CONSTRUCTORS` row and its line in `lib`.
    pub(crate) rows: Vec<(crate::layers::DevOnlyConstructor, u64)>,
    /// The `unsealed` feature's entries: the sealed keys of the `Lib` rows, sorted.
    pub(crate) unsealed: Vec<String>,
}

/// Builds the canary crate from `DEV_ONLY_CONSTRUCTORS` and the owners' directories in `ws`.
pub(crate) fn canary_crate(ws: &Workspace) -> Result<CanaryCrate> {
    use crate::layers::{Canary, DEV_ONLY_CONSTRUCTORS};
    let quote = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let mut lib = String::from(
        "//! Generated by `cargo xtask` (SEAM-01 0.75, INV-WS-66): the seal canary. Never committed.\n#![allow(unused)]\n",
    );
    let mut rows = Vec::new();
    let mut deps = std::collections::BTreeMap::new();
    let mut unsealed = BTreeSet::new();
    for r in DEV_ONLY_CONSTRUCTORS {
        let Canary::Lib(path) = r.canary else {
            continue;
        };
        let owner = r.owner();
        let p = ws.pkgs.get(owner).with_context(|| {
            format!("seal canary: owner {owner} of {} is no package", r.feature)
        })?;
        let dir = p
            .dir
            .to_str()
            .with_context(|| format!("seal canary: {owner}'s directory is not UTF-8"))?;
        deps.insert(owner, dir.to_owned());
        unsealed.insert(r.feature.to_owned());
        let i = rows.len();
        rows.push((*r, lib.lines().count() as u64 + 1));
        lib.push_str(&format!(
            "pub fn r{i}() -> usize {{ core::mem::size_of_val(&{path}) }}\n"
        ));
    }
    let mut manifest = format!(
        "# Generated by `cargo xtask` (SEAM-01 0.75, INV-WS-66): the seal canary, outside the workspace. Never committed.\n\
         [package]\nname = \"{CANARY_PACKAGE}\"\nversion = \"0.0.0\"\nedition = \"2024\"\npublish = false\n\n\
         [lib]\npath = \"src/lib.rs\"\n\n[dependencies]\n"
    );
    for (name, dir) in &deps {
        manifest.push_str(&format!("{} = {{ path = {} }}\n", quote(name), quote(dir)));
    }
    let unsealed: Vec<String> = unsealed.into_iter().collect();
    manifest.push_str(&format!(
        "\n[features]\nunsealed = [{}]\n\n[workspace]\n",
        unsealed
            .iter()
            .map(|k| quote(k))
            .collect::<Vec<_>>()
            .join(", ")
    ));
    Ok(CanaryCrate {
        manifest,
        lib,
        rows,
        unsealed,
    })
}

/// A `BinPrivate` row's in-package canary site: the owner's bin target and the line naming `<ty>::<ctor>` under the
/// one `#[cfg(nvstx_seal_canary)]` attribute for it in that target's root.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct BinSite {
    /// The bin target's name.
    pub(crate) bin: String,
    /// The crate root, absolute.
    pub(crate) file: PathBuf,
    /// The line naming `<ty>::<ctor>` (1-based).
    pub(crate) line: u64,
}

/// The lines of `src` that name `ty::ctor` in the item under a `#[cfg(nvstx_seal_canary)]` attribute line (the first
/// such line within the next five), one per attribute.
pub(crate) fn canary_lines(src: &str, ty: &str, ctor: &str) -> Vec<u64> {
    let attr = format!("#[cfg({CANARY_CFG})]");
    let name = format!("{ty}::{ctor}");
    let lines: Vec<&str> = src.lines().collect();
    let mut v = Vec::new();
    for (i, l) in lines.iter().enumerate() {
        if l.trim() != attr {
            continue;
        }
        if let Some(j) = (i + 1..lines.len().min(i + 6)).find(|j| lines[*j].contains(&name)) {
            v.push(j as u64 + 1);
        }
    }
    v
}

/// SEAM-01 INV-WS-66: the in-package site of a `BinPrivate` row. The owner must have no `lib` target, and exactly one
/// of its bin roots must hold exactly one canary line for the row.
pub(crate) fn bin_private_site(
    ws: &Workspace,
    r: &crate::layers::DevOnlyConstructor,
) -> Result<BinSite> {
    let owner = r.owner();
    let p = ws
        .pkgs
        .get(owner)
        .with_context(|| format!("seal canary: owner {owner} of {} is no package", r.feature))?;
    if p.targets.iter().any(|t| t.kind.iter().any(|k| k == "lib")) {
        bail!(
            "seal canary: {} is BinPrivate but {owner} has a lib target; name it as Lib(<path>)",
            r.feature
        );
    }
    let mut found = Vec::new();
    for t in p
        .targets
        .iter()
        .filter(|t| t.kind.iter().any(|k| k == "bin"))
    {
        let src = std::fs::read_to_string(&t.src_path)
            .with_context(|| format!("seal canary: reading {}", t.src_path.display()))?;
        for line in canary_lines(&src, r.ty, r.ctor) {
            found.push(BinSite {
                bin: t.name.clone(),
                file: t.src_path.clone(),
                line,
            });
        }
    }
    match found.len() {
        1 => Ok(found.remove(0)),
        n => bail!(
            "seal canary: {} ({}::{}) needs exactly one `#[cfg({CANARY_CFG})]` line naming it in a bin root of {owner}; found {n}",
            r.feature,
            r.ty,
            r.ctor
        ),
    }
}

/// The names rustc may give `file` when cargo runs it for a package of the workspace at `root`.
fn file_names(root: &Path, file: &Path) -> Vec<String> {
    let mut v = vec![file.display().to_string()];
    if let Ok(rel) = file.strip_prefix(root) {
        v.push(rel.display().to_string());
    }
    v
}

/// Prints and returns one canary's verdict.
#[allow(clippy::print_stdout)] // CLI report
fn report(which: &str, rows: &[CanaryRow], sealed: &Messages, v: &CanaryVerdict) -> bool {
    for r in rows {
        let hits: Vec<String> = sealed
            .errors()
            .into_iter()
            .filter(|d| r.holds(d))
            .map(|d| d.code.clone().unwrap_or_else(|| "-".to_owned()))
            .collect();
        println!(
            "seal canary {which}: row {} (line {}): sealed error(s) {hits:?}",
            r.label, r.line
        );
    }
    match v {
        CanaryVerdict::Pass => {
            println!(
                "seal canary {which}: pass, {} row(s) each refused once with the sealed features off and compiled with them on",
                rows.len()
            );
            true
        }
        CanaryVerdict::ProductFailure(m) => {
            println!("  error: INV-WS-66 seal canary {which}: PRODUCT FAILURE: {m}");
            false
        }
        CanaryVerdict::HarnessFailure(m) => {
            println!("  error: INV-WS-66 seal canary {which}: HARNESS FAILURE (no data): {m}");
            for d in sealed.errors().iter().take(10) {
                println!("    sealed: {}", d.short());
            }
            false
        }
    }
}

/// The `ci` step "compile oracle (seal canary)" (SEAM-01 INV-WS-66): the generated crate for the `Lib` rows and the
/// in-package run of each `BinPrivate` row, each sealed and unsealed. `target`, when given, replaces
/// [`target_dir`].
#[allow(clippy::print_stdout)] // CLI report
pub fn run_canary(root: &Path, jobs: &Option<String>, target: Option<&Path>) -> Result<bool> {
    use crate::layers::{Canary, DEV_ONLY_CONSTRUCTORS};
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let target = target.map_or_else(|| target_dir(root), Path::to_path_buf);
    println!("seal canary: target directory {}", target.display());
    let keys: BTreeSet<String> = layers.dev_only_grants().into_keys().collect();
    let mut ok = true;
    for r in DEV_ONLY_CONSTRUCTORS {
        if !keys.contains(r.feature) {
            println!(
                "  error: INV-WS-66 seal canary: DEV_ONLY_CONSTRUCTORS row {} is no [mint.dev-only] key",
                r.feature
            );
            ok = false;
        }
    }
    for k in &keys {
        if !DEV_ONLY_CONSTRUCTORS.iter().any(|r| r.feature == k) {
            println!(
                "  error: INV-WS-66 seal canary: [mint.dev-only] {k} has no DEV_ONLY_CONSTRUCTORS row"
            );
            ok = false;
        }
    }

    // the Lib rows: the generated crate, outside the workspace
    let c = canary_crate(&ws)?;
    let dir = root.join(CANARY_DIR);
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(dir.join("Cargo.toml"), &c.manifest)?;
    std::fs::write(dir.join("src/lib.rs"), &c.lib)?;
    let root_lock =
        std::fs::read_to_string(root.join("Cargo.lock")).context("reading Cargo.lock")?;
    let lib_file = dir.join("src/lib.rs");
    let lib_rows: Vec<CanaryRow> = c
        .rows
        .iter()
        .map(|(r, line)| CanaryRow {
            label: format!("{} {}::{}", r.feature, r.ty, r.ctor),
            files: vec!["src/lib.rs".to_owned(), lib_file.display().to_string()],
            line: *line,
            codes: LIB_CODES,
        })
        .collect();
    let manifest = dir.join("Cargo.toml");
    let mut lock_problems = Vec::new();
    let mut run_lib = |features: bool| -> Result<(bool, Messages)> {
        // a fresh copy of the root lock before each run, so both runs resolve from the same locked versions
        std::fs::write(dir.join("Cargo.lock"), &root_lock)?;
        let mut args: Vec<String> = ["check", "--offline", MESSAGE_FORMAT, "--manifest-path"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        args.push(manifest.display().to_string());
        args.push("--target-dir".to_owned());
        args.push(target.display().to_string());
        if features {
            args.extend(["--features".to_owned(), "unsealed".to_owned()]);
        }
        println!("seal canary (lib rows): cargo {}", args.join(" "));
        let out = run_json(&mut cargo(root, &args, jobs), features)?;
        match std::fs::read_to_string(dir.join("Cargo.lock")) {
            Ok(l) => {
                if let Err(p) = lock_is_subset(&root_lock, &l) {
                    lock_problems.extend(p);
                }
            }
            Err(e) => lock_problems.push(format!("the canary wrote no Cargo.lock: {e}")),
        }
        Ok(out)
    };
    let sealed = run_lib(false)?;
    let unsealed = run_lib(true)?;
    let mut v = canary_verdict(&lib_rows, (sealed.0, &sealed.1), (unsealed.0, &unsealed.1));
    if !lock_problems.is_empty() {
        v = CanaryVerdict::HarnessFailure(format!(
            "the canary's Cargo.lock is not a subset of the root lock: {lock_problems:?}"
        ));
    }
    ok &= report("(lib rows)", &lib_rows, &sealed.1, &v);

    // the BinPrivate rows: the owner's own crate root, compiled with the canary cfg
    for r in DEV_ONLY_CONSTRUCTORS
        .iter()
        .filter(|r| r.canary == Canary::BinPrivate)
    {
        let site = bin_private_site(&ws, r)?;
        let row = CanaryRow {
            label: format!("{} {}::{}", r.feature, r.ty, r.ctor),
            files: file_names(root, &site.file),
            line: site.line,
            codes: BIN_PRIVATE_CODES,
        };
        let feature = r.feature.split_once('/').map_or(r.feature, |(_, f)| f);
        let run_bin = |features: bool| -> Result<(bool, Messages)> {
            let mut args: Vec<String> = ["rustc", "--locked", "-p", r.owner(), "--bin", &site.bin]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            args.extend(
                ["--profile", "check", MESSAGE_FORMAT, "--target-dir"]
                    .iter()
                    .map(|s| (*s).to_owned()),
            );
            args.push(target.display().to_string());
            if features {
                args.extend(["--features".to_owned(), feature.to_owned()]);
            }
            args.extend(["--".to_owned(), "--cfg".to_owned(), CANARY_CFG.to_owned()]);
            println!(
                "seal canary (in-package {}): cargo {}",
                r.owner(),
                args.join(" ")
            );
            run_json(&mut cargo(root, &args, jobs), features)
        };
        let sealed = run_bin(false)?;
        let unsealed = run_bin(true)?;
        let rows = [row];
        let v = canary_verdict(&rows, (sealed.0, &sealed.1), (unsealed.0, &unsealed.1));
        ok &= report(&format!("(in-package {})", r.owner()), &rows, &sealed.1, &v);
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::{Canary, DEV_ONLY_CONSTRUCTORS};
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
            src_path: None,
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

    fn diag(code: Option<&str>, file: Option<&str>, line: Option<u64>, msg: &str) -> Diag {
        Diag {
            level: "error".to_owned(),
            code: code.map(str::to_owned),
            file: file.map(str::to_owned),
            line,
            message: msg.to_owned(),
        }
    }

    fn msgs(d: Vec<Diag>) -> Messages {
        Messages {
            artifacts: Vec::new(),
            diags: d,
        }
    }

    fn rows() -> Vec<CanaryRow> {
        [3u64, 4]
            .iter()
            .map(|l| CanaryRow {
                label: format!("row{l}"),
                files: s(&["src/lib.rs", "/r/target/xtask/seal-canary/src/lib.rs"]),
                line: *l,
                codes: LIB_CODES,
            })
            .collect()
    }

    /// CT-WS-76 (INV-WS-66, XO condition (c)): the seal canary's verdict. DENY: a row that compiles with its feature off
    /// is a product failure naming it (the owner dropped its gate). PRESERVE: one allowed error per row, rustc's
    /// closing line ignored, and a clean unsealed run is a pass. Harness failures (NO DATA, never a pass): two errors
    /// on one row, an error off the rows, a code outside the set, a code-less error, a failing unsealed run, and a
    /// sealed run that failed with no compiler error.
    #[test]
    fn ct_ws_76_seal_canary_verdict() {
        let rows = rows();
        let clean = msgs(Vec::new());
        let closing = diag(None, None, None, "aborting due to 2 previous errors");
        let good = msgs(vec![
            diag(Some("E0599"), Some("src/lib.rs"), Some(3), "no fn for_test"),
            diag(
                Some("E0433"),
                Some("/r/target/xtask/seal-canary/src/lib.rs"),
                Some(4),
                "could not find bed_pki",
            ),
            closing.clone(),
        ]);
        // PRESERVE
        assert_eq!(
            canary_verdict(&rows, (false, &good), (true, &clean)),
            CanaryVerdict::Pass
        );
        // DENY: row 4 compiled with the feature off
        let open = msgs(vec![
            diag(Some("E0599"), Some("src/lib.rs"), Some(3), "no fn for_test"),
            closing.clone(),
        ]);
        match canary_verdict(&rows, (false, &open), (true, &clean)) {
            CanaryVerdict::ProductFailure(m) => {
                assert!(m.contains("row4") && !m.contains("row3"), "{m}")
            }
            v => panic!("a row with no sealed error is a product failure: {v:?}"),
        }
        // every row open, the sealed run green: still a product failure, not a pass
        assert!(matches!(
            canary_verdict(&rows, (true, &clean), (true, &clean)),
            CanaryVerdict::ProductFailure(_)
        ));
        let harness = |sealed: (bool, &Messages), unsealed: (bool, &Messages), what: &str| {
            match canary_verdict(&rows, sealed, unsealed) {
                CanaryVerdict::HarnessFailure(m) => assert!(m.contains(what), "{what}: {m}"),
                v => panic!("{what}: a harness failure, never {v:?}"),
            }
        };
        // two errors on one row
        let mut two = good.clone();
        two.diags
            .push(diag(Some("E0599"), Some("src/lib.rs"), Some(3), "again"));
        harness((false, &two), (true, &clean), "exactly once");
        // an error off the rows (another line; another file, such as an owner that no longer compiles)
        let mut off = good.clone();
        off.diags.push(diag(
            Some("E0599"),
            Some("src/lib.rs"),
            Some(9),
            "elsewhere",
        ));
        harness((false, &off), (true, &clean), "off the canary rows");
        let mut owner = good.clone();
        owner.diags.push(diag(
            Some("E0412"),
            Some("/r/crates/nv-stx-metadata/src/authority.rs"),
            Some(300),
            "cannot find type",
        ));
        harness((false, &owner), (true, &clean), "off the canary rows");
        // a code outside the set (a type error on the row is no seal)
        let foreign = msgs(vec![
            diag(
                Some("E0308"),
                Some("src/lib.rs"),
                Some(3),
                "mismatched types",
            ),
            diag(Some("E0599"), Some("src/lib.rs"), Some(4), "no fn"),
        ]);
        harness((false, &foreign), (true, &clean), "code outside");
        // a code-less error other than rustc's closing line
        let mut codeless = good.clone();
        codeless
            .diags
            .push(diag(None, Some("src/lib.rs"), Some(3), "something"));
        harness((false, &codeless), (true, &clean), "no code");
        // the unsealed run fails: a canary path is not real (a typo), whatever the sealed run says
        let typo = msgs(vec![diag(
            Some("E0425"),
            Some("src/lib.rs"),
            Some(4),
            "cannot find function",
        )]);
        harness((false, &good), (false, &typo), "unsealed run");
        harness((false, &good), (false, &clean), "unsealed run");
        // the sealed run failed with no compiler error at all (resolution, the network, the harness)
        harness((false, &clean), (true, &clean), "no compiler error");
        harness(
            (false, &msgs(vec![closing])),
            (true, &clean),
            "no compiler error",
        );
        // a warning is not an error
        let mut warned = good.clone();
        warned.diags.push(Diag {
            level: "warning".to_owned(),
            ..diag(Some("E0000"), Some("src/lib.rs"), Some(7), "unused")
        });
        assert_eq!(
            canary_verdict(&rows, (false, &warned), (true, &clean)),
            CanaryVerdict::Pass
        );
    }

    /// CT-WS-76 (INV-WS-66): the canary rows on the real tree. Every `Lib` path is the owner crate's and ends in
    /// `::<ty>::<ctor>`; `BinPrivate` only where the owner has no `lib` target, with exactly one canary line in its
    /// crate root and the cfg in the root manifest's check-cfg list; every `[mint.dev-only]` key has a row; the
    /// generated crate holds one line per `Lib` row at the recorded lines, and `unsealed` exactly their keys.
    #[test]
    fn ct_ws_76_seal_canary_rows() {
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let layers = Layers::load(&root).expect("layers.toml loads (harness)");
        let keys: BTreeSet<String> = layers.dev_only_grants().into_keys().collect();
        let ruled: BTreeSet<String> = DEV_ONLY_CONSTRUCTORS
            .iter()
            .map(|r| r.feature.to_owned())
            .collect();
        assert_eq!(
            keys, ruled,
            "every [mint.dev-only] key has a row, and no row is stray"
        );
        let mut lib_rows = 0;
        let mut bin_rows = 0;
        for r in DEV_ONLY_CONSTRUCTORS {
            let p = ws.pkgs.get(r.owner()).expect("the owner is a package");
            let has_lib = p.targets.iter().any(|t| t.kind.iter().any(|k| k == "lib"));
            match r.canary {
                Canary::Lib(path) => {
                    lib_rows += 1;
                    let krate = r.owner().replace('-', "_");
                    assert!(
                        path.starts_with(&format!("{krate}::")),
                        "{}: {path} is not a path into {krate}",
                        r.feature
                    );
                    assert!(
                        path.ends_with(&format!("::{}::{}", r.ty, r.ctor)),
                        "{}: {path} does not end in ::{}::{}",
                        r.feature,
                        r.ty,
                        r.ctor
                    );
                    assert!(has_lib, "{}: a Lib row needs a library owner", r.feature);
                }
                Canary::BinPrivate => {
                    bin_rows += 1;
                    assert!(
                        !has_lib,
                        "{}: BinPrivate is for an owner with no lib target",
                        r.feature
                    );
                    let site =
                        bin_private_site(&ws, r).expect("exactly one in-package canary line");
                    let src = std::fs::read_to_string(&site.file).expect("crate root readable");
                    let line = src
                        .lines()
                        .nth(site.line as usize - 1)
                        .expect("the recorded line exists");
                    assert!(line.contains(&format!("{}::{}", r.ty, r.ctor)), "{line}");
                }
            }
        }
        assert_eq!((lib_rows, bin_rows), (5, 1), "the real tree's rows");
        // the agent: its crate root, one line; a second line or none is refused by the same reader
        let agent = DEV_ONLY_CONSTRUCTORS
            .iter()
            .find(|r| r.canary == Canary::BinPrivate)
            .expect("the agent row");
        let src = "#[cfg(nvstx_seal_canary)]\nconst _: fn(&Path) -> PlatformProber =\n    crate::x::PlatformProber::bed_probe_root;\n";
        assert_eq!(canary_lines(src, agent.ty, agent.ctor), vec![3]);
        assert_eq!(canary_lines(&src.repeat(2), agent.ty, agent.ctor).len(), 2);
        assert!(
            canary_lines(
                "// #[cfg(nvstx_seal_canary)] PlatformProber::bed_probe_root\n",
                agent.ty,
                agent.ctor
            )
            .is_empty()
        );
        // the lint: the cfg is declared, so the canary line compiles without an unexpected_cfgs error
        let cargo: toml::Table = toml::from_str(
            &std::fs::read_to_string(root.join("Cargo.toml")).expect("root manifest (harness)"),
        )
        .expect("root manifest parses");
        let check_cfg: Vec<&str> =
            cargo["workspace"]["lints"]["rust"]["unexpected_cfgs"]["check-cfg"]
                .as_array()
                .expect("a check-cfg list")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
        assert!(
            check_cfg.contains(&"cfg(nvstx_seal_canary)"),
            "{check_cfg:?}"
        );
        // the generated crate
        let c = canary_crate(&ws).expect("the canary crate builds");
        assert_eq!(c.rows.len(), lib_rows);
        let lines: Vec<&str> = c.lib.lines().collect();
        let fns = lines.iter().filter(|l| l.starts_with("pub fn r")).count();
        assert_eq!(fns, lib_rows, "one line per Lib row");
        for (r, line) in &c.rows {
            let Canary::Lib(path) = r.canary else {
                panic!("only Lib rows are generated")
            };
            let at = lines[*line as usize - 1];
            assert!(at.contains(&format!("&{path})")), "line {line}: {at}");
        }
        let want: BTreeSet<String> = DEV_ONLY_CONSTRUCTORS
            .iter()
            .filter(|r| matches!(r.canary, Canary::Lib(_)))
            .map(|r| r.feature.to_owned())
            .collect();
        assert_eq!(c.unsealed, want.into_iter().collect::<Vec<_>>());
        let m: toml::Table = toml::from_str(&c.manifest).expect("the canary manifest parses");
        assert!(
            m.contains_key("workspace"),
            "its own workspace root, never a member"
        );
        assert_eq!(m["package"]["name"].as_str(), Some(CANARY_PACKAGE));
        let deps = m["dependencies"].as_table().expect("dependencies");
        assert_eq!(deps.len(), 4, "one path dependency per Lib owner: {deps:?}");
        for (name, d) in deps {
            let path = d["path"].as_str().expect("a path dependency");
            assert_eq!(Path::new(path), ws.pkgs[name].dir, "{name}");
            assert!(d.get("features").is_none() && d.get("default-features").is_none());
        }
        let unsealed: Vec<&str> = m["features"]["unsealed"]
            .as_array()
            .expect("unsealed")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(
            unsealed,
            c.unsealed.iter().map(String::as_str).collect::<Vec<_>>()
        );
    }

    const ROOT_LOCK: &str = r#"version = 4

[[package]]
name = "a"
version = "1.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "aaaa"

[[package]]
name = "b"
version = "2.0.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "bbbb"

[[package]]
name = "nv-stx-metadata"
version = "0.1.0"
dependencies = ["a"]

[[package]]
name = "nv-stx-lb"
version = "0.1.0"
dependencies = ["b", "nv-stx-metadata"]
"#;

    /// CT-WS-76 (INV-WS-66): the canary resolves offline from a copy of the root lock, and its lock must stay a subset.
    /// PRESERVE: the root lock minus an unreached member and package, plus the canary's own root. DENY: a changed
    /// version, a changed checksum, an extra package, the canary's root missing.
    #[test]
    fn ct_ws_76_seal_canary_lock_is_a_subset() {
        let canary_root = "\n[[package]]\nname = \"nvstx-seal-canary\"\nversion = \"0.0.0\"\ndependencies = [\"nv-stx-metadata\"]\n";
        let pruned = format!(
            "version = 4\n\n[[package]]\nname = \"a\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"aaaa\"\n\n[[package]]\nname = \"nv-stx-metadata\"\nversion = \"0.1.0\"\ndependencies = [\"a\"]\n{canary_root}"
        );
        assert_eq!(lock_is_subset(ROOT_LOCK, &pruned), Ok(()));
        let deny = |lock: String, what: &str| {
            let e = lock_is_subset(ROOT_LOCK, &lock).expect_err(what);
            assert!(e.iter().any(|p| p.contains(what)), "{what}: {e:?}");
        };
        deny(
            pruned.replace("1.0.0", "1.0.1"),
            "is not in the root Cargo.lock",
        );
        deny(pruned.replace("aaaa", "abcd"), "checksum");
        deny(
            format!(
                "{pruned}\n[[package]]\nname = \"c\"\nversion = \"3.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"cccc\"\n"
            ),
            "c 3.0.0",
        );
        deny(pruned.replace(canary_root, ""), "appears 0 times");
        deny("not toml [[".to_owned(), "does not parse");
    }
}
