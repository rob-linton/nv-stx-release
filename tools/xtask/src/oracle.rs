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
    let sealed = sealed_keys(layers);
    let plugins = ws.root.join("plugins");
    let mut v: Vec<String> = ws
        .pkgs
        .values()
        .filter(|p| !p.dir.starts_with(&plugins))
        .flat_map(|p| {
            pkg_non_sealed_features(p, &sealed)
                .into_iter()
                .map(|f| format!("{}/{f}", p.name))
                .collect::<Vec<_>>()
        })
        .collect();
    v.sort();
    v
}

/// The `layers.toml` `[mint.dev-only]` keys, `package/feature`.
pub(crate) fn sealed_keys(layers: &Layers) -> BTreeSet<String> {
    layers.dev_only_grants().into_keys().collect()
}

/// SEAM-01 INV-WS-66: one package's non-sealed features, the rule of [`non_sealed_features`] for one package: its
/// `[features]` keys as cargo metadata lists them, except `default` and every `[mint.dev-only]` key (`sealed`).
/// Sorted, bare feature names. The seal canary's "wide" configuration enables exactly these on each owner.
pub(crate) fn pkg_non_sealed_features(
    p: &crate::workspace::Pkg,
    sealed: &BTreeSet<String>,
) -> Vec<String> {
    p.features
        .keys()
        .filter(|f| f.as_str() != "default" && !sealed.contains(&format!("{}/{f}", p.name)))
        .cloned()
        .collect()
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
// The seal canary (SEAM-01 0.75 §3.5, INV-WS-66; XO condition (c)): each owner still gates its constructor, in each
// of the four sealed configurations {default, every non-sealed owner feature} × {debug assertions on, off}.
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

/// The cargo `--config` value that turns debug assertions off in one package of the `dev` profile (SEAM-01
/// INV-WS-66). A `cfg(debug_assertions)` is evaluated in the crate being compiled, and a gate's outcome can be decided
/// there or in a crate it expands code from: a `macro_rules!` whose arms are chosen by `cfg(debug_assertions)` in a
/// first-party dependency of the owner (/check-security MED at 37507f4f2, probe M-WIDEN-DEPMACRO). So the canary turns
/// them off in every first-party package of each owner's normal and build closure ([`debug_assertions_off_packages`]),
/// never profile-wide: a profile-wide switch rebuilt the whole third-party graph a second time (2.08× the cold
/// canary's disk, SEAM-01 0.75 plan §16). A named package override wins over `build-override`, so it also reaches a
/// first-party build script or proc macro of the closure. That it reaches the owner, the bin and a dependency's macro is
/// proven by the mutants M-WIDEN-PROF, M-WIDEN-BIN and M-WIDEN-DEPMACRO, not by reasoning.
pub(crate) fn debug_assertions_off(pkg: &str) -> String {
    format!(
        "profile.dev.package.{}.debug-assertions=false",
        toml::Value::String(pkg.to_owned())
    )
}

/// SEAM-01 INV-WS-66: the packages whose debug assertions the canary's off configurations turn off for `owners`: the
/// union of each owner's first-party normal and build closure ([`Workspace::fp_build_closure`], from cargo metadata's
/// resolve), sorted. The third-party graph is left alone. An owner with no node in the resolve is an error, never an
/// empty list (which would make every off configuration its on twin).
pub(crate) fn debug_assertions_off_packages(
    ws: &Workspace,
    owners: &[&str],
) -> Result<Vec<String>> {
    let mut v = BTreeSet::new();
    for o in owners {
        let c = ws.fp_build_closure(o).with_context(|| {
            format!("seal canary: owner {o} is no first-party node of cargo metadata's resolve")
        })?;
        v.extend(c);
    }
    Ok(v.into_iter().collect())
}

/// The owner-feature axis of a sealed configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OwnerFeatures {
    /// Each owner's defaults.
    Default,
    /// "Wide": every non-sealed feature of each owner ([`pkg_non_sealed_features`]).
    Wide,
    /// The k-th (1-based) member feature set of each owner that has one, the defaults otherwise
    /// ([`member_feature_sets`]).
    Member(usize),
}

/// One sealed configuration of the seal canary (SEAM-01 INV-WS-66, /check-security HIGH-1 at e06dd2aab): the owners'
/// features × debug assertions. A gate that opens on a non-sealed owner feature, on `not(debug_assertions)`, or on a
/// feature mix a member's edge names, compiles the row in one of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SealedConfig {
    /// The owners' features.
    pub(crate) features: OwnerFeatures,
    /// Debug assertions on (the `dev` profile as it is), else off in each owner's first-party closure
    /// ([`debug_assertions_off_packages`]).
    pub(crate) debug_assertions: bool,
}

/// The four base sealed configurations, S1..S4: {default, wide} × {debug assertions on, off}. Every row must be
/// refused exactly once in each, and in each member configuration ([`sealed_configs`]).
pub(crate) const SEALED_CONFIGS: [SealedConfig; 4] = [
    SealedConfig {
        features: OwnerFeatures::Default,
        debug_assertions: true,
    },
    SealedConfig {
        features: OwnerFeatures::Wide,
        debug_assertions: true,
    },
    SealedConfig {
        features: OwnerFeatures::Default,
        debug_assertions: false,
    },
    SealedConfig {
        features: OwnerFeatures::Wide,
        debug_assertions: false,
    },
];

/// Every sealed configuration of a canary whose owners have at most `members` member feature sets: S1..S4, then
/// M1..Mn each with debug assertions on and off.
pub(crate) fn sealed_configs(members: usize) -> Vec<SealedConfig> {
    let mut v = SEALED_CONFIGS.to_vec();
    for k in 1..=members {
        for debug_assertions in [true, false] {
            v.push(SealedConfig {
                features: OwnerFeatures::Member(k),
                debug_assertions,
            });
        }
    }
    v
}

impl SealedConfig {
    /// `S1 (default features, debug assertions on)` .. `S4 (wide features, debug assertions off)`, and
    /// `M1 (member feature set 1, debug assertions on)` and so on.
    pub(crate) fn label(self) -> String {
        let da = if self.debug_assertions { "on" } else { "off" };
        match self.features {
            OwnerFeatures::Member(k) => {
                format!("M{k} (member feature set {k}, debug assertions {da})")
            }
            f => {
                let n = SEALED_CONFIGS
                    .iter()
                    .position(|c| *c == self)
                    .map_or(0, |i| i + 1);
                let name = if f == OwnerFeatures::Wide {
                    "wide"
                } else {
                    "default"
                };
                format!("S{n} ({name} features, debug assertions {da})")
            }
        }
    }
}

/// One member feature set of an owner ([`member_feature_sets`]).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct MemberSet {
    /// The non-sealed owner features the edge names, sorted (never `default`).
    pub(crate) features: Vec<String>,
    /// The owner's default features stay on. False only when the edge says `default-features = false`, names no
    /// `default`, and the owner declares a `default` feature (otherwise defaults on and off are the same build).
    pub(crate) defaults: bool,
}

/// SEAM-01 INV-WS-66 (the XO's condition 2 on HIGH-1): an owner's member feature sets, the distinct sets of non-sealed
/// owner features that a root-workspace member's normal or build edge names on it (cargo metadata's dependency
/// features), each with the edge's `default-features` (/check-security LOW-1 at 37507f4f2), except the owner's
/// defaults alone (S1/S3) and the wide set with defaults (S2/S4). Sorted by size, then by name, then defaults off
/// first. A gate that opens only on such a mix (`all(feature = "keys", not(feature = "object"))`, or a default feature
/// off) compiles in one of them. Not covered: a set that arises only from a member's own feature forwarding to the
/// owner, a transitive enable, or the union `dist` resolves for one artifact.
pub(crate) fn member_feature_sets(ws: &Workspace, layers: &Layers, owner: &str) -> Vec<MemberSet> {
    use crate::workspace::DepKind;
    let sealed = sealed_keys(layers);
    let plugins = ws.root.join("plugins");
    let wide: BTreeSet<String> = ws
        .pkgs
        .get(owner)
        .map(|p| pkg_non_sealed_features(p, &sealed).into_iter().collect())
        .unwrap_or_default();
    let has_default = ws
        .pkgs
        .get(owner)
        .is_some_and(|p| p.features.contains_key("default"));
    let mut sets: BTreeSet<(usize, MemberSet)> = BTreeSet::new();
    for p in ws.pkgs.values().filter(|p| !p.dir.starts_with(&plugins)) {
        for d in p.deps.iter().filter(|d| {
            d.name == owner && d.first_party && matches!(d.kind, DepKind::Normal | DepKind::Build)
        }) {
            let set: BTreeSet<String> = d
                .features
                .iter()
                .filter(|f| f.as_str() != "default" && !sealed.contains(&format!("{owner}/{f}")))
                .cloned()
                .collect();
            // SEAM-01 INV-WS-66: an edge with `default-features = false` is applied without the defaults (LOW-1)
            let defaults =
                d.default_features || d.features.iter().any(|f| f == "default") || !has_default;
            if defaults && (set.is_empty() || set == wide) {
                continue;
            }
            sets.insert((
                set.len(),
                MemberSet {
                    features: set.into_iter().collect(),
                    defaults,
                },
            ));
        }
    }
    sets.into_iter().map(|(_, s)| s).collect()
}

/// One canary cargo run: a sealed configuration, or the unsealed run (the sealed keys on, defaults, debug assertions
/// on) that proves each canary path real.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum CanaryRun {
    /// Features off, in one configuration.
    Sealed(SealedConfig),
    /// Features on.
    Unsealed,
}

/// The canary crate's feature name of member feature set `k` (1-based).
pub(crate) fn member_feature_name(k: usize) -> String {
    format!("member{k}")
}

/// The cargo arguments of one `Lib`-rows canary run (the generated crate): exactly one of its `base`, `wide`,
/// `member<k>` and `unsealed` features, and debug assertions off in each package of `da_off` (the owners' first-party
/// closures, [`debug_assertions_off_packages`]). `ct_ws_76_seal_canary_arguments_are_pinned` pins them.
pub(crate) fn canary_lib_args(
    manifest: &Path,
    target: &Path,
    run: CanaryRun,
    da_off: &[String],
) -> Vec<String> {
    let mut args: Vec<String> = ["check", "--offline", MESSAGE_FORMAT, "--manifest-path"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    args.push(manifest.display().to_string());
    args.push("--target-dir".to_owned());
    args.push(target.display().to_string());
    match run {
        CanaryRun::Sealed(c) => {
            let f = match c.features {
                OwnerFeatures::Default => "base".to_owned(),
                OwnerFeatures::Wide => "wide".to_owned(),
                OwnerFeatures::Member(k) => member_feature_name(k),
            };
            args.extend(["--features".to_owned(), f]);
            if !c.debug_assertions {
                for p in da_off {
                    args.extend(["--config".to_owned(), debug_assertions_off(p)]);
                }
            }
        }
        CanaryRun::Unsealed => args.extend(["--features".to_owned(), "unsealed".to_owned()]),
    }
    args
}

/// The packages a `BinPrivate` run turns debug assertions off in, and the owner's feature sets.
#[derive(Debug, Clone, Copy)]
pub(crate) struct BinSets<'a> {
    /// The owner's [`pkg_non_sealed_features`].
    pub(crate) wide: &'a [String],
    /// The owner's [`member_feature_sets`].
    pub(crate) members: &'a [MemberSet],
    /// The owner's first-party closure ([`debug_assertions_off_packages`]).
    pub(crate) da_off: &'a [String],
}

/// The cargo arguments of one `BinPrivate` canary run: `cargo rustc --profile check` of the owner's bin with the
/// canary cfg; `sealed_feature` is its sealed feature (bare name). A member set without the defaults adds
/// `--no-default-features`.
pub(crate) fn canary_bin_args(
    owner: &str,
    bin: &str,
    target: &Path,
    run: CanaryRun,
    sealed_feature: &str,
    sets: BinSets<'_>,
) -> Vec<String> {
    let mut args: Vec<String> = [
        "rustc",
        "--locked",
        "-p",
        owner,
        "--bin",
        bin,
        "--profile",
        "check",
        MESSAGE_FORMAT,
        "--target-dir",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    args.push(target.display().to_string());
    match run {
        CanaryRun::Sealed(c) => {
            let (set, defaults): (&[String], bool) = match c.features {
                OwnerFeatures::Default => (&[], true),
                OwnerFeatures::Wide => (sets.wide, true),
                OwnerFeatures::Member(k) => k
                    .checked_sub(1)
                    .and_then(|i| sets.members.get(i))
                    .map_or((&[], true), |m| (m.features.as_slice(), m.defaults)),
            };
            if !defaults {
                args.push("--no-default-features".to_owned());
            }
            if !set.is_empty() {
                args.extend(["--features".to_owned(), set.join(",")]);
            }
            if !c.debug_assertions {
                for p in sets.da_off {
                    args.extend(["--config".to_owned(), debug_assertions_off(p)]);
                }
            }
        }
        CanaryRun::Unsealed => args.extend(["--features".to_owned(), sealed_feature.to_owned()]),
    }
    args.extend(["--".to_owned(), "--cfg".to_owned(), CANARY_CFG.to_owned()]);
    args
}

/// One sealed run as the verdict reads it.
#[derive(Debug, Clone)]
pub(crate) struct SealedRun<'a> {
    /// The configuration's label ([`SealedConfig::label`]).
    pub(crate) label: String,
    /// cargo's success.
    pub(crate) ok: bool,
    /// What it reported.
    pub(crate) messages: &'a Messages,
}

/// The seal canary's outcome, as the advisory canary's (CT-WS-05).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum CanaryVerdict {
    /// Every row failed exactly once in every sealed run, with an allowed code, and nothing failed with the features
    /// on.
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

/// Judges one canary's runs: every `sealed` run (features off, one per [`sealed_configs`] entry) and the `unsealed`
/// run (features on, as (cargo's success, the messages)). A pass needs the unsealed run clean and every sealed run to
/// refuse each row exactly once with nothing off the rows. A harness problem in any run is a harness failure (NO
/// DATA), never hidden by another run's result: its message also names any run that compiled a row. Otherwise a row
/// that compiled in any sealed run is a product failure naming the run and the row.
pub(crate) fn canary_verdict(
    rows: &[CanaryRow],
    sealed: &[SealedRun<'_>],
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
    if sealed.is_empty() {
        return CanaryVerdict::HarnessFailure("no sealed run, so nothing was refused".to_owned());
    }
    let mut harness = Vec::new();
    let mut product = Vec::new();
    for s in sealed {
        match sealed_run_verdict(rows, (s.ok, s.messages)) {
            CanaryVerdict::Pass => {}
            CanaryVerdict::ProductFailure(m) => product.push(format!("{}: {m}", s.label)),
            CanaryVerdict::HarnessFailure(m) => harness.push(format!("{}: {m}", s.label)),
        }
    }
    if !harness.is_empty() {
        let mut m = harness.join("; ");
        if !product.is_empty() {
            m.push_str(&format!(
                "; and, in the runs with no harness problem: {}",
                product.join("; ")
            ));
        }
        return CanaryVerdict::HarnessFailure(m);
    }
    if !product.is_empty() {
        return CanaryVerdict::ProductFailure(product.join("; "));
    }
    CanaryVerdict::Pass
}

/// Judges one sealed run (features off) on its own: (cargo's success, the messages).
fn sealed_run_verdict(rows: &[CanaryRow], sealed: (bool, &Messages)) -> CanaryVerdict {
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
    /// The `base` feature's entries (S1, S3): `<owner>/default` for each `Lib` owner that declares a `default` feature,
    /// sorted. Such an owner's dependency says `default-features = false`, so every feature below lists `base`'s entry
    /// for it unless the configuration turns its defaults off (/check-security LOW-1). Empty on today's tree.
    pub(crate) base: Vec<String>,
    /// The `unsealed` feature's entries: the sealed keys of the `Lib` rows and `base`, sorted.
    pub(crate) unsealed: Vec<String>,
    /// The `wide` feature's entries: `<owner>/<feature>` for every non-sealed feature of every `Lib` owner
    /// ([`pkg_non_sealed_features`]) and `base`, sorted. Never a `[mint.dev-only]` key.
    pub(crate) wide: Vec<String>,
    /// The `member<k>` features' entries, k = 1..: `<owner>/<feature>` of each `Lib` owner's k-th
    /// [`member_feature_sets`] entry, for the owners that have one, and `base`'s entry of every owner whose k-th
    /// configuration keeps its defaults; sorted.
    pub(crate) members: Vec<Vec<String>>,
    /// The `Lib` owners, sorted.
    pub(crate) owners: Vec<String>,
    /// The packages whose debug assertions S3, S4 and the `M<k>` off runs turn off: the owners' first-party
    /// closures ([`debug_assertions_off_packages`]).
    pub(crate) da_off: Vec<String>,
}

/// Builds the canary crate from `DEV_ONLY_CONSTRUCTORS`, the owners' directories and features in `ws`, and the
/// `[mint.dev-only]` keys of `layers` (kept out of `wide`).
pub(crate) fn canary_crate(ws: &Workspace, layers: &Layers) -> Result<CanaryCrate> {
    use crate::layers::{Canary, DEV_ONLY_CONSTRUCTORS};
    let sealed = sealed_keys(layers);
    let quote = |s: &str| toml::Value::String(s.to_owned()).to_string();
    let mut lib = String::from(
        "//! Generated by `cargo xtask` (SEAM-01 0.75, INV-WS-66): the seal canary. Never committed.\n#![allow(unused)]\n",
    );
    let mut rows = Vec::new();
    let mut deps = std::collections::BTreeMap::new();
    let mut unsealed = BTreeSet::new();
    let mut wide = BTreeSet::new();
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
        // SEAM-01 INV-WS-66: the wide configuration, every non-sealed owner feature (never a sealed key)
        wide.extend(
            pkg_non_sealed_features(p, &sealed)
                .into_iter()
                .map(|f| format!("{owner}/{f}")),
        );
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
    // SEAM-01 INV-WS-66: an owner with a `default` feature is a `default-features = false` dependency, its defaults
    // named by every configuration that keeps them (/check-security LOW-1)
    let has_default = |o: &str| {
        ws.pkgs
            .get(o)
            .is_some_and(|p| p.features.contains_key("default"))
    };
    for (name, dir) in &deps {
        let nodef = if has_default(name) {
            ", default-features = false"
        } else {
            ""
        };
        manifest.push_str(&format!(
            "{} = {{ path = {}{nodef} }}\n",
            quote(name),
            quote(dir)
        ));
    }
    let base: BTreeSet<String> = deps
        .keys()
        .filter(|o| has_default(o))
        .map(|o| format!("{o}/default"))
        .collect();
    unsealed.extend(base.iter().cloned());
    wide.extend(base.iter().cloned());
    let unsealed: Vec<String> = unsealed.into_iter().collect();
    let wide: Vec<String> = wide.into_iter().collect();
    // SEAM-01 INV-WS-66: member configuration k takes each owner's k-th member feature set
    let owner_sets: Vec<(&str, Vec<MemberSet>)> = deps
        .keys()
        .map(|o| (*o, member_feature_sets(ws, layers, o)))
        .collect();
    let n = owner_sets.iter().map(|(_, s)| s.len()).max().unwrap_or(0);
    let members: Vec<Vec<String>> = (0..n)
        .map(|i| {
            let mut m = BTreeSet::new();
            for (o, sets) in &owner_sets {
                let defaults = sets.get(i).is_none_or(|s| s.defaults);
                if let Some(s) = sets.get(i) {
                    m.extend(s.features.iter().map(|f| format!("{o}/{f}")));
                }
                if defaults && has_default(o) {
                    m.insert(format!("{o}/default"));
                }
            }
            m.into_iter().collect()
        })
        .collect();
    let base: Vec<String> = base.into_iter().collect();
    let owner_names: Vec<&str> = deps.keys().copied().collect();
    let da_off = debug_assertions_off_packages(ws, &owner_names)?;
    let list = |v: &[String]| v.iter().map(|k| quote(k)).collect::<Vec<_>>().join(", ");
    manifest.push_str(&format!(
        "\n[features]\nbase = [{}]\nunsealed = [{}]\nwide = [{}]\n",
        list(&base),
        list(&unsealed),
        list(&wide)
    ));
    for (i, m) in members.iter().enumerate() {
        manifest.push_str(&format!("{} = [{}]\n", member_feature_name(i + 1), list(m)));
    }
    manifest.push_str("\n[workspace]\n");
    Ok(CanaryCrate {
        manifest,
        lib,
        rows,
        base,
        unsealed,
        wide,
        members,
        owners: deps.keys().map(|k| (*k).to_owned()).collect(),
        da_off,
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
fn report(which: &str, rows: &[CanaryRow], sealed: &[SealedRun<'_>], v: &CanaryVerdict) -> bool {
    for s in sealed {
        for r in rows {
            let hits: Vec<String> = s
                .messages
                .errors()
                .into_iter()
                .filter(|d| r.holds(d))
                .map(|d| d.code.clone().unwrap_or_else(|| "-".to_owned()))
                .collect();
            println!(
                "seal canary {which} {}: row {} (line {}): sealed error(s) {hits:?}",
                s.label, r.label, r.line
            );
        }
    }
    match v {
        CanaryVerdict::Pass => {
            println!(
                "seal canary {which}: pass, {} row(s) each refused once in each of {} sealed configuration(s) and compiled with the sealed features on",
                rows.len(),
                sealed.len()
            );
            true
        }
        CanaryVerdict::ProductFailure(m) => {
            println!("  error: INV-WS-66 seal canary {which}: PRODUCT FAILURE: {m}");
            false
        }
        CanaryVerdict::HarnessFailure(m) => {
            println!("  error: INV-WS-66 seal canary {which}: HARNESS FAILURE (no data): {m}");
            for s in sealed {
                for d in s.messages.errors().iter().take(10) {
                    println!("    sealed {}: {}", s.label, d.short());
                }
            }
            false
        }
    }
}

/// Runs every sealed configuration of `configs`, then the unsealed run, through `run`; returns (each sealed run's
/// label and output, the unsealed output).
type RunOut = (bool, Messages);
fn canary_runs(
    configs: &[SealedConfig],
    mut run: impl FnMut(CanaryRun) -> Result<RunOut>,
) -> Result<(Vec<(String, RunOut)>, RunOut)> {
    let mut sealed = Vec::new();
    for c in configs {
        sealed.push((c.label(), run(CanaryRun::Sealed(*c))?));
    }
    let unsealed = run(CanaryRun::Unsealed)?;
    Ok((sealed, unsealed))
}

/// The verdict's view of [`canary_runs`]' sealed outputs.
fn sealed_view(sealed: &[(String, RunOut)]) -> Vec<SealedRun<'_>> {
    sealed
        .iter()
        .map(|(label, (ok, m))| SealedRun {
            label: label.clone(),
            ok: *ok,
            messages: m,
        })
        .collect()
}

/// The `ci` step "compile oracle (seal canary)" (SEAM-01 INV-WS-66): the generated crate for the `Lib` rows and the
/// in-package run of each `BinPrivate` row, each sealed in every [`sealed_configs`] entry and once unsealed. `target`,
/// when given, replaces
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
    let c = canary_crate(&ws, &layers)?;
    println!("seal canary (lib rows): base = {:?}", c.base);
    println!("seal canary (lib rows): wide = {:?}", c.wide);
    println!(
        "seal canary (lib rows): debug assertions off in {:?}",
        c.da_off
    );
    for (i, m) in c.members.iter().enumerate() {
        println!(
            "seal canary (lib rows): {} = {m:?}",
            member_feature_name(i + 1)
        );
    }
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
    let run_lib = |run: CanaryRun| -> Result<RunOut> {
        // a fresh copy of the root lock before each run, so every run resolves from the same locked versions
        std::fs::write(dir.join("Cargo.lock"), &root_lock)?;
        let args = canary_lib_args(&manifest, &target, run, &c.da_off);
        let label = match run {
            CanaryRun::Sealed(c) => c.label(),
            CanaryRun::Unsealed => "unsealed".to_owned(),
        };
        println!("seal canary (lib rows) {label}: cargo {}", args.join(" "));
        let out = run_json(&mut cargo(root, &args, jobs), run == CanaryRun::Unsealed)?;
        // SEAM-01 INV-WS-66: the locked guarantee holds for every run, sealed or not
        match std::fs::read_to_string(dir.join("Cargo.lock")) {
            Ok(l) => {
                if let Err(p) = lock_is_subset(&root_lock, &l) {
                    lock_problems.extend(p.into_iter().map(|p| format!("{label}: {p}")));
                }
            }
            Err(e) => lock_problems.push(format!("{label}: the canary wrote no Cargo.lock: {e}")),
        }
        Ok(out)
    };
    let (sealed, unsealed) = canary_runs(&sealed_configs(c.members.len()), run_lib)?;
    let view = sealed_view(&sealed);
    let mut v = canary_verdict(&lib_rows, &view, (unsealed.0, &unsealed.1));
    if !lock_problems.is_empty() {
        v = CanaryVerdict::HarnessFailure(format!(
            "the canary's Cargo.lock is not a subset of the root lock: {lock_problems:?}"
        ));
    }
    ok &= report("(lib rows)", &lib_rows, &view, &v);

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
        let owner = ws
            .pkgs
            .get(r.owner())
            .with_context(|| format!("seal canary: owner {} is no package", r.owner()))?;
        // SEAM-01 INV-WS-66: the wide configuration, every non-sealed feature of the owner (never a sealed key)
        let wide = pkg_non_sealed_features(owner, &keys);
        let members = member_feature_sets(&ws, &layers, r.owner());
        let da_off = debug_assertions_off_packages(&ws, &[r.owner()])?;
        println!(
            "seal canary (in-package {}): wide = {wide:?}, member sets = {members:?}, debug assertions off in {da_off:?}",
            r.owner()
        );
        let sets = BinSets {
            wide: &wide,
            members: &members,
            da_off: &da_off,
        };
        let run_bin = |run: CanaryRun| -> Result<RunOut> {
            let args = canary_bin_args(r.owner(), &site.bin, &target, run, feature, sets);
            let label = match run {
                CanaryRun::Sealed(c) => c.label(),
                CanaryRun::Unsealed => "unsealed".to_owned(),
            };
            println!(
                "seal canary (in-package {}) {label}: cargo {}",
                r.owner(),
                args.join(" ")
            );
            run_json(&mut cargo(root, &args, jobs), run == CanaryRun::Unsealed)
        };
        let (sealed, unsealed) = canary_runs(&sealed_configs(members.len()), run_bin)?;
        let view = sealed_view(&sealed);
        let rows = [row];
        let v = canary_verdict(&rows, &view, (unsealed.0, &unsealed.1));
        ok &= report(&format!("(in-package {})", r.owner()), &rows, &view, &v);
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::layers::{Canary, DEV_ONLY_CONSTRUCTORS};
    use crate::workspace::{DepKind, ResolveNode};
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
            canary_verdict(&rows, &all4(false, &good), (true, &clean)),
            CanaryVerdict::Pass
        );
        // DENY: row 4 compiled with the feature off
        let open = msgs(vec![
            diag(Some("E0599"), Some("src/lib.rs"), Some(3), "no fn for_test"),
            closing.clone(),
        ]);
        match canary_verdict(&rows, &all4(false, &open), (true, &clean)) {
            CanaryVerdict::ProductFailure(m) => {
                assert!(m.contains("row4") && !m.contains("row3"), "{m}")
            }
            v => panic!("a row with no sealed error is a product failure: {v:?}"),
        }
        // every row open, the sealed run green: still a product failure, not a pass
        assert!(matches!(
            canary_verdict(&rows, &all4(true, &clean), (true, &clean)),
            CanaryVerdict::ProductFailure(_)
        ));
        let harness = |sealed: (bool, &Messages), unsealed: (bool, &Messages), what: &str| {
            match canary_verdict(&rows, &all4(sealed.0, sealed.1), unsealed) {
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
            canary_verdict(&rows, &all4(false, &warned), (true, &clean)),
            CanaryVerdict::Pass
        );

        // /check-security HIGH-1: every sealed configuration must refuse every row. DENY, one per mutant class: the
        // row compiles in only S2 (a gate widened by a non-sealed owner feature, M-WIDEN-FEAT), only S3 and S4 (a
        // gate widened by `not(debug_assertions)`, M-WIDEN-PROF), or only S4; each is a product failure naming that
        // configuration and the row, never a pass, and the clean configurations are not named.
        for open_in in [vec![1usize], vec![2, 3], vec![3], vec![0]] {
            let runs: Vec<SealedRun<'_>> = SEALED_CONFIGS
                .iter()
                .enumerate()
                .map(|(i, c)| SealedRun {
                    label: c.label(),
                    ok: false,
                    messages: if open_in.contains(&i) { &open } else { &good },
                })
                .collect();
            match canary_verdict(&rows, &runs, (true, &clean)) {
                CanaryVerdict::ProductFailure(m) => {
                    for (i, c) in SEALED_CONFIGS.iter().enumerate() {
                        assert_eq!(
                            m.contains(&c.label()),
                            open_in.contains(&i),
                            "{open_in:?}: {m}"
                        );
                    }
                    assert!(m.contains("row4") && !m.contains("row3"), "{m}");
                }
                v => panic!("{open_in:?}: a row open in one configuration fails, never {v:?}"),
            }
        }
        // a harness problem in one configuration is NO DATA even when another configuration shows an open row,
        // and the message still names the open row
        let runs = vec![
            SealedRun {
                label: SEALED_CONFIGS[0].label(),
                ok: false,
                messages: &off,
            },
            SealedRun {
                label: SEALED_CONFIGS[1].label(),
                ok: false,
                messages: &open,
            },
        ];
        match canary_verdict(&rows, &runs, (true, &clean)) {
            CanaryVerdict::HarnessFailure(m) => {
                assert!(
                    m.contains("off the canary rows") && m.contains("row4"),
                    "{m}"
                )
            }
            v => panic!("a harness problem is never hidden: {v:?}"),
        }
        // no sealed run at all proves nothing
        assert!(matches!(
            canary_verdict(&rows, &[], (true, &clean)),
            CanaryVerdict::HarnessFailure(_)
        ));
        // the labels: four distinct configurations, the 2×2 of the two axes, in S1..S4 order
        let labels: Vec<String> = SEALED_CONFIGS.iter().map(|c| c.label()).collect();
        assert_eq!(
            labels,
            s(&[
                "S1 (default features, debug assertions on)",
                "S2 (wide features, debug assertions on)",
                "S3 (default features, debug assertions off)",
                "S4 (wide features, debug assertions off)",
            ])
        );
        // the member configurations follow S1..S4, each member set with debug assertions on and off
        let all: Vec<String> = sealed_configs(2).iter().map(|c| c.label()).collect();
        assert_eq!(all[..4], labels[..]);
        assert_eq!(
            all[4..],
            s(&[
                "M1 (member feature set 1, debug assertions on)",
                "M1 (member feature set 1, debug assertions off)",
                "M2 (member feature set 2, debug assertions on)",
                "M2 (member feature set 2, debug assertions off)",
            ])
        );
        assert_eq!(sealed_configs(0), SEALED_CONFIGS.to_vec());
        // DENY, the negated-feature class (R-NEG, `all(feature = "keys", not(feature = "object"))`): the row compiles
        // only in one member configuration; that alone fails, naming it
        let configs = sealed_configs(3);
        let runs: Vec<SealedRun<'_>> = configs
            .iter()
            .map(|c| SealedRun {
                label: c.label(),
                ok: false,
                messages: if c.features == OwnerFeatures::Member(2) {
                    &open
                } else {
                    &good
                },
            })
            .collect();
        match canary_verdict(&rows, &runs, (true, &clean)) {
            CanaryVerdict::ProductFailure(m) => {
                assert!(
                    m.contains("M2 (member feature set 2, debug assertions on)")
                        && m.contains("M2 (member feature set 2, debug assertions off)")
                        && !m.contains("M1")
                        && !m.contains("S1"),
                    "{m}"
                )
            }
            v => panic!("a row open only in M2 fails, never {v:?}"),
        }
    }

    /// Every sealed configuration with the same output.
    fn all4(ok: bool, m: &Messages) -> Vec<SealedRun<'_>> {
        SEALED_CONFIGS
            .iter()
            .map(|c| SealedRun {
                label: c.label(),
                ok,
                messages: m,
            })
            .collect()
    }

    /// CT-WS-76 (INV-WS-66, /check-security HIGH-1, MED and LOW-1 at 37507f4f2): the canary's cargo arguments. S1
    /// enables the crate's `base` feature, S2 and S4 the wide set (the crate's `wide` feature; the bin owner's
    /// non-sealed features), `M<k>` the k-th member set (the bin: `--no-default-features` when the set drops the
    /// defaults); S3, S4 and every `M<k>` off run turn debug assertions off in each package of the owners' first-party
    /// closure, one `--config profile.dev.package."<pkg>".debug-assertions=false` each, in the order given (never
    /// profile-wide); no sealed run names a sealed feature or `unsealed`; the unsealed run is the only one with it, at
    /// debug assertions on. DENY for the bin: a wide or member list never adds the sealed feature (it is not in the
    /// lists the owner's rules give, see the rows test).
    #[test]
    fn ct_ws_76_seal_canary_arguments_are_pinned() {
        let m = Path::new("/r/target/xtask/seal-canary/Cargo.toml");
        let t = Path::new("/t");
        let base = s(&[
            "check",
            "--offline",
            "--message-format=json",
            "--manifest-path",
            "/r/target/xtask/seal-canary/Cargo.toml",
            "--target-dir",
            "/t",
        ]);
        let feat = |v: &[String], f: &str| v.windows(2).any(|w| w[0] == "--features" && w[1] == f);
        let configs = |v: &[String]| -> Vec<String> {
            v.windows(2)
                .filter(|w| w[0] == "--config")
                .map(|w| w[1].clone())
                .collect()
        };
        assert_eq!(
            debug_assertions_off("nv-stx-kernel"),
            r#"profile.dev.package."nv-stx-kernel".debug-assertions=false"#
        );
        // the owners' closure, as debug_assertions_off_packages gives it: owners and their first-party dependencies
        let da_off = s(&[
            "nv-stx-errors",
            "nv-stx-identity",
            "nv-stx-kernel",
            "nv-stx-types",
        ]);
        let off: Vec<String> = da_off.iter().map(|o| debug_assertions_off(o)).collect();
        for c in sealed_configs(2) {
            let a = canary_lib_args(m, t, CanaryRun::Sealed(c), &da_off);
            assert_eq!(&a[..base.len()], base.as_slice(), "{}", c.label());
            let want_feature = match c.features {
                OwnerFeatures::Default => "base".to_owned(),
                OwnerFeatures::Wide => "wide".to_owned(),
                OwnerFeatures::Member(k) => format!("member{k}"),
            };
            assert_eq!(a.iter().filter(|x| *x == "--features").count(), 1, "{a:?}");
            assert!(feat(&a, &want_feature), "{}: {a:?}", c.label());
            if c.debug_assertions {
                assert!(configs(&a).is_empty(), "{}: {a:?}", c.label());
            } else {
                assert_eq!(
                    configs(&a),
                    off,
                    "{}: one per closure package, nothing else",
                    c.label()
                );
            }
            assert!(
                !a.iter()
                    .any(|x| x == "unsealed" || x.contains("profile.dev.debug-assertions")),
                "{a:?}"
            );
        }
        let u = canary_lib_args(m, t, CanaryRun::Unsealed, &da_off);
        assert_eq!(u[base.len()..], s(&["--features", "unsealed"]));

        let wide = s(&["generic", "x"]);
        // M1 {x} with the defaults; M2 the defaults alone switched off (an edge with `default-features = false`)
        let members = vec![
            MemberSet {
                features: s(&["x"]),
                defaults: true,
            },
            MemberSet {
                features: Vec::new(),
                defaults: false,
            },
        ];
        let agent_da = s(&["nv-stx-agent", "nv-stx-types"]);
        let agent_off: Vec<String> = agent_da.iter().map(|p| debug_assertions_off(p)).collect();
        let sets = BinSets {
            wide: &wide,
            members: &members,
            da_off: &agent_da,
        };
        for c in sealed_configs(2) {
            let a = canary_bin_args(
                "nv-stx-agent",
                "nv-stx-agent",
                t,
                CanaryRun::Sealed(c),
                "bed-probe-root",
                sets,
            );
            let want = match c.features {
                OwnerFeatures::Default | OwnerFeatures::Member(2) => None,
                OwnerFeatures::Wide => Some("generic,x"),
                OwnerFeatures::Member(_) => Some("x"),
            };
            assert_eq!(
                a.iter().any(|x| x == "--no-default-features"),
                c.features == OwnerFeatures::Member(2),
                "{}: defaults off only where the member set drops them: {a:?}",
                c.label()
            );
            assert_eq!(
                a.iter().filter(|x| *x == "--features").count(),
                usize::from(want.is_some()),
                "{}: {a:?}",
                c.label()
            );
            if let Some(f) = want {
                assert!(feat(&a, f), "{}: {a:?}", c.label());
            }
            assert_eq!(
                configs(&a),
                if c.debug_assertions {
                    Vec::new()
                } else {
                    agent_off.clone()
                },
                "{}: {a:?}",
                c.label()
            );
            assert!(!a.iter().any(|x| x.contains("bed-probe-root")), "{a:?}");
            assert_eq!(a[a.len() - 3..], s(&["--", "--cfg", CANARY_CFG]), "{a:?}");
            let dashdash = a.iter().position(|x| x == "--").expect("--");
            assert!(
                a.iter()
                    .position(|x| x == "--config")
                    .is_none_or(|i| i < dashdash),
                "--config is cargo's, before `--`: {a:?}"
            );
            assert_eq!(a[..4], s(&["rustc", "--locked", "-p", "nv-stx-agent"]));
            assert!(a.windows(2).any(|w| w[0] == "--profile" && w[1] == "check"));
        }
        // an owner with no non-sealed feature: S2 names no empty --features
        let none = BinSets {
            wide: &[],
            members: &[],
            da_off: &agent_da,
        };
        let a = canary_bin_args("o", "o", t, CanaryRun::Sealed(SEALED_CONFIGS[1]), "f", none);
        assert!(!a.iter().any(|x| x == "--features"), "{a:?}");
        let u = canary_bin_args("o", "o", t, CanaryRun::Unsealed, "f", sets);
        assert!(
            feat(&u, "f")
                && configs(&u).is_empty()
                && !u.iter().any(|x| x == "--no-default-features"),
            "{u:?}"
        );
    }

    /// CT-WS-76 (INV-WS-66, /check-security LOW-1 at 37507f4f2): a member edge with `default-features = false` is
    /// applied without the owner's defaults. The real tree with two synthetic edits: the kernel declares `default =
    /// ["keys"]` and lb's kernel edge drops the defaults. lb's set {buffers, keys} is then defaults-off, the others keep
    /// them; the canary crate's kernel dependency says `default-features = false`, `base`, `wide` and `unsealed` name
    /// `nv-stx-kernel/default`, and `member2` (lb's) is the only member feature without it. PRESERVE: on the real tree no
    /// owner has a default feature, so nothing changes (the rows test).
    #[test]
    fn ct_ws_76_seal_canary_member_sets_honour_default_features_off() {
        let root = crate::root();
        let layers = Layers::load(&root).expect("layers.toml loads (harness)");
        let mut ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        ws.pkgs
            .get_mut("nv-stx-kernel")
            .expect("kernel")
            .features
            .insert("default".to_owned(), s(&["keys"]));
        let lb_edge = ws
            .pkgs
            .get_mut("nv-stx-lb")
            .expect("lb")
            .deps
            .iter_mut()
            .find(|d| d.name == "nv-stx-kernel" && d.kind == DepKind::Normal)
            .expect("lb's kernel edge");
        lb_edge.default_features = false;
        let m = |f: &[&str], defaults: bool| MemberSet {
            features: s(f),
            defaults,
        };
        assert_eq!(
            member_feature_sets(&ws, &layers, "nv-stx-kernel"),
            vec![
                m(&["buffers"], true),
                m(&["buffers", "keys"], false),
                m(&["buffers", "keys", "object"], true)
            ]
        );
        // an owner without a `default` feature: defaults on and off are one build, so the flag is ignored
        let mut no_default = ws.clone();
        no_default
            .pkgs
            .get_mut("nv-stx-kernel")
            .expect("kernel")
            .features
            .remove("default");
        assert!(
            member_feature_sets(&no_default, &layers, "nv-stx-kernel")
                .iter()
                .all(|m| m.defaults)
        );
        let c = canary_crate(&ws, &layers).expect("the canary crate builds");
        let t: toml::Table = toml::from_str(&c.manifest).expect("the canary manifest parses");
        let deps = t["dependencies"].as_table().expect("dependencies");
        assert_eq!(
            deps["nv-stx-kernel"]
                .get("default-features")
                .and_then(|v| v.as_bool()),
            Some(false),
            "{}",
            c.manifest
        );
        assert!(
            deps["nv-stx-identity"].get("default-features").is_none(),
            "identity has no default feature: {}",
            c.manifest
        );
        let kd = "nv-stx-kernel/default".to_owned();
        assert_eq!(c.base, vec![kd.clone()]);
        assert!(c.wide.contains(&kd) && c.unsealed.contains(&kd));
        assert_eq!(
            c.members
                .iter()
                .map(|m| m.contains(&kd))
                .collect::<Vec<_>>(),
            vec![true, false, true],
            "{:?}",
            c.members
        );
        assert_eq!(
            c.members[1],
            s(&["nv-stx-kernel/buffers", "nv-stx-kernel/keys"])
        );
        let features = t["features"].as_table().expect("[features]");
        assert_eq!(
            features["member2"].as_array().map(Vec::len),
            Some(2),
            "{}",
            c.manifest
        );
    }

    /// A first-party resolve node for the closure tests.
    fn node(name: &str, first_party: bool, deps: &[(&str, &[DepKind])]) -> ResolveNode {
        ResolveNode {
            name: name.to_owned(),
            first_party,
            deps: deps
                .iter()
                .map(|(d, k)| ((*d).to_owned(), k.to_vec()))
                .collect(),
        }
    }

    /// CT-WS-76 (INV-WS-66, /check-security MED at 37507f4f2): the packages the off configurations turn debug
    /// assertions off in are each owner's first-party normal and build closure from cargo metadata's resolve.
    /// Synthetic: a first-party dependency (normal), one reached only through a build edge, one reached only through a
    /// third-party package, and one through an edge that is normal for one target and dev for another, are in; a
    /// dev-only first-party dependency and every third-party package are out; an owner with no resolve node is an
    /// error, never an empty list. Real tree: each owner's closure equals an independent derivation, `cargo tree
    /// --workspace -e normal,build --all-features --target all` parsed into edges (cargo's own feature resolver, not
    /// the metadata resolve), and the kernel's holds `nv-stx-types` (the probe M-WIDEN-DEPMACRO's macro home).
    #[test]
    fn ct_ws_76_seal_canary_debug_assertions_closure() {
        use crate::workspace::DepKind as K;
        let mut ws = Workspace::default();
        for (id, n) in [
            (
                "own",
                node(
                    "owner",
                    true,
                    &[
                        ("types", &[K::Normal]),
                        ("bmac", &[K::Build]),
                        ("serde", &[K::Normal]),
                        ("devonly", &[K::Dev]),
                        ("both", &[K::Dev, K::Normal]),
                    ],
                ),
            ),
            ("types", node("fp-types", true, &[("errors", &[K::Normal])])),
            ("errors", node("fp-errors", true, &[])),
            (
                "bmac",
                node("fp-build-macro", true, &[("hostdep", &[K::Normal])]),
            ),
            ("hostdep", node("fp-hostdep", true, &[])),
            ("serde", node("serde", false, &[("via3p", &[K::Normal])])),
            ("via3p", node("fp-via-third-party", true, &[])),
            (
                "devonly",
                node("fp-dev-only", true, &[("dd", &[K::Normal])]),
            ),
            ("dd", node("fp-dev-dep", true, &[])),
            ("both", node("fp-both", true, &[])),
            (
                "other",
                node("other-owner", true, &[("types", &[K::Normal])]),
            ),
        ] {
            ws.resolve.insert(id.to_owned(), n);
        }
        assert_eq!(
            debug_assertions_off_packages(&ws, &["owner"]).expect("owner resolves"),
            s(&[
                "fp-both",
                "fp-build-macro",
                "fp-errors",
                "fp-hostdep",
                "fp-types",
                "fp-via-third-party",
                "owner"
            ])
        );
        // two owners: the union, sorted, each package once
        assert_eq!(
            debug_assertions_off_packages(&ws, &["other-owner", "owner"])
                .expect("both resolve")
                .iter()
                .filter(|p| *p == "fp-types")
                .count(),
            1
        );
        let e = debug_assertions_off_packages(&ws, &["owner", "missing"]).expect_err("no node");
        assert!(format!("{e:#}").contains("missing"), "{e:#}");
        assert!(
            ws.fp_build_closure("serde").is_none(),
            "a third-party name is no owner"
        );

        // the real tree, against cargo tree
        let root = crate::root();
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let out =
            std::process::Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
                .current_dir(&root)
                .args([
                    "tree",
                    "--locked",
                    "--offline",
                    "--workspace",
                    "-e",
                    "normal,build",
                    "--all-features",
                    "--target",
                    "all",
                    "--prefix",
                    "depth",
                    "-f",
                    "{p}",
                ])
                .output()
                .expect("cargo tree runs (harness)");
        assert!(
            out.status.success(),
            "cargo tree: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let vendor = root.join(crate::workspace::VENDOR_RUST);
        let mut edges: BTreeMap<(String, bool), BTreeSet<(String, bool)>> = BTreeMap::new();
        let mut stack: Vec<(String, bool)> = Vec::new();
        for l in String::from_utf8_lossy(&out.stdout).lines() {
            let digits = l.chars().take_while(char::is_ascii_digit).count();
            if digits == 0 {
                continue;
            }
            let depth: usize = l[..digits].parse().expect("a depth prefix");
            let rest = &l[digits..];
            let name = rest.split(' ').next().unwrap_or_default().to_owned();
            // `name vX (path)` for a path package; the first parenthesis is its directory
            let fp = rest
                .split_once(" (")
                .and_then(|(_, p)| p.split_once(')'))
                .map(|(p, _)| Path::new(p))
                .is_some_and(|p| p.starts_with(&root) && !p.starts_with(&vendor));
            stack.truncate(depth);
            if let Some(parent) = stack.last() {
                edges
                    .entry(parent.clone())
                    .or_default()
                    .insert((name.clone(), fp));
            }
            stack.push((name, fp));
        }
        let tree_closure = |o: &str| -> BTreeSet<String> {
            let mut seen = BTreeSet::new();
            let mut st = vec![(o.to_owned(), true)];
            while let Some(k) = st.pop() {
                if seen.insert(k.clone()) {
                    st.extend(edges.get(&k).into_iter().flatten().cloned());
                }
            }
            seen.into_iter()
                .filter(|(_, fp)| *fp)
                .map(|(n, _)| n)
                .collect()
        };
        let owners: BTreeSet<&str> = DEV_ONLY_CONSTRUCTORS.iter().map(|r| r.owner()).collect();
        assert!(owners.len() >= 5, "{owners:?}");
        for o in owners {
            let got = ws
                .fp_build_closure(o)
                .expect("each owner is a resolve node");
            assert_eq!(
                got,
                tree_closure(o),
                "{o}: the resolve closure against cargo tree"
            );
            assert!(got.contains(o), "{o} is in its own closure");
        }
        let kernel = ws.fp_build_closure("nv-stx-kernel").expect("kernel");
        assert!(kernel.contains("nv-stx-types"), "{kernel:?}");
        assert!(
            !kernel.contains("nv-stx-storage"),
            "no reverse edge: {kernel:?}"
        );
        let c = canary_crate(
            &ws,
            &Layers::load(&root).expect("layers.toml loads (harness)"),
        )
        .expect("the canary crate builds");
        let owner_names: Vec<&str> = c.owners.iter().map(String::as_str).collect();
        assert_eq!(
            c.da_off,
            debug_assertions_off_packages(&ws, &owner_names).expect("owners resolve")
        );
        for o in &c.owners {
            assert!(c.da_off.contains(o), "{o} itself is off: {:?}", c.da_off);
        }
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
        let c = canary_crate(&ws, &layers).expect("the canary crate builds");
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

        // /check-security HIGH-1: the `wide` feature lists exactly every non-sealed feature of every Lib owner.
        // A second source: each owner's manifest read as TOML (its [features] keys, plus an implicit feature for an
        // optional [dependencies] entry no `dep:` names), minus `default` and the [mint.dev-only] keys.
        let features = m["features"].as_table().expect("[features]");
        assert_eq!(
            features.keys().map(String::as_str).collect::<Vec<_>>(),
            vec!["base", "member1", "member2", "member3", "unsealed", "wide"],
            "the canary crate declares exactly its features"
        );
        // no Lib owner declares a `default` feature today, so `base` is empty and no dependency drops its defaults
        assert!(c.base.is_empty(), "{:?}", c.base);
        assert!(
            features["base"].as_array().is_some_and(|a| a.is_empty()),
            "{}",
            c.manifest
        );

        // XO condition 2 on HIGH-1: the member feature sets of the real tree, as `cargo metadata --no-deps` lists the
        // members' normal edges today (read by hand on 5 November 2026: lb {buffers, keys}, object-io {buffers},
        // storage {buffers, keys, object}, the verifier identity {verifier}; agent and kms name none). Dev edges are
        // not product configurations, so identity's `bed-files` (lb's and storage's dev edges) is in none.
        let sets = |o: &str| -> Vec<Vec<String>> {
            let v = member_feature_sets(&ws, &layers, o);
            assert!(
                v.iter().all(|m| m.defaults),
                "{o}: no owner has defaults to drop: {v:?}"
            );
            v.into_iter().map(|m| m.features).collect()
        };
        assert_eq!(
            sets("nv-stx-kernel"),
            vec![
                s(&["buffers"]),
                s(&["buffers", "keys"]),
                s(&["buffers", "keys", "object"])
            ]
        );
        assert_eq!(sets("nv-stx-identity"), vec![s(&["verifier"])]);
        for o in [
            "nv-stx-metadata",
            "nv-stx-cp-019-tikv-metadata",
            "nv-stx-agent",
        ] {
            assert!(sets(o).is_empty(), "{o}: {:?}", sets(o));
        }
        assert_eq!(
            c.members,
            vec![
                s(&["nv-stx-identity/verifier", "nv-stx-kernel/buffers"]),
                s(&["nv-stx-kernel/buffers", "nv-stx-kernel/keys"]),
                s(&[
                    "nv-stx-kernel/buffers",
                    "nv-stx-kernel/keys",
                    "nv-stx-kernel/object"
                ]),
            ]
        );
        for (i, mset) in c.members.iter().enumerate() {
            let got: Vec<&str> = features[&format!("member{}", i + 1)]
                .as_array()
                .expect("member feature")
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(got, mset.iter().map(String::as_str).collect::<Vec<_>>());
            for k in mset {
                assert!(!keys.contains(k), "{k} is sealed and never in a member set");
            }
        }
        assert_eq!(
            c.owners,
            s(&[
                "nv-stx-cp-019-tikv-metadata",
                "nv-stx-identity",
                "nv-stx-kernel",
                "nv-stx-metadata"
            ])
        );
        // DENY on a synthetic Layers: a sealed key leaves every member set (storage's set then equals lb's)
        let mut keys_sealed = layers.clone();
        keys_sealed
            .mint
            .get_mut("dev-only")
            .and_then(|t| t.as_table_mut())
            .expect("[mint.dev-only]")
            .insert(
                "nv-stx-kernel/keys".to_owned(),
                toml::Value::Array(Vec::new()),
            );
        assert_eq!(
            member_feature_sets(&ws, &keys_sealed, "nv-stx-kernel")
                .into_iter()
                .map(|m| m.features)
                .collect::<Vec<_>>(),
            vec![s(&["buffers"]), s(&["buffers", "object"])]
        );
        let wide: Vec<&str> = features["wide"]
            .as_array()
            .expect("wide")
            .iter()
            .filter_map(|v| v.as_str())
            .collect();
        assert_eq!(wide, c.wide.iter().map(String::as_str).collect::<Vec<_>>());
        let mut want_wide = BTreeSet::new();
        for name in deps.keys() {
            let t: toml::Table = toml::from_str(
                &std::fs::read_to_string(ws.pkgs[name].dir.join("Cargo.toml"))
                    .expect("owner manifest (harness)"),
            )
            .expect("owner manifest parses");
            let declared = t
                .get("features")
                .and_then(|f| f.as_table())
                .cloned()
                .unwrap_or_default();
            let named_dep = |d: &str| {
                declared.values().any(|v| {
                    v.as_array()
                        .is_some_and(|a| a.iter().any(|e| e.as_str() == Some(&format!("dep:{d}"))))
                })
            };
            let implicit: Vec<String> = t
                .get("dependencies")
                .and_then(|d| d.as_table())
                .into_iter()
                .flatten()
                .filter(|(_, v)| v.get("optional").and_then(|o| o.as_bool()) == Some(true))
                .map(|(k, _)| k.clone())
                .filter(|k| !named_dep(k))
                .collect();
            for f in declared.keys().cloned().chain(implicit) {
                let k = format!("{name}/{f}");
                if f != "default" && !keys.contains(&k) {
                    want_wide.insert(k);
                }
            }
        }
        assert_eq!(
            c.wide,
            want_wide.into_iter().collect::<Vec<_>>(),
            "wide is every non-sealed feature of the Lib owners"
        );
        // DENY: no sealed key and no `default` in wide (identity's sealed `bed-test-pki` chains to the non-sealed
        // `bed-files`, which is in; the sealed key itself is not)
        for k in &c.wide {
            assert!(!keys.contains(k), "{k} is sealed and never in wide");
            assert!(!k.ends_with("/default"), "{k}");
        }
        for k in [
            "nv-stx-kernel/object",
            "nv-stx-kernel/keys",
            "nv-stx-identity/bed-files",
            "nv-stx-cp-019-tikv-metadata/bed-config-source",
        ] {
            assert!(
                c.wide.iter().any(|w| w == k),
                "{k} is a real non-sealed owner feature: {:?}",
                c.wide
            );
        }
        // DENY on a synthetic Layers: a sealed key among an owner's features leaves wide, and only it
        let extra = "nv-stx-kernel/object";
        let mut more = layers.clone();
        more.mint
            .get_mut("dev-only")
            .and_then(|t| t.as_table_mut())
            .expect("[mint.dev-only]")
            .insert(extra.to_owned(), toml::Value::Array(Vec::new()));
        let c2 = canary_crate(&ws, &more).expect("the canary crate builds");
        assert!(!c2.wide.iter().any(|k| k == extra), "{:?}", c2.wide);
        assert_eq!(c2.wide.len() + 1, c.wide.len());
        assert!(
            !c2.manifest.contains(&format!("\"{extra}\"")),
            "{}",
            c2.manifest
        );
        // the BinPrivate owner's wide list: its non-sealed features, never its sealed one
        let agent_wide = pkg_non_sealed_features(&ws.pkgs[agent.owner()], &keys);
        assert_eq!(agent_wide, s(&["generic"]));
        let sealed_more = sealed_keys(&{
            let mut l = layers.clone();
            l.mint
                .get_mut("dev-only")
                .and_then(|t| t.as_table_mut())
                .expect("[mint.dev-only]")
                .insert(
                    "nv-stx-agent/generic".to_owned(),
                    toml::Value::Array(Vec::new()),
                );
            l
        });
        assert!(pkg_non_sealed_features(&ws.pkgs[agent.owner()], &sealed_more).is_empty());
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
