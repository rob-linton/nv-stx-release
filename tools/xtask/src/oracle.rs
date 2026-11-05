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
/// INV-WS-66). A `cfg(debug_assertions)` gate is evaluated in its own crate, so the canary turns them off in each owner
/// only: the canary crate and `cargo rustc --profile check` both build with the `dev` profile, and the rest of their
/// graphs keep their dev artifacts. A profile-wide switch rebuilt the whole third-party graph a second time (2.08× the
/// cold canary's disk, SEAM-01 0.75 plan §16). That it reaches the owner and the bin is proven by the mutants
/// M-WIDEN-PROF and M-WIDEN-BIN, not by reasoning.
pub(crate) fn debug_assertions_off(pkg: &str) -> String {
    format!(
        "profile.dev.package.{}.debug-assertions=false",
        toml::Value::String(pkg.to_owned())
    )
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
    /// Debug assertions on (the `dev` profile as it is), else off in each owner ([`debug_assertions_off`]).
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

/// SEAM-01 INV-WS-66 (the XO's condition 2 on HIGH-1): an owner's member feature sets, the distinct sets of non-sealed
/// owner features that a root-workspace member's normal or build edge names on it (cargo metadata's dependency
/// features), except the empty set (the defaults, S1/S3) and the wide set (S2/S4). Sorted by size, then by name. A
/// gate that opens only on such a mix (`all(feature = "keys", not(feature = "object"))`) compiles in one of them.
/// Not covered: a set that arises only from a member's own feature forwarding to the owner, a transitive enable, or the
/// union `dist` resolves for one artifact.
pub(crate) fn member_feature_sets(
    ws: &Workspace,
    layers: &Layers,
    owner: &str,
) -> Vec<Vec<String>> {
    use crate::workspace::DepKind;
    let sealed = sealed_keys(layers);
    let plugins = ws.root.join("plugins");
    let wide: BTreeSet<String> = ws
        .pkgs
        .get(owner)
        .map(|p| pkg_non_sealed_features(p, &sealed).into_iter().collect())
        .unwrap_or_default();
    let mut sets: BTreeSet<(usize, Vec<String>)> = BTreeSet::new();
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
            if !set.is_empty() && set != wide {
                sets.insert((set.len(), set.into_iter().collect()));
            }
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

/// The cargo arguments of one `Lib`-rows canary run (the generated crate): its `wide`, `member<k>` and `unsealed`
/// features, and debug assertions off in each of `owners`. `ct_ws_76_seal_canary_arguments_are_pinned` pins them.
pub(crate) fn canary_lib_args(
    manifest: &Path,
    target: &Path,
    run: CanaryRun,
    owners: &[String],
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
            match c.features {
                OwnerFeatures::Default => {}
                OwnerFeatures::Wide => args.extend(["--features".to_owned(), "wide".to_owned()]),
                OwnerFeatures::Member(k) => {
                    args.extend(["--features".to_owned(), member_feature_name(k)])
                }
            }
            if !c.debug_assertions {
                for o in owners {
                    args.extend(["--config".to_owned(), debug_assertions_off(o)]);
                }
            }
        }
        CanaryRun::Unsealed => args.extend(["--features".to_owned(), "unsealed".to_owned()]),
    }
    args
}

/// The cargo arguments of one `BinPrivate` canary run: `cargo rustc --profile check` of the owner's bin with the
/// canary cfg; `wide` is the owner's [`pkg_non_sealed_features`], `members` its [`member_feature_sets`],
/// `sealed_feature` its sealed feature (bare name).
pub(crate) fn canary_bin_args(
    owner: &str,
    bin: &str,
    target: &Path,
    run: CanaryRun,
    sealed_feature: &str,
    wide: &[String],
    members: &[Vec<String>],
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
            let set: &[String] = match c.features {
                OwnerFeatures::Default => &[],
                OwnerFeatures::Wide => wide,
                OwnerFeatures::Member(k) => k
                    .checked_sub(1)
                    .and_then(|i| members.get(i))
                    .map_or(&[], Vec::as_slice),
            };
            if !set.is_empty() {
                args.extend(["--features".to_owned(), set.join(",")]);
            }
            if !c.debug_assertions {
                args.extend(["--config".to_owned(), debug_assertions_off(owner)]);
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
    /// The `unsealed` feature's entries: the sealed keys of the `Lib` rows, sorted.
    pub(crate) unsealed: Vec<String>,
    /// The `wide` feature's entries: `<owner>/<feature>` for every non-sealed feature of every `Lib` owner
    /// ([`pkg_non_sealed_features`]), sorted. Never a `[mint.dev-only]` key, never `default`.
    pub(crate) wide: Vec<String>,
    /// The `member<k>` features' entries, k = 1..: `<owner>/<feature>` of each `Lib` owner's k-th
    /// [`member_feature_sets`] entry, for the owners that have one; sorted.
    pub(crate) members: Vec<Vec<String>>,
    /// The `Lib` owners, sorted: each gets debug assertions off in S3, S4 and the `M<k>` off runs.
    pub(crate) owners: Vec<String>,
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
    for (name, dir) in &deps {
        manifest.push_str(&format!("{} = {{ path = {} }}\n", quote(name), quote(dir)));
    }
    let unsealed: Vec<String> = unsealed.into_iter().collect();
    let wide: Vec<String> = wide.into_iter().collect();
    // SEAM-01 INV-WS-66: member configuration k takes each owner's k-th member feature set
    let mut members: Vec<BTreeSet<String>> = Vec::new();
    for owner in deps.keys() {
        for (i, set) in member_feature_sets(ws, layers, owner)
            .into_iter()
            .enumerate()
        {
            if members.len() <= i {
                members.push(BTreeSet::new());
            }
            members[i].extend(set.into_iter().map(|f| format!("{owner}/{f}")));
        }
    }
    let members: Vec<Vec<String>> = members
        .into_iter()
        .map(|s| s.into_iter().collect())
        .collect();
    let list = |v: &[String]| v.iter().map(|k| quote(k)).collect::<Vec<_>>().join(", ");
    manifest.push_str(&format!(
        "\n[features]\nunsealed = [{}]\nwide = [{}]\n",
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
        unsealed,
        wide,
        members,
        owners: deps.keys().map(|k| (*k).to_owned()).collect(),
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
    println!("seal canary (lib rows): wide = {:?}", c.wide);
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
        let args = canary_lib_args(&manifest, &target, run, &c.owners);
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
        println!(
            "seal canary (in-package {}): wide = {wide:?}, member sets = {members:?}",
            r.owner()
        );
        let run_bin = |run: CanaryRun| -> Result<RunOut> {
            let args =
                canary_bin_args(r.owner(), &site.bin, &target, run, feature, &wide, &members);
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

    /// CT-WS-76 (INV-WS-66, /check-security HIGH-1): the canary's cargo arguments. S2 and S4 enable the wide set (the
    /// crate's `wide` feature; the bin owner's non-sealed features), `M<k>` the k-th member set, S3, S4 and every
    /// `M<k>` off run turn debug assertions off in each owner with `--config
    /// profile.dev.package."<owner>".debug-assertions=false` (never profile-wide), S1 is the bare sealed run; no
    /// sealed run names a sealed feature or `unsealed`; the unsealed run is the only one with it, at debug assertions
    /// on. DENY for the bin: a wide or member list never adds the sealed feature (it is not in the lists the owner's
    /// rules give, see the rows test).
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
        let owners = s(&["nv-stx-identity", "nv-stx-kernel"]);
        let off: Vec<String> = owners.iter().map(|o| debug_assertions_off(o)).collect();
        for c in sealed_configs(2) {
            let a = canary_lib_args(m, t, CanaryRun::Sealed(c), &owners);
            assert_eq!(&a[..base.len()], base.as_slice(), "{}", c.label());
            let want_feature = match c.features {
                OwnerFeatures::Default => None,
                OwnerFeatures::Wide => Some("wide".to_owned()),
                OwnerFeatures::Member(k) => Some(format!("member{k}")),
            };
            assert_eq!(
                a.iter().filter(|x| *x == "--features").count(),
                usize::from(want_feature.is_some()),
                "{a:?}"
            );
            if let Some(f) = &want_feature {
                assert!(feat(&a, f), "{}: {a:?}", c.label());
            }
            if c.debug_assertions {
                assert!(configs(&a).is_empty(), "{}: {a:?}", c.label());
            } else {
                assert_eq!(
                    configs(&a),
                    off,
                    "{}: one per owner, nothing else",
                    c.label()
                );
            }
            assert!(
                !a.iter()
                    .any(|x| x == "unsealed" || x.contains("profile.dev.debug-assertions")),
                "{a:?}"
            );
        }
        let u = canary_lib_args(m, t, CanaryRun::Unsealed, &owners);
        assert_eq!(u[base.len()..], s(&["--features", "unsealed"]));

        let wide = s(&["generic", "x"]);
        let members = vec![s(&["x"])];
        let agent_off = vec![debug_assertions_off("nv-stx-agent")];
        for c in sealed_configs(2) {
            let a = canary_bin_args(
                "nv-stx-agent",
                "nv-stx-agent",
                t,
                CanaryRun::Sealed(c),
                "bed-probe-root",
                &wide,
                &members,
            );
            let want = match c.features {
                OwnerFeatures::Default | OwnerFeatures::Member(2) => None,
                OwnerFeatures::Wide => Some("generic,x"),
                OwnerFeatures::Member(_) => Some("x"),
            };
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
        let a = canary_bin_args(
            "o",
            "o",
            t,
            CanaryRun::Sealed(SEALED_CONFIGS[1]),
            "f",
            &[],
            &[],
        );
        assert!(!a.iter().any(|x| x == "--features"), "{a:?}");
        let u = canary_bin_args("o", "o", t, CanaryRun::Unsealed, "f", &wide, &members);
        assert!(feat(&u, "f") && configs(&u).is_empty(), "{u:?}");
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
            vec!["member1", "member2", "member3", "unsealed", "wide"],
            "the canary crate declares exactly its features"
        );

        // XO condition 2 on HIGH-1: the member feature sets of the real tree, as `cargo metadata --no-deps` lists the
        // members' normal edges today (read by hand on 5 November 2026: lb {buffers, keys}, object-io {buffers},
        // storage {buffers, keys, object}, the verifier identity {verifier}; agent and kms name none). Dev edges are
        // not product configurations, so identity's `bed-files` (lb's and storage's dev edges) is in none.
        let sets = |o: &str| member_feature_sets(&ws, &layers, o);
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
            member_feature_sets(&ws, &keys_sealed, "nv-stx-kernel"),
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
