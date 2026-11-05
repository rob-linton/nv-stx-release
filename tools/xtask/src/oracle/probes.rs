//! The compile oracle's probe runner (SEAM-01 0.75 §3.5 "Call sites: the compile oracle", INV-WS-66, CT-WS-76; XO
//! condition (a)): `cargo xtask compile-oracle --probes [--rev REV] [--keep]`.
//!
//! The probes are committed data, [`PROBES_PATH`]. The runner copies the tree (the files `git ls-files -c -o
//! --exclude-standard` lists, so uncommitted work is probed too; or, with `--rev`, `git archive REV`) into the target
//! directory, applies every probe, and records per probe:
//! 1. the unified test build (`cargo check --tests` over the hosts and one grantee of each seal): it must compile, or
//!    the probe is no bypass at all. A failed build is NO DATA (/check-your-plan MED-4);
//! 2. what the copy's own `cargo xtask check-layers` reports (with `--rev`, the base's scan);
//! 3. both oracle runs, with [`super::oracle_args`] itself (never a copy of the arguments): each must refuse each probe
//!    with an error in the probe's own file or companion lines, with a code from its `expect`, and nothing else may
//!    fail. A crate whose dependency holds another probe is not compiled in that run, so such probes are re-run in a
//!    later round without the others.
//!
//! Verdict: pass (every probe compiles unified and both runs refuse it); product failure (a run compiled a probe, or a
//! sealed feature leaked into an owner: the oracle let a sealed call through); harness failure, NO DATA, exit 4 (the
//! unified build failed, a probe file or anchor is missing, an error outside the probes, a probe failing with a code
//! outside `expect`, a probe never reached, or `check-layers` not running).

use super::{
    Diag, MESSAGE_FORMAT, Messages, OracleRun, cargo, file_names, is_closing_line,
    non_sealed_features, oracle_args, run_json, sealed_feature_leaks, sealed_owners, target_dir,
};
use crate::layers::Layers;
use crate::seam_stamp::CannotVerify;
use crate::util::sha256_hex;
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};

/// The committed probe set, relative to the repository root.
pub(crate) const PROBES_PATH: &str = "tools/xtask/fixtures/compile-oracle/probes.toml";
/// Its `schema`.
pub(crate) const SCHEMA: &str = "nv-stx.compile-oracle.probes.v1";
/// The runner's directory under the target directory: the copy (`tree/`), the copy's own xtask build
/// (`xtask-target/`) and `result.json`.
pub(crate) const WORK_DIR: &str = "xtask/oracle-probes";
/// The most rounds a run may take (each round re-runs only the probes no run reached).
const MAX_ROUNDS: usize = 6;

/// `probes.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeSet {
    /// [`SCHEMA`].
    pub(crate) schema: String,
    /// Edits outside a probe's own file, applied once however many probes name them.
    #[serde(default)]
    pub(crate) companion: Vec<Companion>,
    /// The probes.
    pub(crate) probe: Vec<Probe>,
    /// Shapes this tree cannot reproduce, with the reason.
    #[serde(default)]
    pub(crate) not_reproducible: Vec<NotReproducible>,
}

/// An edit outside a probe's file: text appended to `file`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Companion {
    /// Its id, named by probes.
    pub(crate) id: String,
    /// The file, relative to the repository root.
    pub(crate) file: String,
    /// Why it exists.
    pub(crate) why: String,
    /// The appended text.
    pub(crate) append: String,
}

/// One probe.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Probe {
    /// `P1`, `R-SELF`, ...
    pub(crate) id: String,
    /// Where the shape comes from.
    pub(crate) origin: String,
    /// The host package.
    pub(crate) package: String,
    /// The crate root the `mod` line is appended to, relative to the repository root.
    pub(crate) root: String,
    /// Companion ids.
    #[serde(default)]
    pub(crate) companions: Vec<String>,
    /// The error codes an oracle refusal may carry.
    pub(crate) expect: Vec<String>,
    /// The module's text.
    pub(crate) body: String,
}

/// A shape recorded as not reproducible in this tree.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct NotReproducible {
    /// Its id.
    pub(crate) id: String,
    /// Where the shape comes from.
    pub(crate) origin: String,
    /// Why this tree cannot reproduce it.
    pub(crate) reason: String,
}

impl Probe {
    /// The module name: `oracle_probe_<id>`, lower case, `-` as `_`.
    pub(crate) fn module(&self) -> String {
        format!("oracle_probe_{}", self.id.to_lowercase().replace('-', "_"))
    }
    /// The probe's file, relative to the repository root: beside its crate root.
    pub(crate) fn file(&self) -> String {
        let dir = Path::new(&self.root)
            .parent()
            .map(|d| d.to_string_lossy().into_owned())
            .unwrap_or_default();
        if dir.is_empty() {
            format!("{}.rs", self.module())
        } else {
            format!("{dir}/{}.rs", self.module())
        }
    }
}

/// A repository-relative path with no `..`, no root and no empty segment.
fn plain_relative(p: &str) -> bool {
    !p.is_empty()
        && Path::new(p)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
}

impl ProbeSet {
    /// Parses and checks the set: the schema, unique ids (probes and recorded shapes together), named companions that
    /// exist, plain relative `.rs` paths, `E`+4-digit codes, a body per probe.
    pub(crate) fn parse(text: &str) -> Result<Self> {
        let s: ProbeSet = toml::from_str(text).context("probes.toml does not parse")?;
        if s.schema != SCHEMA {
            bail!("probes.toml: schema {:?}, expected {SCHEMA:?}", s.schema);
        }
        let mut ids = BTreeSet::new();
        for id in s
            .probe
            .iter()
            .map(|p| &p.id)
            .chain(s.not_reproducible.iter().map(|n| &n.id))
        {
            if id.is_empty()
                || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
                || !ids.insert(id.clone())
            {
                bail!("probes.toml: id {id:?} is empty, not [A-Za-z0-9-] or repeated");
            }
        }
        let mut comps = BTreeSet::new();
        for c in &s.companion {
            if !comps.insert(c.id.clone()) || !plain_relative(&c.file) || c.append.trim().is_empty()
            {
                bail!(
                    "probes.toml: companion {:?} is repeated, has no plain relative file or appends nothing",
                    c.id
                );
            }
        }
        let mut files = BTreeSet::new();
        for p in &s.probe {
            if !plain_relative(&p.root) || !p.root.ends_with(".rs") {
                bail!(
                    "probes.toml: {}: root {:?} is not a relative .rs path",
                    p.id,
                    p.root
                );
            }
            if p.body.trim().is_empty() || p.package.is_empty() {
                bail!("probes.toml: {}: no body or no package", p.id);
            }
            if p.expect.is_empty()
                || !p.expect.iter().all(|c| {
                    c.len() == 5 && c.starts_with('E') && c[1..].chars().all(|d| d.is_ascii_digit())
                })
            {
                bail!(
                    "probes.toml: {}: expect {:?} is not a list of E-codes",
                    p.id,
                    p.expect
                );
            }
            if let Some(c) = p.companions.iter().find(|c| !comps.contains(*c)) {
                bail!("probes.toml: {}: no companion {c:?}", p.id);
            }
            if !files.insert(p.file()) {
                bail!(
                    "probes.toml: {}: its file {} is another probe's",
                    p.id,
                    p.file()
                );
            }
        }
        Ok(s)
    }

    /// Reads [`PROBES_PATH`] under `root`.
    pub(crate) fn load(root: &Path) -> Result<Self> {
        let path = root.join(PROBES_PATH);
        let text = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        Self::parse(&text)
    }

    fn companion(&self, id: &str) -> Option<&Companion> {
        self.companion.iter().find(|c| c.id == id)
    }
}

/// The unified test build's packages: every probe host, plus the first grantee of each `[mint.dev-only]` key that has
/// one, so each seal's feature unifies into the build as in `ci`'s test steps. Sorted.
pub(crate) fn unified_packages(set: &ProbeSet, layers: &Layers) -> Vec<String> {
    let mut v: BTreeSet<String> = set.probe.iter().map(|p| p.package.clone()).collect();
    for grantees in layers.dev_only_grants().into_values() {
        if let Some(g) = grantees.into_iter().next() {
            v.insert(g);
        }
    }
    v.into_iter().collect()
}

/// The unified test build's `--features`: a `[mint.dev-only]` key with no grantee whose owner hosts a probe (today
/// `nv-stx-agent/bed-probe-root`). Nothing else can turn it on, and the owner's own tests run with it (`cargo test -p
/// nv-stx-agent --features bed-probe-root`; `ci`'s feature-package step, `--all-features`): without it the owner's
/// non-test bin, which its integration tests build, has no constructor. Sorted.
pub(crate) fn unified_features(set: &ProbeSet, layers: &Layers) -> Vec<String> {
    let hosts: BTreeSet<&str> = set.probe.iter().map(|p| p.package.as_str()).collect();
    layers
        .dev_only_grants()
        .into_iter()
        .filter(|(k, g)| g.is_empty() && k.split_once('/').is_some_and(|(o, _)| hosts.contains(o)))
        .map(|(k, _)| k)
        .collect()
}

/// The arguments of the unified test build.
pub(crate) fn unified_args(set: &ProbeSet, layers: &Layers) -> Vec<String> {
    let mut v: Vec<String> = [
        "check",
        "--locked",
        "--keep-going",
        "--tests",
        MESSAGE_FORMAT,
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for p in unified_packages(set, layers) {
        v.push("-p".to_owned());
        v.push(p);
    }
    let f = unified_features(set, layers);
    if !f.is_empty() {
        v.push("--features".to_owned());
        v.push(f.join(","));
    }
    v
}

/// Where a probe's errors may land: the names rustc may give a file, and the 1-based line range in it (the whole
/// file for the probe's own file; the appended lines for a companion).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Span {
    /// The file's names (relative to the copy's root, and absolute).
    pub(crate) names: Vec<String>,
    /// First line.
    pub(crate) first: u64,
    /// Last line.
    pub(crate) last: u64,
}

impl Span {
    fn holds(&self, d: &Diag) -> bool {
        d.file.as_ref().is_some_and(|f| self.names.contains(f))
            && d.line
                .is_some_and(|l| (self.first..=self.last).contains(&l))
    }
}

/// One applied probe, as a run judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Applied {
    /// The probe's id.
    pub(crate) id: String,
    /// Its spans.
    pub(crate) spans: Vec<Span>,
    /// Its `expect`.
    pub(crate) expect: Vec<String>,
    /// Its host target's crate root, absolute (cargo's `target.src_path`).
    pub(crate) host_root: PathBuf,
}

/// What one oracle run did to one probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Seen {
    /// Refused: errors in its spans, each with an `expect` code.
    Refused(Vec<String>),
    /// Compiled: its host target built, with no error in its spans. The oracle let it through.
    Compiled,
    /// Not reached: its host target did not build (a dependency failed) and nothing in its spans failed.
    Unreached,
    /// An error in its spans with a code outside `expect` (or none): the probe is no seal test (NO DATA).
    Malformed(Vec<String>),
}

impl Seen {
    fn label(&self) -> String {
        match self {
            Seen::Refused(e) => format!("refused {}", e.join(" ")),
            Seen::Compiled => "COMPILED".to_owned(),
            Seen::Unreached => "unreached".to_owned(),
            Seen::Malformed(e) => format!("MALFORMED {}", e.join(" ")),
        }
    }
    fn json(&self) -> Value {
        match self {
            Seen::Refused(e) => json!({"outcome": "refused", "errors": e}),
            Seen::Compiled => json!({"outcome": "compiled"}),
            Seen::Unreached => json!({"outcome": "unreached"}),
            Seen::Malformed(e) => json!({"outcome": "malformed", "errors": e}),
        }
    }
}

/// One oracle run's judgement of the applied probes.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct RunJudgement {
    /// Per probe id.
    pub(crate) seen: BTreeMap<String, Seen>,
    /// Errors in no probe's spans (rustc's closing lines excepted): NO DATA.
    pub(crate) stray: Vec<String>,
}

/// `code@line` of one error.
fn tag(d: &Diag) -> String {
    format!(
        "{}@{}",
        d.code.as_deref().unwrap_or("-"),
        d.line.map_or_else(|| "?".to_owned(), |l| l.to_string())
    )
}

/// Judges one oracle run (pure): each applied probe is refused, compiled, unreached or malformed; every other error
/// is stray.
pub(crate) fn judge_run(applied: &[Applied], m: &Messages) -> RunJudgement {
    let errors: Vec<&Diag> = m
        .errors()
        .into_iter()
        .filter(|d| !is_closing_line(d))
        .collect();
    let mut j = RunJudgement::default();
    let mut claimed = vec![false; errors.len()];
    for a in applied {
        let mine: Vec<(usize, &&Diag)> = errors
            .iter()
            .enumerate()
            .filter(|(_, d)| a.spans.iter().any(|s| s.holds(d)))
            .collect();
        for (i, _) in &mine {
            claimed[*i] = true;
        }
        let bad: Vec<String> = mine
            .iter()
            .filter(|(_, d)| !d.code.as_ref().is_some_and(|c| a.expect.contains(c)))
            .map(|(_, d)| d.short())
            .collect();
        let seen = if !bad.is_empty() {
            Seen::Malformed(bad)
        } else if !mine.is_empty() {
            Seen::Refused(mine.iter().map(|(_, d)| tag(d)).collect())
        } else if m
            .artifacts
            .iter()
            .any(|x| x.src_path.as_deref() == Some(a.host_root.as_path()))
        {
            Seen::Compiled
        } else {
            Seen::Unreached
        };
        j.seen.insert(a.id.clone(), seen);
    }
    j.stray = errors
        .iter()
        .zip(&claimed)
        .filter(|(_, c)| !**c)
        .map(|(d, _)| d.short())
        .collect();
    j
}

/// The original text of every file the probes edit (roots and companion files), read from the copy before any edit.
type Originals = BTreeMap<String, String>;

/// Applies the probes `ids` to the copy at `tree` (canonical): every edited file back to its original, every probe
/// file removed, then the round's files written, the `mod` lines appended to each root and each named companion
/// appended once. Returns each applied probe's spans.
pub(crate) fn apply(
    tree: &Path,
    set: &ProbeSet,
    ids: &BTreeSet<String>,
    originals: &Originals,
) -> Result<Vec<Applied>> {
    for (rel, text) in originals {
        std::fs::write(tree.join(rel), text).with_context(|| format!("restoring {rel}"))?;
    }
    for p in &set.probe {
        let f = tree.join(p.file());
        if f.exists() {
            std::fs::remove_file(&f).with_context(|| format!("removing {}", p.file()))?;
        }
    }
    let round: Vec<&Probe> = set.probe.iter().filter(|p| ids.contains(&p.id)).collect();
    let mut texts: BTreeMap<String, String> = BTreeMap::new();
    let text_of = |texts: &mut BTreeMap<String, String>, rel: &str| -> Result<String> {
        match texts.get(rel) {
            Some(t) => Ok(t.clone()),
            None => originals
                .get(rel)
                .cloned()
                .with_context(|| format!("NO DATA: {rel} was not read before the probes")),
        }
    };
    let mut out = Vec::new();
    for p in &round {
        let file = tree.join(p.file());
        std::fs::write(
            &file,
            format!(
                "// oracle probe {} (SEAM-01 0.75 §5.4, generated by `cargo xtask compile-oracle --probes`)\n{}",
                p.id, p.body
            ),
        )
        .with_context(|| format!("writing {}", p.file()))?;
        let mut t = text_of(&mut texts, &p.root)?;
        if !t.ends_with('\n') {
            t.push('\n');
        }
        t.push_str(&format!("mod {};\n", p.module()));
        texts.insert(p.root.clone(), t);
        out.push(Applied {
            id: p.id.clone(),
            spans: vec![Span {
                names: file_names(tree, &file),
                first: 1,
                last: u64::MAX,
            }],
            expect: p.expect.clone(),
            host_root: tree.join(&p.root),
        });
    }
    // companions after the mod lines, so their appended lines are the file's last
    let mut done = BTreeSet::new();
    for p in &round {
        for cid in &p.companions {
            if !done.insert(cid.clone()) {
                continue;
            }
            let c = set
                .companion(cid)
                .with_context(|| format!("probes.toml: no companion {cid:?}"))?;
            let mut t = text_of(&mut texts, &c.file)?;
            if !t.ends_with('\n') {
                t.push('\n');
            }
            let first = t.lines().count() as u64 + 1;
            t.push_str(&c.append);
            let last = t.lines().count() as u64;
            texts.insert(c.file.clone(), t);
            let span = Span {
                names: file_names(tree, &tree.join(&c.file)),
                first,
                last,
            };
            for a in out.iter_mut() {
                if round
                    .iter()
                    .any(|q| q.id == a.id && q.companions.contains(cid))
                {
                    a.spans.push(span.clone());
                }
            }
        }
    }
    for (rel, t) in &texts {
        std::fs::write(tree.join(rel), t).with_context(|| format!("writing {rel}"))?;
    }
    Ok(out)
}

/// The runner's options.
#[derive(Debug, Clone, Default)]
pub(crate) struct Opts {
    /// Copy this revision (`git archive`) instead of the working tree.
    pub(crate) rev: Option<String>,
    /// Keep the copy afterwards.
    pub(crate) keep: bool,
    /// `-j`.
    pub(crate) jobs: Option<String>,
    /// The target directory (default [`target_dir`]).
    pub(crate) target: Option<PathBuf>,
}

/// Copies the tree into `dst` (created empty): `git archive REV`, or the files [`crate::identifiers::listing`] lists
/// (git's listing, or the off-card runner's manifest). Returns a description of the source.
fn copy_tree(root: &Path, rev: Option<&str>, dst: &Path) -> Result<String> {
    if dst.exists() {
        std::fs::remove_dir_all(dst).with_context(|| format!("clearing {}", dst.display()))?;
    }
    std::fs::create_dir_all(dst)?;
    let head = |r: &str| -> Option<String> {
        Command::new("git")
            .current_dir(root)
            .args([
                "rev-parse",
                "--verify",
                "--quiet",
                &format!("{r}^{{commit}}"),
            ])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
    };
    if let Some(r) = rev {
        let sha =
            head(r).with_context(|| format!("NO DATA: revision {r:?} is not a commit here"))?;
        let mut git = Command::new("git")
            .current_dir(root)
            .args(["archive", "--format=tar", &sha])
            .stdout(Stdio::piped())
            .spawn()
            .context("spawning git archive")?;
        let out = git.stdout.take().context("git archive's stdout")?;
        let tar = Command::new("tar")
            .arg("-x")
            .arg("-C")
            .arg(dst)
            .stdin(Stdio::from(out))
            .status()
            .context("running tar")?;
        let g = git.wait().context("waiting for git archive")?;
        if !g.success() || !tar.success() {
            bail!("NO DATA: git archive {sha} | tar -x failed ({g}, {tar})");
        }
        return Ok(format!("revision {sha} (git archive)"));
    }
    let (list, source) = crate::identifiers::listing(root)?;
    let mut n = 0usize;
    for p in list.split('\0').filter(|p| !p.is_empty()) {
        let from = root.join(p);
        let to = dst.join(p);
        let meta = match std::fs::symlink_metadata(&from) {
            Ok(m) => m,
            // deleted in the work tree but still in the index
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading {p}")),
        };
        if let Some(parent) = to.parent() {
            std::fs::create_dir_all(parent)?;
        }
        if meta.file_type().is_symlink() {
            std::os::unix::fs::symlink(std::fs::read_link(&from)?, &to)?;
        } else if meta.is_file() {
            std::fs::copy(&from, &to).with_context(|| format!("copying {p}"))?;
        } else {
            continue;
        }
        n += 1;
    }
    let at = head("HEAD").unwrap_or_else(|| "(no git HEAD)".to_owned());
    Ok(format!(
        "the working tree at {at}, uncommitted files included ({n} files from {source})"
    ))
}

/// The copy's own `check-layers`, run as `cargo xtask check-layers` in it (so `--rev` gives that revision's scan),
/// with its own target directory (`xtask-target/`) so it never replaces this xtask's binary. `Ok(Some((passed, the
/// error and warning lines)))`, or `Ok(None)` when it did not run to a verdict (NO DATA).
#[allow(clippy::print_stdout)] // CLI report
fn check_layers(tree: &Path, xtask_target: &Path) -> Result<Option<(bool, Vec<String>)>> {
    let mut c = Command::new("cargo");
    c.current_dir(tree)
        .env("CARGO_TARGET_DIR", xtask_target)
        .env("NV_STX_ROOT", tree)
        .args(["xtask", "check-layers"]);
    let out = c
        .output()
        .context("running the copy's cargo xtask check-layers")?;
    let stdout = String::from_utf8_lossy(&out.stdout).into_owned();
    let lines: Vec<String> = stdout
        .lines()
        .filter(|l| l.starts_with("  error: ") || l.starts_with("  warning: "))
        .map(str::to_owned)
        .collect();
    let verdict = stdout.lines().any(|l| l.starts_with("check-layers: "));
    match out.status.code() {
        Some(0) | Some(1) if verdict => Ok(Some((out.status.success(), lines))),
        _ => {
            println!(
                "oracle probes: the copy's check-layers did not run to a verdict ({}); stderr tail:",
                out.status
            );
            let err = String::from_utf8_lossy(&out.stderr);
            for l in err
                .lines()
                .rev()
                .take(15)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
            {
                println!("    {l}");
            }
            Ok(None)
        }
    }
}

/// The package containing `rel` (the longest package directory that is a prefix), and `rel` relative to it.
fn package_of<'a>(ws: &'a Workspace, tree: &Path, rel: &str) -> Option<(&'a str, String)> {
    let abs = tree.join(rel);
    ws.pkgs
        .values()
        .filter(|p| abs.starts_with(&p.dir))
        .max_by_key(|p| p.dir.components().count())
        .and_then(|p| {
            abs.strip_prefix(&p.dir)
                .ok()
                .map(|r| (p.name.as_str(), r.to_string_lossy().into_owned()))
        })
}

/// The runner's overall verdict.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Every probe compiles unified and both runs refuse it.
    Pass,
    /// The oracle let a probe through, or a sealed feature leaked.
    ProductFailure,
    /// NO DATA.
    HarnessFailure,
}

/// `cargo xtask compile-oracle --probes` (SEAM-01 0.75 §5.4).
#[allow(clippy::print_stdout)] // CLI report
pub(crate) fn run(root: &Path, o: &Opts) -> Result<bool> {
    let set = ProbeSet::load(root)?;
    let target = o.target.clone().unwrap_or_else(|| target_dir(root));
    let work = target.join(WORK_DIR);
    let tree_dir = work.join("tree");
    println!(
        "oracle probes: {} probe(s) and {} recorded as not reproducible, from {PROBES_PATH}",
        set.probe.len(),
        set.not_reproducible.len()
    );
    if target.starts_with(root) {
        println!(
            "oracle probes: note: the copy is under the tree ({}), so cargo also reads the tree's .cargo/config.toml and the third-party graph may rebuild (plan §17 MED-7); remote-cargo's target is outside it",
            target.display()
        );
    }
    let source = copy_tree(root, o.rev.as_deref(), &tree_dir)?;
    let tree = std::fs::canonicalize(&tree_dir)?;
    println!("oracle probes: copied {source} to {}", tree.display());

    let mut harness: Vec<String> = Vec::new();
    let mut product: Vec<String> = Vec::new();

    // the files the probes edit, read once (a missing root, companion file or a taken probe file is NO DATA)
    let mut originals = Originals::new();
    for rel in set
        .probe
        .iter()
        .map(|p| p.root.as_str())
        .chain(set.companion.iter().map(|c| c.file.as_str()))
    {
        if originals.contains_key(rel) {
            continue;
        }
        match std::fs::read_to_string(tree.join(rel)) {
            Ok(t) => {
                originals.insert(rel.to_owned(), t);
            }
            Err(e) => harness.push(format!("missing probe anchor {rel}: {e}")),
        }
    }
    for p in &set.probe {
        if tree.join(p.file()).exists() {
            harness.push(format!(
                "{}: its file {} exists in the tree",
                p.id,
                p.file()
            ));
        }
    }
    let ws = Workspace::load(&tree)?;
    let layers = Layers::load(&tree)?;
    for p in &set.probe {
        match package_of(&ws, &tree, &p.root) {
            Some((pkg, _)) if pkg == p.package => {}
            other => harness.push(format!(
                "{}: root {} is in {:?}, not {}",
                p.id,
                p.root,
                other.map(|(n, _)| n),
                p.package
            )),
        }
    }
    if !harness.is_empty() {
        return finish(
            root, &set, &work, &tree, o, &source, harness, product, None, None, None,
        );
    }
    let all: BTreeSet<String> = set.probe.iter().map(|p| p.id.clone()).collect();
    let applied = apply(&tree, &set, &all, &originals)?;

    // 1. the unified test build: every probe compiles
    let args = unified_args(&set, &layers);
    println!(
        "oracle probes: unified test build: cargo {}",
        args.join(" ")
    );
    let mut c = cargo(&tree, &args, &o.jobs);
    c.env("CARGO_TARGET_DIR", &target);
    let (ok, m) = run_json(&mut c, false)?;
    let unified = judge_run(&applied, &m);
    for e in m.errors().iter().filter(|d| !is_closing_line(d)).take(30) {
        println!("    unified error: {}", e.short());
    }
    let mut unified_rows: BTreeMap<String, Value> = BTreeMap::new();
    for a in &applied {
        let compiled = matches!(unified.seen.get(&a.id), Some(Seen::Compiled));
        if !compiled {
            harness.push(format!(
                "{}: does not compile in the unified test build ({}), so it bypasses nothing",
                a.id,
                unified
                    .seen
                    .get(&a.id)
                    .map_or_else(String::new, Seen::label)
            ));
        }
        unified_rows.insert(
            a.id.clone(),
            json!({"compiles": compiled, "seen": unified.seen.get(&a.id).map(Seen::json)}),
        );
    }
    if !ok || !unified.stray.is_empty() {
        harness.push(format!(
            "the unified test build failed (cargo ok: {ok}; errors outside the probes: {:?})",
            unified.stray
        ));
    }

    // 2. the copy's own check-layers, every probe applied
    let layers_out = check_layers(&tree, &work.join("xtask-target"))?;
    let mut layers_rows: BTreeMap<String, Value> = BTreeMap::new();
    let mut unattributed: Vec<String> = Vec::new();
    match &layers_out {
        None => harness.push("check-layers did not run to a verdict".to_owned()),
        Some((_, lines)) => {
            let mut used = vec![false; lines.len()];
            for p in &set.probe {
                let mut keys = vec![p.module() + ".rs"];
                for cid in &p.companions {
                    if let Some((pkg, rel)) = set
                        .companion(cid)
                        .and_then(|c| package_of(&ws, &tree, &c.file))
                    {
                        keys.push(format!("{pkg}: {rel}"));
                    }
                }
                let hits: Vec<&String> = lines
                    .iter()
                    .enumerate()
                    .filter(|(i, l)| {
                        let hit = keys.iter().any(|k| l.contains(k.as_str()));
                        if hit {
                            used[*i] = true;
                        }
                        hit
                    })
                    .map(|(_, l)| l)
                    .collect();
                layers_rows.insert(
                    p.id.clone(),
                    json!({"findings": hits.len(), "first": hits.first().map(|l| l.trim())}),
                );
            }
            unattributed = lines
                .iter()
                .zip(&used)
                .filter(|(_, u)| !**u)
                .map(|(l, _)| l.trim().to_owned())
                .collect();
        }
    }

    // 3. the oracle, both runs, in rounds until every probe is reached
    let features = non_sealed_features(&ws, &layers);
    let owners = sealed_owners(&ws, &layers)?;
    let mut seen: BTreeMap<String, [Option<Seen>; 2]> = BTreeMap::new();
    let mut rounds: Vec<Value> = Vec::new();
    let mut pending = all.clone();
    for round in 1..=MAX_ROUNDS {
        let applied = apply(&tree, &set, &pending, &originals)?;
        let mut round_json = json!({"round": round, "probes": pending.iter().collect::<Vec<_>>()});
        for (k, run) in [OracleRun::Default, OracleRun::NonSealed]
            .into_iter()
            .enumerate()
        {
            let args = oracle_args(run, &features);
            println!(
                "oracle probes: round {round}, oracle {}: {} probe(s)",
                run.label(),
                pending.len()
            );
            let mut c = cargo(&tree, &args, &o.jobs);
            c.env("CARGO_TARGET_DIR", &target);
            let (_, m) = run_json(&mut c, false)?;
            let j = judge_run(&applied, &m);
            for (id, s) in &j.seen {
                seen.entry(id.clone()).or_insert([None, None])[k] = Some(s.clone());
            }
            for s in &j.stray {
                harness.push(format!(
                    "round {round}, oracle {}: an error outside the probes: {s}",
                    run.label()
                ));
            }
            for l in sealed_feature_leaks(&m.artifacts, &owners) {
                product.push(format!("round {round}, oracle {}: {l}", run.label()));
            }
            round_json[run.label()] = json!({
                "seen": j.seen.iter().map(|(i, s)| (i.clone(), s.json())).collect::<BTreeMap<_, _>>(),
                "stray": j.stray,
            });
        }
        rounds.push(round_json);
        let next: BTreeSet<String> = pending
            .iter()
            .filter(|id| {
                seen.get(*id)
                    .is_some_and(|r| r.iter().any(|s| matches!(s, Some(Seen::Unreached))))
            })
            .cloned()
            .collect();
        if next.is_empty() || next == pending {
            break;
        }
        pending = next;
    }
    for (id, r) in &seen {
        for (k, s) in r.iter().enumerate() {
            let run = if k == 0 { "(i)" } else { "(ii)" };
            match s {
                Some(Seen::Refused(_)) => {}
                Some(Seen::Compiled) => product.push(format!(
                    "{id}: oracle run {run} compiled it: a sealed call reached a product target"
                )),
                Some(Seen::Unreached) | None => {
                    harness.push(format!("{id}: oracle run {run} never reached its host"))
                }
                Some(Seen::Malformed(e)) => harness.push(format!(
                    "{id}: oracle run {run} failed it with a code outside expect: {e:?}"
                )),
            }
        }
    }
    let table = Some((unified_rows, layers_rows, seen));
    let layers_summary = layers_out.map(|(passed, lines)| (passed, lines.len(), unattributed));
    finish(
        root,
        &set,
        &work,
        &tree,
        o,
        &source,
        harness,
        product,
        table,
        layers_summary,
        Some(rounds),
    )
}

/// The per-probe columns: unified build, check-layers, and both oracle runs.
type Table = (
    BTreeMap<String, Value>,
    BTreeMap<String, Value>,
    BTreeMap<String, [Option<Seen>; 2]>,
);

/// Prints the table and the verdict, writes `result.json`, removes the copy unless `--keep`. A harness failure is an
/// error ([`CannotVerify`], exit 4); a product failure is `Ok(false)`.
#[allow(clippy::print_stdout, clippy::too_many_arguments)] // CLI report
fn finish(
    root: &Path,
    set: &ProbeSet,
    work: &Path,
    tree: &Path,
    o: &Opts,
    source: &str,
    harness: Vec<String>,
    product: Vec<String>,
    table: Option<Table>,
    layers: Option<(bool, usize, Vec<String>)>,
    rounds: Option<Vec<Value>>,
) -> Result<bool> {
    let verdict = if !harness.is_empty() {
        Verdict::HarnessFailure
    } else if !product.is_empty() {
        Verdict::ProductFailure
    } else {
        Verdict::Pass
    };
    let mut probes = Vec::new();
    println!("oracle probes: probe | host | unified | check-layers | oracle (i) | oracle (ii)");
    for p in &set.probe {
        let (u, l, s) = match &table {
            Some((u, l, s)) => (u.get(&p.id), l.get(&p.id), s.get(&p.id)),
            None => (None, None, None),
        };
        let run = |k: usize| s.and_then(|r| r[k].as_ref());
        println!(
            "  {} | {} | {} | {} | {} | {}",
            p.id,
            p.package,
            u.map_or("-".to_owned(), |v| if v["compiles"] == json!(true) {
                "compiles".to_owned()
            } else {
                "DOES NOT COMPILE".to_owned()
            }),
            l.map_or("-".to_owned(), |v| format!("{} finding(s)", v["findings"])),
            run(0).map_or("-".to_owned(), Seen::label),
            run(1).map_or("-".to_owned(), Seen::label),
        );
        probes.push(json!({
            "id": p.id,
            "origin": p.origin,
            "package": p.package,
            "file": p.file(),
            "companions": p.companions,
            "unified": u,
            "check_layers": l,
            "oracle": {
                "default": run(0).map(Seen::json),
                "non_sealed": run(1).map(Seen::json),
            },
        }));
    }
    for p in &harness {
        println!("  error: INV-WS-66 oracle probes: HARNESS FAILURE (no data): {p}");
    }
    for p in &product {
        println!("  error: INV-WS-66 oracle probes: PRODUCT FAILURE: {p}");
    }
    let result = json!({
        "schema": "nv-stx.compile-oracle.probe-result.v1",
        "source": source,
        "probes_sha256": std::fs::read(root.join(PROBES_PATH)).map(|b| sha256_hex(&b)).ok(),
        "verdict": match verdict {
            Verdict::Pass => "pass",
            Verdict::ProductFailure => "product-failure",
            Verdict::HarnessFailure => "harness-failure",
        },
        "harness": harness,
        "product": product,
        "check_layers": layers.as_ref().map(|(passed, n, un)| json!({"passed": passed, "lines": n, "unattributed": un})),
        "probes": probes,
        "companions": set.companion.iter().map(|c| json!({"id": c.id, "file": c.file, "why": c.why})).collect::<Vec<_>>(),
        "not_reproducible": set.not_reproducible.iter().map(|n| json!({"id": n.id, "origin": n.origin, "reason": n.reason})).collect::<Vec<_>>(),
        "rounds": rounds,
    });
    let text = serde_json::to_string_pretty(&result)?;
    std::fs::create_dir_all(work)?;
    std::fs::write(work.join("result.json"), &text)?;
    println!(
        "oracle probes: result.json (sha256 {}) at {}:\n{text}",
        sha256_hex(text.as_bytes()),
        work.join("result.json").display()
    );
    if o.keep {
        println!("oracle probes: kept the copy at {}", tree.display());
    } else if let Err(e) = std::fs::remove_dir_all(tree) {
        println!("oracle probes: note: could not remove the copy: {e}");
    }
    match verdict {
        Verdict::Pass => {
            println!(
                "oracle probes: pass, {} probe(s) compile in the unified test build and both oracle runs refuse each",
                set.probe.len()
            );
            Ok(true)
        }
        Verdict::ProductFailure => {
            println!("oracle probes: PRODUCT FAILURE");
            Ok(false)
        }
        Verdict::HarnessFailure => Err(anyhow::Error::new(CannotVerify(
            "the probe runner's harness failed; see the HARNESS FAILURE lines".to_owned(),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::Artifact;

    /// Every id of plan §5.4's table (G1 only as recorded: CP-019 names no `futures`, plan §16).
    const IDS: &[&str] = &[
        "P1", "P2", "P3", "P4", "P4b", "P5", "P6", "P7", "P8", "N3b", "N5b", "N5c", "M1a", "M1b",
        "M1c", "R-SELF", "R-UNROOT", "R-META", "R-REP", "R-GENP", "R-AGENT", "R-ASSOC", "R-PAREN",
        "R-WS", "R-PASTE", "R-ALIAS", "R-GP1", "R-GP2", "R-GP3", "R-PEER-S", "R-PEER-O",
    ];

    /// CT-WS-76 (INV-WS-66, XO condition (a)): the committed probe set is complete and sound on the real tree. It holds
    /// exactly plan §5.4's ids, G1 recorded with a reason; each probe's root exists in its package (cargo metadata,
    /// a second source), its file does not, its companions' files exist; each seal is probed at least once in product
    /// code; the unified build covers the hosts and one grantee per seal, and turns on the agent's grantee-less key.
    #[test]
    fn ct_ws_76_probe_set_is_complete() {
        let root = crate::root();
        let set = ProbeSet::load(&root).expect("probes.toml parses (harness)");
        let got: BTreeSet<&str> = set.probe.iter().map(|p| p.id.as_str()).collect();
        let want: BTreeSet<&str> = IDS.iter().copied().collect();
        assert_eq!(
            got, want,
            "the probe set is pinned; a dropped probe is a finding"
        );
        let recorded: Vec<&str> = set.not_reproducible.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(recorded, vec!["G1"]);
        assert!(
            set.not_reproducible
                .iter()
                .all(|n| !n.reason.trim().is_empty())
        );
        let ws = Workspace::load(&root).expect("workspace metadata loads (harness)");
        let layers = Layers::load(&root).expect("layers.toml loads (harness)");
        for p in &set.probe {
            assert!(root.join(&p.root).is_file(), "{}: root {}", p.id, p.root);
            assert!(
                !root.join(p.file()).exists(),
                "{}: {} is taken",
                p.id,
                p.file()
            );
            assert_eq!(
                package_of(&ws, &root, &p.root).map(|(n, _)| n),
                Some(p.package.as_str()),
                "{}",
                p.id
            );
            assert!(!p.origin.trim().is_empty(), "{}", p.id);
        }
        for c in &set.companion {
            assert!(root.join(&c.file).is_file(), "{}", c.id);
            assert!(
                set.probe.iter().any(|p| p.companions.contains(&c.id)),
                "{} unused",
                c.id
            );
        }
        // every seal is reached from product code by some probe (its constructor named in a body or companion)
        for r in crate::layers::DEV_ONLY_CONSTRUCTORS {
            let named = set.probe.iter().any(|p| {
                let text = std::iter::once(p.body.as_str())
                    .chain(
                        p.companions
                            .iter()
                            .filter_map(|c| set.companion(c).map(|c| c.append.as_str())),
                    )
                    .collect::<String>();
                text.contains(r.ty) && text.contains(r.ctor)
            });
            assert!(named, "{} {}::{} has no probe", r.feature, r.ty, r.ctor);
        }
        // the unified build
        let pkgs = unified_packages(&set, &layers);
        for p in &set.probe {
            assert!(pkgs.contains(&p.package), "{}", p.package);
        }
        for (k, g) in layers.dev_only_grants() {
            if let Some(first) = g.first() {
                assert!(pkgs.contains(first), "{k}: its first grantee {first}");
            }
        }
        assert_eq!(
            unified_features(&set, &layers),
            vec!["nv-stx-agent/bed-probe-root".to_owned()]
        );
        let args = unified_args(&set, &layers);
        assert!(args.contains(&"--tests".to_owned()) && args.contains(&"--locked".to_owned()));
        assert!(
            !args
                .iter()
                .any(|a| a == "--all-features" || a == "--workspace")
        );
    }

    /// CT-WS-76: the set's own checks refuse a malformed file (DENY) and accept a minimal one (PRESERVE).
    #[test]
    fn ct_ws_76_probe_set_parse_refuses_malformed_sets() {
        let ok = "schema = \"nv-stx.compile-oracle.probes.v1\"\n[[probe]]\nid = \"A\"\norigin = \"o\"\npackage = \"p\"\nroot = \"x/src/lib.rs\"\nexpect = [\"E0599\"]\nbody = \"pub fn a() {}\"\n";
        let s = ProbeSet::parse(ok).expect("a minimal set");
        assert_eq!(s.probe[0].file(), "x/src/oracle_probe_a.rs");
        for (bad, what) in [
            (ok.replace("probes.v1", "probes.v2"), "schema"),
            (
                format!("{ok}[[not_reproducible]]\nid = \"A\"\norigin = \"o\"\nreason = \"r\"\n"),
                "repeated",
            ),
            (ok.replace("E0599", "0599"), "E-codes"),
            (ok.replace("x/src/lib.rs", "../src/lib.rs"), "relative"),
            (
                ok.replace("body = \"pub fn a() {}\"", "body = \" \""),
                "no body",
            ),
            (format!("{ok}companions = [\"nope\"]\n"), "no companion"),
            (format!("{ok}extra = 1\n"), "parse"),
        ] {
            let e = ProbeSet::parse(&bad).expect_err(what);
            assert!(format!("{e:#}").contains(what), "{what}: {e:#}");
        }
    }

    fn diag(code: Option<&str>, file: &str, line: u64) -> Diag {
        Diag {
            level: "error".to_owned(),
            code: code.map(str::to_owned),
            file: Some(file.to_owned()),
            line: Some(line),
            message: "m".to_owned(),
        }
    }

    fn applied(id: &str, file: &str, host: &str) -> Applied {
        Applied {
            id: id.to_owned(),
            spans: vec![Span {
                names: vec![file.to_owned()],
                first: 1,
                last: u64::MAX,
            }],
            expect: vec!["E0599".to_owned(), "E0433".to_owned()],
            host_root: PathBuf::from(host),
        }
    }

    /// CT-WS-76 (INV-WS-66, /check-your-plan MED-4): one run's judgement. DENY (the oracle let it through): a probe with
    /// no error whose host target built is `Compiled`. PRESERVE: an expected error in the probe's file is `Refused`.
    /// NO DATA: a code outside `expect` is `Malformed`, an error outside every probe is stray, and a probe whose host
    /// did not build is `Unreached` (re-run in a later round), never a pass or a compile.
    #[test]
    fn ct_ws_76_probe_runner_judges_each_probe() {
        let a = vec![
            applied("A", "p/src/oracle_probe_a.rs", "/t/p/src/lib.rs"),
            applied("B", "p/src/oracle_probe_b.rs", "/t/p/src/lib.rs"),
            applied("C", "q/src/oracle_probe_c.rs", "/t/q/src/main.rs"),
        ];
        let art = |src: &str| Artifact {
            manifest: PathBuf::from("/t/x/Cargo.toml"),
            features: Vec::new(),
            src_path: Some(PathBuf::from(src)),
        };
        // A refused, B malformed (E0308 is no seal), C unreached (q did not build), one stray error, a closing line
        let m = Messages {
            artifacts: vec![art("/t/other/src/lib.rs")],
            diags: vec![
                diag(Some("E0599"), "p/src/oracle_probe_a.rs", 3),
                diag(Some("E0308"), "p/src/oracle_probe_b.rs", 2),
                diag(Some("E0599"), "p/src/lib.rs", 9),
                Diag {
                    level: "error".to_owned(),
                    code: None,
                    file: None,
                    line: None,
                    message: "aborting due to 3 previous errors".to_owned(),
                },
            ],
        };
        let j = judge_run(&a, &m);
        assert_eq!(j.seen["A"], Seen::Refused(vec!["E0599@3".to_owned()]));
        assert!(matches!(j.seen["B"], Seen::Malformed(_)));
        assert_eq!(j.seen["C"], Seen::Unreached);
        assert_eq!(j.stray.len(), 1, "{:?}", j.stray);
        assert!(j.stray[0].contains("p/src/lib.rs:9"));
        // DENY: C's host built and nothing failed in C: the oracle compiled it
        let m = Messages {
            artifacts: vec![art("/t/q/src/main.rs")],
            diags: Vec::new(),
        };
        assert_eq!(judge_run(&a[2..], &m).seen["C"], Seen::Compiled);
        // a companion span counts only on its appended lines
        let mut with = applied("D", "p/src/oracle_probe_d.rs", "/t/p/src/lib.rs");
        with.spans.push(Span {
            names: vec!["p/src/lib.rs".to_owned()],
            first: 40,
            last: 43,
        });
        let m = Messages {
            artifacts: Vec::new(),
            diags: vec![
                diag(Some("E0433"), "p/src/lib.rs", 41),
                diag(Some("E0433"), "p/src/lib.rs", 39),
            ],
        };
        let j = judge_run(std::slice::from_ref(&with), &m);
        assert_eq!(j.seen["D"], Seen::Refused(vec!["E0433@41".to_owned()]));
        assert_eq!(
            j.stray.len(),
            1,
            "line 39 is before the companion: {:?}",
            j.stray
        );
    }

    /// CT-WS-76: `apply` writes the round's probes, `mod` lines and each companion once (with its line span), and a
    /// later round restores every edited file before writing its own subset.
    #[test]
    fn ct_ws_76_probe_runner_applies_and_restores_rounds() {
        let dir = std::env::temp_dir().join(format!("xtask-oracle-probes-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("p/src")).unwrap();
        std::fs::create_dir_all(dir.join("m/src")).unwrap();
        std::fs::write(dir.join("p/src/lib.rs"), "pub fn x() {}").unwrap();
        std::fs::write(dir.join("m/src/a.rs"), "pub struct S;\n").unwrap();
        let text = "schema = \"nv-stx.compile-oracle.probes.v1\"\n\
            [[companion]]\nid = \"C\"\nfile = \"m/src/a.rs\"\nwhy = \"w\"\nappend = \"pub use self::S as T;\\n\"\n\
            [[probe]]\nid = \"A\"\norigin = \"o\"\npackage = \"p\"\nroot = \"p/src/lib.rs\"\ncompanions = [\"C\"]\nexpect = [\"E0599\"]\nbody = \"pub fn a() {}\\n\"\n\
            [[probe]]\nid = \"B-2\"\norigin = \"o\"\npackage = \"p\"\nroot = \"p/src/lib.rs\"\ncompanions = [\"C\"]\nexpect = [\"E0599\"]\nbody = \"pub fn b() {}\\n\"\n";
        let set = ProbeSet::parse(text).unwrap();
        let mut orig = Originals::new();
        for rel in ["p/src/lib.rs", "m/src/a.rs"] {
            orig.insert(
                rel.to_owned(),
                std::fs::read_to_string(dir.join(rel)).unwrap(),
            );
        }
        let all: BTreeSet<String> = ["A", "B-2"].iter().map(|s| (*s).to_owned()).collect();
        let a = apply(&dir, &set, &all, &orig).unwrap();
        let lib = std::fs::read_to_string(dir.join("p/src/lib.rs")).unwrap();
        assert_eq!(
            lib,
            "pub fn x() {}\nmod oracle_probe_a;\nmod oracle_probe_b_2;\n"
        );
        let comp = std::fs::read_to_string(dir.join("m/src/a.rs")).unwrap();
        assert_eq!(
            comp, "pub struct S;\npub use self::S as T;\n",
            "the companion once"
        );
        assert!(dir.join("p/src/oracle_probe_b_2.rs").is_file());
        assert_eq!(a.len(), 2);
        for x in &a {
            let c = x
                .spans
                .iter()
                .find(|s| s.names.contains(&"m/src/a.rs".to_owned()))
                .unwrap();
            assert_eq!((c.first, c.last), (2, 2));
            assert_eq!(x.host_root, dir.join("p/src/lib.rs"));
        }
        // a later round: only B-2
        let only: BTreeSet<String> = std::iter::once("B-2".to_owned()).collect();
        let b = apply(&dir, &set, &only, &orig).unwrap();
        assert_eq!(b.len(), 1);
        assert_eq!(
            std::fs::read_to_string(dir.join("p/src/lib.rs")).unwrap(),
            "pub fn x() {}\nmod oracle_probe_b_2;\n"
        );
        assert!(!dir.join("p/src/oracle_probe_a.rs").exists());
        assert_eq!(
            std::fs::read_to_string(dir.join("m/src/a.rs")).unwrap(),
            comp
        );
        // the empty round restores everything
        apply(&dir, &set, &BTreeSet::new(), &orig).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.join("p/src/lib.rs")).unwrap(),
            "pub fn x() {}"
        );
        assert_eq!(
            std::fs::read_to_string(dir.join("m/src/a.rs")).unwrap(),
            "pub struct S;\n"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
}
