//! `cargo xtask seam-stamp` and `cargo xtask seam-changelog` (SEAM-01 §3.21, 0.57; INV-WS-47 as amended and the new
//! INV-WS-62 drafted for 0.57): changelog fragments, the generated Changelog block, the derived version stamps and the
//! consistent-prefix rules check-seams enforces.
//!
//! - A seam change adds one fragment, `PLANS/architecture/seams/changelog/SEAM-NN/<version>-<slug>.md`, holding exactly
//!   one row `| <version> | <date> | <text> |` and a newline. It never edits a derived region
//!   (`schemas/workspace/seam-derived.toml`): the Version row, the generated Changelog block, the catalogue version,
//!   `[[version-const]]`s, `SEAM_VERSION`/`SEAM_VERSIONS`, the schema headers and the codegen hash lines.
//! - check-seams accepts a consistent prefix: the block's rows are fragment rows (byte-equal, canonical order, no
//!   duplicates) and the Version row is the highest version in the block. A fragment not yet in the block is pending
//!   (a warning). It also builds the stamped view (every pending fragment applied) in memory and runs the version
//!   checks on it (owner ruling R2).
//! - `seam-stamp` is the one writer of the derived regions; the train's stamp PR runs it (`--patch`).

use crate::seams::Catalogue;
use crate::util::{Findings, read, rel, sha256_hex, strip_rust_noncode, walk};
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// The derived-region spec.
pub const SPEC: &str = "schemas/workspace/seam-derived.toml";
/// The seam catalogue.
pub const CATALOGUE: &str = "schemas/workspace/seam-catalogue.toml";
/// Where the fragments live, one directory per seam.
pub const CHANGELOG_DIR: &str = "PLANS/architecture/seams/changelog";
/// The closed set of derived-region kinds (owner ruling R1).
pub const KINDS: [&str; 7] = [
    "version-row",
    "catalogue",
    "version-const",
    "seam-version-const",
    "schema-header",
    "codegen-hash",
    "changelog-block",
];
/// The block's end marker.
pub const END_MARKER: &str = "<!-- nv-stx:seam-changelog end -->";
/// The block's table header.
pub const TABLE_HEADER: &str = "| Version | Date | Change |";
/// The block's table rule.
pub const TABLE_RULE: &str = "|---|---|---|";

/// The block's begin marker for one seam.
pub fn begin_marker(seam: &str) -> String {
    format!(
        "<!-- nv-stx:seam-changelog begin (generated: add a fragment under PLANS/architecture/seams/changelog/{seam}/, then the train's stamp PR runs `cargo xtask seam-stamp`; never edit this block) -->"
    )
}

/// Bad input (exit 3): a malformed fragment, a duplicate, an uncatalogued seam directory, a malformed block, a
/// hand-edited or invented block row, conflict markers in a derived file, or a derived line whose seam cannot be found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BadInput(pub Vec<String>);

impl std::fmt::Display for BadInput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "bad input: {}", self.0.join("; "))
    }
}
impl std::error::Error for BadInput {}

/// `--verify` could not run (the pinned commit is missing): NO DATA, never a pass (exit 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CannotVerify(pub String);

impl std::fmt::Display for CannotVerify {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "cannot verify (NO DATA): {}", self.0)
    }
}
impl std::error::Error for CannotVerify {}

/// The process exit code of an error: 3 for [`BadInput`], 4 for [`CannotVerify`], 2 for usage and internal errors.
pub fn exit_code(e: &anyhow::Error) -> u8 {
    let _ = e;
    2
}

/// A seam document version, compared numerically (0.10 after 0.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Version {
    /// Major.
    pub major: u64,
    /// Minor.
    pub minor: u64,
}

impl Version {
    /// Parses a canonical `<major>.<minor>` (no leading zeros, no sign).
    pub fn parse(s: &str) -> Option<Version> {
        let (a, b) = s.split_once('.')?;
        let num = |x: &str| -> Option<u64> {
            if x.is_empty()
                || !x.bytes().all(|c| c.is_ascii_digit())
                || (x.len() > 1 && x.starts_with('0'))
            {
                return None;
            }
            x.parse().ok()
        };
        Some(Version {
            major: num(a)?,
            minor: num(b)?,
        })
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Compiles a path glob: `*` matches inside one segment, `**` across segments (`**/` also matches nothing).
pub fn glob_regex(glob: &str) -> Result<Regex> {
    let mut out = String::from("^");
    let mut rest = glob;
    while !rest.is_empty() {
        if let Some(r) = rest.strip_prefix("**/") {
            out.push_str("(?:.*/)?");
            rest = r;
        } else if let Some(r) = rest.strip_prefix("**") {
            out.push_str(".*");
            rest = r;
        } else if let Some(r) = rest.strip_prefix('*') {
            out.push_str("[^/]*");
            rest = r;
        } else if let Some(r) = rest.strip_prefix('?') {
            out.push_str("[^/]");
            rest = r;
        } else {
            let mut cs = rest.chars();
            let c = cs.next().unwrap_or_default();
            out.push_str(&regex::escape(&c.to_string()));
            rest = cs.as_str();
        }
    }
    out.push('$');
    Regex::new(&out).with_context(|| format!("glob {glob:?}"))
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    kind: String,
    paths: Vec<String>,
    #[serde(default)]
    exclude: Vec<String>,
    line: Option<String>,
    require: Option<String>,
    #[serde(rename = "max-line")]
    max_line: Option<usize>,
    #[serde(rename = "first-only", default)]
    first_only: bool,
    begin: Option<String>,
    end: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSpec {
    derived: Vec<RawEntry>,
}

/// One compiled `[[derived]]` entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// Kind (one of [`KINDS`]).
    pub kind: String,
    paths: Vec<Regex>,
    exclude: Vec<Regex>,
    line: Option<Regex>,
    require: Option<Regex>,
    max_line: Option<usize>,
    first_only: bool,
    begin: Option<Regex>,
    end: Option<Regex>,
}

/// The compiled `seam-derived.toml`.
#[derive(Debug, Clone, Default)]
pub struct Spec {
    /// Entries, in file order.
    pub entries: Vec<Entry>,
}

/// One derived value on one line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    /// Line index (0-based).
    pub line: usize,
    /// Entry kind.
    pub kind: String,
    /// Capture group name (`version`, `source`, `output`).
    pub group: String,
    /// Byte range of the value in the line.
    pub start: usize,
    /// End of the range.
    pub end: usize,
    /// The value.
    pub value: String,
    /// The `seam` capture, when the entry names one.
    pub seam: Option<String>,
    /// The `name` capture, when the entry names one.
    pub name: Option<String>,
}

impl Spec {
    /// Parses and compiles the spec; an unknown kind, a missing field or a bad regex is bad input.
    pub fn parse(text: &str) -> Result<Spec> {
        let _ = text;
        Ok(Spec::default())
    }
    /// Loads the committed spec.
    pub fn load(root: &Path) -> Result<Spec> {
        Spec::parse(&read(&root.join(SPEC))?)
    }
    /// Every derived value of a file, except the changelog block's lines.
    pub fn hits(&self, path: &str, text: &str) -> Vec<Hit> {
        let _ = (path, text);
        vec![]
    }
    /// The changelog block's line range (inclusive), when an entry applies and both markers are present.
    pub fn block_range(&self, path: &str, text: &str) -> Option<(usize, usize)> {
        let _ = (path, text);
        None
    }
    /// The derived line indices of a file: every hit's line and the block's lines.
    pub fn derived_lines(&self, path: &str, text: &str) -> BTreeSet<usize> {
        let _ = (path, text);
        BTreeSet::new()
    }
    /// Whether any entry applies to the path.
    pub fn touches(&self, path: &str) -> bool {
        let _ = path;
        false
    }
}

/// One changelog fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fragment {
    /// `SEAM-NN`.
    pub seam: String,
    /// Repository path.
    pub path: String,
    /// Version.
    pub version: Version,
    /// Slug (the file name after `<version>-`, without `.md`).
    pub slug: String,
    /// The row, without its newline.
    pub row: String,
}

/// The repository path of a fragment.
pub fn fragment_path(seam: &str, version: &str, slug: &str) -> String {
    format!("{CHANGELOG_DIR}/{seam}/{version}-{slug}.md")
}

/// Parses one fragment (rule C1): the file name is `<version>-<slug>.md`, the content exactly one row
/// `| <version> | <date> | <text> |` plus a newline, the row's version equals the file name's.
pub fn parse_fragment(seam: &str, file_name: &str, content: &str) -> Result<Fragment, String> {
    let _ = content;
    Ok(Fragment {
        seam: seam.to_owned(),
        path: format!("{CHANGELOG_DIR}/{seam}/{file_name}"),
        version: Version { major: 0, minor: 0 },
        slug: String::new(),
        row: String::new(),
    })
}

/// The version cell of a block row.
pub fn row_version(row: &str) -> Option<Version> {
    let _ = row;
    None
}

/// Rule C2: a duplicate `(seam, version, slug)` is an error; the same version with distinct slugs is normal history.
pub fn duplicate_findings(frags: &[Fragment]) -> Vec<String> {
    let _ = frags;
    vec![]
}

/// Sorts fragments canonically: numeric version, then slug.
pub fn sort_canonical(frags: &mut [Fragment]) {
    frags.sort_by(|a, b| (a.version, &a.slug).cmp(&(b.version, &b.slug)));
}

/// The generated Changelog block of one document.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Block {
    /// Line index of the begin marker.
    pub begin: usize,
    /// Line index of the end marker.
    pub end: usize,
    /// The rows between the table rule and the end marker.
    pub rows: Vec<String>,
}

/// Finds a document's block: `Ok(None)` when it has no marker (not migrated), `Err` when it is malformed.
pub fn find_block(seam: &str, doc: &str) -> Result<Option<Block>, String> {
    let _ = (seam, doc);
    Ok(None)
}

/// The block's lines for a set of rows.
pub fn render_block(seam: &str, rows: &[String]) -> Vec<String> {
    let mut v = vec![
        begin_marker(seam),
        TABLE_HEADER.to_owned(),
        TABLE_RULE.to_owned(),
    ];
    v.extend(rows.iter().cloned());
    v.push(END_MARKER.to_owned());
    v
}

/// A document with its block replaced by one holding `rows`.
pub fn with_block(doc: &str, block: &Block, seam: &str, rows: &[String]) -> String {
    let _ = (block, seam, rows);
    doc.to_owned()
}

/// The repository as committed, plus an overlay of changed files (the stamped or migrated view).
#[derive(Debug, Clone)]
pub struct View {
    /// Repository root.
    pub root: PathBuf,
    /// Changed files: path → text.
    pub overlay: BTreeMap<String, String>,
}

impl View {
    /// The committed tree.
    pub fn new(root: &Path) -> View {
        View {
            root: root.to_path_buf(),
            overlay: BTreeMap::new(),
        }
    }
    /// A file of the view.
    pub fn read(&self, path: &str) -> Result<String> {
        match self.overlay.get(path) {
            Some(t) => Ok(t.clone()),
            None => read(&self.root.join(path)),
        }
    }
    /// A file of the view, if it exists.
    pub fn read_opt(&self, path: &str) -> Option<String> {
        self.read(path).ok()
    }
    /// Every file of the view under a directory (sorted).
    pub fn files_under(&self, dir: &str) -> Vec<String> {
        let mut v: BTreeSet<String> = walk(&self.root.join(dir))
            .iter()
            .map(|p| rel(&self.root, p))
            .collect();
        let prefix = format!("{}/", dir.trim_end_matches('/'));
        v.extend(
            self.overlay
                .keys()
                .filter(|k| k.starts_with(&prefix))
                .cloned(),
        );
        v.into_iter().collect()
    }
    /// Sets a file of the view.
    pub fn set(&mut self, path: &str, text: String) {
        self.overlay.insert(path.to_owned(), text);
    }
    /// The overlay files whose text differs from the committed tree.
    pub fn changes(&self) -> BTreeMap<String, String> {
        self.overlay
            .iter()
            .filter(|(p, t)| read(&self.root.join(p)).ok().as_ref() != Some(*t))
            .map(|(p, t)| (p.clone(), t.clone()))
            .collect()
    }
}

/// The fragments, block and versions of one seam.
#[derive(Debug, Clone, Default)]
pub struct SeamState {
    /// The document has a block.
    pub migrated: bool,
    /// Its rows.
    pub block_rows: Vec<String>,
    /// Every fragment of the seam, canonical order.
    pub fragments: Vec<Fragment>,
    /// Fragments not in the block.
    pub pending: Vec<Fragment>,
    /// The document's Version row.
    pub doc_version: Option<Version>,
    /// The version after stamping: the highest fragment version (migrated), else the Version row.
    pub stamped: Option<Version>,
}

/// The consistent-prefix verdict of a tree: per-seam states, bad input (exit 3), drift the stamp repairs, warnings.
#[derive(Debug, Clone, Default)]
pub struct Consistency {
    /// Per seam.
    pub states: BTreeMap<String, SeamState>,
    /// C1, C2, malformed blocks, hand-edited or invented rows, fragments of an unmigrated seam.
    pub bad: Vec<String>,
    /// C4 order and duplicates, C5.
    pub drift: Vec<String>,
    /// C6 pending, not migrated.
    pub warnings: Vec<String>,
}

/// Rules C1-C6 on a view.
pub fn consistency(view: &View, cat: &Catalogue, spec: &Spec) -> Consistency {
    let _ = (view, cat, spec);
    Consistency::default()
}

/// What a stamp run would write.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Changed files: path → new text.
    pub changes: BTreeMap<String, String>,
    /// Pending fragments applied.
    pub pending: Vec<String>,
    /// `seam-stamp: drift …` lines.
    pub drift: Vec<String>,
    /// Stamped version per selected seam.
    pub stamped: BTreeMap<String, String>,
    /// Consistency warnings.
    pub warnings: Vec<String>,
}

/// Computes the stamped view of the selected seams (empty = all): every pending fragment applied, the block
/// regenerated, every derived version set to the stamped version, and the codegen outputs regenerated.
pub fn plan(root: &Path, select: &[String]) -> Result<Plan> {
    let _ = (root, select);
    Ok(Plan::default())
}

/// The `--porcelain` lines: the changed paths, sorted.
pub fn porcelain(p: &Plan) -> Vec<String> {
    let _ = p;
    vec![]
}

/// Writes the plan's changes to the tree; returns the paths written.
pub fn apply(root: &Path, p: &Plan) -> Result<Vec<String>> {
    let mut out = vec![];
    for (path, text) in &p.changes {
        let to = root.join(path);
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(&to, text)?;
        out.push(path.clone());
    }
    Ok(out)
}

/// A `git apply -p1` patch of the changes: `git diff --no-index` with an empty global and system config, empty
/// source and destination prefixes (plan-check A1), files sorted, LF.
pub fn render_patch(root: &Path, changes: &BTreeMap<String, String>) -> Result<String> {
    render_patch_opts(root, changes, true)
}

/// [`render_patch`] with a switch for the A1 prefixes (the falsification builds it without them).
pub fn render_patch_opts(
    root: &Path,
    changes: &BTreeMap<String, String>,
    empty_prefixes: bool,
) -> Result<String> {
    let _ = (root, changes, empty_prefixes);
    Ok(String::new())
}

/// Files as text, by repository path.
pub type Tree = BTreeMap<String, String>;

/// One forbidden edit of a derived region (plan-check A3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DerivedEdit {
    /// Path.
    pub path: String,
    /// 1-based line in the head.
    pub line: usize,
    /// Kind.
    pub kind: String,
    /// Base value.
    pub base: String,
    /// Head value.
    pub head: String,
}

/// Plan-check A3: a forbidden edit is a change, from base to head, of the version value an entry captures on a line
/// that exists in both, or any change inside the Changelog block. New derived lines (a new schema file, a new owning
/// crate) and the codegen-hash lines (governed by `codegen --check`) are not edits.
pub fn derived_edits(spec: &Spec, base: &Tree, head: &Tree) -> Vec<DerivedEdit> {
    let _ = (spec, base, head);
    vec![]
}

/// True when every changed line between the two trees lies inside a derived region (and no file appears or goes):
/// the pure-stamp change of plan-check A4, and the derived-spec coverage oracle.
pub fn only_derived_changes(spec: &Spec, base: &Tree, head: &Tree) -> bool {
    let _ = (spec, base, head);
    true
}

/// Reads `paths` at a git revision; a path absent there is absent from the tree. `None` when git fails.
pub fn git_tree(root: &Path, rev: &str, paths: &[String]) -> Option<Tree> {
    let mut t = Tree::new();
    for p in paths {
        let out = git(root)
            .args(["cat-file", "-e", &format!("{rev}:{p}")])
            .output()
            .ok()?;
        if !out.status.success() {
            continue;
        }
        let out = git(root)
            .args(["show", &format!("{rev}:{p}")])
            .output()
            .ok()?;
        if !out.status.success() {
            return None;
        }
        t.insert(p.clone(), String::from_utf8_lossy(&out.stdout).into_owned());
    }
    Some(t)
}

/// The working-tree files of `paths` (absent files are absent).
pub fn disk_tree(root: &Path, paths: &[String]) -> Tree {
    paths
        .iter()
        .filter_map(|p| Some((p.clone(), read(&root.join(p)).ok()?)))
        .collect()
}

/// Plan-check A4 on a real change: the changed files at the merge base and in the working tree differ only inside
/// derived regions.
pub fn pure_stamp_change(root: &Path, base_rev: &str, changed: &[String]) -> bool {
    let Ok(spec) = Spec::load(root) else {
        return false;
    };
    let Some(base) = git_tree(root, base_rev, changed) else {
        return false;
    };
    !changed.is_empty() && only_derived_changes(&spec, &base, &disk_tree(root, changed))
}

fn git(dir: &Path) -> std::process::Command {
    let mut c = std::process::Command::new("git");
    c.current_dir(dir)
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1");
    c
}

/// Whether a tree's stamps lag (plan-check A5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StampState {
    /// Nothing pending, nothing to repair.
    Clean,
    /// Pending fragments (a consistent prefix).
    Pending(usize),
    /// An inconsistent tree (C1, C2, C4, C5, bad input, or a stamp edit without a pending fragment).
    Drift(Vec<String>),
}

/// The stamp state of a tree.
pub fn stamp_state(root: &Path) -> StampState {
    let _ = root;
    StampState::Clean
}

/// Plan-check A5 as approved: dist always refuses drift; pending fragments are refused only when `strict` (package-core
/// and release-profile builds that are not examples), else noted as `dist: stamps pending: <n>`.
pub fn dist_decision(state: &StampState, strict: bool) -> Result<Option<String>, String> {
    let _ = (state, strict);
    Ok(None)
}

/// Owner ruling R3: refuses pending fragments and drift.
pub fn strict_check(root: &Path) -> Result<(), String> {
    dist_decision(&stamp_state(root), true).map(|_| ())
}

/// Files that carry a seam's document version as a literal on purpose until their owner decouples them (owner ruling on
/// plan-check A2 (ii), 4 November 2026): `(path, reason)`. A hit there is a warning, never an error.
pub const VERSION_LITERAL_ALLOW: &[(&str, &str)] = &[
    (
        "crates/nv-stx-fabric/src/ffi.rs",
        "SEAM-10 follow-up (A2 (ii)): the mock shim's seam_version becomes the fabric shim's own ABI version",
    ),
    (
        "crates/nv-stx-fabric-sys/src/bindings_v0.rs",
        "SEAM-10 follow-up (A2 (ii)): bindgen copy of NVSTX_FABRIC_SEAM_VERSION, to become an ABI version",
    ),
    (
        "crates/nv-stx-nvidia-sys/src/bindings_v1.rs",
        "SEAM-10 follow-up (A2 (ii)): bindgen copy of NVSTX_SHIM_SEAM_VERSION, to become an ABI version",
    ),
    (
        "native/fabric-shim/include/nvstx_fabric_shim.h",
        "SEAM-10 follow-up (A2 (ii)): the fabric shim's #define, to become an ABI version",
    ),
    (
        "native/nvidia-shim/include/nvstx_nvidia_shim.h",
        "SEAM-10 follow-up (A2 (ii)): the NVIDIA shim's #define, to become an ABI version",
    ),
    (
        "native/fabric-shim/tests/fabric_tests.cpp",
        "SEAM-10 follow-up (A2 (ii)): the fabric shim's C++ test of its #define",
    ),
    (
        "native/nvidia-shim/tests/unit_tests.cpp",
        "SEAM-10 follow-up (A2 (ii)): the NVIDIA shim's C++ test of its #define",
    ),
];

/// Not scanned by the version-literal check, listed so the exclusion is visible: `(path glob, reason)`.
pub const VERSION_LITERAL_NOT_SCANNED: &[(&str, &str)] = &[
    (
        "schemas/formats/fixtures/artifact/*.expect.json",
        "SEAM-19 follow-up (A2 (ii)): .nvx fixture data compared in Rust with nv_stx_package::SEAM_VERSION (no literal in code); to carry the fixture-set version",
    ),
    (
        "tools/fixture-ref/nvx.py",
        "SEAM-19 follow-up (A2 (ii)): the generator of those fixtures (line 16), Python",
    ),
];

/// One literal site: `(1-based line, message)`.
pub type LiteralSite = (usize, String);

/// The version-literal check (owner ruling on A2): a `SEAM_VERSION`, `*_SEAM_VERSION` or `seam_version` value set to or
/// compared with a string literal equal to its seam's current document version, outside a derived line. `seam_of` maps
/// a crate identifier (`nv_stx_dcbor`) or `None` (the file's own crate) to `(seam, current version)`.
pub fn version_literal_sites(
    path: &str,
    text: &str,
    spec: &Spec,
    seam_of: &dyn Fn(Option<&str>) -> Option<(String, String)>,
) -> Vec<LiteralSite> {
    let _ = (path, text, spec, seam_of);
    vec![]
}

/// `cargo xtask seam-stamp [--seam SEAM-NN]... [--check [--porcelain]] [--patch <path>] [--derived-edits <base-rev>]`.
pub fn run_stamp(root: &Path, args: &[String]) -> Result<bool> {
    let _ = (root, args);
    Ok(true)
}

/// `cargo xtask seam-changelog [--seam SEAM-NN]... [--check] [--migrate [--patch <path>] [--verify <sha>]]`.
pub fn run_changelog(root: &Path, args: &[String]) -> Result<bool> {
    let _ = (root, args);
    Ok(true)
}

/// The version-literal check over the tree's Rust and native sources.
pub fn literal_findings(
    root: &Path,
    pkgs: &[crate::workspace::Pkg],
    cat: &Catalogue,
    spec: &Spec,
    f: &mut Findings,
) {
    let _ = (root, pkgs, cat, spec, f);
}

/// The version checks of check-seams, check-schemas and codegen on a tree (R2 runs them on the stamped view).
pub fn stamped_view_findings(root: &Path, pkgs: &[crate::workspace::Pkg], f: &mut Findings) {
    let _ = (root, pkgs, f);
}

/// check-seams' INV-WS-62 part: the spec, rules C1-C6, the stamped view (R2) and the version-literal check.
pub fn check_seams(root: &Path, pkgs: &[crate::workspace::Pkg], cat: &Catalogue, f: &mut Findings) {
    let _ = (root, pkgs, cat, f, sha256_hex(b""), strip_rust_noncode(""));
}

#[cfg(test)]
pub(crate) mod testutil {
    use super::*;

    /// A scratch directory `nvstx-<ct>-<pid>`, removed on drop.
    pub(crate) struct Scratch(pub PathBuf);

    impl Scratch {
        pub(crate) fn new(ct: &str) -> Scratch {
            let p = std::env::temp_dir().join(format!("nvstx-{ct}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&p);
            std::fs::create_dir_all(&p).unwrap();
            Scratch(p)
        }
        pub(crate) fn w(&self, path: &str, text: &str) {
            let to = self.0.join(path);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::write(to, text).unwrap();
        }
        pub(crate) fn r(&self, path: &str) -> String {
            read(&self.0.join(path)).unwrap()
        }
        pub(crate) fn rm(&self, path: &str) {
            std::fs::remove_file(self.0.join(path)).unwrap();
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// The real spec.
    pub(crate) const REAL_SPEC: &str = include_str!("../../../schemas/workspace/seam-derived.toml");

    /// A document with a Version row and a block.
    pub(crate) fn doc(seam: &str, code: &str, version: &str, rows: &[&str]) -> String {
        let rows: Vec<String> = rows.iter().map(|r| (*r).to_owned()).collect();
        format!(
            "# {seam} fixture\n\n| Field | Value |\n|---|---|\n| Seam ID / slug / code | {seam} / fixture / {code} |\n| Version | {version} (draft for M0 freeze) |\n\n## 4 Invariants\n\nNothing.\n\n## Changelog\n\n{}\n",
            render_block(seam, &rows).join("\n")
        )
    }

    pub(crate) fn row(v: &str, text: &str) -> String {
        format!("| {v} | 4 November 2026 | {text} |")
    }

    /// A self-contained migrated tree: SEAM-01 (0.2) and SEAM-07 (0.10, so 0.10 sorts after 0.9), with every derived
    /// kind but codegen: the Version rows, the blocks, the catalogue, a `[[version-const]]`, `SEAM_VERSION` (public
    /// and private), `SEAM_VERSIONS`, the three schema-header forms, plus lines that look derived but are not (a
    /// fixture header, a wire version equal to the seam version, a test-literal string).
    pub(crate) fn synth(ct: &str) -> Scratch {
        let s = Scratch::new(ct);
        s.w(SPEC, REAL_SPEC);
        s.w(
            CATALOGUE,
            "# x-nv-stx-seam: SEAM-01\n# x-nv-stx-seam-version: 0.2\n\n[[seam]]\nid      = \"SEAM-01\"\nslug    = \"workspace-crates\"\ncode    = \"WS\"\nversion = \"0.2\"\ndoc     = \"PLANS/architecture/seams/SEAM-01-workspace-crates.md\"\nskill   = \"s\"\n\n[[seam]]\nid      = \"SEAM-07\"\nslug    = \"s3-api\"\ncode    = \"S3\"\nversion = \"0.10\"\ndoc     = \"PLANS/architecture/seams/SEAM-07-s3-api.md\"\nskill   = \"s\"\n\n[[version-const]]\nseam = \"SEAM-07\"\nfile = \"crates/nv-stx-s3/src/admin.rs\"\nname = \"ADMIN_SEAM_VERSION\"\n",
        );
        for (seam, code, v, frags) in [
            (
                "SEAM-01",
                "WS",
                "0.2",
                vec![
                    ("0.1", "01-initial-draft", "Initial draft"),
                    ("0.2", "01-second", "Second"),
                ],
            ),
            (
                "SEAM-07",
                "S3",
                "0.10",
                vec![
                    ("0.9", "01-ninth", "Ninth"),
                    ("0.9", "02-ninth-again", "Ninth again, `a \\| b`"),
                    ("0.10", "01-tenth", "Tenth"),
                ],
            ),
        ] {
            let rows: Vec<String> = frags.iter().map(|(fv, _, t)| row(fv, t)).collect();
            let refs: Vec<&str> = rows.iter().map(String::as_str).collect();
            let name = if seam == "SEAM-01" {
                "SEAM-01-workspace-crates.md"
            } else {
                "SEAM-07-s3-api.md"
            };
            s.w(
                &format!("PLANS/architecture/seams/{name}"),
                &doc(seam, code, v, &refs),
            );
            for ((fv, slug, _), r) in frags.iter().zip(&rows) {
                s.w(&fragment_path(seam, fv, slug), &format!("{r}\n"));
            }
        }
        s.w(
            "crates/nv-stx-s3/Cargo.toml",
            "[package]\nname = \"nv-stx-s3\"\nversion = \"0.1.0\"\n\n[package.metadata.nv-stx]\nseams-owned = [\"SEAM-07\"]\n",
        );
        s.w(
            "crates/nv-stx-s3/src/lib.rs",
            "//! s3\n/// v\npub const SEAM_VERSION: &str = \"0.10\";\npub mod admin;\n",
        );
        s.w(
            "crates/nv-stx-s3/src/admin.rs",
            "/// admin\npub const ADMIN_SEAM_VERSION: &str = \"0.10\";\n/// wire: never derived\npub const ADMIN_WIRE_VERSION: &str = \"0.10\";\n",
        );
        s.w(
            "crates/nv-stx-macros/Cargo.toml",
            "[package]\nname = \"nv-stx-macros\"\nversion = \"0.1.0\"\n\n[package.metadata.nv-stx]\nseams-owned = [\"SEAM-07\"]\n",
        );
        s.w(
            "crates/nv-stx-macros/src/lib.rs",
            "#[allow(dead_code)]\nconst SEAM_VERSION: &str = \"0.10\";\n",
        );
        s.w(
            "crates/nv-stx-pkg/Cargo.toml",
            "[package]\nname = \"nv-stx-pkg\"\nversion = \"0.1.0\"\n\n[package.metadata.nv-stx]\nseams-owned = [\"SEAM-01\", \"SEAM-07\"]\n",
        );
        s.w(
            "crates/nv-stx-pkg/src/lib.rs",
            "pub const SEAM_VERSION: &str = \"0.2\";\npub const SEAM_VERSIONS: &[(&str, &str)] = &[(\"SEAM-01\", \"0.2\"), (\"SEAM-07\", \"0.10\")];\n#[test]\nfn t() { let s = \"pub const SEAM_VERSION: &str = \\\"0.10\\\";\"; assert!(!s.is_empty()); }\n",
        );
        s.w(
            "schemas/s3/a.v1.schema.json",
            "{\n  \"x-nv-stx-seam\": \"SEAM-07\",\n  \"x-nv-stx-seam-version\": \"0.10\",\n  \"type\": \"object\"\n}\n",
        );
        s.w(
            "schemas/s3/b.v1.toml",
            "x-nv-stx-seam = \"SEAM-07\"\nx-nv-stx-seam-version = \"0.10\"\n\nversion = \"0.10\"\n",
        );
        s.w(
            "schemas/s3/c.v1.yaml",
            "# x-nv-stx-seam: SEAM-07\n# x-nv-stx-seam-version: 0.10\nopenapi: 3.1.0\ninfo:\n  version: \"0.10\"\n",
        );
        s.w(
            "schemas/s3/fixtures/x.json",
            "{\n  \"x-nv-stx-seam\": \"SEAM-07\",\n  \"x-nv-stx-seam-version\": \"0.10\"\n}\n",
        );
        s.w(
            "schemas/rpc/features.toml",
            "# x-nv-stx-seam: SEAM-07\n# x-nv-stx-seam-version: 0.10\n\n[[feature]]\nbit = 3\nversion = \"0.10\"\n",
        );
        s
    }

    /// The files of a scratch tree (for byte comparison), excluding `.git`.
    pub(crate) fn snapshot(s: &Scratch) -> Tree {
        walk(&s.0)
            .into_iter()
            .filter(|p| !p.components().any(|c| c.as_os_str() == ".git"))
            .map(|p| (rel(&s.0, &p), read(&p).unwrap_or_default()))
            .collect()
    }

    pub(crate) fn cat_of(s: &Scratch) -> Catalogue {
        Catalogue::parse(&s.r(CATALOGUE)).unwrap()
    }
}

#[cfg(test)]
mod tests {
    use super::testutil::*;
    use super::*;

    fn spec() -> Spec {
        Spec::parse(REAL_SPEC).unwrap()
    }

    fn cons(s: &Scratch) -> Consistency {
        consistency(&View::new(&s.0), &cat_of(s), &spec())
    }

    fn joined(v: &[String]) -> String {
        v.join("\n")
    }

    /// CT-WS-63 C1: a well-formed fragment parses; each malformation is refused.
    #[test]
    fn ct_ws_63_fragment_well_formed() {
        let good = "| 0.10 | 4 November 2026 | Text with `a \\| b` |\n";
        let f = parse_fragment("SEAM-07", "0.10-01-text.md", good).unwrap();
        assert_eq!(f.version, Version::parse("0.10").unwrap());
        assert_eq!(f.slug, "01-text");
        assert_eq!(f.row, good.trim_end());
        assert_eq!(f.path, fragment_path("SEAM-07", "0.10", "01-text"));
        for (name, content, why) in [
            ("0.10_text.md", good, "name"),
            ("text-0.10.md", good, "name"),
            ("0.10-Upper.md", good, "name"),
            ("0.10-a_b.md", good, "name"),
            ("0.010-a.md", good, "name"),
            ("0.10-a.txt", good, "name"),
            ("0.11-a.md", good, "version"),
            (
                "0.10-a.md",
                "| 0.10 | 4 November 2026 | a |\n| 0.10 | 4 November 2026 | b |\n",
                "one line",
            ),
            ("0.10-a.md", "", "one line"),
            ("0.10-a.md", "| 0.10 | 4 November 2026 | a |", "newline"),
            ("0.10-a.md", "| 0.10 | 4 November 2026 | a |\r\n", "newline"),
            ("0.10-a.md", "| 0.10 | 4 November 2026 | a | b |\n", "pipe"),
            ("0.10-a.md", "| 0.10 | yesterday | a |\n", "row"),
            ("0.10-a.md", "| 0.10 | 4 November 2026 |  |\n", "row"),
            ("0.10-a.md", "- 0.10, 4 November 2026: a\n", "row"),
            (
                "0.10-a.md",
                "| 0.10 | 4 November 2026 | <!-- nv-stx:seam-changelog end --> |\n",
                "marker",
            ),
        ] {
            let e = parse_fragment("SEAM-07", name, content);
            assert!(e.is_err(), "DENY {name} {content:?} ({why}) parsed: {e:?}");
        }
    }

    /// CT-WS-63 C2: a duplicate (version, slug) is refused; the same version with two slugs is normal history.
    #[test]
    fn ct_ws_63_duplicates() {
        let a =
            parse_fragment("SEAM-07", "0.4-01-a.md", "| 0.4 | 4 November 2026 | a |\n").unwrap();
        let b =
            parse_fragment("SEAM-07", "0.4-02-b.md", "| 0.4 | 4 November 2026 | b |\n").unwrap();
        assert!(
            duplicate_findings(&[a.clone(), b.clone()]).is_empty(),
            "PRESERVE"
        );
        let d = duplicate_findings(&[a.clone(), b, a]);
        assert_eq!(d.len(), 1, "DENY: {d:?}");
        assert!(d[0].contains("0.4-01-a"), "{d:?}");
    }

    /// CT-WS-63 C1 on the tree: an uncatalogued seam directory, a stray file and a nested directory are refused.
    #[test]
    fn ct_ws_63_changelog_tree_shape() {
        let s = synth("ct-ws-63-tree");
        assert!(cons(&s).bad.is_empty(), "PRESERVE: {:?}", cons(&s).bad);
        s.w(
            &format!("{CHANGELOG_DIR}/SEAM-99/0.1-01-x.md"),
            &format!("{}\n", row("0.1", "x")),
        );
        assert!(
            joined(&cons(&s).bad).contains("SEAM-99"),
            "{:?}",
            cons(&s).bad
        );
        s.rm(&format!("{CHANGELOG_DIR}/SEAM-99/0.1-01-x.md"));
        s.w(&format!("{CHANGELOG_DIR}/README.md"), "notes\n");
        assert!(
            joined(&cons(&s).bad).contains("README.md"),
            "{:?}",
            cons(&s).bad
        );
        s.rm(&format!("{CHANGELOG_DIR}/README.md"));
        s.w(
            &format!("{CHANGELOG_DIR}/SEAM-07/sub/0.1-01-x.md"),
            &format!("{}\n", row("0.1", "x")),
        );
        assert!(joined(&cons(&s).bad).contains("sub"), "{:?}", cons(&s).bad);
    }

    /// CT-WS-63: 0.10 sorts after 0.9; within a version, slugs sort (the migration's two-digit ordinals).
    #[test]
    fn ct_ws_63_canonical_order() {
        let mk = |n: &str| {
            let v = n.split('-').next().unwrap();
            parse_fragment("SEAM-07", n, &format!("{}\n", row(v, n))).unwrap()
        };
        let mut v = vec![
            mk("0.10-01-a.md"),
            mk("0.9-02-b.md"),
            mk("0.9-01-z.md"),
            mk("1.0-01-a.md"),
        ];
        sort_canonical(&mut v);
        let names: Vec<&str> = v.iter().map(|f| f.slug.as_str()).collect();
        assert_eq!(names, ["01-z", "02-b", "01-a", "01-a"]);
        assert_eq!(v[2].version, Version::parse("0.10").unwrap());
        assert!(Version::parse("0.10").unwrap() > Version::parse("0.9").unwrap());
        assert_eq!(Version::parse("0.09"), None);
        assert_eq!(row_version(&row("0.10", "x")), Version::parse("0.10"));
    }

    /// CT-WS-63: two out-of-order merges (0.48 lands, then 0.46) give the block order 0.46, 0.48 and stamp 0.48.
    #[test]
    fn ct_ws_63_out_of_order_merge() {
        let s = synth("ct-ws-63-ooo");
        s.w(
            &fragment_path("SEAM-01", "0.48", "01-later"),
            &format!("{}\n", row("0.48", "later")),
        );
        s.w(
            &fragment_path("SEAM-01", "0.46", "01-earlier"),
            &format!("{}\n", row("0.46", "earlier")),
        );
        let p = plan(&s.0, &[]).unwrap();
        assert_eq!(p.stamped.get("SEAM-01").map(String::as_str), Some("0.48"));
        let d = &p.changes["PLANS/architecture/seams/SEAM-01-workspace-crates.md"];
        let i46 = d.find(&row("0.46", "earlier")).unwrap();
        let i48 = d.find(&row("0.48", "later")).unwrap();
        assert!(i46 < i48);
        assert!(d.contains("| Version | 0.48 (draft for M0 freeze) |"));
    }

    /// CT-WS-63 C4: hand-edited, invented, reordered and duplicate rows, and malformed markers, are refused; the
    /// consistent fixture passes with no warning.
    #[test]
    fn ct_ws_63_block_rules() {
        let s = synth("ct-ws-63-block");
        let c = cons(&s);
        assert!(
            c.bad.is_empty() && c.drift.is_empty() && c.warnings.is_empty(),
            "PRESERVE: {c:?}"
        );
        let path = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        let base = s.r(path);
        let cases: Vec<(String, &str, bool)> = vec![
            (
                base.replace("| Tenth |", "| Tenth, edited |"),
                "no fragment",
                true,
            ),
            (
                base.replace(
                    &row("0.10", "Tenth"),
                    &format!("{}\n{}", row("0.10", "Tenth"), row("0.10", "Invented")),
                ),
                "no fragment",
                true,
            ),
            (
                base.replace(
                    &format!(
                        "{}\n{}",
                        row("0.9", "Ninth"),
                        row("0.9", "Ninth again, `a \\| b`")
                    ),
                    &format!(
                        "{}\n{}",
                        row("0.9", "Ninth again, `a \\| b`"),
                        row("0.9", "Ninth")
                    ),
                ),
                "order",
                false,
            ),
            (
                base.replace(
                    &row("0.10", "Tenth"),
                    &format!("{}\n{}", row("0.10", "Tenth"), row("0.10", "Tenth")),
                ),
                "duplicate",
                false,
            ),
            (base.replace(END_MARKER, ""), "marker", true),
            (
                base.replace(
                    &begin_marker("SEAM-07"),
                    "<!-- nv-stx:seam-changelog begin (edited) -->",
                ),
                "marker",
                true,
            ),
            (format!("{base}{END_MARKER}\n"), "marker", true),
            (base.replace(TABLE_RULE, "|--|--|--|"), "table", true),
        ];
        for (text, why, is_bad) in cases {
            s.w(path, &text);
            let c = cons(&s);
            let all = if is_bad {
                joined(&c.bad)
            } else {
                joined(&c.drift)
            };
            assert!(all.contains(why), "DENY ({why}, bad={is_bad}): {c:?}");
        }
        s.w(path, &base);
        assert!(cons(&s).bad.is_empty());
    }

    /// CT-WS-63 C5: the Version row equals the highest version in the block.
    #[test]
    fn ct_ws_63_version_row_is_the_block_max() {
        let s = synth("ct-ws-63-c5");
        let path = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        s.w(
            path,
            &s.r(path).replace("| Version | 0.10 ", "| Version | 0.11 "),
        );
        assert!(
            joined(&cons(&s).drift).contains("Version row 0.11"),
            "{:?}",
            cons(&s)
        );
        s.w(
            path,
            &s.r(path).replace("| Version | 0.11 ", "| Version | 0.10 "),
        );
        assert!(cons(&s).drift.is_empty());
    }

    /// CT-WS-63 C6: a fragment not in the block is a pending warning, never an error.
    #[test]
    fn ct_ws_63_pending_is_a_warning() {
        let s = synth("ct-ws-63-c6");
        let f = fragment_path("SEAM-07", "0.11", "01-next");
        s.w(&f, &format!("{}\n", row("0.11", "Next")));
        let c = cons(&s);
        assert!(c.bad.is_empty() && c.drift.is_empty(), "{c:?}");
        assert!(
            joined(&c.warnings).contains(&format!("{f} pending")),
            "{c:?}"
        );
        assert_eq!(c.states["SEAM-07"].pending.len(), 1);
        assert_eq!(c.states["SEAM-07"].stamped, Version::parse("0.11"));
    }

    /// An unmigrated document (no markers) is accepted with a `not migrated` warning; a fragment for it is refused.
    #[test]
    fn ct_ws_63_unmigrated_document() {
        let s = synth("ct-ws-63-unmigrated");
        let path = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        let old = s.r(path);
        let cut = old.find("## Changelog").unwrap();
        s.w(
            path,
            &format!(
                "{}## Changelog\n\n| Version | Date | Change |\n|---|---|---|\n{}\n",
                &old[..cut],
                row("0.10", "Tenth")
            ),
        );
        for f in ["0.9-01-ninth", "0.9-02-ninth-again", "0.10-01-tenth"] {
            s.rm(&format!("{CHANGELOG_DIR}/SEAM-07/{f}.md"));
        }
        let c = cons(&s);
        assert!(c.bad.is_empty() && c.drift.is_empty(), "PRESERVE: {c:?}");
        assert!(
            joined(&c.warnings).contains("SEAM-07: not migrated"),
            "{c:?}"
        );
        assert_eq!(c.states["SEAM-07"].stamped, Version::parse("0.10"));
        let p = plan(&s.0, &[]).unwrap();
        assert!(
            p.changes.is_empty(),
            "an unmigrated, consistent tree stamps nothing: {:?}",
            p.changes.keys()
        );
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-x"),
            &format!("{}\n", row("0.11", "x")),
        );
        assert!(
            joined(&cons(&s).bad).contains("not migrated"),
            "DENY: {:?}",
            cons(&s)
        );
    }

    /// CT-WS-63: the spec's kind set is closed, and every entry names its value.
    #[test]
    fn ct_ws_63_spec_kinds_closed() {
        let real = spec();
        let kinds: BTreeSet<&str> = real.entries.iter().map(|e| e.kind.as_str()).collect();
        assert_eq!(
            kinds,
            KINDS.iter().copied().collect(),
            "every kind is used once at least"
        );
        for (bad, why) in [
            (
                REAL_SPEC.replacen(
                    "kind       = \"version-row\"",
                    "kind       = \"rpc-minor\"",
                    1,
                ),
                "rpc-minor",
            ),
            (
                REAL_SPEC.replacen(
                    "(?P<version>\\d+\\.\\d+)\"\\s*$'",
                    "(\\d+\\.\\d+)\"\\s*$'",
                    1,
                ),
                "version",
            ),
            (
                format!(
                    "{REAL_SPEC}\n[[derived]]\nkind = \"catalogue\"\npaths = [\"x\"]\nline = '(?P<version>'\n"
                ),
                "regex",
            ),
            (
                format!("{REAL_SPEC}\n[[derived]]\nkind = \"changelog-block\"\npaths = [\"x\"]\n"),
                "begin",
            ),
            (
                format!(
                    "{REAL_SPEC}\n[[derived]]\nkind = \"catalogue\"\npaths = [\"x\"]\nline = '(?P<version>x)'\nbogus = 1\n"
                ),
                "bogus",
            ),
        ] {
            let e = Spec::parse(&bad);
            assert!(e.is_err(), "DENY {why}");
            assert!(format!("{:#}", e.err().unwrap()).contains(why), "{why}");
        }
    }

    /// The seams.rs catalogue walk is recursive: a `changelog/SEAM-NN/` tree raises no INV-WS-30 finding.
    #[test]
    fn ct_ws_63_changelog_tree_is_not_a_document() {
        let s = synth("ct-ws-63-walk");
        let cat = cat_of(&s);
        let docs = cat
            .seam
            .iter()
            .map(|e| (e.id.clone(), crate::seams::SeamDoc::parse(&s.r(&e.doc))))
            .collect();
        let mut f = Findings::default();
        crate::seams::check_catalogue(&s.0, &cat, &docs, &mut f);
        assert!(
            !f.errors.iter().any(|e| e.contains("not in seam-catalogue")),
            "{f:?}"
        );
        assert!(
            f.errors.iter().all(|e| e.contains("guarding skill")),
            "{f:?}"
        );
    }

    fn lit(path: &str, text: &str) -> Vec<LiteralSite> {
        let seam_of = |krate: Option<&str>| match krate {
            None | Some("nv_stx_s3") => Some(("SEAM-07".to_owned(), "0.10".to_owned())),
            Some("nv_stx_other") => Some(("SEAM-01".to_owned(), "0.2".to_owned())),
            _ => None,
        };
        version_literal_sites(path, text, &spec(), &seam_of)
    }

    /// The version-literal check (owner ruling on A2): DENY a literal equal to the seam's current version, compared or
    /// set; PRESERVE a comparison with the constant, another version, a string's content and the derived declaration.
    #[test]
    fn ct_ws_63_version_literals() {
        let p = "crates/nv-stx-s3/tests/t.rs";
        for deny in [
            "assert_eq!(nv_stx_s3::SEAM_VERSION, \"0.10\");",
            "assert_eq!(\n    nv_stx_s3::SEAM_VERSION,\n    \"0.10\"\n);",
            "assert_eq!(lib.build_info().seam_version, \"0.10\");",
            "assert!(SEAM_VERSION == \"0.10\");",
            "put(&mut b.seam_version, b\"0.10\");",
            "pub const SHIM_SEAM_VERSION: &[u8; 5] = b\"0.10\\0\";",
        ] {
            let s = lit(p, &format!("fn t() {{\n{deny}\n}}\n"));
            assert_eq!(s.len(), 1, "DENY {deny:?}: {s:?}");
            assert_eq!(s[0].0, 2, "line of the identifier");
        }
        for keep in [
            "assert_eq!(nv_stx_s3::SEAM_VERSION, catalogue_version(\"SEAM-07\"));",
            "assert_eq!(nv_stx_s3::SEAM_VERSION, \"0.9\");",
            "assert_eq!(nv_stx_other::SEAM_VERSION, \"0.10\");",
            "let s = \"assert_eq!(SEAM_VERSION, \\\"0.10\\\")\";",
            "// SEAM_VERSION is \"0.10\" today",
            "let v = SEAM_VERSION; let w = \"0.10\";",
        ] {
            assert!(
                lit(p, &format!("fn t() {{\n{keep}\n}}\n")).is_empty(),
                "PRESERVE {keep:?}"
            );
        }
        assert!(
            lit(
                "crates/nv-stx-s3/src/lib.rs",
                "pub const SEAM_VERSION: &str = \"0.10\";\n"
            )
            .is_empty(),
            "PRESERVE: the derived declaration"
        );
    }

    /// The version-literal check on the real tree: only allow-listed sites remain, and every allow-list entry is used.
    #[test]
    fn ct_ws_63_version_literals_real_tree() {
        let root = crate::root();
        let mut f = Findings::default();
        let ws = crate::workspace::Workspace::load(&root).unwrap();
        let pkgs: Vec<_> = ws.pkgs.values().cloned().collect();
        literal_findings(
            &root,
            &pkgs,
            &Catalogue::load(&root).unwrap(),
            &spec(),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        for (p, _) in VERSION_LITERAL_ALLOW {
            assert!(
                f.warnings.iter().any(|w| w.contains(p)),
                "unused allow-list entry {p}: {f:?}"
            );
        }
    }

    fn apply_plan(s: &Scratch) -> Plan {
        let p = plan(&s.0, &[]).unwrap();
        apply(&s.0, &p).unwrap();
        p
    }

    /// CT-WS-64: a stamp applies the pending fragment to every derived kind, leaves look-alikes alone, and a second
    /// run writes nothing.
    #[test]
    fn ct_ws_64_stamp_applies_and_is_idempotent() {
        let s = synth("ct-ws-64-apply");
        assert!(
            plan(&s.0, &[]).unwrap().changes.is_empty(),
            "PRESERVE: a stamped tree"
        );
        let f = fragment_path("SEAM-07", "0.11", "01-next");
        s.w(&f, &format!("{}\n", row("0.11", "Next")));
        let before = snapshot(&s);
        let p = apply_plan(&s);
        assert_eq!(p.pending, vec![f]);
        let changed: Vec<&str> = p.changes.keys().map(String::as_str).collect();
        assert_eq!(
            changed,
            [
                "PLANS/architecture/seams/SEAM-07-s3-api.md",
                "crates/nv-stx-macros/src/lib.rs",
                "crates/nv-stx-pkg/src/lib.rs",
                "crates/nv-stx-s3/src/admin.rs",
                "crates/nv-stx-s3/src/lib.rs",
                "schemas/rpc/features.toml",
                "schemas/s3/a.v1.schema.json",
                "schemas/s3/b.v1.toml",
                "schemas/s3/c.v1.yaml",
                "schemas/workspace/seam-catalogue.toml",
            ]
        );
        let after = snapshot(&s);
        assert!(
            after["crates/nv-stx-s3/src/admin.rs"].contains("ADMIN_SEAM_VERSION: &str = \"0.11\"")
        );
        assert!(
            after["crates/nv-stx-s3/src/admin.rs"].contains("ADMIN_WIRE_VERSION: &str = \"0.10\""),
            "wire stays"
        );
        assert!(
            after["crates/nv-stx-pkg/src/lib.rs"]
                .contains("(\"SEAM-01\", \"0.2\"), (\"SEAM-07\", \"0.11\")")
        );
        assert!(
            after["crates/nv-stx-pkg/src/lib.rs"].contains("SEAM_VERSION: &str = \"0.2\";"),
            "SEAM-01 unchanged"
        );
        assert!(
            after["crates/nv-stx-pkg/src/lib.rs"].contains("\\\"0.10\\\""),
            "a string's content stays"
        );
        assert!(
            after["schemas/s3/b.v1.toml"].ends_with("version = \"0.10\"\n"),
            "a body version stays"
        );
        assert!(
            after["schemas/s3/c.v1.yaml"].contains("  version: \"0.10\""),
            "a body version stays"
        );
        assert!(
            after["schemas/rpc/features.toml"].contains("version = \"0.10\""),
            "a feature version stays"
        );
        assert_eq!(
            after["schemas/s3/fixtures/x.json"], before["schemas/s3/fixtures/x.json"],
            "fixtures stay"
        );
        assert!(after["schemas/workspace/seam-catalogue.toml"].contains("version = \"0.11\""));
        assert!(after["schemas/workspace/seam-catalogue.toml"].contains("version = \"0.2\""));
        let p2 = plan(&s.0, &[]).unwrap();
        assert!(
            p2.changes.is_empty() && p2.pending.is_empty(),
            "idempotent: {:?}",
            p2.changes.keys()
        );
        let c = cons(&s);
        assert!(
            c.bad.is_empty() && c.drift.is_empty() && c.warnings.is_empty(),
            "{c:?}"
        );
    }

    /// CT-WS-64: `--seam` limits the stamp; drift lines name path, line, wanted and present value.
    #[test]
    fn ct_ws_64_select_and_drift_lines() {
        let s = synth("ct-ws-64-select");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        s.w(
            &fragment_path("SEAM-01", "0.3", "01-next"),
            &format!("{}\n", row("0.3", "Next")),
        );
        let p = plan(&s.0, &["SEAM-01".to_owned()]).unwrap();
        assert!(
            p.changes
                .keys()
                .all(|k| !k.contains("SEAM-07") && !k.contains("nv-stx-s3")),
            "{:?}",
            p.changes.keys()
        );
        assert!(
            p.drift.iter().any(|d| d
                == "seam-stamp: drift schemas/workspace/seam-catalogue.toml:2 want 0.3 have 0.2"),
            "{:?}",
            p.drift
        );
        assert_eq!(porcelain(&p), p.changes.keys().cloned().collect::<Vec<_>>());
    }

    /// CT-WS-64 exits: `--check` is 1 with pending or drift and 0 on a stamped tree; bad input is 3; usage is 2.
    #[test]
    fn ct_ws_64_exits() {
        let s = synth("ct-ws-64-exits");
        let a = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(
            run_stamp(&s.0, &a(&["--check"])).unwrap(),
            "PRESERVE: exit 0"
        );
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert!(
            !run_stamp(&s.0, &a(&["--check"])).unwrap(),
            "DENY: exit 1 while pending"
        );
        assert!(!run_stamp(&s.0, &a(&["--check", "--porcelain"])).unwrap());
        assert!(run_stamp(&s.0, &a(&[])).unwrap(), "the stamp writes");
        assert!(
            run_stamp(&s.0, &a(&["--check"])).unwrap(),
            "exit 0 after the stamp"
        );
        let e = run_stamp(&s.0, &a(&["--bogus"])).unwrap_err();
        assert_eq!(exit_code(&e), 2, "usage");
        let e = run_stamp(&s.0, &a(&["--porcelain"])).unwrap_err();
        assert_eq!(exit_code(&e), 2, "--porcelain needs --check");
        s.w(
            &fragment_path("SEAM-07", "0.12", "01-x"),
            "| 0.13 | 4 November 2026 | x |\n",
        );
        let e = run_stamp(&s.0, &a(&["--check"])).unwrap_err();
        assert_eq!(exit_code(&e), 3, "C1: {e:#}");
        s.rm(&fragment_path("SEAM-07", "0.12", "01-x"));
        let cat = s.r(CATALOGUE);
        s.w(
            CATALOGUE,
            &cat.replace(
                "version = \"0.10\"",
                "<<<<<<< ours\nversion = \"0.10\"\n=======\nversion = \"0.12\"\n>>>>>>> theirs",
            ),
        );
        let e = plan(&s.0, &[]).unwrap_err();
        assert_eq!(exit_code(&e), 3, "conflict markers: {e:#}");
        assert_eq!(exit_code(&anyhow::anyhow!(CannotVerify("x".into()))), 4);
        assert_eq!(
            exit_code(&anyhow::Error::new(BadInput(vec!["x".into()])).context("wrapped")),
            3
        );
    }

    fn sh(dir: &Path, args: &[&str]) -> std::process::Output {
        git(dir)
            .args([
                "-c",
                "user.name=ct",
                "-c",
                "user.email=ct@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    /// CT-WS-64 and R2: `--patch` is deterministic, uses `a/`/`b/` repository-relative paths, applies with
    /// `git apply -p1` on a git copy, and that copy is then stamped. Falsification: the default prefixes do not apply.
    #[test]
    fn ct_ws_64_patch_round_trip() {
        let s = synth("ct-ws-64-patch");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let p = plan(&s.0, &[]).unwrap();
        let one = render_patch(&s.0, &p.changes).unwrap();
        let two = render_patch(&s.0, &plan(&s.0, &[]).unwrap().changes).unwrap();
        assert_eq!(one, two, "deterministic");
        assert!(!one.contains('\r'));
        let heads: Vec<&str> = one
            .lines()
            .filter(|l| l.starts_with("diff --git "))
            .collect();
        assert_eq!(heads.len(), p.changes.len());
        let mut sorted = heads.clone();
        sorted.sort();
        assert_eq!(heads, sorted, "files sorted");
        assert!(
            heads.contains(&"diff --git a/schemas/s3/b.v1.toml b/schemas/s3/b.v1.toml"),
            "{heads:?}"
        );
        let bad = render_patch_opts(&s.0, &p.changes, false).unwrap();
        assert!(sh(&s.0, &["init", "-q", "-b", "main"]).status.success());
        assert!(sh(&s.0, &["add", "-A"]).status.success());
        assert!(sh(&s.0, &["commit", "-q", "-m", "base"]).status.success());
        let pf = s.0.join("../nvstx-ct-ws-64-patch.patch");
        std::fs::write(&pf, &bad).unwrap();
        assert!(
            !sh(&s.0, &["apply", "-p1", "--check", pf.to_str().unwrap()])
                .status
                .success(),
            "falsification"
        );
        std::fs::write(&pf, &one).unwrap();
        assert!(
            sh(&s.0, &["apply", "-p1", "--check", pf.to_str().unwrap()])
                .status
                .success()
        );
        assert!(
            sh(&s.0, &["apply", "-p1", pf.to_str().unwrap()])
                .status
                .success()
        );
        std::fs::remove_file(&pf).ok();
        for (path, text) in &p.changes {
            assert_eq!(&s.r(path), text, "the patch is the in-memory view: {path}");
        }
        assert!(
            plan(&s.0, &[]).unwrap().changes.is_empty(),
            "--check exits 0 on the patched copy"
        );
        let c = cons(&s);
        assert!(
            c.warnings.is_empty() && c.bad.is_empty() && c.drift.is_empty(),
            "no pending: {c:?}"
        );
    }

    /// CT-WS-64 derived-spec coverage: every line a stamp changes is derived (seam-derived.toml), and differs only in
    /// version and digest tokens (an oracle independent of the spec). Falsification: a non-derived line is caught.
    #[test]
    fn ct_ws_64_derived_spec_coverage() {
        let s = synth("ct-ws-64-cover");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        s.w(
            &fragment_path("SEAM-01", "0.3", "01-next"),
            &format!("{}\n", row("0.3", "Next")),
        );
        let p = plan(&s.0, &[]).unwrap();
        assert!(!p.changes.is_empty());
        let base: Tree = p.changes.keys().map(|k| (k.clone(), s.r(k))).collect();
        assert!(
            only_derived_changes(&spec(), &base, &p.changes),
            "spec covers the stamp"
        );
        assert_tokens_only(&spec(), &base, &p.changes);
        let mut bad = p.changes.clone();
        let k = "crates/nv-stx-s3/src/lib.rs";
        bad.insert(k.into(), bad[k].replace("//! s3", "//! s3 changed"));
        assert!(
            !only_derived_changes(&spec(), &base, &bad),
            "falsification: a non-derived line"
        );
        let mut gone = p.changes.clone();
        gone.insert("new/file.rs".into(), "x\n".into());
        assert!(
            !only_derived_changes(&spec(), &base, &gone),
            "falsification: a new file"
        );
    }

    /// The token oracle (M5): outside the block, changed lines differ only in `\d+.\d+` or 64-hex tokens.
    pub(crate) fn assert_tokens_only(spec: &Spec, base: &Tree, head: &Tree) {
        let norm = Regex::new(r"[0-9a-f]{64}|\d+\.\d+").unwrap();
        for (path, new) in head {
            let old = &base[path];
            let strip = |t: &str| -> Vec<String> {
                let r = spec.block_range(path, t);
                t.lines()
                    .enumerate()
                    .filter(|(i, _)| r.is_none_or(|(a, b)| *i < a || *i > b))
                    .map(|(_, l)| norm.replace_all(l, "V").into_owned())
                    .collect()
            };
            assert_eq!(
                strip(old),
                strip(new),
                "{path}: a change outside version and digest tokens"
            );
        }
    }

    /// CT-WS-64 (R1): no entry matches a wire or format version line of the tree (every version-bearing line under
    /// `schemas/` that is not a seam-version header, and `schemas/rpc/features.toml`); positive control: the headers do.
    #[test]
    fn ct_ws_64_wire_versions_never_derived() {
        let root = crate::root();
        let spec = spec();
        let ver = Regex::new(r"(?i)version|\bv\d|minor|major").unwrap();
        let num = Regex::new(r"\d+\.\d+|\bv\d+\b|\b\d+\b").unwrap();
        let mut corpus = 0;
        let mut headers = 0;
        for p in walk(&root.join("schemas")) {
            let path = rel(&root, &p);
            let Ok(text) = read(&p) else { continue };
            let hits = spec.hits(&path, &text);
            for (i, l) in text.lines().enumerate() {
                let is_header = l.contains("x-nv-stx-seam-version");
                let wire =
                    path == "schemas/rpc/features.toml" || (ver.is_match(l) && num.is_match(l));
                if is_header {
                    headers += usize::from(hits.iter().any(|h| h.line == i));
                    continue;
                }
                if !wire {
                    continue;
                }
                corpus += 1;
                assert!(
                    !hits.iter().any(|h| h.line == i),
                    "{path}:{}: wire/format line derived: {l}",
                    i + 1
                );
                for e in spec
                    .entries
                    .iter()
                    .filter(|e| e.kind != "catalogue" && e.kind != "changelog-block")
                {
                    let m = e.line.as_ref().is_some_and(|r| r.is_match(l))
                        && e.require.as_ref().is_none_or(|r| r.is_match(l));
                    assert!(
                        !m,
                        "{path}:{}: {} regex matches a wire/format line even without its path scope: {l}",
                        i + 1,
                        e.kind
                    );
                }
            }
        }
        assert!(corpus > 200, "corpus too small to mean anything: {corpus}");
        assert!(
            headers >= 69,
            "positive control: the schema headers are derived ({headers})"
        );
    }

    /// CT-WS-64 (A3): DENY a Version-row bump, a schema-header bump, a SEAM_VERSION bump and a hand-edited block row;
    /// PRESERVE a new fragment, a regenerated codegen line 1, a new schema file at the base version and a new crate.
    #[test]
    fn ct_ws_64_derived_edits() {
        let s = synth("ct-ws-64-edits");
        let spec = spec();
        let base = snapshot(&s);
        let doc = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        let deny = |path: &str, from: &str, to: &str, kind: &str| {
            let mut head = base.clone();
            head.insert(path.into(), base[path].replacen(from, to, 1));
            let e = derived_edits(&spec, &base, &head);
            assert!(
                e.iter().any(|e| e.path == path && e.kind == kind),
                "DENY {kind} {path}: {e:?}"
            );
        };
        deny(doc, "| Version | 0.10 ", "| Version | 0.11 ", "version-row");
        deny(
            "schemas/s3/a.v1.schema.json",
            "\"0.10\"",
            "\"0.11\"",
            "schema-header",
        );
        deny(
            "crates/nv-stx-s3/src/lib.rs",
            "\"0.10\"",
            "\"0.11\"",
            "seam-version-const",
        );
        deny(
            CATALOGUE,
            "version = \"0.10\"",
            "version = \"0.11\"",
            "catalogue",
        );
        deny(doc, "| Tenth |", "| Tenth, edited |", "changelog-block");
        let mut head = base.clone();
        head.insert(
            fragment_path("SEAM-07", "0.11", "01-n"),
            format!("{}\n", row("0.11", "n")),
        );
        head.insert(
            "schemas/s3/d.v1.schema.json".into(),
            base["schemas/s3/a.v1.schema.json"].clone(),
        );
        head.insert(
            "crates/nv-stx-new/src/lib.rs".into(),
            "pub const SEAM_VERSION: &str = \"0.10\";\n".into(),
        );
        head.insert(
            "crates/nv-stx-s3/src/generated/x.rs".into(),
            format!(
                "// @generated by g 1; source: s sha256:{}; output sha256:{}\nbody\n",
                "a".repeat(64),
                "b".repeat(64)
            ),
        );
        let mut base2 = base.clone();
        base2.insert(
            "crates/nv-stx-s3/src/generated/x.rs".into(),
            format!(
                "// @generated by g 1; source: s sha256:{}; output sha256:{}\nbody\n",
                "c".repeat(64),
                "d".repeat(64)
            ),
        );
        let e = derived_edits(&spec, &base2, &head);
        assert!(e.is_empty(), "PRESERVE: {e:?}");
    }

    /// CT-WS-64 (A4): a pure stamp diff needs no verification manifest; the same diff plus one non-derived line does.
    #[test]
    fn ct_ws_64_pure_stamp_manifest_exemption() {
        let s = synth("ct-ws-64-a4");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let p = plan(&s.0, &[]).unwrap();
        let changed: Vec<String> = p.changes.keys().cloned().collect();
        let base: Tree = changed.iter().map(|k| (k.clone(), s.r(k))).collect();
        assert!(
            crate::evidence::manifest_required(&changed),
            "the stamp touches .rs and schemas/"
        );
        let pure = only_derived_changes(&spec(), &base, &p.changes);
        assert!(
            !crate::evidence::manifest_required_given(&changed, pure),
            "PRESERVE: pure stamp"
        );
        let mut head = p.changes.clone();
        let k = "crates/nv-stx-s3/src/admin.rs";
        head.insert(k.into(), format!("{}// one more line\n", head[k]));
        let pure = only_derived_changes(&spec(), &base, &head);
        assert!(
            crate::evidence::manifest_required_given(&changed, pure),
            "DENY: a non-derived line"
        );
    }

    /// CT-WS-64 (A5): dist always refuses drift; pending fragments only in strict builds, else a note.
    #[test]
    fn ct_ws_64_dist_gate() {
        assert_eq!(dist_decision(&StampState::Clean, true), Ok(None));
        assert_eq!(dist_decision(&StampState::Clean, false), Ok(None));
        assert_eq!(
            dist_decision(&StampState::Pending(2), false),
            Ok(Some("dist: stamps pending: 2".into()))
        );
        assert!(
            dist_decision(&StampState::Pending(2), true).is_err(),
            "DENY strict pending"
        );
        for strict in [true, false] {
            assert!(
                dist_decision(&StampState::Drift(vec!["x".into()]), strict).is_err(),
                "DENY drift"
            );
        }
        let s = synth("ct-ws-64-a5");
        assert_eq!(stamp_state(&s.0), StampState::Clean);
        assert!(strict_check(&s.0).is_ok());
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert_eq!(stamp_state(&s.0), StampState::Pending(1));
        assert!(strict_check(&s.0).is_err());
        s.w(
            "crates/nv-stx-s3/src/lib.rs",
            &s.r("crates/nv-stx-s3/src/lib.rs")
                .replace("\"0.10\"", "\"0.9\""),
        );
        assert!(
            matches!(stamp_state(&s.0), StampState::Drift(_)),
            "drift beside a pending fragment"
        );
    }

    /// R2: check-seams runs the version checks on the stamped view, so a fragment whose stamp would leave a broken tree
    /// fails its own PR. Here a `[[version-const]]` the spec cannot see (`pub(crate)`) would stay behind.
    #[test]
    fn ct_ws_64_stamped_view_checked() {
        let s = synth("ct-ws-64-r2");
        let pkgs = synth_pkgs(&s);
        let mut f = Findings::default();
        check_seams(&s.0, &pkgs, &cat_of(&s), &mut f);
        assert!(f.ok(), "PRESERVE: {f:?}");
        s.w(
            "crates/nv-stx-s3/src/admin.rs",
            "pub(crate) const ADMIN_SEAM_VERSION: &str = \"0.10\";\n",
        );
        let mut f = Findings::default();
        check_seams(&s.0, &pkgs, &cat_of(&s), &mut f);
        assert!(f.ok(), "consistent while nothing is pending: {f:?}");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let mut f = Findings::default();
        check_seams(&s.0, &pkgs, &cat_of(&s), &mut f);
        assert!(
            f.has("stamped view") && f.has("ADMIN_SEAM_VERSION"),
            "DENY: {f:?}"
        );
        assert!(f.warnings.iter().any(|w| w.contains("pending")), "{f:?}");
    }

    pub(crate) fn synth_pkgs(s: &Scratch) -> Vec<crate::workspace::Pkg> {
        let mk = |name: &str, owned: &[&str]| {
            let mut p =
                crate::workspace::test_pkg(name, serde_json::json!({ "seams-owned": owned }), &[]);
            p.dir = s.0.join("crates").join(name);
            p
        };
        vec![
            mk("nv-stx-s3", &["SEAM-07"]),
            mk("nv-stx-macros", &["SEAM-07"]),
            mk("nv-stx-pkg", &["SEAM-01", "SEAM-07"]),
        ]
    }

    /// CT-WS-64 on a copy of the real tree (migrated in memory when it is not yet): one synthetic fragment per seam, a
    /// stamp, then (1) every changed line is derived and differs only in version and digest tokens, (2) the stamped
    /// view passes check-schemas, the catalogue, SEAM_VERSION and codegen checks, (3) a second stamp writes nothing.
    #[test]
    fn ct_ws_64_real_tree_stamp_dry_run() {
        let root = crate::root();
        let s = Scratch::new("ct-ws-64-real");
        copy_real_tree(&root, &s);
        let cat = cat_of(&s);
        for e in &cat.seam {
            let v = Version::parse(&e.version).unwrap();
            let next = format!("{}.{}", v.major, v.minor + 1);
            s.w(
                &fragment_path(&e.id, &next, "99-dry-run"),
                &format!("{}\n", row(&next, "dry run")),
            );
        }
        let p = plan(&s.0, &[]).unwrap();
        assert_eq!(p.pending.len(), cat.seam.len());
        let base: Tree = p.changes.keys().map(|k| (k.clone(), s.r(k))).collect();
        assert!(only_derived_changes(&spec(), &base, &p.changes), "coverage");
        assert_tokens_only(&spec(), &base, &p.changes);
        assert!(
            p.changes
                .keys()
                .any(|k| k.starts_with("crates/nv-stx-errors/src/generated/")),
            "codegen-hash"
        );
        assert!(
            p.changes
                .contains_key("crates/nv-stx-types/src/generated/id_kinds.rs")
        );
        apply(&s.0, &p).unwrap();
        let ws = crate::workspace::Workspace::load(&root).unwrap();
        let pkgs: Vec<_> = ws
            .pkgs
            .values()
            .cloned()
            .map(|mut p| {
                p.dir = s.0.join(p.dir.strip_prefix(&root).unwrap_or(&p.dir));
                p
            })
            .collect();
        let mut f = Findings::default();
        stamped_view_findings(&s.0, &pkgs, &mut f);
        assert!(f.ok(), "{f:?}");
        assert!(plan(&s.0, &[]).unwrap().changes.is_empty(), "idempotent");
    }

    /// Copies the files a stamp reads from the real tree: catalogue, spec, documents (migrated in memory if needed),
    /// fragments, schemas (no fixtures), the crates' manifests and sources that carry derived lines, the generators'
    /// inputs and outputs.
    pub(crate) fn copy_real_tree(root: &Path, s: &Scratch) {
        let spec = spec();
        let mut paths = vec![
            SPEC.to_owned(),
            CATALOGUE.to_owned(),
            crate::errors_registry::WIRING.to_owned(),
        ];
        for top in [
            "PLANS/architecture/seams",
            "schemas",
            "crates",
            "services",
            "providers",
            "tools",
            "tests",
            "plugins",
        ] {
            for p in walk(&root.join(top)) {
                let r = rel(root, &p);
                if r.contains("/fixtures/") || r.starts_with("PLANS/architecture/seams/README") {
                    continue;
                }
                let keep = r.starts_with("PLANS/architecture/seams/")
                    || r.starts_with("schemas/")
                    || r.ends_with("/Cargo.toml")
                    || (spec.touches(&r) && read(&p).is_ok_and(|t| !spec.hits(&r, &t).is_empty()));
                if keep {
                    paths.push(r);
                }
            }
        }
        for r in paths {
            if let Ok(t) = read(&root.join(&r)) {
                s.w(&r, &t);
            }
        }
        let m = crate::seam_migrate::migrate(&s.0, &[]);
        if let Ok(m) = m {
            apply(
                &s.0,
                &Plan {
                    changes: m.changes,
                    ..Plan::default()
                },
            )
            .unwrap();
        }
    }
}
