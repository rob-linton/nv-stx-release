//! `cargo xtask seam-stamp` and `cargo xtask seam-changelog` (SEAM-01 §3.21, 0.57; INV-WS-47 as amended and the new
//! INV-WS-63 drafted for 0.57): changelog fragments, the generated Changelog block, the derived version stamps and the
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
use crate::util::{Findings, read, rel, strip_rust_noncode, walk};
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
    if e.chain().any(|c| c.is::<BadInput>()) {
        3
    } else if e.chain().any(|c| c.is::<CannotVerify>()) {
        4
    } else {
        2
    }
}

/// An `anyhow` error carrying [`BadInput`].
pub fn bad(msgs: Vec<String>) -> anyhow::Error {
    anyhow::Error::new(BadInput(msgs))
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
        let raw: RawSpec =
            toml::from_str(text).map_err(|e| bad(vec![format!("INV-WS-63: {SPEC}: {e}")]))?;
        let mut entries = Vec::new();
        let mut errs = Vec::new();
        for (i, r) in raw.derived.into_iter().enumerate() {
            let at = format!("INV-WS-63: {SPEC} [[derived]] #{} ({})", i + 1, r.kind);
            if !KINDS.contains(&r.kind.as_str()) {
                errs.push(format!(
                    "{at}: kind `{}` is not one of the closed set {KINDS:?}",
                    r.kind
                ));
                continue;
            }
            let re = |s: &Option<String>, what: &str, errs: &mut Vec<String>| -> Option<Regex> {
                let s = s.as_ref()?;
                match Regex::new(s) {
                    Ok(r) => Some(r),
                    Err(e) => {
                        errs.push(format!("{at}: {what} regex does not compile: {e}"));
                        None
                    }
                }
            };
            let globs = |g: &[String], errs: &mut Vec<String>| -> Vec<Regex> {
                g.iter()
                    .filter_map(|g| match glob_regex(g) {
                        Ok(r) => Some(r),
                        Err(e) => {
                            errs.push(format!("{at}: {e:#}"));
                            None
                        }
                    })
                    .collect()
            };
            if r.paths.is_empty() {
                errs.push(format!("{at}: no paths"));
            }
            let e = Entry {
                kind: r.kind.clone(),
                paths: globs(&r.paths, &mut errs),
                exclude: globs(&r.exclude, &mut errs),
                line: re(&r.line, "line", &mut errs),
                require: re(&r.require, "require", &mut errs),
                max_line: r.max_line,
                first_only: r.first_only,
                begin: re(&r.begin, "begin", &mut errs),
                end: re(&r.end, "end", &mut errs),
            };
            if r.kind == "changelog-block" {
                if r.begin.is_none() || r.end.is_none() || r.line.is_some() {
                    errs.push(format!(
                        "{at}: a changelog-block entry names begin and end, and no line"
                    ));
                }
            } else {
                match (&r.line, &e.line) {
                    (None, _) => errs.push(format!("{at}: no line regex")),
                    (Some(_), None) => {}
                    (Some(_), Some(l)) => {
                        let names: Vec<&str> = l.capture_names().flatten().collect();
                        let ok = if r.kind == "codegen-hash" {
                            names
                                .iter()
                                .any(|n| ["version", "source", "output"].contains(n))
                        } else {
                            names.contains(&"version")
                        };
                        if !ok {
                            errs.push(format!(
                                "{at}: the line regex names no (?P<version>…) group (codegen-hash: version, source or output)"
                            ));
                        }
                    }
                }
                if r.begin.is_some() || r.end.is_some() {
                    errs.push(format!("{at}: begin/end belong to changelog-block only"));
                }
            }
            entries.push(e);
        }
        if !errs.is_empty() {
            return Err(bad(errs));
        }
        Ok(Spec { entries })
    }
    /// Loads the committed spec.
    pub fn load(root: &Path) -> Result<Spec> {
        Spec::parse(&read(&root.join(SPEC))?)
    }
    fn applies(e: &Entry, path: &str) -> bool {
        e.paths.iter().any(|r| r.is_match(path)) && !e.exclude.iter().any(|r| r.is_match(path))
    }
    /// Every derived value of a file, except the changelog block's lines.
    pub fn hits(&self, path: &str, text: &str) -> Vec<Hit> {
        let mut out = Vec::new();
        for e in &self.entries {
            if e.kind == "changelog-block" || !Spec::applies(e, path) {
                continue;
            }
            let Some(re) = &e.line else { continue };
            for (i, l) in text.lines().enumerate() {
                if e.max_line.is_some_and(|m| i >= m) {
                    break;
                }
                if e.require.as_ref().is_some_and(|r| !r.is_match(l)) {
                    continue;
                }
                let mut found = false;
                for c in re.captures_iter(l) {
                    for g in ["version", "source", "output"] {
                        if let Some(m) = c.name(g) {
                            found = true;
                            out.push(Hit {
                                line: i,
                                kind: e.kind.clone(),
                                group: g.to_owned(),
                                start: m.start(),
                                end: m.end(),
                                value: m.as_str().to_owned(),
                                seam: c.name("seam").map(|x| x.as_str().to_owned()),
                                name: c.name("name").map(|x| x.as_str().to_owned()),
                            });
                        }
                    }
                }
                if found && e.first_only {
                    break;
                }
            }
        }
        out.sort_by_key(|h| (h.line, h.start));
        out.dedup_by(|a, b| a.line == b.line && a.start == b.start && a.end == b.end);
        out
    }
    /// The changelog block's line range (inclusive), when an entry applies and both markers are present.
    pub fn block_range(&self, path: &str, text: &str) -> Option<(usize, usize)> {
        for e in &self.entries {
            if e.kind != "changelog-block" || !Spec::applies(e, path) {
                continue;
            }
            let (Some(b), Some(en)) = (&e.begin, &e.end) else {
                continue;
            };
            let lines: Vec<&str> = text.lines().collect();
            let start = lines.iter().position(|l| b.is_match(l))?;
            let end = lines
                .iter()
                .enumerate()
                .skip(start + 1)
                .find(|(_, l)| en.is_match(l))?
                .0;
            return Some((start, end));
        }
        None
    }
    /// The derived line indices of a file: every hit's line and the block's lines.
    pub fn derived_lines(&self, path: &str, text: &str) -> BTreeSet<usize> {
        let mut s: BTreeSet<usize> = self.hits(path, text).iter().map(|h| h.line).collect();
        if let Some((a, b)) = self.block_range(path, text) {
            s.extend(a..=b);
        }
        s
    }
    /// Whether any entry applies to the path.
    pub fn touches(&self, path: &str) -> bool {
        self.entries.iter().any(|e| Spec::applies(e, path))
    }
    /// The directories to walk for derived files: each glob's literal prefix.
    pub fn roots(&self) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for e in &self.entries {
            for r in &e.paths {
                let s = r.as_str().trim_start_matches('^');
                let mut lit = String::new();
                let mut chars = s.chars().peekable();
                while let Some(c) = chars.next() {
                    match c {
                        '\\' => {
                            if let Some(n) = chars.next() {
                                lit.push(n);
                            }
                        }
                        '[' | '(' | '.' | '*' | '?' | '$' => break,
                        _ => lit.push(c),
                    }
                }
                let dir = lit.rsplit_once('/').map_or("", |(d, _)| d).to_owned();
                out.insert(dir);
            }
        }
        out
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
    let path = format!("{CHANGELOG_DIR}/{seam}/{file_name}");
    let name = Regex::new(r"^((?:0|[1-9]\d*)\.(?:0|[1-9]\d*))-([a-z0-9][a-z0-9-]*)\.md$")
        .map_err(|e| e.to_string())?;
    let Some(n) = name.captures(file_name) else {
        return Err(format!(
            "{path}: the file name must be <version>-<slug>.md (version like 0.57, slug [a-z0-9][a-z0-9-]*)"
        ));
    };
    let (version_text, slug) = (n[1].to_owned(), n[2].to_owned());
    if content.contains('\r') || !content.ends_with('\n') {
        return Err(format!(
            "{path}: the content must be one row ending in a newline (LF)"
        ));
    }
    let row = &content[..content.len() - 1];
    if row.is_empty() || row.contains('\n') {
        return Err(format!(
            "{path}: the content must be exactly one line, `| <version> | <date> | <text> |`"
        ));
    }
    let re = Regex::new(r"^\| (\S+) \| (\d{1,2} [A-Z][a-z]+ \d{4}) \| (.+) \|$")
        .map_err(|e| e.to_string())?;
    let Some(c) = re.captures(row) else {
        return Err(format!(
            "{path}: the row must be `| <version> | <d Month yyyy> | <text> |`"
        ));
    };
    let text = &c[3];
    if text.trim() != text || text.is_empty() {
        return Err(format!(
            "{path}: the row's text is empty or has surrounding spaces"
        ));
    }
    if unescaped_pipe(text) {
        return Err(format!(
            "{path}: the row's text holds an unescaped `|` (write `\\|`)"
        ));
    }
    if text.contains("nv-stx:seam-changelog") {
        return Err(format!("{path}: the row's text holds a block marker"));
    }
    if c[1] != version_text {
        return Err(format!(
            "{path}: the row's version {} differs from the file name's {version_text}",
            &c[1]
        ));
    }
    let version = Version::parse(&version_text).ok_or(format!("{path}: bad version"))?;
    Ok(Fragment {
        seam: seam.to_owned(),
        path,
        version,
        slug,
        row: row.to_owned(),
    })
}

/// Whether a text holds a `|` not escaped as `\|`.
pub fn unescaped_pipe(text: &str) -> bool {
    let mut prev = ' ';
    for c in text.chars() {
        if c == '|' && prev != '\\' {
            return true;
        }
        prev = c;
    }
    false
}

/// The version cell of a block row.
pub fn row_version(row: &str) -> Option<Version> {
    let rest = row.strip_prefix("| ")?;
    Version::parse(rest.split_once(" |")?.0)
}

/// Rule C2: a duplicate `(seam, version, slug)` is an error; the same version with distinct slugs is normal history.
pub fn duplicate_findings(frags: &[Fragment]) -> Vec<String> {
    let mut seen: BTreeMap<(String, Version, String), usize> = BTreeMap::new();
    for f in frags {
        *seen
            .entry((f.seam.clone(), f.version, f.slug.clone()))
            .or_default() += 1;
    }
    seen.into_iter()
        .filter(|(_, n)| *n > 1)
        .map(|((seam, v, slug), n)| {
            format!(
                "INV-WS-63: duplicate fragment {} ({n} times: version {v}, slug {slug})",
                fragment_path(&seam, &v.to_string(), &slug)
            )
        })
        .collect()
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
    let lines: Vec<&str> = doc.lines().collect();
    let begins: Vec<usize> = (0..lines.len())
        .filter(|i| lines[*i].starts_with("<!-- nv-stx:seam-changelog begin"))
        .collect();
    let ends: Vec<usize> = (0..lines.len())
        .filter(|i| lines[*i].starts_with("<!-- nv-stx:seam-changelog end"))
        .collect();
    if begins.is_empty() && ends.is_empty() {
        return Ok(None);
    }
    let (&[begin], &[end]) = (begins.as_slice(), ends.as_slice()) else {
        return Err(format!(
            "block marker: one begin and one end marker expected, found {} and {} (lines {begins:?}, {ends:?})",
            begins.len(),
            ends.len()
        ));
    };
    if end < begin + 3 {
        return Err(format!(
            "block marker: the end marker (line {}) is not after the begin marker and the table head (line {})",
            end + 1,
            begin + 1
        ));
    }
    if lines[begin] != begin_marker(seam) || lines[end] != END_MARKER {
        return Err(format!(
            "block marker: line {} or {} differs from the generated marker",
            begin + 1,
            end + 1
        ));
    }
    if lines[begin + 1] != TABLE_HEADER || lines[begin + 2] != TABLE_RULE {
        return Err(format!(
            "block table: lines {} and {} must be `{TABLE_HEADER}` and `{TABLE_RULE}`",
            begin + 2,
            begin + 3
        ));
    }
    let rows: Vec<String> = lines[begin + 3..end]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
    for (i, r) in rows.iter().enumerate() {
        if !r.starts_with("| ") || !r.ends_with(" |") {
            return Err(format!(
                "block table: line {} is not a table row",
                begin + 4 + i
            ));
        }
    }
    Ok(Some(Block { begin, end, rows }))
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
    let lines: Vec<&str> = doc.split('\n').collect();
    let mut out: Vec<String> = lines[..block.begin]
        .iter()
        .map(|l| (*l).to_owned())
        .collect();
    out.extend(render_block(seam, rows));
    out.extend(lines[block.end + 1..].iter().map(|l| (*l).to_owned()));
    out.join("\n")
}

/// Replaces the byte range of one hit on one line.
fn replace_on_line(text: &str, line: usize, ranges: &[(usize, usize, String)]) -> String {
    let mut lines: Vec<String> = text.split('\n').map(str::to_owned).collect();
    if let Some(l) = lines.get_mut(line) {
        let mut ranges = ranges.to_vec();
        ranges.sort_by_key(|r| std::cmp::Reverse(r.0));
        for (a, b, v) in ranges {
            l.replace_range(a..b, &v);
        }
    }
    lines.join("\n")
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
    let mut c = Consistency::default();
    let mut by_seam: BTreeMap<String, Vec<Fragment>> = BTreeMap::new();
    for p in view.files_under(CHANGELOG_DIR) {
        let rest = p
            .strip_prefix(CHANGELOG_DIR)
            .unwrap_or(&p)
            .trim_start_matches('/');
        match rest.split('/').collect::<Vec<_>>().as_slice() {
            [dir, file] => {
                if cat.get(dir).is_none() {
                    c.bad.push(format!(
                        "INV-WS-63: {p}: {dir} is not a catalogued seam directory"
                    ));
                    continue;
                }
                match view.read(&p) {
                    Ok(t) => match parse_fragment(dir, file, &t) {
                        Ok(f) => by_seam.entry((*dir).to_owned()).or_default().push(f),
                        Err(e) => c.bad.push(format!("INV-WS-63: {e}")),
                    },
                    Err(e) => c.bad.push(format!("INV-WS-63: {p}: {e:#}")),
                }
            }
            _ => c.bad.push(format!(
                "INV-WS-63: {p}: only {CHANGELOG_DIR}/SEAM-NN/<version>-<slug>.md files live under {CHANGELOG_DIR}"
            )),
        }
    }
    let all: Vec<Fragment> = by_seam.values().flatten().cloned().collect();
    c.bad.extend(duplicate_findings(&all));
    for s in &cat.seam {
        let mut frags = by_seam.remove(&s.id).unwrap_or_default();
        sort_canonical(&mut frags);
        let mut st = SeamState {
            fragments: frags.clone(),
            ..SeamState::default()
        };
        let Ok(doc) = view.read(&s.doc) else {
            // check_catalogue reports the missing document
            c.states.insert(s.id.clone(), st);
            continue;
        };
        if has_conflict_markers(&doc) {
            c.bad
                .push(format!("INV-WS-63: {}: conflict markers", s.doc));
        }
        st.doc_version = spec
            .hits(&s.doc, &doc)
            .iter()
            .find(|h| h.kind == "version-row")
            .and_then(|h| Version::parse(&h.value));
        if st.doc_version.is_none() {
            c.bad.push(format!(
                "INV-WS-63: {}: no Version row that seam-derived.toml reads",
                s.doc
            ));
        }
        match find_block(&s.id, &doc) {
            Err(e) => c.bad.push(format!("INV-WS-63: {}: {e}", s.doc)),
            Ok(None) => {
                c.warnings.push(format!(
                    "INV-WS-63: {}: not migrated (no generated Changelog block; `cargo xtask seam-changelog --migrate`)",
                    s.id
                ));
                if !frags.is_empty() {
                    c.bad.push(format!(
                        "INV-WS-63: {}: {} fragment(s), but the document is not migrated, so they cannot be stamped",
                        s.id,
                        frags.len()
                    ));
                }
                st.stamped = st.doc_version;
            }
            Ok(Some(b)) => {
                st.migrated = true;
                let mut seen = BTreeSet::new();
                let mut matched: Vec<&Fragment> = Vec::new();
                for (i, r) in b.rows.iter().enumerate() {
                    let at = format!("{}:{}", s.doc, b.begin + 4 + i);
                    match frags.iter().find(|f| &f.row == r) {
                        None => c.bad.push(format!(
                            "INV-WS-63: {at}: block row has no fragment (hand-edited or invented; edit the fragment instead): {}",
                            r.chars().take(80).collect::<String>()
                        )),
                        Some(f) if !seen.insert(f.path.clone()) => c.drift.push(format!(
                            "INV-WS-63: {at}: duplicate block row of {}",
                            f.path
                        )),
                        Some(f) => matched.push(f),
                    }
                }
                let mut sorted = matched.clone();
                sorted.sort_by(|a, b| (a.version, &a.slug).cmp(&(b.version, &b.slug)));
                if matched != sorted {
                    c.drift.push(format!(
                        "INV-WS-63: {}: block rows are not in canonical order (version, then slug)",
                        s.doc
                    ));
                }
                let max = b.rows.iter().filter_map(|r| row_version(r)).max();
                if let (Some(m), Some(d)) = (max, st.doc_version)
                    && m != d
                {
                    c.drift.push(format!(
                        "INV-WS-63: {}: Version row {d} != the highest version in the block, {m}",
                        s.doc
                    ));
                }
                for f in &frags {
                    if !seen.contains(&f.path) {
                        c.warnings.push(format!(
                            "INV-WS-63: {} fragment {} pending (the next stamp PR applies it)",
                            s.id, f.path
                        ));
                        st.pending.push(f.clone());
                    }
                }
                st.block_rows = b.rows;
                st.stamped = frags.iter().map(|f| f.version).max().or(st.doc_version);
            }
        }
        c.states.insert(s.id.clone(), st);
    }
    for (dir, fs) in by_seam {
        c.bad.push(format!(
            "INV-WS-63: {CHANGELOG_DIR}/{dir}: {} fragment(s) of a seam with no catalogue entry",
            fs.len()
        ));
    }
    c
}

/// Whether a text holds git conflict markers.
pub fn has_conflict_markers(text: &str) -> bool {
    text.lines().any(|l| l.starts_with("<<<<<<< "))
        && text.lines().any(|l| l.starts_with(">>>>>>> "))
}

/// What a stamp run would write.
#[derive(Debug, Clone, Default)]
pub struct Plan {
    /// Changed files: path → new text.
    pub changes: BTreeMap<String, String>,
    /// Pending fragments applied.
    pub pending: Vec<String>,
    /// `seam-stamp: stamp <path>:<line> want <x> have <y>` lines (a stamp the pending fragments would apply) and
    /// `seam-stamp: drift …` lines (the committed prefix is already inconsistent there).
    pub drift: Vec<String>,
    /// Stamped version per selected seam.
    pub stamped: BTreeMap<String, String>,
    /// Consistency warnings.
    pub warnings: Vec<String>,
    /// Consistency drift on the committed tree (C4 order and duplicates, C5).
    pub inconsistent: Vec<String>,
}

/// Computes the stamped view of the selected seams (empty = all): every pending fragment applied, the block
/// regenerated, every derived version set to the stamped version, and the codegen outputs regenerated.
pub fn plan(root: &Path, select: &[String]) -> Result<Plan> {
    plan_with(root, select, true)
}

/// [`plan`]; with `apply_pending` false the stamped version is the committed Version row and the block is left alone,
/// so any change it finds is drift of the committed prefix.
pub fn plan_with(root: &Path, select: &[String], apply_pending: bool) -> Result<Plan> {
    let view0 = View::new(root);
    let cat_text = view0.read(CATALOGUE)?;
    if has_conflict_markers(&cat_text) {
        return Err(bad(vec![format!(
            "INV-WS-63: {CATALOGUE}: conflict markers"
        )]));
    }
    let cat = Catalogue::parse(&cat_text)
        .map_err(|e| bad(vec![format!("INV-WS-63: {CATALOGUE}: {e:#}")]))?;
    let spec = Spec::load(root)?;
    for s in select {
        if cat.get(s).is_none() {
            anyhow::bail!("seam-stamp: --seam {s} is not in {CATALOGUE}");
        }
    }
    let c = consistency(&view0, &cat, &spec);
    if !c.bad.is_empty() {
        return Err(bad(c.bad));
    }
    let selected = |id: &str| select.is_empty() || select.iter().any(|s| s == id);
    let stamped: BTreeMap<String, Version> = c
        .states
        .iter()
        .filter(|(id, _)| selected(id))
        .filter_map(|(id, st)| {
            let v = if apply_pending {
                st.stamped
            } else {
                st.doc_version
            };
            Some((id.clone(), v?))
        })
        .collect();
    let mut p = Plan {
        warnings: c.warnings.clone(),
        inconsistent: c.drift.clone(),
        stamped: stamped
            .iter()
            .map(|(k, v)| (k.clone(), v.to_string()))
            .collect(),
        ..Plan::default()
    };
    let mut view = View::new(root);
    let mut errs = Vec::new();
    let docs: BTreeSet<String> = cat.seam.iter().map(|s| s.doc.clone()).collect();
    for s in &cat.seam {
        if !selected(&s.id) {
            continue;
        }
        let Ok(doc) = view.read(&s.doc) else { continue };
        let st = c.states.get(&s.id).cloned().unwrap_or_default();
        let mut new = doc.clone();
        if st.migrated && apply_pending {
            let rows: Vec<String> = st.fragments.iter().map(|f| f.row.clone()).collect();
            if let Ok(Some(b)) = find_block(&s.id, &doc)
                && rows != b.rows
            {
                p.drift.push(format!(
                    "seam-stamp: drift {}:{} want {} generated row(s) have {}",
                    s.doc,
                    b.begin + 1,
                    rows.len(),
                    b.rows.len()
                ));
                new = with_block(&new, &b, &s.id, &rows);
            }
            p.pending.extend(st.pending.iter().map(|f| f.path.clone()));
        }
        if let Some(v) = stamped.get(&s.id) {
            for h in spec.hits(&s.doc, &new) {
                if h.kind == "version-row" && h.value != v.to_string() {
                    p.drift.push(format!(
                        "seam-stamp: drift {}:{} want {v} have {}",
                        s.doc,
                        h.line + 1,
                        h.value
                    ));
                    new = replace_on_line(&new, h.line, &[(h.start, h.end, v.to_string())]);
                }
            }
        }
        if new != doc {
            view.set(&s.doc, new);
        }
    }
    let mut owners = OwnerCache::default();
    let mut files = BTreeSet::new();
    for r in spec.roots() {
        files.extend(view.files_under(&r));
    }
    for path in files {
        if docs.contains(&path) || !spec.touches(&path) {
            continue;
        }
        let Ok(text) = view.read(&path) else { continue };
        if !(text.contains("ersion") || text.contains("ERSION")) {
            continue;
        }
        let hits: Vec<Hit> = spec
            .hits(&path, &text)
            .into_iter()
            .filter(|h| h.kind != "codegen-hash" && h.kind != "version-row")
            .collect();
        if hits.is_empty() {
            continue;
        }
        if has_conflict_markers(&text) {
            errs.push(format!(
                "INV-WS-63: {path}: conflict markers in a derived file"
            ));
            continue;
        }
        let lines: Vec<&str> = text.split('\n').collect();
        let mut by_line: BTreeMap<usize, Vec<(usize, usize, String)>> = BTreeMap::new();
        for h in &hits {
            let seam = match h.kind.as_str() {
                "catalogue" => catalogue_seam(&lines, h.line),
                "version-const" => cat
                    .version_const
                    .iter()
                    .find(|vc| vc.file == path && Some(&vc.name) == h.name.as_ref())
                    .map(|vc| vc.seam.clone()),
                "seam-version-const" => h.seam.clone().or_else(|| owners.owner(&view, &path)),
                // the .nvx expect files' fixture form names its seam in the line (`seam` group); a schema's
                // header names it in `x-nv-stx-seam`
                "schema-header" => h
                    .seam
                    .clone()
                    .or_else(|| crate::schemas::header(&path, &text).map(|(s, _)| s)),
                _ => None,
            };
            let Some(seam) = seam else {
                errs.push(format!(
                    "INV-WS-63: {path}:{}: a {} line whose seam cannot be found (a [[version-const]] not in the catalogue, a SEAM_VERSION in a crate that owns no seam, or a header without x-nv-stx-seam)",
                    h.line + 1,
                    h.kind
                ));
                continue;
            };
            if let Some(v) = stamped.get(&seam)
                && h.value != v.to_string()
            {
                p.drift.push(format!(
                    "seam-stamp: drift {path}:{} want {v} have {}",
                    h.line + 1,
                    h.value
                ));
                by_line
                    .entry(h.line)
                    .or_default()
                    .push((h.start, h.end, v.to_string()));
            }
        }
        if !by_line.is_empty() {
            let mut new = text.clone();
            for (line, ranges) in by_line {
                new = replace_on_line(&new, line, &ranges);
            }
            view.set(&path, new);
        }
    }
    regen(&mut view, &spec, &mut errs, &mut p.drift);
    if !errs.is_empty() {
        return Err(bad(errs));
    }
    p.changes = view.changes();
    if apply_pending {
        // a change that only the pending fragments cause is a stamp; one the committed prefix already needs
        // (stamps inconsistent with the block, or a block out of order or duplicated) is drift
        let prefix = plan_with(root, select, false)?;
        let real: BTreeSet<String> = prefix.drift.iter().filter_map(|d| drift_key(d)).collect();
        let bad_blocks: BTreeSet<&String> = cat
            .seam
            .iter()
            .map(|s| &s.doc)
            .filter(|d| c.drift.iter().any(|x| x.contains(d.as_str())))
            .collect();
        for d in &mut p.drift {
            let Some(k) = drift_key(d) else { continue };
            let block_drift = bad_blocks.iter().any(|b| k.starts_with(&format!("{b}:")));
            if !real.contains(&k) && !block_drift {
                *d = d.replacen("seam-stamp: drift ", "seam-stamp: stamp ", 1);
            }
        }
    }
    Ok(p)
}

/// The `<path>:<line>` of a `seam-stamp: drift …` line.
fn drift_key(d: &str) -> Option<String> {
    let rest = d.strip_prefix("seam-stamp: drift ")?;
    rest.split_once(' ').map(|(k, _)| k.to_owned())
}

/// The `id` of the `[[seam]]` table holding a catalogue line.
fn catalogue_seam(lines: &[&str], at: usize) -> Option<String> {
    let id = Regex::new(r#"^id\s*=\s*"(SEAM-\d{2})"\s*$"#).ok()?;
    for l in lines[..=at.min(lines.len().saturating_sub(1))].iter().rev() {
        if let Some(c) = id.captures(l) {
            return Some(c[1].to_owned());
        }
        if l.starts_with("[[") || l.starts_with('[') {
            return None;
        }
    }
    None
}

/// The first `seams-owned` entry of the crate a file belongs to (nearest `Cargo.toml` with `[package]`).
#[derive(Debug, Default)]
struct OwnerCache(BTreeMap<String, Option<String>>);

impl OwnerCache {
    fn owner(&mut self, view: &View, path: &str) -> Option<String> {
        let mut dir = path.rsplit_once('/').map(|(d, _)| d.to_owned());
        while let Some(d) = dir {
            if let Some(hit) = self.0.get(&d) {
                return hit.clone();
            }
            if let Some(t) = view.read_opt(&format!("{d}/Cargo.toml"))
                && let Ok(v) = toml::from_str::<toml::Value>(&t)
                && let Some(pkg) = v.get("package")
            {
                let o = pkg
                    .get("metadata")
                    .and_then(|m| m.get("nv-stx"))
                    .and_then(|m| m.get("seams-owned"))
                    .and_then(|s| s.as_array())
                    .and_then(|a| a.first())
                    .and_then(|s| s.as_str())
                    .map(str::to_owned);
                self.0.insert(d, o.clone());
                return o;
            }
            dir = d.rsplit_once('/').map(|(p, _)| p.to_owned());
        }
        None
    }
}

/// Regenerates the codegen outputs on the view; an output that differs beyond its derived lines is bad input (run
/// `cargo xtask codegen`), one that differs only there is a stamp edit.
fn regen(view: &mut View, spec: &Spec, errs: &mut Vec<String>, drift: &mut Vec<String>) {
    let outputs = generate_on(view, errs);
    for (p, text) in outputs {
        match view.read_opt(&p) {
            Some(cur) if cur == text => {}
            Some(cur) => {
                let base: Tree = [(p.clone(), cur.clone())].into_iter().collect();
                let head: Tree = [(p.clone(), text.clone())].into_iter().collect();
                if only_derived_changes(spec, &base, &head) {
                    for h in spec.hits(&p, &cur) {
                        let new = spec
                            .hits(&p, &text)
                            .into_iter()
                            .find(|n| n.line == h.line && n.group == h.group);
                        if let Some(n) = new
                            && n.value != h.value
                        {
                            drift.push(format!(
                                "seam-stamp: drift {p}:{} want {} have {}",
                                h.line + 1,
                                n.value,
                                h.value
                            ));
                        }
                    }
                    view.set(&p, text);
                } else {
                    errs.push(format!(
                        "INV-WS-63: {p}: the committed output differs from what its generator makes beyond the derived lines; run `cargo xtask codegen` (CT-WS-13)"
                    ));
                }
            }
            None => errs.push(format!(
                "INV-WS-63: {p}: generated output missing; run `cargo xtask codegen`"
            )),
        }
    }
}

/// The generators the stamp re-runs on its view, as `(name, output directory, source)`: every entry of
/// `codegen::GENERATORS`. Line 1 of an output names no digest, so a stamped schema header changes an output only where
/// its generator copies a seam version into the body (dm-registry's `id_kinds.rs` line 2, a `codegen-hash` entry of
/// seam-derived.toml); re-running all of them is what proves, on the stamped view, that no other output changed
/// (`the_stamp_reruns_every_codegen_generator` holds the two lists equal).
const VIEW_GENERATORS: [(&str, &str, &str); 7] = [
    (
        crate::errors_registry::NAME,
        crate::errors_registry::OUT_DIR,
        crate::errors_registry::KINDS,
    ),
    (
        crate::dm_registry::NAME,
        crate::dm_registry::OUT_DIR,
        crate::dm_registry::SOURCE,
    ),
    (
        crate::audit_kinds::NAME,
        crate::audit_kinds::OUT_DIR,
        crate::audit_kinds::SOURCE,
    ),
    (
        crate::route_registry::NAME,
        crate::route_registry::OUT_DIR,
        crate::route_registry::SOURCE,
    ),
    (
        crate::net_registry::NAME,
        crate::net_registry::OUT_DIR,
        crate::net_registry::SOURCE,
    ),
    (
        crate::metrics_registry::NAME,
        crate::metrics_registry::OUT_DIR,
        crate::metrics_registry::SOURCE,
    ),
    (
        crate::vendor_pins::NAME,
        crate::vendor_pins::OUT_DIR,
        crate::vendor_pins::SOURCE,
    ),
];

/// The `VIEW_GENERATORS` whose source carries no seam-version header (no `seam-derived.toml` region), so a stamp
/// changes neither the source nor the output: `vendor-pins` reads SEAM-10's `vendor-pins.toml` and the shim's CMake file.
#[cfg(test)]
const UNSTAMPED_SOURCE_GENERATORS: [&str; 1] = [crate::vendor_pins::NAME];

/// Runs every `VIEW_GENERATORS` entry whose source exists on a view, one hand-written branch per generator
/// (`the_stamp_reruns_every_codegen_generator` holds each branch's output equal to codegen's on the real tree).
fn generate_on(view: &View, errs: &mut Vec<String>) -> Vec<(String, String)> {
    let mut outputs = Vec::new();
    if view.read_opt(crate::errors_registry::KINDS).is_some() {
        let names: Vec<String> = view
            .files_under("schemas/errors")
            .iter()
            .filter_map(|p| p.strip_prefix("schemas/errors/"))
            .filter(|n| !n.contains('/'))
            .map(str::to_owned)
            .collect();
        let v = view.clone();
        match crate::errors_registry::generate_with(&|p: &str| v.read(p), &names) {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!(
                "INV-WS-63: errors-registry on the stamped view: {e:#}"
            )),
        }
    }
    if let Some(src) = view.read_opt(crate::dm_registry::SOURCE) {
        match crate::dm_registry::generate_from(&src) {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!("INV-WS-63: dm-registry on the stamped view: {e:#}")),
        }
    }
    if let Some(src) = view.read_opt(crate::audit_kinds::SOURCE) {
        match crate::audit_kinds::generate_from(&src) {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!("INV-WS-63: audit-kinds on the stamped view: {e:#}")),
        }
    }
    // route-registry also writes the OpenAPI document outside its out_dir (codegen's extra_outputs); regen compares it
    // like any other output
    if let Some(src) = view.read_opt(crate::route_registry::SOURCE) {
        let r = match view.read_opt(crate::route_registry::COMPONENTS) {
            Some(frame) => crate::route_registry::generate_from(&src, &frame),
            None => Err(anyhow::anyhow!(
                "{} is absent",
                crate::route_registry::COMPONENTS
            )),
        };
        match r {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!(
                "INV-WS-63: route-registry on the stamped view: {e:#}"
            )),
        }
    }
    if let Some(src) = view.read_opt(crate::net_registry::SOURCE) {
        match crate::net_registry::generate_from(&src) {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!(
                "INV-WS-63: net-registry on the stamped view: {e:#}"
            )),
        }
    }
    // metrics-registry also reads the histogram sets; a view without them is an error of this branch
    if let Some(src) = view.read_opt(crate::metrics_registry::SOURCE) {
        let r = match view.read_opt(crate::metrics_registry::BUCKETS) {
            Some(buckets) => crate::metrics_registry::generate_from(&src, &buckets),
            None => Err(anyhow::anyhow!(
                "{} is absent",
                crate::metrics_registry::BUCKETS
            )),
        };
        match r {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!(
                "INV-WS-63: metrics-registry on the stamped view: {e:#}"
            )),
        }
    }
    // vendor-pins also reads the shim's CMake target; a view without it is an error of this branch
    if let Some(src) = view.read_opt(crate::vendor_pins::SOURCE) {
        let r = match view.read_opt(crate::vendor_pins::SHIM_CMAKE) {
            Some(cmake) => crate::vendor_pins::generate_from(&src, &cmake),
            None => Err(anyhow::anyhow!(
                "{} is absent",
                crate::vendor_pins::SHIM_CMAKE
            )),
        };
        match r {
            Ok(o) => outputs.extend(o),
            Err(e) => errs.push(format!("INV-WS-63: vendor-pins on the stamped view: {e:#}")),
        }
    }
    outputs
}

/// The `--porcelain` lines: the changed paths, sorted.
pub fn porcelain(p: &Plan) -> Vec<String> {
    p.changes.keys().cloned().collect()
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
    let tmp = unique_tmp_dir("nvstx-seam-stamp-patch")?;
    let guard = TmpDir(tmp.clone());
    for side in ["a", "b"] {
        std::fs::create_dir_all(tmp.join(side))?;
    }
    for (p, text) in changes {
        if let Ok(old) = std::fs::read(root.join(p)) {
            let to = tmp.join("a").join(p);
            if let Some(d) = to.parent() {
                std::fs::create_dir_all(d)?;
            }
            std::fs::write(to, old)?;
        }
        let to = tmp.join("b").join(p);
        if let Some(d) = to.parent() {
            std::fs::create_dir_all(d)?;
        }
        std::fs::write(to, text)?;
    }
    let mut cmd = git(&tmp);
    // never let git discover a repository above the scratch directory
    if let Some(parent) = tmp.parent() {
        cmd.env("GIT_CEILING_DIRECTORIES", parent);
    }
    cmd.args([
        "diff",
        "--no-index",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--no-renames",
        "--diff-algorithm=myers",
        "-U3",
    ]);
    if empty_prefixes {
        // plan-check A1: without these, git writes `a/a/<path>` and `git apply -p1` looks for `a/<path>`
        cmd.args(["--src-prefix=", "--dst-prefix="]);
    }
    cmd.args(["a", "b"]);
    let out = cmd.output().context("running git diff --no-index")?;
    drop(guard);
    if !matches!(out.status.code(), Some(0 | 1)) {
        anyhow::bail!(
            "git diff --no-index failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    let text = String::from_utf8(out.stdout).context("git diff output is not UTF-8")?;
    // one chunk per file, sorted by its header line, so the bytes do not depend on git's directory walk
    let mut chunks: Vec<String> = Vec::new();
    for l in text.split_inclusive('\n') {
        if l.starts_with("diff --git ") || chunks.is_empty() {
            chunks.push(String::new());
        }
        if let Some(c) = chunks.last_mut() {
            c.push_str(l);
        }
    }
    if empty_prefixes {
        // a new file comes out as `diff --git b/<path> b/<path>`; write the usual `a/<path> b/<path>` header
        for c in &mut chunks {
            let (head, rest) = c.split_once('\n').unwrap_or((c.as_str(), ""));
            if let Some(p) = head
                .rsplit_once(" b/")
                .map(|(_, p)| p)
                .filter(|_| head.starts_with("diff --git "))
            {
                *c = format!("diff --git a/{p} b/{p}\n{rest}");
            }
        }
    }
    chunks.sort_by(|a, b| a.lines().next().cmp(&b.lines().next()));
    Ok(chunks.concat())
}

/// Creates a new scratch directory under the system temporary directory, exclusively (mode 0700; a name that exists
/// already is never reused, the next random suffix is tried instead).
fn unique_tmp_dir(prefix: &str) -> Result<PathBuf> {
    use std::hash::BuildHasher;
    use std::os::unix::fs::DirBuilderExt;
    static N: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let base = std::env::temp_dir();
    for _ in 0..32 {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        // RandomState carries per-process random keys: a suffix nobody can predict, without reading the clock
        let r = std::collections::hash_map::RandomState::new().hash_one((std::process::id(), n));
        let p = base.join(format!("{prefix}-{}-{n}-{r:016x}", std::process::id()));
        match std::fs::DirBuilder::new().mode(0o700).create(&p) {
            Ok(()) => return Ok(p),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e).with_context(|| format!("creating {}", p.display())),
        }
    }
    anyhow::bail!(
        "no unique scratch directory under {} after 32 tries",
        base.display()
    )
}

/// Removes a scratch directory on drop.
struct TmpDir(PathBuf);

impl Drop for TmpDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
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
    let mut out = Vec::new();
    for (path, h) in head {
        let Some(b) = base.get(path) else { continue };
        if b == h {
            continue;
        }
        let block = |t: &str| -> Option<Vec<String>> {
            let (a, z) = spec.block_range(path, t)?;
            Some(
                t.lines()
                    .skip(a)
                    .take(z - a + 1)
                    .map(str::to_owned)
                    .collect(),
            )
        };
        let (bb, hb) = (block(b), block(h));
        if bb != hb {
            let line = spec.block_range(path, h).map_or(1, |(a, _)| a + 1);
            let n = |x: &Option<Vec<String>>| x.as_ref().map_or(0, |v| v.len().saturating_sub(4));
            out.push(DerivedEdit {
                path: path.clone(),
                line,
                kind: "changelog-block".into(),
                base: format!("{} row(s)", n(&bb)),
                head: format!("{} row(s)", n(&hb)),
            });
        }
        let keyed = |t: &str| -> Vec<((String, String, String), String, usize)> {
            let lines: Vec<&str> = t.split('\n').collect();
            let hits: Vec<Hit> = spec
                .hits(path, t)
                .into_iter()
                .filter(|x| x.kind != "codegen-hash")
                .collect();
            hits.iter()
                .map(|x| {
                    let line = lines.get(x.line).copied().unwrap_or_default();
                    let mut shape = line.to_owned();
                    let mut on: Vec<&Hit> = hits.iter().filter(|y| y.line == x.line).collect();
                    on.sort_by_key(|y| std::cmp::Reverse(y.start));
                    for y in on {
                        shape.replace_range(y.start..y.end, "\u{0}");
                    }
                    let seam = match x.kind.as_str() {
                        "catalogue" => catalogue_seam(&lines, x.line).unwrap_or_default(),
                        _ => x.seam.clone().unwrap_or_default(),
                    };
                    if x.kind == "version-row" {
                        shape.clear();
                    }
                    ((x.kind.clone(), seam, shape), x.value.clone(), x.line)
                })
                .collect()
        };
        let mut pool: Vec<(_, String, usize)> = keyed(b);
        for (key, value, line) in keyed(h) {
            let Some(i) = pool.iter().position(|(k, _, _)| *k == key) else {
                continue; // a new derived line: it must carry the base's stamped version (checked elsewhere)
            };
            let (_, old, _) = pool.remove(i);
            if old != value {
                out.push(DerivedEdit {
                    path: path.clone(),
                    line: line + 1,
                    kind: key.0.clone(),
                    base: old,
                    head: value,
                });
            }
        }
    }
    out
}

/// True when the two trees differ only as a stamp does (the pure-stamp change of plan-check A4, and the derived-spec
/// coverage oracle). Token level: no file appears or goes; outside the Changelog block the same lines stay in the same
/// order, and a line that changes differs from its base line only in the values the spec captures (its shape, the
/// line with every captured value blanked, is unchanged), so no line is inserted, deleted or extended; inside the
/// block the markers, table head and rule stay and every line is a table row (rule C4 then ties each row to a
/// fragment).
pub fn only_derived_changes(spec: &Spec, base: &Tree, head: &Tree) -> bool {
    let keys: BTreeSet<&String> = base.keys().chain(head.keys()).collect();
    keys.into_iter().all(|k| match (base.get(k), head.get(k)) {
        (Some(b), Some(h)) => b == h || stamp_only_file(spec, k, b, h),
        _ => false,
    })
}

/// One file of [`only_derived_changes`].
fn stamp_only_file(spec: &Spec, path: &str, b: &str, h: &str) -> bool {
    let bl: Vec<&str> = b.split('\n').collect();
    let hl: Vec<&str> = h.split('\n').collect();
    let shapes = |text: &str, lines: &[&str]| -> BTreeMap<usize, (String, Vec<String>)> {
        let mut by_line: BTreeMap<usize, Vec<Hit>> = BTreeMap::new();
        for x in spec.hits(path, text) {
            by_line.entry(x.line).or_default().push(x);
        }
        by_line
            .into_iter()
            .map(|(i, mut hs)| {
                let mut shape = lines.get(i).copied().unwrap_or_default().to_owned();
                hs.sort_by_key(|x| std::cmp::Reverse(x.start));
                for x in &hs {
                    shape.replace_range(x.start..x.end, "\u{0}");
                }
                let kinds = hs.iter().map(|x| x.kind.clone()).collect();
                (i, (shape, kinds))
            })
            .collect()
    };
    let (bs, hs) = (shapes(b, &bl), shapes(h, &hl));
    let same = |bi: std::ops::Range<usize>, hi: std::ops::Range<usize>| -> bool {
        bi.len() == hi.len()
            && bi.zip(hi).all(|(i, j)| {
                bl[i] == hl[j] || matches!((bs.get(&i), hs.get(&j)), (Some(x), Some(y)) if x == y)
            })
    };
    match (spec.block_range(path, b), spec.block_range(path, h)) {
        (None, None) => same(0..bl.len(), 0..hl.len()),
        (Some((b0, b1)), Some((h0, h1))) => {
            let head_ok = b1 >= b0 + 3
                && h1 >= h0 + 3
                && bl[b0..b0 + 3] == hl[h0..h0 + 3]
                && bl[b1] == hl[h1]
                && hl[h0 + 3..h1]
                    .iter()
                    .all(|r| r.starts_with("| ") && r.ends_with(" |"));
            head_ok && same(0..b0, 0..h0) && same(b1 + 1..bl.len(), h1 + 1..hl.len())
        }
        _ => false,
    }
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

/// Plan-check A4 on a real change: every changed path is present at the merge base and in the working tree (a path
/// missing from either, such as a new file, a deletion or a name git quoted, is not a pure stamp), and they differ only
/// as a stamp does ([`only_derived_changes`]). `changed` must hold raw paths (`git … -z`).
pub fn pure_stamp_change(root: &Path, base_rev: &str, changed: &[String]) -> bool {
    let Ok(spec) = Spec::load(root) else {
        return false;
    };
    let Some(base) = git_tree(root, base_rev, changed) else {
        return false;
    };
    let head = disk_tree(root, changed);
    !changed.is_empty()
        && changed
            .iter()
            .all(|p| base.contains_key(p) && head.contains_key(p))
        && only_derived_changes(&spec, &base, &head)
}

/// The paths a `git` command lists with `-z` (raw names, never quoted).
pub fn git_paths_z(root: &Path, args: &[&str]) -> Result<Vec<String>> {
    let o = git(root)
        .args(args)
        .arg("-z")
        .output()
        .context("running git")?;
    if !o.status.success() {
        anyhow::bail!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&o.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&o.stdout)
        .split('\0')
        .filter(|p| !p.is_empty())
        .map(str::to_owned)
        .collect())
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
    let prefix = match plan_with(root, &[], false) {
        Ok(p) => p,
        Err(e) => return StampState::Drift(vec![format!("{e:#}")]),
    };
    if !prefix.inconsistent.is_empty() {
        return StampState::Drift(prefix.inconsistent);
    }
    if !prefix.changes.is_empty() {
        return StampState::Drift(
            prefix
                .changes
                .keys()
                .map(|k| format!("{k}: a derived version disagrees with its committed Version row"))
                .collect(),
        );
    }
    match plan(root, &[]) {
        Ok(p) if p.pending.is_empty() => StampState::Clean,
        Ok(p) => StampState::Pending(p.pending.len()),
        Err(e) => StampState::Drift(vec![format!("{e:#}")]),
    }
}

/// Plan-check A5, option (a): drift is always refused; pending fragments are refused only when `strict`
/// (`package-core`), and `xtask dist` (never strict, whatever its profile) only notes them as
/// `dist: stamps pending: <n>`.
pub fn dist_decision(state: &StampState, strict: bool) -> Result<Option<String>, String> {
    match state {
        StampState::Clean => Ok(None),
        StampState::Pending(n) if strict => Err(format!(
            "stamps pending: {n} changelog fragment(s) not stamped; the core package needs a stamped tree (`cargo xtask seam-stamp --check`, SEAM-01 §3.21 R3)"
        )),
        StampState::Pending(n) => Ok(Some(format!("dist: stamps pending: {n}"))),
        StampState::Drift(v) => Err(format!(
            "seam stamps drift (an inconsistent tree, SEAM-01 §3.21): {}",
            v.join("; ")
        )),
    }
}

/// Owner ruling R3 for `package-core`: refuses pending fragments and drift.
pub fn strict_check(root: &Path) -> Result<(), String> {
    dist_decision(&stamp_state(root), true).map(|_| ())
}

/// `xtask dist`'s gate: refuses drift, notes pending fragments (`Ok(Some(note))`), at every profile.
pub fn dist_gate(root: &Path) -> Result<Option<String>, String> {
    dist_decision(&stamp_state(root), false)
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
pub const VERSION_LITERAL_NOT_SCANNED: &[(&str, &str)] = &[(
    "schemas/formats/fixtures/artifact/*.expect.json",
    "fixture data, not code: each file's seam_version is a derived region (seam-derived.toml fixture form, SEAM-01 0.61) and tools/fixture-ref/nvx.py writes the catalogue's value",
)];

/// One literal site: `(1-based line, message)`.
pub type LiteralSite = (usize, String);

/// Maps a crate identifier (or `None`, the file's own crate) to `(seam, current version)`.
pub type SeamOf<'a> = &'a dyn Fn(Option<&str>) -> Option<(String, String)>;

/// The version-literal check (owner ruling on A2): a `SEAM_VERSION`, `*_SEAM_VERSION` or `seam_version` value set to or
/// compared with a string literal equal to its seam's current document version, outside a derived line. `seam_of` maps
/// a crate identifier (`nv_stx_dcbor`) or `None` (the file's own crate) to `(seam, current version)`.
pub fn version_literal_sites(
    path: &str,
    text: &str,
    spec: &Spec,
    seam_of: SeamOf<'_>,
) -> Vec<LiteralSite> {
    let code = strip_rust_noncode(text);
    if code.len() != text.len() {
        return vec![(1, "the version-literal scan could not map this file".into())];
    }
    let (Ok(ident), Ok(lit)) = (
        Regex::new(r"(?:\b([a-z_][a-z0-9_]*)::)?\b([A-Z0-9_]*SEAM_VERSION|seam_version)\b"),
        Regex::new(r#"b?"(\d+\.\d+)(?:\\0)?""#),
    ) else {
        return vec![];
    };
    let derived: BTreeSet<usize> = spec.hits(path, text).iter().map(|h| h.line).collect();
    let line_of = |pos: usize| text[..pos].matches('\n').count();
    let cb = code.as_bytes();
    let mut out: BTreeMap<usize, String> = BTreeMap::new();
    for c in ident.captures_iter(&code) {
        let Some(id) = c.get(2) else { continue };
        let pos = id.start();
        if derived.contains(&line_of(pos)) {
            continue;
        }
        let krate = c
            .get(1)
            .map(|k| k.as_str())
            .filter(|k| !["crate", "self", "super"].contains(k));
        let Some((seam, ver)) = seam_of(krate) else {
            continue;
        };
        let ls = text[..pos].rfind('\n').map_or(0, |i| i + 1);
        let le = text[pos..].find('\n').map_or(text.len(), |i| pos + i);
        // the statement around the identifier (a preprocessor line is its own statement), at most 4 lines each way
        let (s, e) = if text[ls..le].trim_start().starts_with('#') {
            (ls, le)
        } else {
            let (mut depth, mut s, mut nl) = (0i32, pos, 0);
            while s > 0 {
                let ch = cb[s - 1];
                if ch == b'\n' {
                    nl += 1;
                    if nl > 4 {
                        break;
                    }
                }
                match ch {
                    b')' | b']' => depth += 1,
                    b'(' | b'[' if depth > 0 => depth -= 1,
                    b';' | b'{' | b'}' if depth == 0 => break,
                    _ => {}
                }
                s -= 1;
            }
            let (mut depth, mut e, mut nl) = (0i32, id.end(), 0);
            while e < cb.len() {
                let ch = cb[e];
                if ch == b'\n' {
                    nl += 1;
                    if nl > 4 {
                        break;
                    }
                }
                match ch {
                    b'(' | b'[' | b'{' => depth += 1,
                    b')' | b']' | b'}' if depth == 0 => break,
                    b')' | b']' | b'}' => depth -= 1,
                    b';' if depth == 0 => break,
                    _ => {}
                }
                e += 1;
            }
            (s, e)
        };
        let window = &text[s..e];
        if lit.captures_iter(window).any(|l| l[1] == *ver) {
            let first = s + (window.len() - window.trim_start().len());
            out.entry(line_of(first) + 1).or_insert(format!(
                "a {seam} seam-version value is set to or compared with the literal \"{ver}\" (its current document version)"
            ));
        }
    }
    out.into_iter().collect()
}

fn usage(msg: &str) -> anyhow::Error {
    anyhow::anyhow!(
        "{msg}\nusage: cargo xtask seam-stamp [--seam SEAM-NN]... [--check [--porcelain]] [--patch PATH] [--derived-edits BASE-REV]\n       cargo xtask seam-changelog [--seam SEAM-NN]... [--check] [--migrate [--patch PATH] [--verify SHA [--allow-extra FRAGMENT]...]]"
    )
}

/// The parsed flags of both commands.
#[derive(Debug, Default)]
struct Flags {
    seams: Vec<String>,
    check: bool,
    porcelain: bool,
    migrate: bool,
    patch: Option<String>,
    verify: Option<String>,
    derived_edits: Option<String>,
    allow_extra: Vec<String>,
}

fn parse_flags(args: &[String], allowed: &[&str]) -> Result<Flags> {
    let mut f = Flags::default();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if !allowed.contains(&a.as_str()) {
            return Err(usage(&format!("unknown argument {a:?}")));
        }
        let mut val = || {
            it.next()
                .cloned()
                .ok_or_else(|| usage(&format!("{a} needs a value")))
        };
        match a.as_str() {
            "--seam" => f.seams.push(val()?),
            "--check" => f.check = true,
            "--porcelain" => f.porcelain = true,
            "--migrate" => f.migrate = true,
            "--patch" => f.patch = Some(val()?),
            "--verify" => f.verify = Some(val()?),
            "--derived-edits" => f.derived_edits = Some(val()?),
            "--allow-extra" => f.allow_extra.push(val()?),
            _ => return Err(usage(&format!("unknown argument {a:?}"))),
        }
    }
    Ok(f)
}

fn write_patch(root: &Path, path: &str, changes: &BTreeMap<String, String>) -> Result<usize> {
    let text = render_patch(root, changes)?;
    let to = PathBuf::from(path);
    if let Some(d) = to.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(d)?;
    }
    std::fs::write(&to, &text).with_context(|| format!("writing {path}"))?;
    Ok(text.len())
}

/// `cargo xtask seam-stamp [--seam SEAM-NN]... [--check [--porcelain]] [--patch <path>] [--derived-edits <base-rev>]`.
#[allow(clippy::print_stdout)] // CLI report
pub fn run_stamp(root: &Path, args: &[String]) -> Result<bool> {
    let fl = parse_flags(
        args,
        &[
            "--seam",
            "--check",
            "--porcelain",
            "--patch",
            "--derived-edits",
        ],
    )?;
    if fl.porcelain && !fl.check {
        return Err(usage("--porcelain needs --check"));
    }
    if fl.check && fl.patch.is_some() {
        return Err(usage("--check and --patch are exclusive"));
    }
    if let Some(base) = &fl.derived_edits {
        if fl.check || fl.patch.is_some() || !fl.seams.is_empty() {
            return Err(usage("--derived-edits stands alone"));
        }
        return run_derived_edits(root, base);
    }
    let p = plan(root, &fl.seams)?;
    if fl.check {
        if fl.porcelain {
            for x in porcelain(&p) {
                println!("{x}");
            }
        } else {
            for w in &p.warnings {
                println!("  warning: {w}");
            }
            for d in &p.drift {
                println!("{d}");
            }
            for x in &p.pending {
                println!("seam-stamp: pending {x}");
            }
            println!(
                "seam-stamp --check: {} file(s) would change, {} fragment(s) pending",
                p.changes.len(),
                p.pending.len()
            );
        }
        return Ok(p.changes.is_empty());
    }
    if let Some(path) = &fl.patch {
        let n = write_patch(root, path, &p.changes)?;
        println!(
            "seam-stamp: wrote {path} ({} file(s), {n} bytes; {} fragment(s) applied)",
            p.changes.len(),
            p.pending.len()
        );
        return Ok(true);
    }
    for w in apply(root, &p)? {
        println!("seam-stamp: wrote {w}");
    }
    Ok(true)
}

/// `--derived-edits <base-rev>`: the hand edits of derived regions between the revision and the working tree.
#[allow(clippy::print_stdout)] // CLI report
fn run_derived_edits(root: &Path, base: &str) -> Result<bool> {
    let ok = git(root)
        .args(["rev-parse", "--verify", "-q", &format!("{base}^{{commit}}")])
        .output()
        .context("running git")?;
    if !ok.status.success() {
        anyhow::bail!("seam-stamp: --derived-edits {base}: not a commit");
    }
    // raw names (-z): a quoted non-ASCII name would read as a path absent from both trees
    let mut changed = git_paths_z(root, &["diff", "--name-only", base])?;
    changed.extend(git_paths_z(
        root,
        &["ls-files", "--others", "--exclude-standard"],
    )?);
    changed.sort();
    changed.dedup();
    let spec = Spec::load(root)?;
    let Some(b) = git_tree(root, base, &changed) else {
        anyhow::bail!("seam-stamp: cannot read {base}");
    };
    let edits = derived_edits(&spec, &b, &disk_tree(root, &changed));
    for e in &edits {
        println!(
            "seam-stamp: derived edit {}:{} {} {} -> {}",
            e.path, e.line, e.kind, e.base, e.head
        );
    }
    println!(
        "seam-stamp --derived-edits: {} edit(s) of derived regions since {base} ({} changed file(s))",
        edits.len(),
        changed.len()
    );
    Ok(edits.is_empty())
}

/// The block part only: each migrated document's block regenerated from its fragments.
pub fn plan_blocks(root: &Path, select: &[String]) -> Result<Plan> {
    let view0 = View::new(root);
    let cat = Catalogue::parse(&view0.read(CATALOGUE)?)
        .map_err(|e| bad(vec![format!("INV-WS-63: {CATALOGUE}: {e:#}")]))?;
    let spec = Spec::load(root)?;
    let c = consistency(&view0, &cat, &spec);
    if !c.bad.is_empty() {
        return Err(bad(c.bad));
    }
    let mut view = View::new(root);
    let mut p = Plan {
        warnings: c.warnings.clone(),
        ..Plan::default()
    };
    for s in &cat.seam {
        if !(select.is_empty() || select.contains(&s.id)) {
            continue;
        }
        let Some(st) = c.states.get(&s.id) else {
            continue;
        };
        let Ok(doc) = view.read(&s.doc) else { continue };
        let rows: Vec<String> = st.fragments.iter().map(|f| f.row.clone()).collect();
        if let Ok(Some(b)) = find_block(&s.id, &doc)
            && rows != b.rows
        {
            p.drift.push(format!(
                "seam-changelog: drift {}:{} want {} generated row(s) have {}",
                s.doc,
                b.begin + 1,
                rows.len(),
                b.rows.len()
            ));
            p.pending.extend(st.pending.iter().map(|f| f.path.clone()));
            view.set(&s.doc, with_block(&doc, &b, &s.id, &rows));
        }
    }
    p.changes = view.changes();
    Ok(p)
}

/// `cargo xtask seam-changelog [--seam SEAM-NN]... [--check] [--migrate [--patch <path>] [--verify <sha>
/// [--allow-extra <fragment-path>]...]]`.
#[allow(clippy::print_stdout)] // CLI report
pub fn run_changelog(root: &Path, args: &[String]) -> Result<bool> {
    let fl = parse_flags(
        args,
        &[
            "--seam",
            "--check",
            "--migrate",
            "--patch",
            "--verify",
            "--allow-extra",
        ],
    )?;
    if !fl.allow_extra.is_empty() && !(fl.migrate && fl.verify.is_some()) {
        return Err(usage("--allow-extra needs --migrate --verify"));
    }
    if fl.migrate {
        if fl.check {
            return Err(usage("--migrate and --check are exclusive"));
        }
        if let Some(sha) = &fl.verify {
            if fl.patch.is_some() || !fl.seams.is_empty() {
                return Err(usage("--verify covers every seam and writes nothing"));
            }
            let f = crate::seam_migrate::verify_with(root, sha, &fl.allow_extra)?;
            return Ok(f.report("seam-changelog --migrate --verify"));
        }
        let m = crate::seam_migrate::migrate(root, &fl.seams)?;
        for n in &m.notes {
            println!("  note: {n}");
        }
        for (seam, n) in &m.counts {
            println!("seam-changelog: {seam}: {n} entr(y/ies)");
        }
        let fragments = m
            .changes
            .keys()
            .filter(|k| k.starts_with(CHANGELOG_DIR))
            .count();
        println!(
            "seam-changelog --migrate: {} document(s), {fragments} fragment(s), {} entr(y/ies)",
            m.counts.len(),
            m.counts.values().sum::<usize>()
        );
        let p = Plan {
            changes: m.changes,
            ..Plan::default()
        };
        if let Some(path) = &fl.patch {
            let n = write_patch(root, path, &p.changes)?;
            println!(
                "seam-changelog: wrote {path} ({} file(s), {n} bytes)",
                p.changes.len()
            );
            return Ok(true);
        }
        let n = apply(root, &p)?.len();
        println!("seam-changelog: wrote {n} file(s)");
        return Ok(true);
    }
    if fl.patch.is_some() || fl.verify.is_some() {
        return Err(usage("--patch and --verify need --migrate"));
    }
    let p = plan_blocks(root, &fl.seams)?;
    if fl.check {
        for d in &p.drift {
            println!("{d}");
        }
        println!(
            "seam-changelog --check: {} document(s) would change",
            p.changes.len()
        );
        return Ok(p.changes.is_empty());
    }
    for w in apply(root, &p)? {
        println!("seam-changelog: wrote {w}");
    }
    Ok(true)
}

/// The version-literal check over the tree's Rust sources and the native (SEAM-10) C and C++ sources.
pub fn literal_findings(
    root: &Path,
    pkgs: &[crate::workspace::Pkg],
    cat: &Catalogue,
    spec: &Spec,
    f: &mut Findings,
) {
    let by_ident: BTreeMap<String, &crate::workspace::Pkg> =
        pkgs.iter().map(|p| (p.name.replace('-', "_"), p)).collect();
    let owned = |p: &crate::workspace::Pkg| p.meta_list("seams-owned").first().cloned();
    for d in [
        "crates",
        "services",
        "providers",
        "tools",
        "tests",
        "plugins",
        "native",
        "fuzz",
    ] {
        for p in walk(&root.join(d)) {
            let r = rel(root, &p);
            let ext = p
                .extension()
                .map(|e| e.to_string_lossy().into_owned())
                .unwrap_or_default();
            let native =
                r.starts_with("native/") && ["h", "c", "cc", "cpp", "hpp"].contains(&ext.as_str());
            if ext != "rs" && !native {
                continue;
            }
            let Ok(text) = read(&p) else { continue };
            if !(text.contains("SEAM_VERSION") || text.contains("seam_version")) {
                continue;
            }
            // native/ is SEAM-10's (the skill-gate map); a Rust file belongs to the crate whose directory holds it
            let file_seam: Option<String> = if native {
                Some("SEAM-10".into())
            } else {
                pkgs.iter()
                    .filter(|k| p.starts_with(&k.dir))
                    .max_by_key(|k| k.dir.as_os_str().len())
                    .and_then(owned)
            };
            let seam_of = |krate: Option<&str>| {
                let s = match krate {
                    None => file_seam.clone(),
                    Some(k) => by_ident.get(k).and_then(|p| owned(p)),
                }?;
                Some((s.clone(), cat.get(&s)?.version.clone()))
            };
            for (line, msg) in version_literal_sites(&r, &text, spec, &seam_of) {
                match VERSION_LITERAL_ALLOW.iter().find(|(a, _)| *a == r) {
                    Some((_, why)) => f.warn(format!(
                        "INV-WS-63: {r}:{line}: allowed seam-version literal ({why})"
                    )),
                    None => f.err(format!(
                        "INV-WS-63: {r}:{line}: {msg}; compare with the crate's SEAM_VERSION or the catalogue, so a stamp never breaks it"
                    )),
                }
            }
        }
    }
}

/// The version checks of check-seams, check-schemas and codegen on a tree (R2 runs them on the stamped view).
pub fn stamped_view_findings(root: &Path, pkgs: &[crate::workspace::Pkg], f: &mut Findings) {
    view_findings(&View::new(root), pkgs, f);
}

/// [`stamped_view_findings`] on a view: the catalogue against each Version row, `SEAM_VERSION`/`SEAM_VERSIONS`,
/// `[[version-const]]`s, every schema header (check-schemas' own reader) and the codegen outputs and hash lines.
pub fn view_findings(view: &View, pkgs: &[crate::workspace::Pkg], f: &mut Findings) {
    let cat = match view.read(CATALOGUE).and_then(|t| Catalogue::parse(&t)) {
        Ok(c) => c,
        Err(e) => {
            f.err(format!("{CATALOGUE}: {e:#}"));
            return;
        }
    };
    let mut docs = BTreeMap::new();
    for s in &cat.seam {
        let Ok(t) = view.read(&s.doc) else {
            f.err(format!("{}: document {} missing", s.id, s.doc));
            continue;
        };
        let d = crate::seams::SeamDoc::parse(&t);
        if d.version != s.version {
            f.err(format!(
                "INV-WS-30: {}: seam-catalogue.toml version {} != document Version {}",
                s.id, s.version, d.version
            ));
        }
        docs.insert(s.id.clone(), (d, t));
    }
    for p in pkgs {
        let srcs: Vec<(String, String)> = crate::layers::rust_sources(&p.dir.join("src"))
            .into_iter()
            .map(|(abs, t)| {
                let r = rel(&view.root, Path::new(&abs));
                let t = view.overlay.get(&r).cloned().unwrap_or(t);
                (abs, t)
            })
            .collect();
        crate::seams::check_seam_version(p, &srcs, &cat, f);
    }
    for vc in &cat.version_const {
        let srcs = vec![(vc.file.clone(), view.read(&vc.file).unwrap_or_default())];
        let want = cat
            .get(&vc.seam)
            .map(|s| s.version.clone())
            .unwrap_or_default();
        if crate::seams::version_consts(&srcs, &vc.name) != vec![want.clone()] {
            f.err(format!(
                "INV-WS-30: {}: {} must equal {} version {want}",
                vc.file, vc.name, vc.seam
            ));
        }
    }
    let files: Vec<(String, String)> = view
        .files_under("schemas")
        .into_iter()
        .map(|p| {
            let t = view.read(&p).unwrap_or_default();
            (p, t)
        })
        .collect();
    let sf = crate::schemas::check(&view.root, &files, &cat, &docs);
    for e in sf.errors {
        f.err(e);
    }
    let mut errs = Vec::new();
    let outputs = generate_on(view, &mut errs);
    for e in errs {
        f.err(e);
    }
    let mut outs = Vec::new();
    for (name, dir, src) in VIEW_GENERATORS {
        if view.read_opt(src).is_none() {
            continue;
        }
        let ours: Vec<(String, String)> = outputs
            .iter()
            .filter(|(p, _)| p.starts_with(&format!("{dir}/")))
            .cloned()
            .collect();
        let on_disk: Vec<(String, String)> = view
            .files_under(dir)
            .into_iter()
            .map(|p| {
                let t = view.read(&p).unwrap_or_default();
                (p, t)
            })
            .collect();
        crate::codegen::compare_outputs(name, &ours, &on_disk, f);
        outs.extend(on_disk.into_iter().map(|(p, _)| p));
    }
    for p in outs {
        let text = view.read(&p).unwrap_or_default();
        crate::codegen::check_file(&p, &text, &|s| view.read_opt(s).is_some(), f);
    }
}

/// check-seams' INV-WS-63 part: the spec, rules C1-C6, the stamped view (R2) and the version-literal check.
pub fn check_seams(root: &Path, pkgs: &[crate::workspace::Pkg], cat: &Catalogue, f: &mut Findings) {
    let spec = match Spec::load(root) {
        Ok(s) => s,
        Err(e) => {
            f.err(format!("{e:#}"));
            return;
        }
    };
    let c = consistency(&View::new(root), cat, &spec);
    for e in c.bad.iter().chain(&c.drift) {
        f.err(e.clone());
    }
    for w in &c.warnings {
        f.warn(w.clone());
    }
    if c.bad.is_empty() {
        match plan(root, &[]) {
            Err(e) => f.err(format!(
                "INV-WS-63: the stamped view cannot be built: {e:#}"
            )),
            Ok(p) => {
                let mut v = View::new(root);
                for (k, t) in &p.changes {
                    let base: Tree = [(k.clone(), v.read(k).unwrap_or_default())]
                        .into_iter()
                        .collect();
                    let head: Tree = [(k.clone(), t.clone())].into_iter().collect();
                    if !only_derived_changes(&spec, &base, &head) {
                        f.err(format!(
                            "INV-WS-63: the stamp would edit {k} outside every seam-derived.toml region"
                        ));
                    }
                    v.set(k, t.clone());
                }
                let mut fv = Findings::default();
                view_findings(&v, pkgs, &mut fv);
                for e in fv.errors {
                    f.err(format!("INV-WS-63: stamped view: {e}"));
                }
            }
        }
    }
    literal_findings(root, pkgs, cat, &spec, f);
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
        // the real spec, its own SEAM-01 header at the fixture's SEAM-01 version
        let header = Regex::new(r"(?m)^# x-nv-stx-seam-version: \d+\.\d+$").unwrap();
        s.w(
            SPEC,
            &header.replace(REAL_SPEC, "# x-nv-stx-seam-version: 0.2"),
        );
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

    /// CT-WS-68 C1: a well-formed fragment parses; each malformation is refused.
    #[test]
    fn ct_ws_68_fragment_well_formed() {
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

    /// CT-WS-68 C2: a duplicate (version, slug) is refused; the same version with two slugs is normal history.
    #[test]
    fn ct_ws_68_duplicates() {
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

    /// CT-WS-68 C1 on the tree: an uncatalogued seam directory, a stray file and a nested directory are refused.
    #[test]
    fn ct_ws_68_changelog_tree_shape() {
        let s = synth("ct-ws-68-tree");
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

    /// CT-WS-68: 0.10 sorts after 0.9; within a version, slugs sort (the migration's two-digit ordinals).
    #[test]
    fn ct_ws_68_canonical_order() {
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

    /// CT-WS-68: two out-of-order merges (0.48 lands, then 0.46) give the block order 0.46, 0.48 and stamp 0.48.
    #[test]
    fn ct_ws_68_out_of_order_merge() {
        let s = synth("ct-ws-68-ooo");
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

    /// CT-WS-68 C4: hand-edited, invented, reordered and duplicate rows, and malformed markers, are refused; the
    /// consistent fixture passes with no warning.
    #[test]
    fn ct_ws_68_block_rules() {
        let s = synth("ct-ws-68-block");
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

    /// CT-WS-68 C5: the Version row equals the highest version in the block.
    #[test]
    fn ct_ws_68_version_row_is_the_block_max() {
        let s = synth("ct-ws-68-c5");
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

    /// CT-WS-68 C6: a fragment not in the block is a pending warning, never an error.
    #[test]
    fn ct_ws_68_pending_is_a_warning() {
        let s = synth("ct-ws-68-c6");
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
    fn ct_ws_68_unmigrated_document() {
        let s = synth("ct-ws-68-unmigrated");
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

    /// CT-WS-68: the spec's kind set is closed, and every entry names its value.
    #[test]
    fn ct_ws_68_spec_kinds_closed() {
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
    fn ct_ws_68_changelog_tree_is_not_a_document() {
        let s = synth("ct-ws-68-walk");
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
    fn ct_ws_68_version_literals() {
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
    fn ct_ws_68_version_literals_real_tree() {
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
                "unused allow-list entry {p}: either its owner's follow-up removed the literal (drop the entry) or a stamp moved the seam past it before the decoupling landed (the literal is now stale; the train's stamp step must stay off until it lands): {f:?}"
            );
        }
    }

    fn apply_plan(s: &Scratch) -> Plan {
        let p = plan(&s.0, &[]).unwrap();
        apply(&s.0, &p).unwrap();
        p
    }

    /// CT-WS-69: a stamp applies the pending fragment to every derived kind, leaves look-alikes alone, and a second
    /// run writes nothing.
    #[test]
    fn ct_ws_69_stamp_applies_and_is_idempotent() {
        let s = synth("ct-ws-69-apply");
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

    /// CT-WS-69: `--seam` limits the stamp; stamp lines name path, line, wanted and present value.
    #[test]
    fn ct_ws_69_select_and_drift_lines() {
        let s = synth("ct-ws-69-select");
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
                == "seam-stamp: stamp schemas/workspace/seam-catalogue.toml:2 want 0.3 have 0.2"),
            "{:?}",
            p.drift
        );
        assert!(
            p.drift.iter().all(|d| d.starts_with("seam-stamp: stamp ")),
            "only pending fragments cause these changes: {:?}",
            p.drift
        );
        assert_eq!(porcelain(&p), p.changes.keys().cloned().collect::<Vec<_>>());
    }

    /// CT-WS-69 labels: a change only the pending fragments cause is `stamp`; a change the committed prefix already
    /// needs (a derived value disagreeing with its Version row, a reordered block) is `drift`, even beside a pending
    /// fragment.
    #[test]
    fn ct_ws_69_stamp_and_drift_labels() {
        let s = synth("ct-ws-69-labels");
        let lib = "crates/nv-stx-s3/src/lib.rs";
        s.w(lib, &s.r(lib).replace("\"0.10\"", "\"0.9\""));
        let p = plan(&s.0, &[]).unwrap();
        assert_eq!(
            p.drift,
            vec![format!("seam-stamp: drift {lib}:3 want 0.10 have 0.9")],
            "DENY: real drift with nothing pending"
        );
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let p = plan(&s.0, &[]).unwrap();
        assert!(
            p.drift
                .contains(&format!("seam-stamp: drift {lib}:3 want 0.11 have 0.9")),
            "drift stays drift beside a pending fragment: {:?}",
            p.drift
        );
        assert!(
            p.drift.contains(
                &"seam-stamp: stamp crates/nv-stx-s3/src/admin.rs:2 want 0.11 have 0.10".to_owned()
            ),
            "PRESERVE: a pending-only change is a stamp: {:?}",
            p.drift
        );
        let doc = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        s.w(lib, &s.r(lib).replace("\"0.9\"", "\"0.10\""));
        let base = s.r(doc);
        s.w(
            doc,
            &base.replace(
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
        );
        let p = plan(&s.0, &[]).unwrap();
        assert!(
            p.drift
                .iter()
                .any(|d| d.starts_with(&format!("seam-stamp: drift {doc}:"))),
            "DENY: a reordered block is drift: {:?}",
            p.drift
        );
    }

    /// CT-WS-69 exits: `--check` is 1 with pending or drift and 0 on a stamped tree; bad input is 3; usage is 2.
    #[test]
    fn ct_ws_69_exits() {
        let s = synth("ct-ws-69-exits");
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
                "version = \"0.11\"",
                "<<<<<<< ours\nversion = \"0.11\"\n=======\nversion = \"0.12\"\n>>>>>>> theirs",
            ),
        );
        assert!(
            s.r(CATALOGUE).contains("<<<<<<< ours"),
            "harness: markers written"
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

    /// CT-WS-69 and R2: `--patch` is deterministic, uses `a/`/`b/` repository-relative paths, applies with
    /// `git apply -p1` on a git copy, and that copy is then stamped. Falsification: the default prefixes do not apply.
    #[test]
    fn ct_ws_69_patch_round_trip() {
        let s = synth("ct-ws-69-patch");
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
        let pf = s.0.join("../nvstx-ct-ws-69-patch.patch");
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

    /// CT-WS-69 derived-spec coverage: every line a stamp changes is derived (seam-derived.toml), and differs only in
    /// version and digest tokens (an oracle independent of the spec). Falsification: a non-derived line is caught.
    #[test]
    fn ct_ws_69_derived_spec_coverage() {
        let s = synth("ct-ws-69-cover");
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

    /// CT-WS-69 (R1): no entry matches a wire or format version line of the tree (every version-bearing line under
    /// `schemas/` that is not a seam-version header, and `schemas/rpc/features.toml`); positive control: the headers do.
    #[test]
    fn ct_ws_69_wire_versions_never_derived() {
        let root = crate::root();
        let spec = spec();
        let ver = Regex::new(r"(?i)version|\bv\d|minor|major").unwrap();
        let num = Regex::new(r"\d+\.\d+|\bv\d+\b|\b\d+\b").unwrap();
        let mut corpus = 0;
        let mut headers = 0;
        let mut fixtures = 0;
        for p in walk(&root.join("schemas")) {
            let path = rel(&root, &p);
            let Ok(text) = read(&p) else { continue };
            let hits = spec.hits(&path, &text);
            for (i, l) in text.lines().enumerate() {
                // the .nvx expect files' fixture form: only the seam_version value is derived (token level), located
                // here with str::find, independently of the spec's regex; the rest of the line stays in the corpus.
                // The same text anywhere else (a comment quoting the form) takes the wire checks below: no hit.
                let blanked;
                let in_dir = path.starts_with(&format!("{NVX_FIXTURES}/"));
                let l = match nvx_seam_version_span(l).filter(|_| in_dir) {
                    Some((a, b)) => {
                        let on: Vec<&Hit> = hits.iter().filter(|h| h.line == i).collect();
                        assert_eq!(on.len(), 1, "{path}:{}: one derived value: {on:?}", i + 1);
                        assert_eq!(
                            (on[0].start, on[0].end, on[0].group.as_str()),
                            (a, b, "version"),
                            "{path}:{}: the derived span is the seam_version value",
                            i + 1
                        );
                        fixtures += 1;
                        blanked = format!("{}X{}", &l[..a], &l[b..]);
                        corpus += 1;
                        for e in spec
                            .entries
                            .iter()
                            .filter(|e| e.kind != "catalogue" && e.kind != "changelog-block")
                        {
                            assert!(
                                !e.line.as_ref().is_some_and(|r| r.is_match(&blanked)),
                                "{path}:{}: {} regex matches the fixture line beyond seam_version: {blanked}",
                                i + 1,
                                e.kind
                            );
                        }
                        continue;
                    }
                    None => l,
                };
                let is_header = l.contains("x-nv-stx-seam-version");
                // the catalogue's own `version =` lines are the seam versions (kind catalogue), not wire versions
                let wire = path == "schemas/rpc/features.toml"
                    || (path != CATALOGUE && ver.is_match(l) && num.is_match(l));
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
        // positive control for the fixture form: every SEAM-19 expect file, counted by listing the directory
        let want = std::fs::read_dir(root.join(NVX_FIXTURES))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".expect.json") && n != "policies.expect.json")
            .count();
        assert!(want > 100, "the .nvx fixture set is missing ({want})");
        assert_eq!(
            fixtures, want,
            "every .nvx expect file's seam_version is derived"
        );
    }

    /// The SEAM-19 `.nvx` expect files (seam-derived.toml's fixture form).
    const NVX_FIXTURES: &str = "schemas/formats/fixtures/artifact";

    /// The byte span of the `seam_version` value on a fixture-form line (`"seam":"SEAM-NN","seam_version":"X.Y"`),
    /// found with `str::find` (an oracle independent of the spec's regex).
    fn nvx_seam_version_span(l: &str) -> Option<(usize, usize)> {
        const SEAM: &str = "\"seam\":\"SEAM-";
        const KEY: &str = "\",\"seam_version\":\"";
        let a = l.find(SEAM)? + SEAM.len();
        let k = l[a..].find(KEY)?;
        if k != 2 {
            return None;
        }
        let start = a + k + KEY.len();
        let len = l[start..].find('"')?;
        Some((start, start + len))
    }

    /// CT-WS-69, the fixture form (SEAM-01 0.61): a hand bump of an expect file's seam_version is a derived edit and
    /// drift; a new expect file at the stamped version and a regenerated one (other content, same version) are not;
    /// only the seam_version value of a fixture-form line under the fixture directory is derived.
    #[test]
    fn ct_ws_69_nvx_fixture_form() {
        let spec = spec();
        let x = format!("{NVX_FIXTURES}/x.expect.json");
        let line = |runs: &str, v: &str| {
            format!(
                "{{\"description\":\"d\",\"runs\":[{runs}],\"schema\":\"nv-stx.fixture.nvx-expect.v1\",\"seam\":\"SEAM-07\",\"seam_version\":\"{v}\",\"unidata_version\":\"15.1.0\"}}\n"
            )
        };
        // hits: exactly the value, at the span str::find gives; the other version-looking tokens never
        let l = line("{\"step\":5}", "0.10");
        let h = spec.hits(&x, &l);
        assert_eq!(h.len(), 1, "{h:?}");
        assert_eq!(
            (h[0].start, h[0].end, h[0].seam.as_deref()),
            (
                nvx_seam_version_span(&l).unwrap().0,
                nvx_seam_version_span(&l).unwrap().1,
                Some("SEAM-07")
            )
        );
        for (p, t, why) in [
            (
                x.as_str(),
                "{\"format_version\":\"1.2\",\"seam\":\"SEAM-07\",\"schema_version\":\"1.3\"}\n",
                "another version key",
            ),
            (
                "schemas/formats/fixtures/other/x.expect.json",
                l.as_str(),
                "outside the fixture directory",
            ),
            (
                x.as_str(),
                "{\"a\":1}\n{\"seam\":\"SEAM-07\",\"seam_version\":\"0.10\"}\n",
                "beyond line 1",
            ),
        ] {
            assert!(
                spec.hits(p, t).is_empty(),
                "DENY ({why}): {:?}",
                spec.hits(p, t)
            );
        }
        // derived_edits: DENY the hand bump, PRESERVE a new file at the base version and a regenerated file
        let s = synth("ct-ws-69-nvx");
        s.w(&x, &line("{\"step\":5}", "0.10"));
        let base = snapshot(&s);
        let mut head = base.clone();
        head.insert(x.clone(), line("{\"step\":5}", "0.11"));
        let e = derived_edits(&spec, &base, &head);
        assert!(
            e.iter().any(|e| e.path == x && e.kind == "schema-header"),
            "DENY the hand bump: {e:?}"
        );
        let mut head = base.clone();
        head.insert(x.clone(), line("{\"step\":6}", "0.10"));
        head.insert(
            format!("{NVX_FIXTURES}/y.expect.json"),
            line("{\"step\":7}", "0.10"),
        );
        let e = derived_edits(&spec, &base, &head);
        assert!(e.is_empty(), "PRESERVE: {e:?}");
        // the stamp: a committed hand bump is drift (seam-stamp --check), the stamped version is written back
        let p = plan_with(&s.0, &[], false).unwrap();
        assert!(!p.drift.iter().any(|d| d.contains(&x)), "{:?}", p.drift);
        s.w(&x, &line("{\"step\":5}", "0.11"));
        let p = plan_with(&s.0, &[], false).unwrap();
        assert!(
            p.drift.iter().any(|d| d.contains(&x)),
            "DENY: a hand-bumped seam_version is drift: {:?}",
            p.drift
        );
        assert_eq!(p.changes[&x], line("{\"step\":5}", "0.10"));
    }

    /// CT-WS-69 (A3): DENY a Version-row bump, a schema-header bump, a SEAM_VERSION bump and a hand-edited block row;
    /// PRESERVE a new fragment, regenerated codegen outputs, a new schema file at the base version and a new crate.
    #[test]
    fn ct_ws_69_derived_edits() {
        let s = synth("ct-ws-69-edits");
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
        // Regenerated codegen outputs (governed by `codegen --check`, never derived edits), each a base/head pair:
        // - a body change under the digest-free line 1 (no spec hit at all);
        // - the move from the earlier digest-carrying line 1 to the digest-free one, as every output takes it once (the
        //   base line is a `codegen-hash` hit, the head line none);
        // - id_kinds.rs line 2, the one body line that embeds a seam version (a `codegen-hash` `version` hit both sides).
        let x = "crates/nv-stx-s3/src/generated/x.rs";
        let y = "crates/nv-stx-s3/src/generated/y.rs";
        let id = "crates/nv-stx-types/src/generated/id_kinds.rs";
        let line1 = "// @generated by g 1; source: s";
        let digests = format!(
            "// @generated by g 1; source: s sha256:{}; output sha256:{}",
            "c".repeat(64),
            "d".repeat(64)
        );
        let id_kinds = |v: &str| {
            format!(
                "// @generated by dm-registry 1; source: schemas/records/dm/id-kinds.v1.json\n// The ID-kind registry of SEAM-02 §3.2, generated from schemas/records/dm/id-kinds.v1.json (SEAM-02 {v}). Included by `id.rs`\nbody\n"
            )
        };
        let mut base2 = base.clone();
        base2.insert(x.into(), format!("{line1}\nbody\n"));
        base2.insert(y.into(), format!("{digests}\nbody\n"));
        base2.insert(id.into(), id_kinds("0.27"));
        head.insert(x.into(), format!("{line1}\nbody, regenerated\n"));
        head.insert(y.into(), format!("{line1}\nbody\n"));
        head.insert(id.into(), id_kinds("0.28"));
        // not vacuous: the base form of y and both forms of id_kinds.rs are codegen-hash hits derived_edits must skip
        let kinds = |p: &str, t: &str| -> Vec<String> {
            spec.hits(p, t).into_iter().map(|h| h.kind).collect()
        };
        assert_eq!(kinds(y, &base2[y]), ["codegen-hash", "codegen-hash"]);
        assert!(kinds(y, &head[y]).is_empty() && kinds(x, &head[x]).is_empty());
        assert_eq!(kinds(id, &base2[id]), ["codegen-hash"]);
        assert_eq!(kinds(id, &head[id]), ["codegen-hash"]);
        let e = derived_edits(&spec, &base2, &head);
        assert!(e.is_empty(), "PRESERVE: {e:?}");
    }

    /// CT-WS-69 (A4): a pure stamp diff needs no verification manifest; the same diff plus one non-derived line does.
    #[test]
    fn ct_ws_69_pure_stamp_manifest_exemption() {
        let s = synth("ct-ws-69-a4");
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

    /// CT-WS-69 (A4, the I/O half `ci` calls): against a real base revision, a stamp-only working tree is a pure stamp;
    /// one more non-derived line, or a fragment file, is not. `--derived-edits` lists the stamp's edits (exit 1).
    #[test]
    fn ct_ws_69_pure_stamp_against_git_base() {
        let s = synth("ct-ws-69-a4-git");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert!(sh(&s.0, &["init", "-q", "-b", "main"]).status.success());
        assert!(sh(&s.0, &["add", "-A"]).status.success());
        assert!(sh(&s.0, &["commit", "-q", "-m", "base"]).status.success());
        let p = apply_plan(&s);
        let changed: Vec<String> = p.changes.keys().cloned().collect();
        assert!(pure_stamp_change(&s.0, "HEAD", &changed), "PRESERVE");
        let a = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(
            !run_stamp(&s.0, &a(&["--derived-edits", "HEAD"])).unwrap(),
            "the stamp's own edits are derived edits (the train exempts only its stamp PR)"
        );
        let k = "crates/nv-stx-s3/src/lib.rs";
        s.w(k, &format!("{}// more\n", s.r(k)));
        assert!(
            !pure_stamp_change(&s.0, "HEAD", &changed),
            "DENY: one more line"
        );
        s.w(k, &p.changes[k]);
        let mut with_frag = changed.clone();
        with_frag.push(fragment_path("SEAM-07", "0.12", "01-x"));
        s.w(
            &with_frag[with_frag.len() - 1],
            &format!("{}\n", row("0.12", "x")),
        );
        assert!(
            !pure_stamp_change(&s.0, "HEAD", &with_frag),
            "DENY: a new file"
        );
        assert!(
            run_stamp(&s.0, &a(&["--derived-edits", "no-such-rev"])).is_err(),
            "an unknown revision is an error, never a pass"
        );
    }

    /// CT-WS-69 (A5, option (a)): dist refuses drift and only notes pending fragments, at every profile; package-core
    /// (strict) refuses both.
    #[test]
    fn ct_ws_69_dist_gate() {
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
        let s = synth("ct-ws-69-a5");
        assert_eq!(stamp_state(&s.0), StampState::Clean);
        assert!(strict_check(&s.0).is_ok());
        assert_eq!(
            dist_gate(&s.0),
            Ok(None),
            "PRESERVE: dist on a stamped tree"
        );
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert_eq!(stamp_state(&s.0), StampState::Pending(1));
        assert!(
            strict_check(&s.0).is_err(),
            "DENY: package-core with a pending fragment"
        );
        assert_eq!(
            dist_gate(&s.0),
            Ok(Some("dist: stamps pending: 1".into())),
            "PRESERVE: dist only notes a pending fragment (any profile)"
        );
        s.w(
            "crates/nv-stx-s3/src/lib.rs",
            &s.r("crates/nv-stx-s3/src/lib.rs")
                .replace("\"0.10\"", "\"0.9\""),
        );
        assert!(
            matches!(stamp_state(&s.0), StampState::Drift(_)),
            "drift beside a pending fragment"
        );
        assert!(dist_gate(&s.0).is_err(), "DENY: dist on a drifting tree");
        assert!(strict_check(&s.0).is_err());
    }

    /// CT-WS-69 (CT-WS-16 exemption, token level): a stamp-only change is pure; a derived line extended with code, a
    /// derived-shaped line inserted or deleted, and trailing text after a schema-header comment are not.
    #[test]
    fn ct_ws_69_pure_stamp_is_token_level() {
        let s = synth("ct-ws-69-token");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let p = plan(&s.0, &[]).unwrap();
        let base: Tree = p.changes.keys().map(|k| (k.clone(), s.r(k))).collect();
        let spec = spec();
        assert!(
            only_derived_changes(&spec, &base, &p.changes),
            "PRESERVE: the stamp"
        );
        let lib = "crates/nv-stx-s3/src/lib.rs";
        let admin = "crates/nv-stx-s3/src/admin.rs";
        let yaml = "schemas/s3/c.v1.yaml";
        let decl = "pub const SEAM_VERSION: &str = \"0.11\";";
        assert!(p.changes[lib].contains(decl), "harness");
        let mutants: Vec<(&str, String, &str)> = vec![
            (
                lib,
                p.changes[lib].replace(
                    decl,
                    &format!("{decl} pub fn backdoor() -> bool {{ true }}"),
                ),
                "code after a derived line",
            ),
            (
                lib,
                p.changes[lib].replace(decl, &format!("{decl}\n{decl}")),
                "a derived-shaped line inserted",
            ),
            (
                admin,
                p.changes[admin]
                    .lines()
                    .filter(|l| !l.contains("ADMIN_SEAM_VERSION"))
                    .map(|l| format!("{l}\n"))
                    .collect(),
                "a derived line deleted",
            ),
            (
                yaml,
                p.changes[yaml].replace(
                    "# x-nv-stx-seam-version: 0.11",
                    "# x-nv-stx-seam-version: 0.11 trailing",
                ),
                "trailing text after a schema-header comment",
            ),
        ];
        for (path, text, why) in mutants {
            assert_ne!(
                &text, &p.changes[path],
                "harness: the mutant changes {path}"
            );
            let mut head = p.changes.clone();
            head.insert(path.into(), text);
            assert!(!only_derived_changes(&spec, &base, &head), "DENY: {why}");
        }
        let doc = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        let mut head = p.changes.clone();
        head.insert(doc.into(), p.changes[doc].replace(TABLE_RULE, "|--|--|--|"));
        assert!(
            !only_derived_changes(&spec, &base, &head),
            "DENY: the block's table rule edited"
        );
        let mut head = p.changes.clone();
        head.insert(
            doc.into(),
            p.changes[doc].replace(END_MARKER, &format!("not a row\n{END_MARKER}")),
        );
        assert!(
            !only_derived_changes(&spec, &base, &head),
            "DENY: a non-row line in the block"
        );
    }

    /// CT-WS-16 with a non-ASCII path: ci's changed-file list names it raw (git quotes it otherwise), the pure-stamp
    /// check reads it in both trees, and a path missing from both (a quoted name) is never pure.
    #[test]
    fn ct_ws_69_pure_stamp_non_ascii_and_missing_paths() {
        let s = synth("ct-ws-69-quoted");
        let odd = "schemas/s3/\u{e9}t\u{e9}.v1.yaml";
        s.w(
            odd,
            "# x-nv-stx-seam: SEAM-07\n# x-nv-stx-seam-version: 0.10\nopenapi: 3.1.0\n",
        );
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        assert!(sh(&s.0, &["init", "-q", "-b", "main"]).status.success());
        assert!(sh(&s.0, &["add", "-A"]).status.success());
        assert!(sh(&s.0, &["commit", "-q", "-m", "base"]).status.success());
        apply_plan(&s);
        let changed = crate::ci::changed_files(&s.0, "HEAD");
        assert!(
            changed.iter().any(|p| p == odd),
            "raw name listed: {changed:?}"
        );
        assert!(
            changed.iter().all(|p| !p.starts_with('"')),
            "no quoted name: {changed:?}"
        );
        assert!(pure_stamp_change(&s.0, "HEAD", &changed), "PRESERVE");
        let mut quoted = changed.clone();
        quoted.push("\"schemas/s3/\\303\\251t\\303\\251.v1.yaml\"".into());
        assert!(
            !pure_stamp_change(&s.0, "HEAD", &quoted),
            "DENY: a path in neither tree"
        );
        s.w(odd, &format!("{}extra: 1\n", s.r(odd)));
        assert!(
            !pure_stamp_change(&s.0, "HEAD", &changed),
            "DENY: a non-derived line in it"
        );
        let z = git_paths_z(&s.0, &["diff", "--name-only", "HEAD"]).unwrap();
        assert!(z.iter().any(|p| p == odd), "{z:?}");
    }

    /// render_patch's scratch directories are new, distinct and private.
    #[test]
    fn unique_tmp_dirs() {
        use std::os::unix::fs::PermissionsExt;
        let a = unique_tmp_dir("nvstx-unique-tmp-test").unwrap();
        let b = unique_tmp_dir("nvstx-unique-tmp-test").unwrap();
        assert_ne!(a, b);
        for d in [&a, &b] {
            let m = std::fs::metadata(d).unwrap().permissions().mode() & 0o777;
            assert_eq!(m, 0o700, "{}", d.display());
            std::fs::remove_dir(d).unwrap();
        }
    }

    /// R2: check-seams runs the version checks on the stamped view, so a fragment whose stamp would leave a broken tree
    /// fails its own PR. Here a one-line JSON schema, whose header check-schemas reads but no spec line matches (the
    /// JSON header entry takes one key per line), would stay behind. A version-carrying constant the spec cannot see
    /// (`pub(crate)`) is caught earlier, on the committed tree, by the version-literal check.
    #[test]
    fn ct_ws_69_stamped_view_checked() {
        let s = synth("ct-ws-69-r2");
        let pkgs = synth_pkgs(&s);
        let mut f = Findings::default();
        check_seams(&s.0, &pkgs, &cat_of(&s), &mut f);
        assert!(f.ok(), "PRESERVE: {f:?}");
        let min = "schemas/s3/min.v1.schema.json";
        s.w(
            min,
            "{\"x-nv-stx-seam\":\"SEAM-07\",\"x-nv-stx-seam-version\":\"0.10\",\"type\":\"object\"}\n",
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
        assert!(f.has("stamped view") && f.has(min), "DENY: {f:?}");
        assert!(f.warnings.iter().any(|w| w.contains("pending")), "{f:?}");
        s.rm(min);
        let admin = "crates/nv-stx-s3/src/admin.rs";
        s.w(
            admin,
            "pub(crate) const ADMIN_SEAM_VERSION: &str = \"0.10\";\n",
        );
        let mut f = Findings::default();
        check_seams(&s.0, &pkgs, &cat_of(&s), &mut f);
        assert!(
            f.has(&format!("{admin}:1")),
            "DENY on the committed tree: {f:?}"
        );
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

    /// CT-WS-69 on a copy of the real tree (migrated in memory when it is not yet): one synthetic fragment per seam, a
    /// stamp, then (1) every changed line is derived and differs only in version and digest tokens, (2) the stamped
    /// view passes check-schemas, the catalogue, SEAM_VERSION and codegen checks, (3) a second stamp writes nothing.
    /// The real tree may already hold pending fragments (a seam PR adds one and the stamp PR applies it after the
    /// merge), so the pending set must be exactly the tree's own plus one synthetic fragment per seam.
    #[test]
    fn ct_ws_69_real_tree_stamp_dry_run() {
        let root = crate::root();
        let s = Scratch::new("ct-ws-69-real");
        copy_real_tree(&root, &s);
        let cat = cat_of(&s);
        // one real-shaped pending fragment (not a `99-dry-run` one), so the baseline below is never `{}` against `{}`
        // on a freshly stamped tree
        let e0 = &cat.seam[0];
        let v0 = Version::parse(&e0.version).unwrap();
        let next0 = format!("{}.{}", v0.major, v0.minor + 1);
        let probe = fragment_path(&e0.id, &next0, "01-baseline-probe");
        assert!(
            !s.0.join(&probe).exists(),
            "the probe fragment collides with a real one"
        );
        s.w(&probe, &format!("{}\n", row(&next0, "baseline probe")));
        let before: BTreeSet<String> = plan(&s.0, &[]).unwrap().pending.into_iter().collect();
        // an independent baseline (nv-stx5's review of #632): the fragment files whose row is not in their seam's
        // block, found by reading the files and the blocks directly, so plan() dropping a real fragment is caught
        assert_eq!(before, unapplied_fragments(&s, &cat), "plan's pending set");
        assert!(before.contains(&probe), "the probe fragment is pending");
        let mut want = before.clone();
        for e in &cat.seam {
            let v = Version::parse(&e.version).unwrap();
            let next = format!("{}.{}", v.major, v.minor + 1);
            let path = fragment_path(&e.id, &next, "99-dry-run");
            s.w(&path, &format!("{}\n", row(&next, "dry run")));
            assert!(
                want.insert(path),
                "a synthetic fragment collides with a real one"
            );
        }
        let p = plan(&s.0, &[]).unwrap();
        assert_eq!(p.pending.len(), before.len() + cat.seam.len());
        assert_eq!(p.pending.iter().cloned().collect::<BTreeSet<_>>(), want);
        let base: Tree = p.changes.keys().map(|k| (k.clone(), s.r(k))).collect();
        assert!(only_derived_changes(&spec(), &base, &p.changes), "coverage");
        assert_tokens_only(&spec(), &base, &p.changes);
        assert!(
            p.changes
                .contains_key("crates/nv-stx-types/src/generated/id_kinds.rs")
        );
        // Line 1 of a generated output names no digest, so a stamp changes an output exactly when its body embeds a
        // seam version: the outputs with a `codegen-hash` `version` line in the spec (today id_kinds.rs line 2, asserted
        // above), and line 1 of every changed output stays as it was. Every generator other than the
        // UNSTAMPED_SOURCE_GENERATORS reads a stamped source, so its unchanged outputs are a fact of the re-run on the
        // stamped view (stamped_view_findings below compares them byte for byte), not of a skipped generator. A
        // generator in UNSTAMPED_SOURCE_GENERATORS reads a source with no seam-version header: the stamp changes
        // neither the source nor the output, and a stamp that ever does means the exemption is stale.
        let before = View::new(&s.0);
        for (name, dir, src) in VIEW_GENERATORS {
            let stamped = !UNSTAMPED_SOURCE_GENERATORS.contains(&name);
            assert_eq!(
                p.changes.contains_key(src),
                stamped,
                "{name}: the stamp's change of {src} (UNSTAMPED_SOURCE_GENERATORS is stale if it is listed there)"
            );
            let outs = before.files_under(dir);
            assert!(!outs.is_empty(), "{name}: no committed output under {dir}");
            for out in outs {
                let text = before.read(&out).unwrap();
                let embeds = spec()
                    .hits(&out, &text)
                    .iter()
                    .any(|h| h.kind == "codegen-hash" && h.group == "version");
                assert_eq!(
                    p.changes.contains_key(&out),
                    stamped && embeds,
                    "{out}: a stamp changes a generated output iff its body embeds a seam version"
                );
                if let Some(new) = p.changes.get(&out) {
                    assert_eq!(
                        new.lines().next(),
                        text.lines().next(),
                        "{out}: line 1 changed under a stamp"
                    );
                }
            }
        }
        // the fixture form: every SEAM-19 .nvx expect file carries the stamped SEAM-19 version after the stamp
        let stamped_19 = format!("\"seam_version\":\"{}\"", p.stamped["SEAM-19"]);
        let expects: Vec<String> = std::fs::read_dir(root.join(NVX_FIXTURES))
            .unwrap()
            .filter_map(|e| e.ok()?.file_name().into_string().ok())
            .filter(|n| n.ends_with(".expect.json") && n != "policies.expect.json")
            .map(|n| format!("{NVX_FIXTURES}/{n}"))
            .collect();
        assert!(expects.len() > 100, "the .nvx fixture set is missing");
        for k in &expects {
            assert!(
                p.changes.get(k).is_some_and(|t| t.contains(&stamped_19)),
                "{k}: not stamped to {stamped_19}"
            );
        }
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

    /// The stamp re-runs exactly codegen's generators, and each one yields its outputs on the real tree's view: a
    /// generator codegen registers but the stamp skips goes unchecked on the stamped view, and leaves a stale output
    /// after a stamp if its body embeds a seam version (CT-WS-13).
    #[test]
    fn the_stamp_reruns_every_codegen_generator() {
        let stamp: BTreeSet<(&str, &str)> =
            VIEW_GENERATORS.iter().map(|(n, d, _)| (*n, *d)).collect();
        let codegen: BTreeSet<(&str, &str)> = crate::codegen::GENERATORS
            .iter()
            .map(|g| (g.name, g.out_dir))
            .collect();
        assert_eq!(stamp, codegen);
        let root = crate::root();
        let view = View::new(&root);
        let mut errs = Vec::new();
        let outputs = generate_on(&view, &mut errs);
        assert!(errs.is_empty(), "{errs:?}");
        for (name, dir, _) in VIEW_GENERATORS {
            assert!(
                outputs
                    .iter()
                    .any(|(p, _)| p.starts_with(&format!("{dir}/"))),
                "{name} yields no output on the view"
            );
        }
        // The source column: view_findings skips a generator whose source is absent from the view, so a wrong path
        // would silently drop that generator's stamped-view compare. The oracle is codegen's own run of each
        // generator: line 1 of every output it renders names the source it was derived from.
        for g in crate::codegen::GENERATORS {
            let Some((_, _, src)) = VIEW_GENERATORS.iter().find(|(n, _, _)| *n == g.name) else {
                panic!("{} is not in VIEW_GENERATORS", g.name);
            };
            assert!(
                view.read_opt(src).is_some(),
                "{}: source {src} is absent from the view",
                g.name
            );
            let mut theirs = (g.generate)(&root).unwrap();
            // an extra output outside out_dir (a JSON document) carries no line-1 header; it is compared below
            let sources: BTreeSet<String> = theirs
                .iter()
                .filter(|(p, _)| !g.extra_outputs.contains(&p.as_str()))
                .map(|(p, t)| {
                    let line1 = t.lines().next().unwrap_or_default();
                    let (_, _, src) = crate::codegen::parse_header(line1)
                        .unwrap_or_else(|| panic!("{p}: line 1 names no source: {line1}"));
                    src.to_owned()
                })
                .collect();
            assert!(
                sources.contains(*src),
                "{}: VIEW_GENERATORS names source {src}, but codegen's outputs name {sources:?}",
                g.name
            );
            // The source is the file that gates the branch, not merely one of its inputs: on a view holding only that
            // file, generate_on runs this generator (its outputs, or its error).
            let empty = root.join("target/nvstx-view-generators-no-such-root");
            assert!(!empty.exists(), "{} exists", empty.display());
            let mut alone = View::new(&empty);
            alone.set(src, view.read(src).unwrap());
            let mut alone_errs = Vec::new();
            let woke = generate_on(&alone, &mut alone_errs);
            // The error half holds only while every generate_on error names the generator whose branch raised it, as
            // "INV-WS-63: <name> on the stamped view: …" (nv-stx's and nv-stx3's #645 review notes); the assert below
            // keeps that true, so an unnamed error can never stand in for this generator's branch.
            let prefix = |name: &str| format!("INV-WS-63: {name} on the stamped view: ");
            for e in &alone_errs {
                assert!(
                    crate::codegen::GENERATORS
                        .iter()
                        .any(|o| e.starts_with(&prefix(o.name))),
                    "{}: a generate_on error names no generator: {e}",
                    g.name
                );
            }
            assert!(
                woke.iter()
                    .any(|(p, _)| p.starts_with(&format!("{}/", g.out_dir)))
                    || alone_errs.iter().any(|e| e.starts_with(&prefix(g.name))),
                "{}: {src} alone does not run its generate_on branch (not the gating source)",
                g.name
            );
            // generate_on's hand-written branch renders exactly what codegen renders for this generator.
            let mut ours: Vec<(String, String)> = outputs
                .iter()
                .filter(|(p, _)| {
                    p.starts_with(&format!("{}/", g.out_dir))
                        || g.extra_outputs.contains(&p.as_str())
                })
                .cloned()
                .collect();
            ours.sort();
            theirs.sort();
            assert_eq!(
                ours, theirs,
                "{}: generate_on and codegen disagree on the real tree",
                g.name
            );
        }
    }

    /// Every fragment file of the scratch tree whose row (its one line) is not a row of its seam's Changelog block, as
    /// a repository path. Reads the directory and the documents directly, never `plan`, so it is independent of
    /// `plan`'s pending selection. It is not independent of block parsing: it shares `find_block`, `CHANGELOG_DIR` and
    /// the catalogue with `plan`, so a `find_block` defect that dropped a row would be reported the same by both; the
    /// test's later idempotence and stamped-view asserts partly cover that.
    fn unapplied_fragments(s: &Scratch, cat: &Catalogue) -> BTreeSet<String> {
        let mut out = BTreeSet::new();
        for e in &cat.seam {
            let dir = s.0.join(CHANGELOG_DIR).join(&e.id);
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            let block = find_block(&e.id, &s.r(&e.doc))
                .unwrap()
                .unwrap_or_else(|| panic!("{} has no Changelog block", e.doc));
            for f in entries {
                let name = f.unwrap().file_name().into_string().unwrap();
                if !name.ends_with(".md") {
                    continue;
                }
                let path = format!("{CHANGELOG_DIR}/{}/{name}", e.id);
                let text = s.r(&path);
                if !block.rows.iter().any(|r| r == text.trim_end_matches('\n')) {
                    out.insert(path);
                }
            }
        }
        out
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
                if (r.contains("/fixtures/") && !r.starts_with("schemas/"))
                    || r.starts_with("PLANS/architecture/seams/README")
                {
                    continue;
                }
                // every codegen output, named by its directory: since line 1 carries no digest, most outputs hold no
                // derived line, yet the stamp's re-run compares each of them
                let keep = r.starts_with("PLANS/architecture/seams/")
                    || r.starts_with("schemas/")
                    || r.ends_with("/Cargo.toml")
                    || VIEW_GENERATORS
                        .iter()
                        .any(|(_, d, _)| r.starts_with(&format!("{d}/")))
                    || (spec.touches(&r) && read(&p).is_ok_and(|t| !spec.hits(&r, &t).is_empty()));
                if keep {
                    paths.push(r);
                }
            }
        }
        for r in paths {
            let to = s.0.join(&r);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(root.join(&r), to).unwrap();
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
