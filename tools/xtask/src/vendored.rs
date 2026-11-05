//! Vendored third-party Rust source under `vendor/rust/` (SEAM-01 §3.1, §3.14; INV-WS-51; CT-WS-46).
//!
//! A vendored crate is third-party: it is outside the first-party layer, seam-metadata, `forbid(unsafe_code)` and
//! lint checks (the workspace model never lists it as a first-party package), and instead it must be registered in
//! `schemas/workspace/vendored.toml` with an exact pin (upstream commit and tree digest), be used only by its listed
//! consumers, record its upstream commit date (provenance only; no minimum age, D30), declare native code, and have
//! no unresolved RustSec advisory. cargo-deny covers its crates.io dependencies and `bans` wrappers, but not
//! advisories of path packages (qualified 1 November 2026, cargo-deny 0.20.2), so the advisory match is done here
//! against the advisory database cargo-deny fetched.

use crate::util::{Findings, read, rel, sha256_hex, walk_all};
use crate::workspace::{VENDOR_RUST, Workspace};
use anyhow::{Context, Result};
use serde::Deserialize;
use std::cmp::Ordering;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// Registry file.
pub const REGISTRY: &str = "schemas/workspace/vendored.toml";
/// Directory inside a vendored tree that holds nv-stx bookkeeping (patch series); excluded from the tree digest.
pub const BOOKKEEPING: &str = ".nv-stx";

/// `schemas/workspace/vendored.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    /// One entry per vendored upstream tree.
    #[serde(default)]
    pub tree: Vec<Tree>,
}

/// One vendored upstream tree.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct Tree {
    /// Repository-relative directory, `vendor/rust/<upstream-name>-<short-rev>`.
    pub path: String,
    /// Upstream repository URL.
    pub upstream: String,
    /// Full upstream commit SHA (40 lower-case hex).
    pub commit: String,
    /// Upstream commit date, `YYYY-MM-DD` (UTC).
    pub commit_date: String,
    /// SPDX licence expression of the vendored crates.
    pub license: String,
    /// sha256 over the tree as committed (see [`tree_sha256`]).
    pub tree_sha256: String,
    /// Package names in the tree that the workspace may resolve.
    pub crates: Vec<String>,
    /// First-party crates allowed to depend on these crates directly.
    pub consumers: Vec<String>,
    /// The tree contains a build script or C/C++ source (INV-WS-44).
    pub native: bool,
    /// Why it is vendored (an OD or WP reference).
    pub reason: String,
    /// Patch series applied on top of the upstream commit (files under `.nv-stx/patches/`).
    #[serde(default)]
    pub patches: Vec<String>,
    /// Reviewed dispositions of RustSec advisories that affect a vendored crate.
    #[serde(default)]
    pub advisory_dispositions: Vec<Disposition>,
}

/// A reviewed disposition of one advisory.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Disposition {
    /// `RUSTSEC-YYYY-NNNN`.
    pub id: String,
    /// Why the advisory does not apply or is accepted.
    pub reason: String,
}

impl Registry {
    /// Parses registry text.
    pub fn parse(text: &str) -> Result<Registry> {
        toml::from_str(text).context("parsing schemas/workspace/vendored.toml")
    }
    /// Loads the committed registry (required to exist).
    pub fn load(root: &Path) -> Result<Registry> {
        Registry::parse(&read(&root.join(REGISTRY))?)
    }
    /// The tree that registers `name` at `dir`.
    fn tree_of(&self, root: &Path, name: &str, dir: &Path) -> Option<&Tree> {
        self.tree
            .iter()
            .find(|t| t.crates.iter().any(|c| c == name) && dir.starts_with(root.join(&t.path)))
    }
}

/// Digest of a vendored tree: sha256 over sorted lines `relpath\0sha256(file)\n` for every file under `dir` except
/// the `.nv-stx/` bookkeeping directory (paths relative to `dir`, `/` separators).
pub fn tree_sha256(dir: &Path) -> Result<String> {
    let mut lines = Vec::new();
    for p in walk_all(dir) {
        let r = rel(dir, &p);
        if r == BOOKKEEPING || r.starts_with(&format!("{BOOKKEEPING}/")) {
            continue;
        }
        let bytes = std::fs::read(&p).with_context(|| format!("reading {}", p.display()))?;
        lines.push(format!("{r}\0{}\n", sha256_hex(&bytes)));
    }
    lines.sort();
    Ok(sha256_hex(lines.concat().as_bytes()))
}

/// Days since 1970-01-01 of a `YYYY-MM-DD` date (proleptic Gregorian), or `None` if malformed.
pub fn days(date: &str) -> Option<i64> {
    let b = date.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let y: i64 = date.get(0..4)?.parse().ok()?;
    let m: i64 = date.get(5..7)?.parse().ok()?;
    let d: i64 = date.get(8..10)?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// A semantic version (major.minor.patch with optional pre-release; build metadata ignored).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    nums: [u64; 3],
    pre: Vec<String>,
}

impl Version {
    /// Parses `1.2.3`, `1.2.3-alpha.1` or `1.2.3+meta`.
    pub fn parse(s: &str) -> Option<Version> {
        let s = s.trim();
        let s = s.split_once('+').map_or(s, |(v, _)| v);
        let (core, pre) = match s.split_once('-') {
            Some((c, p)) => (c, p.split('.').map(str::to_owned).collect()),
            None => (s, Vec::new()),
        };
        let mut it = core.split('.');
        let nums = [
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
            it.next()?.parse().ok()?,
        ];
        if it.next().is_some() {
            return None;
        }
        Some(Version { nums, pre })
    }
}

fn cmp_pre(a: &[String], b: &[String]) -> Ordering {
    match (a.is_empty(), b.is_empty()) {
        (true, true) => return Ordering::Equal,
        (true, false) => return Ordering::Greater, // a release outranks its pre-releases
        (false, true) => return Ordering::Less,
        _ => {}
    }
    for (x, y) in a.iter().zip(b) {
        let o = match (x.parse::<u64>(), y.parse::<u64>()) {
            (Ok(i), Ok(j)) => i.cmp(&j),
            (Ok(_), Err(_)) => Ordering::Less,
            (Err(_), Ok(_)) => Ordering::Greater,
            (Err(_), Err(_)) => x.cmp(y),
        };
        if o != Ordering::Equal {
            return o;
        }
    }
    a.len().cmp(&b.len())
}

impl Ord for Version {
    fn cmp(&self, o: &Self) -> Ordering {
        self.nums
            .cmp(&o.nums)
            .then_with(|| cmp_pre(&self.pre, &o.pre))
    }
}
impl PartialOrd for Version {
    fn partial_cmp(&self, o: &Self) -> Option<Ordering> {
        Some(self.cmp(o))
    }
}

/// One comparator as a half-open range `[lo, hi)`; `None` bounds are unbounded.
#[derive(Debug, Clone)]
struct Range {
    lo: Option<(Version, bool)>, // (bound, inclusive)
    hi: Option<(Version, bool)>,
}

fn v3(n: [u64; 3]) -> Version {
    Version {
        nums: n,
        pre: Vec::new(),
    }
}

/// Parses one comparator (`>= 1.2.3`, `< 0.104.0-alpha.1`, `^0.7`, `~1.2`, `=1.0.0`, bare `1.2` = caret).
fn comparator(s: &str) -> Option<Range> {
    let s = s.trim();
    let (op, rest) = ["<=", ">=", "<", ">", "=", "^", "~"]
        .iter()
        .find_map(|op| s.strip_prefix(op).map(|r| (*op, r.trim())))
        .unwrap_or(("^", s));
    let (core, pre) = match rest.split_once('-') {
        Some((c, p)) => (c, p.split('.').map(str::to_owned).collect::<Vec<_>>()),
        None => (rest, Vec::new()),
    };
    let parts: Vec<u64> = core
        .split('.')
        .map(|x| x.parse().ok())
        .collect::<Option<_>>()?;
    if parts.is_empty() || parts.len() > 3 {
        return None;
    }
    let n = |i: usize| parts.get(i).copied().unwrap_or(0);
    let full = Version {
        nums: [n(0), n(1), n(2)],
        pre,
    };
    // Exclusive upper bound of the partial version (1.2 -> 1.3.0, 1 -> 2.0.0).
    let bump = match parts.len() {
        1 => v3([n(0) + 1, 0, 0]),
        2 => v3([n(0), n(1) + 1, 0]),
        _ => v3([n(0), n(1), n(2) + 1]),
    };
    Some(match op {
        ">=" => Range {
            lo: Some((full, true)),
            hi: None,
        },
        ">" if parts.len() < 3 => Range {
            lo: Some((bump, true)),
            hi: None,
        },
        ">" => Range {
            lo: Some((full, false)),
            hi: None,
        },
        "<" => Range {
            lo: None,
            hi: Some((full, false)),
        },
        "<=" if parts.len() < 3 => Range {
            lo: None,
            hi: Some((bump, false)),
        },
        "<=" => Range {
            lo: None,
            hi: Some((full, true)),
        },
        "=" if parts.len() < 3 => Range {
            lo: Some((full, true)),
            hi: Some((bump, false)),
        },
        "=" => Range {
            lo: Some((full.clone(), true)),
            hi: Some((full, true)),
        },
        "~" => {
            let hi = if parts.len() == 1 {
                v3([n(0) + 1, 0, 0])
            } else {
                v3([n(0), n(1) + 1, 0])
            };
            Range {
                lo: Some((full, true)),
                hi: Some((hi, false)),
            }
        }
        _ => {
            // caret: the left-most non-zero component (of those given) may not change
            let hi = if n(0) > 0 || parts.len() == 1 {
                v3([n(0) + 1, 0, 0])
            } else if n(1) > 0 || parts.len() == 2 {
                v3([0, n(1) + 1, 0])
            } else {
                v3([0, 0, n(2) + 1])
            };
            Range {
                lo: Some((full, true)),
                hi: Some((hi, false)),
            }
        }
    })
}

/// Whether `v` satisfies a requirement (comma-separated comparators, all of which must hold). Pre-release
/// versions are ordered by semver precedence; cargo's extra pre-release opt-in rule is not applied (a vendored
/// crate at a pre-release is matched conservatively, i.e. more ranges can match it).
pub fn matches(req: &str, v: &Version) -> Option<bool> {
    let mut ok = true;
    for c in req.split(',') {
        let r = comparator(c)?;
        if let Some((lo, inc)) = &r.lo {
            ok &= if *inc { v >= lo } else { v > lo };
        }
        if let Some((hi, inc)) = &r.hi {
            ok &= if *inc { v <= hi } else { v < hi };
        }
    }
    Some(ok)
}

/// One RustSec advisory relevant to a crate.
#[derive(Debug, Clone)]
pub struct Advisory {
    /// `RUSTSEC-YYYY-NNNN`.
    pub id: String,
    /// `informational` class (`unmaintained`, `unsound`, `notice`), if any.
    pub informational: Option<String>,
    /// Withdrawn advisories are ignored.
    pub withdrawn: bool,
    /// `[versions] patched`.
    pub patched: Vec<String>,
    /// `[versions] unaffected`.
    pub unaffected: Vec<String>,
}

/// Parses the TOML front matter (between the first two ```` ```toml ```` fences) of a RustSec advisory file.
pub fn parse_advisory(text: &str) -> Option<Advisory> {
    let body = text.split("```toml").nth(1)?.split("```").next()?;
    let v: toml::Table = toml::from_str(body).ok()?;
    let adv = v.get("advisory")?.as_table()?;
    let list = |k: &str| -> Vec<String> {
        v.get("versions")
            .and_then(|x| x.get(k))
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|s| s.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    Some(Advisory {
        id: adv.get("id")?.as_str()?.to_owned(),
        informational: adv
            .get("informational")
            .and_then(|x| x.as_str())
            .map(str::to_owned),
        withdrawn: adv.contains_key("withdrawn"),
        patched: list("patched"),
        unaffected: list("unaffected"),
    })
}

/// Whether `v` is affected by `a` (not withdrawn, and in neither `patched` nor `unaffected`); `None` when a
/// requirement cannot be parsed (reported as an error by the caller: fail closed).
pub fn affected(a: &Advisory, v: &Version) -> Option<bool> {
    if a.withdrawn {
        return Some(false);
    }
    for r in a.patched.iter().chain(&a.unaffected) {
        if matches(r, v)? {
            return Some(false);
        }
    }
    Some(true)
}

/// The advisory database directory: a validated `$NV_STX_ADVISORY_DB`, else the one cargo-deny fetched under
/// `$CARGO_HOME/advisory-dbs/` (or `~/.cargo/advisory-dbs/`). `Ok(None)`: no override and nothing fetched. `Err`: the
/// override is set but is no advisory database.
pub fn advisory_db() -> std::result::Result<Option<PathBuf>, String> {
    advisory_db_from(
        std::env::var_os("NV_STX_ADVISORY_DB"),
        std::env::var_os("CARGO_HOME"),
        std::env::var_os("HOME"),
    )
}

/// [`advisory_db`] over explicit environment values (no `std::env::set_var` in tests: it is `unsafe` in edition
/// 2024, and xtask forbids `unsafe`).
pub fn advisory_db_from(
    env_db: Option<OsString>,
    cargo_home: Option<OsString>,
    home: Option<OsString>,
) -> std::result::Result<Option<PathBuf>, String> {
    if let Some(p) = env_db {
        // SEAM-01 INV-WS-28: a set override is used only if it is an advisory database; anything else fails closed
        // instead of reading as "no advisories" (an empty value would read the workspace's own crates/ directory)
        let p = PathBuf::from(p);
        let shown = p.display();
        if p.as_os_str().is_empty() {
            return Err("NV_STX_ADVISORY_DB is set but empty".into());
        }
        if !p.is_absolute() {
            return Err(format!(
                "NV_STX_ADVISORY_DB={shown} is not an absolute path"
            ));
        }
        if !p.join("crates").is_dir() {
            return Err(format!(
                "NV_STX_ADVISORY_DB={shown} is not an advisory database (no crates/ directory)"
            ));
        }
        if !has_an_advisory(&p) {
            return Err(format!(
                "NV_STX_ADVISORY_DB={shown} is not an advisory database (no advisories under crates/)"
            ));
        }
        return Ok(Some(p));
    }
    let Some(home) = cargo_home
        .map(PathBuf::from)
        .or_else(|| home.map(|h| PathBuf::from(h).join(".cargo")))
    else {
        return Ok(None);
    };
    let Ok(entries) = std::fs::read_dir(home.join("advisory-dbs")) else {
        return Ok(None);
    };
    // SEAM-01 INV-WS-28: a fetched directory without an advisory (an interrupted fetch) is no database either
    let mut dbs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| has_an_advisory(p))
        .collect();
    dbs.sort();
    Ok(dbs.pop())
}

/// Turns [`advisory_db`]'s result into the database `check` uses, recording a bad override: an error when the graph
/// has a vendored crate (the check needs a database then, §3.14), else a warning.
pub fn advisory_db_finding(
    ws: &Workspace,
    r: std::result::Result<Option<PathBuf>, String>,
    f: &mut Findings,
) -> Option<PathBuf> {
    match r {
        Ok(db) => db,
        // SEAM-01 INV-WS-28: with a vendored crate a bad override fails the gate; without one no database is needed
        Err(e) if ws.third_party.values().any(|tp| tp.vendored) => {
            f.err(format!("INV-WS-28: {e}"));
            None
        }
        Err(e) => {
            f.warn(format!("INV-WS-28: {e}"));
            None
        }
    }
}

/// Whether `db` holds at least one RustSec advisory (`crates/<name>/RUSTSEC-*.md`, the layout cargo-deny fetches);
/// stops at the first. The file-name prefix keeps a tree whose `crates/<x>/` holds some other `.md` (a README) from
/// passing as a database.
fn has_an_advisory(db: &Path) -> bool {
    let Ok(names) = std::fs::read_dir(db.join("crates")) else {
        return false;
    };
    names.flatten().any(|n| {
        std::fs::read_dir(n.path()).is_ok_and(|files| {
            files.flatten().any(|e| {
                let name = e.file_name();
                let name = name.to_string_lossy();
                name.starts_with("RUSTSEC-") && name.ends_with(".md")
            })
        })
    })
}

/// Advisories of `name` in the database at `db`.
pub fn advisories(db: &Path, name: &str) -> Vec<(PathBuf, Option<Advisory>)> {
    let dir = db.join("crates").join(name);
    let mut out: Vec<(PathBuf, Option<Advisory>)> = std::fs::read_dir(&dir)
        .into_iter()
        .flatten()
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "md"))
        .map(|p| {
            let a = std::fs::read_to_string(&p)
                .ok()
                .and_then(|t| parse_advisory(&t));
            (p, a)
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}

fn has_native(dir: &Path) -> bool {
    walk_all(dir).iter().any(|p| {
        p.file_name().is_some_and(|n| n == "build.rs")
            || p.extension().is_some_and(|e| {
                ["c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx", "S", "s"]
                    .contains(&e.to_string_lossy().as_ref())
            })
    })
}

fn is_hex(s: &str, n: usize) -> bool {
    s.len() == n
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// CT-WS-46: checks the registry against the vendored trees on disk and the workspace graph. `db` is the advisory
/// database (required only when the graph has a vendored crate).
pub fn check(root: &Path, ws: &Workspace, reg: &Registry, db: Option<&Path>, f: &mut Findings) {
    for t in &reg.tree {
        let what = format!("INV-WS-51: vendored tree {}", t.path);
        if !t.path.starts_with(&format!("{VENDOR_RUST}/")) || t.path.contains("..") {
            f.err(format!("{what}: path must be under {VENDOR_RUST}/"));
            continue;
        }
        let dir = root.join(&t.path);
        if !dir.is_dir() {
            f.err(format!("{what}: directory does not exist"));
            continue;
        }
        if !is_hex(&t.commit, 40) {
            f.err(format!(
                "{what}: commit must be the full 40-character lower-case SHA"
            ));
        }
        if !t.upstream.starts_with("https://") {
            f.err(format!("{what}: upstream must be an https URL"));
        }
        if t.crates.is_empty() || t.consumers.is_empty() {
            f.err(format!("{what}: crates and consumers must not be empty"));
        }
        if t.license.trim().is_empty() || t.reason.trim().is_empty() {
            f.err(format!("{what}: license and reason are required"));
        }
        // provenance only: no minimum age applies to the upstream commit (operator decision, 1 November 2026, D30)
        if days(&t.commit_date).is_none() {
            f.err(format!(
                "{what}: commit-date `{}` is not YYYY-MM-DD",
                t.commit_date
            ));
        }
        match tree_sha256(&dir) {
            Ok(d) if d == t.tree_sha256 => {}
            Ok(d) => f.err(format!(
                "{what}: tree digest {d} differs from the registered {} (an unrecorded edit, or a re-vendor without a registry update)",
                t.tree_sha256
            )),
            Err(e) => f.err(format!("{what}: {e:#}")),
        }
        for p in &t.patches {
            if !dir.join(BOOKKEEPING).join("patches").join(p).is_file() {
                f.err(format!(
                    "{what}: patch {p} is not under {BOOKKEEPING}/patches/"
                ));
            }
        }
        if has_native(&dir) && !t.native {
            f.err(format!(
                "INV-WS-44: vendored tree {} contains a build script or C/C++/assembly source but says native = false",
                t.path
            ));
        }
    }
    // Every vendored package in the graph is registered.
    let vendored: Vec<_> = ws.third_party.values().filter(|tp| tp.vendored).collect();
    for tp in &vendored {
        if reg.tree_of(root, &tp.name, &tp.dir).is_none() {
            f.err(format!(
                "INV-WS-51: vendored crate {} {} ({}) is not registered in {REGISTRY}",
                tp.name,
                tp.version,
                rel(root, &tp.dir)
            ));
        }
    }
    // Only registered consumers depend on a vendored crate.
    for p in ws.pkgs.values() {
        for d in p.deps.iter().filter(|d| d.vendored) {
            let tree = reg.tree.iter().find(|t| t.crates.contains(&d.name));
            match tree {
                Some(t) if t.consumers.contains(&p.name) => {}
                Some(t) => f.err(format!(
                    "INV-WS-51: {} depends on vendored crate {}, but {} lists only {:?} as consumers",
                    p.name, d.name, t.path, t.consumers
                )),
                None => f.err(format!(
                    "INV-WS-51: {} depends on vendored crate {}, which no {REGISTRY} tree lists",
                    p.name, d.name
                )),
            }
        }
    }
    // RustSec advisories (cargo-deny does not check path packages).
    if vendored.is_empty() {
        return;
    }
    let Some(db) = db else {
        f.err("INV-WS-28: vendored crates exist but no advisory database was found (run `cargo deny fetch`, or set NV_STX_ADVISORY_DB)");
        return;
    };
    // SEAM-01 INV-WS-28: a path that is no database fails closed here too, never as "no advisories"
    if !db.is_absolute() || !db.join("crates").is_dir() {
        f.err(format!(
            "INV-WS-28: {} is not an advisory database (not an absolute path with a crates/ directory)",
            db.display()
        ));
        return;
    }
    for tp in vendored {
        let Some(v) = Version::parse(&tp.version) else {
            f.err(format!(
                "INV-WS-28: vendored crate {} has an unparsable version {}",
                tp.name, tp.version
            ));
            continue;
        };
        let disp: Vec<&Disposition> = reg
            .tree_of(root, &tp.name, &tp.dir)
            .map(|t| t.advisory_dispositions.iter().collect())
            .unwrap_or_default();
        for (path, a) in advisories(db, &tp.name) {
            let Some(a) = a else {
                f.err(format!(
                    "INV-WS-28: cannot parse advisory {} (fail closed)",
                    path.display()
                ));
                continue;
            };
            match affected(&a, &v) {
                None => f.err(format!(
                    "INV-WS-28: advisory {} has a version requirement this check cannot parse (fail closed)",
                    a.id
                )),
                Some(false) => {}
                Some(true) if disp.iter().any(|d| d.id == a.id) => {}
                Some(true) if a.informational.is_some() => f.warn(format!(
                    "INV-WS-28: vendored {} {} has informational advisory {} ({}); add a disposition",
                    tp.name,
                    tp.version,
                    a.id,
                    a.informational.as_deref().unwrap_or_default()
                )),
                Some(true) => f.err(format!(
                    "INV-WS-28: vendored {} {} is affected by {} (patched: {:?}); re-vendor a patched commit or record a reviewed disposition",
                    tp.name, tp.version, a.id, a.patched
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::{Dep, DepKind, ThirdParty, test_pkg};
    use serde_json::json;

    fn ver(s: &str) -> Version {
        Version::parse(s).expect("version")
    }

    #[test]
    fn semver_requirements() {
        let t = |r: &str, v: &str| matches(r, &ver(v)).expect("parsable");
        assert!(t(">= 0.103.12, < 0.104.0-alpha.1", "0.103.16"));
        assert!(!t(">= 0.103.12, < 0.104.0-alpha.1", "0.101.7"));
        assert!(!t(">= 0.103.12, < 0.104.0-alpha.1", "0.104.0"));
        assert!(t("< 0.104.0-alpha.1", "0.104.0-alpha.0"));
        assert!(t(">= 0.104.0-alpha.6", "0.104.0"));
        assert!(t("^0.7.5", "0.7.9") && !t("^0.7.5", "0.8.0") && !t("^0.7.5", "0.7.4"));
        assert!(t("^1.2", "1.9.0") && !t("^1.2", "2.0.0"));
        assert!(t("^0.0.3", "0.0.3") && !t("^0.0.3", "0.0.4"));
        assert!(t("~1.2.3", "1.2.9") && !t("~1.2.3", "1.3.0"));
        assert!(t("=1.0.0", "1.0.0") && !t("=1.0.0", "1.0.1"));
        assert!(t("> 1.2", "1.3.0") && !t("> 1.2", "1.2.9"));
        assert!(t("<= 1.2", "1.2.9") && !t("<= 1.2", "1.3.0"));
        assert!(
            matches(">= x.y", &ver("1.0.0")).is_none(),
            "unparsable is None, not false"
        );
        assert!(ver("1.0.0-alpha.2") < ver("1.0.0-alpha.10") && ver("1.0.0-alpha") < ver("1.0.0"));
    }

    #[test]
    fn dates() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(
            days("2026-11-01")
                .zip(days("2026-10-13"))
                .map(|(a, b)| a - b),
            Some(19)
        );
        assert_eq!(
            days("2024-03-01")
                .zip(days("2024-02-28"))
                .map(|(a, b)| a - b),
            Some(2)
        );
        assert_eq!(days("2026-13-01"), None);
        assert_eq!(days("26-11-01"), None);
    }

    const ADVISORY: &str = "```toml\n[advisory]\nid = \"RUSTSEC-2026-0382\"\npackage = \"rustls-webpki\"\n\n[versions]\npatched = [\">= 0.103.16, < 0.104.0-alpha.1\", \">= 0.104.0-alpha.8\"]\n```\n\n# Title\n";

    #[test]
    fn advisory_front_matter_and_affected() {
        let a = parse_advisory(ADVISORY).expect("parsed");
        assert_eq!(a.id, "RUSTSEC-2026-0382");
        assert_eq!(affected(&a, &ver("0.101.7")), Some(true));
        assert_eq!(affected(&a, &ver("0.103.16")), Some(false));
        let w =
            parse_advisory(&ADVISORY.replace("package =", "withdrawn = \"2026-11-01\"\npackage ="))
                .expect("parsed");
        assert_eq!(
            affected(&w, &ver("0.101.7")),
            Some(false),
            "withdrawn advisories never match"
        );
    }

    /// Against the real advisory database cargo-deny fetched, when present (skipped with a message otherwise; the
    /// in-memory test above covers the logic).
    #[test]
    fn real_db_rustls_webpki() {
        // A set-but-bad NV_STX_ADVISORY_DB must not skip this test silently.
        let Some(db) =
            advisory_db().expect("NV_STX_ADVISORY_DB is set but is no advisory database")
        else {
            eprintln!("no local advisory DB; covered by advisory_front_matter_and_affected");
            return;
        };
        let hits = |v: &str| -> Vec<String> {
            advisories(&db, "rustls-webpki")
                .into_iter()
                .filter_map(|(_, a)| a)
                .filter(|a| affected(a, &ver(v)) == Some(true))
                .map(|a| a.id)
                .collect()
        };
        let old = hits("0.101.7");
        assert!(old.iter().any(|i| i == "RUSTSEC-2026-0382"), "{old:?}");
        assert!(
            hits("0.103.16").is_empty(),
            "the patched floor is clean: {:?}",
            hits("0.103.16")
        );
    }

    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn scratch(tag: &str) -> Scratch {
        let d = std::env::temp_dir().join(format!("nvstx-vendored-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("vendor/rust/toy-0000000/src")).expect("mkdir");
        std::fs::write(
            d.join("vendor/rust/toy-0000000/Cargo.toml"),
            "[package]\nname = \"toy\"\n",
        )
        .expect("write");
        std::fs::write(
            d.join("vendor/rust/toy-0000000/src/lib.rs"),
            "pub fn f() {}\n",
        )
        .expect("write");
        Scratch(d)
    }

    fn reg_for(root: &Path, consumers: &[&str], date: &str) -> Registry {
        let digest = tree_sha256(&root.join("vendor/rust/toy-0000000")).expect("digest");
        Registry::parse(&format!(
            "[[tree]]\npath = \"vendor/rust/toy-0000000\"\nupstream = \"https://example.invalid/toy\"\ncommit = \"{}\"\ncommit-date = \"{date}\"\nlicense = \"MIT\"\ntree-sha256 = \"{digest}\"\ncrates = [\"toy\"]\nconsumers = {consumers:?}\nnative = false\nreason = \"test\"\n",
            "a".repeat(40)
        ))
        .expect("registry")
    }

    fn ws_with(root: &Path, consumer: &str, version: &str) -> Workspace {
        let mut ws = Workspace {
            root: root.to_path_buf(),
            ..Workspace::default()
        };
        let mut p = test_pkg(consumer, json!({}), &[]);
        p.deps.push(Dep {
            name: "toy".into(),
            kind: DepKind::Normal,
            optional: false,
            features: vec![],
            default_features: true,
            first_party: false,
            vendored: true,
        });
        ws.pkgs.insert(consumer.into(), p);
        ws.third_party.insert(
            format!("toy {version}"),
            ThirdParty {
                name: "toy".into(),
                version: version.into(),
                build_script: false,
                proc_macro: false,
                links: None,
                dir: root.join("vendor/rust/toy-0000000"),
                vendored: true,
            },
        );
        ws
    }

    fn empty_db(root: &Path) -> PathBuf {
        let db = root.join("db");
        std::fs::create_dir_all(db.join("crates")).expect("mkdir");
        db
    }

    #[test]
    fn ct_ws_46_registered_consumer_passes() {
        let s = scratch("ok");
        let reg = reg_for(&s.0, &["nv-stx-cp-019-tikv-metadata"], "2026-10-13");
        let ws = ws_with(&s.0, "nv-stx-cp-019-tikv-metadata", "0.4.0");
        let mut f = Findings::default();
        check(&s.0, &ws, &reg, Some(&empty_db(&s.0)), &mut f);
        assert!(f.ok(), "{f:?}");
    }

    #[test]
    fn ct_ws_46_unrecorded_edit_rejected() {
        let s = scratch("edit");
        let reg = reg_for(&s.0, &["c"], "2026-10-13");
        std::fs::write(
            s.0.join("vendor/rust/toy-0000000/src/lib.rs"),
            "pub fn f() { /* local edit */ }\n",
        )
        .expect("write");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.4.0"),
            &reg,
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.has("tree digest"), "{f:?}");
        // The bookkeeping directory is outside the digest: adding a patch note does not break it.
        let s2 = scratch("bk");
        let reg2 = reg_for(&s2.0, &["c"], "2026-10-13");
        std::fs::create_dir_all(s2.0.join("vendor/rust/toy-0000000/.nv-stx")).expect("mkdir");
        std::fs::write(s2.0.join("vendor/rust/toy-0000000/.nv-stx/NOTES"), "x").expect("write");
        let mut f = Findings::default();
        check(
            &s2.0,
            &ws_with(&s2.0, "c", "0.4.0"),
            &reg2,
            Some(&empty_db(&s2.0)),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
    }

    #[test]
    fn ct_ws_46_unlisted_consumer_rejected() {
        let s = scratch("consumer");
        let reg = reg_for(&s.0, &["nv-stx-cp-019-tikv-metadata"], "2026-10-13");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "nv-stx-kernel", "0.4.0"),
            &reg,
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.has("lists only"), "{f:?}");
    }

    #[test]
    fn ct_ws_46_unregistered_vendored_crate_rejected() {
        let s = scratch("unreg");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.4.0"),
            &Registry::default(),
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.has("is not registered"), "{f:?}");
        assert!(f.has("which no"), "{f:?}");
    }

    #[test]
    fn ct_ws_46_commit_date_is_provenance_only() {
        // a commit from the day before is accepted: no minimum age (D30) ...
        let s = scratch("fresh");
        let reg = reg_for(&s.0, &["c"], "2026-10-31");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.4.0"),
            &reg,
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.ok(), "a fresh upstream commit passes: {f:?}");
        // ... but the date must still be a YYYY-MM-DD date (paired deny, so the positive is not vacuous)
        let s = scratch("baddate");
        let reg = reg_for(&s.0, &["c"], "26-10-31");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.4.0"),
            &reg,
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.has("is not YYYY-MM-DD"), "{f:?}");
    }

    #[test]
    fn ct_ws_46_native_must_be_declared() {
        let s = scratch("native");
        std::fs::write(
            s.0.join("vendor/rust/toy-0000000/build.rs"),
            "fn main() {}\n",
        )
        .expect("write");
        let reg = reg_for(&s.0, &["c"], "2026-10-13");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.4.0"),
            &reg,
            Some(&empty_db(&s.0)),
            &mut f,
        );
        assert!(f.has("native = false"), "{f:?}");
    }

    #[test]
    fn ct_ws_46_advisory_hit_and_disposition() {
        let s = scratch("adv");
        let db = empty_db(&s.0);
        std::fs::create_dir_all(db.join("crates/toy")).expect("mkdir");
        std::fs::write(
            db.join("crates/toy/RUSTSEC-2026-0382.md"),
            ADVISORY.replace("rustls-webpki", "toy"),
        )
        .expect("write");
        let reg = reg_for(&s.0, &["c"], "2026-10-13");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.101.7"),
            &reg,
            Some(&db),
            &mut f,
        );
        assert!(f.has("is affected by RUSTSEC-2026-0382"), "{f:?}");
        // Paired positive: the patched version passes.
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.103.16"),
            &reg,
            Some(&db),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // A reviewed disposition accepts the affected version.
        let mut reg2 = reg.clone();
        reg2.tree[0].advisory_dispositions.push(Disposition {
            id: "RUSTSEC-2026-0382".into(),
            reason: "not reachable".into(),
        });
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.101.7"),
            &reg2,
            Some(&db),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // No DB while a vendored crate exists: fail closed.
        let mut f = Findings::default();
        check(&s.0, &ws_with(&s.0, "c", "0.103.16"), &reg, None, &mut f);
        assert!(f.has("no advisory database"), "{f:?}");
    }

    #[test]
    fn empty_registry_and_no_vendored_crate_is_clean_without_db() {
        let s = scratch("none");
        let ws = Workspace {
            root: s.0.clone(),
            ..Workspace::default()
        };
        let mut f = Findings::default();
        check(&s.0, &ws, &Registry::default(), None, &mut f);
        assert!(f.ok(), "{f:?}");
    }

    /// A database with one advisory, in the layout cargo-deny fetches (`crates/<name>/RUSTSEC-*.md`).
    fn db_with_advisory(root: &Path) -> PathBuf {
        let db = empty_db(root);
        std::fs::create_dir_all(db.join("crates/toy")).expect("mkdir");
        std::fs::write(
            db.join("crates/toy/RUSTSEC-2026-0382.md"),
            ADVISORY.replace("rustls-webpki", "toy"),
        )
        .expect("write");
        db
    }

    fn os(p: impl AsRef<std::ffi::OsStr>) -> Option<OsString> {
        Some(p.as_ref().to_os_string())
    }

    #[test]
    fn ct_ws_46_bad_advisory_db_override_fails_closed() {
        let s = scratch("override");
        let none = || -> Option<OsString> { None };
        // DENY: each of these is set but is no advisory database, so it is refused, never read as "no advisories".
        let bare = s.0.join("bare");
        std::fs::create_dir_all(&bare).expect("mkdir");
        let empty_crates = s.0.join("empty-crates");
        std::fs::create_dir_all(empty_crates.join("crates/toy")).expect("mkdir");
        let readme_only = s.0.join("readme-only");
        std::fs::create_dir_all(readme_only.join("crates/toy")).expect("mkdir");
        std::fs::write(readme_only.join("crates/toy/README.md"), "# toy\n").expect("write");
        for (what, v) in [
            ("empty", os("")),
            ("relative", os("relative/db")),
            ("missing", os(s.0.join("nope"))),
            ("no crates/", os(&bare)),
            ("no advisories under crates/", os(&empty_crates)),
            (
                "a crates/<x>/README.md but no RUSTSEC-*.md",
                os(&readme_only),
            ),
            ("the workspace root", os(crate::root())),
        ] {
            let r = advisory_db_from(v, none(), none());
            assert!(r.is_err(), "{what} must be refused: {r:?}");
        }
        // PRESERVE: a database with an advisory is used as given.
        let db = db_with_advisory(&s.0);
        assert_eq!(
            advisory_db_from(os(&db), none(), none()),
            Ok(Some(db.clone()))
        );
        // Discovery without an override: the fetched database, else none; a fetched directory without an advisory (an
        // interrupted fetch) is none too, so a vendored crate then fails closed in check().
        let home = s.0.join("cargo");
        assert_eq!(advisory_db_from(none(), os(&home), none()), Ok(None));
        let fetched = home.join("advisory-dbs/advisory-db-0000000000000000");
        std::fs::create_dir_all(fetched.join("crates/toy")).expect("mkdir");
        assert_eq!(advisory_db_from(none(), os(&home), none()), Ok(None));
        std::fs::write(
            fetched.join("crates/toy/RUSTSEC-2026-0382.md"),
            ADVISORY.replace("rustls-webpki", "toy"),
        )
        .expect("write");
        assert_eq!(
            advisory_db_from(none(), os(&home), none()),
            Ok(Some(fetched))
        );
    }

    #[test]
    fn ct_ws_46_check_refuses_a_db_without_crates() {
        let s = scratch("guard");
        let reg = reg_for(&s.0, &["c"], "2026-10-13");
        let ws = ws_with(&s.0, "c", "0.103.16");
        // DENY: with a vendored crate, a path that is no database fails closed at the point of use.
        let bare = s.0.join("bare");
        std::fs::create_dir_all(&bare).expect("mkdir");
        for db in [bare.as_path(), Path::new("")] {
            let mut f = Findings::default();
            check(&s.0, &ws, &reg, Some(db), &mut f);
            assert!(
                f.has("INV-WS-28") && f.has("is not an advisory database"),
                "{db:?}: {f:?}"
            );
        }
        // PRESERVE: a database in cargo-deny's layout is used, and its advisory still matches.
        let db = db_with_advisory(&s.0);
        let mut f = Findings::default();
        check(&s.0, &ws, &reg, Some(&db), &mut f);
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check(
            &s.0,
            &ws_with(&s.0, "c", "0.101.7"),
            &reg,
            Some(&db),
            &mut f,
        );
        assert!(f.has("is affected by RUSTSEC-2026-0382"), "{f:?}");
    }

    #[test]
    fn ct_ws_46_bad_override_fails_only_with_a_vendored_crate() {
        let s = scratch("finding");
        let bad = || {
            Err::<Option<PathBuf>, String>(
                "NV_STX_ADVISORY_DB=/nope is not an advisory database".into(),
            )
        };
        // DENY: the graph has a vendored crate, so a bad override fails the gate and no database is used.
        let mut f = Findings::default();
        assert_eq!(
            advisory_db_finding(&ws_with(&s.0, "c", "0.103.16"), bad(), &mut f),
            None
        );
        assert!(f.has("INV-WS-28"), "{f:?}");
        // PRESERVE: no vendored crate needs no database (§3.14), so it is reported but does not fail the gate.
        let mut f = Findings::default();
        assert_eq!(
            advisory_db_finding(&Workspace::default(), bad(), &mut f),
            None
        );
        assert!(f.ok(), "{f:?}");
        assert!(f.warnings.iter().any(|w| w.contains("INV-WS-28")), "{f:?}");
        // A good database passes through untouched.
        let db = db_with_advisory(&s.0);
        let mut f = Findings::default();
        assert_eq!(
            advisory_db_finding(
                &ws_with(&s.0, "c", "0.103.16"),
                Ok(Some(db.clone())),
                &mut f
            ),
            Some(db)
        );
        assert!(f.ok() && f.warnings.is_empty(), "{f:?}");
    }

    /// The real database cargo-deny fetched (present on the x86 builders) passes when given as the override.
    #[test]
    fn real_db_override_passes() {
        let found = advisory_db_from(
            None,
            std::env::var_os("CARGO_HOME"),
            std::env::var_os("HOME"),
        );
        let Ok(Some(db)) = found else {
            eprintln!(
                "no fetched advisory DB on this host ({found:?}); covered by the toy-database tests"
            );
            return;
        };
        assert_eq!(advisory_db_from(os(&db), None, None), Ok(Some(db)));
    }
}
