//! `cargo xtask check-deps` (SEAM-01 §3.14, §3.21; INV-WS-02, -11, -38, -44; CT-WS-26, CT-WS-28).

use crate::layers::{Layers, rust_sources};
use crate::util::{
    Findings, LockEntry, parse_lock, read, rel, run_capture, strip_rust_noncode, walk,
};
use crate::workspace::{DepKind, Workspace};
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::Command;

/// The dev-only fuzz workspace's cargo-deny config (SEAM-01 §3.14; its CT ID is assigned by SEAM-01 0.4, lane nv-stx).
pub const FUZZ_DENY: &str = "fuzz/deny.toml";
/// The only crate fuzz/deny.toml may grant a licence exception beyond the root policy, and that licence.
const FUZZ_ONLY_CRATE: &str = "libfuzzer-sys";
const FUZZ_ONLY_LICENCE: &str = "NCSA";

/// Lockfiles of the graphs nv-stx ships (release artifacts and first-party plugins).
pub const SHIPPED_LOCKS: [&str; 2] = ["Cargo.lock", "plugins/Cargo.lock"];

fn is_fuzz_only_exception(v: &toml::Value) -> bool {
    v.as_table().is_some_and(|t| {
        t.len() == 2
            && t.get("crate").and_then(toml::Value::as_str) == Some(FUZZ_ONLY_CRATE)
            && t.get("allow")
                .and_then(toml::Value::as_array)
                .is_some_and(|a| {
                    a.len() == 1
                        && a.first().and_then(toml::Value::as_str) == Some(FUZZ_ONLY_LICENCE)
                })
    })
}

fn names_fuzz_only_crate(v: &toml::Value) -> bool {
    v.as_table()
        .and_then(|t| t.get("crate"))
        .and_then(toml::Value::as_str)
        == Some(FUZZ_ONLY_CRATE)
}

/// The libfuzzer-sys licence exception stays in the dev-only fuzz graph (SEAM-01 0.4 assigns the CT ID).
///
/// - `fuzz/deny.toml` equals the root `deny.toml` after removing exactly one exception
///   `{ crate = "libfuzzer-sys", allow = ["NCSA"] }`, so it can loosen nothing else and cannot drift from the root.
/// - The root `deny.toml` neither grants that exception nor allows NCSA.
/// - libfuzzer-sys is in no shipped lockfile (`shipped` = (path, contents)).
/// - With fuzz targets present, `fuzz/deny.toml` must exist.
pub fn check_fuzz_deny_scope(
    root_deny: &str,
    fuzz_deny: Option<&str>,
    shipped: &[(String, String)],
    fuzz_has_targets: bool,
    f: &mut Findings,
) {
    // SEAM-01 INV-WS-44: libfuzzer-sys bundles native libFuzzer; it and its licence exception never reach a release graph
    let root: toml::Value = match toml::from_str(root_deny) {
        Ok(v) => v,
        Err(e) => return f.err(format!("fuzz-deny scope:deny.toml is not valid TOML: {e}")),
    };
    let lic = root.get("licenses");
    if lic
        .and_then(|l| l.get("exceptions"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| a.iter().any(names_fuzz_only_crate))
    {
        f.err(format!(
            "fuzz-deny scope:deny.toml grants {FUZZ_ONLY_CRATE} an exception; it belongs only in {FUZZ_DENY} (dev-only graph)"
        ));
    }
    if lic
        .and_then(|l| l.get("allow"))
        .and_then(toml::Value::as_array)
        .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(FUZZ_ONLY_LICENCE)))
    {
        f.err(format!(
            "fuzz-deny scope:deny.toml allows {FUZZ_ONLY_LICENCE} for shipped graphs; the M0 legal review has not approved it"
        ));
    }
    for (path, text) in shipped {
        match parse_lock(text) {
            Ok(l) if l.iter().any(|e| e.name == FUZZ_ONLY_CRATE) => f.err(format!(
                "fuzz-deny scope: {FUZZ_ONLY_CRATE} is in the shipped graph {path}; it is a dev-only fuzz dependency"
            )),
            Ok(_) => {}
            Err(e) => f.err(format!("fuzz-deny scope: {path} does not parse: {e}")),
        }
    }
    let Some(fuzz_text) = fuzz_deny else {
        if fuzz_has_targets {
            f.err(format!(
                "fuzz-deny scope:fuzz targets exist but {FUZZ_DENY} is missing"
            ));
        }
        return;
    };
    let mut fuzz: toml::Value = match toml::from_str(fuzz_text) {
        Ok(v) => v,
        Err(e) => {
            return f.err(format!(
                "fuzz-deny scope: {FUZZ_DENY} is not valid TOML: {e}"
            ));
        }
    };
    let removed = match fuzz
        .get_mut("licenses")
        .and_then(|l| l.get_mut("exceptions"))
        .and_then(toml::Value::as_array_mut)
    {
        Some(a) => {
            let before = a.len();
            a.retain(|x| !is_fuzz_only_exception(x));
            before.saturating_sub(a.len())
        }
        None => 0,
    };
    if removed != 1 {
        f.err(format!(
            "fuzz-deny scope: {FUZZ_DENY} must hold exactly one exception {{ crate = \"{FUZZ_ONLY_CRATE}\", allow = [\"{FUZZ_ONLY_LICENCE}\"] }} (found {removed})"
        ));
    }
    if fuzz != root {
        f.err(format!(
            "fuzz-deny scope: {FUZZ_DENY} differs from deny.toml beyond the {FUZZ_ONLY_CRATE} exception; keep it the root policy verbatim"
        ));
    }
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Class {
    #[serde(default)]
    crates: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FirstParty {
    #[serde(rename = "banned-direct", default)]
    banned_direct: Vec<String>,
    /// Crate → features no first-party manifest may enable on it (SEAM-01 0.11, INV-WS-53).
    #[serde(rename = "banned-features", default)]
    banned_features: BTreeMap<String, Vec<String>>,
    /// Calls clippy cannot name, matched in first-party source (SEAM-01 0.11, INV-WS-53).
    #[serde(rename = "banned-calls", default)]
    banned_calls: Vec<BannedCall>,
    /// Crate → the only first-party packages whose manifest or source may name it; the root workspace manifest may
    /// pin it (SEAM-01 0.17, INV-WS-57; nv-stx #80 review R3). Since 0.29 an entry may split normal and dev use.
    #[serde(default)]
    confined: BTreeMap<String, Confined>,
    /// `"<crate>/<feature>"` → the only first-party packages that may enable it (SEAM-15 OD-KEY-07 (b):
    /// `nv-stx-secret-mem/inherited-fd`, nv-stx-kms-core only).
    #[serde(rename = "granted-features", default)]
    granted_features: BTreeMap<String, Vec<String>>,
    /// Crate → the only first-party packages that may depend on it directly in a resolved release graph (S5.4 slice
    /// 3, nv-stx's SEAM-01 ruling condition 7: openraft and redb only through nv-stx-kms-core and nv-stx-verifier).
    #[serde(rename = "resolved-parents", default)]
    resolved_parents: BTreeMap<String, Vec<String>>,
}

/// One `[first-party] confined` entry (SEAM-01 INV-WS-57).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(untagged)]
pub enum Confined {
    /// `crate = ["pkg", ...]`: only these packages may name it, in any dependency table (0.17).
    All(Vec<String>),
    /// `crate = { normal = [...], dev = [...] }` (0.29): a normal or build dependency only in `normal`; a
    /// dev-dependency in `normal` or `dev`. Cargo keeps dev-dependencies out of library and binary code, so the
    /// source scan allows both lists.
    Split {
        /// Packages that may name it as a normal or build dependency.
        normal: Vec<String>,
        /// Packages that may also name it as a dev-dependency only.
        #[serde(default)]
        dev: Vec<String>,
    },
}

impl Confined {
    /// Packages allowed in normal and build dependency tables.
    pub fn normal(&self) -> &[String] {
        match self {
            Confined::All(v) => v,
            Confined::Split { normal, .. } => normal,
        }
    }
    /// True when `pkg` may name the crate in a dev-dependency table (and in its test, bench and example source).
    pub fn allows_dev(&self, pkg: &str) -> bool {
        match self {
            Confined::All(v) => v.iter().any(|p| p == pkg),
            Confined::Split { normal, dev } => normal.iter().chain(dev).any(|p| p == pkg),
        }
    }
}

/// A `[[first-party.banned-calls]]` entry: a source naming `crate` (underscored) must not match `pattern`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BannedCall {
    /// The crate whose API is meant (hyphenated, as in Cargo).
    #[serde(rename = "crate")]
    pub krate: String,
    /// Regex over the source with comments and strings stripped.
    pub pattern: String,
    /// Why it is banned, printed with the finding.
    pub reason: String,
}

/// `schemas/workspace/dependency-policy.toml`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default)]
    pure: Class,
    #[serde(default)]
    library: Class,
    #[serde(default)]
    service: Class,
    #[serde(default)]
    tool: Class,
    #[serde(rename = "build-scripts", default)]
    build_scripts: Class,
    #[serde(rename = "proc-macros", default)]
    proc_macros: Class,
    #[serde(default)]
    native: BTreeMap<String, toml::Value>,
    #[serde(rename = "first-party", default)]
    first_party: FirstParty,
}

impl Policy {
    /// Parses policy text.
    pub fn parse(text: &str) -> Result<Policy> {
        toml::from_str(text).context("parsing dependency-policy.toml")
    }
    /// Loads the committed policy.
    pub fn load(root: &Path) -> Result<Policy> {
        Policy::parse(&read(
            &root.join("schemas/workspace/dependency-policy.toml"),
        )?)
    }
    /// Crates first-party code may never name directly.
    pub fn banned_direct(&self) -> &[String] {
        &self.first_party.banned_direct
    }
    /// Features first-party manifests may never enable, by crate.
    pub fn banned_features(&self) -> &BTreeMap<String, Vec<String>> {
        &self.first_party.banned_features
    }
    /// Calls first-party source may never make, where clippy cannot name them.
    pub fn banned_calls(&self) -> &[BannedCall] {
        &self.first_party.banned_calls
    }
    /// Crates only the listed first-party packages may name, by crate.
    pub fn confined(&self) -> &BTreeMap<String, Confined> {
        &self.first_party.confined
    }
    /// Features only the listed first-party packages may enable, by `"<crate>/<feature>"`.
    pub fn granted_features(&self) -> &BTreeMap<String, Vec<String>> {
        &self.first_party.granted_features
    }
    /// Third-party crates whose direct dependents in every resolved release graph must be among the listed
    /// first-party packages, by crate ([`check_resolved_parents`]).
    pub fn resolved_parents(&self) -> &BTreeMap<String, Vec<String>> {
        &self.first_party.resolved_parents
    }
    /// Native-library declarations (name → table).
    pub fn native(&self) -> &BTreeMap<String, toml::Value> {
        &self.native
    }
    fn usage_classes(&self, name: &str) -> Vec<&'static str> {
        let mut v = Vec::new();
        for (cls, c) in [
            ("pure", &self.pure),
            ("library", &self.library),
            ("service", &self.service),
            ("tool", &self.tool),
        ] {
            if c.crates.iter().any(|x| x == name) {
                v.push(cls);
            }
        }
        v
    }
}

/// Names of the third-party (crates.io) packages in `locks` (path, contents): the set `check_classes` classifies.
///
/// No publication-age rule applies (INV-WS-38 as rewritten in SEAM-01 0.4: the operator decision of 1 November 2026
/// removed the 14-day quarantine). cargo-deny advisories, bans, licences and sources, exact pins and `--locked`
/// (INV-WS-12, CT-WS-14) guard what a lockfile adopts, so a release published yesterday is judged like any other.
pub fn lock_names(locks: &[(String, String)]) -> Result<BTreeSet<String>> {
    let mut names = BTreeSet::new();
    for (path, text) in locks {
        let entries = parse_lock(text).with_context(|| format!("parsing {path}"))?;
        names.extend(
            entries
                .into_iter()
                .filter(LockEntry::is_registry)
                .map(|e| e.name),
        );
    }
    Ok(names)
}

/// Classification of every third-party package plus build-script, proc-macro and native completeness.
pub fn check_classes(
    ws: &Workspace,
    layers: &Layers,
    policy: &Policy,
    lock_names: &BTreeSet<String>,
    f: &mut Findings,
) {
    for name in lock_names {
        match policy.usage_classes(name).len() {
            1 => {}
            0 => f.err(format!(
                "INV-WS-38: {name} is not classified in dependency-policy.toml"
            )),
            _ => f.err(format!("INV-WS-38: {name} is in more than one usage class")),
        }
    }
    for tp in ws.third_party.values() {
        if !lock_names.contains(&tp.name) {
            continue;
        }
        if tp.build_script && !policy.build_scripts.crates.contains(&tp.name) {
            f.err(format!(
                "INV-WS-29: {} has a build script but is not in [build-scripts]",
                tp.name
            ));
        }
        if tp.proc_macro && !policy.proc_macros.crates.contains(&tp.name) {
            f.err(format!(
                "INV-WS-38: proc-macro {} is not in [proc-macros]",
                tp.name
            ));
        }
        if tp.links.is_some() && !policy.native.contains_key(&tp.name) {
            f.err(format!(
                "INV-WS-44: {} links native code ({:?}) but is not declared in [native]",
                tp.name, tp.links
            ));
        }
    }
    for p in ws.pkgs.values() {
        let layer = layers.layer_of(&p.name).unwrap_or("T");
        for d in p
            .deps
            .iter()
            .filter(|d| !d.first_party && d.kind == DepKind::Normal)
        {
            let cls = policy.usage_classes(&d.name);
            if cls.contains(&"tool") && layer != "L8" && layer != "T" {
                f.err(format!(
                    "INV-WS-38: {} ({layer}) depends on tool-class crate {}",
                    p.name, d.name
                ));
            }
            if layer == "L0"
                && !["serde", "thiserror", "bytes"].contains(&d.name.as_str())
                && !cls.contains(&"pure")
            {
                f.err(format!(
                    "INV-WS-38: L0 crate {} depends on {}, which is not [pure]",
                    p.name, d.name
                ));
            }
        }
    }
}

/// No first-party manifest, feature or source names a banned-direct crate (operator ruling of 1 November 2026 for
/// `ring`; INV-WS-11). `manifests` are (path, text) of every first-party Cargo.toml including workspace roots.
pub fn check_banned_direct(
    manifests: &[(String, String)],
    sources: &[(String, String)],
    banned: &[String],
    f: &mut Findings,
) {
    for b in banned {
        // the aws-lc-rs clause is the reason for `ring` only (INV-WS-11); other entries carry their reason in the policy
        let why = if b == "ring" {
            "; aws-lc-rs is the only crypto API (MVP §10 L720)"
        } else {
            "; see dependency-policy.toml [first-party] banned-direct"
        };
        let e = regex::escape(b);
        let feat = Regex::new(&format!(r#""[A-Za-z0-9_-]+\??/{e}""#)).ok();
        let feat_list = Regex::new(&format!(r#"features\s*=\s*\[[^\]]*"{e}""#)).ok();
        for (path, text) in manifests {
            let Ok(v) = toml::from_str::<toml::Value>(text) else {
                continue;
            };
            let names_it = dep_tables(&v).iter().any(|t| {
                t.as_table().is_some_and(|t| {
                    t.iter().any(|(k, v)| {
                        k == b || v.get("package").and_then(|x| x.as_str()) == Some(b)
                    })
                })
            });
            if names_it {
                f.err(format!("INV-WS-11: {path} names `{b}` as a dependency; only third-party crates may use it"));
            }
            if feat.as_ref().is_some_and(|r| r.is_match(text))
                || feat_list.as_ref().is_some_and(|r| r.is_match(text))
            {
                f.err(format!("INV-WS-11: {path} enables a `{b}` feature{why}"));
            }
        }
        // Rust source spells a crate name with underscores (`rustls-platform-verifier` → `rustls_platform_verifier::`)
        let uses = Regex::new(&format!(r"\b{}\s*::", regex::escape(&b.replace('-', "_")))).ok();
        for (path, text) in sources {
            if uses
                .as_ref()
                .is_some_and(|r| r.is_match(&strip_rust_noncode(text)))
            {
                f.err(format!("INV-WS-11: {path} calls the `{b}` API{why}"));
            }
        }
    }
}

/// A first-party manifest or source file and the package it belongs to (`None` for the workspace-root manifests:
/// `Cargo.toml`, `plugins/Cargo.toml`, `fuzz/Cargo.toml`).
pub struct Owned {
    /// The package name, or `None` for a workspace-root manifest.
    pub pkg: Option<String>,
    /// Repository-relative path.
    pub path: String,
    /// File text.
    pub text: String,
}

/// SEAM-01 0.17 INV-WS-57: a confined crate is named only by its listed first-party packages. The root workspace
/// manifest (`Cargo.toml`) may pin it in `[workspace.dependencies]`; every other manifest, including the nested
/// `plugins/` and `fuzz/` roots, and every other package's source, is refused.
///
/// The manifest half carries the rule: a crate cannot use a library its manifest does not declare. The source half
/// (the crate's name as a whole word outside comments and strings, since 0.69: a path, `use <crate> as c;` or
/// `extern crate <crate>`) is defence in depth against a `-L` flag that makes an undeclared crate resolve. A
/// `--extern` that renames the crate, a third-party macro that writes the name, and a file the walk does not read
/// (under a skipped directory, a non-`.rs` file, `fuzz/`'s sources) are not seen: they are review-only (SEAM-01 §3.5).
///
/// Since 0.29 a `{ normal, dev }` entry allows a normal or build dependency only for `normal`, and a dev-dependency
/// for `normal` or `dev`.
pub fn check_confined(
    manifests: &[Owned],
    sources: &[Owned],
    confined: &BTreeMap<String, Confined>,
    f: &mut Findings,
) {
    let names = |tables: &[&toml::Value], krate: &str| {
        tables.iter().any(|t| {
            t.as_table().is_some_and(|t| {
                t.iter().any(|(k, v)| {
                    k == krate || v.get("package").and_then(|x| x.as_str()) == Some(krate)
                })
            })
        })
    };
    for (krate, rule) in confined {
        let normal_ok = |o: &Owned| {
            o.pkg
                .as_ref()
                .is_some_and(|p| rule.normal().iter().any(|n| n == p))
        };
        let dev_ok = |o: &Owned| o.pkg.as_ref().is_some_and(|p| rule.allows_dev(p));
        for m in manifests {
            if m.pkg.is_none() && m.path == "Cargo.toml" {
                // The root may pin a confined crate under its own name only. An alias key
                // (`seal = { package = "<crate>", … }`) would let a member write `seal = { workspace = true }`, which
                // no member-table name check sees (nv-stx's HIGH-1 on #664; the resolved check below also catches it).
                let alias = toml::from_str::<toml::Value>(&m.text)
                    .ok()
                    .and_then(|v| {
                        v.get("workspace")?
                            .get("dependencies")?
                            .as_table()
                            .map(|t| {
                                t.iter().any(|(k, v)| {
                                    k != krate
                                        && v.get("package").and_then(|x| x.as_str()) == Some(krate)
                                })
                            })
                    })
                    .unwrap_or(false);
                if alias {
                    f.err(format!(
                        "INV-WS-57: Cargo.toml pins `{krate}` under another key; a confined crate is pinned only under its own name; see dependency-policy.toml [first-party] confined"
                    ));
                }
                continue;
            }
            let Ok(v) = toml::from_str::<toml::Value>(&m.text) else {
                continue;
            };
            let (normal, dev) = dep_tables_by_kind(&v);
            let bad =
                (!normal_ok(m) && names(&normal, krate)) || (!dev_ok(m) && names(&dev, krate));
            if bad {
                f.err(format!(
                    "INV-WS-57: {} names `{krate}`, which only {} may use{}; see dependency-policy.toml [first-party] confined",
                    m.path,
                    rule.normal().join(", "),
                    match rule {
                        Confined::Split { dev, .. } if !dev.is_empty() =>
                            format!(" (as a dev-dependency also {})", dev.join(", ")),
                        _ => String::new(),
                    }
                ));
            }
        }
        let ok = dev_ok;
        // The crate's name as a whole word anywhere in code (CT-WS-66, nv-stx8's LOW on #664), not only as a
        // `<crate>::` path: `extern crate <crate>` and `use <crate> as x;` name it too, and a `-L` link path or a
        // `--extern` flag would let them resolve without any manifest edge.
        let ident = regex::escape(&krate.replace('-', "_"));
        let uses = Regex::new(&format!(r"\b{ident}\b")).ok();
        for s in sources {
            if !ok(s)
                && uses
                    .as_ref()
                    .is_some_and(|r| r.is_match(&strip_rust_noncode(&s.text)))
            {
                f.err(format!(
                    "INV-WS-57: {} calls the `{krate}` API, which only {} may use; see dependency-policy.toml [first-party] confined",
                    s.path,
                    rule.normal().join(", ")
                ));
            }
        }
    }
}

/// SEAM-01 0.69 INV-WS-57 on each package's dependency list in `cargo metadata`: every first-party edge to a confined
/// crate, by its real package name (whatever key, rename or `workspace = true` the manifest used), comes from a package
/// the rule allows for that edge kind. The manifest check above reads keys; this reads each package's declared
/// dependency list, optional edges included, by real name (nv-stx's HIGH-1 on #664: a root alias key reached the seal
/// from a provider with every check green).
/// `edges` is (from package, to package, kind).
pub fn check_confined_edges(
    edges: &[(String, String, DepKind)],
    confined: &BTreeMap<String, Confined>,
    f: &mut Findings,
) {
    for (from, to, kind) in edges {
        let Some(rule) = confined.get(to) else {
            continue;
        };
        let ok = match kind {
            DepKind::Dev => rule.allows_dev(from),
            DepKind::Normal | DepKind::Build => rule.normal().iter().any(|n| n == from),
        };
        if !ok {
            f.err(format!(
                "INV-WS-57: {from} depends on `{to}` ({kind:?} edge, resolved by cargo metadata), which only {} may use; see dependency-policy.toml [first-party] confined",
                rule.normal().join(", ")
            ));
        }
    }
}

/// First-party packages that may have a build script (SEAM-01 §3.14: "among first-party crates only
/// `nv-stx-nvidia-sys` has a `build.rs`"). A build script can emit `rustc-link-search` and so make an undeclared
/// crate's rlib resolve (nv-stx's MED-1 on #664), so a new one needs SEAM-01 owner review and a row here.
pub const FIRST_PARTY_BUILD_SCRIPTS: &[&str] = &["nv-stx-nvidia-sys"];

/// SEAM-01 0.69 INV-WS-29: no first-party package outside [`FIRST_PARTY_BUILD_SCRIPTS`] has a build script.
/// `pkgs` is (package, has a `custom-build` target in `cargo metadata`).
pub fn check_first_party_build_scripts(pkgs: &[(String, bool)], f: &mut Findings) {
    for (name, has) in pkgs {
        if *has && !FIRST_PARTY_BUILD_SCRIPTS.contains(&name.as_str()) {
            f.err(format!(
                "INV-WS-29: first-party package {name} has a build script; only {FIRST_PARTY_BUILD_SCRIPTS:?} may (a build script can add link paths that bypass [first-party] confined)"
            ));
        }
    }
}

/// The dependency tables of a parsed manifest split by kind: (normal and build tables, dev tables), each with its
/// `[workspace.*]` and `[target.<cfg>.*]` forms (SEAM-01 0.29 INV-WS-57).
fn dep_tables_by_kind(v: &toml::Value) -> (Vec<&toml::Value>, Vec<&toml::Value>) {
    fn take<'a>(
        t: &'a toml::Value,
        normal: &mut Vec<&'a toml::Value>,
        dev: &mut Vec<&'a toml::Value>,
    ) {
        for k in ["dependencies", "build-dependencies"] {
            normal.extend(t.get(k));
        }
        dev.extend(t.get("dev-dependencies"));
    }
    let (mut normal, mut dev) = (Vec::new(), Vec::new());
    take(v, &mut normal, &mut dev);
    if let Some(w) = v.get("workspace") {
        take(w, &mut normal, &mut dev);
    }
    if let Some(t) = v.get("target").and_then(|t| t.as_table()) {
        for cfg in t.values() {
            take(cfg, &mut normal, &mut dev);
        }
    }
    (normal, dev)
}

/// The dependency tables of a parsed manifest: `[dependencies]`, `[dev-dependencies]`, `[build-dependencies]`, their
/// `[workspace.*]` forms and every `[target.<cfg>.*]` form.
fn dep_tables(v: &toml::Value) -> Vec<&toml::Value> {
    let mut tables: Vec<&toml::Value> = Vec::new();
    for k in ["dependencies", "dev-dependencies", "build-dependencies"] {
        tables.extend(v.get(k));
        tables.extend(v.get("workspace").and_then(|w| w.get(k)));
    }
    if let Some(t) = v.get("target").and_then(|t| t.as_table()) {
        for cfg in t.values() {
            for k in ["dependencies", "dev-dependencies", "build-dependencies"] {
                tables.extend(cfg.get(k));
            }
        }
    }
    tables
}

/// Whether the dependency entry `key = dep` is `krate` (by key or `package`) with `feat` in its `features`.
fn enables(key: &str, dep: &toml::Value, krate: &str, feat: &str) -> bool {
    let is_it = key == krate || dep.get("package").and_then(|x| x.as_str()) == Some(krate);
    is_it
        && dep
            .get("features")
            .and_then(|x| x.as_array())
            .is_some_and(|a| a.iter().any(|x| x.as_str() == Some(feat)))
}

/// No first-party manifest enables a banned feature of a crate (SEAM-01 0.11), neither in the crate's dependency entry
/// nor as a feature forward (`"quinn/platform-verifier"`, `"quinn?/platform-verifier"`).
pub fn check_banned_features(
    manifests: &[(String, String)],
    banned: &BTreeMap<String, Vec<String>>,
    f: &mut Findings,
) {
    for (krate, features) in banned {
        for feat in features {
            // SEAM-01 INV-WS-53: a first-party manifest never turns on a crate feature that trusts the OS certificate
            // store; the forward form names the dependency by its key, which is the crate name unless renamed
            let fwd = Regex::new(&format!(
                r#""{}\??/{}""#,
                regex::escape(krate),
                regex::escape(feat)
            ))
            .ok();
            for (path, text) in manifests {
                let Ok(v) = toml::from_str::<toml::Value>(text) else {
                    continue;
                };
                let in_entry = dep_tables(&v).iter().any(|t| {
                    t.as_table()
                        .is_some_and(|t| t.iter().any(|(k, d)| enables(k, d, krate, feat)))
                });
                if in_entry || fwd.as_ref().is_some_and(|r| r.is_match(text)) {
                    f.err(format!(
                        "INV-WS-53: {path} enables `{krate}` feature `{feat}`; see dependency-policy.toml [first-party] banned-features"
                    ));
                }
            }
        }
    }
}

/// The features `start` turns on within its own `[features]` table, `start` included (plain names only; `dep:` and
/// `crate/feature` entries reach other packages).
fn own_feature_closure(features: Option<&toml::Value>, start: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut todo = vec![start.to_owned()];
    while let Some(name) = todo.pop() {
        if !seen.insert(name.clone()) {
            continue;
        }
        let next = features
            .and_then(|t| t.get(&name))
            .and_then(|v| v.as_array())
            .into_iter()
            .flatten()
            .filter_map(|x| x.as_str())
            .filter(|s| !s.contains('/') && !s.starts_with("dep:"));
        todo.extend(next.map(str::to_owned));
    }
    seen
}

/// SEAM-15 OD-KEY-07 (b), `dependency-policy.toml` `[first-party.granted-features]`: a granted feature
/// (`nv-stx-secret-mem/inherited-fd`) is enabled only by its listed packages. Refused, for every other manifest:
/// (a) a dependency entry of the crate (any table, renamed or not) whose `features` name it; (b) a `[features]` forward
/// `"crate/feat"` or `"crate?/feat"`; (c) a workspace-root `[workspace.dependencies]` entry naming it, for any grant
/// (it would enable the feature for every member that inherits the entry); (d) in the owner itself, any other feature
/// (`default` included) whose closure reaches it, and a grant of a feature the owner does not declare.
pub fn check_granted_features(
    manifests: &[Owned],
    grants: &BTreeMap<String, Vec<String>>,
    f: &mut Findings,
) {
    for (key, grantees) in grants {
        let Some((krate, feat)) = key.split_once('/') else {
            f.err(format!(
                "INV-WS-57: dependency-policy.toml granted-features key {key} is not <crate>/<feature>"
            ));
            continue;
        };
        for m in manifests {
            let Ok(v) = toml::from_str::<toml::Value>(&m.text) else {
                continue;
            };
            let features = v.get("features");
            if m.pkg.as_deref() == Some(krate) {
                // SEAM-15 OD-KEY-07: ruling (b), rule (d): the owner never turns its granted feature on by itself
                if features.and_then(|t| t.get(feat)).is_none() {
                    f.err(format!(
                        "INV-WS-57: granted-features names {key}, which {krate} does not declare"
                    ));
                }
                for name in features
                    .and_then(|t| t.as_table())
                    .into_iter()
                    .flat_map(|t| t.keys())
                    .filter(|n| n.as_str() != feat)
                {
                    if own_feature_closure(features, name).contains(feat) {
                        f.err(format!(
                            "INV-WS-57: {} feature `{name}` enables its granted feature `{feat}`; only {grantees:?} \
                             may enable it",
                            m.path
                        ));
                    }
                }
                continue;
            }
            let granted = m
                .pkg
                .as_ref()
                .is_some_and(|p| grantees.iter().any(|g| g == p));
            if granted {
                continue;
            }
            // SEAM-15 OD-KEY-07: ruling (b), rules (a) and (c): a dependency entry, the root's workspace pin included
            let in_entry = dep_tables(&v).iter().any(|t| {
                t.as_table()
                    .is_some_and(|t| t.iter().any(|(k, d)| enables(k, d, krate, feat)))
            });
            // (b) a feature forward to the crate's feature
            let forward = features
                .and_then(|t| t.as_table())
                .into_iter()
                .flat_map(|t| t.values())
                .filter_map(|x| x.as_array())
                .flatten()
                .filter_map(|x| x.as_str())
                .any(|s| s == format!("{krate}/{feat}") || s == format!("{krate}?/{feat}"));
            if in_entry || forward {
                f.err(format!(
                    "INV-WS-57: {} enables `{key}`; dependency-policy.toml [first-party.granted-features] grants it \
                     only to {grantees:?}",
                    m.path
                ));
            }
        }
    }
}

/// No first-party source makes a call clippy cannot name (SEAM-01 0.11): a source that names the entry's crate
/// (underscored, outside comments and strings) and matches its pattern fails. A malformed pattern is a policy error.
pub fn check_banned_calls(sources: &[(String, String)], banned: &[BannedCall], f: &mut Findings) {
    for c in banned {
        let Ok(pat) = Regex::new(&c.pattern) else {
            f.err(format!(
                "INV-WS-53: dependency-policy.toml banned-calls pattern {:?} for `{}` is not a valid regex",
                c.pattern, c.krate
            ));
            continue;
        };
        let Ok(names) = Regex::new(&format!(
            r"\b{}\b",
            regex::escape(&c.krate.replace('-', "_"))
        )) else {
            continue;
        };
        for (path, text) in sources {
            let code = strip_rust_noncode(text);
            // SEAM-01 INV-WS-53: a call that trusts the OS certificate store or skips verification, in a file that uses
            // the crate
            if names.is_match(&code) && pat.is_match(&code) {
                f.err(format!(
                    "INV-WS-53: {path} calls a banned `{}` API: {}",
                    c.krate, c.reason
                ));
            }
        }
    }
}

/// SEAM-01 0.33 (INV-WS-59, CT-WS-59): no release graph holds a test-tier crate (the AWS SDK of the DEV-0 S3 test
/// driver) or a feature only it enables (crc-fast `ffi`, `panic-handler`). Every `[artifacts]` entry that is a
/// workspace package is resolved per build `xtask dist` accepts for it (`dist::build_matrix`, dist's own `cargo tree`
/// arguments, normal edges: the linked graph). It fails closed: a package with no accepted build, a resolution error or
/// a graph without the package itself is a finding, never a pass. (`nv-stx-helper` is a bin of the agent package.)
pub fn check_test_tier_out_of_release(
    ws: &Workspace,
    layers: &Layers,
    resolve: &mut crate::unsafe_check::Resolver<'_>,
    f: &mut Findings,
) {
    for pkg in layers.artifacts.keys() {
        let Some(p) = ws.pkgs.get(pkg) else {
            continue;
        };
        let matrix = crate::dist::build_matrix(p);
        if matrix.is_empty() {
            f.err(format!(
                "INV-WS-59: release package {pkg} has no build dist accepts, so its graph cannot be checked"
            ));
        }
        for b in &matrix {
            let what = format!(
                "{pkg} ({} {} {})",
                b.class,
                b.target,
                b.deployment_profile.as_deref().unwrap_or("default")
            );
            match resolve(pkg, b) {
                Err(e) => f.err(format!(
                    "INV-WS-59: could not resolve release {what}: {e:#}"
                )),
                Ok(nodes) if !nodes.iter().any(|n| n.name == *pkg) => f.err(format!(
                    "INV-WS-59: the resolved graph of release {what} lacks the package itself"
                )),
                Ok(nodes) => {
                    for e in nv_stx_build::graph::test_tier_findings(&nodes) {
                        f.err(format!("INV-WS-59: release {what}: {e}"));
                    }
                }
            }
        }
    }
}

/// CT-WS-61 (SEAM-01 0.77), the resolved half of a `[[forbidden]]` row's admitted optional edge (`optional_via`): for
/// every `[artifacts]` package of the row's `from` that is not a grantee, on every build `xtask dist` accepts, the
/// resolved graph holds no `to` crate and does not activate the admitted feature (for INV-WS-61: no lb, kms or
/// verifier build holds `nv-stx-journal` or the kernel's `audit-spool`). A resolution failure is a finding.
pub fn check_optional_via_resolved(
    ws: &Workspace,
    layers: &Layers,
    resolve: &mut crate::unsafe_check::Resolver<'_>,
    f: &mut Findings,
) {
    for rule in &layers.forbidden {
        let Some(v) = &rule.optional_via else {
            continue;
        };
        let froms: BTreeSet<String> = rule
            .from
            .iter()
            .flat_map(|s| layers.members(s))
            .filter(|p| layers.artifacts.contains_key(p) && !v.grantees.contains(p))
            .collect();
        for pkg in &froms {
            let Some(p) = ws.pkgs.get(pkg) else {
                continue;
            };
            let matrix = crate::dist::build_matrix(p);
            if matrix.is_empty() {
                f.err(format!(
                    "{}: release package {pkg} has no build dist accepts, so its graph cannot be checked",
                    rule.rule
                ));
            }
            for b in &matrix {
                let what = format!(
                    "{pkg} ({} {} {})",
                    b.class,
                    b.target,
                    b.deployment_profile.as_deref().unwrap_or("default")
                );
                match resolve(pkg, b) {
                    Err(e) => f.err(format!(
                        "{}: could not resolve release {what}: {e:#}",
                        rule.rule
                    )),
                    Ok(nodes) if !nodes.iter().any(|n| n.name == *pkg) => f.err(format!(
                        "{}: the resolved graph of release {what} lacks the package itself",
                        rule.rule
                    )),
                    Ok(nodes) => {
                        for n in &nodes {
                            if rule
                                .to
                                .iter()
                                .any(|t| crate::layers::glob_match(t, &n.name))
                            {
                                f.err(format!("{}: release {what} resolves {}", rule.rule, n.name));
                            }
                            if n.name == v.package && n.features.contains(&v.feature) {
                                f.err(format!(
                                    "{}: release {what} resolves {}/{}, granted only to {:?}",
                                    rule.rule, v.package, v.feature, v.grantees
                                ));
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Resolves the direct dependents (normal edges) of one third-party crate in one dist build's graph of a package.
pub type DependentsResolver<'a> =
    dyn FnMut(&str, &crate::dist::DistBuild, &str) -> Result<Vec<String>> + 'a;

/// S5.4 slice 3 (nv-stx's SEAM-01 ruling, condition 7; the resolved half of INV-WS-57's confinement): every
/// `[first-party.resolved-parents]` crate is reached ONLY through its listed first-party packages in every release graph.
/// For every `[artifacts]` package, on every build `xtask dist` accepts (`dist::build_matrix`, dist's own `cargo tree`
/// arguments, normal edges: the linked graph), whose resolved graph holds the crate, each package that depends on the
/// crate directly must be listed; every path to the crate then passes through a listed package. The oracle is Cargo's
/// resolution of the graph (`cargo tree -i`), never the manifests `check-layers` and [`check_confined`] read. It fails
/// closed: a package with no accepted build, a resolution error, or a graph without the package is a finding.
pub fn check_resolved_parents(
    ws: &Workspace,
    layers: &Layers,
    parents: &BTreeMap<String, Vec<String>>,
    resolve: &mut crate::unsafe_check::Resolver<'_>,
    dependents: &mut DependentsResolver<'_>,
    f: &mut Findings,
) {
    if parents.is_empty() {
        return;
    }
    for pkg in layers.artifacts.keys() {
        let Some(p) = ws.pkgs.get(pkg) else {
            continue;
        };
        let matrix = crate::dist::build_matrix(p);
        if matrix.is_empty() {
            f.err(format!(
                "INV-WS-57: release package {pkg} has no build dist accepts, so its graph cannot be checked"
            ));
        }
        for b in &matrix {
            let what = format!(
                "{pkg} ({} {} {})",
                b.class,
                b.target,
                b.deployment_profile.as_deref().unwrap_or("default")
            );
            let nodes = match resolve(pkg, b) {
                Err(e) => {
                    f.err(format!(
                        "INV-WS-57: could not resolve release {what}: {e:#}"
                    ));
                    continue;
                }
                Ok(nodes) if !nodes.iter().any(|n| n.name == *pkg) => {
                    f.err(format!(
                        "INV-WS-57: the resolved graph of release {what} lacks the package itself"
                    ));
                    continue;
                }
                Ok(nodes) => nodes,
            };
            for (krate, allowed) in parents {
                if !nodes.iter().any(|n| n.name == *krate) {
                    continue;
                }
                match dependents(pkg, b, krate) {
                    Err(e) => f.err(format!(
                        "INV-WS-57: could not resolve the dependents of {krate} in release {what}: {e:#}"
                    )),
                    Ok(ds) if ds.is_empty() => f.err(format!(
                        "INV-WS-57: release {what} holds {krate} but its dependents did not resolve"
                    )),
                    Ok(ds) => {
                        for d in ds.iter().filter(|d| !allowed.contains(d)) {
                            f.err(format!(
                                "INV-WS-57: release {what}: {d} depends on {krate}, which a release graph reaches only through {allowed:?}"
                            ));
                        }
                    }
                }
            }
        }
    }
}

/// The real [`DependentsResolver`]: `cargo tree` with dist's own arguments (`nv_stx_build::pipeline::tree_args`, normal
/// edges, the graph `xtask dist` audits for a binary), inverted at the crate and one level deep.
pub fn cargo_tree_dependents(
    root: &Path,
) -> impl FnMut(&str, &crate::dist::DistBuild, &str) -> Result<Vec<String>> + '_ {
    move |pkg, b, krate| {
        let mut a = nv_stx_build::pipeline::tree_args(
            pkg,
            &b.target,
            "normal",
            b.no_default_features,
            &b.features,
        );
        // dist's arguments with the depth prefix instead of none: depth 0 is the crate, depth 1 its direct dependents
        let at = a
            .iter()
            .position(|x| x == "--prefix")
            .context("tree_args has --prefix")?;
        let slot = a.get_mut(at + 1).context("--prefix has a value")?;
        *slot = "depth".to_owned();
        a.extend(["-i", krate, "--depth", "1"].map(str::to_owned));
        let mut c = Command::new("cargo");
        c.current_dir(root).args(&a);
        Ok(parse_dependents(&run_capture(&mut c)?))
    }
}

/// The depth-1 package names of `cargo tree -i <crate> --prefix depth --depth 1` output (`1<name> v<version> …`).
pub fn parse_dependents(out: &str) -> Vec<String> {
    let mut v: Vec<String> = out
        .lines()
        .filter_map(|l| l.strip_prefix('1'))
        .filter(|l| !l.starts_with(|c: char| c.is_ascii_digit()))
        .filter_map(|l| l.split_whitespace().next())
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// CT-WS-14: a lockfile that changed against the base ref without any manifest change of its workspace is rejected
/// (a lock-only `cargo update`, including a `--precise` change, must be pinned in the manifest that adopts the
/// version). `changed` is the merge-base-scoped change list. The `plugins/` lockfile also accepts root and
/// SDK crate manifests, because the nested workspace resolves the SDK crates by path.
pub fn lock_without_manifest(changed: &[String]) -> Vec<String> {
    let mut v = Vec::new();
    let manifest = |p: &String| p.ends_with("Cargo.toml");
    if changed.iter().any(|p| p == "Cargo.lock")
        && !changed
            .iter()
            .any(|p| manifest(p) && !p.starts_with("plugins/") && !p.starts_with("fuzz/"))
    {
        v.push("Cargo.lock".to_owned());
    }
    if changed.iter().any(|p| p == "plugins/Cargo.lock")
        && !changed.iter().any(|p| {
            manifest(p)
                && (p.starts_with("plugins/")
                    || p == "Cargo.toml"
                    || p.starts_with("crates/nv-stx-plugin-sdk"))
        })
    {
        v.push("plugins/Cargo.lock".to_owned());
    }
    v
}

/// The trees where first-party C/C++ of any kind may live (INV-WS-02).
const NATIVE_SHIM_TREES: [&str; 2] = ["native/nvidia-shim/", "native/fabric-shim/"];
/// Header-only interface directories (INV-WS-02, SEAM-01 0.40): direct-child `*.h` files with declarations only.
const NATIVE_INCLUDE: &str = "native/include/";
const SCHEMAS_FFI: &str = "schemas/ffi/";
/// Build files never allowed beside header-only interface files.
const BUILD_FILES: [&str; 4] = ["CMakeLists.txt", "Makefile", "build.rs", "meson.build"];

/// CT-WS-26: first-party C/C++ lives only in the two shim trees, plus header-only interface files in
/// `native/include/` and `schemas/ffi/` (SEAM-01 0.40). Vendored third-party trees under `vendor/rust/` are not
/// first-party; their native code is declared in `vendored.toml` (`native`, checked by CT-WS-46).
pub fn check_native_sources(root: &Path, files: &[String], f: &mut Findings) {
    for r in files {
        let name = r.rsplit('/').next().unwrap_or_default();
        let ext = if name.contains('.') {
            name.rsplit('.').next().unwrap_or_default()
        } else {
            ""
        };
        let c_cpp = ["c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx"].contains(&ext);
        let build = BUILD_FILES.contains(&name) || ext == "cmake";
        if NATIVE_SHIM_TREES.iter().any(|t| r.starts_with(t))
            || r.starts_with(&format!("{}/", crate::workspace::VENDOR_RUST))
        {
            continue;
        }
        // SEAM-01 INV-WS-02: native/include holds direct-child header-only *.h files and nothing else
        if let Some(rest) = r.strip_prefix(NATIVE_INCLUDE) {
            if rest.contains('/') || ext != "h" {
                f.err(format!(
                    "INV-WS-02: {r} in native/include/, which holds only direct-child header-only *.h files"
                ));
            } else {
                check_header_only(root, r, f);
            }
            continue;
        }
        if let Some(rest) = r.strip_prefix(SCHEMAS_FFI) {
            if build {
                f.err(format!(
                    "INV-WS-02: build file {r} beside header-only interface files"
                ));
            } else if c_cpp && (rest.contains('/') || ext != "h") {
                f.err(format!(
                    "INV-WS-02: C/C++ file {r} in schemas/ffi/, which admits only direct-child header-only *.h files"
                ));
            } else if c_cpp {
                check_header_only(root, r, f);
            }
            continue;
        }
        if c_cpp {
            f.err(format!(
                "INV-WS-02: C/C++ source {r} outside native/nvidia-shim, native/fabric-shim and the header-only \
                 interface files"
            ));
        }
    }
}

fn check_header_only(root: &Path, r: &str, f: &mut Findings) {
    match std::fs::read_to_string(root.join(r)) {
        Ok(text) => {
            if let Some(why) = header_body(&text) {
                f.err(format!("INV-WS-02: {r} is not header-only: {why}"));
            }
        }
        Err(e) => f.err(format!(
            "INV-WS-02: cannot read {r} to check it is header-only: {e}"
        )),
    }
}

/// Why a header is not declarations only, if it is not: a function body (`)` then `{`, outside comments and
/// preprocessor lines), an `inline` function, or a `#define` whose replacement contains `{` (a body hidden in a
/// macro). Struct, union and enum bodies follow a name or keyword, not `)`; constant and expression macros pass.
fn header_body(text: &str) -> Option<String> {
    let code = strip_c_comments(text);
    let mut kept = String::new();
    let mut continued = false;
    let mut directive_text = String::new();
    for line in code.lines() {
        let directive = continued || line.trim_start().starts_with('#');
        continued = directive && line.trim_end().ends_with('\\');
        if directive {
            directive_text.push_str(line);
            directive_text.push(' ');
            if !continued {
                // SEAM-01 INV-WS-02: a #define carrying `{` can expand to a function or statement body
                let d = directive_text
                    .trim_start()
                    .trim_start_matches('#')
                    .trim_start();
                if d.starts_with("define") && d.contains('{') {
                    return Some("a #define whose replacement contains `{`".to_owned());
                }
                directive_text.clear();
            }
        } else {
            kept.push_str(line);
            kept.push('\n');
        }
    }
    // fail closed: a pattern that does not compile reports the header instead of passing it
    let (inline, body) = match (
        Regex::new(r"\binline\b"),
        Regex::new(r"\)\s*(__attribute__\s*\(\(.*?\)\)\s*)?\{"),
    ) {
        (Ok(i), Ok(b)) => (i, b),
        (Err(e), _) | (_, Err(e)) => return Some(format!("the header check could not run ({e})")),
    };
    if inline.is_match(&kept) {
        return Some("an inline function".to_owned());
    }
    body.find(&kept).map(|m| {
        let line = kept[..m.start()].lines().count();
        format!("a function body (code line {line} after comments and directives are removed)")
    })
}

/// `text` with `/* */` and `//` comments, and the contents of string and character literals, replaced by spaces
/// (newlines kept).
fn strip_c_comments(text: &str) -> String {
    let b = text.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'/' if b.get(i + 1) == Some(&b'*') => {
                i += 2;
                while i < b.len() && !(b[i] == b'*' && b.get(i + 1) == Some(&b'/')) {
                    out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
                i += 2;
            }
            b'/' if b.get(i + 1) == Some(&b'/') => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            q @ (b'"' | b'\'') => {
                // a literal's contents are blanked too, so a `) {` inside a string is not read as code
                out.push(q);
                i += 1;
                while i < b.len() && b[i] != q {
                    if b[i] == b'\\' && i + 1 < b.len() {
                        out.push(b' ');
                        i += 1;
                    }
                    out.push(if b[i] == b'\n' { b'\n' } else { b' ' });
                    i += 1;
                }
                if i < b.len() {
                    out.push(q);
                    i += 1;
                }
            }
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The advisory canary's crate: smallvec 1.6.0 is affected by RUSTSEC-2021-0003 (buffer overflow in
/// `SmallVec::insert_many`, patched in 1.6.1). A long-published advisory, so the canary never depends on the newest
/// advisory-db entries.
pub const CANARY_FLAGGED: (&str, &str) = ("1.6.0", "RUSTSEC-2021-0003");
/// The patched version: the paired positive that tells a working cargo-deny from a broken harness.
pub const CANARY_PATCHED: &str = "1.6.1";
const CANARY_METADATA: &str = include_str!("../fixtures/deny-canary.metadata.json");

/// Outcome of the advisory canary (CT-WS-05): `cargo deny check advisories` with the root `deny.toml` over a one-crate
/// graph, once at the flagged version and once at the patched version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CanaryVerdict {
    /// The flagged version failed naming the advisory and the patched version passed.
    Pass,
    /// cargo-deny accepted the flagged version: the root policy no longer fails a RUSTSEC-flagged release.
    ProductFailure(String),
    /// The patched version failed too, or the failure did not name the advisory: cargo-deny, the advisory database or
    /// the fixture is broken, so the run proves nothing (NO DATA, not a pass).
    HarnessFailure(String),
}

/// Judges the two canary runs: (success, combined output) for the flagged and the patched graph.
pub fn canary_verdict(
    flagged: (bool, &str),
    patched: (bool, &str),
    advisory: &str,
) -> CanaryVerdict {
    if !patched.0 {
        return CanaryVerdict::HarnessFailure(format!(
            "the patched graph (smallvec {CANARY_PATCHED}) failed cargo-deny advisories too"
        ));
    }
    if flagged.0 {
        return CanaryVerdict::ProductFailure(format!(
            "cargo-deny passed smallvec {}, which {advisory} flags",
            CANARY_FLAGGED.0
        ));
    }
    if !flagged.1.contains(advisory) {
        return CanaryVerdict::HarnessFailure(format!(
            "the flagged graph failed without naming {advisory}"
        ));
    }
    CanaryVerdict::Pass
}

/// Writes the canary graph at `version` under `dir`: the manifest, a lockfile and the cargo-metadata document that
/// cargo-deny reads (`--metadata-path`), so the run needs no registry access, only the advisory database.
pub fn write_canary(dir: &Path, version: &str) -> Result<std::path::PathBuf> {
    std::fs::create_dir_all(dir.join("src"))?;
    std::fs::write(
        dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"deny-canary\"\nversion = \"0.0.0\"\nedition = \"2021\"\npublish = false\n\
             license = \"MIT\"\n\n[dependencies]\nsmallvec = \"={version}\"\n\n[workspace]\n"
        ),
    )?;
    std::fs::write(dir.join("src/lib.rs"), "")?;
    std::fs::write(
        dir.join("Cargo.lock"),
        format!(
            "version = 4\n\n[[package]]\nname = \"deny-canary\"\nversion = \"0.0.0\"\ndependencies = [\"smallvec\"]\n\n\
             [[package]]\nname = \"smallvec\"\nversion = \"{version}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n"
        ),
    )?;
    let dir_text = dir
        .to_str()
        .context("canary directory is not valid UTF-8")?;
    let meta = dir.join("metadata.json");
    std::fs::write(
        &meta,
        CANARY_METADATA
            .replace("@FIXTURE_DIR@", dir_text)
            .replace("@SMALLVEC_VERSION@", version),
    )?;
    Ok(meta)
}

/// The canary's cargo-deny call: an advisories check of the synthetic `meta` graph against `config`, with the global
/// `--offline` when `offline` (`ci::deny_head`).
pub(crate) fn canary_deny_args(
    offline: bool,
    meta: &Path,
    config: &Path,
) -> Vec<std::ffi::OsString> {
    let mut a = crate::ci::deny_head(offline, &["--color", "never"]);
    a.push("--metadata-path".into());
    a.push(meta.into());
    a.push("--config".into());
    a.push(config.into());
    a.push("check".into());
    a.push("advisories".into());
    a
}

/// Runs the advisory canary against the root `deny.toml` (`xtask ci` step "cargo deny (advisory canary)"). With
/// `offline` (the network-off aarch64 leg, `ci::deny_offline`) it reads the advisory database the runner fetched before
/// ci and never fetches, so the canary still proves that copy flags the RUSTSEC release; an absent copy is a harness
/// failure, never a pass. Returns the verdict, so `ci` can tell a harness failure (NO DATA) from a product one.
#[allow(clippy::print_stdout)] // CLI report
pub fn run_canary(root: &Path, offline: bool) -> Result<CanaryVerdict> {
    let base = root.join("target/xtask/deny-canary");
    let run = |version: &str| -> Result<(bool, String)> {
        let meta = write_canary(&base.join(version), version)?;
        let out = Command::new("cargo")
            .current_dir(root)
            .args(canary_deny_args(offline, &meta, &root.join("deny.toml")))
            .output()
            .context("spawning cargo deny")?;
        let text = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        Ok((out.status.success(), text))
    };
    let flagged = run(CANARY_FLAGGED.0)?;
    let patched = run(CANARY_PATCHED)?;
    let verdict = canary_verdict(
        (flagged.0, &flagged.1),
        (patched.0, &patched.1),
        CANARY_FLAGGED.1,
    );
    match &verdict {
        CanaryVerdict::Pass => println!(
            "deny canary: smallvec {} refused ({}), smallvec {CANARY_PATCHED} accepted",
            CANARY_FLAGGED.0, CANARY_FLAGGED.1
        ),
        CanaryVerdict::ProductFailure(m) => println!("  error: CT-WS-05 deny canary: {m}"),
        CanaryVerdict::HarnessFailure(m) => {
            println!("  error: CT-WS-05 deny canary HARNESS FAILURE (no data): {m}");
            println!(
                "{}",
                patched.1.lines().take(20).collect::<Vec<_>>().join("\n")
            );
        }
    }
    Ok(verdict)
}

/// Options of `check-deps`.
#[derive(Debug, Default)]
pub struct Opts {
    /// Git ref the lockfile rule (CT-WS-14) is compared against (default `origin/main`).
    pub base: Option<String>,
}

/// The only flags `check-deps` takes. A retired flag (`--today`, `--dates`: the 14-day quarantine, removed in
/// SEAM-01 0.4) or a typo is refused, so a caller never believes a check ran that no longer exists.
pub const FLAGS: [&str; 1] = ["--base"];

/// The `check-deps` arguments (after the command name) that are not a known flag or a known flag's value.
pub fn unknown_args(args: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if FLAGS.contains(&a.as_str()) {
            it.next();
        } else {
            out.push(a.clone());
        }
    }
    out
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, opts: &Opts) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let policy = Policy::load(root)?;
    let mut f = Findings::default();
    let base = opts.base.clone().unwrap_or_else(|| "origin/main".into());
    // the CT-WS-14 lockfile rule compares against the base; an unresolvable base fails the gate instead of silently
    // comparing against nothing
    if run_capture(Command::new("git").current_dir(root).args([
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{base}^{{commit}}"),
    ]))
    .is_err()
    {
        f.err(format!(
            "INV-WS-12: base ref `{base}` does not resolve (fetch it, or pass --base REF)"
        ));
        return Ok(f.report("check-deps"));
    }
    let mut shipped = Vec::new();
    for lock in SHIPPED_LOCKS {
        if root.join(lock).exists() {
            shipped.push((lock.to_owned(), read(&root.join(lock))?));
        }
    }
    // The class checks read the shipped lockfiles only; fuzz/Cargo.lock (the dev-only cargo-fuzz graph) is checked
    // by cargo-deny against fuzz/deny.toml in `xtask ci`.
    let lock_names = lock_names(&shipped)?;
    println!(
        "check-deps: {} third-party package(s) in the shipped lockfiles; no publication-age rule (SEAM-01 0.4)",
        lock_names.len()
    );
    check_classes(&ws, &layers, &policy, &lock_names, &mut f);
    let vendored = crate::vendored::Registry::load(root)?;
    let db = crate::vendored::advisory_db_finding(&ws, crate::vendored::advisory_db(), &mut f);
    crate::vendored::check(root, &ws, &vendored, db.as_deref(), &mut f);
    let mut manifests = Vec::new();
    let mut sources = Vec::new();
    let mut owned_manifests = Vec::new();
    let mut owned_sources = Vec::new();
    for p in ws.pkgs.values() {
        let path = rel(root, &p.dir.join("Cargo.toml"));
        let text = read(&p.dir.join("Cargo.toml"))?;
        owned_manifests.push(Owned {
            pkg: Some(p.name.clone()),
            path: path.clone(),
            text: text.clone(),
        });
        manifests.push((path, text));
        for (path, text) in rust_sources(&p.dir) {
            owned_sources.push(Owned {
                pkg: Some(p.name.clone()),
                path: path.clone(),
                text: text.clone(),
            });
            sources.push((path, text));
        }
    }
    for m in ["Cargo.toml", "plugins/Cargo.toml", "fuzz/Cargo.toml"] {
        if root.join(m).exists() {
            let text = read(&root.join(m))?;
            owned_manifests.push(Owned {
                pkg: None,
                path: m.to_owned(),
                text: text.clone(),
            });
            manifests.push((m.to_owned(), text));
        }
    }
    check_confined(&owned_manifests, &owned_sources, policy.confined(), &mut f);
    check_granted_features(&owned_manifests, policy.granted_features(), &mut f);
    let edges: Vec<(String, String, DepKind)> = ws
        .pkgs
        .values()
        .flat_map(|p| {
            p.deps
                .iter()
                .map(|d| (p.name.clone(), d.name.clone(), d.kind))
        })
        .collect();
    check_confined_edges(&edges, policy.confined(), &mut f);
    let build_scripts: Vec<(String, bool)> = ws
        .pkgs
        .values()
        .map(|p| {
            (
                p.name.clone(),
                p.targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k == "custom-build")),
            )
        })
        .collect();
    check_first_party_build_scripts(&build_scripts, &mut f);
    check_banned_direct(&manifests, &sources, policy.banned_direct(), &mut f);
    check_banned_features(&manifests, policy.banned_features(), &mut f);
    check_banned_calls(&sources, policy.banned_calls(), &mut f);
    let mut resolve = crate::unsafe_check::cargo_tree_resolver(root);
    check_test_tier_out_of_release(&ws, &layers, &mut resolve, &mut f);
    check_optional_via_resolved(&ws, &layers, &mut resolve, &mut f);
    let mut dependents = cargo_tree_dependents(root);
    check_resolved_parents(
        &ws,
        &layers,
        policy.resolved_parents(),
        &mut resolve,
        &mut dependents,
        &mut f,
    );
    let files: Vec<String> = walk(root).iter().map(|p| rel(root, p)).collect();
    check_native_sources(root, &files, &mut f);
    let fuzz_deny = root.join(FUZZ_DENY);
    let fuzz_deny = if fuzz_deny.exists() {
        Some(read(&fuzz_deny)?)
    } else {
        None
    };
    check_fuzz_deny_scope(
        &read(&root.join("deny.toml"))?,
        fuzz_deny.as_deref(),
        &shipped,
        !walk(&root.join("fuzz/fuzz_targets")).is_empty(),
        &mut f,
    );
    for lock in lock_without_manifest(&crate::ci::changed_files(root, &base)) {
        f.err(format!(
            "INV-WS-12: {lock} changed against {base} without a manifest change (CT-WS-14); pin the adopted version in the manifest"
        ));
    }
    Ok(f.report("check-deps"))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A lockfile with one crates.io package `name version` (plus a first-party path package, which is never
    /// classified).
    fn lock_with(name: &str, version: &str) -> String {
        format!(
            "version = 4\n\n[[package]]\nname = \"{name}\"\nversion = \"{version}\"\n\
             source = \"registry+https://github.com/rust-lang/crates.io-index\"\n\n\
             [[package]]\nname = \"nv-stx-x\"\nversion = \"0.1.0\"\n"
        )
    }

    /// CT-WS-28 (SEAM-01 0.4): a version published the day before (`fresh 1.0.0`, 2026-10-31, checked on 2026-11-01)
    /// passes check-deps once it is classified, because no publication-age rule exists; an unclassified version still
    /// fails (the paired DENY that keeps the PRESERVE half from passing vacuously).
    #[test]
    fn ct_ws_28_fresh_release_passes_check_deps() {
        let policy = Policy::parse("[library]\ncrates = [\"fresh\"]\n").unwrap();
        let layers = Layers::load(&crate::root()).unwrap();
        let ws = Workspace::default();

        let names = lock_names(&[("Cargo.lock".into(), lock_with("fresh", "1.0.0"))]).unwrap();
        assert_eq!(
            names,
            BTreeSet::from(["fresh".to_owned()]),
            "path packages are not third-party"
        );
        let mut f = Findings::default();
        check_classes(&ws, &layers, &policy, &names, &mut f);
        assert!(
            f.ok(),
            "a classified release published yesterday passes: {f:?}"
        );

        let names = lock_names(&[("Cargo.lock".into(), lock_with("stray", "1.0.0"))]).unwrap();
        let mut f = Findings::default();
        check_classes(&ws, &layers, &policy, &names, &mut f);
        assert!(f.has("stray is not classified"), "{f:?}");
    }

    /// CT-WS-05 advisory canary: only "flagged fails naming the advisory, patched passes" is a pass; cargo-deny
    /// accepting the flagged version is a product failure; a failing patched run or an unnamed failure is the harness.
    #[test]
    fn ct_ws_05_advisory_canary_verdict() {
        let id = CANARY_FLAGGED.1;
        let named = format!("error[vulnerability]: ...\n  ├ ID: {id}\nadvisories FAILED");
        assert_eq!(
            canary_verdict((false, &named), (true, "advisories ok"), id),
            CanaryVerdict::Pass
        );
        assert!(matches!(
            canary_verdict((true, "advisories ok"), (true, "advisories ok"), id),
            CanaryVerdict::ProductFailure(_)
        ));
        assert!(matches!(
            canary_verdict((false, "failed to fetch advisory database"), (true, ""), id),
            CanaryVerdict::HarnessFailure(_)
        ));
        assert!(matches!(
            canary_verdict(
                (false, &named),
                (false, "failed to fetch advisory database"),
                id
            ),
            CanaryVerdict::HarnessFailure(_)
        ));
    }

    /// The committed canary template renders to a parseable cargo-metadata document naming the requested version
    /// and the fixture directory, with no placeholder left.
    #[test]
    fn deny_canary_fixture_renders() {
        let dir = std::env::temp_dir().join(format!("nvstx-deny-canary-{}", std::process::id()));
        let meta = write_canary(&dir, CANARY_FLAGGED.0).unwrap();
        let text = std::fs::read_to_string(&meta).unwrap();
        assert!(!text.contains("@FIXTURE_DIR@"));
        assert!(!text.contains("@SMALLVEC_VERSION@"));
        let v: serde_json::Value = serde_json::from_str(&text).unwrap();
        let pkgs = v["packages"].as_array().unwrap();
        assert!(
            pkgs.iter()
                .any(|p| p["name"] == "smallvec" && p["version"] == CANARY_FLAGGED.0)
        );
        assert_eq!(v["workspace_root"].as_str(), dir.to_str());
        assert!(parse_lock(&std::fs::read_to_string(dir.join("Cargo.lock")).unwrap()).is_ok());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The retired quarantine flags are refused rather than silently ignored; `--base REF` is still accepted.
    #[test]
    fn check_deps_refuses_retired_quarantine_flags() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert!(unknown_args(&s(&["--base", "origin/main"])).is_empty());
        assert_eq!(
            unknown_args(&s(&["--today", "2026-11-01"])),
            s(&["--today", "2026-11-01"])
        );
        assert_eq!(
            unknown_args(&s(&["--base", "HEAD", "--dates", "d.json"])),
            s(&["--dates", "d.json"])
        );
    }

    #[test]
    fn ct_ws_14_lockfile_without_manifest_change_rejected() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            lock_without_manifest(&s(&["Cargo.lock"])),
            vec!["Cargo.lock"]
        );
        assert_eq!(
            lock_without_manifest(&s(&["Cargo.lock", "plugins/Cargo.toml"])),
            vec!["Cargo.lock"]
        );
        assert!(
            lock_without_manifest(&s(&["Cargo.lock", "crates/nv-stx-identity/Cargo.toml"]))
                .is_empty()
        );
        assert!(lock_without_manifest(&s(&["Cargo.lock", "Cargo.toml"])).is_empty());
        assert_eq!(
            lock_without_manifest(&s(&["plugins/Cargo.lock"])),
            vec!["plugins/Cargo.lock"]
        );
        assert!(
            lock_without_manifest(&s(&[
                "plugins/Cargo.lock",
                "plugins/cp-007-validator/Cargo.toml"
            ]))
            .is_empty()
        );
        assert!(
            lock_without_manifest(&s(&[
                "plugins/Cargo.lock",
                "crates/nv-stx-plugin-sdk/Cargo.toml"
            ]))
            .is_empty()
        );
        assert!(
            lock_without_manifest(&s(&["crates/nv-stx-types/src/lib.rs"])).is_empty(),
            "no lockfile change"
        );
    }

    #[test]
    fn ct_ws_26_c_sources_only_under_native() {
        let mut f = Findings::default();
        check_native_sources(
            Path::new("/"),
            &["providers/cp-010-compression/src/x.c".into()],
            &mut f,
        );
        assert!(!f.ok());
        let mut f = Findings::default();
        check_native_sources(
            Path::new("/"),
            &["native/nvidia-shim/src/x.c".into()],
            &mut f,
        );
        assert!(f.ok());
        // Vendored third-party trees are exempt (declared via vendored.toml `native`, CT-WS-46) ...
        let mut f = Findings::default();
        check_native_sources(
            Path::new("/"),
            &["vendor/rust/toy-0000000/csrc/x.c".into()],
            &mut f,
        );
        assert!(f.ok());
        // ... but only under vendor/rust/, not vendor/ in general or a lookalike prefix.
        let mut f = Findings::default();
        check_native_sources(
            Path::new("/"),
            &["vendor/rustish/x.c".into(), "vendor/nvidia/x.c".into()],
            &mut f,
        );
        assert!(f.has("vendor/rustish/x.c") && f.has("vendor/nvidia/x.c"));
        // since SEAM-01 0.40, native/ outside the two shim trees and native/include is refused
        let mut f = Findings::default();
        check_native_sources(
            Path::new("/"),
            &[
                "native/other/x.c".into(),
                "native/fabric-shim/src/y.c".into(),
            ],
            &mut f,
        );
        assert!(f.has("native/other/x.c") && !f.has("native/fabric-shim/src/y.c"));
    }

    /// A scratch tree for the header-only cases, removed on drop.
    struct HeaderTree(std::path::PathBuf);
    impl HeaderTree {
        fn new(tag: &str, files: &[(&str, &str)]) -> HeaderTree {
            let d =
                std::env::temp_dir().join(format!("nvstx-ct-ws-26-{tag}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            for (p, text) in files {
                let path = d.join(p);
                std::fs::create_dir_all(path.parent().unwrap()).unwrap();
                std::fs::write(path, text).unwrap();
            }
            HeaderTree(d)
        }
        fn check(&self, files: &[&str]) -> Findings {
            let mut f = Findings::default();
            let v: Vec<String> = files.iter().map(|s| (*s).to_owned()).collect();
            check_native_sources(&self.0, &v, &mut f);
            f
        }
    }
    impl Drop for HeaderTree {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    const DECLARATIONS_ONLY: &str = "/* a header { with braces in a comment ) { */\n\
        // x-nv-stx-seam-version: 0.40 ) {\n\
        #ifndef X_H\n#define X_H\n#include <stdint.h>\n\
        #define NVSTX_E_PANIC (-63)\n\
        #define NVSTX_MIN(a, b) ((a) < (b) ? (a) : (b))\n\
        #define NVSTX_MULTI(a, b) \\\n  ((a) + \\\n   (b))\n\
        #ifdef __cplusplus\nextern \"C\" {\n#endif\n\
        typedef int32_t nvstx_status_t;\n\
        typedef struct nvstx_hdr { uint32_t struct_size; uint32_t struct_version; uint64_t required_flags; } nvstx_hdr_t;\n\
        typedef enum { NVSTX_A = 0, NVSTX_B = 1 } nvstx_e_t;\n\
        typedef union { uint64_t u; double d; } nvstx_u_t;\n\
        typedef struct {\n  nvstx_hdr_t hdr;\n  int32_t (*submit)(void *ctx, const void *in, size_t n);\n} nvstx_api_t;\n\
        int32_t nvstx_provider_query_v1(uint32_t major, uint32_t minor, nvstx_api_t *out, size_t out_size);\n\
        _Static_assert(sizeof(nvstx_hdr_t) == 16, \"hdr is 16 bytes ) {\");\n\
        #ifdef __cplusplus\n}\n#endif\n#endif\n";

    #[test]
    fn ct_ws_26_header_only_interface_files_are_admitted() {
        // PRESERVE: declarations-only headers in both globs, and the schemas next to them
        let t = HeaderTree::new(
            "ok",
            &[
                ("native/include/nvstx_common.h", DECLARATIONS_ONLY),
                ("schemas/ffi/ext-provider-abi.v1.h", DECLARATIONS_ONLY),
                ("schemas/ffi/capability-report.v1.schema.json", "{}"),
            ],
        );
        let f = t.check(&[
            "native/include/nvstx_common.h",
            "schemas/ffi/ext-provider-abi.v1.h",
            "schemas/ffi/capability-report.v1.schema.json",
            "native/nvidia-shim/src/x.c",
        ]);
        assert!(f.ok(), "declarations-only headers are admitted");
    }

    #[test]
    fn ct_ws_26_header_only_dirs_refuse_code_build_files_and_other_types() {
        let body = "int g(void) { return 1; }\n";
        let inline = "static inline int f(void) { return 0; }\n";
        let t = HeaderTree::new(
            "deny",
            &[
                ("native/include/x.c", "int x;\n"),
                ("native/include/CMakeLists.txt", "add_library(x)\n"),
                ("native/include/sub/y.h", "int y;\n"),
                ("native/include/f.h", inline),
                ("native/include/g.h", body),
                ("schemas/ffi/x.cc", "int x;\n"),
                ("schemas/ffi/build.rs", "fn main() {}\n"),
                ("schemas/ffi/h.h", body),
                ("schemas/ffi/k.cmake", "set(X 1)\n"),
                // a body hidden in a macro (nv-stx's #475 review, R1), on one line and across continuations
                (
                    "native/include/m.h",
                    "#define NVSTX_DEFINE_F static int nvstx_f(void) { return 1; }\nNVSTX_DEFINE_F\n",
                ),
                (
                    "schemas/ffi/m2.h",
                    "#define NVSTX_DEFINE_G \\\n  static int nvstx_g(void) \\\n  { return 2; }\nNVSTX_DEFINE_G\n",
                ),
            ],
        );
        let cases = [
            "native/include/x.c",
            "native/include/CMakeLists.txt",
            "native/include/sub/y.h",
            "native/include/f.h",
            "native/include/g.h",
            "schemas/ffi/x.cc",
            "schemas/ffi/build.rs",
            "schemas/ffi/h.h",
            "schemas/ffi/k.cmake",
            "native/include/m.h",
            "schemas/ffi/m2.h",
        ];
        for c in cases {
            // DENY: each case alone is refused, so one refusal cannot hide behind another
            assert!(!t.check(&[c]).ok(), "{c} was admitted");
        }
        let f = t.check(&["native/include/f.h"]);
        assert!(f.has("an inline function"));
        for m in ["native/include/m.h", "schemas/ffi/m2.h"] {
            assert!(
                t.check(&[m]).has("a #define whose replacement contains"),
                "{m}"
            );
        }
        let f = t.check(&["schemas/ffi/h.h"]);
        assert!(f.has("a function body"));
    }

    #[test]
    fn ct_ws_26_the_real_tree_has_no_misplaced_native_code() {
        // PRESERVE on the real repository: every file walk() finds passes
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let files: Vec<String> = walk(&root).iter().map(|p| rel(&root, p)).collect();
        assert!(
            files.iter().any(|p| p.starts_with("native/nvidia-shim/")),
            "harness: the walk found the shim"
        );
        let mut f = Findings::default();
        check_native_sources(&root, &files, &mut f);
        assert!(f.ok(), "the real tree passes CT-WS-26");
    }

    #[test]
    fn ring_only_transitively() {
        let banned = vec!["ring".to_owned()];
        // seeded workspace dependency on ring -> red
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "Cargo.toml".into(),
                "[workspace.dependencies]\nring = \"0.17\"\n".into(),
            )],
            &[],
            &banned,
            &mut f,
        );
        assert!(f.has("names `ring`"), "{f:?}");
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "crates/x/Cargo.toml".into(),
                "[dependencies]\nring = { workspace = true }\n".into(),
            )],
            &[],
            &banned,
            &mut f,
        );
        assert!(!f.ok());
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "crates/x/Cargo.toml".into(),
                "[dependencies]\nrustls = { workspace = true, features = [\"ring\"] }\n".into(),
            )],
            &[],
            &banned,
            &mut f,
        );
        assert!(f.has("enables a `ring` feature"));
        let mut f = Findings::default();
        check_banned_direct(
            &[],
            &[("src/lib.rs".into(), "use ring::digest;".into())],
            &banned,
            &mut f,
        );
        assert!(f.has("calls the `ring` API"));
        // ring arriving transitively through a third-party crate (only the lockfile names it) -> green
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "crates/nv-stx-cp-019-tikv-metadata/Cargo.toml".into(),
                "[dependencies]\ntikv-client = { workspace = true }\n".into(),
            )],
            &[(
                "src/lib.rs".into(),
                "// ring:: is used by tikv-client internally\nfn spring() {}".into(),
            )],
            &banned,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
    }

    fn owned(pkg: Option<&str>, path: &str, text: &str) -> Owned {
        Owned {
            pkg: pkg.map(str::to_owned),
            path: path.to_owned(),
            text: text.to_owned(),
        }
    }

    /// CT-WS-55 (SEAM-01 0.17 INV-WS-57; nv-stx #80 review R3): the CBOR/COSE libraries are named only by
    /// nv-stx-dcbor. DENY another package's manifest or source and the nested fuzz root; PRESERVE the root pin and
    /// nv-stx-dcbor itself; and the committed policy confines all four crates to nv-stx-dcbor.
    #[test]
    fn ct_ws_55_cbor_confined_to_dcbor() {
        let policy = Policy::load(&crate::root()).unwrap();
        for k in ["ciborium", "ciborium-io", "ciborium-ll", "coset"] {
            assert_eq!(
                policy.confined().get(k),
                Some(&Confined::All(vec!["nv-stx-dcbor".to_owned()])),
                "{k} must be confined to nv-stx-dcbor"
            );
        }
        let confined = policy.confined();
        // PRESERVE: the workspace pin, the confined crate's manifest and source, and a lookalike identifier
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    None,
                    "Cargo.toml",
                    "[workspace.dependencies]\nciborium = \"=0.2.2\"\ncoset = \"=0.4.2\"\n",
                ),
                owned(
                    Some("nv-stx-dcbor"),
                    "crates/nv-stx-dcbor/Cargo.toml",
                    "[dependencies]\nciborium-ll = { workspace = true }\ncoset = { workspace = true }\n",
                ),
            ],
            &[
                owned(
                    Some("nv-stx-dcbor"),
                    "crates/nv-stx-dcbor/src/cose.rs",
                    "use coset::CoseSign1; use ciborium_ll::Header;",
                ),
                owned(
                    Some("nv-stx-types"),
                    "crates/nv-stx-types/src/x.rs",
                    "// coset:: in a comment\nfn ciborium_like() {}",
                ),
            ],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // DENY: another package's manifest (by key and by `package` rename), its source, and the fuzz root
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    Some("nv-stx-types"),
                    "crates/nv-stx-types/Cargo.toml",
                    "[dependencies]\nciborium = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-rpc"),
                    "crates/nv-stx-rpc/Cargo.toml",
                    "[dev-dependencies]\ncose = { package = \"coset\", version = \"=0.4.2\" }\n",
                ),
                owned(
                    None,
                    "fuzz/Cargo.toml",
                    "[dependencies]\nciborium-ll = \"=0.2.2\"\n",
                ),
            ],
            &[owned(
                Some("nv-stx-identity"),
                "crates/nv-stx-identity/src/x.rs",
                "let v = ciborium::from_reader(r);",
            )],
            confined,
            &mut f,
        );
        assert!(
            f.has("crates/nv-stx-types/Cargo.toml names `ciborium`"),
            "{f:?}"
        );
        assert!(f.has("crates/nv-stx-rpc/Cargo.toml names `coset`"), "{f:?}");
        assert!(f.has("fuzz/Cargo.toml names `ciborium-ll`"), "{f:?}");
        assert!(
            f.has("crates/nv-stx-identity/src/x.rs calls the `ciborium` API"),
            "{f:?}"
        );
    }

    /// CT-WS-62 (SEAM-01 0.46 INV-WS-57; SEAM-02 0.27 INV-DM-32): the manifest half of the MintToken seal. The committed
    /// policy confines the first-party `nv-stx-mint-seal` to nv-stx-types and nv-stx-kernel. DENY a third package's
    /// normal, dev or build edge (by key and by `package` rename) and the nested plugins root; PRESERVE the root pin and
    /// both holders' edges (the kernel's dev-dependency use included).
    #[test]
    fn ct_ws_62_mint_seal_confined_to_types_and_kernel() {
        let policy = Policy::load(&crate::root()).unwrap();
        let confined = policy.confined();
        assert_eq!(
            confined.get("nv-stx-mint-seal"),
            Some(&Confined::All(vec![
                "nv-stx-types".to_owned(),
                "nv-stx-kernel".to_owned()
            ])),
            "nv-stx-mint-seal must be confined to nv-stx-types and nv-stx-kernel"
        );
        // PRESERVE
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    None,
                    "Cargo.toml",
                    "[workspace.dependencies]\nnv-stx-mint-seal = { path = \"crates/nv-stx-mint-seal\", version = \"=0.1.0\" }\n",
                ),
                owned(
                    Some("nv-stx-types"),
                    "crates/nv-stx-types/Cargo.toml",
                    "[dependencies]\nnv-stx-mint-seal = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-kernel"),
                    "crates/nv-stx-kernel/Cargo.toml",
                    "[dependencies]\nnv-stx-mint-seal = { workspace = true }\n[dev-dependencies]\nnv-stx-mint-seal = { workspace = true }\n",
                ),
            ],
            &[owned(
                Some("nv-stx-kernel"),
                "crates/nv-stx-kernel/src/authority.rs",
                "pub(crate) const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();",
            )],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // DENY
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/Cargo.toml",
                    "[dependencies]\nnv-stx-mint-seal = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/Cargo.toml",
                    "[dev-dependencies]\nseal = { package = \"nv-stx-mint-seal\", path = \"../../crates/nv-stx-mint-seal\" }\n",
                ),
                owned(
                    Some("nv-stx-metadata"),
                    "crates/nv-stx-metadata/Cargo.toml",
                    "[build-dependencies]\nnv-stx-mint-seal = { workspace = true }\n",
                ),
                owned(
                    None,
                    "plugins/Cargo.toml",
                    "[workspace.dependencies]\nnv-stx-mint-seal = { path = \"../crates/nv-stx-mint-seal\" }\n",
                ),
            ],
            &[owned(
                Some("nv-stx-auth"),
                "crates/nv-stx-auth/src/x.rs",
                "let t = nv_stx_mint_seal::token();",
            )],
            confined,
            &mut f,
        );
        for path in [
            "services/nv-stx-lb/Cargo.toml",
            "services/nv-stx-storage/Cargo.toml",
            "crates/nv-stx-metadata/Cargo.toml",
            "plugins/Cargo.toml",
        ] {
            assert!(
                f.has(&format!("{path} names `nv-stx-mint-seal`")),
                "{path}: {f:?}"
            );
        }
        assert!(
            f.has("crates/nv-stx-auth/src/x.rs calls the `nv-stx-mint-seal` API"),
            "{f:?}"
        );
    }

    /// CT-WS-66 (SEAM-01 0.69 INV-WS-57; SEAM-09 INV-TR-45): the manifest half of the buffer seal and of the broker
    /// crate's confinement. The committed policy confines `nv-stx-buffer-seal` to nv-stx-transport and
    /// nv-stx-kernel-buffers, and `nv-stx-kernel-buffers` to nv-stx-kernel (the XO's Q1 condition (a)). DENY: the
    /// kernel and nv-stx-lb naming the seal; nv-stx-lb naming the broker crate as a normal, a dev and a renamed
    /// dependency (condition (b): the kernel re-export is the only path); a source use outside the holders. PRESERVE:
    /// the root pins, the two seal holders' edges, the kernel's optional edge to the broker crate, and their sources.
    #[test]
    fn ct_ws_66_buffer_seal_and_broker_crate_are_confined() {
        let policy = Policy::load(&crate::root()).unwrap();
        let confined = policy.confined();
        assert_eq!(
            confined.get("nv-stx-buffer-seal"),
            Some(&Confined::All(vec![
                "nv-stx-transport".to_owned(),
                "nv-stx-kernel-buffers".to_owned()
            ])),
            "nv-stx-buffer-seal must be confined to nv-stx-transport and nv-stx-kernel-buffers"
        );
        assert_eq!(
            confined.get("nv-stx-kernel-buffers"),
            Some(&Confined::All(vec!["nv-stx-kernel".to_owned()])),
            "nv-stx-kernel-buffers must be confined to nv-stx-kernel"
        );
        // PRESERVE
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    None,
                    "Cargo.toml",
                    "[workspace.dependencies]\nnv-stx-buffer-seal = { path = \"crates/nv-stx-buffer-seal\", version = \"=0.1.0\" }\nnv-stx-kernel-buffers = { path = \"crates/nv-stx-kernel-buffers\", version = \"=0.1.0\" }\n",
                ),
                owned(
                    Some("nv-stx-transport"),
                    "crates/nv-stx-transport/Cargo.toml",
                    "[dependencies]\nnv-stx-buffer-seal = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-kernel-buffers"),
                    "crates/nv-stx-kernel-buffers/Cargo.toml",
                    "[dependencies]\nnv-stx-buffer-seal = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-kernel"),
                    "crates/nv-stx-kernel/Cargo.toml",
                    "[dependencies]\nnv-stx-kernel-buffers = { workspace = true, optional = true }\n",
                ),
            ],
            &[
                owned(
                    Some("nv-stx-kernel-buffers"),
                    "crates/nv-stx-kernel-buffers/src/lib.rs",
                    "use nv_stx_buffer_seal::issue;",
                ),
                owned(
                    Some("nv-stx-transport"),
                    "crates/nv-stx-transport/src/mint.rs",
                    "use nv_stx_buffer_seal::BufferSeal;",
                ),
                owned(
                    Some("nv-stx-kernel"),
                    "crates/nv-stx-kernel/src/resources/buffers/mod.rs",
                    "pub use nv_stx_kernel_buffers::*;",
                ),
            ],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // DENY
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    Some("nv-stx-kernel"),
                    "crates/nv-stx-kernel/Cargo.toml",
                    "[dependencies]\nnv-stx-buffer-seal = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/Cargo.toml",
                    "[dependencies]\nnv-stx-buffer-seal = { workspace = true }\nnv-stx-kernel-buffers = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/Cargo.toml",
                    "[dev-dependencies]\nnv-stx-kernel-buffers = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-object-io"),
                    "crates/nv-stx-object-io/Cargo.toml",
                    "[dependencies]\nkb = { package = \"nv-stx-kernel-buffers\", path = \"../nv-stx-kernel-buffers\" }\n",
                ),
            ],
            &[
                owned(
                    Some("nv-stx-kernel"),
                    "crates/nv-stx-kernel/src/lib.rs",
                    "let s = nv_stx_buffer_seal::issue();",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/src/x.rs",
                    "use nv_stx_kernel_buffers::HostPool;",
                ),
            ],
            confined,
            &mut f,
        );
        for (path, krate) in [
            ("crates/nv-stx-kernel/Cargo.toml", "nv-stx-buffer-seal"),
            ("services/nv-stx-lb/Cargo.toml", "nv-stx-buffer-seal"),
            ("services/nv-stx-lb/Cargo.toml", "nv-stx-kernel-buffers"),
            (
                "services/nv-stx-storage/Cargo.toml",
                "nv-stx-kernel-buffers",
            ),
            (
                "crates/nv-stx-object-io/Cargo.toml",
                "nv-stx-kernel-buffers",
            ),
        ] {
            assert!(f.has(&format!("{path} names `{krate}`")), "{path}: {f:?}");
        }
        for (path, krate) in [
            ("crates/nv-stx-kernel/src/lib.rs", "nv-stx-buffer-seal"),
            ("services/nv-stx-lb/src/x.rs", "nv-stx-kernel-buffers"),
        ] {
            assert!(
                f.has(&format!("{path} calls the `{krate}` API")),
                "{path}: {f:?}"
            );
        }
        // `extern crate` and `use … as` (nv-stx8's LOW on #664). DENY: an undeclared crate that names the seal crate
        // without a `::` path, as a `-L` or `--extern` flag would let it. PRESERVE: the same line in a holder, and a
        // lookalike crate name in lb.
        let mut f = Findings::default();
        check_confined(
            &[],
            &[
                owned(
                    Some("nv-stx-transport"),
                    "crates/nv-stx-transport/src/lib.rs",
                    "extern crate nv_stx_buffer_seal as s;",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/src/y.rs",
                    "extern crate nv_stx_buffer_seal_x;",
                ),
            ],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check_confined(
            &[],
            &[
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/src/e.rs",
                    "extern crate nv_stx_buffer_seal as s;",
                ),
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/src/e.rs",
                    "extern  crate\n    nv_stx_buffer_seal;",
                ),
                owned(
                    Some("nv-stx-object-io"),
                    "crates/nv-stx-object-io/src/e.rs",
                    "use nv_stx_buffer_seal as s;",
                ),
            ],
            confined,
            &mut f,
        );
        for path in [
            "services/nv-stx-lb/src/e.rs",
            "services/nv-stx-storage/src/e.rs",
            "crates/nv-stx-object-io/src/e.rs",
        ] {
            assert!(
                f.has(&format!("{path} calls the `nv-stx-buffer-seal` API")),
                "{path}: {f:?}"
            );
        }
        // nv-stx's mutant B (HIGH-1 on #664): a root alias key, `seal = { package = "nv-stx-buffer-seal", … }`, and a
        // provider's `seal = { workspace = true }`. DENY: the alias in the root manifest, and the dependency-list edges
        // from the provider (normal) and from nv-stx-lb (dev) to the seal crate and the broker crate. PRESERVE: the
        // holders' dependency-list edges.
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    None,
                    "Cargo.toml",
                    "[workspace.dependencies]\nseal = { package = \"nv-stx-buffer-seal\", path = \"crates/nv-stx-buffer-seal\", version = \"=0.1.0\" }\n",
                ),
                owned(
                    Some("nv-stx-fabric-transport"),
                    "providers/fabric-transport/Cargo.toml",
                    "[dependencies]\nseal = { workspace = true }\n",
                ),
            ],
            &[],
            confined,
            &mut f,
        );
        assert!(
            f.has("Cargo.toml pins `nv-stx-buffer-seal` under another key"),
            "{f:?}"
        );
        let edge = |from: &str, to: &str, kind| (from.to_owned(), to.to_owned(), kind);
        let mut f = Findings::default();
        check_confined_edges(
            &[
                edge("nv-stx-transport", "nv-stx-buffer-seal", DepKind::Normal),
                edge(
                    "nv-stx-kernel-buffers",
                    "nv-stx-buffer-seal",
                    DepKind::Normal,
                ),
                edge("nv-stx-kernel", "nv-stx-kernel-buffers", DepKind::Normal),
                edge("nv-stx-kernel", "nv-stx-transport", DepKind::Dev),
            ],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check_confined_edges(
            &[
                edge(
                    "nv-stx-fabric-transport",
                    "nv-stx-buffer-seal",
                    DepKind::Normal,
                ),
                edge("nv-stx-lb", "nv-stx-buffer-seal", DepKind::Dev),
                edge("nv-stx-storage", "nv-stx-kernel-buffers", DepKind::Build),
            ],
            confined,
            &mut f,
        );
        for (from, to) in [
            ("nv-stx-fabric-transport", "nv-stx-buffer-seal"),
            ("nv-stx-lb", "nv-stx-buffer-seal"),
            ("nv-stx-storage", "nv-stx-kernel-buffers"),
        ] {
            assert!(f.has(&format!("{from} depends on `{to}`")), "{from}: {f:?}");
        }
    }

    /// INV-WS-29 (SEAM-01 0.69; nv-stx's MED-1 on #664, mutant C): a first-party build script could print
    /// `cargo:rustc-link-search` to the seal's rlib. DENY: a provider with a build script. PRESERVE: nv-stx-nvidia-sys,
    /// the one allowed, and a provider without one. The real workspace passes (check-deps).
    #[test]
    fn ct_ws_66_only_listed_first_party_packages_have_build_scripts() {
        let mut f = Findings::default();
        check_first_party_build_scripts(
            &[
                ("nv-stx-nvidia-sys".to_owned(), true),
                ("nv-stx-fabric-transport".to_owned(), false),
            ],
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check_first_party_build_scripts(&[("nv-stx-fabric-transport".to_owned(), true)], &mut f);
        assert!(
            f.has("first-party package nv-stx-fabric-transport has a build script"),
            "{f:?}"
        );
        let ws = Workspace::load(&crate::root()).expect("workspace metadata loads (harness)");
        let with: Vec<&str> = ws
            .pkgs
            .values()
            .filter(|p| {
                p.targets
                    .iter()
                    .any(|t| t.kind.iter().any(|k| k == "custom-build"))
            })
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            with,
            ["nv-stx-nvidia-sys"],
            "the real workspace's build scripts"
        );
    }

    /// CT-WS-28 (SEAM-01 0.41 §3.14, XO ruling of 3 November 2026): `toml` is `[library]`, so a product crate (the
    /// `node.toml` parser in nv-stx-config) may name it, while its chain stays `[tool]` and `toml` is not confined.
    #[test]
    fn ct_ws_28_toml_is_a_library_and_its_chain_stays_tool() {
        let policy = Policy::load(&crate::root()).unwrap();
        let in_class = |crates: &[String], k: &str| crates.iter().any(|c| c == k);
        assert!(
            in_class(&policy.library.crates, "toml"),
            "toml is [library]"
        );
        assert!(
            !in_class(&policy.tool.crates, "toml"),
            "toml is no longer [tool]"
        );
        for k in [
            "toml_parser",
            "toml_datetime",
            "serde_spanned",
            "winnow",
            "toml_writer",
        ] {
            assert!(in_class(&policy.tool.crates, k), "{k} stays [tool]");
            assert!(!in_class(&policy.library.crates, k), "{k} is not [library]");
        }
        assert!(
            !policy.confined().contains_key("toml"),
            "toml is not confined"
        );
    }

    /// CT-WS-28 (SEAM-01 §3.14 `toml` row; nv-stx's review note on #495): product crates parse TOML only. The root
    /// pin turns toml's default features off and enables exactly `std`, `parse`, `serde`; only packages under `tools/`
    /// may add `display` (or turn the defaults back on). Read from the manifests themselves.
    #[test]
    fn ct_ws_28_toml_feature_set_is_parse_only_outside_tools() {
        const PRODUCT: [&str; 3] = ["parse", "serde", "std"];
        let root = crate::root();
        let read =
            |p: &Path| -> toml::Table { std::fs::read_to_string(p).unwrap().parse().unwrap() };
        let features = |v: &toml::Value| -> BTreeSet<String> {
            v.get("features")
                .and_then(toml::Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(|f| f.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default()
        };
        // the root pin
        let ws = read(&root.join("Cargo.toml"));
        let pin = &ws["workspace"]["dependencies"]["toml"];
        assert_eq!(
            pin.get("default-features").and_then(toml::Value::as_bool),
            Some(false),
            "the root toml pin keeps toml's defaults off"
        );
        assert_eq!(
            features(pin),
            PRODUCT.iter().map(|s| (*s).to_owned()).collect(),
            "the root toml pin enables exactly std, parse, serde"
        );
        // every member's toml entries, in every dependency table (target-specific ones included)
        let members: Vec<String> = ws["workspace"]["members"]
            .as_array()
            .unwrap()
            .iter()
            .map(|m| m.as_str().unwrap().to_owned())
            .collect();
        let mut product_users = 0;
        for m in &members {
            let manifest = read(&root.join(m).join("Cargo.toml"));
            let mut tables: Vec<&toml::Value> =
                ["dependencies", "dev-dependencies", "build-dependencies"]
                    .iter()
                    .filter_map(|t| manifest.get(*t))
                    .collect();
            if let Some(targets) = manifest.get("target").and_then(toml::Value::as_table) {
                for t in targets.values() {
                    for k in ["dependencies", "dev-dependencies", "build-dependencies"] {
                        tables.extend(t.get(k));
                    }
                }
            }
            for t in tables {
                let Some(t) = t.as_table() else { continue };
                for (name, dep) in t {
                    let is_toml = name == "toml"
                        || dep.get("package").and_then(toml::Value::as_str) == Some("toml");
                    if !is_toml || m.starts_with("tools/") {
                        continue;
                    }
                    product_users += 1;
                    assert!(
                        !features(dep).contains("display"),
                        "{m}: a product crate never enables toml's `display`"
                    );
                    assert_ne!(
                        dep.get("default-features").and_then(toml::Value::as_bool),
                        Some(true),
                        "{m}: a product crate never turns toml's defaults back on"
                    );
                    assert!(
                        dep.get("workspace").and_then(toml::Value::as_bool) == Some(true),
                        "{m}: toml comes from the workspace pin"
                    );
                }
            }
        }
        // non-vacuity: nv-stx-config (node.toml) and the test users are read
        assert!(
            product_users >= 2,
            "only {product_users} product toml entries were read"
        );
    }

    /// CT-WS-58 (SEAM-01 0.29 INV-WS-57, nv-stx ruling of 3 November 2026): the argon2 and rcgen chains are
    /// `[library]` but confined. A normal dependency only in the named product crate; a dev-dependency also in the
    /// existing test users. The committed policy carries the five entries, and the real tree passes check-deps.
    #[test]
    fn ct_ws_58_confined_normal_and_dev() {
        let policy = Policy::load(&crate::root()).unwrap();
        let identity_dev = |k: &str| {
            let c = policy
                .confined()
                .get(k)
                .unwrap_or_else(|| panic!("{k} must be confined"));
            (
                c.normal().to_vec(),
                c.allows_dev("nv-stx-cp-019-tikv-metadata"),
            )
        };
        assert_eq!(
            identity_dev("rcgen"),
            (vec!["nv-stx-identity".to_owned()], true)
        );
        // P3a: storage and lb are rcgen dev users; a crate on neither list still is not
        let dev_users = &policy.confined()["rcgen"];
        assert!(dev_users.allows_dev("nv-stx-storage") && dev_users.allows_dev("nv-stx-lb"));
        assert!(!dev_users.allows_dev("nv-stx-kms-core"));
        // yasna and time are confined on the built graph (deny.toml wrappers: only their third-party parents), not
        // here: first-party crates have local `time` modules (nv-stx-locks, CP-021 sigv4), so a `time::` source scan
        // cannot tell them from the crate
        for k in ["yasna", "time"] {
            assert!(policy.confined().get(k).is_none(), "{k}");
            assert!(
                ROOT_DENY.contains(&format!("{{ crate = \"{k}\",")),
                "{k} has a deny.toml wrappers entry"
            );
        }
        for k in ["argon2", "password-hash"] {
            let c = &policy.confined()[k];
            assert_eq!(c.normal(), ["nv-stx-auth".to_owned()], "{k}");
            assert!(
                c.allows_dev("nv-stx-identity") && !c.allows_dev("nv-stx-storage"),
                "{k}"
            );
        }
        for k in ["rcgen", "yasna", "time", "argon2", "password-hash"] {
            assert!(
                policy.library.crates.iter().any(|c| c == k),
                "{k} is [library]"
            );
            assert!(
                !policy.tool.crates.iter().any(|c| c == k),
                "{k} is no longer [tool]"
            );
        }
        let confined = policy.confined();
        // PRESERVE: the confined product crates' normal edges, the existing dev users, and the root pin
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    None,
                    "Cargo.toml",
                    "[workspace.dependencies]\nrcgen = \"=0.14.10\"\nargon2 = \"=0.6.0\"\n",
                ),
                owned(
                    Some("nv-stx-identity"),
                    "crates/nv-stx-identity/Cargo.toml",
                    "[dependencies]\nrcgen = { workspace = true }\n[dev-dependencies]\nargon2 = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-auth"),
                    "crates/nv-stx-auth/Cargo.toml",
                    "[dependencies]\nargon2 = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-cp-019-tikv-metadata"),
                    "providers/cp-019-tikv-metadata/Cargo.toml",
                    "[dev-dependencies]\nrcgen = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-scenarios"),
                    "tests/scenarios/Cargo.toml",
                    "[target.'cfg(unix)'.dev-dependencies]\nrcgen = { workspace = true }\n",
                ),
                // P3a: the storage acceptor's and lb session's product-identity tests
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/Cargo.toml",
                    "[dev-dependencies]\nrcgen = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/Cargo.toml",
                    "[dev-dependencies]\nrcgen = { workspace = true }\n",
                ),
            ],
            &[
                owned(
                    Some("nv-stx-auth"),
                    "crates/nv-stx-auth/src/local.rs",
                    "use argon2::Argon2;",
                ),
                owned(
                    Some("nv-stx-cp-020-rack-telemetry"),
                    "providers/cp-020-rack-telemetry/tests/t.rs",
                    "let c = rcgen::generate_simple_self_signed(n);",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/src/t.rs",
                    "let c = rcgen::CertificateParams::default();",
                ),
            ],
            confined,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        // DENY: a normal edge outside the named crate (dev users included), a build edge, a target-specific normal
        // edge, and a source call from a package on neither list
        let mut f = Findings::default();
        check_confined(
            &[
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/Cargo.toml",
                    "[dependencies]\nrcgen = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-cp-020-rack-telemetry"),
                    "providers/cp-020-rack-telemetry/Cargo.toml",
                    "[dependencies]\nrcgen = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-identity"),
                    "crates/nv-stx-identity/Cargo.toml",
                    "[dependencies]\nargon2 = { workspace = true }\n",
                ),
                owned(
                    Some("nv-stx-kms-core"),
                    "crates/nv-stx-kms-core/Cargo.toml",
                    "[target.'cfg(unix)'.build-dependencies]\nph = { package = \"password-hash\", version = \"=0.6.0\" }\n",
                ),
                owned(
                    Some("nv-stx-lb"),
                    "services/nv-stx-lb/Cargo.toml",
                    "[dev-dependencies]\nargon2 = { workspace = true }\n",
                ),
            ],
            &[
                owned(
                    Some("nv-stx-storage"),
                    "services/nv-stx-storage/src/x.rs",
                    "let h = argon2::Argon2::default();",
                ),
                owned(
                    Some("nv-stx-kms-core"),
                    "crates/nv-stx-kms-core/src/t.rs",
                    "let c = rcgen::CertificateParams::default();",
                ),
            ],
            confined,
            &mut f,
        );
        for want in [
            "services/nv-stx-storage/Cargo.toml names `rcgen`",
            "providers/cp-020-rack-telemetry/Cargo.toml names `rcgen`",
            "crates/nv-stx-identity/Cargo.toml names `argon2`",
            "crates/nv-stx-kms-core/Cargo.toml names `password-hash`",
            "services/nv-stx-lb/Cargo.toml names `argon2`",
            "services/nv-stx-storage/src/x.rs calls the `argon2` API",
            "crates/nv-stx-kms-core/src/t.rs calls the `rcgen` API",
        ] {
            assert!(f.has(want), "missing `{want}` in {f:?}");
        }
        assert_eq!(f.errors.len(), 7, "{f:?}");
    }

    const ROOT_DENY: &str = include_str!("../../../deny.toml");
    const FUZZ_DENY_FILE: &str = include_str!("../../../fuzz/deny.toml");
    const EXCEPTION: &str = "  { crate = \"libfuzzer-sys\", allow = [\"NCSA\"] },\n";
    const LIBFUZZER_LOCK: &str = "version = 4\n\n[[package]]\nname = \"libfuzzer-sys\"\nversion = \"0.4.13\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";
    const PLAIN_LOCK: &str = "version = 4\n\n[[package]]\nname = \"shlex\"\nversion = \"2.0.1\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n";

    fn scope(root: &str, fuzz: Option<&str>, shipped: &[(&str, &str)], targets: bool) -> Findings {
        let shipped: Vec<(String, String)> = shipped
            .iter()
            .map(|(p, t)| ((*p).to_owned(), (*t).to_owned()))
            .collect();
        let mut f = Findings::default();
        check_fuzz_deny_scope(root, fuzz, &shipped, targets, &mut f);
        f
    }

    /// SEAM-01 0.9: a hyphenated banned-direct crate is caught in a manifest and in source, where Rust spells it with
    /// underscores; a comment or string naming it is not a use, and the committed policy lists it.
    #[test]
    fn rustls_platform_verifier_only_transitively() {
        let policy = Policy::load(&crate::root()).unwrap();
        assert!(
            policy
                .banned_direct()
                .iter()
                .any(|b| b == "rustls-platform-verifier"),
            "the committed policy bans it"
        );
        let banned = vec!["rustls-platform-verifier".to_owned()];
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "crates/nv-stx-net/Cargo.toml".into(),
                "[dependencies]\nrustls-platform-verifier = \"0.7\"\n".into(),
            )],
            &[],
            &banned,
            &mut f,
        );
        assert!(f.has("names `rustls-platform-verifier`"), "{f:?}");
        assert!(
            !f.has("aws-lc-rs"),
            "the ring-only reason is not reused: {f:?}"
        );
        let mut f = Findings::default();
        check_banned_direct(
            &[],
            &[(
                "crates/nv-stx-net/src/tls.rs".into(),
                "use rustls_platform_verifier::Verifier;\n".into(),
            )],
            &banned,
            &mut f,
        );
        assert!(f.has("calls the `rustls-platform-verifier` API"), "{f:?}");
        // PRESERVE: a mention in a comment or a string, and the transitive presence (nothing named), pass
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "Cargo.toml".into(),
                "[workspace.dependencies]\nweb-transport-quinn = \"=0.13.2\"\n".into(),
            )],
            &[(
                "crates/nv-stx-net/src/tls.rs".into(),
                "// rustls_platform_verifier::Verifier is not used\nconst S: &str = \"rustls_platform_verifier::x\";\n"
                    .into(),
            )],
            &banned,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
    }

    /// CT-WS-49 (SEAM-01 0.11): the committed policy bans `rustls-native-certs` directly, quinn's and quinn-proto's
    /// `platform-verifier` feature and `web_transport_quinn::Client::default`; each rule refuses its case and passes the
    /// neighbouring allowed one, and the real policy parses (dist reads the same file).
    fn tt_node(name: &str, feats: &[&str]) -> nv_stx_build::graph::Node {
        nv_stx_build::graph::Node {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            features: feats.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn tt_real() -> (Workspace, Layers) {
        let root = crate::root();
        (
            Workspace::load(&root).expect("workspace metadata loads (harness)"),
            Layers::load(&root).expect("layers.toml loads (harness)"),
        )
    }

    /// CT-WS-61 (SEAM-01 0.77, nv-stx's condition of 10 November 2026), resolved half, on synthetic graphs over the real
    /// workspace metadata. DENY: an lb build whose kernel resolves `audit-spool`, and a kms build that holds
    /// `nv-stx-journal`. PRESERVE: the same graphs without them pass; storage (the grantee) is never checked here;
    /// every non-grantee artifact of the row is resolved. Fail-closed: a resolution error is a finding.
    #[test]
    fn ct_ws_61_resolved_lb_and_kms_hold_no_journal_and_no_audit_spool() {
        let (ws, layers) = tt_real();
        let mut leaky =
            |pkg: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                let mut g = vec![tt_node(pkg, &[])];
                match pkg {
                    "nv-stx-lb" => g.push(tt_node("nv-stx-kernel", &["buffers", "audit-spool"])),
                    "nv-stx-kms" => g.push(tt_node("nv-stx-journal", &[])),
                    _ => g.push(tt_node("nv-stx-kernel", &["keys"])),
                }
                Ok(g)
            };
        let mut f = Findings::default();
        check_optional_via_resolved(&ws, &layers, &mut leaky, &mut f);
        assert!(f.has("INV-WS-61: release nv-stx-lb (card aarch64-unknown-linux-gnu default) resolves nv-stx-kernel/audit-spool"), "{f:?}");
        assert!(f.has("INV-WS-61: release nv-stx-kms (card aarch64-unknown-linux-gnu default) resolves nv-stx-journal"), "{f:?}");

        let mut calls = Vec::new();
        let mut clean =
            |pkg: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                calls.push(pkg.to_owned());
                Ok(vec![
                    tt_node(pkg, &[]),
                    tt_node("nv-stx-kernel", &["buffers", "keys"]),
                ])
            };
        let mut f = Findings::default();
        check_optional_via_resolved(&ws, &layers, &mut clean, &mut f);
        assert!(!f.has("INV-WS-61"), "{f:?}");
        for pkg in ["nv-stx-lb", "nv-stx-kms", "nv-stx-verifier"] {
            assert!(
                calls.iter().any(|p| p == pkg),
                "{pkg} not resolved: {calls:?}"
            );
        }
        assert!(
            !calls.iter().any(|p| p == "nv-stx-storage"),
            "the grantee: {calls:?}"
        );

        let mut failing =
            |_: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                anyhow::bail!("cargo tree failed")
            };
        let mut f = Findings::default();
        check_optional_via_resolved(&ws, &layers, &mut failing, &mut f);
        assert!(
            f.has("INV-WS-61: could not resolve release nv-stx-lb"),
            "{f:?}"
        );
    }

    /// CT-WS-61 resolved half with real Cargo resolution. PRESERVE: today's lb, kms and verifier builds hold neither
    /// `nv-stx-journal` nor the kernel's `audit-spool`. Positive control, so the check is not vacuous: the same
    /// resolver shows storage's kernel with `audit-spool` and `nv-stx-journal` in storage's graph.
    #[test]
    fn ct_ws_61_real_release_graphs_keep_the_journal_to_its_grantee() {
        let (ws, layers) = tt_real();
        let root = crate::root();
        let mut real = crate::unsafe_check::cargo_tree_resolver(&root);
        let mut lb_kernel = 0usize;
        let mut recording =
            |pkg: &str, b: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                let g = real(pkg, b)?;
                if pkg == "nv-stx-lb" {
                    lb_kernel += g.iter().filter(|n| n.name == "nv-stx-kernel").count();
                }
                Ok(g)
            };
        let mut f = Findings::default();
        check_optional_via_resolved(&ws, &layers, &mut recording, &mut f);
        assert!(f.ok(), "{f:?}");
        assert!(lb_kernel > 0, "harness: the lb graph has no kernel node");
        let storage = ws.pkgs.get("nv-stx-storage").expect("storage (harness)");
        let b = crate::dist::build_matrix(storage)
            .into_iter()
            .next()
            .expect("a storage build (harness)");
        let g = real("nv-stx-storage", &b).expect("storage resolves (harness)");
        assert!(
            g.iter()
                .any(|n| n.name == "nv-stx-kernel" && n.features.iter().any(|x| x == "audit-spool")),
            "positive control: storage's kernel resolves audit-spool"
        );
        assert!(
            g.iter().any(|n| n.name == "nv-stx-journal"),
            "positive control: storage holds the journal"
        );
    }

    /// S5.4 slice 3 (nv-stx's SEAM-01 ruling, condition 7) on synthetic graphs over the real workspace metadata and the
    /// committed policy. The policy confines openraft and redb to nv-stx-kms-core and nv-stx-verifier. DENY: a storage,
    /// lb or agent release whose resolved graph holds either crate through an edge of its own (or of another first-party
    /// crate) is refused. ALLOW: the same crates reached through nv-stx-verifier or nv-stx-kms-core, in every build of
    /// their artifacts. Fail-closed: a dependents resolution error, and a graph that holds the crate with no resolved
    /// dependent, are findings.
    #[test]
    fn s54_3_openraft_and_redb_are_reached_only_through_kms_core_and_the_verifier() {
        let (ws, layers) = tt_real();
        let policy = Policy::load(&crate::root()).expect("policy loads (harness)");
        let parents = policy.resolved_parents();
        for c in ["openraft", "redb"] {
            assert_eq!(
                parents.get(c).map(Vec::as_slice),
                Some(["nv-stx-kms-core".to_owned(), "nv-stx-verifier".to_owned()].as_slice()),
                "{c}"
            );
        }
        // every artifact's graph holds both crates
        let mut graph =
            |pkg: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                Ok(vec![
                    tt_node(pkg, &[]),
                    tt_node("openraft", &["storage-v2"]),
                    tt_node("redb", &["std"]),
                ])
            };
        let mut seen = Vec::new();
        let mut dependents =
            |pkg: &str, b: &crate::dist::DistBuild, krate: &str| -> Result<Vec<String>> {
                seen.push((
                    pkg.to_owned(),
                    b.deployment_profile.clone(),
                    krate.to_owned(),
                ));
                Ok(match pkg {
                    // DENY: an edge of the artifact itself, and one of a first-party library it links
                    "nv-stx-storage" | "nv-stx-agent" => vec![pkg.to_owned()],
                    "nv-stx-lb" => vec!["nv-stx-kernel".to_owned()],
                    // ALLOW: the grantees
                    "nv-stx-kms" => vec!["nv-stx-kms-core".to_owned()],
                    _ => vec!["nv-stx-verifier".to_owned()],
                })
            };
        let mut f = Findings::default();
        check_resolved_parents(&ws, &layers, parents, &mut graph, &mut dependents, &mut f);
        for (d, release) in [
            (
                "nv-stx-storage",
                "nv-stx-storage (card aarch64-unknown-linux-gnu default)",
            ),
            (
                "nv-stx-agent",
                "nv-stx-agent (card aarch64-unknown-linux-gnu default)",
            ),
            (
                "nv-stx-kernel",
                "nv-stx-lb (card aarch64-unknown-linux-gnu default)",
            ),
        ] {
            for c in ["openraft", "redb"] {
                assert!(
                    f.has(&format!("INV-WS-57: release {release}: {d} depends on {c}")),
                    "{d} {c}: {f:?}"
                );
            }
        }
        // ALLOW: no finding names a grantee's edge
        assert!(!f.has("nv-stx-verifier depends on"), "{f:?}");
        assert!(!f.has("nv-stx-kms-core depends on"), "{f:?}");
        // both verifier profiles were checked, for both crates
        for profile in [None, Some("generic-host".to_owned())] {
            for c in ["openraft", "redb"] {
                assert!(
                    seen.iter()
                        .any(|(p, d, k)| p == "nv-stx-verifier" && *d == profile && k == c),
                    "verifier {profile:?} {c}: {seen:?}"
                );
            }
        }

        // fail closed
        let mut failing = |_: &str, _: &crate::dist::DistBuild, _: &str| -> Result<Vec<String>> {
            anyhow::bail!("cargo tree -i failed")
        };
        let mut f = Findings::default();
        check_resolved_parents(&ws, &layers, parents, &mut graph, &mut failing, &mut f);
        assert!(
            f.has(
                "INV-WS-57: could not resolve the dependents of openraft in release nv-stx-verifier"
            ),
            "{f:?}"
        );
        let mut none = |_: &str, _: &crate::dist::DistBuild, _: &str| -> Result<Vec<String>> {
            Ok(Vec::new())
        };
        let mut f = Findings::default();
        check_resolved_parents(&ws, &layers, parents, &mut graph, &mut none, &mut f);
        assert!(
            f.has("holds redb but its dependents did not resolve"),
            "{f:?}"
        );
    }

    /// S5.4 slice 3, `parse_dependents` on the shape `cargo tree -i openraft --prefix depth --depth 1 -f '{p}|{f}'`
    /// prints: the depth-1 names only, never the crate itself at depth 0.
    #[test]
    fn s54_3_parse_dependents_reads_depth_one() {
        let out = "0openraft v0.9.25|storage-v2\n1nv-stx-kms-core v0.1.0 (/w/crates/nv-stx-kms-core)|\n\
                   1nv-stx-verifier v0.1.0 (/w/services/nv-stx-verifier)|default\n";
        assert_eq!(
            parse_dependents(out),
            vec!["nv-stx-kms-core".to_owned(), "nv-stx-verifier".to_owned()]
        );
        assert!(parse_dependents("").is_empty());
    }

    /// S5.4 slice 3 with real Cargo resolution (the oracle `xtask dist` builds from). ALLOW: today's release graphs
    /// reach openraft and redb only through nv-stx-kms-core and nv-stx-verifier. Positive controls, so the check is not
    /// vacuous: both verifier profiles (default and generic-host) hold both crates with nv-stx-verifier their one
    /// dependent, and the kms artifact holds them through nv-stx-kms-core.
    #[test]
    fn s54_3_real_release_graphs_reach_openraft_and_redb_only_through_their_grantees() {
        let (ws, layers) = tt_real();
        let root = crate::root();
        let policy = Policy::load(&root).expect("policy loads (harness)");
        let mut resolve = crate::unsafe_check::cargo_tree_resolver(&root);
        let mut real = cargo_tree_dependents(&root);
        let mut seen: Vec<(String, Option<String>, String, Vec<String>)> = Vec::new();
        let mut recording =
            |pkg: &str, b: &crate::dist::DistBuild, krate: &str| -> Result<Vec<String>> {
                let ds = real(pkg, b, krate)?;
                seen.push((
                    pkg.to_owned(),
                    b.deployment_profile.clone(),
                    krate.to_owned(),
                    ds.clone(),
                ));
                Ok(ds)
            };
        let mut f = Findings::default();
        check_resolved_parents(
            &ws,
            &layers,
            policy.resolved_parents(),
            &mut resolve,
            &mut recording,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        for profile in [None, Some("generic-host".to_owned())] {
            for c in ["openraft", "redb"] {
                assert!(
                    seen.iter().any(|(p, d, k, ds)| p == "nv-stx-verifier"
                        && *d == profile
                        && k == c
                        && ds == &["nv-stx-verifier".to_owned()]),
                    "positive control: verifier {profile:?} {c}: {seen:?}"
                );
            }
        }
        assert!(
            seen.iter().any(|(p, _, k, ds)| p == "nv-stx-kms"
                && k == "openraft"
                && ds == &["nv-stx-kms-core".to_owned()]),
            "positive control: kms through kms-core: {seen:?}"
        );
    }

    /// CT-WS-59 (SEAM-01 0.33, INV-WS-59) on synthetic graphs over the real workspace metadata. DENY: a release
    /// package whose graph holds `aws-sdk-s3` (or an `aws-smithy-*` crate), or crc-fast with `ffi`, is refused on every
    /// build in its matrix. PRESERVE: the same graph without them passes, and every `[artifacts]` package is resolved.
    /// Fail-closed: a resolution error and a graph without the package are findings, never a pass.
    #[test]
    fn ct_ws_59_test_tier_crates_never_in_a_release_graph() {
        let (ws, layers) = tt_real();
        let mut with_sdk =
            |pkg: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                let mut g = vec![tt_node(pkg, &[]), tt_node("crc-fast", &["std", "alloc"])];
                if pkg == "nv-stx-lb" {
                    g.push(tt_node("aws-sdk-s3", &["rt-tokio"]));
                }
                if pkg == "nv-stx-storage" {
                    g.push(tt_node("aws-smithy-types", &[]));
                    g.push(tt_node("crc-fast", &["std", "ffi"]));
                }
                Ok(g)
            };
        let mut f = Findings::default();
        check_test_tier_out_of_release(&ws, &layers, &mut with_sdk, &mut f);
        assert!(f.has("INV-WS-59: release nv-stx-lb (card aarch64-unknown-linux-gnu default): test-tier crate aws-sdk-s3"), "{f:?}");
        assert!(f.has("INV-WS-59: release nv-stx-storage (card x86_64-unknown-linux-gnu generic-host): test-tier crate aws-smithy-types"), "{f:?}");
        assert!(f.has("crc-fast/ffi is resolved"), "{f:?}");
        assert!(
            !f.has("release nv-stx-kms"),
            "only the packages given the crates are refused: {f:?}"
        );

        let mut calls = Vec::new();
        let mut clean =
            |pkg: &str, b: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                calls.push((pkg.to_owned(), b.target.clone()));
                Ok(vec![
                    tt_node(pkg, &[]),
                    tt_node("aws-lc-rs", &["aws-lc-sys"]),
                ])
            };
        let mut f = Findings::default();
        check_test_tier_out_of_release(&ws, &layers, &mut clean, &mut f);
        assert!(!f.has("INV-WS-59"), "{f:?}");
        // non-vacuous: every [artifacts] package that is a workspace package was resolved
        for pkg in layers.artifacts.keys().filter(|p| ws.pkgs.contains_key(*p)) {
            assert!(
                calls.iter().any(|(p, _)| p == pkg),
                "{pkg} not resolved: {calls:?}"
            );
        }
        for pkg in [
            "nv-stx-agent",
            "nv-stx-lb",
            "nv-stx-storage",
            "nv-stx-kms",
            "nv-stxctl",
        ] {
            assert!(
                calls.iter().any(|(p, _)| p == pkg),
                "{pkg} not resolved: {calls:?}"
            );
        }

        let mut failing =
            |_: &str, _: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                anyhow::bail!("cargo tree failed")
            };
        let mut f = Findings::default();
        check_test_tier_out_of_release(&ws, &layers, &mut failing, &mut f);
        assert!(
            f.has("INV-WS-59: could not resolve release nv-stx-lb"),
            "{f:?}"
        );

        let mut empty = |_: &str,
                         _: &crate::dist::DistBuild|
         -> Result<Vec<nv_stx_build::graph::Node>> { Ok(vec![]) };
        let mut f = Findings::default();
        check_test_tier_out_of_release(&ws, &layers, &mut empty, &mut f);
        assert!(f.has("lacks the package itself"), "{f:?}");
    }

    /// CT-WS-59 with real Cargo resolution. PRESERVE: today's release packages pass on every build dist accepts, through
    /// dist's own `cargo tree` arguments, and the check is not vacuous: the storage graph holds crc-fast (with its
    /// pinned features, not `ffi`), and the SDK is really in the tree, as nv-stx-scenarios' dev-dependency
    /// (`-e normal,dev`). A `cargo tree` failure here is a harness refusal (NO DATA), not a result.
    #[test]
    fn ct_ws_59_real_release_graphs_hold_no_test_tier_crate() {
        let (ws, layers) = tt_real();
        let root = crate::root();
        let mut real = crate::unsafe_check::cargo_tree_resolver(&root);
        let mut storage_crc = Vec::new();
        let mut resolved = 0usize;
        let mut recording =
            |pkg: &str, b: &crate::dist::DistBuild| -> Result<Vec<nv_stx_build::graph::Node>> {
                let g = real(pkg, b)?;
                if pkg == "nv-stx-storage" {
                    storage_crc.extend(g.iter().filter(|n| n.name == "crc-fast").cloned());
                }
                resolved += 1;
                Ok(g)
            };
        let mut f = Findings::default();
        check_test_tier_out_of_release(&ws, &layers, &mut recording, &mut f);
        assert!(f.ok(), "{f:?}");
        assert!(resolved >= 5, "harness: {resolved} graphs resolved");
        assert!(
            !storage_crc.is_empty(),
            "harness: nv-stx-storage's graph has no crc-fast"
        );
        assert!(
            storage_crc
                .iter()
                .all(|n| !n.features.iter().any(|x| x == "ffi")),
            "{storage_crc:?}"
        );
        // the SDK is in the workspace (so the PRESERVE is not vacuous): nv-stx-scenarios' dev graph holds it
        let out = run_capture(Command::new("cargo").current_dir(&root).args(
            nv_stx_build::pipeline::tree_args(
                "nv-stx-scenarios",
                "x86_64-unknown-linux-gnu",
                "normal,dev",
                false,
                &[],
            ),
        ))
        .expect("cargo tree runs (harness)");
        let dev = nv_stx_build::graph::parse_tree(&out);
        assert!(
            dev.iter().any(|n| n.name == "aws-sdk-s3"),
            "harness: the driver's SDK is not in the dev graph"
        );
        assert!(!nv_stx_build::graph::test_tier_findings(&dev).is_empty());
    }

    /// SEAM-15 OD-KEY-07 (b), `[first-party.granted-features]` on fixtures. DENY: nv-stx-kms-client and nv-stx-storage
    /// enabling `nv-stx-secret-mem/inherited-fd` in a dependency entry (normal, dev, renamed, target-specific) or a
    /// `[features]` forward (plain or `?`); the workspace root enabling it in `[workspace.dependencies]`; the owner's
    /// `default` (directly or through another feature) turning it on; a grant of an undeclared feature; a malformed key.
    /// ALLOW: nv-stx-kms-core (the grantee) enabling it in its normal and dev entries; kms-client depending on the crate
    /// without it or with `test-hooks`; the owner declaring it with no default.
    #[test]
    fn secret_mem_inherited_fd_granted_to_kms_core_only() {
        let grants: BTreeMap<String, Vec<String>> = [(
            "nv-stx-secret-mem/inherited-fd".to_owned(),
            vec!["nv-stx-kms-core".to_owned()],
        )]
        .into();
        let owned = |pkg: Option<&str>, text: &str| Owned {
            pkg: pkg.map(str::to_owned),
            path: pkg.map_or("Cargo.toml".to_owned(), |p| {
                format!("crates/{p}/Cargo.toml")
            }),
            text: text.to_owned(),
        };
        let owner_ok = "[package]\nname = \"nv-stx-secret-mem\"\n[features]\ninherited-fd = []\ntest-hooks = []\n";
        let check = |ms: &[Owned]| {
            let mut f = Findings::default();
            check_granted_features(ms, &grants, &mut f);
            f
        };
        for (pkg, text) in [
            (
                Some("nv-stx-kms-client"),
                "[dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"inherited-fd\"] }\n",
            ),
            (
                Some("nv-stx-kms-client"),
                "[dev-dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"test-hooks\", \"inherited-fd\"] }\n",
            ),
            (
                Some("nv-stx-storage"),
                "[dependencies]\nsm = { package = \"nv-stx-secret-mem\", workspace = true, features = [\"inherited-fd\"] }\n",
            ),
            (
                Some("nv-stx-storage"),
                "[target.'cfg(unix)'.dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"inherited-fd\"] }\n",
            ),
            (
                Some("nv-stx-storage"),
                "[dependencies]\nnv-stx-secret-mem = { workspace = true, optional = true }\n[features]\nkeys = [\"nv-stx-secret-mem/inherited-fd\"]\n",
            ),
            (
                Some("nv-stx-lb"),
                "[dependencies]\nnv-stx-secret-mem = { workspace = true, optional = true }\n[features]\nkeys = [\"nv-stx-secret-mem?/inherited-fd\"]\n",
            ),
            (
                None,
                "[workspace.dependencies]\nnv-stx-secret-mem = { path = \"crates/nv-stx-secret-mem\", features = [\"inherited-fd\"] }\n",
            ),
        ] {
            let f = check(&[owned(Some("nv-stx-secret-mem"), owner_ok), owned(pkg, text)]);
            assert!(
                f.has("enables `nv-stx-secret-mem/inherited-fd`") && f.has("[\"nv-stx-kms-core\"]"),
                "DENY {pkg:?} {text:?}: {f:?}"
            );
        }
        for bad_owner in [
            "[features]\ndefault = [\"inherited-fd\"]\ninherited-fd = []\n",
            "[features]\ndefault = [\"all\"]\nall = [\"inherited-fd\"]\ninherited-fd = []\n",
        ] {
            let f = check(&[owned(Some("nv-stx-secret-mem"), bad_owner)]);
            assert!(
                f.has("enables its granted feature `inherited-fd`"),
                "DENY owner {bad_owner:?}: {f:?}"
            );
        }
        let f = check(&[owned(
            Some("nv-stx-secret-mem"),
            "[features]\ntest-hooks = []\n",
        )]);
        assert!(f.has("does not declare"), "{f:?}");
        let mut f = Findings::default();
        check_granted_features(&[], &[("inherited-fd".to_owned(), vec![])].into(), &mut f);
        assert!(f.has("is not <crate>/<feature>"), "{f:?}");

        // ALLOW: the grantee, and the other users without the feature
        let f = check(&[
            owned(Some("nv-stx-secret-mem"), owner_ok),
            owned(
                Some("nv-stx-kms-core"),
                "[dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"inherited-fd\"] }\n\
                 [dev-dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"inherited-fd\", \"test-hooks\"] }\n",
            ),
            owned(
                Some("nv-stx-kms-client"),
                "[dependencies]\nnv-stx-secret-mem = { workspace = true }\n\
                 [dev-dependencies]\nnv-stx-secret-mem = { workspace = true, features = [\"test-hooks\"] }\n",
            ),
            owned(
                None,
                "[workspace.dependencies]\nnv-stx-secret-mem = { path = \"crates/nv-stx-secret-mem\", version = \"=0.1.0\" }\n",
            ),
        ]);
        assert!(f.ok(), "ALLOW: {f:?}");
    }

    /// SEAM-15 OD-KEY-07 (b) on the committed tree. ALLOW: the committed policy grants `nv-stx-secret-mem/inherited-fd`
    /// to nv-stx-kms-core alone and every committed manifest passes the grant check. With real Cargo resolution
    /// (normal edges, as dist and check-deps resolve shipped graphs): nv-stx-kms-client, nv-stx-lb and nv-stx-storage
    /// resolve nv-stx-secret-mem with neither `inherited-fd` nor `test-hooks`; nv-stx-kms resolves `inherited-fd` and
    /// not `test-hooks`, so no shipped graph has a test-hook finding. Not vacuous: nv-stx-kms-core's `normal,dev` graph
    /// (its tests and its example kms-feasibility) does resolve `test-hooks`, and the shipped-graph predicate flags
    /// exactly that graph. A `cargo tree` failure is a harness refusal (NO DATA), not a result.
    #[test]
    fn secret_mem_features_resolve_only_where_granted() {
        let root = crate::root();
        let policy = Policy::load(&root).unwrap();
        assert_eq!(
            policy
                .granted_features()
                .get("nv-stx-secret-mem/inherited-fd")
                .map(Vec::as_slice),
            Some(&["nv-stx-kms-core".to_owned()][..])
        );
        let (ws, _) = tt_real();
        let mut ms: Vec<Owned> = ws
            .pkgs
            .values()
            .map(|p| Owned {
                pkg: Some(p.name.clone()),
                path: rel(&root, &p.dir.join("Cargo.toml")),
                text: read(&p.dir.join("Cargo.toml")).unwrap(),
            })
            .collect();
        ms.push(Owned {
            pkg: None,
            path: "Cargo.toml".into(),
            text: read(&root.join("Cargo.toml")).unwrap(),
        });
        let mut f = Findings::default();
        check_granted_features(&ms, policy.granted_features(), &mut f);
        assert!(f.ok(), "{f:?}");

        let resolve = |pkg: &str, edges: &str| -> Vec<String> {
            let out = run_capture(Command::new("cargo").current_dir(&root).args(
                nv_stx_build::pipeline::tree_args(
                    pkg,
                    "x86_64-unknown-linux-gnu",
                    edges,
                    false,
                    &[],
                ),
            ))
            .expect("cargo tree runs (harness)");
            let g = nv_stx_build::graph::parse_tree(&out);
            let sm: Vec<&nv_stx_build::graph::Node> =
                g.iter().filter(|n| n.name == "nv-stx-secret-mem").collect();
            assert_eq!(
                sm.len(),
                1,
                "harness: {pkg} {edges} holds nv-stx-secret-mem once"
            );
            if edges == "normal" {
                assert!(
                    nv_stx_build::graph::test_tier_findings(&g)
                        .iter()
                        .all(|e| !e.contains("test-hooks")),
                    "{pkg}"
                );
            } else {
                assert!(
                    nv_stx_build::graph::test_tier_findings(&g)
                        .iter()
                        .any(|e| e.contains("nv-stx-secret-mem/test-hooks")),
                    "{pkg} {edges}: the predicate must flag the test graph"
                );
            }
            sm[0].features.clone()
        };
        for pkg in ["nv-stx-kms-client", "nv-stx-lb", "nv-stx-storage"] {
            assert!(resolve(pkg, "normal").is_empty(), "{pkg}");
        }
        assert_eq!(
            resolve("nv-stx-kms", "normal"),
            vec!["inherited-fd".to_owned()]
        );
        let dev = resolve("nv-stx-kms-core", "normal,dev");
        assert!(dev.iter().any(|x| x == "test-hooks"), "{dev:?}");
    }

    #[test]
    fn ct_ws_49_no_os_trust_store_and_no_disabled_verification() {
        let policy = Policy::load(&crate::root()).unwrap();
        assert!(
            policy
                .banned_direct()
                .iter()
                .any(|b| b == "rustls-native-certs")
        );
        let feats = policy.banned_features();
        for k in ["quinn", "quinn-proto"] {
            assert_eq!(
                feats.get(k).map(Vec::as_slice),
                Some(&["platform-verifier".to_owned()][..]),
                "{k}"
            );
        }
        let calls = policy.banned_calls();
        assert!(
            calls.iter().any(|c| c.krate == "web-transport-quinn"),
            "{calls:?}"
        );

        // banned-direct reaches rustls-native-certs in a manifest and in source
        let banned = vec!["rustls-native-certs".to_owned()];
        let mut f = Findings::default();
        check_banned_direct(
            &[(
                "providers/cp-020-rack-telemetry/Cargo.toml".into(),
                "[dependencies]\nrustls-native-certs = \"0.8\"\n".into(),
            )],
            &[(
                "providers/cp-020-rack-telemetry/src/quic.rs".into(),
                "let r = rustls_native_certs::load_native_certs();\n".into(),
            )],
            &banned,
            &mut f,
        );
        assert!(f.has("names `rustls-native-certs`"), "{f:?}");
        assert!(f.has("calls the `rustls-native-certs` API"), "{f:?}");

        // banned-features: DENY the dependency entry, a forward and an optional forward
        let m = |text: &str| {
            vec![(
                "providers/cp-020-rack-telemetry/Cargo.toml".to_owned(),
                text.to_owned(),
            )]
        };
        for bad in [
            "[dependencies]\nquinn = { version = \"0.11\", features = [\"runtime-tokio\", \"platform-verifier\"] }\n",
            "[dependencies]\nq = { package = \"quinn\", version = \"0.11\", features = [\"platform-verifier\"] }\n",
            "[target.'cfg(unix)'.dependencies]\nquinn-proto = { version = \"0.11\", features = [\"platform-verifier\"] }\n",
            "[dependencies]\nquinn = { version = \"0.11\", optional = true }\n[features]\nquic = [\"quinn/platform-verifier\"]\n",
            "[dependencies]\nquinn = { version = \"0.11\", optional = true }\n[features]\nquic = [\"quinn?/platform-verifier\"]\n",
        ] {
            let mut f = Findings::default();
            check_banned_features(&m(bad), feats, &mut f);
            assert!(f.has("feature `platform-verifier`"), "DENY {bad:?}: {f:?}");
        }
        // PRESERVE: the committed feature set, and the same feature name on an unrelated crate
        for ok in [
            "[workspace.dependencies]\nquinn = { version = \"=0.11.12\", default-features = false, features = [\"runtime-tokio\", \"rustls-aws-lc-rs\"] }\n",
            "[dependencies]\nother = { version = \"1\", features = [\"platform-verifier\"] }\n",
        ] {
            let mut f = Findings::default();
            check_banned_features(&m(ok), feats, &mut f);
            assert!(f.ok(), "PRESERVE {ok:?}: {f:?}");
        }

        // banned-calls: DENY `Client::default()` in a file that uses web_transport_quinn
        let s = |text: &str| {
            vec![(
                "providers/cp-020-rack-telemetry/src/quic.rs".to_owned(),
                text.to_owned(),
            )]
        };
        let mut f = Findings::default();
        check_banned_calls(
            &s("use web_transport_quinn::Client;\nfn c() -> Client { Client::default() }\n"),
            calls,
            &mut f,
        );
        assert!(f.has("calls a banned `web-transport-quinn` API"), "{f:?}");
        // PRESERVE: the pinned-hash builder, `Client::default` in a file that never names the crate, and a mention in a
        // comment or string only
        for ok in [
            "fn c() { let _ = web_transport_quinn::ClientBuilder::new().with_server_certificate_hashes(vec![]); }\n",
            "struct Client;\nfn c() -> Client { Client::default() }\n",
            "// web_transport_quinn::Client::default() is banned\nconst S: &str = \"web_transport_quinn Client::default()\";\n",
        ] {
            let mut f = Findings::default();
            check_banned_calls(&s(ok), calls, &mut f);
            assert!(f.ok(), "PRESERVE {ok:?}: {f:?}");
        }
        // a malformed pattern is a policy error, never a silent skip
        let mut f = Findings::default();
        let bad = [BannedCall {
            krate: "web-transport-quinn".into(),
            pattern: "(".into(),
            reason: "x".into(),
        }];
        check_banned_calls(&s("use web_transport_quinn::Client;\n"), &bad, &mut f);
        assert!(f.has("is not a valid regex"), "{f:?}");
    }

    #[test]
    fn fuzz_deny_scope_committed_config_is_root_plus_the_one_exception() {
        assert!(FUZZ_DENY_FILE.contains(EXCEPTION), "fixture assumption");
        let f = scope(
            ROOT_DENY,
            Some(FUZZ_DENY_FILE),
            &[("Cargo.lock", PLAIN_LOCK)],
            true,
        );
        assert!(f.ok(), "{f:?}");
        // no fuzz config is fine only while no fuzz target exists
        assert!(scope(ROOT_DENY, None, &[], false).ok());
        assert!(scope(ROOT_DENY, None, &[], true).has("is missing"));
    }

    #[test]
    fn fuzz_deny_scope_cannot_loosen_anything_else() {
        // a second exception
        let extra = FUZZ_DENY_FILE.replace(
            EXCEPTION,
            &format!("{EXCEPTION}  {{ crate = \"ring\", allow = [\"NCSA\"] }},\n"),
        );
        assert!(scope(ROOT_DENY, Some(&extra), &[], true).has("differs from deny.toml"));
        // the exception widened to another licence
        let wide = FUZZ_DENY_FILE.replace("allow = [\"NCSA\"]", "allow = [\"NCSA\", \"GPL-3.0\"]");
        assert!(scope(ROOT_DENY, Some(&wide), &[], true).has("exactly one exception"));
        // a loosened ban
        let bans = FUZZ_DENY_FILE.replace("{ crate = \"openssl\" }, ", "");
        assert!(scope(ROOT_DENY, Some(&bans), &[], true).has("differs from deny.toml"));
        // the exception missing altogether
        let none = FUZZ_DENY_FILE.replace(EXCEPTION, "");
        assert!(scope(ROOT_DENY, Some(&none), &[], true).has("found 0"));
    }

    #[test]
    fn fuzz_deny_scope_exception_never_reaches_a_shipped_graph() {
        // the root (shipped) policy gaining the exception
        let root = ROOT_DENY.replace(
            "  { crate = \"aws-lc-sys\", allow = [\"OpenSSL\"] },\n",
            &format!("  {{ crate = \"aws-lc-sys\", allow = [\"OpenSSL\"] }},\n{EXCEPTION}"),
        );
        assert!(
            scope(&root, Some(FUZZ_DENY_FILE), &[], true).has("deny.toml grants libfuzzer-sys")
        );
        // the root allow-list gaining NCSA
        let root = ROOT_DENY.replace("\"Zlib\"]", "\"Zlib\", \"NCSA\"]");
        assert!(scope(&root, Some(FUZZ_DENY_FILE), &[], true).has("allows NCSA"));
        // libfuzzer-sys in a shipped lockfile
        for lock in SHIPPED_LOCKS {
            let f = scope(
                ROOT_DENY,
                Some(FUZZ_DENY_FILE),
                &[(lock, LIBFUZZER_LOCK)],
                true,
            );
            assert!(f.has("is in the shipped graph"), "{lock}: {f:?}");
        }
    }
}
