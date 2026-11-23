//! `cargo xtask check-seams [--od-report]` (SEAM-01 §3.8, §3.21; INV-WS-12, -30; CT-WS-02, -14, -34, -38).

use crate::layers::Layers;
use crate::util::{Findings, read, rel, walk};
use crate::workspace::{Pkg, Workspace};
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// One `[[seam]]` of `schemas/workspace/seam-catalogue.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeamEntry {
    /// `SEAM-NN`.
    pub id: String,
    /// Document slug.
    pub slug: String,
    /// Short code (`WS`, `S3`, ...).
    pub code: String,
    /// Current document Version.
    pub version: String,
    /// Document path.
    pub doc: String,
    /// Guarding skill path.
    pub skill: String,
}

/// An extra seam-version constant outside an owning crate's `SEAM_VERSION` (e.g. SEAM-22 `ADMIN_SEAM_VERSION`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VersionConst {
    /// Seam whose version the constant carries.
    pub seam: String,
    /// File that declares it.
    pub file: String,
    /// Constant name.
    pub name: String,
}

/// `schemas/workspace/seam-catalogue.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Catalogue {
    /// Seams, append-only.
    pub seam: Vec<SeamEntry>,
    /// Extra version constants.
    #[serde(rename = "version-const", default)]
    pub version_const: Vec<VersionConst>,
}

impl Catalogue {
    /// Parses catalogue text.
    pub fn parse(text: &str) -> Result<Catalogue> {
        toml::from_str(text).context("parsing seam-catalogue.toml")
    }
    /// Loads the committed catalogue.
    pub fn load(root: &Path) -> Result<Catalogue> {
        Catalogue::parse(&read(&root.join("schemas/workspace/seam-catalogue.toml"))?)
    }
    /// Entry by ID.
    pub fn get(&self, id: &str) -> Option<&SeamEntry> {
        self.seam.iter().find(|s| s.id == id)
    }
}

/// State of an open decision, by the router skill's registry-count rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OdState {
    /// Still open.
    Open,
    /// Recommended default cell starts with Closed, Resolved or Decided.
    Closed,
    /// Retired ID.
    Retired,
    /// WP-M0-23 (M0 freeze, D20 batch): the recommended default cell starts with "Interim (", the confirmed interim
    /// contract until its decide-by stage (MVP plan F51); never counted as open by M0.
    Interim,
}

/// The facts check-seams reads from one seam document.
#[derive(Debug, Clone, Default)]
pub struct SeamDoc {
    /// Version row (first token).
    pub version: String,
    /// Code from the header row `SEAM-NN / slug / CODE`.
    pub code: String,
    /// INV IDs of §4 → retired?
    pub invs: BTreeMap<String, bool>,
    /// OD IDs of §12 → state and decision text.
    pub ods: BTreeMap<String, (OdState, String)>,
    /// OD IDs of §12 → the "Decide by" cell.
    pub od_decide_by: BTreeMap<String, String>,
}

fn section<'a>(text: &'a str, num: &str) -> &'a str {
    let marker = format!("\n## {num} ");
    text.split_once(&marker)
        .map(|(_, s)| s.split_once("\n## ").map_or(s, |(a, _)| a))
        .unwrap_or("")
}

fn cells(line: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut prev = ' ';
    for ch in line.chars() {
        if ch == '|' && prev != '\\' {
            out.push(cur.trim().to_owned());
            cur.clear();
        } else {
            cur.push(ch);
        }
        prev = ch;
    }
    out.push(cur.trim().to_owned());
    // drop the empty edges before the first and after the last pipe
    if out.first().is_some_and(String::is_empty) {
        out.remove(0);
    }
    if out.last().is_some_and(String::is_empty) {
        out.pop();
    }
    out
}

impl SeamDoc {
    /// Parses a seam document.
    pub fn parse(text: &str) -> SeamDoc {
        let mut d = SeamDoc::default();
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("| Version |") {
                d.version = rest
                    .split_whitespace()
                    .next()
                    .unwrap_or_default()
                    .to_owned();
            }
            if line.starts_with("| Seam ID / slug / code |") {
                d.code = cells(line)
                    .get(1)
                    .and_then(|c| c.rsplit('/').next())
                    .unwrap_or("")
                    .trim()
                    .to_owned();
            }
            if !d.version.is_empty() && !d.code.is_empty() {
                break;
            }
        }
        let inv = Regex::new(r"^\| (INV-[A-Z0-9]+-\d{2,}) \|").ok();
        for line in section(text, "4").lines() {
            if let Some(c) = inv.as_ref().and_then(|r| r.captures(line)) {
                let cs = cells(line);
                let retired = cs
                    .get(1)
                    .is_some_and(|x| x.trim_start_matches('*').starts_with("Retired"));
                d.invs.insert(c[1].to_owned(), retired);
            }
        }
        let od = Regex::new(r"^\| (OD-[A-Z0-9]+-\d{2,}) \|").ok();
        let closed = Regex::new(r"^\**(Closed|Resolved|Decided)").ok();
        for line in section(text, "12").lines() {
            if let Some(c) = od.as_ref().and_then(|r| r.captures(line)) {
                let cs = cells(line);
                let get = |i: usize| cs.get(i).cloned().unwrap_or_default();
                let state = if get(1).starts_with("Retired") || get(4).starts_with("Retired") {
                    OdState::Retired
                } else if closed.as_ref().is_some_and(|r| r.is_match(&get(3))) {
                    OdState::Closed
                } else if get(3).trim_start_matches('*').starts_with("Interim (") {
                    OdState::Interim
                } else {
                    OdState::Open
                };
                d.ods.insert(c[1].to_owned(), (state, get(3)));
                d.od_decide_by.insert(c[1].to_owned(), get(4));
            }
        }
        d
    }
}

/// The §3.8 tag regex (code class admits digits: SEAM-07's code is `S3`).
pub const TAG_RE: &str = r"^//\s*SEAM-(\d{2})\s+(?:(INV-[A-Z0-9]+-\d{2})(?:\s+(OD-[A-Z0-9]+-\d{2}))?|(OD-[A-Z0-9]+-\d{2})):\s+\S";

/// A tagged site found in source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TagSite {
    /// `path:line`.
    pub at: String,
    /// `SEAM-NN`.
    pub seam: String,
    /// Invariant ID, if any.
    pub inv: Option<String>,
    /// Open-decision ID, if any.
    pub od: Option<String>,
}

/// Finds every `// SEAM-NN` comment in one source text and checks it against the §3.8 grammar and the documents.
pub fn check_tags(
    path: &str,
    text: &str,
    cat: &Catalogue,
    docs: &BTreeMap<String, SeamDoc>,
    f: &mut Findings,
) -> Vec<TagSite> {
    let mut sites = Vec::new();
    let Ok(start) = Regex::new(r"(^|[^/])(//\s*SEAM-\d{2}\b.*)$") else {
        return sites;
    };
    let Ok(tag) = Regex::new(TAG_RE) else {
        return sites;
    };
    for (i, line) in text.lines().enumerate() {
        let Some(c) = start.captures(line) else {
            continue;
        };
        let m = c.get(2).map_or("", |m| m.as_str());
        let before = &line[..line.len() - m.len()];
        let unescaped_quotes = before
            .char_indices()
            .filter(|(i, c)| *c == '"' && !before[..*i].ends_with('\\'))
            .count();
        if unescaped_quotes % 2 == 1 {
            continue; // inside a string literal (fixtures in tests)
        }
        let at = format!("{path}:{}", i + 1);
        let Some(t) = tag.captures(m) else {
            f.err(format!("INV-WS-30: {at}: tag does not match `// SEAM-NN [INV-<CODE>-NN ][OD-<CODE>-NN]: text`"));
            continue;
        };
        let seam = format!("SEAM-{}", &t[1]);
        let inv = t.get(2).map(|x| x.as_str().to_owned());
        let od = t.get(3).or(t.get(4)).map(|x| x.as_str().to_owned());
        let Some(entry) = cat.get(&seam) else {
            f.err(format!(
                "INV-WS-30: {at}: {seam} is not in seam-catalogue.toml"
            ));
            continue;
        };
        let doc = docs.get(&seam);
        for id in inv.iter().chain(od.iter()) {
            let code = id.split('-').nth(1).unwrap_or_default();
            if code != entry.code {
                f.err(format!(
                    "INV-WS-30: {at}: {id} does not belong to {seam} (code {})",
                    entry.code
                ));
            }
        }
        if let (Some(i), Some(d)) = (&inv, doc) {
            match d.invs.get(i) {
                None => f.err(format!("INV-WS-30: {at}: {i} is not in {seam} §4")),
                Some(true) => f.err(format!("INV-WS-30: {at}: {i} is Retired")),
                Some(false) => {}
            }
        }
        if let (Some(o), Some(d)) = (&od, doc) {
            match d.ods.get(o) {
                None => f.err(format!("INV-WS-30: {at}: {o} is not in {seam} §12")),
                Some((OdState::Retired, _)) => f.err(format!("INV-WS-30: {at}: {o} is Retired")),
                Some(_) => {}
            }
        }
        sites.push(TagSite { at, seam, inv, od });
    }
    sites
}

const ROLES: &[&str] = &[
    "library",
    "service",
    "provider",
    "plugin",
    "tool",
    "proc-macro",
    "test-harness",
    "build-tool",
];
const LAYERS: &[&str] = &[
    "base",
    "codec",
    "contract",
    "native",
    "kernel",
    "engine",
    "provider",
    "plugin-sdk",
    "plugin",
    "service",
    "tool",
    "test",
];
const OWNERS: &[&str] = &[
    "framework",
    "processing",
    "backup",
    "observability",
    "codecs",
    "storage-transport",
    "identity-metadata",
    "protocol-key",
    "admin-billing",
];
const KEYS: &[&str] = &[
    "seams-owned",
    "seams-consumed",
    "layer",
    "role",
    "unsafe-policy",
    "unsafe-modules",
    "targets",
    "owner",
    "cp",
    "link-mode",
    "cdylib-features",
];

fn layer_name(l: &str) -> &'static str {
    match l {
        "L0" => "base",
        "L1" => "codec",
        "L2" => "contract",
        "L2n" => "native",
        "L3" => "kernel",
        "L4" => "engine",
        "L5" => "provider",
        "L5p" => "plugin-sdk",
        "L6" => "plugin",
        "L7" => "service",
        "L8" => "tool",
        _ => "test",
    }
}

/// Validates one crate's `[package.metadata.nv-stx]` (crate-metadata.v1; unknown keys rejected).
pub fn check_metadata(p: &Pkg, cat: &Catalogue, layers: &Layers, f: &mut Findings) {
    let n = &p.name;
    let Some(m) = p.meta.as_ref().and_then(|m| m.as_object()) else {
        f.err(format!("INV-WS-30: {n} has no [package.metadata.nv-stx]"));
        return;
    };
    for k in m.keys() {
        if !KEYS.contains(&k.as_str()) {
            f.err(format!("INV-WS-30: {n}: unknown metadata key `{k}`"));
        }
    }
    for k in [
        "seams-owned",
        "seams-consumed",
        "layer",
        "role",
        "unsafe-policy",
        "targets",
        "owner",
    ] {
        if !m.contains_key(k) {
            f.err(format!("INV-WS-30: {n}: missing metadata key `{k}`"));
        }
    }
    let one_of = |key: &str, allowed: &[&str], f: &mut Findings| {
        if let Some(v) = p.meta_str(key)
            && !allowed.contains(&v)
        {
            f.err(format!(
                "INV-WS-30: {n}: {key} = \"{v}\" is not one of {allowed:?}"
            ));
        }
    };
    one_of("layer", LAYERS, f);
    one_of("role", ROLES, f);
    one_of("owner", OWNERS, f);
    one_of("unsafe-policy", &["forbid", "restricted", "native"], f);
    one_of("link-mode", &["static", "cdylib", "process"], f);
    for t in p.meta_list("targets") {
        if !["card", "portable", "ws"].contains(&t.as_str()) {
            f.err(format!("INV-WS-30: {n}: target class `{t}` unknown"));
        }
    }
    for s in p
        .meta_list("seams-owned")
        .iter()
        .chain(p.meta_list("seams-consumed").iter())
    {
        if cat.get(s).is_none() {
            f.err(format!("INV-WS-30: {n}: {s} is not in seam-catalogue.toml"));
        }
    }
    let role = p.meta_str("role").unwrap_or_default();
    // the kernel owns no seam (SEAM-01 §3.5), and nor does its buffer broker crate (0.69, nv-stx's change 3)
    if (["service", "provider", "plugin", "tool"].contains(&role)
        || n == "nv-stx-kernel"
        || n == "nv-stx-kernel-buffers")
        && !p.meta_list("seams-owned").is_empty()
    {
        f.err(format!(
            "INV-WS-30: {n}: seams-owned must be empty for a {role} crate (SEAM-01 §3.8)"
        ));
    }
    if (role == "provider" || role == "plugin") && p.meta_str("link-mode").is_none() {
        f.err(format!(
            "INV-WS-30: {n}: providers and plugins declare link-mode"
        ));
    }
    // `cdylib-features` (what `dist --cdylib` adds) belongs only beside `link-mode = "cdylib"`, never `doca`
    let cdf = p.meta_list("cdylib-features");
    if !cdf.is_empty() && p.meta_str("link-mode") != Some("cdylib") {
        f.err(format!(
            "INV-WS-30: {n}: cdylib-features needs link-mode = \"cdylib\""
        ));
    }
    if cdf.iter().any(|x| x == "doca") {
        f.err(format!(
            "INV-WS-30: {n}: cdylib-features never lists `doca` (OD-PF-14 (c))"
        ));
    }
    if let Some(cp) = p.meta_str("cp")
        && !Regex::new(r"^CP-0(0[1-9]|1\d|2[0-3])$").is_ok_and(|r| r.is_match(cp))
    {
        f.err(format!(
            "INV-WS-30: {n}: cp = \"{cp}\" is not CP-001..CP-023"
        ));
    }
    let policy = p.meta_str("unsafe-policy").unwrap_or_default();
    let mods = p.meta_list("unsafe-modules");
    if (policy == "forbid") != mods.is_empty() {
        f.err(format!(
            "INV-WS-30: {n}: unsafe-modules must be empty iff unsafe-policy is forbid"
        ));
    }
    if let (Some(l), Some(ml)) = (layers.layer_of(n), p.meta_str("layer"))
        && layer_name(l) != ml
    {
        f.err(format!(
            "INV-WS-30: {n}: metadata layer \"{ml}\" disagrees with layers.toml {l}"
        ));
    }
}

/// Reads `const NAME: &str = "v"` and `SEAM_VERSIONS` pairs from crate sources.
pub fn version_consts(sources: &[(String, String)], name: &str) -> Vec<String> {
    let re = Regex::new(&format!(r#"const\s+{name}\s*:\s*&str\s*=\s*"([^"]*)""#)).ok();
    sources
        .iter()
        .flat_map(|(_, t)| {
            re.iter().flat_map(|r| {
                r.captures_iter(t)
                    .map(|c| c[1].to_owned())
                    .collect::<Vec<_>>()
            })
        })
        .collect()
}

fn seam_versions_pairs(sources: &[(String, String)]) -> Option<BTreeMap<String, String>> {
    let re = Regex::new(r#"SEAM_VERSIONS\s*:\s*&\[\(&str,\s*&str\)\]\s*=\s*&\[([^\]]*)\]"#).ok()?;
    let pair = Regex::new(r#"\(\s*"(SEAM-\d{2})"\s*,\s*"([^"]*)"\s*\)"#).ok()?;
    for (_, t) in sources {
        if let Some(c) = re.captures(t) {
            return Some(
                pair.captures_iter(&c[1])
                    .map(|p| (p[1].to_owned(), p[2].to_owned()))
                    .collect(),
            );
        }
    }
    None
}

/// `SEAM_VERSION`/`SEAM_VERSIONS` of an owning crate equal the catalogue (CT-WS-02; F54 seeded fixtures).
pub fn check_seam_version(
    p: &Pkg,
    sources: &[(String, String)],
    cat: &Catalogue,
    f: &mut Findings,
) {
    let owned = p.meta_list("seams-owned");
    let Some(first) = owned.first() else { return };
    let Some(entry) = cat.get(first) else { return };
    let v = version_consts(sources, "SEAM_VERSION");
    match v.as_slice() {
        [x] if *x == entry.version => {}
        [x] => f.err(format!(
            "INV-WS-30: {}: SEAM_VERSION = \"{x}\" but {first} is {}",
            p.name, entry.version
        )),
        [] => f.err(format!(
            "INV-WS-30: {}: owns {first} but declares no SEAM_VERSION",
            p.name
        )),
        _ => f.err(format!("INV-WS-30: {}: more than one SEAM_VERSION", p.name)),
    }
    if owned.len() > 1 {
        let expect: BTreeMap<String, String> = owned
            .iter()
            .filter_map(|s| Some((s.clone(), cat.get(s)?.version.clone())))
            .collect();
        match seam_versions_pairs(sources) {
            Some(got) if got == expect => {}
            Some(got) => f.err(format!(
                "INV-WS-30: {}: SEAM_VERSIONS {got:?} != catalogue {expect:?}",
                p.name
            )),
            None => f.err(format!(
                "INV-WS-30: {}: owns several seams but declares no SEAM_VERSIONS",
                p.name
            )),
        }
    }
}

/// Catalogue entries agree with their documents, and every document is catalogued.
pub fn check_catalogue(
    root: &Path,
    cat: &Catalogue,
    docs: &BTreeMap<String, SeamDoc>,
    f: &mut Findings,
) {
    let mut seen = BTreeSet::new();
    for s in &cat.seam {
        if !seen.insert(&s.id) {
            f.err(format!("INV-WS-30: {} catalogued twice", s.id));
        }
        match docs.get(&s.id) {
            None => f.err(format!("INV-WS-30: {}: document {} missing", s.id, s.doc)),
            Some(d) => {
                if d.version != s.version {
                    f.err(format!(
                        "INV-WS-30: {}: seam-catalogue.toml version {} != document Version {}",
                        s.id, s.version, d.version
                    ));
                }
                if d.code != s.code {
                    f.err(format!(
                        "INV-WS-30: {}: catalogue code {} != document code {}",
                        s.id, s.code, d.code
                    ));
                }
            }
        }
        if !root.join(&s.skill).exists() {
            f.err(format!(
                "INV-WS-30: {}: guarding skill {} missing",
                s.id, s.skill
            ));
        }
    }
    for p in walk(&root.join("PLANS/architecture/seams")) {
        let name = p
            .file_name()
            .map(|x| x.to_string_lossy().into_owned())
            .unwrap_or_default();
        if let Some(id) = name.get(..7).filter(|x| x.starts_with("SEAM-"))
            && cat.get(id).is_none()
        {
            f.err(format!("INV-WS-30: {name} is not in seam-catalogue.toml"));
        }
    }
}

/// The `[toolchain]` table of a `rust-toolchain.toml`, normalised for comparison: lists become sorted sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolchainPin {
    /// `channel`.
    pub channel: String,
    /// `profile`.
    pub profile: Option<String>,
    /// `components`, sorted and deduplicated.
    pub components: BTreeSet<String>,
    /// `targets`, sorted and deduplicated.
    pub targets: BTreeSet<String>,
}

const TOOLCHAIN_KEYS: &[&str] = &["channel", "profile", "components", "targets"];

/// Parses a `rust-toolchain.toml`; unknown `[toolchain]` keys are reported, because a key the comparison does not
/// read could make two files differ unseen.
pub fn parse_pin(path: &str, text: &str, f: &mut Findings) -> Result<ToolchainPin> {
    let v: toml::Value = toml::from_str(text).with_context(|| format!("parsing {path}"))?;
    let t = v.get("toolchain").and_then(|t| t.as_table());
    for k in t.into_iter().flat_map(|t| t.keys()) {
        if !TOOLCHAIN_KEYS.contains(&k.as_str()) {
            f.err(format!("INV-WS-12: {path}: [toolchain] key `{k}` is not compared by check-seams; remove it or extend the check"));
        }
    }
    let s = |k: &str| {
        t.and_then(|t| t.get(k))
            .and_then(|x| x.as_str())
            .map(str::to_owned)
    };
    let set = |k: &str| -> BTreeSet<String> {
        t.and_then(|t| t.get(k))
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|x| x.as_str().map(str::to_owned))
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(ToolchainPin {
        channel: s("channel").unwrap_or_default(),
        profile: s("profile"),
        components: set("components"),
        targets: set("targets"),
    })
}

/// CT-WS-14: every stable `rust-toolchain.toml` (`plugins/`, the `nv-stx-plugin` templates, ...) carries exactly the
/// root pin: same channel, profile, components and targets. `files` are (repository path, text); the root is
/// `rust-toolchain.toml`; `fuzz/` is exempt (pinned nightly by design, SEAM-01 §3.19).
pub fn compare_pins(files: &[(String, String)], f: &mut Findings) -> Result<Option<ToolchainPin>> {
    let Some((_, root_text)) = files.iter().find(|(p, _)| p == "rust-toolchain.toml") else {
        f.err("INV-WS-12: no root rust-toolchain.toml");
        return Ok(None);
    };
    let root = parse_pin("rust-toolchain.toml", root_text, f)?;
    for (path, text) in files {
        if path == "rust-toolchain.toml" || path.starts_with("fuzz/") {
            continue;
        }
        let p = parse_pin(path, text, f)?;
        if p.channel != root.channel {
            f.err(format!(
                "INV-WS-12: {path} pins channel {}, root pins {}",
                p.channel, root.channel
            ));
        }
        if p.profile != root.profile {
            f.err(format!(
                "INV-WS-12: {path} profile {:?} != root {:?}",
                p.profile, root.profile
            ));
        }
        if p.components != root.components {
            f.err(format!(
                "INV-WS-12: {path} components {:?} != root {:?}",
                p.components, root.components
            ));
        }
        if p.targets != root.targets {
            f.err(format!(
                "INV-WS-12: {path} targets {:?} != root {:?}",
                p.targets, root.targets
            ));
        }
    }
    Ok(Some(root))
}

/// The build-host bootstrap script (SEAM-01 §3.16; #49).
pub const BOOTSTRAP: &str = "tools/builder/bootstrap.sh";

/// CT-WS-14: the bootstrap script installs exactly the fuzz nightly that `fuzz/rust-toolchain.toml` pins, so
/// `cargo xtask ci`'s `cargo fuzz build` finds its toolchain on every bootstrapped host.
pub fn compare_bootstrap_fuzz_pin(fuzz_toolchain: &str, bootstrap: &str, f: &mut Findings) {
    let channel = toml::from_str::<toml::Value>(fuzz_toolchain)
        .ok()
        .and_then(|v| {
            v.get("toolchain")
                .and_then(|t| t.get("channel"))
                .and_then(|c| c.as_str().map(str::to_owned))
        });
    let installed = Regex::new(r#"(?m)^FUZZ_TOOLCHAIN="\$\{FUZZ_TOOLCHAIN:-([^}"]+)\}""#)
        .ok()
        .and_then(|r| r.captures(bootstrap).map(|c| c[1].to_owned()));
    match (channel, installed) {
        (Some(c), Some(i)) if c == i => {}
        (Some(c), Some(i)) => f.err(format!(
            "INV-WS-12: {BOOTSTRAP} installs fuzz toolchain {i}, but fuzz/rust-toolchain.toml pins {c}"
        )),
        (None, _) => f.err("INV-WS-12: fuzz/rust-toolchain.toml has no [toolchain] channel"),
        (Some(c), None) => f.err(format!(
            "INV-WS-12: {BOOTSTRAP} does not install the fuzz toolchain {c} (FUZZ_TOOLCHAIN default missing)"
        )),
    }
}

/// Every stable `rust-toolchain.toml` carries the root pin; the workspaces' `rust-version` matches it (CT-WS-14).
/// Upstream toolchain files inside vendored trees (`vendor/rust/`) are not workspace pins and are skipped: vendored
/// crates build with the workspace toolchain (INV-WS-51).
pub fn check_pins(root: &Path, f: &mut Findings) -> Result<()> {
    let vendor = root.join(crate::workspace::VENDOR_RUST);
    let files: Vec<(String, String)> = walk(root)
        .into_iter()
        .filter(|p| p.file_name().is_some_and(|n| n == "rust-toolchain.toml"))
        .filter(|p| !p.starts_with(&vendor))
        .map(|p| Ok((rel(root, &p), read(&p)?)))
        .collect::<Result<_>>()?;
    let fuzz_pin = root.join("fuzz/rust-toolchain.toml");
    if fuzz_pin.exists() {
        let script = read(&root.join(BOOTSTRAP)).unwrap_or_default();
        compare_bootstrap_fuzz_pin(&read(&fuzz_pin)?, &script, f);
    }
    let Some(pin) = compare_pins(&files, f)? else {
        return Ok(());
    };
    let pin = pin.channel;
    let mm: String = pin.split('.').take(2).collect::<Vec<_>>().join(".");
    for manifest in ["Cargo.toml", "plugins/Cargo.toml"] {
        let path = root.join(manifest);
        if !path.exists() {
            continue;
        }
        let v: toml::Value = toml::from_str(&read(&path)?)?;
        let rv = v
            .get("workspace")
            .and_then(|w| w.get("package"))
            .and_then(|p| p.get("rust-version"));
        if rv.and_then(|x| x.as_str()) != Some(mm.as_str()) {
            f.err(format!(
                "INV-WS-12: {manifest} workspace rust-version {rv:?} != toolchain {mm}"
            ));
        }
    }
    Ok(())
}

/// Loads every catalogued document.
pub fn load_docs(root: &Path, cat: &Catalogue) -> BTreeMap<String, SeamDoc> {
    cat.seam
        .iter()
        .filter_map(|s| {
            Some((
                s.id.clone(),
                SeamDoc::parse(&read(&root.join(&s.doc)).ok()?),
            ))
        })
        .collect()
}

fn tag_files(root: &Path) -> Vec<PathBuf> {
    [
        "crates",
        "services",
        "providers",
        "plugins",
        "tools",
        "tests",
        "native",
        "fuzz",
    ]
    .iter()
    .flat_map(|d| walk(&root.join(d)))
    .filter(|p| {
        p.extension().is_some_and(|e| {
            ["rs", "c", "cc", "cpp", "h", "hpp"].contains(&e.to_string_lossy().as_ref())
        })
    })
    .collect()
}

/// Entry point.
pub fn run(root: &Path, od_report: bool) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let cat = Catalogue::load(root)?;
    let docs = load_docs(root, &cat);
    let mut f = Findings::default();
    check_catalogue(root, &cat, &docs, &mut f);
    for p in ws.pkgs.values() {
        check_metadata(p, &cat, &layers, &mut f);
        let srcs = crate::layers::rust_sources(&p.dir.join("src"));
        check_seam_version(p, &srcs, &cat, &mut f);
    }
    for vc in &cat.version_const {
        let path = root.join(&vc.file);
        let srcs = vec![(vc.file.clone(), read(&path).unwrap_or_default())];
        let want = cat
            .get(&vc.seam)
            .map(|s| s.version.clone())
            .unwrap_or_default();
        if version_consts(&srcs, &vc.name) != vec![want.clone()] {
            f.err(format!(
                "INV-WS-30: {}: {} must equal {} version {want}",
                vc.file, vc.name, vc.seam
            ));
        }
    }
    check_pins(root, &mut f)?;
    if let Ok(readme) = read(&root.join(REGISTRY_README)) {
        let ods = read(&root.join(OD_SCHEDULE)).ok();
        check_registry_files(&readme, ods.as_deref(), &mut f);
    }
    // Changelog fragments (SEAM-01 0.57, INV-WS-63): C1-C6, the stamped view (R2), the version-literal check
    let pkgs: Vec<Pkg> = ws.pkgs.values().cloned().collect();
    crate::seam_stamp::check_seams(root, &pkgs, &cat, &mut f);
    let mut sites = Vec::new();
    for p in tag_files(root) {
        let text = read(&p).unwrap_or_default();
        sites.extend(check_tags(&rel(root, &p), &text, &cat, &docs, &mut f));
    }
    if od_report {
        print_od_report(&sites, &docs);
    }
    Ok(f.report("check-seams"))
}

/// The registry README (seam index) and the open-decision schedule, the two files every seam change used to edit.
pub const REGISTRY_README: &str = "PLANS/architecture/seams/README.md";
/// The open-decision schedule (`PLANS/implementation`).
pub const OD_SCHEDULE: &str = "PLANS/implementation/OPEN-DECISION-SCHEDULE.md";

/// INV-WS-47: the shared registry files carry no per-seam version or open-decision count, so two seam changes on
/// different seams never edit the same lines. Versions live in each seam document and `seam-catalogue.toml`; counts
/// are generated by `cargo xtask seam-status`.
pub fn check_registry_files(readme: &str, ods: Option<&str>, f: &mut Findings) {
    // a count: "622 recorded", "551 open", "70 closed", "1 retired", or a bold number
    let count = Regex::new(r"(?i)\b\d+ (recorded|open|closed|retired)\b|\*\*\d+\*\*").ok();
    // "version 0.5", or any dotted version number ("SEAM-19 at 0.5")
    let version = Regex::new(r"(?i)\bversion \d|\b\d+\.\d+\b").ok();
    let bold = Regex::new(r"\*\*\d+\*\*").ok();
    let has = |r: &Option<Regex>, s: &str| r.as_ref().is_some_and(|r| r.is_match(s));
    for line in readme.lines() {
        if line.starts_with("| Seams |") && has(&version, line) {
            f.err(format!(
                "INV-WS-47: {REGISTRY_README}: the header \"Seams\" row names a seam version; versions live in the seam documents and seam-catalogue.toml"
            ));
        }
        if line.starts_with("| Open decisions |") && has(&count, line) {
            f.err(format!(
                "INV-WS-47: {REGISTRY_README}: the header \"Open decisions\" row carries a count; run `cargo xtask seam-status`"
            ));
        }
        if line.starts_with("| ID | Title |")
            && cells(line)
                .iter()
                .any(|c| c == "Version" || c == "Status" || c == "Open decisions")
        {
            f.err(format!(
                "INV-WS-47: {REGISTRY_README}: the section 3 table has a per-seam Version, Status or Open decisions column"
            ));
        }
        if line.starts_with("| Seam | Decisions |") {
            f.err(format!(
                "INV-WS-47: {REGISTRY_README}: section 9 has the per-seam open-decision summary table; run `cargo xtask seam-status`"
            ));
        }
    }
    if let Some(ods) = ods {
        for line in ods.lines() {
            // the history clause may quote the last hand-kept total once; a bold count is the live-total form
            if line.starts_with("| Total |") && has(&bold, line) {
                f.err(format!(
                    "INV-WS-47: {OD_SCHEDULE}: the header \"Total\" row carries a count; run `cargo xtask seam-status`"
                ));
            }
        }
    }
}

/// One row of `cargo xtask seam-status` (INV-WS-47): the generated per-seam view that the shared registry files no
/// longer carry.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StatusRow {
    /// `SEAM-NN`.
    pub id: String,
    /// Seam code.
    pub code: String,
    /// `seam-catalogue.toml` version.
    pub catalogue_version: String,
    /// The document's Version row (`-` when the document is missing).
    pub doc_version: String,
    /// OD rows in §12.
    pub total: usize,
    /// Open.
    pub open: usize,
    /// Closed in draft.
    pub closed: usize,
    /// Retired.
    pub retired: usize,
    /// Open, decide-by names M0 or the freeze.
    pub open_m0: usize,
    /// Open, decided later.
    pub open_later: usize,
    /// Interim (the M0 freeze's D20 batch): a confirmed default, not open.
    pub interim: usize,
}

/// Per-seam versions and open-decision counts (the router skill's counting rule: closed when the recommended default
/// starts with Closed, Resolved or Decided; retired when the question or decide-by says Retired; open by M0 when the
/// decide-by names M0 or the freeze).
pub fn status_rows(cat: &Catalogue, docs: &BTreeMap<String, SeamDoc>) -> Vec<StatusRow> {
    let m0 = Regex::new(r"M0|freeze").ok();
    cat.seam
        .iter()
        .map(|s| {
            let mut r = StatusRow {
                id: s.id.clone(),
                code: s.code.clone(),
                catalogue_version: s.version.clone(),
                doc_version: "-".into(),
                ..StatusRow::default()
            };
            if let Some(d) = docs.get(&s.id) {
                r.doc_version.clone_from(&d.version);
                for (od, (state, _)) in &d.ods {
                    r.total += 1;
                    match state {
                        OdState::Closed => r.closed += 1,
                        OdState::Retired => r.retired += 1,
                        OdState::Interim => r.interim += 1,
                        OdState::Open => {
                            r.open += 1;
                            let by = d.od_decide_by.get(od).map_or("", String::as_str);
                            if m0.as_ref().is_some_and(|re| re.is_match(by)) {
                                r.open_m0 += 1;
                            } else {
                                r.open_later += 1;
                            }
                        }
                    }
                }
            }
            r
        })
        .collect()
}

/// `cargo xtask seam-status`: prints the generated registry view; fails when a document is missing or its Version row
/// differs from the catalogue.
#[allow(clippy::print_stdout)] // CLI report
pub fn run_status(root: &Path) -> Result<bool> {
    let cat = Catalogue::load(root)?;
    let docs = load_docs(root, &cat);
    let rows = status_rows(&cat, &docs);
    println!(
        "| Seam | Code | Version (catalogue) | Version (document) | ODs | Open | Closed in draft | Retired | Open, by M0 | Open, later | Interim |"
    );
    println!("|---|---|---|---|---|---|---|---|---|---|---|");
    let mut all = StatusRow::default();
    let mut ok = true;
    for r in &rows {
        ok &= r.doc_version == r.catalogue_version;
        println!(
            "| {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} |",
            r.id,
            r.code,
            r.catalogue_version,
            r.doc_version,
            r.total,
            r.open,
            r.closed,
            r.retired,
            r.open_m0,
            r.open_later,
            r.interim
        );
        all.total += r.total;
        all.open += r.open;
        all.closed += r.closed;
        all.retired += r.retired;
        all.open_m0 += r.open_m0;
        all.open_later += r.open_later;
        all.interim += r.interim;
    }
    println!(
        "| **All** | | | | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** | **{}** |",
        all.total, all.open, all.closed, all.retired, all.open_m0, all.open_later, all.interim
    );
    if !ok {
        println!(
            "seam-status: a document is missing or its Version row differs from seam-catalogue.toml (check-seams)"
        );
    }
    Ok(ok)
}

/// Prints every OD-tagged site with its OD's state (operator decision, 31 October 2026 (D20)).
#[allow(clippy::print_stdout)] // CLI report
pub fn print_od_report(sites: &[TagSite], docs: &BTreeMap<String, SeamDoc>) {
    println!(
        "od-report: {} OD-tagged site(s)",
        sites.iter().filter(|s| s.od.is_some()).count()
    );
    for s in sites {
        if let Some(od) = &s.od {
            let (state, text) = docs
                .get(&s.seam)
                .and_then(|d| d.ods.get(od))
                .map(|(st, t)| {
                    (
                        format!("{st:?}").to_lowercase(),
                        t.chars().take(80).collect::<String>(),
                    )
                })
                .unwrap_or(("unknown".into(), String::new()));
            println!("  {}  {} {od}  {state}  {text}", s.at, s.seam);
        }
    }
}

/// Collects the OD report rows (for tests).
pub fn od_report_rows(
    sites: &[TagSite],
    docs: &BTreeMap<String, SeamDoc>,
) -> Vec<(String, String, OdState)> {
    sites
        .iter()
        .filter_map(|s| {
            let od = s.od.clone()?;
            let st = docs.get(&s.seam)?.ods.get(&od)?.0;
            Some((s.at.clone(), od, st))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::test_pkg;
    use serde_json::json;

    const DOC01: &str = "# SEAM-01 fixture\n\n| Field | Value |\n|---|---|\n| Seam ID / slug / code | SEAM-01 / workspace-crates / WS |\n| Version | 0.1 (draft) |\n\n## 4 Invariants\n\n| ID | Invariant | Tag |\n|---|---|---|\n| INV-WS-26 | Five outcomes | [ARCH] |\n| INV-WS-27 | Retired: was something | - |\n\n## 12 Open decisions\n\n| ID | Question | Options | Recommended default | Decide by |\n|---|---|---|---|---|\n| OD-WS-07 | Panic | (a) | **Closed: (a)** (WP-M0-02) | M0 |\n| OD-WS-17 | Harness | (a) | (a) | M0 |\n| OD-WS-18 | Old | (a) | Retired | Retired |\n\n## 13 Change\n";
    const DOC07: &str = "| Seam ID / slug / code | SEAM-07 / s3-api / S3 |\n| Version | 0.1 |\n\n## 4 Invariants\n\n| INV-S3-01 | x | y |\n\n## 12 Open decisions\n\n## 13 x\n";

    fn fixture() -> (Catalogue, BTreeMap<String, SeamDoc>) {
        let cat = Catalogue::parse(
            "[[seam]]\nid=\"SEAM-01\"\nslug=\"workspace-crates\"\ncode=\"WS\"\nversion=\"0.1\"\ndoc=\"d\"\nskill=\"s\"\n[[seam]]\nid=\"SEAM-07\"\nslug=\"s3-api\"\ncode=\"S3\"\nversion=\"0.1\"\ndoc=\"d\"\nskill=\"s\"\n",
        )
        .unwrap();
        let docs = [
            ("SEAM-01".to_owned(), SeamDoc::parse(DOC01)),
            ("SEAM-07".to_owned(), SeamDoc::parse(DOC07)),
        ]
        .into_iter()
        .collect();
        (cat, docs)
    }
    fn tag_errs(line: &str) -> Findings {
        let (cat, docs) = fixture();
        let mut f = Findings::default();
        check_tags("x.rs", line, &cat, &docs, &mut f);
        f
    }

    #[test]
    fn doc_parse_reads_version_code_invs_ods() {
        let d = SeamDoc::parse(DOC01);
        assert_eq!(d.version, "0.1");
        assert_eq!(d.code, "WS");
        assert_eq!(d.invs.get("INV-WS-27"), Some(&true));
        assert_eq!(d.ods["OD-WS-07"].0, OdState::Closed);
        assert_eq!(d.ods["OD-WS-17"].0, OdState::Open);
        assert_eq!(d.ods["OD-WS-18"].0, OdState::Retired);
    }

    #[test]
    fn ct_ws_02_unknown_seam_and_retired_inv_rejected() {
        assert!(!tag_errs("// SEAM-99 INV-WS-26: x").ok());
        assert!(!tag_errs("// SEAM-01 INV-WS-27: x").ok());
        assert!(tag_errs("// SEAM-01 INV-WS-26: x").ok());
    }

    #[test]
    fn ct_ws_34_digit_code_and_mismatch() {
        assert!(tag_errs("// SEAM-07 INV-S3-01: x").ok());
        assert!(!tag_errs("// SEAM-06 INV-S3-01: x").ok());
        let (cat, _) = fixture();
        let layers = Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap();
        let mut f = Findings::default();
        let p = test_pkg(
            "nv-stx-cp-021-s3",
            json!({"seams-owned":["SEAM-07"],"seams-consumed":[],"layer":"provider","role":"provider","unsafe-policy":"forbid","unsafe-modules":[],"targets":["card"],"owner":"protocol-key","cp":"CP-021","link-mode":"static"}),
            &[],
        );
        check_metadata(&p, &cat, &layers, &mut f);
        assert!(f.has("seams-owned must be empty"), "{f:?}");
    }

    /// `cdylib-features` (dist --cdylib, CP-012 EC packaging): ALLOW beside `link-mode = "cdylib"`; DENY on a
    /// non-cdylib crate and DENY listing `doca`.
    #[test]
    fn cdylib_features_only_beside_cdylib_link_mode_and_never_doca() {
        let (cat, _) = fixture();
        let layers = Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap();
        let meta = |link: &str, cdf: &[&str]| json!({"seams-owned":[],"seams-consumed":["SEAM-16"],"layer":"provider","role":"provider","unsafe-policy":"restricted","unsafe-modules":["cabi_export"],"targets":["card"],"owner":"codecs","cp":"CP-012","link-mode":link,"cdylib-features":cdf});
        let run = |m| {
            let mut f = Findings::default();
            check_metadata(&test_pkg("nv-stx-cp-012-ec", m, &[]), &cat, &layers, &mut f);
            f
        };
        let ok = run(meta("cdylib", &["cabi-export"]));
        assert!(
            !ok.has("cdylib-features") && !ok.has("unknown metadata key"),
            "{ok:?}"
        );
        assert!(run(meta("process", &["cabi-export"])).has("cdylib-features needs link-mode"));
        assert!(run(meta("cdylib", &["doca"])).has("never lists `doca`"));
    }

    /// CT-WS-66 (SEAM-01 0.69, nv-stx's change 3): like the kernel, its buffer broker crate owns no seam. DENY: either
    /// declaring `seams-owned`. PRESERVE: a library contract crate still owns its seam.
    #[test]
    fn ct_ws_66_the_kernel_crates_own_no_seam() {
        let (cat, _) = fixture();
        let layers = Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap();
        let lib = |name: &str| {
            test_pkg(
                name,
                json!({"seams-owned":["SEAM-07"],"seams-consumed":[],"layer":"kernel","role":"library","unsafe-policy":"forbid","unsafe-modules":[],"targets":["portable"],"owner":"framework"}),
                &[],
            )
        };
        for name in ["nv-stx-kernel", "nv-stx-kernel-buffers"] {
            let mut f = Findings::default();
            check_metadata(&lib(name), &cat, &layers, &mut f);
            assert!(f.has("seams-owned must be empty"), "{name}: {f:?}");
        }
        let mut f = Findings::default();
        check_metadata(&lib("nv-stx-s3"), &cat, &layers, &mut f);
        assert!(!f.has("seams-owned must be empty"), "{f:?}");
    }

    #[test]
    fn ct_ws_38_od_tags_and_report() {
        assert!(tag_errs("// SEAM-01 OD-WS-07: x").ok());
        assert!(tag_errs("// SEAM-01 INV-WS-26 OD-WS-17: x").ok());
        assert!(!tag_errs("// SEAM-01 OD-WS-99: x").ok());
        assert!(!tag_errs("// SEAM-01 OD-WS-18: x").ok());
        assert!(!tag_errs("// SEAM-01 OD-DM-17: x").ok());
        assert!(!tag_errs("// SEAM-01 OD-WS-17 INV-WS-26: x").ok());
        assert!(!tag_errs("// SEAM-01: x").ok());
        // doc comments and string literals are not tags
        assert!(tag_errs("/// SEAM-01 is the contract\nlet s = \"// SEAM-01: x\";").ok());
        let (cat, docs) = fixture();
        let mut f = Findings::default();
        let mut sites = check_tags(
            "a.rs",
            "fn a() {} // SEAM-01 OD-WS-07: closed default",
            &cat,
            &docs,
            &mut f,
        );
        sites.extend(check_tags(
            "b.rs",
            "// SEAM-01 INV-WS-26 OD-WS-17: open default",
            &cat,
            &docs,
            &mut f,
        ));
        sites.extend(check_tags(
            "c.rs",
            "// SEAM-01 INV-WS-26: no od",
            &cat,
            &docs,
            &mut f,
        ));
        let rows = od_report_rows(&sites, &docs);
        assert_eq!(
            rows,
            vec![
                ("a.rs:1".to_owned(), "OD-WS-07".to_owned(), OdState::Closed),
                ("b.rs:1".to_owned(), "OD-WS-17".to_owned(), OdState::Open)
            ]
        );
    }

    const ROOT_PIN: &str = "[toolchain]\nchannel = \"1.98.1\"\nprofile = \"minimal\"\ncomponents = [\"rustfmt\", \"clippy\", \"rust-src\", \"llvm-tools\"]\ntargets = [\"aarch64-unknown-linux-gnu\"]\n";

    fn pins(template: &str) -> Findings {
        let mut f = Findings::default();
        let files = vec![
            ("rust-toolchain.toml".to_owned(), ROOT_PIN.to_owned()),
            (
                "plugins/rust-toolchain.toml".to_owned(),
                ROOT_PIN.to_owned(),
            ),
            (
                "tools/nv-stx-plugin/templates/x/rust-toolchain.toml".to_owned(),
                template.to_owned(),
            ),
            (
                "fuzz/rust-toolchain.toml".to_owned(),
                "[toolchain]\nchannel = \"nightly-2026-09-03\"\n".to_owned(),
            ),
        ];
        compare_pins(&files, &mut f).unwrap();
        f
    }

    #[test]
    fn ct_ws_14_bootstrap_installs_the_fuzz_pin() {
        let pin = "[toolchain]\nchannel = \"nightly-2026-09-03\"\nprofile = \"minimal\"\n";
        let script = |v: &str| format!("set -e\nFUZZ_TOOLCHAIN=\"${{FUZZ_TOOLCHAIN:-{v}}}\"\n");
        let mut f = Findings::default();
        compare_bootstrap_fuzz_pin(pin, &script("nightly-2026-09-03"), &mut f);
        assert!(f.ok(), "PRESERVE: same pin passes: {f:?}");
        let mut f = Findings::default();
        compare_bootstrap_fuzz_pin(pin, &script("nightly-2026-08-01"), &mut f);
        assert!(
            f.has("installs fuzz toolchain nightly-2026-08-01"),
            "DENY: drift: {f:?}"
        );
        let mut f = Findings::default();
        compare_bootstrap_fuzz_pin(pin, "set -e\n", &mut f);
        assert!(
            f.has("does not install the fuzz toolchain"),
            "DENY: missing: {f:?}"
        );
        // The real files in the repository agree (the shipped state, not only fixtures).
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let mut f = Findings::default();
        compare_bootstrap_fuzz_pin(
            &read(&root.join("fuzz/rust-toolchain.toml")).expect("fuzz pin"),
            &read(&root.join(BOOTSTRAP)).expect("bootstrap"),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
    }

    #[test]
    fn ct_ws_14_template_with_another_pin_rejected() {
        // the same pin, with lists in another order, passes (positive control); fuzz/ nightly is exempt
        let reordered = ROOT_PIN.replace(
            "[\"rustfmt\", \"clippy\", \"rust-src\", \"llvm-tools\"]",
            "[\"llvm-tools\", \"rust-src\", \"clippy\", \"rustfmt\"]",
        );
        assert!(pins(&reordered).ok(), "{:?}", pins(&reordered));
        assert!(pins(&ROOT_PIN.replace("1.98.1", "1.99.1")).has("pins channel 1.99.1"));
        assert!(pins(&ROOT_PIN.replace("\"minimal\"", "\"default\"")).has("profile"));
        assert!(pins(&ROOT_PIN.replace(", \"llvm-tools\"", "")).has("components"));
        assert!(
            pins(&ROOT_PIN.replace(
                "\"aarch64-unknown-linux-gnu\"]",
                "\"aarch64-unknown-linux-gnu\", \"x86_64-unknown-linux-musl\"]"
            ))
            .has("targets")
        );
        assert!(pins(&format!("{ROOT_PIN}path = \"/opt/rust\"\n")).has("key `path`"));
    }

    #[test]
    fn f54_seeded_version_mismatches() {
        let (cat, _) = fixture();
        let owner = test_pkg("nv-stx-x", json!({"seams-owned":["SEAM-01"]}), &[]);
        let mut f = Findings::default();
        check_seam_version(
            &owner,
            &[(
                "l.rs".into(),
                "pub const SEAM_VERSION: &str = \"0.2\";".into(),
            )],
            &cat,
            &mut f,
        );
        assert!(f.has("SEAM_VERSION = \"0.2\""));
        let mut f = Findings::default();
        check_seam_version(
            &owner,
            &[(
                "l.rs".into(),
                "pub const SEAM_VERSION: &str = \"0.1\";".into(),
            )],
            &cat,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let two = test_pkg(
            "nv-stx-package",
            json!({"seams-owned":["SEAM-07","SEAM-01"]}),
            &[],
        );
        let src = |v: &str| {
            vec![(
                "l.rs".to_owned(),
                format!(
                    "pub const SEAM_VERSION: &str = \"0.1\";\npub const SEAM_VERSIONS: &[(&str, &str)] = &[(\"SEAM-01\", \"0.1\"), (\"SEAM-07\", \"{v}\")];"
                ),
            )]
        };
        let mut f = Findings::default();
        check_seam_version(&two, &src("0.2"), &cat, &mut f);
        assert!(f.has("SEAM_VERSIONS"));
        let mut f = Findings::default();
        check_seam_version(&two, &src("0.1"), &cat, &mut f);
        assert!(f.ok(), "{f:?}");
        // catalogue version != document version
        let mut docs = BTreeMap::new();
        docs.insert(
            "SEAM-01".to_owned(),
            SeamDoc::parse(&DOC01.replace("| Version | 0.1", "| Version | 0.2")),
        );
        docs.insert("SEAM-07".to_owned(), SeamDoc::parse(DOC07));
        let mut f = Findings::default();
        check_catalogue(Path::new("/nonexistent"), &cat, &docs, &mut f);
        assert!(f.has("seam-catalogue.toml version 0.1 != document Version 0.2"));
    }

    /// `seam-status` counts by the router rule: closed, retired, open by M0 and open later.
    #[test]
    fn seam_status_counts() {
        let (cat, mut docs) = fixture();
        let doc = DOC01.replace(
            "| OD-WS-18 | Old |",
            "| OD-WS-19 | Later | (a) | (a) | M2 |\n| OD-WS-18 | Old |",
        );
        docs.insert("SEAM-01".into(), SeamDoc::parse(&doc));
        let rows = status_rows(&cat, &docs);
        let r = rows.iter().find(|r| r.id == "SEAM-01").unwrap();
        assert_eq!(
            (
                r.total,
                r.open,
                r.closed,
                r.retired,
                r.open_m0,
                r.open_later
            ),
            (4, 2, 1, 1, 1, 1),
            "{r:?}"
        );
        assert_eq!(r.doc_version, "0.1");
        let r7 = rows.iter().find(|r| r.id == "SEAM-07").unwrap();
        assert_eq!((r7.total, r7.catalogue_version.as_str()), (0, "0.1"));
    }

    /// CT-WS-41 (guard half): each shared per-seam block is refused; the committed registry files pass.
    #[test]
    fn ct_ws_41_registry_guard() {
        let root = crate::root();
        let readme = read(&root.join(REGISTRY_README)).unwrap();
        let ods = read(&root.join(OD_SCHEDULE)).unwrap();
        let mut f = Findings::default();
        check_registry_files(&readme, Some(&ods), &mut f);
        assert!(
            f.ok(),
            "the committed registry files carry no per-seam volatile data: {f:?}"
        );
        for (bad, why) in [
            (
                "| Seams | 26, SEAM-19 at version 0.5 |\n",
                "names a seam version",
            ),
            ("| Seams | 26; SEAM-19 at 0.5 |\n", "names a seam version"),
            (
                "| Open decisions | 622 recorded |\n",
                "\"Open decisions\" row carries a count",
            ),
            (
                "| ID | Title | Version | Status |\n",
                "Version, Status or Open decisions column",
            ),
            ("| Seam | Decisions | Open |\n", "summary table"),
        ] {
            let mut f = Findings::default();
            check_registry_files(&format!("{readme}{bad}"), Some(&ods), &mut f);
            assert!(f.has(why), "{bad:?}: {f:?}");
        }
        let mut f = Findings::default();
        check_registry_files(
            &readme,
            Some(&format!("{ods}| Total | **622** ODs |\n")),
            &mut f,
        );
        assert!(f.has("\"Total\" row carries a count"), "{f:?}");
    }

    fn git(dir: &Path, args: &[&str]) -> std::process::Output {
        std::process::Command::new("git")
            .current_dir(dir)
            .args([
                "-c",
                "user.name=ct-ws-41",
                "-c",
                "user.email=ct-ws-41@example.invalid",
                "-c",
                "commit.gpgsign=false",
                "-c",
                "core.hooksPath=/dev/null",
            ])
            .args(args)
            .output()
            .unwrap()
    }

    /// Replaces the first line starting with `prefix` by `f(line)`; panics if there is none, so a layout change can
    /// never make the merge-order test pass vacuously.
    fn edit_line(text: &str, prefix: &str, f: impl Fn(&str) -> String) -> String {
        let mut done = false;
        let out: Vec<String> = text
            .lines()
            .map(|l| {
                if !done && l.starts_with(prefix) {
                    done = true;
                    f(l)
                } else {
                    l.to_owned()
                }
            })
            .collect();
        assert!(done, "no line starts with {prefix:?}");
        out.join("\n") + "\n"
    }

    /// One seam PR as the INV-WS-47 recipe makes it: the seam document (Version row and a changelog row), its
    /// catalogue version, its README section 9 list row and its open-decision schedule row. `old_style` adds the
    /// edits the recipe forbids: the shared README header version line and a README changelog row at the end.
    fn seam_pr(dir: &Path, branch: &str, seam: &str, doc: &str, od: &str, old_style: bool) {
        assert!(
            git(dir, &["checkout", "-q", "-b", branch, "main"])
                .status
                .success()
        );
        let p = |r: &str| dir.join(r);
        let d = read(&p(doc)).unwrap();
        let d = edit_line(&d, "| Version |", |_| {
            format!("| Version | 9.9 ({branch}) |")
        });
        std::fs::write(p(doc), format!("{d}| 9.9 | test | {branch} |\n")).unwrap();
        let c = read(&p("schemas/workspace/seam-catalogue.toml")).unwrap();
        let at = c.find(&format!("id      = \"{seam}\"")).unwrap();
        let (head, tail) = c.split_at(at);
        let tail = edit_line(tail, "version", |_| "version = \"9.9\"".into());
        std::fs::write(
            p("schemas/workspace/seam-catalogue.toml"),
            format!("{head}{tail}"),
        )
        .unwrap();
        let mut r = read(&p(REGISTRY_README)).unwrap();
        r = edit_line(&r, &format!("| {od} |"), |l| {
            format!("{l} <!-- {branch} -->")
        });
        if old_style {
            r = edit_line(&r, "| Seams |", |l| format!("{l} {seam} at version 9.9;"));
            r.push_str(&format!("| 0.1 | test | {seam} moved to 9.9 |\n"));
        }
        std::fs::write(p(REGISTRY_README), r).unwrap();
        let o = read(&p(OD_SCHEDULE)).unwrap();
        let o = edit_line(&o, &format!("| {od} |"), |l| {
            format!("{l} <!-- {branch} -->")
        });
        std::fs::write(p(OD_SCHEDULE), o).unwrap();
        assert!(git(dir, &["commit", "-q", "-am", branch]).status.success());
        // harness health: the branch commit holds exactly the files the recipe edits
        let names = git(dir, &["diff", "--name-only", "main", branch]);
        let names = String::from_utf8_lossy(&names.stdout).to_string();
        assert_eq!(names.lines().count(), 4, "{branch}: {names}");
    }

    /// True when `ours` merges `theirs` without a conflict (the merge is undone afterwards).
    fn merges_cleanly(dir: &Path, ours: &str, theirs: &str) -> bool {
        assert!(
            git(dir, &["checkout", "-q", "--detach", ours])
                .status
                .success()
        );
        let ok = git(dir, &["merge", "-q", "--no-edit", theirs])
            .status
            .success();
        if !ok {
            assert!(git(dir, &["merge", "--abort"]).status.success());
        }
        ok
    }

    /// CT-WS-41 (merge half, INV-WS-47): two seam PRs on different seams merge cleanly in both orders, with the real
    /// registry README, catalogue and open-decision schedule. Pairs: SEAM-01/SEAM-02 (adjacent catalogue blocks and the
    /// pair whose section 3 rows conflicted between #105 and #84) and SEAM-07/SEAM-08. Falsification: the same PRs with
    /// the old shared edits (README header version line, a changelog row at the end) conflict.
    #[test]
    fn ct_ws_41_registry_merge_order() {
        let root = crate::root();
        let cat = Catalogue::load(&root).unwrap();
        let tmp = std::env::temp_dir().join(format!("nvstx-ct-ws-41-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        let doc = |id: &str| cat.get(id).unwrap().doc.clone();
        let pairs = [
            (("SEAM-01", "OD-WS-03"), ("SEAM-02", "OD-DM-01")),
            (("SEAM-07", "OD-S3-01"), ("SEAM-08", "OD-RPC-01")),
        ];
        let mut files = vec![
            REGISTRY_README.to_owned(),
            OD_SCHEDULE.to_owned(),
            "schemas/workspace/seam-catalogue.toml".to_owned(),
        ];
        for ((a, _), (b, _)) in pairs {
            files.push(doc(a));
            files.push(doc(b));
        }
        for f in &files {
            let to = tmp.join(f);
            std::fs::create_dir_all(to.parent().unwrap()).unwrap();
            std::fs::copy(root.join(f), &to).unwrap();
        }
        assert!(git(&tmp, &["init", "-q", "-b", "main"]).status.success());
        assert!(git(&tmp, &["add", "-A"]).status.success());
        assert!(git(&tmp, &["commit", "-q", "-m", "base"]).status.success());
        assert!(
            git(&tmp, &["rev-parse", "--verify", "-q", "main"])
                .status
                .success(),
            "harness: base commit"
        );
        for (i, ((a, oda), (b, odb))) in pairs.iter().enumerate() {
            let (na, nb) = (format!("new-a{i}"), format!("new-b{i}"));
            seam_pr(&tmp, &na, a, &doc(a), oda, false);
            seam_pr(&tmp, &nb, b, &doc(b), odb, false);
            assert!(merges_cleanly(&tmp, &na, &nb), "{a} then {b} conflicts");
            assert!(merges_cleanly(&tmp, &nb, &na), "{b} then {a} conflicts");
            let (oa, ob) = (format!("old-a{i}"), format!("old-b{i}"));
            seam_pr(&tmp, &oa, a, &doc(a), oda, true);
            seam_pr(&tmp, &ob, b, &doc(b), odb, true);
            assert!(
                !merges_cleanly(&tmp, &oa, &ob),
                "falsification: old-style {a}/{b} edits must conflict"
            );
            assert!(
                !merges_cleanly(&tmp, &ob, &oa),
                "falsification: old-style {b}/{a} edits must conflict"
            );
        }
        std::fs::remove_dir_all(&tmp).ok();
    }

    /// One fragment PR: a branch off `main` adding one changelog fragment (the SEAM-01 0.57 recipe).
    fn fragment_pr(dir: &Path, branch: &str, seam: &str, version: &str, slug: &str) {
        use crate::seam_stamp::{fragment_path, testutil::row};
        assert!(
            git(dir, &["checkout", "-q", "-b", branch, "main"])
                .status
                .success()
        );
        let p = fragment_path(seam, version, slug);
        std::fs::write(dir.join(&p), format!("{}\n", row(version, branch))).unwrap();
        assert!(git(dir, &["add", &p]).status.success());
        assert!(git(dir, &["commit", "-q", "-m", branch]).status.success());
        let names = git(dir, &["diff", "--name-only", "main", branch]);
        assert_eq!(
            String::from_utf8_lossy(&names.stdout).trim(),
            p,
            "harness: one fragment only"
        );
    }

    /// The same change the old way: the Version row, a row appended to the block and the catalogue version.
    fn old_style_pr(dir: &Path, branch: &str, text: &str) {
        use crate::seam_stamp::{END_MARKER, testutil::row};
        assert!(
            git(dir, &["checkout", "-q", "-b", branch, "main"])
                .status
                .success()
        );
        let doc = "PLANS/architecture/seams/SEAM-07-s3-api.md";
        let d = read(&dir.join(doc)).unwrap();
        let d = edit_line(&d, "| Version |", |_| {
            "| Version | 0.11 (draft for M0 freeze) |".into()
        });
        let d = d.replace(END_MARKER, &format!("{}\n{END_MARKER}", row("0.11", text)));
        std::fs::write(dir.join(doc), d).unwrap();
        let c = read(&dir.join("schemas/workspace/seam-catalogue.toml")).unwrap();
        std::fs::write(
            dir.join("schemas/workspace/seam-catalogue.toml"),
            c.replace("version = \"0.10\"", "version = \"0.11\""),
        )
        .unwrap();
        assert!(git(dir, &["commit", "-q", "-am", branch]).status.success());
    }

    /// CT-WS-70 (INV-WS-63, the merge half of CT-WS-41 restated for fragments): PRs A and B add fragments to the same
    /// seam and version (different slugs) and C to another seam; they merge with `git merge` in all six orders with no
    /// conflict, and `seam-stamp` then gives byte-identical trees. Falsification: the same change on A and B made the
    /// pre-0.57 way (Version row, a Changelog row, the catalogue) conflicts in both orders.
    #[test]
    fn ct_ws_70_same_seam_fragments_merge_in_every_order() {
        use crate::seam_stamp::testutil::{snapshot, synth};
        use crate::seam_stamp::{apply, plan};
        let s = synth("ct-ws-70-merge");
        let dir = s.0.clone();
        assert!(git(&dir, &["init", "-q", "-b", "main"]).status.success());
        assert!(git(&dir, &["add", "-A"]).status.success());
        assert!(git(&dir, &["commit", "-q", "-m", "base"]).status.success());
        fragment_pr(&dir, "frag-a", "SEAM-07", "0.11", "01-a");
        fragment_pr(&dir, "frag-b", "SEAM-07", "0.11", "02-b");
        fragment_pr(&dir, "frag-c", "SEAM-01", "0.3", "01-c");
        let mut stamped = Vec::new();
        let orders = [
            ("frag-a", "frag-b", "frag-c"),
            ("frag-a", "frag-c", "frag-b"),
            ("frag-b", "frag-a", "frag-c"),
            ("frag-b", "frag-c", "frag-a"),
            ("frag-c", "frag-a", "frag-b"),
            ("frag-c", "frag-b", "frag-a"),
        ];
        for (x, y, z) in orders {
            assert!(merges_cleanly(&dir, x, y), "{x} then {y} conflicts");
            assert!(
                git(&dir, &["merge", "-q", "--no-edit", z]).status.success(),
                "{x}+{y} then {z} conflicts"
            );
            let p = plan(&dir, &[]).unwrap();
            assert_eq!(p.pending.len(), 3, "harness: all three fragments pending");
            apply(&dir, &p).unwrap();
            assert!(plan(&dir, &[]).unwrap().changes.is_empty());
            stamped.push(snapshot(&s));
            assert!(git(&dir, &["reset", "-q", "--hard"]).status.success());
            assert!(git(&dir, &["clean", "-q", "-fd"]).status.success());
        }
        assert_eq!(stamped.len(), 6, "harness: every order ran");
        for (i, t) in stamped.iter().enumerate() {
            assert_eq!(
                t, &stamped[0],
                "order {:?} converges to the same bytes as {:?}",
                orders[i], orders[0]
            );
        }
        let doc = &stamped[0]["PLANS/architecture/seams/SEAM-07-s3-api.md"];
        assert!(
            doc.contains("| Version | 0.11 (draft for M0 freeze) |"),
            "{doc}"
        );
        old_style_pr(&dir, "old-a", "old a");
        old_style_pr(&dir, "old-b", "old b");
        assert!(
            !merges_cleanly(&dir, "old-a", "old-b"),
            "falsification: old-style edits must conflict"
        );
        assert!(
            !merges_cleanly(&dir, "old-b", "old-a"),
            "falsification: old-style edits must conflict"
        );
    }
}
