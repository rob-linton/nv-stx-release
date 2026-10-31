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

/// Minimum age of an adopted third-party release (INV-WS-38).
pub const MIN_AGE_DAYS: i64 = 14;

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

/// Days since 1970-01-01 for a `YYYY-MM-DD` date (civil-from-days inverse; proleptic Gregorian).
pub fn days(date: &str) -> Option<i64> {
    let mut it = date.get(..10)?.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: i64 = it.next()?.parse().ok()?;
    let d: i64 = it.next()?.parse().ok()?;
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

/// Third-party lock entries in `new` that are not in `base` (newly adopted versions).
pub fn new_entries(new: &[LockEntry], base: &[LockEntry]) -> Vec<LockEntry> {
    let b: BTreeSet<(&str, &str)> = base
        .iter()
        .map(|e| (e.name.as_str(), e.version.as_str()))
        .collect();
    new.iter()
        .filter(|e| e.is_registry() && !b.contains(&(e.name.as_str(), e.version.as_str())))
        .cloned()
        .collect()
}

/// CT-WS-28: every newly adopted entry must have been published at least 14 days before `today`.
pub fn check_ages(
    entries: &[LockEntry],
    dates: &BTreeMap<String, String>,
    today: &str,
    f: &mut Findings,
) {
    let Some(t) = days(today) else {
        f.err(format!("INV-WS-38: bad --today {today}"));
        return;
    };
    for e in entries {
        let key = format!("{} {}", e.name, e.version);
        match dates.get(&key).and_then(|d| Some((d, days(d)?))) {
            None => f.err(format!(
                "INV-WS-38: no publish date for {key} (crates.io unreachable and not cached)"
            )),
            Some((d, p)) if t - p < MIN_AGE_DAYS => {
                f.err(format!(
                    "INV-WS-38: {key} was published {d}, {} days before {today} (< {MIN_AGE_DAYS})",
                    t - p
                ));
            }
            Some(_) => {}
        }
    }
}

/// Fetches crates.io publish dates for `entries`, using and refreshing the cache file.
pub fn fetch_dates(entries: &[LockEntry], cache: &Path) -> Result<BTreeMap<String, String>> {
    let mut dates: BTreeMap<String, String> = std::fs::read_to_string(cache)
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default();
    for e in entries {
        let key = format!("{} {}", e.name, e.version);
        if dates.contains_key(&key) {
            continue;
        }
        let url = format!("https://crates.io/api/v1/crates/{}/{}", e.name, e.version);
        let body = run_capture(
            Command::new("curl")
                .args(["-fsS", "--max-time", "20", "-A", "nv-stx-xtask-check-deps"])
                .arg(&url),
        );
        if let Ok(b) = body
            && let Ok(v) = serde_json::from_str::<serde_json::Value>(&b)
            && let Some(c) = v["version"]["created_at"].as_str()
        {
            dates.insert(key, c.chars().take(10).collect());
        }
        std::thread::sleep(std::time::Duration::from_millis(1100)); // crates.io crawler policy: 1 request/s
    }
    if let Some(p) = cache.parent() {
        std::fs::create_dir_all(p).ok();
    }
    std::fs::write(cache, serde_json::to_string_pretty(&dates)?).ok();
    Ok(dates)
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
        let feat = Regex::new(&format!(r#""[A-Za-z0-9_-]+\??/{b}""#)).ok();
        let feat_list = Regex::new(&format!(r#"features\s*=\s*\[[^\]]*"{b}""#)).ok();
        for (path, text) in manifests {
            let Ok(v) = toml::from_str::<toml::Value>(text) else {
                continue;
            };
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
            let names_it = tables.iter().any(|t| {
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
                f.err(format!("INV-WS-11: {path} enables a `{b}` feature; aws-lc-rs is the only crypto API (MVP §10 L720)"));
            }
        }
        let uses = Regex::new(&format!(r"\b{b}\s*::")).ok();
        for (path, text) in sources {
            if uses
                .as_ref()
                .is_some_and(|r| r.is_match(&strip_rust_noncode(text)))
            {
                f.err(format!("INV-WS-11: {path} calls the `{b}` API; aws-lc-rs is the only crypto API (MVP §10 L720)"));
            }
        }
    }
}

/// CT-WS-14: a lockfile that changed against the base ref without any manifest change of its workspace is rejected
/// (a lock-only `cargo update`, including a `--precise` quarantine downgrade, must be pinned in the manifest that
/// adopts the version). `changed` is the merge-base-scoped change list. The `plugins/` lockfile also accepts root and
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

/// CT-WS-26: no first-party C/C++ source outside `native/`.
pub fn check_native_sources(root: &Path, files: &[String], f: &mut Findings) {
    let _ = root;
    for r in files {
        let ext = r.rsplit('.').next().unwrap_or_default();
        if ["c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx"].contains(&ext)
            && !r.starts_with("native/")
        {
            f.err(format!("INV-WS-02: C/C++ source {r} outside native/"));
        }
    }
}

fn today_utc() -> Result<String> {
    // the build tool reads the wall clock for a quarantine date only; trusted time (SEAM-06) is a runtime concern
    #[allow(clippy::disallowed_methods)]
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs();
    let d = i64::try_from(secs / 86_400)?;
    // civil_from_days
    let z = d + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    Ok(format!("{y:04}-{m:02}-{day:02}"))
}

/// Options of `check-deps`.
#[derive(Debug, Default)]
pub struct Opts {
    /// Git ref the lockfile is compared against (default `origin/main`).
    pub base: Option<String>,
    /// `YYYY-MM-DD` override for the quarantine date.
    pub today: Option<String>,
    /// JSON map `"name version" → "YYYY-MM-DD"` instead of crates.io.
    pub dates: Option<String>,
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, opts: &Opts) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let policy = Policy::load(root)?;
    let mut f = Findings::default();
    let base = opts.base.clone().unwrap_or_else(|| "origin/main".into());
    // the quarantine and CT-WS-14 lockfile rules compare against the base; an unresolvable base fails the gate
    // instead of silently comparing against nothing
    if run_capture(Command::new("git").current_dir(root).args([
        "rev-parse",
        "--verify",
        "--quiet",
        &format!("{base}^{{commit}}"),
    ]))
    .is_err()
    {
        f.err(format!(
            "INV-WS-38: base ref `{base}` does not resolve (fetch it, or pass --base REF)"
        ));
        return Ok(f.report("check-deps"));
    }
    let mut new = Vec::new();
    let mut lock_names = BTreeSet::new();
    // Known INV-WS-38 gap (noted for SEAM-01 0.4, not closed here): the quarantine and class checks read the shipped
    // lockfiles only. fuzz/Cargo.lock (the dev-only cargo-fuzz graph) is not checked here, so a PR that adopts a fuzz
    // dependency verifies its crates.io publish dates by hand and records them (fuzz/Cargo.toml header).
    for lock in SHIPPED_LOCKS {
        let path = root.join(lock);
        if !path.exists() {
            continue;
        }
        let cur = parse_lock(&read(&path)?)?;
        lock_names.extend(
            cur.iter()
                .filter(|e| e.is_registry())
                .map(|e| e.name.clone()),
        );
        let old = run_capture(
            Command::new("git")
                .current_dir(root)
                .args(["show", &format!("{base}:{lock}")]),
        )
        .ok()
        .map(|t| parse_lock(&t))
        .transpose()?
        .unwrap_or_default();
        new.extend(new_entries(&cur, &old));
    }
    let dates = match &opts.dates {
        Some(p) => serde_json::from_str(&read(Path::new(p))?)?,
        None => fetch_dates(&new, &root.join("target/xtask/crate-dates.json"))?,
    };
    let today = match &opts.today {
        Some(t) => t.clone(),
        None => today_utc()?,
    };
    println!(
        "check-deps: {} newly adopted third-party version(s) vs {base}; quarantine date {today}",
        new.len()
    );
    check_ages(&new, &dates, &today, &mut f);
    check_classes(&ws, &layers, &policy, &lock_names, &mut f);
    let mut manifests = Vec::new();
    let mut sources = Vec::new();
    for p in ws.pkgs.values() {
        manifests.push((
            rel(root, &p.dir.join("Cargo.toml")),
            read(&p.dir.join("Cargo.toml"))?,
        ));
        sources.extend(rust_sources(&p.dir));
    }
    for m in ["Cargo.toml", "plugins/Cargo.toml", "fuzz/Cargo.toml"] {
        if root.join(m).exists() {
            manifests.push((m.to_owned(), read(&root.join(m))?));
        }
    }
    check_banned_direct(&manifests, &sources, policy.banned_direct(), &mut f);
    let files: Vec<String> = walk(root).iter().map(|p| rel(root, p)).collect();
    check_native_sources(root, &files, &mut f);
    let mut shipped = Vec::new();
    for lock in SHIPPED_LOCKS {
        if root.join(lock).exists() {
            shipped.push((lock.to_owned(), read(&root.join(lock))?));
        }
    }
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

    fn e(n: &str, v: &str) -> LockEntry {
        LockEntry {
            name: n.into(),
            version: v.into(),
            source: Some("registry+https://github.com/rust-lang/crates.io-index".into()),
            checksum: None,
        }
    }

    #[test]
    fn ct_ws_28_quarantine_14_days() {
        let dates: BTreeMap<String, String> = [
            ("young 1.0.0".to_owned(), "2026-10-29".to_owned()),
            ("old 1.0.0".to_owned(), "2026-10-12".to_owned()),
        ]
        .into_iter()
        .collect();
        let mut f = Findings::default();
        check_ages(&[e("young", "1.0.0")], &dates, "2026-11-01", &mut f);
        assert!(f.has("3 days before"), "{f:?}");
        let mut f = Findings::default();
        check_ages(&[e("old", "1.0.0")], &dates, "2026-11-01", &mut f);
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check_ages(&[e("unknown", "1.0.0")], &dates, "2026-11-01", &mut f);
        assert!(!f.ok(), "a missing date fails closed");
    }

    #[test]
    fn new_entries_are_the_lock_delta() {
        let n = new_entries(&[e("a", "1.0.0"), e("b", "2.0.0")], &[e("a", "1.0.0")]);
        assert_eq!(n, vec![e("b", "2.0.0")]);
    }

    #[test]
    fn days_is_correct() {
        assert_eq!(days("1970-01-01"), Some(0));
        assert_eq!(
            days("2026-11-01")
                .zip(days("2026-10-18"))
                .map(|(a, b)| a - b),
            Some(14)
        );
        assert_eq!(
            days("2024-03-01")
                .zip(days("2024-02-28"))
                .map(|(a, b)| a - b),
            Some(2)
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
