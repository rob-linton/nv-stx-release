//! `cargo xtask check-unsafe` (SEAM-01 §3.10, §3.21; SEAM-10 §3.15; INV-WS-03, -04, -05; CT-WS-03).

use crate::layers::{Layers, rust_sources};
use crate::util::{Findings, read, strip_rust_noncode};
use crate::workspace::{Pkg, Workspace};
use anyhow::{Context, Result};
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;

/// One `unsafe-allowlist.toml` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllowEntry {
    /// Package name.
    pub name: String,
    /// `restricted` or `native`.
    pub policy: String,
    /// Allowlisted module paths (`*` = every module).
    pub modules: Vec<String>,
    /// Seam that reviews the module.
    #[serde(rename = "owner-seam")]
    pub owner_seam: String,
    /// Evidence that qualifies it.
    pub qualification: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct AllowFile {
    #[serde(rename = "crate")]
    krate: Vec<AllowEntry>,
}

/// Loads `schemas/workspace/unsafe-allowlist.toml`.
pub fn load_allowlist(root: &Path) -> Result<BTreeMap<String, AllowEntry>> {
    let text = read(&root.join("schemas/workspace/unsafe-allowlist.toml"))?;
    parse_allowlist(&text)
}

/// Parses allowlist text.
pub fn parse_allowlist(text: &str) -> Result<BTreeMap<String, AllowEntry>> {
    let f: AllowFile = toml::from_str(text).context("parsing unsafe-allowlist.toml")?;
    Ok(f.krate.into_iter().map(|e| (e.name.clone(), e)).collect())
}

/// Module path of a source file relative to the crate's `src/` (`lib.rs` → "", `a/b.rs` → "a::b").
pub fn module_path(rel_to_src: &str) -> String {
    let p = rel_to_src.trim_end_matches(".rs");
    let p = p.strip_suffix("/mod").unwrap_or(p);
    if p == "lib" || p == "main" || p.starts_with("bin/") {
        return String::new();
    }
    p.replace('/', "::")
}

fn in_allowed(module: &str, allowed: &[String]) -> bool {
    allowed
        .iter()
        .any(|a| a == "*" || module == a || module.starts_with(&format!("{a}::")))
}

/// The SEAM-10 §3.15 four-clause `// SAFETY:` check for one source text; returns violations.
pub fn safety_violations(src: &str) -> Vec<String> {
    let code = strip_rust_noncode(src);
    let raw: Vec<&str> = src.lines().collect();
    let mut v = Vec::new();
    let Ok(re) = Regex::new(r"\bunsafe\b\s*(\{|impl\b|fn\b|extern\b|trait\b)") else {
        return v;
    };
    for (i, line) in code.lines().enumerate() {
        for c in re.captures_iter(line) {
            let what = &c[1];
            if what == "fn" || what == "trait" {
                let lo = i.saturating_sub(15);
                if !raw[lo..i].iter().any(|l| l.contains("# Safety")) {
                    v.push(format!("line {}: unsafe {what} without a `/// # Safety` section (clippy missing_safety_doc)", i + 1));
                }
                continue;
            }
            if what == "extern" {
                continue; // extern blocks declare foreign items; each call site is an unsafe block checked here
            }
            // collect the comment block immediately above (and allow the comment to end on the same line)
            let mut j = i;
            let mut block = Vec::new();
            while j > 0 && raw[j - 1].trim_start().starts_with("//") {
                j -= 1;
                block.push(raw[j].trim_start());
            }
            block.reverse();
            let text = block.join("\n");
            if !text.contains("SAFETY:") {
                v.push(format!(
                    "line {}: unsafe {what} without a `// SAFETY:` comment (INV-WS-04)",
                    i + 1
                ));
                continue;
            }
            for clause in ["ownership:", "bounds:", "aliasing:", "lifetime:"] {
                if !text.contains(clause) {
                    v.push(format!(
                        "line {}: `// SAFETY:` lacks the `{clause}` clause (SEAM-10 §3.15)",
                        i + 1
                    ));
                }
            }
        }
    }
    v
}

/// Checks one package against its metadata and the allowlist. `sources` are (path relative to `src/`, text).
pub fn check_pkg(
    p: &Pkg,
    sources: &[(String, String)],
    allow: &BTreeMap<String, AllowEntry>,
    f: &mut Findings,
) {
    let n = &p.name;
    let policy = p.meta_str("unsafe-policy").unwrap_or("forbid").to_owned();
    let mods = p.meta_list("unsafe-modules");
    match (allow.get(n), policy.as_str()) {
        (None, "forbid") => {}
        (None, other) => f.err(format!(
            "INV-WS-05: {n}: unsafe-policy {other} but no unsafe-allowlist.toml entry"
        )),
        (Some(_), "forbid") => f.err(format!(
            "INV-WS-05: {n}: allowlisted but metadata says forbid"
        )),
        (Some(e), other) => {
            if e.policy != other || e.modules != mods {
                f.err(format!(
                    "INV-WS-05: {n}: metadata ({other}, {mods:?}) disagrees with the allowlist ({}, {:?})",
                    e.policy, e.modules
                ));
            }
        }
    }
    let allowed: Vec<String> = allow.get(n).map(|e| e.modules.clone()).unwrap_or_default();
    let whole = allowed.iter().any(|m| m == "*");
    let roots: Vec<&String> = sources
        .iter()
        .filter(|(r, _)| {
            r == "lib.rs"
                || r == "main.rs"
                || (r.starts_with("bin/") && r.matches('/').count() == 1)
        })
        .map(|(r, _)| r)
        .collect();
    if roots.is_empty() {
        f.err(format!("INV-WS-05: {n}: no crate root found under src/"));
    }
    let attr = Regex::new(r"^\s*#!\[(forbid|deny|allow)\(unsafe_code\)\]").ok();
    let mod_decl = Regex::new(r"^\s*(pub(\([^)]*\))?\s+)?mod\s+([a-z_][a-z0-9_]*)\s*;").ok();
    let unsafe_kw = Regex::new(r"\bunsafe\b").ok();
    for (r, text) in sources {
        let is_root = roots.contains(&r);
        let inner: Vec<String> = text
            .lines()
            .filter_map(|l| attr.as_ref()?.captures(l).map(|c| c[1].to_owned()))
            .collect();
        if is_root {
            let want = if allow.contains_key(n) {
                if whole { "allow" } else { "deny" }
            } else {
                "forbid"
            };
            if !inner.iter().any(|x| x == want) {
                f.err(format!(
                    "INV-WS-05: {n}: src/{r} must carry #![{want}(unsafe_code)]"
                ));
            }
        }
        if inner.iter().any(|x| x == "allow") && !whole {
            f.err(format!(
                "INV-WS-05: {n}: src/{r} allows unsafe_code crate- or module-wide"
            ));
        }
        // #[allow(unsafe_code)] only directly on an allowlisted `mod` declaration
        let lines: Vec<&str> = text.lines().collect();
        let here = module_path(r);
        for (i, l) in lines.iter().enumerate() {
            if l.trim() == "#[allow(unsafe_code)]" {
                let next = lines[i + 1..]
                    .iter()
                    .find(|x| !x.trim().is_empty() && !x.trim_start().starts_with("//"));
                let m = next.and_then(|x| mod_decl.as_ref()?.captures(x).map(|c| c[3].to_owned()));
                let full = match (&m, here.is_empty()) {
                    (Some(m), true) => m.clone(),
                    (Some(m), false) => format!("{here}::{m}"),
                    (None, _) => String::new(),
                };
                if full.is_empty() || !in_allowed(&full, &allowed) {
                    f.err(format!("INV-WS-05: {n}: src/{r}:{}: #[allow(unsafe_code)] on a non-allowlisted item", i + 1));
                }
            }
        }
        let code = strip_rust_noncode(text);
        if unsafe_kw.as_ref().is_some_and(|re| re.is_match(&code)) {
            if !in_allowed(&here, &allowed) || here.is_empty() && !whole {
                f.err(format!(
                    "INV-WS-05: {n}: `unsafe` in src/{r}, which is not an allowlisted module"
                ));
            }
            for e in safety_violations(text) {
                f.err(format!("INV-WS-04: {n}: src/{r}: {e}"));
            }
        }
    }
}

/// Core-only artifacts contain no first-party unsafe (SEAM-01 §3.10): no non-forbid crate in their closure.
pub fn check_core_only(ws: &Workspace, layers: &Layers, f: &mut Findings) {
    for pkg in &layers.core_only.packages {
        for c in ws.fp_closure(pkg) {
            if let Some(p) = ws.pkgs.get(&c)
                && p.meta_str("unsafe-policy").is_some_and(|x| x != "forbid")
            {
                f.err(format!(
                    "INV-WS-09: core-only {pkg} reaches {c}, which has first-party unsafe"
                ));
            }
        }
    }
}

/// Entry point.
pub fn run(root: &Path) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let allow = load_allowlist(root)?;
    let mut f = Findings::default();
    for (name, e) in &allow {
        if !ws.pkgs.contains_key(name) && !layers.conditional.contains_key(name) {
            f.err(format!(
                "INV-WS-05: allowlist entry {name} names no package"
            ));
        }
        if e.policy != "restricted" && e.policy != "native" {
            f.err(format!(
                "INV-WS-05: allowlist entry {name}: policy {}",
                e.policy
            ));
        }
    }
    for p in ws.pkgs.values() {
        let src = p.dir.join("src");
        let sources: Vec<(String, String)> = rust_sources(&src)
            .into_iter()
            .map(|(path, t)| {
                (
                    path.strip_prefix(&format!("{}/", src.display()))
                        .unwrap_or(&path)
                        .to_owned(),
                    t,
                )
            })
            .collect();
        check_pkg(p, &sources, &allow, &mut f);
    }
    check_core_only(&ws, &layers, &mut f);
    Ok(f.report("check-unsafe"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::test_pkg;
    use serde_json::json;

    fn allow() -> BTreeMap<String, AllowEntry> {
        parse_allowlist(include_str!(
            "../../../schemas/workspace/unsafe-allowlist.toml"
        ))
        .unwrap()
    }
    fn forbid_pkg() -> Pkg {
        test_pkg(
            "nv-stx-format",
            json!({"unsafe-policy":"forbid","unsafe-modules":[]}),
            &[],
        )
    }
    fn transport() -> Pkg {
        test_pkg(
            "nv-stx-transport",
            json!({"unsafe-policy":"restricted","unsafe-modules":["buffer::raw"]}),
            &[],
        )
    }
    const GOOD_BLOCK: &str = "// SAFETY:\n//   ownership: x\n//   bounds: y\n//   aliasing: z\n//   lifetime: w\nlet v = unsafe { f() };\n";

    #[test]
    fn ct_ws_03_unsafe_in_forbid_crate_rejected() {
        let mut f = Findings::default();
        let src = vec![(
            "lib.rs".to_owned(),
            format!("#![forbid(unsafe_code)]\nfn a() {{ {GOOD_BLOCK} }}"),
        )];
        check_pkg(&forbid_pkg(), &src, &allow(), &mut f);
        assert!(f.has("not an allowlisted module"), "{f:?}");
        let mut f = Findings::default();
        check_pkg(
            &forbid_pkg(),
            &[("lib.rs".into(), "#![forbid(unsafe_code)]\n".into())],
            &allow(),
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        check_pkg(
            &forbid_pkg(),
            &[("lib.rs".into(), "// no attribute\n".into())],
            &allow(),
            &mut f,
        );
        assert!(f.has("must carry #![forbid(unsafe_code)]"));
    }

    #[test]
    fn ct_ws_03_allowlisted_module_with_safety_passes() {
        let ok = vec![
            (
                "lib.rs".to_owned(),
                "#![deny(unsafe_code)]\npub mod buffer;\n".to_owned(),
            ),
            (
                "buffer.rs".to_owned(),
                "#[allow(unsafe_code)]\npub mod raw;\n".to_owned(),
            ),
            (
                "buffer/raw.rs".to_owned(),
                format!("fn a() {{\n{GOOD_BLOCK}}}\n"),
            ),
        ];
        let mut f = Findings::default();
        check_pkg(&transport(), &ok, &allow(), &mut f);
        assert!(f.ok(), "{f:?}");
        // the same block in the parent module is rejected
        let mut bad = ok.clone();
        bad[1].1.push_str(&format!("fn b() {{\n{GOOD_BLOCK}}}\n"));
        let mut f = Findings::default();
        check_pkg(&transport(), &bad, &allow(), &mut f);
        assert!(f.has("not an allowlisted module"));
        // allow on another module is rejected
        let mut bad = ok.clone();
        bad[1].1 = "#[allow(unsafe_code)]\npub mod cooked;\n".into();
        let mut f = Findings::default();
        check_pkg(&transport(), &bad, &allow(), &mut f);
        assert!(f.has("non-allowlisted item"));
    }

    #[test]
    fn f85_four_clause_safety_comment() {
        assert!(safety_violations(GOOD_BLOCK).is_empty());
        let missing = GOOD_BLOCK.replace("//   aliasing: z\n", "");
        assert!(
            safety_violations(&missing)
                .iter()
                .any(|e| e.contains("aliasing:"))
        );
        assert!(!safety_violations("let v = unsafe { f() };").is_empty());
        assert!(!safety_violations("pub unsafe fn g() {}").is_empty());
        assert!(safety_violations("/// # Safety\n/// caller ...\npub unsafe fn g() {}").is_empty());
    }

    #[test]
    fn allowlist_and_metadata_must_agree() {
        let mut f = Findings::default();
        let p = test_pkg(
            "nv-stx-transport",
            json!({"unsafe-policy":"restricted","unsafe-modules":["buffer::cooked"]}),
            &[],
        );
        check_pkg(
            &p,
            &[("lib.rs".into(), "#![deny(unsafe_code)]\n".into())],
            &allow(),
            &mut f,
        );
        assert!(f.has("disagrees with the allowlist"));
    }

    #[test]
    fn module_paths() {
        assert_eq!(module_path("lib.rs"), "");
        assert_eq!(module_path("buffer/raw.rs"), "buffer::raw");
        assert_eq!(module_path("buffer/mod.rs"), "buffer");
        assert_eq!(module_path("bin/nv-stx-helper.rs"), "");
    }
}
