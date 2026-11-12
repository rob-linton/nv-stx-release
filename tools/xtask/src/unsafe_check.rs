//! `cargo xtask check-unsafe` (SEAM-01 §3.10, §3.21; SEAM-10 §3.15; INV-WS-03, -04, -05; CT-WS-03).

use crate::dist::{DistBuild, build_matrix};
use crate::layers::{Layers, rust_sources};
use crate::util::{Findings, read, run_capture, strip_rust_noncode};
use crate::workspace::{Pkg, Workspace};
use anyhow::{Context, Result};
use nv_stx_build::graph::{Node, parse_tree};
use nv_stx_build::pipeline::tree_args;
use regex::Regex;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::Path;
use std::process::Command;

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

/// Core-only artifacts contain no first-party unsafe (SEAM-01 §3.10): no first-party crate whose `unsafe-policy` is
/// not `forbid` in a resolved graph of a `[core-only]` package. `nodes` is the graph as `xtask dist` builds it, so an
/// optional edge counts only when the resolved features enable it (SEAM-01 0.21). dist's graph gate calls this on the
/// graph it builds, and [`check_core_only`] on every build `dist::build_matrix` accepts.
pub fn audit_core_only_unsafe(
    pkg: &str,
    nodes: &[Node],
    ws: &Workspace,
    layers: &Layers,
    f: &mut Findings,
) {
    audit_in(pkg, nodes, ws, layers, "", f);
}

/// [`audit_core_only_unsafe`], with the build it judged appended to each finding (`ctx`, empty for dist's own graph).
fn audit_in(
    pkg: &str,
    nodes: &[Node],
    ws: &Workspace,
    layers: &Layers,
    ctx: &str,
    f: &mut Findings,
) {
    if !layers.core_only.packages.iter().any(|p| p == pkg) {
        return;
    }
    for n in nodes {
        if let Some(p) = ws.pkgs.get(&n.name)
            && p.meta_str("unsafe-policy").is_some_and(|x| x != "forbid")
        {
            f.err(format!(
                "INV-WS-09: core-only {pkg} reaches {}, which has first-party unsafe{ctx}",
                n.name
            ));
        }
    }
}

/// Resolves one dist build of a package into its normal-edge graph.
pub type Resolver<'a> = dyn FnMut(&str, &DistBuild) -> Result<Vec<Node>> + 'a;

/// SEAM-01 0.21 (INV-WS-09, CT-WS-07): each `[core-only]` package is resolved per build `xtask dist` accepts for it
/// (one package per resolution, per target and deployment profile, with dist's features) and audited by
/// [`audit_core_only_unsafe`]. It fails closed: a package with no accepted build, a resolution error, or a graph that
/// lacks the package itself is a finding, never a pass.
pub fn check_core_only(
    ws: &Workspace,
    layers: &Layers,
    resolve: &mut Resolver<'_>,
    f: &mut Findings,
) {
    for pkg in &layers.core_only.packages {
        let Some(p) = ws.pkgs.get(pkg) else {
            f.err(format!(
                "INV-WS-09: core-only package {pkg} is not in the workspace"
            ));
            continue;
        };
        let matrix = build_matrix(p);
        if matrix.is_empty() {
            f.err(format!(
                "INV-WS-09: core-only {pkg} has no build dist accepts, so its graph cannot be checked"
            ));
        }
        for b in &matrix {
            let build = format!(
                "{} {} {}",
                b.class,
                b.target,
                b.deployment_profile.as_deref().unwrap_or("default")
            );
            let what = format!("{pkg} ({build})");
            match resolve(pkg, b) {
                Err(e) => f.err(format!(
                    "INV-WS-09: could not resolve core-only {what}: {e:#}"
                )),
                Ok(nodes) if !nodes.iter().any(|n| n.name == *pkg) => f.err(format!(
                    "INV-WS-09: the resolved graph of core-only {what} lacks the package itself"
                )),
                Ok(nodes) => audit_in(pkg, &nodes, ws, layers, &format!(" ({build})"), f),
            }
        }
    }
}

/// The real resolver: `cargo tree` with dist's own arguments (`nv_stx_build::pipeline::tree_args`) and normal edges,
/// the graph `xtask dist` audits for a binary.
pub fn cargo_tree_resolver(root: &Path) -> impl FnMut(&str, &DistBuild) -> Result<Vec<Node>> + '_ {
    move |pkg, b| {
        let mut c = Command::new("cargo");
        c.current_dir(root).args(tree_args(
            pkg,
            &b.target,
            "normal",
            b.no_default_features,
            &b.features,
        ));
        Ok(parse_tree(&run_capture(&mut c)?))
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
    check_core_only(&ws, &layers, &mut cargo_tree_resolver(root), &mut f);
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

    fn node(name: &str, feats: &[&str]) -> Node {
        Node {
            name: name.into(),
            version: "0.1.0".into(),
            features: feats.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn real() -> (Workspace, Layers) {
        let root = crate::root();
        (
            Workspace::load(&root).expect("workspace loads (harness)"),
            Layers::load(&root).expect("layers.toml loads (harness)"),
        )
    }

    /// CT-WS-07 (SEAM-01 0.21, INV-WS-09) on synthetic graphs over the real workspace metadata. DENY: an agent graph in
    /// which `nv-stx-kernel` resolves `buffers` and so links `nv-stx-transport` (`restricted`) is refused, on every
    /// build in the matrix. PRESERVE: the same graph without the edge passes. Fail-closed: a resolution error and a
    /// graph without the package are findings, never a pass.
    #[test]
    fn ct_ws_07_core_only_unsafe_on_the_resolved_graph() {
        let (ws, layers) = real();
        let with_transport = |pkg: &str, _: &DistBuild| -> Result<Vec<Node>> {
            Ok(vec![
                node(pkg, &[]),
                node("nv-stx-kernel", &["buffers"]),
                node("nv-stx-kernel-buffers", &[]),
                node("nv-stx-transport", &[]),
            ])
        };
        let mut f = Findings::default();
        check_core_only(&ws, &layers, &mut { with_transport }, &mut f);
        assert!(
            f.has("INV-WS-09: core-only nv-stx-agent reaches nv-stx-transport, which has first-party unsafe"),
            "{f:?}"
        );
        assert!(
            f.has("core-only nv-stxctl reaches nv-stx-transport"),
            "{f:?}"
        );

        let mut calls = Vec::new();
        let mut clean = |pkg: &str, b: &DistBuild| -> Result<Vec<Node>> {
            calls.push((pkg.to_owned(), b.target.clone()));
            Ok(vec![node(pkg, &[]), node("nv-stx-kernel", &["keys"])])
        };
        let mut f = Findings::default();
        check_core_only(&ws, &layers, &mut clean, &mut f);
        assert!(!f.has("INV-WS-09"), "{f:?}");
        // non-vacuous: every core-only package was resolved, on both server triples
        for pkg in &layers.core_only.packages {
            for t in ["aarch64-unknown-linux-gnu", "x86_64-unknown-linux-gnu"] {
                assert!(
                    calls.contains(&(pkg.clone(), t.to_owned())),
                    "{pkg} {t} not resolved: {calls:?}"
                );
            }
        }

        let mut failing =
            |_: &str, _: &DistBuild| -> Result<Vec<Node>> { anyhow::bail!("cargo tree failed") };
        let mut f = Findings::default();
        check_core_only(&ws, &layers, &mut failing, &mut f);
        assert!(f.has("could not resolve core-only nv-stx-agent"), "{f:?}");

        let mut empty = |_: &str, _: &DistBuild| -> Result<Vec<Node>> { Ok(vec![]) };
        let mut f = Findings::default();
        check_core_only(&ws, &layers, &mut empty, &mut f);
        assert!(f.has("lacks the package itself"), "{f:?}");

        // dist's build-time gate uses the same predicate, and only for core-only packages
        let g = [node("nv-stx-lb", &[]), node("nv-stx-transport", &[])];
        let mut f = Findings::default();
        audit_core_only_unsafe("nv-stx-lb", &g, &ws, &layers, &mut f);
        assert!(!f.has("INV-WS-09"), "{f:?}");
    }

    /// CT-WS-07 with real Cargo resolution (SEAM-01 0.21): an optional edge counts only when the resolved features
    /// enable it. CP-012's `nv-stx-nvidia` edge is optional behind `doca`: the static closure counts it, its default
    /// graph lacks it, and its `doca` graph holds it and is refused when audited as core-only. PRESERVE: today's
    /// core-only packages pass on every build dist accepts, and each graph holds the package and `nv-stx-kernel`
    /// (non-vacuous). A `cargo tree` failure here is a harness refusal (NO DATA), not a result.
    #[test]
    fn ct_ws_07_core_only_resolution_counts_optional_edges_only_when_enabled() {
        let (ws, layers) = real();
        let root = crate::root();
        let mut resolve = cargo_tree_resolver(&root);
        let cp012 = "nv-stx-cp-012-ec";
        assert!(ws.fp_closure(cp012).contains("nv-stx-nvidia"));
        let build = |features: &[&str]| DistBuild {
            class: "card".into(),
            target: "aarch64-unknown-linux-gnu".into(),
            deployment_profile: None,
            no_default_features: false,
            features: features.iter().map(|s| (*s).to_owned()).collect(),
        };
        let off = resolve(cp012, &build(&[])).expect("cargo tree runs (harness)");
        assert!(off.iter().any(|n| n.name == cp012), "harness: empty graph");
        assert!(!off.iter().any(|n| n.name == "nv-stx-nvidia"), "{off:?}");
        let on = resolve(cp012, &build(&["doca"])).expect("cargo tree runs (harness)");
        assert!(on.iter().any(|n| n.name == "nv-stx-nvidia"), "{on:?}");
        let mut as_core = layers.clone();
        as_core.core_only.packages.push(cp012.to_owned());
        let mut f = Findings::default();
        audit_core_only_unsafe(cp012, &on, &ws, &as_core, &mut f);
        assert!(
            f.has("reaches nv-stx-nvidia, which has first-party unsafe"),
            "{f:?}"
        );
        // S4.12 slice 2: CP-012 itself now carries an allowlisted unsafe module (its `cabi-export` export of
        // nv-stx.ec.v1), which the audit counts by the crate's policy. Its off graph flags that, and only that
        let mut f = Findings::default();
        audit_core_only_unsafe(cp012, &off, &ws, &as_core, &mut f);
        assert!(
            f.has("reaches nv-stx-cp-012-ec, which has first-party unsafe"),
            "{f:?}"
        );
        assert!(!f.has("reaches nv-stx-nvidia"), "{f:?}");
        // the optional edge alone, with CP-012's own policy as it was (forbid): its off graph is clean
        let mut forbid_ws = ws.clone();
        if let Some(p) = forbid_ws.pkgs.get_mut(cp012) {
            p.meta = Some(serde_json::json!({"unsafe-policy": "forbid", "unsafe-modules": []}));
        }
        let mut f = Findings::default();
        audit_core_only_unsafe(cp012, &off, &forbid_ws, &as_core, &mut f);
        assert!(!f.has("INV-WS-09"), "{f:?}");
        let mut f = Findings::default();
        audit_core_only_unsafe(cp012, &on, &forbid_ws, &as_core, &mut f);
        assert!(
            f.has("reaches nv-stx-nvidia, which has first-party unsafe"),
            "{f:?}"
        );

        // PRESERVE on the real tree, through the real resolver
        let mut seen = Vec::new();
        let mut recording = |pkg: &str, b: &DistBuild| -> Result<Vec<Node>> {
            let g = resolve(pkg, b)?;
            if pkg == "nv-stx-agent" {
                assert!(
                    g.iter().any(|n| n.name == "nv-stx-kernel"),
                    "harness: {pkg} {b:?}"
                );
            }
            seen.push(pkg.to_owned());
            Ok(g)
        };
        let mut f = Findings::default();
        check_core_only(&ws, &layers, &mut recording, &mut f);
        assert!(!f.has("INV-WS-09"), "{f:?}");
        assert!(seen.iter().any(|p| p == "nv-stx-agent") && seen.iter().any(|p| p == "nv-stxctl"));
    }

    #[test]
    fn module_paths() {
        assert_eq!(module_path("lib.rs"), "");
        assert_eq!(module_path("buffer/raw.rs"), "buffer::raw");
        assert_eq!(module_path("buffer/mod.rs"), "buffer");
        assert_eq!(module_path("bin/nv-stx-helper.rs"), "");
    }
}
