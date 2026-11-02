//! `cargo xtask check-layers` (SEAM-01 §3.3, §3.5, §3.6, §3.21; INV-WS-07, -08, -09, -17, -18, -19, -33, -40, -41).

use crate::util::{Findings, read, strip_rust_noncode, walk};
use crate::workspace::{DepKind, Pkg, Workspace};
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// One `[[forbidden]]` rule.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Forbidden {
    /// Rule ID reported on violation.
    pub rule: String,
    /// Source packages; `@Ln` names every package of a layer.
    pub from: Vec<String>,
    /// Forbidden targets; a trailing `*` matches a prefix.
    pub to: Vec<String>,
    /// Check the first-party closure (and the direct third-party deps of every crate in it).
    #[serde(default)]
    pub transitive: bool,
    /// Packages exempt from this rule.
    #[serde(default)]
    pub except: Vec<String>,
}

/// One `[kms-providers]` entry.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KmsProvider {
    /// `nv_stx_kms_core` modules the provider may name.
    pub modules: Vec<String>,
    /// Why the edge exists.
    pub reason: String,
}

/// `[core-only]`.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CoreOnly {
    /// Core-only packages.
    pub packages: Vec<String>,
    /// Core-only binaries.
    pub bins: Vec<String>,
}

/// `schemas/workspace/layers.toml`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Layers {
    /// Layer → packages.
    pub layers: BTreeMap<String, Vec<String>>,
    /// Conditional catalogue crates.
    #[serde(default)]
    pub conditional: BTreeMap<String, toml::Value>,
    /// Same-layer allowlist.
    #[serde(rename = "same-layer", default)]
    pub same_layer: BTreeMap<String, Vec<[String; 2]>>,
    /// Providers that may depend on `nv-stx-nvidia`.
    #[serde(rename = "native-providers", default)]
    pub native_providers: BTreeMap<String, String>,
    /// Providers that may depend on `nv-stx-fabric` (SEAM-01 §3.3, CT-WS-54; SEAM-10 §3.24).
    #[serde(rename = "fabric-providers", default)]
    pub fabric_providers: BTreeMap<String, String>,
    /// Providers that may depend on `nv-stx-kms-core`.
    #[serde(rename = "kms-providers", default)]
    pub kms_providers: BTreeMap<String, KmsProvider>,
    /// `[mint]` incl. `kinds` and `kind-codes` subtables.
    #[serde(default)]
    pub mint: toml::Table,
    /// Per-artifact first-party edge allowlist.
    #[serde(default)]
    pub artifacts: BTreeMap<String, Vec<String>>,
    /// Kernel features each artifact package may enable.
    #[serde(rename = "kernel-features", default)]
    pub kernel_features: BTreeMap<String, Vec<String>>,
    /// Core-only artifacts.
    #[serde(rename = "core-only", default)]
    pub core_only: CoreOnly,
    /// Forbidden edges.
    #[serde(default)]
    pub forbidden: Vec<Forbidden>,
}

impl Layers {
    /// Parses layers.toml text.
    pub fn parse(text: &str) -> Result<Layers> {
        toml::from_str(text).context("parsing layers.toml")
    }
    /// Loads `schemas/workspace/layers.toml`.
    pub fn load(root: &Path) -> Result<Layers> {
        Layers::parse(&read(&root.join("schemas/workspace/layers.toml"))?)
    }
    /// Layer of a package.
    pub fn layer_of(&self, name: &str) -> Option<&str> {
        self.layers
            .iter()
            .find(|(_, v)| v.iter().any(|x| x == name))
            .map(|(k, _)| k.as_str())
    }
    fn members(&self, sel: &str) -> Vec<String> {
        match sel.strip_prefix('@') {
            Some(l) => self.layers.get(l).cloned().unwrap_or_default(),
            None => vec![sel.to_owned()],
        }
    }
    fn mint_grants(&self) -> BTreeMap<String, Vec<String>> {
        self.mint
            .iter()
            .filter_map(|(k, v)| {
                let a = v.as_array()?;
                Some((
                    k.clone(),
                    a.iter()
                        .filter_map(|x| x.as_str().map(str::to_owned))
                        .collect(),
                ))
            })
            .collect()
    }
    fn mint_kinds(&self) -> BTreeMap<String, Vec<String>> {
        sub_list_table(self.mint.get("kinds"))
    }
    /// `[mint.dev-only]` (SEAM-01 0.30): sealed feature `package/feature` → the packages whose `[dev-dependencies]`
    /// may enable it. No normal or build edge, `[features]` entry or other owner feature may.
    fn dev_only_grants(&self) -> BTreeMap<String, Vec<String>> {
        sub_list_table(self.mint.get("dev-only"))
    }
    fn kind_codes(&self) -> BTreeMap<String, String> {
        self.mint
            .get("kind-codes")
            .and_then(|t| t.as_table())
            .map(|t| {
                t.iter()
                    .filter_map(|(k, v)| Some((k.clone(), v.as_str()?.to_owned())))
                    .collect()
            })
            .unwrap_or_default()
    }
}

fn sub_list_table(v: Option<&toml::Value>) -> BTreeMap<String, Vec<String>> {
    v.and_then(|t| t.as_table())
        .map(|t| {
            t.iter()
                .filter_map(|(k, v)| {
                    Some((
                        k.clone(),
                        v.as_array()?
                            .iter()
                            .filter_map(|x| x.as_str().map(str::to_owned))
                            .collect(),
                    ))
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Numeric rank of a layer for "lower layer" comparisons; L2n sits beside L2.
fn rank(layer: &str) -> u8 {
    match layer {
        "L0" => 0,
        "L1" => 1,
        "L2" | "L2n" => 2,
        "L3" => 3,
        "L4" => 4,
        "L5" | "L5p" => 5,
        "L6" => 6,
        "L7" => 7,
        "L8" => 8,
        _ => 9,
    }
}

fn glob_match(pat: &str, name: &str) -> bool {
    match pat.strip_suffix('*') {
        Some(prefix) => name.starts_with(prefix),
        None => pat == name,
    }
}

impl Layers {
    fn same_layer_ok(&self, layer: &str, from: &str, to: &str) -> bool {
        self.same_layer
            .get(layer)
            .is_some_and(|v| v.iter().any(|[f, t]| f == from && (t == to || t == "*")))
    }

    /// Whether the first-party edge `from` → `to` is allowed by the layer table (SEAM-01 §3.3).
    pub fn edge_allowed(&self, from: &Pkg, to: &str) -> Result<(), String> {
        let fl = self
            .layer_of(&from.name)
            .ok_or_else(|| format!("{} has no layer", from.name))?;
        let tl = self
            .layer_of(to)
            .ok_or_else(|| format!("{to} has no layer"))?;
        let r = |l: &str| rank(l);
        let ok = match fl {
            // SEAM-01 INV-WS-56: xtask links only the evidence crate and the one build pipeline (0.15)
            "T" => from.name != "xtask" || to == "nv-stx-testkit" || to == "nv-stx-build",
            _ if fl == tl => self.same_layer_ok(fl, &from.name, to),
            "L0" => false,
            "L1" => tl == "L0",
            "L2" => r(tl) < 2,
            "L2n" => tl == "L0",
            "L3" => r(tl) < 3 && tl != "L2n",
            "L4" => r(tl) < 4 && tl != "L2n",
            "L5" => {
                let process = from.meta_str("link-mode") == Some("process");
                (r(tl) < 3 && tl != "L2n")
                    || (to == "nv-stx-runtime" && process)
                    || (to == "nv-stx-nvidia" && self.native_providers.contains_key(&from.name))
                    // SEAM-01 INV-WS-02: only [fabric-providers] reach the fabric shim's safe crate (CT-WS-54)
                    || (to == "nv-stx-fabric" && self.fabric_providers.contains_key(&from.name))
                    || (to == "nv-stx-kms-core" && self.kms_providers.contains_key(&from.name))
            }
            "L5p" => false,
            "L6" => to == "nv-stx-plugin-sdk" || to == "nv-stx-plugin-sdk-macros",
            "L7" => r(tl) <= 5 && tl != "L2n" && tl != "L5p",
            "L8" => r(tl) <= 1 || to == "nv-stx-package" || to == "nv-stx-identity",
            _ => false,
        };
        if ok {
            Ok(())
        } else {
            Err(format!(
                "{fl} {} -> {tl} {to} is not allowed by the layer table",
                from.name
            ))
        }
    }
}

/// Runs every layering check over the workspace.
pub fn check(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    // 1. layer membership
    for name in ws.pkgs.keys() {
        if layers.layer_of(name).is_none() {
            f.err(format!(
                "INV-WS-07: package {name} is not listed in layers.toml [layers]"
            ));
        }
    }
    for (l, names) in &layers.layers {
        for n in names {
            if !ws.pkgs.contains_key(n) {
                f.err(format!(
                    "INV-WS-07: {l} lists {n}, which is not a workspace package"
                ));
            }
        }
    }
    // 2. edges
    for p in ws.pkgs.values() {
        for d in p
            .deps
            .iter()
            .filter(|d| d.first_party && d.kind != DepKind::Dev)
        {
            if let Err(e) = layers.edge_allowed(p, &d.name) {
                f.err(format!("INV-WS-07: {e}"));
            }
            if d.name == "nv-stx-nvidia-sys" && p.name != "nv-stx-nvidia" {
                f.err(format!(
                    "INV-WS-07: {} -> nv-stx-nvidia-sys (only nv-stx-nvidia may)",
                    p.name
                ));
            }
            if d.name == "nv-stx-fabric-sys" && p.name != "nv-stx-fabric" {
                f.err(format!(
                    "INV-WS-07: {} -> nv-stx-fabric-sys (only nv-stx-fabric may)",
                    p.name
                ));
            }
        }
        // SEAM-01 INV-WS-56: an L8 library (`nv-stx-build`: role `library` and no bin target) is linked into
        // artifacts, never one itself; a package with a bin target always needs its linkage row
        let library_only = p.meta_str("role") == Some("library")
            && !p.targets.iter().any(|t| t.kind.iter().any(|k| k == "bin"));
        if let Some(l) = layers.layer_of(&p.name)
            && (l == "L7" || l == "L8")
            && !library_only
        {
            match layers.artifacts.get(&p.name) {
                None => f.err(format!(
                    "INV-WS-07: artifact package {} has no layers.toml [artifacts] entry",
                    p.name
                )),
                Some(allowed) => {
                    for d in p.fp_normal_deps() {
                        if !allowed.contains(&d.name) {
                            f.err(format!(
                                "INV-WS-07: {} -> {} is not in its [artifacts] linkage list (SEAM-01 §3.6)",
                                p.name, d.name
                            ));
                        }
                    }
                }
            }
        }
        if l6(layers, &p.name) {
            for d in p.deps.iter().filter(|d| d.first_party) {
                if d.name != "nv-stx-plugin-sdk" && d.name != "nv-stx-plugin-sdk-macros" {
                    f.err(format!(
                        "INV-WS-17: plugin {} depends on first-party {}",
                        p.name, d.name
                    ));
                }
            }
        }
    }
    // 3. cycles
    let graph: BTreeMap<String, Vec<String>> = ws
        .pkgs
        .values()
        .map(|p| {
            let v = p
                .deps
                .iter()
                .filter(|d| d.first_party && d.kind != DepKind::Dev)
                .map(|d| d.name.clone());
            (p.name.clone(), v.collect())
        })
        .collect();
    if let Some(c) = find_cycle(&graph) {
        f.err(format!("INV-WS-07: dependency cycle {}", c.join(" -> ")));
    }
    f.extend(check_allowlist_cycles(layers));
    // 4. forbidden
    f.extend(check_forbidden(ws, layers));
    // 4b. the fabric provider stays out of every default and generic feature set (CT-WS-54)
    f.extend(check_fabric_feature_sets(ws, layers));
    // 5. mint features, dev-only sealed features and kernel features
    f.extend(check_feature_grants(ws, layers));
    f.extend(check_dev_only_features(ws, layers));
    // 6. source-level rules
    for p in ws.pkgs.values() {
        let srcs = rust_sources(&p.dir.join("src"));
        // SEAM-02 INV-DM-32: kernel-only constructors, every target of every other package (examples and tests too,
        // since a feature-unified build compiles them all)
        for sub in ["src", "examples", "tests", "benches"] {
            for (path, text) in rust_sources(&p.dir.join(sub)) {
                for e in kernel_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
            }
        }
        if layers.mint_kinds().contains_key(&p.name) {
            for (path, text) in &srcs {
                for e in mint_call_violations(&p.name, text, layers) {
                    f.err(format!("INV-WS-40: {}: {e}", path));
                }
            }
        }
        if let Some(k) = layers.kms_providers.get(&p.name) {
            for (path, text) in &srcs {
                for e in kms_module_violations(text, &k.modules) {
                    f.err(format!("INV-WS-19: {path}: {e}"));
                }
            }
        }
        if layers.layer_of(&p.name) == Some("L5")
            && p.fp_normal_deps().any(|d| d.name == "nv-stx-runtime")
        {
            for (path, text) in &srcs {
                if !path.ends_with("src/main.rs")
                    && !path.contains("/src/bin/")
                    && uses_crate(text, "nv_stx_runtime")
                {
                    f.err(format!(
                        "INV-WS-07: {path}: nv-stx-runtime may be used only by the bin target of a process-mode provider"
                    ));
                }
            }
        }
    }
    // 7. one object engine and one S3 semantics crate (INV-WS-41)
    for n in ws.pkgs.keys() {
        if (n.contains("object-io") && n != "nv-stx-object-io")
            || (n.ends_with("-s3") && n != "nv-stx-s3" && n != "nv-stx-cp-021-s3")
        {
            f.err(format!(
                "INV-WS-41: {n} would be a second object engine or S3 semantics crate"
            ));
        }
    }
    f
}

fn l6(layers: &Layers, name: &str) -> bool {
    layers.layer_of(name) == Some("L6")
}

/// Reads every `.rs` file under `dir` as (path, text).
pub fn rust_sources(dir: &Path) -> Vec<(String, String)> {
    walk(dir)
        .into_iter()
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .filter_map(|p| Some((p.to_string_lossy().into_owned(), read(&p).ok()?)))
        .collect()
}

fn uses_crate(src: &str, krate: &str) -> bool {
    let code = strip_rust_noncode(src);
    Regex::new(&format!(r"\b{krate}\b")).is_ok_and(|r| r.is_match(&code))
}

/// Finds the shortest cycle in a directed graph (ties: the lexicographically first start node) and returns it as a
/// path that starts and ends at the same node.
pub fn find_cycle(graph: &BTreeMap<String, Vec<String>>) -> Option<Vec<String>> {
    let mut best: Option<Vec<String>> = None;
    for start in graph.keys() {
        // breadth-first search from `start` back to `start`
        let mut prev: BTreeMap<&str, &str> = BTreeMap::new();
        let mut queue = std::collections::VecDeque::new();
        queue.push_back(start.as_str());
        let mut found = None;
        while let Some(n) = queue.pop_front() {
            for m in graph.get(n).into_iter().flatten() {
                if m == start {
                    found = Some(n);
                    break;
                }
                if !prev.contains_key(m.as_str()) {
                    prev.insert(m.as_str(), n);
                    queue.push_back(m.as_str());
                }
            }
            if found.is_some() {
                break;
            }
        }
        if let Some(last) = found {
            let mut path = vec![start.clone()];
            let mut cur = last;
            let mut rev = Vec::new();
            while cur != start.as_str() {
                rev.push(cur.to_owned());
                cur = prev.get(cur).copied().unwrap_or(start.as_str());
            }
            rev.reverse();
            path.extend(rev);
            path.push(start.clone());
            if best.as_ref().is_none_or(|b| path.len() < b.len()) {
                best = Some(path);
            }
        }
    }
    best
}

/// The same-layer allowlist itself must be acyclic (CT-WS-35); the facade wildcard is excluded (nothing depends on
/// a facade).
pub fn check_allowlist_cycles(layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let mut g: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pairs in layers.same_layer.values() {
        for [a, b] in pairs {
            if b != "*" {
                g.entry(a.clone()).or_default().push(b.clone());
            }
        }
    }
    if let Some(c) = find_cycle(&g) {
        f.err(format!(
            "INV-WS-07: same-layer allowlist cycle {}",
            c.join(" -> ")
        ));
    }
    f
}

fn check_forbidden(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for rule in &layers.forbidden {
        let froms: BTreeSet<String> = rule.from.iter().flat_map(|s| layers.members(s)).collect();
        for from in froms.iter().filter(|x| !rule.except.contains(x)) {
            let Some(p) = ws.pkgs.get(from) else { continue };
            let scope: Vec<&Pkg> = if rule.transitive {
                ws.fp_closure(from)
                    .iter()
                    .filter_map(|n| ws.pkgs.get(n))
                    .collect()
            } else {
                vec![p]
            };
            for q in scope {
                for d in q.deps.iter().filter(|d| d.kind == DepKind::Normal) {
                    if rule.to.iter().any(|t| glob_match(t, &d.name)) && d.name != *from {
                        let via = if q.name == *from {
                            String::new()
                        } else {
                            format!(" (via {})", q.name)
                        };
                        f.err(format!(
                            "{}: {from} must never depend on {}{via}",
                            rule.rule, d.name
                        ));
                    }
                }
            }
        }
    }
    f
}

fn feature_edges(p: &Pkg) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for d in &p.deps {
        for feat in &d.features {
            out.push((d.name.clone(), feat.clone()));
        }
    }
    for vals in p.features.values() {
        for v in vals {
            if let Some((dep, feat)) = v.split_once('/') {
                out.push((dep.trim_end_matches('?').to_owned(), feat.to_owned()));
            }
        }
    }
    out
}

/// The non-NVIDIA RDMA provider package (SEAM-10 §3.24), linked only under the services' `provider-fabric` feature.
const FABRIC_PROVIDER: &str = "nv-stx-fabric-transport";

/// Every `[features]` entry reachable from feature `root` of `p` (feature names, `dep:x`, `x/f` and `x?/f`).
pub fn feature_closure(p: &Pkg, root: &str) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    let mut stack = vec![root.to_owned()];
    while let Some(x) = stack.pop() {
        if !seen.insert(x.clone()) {
            continue;
        }
        if let Some(v) = p.features.get(&x) {
            stack.extend(v.iter().cloned());
        }
    }
    seen
}

/// Whether a feature closure activates the fabric provider dependency.
fn enables_fabric(closure: &BTreeSet<String>) -> bool {
    closure.iter().any(|e| {
        e == FABRIC_PROVIDER
            || e.strip_prefix("dep:") == Some(FABRIC_PROVIDER)
            || e.split_once('/')
                .is_some_and(|(d, _)| d.trim_end_matches('?') == FABRIC_PROVIDER)
    })
}

/// SEAM-01 §3.22 and CT-WS-54: an `[artifacts]` package links the fabric provider only through an optional dependency
/// that neither its `default` nor its `generic` feature set enables.
fn check_fabric_feature_sets(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for p in ws
        .pkgs
        .values()
        .filter(|p| layers.artifacts.contains_key(&p.name))
    {
        // SEAM-01 INV-WS-02: the fabric shim stays out of every default and generic artifact (CT-WS-54).
        if p.deps
            .iter()
            .any(|d| d.name == FABRIC_PROVIDER && d.kind == DepKind::Normal && !d.optional)
        {
            f.err(format!(
                "INV-WS-02: {} depends on {FABRIC_PROVIDER} unconditionally; it may only be an optional dependency \
                 behind provider-fabric (SEAM-01 §3.22, CT-WS-54)",
                p.name
            ));
        }
        for root in ["default", "generic"] {
            if p.features.contains_key(root) && enables_fabric(&feature_closure(p, root)) {
                f.err(format!(
                    "INV-WS-02: {}'s `{root}` feature set enables {FABRIC_PROVIDER}; provider-fabric stays out of \
                     every default and generic set (SEAM-01 §3.22, CT-WS-54)",
                    p.name
                ));
            }
        }
    }
    f
}

fn check_feature_grants(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let grants = layers.mint_grants();
    for p in ws.pkgs.values() {
        for (dep, feat) in feature_edges(p) {
            if feat.starts_with("mint") {
                let exact = grants.get(&format!("{dep}/{feat}"));
                let wildcard = if feat == "mint" {
                    grants.get("*/mint")
                } else {
                    None
                };
                let allowed = exact.or(wildcard).is_some_and(|v| v.contains(&p.name));
                if !allowed {
                    f.err(format!(
                        "INV-WS-40: {} enables {dep}/{feat}, which layers.toml [mint] does not grant it",
                        p.name
                    ));
                }
            }
            if dep == "nv-stx-kernel"
                && let Some(allowed) = layers.kernel_features.get(&p.name)
                && !allowed.contains(&feat)
            {
                f.err(format!(
                    "INV-WS-09: {} enables kernel feature {feat} (allowed: {allowed:?})",
                    p.name
                ));
            }
        }
    }
    f
}

/// `[mint.dev-only]` (§3.5, §3.9, INV-WS-40; SEAM-01 0.30): a sealed test feature such as
/// `nv-stx-metadata/test-doubles` is enabled only by a `[dev-dependencies]` edge of a listed package. Cargo unifies
/// features, so any other route would compile its constructor into a product build:
/// (a) a normal or build edge, for every package; (b) a dev edge of an unlisted package; (c) a `[features]` entry naming
/// it (a feature reaches normal builds); (d) an owner feature, other than the sealed one, whose closure contains it.
fn check_dev_only_features(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for (sealed, allowed) in layers.dev_only_grants() {
        let Some((owner, feat)) = sealed.split_once('/') else {
            f.err(format!(
                "INV-WS-40: layers.toml [mint.dev-only] key {sealed} is not <package>/<feature>"
            ));
            continue;
        };
        if let Some(o) = ws.pkgs.get(owner)
            && !o.features.contains_key(feat)
        {
            f.err(format!(
                "INV-WS-40: [mint.dev-only] seals {sealed}, which {owner} does not declare"
            ));
        }
        for p in ws.pkgs.values() {
            for d in p
                .deps
                .iter()
                .filter(|d| d.name == owner && d.features.iter().any(|x| x == feat))
            {
                // SEAM-01 INV-WS-40: (a) and (b), only a listed package's [dev-dependencies]
                if d.kind != DepKind::Dev || !allowed.contains(&p.name) {
                    f.err(format!(
                        "INV-WS-40: {} enables {sealed} on a {:?} edge; [mint.dev-only] allows only the \
                         [dev-dependencies] of {allowed:?}",
                        p.name, d.kind
                    ));
                }
            }
            for (name, vals) in &p.features {
                for v in vals {
                    // SEAM-01 INV-WS-40: (c) a feature entry reaches normal builds
                    if let Some((dep, fe)) = v.split_once('/')
                        && dep.trim_end_matches('?') == owner
                        && fe == feat
                    {
                        f.err(format!(
                            "INV-WS-40: {} feature {name} enables {sealed}; a dev-only feature is never \
                             enabled through [features]",
                            p.name
                        ));
                    }
                }
            }
            if p.name == owner {
                for name in p.features.keys().filter(|n| n.as_str() != feat) {
                    // SEAM-01 INV-WS-40: (d) no owner feature (default, generic, any other) chains to it
                    if feature_closure(p, name).contains(feat) {
                        f.err(format!(
                            "INV-WS-40: {owner} feature {name} enables its sealed feature {feat}"
                        ));
                    }
                }
            }
        }
    }
    f
}

fn parse_code(s: &str) -> Option<u32> {
    u32::from_str_radix(s.trim_start_matches("0x").trim_start_matches("0X"), 16).ok()
}

fn in_ranges(code: u32, ranges: &[String]) -> bool {
    ranges.iter().any(|r| match r.split_once('-') {
        Some((a, b)) => parse_code(a)
            .zip(parse_code(b))
            .is_some_and(|(a, b)| (a..=b).contains(&code)),
        None => parse_code(r) == Some(code),
    })
}

/// `TypedId::generate` call sites of a non-kernel minter must name a kind its `[mint.kinds]` entry grants, and it
/// may never construct `ResolvedVersion`/`ObjectVersionIdentity` (CT-WS-23).
pub fn mint_call_violations(pkg: &str, src: &str, layers: &Layers) -> Vec<String> {
    let mut v = Vec::new();
    let code = strip_rust_noncode(src);
    let ranges = layers.mint_kinds().get(pkg).cloned().unwrap_or_default();
    let codes = layers.kind_codes();
    let patterns = [
        r"\b([A-Z][A-Za-z0-9]*Id)\s*::\s*generate\b",
        r"\bgenerate\s*::\s*<\s*([A-Z][A-Za-z0-9]*Id)\s*>",
        r"\bTypedId\s*::\s*<\s*([A-Z][A-Za-z0-9]*Id)\s*>\s*::\s*generate\b",
    ];
    for pat in patterns {
        let Ok(re) = Regex::new(pat) else { continue };
        for c in re.captures_iter(&code) {
            let name = &c[1];
            match codes.get(name).and_then(|s| parse_code(s)) {
                None => v.push(format!(
                    "{pkg} generates {name}, which has no [mint.kind-codes] entry"
                )),
                Some(k) if !in_ranges(k, &ranges) => {
                    v.push(format!(
                        "{pkg} generates {name} (0x{k:04X}), outside its [mint.kinds] {ranges:?}"
                    ));
                }
                Some(_) => {}
            }
        }
    }
    if let Ok(re) = Regex::new(r"\b(ResolvedVersion|ObjectVersionIdentity)\s*::\s*[a-z_]+\s*\(") {
        for c in re.captures_iter(&code) {
            v.push(format!(
                "{pkg} constructs {} (kernel-only, INV-DM-32)",
                &c[1]
            ));
        }
    }
    v
}

/// The kernel-only constructors of SEAM-02 (INV-DM-32, OD-DM-17; CT-DM-12): `RequestContext::mint`,
/// `RequestContext::with_resolved`, `ResolvedVersion::new` and `ObjectVersionIdentity::new`. Their `mint-context` /
/// `mint-ids` cfg gate is not a seal: the kernel enables both features on `nv-stx-types`, and Cargo feature unification
/// then compiles them into every crate whose graph contains the kernel (lb, storage, agent, kms). So this static scan is
/// the seal, run over every package except `nv-stx-kernel` and `nv-stx-types` (#360 review, 2 November 2026).
pub fn kernel_only_constructor_violations(pkg: &str, src: &str) -> Vec<String> {
    if pkg == "nv-stx-kernel" || pkg == "nv-stx-types" {
        return Vec::new();
    }
    let code = strip_rust_noncode(src);
    let mut v = Vec::new();
    let patterns = [
        (r"\bRequestContext\s*::\s*mint\s*\(", "RequestContext::mint"),
        (r"\.\s*with_resolved\s*\(", "RequestContext::with_resolved"),
        (
            r"\bRequestContext\s*::\s*with_resolved\b",
            "RequestContext::with_resolved",
        ),
        (r"\bResolvedVersion\s*::\s*new\s*\(", "ResolvedVersion::new"),
        (
            r"\bObjectVersionIdentity\s*::\s*new\s*\(",
            "ObjectVersionIdentity::new",
        ),
    ];
    for (pat, what) in patterns {
        let Ok(re) = Regex::new(pat) else { continue };
        if re.is_match(&code) {
            v.push(format!("{pkg} calls {what} (kernel-only, INV-DM-32)"));
        }
    }
    v
}

/// A `[kms-providers]` package may name only its listed `nv_stx_kms_core` modules (CT-WS-37).
pub fn kms_module_violations(src: &str, modules: &[String]) -> Vec<String> {
    let code = strip_rust_noncode(src);
    let mut v = Vec::new();
    let Ok(re) = Regex::new(r"\bnv_stx_kms_core\b(\s*::\s*(\{|\*|[A-Za-z_][A-Za-z0-9_]*))?") else {
        return v;
    };
    for c in re.captures_iter(&code) {
        match c.get(2).map(|m| m.as_str()) {
            Some(m) if modules.iter().any(|x| x == m) => {}
            Some(m) => v.push(format!(
                "uses nv_stx_kms_core::{m}; only {modules:?} are permitted"
            )),
            None => v.push(
                "names the nv_stx_kms_core crate root; name a permitted module path".to_owned(),
            ),
        }
    }
    v
}

/// Entry point: loads the workspace and layers.toml, runs the checks, prints the report.
pub fn run(root: &Path) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    if layers.layers.is_empty() {
        bail!("layers.toml has no [layers]");
    }
    Ok(check(&ws, &layers).report("check-layers"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::workspace::test_pkg;
    use serde_json::json;

    fn layers() -> Layers {
        Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap()
    }
    fn meta(link: Option<&str>) -> serde_json::Value {
        match link {
            Some(l) => json!({"link-mode": l}),
            None => json!({}),
        }
    }
    fn ws(pkgs: Vec<Pkg>) -> Workspace {
        Workspace {
            pkgs: pkgs.into_iter().map(|p| (p.name.clone(), p)).collect(),
            ..Workspace::default()
        }
    }
    fn only_edges(w: &Workspace, l: &Layers) -> Findings {
        let mut f = Findings::default();
        for p in w.pkgs.values() {
            for d in p.deps.iter().filter(|d| d.first_party) {
                if let Err(e) = l.edge_allowed(p, &d.name) {
                    f.err(e);
                }
            }
        }
        f.extend(check_forbidden(w, l));
        f.extend(check_feature_grants(w, l));
        f
    }

    #[test]
    fn ct_ws_01_forbidden_provider_to_kernel_edge_rejected() {
        let l = layers();
        let bad = ws(vec![test_pkg(
            "nv-stx-cp-014-xfs-store",
            meta(Some("static")),
            &["nv-stx-kernel"],
        )]);
        assert!(!only_edges(&bad, &l).ok());
        let good = ws(vec![test_pkg(
            "nv-stx-cp-014-xfs-store",
            meta(Some("static")),
            &["nv-stx-encoded-store"],
        )]);
        assert!(only_edges(&good, &l).ok(), "{:?}", only_edges(&good, &l));
    }

    /// CT-WS-53 (INV-WS-56, 0.15): xtask and nv-stx-plugin may link the one build pipeline; nothing else widens.
    #[test]
    fn ct_ws_53_build_pipeline_edges() {
        let l = layers();
        // PRESERVE: the two edges the contract lists
        let xtask = ws(vec![test_pkg(
            "xtask",
            json!({}),
            &["nv-stx-testkit", "nv-stx-build"],
        )]);
        assert!(only_edges(&xtask, &l).ok(), "{:?}", only_edges(&xtask, &l));
        let pack = ws(vec![test_pkg(
            "nv-stx-plugin",
            json!({}),
            &["nv-stx-build", "nv-stx-package"],
        )]);
        assert!(only_edges(&pack, &l).ok(), "{:?}", only_edges(&pack, &l));
        // DENY: xtask still links no other first-party crate, and no other tool reaches the pipeline
        let wider = ws(vec![test_pkg("xtask", json!({}), &["nv-stx-package"])]);
        assert!(!only_edges(&wider, &l).ok());
        let other = ws(vec![test_pkg("nv-stxctl", json!({}), &["nv-stx-build"])]);
        assert!(!only_edges(&other, &l).ok());
        // DENY (falsification): without the `[same-layer] L8` row, check-layers refuses `nv-stx-plugin -> nv-stx-build`
        let text = include_str!("../../../schemas/workspace/layers.toml");
        let row = "L8  = [[\"nv-stx-plugin\", \"nv-stx-build\"]]";
        assert!(
            text.contains(row),
            "the [same-layer] L8 row moved; update this test"
        );
        let without = Layers::parse(&text.replace(row, "")).unwrap();
        assert!(!only_edges(&pack, &without).ok());
        // PRESERVE: the L8 library needs no [artifacts] linkage row (it is linked into artifacts, never one itself)
        let lib = test_pkg("nv-stx-build", json!({"role": "library"}), &[]);
        let f = check(&ws(vec![lib.clone()]), &l);
        assert!(
            !f.has("nv-stx-build has no layers.toml [artifacts] entry"),
            "{f:?}"
        );
        // DENY: a `library` label does not exempt a package that ships a bin target
        let mut bin = lib;
        bin.targets = vec![crate::workspace::Target {
            name: "nv-stx-build".into(),
            kind: vec!["bin".into()],
            src_path: "/nonexistent/main.rs".into(),
        }];
        assert!(check(&ws(vec![bin]), &l).has("nv-stx-build has no layers.toml [artifacts] entry"));
    }

    #[test]
    fn ct_ws_12_plugin_purity() {
        let l = layers();
        let bad = ws(vec![test_pkg(
            "nv-stx-cp-007-validator",
            meta(Some("process")),
            &["nv-stx-kernel"],
        )]);
        let mut f = only_edges(&bad, &l);
        f.extend(check(&bad, &l));
        assert!(f.has("nv-stx-kernel"));
        let good = ws(vec![test_pkg(
            "nv-stx-cp-007-validator",
            meta(Some("process")),
            &["nv-stx-plugin-sdk"],
        )]);
        assert!(only_edges(&good, &l).ok());
    }

    #[test]
    fn ct_ws_23_mint_feature_grants() {
        let l = layers();
        let provider = ws(vec![test_pkg(
            "nv-stx-cp-018-authz",
            meta(Some("static")),
            &["nv-stx-auth/mint"],
        )]);
        assert!(check_feature_grants(&provider, &l).has("INV-WS-40"));
        let md = ws(vec![test_pkg(
            "nv-stx-metadata",
            json!({}),
            &["nv-stx-types/mint-ids"],
        )]);
        assert!(check_feature_grants(&md, &l).has("INV-WS-40"));
        let ok = ws(vec![
            test_pkg(
                "nv-stx-kernel",
                json!({}),
                &["nv-stx-types/mint-context,mint-ids"],
            ),
            test_pkg("nv-stx-verifier", json!({}), &["nv-stx-types/mint-ids"]),
            test_pkg("nv-stx-console", json!({}), &["nv-stx-types/mint-ids"]),
        ]);
        assert!(check_feature_grants(&ok, &l).ok());
    }

    /// CT-WS-23 (SEAM-01 0.30): `[mint.dev-only]` seals `nv-stx-metadata/test-doubles` to CP-019's
    /// `[dev-dependencies]`.
    #[test]
    fn ct_ws_23_dev_only_features_are_sealed() {
        const CP019: &str = "nv-stx-cp-019-tikv-metadata";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get("nv-stx-metadata/test-doubles"),
            Some(&vec![CP019.to_owned()])
        );
        let owner = || {
            let mut p = test_pkg("nv-stx-metadata", json!({}), &["nv-stx-types"]);
            p.features.insert("test-doubles".into(), vec![]);
            p
        };
        let with_kind = |pkg: &str, kind: DepKind| {
            let mut p = test_pkg(pkg, json!({}), &["nv-stx-metadata/test-doubles"]);
            p.deps[0].kind = kind;
            p
        };
        // PRESERVE: the owner declares the feature, and CP-019's [dev-dependencies] enable it beside its normal edge
        let mut cp019 = with_kind(CP019, DepKind::Dev);
        cp019
            .deps
            .extend(test_pkg(CP019, json!({}), &["nv-stx-metadata"]).deps);
        let ok = ws(vec![owner(), cp019]);
        let f = check_dev_only_features(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY (a): a normal or build edge enabling it, even CP-019's own
        for kind in [DepKind::Normal, DepKind::Build] {
            for pkg in [CP019, "nv-stx-storage"] {
                let bad = ws(vec![owner(), with_kind(pkg, kind)]);
                assert!(
                    check_dev_only_features(&bad, &l).has("INV-WS-40"),
                    "{pkg} {kind:?}"
                );
            }
        }
        // DENY (b): another package's [dev-dependencies]
        let bad = ws(vec![owner(), with_kind("nv-stx-kernel", DepKind::Dev)]);
        assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"));
        // DENY (c): a [features] entry naming it, plain or weak
        for entry in [
            "nv-stx-metadata/test-doubles",
            "nv-stx-metadata?/test-doubles",
        ] {
            let mut p = test_pkg(CP019, json!({}), &["nv-stx-metadata"]);
            p.features.insert("testing".into(), vec![entry.into()]);
            let bad = ws(vec![owner(), p]);
            assert!(
                check_dev_only_features(&bad, &l).has("INV-WS-40"),
                "{entry}"
            );
        }
        // DENY (d): an owner feature chaining to it (default, or any name a normal edge could enable)
        for name in ["default", "doubles"] {
            let mut o = owner();
            o.features.insert(name.into(), vec!["test-doubles".into()]);
            let bad = ws(vec![o]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // DENY: a sealed feature the owner does not declare (a stale table)
        let bad = ws(vec![test_pkg("nv-stx-metadata", json!({}), &[])]);
        assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"));
    }

    /// SEAM-01 §3.5 (L481), XO ruling of 1 November 2026: nv-stx-kms mints its KEY (0x0060-0x0064) and KMS
    /// (0x0070-0x0076) kinds through the nv-stx-kernel it links, never through a mint grant of its own; the
    /// OD-DM-17 allowlist stays kernel, verifier and console.
    #[test]
    fn ct_ws_23_kms_mints_through_the_kernel() {
        let l = layers();
        // DENY: a direct mint grant for the KMS service or its client library is refused (INV-WS-40) ...
        for pkg in ["nv-stx-kms", "nv-stx-kms-client"] {
            let direct = ws(vec![test_pkg(pkg, json!({}), &["nv-stx-types/mint-ids"])]);
            assert!(check_feature_grants(&direct, &l).has("INV-WS-40"), "{pkg}");
        }
        // ... and nv-stx-kms has no [mint.kinds] entry, so no `TypedId::generate` call site of its own is allowed
        assert!(!l.mint_kinds().contains_key("nv-stx-kms"));
        assert!(!l.mint_kinds().contains_key("nv-stx-kms-client"));
        // PRESERVE: the route exists: nv-stx-kms links nv-stx-kernel (an allowed edge) and the kernel holds
        // mint-ids for every kind (no [mint.kinds] restriction applies to it)
        let route = ws(vec![
            test_pkg("nv-stx-kms", json!({}), &["nv-stx-kernel", "nv-stx-types"]),
            test_pkg(
                "nv-stx-kernel",
                json!({}),
                &["nv-stx-types/mint-context,mint-ids"],
            ),
        ]);
        assert!(check_feature_grants(&route, &l).ok());
        let edges = only_edges(&route, &l);
        assert!(edges.ok(), "{edges:?}");
        assert!(!l.mint_kinds().contains_key("nv-stx-kernel"));
    }

    #[test]
    fn ct_ws_23_mint_kind_call_sites() {
        let l = layers();
        let bad = |pkg: &str, kind: &str| {
            !mint_call_violations(
                pkg,
                &format!("fn f() {{ let _ = {kind}::generate(&mut r); }}"),
                &l,
            )
            .is_empty()
        };
        assert!(bad("nv-stx-verifier", "BucketId"));
        assert!(bad("nv-stx-verifier", "EnrollmentGrantId"));
        assert!(bad("nv-stx-console", "AdmissionId"));
        assert!(!bad("nv-stx-verifier", "AdmissionId"));
        for k in [
            "DeploymentJobId",
            "EnrollmentGrantId",
            "RequestId",
            "OperationId",
            "DevSessionId",
        ] {
            assert!(!bad("nv-stx-console", k), "{k}");
        }
        assert!(
            !mint_call_violations("nv-stx-verifier", "let v = ResolvedVersion::new(x);", &l)
                .is_empty()
        );
        assert!(
            !mint_call_violations("nv-stx-console", "let _ = generate::<BucketId>();", &l)
                .is_empty()
        );
        // text in comments and strings is not a call site
        assert!(
            mint_call_violations(
                "nv-stx-console",
                "// BucketId::generate\nlet s = \"BucketId::generate\";",
                &l
            )
            .is_empty()
        );
    }

    /// SEAM-01 0.29 (nv-stx ruling, 3 November 2026): nv-stx-agent mints `NodeId` (0x0010) at activation, the issuer
    /// SEAM-02 §3.2 names (SEAM-13 §3.5), and no other kind. Its sibling binaries in the same package directory
    /// (`nv-stx-helper`) get no grant.
    #[test]
    fn ct_ws_23_agent_mints_node_id_only() {
        let l = layers();
        // PRESERVE: the grant and the one call site
        let agent = ws(vec![test_pkg(
            "nv-stx-agent",
            json!({}),
            &["nv-stx-types/mint-ids"],
        )]);
        assert!(check_feature_grants(&agent, &l).ok());
        let call = |kind: &str| {
            mint_call_violations(
                "nv-stx-agent",
                &format!("fn activate() {{ let id = {kind}::generate(&mut e); }}"),
                &l,
            )
        };
        assert!(call("NodeId").is_empty(), "{:?}", call("NodeId"));
        // DENY: any other kind, including the agent-adjacent ones minted by others
        for k in [
            "TenantId",
            "BucketId",
            "AdmissionId",
            "RequestId",
            "ConsoleBindingId",
        ] {
            assert!(!call(k).is_empty(), "{k}");
        }
        assert!(
            !mint_call_violations("nv-stx-agent", "let _ = generate::<TenantId>();", &l).is_empty()
        );
        // DENY: the helper binary and the CLI have no mint-ids grant
        for pkg in ["nv-stx-helper", "nv-stxctl"] {
            let direct = ws(vec![test_pkg(pkg, json!({}), &["nv-stx-types/mint-ids"])]);
            assert!(check_feature_grants(&direct, &l).has("INV-WS-40"), "{pkg}");
        }
        assert_eq!(l.mint_kinds().get("nv-stx-agent").map(Vec::len), Some(1));
    }

    /// SEAM-02 INV-DM-32 / CT-DM-12 (#360 review): the kernel-only constructors are refused in every other package,
    /// including the lb probe nv-stx2 compiled through feature unification. PRESERVE: the kernel's own call, an
    /// `nv-stx-types` test, the safe accessors and mentions in comments or strings pass.
    #[test]
    fn ct_dm_12_kernel_only_constructors_refused_outside_the_kernel() {
        // DENY: nv-stx2's probe, verbatim shape (services/nv-stx-lb/examples/review_mint_probe.rs)
        let probe = "fn forge(p: RequestContextParts) {\n    let _ = nv_stx_types::context::RequestContext::mint(p);\n}";
        let e = kernel_only_constructor_violations("nv-stx-lb", probe);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].contains("RequestContext::mint"));
        for (pkg, src) in [
            ("nv-stx-storage", "let c = ctx.with_resolved(r)?;"),
            (
                "nv-stx-agent",
                "let r = ResolvedVersion::new(i, s, p, k, m, l);",
            ),
            (
                "nv-stx-metadata",
                "let i = ObjectVersionIdentity::new(o, g);",
            ),
            ("nv-stx-kms", "RequestContext :: mint (parts)"),
        ] {
            assert_eq!(
                kernel_only_constructor_violations(pkg, src).len(),
                1,
                "{pkg}: {src}"
            );
        }
        // PRESERVE: the kernel and the declaring crate may call them; accessors and non-code mentions are fine
        assert!(kernel_only_constructor_violations("nv-stx-kernel", probe).is_empty());
        assert!(kernel_only_constructor_violations("nv-stx-types", probe).is_empty());
        for src in [
            "let s = ctx.scope(); let v = ctx.object_version();",
            "// RequestContext::mint is kernel-only\nlet t = \"ResolvedVersion::new\";",
            "let r = ResolvedVersion::identity(&v);",
        ] {
            assert!(
                kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
        }
    }

    #[test]
    fn ct_ws_24_l0_l1_no_async_runtime() {
        let l = layers();
        let mut p = test_pkg("nv-stx-format", json!({}), &[]);
        p.deps.push(crate::workspace::Dep {
            name: "tokio".into(),
            kind: DepKind::Normal,
            optional: false,
            features: vec![],
            first_party: false,
            vendored: false,
        });
        assert!(check_forbidden(&ws(vec![p]), &l).has("tokio"));
        assert!(
            check_forbidden(
                &ws(vec![test_pkg(
                    "nv-stx-format",
                    json!({}),
                    &["nv-stx-errors"]
                )]),
                &l
            )
            .ok()
        );
    }

    #[test]
    fn ct_ws_35_cycles_and_auth_edges() {
        let mut l = layers();
        assert!(
            check_allowlist_cycles(&l).ok(),
            "the committed allowlist is acyclic"
        );
        l.same_layer
            .get_mut("L2")
            .unwrap()
            .push(["nv-stx-net".into(), "nv-stx-admission".into()]);
        let f = check_allowlist_cycles(&l);
        // the shortest cycle the new edge closes: net -> admission -> topology -> net (reported from its first node)
        assert!(
            f.has("nv-stx-admission -> nv-stx-topology -> nv-stx-net -> nv-stx-admission"),
            "{f:?}"
        );
        let l = layers();
        let auth = ws(vec![
            test_pkg("nv-stx-auth", json!({}), &["nv-stx-identity"]),
            test_pkg("nv-stx-identity", json!({}), &[]),
        ]);
        assert!(!only_edges(&auth, &l).ok());
    }

    #[test]
    fn ct_ws_36_native_providers_only() {
        let l = layers();
        let bad = ws(vec![test_pkg(
            "nv-stx-cp-013-placement",
            meta(Some("static")),
            &["nv-stx-nvidia"],
        )]);
        assert!(!only_edges(&bad, &l).ok());
        let good = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-nvidia"],
        )]);
        assert!(only_edges(&good, &l).ok());
        let sys = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-nvidia-sys"],
        )]);
        assert!(!only_edges(&sys, &l).ok());
    }

    /// CT-WS-54 (SEAM-01 §3.3): only `[fabric-providers]` reach `nv-stx-fabric`, only `nv-stx-fabric` reaches
    /// `nv-stx-fabric-sys`, and the kernel and core-only artifacts reach no `nv-stx-fabric*` crate.
    #[test]
    fn ct_ws_54_fabric_providers_only() {
        let l = layers();
        // PRESERVE: the listed provider -> nv-stx-fabric, and the safe crate -> its -sys crate.
        let good = ws(vec![
            test_pkg(
                "nv-stx-fabric-transport",
                meta(Some("static")),
                &["nv-stx-fabric", "nv-stx-transport"],
            ),
            test_pkg("nv-stx-fabric", meta(None), &["nv-stx-fabric-sys"]),
        ]);
        assert!(only_edges(&good, &l).ok(), "{:?}", only_edges(&good, &l));
        // DENY: a provider outside [fabric-providers] -> nv-stx-fabric.
        let other = ws(vec![test_pkg(
            "nv-stx-cp-015-nvidia-transport",
            meta(Some("static")),
            &["nv-stx-fabric"],
        )]);
        assert!(!only_edges(&other, &l).ok());
        // DENY: the listed provider straight to the -sys crate.
        let sys = ws(vec![test_pkg(
            "nv-stx-fabric-transport",
            meta(Some("static")),
            &["nv-stx-fabric-sys"],
        )]);
        assert!(!only_edges(&sys, &l).ok());
        // DENY: the NVIDIA safe crate -> the fabric -sys crate (no same-layer row).
        let cross = ws(vec![test_pkg(
            "nv-stx-nvidia",
            meta(None),
            &["nv-stx-fabric-sys"],
        )]);
        assert!(!only_edges(&cross, &l).ok());
        // DENY: a service straight to the safe crate (L7 never reaches L2n).
        let svc = ws(vec![test_pkg(
            "nv-stx-storage",
            meta(None),
            &["nv-stx-fabric"],
        )]);
        assert!(!only_edges(&svc, &l).ok());
        // DENY: the kernel and the core-only artifacts, through the provider (INV-WS-08, INV-WS-09).
        for from in ["nv-stx-kernel", "nv-stx-agent", "nv-stxctl"] {
            let w = ws(vec![
                test_pkg(from, meta(None), &["nv-stx-fabric-transport"]),
                test_pkg(
                    "nv-stx-fabric-transport",
                    meta(Some("static")),
                    &["nv-stx-fabric"],
                ),
                test_pkg("nv-stx-fabric", meta(None), &["nv-stx-fabric-sys"]),
            ]);
            assert!(
                !check_forbidden(&w, &l).ok(),
                "{from} must not reach nv-stx-fabric*"
            );
        }
        // nv-stx-helper is not a package: it is a bin target of the core-only nv-stx-agent package, so the
        // nv-stx-agent case above covers it, and xtask dist checks the linked helper artifact.
        assert!(l.core_only.bins.iter().any(|b| b == "nv-stx-helper"));
        assert!(l.core_only.packages.iter().any(|p| p == "nv-stx-agent"));
        assert!(l.layer_of("nv-stx-helper").is_none());
    }

    /// A service package as `cargo metadata` sees it: the `[features]` table and the optional fabric provider edge.
    fn service_from_manifest(name: &str, manifest: &str) -> Pkg {
        let t: toml::Table = manifest.parse().unwrap();
        let mut p = test_pkg(name, meta(None), &[]);
        if let Some(fs) = t.get("features").and_then(|v| v.as_table()) {
            for (k, v) in fs {
                let list = v.as_array().unwrap();
                let vals = list.iter().map(|x| x.as_str().unwrap().to_owned());
                p.features.insert(k.clone(), vals.collect());
            }
        }
        let deps = t.get("dependencies").and_then(|v| v.as_table()).unwrap();
        for (n, v) in deps {
            let optional = v.get("optional").and_then(|o| o.as_bool()).unwrap_or(false);
            let mut d = test_pkg("x", meta(None), &[n.as_str()]).deps.remove(0);
            d.optional = optional;
            p.deps.push(d);
        }
        p
    }

    /// CT-WS-54 (SEAM-01 §3.22): no `default` or `generic` feature closure of an `[artifacts]` package enables the
    /// fabric provider, and no artifact depends on it unconditionally.
    #[test]
    fn ct_ws_54_fabric_stays_out_of_default_and_generic() {
        let l = layers();
        let fabric = || {
            let mut d = test_pkg("x", meta(None), &["nv-stx-fabric-transport"])
                .deps
                .remove(0);
            d.optional = true;
            d
        };
        let feats = |pairs: &[(&str, &[&str])]| -> BTreeMap<String, Vec<String>> {
            pairs
                .iter()
                .map(|(k, v)| ((*k).to_owned(), v.iter().map(|s| (*s).to_owned()).collect()))
                .collect()
        };
        // DENY: default enables provider-fabric directly.
        let mut p = test_pkg("nv-stx-storage", meta(None), &[]);
        p.deps.push(fabric());
        p.features = feats(&[
            ("default", &["provider-fabric"]),
            ("provider-fabric", &["dep:nv-stx-fabric-transport"]),
        ]);
        assert!(!check_fabric_feature_sets(&ws(vec![p.clone()]), &l).ok());
        // DENY: generic reaches it through a chain and a dependency-feature form.
        p.features = feats(&[
            ("default", &[]),
            ("generic", &["rdma"]),
            ("rdma", &["nv-stx-fabric-transport?/x"]),
        ]);
        assert!(!check_fabric_feature_sets(&ws(vec![p.clone()]), &l).ok());
        // DENY: an unconditional edge, whatever the features say.
        let mut always = test_pkg("nv-stx-lb", meta(None), &["nv-stx-fabric-transport"]);
        always.features = feats(&[("default", &[])]);
        assert!(!check_fabric_feature_sets(&ws(vec![always]), &l).ok());
        // PRESERVE: the real lb and storage manifests pass, while their provider-fabric feature does enable the
        // provider (the detector is live on the real tables, so the pass is not vacuous).
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            assert!(real.features.contains_key("default") && real.features.contains_key("generic"));
            assert!(
                enables_fabric(&feature_closure(&real, "provider-fabric")),
                "{name}"
            );
            let f = check_fabric_feature_sets(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    #[test]
    fn ct_ws_37_kms_providers_custody_only() {
        let l = layers();
        let m = &l.kms_providers["nv-stx-cp-022-kms-adapters"].modules;
        assert!(
            kms_module_violations("use nv_stx_kms_core::custody::CustodyProvider;", m).is_empty()
        );
        assert!(!kms_module_violations("use nv_stx_kms_core::policy::Decision;", m).is_empty());
        assert!(!kms_module_violations("use nv_stx_kms_core::{custody, policy};", m).is_empty());
        let cp19 = ws(vec![test_pkg(
            "nv-stx-cp-019-tikv-metadata",
            meta(Some("static")),
            &["nv-stx-kms-core"],
        )]);
        assert!(!only_edges(&cp19, &l).ok());
        let cp22 = ws(vec![test_pkg(
            "nv-stx-cp-022-kms-adapters",
            meta(Some("static")),
            &["nv-stx-kms-core"],
        )]);
        assert!(only_edges(&cp22, &l).ok());
    }

    #[test]
    fn core_only_closure_rejects_provider_and_kernel_object_feature() {
        let l = layers();
        let w = ws(vec![
            test_pkg(
                "nv-stx-agent",
                json!({}),
                &["nv-stx-metadata", "nv-stx-kernel/object"],
            ),
            test_pkg(
                "nv-stx-metadata",
                json!({}),
                &["nv-stx-cp-019-tikv-metadata"],
            ),
            test_pkg("nv-stx-cp-019-tikv-metadata", meta(Some("static")), &[]),
            test_pkg("nv-stx-kernel", json!({}), &[]),
        ]);
        let f = only_edges(&w, &l);
        assert!(f.has("INV-WS-09: nv-stx-agent must never depend on nv-stx-cp-019-tikv-metadata (via nv-stx-metadata)"), "{f:?}");
        assert!(f.has("kernel feature object"));
    }
}
