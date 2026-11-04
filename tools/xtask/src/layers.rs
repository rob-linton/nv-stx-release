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
    /// may enable it. No normal or build edge, `[features]` entry or other owner feature may. Crate-visible since 0.49:
    /// `xtask dist`'s release audit refuses every key of this table in an artifact graph (INV-WS-15).
    pub(crate) fn dev_only_grants(&self) -> BTreeMap<String, Vec<String>> {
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
    // 4c. the core/plugin boundary: provider edges from artifacts stay optional, and nothing links a plugin (CT-WS-60)
    f.extend(check_core_plugin_boundary(ws, layers));
    // 4d. the provisional C ABI loader stays out of every artifact while OD-WS-04 is open (SEAM-16 CT-EXT-95)
    f.extend(check_cabi_prototype_absent(ws, layers));
    // 5. mint features, dev-only sealed features and kernel features
    f.extend(check_feature_grants(ws, layers));
    f.extend(check_dev_only_features(ws, layers));
    // 6. source-level rules
    for p in ws.pkgs.values() {
        let srcs = rust_sources(&p.dir.join("src"));
        // SEAM-02 INV-DM-32: kernel-only constructors, every target of every other package (examples and tests too,
        // since a feature-unified build compiles them all)
        let mut files = Vec::new();
        for sub in ["src", "examples", "tests", "benches"] {
            for (path, text) in rust_sources(&p.dir.join(sub)) {
                for e in kernel_only_constructor_violations(&p.name, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
                let rel = Path::new(&path)
                    .strip_prefix(&p.dir)
                    .map(|r| r.to_string_lossy().into_owned())
                    .unwrap_or_else(|_| path.clone());
                // SEAM-01 INV-WS-40: the buffer broker's sealed entry points, every target (CT-WS-66; SEAM-09 INV-TR-45)
                for e in buffer_seal_violations(&p.name, &rel, &text) {
                    f.err(format!("INV-WS-40: {path}: {e}"));
                }
                files.push((rel, text));
            }
        }
        // SEAM-02 INV-DM-32: the source half of the MintToken seal (SEAM-01 0.46, CT-WS-62)
        for (rel, text) in &files {
            for e in mint_seal_violations(&p.name, rel, text) {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
        }
        // SEAM-01 INV-WS-40: [mint.dev-only] constructors only in the owner and in its grantees' dev-only code (0.39)
        let test_only = test_only_src_files(&files);
        for (rel, text) in &files {
            for e in
                dev_only_constructor_violations(&p.name, rel, text, test_only.contains(rel), layers)
            {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
        }
        // SEAM-01 INV-WS-40: `include!` and `#[path]` targets of any extension are compiled, so the same scans read
        // them; a computed include, an out-of-package include in product code and a missing target are refused
        // (0.43, follow-up G)
        // each walked file's canonical path, with whether it is a dev target outside `src/` (tests, benches,
        // examples). A `src/` file's kind already comes from `test_only_src_files`, which follows `#[cfg(test)]` and
        // `#[path]` declarations and drops a file any product declaration reaches
        let scanned: BTreeMap<std::path::PathBuf, bool> = files
            .iter()
            .filter_map(|(rel, _)| {
                let dev = !rel.starts_with("src/");
                std::fs::canonicalize(p.dir.join(rel))
                    .ok()
                    .map(|c| (c, dev))
            })
            .collect();
        for (rel, text) in &files {
            let test = !rel.starts_with("src/") || test_only.contains(rel);
            let (reached, errs) = follow_includes(&p.dir, &p.dir.join(rel), text, !test);
            for e in errs {
                f.err(format!("INV-WS-40: {}: {rel}: {e}", p.name));
            }
            for (target, ttext) in &reached {
                let shown = target.display();
                let own = scanned.get(target);
                // the kernel-only scan does not depend on the file's kind, so a walked file is already covered
                if own.is_none() {
                    for e in kernel_only_constructor_violations(&p.name, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    // an included file is compiled as the includer's: read it under the includer's kind
                    for e in mint_seal_violations(&p.name, rel, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                    // an included file is read under the includer's location: only an include from the kernel's
                    // buffers module may carry a sealed buffer entry point
                    for e in buffer_seal_violations(&p.name, rel, ttext) {
                        f.err(format!("INV-WS-40: {shown} (included from {rel}): {e}"));
                    }
                }
                // a dev-only file pulled into product code is compiled as product, so it is read again under the
                // product rules (`#[path = "../tests/x.rs"]` from src/ must not carry a sealed constructor in)
                if own.is_some_and(|dev| !*dev || test) {
                    continue;
                }
                for e in dev_only_constructor_violations(&p.name, rel, ttext, test, layers) {
                    f.err(format!(
                        "INV-WS-40: {}: {shown} (included from {rel}): {e}",
                        p.name
                    ));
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

/// One `include!` or `#[path]` site of a source file (SEAM-01 0.43, follow-up G).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IncludeSite {
    /// A plain string literal (no escapes), resolved relative to the including file's directory.
    Literal(&'static str, String),
    /// Anything else (`concat!`, `env!`, a raw, byte or escaped string, a macro): check-layers cannot follow it.
    Computed(&'static str),
    /// A `use` that renames the `include` macro (`use std::include as x;`, also grouped): the sites are found by the
    /// name `include!`, so a renamed call escapes them (#509 review F1).
    Aliased,
    /// A `#[path]` inside an inline module block (`mod m { #[path = "f"] mod f; }`): rustc resolves it below the
    /// inline module's directory (the Reference's mod-rs rule), which check-layers does not model (#509 review F2).
    InlinePath,
}

/// The `include!` and `#[path]` (also `cfg_attr(…, path = …)`) sites of `raw`, found on the [`scan_code`] text so a
/// comment or string never counts; the argument is read from `raw` at the same byte offset (`scan_code` keeps
/// offsets). `include_str!` and `include_bytes!` are data, not code, and are not sites. A `use` renaming `include`
/// is [`IncludeSite::Aliased`], and a `#[path]` inside an inline module is [`IncludeSite::InlinePath`].
pub fn include_sites(raw: &str) -> Vec<IncludeSite> {
    let code = scan_code(raw);
    let inline = inline_mod_spans(&code);
    let mut out = Vec::new();
    for (pat, what) in [
        // no trailing `\s*`: the scanned text blanks the opening quote too, so the argument's start is found in `raw`
        (r"\binclude\s*!\s*[\(\[\{]", "include!"),
        (r"#\s*!?\s*\[\s*path\s*=", "#[path]"),
        (r"\bcfg_attr\s*\([^\]]*?\bpath\s*=", "#[path]"),
    ] {
        let Ok(re) = Regex::new(pat) else { continue };
        for m in re.find_iter(&code) {
            let inside = inline.iter().any(|&(s, e)| s < m.start() && m.start() < e);
            out.push(if what == "#[path]" && inside {
                IncludeSite::InlinePath
            } else {
                literal_at(raw, m.end(), what)
            });
        }
    }
    // `r#include` is already `  include` in the scanned text; `[^;]` spans a grouped, multi-line `use`
    if let Ok(re) = Regex::new(r"\buse\b[^;]*?\binclude\s+as\b") {
        out.extend(re.find_iter(&code).map(|_| IncludeSite::Aliased));
    }
    out
}

/// The byte spans of `code` (already stripped) inside an inline module block, as (opening brace, closing brace). An
/// unbalanced block runs to the end of the text (fail closed).
fn inline_mod_spans(code: &str) -> Vec<(usize, usize)> {
    let Ok(re) = Regex::new(r"\bmod\s+\w+\s*\{") else {
        return Vec::new();
    };
    let b = code.as_bytes();
    re.find_iter(code)
        .map(|m| {
            let open = m.end() - 1;
            let mut depth = 0usize;
            let mut end = b.len();
            for (k, &c) in b.iter().enumerate().skip(open) {
                match c {
                    b'{' => depth += 1,
                    b'}' => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = k;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            (open, end)
        })
        .collect()
}

fn literal_at(raw: &str, at: usize, what: &'static str) -> IncludeSite {
    let lit = raw
        .get(at..)
        .and_then(|r| r.trim_start().strip_prefix('"'))
        .and_then(|r| r.find('"').map(|end| (r, end)))
        .and_then(|(r, end)| {
            let (lit, after) = (r.get(..end)?, r.get(end + 1..)?.trim_start());
            let closed = after.starts_with([')', ']', '}', ',']);
            (closed && !lit.contains('\\') && !lit.is_empty()).then(|| lit.to_owned())
        });
    match lit {
        Some(l) => IncludeSite::Literal(what, l),
        None => IncludeSite::Computed(what),
    }
}

/// Follows the `include!`/`#[path]` targets of `file` (text `raw`) recursively and returns every reached file as
/// (canonical path, text), with the refusals: a computed site, a missing or unreadable target, and, when `product`,
/// a target outside `pkg_dir`. A reached file inherits `product` from the file that includes it (SEAM-01 0.43, INV-WS-40).
pub fn follow_includes(
    pkg_dir: &Path,
    file: &Path,
    raw: &str,
    product: bool,
) -> (Vec<(std::path::PathBuf, String)>, Vec<String>) {
    let mut reached = Vec::new();
    let mut errs = Vec::new();
    let root = std::fs::canonicalize(pkg_dir).unwrap_or_else(|_| pkg_dir.to_path_buf());
    let mut seen = BTreeSet::new();
    let mut stack = vec![(file.to_path_buf(), raw.to_owned())];
    while let Some((from, text)) = stack.pop() {
        let dir = from.parent().unwrap_or(Path::new(""));
        for site in include_sites(&text) {
            let (what, lit) = match site {
                IncludeSite::Computed(w) => {
                    errs.push(format!(
                        "a computed {w} in {}; check-layers cannot follow it, so the sealed-constructor scans cannot read its code",
                        from.display()
                    ));
                    continue;
                }
                // SEAM-01 INV-WS-40: both forms escape the follow, so product code may not use them (0.43, #509 F1,
                // F2); test code may, since no sealed-constructor rule reads it
                IncludeSite::Aliased => {
                    if product {
                        errs.push(format!(
                            "a renamed include macro (`use … include as …`) in product code {}; check-layers finds include sites by name, so it cannot follow the alias",
                            from.display()
                        ));
                    }
                    continue;
                }
                IncludeSite::InlinePath => {
                    if product {
                        errs.push(format!(
                            "a #[path] inside an inline module in product code {}; rustc resolves it below the inline module's directory, which check-layers does not model (fail closed)",
                            from.display()
                        ));
                    }
                    continue;
                }
                IncludeSite::Literal(w, l) => (w, l),
            };
            let Ok(target) = std::fs::canonicalize(dir.join(&lit)) else {
                errs.push(format!(
                    "{what} \"{lit}\" in {} names no readable file (fail closed)",
                    from.display()
                ));
                continue;
            };
            if product && !target.starts_with(&root) {
                errs.push(format!(
                    "{what} \"{lit}\" in product code {} reaches outside the package",
                    from.display()
                ));
                continue;
            }
            if !seen.insert(target.clone()) {
                continue;
            }
            match read(&target) {
                Ok(t) => {
                    reached.push((target.clone(), t.clone()));
                    stack.push((target, t));
                }
                Err(_) => errs.push(format!(
                    "{what} \"{lit}\" in {} names no readable file (fail closed)",
                    from.display()
                )),
            }
        }
    }
    (reached, errs)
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

/// The providers' layer (SEAM-01 §3.2): trusted providers a data service may host in process (MVP §20 L1416).
const PROVIDER_LAYER: &str = "L5";
/// The bucket plugins' layer (SEAM-01 §3.2): tenant-facing plugins, which run only as sandboxed workers.
const PLUGIN_LAYER: &str = "L6";

/// CT-WS-60, the core/plugin boundary (the operator's standing order of 3 November 2026: no plugin code drifts into
/// the core).
/// - R2: every normal dependency of an `[artifacts]` package on a provider (layer L5) is `optional = true`. The
///   selected profile decides what is linked, an unselected provider is physically absent (MVP L1342), and a
///   zero-provider build exists (the `ci` step "zero-provider build"). A dev or build edge links nothing into the
///   artifact, so R2 does not apply to it.
/// - R3: no first-party package depends on a plugin (layer L6), in any edge kind. Plugins run only as sandboxed
///   workers (SEAM-16 INV-EXT-01) and are never linked into another package.
///
/// R1 (no hardware or vendor library in the core) is two `[[forbidden]]` rows in `layers.toml`: the core
/// (transitive), and the data services lb, storage and kms (direct edges only, since their optional provider edges
/// reach vendor code through the provider).
fn check_core_plugin_boundary(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    for p in ws.pkgs.values() {
        for d in p.deps.iter().filter(|d| d.first_party) {
            let to_layer = layers.layer_of(&d.name);
            // SEAM-01 INV-WS-60: a plugin is never linked into another package
            if to_layer == Some(PLUGIN_LAYER) {
                f.err(format!(
                    "INV-WS-60: {} depends on plugin {}; plugins run only as sandboxed workers and are never linked \
                     (SEAM-16 INV-EXT-01, CT-WS-60)",
                    p.name, d.name
                ));
            }
            // SEAM-01 INV-WS-60: an artifact's provider edges are optional, so a zero-provider build exists
            if layers.artifacts.contains_key(&p.name)
                && to_layer == Some(PROVIDER_LAYER)
                && d.kind == DepKind::Normal
                && !d.optional
            {
                f.err(format!(
                    "INV-WS-60: {} depends on provider {} unconditionally; a provider is linked only through an \
                     optional dependency behind a feature, so an unselected provider is physically absent (MVP L1342, \
                     CT-WS-60)",
                    p.name, d.name
                ));
            }
        }
    }
    f
}

/// The feature of `nv-stx-extension` that compiles the provisional `CAbiModule` loader (SEAM-16 0.19, SEAM-01 0.47).
const CABI_PROTOTYPE: &str = "cabi-prototype";

/// SEAM-16 CT-EXT-95: while SEAM-01 OD-WS-04 / SEAM-16 OD-EXT-03 are open, the provisional C ABI loader is test
/// tooling. No `[artifacts]` package enables `nv-stx-extension/cabi-prototype`, neither on its dependency edge nor
/// through any of its own features (`<dep>/cabi-prototype` or `<dep>?/cabi-prototype`, whatever the dependency key, so
/// a renamed edge is caught too). And no other feature of `nv-stx-extension` itself chains to `cabi-prototype`: the
/// services enable `gate` and `full`, so `full = ["gate", "cabi-prototype"]` would put the loader into storage with no
/// artifact naming it. Every chain has a last link that names `cabi-prototype` directly, so the direct check suffices.
fn check_cabi_prototype_absent(ws: &Workspace, layers: &Layers) -> Findings {
    let mut f = Findings::default();
    let forwards = |v: &str| {
        v.strip_suffix(CABI_PROTOTYPE)
            .is_some_and(|head| head.ends_with('/'))
    };
    if let Some(ext) = ws.pkgs.get("nv-stx-extension") {
        for (feat, vals) in ext.features.iter().filter(|(k, _)| *k != CABI_PROTOTYPE) {
            if vals.iter().any(|v| v == CABI_PROTOTYPE) {
                f.err(format!(
                    "SEAM-16 CT-EXT-95: nv-stx-extension feature `{feat}` enables {CABI_PROTOTYPE}; the provisional \
                     C ABI loader stays a feature of its own, which no other feature enables, while OD-WS-04 / \
                     OD-EXT-03 are open"
                ));
            }
        }
    }
    for p in ws
        .pkgs
        .values()
        .filter(|p| layers.artifacts.contains_key(&p.name))
    {
        // SEAM-01 INV-WS-60 OD-WS-04: the provider artifact form is undecided, so no release graph presumes cdylib
        if p.deps.iter().any(|d| {
            d.name == "nv-stx-extension"
                && d.kind == DepKind::Normal
                && d.features.iter().any(|x| x == CABI_PROTOTYPE)
        }) {
            f.err(format!(
                "SEAM-16 CT-EXT-95: {} enables nv-stx-extension/{CABI_PROTOTYPE} on its dependency edge; the \
                 provisional C ABI loader is test tooling while OD-WS-04 / OD-EXT-03 are open",
                p.name
            ));
        }
        for (feat, vals) in &p.features {
            if vals.iter().any(|v| forwards(v)) {
                f.err(format!(
                    "SEAM-16 CT-EXT-95: {} feature `{feat}` enables nv-stx-extension/{CABI_PROTOTYPE}; the \
                     provisional C ABI loader is test tooling while OD-WS-04 / OD-EXT-03 are open",
                    p.name
                ));
            }
        }
    }
    f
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
    let sealed = layers.dev_only_grants();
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
            // SEAM-01 INV-WS-09: a kernel feature sealed by [mint.dev-only] (0.39: `test-doubles`) is left to
            // `check_dev_only_features`, whose rule is stricter (listed dev edges only); every other one is checked here
            if dep == "nv-stx-kernel"
                && !sealed.contains_key(&format!("{dep}/{feat}"))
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
/// may never construct `ResolvedVersion`/`ObjectVersionIdentity`/`CapabilityBinding` (CT-WS-23).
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
    if let Ok(re) = Regex::new(
        r"\b(ResolvedVersion|ObjectVersionIdentity|CapabilityBinding)\s*::\s*[a-z_]+\s*\(",
    ) {
        for c in re.captures_iter(&code) {
            v.push(format!(
                "{pkg} constructs {} (kernel-only, INV-DM-32)",
                &c[1]
            ));
        }
    }
    v
}

/// The test-only constructors of each `[mint.dev-only]` sealed feature (SEAM-01 0.39, §3.5, INV-WS-40), as (feature,
/// type, associated function): the constructor the feature exposes. The edge seal alone is not enough: once a
/// grantee's `[dev-dependencies]` enable the feature, Cargo unifies it into every crate of a build that also compiles
/// that grantee's tests (`cargo test --workspace`, `cargo check -p nv-stx-lb -p nv-stx-storage --tests`), so product
/// code naming the constructor would compile there and only fail in a lone or `dist` build (#463 review, nv-stx7,
/// 3 November 2026). Every sealed feature needs a row here (`ct_ws_23_every_dev_only_seal_has_a_call_site_rule`), and
/// since 0.49 a row names its constructor, so a seal whose constructor is not `for_test` (`BedCa::new`) is scanned
/// under its own name rather than vacuously for a `for_test` that does not exist.
pub const DEV_ONLY_CONSTRUCTORS: &[(&str, &str, &str)] = &[
    ("nv-stx-metadata/test-doubles", "MetadataScope", "for_test"),
    (
        "nv-stx-kernel/test-doubles",
        "AuthenticatedNamespaceAuthority",
        "for_test",
    ),
    // since SEAM-01 0.49: D9-0's session peer, behind the same kernel feature (D36 D9-1 plan §2.3)
    (
        "nv-stx-kernel/test-doubles",
        "AuthenticatedPeer",
        "for_test",
    ),
    (
        "nv-stx-cp-019-tikv-metadata/test-doubles",
        "LbAdapterFixture",
        "for_test",
    ),
    // since SEAM-01 0.49: the bed tests' scratch CA (SEAM-13 §3.15a), whose only constructor is `new`
    ("nv-stx-identity/bed-test-pki", "BedCa", "new"),
];

/// Whether `rel` (a path relative to its package directory) is a dev-only target: integration tests, benches and
/// examples are compiled only with `[dev-dependencies]`.
fn is_dev_target(rel: &str) -> bool {
    ["tests/", "benches/", "examples/"]
        .iter()
        .any(|d| rel.starts_with(d))
}

/// The byte spans of `code` (already stripped of comments and literals) covered by an inline `#[cfg(test)]` item:
/// the attribute, any further attributes, and the item up to its matching closing brace. An attribute that reaches a
/// `;` first (an out-of-line `mod x;`) covers no span here; `test_only_src_files` follows those.
fn cfg_test_spans(code: &str) -> Vec<(usize, usize)> {
    let Ok(re) = Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]") else {
        return Vec::new();
    };
    let b = code.as_bytes();
    let mut spans = Vec::new();
    for m in re.find_iter(code) {
        let mut i = m.end();
        // skip further attributes `#[...]`
        loop {
            while i < b.len() && b[i].is_ascii_whitespace() {
                i += 1;
            }
            if i < b.len() && b[i] == b'#' {
                while i < b.len() && b[i] != b']' {
                    i += 1;
                }
                i += 1;
            } else {
                break;
            }
        }
        let Some(open) = b[i.min(b.len())..]
            .iter()
            .position(|&c| c == b'{' || c == b';')
            .map(|p| i + p)
        else {
            continue;
        };
        if b[open] != b'{' {
            continue;
        }
        let mut depth = 0usize;
        let mut end = None;
        for (k, &c) in b.iter().enumerate().skip(open) {
            match c {
                b'{' => depth += 1,
                b'}' => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        end = Some(k);
                        break;
                    }
                }
                _ => {}
            }
        }
        // an unbalanced item covers nothing (fail closed)
        if let Some(end) = end {
            spans.push((m.start(), end));
        }
    }
    spans
}

/// The `src/` files of one package that only `#[cfg(test)]` builds compile: the targets of `#[cfg(test)] mod x;`
/// declarations (with or without `#[path = "..."]`), and every file below such a module, minus any file that a
/// declaration without `#[cfg(test)]` also reaches (a product build compiles it). `files` are (path relative to the
/// package directory, raw source). Declarations are found in stripped code, so a commented-out `#[cfg(test)] mod x;`
/// marks nothing. An unresolvable declaration (an inline parent module, an unusual `#[path]`) marks nothing either,
/// so its file stays product code (fail closed).
pub fn test_only_src_files(files: &[(String, String)]) -> BTreeSet<String> {
    let Ok(re) = Regex::new(
        r"((?:#\s*\[[^\]]*\]\s*)*)(?:pub(?:\s*\([^)]*\))?\s+)?\bmod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;",
    ) else {
        return BTreeSet::new();
    };
    let Ok(cfg_test) = Regex::new(r"#\s*\[\s*cfg\s*\(\s*test\s*\)\s*\]") else {
        return BTreeSet::new();
    };
    let Ok(path_re) = Regex::new(r#"path\s*=\s*"([^"]+)""#) else {
        return BTreeSet::new();
    };
    // (declaring file, under #[cfg(test)], target candidates)
    let mut decls: Vec<(String, bool, Vec<String>)> = Vec::new();
    for (rel, raw) in files.iter().filter(|(r, _)| r.starts_with("src/")) {
        let code = strip_rust_noncode(raw);
        let p = Path::new(rel);
        let dir = p.parent().unwrap_or(Path::new(""));
        let fname = p.file_name().and_then(|s| s.to_str()).unwrap_or_default();
        let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        let mod_dir = if ["lib.rs", "main.rs", "mod.rs"].contains(&fname) {
            dir.to_path_buf()
        } else {
            dir.join(stem)
        };
        for c in re.captures_iter(&code) {
            let (Some(attrs), Some(name)) = (c.get(1), c.get(2)) else {
                continue;
            };
            let is_test = cfg_test.is_match(attrs.as_str());
            // the attribute text is read from the raw source at the same offsets (stripping keeps byte positions)
            let raw_attrs = raw.get(attrs.start()..attrs.end()).unwrap_or_default();
            let targets: Vec<String> = match path_re.captures(raw_attrs).and_then(|pc| pc.get(1)) {
                Some(pv) => vec![dir.join(pv.as_str()).to_string_lossy().into_owned()],
                None => {
                    let n = name.as_str();
                    vec![
                        mod_dir
                            .join(format!("{n}.rs"))
                            .to_string_lossy()
                            .into_owned(),
                        mod_dir
                            .join(n)
                            .join("mod.rs")
                            .to_string_lossy()
                            .into_owned(),
                    ]
                }
            };
            decls.push((rel.clone(), is_test, targets));
        }
    }
    let direct: BTreeSet<String> = decls
        .iter()
        .filter(|d| d.1)
        .flat_map(|d| d.2.iter().cloned())
        .collect();
    // the file itself, or a module file of one of its ancestor directories (`a.rs` or `a/mod.rs` for `a/...`)
    let below_test = |r: &str| {
        direct.contains(r)
            || Path::new(r).ancestors().skip(1).any(|a| {
                let a_str = a.to_string_lossy();
                direct.contains(&format!("{a_str}.rs"))
                    || direct.contains(&format!("{a_str}/mod.rs"))
            })
    };
    // a plain `mod x;` reaches product builds only when its declaring file is itself product code
    let product: BTreeSet<String> = decls
        .iter()
        .filter(|d| !d.1 && !below_test(&d.0))
        .flat_map(|d| d.2.iter().cloned())
        .collect();
    files
        .iter()
        .map(|(r, _)| r)
        .filter(|r| r.starts_with("src/") && !product.contains(*r) && below_test(r))
        .cloned()
        .collect()
}

/// SEAM-01 INV-WS-40 (0.39): where `pkg` may name a `[mint.dev-only]` constructor (the row's `<Type>::<ctor>`, 0.49;
/// `for_test` for every seal but `BedCa::new`). The owner may
/// anywhere (its own definition and tests). A grantee may only in dev-only code: `tests/`, `benches/`, `examples/`, a
/// test-only `src/` file, or an inline `#[cfg(test)]` item. Every other package may never. Renaming the type (`Type
/// as X`, `type X = Type`) is refused outside the owner, because a renamed path escapes the scan. `rel` is the file's
/// path relative to the package directory.
pub fn dev_only_constructor_violations(
    pkg: &str,
    rel: &str,
    src: &str,
    test_only_file: bool,
    layers: &Layers,
) -> Vec<String> {
    let grants = layers.dev_only_grants();
    let code = scan_code(src);
    let spans = cfg_test_spans(&code);
    let mut v = Vec::new();
    for (sealed, ty, ctor) in DEV_ONLY_CONSTRUCTORS {
        let owner = sealed.split_once('/').map_or(*sealed, |(o, _)| o);
        if pkg == owner {
            continue;
        }
        let granted = grants
            .get(*sealed)
            .is_some_and(|g| g.iter().any(|x| x == pkg));
        if renames(&code, ty) {
            v.push(format!(
                "{pkg} renames {ty}; the {sealed} constructor is checked by name, so no alias is allowed"
            ));
        }
        // every route to the constructor: the type's path, a qualified path, an `impl … for` the type (`Self::`), and a
        // macro metavariable (`$t::ctor`, `<$t>::ctor`), whose type the scan cannot see (#463 review F2). SEAM-01 0.49:
        // the row's own constructor, never a hardwired `for_test`
        let mut sites = sealed_ctor_sites(&code, ty, ctor);
        sites.extend(
            metavar_ctor_sites(&code, ctor)
                .into_iter()
                .map(|s| (s, "a macro metavariable")),
        );
        for (at, form) in sites {
            let in_test = is_dev_target(rel)
                || test_only_file
                || spans.iter().any(|&(s, e)| s <= at && at <= e);
            if !granted || !in_test {
                v.push(format!(
                    "{pkg} reaches {ty}::{ctor} ({form}) outside dev-only code ({sealed}: only the tests, \
                     benches and examples of {:?}, and #[cfg(test)] code)",
                    grants.get(*sealed).cloned().unwrap_or_default()
                ));
            }
        }
    }
    v
}

/// The byte offsets in `code` (stripped of comments and literals) of every route to the associated function `ctor` of
/// the sealed type `ty`, with the form found (SEAM-01 0.39, INV-WS-40; SEAM-02 INV-DM-32; #463 review F2/F3):
/// `Ty::ctor` with or without a call (a function pointer reaches it too), a qualified path `<path::Ty as Tr>::ctor`,
/// and `impl … for Ty`, whose `Self::ctor` names no type. A metavariable route is [`metavar_ctor_sites`].
fn sealed_ctor_sites(code: &str, ty: &str, ctor: &str) -> Vec<(usize, &'static str)> {
    // the constructor's name, or a macro metavariable or repetition standing in for it (`Ty::$c`, #463 review F4)
    let name = format!(r"(?:{ctor}\b|\$\s*[A-Za-z_(])");
    let forms = [
        ("a path", format!(r"\b{ty}\s*::\s*{name}")),
        (
            "a qualified path",
            format!(r"<\s*(?:[A-Za-z0-9_]+\s*::\s*)*{ty}\b[^<>]*>\s*::\s*{name}"),
        ),
        (
            "an impl for the type",
            format!(r"\bimpl\b[^{{;]*\bfor\s+(?:[A-Za-z0-9_]+\s*::\s*)*{ty}\b"),
        ),
    ];
    let mut out = Vec::new();
    for (form, pat) in forms {
        if let Ok(re) = Regex::new(&pat) {
            out.extend(re.find_iter(code).map(|m| (m.start(), form)));
        }
    }
    out
}

/// The offsets of `$t::ctor` and `<$t>::ctor` (a macro metavariable followed by `ctor`): the type is chosen at the call
/// site, out of the scan's sight, so a sealed constructor is never reached through one (#463 review F2).
fn metavar_ctor_sites(code: &str, ctor: &str) -> Vec<usize> {
    Regex::new(&format!(
        r"\$\s*[A-Za-z_][A-Za-z0-9_]*\s*(?:[^<>()\[\]{{}};]*>)?\s*::\s*{ctor}\b"
    ))
    .map(|re| re.find_iter(code).map(|m| m.start()).collect())
    .unwrap_or_default()
}

/// The text the constructor scans read: [`strip_rust_noncode`] (comments and literals blanked), then every raw
/// identifier prefix `r#` blanked, so `RequestContext::r#mint` reads as `RequestContext::mint` (#463 review F5). Raw
/// strings are already blanked, so a remaining `r#` before an identifier is a raw identifier. Byte offsets are kept
/// (two spaces for two bytes), so `#[cfg(test)]` spans computed on this text line up.
fn scan_code(src: &str) -> String {
    let code = strip_rust_noncode(src);
    Regex::new(r"\br#([A-Za-z_])")
        .map(|re| re.replace_all(&code, "  $1").into_owned())
        .unwrap_or(code)
}

/// Whether `code` renames `ty` (`Ty as X`, `type X = Ty`): a renamed path escapes a name scan.
fn renames(code: &str, ty: &str) -> bool {
    Regex::new(&format!(
        r"\b{ty}\s+as\b|\btype\s+[A-Za-z_][A-Za-z0-9_]*\s*(?:<[^>]*>)?\s*=\s*[A-Za-z0-9_:]*\b{ty}\b"
    ))
    .is_ok_and(|re| re.is_match(code))
}

/// The kernel-only constructors of SEAM-02 (INV-DM-32, OD-DM-17; CT-DM-12), as (type, associated function).
pub const KERNEL_ONLY_CONSTRUCTORS: &[(&str, &str)] = &[
    ("RequestContext", "mint"),
    ("RequestContext", "with_resolved"),
    ("ResolvedVersion", "new"),
    ("ObjectVersionIdentity", "new"),
    // since SEAM-02 0.22 (D36 D4a), the capability binding; bytes decode only to `CapabilityBindingClaim`
    ("CapabilityBinding", "new"),
];

/// The kernel-only constructors of SEAM-02 (INV-DM-32, OD-DM-17; CT-DM-12): `RequestContext::mint`,
/// `RequestContext::with_resolved`, `ResolvedVersion::new`, `ObjectVersionIdentity::new` and (0.22)
/// `CapabilityBinding::new`. Their `mint-context` /
/// `mint-ids` cfg gate is not a seal: the kernel enables both features on `nv-stx-types`, and Cargo feature unification
/// then compiles them into every crate whose graph contains the kernel (lb, storage, agent, kms). This static scan, run
/// over every package except `nv-stx-kernel` and `nv-stx-types` (#360 review, 2 November 2026), is a second fence; since
/// SEAM-01 0.46 the structural seal is the `&MintToken` parameter (`mint_seal_violations`, CT-WS-62). Since
/// SEAM-01 0.39 (#463 review F3) it refuses every route, not only a direct call: a path with or without a call, a
/// qualified path, an `impl … for` the type (its `Self::`), a rename of the type, and `::mint`, `::with_resolved` or
/// `::new` on a macro metavariable.
pub fn kernel_only_constructor_violations(pkg: &str, src: &str) -> Vec<String> {
    if pkg == "nv-stx-kernel" || pkg == "nv-stx-types" {
        return Vec::new();
    }
    let code = scan_code(src);
    // one finding per route and constructor (an `impl … for RequestContext` is one finding, not one per constructor)
    let mut v = BTreeSet::new();
    for (ty, ctor) in KERNEL_ONLY_CONSTRUCTORS {
        for (_, form) in sealed_ctor_sites(&code, ty, ctor) {
            let what = if form == "an impl for the type" {
                format!(
                    "{pkg} implements a trait for {ty}, whose Self:: reaches its kernel-only constructors"
                )
            } else {
                format!("{pkg} calls {ty}::{ctor} ({form}; kernel-only, INV-DM-32)")
            };
            v.insert(what);
        }
        if renames(&code, ty) {
            v.insert(format!(
                "{pkg} renames {ty}; its kernel-only constructors are checked by name (INV-DM-32)"
            ));
        }
    }
    // the method form of `with_resolved`
    if Regex::new(r"\.\s*with_resolved\s*\(").is_ok_and(|re| re.is_match(&code)) {
        v.insert(format!(
            "{pkg} calls RequestContext::with_resolved (kernel-only, INV-DM-32)"
        ));
    }
    // a macro metavariable hides the type, so `$t::new` is refused too (#463 review F3; no first-party macro uses it)
    for ctor in ["mint", "with_resolved", "new"] {
        if !metavar_ctor_sites(&code, ctor).is_empty() {
            v.insert(format!(
                "{pkg} calls ::{ctor} on a macro metavariable; a kernel-only constructor could hide behind it (INV-DM-32)"
            ));
        }
    }
    v.into_iter().collect()
}

/// The packages that may name the SEAM-02 mint seal (0.27): the type's re-exporter and its only caller. The manifest
/// edge is confined by `dependency-policy.toml` `[first-party.confined]` (check-deps, INV-WS-57); these source rules
/// close what an edge rule cannot see.
pub const MINT_SEAL_HOLDERS: &[&str] = &["nv-stx-types", "nv-stx-kernel"];

/// SEAM-02 0.27 (INV-DM-32), SEAM-01 0.46: the source half of the `MintToken` seal, for one file of `pkg` at `rel`
/// (package-relative). Four rules:
/// - no package other than [`MINT_SEAL_HOLDERS`] names `MintToken` or `nv_stx_mint_seal` at all. A zero-sized token
///   could be forged with `transmute(())` or `mem::zeroed` in an unsafe-allowlisted module; naming the type is refused
///   everywhere outside the holders, and calling a kernel-only constructor stays refused by
///   [`kernel_only_constructor_violations`];
/// - `nv-stx-types` product code (`src/`) re-exports only `nv_stx_mint_seal::MintToken`, never the crate, a glob or
///   `token`, and never calls `token`;
/// - `nv-stx-kernel` product code re-exports neither the seal crate nor `MintToken`;
/// - no public `nv-stx-kernel` item (fn, const, static, type alias or field) returns or holds a `MintToken`: the
///   kernel's token is `pub(crate)`.
///
/// The seal crate itself (`nv-stx-mint-seal`) defines the type and is exempt; nothing else is.
pub fn mint_seal_violations(pkg: &str, rel: &str, src: &str) -> Vec<String> {
    let code = scan_code(src);
    let has = |pat: &str| Regex::new(pat).is_ok_and(|re| re.is_match(&code));
    let mut v = Vec::new();
    if pkg == "nv-stx-mint-seal" {
        return v;
    }
    if !MINT_SEAL_HOLDERS.contains(&pkg) {
        if has(r"\bMintToken\b") {
            v.push(format!(
                "{pkg} names MintToken; only {MINT_SEAL_HOLDERS:?} may (SEAM-02 INV-DM-32, the mint seal)"
            ));
        }
        if has(r"\bnv_stx_mint_seal\b") {
            v.push(format!(
                "{pkg} names nv_stx_mint_seal; only {MINT_SEAL_HOLDERS:?} may (SEAM-02 INV-DM-32)"
            ));
        }
        return v;
    }
    if !rel.starts_with("src/") {
        return v; // the holders' own tests may take a token
    }
    if pkg == "nv-stx-types" {
        let Ok(re) = Regex::new(r"\bpub\s+use\s+(?:::)?nv_stx_mint_seal\b[^;]*;") else {
            return v;
        };
        for m in re.find_iter(&code) {
            let s: String = m.as_str().split_whitespace().collect();
            if s != "pubusenv_stx_mint_seal::MintToken;" {
                v.push(format!(
                    "nv-stx-types re-exports `{}`; only `pub use nv_stx_mint_seal::MintToken;` is allowed (INV-DM-32)",
                    m.as_str()
                ));
            }
        }
        if has(r"\bnv_stx_mint_seal\s*::\s*(?:\{[^}]*)?\btoken\b") {
            v.push(
                "nv-stx-types calls nv_stx_mint_seal::token; only the kernel may (INV-DM-32)"
                    .to_owned(),
            );
        }
    }
    if pkg == "nv-stx-kernel" {
        if has(r"\bpub\s+use\s+[^;]*\b(?:nv_stx_mint_seal|MintToken)\b") {
            v.push("nv-stx-kernel re-exports the mint seal or MintToken (INV-DM-32)".to_owned());
        }
        if has(r"\bpub\s+(?:const|static|fn|type)\b[^;{=]*\bMintToken\b")
            || has(r"\bpub\s+(?:const|static)\s+[A-Za-z_][A-Za-z0-9_]*\s*:[^=;]*\bMintToken\b")
            || has(r"\bpub\s+[a-z_][a-z0-9_]*\s*:\s*[^,;)]*\bMintToken\b")
        {
            v.push(
                "a public nv-stx-kernel item returns or holds a MintToken; the kernel's token is pub(crate) (INV-DM-32)"
                    .to_owned(),
            );
        }
    }
    v
}

/// The buffer broker's sealed entry points (SEAM-09 0.12 §3.4; SEAM-01 INV-WS-40, CT-WS-66), as (what, pattern over
/// [`scan_code`] text). `nv-stx-transport/mint` exposes them, and the kernel's `buffers` feature enables it, so feature
/// unification compiles them into every crate whose graph links the kernel with `buffers` (lb, storage, object-io): the
/// cfg gate is not a seal and this scan is. Each is matched by its name, so an imported or re-exported path is caught at
/// the `use` and at the call alike; the module `mint` is matched on any path segment after it (`mint::mint`,
/// `mint::{..}`, `mint::*`), but not on a turbofish (`mint::<K>`, the kernel's SEAM-02 ID minter `ids::mint`), and a
/// rename (`mint as x`) is refused.
pub const BUFFER_SEALED_SITES: &[(&str, &str)] = &[
    ("verify::seal_record", r"\bseal_record\b"),
    ("TypedBuf::set_written", r"\bset_written\b"),
    ("the mint module", r"\bmint\s*::\s*[A-Za-z_{*]"),
    ("a rename of mint", r"\bmint\s+as\b"),
];

/// SEAM-01 INV-WS-40 (CT-WS-66; SEAM-09 INV-TR-45): only `nv-stx-transport` (the owner) and the kernel's
/// `resources::buffers` module (`src/resources/buffers/`, the broker and `HostLease::into_verified`) may reach the
/// broker's sealed entry points: the record verifier `verify::seal_record`, the constructor `mint::mint` and the write
/// count `TypedBuf::set_written`. Every target counts (tests and examples too: a feature-unified build compiles them),
/// and the rest of the kernel is refused like any other package. `rel` is the file's path relative to the package
/// directory.
pub fn buffer_seal_violations(pkg: &str, rel: &str, src: &str) -> Vec<String> {
    if pkg == "nv-stx-transport"
        || (pkg == "nv-stx-kernel" && rel.starts_with("src/resources/buffers/"))
    {
        return Vec::new();
    }
    let code = scan_code(src);
    let mut v = BTreeSet::new();
    for (what, pat) in BUFFER_SEALED_SITES {
        if Regex::new(pat).is_ok_and(|re| re.is_match(&code)) {
            v.insert(format!(
                "{pkg} reaches {what}: the buffer broker's sealed entry points are the kernel's resources::buffers \
                 only (SEAM-09 INV-TR-45)"
            ));
        }
    }
    v.into_iter().collect()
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
        // CP-019 owns a sealed feature too since 0.42 (LbAdapterFixture); the owner declares it, as the real one does
        cp019.features.insert("test-doubles".into(), vec![]);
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

    /// CT-WS-23 (SEAM-01 0.39, D36 S2b-2 B1): `nv-stx-kernel/test-doubles` (`AuthenticatedNamespaceAuthority::for_test`)
    /// is sealed to the `[dev-dependencies]` of nv-stx-storage and nv-stx-object-io, and `[kernel-features]`
    /// (INV-WS-09) leaves a sealed kernel feature to the dev-only rule and still refuses every unsealed one.
    #[test]
    fn ct_ws_23_kernel_test_doubles_are_sealed_and_exempt_from_kernel_features() {
        const SEALED: &str = "nv-stx-kernel/test-doubles";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec![
                "nv-stx-storage".to_owned(),
                "nv-stx-object-io".to_owned()
            ])
        );
        let kernel = || {
            let mut p = test_pkg("nv-stx-kernel", json!({}), &["nv-stx-types"]);
            for feat in ["object", "keys", "buffers", "test-doubles"] {
                p.features.insert(feat.into(), vec![]);
            }
            p
        };
        // `pkg` with its product edge `nv-stx-kernel/<normal>` and a [dev-dependencies] edge `nv-stx-kernel/<dev>`
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        let both = |w: &Workspace| {
            let mut f = check_feature_grants(w, &l);
            f.extend(check_dev_only_features(w, &l));
            f
        };
        // PRESERVE: storage (listed in [kernel-features]) and object-io (not listed) enable it on their dev edges
        let ok = ws(vec![
            kernel(),
            with_dev(
                "nv-stx-storage",
                "nv-stx-kernel/object,keys,buffers",
                SEALED,
            ),
            with_dev("nv-stx-object-io", "nv-stx-kernel/object", SEALED),
        ]);
        let f = both(&ok);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's normal edge, an unlisted package's dev edge (lb, and the agent whose [kernel-features] is
        // empty), and a [features] entry naming it are each refused by the dev-only rule
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-kernel/object,test-doubles"],
        )
        .deps;
        let mut feature_entry = test_pkg("nv-stx-object-io", json!({}), &["nv-stx-kernel"]);
        feature_entry
            .features
            .insert("testing".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            (
                "lb dev edge",
                with_dev("nv-stx-lb", "nv-stx-kernel/keys", SEALED),
            ),
            (
                "agent dev edge",
                with_dev("nv-stx-agent", "nv-stx-kernel", SEALED),
            ),
            ("object-io [features] entry", feature_entry),
        ] {
            let bad = ws(vec![kernel(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // DENY: an unsealed kernel feature outside storage's [kernel-features] list is still INV-WS-09, on a dev edge
        // as on a normal one (the exemption covers sealed features only)
        for kind in [DepKind::Dev, DepKind::Normal] {
            let mut p = test_pkg("nv-stx-storage", json!({}), &["nv-stx-kernel/hazmat"]);
            p.deps[0].kind = kind;
            let bad = ws(vec![kernel(), p]);
            assert!(check_feature_grants(&bad, &l).has("INV-WS-09"), "{kind:?}");
        }
    }

    /// CT-WS-23 (SEAM-01 0.39): the call-site table and `[mint.dev-only]` name the same sealed features, so a new seal
    /// without a call-site rule fails here (an edge seal alone leaks through feature unification, #463 review).
    ///
    /// Since 0.49 each row names its constructor, and the second oracle is the owner's source: the row's constructor
    /// must be an associated function of the row's type there (`impl Type { … fn ctor( … }`). A row naming a
    /// constructor the type does not have (`BedCa::for_test`) would scan for nothing: a vacuous seal.
    #[test]
    fn ct_ws_23_every_dev_only_seal_has_a_call_site_rule() {
        let sealed: BTreeSet<String> = layers().dev_only_grants().into_keys().collect();
        let ruled: BTreeSet<String> = DEV_ONLY_CONSTRUCTORS
            .iter()
            .map(|(s, _, _)| (*s).to_owned())
            .collect();
        assert_eq!(sealed, ruled);
        assert!(sealed.contains("nv-stx-kernel/test-doubles"));
        assert!(sealed.contains("nv-stx-identity/bed-test-pki"));
        // the owners' sources, read independently of the table
        let sources: &[(&str, &str)] = &[
            (
                "MetadataScope",
                include_str!("../../../crates/nv-stx-metadata/src/authority.rs"),
            ),
            (
                "AuthenticatedNamespaceAuthority",
                include_str!("../../../crates/nv-stx-kernel/src/authority.rs"),
            ),
            (
                "AuthenticatedPeer",
                include_str!("../../../crates/nv-stx-kernel/src/authority.rs"),
            ),
            (
                "LbAdapterFixture",
                include_str!("../../../providers/cp-019-tikv-metadata/src/test_doubles.rs"),
            ),
            (
                "BedCa",
                include_str!("../../../crates/nv-stx-identity/src/cert/bed_pki.rs"),
            ),
        ];
        // the inherent impl block of `ty` (from `impl Ty {` to the first column-0 `}`)
        let inherent = |src: &'static str, ty: &str| -> Option<&'static str> {
            let start = src.find(&format!("\nimpl {ty} {{\n"))?;
            let body = &src[start..];
            Some(&body[..body.find("\n}\n").unwrap_or(body.len())])
        };
        let has_ctor = |ty: &str, ctor: &str| {
            sources
                .iter()
                .filter(|(t, _)| *t == ty)
                .filter_map(|(_, src)| inherent(src, ty))
                .any(|block| block.contains(&format!("fn {ctor}(")))
        };
        for (sealed, ty, ctor) in DEV_ONLY_CONSTRUCTORS {
            assert!(has_ctor(ty, ctor), "{sealed}: {ty} has no fn {ctor}");
        }
        // DENY (falsification of the oracle): the vacuous row this table once risked is caught
        assert!(!has_ctor("BedCa", "for_test"));
        assert!(!has_ctor("AuthenticatedPeer", "new"));
    }

    /// CT-WS-23 (SEAM-01 0.49, D36 D9-1 plan §2.3): `AuthenticatedPeer::for_test` (D9-0) sits behind the sealed
    /// `nv-stx-kernel/test-doubles` and now has its own call-site row. PRESERVE: the kernel, storage's `tests/` and a
    /// storage `#[cfg(test)]` item (D9-1's `exec/tests.rs` is one). DENY: storage product code, nv-stx-lb's tests (not a
    /// grantee), object-io product code (a grantee), and a rename.
    #[test]
    fn ct_ws_23_kernel_peer_for_test_is_sealed() {
        const PEER: &str = "let p = AuthenticatedPeer::for_test(lb, namespaces);\n";
        let l = layers();
        let check = |pkg: &str, rel: &str, src: &str| {
            dev_only_constructor_violations(pkg, rel, src, false, &l)
        };
        let in_cfg_test = format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {PEER} }}\n}}\n");
        for (pkg, rel, src) in [
            ("nv-stx-kernel", "src/authority.rs", PEER.to_owned()),
            ("nv-stx-storage", "tests/exec.rs", PEER.to_owned()),
            ("nv-stx-storage", "src/exec.rs", in_cfg_test),
            ("nv-stx-object-io", "tests/engine.rs", PEER.to_owned()),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        for (pkg, rel, src) in [
            ("nv-stx-storage", "src/exec.rs", PEER),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "let f = AuthenticatedPeer::for_test;",
            ),
            ("nv-stx-lb", "tests/gateway.rs", PEER),
            ("nv-stx-object-io", "src/engine.rs", PEER),
            (
                "nv-stx-storage",
                "tests/alias.rs",
                "use nv_stx_kernel::authority::AuthenticatedPeer as P;\n",
            ),
        ] {
            let v = check(pkg, rel, src);
            assert!(
                v.iter().any(|e| e.contains("AuthenticatedPeer")),
                "{pkg} {rel}: {v:?}"
            );
        }
    }

    /// CT-WS-23 (SEAM-01 0.49, D36 D9-1 plan §2.3; #576's follow-up): `nv-stx-identity/bed-test-pki` (`BedCa::new`, the
    /// bed tests' scratch CA, SEAM-13 §3.15a) is sealed to the `[dev-dependencies]` of nv-stx-storage and (since #584,
    /// P5-3c-2's bed session tests) nv-stx-lb, and its constructor, which is `new`, not `for_test`, stays in
    /// nv-stx-identity and the two grantees' test code.
    #[test]
    fn ct_ws_23_bed_test_pki_is_sealed_to_storage() {
        const SEALED: &str = "nv-stx-identity/bed-test-pki";
        const CA: &str = "let ca = BedCa::new(\"bed-ca\", s - 3600, s + 86_400).expect(\"CA\");\n";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec!["nv-stx-storage".to_owned(), "nv-stx-lb".to_owned()])
        );
        let identity = || {
            let mut p = test_pkg("nv-stx-identity", json!({}), &["nv-stx-types"]);
            p.features.insert("bed-files".into(), vec![]);
            p.features
                .insert("bed-test-pki".into(), vec!["bed-files".into()]);
            p
        };
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        // PRESERVE: storage's dev edge (bed-files and bed-test-pki) beside its normal edge, and storage's product
        // feature `bed-file-identity`, which names only bed-files
        let mut storage = with_dev(
            "nv-stx-storage",
            "nv-stx-identity",
            "nv-stx-identity/bed-files,bed-test-pki",
        );
        storage.features.insert(
            "bed-file-identity".into(),
            vec!["nv-stx-identity/bed-files".into()],
        );
        // and nv-stx-lb's dev edge (bed-files and bed-test-pki, as #584 declares it) beside its normal edge
        let lb = with_dev(
            "nv-stx-lb",
            "nv-stx-identity",
            "nv-stx-identity/bed-files,bed-test-pki",
        );
        let f = check_dev_only_features(&ws(vec![identity(), storage, lb]), &l);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's and nv-stx-lb's normal edges, nv-stx-object-io's dev edge (not a grantee), and a
        // [features] entry naming it
        let mut lb_normal = test_pkg("nv-stx-lb", json!({}), &[]);
        lb_normal.deps = test_pkg("nv-stx-lb", json!({}), &[SEALED]).deps;
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-identity/bed-files,bed-test-pki"],
        )
        .deps;
        let mut feature_entry = test_pkg("nv-stx-storage", json!({}), &["nv-stx-identity"]);
        feature_entry
            .features
            .insert("bed-file-identity".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            ("lb normal edge", lb_normal),
            (
                "object-io dev edge",
                with_dev("nv-stx-object-io", "nv-stx-identity", SEALED),
            ),
            ("storage [features] entry", feature_entry),
        ] {
            let bad = ws(vec![identity(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // call sites. PRESERVE: the owner's source, storage's bed support file, nv-stx-lb's tests and a #[cfg(test)]
        // module of its src (#584's `session/tests.rs` and `admission/fixtures.rs` shape), and a mention in a comment
        let check = |pkg: &str, rel: &str, src: &str| {
            dev_only_constructor_violations(pkg, rel, src, false, &l)
        };
        let lb_cfg_test = format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {CA} }}\n}}\n");
        for (pkg, rel, src) in [
            ("nv-stx-identity", "src/cert/bed_pki.rs", CA.to_owned()),
            ("nv-stx-storage", "tests/support/bed.rs", CA.to_owned()),
            ("nv-stx-storage", "tests/storage_acceptor.rs", CA.to_owned()),
            ("nv-stx-lb", "tests/support/bed.rs", CA.to_owned()),
            ("nv-stx-lb", "src/session.rs", lb_cfg_test),
            (
                "nv-stx-storage",
                "src/main.rs",
                "// tests build a BedCa::new scratch CA\n".to_owned(),
            ),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        // DENY: storage product code, a qualified path, an impl for the type, product code after a #[cfg(test)] item
        // ends, nv-stx-lb product code, and nv-stx-object-io's tests (not a grantee)
        let after_item = format!("#[cfg(test)]\nfn helper() {{}}\nfn product() {{ {CA} }}\n");
        for (pkg, rel, src) in [
            ("nv-stx-storage", "src/main.rs", CA.to_owned()),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "let ca = <BedCa>::new(n, a, b);\n".to_owned(),
            ),
            (
                "nv-stx-storage",
                "src/acceptor.rs",
                "trait Make { fn make(); }\nimpl Make for BedCa { fn make() { let _ = Self::new; } }\n"
                    .to_owned(),
            ),
            ("nv-stx-storage", "src/serve.rs", after_item),
            ("nv-stx-lb", "src/session.rs", CA.to_owned()),
            ("nv-stx-object-io", "tests/support/bed.rs", CA.to_owned()),
        ] {
            let v = check(pkg, rel, &src);
            assert!(v.iter().any(|e| e.contains("BedCa")), "{pkg} {rel}: {v:?}");
        }
        // DENY: the finding names the row's constructor, never a hardwired `for_test`
        let v = check("nv-stx-storage", "src/main.rs", CA);
        assert!(
            v.iter()
                .any(|e| e.contains("BedCa::new") && !e.contains("for_test")),
            "{v:?}"
        );
    }

    /// CT-WS-23 (SEAM-01 0.42, D36 D12 part 2b): `nv-stx-cp-019-tikv-metadata/test-doubles` (`LbAdapterFixture::for_test`,
    /// SEAM-03 OD-MD-29) is sealed to nv-stx-storage's `[dev-dependencies]` only, and its constructor stays in CP-019
    /// and storage's test code.
    #[test]
    fn ct_ws_23_cp019_test_doubles_are_sealed_to_storage() {
        const SEALED: &str = "nv-stx-cp-019-tikv-metadata/test-doubles";
        const FIX: &str = "let f = LbAdapterFixture::for_test(parts);\n";
        let l = layers();
        assert_eq!(
            l.dev_only_grants().get(SEALED),
            Some(&vec!["nv-stx-storage".to_owned()])
        );
        let cp019 = || {
            let mut p = test_pkg(
                "nv-stx-cp-019-tikv-metadata",
                json!({}),
                &["nv-stx-metadata"],
            );
            p.features.insert("test-doubles".into(), vec![]);
            p
        };
        let with_dev = |pkg: &str, normal: &str, dev: &str| {
            let mut p = test_pkg(pkg, json!({}), &[normal]);
            let mut d = test_pkg(pkg, json!({}), &[dev]).deps;
            d[0].kind = DepKind::Dev;
            p.deps.extend(d);
            p
        };
        // PRESERVE: storage enables it on its [dev-dependencies] edge, beside its product edge to CP-019
        let ok = ws(vec![
            cp019(),
            with_dev("nv-stx-storage", "nv-stx-cp-019-tikv-metadata", SEALED),
        ]);
        let f = check_dev_only_features(&ok, &l);
        assert!(f.ok(), "{f:?}");
        // DENY: storage's normal edge, object-io's and lb's dev edges, and a [features] entry naming it
        let mut normal = test_pkg("nv-stx-storage", json!({}), &[]);
        normal.deps = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-cp-019-tikv-metadata/test-doubles"],
        )
        .deps;
        let mut feature_entry = test_pkg(
            "nv-stx-storage",
            json!({}),
            &["nv-stx-cp-019-tikv-metadata"],
        );
        feature_entry
            .features
            .insert("skeleton".into(), vec![SEALED.into()]);
        for (name, p) in [
            ("storage normal edge", normal),
            (
                "object-io dev edge",
                with_dev("nv-stx-object-io", "nv-stx-types", SEALED),
            ),
            ("lb dev edge", with_dev("nv-stx-lb", "nv-stx-types", SEALED)),
            ("storage [features] entry", feature_entry),
        ] {
            let bad = ws(vec![cp019(), p]);
            assert!(check_dev_only_features(&bad, &l).has("INV-WS-40"), "{name}");
        }
        // call sites. PRESERVE: CP-019 itself and storage's tests; DENY: storage's product code and lb's tests
        let check =
            |pkg: &str, rel: &str| dev_only_constructor_violations(pkg, rel, FIX, false, &l);
        assert!(check("nv-stx-cp-019-tikv-metadata", "src/lb_adapter.rs").is_empty());
        assert!(check("nv-stx-storage", "tests/skeleton.rs").is_empty());
        assert!(!check("nv-stx-storage", "src/main.rs").is_empty());
        assert!(!check("nv-stx-lb", "tests/gateway.rs").is_empty());
    }

    /// CT-WS-23 (SEAM-01 0.39, #463 review F1): a `[mint.dev-only]` constructor is named only by its owner and in the
    /// dev-only code of its grantees, whatever features a unified build turned on.
    #[test]
    fn ct_ws_23_dev_only_constructors_stay_in_dev_only_code() {
        const AUTH: &str =
            "let a = AuthenticatedNamespaceAuthority::for_test(s, e, p, f, g, v, n);\n";
        const SCOPE: &str = "let s = MetadataScope::for_test(parts);\n";
        let l = layers();
        let check = |pkg: &str, rel: &str, src: &str, test_only: bool| {
            dev_only_constructor_violations(pkg, rel, src, test_only, &l)
        };
        let in_cfg_test =
            |body: &str| format!("#[cfg(test)]\nmod tests {{\n    fn t() {{ {body} }}\n}}\n");
        // PRESERVE: the owner anywhere; the grantees' tests, benches, examples, test-only files and #[cfg(test)] items
        for (pkg, rel, src, test_only) in [
            ("nv-stx-kernel", "src/authority.rs", AUTH.to_owned(), false),
            ("nv-stx-storage", "tests/put_get.rs", AUTH.to_owned(), false),
            (
                "nv-stx-object-io",
                "benches/engine.rs",
                AUTH.to_owned(),
                false,
            ),
            (
                "nv-stx-object-io",
                "examples/skeleton.rs",
                AUTH.to_owned(),
                false,
            ),
            (
                "nv-stx-object-io",
                "src/engine_tests.rs",
                AUTH.to_owned(),
                true,
            ),
            ("nv-stx-storage", "src/lib.rs", in_cfg_test(AUTH), false),
            (
                "nv-stx-metadata",
                "src/authority.rs",
                SCOPE.to_owned(),
                false,
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "src/authority_tests.rs",
                SCOPE.to_owned(),
                true,
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "examples/tikv-pd-fit/scenarios.rs",
                SCOPE.to_owned(),
                false,
            ),
        ] {
            let v = check(pkg, rel, &src, test_only);
            assert!(v.is_empty(), "{pkg} {rel}: {v:?}");
        }
        // DENY: product code of a non-grantee (the reviewer's probe: nv-stx-lb src/main.rs), a non-grantee's tests, a
        // grantee's product code, product code after a #[cfg(test)] item ends, a grantee of the other seal
        let after_item = format!("#[cfg(test)]\nfn helper() {{}}\nfn product() {{ {AUTH} }}\n");
        for (pkg, rel, src) in [
            ("nv-stx-lb", "src/main.rs", AUTH.to_owned()),
            ("nv-stx-lb", "tests/forge.rs", AUTH.to_owned()),
            ("nv-stx-storage", "src/lib.rs", AUTH.to_owned()),
            ("nv-stx-object-io", "src/engine.rs", after_item),
            (
                "nv-stx-object-io",
                "src/x.rs",
                "let a = <AuthenticatedNamespaceAuthority>::for_test(x);\n".to_owned(),
            ),
            ("nv-stx-storage", "tests/scope.rs", SCOPE.to_owned()),
            (
                "nv-stx-cp-019-tikv-metadata",
                "tests/auth.rs",
                AUTH.to_owned(),
            ),
        ] {
            assert!(!check(pkg, rel, &src, false).is_empty(), "{pkg} {rel}");
        }
        // DENY (#463 review F2): the routes that name no `Type::for_test` call: `Self::` in an impl for the type, a macro
        // metavariable, and a function pointer; refused in nv-stx-lb, and in a grantee's product code
        for (pkg, rel, src) in [
            (
                "nv-stx-lb",
                "src/main.rs",
                "trait Local { fn f(); }\nimpl Local for AuthenticatedNamespaceAuthority {\n    fn f() { let _ = Self::for_test; }\n}",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "macro_rules! r { ($t:ty) => { <$t>::for_test } }",
            ),
            (
                "nv-stx-storage",
                "src/lib.rs",
                "macro_rules! r { ($t:ident) => { $t::for_test(a) } }",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "let f = AuthenticatedNamespaceAuthority::for_test;",
            ),
            // #463 review F4/F5: the constructor's name as a macro token, and a raw identifier
            (
                "nv-stx-lb",
                "src/main.rs",
                "macro_rules! call { ($c:ident) => { AuthenticatedNamespaceAuthority::$c } }",
            ),
            (
                "nv-stx-lb",
                "src/main.rs",
                "let f = AuthenticatedNamespaceAuthority::r#for_test;",
            ),
        ] {
            assert!(!check(pkg, rel, src, false).is_empty(), "{pkg} {src}");
        }
        // PRESERVE: `Self::` in an impl for the type, in a grantee's dev-only code
        let v = check(
            "nv-stx-storage",
            "tests/w.rs",
            "trait Local { fn f(); }\nimpl Local for AuthenticatedNamespaceAuthority { fn f() { let _ = Self::for_test; } }",
            false,
        );
        assert!(v.is_empty(), "{v:?}");
        // DENY (fail closed): a metavariable hides the type, so it counts against every seal; nv-stx-storage holds the
        // kernel seal but not the metadata seal, so even its test-only file is refused, while CP-019 holds only the
        // metadata seal and is refused the same way
        for pkg in ["nv-stx-storage", "nv-stx-cp-019-tikv-metadata"] {
            let v = check(
                pkg,
                "src/harness.rs",
                "macro_rules! r { ($t:ty) => { <$t>::for_test } }",
                true,
            );
            assert!(
                v.iter().any(|e| e.contains("a macro metavariable")),
                "{pkg}: {v:?}"
            );
        }
        // DENY: a rename escapes a name scan, so it is refused outside the owner, in tests too
        for (pkg, src) in [
            (
                "nv-stx-storage",
                "use nv_stx_kernel::authority::AuthenticatedNamespaceAuthority as A;\n",
            ),
            (
                "nv-stx-cp-019-tikv-metadata",
                "type S = nv_stx_metadata::MetadataScope;\n",
            ),
        ] {
            assert!(
                !check(pkg, "tests/alias.rs", src, false).is_empty(),
                "{pkg}"
            );
        }
        // PRESERVE: a mention in a comment or string is not a call
        let quiet = "// AuthenticatedNamespaceAuthority::for_test is test-only\nlet s = \"MetadataScope::for_test\";\n";
        assert!(check("nv-stx-lb", "src/main.rs", quiet, false).is_empty());
    }

    /// CT-WS-23 (SEAM-01 0.39): which `src/` files count as test-only. `#[cfg(test)] mod x;` (plain or with
    /// `#[path]`) and the files below it do; a commented-out declaration, a `cfg(not(test))` one, and a file that a
    /// product declaration also reaches do not.
    #[test]
    fn ct_ws_23_test_only_src_files_follow_cfg_test_declarations() {
        let f = |rel: &str, src: &str| (rel.to_owned(), src.to_owned());
        let files = vec![
            f(
                "src/lib.rs",
                "mod engine;\n#[cfg(test)]\nmod harness;\n// #[cfg(test)] mod product;\nmod product;\n\
                 #[cfg(not(test))]\nmod real;\n#[cfg(test)]\n#[path = \"product.rs\"]\nmod twice;\n",
            ),
            f(
                "src/engine.rs",
                "#[cfg(test)]\n#[path = \"engine_tests.rs\"]\nmod tests;\n",
            ),
            f("src/engine_tests.rs", ""),
            f("src/harness/mod.rs", "mod fixtures;\n"),
            f("src/harness/fixtures.rs", ""),
            f("src/product.rs", ""),
            f("src/real.rs", ""),
            f("tests/x.rs", ""),
        ];
        let got = test_only_src_files(&files);
        let want: BTreeSet<String> = [
            "src/engine_tests.rs",
            "src/harness/fixtures.rs",
            "src/harness/mod.rs",
        ]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
        assert_eq!(got, want);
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

    /// SEAM-01 0.29 (nv-stx ruling, 3 November 2026) and 0.52 (XO ruling, 4 November 2026): nv-stx-agent mints exactly
    /// these five of the kinds whose SEAM-02 §3.2 issuer cell names its management host: `PrincipalId` 0x000F, `NodeId`
    /// 0x0010, `CredentialId` 0x0018 (SEAM-02 0.30, node realm), `EnrollmentClaimId` 0x001B and `RealmId` 0x00D0. The
    /// kernel cannot mint them for it (`nv-stx-kernel::ids` is under feature `object`). Its sibling binaries in the same
    /// package directory (`nv-stx-helper`) get no grant.
    #[test]
    fn ct_ws_23_agent_mints_its_issuer_kinds_only() {
        let l = layers();
        // PRESERVE: the grant and a call site per granted kind, in every call spelling the scan reads
        let agent = ws(vec![test_pkg(
            "nv-stx-agent",
            json!({}),
            &["nv-stx-types/mint-ids"],
        )]);
        assert!(check_feature_grants(&agent, &l).ok());
        let forms = |kind: &str| {
            [
                format!("fn activate() {{ let id = {kind}::generate(&mut e); }}"),
                format!("fn activate() {{ let id = generate::<{kind}>(&mut e); }}"),
                format!("fn activate() {{ let id = TypedId::<{kind}>::generate(&mut e); }}"),
            ]
        };
        for k in [
            "PrincipalId",
            "NodeId",
            "CredentialId",
            "EnrollmentClaimId",
            "RealmId",
        ] {
            for src in forms(k) {
                let v = mint_call_violations("nv-stx-agent", &src, &l);
                assert!(v.is_empty(), "{k}: {v:?}");
            }
        }
        // DENY: every other kind, refused as outside the grant (never for a missing kind code, which would pass
        // vacuously). OperationId, ConsoleBindingId and DebugGrantId are agent-issued in SEAM-02 §3.2 too, but
        // deferred until a slice needs them, so each stays refused until its own grant.
        for k in [
            "TenantId",
            "BucketId",
            "AdmissionId",
            "RequestId",
            "OperationId",
            "ConsoleBindingId",
            "DebugGrantId",
        ] {
            for src in forms(k) {
                let v = mint_call_violations("nv-stx-agent", &src, &l);
                assert!(
                    v.iter().any(|m| m.contains("outside its [mint.kinds]")),
                    "{k}: {v:?}"
                );
            }
        }
        // DENY: the helper binary and the CLI have no mint-ids grant
        for pkg in ["nv-stx-helper", "nv-stxctl"] {
            let direct = ws(vec![test_pkg(pkg, json!({}), &["nv-stx-types/mint-ids"])]);
            assert!(check_feature_grants(&direct, &l).has("INV-WS-40"), "{pkg}");
        }
        assert_eq!(
            l.mint_kinds().get("nv-stx-agent").cloned(),
            Some(
                ["0x000F", "0x0010", "0x0018", "0x001B", "0x00D0"]
                    .map(String::from)
                    .to_vec()
            )
        );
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
        // CT-DM-12 and CT-DM-35 (SEAM-02 0.22, D36 D4a): the capability binding is sealed the same way, every route
        for src in [
            "let b = CapabilityBinding::new(v, r, o, w, None, p, None, g);",
            "let f = nv_stx_types::context::CapabilityBinding::new;",
            "impl From<CapabilityBindingClaim> for CapabilityBinding { fn from(c: CapabilityBindingClaim) -> Self { todo() } }",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-auth", src).is_empty(),
                "{src}"
            );
            assert!(kernel_only_constructor_violations("nv-stx-kernel", src).is_empty());
        }
        // PRESERVE: a holder decodes the claim and compares it; the claim type is not the sealed type
        for src in [
            "let c = CapabilityBindingClaim::from_cbe_slice(b)?; let ok = binding.is_claimed_by(&c);",
            "let bytes = binding.to_cbe_vec(); let w = binding.worker();",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-auth", src);
            assert!(e.is_empty(), "{src}: {e:?}");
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

    /// SEAM-02 INV-DM-32 / CT-DM-12, SEAM-01 0.39 (#463 review F3, nv-stx7): every route to a kernel-only constructor is
    /// refused, not only a direct call. The reviewer's probes: `Self::mint` inside `impl LocalTrait for RequestContext`
    /// (a release nv-stx-lb build compiled it) and `let f = RequestContext::mint;`. PRESERVE: using the types, a
    /// trait impl for a wrapper, and a macro with no metavariable constructor.
    #[test]
    fn ct_dm_12_every_route_to_a_kernel_only_constructor_is_refused() {
        for src in [
            "trait Forge { fn forge(p: RequestContextParts) -> Self; }\nimpl Forge for RequestContext {\n    fn forge(p: RequestContextParts) -> Self { Self::mint(p).unwrap() }\n}",
            "impl Forge for nv_stx_types::context::RequestContext { fn forge() {} }",
            "let f = RequestContext::mint;",
            "let f = ResolvedVersion::new;",
            "let c = <RequestContext>::mint(p);",
            "let c = <nv_stx_types::context::RequestContext as Tr>::with_resolved(c, r);",
            "use nv_stx_types::context::RequestContext as Rc;",
            "type Rv = nv_stx_types::version::ResolvedVersion;",
            "macro_rules! m { ($t:ty) => { <$t>::new(a, b) } }",
            "macro_rules! m { ($t:ident) => { $t::mint(p) } }",
            "impl From<u8> for ObjectVersionIdentity { fn from(_: u8) -> Self { todo() } }",
            // #463 review F4: the constructor's name supplied as a macro token
            "macro_rules! call { ($c:ident, $p:expr) => { RequestContext::$c($p) } }\nlet c = call!(mint, p);",
            "macro_rules! call { ($($c:tt)*) => { <RequestContext>::$($c)* } }",
            // #463 review F5: raw identifiers
            "let c = RequestContext::r#mint(p);",
            "let c = r#RequestContext::mint(p);",
            "let r = ResolvedVersion::r#new(a, b, c, d, e, f);",
        ] {
            assert!(
                !kernel_only_constructor_violations("nv-stx-lb", src).is_empty(),
                "{src}"
            );
            // the owners stay free
            assert!(kernel_only_constructor_violations("nv-stx-kernel", src).is_empty());
        }
        for src in [
            "fn f(c: &RequestContext) -> &NamespaceScope { c.scope() }",
            "struct W(RequestContext);\nimpl core::fmt::Debug for W { fn fmt(&self, _: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { Ok(()) } }",
            "macro_rules! v { () => { Vec::new() } }\nlet x = Vec::<u8>::new();",
            "let r: Option<ResolvedVersion> = None;",
            // a raw identifier that is not a constructor, and a raw string that only mentions one
            "let r#type = 1; let s = r#\"RequestContext::mint\"#;",
        ] {
            let e = kernel_only_constructor_violations("nv-stx-lb", src);
            assert!(e.is_empty(), "{src}: {e:?}");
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

    /// A temporary package directory with `files` written (path relative to it, text).
    fn pkg_dir(tag: &str, files: &[(&str, &str)]) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("nvstx-ct-ws-23-g-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        for (rel, text) in files {
            let p = d.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(&p, text).unwrap();
        }
        d
    }

    /// What `check-layers` reports for `entry` of a package at `dir` (SEAM-01 0.43): the follow refusals plus the
    /// kernel-only scan of every reached file, as the source-level rule runs them.
    fn scan_with_includes(dir: &Path, entry: &str, product: bool) -> Vec<String> {
        let raw = std::fs::read_to_string(dir.join(entry)).unwrap();
        let (reached, mut errs) = follow_includes(dir, &dir.join(entry), &raw, product);
        for (_, t) in reached {
            errs.extend(kernel_only_constructor_violations("nv-stx-lb", &t));
        }
        errs
    }

    const MINT: &str = "fn f(a: A) { let c = RequestContext::mint(a); }\n";

    /// CT-WS-23 (SEAM-01 0.43, follow-up G): `include!` and `#[path]` hide nothing from the sealed-constructor scans.
    /// DENY: a `.txt` included by `include!` or `#[path]` (also via `cfg_attr`) that calls `RequestContext::mint`, a
    /// two-level chain, a computed include, an out-of-package include in product code, a missing target, a renamed
    /// include macro (plain and grouped) and a `#[path]` inside an inline module (#509 review F1, F2).
    #[test]
    fn ct_ws_23_include_and_path_targets_are_scanned() {
        let d = pkg_dir(
            "deny",
            &[
                ("src/lib.rs", "include!(\"hidden.txt\");\n"),
                ("src/hidden.txt", MINT),
                ("src/m.rs", "#[path = \"hidden.txt\"]\nmod m;\n"),
                (
                    "src/c.rs",
                    "#[cfg_attr(feature = \"x\", path = \"hidden.txt\")]\nmod m;\n",
                ),
                ("src/chain.rs", "include!(\"a.txt\");\n"),
                ("src/a.txt", "include!(\"b.txt\");\n"),
                ("src/b.txt", MINT),
                (
                    "src/computed.rs",
                    "include!(concat!(env!(\"OUT_DIR\"), \"/x.rs\"));\n",
                ),
                ("src/escaped.rs", "include!(\"hid\\x64en.txt\");\n"),
                (
                    "src/outside.rs",
                    "#[path = \"../../elsewhere.rs\"]\nmod m;\n",
                ),
                ("src/missing.rs", "include!(\"nope.txt\");\n"),
                // #509 review F1: a renamed include macro, plain and grouped (multi-line)
                (
                    "src/alias.rs",
                    "use std::include as nvinc;\nnvinc!(\"hidden.txt\");\n",
                ),
                (
                    "src/group.rs",
                    "use std::{\n    include as nvinc,\n    vec,\n};\nnvinc!(\"hidden.txt\");\n",
                ),
                // #509 review F2: rustc compiles src/inl/forge.txt; the decoy src/forge.txt is clean
                (
                    "src/inline.rs",
                    "mod inl {\n    #[path = \"forge.txt\"]\n    mod f;\n}\n",
                ),
                ("src/forge.txt", "fn clean() {}\n"),
                ("src/inl/forge.txt", MINT),
            ],
        );
        // the out-of-package target exists, so the refusal is the package rule, not a missing file
        let elsewhere = d.parent().unwrap().join("elsewhere.rs");
        std::fs::write(&elsewhere, "fn clean() {}\n").unwrap();
        for (entry, needle) in [
            ("src/lib.rs", "RequestContext::mint"),
            ("src/m.rs", "RequestContext::mint"),
            ("src/c.rs", "RequestContext::mint"),
            ("src/chain.rs", "RequestContext::mint"),
            ("src/computed.rs", "a computed include!"),
            ("src/escaped.rs", "a computed include!"),
            ("src/outside.rs", "reaches outside the package"),
            ("src/missing.rs", "names no readable file"),
            ("src/alias.rs", "a renamed include macro"),
            ("src/group.rs", "a renamed include macro"),
            ("src/inline.rs", "inside an inline module"),
        ] {
            let e = scan_with_includes(&d, entry, true);
            assert!(e.iter().any(|x| x.contains(needle)), "{entry}: {e:?}");
        }
        let _ = std::fs::remove_file(&elsewhere);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// PRESERVE: a clean included file, an out-of-package `#[path]` from test code, `include_str!` of text naming the
    /// constructor (data, not code) and a site inside a comment or string all pass.
    #[test]
    fn ct_ws_23_clean_includes_pass() {
        let d = pkg_dir(
            "preserve",
            &[
                (
                    "src/lib.rs",
                    "include!(\"clean.txt\");\nconst T: &str = include_str!(\"data.txt\");\n// include!(\"data.txt\");\nconst S: &str = \"include!(\\\"data.txt\\\")\";\n",
                ),
                ("src/clean.txt", "fn ok() {}\n"),
                ("src/data.txt", MINT),
                (
                    "tests/t.rs",
                    "#[path = \"../../shared-preserve.rs\"]\nmod shared;\n",
                ),
                // near misses of #509 F1/F2: a file-level #[path] after an inline module, a cast of a local named
                // `include`, a rename of another item whose name starts with `include`
                (
                    "src/near.rs",
                    "mod inl {\n    fn x() {}\n}\n#[path = \"clean.txt\"]\nmod f;\nuse crate::include_helpers as h;\nfn g(include: u8) -> u32 {\n    include as u32\n}\n",
                ),
                // an inline-module #[path] in test code (no sealed rule reads it)
                (
                    "tests/inl.rs",
                    "mod inl {\n    #[path = \"x.txt\"]\n    mod f;\n}\n",
                ),
            ],
        );
        let shared = d.parent().unwrap().join("shared-preserve.rs");
        std::fs::write(&shared, "fn helper() {}\n").unwrap();
        assert!(scan_with_includes(&d, "src/lib.rs", true).is_empty());
        assert!(scan_with_includes(&d, "tests/t.rs", false).is_empty());
        let near = scan_with_includes(&d, "src/near.rs", true);
        assert!(near.is_empty(), "{near:?}");
        assert!(scan_with_includes(&d, "tests/inl.rs", false).is_empty());
        // the same inline-module #[path] is refused once the file is product code (the paired negative)
        assert!(!scan_with_includes(&d, "tests/inl.rs", true).is_empty());
        // the same out-of-package #[path] from product code is refused (the paired negative)
        assert!(!scan_with_includes(&d, "tests/t.rs", true).is_empty());
        let _ = std::fs::remove_file(&shared);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// CT-WS-60 R1: no hardware or vendor library in the core (L0-L4, the plugin SDK and the core-only artifacts),
    /// directly or through a first-party dependency; the native adapters and the providers keep theirs.
    #[test]
    fn ct_ws_60_r1_no_hardware_or_vendor_library_in_the_core() {
        let l = layers();
        // DENY: a contract crate names a TPM device library.
        let tpm = ws(vec![test_pkg(
            "nv-stx-identity",
            meta(None),
            &["tss-esapi"],
        )]);
        let f = check_forbidden(&tpm, &l);
        assert!(
            f.has("INV-WS-60: nv-stx-identity must never depend on tss-esapi"),
            "{f:?}"
        );
        // DENY: transitively, an engine crate through a contract crate that names an RDMA library.
        let via = ws(vec![
            test_pkg("nv-stx-object-io", meta(None), &["nv-stx-transport"]),
            test_pkg("nv-stx-transport", meta(None), &["ibverbs"]),
        ]);
        let f = check_forbidden(&via, &l);
        assert!(
            f.has(
                "INV-WS-60: nv-stx-object-io must never depend on ibverbs (via nv-stx-transport)"
            ),
            "{f:?}"
        );
        // DENY: the core-only agent and the plugin SDK reaching NVIDIA code.
        for (from, to) in [
            ("nv-stx-agent", "nv-stx-nvidia"),
            ("nv-stx-plugin-sdk", "nvml-wrapper"),
        ] {
            let w = ws(vec![test_pkg(from, meta(None), &[to])]);
            assert!(
                check_forbidden(&w, &l)
                    .has(&format!("INV-WS-60: {from} must never depend on {to}")),
                "{from} -> {to}"
            );
        }
        // PRESERVE: a provider and a native adapter keep their vendor edges (R1 is not a blanket ban), and a core
        // crate naming an ordinary third-party crate (one sharing a prefix with a CUDA crate) passes.
        let fine = ws(vec![
            test_pkg(
                "nv-stx-cp-015-nvidia-transport",
                meta(Some("static")),
                &["nv-stx-nvidia"],
            ),
            test_pkg("nv-stx-nvidia", meta(None), &["nv-stx-nvidia-sys"]),
            test_pkg("nv-stx-transport", meta(None), &["custom_derive"]),
        ]);
        let f = check_forbidden(&fine, &l);
        assert!(!f.has("INV-WS-60"), "{f:?}");
        // DENY (the data services' row): lb, storage and kms naming a vendor family or an L2n adapter themselves.
        for (from, to) in [
            ("nv-stx-storage", "ibverbs"),
            ("nv-stx-kms", "tss-esapi"),
            ("nv-stx-lb", "nv-stx-nvidia"),
        ] {
            let w = ws(vec![test_pkg(from, meta(None), &[to])]);
            assert!(
                check_forbidden(&w, &l)
                    .has(&format!("INV-WS-60: {from} must never depend on {to}")),
                "{from} -> {to}"
            );
        }
        // PRESERVE (the data services' row is direct only): storage's optional CP-015 edge, whose closure reaches
        // nv-stx-nvidia, passes, and so does the same edge from lb.
        for from in ["nv-stx-storage", "nv-stx-lb"] {
            let mut w = ws(vec![
                test_pkg(from, meta(None), &["nv-stx-cp-015-nvidia-transport"]),
                test_pkg(
                    "nv-stx-cp-015-nvidia-transport",
                    meta(Some("static")),
                    &["nv-stx-nvidia"],
                ),
                test_pkg("nv-stx-nvidia", meta(None), &["nv-stx-nvidia-sys"]),
            ]);
            if let Some(p) = w.pkgs.get_mut(from) {
                p.deps[0].optional = true;
            }
            let f = check_forbidden(&w, &l);
            assert!(!f.has("INV-WS-60"), "{from}: {f:?}");
            assert!(check_core_plugin_boundary(&w, &l).ok(), "{from}");
        }
    }

    /// SEAM-16 CT-EXT-95: no artifact enables the provisional C ABI loader, neither on its `nv-stx-extension` edge nor
    /// through a feature forward; the real lb, storage and kms manifests pass.
    #[test]
    fn ct_ext_95_no_artifact_enables_the_cabi_prototype() {
        let l = layers();
        // DENY: on the dependency edge
        let edge = ws(vec![test_pkg(
            "nv-stx-storage",
            meta(None),
            &["nv-stx-extension/full,cabi-prototype"],
        )]);
        let f = check_cabi_prototype_absent(&edge, &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-storage enables nv-stx-extension/cabi-prototype"),
            "{f:?}"
        );
        // DENY: through a feature forward, plain and weak
        for fwd in [
            "nv-stx-extension/cabi-prototype",
            "nv-stx-extension?/cabi-prototype",
        ] {
            let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
            p.features.insert("default".into(), vec![fwd.into()]);
            let f = check_cabi_prototype_absent(&ws(vec![p]), &l);
            assert!(
                f.has("SEAM-16 CT-EXT-95: nv-stx-lb feature `default` enables"),
                "{fwd}: {f:?}"
            );
        }
        // DENY: through a renamed dependency key (`ext = { package = "nv-stx-extension" }`)
        let mut p = test_pkg("nv-stx-lb", meta(None), &["nv-stx-extension/gate"]);
        p.features
            .insert("default".into(), vec!["ext?/cabi-prototype".into()]);
        let f = check_cabi_prototype_absent(&ws(vec![p]), &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-lb feature `default` enables"),
            "renamed: {f:?}"
        );
        // DENY: nv-stx-extension's own `full` (which storage enables) chaining to the loader, with storage's edge clean
        let mut ext = service_from_manifest(
            "nv-stx-extension",
            include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
        );
        ext.features
            .insert("full".into(), vec!["gate".into(), "cabi-prototype".into()]);
        let storage = test_pkg("nv-stx-storage", meta(None), &["nv-stx-extension/full"]);
        let f = check_cabi_prototype_absent(&ws(vec![ext, storage]), &l);
        assert!(
            f.has("SEAM-16 CT-EXT-95: nv-stx-extension feature `full` enables cabi-prototype"),
            "{f:?}"
        );
        // PRESERVE: the real nv-stx-extension manifest (its `cabi-prototype` feature only names its own dependencies)
        let real_ext = service_from_manifest(
            "nv-stx-extension",
            include_str!("../../../crates/nv-stx-extension/Cargo.toml"),
        );
        assert!(
            real_ext.features.contains_key("cabi-prototype"),
            "harness: the real feature is parsed"
        );
        let f = check_cabi_prototype_absent(&ws(vec![real_ext]), &l);
        assert!(f.ok(), "real nv-stx-extension: {f:?}");
        // PRESERVE: the same edges with the services' real features, and a non-artifact (a test crate) may enable it
        let fine = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-extension/full"]),
            test_pkg(
                "nv-stx-scenarios",
                meta(None),
                &["nv-stx-extension/cabi-prototype"],
            ),
        ]);
        assert!(check_cabi_prototype_absent(&fine, &l).ok());
        // PRESERVE: the real manifests
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            (
                "nv-stx-kms",
                include_str!("../../../services/nv-stx-kms/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            let f = check_cabi_prototype_absent(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    /// CT-WS-60 R1, erasure coding (operator, 3 November 2026: "erasure coding is a plugin"): no EC or Galois-field
    /// library in the core or named by a data service; CP-012 keeps its own, and storage reaches it only through CP-012.
    #[test]
    fn ct_ws_60_r1_erasure_coding_stays_in_its_provider() {
        let l = layers();
        // DENY: the core directly (the object engine, the agent), transitively (via the format crate), and a data
        // service directly.
        for (pkgs, msg) in [
            (
                vec![test_pkg(
                    "nv-stx-object-io",
                    meta(None),
                    &["reed-solomon-erasure"],
                )],
                "INV-WS-60: nv-stx-object-io must never depend on reed-solomon-erasure",
            ),
            (
                vec![test_pkg("nv-stx-agent", meta(None), &["isa-l"])],
                "INV-WS-60: nv-stx-agent must never depend on isa-l",
            ),
            (
                vec![
                    test_pkg("nv-stx-object-io", meta(None), &["nv-stx-format"]),
                    test_pkg("nv-stx-format", meta(None), &["galois_2p8"]),
                ],
                "INV-WS-60: nv-stx-object-io must never depend on galois_2p8 (via nv-stx-format)",
            ),
            (
                vec![test_pkg(
                    "nv-stx-storage",
                    meta(None),
                    &["reed-solomon-simd"],
                )],
                "INV-WS-60: nv-stx-storage must never depend on reed-solomon-simd",
            ),
            (
                vec![test_pkg("nv-stx-kms", meta(None), &["gf256"])],
                "INV-WS-60: nv-stx-kms must never depend on gf256",
            ),
        ] {
            let f = check_forbidden(&ws(pkgs), &l);
            assert!(f.has(msg), "{msg}: {f:?}");
        }
        // PRESERVE: CP-012 names an EC library, and storage's optional CP-012 edge reaches it through the provider.
        let mut w = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-cp-012-ec"]),
            test_pkg(
                "nv-stx-cp-012-ec",
                meta(Some("static")),
                &["reed-solomon-erasure"],
            ),
        ]);
        if let Some(p) = w.pkgs.get_mut("nv-stx-storage") {
            p.deps[0].optional = true;
        }
        let f = check_forbidden(&w, &l);
        assert!(!f.has("INV-WS-60"), "{f:?}");
        assert!(check_core_plugin_boundary(&w, &l).ok());
    }

    /// CT-WS-60 R2 and R3: an artifact's provider edges are optional, and no package links a plugin.
    #[test]
    fn ct_ws_60_r2_r3_optional_provider_edges_and_no_plugin_links() {
        let l = layers();
        // DENY (R2): a service depends on a provider unconditionally.
        let required = ws(vec![test_pkg(
            "nv-stx-lb",
            meta(None),
            &["nv-stx-cp-021-s3"],
        )]);
        let f = check_core_plugin_boundary(&required, &l);
        assert!(
            f.has("INV-WS-60: nv-stx-lb depends on provider nv-stx-cp-021-s3 unconditionally"),
            "{f:?}"
        );
        // PRESERVE (R2): the same edge as an optional dependency passes.
        let mut optional = required.clone();
        if let Some(p) = optional.pkgs.get_mut("nv-stx-lb") {
            p.deps[0].optional = true;
        }
        let f = check_core_plugin_boundary(&optional, &l);
        assert!(f.ok(), "{f:?}");
        // DENY (R3): a service, and a test crate, link a plugin.
        for from in ["nv-stx-storage", "nv-stx-scenarios"] {
            let w = ws(vec![test_pkg(
                from,
                meta(None),
                &["nv-stx-cp-007-validator"],
            )]);
            assert!(
                check_core_plugin_boundary(&w, &l).has(&format!(
                    "INV-WS-60: {from} depends on plugin nv-stx-cp-007-validator"
                )),
                "{from}"
            );
        }
        // PRESERVE: the real lb, storage and kms manifests pass R2 (every provider edge optional), and each names at
        // least one provider, so the pass is not vacuous.
        for (name, manifest) in [
            (
                "nv-stx-lb",
                include_str!("../../../services/nv-stx-lb/Cargo.toml"),
            ),
            (
                "nv-stx-storage",
                include_str!("../../../services/nv-stx-storage/Cargo.toml"),
            ),
            (
                "nv-stx-kms",
                include_str!("../../../services/nv-stx-kms/Cargo.toml"),
            ),
        ] {
            let real = service_from_manifest(name, manifest);
            assert!(
                real.deps
                    .iter()
                    .any(|d| l.layer_of(&d.name) == Some(PROVIDER_LAYER)),
                "{name} names no provider"
            );
            let f = check_core_plugin_boundary(&ws(vec![real]), &l);
            assert!(f.ok(), "{name}: {f:?}");
        }
    }

    /// CT-WS-61 (INV-WS-61, 0.48; nv-stx ruling, 3 November 2026): `nv-stx-journal`, the NVJ1 codec and the updater
    /// step journal, is linked only by the agent and the helper; lb, storage, kms, console, verifier and every L5
    /// provider (the row's `@L5`) never reach it, directly or through a first-party dependency.
    #[test]
    fn ct_ws_61_journal_only_in_agent_and_helper() {
        let l = layers();
        let journal = || {
            test_pkg(
                "nv-stx-journal",
                meta(None),
                &["nv-stx-config", "nv-stx-types"],
            )
        };
        // DENY: lb, storage and providers name the crate directly, including the two providers without a CP number
        // that an `nv-stx-cp-*` row would miss (nv-stx ruling on #568, 3 November 2026).
        for (from, m) in [
            ("nv-stx-lb", meta(None)),
            ("nv-stx-storage", meta(None)),
            ("nv-stx-cp-014-xfs-store", meta(Some("static"))),
            ("nv-stx-authn-reference", meta(Some("static"))),
            ("nv-stx-fabric-transport", meta(Some("static"))),
        ] {
            let w = ws(vec![test_pkg(from, m, &["nv-stx-journal"]), journal()]);
            let f = check_forbidden(&w, &l);
            assert!(
                f.has(&format!(
                    "INV-WS-61: {from} must never depend on nv-stx-journal"
                )),
                "{from}: {f:?}"
            );
        }
        // DENY: transitively, storage through an L2 crate that names it.
        let via = ws(vec![
            test_pkg("nv-stx-storage", meta(None), &["nv-stx-encoded-store"]),
            test_pkg("nv-stx-encoded-store", meta(None), &["nv-stx-journal"]),
            journal(),
        ]);
        let f = check_forbidden(&via, &l);
        assert!(
            f.has(
                "INV-WS-61: nv-stx-storage must never depend on nv-stx-journal (via nv-stx-encoded-store)"
            ),
            "{f:?}"
        );
        // The provider half rests on the row's `@L5`: the real layer table puts both non-CP providers in it.
        let row = l
            .forbidden
            .iter()
            .find(|r| r.rule == "INV-WS-61")
            .expect("the INV-WS-61 row");
        assert!(row.from.iter().any(|s| s == "@L5"), "{:?}", row.from);
        let l5 = l.members("@L5");
        for p in [
            "nv-stx-cp-014-xfs-store",
            "nv-stx-authn-reference",
            "nv-stx-fabric-transport",
        ] {
            assert!(l5.iter().any(|x| x == p), "{p} not in @L5: {l5:?}");
        }
        // PRESERVE: the agent's edge passes the layer table, its [artifacts] row and every [[forbidden]] row, and the
        // crate's own edges (down to L1 config and L0 types) pass the layer table.
        let agent = ws(vec![
            test_pkg("nv-stx-agent", meta(None), &["nv-stx-journal"]),
            journal(),
        ]);
        let f = only_edges(&agent, &l);
        assert!(f.ok(), "{f:?}");
        assert!(
            l.artifacts
                .get("nv-stx-agent")
                .is_some_and(|a| a.iter().any(|x| x == "nv-stx-journal"))
        );
        // PRESERVE: the helper's linked artifact may contain the crate's code (xtask dist's INV-WS-09 check), while
        // a crate outside its [artifacts] list is still refused (the check is not vacuous).
        let linked = |names: &[&str]| -> BTreeSet<String> {
            names.iter().map(|s| (*s).to_owned()).collect()
        };
        let mut f = Findings::default();
        crate::dist::check_linked(
            "nv-stx-helper",
            &linked(&["nv_stx_helper", "nv_stx_journal", "nv_stx_config"]),
            &l,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        crate::dist::check_linked(
            "nv-stx-helper",
            &linked(&["nv_stx_journal", "nv_stx_topology"]),
            &l,
            &mut f,
        );
        assert!(
            f.has("nv-stx-helper contains code of nv-stx-topology"),
            "{f:?}"
        );
        assert!(!f.has("nv-stx-journal"), "{f:?}");
    }

    /// CT-WS-62 (SEAM-01 0.46; SEAM-02 0.27 INV-DM-32): the source half of the MintToken seal.
    /// DENY: a non-holder naming the type (a by-name `mem::zeroed` or `transmute` forgery; an unsafe-allowlisted
    /// module is no exception, and an inferred forgery is refused at its constructor call by CT-WS-23) or the seal crate; nv-stx-types re-exporting the crate, a glob or
    /// `token`, or calling `token` in product code; the kernel re-exporting the seal or the type, or a public item that
    /// returns or holds a token. PRESERVE: types' one `pub use nv_stx_mint_seal::MintToken;`, the kernel's
    /// `pub(crate) const SEAL`, and both holders' own tests taking a token.
    #[test]
    fn ct_ws_62_mint_seal_source_rules() {
        for (pkg, src) in [
            (
                "nv-stx-nvidia-sys",
                "let t: MintToken = unsafe { core::mem::zeroed() };",
            ),
            (
                "nv-stx-transport",
                "let t = unsafe { core::mem::transmute::<(), nv_stx_types::MintToken>(()) };",
            ),
            ("nv-stx-lb", "let t = nv_stx_mint_seal::token();"),
            ("nv-stx-storage", "use nv_stx_types::MintToken as Seal;"),
            ("nv-stx-auth", "fn f(_: &MintToken) {}"),
        ] {
            assert!(
                !mint_seal_violations(pkg, "src/lib.rs", src).is_empty(),
                "{pkg}: {src}"
            );
            // a non-holder is refused in its tests too: its test build links the kernel's graph
            assert!(
                !mint_seal_violations(pkg, "tests/t.rs", src).is_empty(),
                "{pkg} tests: {src}"
            );
        }
        for src in [
            "pub use nv_stx_mint_seal;",
            "pub use nv_stx_mint_seal::*;",
            "pub use nv_stx_mint_seal::{MintToken, token};",
            "pub use nv_stx_mint_seal::token;",
            "fn f() { let _ = nv_stx_mint_seal::token(); }",
            "use nv_stx_mint_seal::{token}; fn f() { let _ = token(); }",
        ] {
            assert!(
                !mint_seal_violations("nv-stx-types", "src/lib.rs", src).is_empty(),
                "types: {src}"
            );
        }
        for src in [
            "pub use nv_stx_mint_seal::MintToken;",
            "pub use nv_stx_types::MintToken;",
            "pub fn seal() -> MintToken { nv_stx_mint_seal::token() }",
            "pub const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();",
            "pub static SEAL: MintToken = nv_stx_mint_seal::token();",
            "pub struct Leak { pub seal: MintToken }",
        ] {
            assert!(
                !mint_seal_violations("nv-stx-kernel", "src/authority.rs", src).is_empty(),
                "kernel: {src}"
            );
        }
        // PRESERVE
        assert!(
            mint_seal_violations(
                "nv-stx-types",
                "src/lib.rs",
                "pub use nv_stx_mint_seal::MintToken;"
            )
            .is_empty()
        );
        assert!(
            mint_seal_violations(
                "nv-stx-types",
                "src/context.rs",
                "pub fn mint(_seal: &crate::MintToken, p: Parts) -> Self { Self::from(p) }"
            )
            .is_empty()
        );
        assert!(
            mint_seal_violations(
                "nv-stx-kernel",
                "src/authority.rs",
                "pub(crate) const SEAL: nv_stx_types::MintToken = nv_stx_mint_seal::token();\n\
             pub fn mint_request_context(a: &A) -> R { RequestContext::mint(&SEAL, p) }"
            )
            .is_empty()
        );
        for pkg in MINT_SEAL_HOLDERS {
            assert!(
                mint_seal_violations(pkg, "tests/t.rs", "let seal = nv_stx_mint_seal::token();")
                    .is_empty(),
                "{pkg}"
            );
        }
        // the seal crate defines the type and its constructor
        assert!(
            mint_seal_violations(
                "nv-stx-mint-seal",
                "src/lib.rs",
                "pub struct MintToken { _private: () }\npub const fn token() -> MintToken { MintToken { _private: () } }"
            )
            .is_empty()
        );
        // comments and string literals are not code
        assert!(
            mint_seal_violations(
                "nv-stx-lb",
                "src/lib.rs",
                "// MintToken\nlet s = \"nv_stx_mint_seal\";"
            )
            .is_empty()
        );
    }

    /// CT-WS-66 (INV-WS-40; SEAM-09 INV-TR-45). DENY: every route to the buffer broker's sealed entry points from
    /// another package, or from the kernel outside `resources::buffers`, in any target. PRESERVE: the owner, the
    /// kernel's buffers module, comments and strings, and the kernel's SEAM-02 ID minter `ids::mint::<K>`.
    #[test]
    fn ct_ws_66_buffer_seals_reach_only_the_kernel_buffers_module() {
        let deny: &[(&str, &str, &str)] = &[
            (
                "nv-stx-object-io",
                "src/pipeline/get.rs",
                "fn f(b: B, m: &[u8], h: &H, c: &C) { let _ = nv_stx_transport::verify::seal_record(b, m, h, c); }",
            ),
            (
                "nv-stx-object-io",
                "src/a.rs",
                "use nv_stx_transport::verify::seal_record;\nfn f() { let _ = seal_record; }",
            ),
            (
                "nv-stx-storage",
                "src/windows.rs",
                "fn f(b: &mut B) { let _ = b.set_written(10); }",
            ),
            ("nv-stx-lb", "src/x.rs", "use nv_stx_transport::mint::mint;"),
            (
                "nv-stx-lb",
                "src/x.rs",
                "use nv_stx_transport as t;\nfn f() { let _ = t::mint::mint::<R>; }",
            ),
            (
                "nv-stx-lb",
                "src/x.rs",
                "use nv_stx_transport::{mint as m};",
            ),
            ("nv-stx-lb", "src/x.rs", "use nv_stx_transport::mint::*;"),
            (
                "nv-stx-lb",
                "src/x.rs",
                "use nv_stx_transport::mint::{mint as g};",
            ),
            ("nv-stx-lb", "src/x.rs", "fn f() { let _ = r#seal_record; }"),
            // the kernel outside its buffers module is refused like any package
            (
                "nv-stx-kernel",
                "src/authority.rs",
                "fn f() { let _ = nv_stx_transport::verify::seal_record; }",
            ),
            // tests and examples count: a feature-unified build compiles them
            (
                "nv-stx-object-io",
                "tests/get.rs",
                "#[test] fn t() { let _ = seal_record; }",
            ),
        ];
        for (pkg, rel, src) in deny {
            assert!(
                !buffer_seal_violations(pkg, rel, src).is_empty(),
                "{pkg} {rel}: {src}"
            );
        }
        let preserve: &[(&str, &str, &str)] = &[
            (
                "nv-stx-transport",
                "src/verify.rs",
                "pub fn seal_record() {} fn g(b: &mut B) { b.set_written(1); crate::mint::mint(); }",
            ),
            (
                "nv-stx-kernel",
                "src/resources/buffers/mod.rs",
                "use nv_stx_transport::mint::{MintError, mint};\nuse nv_stx_transport::verify::seal_record;\nfn f(b: &mut B) { b.set_written(1); }",
            ),
            (
                "nv-stx-kernel",
                "src/resources/buffers/tests.rs",
                "fn t() { let _ = seal_record; }",
            ),
            (
                "nv-stx-object-io",
                "src/pipeline/get.rs",
                "// the kernel lease calls seal_record and set_written; mint::mint is the broker's\nconst S: &str = \"seal_record mint::mint set_written\";",
            ),
            (
                "nv-stx-kernel",
                "src/ids.rs",
                "fn t() { let id = mint::<ScopedCapabilityKind>(&mut e); }",
            ),
            (
                "nv-stx-object-io",
                "src/pipeline/get.rs",
                "use nv_stx_kernel::resources::buffers::{HostLease, RecordCheck, VerifiedLease};\nfn f(l: HostLease, h: &H, c: &RecordCheck) { let _ = l.into_verified(h, c); }",
            ),
        ];
        for (pkg, rel, src) in preserve {
            assert_eq!(
                buffer_seal_violations(pkg, rel, src),
                Vec::<String>::new(),
                "{pkg} {rel}"
            );
        }
    }
}
