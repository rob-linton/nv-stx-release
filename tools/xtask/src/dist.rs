//! `cargo xtask dist -p <pkg>` and `dist-compare` (SEAM-01 §3.6, §3.10, §3.14, §3.16; INV-WS-01, -09, -12, -15,
//! -28, -29, -31, -32, -36, -44, -46; CT-WS-06, -07, -08, -17, -18, -29, -32, -36).
//!
//! One package per Cargo invocation (never `--workspace`), `--locked`, built with a scrubbed environment and, for
//! release, inside a network namespace with no interfaces (`unshare -rn`) after one locked fetch. `--config` is the
//! only way flags reach rustc (never `RUSTFLAGS`). The build record is written last, by atomic rename; on any failure
//! the output directory is removed, so a record's presence implies every output exists.

use crate::deps::Policy;
use crate::evidence::{
    self, ArtifactKind, Binary, BuildRecord, Builder, Debug, Digest, Source, Toolchain,
};
use crate::layers::Layers;
use crate::util::{Findings, read, run_capture, sha256_file, sha256_hex};
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

/// Options of `dist`.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// Package to build.
    pub package: String,
    /// Binary target (default: the package's own binary).
    pub bin: Option<String>,
    /// Example target: test tooling built through the same pipeline, recorded as `artifact_kind = "example"`
    /// (SEAM-01 0.6, INV-WS-50); exclusive with `bin`.
    pub example: Option<String>,
    /// Target triple.
    pub target: String,
    /// `release` or `dev`.
    pub profile: String,
    /// `native-aarch64`, `x86_64-cross` or `x86_64-native`.
    pub builder_kind: String,
    /// Builder image identity (e.g. the AMI ID); OS release and package-list digest are appended.
    pub builder_image: String,
    /// Git revision when building from an archive without `.git`.
    pub source_revision: Option<String>,
    /// `card` or `ws`; default from the package's declared runs-on class (`[package.metadata.nv-stx] targets`), never
    /// from the target (SEAM-01 0.14 §3.22).
    pub artifact_class: Option<String>,
    /// `bluefield` or `generic-host` for a `card` build; absent means `bluefield` (SEAM-01 0.14 §3.22).
    pub deployment_profile: Option<String>,
    /// Extra features.
    pub features: Vec<String>,
    /// `--no-default-features`.
    pub no_default_features: bool,
    /// Accept a release build without network isolation (only `cargo --offline`); the record says so and fails
    /// `evidence validate`, so it is for trials only.
    pub allow_cargo_offline: bool,
    /// Parallel jobs.
    pub jobs: Option<String>,
}

/// ELF facts checked by dist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElfFacts {
    /// `AArch64` or `X86_64`.
    pub machine: String,
    /// DT_NEEDED.
    pub needed: Vec<String>,
    /// GLIBC_* version requirements.
    pub glibc: Vec<String>,
    /// GNU build-id (hex).
    pub build_id: Option<String>,
}

/// Reads the ELF facts of a binary.
pub fn elf_facts(data: &[u8]) -> Result<ElfFacts> {
    use object::read::elf::{Dyn, ElfFile64, FileHeader};
    use object::{Endianness, Object};
    let elf = ElfFile64::<Endianness>::parse(data).context("not a 64-bit ELF file")?;
    let endian = elf.endian();
    let machine = match elf.elf_header().e_machine(endian) {
        object::elf::EM_AARCH64 => "AArch64".to_owned(),
        object::elf::EM_X86_64 => "X86_64".to_owned(),
        other => format!("EM_{other}"),
    };
    let st = elf.elf_section_table();
    let mut needed = Vec::new();
    if let Some((dyns, link)) = st.dynamic(endian, data)? {
        let strings = st.strings(endian, data, link)?;
        for d in dyns {
            if d.tag(endian) == object::elf::DT_NEEDED {
                needed.push(String::from_utf8_lossy(d.string(endian, strings)?).into_owned());
            }
        }
    }
    let mut glibc = Vec::new();
    if let Some((mut it, link)) = st.gnu_verneed(endian, data)? {
        let strings = st.strings(endian, data, link)?;
        while let Some((_vn, mut aux)) = it.next()? {
            while let Some(a) = aux.next()? {
                let n = String::from_utf8_lossy(a.name(endian, strings)?).into_owned();
                if n.starts_with("GLIBC_") {
                    glibc.push(n);
                }
            }
        }
    }
    let build_id = elf
        .build_id()?
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect());
    needed.sort();
    glibc.sort();
    glibc.dedup();
    Ok(ElfFacts {
        machine,
        needed,
        glibc,
        build_id,
    })
}

fn glibc_version(s: &str) -> Option<(u32, u32)> {
    let v = s.strip_prefix("GLIBC_")?;
    let mut it = v.split('.');
    Some((
        it.next()?.parse().ok()?,
        it.next().and_then(|x| x.parse().ok()).unwrap_or(0),
    ))
}

/// Highest GLIBC version required.
pub fn glibc_max(f: &ElfFacts) -> String {
    f.glibc
        .iter()
        .filter_map(|g| glibc_version(g).map(|v| (v, g)))
        .max()
        .map(|(_, g)| g.clone())
        .unwrap_or_default()
}

/// ELF `NEEDED` allowlist: glibc libraries plus the GCC unwinder runtime (INV-WS-09; the exact list recorded from the
/// real artifacts at M0).
pub const NEEDED_ALLOW: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libgcc_s.so.1",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "ld-linux-aarch64.so.1",
    "ld-linux-x86-64.so.2",
];

/// CT-WS-08: machine matches the target, GLIBC ≤ 2.35, NEEDED in the allowlist, build-id present.
pub fn check_elf(f: &ElfFacts, target: &str, findings: &mut Findings) {
    let want = if target.starts_with("aarch64") {
        "AArch64"
    } else if target.starts_with("x86_64") {
        "X86_64"
    } else {
        "?"
    };
    if f.machine != want {
        findings.err(format!(
            "INV-WS-01: ELF machine {} but target {target} needs {want}",
            f.machine
        ));
    }
    if target.ends_with("linux-gnu") {
        for g in &f.glibc {
            if glibc_version(g).is_some_and(|v| v > (2, 35)) {
                findings.err(format!(
                    "INV-WS-31: requires {g} > GLIBC_2.35 (the card's floor)"
                ));
            }
        }
    }
    for n in &f.needed {
        if !NEEDED_ALLOW.contains(&n.as_str()) {
            findings.err(format!("INV-WS-09: NEEDED {n} is outside the allowlist"));
        }
    }
    if f.build_id.is_none() {
        findings.err("INV-WS-32: no GNU build-id");
    }
}

/// True when the first line of `rustc -V`/`-vV` is exactly release `channel` (`rustc 1.98.1 (…)`, not `1.98.10`).
pub fn rustc_matches_pin(rustc_v: &str, channel: &str) -> bool {
    rustc_v
        .lines()
        .next()
        .and_then(|l| l.strip_prefix("rustc "))
        .and_then(|l| l.split_whitespace().next())
        .is_some_and(|v| v == channel)
}

/// Feature names that may never be resolved in a release artifact (SEAM-01 §3.9; INV-WS-15, -16).
pub fn forbidden_feature(name: &str) -> bool {
    [
        "insecure",
        "no-verify",
        "skip-",
        "allow-unsigned",
        "disable-auth",
        "fake-",
    ]
    .iter()
    .any(|p| name.starts_with(p))
        || ["dev-mode", "test-doubles", "hazmat", "deterministic-rng"].contains(&name)
}

/// One package of the resolved artifact graph.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Node {
    /// Name.
    pub name: String,
    /// Version.
    pub version: String,
    /// Resolved features.
    pub features: Vec<String>,
}

/// Parses `cargo tree -e normal --prefix none -f '{p}|{f}'` output.
pub fn parse_tree(out: &str) -> Vec<Node> {
    let mut seen = BTreeMap::new();
    for line in out.lines() {
        let line = line.trim_end_matches(" (*)");
        let Some((p, feats)) = line.split_once('|') else {
            continue;
        };
        let mut it = p.split_whitespace();
        let (Some(name), Some(ver)) = (it.next(), it.next()) else {
            continue;
        };
        let features: Vec<String> = feats
            .split(',')
            .map(str::trim)
            .filter(|x| !x.is_empty())
            .map(str::to_owned)
            .collect();
        seen.entry(name.to_owned()).or_insert(Node {
            name: name.to_owned(),
            version: ver.trim_start_matches('v').to_owned(),
            features,
        });
    }
    seen.into_values().collect()
}

/// CT-WS-06, -07, -36: release feature audit and core-only closure over the resolved graph.
pub fn audit_graph(pkg: &str, class: &str, nodes: &[Node], layers: &Layers, f: &mut Findings) {
    for n in nodes {
        for feat in &n.features {
            if forbidden_feature(feat) {
                f.err(format!(
                    "INV-WS-15: {}/{feat} is resolved in the artifact graph",
                    n.name
                ));
            }
        }
    }
    if pkg == "nv-stxctl"
        && class == "card"
        && nodes
            .iter()
            .any(|n| n.name == "nv-stx-identity" && n.features.iter().any(|x| x == "verifier"))
    {
        f.err("CT-WS-36: the card build of nv-stxctl resolves nv-stx-identity/verifier");
    }
    if layers.core_only.packages.iter().any(|p| p == pkg) {
        for n in nodes {
            let banned = n.name.starts_with("nv-stx-cp-")
                || [
                    "nv-stx-authn-reference",
                    "nv-stx-nvidia",
                    "nv-stx-nvidia-sys",
                    "nv-stx-kms-core",
                    "tikv-client",
                    "nv-stx-object-io",
                    "nv-stx-extension",
                ]
                .contains(&n.name.as_str());
            if banned {
                f.err(format!("INV-WS-09: core-only {pkg} links {}", n.name));
            }
            if n.name == "nv-stx-kernel"
                && n.features.iter().any(|x| x == "object" || x == "buffers")
            {
                f.err(format!(
                    "INV-WS-09: core-only {pkg} links nv-stx-kernel with {:?}",
                    n.features
                ));
            }
        }
    }
}

/// The two server product targets (SEAM-01 0.14 §3.22).
const AARCH64: &str = "aarch64-unknown-linux-gnu";
const X86_64: &str = "x86_64-unknown-linux-gnu";
/// The static NVIDIA transport provider a `bluefield` server artifact that declares it must carry (§3.22).
const CP015: &str = "nv-stx-cp-015-nvidia-transport";

/// SEAM-01 0.14 §3.22: the artifact class is the `--artifact-class` flag, else the package's single declared runs-on
/// class (`[package.metadata.nv-stx] targets`, `card` or `ws`). The target triple never decides it, and a package
/// declaring both classes must say which.
pub fn resolve_class(flag: Option<&str>, declared: &[String]) -> Result<String> {
    if let Some(c) = flag {
        if c != "card" && c != "ws" {
            bail!("--artifact-class must be card or ws, not {c:?}");
        }
        return Ok(c.to_owned());
    }
    let classes: Vec<&String> = declared
        .iter()
        .filter(|t| *t == "card" || *t == "ws")
        .collect();
    match classes.as_slice() {
        [one] => Ok((*one).clone()),
        _ => bail!(
            "the package declares runs-on classes {declared:?}: pass --artifact-class card or ws (SEAM-01 §3.22: the \
             class never follows the target triple)"
        ),
    }
}

/// SEAM-01 INV-WS-55 (§3.22): checks class, profile and triple together and returns the build record's
/// `deployment_profile`: none for `ws` and for `bluefield` (absent means `bluefield`, so those records keep their
/// bytes), `generic-host` for a generic build, which needs the package's named `generic` feature set (XO ruling R-H).
pub fn resolve_profile(
    pkg: &str,
    class: &str,
    profile: Option<&str>,
    target: &str,
    has_generic_feature: bool,
) -> Result<Option<String>> {
    let known = nv_stx_testkit::build_record::DEPLOYMENT_PROFILES;
    if let Some(p) = profile
        && !known.contains(&p)
    {
        bail!("--deployment-profile must be one of {known:?}, not {p:?}");
    }
    if class == "ws" {
        if let Some(p) = profile {
            bail!("a ws artifact names no deployment profile (got {p}; SEAM-01 INV-WS-55)");
        }
        return Ok(None);
    }
    if target != AARCH64 && target != X86_64 {
        bail!("a card artifact targets {AARCH64} or {X86_64}, not {target} (SEAM-01 §3.22)");
    }
    match profile.unwrap_or("bluefield") {
        "bluefield" => {
            if target != AARCH64 {
                bail!(
                    "a bluefield card artifact is {AARCH64} only; for {target}, state --deployment-profile \
                     generic-host (SEAM-01 §3.22)"
                );
            }
            Ok(None)
        }
        _ => {
            if !has_generic_feature {
                bail!(
                    "{pkg} declares no `generic` feature set, which a generic-host build uses (SEAM-01 §3.22, XO \
                     ruling R-H)"
                );
            }
            Ok(Some("generic-host".to_owned()))
        }
    }
}

/// SEAM-01 INV-WS-55 (§3.22, XO rulings R-D and R-H): the per-profile graph audit, both ways. A `generic-host` card
/// artifact contains no CP-015 and no `nv-stx-nvidia*` crate on either architecture. The other `[native-providers]`
/// crates (the CP-010..012 software providers) are allowed, since SEAM-16 OD-EXT-31 (a) keeps them with an optional
/// `doca` engine feature, and the absence of `nv-stx-nvidia*` proves that feature is off. A `bluefield` card artifact of
/// a package that declares `provider-cp-015` contains CP-015.
pub fn audit_profile(
    pkg: &str,
    generic: bool,
    declares_cp015: bool,
    nodes: &[Node],
    f: &mut Findings,
) {
    if generic {
        for n in nodes {
            if n.name == CP015 || n.name.starts_with("nv-stx-nvidia") {
                f.err(format!(
                    "INV-WS-55: the generic-host build of {pkg} contains {} (no NVIDIA code in a generic artifact)",
                    n.name
                ));
            }
        }
    } else if declares_cp015 && !nodes.iter().any(|n| n.name == CP015) {
        f.err(format!(
            "INV-WS-55: the bluefield build of {pkg} declares provider-cp-015 but its graph does not contain {CP015}"
        ));
    }
}

/// Whether the artifact's rustls is built with the `ring` provider (a third-party feature, e.g. tonic 0.12's
/// `tokio-rustls/ring`). rustls then has two providers (aws-lc-rs is always there, INV-WS-11) and its process-default
/// entry points cannot choose one, so the artifact must install aws-lc-rs as the default itself (SEAM-01 INV-WS-52).
pub fn needs_default_provider(nodes: &[Node]) -> bool {
    nodes
        .iter()
        .any(|n| n.name == "rustls" && n.features.iter().any(|f| f == "ring"))
}

/// Whether `src` calls (not defines) an aws-lc-rs process-default installer: CP-019's `install_crypto_provider()`, or
/// rustls's `CryptoProvider::install_default()` (first-party code can name only aws-lc-rs providers, INV-WS-11).
/// Comments and strings do not count.
pub fn calls_installer(src: &str) -> bool {
    let code = crate::util::strip_rust_noncode(src);
    let Ok(re) = Regex::new(r"\binstall_crypto_provider\s*\(|\.\s*install_default\s*\(") else {
        return false;
    };
    re.find_iter(&code)
        .any(|m| !code[..m.start()].trim_end().ends_with("fn"))
}

/// The source files of one build target: its root file and every file its `mod name;` declarations reach (`name.rs`
/// or `name/mod.rs` beside a `main.rs`/`lib.rs`/`mod.rs`, else in the directory named after the file). `#[path]`
/// attributes are not followed. Used so that one binary's call cannot satisfy another target (plan-check M1).
pub fn target_sources(root_file: &Path) -> Vec<PathBuf> {
    let Ok(mod_decl) =
        Regex::new(r"(?m)^\s*(?:pub(?:\([^)]*\))?\s+)?mod\s+([A-Za-z_][A-Za-z0-9_]*)\s*;")
    else {
        return vec![root_file.to_path_buf()];
    };
    let mut out = Vec::new();
    let mut todo = vec![root_file.to_path_buf()];
    while let Some(f) = todo.pop() {
        if out.contains(&f) {
            continue;
        }
        let Ok(text) = std::fs::read_to_string(&f) else {
            continue;
        };
        let stem = f.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
        let parent = f.parent().unwrap_or(Path::new("."));
        let dir = if ["main", "lib", "mod"].contains(&stem) {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        for c in mod_decl.captures_iter(&crate::util::strip_rust_noncode(&text)) {
            let name = &c[1];
            for cand in [
                dir.join(format!("{name}.rs")),
                dir.join(name).join("mod.rs"),
            ] {
                if cand.is_file() {
                    todo.push(cand);
                    break;
                }
            }
        }
        out.push(f);
    }
    out
}

/// SEAM-01 INV-WS-52 (CT-WS-48): an artifact whose rustls has the `ring` provider must call an aws-lc-rs installer in
/// its own target sources. This proves the call is present, not that it runs before the first TLS client is built;
/// that ordering is the service's own startup test.
pub fn audit_default_provider(
    artifact: &str,
    nodes: &[Node],
    sources: &[(PathBuf, String)],
    f: &mut Findings,
) {
    if needs_default_provider(nodes) && !sources.iter().any(|(_, s)| calls_installer(s)) {
        f.err(format!(
            "INV-WS-52: {artifact} links rustls with the `ring` provider (a third-party feature), so rustls has two \
             providers; its sources ({} file(s)) must install aws-lc-rs as the process default (CP-019 \
             `install_crypto_provider()`) before any TLS client is built",
            sources.len()
        ));
    }
}

/// First-party crate names referenced by symbols of a binary (legacy and v0 mangling carry the crate name).
pub fn symbol_crates(data: &[u8]) -> BTreeSet<String> {
    use object::{Object, ObjectSymbol};
    let mut out = BTreeSet::new();
    let Ok(file) = object::File::parse(data) else {
        return out;
    };
    let Ok(re) = Regex::new(r"(\d+)(nv_stx_[a-z0-9_]+)") else {
        return out;
    };
    for s in file.symbols() {
        let Ok(name) = s.name() else { continue };
        for c in re.captures_iter(name) {
            if let Ok(len) = c[1].parse::<usize>()
                && let Some(n) = c[2].get(..len)
            {
                out.insert(n.to_owned());
            }
        }
    }
    out
}

/// INV-WS-09 at the linked-artifact level: crates whose code a core-only binary may contain.
pub fn check_linked(bin: &str, crates: &BTreeSet<String>, layers: &Layers, f: &mut Findings) {
    let allowed: Option<Vec<String>> = layers.artifacts.get(bin).cloned();
    for c in crates {
        let pkg = c.replace('_', "-");
        if layers.core_only.bins.iter().any(|b| b == bin) {
            let banned = pkg.starts_with("nv-stx-cp-")
                || [
                    "nv-stx-authn-reference",
                    "nv-stx-nvidia",
                    "nv-stx-nvidia-sys",
                    "nv-stx-kms-core",
                    "nv-stx-object-io",
                    "nv-stx-extension",
                ]
                .contains(&pkg.as_str());
            if banned {
                f.err(format!("INV-WS-09: {bin} contains code of {pkg}"));
            }
        }
        if bin == "nv-stx-helper"
            && let Some(a) = &allowed
            && !a.contains(&pkg)
            && pkg != bin
            && pkg != "nv-stx-agent"
        {
            f.err(format!(
                "INV-WS-09: nv-stx-helper contains code of {pkg}, outside its [artifacts] list"
            ));
        }
    }
}

/// INV-WS-51: SBOM provenance of a vendored crate: the upstream repository and commit, and the registered tree
/// digest (crates.io checksums do not exist for path packages).
pub fn vendored_provenance(component: &mut serde_json::Value, t: &crate::vendored::Tree) {
    component["externalReferences"] =
        json!([{"type": "vcs", "url": t.upstream, "comment": format!("commit {}", t.commit)}]);
    component["properties"] = json!([
        {"name": "nv-stx:source", "value": "vendored"},
        {"name": "nv-stx:vendored-path", "value": t.path},
        {"name": "nv-stx:tree-sha256", "value": t.tree_sha256}
    ]);
}

/// CT-WS-32 / INV-WS-44: every closure crate with a `links` key or a declared native library is in the inventory.
pub fn inventory_complete(
    inventory: &serde_json::Value,
    closure_native: &BTreeSet<String>,
    f: &mut Findings,
) {
    let listed: BTreeSet<String> = inventory["third_party_native"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|x| x["crate"].as_str().map(str::to_owned))
        .collect();
    for c in closure_native {
        if !listed.contains(c) {
            f.err(format!(
                "INV-WS-44: native dependency {c} missing from the unsafe/FFI inventory"
            ));
        }
    }
}

/// CT-WS-29: two build records of one revision declare the same ARM64 payload.
pub fn compare(a: &BuildRecord, b: &BuildRecord) -> Findings {
    let mut f = Findings::default();
    let mut na = a.binary.needed.clone();
    let mut nb = b.binary.needed.clone();
    na.sort();
    nb.sort();
    let pairs = [
        ("artifact", a.artifact.clone(), b.artifact.clone()),
        // SEAM-01 INV-WS-50: test tooling is never compared with a product artifact
        (
            "artifact_kind",
            format!("{:?}", a.kind()),
            format!("{:?}", b.kind()),
        ),
        ("target", a.target.clone(), b.target.clone()),
        (
            "cpu_baseline",
            a.cpu_baseline.clone(),
            b.cpu_baseline.clone(),
        ),
        (
            "binary.glibc_max",
            a.binary.glibc_max.clone(),
            b.binary.glibc_max.clone(),
        ),
        ("binary.needed", na.join(","), nb.join(",")),
        ("features", a.features.join(","), b.features.join(",")),
        (
            "dependency_closure_sha256",
            a.dependency_closure_sha256.clone(),
            b.dependency_closure_sha256.clone(),
        ),
        (
            "lockfile_sha256",
            a.lockfile_sha256.clone(),
            b.lockfile_sha256.clone(),
        ),
        (
            "source.revision",
            a.source.revision.clone(),
            b.source.revision.clone(),
        ),
        (
            "source.tree_sha256",
            a.source.tree_sha256.clone(),
            b.source.tree_sha256.clone(),
        ),
        ("profile", a.profile.clone(), b.profile.clone()),
    ];
    for (k, x, y) in pairs {
        if x != y {
            f.err(format!("INV-WS-46: {k} differs: {x} vs {y}"));
        }
    }
    f
}

fn cmd_out(args: &[&str]) -> String {
    let Some((c, rest)) = args.split_first() else {
        return String::new();
    };
    run_capture(Command::new(c).args(rest)).unwrap_or_default()
}

/// Like `cmd_out`, run in `dir`, so rustup resolves the same `rust-toolchain.toml` as the build itself.
fn cmd_out_in(dir: &Path, args: &[&str]) -> String {
    let Some((c, rest)) = args.split_first() else {
        return String::new();
    };
    run_capture(Command::new(c).current_dir(dir).args(rest)).unwrap_or_default()
}

/// Digest of the tracked source tree: `git ls-files` when `.git` exists, otherwise every file except `target/`
/// (a `git archive` tree), as sorted `path\0sha256\n` lines; identical for a checkout and its archive.
pub fn tree_digest(root: &Path) -> Result<String> {
    let files: Vec<String> = if root.join(".git").exists() {
        run_capture(
            Command::new("git")
                .current_dir(root)
                .args(["ls-files", "-z"]),
        )?
        .split('\0')
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect()
    } else {
        crate::util::walk(root)
            .iter()
            .map(|p| crate::util::rel(root, p))
            .collect()
    };
    let mut lines = Vec::new();
    for f in files {
        let p = root.join(&f);
        if p.is_file() {
            lines.push(format!("{f}\0{}\n", sha256_file(&p)?));
        }
    }
    lines.sort();
    Ok(sha256_hex(lines.concat().as_bytes()))
}

fn builder_image(given: &str) -> String {
    let os = read(Path::new("/etc/os-release"))
        .ok()
        .and_then(|t| {
            t.lines().find_map(|l| {
                l.strip_prefix("PRETTY_NAME=")
                    .map(|x| x.trim_matches('"').to_owned())
            })
        })
        .unwrap_or_else(|| "unknown-os".into());
    let pkgs = cmd_out(&["dpkg-query", "-W", "-f", "${Package} ${Version}\n"]);
    let pk = if pkgs.is_empty() {
        "no-dpkg".into()
    } else {
        format!("dpkg-sha256:{}", sha256_hex(pkgs.as_bytes()))
    };
    format!("{given}; {os}; {pk}")
}

fn netns_available() -> bool {
    Command::new("unshare")
        .args(["-rn", "true"])
        .status()
        .is_ok_and(|s| s.success())
}

/// The artifact name: the example, the binary or the package's own binary. `--bin` and `--example` are exclusive
/// (SEAM-01 0.6, CT-WS-44).
pub fn artifact_name(o: &Opts) -> Result<String> {
    match (&o.bin, &o.example) {
        (Some(_), Some(_)) => bail!("dist: --bin and --example are mutually exclusive (CT-WS-44)"),
        (None, Some(e)) => Ok(e.clone()),
        (Some(b), None) => Ok(b.clone()),
        (None, None) => Ok(o.package.clone()),
    }
}

/// `target/dist/<target>/<artifact>` for a binary, `target/dist/<target>/examples/<name>` for an example, so an
/// example never overwrites a binary of the same name.
pub fn dist_dir(root: &Path, o: &Opts, artifact: &str) -> PathBuf {
    let base = root.join("target/dist").join(&o.target);
    if o.example.is_some() {
        base.join("examples").join(artifact)
    } else {
        base.join(artifact)
    }
}

/// Where cargo leaves the built executable (`examples/` for an example).
pub fn built_path(root: &Path, o: &Opts, artifact: &str) -> PathBuf {
    let dir = if o.profile == "release" {
        "release"
    } else {
        "debug"
    };
    let base = root.join("target").join(&o.target).join(dir);
    if o.example.is_some() {
        base.join("examples").join(artifact)
    } else {
        base.join(artifact)
    }
}

/// The record's kind: absent for a binary (records stay as before SEAM-01 0.6), `example` for test tooling.
pub fn record_kind(o: &Opts) -> Option<ArtifactKind> {
    o.example.as_ref().map(|_| ArtifactKind::Example)
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    let artifact = artifact_name(o)?;
    // SEAM-01 INV-WS-55: class, profile and triple are settled before anything is built (§3.22)
    let ws = Workspace::load(root)?;
    let Some(pkg) = ws.pkgs.get(&o.package) else {
        bail!("dist: no workspace package {}", o.package);
    };
    let class = resolve_class(o.artifact_class.as_deref(), &pkg.meta_list("targets"))?;
    let record_profile = resolve_profile(
        &o.package,
        &class,
        o.deployment_profile.as_deref(),
        &o.target,
        pkg.features.contains_key("generic"),
    )?;
    // a generic-host build is the package's named `generic` feature set; extra --features stay additive and audited
    let mut eo = o.clone();
    if record_profile.is_some() {
        eo.no_default_features = true;
        if !eo.features.iter().any(|f| f == "generic") {
            eo.features.insert(0, "generic".to_owned());
        }
    }
    let profile = Profile {
        record: record_profile,
        declares_cp015: pkg.features.contains_key("provider-cp-015"),
    };
    let out = dist_dir(root, o, &artifact);
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    std::fs::create_dir_all(&out)?;
    let result = build(root, &eo, &artifact, &class, &profile, &out);
    match result {
        Ok(true) => Ok(true),
        Ok(false) => {
            std::fs::remove_dir_all(&out).ok();
            println!("dist: FAIL; partial outputs removed");
            Ok(false)
        }
        Err(e) => {
            std::fs::remove_dir_all(&out).ok();
            Err(e)
        }
    }
}

/// The deployment profile of one `card` build (SEAM-01 0.14 §3.22).
struct Profile {
    /// The build record's `deployment_profile`: `None` for `ws` and `bluefield`, `generic-host` otherwise.
    record: Option<String>,
    /// The package declares `provider-cp-015`, so a `bluefield` build must contain CP-015.
    declares_cp015: bool,
}

#[allow(clippy::print_stdout)]
fn build(
    root: &Path,
    o: &Opts,
    artifact: &str,
    class: &str,
    profile: &Profile,
    out: &Path,
) -> Result<bool> {
    let ws = Workspace::load(root)?;
    let layers = Layers::load(root)?;
    let policy = Policy::load(root)?;
    let mut checks = BTreeMap::new();
    let mut gate = |name: &str, ok: bool| {
        checks.insert(name.to_owned(), if ok { "pass" } else { "fail" }.to_owned());
        ok
    };
    // 1. workspace gates
    let mut ok = gate(
        "check-layers",
        crate::layers::check(&ws, &layers).report("dist: check-layers"),
    );
    ok &= gate("check-seams", crate::seams::run(root, false)?);
    ok &= gate("check-unsafe", crate::unsafe_check::run(root)?);
    let deny = Command::new("cargo")
        .current_dir(root)
        .args(["deny", "--locked", "check", "bans", "licenses", "sources"])
        .status()
        .context("cargo-deny must be installed on the builder")?
        .success();
    ok &= gate("cargo-deny", deny);
    // 2. resolved graph: feature audit and core-only closure
    // An example links the package's dev-dependencies too, so its graph is `normal,dev` (a superset of what the
    // example uses); a binary's graph stays `normal` (SEAM-01 0.6 §3.16).
    let edges = if o.example.is_some() {
        "normal,dev"
    } else {
        "normal"
    };
    let mut tree = Command::new("cargo");
    tree.current_dir(root).args([
        "tree", "--locked", "-e", edges, "--prefix", "none", "-f", "{p}|{f}", "-p", &o.package,
        "--target", &o.target,
    ]);
    if o.no_default_features {
        tree.arg("--no-default-features");
    }
    if !o.features.is_empty() {
        tree.args(["--features", &o.features.join(",")]);
    }
    let nodes = parse_tree(&run_capture(&mut tree)?);
    let mut audit = Findings::default();
    audit_graph(&o.package, class, &nodes, &layers, &mut audit);
    if class == "card" {
        audit_profile(
            &o.package,
            profile.record.is_some(),
            profile.declares_cp015,
            &nodes,
            &mut audit,
        );
    }
    // SEAM-01 INV-WS-52: the built target's own sources (not the package's other targets) install aws-lc-rs as the
    // process default when its rustls also has the ring provider; an unresolvable target leaves no source, so it fails
    let (kind, tname) = match &o.example {
        Some(e) => ("example", e.clone()),
        None => ("bin", o.bin.clone().unwrap_or_else(|| o.package.clone())),
    };
    let bins: Vec<&crate::workspace::Target> = ws
        .pkgs
        .get(&o.package)
        .map(|p| {
            p.targets
                .iter()
                .filter(|t| t.kind.iter().any(|k| k == kind))
                .collect()
        })
        .unwrap_or_default();
    let target = bins
        .iter()
        .find(|t| t.name == tname)
        .or(if bins.len() == 1 { bins.first() } else { None });
    let sources: Vec<(PathBuf, String)> = target
        .map(|t| target_sources(&t.src_path))
        .unwrap_or_default()
        .into_iter()
        .filter_map(|p| std::fs::read_to_string(&p).ok().map(|s| (p, s)))
        .collect();
    audit_default_provider(artifact, &nodes, &sources, &mut audit);
    ok &= gate("release-feature-audit", audit.report("dist: feature audit"));
    // CT-WS-14: the toolchain that builds is the pinned one, so the record's toolchain.rustc equals the pin of its
    // own revision (checked here at build time, never against a later pin)
    let mut pin_f = Findings::default();
    let pin = crate::seams::parse_pin(
        "rust-toolchain.toml",
        &read(&root.join("rust-toolchain.toml"))?,
        &mut pin_f,
    )?;
    if !rustc_matches_pin(&cmd_out_in(root, &["rustc", "-V"]), &pin.channel) {
        pin_f.err(format!(
            "INV-WS-12: `rustc -V` is not the pinned {} (CT-WS-14)",
            pin.channel
        ));
    }
    ok &= gate("toolchain-pin", pin_f.report("dist: toolchain pin"));
    if !ok {
        return Ok(false);
    }
    let features = nodes
        .iter()
        .find(|n| n.name == o.package)
        .map(|n| n.features.clone())
        .unwrap_or_default();
    // 3. fetch once, then build offline in a scrubbed environment
    if !Command::new("cargo")
        .current_dir(root)
        .args(["fetch", "--locked", "--target", &o.target])
        .status()?
        .success()
    {
        bail!("cargo fetch --locked failed");
    }
    let lock_sha = sha256_file(&root.join("Cargo.lock"))?;
    let rustc_vv = cmd_out_in(root, &["rustc", "-vV"]);
    let rustc_v = rustc_vv.lines().next().unwrap_or_default().to_owned();
    let host = rustc_vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap_or_default()
        .to_owned();
    let revision = match &o.source_revision {
        Some(r) => r.clone(),
        None => cmd_out(&["git", "-C", &root.to_string_lossy(), "rev-parse", "HEAD"])
            .trim()
            .to_owned(),
    };
    if revision.is_empty() {
        bail!("no source revision: pass --source-revision when building from an archive");
    }
    let dirty = root.join(".git").exists()
        && !cmd_out(&[
            "git",
            "-C",
            &root.to_string_lossy(),
            "status",
            "--porcelain",
            "--untracked-files=no",
        ])
        .trim()
        .is_empty();
    let netns = netns_available();
    if !netns && o.profile == "release" && !o.allow_cargo_offline {
        bail!(
            "network isolation (`unshare -rn`) is unavailable; refusing a release build (INV-WS-29, CT-WS-17)"
        );
    }
    let home = std::env::var("HOME").unwrap_or_default();
    let cargo_home = std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{home}/.cargo"));
    let rustup_home = std::env::var("RUSTUP_HOME").unwrap_or_else(|_| format!("{home}/.rustup"));
    let mut b = if netns {
        let mut c = Command::new("unshare");
        c.args(["-rn", "cargo"]);
        c
    } else {
        Command::new("cargo")
    };
    b.current_dir(root).env_clear();
    b.env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("CARGO_HOME", &cargo_home)
        .env("RUSTUP_HOME", &rustup_home)
        .env("LANG", "C.UTF-8")
        .env("CARGO_NET_OFFLINE", "true")
        .env("NV_STX_SOURCE_REVISION", &revision)
        .env("NV_STX_BUILD_PROFILE", &o.profile)
        .env("NV_STX_LOCK_SHA256", &lock_sha)
        .env("NV_STX_TOOLCHAIN", &rustc_v);
    b.args([
        "build",
        "--locked",
        "--offline",
        "-p",
        &o.package,
        "--target",
        &o.target,
    ]);
    b.args(if o.profile == "release" {
        vec!["--release"]
    } else {
        vec!["--profile", "dev"]
    });
    if let Some(bin) = &o.bin {
        b.args(["--bin", bin]);
    }
    if let Some(ex) = &o.example {
        b.args(["--example", ex]);
    }
    if let Some(j) = &o.jobs {
        b.args(["-j", j]);
    }
    if o.no_default_features {
        b.arg("--no-default-features");
    }
    if !o.features.is_empty() {
        b.args(["--features", &o.features.join(",")]);
    }
    if !b.status().context("running cargo build")?.success() {
        println!("dist: cargo build failed");
        return Ok(false);
    }
    let built: PathBuf = built_path(root, o, artifact);
    let raw = std::fs::read(&built).with_context(|| format!("reading {}", built.display()))?;
    // 4. ELF checks and linked-code check
    let facts = elf_facts(&raw)?;
    let mut elf = Findings::default();
    check_elf(&facts, &o.target, &mut elf);
    check_linked(artifact, &symbol_crates(&raw), &layers, &mut elf);
    if !gate("elf", elf.report("dist: ELF and linked-code checks")) {
        return Ok(false);
    }
    // 5. debug split
    let build_id = facts.build_id.clone().unwrap_or_default();
    let objcopy = if o.target.starts_with("aarch64") && !host.starts_with("aarch64") {
        "aarch64-linux-gnu-objcopy"
    } else {
        "objcopy"
    };
    if build_id.len() < 4 {
        bail!("build-id `{build_id}` is too short for a .build-id path (INV-WS-32)");
    }
    let dbg_rel = format!(".build-id/{}/{}.debug", &build_id[..2], &build_id[2..]);
    let dbg = out.join(&dbg_rel);
    std::fs::create_dir_all(dbg.parent().context("debug dir")?)?;
    let bin_out = out.join(artifact);
    run_capture(
        Command::new(objcopy)
            .arg("--only-keep-debug")
            .arg(&built)
            .arg(&dbg),
    )?;
    run_capture(
        Command::new(objcopy)
            .arg("--strip-debug")
            .arg(format!("--add-gnu-debuglink={}", dbg.display()))
            .arg(&built)
            .arg(&bin_out),
    )?;
    let dbg_facts = elf_facts(&std::fs::read(&dbg)?)?;
    if dbg_facts.build_id.as_deref() != Some(build_id.as_str()) {
        bail!("debug file build-id does not match the executable (INV-WS-32)");
    }
    let stripped = std::fs::read(&bin_out)?;
    // 6. SBOM, unsafe/FFI inventory, dependency closure
    let lock = crate::util::parse_lock(&read(&root.join("Cargo.lock"))?)?;
    let sums: BTreeMap<(String, String), String> = lock
        .iter()
        .filter_map(|e| Some(((e.name.clone(), e.version.clone()), e.checksum.clone()?)))
        .collect();
    let vendored = crate::vendored::Registry::load(root)?;
    let vendored_tree = |name: &str, version: &str| -> Option<&crate::vendored::Tree> {
        let tp = ws
            .third_party
            .values()
            .find(|t| t.vendored && t.name == name && t.version == version)?;
        vendored
            .tree
            .iter()
            .find(|t| t.crates.iter().any(|c| c == name) && tp.dir.starts_with(root.join(&t.path)))
    };
    let closure_lines: Vec<String> = nodes
        .iter()
        .map(|n| {
            let src = if ws.pkgs.contains_key(&n.name) {
                "path"
            } else if vendored_tree(&n.name, &n.version).is_some() {
                "vendored"
            } else {
                "crates.io"
            };
            format!("{} {} {src}\n", n.name, n.version)
        })
        .collect();
    let closure_sha = sha256_hex(closure_lines.concat().as_bytes());
    let components: Vec<serde_json::Value> = nodes
        .iter()
        .map(|n| {
            let mut c = json!({"type": "library", "name": n.name, "version": n.version,
                               "purl": format!("pkg:cargo/{}@{}", n.name, n.version)});
            if let Some(s) = sums.get(&(n.name.clone(), n.version.clone())) {
                c["hashes"] = json!([{"alg": "SHA-256", "content": s}]);
            }
            if let Some(t) = vendored_tree(&n.name, &n.version) {
                vendored_provenance(&mut c, t);
            }
            c
        })
        .collect();
    let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": artifact, "version": ws.pkgs.get(&o.package).map(|p| p.version.clone())}},
        "components": components});
    let sbom_path = out.join("sbom.cdx.json");
    std::fs::write(&sbom_path, serde_json::to_vec_pretty(&sbom)?)?;
    let names: BTreeSet<&str> = nodes.iter().map(|n| n.name.as_str()).collect();
    let first_party_unsafe: Vec<serde_json::Value> = nodes
        .iter()
        .filter_map(|n| ws.pkgs.get(&n.name))
        .filter(|p| p.meta_str("unsafe-policy").is_some_and(|x| x != "forbid"))
        .map(|p| json!({"crate": p.name, "policy": p.meta_str("unsafe-policy"), "modules": p.meta_list("unsafe-modules")}))
        .collect();
    let mut closure_native = BTreeSet::new();
    let mut third = Vec::new();
    for tp in ws
        .third_party
        .values()
        .filter(|t| names.contains(t.name.as_str()))
    {
        if nodes
            .iter()
            .any(|n| n.name == tp.name && n.version == tp.version)
        {
            let declared = policy.native().get(&tp.name);
            if tp.links.is_some() || declared.is_some() {
                closure_native.insert(tp.name.clone());
                third.push(json!({"crate": tp.name, "version": tp.version, "links": tp.links,
                                  "library": declared.and_then(|d| d.get("library")).and_then(|x| x.as_str())}));
            }
        }
    }
    // SEAM-01 INV-WS-51: vendored third-party source is listed with its pin; native vendored code joins the
    // native inventory (INV-WS-44).
    let mut third_vendored = Vec::new();
    for n in &nodes {
        if let Some(t) = vendored_tree(&n.name, &n.version) {
            third_vendored.push(json!({"crate": n.name, "version": n.version, "upstream": t.upstream,
                                       "commit": t.commit, "tree_sha256": t.tree_sha256, "native": t.native}));
            if t.native && closure_native.insert(n.name.clone()) {
                third.push(json!({"crate": n.name, "version": n.version, "links": null,
                                  "library": format!("vendored native code ({})", t.path)}));
            }
        }
    }
    let inventory = json!({"artifact": artifact, "first_party_unsafe": first_party_unsafe, "third_party_native": third,
                           "third_party_vendored": third_vendored});
    let mut inv = Findings::default();
    inventory_complete(&inventory, &closure_native, &mut inv);
    for c in &closure_native {
        let vendored_native = nodes
            .iter()
            .any(|n| &n.name == c && vendored_tree(&n.name, &n.version).is_some_and(|t| t.native));
        if !policy.native().contains_key(c) && !vendored_native {
            inv.err(format!("INV-WS-44: {c} links native code but is not declared in dependency-policy.toml [native]"));
        }
    }
    if !gate("unsafe-inventory", inv.report("dist: unsafe/FFI inventory")) {
        return Ok(false);
    }
    let inv_path = out.join("unsafe-inventory.json");
    std::fs::write(&inv_path, serde_json::to_vec_pretty(&inventory)?)?;
    let cpu = cmd_out_in(root, &["rustc", "--print", "cfg", "--target", &o.target])
        .lines()
        .filter_map(|l| {
            l.strip_prefix("target_feature=")
                .map(|x| x.trim_matches('"').to_owned())
        })
        .collect::<Vec<_>>()
        .join(",");
    let linker = if o.target.starts_with("aarch64") {
        "aarch64-linux-gnu-gcc"
    } else {
        "cc"
    };
    let record = BuildRecord {
        schema: evidence::BUILD_RECORD.into(),
        artifact: artifact.to_owned(),
        artifact_kind: record_kind(o),
        package: o.package.clone(),
        version: ws
            .pkgs
            .get(&o.package)
            .map(|p| p.version.clone())
            .unwrap_or_default(),
        artifact_class: class.to_owned(),
        // SEAM-01 INV-WS-55: (§3.22, D35 item 2) `generic-host` for a generic build, nothing for `bluefield` (absent
        // means `bluefield`, so those records keep their bytes). Both SEAM-19 step-4 verifiers still refuse the field
        // until the C1/C2/C9 change, so a generic artifact builds but cannot be packaged yet: that fails closed.
        deployment_profile: profile.record.clone(),
        profile: o.profile.clone(),
        target: o.target.clone(),
        cpu_baseline: cpu,
        features,
        source: Source {
            revision,
            dirty,
            tree_sha256: tree_digest(root)?,
        },
        lockfile_sha256: lock_sha,
        dependency_closure_sha256: closure_sha,
        toolchain: Toolchain {
            rustc: rustc_vv.trim().to_owned(),
            cargo: cmd_out(&["cargo", "-V"]).trim().to_owned(),
            host,
            linker: cmd_out(&[linker, "--version"])
                .lines()
                .next()
                .unwrap_or_default()
                .to_owned(),
        },
        builder: Builder {
            image: builder_image(&o.builder_image),
            network: if netns { "offline" } else { "cargo-offline" }.into(),
            kind: o.builder_kind.clone(),
        },
        native_sdk: None,
        binary: Binary {
            sha256: sha256_hex(&stripped),
            size_bytes: u64::try_from(stripped.len())?,
            build_id,
            elf_machine: facts.machine.clone(),
            glibc_max: glibc_max(&facts),
            needed: facts.needed.clone(),
        },
        debug: Debug {
            path: dbg_rel,
            sha256: sha256_file(&dbg)?,
        },
        sbom: Digest {
            sha256: sha256_file(&sbom_path)?,
        },
        unsafe_inventory: Digest {
            sha256: sha256_file(&inv_path)?,
        },
        checks,
    };
    let tmp = out.join("build-record.v1.json.tmp");
    std::fs::write(&tmp, serde_json::to_vec_pretty(&record)?)?;
    std::fs::rename(&tmp, out.join("build-record.v1.json"))?;
    println!("dist: wrote {}", out.join("build-record.v1.json").display());
    Ok(true)
}

/// `dist-compare <a> <b>` entry point.
pub fn run_compare(a: &Path, b: &Path) -> Result<bool> {
    let ra: BuildRecord = serde_json::from_str(&read(a)?)?;
    let rb: BuildRecord = serde_json::from_str(&read(b)?)?;
    Ok(compare(&ra, &rb).report("dist-compare"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layers() -> Layers {
        Layers::parse(include_str!("../../../schemas/workspace/layers.toml")).unwrap()
    }
    fn n(name: &str, feats: &[&str]) -> Node {
        Node {
            name: name.into(),
            version: "0.1.0".into(),
            features: feats.iter().map(|s| (*s).to_owned()).collect(),
        }
    }

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    #[test]
    fn ct_ws_52_dist_class_never_follows_the_triple() {
        // PRESERVE: the flag, else the package's single declared class
        assert_eq!(resolve_class(Some("ws"), &s(&["card"])).unwrap(), "ws");
        assert_eq!(resolve_class(None, &s(&["card"])).unwrap(), "card");
        assert_eq!(resolve_class(None, &s(&["ws"])).unwrap(), "ws");
        // DENY: a dual-class package must say which; an unknown class; a package with no runs-on class
        assert!(resolve_class(None, &s(&["card", "ws"])).is_err());
        assert!(resolve_class(Some("server"), &s(&["card"])).is_err());
        assert!(resolve_class(None, &s(&["portable"])).is_err());
    }

    #[test]
    fn ct_ws_52_dist_profile_class_triple() {
        let r = |class, profile, target, generic| {
            resolve_profile("pkg", class, profile, target, generic)
        };
        // PRESERVE: the allowed combinations and the record value each writes
        assert_eq!(r("card", None, AARCH64, false).unwrap(), None);
        assert_eq!(r("card", Some("bluefield"), AARCH64, false).unwrap(), None);
        assert_eq!(
            r("card", Some("generic-host"), X86_64, true)
                .unwrap()
                .as_deref(),
            Some("generic-host")
        );
        assert_eq!(
            r("card", Some("generic-host"), AARCH64, true)
                .unwrap()
                .as_deref(),
            Some("generic-host")
        );
        assert_eq!(r("ws", None, X86_64, false).unwrap(), None);
        // DENY: a ws profile; bluefield (explicit or absent) on x86_64; generic without the feature set; an unknown
        // profile; a card target that is neither server triple
        assert!(r("ws", Some("generic-host"), X86_64, true).is_err());
        let absent = r("card", None, X86_64, true).unwrap_err().to_string();
        assert!(
            absent.contains("state --deployment-profile generic-host"),
            "{absent}"
        );
        assert!(r("card", Some("bluefield"), X86_64, true).is_err());
        assert!(r("card", Some("generic-host"), X86_64, false).is_err());
        assert!(r("card", Some("generic"), X86_64, true).is_err());
        assert!(
            r(
                "card",
                Some("generic-host"),
                "riscv64gc-unknown-linux-gnu",
                true
            )
            .is_err()
        );
    }

    #[test]
    fn ct_ws_52_dist_graph_audit_both_ways() {
        let base = [n("nv-stx-storage", &[]), n("nv-stx-cp-014-xfs-store", &[])];
        let audit = |generic, cp015: bool, extra: &[&str]| {
            let mut g: Vec<Node> = base.to_vec();
            g.extend(extra.iter().map(|x| n(x, &[])));
            let mut f = Findings::default();
            audit_profile("nv-stx-storage", generic, cp015, &g, &mut f);
            f.errors
        };
        // generic-host: clean passes; CP-015 or any nv-stx-nvidia* crate is refused
        assert!(audit(true, true, &[]).is_empty());
        for bad in [CP015, "nv-stx-nvidia", "nv-stx-nvidia-sys"] {
            assert_eq!(audit(true, true, &[bad]).len(), 1, "{bad}");
        }
        // generic-host: a software-only CP-010..012 provider (no `doca` engine, so no nv-stx-nvidia*) passes
        // (SEAM-16 OD-EXT-31 (a)); built with its DOCA engine, the nv-stx-nvidia crate it pulls in is refused
        for sw in [
            "nv-stx-cp-010-compression",
            "nv-stx-cp-011-crypto-at-rest",
            "nv-stx-cp-012-ec",
        ] {
            assert!(audit(true, true, &[sw]).is_empty(), "{sw} software-only");
            assert_eq!(
                audit(true, true, &[sw, "nv-stx-nvidia"]).len(),
                1,
                "{sw} with doca"
            );
        }
        // bluefield: a package declaring provider-cp-015 must contain it; one that does not declare it need not
        assert!(audit(false, true, &[CP015]).is_empty());
        assert_eq!(audit(false, true, &[]).len(), 1);
        assert!(audit(false, false, &[]).is_empty());
    }

    /// The real resolved graphs agree with the audit (an oracle independent of the audit's own inputs): storage's
    /// `generic` feature set resolves no NVIDIA crate, and its default set and lb's do resolve CP-015.
    #[test]
    fn ct_ws_52_real_service_graphs_pass_the_profile_audit() {
        let tree = |pkg: &str, generic: bool| {
            let root = crate::root();
            let mut c = Command::new("cargo");
            c.current_dir(&root).args([
                "tree",
                "--locked",
                "--offline",
                "-e",
                "normal",
                "--prefix",
                "none",
                "-f",
                "{p}|{f}",
                "-p",
                pkg,
                "--target",
                X86_64,
            ]);
            if generic {
                c.args(["--no-default-features", "--features", "generic"]);
            }
            parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
        };
        for pkg in ["nv-stx-storage", "nv-stx-lb"] {
            let g = tree(pkg, true);
            assert!(
                g.iter().any(|x| x.name == pkg),
                "harness: empty graph for {pkg}"
            );
            let mut f = Findings::default();
            audit_profile(pkg, true, true, &g, &mut f);
            assert!(f.errors.is_empty(), "{pkg} generic: {:?}", f.errors);
            let d = tree(pkg, false);
            assert!(
                d.iter().any(|x| x.name == CP015),
                "{pkg} default lacks CP-015"
            );
            let mut f = Findings::default();
            audit_profile(pkg, false, true, &d, &mut f);
            assert!(f.errors.is_empty(), "{pkg} bluefield: {:?}", f.errors);
        }
    }

    #[test]
    fn ct_ws_08_elf_checks() {
        let good = ElfFacts {
            machine: "AArch64".into(),
            needed: vec!["libc.so.6".into(), "libgcc_s.so.1".into()],
            glibc: vec!["GLIBC_2.17".into(), "GLIBC_2.34".into()],
            build_id: Some("ab".repeat(20)),
        };
        let mut f = Findings::default();
        check_elf(&good, "aarch64-unknown-linux-gnu", &mut f);
        assert!(f.ok(), "{f:?}");
        assert_eq!(glibc_max(&good), "GLIBC_2.34");
        let host = ElfFacts {
            machine: "X86_64".into(),
            ..good.clone()
        };
        let mut f = Findings::default();
        check_elf(&host, "aarch64-unknown-linux-gnu", &mut f);
        assert!(
            f.has("ELF machine X86_64"),
            "a host-built binary is rejected"
        );
        let newer = ElfFacts {
            glibc: vec!["GLIBC_2.36".into()],
            ..good.clone()
        };
        let mut f = Findings::default();
        check_elf(&newer, "aarch64-unknown-linux-gnu", &mut f);
        assert!(f.has("GLIBC_2.36"));
        let ssl = ElfFacts {
            needed: vec!["libssl.so.3".into()],
            build_id: None,
            ..good
        };
        let mut f = Findings::default();
        check_elf(&ssl, "aarch64-unknown-linux-gnu", &mut f);
        assert!(f.has("libssl.so.3") && f.has("build-id"));
    }

    #[test]
    fn ct_ws_08_real_host_binary_parses() {
        let me = std::fs::read(std::env::current_exe().unwrap()).unwrap();
        let facts = elf_facts(&me).unwrap();
        assert!(facts.needed.iter().any(|x| x == "libc.so.6"), "{facts:?}");
        let mut f = Findings::default();
        check_elf(&facts, "aarch64-unknown-linux-gnu", &mut f);
        if cfg!(target_arch = "x86_64") {
            assert!(
                f.has("ELF machine X86_64"),
                "the x86_64 test binary must be rejected for the card target"
            );
        }
    }

    #[test]
    fn ct_ws_06_release_feature_audit() {
        let mut f = Findings::default();
        audit_graph(
            "nv-stx-lb",
            "card",
            &[n("nv-stx-provider-sdk", &["test-doubles"])],
            &layers(),
            &mut f,
        );
        assert!(f.has("test-doubles"));
        let mut f = Findings::default();
        audit_graph(
            "nv-stx-lb",
            "card",
            &[n("aws-lc-rs", &["alloc", "aws-lc-sys"])],
            &layers(),
            &mut f,
        );
        assert!(f.ok());
        assert!(
            forbidden_feature("insecure-tls")
                && forbidden_feature("dev-mode")
                && !forbidden_feature("devmode-view")
        );
    }

    #[test]
    fn ct_ws_07_core_only_closure_and_positive_control() {
        let mut f = Findings::default();
        audit_graph(
            "nv-stx-agent",
            "card",
            &[n("nv-stx-cp-014-xfs-store", &[])],
            &layers(),
            &mut f,
        );
        assert!(f.has("core-only nv-stx-agent links nv-stx-cp-014-xfs-store"));
        let mut f = Findings::default();
        audit_graph(
            "nv-stx-storage",
            "card",
            &[n("nv-stx-cp-014-xfs-store", &[])],
            &layers(),
            &mut f,
        );
        assert!(
            f.ok(),
            "nv-stx-storage does include CP-014 (positive control)"
        );
        let mut f = Findings::default();
        let crates: BTreeSet<String> = ["nv_stx_helper", "nv_stx_runtime", "nv_stx_kernel"]
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        check_linked("nv-stx-helper", &crates, &layers(), &mut f);
        assert!(
            !f.has("code of nv-stx-helper"),
            "the binary's own crate is not a foreign crate"
        );
        assert!(
            f.has("nv-stx-kernel"),
            "the helper may link only runtime, config, package, types, errors"
        );
    }

    #[test]
    fn ct_ws_36_card_nvstxctl_without_verifier() {
        let g = [
            n("nv-stxctl", &["verifier"]),
            n("nv-stx-identity", &["verifier"]),
        ];
        let mut f = Findings::default();
        audit_graph("nv-stxctl", "card", &g, &layers(), &mut f);
        assert!(f.has("CT-WS-36"));
        let mut f = Findings::default();
        audit_graph("nv-stxctl", "ws", &g, &layers(), &mut f);
        assert!(
            f.ok(),
            "the workstation bootstrap-verification build may enable it"
        );
    }

    #[test]
    fn ct_ws_32_inventory_names_native_libs() {
        let closure: BTreeSet<String> = ["aws-lc-sys".to_owned()].into_iter().collect();
        let inv = json!({"third_party_native": [{"crate": "aws-lc-sys"}]});
        let mut f = Findings::default();
        inventory_complete(&inv, &closure, &mut f);
        assert!(f.ok());
        let mut f = Findings::default();
        inventory_complete(&json!({"third_party_native": []}), &closure, &mut f);
        assert!(f.has("aws-lc-sys"));
    }

    #[test]
    fn ct_ws_46_sbom_vendored_provenance() {
        let t = crate::vendored::Registry::parse(
            "[[tree]]\npath = \"vendor/rust/toy-0000000\"\nupstream = \"https://example.invalid/toy\"\ncommit = \"0123456789abcdef0123456789abcdef01234567\"\ncommit-date = \"2026-10-01\"\nlicense = \"MIT\"\ntree-sha256 = \"ab\"\ncrates = [\"toy\"]\nconsumers = [\"c\"]\nnative = false\nreason = \"t\"\n",
        )
        .expect("registry")
        .tree
        .remove(0);
        let mut c = json!({"type": "library", "name": "toy", "version": "0.4.0"});
        vendored_provenance(&mut c, &t);
        assert_eq!(c["externalReferences"][0]["type"], "vcs");
        assert_eq!(
            c["externalReferences"][0]["url"],
            "https://example.invalid/toy"
        );
        assert_eq!(
            c["externalReferences"][0]["comment"],
            "commit 0123456789abcdef0123456789abcdef01234567"
        );
        assert_eq!(c["properties"][2]["value"], "ab");
    }

    #[test]
    fn ct_ws_29_payload_compare() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/workspace/fixtures/build-record.valid.json");
        let a: BuildRecord = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        let mut b = a.clone();
        b.builder.kind = "x86_64-cross".into();
        b.binary.sha256 = "0".repeat(64);
        assert!(
            compare(&a, &b).ok(),
            "byte-identical binaries are not required"
        );
        b.cpu_baseline.push_str(",sve");
        assert!(
            compare(&a, &b).has("cpu_baseline"),
            "an extra target feature is flagged"
        );
    }

    fn opts(bin: Option<&str>, example: Option<&str>) -> Opts {
        Opts {
            package: "nv-stx-testkit".into(),
            bin: bin.map(str::to_owned),
            example: example.map(str::to_owned),
            target: "aarch64-unknown-linux-gnu".into(),
            profile: "release".into(),
            ..Opts::default()
        }
    }

    #[test]
    fn ct_ws_44_dist_example_options_paths_and_kind() {
        let root = Path::new("/w");
        // DENY: --bin with --example
        assert!(artifact_name(&opts(Some("x"), Some("card-guard"))).is_err());
        // an example: its own name, examples/ paths, artifact_kind = example
        let ex = opts(None, Some("card-guard"));
        assert_eq!(artifact_name(&ex).unwrap(), "card-guard");
        assert_eq!(
            built_path(root, &ex, "card-guard"),
            Path::new("/w/target/aarch64-unknown-linux-gnu/release/examples/card-guard")
        );
        assert_eq!(
            dist_dir(root, &ex, "card-guard"),
            Path::new("/w/target/dist/aarch64-unknown-linux-gnu/examples/card-guard")
        );
        assert_eq!(record_kind(&ex), Some(ArtifactKind::Example));
        // PRESERVE: a binary keeps its paths and writes no artifact_kind (a pre-0.6 record)
        let bin = opts(None, None);
        assert_eq!(artifact_name(&bin).unwrap(), "nv-stx-testkit");
        assert_eq!(
            built_path(root, &bin, "nv-stx-testkit"),
            Path::new("/w/target/aarch64-unknown-linux-gnu/release/nv-stx-testkit")
        );
        assert_eq!(record_kind(&bin), None);
    }

    #[test]
    fn ct_ws_44_compare_refuses_bin_against_example() {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../schemas/workspace/fixtures/build-record.valid.json");
        let a: BuildRecord = serde_json::from_str(&std::fs::read_to_string(p).unwrap()).unwrap();
        assert_eq!(a.kind(), ArtifactKind::Bin, "an absent kind reads as bin");
        let mut b = a.clone();
        assert!(compare(&a, &b).ok(), "positive control");
        b.artifact_kind = Some(ArtifactKind::Bin);
        assert!(compare(&a, &b).ok(), "absent and explicit bin are one kind");
        b.artifact_kind = Some(ArtifactKind::Example);
        assert!(compare(&a, &b).has("artifact_kind"));
        // the absent field is not serialised, so a bin record keeps its pre-0.6 bytes
        let v = serde_json::to_value(&a).unwrap();
        assert!(v.get("artifact_kind").is_none());
    }

    #[test]
    fn ct_ws_14_build_toolchain_equals_pin() {
        assert!(rustc_matches_pin(
            "rustc 1.98.1 (48a229cea 2026-09-01)\nbinary: rustc",
            "1.98.1"
        ));
        assert!(!rustc_matches_pin(
            "rustc 1.99.1 (58cf8f9c3 2026-10-13)",
            "1.98.1"
        ));
        assert!(
            !rustc_matches_pin("rustc 1.98.10 (x 2027-01-01)", "1.98.1"),
            "no prefix match"
        );
        assert!(!rustc_matches_pin("", "1.98.1"));
    }

    #[test]
    fn tree_output_parses() {
        let t = "nv-stx-agent v0.1.0 (/r/services/nv-stx-agent)|\naws-lc-rs v1.18.2|alloc,aws-lc-sys\nzeroize v1.9.1| (*)\n";
        let g = parse_tree(t);
        assert_eq!(g.len(), 3);
        let aws = g.iter().find(|x| x.name == "aws-lc-rs").unwrap();
        assert_eq!(aws.features, vec!["alloc", "aws-lc-sys"]);
        assert_eq!(aws.version, "1.18.2");
    }

    /// CT-WS-48: only a rustls with the `ring` provider needs the installer; aws-lc-rs alone or no rustls does not.
    #[test]
    fn ct_ws_48_needs_default_provider() {
        assert!(needs_default_provider(&[n(
            "rustls",
            &["aws_lc_rs", "ring", "std"]
        )]));
        assert!(needs_default_provider(&[n("rustls", &["ring"])]));
        assert!(!needs_default_provider(&[n(
            "rustls",
            &["aws-lc-rs", "aws_lc_rs", "std"]
        )]));
        assert!(!needs_default_provider(&[n("tokio-rustls", &["ring"])]));
        assert!(!needs_default_provider(&[]));
    }

    /// CT-WS-48: a call counts, a definition, a comment or a string does not.
    #[test]
    fn ct_ws_48_calls_installer() {
        assert!(calls_installer(
            "fn main() { nv_stx_cp_019_tikv_metadata::client::install_crypto_provider()?; }"
        ));
        assert!(calls_installer(
            "let _ = rustls::crypto::aws_lc_rs::default_provider()\n    .install_default();"
        ));
        assert!(!calls_installer(
            "pub fn install_crypto_provider() -> Result<(), E> { Ok(()) }"
        ));
        assert!(!calls_installer(
            "// install_crypto_provider() runs in task 3\nfn main() {}"
        ));
        assert!(!calls_installer(
            "const S: &str = \"x.install_default()\";\nfn main() {}"
        ));
        assert!(!calls_installer("fn main() {}"));
    }

    /// CT-WS-48 DENY and PRESERVE: the storage-like graph (rustls with ring and aws_lc_rs) without the call fails;
    /// with the call, or without the ring provider, it passes.
    #[test]
    fn ct_ws_48_audit_default_provider() {
        let storage = [
            n("rustls", &["aws_lc_rs", "ring", "std"]),
            n("tonic", &["tls"]),
        ];
        let empty = [(PathBuf::from("src/main.rs"), "fn main() {}".to_owned())];
        let mut f = Findings::default();
        audit_default_provider("nv-stx-storage", &storage, &empty, &mut f);
        assert!(f.has("INV-WS-52: nv-stx-storage"), "{f:?}");
        let mut f = Findings::default();
        audit_default_provider("nv-stx-storage", &storage, &[], &mut f);
        assert!(
            f.has("INV-WS-52"),
            "no resolvable source fails closed: {f:?}"
        );
        let called = [(
            PathBuf::from("src/main.rs"),
            "fn main() { cp019::client::install_crypto_provider().ok(); }".to_owned(),
        )];
        let mut f = Findings::default();
        audit_default_provider("nv-stx-storage", &storage, &called, &mut f);
        assert!(f.ok(), "{f:?}");
        let mut f = Findings::default();
        audit_default_provider(
            "nv-stx-agent",
            &[n("rustls", &["aws_lc_rs", "std"])],
            &empty,
            &mut f,
        );
        assert!(f.ok(), "{f:?}");
    }

    /// CT-WS-48 (plan-check M1): a target's sources are its root file and the modules it declares, never a sibling
    /// binary or the library's modules.
    #[test]
    fn ct_ws_48_target_sources_follow_mod_declarations() {
        let d = std::env::temp_dir().join(format!("nvstx-ct-ws-48-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src/bin/helper")).unwrap();
        std::fs::create_dir_all(d.join("src/boot")).unwrap();
        std::fs::write(
            d.join("src/main.rs"),
            "mod boot;\n// mod ghost;\nfn main() {}\n",
        )
        .unwrap();
        std::fs::write(d.join("src/boot/mod.rs"), "pub mod tls;\n").unwrap();
        std::fs::write(
            d.join("src/boot/tls.rs"),
            "pub fn f() { install_crypto_provider(); }\n",
        )
        .unwrap();
        std::fs::write(d.join("src/lib.rs"), "pub mod client;\n").unwrap();
        std::fs::write(d.join("src/client.rs"), "x.install_default();\n").unwrap();
        std::fs::write(
            d.join("src/bin/helper/main.rs"),
            "mod args;\nfn main() {}\n",
        )
        .unwrap();
        std::fs::write(d.join("src/bin/helper/args.rs"), "\n").unwrap();
        let mut main: Vec<PathBuf> = target_sources(&d.join("src/main.rs"));
        main.sort();
        assert_eq!(
            main,
            vec![
                d.join("src/boot/mod.rs"),
                d.join("src/boot/tls.rs"),
                d.join("src/main.rs")
            ]
        );
        let mut helper = target_sources(&d.join("src/bin/helper/main.rs"));
        helper.sort();
        assert_eq!(
            helper,
            vec![
                d.join("src/bin/helper/args.rs"),
                d.join("src/bin/helper/main.rs")
            ]
        );
        let read = |v: Vec<PathBuf>| -> Vec<(PathBuf, String)> {
            v.into_iter()
                .map(|p| {
                    let s = std::fs::read_to_string(&p).unwrap();
                    (p, s)
                })
                .collect()
        };
        let g = [n("rustls", &["aws_lc_rs", "ring"])];
        let mut f = Findings::default();
        audit_default_provider("svc", &g, &read(main), &mut f);
        assert!(
            f.ok(),
            "the main binary reaches the call through its modules: {f:?}"
        );
        let mut f = Findings::default();
        audit_default_provider("helper", &g, &read(helper), &mut f);
        assert!(
            f.has("INV-WS-52"),
            "the main binary's or the library's call does not count for the helper: {f:?}"
        );
        std::fs::remove_dir_all(&d).ok();
    }
}
