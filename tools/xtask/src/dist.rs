//! `cargo xtask dist -p <pkg>` and `dist-compare` (SEAM-01 §3.6, §3.10, §3.14, §3.16; INV-WS-01, -09, -12, -15,
//! -28, -29, -31, -32, -36, -44, -46; CT-WS-06, -07, -08, -17, -18, -29, -32, -36).
//!
//! One package per Cargo invocation (never `--workspace`), `--locked`, built with a scrubbed environment and, for
//! release, inside a network namespace with no interfaces (`unshare -rn`) after one locked fetch. `--config` is the
//! only way flags reach rustc (never `RUSTFLAGS`). The build record is written last, by atomic rename; on any failure
//! the output directory is removed, so a record's presence implies every output exists.

use crate::deps::Policy;
use crate::evidence::{ArtifactKind, BuildRecord};
use crate::layers::Layers;
use crate::util::{Findings, read};
use crate::workspace::Workspace;
use anyhow::{Context, Result, bail};
use regex::Regex;
use serde_json::json;
use std::collections::BTreeSet;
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
    /// `--cdylib`: the package's library as a cdylib, recorded as `artifact_kind = "cdylib"`; only for a
    /// `link-mode = "cdylib"` crate, with its declared `cdylib-features` added to its defaults; exclusive with `bin`
    /// and `example`.
    pub cdylib: bool,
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

// SEAM-01 INV-WS-56: the ELF facts and checks, the graph parser and the pin comparison live in the one build
// pipeline (`nv-stx-build`, 0.15); re-exported so every `dist::` path and test is unchanged.
pub use nv_stx_build::elf::{ElfFacts, NEEDED_ALLOW, elf_facts, glibc_max};
pub use nv_stx_build::graph::{Node, forbidden_feature, parse_tree, rustc_matches_pin};
pub use nv_stx_build::pipeline::tree_digest;

/// CT-WS-08: machine matches the target, GLIBC ≤ 2.35, NEEDED in the allowlist, build-id present
/// (`nv_stx_build::elf::elf_errors`, as findings).
pub fn check_elf(f: &ElfFacts, target: &str, findings: &mut Findings) {
    for e in nv_stx_build::elf::elf_errors(f, target) {
        findings.err(e);
    }
}

/// SEAM-01 INV-WS-59 on one dist build's resolved graph: no test-tier crate (the AWS SDK of the DEV-0 S3 test driver),
/// no feature only it enables, and no first-party test hook (`nv-stx-secret-mem/test-hooks`, SEAM-15 OD-KEY-07 (b)) in a
/// binary's graph. `example` builds are exempt: `--example` builds a cargo example target (test tooling such as
/// `kms-feasibility`), whose graph is `normal,dev` and so legitimately holds dev-only features; its build record says
/// `artifact_kind = "example"`, which `package-core` and `package-console` refuse, so it is never shipped (INV-WS-50).
pub fn shipped_graph_findings(package: &str, example: bool, nodes: &[Node]) -> Vec<String> {
    if example {
        return Vec::new();
    }
    nv_stx_build::graph::test_tier_findings(nodes)
        .into_iter()
        .map(|e| format!("INV-WS-59: the artifact graph of {package}: {e}"))
        .collect()
}

/// The one artifact whose graph may resolve `nv-stx-extension/local-launch` (SEAM-16 §3.21).
const LOCAL_LAUNCH_ARTIFACT: &str = "nv-stx-plugin";

/// CT-WS-06, -07, -36: release feature audit and core-only closure over the resolved graph of a binary dist.
pub fn audit_graph(pkg: &str, class: &str, nodes: &[Node], layers: &Layers, f: &mut Findings) {
    audit_built_graph(pkg, class, false, "release", nodes, layers, f);
}

/// [`audit_graph`] for one dist build: `example` is a `--example` build, whose record says
/// `artifact_kind = "example"` (INV-WS-50, never packed). An example may resolve `nv-stx-extension/local-launch`
/// (`gate_overhead`'s required feature, the tier-U M4 harness); a binary of the same graph is still refused.
/// `profile` is the dist's cargo profile: at `dev` only, a fault-point feature on the forbidden list (the
/// `dev-failpoints` of SEAM-17 §3.18.6) is admitted, since a `dev` build is `development_only` by its profile and
/// package-core packs it only with `--development-only` (S2.13); every other forbidden feature stays refused at
/// `dev`, and [`audit_release_failpoints`] refuses every fault-point feature at any other profile.
pub fn audit_built_graph(
    pkg: &str,
    class: &str,
    example: bool,
    profile: &str,
    nodes: &[Node],
    layers: &Layers,
    f: &mut Findings,
) {
    // since SEAM-01 0.49 every `[mint.dev-only]` key is refused too, so a new seal needs no second hand-kept list
    let sealed = layers.dev_only_grants();
    for n in nodes {
        for feat in &n.features {
            if forbidden_feature(feat) {
                // SEAM-01 INV-WS-15: a fault point only in a `dev` (development_only) build
                if !(profile == "dev" && nv_stx_build::graph::failpoint_feature(feat)) {
                    f.err(format!(
                        "INV-WS-15: {}/{feat} is resolved in the artifact graph",
                        n.name
                    ));
                }
            }
            // SEAM-01 INV-WS-15: a sealed dev-only feature never enters an artifact, whatever its name
            else if sealed.contains_key(&format!("{}/{feat}", n.name)) {
                f.err(format!(
                    "INV-WS-15: {}/{feat} is resolved in the artifact graph (sealed by layers.toml [mint.dev-only])",
                    n.name
                ));
            }
        }
    }
    // S4.23 task 5 L4 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 5): cargo's own resolved graph, an oracle
    // independent of check-layers' manifest closure, never holds the unsandboxed local-development launch in an
    // artifact; nv-stx-plugin (`dev --invoke`, its own [artifacts] row) is exempt by package name, and an example
    // build is no artifact (its `artifact_kind = "example"` record is refused by package-core and package-console)
    if pkg != LOCAL_LAUNCH_ARTIFACT
        && !example
        && nodes
            .iter()
            .any(|n| n.name == "nv-stx-extension" && n.features.iter().any(|x| x == "local-launch"))
    {
        f.err(format!(
            "SEAM-16 §3.21: nv-stx-extension/local-launch is resolved in the artifact graph of {pkg}; only \
             {LOCAL_LAUNCH_ARTIFACT} may ship the local-development launch"
        ));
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
                    // the kernel's buffer broker and its seal (CT-WS-66, SEAM-01 0.69): any transport edge
                    // reaches the seal, and the broker crate is reached only through kernel feature `buffers`,
                    // which no core-only build enables
                    "nv-stx-kernel-buffers",
                    "nv-stx-buffer-seal",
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

/// A build at any profile but `dev` resolves no `failpoint*` feature on any package of its graph. The package step
/// marks a build `development_only` from the root package's features only, so a fault point a caller enables on a
/// dependency (`--features nv-stx-cp-014-xfs-store/failpoints`) would otherwise ship under a release label. A `dev`
/// build is `development_only` by its profile.
pub fn audit_release_failpoints(profile: &str, nodes: &[Node], f: &mut Findings) {
    if profile == "dev" {
        return;
    }
    for n in nodes {
        for feat in n
            .features
            .iter()
            .filter(|x| nv_stx_build::graph::failpoint_feature(x))
        {
            // SEAM-01 INV-WS-15: fault points are development_only and never enter a release artifact
            f.err(format!(
                "INV-WS-15: {}/{feat} is resolved in a {profile} artifact graph (fault points are development_only)",
                n.name
            ));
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

/// The Cargo feature selection of one dist build: a generic-host build is the package's named `generic` feature set
/// (`--no-default-features --features generic`); extra `--features` stay additive and audited (XO ruling R-H).
pub fn profile_features(
    record_profile: Option<&str>,
    no_default_features: bool,
    features: &[String],
) -> (bool, Vec<String>) {
    let mut fs = features.to_vec();
    if record_profile.is_some() {
        if !fs.iter().any(|f| f == "generic") {
            fs.insert(0, "generic".to_owned());
        }
        return (true, fs);
    }
    (no_default_features, fs)
}

/// One build `xtask dist` accepts for a package, with no caller-supplied features.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistBuild {
    /// `card` or `ws`.
    pub class: String,
    /// Target triple.
    pub target: String,
    /// The record's `deployment_profile` (`None` for `ws` and `bluefield`).
    pub deployment_profile: Option<String>,
    /// `--no-default-features`.
    pub no_default_features: bool,
    /// `--features`.
    pub features: Vec<String>,
}

/// SEAM-01 0.21 (INV-WS-09): every build `xtask dist` accepts for `pkg` on the two server triples: each runs-on class
/// the package declares, × aarch64 and x86_64, × `bluefield` and `generic-host`, kept exactly when `resolve_class` and
/// `resolve_profile` accept it, with the features `run` derives. `check-unsafe` resolves the core-only packages over
/// this matrix, so it checks the graphs dist builds rather than every manifest edge.
pub fn build_matrix(pkg: &crate::workspace::Pkg) -> Vec<DistBuild> {
    let declared = pkg.meta_list("targets");
    let mut out = Vec::new();
    for class in ["card", "ws"] {
        if !declared.iter().any(|t| t == class) {
            continue;
        }
        let Ok(class) = resolve_class(Some(class), &declared) else {
            continue;
        };
        for target in [AARCH64, X86_64] {
            for asked in [None, Some("generic-host")] {
                let Ok(record) = resolve_profile(
                    &pkg.name,
                    &class,
                    asked,
                    target,
                    pkg.features.contains_key("generic"),
                ) else {
                    continue;
                };
                let (no_default_features, features) =
                    profile_features(record.as_deref(), false, &[]);
                out.push(DistBuild {
                    class: class.clone(),
                    target: target.to_owned(),
                    deployment_profile: record,
                    no_default_features,
                    features,
                });
            }
        }
    }
    out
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

/// The attestation providers by deployment profile (SEAM-16 §3.19.6 item 6; SEAM-01 INV-WS-62, 0.51), as (the linker's
/// feature, the provider package, whether it is the `generic-host` one).
pub const ATTESTATION_PROFILES: &[(&str, &str, bool)] = &[
    ("provider-attest-tpm", "nv-stx-attest-tpm", true),
    ("provider-attest-bf3", "nv-stx-attest-bf3", false),
];

/// SEAM-01 INV-WS-62 (§3.22; SEAM-16 §3.19.6 item 6): the attestation half of the per-profile graph audit, both ways.
/// A card build's graph never holds the other profile's attestation provider (a `generic-host` graph no
/// `nv-stx-attest-bf3`, a `bluefield` graph no `nv-stx-attest-tpm`), and the graph of a package that declares a
/// profile's provider feature (`declares`) holds that profile's provider, as a `bluefield` build of a package declaring
/// `provider-cp-015` holds CP-015.
pub fn audit_attestation_profile(
    pkg: &str,
    generic: bool,
    declares: &dyn Fn(&str) -> bool,
    nodes: &[Node],
    f: &mut Findings,
) {
    let name = if generic { "generic-host" } else { "bluefield" };
    for (feature, provider, generic_one) in ATTESTATION_PROFILES {
        let held = nodes.iter().any(|n| n.name == *provider);
        // SEAM-01 INV-WS-62: each profile's graph holds only its own attestation provider
        if *generic_one != generic && held {
            f.err(format!(
                "INV-WS-62: the {name} build of {pkg} contains {provider}, the other profile's attestation provider \
                 (SEAM-16 §3.19.6 item 6)"
            ));
        }
        if *generic_one == generic && declares(feature) && !held {
            f.err(format!(
                "INV-WS-62: the {name} build of {pkg} declares {feature} but its graph does not contain {provider}"
            ));
        }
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
///
/// A v0 symbol of a generic instance ends with its instantiating crate: the crate whose object file carries that copy
/// of the instance, not a crate the code comes from. `alloc`'s `RawVec<u64>::grow_one` is the same code whichever crate
/// instantiated it, and the helper may call the copy of any crate in its graph (the x86_64 helper reached
/// nv-stx-telemetry's copy after #2000, num-bigint's before), so only the symbol's own path and generic arguments count.
/// A generic of a first-party crate, or one over a first-party type, still names that crate there. A symbol that does
/// not parse as v0 is read whole, as before.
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
        let own = v0_path_end(name).map_or(name, |end| &name[..end]);
        for c in re.captures_iter(own) {
            if let Ok(len) = c[1].parse::<usize>()
                && let Some(n) = c[2].get(..len)
            {
                out.insert(n.to_owned());
            }
        }
    }
    out
}

/// The end of a v0 symbol's own path (`_R <path> [<instantiating-crate>] [<vendor-suffix>]`), where its instantiating
/// crate begins. `None` (read the whole name) for anything else: a legacy or C symbol, an encoding version, or a v0
/// name this reader does not parse completely, so an unparsed symbol is never read narrower than before.
fn v0_path_end(sym: &str) -> Option<usize> {
    let body = sym.strip_prefix("_R")?;
    // the vendor suffix (`.llvm.<n>`, `$...`) starts at the first byte outside the v0 alphabet
    let stop = body
        .bytes()
        .position(|b| !(b.is_ascii_alphanumeric() || b == b'_'))
        .unwrap_or(body.len());
    let mut p = V0 {
        s: body.as_bytes().get(..stop)?,
        i: 0,
        depth: 0,
    };
    p.path()?;
    let end = p.i;
    if p.i < p.s.len() {
        p.path()?;
    }
    (p.i == p.s.len()).then_some(end + 2)
}

/// A reader of the v0 mangling grammar (rustc's `symbol-mangling-version=v0`) that only finds where productions end.
struct V0<'a> {
    s: &'a [u8],
    i: usize,
    depth: u32,
}

impl V0<'_> {
    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.i += 1;
        Some(b)
    }

    fn eat(&mut self, b: u8) -> bool {
        let hit = self.peek() == Some(b);
        if hit {
            self.i += 1;
        }
        hit
    }

    fn nest(&mut self) -> Option<()> {
        self.depth += 1;
        (self.depth <= 200).then_some(())
    }

    /// `<base-62-number>`: `_`, or base-62 digits then `_`.
    fn base62(&mut self) -> Option<()> {
        while !self.eat(b'_') {
            if !self.next()?.is_ascii_alphanumeric() {
                return None;
            }
        }
        Some(())
    }

    fn disambiguator(&mut self) -> Option<()> {
        if self.eat(b's') {
            self.base62()?;
        }
        Some(())
    }

    /// `<undisambiguated-identifier>`: `[u] <decimal> [_] <bytes>`.
    fn name(&mut self) -> Option<()> {
        self.eat(b'u');
        let start = self.i;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.i += 1;
        }
        let len: usize = std::str::from_utf8(self.s.get(start..self.i)?)
            .ok()?
            .parse()
            .ok()?;
        self.eat(b'_');
        self.i = self.i.checked_add(len)?;
        (self.i <= self.s.len()).then_some(())
    }

    fn ident(&mut self) -> Option<()> {
        self.disambiguator()?;
        self.name()
    }

    fn path(&mut self) -> Option<()> {
        self.nest()?;
        match self.next()? {
            b'C' => self.ident()?,
            b'M' => {
                self.disambiguator()?;
                self.path()?;
                self.ty()?;
            }
            b'X' => {
                self.disambiguator()?;
                self.path()?;
                self.ty()?;
                self.path()?;
            }
            b'Y' => {
                self.ty()?;
                self.path()?;
            }
            b'N' => {
                if !self.next()?.is_ascii_alphabetic() {
                    return None;
                }
                self.path()?;
                self.ident()?;
            }
            b'I' => {
                self.path()?;
                while !self.eat(b'E') {
                    self.generic_arg()?;
                }
            }
            b'B' => self.base62()?,
            _ => return None,
        }
        self.depth -= 1;
        Some(())
    }

    fn generic_arg(&mut self) -> Option<()> {
        if self.eat(b'L') {
            self.base62()
        } else if self.eat(b'K') {
            self.konst()
        } else {
            self.ty()
        }
    }

    fn ty(&mut self) -> Option<()> {
        self.nest()?;
        match self.peek()? {
            b'a'..=b'f'
            | b'h'
            | b'i'
            | b'j'
            | b'l'
            | b'm'
            | b'n'
            | b'o'
            | b'p'
            | b's'
            | b't'
            | b'u'
            | b'v'
            | b'x'
            | b'y'
            | b'z' => self.i += 1,
            b'A' => {
                self.i += 1;
                self.ty()?;
                self.konst()?;
            }
            b'S' | b'P' | b'O' => {
                self.i += 1;
                self.ty()?;
            }
            b'T' => {
                self.i += 1;
                while !self.eat(b'E') {
                    self.ty()?;
                }
            }
            b'R' | b'Q' => {
                self.i += 1;
                if self.eat(b'L') {
                    self.base62()?;
                }
                self.ty()?;
            }
            b'F' => {
                self.i += 1;
                self.fn_sig()?;
            }
            b'D' => {
                self.i += 1;
                if self.eat(b'G') {
                    self.base62()?;
                }
                while !self.eat(b'E') {
                    self.path()?;
                    while self.eat(b'p') {
                        self.name()?;
                        self.ty()?;
                    }
                }
                if !self.eat(b'L') {
                    return None;
                }
                self.base62()?;
            }
            _ => self.path()?,
        }
        self.depth -= 1;
        Some(())
    }

    fn fn_sig(&mut self) -> Option<()> {
        if self.eat(b'G') {
            self.base62()?;
        }
        self.eat(b'U');
        if self.eat(b'K') && !self.eat(b'C') {
            self.name()?;
        }
        while !self.eat(b'E') {
            self.ty()?;
        }
        self.ty()
    }

    /// `<const>`: a placeholder, a back reference, or an integer, `bool` or `char` value; any other const value is
    /// not parsed (the caller reads the whole name).
    fn konst(&mut self) -> Option<()> {
        match self.next()? {
            b'p' => Some(()),
            b'B' => self.base62(),
            b'a'..=b'c'
            | b'h'
            | b'i'
            | b'j'
            | b'l'
            | b'm'
            | b'n'
            | b'o'
            | b's'
            | b't'
            | b'x'
            | b'y' => {
                self.eat(b'n');
                while !self.eat(b'_') {
                    if !self.next()?.is_ascii_hexdigit() {
                        return None;
                    }
                }
                Some(())
            }
            _ => None,
        }
    }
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
        if let Some((_, owner)) = BIN_ARTIFACTS.iter().find(|(b, _)| *b == bin)
            && let Some(a) = &allowed
            && !a.contains(&pkg)
            && pkg != bin
            && pkg != *owner
        {
            f.err(format!(
                "INV-WS-09: {bin} contains code of {pkg}, outside its [artifacts] list"
            ));
        }
    }
}

/// Bin targets shipped as artifacts of their own, each with its own `[artifacts]` row, and the package they are a bin
/// of: nv-stx-helper (SEAM-01 0.53) and (S4.23 task 5 L6, nv-stx's ruling of 19 November 2026, answer 6) storage's
/// trusted worker launcher. Their linked code is checked against that row, not their package's.
pub(crate) const BIN_ARTIFACTS: &[(&str, &str)] = &[
    ("nv-stx-helper", "nv-stx-agent"),
    ("nv-stx-worker-launch", "nv-stx-storage"),
];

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

/// The artifact name: the example, the binary or the package's own binary. `--bin` and `--example` are exclusive
/// (SEAM-01 0.6, CT-WS-44).
pub fn artifact_name(o: &Opts) -> Result<String> {
    if o.cdylib {
        if o.bin.is_some() || o.example.is_some() {
            bail!("dist: --cdylib is exclusive with --bin and --example");
        }
        // the library's crate name: the file is `lib<crate>.so`
        return Ok(o.package.replace('-', "_"));
    }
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
    } else if o.cdylib {
        base.join(&o.package)
    } else {
        base.join(artifact)
    }
}

/// Where cargo leaves the built artifact (`examples/` for an example, `lib<crate>.so` for a cdylib;
/// `nv_stx_build::pipeline`).
pub fn built_path(root: &Path, o: &Opts, artifact: &str) -> PathBuf {
    if o.cdylib {
        return nv_stx_build::pipeline::built_cdylib_path(root, &o.target, &o.profile, artifact);
    }
    nv_stx_build::pipeline::built_path(root, &o.target, &o.profile, o.example.is_some(), artifact)
}

/// The record's kind: absent for a binary (records stay as before SEAM-01 0.6), `example` for test tooling,
/// `cdylib` for a provider library.
pub fn record_kind(o: &Opts) -> Option<ArtifactKind> {
    nv_stx_build::pipeline::record_kind(o.example.is_some(), o.cdylib)
}

/// `dist --cdylib` on the resolved graph: the package's own resolved features never include `doca`, however it
/// arrived (a default or another feature enabling it), and the DOCA adapter crate is not in the graph.
pub fn cdylib_graph_findings(package: &str, nodes: &[Node]) -> Vec<String> {
    let mut out = Vec::new();
    for n in nodes {
        if n.name == package && n.features.iter().any(|f| f == "doca") {
            out.push(format!(
                "dist: {package} resolves feature `doca`; refused in a cdylib (OD-PF-14 (c))"
            ));
        }
        if n.name == "nv-stx-nvidia" {
            out.push(format!(
                "dist: the {package} cdylib graph holds nv-stx-nvidia (DOCA); refused"
            ));
        }
    }
    out
}

/// `dist --cdylib` preconditions: the crate declares `link-mode = "cdylib"`; its declared `cdylib-features` are
/// added to the caller's; never `--no-default-features` (the crate's defaults are part of the shipped library) and
/// never `doca` (CP-012 OD-PF-14 (c)). Returns the features to build with.
pub fn cdylib_features(
    package: &str,
    link_mode: Option<&str>,
    declared: &[String],
    o: &Opts,
) -> Result<Vec<String>> {
    if link_mode != Some("cdylib") {
        bail!(
            "dist: --cdylib needs `link-mode = \"cdylib\"` in {package}'s [package.metadata.nv-stx]"
        );
    }
    if o.no_default_features {
        bail!("dist: --cdylib never builds with --no-default-features (the crate's defaults ship)");
    }
    let mut f = o.features.clone();
    for d in declared {
        if !f.contains(d) {
            f.push(d.clone());
        }
    }
    if f.iter().any(|x| x == "doca") {
        bail!("dist: a cdylib with feature `doca` is refused (OD-PF-14 (c))");
    }
    Ok(f)
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    let artifact = artifact_name(o)?;
    // Seam stamps (SEAM-01 0.57, owner ruling R3 as scoped by plan-check A5, option (a)): dist always refuses drift
    // and, at every profile, only notes pending changelog fragments; package-core refuses them
    match crate::seam_stamp::dist_gate(root) {
        Ok(Some(note)) => println!("{note}"),
        Ok(None) => {}
        Err(e) => {
            println!("dist: {e}");
            return Ok(false);
        }
    }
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
    let mut eo = o.clone();
    if o.cdylib {
        eo.features = cdylib_features(
            &o.package,
            pkg.meta_str("link-mode"),
            &pkg.meta_list("cdylib-features"),
            o,
        )?;
    }
    (eo.no_default_features, eo.features) = profile_features(
        record_profile.as_deref(),
        eo.no_default_features,
        &eo.features,
    );
    let profile = Profile {
        record: record_profile,
        declares_cp015: pkg.features.contains_key("provider-cp-015"),
        declares_attest: ATTESTATION_PROFILES
            .iter()
            .filter(|(feat, _, _)| pkg.features.contains_key(*feat))
            .map(|(feat, _, _)| (*feat).to_owned())
            .collect(),
    };
    let out = dist_dir(root, o, &artifact);
    if out.exists() {
        std::fs::remove_dir_all(&out)?;
    }
    std::fs::create_dir_all(&out)?;
    // SEAM-01 INV-WS-56: the one build pipeline, with the workspace gates as its policy
    let spec = nv_stx_build::pipeline::BuildSpec {
        root: root.to_path_buf(),
        package: eo.package.clone(),
        version: pkg.version.clone(),
        artifact: artifact.clone(),
        bin: eo.bin.clone(),
        example: eo.example.clone(),
        cdylib: eo.cdylib,
        target: eo.target.clone(),
        profile: eo.profile.clone(),
        features: eo.features.clone(),
        no_default_features: eo.no_default_features,
        jobs: eo.jobs.clone(),
        source_revision: eo.source_revision.clone(),
        builder_kind: eo.builder_kind.clone(),
        builder_image: eo.builder_image.clone(),
        allow_cargo_offline: eo.allow_cargo_offline,
        artifact_class: class.clone(),
        deployment_profile: profile.record.clone(),
    };
    let result = WorkspaceGates::load(root, &eo, &artifact, &class, &profile)
        .and_then(|mut g| nv_stx_build::pipeline::build(&spec, &mut g, &out));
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
    /// The `ATTESTATION_PROFILES` features the package declares (SEAM-01 INV-WS-62).
    declares_attest: Vec<String>,
}

/// The workspace policy of `xtask dist` for the one build pipeline (SEAM-01 INV-WS-56). Every check, message and
/// gate name is the one `dist` ran before 0.15.
struct WorkspaceGates<'a> {
    root: &'a Path,
    o: &'a Opts,
    artifact: &'a str,
    class: &'a str,
    profile: &'a Profile,
    ws: Workspace,
    layers: Layers,
    policy: Policy,
    vendored: crate::vendored::Registry,
}

impl<'a> WorkspaceGates<'a> {
    fn load(
        root: &'a Path,
        o: &'a Opts,
        artifact: &'a str,
        class: &'a str,
        profile: &'a Profile,
    ) -> Result<Self> {
        Ok(Self {
            root,
            o,
            artifact,
            class,
            profile,
            ws: Workspace::load(root)?,
            layers: Layers::load(root)?,
            policy: Policy::load(root)?,
            vendored: crate::vendored::Registry::load(root)?,
        })
    }

    fn vendored_tree(&self, name: &str, version: &str) -> Option<&crate::vendored::Tree> {
        let tp = self
            .ws
            .third_party
            .values()
            .find(|t| t.vendored && t.name == name && t.version == version)?;
        self.vendored.tree.iter().find(|t| {
            t.crates.iter().any(|c| c == name) && tp.dir.starts_with(self.root.join(&t.path))
        })
    }
}

impl nv_stx_build::pipeline::Gates for WorkspaceGates<'_> {
    fn before_graph(&mut self) -> Result<Vec<(String, bool)>> {
        let root = self.root;
        let layers_ok = crate::layers::check(&self.ws, &self.layers).report("dist: check-layers");
        let seams_ok = crate::seams::run(root, false)?;
        let unsafe_ok = crate::unsafe_check::run(root)?;
        let deny = Command::new("cargo")
            .current_dir(root)
            .args(["deny", "--locked", "check", "bans", "licenses", "sources"])
            .status()
            .context("cargo-deny must be installed on the builder")?
            .success();
        Ok(vec![
            ("check-layers".to_owned(), layers_ok),
            ("check-seams".to_owned(), seams_ok),
            ("check-unsafe".to_owned(), unsafe_ok),
            ("cargo-deny".to_owned(), deny),
        ])
    }

    fn graph(&mut self, nodes: &[Node]) -> Result<Vec<(String, bool)>> {
        let o = self.o;
        let mut audit = Findings::default();
        audit_built_graph(
            &o.package,
            self.class,
            o.example.is_some(),
            &o.profile,
            nodes,
            &self.layers,
            &mut audit,
        );
        audit_release_failpoints(&o.profile, nodes, &mut audit);
        // SEAM-01 INV-WS-09: the built graph itself, so features the caller adds are covered too (0.21). A binary
        // only: an example is never packaged (INV-WS-50) and its `normal,dev` graph may hold test-only unsafe crates.
        if o.example.is_none() {
            crate::unsafe_check::audit_core_only_unsafe(
                &o.package,
                nodes,
                &self.ws,
                &self.layers,
                &mut audit,
            );
        }
        for e in shipped_graph_findings(&o.package, o.example.is_some(), nodes) {
            audit.err(e);
        }
        if o.cdylib {
            for e in cdylib_graph_findings(&o.package, nodes) {
                audit.err(e);
            }
        }
        if self.class == "card" {
            audit_profile(
                &o.package,
                self.profile.record.is_some(),
                self.profile.declares_cp015,
                nodes,
                &mut audit,
            );
            // SEAM-01 INV-WS-62: and each profile's graph holds only its own attestation provider
            let declared = &self.profile.declares_attest;
            audit_attestation_profile(
                &o.package,
                self.profile.record.is_some(),
                &|feat: &str| declared.iter().any(|d| d == feat),
                nodes,
                &mut audit,
            );
        }
        // SEAM-01 INV-WS-52: the built target's own sources (not the package's other targets) install aws-lc-rs as
        // the process default when its rustls also has the ring provider; an unresolvable target leaves no source,
        // so it fails
        let (kind, tname) = match &o.example {
            Some(e) => ("example", e.clone()),
            None => ("bin", o.bin.clone().unwrap_or_else(|| o.package.clone())),
        };
        let bins: Vec<&crate::workspace::Target> = self
            .ws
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
        audit_default_provider(self.artifact, nodes, &sources, &mut audit);
        Ok(vec![(
            "release-feature-audit".to_owned(),
            audit.report("dist: feature audit"),
        )])
    }

    fn toolchain_pin(&mut self, rustc_v: &str) -> Result<Vec<(String, bool)>> {
        // CT-WS-14: the toolchain that builds is the pinned one, so the record's toolchain.rustc equals the pin of
        // its own revision (checked here at build time, never against a later pin)
        let mut pin_f = Findings::default();
        let pin = crate::seams::parse_pin(
            "rust-toolchain.toml",
            &read(&self.root.join("rust-toolchain.toml"))?,
            &mut pin_f,
        )?;
        if !rustc_matches_pin(rustc_v, &pin.channel) {
            pin_f.err(format!(
                "INV-WS-12: `rustc -V` is not the pinned {} (CT-WS-14)",
                pin.channel
            ));
        }
        Ok(vec![(
            "toolchain-pin".to_owned(),
            pin_f.report("dist: toolchain pin"),
        )])
    }

    fn elf(&mut self, elf_errors: Vec<String>, raw: &[u8]) -> bool {
        let mut elf = Findings::default();
        for e in elf_errors {
            elf.err(e);
        }
        check_linked(self.artifact, &symbol_crates(raw), &self.layers, &mut elf);
        elf.report("dist: ELF and linked-code checks")
    }

    fn source_of(&self, n: &Node) -> &'static str {
        if self.ws.pkgs.contains_key(&n.name) {
            "path"
        } else if self.vendored_tree(&n.name, &n.version).is_some() {
            "vendored"
        } else {
            "crates.io"
        }
    }

    fn sbom_component(&self, n: &Node, c: &mut serde_json::Value) {
        if let Some(t) = self.vendored_tree(&n.name, &n.version) {
            vendored_provenance(c, t);
        }
    }

    fn declared(&self) -> Vec<String> {
        [
            "check-layers",
            "check-seams",
            "check-unsafe",
            "cargo-deny",
            "release-feature-audit",
            "toolchain-pin",
            "elf",
            "unsafe-inventory",
        ]
        .map(str::to_owned)
        .to_vec()
    }

    fn inventory(&mut self, nodes: &[Node]) -> Result<Option<serde_json::Value>> {
        let (ws, policy) = (&self.ws, &self.policy);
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
        for n in nodes {
            if let Some(t) = self.vendored_tree(&n.name, &n.version) {
                third_vendored.push(json!({"crate": n.name, "version": n.version, "upstream": t.upstream,
                                           "commit": t.commit, "tree_sha256": t.tree_sha256, "native": t.native}));
                if t.native && closure_native.insert(n.name.clone()) {
                    third.push(json!({"crate": n.name, "version": n.version, "links": null,
                                      "library": format!("vendored native code ({})", t.path)}));
                }
            }
        }
        let inventory = json!({"artifact": self.artifact, "first_party_unsafe": first_party_unsafe, "third_party_native": third,
                               "third_party_vendored": third_vendored});
        let mut inv = Findings::default();
        inventory_complete(&inventory, &closure_native, &mut inv);
        for c in &closure_native {
            let vendored_native = nodes.iter().any(|n| {
                &n.name == c
                    && self
                        .vendored_tree(&n.name, &n.version)
                        .is_some_and(|t| t.native)
            });
            if !policy.native().contains_key(c) && !vendored_native {
                inv.err(format!("INV-WS-44: {c} links native code but is not declared in dependency-policy.toml [native]"));
            }
        }
        Ok(inv
            .report("dist: unsafe/FFI inventory")
            .then_some(inventory))
    }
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
    use crate::util::run_capture;

    /// CT-WS-69 (A5, option (a)), through `dist::run` itself at the release profile: a tree with a pending changelog
    /// fragment passes the stamp gate (the run goes on and fails later, at the workspace load of this synthetic tree,
    /// exactly as a stamped tree does); a drifting tree is refused by the gate (`Ok(false)`) before anything loads.
    #[test]
    fn ct_ws_69_dist_release_builds_pending_refuses_drift() {
        use crate::seam_stamp::fragment_path;
        use crate::seam_stamp::testutil::{row, synth};
        let s = synth("ct-ws-69-dist");
        let o = Opts {
            package: "nv-stx-s3".into(),
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            builder_kind: "x86_64-native".into(),
            ..Opts::default()
        };
        let clean = run(&s.0, &o).expect_err("harness: the synthetic tree has no Cargo workspace");
        s.w(
            &fragment_path("SEAM-07", "0.11", "01-next"),
            &format!("{}\n", row("0.11", "Next")),
        );
        let pending =
            run(&s.0, &o).expect_err("PRESERVE: a pending tree passes the gate at release");
        assert_eq!(
            format!("{pending:#}"),
            format!("{clean:#}"),
            "a pending tree gets as far as a stamped one"
        );
        let lib = "crates/nv-stx-s3/src/lib.rs";
        s.w(lib, &s.r(lib).replace("\"0.10\"", "\"0.9\""));
        assert!(
            !run(&s.0, &o).unwrap(),
            "DENY: drift is refused at the gate"
        );
    }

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

    /// SEAM-01 0.21 (CT-WS-07): the matrix `check-unsafe` resolves is exactly the set of builds dist accepts. The
    /// oracle is the hand-written list from §3.22 (bluefield is aarch64 only; generic-host on both triples needs the
    /// `generic` set; a ws build names no profile), not `resolve_profile` itself. PRESERVE: every entry is accepted by
    /// `resolve_profile`. DENY: a package without `generic` gets no generic-host entry, and one with no runs-on class
    /// gets none at all (which `check-unsafe` reports).
    #[test]
    fn ct_ws_07_build_matrix_is_what_dist_accepts() {
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let b = |class: &str, target: &str, generic: bool| DistBuild {
            class: class.into(),
            target: target.into(),
            deployment_profile: generic.then(|| "generic-host".to_owned()),
            no_default_features: generic,
            features: if generic { s(&["generic"]) } else { vec![] },
        };
        let card = vec![
            b("card", AARCH64, false),
            b("card", AARCH64, true),
            b("card", X86_64, true),
        ];
        assert_eq!(build_matrix(&ws.pkgs["nv-stx-agent"]), card);
        let mut ctl = card.clone();
        ctl.extend([b("ws", AARCH64, false), b("ws", X86_64, false)]);
        assert_eq!(build_matrix(&ws.pkgs["nv-stxctl"]), ctl);
        for e in &ctl {
            assert_eq!(
                resolve_profile(
                    "nv-stxctl",
                    &e.class,
                    e.deployment_profile.as_deref(),
                    &e.target,
                    true
                )
                .unwrap(),
                e.deployment_profile
            );
        }
        // the derivation `run` uses: a generic-host build is `--no-default-features --features generic,...`
        assert_eq!(
            profile_features(Some("generic-host"), false, &s(&["x"])),
            (true, s(&["generic", "x"]))
        );
        assert_eq!(profile_features(None, true, &s(&["x"])), (true, s(&["x"])));
        // DENY
        let mut p = ws.pkgs["nv-stx-agent"].clone();
        p.features.remove("generic");
        assert_eq!(build_matrix(&p), vec![b("card", AARCH64, false)]);
        p.meta = Some(serde_json::json!({"targets": []}));
        assert!(build_matrix(&p).is_empty());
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

    /// S2.13 PR-3 (the storage/SEAM-05 owner's condition 2, 13 November 2026): dist refuses `dev-failpoints` from the
    /// RESOLVED graph of the artifact it builds (`pipeline::tree_args`, the same `cargo tree` the pipeline's graph gate
    /// audits), per package, not from manifest text: nv-stx-mgmt-api's `dev-failpoints` is refused wherever it came
    /// from, so another crate's edge that unifies it into a release graph is caught though the root sets nothing.
    /// DENY: a graph where only nv-stx-mgmt-api resolves it (the unification case), and the real graph of storage's
    /// `dev-failpoints` build, which resolves it on both packages. ALLOW: the real `default` and `generic` graphs, which
    /// hold nv-stx-mgmt-api (not vacuous) without it. The same for the agent, the one other edge (core-only card
    /// artifact; the helper is a bin of its package): DENY its real `dev-failpoints` graph, ALLOW every build
    /// `build_matrix` gives it.
    #[test]
    fn s213_dist_refuses_mgmt_api_dev_failpoints_in_the_resolved_graph() {
        const STORAGE: &str = "nv-stx-storage";
        const MGMT: &str = "nv-stx-mgmt-api";
        const FP_FEATURE: &str = "dev-failpoints";
        let refused = |nodes: &[Node]| {
            let mut f = Findings::default();
            audit_graph(STORAGE, "card", nodes, &layers(), &mut f);
            let mut r = Findings::default();
            audit_release_failpoints("release", nodes, &mut r);
            (f, r)
        };
        // DENY, unification: storage's root sets only its release features; another crate's edge turned on mgmt-api's
        let (f, r) = refused(&[n(STORAGE, &["default"]), n(MGMT, &["dev-failpoints"])]);
        assert!(f.has(&format!("{MGMT}/dev-failpoints")), "{f:?}");
        assert!(r.has(&format!("{MGMT}/dev-failpoints")), "{r:?}");
        let real = |no_default: bool, feats: &[&str]| {
            let feats: Vec<String> = feats.iter().map(|s| (*s).to_owned()).collect();
            let mut c = Command::new("cargo");
            c.current_dir(crate::root())
                .args(nv_stx_build::pipeline::tree_args(
                    STORAGE, X86_64, "normal", no_default, &feats,
                ))
                .arg("--offline");
            parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
        };
        // DENY, real: the dev build resolves mgmt-api's feature through storage's edge, and both audits refuse it
        let g = real(false, &["dev-failpoints"]);
        let mgmt = g
            .iter()
            .find(|x| x.name == MGMT)
            .expect("harness: mgmt-api");
        assert!(mgmt.features.iter().any(|x| x == "dev-failpoints"), "{g:?}");
        let (f, r) = refused(&g);
        for x in [&f, &r] {
            assert!(x.has(&format!("{MGMT}/dev-failpoints")), "{x:?}");
            assert!(x.has(&format!("{STORAGE}/dev-failpoints")), "{x:?}");
        }
        // ALLOW: the release sets dist builds (bluefield `default`, generic-host `generic`) resolve mgmt-api without it
        for (no_default, feats) in [(false, &[][..]), (true, &["generic"][..])] {
            let g = real(no_default, feats);
            let mgmt = g
                .iter()
                .find(|x| x.name == MGMT)
                .expect("harness: mgmt-api");
            assert!(
                !mgmt.features.iter().any(|x| x == "dev-failpoints"),
                "{feats:?}: {g:?}"
            );
            let (f, r) = refused(&g);
            assert!(!f.has("dev-failpoints"), "{feats:?}: {f:?}");
            assert!(r.ok(), "{feats:?}: {r:?}");
        }
        // the agent (and the helper, a bin of the same package), the other edge nv-stx accepted (13 November 2026)
        const AGENT: &str = "nv-stx-agent";
        let agent_tree = |target: &str, no_default: bool, feats: &[String]| {
            let mut c = Command::new("cargo");
            c.current_dir(crate::root())
                .args(nv_stx_build::pipeline::tree_args(
                    AGENT, target, "normal", no_default, feats,
                ))
                .arg("--offline");
            parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
        };
        let agent_audit = |nodes: &[Node]| {
            let mut f = Findings::default();
            audit_graph(AGENT, "card", nodes, &layers(), &mut f);
            let mut r = Findings::default();
            audit_release_failpoints("release", nodes, &mut r);
            (f, r)
        };
        // DENY, real: the agent's dev build resolves mgmt-api's feature through the agent's edge; both audits refuse it
        let g = agent_tree(X86_64, false, &[FP_FEATURE.to_owned()]);
        let mgmt = g
            .iter()
            .find(|x| x.name == MGMT)
            .expect("harness: mgmt-api");
        assert!(mgmt.features.iter().any(|x| x == FP_FEATURE), "{g:?}");
        let (f, r) = agent_audit(&g);
        for x in [&f, &r] {
            assert!(x.has(&format!("{MGMT}/{FP_FEATURE}")), "{x:?}");
            assert!(x.has(&format!("{AGENT}/{FP_FEATURE}")), "{x:?}");
        }
        // ALLOW: every build dist makes of the agent package (core-only card artifact): no root reaches the feature,
        // and its real resolved graph holds mgmt-api without it and passes both audits, core-only closure included
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let pkg = ws.pkgs.get(AGENT).expect("harness: the agent package");
        let builds = build_matrix(pkg);
        assert!(!builds.is_empty(), "harness: dist builds the agent");
        for b in &builds {
            let mut roots: Vec<&str> = b.features.iter().map(String::as_str).collect();
            if !b.no_default_features {
                roots.push("default");
            }
            for root in roots {
                let c = crate::layers::feature_closure(pkg, root);
                assert!(!c.contains(FP_FEATURE), "{} `{root}` reaches it", b.target);
            }
            let g = agent_tree(&b.target, b.no_default_features, &b.features);
            let mgmt = g
                .iter()
                .find(|x| x.name == MGMT)
                .expect("harness: mgmt-api");
            assert!(
                !mgmt.features.iter().any(|x| x == FP_FEATURE),
                "{} {:?}: {g:?}",
                b.target,
                b.features
            );
            let (f, r) = agent_audit(&g);
            assert!(f.ok(), "{} {:?}: {f:?}", b.target, b.features);
            assert!(r.ok(), "{} {:?}: {r:?}", b.target, b.features);
        }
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
            // S4.12b C3 (XO, 15 November 2026): every shipped storage build seals, so both of its feature sets link
            // CP-011 (its software engine: the generic graph stays free of NVIDIA code, audited above)
            if pkg == "nv-stx-storage" {
                for (set, graph) in [("generic", &g), ("default", &d)] {
                    assert!(
                        graph
                            .iter()
                            .any(|x| x.name == "nv-stx-cp-011-crypto-at-rest"),
                        "{pkg} {set} lacks CP-011"
                    );
                }
            }
        }
    }

    /// XO ruling R-H for CP-019 (the TiKV/PD probes the EC2 beds build): the real manifest declares the `generic`
    /// feature set and no `provider-cp-015`, so a generic-host dist resolves; the real resolved `generic` graph holds
    /// CP-019 and its TiKV client (not vacuous) and passes the INV-WS-55 audit, and the same graph with CP-015 added
    /// fails it (the audit can fail).
    #[test]
    fn ct_ws_52_cp019_generic_graph_has_no_nvidia_code() {
        const CP019: &str = "nv-stx-cp-019-tikv-metadata";
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let pkg = ws.pkgs.get(CP019).expect("CP-019 is a workspace package");
        assert!(
            pkg.features.contains_key("generic"),
            "CP-019 declares `generic`"
        );
        assert!(!pkg.features.contains_key("provider-cp-015"));
        assert_eq!(
            resolve_profile(CP019, "card", Some("generic-host"), X86_64, true).unwrap(),
            Some("generic-host".to_owned())
        );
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
            CP019,
            "--target",
            X86_64,
            "--no-default-features",
            "--features",
            "generic",
        ]);
        let g = parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"));
        // PRESERVE (non-vacuous): the graph is CP-019 with its TiKV client
        assert!(g.iter().any(|x| x.name == CP019), "harness: empty graph");
        assert!(g.iter().any(|x| x.name == "tikv-client"), "{g:?}");
        let mut f = Findings::default();
        audit_profile(CP019, true, false, &g, &mut f);
        assert!(f.errors.is_empty(), "CP-019 generic: {:?}", f.errors);
        // DENY: the same graph with CP-015 in it is refused
        let mut bad = g.clone();
        bad.push(n(CP015, &[]));
        let mut f = Findings::default();
        audit_profile(CP019, true, false, &bad, &mut f);
        assert_eq!(f.errors.len(), 1, "{:?}", f.errors);
    }

    /// CT-WS-52 for the S1.7 provider processes CP-023 and CP-020 and S4.7's authn-reference (nv-stx4's OK,
    /// 10 November 2026: CP-019's pattern),
    /// the INV-WS-55 audit both ways. Each real manifest declares its `generic` set and no `provider-cp-015`, so a
    /// generic-host dist resolves: the empty set, except CP-020's `["quic"]` (XO amends R-H for CP-020, 15 Nov 2026
    /// 21:3x (10:3xZ): the QUIC stack is not NVIDIA code). The resolved x86_64 `generic` graph holds the provider (not
    /// vacuous), and CP-020's holds quinn (its feature set took effect), and passes the generic half; the same graph
    /// with CP-015 added fails it. The resolved aarch64 default graph passes the bluefield half, which requires CP-015
    /// only of a package declaring `provider-cp-015`.
    #[test]
    fn ct_ws_52_provider_process_generic_graphs_have_no_nvidia_code() {
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        for (pkg_name, generic_set) in [
            ("nv-stx-cp-023-admin", &[][..]),
            ("nv-stx-cp-020-rack-telemetry", &["quic"][..]),
            ("nv-stx-authn-reference", &[][..]),
        ] {
            let pkg = ws.pkgs.get(pkg_name).expect("a workspace package");
            let want: Vec<String> = generic_set.iter().map(|s| (*s).to_owned()).collect();
            assert_eq!(
                pkg.features.get("generic"),
                Some(&want),
                "{pkg_name} declares its `generic` set"
            );
            assert!(!pkg.features.contains_key("provider-cp-015"));
            assert_eq!(
                resolve_profile(pkg_name, "card", Some("generic-host"), X86_64, true).unwrap(),
                Some("generic-host".to_owned())
            );
            let tree = |target: &str, generic: bool| {
                let mut c = Command::new("cargo");
                c.current_dir(crate::root()).args([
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
                    pkg_name,
                    "--target",
                    target,
                ]);
                if generic {
                    c.args(["--no-default-features", "--features", "generic"]);
                }
                parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
            };
            for (target, generic) in [(X86_64, true), ("aarch64-unknown-linux-gnu", false)] {
                let g = tree(target, generic);
                // PRESERVE (non-vacuous): the graph holds the provider itself
                assert!(g.iter().any(|x| x.name == pkg_name), "harness: empty graph");
                // CP-020's QUIC stack is in both profiles' graphs (S4.21: on in the shipped build)
                if pkg_name == "nv-stx-cp-020-rack-telemetry" {
                    assert!(
                        g.iter().any(|x| x.name == "quinn"),
                        "{pkg_name} generic={generic}: quinn is not in the graph"
                    );
                }
                let mut f = Findings::default();
                audit_profile(pkg_name, generic, false, &g, &mut f);
                assert!(
                    f.errors.is_empty(),
                    "{pkg_name} generic={generic}: {:?}",
                    f.errors
                );
                if generic {
                    // DENY: the same graph with CP-015 in it is refused
                    let mut bad = g.clone();
                    bad.push(n(CP015, &[]));
                    let mut f = Findings::default();
                    audit_profile(pkg_name, true, false, &bad, &mut f);
                    assert_eq!(f.errors.len(), 1, "{:?}", f.errors);
                } else {
                    // DENY: the bluefield half can fail: the same graph for a package declaring provider-cp-015
                    let mut f = Findings::default();
                    audit_profile(pkg_name, false, true, &g, &mut f);
                    assert_eq!(f.errors.len(), 1, "{:?}", f.errors);
                }
            }
        }
    }

    /// CT-WS-63 (SEAM-01 INV-WS-62; SEAM-16 §3.19.6 item 6; plan-check L8): the attestation half of the profile audit,
    /// both ways. DENY: a generic-host graph holding nv-stx-attest-bf3 and a bluefield graph holding
    /// nv-stx-attest-tpm (also for a package that declares neither feature), and a declaring package's graph without
    /// its profile's provider, each with the INV-WS-62 finding. PRESERVE: each profile's own provider, and a package
    /// that declares neither feature needs neither.
    #[test]
    fn ct_ws_63_dist_attestation_audit_both_ways() {
        const TPM: &str = "nv-stx-attest-tpm";
        const BF3: &str = "nv-stx-attest-bf3";
        let both = ["provider-attest-tpm", "provider-attest-bf3"];
        let audit = |generic: bool, declares: &[&str], held: &[&str]| {
            let mut g = vec![n("nv-stx-verifier", &[]), n("nv-stx-identity", &[])];
            g.extend(held.iter().map(|x| n(x, &[])));
            let mut f = Findings::default();
            audit_attestation_profile(
                "nv-stx-verifier",
                generic,
                &|x: &str| declares.contains(&x),
                &g,
                &mut f,
            );
            f
        };
        assert!(audit(true, &both, &[TPM]).ok());
        assert!(audit(false, &both, &[BF3]).ok());
        assert!(audit(true, &[], &[]).ok());
        assert!(audit(false, &[], &[]).ok());
        for (generic, declares, held, want) in [
            (
                true,
                &both[..],
                &[TPM, BF3][..],
                "INV-WS-62: the generic-host build of nv-stx-verifier contains nv-stx-attest-bf3, the other profile's attestation provider",
            ),
            (
                false,
                &both[..],
                &[BF3, TPM][..],
                "INV-WS-62: the bluefield build of nv-stx-verifier contains nv-stx-attest-tpm, the other profile's attestation provider",
            ),
            (
                true,
                &[][..],
                &[BF3][..],
                "INV-WS-62: the generic-host build of nv-stx-verifier contains nv-stx-attest-bf3",
            ),
            (
                true,
                &both[..],
                &[][..],
                "INV-WS-62: the generic-host build of nv-stx-verifier declares provider-attest-tpm but its graph does not contain nv-stx-attest-tpm",
            ),
            (
                false,
                &both[..],
                &[][..],
                "INV-WS-62: the bluefield build of nv-stx-verifier declares provider-attest-bf3 but its graph does not contain nv-stx-attest-bf3",
            ),
        ] {
            let f = audit(generic, declares, held);
            assert!(f.has(want), "{want}: {f:?}");
            assert_eq!(f.errors.len(), 1, "{f:?}");
        }
    }

    /// CT-WS-63 (SEAM-01 INV-WS-62): the real resolved nv-stx-verifier graphs, from cargo's resolver over the real
    /// manifest (an oracle independent of the audit's inputs). The default (`bluefield`) graph holds nv-stx-attest-bf3
    /// and not nv-stx-attest-tpm, the `generic` graph the reverse, and both pass the audit (not vacuous: each holds its
    /// provider); each graph with the other provider added fails it.
    #[test]
    fn ct_ws_63_real_verifier_graphs_hold_only_their_profile_provider() {
        const VERIFIER: &str = "nv-stx-verifier";
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let pkg = ws
            .pkgs
            .get(VERIFIER)
            .expect("the verifier is a workspace package");
        let declares = |x: &str| pkg.features.contains_key(x);
        assert!(declares("provider-attest-tpm") && declares("provider-attest-bf3"));
        for (generic, own, other) in [
            (true, "nv-stx-attest-tpm", "nv-stx-attest-bf3"),
            (false, "nv-stx-attest-bf3", "nv-stx-attest-tpm"),
        ] {
            let mut c = Command::new("cargo");
            c.current_dir(crate::root()).args([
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
                VERIFIER,
                "--target",
                X86_64,
            ]);
            if generic {
                c.args(["--no-default-features", "--features", "generic"]);
            }
            let g = parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"));
            assert!(g.iter().any(|x| x.name == VERIFIER), "harness: empty graph");
            assert!(g.iter().any(|x| x.name == own), "{own} missing: {g:?}");
            assert!(!g.iter().any(|x| x.name == other), "{other} present");
            // operator ruling q74 (c): neither profile resolves the host development verifier
            assert!(
                !g.iter()
                    .any(|x| x.name == VERIFIER
                        && x.features.iter().any(|f| f == "dev-host-verifier")),
                "generic={generic}: dev-host-verifier resolved: {g:?}"
            );
            let mut f = Findings::default();
            audit_attestation_profile(VERIFIER, generic, &declares, &g, &mut f);
            assert!(f.ok(), "generic={generic}: {f:?}");
            let mut bad = g.clone();
            bad.push(n(other, &[]));
            let mut f = Findings::default();
            audit_attestation_profile(VERIFIER, generic, &declares, &bad, &mut f);
            assert!(f.has(&format!("contains {other}")), "{f:?}");
        }
    }

    /// Whether a package must stay out of the S3-path core graph (D36 XO binding item 5): transform and native
    /// providers (CP-010 compression, CP-011 crypto, CP-015 NVIDIA transport) and any NVIDIA or fabric shim crate.
    /// The core path runs with the null provider as its baseline; providers are wired in by the services only.
    fn s3_core_forbidden(name: &str) -> bool {
        [
            "nv-stx-cp-010",
            "nv-stx-cp-011",
            "nv-stx-cp-015",
            "nv-stx-nvidia",
            "nv-stx-fabric",
        ]
        .iter()
        .any(|p| name.starts_with(p))
    }

    /// SEAM-01 CT-WS-01 (layering), D36 binding item 5: the S3-path core crates pull in no CP-010, CP-011 or CP-015,
    /// nor any NVIDIA or fabric code, in their real resolved normal-dependency graph with every feature on.
    /// PRESERVE (non-vacuous): each graph contains its own crate, and `nv-stx-storage`'s default graph does contain
    /// CP-015, so the predicate matches a real provider. DENY: a core graph with CP-010 added is caught.
    #[test]
    fn ct_ws_01_s3_path_core_graph_has_no_transform_or_native_provider() {
        // both architectures: an aarch64-only dependency (the bluefield build) must not escape the audit
        for target in [X86_64, AARCH64] {
            s3_path_core_graph_audit(target);
        }
    }

    fn s3_path_core_graph_audit(target: &str) {
        let tree = |pkg: &str, all_features: bool| {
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
                target,
            ]);
            if all_features {
                c.arg("--all-features");
            }
            parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
        };
        for pkg in [
            "nv-stx-types",
            "nv-stx-errors",
            "nv-stx-format",
            "nv-stx-kernel",
            "nv-stx-object-io",
            "nv-stx-s3",
            "nv-stx-metadata",
            "nv-stx-encoded-store",
            "nv-stx-transport",
        ] {
            let g = tree(pkg, true);
            assert!(
                g.iter().any(|x| x.name == pkg),
                "harness: empty graph for {pkg} on {target}"
            );
            let bad: Vec<_> = g.iter().filter(|x| s3_core_forbidden(&x.name)).collect();
            assert!(bad.is_empty(), "{pkg} on {target} pulls in {bad:?}");
            // DENY: the predicate catches a provider added to this real graph
            let mut with = g.clone();
            with.push(n("nv-stx-cp-010-compression", &[]));
            assert!(with.iter().any(|x| s3_core_forbidden(&x.name)));
        }
        // PRESERVE: the predicate matches a real provider in a real service graph
        let storage = tree("nv-stx-storage", false);
        assert!(
            storage
                .iter()
                .any(|x| x.name == CP015 && s3_core_forbidden(&x.name)),
            "harness: nv-stx-storage's default graph should hold CP-015 on {target}"
        );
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

    /// CT-WS-06: no `failpoint*` feature on any package of a release graph. DENY: CP-014's `failpoints` on the
    /// dependency node while the root (nv-stx-storage) has only product features, and a root `failpoints` too.
    /// PRESERVE: the same graph at the `dev` profile (development_only by profile), a name that only contains the
    /// word, and nv-stx-storage's real default graph from `cargo tree`.
    #[test]
    fn ct_ws_06_a_release_graph_never_resolves_a_failpoint_feature() {
        let fp = [
            n("nv-stx-storage", &["default", "provider-cp-014"]),
            n("nv-stx-cp-014-xfs-store", &["failpoints"]),
        ];
        let mut f = Findings::default();
        audit_release_failpoints("release", &fp, &mut f);
        assert!(
            f.has("nv-stx-cp-014-xfs-store/failpoints"),
            "{:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 1);
        let mut f = Findings::default();
        audit_release_failpoints("release", &[n("nv-stx-storage", &["failpoints-x"])], &mut f);
        assert!(f.has("nv-stx-storage/failpoints-x"));
        // WP-D1-11: the agent's `dev-failpoints` (the SEAM-17 §3.18.6 name) is a fault-point feature too
        let mut f = Findings::default();
        audit_release_failpoints("release", &[n("nv-stx-agent", &["dev-failpoints"])], &mut f);
        assert!(f.has("nv-stx-agent/dev-failpoints"), "{:?}", f.errors);
        let mut f = Findings::default();
        audit_release_failpoints("dev", &fp, &mut f);
        assert!(f.ok(), "{:?}", f.errors);
        let mut f = Findings::default();
        audit_release_failpoints(
            "release",
            &[n(
                "nv-stx-cp-014-xfs-store",
                &["no-failpoints-here", "bed-plain-dir"],
            )],
            &mut f,
        );
        assert!(f.ok(), "{:?}", f.errors);
        // the real default graph: cargo's own resolution, not a hand-built one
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
            "nv-stx-storage",
            "--target",
            X86_64,
        ]);
        let g = parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"));
        assert!(
            g.iter().any(|x| x.name == "nv-stx-cp-014-xfs-store"),
            "harness: nv-stx-storage's default graph lacks CP-014"
        );
        let mut f = Findings::default();
        audit_release_failpoints("release", &g, &mut f);
        assert!(f.ok(), "{:?}", f.errors);
    }

    /// INV-WS-15 (S2.13 run B): the agent's `dev-failpoints` graph, run through both audits a dist's `graph` step
    /// runs ([`audit_built_graph`] then [`audit_release_failpoints`]). ALLOW: at the `dev` profile it passes (a
    /// `development_only` build, packed only by `package-core --development-only`). DENY: the same graph at `release`
    /// is refused by both audits, and by [`audit_graph`] (release by definition); at `dev` a forbidden feature that is
    /// no fault point (`test-doubles`) is still refused.
    #[test]
    fn dev_failpoints_admitted_in_a_dev_dist_only() {
        let g = [
            n("nv-stx-agent", &["default", "dev-failpoints"]),
            n("nv-stx-mgmt-api", &["default", "dev-failpoints"]),
        ];
        let dist = |profile: &str, nodes: &[Node]| {
            let mut f = Findings::default();
            audit_built_graph(
                "nv-stx-agent",
                "card",
                false,
                profile,
                nodes,
                &layers(),
                &mut f,
            );
            audit_release_failpoints(profile, nodes, &mut f);
            f
        };
        let f = dist("dev", &g);
        assert!(f.ok(), "ALLOW dev + dev-failpoints: {:?}", f.errors);
        let f = dist("release", &g);
        for pkg in ["nv-stx-agent", "nv-stx-mgmt-api"] {
            assert!(
                f.has(&format!(
                    "INV-WS-15: {pkg}/dev-failpoints is resolved in the artifact graph"
                )),
                "DENY release (forbidden list): {:?}",
                f.errors
            );
            assert!(
                f.has(&format!(
                    "INV-WS-15: {pkg}/dev-failpoints is resolved in a release artifact graph"
                )),
                "DENY release (fault-point audit): {:?}",
                f.errors
            );
        }
        assert_eq!(f.errors.len(), 4, "{:?}", f.errors);
        let mut f = Findings::default();
        audit_graph("nv-stx-agent", "card", &g, &layers(), &mut f);
        assert!(
            f.has("INV-WS-15: nv-stx-agent/dev-failpoints is resolved in the artifact graph"),
            "DENY audit_graph: {:?}",
            f.errors
        );
        let f = dist(
            "dev",
            &[n(
                "nv-stx-agent",
                &["default", "dev-failpoints", "test-doubles"],
            )],
        );
        assert!(
            f.has("INV-WS-15: nv-stx-agent/test-doubles is resolved in the artifact graph"),
            "DENY dev + test-doubles: {:?}",
            f.errors
        );
        assert_eq!(f.errors.len(), 1, "{:?}", f.errors);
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
        // since SEAM-01 0.49: the bed's scratch CA is test tooling (refused); the bed build's product features are not
        assert!(forbidden_feature("bed-test-pki"));
        assert!(!forbidden_feature("bed-files") && !forbidden_feature("bed-file-identity"));
        // operator ruling q74 (c): the verifier's host development verifier never enters an artifact. PRESERVE: the
        // verifier's profile features
        let verifier = |feats: &[&str]| {
            let mut f = Findings::default();
            audit_graph(
                "nv-stx-verifier",
                "card",
                &[n("nv-stx-verifier", feats)],
                &layers(),
                &mut f,
            );
            f
        };
        let f = verifier(&["default", "provider-attest-bf3", "dev-host-verifier"]);
        assert!(f.has("nv-stx-verifier/dev-host-verifier"), "{f:?}");
        assert!(verifier(&["default", "provider-attest-bf3"]).ok());
        assert!(verifier(&["generic", "provider-attest-tpm"]).ok());
    }

    /// SEAM-15 OD-KEY-07 (b), INV-WS-59: dist's binary gate. DENY: a binary build (nv-stx-kms, nv-stx-storage) whose
    /// resolved graph enables `nv-stx-secret-mem/test-hooks` is refused. ALLOW: the same graph built as an example
    /// (`--example kms-feasibility`, test tooling recorded `artifact_kind = "example"`, never packaged) passes, and a
    /// binary graph with the KMS's `inherited-fd` alone or no feature passes.
    #[test]
    fn secret_mem_test_hooks_refused_in_binaries_not_examples() {
        let hooked = [
            n("nv-stx-kms-core", &[]),
            n("nv-stx-secret-mem", &["inherited-fd", "test-hooks"]),
        ];
        for pkg in ["nv-stx-kms", "nv-stx-storage"] {
            let f = shipped_graph_findings(pkg, false, &hooked);
            assert_eq!(f.len(), 1, "DENY {pkg}: {f:?}");
            assert!(
                f[0].starts_with(&format!("INV-WS-59: the artifact graph of {pkg}:"))
                    && f[0].contains("nv-stx-secret-mem/test-hooks"),
                "{f:?}"
            );
        }
        assert!(shipped_graph_findings("nv-stx-kms-core", true, &hooked).is_empty());
        assert!(
            shipped_graph_findings(
                "nv-stx-kms",
                false,
                &[n("nv-stx-secret-mem", &["inherited-fd"])]
            )
            .is_empty()
        );
        assert!(
            shipped_graph_findings("nv-stx-storage", false, &[n("nv-stx-secret-mem", &[])])
                .is_empty()
        );
    }

    /// CT-WS-06 (SEAM-01 0.49, D36 D9-1 plan §10b): `audit_graph` refuses every `[mint.dev-only]` key resolved in an
    /// artifact graph, read from layers.toml, not from `forbidden_feature`'s name list. DENY: `bed-test-pki` on
    /// nv-stx-identity, and a synthetic seal with a name no list carries; PRESERVE: the same names on another package,
    /// and the bed build's product features.
    #[test]
    fn ct_ws_06_dev_only_seals_are_refused_in_artifacts() {
        let l = layers();
        let audit = |nodes: &[Node], l: &Layers| {
            let mut f = Findings::default();
            audit_graph("nv-stx-storage", "card", nodes, l, &mut f);
            f
        };
        let f = audit(&[n("nv-stx-identity", &["bed-files", "bed-test-pki"])], &l);
        assert!(f.has("nv-stx-identity/bed-test-pki"), "{f:?}");
        let f = audit(
            &[
                n("nv-stx-identity", &["bed-files"]),
                n("nv-stx-storage", &["bed-file-identity"]),
            ],
            &l,
        );
        assert!(f.ok(), "{f:?}");
        // a seal whose name `forbidden_feature` does not know is still refused, because the audit reads the table
        assert!(!forbidden_feature("scratch-fixture"));
        let text = include_str!("../../../schemas/workspace/layers.toml").replace(
            "[mint.dev-only]",
            "[mint.dev-only]\n\"nv-stx-net/scratch-fixture\" = [\"nv-stx-storage\"]",
        );
        let with_seal = Layers::parse(&text).unwrap();
        let f = audit(&[n("nv-stx-net", &["scratch-fixture"])], &with_seal);
        assert!(f.has("sealed by layers.toml [mint.dev-only]"), "{f:?}");
        // PRESERVE: the same feature name on a package the seal does not name
        let f = audit(&[n("nv-stx-transport", &["scratch-fixture"])], &with_seal);
        assert!(f.ok(), "{f:?}");
        // since SEAM-01 0.58, the agent's sealed `bed-probe-root` (no grantee). DENY: in the agent's own artifact graph, by
        // the table and by name. PRESERVE: the agent's `generic` profile feature set passes
        let agent = |nodes: &[Node], l: &Layers| {
            let mut f = Findings::default();
            audit_graph("nv-stx-agent", "card", nodes, l, &mut f);
            f
        };
        let f = agent(&[n("nv-stx-agent", &["bed-probe-root"])], &l);
        assert!(f.has("nv-stx-agent/bed-probe-root"), "{f:?}");
        assert!(forbidden_feature("bed-probe-root"));
        assert!(
            l.dev_only_grants()
                .contains_key("nv-stx-agent/bed-probe-root")
        );
        let f = agent(&[n("nv-stx-agent", &["generic"])], &l);
        assert!(f.ok(), "{f:?}");
    }

    /// Storage's bench ceiling (XO GO 8 November 2026: a PUT acknowledged before its publication, not crash-safe) can
    /// never be a release artifact. DENY, from dist's own selection over the real manifest: no build `build_matrix`
    /// accepts for nv-stx-storage (the `default` set of bluefield, the `generic` set of generic-host, the features `run`
    /// derives) enables `bench-ack-before-publish`, transitively; and a caller who adds it with `--features` is refused
    /// by the graph audit dist runs on the resolved graph (`forbidden_feature`). PRESERVE: the matrix is not empty, the
    /// feature is declared (so the closure check can see it), and the bed build dist does make (`bed-config-source`, as
    /// tools/pilot/build-pilot-binaries.sh asks for) passes the same audit.
    #[test]
    fn the_bench_ceiling_is_in_no_dist_build_and_refused_in_every_artifact() {
        const BENCH: &str = "bench-ack-before-publish";
        const STORAGE: &str = "nv-stx-storage";
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let pkg = ws
            .pkgs
            .get(STORAGE)
            .expect("storage is a workspace package");
        assert!(
            pkg.features.contains_key(BENCH),
            "harness: the feature is declared"
        );
        let builds = build_matrix(pkg);
        assert!(!builds.is_empty(), "harness: dist builds storage");
        for b in &builds {
            let mut roots: Vec<&str> = b.features.iter().map(String::as_str).collect();
            if !b.no_default_features {
                roots.push("default");
            }
            for root in roots {
                let c = crate::layers::feature_closure(pkg, root);
                assert!(
                    !c.contains(BENCH),
                    "{STORAGE} {} {} {:?}: `{root}` reaches {BENCH}",
                    b.class,
                    b.target,
                    b.deployment_profile
                );
            }
        }
        let audit = |feats: &[&str]| {
            let mut f = Findings::default();
            audit_graph(STORAGE, "card", &[n(STORAGE, feats)], &layers(), &mut f);
            f
        };
        let f = audit(&["generic", "bed-config-source", BENCH]);
        assert!(f.has(&format!("{STORAGE}/{BENCH}")), "{f:?}");
        assert!(forbidden_feature(BENCH));
        let f = audit(&["generic", "bed-config-source", "bed-file-identity"]);
        assert!(f.ok(), "{f:?}");
    }

    /// S4.23 task 5 L4 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 5): a cargo-resolved
    /// `nv-stx-extension/local-launch` is refused in every artifact graph but nv-stx-plugin's, whatever check-layers'
    /// manifest closure said.
    #[test]
    fn s423_l4_dist_refuses_a_resolved_local_launch_outside_the_plugin_tool() {
        let audit = |pkg: &str, ext: &[&str]| {
            let mut f = Findings::default();
            let nodes = [n(pkg, &["default"]), n("nv-stx-extension", ext)];
            audit_graph(pkg, "card", &nodes, &layers(), &mut f);
            f
        };
        // DENY: storage and the lb resolving it, beside the unit launcher or not
        for (pkg, ext) in [
            (
                "nv-stx-storage",
                &[
                    "full",
                    "gate",
                    "systemd-units",
                    "webhook-egress",
                    "local-launch",
                ][..],
            ),
            ("nv-stx-lb", &["gate", "local-launch"][..]),
        ] {
            let f = audit(pkg, ext);
            assert!(
                f.has(&format!(
                    "SEAM-16 §3.21: nv-stx-extension/local-launch is resolved in the artifact graph of {pkg}"
                )),
                "{pkg}: {f:?}"
            );
        }
        // PRESERVE: storage's shipped set (units and egress, no local launch), and nv-stx-plugin's own graph
        let f = audit(
            "nv-stx-storage",
            &[
                "full",
                "gate",
                "systemd-units",
                "webhook-egress",
                "cabi-prototype",
            ],
        );
        assert!(f.ok(), "{f:?}");
        let f = audit("nv-stx-plugin", &["local-launch", "webhook-egress"]);
        assert!(f.ok(), "{f:?}");
    }

    /// The tier-U M4 harness (`--example gate_overhead`, `required-features = ["local-launch"]`; WP-M0-15 task 4) is
    /// built by `offcard_build.py dist --example`, recorded `artifact_kind = "example"` and never packed (INV-WS-50:
    /// package-core and package-console refuse that record). ALLOW: that example graph passes the local-launch check.
    /// DENY: the same graph built as a binary is refused with the SEAM-16 §3.21 message.
    #[test]
    fn local_launch_allowed_in_an_example_build_refused_in_a_binary_of_the_same_graph() {
        let nodes = [
            n("nv-stx-extension", &["default", "local-launch"]),
            n("nv-stx-provider-sdk", &["default"]),
        ];
        let built = |example: bool| {
            let mut f = Findings::default();
            audit_built_graph(
                "nv-stx-extension",
                "card",
                example,
                "release",
                &nodes,
                &layers(),
                &mut f,
            );
            f
        };
        let f = built(true);
        assert!(f.ok(), "ALLOW --example gate_overhead: {f:?}");
        let f = built(false);
        assert!(
            f.has(
                "SEAM-16 §3.21: nv-stx-extension/local-launch is resolved in the artifact graph of nv-stx-extension"
            ),
            "DENY the same graph as a binary: {f:?}"
        );
        // and `audit_graph`, every other caller's binary audit, still refuses it
        let mut f = Findings::default();
        audit_graph("nv-stx-extension", "card", &nodes, &layers(), &mut f);
        assert!(!f.ok(), "{f:?}");
    }

    /// Option (A) left the bench flag (XO, 9 November 2026): storage's data path (`bed-config-source`, the bed build
    /// dist makes) enables the OBJECT_META codec, its CP-014 scan, object-io's commit lane and the kernel's recovery
    /// mint, and that build passes the artifact audit (PRESERVE). The old bench names are declared nowhere, and the
    /// ceiling (`bench-ack-before-publish`) stays refused (the test above).
    #[test]
    fn option_a_is_on_the_data_path_and_its_bench_names_are_gone() {
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        for p in [
            "nv-stx-storage",
            "nv-stx-object-io",
            "nv-stx-format",
            "nv-stx-cp-014-xfs-store",
            "nv-stx-kernel",
        ] {
            let pkg = ws.pkgs.get(p).expect("a workspace package");
            for old in ["bench-object-meta", "bench-recovery-mint"] {
                assert!(!pkg.features.contains_key(old), "{p} still declares {old}");
            }
        }
        let pkg = ws.pkgs.get("nv-stx-storage").expect("storage");
        // P1 of the product data path (XO GO, 10 November 2026): the release sets carry the same record format as the
        // bed, so a product storage and the bed read and write the same records
        for set in ["bed-config-source", "default", "generic"] {
            let c = crate::layers::feature_closure(pkg, set);
            for need in [
                "nv-stx-kernel/recovery-mint",
                "nv-stx-object-io/object-meta",
                "nv-stx-format/object-meta",
                "nv-stx-cp-014-xfs-store?/object-meta",
            ] {
                assert!(c.contains(need), "{set} does not reach {need}: {c:?}");
            }
            assert!(!c.contains("bench-ack-before-publish"), "{set}: {c:?}");
        }
        // DENY: the release sets reach none of the bed sources (identity files, the bed metadata source, plain dirs)
        for set in ["default", "generic"] {
            let c = crate::layers::feature_closure(pkg, set);
            for bed in [
                "bed-config-source",
                "bed-file-identity",
                "nv-stx-cp-014-xfs-store?/bed-plain-dir",
            ] {
                assert!(!c.contains(bed), "{set} reaches {bed}: {c:?}");
            }
        }
        // PRESERVE: both the release build and the bed build pass the artifact audit
        for feats in [
            &["generic"][..],
            &["default"][..],
            &["generic", "bed-config-source"][..],
        ] {
            let mut f = Findings::default();
            audit_graph(
                "nv-stx-storage",
                "card",
                &[n("nv-stx-storage", feats)],
                &layers(),
                &mut f,
            );
            assert!(f.ok(), "{feats:?}: {f:?}");
        }
    }

    /// S4e-1 (the SEAM-04 owner's ruling of 21 November 2026, condition (b)): every product storage build carries the
    /// 0x8001 stripe codec, whatever the write layout. The oracle is cargo's resolver over the real manifests (`cargo
    /// tree`), not the feature closure the manifests declare. For x86_64 and aarch64, storage's `default` (bluefield) and
    /// `generic` graphs resolve nv-stx-format and nv-stx-object-io with `ec-provisional`, and nv-stx-metadata with it
    /// (R11 reads a `stripe` reference). PRESERVE (not vacuous): storage's zero-provider graph
    /// (`--no-default-features`) resolves all three without it.
    #[test]
    fn s4e_every_product_storage_build_carries_the_0x8001_codec() {
        const EC: &str = "ec-provisional";
        let resolved = |target: &str, features: Option<&str>| {
            let mut c = Command::new("cargo");
            c.current_dir(crate::root()).args([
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
                "nv-stx-storage",
                "--target",
                target,
            ]);
            if let Some(f) = features {
                c.arg("--no-default-features");
                if !f.is_empty() {
                    c.args(["--features", f]);
                }
            }
            parse_tree(&run_capture(&mut c).expect("cargo tree runs (harness)"))
        };
        let has_ec = |g: &[Node], pkg: &str| {
            g.iter()
                .find(|x| x.name == pkg)
                .unwrap_or_else(|| panic!("harness: {pkg} is not in the graph"))
                .features
                .iter()
                .any(|f| f == EC)
        };
        for target in [X86_64, AARCH64] {
            for (set, features) in [("default", None), ("generic", Some("generic"))] {
                let g = resolved(target, features);
                for pkg in ["nv-stx-format", "nv-stx-object-io", "nv-stx-metadata"] {
                    assert!(
                        has_ec(&g, pkg),
                        "{target} {set}: {pkg} resolves without {EC}"
                    );
                }
            }
            let zero = resolved(target, Some(""));
            for pkg in ["nv-stx-format", "nv-stx-object-io", "nv-stx-metadata"] {
                assert!(
                    !has_ec(&zero, pkg),
                    "{target} zero-provider: {pkg} has {EC}"
                );
            }
        }
    }

    /// S5.8 slice 1 part J (nv-stx7's SEAM-14 condition 1): CP-019's bed seeds, the system principal's login rows among
    /// them (`bed_system_seed`), compile only under its `bed-config-source`, and no product or generic build dist makes
    /// reaches that feature. DENY, over the real manifests: for every first-party package, every build `build_matrix`
    /// accepts (its `--features` and, unless `--no-default-features`, `default`) and its `default` and `generic`
    /// closures reach neither a `bed-config-source` feature nor CP-019's; and no normal or build dependency edge on
    /// CP-019 enables it directly. PRESERVE: the detector sees storage's bed feature reach CP-019's, and storage has
    /// dist builds to check.
    #[test]
    fn cp019_bed_seeds_are_in_no_product_or_generic_dist_build() {
        const CP019: &str = "nv-stx-cp-019-tikv-metadata";
        const BED: &str = "bed-config-source";
        let ws = Workspace::load(&crate::root()).expect("workspace loads (harness)");
        let bed = |e: &str| {
            e == BED
                || e.split_once('/')
                    .is_some_and(|(d, f)| d.trim_end_matches('?') == CP019 && f == BED)
        };
        let mut checked = 0usize;
        for (name, pkg) in &ws.pkgs {
            let mut roots: Vec<(String, String)> = Vec::new();
            for set in ["default", "generic"] {
                if pkg.features.contains_key(set) {
                    roots.push((set.to_owned(), set.to_owned()));
                }
            }
            for b in build_matrix(pkg) {
                let mut feats = b.features.clone();
                if !b.no_default_features {
                    feats.push("default".to_owned());
                }
                for f in feats {
                    roots.push((format!("{} {}", b.class, b.target), f));
                }
            }
            for (why, root) in roots {
                let c = crate::layers::feature_closure(pkg, &root);
                assert!(
                    !c.iter().any(|e| bed(e)),
                    "{name} ({why}): `{root}` reaches a bed feature: {c:?}"
                );
                checked = checked.saturating_add(1);
            }
            for d in &pkg.deps {
                if d.name == CP019 && d.kind != crate::workspace::DepKind::Dev {
                    assert!(
                        !d.features.iter().any(|f| f == BED),
                        "{name} enables {CP019}/{BED} on its {:?} edge",
                        d.kind
                    );
                }
            }
        }
        assert!(checked > 0, "harness: no build was checked");
        // PRESERVE: storage's bed build does reach CP-019's bed feature, and dist builds storage
        let storage = ws.pkgs.get("nv-stx-storage").expect("storage");
        assert!(
            crate::layers::feature_closure(storage, BED)
                .iter()
                .any(|e| bed(e) && e != BED),
            "harness: the detector does not see storage's bed edge"
        );
        assert!(
            !build_matrix(storage).is_empty(),
            "harness: dist builds storage"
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

    /// A relocatable ELF64 x86-64 file whose `.symtab` holds `names` (global functions, absolute), for
    /// [`symbol_crates`], which reads the symbol table exactly as dist reads a linked artifact's.
    fn elf_with_symbols(names: &[&str]) -> Vec<u8> {
        let mut strtab = vec![0u8];
        let mut symtab = vec![0u8; 24];
        for n in names {
            symtab.extend_from_slice(&u32::try_from(strtab.len()).unwrap().to_le_bytes());
            symtab.push(0x12); // STB_GLOBAL, STT_FUNC
            symtab.push(0);
            symtab.extend_from_slice(&0xfff1u16.to_le_bytes()); // SHN_ABS
            symtab.extend_from_slice(&[0u8; 16]);
            strtab.extend_from_slice(n.as_bytes());
            strtab.push(0);
        }
        let shstrtab = b"\0.strtab\0.symtab\0.shstrtab\0".to_vec();
        let mut out = vec![0u8; 64];
        let place = |out: &mut Vec<u8>, data: &[u8]| {
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            let off = out.len() as u64;
            out.extend_from_slice(data);
            off
        };
        let str_off = place(&mut out, &strtab);
        let sym_off = place(&mut out, &symtab);
        let shs_off = place(&mut out, &shstrtab);
        let sh_off = place(&mut out, &[]);
        // ([name, type, link, info], [offset, size, align, entsize])
        let shdrs: [([u32; 4], [u64; 4]); 4] = [
            ([0; 4], [0; 4]),
            ([1, 3, 0, 0], [str_off, strtab.len() as u64, 1, 0]),
            ([9, 2, 1, 1], [sym_off, symtab.len() as u64, 8, 24]),
            ([17, 3, 0, 0], [shs_off, shstrtab.len() as u64, 1, 0]),
        ];
        for ([name, ty, link, info], [off, size, align, entsize]) in shdrs {
            out.extend_from_slice(&name.to_le_bytes());
            out.extend_from_slice(&ty.to_le_bytes());
            out.extend_from_slice(&0u64.to_le_bytes()); // flags
            out.extend_from_slice(&0u64.to_le_bytes()); // addr
            out.extend_from_slice(&off.to_le_bytes());
            out.extend_from_slice(&size.to_le_bytes());
            out.extend_from_slice(&link.to_le_bytes());
            out.extend_from_slice(&info.to_le_bytes());
            out.extend_from_slice(&align.to_le_bytes());
            out.extend_from_slice(&entsize.to_le_bytes());
        }
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2; // ELFCLASS64
        out[5] = 1; // little endian
        out[6] = 1; // EV_CURRENT
        out[16..18].copy_from_slice(&1u16.to_le_bytes()); // ET_REL
        out[18..20].copy_from_slice(&62u16.to_le_bytes()); // EM_X86_64
        out[20..24].copy_from_slice(&1u32.to_le_bytes());
        out[40..48].copy_from_slice(&sh_off.to_le_bytes());
        out[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
        out[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
        out[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
        out[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx
        out
    }

    /// INV-WS-09 regression (x86_64-native generic-host card `dist -p nv-stx-agent --bin nv-stx-helper`, red on main
    /// from #2000 to the fix): the helper's own code calls `alloc`'s `RawVec<u64>::grow_one`, and the linker took the
    /// copy whose v0 instantiating crate is nv-stx-telemetry (num-bigint's before #2000). The first two names are the
    /// two telemetry-tagged symbols of that artifact, verbatim; the third, nv-stx-package's, also from it, ends in a
    /// back reference; the fourth, from the c870c33df helper, has an LLVM suffix. PRESERVE: they name no crate outside
    /// the helper's `[artifacts]` list. DENY: code of a crate outside that list (nv-stx-admission's, the same name
    /// length as nv-stx-telemetry's, which the helper's list holds since S1.18 #224 for its log subscriber): its code,
    /// its generic instantiated by the helper, a std generic over its type, a legacy name, and v0 names this reader does
    /// not parse completely are all still that crate's code, and refused.
    #[test]
    fn inv_ws_09_helper_std_generic_instantiated_in_telemetry_is_not_telemetry_code() {
        let artifact = [
            "_RNvMs4_NtCs6i54tJFfzR_5alloc7raw_vecINtB5_6RawVecyE8grow_oneCsek4ffCnlDwu_16nv_stx_telemetry",
            "_RNvMs5_NtCs6i54tJFfzR_5alloc7raw_vecNtB5_11RawVecInner11finish_growCsek4ffCnlDwu_16nv_stx_telemetry",
            "_RNvMs4_NtCs6i54tJFfzR_5alloc7raw_vecINtB5_6RawVecNtNtCs1ChcxudNPeI_14nv_stx_package8core_deb8TarEntryE8grow_oneBP_",
            "_RNvMs5_NtCs6i54tJFfzR_5alloc7raw_vecNtB5_11RawVecInner11finish_growCs3tNVtVQWXdG_6rustix.llvm.8684673619860700476",
        ];
        let crates = symbol_crates(&elf_with_symbols(&artifact));
        assert_eq!(
            crates.iter().map(String::as_str).collect::<Vec<_>>(),
            ["nv_stx_package"]
        );
        let mut f = Findings::default();
        check_linked("nv-stx-helper", &crates, &layers(), &mut f);
        assert!(
            f.ok(),
            "an instantiating-crate tag is not code of that crate"
        );

        for sym in [
            "_RNvNtCsek4ffCnlDwu_16nv_stx_admission6export4emit",
            "_RNvNtCsek4ffCnlDwu_16nv_stx_admission6export4emit.llvm.42",
            "_RINvNtCsek4ffCnlDwu_16nv_stx_admission6export4emityECsem34LoJlxTf_13nv_stx_helper",
            "_RNvMs4_NtCs6i54tJFfzR_5alloc7raw_vecINtB5_6RawVecNtNtCsek4ffCnlDwu_16nv_stx_admission5audit5DraftE8grow_oneCsem34LoJlxTf_13nv_stx_helper",
            "_ZN16nv_stx_admission6export4emit17h0123456789abcdefE",
            "_RNvMs4_NtCs6i54tJFfzR_5alloc7raw_vecINtB5_6RawVecyE8grow_oneCsek4ffCnlDwu_16nv_stx_admissionZZ",
            "_R0NvCsek4ffCnlDwu_16nv_stx_admission4emit",
        ] {
            let crates = symbol_crates(&elf_with_symbols(&[sym]));
            assert!(crates.contains("nv_stx_admission"), "{sym}: {crates:?}");
            let mut f = Findings::default();
            check_linked("nv-stx-helper", &crates, &layers(), &mut f);
            assert!(f.has("code of nv-stx-admission"), "{sym}");
        }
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

    /// `dist --cdylib` (CP-012 EC library, XO S4.32 S7g prerequisite): exclusive with --bin/--example; the crate
    /// name, the `lib<crate>.so` path, `target/dist/<triple>/<package>/` and `artifact_kind = cdylib`; only a
    /// `link-mode = "cdylib"` crate; the declared features added; never `--no-default-features` or `doca`.
    #[test]
    fn dist_cdylib_options_paths_kind_and_feature_guards() {
        let root = Path::new("/w");
        let lib = Opts {
            package: "nv-stx-cp-012-ec".into(),
            cdylib: true,
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            ..Opts::default()
        };
        assert_eq!(artifact_name(&lib).unwrap(), "nv_stx_cp_012_ec");
        assert_eq!(
            built_path(root, &lib, "nv_stx_cp_012_ec"),
            Path::new("/w/target/x86_64-unknown-linux-gnu/release/libnv_stx_cp_012_ec.so")
        );
        assert_eq!(
            dist_dir(root, &lib, "nv_stx_cp_012_ec"),
            Path::new("/w/target/dist/x86_64-unknown-linux-gnu/nv-stx-cp-012-ec")
        );
        assert_eq!(record_kind(&lib), Some(ArtifactKind::Cdylib));
        // DENY: --cdylib with --bin or --example
        for (b, e) in [(Some("x"), None), (None, Some("y"))] {
            let o = Opts {
                bin: b.map(str::to_owned),
                example: e.map(str::to_owned),
                ..lib.clone()
            };
            assert!(artifact_name(&o).is_err());
        }
        // ALLOW: a cdylib crate gets its declared features added once
        let decl = vec!["cabi-export".to_owned()];
        assert_eq!(
            cdylib_features("p", Some("cdylib"), &decl, &lib).unwrap(),
            vec!["cabi-export".to_owned()]
        );
        // DENY: not a cdylib crate; --no-default-features; doca requested
        assert!(cdylib_features("p", Some("process"), &decl, &lib).is_err());
        assert!(cdylib_features("p", None, &decl, &lib).is_err());
        let nd = Opts {
            no_default_features: true,
            ..lib.clone()
        };
        assert!(cdylib_features("p", Some("cdylib"), &decl, &nd).is_err());
        let doca = Opts {
            features: vec!["doca".into()],
            ..lib.clone()
        };
        assert!(cdylib_features("p", Some("cdylib"), &decl, &doca).is_err());
        // DENY on the resolved graph: doca resolved on the package, or the DOCA adapter crate present
        let node = |name: &str, f: &[&str]| Node {
            name: name.into(),
            version: "0.1.0".into(),
            features: f.iter().map(|s| (*s).to_owned()).collect(),
        };
        let clean = [node("nv-stx-cp-012-ec", &["cabi-export", "simd-active"])];
        assert!(cdylib_graph_findings("nv-stx-cp-012-ec", &clean).is_empty());
        let bad = [
            node("nv-stx-cp-012-ec", &["doca"]),
            node("nv-stx-nvidia", &[]),
        ];
        assert_eq!(cdylib_graph_findings("nv-stx-cp-012-ec", &bad).len(), 2);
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

    /// S4.23 task 5 L6 (nv-stx's SEAM-01 ruling of 19 November 2026, answer 6): storage's trusted worker launcher is
    /// checked on its linked code against its own `[artifacts]` row. ALLOW: the launcher module, the slot pool, its own
    /// crate and storage's. DENY: code of a crate outside the row (object-io, the kernel).
    #[test]
    fn s423_l6_the_worker_launcher_links_only_its_own_artifacts_row() {
        let l = layers();
        assert!(l.artifacts.contains_key("nv-stx-worker-launch"), "the row");
        let linked = |names: &[&str]| {
            let crates: BTreeSet<String> = names.iter().map(|s| (*s).to_owned()).collect();
            let mut f = Findings::default();
            check_linked("nv-stx-worker-launch", &crates, &l, &mut f);
            f
        };
        let f = linked(&[
            "nv_stx_worker_launch",
            "nv_stx_storage",
            "nv_stx_extension",
            "nv_stx_config",
            "nv_stx_cp_019_tikv_metadata",
        ]);
        assert!(f.ok(), "{f:?}");
        for foreign in ["nv_stx_object_io", "nv_stx_kernel"] {
            let f = linked(&["nv_stx_worker_launch", "nv_stx_extension", foreign]);
            assert!(
                f.has(&format!(
                    "INV-WS-09: nv-stx-worker-launch contains code of {}",
                    foreign.replace('_', "-")
                )),
                "{foreign}: {f:?}"
            );
        }
    }
}
