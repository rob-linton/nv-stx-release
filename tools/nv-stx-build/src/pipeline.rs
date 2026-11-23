//! The one artifact build (SEAM-01 §3.16, 0.15; INV-WS-56). Moved from `tools/xtask` `dist::build`: the order of
//! the steps, every command line, the environment, the outputs and their bytes are unchanged; what was a workspace
//! gate is now a [`Gates`] call, so `xtask dist` and `nv-stx-plugin pack` share this code.
//!
//! One package per Cargo invocation (never `--workspace`), `--locked`, built with a scrubbed environment and, for
//! release, inside a network namespace with no interfaces (`unshare -rn`) after one locked fetch. `--config` is the
//! only way flags reach rustc (never `RUSTFLAGS`). The build record is written last, by atomic rename; the caller
//! removes the output directory on any failure, so a record's presence implies every output exists.

use crate::elf::{elf_errors, elf_facts, glibc_max};
use crate::graph::{Node, parse_tree};
use crate::record::{
    ArtifactKind, BUILD_RECORD, Binary, BuildRecord, Builder, Debug, Digest, Source, Toolchain,
};
use crate::util::{lock_checksums, read, run_capture, sha256_file, sha256_hex};
use anyhow::{Context, Result, bail};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;

/// What to build: one artifact of one package, fully resolved by the caller (class, profile and features are
/// settled before anything is built, SEAM-01 INV-WS-55).
#[derive(Debug, Clone, Default)]
pub struct BuildSpec {
    /// The Cargo project (workspace) root: its `Cargo.lock`, `rust-toolchain.toml` and `target/`.
    pub root: PathBuf,
    /// Package to build.
    pub package: String,
    /// The package's version (SBOM and record).
    pub version: String,
    /// The artifact name: the example, the binary or the package's own binary.
    pub artifact: String,
    /// Binary target.
    pub bin: Option<String>,
    /// Example target: test tooling, recorded as `artifact_kind = "example"` (INV-WS-50).
    pub example: Option<String>,
    /// The package's library as a `cdylib` (`cargo rustc --lib --crate-type cdylib`), recorded as
    /// `artifact_kind = "cdylib"`; `artifact` is then the library's crate name (`lib<artifact>.so`).
    pub cdylib: bool,
    /// Target triple.
    pub target: String,
    /// `release` or `dev`.
    pub profile: String,
    /// Features, in the order the caller resolved them.
    pub features: Vec<String>,
    /// `--no-default-features`.
    pub no_default_features: bool,
    /// Parallel jobs.
    pub jobs: Option<String>,
    /// Git revision when building from an archive without `.git`.
    pub source_revision: Option<String>,
    /// Builder kind (`native-aarch64`, `x86_64-cross`, `x86_64-native`).
    pub builder_kind: String,
    /// Builder image identity; OS release and package-list digest are appended.
    pub builder_image: String,
    /// Accept a release build without network isolation (only `cargo --offline`); the record says so.
    pub allow_cargo_offline: bool,
    /// `card` or `ws` (SEAM-01 §3.22).
    pub artifact_class: String,
    /// The record's `deployment_profile`: `None` for `ws` and `bluefield`, `generic-host` otherwise.
    pub deployment_profile: Option<String>,
}

/// One named gate result, recorded in the build record's `checks` (`pass` or `fail`).
pub type Check = (String, bool);

/// The caller's policy (INV-WS-56). Every method reports its own findings; the pipeline records the named results
/// and stops after a failed stage exactly where `xtask dist` stopped.
pub trait Gates {
    /// Gates that need no resolved graph (xtask: check-layers, check-seams, check-unsafe, cargo-deny). All run.
    fn before_graph(&mut self) -> Result<Vec<Check>>;
    /// Gates over the resolved graph (xtask: the release feature audit, INV-WS-15, -52, -55).
    fn graph(&mut self, nodes: &[Node]) -> Result<Vec<Check>>;
    /// The toolchain pin, given the first line of `rustc -V` run in the project root (CT-WS-14).
    fn toolchain_pin(&mut self, rustc_v: &str) -> Result<Vec<Check>>;
    /// The `elf` gate: `elf_errors` are the CT-WS-08 violations of the built executable; the caller adds its own
    /// linked-code check over `raw` and reports. Returns whether the gate passes.
    fn elf(&mut self, elf_errors: Vec<String>, raw: &[u8]) -> bool;
    /// Where a package of the graph comes from, for the dependency closure: `path`, `vendored` or `crates.io`.
    fn source_of(&self, node: &Node) -> &'static str;
    /// Adds caller-known provenance to one SBOM component (xtask: vendored source, INV-WS-51).
    fn sbom_component(&self, node: &Node, component: &mut Value);
    /// The unsafe/FFI inventory (INV-WS-44), or `None` when its gate fails.
    fn inventory(&mut self, nodes: &[Node]) -> Result<Option<Value>>;
    /// Every gate name this policy runs, including the pipeline's own `elf` and `unsafe-inventory`. The record's
    /// `checks` must name exactly this set, so a gate that did not report can never be read as `pass`
    /// (SEAM-01 INV-WS-56; owner ruling of 2 November 2026).
    fn declared(&self) -> Vec<String>;
}

/// SEAM-01 INV-WS-56: the record's `checks` names exactly the caller's declared gates; a declared gate that never
/// reported, or a reported gate the caller did not declare, refuses the record.
pub fn checks_match_declared(checks: &BTreeMap<String, String>, declared: &[String]) -> Result<()> {
    let want: std::collections::BTreeSet<&str> = declared.iter().map(String::as_str).collect();
    let got: std::collections::BTreeSet<&str> = checks.keys().map(String::as_str).collect();
    if let Some(m) = want.difference(&got).next() {
        bail!("gate `{m}` is declared but did not report; no record is written (INV-WS-56)");
    }
    if let Some(x) = got.difference(&want).next() {
        bail!("gate `{x}` reported but is not declared; no record is written (INV-WS-56)");
    }
    Ok(())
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

/// The tracked-file manifest the off-card runner adds at the root of a `git archive` tree (SEAM-01 0.36, §3.21):
/// `nv-stx-tracked-files/1` NUL, then each path of `git ls-tree -r -z --name-only <rev>` NUL-terminated. It stands in
/// for `git ls-files` where the tree has no `.git` (`xtask check-secrets`). It is not a tracked file, so it is never
/// part of [`tree_digest`].
pub const TRACKED_FILES_MANIFEST: &str = ".nv-stx-tracked-files";

/// The manifest's first NUL-terminated field.
pub const TRACKED_FILES_HEADER: &str = "nv-stx-tracked-files/1";

/// Digest of the tracked source tree: `git ls-files` when `.git` exists, otherwise every file except `target/` and
/// the root [`TRACKED_FILES_MANIFEST`] (a `git archive` tree), as sorted `path\0sha256\n` lines; identical for a
/// checkout and its archive.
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
            // SEAM-01 INV-WS-58: the runner's listing of the tree is not part of the tree.
            .filter(|p| p != TRACKED_FILES_MANIFEST)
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

/// Where cargo leaves the built executable (`examples/` for an example).
pub fn built_path(
    root: &Path,
    target: &str,
    profile: &str,
    example: bool,
    artifact: &str,
) -> PathBuf {
    let dir = if profile == "release" {
        "release"
    } else {
        "debug"
    };
    let base = root.join("target").join(target).join(dir);
    if example {
        base.join("examples").join(artifact)
    } else {
        base.join(artifact)
    }
}

/// Where cargo leaves a `cdylib` built from the package's library: `lib<crate name>.so` in the profile directory.
pub fn built_cdylib_path(root: &Path, target: &str, profile: &str, crate_name: &str) -> PathBuf {
    let dir = if profile == "release" {
        "release"
    } else {
        "debug"
    };
    root.join("target")
        .join(target)
        .join(dir)
        .join(format!("lib{crate_name}.so"))
}

/// The record's kind: absent for a binary (records stay as before SEAM-01 0.6), `example` for test tooling,
/// `cdylib` for a provider library.
pub fn record_kind(example: bool, cdylib: bool) -> Option<ArtifactKind> {
    if cdylib {
        Some(ArtifactKind::Cdylib)
    } else {
        example.then_some(ArtifactKind::Example)
    }
}

/// The `cargo tree` arguments of the resolved graph that `build` audits: one package (`-p`), one target, `--locked`,
/// and the caller's feature selection. `check-unsafe` resolves the core-only packages with the same arguments, so its
/// graph is the one dist builds (SEAM-01 0.21, INV-WS-09).
pub fn tree_args(
    package: &str,
    target: &str,
    edges: &str,
    no_default_features: bool,
    features: &[String],
) -> Vec<String> {
    let mut a: Vec<String> = [
        "tree", "--locked", "-e", edges, "--prefix", "none", "-f", "{p}|{f}", "-p", package,
        "--target", target,
    ]
    .map(str::to_owned)
    .to_vec();
    if no_default_features {
        a.push("--no-default-features".to_owned());
    }
    if !features.is_empty() {
        a.extend(["--features".to_owned(), features.join(",")]);
    }
    a
}

/// The `cargo build` arguments of one artifact: exactly one package, never `--workspace`, because Cargo unifies
/// features across the packages of one invocation (SEAM-01 §3.6, INV-WS-09).
pub fn build_args(spec: &BuildSpec) -> Vec<String> {
    // a cdylib is the package's own library under `cargo rustc`, the only cargo command that sets a crate type
    // without a `crate-type` in the manifest (so ordinary workspace builds stay rlib-only)
    let mut a: Vec<String> = [
        if spec.cdylib { "rustc" } else { "build" },
        "--locked",
        "--offline",
        "-p",
        &spec.package,
        "--target",
        &spec.target,
    ]
    .map(str::to_owned)
    .to_vec();
    if spec.profile == "release" {
        a.push("--release".to_owned());
    } else {
        a.extend(["--profile".to_owned(), "dev".to_owned()]);
    }
    if let Some(bin) = &spec.bin {
        a.extend(["--bin".to_owned(), bin.clone()]);
    }
    if let Some(ex) = &spec.example {
        a.extend(["--example".to_owned(), ex.clone()]);
    }
    if spec.cdylib {
        a.extend(["--lib", "--crate-type", "cdylib"].map(str::to_owned));
    }
    if let Some(j) = &spec.jobs {
        a.extend(["-j".to_owned(), j.clone()]);
    }
    if spec.no_default_features {
        a.push("--no-default-features".to_owned());
    }
    if !spec.features.is_empty() {
        a.extend(["--features".to_owned(), spec.features.join(",")]);
    }
    a
}

/// Builds one artifact into `out` (which the caller created empty): binary, `.build-id` debug file, SBOM,
/// unsafe/FFI inventory and, last, `build-record.v1.json`. `Ok(false)` means a gate or the compiler failed after
/// reporting; the caller removes `out`. Progress goes to stderr: a caller's stdout stays its own (`nv-stx-plugin`
/// prints one JSON summary there).
#[allow(clippy::print_stderr)] // progress report
pub fn build(spec: &BuildSpec, gates: &mut dyn Gates, out: &Path) -> Result<bool> {
    let root = spec.root.as_path();
    let artifact = spec.artifact.as_str();
    let mut checks = BTreeMap::new();
    let mut record_all = |results: Vec<Check>| {
        let mut all = true;
        for (name, ok) in results {
            checks.insert(name, if ok { "pass" } else { "fail" }.to_owned());
            all &= ok;
        }
        all
    };
    // 1. caller gates that need no graph
    let mut ok = record_all(gates.before_graph()?);
    // 2. resolved graph: feature audit and core-only closure
    // An example links the package's dev-dependencies too, so its graph is `normal,dev` (a superset of what the
    // example uses); a binary's graph stays `normal` (SEAM-01 0.6 §3.16).
    let edges = if spec.example.is_some() {
        "normal,dev"
    } else {
        "normal"
    };
    let mut tree = Command::new("cargo");
    tree.current_dir(root).args(tree_args(
        &spec.package,
        &spec.target,
        edges,
        spec.no_default_features,
        &spec.features,
    ));
    let nodes = parse_tree(&run_capture(&mut tree)?);
    ok &= record_all(gates.graph(&nodes)?);
    // CT-WS-14: the toolchain that builds is the pinned one, so the record's toolchain.rustc equals the pin of its
    // own revision (checked here at build time, never against a later pin)
    ok &= record_all(gates.toolchain_pin(&cmd_out_in(root, &["rustc", "-V"]))?);
    if !ok {
        return Ok(false);
    }
    let features = nodes
        .iter()
        .find(|n| n.name == spec.package)
        .map(|n| n.features.clone())
        .unwrap_or_default();
    // 3. fetch once, then build offline in a scrubbed environment
    if !Command::new("cargo")
        .current_dir(root)
        .args(["fetch", "--locked", "--target", &spec.target])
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
    let revision = match &spec.source_revision {
        Some(r) => r.clone(),
        None => cmd_out(&["git", "-C", &root.to_string_lossy(), "rev-parse", "HEAD"])
            .trim()
            .to_owned(),
    };
    if revision.is_empty() {
        bail!("no source revision: pass --source-revision when building from an archive");
    }
    let changed = tree_changes(root);
    let dirty = !changed.trim().is_empty();
    if dirty {
        // name what makes the tree dirty: a release record from a dirty tree is refused downstream, and the reason
        // must be visible in the build log, not guessed
        for l in changed.lines().take(20) {
            eprintln!("dist: dirty tree: {l}");
        }
    }
    let netns = netns_available();
    if !netns && spec.profile == "release" && !spec.allow_cargo_offline {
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
        .env("NV_STX_BUILD_PROFILE", &spec.profile)
        .env("NV_STX_LOCK_SHA256", &lock_sha)
        .env("NV_STX_TOOLCHAIN", &rustc_v);
    b.args(build_args(spec));
    if !b.status().context("running cargo build")?.success() {
        eprintln!("dist: cargo build failed");
        return Ok(false);
    }
    let built = if spec.cdylib {
        built_cdylib_path(root, &spec.target, &spec.profile, artifact)
    } else {
        built_path(
            root,
            &spec.target,
            &spec.profile,
            spec.example.is_some(),
            artifact,
        )
    };
    let raw = std::fs::read(&built).with_context(|| format!("reading {}", built.display()))?;
    // 4. ELF checks and the caller's linked-code check
    let facts = elf_facts(&raw)?;
    let elf_ok = gates.elf(elf_errors(&facts, &spec.target), &raw);
    if !record_all(vec![("elf".to_owned(), elf_ok)]) {
        return Ok(false);
    }
    // 5. debug split
    let build_id = facts.build_id.clone().unwrap_or_default();
    let objcopy = if spec.target.starts_with("aarch64") && !host.starts_with("aarch64") {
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
    let bin_out = if spec.cdylib {
        out.join(format!("lib{artifact}.so"))
    } else {
        out.join(artifact)
    };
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
    let sums = lock_checksums(&read(&root.join("Cargo.lock"))?)?;
    let closure_lines: Vec<String> = nodes
        .iter()
        .map(|n| format!("{} {} {}\n", n.name, n.version, gates.source_of(n)))
        .collect();
    let closure_sha = sha256_hex(closure_lines.concat().as_bytes());
    let components: Vec<Value> = nodes
        .iter()
        .map(|n| {
            let mut c = json!({"type": "library", "name": n.name, "version": n.version,
                               "purl": format!("pkg:cargo/{}@{}", n.name, n.version)});
            if let Some(s) = sums.get(&(n.name.clone(), n.version.clone())) {
                c["hashes"] = json!([{"alg": "SHA-256", "content": s}]);
            }
            gates.sbom_component(n, &mut c);
            c
        })
        .collect();
    let sbom = json!({"bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"component": {"type": "application", "name": artifact, "version": spec.version}},
        "components": components});
    let sbom_path = out.join("sbom.cdx.json");
    std::fs::write(&sbom_path, serde_json::to_vec_pretty(&sbom)?)?;
    let inventory = gates.inventory(&nodes)?;
    let inv_ok = inventory.is_some();
    if !record_all(vec![("unsafe-inventory".to_owned(), inv_ok)]) {
        return Ok(false);
    }
    let inv_path = out.join("unsafe-inventory.json");
    std::fs::write(
        &inv_path,
        serde_json::to_vec_pretty(&inventory.unwrap_or(Value::Null))?,
    )?;
    let cpu = cmd_out_in(root, &["rustc", "--print", "cfg", "--target", &spec.target])
        .lines()
        .filter_map(|l| {
            l.strip_prefix("target_feature=")
                .map(|x| x.trim_matches('"').to_owned())
        })
        .collect::<Vec<_>>()
        .join(",");
    let linker = if spec.target.starts_with("aarch64") {
        "aarch64-linux-gnu-gcc"
    } else {
        "cc"
    };
    // SEAM-01 INV-WS-56: the record lists exactly the gates the caller's policy declares
    checks_match_declared(&checks, &gates.declared())?;
    let record = BuildRecord {
        schema: BUILD_RECORD.into(),
        artifact: artifact.to_owned(),
        artifact_kind: record_kind(spec.example.is_some(), spec.cdylib),
        package: spec.package.clone(),
        version: spec.version.clone(),
        artifact_class: spec.artifact_class.clone(),
        // SEAM-01 INV-WS-55: (§3.22, D35 item 2) `generic-host` for a generic build, nothing for `bluefield` (absent
        // means `bluefield`, so those records keep their bytes). Both SEAM-19 step-4 verifiers still refuse the field
        // until the C1/C2/C9 change, so a generic artifact builds but cannot be packaged yet: that fails closed.
        deployment_profile: spec.deployment_profile.clone(),
        profile: spec.profile.clone(),
        target: spec.target.clone(),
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
            image: builder_image(&spec.builder_image),
            network: if netns { "offline" } else { "cargo-offline" }.into(),
            kind: spec.builder_kind.clone(),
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
    eprintln!("dist: wrote {}", out.join("build-record.v1.json").display());
    Ok(true)
}

/// What makes `root` dirty for `source.dirty` (SEAM-01 §3.16): `git status --porcelain` of a checkout, nothing for a
/// tree without `.git` (an archive, whose revision is passed in). Fail closed: a `.git` whose `git status` cannot run
/// says nothing about the tree, so it is reported as a change and the tree counts as dirty.
pub(crate) fn tree_changes(root: &Path) -> String {
    if !root.join(".git").exists() {
        return String::new();
    }
    run_capture(Command::new("git").arg("-C").arg(root).args([
        "status",
        "--porcelain",
        "--untracked-files=no",
    ]))
    .unwrap_or_else(|e| format!("?? `git status` failed, so the tree counts as dirty: {e}"))
}

#[cfg(test)]
mod tests {
    /// SEAM-01 §3.16 (#437 review N3): a `.git` that git cannot read makes the tree dirty, never clean. PRESERVE: a
    /// tree without `.git` (an archive) reports nothing.
    #[test]
    fn a_failing_git_status_counts_as_dirty() {
        let d = std::env::temp_dir().join(format!("nvstx-build-dirty-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        assert!(super::tree_changes(&d).is_empty(), "PRESERVE: no .git");
        std::fs::write(d.join(".git"), "gitdir: /nonexistent/nv-stx-dirty-probe\n").unwrap();
        let c = super::tree_changes(&d);
        let _ = std::fs::remove_dir_all(&d);
        assert!(c.contains("counts as dirty"), "{c}");
    }

    use super::*;

    fn checks(names: &[&str]) -> BTreeMap<String, String> {
        names
            .iter()
            .map(|n| ((*n).to_owned(), "pass".to_owned()))
            .collect()
    }
    fn declared(names: &[&str]) -> Vec<String> {
        names.iter().map(|n| (*n).to_owned()).collect()
    }

    /// CT-WS-53 (INV-WS-56): a record names exactly the declared gates.
    #[test]
    fn ct_ws_53_checks_name_exactly_the_declared_gates() {
        // PRESERVE: the declared set reported in any order
        assert!(
            checks_match_declared(&checks(&["elf", "a", "b"]), &declared(&["b", "a", "elf"]))
                .is_ok()
        );
        // DENY: a declared gate that never reported is never read as `pass`
        let e = checks_match_declared(&checks(&["a", "elf"]), &declared(&["a", "b", "elf"]))
            .unwrap_err();
        assert!(
            e.to_string().contains("`b` is declared but did not report"),
            "{e}"
        );
        // DENY: an undeclared gate cannot slip into a record
        let e = checks_match_declared(&checks(&["a", "x"]), &declared(&["a"])).unwrap_err();
        assert!(
            e.to_string().contains("`x` reported but is not declared"),
            "{e}"
        );
    }

    fn spec(features: &[&str], no_default: bool) -> BuildSpec {
        BuildSpec {
            package: "nv-stx-agent".into(),
            target: "aarch64-unknown-linux-gnu".into(),
            profile: "release".into(),
            bin: Some("nv-stx-helper".into()),
            jobs: Some("2".into()),
            features: declared(features),
            no_default_features: no_default,
            ..BuildSpec::default()
        }
    }

    /// The non-test part of a source file (everything before its `#[cfg(test)]` module).
    fn non_test(src: &str) -> &str {
        src.split("#[cfg(test)]\nmod tests").next().unwrap_or(src)
    }

    /// CT-WS-07 guard (SEAM-01 0.21, INV-WS-09): the per-package truth of the core-only check rests on dist building
    /// one package per Cargo invocation. The argument lists are compared with the literal pre-0.21 command lines (an
    /// independent oracle), each holds exactly one `-p`, followed by the package, and no `--workspace`, `--all` or
    /// `--exclude`; a source scan proves no other `-p` or `--workspace` literal exists outside the two helpers.
    #[test]
    fn ct_ws_07_dist_builds_one_package_per_invocation() {
        let s = spec(&["generic"], true);
        assert_eq!(
            build_args(&s),
            declared(&[
                "build",
                "--locked",
                "--offline",
                "-p",
                "nv-stx-agent",
                "--target",
                "aarch64-unknown-linux-gnu",
                "--release",
                "--bin",
                "nv-stx-helper",
                "-j",
                "2",
                "--no-default-features",
                "--features",
                "generic",
            ])
        );
        assert_eq!(
            tree_args(
                "nv-stx-agent",
                "x86_64-unknown-linux-gnu",
                "normal",
                false,
                &[]
            ),
            declared(&[
                "tree",
                "--locked",
                "-e",
                "normal",
                "--prefix",
                "none",
                "-f",
                "{p}|{f}",
                "-p",
                "nv-stx-agent",
                "--target",
                "x86_64-unknown-linux-gnu",
            ])
        );
        let t = tree_args("p", "t", "normal,dev", true, &declared(&["a", "b"]));
        assert_eq!(
            t[t.len() - 3..],
            declared(&["--no-default-features", "--features", "a,b"])
        );
        for args in [build_args(&s), build_args(&spec(&[], false)), t] {
            let ps: Vec<usize> = (0..args.len()).filter(|&i| args[i] == "-p").collect();
            assert_eq!(ps.len(), 1, "exactly one -p: {args:?}");
            assert!(
                !args[ps[0] + 1].starts_with('-'),
                "-p names a package: {args:?}"
            );
            for banned in ["--workspace", "--all", "--exclude"] {
                assert!(!args.iter().any(|a| a == banned), "{banned} in {args:?}");
            }
        }
        // the source scan: the two helpers hold the only `-p` literals, and nothing names `--workspace`
        let src = non_test(include_str!("pipeline.rs"));
        assert_eq!(
            src.matches("\"-p\"").count(),
            2,
            "a cargo invocation outside tree_args/build_args"
        );
        assert!(!src.contains("\"--workspace\""));
        let dist = non_test(include_str!("../../xtask/src/dist.rs"));
        assert!(!dist.contains("\"--workspace\"") && !dist.contains("\"-p\""));
        // PRESERVE (the scan can fire): the test half of dist.rs does hold `-p` literals
        assert!(include_str!("../../xtask/src/dist.rs").contains("\"-p\""));
    }

    #[test]
    fn built_path_and_record_kind() {
        let root = Path::new("/r");
        assert_eq!(
            built_path(root, "aarch64-unknown-linux-gnu", "release", false, "a"),
            Path::new("/r/target/aarch64-unknown-linux-gnu/release/a")
        );
        assert_eq!(
            built_path(root, "x86_64-unknown-linux-gnu", "dev", true, "e"),
            Path::new("/r/target/x86_64-unknown-linux-gnu/debug/examples/e")
        );
        assert_eq!(record_kind(true, false), Some(ArtifactKind::Example));
        assert_eq!(record_kind(false, false), None);
        assert_eq!(record_kind(false, true), Some(ArtifactKind::Cdylib));
        assert_eq!(
            built_cdylib_path(
                root,
                "aarch64-unknown-linux-gnu",
                "release",
                "nv_stx_cp_012_ec"
            ),
            Path::new("/r/target/aarch64-unknown-linux-gnu/release/libnv_stx_cp_012_ec.so")
        );
    }

    /// `dist --cdylib`: `cargo rustc` of the package's library as a cdylib, one package, the caller's features; a
    /// binary build keeps `cargo build` with no crate type.
    #[test]
    fn cdylib_build_args_use_cargo_rustc_lib_crate_type() {
        let spec = BuildSpec {
            package: "nv-stx-cp-012-ec".into(),
            artifact: "nv_stx_cp_012_ec".into(),
            cdylib: true,
            target: "x86_64-unknown-linux-gnu".into(),
            profile: "release".into(),
            features: vec!["cabi-export".into()],
            ..BuildSpec::default()
        };
        let a = build_args(&spec);
        assert_eq!(a[0], "rustc");
        let s = a.join(" ");
        assert!(s.contains("-p nv-stx-cp-012-ec"), "{s}");
        assert!(s.contains("--lib --crate-type cdylib"), "{s}");
        assert!(
            s.contains("--features cabi-export") && s.contains("--release"),
            "{s}"
        );
        assert!(
            !a.iter()
                .any(|x| x == "--bin" || x == "--no-default-features"),
            "{s}"
        );
        // PRESERVE: a binary build is unchanged
        let bin = BuildSpec {
            cdylib: false,
            bin: Some("nv-stx-agent".into()),
            ..spec
        };
        let b = build_args(&bin);
        assert_eq!(b[0], "build");
        assert!(
            !b.iter().any(|x| x == "--crate-type" || x == "--lib"),
            "{b:?}"
        );
    }

    /// CT-WS-57 (SEAM-01 0.36): the runner's tracked-file manifest in a `git archive` tree (no `.git`) leaves
    /// `source.tree_sha256` unchanged, and a tracked file still moves it.
    #[test]
    fn ct_ws_57_the_tracked_files_manifest_is_not_part_of_the_tree_digest() {
        let d = std::env::temp_dir().join(format!("nvstx-tree-manifest-{}", std::process::id()));
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::write(d.join("Cargo.toml"), "[workspace]\n").unwrap();
        std::fs::write(d.join("src/a.rs"), "fn a() {}\n").unwrap();
        let before = tree_digest(&d).unwrap();
        // PRESERVE: adding the manifest does not change the digest
        std::fs::write(
            d.join(TRACKED_FILES_MANIFEST),
            format!("{TRACKED_FILES_HEADER}\0Cargo.toml\0src/a.rs\0"),
        )
        .unwrap();
        let with_manifest = tree_digest(&d).unwrap();
        // DENY: the same name below the root is an ordinary file, and a tracked change moves the digest
        std::fs::write(d.join("src").join(TRACKED_FILES_MANIFEST), "x").unwrap();
        let nested = tree_digest(&d).unwrap();
        std::fs::remove_file(d.join("src").join(TRACKED_FILES_MANIFEST)).unwrap();
        std::fs::write(d.join("src/a.rs"), "fn b() {}\n").unwrap();
        let edited = tree_digest(&d).unwrap();
        std::fs::remove_dir_all(&d).ok();
        assert_eq!(before, with_manifest);
        assert_ne!(before, nested);
        assert_ne!(before, edited);
    }
}
