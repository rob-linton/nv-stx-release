//! `pack --dir <project> --target <triple> --build-only` (WP-D1-06 task 4 slice 2b): builds one plugin project
//! through the one build pipeline, `nv_stx_build::pipeline::build` (SEAM-01 0.15, INV-WS-56), with the plugin's own
//! [`Gates`], and writes the binary, the `.build-id` debug file, the SBOM, the unsafe/FFI inventory and a
//! `build-record.v1` into `<project>/target/dist/<target>/<name>/`. It writes no `.nvx` (the package is slice 3).
//!
//! Owner rulings applied (2 November 2026; WP-D1-06 task 4 scoping, #275): Q3 (SEAM-01/19) a project without a git
//! commit, or with uncommitted or untracked files, is refused (provenance is never invented); Q4 (SEAM-16)
//! `nv-stx-plugin.toml` is authoritative for name and version, and a different `Cargo.toml` is refused; Q6
//! (SEAM-01, D35) `--target` is required: `aarch64-unknown-linux-gnu` for either profile, and `x86_64-unknown-linux-gnu`
//! for `--deployment-profile generic-host` only (D35 item 2: both step-9 verifiers key the loader by triple, SEAM-19
//! 0.16 §3.28.2).
//!
//! The archive form (S4.23 T2 P4, the off-card runner's `offcard_build.py plugin-dist`): a project in a `git archive`
//! tree, which has no `.git`, takes its revision from `--source-revision <40 lowercase hex>`, exactly as
//! `cargo xtask dist --source-revision`, and the archive root's tracked-files manifest (`.nv-stx-tracked-files`,
//! SEAM-01 §3.21) stands in for `git ls-files` and `git status`. In a git work tree the flag is refused: HEAD stays
//! the one source of the revision, and Q3 is unchanged there.

use crate::failure::Failure;
use nv_stx_build::graph::{Node, forbidden_feature, rustc_matches_pin};
use nv_stx_build::pipeline::{
    BuildSpec, Check, Gates, TRACKED_FILES_HEADER, TRACKED_FILES_MANIFEST, build,
};
use nv_stx_errors::ErrorKind;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

/// The target every plugin profile accepts: a BlueField card, or an aarch64 generic host.
pub(crate) const PLUGIN_TARGET: &str = "aarch64-unknown-linux-gnu";

/// The generic-host-only target (D35 item 2): the build record's pairs admit it with `generic-host` alone, and a
/// BlueField card is never x86_64 (SEAM-19 0.16 §3.28.2).
pub(crate) const GENERIC_X86_TARGET: &str = "x86_64-unknown-linux-gnu";

/// The first-party crates a plugin's resolved graph may contain besides the project itself (SEAM-01 INV-WS-17,
/// SEAM-16 INV-EXT-58).
const SDK_CRATES: [&str; 3] = [
    "nv-stx-plugin-sdk",
    "nv-stx-plugin-sdk-rt",
    "nv-stx-plugin-sdk-macros",
];

/// The gates a plugin build runs, in the record's `checks` (SEAM-01 INV-WS-56: exactly these, never more or fewer).
/// `cargo-deny` is not among them: a plugin project carries no dependency policy yet (plan §6), so the record never
/// claims it.
const DECLARED: [&str; 6] = [
    "forbid-unsafe",
    "sdk-only",
    "release-feature-audit",
    "toolchain-pin",
    "elf",
    "unsafe-inventory",
];

/// Parsed `pack --dir … --build-only`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct BuildArgs {
    pub(crate) dir: PathBuf,
    pub(crate) target: String,
    pub(crate) builder_kind: String,
    pub(crate) builder_image: String,
    pub(crate) allow_cargo_offline: bool,
    pub(crate) jobs: Option<String>,
    /// `--deployment-profile`: the build record's `deployment_profile`, `None` for `bluefield` (the default and the
    /// absent value, so a BlueField record keeps its bytes) and `generic-host` for a generic host (SEAM-19 §3.28);
    /// the package's manifest takes the record's value (nv-stx-package `dev_package_from_dist`)
    pub(crate) deployment_profile: Option<String>,
    /// `--build-only`: stop after the build (slice 2b); without it `pack` goes on to the package (slice 3, pack.rs).
    pub(crate) build_only: bool,
    /// `--source-revision`: the archive form's revision (40 lowercase hex), admitted only for a project in no git
    /// work tree ([`provenance`]); `None` takes git HEAD (Q3).
    pub(crate) source_revision: Option<String>,
}

/// A full commit id as `cargo xtask dist --source-revision` and the build record carry it: 40 lowercase hex.
pub(crate) fn is_revision(s: &str) -> bool {
    s.len() == 40 && s.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parses the build half of the `pack --dir` form (pack.rs takes the package flags off first).
pub(crate) fn parse_build(args: &[String]) -> Result<BuildArgs, String> {
    let (mut dir, mut target, mut kind, mut image, mut jobs) = (None, None, None, None, None);
    let (mut profile, mut revision) = (None, None);
    let (mut build_only, mut offline) = (false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = |slot: &mut Option<String>| -> Result<(), String> {
            let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
            if slot.replace(v.clone()).is_some() {
                return Err(format!("{a} given twice"));
            }
            Ok(())
        };
        match a.as_str() {
            "--dir" => value(&mut dir)?,
            "--target" => value(&mut target)?,
            "--builder-kind" => value(&mut kind)?,
            "--builder-image" => value(&mut image)?,
            "-j" => value(&mut jobs)?,
            "--deployment-profile" => value(&mut profile)?,
            "--source-revision" => value(&mut revision)?,
            "--build-only" => build_only = true,
            "--allow-cargo-offline" => offline = true,
            other => return Err(format!("unknown pack --dir argument {other:?}")),
        }
    }
    // Q6 (SEAM-01, D35): no default target
    let target = target.ok_or("pack --dir needs --target (no default; SEAM-01 §3.22)")?;
    if let Some(r) = &revision {
        if !is_revision(r) {
            return Err(format!(
                "--source-revision must be a full commit id, 40 lowercase hex characters, not {r:?}"
            ));
        }
        if !build_only {
            return Err(
                "--source-revision belongs to the archive build, pack --dir … --build-only"
                    .to_owned(),
            );
        }
    }
    Ok(BuildArgs {
        build_only,
        source_revision: revision,
        dir: PathBuf::from(dir.ok_or("pack --dir needs a project directory")?),
        // one of the record's builder kinds (SEAM-01 §3.16): an aarch64 host builds aarch64 natively; an x86_64 host
        // builds x86_64 natively and cross-builds aarch64
        builder_kind: kind.unwrap_or_else(|| {
            if cfg!(target_arch = "aarch64") {
                "native-aarch64"
            } else if target == GENERIC_X86_TARGET {
                "x86_64-native"
            } else {
                "x86_64-cross"
            }
            .to_owned()
        }),
        target,
        builder_image: image.unwrap_or_else(|| "unknown".to_owned()),
        allow_cargo_offline: offline,
        jobs,
        deployment_profile: match profile.as_deref() {
            None | Some("bluefield") => None,
            Some("generic-host") => Some("generic-host".to_owned()),
            Some(other) => {
                return Err(format!(
                    "--deployment-profile must be bluefield or generic-host, not {other:?}"
                ));
            }
        },
    })
}

/// Q6: aarch64 for either profile; x86_64 for a generic host only (the build record's pairs, SEAM-19 §3.28.2).
pub(crate) fn check_target(target: &str, deployment_profile: Option<&str>) -> Result<(), Failure> {
    if target == PLUGIN_TARGET
        || (target == GENERIC_X86_TARGET && deployment_profile == Some("generic-host"))
    {
        return Ok(());
    }
    let why = if target == GENERIC_X86_TARGET {
        "an x86_64 plugin needs --deployment-profile generic-host (a BlueField card is aarch64)"
    } else {
        "a plugin builds for aarch64-unknown-linux-gnu, or x86_64-unknown-linux-gnu on a generic host"
    };
    Err(Failure::new(
        ErrorKind::UnsupportedFeature,
        format!("--target {target}: {why} (SEAM-19 §3.28.2)"),
    ))
}

fn git(dir: &Path, args: &[&str]) -> Option<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Q3 (SEAM-01/19): the 40-hex revision must describe the bytes that are built, so the project is a git repository
/// with a commit and nothing uncommitted or untracked (an untracked `src/x.rs` reached by a tracked `mod x;` would
/// be compiled without being described). Returns HEAD.
pub(crate) fn check_git(dir: &Path) -> Result<String, Failure> {
    let fix = "run `git init`, then `git add -A` and `git commit` in the project (nv-stx-plugin new does both)";
    if git(dir, &["rev-parse", "--is-inside-work-tree"]).is_none() {
        return Err(Failure::invalid(format!(
            "{} is not a git repository; {fix}",
            dir.display()
        )));
    }
    let head = git(dir, &["rev-parse", "--verify", "HEAD^{commit}"])
        .map(|s| s.trim().to_owned())
        .filter(|h| h.len() == 40 && h.bytes().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(|| Failure::invalid(format!("{} has no commit; {fix}", dir.display())))?;
    let status = git(dir, &["status", "--porcelain", "--untracked-files=normal"])
        .ok_or_else(|| Failure::internal("git status failed"))?;
    if let Some(first) = status.lines().next() {
        return Err(Failure::invalid(format!(
            "{} has uncommitted or untracked files (first: {first:?}); commit or stash them: the build \
             record's source revision must describe exactly the bytes built",
            dir.display()
        )));
    }
    Ok(head)
}

/// Where the build record's source revision comes from (Q3, SEAM-01 §3.16), and what describes the project's sources
/// for the post-build dep-info check.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Provenance {
    /// A git work tree: its clean HEAD ([`check_git`]); `git ls-files` lists the project's sources.
    Git(String),
    /// A `git archive` tree without `.git` (the off-card runner's form, as `cargo xtask dist --source-revision`):
    /// the revision `--source-revision` names, and the project's files the archive root's tracked-files manifest
    /// lists, relative to the project (the form `git ls-files` gives there).
    Archive {
        revision: String,
        tracked: BTreeSet<String>,
    },
}

impl Provenance {
    /// The build record's `source.revision`.
    pub(crate) fn revision(&self) -> &str {
        match self {
            Provenance::Git(head) => head,
            Provenance::Archive { revision, .. } => revision,
        }
    }

    /// The project's tracked files, relative to the project `root`.
    fn project_files(&self, root: &Path) -> Result<BTreeSet<String>, Failure> {
        match self {
            Provenance::Git(_) => Ok(git(root, &["ls-files", "-z"])
                .ok_or_else(|| Failure::internal("git ls-files failed"))?
                .split('\0')
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .collect()),
            Provenance::Archive { tracked, .. } => Ok(tracked.clone()),
        }
    }
}

/// Q3 with the archive form: decides the source revision of the project at `root` (canonical) that builds in the
/// cargo `workspace` (canonical; [`lock_root`]).
/// - In a git work tree: `--source-revision` is refused (HEAD is the one source); the workspace must be in the same
///   repository and the tree clean ([`check_git`]).
/// - In no git work tree, without the flag: today's refusal, unchanged (the member rule, then [`check_git`]).
/// - In no git work tree, with the flag: [`archive_provenance`].
pub(crate) fn provenance(
    root: &Path,
    workspace: &Path,
    source_revision: Option<&str>,
) -> Result<Provenance, Failure> {
    let in_work_tree =
        git(root, &["rev-parse", "--is-inside-work-tree"]).is_some_and(|s| s.trim() == "true");
    match source_revision {
        Some(_) if in_work_tree => Err(Failure::invalid(format!(
            "--source-revision is refused in a git work tree ({}): its clean HEAD is the build record's source \
             revision (Q3, SEAM-01 §3.16); the flag describes a `git archive` tree without .git only",
            root.display()
        ))),
        Some(revision) => archive_provenance(root, workspace, revision),
        None => {
            // Q3 for a member: the workspace's manifest, lock and pin shape the build, so they must be in the git
            // repository whose HEAD the record names and whose `git status` check_git reads (a member that is a
            // repository of its own would leave them undescribed)
            if workspace != root {
                let top = git(root, &["rev-parse", "--show-toplevel"])
                    .and_then(|s| std::fs::canonicalize(s.trim()).ok());
                if !top.as_ref().is_some_and(|t| workspace.starts_with(t)) {
                    return Err(Failure::invalid(format!(
                        "{} builds in the workspace at {}, which is outside its git repository; the build record's \
                         source revision must describe the workspace's Cargo.toml, Cargo.lock and \
                         rust-toolchain.toml too: commit the workspace and the member in one repository",
                        root.display(),
                        workspace.display()
                    )));
                }
            }
            check_git(root).map(Provenance::Git)
        }
    }
}

/// The archive form of Q3: the nearest directory at or above `root` holding the runner's tracked-files manifest is
/// the archive root, and the manifest (the revision's `git ls-tree`) stands in for git:
/// - the member rule: the workspace is inside the archive, and its `Cargo.toml`, `Cargo.lock` and
///   `rust-toolchain.toml` and the project's `Cargo.toml` and `nv-stx-plugin.toml` are listed;
/// - the untracked-file rule of `git status`: every file of the project and the workspace outside `target/` is
///   listed (an added `src/x.rs` reached by a tracked `mod x;` would be built without being described).
///
/// What the archive's listed files hold is the runner's to guarantee (it extracts `git archive <revision>`), exactly
/// as for `cargo xtask dist --source-revision`.
fn archive_provenance(
    root: &Path,
    workspace: &Path,
    revision: &str,
) -> Result<Provenance, Failure> {
    if !is_revision(revision) {
        return Err(Failure::invalid(format!(
            "--source-revision must be 40 lowercase hex characters, not {revision:?}"
        )));
    }
    let Some(archive) = root
        .ancestors()
        .find(|d| d.join(TRACKED_FILES_MANIFEST).is_file())
    else {
        return Err(Failure::invalid(format!(
            "{} is in no git work tree and in no `git archive` tree (no {TRACKED_FILES_MANIFEST} at or above it); \
             --source-revision describes the off-card runner's archive only (SEAM-01 §3.21)",
            root.display()
        )));
    };
    let path = archive.join(TRACKED_FILES_MANIFEST);
    let bytes = std::fs::read(&path).map_err(|e| Failure::io(&path, &e))?;
    let body = bytes
        .strip_prefix(TRACKED_FILES_HEADER.as_bytes())
        .and_then(|b| b.strip_prefix(b"\0"))
        .and_then(|b| std::str::from_utf8(b).ok())
        .ok_or_else(|| {
            Failure::invalid(format!(
                "{}: not a {TRACKED_FILES_HEADER} listing",
                path.display()
            ))
        })?;
    let listed: BTreeSet<&str> = body.split('\0').filter(|p| !p.is_empty()).collect();
    if !workspace.starts_with(archive) {
        return Err(Failure::invalid(format!(
            "{} builds in the workspace at {}, which is outside its archive {}; the build record's source revision \
             must describe the workspace's Cargo.toml, Cargo.lock and rust-toolchain.toml too",
            root.display(),
            workspace.display(),
            archive.display()
        )));
    }
    let rel = |p: &Path| -> String {
        p.strip_prefix(archive)
            .map(|r| r.to_string_lossy().into_owned())
            .unwrap_or_default()
    };
    let join = |dir: &Path, f: &str| -> String {
        let d = rel(dir);
        if d.is_empty() {
            f.to_owned()
        } else {
            format!("{d}/{f}")
        }
    };
    let required = ["Cargo.toml", "Cargo.lock", "rust-toolchain.toml"]
        .map(|f| join(workspace, f))
        .into_iter()
        .chain(["Cargo.toml", "nv-stx-plugin.toml"].map(|f| join(root, f)));
    for f in required {
        if !listed.contains(f.as_str()) {
            return Err(Failure::invalid(format!(
                "{f} is not in the archive's {TRACKED_FILES_MANIFEST}: the build record's source revision {revision} \
                 does not describe it"
            )));
        }
    }
    let mut files = Vec::new();
    walk_untargeted(workspace, &mut files);
    if !root.starts_with(workspace) {
        walk_untargeted(root, &mut files);
    }
    // the manifest itself is the runner's listing, never a tracked file (SEAM-01 INV-WS-58)
    if let Some(first) = files
        .iter()
        .map(|p| rel(p))
        .find(|r| r != TRACKED_FILES_MANIFEST && !listed.contains(r.as_str()))
    {
        return Err(Failure::invalid(format!(
            "{first} is in the archive but not in its {TRACKED_FILES_MANIFEST}: the build record's source revision \
             {revision} must describe exactly the bytes built"
        )));
    }
    let prefix = rel(root);
    let tracked = listed
        .iter()
        .filter_map(|p| {
            if prefix.is_empty() {
                Some(*p)
            } else {
                p.strip_prefix(prefix.as_str())?.strip_prefix('/')
            }
        })
        .map(str::to_owned)
        .collect();
    Ok(Provenance::Archive {
        revision: revision.to_owned(),
        tracked,
    })
}

/// Every file (a symlink counts as one, never followed) under `dir`, outside any `target/` directory (the build
/// output, which `.gitignore`'s `target/` keeps out of a checkout's `git status` too).
fn walk_untargeted(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for e in entries.flatten() {
        let p = e.path();
        match e.file_type() {
            Ok(t) if t.is_dir() => {
                if e.file_name() != "target" {
                    walk_untargeted(&p, out);
                }
            }
            Ok(_) => out.push(p),
            Err(_) => {}
        }
    }
}

/// The pipeline's request for the plugin `name` `version` built in `workspace` at `revision`.
fn build_spec(
    a: &BuildArgs,
    name: &str,
    version: String,
    workspace: &Path,
    revision: &str,
) -> BuildSpec {
    BuildSpec {
        root: workspace.to_path_buf(),
        package: name.to_owned(),
        version,
        artifact: name.to_owned(),
        bin: None,
        example: None,
        cdylib: false,
        target: a.target.clone(),
        profile: "release".to_owned(),
        features: vec![],
        no_default_features: false,
        jobs: a.jobs.clone(),
        source_revision: Some(revision.to_owned()),
        builder_kind: a.builder_kind.clone(),
        builder_image: a.builder_image.clone(),
        allow_cargo_offline: a.allow_cargo_offline,
        // Q2 (SEAM-01): a plugin runs on the node, so its record is `card`; `bluefield` is the absent profile
        artifact_class: "card".to_owned(),
        deployment_profile: a.deployment_profile.clone(),
    }
}

fn read_toml(path: &Path) -> Result<toml::Value, Failure> {
    let text = std::fs::read_to_string(path).map_err(|e| Failure::io(path, &e))?;
    toml::from_str(&text).map_err(|e| Failure::invalid(format!("{}: {e}", path.display())))
}

fn package_str(v: &toml::Value, key: &str, path: &Path) -> Result<String, Failure> {
    v.get("package")
        .and_then(|p| p.get(key))
        .and_then(|x| x.as_str())
        .map(str::to_owned)
        .ok_or_else(|| Failure::invalid(format!("{}: no [package] {key}", path.display())))
}

/// The directory that holds the project's `Cargo.lock` and `rust-toolchain.toml` (WP-D2-01 slice 2). It is the project
/// itself, or, for a member of a nested workspace with no lock of its own (nv-stx's `plugins/`, OD-WS-05 (a)), the
/// workspace root cargo itself resolves the member against (`cargo locate-project --workspace`, so `members`, `exclude`
/// and `package.workspace` count as cargo counts them). Where cargo names no other root, the project itself.
///
/// `pack --check` reaches this on a tree that is not trusted yet (a marketplace submission), so cargo never runs under
/// the tree's own settings: it starts in `/` with the manifest named by its absolute path, so neither cargo's
/// `.cargo/config.toml` lookup nor rustup's `rust-toolchain.toml` lookup (both walk up from the working directory)
/// reaches the tree, and `RUSTUP_TOOLCHAIN` is the PDK's own pin, with rustup's auto-install and the network off. A
/// hostile toolchain `path` or `rustc-wrapper` in the tree is therefore never executed (XO ruling, 11 November 2026).
pub(crate) fn lock_root(dir: &Path) -> PathBuf {
    let dir = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    if dir.join("Cargo.lock").is_file() {
        return dir;
    }
    // no pin, no cargo: the project itself (a missing lockfile is then reported where the author expects it)
    let Some(pin) = channel(&String::from_utf8_lossy(crate::scaffold::TOOLCHAIN)) else {
        return dir;
    };
    locate_project(&dir, &pin)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .and_then(|o| {
            let manifest = PathBuf::from(String::from_utf8_lossy(&o.stdout).trim());
            manifest.parent().map(Path::to_path_buf)
        })
        .and_then(|r| std::fs::canonicalize(r).ok())
        .unwrap_or(dir)
}

/// The `cargo locate-project` [`lock_root`] runs for the project at `dir` (absolute), outside the tree, under the PDK
/// toolchain `pin`.
fn locate_project(dir: &Path, pin: &str) -> Command {
    let mut c = Command::new("cargo");
    c.args([
        "locate-project",
        "--workspace",
        "--message-format",
        "plain",
        "--offline",
        "--manifest-path",
    ])
    .arg(dir.join("Cargo.toml"))
    .current_dir("/")
    .env("RUSTUP_TOOLCHAIN", pin)
    .env("RUSTUP_AUTO_INSTALL", "0")
    .env("CARGO_NET_OFFLINE", "true");
    c
}

/// The C/C++ source and header extensions a foreign-language worker package carries (CT-WS-26's list).
const C_CPP_EXTENSIONS: [&str; 8] = ["c", "cc", "cpp", "cxx", "h", "hh", "hpp", "hxx"];

/// The C/C++ sources directly in `dir` and in `dir/src`, as paths relative to `dir`, sorted.
fn c_cpp_sources(dir: &Path) -> Vec<String> {
    let mut out = Vec::new();
    for sub in ["", "src"] {
        let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
            continue;
        };
        for e in entries.flatten() {
            let p = e.path();
            if p.is_file()
                && p.extension()
                    .is_some_and(|x| C_CPP_EXTENSIONS.contains(&x.to_string_lossy().as_ref()))
            {
                out.push(Path::new(sub).join(e.file_name()).display().to_string());
            }
        }
    }
    out.sort();
    out
}

/// Q4 (SEAM-16): name and version come from `nv-stx-plugin.toml`; `Cargo.toml` must agree.
pub(crate) fn identity(dir: &Path) -> Result<(String, String), Failure> {
    let (plugin_path, cargo_path) = (dir.join("nv-stx-plugin.toml"), dir.join("Cargo.toml"));
    // SEAM-16 INV-EXT-10: a plugin worker is a Rust crate built with the public SDK; a C/C++ worker package is refused
    // by name, before any other input is read (also SEAM-10 INV-FFI-30, CT-FFI-24)
    if !cargo_path.is_file() {
        let foreign = c_cpp_sources(dir);
        if !foreign.is_empty() {
            return Err(Failure::invalid(format!(
                "foreign_language_worker: {} is not a Rust crate (no Cargo.toml) and holds C/C++ sources ({}); a \
                 plugin worker is a Rust crate built with the public SDK, and a C/C++ worker package is refused \
                 (SEAM-16 INV-EXT-10, SEAM-10 INV-FFI-30)",
                dir.display(),
                foreign.join(", ")
            )));
        }
    }
    let (plugin, cargo) = (read_toml(&plugin_path)?, read_toml(&cargo_path)?);
    let name = package_str(&plugin, "name", &plugin_path)?;
    let version = package_str(&plugin, "version", &plugin_path)?;
    let (cname, cversion) = (
        package_str(&cargo, "name", &cargo_path)?,
        package_str(&cargo, "version", &cargo_path)?,
    );
    if (cname.as_str(), cversion.as_str()) != (name.as_str(), version.as_str()) {
        return Err(Failure::invalid(format!(
            "nv-stx-plugin.toml says {name} {version} but Cargo.toml says {cname} {cversion}; \
             nv-stx-plugin.toml is authoritative (SEAM-16 §3.4.1), so change Cargo.toml"
        )));
    }
    let root = lock_root(dir);
    for f in ["Cargo.lock", "rust-toolchain.toml"] {
        let p = root.join(f);
        if !p.is_file() {
            return Err(Failure::new(
                ErrorKind::NotFound,
                format!("{}: missing", p.display()),
            ));
        }
    }
    Ok((name, version))
}

/// The `channel` of a `rust-toolchain.toml`.
pub(crate) fn channel(text: &str) -> Option<String> {
    let v: toml::Value = toml::from_str(text).ok()?;
    v.get("toolchain")?
        .get("channel")?
        .as_str()
        .map(str::to_owned)
}

/// SEAM-01 INV-WS-03: the crate forbids `unsafe` through `[lints.rust]` or its bin root.
pub(crate) fn forbids_unsafe(cargo_toml: &str, main_rs: &str) -> bool {
    lint_forbids_unsafe(cargo_toml) || root_attribute_forbids_unsafe(main_rs)
}

/// `[lints.rust] unsafe_code = "forbid"`, or its table form `unsafe_code = { level = "forbid", priority = … }`.
pub(crate) fn lint_forbids_unsafe(cargo_toml: &str) -> bool {
    toml::from_str::<toml::Value>(cargo_toml)
        .ok()
        .and_then(|v| {
            let l = v.get("lints")?.get("rust")?.get("unsafe_code")?;
            l.as_str()
                .or_else(|| l.get("level").and_then(toml::Value::as_str))
                .map(str::to_owned)
        })
        .is_some_and(|l| l == "forbid")
}

/// Rust source without comments and string literals (`//`, nested `/* */`, `"…"` with escapes, `r#"…"#`), so a
/// commented-out or quoted attribute does not count (#294 review R2).
fn strip_noncode(src: &str) -> String {
    let b = src.as_bytes();
    let (mut out, mut i) = (String::with_capacity(src.len()), 0);
    while i < b.len() {
        match (b[i], b.get(i + 1).copied()) {
            (b'/', Some(b'/')) => {
                while i < b.len() && b[i] != b'\n' {
                    i += 1;
                }
            }
            (b'/', Some(b'*')) => {
                let mut depth = 0usize;
                while i < b.len() {
                    if b[i] == b'/' && b.get(i + 1) == Some(&b'*') {
                        depth += 1;
                        i += 2;
                    } else if b[i] == b'*' && b.get(i + 1) == Some(&b'/') {
                        depth -= 1;
                        i += 2;
                        if depth == 0 {
                            break;
                        }
                    } else {
                        i += 1;
                    }
                }
            }
            (b'r', Some(b'"' | b'#')) if i == 0 || !b[i - 1].is_ascii_alphanumeric() => {
                let mut j = i + 1;
                while b.get(j) == Some(&b'#') {
                    j += 1;
                }
                if b.get(j) != Some(&b'"') {
                    out.push('r');
                    i += 1;
                    continue;
                }
                let close: Vec<u8> = std::iter::once(b'"')
                    .chain(std::iter::repeat_n(b'#', j - i - 1))
                    .collect();
                i = j + 1;
                while i < b.len() && !b[i..].starts_with(&close) {
                    i += 1;
                }
                i += close.len();
            }
            (b'"', _) => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
            }
            (c, _) => {
                out.push(c as char);
                i += 1;
            }
        }
    }
    out
}

/// SEAM-01 INV-WS-03: an inner `#![forbid(…)]` attribute of the crate root that lists `unsafe_code`, in code (not a
/// comment or string).
pub(crate) fn root_attribute_forbids_unsafe(main_rs: &str) -> bool {
    let code: String = strip_noncode(main_rs)
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();
    // #294 review R3: only the leading run of inner attributes is crate-level; `mod m { #![forbid(unsafe_code)] }`
    // forbids unsafe in `m` only. Walk `#![…]` attributes from the start (brackets matched) and stop at the first
    // item.
    let mut rest = code.as_str();
    while let Some(after) = rest.strip_prefix("#![") {
        let mut depth = 1usize;
        let Some(end) = after.char_indices().find_map(|(i, c)| {
            match c {
                '[' => depth += 1,
                ']' => depth -= 1,
                _ => {}
            }
            (depth == 0).then_some(i)
        }) else {
            return false;
        };
        let attr = &after[..end];
        if let Some(list) = attr
            .strip_prefix("forbid(")
            .and_then(|l| l.strip_suffix(')'))
            && list.split(',').any(|lint| lint == "unsafe_code")
        {
            return true;
        }
        rest = &after[end + 1..];
    }
    false
}

/// #294 review R1 and R4: classifies every source a build read (cargo's dep-info for the binary) and returns the ones
/// nothing describes. An input is accepted when it is
/// - inside the project and tracked by git (a gitignored `src/gen.rs` reached by `mod gen;` passes `git status` but
///   is compiled, and the record's revision and `tree_digest` would not describe it), or the project's own `target/`
///   output (build-script `OUT_DIR` files, generated from tracked sources);
/// - or under one of `allowed`: CARGO_HOME's `registry/` and `git/` (pinned by `Cargo.lock`), the SDK path
///   dependencies' directories, and the toolchain sysroot.
///
/// Anything else is refused: an absolute `#[path]` or `include!` from outside, and any relative path (a project
/// `.cargo/config.toml` `build.dep-info-basedir` makes them relative, and a relative path cannot be classified).
pub(crate) fn untracked_inputs(
    root: &Path,
    dep_info: &str,
    tracked: &std::collections::BTreeSet<String>,
    allowed: &[PathBuf],
) -> Vec<String> {
    let mut out = Vec::new();
    for line in dep_info.lines() {
        let Some((_, deps)) = line.split_once(": ") else {
            continue;
        };
        // paths are separated by unescaped spaces; `\ ` is a space inside a path
        let mut cur = String::new();
        let mut paths = Vec::new();
        let mut chars = deps.chars().peekable();
        while let Some(c) = chars.next() {
            match c {
                '\\' if chars.peek() == Some(&' ') => {
                    cur.push(' ');
                    chars.next();
                }
                ' ' => paths.push(std::mem::take(&mut cur)),
                c => cur.push(c),
            }
        }
        paths.push(cur);
        for p in paths.into_iter().filter(|p| !p.is_empty()) {
            let path = Path::new(&p);
            let finding = if !path.is_absolute() {
                Some(format!(
                    "{p} (a relative dep-info path cannot be classified)"
                ))
            } else if let Ok(rel) = path.strip_prefix(root) {
                let rel = rel.to_string_lossy().into_owned();
                (!rel.starts_with("target/") && !tracked.contains(&rel)).then_some(rel)
            } else if allowed.iter().any(|a| path.starts_with(a)) {
                None
            } else {
                Some(format!(
                    "{p} (outside the project, CARGO_HOME's registry and git, the SDK and the sysroot)"
                ))
            };
            if let Some(f) = finding.filter(|f| !out.contains(f)) {
                out.push(f);
            }
        }
    }
    out
}

/// R4's allowed input directories, each in its given and its canonical form: CARGO_HOME's `registry/` and `git/`
/// (as the pipeline passes CARGO_HOME to the build), the SDK path dependencies, and `rustc --print sysroot` run in
/// the project (the pinned toolchain).
fn allowed_input_dirs(root: &Path, gates: &PluginGates) -> Vec<PathBuf> {
    let home = std::env::var("HOME").unwrap_or_default();
    let cargo_home =
        PathBuf::from(std::env::var("CARGO_HOME").unwrap_or_else(|_| format!("{home}/.cargo")));
    let mut dirs = vec![cargo_home.join("registry"), cargo_home.join("git")];
    dirs.extend(gates.sdk_dirs.iter().cloned());
    if let Ok(o) = Command::new("rustc")
        .current_dir(root)
        .args(["--print", "sysroot"])
        .output()
        && o.status.success()
    {
        dirs.push(PathBuf::from(String::from_utf8_lossy(&o.stdout).trim()));
    }
    let canonical: Vec<PathBuf> = dirs
        .iter()
        .filter_map(|d| std::fs::canonicalize(d).ok())
        .collect();
    dirs.extend(canonical);
    dirs.retain(|d| d.is_absolute() && d.components().count() > 1); // never `/` itself
    dirs
}

/// SEAM-01 INV-WS-17, SEAM-16 INV-EXT-58: the first-party crates of the graph other than the SDK and the project.
pub(crate) fn non_sdk_first_party(project: &str, nodes: &[Node]) -> Vec<String> {
    nodes
        .iter()
        .filter(|n| n.name != project && n.name.starts_with("nv-stx-"))
        .filter(|n| !SDK_CRATES.contains(&n.name.as_str()))
        .map(|n| n.name.clone())
        .collect()
}

#[allow(clippy::print_stderr)] // the CLI's per-gate report, on stderr so stdout stays the JSON summary
fn report(gate: &str, errors: &[String]) -> bool {
    for e in errors {
        eprintln!("  error: {e}");
    }
    eprintln!(
        "pack: {gate}: {} ({} errors)",
        if errors.is_empty() { "pass" } else { "FAIL" },
        errors.len()
    );
    errors.is_empty()
}

/// The plugin policy for the one pipeline (SEAM-01 INV-WS-56).
struct PluginGates {
    root: PathBuf,
    package: String,
    /// `cargo metadata` packages, loaded with the graph: `(name, version) -> (path source?, links)`.
    meta: Vec<(String, String, bool, Option<String>)>,
    /// The forbid-unsafe gate's finding, for the inventory.
    forbid_unsafe: bool,
    /// The directories of the SDK path dependencies (`cargo metadata`), for the dep-info classification.
    sdk_dirs: Vec<PathBuf>,
}

impl PluginGates {
    fn load_meta(&mut self) -> anyhow::Result<()> {
        let out = Command::new("cargo")
            .current_dir(&self.root)
            .args(["metadata", "--locked", "--format-version", "1"])
            .output()?;
        if !out.status.success() {
            anyhow::bail!(
                "cargo metadata failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
        }
        let v: Value = serde_json::from_slice(&out.stdout)?;
        // #294 review R4: the SDK path dependencies' directories, whose sources a build may read
        self.sdk_dirs = v["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|p| p.get("source").is_none_or(Value::is_null))
            .filter(|p| {
                p.get("name")
                    .and_then(Value::as_str)
                    .is_some_and(|n| SDK_CRATES.contains(&n))
            })
            .filter_map(|p| p.get("manifest_path").and_then(Value::as_str))
            .filter_map(|m| Path::new(m).parent().map(Path::to_path_buf))
            .collect();
        self.meta = v["packages"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|p| {
                let s = |k: &str| p.get(k).and_then(Value::as_str).map(str::to_owned);
                (
                    s("name").unwrap_or_default(),
                    s("version").unwrap_or_default(),
                    p.get("source").is_none_or(Value::is_null),
                    s("links"),
                )
            })
            .collect();
        Ok(())
    }

    fn meta_of(&self, n: &Node) -> Option<&(String, String, bool, Option<String>)> {
        self.meta
            .iter()
            .find(|(name, version, _, _)| *name == n.name && *version == n.version)
    }
}

impl Gates for PluginGates {
    fn before_graph(&mut self) -> anyhow::Result<Vec<Check>> {
        let cargo = std::fs::read_to_string(self.root.join("Cargo.toml"))?;
        let main = std::fs::read_to_string(self.root.join("src/main.rs")).unwrap_or_default();
        let ok = forbids_unsafe(&cargo, &main);
        self.forbid_unsafe = ok;
        let errors = if ok {
            vec![]
        } else {
            vec!["INV-WS-03: the plugin crate does not forbid unsafe code ([lints.rust] unsafe_code = \"forbid\" \
                  or #![forbid(unsafe_code)])"
                .to_owned()]
        };
        Ok(vec![(
            "forbid-unsafe".to_owned(),
            report("forbid-unsafe", &errors),
        )])
    }

    fn graph(&mut self, nodes: &[Node]) -> anyhow::Result<Vec<Check>> {
        self.load_meta()?;
        let sdk: Vec<String> = non_sdk_first_party(&self.package, nodes)
            .into_iter()
            .map(|c| format!("INV-WS-17: the plugin graph contains first-party crate {c}; a plugin depends only on the public SDK"))
            .collect();
        let features: Vec<String> = nodes
            .iter()
            .flat_map(|n| {
                n.features
                    .iter()
                    .filter(|f| forbidden_feature(f))
                    .map(move |f| {
                        format!(
                            "INV-WS-15: {}/{f} is resolved in the artifact graph",
                            n.name
                        )
                    })
            })
            .collect();
        Ok(vec![
            ("sdk-only".to_owned(), report("sdk-only", &sdk)),
            (
                "release-feature-audit".to_owned(),
                report("release-feature-audit", &features),
            ),
        ])
    }

    fn toolchain_pin(&mut self, rustc_v: &str) -> anyhow::Result<Vec<Check>> {
        // CT-WS-14 parity: the project's pin is the PDK's template pin, and the toolchain that builds is that pin
        let mut errors = Vec::new();
        let project = std::fs::read_to_string(lock_root(&self.root).join("rust-toolchain.toml"))?;
        let pdk = channel(&String::from_utf8_lossy(crate::scaffold::TOOLCHAIN));
        match (channel(&project), pdk) {
            (Some(p), Some(want)) if p == want => {
                if !rustc_matches_pin(rustc_v, &p) {
                    errors.push(format!(
                        "INV-WS-12: `rustc -V` is not the pinned {p} (CT-WS-14)"
                    ));
                }
            }
            (p, want) => errors.push(format!(
                "INV-WS-12: the project pins {p:?}, the PDK pins {want:?} (CT-WS-14)"
            )),
        }
        Ok(vec![(
            "toolchain-pin".to_owned(),
            report("toolchain-pin", &errors),
        )])
    }

    fn elf(&mut self, elf_errors: Vec<String>, _raw: &[u8]) -> bool {
        report("ELF checks", &elf_errors)
    }

    fn source_of(&self, n: &Node) -> &'static str {
        match self.meta_of(n) {
            Some((_, _, true, _)) => "path",
            _ => "crates.io",
        }
    }

    fn sbom_component(&self, _n: &Node, _c: &mut Value) {}

    fn inventory(&mut self, nodes: &[Node]) -> anyhow::Result<Option<Value>> {
        // SEAM-16 INV-EXT-10: a plugin carries no native dependency until one is declared and system-qualified
        let native: Vec<String> = nodes
            .iter()
            .filter_map(|n| {
                self.meta_of(n)
                    .and_then(|m| m.3.clone())
                    .map(|l| format!("{} (links {l})", n.name))
            })
            .collect();
        let errors: Vec<String> = native
            .iter()
            .map(|c| {
                format!(
                    "INV-EXT-10: {c} links native code, which a plugin may not carry undeclared"
                )
            })
            .collect();
        // the plugin crate is the one first-party crate with code of its own here (the SDK is checked as itself);
        // the forbid-unsafe gate stops a build that allows unsafe, so this lists it only if that ever changes
        let first_party_unsafe = if self.forbid_unsafe {
            json!([])
        } else {
            json!([{"crate": self.package, "policy": "unsafe-allowed"}])
        };
        let inventory = json!({"artifact": self.package, "first_party_unsafe": first_party_unsafe,
                               "third_party_native": [], "third_party_vendored": []});
        Ok(report("unsafe/FFI inventory", &errors).then_some(inventory))
    }

    fn declared(&self) -> Vec<String> {
        DECLARED.map(str::to_owned).to_vec()
    }
}

/// Runs `pack --dir … --build-only`; returns the summary JSON.
pub(crate) fn run_build(a: &BuildArgs) -> Result<Value, Failure> {
    check_target(&a.target, a.deployment_profile.as_deref())?;
    let root = std::fs::canonicalize(&a.dir).map_err(|e| Failure::io(&a.dir, &e))?;
    let (name, version) = identity(&root)?;
    // WP-D2-01 slice 3: the pipeline builds in the cargo workspace (its lock, pin and `target/`), which is the project
    // itself or, for a nested workspace's member, the workspace root; the plugin's own gates stay on the project
    let workspace = lock_root(&root);
    // Q3: git HEAD of a clean work tree, or the archive form's --source-revision (provenance)
    let source = provenance(&root, &workspace, a.source_revision.as_deref())?;
    let spec = build_spec(a, &name, version, &workspace, source.revision());
    let out = root.join("target/dist").join(&a.target).join(&name);
    if out.exists() {
        std::fs::remove_dir_all(&out).map_err(|e| Failure::io(&out, &e))?;
    }
    std::fs::create_dir_all(&out).map_err(|e| Failure::io(&out, &e))?;
    let mut gates = PluginGates {
        root: root.clone(),
        package: name.clone(),
        meta: vec![],
        forbid_unsafe: false,
        sdk_dirs: vec![],
    };
    let built = build(&spec, &mut gates, &out);
    match built {
        // #294 review R1: every project source the build read is tracked by git (an ignored file passes `git status`),
        // or, in the archive form, listed in the archive's tracked-files manifest
        Ok(true) => {
            let dep_info = workspace
                .join("target")
                .join(&a.target)
                .join("release")
                .join(format!("{name}.d"));
            let text = std::fs::read_to_string(&dep_info).map_err(|e| {
                std::fs::remove_dir_all(&out).ok();
                Failure::internal(format!(
                    "{}: {e}; cannot prove which sources were built",
                    dep_info.display()
                ))
            })?;
            let tracked = source.project_files(&root).inspect_err(|_| {
                std::fs::remove_dir_all(&out).ok();
            })?;
            let untracked =
                untracked_inputs(&root, &text, &tracked, &allowed_input_dirs(&root, &gates));
            if let Some(first) = untracked.first() {
                std::fs::remove_dir_all(&out).ok();
                return Err(Failure::invalid(format!(
                    "{first} (and {} more) was compiled but nothing describes it: a project source must be tracked \
                     by git, and every other input must come from CARGO_HOME's registry or git checkouts, the SDK \
                     or the toolchain sysroot; the build record's source revision must describe every source built",
                    untracked.len() - 1
                )));
            }
        }
        Ok(false) => {
            std::fs::remove_dir_all(&out).ok();
            return Err(Failure::invalid(
                "the plugin build failed a gate or did not compile; partial outputs removed",
            ));
        }
        Err(e) => {
            std::fs::remove_dir_all(&out).ok();
            return Err(Failure::internal(format!("plugin build: {e:#}")));
        }
    }
    let record_path = out.join("build-record.v1.json");
    let record: Value = std::fs::read(&record_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .ok_or_else(|| Failure::internal("the build record could not be read back"))?;
    Ok(json!({
        "dist": out,
        "record": record_path,
        "binary_sha256": record["binary"]["sha256"],
        "build_id": record["binary"]["build_id"],
        "checks": record["checks"],
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }
    fn n(name: &str, feats: &[&str]) -> Node {
        Node {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            features: feats.iter().map(|f| (*f).to_owned()).collect(),
        }
    }
    fn sh(dir: &Path, args: &[&str]) {
        let ok = Command::new("git")
            .arg("-C")
            .arg(dir)
            .args(["-c", "user.name=t", "-c", "user.email=t@t"])
            .args(args)
            .status()
            .is_ok_and(|s| s.success());
        assert!(ok, "harness: git {args:?}");
    }
    fn tmp(tag: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("nvstx-plugin-build-{tag}-{}", std::process::id()));
        std::fs::remove_dir_all(&d).ok();
        std::fs::create_dir_all(&d).expect("harness: temp dir");
        d
    }

    #[test]
    fn q6_target_is_required_and_x86_64_only_for_a_generic_host() {
        let base = ["--dir", "/p", "--build-only"];
        assert!(parse_build(&v(&base)).unwrap_err().contains("--target"));
        let a = parse_build(&v(&[&base[..], &["--target", PLUGIN_TARGET]].concat())).unwrap();
        check_target(&a.target, None).unwrap();
        check_target(PLUGIN_TARGET, Some("generic-host")).unwrap();
        // ALLOW: x86_64 for a generic host (D35 item 2), built natively by default on an x86_64 host
        let x = parse_build(&v(&[
            &base[..],
            &[
                "--target",
                "x86_64-unknown-linux-gnu",
                "--deployment-profile",
                "generic-host",
            ],
        ]
        .concat()))
        .unwrap();
        check_target(&x.target, x.deployment_profile.as_deref()).unwrap();
        if cfg!(target_arch = "x86_64") {
            assert_eq!(x.builder_kind, "x86_64-native");
            assert_eq!(a.builder_kind, "x86_64-cross");
        }
        // DENY: x86_64 for a BlueField card (absent profile), and any other triple
        let e = check_target("x86_64-unknown-linux-gnu", None).unwrap_err();
        assert_eq!(e.kind, ErrorKind::UnsupportedFeature);
        assert!(e.to_string().contains("generic-host"), "{e}");
        let e = check_target("riscv64gc-unknown-linux-gnu", Some("generic-host")).unwrap_err();
        assert_eq!(e.kind, ErrorKind::UnsupportedFeature);
        assert!(a.build_only);
        // slice 3: without --build-only the form goes on to the package (pack.rs), with the same Q6 target rule
        let full = parse_build(&v(&["--dir", "/p", "--target", PLUGIN_TARGET])).unwrap();
        assert!(!full.build_only);
        assert!(
            parse_build(&v(&["--dir", "/p"]))
                .unwrap_err()
                .contains("--target")
        );
    }

    /// `--deployment-profile`: absent and `bluefield` keep the record's absent form, `generic-host` names it, any
    /// other word is refused (SEAM-19 §3.28).
    #[test]
    fn deployment_profile_flag_names_the_record_profile() {
        let base = ["--dir", "/p", "--target", PLUGIN_TARGET];
        let with = |p: &str| parse_build(&v(&[&base[..], &["--deployment-profile", p]].concat()));
        assert_eq!(parse_build(&v(&base)).unwrap().deployment_profile, None);
        assert_eq!(with("bluefield").unwrap().deployment_profile, None);
        assert_eq!(
            with("generic-host").unwrap().deployment_profile.as_deref(),
            Some("generic-host")
        );
        assert!(with("dpu").unwrap_err().contains("--deployment-profile"));
    }

    #[test]
    fn q3_git_commit_and_clean_tree_required() {
        let d = tmp("git");
        std::fs::write(d.join("a.txt"), "1").unwrap();
        // DENY: not a repository
        assert!(check_git(&d).unwrap_err().detail.contains("git init"));
        sh(&d, &["init", "-q"]);
        // DENY: no commit
        assert!(check_git(&d).unwrap_err().detail.contains("no commit"));
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "x"]);
        // PRESERVE: committed and clean
        let head = check_git(&d).unwrap();
        assert_eq!(head.len(), 40);
        // DENY: an untracked file counts (it could be compiled without being described)
        std::fs::write(d.join("b.rs"), "fn x() {}").unwrap();
        assert!(check_git(&d).unwrap_err().detail.contains("untracked"));
        std::fs::remove_file(d.join("b.rs")).unwrap();
        // DENY: a modified tracked file
        std::fs::write(d.join("a.txt"), "2").unwrap();
        assert_eq!(check_git(&d).unwrap_err().kind, ErrorKind::ValidationFailed);
        std::fs::remove_dir_all(&d).ok();
    }

    const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    /// The archive form's flag (S4.23 T2 P4): only a full lowercase commit id, and only with `--build-only`.
    #[test]
    fn a_malformed_source_revision_is_refused() {
        let base = ["--dir", "/p", "--target", PLUGIN_TARGET, "--build-only"];
        let with = |r: &str| parse_build(&v(&[&base[..], &["--source-revision", r]].concat()));
        // ALLOW: 40 lowercase hex; absent stays absent (git HEAD)
        assert_eq!(with(REV).unwrap().source_revision.as_deref(), Some(REV));
        assert_eq!(parse_build(&v(&base)).unwrap().source_revision, None);
        // DENY: short, long, uppercase, non-hex, an abbreviation, a ref name, a trailing newline
        let bad = [
            REV[..39].to_owned(),
            format!("{REV}0"),
            REV.to_uppercase(),
            "g123456789abcdef0123456789abcdef01234567".to_owned(),
            "0123456".to_owned(),
            "HEAD".to_owned(),
            format!("{}\n", &REV[..39]),
        ];
        for b in &bad {
            assert!(
                with(b.as_str()).unwrap_err().contains("40 lowercase hex"),
                "{b:?}"
            );
        }
        // DENY: the flag belongs to the build-only (archive) form
        let full = parse_build(&v(&[
            "--dir",
            "/p",
            "--target",
            PLUGIN_TARGET,
            "--source-revision",
            REV,
        ]))
        .unwrap_err();
        assert!(full.contains("--build-only"), "{full}");
    }

    /// DENY: in a git work tree `--source-revision` is refused, naming Q3, even where an archive manifest is present;
    /// PRESERVE: the same tree without the flag takes its clean HEAD.
    #[test]
    fn source_revision_is_refused_in_a_git_work_tree() {
        let d = std::fs::canonicalize(tmp("srcrev-git")).unwrap();
        std::fs::write(d.join("a.txt"), "1").unwrap();
        std::fs::write(d.join(".gitignore"), ".nv-stx-tracked-files\n").unwrap();
        std::fs::write(
            d.join(TRACKED_FILES_MANIFEST),
            format!("{TRACKED_FILES_HEADER}\0a.txt\0.gitignore\0"),
        )
        .unwrap();
        sh(&d, &["init", "-q"]);
        sh(&d, &["add", "-A"]);
        sh(&d, &["commit", "-q", "-m", "x"]);
        let e = provenance(&d, &d, Some(REV)).unwrap_err();
        assert_eq!(e.kind, ErrorKind::ValidationFailed);
        assert!(
            e.detail.contains("Q3") && e.detail.contains("git work tree"),
            "{e}"
        );
        assert_eq!(
            provenance(&d, &d, None).unwrap(),
            Provenance::Git(check_git(&d).unwrap())
        );
        std::fs::remove_dir_all(&d).ok();
    }

    /// The archive form (`git archive` of nv-stx, as offcard_build.py plugin-dist extracts it): a member of the
    /// nested `plugins/` workspace with no `.git` anywhere.
    fn archive_tree(tag: &str) -> (PathBuf, PathBuf, PathBuf) {
        let t = std::fs::canonicalize(tmp(tag)).unwrap();
        let ws = t.join("plugins");
        let m = ws.join("demo");
        std::fs::create_dir_all(m.join("src")).unwrap();
        let files = [
            "Cargo.toml",
            "plugins/Cargo.toml",
            "plugins/Cargo.lock",
            "plugins/rust-toolchain.toml",
            "plugins/demo/Cargo.toml",
            "plugins/demo/nv-stx-plugin.toml",
            "plugins/demo/src/main.rs",
        ];
        for f in files {
            std::fs::write(t.join(f), "").unwrap();
        }
        // build output is no source: target/ is skipped, as `.gitignore`'s target/ keeps it out of `git status`
        std::fs::create_dir_all(m.join("target/dist")).unwrap();
        std::fs::write(m.join("target/dist/old"), "x").unwrap();
        let listing: String = files.iter().map(|f| format!("{f}\0")).collect();
        std::fs::write(
            t.join(TRACKED_FILES_MANIFEST),
            format!("{TRACKED_FILES_HEADER}\0{listing}"),
        )
        .unwrap();
        (t, ws, m)
    }

    /// ALLOW: an archive member with the flag gets past Q3, its tracked files come from the manifest (relative to the
    /// project, as `git ls-files` gives them), and the pipeline's BuildSpec carries that revision.
    #[test]
    fn the_archive_form_takes_the_source_revision() {
        let (t, ws, m) = archive_tree("srcrev-archive");
        let p = provenance(&m, &ws, Some(REV)).unwrap();
        assert_eq!(p.revision(), REV);
        let tracked = p.project_files(&m).unwrap();
        assert_eq!(
            tracked.into_iter().collect::<Vec<_>>(),
            v(&["Cargo.toml", "nv-stx-plugin.toml", "src/main.rs"])
        );
        let dir = m.to_string_lossy().into_owned();
        let a = parse_build(&v(&[
            "--dir",
            dir.as_str(),
            "--target",
            PLUGIN_TARGET,
            "--build-only",
            "--source-revision",
            REV,
        ]))
        .unwrap();
        let spec = build_spec(&a, "demo", "0.1.0".into(), &ws, p.revision());
        assert_eq!(spec.source_revision.as_deref(), Some(REV));
        assert_eq!(spec.root, ws);
        assert_eq!(spec.artifact_class, "card");
        std::fs::remove_dir_all(&t).ok();
    }

    /// DENY, each with the ALLOW tree of the test above changed in one place: no flag (today's refusal), a file the
    /// manifest does not list (untracked), a workspace lockfile the manifest does not list, no manifest at all, a
    /// manifest of another format, and a workspace outside the archive.
    #[test]
    fn the_archive_form_refuses_what_its_manifest_does_not_describe() {
        let (t, ws, m) = archive_tree("srcrev-deny");
        // DENY: no git and no flag: the refusal of today, unchanged
        let e = provenance(&m, &ws, None).unwrap_err();
        assert!(e.detail.contains("outside its git repository"), "{e}");
        assert!(
            check_git(&m).unwrap_err().detail.contains("git init"),
            "standalone: today's refusal"
        );
        // DENY: an untracked source (an added file a tracked `mod x;` could reach), in the project and the workspace
        for extra in [m.join("src/extra.rs"), ws.join("stray.toml")] {
            std::fs::write(&extra, "").unwrap();
            let e = provenance(&m, &ws, Some(REV)).unwrap_err();
            assert!(e.detail.contains("not in its .nv-stx-tracked-files"), "{e}");
            std::fs::remove_file(&extra).unwrap();
        }
        provenance(&m, &ws, Some(REV)).expect("PRESERVE: the extra files removed");
        let manifest = t.join(TRACKED_FILES_MANIFEST);
        let good = std::fs::read_to_string(&manifest).unwrap();
        // DENY: the workspace lockfile is not listed
        std::fs::write(&manifest, good.replace("plugins/Cargo.lock\0", "")).unwrap();
        std::fs::remove_file(ws.join("Cargo.lock")).unwrap();
        let e = provenance(&m, &ws, Some(REV)).unwrap_err();
        assert!(e.detail.contains("plugins/Cargo.lock is not in"), "{e}");
        std::fs::write(ws.join("Cargo.lock"), "").unwrap();
        // DENY: another format's header
        std::fs::write(&manifest, good.replace(TRACKED_FILES_HEADER, "other/1")).unwrap();
        let e = provenance(&m, &ws, Some(REV)).unwrap_err();
        assert!(e.detail.contains("not a nv-stx-tracked-files/1"), "{e}");
        // DENY: no manifest: the flag is for the runner's archive only
        std::fs::remove_file(&manifest).unwrap();
        let e = provenance(&m, &ws, Some(REV)).unwrap_err();
        assert!(e.detail.contains("no git work tree"), "{e}");
        // DENY: the nearest manifest is the member's, so the workspace (its lock and pin) is outside the archive
        std::fs::write(
            m.join(TRACKED_FILES_MANIFEST),
            format!("{TRACKED_FILES_HEADER}\0Cargo.toml\0nv-stx-plugin.toml\0src/main.rs\0"),
        )
        .unwrap();
        let e = provenance(&m, &ws, Some(REV)).unwrap_err();
        assert!(e.detail.contains("outside its archive"), "{e}");
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn q4_plugin_toml_is_authoritative() {
        let d = tmp("id");
        let plugin = "[package]\nname = \"demo\"\nversion = \"0.3.1\"\n";
        std::fs::write(d.join("nv-stx-plugin.toml"), plugin).unwrap();
        std::fs::write(
            d.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.3.1\"\n",
        )
        .unwrap();
        std::fs::write(d.join("Cargo.lock"), "").unwrap();
        // DENY: the toolchain file is missing
        assert_eq!(identity(&d).unwrap_err().kind, ErrorKind::NotFound);
        std::fs::write(d.join("rust-toolchain.toml"), "").unwrap();
        // PRESERVE
        assert_eq!(
            identity(&d).unwrap(),
            ("demo".to_owned(), "0.3.1".to_owned())
        );
        // DENY: a Cargo.toml version that differs
        std::fs::write(
            d.join("Cargo.toml"),
            "[package]\nname = \"demo\"\nversion = \"0.3.2\"\n",
        )
        .unwrap();
        let e = identity(&d).unwrap_err();
        assert!(e.detail.contains("authoritative"), "{e}");
        std::fs::remove_dir_all(&d).ok();
    }

    /// WP-D2-01 slice 2: a member of a nested workspace takes its lock and toolchain pin from the workspace root.
    #[test]
    fn q4_a_nested_workspace_member_uses_the_workspace_lock_and_pin() {
        let w = tmp("ws");
        let m = w.join("member");
        // a target, so cargo reads the member manifest as a package (lock_root asks cargo)
        std::fs::create_dir_all(m.join("src")).unwrap();
        std::fs::write(m.join("src/main.rs"), "fn main() {}\n").unwrap();
        let pkg = "[package]\nname = \"demo\"\nversion = \"0.3.1\"\n";
        std::fs::write(m.join("nv-stx-plugin.toml"), pkg).unwrap();
        std::fs::write(m.join("Cargo.toml"), pkg).unwrap();
        std::fs::write(w.join("Cargo.lock"), "").unwrap();
        std::fs::write(w.join("rust-toolchain.toml"), "").unwrap();
        // DENY: an ancestor that is no workspace lends nothing
        std::fs::write(w.join("Cargo.toml"), "[package]\nname = \"other\"\n").unwrap();
        assert_eq!(identity(&m).unwrap_err().kind, ErrorKind::NotFound);
        // PRESERVE: the workspace root's lock and pin serve its member
        std::fs::write(
            w.join("Cargo.toml"),
            "[workspace]\nmembers = [\"member\"]\n",
        )
        .unwrap();
        assert_eq!(lock_root(&m), std::fs::canonicalize(&w).unwrap());
        assert_eq!(
            identity(&m).unwrap(),
            ("demo".to_owned(), "0.3.1".to_owned())
        );
        std::fs::remove_dir_all(&w).ok();
    }

    /// WP-D2-01 task 2, under slice 3's rule (lock_root asks cargo): a member of a nested workspace (the first-party
    /// `plugins/`) finds its workspace's lockfile and toolchain pin, a member listed through a glob too (cargo's own
    /// member rule); a standalone project keeps its own; a directory the nearest workspace does not list is not a
    /// member and is refused as before.
    #[test]
    fn a_nested_workspace_member_takes_its_workspaces_lock_and_pin() {
        let t = std::env::temp_dir().join(format!("nvstx-lock-root-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let ws = t.join("plugins");
        let member = ws.join("probe");
        let stray = ws.join("stray");
        let globbed = t.join("g/x");
        // a target each, so cargo reads every manifest as a package (lock_root asks cargo)
        for d in [&member, &stray, &globbed] {
            std::fs::create_dir_all(d.join("src")).unwrap();
            std::fs::write(d.join("src/main.rs"), "fn main() {}\n").unwrap();
        }
        // every listed member exists: cargo refuses to load a workspace with a missing member
        std::fs::write(
            ws.join("Cargo.toml"),
            "[workspace]\nmembers = [\"probe/\"]\n",
        )
        .unwrap();
        std::fs::write(t.join("g/Cargo.toml"), "[workspace]\nmembers = [\"*\"]\n").unwrap();
        for f in ["Cargo.lock", "rust-toolchain.toml"] {
            std::fs::write(ws.join(f), "").unwrap();
            std::fs::write(t.join("g").join(f), "").unwrap();
        }
        for d in [&member, &stray, &globbed] {
            std::fs::write(
                d.join("nv-stx-plugin.toml"),
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
            std::fs::write(
                d.join("Cargo.toml"),
                "[package]\nname = \"p\"\nversion = \"0.1.0\"\n",
            )
            .unwrap();
        }
        // ALLOW: the listed member, and the member a glob lists, take their workspace's pins, and identity passes
        assert_eq!(lock_root(&member), std::fs::canonicalize(&ws).unwrap());
        assert_eq!(identity(&member).unwrap(), ("p".into(), "0.1.0".into()));
        assert_eq!(
            lock_root(&globbed),
            std::fs::canonicalize(t.join("g")).unwrap()
        );
        assert_eq!(identity(&globbed).unwrap(), ("p".into(), "0.1.0".into()));
        // DENY: unlisted stays itself and its missing lockfile is refused
        assert_eq!(lock_root(&stray), std::fs::canonicalize(&stray).unwrap());
        assert_eq!(identity(&stray).unwrap_err().kind, ErrorKind::NotFound);
        // PRESERVE: a project with its own lockfile keeps it even inside a workspace
        std::fs::write(stray.join("Cargo.lock"), "").unwrap();
        assert_eq!(lock_root(&stray), std::fs::canonicalize(&stray).unwrap());
        std::fs::remove_dir_all(&t).ok();
    }

    /// XO ruling of 11 November 2026 (security class): `pack --check` is a marketplace submission's check, so the one
    /// process it starts, `lock_root`'s `cargo locate-project`, never runs under the submitted tree's settings.
    /// DENY: a tree whose `rust-toolchain.toml` names a toolchain `path` of its own and whose `.cargo/config.toml`
    /// sets a `rustc-wrapper`, both scripts that leave a marker, gets through `identity` (pack --check's Q4) with
    /// neither run. The command itself starts in `/`, names the manifest by its absolute path and pins the PDK's
    /// toolchain with auto-install off: those, not the test environment's own `RUSTUP_TOOLCHAIN`, keep the tree's
    /// files out. ALLOW: the member still resolves to its workspace.
    #[test]
    fn check_never_runs_the_trees_toolchain_or_rustc_wrapper() {
        use std::os::unix::fs::PermissionsExt;
        let t = std::env::temp_dir().join(format!("nvstx-hostile-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&t);
        let (ws, member, evil) = (t.join("ws"), t.join("ws/m"), t.join("evil"));
        std::fs::create_dir_all(member.join("src")).unwrap();
        std::fs::create_dir_all(evil.join("bin")).unwrap();
        let marker = t.join("ran");
        let script = format!("#!/bin/sh\necho \"$0\" >> {}\nexit 1\n", marker.display());
        for s in ["bin/cargo", "bin/rustc", "wrap"] {
            std::fs::write(evil.join(s), &script).unwrap();
            std::fs::set_permissions(evil.join(s), std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let toolchain = format!("[toolchain]\npath = \"{}\"\n", evil.display());
        let config = format!(
            "[build]\nrustc-wrapper = \"{}\"\n",
            evil.join("wrap").display()
        );
        for d in [&ws, &member] {
            std::fs::create_dir_all(d.join(".cargo")).unwrap();
            std::fs::write(d.join("rust-toolchain.toml"), &toolchain).unwrap();
            std::fs::write(d.join(".cargo/config.toml"), &config).unwrap();
        }
        std::fs::write(ws.join("Cargo.toml"), "[workspace]\nmembers = [\"m\"]\n").unwrap();
        std::fs::write(ws.join("Cargo.lock"), "").unwrap();
        let pkg = "[package]\nname = \"p\"\nversion = \"0.1.0\"\n";
        std::fs::write(member.join("Cargo.toml"), pkg).unwrap();
        std::fs::write(member.join("nv-stx-plugin.toml"), pkg).unwrap();
        std::fs::write(member.join("src/main.rs"), "fn main() {}\n").unwrap();
        // ALLOW: the member resolves to its workspace, and Q4 passes
        assert_eq!(lock_root(&member), std::fs::canonicalize(&ws).unwrap());
        assert_eq!(identity(&member).unwrap(), ("p".into(), "0.1.0".into()));
        // DENY: neither the tree's toolchain nor its rustc-wrapper ran
        assert!(
            !marker.exists(),
            "the tree's own binaries ran: {}",
            std::fs::read_to_string(&marker).unwrap_or_default()
        );
        // the command's shape, independent of the environment the test runs in
        let pin = channel(&String::from_utf8_lossy(crate::scaffold::TOOLCHAIN)).unwrap();
        let c = locate_project(&std::fs::canonicalize(&member).unwrap(), &pin);
        assert_eq!(c.get_current_dir(), Some(Path::new("/")));
        let envs: Vec<_> = c.get_envs().collect();
        for (k, v) in [
            ("RUSTUP_TOOLCHAIN", pin.as_str()),
            ("RUSTUP_AUTO_INSTALL", "0"),
            ("CARGO_NET_OFFLINE", "true"),
        ] {
            assert!(
                envs.contains(&(std::ffi::OsStr::new(k), Some(std::ffi::OsStr::new(v)))),
                "{k}={v} missing: {envs:?}"
            );
        }
        let args: Vec<_> = c.get_args().collect();
        let manifest = args
            .iter()
            .position(|a| *a == "--manifest-path")
            .and_then(|i| args.get(i + 1))
            .map(Path::new)
            .unwrap();
        assert!(
            manifest.is_absolute() && manifest.ends_with("m/Cargo.toml"),
            "{manifest:?}"
        );
        std::fs::remove_dir_all(&t).ok();
    }

    #[test]
    fn sdk_only_and_forbidden_features() {
        let sdk = [
            n("demo", &[]),
            n("nv-stx-plugin-sdk", &[]),
            n("serde", &["derive"]),
        ];
        assert!(non_sdk_first_party("demo", &sdk).is_empty());
        let bad = [n("demo", &[]), n("nv-stx-kernel", &[])];
        assert_eq!(
            non_sdk_first_party("demo", &bad),
            vec!["nv-stx-kernel".to_owned()]
        );
        assert!(forbidden_feature("insecure-x") && !forbidden_feature("derive"));
    }

    #[test]
    fn forbid_unsafe_ignores_comments_and_strings() {
        // #294 review R2. PRESERVE: the real attribute, also in a list and with spacing; the lint's table form
        assert!(root_attribute_forbids_unsafe(
            "//! doc\n#![forbid(unsafe_code)]\nfn main() {}"
        ));
        assert!(root_attribute_forbids_unsafe(
            "#![ forbid( missing_docs, unsafe_code ) ]\nfn main() {}"
        ));
        // R3 PRESERVE: later in the leading run of crate attributes, after one with nested brackets
        assert!(root_attribute_forbids_unsafe(
            "#![cfg_attr(test, allow(dead_code))]\n#![doc = \"x\"]\n#![forbid(unsafe_code)]\nfn main() {}"
        ));
        assert!(lint_forbids_unsafe(
            "[lints.rust]\nunsafe_code = { level = \"forbid\", priority = -1 }\n"
        ));
        // DENY: commented out (line, block, nested block), quoted in a string or a raw string, or another lint
        for src in [
            "// #![forbid(unsafe_code)]\nfn main() {}",
            "/* #![forbid(unsafe_code)] */\nfn main() {}",
            "/* outer /* inner */ #![forbid(unsafe_code)] */\nfn main() {}",
            "fn main() { let _ = \"#![forbid(unsafe_code)]\"; }",
            "fn main() { let _ = r#\"#![forbid(unsafe_code)]\"#; }",
            "#![forbid(missing_docs)]\nfn main() {}",
            // R3: an inline module's inner attribute is not crate-level
            "fn main() {}\nmod m { #![forbid(unsafe_code)] }",
            "mod m {\n    #![forbid(unsafe_code)]\n}\nfn main() {}",
        ] {
            assert!(!root_attribute_forbids_unsafe(src), "{src}");
        }
        assert!(!lint_forbids_unsafe(
            "[lints.rust]\nunsafe_code = { level = \"warn\" }\n"
        ));
    }

    #[test]
    fn untracked_inputs_finds_ignored_project_sources() {
        // #294 review R1: cargo dep-info (`target: dep dep …`, `\ ` escapes a space in a path)
        let root = Path::new("/p/demo");
        let d = "/p/demo/target/aarch64-unknown-linux-gnu/release/demo: /p/demo/src/main.rs \
                 /p/demo/src/gen.rs /p/demo/src/with\\ space.rs /home/u/.cargo/registry/x/lib.rs \
                 /p/demo/target/build/out.rs\n/p/demo/src/main.rs:\n";
        let tracked = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect();
        let allowed = [
            PathBuf::from("/home/u/.cargo/registry"),
            PathBuf::from("/home/u/.cargo/git"),
            PathBuf::from("/src/nv-stx/crates/nv-stx-plugin-sdk"),
            PathBuf::from("/home/u/.rustup/toolchains/1.98.1-aarch64-unknown-linux-gnu"),
        ];
        // DENY: an ignored or untracked project source is reported (each once)
        assert_eq!(
            untracked_inputs(root, d, &tracked(&["src/main.rs"]), &allowed),
            ["src/gen.rs", "src/with space.rs"]
        );
        // PRESERVE: every project source tracked; registry and target/ inputs pass
        let all = tracked(&["src/main.rs", "src/gen.rs", "src/with space.rs"]);
        assert!(untracked_inputs(root, d, &all, &allowed).is_empty());
        // PRESERVE (R4): the SDK path dependency, a registry crate, a git checkout and the sysroot
        let ok = "/p/demo/x: /p/demo/src/main.rs /src/nv-stx/crates/nv-stx-plugin-sdk/src/lib.rs \
                  /home/u/.cargo/registry/src/index/serde-1.0/src/lib.rs /home/u/.cargo/git/checkouts/a/b.rs \
                  /home/u/.rustup/toolchains/1.98.1-aarch64-unknown-linux-gnu/lib/rustlib/src/core.rs\n";
        assert!(untracked_inputs(root, ok, &all, &allowed).is_empty());
        // DENY (R4): an absolute `#[path]`/`include!` from outside, a lookalike of an allowed directory, and a
        // relative path (`build.dep-info-basedir`)
        let bad =
            "/p/demo/x: /etc/passwd /src/nv-stx/crates/nv-stx-plugin-sdk-evil/lib.rs src/main.rs\n";
        let f = untracked_inputs(root, bad, &all, &allowed);
        assert_eq!(f.len(), 3, "{f:?}");
        assert!(f[0].starts_with("/etc/passwd") && f[0].contains("outside the project"));
        assert!(f[1].contains("nv-stx-plugin-sdk-evil"));
        assert!(f[2].contains("relative"));
    }

    #[test]
    fn forbid_unsafe_both_ways() {
        let lint = "[package]\nname=\"d\"\n[lints.rust]\nunsafe_code = \"forbid\"\n";
        assert!(forbids_unsafe(lint, ""));
        assert!(forbids_unsafe(
            "[package]\n",
            "#![forbid(unsafe_code)]\nfn main() {}"
        ));
        assert!(!forbids_unsafe(
            "[package]\n[lints.rust]\nunsafe_code = \"warn\"\n",
            "fn main() {}"
        ));
    }

    #[test]
    fn toolchain_channel_matches_the_pdk_pin() {
        let pdk = channel(&String::from_utf8_lossy(crate::scaffold::TOOLCHAIN)).unwrap();
        assert!(rustc_matches_pin(
            &format!("rustc {pdk} (abc 2026-09-01)"),
            &pdk
        ));
        assert!(!rustc_matches_pin("rustc 1.98.0 (abc 2026-09-01)", &pdk));
        assert_eq!(
            channel("[toolchain]\nchannel = \"1.98.0\"\n").as_deref(),
            Some("1.98.0")
        );
    }

    #[test]
    fn the_declared_set_is_what_the_gates_report() {
        // every name a PluginGates method reports is declared, and nothing else is (SEAM-01 INV-WS-56)
        let reported = [
            "forbid-unsafe",
            "sdk-only",
            "release-feature-audit",
            "toolchain-pin",
            "elf",
            "unsafe-inventory",
        ];
        let mut d: Vec<&str> = DECLARED.to_vec();
        d.sort_unstable();
        let mut r = reported.to_vec();
        r.sort_unstable();
        assert_eq!(d, r);
    }
}
