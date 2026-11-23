//! `xtask`: workspace checks, codegen and per-artifact dist; never shipped (SEAM-01 §3.21).
//!
//! Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md`. Every gate prints its findings with the rule ID
//! and returns pass or fail; `cargo xtask ci` runs them all.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "1.0";

pub mod allow_all;
pub mod audit_codes;
pub mod audit_kinds;
pub mod benchmark;
pub mod cdylib_nvx;
pub mod ci;
pub mod codegen;
pub mod consumers;
pub mod core_nvx;
pub mod coverage;
pub mod deps;
pub mod dist;
pub mod dm_registry;
pub mod errors_registry;
pub mod evidence;
mod gate_patterns;
pub mod identifiers;
pub mod layers;
pub mod metrics_registry;
pub mod native_nvx;
pub mod net_registry;
pub mod package_console;
pub mod package_core;
pub mod profile_nvx;
pub mod provider_nvx;
pub mod route_registry;
pub mod runtime_nvx;
pub mod schemas;
pub mod seam_freeze;
pub mod seam_migrate;
pub mod seam_stamp;
pub mod seams;
pub mod secrets;
pub mod service_nvx;
pub mod unsafe_check;
pub mod util;
pub mod vendor_pins;
pub mod vendored;
pub mod workspace;

use anyhow::{Result, bail};
use std::path::{Path, PathBuf};

const USAGE: &str = "usage: cargo xtask <command>
  check-layers                      layering DAG, forbidden edges, mint grants (SEAM-01 §3.3, §3.5)
  check-seams [--od-report]         metadata, SEAM_VERSION, tags, toolchain pins, registry files (§3.8)
  seam-status                       per-seam versions and open-decision counts, generated (INV-WS-47)
  seam-stamp [--seam SEAM-NN]... [--check [--porcelain]] [--patch PATH] [--derived-edits BASE-REV]
                                    apply pending changelog fragments to the derived regions
                                    (schemas/workspace/seam-derived.toml); --check exits 1 on pending or drift,
                                    --patch writes a `git apply -p1` patch of the stamped view, --derived-edits
                                    lists hand edits of derived regions since BASE-REV (exit 1 when any);
                                    exit 3 = bad input (§3.21, 0.57)
  seam-freeze [--patch PATH]        WP-M0-23, once: the D20 interim prefix on every open decide-by-M0 OD (§12,
                                    the schedule, registry §9), the header split into existing and planned schema
                                    paths, one 1.0 changelog fragment per seam (then run seam-stamp)
  seam-changelog [--seam SEAM-NN]... [--check] [--migrate [--patch PATH] [--verify SHA [--allow-extra FRAGMENT]...]]
                                    the generated Changelog blocks only; --migrate turns the hand-written
                                    Changelog sections into fragments (once), --verify checks the text against
                                    the pinned pre-migration commit (exit 4 = cannot verify, NO DATA);
                                    --allow-extra names a post-migration fragment that has no old entry
  check-unsafe                      forbid/allowlist and // SAFETY: clauses (§3.10)
  check-deps [--base REF]           classes, lockfile-without-manifest, no C/C++ outside the shim trees and header-only interface files, no direct ring,
                                    fuzz-deny scope (§3.14; no publication-age rule since SEAM-01 0.4)
  check-schemas [--verbose]         schema names and headers vs seam-catalogue.toml (§3.18)
  check-allow-all                   no foreign AuthorizationEvaluator, allow-all identifier or escape-hatch feature
                                    in product source (SEAM-14 INV-AUZ-48/53, CT-AUZ-45; INV-WS-15)
  check-allow-all --artifact BIN... the same over each built binary's `nm -C` symbols (foreign evaluator impl,
                                    allow-all name, or no symbols)
  check-secrets [PATH]              deny-pattern scan of committed evidence (default evidence/), and the
                                    identifier scan of the tracked text files under evidence/ (or PATH);
                                    with no PATH also the credential scan of every path changed against
                                    origin/main (the ci step, which uses ci's --base)
                                    (§3.21, INV-WS-58)
  codegen [--check]                 regenerate / verify committed generated code (§3.17)
  consumers SYMBOL                  tests and reverse dependencies for a verification manifest
  consumers --since REV             the regression consumers a branch must rerun (§3.21)
  consumers --manifest PATH         the regression consumers a verification manifest's modified_files reach, each
                                    with a Pass rerun in its consumer_runs or listed as missing/not-pass (fails
                                    then; WP-D4-02 task 7)
  coverage-check                    API coverage manifest drift (rules owned by SEAM-17)
  evidence validate PATH [--since REV]
                                    validate build records and verification manifests (§3.20); with --since,
                                    a manifest must rerun every consumer `consumers --since REV` lists (WP-D3-01)
  evidence validate --gate production PATH
                                    also refuse any run record that cannot stand for a production-gate CT (WP-D4-02)
  evidence nodata [PATH]            NO DATA and harness-failure runs, listed per gate (default evidence/runs; WP-D4-02)
  evidence matrix [PATH]            the qualification matrix, CT x profile x gate x outcome, as tab-separated rows
                                    with outcome counts per gate (default evidence/runs; WP-D4-02 task 5)
  dist -p PKG [--bin BIN] [--target T] [--profile release|dev] --builder-kind KIND [--builder-image ID]
       [--source-revision REV] [--artifact-class card|ws] [--deployment-profile bluefield|generic-host]
       [--features F] [--no-default-features] [-j N]
                                    per-artifact build, ELF checks, debug split, SBOM, inventory, build record (§3.16)
  dist-compare A.json B.json        same declared payload from two builders (CT-WS-29)
  package-core --agent DIR --helper DIR --ctl DIR --out DIR --source-date-epoch N [--version V]
       [--development-only]
       [--nvx --trust-policy FILE --kernel-min M.N --memory-bytes N --cpu-milli N --security-version N
        --license SPDX]
                                    core-only .deb from three dist outputs, installed-bytes budget (SEAM-19 §3.16);
                                    --nvx also the unsigned core .nvx and its signing-request.json (WP-D0-02);
                                    without --development-only a release core (clean release builds, no fault
                                    point); with it a development core (dev or fault point builds allowed),
                                    development_only = true, refused by production admission (SEAM-17 §3.18.6)
  package-provider --nvx --instance cp-023|cp-020|authn-reference --dist DIR --out DIR --trust-policy FILE --kernel-min M.N
       --memory-bytes N --cpu-milli N --security-version N --license SPDX [--deployment-profile P]
                                    the unsigned provider .nvx (SEAM-19 core, SEAM-16 extension) of one dist
                                    output and its signing-request.json for tools/signing/nvx-sign.py (S1.7);
                                    --deployment-profile must equal the build record's
  package-service --nvx --role kms|storage|lb|verifier|console --dist DIR --out DIR --trust-policy FILE --kernel-min M.N
       --memory-bytes N --cpu-milli N --security-version N --license SPDX [--deployment-profile P]
       [--launcher-dist DIR] [--worker-ctl-dist DIR] [--pin-native NVX]
                                    (--pin-native: storage only, its dependencies[] pins that cp-012-ec
                                    native-dependency .nvx by artifact digest; CP-012 PR 3a)
                                    the unsigned role-service .nvx (kms-, data- or management-service: binary, shipped
                                    unit if any, build record, SBOM) of one dist output and its signing-request.json for
                                    tools/signing/nvx-sign.py (S5.3, WP-D4-03 task 1); storage also packs its trusted
                                    worker launcher from the `xtask dist --bin nv-stx-worker-launch` output
                                    --launcher-dist names (required for storage, S4.23 task 5), its worker control
                                    helper from the `xtask dist --bin nv-stx-worker-ctl` output --worker-ctl-dist
                                    names (required for storage) and its worker-unit plumbing from packaging/storage/
                                    (S4.23 T2 P3)
  package-profile --pin NVX [--pin NVX]... --out DIR --trust-policy FILE --kernel-min M.N --security-version N
       --license SPDX [--name NAME] [--version V]
                                    the unsigned profile .nvx whose dependencies[] pin each --pin (core and role
                                    releases of one target and one build) by digest, name and kind, in order, and its
                                    signing-request.json for tools/signing/nvx-sign.py: the profile of a
                                    `nv-stxctl plugins import-dir` bundle (S5.3 T5, WP-D4-03 task 5)
  package-native-dep --nvx --name nvidia-shim --lib FILE --vendor-pins FILE --release-json FILE --release-id ID
       --version V --out DIR --trust-policy FILE --kernel-min M.N --security-version N --license SPDX
                                    the unsigned native-dependency .nvx (aarch64 shim library + its vendor-pins
                                    file) and its signing-request.json for tools/signing/nvx-sign.py; --release-json
                                    is builder_qualify.py --build-release's (its build-release.log beside it);
                                    refuses a library that is not an AArch64 shared object with the row's
                                    DT_SONAME, a vendor-pins file other than the one compiled into it, or a
                                    dirty-tree build (S4.13 slice 3)
  package-native-dep --nvx --name cp-012-ec --dist DIR --out DIR [--deployment-profile P] --trust-policy FILE
       --kernel-min M.N --security-version N --license SPDX
                                    the unsigned native-dependency .nvx of one `dist --cdylib` output (the
                                    in-process provider library at lib/lib<crate>.so, its one cdylib build record,
                                    SBOM and unsafe inventory) and its signing-request.json; refuses a record that is
                                    not a clean release cdylib record binding the library, or a library that is not
                                    an ELF64 LE shared object of the record's target (CP-012 EC packaging)
  package-runtime --nvx --component tikv|pd --arch arm64|amd64 --tarball FILE --out DIR --trust-policy FILE
       --kernel-min M.N --security-version N --license SPDX
                                    the unsigned third-party-runtime .nvx of the pinned TiKV or PD v8.5.8 binary
                                    (entrypoint, its packaging/meta unit, the interim upstream build record for
                                    OD-DEP-30, SBOM) and its signing-request.json for tools/signing/nvx-sign.py; the
                                    supplied TiUP tarball (never downloaded) and the binary in it must be the pinned
                                    ones by sha256, and packaging/meta clean at HEAD (OQ-D0-17 (B) slice 2)
  verify-nvx --nvx FILE --trust-policy FILE --platform FILE --now UNIX_S [--expected-digest D]
                                    production verification (node authority, interim node ceilings, installed
                                    host ABIs) of a signed .nvx; exit 0 admitted, 1 refused
  package-console --console DIR --out DIR --source-date-epoch N [--version V]
                                    the console management-service .deb from one generic-host x86_64 dist output,
                                    installed-bytes budget; no .nvx (SEAM-19; WP-D3-29)
  ci [--base REF] [-j N] [--only STEP]... | [--preflight] | [--all] [--skip STEP]... [--full] [--parallel]
     [--nextest]
                                    the pilot gates (static checks first, then builds and tests); --all every
                                    gate; --only runs the named steps (repeatable, one exact name each),
                                    --preflight the static pre-flight set (fmt, check-seams, check-allow-all,
                                    evidence validate, check-secrets, the three cargo deny steps and its one compile
                                    step, test (xtask)) (CT-WS-67); --skip drops the named steps; the tests
                                    cover the changed packages and their reverse deps (--full: the workspace);
                                    --parallel runs the feature-package tests beside the default tests;
                                    --nextest runs the tests under cargo-nextest, then the doctests";

/// Repository root (two levels above this crate's directory).
///
/// Order: `NV_STX_ROOT` (explicit override); then the runtime `CARGO_MANIFEST_DIR`, which `cargo run` sets to the
/// running tree's `tools/xtask`; then the compile-time value. The runtime value comes first because a `--target-dir`
/// shared by two worktrees can hand tree B the binary last built in tree A, and the compile-time path would then make
/// every gate check tree A while reporting for B (the #71 wrong-tree run; CT-WS-13 `codegen --check` passed on the
/// wrong tree). A runtime value is used only if it names an xtask crate directory.
pub fn root() -> PathBuf {
    resolve_root(
        std::env::var_os("NV_STX_ROOT").map(PathBuf::from),
        std::env::var_os("CARGO_MANIFEST_DIR").map(PathBuf::from),
        Path::new(env!("CARGO_MANIFEST_DIR")),
        is_xtask_dir,
    )
}

/// Whether `dir` holds this crate's manifest (`name = "xtask"`).
fn is_xtask_dir(dir: &Path) -> bool {
    std::fs::read_to_string(dir.join("Cargo.toml"))
        .is_ok_and(|m| m.lines().any(|l| l.trim() == "name = \"xtask\""))
}

/// The decision behind [`root`], without I/O except through `is_xtask`.
fn resolve_root(
    override_root: Option<PathBuf>,
    runtime_manifest_dir: Option<PathBuf>,
    compiled_manifest_dir: &Path,
    is_xtask: impl Fn(&Path) -> bool,
) -> PathBuf {
    if let Some(r) = override_root {
        return r;
    }
    let here = runtime_manifest_dir
        .filter(|d| is_xtask(d))
        .unwrap_or_else(|| compiled_manifest_dir.to_path_buf());
    here.parent()
        .and_then(Path::parent)
        .map(PathBuf::from)
        .unwrap_or(here)
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Every value of the repeatable flag `name`, in order; an occurrence with no value is an error.
fn flags(args: &[String], name: &str) -> Result<Vec<String>> {
    args.iter()
        .enumerate()
        .filter(|(_, a)| *a == name)
        .map(|(i, _)| {
            args.get(i + 1)
                .filter(|v| !v.starts_with("--"))
                .cloned()
                .ok_or_else(|| anyhow::anyhow!("{name} needs a value\n{USAGE}"))
        })
        .collect()
}

/// The `--nvx` flags of `package-core`, `package-provider` and `package-service` (values SEAM-19 gives no default for).
fn nvx_opts(args: &[String], cmd: &str) -> Result<core_nvx::NvxOpts> {
    nvx_flags(args, &format!("{cmd} --nvx"), true)
}

/// [`nvx_opts`] for `what`; without `resources` (`package-profile`: a profile runs nothing) `--memory-bytes` and
/// `--cpu-milli` are not read and are zero.
fn nvx_flags(args: &[String], what: &str, resources: bool) -> Result<core_nvx::NvxOpts> {
    let need = |n: &str| flag(args, n).ok_or_else(|| anyhow::anyhow!("{what} needs {n}\n{USAGE}"));
    let num = |n: &str| -> Result<u64> {
        let v = need(n)?;
        v.parse()
            .map_err(|_| anyhow::anyhow!("{n} {v:?} is not a whole number"))
    };
    Ok(core_nvx::NvxOpts {
        trust_policy: PathBuf::from(need("--trust-policy")?),
        kernel_min: need("--kernel-min")?,
        memory_bytes: if resources { num("--memory-bytes")? } else { 0 },
        cpu_milli: if resources { num("--cpu-milli")? } else { 0 },
        security_version: u32::try_from(num("--security-version")?)
            .map_err(|_| anyhow::anyhow!("--security-version is above u32"))?,
        license_spdx: need("--license")?,
    })
}

/// Dispatches one command; `Ok(false)` means a gate failed.
pub fn run(args: &[String]) -> Result<bool> {
    let root = root();
    let has = |n: &str| args.iter().any(|a| a == n);
    match args.first().map(String::as_str) {
        Some("check-layers") => layers::run(&root),
        Some("check-seams") => seams::run(&root, has("--od-report")),
        Some("seam-status") => seams::run_status(&root),
        Some("seam-stamp") => seam_stamp::run_stamp(&root, args.get(1..).unwrap_or_default()),
        Some("seam-freeze") => seam_freeze::run(&root, args.get(1..).unwrap_or_default()),
        Some("seam-changelog") => {
            seam_stamp::run_changelog(&root, args.get(1..).unwrap_or_default())
        }
        Some("check-unsafe") => unsafe_check::run(&root),
        Some("check-deps") => {
            let unknown = deps::unknown_args(args.get(1..).unwrap_or_default());
            if !unknown.is_empty() {
                bail!(
                    "check-deps: unknown argument(s) {unknown:?} (the --today/--dates quarantine flags were removed in SEAM-01 0.4)\n{USAGE}"
                );
            }
            deps::run(
                &root,
                &deps::Opts {
                    base: flag(args, "--base"),
                },
            )
        }
        Some("check-schemas") => schemas::run(&root, has("--verbose")),
        Some("check-allow-all") => allow_all::run_cli(&root, args.get(1..).unwrap_or_default()),
        Some("check-secrets") => match args.get(1) {
            Some(path) => secrets::run(&root, Some(path)),
            None => secrets::run_gate(&root, "origin/main"),
        },
        Some("codegen") => codegen::run(&root, has("--check")),
        Some("consumers") => match (args.get(1).map(String::as_str), args.get(2)) {
            (Some("--since"), Some(rev)) => consumers::run_since(&root, rev),
            (Some("--since"), None) => bail!("consumers --since needs a REV"),
            (Some("--manifest"), Some(path)) => consumers::run_manifest(&root, path),
            (Some("--manifest"), None) => bail!("consumers --manifest needs a PATH"),
            (Some(s), _) => consumers::run(&root, s),
            (None, _) => bail!("consumers needs a SYMBOL or --since REV"),
        },
        Some("coverage-check") => coverage::run(&root),
        Some("evidence") if args.get(1).map(String::as_str) == Some("validate") => {
            // WP-D3-01: `evidence validate PATH --since REV` (no gate); otherwise WP-D4-02's
            // `evidence validate [--gate production] [PATH]`, the gate before or after the path
            if let Some(i) = args.iter().position(|a| a == "--since") {
                let Some(rev) = args.get(i + 1).filter(|r| !r.starts_with('-')) else {
                    bail!("evidence validate PATH --since needs one REV")
                };
                let rest: Vec<String> = args[2..]
                    .iter()
                    .enumerate()
                    .filter(|(j, _)| j + 2 != i && j + 2 != i + 1)
                    .map(|(_, a)| a.clone())
                    .collect();
                let (gate, path) = evidence::validate_args(&rest)?;
                if gate.is_some() {
                    bail!("evidence validate: --since and --gate are not combined");
                }
                evidence::run_since(&root, &path, rev)
            } else {
                let (gate, path) = evidence::validate_args(&args[2..])?;
                evidence::run_gate(&root, &path, gate)
            }
        }
        Some("evidence") if args.get(1).map(String::as_str) == Some("nodata") => {
            // WP-D4-02 task 6: the per-gate list of NO DATA and harness-failure runs
            evidence::run_nodata(&root, &args[2..])
        }
        Some("evidence") if args.get(1).map(String::as_str) == Some("matrix") => {
            // WP-D4-02 task 5: the qualification matrix (CT x profile x gate x outcome)
            evidence::run_matrix(&root, &args[2..])
        }
        Some("dist") => {
            let Some(package) = flag(args, "-p") else {
                bail!("dist needs -p PKG")
            };
            let Some(builder_kind) = flag(args, "--builder-kind") else {
                bail!("dist needs --builder-kind")
            };
            dist::run(
                &root,
                &dist::Opts {
                    package,
                    bin: flag(args, "--bin"),
                    example: flag(args, "--example"),
                    cdylib: has("--cdylib"),
                    target: flag(args, "--target")
                        .unwrap_or_else(|| "aarch64-unknown-linux-gnu".into()),
                    profile: flag(args, "--profile").unwrap_or_else(|| "release".into()),
                    builder_kind,
                    builder_image: flag(args, "--builder-image")
                        .unwrap_or_else(|| "unrecorded".into()),
                    source_revision: flag(args, "--source-revision"),
                    artifact_class: flag(args, "--artifact-class"),
                    deployment_profile: flag(args, "--deployment-profile"),
                    features: flag(args, "--features")
                        .map(|f| f.split(',').map(str::to_owned).collect())
                        .unwrap_or_default(),
                    no_default_features: has("--no-default-features"),
                    allow_cargo_offline: has("--allow-cargo-offline"),
                    jobs: flag(args, "-j"),
                },
            )
        }
        Some("package-core") => {
            let dir = |n: &str| flag(args, n).map(PathBuf::from);
            let (Some(agent), Some(helper), Some(ctl), Some(out)) =
                (dir("--agent"), dir("--helper"), dir("--ctl"), dir("--out"))
            else {
                bail!("package-core needs --agent, --helper, --ctl and --out\n{USAGE}")
            };
            // SOURCE_DATE_EPOCH: the flag, else the environment; never the clock (a reproducible package)
            let Some(epoch) = flag(args, "--source-date-epoch")
                .or_else(|| std::env::var("SOURCE_DATE_EPOCH").ok())
            else {
                bail!("package-core needs --source-date-epoch N (or SOURCE_DATE_EPOCH)")
            };
            let source_date_epoch = epoch.parse().map_err(|_| {
                anyhow::anyhow!("--source-date-epoch {epoch:?} is not a whole number of seconds")
            })?;
            let nvx = if has("--nvx") {
                Some(nvx_opts(args, "package-core")?)
            } else {
                None
            };
            package_core::run(
                &root,
                &package_core::Opts {
                    dists: [agent, helper, ctl],
                    out,
                    version: flag(args, "--version"),
                    source_date_epoch,
                    nvx,
                    development_only: has("--development-only"),
                },
            )
        }
        Some("package-provider") => {
            if !has("--nvx") {
                bail!("package-provider writes only the .nvx form: pass --nvx\n{USAGE}")
            }
            let dir = |n: &str| flag(args, n).map(PathBuf::from);
            let (Some(instance), Some(dist), Some(out)) =
                (flag(args, "--instance"), dir("--dist"), dir("--out"))
            else {
                bail!("package-provider needs --instance, --dist and --out\n{USAGE}")
            };
            provider_nvx::run(
                &root,
                &provider_nvx::Opts {
                    instance,
                    dist,
                    out,
                    deployment_profile: flag(args, "--deployment-profile"),
                    nvx: nvx_opts(args, "package-provider")?,
                },
            )
        }
        Some("package-service") => {
            if !has("--nvx") {
                bail!("package-service writes only the .nvx form: pass --nvx\n{USAGE}")
            }
            let dir = |n: &str| flag(args, n).map(PathBuf::from);
            let (Some(role), Some(dist), Some(out)) =
                (flag(args, "--role"), dir("--dist"), dir("--out"))
            else {
                bail!("package-service needs --role, --dist and --out\n{USAGE}")
            };
            service_nvx::run(
                &root,
                &service_nvx::Opts {
                    role,
                    dist,
                    out,
                    deployment_profile: flag(args, "--deployment-profile"),
                    launcher_dist: dir("--launcher-dist"),
                    worker_ctl_dist: dir("--worker-ctl-dist"),
                    pin_native: dir("--pin-native"),
                    nvx: nvx_opts(args, "package-service")?,
                },
            )
        }
        Some("package-profile") => {
            let pins = flags(args, "--pin")?;
            let Some(out) = flag(args, "--out").map(PathBuf::from) else {
                bail!("package-profile needs --out\n{USAGE}")
            };
            profile_nvx::run(&profile_nvx::Opts {
                pins: pins.into_iter().map(PathBuf::from).collect(),
                out,
                spec: profile_nvx::ProfileSpec {
                    name: flag(args, "--name"),
                    version: flag(args, "--version"),
                },
                nvx: nvx_flags(args, "package-profile", false)?,
            })
        }
        Some("package-native-dep") => {
            if !has("--nvx") {
                bail!("package-native-dep writes only the .nvx form: pass --nvx\n{USAGE}")
            }
            let need = |n: &str| {
                flag(args, n)
                    .ok_or_else(|| anyhow::anyhow!("package-native-dep needs {n}\n{USAGE}"))
            };
            // the cdylib form: one `dist --cdylib` output (CP-012 EC packaging)
            if let Some(dist) = flag(args, "--dist") {
                return cdylib_nvx::run(
                    &root,
                    &cdylib_nvx::Opts {
                        name: need("--name")?,
                        dist: PathBuf::from(dist),
                        out: PathBuf::from(need("--out")?),
                        deployment_profile: flag(args, "--deployment-profile"),
                        nvx: nvx_flags(args, "package-native-dep --nvx", false)?,
                    },
                );
            }
            let sv = need("--security-version")?;
            native_nvx::run(&native_nvx::Opts {
                name: need("--name")?,
                lib: PathBuf::from(need("--lib")?),
                vendor_pins: PathBuf::from(need("--vendor-pins")?),
                release_json: PathBuf::from(need("--release-json")?),
                release_id: need("--release-id")?,
                version: need("--version")?,
                out: PathBuf::from(need("--out")?),
                trust_policy: PathBuf::from(need("--trust-policy")?),
                kernel_min: need("--kernel-min")?,
                security_version: sv
                    .parse()
                    .map_err(|_| anyhow::anyhow!("--security-version {sv:?} is not a u32"))?,
                license_spdx: need("--license")?,
            })
        }
        Some("package-runtime") => {
            if !has("--nvx") {
                bail!("package-runtime writes only the .nvx form: pass --nvx\n{USAGE}")
            }
            let need = |n: &str| {
                flag(args, n).ok_or_else(|| anyhow::anyhow!("package-runtime needs {n}\n{USAGE}"))
            };
            runtime_nvx::run(
                &root,
                &runtime_nvx::Opts {
                    component: need("--component")?,
                    arch: need("--arch")?,
                    tarball: PathBuf::from(need("--tarball")?),
                    out: PathBuf::from(need("--out")?),
                    nvx: nvx_flags(args, "package-runtime --nvx", false)?,
                },
            )
        }
        Some("verify-nvx") => {
            let need = |n: &str| {
                flag(args, n).ok_or_else(|| anyhow::anyhow!("verify-nvx needs {n}\n{USAGE}"))
            };
            let now = need("--now")?;
            provider_nvx::run_verify(&provider_nvx::VerifyOpts {
                nvx: PathBuf::from(need("--nvx")?),
                trust_policy: PathBuf::from(need("--trust-policy")?),
                platform: PathBuf::from(need("--platform")?),
                now_unix_s: now
                    .parse()
                    .map_err(|_| anyhow::anyhow!("--now {now:?} is not a whole number"))?,
                expected_digest: flag(args, "--expected-digest"),
            })
        }
        Some("package-console") => {
            let dir = |n: &str| flag(args, n).map(PathBuf::from);
            let (Some(dist), Some(out)) = (dir("--console"), dir("--out")) else {
                bail!("package-console needs --console and --out\n{USAGE}")
            };
            // SOURCE_DATE_EPOCH: the flag, else the environment; never the clock (a reproducible package)
            let Some(epoch) = flag(args, "--source-date-epoch")
                .or_else(|| std::env::var("SOURCE_DATE_EPOCH").ok())
            else {
                bail!("package-console needs --source-date-epoch N (or SOURCE_DATE_EPOCH)")
            };
            let source_date_epoch = epoch.parse().map_err(|_| {
                anyhow::anyhow!("--source-date-epoch {epoch:?} is not a whole number of seconds")
            })?;
            package_console::run(
                &root,
                &package_console::Opts {
                    dist,
                    out,
                    version: flag(args, "--version"),
                    source_date_epoch,
                },
            )
        }
        Some("dist-compare") => match (args.get(1), args.get(2)) {
            (Some(a), Some(b)) => {
                dist::run_compare(std::path::Path::new(a), std::path::Path::new(b))
            }
            _ => bail!("dist-compare needs two build records"),
        },
        Some("ci") => {
            // CT-WS-67: a step selection; an unknown name or both flags exit 2 with the valid names
            let only = ci::only_args(args)?;
            let mut select = ci::resolve(&only, has("--preflight"), has("--all"))?;
            if has("--preflight") {
                // XO ruling (b), 13 Nov 2026: a change to a manifest, the lockfile or the layer table also runs
                // check-layers, which the static set leaves out for its cost
                let base = flag(args, "--base").unwrap_or_else(|| "origin/main".into());
                let touched = ci::layers_touched(&ci::changed_files(&root, &base));
                if touched {
                    eprintln!(
                        "ci: --preflight adds check-layers: the change touches a Cargo.toml, Cargo.lock or \
                         schemas/workspace/layers.toml"
                    );
                }
                select = ci::with_layers(select, touched);
            }
            let select = ci::without(select, &ci::skip_args(args)?)?;
            ci::run(
                &root,
                &ci::Opts {
                    jobs: flag(args, "-j"),
                    base: flag(args, "--base"),
                    select,
                    full: has("--full"),
                    parallel: has("--parallel"),
                    nextest: has("--nextest"),
                },
            )
        }
        _ => {
            println!("{USAGE}");
            Ok(args.is_empty() || has("--help") || has("-h"))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: &str = "/trees/a/tools/xtask";
    const B: &str = "/trees/b/tools/xtask";

    /// A binary compiled in tree A and run by `cargo run` in tree B checks tree B (the #71 wrong-tree run).
    /// PRESERVE: the runtime tree wins. DENY: the compile-time tree is never chosen while a valid runtime value exists.
    /// Fallback: run directly (no runtime value), the binary uses its compile-time tree. `NV_STX_ROOT` overrides both.
    #[test]
    fn xtask_root_follows_the_running_tree() {
        let any = |_: &Path| true;
        let b = resolve_root(None, Some(PathBuf::from(B)), Path::new(A), any);
        assert_eq!(b, PathBuf::from("/trees/b"));
        assert_ne!(b, PathBuf::from("/trees/a"));
        assert_eq!(
            resolve_root(None, None, Path::new(A), any),
            PathBuf::from("/trees/a")
        );
        assert_eq!(
            resolve_root(
                Some(PathBuf::from("/explicit")),
                Some(PathBuf::from(B)),
                Path::new(A),
                any
            ),
            PathBuf::from("/explicit")
        );
    }

    /// A runtime `CARGO_MANIFEST_DIR` that is not an xtask crate (inherited from another package's `cargo run`) is
    /// ignored, so it cannot redirect the root.
    #[test]
    fn xtask_root_ignores_a_foreign_manifest_dir() {
        let only_xtask = |d: &Path| d.ends_with("tools/xtask");
        assert_eq!(
            resolve_root(
                None,
                Some(PathBuf::from("/trees/b/crates/other")),
                Path::new(A),
                only_xtask
            ),
            PathBuf::from("/trees/a")
        );
        assert_eq!(
            resolve_root(None, Some(PathBuf::from(B)), Path::new(A), only_xtask),
            PathBuf::from("/trees/b")
        );
    }

    /// The real predicate recognises this crate's own directory and refuses another crate's.
    #[test]
    fn is_xtask_dir_reads_the_manifest_name() {
        let here = Path::new(env!("CARGO_MANIFEST_DIR"));
        assert!(is_xtask_dir(here));
        let other = here.join("../../crates/nv-stx-errors");
        assert!(!is_xtask_dir(&other));
        assert!(!is_xtask_dir(Path::new("/nonexistent/dir")));
    }

    /// `package-profile`'s repeatable `--pin`: every value in order; DENY: a `--pin` with no value (last word, or
    /// followed by another flag). Without resources, `--memory-bytes` and `--cpu-milli` are neither needed nor read.
    #[test]
    fn repeatable_pins_and_the_profile_flags() {
        let a = |w: &[&str]| w.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        let args = a(&[
            "package-profile",
            "--pin",
            "x.nvx",
            "--out",
            "o",
            "--pin",
            "y.nvx",
        ]);
        assert_eq!(flags(&args, "--pin").unwrap(), ["x.nvx", "y.nvx"]);
        assert!(flags(&a(&["--pin"]), "--pin").is_err());
        assert!(flags(&a(&["--pin", "--out", "o"]), "--pin").is_err());
        assert!(flags(&a(&["--out", "o"]), "--pin").unwrap().is_empty());
        let nvx = a(&[
            "--trust-policy",
            "p.json",
            "--kernel-min",
            "5.15",
            "--security-version",
            "3",
            "--license",
            "MIT",
        ]);
        let o = nvx_flags(&nvx, "package-profile", false).unwrap();
        assert_eq!((o.memory_bytes, o.cpu_milli, o.security_version), (0, 0, 3));
        assert!(
            nvx_flags(&nvx, "package-service --nvx", true).is_err(),
            "PRESERVE: the role packagers still need --memory-bytes and --cpu-milli"
        );
    }
}
