//! `nv-stx-plugin`: nv-stx-plugin PDK CLI (new, test, dev, pack).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). Implemented so far: `pack --dist`, which packs one `cargo xtask dist` output
//! directory as an unsigned `dev-local` `.nvx` (WP-D1-05 task 3, SEAM-19 §3.14), and `pack --debug-tool`, which packs
//! one `offcard_build.py debug-tool` output (GDB `gdbserver`) as a development-only `debug-tool` `.nvx` (WP-D1-05
//! task 5, SEAM-19 0.11), and `pack --dir <project> --target <t> --build-only`, which builds a plugin project
//! through the one build pipeline into a build record (WP-D1-06 task 4 slice 2b, `build.rs`, SEAM-01 0.15 INV-WS-56).
//! It never signs, never uses the network and never reads a key. `new` writes a project from the
//! `rust-multi-hook` template (WP-D1-06 task 1 slice 1, `scaffold.rs`). `test` runs the host unit suite and reports
//! the physical suite separately (WP-D1-06 task 2, `run.rs`). `dev --invoke <hook>` builds the project for the host and
//! calls one metadata gate on its worker under the local-development sandbox plan (WP-D1-07 slice 1, `dev.rs`; local
//! development, never isolation evidence).
//! A non-run failure exits with its SEAM-20 §3.26 code through `failure.rs` (task 8); `test` exits with a run outcome.
#![forbid(unsafe_code)]

mod build;
mod check;
mod dev;
mod failure;
mod pack;
mod run;
mod scaffold;

use failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_package::assemble::{
    DEBUG_TOOL_NAME, DebugToolInputs, DebugToolOptions, DevPackOptions, DevPackage, DistInputs,
    dev_package_from_debug_tool, dev_package_from_dist,
};
use nv_stx_package::{
    AdmissionMode, ArtifactWriter, Ceilings, InstallAuthority, PlatformFacts, VerificationPolicy,
    WriterFile, verify_slice,
};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: nv-stx-plugin new <name> [--template rust-multi-hook] [--dir <parent>] \
[--sdk-path <nv-stx checkout>/crates/nv-stx-plugin-sdk]\n       \
nv-stx-plugin pack --dist <dir> --kind <artifact_kind> --class <execution_class> \
--kernel-min <major.minor> --memory-bytes <n> --cpu-milli <n> [--entry-kind tool|service|worker] \
[--development-only] [--security-version <n>] [--license <spdx>] [--out <file.nvx>] [--force]\n       \
nv-stx-plugin pack --debug-tool <offcard_build debug-tool build dir> --kernel-min <major.minor> \
--memory-bytes <n> --cpu-milli <n> [--security-version <n>] [--out <file.nvx>] [--force]\n       \
nv-stx-plugin pack --dir <project> --check\n       \
nv-stx-plugin pack --dir <project> --target aarch64-unknown-linux-gnu --build-only [--builder-kind <k>] \
[--builder-image <id>] [--allow-cargo-offline] [-j <n>]\n       \
nv-stx-plugin pack --dir <project> --target aarch64-unknown-linux-gnu --kernel-min <maj.min> --memory-bytes <n> \
--cpu-milli <n> [--security-version <n>] [--license <spdx>] [--out <file.nvx>] [--force] [build flags]\n       \
nv-stx-plugin test [--dir <project>] [--host-only]\n       \
nv-stx-plugin dev --invoke <hook> [--dir <project> | --worker <exe>] [--meta <key>=<value>]... \
[--content-type <type>] [--bucket <b> --key <k> --size <n>, object.committed only]\n       \
nv-stx-plugin dev --serve <socket> [--dir <project> | --worker <exe>]";

/// Parsed `pack` arguments.
#[derive(Debug, PartialEq, Eq)]
struct PackArgs {
    dist: PathBuf,
    out: Option<PathBuf>,
    force: bool,
    opts: DevPackOptionsEq,
}

/// `DevPackOptions` fields, comparable in tests.
#[derive(Debug, PartialEq, Eq, Clone)]
struct DevPackOptionsEq {
    kind: String,
    class: String,
    entry_kind: String,
    kernel_min: String,
    memory_bytes: u64,
    cpu_milli: u64,
    security_version: u32,
    license: String,
    development_only: bool,
}

impl DevPackOptionsEq {
    fn to_options(&self) -> DevPackOptions {
        DevPackOptions {
            artifact_kind: self.kind.clone(),
            execution_class: self.class.clone(),
            entry_kind: self.entry_kind.clone(),
            kernel_min: self.kernel_min.clone(),
            memory_bytes: self.memory_bytes,
            cpu_milli: self.cpu_milli,
            security_version: self.security_version,
            license_spdx: self.license.clone(),
            force_development_only: self.development_only,
        }
    }
}

fn kernel_ok(s: &str) -> bool {
    let mut it = s.split('.');
    let ok = |p: Option<&str>| {
        p.is_some_and(|p| (1..=3).contains(&p.len()) && p.bytes().all(|b| b.is_ascii_digit()))
    };
    ok(it.next()) && ok(it.next()) && it.next().is_none()
}

/// Parses `pack` arguments; every value flag needs a value, unknown flags and missing required flags are refused.
fn parse_pack(args: &[String]) -> Result<PackArgs, String> {
    let mut m: BTreeMap<&str, String> = BTreeMap::new();
    let (mut dev_only, mut force) = (false, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--development-only" => dev_only = true,
            "--force" => force = true,
            flag @ ("--dist" | "--kind" | "--class" | "--kernel-min" | "--memory-bytes"
            | "--cpu-milli" | "--entry-kind" | "--security-version" | "--license"
            | "--out") => {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if m.insert(flag, v.clone()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("{k} is required"));
    let num = |k: &str| -> Result<u64, String> {
        req(k)?
            .parse::<u64>()
            .map_err(|_| format!("{k} must be a non-negative integer"))
    };
    let kernel_min = req("--kernel-min")?;
    if !kernel_ok(&kernel_min) {
        return Err("--kernel-min must be major.minor, e.g. 6.8".into());
    }
    let entry_kind = m
        .get("--entry-kind")
        .cloned()
        .unwrap_or_else(|| "tool".into());
    if !["tool", "service", "worker"].contains(&entry_kind.as_str()) {
        return Err("--entry-kind must be tool, service or worker".into());
    }
    let security_version = match m.get("--security-version") {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| "--security-version must be a u32".to_string())?,
        None => 0,
    };
    Ok(PackArgs {
        dist: PathBuf::from(req("--dist")?),
        out: m.get("--out").map(PathBuf::from),
        force,
        opts: DevPackOptionsEq {
            kind: req("--kind")?,
            class: req("--class")?,
            entry_kind,
            kernel_min,
            memory_bytes: num("--memory-bytes")?,
            cpu_milli: num("--cpu-milli")?,
            security_version,
            license: m
                .get("--license")
                .cloned()
                .unwrap_or_else(|| "LicenseRef-nv-stx-development".into()),
            development_only: dev_only,
        },
    })
}

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, Failure> {
    let p = dir.join(name);
    std::fs::read(&p).map_err(|e| Failure::io(&p, &e))
}

/// The platform the self-verify checks against: exactly the declared target (circular on purpose; the independent
/// reference against a real card's facts is the oracle for the target checks, see the WP-D1-05 task 3 note).
fn declared_platform(m: &nv_stx_package::ArtifactManifest) -> PlatformFacts {
    let t = &m.target;
    // the declared profile's node: a BlueField names a card (the first declared one, or a stand-in, since an empty
    // `cards` list admits every card); a generic host names its triple's host class (SEAM-19 0.16 §3.28.2)
    let profile = t.deployment_profile.unwrap_or_default();
    let (card, host_class) = match profile {
        nv_stx_package::DeploymentProfile::Bluefield => (
            t.cards
                .first()
                .cloned()
                .unwrap_or_else(|| "declared-target".to_owned()),
            None,
        ),
        nv_stx_package::DeploymentProfile::GenericHost => (
            String::new(),
            nv_stx_package::TargetTriple::parse(&t.triple)
                .map(|tr| tr.generic_host_class().to_owned()),
        ),
    };
    PlatformFacts {
        deployment_profile: profile,
        host_class,
        triple: t.triple.clone(),
        cpu_features: t.cpu_features.clone(),
        glibc: t.glibc_max.clone(),
        kernel: t.kernel_min.clone(),
        os: String::new(),
        bsp: String::new(),
        doca: None,
        card,
        // the declared ABIs, like every other field here (a plugin declares `worker_rpc`; core artifacts declare none)
        installed_abis: m
            .abi
            .declared()
            .into_iter()
            .map(|(k, v)| (k.to_owned(), vec![v.to_owned()]))
            .collect(),
        installed_dependencies: Vec::new(),
    }
}

/// Parsed `pack --debug-tool` arguments (WP-D1-05 task 5, SEAM-19 0.11). Kind, class, entry kind, licence and
/// `development_only` are fixed by the §3.14 `debug-tool` content rule, so their flags are refused here.
#[derive(Debug, PartialEq, Eq)]
struct DebugToolArgs {
    dir: PathBuf,
    out: Option<PathBuf>,
    force: bool,
    kernel_min: String,
    memory_bytes: u64,
    cpu_milli: u64,
    security_version: u32,
}

/// One `pack` invocation: a `cargo xtask dist` output, or an `offcard_build.py debug-tool` output.
#[derive(Debug, PartialEq, Eq)]
enum PackCmd {
    Dist(PackArgs),
    DebugTool(DebugToolArgs),
}

/// `pack --debug-tool <dir>` parsing; `--dist` and every flag the content rule fixes are unknown here.
fn parse_debug_tool(args: &[String]) -> Result<DebugToolArgs, String> {
    let mut m: BTreeMap<&str, String> = BTreeMap::new();
    let mut force = false;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--force" => force = true,
            flag @ ("--debug-tool" | "--kernel-min" | "--memory-bytes" | "--cpu-milli"
            | "--security-version" | "--out") => {
                let v = it.next().ok_or_else(|| format!("{flag} needs a value"))?;
                if m.insert(flag, v.clone()).is_some() {
                    return Err(format!("{flag} given twice"));
                }
            }
            other => {
                return Err(format!(
                    "unknown argument {other:?} for --debug-tool (kind, class, entry kind, licence and \
                     development_only are fixed by the debug-tool content rule)"
                ));
            }
        }
    }
    let req = |k: &str| m.get(k).cloned().ok_or_else(|| format!("{k} is required"));
    let num = |k: &str| -> Result<u64, String> {
        req(k)?
            .parse::<u64>()
            .map_err(|_| format!("{k} must be a non-negative integer"))
    };
    let kernel_min = req("--kernel-min")?;
    if !kernel_ok(&kernel_min) {
        return Err("--kernel-min must be major.minor, e.g. 6.8".into());
    }
    let security_version = match m.get("--security-version") {
        Some(s) => s
            .parse::<u32>()
            .map_err(|_| "--security-version must be a u32".to_string())?,
        None => 0,
    };
    Ok(DebugToolArgs {
        dir: PathBuf::from(req("--debug-tool")?),
        out: m.get("--out").map(PathBuf::from),
        force,
        kernel_min,
        memory_bytes: num("--memory-bytes")?,
        cpu_milli: num("--cpu-milli")?,
        security_version,
    })
}

/// `pack` parsing: `--debug-tool` selects the debug-tool form, otherwise the `--dist` form.
fn parse_cmd(args: &[String]) -> Result<PackCmd, String> {
    if args.iter().any(|a| a == "--debug-tool") {
        parse_debug_tool(args).map(PackCmd::DebugTool)
    } else {
        parse_pack(args).map(PackCmd::Dist)
    }
}

/// Packs and self-verifies one `offcard_build.py debug-tool` output: `<dir>/out/gdbserver`, `<dir>/build-note.json`
/// and `<dir>/recipe.json` (the recipe bytes the builder used, read from git at `recipe_revision`).
fn pack_debug_tool(a: &DebugToolArgs) -> Result<(PathBuf, serde_json::Value), Failure> {
    let (binary, note, recipe) = (
        read(&a.dir.join("out"), DEBUG_TOOL_NAME)?,
        read(&a.dir, "build-note.json")?,
        read(&a.dir, "recipe.json")?,
    );
    let pkg = dev_package_from_debug_tool(
        &DebugToolInputs {
            binary: &binary,
            build_note: &note,
            recipe: &recipe,
        },
        &DebugToolOptions {
            kernel_min: a.kernel_min.clone(),
            memory_bytes: a.memory_bytes,
            cpu_milli: a.cpu_milli,
            security_version: a.security_version,
        },
    )
    .map_err(|e| Failure::invalid(e.to_string()))?;
    let out = a
        .out
        .clone()
        .unwrap_or_else(|| a.dir.join(format!("{DEBUG_TOOL_NAME}.nvx")));
    write_package(pkg, out, a.force)
}

/// Parsed `new` arguments.
#[derive(Debug, PartialEq, Eq)]
struct NewArgs {
    name: String,
    template: String,
    dir: PathBuf,
    sdk_path: Option<PathBuf>,
}

/// `new <name> [--template rust-multi-hook] [--dir <parent>]`; the name is checked by `scaffold::render`.
fn parse_new(args: &[String]) -> Result<NewArgs, String> {
    let mut it = args.iter();
    let name = it
        .next()
        .filter(|n| !n.starts_with("--"))
        .ok_or("new needs a plugin name")?
        .clone();
    let (mut template, mut dir, mut sdk_path) = (None, None, None);
    while let Some(a) = it.next() {
        let slot = match a.as_str() {
            "--template" => &mut template,
            "--dir" => &mut dir,
            "--sdk-path" => &mut sdk_path,
            other => return Err(format!("unknown argument {other:?}")),
        };
        let v = it.next().ok_or_else(|| format!("{a} needs a value"))?;
        if slot.replace(v.clone()).is_some() {
            return Err(format!("{a} given twice"));
        }
    }
    Ok(NewArgs {
        name,
        template: template.unwrap_or_else(|| scaffold::TEMPLATE.to_owned()),
        dir: PathBuf::from(dir.unwrap_or_else(|| ".".to_owned())),
        sdk_path: sdk_path.map(PathBuf::from),
    })
}

/// `new`: checks the SDK path (when given) before anything is written, renders, writes, and with `--sdk-path` locks
/// the project offline against the checkout's root lock before the final rename.
#[allow(clippy::print_stderr)] // the one-line note that no lockfile was written
fn new_project(a: &NewArgs) -> Result<PathBuf, Failure> {
    let sdk = a
        .sdk_path
        .as_deref()
        .map(scaffold::SdkPath::check)
        .transpose()?;
    let files = scaffold::render(&a.name, &a.template, sdk.as_ref())?;
    let out = scaffold::write_project(&a.dir, &a.name, &files, |tmp| match &sdk {
        Some(s) => scaffold::lock_project(tmp, &a.name, s),
        None => Ok(()),
    })?;
    if sdk.is_none() {
        eprintln!(
            "nv-stx-plugin new: no Cargo.lock written (the SDK is not on a registry yet); pass --sdk-path \
             <nv-stx checkout>/crates/nv-stx-plugin-sdk to lock the project offline"
        );
    }
    // Q3: the project is a git repository with its first commit, or the author is told what to run
    if let Err(note) = scaffold::git_init(&out, &a.name) {
        eprintln!(
            "nv-stx-plugin new: {note}; `pack` refuses the project until it is a git repository with a commit \
             and no uncommitted or untracked files"
        );
    }
    Ok(out)
}

/// Packs and self-verifies; returns (output path, summary JSON). A refusal carries its SEAM-20 kind (`failure.rs`).
fn pack(a: &PackArgs) -> Result<(PathBuf, serde_json::Value), Failure> {
    let artifact = a
        .dist
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| Failure::usage("--dist must name the artifact directory"))?
        .to_owned();
    let (binary, record, sbom, inventory) = (
        read(&a.dist, &artifact)?,
        read(&a.dist, "build-record.v1.json")?,
        read(&a.dist, "sbom.cdx.json")?,
        read(&a.dist, "unsafe-inventory.json")?,
    );
    let inputs = DistInputs {
        artifact: &artifact,
        binary: &binary,
        build_record: &record,
        sbom: &sbom,
        unsafe_inventory: &inventory,
    };
    // an AssembleError: the inputs exist but do not bind or are malformed
    let pkg = dev_package_from_dist(&inputs, &a.opts.to_options())
        .map_err(|e| Failure::invalid(e.to_string()))?;
    let out = a
        .out
        .clone()
        .unwrap_or_else(|| a.dist.with_file_name(format!("{artifact}.nvx")));
    write_package(pkg, out, a.force)
}

/// Writes an assembled package after it passes the development-mode self-verify; returns (path, summary).
fn write_package(
    pkg: DevPackage,
    out: PathBuf,
    force: bool,
) -> Result<(PathBuf, serde_json::Value), Failure> {
    let files: Vec<WriterFile<'_>> = pkg
        .files
        .iter()
        .map(|(path, mode, bytes)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: bytes,
        })
        .collect();
    // the writer refuses package content that does not satisfy the container rules
    let writer = ArtifactWriter::new(pkg.manifest, files)
        .map_err(|e| Failure::invalid(format!("writer: {e}")))?;
    let mut bytes = Vec::new();
    writer
        .write_to(&mut bytes, &[])
        .map_err(|e| Failure::invalid(format!("writer: {e}")))?;
    let digest = writer.artifact_digest();
    // self-verify before anything is written: steps 2-4 (layout, manifest, digest, build-record binding) are real
    let pf = declared_platform(writer.manifest());
    // SEAM-16 OD-EXT-34: the development self-check verifies as the node administrator would, against the interim
    // node ceilings (the capability registry and the §3.30 sandbox maxima); a registry that cannot load refuses
    let ceilings = Ceilings::interim_node()
        .map_err(|e| Failure::internal(format!("capability registry: {e}")))?;
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::MIN,
        },
        trust: None,
        platform: &pf,
        // the declared platform stands in for the node, its installed ABIs the artifact's own declared ones; the
        // node's agent re-checks step 6 against its own basis (ruling R2)
        abi_basis: nv_stx_package::AbiBasis::InstalledHost,
        staging_budget_bytes: u64::MAX,
        expected_digest: Some(digest),
        now_unix_s: None,
        install_authority: InstallAuthority::Node,
        ceilings: Some(&ceilings),
    };
    // a refusal takes its code's registered kind, never a hand-picked exit (failure.rs)
    let verified = verify_slice(&bytes, &policy).map_err(|e| Failure::self_verify(&e))?;
    let m = writer.manifest();
    if out.exists() && !force {
        return Err(Failure::new(
            ErrorKind::AlreadyExists,
            format!("{} exists (pass --force to replace it)", out.display()),
        ));
    }
    let tmp = out.with_extension("nvx.tmp");
    // a missing `--out` directory surfaces here as NotFound
    std::fs::write(&tmp, &bytes).map_err(|e| Failure::io(&tmp, &e))?;
    std::fs::rename(&tmp, &out).map_err(|e| Failure::io(&out, &e))?;
    let summary = serde_json::json!({
        "artifact_digest": verified.artifact_digest.to_string(),
        "name": m.name, "version": m.version, "release_id": m.release_id,
        "publisher": nv_stx_package::assemble::DEV_PUBLISHER,
        "development_only": pkg.development_only,
        "signature_status": verified.signature_status.as_str(),
        "size_bytes": bytes.len(),
        "nvx": out.display().to_string(),
    });
    let sidecar = PathBuf::from(format!("{}.json", out.display()));
    // the sidecar records the artifact digest (task 3): a failure is reported, never written as an empty file
    let sidecar_bytes = serde_json::to_vec_pretty(&summary)
        .map_err(|e| Failure::internal(format!("summary: {e}")))?;
    std::fs::write(&sidecar, sidecar_bytes).map_err(|e| Failure::io(&sidecar, &e))?;
    Ok((out, summary))
}

#[allow(clippy::print_stdout, clippy::print_stderr)] // CLI report
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    // SEAM-20 INV-ERR-01: a failure always exits with its §3.26 code (never 0); usage failures also print the usage
    let fail = |verb: &str, f: Failure| {
        let sep = if verb.is_empty() { "" } else { " " };
        eprintln!("nv-stx-plugin{sep}{verb}: {f}");
        if f.kind == ErrorKind::InvalidArgument {
            eprintln!("{USAGE}");
        }
        ExitCode::from(f.exit())
    };
    match args.split_first() {
        Some((verb, rest)) if verb == "new" => {
            match parse_new(rest)
                .map_err(Failure::usage)
                .and_then(|a| new_project(&a))
            {
                Ok(dir) => {
                    println!("{}", dir.display());
                    ExitCode::SUCCESS
                }
                Err(f) => fail("new", f),
            }
        }
        // WP-D1-06 task 4 slice 2b: a plugin project through the one build pipeline (SEAM-01 INV-WS-56)
        // WP-D1-06 task 4 slice 1: the author manifest to the `extension` object, every pre-build check, no write
        Some((verb, rest)) if verb == "pack" && rest.iter().any(|a| a == "--check") => {
            match check::parse_check(rest)
                .map_err(Failure::usage)
                .and_then(|a| check::run_check(&a))
            {
                Ok(out) => {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(f) => fail("pack", f),
            }
        }
        Some((verb, rest)) if verb == "pack" && rest.iter().any(|a| a == "--dir") => {
            // WP-D1-06 task 4 slice 3: without --build-only, the package itself (pack.rs)
            match pack::parse_pack(rest)
                .map_err(Failure::usage)
                .and_then(|(b, o)| match o {
                    None => build::run_build(&b),
                    Some(o) => pack::run_pack(&b, &o),
                }) {
                Ok(summary) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(f) => fail("pack", f),
            }
        }
        Some((verb, rest)) if verb == "pack" => match parse_cmd(rest) {
            Err(e) => fail("pack", Failure::usage(e)),
            Ok(cmd) => match match &cmd {
                PackCmd::Dist(a) => pack(a),
                PackCmd::DebugTool(a) => pack_debug_tool(a),
            } {
                Ok((_, summary)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(f) => fail("pack", f),
            },
        },
        // a run command: before a suite starts the nv-stxctl table, after it a run outcome (SEAM-20 §3.26, 0.6)
        Some((verb, rest)) if verb == "test" => {
            match run::parse_test(rest)
                .map_err(Failure::usage)
                .and_then(|a| run::run_test(&a))
            {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report.json).unwrap_or_default()
                    );
                    if let Some(t) = report.stderr_tail.filter(|t| !t.trim().is_empty()) {
                        eprintln!("nv-stx-plugin test: cargo output (last part):\n{t}");
                    }
                    ExitCode::from(report.exit)
                }
                Err(f) => fail("test", f),
            }
        }
        // WP-D1-07 slice 1: one gate on the project's worker; slice 2: `--serve`, the bed's put.admit provider. Local
        // development, never isolation evidence
        Some((verb, rest)) if verb == "dev" => {
            eprintln!(
                "nv-stx-plugin dev: {}",
                nv_stx_extension::sandbox::local_dev::LOCAL_DEV_LABEL
            );
            match dev::parse_dev(rest)
                .map_err(Failure::usage)
                .and_then(|a| dev::run_dev(&a))
            {
                Ok(report) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&report).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(f) => fail("dev", f),
            }
        }
        _ => fail(
            "",
            Failure::usage("the verbs are `new`, `pack`, `test` and `dev --invoke`/`dev --serve`"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(s: &[&str]) -> Vec<String> {
        s.iter().map(|x| (*x).to_owned()).collect()
    }

    const OK: &[&str] = &[
        "--dist",
        "/d/nv-stxctl",
        "--kind",
        "core",
        "--class",
        "core",
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "1048576",
        "--cpu-milli",
        "100",
    ];

    /// `OK` with `flag` set to `value` (replaced when `OK` has it, appended otherwise).
    fn with(flag: &str, value: &str) -> Vec<String> {
        let mut a = v(OK);
        match a.iter().position(|x| x == flag) {
            Some(i) => a[i + 1] = value.to_owned(),
            None => a.extend(v(&[flag, value])),
        }
        a
    }

    #[test]
    fn accepts_the_required_set_with_defaults() {
        let a = parse_pack(&v(OK)).unwrap();
        assert_eq!(a.dist, PathBuf::from("/d/nv-stxctl"));
        assert_eq!(a.opts.entry_kind, "tool");
        assert_eq!(a.opts.security_version, 0);
        assert_eq!(a.opts.license, "LicenseRef-nv-stx-development");
        assert!(!a.opts.development_only && !a.force && a.out.is_none());
    }

    #[test]
    fn refuses_missing_unknown_duplicate_and_malformed() {
        for drop in [
            "--dist",
            "--kind",
            "--class",
            "--kernel-min",
            "--memory-bytes",
            "--cpu-milli",
        ] {
            let i = OK.iter().position(|x| *x == drop).unwrap();
            let mut a = v(OK);
            a.drain(i..i + 2);
            assert!(parse_pack(&a).unwrap_err().contains(drop), "{drop}");
        }
        let mut a = v(OK);
        a.push("--sign".into());
        assert!(parse_pack(&a).is_err());
        let mut a = v(OK);
        a.extend(v(&["--kind", "core"]));
        assert!(parse_pack(&a).unwrap_err().contains("twice"));
        for (flag, bad) in [
            ("--kernel-min", "6"),
            ("--kernel-min", "6.8.0"),
            ("--memory-bytes", "-1"),
            ("--entry-kind", "daemon"),
            ("--security-version", "x"),
        ] {
            assert!(parse_pack(&with(flag, bad)).is_err(), "{flag} {bad}");
        }
        // paired positives for the same flags
        for (flag, good) in [
            ("--kernel-min", "5.15"),
            ("--entry-kind", "service"),
            ("--security-version", "7"),
        ] {
            assert!(parse_pack(&with(flag, good)).is_ok(), "{flag} {good}");
        }
        let mut a = v(OK);
        a.pop();
        assert!(parse_pack(&a).unwrap_err().contains("--cpu-milli"));
    }

    const DBG: &[&str] = &[
        "--debug-tool",
        "/s/debug-tools/b1",
        "--kernel-min",
        "6.8",
        "--memory-bytes",
        "67108864",
        "--cpu-milli",
        "500",
    ];

    #[test]
    fn debug_tool_form_parses_and_fixes_what_the_content_rule_fixes() {
        let PackCmd::DebugTool(a) = parse_cmd(&v(DBG)).unwrap() else {
            panic!("--debug-tool selects the debug-tool form");
        };
        assert_eq!(a.dir, PathBuf::from("/s/debug-tools/b1"));
        assert_eq!(
            (a.security_version, a.force, a.out.is_none()),
            (0, false, true)
        );
        // the --dist form is unchanged
        assert!(matches!(parse_cmd(&v(OK)).unwrap(), PackCmd::Dist(_)));
        // refused: with --dist, with a flag the content rule fixes, or without a required flag
        for extra in [
            &["--dist", "/d/x"][..],
            &["--kind", "core"],
            &["--class", "core"],
            &["--entry-kind", "service"],
            &["--license", "MIT"],
            &["--development-only"],
        ] {
            let mut a = v(DBG);
            a.extend(v(extra));
            assert!(parse_cmd(&a).is_err(), "{extra:?}");
        }
        for drop in ["--kernel-min", "--memory-bytes", "--cpu-milli"] {
            let i = DBG.iter().position(|x| *x == drop).unwrap();
            let mut a = v(DBG);
            a.drain(i..i + 2);
            assert!(parse_cmd(&a).unwrap_err().contains(drop), "{drop}");
        }
    }
}
