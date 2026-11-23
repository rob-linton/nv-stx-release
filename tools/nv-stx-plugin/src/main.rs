//! `nv-stx-plugin`: nv-stx-plugin PDK CLI (new, test, dev, pack).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). Implemented so far: `pack --dist`, which packs one `cargo xtask dist` output
//! directory as an unsigned `dev-local` `.nvx` (WP-D1-05 task 3, SEAM-19 §3.14), and
//! `pack --dir <project> --target <t> --build-only`, which builds a plugin project
//! through the one build pipeline into a build record (WP-D1-06 task 4 slice 2b, `build.rs`, SEAM-01 0.15 INV-WS-56).
//! `pack --dir <project> --release --dist <dir> --trust-policy <f> --out <dir>` (S4.23 T2 P4, `pack.rs`) packs a
//! prebuilt dist output of the project as the unsigned release `.nvx` plus the `signing-request.json`
//! `tools/signing/nvx-sign.py` signs, through the request writer `cargo xtask package-provider --nvx` uses.
//! It never signs, never uses the network and never reads a key. `new` writes a project from the
//! `rust-multi-hook` template (WP-D1-06 task 1 slice 1, `scaffold.rs`). `test` runs the host unit suite and reports
//! the physical suite separately (WP-D1-06 task 2, `run.rs`). `dev --invoke <hook>` builds the project for the host and
//! calls one metadata gate on its worker under the local-development sandbox plan (WP-D1-07 slice 1, `dev.rs`; local
//! development, never isolation evidence). `dev --callback config.options` asks the worker's `#[callback]` for one page
//! of choices the same way, and `dev --callback config.validate` for its verdict on a candidate (WP-D2-02 task 3).
//! `core recover --inspect|--restart` inspects (read-only) or restarts a development card's core over SSH, inside
//! the session's `ssh_recovery` scope with the host key pinned (S2.12, WP-D1-12 tasks 1-4, `recover.rs`).
//! A non-run failure exits with its SEAM-20 §3.26 code through `failure.rs` (task 8); `test` exits with a run outcome.
#![forbid(unsafe_code)]

mod build;
mod check;
mod core_cmd;
mod dev;
mod dev_session;
mod failure;
mod pack;
mod recover;
mod run;
mod scaffold;

use failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_package::assemble::{DevPackOptions, DevPackage, DistInputs, dev_package_from_dist};
use nv_stx_package::{
    AdmissionMode, ArtifactWriter, Ceilings, InstallAuthority, PlatformFacts, VerificationPolicy,
    WriterFile, verify_slice,
};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: nv-stx-plugin new <name> [--template rust-multi-hook|async-worker] [--dir <parent>] \
[--sdk-path <nv-stx checkout>/crates/nv-stx-plugin-sdk]\n       \
nv-stx-plugin pack --dist <dir> --kind <artifact_kind> --class <execution_class> \
--kernel-min <major.minor> --memory-bytes <n> --cpu-milli <n> [--entry-kind tool|service|worker] \
[--development-only] [--security-version <n>] [--license <spdx>] [--out <file.nvx>] [--force]\n       \
nv-stx-plugin pack --dir <project> --check\n       \
nv-stx-plugin pack --dir <project> --target aarch64-unknown-linux-gnu --build-only [--builder-kind <k>] \
[--builder-image <id>] [--allow-cargo-offline] [-j <n>] [--deployment-profile bluefield|generic-host] \
[--source-revision <40-hex commit>, a `git archive` tree only]\n       \
nv-stx-plugin pack --dir <project> --target aarch64-unknown-linux-gnu --kernel-min <maj.min> --memory-bytes <n> \
--cpu-milli <n> [--security-version <n>] [--license <spdx>] [--out <file.nvx>] [--force] [build flags]\n       \
nv-stx-plugin pack --dir <project> --target aarch64-unknown-linux-gnu --release --dist <dist dir> \
--trust-policy <policy.json> --out <dir> --kernel-min <maj.min> --memory-bytes <n> --cpu-milli <n> \
--security-version <n> --license <spdx> [--deployment-profile bluefield|generic-host] [--force]\n       \
nv-stx-plugin test [--dir <project>] [--host-only]\n       \
nv-stx-plugin dev --invoke <hook> [--dir <project> | --worker <exe>] [--config <file.json>] \
[--meta <key>=<value>]... [--content-type <type>] \
[--bucket <b> --key <k> --size <n>, object.committed and object.pre-publish only] \
[--body <file>, object.committed only] [--webhook-destinations <file.toml>]\n       \
nv-stx-plugin dev --callback config.options --field <id> [--dir <project> | --worker <exe>] \
[--config <file.json>] [--dep <field>=<json>]... [--search <text>] [--cursor <c>] [--page-size <1-200>]\n       \
nv-stx-plugin dev --callback config.validate --field <id> --value <json> [--field <id> --value <json>]... \
[--dir <project> | --worker <exe>] [--config <file.json>] [--dep <field>=<json>]...\n       \
nv-stx-plugin dev --serve <socket> [--dir <project> | --worker <exe>] [--config <file.json>] \
[--webhook-destinations <file.toml>]\n       \
nv-stx-plugin dev --session <ds_…> --target <nd_…> --deploy <package.nvx> \
(--bucket <ns_…>/<bk_…> [--deadline-ms <1-30000>] [--config <file.json>] (--cluster-profile <p> | --cluster-endpoint <url> \
--cluster-ca-file <f> --cluster-token-file <f>), a plugin | --instance <name>, a provider) \
[--wait <s>] [--idempotency-key <key>] [--profile <p> | --endpoint <url> --pin <sha256:…> --token-file <f>] \
[--nv-stxctl <exe>]\n       \
nv-stx-plugin core bootstrap --package <core.nvx> [--deb <file>] --trust-policy <file.json> --host <h> \
--account <login> --known-hosts <file> --session <ds_…> [--profile <p> | --endpoint <url> --pin <sha256:…> \
--token-file <f>] [--nv-stxctl <exe>] [--ssh <exe>] [--ssh-keygen <exe>]\n       \
nv-stx-plugin core update --package <core.nvx> --target <nd_…> [--session <ds_…> [--idempotency-key <k>]] \
[--wait <seconds>] [console flags] [--nv-stxctl <exe>]\n       \
nv-stx-plugin core recover --session <ds_…> --card <nd_…> (--inspect | --restart) --ssh-host <host[:port]> \
--ssh-key-file <0600 path> [--profile <nv-stxctl profile>] [--nv-stxctl <path>] [--json]";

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
        vendor_linked_dependencies: Vec::new(),
    }
}

/// Parsed `new` arguments.
#[derive(Debug, PartialEq, Eq)]
struct NewArgs {
    name: String,
    template: String,
    dir: PathBuf,
    sdk_path: Option<PathBuf>,
}

/// `new <name> [--template rust-multi-hook|async-worker] [--dir <parent>]`; the name and the template are checked by
/// `scaffold::render`.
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
    let placement = scaffold::placement(&a.dir, sdk.as_ref())?;
    let files = scaffold::render(&a.name, &a.template, sdk.as_ref())?;
    // WP-D2-01 task 2: in a cargo workspace (the first-party plugins/) the project is a member: no own lockfile, pin
    // or git repository; the workspace's members and lockfile take it, or nothing is left behind
    if let scaffold::Placement::Member { workspace, sdk } = &placement {
        let inherit = scaffold::Inherit::of(workspace, sdk)?;
        let files = scaffold::as_member(files, &workspace.join(&a.name), sdk, inherit)?;
        let out = scaffold::write_project(workspace, &a.name, &files, |_| Ok(()))?;
        if let Err(e) = scaffold::join_workspace(workspace, &a.name, sdk) {
            let _ = std::fs::remove_dir_all(&out); // best effort; the error is what is reported
            return Err(e);
        }
        eprintln!(
            "nv-stx-plugin new: {} is a member of the cargo workspace {}; it uses that workspace's Cargo.lock and \
             rust-toolchain.toml, and is committed with the enclosing repository",
            out.display(),
            workspace.display()
        );
        if inherit.first_party {
            // check-layers places every first-party package in exactly one layer; that row and a CP number are
            // decisions under SEAM-01 that the tool does not make
            eprintln!(
                "nv-stx-plugin new: a first-party plugin also needs its row in schemas/workspace/layers.toml L6 \
                 (SEAM-01 §3.3) before cargo xtask check-layers passes, and `cp` in its [package.metadata.nv-stx] \
                 once a CP number is assigned"
            );
        }
        return Ok(out);
    }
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

/// SEAM-19 INV-DEP-51: a `core` artifact is installable only with exactly one `payload/*.deb` (the root updater's
/// `core_deb::check_core_deb`, core_update.rs), so a core package without one is refused here, before it is written,
/// rather than by the updater on the card. A dist output never carries the core `.deb`: `cargo xtask package-core
/// --nvx` builds the core `.nvx` from the agent, helper and ctl dist outputs.
fn require_core_payload<'a>(
    kind: nv_stx_package::manifest::ArtifactKind,
    paths: impl IntoIterator<Item = &'a str>,
) -> Result<(), Failure> {
    if kind != nv_stx_package::manifest::ArtifactKind::Core {
        return Ok(());
    }
    let debs = paths
        .into_iter()
        .filter(|p| p.starts_with("payload/") && p.ends_with(".deb"))
        .count();
    if debs == 1 {
        return Ok(());
    }
    Err(Failure::invalid(format!(
        "a core artifact carries exactly one payload/*.deb and this package has {debs}: the root updater would \
         refuse it; build the core .nvx with `cargo xtask package-core --nvx` (from the agent, helper and ctl dist \
         outputs; add `--development-only` for a dev or fault point core) instead of `pack --dist ... --kind core`"
    )))
}

/// Writes an assembled package after it passes the development-mode self-verify; returns (path, summary).
fn write_package(
    pkg: DevPackage,
    out: PathBuf,
    force: bool,
) -> Result<(PathBuf, serde_json::Value), Failure> {
    require_core_payload(
        pkg.manifest.artifact_kind,
        pkg.files.iter().map(|(p, _, _)| p.as_str()),
    )?;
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
        Some((verb, rest)) if verb == "pack" => match parse_pack(rest) {
            Err(e) => fail("pack", Failure::usage(e)),
            Ok(a) => match pack(&a) {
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
        // WP-D1-06 tasks 5-6 (SEAM-23 §3.19): the core bootstrap over pinned SSH and the core update over the channel
        // `core recover` has its own arm below: this guard must leave it out, or recover is never reached
        Some((verb, rest)) if verb == "core" && !rest.first().is_some_and(|w| w == "recover") => {
            let verb = format!("core {}", rest.first().map_or("", String::as_str));
            match core_cmd::parse_core(rest)
                .map_err(Failure::usage)
                .and_then(|c| match c {
                    core_cmd::CoreCmd::Bootstrap(a) => core_cmd::run_bootstrap(&a),
                    core_cmd::CoreCmd::Update(a) => core_cmd::run_update(&a),
                }) {
                Ok(out) => {
                    println!("{}", serde_json::to_string_pretty(&out).unwrap_or_default());
                    ExitCode::SUCCESS
                }
                Err(f) => fail(&verb, f),
            }
        }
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
        // WP-D1-06 task 3 (S2.6): attach to an existing PDK session and install through its D/deployments
        Some((verb, rest)) if verb == "dev" && dev_session::is_session(rest) => {
            match dev_session::parse(rest)
                .map_err(Failure::usage)
                .and_then(|a| dev_session::run(&a))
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
        // S2.12 (WP-D1-12 tasks 1-4): SSH/OS inspection or restart inside the session's ssh_recovery scope
        Some((verb, rest)) if verb == "core" && rest.first().is_some_and(|w| w == "recover") => {
            // the workstation clock only pre-checks the session's expiry; the console decides liveness itself when
            // the inspection is recorded, so this is not SEAM-06 trusted time
            #[allow(clippy::disallowed_methods)]
            let now_ms = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
            match recover::parse_recover(rest.get(1..).unwrap_or_default())
                .map_err(Failure::usage)
                .and_then(|mut a| {
                    a.nv_stxctl = a.nv_stxctl.or_else(|| std::env::var("NV_STX_CTL").ok());
                    recover::run_recover(&a, &mut recover::System, now_ms)
                }) {
                Ok(out) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&out.report).unwrap_or_default()
                    );
                    match out.failure {
                        None => ExitCode::SUCCESS,
                        Some(f) => {
                            eprintln!("nv-stx-plugin core recover: {f}");
                            ExitCode::from(f.exit())
                        }
                    }
                }
                Err(f) => fail("core recover", f),
            }
        }
        _ => fail(
            "",
            Failure::usage(
                "the verbs are `new`, `pack`, `test`, `dev --invoke`/`dev --callback`/`dev --serve` and \
                 `core recover --inspect|--restart`",
            ),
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

    /// SEAM-19 INV-DEP-51: a core package needs exactly one payload/*.deb (the root updater's rule).
    #[test]
    fn a_core_package_without_exactly_one_payload_deb_is_refused() {
        use nv_stx_package::manifest::ArtifactKind;
        // DENY: what `pack --dist ... --kind core` assembles (the binary and share/*, no payload)
        let dist = [
            "bin/nv-stx-agent",
            "share/build-record.v1.json",
            "share/sbom.cdx.json",
        ];
        let e = require_core_payload(ArtifactKind::Core, dist).unwrap_err();
        assert!(
            e.to_string().contains("cargo xtask package-core --nvx")
                && e.to_string().contains("has 0"),
            "{e}"
        );
        // DENY: two debs are as wrong as none
        let two = ["payload/a.deb", "payload/b.deb"];
        assert!(require_core_payload(ArtifactKind::Core, two).is_err());
        // ALLOW: a package-core-style layout, one payload deb beside the share files
        let core = [
            "payload/nv-stx-core_0.1.0_arm64.deb",
            "share/build-record.v1.json",
        ];
        require_core_payload(ArtifactKind::Core, core).unwrap();
        // ALLOW: every other kind keeps packing a dist output unchanged
        require_core_payload(ArtifactKind::ManagementService, dist).unwrap();
        require_core_payload(ArtifactKind::Plugin, dist).unwrap();
    }
}
