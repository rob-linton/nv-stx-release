//! `nv-stx-plugin`: nv-stx-plugin PDK CLI (new, test, dev, pack).
//!
//! Skeleton created by WP-M0-02 (SEAM-01 §3.1-§3.2). Contract: SEAM-01 (crate boundary rules only; the code implements
//! the seams in `seams-consumed`). Implemented so far: `pack --dist`, which packs one `cargo xtask dist` output
//! directory as an unsigned `dev-local` `.nvx` (WP-D1-05 task 3, SEAM-19 §3.14). It never signs, never uses the
//! network and never reads a key. The other verbs arrive with WP-D1-06.
#![forbid(unsafe_code)]

use nv_stx_package::assemble::{DevPackOptions, DistInputs, dev_package_from_dist};
use nv_stx_package::{
    AdmissionMode, ArtifactWriter, PlatformFacts, VerificationPolicy, WriterFile, verify_slice,
};
use std::collections::BTreeMap;
use std::num::NonZeroU64;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

const USAGE: &str = "usage: nv-stx-plugin pack --dist <dir> --kind <artifact_kind> --class <execution_class> \
--kernel-min <major.minor> --memory-bytes <n> --cpu-milli <n> [--entry-kind tool|service|worker] \
[--development-only] [--security-version <n>] [--license <spdx>] [--out <file.nvx>] [--force]";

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

fn read(dir: &Path, name: &str) -> Result<Vec<u8>, String> {
    std::fs::read(dir.join(name)).map_err(|e| format!("{}: {e}", dir.join(name).display()))
}

/// The platform the self-verify checks against: exactly the declared target (circular on purpose; the independent
/// reference against a real card's facts is the oracle for the target checks, see the WP-D1-05 task 3 note).
fn declared_platform(m: &nv_stx_package::ArtifactManifest) -> PlatformFacts {
    let t = &m.target;
    PlatformFacts {
        triple: t.triple.clone(),
        cpu_features: t.cpu_features.clone(),
        glibc: t.glibc_max.clone(),
        kernel: t.kernel_min.clone(),
        os: String::new(),
        bsp: String::new(),
        doca: None,
        card: String::new(),
        installed_abis: BTreeMap::new(),
        installed_dependencies: Vec::new(),
    }
}

/// Packs and self-verifies; returns (output path, summary JSON). Exit code 1 on any refusal.
fn pack(a: &PackArgs) -> Result<(PathBuf, serde_json::Value), String> {
    let artifact = a
        .dist
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or("--dist must name the artifact directory")?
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
    let pkg = dev_package_from_dist(&inputs, &a.opts.to_options()).map_err(|e| e.to_string())?;
    let files: Vec<WriterFile<'_>> = pkg
        .files
        .iter()
        .map(|(path, mode, bytes)| WriterFile {
            path: path.clone(),
            mode: *mode,
            source: bytes,
        })
        .collect();
    let writer = ArtifactWriter::new(pkg.manifest, files).map_err(|e| format!("writer: {e}"))?;
    let mut bytes = Vec::new();
    writer
        .write_to(&mut bytes, &[])
        .map_err(|e| format!("writer: {e}"))?;
    let digest = writer.artifact_digest();
    // self-verify before anything is written: steps 2-4 (layout, manifest, digest, build-record binding) are real
    let pf = declared_platform(writer.manifest());
    let policy = VerificationPolicy {
        mode: AdmissionMode::Development {
            epoch: NonZeroU64::MIN,
        },
        trust: None,
        platform: &pf,
        staging_budget_bytes: u64::MAX,
        expected_digest: Some(digest),
        now_unix_s: None,
    };
    let verified = verify_slice(&bytes, &policy)
        .map_err(|e| format!("self-verify refused the package: {e}"))?;
    let m = writer.manifest();
    let out = a
        .out
        .clone()
        .unwrap_or_else(|| a.dist.with_file_name(format!("{artifact}.nvx")));
    if out.exists() && !a.force {
        return Err(format!(
            "{} exists (pass --force to replace it)",
            out.display()
        ));
    }
    let tmp = out.with_extension("nvx.tmp");
    std::fs::write(&tmp, &bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &out).map_err(|e| format!("{}: {e}", out.display()))?;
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
    let sidecar_bytes = serde_json::to_vec_pretty(&summary).map_err(|e| format!("summary: {e}"))?;
    std::fs::write(&sidecar, sidecar_bytes).map_err(|e| format!("{}: {e}", sidecar.display()))?;
    Ok((out, summary))
}

#[allow(clippy::print_stdout, clippy::print_stderr)] // CLI report
fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.split_first() {
        Some((verb, rest)) if verb == "pack" => match parse_pack(rest) {
            Err(e) => {
                eprintln!("nv-stx-plugin: {e}\n{USAGE}");
                ExitCode::from(2)
            }
            Ok(a) => match pack(&a) {
                Ok((_, summary)) => {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&summary).unwrap_or_default()
                    );
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("nv-stx-plugin pack: {e}");
                    ExitCode::from(1)
                }
            },
        },
        _ => {
            eprintln!(
                "{USAGE}\n(only `pack --dist` exists so far; new, test and dev arrive with WP-D1-06)"
            );
            ExitCode::from(2)
        }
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
}
