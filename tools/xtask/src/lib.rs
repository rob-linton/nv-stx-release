//! `xtask`: workspace checks, codegen and per-artifact dist; never shipped (SEAM-01 §3.21).
//!
//! Contract: `PLANS/architecture/seams/SEAM-01-workspace-crates.md`. Every gate prints its findings with the rule ID
//! and returns pass or fail; `cargo xtask ci` runs them all.
#![forbid(unsafe_code)]
#![allow(clippy::print_stdout, clippy::print_stderr)] // a CLI tool (SEAM-01 §3.11)

/// Version of the seam document this crate implements (`PLANS/architecture/seams/SEAM-01-workspace-crates.md`).
pub const SEAM_VERSION: &str = "0.2";

pub mod ci;
pub mod codegen;
pub mod consumers;
pub mod coverage;
pub mod deps;
pub mod dist;
pub mod errors_registry;
pub mod evidence;
pub mod layers;
pub mod schemas;
pub mod seams;
pub mod secrets;
pub mod unsafe_check;
pub mod util;
pub mod workspace;

use anyhow::{Result, bail};
use std::path::PathBuf;

const USAGE: &str = "usage: cargo xtask <command>
  check-layers                      layering DAG, forbidden edges, mint grants (SEAM-01 §3.3, §3.5)
  check-seams [--od-report]         metadata, SEAM_VERSION, tags, toolchain pins (§3.8)
  check-unsafe                      forbid/allowlist and // SAFETY: clauses (§3.10)
  check-deps [--base REF] [--today YYYY-MM-DD] [--dates FILE]
                                    14-day quarantine, classes, no C/C++ outside native/, no direct ring (§3.14)
  check-schemas [--verbose]         schema names and headers vs seam-catalogue.toml (§3.18)
  check-secrets [PATH]              deny-pattern scan of committed evidence (default evidence/)
  codegen [--check]                 regenerate / verify committed generated code (§3.17)
  consumers SYMBOL                  tests and reverse dependencies for a verification manifest
  coverage-check                    API coverage manifest drift (rules owned by SEAM-17)
  evidence validate PATH            validate build records and verification manifests (§3.20)
  dist -p PKG [--bin BIN] [--target T] [--profile release|dev] --builder-kind KIND [--builder-image ID]
       [--source-revision REV] [--artifact-class card|ws] [--features F] [--no-default-features] [-j N]
                                    per-artifact build, ELF checks, debug split, SBOM, inventory, build record (§3.16)
  dist-compare A.json B.json        same declared payload from two builders (CT-WS-29)
  ci [--base REF] [-j N]            every gate";

/// Repository root (two levels above this crate).
pub fn root() -> PathBuf {
    let here = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    std::env::var_os("NV_STX_ROOT")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            here.parent()
                .and_then(|p| p.parent())
                .map(PathBuf::from)
                .unwrap_or(here)
        })
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1))
        .cloned()
}

/// Dispatches one command; `Ok(false)` means a gate failed.
pub fn run(args: &[String]) -> Result<bool> {
    let root = root();
    let has = |n: &str| args.iter().any(|a| a == n);
    match args.first().map(String::as_str) {
        Some("check-layers") => layers::run(&root),
        Some("check-seams") => seams::run(&root, has("--od-report")),
        Some("check-unsafe") => unsafe_check::run(&root),
        Some("check-deps") => deps::run(
            &root,
            &deps::Opts {
                base: flag(args, "--base"),
                today: flag(args, "--today"),
                dates: flag(args, "--dates"),
            },
        ),
        Some("check-schemas") => schemas::run(&root, has("--verbose")),
        Some("check-secrets") => secrets::run(&root, args.get(1).map(String::as_str)),
        Some("codegen") => codegen::run(&root, has("--check")),
        Some("consumers") => match args.get(1) {
            Some(s) => consumers::run(&root, s),
            None => bail!("consumers needs a SYMBOL"),
        },
        Some("coverage-check") => coverage::run(&root),
        Some("evidence") if args.get(1).map(String::as_str) == Some("validate") => {
            evidence::run(&root, args.get(2).map_or("evidence", String::as_str))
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
                    target: flag(args, "--target")
                        .unwrap_or_else(|| "aarch64-unknown-linux-gnu".into()),
                    profile: flag(args, "--profile").unwrap_or_else(|| "release".into()),
                    builder_kind,
                    builder_image: flag(args, "--builder-image")
                        .unwrap_or_else(|| "unrecorded".into()),
                    source_revision: flag(args, "--source-revision"),
                    artifact_class: flag(args, "--artifact-class"),
                    features: flag(args, "--features")
                        .map(|f| f.split(',').map(str::to_owned).collect())
                        .unwrap_or_default(),
                    no_default_features: has("--no-default-features"),
                    allow_cargo_offline: has("--allow-cargo-offline"),
                    jobs: flag(args, "-j"),
                },
            )
        }
        Some("dist-compare") => match (args.get(1), args.get(2)) {
            (Some(a), Some(b)) => {
                dist::run_compare(std::path::Path::new(a), std::path::Path::new(b))
            }
            _ => bail!("dist-compare needs two build records"),
        },
        Some("ci") => ci::run(
            &root,
            &ci::Opts {
                jobs: flag(args, "-j"),
                base: flag(args, "--base"),
            },
        ),
        _ => {
            println!("{USAGE}");
            Ok(args.is_empty() || has("--help") || has("-h"))
        }
    }
}
