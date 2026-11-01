//! `cargo xtask ci` (SEAM-01 §3.21): fmt, clippy, unit tests, every check, cargo-deny, check-secrets, the
//! verification-manifest rule (CT-WS-16) and the nested `plugins/` and `fuzz/` workspaces (build only).

use crate::deps::FUZZ_DENY;
use crate::evidence::{has_manifest, manifest_required};
use crate::util::{run_capture, run_status, walk};
use anyhow::Result;
use std::path::Path;
use std::process::Command;

/// Options of `ci`.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// `-j` for cargo.
    pub jobs: Option<String>,
    /// Base ref for check-deps and the verification-manifest rule (default `origin/main`).
    pub base: Option<String>,
}

fn cargo(root: &Path, args: &[&str], jobs: &Option<String>) -> Command {
    let mut c = Command::new("cargo");
    c.current_dir(root).args(args);
    if let Some(j) = jobs
        && matches!(
            args.first(),
            Some(&"clippy") | Some(&"test") | Some(&"build")
        )
    {
        c.args(["-j", j]);
    }
    c
}

/// Files changed against `base`, including uncommitted and untracked files.
pub fn changed_files(root: &Path, base: &str) -> Vec<String> {
    let git = |args: &[&str]| {
        run_capture(Command::new("git").current_dir(root).args(args)).unwrap_or_default()
    };
    // diff against the merge-base, so files changed only upstream are not counted as this change's
    let mb = git(&["merge-base", base, "HEAD"]).trim().to_owned();
    let from = if mb.is_empty() { base.to_owned() } else { mb };
    let mut v: Vec<String> = git(&["diff", "--name-only", &from])
        .lines()
        .chain(git(&["ls-files", "--others", "--exclude-standard"]).lines())
        .map(str::to_owned)
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Entry point.
#[allow(clippy::print_stdout)] // CLI report
pub fn run(root: &Path, o: &Opts) -> Result<bool> {
    let base = o.base.clone().unwrap_or_else(|| "origin/main".into());
    let mut results: Vec<(&str, bool)> = Vec::new();
    let j = &o.jobs;
    let mut step = |name: &'static str, ok: bool| {
        println!("== ci: {name}: {}", if ok { "pass" } else { "FAIL" });
        results.push((name, ok));
    };
    step(
        "fmt",
        run_status(&mut cargo(root, &["fmt", "--all", "--", "--check"], j))?,
    );
    step(
        "clippy",
        run_status(
            cargo(
                root,
                &["clippy", "--workspace", "--all-targets", "--locked"],
                j,
            )
            .args(["--", "-D", "warnings"]),
        )?,
    );
    // CT-WS-47: feature-gated code (CP-020 `quic`, the KMS `rustcrypto-pqc` feature, ...) is compiled and linted too;
    // the workspace clippy above sees default features only
    let feature_pkgs = crate::workspace::Workspace::load(root)?.feature_packages();
    let mut args: Vec<&str> = vec!["clippy", "--locked", "--all-targets", "--all-features"];
    for p in &feature_pkgs {
        args.extend(["-p", p.as_str()]);
    }
    step(
        "clippy (feature packages, all features)",
        feature_pkgs.is_empty()
            || run_status(cargo(root, &args, j).args(["--", "-D", "warnings"]))?,
    );
    step(
        "test",
        run_status(&mut cargo(root, &["test", "--workspace", "--locked"], j))?,
    );
    step("check-layers", crate::layers::run(root)?);
    step("check-seams", crate::seams::run(root, false)?);
    step("check-unsafe", crate::unsafe_check::run(root)?);
    step(
        "check-deps",
        crate::deps::run(
            root,
            &crate::deps::Opts {
                base: Some(base.clone()),
            },
        )?,
    );
    step("check-schemas", crate::schemas::run(root, false)?);
    step("codegen --check", crate::codegen::run(root, true)?);
    step("coverage-check", crate::coverage::run(root)?);
    step("evidence validate", crate::evidence::run(root, "evidence")?);
    step(
        "evidence validate (benchmarks)",
        crate::benchmark::run(root, "tests/benchmarks")?,
    );
    step("check-secrets", crate::secrets::run(root, None)?);
    let changed = changed_files(root, &base);
    let need = manifest_required(&changed);
    let manifest_ok = !need || has_manifest(&changed);
    if !manifest_ok {
        println!(
            "  error: CT-WS-16: this change touches Rust, schemas, native code or seam documents but adds no evidence/verification/*.json"
        );
    }
    step("verification manifest", manifest_ok);
    step(
        "cargo deny",
        run_status(
            Command::new("cargo")
                .current_dir(root)
                .args(["deny", "--locked", "check"]),
        )?,
    );
    // CT-WS-05: the root policy still fails a RUSTSEC-flagged release (since the 0.4 removal of the publication-age
    // rule nothing else backs it up); the patched version must pass, or the run is a harness failure
    step(
        "cargo deny (advisory canary)",
        crate::deps::run_canary(root)?,
    );
    // the nested workspaces have their own lockfiles. plugins/ is checked against the root policy; the dev-only fuzz/
    // graph against fuzz/deny.toml, which check-deps holds equal to the root policy plus the single libfuzzer-sys
    // licence exception (SEAM-01 §3.14; CT ID assigned by SEAM-01 0.4)
    let deny_nested = |manifest: &str, config: &str| -> Result<bool> {
        run_status(Command::new("cargo").current_dir(root).args([
            "deny",
            "--locked",
            "--manifest-path",
            manifest,
            "--config",
            config,
            "check",
        ]))
    };
    if root.join("plugins/Cargo.toml").exists() {
        step(
            "cargo deny (plugins)",
            deny_nested("plugins/Cargo.toml", "deny.toml")?,
        );
    }
    let fuzz_targets = walk(&root.join("fuzz/fuzz_targets")).len();
    if fuzz_targets > 0 {
        step(
            "cargo deny (fuzz)",
            deny_nested("fuzz/Cargo.toml", FUZZ_DENY)?,
        );
    } else {
        println!("== ci: cargo deny (fuzz): no fuzz targets yet, so no fuzz dependency graph");
    }
    if root.join("plugins/Cargo.toml").exists() {
        step(
            "plugins (build)",
            run_status(&mut cargo(
                root,
                &["build", "--locked", "--manifest-path", "plugins/Cargo.toml"],
                j,
            ))?,
        );
    }
    if fuzz_targets == 0 {
        println!("== ci: fuzz (build): no fuzz targets yet");
    } else {
        // SEAM-01 INV-WS-12: `cargo xtask` runs under the root pin, and rustup passes it on as RUSTUP_TOOLCHAIN,
        // which would override fuzz/rust-toolchain.toml and build the sanitizer targets with stable rustc
        // ("the option `Z` is only accepted on the nightly compiler"); the fuzz build must use the pinned nightly.
        step(
            "fuzz (build)",
            run_status(
                Command::new("cargo")
                    .current_dir(root.join("fuzz"))
                    .env_remove("RUSTUP_TOOLCHAIN")
                    .args(["fuzz", "build"]),
            )?,
        );
    }
    let failed: Vec<&str> = results
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(n, _)| *n)
        .collect();
    println!(
        "ci: {} step(s), {} failed {failed:?}",
        results.len(),
        failed.len()
    );
    Ok(failed.is_empty())
}
