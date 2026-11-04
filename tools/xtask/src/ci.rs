//! `cargo xtask ci` (SEAM-01 §3.21): fmt, clippy, unit tests, every check, cargo-deny, check-secrets, the
//! verification-manifest rule (CT-WS-16) and the nested `plugins/` and `fuzz/` workspaces (build only).

use crate::deps::FUZZ_DENY;
use crate::evidence::has_manifest;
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

/// The arguments of ci's advisory-database fetch: cargo-deny's locked fetch of the databases deny.toml names.
fn deny_fetch_args() -> [&'static str; 4] {
    ["deny", "--locked", "fetch", "db"]
}

fn cargo(root: &Path, args: &[&str], jobs: &Option<String>) -> Command {
    let mut c = Command::new("cargo");
    c.current_dir(root).args(args);
    if let Some(j) = jobs
        && matches!(
            args.first(),
            Some(&"clippy") | Some(&"test") | Some(&"build") | Some(&"check")
        )
    {
        c.args(["-j", j]);
    }
    c
}

/// The arguments of ci's default-feature test step: every workspace member's tests, with the features the members
/// enable on one another. Unchanged by SEAM-01 0.26, which adds the feature-package step beside it.
pub(crate) const DEFAULT_TEST_ARGS: &[&str] = &["test", "--workspace", "--locked"];

/// CT-WS-60 R4: the `[artifacts]` packages that may link a provider (SEAM-01 §3.6), each built with none: the data
/// services and (0.50) nv-stx-verifier, whose attestation providers are optional edges (SEAM-16 §3.19.6 item 5: the
/// zero-provider verifier builds and refuses every hardware format).
pub(crate) const ZERO_PROVIDER_SERVICES: &[&str] = &[
    "nv-stx-lb",
    "nv-stx-storage",
    "nv-stx-kms",
    "nv-stx-verifier",
];

/// The zero-provider build of one data service: no default features, every target, the locked lockfile.
pub(crate) fn zero_provider_args(pkg: &str) -> Vec<String> {
    [
        "check",
        "--locked",
        "-p",
        pkg,
        "--no-default-features",
        "--all-targets",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Which feature-package step (SEAM-01 §3.21, CT-WS-47).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum FeatureStep {
    /// `clippy` over every target (0.9).
    Clippy,
    /// `test` (0.26).
    Test,
}

/// The cargo arguments of a feature-package step: every package of `pkgs` (from `Workspace::feature_packages`) with
/// `--all-features`. Both steps take their list from here, so the lint and the tests always cover the same packages.
pub(crate) fn feature_step_args(step: FeatureStep, pkgs: &[String]) -> Vec<String> {
    let mut args: Vec<String> = match step {
        FeatureStep::Clippy => ["clippy", "--locked", "--all-targets", "--all-features"],
        FeatureStep::Test => ["test", "--locked", "--all-features", "--no-fail-fast"],
    }
    .iter()
    .map(|s| (*s).to_owned())
    .collect();
    for p in pkgs {
        args.push("-p".to_owned());
        args.push(p.clone());
    }
    args
}

/// Files changed against `base`, including uncommitted and untracked files.
pub fn changed_files(root: &Path, base: &str) -> Vec<String> {
    let git = |args: &[&str]| {
        run_capture(Command::new("git").current_dir(root).args(args)).unwrap_or_default()
    };
    // diff against the merge-base, so files changed only upstream are not counted as this change's
    let mb = git(&["merge-base", base, "HEAD"]).trim().to_owned();
    let from = if mb.is_empty() { base.to_owned() } else { mb };
    // -z: raw names; git quotes a non-ASCII name otherwise ("crates/\303\251.rs"), which then matches no file
    let mut v: Vec<String> = git(&["diff", "--name-only", "-z", &from])
        .split('\0')
        .chain(git(&["ls-files", "--others", "--exclude-standard", "-z"]).split('\0'))
        .filter(|p| !p.is_empty())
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
    let clippy_args = feature_step_args(FeatureStep::Clippy, &feature_pkgs);
    let clippy_args: Vec<&str> = clippy_args.iter().map(String::as_str).collect();
    step(
        "clippy (feature packages, all features)",
        feature_pkgs.is_empty()
            || run_status(cargo(root, &clippy_args, j).args(["--", "-D", "warnings"]))?,
    );
    step("test", run_status(&mut cargo(root, DEFAULT_TEST_ARGS, j))?);
    // CT-WS-47 (0.26): the tests of feature-gated code run too. The workspace test above unifies only the
    // features some member enables, so a test behind a feature nobody enables in a default build (`nv-stx-attest-tpm`'s
    // `verify`, which only the verifier's `generic` set enables; until SEAM-13 0.25 `nv-stx-identity`'s `verify-tpm`)
    // never ran in ci; the same package list as the lint, from the same function, so the two cannot drift.
    let test_args = feature_step_args(FeatureStep::Test, &feature_pkgs);
    let test_args: Vec<&str> = test_args.iter().map(String::as_str).collect();
    step(
        "test (feature packages, all features)",
        feature_pkgs.is_empty() || run_status(&mut cargo(root, &test_args, j))?,
    );
    // CT-WS-60 R4 (SEAM-01 0.44; the verifier since 0.50): every data service and the verifier build with no
    // provider, one invocation each so no other package's features unify in; the core-only artifacts link none at all
    // (INV-WS-09)
    let mut zero = true;
    for pkg in ZERO_PROVIDER_SERVICES {
        let args = zero_provider_args(pkg);
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        zero &= run_status(&mut cargo(root, &args, j))?;
    }
    step("zero-provider build", zero);
    step("check-layers", crate::layers::run(root)?);
    step("check-seams", crate::seams::run(root, false)?);
    step("check-unsafe", crate::unsafe_check::run(root)?);
    // SEAM-01 INV-WS-28: the one locked fetch of the advisory database, before check-deps reads it (§3.14): on a fresh
    // builder check-deps otherwise finds no database, and on a warm one a stale one. A failed fetch fails the run.
    // The name keeps the `cargo deny` prefix, so the network-off aarch64 leg records it NO DATA (offcard_build.py).
    step(
        "cargo deny fetch (advisory database)",
        run_status(
            Command::new("cargo")
                .current_dir(root)
                .args(deny_fetch_args()),
        )?,
    );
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
    // CT-WS-16 since SEAM-01 0.57 (plan-check A4): a pure seam-stamp change, every changed line inside a seam-derived.toml region
    // against the merge base, needs no manifest; decided from content, not from paths
    let mb = run_capture(
        Command::new("git")
            .current_dir(root)
            .args(["merge-base", &base, "HEAD"]),
    )
    .map(|s| s.trim().to_owned())
    .unwrap_or_else(|_| base.clone());
    let pure = crate::seam_stamp::pure_stamp_change(root, &mb, &changed);
    if pure {
        println!(
            "  note: CT-WS-16: a pure seam-stamp change ({} file(s)); no verification manifest needed",
            changed.len()
        );
    }
    let need = crate::evidence::manifest_required_given(&changed, pure);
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

#[cfg(test)]
mod tests {
    use super::*;

    fn pkgs() -> Vec<String> {
        vec!["nv-stx-identity".to_owned(), "nv-stx-types".to_owned()]
    }

    fn selected(args: &[String]) -> Vec<&str> {
        args.windows(2)
            .filter(|w| w[0] == "-p")
            .map(|w| w[1].as_str())
            .collect()
    }

    /// CT-WS-47 (SEAM-01 0.26): ci tests the feature packages with `--all-features`, over exactly the packages it
    /// lints, from the one list.
    #[test]
    fn ct_ws_47_ci_tests_the_feature_packages_it_lints() {
        let lint = feature_step_args(FeatureStep::Clippy, &pkgs());
        let test = feature_step_args(FeatureStep::Test, &pkgs());
        assert_eq!(test.first().map(String::as_str), Some("test"));
        assert_eq!(lint.first().map(String::as_str), Some("clippy"));
        for a in [&lint, &test] {
            assert!(a.iter().any(|x| x == "--all-features"), "{a:?}");
            assert!(a.iter().any(|x| x == "--locked"), "{a:?}");
        }
        assert_eq!(selected(&test), ["nv-stx-identity", "nv-stx-types"]);
        assert_eq!(
            selected(&test),
            selected(&lint),
            "the lint and the tests cover the same packages"
        );
        // `--all-targets` is the lint's; `cargo test` already builds the test targets it runs.
        assert!(!test.iter().any(|x| x == "--all-targets"));
        // An empty list selects nothing (the step itself is skipped as passing, as the lint step is).
        assert!(selected(&feature_step_args(FeatureStep::Test, &[])).is_empty());
    }

    /// CT-WS-46 (SEAM-01 §3.14): ci fetches the advisory database before check-deps reads it, under a step name the
    /// aarch64 runner records NO DATA when its network is off (`CI_NETWORK_STEP_PREFIX`). Reads this file's own source
    /// above `#[cfg(test)]`, so the test's own literals never match.
    #[test]
    fn ct_ws_46_ci_fetches_the_advisory_db_before_check_deps() {
        let src = include_str!("ci.rs");
        let body = src.split("#[cfg(test)]").next().unwrap_or("");
        let step_at = |name: &str| {
            let call = format!("step(\n        \"{name}\",");
            body.find(&call)
                .unwrap_or_else(|| panic!("no step call {call:?} in ci.rs"))
        };
        let fetch = step_at("cargo deny fetch (advisory database)");
        let deps = step_at("check-deps");
        let deny = step_at("cargo deny");
        assert!(fetch < deps, "the fetch must run before check-deps");
        assert!(
            deps < deny,
            "check-deps still precedes the cargo deny check"
        );
        assert!("cargo deny fetch (advisory database)".starts_with("cargo deny"));
        // PRESERVE: the fetch is cargo-deny's locked fetch of the databases, nothing wider
        assert_eq!(deny_fetch_args(), ["deny", "--locked", "fetch", "db"]);
    }

    /// CT-WS-47 (SEAM-01 0.26), the preserved half: the default-feature workspace test step is unchanged.
    #[test]
    fn ct_ws_47_default_test_step_is_unchanged() {
        assert_eq!(DEFAULT_TEST_ARGS, ["test", "--workspace", "--locked"]);
    }

    /// CT-WS-60 R4 (SEAM-01 0.44): the zero-provider build covers exactly the `[artifacts]` packages that may link a
    /// provider, so a new data service cannot be left out, and each invocation builds one package with no default
    /// features and every target.
    #[test]
    fn ct_ws_60_zero_provider_build_covers_every_artifact_that_may_link_a_provider() {
        let l =
            crate::layers::Layers::parse(include_str!("../../../schemas/workspace/layers.toml"))
                .expect("layers.toml parses");
        let may_link: Vec<&str> = l
            .artifacts
            .iter()
            .filter(|(_, edges)| edges.iter().any(|e| l.layer_of(e) == Some("L5")))
            .map(|(name, _)| name.as_str())
            .collect();
        let mut want: Vec<&str> = ZERO_PROVIDER_SERVICES.to_vec();
        want.sort_unstable();
        assert_eq!(may_link, want);
        for pkg in ZERO_PROVIDER_SERVICES {
            let a = zero_provider_args(pkg);
            assert_eq!(selected(&a), [*pkg], "one package per invocation");
            for flag in ["--no-default-features", "--all-targets", "--locked"] {
                assert!(a.iter().any(|x| x == flag), "{pkg}: {flag}");
            }
            assert!(
                !a.iter()
                    .any(|x| x == "--workspace" || x == "--all-features"),
                "{a:?}"
            );
        }
    }
}
