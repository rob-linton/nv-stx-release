//! `cargo xtask ci` (SEAM-01 §3.21): fmt, clippy, unit tests, every check, cargo-deny, check-secrets, the
//! verification-manifest rule (CT-WS-16) and the nested `plugins/` and `fuzz/` workspaces (build only).
//!
//! Since SEAM-01 0.54 (CT-WS-67) a run may select steps: `--only <step>` (repeatable) or `--preflight` (the static
//! pre-flight set, whose one compile step is `test (xtask)`, the xtask unit tests). `--skip <step>` (repeatable) drops
//! named steps from any selection; the build train's per-member pre-flight skips `test (xtask)` there. `--all` runs
//! every step of [`STEPS`] in order.
//!
//! Static first (XO GO, 10 November 2026: batches 32 and 33 each went red about 38 minutes into the union on a
//! seconds-fast check-seams and xtask unit-test failure): [`STEPS`] runs fmt, then every static check that compiles
//! nothing, then `test (xtask)`, then the builds and tests, so a static failure shows in the first minutes. It also
//! fails fast under every selection: a FAIL in the static block, or in `test (xtask)`, stops the run there, and every
//! later selected step prints `== ci: <step>: NOT RUN (an earlier static step failed)` (neither pass nor FAIL). A NO
//! DATA failure (the advisory canary's harness failure) never stops it.
//!
//! PROCESS: pilot (operator decision, 6 November 2026; plan-10x-pilot-speed A1): with no flag, `ci` runs
//! [`PILOT_STEPS`] only: the builds, the tests, check-secrets, and the dependency guards that enforce the standing
//! aws-lc-rs-only ruling (check-deps, cargo deny), plus check-seams (XO, 7 November 2026: #933 put an INV-WS-30 tag on
//! main that no train step saw), and `evidence validate` (XO, 8 November 2026: 331 CT-WS-40 errors reached main
//! because no train step ran it; #1299), and the fast static checks check-layers, check-unsafe, check-schemas and
//! `codegen --check` (XO GO, 10 November 2026: #1655's INV-WS-40 layering break merged green because no train step
//! ran check-layers). The coverage, benchmark-definition and verification-manifest checks are not merge gates;
//! `--all` or `--only <step>` still runs them.

use crate::deps::FUZZ_DENY;
use crate::evidence::manifests_counted;
use crate::util::{run_capture, run_status, walk};
use anyhow::{Result, bail};
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;
use std::time::Instant;

/// Options of `ci`.
#[derive(Debug, Clone, Default)]
pub struct Opts {
    /// `-j` for cargo.
    pub jobs: Option<String>,
    /// Base ref for check-deps and the verification-manifest rule (default `origin/main`).
    pub base: Option<String>,
    /// The selected steps in run order (CT-WS-67), or `None` for every step. Built by [`selection`].
    pub select: Option<Vec<&'static str>>,
    /// `--full`: the test steps cover the whole workspace whatever changed (the build train's 6-hourly backstop).
    pub full: bool,
    /// `--parallel`: the feature-package tests run beside the default tests, in their own target directory.
    pub parallel: bool,
    /// `--nextest` (plan §7d item 1): the test steps run their unit and integration tests under cargo-nextest, every
    /// test in its own process across the builder's cores, then the doctests with `cargo test --doc` (nextest runs
    /// none). The same packages, features and tests as `cargo test`; the build train and its backstop pass it.
    pub nextest: bool,
}

/// §7d item 1: a `cargo test` argument list (`test`, then cargo's own flags and `-p`s) as cargo-nextest's
/// (`nextest run`, the same flags). `--no-tests=warn`: a scoped package with no test is not a failure, as under cargo
/// test. `--test-threads` is `RUST_TEST_THREADS` (remote-cargo sets it to the slot's 16), else nextest's default.
pub(crate) fn nextest_args(test_args: &[String], threads: Option<&str>) -> Vec<String> {
    let mut v: Vec<String> = vec!["nextest".into(), "run".into()];
    v.extend(test_args.iter().skip(1).cloned());
    v.push("--no-tests=warn".into());
    if let Some(t) = threads.filter(|t| t.parse::<u32>().is_ok_and(|n| n > 0)) {
        v.push(format!("--test-threads={t}"));
    }
    v
}

/// §7d item 1: the doctest half of a test step under `--nextest`: `cargo test --doc` with the step's flags, its `-p`
/// list cut to the packages that have a library (`cargo test --doc -p <bin-only>` is an error, "no library targets").
/// `None` when a scoped step has no library package, so there is no doctest to run.
pub(crate) fn doctest_args(
    test_args: &[String],
    has_lib: &dyn Fn(&str) -> bool,
) -> Option<Vec<String>> {
    let mut v: Vec<String> = vec!["test".into(), "--doc".into()];
    let mut scoped = 0;
    let mut kept = 0;
    let mut it = test_args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "-p" {
            let Some(p) = it.next() else { break };
            scoped += 1;
            if has_lib(p) {
                kept += 1;
                v.push("-p".into());
                v.push(p.clone());
            }
        } else {
            v.push(a.clone());
        }
    }
    (scoped == 0 || kept > 0).then_some(v)
}

/// PROCESS: pilot §7c item 1: a changed path outside every root-workspace package that no root-workspace test can
/// read. The docs on the merge queue's fast path (`merge_queue.FAST_RE`), the lab tooling no Rust code reads
/// (`merge_queue.TOOLING_RE`), and the nested `plugins/` and `fuzz/` workspaces, which no root package depends on and
/// which ci builds in their own steps. A `.rs` file or a manifest is never on the list. Keep it in step with
/// merge_queue.py.
pub(crate) fn outside_root_tests(path: &str) -> bool {
    let docs = (path.starts_with("PLANS/implementation/")
        && path.ends_with(".md")
        && path != "PLANS/implementation/OPEN-DECISION-SCHEDULE.md")
        || (!path.contains('/') && path.ends_with(".md"));
    let tooling = ["tools/build-train/", "tools/builder/", "tools/pilot/"]
        .iter()
        .any(|d| path.starts_with(d))
        || (path.starts_with(".claude/skills/") && path.split('/').nth(3) == Some("scripts"));
    let nested = path.starts_with("plugins/") || path.starts_with("fuzz/");
    let rust =
        path.ends_with(".rs") || path.ends_with("Cargo.toml") || path.ends_with("Cargo.lock");
    ((docs || tooling) && !rust) || nested
}

/// Packages whose tests run another root-workspace package's binary, which is outside their cargo graph:
/// `(package with the tests, package that builds the binary)`. The pull goes both ways. When the first is in scope,
/// the second joins it, so cargo builds that binary before the tests run; without this, a change scoped to the first
/// alone tests against a missing or stale binary. When the second is in scope, the first joins it, so a change to the
/// binary that breaks the tester's parity test is caught in its own run, not later by the backstop.
/// `nv-stx-pdk-mcp`'s real-binary parity test runs `nv-stxctl` (WP-D1-15, #1537).
pub(crate) const TEST_BINARY_NEEDS: &[(&str, &str)] = &[("nv-stx-pdk-mcp", "nv-stxctl")];

/// Root-workspace packages whose tests read files outside every root package: `(path prefix, package with the
/// tests)`. A changed path under the prefix puts the package in scope, so a change there can never pass the train
/// without those tests running. `nv-stx-plugin`'s `dev_pdk_probe` test builds the checked-in `plugins/pdk-probe`
/// inside the nested `plugins/` workspace (WP-D1-08, #1672), so any `plugins/` change (the probe, a sibling plugin,
/// the nested manifest, lockfile or toolchain pin) can break it. Three more root tests scan the real `plugins/` tree:
/// `nv-stx-extension`'s CT-EXT-97 (`ct_ext_97_no_copying_dispatch`, no `run_batch` in `plugins/*/src`), CP-019's
/// `cleanup_locks_guard` (no `cleanup_locks` under `plugins/`) and xtask's own allow-all and deps walks.
pub(crate) const TESTS_READ_PATHS: &[(&str, &str)] = &[
    ("plugins/", "nv-stx-plugin"),
    ("plugins/", "nv-stx-extension"),
    ("plugins/", "nv-stx-cp-019-tikv-metadata"),
    ("plugins/", "xtask"),
];

/// PROCESS: pilot §7c item 1: the root-workspace packages whose tests a change can affect. Each package that owns a
/// changed file, each package whose tests read a changed path ([`TESTS_READ_PATHS`]), plus every root-workspace
/// package that depends on one of them, transitively, through any dependency kind. `None` means test the whole workspace. That covers no change list (a one-commit tree such as the aarch64
/// leg's, where `origin/main` is HEAD) and any changed file outside every package and outside
/// [`outside_root_tests`]: a root manifest, the lockfile, `.cargo/`, `schemas/`, or a seam document a test reads.
pub(crate) fn affected_packages(
    ws: &crate::workspace::Workspace,
    changed: &[String],
) -> Option<std::collections::BTreeSet<String>> {
    if changed.is_empty() {
        return None;
    }
    let plugins = ws.root.join("plugins");
    let members: Vec<&crate::workspace::Pkg> = ws
        .pkgs
        .values()
        .filter(|p| p.dir != ws.root && !p.dir.starts_with(&plugins))
        .collect();
    let mut hit = std::collections::BTreeSet::new();
    for f in changed {
        for (prefix, tests) in TESTS_READ_PATHS {
            if f.starts_with(prefix) && members.iter().any(|p| p.name == *tests) {
                hit.insert((*tests).to_owned());
            }
        }
        let abs = ws.root.join(f);
        let owner = members
            .iter()
            .filter(|p| abs.starts_with(&p.dir))
            .max_by_key(|p| p.dir.as_os_str().len());
        match owner {
            Some(p) => {
                hit.insert(p.name.clone());
            }
            None if outside_root_tests(f) => {}
            None => return None,
        }
    }
    loop {
        let more: Vec<String> = members
            .iter()
            .filter(|p| {
                !hit.contains(&p.name)
                    && (p
                        .deps
                        .iter()
                        .any(|d| d.first_party && hit.contains(&d.name))
                        || TEST_BINARY_NEEDS.iter().any(|(tests, bin)| {
                            (*bin == p.name && hit.contains(*tests))
                                || (*tests == p.name && hit.contains(*bin))
                        }))
            })
            .map(|p| p.name.clone())
            .collect();
        if more.is_empty() {
            return Some(hit);
        }
        hit.extend(more);
    }
}

/// The agent's binary-level card bed tests (`bed-probe-root`, never with `generic`). `--all-features` is the generic
/// build since nv-stx3's #868 (generic preset), so the feature-package step no longer runs them; this step does
/// (XO, 6 November 2026).
pub(crate) const AGENT_CARD_BED_TEST_ARGS: &[&str] = &[
    "test",
    "--locked",
    "--no-fail-fast",
    "-p",
    "nv-stx-agent",
    "--features",
    "bed-probe-root",
];

/// The bed builds' own tests (XO directive 3, 12 November 2026: a verification covers every feature-gated component).
/// Each invocation is one data service with the bed features its bed build ships (`tools/bench/s120/build-x86-kit.sh`:
/// storage `bed-config-source,bed-file-identity`, lb `bed-file-identity`, the development KMS `dev-admission-signers`,
/// the SEAM-13 §3.15a signers-file loader and the integration tests that need it) on top of its default features, so no other
/// package's features unify in. The feature-package step's `--all-features` masks a bed-only failure: main c256f0b74
/// merged a storage test that passes there and in the default `test` step but fails under `bed-config-source`
/// (`exec::bench_replay_tests::metering`, `ERR_FEATURE_NOT_INSTALLED`).
pub(crate) const BED_BUILD_TEST_ARGS: &[&[&str]] = &[
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-storage",
        "--features",
        "bed-config-source,bed-file-identity",
    ],
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-lb",
        "--features",
        "bed-file-identity",
    ],
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-kms",
        "--features",
        "dev-admission-signers",
    ],
];

/// CP-019's `tikv-pd-fit` example tests, once per branch of its `scenarios::not_built()` cfg: default features, then
/// `bed-config-source` (the storage bed's CP-019 graph), then `--all-features` (`test-doubles` on). Each is its own
/// invocation of CP-019 alone, so no other package's features unify in. The `test` and feature-package steps run these
/// tests only with `test-doubles` on: storage's dev edge to CP-019 enables it whenever storage's tests share the
/// invocation, and a change to CP-019 always pulls storage into the scope. So main 183ec6124 merged a test that fails
/// under default features (XO, 9 November 2026; the fix is nv-stx5's #1677).
pub(crate) const TIKV_PD_FIT_EXAMPLE_TEST_ARGS: &[&[&str]] = &[
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-cp-019-tikv-metadata",
        "--example",
        "tikv-pd-fit",
    ],
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-cp-019-tikv-metadata",
        "--example",
        "tikv-pd-fit",
        "--features",
        "bed-config-source",
    ],
    &[
        "test",
        "--locked",
        "--no-fail-fast",
        "-p",
        "nv-stx-cp-019-tikv-metadata",
        "--example",
        "tikv-pd-fit",
        "--all-features",
    ],
];

/// The default-feature test step's arguments for a scope: the whole workspace for `None`, else one `-p` per package.
pub(crate) fn scoped_test_args(scope: &Option<std::collections::BTreeSet<String>>) -> Vec<String> {
    match scope {
        None => DEFAULT_TEST_ARGS.iter().map(|s| (*s).to_owned()).collect(),
        Some(pkgs) => {
            let mut v: Vec<String> = ["test", "--locked", "--no-fail-fast"]
                .iter()
                .map(|s| (*s).to_owned())
                .collect();
            for p in pkgs {
                v.push("-p".to_owned());
                v.push(p.clone());
            }
            v
        }
    }
}

/// The xtask unit tests alone: `cargo test -p xtask`, with the flags every test step carries (`--locked`,
/// `--no-fail-fast`). The full `test` step runs them again whenever xtask is in its scope (owed: one run).
pub(crate) const XTASK_TEST_ARGS: &[&str] = &["test", "--locked", "--no-fail-fast", "-p", "xtask"];

/// CT-WS-67: every step of `ci`, by its `== ci:` name, in run order. A step `run` uses must be listed here. Static
/// first (XO GO, 10 November 2026): fmt; the checks that compile nothing, in their earlier relative order (the
/// advisory-database fetch still just before check-deps, which reads it, SEAM-01 §3.14, and before the cargo deny
/// steps); the xtask unit tests; then the builds and tests, in their earlier relative order.
pub const STEPS: &[&str] = &[
    "fmt",
    "check-layers",
    "check-seams",
    "check-unsafe",
    "check-allow-all",
    "cargo deny fetch (advisory database)",
    "check-deps",
    "check-schemas",
    "codegen --check",
    "coverage-check",
    "evidence validate",
    "evidence validate (benchmarks)",
    "check-secrets",
    "verification manifest",
    "cargo deny",
    "cargo deny (advisory canary)",
    "cargo deny (plugins)",
    "cargo deny (fuzz)",
    "test (xtask)",
    "clippy",
    "clippy (feature packages, all features)",
    "test",
    "test (feature packages, all features)",
    "test (agent card bed, bed-probe-root)",
    "test (cp-019 tikv-pd-fit example, three feature sets)",
    "test (bed builds, bed features)",
    "zero-provider build",
    "plugins (build)",
    "fuzz (build)",
];

/// The test steps whose commands go through `test_cmds`: under `--nextest` each runs its doctests with the `-p` list cut
/// to library packages, which needs the workspace metadata (`has_lib`; a package the metadata does not know counts as
/// a library). Without the metadata a bin-only package (nv-stx-storage, nv-stx-agent) gets `cargo test --doc -p` and
/// fails with "no library targets": train-20261115T091153Z's attribution ran `--only 'test (bed builds, bed
/// features)'`, so base alone and every group were red whatever the members. Every step here loads the metadata.
pub(crate) const METADATA_TEST_STEPS: [&str; 4] = [
    "test",
    "test (feature packages, all features)",
    "test (agent card bed, bed-probe-root)",
    "test (bed builds, bed features)",
];

/// PROCESS: pilot: what `ci` runs with no flag, and so what the build train and its aarch64 leg run. Builds and tests
/// (x86 on the train, aarch64 on its leg), check-secrets, the aws-lc-rs-only dependency guards (check-deps and
/// cargo deny, with the advisory database they read), and check-allow-all (SEAM-14 INV-AUZ-48: no allow-all
/// evaluator in any build; XO GO, 6 November 2026), check-seams and evidence validate (XO, 8 November 2026), the
/// fast static checks check-layers, check-unsafe, check-schemas and `codegen --check` (XO GO, 10 November 2026), and
/// the xtask unit tests (XO GO, 10 November 2026). In [`STEPS`] order, so static first.
pub const PILOT_STEPS: &[&str] = &[
    "fmt",
    "check-layers",
    "check-seams",
    "check-unsafe",
    "check-allow-all",
    "cargo deny fetch (advisory database)",
    "check-deps",
    "check-schemas",
    "codegen --check",
    "evidence validate",
    "check-secrets",
    "cargo deny",
    "cargo deny (advisory canary)",
    "cargo deny (plugins)",
    "cargo deny (fuzz)",
    "test (xtask)",
    "clippy",
    "clippy (feature packages, all features)",
    "test",
    "test (feature packages, all features)",
    "test (agent card bed, bed-probe-root)",
    "test (cp-019 tikv-pd-fit example, three feature sets)",
    "test (bed builds, bed features)",
    "zero-provider build",
    "plugins (build)",
    "fuzz (build)",
];

/// CT-WS-67: the static pre-flight set (`ci --preflight`; XO order, 4 November 2026): the cheap steps a lane runs on
/// its own head before registering. Every step but one compiles nothing beyond xtask itself; the one compile step is
/// `test (xtask)`, the xtask unit tests (XO GO, 10 November 2026: batch 33 went red on one). The build
/// train's per-member pre-flight passes `--skip "test (xtask)"` unless the member touches what those tests read, since
/// the union's static phase runs them once. Under PROCESS: pilot it holds only steps of [`PILOT_STEPS`].
pub const PREFLIGHT_STEPS: &[&str] = &[
    "fmt",
    "check-seams",
    "check-allow-all",
    "evidence validate",
    "check-secrets",
    "cargo deny",
    "cargo deny (plugins)",
    "cargo deny (fuzz)",
    "test (xtask)",
];

/// The steps one `ci` invocation runs: `--all` is every step (`None`); `--only`/`--preflight` as [`selection`] reads
/// them; no flag is [`PILOT_STEPS`]. `--all` with another selection flag is refused.
pub fn resolve(only: &[String], preflight: bool, all: bool) -> Result<Option<Vec<&'static str>>> {
    if all {
        if preflight || !only.is_empty() {
            bail!("ci: --all is exclusive with --only and --preflight");
        }
        return Ok(None);
    }
    Ok(Some(selection(only, preflight)?.unwrap_or_else(|| {
        STEPS
            .iter()
            .copied()
            .filter(|s| PILOT_STEPS.contains(s))
            .collect()
    })))
}

/// CT-WS-67: the selection of `ci --only <step>... | --preflight`, in [`STEPS`] order; `None` is every step. The two
/// flags are mutually exclusive, and an unknown step name is refused with the valid names.
pub fn selection(only: &[String], preflight: bool) -> Result<Option<Vec<&'static str>>> {
    if preflight && !only.is_empty() {
        bail!("ci: --only and --preflight are mutually exclusive");
    }
    if preflight {
        return Ok(Some(
            STEPS
                .iter()
                .copied()
                .filter(|s| PREFLIGHT_STEPS.contains(s))
                .collect(),
        ));
    }
    if only.is_empty() {
        return Ok(None);
    }
    let unknown: Vec<&str> = only
        .iter()
        .map(String::as_str)
        .filter(|n| !STEPS.contains(n))
        .collect();
    if !unknown.is_empty() {
        bail!("ci: unknown step(s) {unknown:?}; the steps are {STEPS:?}");
    }
    Ok(Some(
        STEPS
            .iter()
            .copied()
            .filter(|s| only.iter().any(|o| o == s))
            .collect(),
    ))
}

/// The values of every `--only <step>` in `args` (one exact step name per flag: a name may hold a comma). A trailing
/// `--only` with no value is an error.
pub fn only_args(args: &[String]) -> Result<Vec<String>> {
    repeated(args, "--only")
}

/// The values of every `--skip <step>` in `args`, as [`only_args`] reads `--only`.
pub fn skip_args(args: &[String]) -> Result<Vec<String>> {
    repeated(args, "--skip")
}

fn repeated(args: &[String], flag: &str) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if a == flag {
            match it.next() {
                Some(v) => out.push(v.clone()),
                None => bail!("ci: {flag} needs a step name; the steps are {STEPS:?}"),
            }
        }
    }
    Ok(out)
}

/// `--skip <step>...`: the selection [`resolve`] made without the named steps (`None`, every step, becomes [`STEPS`]
/// without them). An unknown name is refused with the valid names, as `--only`'s are. The build train's per-member
/// pre-flight is `--preflight --skip "test (xtask)"`: the union's static phase runs the xtask tests once.
pub fn without(
    select: Option<Vec<&'static str>>,
    skip: &[String],
) -> Result<Option<Vec<&'static str>>> {
    if skip.is_empty() {
        return Ok(select);
    }
    let unknown: Vec<&str> = skip
        .iter()
        .map(String::as_str)
        .filter(|n| !STEPS.contains(n))
        .collect();
    if !unknown.is_empty() {
        bail!("ci: unknown step(s) {unknown:?} to skip; the steps are {STEPS:?}");
    }
    Ok(Some(
        select
            .unwrap_or_else(|| STEPS.to_vec())
            .into_iter()
            .filter(|s| !skip.iter().any(|k| k == s))
            .collect(),
    ))
}

/// Whether a change touches what check-layers reads beyond the source: a `Cargo.toml` (a crate's dependency edges),
/// `Cargo.lock` or `schemas/workspace/layers.toml`. `--preflight` adds check-layers for such a change (XO ruling (b),
/// 13 November 2026: #2255 added a first-party edge, passed the pre-flight and turned a union red on INV-WS-07; the
/// step costs about 112 s, so a change that touches none of these files does not pay it).
pub fn layers_touched(changed: &[String]) -> bool {
    changed.iter().any(|p| {
        p == "Cargo.toml"
            || p.ends_with("/Cargo.toml")
            || p == "Cargo.lock"
            || p == "schemas/workspace/layers.toml"
    })
}

/// `select` with check-layers added, in [`STEPS`] order, when `touched` ([`layers_touched`]); unchanged otherwise, and
/// `None` (every step) stays `None`.
pub fn with_layers(select: Option<Vec<&'static str>>, touched: bool) -> Option<Vec<&'static str>> {
    match select {
        Some(v) if touched && !v.contains(&"check-layers") => Some(
            STEPS
                .iter()
                .copied()
                .filter(|s| *s == "check-layers" || v.contains(s))
                .collect(),
        ),
        other => other,
    }
}

/// The steps one `ci` run executes and their results.
struct Runner<'a> {
    select: &'a Option<Vec<&'static str>>,
    results: Vec<(&'static str, bool)>,
    /// Failed steps whose FAIL is NO DATA, not a product failure (the advisory canary's harness failure): they never
    /// stop a run.
    no_data: Vec<&'static str>,
    /// Set by [`Runner::stop_if_failed`]: every later selected step prints [`NOT_RUN`] instead of running.
    stopped: bool,
    /// The selected steps the stop skipped, in run order.
    not_run: Vec<&'static str>,
}

/// The line suffix of a selected step a fail-fast stop skipped: `== ci: <step>: NOT RUN (…)`. It is neither `pass`
/// nor `FAIL`, so no step parser (merge_queue.py, train.sh, offcard_build.py) counts it as either.
pub const NOT_RUN: &str = "NOT RUN (an earlier static step failed)";

impl<'a> Runner<'a> {
    fn new(select: &'a Option<Vec<&'static str>>) -> Self {
        Runner {
            select,
            results: Vec::new(),
            no_data: Vec::new(),
            stopped: false,
            not_run: Vec::new(),
        }
    }

    fn chosen(&self, name: &str) -> bool {
        self.select.as_ref().is_none_or(|s| s.contains(&name))
    }

    /// Whether a step's command (or the setup only it needs) is to run: selected, and no fail-fast stop yet.
    fn selected(&self, name: &str) -> bool {
        !self.stopped && self.chosen(name)
    }

    /// Fail fast (XO GO, 10 November 2026): once a step so far has a real FAIL (a NO DATA one excepted), stop, so a red
    /// static step ends the run in minutes instead of after the builds and tests.
    fn stop_if_failed(&mut self) {
        if self
            .results
            .iter()
            .any(|(n, ok)| !ok && !self.no_data.contains(n))
        {
            self.stopped = true;
        }
    }

    /// Runs one step if it is selected: its `== ci:` line, then its `ci-time:` line (which never starts with
    /// `== ci:`, so the train's step parsers ignore it). After a stop a selected step prints its [`NOT_RUN`] line
    /// instead. CT-WS-67: an unregistered name is an error.
    #[allow(clippy::print_stdout)] // CLI report
    fn step(&mut self, name: &'static str, f: impl FnOnce() -> Result<bool>) -> Result<()> {
        if !STEPS.contains(&name) {
            bail!("ci: step {name:?} is not registered in ci::STEPS");
        }
        if self.stopped && self.chosen(name) {
            println!("== ci: {name}: {NOT_RUN}");
            self.not_run.push(name);
            return Ok(());
        }
        if !self.selected(name) {
            return Ok(());
        }
        let t = Instant::now();
        let ok = f()?;
        println!("== ci: {name}: {}", if ok { "pass" } else { "FAIL" });
        println!("ci-time: {name}: {:.1} s", t.elapsed().as_secs_f64());
        self.results.push((name, ok));
        Ok(())
    }
}

/// The arguments of ci's advisory-database fetch: cargo-deny's locked fetch of the databases deny.toml names.
fn deny_fetch_args() -> [&'static str; 4] {
    ["deny", "--locked", "fetch", "db"]
}

/// True on a network-off run (`CARGO_NET_OFFLINE=true`, set by the aarch64 leg, offcard_build.py `ci_command`). Its
/// runner fetches the advisory database with the network on just before ci, so every cargo-deny call then reads that
/// copy with cargo-deny's global `--offline` (cargo-deny 0.20: `check` itself has no fetch switch) instead of trying to
/// fetch (which can only fail there), and is a real check, never NO DATA.
pub(crate) fn deny_offline() -> bool {
    std::env::var("CARGO_NET_OFFLINE").is_ok_and(|v| v == "true")
}

/// `deny` and its global options: `--offline` when `offline`, so no database fetch is attempted. Every cargo-deny call
/// ci makes starts with these, before its own options and the subcommand.
pub(crate) fn deny_head(offline: bool, global: &[&str]) -> Vec<OsString> {
    let mut a: Vec<OsString> = vec!["deny".into()];
    a.extend(global.iter().map(OsString::from));
    if offline {
        a.push("--offline".into());
    }
    a
}

/// The root `cargo deny --locked [--offline] check`.
fn deny_root_args(offline: bool) -> Vec<OsString> {
    let mut a = deny_head(offline, &["--locked"]);
    a.push("check".into());
    a
}

/// A nested workspace's check against `config`.
fn deny_nested_args(offline: bool, manifest: &str, config: &str) -> Vec<OsString> {
    let mut a = deny_head(offline, &["--locked"]);
    a.extend(["--manifest-path", manifest, "--config", config, "check"].map(OsString::from));
    a
}

/// The offline replacement of the fetch step: an advisories check that may not fetch, so it fails when the runner's
/// pre-fetched database is absent or unreadable (cargo-deny 0.20 `--offline` with no database: "failed to get
/// 'FETCH_HEAD' metadata"); check-deps reads that same copy next. It is a full advisories check of the root graph, so
/// a real advisory fails this step as well as `cargo deny`: stricter, never weaker.
fn deny_offline_db_args() -> Vec<OsString> {
    let mut a = deny_head(true, &["--locked"]);
    a.extend(["check", "advisories"].map(OsString::from));
    a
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
/// enable on one another. Unchanged by SEAM-01 0.26, which adds the feature-package step beside it. CT-WS-67 (0.54):
/// `--no-fail-fast`, as the feature step has, so a red step has run every test binary and reports every failing one
/// (the build train re-runs exactly the failed targets of a test-only red, OPS-train-speedup-2.md §2.2).
pub(crate) const DEFAULT_TEST_ARGS: &[&str] =
    &["test", "--workspace", "--locked", "--no-fail-fast"];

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
    let j = &o.jobs;
    if let Some(sel) = &o.select {
        println!(
            "ci-select: {} of {} step(s): {sel:?}",
            sel.len(),
            STEPS.len()
        );
    }
    let mut r = Runner::new(&o.select);
    r.step("fmt", || {
        run_status(&mut cargo(root, &["fmt", "--all", "--", "--check"], j))
    })?;
    // static first (XO GO, 10 November 2026): every check that compiles nothing runs before the builds and tests
    r.step("check-layers", || crate::layers::run(root))?;
    r.step("check-seams", || crate::seams::run(root, false))?;
    r.step("check-unsafe", || crate::unsafe_check::run(root))?;
    // SEAM-14 INV-AUZ-48: no evaluator but the core's and CP-018's, no allow-all name, no escape-hatch feature
    r.step("check-allow-all", || crate::allow_all::run(root))?;
    // SEAM-01 INV-WS-28: the one locked fetch of the advisory database, before check-deps reads it (§3.14): on a fresh
    // builder check-deps otherwise finds no database, and on a warm one a stale one. A failed fetch fails the run.
    // On the network-off aarch64 leg the runner has fetched it already (offcard_build.py), so the step proves that copy
    // opens without a fetch instead.
    let offline = deny_offline();
    r.step("cargo deny fetch (advisory database)", || {
        let mut c = Command::new("cargo");
        c.current_dir(root);
        if offline {
            println!("  offline (CARGO_NET_OFFLINE=true): using the advisory database the runner fetched before ci");
            c.args(deny_offline_db_args());
        } else {
            c.args(deny_fetch_args());
        }
        run_status(&mut c)
    })?;
    r.step("check-deps", || {
        crate::deps::run(
            root,
            &crate::deps::Opts {
                base: Some(base.clone()),
            },
        )
    })?;
    r.step("check-schemas", || crate::schemas::run(root, false))?;
    r.step("codegen --check", || crate::codegen::run(root, true))?;
    r.step("coverage-check", || crate::coverage::run(root))?;
    r.step("evidence validate", || {
        let valid = crate::evidence::run(root, "evidence")?;
        // WP-D4-02 task 7 (MVP §18 L1270, L1274): a verification manifest this change adds or modifies reruns, with a
        // Pass, every registered regression consumer its modified_files reach; manifests already on main are not judged
        // XO ruling N1 (#2619): only off-card (cargo) consumers fail; bed or card scenario consumers are printed as owed
        let gaps = crate::consumers::changed_manifest_gaps(root, &changed_files(root, &base))?;
        let mut failed = false;
        for (m, v) in &gaps {
            let fails = crate::consumers::fails_gate(v);
            failed |= fails;
            println!(
                "  {}: WP-D4-02 task 7: {m}: regression consumer {} ({}) has no Pass rerun in consumer_runs ({}); rerun: {}",
                if fails { "error" } else { "owed (bed or card; not a failure)" },
                v["id"].as_str().unwrap_or_default(),
                v["because"],
                v["verdict"].as_str().unwrap_or_default(),
                v["rerun"].as_str().unwrap_or_default()
            );
        }
        Ok(valid && !failed)
    })?;
    r.step("evidence validate (benchmarks)", || {
        crate::benchmark::run(root, "tests/benchmarks")
    })?;
    // evidence/ in full, plus every path the change touches against `base` (A1 review MED-1)
    r.step("check-secrets", || crate::secrets::run_gate(root, &base))?;
    r.step("verification manifest", || {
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
        let counted = manifests_counted(root, &changed);
        // printed on every run, so a log shows that the check ran and what it counted
        println!(
            "  CT-WS-16: {} changed file(s); manifest(s) counted: {}",
            changed.len(),
            if counted.is_empty() {
                "none".to_owned()
            } else {
                counted.join(", ")
            }
        );
        let manifest_ok = !need || !counted.is_empty();
        if !manifest_ok {
            println!(
                "  error: CT-WS-16: this change touches Rust, schemas, native code or seam documents but adds no verification manifest (a changed .json under evidence/verification/ counts only if it exists, is no symlink and carries the schema {})",
                crate::evidence::VERIFICATION_MANIFEST
            );
        }
        Ok(manifest_ok)
    })?;
    r.step("cargo deny", || {
        run_status(
            Command::new("cargo")
                .current_dir(root)
                .args(deny_root_args(offline)),
        )
    })?;
    // CT-WS-05: the root policy still fails a RUSTSEC-flagged release (since the 0.4 removal of the publication-age
    // rule nothing else backs it up); the patched version must pass, or the run is a harness failure
    // a harness failure of the canary is NO DATA (offcard_build.py reads its line so): it never stops the run
    let canary_no_data = std::cell::Cell::new(false);
    r.step("cargo deny (advisory canary)", || {
        let v = crate::deps::run_canary(root, offline)?;
        canary_no_data.set(matches!(v, crate::deps::CanaryVerdict::HarnessFailure(_)));
        Ok(v == crate::deps::CanaryVerdict::Pass)
    })?;
    if canary_no_data.get() {
        r.no_data.push("cargo deny (advisory canary)");
    }
    // the nested workspaces have their own lockfiles. plugins/ is checked against the root policy; the dev-only fuzz/
    // graph against fuzz/deny.toml, which check-deps holds equal to the root policy plus the single libfuzzer-sys
    // licence exception (SEAM-01 §3.14; CT ID assigned by SEAM-01 0.4)
    let deny_nested = |manifest: &str, config: &str| -> Result<bool> {
        run_status(
            Command::new("cargo")
                .current_dir(root)
                .args(deny_nested_args(offline, manifest, config)),
        )
    };
    if root.join("plugins/Cargo.toml").exists() {
        r.step("cargo deny (plugins)", || {
            deny_nested("plugins/Cargo.toml", "deny.toml")
        })?;
    }
    let fuzz_targets = walk(&root.join("fuzz/fuzz_targets")).len();
    if fuzz_targets > 0 {
        r.step("cargo deny (fuzz)", || {
            deny_nested("fuzz/Cargo.toml", FUZZ_DENY)
        })?;
    } else if r.selected("cargo deny (fuzz)") {
        println!("== ci: cargo deny (fuzz): no fuzz targets yet, so no fuzz dependency graph");
    }
    // fail fast, stop 1 (XO GO, 10 November 2026): a static step that FAILed ends the run here, before any build
    r.stop_if_failed();
    // the xtask unit tests alone, after the static checks and before every other build (XO GO, 10 November 2026:
    // batch 33 went red 38 minutes into its union on one). Under `--nextest`, as every test step: nextest, then the
    // doctests (xtask has a library)
    let threads = std::env::var("RUST_TEST_THREADS").ok();
    r.step("test (xtask)", || {
        let base: Vec<String> = XTASK_TEST_ARGS.iter().map(|s| (*s).to_owned()).collect();
        let cmds = if o.nextest {
            let mut v = vec![nextest_args(&base, threads.as_deref())];
            v.extend(doctest_args(&base, &|_| true));
            v
        } else {
            vec![base]
        };
        let mut ok = true;
        for args in cmds {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ok &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(ok)
    })?;
    // fail fast, stop 2: a failed xtask unit test ends the run before clippy and the workspace tests
    r.stop_if_failed();
    r.step("clippy", || {
        run_status(
            cargo(
                root,
                &["clippy", "--workspace", "--all-targets", "--locked"],
                j,
            )
            .args(["--", "-D", "warnings"]),
        )
    })?;
    // CT-WS-47: feature-gated code (CP-020 `quic`, the KMS `rustcrypto-pqc` feature, ...) is compiled and linted too;
    // the workspace clippy above sees default features only. CT-WS-67: the list loads only for a selected feature step
    const FEATURE_STEPS: [&str; 2] = [
        "clippy (feature packages, all features)",
        "test (feature packages, all features)",
    ];
    const TEST_STEPS: [&str; 2] = ["test", "test (feature packages, all features)"];
    let ws = if FEATURE_STEPS
        .iter()
        .chain(METADATA_TEST_STEPS.iter())
        .any(|s| r.selected(s))
    {
        Some(crate::workspace::Workspace::load(root)?)
    } else {
        None
    };
    let feature_pkgs = ws
        .as_ref()
        .map(crate::workspace::Workspace::feature_packages)
        .unwrap_or_default();
    // PROCESS: pilot §7c items 1-2: the tests cover the changed packages and their reverse dependencies (`--full`:
    // the whole workspace, the backstop's form), and the feature-package tests only the affected feature packages
    let scope = match &ws {
        Some(w) if !o.full && TEST_STEPS.iter().any(|s| r.selected(s)) => {
            affected_packages(w, &changed_files(root, &base))
        }
        _ => None,
    };
    if TEST_STEPS.iter().any(|s| r.selected(s)) {
        match &scope {
            None => println!("ci-scope: the whole workspace"),
            Some(s) => println!(
                "ci-scope: {} package(s) changed or depending on a change: {s:?}",
                s.len()
            ),
        }
    }
    let feature_test_pkgs: Vec<String> = feature_pkgs
        .iter()
        .filter(|p| scope.as_ref().is_none_or(|s| s.contains(*p)))
        .cloned()
        .collect();
    // §7d item 1: under `--nextest` each test step runs `cargo nextest run` and then its doctests; a package the
    // metadata does not know counts as having a library, so cargo, not this filter, decides
    let has_lib = |p: &str| {
        ws.as_ref().and_then(|w| w.pkgs.get(p)).is_none_or(|k| {
            k.targets.iter().any(|t| {
                t.kind
                    .iter()
                    .any(|k| matches!(k.as_str(), "lib" | "rlib" | "dylib" | "proc-macro"))
            })
        })
    };
    let test_cmds = |args: &[String]| -> Vec<Vec<String>> {
        if !o.nextest {
            return vec![args.to_vec()];
        }
        let mut v = vec![nextest_args(args, threads.as_deref())];
        v.extend(doctest_args(args, &has_lib));
        v
    };
    // §7c item 4: `--parallel` starts the feature-package tests now, beside the default tests, in their own target
    // directory (two cargo builds cannot share one); their output is printed in their own step
    let mut feature_job = None;
    if o.parallel && TEST_STEPS.iter().all(|s| r.selected(s)) && !feature_test_pkgs.is_empty() {
        let mut cmds = test_cmds(&feature_step_args(FeatureStep::Test, &feature_test_pkgs));
        let first = cmds.remove(0);
        let first: Vec<&str> = first.iter().map(String::as_str).collect();
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| root.join("target"));
        std::fs::create_dir_all(&target)?;
        let log = target.join("ci-feature-tests.log");
        let out = std::fs::File::create(&log)?;
        let feature_target = target.join("ci-feature-tests");
        let child = cargo(root, &first, j)
            .env("CARGO_TARGET_DIR", &feature_target)
            .stdout(out.try_clone()?)
            .stderr(out)
            .spawn()?;
        // the doctests (under --nextest) run after it, in the same target directory, in the step itself
        feature_job = Some((child, log, feature_target, cmds));
    }
    r.step("clippy (feature packages, all features)", || {
        let clippy_args = feature_step_args(FeatureStep::Clippy, &feature_pkgs);
        let clippy_args: Vec<&str> = clippy_args.iter().map(String::as_str).collect();
        Ok(feature_pkgs.is_empty()
            || run_status(cargo(root, &clippy_args, j).args(["--", "-D", "warnings"]))?)
    })?;
    r.step("test", || {
        if scope.as_ref().is_some_and(|s| s.is_empty()) {
            println!(
                "ci-scope: no root-workspace package changed; the default tests have nothing to run"
            );
            return Ok(true);
        }
        let mut ok = true;
        for args in test_cmds(&scoped_test_args(&scope)) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ok &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(ok)
    })?;
    // CT-WS-47 (0.26): the tests of feature-gated code run too. The workspace test above unifies only the
    // features some member enables, so a test behind a feature nobody enables in a default build (`nv-stx-attest-tpm`'s
    // `verify`, which only the verifier's `generic` set enables; until SEAM-13 0.25 `nv-stx-identity`'s `verify-tpm`)
    // never ran in ci; the same package list as the lint, from the same function, so the two cannot drift.
    r.step("test (feature packages, all features)", || {
        if let Some((mut child, log, feature_target, rest)) = feature_job.take() {
            let st = child.wait()?;
            print!("{}", std::fs::read_to_string(&log).unwrap_or_default());
            let mut ok = st.success();
            for args in rest {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                ok &= run_status(cargo(root, &args, j).env("CARGO_TARGET_DIR", &feature_target))?;
            }
            return Ok(ok);
        }
        if feature_test_pkgs.is_empty() {
            return Ok(true);
        }
        let mut ok = true;
        for args in test_cmds(&feature_step_args(FeatureStep::Test, &feature_test_pkgs)) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ok &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(ok)
    })?;
    // the agent's card bed tests, which `--all-features` (the generic build) no longer reaches; skipped when a scoped
    // run changed nothing the agent depends on
    r.step("test (agent card bed, bed-probe-root)", || {
        if scope.as_ref().is_some_and(|s| !s.contains("nv-stx-agent")) {
            println!(
                "ci-scope: nv-stx-agent is not affected; its card bed tests have nothing to run"
            );
            return Ok(true);
        }
        let base: Vec<String> = AGENT_CARD_BED_TEST_ARGS
            .iter()
            .map(|s| (*s).to_owned())
            .collect();
        let mut ok = true;
        for args in test_cmds(&base) {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ok &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(ok)
    })?;
    // CP-019's tikv-pd-fit example tests under each feature set its cfg branches on, every one in its own invocation;
    // skipped when a scoped run changed nothing CP-019 depends on. Under `--nextest` no doctest half follows: an example
    // has no doctests, and cargo refuses `--doc` with `--example`
    r.step("test (cp-019 tikv-pd-fit example, three feature sets)", || {
        if scope
            .as_ref()
            .is_some_and(|s| !s.contains("nv-stx-cp-019-tikv-metadata"))
        {
            println!(
                "ci-scope: nv-stx-cp-019-tikv-metadata is not affected; its tikv-pd-fit example tests have nothing to run"
            );
            return Ok(true);
        }
        let mut ok = true;
        for base in TIKV_PD_FIT_EXAMPLE_TEST_ARGS {
            let base: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
            let args = if o.nextest {
                nextest_args(&base, threads.as_deref())
            } else {
                base
            };
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            ok &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(ok)
    })?;
    // the bed builds' tests (BED_BUILD_TEST_ARGS), one invocation per service; a scoped run skips a service it does not
    // affect
    r.step("test (bed builds, bed features)", || {
        let mut ok = true;
        for base in BED_BUILD_TEST_ARGS {
            let pkg = base[4];
            if scope.as_ref().is_some_and(|s| !s.contains(pkg)) {
                println!(
                    "ci-scope: {pkg} is not affected; its bed build tests have nothing to run"
                );
                continue;
            }
            let base: Vec<String> = base.iter().map(|s| (*s).to_owned()).collect();
            for args in test_cmds(&base) {
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                ok &= run_status(&mut cargo(root, &args, j))?;
            }
        }
        Ok(ok)
    })?;
    // CT-WS-60 R4 (SEAM-01 0.44; the verifier since 0.50): every data service and the verifier build with no
    // provider, one invocation each so no other package's features unify in; the core-only artifacts link none at all
    // (INV-WS-09)
    r.step("zero-provider build", || {
        let mut zero = true;
        for pkg in ZERO_PROVIDER_SERVICES {
            let args = zero_provider_args(pkg);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            zero &= run_status(&mut cargo(root, &args, j))?;
        }
        Ok(zero)
    })?;
    if root.join("plugins/Cargo.toml").exists() {
        r.step("plugins (build)", || {
            run_status(&mut cargo(
                root,
                &["build", "--locked", "--manifest-path", "plugins/Cargo.toml"],
                j,
            ))
        })?;
    }
    if fuzz_targets == 0 {
        if r.selected("fuzz (build)") {
            println!("== ci: fuzz (build): no fuzz targets yet");
        }
    } else {
        // SEAM-01 INV-WS-12: `cargo xtask` runs under the root pin, and rustup passes it on as RUSTUP_TOOLCHAIN,
        // which would override fuzz/rust-toolchain.toml and build the sanitizer targets with stable rustc
        // ("the option `Z` is only accepted on the nightly compiler"); the fuzz build must use the pinned nightly.
        r.step("fuzz (build)", || {
            run_status(
                Command::new("cargo")
                    .current_dir(root.join("fuzz"))
                    .env_remove("RUSTUP_TOOLCHAIN")
                    .args(["fuzz", "build"]),
            )
        })?;
    }
    Ok(summary(&r))
}

/// The run's closing lines: `ci: N step(s), M failed [...]` over the steps that ran (the totals every step parser
/// checks against the `pass`/`FAIL` lines), then, after a fail-fast stop, a `ci-stop:` line naming the steps it skipped
/// (never `ci: `, so no totals parser reads it). True when no step failed.
#[allow(clippy::print_stdout)] // CLI report
fn summary(r: &Runner<'_>) -> bool {
    let failed: Vec<&str> = r
        .results
        .iter()
        .filter(|(_, ok)| !ok)
        .map(|(n, _)| *n)
        .collect();
    println!(
        "ci: {} step(s), {} failed {failed:?}",
        r.results.len(),
        failed.len()
    );
    if !r.not_run.is_empty() {
        println!(
            "ci-stop: {} selected step(s) not run after a failed static step: {:?}",
            r.not_run.len(),
            r.not_run
        );
    }
    failed.is_empty()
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
    /// above `#[cfg(test)]`, so the test's own literals never match. Since 0.54 the call is `r.step("<name>", ||`.
    #[test]
    fn ct_ws_46_ci_fetches_the_advisory_db_before_check_deps() {
        let src = include_str!("ci.rs");
        let body = src.split("#[cfg(test)]").next().unwrap_or("");
        let step_at = |name: &str| {
            let call = format!("r.step(\"{name}\", ||");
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
        // the fetch is a registered step, run in STEPS order just before check-deps
        let at = |n: &str| STEPS.iter().position(|s| *s == n).expect("registered");
        assert_eq!(
            at("cargo deny fetch (advisory database)") + 1,
            at("check-deps")
        );
        // PRESERVE: the fetch is cargo-deny's locked fetch of the databases, nothing wider
        assert_eq!(deny_fetch_args(), ["deny", "--locked", "fetch", "db"]);
    }

    /// Whether the installed cargo-deny's own argument parser accepts `args` (`cargo <args> --help` parses every
    /// option and the subcommand, then prints help and exits 0; an unknown argument exits 2). Panics, NO DATA, when
    /// cargo-deny is not installed.
    fn deny_parses(args: &[OsString]) -> bool {
        let out = Command::new("cargo")
            .args(args)
            .arg("--help")
            .output()
            .expect("harness: cargo runs (NO DATA)");
        let text = String::from_utf8_lossy(&out.stderr);
        assert!(
            !text.contains("no such command"),
            "harness: cargo-deny is not installed (NO DATA): {text}"
        );
        out.status.success()
    }

    /// CT-WS-46 on the network-off aarch64 leg: every cargo-deny call ci makes (the root check, the nested plugins
    /// and fuzz checks, the canary, the fetch step's offline replacement) carries the global `--offline`, and the
    /// installed cargo-deny's own parser accepts each form, offline and online. The parser is the oracle, not this
    /// source: the first version passed `check --disable-fetch`, which cargo-deny 0.20.2 refuses ("unexpected
    /// argument"), and a source comparison stayed green on it.
    #[test]
    fn ct_ws_46_offline_deny_calls_parse_and_never_fetch() {
        let meta = std::path::Path::new("target/xtask/deny-canary/x/metadata.json");
        let cfg = std::path::Path::new("deny.toml");
        for offline in [false, true] {
            let forms = [
                deny_root_args(offline),
                deny_nested_args(offline, "plugins/Cargo.toml", "deny.toml"),
                crate::deps::canary_deny_args(offline, meta, cfg),
            ];
            for args in forms
                .iter()
                .chain(offline.then(deny_offline_db_args).iter())
            {
                assert_eq!(args.iter().any(|a| a == "--offline"), offline, "{args:?}");
                assert!(deny_parses(args), "cargo-deny refuses {args:?}");
            }
        }
        // the oracle can fail: the first version's form is refused
        let bad: Vec<OsString> = ["deny", "--locked", "check", "--disable-fetch"]
            .map(OsString::from)
            .to_vec();
        assert!(
            !deny_parses(&bad),
            "the parser oracle accepted an unknown argument"
        );
        // PRESERVE: online, the root check is exactly the base form
        assert_eq!(
            deny_root_args(false),
            ["deny", "--locked", "check"].map(OsString::from)
        );
    }

    /// CT-WS-47 (SEAM-01 0.26), the preserved half: the default-feature workspace test step keeps its selection
    /// (every member, default features, the locked lockfile). Changed expectation in 0.54: it gains `--no-fail-fast`
    /// (CT-WS-67), which selects no other package or feature.
    #[test]
    fn ct_ws_47_default_test_step_is_unchanged() {
        assert_eq!(
            DEFAULT_TEST_ARGS,
            ["test", "--workspace", "--locked", "--no-fail-fast"]
        );
        assert!(!DEFAULT_TEST_ARGS.contains(&"--all-features"));
    }

    /// CT-WS-67 (0.54): both test steps carry `--no-fail-fast`, so a red test step has run every test binary; the
    /// train's flake re-run of the failed targets then covers every failure (OPS-train-speedup-2.md §2.2, H1 (a)).
    #[test]
    fn ct_ws_67_both_test_steps_run_every_binary() {
        assert!(DEFAULT_TEST_ARGS.contains(&"--no-fail-fast"));
        let feature = feature_step_args(FeatureStep::Test, &pkgs());
        assert!(feature.iter().any(|a| a == "--no-fail-fast"), "{feature:?}");
        // the lint steps never take it (clippy has no such flag)
        let lint = feature_step_args(FeatureStep::Clippy, &pkgs());
        assert!(!lint.iter().any(|a| a == "--no-fail-fast"), "{lint:?}");
    }

    /// The `== ci:` step names of a real train run, in order (train-20261104T002842Z's union `ci.out`, the train's
    /// recorded output): an oracle independent of `STEPS`.
    const REAL_RUN: &str =
        include_str!("../../build-train/fixtures/train-speedup/ci-002842Z-steps.txt");

    fn real_steps() -> Vec<&'static str> {
        REAL_RUN
            .lines()
            .filter_map(|l| l.strip_prefix("== ci: "))
            .filter_map(|l| l.rsplit_once(": ").map(|(name, _)| name))
            .collect()
    }

    /// The compile steps, named here independently of `PREFLIGHT_STEPS` and `STEPS`: none may join the static
    /// pre-flight but [`PREFLIGHT_COMPILE_EXCEPTION`].
    const COMPILE_STEPS: &[&str] = &[
        "test (xtask)",
        "clippy",
        "clippy (feature packages, all features)",
        "test",
        "test (feature packages, all features)",
        "test (agent card bed, bed-probe-root)",
        "test (cp-019 tikv-pd-fit example, three feature sets)",
        "test (bed builds, bed features)",
        "zero-provider build",
        "plugins (build)",
        "fuzz (build)",
    ];

    /// The pre-flight's one compile step (XO GO, 10 November 2026: batch 33 went red 38 minutes into its union on an
    /// xtask unit test the pre-flight did not run). Named here, never read from the code under test.
    const PREFLIGHT_COMPILE_EXCEPTION: &str = "test (xtask)";

    /// The static steps a fast failure must surface on before any build or test (XO GO, 10 November 2026).
    const STATIC_FIRST: &[&str] = &[
        "fmt",
        "check-seams",
        "check-schemas",
        "check-layers",
        "check-deps",
        "test (xtask)",
    ];

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_owned()).collect()
    }

    /// The card bed step tests the agent with `bed-probe-root` alone: never `--all-features` (the generic build) and
    /// never `generic`, and the train runs it (a pilot step).
    #[test]
    fn the_agent_card_bed_step_runs_bed_probe_root_without_generic() {
        let a = AGENT_CARD_BED_TEST_ARGS;
        assert!(a.windows(2).any(|w| w == ["-p", "nv-stx-agent"]), "{a:?}");
        assert!(
            a.windows(2).any(|w| w == ["--features", "bed-probe-root"]),
            "{a:?}"
        );
        assert!(
            !a.iter()
                .any(|x| x.contains("generic") || *x == "--all-features"),
            "{a:?}"
        );
        assert!(PILOT_STEPS.contains(&"test (agent card bed, bed-probe-root)"));
    }

    /// The tikv-pd-fit step tests that example of CP-019 alone, three times: default features, `bed-config-source`
    /// alone, every feature. Never a second package or `--workspace`, so nothing unifies in; under `--nextest` each
    /// keeps its example and features. The train runs it (a pilot step).
    #[test]
    fn the_tikv_pd_fit_step_tests_the_example_alone_under_three_feature_sets() {
        let sets: Vec<Vec<&str>> = TIKV_PD_FIT_EXAMPLE_TEST_ARGS
            .iter()
            .map(|a| {
                assert_eq!(
                    a[..7],
                    [
                        "test",
                        "--locked",
                        "--no-fail-fast",
                        "-p",
                        "nv-stx-cp-019-tikv-metadata",
                        "--example",
                        "tikv-pd-fit"
                    ],
                    "{a:?}"
                );
                assert_eq!(a.iter().filter(|x| **x == "-p").count(), 1, "{a:?}");
                assert!(!a.contains(&"--workspace"), "{a:?}");
                let n = nextest_args(&s(a), None);
                assert!(
                    n.windows(2).any(|w| w == ["--example", "tikv-pd-fit"]),
                    "{n:?}"
                );
                a[7..].to_vec()
            })
            .collect();
        assert_eq!(
            sets,
            [
                vec![],
                vec!["--features", "bed-config-source"],
                vec!["--all-features"]
            ]
        );
        assert!(PILOT_STEPS.contains(&"test (cp-019 tikv-pd-fit example, three feature sets)"));
    }

    /// The oracle for the tikv-pd-fit step's graphs is cargo's own feature resolver, not the argument list: `cargo
    /// tree` (it compiles nothing) on each invocation's `-p` and feature flags resolves CP-019 to one branch of
    /// `not_built()`'s cfg each: no `test-doubles` and no `bed-config-source`; `bed-config-source` without
    /// `test-doubles`, exactly as the storage bed build (`nv-stx-storage --features bed-config-source`) resolves it; and
    /// `test-doubles`. Falsification: the `test` step's forms, `--workspace` and a scoped CP-019 change (which pulls
    /// storage in), both resolve CP-019 with `test-doubles`, so that step never runs the first two branches.
    #[test]
    fn the_tikv_pd_fit_step_covers_each_cfg_branch_of_cp019() {
        let root = crate::root();
        let features = |args: &[&str]| -> std::collections::BTreeSet<String> {
            let mut c = Command::new("cargo");
            c.current_dir(&root)
                .args([
                    "tree",
                    "--locked",
                    "-e",
                    "features",
                    "-i",
                    "nv-stx-cp-019-tikv-metadata",
                ])
                .args(args);
            run_capture(&mut c)
                .expect("cargo tree runs (harness)")
                .lines()
                .filter_map(|l| l.split_once("nv-stx-cp-019-tikv-metadata feature \""))
                .filter_map(|(_, r)| r.split_once('"').map(|(f, _)| f.to_owned()))
                .collect()
        };
        let resolver_args = |a: &[&str]| -> Vec<String> {
            let mut v = Vec::new();
            let mut it = a.iter();
            while let Some(x) = it.next() {
                if matches!(*x, "-p" | "--features") {
                    v.push((*x).to_owned());
                    v.extend(it.next().map(|y| (*y).to_owned()));
                } else if *x == "--all-features" {
                    v.push((*x).to_owned());
                }
            }
            v
        };
        let got: Vec<std::collections::BTreeSet<String>> = TIKV_PD_FIT_EXAMPLE_TEST_ARGS
            .iter()
            .map(|a| {
                let v = resolver_args(a);
                features(&v.iter().map(String::as_str).collect::<Vec<_>>())
            })
            .collect();
        let has = |set: &std::collections::BTreeSet<String>, f: &str| set.contains(f);
        assert!(
            !has(&got[0], "test-doubles") && !has(&got[0], "bed-config-source"),
            "{:?}",
            got[0]
        );
        assert!(
            !has(&got[1], "test-doubles") && has(&got[1], "bed-config-source"),
            "{:?}",
            got[1]
        );
        assert!(has(&got[2], "test-doubles"), "{:?}", got[2]);
        // the storage bed build's CP-019, normal edges only, is the second invocation's
        let mut bed = Command::new("cargo");
        bed.current_dir(&root).args([
            "tree",
            "--locked",
            "-e",
            "normal,build,features",
            "-i",
            "nv-stx-cp-019-tikv-metadata",
            "-p",
            "nv-stx-storage",
            "--features",
            "bed-config-source",
        ]);
        let bed: std::collections::BTreeSet<String> = run_capture(&mut bed)
            .expect("cargo tree runs (harness)")
            .lines()
            .filter_map(|l| l.split_once("nv-stx-cp-019-tikv-metadata feature \""))
            .filter_map(|(_, r)| r.split_once('"').map(|(f, _)| f.to_owned()))
            .collect();
        assert_eq!(bed, got[1]);
        // falsification: the `test` step's own forms never leave test-doubles off
        assert!(has(&features(&["--workspace"]), "test-doubles"));
        assert!(has(
            &features(&["-p", "nv-stx-cp-019-tikv-metadata", "-p", "nv-stx-storage"]),
            "test-doubles"
        ));
    }

    /// The bed build step tests each data service alone with exactly the bed features its bed build ships. The oracle
    /// is the kit script that builds the bed (`dist "$K/kit" <pkg> <bin> <features>` in
    /// `tools/bench/s120/build-x86-kit.sh`), not this file's list. Never `--workspace`, `--all-features` or a second
    /// package, so nothing unifies in; under `--nextest` each keeps its package and features. The train runs it.
    #[test]
    fn the_bed_build_step_tests_each_service_with_its_kit_features() {
        let kit = std::fs::read_to_string(crate::root().join("tools/bench/s120/build-x86-kit.sh"))
            .expect("the bed kit script (harness)");
        let shipped: std::collections::BTreeMap<String, String> = kit
            .lines()
            .filter_map(|l| l.trim().strip_prefix("dist \"$K/kit\" "))
            .filter_map(|r| {
                let w: Vec<&str> = r.split_whitespace().collect();
                (w.len() == 3).then(|| (w[0].to_owned(), w[2].to_owned()))
            })
            .collect();
        let tested: std::collections::BTreeMap<String, String> = BED_BUILD_TEST_ARGS
            .iter()
            .map(|a| {
                assert_eq!(
                    a[..4],
                    ["test", "--locked", "--no-fail-fast", "-p"],
                    "{a:?}"
                );
                assert_eq!(a.len(), 7, "{a:?}");
                assert_eq!(a[5], "--features", "{a:?}");
                let n = nextest_args(&s(a), None);
                assert!(n.windows(2).any(|w| w == ["-p", a[4]]), "{n:?}");
                assert!(n.windows(2).any(|w| w == ["--features", a[6]]), "{n:?}");
                (a[4].to_owned(), a[6].to_owned())
            })
            .collect();
        assert_eq!(
            tested.len(),
            BED_BUILD_TEST_ARGS.len(),
            "one invocation per service"
        );
        assert!(!shipped.is_empty(), "the kit script names its bed builds");
        assert_eq!(tested, shipped);
        assert!(PILOT_STEPS.contains(&"test (bed builds, bed features)"));
    }

    /// cargo's own feature resolver is the oracle that the bed build step reaches the bed-only code: under the storage
    /// invocation storage resolves `bed-config-source` and `bed-file-identity`. Falsification: the default `test`
    /// step's form (`--workspace`) never resolves `bed-config-source`, so without this step no default-feature test of
    /// the bed build runs (the feature-package step runs it only under `--all-features`, which masked main c256f0b74's
    /// red).
    #[test]
    fn the_bed_build_step_resolves_the_bed_features() {
        let root = crate::root();
        let features = |pkg: &str, args: &[&str]| -> std::collections::BTreeSet<String> {
            let mut c = Command::new("cargo");
            c.current_dir(&root)
                .args(["tree", "--locked", "-e", "features", "-i", pkg])
                .args(args);
            let tag = format!("{pkg} feature \"");
            run_capture(&mut c)
                .expect("cargo tree runs (harness)")
                .lines()
                .filter_map(|l| l.split_once(tag.as_str()))
                .filter_map(|(_, r)| r.split_once('"').map(|(f, _)| f.to_owned()))
                .collect()
        };
        let storage = BED_BUILD_TEST_ARGS
            .iter()
            .find(|a| a[4] == "nv-stx-storage")
            .expect("storage's bed build is tested");
        let got = features("nv-stx-storage", &storage[3..]);
        assert!(got.contains("bed-config-source"), "{got:?}");
        assert!(got.contains("bed-file-identity"), "{got:?}");
        let workspace = features("nv-stx-storage", &["--workspace"]);
        assert!(!workspace.contains("bed-config-source"), "{workspace:?}");
    }

    /// SEAM-13 §3.15a, INV-ID-56: no production build of the development KMS contains the unsigned admission-signers
    /// decoder. cargo's own feature resolver is the oracle, on a product build's graph (`-e normal,build,features`: no
    /// dev edges, so no dev-dependency features unify in): nv-stx-kms with its default features, and its `generic`
    /// set alone, never resolve `nv-stx-identity` feature `bed-files`. Falsification: the bed build's
    /// `dev-admission-signers` (the feature the bed build step tests) does, so the probe sees the feature when it is
    /// there.
    #[test]
    fn a_product_kms_build_never_resolves_the_bed_signers_decoder() {
        let root = crate::root();
        let identity = |args: &[&str]| -> std::collections::BTreeSet<String> {
            let mut c = Command::new("cargo");
            c.current_dir(&root)
                .args([
                    "tree",
                    "--locked",
                    "-e",
                    "normal,build,features",
                    "-i",
                    "nv-stx-identity",
                    "-p",
                    "nv-stx-kms",
                ])
                .args(args);
            run_capture(&mut c)
                .expect("cargo tree runs (harness)")
                .lines()
                .filter_map(|l| l.split_once("nv-stx-identity feature \""))
                .filter_map(|(_, r)| r.split_once('"').map(|(f, _)| f.to_owned()))
                .collect()
        };
        let default = identity(&[]);
        assert!(
            default.contains("default"),
            "HARNESS: the probe reads nv-stx-identity's features: {default:?}"
        );
        assert!(!default.contains("bed-files"), "{default:?}");
        let generic = identity(&["--no-default-features", "--features", "generic"]);
        assert!(
            generic.contains("default"),
            "HARNESS: the probe reads nv-stx-identity's features: {generic:?}"
        );
        assert!(!generic.contains("bed-files"), "{generic:?}");
        let kms = BED_BUILD_TEST_ARGS
            .iter()
            .find(|a| a[4] == "nv-stx-kms")
            .expect("the development KMS's bed build is tested");
        let bed = identity(&["--features", kms[6]]);
        assert!(bed.contains("bed-files"), "{bed:?}");
    }

    /// §7d item 1: under `--nextest` a test step keeps cargo test's packages, features and flags; only the runner
    /// changes, plus the doctests nextest does not run, for the packages that have a library.
    /// Every step that runs its commands through `test_cmds` loads the workspace metadata (`METADATA_TEST_STEPS`), so
    /// `--only <that step>` (an attribution run) never runs doctests on a bin-only package. The oracle is this file's
    /// own source: each test step's block (from one step call to the next) that calls the test command builder.
    #[test]
    fn every_step_using_test_cmds_loads_the_workspace_metadata() {
        let src = include_str!("ci.rs");
        let starts: Vec<usize> = src.match_indices("r.step(\"").map(|(i, _)| i).collect();
        let mut found = Vec::new();
        for (k, &i) in starts.iter().enumerate() {
            let block = &src[i..starts.get(k + 1).copied().unwrap_or(src.len())];
            let name = block["r.step(\"".len()..]
                .split('"')
                .next()
                .unwrap_or_default();
            // a test step's own block; `--parallel` also starts the feature tests early inside the clippy step's
            // block, which `test (feature packages, all features)` covers
            if name.starts_with("test") && block.contains("test_cmds(") {
                found.push(name.to_owned());
            }
        }
        assert!(found.len() >= 4, "{found:?}");
        for f in &found {
            assert!(
                METADATA_TEST_STEPS.contains(&f.as_str()),
                "{f} runs test_cmds but does not load the workspace metadata"
            );
        }
    }

    #[test]
    fn a_nextest_step_runs_the_same_packages_and_then_their_doctests() {
        let scoped = s(&[
            "test",
            "--locked",
            "--no-fail-fast",
            "-p",
            "lib-a",
            "-p",
            "bin-b",
        ]);
        assert_eq!(
            nextest_args(&scoped, Some("16")),
            s(&[
                "nextest",
                "run",
                "--locked",
                "--no-fail-fast",
                "-p",
                "lib-a",
                "-p",
                "bin-b",
                "--no-tests=warn",
                "--test-threads=16"
            ])
        );
        // a bad or missing thread count leaves nextest's default
        assert_eq!(
            nextest_args(&scoped, Some("x")).last().map(String::as_str),
            Some("--no-tests=warn")
        );
        assert_eq!(
            nextest_args(&scoped, None).last().map(String::as_str),
            Some("--no-tests=warn")
        );
        let has_lib = |p: &str| p != "bin-b";
        assert_eq!(
            doctest_args(&scoped, &has_lib),
            Some(s(&[
                "test",
                "--doc",
                "--locked",
                "--no-fail-fast",
                "-p",
                "lib-a"
            ]))
        );
        // only bin-only packages in scope: no doctest run (cargo would refuse it)
        let bins = s(&["test", "--locked", "--no-fail-fast", "-p", "bin-b"]);
        assert_eq!(doctest_args(&bins, &has_lib), None);
        // the whole workspace and the feature step keep their flags
        let ws = s(DEFAULT_TEST_ARGS);
        assert_eq!(
            doctest_args(&ws, &has_lib),
            Some(s(&[
                "test",
                "--doc",
                "--workspace",
                "--locked",
                "--no-fail-fast"
            ]))
        );
        let feat = feature_step_args(FeatureStep::Test, &s(&["lib-a"]));
        assert_eq!(
            nextest_args(&feat, None),
            s(&[
                "nextest",
                "run",
                "--locked",
                "--all-features",
                "--no-fail-fast",
                "-p",
                "lib-a",
                "--no-tests=warn"
            ])
        );
    }

    /// CT-WS-67 PRESERVE: no selection is every step (what `--all` runs), and `STEPS` is the 23 steps in the order a
    /// real train run printed them, plus the advisory-database fetch main added later (CT-WS-46), which runs just before `check-deps`,
    /// the agent card bed tests, just after the feature-package tests, CP-019's tikv-pd-fit example tests just after
    /// those, and
    /// `check-allow-all` (WP-D0-17 task 5), just after `check-unsafe`. The fixture is a recorded run and stays as recorded.
    /// Since the XO's static-first GO (10 November 2026) the run order is that list split in two, each half keeping its
    /// recorded order: the steps outside `COMPILE_STEPS` first, then `test (xtask)`, then the compile steps.
    #[test]
    fn ct_ws_67_no_selection_runs_every_step_in_order() {
        assert_eq!(selection(&[], false).expect("no selection"), None);
        assert_eq!(real_steps().len(), 23, "the fixture holds a whole run");
        let mut want = real_steps();
        let at = want
            .iter()
            .position(|n| *n == "check-deps")
            .expect("check-deps in the recorded run");
        want.insert(at, "cargo deny fetch (advisory database)");
        // and the agent's card bed tests (XO, 6 November 2026), just after the feature-package tests
        let at = want
            .iter()
            .position(|n| *n == "test (feature packages, all features)")
            .expect("the feature-package tests in the recorded run");
        want.insert(at + 1, "test (agent card bed, bed-probe-root)");
        // and CP-019's tikv-pd-fit example tests (XO, 9 November 2026), just after the agent card bed tests
        want.insert(
            at + 2,
            "test (cp-019 tikv-pd-fit example, three feature sets)",
        );
        // and the bed builds' tests (XO directive 3, 12 November 2026), just after the tikv-pd-fit tests
        want.insert(at + 3, "test (bed builds, bed features)");
        let at = want
            .iter()
            .position(|n| *n == "check-unsafe")
            .expect("check-unsafe in the recorded run");
        want.insert(at + 1, "check-allow-all");
        // static first: a stable split by the independent compile list, the xtask unit tests between the halves
        let (compile, mut want): (Vec<&str>, Vec<&str>) =
            want.into_iter().partition(|n| COMPILE_STEPS.contains(n));
        want.push("test (xtask)");
        want.extend(compile);
        assert_eq!(STEPS, want.as_slice());
        assert_eq!(STEPS.len(), 29);
        let r = Runner::new(&None);
        assert!(STEPS.iter().all(|n| r.selected(n)));
    }

    /// CT-WS-67 DENY: `--preflight` selects exactly the static pre-flight set, whose only compile step is the named
    /// exception `test (xtask)` (XO GO, 10 November 2026); every other compile step is refused there. An unknown name
    /// and the two flags together are refused.
    #[test]
    fn ct_ws_67_preflight_is_exactly_the_static_set_and_bad_selections_are_refused() {
        let pf = selection(&[], true)
            .expect("preflight")
            .expect("a selection");
        let mut want: Vec<&str> = PREFLIGHT_STEPS.to_vec();
        want.sort_unstable();
        let mut got = pf.clone();
        got.sort_unstable();
        assert_eq!(got, want);
        assert_eq!(
            pf.len(),
            9,
            "the pilot's eight static steps and the xtask unit tests"
        );
        assert!(pf.iter().all(|n| PILOT_STEPS.contains(n)), "{pf:?}");
        for c in COMPILE_STEPS {
            assert!(STEPS.contains(c), "{c} is a ci step");
            if *c == PREFLIGHT_COMPILE_EXCEPTION {
                assert!(pf.contains(c), "{c} is the pre-flight's one compile step");
            } else {
                assert!(!pf.contains(c), "{c} compiles and is not a static step");
            }
        }
        let compiling: Vec<&&str> = pf.iter().filter(|n| COMPILE_STEPS.contains(n)).collect();
        assert_eq!(
            compiling,
            [&PREFLIGHT_COMPILE_EXCEPTION],
            "one compile step"
        );
        // in run order, a subsequence of STEPS
        let order: Vec<usize> = pf
            .iter()
            .filter_map(|n| STEPS.iter().position(|s| s == n))
            .collect();
        assert!(order.windows(2).all(|w| w[0] < w[1]), "{pf:?}");
        let e = selection(&s(&["tset"]), false).expect_err("unknown step");
        assert!(e.to_string().contains("unknown step"), "{e}");
        assert!(
            e.to_string().contains("verification manifest"),
            "names the valid steps: {e}"
        );
        let e = selection(&s(&["fmt"]), true).expect_err("both flags");
        assert!(e.to_string().contains("mutually exclusive"), "{e}");
    }

    /// A synthetic workspace: `a`; `b` depends on `a`; `c` dev-depends on `b`; `d` stands alone; `p` is a plugin (the
    /// nested workspace) that depends on `a`.
    fn ws_abcd() -> crate::workspace::Workspace {
        use crate::workspace::{Dep, DepKind, Pkg, Workspace};
        let root = std::path::PathBuf::from("/repo");
        let pkg = |name: &str, dir: &str, deps: &[(&str, DepKind)]| Pkg {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: root.join(dir),
            meta: None,
            deps: deps
                .iter()
                .map(|(n, k)| Dep {
                    name: (*n).to_owned(),
                    kind: *k,
                    optional: false,
                    features: Vec::new(),
                    first_party: true,
                    vendored: false,
                })
                .collect(),
            features: Default::default(),
            targets: Vec::new(),
            links: None,
        };
        let mut ws = Workspace {
            root: root.clone(),
            ..Workspace::default()
        };
        for p in [
            pkg("a", "crates/a", &[]),
            pkg("b", "crates/b", &[("a", DepKind::Normal)]),
            pkg("c", "services/c", &[("b", DepKind::Dev)]),
            pkg("d", "crates/d", &[]),
            pkg("p", "plugins/p", &[("a", DepKind::Normal)]),
        ] {
            ws.pkgs.insert(p.name.clone(), p);
        }
        ws
    }

    /// PROCESS: pilot §7c item 1: a Rust change tests its own package and every package that depends on it, through
    /// any dependency kind, and nothing else; docs and lab tooling add nothing; a file outside every package that a
    /// test may read (a schema, the lockfile, a seam document) or no change list at all tests the whole workspace.
    #[test]
    fn a_rust_change_tests_only_its_crates_and_their_reverse_deps() {
        let ws = ws_abcd();
        let set = |v: &[&str]| -> Option<std::collections::BTreeSet<String>> {
            Some(v.iter().map(|s| (*s).to_owned()).collect())
        };
        assert_eq!(
            affected_packages(&ws, &s(&["crates/a/src/lib.rs"])),
            set(&["a", "b", "c"])
        );
        assert_eq!(
            affected_packages(&ws, &s(&["crates/d/Cargo.toml", "README.md"])),
            set(&["d"])
        );
        assert_eq!(
            affected_packages(
                &ws,
                &s(&[
                    "PLANS/implementation/notes/x.md",
                    "tools/build-train/train.sh",
                    ".claude/skills/nv-stx-dev-deploy/scripts/offcard_build.py",
                    "plugins/p/src/lib.rs",
                ])
            ),
            set(&[]),
            "docs, lab tooling and the nested plugins workspace affect no root package"
        );
        for whole in [
            "schemas/records/md/x.json",
            "Cargo.lock",
            "PLANS/architecture/seams/SEAM-07-s3-api.md",
            ".claude/commands/check-security.md",
            "tools/build-train/x.rs",
        ] {
            assert_eq!(affected_packages(&ws, &s(&[whole])), None, "{whole}");
        }
        assert_eq!(affected_packages(&ws, &[]), None, "no change list");
        assert_eq!(
            scoped_test_args(&set(&["a", "b"])),
            s(&["test", "--locked", "--no-fail-fast", "-p", "a", "-p", "b"])
        );
        assert_eq!(scoped_test_args(&None), s(DEFAULT_TEST_ARGS));
    }

    /// A package whose tests run another package's binary pulls that package into scope (`TEST_BINARY_NEEDS`), and
    /// the reverse holds too: a change to the binary's package alone pulls the tester in.
    #[test]
    fn a_tester_of_another_packages_binary_pulls_that_package_into_scope() {
        use crate::workspace::{Pkg, Workspace};
        let root = std::path::PathBuf::from("/repo");
        let pkg = |name: &str, dir: &str| Pkg {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: root.join(dir),
            meta: None,
            deps: Vec::new(),
            features: Default::default(),
            targets: Vec::new(),
            links: None,
        };
        let mut ws = Workspace {
            root: root.clone(),
            ..Workspace::default()
        };
        for p in [
            pkg("nv-stx-pdk-mcp", "tools/pdk-mcp"),
            pkg("nv-stxctl", "tools/nv-stxctl"),
            pkg("other", "crates/other"),
        ] {
            ws.pkgs.insert(p.name.clone(), p);
        }
        let set = |v: &[&str]| -> Option<std::collections::BTreeSet<String>> {
            Some(v.iter().map(|s| (*s).to_owned()).collect())
        };
        assert!(TEST_BINARY_NEEDS.contains(&("nv-stx-pdk-mcp", "nv-stxctl")));
        assert_eq!(
            affected_packages(&ws, &s(&["tools/pdk-mcp/src/protocol.rs"])),
            set(&["nv-stx-pdk-mcp", "nv-stxctl"])
        );
        assert_eq!(
            scoped_test_args(&affected_packages(
                &ws,
                &s(&["tools/pdk-mcp/README.md", "tools/pdk-mcp/src/main.rs"])
            )),
            s(&[
                "test",
                "--locked",
                "--no-fail-fast",
                "-p",
                "nv-stx-pdk-mcp",
                "-p",
                "nv-stxctl"
            ])
        );
        assert_eq!(
            affected_packages(&ws, &s(&["tools/nv-stxctl/src/remote.rs"])),
            set(&["nv-stx-pdk-mcp", "nv-stxctl"]),
            "the reverse pull: the binary's package pulls its tester in"
        );
        assert_eq!(
            affected_packages(&ws, &s(&["crates/other/src/lib.rs"])),
            set(&["other"])
        );
    }

    /// Every `TEST_BINARY_NEEDS` row names two packages that exist in the real workspace, and the second builds a
    /// binary of its own name: a rename can never turn the rule into a silent no-op.
    #[test]
    fn test_binary_needs_name_real_packages_and_binaries() {
        let ws = crate::workspace::Workspace::load(&crate::root())
            .expect("workspace metadata loads (harness)");
        for (tests, bin) in TEST_BINARY_NEEDS {
            assert!(
                ws.pkgs.contains_key(*tests),
                "{tests} is a workspace package"
            );
            let p = ws
                .pkgs
                .get(*bin)
                .unwrap_or_else(|| panic!("{bin} is a workspace package"));
            assert!(
                p.targets
                    .iter()
                    .any(|t| t.name == *bin && t.kind.iter().any(|k| k == "bin")),
                "{bin} builds a binary named {bin}"
            );
        }
    }

    /// WP-D1-08 (#1672 review MED-1): a change under `plugins/` selects `nv-stx-plugin`'s tests, which build the
    /// checked-in `plugins/pdk-probe`; it never selects a package that reads nothing there, and a root change alone
    /// still selects only its own crates.
    #[test]
    fn a_plugins_change_selects_the_tests_that_build_the_probe() {
        use crate::workspace::{Pkg, Workspace};
        let root = std::path::PathBuf::from("/repo");
        let pkg = |name: &str, dir: &str| Pkg {
            name: name.to_owned(),
            version: "0.1.0".to_owned(),
            dir: root.join(dir),
            meta: None,
            deps: Vec::new(),
            features: Default::default(),
            targets: Vec::new(),
            links: None,
        };
        let mut ws = Workspace {
            root: root.clone(),
            ..Workspace::default()
        };
        let readers = [
            ("nv-stx-plugin", "tools/nv-stx-plugin"),
            ("nv-stx-extension", "crates/nv-stx-extension"),
            (
                "nv-stx-cp-019-tikv-metadata",
                "providers/cp-019-tikv-metadata",
            ),
            ("xtask", "tools/xtask"),
        ];
        let set = |v: &[&str]| -> Option<std::collections::BTreeSet<String>> {
            Some(v.iter().map(|s| (*s).to_owned()).collect())
        };
        // one row per entry: a workspace holding only that reader selects exactly it for a plugins/ change
        for (name, dir) in readers {
            let mut one = Workspace {
                root: root.clone(),
                ..Workspace::default()
            };
            for p in [
                pkg(name, dir),
                pkg("other", "crates/other"),
                pkg("nv-stx-pdk-probe", "plugins/pdk-probe"),
            ] {
                one.pkgs.insert(p.name.clone(), p);
            }
            assert!(
                TESTS_READ_PATHS.contains(&("plugins/", name)),
                "{name} has a row"
            );
            assert_eq!(
                affected_packages(&one, &s(&["plugins/pdk-probe/src/main.rs"])),
                set(&[name]),
                "{name}"
            );
        }
        for p in [
            pkg("nv-stx-plugin", "tools/nv-stx-plugin"),
            pkg("other", "crates/other"),
            pkg("nv-stx-pdk-probe", "plugins/pdk-probe"),
        ] {
            ws.pkgs.insert(p.name.clone(), p);
        }
        for f in [
            "plugins/pdk-probe/src/main.rs",
            "plugins/pdk-probe/Cargo.toml",
            "plugins/Cargo.toml",
            "plugins/Cargo.lock",
            "plugins/rust-toolchain.toml",
            "plugins/cp-007-validator/src/main.rs",
        ] {
            assert_eq!(
                affected_packages(&ws, &s(&[f])),
                set(&["nv-stx-plugin"]),
                "{f}"
            );
        }
        assert_eq!(
            affected_packages(
                &ws,
                &s(&["plugins/pdk-probe/src/main.rs", "crates/other/src/lib.rs"])
            ),
            set(&["nv-stx-plugin", "other"])
        );
        assert_eq!(
            affected_packages(&ws, &s(&["crates/other/src/lib.rs"])),
            set(&["other"]),
            "a root change alone selects no plugin tests"
        );
        assert_eq!(
            affected_packages(&ws, &s(&["fuzz/fuzz_targets/x.rs"])),
            set(&[]),
            "the fuzz workspace is read by no root test"
        );
        assert_eq!(
            scoped_test_args(&affected_packages(
                &ws,
                &s(&["plugins/pdk-probe/src/main.rs"])
            )),
            s(&["test", "--locked", "--no-fail-fast", "-p", "nv-stx-plugin"])
        );
        // every reader at once
        for (name, dir) in readers {
            let p = pkg(name, dir);
            ws.pkgs.insert(p.name.clone(), p);
        }
        assert_eq!(
            affected_packages(&ws, &s(&["plugins/Cargo.lock"])),
            set(&[
                "nv-stx-plugin",
                "nv-stx-extension",
                "nv-stx-cp-019-tikv-metadata",
                "xtask"
            ])
        );
    }

    /// Every `TESTS_READ_PATHS` row names a package of the real workspace and a directory of the real tree, so a
    /// rename can never turn the rule into a silent no-op.
    #[test]
    fn tests_read_paths_name_real_packages_and_directories() {
        let root = crate::root();
        let ws =
            crate::workspace::Workspace::load(&root).expect("workspace metadata loads (harness)");
        for (prefix, tests) in TESTS_READ_PATHS {
            assert!(
                ws.pkgs.contains_key(*tests),
                "{tests} is a workspace package"
            );
            assert!(
                root.join(prefix).is_dir(),
                "{prefix} is a directory of the tree"
            );
        }
    }

    /// PROCESS: pilot: no flag runs exactly the builds, the tests, check-secrets, check-allow-all and the dependency
    /// guards, check-seams, evidence validate and the fast static checks, in `STEPS` order, and none of the coverage,
    /// benchmark-definition or verification-manifest checks;
    /// `--all` is every step; `--only` and `--preflight` keep their meaning; `--all` with either is refused.
    #[test]
    fn pilot_default_is_builds_tests_secrets_and_dependency_guards() {
        let got = resolve(&[], false, false)
            .expect("no flag")
            .expect("a selection");
        assert_eq!(got, PILOT_STEPS, "PILOT_STEPS is in STEPS order");
        for c in COMPILE_STEPS {
            assert!(got.contains(c), "{c} is a build or test step and must run");
        }
        assert!(got.contains(&"check-secrets"));
        assert!(
            got.contains(&"check-allow-all"),
            "SEAM-14 INV-AUZ-48 gates every train"
        );
        // XO, 7 November 2026: check-seams gates every train's union (and the member pre-flight when the train runs it,
        // TRAIN_PREFLIGHT=on); INV-WS-30 reached main through #933 because no train step ran it
        assert!(
            got.contains(&"check-seams"),
            "check-seams is a pilot merge gate"
        );
        assert!(
            PREFLIGHT_STEPS.contains(&"check-seams"),
            "check-seams is in the static pre-flight set"
        );
        // XO, 8 November 2026: evidence validate gates every train and the member pre-flight; 331 CT-WS-40 errors
        // reached main because no train step ran it
        assert!(
            got.contains(&"evidence validate") && PREFLIGHT_STEPS.contains(&"evidence validate"),
            "evidence validate is a pilot merge gate and a static pre-flight step"
        );
        for gone in [
            "coverage-check",
            "evidence validate (benchmarks)",
            "verification manifest",
        ] {
            assert!(STEPS.contains(&gone), "{gone} is still a ci step for --all");
            assert!(!got.contains(&gone), "{gone} is not a pilot merge gate");
        }
        assert_eq!(resolve(&[], false, true).expect("--all"), None);
        assert_eq!(
            resolve(&s(&["check-seams"]), false, false).expect("--only"),
            Some(vec!["check-seams"])
        );
        assert_eq!(
            resolve(&[], true, false).expect("--preflight"),
            selection(&[], true).expect("--preflight")
        );
        assert!(resolve(&s(&["fmt"]), false, true).is_err());
        assert!(resolve(&[], true, true).is_err());
    }

    /// XO GO, 10 November 2026: #1655's INV-WS-40 layering break merged green because the train's default `xtask ci`
    /// ran no check-layers. The default selection now gates the four fast static checks and (XO GO, 10 November 2026)
    /// the xtask unit tests, 26 of the 29 steps (the bed builds' tests since XO directive 3, 12 November 2026).
    #[test]
    fn pilot_selection_gates_the_fast_static_checks() {
        let got = resolve(&[], false, false)
            .expect("no flag")
            .expect("a selection");
        for gate in [
            "check-layers",
            "check-unsafe",
            "check-schemas",
            "codegen --check",
            "test (xtask)",
        ] {
            assert!(STEPS.contains(&gate), "{gate} is a ci step");
            assert!(got.contains(&gate), "{gate} is a pilot merge gate");
        }
        assert_eq!(got.len(), 26, "{got:?}");
        assert_eq!(STEPS.len(), 29);
    }

    /// XO GO, 10 November 2026 (batches 32 and 33 went red about 38 minutes into the union on check-seams and an xtask
    /// unit test): in `STEPS` and in `PILOT_STEPS` every static step comes before `clippy` and `test`, and so before
    /// every compile step but the xtask unit tests themselves.
    #[test]
    fn static_steps_run_before_clippy_and_test() {
        for (list, name) in [(STEPS, "STEPS"), (PILOT_STEPS, "PILOT_STEPS")] {
            let at = |n: &str| {
                list.iter()
                    .position(|s| *s == n)
                    .unwrap_or_else(|| panic!("{n} is in {name}"))
            };
            for st in STATIC_FIRST {
                for late in ["clippy", "test"] {
                    assert!(at(st) < at(late), "{name}: {st} must run before {late}");
                }
                for c in COMPILE_STEPS.iter().filter(|c| !STATIC_FIRST.contains(c)) {
                    assert!(at(st) < at(c), "{name}: {st} must run before {c}");
                }
            }
            // the advisory database is fetched just before check-deps reads it, and before the cargo deny steps
            assert_eq!(
                at("cargo deny fetch (advisory database)") + 1,
                at("check-deps"),
                "{name}"
            );
            assert!(at("cargo deny fetch (advisory database)") < at("cargo deny"));
            // the xtask unit tests come after every step that compiles nothing
            for n in list.iter().filter(|n| !COMPILE_STEPS.contains(n)) {
                assert!(at(n) < at("test (xtask)"), "{name}: {n} is static");
            }
        }
        // and run() calls them in that order: its source's first `r.step` calls
        let src = include_str!("ci.rs");
        let body = src
            .split("pub fn run(")
            .nth(1)
            .and_then(|b| b.split("#[cfg(test)]").next())
            .expect("run's body");
        let used: Vec<&str> = body
            .split("r.step(\"")
            .skip(1)
            .filter_map(|t| t.split('"').next())
            .collect();
        assert_eq!(used, STEPS, "run() calls the steps in STEPS order");
    }

    /// XO ruling (b), 13 November 2026: `--preflight` adds check-layers, in run order, for a change to a crate's or the
    /// root's Cargo.toml, Cargo.lock or the layer table, and leaves the static set unchanged for any other change.
    #[test]
    fn preflight_adds_check_layers_only_for_a_manifest_lockfile_or_layer_table_change() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        let pf = selection(&[], true).expect("preflight");
        assert!(!pf.unwrap().contains(&"check-layers"));
        for touched in [
            s(&["tools/nv-stxctl/Cargo.toml", "tools/nv-stxctl/src/main.rs"]),
            s(&["Cargo.toml"]),
            s(&["Cargo.lock"]),
            s(&["schemas/workspace/layers.toml"]),
        ] {
            assert!(layers_touched(&touched), "{touched:?}");
            let got = with_layers(selection(&[], true).expect("preflight"), true).unwrap();
            assert!(got.contains(&"check-layers"));
            let order: Vec<&str> = STEPS.iter().copied().filter(|x| got.contains(x)).collect();
            assert_eq!(got, order, "STEPS order");
            assert_eq!(got.len(), PREFLIGHT_STEPS.len() + 1);
        }
        for untouched in [
            s(&["crates/nv-stx-telemetry/src/explain.rs"]),
            s(&[
                "schemas/workspace/unsafe-allowlist.toml",
                "docs/Cargo.toml.md",
            ]),
            s(&[]),
        ] {
            assert!(!layers_touched(&untouched), "{untouched:?}");
        }
        let pf = selection(&[], true).expect("preflight");
        assert_eq!(with_layers(pf.clone(), false), pf);
        assert_eq!(with_layers(None, true), None);
    }

    /// The exact static pre-flight set (XO GO, 10 November 2026: the pilot's eight static steps and the xtask unit
    /// tests), in run order.
    #[test]
    fn preflight_steps_are_exactly_the_static_set_and_the_xtask_tests() {
        assert_eq!(
            PREFLIGHT_STEPS,
            [
                "fmt",
                "check-seams",
                "check-allow-all",
                "evidence validate",
                "check-secrets",
                "cargo deny",
                "cargo deny (plugins)",
                "cargo deny (fuzz)",
                "test (xtask)",
            ]
        );
        assert_eq!(
            selection(&[], true).expect("preflight"),
            Some(PREFLIGHT_STEPS.to_vec())
        );
        assert_eq!(
            XTASK_TEST_ARGS,
            ["test", "--locked", "--no-fail-fast", "-p", "xtask"]
        );
    }

    /// `--skip`: the build train's per-member pre-flight drops `test (xtask)` (the union's static phase runs it once);
    /// DENY: an unknown name is refused, and a skip never adds a step. PRESERVE: no skip is the selection unchanged.
    #[test]
    fn skip_drops_named_steps_and_refuses_unknown_names() {
        let pf = selection(&[], true).expect("preflight");
        assert_eq!(without(pf.clone(), &[]).expect("no skip"), pf);
        let train = without(pf, &s(&["test (xtask)"]))
            .expect("skip")
            .expect("a selection");
        assert_eq!(
            train,
            PREFLIGHT_STEPS
                .iter()
                .copied()
                .filter(|n| *n != "test (xtask)")
                .collect::<Vec<_>>()
        );
        assert!(
            train.iter().all(|n| !COMPILE_STEPS.contains(n)),
            "{train:?}"
        );
        // a skip of an unselected step changes nothing; --all is every step but the skipped
        let only = selection(&s(&["fmt"]), false).expect("only");
        assert_eq!(
            without(only, &s(&["clippy"])).expect("skip"),
            Some(vec!["fmt"])
        );
        let all = without(None, &s(&["fuzz (build)"]))
            .expect("skip")
            .expect("a selection");
        assert_eq!(all.len(), STEPS.len() - 1);
        assert!(!all.contains(&"fuzz (build)"));
        let e = without(None, &s(&["tset (xtask)"])).expect_err("unknown");
        assert!(e.to_string().contains("unknown step"), "{e}");
        let args = s(&["ci", "--preflight", "--skip", "test (xtask)"]);
        assert_eq!(skip_args(&args).expect("parse"), s(&["test (xtask)"]));
        assert!(skip_args(&s(&["ci", "--skip"])).is_err());
    }

    /// CT-WS-67: `--only` is repeatable, one exact name per flag (a name may hold a comma), and runs in `STEPS` order.
    #[test]
    fn ct_ws_67_only_takes_exact_names_in_run_order() {
        let args = s(&[
            "ci",
            "--only",
            "clippy (feature packages, all features)",
            "--only",
            "check-secrets",
            "--base",
            "x",
        ]);
        let only = only_args(&args).expect("parse");
        assert_eq!(
            only,
            s(&["clippy (feature packages, all features)", "check-secrets"])
        );
        // static first: check-secrets runs before the feature-package lint, whatever the flag order
        assert_eq!(
            selection(&only, false).expect("known").expect("selected"),
            vec!["check-secrets", "clippy (feature packages, all features)"]
        );
        assert!(only_args(&s(&["ci", "--only"])).is_err());
        assert!(only_args(&s(&["ci", "-j", "4"])).expect("none").is_empty());
    }

    /// CT-WS-67: an unselected step's command never runs, and a name missing from `STEPS` is an error.
    #[test]
    fn ct_ws_67_unselected_steps_do_not_run_and_unregistered_names_fail() {
        let sel = selection(&s(&["check-secrets"]), false).expect("known");
        let mut r = Runner::new(&sel);
        let mut ran = Vec::new();
        for name in STEPS {
            r.step(name, || {
                ran.push(*name);
                Ok(true)
            })
            .expect("registered");
        }
        assert_eq!(ran, ["check-secrets"]);
        assert_eq!(r.results, [("check-secrets", true)]);
        let e = r
            .step("lint everything", || Ok(true))
            .expect_err("unregistered");
        assert!(e.to_string().contains("not registered"), "{e}");
    }

    /// CT-WS-67: every step name `run` uses is registered, and every registered step is used exactly once (a source
    /// scan of this file's `r.step("…"` calls).
    #[test]
    fn ct_ws_67_every_step_run_uses_is_registered() {
        let src = include_str!("ci.rs");
        let body = src
            .split("pub fn run(")
            .nth(1)
            .and_then(|b| b.split("#[cfg(test)]").next())
            .expect("run's body");
        let used: Vec<&str> = body
            .split("r.step(\"")
            .skip(1)
            .filter_map(|t| t.split('"').next())
            .collect();
        for n in &used {
            assert!(STEPS.contains(n), "{n} is used by run but not in STEPS");
        }
        for n in STEPS {
            assert_eq!(
                used.iter().filter(|u| *u == n).count(),
                1,
                "{n} must be run exactly once"
            );
        }
    }

    /// Drives a Runner over `select` as `run()` does: every step of `STEPS` in order, with the two fail-fast stops
    /// right before `test (xtask)` and right before `clippy` (`fail_fast_stops_sit_after_the_static_block_and_the_xtask_tests`
    /// pins those places in `run()`'s source). A step in `fail` FAILs; one in `no_data` FAILs as NO DATA. Returns the
    /// steps whose command ran, the results and the steps the stop skipped.
    #[allow(clippy::type_complexity)]
    fn drive(
        select: Option<Vec<&'static str>>,
        fail: &[&str],
        no_data: &[&'static str],
    ) -> (
        Vec<&'static str>,
        Vec<(&'static str, bool)>,
        Vec<&'static str>,
    ) {
        let mut r = Runner::new(&select);
        let mut ran = Vec::new();
        for name in STEPS {
            if *name == "test (xtask)" || *name == "clippy" {
                r.stop_if_failed();
            }
            r.step(name, || {
                ran.push(*name);
                Ok(!fail.contains(name) && !no_data.contains(name))
            })
            .expect("registered");
            if no_data.contains(name) && r.results.iter().any(|(n, _)| n == name) {
                r.no_data.push(*name);
            }
        }
        assert_eq!(summary(&r), r.results.iter().all(|(_, ok)| *ok));
        (ran, r.results, r.not_run)
    }

    /// The steps after `name` in `STEPS` that `select` holds.
    fn after(name: &str, select: &[&'static str]) -> Vec<&'static str> {
        let at = STEPS.iter().position(|s| *s == name).expect("a step");
        STEPS[at + 1..]
            .iter()
            .copied()
            .filter(|s| select.contains(s))
            .collect()
    }

    /// Fail fast (XO GO, 10 November 2026; pilot review MED on 95be29da1): a FAILed static step stops the run after
    /// the static block. `test (xtask)`, clippy, the tests and the builds never run and each prints NOT RUN, under
    /// every selection: the default (pilot), `--all` and `--only`.
    #[test]
    fn fail_fast_a_failed_static_step_stops_before_clippy_and_test() {
        let pilot = resolve(&[], false, false).expect("pilot");
        for select in [pilot.clone(), None] {
            let (ran, results, not_run) = drive(select.clone(), &["check-seams"], &[]);
            let chosen = select.clone().unwrap_or_else(|| STEPS.to_vec());
            assert!(results.contains(&("check-seams", false)));
            // the rest of the static block still runs (one red step names every red static check)
            assert!(ran.contains(&"check-secrets") && ran.contains(&"cargo deny (fuzz)"));
            for c in COMPILE_STEPS {
                assert!(!ran.contains(c), "{c} must not run after a static FAIL");
            }
            assert_eq!(not_run, after("cargo deny (fuzz)", &chosen));
            assert!(not_run.contains(&"clippy") && not_run.contains(&"test"));
            assert!(not_run.contains(&"test (xtask)"));
        }
        // a red xtask unit test stops before clippy and the workspace tests
        let (ran, _, not_run) = drive(pilot.clone(), &["test (xtask)"], &[]);
        assert!(ran.contains(&"test (xtask)"));
        assert!(!ran.contains(&"clippy") && !ran.contains(&"test"));
        assert_eq!(
            not_run,
            after("test (xtask)", pilot.as_deref().unwrap_or_default())
        );
        // --only: the selected later steps print NOT RUN, unselected ones print nothing
        let only = selection(&s(&["fmt", "clippy", "test"]), false).expect("only");
        let (ran, _, not_run) = drive(only, &["fmt"], &[]);
        assert_eq!(ran, ["fmt"]);
        assert_eq!(not_run, ["clippy", "test"]);
        // the NOT RUN line is neither a pass nor a FAIL line
        let line = format!("== ci: clippy: {NOT_RUN}");
        assert!(
            !line.ends_with(": pass") && !line.ends_with(": FAIL"),
            "{line}"
        );
    }

    /// PRESERVE: a passing static block runs every selected step, with no NOT RUN line; a FAIL that is NO DATA (the
    /// advisory canary's harness failure) never stops the run; and a later compile-step FAIL stops nothing after it.
    #[test]
    fn fail_fast_a_passing_static_block_still_runs_everything() {
        let pilot = resolve(&[], false, false).expect("pilot");
        for select in [pilot.clone(), None] {
            let chosen = select.clone().unwrap_or_else(|| STEPS.to_vec());
            let (ran, results, not_run) = drive(select.clone(), &[], &[]);
            assert_eq!(ran, chosen);
            assert!(results.iter().all(|(_, ok)| *ok));
            assert!(not_run.is_empty());
            let (ran, results, not_run) =
                drive(select.clone(), &[], &["cargo deny (advisory canary)"]);
            assert_eq!(ran, chosen, "a NO DATA canary keeps today's handling");
            assert!(results.contains(&("cargo deny (advisory canary)", false)));
            assert!(not_run.is_empty());
            let (ran, _, not_run) = drive(select, &["clippy"], &[]);
            assert_eq!(ran, chosen, "a compile-step FAIL stops nothing");
            assert!(not_run.is_empty());
        }
    }

    /// The fail-fast stops sit in `run()` exactly where `drive` puts them: once after the static block (after the
    /// last static step, before `test (xtask)`) and once after `test (xtask)` (before clippy), and nowhere else.
    #[test]
    fn fail_fast_stops_sit_after_the_static_block_and_the_xtask_tests() {
        let src = include_str!("ci.rs");
        let body = src
            .split("pub fn run(")
            .nth(1)
            .and_then(|b| b.split("#[cfg(test)]").next())
            .expect("run's body");
        let at = |pat: &str| {
            body.find(pat)
                .unwrap_or_else(|| panic!("{pat:?} is in run()"))
        };
        let stops: Vec<usize> = body
            .match_indices("r.stop_if_failed();")
            .map(|(i, _)| i)
            .collect();
        assert_eq!(stops.len(), 2, "two stops");
        let last_static = at("r.step(\"cargo deny (fuzz)\"");
        let xtask = at("r.step(\"test (xtask)\"");
        let clippy = at("r.step(\"clippy\"");
        assert!(last_static < stops[0] && stops[0] < xtask, "stop 1");
        assert!(xtask < stops[1] && stops[1] < clippy, "stop 2");
        // nothing but the static steps comes before stop 1
        for n in STEPS {
            let p = at(&format!("r.step(\"{n}\""));
            assert_eq!(p < stops[0], !COMPILE_STEPS.contains(n), "{n}");
        }
        // the canary's harness failure is the one NO DATA step
        assert_eq!(body.matches("r.no_data.push(").count(), 1);
    }

    /// CT-WS-67: the `ci-time:` line never starts with `== ci:`, so the train's step parsers ignore it.
    #[test]
    fn ct_ws_67_timing_lines_are_not_step_lines() {
        let line = format!("ci-time: {}: {:.1} s", "fmt", 2.0_f64);
        assert!(!line.starts_with("== ci:"));
        assert_eq!(line, "ci-time: fmt: 2.0 s");
    }

    /// CT-WS-60 R4 (SEAM-01 0.44): the zero-provider build covers exactly the `[artifacts]` packages that may link a
    /// provider, so a new data service cannot be left out, and each invocation builds one package with no default
    /// features and every target.
    #[test]
    fn ct_ws_60_zero_provider_build_covers_every_artifact_that_may_link_a_provider() {
        let l =
            crate::layers::Layers::parse(include_str!("../../../schemas/workspace/layers.toml"))
                .expect("layers.toml parses");
        // (S4.23 task 5 L6) a bin shipped as an artifact of its own is built by its package's invocation (every
        // target), so it counts as that package
        let mut may_link: Vec<&str> = l
            .artifacts
            .iter()
            .filter(|(_, edges)| edges.iter().any(|e| l.layer_of(e) == Some("L5")))
            .map(|(name, _)| {
                crate::dist::BIN_ARTIFACTS
                    .iter()
                    .find(|(bin, _)| *bin == name.as_str())
                    .map_or(name.as_str(), |(_, owner)| *owner)
            })
            .collect();
        may_link.sort_unstable();
        may_link.dedup();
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
