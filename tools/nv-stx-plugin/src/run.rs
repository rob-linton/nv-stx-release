//! `nv-stx-plugin test` (WP-D1-06 task 2): the host unit suite and the physical suite, reported separately, and the
//! run-command exit (SEAM-20 §3.26 rows of 0.6).
//!
//! - Before any suite starts (usage, missing project), the exit is the nv-stxctl table (`failure.rs`).
//! - The host suite runs the project's own tests with `cargo test --offline --locked` for the host's own target (no
//!   `--target`; D35: no BlueField or aarch64 assumption) and is classified from cargo's JSON build records and
//!   libtest's own `test result:` lines. Its result is `unit` evidence of a generic host, never card or integration
//!   evidence (SEAM-16 INV-EXT-68).
//! - The physical suite needs a PDK console session and `D/runs`; no client exists in this build, so it is
//!   `ERR_NOT_AVAILABLE` (`feature_not_installed`), which §3.26 maps to unsupported. `--host-only` leaves it out.
//! - Several suites exit with the most severe outcome: product failure > harness failure > NO DATA > unsupported >
//!   PASS. A suite with no executed test is NO DATA.

use crate::failure::Failure;
use nv_stx_errors::ErrorKind;
use nv_stx_errors::map::cli::{
    EXIT_RUN_HARNESS_FAILURE, EXIT_RUN_NO_DATA, EXIT_RUN_PASS, EXIT_RUN_PRODUCT_FAILURE,
    EXIT_RUN_UNSUPPORTED,
};
use nv_stx_errors::registry;
use nv_stx_mgmt_api::dev::RunOutcome;
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

/// The characters of cargo's stderr shown after a suite that did not pass.
const TAIL_CHARS: usize = 1200;

/// Parsed `test` arguments.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct TestArgs {
    pub(crate) dir: PathBuf,
    pub(crate) host_only: bool,
}

/// `test [--dir <project>] [--host-only]`; the project defaults to the current directory.
pub(crate) fn parse_test(args: &[String]) -> Result<TestArgs, String> {
    let (mut dir, mut host_only) = (None, false);
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match a.as_str() {
            "--host-only" => host_only = true,
            "--dir" => {
                let v = it.next().ok_or("--dir needs a value")?;
                if dir.replace(PathBuf::from(v)).is_some() {
                    return Err("--dir given twice".into());
                }
            }
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(TestArgs {
        dir: dir.unwrap_or_else(|| PathBuf::from(".")),
        host_only,
    })
}

/// The run-command exit of one outcome (SEAM-20 §3.26: 0 PASS, 20 product failure, 21 harness failure, 22
/// unsupported, 23 NO DATA).
pub(crate) const fn exit_for(o: RunOutcome) -> u8 {
    match o {
        RunOutcome::Pass => EXIT_RUN_PASS,
        RunOutcome::ProductFailure => EXIT_RUN_PRODUCT_FAILURE,
        RunOutcome::HarnessFailure => EXIT_RUN_HARNESS_FAILURE,
        RunOutcome::Unsupported => EXIT_RUN_UNSUPPORTED,
        RunOutcome::NoData => EXIT_RUN_NO_DATA,
    }
}

/// SEAM-20 §3.26 (0.6): the order in which several suites decide the exit. A harness failure outranks NO DATA for the
/// exit, yet keeps NO DATA weight in evidence (SEAM-01 OD-WS-17 (a)).
const fn severity(o: RunOutcome) -> u8 {
    match o {
        RunOutcome::ProductFailure => 4,
        RunOutcome::HarnessFailure => 3,
        RunOutcome::NoData => 2,
        RunOutcome::Unsupported => 1,
        RunOutcome::Pass => 0,
    }
}

/// The most severe of the counted suites' outcomes; with none counted, NO DATA (nothing ran, so nothing passed).
pub(crate) fn combine(outcomes: impl IntoIterator<Item = RunOutcome>) -> RunOutcome {
    outcomes
        .into_iter()
        .max_by_key(|o| severity(*o))
        .unwrap_or(RunOutcome::NoData)
}

/// One finished `cargo test` invocation, as captured.
#[derive(Debug, Clone, Default)]
pub(crate) struct CargoRun {
    /// `Err` when cargo could not be started at all.
    pub(crate) spawn_error: Option<String>,
    pub(crate) exit_code: Option<i32>,
    /// The signal that ended cargo itself (an outside kill of the driver).
    pub(crate) signal: Option<i32>,
    pub(crate) stdout: String,
    pub(crate) stderr: String,
}

/// The host suite's result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HostSuite {
    pub(crate) outcome: RunOutcome,
    pub(crate) tests_passed: u64,
    pub(crate) tests_failed: u64,
    /// The `build` assertion: `Some(true)` the project built, `Some(false)` it did not, `None` not reached.
    pub(crate) build: Option<bool>,
    pub(crate) detail: String,
    pub(crate) uncertain: bool,
}

impl HostSuite {
    fn new(outcome: RunOutcome, build: Option<bool>, detail: impl Into<String>) -> Self {
        HostSuite {
            outcome,
            tests_passed: 0,
            tests_failed: 0,
            build,
            detail: detail.into(),
            uncertain: false,
        }
    }
}

/// libtest's own counts: (passed, failed, any `FAILED` line, number of `test result:` lines).
fn libtest_counts(stdout: &str) -> (u64, u64, bool, usize) {
    let (mut passed, mut failed, mut any_failed, mut lines) = (0u64, 0u64, false, 0usize);
    for l in stdout.lines().map(str::trim) {
        let Some(rest) = l.strip_prefix("test result: ") else {
            continue;
        };
        lines = lines.saturating_add(1);
        any_failed |= rest.starts_with("FAILED");
        // "ok. 6 passed; 0 failed; 0 ignored; ..."
        for part in rest.split(';') {
            let words: Vec<&str> = part.split_whitespace().collect();
            let num = |i: usize| words.get(i).and_then(|w| w.parse::<u64>().ok());
            match (words.last(), words.len()) {
                (Some(&"passed"), n) if n >= 2 => {
                    passed = passed.saturating_add(num(n - 2).unwrap_or(0));
                }
                (Some(&"failed"), n) if n >= 2 => {
                    failed = failed.saturating_add(num(n - 2).unwrap_or(0));
                }
                _ => {}
            }
        }
    }
    (passed, failed, any_failed, lines)
}

/// Compiler errors from cargo's JSON records, split into the project's own members and other packages.
fn compile_errors(stdout: &str, members: &[String]) -> (usize, usize) {
    let (mut own, mut other) = (0usize, 0usize);
    for l in stdout.lines().filter(|l| l.starts_with('{')) {
        let Ok(v) = serde_json::from_str::<Value>(l) else {
            continue;
        };
        if v.get("reason").and_then(Value::as_str) != Some("compiler-message") {
            continue;
        }
        if v.pointer("/message/level").and_then(Value::as_str) != Some("error") {
            continue;
        }
        let pkg = v.get("package_id").and_then(Value::as_str).unwrap_or("");
        if members.iter().any(|m| m == pkg) {
            own = own.saturating_add(1);
        } else {
            other = other.saturating_add(1);
        }
    }
    (own, other)
}

/// How a project test binary ended, from cargo's "process didn't exit successfully: `…` (signal: N, …)" or
/// "(exit status: N)" line.
#[derive(Debug, PartialEq, Eq)]
enum BinaryEnd {
    Signal(i32),
    ExitStatus(i32),
}

fn binary_end(stderr: &str) -> Option<BinaryEnd> {
    let line = stderr
        .lines()
        .find(|l| l.contains("process didn't exit successfully:"))?;
    let num_after = |key: &str| -> Option<i32> {
        let at = line.find(key)? + key.len();
        let digits: String = line
            .get(at..)?
            .trim_start()
            .chars()
            .take_while(char::is_ascii_digit)
            .collect();
        digits.parse().ok()
    };
    if let Some(n) = num_after("(signal:") {
        return Some(BinaryEnd::Signal(n));
    }
    num_after("(exit status:").map(BinaryEnd::ExitStatus)
}

/// SIGKILL: the one signal an outside killer (the OOM killer, a timeout) sends that a test does not raise itself.
const SIGKILL: i32 = 9;

/// Classifies one `cargo test` run of the project (owner rulings, 2 Nov 2026). `members` are the project's
/// `cargo metadata` workspace members.
pub(crate) fn classify_host(run: &CargoRun, members: &[String]) -> HostSuite {
    use RunOutcome as O;
    if let Some(e) = &run.spawn_error {
        return HostSuite::new(
            O::HarnessFailure,
            None,
            format!("cargo could not start: {e}"),
        );
    }
    if let Some(s) = run.signal {
        let mut h = HostSuite::new(
            O::HarnessFailure,
            None,
            format!("cargo itself was ended by signal {s}; classification uncertain"),
        );
        h.uncertain = true;
        return h;
    }
    let (passed, failed, any_failed, result_lines) = libtest_counts(&run.stdout);
    let (own_errors, other_errors) = compile_errors(&run.stdout, members);
    let started = run
        .stderr
        .lines()
        .any(|l| l.trim_start().starts_with("Running "));
    let mut h = if own_errors > 0 {
        HostSuite::new(
            O::ProductFailure,
            Some(false),
            format!("the project does not build ({own_errors} compiler error(s) in its own crate)"),
        )
    } else if other_errors > 0 {
        HostSuite::new(
            O::HarnessFailure,
            None,
            format!(
                "a dependency does not build ({other_errors} compiler error(s) outside the project)"
            ),
        )
    } else if any_failed || failed > 0 {
        HostSuite::new(
            O::ProductFailure,
            Some(true),
            format!("{failed} test(s) failed"),
        )
    } else if run.exit_code == Some(0) {
        if passed > 0 {
            HostSuite::new(O::Pass, Some(true), format!("{passed} test(s) passed"))
        } else {
            HostSuite::new(
                O::NoData,
                Some(true),
                format!("no test was executed ({result_lines} test target(s))"),
            )
        }
    } else if started {
        match binary_end(&run.stderr) {
            Some(BinaryEnd::Signal(SIGKILL)) => {
                let mut h = HostSuite::new(
                    O::HarnessFailure,
                    Some(true),
                    "a test binary was killed (SIGKILL: possibly an outside kill such as the OOM killer); \
                     classification uncertain",
                );
                h.uncertain = true;
                h
            }
            Some(BinaryEnd::Signal(n)) => HostSuite::new(
                O::ProductFailure,
                Some(true),
                format!("a test binary died on its own (signal {n})"),
            ),
            Some(BinaryEnd::ExitStatus(n)) => HostSuite::new(
                O::ProductFailure,
                Some(true),
                format!("a test binary exited with status {n} without a failed test"),
            ),
            None => {
                let mut h = HostSuite::new(
                    O::HarnessFailure,
                    Some(true),
                    "cargo failed after a test binary started, for no reason it reported; classification uncertain",
                );
                h.uncertain = true;
                h
            }
        }
    } else {
        HostSuite::new(
            O::HarnessFailure,
            None,
            "cargo failed before any test binary started (for example an --offline resolution failure)",
        )
    };
    h.tests_passed = passed;
    h.tests_failed = failed;
    h
}

/// The argv of the host suite. Host target only: no `--target` (D35).
pub(crate) fn cargo_test_argv(manifest: &Path) -> Vec<String> {
    vec![
        "test".into(),
        "--offline".into(),
        "--locked".into(),
        "--message-format".into(),
        "json".into(),
        "--manifest-path".into(),
        manifest.display().to_string(),
    ]
}

fn run_cargo(dir: &Path, args: &[String]) -> CargoRun {
    // the project directory is the working directory, so rustup honours the project's rust-toolchain.toml
    match Command::new("cargo").args(args).current_dir(dir).output() {
        Err(e) => CargoRun {
            spawn_error: Some(e.to_string()),
            ..CargoRun::default()
        },
        Ok(out) => {
            #[cfg(unix)]
            let signal = std::os::unix::process::ExitStatusExt::signal(&out.status);
            #[cfg(not(unix))]
            let signal = None;
            CargoRun {
                spawn_error: None,
                exit_code: out.status.code(),
                signal,
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }
        }
    }
}

/// The project's workspace member IDs, from `cargo metadata --offline --no-deps`.
fn members(dir: &Path) -> Result<Vec<String>, String> {
    let out = Command::new("cargo")
        .args([
            "metadata",
            "--offline",
            "--no-deps",
            "--format-version",
            "1",
        ])
        .current_dir(dir)
        .output()
        .map_err(|e| format!("cargo metadata could not start: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "cargo metadata failed: {}",
            tail(&String::from_utf8_lossy(&out.stderr))
        ));
    }
    let v: Value =
        serde_json::from_slice(&out.stdout).map_err(|e| format!("cargo metadata output: {e}"))?;
    Ok(v.get("workspace_members")
        .and_then(Value::as_array)
        .map(|a| {
            a.iter()
                .filter_map(|m| m.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default())
}

/// The host triple of the project's toolchain (`rustc -vV`), recorded in the result (owner ruling: generic-host unit
/// evidence names its host).
fn host_triple(dir: &Path) -> String {
    Command::new("rustc")
        .arg("-vV")
        .current_dir(dir)
        .output()
        .ok()
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .lines()
                .find_map(|l| l.strip_prefix("host: ").map(str::to_owned))
        })
        .unwrap_or_else(|| "unknown".into())
}

fn tail(s: &str) -> String {
    let chars: Vec<char> = s.chars().collect();
    let start = chars.len().saturating_sub(TAIL_CHARS);
    chars.get(start..).unwrap_or(&[]).iter().collect()
}

/// The finished `test` command: the report printed on stdout, the stderr tail and the exit code.
pub(crate) struct TestReport {
    pub(crate) json: Value,
    pub(crate) stderr_tail: Option<String>,
    pub(crate) exit: u8,
}

/// Runs `test`. A missing project is a pre-run failure (the nv-stxctl table); everything after is a run outcome.
pub(crate) fn run_test(a: &TestArgs) -> Result<TestReport, Failure> {
    let manifest = a.dir.join("Cargo.toml");
    if !manifest.is_file() {
        return Err(Failure::new(
            ErrorKind::NotFound,
            format!(
                "{} is not a plugin project (no Cargo.toml)",
                a.dir.display()
            ),
        ));
    }
    let triple = host_triple(&a.dir);
    // a nested workspace's member uses its workspace root's lock (WP-D2-01 slice 2)
    let (host, stderr_tail) = if !crate::build::lock_root(&a.dir).join("Cargo.lock").is_file() {
        // a failed pre-run health gate: --locked needs the committed lockfile
        let h = HostSuite::new(
            RunOutcome::NoData,
            None,
            format!(
                "no Cargo.lock in {}: the host suite runs with --locked, so the committed lockfile is required \
                 (create the project with `nv-stx-plugin new --sdk-path <nv-stx checkout>/crates/nv-stx-plugin-sdk`)",
                a.dir.display()
            ),
        );
        (h, None)
    } else {
        match members(&a.dir) {
            Err(e) => {
                // a malformed project manifest is the author's, a broken toolchain the harness's: cargo metadata does
                // not say which, so the class is harness and is said to be uncertain (owner ruling: never quietly)
                let mut h = HostSuite::new(
                    RunOutcome::HarnessFailure,
                    None,
                    format!("{e}; classification uncertain"),
                );
                h.uncertain = true;
                (h, None)
            }
            Ok(m) => {
                let run = run_cargo(&a.dir, &cargo_test_argv(&manifest));
                let h = classify_host(&run, &m);
                let t = (h.outcome != RunOutcome::Pass).then(|| tail(&run.stderr));
                (h, t)
            }
        }
    };
    let mut suites = vec![json!({
        "suite": "host-unit",
        "label": "unit",
        "host_triple": triple,
        "outcome": host.outcome.name(),
        "tests_passed": host.tests_passed,
        "tests_failed": host.tests_failed,
        "assertions": {"build": match host.build { Some(true) => "passed", Some(false) => "failed", None => "not_reached" }},
        "classification_uncertain": host.uncertain,
        "detail": host.detail,
    })];
    let mut counted = vec![host.outcome];
    if a.host_only {
        suites.push(json!({"suite": "physical", "status": "not_requested"}));
    } else {
        let kind = registry::lookup_name("ERR_NOT_AVAILABLE")
            .map(|e| e.kind().public_code())
            .unwrap_or("feature_not_installed");
        suites.push(json!({
            "suite": "physical",
            "status": "NOT_AVAILABLE",
            "outcome": RunOutcome::Unsupported.name(),
            "code": "ERR_NOT_AVAILABLE",
            "kind": kind,
            "detail": "no PDK console session client in this build (D/runs)",
        }));
        counted.push(RunOutcome::Unsupported);
    }
    let overall = combine(counted);
    let exit = exit_for(overall);
    Ok(TestReport {
        json: json!({
            "command": "test",
            "project": a.dir.display().to_string(),
            "suites": suites,
            "outcome": overall.name(),
            "exit": exit,
        }),
        stderr_tail,
        exit,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use RunOutcome as O;

    const MEMBER: &str = "path+file:///p/probe#0.1.0";

    fn members() -> Vec<String> {
        vec![MEMBER.to_owned()]
    }

    fn run(code: i32, stdout: &str, stderr: &str) -> CargoRun {
        CargoRun {
            spawn_error: None,
            exit_code: Some(code),
            signal: None,
            stdout: stdout.to_owned(),
            stderr: stderr.to_owned(),
        }
    }

    const RUNNING: &str = "     Running unittests src/main.rs (/t/debug/deps/probe-1)\n";

    fn compiler_error(pkg: &str) -> String {
        json!({"reason": "compiler-message", "package_id": pkg,
               "message": {"level": "error", "rendered": "mismatched types"}})
        .to_string()
    }

    #[test]
    fn a_passing_run_with_tests_is_pass() {
        let out = "running 6 tests\ntest result: ok. 6 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let h = classify_host(&run(0, out, RUNNING), &members());
        assert_eq!(
            (h.outcome, h.tests_passed, h.build),
            (O::Pass, 6, Some(true))
        );
    }

    #[test]
    fn no_executed_test_is_no_data() {
        let out = "running 0 tests\ntest result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out\n";
        assert_eq!(
            classify_host(&run(0, out, RUNNING), &members()).outcome,
            O::NoData
        );
        // and exit 0 with no libtest line at all is NO DATA too, never PASS
        assert_eq!(
            classify_host(&run(0, "", ""), &members()).outcome,
            O::NoData
        );
    }

    #[test]
    fn a_failed_test_is_product_failure() {
        let out =
            "test result: FAILED. 5 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out\n";
        let h = classify_host(&run(101, out, RUNNING), &members());
        assert_eq!(
            (h.outcome, h.tests_failed, h.build),
            (O::ProductFailure, 1, Some(true))
        );
    }

    #[test]
    fn own_compile_error_is_product_failure_and_a_dependency_error_is_harness() {
        let own = format!(
            "{}\n{{\"reason\":\"build-finished\",\"success\":false}}\n",
            compiler_error(MEMBER)
        );
        let h = classify_host(
            &run(101, &own, "error: could not compile `probe`"),
            &members(),
        );
        assert_eq!((h.outcome, h.build), (O::ProductFailure, Some(false)));
        let dep = format!(
            "{}\n",
            compiler_error("registry+https://github.com/rust-lang/crates.io-index#serde@1.0.0")
        );
        let h = classify_host(
            &run(101, &dep, "error: could not compile `serde`"),
            &members(),
        );
        assert_eq!((h.outcome, h.build), (O::HarnessFailure, None));
        // a warning in the project is not an error
        let warn = json!({"reason": "compiler-message", "package_id": MEMBER, "message": {"level": "warning"}})
            .to_string();
        let out = format!("{warn}\ntest result: ok. 1 passed; 0 failed; 0 ignored\n");
        assert_eq!(
            classify_host(&run(0, &out, RUNNING), &members()).outcome,
            O::Pass
        );
    }

    #[test]
    fn a_failure_before_any_binary_started_is_harness() {
        let h = classify_host(
            &run(101, "", "error: no matching package named `x` found\n"),
            &members(),
        );
        assert_eq!((h.outcome, h.uncertain), (O::HarnessFailure, false));
    }

    #[test]
    fn a_binary_that_dies_on_its_own_is_product_failure_and_sigkill_is_uncertain_harness() {
        let die = |sig: &str| {
            format!(
                "{RUNNING}error: test failed, to rerun pass `--bin probe`\n  process didn't exit successfully: \
                 `/t/debug/deps/probe-1` ({sig})\n"
            )
        };
        let abrt = classify_host(
            &run(
                101,
                "running 6 tests\n",
                &die("signal: 6, SIGABRT: process abort signal"),
            ),
            &members(),
        );
        assert_eq!(abrt.outcome, O::ProductFailure);
        let segv = classify_host(
            &run(
                101,
                "",
                &die("signal: 11, SIGSEGV: invalid memory reference"),
            ),
            &members(),
        );
        assert_eq!(segv.outcome, O::ProductFailure);
        let kill = classify_host(&run(101, "", &die("signal: 9, SIGKILL: kill")), &members());
        assert_eq!((kill.outcome, kill.uncertain), (O::HarnessFailure, true));
        assert!(kill.detail.contains("classification uncertain"));
        let status = classify_host(&run(101, "", &die("exit status: 3")), &members());
        assert_eq!(status.outcome, O::ProductFailure);
        // started, failed, and no reason reported: harness, and said to be uncertain (never quietly)
        let unknown = classify_host(&run(101, "", RUNNING), &members());
        assert_eq!(
            (unknown.outcome, unknown.uncertain),
            (O::HarnessFailure, true)
        );
    }

    #[test]
    fn cargo_not_starting_or_killed_is_harness() {
        let mut r = run(0, "", "");
        r.spawn_error = Some("No such file or directory".into());
        assert_eq!(classify_host(&r, &members()).outcome, O::HarnessFailure);
        let mut r = run(0, "", "");
        r.exit_code = None;
        r.signal = Some(9);
        let h = classify_host(&r, &members());
        assert_eq!((h.outcome, h.uncertain), (O::HarnessFailure, true));
    }

    #[test]
    fn combine_takes_the_most_severe_in_the_section_3_26_order() {
        // the order of SEAM-20 §3.26 (0.6), most severe first
        let order = [
            O::ProductFailure,
            O::HarnessFailure,
            O::NoData,
            O::Unsupported,
            O::Pass,
        ];
        let rank = |o: O| order.iter().position(|x| *x == o).unwrap();
        for a in O::ALL {
            for b in O::ALL {
                let want = if rank(a) <= rank(b) { a } else { b };
                assert_eq!(combine([a, b]), want, "{a:?} + {b:?}");
            }
        }
        assert_eq!(combine([]), O::NoData);
        // a missing physical suite never reads as a pass
        assert_eq!(combine([O::Pass, O::Unsupported]), O::Unsupported);
    }

    #[test]
    fn exits_are_the_section_3_26_numbers() {
        // literal numbers from the §3.26 row text
        let want = [
            (O::Pass, 0),
            (O::ProductFailure, 20),
            (O::HarnessFailure, 21),
            (O::Unsupported, 22),
            (O::NoData, 23),
        ];
        for (o, n) in want {
            assert_eq!(exit_for(o), n, "{o:?}");
        }
    }

    #[test]
    fn the_host_suite_runs_offline_locked_for_the_host_target_only() {
        let argv = cargo_test_argv(Path::new("/p/Cargo.toml"));
        assert_eq!(
            argv,
            [
                "test",
                "--offline",
                "--locked",
                "--message-format",
                "json",
                "--manifest-path",
                "/p/Cargo.toml"
            ]
        );
        assert!(
            !argv.iter().any(|a| a.starts_with("--target")),
            "D35: host target only"
        );
    }

    #[test]
    fn test_arguments() {
        let s = |v: &[&str]| v.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            parse_test(&s(&["--dir", "p", "--host-only"])),
            Ok(TestArgs {
                dir: PathBuf::from("p"),
                host_only: true
            })
        );
        assert_eq!(
            parse_test(&[]),
            Ok(TestArgs {
                dir: PathBuf::from("."),
                host_only: false
            })
        );
        assert!(parse_test(&s(&["--dir"])).is_err());
        assert!(parse_test(&s(&["--dir", "a", "--dir", "b"])).is_err());
        assert!(parse_test(&s(&["--target", "x"])).is_err());
    }
}
