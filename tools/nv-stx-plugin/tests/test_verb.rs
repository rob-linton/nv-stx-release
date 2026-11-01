//! WP-D1-06 task 2: `nv-stx-plugin test` on real scaffolded projects, through the built binary. Exit numbers are
//! literals from SEAM-20 §3.26 (0 PASS, 20 product failure, 21 harness failure, 22 unsupported, 23 NO DATA; usage 2
//! and not found 5 before a suite starts), not values computed by the code under test. Each refusal is paired with
//! the PRESERVE case: a fresh project passes `test --host-only`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU32, Ordering};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);

static SEQ: AtomicU32 = AtomicU32::new(0);

/// The scaffolded projects share one target directory, so only the first build compiles the SDK.
fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-test-verb-target")
}

/// Harness health: the toolchain the projects build with answers. A failure here is the harness, not the tool.
fn harness_ok() {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "harness: `cargo --version` does not run; the toolchain is missing (NO DATA, not a tool result)"
    );
}

/// A fresh project `demo-<tag>` from the template, locked against this checkout (`new --sdk-path`). Each test uses its
/// own package name: projects with the same name and version share one test-binary file in the shared target
/// directory, and concurrent tests would then run each other's binary (seen: one `demo-<hash>` for seven projects).
fn scaffold(tag: &str) -> PathBuf {
    harness_ok();
    let parent = std::env::temp_dir().join(format!(
        "nvstx-test-verb-{tag}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-{tag}");
    let out = Command::new(BIN)
        .args(["new", &name, "--dir"])
        .arg(&parent)
        .arg("--sdk-path")
        .arg(SDK)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "new: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parent.join(name)
}

/// Runs `test` on `project`; returns (exit code, the JSON report or Null, stderr).
fn test(project: &Path, extra: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .arg("test")
        .arg("--dir")
        .arg(project)
        .args(extra)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    let json = serde_json::from_slice(&out.stdout).unwrap_or(Value::Null);
    (
        out.status.code().expect("exited with a code"),
        json,
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn append(project: &Path, text: &str) {
    let p = project.join("src/main.rs");
    let mut s = std::fs::read_to_string(&p).unwrap();
    s.push_str(text);
    std::fs::write(p, s).unwrap();
}

fn host(j: &Value) -> &Value {
    &j["suites"][0]
}

fn cleanup(project: &Path) {
    std::fs::remove_dir_all(project.parent().unwrap()).unwrap();
}

#[test]
fn preserve_a_fresh_project_passes_host_only() {
    let p = scaffold("pass");
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["outcome"], "Pass");
    let h = host(&j);
    assert_eq!(h["label"], "unit");
    assert_eq!(h["assertions"]["build"], "passed");
    assert!(h["tests_passed"].as_u64().unwrap() >= 1, "{h}");
    let triple = h["host_triple"].as_str().unwrap();
    assert!(!triple.is_empty() && triple != "unknown", "{triple}");
    assert_eq!(j["suites"][1]["status"], "not_requested");
    cleanup(&p);
}

#[test]
fn by_default_the_missing_physical_suite_exits_22_and_the_host_outcome_is_still_reported() {
    let p = scaffold("default");
    let (code, j, err) = test(&p, &[]);
    assert_eq!(code, 22, "{err}\n{j}");
    assert_eq!(host(&j)["outcome"], "Pass");
    let phys = &j["suites"][1];
    assert_eq!(phys["status"], "NOT_AVAILABLE");
    assert_eq!(phys["code"], "ERR_NOT_AVAILABLE");
    assert_eq!(phys["kind"], "feature_not_installed");
    assert_eq!(phys["outcome"], "Unsupported");
    cleanup(&p);
}

#[test]
fn a_failing_author_test_exits_20() {
    let p = scaffold("fail");
    append(
        &p,
        "\n#[cfg(test)]\nmod injected {\n    #[test]\n    fn fails() {\n        assert_eq!(1 + 1, 3);\n    }\n}\n",
    );
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 20, "{err}\n{j}");
    assert_eq!(host(&j)["tests_failed"], 1);
    assert_eq!(host(&j)["assertions"]["build"], "passed");
    cleanup(&p);
}

#[test]
fn a_project_that_does_not_build_exits_20_with_the_build_assertion_failed() {
    let p = scaffold("build");
    append(&p, "\nfn broken() -> u32 {\n    \"not a number\"\n}\n");
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 20, "{err}\n{j}");
    assert_eq!(host(&j)["assertions"]["build"], "failed");
    assert_eq!(host(&j)["outcome"], "ProductFailure");
    cleanup(&p);
}

#[test]
fn a_test_binary_that_aborts_on_its_own_exits_20() {
    let p = scaffold("abort");
    append(
        &p,
        "\n#[cfg(test)]\nmod injected {\n    #[test]\n    fn aborts() {\n        std::process::abort();\n    }\n}\n",
    );
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 20, "{err}\n{j}");
    assert!(
        host(&j)["detail"].as_str().unwrap().contains("signal 6"),
        "{j}"
    );
    assert_eq!(host(&j)["classification_uncertain"], false);
    cleanup(&p);
}

#[test]
fn no_executed_test_exits_23() {
    let p = scaffold("none");
    let main = p.join("src/main.rs");
    let s = std::fs::read_to_string(&main)
        .unwrap()
        .replace("#[test]", "#[allow(dead_code)]");
    std::fs::write(&main, s).unwrap();
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 23, "{err}\n{j}");
    assert_eq!(host(&j)["tests_passed"], 0);
    cleanup(&p);
}

#[test]
fn a_missing_lockfile_is_a_failed_health_gate_23() {
    let p = scaffold("nolock");
    std::fs::remove_file(p.join("Cargo.lock")).unwrap();
    let (code, j, err) = test(&p, &["--host-only"]);
    assert_eq!(code, 23, "{err}\n{j}");
    assert!(
        host(&j)["detail"].as_str().unwrap().contains("Cargo.lock"),
        "{j}"
    );
    cleanup(&p);
}

#[test]
fn failures_before_any_suite_use_the_nv_stxctl_table() {
    // no project at the path: not found (5), and nothing ran
    let missing =
        std::env::temp_dir().join(format!("nvstx-test-verb-absent-{}", std::process::id()));
    let (code, j, err) = test(&missing, &[]);
    assert_eq!(code, 5, "{err}");
    assert!(j.is_null(), "no report before a suite starts");
    // an unknown flag: usage (2)
    let out = Command::new(BIN)
        .args(["test", "--target", "x86_64-unknown-linux-gnu"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(2));
}
