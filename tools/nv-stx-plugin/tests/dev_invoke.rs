//! WP-D1-07 slice 1: `nv-stx-plugin dev --invoke put.admit` on a real scaffolded project, through the built binary.
//! The project is built for the host and its worker runs under the local-development sandbox plan (SEAM-16 §3.21
//! "Local development launch": local development, never isolation evidence). The template's `put.admit` requires
//! `dataset-id`, so the pair is: with it the gate continues (ALLOW), without it the gate denies (DENY). Exit numbers
//! are SEAM-20 §3.26 literals (0, and 2 for usage), not values computed by the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const LABEL: &str = "local development, never isolation evidence";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template, locked against this checkout. Harness health: `cargo` answers and `new`
/// succeeds; otherwise the test is the harness's failure, not the tool's.
fn scaffold(tag: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent =
        std::env::temp_dir().join(format!("nvstx-dev-invoke-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-dev-{tag}");
    let out = Command::new(BIN)
        .args(["new", &name, "--dir"])
        .arg(&parent)
        .arg("--sdk-path")
        .arg(SDK)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "harness: new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    parent.join(name)
}

fn dev(project: &Path, extra: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(project)
        .args(extra)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn dev_invoke_put_admit_continues_with_dataset_id_and_denies_without() {
    let p = scaffold("pair");
    // ALLOW: the worker's gate continues when the metadata is there
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["hook"], "put.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    assert!(err.contains(LABEL), "{err}");
    // DENY: the same worker, built once, denies the PUT without it, with the template's own reason
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "owner=team-a"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "dataset-id metadata is required");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn dev_refuses_an_unknown_hook_and_a_missing_project_before_any_build() {
    let missing = std::env::temp_dir().join(format!("nvstx-dev-none-{}", std::process::id()));
    let (code, j, err) = dev(&missing, &["--invoke", "no.such.hook"]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(j, Value::Null);
    let (code, _, err) = dev(&missing, &["--invoke", "put.admit"]);
    assert_eq!(
        code, 5,
        "a missing project is not found (SEAM-20 §3.26): {err}"
    );
    let (code, _, err) = dev(&missing, &[]);
    assert_eq!(code, 2, "--invoke is required: {err}");
}
