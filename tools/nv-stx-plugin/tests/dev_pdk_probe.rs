//! WP-D1-08: the PDK probe plugin `plugins/pdk-probe`, the checked-in first-party plugin, built and invoked by the
//! real `nv-stx-plugin dev` binary from its own directory in the nested `plugins/` workspace (its committed lockfile,
//! `--offline --locked`). Each hook has an ALLOW and a DENY: `put.admit` continues with `probe-id` and denies without
//! it; `object.committed` acknowledges with `probe-id` and answers an author error (`EXT_HOOK_ERROR`) without it.
//! Exit 0 is a SEAM-20 §3.26 literal. Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const PROBE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../plugins/pdk-probe");
const LABEL: &str = "local development, never isolation evidence";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-pdk-probe-target")
}

/// `dev --dir plugins/pdk-probe <extra>`. Harness health: `cargo` answers and the probe's manifest exists;
/// otherwise the test is the harness's failure, not the tool's.
fn dev(extra: &[&str]) -> (i32, Value, String) {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(PROBE).join("Cargo.toml").is_file(),
        "harness: {PROBE}/Cargo.toml is missing (NO DATA)"
    );
    let out = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(PROBE)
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
fn the_pdk_probe_gates_put_admit_on_probe_id() {
    // ALLOW: with probe-id the gate continues
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "probe-id=p-1"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["hook"], "put.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    // DENY: without it the gate denies with the probe's reason
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "probe-id metadata is required");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
}

#[test]
fn the_pdk_probe_acknowledges_object_committed_only_with_probe_id() {
    let committed = |meta: &str| {
        dev(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "4096",
            "--meta",
            meta,
        ])
    };
    // ALLOW: with probe-id the observer acknowledges
    let (code, j, err) = committed("probe-id=p-1");
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["hook"], "object.committed");
    assert_eq!(j["result"]["outcome"], "ack", "{j}");
    assert_eq!(j["label"], LABEL);
    // DENY: without it the observer's author error fails the run, never an ack
    let (code, j, err) = committed("owner=team-a");
    assert_ne!(code, 0, "an author error is no ack: {j}");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");
}
