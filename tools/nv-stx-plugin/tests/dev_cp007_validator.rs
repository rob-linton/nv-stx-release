//! WP-D2-01 (S3.1): the reference plugin CP-007, generated into the nested `plugins/` workspace by the real
//! `nv-stx-plugin new cp-007-validator --template rust-multi-hook` (its manifest and descriptor kept as generated,
//! MKT §11), then built and invoked by the real `nv-stx-plugin dev` from its own directory (the workspace's committed
//! lock, `--offline --locked`). Each hook has both answers: `put.admit` continues on metadata that matches CP-007's
//! schema and denies a missing required key or a value outside its enum (WP-D2-08); `head.admit` continues without
//! an embargo and restricts an embargoed version. A veto carries the package's declared code (S3.8). Exit 0 is a
//! SEAM-20 §3.26 literal. Local development, never isolation evidence (SEAM-16 INV-EXT-68).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const CP007: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/cp-007-validator"
);
const LABEL: &str = "local development, never isolation evidence";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-cp007-target")
}

/// `dev --dir plugins/cp-007-validator <extra>`. Harness health: `cargo` answers and the plugin's manifest exists;
/// otherwise the test is the harness's failure, not the tool's.
fn dev(extra: &[&str]) -> (i32, Value, String) {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(CP007).join("Cargo.toml").is_file(),
        "harness: {CP007}/Cargo.toml is missing (NO DATA)"
    );
    let out = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(CP007)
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
fn cp007_gates_put_admit_on_its_metadata_schema() {
    // ALLOW: metadata that matches CP-007's schema continues
    let (code, j, err) = dev(&[
        "--invoke",
        "put.admit",
        "--meta",
        "dataset-id=ds-7",
        "--meta",
        "classification=internal",
    ]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["hook"], "put.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    assert_eq!(j["result"]["code"], Value::Null, "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    // DENY: a missing required key, and a value outside the enum, each with the reason naming key and constraint
    for (metas, reason) in [
        (
            ["owner=team-a", "classification=public"],
            "dataset-id: required",
        ),
        (
            ["dataset-id=ds-7", "classification=secret"],
            "classification: must be one of public, internal, restricted",
        ),
    ] {
        let (code, j, err) = dev(&[
            "--invoke",
            "put.admit",
            "--meta",
            metas[0],
            "--meta",
            metas[1],
        ]);
        assert_eq!(code, 0, "{err}\n{j}");
        assert_eq!(j["result"]["outcome"], "deny", "{j}");
        assert_eq!(j["result"]["reason"], reason, "{j}");
        // S3.8: the veto names the package's declared code, read from its manifest through V12 (an undeclared one
        // would be ERR_PLUGIN_CODE_UNDECLARED)
        assert_eq!(j["result"]["code"], "metadata.schema", "{j}");
        assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    }
}

/// WP-D2-08 observe-committed: the built worker's `object.committed` observer, run with the package's own manifest (its
/// `metric.emit` and `log.emit` requests and its two declared counters pass V10 and V12 before anything is built).
/// ALLOW: a conforming object is acknowledged. DENY half: a nonconforming object is acknowledged too, never vetoed
/// (SEAM-16 INV-EXT-24); its verdict is the counter it adds to, checked by the plugin's unit tests, which `dev` does
/// not report.
#[test]
fn cp007_observes_object_committed_and_never_vetoes() {
    for metas in [
        ["dataset-id=ds-7", "classification=internal"],
        ["owner=team-a", "classification=secret"],
    ] {
        let (code, j, err) = dev(&[
            "--invoke",
            "object.committed",
            "--bucket",
            "datasets",
            "--key",
            "in/a.csv",
            "--size",
            "4096",
            "--meta",
            metas[0],
            "--meta",
            metas[1],
        ]);
        assert_eq!(code, 0, "{metas:?}: {err}\n{j}");
        assert_eq!(j["label"], LABEL);
        assert_eq!(j["hook"], "object.committed");
        assert_eq!(j["result"]["outcome"], "ack", "{metas:?}: {j}");
        assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    }
}

#[test]
fn cp007_restricts_head_admit_of_an_embargoed_version() {
    // ALLOW: no embargo continues
    let (code, j, err) = dev(&["--invoke", "head.admit", "--meta", "embargo=false"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["hook"], "head.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    // DENY half: an embargoed version is restricted, never a plain continue
    let (code, j, err) = dev(&["--invoke", "head.admit", "--meta", "embargo=true"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "restrict", "{j}");
    assert_eq!(j["result"]["reason"], "the version is embargoed");
}
