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

/// The built `nv-stx-pdk-probe` executable under the shared target directory (built by `dev`).
fn probe_binary() -> PathBuf {
    fn walk(d: &Path, depth: u8) -> Option<PathBuf> {
        for e in std::fs::read_dir(d).ok()?.flatten() {
            let p = e.path();
            if p.file_name().is_some_and(|n| n == "nv-stx-pdk-probe") && p.is_file() {
                return Some(p);
            }
            if depth > 0
                && p.is_dir()
                && let Some(f) = walk(&p, depth - 1)
            {
                return Some(f);
            }
        }
        None
    }
    walk(&shared_target(), 3).expect("harness: dev built no nv-stx-pdk-probe (NO DATA)")
}

/// WP-D1-08 task 2 (C1): the real pdk-probe worker, built by `dev`, carries exactly one `#[config]` schema after its
/// marker, equal to the probe's settings, and the agent's own V9 lint (`nv_stx_mgmt_api::pcfg`) admits the packed
/// descriptor that wraps it. The marker and the expected schema are spelled here, independently of the macro and of
/// `pack`. DENY control: the same lint refuses the descriptor once the schema carries a keyword outside the subset.
#[test]
fn the_pdk_probe_worker_carries_its_settings_schema() {
    let (code, j, err) = dev(&["--invoke", "put.admit", "--meta", "probe-id=p-1"]);
    assert_eq!(code, 0, "{err}\n{j}");
    let bin = std::fs::read(probe_binary()).unwrap();
    let magic: &[u8] = b"\0nv-stx-plugin-config-schema/v1\0";
    let hits: Vec<usize> = bin
        .windows(magic.len())
        .enumerate()
        .filter(|(_, w)| *w == magic)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(hits.len(), 1, "exactly one embedded schema");
    let at = hits[0] + magic.len();
    let len = u32::from_le_bytes(bin[at..at + 4].try_into().unwrap()) as usize;
    let schema = &bin[at + 4..at + 4 + len];
    let expected = concat!(
        r#"{"additionalProperties":false,"properties":{"#,
        r#""max_id_len":{"maximum":256,"minimum":1,"type":"integer"},"#,
        r#""mode":{"enum":["enforce","observe"],"maxLength":7,"type":"string"},"#,
        r#""probe_key":{"maxLength":64,"type":"string"}},"#,
        r#""required":["max_id_len","mode"],"type":"object"}"#
    );
    assert_eq!(std::str::from_utf8(schema).unwrap(), expected);
    let descriptor = |schema: Value| {
        serde_json::json!({
            "descriptor_version": "1", "schema_version": "1",
            "schema_digest": format!("sha256:{}", "0".repeat(64)), "package_id": "pdk-probe",
            "required_features": [], "scopes": [{"scope": "bucket_binding", "schema": schema}],
            "fields": [], "callbacks": [], "configless": false,
        })
    };
    let mut s: Value = serde_json::from_slice(schema).unwrap();
    let lint = |d: &Value| nv_stx_mgmt_api::pcfg::lint_packed_descriptor(1024, d, "pdk-probe");
    assert_eq!(lint(&descriptor(s.clone())), Ok(()));
    s["properties"]["probe_key"]["pattern"] = Value::from("^p-");
    assert!(
        lint(&descriptor(s)).is_err(),
        "a keyword outside the subset"
    );
}
