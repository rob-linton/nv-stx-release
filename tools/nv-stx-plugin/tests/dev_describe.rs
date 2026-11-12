//! S3.2 (WP-D2-02): `describe` (SEAM-16 §3.12.4 0x0002, capability `metadata.read`) through `nv-stx-plugin dev`, the
//! built binary, on a real scaffolded project whose `object.pre-publish` gate describes its own candidate. ALLOW: with
//! `metadata.read` requested in `nv-stx-plugin.toml`, the gate is given its candidate's handle and `describe` answers
//! that candidate's bucket, key, length, content type and user metadata. DENY: without the request the gate is given
//! no handle, and a describe call is `EXT_CAPABILITY_DENIED`. Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);

/// The worker: the gate denies with what `describe` answered for its own handle, `none` when it has no handle, or the
/// host error's code.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("object.pre-publish")]
fn describe_own(c: &CandidateContext) -> Result<PrePublish, Reason> {
    let shown = match c.source() {
        None => "none".to_owned(),
        Some(h) => match c.describe(h) {
            Ok(m) => format!(
                "{};{};{};{};{}",
                m.bucket,
                m.key,
                m.size,
                m.content_type,
                m.user_metadata.get("dataset-id").map_or("-", String::as_str)
            ),
            Err(e) => format!("err {}", e.code()),
        },
    };
    Ok(PrePublish::deny(&shown))
}

nv_stx_plugin_sdk::plugin!("demo-describe", describe_own);
"#;

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template with [`WORKER`], requesting `request` capabilities, locked against this checkout.
/// Harness health: `cargo` answers and `new` succeeds; otherwise the test is the harness's failure.
fn scaffold(tag: &str, request: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent =
        std::env::temp_dir().join(format!("nvstx-dev-describe-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-describe-{tag}");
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
    let project = parent.join(&name);
    std::fs::write(
        project.join("src/main.rs"),
        WORKER.replace("\"demo-describe\"", &format!("\"{name}\"")),
    )
    .unwrap();
    let manifest = project.join("nv-stx-plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    assert!(
        text.contains("request = []"),
        "harness: the template's request line moved"
    );
    std::fs::write(
        &manifest,
        text.replace("request = []", &format!("request = {request}")),
    )
    .unwrap();
    project
}

fn invoke(project: &Path) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .args(["dev", "--invoke", "object.pre-publish", "--dir"])
        .arg(project)
        .args([
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            "3",
            "--content-type",
            "text/csv",
            "--meta",
            "dataset-id=ds-7",
        ])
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
fn dev_describe_reads_the_own_candidate_and_needs_metadata_read() {
    // ALLOW: metadata.read requested, so the gate's own handle describes exactly the candidate it was invoked on
    let p = scaffold("allow", r#"["metadata.read"]"#);
    let (code, j, err) = invoke(&p);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "b1;k/1;3;text/csv;ds-7", "{j}");

    // DENY: the same worker without metadata.read requested is given no handle
    let p = scaffold("deny", r#"["log.emit"]"#);
    let (code, j, err) = invoke(&p);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["reason"], "none", "{j}");
}
