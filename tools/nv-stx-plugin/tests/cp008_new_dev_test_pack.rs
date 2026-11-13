//! WP-D2-01 task 2 (S3.1), CP-008: the async processing worker, a member of the nested `plugins/` workspace, through
//! the real `nv-stx-plugin` binary, as `cp007_new_dev_test_pack.rs` does for CP-007:
//! 1. `new nv-stx-cp-008-derived-output --template async-worker` renders exactly the checked-in author manifest,
//!    descriptor and source of `plugins/cp-008-derived-output` (MKT §11: kept as generated);
//! 2. `dev --invoke object.committed` acknowledges an object that asks for a summary (ALLOW) and answers an author
//!    error, never an ack, for an unknown derivation (DENY);
//! 3. `test --host-only` runs its unit tests with the workspace's lock;
//! 4. `pack --check` derives its extension manifest: the observer is an optional async hook, and the entry is the
//!    binary cargo builds.
//!
//! Exit numbers are SEAM-20 §3.26 literals. Local development, never isolation evidence (SEAM-16 INV-EXT-68).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const CP008: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/cp-008-derived-output"
);
const NAME: &str = "nv-stx-cp-008-derived-output";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-cp008-e2e-target")
}

/// The tool with `args`; its exit code, stdout and stderr.
fn tool(args: &[&str]) -> (i32, String, String) {
    let out = Command::new(BIN)
        .args(args)
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn json(out: &str) -> Value {
    serde_json::from_str(out).unwrap_or(Value::Null)
}

#[test]
fn cp008_runs_new_dev_test_and_pack_check() {
    // harness health: cargo answers and the checked-in plugin exists; otherwise NO DATA, not a tool failure
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(CP008).join("Cargo.toml").is_file(),
        "harness: {CP008}/Cargo.toml is missing (NO DATA)"
    );

    // 1. new: the generator's manifest, descriptor and source for the package name are the checked-in plugin's
    let parent = std::env::temp_dir().join(format!("nvstx-cp008-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let (code, _, err) = tool(&[
        "new",
        NAME,
        "--template",
        "async-worker",
        "--dir",
        parent.to_str().unwrap(),
    ]);
    assert_eq!(code, 0, "{err}");
    for f in ["nv-stx-plugin.toml", "config.schema.json", "src/main.rs"] {
        assert_eq!(
            std::fs::read(parent.join(NAME).join(f)).unwrap(),
            std::fs::read(Path::new(CP008).join(f)).unwrap(),
            "{f} is not what `new {NAME} --template async-worker` generates"
        );
    }
    std::fs::remove_dir_all(&parent).ok();

    // 2. dev: the observer acknowledges a summary request (ALLOW) and errs on an unknown derivation (DENY)
    let committed = |meta: &str| {
        let (code, out, err) = tool(&[
            "dev",
            "--dir",
            CP008,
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
        ]);
        (code, json(&out), err)
    };
    let (code, j, err) = committed("derive=summary");
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["hook"], "object.committed", "{j}");
    assert_eq!(j["result"]["outcome"], "ack", "{j}");
    let (code, j, err) = committed("derive=thumbnail");
    assert_ne!(code, 0, "an author error is no ack: {j}");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");

    // 3. test: the host suite builds and passes with the workspace's lock, not a lock of the member's own
    let (code, out, err) = tool(&["test", "--dir", CP008, "--host-only"]);
    let j = json(&out);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["outcome"], "Pass", "{j}");
    let host = &j["suites"][0];
    assert_eq!(host["assertions"]["build"], "passed", "{j}");
    // the template's four unit tests (two acknowledge, two err)
    assert_eq!(host["tests_passed"], 4, "{j}");

    // 4. pack --check: the extension manifest derives, with the observer as an optional async hook
    let (code, out, err) = tool(&["pack", "--dir", CP008, "--check"]);
    let v = json(&out);
    assert_eq!(code, 0, "{err}\n{v}");
    nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"]).unwrap();
    assert_eq!(v["extension"]["hosting"]["entry"], NAME, "{v}");
    assert_eq!(
        v["extension"]["hooks"],
        serde_json::json!([{"hook": "object.committed", "bundle": "observe", "required": false, "mode": "async"}]),
        "{v}"
    );
    // nothing written into the checkout
    assert!(!Path::new(CP008).join("target").exists());
}
