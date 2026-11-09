//! WP-D2-01 slice 2 (S3.1): a plugin author's loop on the reference plugin CP-007, a member of the nested `plugins/`
//! workspace, through the real `nv-stx-plugin` binary:
//! 1. `new nv-stx-cp-007-validator` renders exactly the checked-in `plugins/cp-007-validator` (the plugin's name is
//!    its package name; SEAM-01 §3.1 names a `plugins/` package after its directory with the `nv-stx-` prefix);
//! 2. `dev` invokes it;
//! 3. `test --host-only` runs its unit tests with the workspace's lock;
//! 4. `pack --check` derives its extension manifest, whose entry is the binary cargo builds.
//!
//! Exit numbers are SEAM-20 §3.26 literals. Local development, never isolation evidence (SEAM-16 INV-EXT-68).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const CP007: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../plugins/cp-007-validator"
);
const NAME: &str = "nv-stx-cp-007-validator";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-cp007-e2e-target")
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
fn cp007_runs_new_dev_test_and_pack_check() {
    // harness health: cargo answers and the checked-in plugin exists; otherwise NO DATA, not a tool failure
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    assert!(
        Path::new(CP007).join("Cargo.toml").is_file(),
        "harness: {CP007}/Cargo.toml is missing (NO DATA)"
    );

    // 1. new: the generator's files for the package name are the checked-in plugin's, byte for byte
    let parent = std::env::temp_dir().join(format!("nvstx-cp007-e2e-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let parent_s = parent.to_str().unwrap();
    let (code, _, err) = tool(&[
        "new",
        NAME,
        "--template",
        "rust-multi-hook",
        "--dir",
        parent_s,
    ]);
    assert_eq!(code, 0, "{err}");
    for f in ["src/main.rs", "nv-stx-plugin.toml", "config.schema.json"] {
        assert_eq!(
            std::fs::read(parent.join(NAME).join(f)).unwrap(),
            std::fs::read(Path::new(CP007).join(f)).unwrap(),
            "{f} is not what `new {NAME}` generates"
        );
    }
    std::fs::remove_dir_all(&parent).ok();

    // 2. dev: the worker answers its gate
    let (code, out, err) = tool(&[
        "dev",
        "--dir",
        CP007,
        "--invoke",
        "put.admit",
        "--meta",
        "dataset-id=ds-7",
    ]);
    let j = json(&out);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");

    // 3. test: the host suite builds and passes with the workspace's lock, not a lock of the member's own
    let (code, out, err) = tool(&["test", "--dir", CP007, "--host-only"]);
    let j = json(&out);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["outcome"], "Pass", "{j}");
    let host = &j["suites"][0];
    assert_eq!(host["assertions"]["build"], "passed", "{j}");
    assert_eq!(host["tests_passed"], 6, "{j}");

    // 4. pack --check: the extension manifest derives, and its entry is the binary cargo builds for the package
    let (code, out, err) = tool(&["pack", "--dir", CP007, "--check"]);
    let v = json(&out);
    assert_eq!(code, 0, "{err}\n{v}");
    nv_stx_package::extension::manifest::ExtensionManifest::from_value(&v["extension"]).unwrap();
    assert_eq!(v["extension"]["hosting"]["entry"], NAME, "{v}");
    // nothing written into the checkout
    assert!(!Path::new(CP007).join("target").exists());

    // DENY: building the artifact of a nested workspace's member is refused as unsupported (exit 9), before anything
    // is built or written, never an internal error halfway through the build
    for extra in [
        &["--build-only"][..],
        &[
            "--kernel-min",
            "6.8",
            "--memory-bytes",
            "1048576",
            "--cpu-milli",
            "100",
        ],
    ] {
        let mut args = vec![
            "pack",
            "--dir",
            CP007,
            "--target",
            "aarch64-unknown-linux-gnu",
        ];
        args.extend_from_slice(extra);
        let (code, out, err) = tool(&args);
        assert_eq!(code, 9, "{args:?}: {err}\n{out}");
        assert!(err.contains("member of the workspace"), "{err}");
        assert!(!Path::new(CP007).join("target").exists());
    }
}
