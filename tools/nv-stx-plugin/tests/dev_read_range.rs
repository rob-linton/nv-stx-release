//! S3.2 (WP-D2-02): `read_range` (SEAM-16 §3.12.4 0x0001, capability `source.read`) through `nv-stx-plugin dev`, the
//! built binary, on a real scaffolded project whose `object.committed` observer reads its own object. The observer
//! acknowledges only when what it saw equals the `expect` user metadata the test passes, so every outcome below is the
//! broker's answer as the worker received it; a wrong expectation fails the run (the oracle is not vacuous).
//! ALLOW: with `source.read` requested and `--body`, the observer reads the whole object in 4-byte chunks, the last
//! with `eof`, and a second read from offset 0 is `EXT_CAPABILITY_DENIED` (reads are sequential). Without `--body` the
//! read is `EXT_UNSUPPORTED`, never a fake read. DENY: with only `metadata.read` requested the observer holds a handle
//! but the read is `EXT_CAPABILITY_DENIED`; with neither it is given no handle. Local development, never isolation
//! evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);

/// The observer: reads its object from offset 0 in 4-byte chunks to `eof`, then once more from 0, and acknowledges
/// only if `<bytes>;<chunks>;<second read>` (or `none` without a handle, or `err <code>` when a read fails) equals its
/// `expect` user metadata.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

fn observed(e: &CommittedEvent) -> String {
    let Some(h) = e.source() else {
        return "none".to_owned();
    };
    let (mut bytes, mut chunks) = (Vec::new(), 0u32);
    loop {
        match e.read_range(h, bytes.len() as u64, 4) {
            Ok(c) => {
                chunks += 1;
                bytes.extend_from_slice(&c.bytes);
                if c.eof {
                    break;
                }
                if chunks > 64 {
                    return "runaway".to_owned();
                }
            }
            Err(err) => return format!("err {}", err.code()),
        }
    }
    let again = match e.read_range(h, 0, 4) {
        Ok(_) => "ok".to_owned(),
        Err(err) => err.code().to_owned(),
    };
    format!("{};{};{}", String::from_utf8_lossy(&bytes), chunks, again)
}

#[hook("object.committed")]
fn read_own(e: &CommittedEvent) -> Result<(), Reason> {
    if Some(observed(e).as_str()) == e.user_metadata("expect") {
        Ok(())
    } else {
        Err(Reason::new("not the expected read"))
    }
}

nv_stx_plugin_sdk::plugin!("demo-read-range", read_own);
"#;

const BODY: &[u8] = b"hello world";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template with [`WORKER`], locked against this checkout. Harness health: `cargo` answers
/// and `new` succeeds; otherwise the test is the harness's failure.
fn scaffold() -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent = std::env::temp_dir().join(format!("nvstx-dev-read-range-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = "demo-read-range";
    let out = Command::new(BIN)
        .args(["new", name, "--dir"])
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
    let project = parent.join(name);
    std::fs::write(project.join("src/main.rs"), WORKER).unwrap();
    std::fs::write(parent.join("body"), BODY).unwrap();
    project
}

/// Sets the project's requested capabilities (the worker source is unchanged, so it is not rebuilt).
fn request(project: &Path, request: &str) {
    let manifest = project.join("nv-stx-plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    let line = text
        .lines()
        .find(|l| l.trim_start().starts_with("request = "))
        .expect("harness: the template's request line moved")
        .to_owned();
    std::fs::write(
        &manifest,
        text.replace(&line, &format!("request = {request}")),
    )
    .unwrap();
}

fn invoke(project: &Path, expect: &str, body: bool, size: usize) -> (i32, Value, String) {
    let mut cmd = Command::new(BIN);
    cmd.args(["dev", "--invoke", "object.committed", "--dir"])
        .arg(project)
        .args([
            "--bucket",
            "b1",
            "--key",
            "k/1",
            "--size",
            &size.to_string(),
        ])
        .args(["--meta", &format!("expect={expect}")]);
    if body {
        cmd.arg("--body")
            .arg(project.parent().unwrap().join("body"));
    }
    let out = cmd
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
fn dev_read_range_reads_the_own_object_sequentially_and_needs_source_read() {
    let p = scaffold();
    let n = BODY.len();

    // ALLOW: source.read requested, so the observer's own handle reads exactly its object, to eof in 3 chunks; a read
    // from 0 again is refused (sequential only)
    request(&p, r#"["source.read"]"#);
    let (code, j, err) = invoke(&p, "hello world;3;EXT_CAPABILITY_DENIED", true, n);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "ack", "{j}");

    // the oracle is not vacuous: the same run expecting anything else fails
    let (code, _, err) = invoke(&p, "hello world;2;EXT_CAPABILITY_DENIED", true, n);
    assert_ne!(code, 0, "a wrong expectation must fail the run: {err}");

    // no --body: the host has no bytes for the object, and says so
    let (code, j, err) = invoke(&p, "err EXT_UNSUPPORTED", false, n);
    assert_eq!(code, 0, "{err}\n{j}");

    // a --body that is not --size bytes is refused before the worker runs
    let (code, _, err) = invoke(&p, "-", true, n + 1);
    assert_ne!(code, 0);
    assert!(err.contains("--body is 11 bytes but --size is 12"), "{err}");

    // DENY: metadata.read alone gives the observer a handle, but not the object's bytes
    request(&p, r#"["metadata.read"]"#);
    let (code, j, err) = invoke(&p, "err EXT_CAPABILITY_DENIED", true, n);
    assert_eq!(code, 0, "{err}\n{j}");

    // DENY: with neither, the observer is given no handle
    request(&p, r#"["log.emit"]"#);
    let (code, j, err) = invoke(&p, "none", true, n);
    assert_eq!(code, 0, "{err}\n{j}");
}
