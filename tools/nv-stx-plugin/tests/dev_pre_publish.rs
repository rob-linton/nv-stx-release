//! WP-D2-02 slice 2: an `object.pre-publish` gate written with the SDK (`#[hook("object.pre-publish")]`,
//! `&CandidateContext`, `Result<PrePublish, Reason>`), on a real scaffolded project, served by `nv-stx-plugin dev
//! --serve` and asked by the very client a bed's nv-stx-storage runs at W5 (`nv_stx_dev_gate::DevGate::pre_publish`,
//! `nv-stx.dev-gate.v1` minor 2). Each answer a worker can give reaches storage as the outcome its recheck and refusal
//! mapping read (`exec/pre_publish.rs`, whose PUT-level tests drive `PutExec` with each of them): an accepted proposal,
//! a DENY, an INDETERMINATE, an out-of-bounds proposal, a crash and a wedged worker, the last three never a publish.
//! Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::{CandidateView, PrePublishOutcome};
use nv_stx_extension_api::errors::ExtError;
use nv_stx_extension_api::hooks::HookId;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const DEADLINE: Duration = Duration::from_secs(5);

/// The worker under test: a schema gate that annotates a candidate carrying `dataset-id`.
const WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("object.pre-publish")]
fn check(c: &CandidateContext) -> Result<PrePublish, Reason> {
    match c.key() {
        "hang" => loop {
            std::hint::spin_loop();
        },
        "boom" => panic!("the gate crashed"),
        "unsure" => return Ok(PrePublish::indeterminate("schema service unreachable")),
        "forge" => return Ok(PrePublish::metadata([("x-amz-acl", "public-read")])),
        _ => {}
    }
    match c.user_metadata("dataset-id") {
        Some(ds) if c.size() == 3 && c.content_type() == "text/csv" => {
            Ok(PrePublish::metadata([("schema-version", "3"), ("dataset", ds)]))
        }
        Some(_) => Err(Reason::new("unexpected candidate")),
        None => Ok(PrePublish::deny("dataset-id metadata is required")),
    }
}

nv_stx_plugin_sdk::plugin!("demo-pre-publish", check);
"#;

/// A fresh project from the template, locked against this checkout, with [`WORKER`] as its source. Harness health:
/// `cargo` answers and `new` succeeds; otherwise the test is the harness's failure, not the tool's.
fn project(parent: &Path, name: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let _ = std::fs::remove_dir_all(parent);
    std::fs::create_dir_all(parent).unwrap();
    let out = Command::new(BIN)
        .args(["new", name, "--dir"])
        .arg(parent)
        .arg("--sdk-path")
        .arg(SDK)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "harness: new failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let p = parent.join(name);
    // each test its own project name, so parallel builds into the shared target never overwrite each other's worker
    let src = WORKER.replace("\"demo-pre-publish\"", &format!("\"{name}\""));
    std::fs::write(p.join("src/main.rs"), src).unwrap();
    p
}

/// Kills `dev --serve` when the test ends, pass or fail.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

fn invoke(project: &Path, key: &str, size: &str, extra: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .args(["dev", "--invoke", "object.pre-publish", "--dir"])
        .arg(project)
        .args([
            "--bucket",
            "b1",
            "--key",
            key,
            "--size",
            size,
            "--content-type",
            "text/csv",
        ])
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

/// WP-D2-02 `dev --invoke object.pre-publish`: the author runs the gate on one candidate from the command line and
/// reads its answer: the proposal (ALLOW), DENY or INDETERMINATE; an author error fails the run, never a publish.
#[test]
fn dev_invoke_shows_a_pre_publish_gates_answer() {
    let parent = std::env::temp_dir().join(format!(
        "nvstx-dev-invoke-pre-publish-{}",
        std::process::id()
    ));
    let p = project(&parent, "demo-pre-publish-invoke");
    let (code, j, err) = invoke(&p, "k/1", "3", &["--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(j["hook"], "object.pre-publish");
    assert_eq!(j["label"], "local development, never isolation evidence");
    assert_eq!(j["result"]["outcome"], "publish");
    assert_eq!(
        j["result"]["metadata"],
        serde_json::json!([
            {"name": "schema-version", "value": "3"},
            {"name": "dataset", "value": "ds-7"},
        ])
    );
    let (code, j, err) = invoke(&p, "k/1", "3", &["--meta", "owner=team-a"]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(j["result"]["outcome"], "deny");
    assert_eq!(j["result"]["reason"], "dataset-id metadata is required");
    assert!(
        j["result"].get("metadata").is_none(),
        "a deny proposes nothing"
    );
    let (code, j, err) = invoke(&p, "unsure", "3", &[]);
    assert_eq!(code, 0, "{err}");
    assert_eq!(j["result"]["outcome"], "indeterminate");
    // an author error (the gate's Err) fails the run with its code, never a publish
    let (code, j, err) = invoke(&p, "k/1", "4", &["--meta", "dataset-id=ds-7"]);
    assert_ne!(code, 0, "an author error is no answer: {j}");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");
    let _ = std::fs::remove_dir_all(&parent);
}

#[test]
fn a_served_pre_publish_gate_annotates_denies_and_fails_closed() {
    let parent = std::env::temp_dir().join(format!("nvstx-dev-pre-publish-{}", std::process::id()));
    let p = project(&parent, "demo-pre-publish");
    let sock = parent.join("gate.sock");
    let mut child = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(&p)
        .arg("--serve")
        .arg(&sock)
        .env("CARGO_TARGET_DIR", shared_target())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let stdout = child.stdout.take().unwrap();
    let _serving = Serving(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    let hex = ready["release_digest"].as_str().unwrap();
    let mut release_digest = [0u8; 32];
    for (i, b) in release_digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let gate = DevGate::new(DevGateConfig {
        socket: sock,
        release_digest,
        provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
    });
    let hook = HookId::from_name("object.pre-publish").unwrap();
    let with: [(&[u8], &[u8]); 1] = [(b"dataset-id", b"ds-42")];
    let without: [(&[u8], &[u8]); 1] = [(b"owner", b"team-a")];
    let candidate = |key: &'static [u8], md| CandidateView {
        bucket: b"bk_test",
        key,
        size: 3,
        content_type: b"text/csv",
        user_metadata: md,
    };
    // the call storage's `HookDispatcher::pre_publish` makes (its request ID is the operation ID)
    let op = std::cell::Cell::new(0u128);
    let next = || {
        op.set(op.get() + 1);
        op.get()
    };
    let ask = |key: &'static [u8], md| gate.candidate(next(), hook, candidate(key, md), DEADLINE);

    // ALLOW: the proposal arrives exactly as the gate answered (storage prefixes and rechecks it)
    assert_eq!(
        ask(b"k/1", &with),
        Ok(PrePublishOutcome::Publish {
            metadata: vec![
                (b"schema-version".to_vec(), b"3".to_vec()),
                (b"dataset".to_vec(), b"ds-42".to_vec()),
            ]
        })
    );
    // DENY: the reason travels, nothing is proposed
    assert!(
        matches!(ask(b"k/1", &without), Ok(PrePublishOutcome::Deny { ref reason }) if reason.as_str().contains("dataset-id")),
    );
    // INDETERMINATE: its own outcome, never a publish
    assert!(matches!(
        ask(b"unsure", &with),
        Ok(PrePublishOutcome::Indeterminate { .. })
    ));
    // an author error is a hook error, never a publish
    let odd = gate.candidate(
        next(),
        hook,
        CandidateView {
            size: 4,
            ..candidate(b"k/1", &with)
        },
        DEADLINE,
    );
    assert_eq!(odd, Err(ExtError::HookError));
    // out of bounds (a reserved name): refused before storage ever sees a proposal to publish
    let forged = ask(b"forge", &with);
    assert!(
        !matches!(forged, Ok(PrePublishOutcome::Publish { .. })),
        "{forged:?}"
    );
    // a lost worker: typed, and the next candidate is answered by a fresh worker
    assert_eq!(ask(b"boom", &with), Err(ExtError::WorkerCrashed));
    assert!(matches!(
        ask(b"k/1", &with),
        Ok(PrePublishOutcome::Publish { .. })
    ));
    // a wedged worker: the served worker's 2 s deadline, a timeout and never a publish
    assert_eq!(ask(b"hang", &with), Err(ExtError::HookTimeout));
    assert!(matches!(
        ask(b"k/1", &with),
        Ok(PrePublishOutcome::Publish { .. })
    ));
    let _ = std::fs::remove_dir_all(&parent);
}
