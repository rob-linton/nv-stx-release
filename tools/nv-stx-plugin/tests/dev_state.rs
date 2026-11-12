//! WP-D2-02 slice 5: binding-private state (SEAM-16 §3.12.4 0x0006 `state_get`, 0x0007 `state_compare_exchange`)
//! through `nv-stx-plugin dev`, the built binary, on a real scaffolded project whose `put.admit` counts its invocations
//! in state. ALLOW: with `state.private` requested in `nv-stx-plugin.toml`, `dev --serve` keeps one store for the run,
//! so the count grows across gates and across host sessions (each on its own worker), and every invocation carries a
//! correlation. A `dev --invoke` run is one invocation on a fresh store, so it always counts 1. DENY: without the
//! request the state call is `EXT_CAPABILITY_DENIED`. Local development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use nv_stx_dev_gate::{DevGate, DevGateConfig};
use nv_stx_extension_api::dispatch::MetadataView;
use nv_stx_extension_api::hooks::{GateOutcome, HookId};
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

/// The worker: `put.admit` adds 1 to the binding's `invocations` counter by compare-exchange (retrying on a
/// mismatch) and denies with `count=<n>` and whether the invocation carried a correlation; a host error denies with
/// its code.
const COUNTER_WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn count(ctx: &MetadataContext) -> Decision {
    let key = match BindingKey::new("invocations") {
        Ok(k) => k,
        Err(e) => return Decision::deny(e.code()),
    };
    let corr = if ctx.correlation_key().is_some() { "corr" } else { "no-corr" };
    for _ in 0..8 {
        let (expected, next) = match ctx.state_get(&key) {
            Ok(None) => (None, 1u64),
            Ok(Some((version, value))) => {
                let n = String::from_utf8_lossy(&value).parse::<u64>().unwrap_or(0);
                (Some(version), n + 1)
            }
            Err(e) => return Decision::deny(e.code()),
        };
        match ctx.state_compare_exchange(&key, expected, next.to_string().as_bytes()) {
            Ok(_) => return Decision::deny(&format!("count={next} {corr}")),
            Err(e) if e.is_version_mismatch() => continue,
            Err(e) => return Decision::deny(e.code()),
        }
    }
    Decision::deny("contended")
}

nv_stx_plugin_sdk::plugin!("counter", count);
"#;

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template with the counter worker, requesting `request` capabilities, locked against this
/// checkout. Harness health: `cargo` answers and `new` succeeds; otherwise the test is the harness's failure.
fn scaffold(tag: &str, request: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent = std::env::temp_dir().join(format!("nvstx-dev-state-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-state-{tag}");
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
    let project = parent.join(name);
    std::fs::write(project.join("src/main.rs"), COUNTER_WORKER).unwrap();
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
        .arg("dev")
        .arg("--dir")
        .arg(project)
        .args(["--invoke", "put.admit"])
        .env("CARGO_TARGET_DIR", shared_target())
        .output()
        .unwrap();
    (
        out.status.code().expect("exited with a code"),
        serde_json::from_slice(&out.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Kills `dev --serve` when the test ends, pass or fail.
struct Serving(Child);

impl Drop for Serving {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The reason of a served `put.admit` that denied.
fn served_reason(gate: &DevGate, id: u128) -> String {
    let view = MetadataView {
        content_type: b"text/csv",
        user_metadata: &[],
    };
    match gate.gate(id, HookId::from_name("put.admit").unwrap(), view, DEADLINE) {
        Ok(GateOutcome::Deny { reason, .. }) => reason.as_str().to_owned(),
        other => panic!("the counter always denies with its count: {other:?}"),
    }
}

#[test]
fn dev_state_persists_for_the_run_and_needs_state_private() {
    // ALLOW, --invoke: one invocation on the run's fresh store, with a correlation; a second run starts again at 1
    let p = scaffold("allow", r#"["state.private"]"#);
    for _ in 0..2 {
        let (code, j, err) = invoke(&p);
        assert_eq!(code, 0, "{err}\n{j}");
        assert_eq!(j["result"]["outcome"], "deny", "{j}");
        assert_eq!(j["result"]["reason"], "count=1 corr", "{j}");
    }
    // ALLOW, --serve: the store lives for the run, across gates and across host sessions (each its own worker)
    let sock = p.parent().unwrap().join("gate.sock");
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
    let serving = Serving(child);
    let mut line = String::new();
    BufReader::new(stdout).read_line(&mut line).unwrap();
    let ready: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line:?}"));
    let hex = ready["release_digest"].as_str().unwrap();
    let mut release_digest = [0u8; 32];
    for (i, b) in release_digest.iter_mut().enumerate() {
        *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).unwrap();
    }
    let config = || DevGateConfig {
        socket: sock.clone(),
        release_digest,
        provider_uid: u32::try_from(ready["provider_uid"].as_u64().unwrap()).unwrap(),
    };
    let first = DevGate::new(config());
    for (id, want) in [
        (1, "count=1 corr"),
        (2, "count=2 corr"),
        (3, "count=3 corr"),
    ] {
        assert_eq!(served_reason(&first, id), want);
    }
    drop(first);
    let second = DevGate::new(config());
    assert_eq!(
        served_reason(&second, 4),
        "count=4 corr",
        "a new session, the same binding's state"
    );
    drop(second);
    drop(serving);
    // DENY: the same worker without state.private requested: the state call is refused, nothing is counted
    let d = scaffold("deny", "[]");
    let (code, j, err) = invoke(&d);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["reason"], "EXT_CAPABILITY_DENIED", "{j}");
    let _ = std::fs::remove_dir_all(p.parent().unwrap());
    let _ = std::fs::remove_dir_all(d.parent().unwrap());
}
