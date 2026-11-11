//! WP-D2-02 slice 7: plugin metrics (SEAM-16 §3.12.4 0x000A `emit_metric`) through `nv-stx-plugin dev`, the built
//! binary, on a real scaffolded project whose `put.admit` adds 3 to its declared counter, then tries a name it never
//! declared. ALLOW: with `metric.emit` requested and `rows_seen` declared a counter in `nv-stx-plugin.toml`, the
//! declared call answers ok and the undeclared one `EXT_CAPABILITY_DENIED`. DENY: without the request, both calls
//! are `EXT_CAPABILITY_DENIED`; a declaration without the request is refused by V10 before anything is built. Local
//! development, never isolation evidence.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);

/// The worker: `put.admit` adds 3 to the declared counter `rows_seen`, then sends 1 to the undeclared `rows_lost`,
/// and denies with `<first> <second>`, each `ok` or the host error's code.
const METRIC_WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn count(ctx: &MetadataContext) -> Decision {
    let said = |r: Result<(), HostError>| match r {
        Ok(()) => "ok".to_owned(),
        Err(e) => e.code().to_owned(),
    };
    let declared = said(ctx.emit_counter("rows_seen", 3));
    let undeclared = said(ctx.emit_counter("rows_lost", 1));
    Decision::deny(&format!("{declared} {undeclared}"))
}

nv_stx_plugin_sdk::plugin!("metrics", count);
"#;

/// One declared counter, as `nv-stx-plugin.toml` writes it.
const DECLARED: &str =
    "\n[[metrics]]\nname = \"rows_seen\"\nkind = \"counter\"\nhelp = \"rows the worker read\"\n";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template with the metric worker, requesting `request` capabilities and appending
/// `metrics` to its author manifest, locked against this checkout. Harness health: `cargo` answers and `new`
/// succeeds; otherwise the test is the harness's failure.
fn scaffold(tag: &str, request: &str, metrics: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent =
        std::env::temp_dir().join(format!("nvstx-dev-metric-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-metric-{tag}");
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
    std::fs::write(project.join("src/main.rs"), METRIC_WORKER).unwrap();
    let manifest = project.join("nv-stx-plugin.toml");
    let text = std::fs::read_to_string(&manifest).unwrap();
    assert!(
        text.contains("request = []"),
        "harness: the template's request line moved"
    );
    let text = text.replace("request = []", &format!("request = {request}"));
    std::fs::write(&manifest, format!("{text}{metrics}")).unwrap();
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

#[test]
fn dev_emits_declared_metrics_and_needs_metric_emit() {
    // ALLOW: metric.emit requested and rows_seen declared: the declared counter is accepted; a name the package
    // never declared is a denial, never an emitted series
    let p = scaffold("allow", r#"["metric.emit"]"#, DECLARED);
    let (code, j, err) = invoke(&p);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "ok EXT_CAPABILITY_DENIED", "{j}");
    // DENY: the same worker without metric.emit requested (and so with nothing declared): both calls are refused
    let d = scaffold("deny", "[]", "");
    let (code, j, err) = invoke(&d);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"]["reason"], "EXT_CAPABILITY_DENIED EXT_CAPABILITY_DENIED",
        "{j}"
    );
    // DENY: a declaration without the request is refused by V10, before anything is built or run
    let v = scaffold("v10", "[]", DECLARED);
    let (code, j, err) = invoke(&v);
    assert_ne!(code, 0, "{err}\n{j}");
    assert!(
        err.contains("V10") || j.to_string().contains("V10"),
        "{err}\n{j}"
    );
    assert!(j.get("result").is_none(), "nothing ran: {j}");
    for project in [p, d, v] {
        let _ = std::fs::remove_dir_all(project.parent().unwrap());
    }
}
