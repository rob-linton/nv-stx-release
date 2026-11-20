//! WP-D1-07 slice 1: `nv-stx-plugin dev --invoke put.admit` on a real scaffolded project, through the built binary.
//! The project is built for the host and its worker runs under the local-development sandbox plan (SEAM-16 §3.21
//! "Local development launch": local development, never isolation evidence). The template's `put.admit` requires
//! `dataset-id`, so the pair is: with it the gate continues (ALLOW), without it the gate denies (DENY). Exit numbers
//! are SEAM-20 §3.26 literals (0, and 2 for usage), not values computed by the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::Value;
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const LABEL: &str = "local development, never isolation evidence";

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-invoke-target")
}

/// A fresh project from the template, locked against this checkout. Harness health: `cargo` answers and `new`
/// succeeds; otherwise the test is the harness's failure, not the tool's.
fn scaffold(tag: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent =
        std::env::temp_dir().join(format!("nvstx-dev-invoke-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-dev-{tag}");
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
    parent.join(name)
}

fn dev(project: &Path, extra: &[&str]) -> (i32, Value, String) {
    let out = Command::new(BIN)
        .arg("dev")
        .arg("--dir")
        .arg(project)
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
fn dev_invoke_put_admit_continues_with_dataset_id_and_denies_without() {
    let p = scaffold("pair");
    // ALLOW: the worker's gate continues when the metadata is there
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["hook"], "put.admit");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    assert!(err.contains(LABEL), "{err}");
    // DENY: the same worker, built once, denies the PUT without it, with the template's own reason
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "owner=team-a"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "dataset-id metadata is required");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

/// The worker of the `--config` test: `put.admit` denies with its binding's settings as the reason.
const ECHO_CONFIG_WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn echo_config(ctx: &MetadataContext) -> Decision {
    Decision::deny(ctx.config_json())
}

nv_stx_plugin_sdk::plugin!("echo-config", echo_config);
"#;

/// WP-D2-02 slice 4: `dev --invoke --config <file>` delivers the author's file to the worker in RFC 8785 form (keys
/// ordered, no whitespace: the expected bytes are written out here), and without `--config` the worker gets `{}`.
/// DENY: a file that is not a JSON object fails the run before anything is built or launched (no report on stdout).
#[test]
fn dev_invoke_config_reaches_the_worker_canonicalised() {
    let p = scaffold("config");
    std::fs::write(p.join("src/main.rs"), ECHO_CONFIG_WORKER).unwrap();
    let file = p.join("settings.json");
    std::fs::write(
        &file,
        "{\n  \"required\": \"dataset-id\",\n  \"max_rows\": 10\n}\n",
    )
    .unwrap();
    let cfg = file.to_str().unwrap();
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--config", cfg]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(
        j["result"]["reason"],
        r#"{"max_rows":10,"required":"dataset-id"}"#
    );
    let (code, j, err) = dev(&p, &["--invoke", "put.admit"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["reason"], "{}", "{j}");
    std::fs::write(&file, "[\"not\", \"an object\"]").unwrap();
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--config", cfg]);
    assert_ne!(code, 0, "{err}");
    assert_eq!(j, Value::Null, "{err}");
    assert!(err.contains("not a JSON object"), "{err}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

/// The worker of the settings-check test: a `#[config]` schema, and `put.admit` echoes its binding's settings.
const CONFIGURED_WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[config]
pub struct Settings {
    #[config(one_of = ["enforce", "observe"])]
    pub mode: String,
    #[config(min = 1, max = 256)]
    pub max_id_len: u32,
    #[config(max_len = 8)]
    pub probe_key: Option<String>,
    #[config(min = "0.1", max = "0.9", step = "0.2")]
    pub offset: Option<Decimal>,
}

#[hook("put.admit")]
fn echo_config(ctx: &MetadataContext) -> Decision {
    // the raw settings, then the typed read of them (SDK slice C2)
    match ctx.config::<Settings>() {
        Ok(s) => Decision::deny(&format!(
            "{} | mode={} max_id_len={} probe_key={:?} offset={:?}",
            ctx.config_json(),
            s.mode,
            s.max_id_len,
            s.probe_key,
            s.offset.map(|d| d.to_string())
        )),
        Err(e) => Decision::deny(&e.to_string()),
    }
}

nv_stx_plugin_sdk::plugin!("configured", config = Settings, echo_config);
"#;

/// S2.8 (EX-D1-05, the configuration path): `dev --config` validates the author's settings against the worker's own
/// `#[config]` schema with the agent's PCFG engine before any worker runs.
/// - ALLOW: settings inside the schema reach the worker, canonicalised.
/// - DENY: an unknown key, a wrong type, a value out of range, a value outside the enum and a decimal off its step or
///   too long each fail the run with exit 2 (`validation_failed`), name the field's pointer, reason and code, never
///   echo the value, and print no
///   report (nothing ran).
#[test]
fn dev_config_is_validated_against_the_worker_schema() {
    let p = scaffold("schema");
    std::fs::write(p.join("src/main.rs"), CONFIGURED_WORKER).unwrap();
    let file = p.join("settings.json");
    let cfg = file.to_str().unwrap();
    std::fs::write(
        &file,
        r#"{"mode": "observe", "max_id_len": 16, "probe_key": "team", "offset": "0.3"}"#,
    )
    .unwrap();
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--config", cfg]);
    assert_eq!(code, 0, "{err}\n{j}");
    // ALLOW: canonicalised, and read back typed by the worker (WP-D1-08 slice C2); the decimal is PCFG §7's golden
    // offset value, 0.3 on base 0.1 and step 0.2, exact through the agent's engine and the worker's read (S3.8)
    assert_eq!(
        j["result"]["reason"],
        r#"{"max_id_len":16,"mode":"observe","offset":"0.3","probe_key":"team"} | mode=observe max_id_len=16 probe_key=Some("team") offset=Some("0.3")"#
    );
    std::fs::write(&file, r#"{"mode": "enforce", "max_id_len": 4}"#).unwrap();
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--config", cfg]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"]["reason"],
        r#"{"max_id_len":4,"mode":"enforce"} | mode=enforce max_id_len=4 probe_key=None offset=None"#
    );
    for (settings, pointer, reason, code_name) in [
        (
            r#"{"mode": "enforce", "max_id_len": 4, "team": "zz-secret"}"#,
            "/team",
            "unknown_field",
            "MGT_FIELD_INVALID",
        ),
        (
            r#"{"mode": "enforce", "max_id_len": "zz-secret"}"#,
            "/max_id_len",
            "not_an_integer",
            "MGT_FIELD_NOT_INTEGER",
        ),
        (
            r#"{"mode": "enforce", "max_id_len": 257}"#,
            "/max_id_len",
            "maximum",
            "MGT_FIELD_INVALID",
        ),
        (
            // within maxLength 7, so the enum is what refuses it
            r#"{"mode": "zz-sec", "max_id_len": 4}"#,
            "/mode",
            "not_in_enum",
            "MGT_FIELD_INVALID",
        ),
        (
            r#"{"max_id_len": 4}"#,
            "/mode",
            "required",
            "MGT_FIELD_INVALID",
        ),
        (
            // on multipleOf's zero-based grid (0.4 = 2 x 0.2), off the field's offset grid
            r#"{"mode": "enforce", "max_id_len": 4, "offset": "0.4"}"#,
            "/offset",
            "step",
            "MGT_FIELD_INVALID",
        ),
        (
            r#"{"mode": "enforce", "max_id_len": 4, "offset": "0.9e0"}"#,
            "/offset",
            "max_length",
            "MGT_FIELD_INVALID",
        ),
    ] {
        std::fs::write(&file, settings).unwrap();
        let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--config", cfg]);
        // validation_failed exits 2 (SEAM-20 §3.26)
        assert_eq!(code, 2, "{settings}: {err}\n{j}");
        assert!(err.contains("(validation_failed)"), "{settings}: {err}");
        assert_eq!(j, Value::Null, "{settings}: nothing ran: {err}");
        assert!(
            err.contains(&format!("{pointer} {reason} ({code_name})")),
            "{settings}: {err}"
        );
        assert!(!err.contains("zz-sec"), "the value is never echoed: {err}");
    }
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

/// The worker of the declared-code test: `put.admit` denies naming the code in its `code` metadata.
const CODED_WORKER: &str = r#"#![forbid(unsafe_code)]
use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn coded(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("code") {
        Some(c) => Decision::deny_with_code(c, "dataset-id metadata is required"),
        None => Decision::deny("dataset-id metadata is required"),
    }
}

nv_stx_plugin_sdk::plugin!("coded", coded);
"#;

/// The project's `[[errors]]` (SEAM-16 §3.4.1 author keys, which `pack` writes as `extension.errors[]`).
const DECLARES_ONE_CODE: &str = r#"[[errors]]
code    = "missing-dataset-id"
kind    = "validation_failed"
retry   = "no"
message = "dataset-id is required"
"#;

/// WP-D2-02 slice 6: `dev --invoke` shows the plugin's code beside the reason. ALLOW: a code the project's
/// `nv-stx-plugin.toml` declares is shown as written. DENY: an undeclared code is shown as
/// `ERR_PLUGIN_CODE_UNDECLARED` (the outcome stays deny), a plain deny shows `null`, and a declaration V12 refuses
/// fails the run before anything is built (no report on stdout).
#[test]
fn dev_invoke_shows_the_declared_deny_code() {
    let p = scaffold("code");
    std::fs::write(p.join("src/main.rs"), CODED_WORKER).unwrap();
    let manifest = p.join("nv-stx-plugin.toml");
    let mut text = std::fs::read_to_string(&manifest).unwrap_or_default();
    text.push('\n');
    text.push_str(DECLARES_ONE_CODE);
    std::fs::write(&manifest, &text).unwrap();
    let (code, j, err) = dev(
        &p,
        &["--invoke", "put.admit", "--meta", "code=missing-dataset-id"],
    );
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["reason"], "dataset-id metadata is required");
    assert_eq!(j["result"]["code"], "missing-dataset-id", "{j}");
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "code=other-code"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "deny", "{j}");
    assert_eq!(j["result"]["code"], "ERR_PLUGIN_CODE_UNDECLARED", "{j}");
    let (code, j, err) = dev(&p, &["--invoke", "put.admit"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["code"], Value::Null, "{j}");
    std::fs::write(&manifest, text.replace("missing-dataset-id", "Missing")).unwrap();
    let (code, j, err) = dev(&p, &["--invoke", "put.admit"]);
    assert_ne!(code, 0, "{err}");
    assert_eq!(j, Value::Null, "{err}");
    assert!(err.contains("V12 errors"), "{err}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn dev_refuses_an_unknown_hook_and_a_missing_project_before_any_build() {
    let missing = std::env::temp_dir().join(format!("nvstx-dev-none-{}", std::process::id()));
    let (code, j, err) = dev(&missing, &["--invoke", "no.such.hook"]);
    assert_eq!(code, 2, "{err}");
    assert_eq!(j, Value::Null);
    let (code, _, err) = dev(&missing, &["--invoke", "put.admit"]);
    assert_eq!(
        code, 5,
        "a missing project is not found (SEAM-20 §3.26): {err}"
    );
    let (code, _, err) = dev(&missing, &[]);
    assert_eq!(code, 2, "--invoke is required: {err}");
}
