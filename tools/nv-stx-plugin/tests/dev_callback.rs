//! WP-D2-02 task 3: `nv-stx-plugin dev --callback config.options` and `--callback config.validate` on a real scaffolded
//! project whose worker declares a `#[callback("config.options")]` and a `#[callback("config.validate")]`, through the
//! built binary. The worker runs under the local-development sandbox plan (SEAM-16 §3.21 "Local development launch":
//! local development, never isolation evidence) and answers the broker's query over `nvwk/1` (SEAM-17 §3.16.7). Allow:
//! a field the callback resolves gets its page, narrowed by the declared dependency and the search text; a candidate
//! gets its verdict, valid or invalid with field-scoped findings. Deny: a field it refuses, a page larger than the
//! query's `page_size`, an author error on a candidate and a finding over its bounds are an unavailable resolver or
//! validator (exit 10, `dependency_unavailable`), never an empty page and never valid. Exit numbers are SEAM-20 §3.26
//! literals (0; 2 for usage; 10 for dependency_unavailable), not values computed by the code under test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const SDK: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../crates/nv-stx-plugin-sdk"
);
const LABEL: &str = "local development, never isolation evidence";

/// The worker the test project runs: the template's `put.admit` gate plus one choice callback, written against the
/// public SDK prelude only.
const WORKER: &str = r#"#![forbid(unsafe_code)]

use nv_stx_plugin_sdk::prelude::*;

#[hook("put.admit")]
fn require_dataset_id(ctx: &MetadataContext) -> Decision {
    match ctx.user_metadata("dataset-id") {
        Some(id) if !id.is_empty() => Decision::Continue,
        _ => Decision::deny("dataset-id metadata is required"),
    }
}

/// Choices for `compression`: a lossless family drops `none`, and a search text keeps the values containing it.
/// `too-many` answers one choice more than the page holds (the SDK refuses it before sending); any other field has no
/// dynamic choices.
#[callback("config.options")]
fn choices(q: &OptionsQuery) -> Result<OptionsPage, Reason> {
    match q.field_id() {
        "compression" => {
            let lossless = q.dependency("family") == Some("\"lossless\"");
            let all = [
                Choice::new("zstd", "Zstandard"),
                Choice::new("lz4", "LZ4").unavailable("not qualified on this card"),
                Choice::new("none", "No compression"),
            ];
            let page: Vec<Choice> = all
                .into_iter()
                .filter(|c| !(lossless && c.value() == "none"))
                .filter(|c| q.search().is_none_or(|s| c.value().contains(s)))
                .collect();
            Ok(OptionsPage::new(page).revision(4))
        }
        "too-many" => Ok(OptionsPage::new(
            (0..=q.page_size()).map(|i| Choice::new(format!("v{i}"), "a value")),
        )),
        _ => Err(Reason::new("no dynamic choices for this field")),
    }
}

/// Verdict on `level`: 1-9 is valid (1-3 under the dependency family "fast"), another number is a finding, the text
/// "loud" is a finding whose message is over the SDK bound (refused before sending), and no level or a level that is no
/// number is an author error.
#[callback("config.validate")]
fn verdict(q: &ValidateQuery) -> Result<ValidateVerdict, Reason> {
    let level = q.value("level").ok_or_else(|| Reason::new("the candidate has no level"))?;
    if level == "\"loud\"" {
        return Ok(ValidateVerdict::invalid([Finding::new("level", "TOO_LOUD", "m".repeat(300))]));
    }
    let n: u32 = level.parse().map_err(|_| Reason::new("level is not a number"))?;
    let fast = q.dependency("family") == Some("\"fast\"");
    Ok(match n {
        1..=3 => ValidateVerdict::Valid,
        4..=9 if !fast => ValidateVerdict::Valid,
        4..=9 => ValidateVerdict::invalid([Finding::new(
            "level",
            "TOO_SLOW_FOR_FAMILY",
            "a fast family takes a level of 1-3",
        )]),
        _ => ValidateVerdict::invalid([Finding::new("level", "OUT_OF_RANGE", "level is 1-9")]),
    })
}

nv_stx_plugin_sdk::plugin!("callback-demo", require_dataset_id, choices, verdict);
"#;

fn shared_target() -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join("plugin-dev-callback-target")
}

/// A fresh project from the template, locked against this checkout, with the worker above as its `src/main.rs`.
/// Harness health: `cargo` answers and `new` succeeds; otherwise the test is the harness's failure, not the tool's.
fn scaffold(tag: &str) -> PathBuf {
    let ok = Command::new("cargo")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(ok, "harness: `cargo --version` does not run (NO DATA)");
    let parent =
        std::env::temp_dir().join(format!("nvstx-dev-callback-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&parent);
    std::fs::create_dir_all(&parent).unwrap();
    let name = format!("demo-cb-{tag}");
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
    std::fs::write(project.join("src/main.rs"), WORKER).unwrap();
    project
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
fn dev_callback_config_options_answers_a_page_and_fails_closed() {
    let p = scaffold("pair");
    let cb = ["--callback", "config.options", "--field"];

    // ALLOW: the field's whole page, in the worker's order, with the unavailable choice's reason
    let (code, j, err) = dev(&p, &[&cb[..], &["compression"]].concat());
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["callback"], "config.options");
    assert_eq!(j["field"], "compression");
    assert_eq!(
        j["result"]["options"],
        json!([
            {"value": "zstd", "label": "Zstandard", "available": true, "reason": null},
            {"value": "lz4", "label": "LZ4", "available": false, "reason": "not qualified on this card"},
            {"value": "none", "label": "No compression", "available": true, "reason": null},
        ]),
        "{j}"
    );
    assert_eq!(j["result"]["options_revision"], 4, "{j}");
    assert_eq!(j["result"]["next_cursor"], Value::Null, "{j}");
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    assert!(err.contains(LABEL), "{err}");

    // ALLOW: the declared dependency reaches the callback (a lossless family drops `none`), and so does the search text
    // (only the values containing it)
    let values = |j: &Value| -> Vec<String> {
        j["result"]["options"]
            .as_array()
            .unwrap()
            .iter()
            .map(|o| o["value"].as_str().unwrap().to_owned())
            .collect()
    };
    let (code, j, err) = dev(
        &p,
        &[&cb[..], &["compression", "--dep", "family=\"lossless\""]].concat(),
    );
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(values(&j), ["zstd", "lz4"], "{j}");
    let (code, j, err) = dev(&p, &[&cb[..], &["compression", "--search", "st"]].concat());
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(values(&j), ["zstd"], "{j}");

    // DENY: a field the callback refuses is an unavailable resolver (dependency_unavailable), never an empty page
    let (code, j, err) = dev(&p, &[&cb[..], &["retention-class"]].concat());
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no page on stdout");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");

    // DENY: one choice more than the page holds never leaves the worker as a page
    let (code, j, err) = dev(&p, &[&cb[..], &["too-many", "--page-size", "2"]].concat());
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no page on stdout");

    // the same worker still answers its gate: the callback added no state and no effect
    let (code, j, err) = dev(&p, &["--invoke", "put.admit", "--meta", "dataset-id=ds-7"]);
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["result"]["outcome"], "continue", "{j}");
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

/// WP-D2-02 task 3, `config.validate` (SEAM-17 §3.16.6 step 8): the verdict is printed whether valid or invalid (the
/// callback answered: exit 0), and a callback that cannot answer is an unavailable validator (exit 10,
/// `dependency_unavailable`), never valid.
#[test]
fn dev_callback_config_validate_prints_the_verdict_and_fails_closed() {
    let p = scaffold("validate");
    let cb = [
        "--callback",
        "config.validate",
        "--field",
        "level",
        "--value",
    ];

    // ALLOW: a valid candidate
    let (code, j, err) = dev(&p, &[&cb[..], &["5"]].concat());
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["label"], LABEL);
    assert_eq!(j["callback"], "config.validate");
    assert_eq!(j["fields"], json!(["level"]));
    assert_eq!(
        j["result"],
        json!({"valid": true, "field_errors": []}),
        "{j}"
    );
    assert_eq!(j["worker_exit"], "Exited(0)", "{j}");
    assert!(err.contains(LABEL), "{err}");

    // ALLOW: an invalid candidate, with its field-scoped finding
    let (code, j, err) = dev(&p, &[&cb[..], &["12"]].concat());
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"],
        json!({"valid": false, "field_errors": [
            {"field_id": "level", "code": "OUT_OF_RANGE", "message": "level is 1-9"}
        ]}),
        "{j}"
    );
    // ALLOW: the declared dependency and a second candidate value reach the callback
    let (code, j, err) = dev(
        &p,
        &[
            &cb[..],
            &[
                "5",
                "--field",
                "mode",
                "--value",
                "\"small\"",
                "--dep",
                "family=\"fast\"",
            ],
        ]
        .concat(),
    );
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(j["fields"], json!(["level", "mode"]), "{j}");
    assert_eq!(j["result"]["valid"], false, "{j}");
    assert_eq!(
        j["result"]["field_errors"][0]["code"], "TOO_SLOW_FOR_FAMILY",
        "{j}"
    );

    // DENY: an author error is an unavailable validator, never valid and never a verdict on stdout
    let (code, j, err) = dev(&p, &[&cb[..], &["\"high\""]].concat());
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no verdict on stdout");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");
    let (code, j, err) = dev(
        &p,
        &[
            "--callback",
            "config.validate",
            "--field",
            "mode",
            "--value",
            "1",
        ],
    );
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no verdict on stdout");
    // DENY: a finding over the bounds never leaves the worker as a verdict
    let (code, j, err) = dev(&p, &[&cb[..], &["\"loud\""]].concat());
    assert_eq!(code, 10, "{err}\n{j}");
    assert_eq!(j, Value::Null, "no verdict on stdout");
    assert!(err.contains("EXT_HOOK_ERROR"), "{err}");

    // the same worker still answers its options callback: the verdict added no state and no effect
    let (code, j, err) = dev(
        &p,
        &["--callback", "config.options", "--field", "compression"],
    );
    assert_eq!(code, 0, "{err}\n{j}");
    assert_eq!(
        j["result"]["options"].as_array().map(Vec::len),
        Some(3),
        "{j}"
    );
    std::fs::remove_dir_all(p.parent().unwrap()).unwrap();
}

#[test]
fn dev_callback_refuses_a_bad_query_before_any_build() {
    let missing = std::env::temp_dir().join(format!("nvstx-dev-cb-none-{}", std::process::id()));
    for bad in [
        // a config.validate field without its value, a value without a field, and paging on a verdict
        &["--callback", "config.validate", "--field", "f"][..],
        &["--callback", "config.validate", "--value", "1"][..],
        &[
            "--callback",
            "config.validate",
            "--field",
            "f",
            "--value",
            "1",
            "--page-size",
            "5",
        ][..],
        // a config.validate value that is no JSON text at all (empty) is out of the query's bounds
        &[
            "--callback",
            "config.validate",
            "--field",
            "f",
            "--value",
            "",
        ][..],
        &["--callback", "config.options"][..],
        &[
            "--callback",
            "config.options",
            "--field",
            "f",
            "--page-size",
            "201",
        ][..],
        &[
            "--callback",
            "config.options",
            "--field",
            "f",
            "--cursor",
            "tab\there",
        ][..],
    ] {
        let (code, j, err) = dev(&missing, bad);
        assert_eq!(code, 2, "{bad:?}: {err}");
        assert_eq!(j, Value::Null);
    }
    // a well-formed query on a missing project is not found (SEAM-20 §3.26), so the query was checked first
    let (code, _, err) = dev(&missing, &["--callback", "config.options", "--field", "f"]);
    assert_eq!(code, 5, "{err}");
}
