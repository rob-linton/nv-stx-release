//! Storage's stderr log. Both builds log: the bed since the XO ruling of 6 November 2026, and a product build since the
//! XO's S1.23 e2e finding of 11 November 2026 (a shipped storage that writes nothing to stderr leaves a production
//! failure with no log line; the lb's ruling of 10 November 2026 applied to storage). Each installs the `nvstx.log.v1`
//! subscriber with an env filter (`RUST_LOG`, else `info`) first thing in `main`, then writes one INFO startup line.
//! The product build writes to stderr (journald captures it); the bed's lines move to the pool spool once it opens.
//!
//! This is an intentional contract change, not a weakening: the product half below replaces
//! `a_product_build_installs_no_subscriber_and_links_none` (the old contract, "a product build installs no subscriber
//! and links none") by the XO's order, with the SEAM-18 owner (lane nv-stx3) agreeing.
//!
//! The oracles are independent of the code under test: the real binary's stderr, parsed by the harness's own JSON parser
//! (serde_json, not the encoder), and the binary's own bytes (a debug build keeps every linked crate's name in its
//! symbols). `cargo test` runs the product half and `--all-features` the bed half; the train runs both.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeSet;
use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-storage");
/// The usage refusal's event (`run`): written only where a subscriber is installed.
const USAGE_EVENT: &str = "nv-stx-storage takes exactly `--config <path>`";
/// The startup line's message (`log::STARTUP_MSG`).
const STARTUP_MSG: &str = "nv-stx-storage starting";

/// The binary run with no argument (usage, exit 64, before any file is read), `RUST_LOG` as given.
fn run_usage(rust_log: Option<&str>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.env_remove("RUST_LOG");
    if let Some(v) = rust_log {
        cmd.env("RUST_LOG", v);
    }
    cmd.output().expect("harness: the storage binary runs")
}

/// Whether the binary's bytes hold each needle (one pass; every needle starts with `t`).
fn binary_holds(needles: &[&[u8]]) -> Vec<bool> {
    let bytes = std::fs::read(BIN).expect("harness: the storage binary is readable");
    assert!(
        needles.iter().all(|n| n.first() == Some(&b't')),
        "harness: needles"
    );
    let mut found = vec![false; needles.len()];
    for (i, b) in bytes.iter().enumerate() {
        if *b == b't' {
            for (f, n) in found.iter_mut().zip(needles) {
                *f = *f || bytes[i..].starts_with(n);
            }
        }
    }
    found
}

/// The keys of a JSON object, sorted.
fn keys(v: &serde_json::Value) -> BTreeSet<&str> {
    v.as_object()
        .unwrap_or_else(|| panic!("not an object: {v}"))
        .keys()
        .map(String::as_str)
        .collect()
}

/// Every stderr line as an `nvstx.log.v1` record of `svc` `storage` (a line that is not one fails the test), and the
/// one startup record among them, checked field by field.
///
/// The startup line holds no key, secret, credential, path or address: its top-level keys are exactly §3.4's required
/// set and its `f` keys exactly `target`, `version`, `build` and `profile`, each with the value this build must carry.
/// A field added to the line (a path, a key ID, a credential redacted or not) turns this red.
fn startup_record(stderr: &[u8], build: &str) -> Vec<serde_json::Value> {
    let text = String::from_utf8_lossy(stderr);
    let records: Vec<serde_json::Value> = text
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not a JSON line ({e}): {l}")))
        .collect();
    for r in &records {
        assert_eq!(r["schema"], "nvstx.log.v1", "{text}");
        assert_eq!(r["svc"], "storage", "{text}");
    }
    let starts: Vec<&serde_json::Value> =
        records.iter().filter(|r| r["msg"] == STARTUP_MSG).collect();
    assert_eq!(starts.len(), 1, "one startup line; stderr: {text}");
    let s = starts[0];
    // the first line the process writes
    assert_eq!(
        &records[0], s,
        "the startup line comes first; stderr: {text}"
    );
    assert_eq!(
        keys(s),
        BTreeSet::from([
            "schema", "ts", "clk", "mono_ns", "sev", "scope", "svc", "boot", "msg", "f", "origin"
        ]),
        "startup line keys: {s}"
    );
    assert_eq!(
        keys(&s["f"]),
        BTreeSet::from(["target", "version", "build", "profile"]),
        "startup line fields: {s}"
    );
    let profile = if cfg!(feature = "provider-cp-015") {
        "bluefield"
    } else {
        "generic-host"
    };
    assert_eq!(
        (
            s["sev"].as_str(),
            s["scope"].as_str(),
            s["f"]["version"].as_str(),
            s["f"]["build"].as_str(),
            s["f"]["profile"].as_str(),
        ),
        (
            Some("INFO"),
            Some("system"),
            Some(env!("CARGO_PKG_VERSION")),
            Some(build),
            Some(profile),
        ),
        "startup line: {s}"
    );
    assert!(!s.to_string().contains("[redacted]"), "startup line: {s}");
    records
}

#[cfg(feature = "bed-config-source")]
#[test]
fn a_bed_build_writes_its_events_to_stderr_under_the_env_filter() {
    // the default filter (`info`) writes the usage refusal, an ERROR event, to stderr and nothing to stdout
    let o = run_usage(None);
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(USAGE_EVENT)
            && err.contains("\"sev\":\"ERROR\"")
            // WP-D0-11 PR-3: the line is an nvstx.log.v1 record (SEAM-18 §3.4)
            && err.starts_with("{\"schema\":\"nvstx.log.v1\""),
        "stderr: {err}"
    );
    assert!(o.stdout.is_empty(), "stdout: {o:?}");
    // the bed build writes the same startup line, `build` = `bed`
    let _ = startup_record(&o.stderr, "bed");
    // the env filter decides: `RUST_LOG=off` silences the same event
    let o = run_usage(Some("off"));
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    assert!(o.stderr.is_empty(), "stderr: {o:?}");
    // this build links tracing-subscriber
    assert_eq!(
        binary_holds(&[b"tracing_subscriber"]),
        [true],
        "the bed binary does not name tracing_subscriber"
    );
}

/// The XO's S1.23 e2e finding (11 November 2026), deliberately flipped from
/// `a_product_build_installs_no_subscriber_and_links_none`, an intentional contract change ordered by the XO with the
/// SEAM-18 owner (nv-stx3) agreeing: a product build writes its startup line, and its refusals, to stderr as
/// `nvstx.log.v1` lines at the default filter. It goes red if `main` installs no subscriber in a product build, or if the
/// startup line is missing or carries any field beyond its fixed set.
#[cfg(not(feature = "bed-config-source"))]
#[test]
fn a_product_build_writes_its_startup_line_to_stderr_as_an_nvstx_log_v1_line() {
    // the default filter (`info`): the startup line first, then the usage refusal (an ERROR event), each one
    // nvstx.log.v1 line on stderr, and nothing on stdout
    let o = run_usage(None);
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    let records = startup_record(&o.stderr, "product");
    let usage: Vec<&serde_json::Value> =
        records.iter().filter(|r| r["msg"] == USAGE_EVENT).collect();
    assert_eq!(usage.len(), 1, "one usage refusal line: {records:#?}");
    assert_eq!(usage[0]["sev"], "ERROR", "{records:#?}");
    assert_eq!(records.len(), 2, "startup and refusal only: {records:#?}");
    assert!(o.stdout.is_empty(), "stdout: {o:?}");
    // the env filter decides: `RUST_LOG=off` silences both
    let o = run_usage(Some("off"));
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    assert!(o.stderr.is_empty(), "stderr: {o:?}");
    assert!(o.stdout.is_empty(), "stdout: {o:?}");
    // the product binary links tracing-subscriber (and tracing-core, behind every `tracing::` event)
    assert_eq!(
        binary_holds(&[b"tracing_subscriber", b"tracing_core"]),
        [true, true],
        "[tracing_subscriber, tracing_core] in the product binary"
    );
}
