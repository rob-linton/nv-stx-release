//! The lb's stderr log. Both builds now log: the bed since the XO ruling of 6 November 2026, and a product build since
//! S1.23 (the XO ruling of 10 November 2026: a product lb that logs its refusals nowhere is a defect). Each installs
//! the `nvstx.log.v1` subscriber with an env filter first thing in `main`, writing to stderr (journald captures it). The
//! oracles are independent of the code under test: the real binary's stderr, and the binary's own bytes (a debug build
//! keeps every linked crate's name in its symbols). `cargo test` runs the product half and `--all-features` the bed
//! half; the train runs both.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::process::{Command, Output};

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-lb");
/// The usage refusal's event (`run_with`): written only where a subscriber is installed.
const USAGE_EVENT: &str = "nv-stx-lb takes exactly `--config <path>`";

/// The binary run with no argument (usage, exit 64, before any file is read), `RUST_LOG` as given.
fn run_usage(rust_log: Option<&str>) -> Output {
    let mut cmd = Command::new(BIN);
    cmd.env_remove("RUST_LOG");
    if let Some(v) = rust_log {
        cmd.env("RUST_LOG", v);
    }
    cmd.output().expect("harness: the lb binary runs")
}

/// Whether the binary's bytes hold each needle (one pass; every needle starts with `t`).
fn binary_holds(needles: &[&[u8]]) -> Vec<bool> {
    let bytes = std::fs::read(BIN).expect("harness: the lb binary is readable");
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

#[cfg(feature = "bed-file-identity")]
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
    // the env filter decides: `RUST_LOG=off` silences the same event
    let o = run_usage(Some("off"));
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    assert!(o.stderr.is_empty(), "stderr: {o:?}");
    // the positive half of the product build's byte scan: this build links tracing-subscriber
    assert_eq!(
        binary_holds(&[b"tracing_subscriber"]),
        [true],
        "the bed binary does not name tracing_subscriber"
    );
}

/// S1.23 (XO ruling, 10 November 2026), deliberately flipped from `a_product_build_installs_no_subscriber_and_links_none`:
/// a product build writes its refusals to stderr. This goes red if `main` installs no subscriber, so it is the
/// binary-level oracle beside the in-process refusal tests (`log::capture`).
#[cfg(not(feature = "bed-file-identity"))]
#[test]
fn a_product_build_writes_its_refusals_to_stderr_as_nvstx_log_v1_lines() {
    // the default filter (`info`) writes the usage refusal, an ERROR event, to stderr as one nvstx.log.v1 line, and
    // nothing to stdout
    let o = run_usage(None);
    assert_eq!(o.status.code(), Some(64), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains(USAGE_EVENT)
            && err.contains("\"sev\":\"ERROR\"")
            && err.contains("\"svc\":\"lb\"")
            && err.starts_with("{\"schema\":\"nvstx.log.v1\""),
        "stderr: {err}"
    );
    assert_eq!(err.lines().count(), 1, "one line; stderr: {err}");
    assert!(o.stdout.is_empty(), "stdout: {o:?}");
    // the env filter decides: `RUST_LOG=off` silences the same event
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
