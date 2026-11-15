//! S1.18 (#224): the built `nv-stx-helper` writes its `tracing` events as `nvstx.log.v1` lines on stderr, which is
//! where journald reads them under the helper's unit (SEAM-18 §3.4). Before this, the helper installed no subscriber
//! and every event was dropped: on a real install the B2 run found only systemd's own lines in the helper's journal.
//!
//! The oracle is the built binary itself, exec'd unprivileged: `pool-readahead` on a host with no nv-stx storage
//! configuration refuses `config-missing` (exit 78) and raises one `tracing::warn!` on that path.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test target; SEAM-01 §3.11

use std::path::Path;
use std::process::Command;

const HELPER: &str = env!("CARGO_BIN_EXE_nv-stx-helper");

/// The storage configuration directory `pool-readahead` reads (`pool_readahead.rs` `STORAGE_CONFIG_DIR`, from `/`).
const STORAGE_CONFIG: &str = "/var/lib/nv-stx/services/storage";

/// A helper WARN reaches stderr as one `nvstx.log.v1` line: schema, severity, message, `svc` and its fields, beside the
/// helper's plain outcome line (unchanged).
#[test]
fn a_helper_warn_reaches_stderr_as_an_nvstx_log_line() {
    // harness precondition, never a skip: the refusal path needs a host without an nv-stx storage configuration
    assert!(
        !Path::new(STORAGE_CONFIG).exists(),
        "harness: {STORAGE_CONFIG} exists on this host; run on a host without an nv-stx install"
    );
    let out = Command::new(HELPER)
        .arg("pool-readahead")
        .env_clear()
        .output()
        .expect("exec nv-stx-helper");
    assert_eq!(out.status.code(), Some(78), "{out:?}");
    let stderr = String::from_utf8(out.stderr).expect("utf-8 stderr");

    let records: Vec<serde_json::Value> = stderr
        .lines()
        .filter(|l| l.starts_with('{'))
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not JSON ({e}): {l}")))
        .collect();
    let warn = records
        .iter()
        .find(|r| r["msg"] == "pool readahead refused; nothing changed")
        .unwrap_or_else(|| panic!("no nvstx.log.v1 line for the refusal on stderr:\n{stderr}"));
    assert_eq!(warn["schema"], "nvstx.log.v1", "{warn}");
    assert_eq!(warn["sev"], "WARN", "{warn}");
    assert_eq!(warn["svc"], "helper", "{warn}");
    assert_eq!(warn["scope"], "system", "{warn}");
    assert!(
        warn.get("node").is_none(),
        "no node field before identity (SEAM-18 0.11): {warn}"
    );
    // the encoder keeps each field's own name (`f.reason`) inside the record's `f` object
    assert_eq!(warn["f"]["f.reason"], "config-missing", "{warn}");
    assert_eq!(warn["f"]["instance"], "nv-stx-helper", "{warn}");

    // the plain outcome line the unit's operators read is still written
    assert!(
        stderr.contains("nv-stx-helper pool-readahead: refused reason=config-missing"),
        "{stderr}"
    );
}

/// `--version` stays the bare stdout report `xtask dist` parses: the subscriber adds nothing to stdout.
#[test]
fn the_version_report_is_unchanged() {
    let out = Command::new(HELPER)
        .arg("--version")
        .output()
        .expect("exec nv-stx-helper");
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let lines: Vec<&str> = stdout.lines().collect();
    assert_eq!(lines.len(), 2, "{stdout}");
    assert!(lines[0].starts_with("nv-stx-helper "), "{stdout}");
    assert!(lines[1].starts_with("source_revision="), "{stdout}");
}
