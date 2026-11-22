//! S4.20 P1b-3c1: the shipping `nv-stxctl` binary refuses `usage metered` without `--namespace` as a usage error,
//! exit 2 (SEAM-20 §3.26 `invalid_argument`), before any connection (the endpoint is a closed local port).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::process::{Command, Stdio};

#[test]
fn s420c1_usage_metered_without_namespace_exits_2() {
    let dir = std::env::temp_dir().join(format!("nvstxctl-usage-metered-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_nv-stxctl"))
        .args([
            "--output",
            "json",
            "--authority",
            "cluster",
            "--endpoint",
            "https://127.0.0.1:9",
            "--ca-file",
            "/nonexistent-mk.pem",
            "usage",
            "metered",
            "--tenant",
            "tn_00000000000000000000000001",
            "--from",
            "1790812800000",
            "--to",
            "1790816400000",
        ])
        .env("XDG_CONFIG_HOME", dir.join("xdg-config"))
        .env("XDG_STATE_HOME", dir.join("xdg-state"))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(out.status.code(), Some(2), "{said}");
    assert!(said.contains("--namespace"), "{said}");
    let _ = std::fs::remove_dir_all(dir);
}
