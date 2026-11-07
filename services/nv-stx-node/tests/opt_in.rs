//! B5 (XO ruling closing q31, 7 November 2026): the single-process profile is opt-in only. The real binary, given
//! every configuration flag but not `--opt-in single-process`, exits with the usage status before it binds a
//! notification socket or starts either half.
#![allow(clippy::unwrap_used, reason = "test harness; SEAM-01 §3.11")]

use std::process::Command;

fn run_dir(tag: &str) -> std::path::PathBuf {
    // one directory per test: the tests run in parallel
    let d = std::env::temp_dir().join(format!("nvstx-node-opt-in-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

#[test]
fn the_node_refuses_to_start_without_the_opt_in() {
    let d = run_dir("deny");
    // configs that do not exist: a start would fail later, but the refusal must come first and touch nothing
    for extra in [&[][..], &["--opt-in", "yes"][..]] {
        let out = Command::new(env!("CARGO_BIN_EXE_nv-stx-node"))
            .args([
                "--lb-config",
                "/nonexistent/lb.json",
                "--storage-config",
                "/nonexistent/storage.json",
            ])
            .arg("--run-dir")
            .arg(&d)
            .args(extra)
            .env_remove("NOTIFY_SOCKET")
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(64), "{extra:?}: {out:?}");
        assert_eq!(
            std::fs::read_dir(&d).unwrap().count(),
            0,
            "{extra:?}: the refused node created files"
        );
    }
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn the_opt_in_passes_the_gate() {
    // ALLOW: with the opt-in the node gets past the gate and fails only later (storage cannot read a missing
    // config), so the exit is the software status, not usage
    let d = run_dir("allow");
    let out = Command::new(env!("CARGO_BIN_EXE_nv-stx-node"))
        .args([
            "--lb-config",
            "/nonexistent/lb.json",
            "--storage-config",
            "/nonexistent/storage.json",
        ])
        .arg("--run-dir")
        .arg(&d)
        .args(["--opt-in", "single-process"])
        .env_remove("NOTIFY_SOCKET")
        .output()
        .unwrap();
    assert_ne!(out.status.code(), Some(64), "{out:?}");
    let _ = std::fs::remove_dir_all(&d);
}
