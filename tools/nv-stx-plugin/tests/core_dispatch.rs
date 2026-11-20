//! S2.12 (WP-D1-12): the built binary dispatches `core recover` to the recover parser. The general `core` arm caught
//! every `core …` command before, so `core recover` answered "unknown verb (bootstrap or update)" and the SSH recovery
//! route could not run. These tests run the binary with incomplete arguments only: nothing is dialled.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11 allows these in tests

use std::process::Command;

const BIN: &str = env!("CARGO_BIN_EXE_nv-stx-plugin");
const UNKNOWN: &str = "unknown verb (bootstrap or update)";

fn run(args: &[&str]) -> (Option<i32>, String) {
    let out = Command::new(BIN)
        .args(args)
        .env_remove("NV_STX_CTL")
        .output()
        .unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

#[test]
fn core_recover_reaches_the_recover_parser() {
    // no --session, --card, --ssh-host or --ssh-key-file: the recover parser's usage refusal, exit 2
    let (code, err) = run(&["core", "recover", "--inspect"]);
    assert_eq!(code, Some(2), "{err}");
    assert!(
        !err.contains(UNKNOWN),
        "core recover fell into the bootstrap/update arm: {err}"
    );
}

#[test]
fn other_core_verbs_keep_the_bootstrap_update_arm() {
    let (code, err) = run(&["core", "frobnicate"]);
    assert_eq!(code, Some(2), "{err}");
    assert!(err.contains(UNKNOWN), "{err}");
}
