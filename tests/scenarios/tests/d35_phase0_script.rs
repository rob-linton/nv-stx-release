//! D35 EC2 phase 0 script checks (`tests/benchmarks/m0/d35-ec2-phase0/phase0.sh`; lane nv-stx3).
//!
//! Bed phase 0a (2 November 2026, lane nv-stx2) found the crypto-bench label `generic-host-ec2-x86_64` refused by
//! crypto-bench's own rule (`--label: [a-z0-9-]+`, `crates/nv-stx-identity/examples/crypto-bench.rs`). This test
//! evaluates the script's actual label expression with bash for both architectures the script sets (`x86_64`,
//! `arm64`) and checks the result against that rule, so the bug cannot come back.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::PathBuf;
use std::process::Command;

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn label_ok(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

#[test]
fn phase0_crypto_bench_label_is_valid_on_both_architectures() {
    let script =
        std::fs::read_to_string(root().join("tests/benchmarks/m0/d35-ec2-phase0/phase0.sh"))
            .unwrap();
    let line = script
        .lines()
        .find(|l| l.contains("step crypto-bench"))
        .expect("the crypto-bench step");
    // the double-quoted argument after --label, evaluated by bash exactly as the script would
    let (_, rest) = line.split_once("--label \"").expect("--label \"…\"");
    let expr = rest
        .rsplit_once("\" ||")
        .map_or(rest, |(e, _)| e)
        .trim_end_matches('"');
    for arch in ["x86_64", "arm64"] {
        let out = Command::new("bash")
            .args(["-c", &format!("ARCH={arch}; printf %s \"{expr}\"")])
            .output()
            .expect("bash");
        let label = String::from_utf8(out.stdout).unwrap();
        assert!(out.status.success(), "{arch}: {label}");
        assert!(label.starts_with("generic-host-ec2-"), "{arch}: {label}");
        assert!(
            label_ok(&label),
            "{arch}: label {label:?} is not [a-z0-9-]+"
        );
    }
    // the rule itself refuses the old label and accepts the new one (both halves of the oracle)
    assert!(!label_ok("generic-host-ec2-x86_64"));
    assert!(label_ok("generic-host-ec2-x86-64"));
}

/// TiKV v8.5.8's minimum open-file limit, from its own refusal on the bed (phase 0b, 2 November 2026):
/// "[FATAL] max open file descriptors too small, got 9216, expect >= 13288".
const TIKV_MIN_NOFILE: u64 = 13_288;

/// Bed phase 0b found the soft nofile limit raised only to the preflight's 9216, below TiKV's 13288. The script's
/// floor must cover TiKV's minimum, and its `target` expression (evaluated by bash as the script would) must give at
/// least the floor for the buggy need and the need itself when it is larger.
#[test]
fn phase0_open_file_target_covers_tikv() {
    let script =
        std::fs::read_to_string(root().join("tests/benchmarks/m0/d35-ec2-phase0/phase0.sh"))
            .unwrap();
    let floor_line = script
        .lines()
        .find(|l| l.starts_with("NOFILE_FLOOR="))
        .expect("NOFILE_FLOOR=");
    let floor: u64 = floor_line["NOFILE_FLOOR=".len()..].trim().parse().unwrap();
    assert!(
        floor >= TIKV_MIN_NOFILE,
        "floor {floor} is below TiKV's {TIKV_MIN_NOFILE}"
    );
    let target = script
        .lines()
        .find(|l| l.starts_with("target=$(("))
        .expect("target=$(( … ))");
    for (need, want) in [(9_216u64, floor), (100_000, 100_000)] {
        let out = Command::new("bash")
            .args([
                "-c",
                &format!("{floor_line}; need={need}; {target}; printf %s \"$target\""),
            ])
            .output()
            .expect("bash");
        let got: u64 = String::from_utf8(out.stdout).unwrap().parse().unwrap();
        assert_eq!(got, want, "need {need}");
        assert!(got >= TIKV_MIN_NOFILE, "need {need}: target {got}");
    }
    // the limit the script raises to is the target, never the bare need
    assert!(script.contains("ulimit -n \"$target\""));
    assert!(!script.contains("ulimit -n \"$need\""));
}
