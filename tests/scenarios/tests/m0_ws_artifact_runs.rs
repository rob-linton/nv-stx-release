//! Scenario `m0-ws-artifact-runs` (WP-M0-03 task 8; SEAM-01 CT-WS-19's on-card half): the run plans that copy `xtask
//! dist` artifacts to the card and run them under the runner and `card-guard`. Every plan's generic checks (validation,
//! markers, dry-run outcomes) are in `m0_run_plans.rs`. This file pins what is specific to the artifact runs: dist
//! outputs only, user space only (no data disk, no privilege escalation), pre- and post-run health, and CT-WS-19 on
//! the backtrace run.
#![allow(clippy::panic)] // test code: a missing plan fails the test with its path

use nv_stx_testkit::evidence::Level;
use nv_stx_testkit::runner::RunPlan;
use std::path::PathBuf;

fn plan(run_id: &str) -> RunPlan {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../benchmarks/m0/runs")
        .join(format!("{run_id}.plan.json"));
    let t = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&t).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
}

#[test]
fn artifact_runs_use_dist_outputs_in_user_space() {
    for id in ["m0-ws-agent-version-1", "m0-ws-backtrace-sample-1"] {
        let p = plan(id);
        let product: Vec<_> = p
            .artifacts
            .iter()
            .filter(|a| a.name != "card-guard")
            .collect();
        assert_eq!(product.len(), 1, "{id}");
        // xtask dist_dir: the binary is `<dir>/<artifact>` inside its output directory (`examples/<name>/` for an
        // example), beside its build record; the directory itself is not a readable artifact
        let n = &product[0].name;
        let want = if n == "nv-stx-agent" {
            format!("target/dist/aarch64-unknown-linux-gnu/{n}/{n}")
        } else {
            format!("target/dist/aarch64-unknown-linux-gnu/examples/{n}/{n}")
        };
        assert_eq!(
            product[0].local, want,
            "{id}: the dist binary (stripped, debug split by build-id), not a plain cargo build or its directory"
        );
        assert!(!p.guard.uses_data_disk, "{id}: no data disk");
        let wl = p.guard.workload.join(" ");
        for w in ["sudo", "doas", "pkexec", " su ", "/mnt/"] {
            assert!(!wl.contains(w), "{id}: `{w}` in the workload");
        }
        // pre/post health: the runner probes the card before and after every real-card plan
        assert_eq!(p.level, Level::RealCard, "{id}");
    }
}

#[test]
fn the_version_run_records_identity_needed_and_glibc() {
    let wl = plan("m0-ws-agent-version-1").guard.workload.join(" ");
    for w in [
        "./nv-stx-agent --version",
        "ldd --version",
        "ldd ./nv-stx-agent",
        "build_profile=release",
    ] {
        assert!(wl.contains(w), "`{w}`: m0-ws-artifact-check reads it");
    }
}

#[test]
fn the_backtrace_run_carries_ct_ws_19() {
    let p = plan("m0-ws-backtrace-sample-1");
    assert_eq!(p.ct_ids, ["CT-WS-19"]);
    assert_eq!(p.guard.workload, ["./backtrace-sample"]);
}
