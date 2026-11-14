//! Runs the M4 metadata-gate harness (`examples/gate_overhead.rs`, WP-M0-15 task 4, design note §5.4) against the
//! `seccomp_worker` fixture, whose `put.admit` gate is the sample's (`dataset-id` required), so `cargo test` exercises
//! the harness end to end: the tier-U launch, the timed `Continue` round trips and the deny probe. A missing example is
//! a failure, never a skip. The run is a debug build: its numbers are never performance evidence, and the harness
//! itself marks it `NoData`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use std::process::Command;

#[path = "support/dep_info.rs"]
mod dep_info;

#[test]
fn m4_times_continue_round_trips_and_the_deny_probe_denies() {
    let worker = dep_info::example("seccomp_worker");
    // a 2 s deadline: a debug build under a loaded parallel test run must not time out (the 50 ms default is the
    // measured configuration, not the smoke test's); the fixture is also the falsification worker
    let out = Command::new(dep_info::example("gate_overhead"))
        .args(["m4", "--invocations", "200", "--warmup", "20"])
        .args(["--deadline-ms", "2000", "--cpus", "auto", "--worker"])
        .arg(&worker)
        .arg("--falsify-worker")
        .arg(&worker)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{text}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("\"quantity\":\"M4\""), "{text}");
    assert!(text.contains("\"tier\":\"U (local_dev plan"), "{text}");
    assert!(text.contains("\"metadata_entries\":16,"), "{text}");
    // every timed invocation continued, none failed, and the same input without dataset-id was denied
    assert!(
        text.contains("\"invocations\":200,\"timed\":200,"),
        "{text}"
    );
    assert!(
        text.contains("\"failures\":0,\"deny_probe_ok\":true,\"worker_exit\":\"Exited(0)\""),
        "{text}"
    );
    assert!(text.contains("\"label\":\"not card evidence"), "{text}");
    // the falsification arm ran on its own worker (its timing is not asserted in a debug build), and both masks the
    // kernel reports are the pinned cores
    assert!(
        text.contains("\"falsification\":{\"spin_us\":100,"),
        "{text}"
    );
    assert!(text.contains("\"confirmed\":true,"), "{text}");
    if cfg!(debug_assertions) {
        assert!(text.contains("\"build\":\"debug\""), "{text}");
        assert!(
            text.contains("\"performance_outcome\":\"NoData\",\"nodata_reasons\":[\"debug-build\""),
            "{text}"
        );
    }
}

#[test]
fn m4_rejects_bad_usage_and_a_worker_that_is_not_there() {
    // paired negatives: a bad subcommand or option is refused with exit 2, not run with defaults; a missing worker
    // executable fails the run (exit 1), never a pass
    let exe = dep_info::example("gate_overhead");
    for args in [
        vec!["nope"],
        vec!["m4"],
        vec!["m4", "--worker", "/x", "--invocations", "5"],
        vec!["m4", "--worker", "/x", "--bogus", "1"],
        vec!["m4", "--worker", "/x", "--context", "lab"],
        vec!["m4", "--worker", "/x", "--deadline-ms", "0"],
        vec!["m4", "--worker", "/x", "--cpus", "3,3"],
        vec!["m4", "--worker", "/x", "--cpus", "one"],
    ] {
        let out = Command::new(&exe).args(&args).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "{args:?}");
    }
    let out = Command::new(&exe)
        .args(["m4", "--worker", "/nonexistent/m0-sample-validator"])
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(1));
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("launch failed"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}
