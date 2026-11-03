//! WP-D0-20 task 2 (MASTER_PLAN S1.20): the startup-time harness `tests/benchmarks/dev0-footprint/startup.py`
//! (CT-DEP-05, SEAM-19 §3.23 "Startup"), driven against a stub `systemctl show`. Lane nv-stx2, 3 November 2026.
//! - **PRESERVE:** a notify unit, active, 1.2 s from ExecMainStart to ActiveEnter measures 1.2 s within the 3 s target;
//!   `summarize` reports the two modes separately, never asserted (CT-DEP-05).
//! - **DENY:** a non-notify unit, an inactive unit, a zero timestamp and a READY before the start are NO DATA (3); a
//!   `first-activation` label with an automatic restart on record is refused (2); fewer than 3 measurements in a mode
//!   are `inconclusive`; an invocation counted twice is refused; the `--systemctl` test seam is refused without
//!   `FOOTPRINT_TEST=1`.
//! - **#523 review (nv-stx3):**
//!   - `summarize` refuses (2) records of another schema, profile or unit, an invocation counted in both modes, and
//!     malformed records;
//!   - a clean set still summarizes;
//!   - p95 is the nearest rank (31 values give the 30th);
//!   - a `systemctl show` that never answers is NO DATA after `--timeout-s`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn tool() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0-footprint/startup.py")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("d0-st-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

/// A stub `systemctl show` that prints these properties.
fn stub(d: &Path, props: &[(&str, &str)]) -> PathBuf {
    let p = d.join("systemctl");
    let body: String = props.iter().map(|(k, v)| format!("{k}={v}\n")).collect();
    std::fs::write(&p, format!("#!/bin/sh\ncat <<'EOF'\n{body}EOF\n")).unwrap();
    assert!(
        Command::new("chmod")
            .arg("755")
            .arg(&p)
            .status()
            .unwrap()
            .success()
    );
    p
}

fn run(args: &[&str], test_env: bool) -> (i32, Value, String) {
    let mut c = Command::new("python3");
    c.args(["-I", "-B"]).arg(tool()).args(args);
    if test_env {
        c.env("FOOTPRINT_TEST", "1");
    }
    let o = c.output().expect("NO DATA: python3 does not run");
    (
        o.status.code().unwrap_or(-1),
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

const OK: [(&str, &str); 6] = [
    ("Type", "notify"),
    ("ActiveState", "active"),
    ("ExecMainStartTimestampMonotonic", "10000000"),
    ("ActiveEnterTimestampMonotonic", "11200000"),
    ("NRestarts", "0"),
    ("InvocationID", "aaaa"),
];

fn with(over: &[(&'static str, &'static str)]) -> Vec<(&'static str, &'static str)> {
    OK.iter()
        .map(|(k, v)| {
            (
                *k,
                over.iter().find(|(o, _)| o == k).map_or(*v, |(_, nv)| *nv),
            )
        })
        .collect()
}

fn measure(d: &Path, props: &[(&str, &str)], mode: &str) -> (i32, Value, String) {
    let s = stub(d, props);
    run(
        &[
            "measure",
            "--unit",
            "nv-stx-agent.service",
            "--mode",
            mode,
            "--systemctl",
            s.to_str().unwrap(),
        ],
        true,
    )
}

#[test]
fn ct_dep_05_startup_is_exec_main_start_to_ready() {
    let d = scratch("ok");
    let (rc, doc, err) = measure(&d, &OK, "first-activation");
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["startup_s"], 1.2);
    assert_eq!(doc["within_target"], true);
    assert_eq!(doc["profile"], "generic-host");
    assert!(doc["method"].as_str().unwrap().contains("ActiveEnter"));
    // notify-reload also reports READY=1 receipt
    let (rc, _, _) = measure(&d, &with(&[("Type", "notify-reload")]), "restart");
    assert_eq!(rc, 0);
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn startup_without_a_ready_record_is_no_data() {
    let d = scratch("deny");
    for (over, why) in [
        (("Type", "simple"), "not notify"),
        (("ActiveState", "failed"), "not active"),
        (("ActiveEnterTimestampMonotonic", "0"), "never ready"),
        (
            ("ActiveEnterTimestampMonotonic", "9000000"),
            "ready before start",
        ),
    ] {
        let (rc, _, err) = measure(&d, &with(&[over]), "restart");
        assert_eq!(rc, 3, "{why}: {err}");
    }
    let mut missing: Vec<(&str, &str)> = OK.to_vec();
    missing.retain(|(k, _)| *k != "InvocationID");
    assert_eq!(measure(&d, &missing, "restart").0, 3, "a missing property");
    // an automatic restart on record refutes a first-activation label
    let (rc, _, err) = measure(&d, &with(&[("NRestarts", "2")]), "first-activation");
    assert_eq!(rc, 2, "{err}");
    // the --systemctl seam is refused outside the test environment
    let s = stub(&d, &OK);
    let (rc, _, err) = run(
        &[
            "measure",
            "--unit",
            "u",
            "--mode",
            "restart",
            "--systemctl",
            s.to_str().unwrap(),
        ],
        false,
    );
    assert_eq!(rc, 2, "{err}");
    std::fs::remove_dir_all(d).unwrap();
}

#[test]
fn ct_dep_05_summary_reports_the_two_modes_apart_and_never_asserts() {
    let d = scratch("sum");
    let m = rec;
    let ms = json!([
        m("first-activation", 1.0, "a"),
        m("first-activation", 1.4, "b"),
        m("first-activation", 2.1, "c"),
        m("restart", 0.4, "d"),
        m("restart", 3.6, "e")
    ]);
    let f = d.join("m.json");
    std::fs::write(&f, ms.to_string()).unwrap();
    let (rc, doc, err) = run(&["summarize", f.to_str().unwrap()], false);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["asserted"], false);
    let first = &doc["modes"]["first-activation"];
    assert_eq!(first["n"], 3);
    assert_eq!(first["median_s"], 1.4);
    assert_eq!(first["max_s"], 2.1);
    assert_eq!(first["verdict"], "within target");
    assert_eq!(
        doc["modes"]["restart"]["verdict"], "inconclusive",
        "two restarts < 3"
    );
    // an invocation counted twice is refused
    let dup = json!([
        m("restart", 1.0, "x"),
        m("restart", 1.0, "x"),
        m("restart", 1.0, "y")
    ]);
    std::fs::write(&f, dup.to_string()).unwrap();
    assert_eq!(run(&["summarize", f.to_str().unwrap()], false).0, 2);
    // over the target is reported as such
    let over = json!([
        m("restart", 1.0, "p"),
        m("restart", 1.0, "q"),
        m("restart", 3.2, "r")
    ]);
    std::fs::write(&f, over.to_string()).unwrap();
    assert_eq!(
        run(&["summarize", f.to_str().unwrap()], false).1["modes"]["restart"]["verdict"],
        "over target"
    );
    std::fs::remove_dir_all(d).unwrap();
}

/// A `measure` record, as `startup.py measure` writes it.
fn rec(mode: &str, s: f64, id: &str) -> Value {
    json!({"schema": "nv-stx.dev0.startup-measure.v1", "unit": "nv-stx-agent.service", "mode": mode,
           "profile": "generic-host", "invocation_id": id, "n_restarts": 0, "startup_s": s})
}

fn summarize(d: &Path, ms: &Value, extra: &[&str]) -> (i32, Value, String) {
    let f = d.join("m.json");
    std::fs::write(&f, ms.to_string()).unwrap();
    let mut a = vec!["summarize", f.to_str().unwrap()];
    a.extend(extra);
    run(&a, false)
}

/// #523 review (nv-stx3): `summarize` counts only what `measure` wrote, for one unit, each invocation once.
#[test]
fn the_summary_counts_only_valid_records_of_one_unit_each_invocation_once() {
    let d = scratch("valid");
    let clean = json!([
        rec("restart", 0.6, "a"),
        rec("restart", 0.7, "b"),
        rec("restart", 0.8, "c")
    ]);
    // PRESERVE: a clean set still summarizes, and the summary names its unit
    let (rc, doc, err) = summarize(&d, &clean, &[]);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["modes"]["restart"]["n"], 3);
    assert_eq!(doc["unit"], "nv-stx-agent.service");
    let (rc, _, err) = summarize(&d, &clean, &["--unit", "nv-stx-agent.service"]);
    assert_eq!(rc, 0, "{err}");
    // DENY 1: the review's repro (an agent record, another unit's, another schema's) is refused, never "n=3"
    let mut other_unit = rec("restart", 0.7, "b");
    other_unit["unit"] = json!("other.service");
    let mut other_schema = rec("restart", 0.8, "c");
    other_schema["schema"] = json!("x");
    let mut other_profile = rec("restart", 0.8, "c");
    other_profile["profile"] = json!("bluefield");
    for (bad, why) in [
        (json!([rec("restart", 0.6, "a"), other_unit]), "mixed units"),
        (
            json!([rec("restart", 0.6, "a"), other_schema]),
            "another schema",
        ),
        (
            json!([rec("restart", 0.6, "a"), other_profile]),
            "another profile",
        ),
    ] {
        let (rc, _, err) = summarize(&d, &bad, &[]);
        assert_eq!(rc, 2, "{why}: {err}");
    }
    let (rc, _, _) = summarize(&d, &clean, &["--unit", "other.service"]);
    assert_eq!(rc, 2, "a --unit the records do not name");
    // DENY 2: one invocation labelled in both modes counts once at most: refused
    let cross = json!([
        rec("first-activation", 1.0, "z"),
        rec("restart", 0.5, "z"),
        rec("restart", 0.6, "y"),
        rec("restart", 0.7, "w")
    ]);
    let (rc, _, err) = summarize(&d, &cross, &[]);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("'z'"), "{err}");
    // DENY 3: a malformed record is refused (2), never a crash or a silent drop
    let mut text_s = rec("restart", 0.6, "a");
    text_s["startup_s"] = json!("fast");
    let mut odd_mode = rec("restart", 0.6, "a");
    odd_mode["mode"] = json!("reload");
    for bad in [
        json!([{"mode": "restart"}]),
        json!([text_s]),
        json!([odd_mode]),
        json!([7]),
        json!({"mode": "restart"}),
    ] {
        let (rc, _, err) = summarize(&d, &bad, &[]);
        assert_eq!(rc, 2, "{bad}: {err}");
        assert!(!err.contains("Traceback"), "{err}");
    }
    std::fs::remove_dir_all(d).unwrap();
}

/// #523 review 4: p95 is the nearest rank, and a stalled `systemctl show` is NO DATA after the timeout.
#[test]
fn p95_is_the_nearest_rank_and_a_stalled_systemctl_is_no_data() {
    let d = scratch("rank");
    // 31 values 0.1..3.1: nearest rank is the ceil(0.95 * 31) = 30th value, 3.0. The old index,
    // round(0.95 * 30) = round(28.5), is 28 under banker's rounding: the 29th value, 2.9
    let ms: Vec<Value> = (1..=31)
        .map(|i| rec("restart", f64::from(i) / 10.0, &format!("i{i}")))
        .collect();
    let (rc, doc, err) = summarize(&d, &json!(ms), &[]);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(doc["modes"]["restart"]["p95_s"], 3.0, "the 30th of 31");
    // a systemctl that never answers: NO DATA (3) once the timeout passes
    let slow = d.join("slow");
    std::fs::write(&slow, "#!/bin/sh\nexec sleep 30\n").unwrap();
    assert!(
        Command::new("chmod")
            .arg("755")
            .arg(&slow)
            .status()
            .unwrap()
            .success()
    );
    let t0 = std::time::Instant::now();
    let (rc, _, err) = run(
        &[
            "measure",
            "--unit",
            "u",
            "--mode",
            "restart",
            "--systemctl",
            slow.to_str().unwrap(),
            "--timeout-s",
            "1",
        ],
        true,
    );
    assert_eq!(rc, 3, "{err}");
    assert!(err.contains("did not answer"), "{err}");
    assert!(t0.elapsed() < std::time::Duration::from_secs(20));
    std::fs::remove_dir_all(d).unwrap();
}
