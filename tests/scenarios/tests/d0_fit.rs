//! WP-D0-20 task 6 (MASTER_PLAN S1.20): the DEV-0 stack-fit harness `tests/benchmarks/dev0-fit/fit.py` and the shared
//! fit load profile `tests/benchmarks/m0/fit-load.toml` (WP-M0-20 task 4; M0 plan §11 F06, F07, F90). Lane nv-stx2,
//! 3 November 2026. Generic-host (ruling A); no run recorded. The rules are WP-M0-20's, as written.
//! - **PRESERVE:**
//!   - plan resolves the preset concurrency, the pre-auth budget and the 1 % pace, and records the CP-007 gate and the
//!     CP-008 job absent as AC-07 and AC-08 (the task 7 list), never simulated;
//!   - a run meeting every measured condition is `Partial`, never `Fits`: absent phases, and telemetry owed with the
//!     S3 binary. It carries the absent-component list (`absent.py check` passes) and figures split by group;
//!   - the profile has every F06 element. The oracle is the F06 text in the M0 plan, not the profile.
//! - **DENY:**
//!   - Unfit: a MemAvailable dip below floor + reserve in one sample; a disk below its floor; a unit whose
//!     memory.events `max` grew or whose peak reached `memory.max`; a 4 GiB peak over 1.05 × the 64 MiB comparator
//!     (1.05 × exactly is met);
//!   - `unavailable`, not met: an unlimited `memory.max`;
//!   - NoData: a 6 s sampling gap; a baseline restart without a stable pre-run snapshot. With one, plus an OOM kill,
//!     the restart is Unfit;
//!   - a throttled unit is labelled and excluded (F90);
//!   - plan with concurrency 0, or a profile missing an F06 phase, is exit 2;
//!   - sample refuses a test override without FIT_TEST, and a stale heartbeat ends the run as NO DATA (3).
//! - **Harness health:** python3 must run; otherwise NO DATA, never a pass. `fit.py` reads the profile with its own
//!   strict TOML-subset reader (the CI builder's python has no `tomllib`). The reader also refuses a construct outside
//!   the subset.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;

fn bench() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../benchmarks")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!(
        "d0-fit-{name}-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn python_ok() {
    let o = Command::new("python3")
        .args(["-I", "-c", "import json, os, subprocess"])
        .output()
        .expect("NO DATA: python3 does not run");
    assert!(o.status.success(), "NO DATA: python3 does not run: {o:?}");
}

fn fit(args: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
    python_ok();
    let mut c = Command::new("python3");
    c.args(["-I", "-B"])
        .arg(bench().join("dev0-fit/fit.py"))
        .args(args)
        .env_remove("FIT_TEST");
    for (k, v) in env {
        c.env(k, v);
    }
    let o = c.output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn run_def(heartbeat: &Path) -> Value {
    json!({"profile": "generic-host", "max_duration_s": 1800, "heartbeat_timeout_s": 15,
           "heartbeat": {"source": heartbeat.display().to_string()},
           "mem_floor_bytes": GIB, "reserve_bytes": 256 * MIB,
           "disks": [{"path": "/data", "floor_bytes": 10 * GIB}],
           "units": [
               {"name": "agent", "cgroup": "nvstx.slice/agent", "group": "core"},
               {"name": "lb", "cgroup": "nvstx.slice/lb", "group": "role"},
               {"name": "storage", "cgroup": "nvstx.slice/storage", "group": "role"},
               {"name": "sshd", "cgroup": "system.slice/ssh.service", "group": "baseline",
                "systemd_unit": "ssh.service", "pre_run_stable_30min": false}]})
}

fn unit(t: u64) -> Value {
    json!({"cpu_usage_usec": t * 1000, "nr_throttled": 0, "throttled_usec": 0,
           "memory_current": 100 * MIB, "memory_peak": 100 * MIB, "memory_max": GIB,
           "events_max": 0, "events_oom": 0, "events_oom_kill": 0,
           "io_rbytes": t * 10, "io_wbytes": t * 20, "rss_bytes": 90 * MIB, "memlock_bytes": 4 * MIB})
}

fn host() -> Value {
    json!({"mem_available": 4 * GIB, "disk_free": {"/data": 100 * GIB}, "oom_kill": 0})
}

/// A healthy 9-sample run: comparator, big PUT, then the matrix, one sample per second.
fn samples() -> Vec<Value> {
    let props = json!({"sshd": {"NRestarts": 0, "IPIngressBytes": 100, "IPEgressBytes": 200}});
    let mut v = vec![
        json!({"schema": "nv-stx.dev0.fit-samples.v1", "kind": "start", "t": 0.0,
                            "systemd": props, "host": host()}),
    ];
    for t in 1..=9u64 {
        let phase = match t {
            1..=3 => "big-put-comparator",
            4..=6 => "big-put",
            _ => "matrix",
        };
        v.push(json!({"kind": "sample", "t": t as f64, "phase": phase, "host": host(),
                      "units": {"agent": unit(t), "lb": unit(t), "storage": unit(t), "sshd": unit(t)}}));
    }
    v.push(json!({"kind": "end", "t": 10.0, "reason": "duration",
                  "systemd": {"sshd": {"NRestarts": 0, "IPIngressBytes": 150, "IPEgressBytes": 260}},
                  "host": host()}));
    v
}

fn score(run: &Value, lines: &[Value]) -> (i32, Value, String) {
    let d = scratch("score");
    let (r, s) = (d.join("run.json"), d.join("s.jsonl"));
    std::fs::write(&r, run.to_string()).unwrap();
    let body: String = lines.iter().map(|l| l.to_string() + "\n").collect();
    std::fs::write(&s, body).unwrap();
    let out = fit(&["score", r.to_str().unwrap(), s.to_str().unwrap()], &[]);
    std::fs::remove_dir_all(&d).unwrap();
    out
}

fn status<'a>(doc: &'a Value, cond: &str) -> &'a str {
    doc["conditions"][cond]["status"]
        .as_str()
        .unwrap_or_else(|| panic!("no condition {cond}: {doc}"))
}

#[test]
fn plan_resolves_the_profile_and_records_the_absent_elements() {
    let (rc, doc, err) = fit(
        &[
            "plan",
            "--concurrency",
            "64",
            "--preauth-budget",
            "256",
            "--line-rate-bps",
            "10000000000",
        ],
        &[],
    );
    assert_eq!(rc, 0, "{err}");
    let phase = |id: &str| {
        doc["phases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap_or_else(|| panic!("no phase {id}"))
            .clone()
    };
    assert_eq!(phase("matrix")["concurrency"], 64);
    assert_eq!(phase("big-put")["concurrency"], 1);
    assert_eq!(phase("big-put-comparator")["sizes"], json!([64 * MIB]));
    assert_eq!(phase("tls-burst")["handshakes"], 256);
    assert_eq!(
        phase("slow-reader")["pace_bps"],
        100_000_000,
        "1 % of line rate"
    );
    // the CP-007 gate and CP-008 job are absent from DEV-0: recorded with the task 7 IDs, never simulated
    assert_eq!(phase("cp007-gate")["absent"], "AC-07");
    assert_eq!(phase("cp008-job")["absent"], "AC-08");
    assert!(phase("cp007-gate").get("ops").is_none());
    // DENY: concurrency 0, and a profile that lacks one of F06's phases
    for (k, v) in [("--concurrency", "0"), ("--preauth-budget", "0")] {
        let mut a = vec![
            "plan",
            "--concurrency",
            "8",
            "--preauth-budget",
            "8",
            "--line-rate-bps",
            "1",
        ];
        let i = a.iter().position(|x| *x == k).unwrap();
        a[i + 1] = v;
        assert_eq!(fit(&a, &[]).0, 2, "{k} {v}");
    }
    let d = scratch("forked");
    let text = std::fs::read_to_string(bench().join("m0/fit-load.toml")).unwrap();
    let forked = text.replace("id = \"big-put\"\n", "id = \"big-put-renamed\"\n");
    assert_ne!(forked, text);
    std::fs::write(d.join("p.toml"), forked).unwrap();
    let p = d.join("p.toml").display().to_string();
    let (rc, _, err) = fit(
        &[
            "plan",
            "--profile",
            &p,
            "--concurrency",
            "8",
            "--preauth-budget",
            "8",
            "--line-rate-bps",
            "1",
        ],
        &[],
    );
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("big-put"), "{err}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// The profile carries every F06 element. The oracle is the F06 row of the M0 plan, parsed here: each element's words
/// must be in F06's text (so the oracle is real) and its phase in the profile.
#[test]
fn the_profile_has_every_f06_element() {
    let m0 = std::fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../PLANS/implementation/M0-HARDWARE-SDK-FEASIBILITY.md"),
    )
    .unwrap();
    let f06 = m0
        .lines()
        .find(|l| l.starts_with("| F06 |"))
        .expect("the F06 row");
    let profile = std::fs::read_to_string(bench().join("m0/fit-load.toml")).unwrap();
    for (words, phase) in [
        ("CT-IO-45 size matrix", "matrix"),
        ("a single PUT of at least 4 GiB", "big-put"),
        ("multipart with at least 100 parts", "multipart"),
        (
            "TLS handshake burst at the admitted pre-auth budget",
            "tls-burst",
        ),
        ("management and console fan-out", "mgmt-console-fanout"),
        ("the CP-007 gate", "cp007-gate"),
        ("CP-008 job", "cp008-job"),
        ("slow-reader GET paced to 1 % of line rate", "slow-reader"),
        ("disconnect mid-PUT", "disconnect-put"),
        ("mid-GET", "disconnect-get"),
        ("within 5 % of the 64 MiB peak", "big-put-comparator"),
    ] {
        assert!(f06.contains(words), "F06 no longer says {words:?}");
        assert!(
            profile.contains(&format!("id = \"{phase}\"\n")),
            "the profile lacks {phase} ({words})"
        );
    }
    // the size matrix as F06 lists it: empty, 4 KiB, 64 KiB, 1 MiB, 64 MiB
    assert!(f06.contains("(empty, 4 KiB, 64 KiB, 1 MiB, 64 MiB"));
    assert!(profile.contains("sizes = [0, 4096, 65536, 1048576, 67108864]"));
    assert!(profile.contains("big_object_within = 0.05"));
    // the reader refuses what is outside the profile's TOML subset (an inline table), rather than misreading it
    let d = scratch("subset");
    std::fs::write(
        d.join("p.toml"),
        format!("{profile}\nextra = {{ a = 1 }}\n"),
    )
    .unwrap();
    let p = d.join("p.toml").display().to_string();
    let (rc, _, err) = fit(
        &[
            "plan",
            "--profile",
            &p,
            "--concurrency",
            "8",
            "--preauth-budget",
            "8",
            "--line-rate-bps",
            "1",
        ],
        &[],
    );
    assert_eq!(rc, 2, "{err}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_run_meeting_every_measured_condition_is_partial_with_the_absent_list() {
    let d = scratch("preserve");
    let (rc, doc, err) = score(&run_def(&d.join("hb")), &samples());
    assert_eq!(rc, 0, "{err}");
    for c in [
        "sampling",
        "mem_available",
        "disk_free:/data",
        "memory_max:agent",
        "memory_max:lb",
        "memory_max:storage",
        "big_object:lb",
        "baseline_restart:sshd",
    ] {
        assert_eq!(status(&doc, c), "met", "{c}: {}", doc["conditions"][c]);
    }
    assert_eq!(status(&doc, "metadata_and_audit_progress"), "unavailable");
    assert_eq!(status(&doc, "aborted_transfer_release"), "unavailable");
    assert_eq!(doc["absent_phases"], json!(["cp007-gate", "cp008-job"]));
    assert_eq!(doc["verdict"], "Partial", "never Fits for the DEV-0 stack");
    assert!(
        doc.get("conditions")
            .unwrap()
            .get("memory_max:sshd")
            .is_none(),
        "MemoryMax is judged on nv-stx units only"
    );
    // figures: per unit, and per group (baseline, core-incremental, role) reported separately
    assert_eq!(doc["units"]["lb"]["peak_rss_bytes"], 90 * MIB);
    assert_eq!(doc["units"]["lb"]["disk_write_bytes"], 160);
    assert_eq!(doc["units"]["sshd"]["network_in_bytes"], 50);
    assert_eq!(doc["groups"]["role"]["peak_rss_bytes"], 180 * MIB);
    assert_eq!(doc["groups"]["core"]["peak_rss_bytes"], 90 * MIB);
    assert_eq!(doc["groups"]["baseline"]["peak_rss_bytes"], 90 * MIB);
    let cpu = doc["units"]["agent"]["cpu_s_per_s_mean"].as_f64().unwrap();
    assert!((cpu - 0.001).abs() < 1e-9, "{cpu}");
    // the report carries the task 7 list: absent.py check accepts it
    std::fs::write(d.join("r.json"), doc.to_string()).unwrap();
    let o = Command::new("python3")
        .args(["-I", "-B"])
        .arg(bench().join("dev0-footprint/absent.py"))
        .arg("check")
        .arg(d.join("r.json"))
        .output()
        .unwrap();
    assert!(o.status.success(), "{o:?}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn each_fits_condition_can_fail() {
    let d = scratch("deny");
    let run = run_def(&d.join("hb"));
    let unfit = |lines: Vec<Value>, cond: &str| {
        let (rc, doc, err) = score(&run, &lines);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            status(&doc, cond),
            "not met",
            "{cond}: {}",
            doc["conditions"]
        );
        assert_eq!(doc["verdict"], "Unfit", "{cond}");
    };
    // one sample of MemAvailable below floor + reserve (1.25 GiB)
    let mut s = samples();
    s[5]["host"]["mem_available"] = json!(GIB + 256 * MIB - 1);
    unfit(s, "mem_available");
    // a disk below its floor
    let mut s = samples();
    s[2]["host"]["disk_free"]["/data"] = json!(10 * GIB - 1);
    unfit(s, "disk_free:/data");
    // memory.events max grew, or the peak reached memory.max
    let mut s = samples();
    s[9]["units"]["storage"]["events_max"] = json!(1);
    unfit(s, "memory_max:storage");
    let mut s = samples();
    s[4]["units"]["lb"]["memory_peak"] = json!(GIB);
    unfit(s, "memory_max:lb");
    // the 4 GiB peak: 1.05 × the comparator is met, anything above is not (charge and RSS each)
    let at = |field: &str, v: u64| {
        let mut s = samples();
        s[5]["units"]["lb"][field] = json!(v);
        s
    };
    let (_, doc, _) = score(&run, &at("rss_bytes", 90 * MIB * 105 / 100));
    assert_eq!(status(&doc, "big_object:lb"), "met", "the 5 % boundary");
    unfit(at("rss_bytes", 90 * MIB * 1051 / 1000), "big_object:lb");
    unfit(
        at("memory_current", 100 * MIB * 1051 / 1000),
        "big_object:lb",
    );
    // an unlimited memory.max is unavailable (a render gap), never met
    let mut s = samples();
    for line in s.iter_mut().filter(|l| l["kind"] == "sample") {
        line["units"]["agent"]["memory_max"] = json!("max");
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "memory_max:agent"), "unavailable");
    assert_eq!(doc["verdict"], "Partial");
    // an OOM kill observed under an unlimited memory.max is still a failure, never "unavailable"
    s[9]["units"]["agent"]["events_oom_kill"] = json!(1);
    unfit(s, "memory_max:agent");
    // an unreadable charge in every sample is NoData, never a peak of 0 that passes
    let mut s = samples();
    for line in s.iter_mut().filter(|l| l["kind"] == "sample") {
        line["units"]["lb"]["memory_peak"] = Value::Null;
        line["units"]["lb"]["memory_current"] = Value::Null;
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "memory_max:lb"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    // an unreadable unit figure makes its group total null, never a sum that counts it as 0; the paired group with
    // every figure readable keeps its sum
    let mut s = samples();
    for line in s.iter_mut().filter(|l| l["kind"] == "sample") {
        line["units"]["storage"]["rss_bytes"] = Value::Null;
    }
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert!(doc["units"]["storage"]["peak_rss_bytes"].is_null());
    assert!(
        doc["groups"]["role"]["peak_rss_bytes"].is_null(),
        "{}",
        doc["groups"]
    );
    assert_eq!(
        doc["groups"]["role"]["unreadable_units"],
        json!(["storage:peak_rss_bytes"])
    );
    assert_eq!(doc["groups"]["role"]["peak_charge_bytes"], 200 * MIB);
    assert_eq!(doc["groups"]["core"]["peak_rss_bytes"], 90 * MIB);
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_gap_a_restart_or_throttling_is_never_a_pass() {
    let d = scratch("nodata");
    let mut run = run_def(&d.join("hb"));
    // a 6 s gap between two samples (F07: over 5 s is NoData)
    let mut s = samples();
    s.remove(4);
    s.remove(4);
    s.remove(4);
    s.remove(4);
    s.remove(4);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "sampling"), "NoData", "{}", doc["conditions"]);
    assert_eq!(doc["verdict"], "NoData");
    // PRESERVE (paired): a 5 s gap is within the rule
    let mut s = samples();
    for _ in 0..4 {
        s.remove(4);
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "sampling"), "met", "{}", doc["conditions"]);
    // a baseline restart without a stable pre-run snapshot: NoData, for the operator
    let mut s = samples();
    let last = s.len() - 1;
    s[last]["systemd"]["sshd"]["NRestarts"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    // stable for 30 minutes before the run, and an OOM kill during it: Unfit
    run["units"][3]["pre_run_stable_30min"] = json!(true);
    s[last]["host"]["oom_kill"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "not met");
    assert_eq!(doc["verdict"], "Unfit");
    // F90: a throttled unit is labelled and excluded from the fit statistics
    let run = run_def(&d.join("hb"));
    let mut s = samples();
    s[9]["units"]["storage"]["nr_throttled"] = json!(3);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(doc["throttled_units"], json!(["storage"]));
    assert_eq!(doc["units"]["storage"]["throttled"], true);
    assert_eq!(status(&doc, "big_object:storage"), "unavailable");
    assert_eq!(
        doc["groups"]["role"]["peak_rss_bytes"],
        90 * MIB,
        "storage excluded"
    );
    // a truncated samples file (no end record) is NO DATA (3)
    let mut s = samples();
    s.pop();
    assert_eq!(score(&run, &s).0, 3);
    std::fs::remove_dir_all(&d).unwrap();
}

/// The sampler on a fake cgroup tree with one live process: per-unit fields at 1 Hz, unreadable files `null`, then the
/// scorer reads its output. A test-only override needs FIT_TEST; a stale heartbeat ends the run as NO DATA.
#[test]
fn the_sampler_records_units_and_host_at_one_hertz() {
    let d = scratch("sampler");
    let cg = d.join("cg/nvstx.slice/lb");
    std::fs::create_dir_all(&cg).unwrap();
    let mut stub = Command::new("sleep").arg("30").spawn().unwrap();
    assert!(
        Path::new(&format!("/proc/{}/status", stub.id())).exists(),
        "NO DATA: no /proc"
    );
    for (f, body) in [
        (
            "cpu.stat",
            "usage_usec 5000\nnr_throttled 0\nthrottled_usec 0\n".to_owned(),
        ),
        ("memory.current", "7000000\n".to_owned()),
        ("memory.peak", "8000000\n".to_owned()),
        ("memory.max", "max\n".to_owned()),
        (
            "memory.events",
            "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n".to_owned(),
        ),
        (
            "io.stat",
            "259:0 rbytes=10 wbytes=20 rios=1 wios=1\n".to_owned(),
        ),
        ("cgroup.procs", format!("{}\n", stub.id())),
    ] {
        std::fs::write(cg.join(f), body).unwrap();
    }
    std::fs::write(
        d.join("meminfo"),
        "MemTotal: 8000000 kB\nMemAvailable: 4000000 kB\n",
    )
    .unwrap();
    std::fs::write(d.join("vmstat"), "oom_kill 0\n").unwrap();
    std::fs::write(d.join("hb"), "").unwrap();
    let mut run = run_def(&d.join("hb"));
    run["units"] = json!([
        {"name": "lb", "cgroup": "nvstx.slice/lb", "group": "role"},
        {"name": "storage", "cgroup": "nvstx.slice/missing", "group": "role"}]);
    run["disks"] = json!([{"path": d.display().to_string(), "floor_bytes": 1}]);
    std::fs::write(d.join("run.json"), run.to_string()).unwrap();
    let out = d.join("s.jsonl").display().to_string();
    let args = |extra: &[&str]| {
        let mut a = vec![
            "sample".to_owned(),
            "--run-def".to_owned(),
            d.join("run.json").display().to_string(),
            "--out".to_owned(),
            out.clone(),
            "--cgroup-root".to_owned(),
            d.join("cg").display().to_string(),
            "--duration-s".to_owned(),
            "3".to_owned(),
        ];
        a.extend(extra.iter().map(|s| (*s).to_owned()));
        a
    };
    let mi = d.join("meminfo").display().to_string();
    let vm = d.join("vmstat").display().to_string();
    let over = ["--meminfo", mi.as_str(), "--vmstat", vm.as_str()];
    // DENY: a test-only override without FIT_TEST
    let a = args(&over);
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    assert_eq!(fit(&a, &[]).0, 2);
    // PRESERVE: with FIT_TEST, three samples in 3 s
    let (rc, _, err) = fit(&a, &[("FIT_TEST", "1")]);
    assert_eq!(rc, 0, "{err}");
    let lines: Vec<Value> = std::fs::read_to_string(&out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let ss: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "sample").collect();
    assert!(ss.len() >= 3, "{} samples", ss.len());
    let lb = &ss[0]["units"]["lb"];
    assert_eq!(lb["cpu_usage_usec"], 5000);
    assert_eq!(lb["memory_max"], "max");
    assert_eq!(lb["io_wbytes"], 20);
    assert!(lb["rss_bytes"].as_u64().unwrap() > 0, "{lb}");
    assert_eq!(ss[0]["host"]["mem_available"], 4_000_000u64 * 1024);
    assert!(
        ss[0]["units"]["storage"]["memory_current"].is_null(),
        "an absent cgroup is null, never 0"
    );
    assert_eq!(lines.last().unwrap()["reason"], "duration");
    // the scorer reads the sampler's own output
    let (rc, doc, err) = fit(&["score", d.join("run.json").to_str().unwrap(), &out], &[]);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(status(&doc, "memory_max:lb"), "unavailable");
    // DENY: a heartbeat last touched in 2001 ends the run at once as NO DATA
    let hb = std::fs::File::create(d.join("hb")).unwrap();
    hb.set_modified(std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_000_000_000))
        .unwrap();
    drop(hb);
    let (rc, _, _) = fit(&a, &[("FIT_TEST", "1")]);
    assert_eq!(rc, 3);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("\"reason\": \"heartbeat"), "{text}");
    let _ = stub.kill();
    let _ = stub.wait();
    std::fs::remove_dir_all(&d).unwrap();
}
