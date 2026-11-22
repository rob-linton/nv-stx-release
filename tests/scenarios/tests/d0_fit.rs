//! WP-D0-20 task 6 (MASTER_PLAN S1.20): the DEV-0 stack-fit harness `tests/benchmarks/dev0-fit/fit.py` and the shared
//! fit load profile `tests/benchmarks/m0/fit-load.toml` (WP-M0-20 task 4; M0 plan §11 F06, F07, F90). Lane nv-stx2,
//! 3 November 2026; revised 5 November 2026 for nv-stx4's review of #672 (H1-H3, M1-M4, L1-L7). Generic-host (ruling
//! A); no run recorded. The rules are WP-M0-20's, SEAM-19 §3.23's and #666's window rules, as written.
//! - **PRESERVE:**
//!   - plan resolves the preset concurrency, the pre-auth budget and the 1 % pace, and records the CP-007 gate and the
//!     CP-008 job absent as AC-07 and AC-08 (the task 7 list), never simulated;
//!   - a run meeting every measured condition, with every runnable phase sampled, one invocation per unit and a
//!     throttle source that shows no signal, is `Partial`, never `Fits`. It carries the absent-component list
//!     (`absent.py check` passes), figures split by group, and binds its inputs by SHA-256;
//!   - the profile has every F06 element. The oracle is the F06 text in the M0 plan, not the profile.
//! - **DENY:**
//!   - Unfit: a MemAvailable dip below floor + reserve in one sample; a disk below its floor; a unit whose
//!     memory.events `max` grew or whose in-run charge reached `memory.max`; a 4 GiB peak over 1.05 × the 64 MiB
//!     comparator (1.05 × exactly is met), whether or not the unit's CFS quota throttled it;
//!   - `unavailable`, not met: an unlimited `memory.max`; no throttle source; a compared phase with too few samples;
//!   - NoData: a 6 s sampling gap; a heartbeat end; a phase without samples or with an unknown label; a restart
//!     (a changed `InvocationID`, a counter that went down, a unit no longer active) without an OOM; a unit that is not
//!     loaded or is in another cgroup; a thermal or frequency throttle signal; a source gone mid-run;
//!   - a restart with an OOM observed is Unfit; a baseline restart is Unfit only when stable before the run;
//!   - plan with concurrency 0, a profile missing an F06 phase, or a `[fits]` value that is a boolean, is exit 2;
//!   - sample refuses a test override without FIT_TEST, and a stale heartbeat ends the run as NO DATA (3).
//! - **Harness health:** python3 must run; otherwise NO DATA, never a pass. `fit.py` reads the profile with its own
//!   strict TOML-subset reader (the CI builder's python has no `tomllib`). The reader also refuses a construct outside
//!   the subset. The digests the report binds are checked here with aws-lc-rs, an oracle independent of `fit.py`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static SEQ: AtomicUsize = AtomicUsize::new(0);
const GIB: u64 = 1 << 30;
const MIB: u64 = 1 << 20;
/// The fixture sampler's code digests: 64 lowercase hex digits, as `code_digests` writes them (#672 round 20, the
/// closed schema's exact types; the values stand for a sampler, never compared with a file)
const SAMPLER_SHA: &str = "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
const ABSENT_SHA: &str = "a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0a0";
const FOOTPRINT_SHA: &str = "f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0f0";
/// The fixture's sample records: 1-3 comparator, 4-6 big PUT, 7-13 one per remaining runnable phase; 14 is the end.
const LAST: usize = 13;
const END: usize = 14;
const PHASES: [&str; 13] = [
    "big-put-comparator",
    "big-put-comparator",
    "big-put-comparator",
    "big-put",
    "big-put",
    "big-put",
    "matrix",
    "multipart",
    "tls-burst",
    "mgmt-console-fanout",
    "slow-reader",
    "disconnect-put",
    "disconnect-get",
];
const UNITS: [(&str, &str); 4] = [
    ("agent", "nvstx.slice/agent"),
    ("lb", "nvstx.slice/lb"),
    ("storage", "nvstx.slice/storage"),
    ("sshd", "system.slice/ssh.service"),
];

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

fn sha256_hex(bytes: &[u8]) -> String {
    aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, bytes)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn python_ok() {
    let o = Command::new("python3")
        .args(["-I", "-c", "import json, os, subprocess"])
        .output()
        .expect("NO DATA: python3 does not run");
    assert!(o.status.success(), "NO DATA: python3 does not run: {o:?}");
}

fn fit_cmd(args: &[&str], env: &[(&str, &str)]) -> Command {
    python_ok();
    let mut c = Command::new("python3");
    c.args(["-I", "-B"])
        .arg(bench().join("dev0-fit/fit.py"))
        .args(args)
        .env_remove("FIT_TEST");
    for (k, v) in env {
        c.env(k, v);
    }
    c
}

fn fit(args: &[&str], env: &[(&str, &str)]) -> (i32, Value, String) {
    let o = fit_cmd(args, env).output().unwrap();
    (
        o.status.code().unwrap_or(-1),
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn run_def(heartbeat: &Path) -> Value {
    json!({"profile": "generic-host", "preset": "generic-default", "host_class": "generic-x86_64-nvme",
           "max_duration_s": 1800, "heartbeat_timeout_s": 15,
           "heartbeat": {"source": heartbeat.display().to_string()},
           "mem_floor_bytes": GIB, "reserve_bytes": 256 * MIB,
           "disks": [{"path": "/data", "floor_bytes": 10 * GIB}],
           "units": [
               {"name": "agent", "cgroup": "nvstx.slice/agent", "group": "core",
                "systemd_unit": "nv-stx-agent.service"},
               {"name": "lb", "cgroup": "nvstx.slice/lb", "group": "role", "systemd_unit": "nv-stx-lb.service"},
               {"name": "storage", "cgroup": "nvstx.slice/storage", "group": "role",
                "systemd_unit": "nv-stx-storage.service"},
               {"name": "sshd", "cgroup": "system.slice/ssh.service", "group": "baseline",
                "systemd_unit": "ssh.service", "pre_run_stable_30min": false}]})
}

fn unit(t: u64) -> Value {
    json!({"cpu_usage_usec": t * 1000, "nr_throttled": 0, "throttled_usec": 0,
           "memory_current": 100 * MIB, "memory_peak": 100 * MIB, "memory_max": GIB,
           "events_max": 0, "events_oom": 0, "events_oom_kill": 0,
           "io_rbytes": t * 10, "io_wbytes": t * 20, "rss_bytes": 90 * MIB, "memlock_bytes": 4 * MIB,
           "pinned_bytes": 2 * MIB, "unavailable": {}})
}

/// The host at second `t`: cpu0 busy (80 %) at its maximum frequency, cpu1 idle (10 % busy) below it, as idle cores
/// are on a real host; one cooling device that can signal (max_state 3) and one that cannot (max_state 0); the x86
/// thermal-throttle counts steady. `stat_t`, the /proc/stat read's stamp, is the record's own stamp, as the sampler
/// writes it (t <= stat_t < the next record's t; #672 round 18: required in every record).
fn host(t: u64) -> Value {
    json!({"mem_available": 4 * GIB, "disk_free": {"/data": 100 * GIB}, "oom_kill": 0, "stat_t": t as f64,
           "cpus": {"cpu0": {"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": 80 * t, "idle": 20 * t},
                    "cpu1": {"cur_khz": 1_200_000, "max_khz": 3_000_000, "busy": 10 * t, "idle": 90 * t}},
           "cooling": {"cooling_device0": {"cur": 0, "max": 3}, "cooling_device1": {"cur": 0, "max": 0}},
           "throttle_counts": {"cpu0": {"core_throttle_count": 5, "package_throttle_count": 7}},
           "unavailable": {}})
}

fn props(cgroup: &str, ingress: u64, egress: u64) -> Value {
    json!({"LoadState": "loaded", "ActiveState": "active", "InvocationID": format!("inv-{cgroup}"),
           "NRestarts": "0", "IPAccounting": "yes", "IPIngressBytes": ingress.to_string(),
           "IPEgressBytes": egress.to_string(), "ControlGroup": format!("/{cgroup}")})
}

fn systemd(ingress: u64, egress: u64) -> Value {
    let mut m = serde_json::Map::new();
    for (n, cg) in UNITS {
        m.insert(n.to_owned(), props(cg, ingress, egress));
    }
    Value::Object(m)
}

/// A healthy run: every runnable phase sampled at 1 s (three samples each for the compared phases), one invocation
/// per unit. `run_definition_sha256: "auto"` is replaced by `score` with the digest of the run definition it writes.
fn samples() -> Vec<Value> {
    let mut v = vec![
        json!({"schema": "nv-stx.dev0.fit-samples.v1", "kind": "start", "t": 0.0,
                            "run_definition_sha256": "auto", "fit_py_sha256": SAMPLER_SHA,
                            "imported_sha256": {"absent.py": ABSENT_SHA, "footprint.py": FOOTPRINT_SHA},
                            "test_overrides": false, "cgroup_root": "/sys/fs/cgroup",
                            "systemd": systemd(100, 200), "systemd_unavailable": {}, "host": host(0)}),
    ];
    for (i, phase) in PHASES.iter().enumerate() {
        let t = i as u64 + 1;
        v.push(json!({"kind": "sample", "t": t as f64, "phase": phase, "host": host(t),
                      "units": {"agent": unit(t), "lb": unit(t), "storage": unit(t), "sshd": unit(t)}}));
    }
    v.push(
        json!({"kind": "end", "t": (END) as f64, "reason": "duration", "systemd": systemd(150, 260),
                  "systemd_unavailable": {}, "host": host(END as u64)}),
    );
    assert_eq!(v.len(), END + 1);
    v
}

/// Sets `units.<u>.<field>` in samples `from..=LAST`.
fn set_from(s: &mut [Value], from: usize, u: &str, field: &str, v: Value) {
    for line in &mut s[from..=LAST] {
        line["units"][u][field] = v.clone();
    }
}

struct Scored {
    rc: i32,
    doc: Value,
    err: String,
    run_sha: String,
    samples_sha: String,
}

fn score_full(run: &Value, lines: &[Value]) -> Scored {
    score_text(run, lines, |b| b)
}

/// `score_full` with the samples file's text passed through `edit` (for bytes `serde_json` cannot write, such as
/// `NaN`).
fn score_text(run: &Value, lines: &[Value], edit: impl Fn(String) -> String) -> Scored {
    let d = scratch("score");
    let (r, s) = (d.join("run.json"), d.join("s.jsonl"));
    let run_text = run.to_string();
    std::fs::write(&r, &run_text).unwrap();
    let run_sha = sha256_hex(run_text.as_bytes());
    let mut lines = lines.to_vec();
    if lines[0]["run_definition_sha256"] == "auto" {
        lines[0]["run_definition_sha256"] = json!(run_sha);
    }
    let body = edit(lines.iter().map(|l| l.to_string() + "\n").collect());
    std::fs::write(&s, &body).unwrap();
    let (rc, doc, err) = fit(&["score", r.to_str().unwrap(), s.to_str().unwrap()], &[]);
    std::fs::remove_dir_all(&d).unwrap();
    Scored {
        rc,
        doc,
        err,
        run_sha,
        samples_sha: sha256_hex(body.as_bytes()),
    }
}

fn score(run: &Value, lines: &[Value]) -> (i32, Value, String) {
    let o = score_full(run, lines);
    (o.rc, o.doc, o.err)
}

fn status<'a>(doc: &'a Value, cond: &str) -> &'a str {
    doc["conditions"][cond]["status"]
        .as_str()
        .unwrap_or_else(|| panic!("no condition {cond}: {doc}"))
}

fn plan_args(profile: Option<&str>) -> Vec<String> {
    let mut a = vec!["plan".to_owned()];
    if let Some(p) = profile {
        a.extend(["--profile".to_owned(), p.to_owned()]);
    }
    for x in [
        "--concurrency",
        "8",
        "--preauth-budget",
        "8",
        "--line-rate-bps",
        "10000000000",
    ] {
        a.push(x.to_owned());
    }
    a
}

/// `plan` on the profile text with `from` replaced by `to`.
fn plan_forked(from: &str, to: &str) -> (i32, Value, String) {
    let d = scratch("forked");
    let text = std::fs::read_to_string(bench().join("m0/fit-load.toml")).unwrap();
    let forked = text.replace(from, to);
    assert_ne!(forked, text, "{from:?} is not in the profile");
    std::fs::write(d.join("p.toml"), forked).unwrap();
    let p = d.join("p.toml").display().to_string();
    let a = plan_args(Some(&p));
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let out = fit(&a, &[]);
    std::fs::remove_dir_all(&d).unwrap();
    out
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
    let phase = |doc: &Value, id: &str| {
        doc["phases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["id"] == id)
            .unwrap_or_else(|| panic!("no phase {id}"))
            .clone()
    };
    assert_eq!(phase(&doc, "matrix")["concurrency"], 64);
    assert_eq!(phase(&doc, "big-put")["concurrency"], 1);
    assert_eq!(
        phase(&doc, "big-put-comparator")["sizes"],
        json!([64 * MIB])
    );
    // M3: the comparator PUT repeats for at least 5 s, so the 1 Hz sampler sees it
    assert_eq!(phase(&doc, "big-put-comparator")["min_duration_s"], 5);
    assert_eq!(phase(&doc, "tls-burst")["handshakes"], 256);
    assert_eq!(
        phase(&doc, "slow-reader")["pace_bps"],
        100_000_000,
        "1 % of line rate"
    );
    // the CP-007 gate and CP-008 job are absent from DEV-0: recorded with the task 7 IDs, never simulated
    assert_eq!(phase(&doc, "cp007-gate")["absent"], "AC-07");
    assert_eq!(phase(&doc, "cp008-job")["absent"], "AC-08");
    assert!(phase(&doc, "cp007-gate").get("ops").is_none());
    // DENY: concurrency 0, and a profile that lacks one of F06's phases
    for (k, v) in [("--concurrency", "0"), ("--preauth-budget", "0")] {
        let mut a = plan_args(None);
        let i = a.iter().position(|x| *x == k).unwrap();
        a[i + 1] = v.to_owned();
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        assert_eq!(fit(&a, &[]).0, 2, "{k} {v}");
    }
    let (rc, _, err) = plan_forked("id = \"big-put\"\n", "id = \"big-put-renamed\"\n");
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("big-put"), "{err}");
    // a phase needing a component that is neither runnable nor in the absent list is refused, never dropped
    let (rc, _, err) = plan_forked("requires = \"CP-007 gate\"", "requires = \"CP-099 gate\"");
    assert_eq!(rc, 2, "{err}");
    assert!(
        err.contains("neither in the stack's absent list nor runnable"),
        "{err}"
    );
    // a line rate whose 1 % pace rounds to 0 bit/s is refused, never a reader that never reads
    let mut a = plan_args(None);
    let n = a.len();
    a[n - 1] = "99".to_owned();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let (rc, _, err) = fit(&a, &[]);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("pace"), "{err}");
    // L6: `1_00` is the integer 100 (TOML), never a float; PRESERVE paired with the plain `100` above
    let (rc, doc, err) = plan_forked("parts = 100", "parts = 1_00");
    assert_eq!(rc, 0, "{err}");
    assert_eq!(phase(&doc, "multipart")["parts"], json!(100));
    assert!(phase(&doc, "multipart")["parts"].is_u64());
    // L6: a boolean, an underscore float and a zero count in [fits] are refused
    for (from, to) in [
        ("max_gap_s = 5 ", "max_gap_s = true "),
        // check-gaps F-4 (round 9): 1e999 reads as infinity, and a 401-digit integer has no float (CYW-R9-2)
        ("max_gap_s = 5 ", "max_gap_s = 1e999 "),
        (
            "max_gap_s = 5 ",
            format!("max_gap_s = {} ", "9".repeat(401)).as_str(),
        ),
        // check-security LOW-1 (round 10): max_gap_s bounds the end record's stat_t, so it has a ceiling of 60 s
        ("max_gap_s = 5 ", "max_gap_s = 61 "),
        // check-security SEC-R11-2 (round 11): big_object_within loosens the big-object limit; a ceiling of 1.0
        ("big_object_within = 0.05", "big_object_within = 1.01"),
        ("big_object_within = 0.05", "big_object_within = 0_0.05"),
        ("min_phase_samples = 1", "min_phase_samples = 0"),
        (
            "compared_phase_min_samples = 3",
            "compared_phase_min_samples = true",
        ),
    ] {
        let (rc, _, err) = plan_forked(from, to);
        assert_eq!(rc, 2, "{to}: {err}");
    }
    // PRESERVE (paired with the 61 s ceiling case): 60 s is accepted
    let (rc, _, err) = plan_forked("max_gap_s = 5 ", "max_gap_s = 60 ");
    assert_eq!(rc, 0, "{err}");
    let (rc, _, err) = plan_forked("big_object_within = 0.05", "big_object_within = 1.0");
    assert_eq!(rc, 0, "{err}");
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
    // H2 and M3: the coverage thresholds are declared in [fits]
    assert!(profile.contains("min_phase_samples = 1"));
    assert!(profile.contains("compared_phase_min_samples = 3"));
    // the reader refuses what is outside the profile's TOML subset (an inline table), rather than misreading it
    let d = scratch("subset");
    std::fs::write(
        d.join("p.toml"),
        format!("{profile}\nextra = {{ a = 1 }}\n"),
    )
    .unwrap();
    let p = d.join("p.toml").display().to_string();
    let a = plan_args(Some(&p));
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let (rc, _, err) = fit(&a, &[]);
    assert_eq!(rc, 2, "{err}");
    std::fs::remove_dir_all(&d).unwrap();
}

#[test]
fn a_run_meeting_every_measured_condition_is_partial_with_the_absent_list() {
    let d = scratch("preserve");
    let run = run_def(&d.join("hb"));
    let o = score_full(&run, &samples());
    let (rc, doc, err) = (o.rc, &o.doc, &o.err);
    assert_eq!(rc, 0, "{err}");
    for c in [
        "sampling",
        "sample_origin",
        "phase_coverage",
        "throttle",
        "mem_available",
        "disk_free:/data",
        "memory_max:agent",
        "memory_max:lb",
        "memory_max:storage",
        "restart:agent",
        "restart:lb",
        "restart:storage",
        "big_object:agent",
        "big_object:lb",
        "big_object:storage",
        "baseline_restart:sshd",
    ] {
        assert_eq!(status(doc, c), "met", "{c}: {}", doc["conditions"][c]);
    }
    assert_eq!(status(doc, "metadata_and_audit_progress"), "unavailable");
    assert_eq!(status(doc, "aborted_transfer_release"), "unavailable");
    assert_eq!(doc["absent_phases"], json!(["cp007-gate", "cp008-job"]));
    assert_eq!(doc["verdict"], "Partial", "never Fits for the DEV-0 stack");
    assert_eq!(doc["throttled"], false);
    assert!(
        doc["conditions"].get("memory_max:sshd").is_none(),
        "MemoryMax is judged on nv-stx units only"
    );
    assert!(doc["conditions"].get("restart:sshd").is_none());
    // figures: per unit, and per group (baseline, core-incremental, role) reported separately
    assert_eq!(doc["units"]["lb"]["peak_rss_bytes"], 90 * MIB);
    assert_eq!(doc["units"]["lb"]["disk_write_bytes"], 240);
    assert_eq!(doc["units"]["sshd"]["network_in_bytes"], 50);
    assert_eq!(doc["units"]["sshd"]["network_out_bytes"], 60);
    // L3: VmPin beside VmLck
    assert_eq!(doc["units"]["lb"]["peak_pinned_bytes"], 2 * MIB);
    assert_eq!(doc["units"]["lb"]["peak_memlock_bytes"], 4 * MIB);
    assert_eq!(doc["groups"]["role"]["peak_rss_bytes"], 180 * MIB);
    assert_eq!(doc["groups"]["core"]["peak_rss_bytes"], 90 * MIB);
    assert_eq!(doc["groups"]["baseline"]["peak_rss_bytes"], 90 * MIB);
    let cpu = doc["units"]["agent"]["cpu_s_per_s_mean"].as_f64().unwrap();
    assert!((cpu - 0.001).abs() < 1e-9, "{cpu}");
    // M3: every sampled peak says it is a lower bound at the sampling rate
    assert!(
        doc["peak_method"].as_str().unwrap().contains("lower bound"),
        "{}",
        doc["peak_method"]
    );
    // L5: the host-wide OOM counter is named as such
    assert!(doc["oom_kill_host_note"].as_str().unwrap().contains("host"));
    // L4: the report binds its inputs; the digests are computed here, independently of fit.py
    assert_eq!(doc["run_definition_sha256"], json!(o.run_sha));
    assert_eq!(doc["samples_sha256"], json!(o.samples_sha));
    let code = |f: &str| sha256_hex(&std::fs::read(bench().join(f)).unwrap());
    assert_eq!(doc["fit_py_sha256"], json!(code("dev0-fit/fit.py")));
    assert_eq!(doc["sampler_fit_py_sha256"], SAMPLER_SHA);
    assert_eq!(
        doc["imported_sha256"],
        json!({"absent.py": code("dev0-footprint/absent.py"),
               "footprint.py": code("dev0-footprint/footprint.py")})
    );
    assert_eq!(doc["preset"], "generic-default");
    assert_eq!(doc["host_class"], "generic-x86_64-nvme");
    assert_eq!(doc["profile"], "generic-host");
    // the report carries the task 7 list: absent.py check accepts it
    std::fs::write(d.join("r.json"), doc.to_string()).unwrap();
    let out = Command::new("python3")
        .args(["-I", "-B"])
        .arg(bench().join("dev0-footprint/absent.py"))
        .arg("check")
        .arg(d.join("r.json"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// DCR-08 (WP-M0-20 task 4, configuration (a) on fsp01): the `bluefield` profile. SEAM-19 §3.28: the run names its
/// card and no host class. Every card-only item is accounted for; one not measured keeps the verdict `Partial`.
fn bluefield(run: &mut Value, not_measured: &[&str]) {
    let o = run.as_object_mut().unwrap();
    o.remove("host_class");
    o.insert("profile".into(), json!("bluefield"));
    o.insert(
        "card".into(),
        json!({"part": "900-9D3B6-00CV-AA0", "psid": "MT_0000000884"}),
    );
    let mut items = serde_json::Map::new();
    for i in [
        "DTS pod eviction",
        "kubelet memory and disk-pressure floors",
        "ovs-vswitchd",
        "kubelet",
        "containerd",
        "dmsd",
        "XLIO/VMA daemons",
        "SF byte counters",
    ] {
        let v = if not_measured.contains(&i) {
            json!({"status": "not-measured", "ref": "no reader"})
        } else if i == "kubelet" {
            json!({"status": "unit", "ref": "sshd"})
        } else {
            json!({"status": "absent", "ref": "probe"})
        };
        items.insert(i.into(), v);
    }
    o.insert("card_items".into(), Value::Object(items));
}

#[test]
fn a_bluefield_run_names_its_card_and_accounts_for_every_card_item() {
    let d = scratch("bluefield");
    // PRESERVE: every item accounted for, none unmeasured: the condition is met, the report names the card
    let mut run = run_def(&d.join("hb"));
    bluefield(&mut run, &[]);
    let o = score_full(&run, &samples());
    assert_eq!(o.rc, 0, "{}", o.err);
    assert_eq!(status(&o.doc, "card_items"), "met");
    assert_eq!(o.doc["profile"], "bluefield");
    assert_eq!(o.doc["card"]["part"], "900-9D3B6-00CV-AA0");
    assert!(o.doc["host_class"].is_null());
    assert!(o.doc.get("not_applicable_on_generic_host").is_none());
    assert_eq!(o.doc["card_items"]["kubelet"]["status"], "unit");
    // DENY: one item not measured is unavailable, never met, and the verdict is not better than Partial
    let mut run = run_def(&d.join("hb"));
    bluefield(&mut run, &["SF byte counters"]);
    let o = score_full(&run, &samples());
    assert_eq!(o.rc, 0, "{}", o.err);
    assert_eq!(status(&o.doc, "card_items"), "unavailable");
    assert_eq!(
        o.doc["conditions"]["card_items"]["not_measured"],
        json!(["SF byte counters"])
    );
    assert_eq!(o.doc["verdict"], "Partial");
    // DENY: a bluefield run with a host class, or without its card, is malformed (exit 2)
    let mut run = run_def(&d.join("hb"));
    bluefield(&mut run, &[]);
    run["host_class"] = json!("generic-aarch64-nvme");
    assert_eq!(score(&run, &samples()).0, 2);
    let mut run = run_def(&d.join("hb"));
    bluefield(&mut run, &[]);
    run.as_object_mut().unwrap().remove("card");
    assert_eq!(score(&run, &samples()).0, 2);
    // PRESERVE: the generic-host report keeps its not-applicable list and has no card condition
    let o = score_full(&run_def(&d.join("hb")), &samples());
    assert!(o.doc["not_applicable_on_generic_host"].is_array());
    assert!(o.doc["conditions"].get("card_items").is_none());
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
        assert_eq!(doc["verdict"], "Unfit", "{cond}: {}", doc["conditions"]);
    };
    // one sample of MemAvailable below floor + reserve (1.25 GiB)
    let mut s = samples();
    s[5]["host"]["mem_available"] = json!(GIB + 256 * MIB - 1);
    unfit(s, "mem_available");
    // a disk below its floor
    let mut s = samples();
    s[2]["host"]["disk_free"]["/data"] = json!(10 * GIB - 1);
    unfit(s, "disk_free:/data");
    // memory.events max grew, or the in-run charge reached memory.max
    let mut s = samples();
    set_from(&mut s, 9, "storage", "events_max", json!(1));
    unfit(s, "memory_max:storage");
    let mut s = samples();
    s[7]["units"]["lb"]["memory_current"] = json!(GIB);
    unfit(s, "memory_max:lb");
    // L1: a lifetime memory.peak from before the run, above memory.max but unchanged in the run, is not an in-run peak
    let mut s = samples();
    set_from(&mut s, 1, "lb", "memory_peak", json!(2 * GIB));
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "met",
        "{}",
        doc["conditions"]
    );
    assert_eq!(doc["units"]["lb"]["peak_charge_bytes"], 100 * MIB);
    // ... and a memory.peak that rose within the run is used
    let mut s = samples();
    s[LAST]["units"]["lb"]["memory_peak"] = json!(GIB);
    unfit(s, "memory_max:lb");
    // #672 round 20 (check-security LOW-1 on 012abeaa): memory.peak is a high-water mark, so a peak that fell within
    // one invocation is a reset systemd did not report, like any counter that went down: never met (restart-like,
    // NoData without an OOM), where a 2 GiB peak over the 1 GiB limit that fell back scored met
    let mut s = samples();
    for line in &mut s[5..=7] {
        line["units"]["lb"]["memory_peak"] = json!(2 * GIB);
    }
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    for key in ["memory_max:lb", "restart:lb"] {
        assert_eq!(
            status(&doc, key),
            "NoData",
            "a memory.peak that fell, {key}: {}",
            doc["conditions"][key]
        );
    }
    // #672 round 21 (check-your-work F1 on c72698b2): a memory.peak first read mid-run, over the limit, cannot be told
    // from a lifetime peak set before the run, nor from one that rose in it: NoData, where it scored met (the rise was
    // measured from the first READABLE peak). PRESERVE: unread in every sample (a kernel without memory.peak) is met
    let mut s = samples();
    set_from(&mut s, 1, "lb", "memory_peak", Value::Null);
    for line in &mut s[1..=3] {
        line["units"]["lb"]["unavailable"]["memory_peak"] = json!("unreadable");
    }
    set_from(&mut s, 4, "lb", "memory_peak", json!(2 * GIB));
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "NoData",
        "a memory.peak first read mid-run: {}",
        doc["conditions"]["memory_max:lb"]
    );
    let mut s = samples();
    set_from(&mut s, 1, "lb", "memory_peak", Value::Null);
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "met",
        "PRESERVE memory.peak unread in every sample: {}",
        doc["conditions"]["memory_max:lb"]
    );
    // L2: a charge at memory.max is not met even when memory.events is unreadable
    let mut s = samples();
    set_from(&mut s, 1, "lb", "events_max", Value::Null);
    set_from(&mut s, 1, "lb", "events_oom_kill", Value::Null);
    s[7]["units"]["lb"]["memory_current"] = json!(GIB);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "not met",
        "{}",
        doc["conditions"]
    );
    // PRESERVE (paired): unreadable events alone, under the limit, are NoData, never met
    let mut s = samples();
    set_from(&mut s, 1, "lb", "events_max", Value::Null);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "memory_max:lb"), "NoData");
    // R6: each sample's charge is compared with that sample's memory.max, so an unreadable last one hides nothing
    let mut s = samples();
    s[7]["units"]["lb"]["memory_current"] = json!(GIB);
    s[LAST]["units"]["lb"]["memory_max"] = Value::Null;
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
    // H3 C1/C2: storage's big-put RSS at 2 × the comparator is Unfit, and stays Unfit when its CFS quota throttled
    // it (nr_throttled is a figure, never an exclusion)
    let mut s = samples();
    for line in &mut s[4..=6] {
        line["units"]["storage"]["rss_bytes"] = json!(180 * MIB);
    }
    unfit(s.clone(), "big_object:storage");
    set_from(&mut s, 7, "storage", "nr_throttled", json!(3));
    set_from(&mut s, 7, "storage", "throttled_usec", json!(9000));
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "big_object:storage"), "not met");
    assert_eq!(doc["verdict"], "Unfit");
    assert_eq!(doc["units"]["storage"]["nr_throttled"], 3);
    assert_eq!(doc["units"]["storage"]["throttled_usec"], 9000);
    assert_eq!(
        doc["groups"]["role"]["peak_rss_bytes"],
        270 * MIB,
        "a quota-throttled unit still counts"
    );
    // an unlimited memory.max is unavailable (a render gap), never met
    let mut s = samples();
    set_from(&mut s, 1, "agent", "memory_max", json!("max"));
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "memory_max:agent"), "unavailable");
    assert_eq!(doc["verdict"], "Partial");
    // an OOM kill observed under an unlimited memory.max is still a failure, never "unavailable"
    set_from(&mut s, 9, "agent", "events_oom_kill", json!(1));
    unfit(s, "memory_max:agent");
    // an unreadable charge in every sample is NoData, never a peak of 0 that passes
    let mut s = samples();
    set_from(&mut s, 1, "lb", "memory_peak", Value::Null);
    set_from(&mut s, 1, "lb", "memory_current", Value::Null);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "memory_max:lb"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    // an unreadable unit figure makes its group total null, never a sum that counts it as 0; the paired group with
    // every figure readable keeps its sum
    let mut s = samples();
    set_from(&mut s, 1, "storage", "rss_bytes", Value::Null);
    for line in &mut s[1..=LAST] {
        line["units"]["storage"]["unavailable"] = json!({"rss_bytes": "unreadable"});
    }
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert!(doc["units"]["storage"]["peak_rss_bytes"].is_null());
    assert_eq!(
        doc["units"]["storage"]["reasons"]["peak_rss_bytes"],
        "unreadable"
    );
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

/// F07 sampling, the heartbeat end (M2), the baseline restart rule (M1), and the inputs the samples are bound to (L4).
#[test]
fn a_gap_a_heartbeat_or_a_baseline_restart_is_never_a_pass() {
    let d = scratch("nodata");
    let mut run = run_def(&d.join("hb"));
    // a 6 s gap between two samples (F07: over 5 s is NoData)
    let mut s = samples();
    for _ in 0..5 {
        s.remove(4);
    }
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
    // M2: a run the sampler ended on a stale heartbeat is NoData whatever it sampled; paired with "duration" (met)
    let mut s = samples();
    s[END]["reason"] = json!("heartbeat /run/hb older than 15 s");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "sampling"), "NoData", "{}", doc["conditions"]);
    assert_eq!(doc["verdict"], "NoData");
    // a baseline restart without a stable pre-run snapshot: NoData, for the operator
    let mut s = samples();
    s[END]["systemd"]["sshd"]["NRestarts"] = json!("1");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    // stable for 30 minutes before the run, and an OOM kill during it: Unfit
    run["units"][3]["pre_run_stable_30min"] = json!(true);
    s[END]["host"]["oom_kill"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "not met");
    assert_eq!(doc["verdict"], "Unfit");
    // M1: a changed InvocationID with NRestarts unchanged is a restart too
    let mut s = samples();
    s[END]["systemd"]["sshd"]["InvocationID"] = json!("inv-other");
    s[END]["host"]["oom_kill"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "not met");
    // M1 (HIGH-2): active at the start, failed at the end with InvocationID and NRestarts unchanged, is never met:
    // not met with the stable flag and an OOM, NoData without the OOM
    let mut s = samples();
    s[END]["systemd"]["sshd"]["ActiveState"] = json!("failed");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "baseline_restart:sshd"),
        "NoData",
        "{}",
        doc["conditions"]
    );
    s[END]["host"]["oom_kill"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "not met");
    // check-gaps G11-2 (round 11): NRestarts is a u32 in systemd. A start value past u64 (it beat `end > start`) and
    // one that went down within the same invocation are NoData, never met. PRESERVE (paired): unchanged, met
    for (a, b, want) in [
        ("18446744073709551616", "0", "NoData"),
        ("18446744073709551616", "18446744073709551616", "NoData"),
        ("5", "0", "NoData"),
        ("5", "5", "met"),
    ] {
        let mut s = samples();
        s[0]["systemd"]["agent"]["NRestarts"] = json!(a);
        s[END]["systemd"]["agent"]["NRestarts"] = json!(b);
        let (_, doc, _) = score(&run, &s);
        assert_eq!(
            status(&doc, "restart:agent"),
            want,
            "NRestarts {a} -> {b}: {}",
            doc["conditions"]["restart:agent"]
        );
    }
    // check-security SEC-R13-1 / check-your-work F1 (round 13): systemctl prints strings; a systemd prop that is not
    // one (an InvocationID of 7, true or [1], the same at both ends) counted as one invocation and scored restart met.
    // Malformed: exit 3. PRESERVE (paired): the fixture's string props score, and a unit whose systemctl call failed
    // (null, with its reason) is NoData below
    for bad in [json!(7), json!(true), json!([1])] {
        let mut s = samples();
        s[0]["systemd"]["agent"]["InvocationID"] = bad.clone();
        s[END]["systemd"]["agent"]["InvocationID"] = bad.clone();
        let (rc, _, err) = score(&run, &s);
        assert_eq!(rc, 3, "InvocationID {bad}: {err}");
    }
    let (rc, doc, err) = score(&run, &samples());
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "restart:agent"),
        "met",
        "{}",
        doc["conditions"]["restart:agent"]
    );
    // check-gaps G13-2 (round 13): the sampler always writes the end record's reason (`duration`, `stop file`,
    // `heartbeat ...`); one that is missing skipped the heartbeat check and scored sampling met. Malformed: exit 3.
    // PRESERVE (paired): the fixture's "duration" scores sampling met
    let mut s = samples();
    s[END].as_object_mut().unwrap().remove("reason");
    let (rc, _, err) = score(&run, &s);
    assert_eq!(rc, 3, "an end record without a reason: {err}");
    let (_, doc, _) = score(&run, &samples());
    assert_eq!(status(&doc, "sampling"), "met", "{}", doc["conditions"]);
    // check-your-work round 14 F1: only the sampler's three reasons are a reason (`duration`, `stop file`,
    // `heartbeat <path> older than <n> s`); "", "zzz" or a "Heartbeat" in another case scored sampling met. Exit 3.
    // PRESERVE (paired): "stop file" scores, and the heartbeat reason above is NoData
    // (check-gaps G15-2, round 15: near misses of an exact reason too, so a prefix match cannot pass)
    for bad in [
        "",
        "zzz",
        "Heartbeat stale",
        " heartbeat x",
        "duration ",
        "Duration",
        "stop-file",
        "stop files",
    ] {
        let mut s = samples();
        s[END]["reason"] = json!(bad);
        let (rc, _, err) = score(&run, &s);
        assert_eq!(rc, 3, "end reason {bad:?}: {err}");
    }
    let mut s = samples();
    s[END]["reason"] = json!("stop file");
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(status(&doc, "sampling"), "met", "{}", doc["conditions"]);
    // check-security SEC-R18-1 (round 15): the sampler never writes a key twice, and the parser kept the last one, so
    // a duplicate shadowed a stale-heartbeat reason or a memory dip and scored met. Malformed: exit 3, in the samples
    // and (exit 2) in the run definition. PRESERVE (paired): the same records without the duplicate score above
    for (what, from, to) in [
        (
            "reason",
            r#""reason":"duration""#,
            r#""reason":"heartbeat /hb older than 15 s","reason":"duration""#,
        ),
        (
            "mem_available",
            r#""mem_available":4294967296"#,
            r#""mem_available":1,"mem_available":4294967296"#,
        ),
    ] {
        let o = score_text(&run, &samples(), |b| {
            assert!(b.contains(from), "the fixture has no {from}");
            b.replace(from, to)
        });
        assert_eq!(o.rc, 3, "a duplicate {what}: {}", o.err);
        assert!(o.err.contains("duplicate key"), "{}", o.err);
    }
    let o = score_text(&run, &samples(), |b| b);
    assert_eq!(o.rc, 0, "{}", o.err);
    assert_eq!(status(&o.doc, "sampling"), "met", "{}", o.doc["conditions"]);
    let dk = scratch("dupkey-run");
    let run_text = run.to_string();
    let from = r#""profile":"generic-host""#;
    assert!(run_text.contains(from), "the run definition has no {from}");
    let run_dup = run_text.replace(from, &format!(r#""profile":"other",{from}"#));
    let (r, s) = (dk.join("run.json"), dk.join("s.jsonl"));
    std::fs::write(&r, &run_dup).unwrap();
    let mut lines = samples();
    lines[0]["run_definition_sha256"] = json!(sha256_hex(run_dup.as_bytes()));
    let body: String = lines.iter().map(|l| l.to_string() + "\n").collect();
    std::fs::write(&s, body).unwrap();
    let (rc, _, err) = fit(&["score", r.to_str().unwrap(), s.to_str().unwrap()], &[]);
    std::fs::remove_dir_all(&dk).unwrap();
    assert_eq!(rc, 2, "a duplicate key in the run definition: {err}");
    assert!(err.contains("duplicate key"), "{err}");
    // M1: a mistyped unit (systemctl show prints LoadState=not-found and NRestarts=0) is NoData, never met
    let mut s = samples();
    for i in [0, END] {
        s[i]["systemd"]["sshd"]["LoadState"] = json!("not-found");
        s[i]["systemd"]["sshd"]["ActiveState"] = json!("inactive");
        s[i]["systemd"]["sshd"]["InvocationID"] = json!("");
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "NoData");
    // props systemctl could not read are NoData, never NRestarts 0
    let mut s = samples();
    s[END]["systemd"]["sshd"] = Value::Null;
    s[END]["systemd_unavailable"] = json!({"sshd": "systemctl-failed"});
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "NoData");
    // R3 (check-gaps): a baseline unit whose ControlGroup is not the cgroup sampled never lends that cgroup's OOM kills
    // to its restart: NoData; PRESERVE (paired): the same restart and kills in its own cgroup are not met
    let mut s = samples();
    s[END]["systemd"]["sshd"]["NRestarts"] = json!("1");
    set_from(&mut s, 9, "sshd", "events_oom_kill", json!(1));
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "baseline_restart:sshd"), "not met");
    for i in [0, END] {
        s[i]["systemd"]["sshd"]["ControlGroup"] = json!("/system.slice/other.service");
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "baseline_restart:sshd"),
        "NoData",
        "{}",
        doc["conditions"]["baseline_restart:sshd"]
    );
    // PRESERVE (paired): the same unit active at both ends, one invocation, is met (with the stable flag set)
    let (_, doc, _) = score(&run, &samples());
    assert_eq!(status(&doc, "baseline_restart:sshd"), "met");
    // L4: samples whose start record is not the sampler's schema, or that a different run definition produced, are
    // NO DATA (3); a truncated samples file (no end record) too
    let run = run_def(&d.join("hb"));
    let mut s = samples();
    s[0]["schema"] = json!("nv-stx.dev0.fit-samples.v0");
    assert_eq!(score(&run, &s).0, 3);
    let mut s = samples();
    s[0]["run_definition_sha256"] = json!("0".repeat(64));
    let (rc, _, err) = score(&run, &s);
    assert_eq!(rc, 3, "{err}");
    assert!(err.contains("run definition"), "{err}");
    let mut s = samples();
    s.pop();
    assert_eq!(score(&run, &s).0, 3);
    // check-your-work: a NaN stamp, or stamps that do not increase, hide a gap: NO DATA (3)
    let o = score_text(&run, &samples(), |b| b.replace("\"t\":7.0", "\"t\":NaN"));
    assert_eq!(o.rc, 3, "{}", o.err);
    let mut s = samples();
    s[7]["t"] = json!(6.0);
    assert_eq!(score(&run, &s).0, 3);
    // check-security: samples taken under test-only overrides, or that do not say how they were taken, are never
    // scored as a bed's measurement; PRESERVE (paired): the base fixture says `test_overrides: false` and is met
    let (_, doc, _) = score(&run, &samples());
    assert_eq!(status(&doc, "sample_origin"), "met");
    let mut s = samples();
    s[0]["test_overrides"] = json!(true);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "sample_origin"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    let mut s = samples();
    s[0].as_object_mut().unwrap().remove("test_overrides");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "sample_origin"), "NoData");
    // L4: a run definition must name its preset, host class, profile and every unit's systemd unit (exit 2)
    for (k, v) in [
        ("preset", Value::Null),
        ("host_class", json!("bluefield-bf3")),
        ("profile", json!("bluefield")),
    ] {
        let mut r = run_def(&d.join("hb"));
        r[k] = v;
        assert_eq!(score(&r, &samples()).0, 2, "{k}");
    }
    let mut r = run_def(&d.join("hb"));
    r["units"][0]
        .as_object_mut()
        .unwrap()
        .remove("systemd_unit");
    assert_eq!(score(&r, &samples()).0, 2);
    // check-security LOW-2 (round 6): a unit cgroup with a `..`, `.` or empty component would be read outside the
    // cgroup root: refused (exit 2); the leading-slash cgroup is the PRESERVE in the sampler test
    for cg in [
        "nvstx.slice/../../etc",
        "../nvstx.slice/lb",
        "nvstx.slice/./lb",
        "nvstx.slice//lb",
    ] {
        let mut r = run_def(&d.join("hb"));
        r["units"][0]["cgroup"] = json!(cg);
        let (rc, _, err) = score(&r, &samples());
        assert_eq!(rc, 2, "{cg}: {err}");
        assert!(err.contains("cgroup"), "{cg}: {err}");
    }
    // check-gaps G-3 (round 8): a NaN or infinite run bound would disable it (NaN passes `<= 0`): refused, exit 2.
    // JSON has no NaN, so the run definition is written as text (Python's reader takes NaN and Infinity)
    for (k, bad) in [
        ("heartbeat_timeout_s", "NaN"),
        ("max_duration_s", "Infinity"),
    ] {
        let r = run_def(&d.join("hb"));
        let text = r
            .to_string()
            .replace(&format!("\"{k}\":{}", r[k]), &format!("\"{k}\":{bad}"));
        assert!(text.contains(bad), "{text}");
        let (rp, sp) = (d.join("nan-run.json"), d.join("nan-s.jsonl"));
        std::fs::write(&rp, &text).unwrap();
        let mut s = samples();
        s[0]["run_definition_sha256"] = json!(sha256_hex(text.as_bytes()));
        let body: String = s.iter().map(|l| l.to_string() + "\n").collect();
        std::fs::write(&sp, body).unwrap();
        let (rc, _, err) = fit(&["score", rp.to_str().unwrap(), sp.to_str().unwrap()], &[]);
        assert_eq!(rc, 2, "{k} {bad}: {err}");
        assert!(err.contains(k), "{k} {bad}: {err}");
    }
    // check-your-work CYW-R9-2 / check-security INFO-3 (round 9): a number too large for a float (401 digits) is
    // refused like a non-finite one, never a traceback: a run bound exits 2; the end record's stamp exits 3 (the
    // samples are not scored); the end record's stat_t is stale (NoData), never met
    let huge = "9".repeat(401);
    let r = run_def(&d.join("hb"));
    let text = r.to_string().replace(
        &format!("\"max_duration_s\":{}", r["max_duration_s"]),
        &format!("\"max_duration_s\":{huge}"),
    );
    assert!(text.contains(&huge));
    let (rp, sp) = (d.join("huge-run.json"), d.join("huge-s.jsonl"));
    std::fs::write(&rp, &text).unwrap();
    let mut s = samples();
    s[0]["run_definition_sha256"] = json!(sha256_hex(text.as_bytes()));
    let body: String = s.iter().map(|l| l.to_string() + "\n").collect();
    std::fs::write(&sp, body).unwrap();
    let (rc, _, err) = fit(&["score", rp.to_str().unwrap(), sp.to_str().unwrap()], &[]);
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("max_duration_s"), "{err}");
    let to_huge = |b: String| {
        assert!(b.contains("\"HUGE\""));
        b.replace("\"HUGE\"", &huge)
    };
    let mut s = samples();
    s[END]["t"] = json!("HUGE");
    let o = score_text(&r, &s, to_huge);
    assert_eq!(o.rc, 3, "{}", o.err);
    let mut s = samples();
    for line in &mut s {
        let t = line["t"].as_f64().unwrap();
        line["host"]["stat_t"] = json!(t + 0.01);
    }
    s[END]["host"]["stat_t"] = json!("HUGE");
    let o = score_text(&r, &s, to_huge);
    // (#672 round 17, the closed schema: a stat_t that is not a finite number is malformed, exit 3 naming it, where
    // it was a stale source, exit 0 with throttle NoData; the same NO DATA weight)
    assert_eq!(o.rc, 3, "{}", o.err);
    assert!(o.err.contains("stat_t"), "{}", o.err);
    // check-gaps G10-1 (round 10; also check-your-work CYW-R10-1/2, check-security INFO-2/3): an integer reading
    // outside u64 is malformed, never a reading: a 401-digit cur_khz and a 2**64 mem_available scored met. The samples
    // are not scored, exit 3. PRESERVE (paired): mem_available u64::MAX is a reading
    let mut s = samples();
    s[5]["host"]["cpus"]["cpu0"]["cur_khz"] = json!("HUGE");
    let o = score_text(&r, &s, to_huge);
    assert_eq!(o.rc, 3, "a 401-digit cur_khz: {}", o.err);
    let mut s = samples();
    s[5]["host"]["mem_available"] = json!("HUGE");
    let o = score_text(&r, &s, |b: String| {
        assert!(b.contains("\"HUGE\""));
        b.replace("\"HUGE\"", "18446744073709551616")
    });
    assert_eq!(o.rc, 3, "a 2**64 mem_available: {}", o.err);
    let mut s = samples();
    s[5]["host"]["mem_available"] = json!(u64::MAX);
    let (rc, doc, err) = score(&r, &s);
    assert_eq!(rc, 0, "{err}");
    // check-gaps G11-4 (round 11): the PRESERVE checks the reading was scored, not only the exit
    assert_eq!(
        status(&doc, "mem_available"),
        "met",
        "{}",
        doc["conditions"]
    );
    // check-your-work CYW-R11-1 / check-security SEC-R11-1 / check-gaps G11-1 (round 11): a negative integer is outside
    // u64 too: a memory_current of -1 scored memory_max met. Exit 3. PRESERVE (paired): 0 is a reading
    let mut s = samples();
    s[5]["units"]["agent"]["memory_current"] = json!(-1);
    let (rc, _, err) = score(&r, &s);
    assert_eq!(rc, 3, "a memory_current of -1: {err}");
    let mut s = samples();
    s[5]["units"]["agent"]["memory_current"] = json!(0);
    let (rc, _, err) = score(&r, &s);
    assert_eq!(rc, 0, "{err}");
    // check-gaps G12-1 (round 12): a unit or host reading is an integer or null (memory_max may be "max"): a float,
    // a string, a boolean or NaN was skipped, and an rss of 5 GiB as a float scored big_object met where the integer
    // scored not met. Exit 3. PRESERVE (paired): null, and memory_max "max", are readings
    for (unit, field, bad) in [
        (true, "rss_bytes", json!(5.0 * GIB as f64)),
        (true, "memory_current", json!("5368709120")),
        (true, "events_max", json!(true)),
        (false, "mem_available", json!(1.5)),
        (false, "oom_kill", json!("0")),
    ] {
        let mut s = samples();
        if unit {
            s[5]["units"]["agent"][field] = bad.clone();
        } else {
            s[5]["host"][field] = bad.clone();
        }
        let (rc, _, err) = score(&r, &s);
        assert_eq!(rc, 3, "{field} = {bad}: {err}");
    }
    let mut s = samples();
    s[5]["host"]["disk_free"]["/data"] = json!(1.0e11);
    let (rc, _, err) = score(&r, &s);
    assert_eq!(rc, 3, "disk_free a float: {err}");
    let mut s = samples();
    s[5]["units"]["agent"]["memory_max"] = json!("max");
    s[5]["units"]["agent"]["rss_bytes"] = Value::Null;
    s[5]["host"]["mem_available"] = Value::Null;
    let (rc, _, err) = score(&r, &s);
    assert_eq!(rc, 0, "{err}");
    // check-your-work CYW-R11-2 / check-security SEC-R11-3 / check-gaps G11-3 (round 11): nesting is walked to the
    // bottom (2**64 10 deep exits 3, 0 there is scored), never a RecursionError traceback (exit 1). Round 12
    // (check-security SEC-R12-1/2, check-your-work CYW-R12-1/2, check-gaps G12-2/3): a record nested deeper than 32 is
    // malformed (records are a few levels deep), exit 3 on every Python, whatever depth its JSON parser takes (40
    // deep, 100 000 deep), so the report never echoes a value too deep to write. Round 17 (the closed schema): `extra`
    // is a key the sampler never writes, so "0" 10 deep there is malformed too (it was scored, exit 0). Each case
    // names the rule that refused it (the u64 and depth walk runs first), so no rule masks another
    for (bottom, depth, want) in [
        ("18446744073709551616", 10, "outside u64"),
        ("0", 10, "unknown key 'extra'"),
        ("0", 40, "nested deeper"),
        ("0", 100_000, "nested deeper|recursion"),
    ] {
        let mut s = samples();
        s[5]["extra"] = json!("DEEP");
        let o = score_text(&r, &s, |b: String| {
            assert!(b.contains("\"DEEP\""));
            b.replace(
                "\"DEEP\"",
                &format!("{}{bottom}{}", "[".repeat(depth), "]".repeat(depth)),
            )
        });
        assert_eq!(o.rc, 3, "{bottom} nested {depth} deep: {}", o.err);
        assert!(
            want.split('|').any(|w| o.err.contains(w)),
            "{bottom} nested {depth} deep names {want}: {}",
            o.err
        );
    }
    // check-gaps G-4 (round 8): a negative disk floor is refused like the other floors
    let mut r = run_def(&d.join("hb"));
    r["disks"][0]["floor_bytes"] = json!(-1);
    let (rc, _, err) = score(&r, &samples());
    assert_eq!(rc, 2, "{err}");
    // check-security SEC-R19-1 (round 16): a disk path named twice let the second entry's condition overwrite the
    // first's (a 200 GiB floor "not met", then a 1 B floor "met", scored Partial). A disk path must be a non-empty
    // string and unique, and a unit name too (check-your-work CYW-R19-2: 1 and "1" made the sampler write a key
    // twice); a unit or disk entry that is not an object, and a run definition nested deeper than the records' bound
    // or holding an integer outside u64 (check-security INFO-1 / CYW-R19-1: a RecursionError ended in a traceback),
    // are refused, exit 2. PRESERVE (paired): the one 200 GiB floor alone scores not met, the fixture's floor met
    let mut r = run_def(&d.join("hb"));
    r["disks"] = json!([{"path": "/data", "floor_bytes": 200 * GIB}]);
    let (rc, doc, err) = score(&r, &samples());
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "disk_free:/data"),
        "not met",
        "{}",
        doc["conditions"]
    );
    let (rc, doc, err) = score(&run_def(&d.join("hb")), &samples());
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "disk_free:/data"),
        "met",
        "{}",
        doc["conditions"]
    );
    for (what, edit) in [
        (
            "a disk path named twice",
            json!({"disks": [{"path": "/data", "floor_bytes": 200 * GIB}, {"path": "/data", "floor_bytes": 1}]}),
        ),
        (
            "a disk path that is an integer",
            json!({"disks": [{"path": 7, "floor_bytes": 1}, {"path": "7", "floor_bytes": 1}]}),
        ),
        (
            "a disk entry that is not an object",
            json!({"disks": ["/data"]}),
        ),
        (
            "disks that are not a list",
            json!({"disks": {"path": "/data"}}),
        ),
        ("a unit name that is an integer", json!({"units.0.name": 1})),
        ("a unit name that is empty", json!({"units.0.name": ""})),
        (
            "a unit entry that is not an object",
            json!({"units.0": "agent"}),
        ),
        (
            "an integer outside u64",
            json!({"reserve_bytes": json!(u64::MAX) }),
        ),
        ("nesting 40 deep", json!({"extra": "DEEP40"})),
        ("nesting 100000 deep", json!({"extra": "DEEP100000"})),
    ] {
        let mut r = run_def(&d.join("hb"));
        for (k, v) in edit.as_object().unwrap() {
            match k.split('.').collect::<Vec<_>>()[..] {
                ["units", i] => r["units"][i.parse::<usize>().unwrap()] = v.clone(),
                ["units", i, f] => r["units"][i.parse::<usize>().unwrap()][f] = v.clone(),
                _ => r[k] = v.clone(),
            }
        }
        let mut text = r.to_string();
        if what == "an integer outside u64" {
            text = text.replace(&u64::MAX.to_string(), "18446744073709551616");
        }
        for depth in [40, 100000] {
            let tag = format!("\"DEEP{depth}\"");
            text = text.replace(
                &tag,
                &format!("{}0{}", "[".repeat(depth), "]".repeat(depth)),
            );
        }
        let (rp, sp) = (d.join("bad-run.json"), d.join("bad-s.jsonl"));
        std::fs::write(&rp, &text).unwrap();
        let mut s = samples();
        s[0]["run_definition_sha256"] = json!(sha256_hex(text.as_bytes()));
        let body: String = s.iter().map(|l| l.to_string() + "\n").collect();
        std::fs::write(&sp, body).unwrap();
        let (rc, _, err) = fit(&["score", rp.to_str().unwrap(), sp.to_str().unwrap()], &[]);
        assert_eq!(rc, 2, "{what}: {err}");
        assert!(!err.contains("Traceback"), "{what}: {err}");
        // (round 17: each row names the rule that refused it, so the closed schema cannot mask another rule)
        let want = match what {
            "a disk path named twice" => "disk path",
            "a disk path that is an integer" => "disks.0.path",
            "a disk entry that is not an object" => "disks.0",
            "disks that are not a list" => "disks",
            "a unit name that is an integer" | "a unit name that is empty" => "units.0.name",
            "a unit entry that is not an object" => "units.0",
            "an integer outside u64" => "outside u64",
            "nesting 40 deep" => "nested deeper",
            _ => "nested deeper|recursion",
        };
        assert!(
            want.split('|').any(|w| err.contains(w)),
            "{what} names {want}: {err}"
        );
    }
    std::fs::remove_dir_all(&d).unwrap();
}

/// H1 (#666's window rule): a counter delta needs one invocation, every sample readable and no step down; a restart
/// with an OOM observed is not met, without one NoData.
#[test]
fn a_restart_or_a_counter_reset_is_never_a_measured_delta() {
    let d = scratch("restart");
    let run = run_def(&d.join("hb"));
    // probe A: storage OOM-killed at sample 5, two unreadable samples, then the counters read low again (systemd
    // recreated the cgroup) with no change of InvocationID recorded
    let mut s = samples();
    set_from(&mut s, 5, "storage", "events_oom_kill", json!(1));
    for i in [6, 7] {
        for f in [
            "cpu_usage_usec",
            "io_wbytes",
            "io_rbytes",
            "events_oom_kill",
        ] {
            s[i]["units"]["storage"][f] = Value::Null;
        }
        s[i]["units"]["storage"]["unavailable"] = json!({"cpu_usage_usec": "missing"});
    }
    for (t, line) in s[8..=LAST].iter_mut().enumerate() {
        let t = t as u64;
        line["units"]["storage"]["cpu_usage_usec"] = json!(t * 1000);
        line["units"]["storage"]["io_wbytes"] = json!(t * 20);
        line["units"]["storage"]["io_rbytes"] = json!(t * 10);
        line["units"]["storage"]["events_oom_kill"] = json!(0);
    }
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "memory_max:storage"),
        "not met",
        "{}",
        doc["conditions"]
    );
    assert_eq!(status(&doc, "restart:storage"), "not met");
    let st = &doc["units"]["storage"];
    assert!(st["cpu_s_per_s_mean"].is_null(), "{st}");
    assert!(st["disk_write_bytes"].is_null(), "{st}");
    assert_eq!(st["reasons"]["cpu_s_per_s_mean"], "counter-decreased");
    assert_eq!(st["reasons"]["disk_write_bytes"], "counter-decreased");
    assert_eq!(doc["verdict"], "Unfit");
    // an unreadable middle sample alone is never skipped: the delta is null, `unreadable`
    let mut s = samples();
    s[7]["units"]["lb"]["cpu_usage_usec"] = Value::Null;
    s[7]["units"]["lb"]["unavailable"] = json!({"cpu_usage_usec": "unreadable"});
    let (_, doc, _) = score(&run, &s);
    assert!(doc["units"]["lb"]["cpu_s_per_s_mean"].is_null());
    assert_eq!(
        doc["units"]["lb"]["reasons"]["cpu_s_per_s_mean"],
        "unreadable"
    );
    assert!(doc["units"]["lb"]["cpu_s_per_s_peak"].is_null());
    // D1 (check-gaps): a restart with a memory.events `max` breach, no kill and no host OOM, is an OOM observed: not
    // met (Unfit), never NoData
    let mut s = samples();
    s[END]["systemd"]["storage"]["InvocationID"] = json!("inv-new");
    set_from(&mut s, 9, "storage", "events_max", json!(1));
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "restart:storage"),
        "not met",
        "{}",
        doc["conditions"]["restart:storage"]
    );
    assert_eq!(doc["verdict"], "Unfit");
    // a changed InvocationID alone: restarted, NoData for the operator; every counter figure of the unit is null
    let mut s = samples();
    s[END]["systemd"]["storage"]["InvocationID"] = json!("inv-new");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "restart:storage"), "NoData");
    assert_eq!(doc["conditions"]["restart:storage"]["reason"], "restarted");
    assert_eq!(status(&doc, "memory_max:storage"), "NoData");
    for f in [
        "cpu_s_per_s_mean",
        "disk_write_bytes",
        "network_in_bytes",
        "nr_throttled",
    ] {
        assert!(doc["units"]["storage"][f].is_null(), "{f}");
        assert_eq!(doc["units"]["storage"]["reasons"][f], "restarted", "{f}");
    }
    assert_eq!(doc["verdict"], "NoData");
    // ... with a host OOM kill in the window: not met
    s[END]["host"]["oom_kill"] = json!(1);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "restart:storage"), "not met");
    assert_eq!(status(&doc, "memory_max:storage"), "not met");
    // a core unit active at the start and stopped at the end is a restart, never met
    let mut s = samples();
    s[END]["systemd"]["agent"]["ActiveState"] = json!("inactive");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "restart:agent"), "NoData");
    // a role unit that is not loaded, or whose ControlGroup is not the cgroup sampled, measures nothing
    let mut s = samples();
    for i in [0, END] {
        s[i]["systemd"]["lb"]["LoadState"] = json!("not-found");
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "restart:lb"), "NoData");
    assert_eq!(
        doc["units"]["lb"]["reasons"]["cpu_s_per_s_mean"],
        "not-loaded"
    );
    let mut s = samples();
    for i in [0, END] {
        s[i]["systemd"]["lb"]["ControlGroup"] = json!("/nvstx.slice/storage");
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "restart:lb"), "NoData");
    assert_eq!(
        doc["units"]["lb"]["reasons"]["cpu_s_per_s_mean"],
        "cgroup-mismatch"
    );
    // network: IPAccounting off, or u64::MAX (no value), is null with its reason, never a number
    let mut s = samples();
    s[END]["systemd"]["sshd"]["IPAccounting"] = json!("no");
    let (_, doc, _) = score(&run, &s);
    assert!(doc["units"]["sshd"]["network_in_bytes"].is_null());
    assert_eq!(
        doc["units"]["sshd"]["reasons"]["network_in_bytes"],
        "ip-accounting-off"
    );
    let mut s = samples();
    s[0]["systemd"]["sshd"]["IPEgressBytes"] = json!(u64::MAX.to_string());
    let (_, doc, _) = score(&run, &s);
    assert!(doc["units"]["sshd"]["network_out_bytes"].is_null());
    assert_eq!(
        doc["units"]["sshd"]["reasons"]["network_out_bytes"],
        "no-value"
    );
    assert_eq!(
        doc["units"]["sshd"]["network_in_bytes"], 50,
        "PRESERVE: the other direction"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

type RunEdit = Box<dyn Fn(&mut Value)>;
type SamplesEdit = Box<dyn Fn(&mut Vec<Value>)>;

/// #672 round 17 (the XO's rule after five malformed -> met holes of one class, rounds 13-17): one closed schema in
/// front of `score`. Every object is closed (an unknown key or a missing required key is malformed), every value has
/// one exact type, identity is unique (unit name, systemd_unit, cgroup, disk path, InvocationID), the run names a
/// core unit. A run definition that breaks a rule exits 2, samples exit 3, each naming the rule. PRESERVE (paired):
/// the fixture, the sampler's own output (the sampler tests), and the legitimate shapes at the end.
#[test]
fn a_malformed_input_is_refused_by_the_closed_schema() {
    let d = scratch("schema");
    let run = run_def(&d.join("hb"));
    let (rc, _, err) = score(&run, &samples());
    assert_eq!(rc, 0, "PRESERVE: the fixture conforms: {err}");
    let unit_n = |i: usize, k: &'static str, v: Value| -> RunEdit {
        Box::new(move |r: &mut Value| r["units"][i][k] = v.clone())
    };
    let top =
        |k: &'static str, v: Value| -> RunEdit { Box::new(move |r: &mut Value| r[k] = v.clone()) };
    let run_rows: Vec<(&str, RunEdit, &str)> = vec![
        (
            "an unknown top-level key",
            top("extra", json!(1)),
            "unknown key 'extra'",
        ),
        (
            "an unknown unit key",
            unit_n(0, "memory", json!(1)),
            "units.0 has an unknown key 'memory'",
        ),
        (
            "an unknown disk key",
            Box::new(|r: &mut Value| r["disks"][0]["mount"] = json!("x")),
            "disks.0 has an unknown key 'mount'",
        ),
        (
            "an unknown heartbeat key",
            Box::new(|r: &mut Value| r["heartbeat"]["mtime"] = json!(1)),
            "heartbeat has an unknown key 'mtime'",
        ),
        (
            "a missing required key",
            Box::new(|r: &mut Value| {
                r.as_object_mut().unwrap().remove("reserve_bytes");
            }),
            "lacks 'reserve_bytes'",
        ),
        (
            "a unit without a name",
            Box::new(|r: &mut Value| {
                r["units"][0].as_object_mut().unwrap().remove("name");
            }),
            "units.0 lacks 'name'",
        ),
        (
            "a floor that is a float",
            top("mem_floor_bytes", json!(1.5)),
            "mem_floor_bytes is not an integer",
        ),
        (
            "a floor that is a boolean",
            top("reserve_bytes", json!(true)),
            "reserve_bytes is not an integer",
        ),
        (
            "a stable flag that is a string",
            unit_n(3, "pre_run_stable_30min", json!("no")),
            "pre_run_stable_30min is not a boolean",
        ),
        (
            "a digest that is not hex",
            top("bom_sha256", json!("abc")),
            "bom_sha256 is not 64 lowercase hex",
        ),
        (
            "a timeout of 0",
            top("heartbeat_timeout_s", json!(0)),
            "heartbeat_timeout_s is not a finite number > 0",
        ),
        (
            "a group not in GROUPS",
            unit_n(1, "group", json!("other")),
            "units.1.group is not one of",
        ),
        (
            "an empty preset",
            top("preset", json!("")),
            "preset is not a non-empty string",
        ),
        (
            "stand_ins that are not a list",
            top("stand_ins", json!("x")),
            "stand_ins is not a list",
        ),
        ("no units", top("units", json!([])), "units is empty"),
        (
            "a heartbeat that is not an object",
            top("heartbeat", json!("x")),
            "heartbeat is not an object",
        ),
        (
            "a shared systemd_unit (SEC-R20-1)",
            unit_n(2, "systemd_unit", json!("nv-stx-agent.service")),
            "shares systemd_unit",
        ),
        (
            "a shared cgroup",
            unit_n(2, "cgroup", json!("nvstx.slice/agent")),
            "shares cgroup",
        ),
        (
            "a shared cgroup, a leading /",
            unit_n(2, "cgroup", json!("/nvstx.slice/agent")),
            "shares cgroup",
        ),
        (
            "a shared cgroup, a leading //",
            unit_n(2, "cgroup", json!("//nvstx.slice/agent")),
            "shares cgroup",
        ),
        (
            "a disk path alias /data/",
            Box::new(
                |r: &mut Value| r["disks"] = json!([{"path": "/data", "floor_bytes": 200 * GIB}, {"path": "/data/", "floor_bytes": 1}]),
            ),
            "the same path",
        ),
        (
            "a disk path alias //data",
            Box::new(
                |r: &mut Value| r["disks"] = json!([{"path": "/data", "floor_bytes": 200 * GIB}, {"path": "//data", "floor_bytes": 1}]),
            ),
            "the same path",
        ),
        (
            "a disk path alias /./data",
            Box::new(
                |r: &mut Value| r["disks"] = json!([{"path": "/data", "floor_bytes": 200 * GIB}, {"path": "/./data", "floor_bytes": 1}]),
            ),
            "the same path",
        ),
        (
            "a disk path with ..",
            Box::new(|r: &mut Value| r["disks"][0]["path"] = json!("/data/../x")),
            "'..'",
        ),
        (
            "a relative disk path",
            Box::new(|r: &mut Value| r["disks"][0]["path"] = json!("data")),
            "absolute",
        ),
        (
            "no core unit (the XO's ruling)",
            unit_n(0, "group", json!("role")),
            "no core unit",
        ),
        (
            "a unit name twice",
            unit_n(2, "name", json!("lb")),
            "shares name 'lb'",
        ),
        // round 18 (check-gaps F2 on d1ae1f82): a missing required key at each level
        (
            "a disk without floor_bytes",
            Box::new(|r: &mut Value| {
                r["disks"][0].as_object_mut().unwrap().remove("floor_bytes");
            }),
            "disks.0 lacks 'floor_bytes'",
        ),
        (
            "a heartbeat without source",
            Box::new(|r: &mut Value| {
                r["heartbeat"].as_object_mut().unwrap().remove("source");
            }),
            "heartbeat lacks 'source'",
        ),
    ];
    for (what, edit, want) in &run_rows {
        let mut r = run_def(&d.join("hb"));
        edit(&mut r);
        let (rc, _, err) = score(&r, &samples());
        assert_eq!(rc, 2, "{what}: {err}");
        assert!(err.contains(want), "{what} names {want}: {err}");
    }
    let at = |i: usize, f: fn(&mut Value)| -> SamplesEdit {
        Box::new(move |s: &mut Vec<Value>| f(&mut s[i]))
    };
    let samples_rows: Vec<(&str, SamplesEdit, String)> = vec![
        (
            "an unknown start key",
            at(0, |x| x["extra"] = json!(1)),
            "record 0 has an unknown key 'extra'".into(),
        ),
        (
            "an unknown sample key",
            at(3, |x| x["extra"] = json!(1)),
            "record 3 has an unknown key 'extra'".into(),
        ),
        (
            "an unknown end key",
            at(END, |x| x["extra"] = json!(1)),
            format!("record {END} has an unknown key 'extra'"),
        ),
        (
            "an unknown host key",
            at(3, |x| x["host"]["temp"] = json!(1)),
            "host has an unknown key 'temp'".into(),
        ),
        (
            "an unknown unit reading",
            at(3, |x| x["units"]["agent"]["extra"] = json!(1)),
            "units.agent has an unknown key 'extra'".into(),
        ),
        (
            "an unknown cpu field",
            at(3, |x| x["host"]["cpus"]["cpu0"]["x"] = json!(1)),
            "cpus.cpu0 has an unknown key 'x'".into(),
        ),
        (
            "an unknown cooling field",
            at(3, |x| {
                x["host"]["cooling"]["cooling_device0"]["x"] = json!(1)
            }),
            "cooling.cooling_device0 has an unknown key 'x'".into(),
        ),
        (
            "an unknown throttle count",
            at(3, |x| {
                x["host"]["throttle_counts"]["cpu0"]["power_limit_count"] = json!(1)
            }),
            "throttle_counts.cpu0 has an unknown key 'power_limit_count'".into(),
        ),
        (
            "an unknown systemd prop",
            at(0, |x| x["systemd"]["agent"]["Foo"] = json!("x")),
            "systemd.agent has an unknown key 'Foo'".into(),
        ),
        (
            "a host reading missing",
            at(3, |x| {
                x["host"].as_object_mut().unwrap().remove("oom_kill");
            }),
            "host lacks 'oom_kill'".into(),
        ),
        (
            "a unit reading missing",
            at(3, |x| {
                x["units"]["agent"]
                    .as_object_mut()
                    .unwrap()
                    .remove("memory_current");
            }),
            "units.agent lacks 'memory_current'".into(),
        ),
        (
            "a start key missing",
            at(0, |x| {
                x.as_object_mut().unwrap().remove("cgroup_root");
            }),
            "lacks 'cgroup_root'".into(),
        ),
        (
            "a reading that is a string",
            at(3, |x| x["units"]["agent"]["memory_current"] = json!("1")),
            "units.agent.memory_current is not an integer or null".into(),
        ),
        (
            "a reading that is a float",
            at(3, |x| x["host"]["mem_available"] = json!(1.5)),
            "host.mem_available is not an integer or null".into(),
        ),
        (
            "a phase that is a number",
            at(3, |x| x["phase"] = json!(5)),
            "phase is not a string".into(),
        ),
        (
            "test_overrides a string",
            at(0, |x| x["test_overrides"] = json!("no")),
            "test_overrides is not a boolean".into(),
        ),
        (
            "an unknown unavailable reason",
            at(3, |x| {
                x["host"]["unavailable"] = json!({"mem_available": "nope"})
            }),
            "unavailable.mem_available is not one of".into(),
        ),
        (
            "a stamp that is a string",
            at(3, |x| x["t"] = json!("x")),
            "record 3.t is not a finite float >= 0".into(),
        ),
        (
            "a unit the run does not name",
            at(3, |x| x["units"]["kubelet"] = unit(3)),
            "units has an unknown key 'kubelet'".into(),
        ),
        (
            "a unit the run names, missing",
            at(3, |x| {
                x["units"].as_object_mut().unwrap().remove("lb");
            }),
            "units lacks 'lb'".into(),
        ),
        (
            "a systemd entry the run does not name",
            at(0, |x| {
                x["systemd"]["kubelet"] = x["systemd"]["sshd"].clone()
            }),
            "systemd has an unknown key 'kubelet'".into(),
        ),
        (
            "a systemd entry missing",
            at(END, |x| {
                x["systemd"].as_object_mut().unwrap().remove("lb");
            }),
            "systemd lacks 'lb'".into(),
        ),
        (
            "a disk the run does not name",
            at(3, |x| x["host"]["disk_free"]["/other"] = json!(1)),
            "disk_free has an unknown key '/other'".into(),
        ),
        (
            "a disk the run names, missing",
            at(3, |x| {
                x["host"]["disk_free"]
                    .as_object_mut()
                    .unwrap()
                    .remove("/data");
            }),
            "disk_free lacks '/data'".into(),
        ),
        (
            "systemd_unavailable for a unit the run does not name",
            at(0, |x| {
                x["systemd_unavailable"]["kubelet"] = json!("systemctl-failed")
            }),
            "systemd_unavailable has an unknown key 'kubelet'".into(),
        ),
        (
            "systemd_unavailable with another reason",
            at(0, |x| x["systemd_unavailable"]["sshd"] = json!("x")),
            "systemd_unavailable.sshd is not one of".into(),
        ),
        (
            "a cpus key that is not a CPU",
            at(3, |x| {
                x["host"]["cpus"]["gpu0"] = x["host"]["cpus"]["cpu0"].clone()
            }),
            "a key 'gpu0'".into(),
        ),
        (
            "a cooling key that is not a cooling device",
            at(3, |x| {
                x["host"]["cooling"]["fan0"] = x["host"]["cooling"]["cooling_device0"].clone()
            }),
            "a key 'fan0'".into(),
        ),
        (
            "two units with one InvocationID (M3: an alias)",
            at(0, |x| {
                x["systemd"]["storage"]["InvocationID"] =
                    x["systemd"]["agent"]["InvocationID"].clone()
            }),
            "InvocationID".into(),
        ),
        (
            "a start record in the middle",
            at(3, |x| x["kind"] = json!("start")),
            "record 3.kind is not one of".into(),
        ),
        (
            "another schema",
            at(0, |x| x["schema"] = json!("x")),
            "schema is not one of".into(),
        ),
        (
            "imported_sha256 not an object",
            at(0, |x| x["imported_sha256"] = json!("x")),
            "imported_sha256 is not an object".into(),
        ),
        (
            "a binding that is not a string",
            at(0, |x| x["run_definition_sha256"] = json!(7)),
            "run_definition_sha256 is not 64 lowercase hex digits".into(),
        ),
        // round 20 (check-your-work round 19, in letter; the XO's ruling): the closed schema's exact types
        (
            "a binding that is not hex",
            at(0, |x| x["run_definition_sha256"] = json!("abc")),
            "run_definition_sha256 is not 64 lowercase hex digits".into(),
        ),
        (
            "a sampler digest that is not hex",
            at(0, |x| x["fit_py_sha256"] = json!("sampler")),
            "fit_py_sha256 is not 64 lowercase hex digits".into(),
        ),
        (
            "imported_sha256 missing",
            at(0, |x| {
                x.as_object_mut().unwrap().remove("imported_sha256");
            }),
            "record 0 lacks 'imported_sha256'".into(),
        ),
        (
            "an extra imported digest",
            at(0, |x| x["imported_sha256"]["x.py"] = json!(ABSENT_SHA)),
            "imported_sha256 has an unknown key 'x.py'".into(),
        ),
        (
            "an imported digest that is not hex",
            at(0, |x| x["imported_sha256"]["absent.py"] = json!("y")),
            "imported_sha256.absent.py is not 64 lowercase hex digits".into(),
        ),
        (
            "an integer stamp",
            at(3, |x| x["t"] = json!(3)),
            "record 3.t is not a finite float >= 0".into(),
        ),
        (
            "a negative stat_t",
            at(3, |x| x["host"]["stat_t"] = json!(-1.0)),
            "record 3.host.stat_t is not a finite float >= 0".into(),
        ),
        (
            "an unknown unit unavailable key",
            at(3, |x| {
                x["units"]["lb"]["unavailable"]["bogus"] = json!("missing")
            }),
            "units.lb.unavailable has a key 'bogus'".into(),
        ),
        (
            "an unknown host unavailable key",
            at(3, |x| x["host"]["unavailable"]["bogus"] = json!("missing")),
            "host.unavailable has a key 'bogus'".into(),
        ),
        (
            "a disk reason for a path the run does not name",
            at(3, |x| {
                x["host"]["unavailable"]["disk_free:/other"] = json!("unreadable")
            }),
            "host.unavailable has a key 'disk_free:/other'".into(),
        ),
        (
            "a cpu reason for a field the sampler never names",
            at(3, |x| {
                x["host"]["unavailable"]["cpus.cpu0.idle"] = json!("missing")
            }),
            "host.unavailable has a key 'cpus.cpu0.idle'".into(),
        ),
        // round 18 (check-your-work F1 / check-security LOW-1 on d1ae1f82): the sampler stamps every /proc/stat
        // read, so a record without its stamp is malformed; without it the 2 s rule fell back to the record stamps
        (
            "stat_t null",
            at(3, |x| x["host"]["stat_t"] = Value::Null),
            "record 3.host.stat_t is not a finite float >= 0".into(),
        ),
        (
            "stat_t missing",
            at(3, |x| {
                x["host"].as_object_mut().unwrap().remove("stat_t");
            }),
            "record 3.host lacks 'stat_t'".into(),
        ),
        // round 18 (check-your-work F2): the sampler writes a count entry only with a count in it
        (
            "an empty count entry",
            at(3, |x| x["host"]["throttle_counts"]["cpu0"] = json!({})),
            "throttle_counts.cpu0 is empty".into(),
        ),
        // round 18 (check-gaps F1): memory_max is an integer, null or "max"
        (
            "memory_max another string",
            at(3, |x| x["units"]["lb"]["memory_max"] = json!("unlimited")),
            "units.lb.memory_max is not".into(),
        ),
        (
            "memory_max a float",
            at(3, |x| x["units"]["lb"]["memory_max"] = json!(1.5)),
            "units.lb.memory_max is not".into(),
        ),
        // round 18 (check-gaps F2): a missing required key at each level
        (
            "a sample without phase",
            at(3, |x| {
                x.as_object_mut().unwrap().remove("phase");
            }),
            "record 3 lacks 'phase'".into(),
        ),
        (
            "a cpu entry without busy",
            at(3, |x| {
                x["host"]["cpus"]["cpu0"]
                    .as_object_mut()
                    .unwrap()
                    .remove("busy");
            }),
            "cpus.cpu0 lacks 'busy'".into(),
        ),
        (
            "a cooling entry without max",
            at(3, |x| {
                x["host"]["cooling"]["cooling_device0"]
                    .as_object_mut()
                    .unwrap()
                    .remove("max");
            }),
            "cooling.cooling_device0 lacks 'max'".into(),
        ),
        (
            "an end record without reason",
            at(END, |x| {
                x.as_object_mut().unwrap().remove("reason");
            }),
            format!("record {END} lacks 'reason'"),
        ),
    ];
    for (what, edit, want) in &samples_rows {
        let mut s = samples();
        edit(&mut s);
        let (rc, _, err) = score(&run, &s);
        assert_eq!(rc, 3, "{what}: {err}");
        assert!(err.contains(want.as_str()), "{what} names {want}: {err}");
    }
    // a record that is not an object (a JSON list where a sample stands)
    let o = score_text(&run, &samples(), |b: String| {
        b.lines()
            .enumerate()
            .map(|(i, l)| {
                if i == 3 {
                    "[]\n".to_owned()
                } else {
                    l.to_owned() + "\n"
                }
            })
            .collect()
    });
    assert_eq!(o.rc, 3, "a record that is a list: {}", o.err);
    assert!(
        o.err.contains("record 3 is not an object"),
        "a record that is a list names record 3 is not an object: {}",
        o.err
    );
    // round 18 (check-security INFO-1, check-gaps F3): the sampler ends each record with "\n" and nothing else, so
    // records split on "\n" only (str.splitlines also split on \x1e and U+2028) and a blank line is malformed
    for (what, edit, want) in [
        (
            "two records joined by \\x1e",
            Box::new(|b: String| b.replacen('\n', "\u{1e}", 1)) as Box<dyn Fn(String) -> String>,
            "Extra data",
        ),
        (
            "two records joined by U+2028",
            Box::new(|b: String| b.replacen('\n', "\u{2028}", 1)),
            "Extra data",
        ),
        (
            "a blank line between records",
            Box::new(|b: String| b.replacen('\n', "\n\n", 1)),
            "line 2 is blank",
        ),
    ] {
        let o = score_text(&run, &samples(), edit);
        assert_eq!(o.rc, 3, "{what}: {}", o.err);
        assert!(o.err.contains(want), "{what} names {want}: {}", o.err);
    }
    // PRESERVE (paired): a file without its final newline is the same records
    let o = score_text(&run, &samples(), |b: String| {
        b.trim_end_matches('\n').to_owned()
    });
    assert_eq!(o.rc, 0, "PRESERVE no final newline: {}", o.err);
    // M-a: an empty samples file and a start-only one are no run (placement: at least 2 records, START first, END last)
    for (what, keep) in [
        ("an empty samples file", 0),
        ("a start-only samples file", 1),
    ] {
        let o = score_text(&run, &samples(), |b: String| {
            b.lines().take(keep).map(|l| l.to_owned() + "\n").collect()
        });
        assert_eq!(o.rc, 3, "{what}: {}", o.err);
        assert!(o.err.contains("start or end record"), "{what}: {}", o.err);
    }
    // PRESERVE (paired), each a shape the sampler or a real run definition can write
    let ok = |r: &Value, s: &[Value], what: &str| -> Value {
        let (rc, doc, err) = score(r, s);
        assert_eq!(rc, 0, "PRESERVE {what}: {err}");
        doc
    };
    let mut r = run_def(&d.join("hb"));
    r["units"][2]["cgroup"] = json!("nvstx.slice/agent/storage");
    ok(&r, &samples(), "a cgroup nested under another unit's");
    let mut r = run_def(&d.join("hb"));
    r["disks"] =
        json!([{"path": "/data", "floor_bytes": GIB}, {"path": "/data2", "floor_bytes": GIB}]);
    let mut s = samples();
    for line in &mut s {
        line["host"]["disk_free"]["/data2"] = json!(100 * GIB);
    }
    ok(&r, &s, "two distinct disk paths");
    // round 18 (check-your-work F1 / check-security LOW-1): was a PRESERVE in round 17; stat_t stripped from every
    // record let the 2 s rule fall back to the record stamps and a stale source score met, so it is now malformed
    for strip in [false, true] {
        let mut s = samples();
        for line in &mut s {
            if strip {
                line["host"].as_object_mut().unwrap().remove("stat_t");
            } else {
                line["host"]["stat_t"] = Value::Null;
            }
        }
        let (rc, _, err) = score(&run, &s);
        assert_eq!(rc, 3, "stat_t stripped={strip} in every record: {err}");
        assert!(err.contains("stat_t"), "stat_t stripped={strip}: {err}");
    }
    let mut s = samples();
    for u in ["sshd", "lb"] {
        s[END]["systemd"][u] = Value::Null;
        s[END]["systemd_unavailable"][u] = json!("systemctl-failed");
    }
    ok(&run, &s, "two units whose systemctl call failed");
    let mut s = samples();
    for u in ["sshd", "lb"] {
        s[0]["systemd"][u]["InvocationID"] = json!("");
    }
    ok(&run, &s, "two units with an empty InvocationID");
    // round 20: a reason under a key the sampler writes (the run's own disk path, raw) conforms and reads unreadable
    let mut s = samples();
    s[3]["host"]["disk_free"]["/data"] = Value::Null;
    s[3]["host"]["unavailable"]["disk_free:/data"] = json!("unreadable");
    s[3]["units"]["lb"]["rss_bytes"] = Value::Null;
    s[3]["units"]["lb"]["unavailable"]["rss_bytes"] = json!("no-processes");
    let doc = ok(
        &run,
        &s,
        "a disk and a unit reason under the sampler's keys",
    );
    assert_eq!(
        status(&doc, "disk_free:/data"),
        "NoData",
        "{}",
        doc["conditions"]
    );
    // the XO's ruling: a group with no member units reports null totals, never 0. PRESERVE: a group with members sums
    let mut r = run_def(&d.join("hb"));
    r["units"][1]["group"] = json!("baseline");
    r["units"][2]["group"] = json!("baseline");
    let doc = ok(&r, &samples(), "no role unit");
    for k in ["cpu_s_per_s_mean", "peak_rss_bytes", "peak_charge_bytes"] {
        assert_eq!(
            doc["groups"]["role"][k],
            Value::Null,
            "an empty group's {k}: {}",
            doc["groups"]
        );
        assert!(
            doc["groups"]["core"][k].is_number(),
            "core {k}: {}",
            doc["groups"]
        );
    }
    assert_eq!(
        doc["groups"]["role"]["reason"], "no-units",
        "{}",
        doc["groups"]
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// #672 round 18 (check-gaps F7 and check-your-plan M2 on d1ae1f82): a charge the sampler could not read in one sample
/// was never compared with that sample's limit, so memory_max and big_object scored met over the samples that were
/// read. An unread sample is now NoData (memory_max) or `unavailable` (big_object), never met; a measured failure
/// still fails whatever else is unread.
#[test]
fn an_unread_sample_never_hides_a_limit() {
    let d = scratch("unread");
    let run = run_def(&d.join("hb"));
    let unread = |s: &mut [Value], i: usize, field: &str| {
        s[i]["units"]["lb"][field] = Value::Null;
        s[i]["units"]["lb"]["unavailable"][field] = json!("unreadable");
    };
    let scored = |s: &[Value], what: &str| -> Value {
        let (rc, doc, err) = score(&run, s);
        assert_eq!(rc, 0, "{what}: {err}");
        doc
    };
    let cond = |doc: &Value, key: &str| doc["conditions"][key].clone();
    // non-vacuous: the fixture compares lb's charge with its limit in every sample, met
    let doc = scored(&samples(), "the fixture");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "met",
        "{}",
        doc["conditions"]
    );
    // memory_max: one sample's charge unread is NoData, never met
    let mut s = samples();
    unread(&mut s, 5, "memory_current");
    let doc = scored(&s, "one charge unread");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "NoData",
        "one charge unread: {}",
        cond(&doc, "memory_max:lb")
    );
    // PRESERVE (paired): a measured memory.events max still fails with a charge unread
    let mut s = samples();
    unread(&mut s, 5, "memory_current");
    set_from(&mut s, 8, "lb", "events_max", json!(1));
    let doc = scored(&s, "events_max growth and one charge unread");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "not met",
        "events_max growth and one charge unread: {}",
        cond(&doc, "memory_max:lb")
    );
    // PRESERVE (check-your-plan M1): a restart with a host OOM kill still fails with a charge unread
    let mut s = samples();
    unread(&mut s, 5, "memory_current");
    s[END]["systemd"]["lb"]["InvocationID"] = json!("inv-lb-restarted");
    for line in &mut s[8..] {
        line["host"]["oom_kill"] = json!(1);
    }
    let doc = scored(&s, "a restart with a host OOM and one charge unread");
    assert_eq!(
        status(&doc, "memory_max:lb"),
        "not met",
        "a restart with a host OOM and one charge unread: {}",
        cond(&doc, "memory_max:lb")
    );
    // big_object: the fixture has k = 3 samples per compared phase, so each row relabels s[7] (matrix) into the phase
    // under test (matrix then has none and the verdict is NoData: the rows read only big_object)
    let four = |phase: &str| {
        let mut s = samples();
        s[7]["phase"] = json!(phase);
        s
    };
    // like for like (XO ruling (c), row s120-owed-r1-bigobj): four big-put samples against three comparator ones
    // are no comparison, so `unavailable` with both counts, never met or not met
    let c = cond(
        &scored(&four("big-put"), "four big-put, three comparator"),
        "big_object:lb",
    );
    assert_eq!(
        c["status"], "unavailable",
        "four big-put, three comparator: {c}"
    );
    assert_eq!(c["samples"], json!({"big-put": 4, "big-put-comparator": 3}));
    // so the four big-put rows below also relabel s[8] (multipart) into the comparator: four of each
    let matched = || {
        let mut s = four("big-put");
        s[8]["phase"] = json!("big-put-comparator");
        s
    };
    let doc = scored(&matched(), "four big-put samples");
    let c = cond(&doc, "big_object:lb");
    assert_eq!(c["status"], "met", "four big-put samples: {c}");
    assert!(c["charge"]["big_peak"].is_u64(), "compared: {c}");
    let mut s = matched();
    unread(&mut s, 5, "memory_current");
    let c = cond(&scored(&s, "a big-put charge unread"), "big_object:lb");
    assert_eq!(c["status"], "unavailable", "a big-put charge unread: {c}");
    // a measured breach in the readable big-put samples still fails with one unread
    let mut s = matched();
    unread(&mut s, 5, "memory_current");
    s[6]["units"]["lb"]["memory_current"] = json!(1000 * MIB);
    let c = cond(&scored(&s, "a breach and a charge unread"), "big_object:lb");
    assert_eq!(c["status"], "not met", "a breach and a charge unread: {c}");
    // the same with exactly k big-put samples (the fixture's three, one unread): an observed breach needs one readable
    // big-put sample over k readable comparator samples, not k of its own (check-your-plan, round 18 re-verify)
    let mut s = samples();
    unread(&mut s, 5, "memory_current");
    s[6]["units"]["lb"]["memory_current"] = json!(1000 * MIB);
    let c = cond(&scored(&s, "a breach in k - 1 readable"), "big_object:lb");
    assert_eq!(c["status"], "not met", "a breach in k - 1 readable: {c}");
    // PRESERVE (paired): an unread comparator sample only lowers the reference, so it stays compared
    let mut s = four("big-put-comparator");
    unread(&mut s, 2, "memory_current");
    let c = cond(&scored(&s, "a comparator charge unread"), "big_object:lb");
    assert_eq!(c["status"], "met", "a comparator charge unread: {c}");
    std::fs::remove_dir_all(&d).unwrap();
}

/// H2 and M3: every runnable phase needs samples; the compared phases need enough of them.
#[test]
fn a_run_that_did_not_cover_its_phases_is_never_scored_in_full() {
    let d = scratch("coverage");
    let run = run_def(&d.join("hb"));
    // probe B: two samples, then the stop file
    let mut s = samples();
    s.drain(3..=LAST);
    s.last_mut().unwrap()["reason"] = json!("stop file");
    s.last_mut().unwrap()["t"] = json!(3.0);
    s.last_mut().unwrap()["host"]["stat_t"] = json!(3.0);
    let (rc, doc, err) = score(&run, &s);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "phase_coverage"),
        "NoData",
        "{}",
        doc["conditions"]
    );
    let missing = doc["conditions"]["phase_coverage"]["phases_without_samples"].clone();
    assert!(
        missing.as_array().unwrap().contains(&json!("matrix")),
        "{missing}"
    );
    assert!(!missing.as_array().unwrap().contains(&json!("cp007-gate")));
    assert_eq!(
        doc["conditions"]["phase_coverage"]["end_reason"],
        "stop file"
    );
    assert_eq!(doc["verdict"], "NoData");
    // one runnable phase never sampled
    let mut s = samples();
    s[11]["phase"] = json!("disconnect-put");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "phase_coverage"), "NoData");
    assert_eq!(
        doc["conditions"]["phase_coverage"]["phases_without_samples"],
        json!(["slow-reader"])
    );
    // R10: an unknown phase label (a mistyped phase file) is NoData
    let mut s = samples();
    s[7]["phase"] = json!("matrx");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(status(&doc, "phase_coverage"), "NoData");
    assert_eq!(
        doc["conditions"]["phase_coverage"]["unknown_phases"],
        json!(["matrx"])
    );
    // M3: two comparator samples are fewer than [fits].compared_phase_min_samples (3): unavailable, never judged
    let mut s = samples();
    s[3]["phase"] = json!("big-put");
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "big_object:lb"),
        "unavailable",
        "{}",
        doc["conditions"]
    );
    assert_eq!(status(&doc, "phase_coverage"), "met");
    // check-your-work: the count that matters is the readable samples, so one readable RSS among three big-put
    // samples is no comparison; the charge (all readable) is still compared
    let mut s = samples();
    for line in &mut s[4..=5] {
        line["units"]["lb"]["rss_bytes"] = Value::Null;
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "big_object:lb"),
        "unavailable",
        "{}",
        doc["conditions"]["big_object:lb"]
    );
    assert!(doc["conditions"]["big_object:lb"]["charge"]["big_peak"].is_u64());
    std::fs::remove_dir_all(&d).unwrap();
}

/// H3 (F90, SEAM-19 §3.23): the thermal and frequency throttle of the host, never the units' CFS quota.
#[test]
fn a_thermal_or_frequency_throttle_excludes_the_run() {
    let d = scratch("throttle");
    let run = run_def(&d.join("hb"));
    let nodata = |s: &[Value], why: &str| {
        let (rc, doc, err) = score(&run, s);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            status(&doc, "throttle"),
            "NoData",
            "{why}: {}",
            doc["conditions"]["throttle"]
        );
        assert_eq!(doc["verdict"], "NoData", "{why}");
        doc
    };
    // #672 round 17 (the XO's closed-schema rule): a throttle source of a type the sampler never writes is malformed,
    // exit 3 (NO DATA) naming the field, where it was a stale source (exit 0, throttle NoData): the same NO DATA weight
    let malformed = |s: &[Value], why: &str, path: &str| {
        let (rc, _, err) = score(&run, s);
        assert_eq!(rc, 3, "{why}: {err}");
        assert!(err.contains(path), "{why}: the error names {path}: {err}");
    };
    // a cooling device that can signal, active in one sample
    let mut s = samples();
    s[7]["host"]["cooling"]["cooling_device0"]["cur"] = json!(1);
    let doc = nodata(&s, "cooling");
    assert_eq!(doc["throttled"], true);
    assert_eq!(doc["conditions"]["throttle"]["throttled"], true);
    // a busy CPU (over 50 %) below its maximum frequency in a phased sample
    let mut s = samples();
    s[8]["host"]["cpus"]["cpu0"]["cur_khz"] = json!(2_000_000);
    let doc = nodata(&s, "cpufreq");
    assert_eq!(doc["throttled"], true);
    // a thermal-throttle count that grew
    let mut s = samples();
    s[END]["host"]["throttle_counts"]["cpu0"]["package_throttle_count"] = json!(8);
    nodata(&s, "throttle count");
    // a source readable at the start and gone mid-run is stale, never "not throttled"
    let mut s = samples();
    s[9]["host"]["cooling"]
        .as_object_mut()
        .unwrap()
        .remove("cooling_device0");
    let doc = nodata(&s, "stale cooling");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    let mut s = samples();
    s[9]["host"]["cpus"]["cpu0"]["busy"] = Value::Null;
    nodata(&s, "stale busy");
    // check-your-work: a busy CPU below its maximum in a sample the driver left unlabelled still throttles the run
    let mut s = samples();
    s[8]["phase"] = Value::Null;
    s[8]["host"]["cpus"]["cpu0"]["cur_khz"] = json!(2_000_000);
    nodata(&s, "cpufreq, unlabelled sample");
    // check-security: a source present but unreadable at the start is never dropped (it could throttle unseen)
    let mut s = samples();
    s[0]["host"]["cooling"]["cooling_device2"] = json!({"cur": null, "max": 3});
    s[0]["host"]["unavailable"] = json!({"cooling.cooling_device2.cur": "unreadable"});
    let doc = nodata(&s, "cooling unreadable at start");
    assert_eq!(
        doc["conditions"]["throttle"]["reason"],
        "source-unreadable-at-start"
    );
    let mut s = samples();
    s[0]["host"]["cpus"]["cpu2"] =
        json!({"cur_khz": null, "max_khz": 3_000_000, "busy": 0, "idle": 0});
    s[0]["host"]["unavailable"] = json!({"cpus.cpu2.cur_khz": "unreadable"});
    nodata(&s, "cpufreq unreadable at start");
    // no source at all: unavailable (the verdict is at most Partial), never met
    let mut s = samples();
    for line in &mut s {
        line["host"]["cpus"] = json!({});
        line["host"]["cooling"] = json!({"cooling_device1": {"cur": 1, "max": 0}});
        line["host"]["throttle_counts"] = json!({});
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "throttle"),
        "unavailable",
        "a max_state 0 device cannot signal: {}",
        doc["conditions"]["throttle"]
    );
    assert_eq!(doc["verdict"], "Partial");
    // check-security LOW-1: a CPU or cooling device that was no source at the start (offline then, or max_state 0)
    // and signals later still throttles the run: every record is searched for a signal
    let mut s = samples();
    for line in &mut s[1..] {
        let t = line["t"].as_f64().unwrap() as u64;
        line["host"]["cpus"]["cpu3"] =
            json!({"cur_khz": 1_000_000, "max_khz": 3_000_000, "busy": 90 * t, "idle": 10 * t});
    }
    // check-your-work A-2 (round 3): labelled throttled, not merely NoData for another reason
    let doc = nodata(&s, "a CPU online mid-run, busy below its maximum");
    assert_eq!(doc["throttled"], true);
    let mut s = samples();
    s[9]["host"]["cooling"]["cooling_device1"] = json!({"cur": 2, "max": 3});
    let doc = nodata(&s, "a cooling device whose max_state grew, active");
    assert_eq!(doc["throttled"], true);
    // check-your-work A1: an interval too short to measure (here 1 busy jiffy since the start record) gives no busy
    // fraction, so the idle cpu1 below its maximum is no signal; PRESERVE below
    let mut s = samples();
    s[1]["host"]["cpus"]["cpu1"]["busy"] = json!(1);
    s[1]["host"]["cpus"]["cpu1"]["idle"] = json!(0);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "a sub-tick interval: {}",
        doc["conditions"]["throttle"]
    );
    // check-your-work HIGH-1 / check-security MED-1 (round 3): short intervals are added up, never dropped. Every
    // record re-stamped at 5 jiffies per interval (a 0.05 s --interval-s), cpu0 busy at 2/3 of its maximum: throttled
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate() {
        let k = k as u64;
        line["host"]["cpus"]["cpu0"] =
            json!({"cur_khz": 2_000_000, "max_khz": 3_000_000, "busy": 4 * k, "idle": k});
        line["host"]["cpus"]["cpu1"] =
            json!({"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": k, "idle": 4 * k});
    }
    let doc = nodata(&s, "5-jiffy intervals, busy below its maximum");
    assert_eq!(doc["throttled"], true);
    // ... and a start source never judged over 10 jiffies (its counters never move) was never measured: stale
    let mut s = samples();
    for line in &mut s {
        line["host"]["cpus"]["cpu0"]["busy"] = json!(80);
        line["host"]["cpus"]["cpu0"]["idle"] = json!(20);
    }
    let doc = nodata(&s, "a start source never judged");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-security LOW-1 / check-your-work A-1 (round 3): with no source at the start, a later signal still
    // throttles the run (the search runs before the no-source `unavailable`)
    let no_source = || {
        let mut s = samples();
        for line in &mut s {
            line["host"]["cpus"] = json!({});
            line["host"]["cooling"] = json!({"cooling_device1": {"cur": 1, "max": 0}});
            line["host"]["throttle_counts"] = json!({});
        }
        s
    };
    let mut s = no_source();
    s[9]["host"]["cooling"]["cooling_device1"] = json!({"cur": 2, "max": 3});
    let doc = nodata(&s, "no source at the start, a cooling device active later");
    assert_eq!(doc["throttled"], true);
    let mut s = no_source();
    for line in &mut s[5..] {
        let t = line["t"].as_f64().unwrap() as u64;
        line["host"]["cpus"]["cpu3"] =
            json!({"cur_khz": 1_000_000, "max_khz": 3_000_000, "busy": 90 * t, "idle": 10 * t});
    }
    let doc = nodata(
        &s,
        "no source at the start, a CPU busy below its maximum later",
    );
    assert_eq!(doc["throttled"], true);
    // check-security probe L (round 3): a throttle source unreadable in a later record (a CPU online mid-run whose
    // /proc/stat line does not parse) could throttle unseen: stale, never met
    let mut s = samples();
    s[9]["host"]["cpus"]["cpu3"] =
        json!({"cur_khz": 1_000_000, "max_khz": 3_000_000, "busy": null, "idle": null});
    s[9]["host"]["unavailable"] = json!({"cpus.cpu3.busy": "unparsable"});
    let doc = nodata(&s, "a source unreadable mid-run");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-your-work B / check-security LOW-3 (round 4): a thermal-throttle count that first appears mid-run (a CPU
    // online after the start) and grows throttles the run, and so does a new counter on a start CPU
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate().skip(3) {
        line["host"]["throttle_counts"]["cpu2"] =
            json!({"core_throttle_count": if k < 9 { 6 } else { 9 }});
    }
    let doc = nodata(&s, "a throttle count on a CPU online mid-run grew");
    assert_eq!(doc["throttled"], true);
    // (round 17: the new counter is one the sampler writes, cpu0's package count absent in records 0-3)
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate() {
        let counts = line["host"]["throttle_counts"]["cpu0"]
            .as_object_mut()
            .unwrap();
        if k < 4 {
            counts.remove("package_throttle_count");
        } else {
            counts.insert(
                "package_throttle_count".to_owned(),
                json!(if k < 9 { 1 } else { 3 }),
            );
        }
    }
    let doc = nodata(&s, "a new counter on a start CPU grew");
    assert_eq!(doc["throttled"], true);
    // ... a mid-run counter that resets (its CPU offline and back) takes a new baseline, and growth after it counts
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate().skip(3) {
        let x = match k {
            3..=5 => 6,
            6..=8 => 0,
            _ => 2,
        };
        line["host"]["throttle_counts"]["cpu2"] = json!({"core_throttle_count": x});
    }
    let doc = nodata(&s, "a mid-run counter reset, then grew");
    assert_eq!(doc["throttled"], true);
    // PRESERVE (paired): a counter that appears mid-run and stays put is no signal
    let mut s = samples();
    for line in &mut s[3..] {
        line["host"]["throttle_counts"]["cpu2"] = json!({"core_throttle_count": 6});
    }
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "a steady mid-run counter: {}",
        doc["conditions"]["throttle"]
    );
    // check-your-work C / check-security LOW-1 (round 4): an added-up span is judged on the lowest frequency of every
    // record in it, not only the record that closes it. 5-jiffy intervals, cpu0 4/5 busy, below its maximum only on
    // the odd records (each even record closes a 10-jiffy span)
    let short = |below_on_odd: bool| {
        let mut s = samples();
        for (k, line) in s.iter_mut().enumerate() {
            let k = k as u64;
            let cur = if below_on_odd && k % 2 == 1 {
                2_000_000
            } else {
                3_000_000
            };
            line["host"]["cpus"]["cpu0"] =
                json!({"cur_khz": cur, "max_khz": 3_000_000, "busy": 4 * k, "idle": k});
            line["host"]["cpus"]["cpu1"] =
                json!({"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": k, "idle": 4 * k});
        }
        s
    };
    let doc = nodata(
        &short(true),
        "below its maximum only between judged records",
    );
    assert_eq!(doc["throttled"], true);
    // PRESERVE (paired): the same 5-jiffy spans at the maximum in every record are met
    let (_, doc, _) = score(&run, &short(false));
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "5-jiffy spans at the maximum: {}",
        doc["conditions"]["throttle"]
    );
    // check-your-work A / check-gaps G2 (round 4): a source unreadable at the start no longer hides a signal elsewhere:
    // labelled throttled, not only NoData `source-unreadable-at-start`
    let mut s = samples();
    s[0]["host"]["cooling"]["cooling_device2"] = json!({"cur": null, "max": 3});
    s[0]["host"]["unavailable"] = json!({"cooling.cooling_device2.cur": "unreadable"});
    s[7]["host"]["cooling"]["cooling_device0"]["cur"] = json!(1);
    let doc = nodata(&s, "unreadable at the start, a cooling device active later");
    assert_eq!(doc["throttled"], true);
    // check-security LOW-2 (round 4): a CPU judged once and then frozen (its /proc/stat counters stop) is no longer
    // measured: stale once 2 s pass with under 10 jiffies, never met
    let mut s = samples();
    for line in &mut s[2..] {
        line["host"]["cpus"]["cpu0"]["busy"] = json!(80);
        line["host"]["cpus"]["cpu0"]["idle"] = json!(20);
    }
    let doc = nodata(&s, "a start CPU frozen after one judged interval");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-security LOW-B / check-your-work 2 (round 5): any count that goes down is stale, a start key or not
    // (growth hidden by the drop cannot be ruled out); growth after the drop still throttles the run (above)
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate().skip(3) {
        line["host"]["throttle_counts"]["cpu2"] =
            json!({"core_throttle_count": if k < 6 { 6 } else { 2 }});
    }
    let doc = nodata(&s, "a mid-run counter that went down and stayed");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-security INFO-C (round 5): a throttle_counts entry that is not a mapping is unreadable, at the start or
    // later: stale, never skipped
    let mut s = samples();
    s[0]["host"]["throttle_counts"]["cpu3"] = json!("garbage");
    malformed(
        &s,
        "a malformed count entry at the start",
        "throttle_counts.cpu3",
    );
    let mut s = samples();
    s[5]["host"]["throttle_counts"]["cpu3"] = json!([1]);
    malformed(
        &s,
        "a malformed count entry mid-run",
        "throttle_counts.cpu3",
    );
    // check-security INFO-D (round 5): a CPU whose /proc/stat counters go down is stale, a start source or not
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate().skip(1) {
        let t = if k == 9 { 1 } else { k as u64 };
        line["host"]["cpus"]["cpu3"] =
            json!({"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": 10 * t, "idle": 90 * t});
    }
    let doc = nodata(&s, "a mid-run CPU whose counters went down");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-your-work 3 (round 5): the run's last, unjudged span (under 10 jiffies since cpu0's last judged record)
    // with a reading below the maximum and over 50 % busy is not measured: stale, never met. cpu0 4/5 busy, judged on
    // the odd records (10 jiffies to record 1, then 5 a record), so the end record (14) is an unjudged tail; the idle
    // cpu1 sits below its maximum in every record
    let tail = |below_at_end: bool| {
        let mut s = samples();
        for (k, line) in s.iter_mut().enumerate() {
            let j = if k == 0 { 0 } else { k as u64 + 1 };
            let cur = if below_at_end && k == END {
                2_000_000
            } else {
                3_000_000
            };
            line["host"]["cpus"]["cpu0"] =
                json!({"cur_khz": cur, "max_khz": 3_000_000, "busy": 4 * j, "idle": j});
            line["host"]["cpus"]["cpu1"] =
                json!({"cur_khz": 1_200_000, "max_khz": 3_000_000, "busy": j, "idle": 4 * j});
        }
        s
    };
    let doc = nodata(
        &tail(true),
        "below its maximum only in an unjudged busy tail",
    );
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // PRESERVE (paired): the same tail at the maximum, and the idle cpu1's tail below it, are met
    let (_, doc, _) = score(&run, &tail(false));
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "an unjudged tail at the maximum: {}",
        doc["conditions"]["throttle"]
    );
    // check-security LOW-1 (round 6): the tail is judged with the CPU's last judged span, so it always holds 10
    // jiffies or more: an idle cpu1 below its maximum (1 busy in 5) with a 3-of-5-jiffy burst in its tail is met
    let mut s = tail(false);
    let j = END as u64;
    s[END]["host"]["cpus"]["cpu1"]["busy"] = json!(j + 3);
    s[END]["host"]["cpus"]["cpu1"]["idle"] = json!(4 * j + 2);
    let (_, doc, _) = score(&run, &s);
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "a short burst in an idle CPU's tail: {}",
        doc["conditions"]["throttle"]
    );
    // check-gaps G1 (round 6): a CPU's /proc/stat drop is measured against its previous record, not only its anchor:
    // a mid-run cpu3 at 5 jiffies a record whose busy count drops by 1 at record 7, above its anchor, is stale
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate().skip(1) {
        let k = k as u64;
        let busy = if k == 7 { 23 } else { 4 * k };
        line["host"]["cpus"]["cpu3"] =
            json!({"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": busy, "idle": k});
    }
    let doc = nodata(&s, "a CPU's counters dropped above its anchor");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-gaps G2 (round 6): a top-level throttle_counts that is not a mapping, even an empty one, is stale
    for bad in [json!([]), json!(0), Value::Null] {
        let mut s = samples();
        s[0]["host"]["throttle_counts"] = bad.clone();
        malformed(
            &s,
            &format!("throttle_counts {bad} at the start"),
            "host.throttle_counts",
        );
    }
    // check-security INFO-3 (round 6): a count or CPU field that is present and not an integer is stale, also with no
    // `unavailable` entry
    let mut s = samples();
    s[4]["host"]["throttle_counts"]["cpu2"] = json!({"core_throttle_count": "9"});
    malformed(
        &s,
        "a count that is a string",
        "throttle_counts.cpu2.core_throttle_count",
    );
    let mut s = samples();
    s[4]["host"]["cpus"]["cpu3"] =
        json!({"cur_khz": "x", "max_khz": 3_000_000, "busy": 400, "idle": 100});
    malformed(
        &s,
        "a CPU field that is not an integer",
        "cpus.cpu3.cur_khz",
    );
    // check-gaps D-a / check-your-work 2 (round 7): a cooling device that was no source at the start, with a value that
    // is not an integer or an entry that is not a mapping, is stale, never skipped
    let mut s = samples();
    s[5]["host"]["cooling"]["cooling_device9"] = json!({"cur": "1", "max": 3});
    malformed(
        &s,
        "a mid-run cooling device with a string cur",
        "cooling.cooling_device9.cur",
    );
    let mut s = samples();
    s[6]["host"]["cooling"]["cooling_device8"] = json!("x");
    malformed(
        &s,
        "a mid-run cooling entry that is not a mapping",
        "cooling.cooling_device8",
    );
    // check-your-work 1 (round 7): a top-level cpus or cooling that is present and not a mapping, even an empty one,
    // is stale, never "no source"
    for (key, bad) in [("cpus", json!([])), ("cooling", Value::Null)] {
        let mut s = samples();
        s[0]["host"][key] = bad.clone();
        malformed(
            &s,
            &format!("{key} {bad} at the start"),
            &format!("host.{key}"),
        );
    }
    // check-gaps D-b / check-your-work 6 (round 7): host.stat_t is used only when every record carries one: a set
    // with one record missing it is stale
    let stamped = || {
        let mut s = samples();
        for line in &mut s {
            let t = line["t"].as_f64().unwrap();
            line["host"]["stat_t"] = json!(t + 0.01);
        }
        s
    };
    // (#672 round 18: stat_t is required in every record, so one record without it is malformed, exit 3, where it was
    // a stale source; both are NO DATA, and the stricter one never reads the record stamps instead)
    let mut s = stamped();
    s[3]["host"].as_object_mut().unwrap().remove("stat_t");
    let (rc, _, err) = score(&run, &s);
    assert_eq!(rc, 3, "one record without stat_t: {err}");
    assert!(
        err.contains("record 3.host lacks 'stat_t'"),
        "one record without stat_t: {err}"
    );
    // check-security INFO-1 / check-your-work 3 (round 7): stat_t is bound to the record stamps (t[i] <= stat_t[i] <
    // t[i+1]): stamps compressed to 1 ms steps would hide cpu0's counters stopping after record 1. Stale, never met
    let mut s = stamped();
    for (k, line) in s.iter_mut().enumerate() {
        line["host"]["stat_t"] = json!(k as f64 * 0.001);
        if k >= 2 {
            line["host"]["cpus"]["cpu0"]["busy"] = json!(80);
            line["host"]["cpus"]["cpu0"]["idle"] = json!(20);
        }
    }
    let doc = nodata(&s, "stat_t compressed, cpu0 frozen");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // PRESERVE (paired): stat_t inside each record's own stamps, as the sampler writes it, is met
    let (_, doc, _) = score(&run, &stamped());
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "stat_t between the record stamps: {}",
        doc["conditions"]["throttle"]
    );
    // check-gaps rec 2 (round 7): a falsy throttle_counts mid-run, with no count at the start, is stale too
    let mut s = samples();
    for line in &mut s {
        line["host"]["throttle_counts"] = json!({});
    }
    s[5]["host"]["throttle_counts"] = json!([]);
    malformed(&s, "throttle_counts [] mid-run", "host.throttle_counts");
    // check-security T6d (round 7): a mid-run CPU with a null field and no `unavailable` entry is stale, never
    // skipped; and an `unavailable` that is not a mapping hides which source was unreadable: stale
    let mut s = samples();
    s[4]["host"]["cpus"]["cpu3"] =
        json!({"cur_khz": null, "max_khz": 3_000_000, "busy": 400, "idle": 100});
    let doc = nodata(&s, "a null CPU field with no unavailable entry");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    let mut s = samples();
    s[4]["host"]["unavailable"] = json!("cpus.cpu0.busy");
    malformed(&s, "unavailable that is not a mapping", "host.unavailable");
    // check-gaps G-1 / check-your-work M1 / check-security LOW-1 (round 8): the start record gets the same checks: a
    // start count "5" with 9 in every later record would make 9 the baseline and hide the growth; a start cpufreq
    // field "x" and a null start cooling cur with no `unavailable` entry would drop the source unseen. Each stale
    let mut s = samples();
    s[0]["host"]["throttle_counts"]["cpu0"]["core_throttle_count"] = json!("5");
    for line in &mut s[1..] {
        line["host"]["throttle_counts"]["cpu0"]["core_throttle_count"] = json!(9);
    }
    malformed(
        &s,
        "a start count \"5\", 9 afterwards",
        "throttle_counts.cpu0.core_throttle_count",
    );
    let mut s = samples();
    s[0]["host"]["cpus"]["cpu0"]["cur_khz"] = json!("x");
    malformed(&s, "a start cpufreq field \"x\"", "cpus.cpu0.cur_khz");
    let mut s = samples();
    s[0]["host"]["cooling"]["cooling_device0"]["cur"] = Value::Null;
    let doc = nodata(&s, "a null start cooling cur with no unavailable entry");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-gaps G-2 / check-your-work L1 (round 8): the start record is searched for signals too: a cooling device
    // active at the start and idle afterwards throttles the run
    let mut s = samples();
    s[0]["host"]["cooling"]["cooling_device0"]["cur"] = json!(2);
    let doc = nodata(&s, "a cooling device active in the start record");
    assert_eq!(doc["throttled"], true);
    // check-security LOW-2 (round 8): a negative value or a zero maximum is malformed, never a reading: a cooling
    // cur of -1, and a busy CPU at 1 000 000 kHz of a max_khz of -1 or 0 (no "below its maximum"). Since round 11
    // (check-your-work CYW-R11-1, check-gaps G11-1) a negative integer anywhere in a record is outside u64: the
    // samples are not scored (exit 3), stricter than the round-8 stale; a zero max_khz is in range and stays stale
    let mut s = samples();
    s[5]["host"]["cooling"]["cooling_device0"]["cur"] = json!(-1);
    let (rc, _, err) = score(&run, &s);
    assert_eq!(rc, 3, "a cooling cur of -1: {err}");
    for max in [-1, 0] {
        let mut s = samples();
        for line in &mut s[1..] {
            let t = line["t"].as_f64().unwrap() as u64;
            line["host"]["cpus"]["cpu3"] =
                json!({"cur_khz": 1_000_000, "max_khz": max, "busy": 90 * t, "idle": 10 * t});
        }
        if max < 0 {
            let (rc, _, err) = score(&run, &s);
            assert_eq!(rc, 3, "a busy CPU with max_khz {max}: {err}");
        } else {
            let doc = nodata(&s, &format!("a busy CPU with max_khz {max}"));
            assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
        }
    }
    // check-security INFO-4 (round 8): busy + idle cannot advance faster than the tick: a mid-run cpu3 busy 90 a
    // second below its maximum, its idle jumping by 10 000 a second (diluting it to under 1 % busy), is stale
    let mut s = samples();
    for line in &mut s[1..] {
        let t = line["t"].as_f64().unwrap() as u64;
        line["host"]["cpus"]["cpu3"] =
            json!({"cur_khz": 1_000_000, "max_khz": 3_000_000, "busy": 90 * t, "idle": 10_000 * t});
    }
    let doc = nodata(&s, "idle faster than the tick");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-your-work L2 (round 8): the upper bound alone (stat_t[i] < t[i+1]): stamps stretched to 100 s a record
    // would widen the tick-rate window and pass cpu3's impossible idle jump (above) as a reading. Stale, never met
    let mut s = samples();
    for (k, line) in s.iter_mut().enumerate() {
        line["host"]["stat_t"] = json!(100.0 * k as f64);
        if k > 0 {
            let t = k as u64;
            line["host"]["cpus"]["cpu3"] = json!(
                {"cur_khz": 1_000_000, "max_khz": 3_000_000, "busy": 90 * t, "idle": 10_000 * t});
        }
    }
    let doc = nodata(&s, "stat_t stretched past the next record's stamp");
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    // check-your-work CYW-R9-1 / check-security SEC-1 / check-gaps F-2 (round 9): idle jiffies the clock does not allow
    // cannot dilute a busy CPU below its maximum. Within the tick-rate tolerance (160 a second here) the busy fraction
    // is taken over at most USER_HZ (100) jiffies a second of stamps: 80 busy is 0.80, a signal, never met. For a CPU
    // only seen mid-run (cpu3) and for the start source cpu0
    for c in ["cpu3", "cpu0"] {
        let mut s = samples();
        for line in &mut s[1..] {
            let t = line["t"].as_f64().unwrap() as u64;
            line["host"]["cpus"][c] =
                json!({"cur_khz": 2_000_000, "max_khz": 3_000_000, "busy": 80 * t, "idle": 80 * t});
        }
        let doc = nodata(&s, &format!("{c} at 80 busy + 80 idle a second"));
        assert_eq!(doc["throttled"], true, "{c}");
    }
    // ... and in the run's last, unjudged span: cpu0 at its maximum with 75 busy + 85 idle a second (160, within the
    // tolerance), then an end record 0.05 s after the last sample, below its maximum with 4 busy + 1 idle. Taken
    // together with the last judged span that is 79 of 165 jiffies (0.48), but only 105 jiffies fit in 1.05 s: 0.75,
    // stale. PRESERVE (paired): the same tail at the maximum, met. (cpu1 is dropped: its 1 s fixture rate would make
    // the 0.05 s tail stale on its own)
    let clock_tail = |end_khz: u64| {
        let mut s = samples();
        for (k, line) in s.iter_mut().enumerate() {
            let k = k.min(END - 1) as u64;
            let (b, i, cur) = if line["kind"] == "end" {
                (75 * k + 4, 85 * k + 1, end_khz)
            } else {
                (75 * k, 85 * k, 3_000_000)
            };
            line["host"]["cpus"] =
                json!({"cpu0": {"cur_khz": cur, "max_khz": 3_000_000, "busy": b, "idle": i}});
        }
        // the end record's /proc/stat stamp moves with its own (#672 round 18: every test that edits a `t` sets its
        // `stat_t`, as the sampler stamps each read after its record)
        s[END]["t"] = json!((END - 1) as f64 + 0.05);
        s[END]["host"]["stat_t"] = json!((END - 1) as f64 + 0.05);
        s
    };
    let doc = nodata(
        &clock_tail(2_000_000),
        "a busy tail with idle the clock does not allow",
    );
    assert_eq!(doc["conditions"]["throttle"]["reason"], "source-stale");
    let (rc, doc, err) = score(&run, &clock_tail(3_000_000));
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "the same tail at its maximum: {}",
        doc["conditions"]["throttle"]
    );
    // check-gaps F-3 (round 9): the tick-rate bound itself, 150 a second plus 10, on a CPU at its maximum (no
    // signal): 160 jiffies in a 1 s span is a reading (met), 161 is stale
    for (idle, want) in [(150, "met"), (151, "NoData")] {
        let mut s = samples();
        for line in &mut s[1..] {
            let t = line["t"].as_f64().unwrap() as u64;
            let cpu = json!({"cur_khz": 3_000_000, "max_khz": 3_000_000, "busy": 10 * t, "idle": idle * t});
            line["host"]["cpus"]["cpu3"] = cpu;
        }
        let (rc, doc, err) = score(&run, &s);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            status(&doc, "throttle"),
            want,
            "{} jiffies a second: {}",
            10 + idle,
            doc["conditions"]["throttle"]
        );
    }
    // check-security SEC-2 / check-gaps F-1 (round 9): the end record's stat_t is bound too, within the profile's
    // max_gap_s (5 s) of its own stamp; a later one would widen the last span without limit. 6 s after: stale.
    // PRESERVE (paired): 0.5 s after, met
    for (lag, want) in [(6.0, "NoData"), (0.5, "met")] {
        let mut s = stamped();
        let t = s[END]["t"].as_f64().unwrap();
        s[END]["host"]["stat_t"] = json!(t + lag);
        let (rc, doc, err) = score(&run, &s);
        assert_eq!(rc, 0, "{err}");
        assert_eq!(
            status(&doc, "throttle"),
            want,
            "end stat_t {lag} s after its stamp: {}",
            doc["conditions"]["throttle"]
        );
    }
    // PRESERVE (paired): the base fixture's idle cpu1 sits below its maximum, cpu0 is busy at its maximum and every
    // cur_state is 0: met
    let (_, doc, _) = score(&run, &samples());
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "{}",
        doc["conditions"]["throttle"]
    );
    assert_eq!(doc["throttled"], false);
    std::fs::remove_dir_all(&d).unwrap();
}

/// A child process killed and reaped when the guard drops, also when a test panics first (check-your-work).
struct KillOnDrop(std::process::Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Sets its flag when dropped, so a helper thread polling it stops also when a test panics first.
struct StopOnDrop(Arc<AtomicBool>);

impl Drop for StopOnDrop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

fn write_exec(path: &Path, body: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, body).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// The sampler on a fake cgroup tree with one live process, a fake systemctl, sysfs and /proc/stat: per-unit fields,
/// unreadable files `null` with a reason, the phase file and the stop file, then the scorer reads its output. A
/// test-only override needs FIT_TEST; a stale heartbeat ends the run as NO DATA.
#[test]
fn the_sampler_records_units_host_and_throttle_sources() {
    let d = scratch("sampler");
    let cg = d.join("cg/nvstx.slice/lb");
    std::fs::create_dir_all(&cg).unwrap();
    let stub = KillOnDrop(
        Command::new("sleep")
            .arg("60")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    assert!(
        Path::new(&format!("/proc/{}/status", stub.0.id())).exists(),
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
        ("cgroup.procs", format!("{}\n", stub.0.id())),
    ] {
        std::fs::write(cg.join(f), body).unwrap();
    }
    // a second cgroup whose io.stat carries a token that is not key=decimal: no partial sum (M4)
    let bad = d.join("cg/nvstx.slice/agent");
    std::fs::create_dir_all(&bad).unwrap();
    std::fs::write(bad.join("io.stat"), "259:0 rbytes=10 wbytes=2x0\n").unwrap();
    std::fs::write(bad.join("cpu.stat"), "nr_throttled 0\n").unwrap();
    std::fs::write(
        d.join("meminfo"),
        "MemTotal: 8000000 kB\nMemAvailable: 4000000 kB\n",
    )
    .unwrap();
    std::fs::write(d.join("vmstat"), "oom_kill 0\n").unwrap();
    std::fs::write(
        d.join("stat"),
        // guest 5 and guest_nice 1 are already counted in user and nice (proc(5)): busy stays 20 (check-gaps F-8,
        // round 9)
        "cpu  10 0 10 80 0 0 0 0 5 1\ncpu0 10 0 10 80 0 0 0 0 5 1\n",
    )
    .unwrap();
    let sys = d.join("sys");
    let cpufreq = sys.join("devices/system/cpu/cpu0/cpufreq");
    std::fs::create_dir_all(&cpufreq).unwrap();
    std::fs::write(cpufreq.join("scaling_cur_freq"), "3000000\n").unwrap();
    std::fs::write(cpufreq.join("scaling_max_freq"), "3000000\n").unwrap();
    // check-your-work A-3 (round 3): an `online` that reads 1 is online, as cpu1..N have on a real host
    std::fs::write(sys.join("devices/system/cpu/cpu0/online"), "1\n").unwrap();
    // cpu1 is offline (its `online` reads 0; /proc/stat does not list it): no source, never "unreadable"
    let off = sys.join("devices/system/cpu/cpu1");
    std::fs::create_dir_all(off.join("cpufreq")).unwrap();
    std::fs::write(off.join("online"), "0\n").unwrap();
    let cool = sys.join("class/thermal/cooling_device0");
    std::fs::create_dir_all(&cool).unwrap();
    std::fs::write(cool.join("cur_state"), "0\n").unwrap();
    std::fs::write(cool.join("max_state"), "3\n").unwrap();
    // a fake systemctl: the unit is the last argument
    write_exec(
        &d.join("systemctl"),
        "#!/bin/sh\nfor a; do u=$a; done\ncase $u in\n\
         nv-stx-lb.service) cg=/nvstx.slice/lb;;\nnv-stx-agent.service) cg=/nvstx.slice/agent;;\n\
         *) echo LoadState=not-found; echo ActiveState=inactive; echo InvocationID=; echo NRestarts=0; exit 0;;\nesac\n\
         echo LoadState=loaded\necho ActiveState=active\necho InvocationID=inv-$u\necho NRestarts=0\n\
         echo IPAccounting=yes\necho IPIngressBytes=100\necho IPEgressBytes=200\necho ControlGroup=$cg\n",
    );
    std::fs::write(d.join("hb"), "").unwrap();
    let mut run = run_def(&d.join("hb"));
    // lb's cgroup is written with a leading slash, as its ControlGroup reads: it is still under the cgroup root
    // (check-your-work)
    run["units"] = json!([
        {"name": "lb", "cgroup": "/nvstx.slice/lb", "group": "role", "systemd_unit": "nv-stx-lb.service"},
        {"name": "agent", "cgroup": "nvstx.slice/agent", "group": "core", "systemd_unit": "nv-stx-agent.service"},
        {"name": "storage", "cgroup": "nvstx.slice/missing", "group": "role",
         "systemd_unit": "nv-stx-storage.service"}]);
    run["disks"] = json!([{"path": d.display().to_string(), "floor_bytes": 1}]);
    let run_text = run.to_string();
    std::fs::write(d.join("run.json"), &run_text).unwrap();
    let out = d.join("s.jsonl").display().to_string();
    let p = |n: &str| d.join(n).display().to_string();
    let base = vec![
        "sample".to_owned(),
        "--run-def".to_owned(),
        p("run.json"),
        "--out".to_owned(),
        out.clone(),
        "--interval-s".to_owned(),
        "0.2".to_owned(),
        "--phase-file".to_owned(),
        p("phase"),
        "--stop-file".to_owned(),
        p("stop"),
    ];
    let overrides = [
        ("--cgroup-root", p("cg")),
        ("--meminfo", p("meminfo")),
        ("--vmstat", p("vmstat")),
        ("--systemctl", p("systemctl")),
        ("--sysfs-root", p("sys")),
        ("--proc-stat", p("stat")),
    ];
    let mut all = base.clone();
    for (k, v) in &overrides {
        all.extend([(*k).to_owned(), v.clone()]);
    }
    all.extend(["--duration-s".to_owned(), "20".to_owned()]);
    let all: Vec<&str> = all.iter().map(String::as_str).collect();
    // DENY: each test-only override without FIT_TEST, refused for that reason (check-security)
    for (k, v) in &overrides {
        let mut a = base.clone();
        a.extend([(*k).to_owned(), v.clone()]);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let (rc, _, err) = fit(&a, &[]);
        assert_eq!(rc, 2, "{k}: {err}");
        assert!(
            err.contains(&format!("{k} is a test-only override")),
            "{k}: {err}"
        );
    }
    // DENY (check-gaps F-4, round 9): argparse's float() takes "nan" and "inf", which pass `<= 0`: refused, exit 2
    for (k, v) in [
        ("--interval-s", "nan"),
        ("--interval-s", "inf"),
        ("--duration-s", "nan"),
    ] {
        let mut a = base.clone();
        a.extend([k.to_owned(), v.to_owned()]);
        let a: Vec<&str> = a.iter().map(String::as_str).collect();
        let (rc, _, err) = fit(&a, &[]);
        assert_eq!(rc, 2, "{k} {v}: {err}");
        assert!(err.contains(k), "{k} {v}: {err}");
    }
    // PRESERVE: with FIT_TEST, the driver labels a phase, changes it mid-run, then ends the run by creating the stop
    // file
    std::fs::write(d.join("phase"), "matrix\n").unwrap();
    // killed and reaped if the test panics before the stop file ends it (check-your-work round 7)
    let mut child = KillOnDrop(fit_cmd(&all, &[("FIT_TEST", "1")]).spawn().unwrap());
    // the stub /proc/stat advances at a live host's 100 jiffies a second (30 % busy) until the sampler exits, so
    // cpu0 gets judged intervals (a start cpufreq source never judged is NoData: check-security MED-1, #672 round 3)
    // and no span reads as stopped counters (check-your-work round 5 advisory 5: the 2 s rule). Renamed into place,
    // so no sample reads half a file. It advances in 2-jiffy steps every 20 ms, as a tick does, never in bursts: the
    // sampler's "faster than the tick" rule (fit.py, 150 jiffies/s + 10 slack) allows one step in any span and k steps
    // in (k-1) x 20 ms with over 50 ms of stamp jitter to spare. The former 30-jiffy step every 0.3 s tripped it on a
    // loaded train host (30 jiffies in a 0.13 s span, train-20261107T013402Z). The rule's own deny test is
    // `idle faster than the tick` above.
    let done = Arc::new(AtomicBool::new(false));
    // set on every exit from this scope, a panic included (check-your-work round 6 A2)
    let _stop = StopOnDrop(Arc::clone(&done));
    let ticker = {
        let (done, dir, out) = (Arc::clone(&done), d.clone(), out.clone());
        std::thread::spawn(move || {
            // the first sample keeps the stub's first counters (asserted below): advance only once it is written
            let begun = Instant::now();
            while !done.load(Ordering::Relaxed)
                && begun.elapsed() < Duration::from_secs(20)
                && std::fs::read_to_string(&out).map_or(0, |t| t.lines().count()) < 2
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            let mut n: u64 = 0;
            while !done.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
                n += 1;
                // after n steps, 2n jiffies more, 30 % of them busy (whole jiffies, busy rounded down)
                let busy = 3 * n / 5;
                let line = format!("{} 0 10 {} 0 0 0 0 0 0", 10 + busy, 80 + 2 * n - busy);
                std::fs::write(dir.join("stat.new"), format!("cpu  {line}\ncpu0 {line}\n"))
                    .unwrap();
                std::fs::rename(dir.join("stat.new"), dir.join("stat")).unwrap();
            }
        })
    };
    std::thread::sleep(Duration::from_millis(1200));
    std::fs::write(d.join("phase"), "big-put\n").unwrap();
    std::thread::sleep(Duration::from_millis(1200));
    std::fs::write(d.join("stop"), "").unwrap();
    let t0 = Instant::now();
    let rc = loop {
        if let Some(st) = child.0.try_wait().unwrap() {
            break st.code();
        }
        if t0.elapsed() > Duration::from_secs(30) {
            let _ = child.0.kill();
            panic!("NO DATA: the sampler did not stop on the stop file");
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    done.store(true, Ordering::Relaxed);
    ticker.join().unwrap();
    assert_eq!(rc, Some(0));
    let lines: Vec<Value> = std::fs::read_to_string(&out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let start = &lines[0];
    assert_eq!(start["schema"], "nv-stx.dev0.fit-samples.v1");
    assert_eq!(
        start["run_definition_sha256"],
        json!(sha256_hex(run_text.as_bytes()))
    );
    assert_eq!(
        start["fit_py_sha256"],
        json!(sha256_hex(
            &std::fs::read(bench().join("dev0-fit/fit.py")).unwrap()
        ))
    );
    assert_eq!(start["systemd"]["lb"]["LoadState"], "loaded");
    assert_eq!(start["systemd"]["lb"]["ControlGroup"], "/nvstx.slice/lb");
    assert_eq!(start["systemd"]["storage"]["LoadState"], "not-found");
    // the start record says how the samples were taken (check-security)
    assert_eq!(start["test_overrides"], true);
    assert_eq!(start["cgroup_root"], json!(p("cg")));
    let end = lines.last().unwrap();
    assert_eq!(end["kind"], "end");
    assert_eq!(end["reason"], "stop file");
    let ss: Vec<&Value> = lines.iter().filter(|l| l["kind"] == "sample").collect();
    assert!(ss.len() >= 5, "{} samples", ss.len());
    let phases: Vec<&str> = ss.iter().map(|s| s["phase"].as_str().unwrap()).collect();
    assert_eq!(phases[0], "matrix", "{phases:?}");
    assert_eq!(*phases.last().unwrap(), "big-put", "{phases:?}");
    let lb = &ss[0]["units"]["lb"];
    assert_eq!(lb["cpu_usage_usec"], 5000);
    assert_eq!(lb["memory_max"], "max");
    assert_eq!(lb["io_wbytes"], 20);
    assert!(lb["rss_bytes"].as_u64().unwrap() > 0, "{lb}");
    assert!(lb["pinned_bytes"].is_u64(), "{lb}");
    assert_eq!(ss[0]["host"]["mem_available"], 4_000_000u64 * 1024);
    assert_eq!(ss[0]["host"]["cpus"]["cpu0"]["cur_khz"], 3_000_000);
    assert_eq!(ss[0]["host"]["cpus"]["cpu0"]["busy"], 20);
    assert_eq!(ss[0]["host"]["cpus"]["cpu0"]["idle"], 80);
    assert_eq!(ss[0]["host"]["cooling"]["cooling_device0"]["max"], 3);
    assert!(
        ss[0]["host"]["cpus"].get("cpu1").is_none(),
        "an offline CPU is no source: {}",
        ss[0]["host"]
    );
    // an absent cgroup is null with the reason, never 0
    let st = &ss[0]["units"]["storage"];
    assert!(st["memory_current"].is_null(), "{st}");
    assert_eq!(st["unavailable"]["memory_current"], "missing");
    // M4 (#666's parse_io_wbytes): a wbytes value that is not decimal gives no partial sum, with its reason; the
    // readable rbytes of the same file keeps its sum; a cpu.stat without usage_usec says so
    let ag = &ss[0]["units"]["agent"];
    assert!(ag["io_wbytes"].is_null(), "{ag}");
    assert_eq!(ag["unavailable"]["io_wbytes"], "not-decimal");
    assert_eq!(ag["io_rbytes"], 10, "{ag}");
    assert_eq!(ag["unavailable"]["cpu_usage_usec"], "key-missing");
    // the scorer reads the sampler's own output
    let (rc, doc, err) = fit(&["score", &p("run.json"), &out], &[]);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(status(&doc, "memory_max:lb"), "unavailable");
    assert_eq!(status(&doc, "restart:lb"), "met", "{}", doc["conditions"]);
    assert_eq!(status(&doc, "restart:storage"), "NoData");
    assert_eq!(
        status(&doc, "throttle"),
        "met",
        "{}",
        doc["conditions"]["throttle"]
    );
    assert_eq!(status(&doc, "phase_coverage"), "NoData");
    assert_eq!(
        doc["conditions"]["phase_coverage"]["end_reason"],
        "stop file"
    );
    assert_eq!(status(&doc, "sample_origin"), "NoData");
    assert_eq!(doc["verdict"], "NoData");
    // M2: a stop file that already exists at the start gives no samples, which the scorer reads as NoData
    let (rc, _, err) = fit(&all, &[("FIT_TEST", "1")]);
    assert_eq!(rc, 0, "{err}");
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(!text.contains("\"kind\": \"sample\""), "{text}");
    assert!(text.contains("\"reason\": \"stop file\""), "{text}");
    let (_, doc, _) = fit(&["score", &p("run.json"), &out], &[]);
    assert_eq!(status(&doc, "sampling"), "NoData");
    assert_eq!(status(&doc, "phase_coverage"), "NoData");
    std::fs::remove_file(d.join("stop")).unwrap();
    // check-security LOW-2: an online CPU (no `online` file reading 0) with cpufreq that /proc/stat does not list is
    // unreadable at the start, never taken for offline: throttle NoData; the offline cpu1 above is the PRESERVE
    let on = sys.join("devices/system/cpu/cpu2/cpufreq");
    std::fs::create_dir_all(&on).unwrap();
    std::fs::write(on.join("scaling_cur_freq"), "3000000\n").unwrap();
    std::fs::write(on.join("scaling_max_freq"), "3000000\n").unwrap();
    let mut short: Vec<&str> = all.clone();
    short.extend(["--duration-s", "0.6"]);
    let (rc, _, err) = fit(&short, &[("FIT_TEST", "1")]);
    assert_eq!(rc, 0, "{err}");
    let (_, doc, _) = fit(&["score", &p("run.json"), &out], &[]);
    assert_eq!(
        doc["conditions"]["throttle"]["reason"], "source-unreadable-at-start",
        "{}",
        doc["conditions"]["throttle"]
    );
    std::fs::remove_dir_all(sys.join("devices/system/cpu/cpu2")).unwrap();
    // DENY: a heartbeat last touched in 2001 ends the run at once as NO DATA
    let hb = std::fs::File::create(d.join("hb")).unwrap();
    hb.set_modified(std::time::UNIX_EPOCH + Duration::from_secs(1_000_000_000))
        .unwrap();
    drop(hb);
    let (rc, _, _) = fit(&all, &[("FIT_TEST", "1")]);
    assert_eq!(rc, 3);
    let text = std::fs::read_to_string(&out).unwrap();
    assert!(text.contains("\"reason\": \"heartbeat"), "{text}");
    drop(stub);
    std::fs::remove_dir_all(&d).unwrap();
}

/// check-security LOW-A / check-your-work round 5 advisory 1: the start record is stamped after the unit reads, just
/// before its host read, so a slow systemctl is never read by the throttle check's 2 s rule as /proc/stat counters
/// that stopped. Four units at 0.5 s a read: the first sample follows the start stamp by well under 1 s.
#[test]
fn the_start_stamp_follows_the_unit_reads() {
    let d = scratch("slow-systemctl");
    std::fs::create_dir_all(d.join("cg")).unwrap();
    std::fs::create_dir_all(d.join("sys")).unwrap();
    std::fs::write(d.join("meminfo"), "MemAvailable: 4000000 kB\n").unwrap();
    std::fs::write(d.join("vmstat"), "oom_kill 0\n").unwrap();
    std::fs::write(
        d.join("stat"),
        "cpu  10 0 10 80 0 0 0 0 0 0\ncpu0 10 0 10 80 0 0 0 0 0 0\n",
    )
    .unwrap();
    write_exec(
        &d.join("systemctl"),
        "#!/bin/sh\nsleep 0.5\necho LoadState=not-found\necho ActiveState=inactive\necho InvocationID=\n\
         echo NRestarts=0\n",
    );
    std::fs::write(d.join("hb"), "").unwrap();
    let mut run = run_def(&d.join("hb"));
    run["disks"] = json!([{"path": d.display().to_string(), "floor_bytes": 1}]);
    std::fs::write(d.join("run.json"), run.to_string()).unwrap();
    let p = |n: &str| d.join(n).display().to_string();
    let (rc, _, err) = fit(
        &[
            "sample",
            "--run-def",
            &p("run.json"),
            "--out",
            &p("s.jsonl"),
            "--cgroup-root",
            &p("cg"),
            "--meminfo",
            &p("meminfo"),
            "--vmstat",
            &p("vmstat"),
            "--systemctl",
            &p("systemctl"),
            "--sysfs-root",
            &p("sys"),
            "--proc-stat",
            &p("stat"),
            "--duration-s",
            "1",
        ],
        &[("FIT_TEST", "1")],
    );
    assert_eq!(rc, 0, "{err}");
    let lines: Vec<Value> = std::fs::read_to_string(d.join("s.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines[0]["kind"], "start");
    assert_eq!(lines[1]["kind"], "sample", "{}", lines[1]);
    let gap = lines[1]["t"].as_f64().unwrap() - lines[0]["t"].as_f64().unwrap();
    assert!(
        gap < 1.0,
        "the start stamp precedes the 2 s of unit reads: {gap:.2} s to the first sample"
    );
    std::fs::remove_dir_all(&d).unwrap();
}

/// check-your-work round 6 A1: a host read that stalls before the /proc/stat read (here the start record's meminfo, a
/// FIFO the test answers after 3.5 s) is never read as stopped counters: the 2 s rule measures against the stamp of
/// the /proc/stat read itself. The live /proc/stat, cpu0's fake cpufreq at its maximum: throttle met.
#[test]
fn a_stalled_host_read_is_not_stopped_counters() {
    use std::io::Write as _;
    assert!(
        Path::new("/proc/stat").exists(),
        "NO DATA: this host has no /proc/stat"
    );
    let d = scratch("stalled-read");
    std::fs::create_dir_all(d.join("cg")).unwrap();
    let cpufreq = d.join("sys/devices/system/cpu/cpu0/cpufreq");
    std::fs::create_dir_all(&cpufreq).unwrap();
    std::fs::write(cpufreq.join("scaling_cur_freq"), "3000000\n").unwrap();
    std::fs::write(cpufreq.join("scaling_max_freq"), "3000000\n").unwrap();
    std::fs::write(d.join("vmstat"), "oom_kill 0\n").unwrap();
    let fifo = d.join("meminfo");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success(), "NO DATA: mkfifo failed");
    write_exec(
        &d.join("systemctl"),
        "#!/bin/sh\necho LoadState=not-found\necho ActiveState=inactive\necho InvocationID=\necho NRestarts=0\n",
    );
    std::fs::write(d.join("hb"), "").unwrap();
    let mut run = run_def(&d.join("hb"));
    run["disks"] = json!([{"path": d.display().to_string(), "floor_bytes": 1}]);
    std::fs::write(d.join("run.json"), run.to_string()).unwrap();
    // the first meminfo read waits 3.5 s for a writer (1.5 s over the 2 s rule, so a slow start on a loaded builder
    // still stalls past it: check-your-work round 7), every later one is answered at once. The feeder is never
    // joined: once the sampler has exited, its last open() waits for a reader that never comes, and the test process
    // ends it
    let done = Arc::new(AtomicBool::new(false));
    let _stop = StopOnDrop(Arc::clone(&done));
    {
        let (done, fifo) = (Arc::clone(&done), fifo.clone());
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(3500));
            while !done.load(Ordering::Relaxed) {
                if let Ok(mut f) = std::fs::OpenOptions::new().write(true).open(&fifo) {
                    let _ = f.write_all(b"MemAvailable: 4000000 kB\n");
                }
            }
        });
    }
    let p = |n: &str| d.join(n).display().to_string();
    let (rc, _, err) = fit(
        &[
            "sample",
            "--run-def",
            &p("run.json"),
            "--out",
            &p("s.jsonl"),
            "--cgroup-root",
            &p("cg"),
            "--meminfo",
            &p("meminfo"),
            "--vmstat",
            &p("vmstat"),
            "--systemctl",
            &p("systemctl"),
            "--sysfs-root",
            &p("sys"),
            "--proc-stat",
            "/proc/stat",
            "--duration-s",
            "5",
        ],
        &[("FIT_TEST", "1")],
    );
    done.store(true, Ordering::Relaxed);
    assert_eq!(rc, 0, "{err}");
    let lines: Vec<Value> = std::fs::read_to_string(d.join("s.jsonl"))
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let gap = lines[1]["t"].as_f64().unwrap() - lines[0]["t"].as_f64().unwrap();
    assert!(
        gap > 2.0,
        "NO DATA: the start record's read did not stall ({gap:.2} s)"
    );
    let (_, doc, _) = fit(&["score", &p("run.json"), &p("s.jsonl")], &[]);
    assert_eq!(
        doc["conditions"]["throttle"]["status"], "met",
        "a 3.5 s stall before the /proc/stat read: {}",
        doc["conditions"]["throttle"]
    );
    std::fs::remove_dir_all(&d).unwrap();
}
