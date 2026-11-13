//! DCR-08 / WP-M0-20 t2 card half (lane nv-stx2, 13 November 2026): the card driver around `footprint.py`.
//! Expected results are worked out by hand from the stated rules, never taken from the tools' own output:
//! - an absent or dormant window with no core slice is a window (host noise, empty process set), its core counters
//!   `unavailable` with the state named, never 0; in enabled-empty a missing slice stays NO DATA (exit 3);
//! - a window says the profile it was sampled under, and `score` refuses windows of two profiles;
//! - `card/t2-card.sh selftest` drives the state machine on a fake card (absent = disable then `dpkg -r`, never purge);
//! - `card/gen-t2.py` writes one block of whole pairs in schedule order plus a restore plan, binding the run
//!   definition, and refuses a block outside the schedule or a run definition that is not `real-card`.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;

fn dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0-footprint")
}

fn scratch(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("d0-fp-card-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn run(prog: &str, args: &[&str]) -> (i32, String, String) {
    let out = Command::new(prog)
        .args(args)
        .output()
        .expect("NO DATA: the interpreter does not run");
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

fn sample(d: &Path, state: &str, profile: &str) -> (i32, Value, String) {
    let hb = d.join("hb");
    std::fs::write(&hb, b"").unwrap();
    let fp = dir().join("footprint.py");
    let cg = d.join("cg");
    std::fs::create_dir_all(&cg).unwrap();
    let (rc, out, err) = run(
        "python3",
        &[
            "-I",
            "-B",
            fp.to_str().unwrap(),
            "sample",
            "--slice",
            "nvstx.slice/nvstx-core.slice",
            "--cgroup-root",
            cg.to_str().unwrap(),
            "--window-s",
            "1",
            "--interval-s",
            "0.2",
            "--heartbeat",
            hb.to_str().unwrap(),
            "--heartbeat-timeout-s",
            "15",
            "--state",
            state,
            "--profile",
            profile,
        ],
    );
    (rc, serde_json::from_str(&out).unwrap_or(Value::Null), err)
}

#[test]
fn an_absent_or_dormant_window_needs_no_core_slice_but_enabled_empty_does() {
    let d = scratch("noslice");
    for state in ["absent", "dormant"] {
        let (rc, w, err) = sample(&d, state, "real-card");
        assert_eq!(rc, 0, "{state}: {err}");
        assert_eq!(w["profile"], "real-card");
        assert_eq!(w["state"], state);
        for k in ["cpu_s_per_s", "rss_bytes", "charge_bytes"] {
            assert!(
                w["metrics"][k].get("value").is_none(),
                "{state} {k} is never 0"
            );
            assert_eq!(
                w["metrics"][k]["unavailable"],
                format!("no core slice in state {state}")
            );
        }
        assert!(w["noise"]["host_busy_s_per_s"].is_number());
    }
    let (rc, _, err) = sample(&d, "enabled-empty", "real-card");
    assert_eq!(rc, 3, "enabled-empty with no slice is NO DATA: {err}");
    // the default profile is unchanged for the generic-host beds
    let (rc, w, err) = sample(&d, "dormant", "generic-host");
    assert_eq!(rc, 0, "{err}");
    assert_eq!(w["profile"], "generic-host");
}

#[test]
fn score_refuses_windows_from_two_profiles() {
    let d = scratch("mixed");
    let (_, a, _) = sample(&d, "dormant", "real-card");
    let (_, b, _) = sample(&d, "absent", "generic-host");
    let run_def = d.join("run.json");
    std::fs::write(
        &run_def,
        json!({"background_thresholds": {}, "workload_metrics": []}).to_string(),
    )
    .unwrap();
    let wins = d.join("w.json");
    let fp = dir().join("footprint.py");
    std::fs::write(&wins, json!([a.clone(), b]).to_string()).unwrap();
    let (rc, _, err) = run(
        "python3",
        &[
            "-I",
            "-B",
            fp.to_str().unwrap(),
            "score",
            run_def.to_str().unwrap(),
            wins.to_str().unwrap(),
        ],
    );
    assert_eq!(rc, 2, "{err}");
    assert!(err.contains("more than one profile"), "{err}");
    std::fs::write(&wins, json!([a]).to_string()).unwrap();
    let (rc, out, err) = run(
        "python3",
        &[
            "-I",
            "-B",
            fp.to_str().unwrap(),
            "score",
            run_def.to_str().unwrap(),
            wins.to_str().unwrap(),
        ],
    );
    assert_eq!(rc, 0, "{err}");
    let doc: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(doc["profile"], "real-card");
}

#[test]
fn the_card_script_selftest_passes() {
    let s = dir().join("card/t2-card.sh");
    let (rc, out, err) = run("bash", &[s.to_str().unwrap(), "selftest"]);
    assert_eq!(rc, 0, "{out}{err}");
    assert!(out.contains("T2 RESULT PASS selftest"), "{out}");
}

/// sha256 of a file, through python's hashlib (the crate has no hash dependency of its own).
fn sha(p: &Path) -> String {
    let (rc, out, err) = run(
        "python3",
        &[
            "-I",
            "-c",
            "import hashlib,sys;print(hashlib.sha256(open(sys.argv[1],'rb').read()).hexdigest())",
            p.to_str().unwrap(),
        ],
    );
    assert_eq!(rc, 0, "NO DATA: python3 hashlib: {err}");
    out.trim().to_string()
}

/// A fake card-guard dist and package-core output, as gen-t2.py checks them.
fn fakes(d: &Path, rev: &str) -> (PathBuf, PathBuf) {
    let cg = d.join("cg");
    std::fs::create_dir_all(&cg).unwrap();
    std::fs::write(cg.join("card-guard"), b"fake card-guard").unwrap();
    let rec = json!({"artifact": "card-guard", "target": "aarch64-unknown-linux-gnu", "source": {"dirty": false},
                     "binary": {"sha256": sha(&cg.join("card-guard"))}, "toolchain": {"rustc": "rustc 1.98.1"}});
    std::fs::write(cg.join("build-record.v1.json"), rec.to_string()).unwrap();
    let core = d.join("core");
    std::fs::create_dir_all(&core).unwrap();
    let deb = core.join("nv-stx-core_0.1.0_arm64.deb");
    std::fs::write(&deb, b"fake deb").unwrap();
    let pc = json!({"source_revision": rev, "deb": {"file": "nv-stx-core_0.1.0_arm64.deb", "sha256": sha(&deb)}});
    std::fs::write(core.join("package-core.json"), pc.to_string()).unwrap();
    (cg, core)
}

#[test]
fn gen_t2_writes_one_block_of_whole_pairs_then_a_restore() {
    let d = scratch("gen");
    let rev = "a".repeat(40);
    let (cg, core) = fakes(&d, &rev);
    let mut def: Value =
        serde_json::from_slice(&std::fs::read(dir().join("card/t2-run.v1.json")).unwrap()).unwrap();
    def["seed"] = json!(20261113);
    let run_def = d.join("t2-run.json");
    std::fs::write(&run_def, def.to_string()).unwrap();
    let out = d.join("plans");
    let gen_t2 = dir().join("card/gen-t2.py");
    let args = |block: &str| {
        vec![
            "-I".to_string(),
            "-B".to_string(),
            gen_t2.display().to_string(),
            "--card-guard-dir".into(),
            cg.display().to_string(),
            "--core-dir".into(),
            core.display().to_string(),
            "--source-revision".into(),
            rev.clone(),
            "--run-def".into(),
            run_def.display().to_string(),
            "--block".into(),
            block.to_string(),
            "--out".into(),
            out.display().to_string(),
        ]
    };
    let a: Vec<String> = args("2");
    let (rc, _, err) = run("python3", &a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(rc, 0, "{err}");
    let mut names: Vec<String> = std::fs::read_dir(&out)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    // block 2 of 2 pairs per block = pairs 2 and 3: 2 pairs x 3 states, then the restore
    assert_eq!(names.len(), 7, "{names:?}");
    let plans: Vec<Value> = names
        .iter()
        .map(|n| serde_json::from_slice(&std::fs::read(out.join(n)).unwrap()).unwrap())
        .collect();
    let labels: Vec<String> = plans[..6]
        .iter()
        .map(|p| p["guard"]["workload"][3].as_str().unwrap().to_string())
        .collect();
    assert!(
        labels[..3].iter().all(|l| l.starts_with("b2-p02-")),
        "{labels:?}"
    );
    assert!(
        labels[3..].iter().all(|l| l.starts_with("b2-p03-")),
        "{labels:?}"
    );
    let mut states: Vec<&str> = plans[..3]
        .iter()
        .map(|p| p["guard"]["workload"][2].as_str().unwrap())
        .collect();
    states.sort_unstable();
    assert_eq!(states, ["absent", "dormant", "enabled-empty"]);
    assert_eq!(
        plans[6]["guard"]["workload"],
        json!(["./t2-card.sh", "restore"])
    );
    for p in &plans {
        assert_eq!(p["guard"]["on_throttle"], "label");
        let names: Vec<&str> = p["artifacts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|x| x["name"].as_str().unwrap())
            .collect();
        assert!(
            names.contains(&"t2-run.json"),
            "the run definition is bound"
        );
        let bins = p["provenance"]["binaries"].as_array().unwrap();
        let run_bin = bins.iter().find(|b| b["name"] == "t2-run.json").unwrap();
        assert_eq!(run_bin["sha256"], sha(&run_def));
    }
    // a block outside 1..5, or a run definition that is not real-card: refused
    let a = args("6");
    assert_ne!(
        run("python3", &a.iter().map(String::as_str).collect::<Vec<_>>()).0,
        0
    );
    def["profile"] = json!("generic-host");
    std::fs::write(&run_def, def.to_string()).unwrap();
    let a = args("1");
    let (rc, _, err) = run("python3", &a.iter().map(String::as_str).collect::<Vec<_>>());
    assert_ne!(rc, 0);
    assert!(err.contains("not real-card"), "{err}");
}
