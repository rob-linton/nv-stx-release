//! Tests of `tests/benchmarks/m0/card-window/t2-precheck.sh`, the read-only window pre-check that measures the
//! boot-NVMe T2 idle rate (operator decision, 1 November 2026, /blockers 13:28 "Relax the guard"). The script runs
//! with `bash` and stub `sudo`/`nvme` tools on `PATH`, whose T2 total time grows by a known step per read, so the
//! computed rate is checked against a value the test set, not against the script's own output.
#![allow(clippy::unwrap_used, clippy::expect_used)] // test code

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;

fn script() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/m0/card-window/t2-precheck.sh")
}

fn tool(dir: &Path, name: &str, body: &str) {
    let p = dir.join(name);
    std::fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755)).unwrap();
}

/// Stubs whose `thm_temp2_total_time` grows by `step` on each read; returns the stub directory.
fn stubs(name: &str, step: u64, nvme_ok: bool) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("nvstx-t2pre-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    tool(&dir, "sudo", "shift; exec \"$@\"");
    let counter = dir.join("t2");
    let nvme = if nvme_ok {
        format!(
            "n=$(cat '{c}' 2>/dev/null || echo 293500); echo $((n+{step})) > '{c}'\n\
             echo \"{{\\\"critical_warning\\\":0,\\\"warning_temp_time\\\":578,\\\"critical_comp_time\\\":0,\
             \\\"thm_temp1_trans_count\\\":88484,\\\"thm_temp2_trans_count\\\":20951,\
             \\\"thm_temp1_total_time\\\":1066194,\\\"thm_temp2_total_time\\\":$n}}\"",
            c = counter.display()
        )
    } else {
        "exit 1".to_owned()
    };
    tool(&dir, "nvme", &nvme);
    dir
}

fn run(dir: &Path, gap_s: &str) -> (i32, String) {
    let path = format!("{}:{}", dir.display(), std::env::var("PATH").unwrap());
    let out = Command::new("bash")
        .arg(script())
        .env("PATH", path)
        .env("T2_PRECHECK_GAP_S", gap_s)
        .output()
        .unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

#[test]
fn the_idle_rate_is_the_t2_growth_over_the_measured_gap() {
    // T2 time grows 2 s between two reads 2 s apart: an idle rate of about 1.0 s/s.
    let dir = stubs("rate", 2, true);
    let (rc, out) = run(&dir, "2");
    assert_eq!(rc, 0, "{out}");
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["schema"], "nv-stx.m0.card-window.t2-precheck.v1");
    assert_eq!(v["t2_time"], serde_json::json!([293500, 293502]));
    let rate = v["idle_rate"].as_f64().unwrap();
    let dt = v["elapsed_s"].as_f64().unwrap();
    assert!((2.0..3.0).contains(&dt), "elapsed {dt}");
    assert!((rate - 2.0 / dt).abs() < 0.01, "rate {rate} over {dt} s");
    assert_eq!(v["transitions_changed"], false);
    // A steady counter gives a zero rate.
    let dir0 = stubs("zero", 0, true);
    let (rc, out) = run(&dir0, "1");
    assert_eq!(rc, 0);
    let v: serde_json::Value = serde_json::from_str(out.trim()).unwrap();
    assert_eq!(v["idle_rate"].as_f64().unwrap(), 0.0);
    std::fs::remove_dir_all(&dir).unwrap();
    std::fs::remove_dir_all(&dir0).unwrap();
}

#[test]
fn an_unreadable_smart_log_gives_no_rate() {
    let dir = stubs("fail", 1, false);
    let (rc, out) = run(&dir, "0");
    assert_eq!(rc, 3, "a failed read is no rate, never a zero rate: {out}");
    assert!(out.contains("\"error\""));
    assert!(!out.contains("idle_rate"));
    std::fs::remove_dir_all(&dir).unwrap();
}
