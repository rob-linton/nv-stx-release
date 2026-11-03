//! WP-D0-20 task 5 (MASTER_PLAN S1.20): the enrolled profiles, `tests/benchmarks/dev0-footprint/enrolled.py` (the
//! enrolled half of CT-CON-12; SEAM-19 §3.23; SEAM-23's channel footprint). Lane nv-stx2, 3 November 2026.
//! - **PRESERVE:** a 600 s window at a 30 s heartbeat has a 20 × 4 KiB envelope, and exactly 81 920 bytes is within;
//!   a flagged renewal adds 16 KiB; the profile figures are reported and never scored against the idle budgets.
//! - **DENY:** 81 921 bytes exceeds the declared envelope; a window without a network source is `unavailable`, never
//!   within; a `packets` unit and a heartbeat outside 10-120 s are refused; a background window is NoData and kept;
//!   enabled-empty windows are ignored here (footprint.py score owns them).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;

fn score(run: &Value, windows: &Value) -> (i32, Value, String) {
    let d = std::env::temp_dir().join(format!("d0-en-{}-{}", std::process::id(), rand_id()));
    std::fs::create_dir_all(&d).unwrap();
    let (r, w) = (d.join("run.json"), d.join("w.json"));
    std::fs::write(&r, run.to_string()).unwrap();
    std::fs::write(&w, windows.to_string()).unwrap();
    let o = Command::new("python3")
        .args(["-I", "-B"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("../benchmarks/dev0-footprint/enrolled.py"))
        .args(["score", r.to_str().unwrap(), w.to_str().unwrap()])
        .output()
        .expect("NO DATA: python3 does not run");
    std::fs::remove_dir_all(&d).unwrap();
    (
        o.status.code().unwrap_or(-1),
        serde_json::from_slice(&o.stdout).unwrap_or(Value::Null),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

fn rand_id() -> u64 {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::collections::hash_map::RandomState::new().build_hasher();
    h.write_u8(0);
    h.finish()
}

fn run() -> Value {
    json!({"network": {"unit": "bytes"}, "channel": {"heartbeat_s": 30, "bytes_per_heartbeat_max": 4096},
           "renewal": {"bytes_max": 16384},
           "background_thresholds": {"noncore_busy_s_per_s": 0.002, "steal_s_per_s": 0.0005}})
}

fn window(state: &str, bytes: Option<u64>, renewal: bool, noisy: bool) -> Value {
    let net = match bytes {
        Some(b) => json!({"value": b, "method": "network.source delta"}),
        None => json!({"unavailable": "no network observation source"}),
    };
    json!({"state": state, "status": "ok", "window_s": 600.0, "renewal_in_window": renewal,
           "noise": {"noncore_busy_s_per_s": if noisy { 0.01 } else { 0.0 }, "steal_s_per_s": 0.0},
           "metrics": {"network_packets": net, "cpu_s_per_s": {"value": 0.002},
                       "wakeups_per_s": {"value": 0.05}, "rss_bytes": {"value": 9_000_000},
                       "charge_bytes": {"value": 20_000_000}}})
}

#[test]
fn the_channel_is_judged_against_the_declared_envelope() {
    let ws = json!([
        window("enrolled-maintenance", Some(81_920), false, false),
        window("enrolled-maintenance", Some(81_921), false, false),
        window("enrolled-maintenance", Some(98_304), true, false),
        window("active-management", Some(1000), false, false),
        window("active-management", Some(2000), false, false)
    ]);
    let (rc, doc, err) = score(&run(), &ws);
    assert_eq!(rc, 0, "{err}");
    let em = &doc["profiles"]["enrolled-maintenance"];
    let v: Vec<&str> = em["windows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["channel"]["verdict"].as_str().unwrap())
        .collect();
    assert_eq!(
        v,
        [
            "within declared envelope",
            "exceeds declared envelope",
            "within declared envelope"
        ]
    );
    assert_eq!(em["windows"][0]["channel"]["envelope_bytes"], 81_920);
    assert_eq!(
        em["windows"][2]["channel"]["envelope_bytes"],
        81_920 + 16_384,
        "a flagged renewal adds its allowance"
    );
    assert_eq!(em["channel"], "exceeds declared envelope");
    // a partial heartbeat interval counts whole: 610 s at 30 s is 21 intervals (ceil), so 86 016 bytes is within
    let mut w = window("enrolled-maintenance", Some(86_016), false, false);
    w["window_s"] = json!(610.0);
    let (_, d2, _) = score(&run(), &json!([w]));
    assert_eq!(
        d2["profiles"]["enrolled-maintenance"]["windows"][0]["channel"]["verdict"],
        "within declared envelope"
    );
    assert_eq!(
        doc["profiles"]["active-management"]["channel"],
        "within declared envelope"
    );
    // the figures are reported, never scored against the idle (enabled-empty) budgets: 0.002 CPU-s/s is twice the
    // idle budget, and nothing here calls it a failure
    let cpu = &em["figures"]["cpu_s_per_s"];
    assert_eq!(cpu["scored_against_idle_budget"], false);
    assert!(cpu.get("verdict").is_none(), "{cpu}");
}

#[test]
fn an_enrolled_window_without_a_source_or_with_background_is_not_a_pass() {
    let ws = json!([
        window("enrolled-maintenance", None, false, false),
        window("enrolled-maintenance", Some(10), false, true),
        window("enabled-empty", Some(0), false, false)
    ]);
    let (rc, doc, err) = score(&run(), &ws);
    assert_eq!(rc, 0, "{err}");
    let em = &doc["profiles"]["enrolled-maintenance"];
    assert_eq!(em["windows"][0]["channel"]["verdict"], "unavailable");
    assert_eq!(em["windows"][1]["status"], "NoData", "background noise");
    assert_eq!(em["windows_nodata"], 1);
    assert_eq!(
        em["channel"], "unavailable",
        "no valid window with a source"
    );
    assert_eq!(doc["ignored_windows"], 1, "enabled-empty is footprint.py's");
}

#[test]
fn the_envelope_needs_bytes_and_a_heartbeat_in_range() {
    let mut r = run();
    r["network"]["unit"] = json!("packets");
    let (rc, _, err) = score(&r, &json!([]));
    assert_eq!(rc, 2, "{err}");
    for hb in [5, 121] {
        let mut r = run();
        r["channel"]["heartbeat_s"] = json!(hb);
        assert_eq!(score(&r, &json!([])).0, 2, "heartbeat {hb}");
    }
}
