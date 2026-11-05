//! WP-D0-20 task 5 (MASTER_PLAN S1.20): the enrolled profiles, `tests/benchmarks/dev0-footprint/enrolled.py` (the
//! enrolled half of CT-CON-12; SEAM-19 §3.23; SEAM-23's channel footprint). Lane nv-stx2, 3 November 2026; reworked
//! after nv-stx3's SEAM-23 review of #526 (F1-F3 and the renewal count, then F5).
//! - **PRESERVE:**
//!   - F5: the envelope uses the heartbeat each window recorded from the card (10 s → 60 intervals, 120 s → 5), with
//!     or without a matching run-definition expectation;
//!   - a 600 s `enrolled-maintenance` window at a 30 s heartbeat has a 20 × 4 KiB envelope, and exactly 81 920 bytes is
//!     within;
//!   - 610 s counts 21 intervals;
//!   - each audited renewal adds 16 KiB;
//!   - a tighter run definition is honoured;
//!   - the figures are reported, never scored against the idle budgets.
//! - **DENY:**
//!   - F5: a run definition whose heartbeat disagrees with a window's recorded one is refused (exit 2), a window
//!     without a recorded heartbeat is `unavailable`, and a recorded value outside 10-120 s or without a source is
//!     refused;
//!   - 81 921 bytes exceeds;
//!   - F1: a window whose counter is in packets is `unavailable`, never within, whatever the run definition says;
//!   - F2: a run definition that loosens 4096 or 16384 is refused;
//!   - F3: `active-management` is never judged against the idle envelope;
//!   - no network source is `unavailable`;
//!   - a background window is NoData and kept;
//!   - a non-count renewal is refused;
//!   - a heartbeat outside 10-120 s is refused;
//!   - enabled-empty windows are ignored here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use serde_json::{Value, json};
use std::path::Path;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

static SEQ: AtomicUsize = AtomicUsize::new(0);

fn score(run: &Value, windows: &Value) -> (i32, Value, String) {
    let d = std::env::temp_dir().join(format!(
        "d0-en-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::SeqCst)
    ));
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

fn run() -> Value {
    json!({"channel": {"heartbeat_s": 30},
           "background_thresholds": {"noncore_busy_s_per_s": 0.002, "steal_s_per_s": 0.0005}})
}

fn window(state: &str, value: Option<u64>, unit: &str, renewals: u64, noisy: bool) -> Value {
    let net = match value {
        Some(b) => json!({"value": b, "method": "network.source delta", "unit": unit}),
        None => json!({"unavailable": "no network observation source", "unit": null}),
    };
    json!({"state": state, "label": "w", "status": "ok", "window_s": 600.0, "renewals_in_window": renewals,
           "channel_heartbeat": {"heartbeat_s": 30, "source": "agent effective config"},
           "noise": {"noncore_busy_s_per_s": if noisy { 0.01 } else { 0.0 }, "steal_s_per_s": 0.0},
           "metrics": {"network_packets": net, "cpu_s_per_s": {"value": 0.002},
                       "wakeups_per_s": {"value": 0.05}, "rss_bytes": {"value": 9_000_000},
                       "charge_bytes": {"value": 20_000_000}}})
}

fn verdicts(doc: &Value, profile: &str) -> Vec<String> {
    doc["profiles"][profile]["windows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|w| w["channel"]["verdict"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn the_channel_is_judged_against_the_declared_envelope() {
    let em = "enrolled-maintenance";
    let ws = json!([
        window(em, Some(81_920), "bytes", 0, false),
        window(em, Some(81_921), "bytes", 0, false),
        window(em, Some(81_920 + 2 * 16_384), "bytes", 2, false),
    ]);
    let (rc, doc, err) = score(&run(), &ws);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        verdicts(&doc, em),
        [
            "within declared envelope",
            "exceeds declared envelope",
            "within declared envelope"
        ]
    );
    assert_eq!(
        doc["profiles"][em]["windows"][0]["channel"]["envelope_bytes"],
        81_920
    );
    assert_eq!(
        doc["profiles"][em]["windows"][2]["channel"]["envelope_bytes"],
        81_920 + 2 * 16_384,
        "each audited renewal adds its allowance"
    );
    assert_eq!(doc["profiles"][em]["channel"], "exceeds declared envelope");
    // a partial heartbeat interval counts whole: 610 s at 30 s is 21 intervals (ceil), so 86 016 bytes is within
    let mut w = window(em, Some(86_016), "bytes", 0, false);
    w["window_s"] = json!(610.0);
    let (_, d2, _) = score(&run(), &json!([w]));
    assert_eq!(verdicts(&d2, em), ["within declared envelope"]);
    // a tighter run definition is honoured: 2048 per heartbeat makes 81 920 exceed
    let mut tight = run();
    tight["channel"]["bytes_per_heartbeat_max"] = json!(2048);
    let (_, d3, _) = score(
        &tight,
        &json!([window(em, Some(81_920), "bytes", 0, false)]),
    );
    assert_eq!(verdicts(&d3, em), ["exceeds declared envelope"]);
    // the figures are reported, never scored against the idle (enabled-empty) budgets: 0.002 CPU-s/s is twice the
    // idle budget, and nothing here calls it a failure
    let cpu = &doc["profiles"][em]["figures"]["cpu_s_per_s"];
    assert_eq!(cpu["scored_against_idle_budget"], false);
    assert!(cpu.get("verdict").is_none(), "{cpu}");
}

#[test]
fn f1_a_packet_counter_is_never_judged_as_bytes() {
    let em = "enrolled-maintenance";
    // 20 packets would pass a bytes envelope by a mile; the window's own unit decides, not the run definition
    let mut r = run();
    r["network"] = json!({"unit": "bytes"});
    let (rc, doc, err) = score(&r, &json!([window(em, Some(20), "packets", 0, false)]));
    assert_eq!(rc, 0, "{err}");
    assert_eq!(verdicts(&doc, em), ["unavailable"]);
    assert!(
        doc["profiles"][em]["windows"][0]["channel"]["reason"]
            .as_str()
            .unwrap()
            .contains("packets")
    );
    assert_eq!(doc["profiles"][em]["channel"], "unavailable");
}

#[test]
fn f2_the_envelope_is_never_loosened() {
    for (k, v) in [
        ("bytes_per_heartbeat_max", 4097),
        ("renewal_bytes_max", 16_385),
    ] {
        let mut r = run();
        if k == "renewal_bytes_max" {
            r["renewal"] = json!({"bytes_max": v});
        } else {
            r["channel"][k] = json!(v);
        }
        let (rc, _, err) = score(&r, &json!([]));
        assert_eq!(rc, 2, "{k} = {v}: {err}");
        assert!(err.contains("never loosened"), "{err}");
    }
}

#[test]
fn f3_active_management_is_not_judged_against_the_idle_envelope() {
    let (rc, doc, err) = score(
        &run(),
        &json!([window(
            "active-management",
            Some(10_000_000),
            "bytes",
            0,
            false
        )]),
    );
    assert_eq!(rc, 0, "{err}");
    assert_eq!(verdicts(&doc, "active-management"), ["not judged"]);
    assert_eq!(
        doc["profiles"]["active-management"]["channel"],
        "not judged"
    );
    assert_eq!(
        doc["profiles"]["active-management"]["figures"]["cpu_s_per_s"]["scored_against_idle_budget"],
        false
    );
}

#[test]
fn an_enrolled_window_without_a_source_or_with_background_is_not_a_pass() {
    let em = "enrolled-maintenance";
    let ws = json!([
        window(em, None, "bytes", 0, false),
        window(em, Some(10), "bytes", 0, true),
        window("enabled-empty", Some(0), "bytes", 0, false)
    ]);
    let (rc, doc, err) = score(&run(), &ws);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        doc["profiles"][em]["windows"][0]["channel"]["verdict"],
        "unavailable"
    );
    assert_eq!(
        doc["profiles"][em]["windows"][1]["status"], "NoData",
        "background noise"
    );
    assert_eq!(doc["profiles"][em]["windows_nodata"], 1);
    assert_eq!(doc["profiles"][em]["channel"], "unavailable");
    assert_eq!(doc["ignored_windows"], 1, "enabled-empty is footprint.py's");
}

/// F5 (nv-stx3): the envelope is computed from the heartbeat the window recorded from the card, never from the run
/// definition, which only states what it expects.
#[test]
fn f5_the_heartbeat_is_the_cards_recorded_one() {
    let em = "enrolled-maintenance";
    let with_hb = |bytes: u64, hb: u64| {
        let mut w = window(em, Some(bytes), "bytes", 0, false);
        w["channel_heartbeat"]["heartbeat_s"] = json!(hb);
        w
    };
    let mut no_expect = run();
    no_expect["channel"] = json!({});
    // PRESERVE: with no run-definition heartbeat the recorded one judges, and it drives the envelope both ways:
    // 600 s at 10 s is 60 intervals, at 120 s only 5
    let ws = json!([
        with_hb(81_920, 30),
        with_hb(245_760, 10),
        with_hb(20_480, 120),
        with_hb(81_920, 120)
    ]);
    let (rc, doc, err) = score(&no_expect, &ws);
    assert_eq!(rc, 0, "{err}");
    assert_eq!(
        verdicts(&doc, em),
        [
            "within declared envelope",
            "within declared envelope",
            "within declared envelope",
            "exceeds declared envelope"
        ]
    );
    let ch = &doc["profiles"][em]["windows"][3]["channel"];
    assert_eq!(ch["heartbeat_s"], 120);
    assert_eq!(ch["envelope_bytes"], 20_480);
    assert_eq!(ch["heartbeat_source"], "agent effective config");
    // a matching expectation is accepted
    let (rc, _, err) = score(&run(), &json!([with_hb(81_920, 30)]));
    assert_eq!(rc, 0, "{err}");
    // DENY: a stale run definition (10 s) cannot loosen a card at 120 s: the scoring is refused, never judged 12x wider
    let mut stale = run();
    stale["channel"]["heartbeat_s"] = json!(10);
    let (rc, doc, err) = score(&stale, &json!([with_hb(81_920, 120)]));
    assert_eq!(rc, 2, "{doc}");
    assert!(err.contains("run definition expects 10"), "{err}");
    // the refusal names the window by position, and by label when it has one (#526 review nit: never "window None")
    assert!(err.contains("window #0 ('w')"), "{err}");
    let mut unlabelled = with_hb(81_920, 120);
    unlabelled.as_object_mut().unwrap().remove("label");
    let (rc, _, err) = score(&stale, &json!([with_hb(81_920, 10), unlabelled]));
    assert_eq!(rc, 2);
    assert!(
        err.contains("window #1 recorded") && !err.contains("None"),
        "{err}"
    );
    // DENY: a window without the recorded heartbeat is unavailable, never a pass, even with a run definition
    let mut w = window(em, Some(1), "bytes", 0, false);
    w.as_object_mut().unwrap().remove("channel_heartbeat");
    let (rc, doc, err) = score(&run(), &json!([w]));
    assert_eq!(rc, 0, "{err}");
    assert_eq!(verdicts(&doc, em), ["unavailable"]);
    assert!(
        doc["profiles"][em]["windows"][0]["channel"]["reason"]
            .as_str()
            .unwrap()
            .contains("heartbeat")
    );
    assert_eq!(doc["profiles"][em]["channel"], "unavailable");
    // DENY: a recorded value outside 10-120 s, or one without its source, is refused
    let mut sourceless = with_hb(1, 30);
    sourceless["channel_heartbeat"]
        .as_object_mut()
        .unwrap()
        .remove("source");
    for w in [with_hb(1, 5), with_hb(1, 121), sourceless] {
        assert_eq!(score(&no_expect, &json!([w.clone()])).0, 2, "{w}");
    }
}

#[test]
fn the_renewal_is_a_count_and_the_heartbeat_in_range() {
    let mut w = window("enrolled-maintenance", Some(1), "bytes", 0, false);
    w["renewals_in_window"] = json!(true);
    assert_eq!(score(&run(), &json!([w])).0, 2, "a flag is not a count");
    for hb in [5, 121] {
        let mut r = run();
        r["channel"]["heartbeat_s"] = json!(hb);
        assert_eq!(score(&r, &json!([])).0, 2, "heartbeat {hb}");
    }
}
