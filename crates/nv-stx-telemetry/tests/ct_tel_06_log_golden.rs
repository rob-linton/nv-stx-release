//! CT-TEL-06 (SEAM-18 §10): `nvstx.log.v1` golden fixtures, the record bound and the truncation flag.
//!
//! The expected records under `schemas/telemetry/fixtures/log/` come from the independent reference
//! `tools/fixture-ref/telemetry/log_ref.py`, written from the §3.4 table alone, which shares no code with this crate
//! (M0 rule F24). Each event below is the reference's case of the same name: same level, message and fields, in the
//! same order. §3.4 fixes keys and values, not key order, so each line is compared as a parsed object, and its bytes
//! are checked separately: one UTF-8 line of at most 8 KiB with no newline.
//!
//! Not covered (owed, no code on main): plugin `origin` (records arriving through `host.log`).
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, UNIX_EPOCH};

use nv_stx_telemetry::log::{MAX_RECORD, Producer, encode_event};
use serde_json::Value;

/// A subscriber that encodes every event at the reference's producer facts.
struct Capture(Arc<Mutex<Vec<String>>>);

impl tracing::Subscriber for Capture {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut line = String::new();
        let p = Producer {
            svc: "storage",
            boot: 0,
        };
        encode_event(
            &mut line,
            event,
            p,
            UNIX_EPOCH + Duration::new(1_762_429_200, 5),
            42,
        );
        self.0.lock().unwrap().push(line);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The one line `f` emits, checked against the §3.4 byte rules, and parsed.
fn one_line(f: impl FnOnce()) -> Value {
    let lines = Arc::new(Mutex::new(Vec::new()));
    tracing::subscriber::with_default(Capture(Arc::clone(&lines)), f);
    let lines = lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 1, "one event, one record");
    let l = &lines[0];
    assert!(
        l.len() <= MAX_RECORD,
        "record over 8 KiB: {} bytes",
        l.len()
    );
    assert!(!l.contains('\n'), "a record is one line");
    serde_json::from_str(l).unwrap()
}

fn expected(case: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/telemetry/fixtures/log")
        .join(format!("{case}.expect.json"));
    serde_json::from_str(&std::fs::read_to_string(&p).expect("fixture")).unwrap()
}

#[test]
fn ct_tel_06_records_equal_the_reference() {
    let a = "a".repeat(1100);
    let b = "b".repeat(300);
    let wide = "é".repeat(200);
    let cases: Vec<(&str, Value)> = vec![
        (
            "basic",
            one_line(
                || tracing::info!(target: "ct_tel_06", pool_count = 3_u64, ready = true, ratio = 0.5_f64, name = "p1", "pool opened"),
            ),
        ),
        (
            "secrets",
            one_line(
                || tracing::warn!(target: "ct_tel_06", session_token = "s3cr3t-value", private_key = "-----BEGIN", user_count = 1_u64, "login refused"),
            ),
        ),
        (
            "msg-cut",
            one_line(|| tracing::debug!(target: "ct_tel_06", "{a}")),
        ),
        (
            "field-cut",
            one_line(|| tracing::error!(target: "ct_tel_06", detail = b.as_str(), "long detail")),
        ),
        (
            "multibyte-cut",
            one_line(|| tracing::info!(target: "ct_tel_06", detail = wide.as_str(), "wide")),
        ),
        (
            "escape",
            one_line(
                || tracing::trace!(target: "ct_tel_06", note = "x\"y", "q\"b\\n\nt\tc\u{1} é✓"),
            ),
        ),
    ];
    for (case, got) in cases {
        assert_eq!(got, expected(case), "case {case}");
    }
}

#[test]
fn ct_tel_06_a_record_over_8_kib_is_cut_at_a_field_and_flagged() {
    let spec = expected("record-bound");
    let v = spec["value"].as_str().unwrap().to_owned();
    let names: Vec<&str> = spec["fields"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n.as_str().unwrap())
        .collect();
    assert_eq!(names.len(), 31);
    let s = v.as_str();
    let got = one_line(|| {
        tracing::info!(target: "ct_tel_06",
            f00 = s, f01 = s, f02 = s, f03 = s, f04 = s, f05 = s, f06 = s, f07 = s, f08 = s, f09 = s,
            f10 = s, f11 = s, f12 = s, f13 = s, f14 = s, f15 = s, f16 = s, f17 = s, f18 = s, f19 = s,
            f20 = s, f21 = s, f22 = s, f23 = s, f24 = s, f25 = s, f26 = s, f27 = s, f28 = s, f29 = s, f30 = s,
            "many fields")
    });
    assert_eq!(got["trunc"], Value::Bool(spec["trunc"].as_bool().unwrap()));
    assert_eq!(got["msg"], spec["msg"]);
    let f = got["f"].as_object().unwrap();
    let kept: Vec<&String> = f.keys().filter(|k| *k != "target").collect();
    assert!(
        !kept.is_empty() && kept.len() < names.len(),
        "kept {}",
        kept.len()
    );
    // The kept fields are a prefix of the emitted ones (serde_json's map is sorted, and f00..f30 sort in order).
    for (k, want) in kept.iter().zip(&names) {
        assert_eq!(k.as_str(), *want);
        assert_eq!(
            f[k.as_str()],
            Value::String(v.clone()),
            "field {k} is whole"
        );
    }
}
