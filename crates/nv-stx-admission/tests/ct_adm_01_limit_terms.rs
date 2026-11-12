//! CT-ADM-01 extension (SEAM-21 §3.5, slice 1): `BurstPolicy` and `LimitTerms` JSON and binary round trip; tag 0,
//! unknown tags, bad lengths, numeric sentinels and non-canonical forms refused (INV-ADM-16).
//!
//! The golden fixture `schemas/records/adm/fixtures/limit-terms/v1/cases.json` comes from the independent reference
//! `tools/fixture-ref/adm/limit_terms_ref.py`, which shares no code with this crate (M0 rule F24). The binary forms of
//! both types are INVENTED in slice 1 (BurstPolicy tags 1 None, 2 UpToCeiling, 3 Max + u64 BE; LimitTerms ceiling ‖
//! guaranteed u64 BE ‖ burst); the SEAM-21 changelog row recording them is owed in the daily docs PR.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nv_stx_admission::{BurstPolicy, LimitTerms, LimitValue, LimitValueError};
use serde_json::Value;

const CASES: &str = include_str!("../../../schemas/records/adm/fixtures/limit-terms/v1/cases.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn cases() -> Value {
    serde_json::from_str(CASES).unwrap()
}

/// A JSON `{"mode", "value"}` object read by hand (not through the codec under test).
fn mode_value(v: &Value) -> (String, Option<u64>) {
    (
        v["mode"].as_str().unwrap().to_owned(),
        v.get("value").map(|n| n.as_str().unwrap().parse().unwrap()),
    )
}

fn burst_of(v: &Value) -> BurstPolicy {
    match mode_value(v) {
        (m, None) if m == "none" => BurstPolicy::None,
        (m, None) if m == "up_to_ceiling" => BurstPolicy::UpToCeiling,
        (m, Some(n)) if m == "max" => BurstPolicy::Max(n),
        other => panic!("fixture burst {other:?}"),
    }
}

fn ceiling_of(v: &Value) -> LimitValue {
    match mode_value(v) {
        (m, None) if m == "disabled" => LimitValue::Disabled,
        (m, None) if m == "unlimited_within_parent" => LimitValue::UnlimitedWithinParent,
        (m, Some(n)) if m == "max" => LimitValue::Max(n),
        other => panic!("fixture ceiling {other:?}"),
    }
}

#[test]
fn ct_adm_01_burst_policy_round_trips_in_both_forms() {
    let doc = cases();
    let valid = doc["burst_valid"].as_array().unwrap();
    assert_eq!(valid.len(), 4);
    for c in valid {
        let name = c["case"].as_str().unwrap();
        let want = burst_of(&c["json"]);
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert_eq!(
            BurstPolicy::decode(&bytes),
            Ok(want),
            "{name}: binary decode"
        );
        assert_eq!(want.to_bytes(), bytes, "{name}: binary encode");
        let j: BurstPolicy = serde_json::from_value(c["json"].clone()).unwrap();
        assert_eq!(j, want, "{name}: JSON decode");
        assert_eq!(
            serde_json::to_value(want).unwrap(),
            c["json"],
            "{name}: JSON encode"
        );
    }
}

#[test]
fn ct_adm_01_limit_terms_round_trip_in_both_forms() {
    let doc = cases();
    let valid = doc["terms_valid"].as_array().unwrap();
    assert_eq!(valid.len(), 6);
    for c in valid {
        let name = c["case"].as_str().unwrap();
        let j = &c["json"];
        let want = LimitTerms {
            ceiling: ceiling_of(&j["ceiling"]),
            guaranteed: j["guaranteed"].as_str().unwrap().parse().unwrap(),
            burst: burst_of(&j["burst"]),
        };
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert_eq!(
            LimitTerms::decode(&bytes),
            Ok(want),
            "{name}: binary decode"
        );
        assert_eq!(want.to_bytes(), bytes, "{name}: binary encode");
        let d: LimitTerms = serde_json::from_value(j.clone()).unwrap();
        assert_eq!(d, want, "{name}: JSON decode");
        assert_eq!(
            serde_json::to_value(want).unwrap(),
            *j,
            "{name}: JSON encode"
        );
    }
}

#[test]
fn ct_adm_01_burst_and_terms_rejects_are_refused() {
    let doc = cases();
    for c in doc["burst_json_reject"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        assert!(
            serde_json::from_value::<BurstPolicy>(c["json"].clone()).is_err(),
            "{name}: accepted"
        );
    }
    for c in doc["burst_binary_reject"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert!(BurstPolicy::decode(&bytes).is_err(), "{name}: accepted");
    }
    for c in doc["terms_json_reject"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        assert!(
            serde_json::from_value::<LimitTerms>(c["json"].clone()).is_err(),
            "{name}: accepted"
        );
    }
    for c in doc["terms_binary_reject"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert!(LimitTerms::decode(&bytes).is_err(), "{name}: accepted");
    }
    // tag 0 is a tag error, never a default (INV-ADM-16)
    assert_eq!(BurstPolicy::decode(&[0]), Err(LimitValueError::Tag(0)));
    let mut zero = vec![0];
    zero.extend_from_slice(&[0; 8]);
    zero.push(1);
    assert_eq!(LimitTerms::decode(&zero), Err(LimitValueError::Tag(0)));
}
