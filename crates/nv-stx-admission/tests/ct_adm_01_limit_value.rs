//! CT-ADM-01 (SEAM-21 §10): `LimitValue` JSON and binary round trip; `Disabled`, `UnlimitedWithinParent` and
//! `Max(0)` distinct; tag 0 and numeric sentinels refused (INV-ADM-16).
//!
//! The golden fixture `schemas/records/adm/fixtures/limit-value/v1/cases.json` comes from the independent reference
//! `tools/fixture-ref/adm/limit_value_ref.py`, written from §3.5 alone and sharing no code with this crate (M0 rule
//! F24). Each valid case is decoded from both forms, compared with the fixture's value, and re-encoded byte for byte;
//! every reject case must be refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use nv_stx_admission::{LimitValue, LimitValueError};
use serde_json::Value;

const CASES: &str = include_str!("../../../schemas/records/adm/fixtures/limit-value/v1/cases.json");

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// The fixture's `value` object as a `LimitValue`, read by hand (not through the codec under test).
fn expected(v: &Value) -> LimitValue {
    match v["mode"].as_str().unwrap() {
        "disabled" => LimitValue::Disabled,
        "unlimited_within_parent" => LimitValue::UnlimitedWithinParent,
        "max" => LimitValue::Max(v["max"].as_str().unwrap().parse().unwrap()),
        m => panic!("fixture mode {m}"),
    }
}

fn cases() -> Value {
    serde_json::from_str(CASES).unwrap()
}

#[test]
fn ct_adm_01_valid_cases_round_trip_in_both_forms() {
    let doc = cases();
    let valid = doc["valid"].as_array().unwrap();
    assert_eq!(valid.len(), 6);
    for c in valid {
        let name = c["case"].as_str().unwrap();
        let want = expected(&c["value"]);
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert_eq!(
            LimitValue::decode(&bytes),
            Ok(want),
            "{name}: binary decode"
        );
        assert_eq!(want.to_bytes(), bytes, "{name}: binary encode");
        let from_json: LimitValue = serde_json::from_value(c["json"].clone()).unwrap();
        assert_eq!(from_json, want, "{name}: JSON decode");
        assert_eq!(
            serde_json::to_value(want).unwrap(),
            c["json"],
            "{name}: JSON encode"
        );
    }
}

#[test]
fn ct_adm_01_disabled_unlimited_and_max_zero_are_distinct() {
    let three = [
        LimitValue::Disabled,
        LimitValue::UnlimitedWithinParent,
        LimitValue::Max(0),
    ];
    for (i, a) in three.iter().enumerate() {
        for b in &three[i + 1..] {
            assert_ne!(a, b);
            assert_ne!(a.to_bytes(), b.to_bytes());
            assert_ne!(
                serde_json::to_value(a).unwrap(),
                serde_json::to_value(b).unwrap()
            );
        }
    }
    // Max(0) admits nothing; the other two defer to ancestors.
    assert!(!LimitValue::Max(0).admits_here(0, 1));
    assert!(LimitValue::Disabled.admits_here(0, 1));
    assert!(LimitValue::UnlimitedWithinParent.admits_here(0, 1));
}

#[test]
fn ct_adm_01_json_sentinels_and_non_canonical_forms_are_refused() {
    let doc = cases();
    let rejects = doc["json_reject"].as_array().unwrap();
    assert!(rejects.len() >= 18);
    for c in rejects {
        let name = c["case"].as_str().unwrap();
        assert!(
            serde_json::from_value::<LimitValue>(c["json"].clone()).is_err(),
            "{name}: accepted"
        );
    }
}

#[test]
fn ct_adm_01_binary_tag_zero_and_bad_lengths_are_refused() {
    let doc = cases();
    for c in doc["binary_reject"].as_array().unwrap() {
        let name = c["case"].as_str().unwrap();
        let bytes = unhex(c["binary_hex"].as_str().unwrap());
        assert!(LimitValue::decode(&bytes).is_err(), "{name}: accepted");
    }
    assert_eq!(LimitValue::decode(&[0]), Err(LimitValueError::Tag(0)));
    assert_eq!(LimitValue::decode(&[]), Err(LimitValueError::Truncated));
    assert_eq!(
        LimitValue::decode(&[1, 0]),
        Err(LimitValueError::TrailingBytes)
    );
}
