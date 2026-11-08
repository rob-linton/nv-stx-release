//! CT-MGT-19 (SEAM-17 §10), the engine half: the §3.16.4 exact-number golden cases through `pcfg::exact`.
//!
//! The golden fixture `tests/vectors/exact-number-v1.json` comes from the independent reference
//! `tools/fixture-ref/mgmt_exact_number_ref.py` (Python `fractions`, written from the §3.16.4 text; M0 rule F24). Every
//! case's spec is admitted and its token validated with the crate; the verdict and, on accept, the canonical string
//! must equal the fixture's. Every admission case must admit or refuse as the fixture says. The server, SDK, CLI and
//! form-preview halves need a management field that takes these controls; none exists on main yet.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_mgmt_api::pcfg::exact::{
    Bound, ExactDecimal, MAX_NUMERIC_TOKEN_CHARS, NumError, NumberKind, NumericSpec, Step, Wire,
};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/exact-number-v1.json");

fn dec(v: &Value) -> ExactDecimal {
    ExactDecimal::parse_canonical(v.as_str().unwrap()).unwrap()
}

fn bound(v: &Value) -> Option<Bound> {
    v.as_object().map(|b| Bound {
        value: dec(&b["value"]),
        exclusive: b["exclusive"].as_bool().unwrap(),
    })
}

fn spec(s: &Value) -> NumericSpec {
    NumericSpec {
        kind: match s["kind"].as_str().unwrap() {
            "integer" => NumberKind::Integer,
            "decimal" => NumberKind::Decimal,
            k => panic!("kind {k}"),
        },
        wire: match s["wire"].as_str().unwrap() {
            "json" => Wire::Json,
            "exact_string" => Wire::ExactString,
            w => panic!("wire {w}"),
        },
        minimum: bound(&s["minimum"]),
        maximum: bound(&s["maximum"]),
        multiple_of: s.get("multiple_of").map(dec),
        step: s.get("step").map(|st| Step {
            size: dec(&st["size"]),
            base: dec(&st["base"]),
        }),
        max_token_chars: usize::try_from(s["max_token_chars"].as_u64().unwrap()).unwrap(),
    }
}

fn doc() -> Value {
    serde_json::from_str(VECTORS).unwrap()
}

#[test]
fn ct_mgt_19_golden_tokens_match_the_reference() {
    let d = doc();
    let cases = d["cases"].as_array().unwrap();
    assert!(cases.len() >= 40);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let constraint = spec(&c["spec"])
            .admit()
            .unwrap_or_else(|e| panic!("{name}: spec refused: {e}"));
        let got = match constraint.validate(c["token"].as_str().unwrap()) {
            Ok(v) => format!("accept:{}", v.to_canonical()),
            Err(e) => format!("reject:{}", e.reason()),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn ct_mgt_19_admission_matches_the_reference() {
    let d = doc();
    for c in d["admission"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let got = match spec(&c["spec"]).admit() {
            Ok(_) => "admit",
            Err(e) => e.reason(),
        };
        assert_eq!(got, c["expect"].as_str().unwrap(), "{name}");
    }
}

#[test]
fn ct_mgt_19_exact_strings_round_trip_byte_identical() {
    // §3.16.4: "18446744073709551617" with x-nv-stx-exact-number {kind: integer} round-trips byte-identical
    for s in [
        "18446744073709551617",
        "-12.5",
        "0.00000000000000000000000000000000000001",
        &"9".repeat(MAX_NUMERIC_TOKEN_CHARS),
    ] {
        assert_eq!(ExactDecimal::parse_canonical(s).unwrap().to_canonical(), s);
    }
    // value equality, not text equality: 1.50 == 1.5, and the JSON form expands its exponent exactly
    assert_eq!(
        ExactDecimal::parse_json_token("1.50").unwrap(),
        ExactDecimal::parse_canonical("1.5").unwrap()
    );
    assert_eq!(
        ExactDecimal::parse_json_token("15e-1")
            .unwrap()
            .to_canonical(),
        "1.5"
    );
    assert_eq!(
        ExactDecimal::parse_canonical("1.50"),
        Err(NumError::NonCanonical)
    );
}
