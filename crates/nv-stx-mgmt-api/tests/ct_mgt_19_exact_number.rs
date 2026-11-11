//! CT-MGT-19 (SEAM-17 §10), the engine half: the §3.16.4 exact-number golden cases through `pcfg::exact`.
//!
//! The golden fixture `tests/vectors/exact-number-v1.json` comes from the independent reference
//! `tools/fixture-ref/mgmt_exact_number_ref.py` (Python `fractions`, written from the §3.16.4 text; M0 rule F24). Every
//! case's spec is admitted and its token validated with the crate; the verdict and, on accept, the canonical string
//! must equal the fixture's. Every admission case must admit or refuse as the fixture says.
//!
//! The descriptor half: the V9 lint (`pcfg::linted_descriptor`) admits a field declaring `x-nv-stx-exact-number` or
//! `x-nv-stx-step`, refuses a declaration the engine refuses, and hands out the admitted constraint, which enforces
//! submitted values (ALLOW and DENY below). The server, SDK, CLI and form-preview halves need a management route that
//! validates configuration values; none exists on main yet.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use nv_stx_mgmt_api::pcfg::exact::{
    Bound, ExactDecimal, MAX_NUMERIC_TOKEN_CHARS, NumError, NumberKind, NumericSpec, Step, Wire,
};
use nv_stx_mgmt_api::pcfg::{self, Refusal};
use serde_json::{Value, json};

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

// ---- the descriptor half: the V9 lint admits the controls the engine checks, and hands out their constraint ----

fn descriptor(props: Value) -> Value {
    json!({"descriptor_version": "1", "schema_version": "1", "schema_digest": format!("sha256:{}", "ab".repeat(32)),
           "package_id": "p", "required_features": [], "fields": [], "callbacks": [], "configless": false,
           "scopes": [{"scope": "bucket_binding",
                       "schema": {"type": "object", "additionalProperties": false, "properties": props}}]})
}

/// A 16-character exact-number string field.
fn exact_field(keyword: Value) -> Value {
    json!({"type": "string", "maxLength": 16, "x-nv-stx-exact-number": keyword})
}

/// The ALLOW and DENY fields: a decimal ratio in [0.5, 10] on a 0.25 lattice, and an integer shard count in [1, 100]
/// on the lattice 1 + 5k.
fn fields() -> Value {
    descriptor(json!({
        "ratio": exact_field(json!({"kind": "decimal", "minimum": "0.5", "maximum": "10",
                                    "step": "0.25", "step_base": "0"})),
        "shards": {"type": "integer", "minimum": 1, "maximum": 100, "x-nv-stx-step": {"size": "5", "base": "1"}},
        "ids": {"type": "array", "maxItems": 4,
                "items": {"type": "string", "maxLength": 64, "x-nv-stx-exact-number": {"kind": "integer"}}},
    }))
}

#[test]
fn ct_mgt_19_allow_an_exact_number_field_is_admitted_and_enforced() {
    let d = fields();
    assert_eq!(pcfg::lint_packed_descriptor(256, &d, "p"), Ok(()));
    let linted = pcfg::linted_descriptor(256, &d, "p").unwrap();

    let ratio = linted
        .numeric_constraint("bucket_binding", "/ratio")
        .unwrap()
        .expect("the exact-number field has a constraint");
    assert_eq!(ratio.spec().wire, Wire::ExactString);
    assert_eq!(ratio.spec().kind, NumberKind::Decimal);
    assert_eq!(ratio.spec().max_token_chars, 16);
    for ok in ["0.5", "1.5", "1.75", "10"] {
        assert_eq!(
            ratio.validate(ok).unwrap().to_canonical(),
            ok,
            "{ok} is in range and on the step"
        );
    }
    // by value, not text: the canonical "1.5" is the JSON token 1.50
    assert_eq!(
        ratio.validate("1.5").unwrap(),
        ExactDecimal::parse_json_token("1.50").unwrap()
    );

    let shards = linted
        .numeric_constraint("bucket_binding", "/shards")
        .unwrap()
        .expect("the integer field has a constraint");
    assert_eq!(shards.spec().wire, Wire::Json);
    for ok in ["1", "6", "96"] {
        shards.validate(ok).unwrap();
    }

    // an array element is named by its index; the §3.16.4 golden u64-max-plus-2 round-trips
    let id = linted
        .numeric_constraint("bucket_binding", "/ids/3")
        .unwrap()
        .unwrap();
    assert_eq!(
        id.validate("18446744073709551617").unwrap().to_canonical(),
        "18446744073709551617"
    );

    // no constraint where there is no numeric field
    for (scope, pointer) in [
        ("bucket_binding", ""),
        ("bucket_binding", "/ids"),
        ("bucket_binding", "/missing"),
        ("bucket_binding", "/ids/01"),
        ("bucket_binding", "ratio"),
        ("system", "/ratio"),
    ] {
        assert!(
            linted.numeric_constraint(scope, pointer).unwrap().is_none(),
            "{scope} {pointer:?}"
        );
    }
}

#[track_caller]
fn refused(field: Value, mention: &str) -> String {
    match pcfg::lint_packed_descriptor(256, &descriptor(json!({ "f": field })), "p") {
        Err(Refusal::DescriptorInvalid(m)) => {
            assert!(m.contains(mention), "want {mention:?}: {m}");
            m
        }
        other => panic!("{mention}: the lint accepted or misfiled it: {other:?}"),
    }
}

#[test]
fn ct_mgt_19_deny_values_and_declarations_the_engine_refuses_are_refused() {
    // values: at the ALLOW fields, off the step or out of bounds
    let d = fields();
    let linted = pcfg::linted_descriptor(256, &d, "p").unwrap();
    let ratio = linted
        .numeric_constraint("bucket_binding", "/ratio")
        .unwrap()
        .unwrap();
    for (tok, want) in [
        ("1.6", NumError::Step),
        ("0.25", NumError::Minimum),
        ("10.25", NumError::Maximum),
        ("1.50", NumError::NonCanonical),
        ("1e1", NumError::NonCanonical),
        ("12345678901234567", NumError::TooLong),
    ] {
        assert_eq!(ratio.validate(tok).unwrap_err(), want, "{tok}");
    }
    let shards = linted
        .numeric_constraint("bucket_binding", "/shards")
        .unwrap()
        .unwrap();
    for (tok, want) in [
        ("7", NumError::Step),
        ("0", NumError::Minimum),
        ("101", NumError::Maximum),
        ("6.0", NumError::Type),
        ("6e0", NumError::Type),
    ] {
        assert_eq!(shards.validate(tok).unwrap_err(), want, "{tok}");
    }

    // declarations the engine refuses are descriptor_invalid, naming the member and never the value
    let m = refused(
        exact_field(json!({"kind": "decimal", "minimum": "777", "maximum": "555"})),
        "empty range",
    );
    assert!(!m.contains("777") && !m.contains("555"), "{m}");
    refused(
        exact_field(json!({"kind": "integer", "minimum": "1.5"})),
        "minimum",
    );
    refused(
        exact_field(json!({"kind": "integer", "step": "0.5", "step_base": "0"})),
        "step of an integer field",
    );
    refused(
        exact_field(json!({"kind": "decimal", "step": "0", "step_base": "0"})),
        "step size",
    );
    refused(
        exact_field(json!({"kind": "decimal", "step": "0.5"})),
        "step_base",
    );
    refused(
        exact_field(json!({"kind": "decimal", "minimum": "1.50"})),
        "minimum",
    );
    refused(
        exact_field(json!({"kind": "decimal", "minimum": 1})),
        "minimum",
    );
    refused(exact_field(json!({"kind": "float"})), "kind");
    refused(exact_field(json!({})), "kind");
    refused(exact_field(json!("decimal")), "x-nv-stx-exact-number");
    // an unknown member is refused, never ignored (an inclusivity flag has no name in the seam text yet)
    refused(
        exact_field(json!({"kind": "decimal", "exclusive_minimum": true})),
        "exclusive_minimum",
    );
    refused(
        json!({"type": "string", "maxLength": 65, "x-nv-stx-exact-number": {"kind": "decimal"}}),
        "maxLength",
    );
    refused(
        json!({"type": "string", "maxLength": 16, "minLength": 1, "x-nv-stx-exact-number": {"kind": "decimal"}}),
        "minLength",
    );
    refused(
        json!({"type": "integer", "x-nv-stx-step": {"size": "0.5", "base": "0"}}),
        "step of an integer field",
    );
    refused(
        json!({"type": "integer", "x-nv-stx-step": {"size": "2"}}),
        "base",
    );
    refused(
        json!({"type": "integer", "x-nv-stx-step": {"size": "2", "base": "0", "origin": "1"}}),
        "origin",
    );
    refused(
        json!({"type": "string", "maxLength": 8, "x-nv-stx-step": {"size": "1", "base": "0"}}),
        "x-nv-stx-step",
    );
    // still outside the subset: `number`, `multipleOf` and the exclusive bounds
    refused(json!({"type": "number"}), "type");
    refused(json!({"type": "integer", "multipleOf": 2}), "multipleOf");
    refused(
        json!({"type": "integer", "exclusiveMinimum": 0}),
        "exclusiveMinimum",
    );
}
