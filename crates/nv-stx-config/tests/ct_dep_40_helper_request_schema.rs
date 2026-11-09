//! CT-DEP-40 (schema half, S1.18 slice 2a): `schemas/config/helper-request.v1.schema.json` against the parser
//! `nv_stx_config::helper::HelperRequest::parse`, with a small structural validator over the schema's own keywords
//! (`type`, `const`, `enum`, `required`, `properties`, `additionalProperties: false`, `oneOf`, `$ref`, `minimum`,
//! `minLength`, `maxLength`). `pattern` is not evaluated here: the parser's canonical-text rules are its oracle.
//! ALLOW: the allow fixture validates and parses. DENY: an unknown member (top level and in `action`), another schema
//! string and an unknown verb are refused by both.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)] // test crate; SEAM-01 §3.11

use nv_stx_config::helper::{HelperRequest, REQUEST_SCHEMA};
use serde_json::{Value, json};

fn schema() -> Value {
    let p = format!(
        "{}/../../schemas/config/helper-request.v1.schema.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let text = std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("harness: {p} is not readable (NO DATA): {e}"));
    serde_json::from_str(&text).expect("harness: the schema is not JSON (NO DATA)")
}

fn resolve<'a>(root: &'a Value, s: &'a Value) -> &'a Value {
    match s.get("$ref").and_then(Value::as_str) {
        Some(r) => {
            let name = r.strip_prefix("#/$defs/").expect("only local $defs refs");
            &root["$defs"][name]
        }
        None => s,
    }
}

/// `Err(path)` names the first rule the instance breaks.
fn validate(root: &Value, s: &Value, v: &Value, path: &str) -> Result<(), String> {
    let s = resolve(root, s);
    if let Some(c) = s.get("const")
        && c != v
    {
        return Err(format!("{path}: const"));
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array)
        && !e.contains(v)
    {
        return Err(format!("{path}: enum"));
    }
    if let Some(alts) = s.get("oneOf").and_then(Value::as_array) {
        let n = alts
            .iter()
            .filter(|a| validate(root, a, v, path).is_ok())
            .count();
        if n != 1 {
            return Err(format!("{path}: oneOf matched {n}"));
        }
    }
    match s.get("type").and_then(Value::as_str) {
        Some("object") => {
            let o = v.as_object().ok_or(format!("{path}: not an object"))?;
            for r in s
                .get("required")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if !o.contains_key(r.as_str().unwrap()) {
                    return Err(format!("{path}: missing {r}"));
                }
            }
            let props = s.get("properties").and_then(Value::as_object);
            for (k, val) in o {
                match props.and_then(|p| p.get(k)) {
                    Some(ps) => validate(root, ps, val, &format!("{path}/{k}"))?,
                    None if s.get("additionalProperties") == Some(&Value::Bool(false)) => {
                        return Err(format!("{path}: unknown member {k}"));
                    }
                    None => {}
                }
            }
        }
        Some("string") => {
            let t = v.as_str().ok_or(format!("{path}: not a string"))?;
            if let Some(m) = s.get("minLength").and_then(Value::as_u64)
                && (t.len() as u64) < m
            {
                return Err(format!("{path}: minLength"));
            }
            if let Some(m) = s.get("maxLength").and_then(Value::as_u64)
                && (t.len() as u64) > m
            {
                return Err(format!("{path}: maxLength"));
            }
        }
        Some("integer") => {
            let n = v.as_u64().ok_or(format!("{path}: not an integer"))?;
            if let Some(m) = s.get("minimum").and_then(Value::as_u64)
                && n < m
            {
                return Err(format!("{path}: minimum"));
            }
        }
        Some(t) => panic!("harness: the validator does not know type {t}"),
        None => {}
    }
    Ok(())
}

fn allow_fixture() -> Value {
    json!({"schema": REQUEST_SCHEMA, "request_id": "op_01h00000000000000000000000",
           "node_id": "nd_01h00000000000000000000000", "journal_seq": 7, "expected_development_epoch": 1,
           "action": {"verb": "unit_control", "unit": "nv-stx-provider@cp-023.socket", "op": "start",
                      "expected_release": format!("sha256:{}", "ab".repeat(32))}})
}

fn both(v: &Value) -> (Result<(), String>, bool) {
    let s = schema();
    (
        validate(&s, &s, v, ""),
        HelperRequest::parse(&serde_json::to_vec(v).unwrap()).is_ok(),
    )
}

#[test]
fn ct_dep_40_the_schema_validates_the_allow_fixture_like_the_parser() {
    let (schema_ok, parsed) = both(&allow_fixture());
    assert_eq!(schema_ok, Ok(()));
    assert!(parsed);
    // the optional instance_token is declared by both
    let mut t = allow_fixture();
    t["action"]["instance_token"] = json!("tok");
    assert_eq!(both(&t), (Ok(()), true));
}

#[test]
fn ct_dep_40_the_schema_refuses_an_unknown_member_like_the_parser() {
    let mut top = allow_fixture();
    top["extra"] = json!(1);
    let mut inner = allow_fixture();
    inner["action"]["skip_check"] = json!(true);
    let mut schema_tag = allow_fixture();
    schema_tag["schema"] = json!("nv-stx.helper-request.v2");
    let mut verb = allow_fixture();
    verb["action"]["verb"] = json!("install_release");
    let mut epoch = allow_fixture();
    epoch["expected_development_epoch"] = json!(0);
    for (name, v) in [
        ("top", top),
        ("action", inner),
        ("schema", schema_tag),
        ("verb", verb),
        ("epoch", epoch),
    ] {
        let (schema_ok, parsed) = both(&v);
        assert!(schema_ok.is_err(), "{name}: the schema accepted it");
        assert!(!parsed, "{name}: the parser accepted it");
    }
}

#[test]
fn ct_dep_40_the_schema_declares_exactly_the_parsers_members() {
    let s = schema();
    let keys = |o: &Value| -> Vec<String> {
        let mut k: Vec<String> = o.as_object().unwrap().keys().cloned().collect();
        k.sort();
        k
    };
    assert_eq!(
        keys(&s["properties"]),
        [
            "action",
            "expected_development_epoch",
            "journal_seq",
            "node_id",
            "request_id",
            "schema"
        ]
    );
    assert_eq!(
        keys(&s["$defs"]["unit_control"]["properties"]),
        ["expected_release", "instance_token", "op", "unit", "verb"]
    );
}
