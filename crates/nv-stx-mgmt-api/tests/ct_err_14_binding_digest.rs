//! CT-ERR-14: the management idempotency binding digest's input (SEAM-20 §3.18).
//!
//! Two independent oracles:
//! - the golden vectors `tests/vectors/binding-digest-v1.json`, the output of the standard-library Python reference
//!   `tools/fixture-ref/err_binding_digest_ref.py` (M0 rule F24; it shares no code with the crates under test);
//! - RFC 8785's own published vectors, written out below by hand from the RFC: Appendix B's number table, the §3.2.2
//!   example object and the §3.2.3 member order.
//!
//! The SHA-256 itself is the caller's (SEAM-01 §3.14 crypto provider); these tests check the bytes it hashes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_errors::idempotency::{ActorScope, AuthorityScope, BindingTuple, FieldTooLong};
use nv_stx_mgmt_api::jcs::{self, JcsError};
use serde_json::Value;

const VECTORS: &str = include_str!("vectors/binding-digest-v1.json");

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("binding-digest-v1.json parses")
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len().is_multiple_of(2), "odd hex {s}");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn arr<const N: usize>(s: &str) -> [u8; N] {
    unhex(s).try_into().expect("fixed-length hex")
}

fn kind(e: &JcsError) -> &'static str {
    match e {
        JcsError::Invalid(_) => "invalid",
        JcsError::NumberOutOfRange => "out_of_range",
        JcsError::NotAnObject => "not_object",
    }
}

/// RFC 8785 Appendix B, verbatim: IEEE 754 bits and the ECMAScript form (`None`: refused, NaN and Infinity).
const RFC8785_APPENDIX_B: &[(u64, Option<&str>)] = &[
    (0x0000000000000000, Some("0")),
    (0x8000000000000000, Some("0")),
    (0x0000000000000001, Some("5e-324")),
    (0x8000000000000001, Some("-5e-324")),
    (0x7fefffffffffffff, Some("1.7976931348623157e+308")),
    (0xffefffffffffffff, Some("-1.7976931348623157e+308")),
    (0x4340000000000000, Some("9007199254740992")),
    (0xc340000000000000, Some("-9007199254740992")),
    (0x4430000000000000, Some("295147905179352830000")),
    (0x7fffffffffffffff, None),
    (0x7ff0000000000000, None),
    (0x44b52d02c7e14af5, Some("9.999999999999997e+22")),
    (0x44b52d02c7e14af6, Some("1e+23")),
    (0x44b52d02c7e14af7, Some("1.0000000000000001e+23")),
    (0x444b1ae4d6e2ef4e, Some("999999999999999700000")),
    (0x444b1ae4d6e2ef4f, Some("999999999999999900000")),
    (0x444b1ae4d6e2ef50, Some("1e+21")),
    (0x3eb0c6f7a0b5ed8c, Some("9.999999999999997e-7")),
    (0x3eb0c6f7a0b5ed8d, Some("0.000001")),
    (0x41b3de4355555553, Some("333333333.3333332")),
    (0x41b3de4355555554, Some("333333333.33333325")),
    (0x41b3de4355555555, Some("333333333.3333333")),
    (0x41b3de4355555556, Some("333333333.3333334")),
    (0x41b3de4355555557, Some("333333333.33333343")),
    (0xbecbf647612f3696, Some("-0.0000033333333333333333")),
    (0x43143ff3c1cb0959, Some("1424953923781206.2")),
];

#[test]
fn ct_err_14_es6_numbers_match_rfc8785_appendix_b() {
    for &(bits, want) in RFC8785_APPENDIX_B {
        let got = jcs::es6_number(f64::from_bits(bits)).ok();
        assert_eq!(got.as_deref(), want, "{bits:016x}");
    }
    // the fixture carries the same table: the reference reproduced it before printing
    let v = vectors();
    let rows = v["rfc8785_appendix_b"].as_array().unwrap();
    assert_eq!(rows.len(), RFC8785_APPENDIX_B.len());
    for (row, &(bits, want)) in rows.iter().zip(RFC8785_APPENDIX_B) {
        assert_eq!(row["ieee754"].as_str().unwrap(), format!("{bits:016x}"));
        assert_eq!(row["expect"].as_str(), want);
    }
}

#[test]
fn ct_err_14_rfc8785_example_objects() {
    // §3.2.2
    let input = br#"{
  "numbers": [333333333.33333329, 1E30, 4.50,
              2e-3, 0.000000000000000000000000001],
  "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
  "literals": [null, true, false]
}"#;
    let want = "{\"literals\":[null,true,false],\"numbers\":[333333333.3333333,1e+30,4.5,0.002,1e-27],\
                \"string\":\"\u{20ac}$\\u000f\\nA'B\\\"\\\\\\\\\\\"/\"}";
    assert_eq!(
        String::from_utf8(jcs::canonicalize(input).unwrap()).unwrap(),
        want
    );
    // §3.2.3: the member order, by UTF-16 code units
    let input = br#"{
  "\u20ac": "Euro Sign",
  "\r": "Carriage Return",
  "\ufb33": "Hebrew Letter Dalet With Dagesh",
  "1": "One",
  "\ud83d\ude00": "Emoji: Grinning Face",
  "\u0080": "Control",
  "\u00f6": "Latin Small Letter O With Diaeresis"
}"#;
    let out = String::from_utf8(jcs::canonicalize(input).unwrap()).unwrap();
    let order = [
        "Carriage Return",
        "One",
        "Control",
        "Latin Small Letter O With Diaeresis",
        "Euro Sign",
        "Emoji: Grinning Face",
        "Hebrew Letter Dalet With Dagesh",
    ];
    let pos: Vec<usize> = order.iter().map(|n| out.find(n).expect(n)).collect();
    assert!(pos.windows(2).all(|w| w[0] < w[1]), "{out}");
}

#[test]
fn ct_err_14_jcs_matches_the_reference() {
    let v = vectors();
    let cases = v["jcs"].as_array().unwrap();
    assert!(cases.len() >= 25);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let got = jcs::canonicalize(&unhex(c["input_hex"].as_str().unwrap()));
        match c["expect"].as_str().unwrap() {
            "ok" => assert_eq!(
                hex(&got.unwrap_or_else(|e| panic!("{name}: {e}"))),
                c["canonical_hex"].as_str().unwrap(),
                "{name}"
            ),
            want => assert_eq!(got.as_ref().map_err(kind).err(), Some(want), "{name}"),
        }
    }
}

#[test]
fn ct_err_14_body_digest_input_matches_the_reference() {
    let v = vectors();
    for c in v["bodies"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let secrets: Vec<&str> = c["secret_inputs"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect();
        let got = jcs::body_digest_input(
            &unhex(c["body_hex"].as_str().unwrap()),
            c["json"].as_bool().unwrap(),
            &secrets,
        );
        match c["expect"].as_str().unwrap() {
            "ok" => assert_eq!(
                hex(&got.unwrap_or_else(|e| panic!("{name}: {e}"))),
                c["digest_input_hex"].as_str().unwrap(),
                "{name}"
            ),
            want => assert_eq!(got.as_ref().map_err(kind).err(), Some(want), "{name}"),
        }
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Object(o) => o["repeat"]
            .as_str()
            .unwrap()
            .repeat(usize::try_from(o["count"].as_u64().unwrap()).unwrap()),
        other => panic!("not text: {other}"),
    }
}

#[test]
fn ct_err_14_tuple_digest_input_matches_the_reference() {
    let v = vectors();
    let mut refused = 0;
    for c in v["tuples"].as_array().unwrap() {
        let name = c["name"].as_str().unwrap();
        let t = &c["tuple"];
        let (operation_id, target) = (text(&t["operation_id"]), text(&t["target"]));
        let if_match = (!t["if_match"].is_null()).then(|| text(&t["if_match"]));
        let tuple = BindingTuple {
            authority_scope: match t["authority_scope"].as_str().unwrap() {
                "node" => AuthorityScope::Node,
                "cluster" => AuthorityScope::Cluster,
                other => panic!("{other}"),
            },
            authority_id: arr(t["authority_id"].as_str().unwrap()),
            actor_scope: match t["actor_tenant"].as_str() {
                None => ActorScope::System,
                Some(h) => ActorScope::Tenant(arr(h)),
            },
            actor: arr(t["actor"].as_str().unwrap()),
            operation_id: &operation_id,
            target: &target,
            if_match: if_match.as_deref().map(str::as_bytes),
            schema_digest: t["schema_digest"].as_str().map(arr),
            body_digest: arr(t["body_digest"].as_str().unwrap()),
        };
        let got = tuple.digest_input();
        match c["expect"].as_str().unwrap() {
            "ok" => {
                let got = got.unwrap_or_else(|e| panic!("{name}: {e}"));
                assert_eq!(
                    got.len() as u64,
                    c["digest_input_len"].as_u64().unwrap(),
                    "{name}"
                );
                if let Some(h) = c["digest_input_hex"].as_str() {
                    assert_eq!(hex(&got), h, "{name}");
                } else {
                    let (head, tail) = (&got[..256], &got[got.len() - 256..]);
                    assert_eq!(
                        hex(head),
                        c["digest_input_head_hex"].as_str().unwrap(),
                        "{name}"
                    );
                    assert_eq!(
                        hex(tail),
                        c["digest_input_tail_hex"].as_str().unwrap(),
                        "{name}"
                    );
                }
            }
            want => {
                // an over-long field is an error naming it, never a truncated length
                let field = want.strip_prefix("too_long:").expect(want);
                let e: FieldTooLong = got.expect_err(name);
                assert_eq!(e.field, field, "{name}");
                assert!(e.len > usize::from(u16::MAX), "{name}");
                refused += 1;
            }
        }
    }
    assert_eq!(refused, 2, "both refusal vectors ran");
}

#[test]
fn ct_err_14_operation_id_over_65535_bytes_is_refused() {
    let long = "o".repeat(65_536);
    let t = BindingTuple {
        authority_scope: AuthorityScope::Node,
        authority_id: [1; 16],
        actor_scope: ActorScope::System,
        actor: [2; 16],
        operation_id: &long,
        target: "/v1/x",
        if_match: None,
        schema_digest: None,
        body_digest: [3; 32],
    };
    let e = t.digest_input().unwrap_err();
    assert_eq!((e.field, e.len), ("operation_id", 65_536));
    let ok = BindingTuple {
        operation_id: &long[..65_535],
        ..t
    };
    let bytes = ok.digest_input().unwrap();
    // domain, 0x00, scope, id, actor scope + id, actor, then the u16 length 0xFFFF
    let at = b"nv-stx/idem/v1".len() + 1 + 1 + 16 + 17 + 16;
    assert_eq!(&bytes[at..at + 2], &[0xFF, 0xFF]);
}
