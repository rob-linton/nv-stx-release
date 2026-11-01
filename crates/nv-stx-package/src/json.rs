//! Strict I-JSON parsing and RFC 8785 (JCS) serialization, as profiled by `schemas/formats/artifact-container.v1.md` §3.
//!
//! The parser rejects duplicate object keys, floats, numbers outside `0..=2^53-1` and (unless allowed) `null`; it
//! builds a `serde_json::Value`. `jcs` writes the canonical bytes: object keys ordered by their UTF-16 code units,
//! minimal string escaping, integers in decimal.

use serde::de::{self, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

/// Largest integer the profile admits (I-JSON / RFC 7493 safe range).
pub const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

/// RFC 7493 §2.1: an I-JSON string carries no noncharacter, U+FDD0..U+FDEF or a code point whose low 16 bits are
/// 0xFFFE or 0xFFFF (unpaired surrogates never reach here: serde_json refuses them, and a Rust `str` cannot hold one).
fn text_ok<E: de::Error>(s: &str) -> Result<(), E> {
    // SEAM-19 INV-DEP-12: the manifest is I-JSON (artifact-container.v1.md §3), refused at step 2 in both modes
    match s
        .chars()
        .find(|c| matches!(*c as u32, 0xFDD0..=0xFDEF) || (*c as u32 & 0xFFFE) == 0xFFFE)
    {
        Some(c) => Err(E::custom(format!("noncharacter U+{:04X}", c as u32))),
        None => Ok(()),
    }
}

struct Strict {
    allow_null: bool,
}

impl<'de> de::DeserializeSeed<'de> for Strict {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Value, D::Error> {
        d.deserialize_any(StrictVisitor {
            allow_null: self.allow_null,
        })
    }
}

struct StrictVisitor {
    allow_null: bool,
}

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an I-JSON value")
    }

    fn visit_bool<E: de::Error>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_u64<E: de::Error>(self, v: u64) -> Result<Value, E> {
        if v > MAX_SAFE_INTEGER {
            return Err(E::custom(format!("integer {v} above 2^53-1")));
        }
        Ok(Value::from(v))
    }

    fn visit_i64<E: de::Error>(self, v: i64) -> Result<Value, E> {
        match u64::try_from(v) {
            Ok(u) => self.visit_u64(u),
            Err(_) => Err(E::custom(format!("negative integer {v}"))),
        }
    }

    fn visit_f64<E: de::Error>(self, v: f64) -> Result<Value, E> {
        Err(E::custom(format!("number {v} is not an integer")))
    }

    fn visit_str<E: de::Error>(self, v: &str) -> Result<Value, E> {
        text_ok(v)?;
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E: de::Error>(self, v: String) -> Result<Value, E> {
        text_ok(&v)?;
        Ok(Value::String(v))
    }

    fn visit_unit<E: de::Error>(self) -> Result<Value, E> {
        if self.allow_null {
            Ok(Value::Null)
        } else {
            Err(E::custom("null is not allowed"))
        }
    }

    fn visit_none<E: de::Error>(self) -> Result<Value, E> {
        self.visit_unit()
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut out = Vec::new();
        while let Some(v) = seq.next_element_seed(Strict {
            allow_null: self.allow_null,
        })? {
            out.push(v);
        }
        Ok(Value::Array(out))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut out = Map::new();
        while let Some(k) = map.next_key::<String>()? {
            text_ok(&k)?;
            if out.contains_key(&k) {
                return Err(de::Error::custom(format!("duplicate key {k:?}")));
            }
            let v = map.next_value_seed(Strict {
                allow_null: self.allow_null,
            })?;
            out.insert(k, v);
        }
        Ok(Value::Object(out))
    }
}

/// Parses `bytes` as I-JSON (UTF-8, no duplicate keys, integers `0..=2^53-1`, no float, no `null` unless allowed).
pub fn parse_strict(bytes: &[u8], allow_null: bool) -> Result<Value, String> {
    let mut d = serde_json::Deserializer::from_slice(bytes);
    let v = de::DeserializeSeed::deserialize(Strict { allow_null }, &mut d)
        .map_err(|e| e.to_string())?;
    d.end().map_err(|e| e.to_string())?;
    Ok(v)
}

/// RFC 8785 canonical bytes of `v` (integers only; a float is refused).
pub fn jcs(v: &Value) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    write_jcs(v, &mut out)?;
    Ok(out)
}

fn write_jcs(v: &Value, out: &mut Vec<u8>) -> Result<(), String> {
    match v {
        Value::Null => out.extend_from_slice(b"null"),
        Value::Bool(true) => out.extend_from_slice(b"true"),
        Value::Bool(false) => out.extend_from_slice(b"false"),
        Value::Number(n) => match (n.as_u64(), n.as_i64()) {
            (Some(u), _) => out.extend_from_slice(u.to_string().as_bytes()),
            (None, Some(i)) => out.extend_from_slice(i.to_string().as_bytes()),
            _ => return Err(format!("number {n} is outside the integer profile")),
        },
        Value::String(s) => write_str(s, out),
        Value::Array(a) => {
            out.push(b'[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_jcs(x, out)?;
            }
            out.push(b']');
        }
        Value::Object(m) => {
            let mut keys: Vec<(&String, Vec<u16>)> =
                m.keys().map(|k| (k, k.encode_utf16().collect())).collect();
            keys.sort_by(|a, b| a.1.cmp(&b.1));
            out.push(b'{');
            for (i, (k, _)) in keys.iter().enumerate() {
                if i > 0 {
                    out.push(b',');
                }
                write_str(k, out);
                out.push(b':');
                if let Some(x) = m.get(k.as_str()) {
                    write_jcs(x, out)?;
                }
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn write_str(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{8}' => out.extend_from_slice(b"\\b"),
            '\u{c}' => out.extend_from_slice(b"\\f"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\r' => out.extend_from_slice(b"\\r"),
            '\t' => out.extend_from_slice(b"\\t"),
            c if u32::from(c) < 0x20 => {
                out.extend_from_slice(format!("\\u{:04x}", u32::from(c)).as_bytes())
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn jcs_rfc8785_rules() {
        // keys by UTF-16 code units: U+1F600 (0xD83D...) before U+FB33, the reverse of code-point order; the same
        // vector as tools/fixture-ref/nvx.py selftest
        let v = json!({"b": [true, false, 0], "a": "x\u{f}\n\"\\é", "\u{fb33}": 2, "\u{1f600}": 1});
        let want =
            "{\"a\":\"x\\u000f\\n\\\"\\\\é\",\"b\":[true,false,0],\"\u{1f600}\":1,\"\u{fb33}\":2}";
        assert_eq!(jcs(&v).unwrap(), want.as_bytes());
    }

    #[test]
    fn strict_parser_rejects_and_accepts() {
        for bad in [
            &b"{\"a\":1,\"a\":2}"[..],
            b"{\"a\":1.5}",
            b"{\"a\":null}",
            b"{\"a\":-1}",
            b"{\"a\":9007199254740992}",
            b"{} x",
        ] {
            assert!(
                parse_strict(bad, false).is_err(),
                "{:?}",
                std::str::from_utf8(bad)
            );
        }
        assert!(parse_strict(b"{\"a\":null}", true).is_ok());
        assert_eq!(
            parse_strict(b"{\"a\":[1,\"x\",true]}", false).unwrap(),
            json!({"a": [1, "x", true]})
        );
    }

    #[test]
    fn ijson_refuses_noncharacters_and_unpaired_surrogates_in_keys_and_values() {
        // DENY (RFC 7493 §2.1): noncharacters as a value and as a key, escaped and raw, and unpaired surrogates
        for bad in [
            &b"{\"m\":\"\\ufdd0\"}"[..],
            b"{\"m\":\"\\ufdef\"}",
            b"{\"m\":\"\\ufffe\"}",
            b"{\"m\":\"\\uffff\"}",
            b"{\"m\":\"\\udbff\\udfff\"}", // U+10FFFF as an escaped pair
            "{\"m\":\"\u{1fffe}\"}".as_bytes(),
            "{\"\u{fdd0}\":1}".as_bytes(),
            b"{\"k\\ufffe\":1}",
            b"{\"m\":\"\\ud800\"}",
            b"{\"m\":\"\\udc00\"}",
        ] {
            assert!(
                parse_strict(bad, false).is_err(),
                "{:?}",
                String::from_utf8_lossy(bad)
            );
        }
        // PRESERVE: the neighbours of every refused range, and a valid surrogate pair
        for good in [
            &b"{\"m\":\"\\ufdcf\"}"[..],
            b"{\"m\":\"\\ufdf0\"}",
            b"{\"m\":\"\\ufffd\"}",
            b"{\"m\":\"\\ud83d\\ude00\"}",
            "{\"\u{fffd}\":\"\u{10fffd}\"}".as_bytes(),
        ] {
            assert!(
                parse_strict(good, false).is_ok(),
                "{:?}",
                String::from_utf8_lossy(good)
            );
        }
    }
}
