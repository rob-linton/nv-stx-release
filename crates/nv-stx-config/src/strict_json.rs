//! JSON read strictly: a duplicate object key, at any depth, is refused (SEAM-19 §3.27, 0.29).
//!
//! `serde_json::Value` keeps the last of two equal keys, so a digest computed over it would cover a value the file's
//! first occurrence contradicts, and `tests/benchmarks/m0/bom/bom-digest.py` (the oracle) refuses such a file. Reading
//! through [`parse`] makes the Rust side refuse it too, so the value digested is the one compared.

use std::collections::BTreeSet;
use std::fmt;

use serde::de::{self, Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;

/// Why a document is not strict JSON.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum StrictJsonError {
    /// Not JSON, or an object holds one key twice (the parser's message names it).
    Refused(String),
}

impl fmt::Display for StrictJsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Refused(m) => write!(f, "not strict JSON: {m}"),
        }
    }
}

impl std::error::Error for StrictJsonError {}

/// Parses `text`, refusing a duplicate key in any object.
///
/// # Errors
/// [`StrictJsonError::Refused`] for invalid JSON or a duplicate key.
pub(crate) fn parse(text: &str) -> Result<Value, StrictJsonError> {
    serde_json::from_str::<NoDuplicateKeys>(text)
        .map_err(|e| StrictJsonError::Refused(e.to_string()))?;
    serde_json::from_str::<Value>(text).map_err(|e| StrictJsonError::Refused(e.to_string()))
}

/// A visitor that accepts any JSON value and fails on the second occurrence of a key within one object.
struct NoDuplicateKeys;

impl<'de> Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        d.deserialize_any(NoDuplicateKeysVisitor)
    }
}

struct NoDuplicateKeysVisitor;

impl<'de> Visitor<'de> for NoDuplicateKeysVisitor {
    type Value = NoDuplicateKeys;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }
    fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_str<E>(self, _: &str) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(NoDuplicateKeys)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        while seq.next_element::<NoDuplicateKeys>()?.is_some() {}
        Ok(NoDuplicateKeys)
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut seen = BTreeSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("duplicate key {key:?}")));
            }
            map.next_value::<NoDuplicateKeys>()?;
        }
        Ok(NoDuplicateKeys)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // test module; SEAM-01 §3.11

    use super::*;

    /// DENY: a duplicate key at the top, nested in an object, and in an object inside an array. PRESERVE: the same
    /// key in two sibling objects, and every JSON value type.
    #[test]
    fn duplicate_keys_are_refused_at_every_depth() {
        for bad in [
            r#"{"a":1,"a":1}"#,
            r#"{"a":{"b":1,"b":2}}"#,
            r#"{"a":[{"c":1},{"c":2,"c":3}]}"#,
            r#"{"a":1"#,
        ] {
            assert!(parse(bad).is_err(), "{bad}");
        }
        let v = parse(r#"{"a":{"k":1},"b":{"k":[true,null,"x",-2,1.5]}}"#).unwrap();
        assert_eq!(v.pointer("/b/k/3"), Some(&Value::from(-2)));
    }
}
