//! Footprint measurements (SEAM-17 §3.11.1, 0.17): `Measured<T>` and its JSON form.
//!
//! WP-D0-04 task 9, T2. SEAM-19 owns how a value is measured; this module fixes only the wire shape.
//!
//! A footprint value is either a measurement (`value`, the window `interval_s` it belongs to, the `method` that
//! produced it and the authority time `as_of` at the window's end) or an explicit `Unavailable` with a reason. The
//! type has no `Default`, so nothing can turn a failed read into a measured `0` (INV-MGT-44).
//!
//! The JSON form is an internally tagged object:
//! - `{"status": "measured", "value": <T>, "interval_s": <u32 >= 1>, "method": <non-empty>, "as_of": <Rfc3339Millis>}`
//! - `{"status": "unavailable", "reason": <non-empty>}`
//!
//! Any other `status`, a missing, null, duplicate or unknown member, a member of the other variant, an empty
//! `method` or `reason` and `interval_s: 0` are refused by deserialization itself, not only by the JSON schema.
//! The decoder is written by hand: a JSON object only (never an array), read into a private wire struct with
//! `deny_unknown_fields` and optional members that refuse `null`, then validated per variant, so every rule above is
//! explicit code with its own test.
//!
//! Each `T`'s `value` form belongs to the type, never to the value ([`MeasuredValue`]): a `u64` is always a
//! canonical decimal string (OD-MGT-38 (b)); `u32`, `u16` and `u8` are JSON integers within range.

use std::fmt;
use std::marker::PhantomData;

use serde::de::value::MapAccessDeserializer;
use serde::de::{MapAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::meta::Rfc3339Millis;

/// `GET /v1/system/footprint` (SEAM-17 §3.11.1; `nv-stxctl node footprint`): the node's own core footprint report,
/// SEAM-19 §3.23 `FootprintReport` (`schemas/telemetry/footprint-report.v1.schema.json`), on demand. Node authority
/// only, for an unrestricted `node.admin` session.
pub const FOOTPRINT_PATH: &str = "/v1/system/footprint";

mod private {
    /// Seals [`super::MeasuredValue`]: only this crate decides which `T`s SEAM-17 allows and their JSON form.
    pub trait Sealed {}
}

/// A type a [`Measured`] value may carry, and the JSON form of its `value` member (SEAM-17 §3.11.1).
///
/// Implemented only for `u64` (a canonical decimal string: digits only, no sign, no leading zero except `"0"`
/// itself, at most `u64::MAX`; a JSON number is refused) and for `u32`, `u16` and `u8` (a JSON integer within the
/// type's range; a string is refused). `Decimal` gets an implementation, in §3.16's `ExactDecimal` canonical string
/// form, when `ExactDecimal` is built. SEAM-17 0.17 allows no float `T`, so this does not compile:
///
/// ```compile_fail,E0277
/// use nv_stx_mgmt_api::footprint::Measured;
/// let _no_float = Measured::<f64>::unavailable("SEAM-17 0.17 has no float T");
/// ```
///
/// while the same call with an allowed `T` does:
///
/// ```
/// use nv_stx_mgmt_api::footprint::Measured;
/// assert!(Measured::<u64>::unavailable("memory.current absent").is_ok());
/// ```
pub trait MeasuredValue: private::Sealed + Sized {
    /// Writes `self` in this type's JSON `value` form.
    fn serialize_value<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error>;

    /// Reads a `value` member, refusing anything outside this type's JSON form.
    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>;
}

impl private::Sealed for u64 {}

impl MeasuredValue for u64 {
    fn serialize_value<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }

    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        let canonical = !s.is_empty()
            && s.bytes().all(|b| b.is_ascii_digit())
            && (s == "0" || !s.starts_with('0'));
        if !canonical {
            return Err(<D::Error as serde::de::Error>::custom(
                "a u64 measured value must be a canonical decimal string",
            ));
        }
        s.parse::<u64>()
            .map_err(|_| <D::Error as serde::de::Error>::custom("measured value is above u64::MAX"))
    }
}

impl private::Sealed for u32 {}

impl MeasuredValue for u32 {
    fn serialize_value<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u32(*self)
    }

    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <u32 as Deserialize<'de>>::deserialize(deserializer)
    }
}

impl private::Sealed for u16 {}

impl MeasuredValue for u16 {
    fn serialize_value<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u16(*self)
    }

    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <u16 as Deserialize<'de>>::deserialize(deserializer)
    }
}

impl private::Sealed for u8 {}

impl MeasuredValue for u8 {
    fn serialize_value<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_u8(*self)
    }

    fn deserialize_value<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        <u8 as Deserialize<'de>>::deserialize(deserializer)
    }
}

/// Why a [`Measured`] value was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MeasuredError {
    /// `interval_s` is 0; a window is at least one second.
    ZeroInterval,
    /// `method` is empty.
    EmptyMethod,
    /// `reason` is empty.
    EmptyReason,
}

impl MeasuredError {
    /// Short description, used as the (de)serialization error text.
    pub const fn describe(self) -> &'static str {
        match self {
            Self::ZeroInterval => "interval_s must be at least 1",
            Self::EmptyMethod => "method must not be empty",
            Self::EmptyReason => "reason must not be empty",
        }
    }
}

impl fmt::Display for MeasuredError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.describe())
    }
}

impl std::error::Error for MeasuredError {}

/// One footprint value: a measurement or an explicit absence (SEAM-17 §3.11.1). No `Default` on purpose.
///
/// Build it with [`Measured::reading`] or [`Measured::unavailable`], which refuse what the wire refuses. Both
/// serialization and deserialization check the same rules, so a variant built directly with an invalid field
/// cannot reach the wire either. The variant `Measured::Measured` is the Rust shape SEAM-17 §3.11.1 writes.
#[allow(
    clippy::enum_variant_names,
    reason = "the variant names are the seam's Rust shape"
)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Measured<T: MeasuredValue> {
    /// A measured value.
    Measured {
        /// The value, in `T`'s JSON form on the wire.
        value: T,
        /// Length in seconds of the window the value belongs to; at least 1.
        interval_s: u32,
        /// How the value was measured (SEAM-19); non-empty.
        method: String,
        /// The authority time at the end of the window.
        as_of: Rfc3339Millis,
    },
    /// No measurement is available.
    Unavailable {
        /// Why not; non-empty.
        reason: String,
    },
}

fn check_measured(interval_s: u32, method: &str) -> Result<(), MeasuredError> {
    if interval_s == 0 {
        Err(MeasuredError::ZeroInterval)
    } else if method.is_empty() {
        Err(MeasuredError::EmptyMethod)
    } else {
        Ok(())
    }
}

fn check_reason(reason: &str) -> Result<(), MeasuredError> {
    if reason.is_empty() {
        Err(MeasuredError::EmptyReason)
    } else {
        Ok(())
    }
}

impl<T: MeasuredValue> Measured<T> {
    /// A measurement. Refuses `interval_s` 0 and an empty `method`.
    pub fn reading(
        value: T,
        interval_s: u32,
        method: impl Into<String>,
        as_of: Rfc3339Millis,
    ) -> Result<Self, MeasuredError> {
        let method = method.into();
        check_measured(interval_s, &method)?;
        Ok(Self::Measured {
            value,
            interval_s,
            method,
            as_of,
        })
    }

    /// An explicit absence. Refuses an empty `reason`.
    pub fn unavailable(reason: impl Into<String>) -> Result<Self, MeasuredError> {
        let reason = reason.into();
        check_reason(&reason)?;
        Ok(Self::Unavailable { reason })
    }

    /// The measured value, or `None` when unavailable.
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Measured { value, .. } => Some(value),
            Self::Unavailable { .. } => None,
        }
    }

    /// Whether this is a measurement.
    pub fn is_measured(&self) -> bool {
        matches!(self, Self::Measured { .. })
    }

    /// Why no measurement is available, or `None` for a measurement.
    pub fn reason(&self) -> Option<&str> {
        match self {
            Self::Measured { .. } => None,
            Self::Unavailable { reason } => Some(reason),
        }
    }
}

/// Serializes a borrowed `T` in its `value` form.
struct ValueForm<'a, T>(&'a T);

impl<T: MeasuredValue> Serialize for ValueForm<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize_value(serializer)
    }
}

impl<T: MeasuredValue> Serialize for Measured<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeStruct as _;
        match self {
            Self::Measured {
                value,
                interval_s,
                method,
                as_of,
            } => {
                check_measured(*interval_s, method)
                    .map_err(|e| <S::Error as serde::ser::Error>::custom(e.describe()))?;
                let mut s = serializer.serialize_struct("Measured", 5)?;
                s.serialize_field("status", "measured")?;
                s.serialize_field("value", &ValueForm(value))?;
                s.serialize_field("interval_s", interval_s)?;
                s.serialize_field("method", method)?;
                s.serialize_field("as_of", as_of)?;
                s.end()
            }
            Self::Unavailable { reason } => {
                check_reason(reason)
                    .map_err(|e| <S::Error as serde::ser::Error>::custom(e.describe()))?;
                // SEAM-17 INV-MGT-44: an unavailable reading carries no value member, never a measured 0.
                let mut s = serializer.serialize_struct("Measured", 2)?;
                s.serialize_field("status", "unavailable")?;
                s.serialize_field("reason", reason)?;
                s.end()
            }
        }
    }
}

/// Reads a member that is present: `null` is refused like any other wrong type, never read as absent.
fn present<'de, D, X>(deserializer: D) -> Result<Option<X>, D::Error>
where
    D: Deserializer<'de>,
    X: Deserialize<'de>,
{
    X::deserialize(deserializer).map(Some)
}

/// Reads a present `value` member in `T`'s JSON form.
fn present_value<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: MeasuredValue,
{
    T::deserialize_value(deserializer).map(Some)
}

/// Every member either variant may carry. Unknown and duplicate members are refused here; which members a
/// variant may carry is checked in [`MeasuredWire::into_measured`].
#[derive(Deserialize)]
#[serde(deny_unknown_fields, bound(deserialize = "T: MeasuredValue"))]
struct MeasuredWire<T> {
    #[serde(default, deserialize_with = "present")]
    status: Option<String>,
    #[serde(default, deserialize_with = "present_value")]
    value: Option<T>,
    #[serde(default, deserialize_with = "present")]
    interval_s: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    method: Option<String>,
    #[serde(default, deserialize_with = "present")]
    as_of: Option<Rfc3339Millis>,
    #[serde(default, deserialize_with = "present")]
    reason: Option<String>,
}

impl<T: MeasuredValue> MeasuredWire<T> {
    fn into_measured(self) -> Result<Measured<T>, &'static str> {
        let status = self.status.ok_or("missing field `status`")?;
        match status.as_str() {
            "measured" => {
                if self.reason.is_some() {
                    return Err("unknown field `reason` for status `measured`");
                }
                let value = self.value.ok_or("missing field `value`")?;
                let interval_s = self.interval_s.ok_or("missing field `interval_s`")?;
                let method = self.method.ok_or("missing field `method`")?;
                let as_of = self.as_of.ok_or("missing field `as_of`")?;
                Measured::reading(value, interval_s, method, as_of).map_err(MeasuredError::describe)
            }
            "unavailable" => {
                if self.value.is_some()
                    || self.interval_s.is_some()
                    || self.method.is_some()
                    || self.as_of.is_some()
                {
                    return Err("status `unavailable` carries only `reason`");
                }
                let reason = self.reason.ok_or("missing field `reason`")?;
                Measured::unavailable(reason).map_err(MeasuredError::describe)
            }
            _ => Err("status must be `measured` or `unavailable`"),
        }
    }
}

/// Accepts only a JSON object. A derived struct decoder also takes an array of the members in order; the wire form
/// is an object, so the derived decoder is reached only through a map.
struct ObjectOnly<T>(PhantomData<T>);

impl<'de, T: MeasuredValue> Visitor<'de> for ObjectOnly<T> {
    type Value = MeasuredWire<T>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Measured object")
    }

    fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
        MeasuredWire::deserialize(MapAccessDeserializer::new(map))
    }
}

impl<'de, T: MeasuredValue> Deserialize<'de> for Measured<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_map(ObjectOnly(PhantomData))?
            .into_measured()
            .map_err(<D::Error as serde::de::Error>::custom)
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const AS_OF: &str = "2026-11-05T07:00:00.000Z";
    const METHOD: &str = "cgroup2 memory.current";

    fn ts() -> Rfc3339Millis {
        Rfc3339Millis::parse(AS_OF).unwrap()
    }

    /// A valid measured object with `value` replaced.
    fn measured_with(value: Value) -> Value {
        json!({"status": "measured", "value": value, "interval_s": 30, "method": METHOD, "as_of": AS_OF})
    }

    /// Decodes from the JSON text, as the wire carries it.
    fn de<T: MeasuredValue>(v: &Value) -> Result<Measured<T>, serde_json::Error> {
        serde_json::from_str(&v.to_string())
    }

    /// `v` with member `k` removed.
    fn without(mut v: Value, k: &str) -> Value {
        v.as_object_mut().unwrap().remove(k).unwrap();
        v
    }

    /// `v` with member `k` set to `x`.
    fn with(mut v: Value, k: &str, x: Value) -> Value {
        v.as_object_mut().unwrap().insert(k.to_owned(), x);
        v
    }

    #[test]
    fn u64_json_number_refused_decimal_string_accepted() {
        assert!(de::<u64>(&measured_with(json!(5))).is_err());
        let ok = de::<u64>(&measured_with(json!("5"))).unwrap();
        assert_eq!(ok.value(), Some(&5));
    }

    #[test]
    fn u64_non_canonical_strings_refused_canonical_bounds_accepted() {
        for bad in [
            "05",
            "-1",
            "+1",
            "",
            "18446744073709551616",
            " 5",
            "5.0",
            "1e3",
        ] {
            assert!(
                de::<u64>(&measured_with(json!(bad))).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert_eq!(
            de::<u64>(&measured_with(json!("0"))).unwrap().value(),
            Some(&0)
        );
        assert_eq!(
            de::<u64>(&measured_with(json!("18446744073709551615")))
                .unwrap()
                .value(),
            Some(&u64::MAX)
        );
    }

    #[test]
    fn u64_max_serializes_as_decimal_string() {
        let m = Measured::reading(u64::MAX, 30, METHOD, ts()).unwrap();
        assert_eq!(
            serde_json::to_string(&m).unwrap(),
            r#"{"status":"measured","value":"18446744073709551615","interval_s":30,"method":"cgroup2 memory.current","as_of":"2026-11-05T07:00:00.000Z"}"#
        );
    }

    #[test]
    fn u32_integer_accepted_string_and_overflow_refused() {
        assert_eq!(
            de::<u32>(&measured_with(json!(5))).unwrap().value(),
            Some(&5)
        );
        assert!(de::<u32>(&measured_with(json!("5"))).is_err());
        assert!(de::<u32>(&measured_with(json!(4_294_967_296u64))).is_err());
        assert_eq!(
            de::<u32>(&measured_with(json!(u32::MAX))).unwrap().value(),
            Some(&u32::MAX)
        );
        let m = Measured::reading(7u32, 1, METHOD, ts()).unwrap();
        assert_eq!(serde_json::to_value(&m).unwrap()["value"], json!(7));
    }

    #[test]
    fn u16_and_u8_ranges() {
        assert!(de::<u16>(&measured_with(json!(65_536))).is_err());
        assert_eq!(
            de::<u16>(&measured_with(json!(65_535))).unwrap().value(),
            Some(&u16::MAX)
        );
        assert!(de::<u8>(&measured_with(json!(256))).is_err());
        assert!(de::<u8>(&measured_with(json!(-1))).is_err());
        assert_eq!(
            de::<u8>(&measured_with(json!(255))).unwrap().value(),
            Some(&u8::MAX)
        );
    }

    #[test]
    fn interval_zero_refused_one_accepted() {
        let base = measured_with(json!("5"));
        assert!(de::<u64>(&with(base.clone(), "interval_s", json!(0))).is_err());
        assert!(de::<u64>(&with(base, "interval_s", json!(1))).is_ok());
        assert_eq!(
            Measured::reading(5u64, 0, METHOD, ts()),
            Err(MeasuredError::ZeroInterval)
        );
        assert!(Measured::reading(5u64, 1, METHOD, ts()).is_ok());
    }

    #[test]
    fn unknown_and_missing_status_refused() {
        let base = measured_with(json!("5"));
        assert!(de::<u64>(&with(base.clone(), "status", json!("estimated"))).is_err());
        assert!(de::<u64>(&with(base.clone(), "status", json!("Measured"))).is_err());
        assert!(de::<u64>(&with(base.clone(), "status", json!({"measured": null}))).is_err());
        assert!(de::<u64>(&without(base.clone(), "status")).is_err());
        assert!(de::<u64>(&base).is_ok());
        assert!(de::<u64>(&json!({"reason": "x"})).is_err());
        assert!(de::<u64>(&json!({"status": "unavailable", "reason": "x"})).is_ok());
    }

    #[test]
    fn unknown_member_refused_in_both_variants() {
        let measured = measured_with(json!("5"));
        assert!(de::<u64>(&with(measured.clone(), "extra", json!(1))).is_err());
        assert!(de::<u64>(&with(measured.clone(), "reason", json!("x"))).is_err());
        assert!(de::<u64>(&measured).is_ok());

        let unavailable = json!({"status": "unavailable", "reason": "file absent"});
        assert!(de::<u64>(&with(unavailable.clone(), "extra", json!(1))).is_err());
        for (k, v) in [
            ("value", json!("0")),
            ("interval_s", json!(30)),
            ("method", json!(METHOD)),
            ("as_of", json!(AS_OF)),
        ] {
            assert!(
                de::<u64>(&with(unavailable.clone(), k, v)).is_err(),
                "unavailable with {k} must be refused"
            );
        }
        assert!(de::<u64>(&unavailable).is_ok());
    }

    #[test]
    fn null_and_duplicate_members_refused() {
        let unavailable = json!({"status": "unavailable", "reason": "file absent"});
        assert!(de::<u64>(&with(unavailable.clone(), "value", Value::Null)).is_err());
        assert!(de::<u64>(&with(unavailable, "reason", Value::Null)).is_err());
        assert!(de::<u64>(&with(measured_with(json!("5")), "reason", Value::Null)).is_err());
        assert!(de::<u64>(&measured_with(Value::Null)).is_err());

        let dup = r#"{"status":"unavailable","reason":"a","reason":"b"}"#;
        assert!(serde_json::from_str::<Measured<u64>>(dup).is_err());
        let single = r#"{"status":"unavailable","reason":"a"}"#;
        assert!(serde_json::from_str::<Measured<u64>>(single).is_ok());
    }

    #[test]
    fn only_an_object_is_accepted() {
        let array = r#"["measured","5",30,"cgroup2 memory.current","2026-11-05T07:00:00.000Z"]"#;
        assert!(serde_json::from_str::<Measured<u64>>(array).is_err());
        assert!(serde_json::from_str::<Measured<u64>>(r#""measured""#).is_err());
        assert!(serde_json::from_str::<Measured<u64>>("null").is_err());
        let object = r#"{"status":"measured","value":"5","interval_s":30,"method":"cgroup2 memory.current","as_of":"2026-11-05T07:00:00.000Z"}"#;
        assert!(serde_json::from_str::<Measured<u64>>(object).is_ok());
    }

    #[test]
    fn missing_member_refused() {
        let base = measured_with(json!("5"));
        for k in ["value", "interval_s", "method", "as_of"] {
            assert!(
                de::<u64>(&without(base.clone(), k)).is_err(),
                "measured without {k} must be refused"
            );
        }
        assert!(de::<u64>(&base).is_ok());
        assert!(de::<u64>(&json!({"status": "unavailable"})).is_err());
    }

    #[test]
    fn empty_method_and_reason_refused() {
        let base = measured_with(json!("5"));
        assert!(de::<u64>(&with(base.clone(), "method", json!(""))).is_err());
        assert!(de::<u64>(&with(base, "method", json!("x"))).is_ok());
        assert!(de::<u64>(&json!({"status": "unavailable", "reason": ""})).is_err());
        assert!(de::<u64>(&json!({"status": "unavailable", "reason": "x"})).is_ok());
        assert_eq!(
            Measured::reading(5u64, 30, "", ts()),
            Err(MeasuredError::EmptyMethod)
        );
        assert_eq!(
            Measured::<u64>::unavailable(""),
            Err(MeasuredError::EmptyReason)
        );
        assert!(Measured::<u64>::unavailable("x").is_ok());
    }

    #[test]
    fn as_of_must_be_utc_millis() {
        let base = measured_with(json!("5"));
        for bad in [
            "2026-11-05T07:00:00.000+00:00",
            "2026-11-05T07:00:00Z",
            "2026-11-05T07:00:00.000",
            "2026-11-05T07:00:00.000z",
        ] {
            assert!(
                de::<u64>(&with(base.clone(), "as_of", json!(bad))).is_err(),
                "{bad:?} must be refused"
            );
        }
        assert!(de::<u64>(&with(base, "as_of", json!("2026-11-05T07:00:00.000Z"))).is_ok());
    }

    /// Every structural rule, each a DENY with its PRESERVE, for one `T` whose valid value form is `value`.
    fn structural_rules_hold<T: MeasuredValue + core::fmt::Debug>(value: Value) {
        let base = measured_with(value);
        let unavailable = json!({"status": "unavailable", "reason": "x"});
        // PRESERVE: the valid forms of both variants.
        assert!(de::<T>(&base).is_ok(), "{base}");
        assert!(de::<T>(&unavailable).is_ok());
        // interval_s 0 refused, 1 accepted.
        assert!(de::<T>(&with(base.clone(), "interval_s", json!(0))).is_err());
        assert!(de::<T>(&with(base.clone(), "interval_s", json!(1))).is_ok());
        // An unknown or missing status.
        assert!(de::<T>(&with(base.clone(), "status", json!("estimated"))).is_err());
        assert!(de::<T>(&without(base.clone(), "status")).is_err());
        // An unknown member, and a member of the other variant, in both variants.
        assert!(de::<T>(&with(base.clone(), "extra", json!(1))).is_err());
        assert!(de::<T>(&with(base.clone(), "reason", json!("x"))).is_err());
        assert!(de::<T>(&with(unavailable.clone(), "extra", json!(1))).is_err());
        assert!(de::<T>(&with(unavailable.clone(), "method", json!(METHOD))).is_err());
        // A missing member.
        for k in ["value", "interval_s", "method", "as_of"] {
            assert!(de::<T>(&without(base.clone(), k)).is_err(), "without {k}");
        }
        assert!(de::<T>(&json!({"status": "unavailable"})).is_err());
        // An empty method or reason.
        assert!(de::<T>(&with(base.clone(), "method", json!(""))).is_err());
        assert!(de::<T>(&with(unavailable, "reason", json!(""))).is_err());
        // A non-UTC as_of.
        assert!(
            de::<T>(&with(
                base.clone(),
                "as_of",
                json!("2026-11-05T07:00:00.000+00:00")
            ))
            .is_err()
        );
        assert!(de::<T>(&with(base, "as_of", json!(AS_OF))).is_ok());
    }

    #[test]
    fn structural_rules_hold_for_u64_and_u32() {
        // check-gaps: the plan asks for each structural pair on both value forms.
        structural_rules_hold::<u64>(json!("5"));
        structural_rules_hold::<u32>(json!(5));
    }

    #[test]
    fn unavailable_never_serializes_a_value() {
        let m = Measured::<u64>::unavailable("memory.current absent").unwrap();
        let v = serde_json::to_value(&m).unwrap();
        let obj = v.as_object().unwrap();
        assert!(!obj.contains_key("value"));
        assert_eq!(
            v,
            json!({"status": "unavailable", "reason": "memory.current absent"})
        );
        assert_eq!(m.value(), None);
        assert!(!m.is_measured());
        assert_eq!(m.reason(), Some("memory.current absent"));
    }

    #[test]
    fn invalid_directly_built_variants_do_not_serialize() {
        let zero: Measured<u64> = Measured::Measured {
            value: 1,
            interval_s: 0,
            method: METHOD.to_owned(),
            as_of: ts(),
        };
        assert!(serde_json::to_string(&zero).is_err());
        let no_method: Measured<u64> = Measured::Measured {
            value: 1,
            interval_s: 1,
            method: String::new(),
            as_of: ts(),
        };
        assert!(serde_json::to_string(&no_method).is_err());
        let no_reason: Measured<u64> = Measured::Unavailable {
            reason: String::new(),
        };
        assert!(serde_json::to_string(&no_reason).is_err());
        let ok: Measured<u64> = Measured::Measured {
            value: 1,
            interval_s: 1,
            method: METHOD.to_owned(),
            as_of: ts(),
        };
        assert!(serde_json::to_string(&ok).is_ok());
    }

    #[test]
    fn round_trips() {
        let cases: [Measured<u64>; 3] = [
            Measured::reading(0, 1, METHOD, ts()).unwrap(),
            Measured::reading(u64::MAX, 1800, METHOD, ts()).unwrap(),
            Measured::unavailable("memory.current absent").unwrap(),
        ];
        for m in cases {
            let text = serde_json::to_string(&m).unwrap();
            assert_eq!(serde_json::from_str::<Measured<u64>>(&text).unwrap(), m);
        }
        let small = Measured::reading(42u32, 30, METHOD, ts()).unwrap();
        let text = serde_json::to_string(&small).unwrap();
        assert_eq!(serde_json::from_str::<Measured<u32>>(&text).unwrap(), small);
    }
}
