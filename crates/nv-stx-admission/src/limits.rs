//! Limit encoding (SEAM-21 §3.5): [`LimitValue`] and its binary and JSON forms.
//!
//! [ARCH] Disabled limits, unlimited-within-parent and zero are distinct, and no numeric sentinel stands for any of
//! them (ADMIN §6 L210; INV-ADM-16).
//!
//! - **Binary record form** (§3.5): a `u8` tag, `1` `Disabled`, `2` `UnlimitedWithinParent`, `3` `Max`, followed by
//!   the `u64` limit for `3` only, big-endian as every SEAM-02 DM-CBE integer. Tag `0` and tags above `3` are
//!   refused, as are a missing or extra byte.
//! - **JSON form** (§3.5, shared with SEAM-17; feature `serde`): `{"mode": "disabled" | "unlimited_within_parent" |
//!   "max", "value": "<decimal>"}`, `value` present only with `max`, and every `u64` a canonical decimal string as
//!   for SEAM-02 generations. A JSON number, a bare value, a sign, a leading zero, an out-of-range value, an unknown
//!   key or a `value` with another mode is refused.

use core::fmt;

/// One limit (SEAM-21 §3.5; OD-ADM-03 (a): `Disabled` is "not counted or enforced at this scope").
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum LimitValue {
    /// This scope neither counts nor enforces the dimension; ancestors still enforce through their own counters.
    Disabled,
    /// Counted here; bounded only by the effective ceilings of ancestors and orthogonal principal constraints.
    UnlimitedWithinParent,
    /// Counted and enforced here. `Max(0)` means nothing may be admitted.
    Max(u64),
}

/// Why a limit's encoded form was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum LimitValueError {
    /// The binary tag is `0` or not registered (§3.5: tag `0` is invalid).
    Tag(u8),
    /// The bytes end before the value does.
    Truncated,
    /// Bytes follow the value.
    TrailingBytes,
}

impl fmt::Display for LimitValueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tag(t) => write!(f, "limit tag {t} is not 1, 2 or 3"),
            Self::Truncated => f.write_str("the limit is truncated"),
            Self::TrailingBytes => f.write_str("bytes follow the limit"),
        }
    }
}

impl std::error::Error for LimitValueError {}

const TAG_DISABLED: u8 = 1;
const TAG_UNLIMITED_WITHIN_PARENT: u8 = 2;
const TAG_MAX: u8 = 3;

impl LimitValue {
    /// Appends the binary record form (§3.5) to `out`.
    pub fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::Disabled => out.push(TAG_DISABLED),
            Self::UnlimitedWithinParent => out.push(TAG_UNLIMITED_WITHIN_PARENT),
            Self::Max(n) => {
                out.push(TAG_MAX);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    /// The binary record form (§3.5) as a new vector.
    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9);
        self.encode(&mut v);
        v
    }

    /// Decodes exactly one limit from `bytes`.
    ///
    /// # Errors
    /// [`LimitValueError::Tag`] for tag `0` or above `3` (SEAM-21 INV-ADM-16), [`LimitValueError::Truncated`] for a
    /// short input, [`LimitValueError::TrailingBytes`] for a long one.
    pub fn decode(bytes: &[u8]) -> Result<Self, LimitValueError> {
        let (&tag, rest) = bytes.split_first().ok_or(LimitValueError::Truncated)?;
        // SEAM-21 INV-ADM-16: tag 0 and unregistered tags are refused, never read as a default
        let (v, rest) = match tag {
            TAG_DISABLED => (Self::Disabled, rest),
            TAG_UNLIMITED_WITHIN_PARENT => (Self::UnlimitedWithinParent, rest),
            TAG_MAX => {
                let (n, rest) = rest
                    .split_first_chunk::<8>()
                    .ok_or(LimitValueError::Truncated)?;
                (Self::Max(u64::from_be_bytes(*n)), rest)
            }
            t => return Err(LimitValueError::Tag(t)),
        };
        if rest.is_empty() {
            Ok(v)
        } else {
            Err(LimitValueError::TrailingBytes)
        }
    }

    /// Whether this scope admits `n` more units with `used` already counted, ignoring ancestors (`Disabled` and
    /// `UnlimitedWithinParent` defer to them; `Max(0)` admits nothing).
    #[must_use]
    pub fn admits_here(self, used: u64, n: u64) -> bool {
        match self {
            Self::Disabled | Self::UnlimitedWithinParent => true,
            Self::Max(max) => used.checked_add(n).is_some_and(|t| t <= max),
        }
    }
}

/// Best effort above `guaranteed` (SEAM-21 §3.5 `BurstPolicy`).
///
/// Binary record form (INVENTED in SEAM-21 slice 1; §3.5 gives `LimitValue`'s tags only, and the SEAM-21 changelog
/// row recording this one is owed): a `u8` tag, `1` `None`, `2` `UpToCeiling`, `3` `Max` followed by its `u64`,
/// big-endian; tag `0`, tags above `3` and a missing or extra byte are refused, as for [`LimitValue`].
/// JSON form (§3.5's example `{"mode": "up_to_ceiling"}`): `{"mode": "none" | "up_to_ceiling" | "max", "value":
/// "<decimal>"}`, `value` present only with `max`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum BurstPolicy {
    /// No burst above `guaranteed`.
    None,
    /// Burst up to the effective ceiling.
    UpToCeiling,
    /// Burst up to this many units.
    Max(u64),
}

const BURST_NONE: u8 = 1;
const BURST_UP_TO_CEILING: u8 = 2;
const BURST_MAX: u8 = 3;

/// One tagged value of the form `tag [u64 BE]` from the front of `bytes`: the tag and, for `with_value`, the `u64`.
fn tagged(bytes: &[u8], with_value: u8) -> Result<(u8, Option<u64>, &[u8]), LimitValueError> {
    let (&tag, rest) = bytes.split_first().ok_or(LimitValueError::Truncated)?;
    if tag == with_value {
        let (n, rest) = rest
            .split_first_chunk::<8>()
            .ok_or(LimitValueError::Truncated)?;
        Ok((tag, Some(u64::from_be_bytes(*n)), rest))
    } else {
        Ok((tag, None, rest))
    }
}

impl LimitValue {
    /// Decodes one limit from the front of `bytes`, returning the rest.
    fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), LimitValueError> {
        let (tag, n, rest) = tagged(bytes, TAG_MAX)?;
        // SEAM-21 INV-ADM-16: tag 0 and unregistered tags are refused, never read as a default
        let v = match (tag, n) {
            (TAG_DISABLED, _) => Self::Disabled,
            (TAG_UNLIMITED_WITHIN_PARENT, _) => Self::UnlimitedWithinParent,
            (TAG_MAX, Some(n)) => Self::Max(n),
            (t, _) => return Err(LimitValueError::Tag(t)),
        };
        Ok((v, rest))
    }
}

impl BurstPolicy {
    /// Appends the binary record form to `out`.
    pub fn encode(self, out: &mut Vec<u8>) {
        match self {
            Self::None => out.push(BURST_NONE),
            Self::UpToCeiling => out.push(BURST_UP_TO_CEILING),
            Self::Max(n) => {
                out.push(BURST_MAX);
                out.extend_from_slice(&n.to_be_bytes());
            }
        }
    }

    /// The binary record form as a new vector.
    #[must_use]
    pub fn to_bytes(self) -> Vec<u8> {
        let mut v = Vec::with_capacity(9);
        self.encode(&mut v);
        v
    }

    fn decode_prefix(bytes: &[u8]) -> Result<(Self, &[u8]), LimitValueError> {
        let (tag, n, rest) = tagged(bytes, BURST_MAX)?;
        let v = match (tag, n) {
            (BURST_NONE, _) => Self::None,
            (BURST_UP_TO_CEILING, _) => Self::UpToCeiling,
            (BURST_MAX, Some(n)) => Self::Max(n),
            (t, _) => return Err(LimitValueError::Tag(t)),
        };
        Ok((v, rest))
    }

    /// Decodes exactly one burst policy from `bytes`.
    ///
    /// # Errors
    /// As [`LimitValue::decode`].
    pub fn decode(bytes: &[u8]) -> Result<Self, LimitValueError> {
        let (v, rest) = Self::decode_prefix(bytes)?;
        if rest.is_empty() {
            Ok(v)
        } else {
            Err(LimitValueError::TrailingBytes)
        }
    }
}

/// One scope's terms for one dimension (SEAM-21 §3.5 `LimitTerms`).
///
/// Binary record form (INVENTED in SEAM-21 slice 1, the "record-body encoding" SEAM-03 §3.16's `LimitsAnswer` carries;
/// the SEAM-21 changelog row is owed): `ceiling` ([`LimitValue`] form) ‖ `guaranteed` (`u64` BE) ‖ `burst`
/// ([`BurstPolicy`] form), nothing after. JSON form (§3.5): `{"ceiling": LimitValue, "guaranteed": "<decimal>",
/// "burst": BurstPolicy}`, every key required, no other key.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub struct LimitTerms {
    /// The administrative ceiling; may overcommit.
    pub ceiling: LimitValue,
    /// The physical guarantee (stock) or minimum share (flow, concurrency); 0 = none.
    pub guaranteed: u64,
    /// Best effort above `guaranteed`.
    pub burst: BurstPolicy,
}

impl LimitTerms {
    /// Appends the binary record form to `out`.
    pub fn encode(&self, out: &mut Vec<u8>) {
        self.ceiling.encode(out);
        out.extend_from_slice(&self.guaranteed.to_be_bytes());
        self.burst.encode(out);
    }

    /// The binary record form as a new vector (10 to 26 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(26);
        self.encode(&mut v);
        v
    }

    /// Decodes exactly one `LimitTerms` from `bytes`.
    ///
    /// # Errors
    /// [`LimitValueError::Tag`] for a ceiling or burst tag outside 1..=3, [`LimitValueError::Truncated`] or
    /// [`LimitValueError::TrailingBytes`].
    pub fn decode(bytes: &[u8]) -> Result<Self, LimitValueError> {
        let (ceiling, rest) = LimitValue::decode_prefix(bytes)?;
        let (g, rest) = rest
            .split_first_chunk::<8>()
            .ok_or(LimitValueError::Truncated)?;
        let (burst, rest) = BurstPolicy::decode_prefix(rest)?;
        if !rest.is_empty() {
            return Err(LimitValueError::TrailingBytes);
        }
        Ok(Self {
            ceiling,
            guaranteed: u64::from_be_bytes(*g),
            burst,
        })
    }
}

/// A canonical decimal `u64`: `0` or a non-zero digit then digits, no sign, no space, within range. Built in every
/// configuration: besides the `serde` codec, `bucket::parse_if_match` reads it (#1873 gated it on `serde` while it
/// was the only caller).
pub(crate) fn parse_decimal(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    let canonical = match b {
        [b'0'] => true,
        [first, rest @ ..] => (b'1'..=b'9').contains(first) && rest.iter().all(u8::is_ascii_digit),
        [] => false,
    };
    if canonical { s.parse().ok() } else { None }
}

#[cfg(feature = "serde")]
mod json {
    use super::{LimitValue, parse_decimal};
    use serde::de::{self, Deserializer};
    use serde::ser::{SerializeStruct, Serializer};
    use serde::{Deserialize, Serialize};

    impl Serialize for LimitValue {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::Disabled => {
                    let mut st = s.serialize_struct("LimitValue", 1)?;
                    st.serialize_field("mode", "disabled")?;
                    st.end()
                }
                Self::UnlimitedWithinParent => {
                    let mut st = s.serialize_struct("LimitValue", 1)?;
                    st.serialize_field("mode", "unlimited_within_parent")?;
                    st.end()
                }
                Self::Max(n) => {
                    let mut st = s.serialize_struct("LimitValue", 2)?;
                    st.serialize_field("mode", "max")?;
                    st.serialize_field("value", &n.to_string())?;
                    st.end()
                }
            }
        }
    }

    /// The wire object: `value` is a string, so a JSON number is a type error (no numeric sentinel).
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Wire {
        mode: String,
        #[serde(default)]
        value: Option<String>,
    }

    impl<'de> Deserialize<'de> for LimitValue {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let w = Wire::deserialize(d)?;
            // SEAM-21 INV-ADM-16: one spelling per value; `value` only with `max`
            match (w.mode.as_str(), w.value) {
                ("disabled", None) => Ok(Self::Disabled),
                ("unlimited_within_parent", None) => Ok(Self::UnlimitedWithinParent),
                ("max", Some(v)) => parse_decimal(&v)
                    .map(Self::Max)
                    .ok_or_else(|| de::Error::custom("limit value is not a canonical decimal u64")),
                ("max", None) => Err(de::Error::custom("a max limit needs a value")),
                ("disabled" | "unlimited_within_parent", Some(_)) => {
                    Err(de::Error::custom("only a max limit carries a value"))
                }
                _ => Err(de::Error::custom("unknown limit mode")),
            }
        }
    }

    impl Serialize for super::BurstPolicy {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            match self {
                Self::None | Self::UpToCeiling => {
                    let mut st = s.serialize_struct("BurstPolicy", 1)?;
                    let mode = if matches!(self, Self::None) {
                        "none"
                    } else {
                        "up_to_ceiling"
                    };
                    st.serialize_field("mode", mode)?;
                    st.end()
                }
                Self::Max(n) => {
                    let mut st = s.serialize_struct("BurstPolicy", 2)?;
                    st.serialize_field("mode", "max")?;
                    st.serialize_field("value", &n.to_string())?;
                    st.end()
                }
            }
        }
    }

    impl<'de> Deserialize<'de> for super::BurstPolicy {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let w = Wire::deserialize(d)?;
            // one spelling per value; `value` only with `max`, a canonical decimal string (no numeric sentinel)
            match (w.mode.as_str(), w.value) {
                ("none", None) => Ok(Self::None),
                ("up_to_ceiling", None) => Ok(Self::UpToCeiling),
                ("max", Some(v)) => parse_decimal(&v)
                    .map(Self::Max)
                    .ok_or_else(|| de::Error::custom("burst value is not a canonical decimal u64")),
                ("max", None) => Err(de::Error::custom("a max burst needs a value")),
                ("none" | "up_to_ceiling", Some(_)) => {
                    Err(de::Error::custom("only a max burst carries a value"))
                }
                _ => Err(de::Error::custom("unknown burst mode")),
            }
        }
    }

    impl Serialize for super::LimitTerms {
        fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
            let mut st = s.serialize_struct("LimitTerms", 3)?;
            st.serialize_field("ceiling", &self.ceiling)?;
            st.serialize_field("guaranteed", &self.guaranteed.to_string())?;
            st.serialize_field("burst", &self.burst)?;
            st.end()
        }
    }

    /// The wire object of `LimitTerms`: every key required, no other key, `guaranteed` a string.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct TermsWire {
        ceiling: LimitValue,
        guaranteed: String,
        burst: super::BurstPolicy,
    }

    impl<'de> Deserialize<'de> for super::LimitTerms {
        fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
            let w = TermsWire::deserialize(d)?;
            let guaranteed = parse_decimal(&w.guaranteed)
                .ok_or_else(|| de::Error::custom("guaranteed is not a canonical decimal u64"))?;
            Ok(Self {
                ceiling: w.ceiling,
                guaranteed,
                burst: w.burst,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decimal_is_canonical_only() {
        assert_eq!(parse_decimal("0"), Some(0));
        assert_eq!(parse_decimal("18446744073709551615"), Some(u64::MAX));
        for bad in [
            "",
            "00",
            "01",
            "+1",
            "-1",
            " 1",
            "1 ",
            "1e3",
            "18446744073709551616",
            "0x10",
        ] {
            assert_eq!(parse_decimal(bad), None, "{bad:?}");
        }
    }

    /// The binary forms of `BurstPolicy` and `LimitTerms` round trip; tag 0, an unknown tag, a truncated or trailing
    /// form is refused (the golden cases are CT-ADM-01's `limit-terms` fixture).
    #[test]
    fn burst_and_terms_binary_round_trip_and_refuse_bad_tags() {
        for b in [
            BurstPolicy::None,
            BurstPolicy::UpToCeiling,
            BurstPolicy::Max(0),
            BurstPolicy::Max(u64::MAX),
        ] {
            assert_eq!(BurstPolicy::decode(&b.to_bytes()), Ok(b));
        }
        assert_eq!(BurstPolicy::decode(&[0]), Err(LimitValueError::Tag(0)));
        assert_eq!(BurstPolicy::decode(&[4]), Err(LimitValueError::Tag(4)));
        assert_eq!(
            BurstPolicy::decode(&[3, 0]),
            Err(LimitValueError::Truncated)
        );
        assert_eq!(
            BurstPolicy::decode(&[1, 0]),
            Err(LimitValueError::TrailingBytes)
        );
        let t = LimitTerms {
            ceiling: LimitValue::Max(7),
            guaranteed: 2,
            burst: BurstPolicy::Max(9),
        };
        assert_eq!(t.to_bytes().len(), 26);
        assert_eq!(LimitTerms::decode(&t.to_bytes()), Ok(t));
        let mut bad = t.to_bytes();
        bad[0] = 0;
        assert_eq!(LimitTerms::decode(&bad), Err(LimitValueError::Tag(0)));
        let mut long = t.to_bytes();
        long.push(0);
        assert_eq!(
            LimitTerms::decode(&long),
            Err(LimitValueError::TrailingBytes)
        );
        assert_eq!(
            LimitTerms::decode(&t.to_bytes()[..25]),
            Err(LimitValueError::Truncated)
        );
    }

    #[test]
    fn max_zero_admits_nothing_and_the_others_defer() {
        assert!(!LimitValue::Max(0).admits_here(0, 1));
        assert!(LimitValue::Max(0).admits_here(0, 0));
        assert!(LimitValue::Max(10).admits_here(4, 6));
        assert!(!LimitValue::Max(10).admits_here(4, 7));
        assert!(!LimitValue::Max(u64::MAX).admits_here(u64::MAX, 1));
        assert!(LimitValue::Disabled.admits_here(u64::MAX, u64::MAX));
        assert!(LimitValue::UnlimitedWithinParent.admits_here(u64::MAX, u64::MAX));
    }
}
