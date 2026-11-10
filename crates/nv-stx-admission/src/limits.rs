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

/// A canonical decimal `u64`: `0` or a non-zero digit then digits, no sign, no space, within range. Only the `serde`
/// codec reads it, so a build without `serde` (as a dependency of nv-stx-agent) must not compile it as dead code.
#[cfg(any(feature = "serde", test))]
fn parse_decimal(s: &str) -> Option<u64> {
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
