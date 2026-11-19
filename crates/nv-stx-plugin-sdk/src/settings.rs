//! Typed bucket-binding settings (WP-D1-08 task 2, slice C2; SEAM-16 §3.13, §3.22.1): the values a `#[config]` struct
//! is read from. The agent validated the binding's settings against the struct's schema when the binding was written
//! (SEAM-17 §3.16.6), and the broker hands them to the worker as canonical JSON (`config_json`, INV-EXT-45). A worker
//! reads them again here, against the same constraints the macro wrote into the schema, so a value the struct cannot
//! hold is an error the author sees, never a silent default.
//!
//! The form read is the `#[config]` subset: one flat JSON object whose values are strings, integers and booleans (a
//! [`Decimal`] field is a canonical exact-number string). An
//! unknown key, a duplicate key, a wrong type, a value outside its bounds or off its step, a missing required field, a
//! nested value, a fraction or an exponent are each refused with the field's name and the constraint, never the value.
//!
//! Authors call [`crate::Config::from_config_json`] or a context's `config::<T>()`; [`Fields`], [`Rule`] and
//! [`ConfigValue`] are the macro's.

use std::collections::BTreeMap;
use std::fmt;

/// Why a binding's settings could not be read as the `#[config]` struct: the field (or `settings` for the object) and
/// the constraint it broke. It never carries a value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigError {
    field: String,
    constraint: &'static str,
}

impl ConfigError {
    fn new(field: &str, constraint: &'static str) -> ConfigError {
        ConfigError {
            field: field.to_owned(),
            constraint,
        }
    }

    /// The field the error names (`settings` for the object itself).
    #[must_use]
    pub fn field(&self) -> &str {
        &self.field
    }

    /// The constraint the value broke.
    #[must_use]
    pub fn constraint(&self) -> &'static str {
        self.constraint
    }
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "settings {}: {}", self.field, self.constraint)
    }
}

impl std::error::Error for ConfigError {}

/// One value of the settings object.
#[doc(hidden)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// A JSON string.
    Str(String),
    /// A JSON integer (no fraction, no exponent).
    Int(i128),
    /// `true` or `false`.
    Bool(bool),
}

/// The constraints `#[config(..)]` declared on one field, as the schema states them.
#[doc(hidden)]
#[derive(Clone, Copy, Debug, Default)]
pub struct Rule {
    /// `maxLength`, in characters.
    pub max_len: Option<u64>,
    /// `enum`.
    pub one_of: Option<&'static [&'static str]>,
    /// `minimum`.
    pub min: Option<i128>,
    /// `maximum`.
    pub max: Option<i128>,
    /// `x-nv-stx-step` size; its base is `min`.
    pub step: Option<i128>,
    /// A [`Decimal`] field's `x-nv-stx-exact-number` controls.
    pub decimal: Option<DecimalRule>,
}

/// A [`Decimal`] field's controls as the schema states them (`x-nv-stx-exact-number` of kind `decimal`): canonical
/// strings, the step's base being the minimum.
#[doc(hidden)]
#[derive(Clone, Copy, Debug)]
pub struct DecimalRule {
    /// `minimum` (inclusive), also the step's base.
    pub min: &'static str,
    /// `maximum` (inclusive).
    pub max: &'static str,
    /// `step`.
    pub step: &'static str,
}

/// An exact decimal setting (PCFG §2 "Exact numeric values and increments"; SEAM-17 §3.16.4): the value of a
/// `#[config]` field declared `Decimal` with `#[config(min = "0", max = "1", step = "0.05")]`. It travels as a
/// canonical exact-number string (`"0.85"`), never a binary float, and every check on it is exact integer arithmetic,
/// so `0.85` is on a `0.05` grid and `0.3` on the grid of base `0.1` and step `0.2`.
///
/// It holds at most [`Decimal::MAX_DIGITS`] digits; a `#[config]` field's bounds keep every value it admits within
/// that.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Decimal {
    /// `value = mantissa / 10^scale`, canonical: no trailing zero after the point (`scale` is 0 for zero).
    mantissa: i128,
    scale: u32,
}

impl Decimal {
    /// The most digits (before and after the point together) a [`Decimal`] holds.
    pub const MAX_DIGITS: usize = 36;

    /// The value of a canonical exact-number string, `-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?` and never `-0` (no exponent,
    /// leading plus, redundant zero or negative zero), of at most [`Decimal::MAX_DIGITS`] digits; `None` otherwise.
    #[must_use]
    pub fn parse(s: &str) -> Option<Decimal> {
        let (neg, rest) = match s.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, s),
        };
        let (int, frac) = rest.split_once('.').unwrap_or((rest, ""));
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|c| c.is_ascii_digit());
        if !digits(int) || (int.len() > 1 && int.starts_with('0')) {
            return None;
        }
        if rest.contains('.') && (!digits(frac) || frac.ends_with('0')) {
            return None;
        }
        if neg && int == "0" && frac.is_empty() {
            return None;
        }
        if int.len() + frac.len() > Self::MAX_DIGITS {
            return None;
        }
        let magnitude: i128 = format!("{int}{frac}").parse().ok()?;
        Some(Decimal {
            mantissa: if neg { -magnitude } else { magnitude },
            scale: u32::try_from(frac.len()).ok()?,
        })
    }

    /// `value * 10^scale()`, exactly.
    #[must_use]
    pub fn mantissa(&self) -> i128 {
        self.mantissa
    }

    /// The digits after the point.
    #[must_use]
    pub fn scale(&self) -> u32 {
        self.scale
    }

    /// The magnitude split at the point, the fraction on `scale` digits (`scale` ≥ [`Self::scale`]).
    fn split(&self, scale: u32) -> (u128, u128) {
        let m = self.mantissa.unsigned_abs();
        let p = 10u128.pow(self.scale);
        (m / p, (m % p) * 10u128.pow(scale - self.scale))
    }

    /// `self` on `scale` digits after the point, if that fits.
    fn scaled(&self, scale: u32) -> Option<i128> {
        self.mantissa
            .checked_mul(10i128.checked_pow(scale.checked_sub(self.scale)?)?)
    }

    /// `(self - base) / size` is an integer (`x-nv-stx-step`), exactly; `false` for a size ≤ 0 or a value too large
    /// to place.
    #[must_use]
    pub fn on_step(&self, base: &Decimal, size: &Decimal) -> bool {
        // a digit finer than both the base's and the size's is never on the grid
        let s = base.scale.max(size.scale);
        if self.scale > s {
            return false;
        }
        match (self.scaled(s), base.scaled(s), size.scaled(s)) {
            (Some(v), Some(b), Some(z)) if z > 0 => v.checked_sub(b).is_some_and(|d| d % z == 0),
            _ => false,
        }
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        let (a_neg, b_neg) = (self.mantissa < 0, other.mantissa < 0);
        if a_neg != b_neg {
            return b_neg.cmp(&a_neg);
        }
        // the fractions on a common scale fit: each is below 10^scale ≤ 10^MAX_DIGITS
        let s = self.scale.max(other.scale);
        let magnitude = self.split(s).cmp(&other.split(s));
        if a_neg {
            magnitude.reverse()
        } else {
            magnitude
        }
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl fmt::Display for Decimal {
    /// The canonical exact-number string.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (int, frac) = self.split(self.scale);
        let sign = if self.mantissa < 0 { "-" } else { "" };
        if self.scale == 0 {
            write!(f, "{sign}{int}")
        } else {
            write!(f, "{sign}{int}.{frac:0w$}", w = self.scale as usize)
        }
    }
}

impl ConfigValue for Decimal {
    fn from_value(name: &str, v: Option<Value>, rule: &Rule) -> Result<Self, ConfigError> {
        let s = match v {
            Some(Value::Str(s)) => s,
            Some(_) => {
                return Err(ConfigError::new(
                    name,
                    "must be a string (an exact decimal such as \"0.85\")",
                ));
            }
            None => return Err(ConfigError::new(name, "required")),
        };
        if let Some(n) = rule.max_len
            && u64::try_from(s.chars().count()).unwrap_or(u64::MAX) > n
        {
            return Err(ConfigError::new(name, "longer than its maxLength"));
        }
        let d = Decimal::parse(&s)
            .ok_or_else(|| ConfigError::new(name, "not a canonical exact decimal"))?;
        let Some(r) = rule.decimal else {
            return Ok(d);
        };
        let (Some(min), Some(max), Some(step)) = (
            Decimal::parse(r.min),
            Decimal::parse(r.max),
            Decimal::parse(r.step),
        ) else {
            return Err(ConfigError::new(
                name,
                "its declared controls are malformed",
            ));
        };
        if d < min {
            return Err(ConfigError::new(name, "below its minimum"));
        }
        if d > max {
            return Err(ConfigError::new(name, "above its maximum"));
        }
        if !d.on_step(&min, &step) {
            return Err(ConfigError::new(name, "not on its step"));
        }
        Ok(d)
    }
}

/// A type one `#[config]` field may have.
#[doc(hidden)]
pub trait ConfigValue: Sized {
    /// The field `name`'s value from `v` (`None`: the key is absent), checked against `rule`.
    ///
    /// # Errors
    /// The field's name and the constraint the value broke.
    fn from_value(name: &str, v: Option<Value>, rule: &Rule) -> Result<Self, ConfigError>;
}

impl ConfigValue for String {
    fn from_value(name: &str, v: Option<Value>, rule: &Rule) -> Result<Self, ConfigError> {
        let Some(v) = v else {
            return Err(ConfigError::new(name, "required"));
        };
        let Value::Str(s) = v else {
            return Err(ConfigError::new(name, "must be a string"));
        };
        if let Some(n) = rule.max_len
            && u64::try_from(s.chars().count()).unwrap_or(u64::MAX) > n
        {
            return Err(ConfigError::new(name, "longer than its maxLength"));
        }
        if let Some(set) = rule.one_of
            && !set.contains(&s.as_str())
        {
            return Err(ConfigError::new(name, "not one of its enum values"));
        }
        Ok(s)
    }
}

impl ConfigValue for bool {
    fn from_value(name: &str, v: Option<Value>, _: &Rule) -> Result<Self, ConfigError> {
        match v {
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(ConfigError::new(name, "must be a boolean")),
            None => Err(ConfigError::new(name, "required")),
        }
    }
}

macro_rules! int_value {
    ($($t:ty),*) => {$(
        impl ConfigValue for $t {
            fn from_value(name: &str, v: Option<Value>, rule: &Rule) -> Result<Self, ConfigError> {
                let n = match v {
                    Some(Value::Int(n)) => n,
                    Some(_) => return Err(ConfigError::new(name, "must be an integer")),
                    None => return Err(ConfigError::new(name, "required")),
                };
                if rule.min.is_some_and(|m| n < m) {
                    return Err(ConfigError::new(name, "below its minimum"));
                }
                if rule.max.is_some_and(|m| n > m) {
                    return Err(ConfigError::new(name, "above its maximum"));
                }
                if let (Some(size), Some(base)) = (rule.step, rule.min)
                    && size > 0
                    && (n - base) % size != 0
                {
                    return Err(ConfigError::new(name, "not on its step"));
                }
                <$t>::try_from(n).map_err(|_| ConfigError::new(name, "outside its type's range"))
            }
        }
    )*};
}
int_value!(i8, i16, i32, i64, u8, u16, u32, u64);

impl<T: ConfigValue> ConfigValue for Option<T> {
    fn from_value(name: &str, v: Option<Value>, rule: &Rule) -> Result<Self, ConfigError> {
        match v {
            None => Ok(None),
            Some(v) => T::from_value(name, Some(v), rule).map(Some),
        }
    }
}

/// The settings object's fields, each taken once by the generated `from_fields`; [`Fields::finish`] refuses what is
/// left (a key the struct does not declare: the schema's `additionalProperties: false`).
#[doc(hidden)]
#[derive(Debug, Default)]
pub struct Fields {
    map: BTreeMap<String, Value>,
}

/// The largest settings object read (the broker's own bound on `settings_json`, 32 KiB).
const MAX_SETTINGS: usize = 32 * 1024;
/// The longest key read: a `#[config]` field name is at most 64 bytes.
const MAX_KEY: usize = 64;

impl Fields {
    /// Reads `json`, one flat object of strings, integers and booleans.
    ///
    /// # Errors
    /// `settings` and what is wrong with the object (too large, not an object, a nested value, a duplicate key, a
    /// malformed value or trailing bytes).
    pub fn parse(json: &str) -> Result<Fields, ConfigError> {
        let bad = |c| ConfigError::new("settings", c);
        if json.len() > MAX_SETTINGS {
            return Err(bad("larger than 32 KiB"));
        }
        let mut r = Reader {
            b: json.as_bytes(),
            i: 0,
        };
        let mut map = BTreeMap::new();
        r.ws();
        r.expect(b'{').map_err(|()| bad("not a JSON object"))?;
        r.ws();
        if r.peek() == Some(b'}') {
            r.i += 1;
        } else {
            loop {
                r.ws();
                let key = r.string().map_err(|()| bad("a key is not a string"))?;
                if key.len() > MAX_KEY {
                    return Err(bad("a key is longer than 64 bytes"));
                }
                r.ws();
                r.expect(b':').map_err(|()| bad("malformed object"))?;
                r.ws();
                let v = r.value().map_err(bad)?;
                if map.insert(key, v).is_some() {
                    return Err(bad("a key appears twice"));
                }
                r.ws();
                match r.next() {
                    Some(b',') => {}
                    Some(b'}') => break,
                    _ => return Err(bad("malformed object")),
                }
            }
        }
        r.ws();
        if r.i != r.b.len() {
            return Err(bad("trailing bytes after the object"));
        }
        Ok(Fields { map })
    }

    /// Takes the field `name` as a `T` checked against `rule`.
    ///
    /// # Errors
    /// As [`ConfigValue::from_value`].
    pub fn take<T: ConfigValue>(&mut self, name: &str, rule: &Rule) -> Result<T, ConfigError> {
        T::from_value(name, self.map.remove(name), rule)
    }

    /// Refuses a key no field took.
    ///
    /// # Errors
    /// The first such key, as `not a declared setting`.
    pub fn finish(self) -> Result<(), ConfigError> {
        match self.map.into_keys().next() {
            None => Ok(()),
            Some(k) => Err(ConfigError::new(&k, "not a declared setting")),
        }
    }
}

/// A strict reader of the settings object's JSON (RFC 8259 grammar, the `#[config]` subset of values).
struct Reader<'a> {
    b: &'a [u8],
    i: usize,
}

impl Reader<'_> {
    fn peek(&self) -> Option<u8> {
        self.b.get(self.i).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let c = self.peek()?;
        self.i += 1;
        Some(c)
    }

    fn ws(&mut self) {
        while matches!(self.peek(), Some(b' ' | b'\t' | b'\n' | b'\r')) {
            self.i += 1;
        }
    }

    fn expect(&mut self, c: u8) -> Result<(), ()> {
        if self.next() == Some(c) {
            Ok(())
        } else {
            Err(())
        }
    }

    fn value(&mut self) -> Result<Value, &'static str> {
        match self.peek() {
            Some(b'"') => self
                .string()
                .map(Value::Str)
                .map_err(|()| "a string value is malformed"),
            Some(b't') => self.word(b"true").map(|()| Value::Bool(true)),
            Some(b'f') => self.word(b"false").map(|()| Value::Bool(false)),
            Some(b'-' | b'0'..=b'9') => self.integer(),
            Some(b'{' | b'[') => Err("a value is nested (the #[config] subset is flat)"),
            _ => Err("a value is not a string, an integer or a boolean"),
        }
    }

    fn word(&mut self, w: &[u8]) -> Result<(), &'static str> {
        if self.b.get(self.i..self.i + w.len()) == Some(w) {
            self.i += w.len();
            Ok(())
        } else {
            Err("a value is not a string, an integer or a boolean")
        }
    }

    fn integer(&mut self) -> Result<Value, &'static str> {
        let start = self.i;
        if self.peek() == Some(b'-') {
            self.i += 1;
        }
        let digits = self.i;
        while matches!(self.peek(), Some(b'0'..=b'9')) {
            self.i += 1;
        }
        let n = self.i - digits;
        if n == 0 || (n > 1 && self.b[digits] == b'0') {
            return Err("an integer is malformed");
        }
        if matches!(self.peek(), Some(b'.' | b'e' | b'E')) {
            return Err("a number has a fraction or exponent (the #[config] subset is integers)");
        }
        if n > 30 {
            return Err("an integer is too large");
        }
        std::str::from_utf8(&self.b[start..self.i])
            .ok()
            .and_then(|s| s.parse::<i128>().ok())
            .map(Value::Int)
            .ok_or("an integer is malformed")
    }

    fn string(&mut self) -> Result<String, ()> {
        self.expect(b'"')?;
        let mut out = String::new();
        loop {
            let c = self.next().ok_or(())?;
            match c {
                b'"' => return Ok(out),
                b'\\' => match self.next().ok_or(())? {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let hi = self.hex4()?;
                        let cp = if (0xD800..0xDC00).contains(&hi) {
                            self.expect(b'\\')?;
                            self.expect(b'u')?;
                            let lo = self.hex4()?;
                            if !(0xDC00..0xE000).contains(&lo) {
                                return Err(());
                            }
                            0x10000 + ((hi - 0xD800) << 10) + (lo - 0xDC00)
                        } else {
                            hi
                        };
                        out.push(char::from_u32(cp).ok_or(())?);
                    }
                    _ => return Err(()),
                },
                0x00..=0x1f => return Err(()),
                _ => {
                    // a UTF-8 sequence: the input is a &str, so copy the whole character
                    let start = self.i - 1;
                    let len = match c {
                        0xC0..=0xDF => 2,
                        0xE0..=0xEF => 3,
                        0xF0..=0xF7 => 4,
                        _ => 1,
                    };
                    let s = std::str::from_utf8(self.b.get(start..start + len).ok_or(())?)
                        .map_err(|_| ())?;
                    out.push_str(s);
                    self.i = start + len;
                }
            }
        }
    }

    fn hex4(&mut self) -> Result<u32, ()> {
        let s = self.b.get(self.i..self.i + 4).ok_or(())?;
        let s = std::str::from_utf8(s).map_err(|_| ())?;
        let v = u32::from_str_radix(s, 16).map_err(|_| ())?;
        self.i += 4;
        Ok(v)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const MODE: Rule = Rule {
        max_len: Some(7),
        one_of: Some(&["strict", "lenient"]),
        min: None,
        max: None,
        step: None,
        decimal: None,
    };
    const COUNT: Rule = Rule {
        max_len: None,
        one_of: None,
        min: Some(1),
        max: Some(64),
        step: None,
        decimal: None,
    };
    const STEPPED: Rule = Rule {
        max_len: None,
        one_of: None,
        min: Some(10),
        max: Some(30),
        step: Some(5),
        decimal: None,
    };

    #[test]
    fn a_flat_object_reads_each_declared_field() {
        let mut f = Fields::parse(r#"{"count":8,"mode":"lenient","on":true,"step":25}"#).unwrap();
        assert_eq!(f.take::<String>("mode", &MODE).unwrap(), "lenient");
        assert_eq!(f.take::<u32>("count", &COUNT).unwrap(), 8);
        assert!(f.take::<bool>("on", &Rule::default()).unwrap());
        assert_eq!(f.take::<i64>("step", &STEPPED).unwrap(), 25);
        assert_eq!(f.take::<Option<u32>>("absent", &COUNT).unwrap(), None);
        f.finish().unwrap();
        // whitespace and escapes are read as JSON reads them
        let mut f = Fields::parse(" { \"k\" : \"a\\u00e9\\\"\" } ").unwrap();
        assert_eq!(
            f.take::<String>("k", &Rule::default()).unwrap(),
            "a\u{e9}\""
        );
    }

    #[test]
    fn a_value_the_struct_cannot_hold_is_refused_with_its_field_and_constraint() {
        let one = |json: &str, take: Take<'_>| {
            let mut f = Fields::parse(json)?;
            take(&mut f)?;
            f.finish()
        };
        let mode = |f: &mut Fields| f.take::<String>("mode", &MODE).map(|_| ());
        let count = |f: &mut Fields| f.take::<u32>("count", &COUNT).map(|_| ());
        let step = |f: &mut Fields| f.take::<u8>("step", &STEPPED).map(|_| ());
        type Take<'a> = &'a dyn Fn(&mut Fields) -> Result<(), ConfigError>;
        let cases: [(&str, Take<'_>, &str); 11] = [
            (r#"{"mode":"loose"}"#, &mode, "not one of its enum values"),
            (r#"{"mode":7}"#, &mode, "must be a string"),
            (r#"{}"#, &mode, "required"),
            (r#"{"count":0}"#, &count, "below its minimum"),
            (r#"{"count":65}"#, &count, "above its maximum"),
            (r#"{"count":"8"}"#, &count, "must be an integer"),
            (r#"{"step":12}"#, &step, "not on its step"),
            (r#"{"count":8,"extra":1}"#, &count, "not a declared setting"),
            (r#"{"count":8,"count":9}"#, &count, "a key appears twice"),
            (
                r#"{"count":8.5}"#,
                &count,
                "a number has a fraction or exponent (the #[config] subset is integers)",
            ),
            (
                r#"{"count":{"a":1}}"#,
                &count,
                "a value is nested (the #[config] subset is flat)",
            ),
        ];
        for (json, take, constraint) in cases {
            let e = one(json, take).unwrap_err();
            assert_eq!(e.constraint(), constraint, "{json}");
            assert!(
                !e.to_string().contains("loose"),
                "the error never carries a value"
            );
        }
        assert!(Fields::parse("[1]").is_err());
        assert!(Fields::parse(r#"{"a":1} x"#).is_err());
        assert!(Fields::parse(r#"{"a":01}"#).is_err());
        assert_eq!(
            u8::from_value("n", Some(Value::Int(300)), &Rule::default())
                .unwrap_err()
                .constraint(),
            "outside its type's range"
        );
    }

    /// PCFG §7 golden values: `0.85` on a `0.05` quantum, `0.3` on base `0.1` and step `0.2`; exact, never a float.
    const RATIO: Rule = Rule {
        max_len: Some(4),
        one_of: None,
        min: None,
        max: None,
        step: None,
        decimal: Some(DecimalRule {
            min: "0",
            max: "1",
            step: "0.05",
        }),
    };
    const OFFSET: Rule = Rule {
        max_len: Some(3),
        one_of: None,
        min: None,
        max: None,
        step: None,
        decimal: Some(DecimalRule {
            min: "0.1",
            max: "0.9",
            step: "0.2",
        }),
    };

    #[test]
    fn a_decimal_is_exact_and_canonical() {
        let d = |s: &str| Decimal::parse(s).unwrap();
        for s in [
            "0",
            "1",
            "-1",
            "0.85",
            "-0.05",
            "120.5",
            "0.000001",
            &"9".repeat(36),
        ] {
            assert_eq!(d(s).to_string(), s, "{s} round-trips");
        }
        // non-canonical forms and anything that is not a plain decimal are refused
        for s in [
            "",
            "-",
            "-0",
            "+1",
            "01",
            "00.5",
            ".5",
            "5.",
            "0.50",
            "1e2",
            "1.0",
            " 1",
            "0x1",
            "1_0",
            &"9".repeat(37),
        ] {
            assert_eq!(Decimal::parse(s), None, "{s:?}");
        }
        assert_eq!((d("0.85").mantissa(), d("0.85").scale()), (85, 2));
        // ordering across scales and signs
        assert!(d("0.85") < d("0.9"));
        assert!(d("0.5") < d("0.51"));
        assert!(d("-0.5") < d("-0.25"));
        assert!(d("-1") < d("0"));
        assert!(d("10") > d("9.99"));
        assert_eq!(d("2").cmp(&d("2")), std::cmp::Ordering::Equal);
        // the step grid, exactly: 0.85 = 17 x 0.05 (a binary float remainder says otherwise)
        assert!(d("0.85").on_step(&d("0"), &d("0.05")));
        assert!(d("0.3").on_step(&d("0.1"), &d("0.2")));
        assert!(
            !d("0.4").on_step(&d("0.1"), &d("0.2")),
            "multipleOf's grid, not the offset one"
        );
        assert!(
            !d("0.851").on_step(&d("0"), &d("0.05")),
            "finer than the grid"
        );
        assert!(!d("1").on_step(&d("0"), &d("0")), "size 0");
        assert!(!d("1").on_step(&d("0"), &d("-1")), "size < 0");
    }

    #[test]
    fn a_decimal_setting_pairs_allow_and_deny() {
        let mut f = Fields::parse(r#"{"offset":"0.3","ratio":"0.85"}"#).unwrap();
        assert_eq!(
            f.take::<Decimal>("ratio", &RATIO).unwrap().to_string(),
            "0.85"
        );
        assert_eq!(
            f.take::<Option<Decimal>>("offset", &OFFSET)
                .unwrap()
                .map(|d| d.to_string())
                .as_deref(),
            Some("0.3")
        );
        f.finish().unwrap();
        for (json, rule, constraint) in [
            (r#"{"v":"0.84"}"#, &RATIO, "not on its step"),
            (r#"{"v":"0.4"}"#, &OFFSET, "not on its step"),
            (r#"{"v":"00.5"}"#, &RATIO, "not a canonical exact decimal"),
            (r#"{"v":"1.05"}"#, &RATIO, "above its maximum"),
            (r#"{"v":"-0.05"}"#, &RATIO, "longer than its maxLength"),
            (r#"{"v":"0"}"#, &OFFSET, "below its minimum"),
            (r#"{"v":"1"}"#, &OFFSET, "above its maximum"),
            (
                r#"{"v":1}"#,
                &RATIO,
                "must be a string (an exact decimal such as \"0.85\")",
            ),
            (r#"{}"#, &RATIO, "required"),
        ] {
            let mut f = Fields::parse(json).unwrap();
            let e = f.take::<Decimal>("v", rule).unwrap_err();
            assert_eq!((e.field(), e.constraint()), ("v", constraint), "{json}");
        }
        // a JSON number is never read as a decimal: the subset's numbers are integers
        assert!(Fields::parse(r#"{"v":0.85}"#).is_err());
    }
}
