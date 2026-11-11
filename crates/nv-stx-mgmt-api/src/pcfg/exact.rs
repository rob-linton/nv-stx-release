//! Exact numbers (SEAM-17 §3.16.4; PCFG §2 L44-L50; MKT §9 L314).
//!
//! A submitted number is kept as its exact decimal value, `numerator / 10^scale` with an arbitrary-precision
//! numerator, parsed from the original token text. Bounds, `multipleOf` (a lattice based at zero) and `x-nv-stx-step`
//! (`(value - base) / size` is an integer) are checked with exact integer arithmetic on a common scale: never binary
//! floating point, never a rounded value. Values beyond the JavaScript safe range or of high precision travel as a
//! canonical exact-number string (`x-nv-stx-exact-number`), whose grammar has no exponent, leading plus, redundant
//! zero or negative zero.
//!
//! Limits: a token is at most [`MAX_NUMERIC_TOKEN_CHARS`] characters (a descriptor may lower it), its scale at most
//! [`MAX_SCALE`], and its value at most [`MAX_NUMERIC_TOKEN_CHARS`] integer digits after exponent expansion. The
//! limits are checked from the token's digit counts before any number is built, so `1e999999999` costs nothing.
//!
//! The V9 lint in [`super`] admits `x-nv-stx-exact-number` on a string field and `x-nv-stx-step` on an `integer`
//! field through [`NumericSpec::admit`], and [`super::LintedDescriptor::numeric_constraint`] hands out the admitted
//! [`NumericConstraint`]. `number` fields and `multipleOf` stay refused by the lint (its module doc says why).

use core::cmp::Ordering;

use num_bigint::{BigInt, Sign};

/// The longest numeric token per field (SEAM-17 §3.16.4); a descriptor may lower it.
pub const MAX_NUMERIC_TOKEN_CHARS: usize = 64;
/// The largest scale (digits after the decimal point) of a value (SEAM-17 §3.16.4).
pub const MAX_SCALE: u32 = 38;

/// Why a token or a numeric control was refused. [`NumError::reason`] is the stable field-error text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumError {
    /// The token, or its value's integer part after expansion, is longer than the field allows.
    TooLong,
    /// Not a JSON number token.
    Syntax,
    /// Not the canonical exact-number string.
    NonCanonical,
    /// A fraction or an exponent in an `integer` field's token.
    Type,
    /// More than [`MAX_SCALE`] digits after the decimal point.
    Scale,
    /// Below the minimum (or equal to an exclusive one).
    Minimum,
    /// Above the maximum (or equal to an exclusive one).
    Maximum,
    /// Not on the `multipleOf` lattice.
    MultipleOf,
    /// Not on the `x-nv-stx-step` lattice.
    Step,
    /// A contradictory or unusable control, refused at admission; the text names it.
    Unusable(&'static str),
}

impl NumError {
    /// The stable reason text.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::TooLong => "too_long",
            Self::Syntax => "syntax",
            Self::NonCanonical => "non_canonical",
            Self::Type => "type",
            Self::Scale => "scale",
            Self::Minimum => "minimum",
            Self::Maximum => "maximum",
            Self::MultipleOf => "multiple_of",
            Self::Step => "step",
            Self::Unusable(_) => "unusable",
        }
    }
}

impl core::fmt::Display for NumError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Unusable(what) => write!(f, "unusable numeric control: {what}"),
            e => f.write_str(e.reason()),
        }
    }
}

impl std::error::Error for NumError {}

/// An exact decimal value: `numerator / 10^scale`. Equality and order are by value (`1.50 == 1.5`).
#[derive(Clone, Debug)]
pub struct ExactDecimal {
    numerator: BigInt,
    scale: u32,
}

/// The arbitrary-precision operators. `BigInt` addition, subtraction, multiplication and negation grow and never wrap;
/// the one remainder refuses a zero divisor instead of panicking.
#[allow(clippy::arithmetic_side_effects)]
mod big {
    use num_bigint::{BigInt, Sign};

    pub(super) fn is_zero(n: &BigInt) -> bool {
        n.sign() == Sign::NoSign
    }
    /// `n * 10^k`.
    pub(super) fn scaled(n: &BigInt, k: u32) -> BigInt {
        n * BigInt::from(10u8).pow(k)
    }
    pub(super) fn sub(a: &BigInt, b: &BigInt) -> BigInt {
        a - b
    }
    pub(super) fn neg(a: BigInt) -> BigInt {
        -a
    }
    /// `b` divides `a`; false when `b` is zero (there is no lattice to be on).
    pub(super) fn divides(b: &BigInt, a: &BigInt) -> bool {
        !is_zero(b) && is_zero(&(a % b))
    }
    /// `a / 10`, for an `a` that [`divides`] says 10 divides.
    pub(super) fn tenth(a: &BigInt) -> BigInt {
        a / BigInt::from(10u8)
    }
    /// Euclid's greatest common divisor.
    pub(super) fn gcd(mut a: BigInt, mut b: BigInt) -> BigInt {
        while !is_zero(&b) {
            let r = &a % &b;
            a = b;
            b = r;
        }
        a
    }
}

use big::is_zero;

impl ExactDecimal {
    /// Zero.
    #[must_use]
    pub fn zero() -> Self {
        Self {
            numerator: BigInt::from(0u8),
            scale: 0,
        }
    }

    /// The numerator at `scale` (≥ the value's own scale): an exact integer rescale.
    fn at_scale(&self, scale: u32) -> BigInt {
        big::scaled(&self.numerator, scale.saturating_sub(self.scale))
    }

    /// Whether the value is zero.
    #[must_use]
    pub fn is_zero(&self) -> bool {
        is_zero(&self.numerator)
    }

    /// Whether the value is below zero.
    #[must_use]
    pub fn is_negative(&self) -> bool {
        self.numerator.sign() == Sign::Minus
    }

    /// Whether the value is a whole number.
    #[must_use]
    pub fn is_integer(&self) -> bool {
        big::divides(
            &big::scaled(&BigInt::from(1u8), self.scale),
            &self.numerator,
        )
    }

    /// The canonical exact-number string: `-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?`, never `-0`.
    #[must_use]
    pub fn to_canonical(&self) -> String {
        let (mut n, mut scale) = (self.numerator.clone(), self.scale);
        let ten = BigInt::from(10u8);
        while scale > 0 && big::divides(&ten, &n) {
            n = big::tenth(&n);
            scale = scale.saturating_sub(1);
        }
        let neg = n.sign() == Sign::Minus;
        let mut digits = n.magnitude().to_string();
        let scale = scale as usize;
        if scale > 0 {
            if digits.len() <= scale {
                let pad = scale.saturating_add(1).saturating_sub(digits.len());
                digits = format!("{}{digits}", "0".repeat(pad));
            }
            digits.insert(digits.len().saturating_sub(scale), '.');
        }
        if neg {
            digits.insert(0, '-');
        }
        digits
    }

    /// Parse a canonical exact-number string (an `x-nv-stx-exact-number` wire value) under the default limits.
    ///
    /// # Errors
    /// [`NumError::TooLong`], [`NumError::NonCanonical`] or [`NumError::Scale`].
    pub fn parse_canonical(s: &str) -> Result<Self, NumError> {
        Token::read(s, Wire::ExactString, MAX_NUMERIC_TOKEN_CHARS)?.value()
    }

    /// Parse an ordinary JSON number token (exponents expanded exactly) under the default limits.
    ///
    /// # Errors
    /// [`NumError::TooLong`], [`NumError::Syntax`] or [`NumError::Scale`].
    pub fn parse_json_token(tok: &str) -> Result<Self, NumError> {
        Token::read(tok, Wire::Json, MAX_NUMERIC_TOKEN_CHARS)?.value()
    }
}

impl From<u64> for ExactDecimal {
    /// A whole number, exactly.
    fn from(n: u64) -> Self {
        Self {
            numerator: BigInt::from(n),
            scale: 0,
        }
    }
}

impl PartialEq for ExactDecimal {
    fn eq(&self, other: &Self) -> bool {
        self.cmp(other) == Ordering::Equal
    }
}
impl Eq for ExactDecimal {}
impl PartialOrd for ExactDecimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}
impl Ord for ExactDecimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let s = self.scale.max(other.scale);
        self.at_scale(s).cmp(&other.at_scale(s))
    }
}

/// `(value - base) / size` is an integer, on a common scale. A zero `size` has no lattice: false.
#[must_use]
pub fn on_step(value: &ExactDecimal, base: &ExactDecimal, size: &ExactDecimal) -> bool {
    let s = value.scale.max(base.scale).max(size.scale);
    big::divides(
        &size.at_scale(s),
        &big::sub(&value.at_scale(s), &base.at_scale(s)),
    )
}

/// `value` is on the `multipleOf` lattice based at zero. A zero `m` has no lattice: false.
#[must_use]
pub fn is_multiple_of(value: &ExactDecimal, m: &ExactDecimal) -> bool {
    on_step(value, &ExactDecimal::zero(), m)
}

/// Whether a field is `integer` or `number`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NumberKind {
    /// A whole number: its token has no fraction and no exponent.
    Integer,
    /// A decimal.
    Decimal,
}

/// How the value travels.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Wire {
    /// An ordinary JSON number token.
    Json,
    /// A canonical exact-number string (`x-nv-stx-exact-number`).
    ExactString,
}

/// A minimum or maximum.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Bound {
    /// The bound's value.
    pub value: ExactDecimal,
    /// Whether the bound itself is excluded.
    pub exclusive: bool,
}

/// An `x-nv-stx-step` control.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Step {
    /// The lattice spacing, `> 0`.
    pub size: ExactDecimal,
    /// The lattice origin.
    pub base: ExactDecimal,
}

/// A numeric field's controls, as a descriptor declares them; [`NumericSpec::admit`] checks them.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumericSpec {
    /// `integer` or `number`.
    pub kind: NumberKind,
    /// JSON number or exact-number string.
    pub wire: Wire,
    /// The minimum, if any.
    pub minimum: Option<Bound>,
    /// The maximum, if any.
    pub maximum: Option<Bound>,
    /// `multipleOf`, if any.
    pub multiple_of: Option<ExactDecimal>,
    /// `x-nv-stx-step`, if any.
    pub step: Option<Step>,
    /// The field's token limit, 1..=[`MAX_NUMERIC_TOKEN_CHARS`].
    pub max_token_chars: usize,
}

impl NumericSpec {
    /// Admit the controls: contradictory or unusable ones are refused here, never at validation (§3.16.4).
    ///
    /// # Errors
    /// [`NumError::Unusable`] naming the control.
    pub fn admit(self) -> Result<NumericConstraint, NumError> {
        if !(1..=MAX_NUMERIC_TOKEN_CHARS).contains(&self.max_token_chars) {
            return Err(NumError::Unusable("max_token_chars"));
        }
        let integer = self.kind == NumberKind::Integer;
        if let Some(m) = &self.multiple_of {
            if m.is_zero() || m.is_negative() {
                return Err(NumError::Unusable("multipleOf must be > 0"));
            }
            if integer && !m.is_integer() {
                return Err(NumError::Unusable("multipleOf of an integer field"));
            }
        }
        if let Some(s) = &self.step {
            if s.size.is_zero() || s.size.is_negative() {
                return Err(NumError::Unusable("step size must be > 0"));
            }
            if integer && !(s.size.is_integer() && s.base.is_integer()) {
                return Err(NumError::Unusable("step of an integer field"));
            }
        }
        if let (Some(lo), Some(hi)) = (&self.minimum, &self.maximum) {
            match lo.value.cmp(&hi.value) {
                Ordering::Greater => return Err(NumError::Unusable("empty range")),
                Ordering::Equal if lo.exclusive || hi.exclusive => {
                    return Err(NumError::Unusable("empty range"));
                }
                _ => {}
            }
        }
        if let (Some(m), Some(s)) = (&self.multiple_of, &self.step) {
            // k*m = base + j*size has a solution iff base is a multiple of gcd(m, size), on a common scale
            let sc = m.scale.max(s.size.scale).max(s.base.scale);
            let g = big::gcd(m.at_scale(sc), s.size.at_scale(sc));
            if !big::divides(&g, &s.base.at_scale(sc)) {
                return Err(NumError::Unusable("multipleOf and step never meet"));
            }
        }
        Ok(NumericConstraint(self))
    }
}

/// An admitted numeric field: [`NumericConstraint::validate`] checks a submitted token against it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumericConstraint(NumericSpec);

impl NumericConstraint {
    /// The admitted controls.
    #[must_use]
    pub fn spec(&self) -> &NumericSpec {
        &self.0
    }

    /// Validate a submitted token (the JSON number text, or the exact-number string's contents) and return its exact
    /// value. Order: token length, grammar, type, scale, integer digits, minimum, maximum, `multipleOf`, step.
    ///
    /// # Errors
    /// The first rule the token breaks.
    pub fn validate(&self, token: &str) -> Result<ExactDecimal, NumError> {
        let s = &self.0;
        let t = Token::read(token, s.wire, s.max_token_chars)?;
        if s.kind == NumberKind::Integer && (!t.frac.is_empty() || t.has_exp || token.contains('.'))
        {
            return Err(NumError::Type);
        }
        let v = t.value()?;
        if let Some(lo) = &s.minimum
            && (v < lo.value || (lo.exclusive && v == lo.value))
        {
            return Err(NumError::Minimum);
        }
        if let Some(hi) = &s.maximum
            && (v > hi.value || (hi.exclusive && v == hi.value))
        {
            return Err(NumError::Maximum);
        }
        if let Some(m) = &s.multiple_of
            && !is_multiple_of(&v, m)
        {
            return Err(NumError::MultipleOf);
        }
        if let Some(st) = &s.step
            && !on_step(&v, &st.base, &st.size)
        {
            return Err(NumError::Step);
        }
        Ok(v)
    }
}

/// An exponent: small enough to count with, or beyond any admissible value.
#[derive(Clone, Copy)]
enum Exp {
    Small(i64),
    HugePositive,
    HugeNegative,
}

/// A token split by its grammar, before any number is built.
struct Token<'a> {
    neg: bool,
    int: &'a str,
    frac: &'a str,
    exp: Exp,
    has_exp: bool,
}

fn digits(s: &str) -> usize {
    s.bytes().take_while(u8::is_ascii_digit).count()
}

impl<'a> Token<'a> {
    fn read(tok: &'a str, wire: Wire, max_chars: usize) -> Result<Self, NumError> {
        if tok.chars().count() > max_chars {
            return Err(NumError::TooLong);
        }
        let bad = match wire {
            Wire::Json => NumError::Syntax,
            Wire::ExactString => NumError::NonCanonical,
        };
        let (neg, rest) = match tok.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, tok),
        };
        // integer part: 0 | [1-9][0-9]*
        let n = digits(rest);
        let int = &rest[..n];
        if n == 0 || (n > 1 && int.starts_with('0')) {
            return Err(bad);
        }
        let mut rest = &rest[n..];
        let mut frac = "";
        if let Some(r) = rest.strip_prefix('.') {
            let f = digits(r);
            frac = &r[..f];
            if f == 0 {
                return Err(bad);
            }
            rest = &r[f..];
        }
        let mut exp = Exp::Small(0);
        let mut has_exp = false;
        if wire == Wire::Json
            && let Some(r) = rest.strip_prefix(['e', 'E'])
        {
            has_exp = true;
            let (eneg, r) = match r.strip_prefix(['+', '-']) {
                Some(x) => (r.starts_with('-'), x),
                None => (false, r),
            };
            let e = digits(r);
            if e == 0 {
                return Err(bad);
            }
            let sig = r[..e].trim_start_matches('0');
            // more than nine significant exponent digits is beyond every limit in both directions
            exp = match (sig.len() > 9, eneg) {
                (true, false) => Exp::HugePositive,
                (true, true) => Exp::HugeNegative,
                (false, _) => {
                    let v = sig.parse::<i64>().unwrap_or(0);
                    Exp::Small(if eneg { 0i64.saturating_sub(v) } else { v })
                }
            };
            rest = &r[e..];
        }
        if !rest.is_empty() {
            return Err(bad);
        }
        if wire == Wire::ExactString
            && (frac.ends_with('0') || (neg && int == "0" && frac.is_empty()))
        {
            return Err(bad);
        }
        Ok(Self {
            neg,
            int,
            frac,
            exp,
            has_exp,
        })
    }

    /// The exact value; the scale and integer-digit limits are checked from the counts first.
    fn value(&self) -> Result<ExactDecimal, NumError> {
        let sig = format!("{}{}", self.int, self.frac);
        let sig = sig.trim_start_matches('0');
        let frac_len = i64::try_from(self.frac.len()).map_err(|_| NumError::TooLong)?;
        let scale = match self.exp {
            Exp::HugeNegative => return Err(NumError::Scale),
            Exp::HugePositive if sig.is_empty() => return Ok(ExactDecimal::zero()),
            Exp::HugePositive => return Err(NumError::TooLong),
            Exp::Small(e) => frac_len.saturating_sub(e),
        };
        if scale > i64::from(MAX_SCALE) {
            return Err(NumError::Scale);
        }
        if sig.is_empty() {
            return Ok(ExactDecimal::zero());
        }
        let sig_len = i64::try_from(sig.len()).map_err(|_| NumError::TooLong)?;
        if sig_len.saturating_sub(scale)
            > i64::try_from(MAX_NUMERIC_TOKEN_CHARS).unwrap_or(i64::MAX)
        {
            return Err(NumError::TooLong);
        }
        let mut n: BigInt = sig.parse().map_err(|_| NumError::Syntax)?;
        if self.neg {
            n = big::neg(n);
        }
        // scale is now within -64..=38
        Ok(if scale >= 0 {
            ExactDecimal {
                numerator: n,
                scale: u32::try_from(scale).map_err(|_| NumError::Scale)?,
            }
        } else {
            ExactDecimal {
                numerator: big::scaled(
                    &n,
                    u32::try_from(scale.unsigned_abs()).map_err(|_| NumError::TooLong)?,
                ),
                scale: 0,
            }
        })
    }
}
