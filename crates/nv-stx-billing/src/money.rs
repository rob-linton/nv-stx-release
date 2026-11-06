//! Money identity (SEAM-25 §3.5, §3.27): currencies from the pinned table, amounts in i128 minor units, unit prices,
//! rounding-mode codes and the canonical exact-decimal wire strings. No floating point anywhere (INV-BIL-06).

use std::sync::OnceLock;

/// The pinned currency table v1 (`schemas/records/bil/currencies.v1.toml`), compiled in; never from a request body.
const CURRENCY_TABLE: &str = include_str!("../../../schemas/records/bil/currencies.v1.toml");

/// Longest amount string accepted (SEAM-17 §3.16.4 `MAX_NUMERIC_TOKEN_CHARS`).
pub const MAX_AMOUNT_CHARS: usize = 64;

/// Largest unit-price scale (§3.28 "Unit price scale ≤ 12").
pub const MAX_PRICE_SCALE: u8 = 12;

/// Largest currency minor-unit exponent (§3.5).
pub const MAX_MINOR_EXPONENT: u8 = 4;

/// A money or price refusal. Each variant names its SEAM-25 `BIL_*` code ([`BilError::code`]); the codes join the
/// SEAM-20 registry with `schemas/errors/bil.v1.toml`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BilError {
    /// `BIL_CURRENCY_UNKNOWN`: not a code of the pinned table.
    CurrencyUnknown,
    /// `BIL_CURRENCY_MISMATCH`: arithmetic across two currencies.
    CurrencyMismatch,
    /// `BIL_ARITHMETIC_OVERFLOW`: a result at or beyond the `10^30` bound, or past i128.
    ArithmeticOverflow,
    /// `BIL_NUMBER_FORM`: not a canonical exact-decimal string (exponent, `+`, redundant zeros, `-0`, ...).
    NumberForm,
    /// `BIL_PRECISION_EXCEEDED`: more decimals than the currency exponent (money) or [`MAX_PRICE_SCALE`] (prices).
    PrecisionExceeded,
}

impl BilError {
    /// The SEAM-25 error code name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CurrencyUnknown => "BIL_CURRENCY_UNKNOWN",
            Self::CurrencyMismatch => "BIL_CURRENCY_MISMATCH",
            Self::ArithmeticOverflow => "BIL_ARITHMETIC_OVERFLOW",
            Self::NumberForm => "BIL_NUMBER_FORM",
            Self::PrecisionExceeded => "BIL_PRECISION_EXCEEDED",
        }
    }
}

impl std::fmt::Display for BilError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BilError {}

/// An ISO 4217 alphabetic code plus its minor-unit exponent (0..=4), only from the pinned table.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Currency {
    code: [u8; 3],
    minor_exponent: u8,
}

/// Why a currency table failed to load (CT-BIL-04). `line` is 1-based.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CurrencyTableError {
    pub line: usize,
    pub reason: &'static str,
}

/// Parses the `currencies.v1.toml` line format: `CODE = exponent` lines under `[currencies]`, codes three ASCII
/// capitals in strictly ascending order (so a duplicate is refused), exponents 0..=4. Comments, blank lines and
/// top-level keys before the section are skipped; any other line is refused.
///
/// # Errors
/// [`CurrencyTableError`] naming the first bad line; an empty table is refused too.
pub fn parse_currency_table(text: &str) -> Result<Vec<Currency>, CurrencyTableError> {
    let mut out: Vec<Currency> = Vec::new();
    let mut in_section = false;
    let mut last_line = 0;
    for (i, raw) in text.lines().enumerate() {
        let line = i.saturating_add(1);
        last_line = line;
        let l = raw.split('#').next().unwrap_or("").trim();
        if l.is_empty() {
            continue;
        }
        if l.starts_with('[') {
            if l != "[currencies]" || in_section {
                return Err(CurrencyTableError {
                    line,
                    reason: "unexpected section",
                });
            }
            in_section = true;
            continue;
        }
        if !in_section {
            continue;
        }
        let bad = |reason| CurrencyTableError { line, reason };
        let (k, v) = l
            .split_once('=')
            .ok_or_else(|| bad("not `CODE = exponent`"))?;
        let k = k.trim().as_bytes();
        let code: [u8; 3] = k.try_into().map_err(|_| bad("code is not three letters"))?;
        if !code.iter().all(u8::is_ascii_uppercase) {
            return Err(bad("code is not three ASCII capitals"));
        }
        let v = v.trim();
        let minor_exponent = match v.as_bytes() {
            [d] if d.is_ascii_digit() => d.wrapping_sub(b'0'),
            _ => return Err(bad("exponent is not one digit")),
        };
        if minor_exponent > MAX_MINOR_EXPONENT {
            return Err(bad("exponent above 4"));
        }
        if let Some(prev) = out.last() {
            if prev.code == code {
                return Err(bad("duplicate code"));
            }
            if prev.code > code {
                return Err(bad("codes out of order"));
            }
        }
        out.push(Currency {
            code,
            minor_exponent,
        });
    }
    if out.is_empty() {
        return Err(CurrencyTableError {
            line: last_line,
            reason: "no currencies",
        });
    }
    Ok(out)
}

fn table() -> Result<&'static [Currency], BilError> {
    static TABLE: OnceLock<Result<Vec<Currency>, CurrencyTableError>> = OnceLock::new();
    // a table that fails to load answers every lookup `BIL_CURRENCY_UNKNOWN`: no currency is ever guessed
    match TABLE.get_or_init(|| parse_currency_table(CURRENCY_TABLE)) {
        Ok(t) => Ok(t),
        Err(_) => Err(BilError::CurrencyUnknown),
    }
}

impl Currency {
    /// The pinned table's row for `code` (exact, case-sensitive).
    ///
    /// # Errors
    /// `BIL_CURRENCY_UNKNOWN` for any code the table does not list.
    pub fn lookup(code: &str) -> Result<Currency, BilError> {
        let t = table()?;
        let k = code.as_bytes();
        t.binary_search_by(|c| c.code.as_slice().cmp(k))
            .ok()
            .and_then(|i| t.get(i).copied())
            .ok_or(BilError::CurrencyUnknown)
    }

    /// Every currency of the pinned table, in code order.
    ///
    /// # Errors
    /// `BIL_CURRENCY_UNKNOWN` if the compiled table failed to load.
    pub fn all() -> Result<&'static [Currency], BilError> {
        table()
    }

    /// The alphabetic code.
    #[must_use]
    pub fn code(&self) -> &str {
        // the loader admits ASCII capitals only
        std::str::from_utf8(&self.code).unwrap_or("")
    }

    /// The minor-unit exponent, 0..=4.
    #[must_use]
    pub const fn minor_exponent(&self) -> u8 {
        self.minor_exponent
    }
}

/// An amount in minor units of one currency (cents for USD). Signed; never a float; `|minor| < 10^30`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Money {
    currency: Currency,
    minor: i128,
}

fn bounded(v: i128) -> Result<i128, BilError> {
    if v.checked_abs().is_some_and(|a| a < Money::MAX_ABS_MINOR) {
        Ok(v)
    } else {
        Err(BilError::ArithmeticOverflow)
    }
}

impl Money {
    /// Bound for every stored amount: `|minor| < 10^30` (fits i128 with headroom).
    pub const MAX_ABS_MINOR: i128 = 1_000_000_000_000_000_000_000_000_000_000;

    /// Zero in `c`.
    #[must_use]
    pub const fn zero(c: Currency) -> Money {
        Money {
            currency: c,
            minor: 0,
        }
    }

    /// `minor` minor units of `c`.
    ///
    /// # Errors
    /// `BIL_ARITHMETIC_OVERFLOW` when `|minor| ≥ 10^30`.
    pub fn from_minor(c: Currency, minor: i128) -> Result<Money, BilError> {
        Ok(Money {
            currency: c,
            minor: bounded(minor)?,
        })
    }

    #[must_use]
    pub const fn currency(&self) -> Currency {
        self.currency
    }

    #[must_use]
    pub const fn minor(&self) -> i128 {
        self.minor
    }

    fn same(self, o: Money) -> Result<(), BilError> {
        if self.currency == o.currency {
            Ok(())
        } else {
            Err(BilError::CurrencyMismatch)
        }
    }

    /// # Errors
    /// `BIL_CURRENCY_MISMATCH`, `BIL_ARITHMETIC_OVERFLOW`.
    pub fn checked_add(self, o: Money) -> Result<Money, BilError> {
        self.same(o)?;
        let v = self
            .minor
            .checked_add(o.minor)
            .ok_or(BilError::ArithmeticOverflow)?;
        Money::from_minor(self.currency, v)
    }

    /// # Errors
    /// `BIL_CURRENCY_MISMATCH`, `BIL_ARITHMETIC_OVERFLOW`.
    pub fn checked_sub(self, o: Money) -> Result<Money, BilError> {
        self.same(o)?;
        let v = self
            .minor
            .checked_sub(o.minor)
            .ok_or(BilError::ArithmeticOverflow)?;
        Money::from_minor(self.currency, v)
    }

    /// # Errors
    /// `BIL_ARITHMETIC_OVERFLOW` (unreachable for a bounded amount; kept checked).
    pub fn checked_neg(self) -> Result<Money, BilError> {
        let v = self
            .minor
            .checked_neg()
            .ok_or(BilError::ArithmeticOverflow)?;
        Money::from_minor(self.currency, v)
    }

    /// Parses the §3.5 wire `amount`: a canonical exact decimal with at most the currency's exponent of decimals.
    ///
    /// # Errors
    /// `BIL_NUMBER_FORM` (not canonical), `BIL_PRECISION_EXCEEDED` (too many decimals), `BIL_ARITHMETIC_OVERFLOW`.
    pub fn parse_amount(c: Currency, s: &str) -> Result<Money, BilError> {
        let d = Decimal::parse(s, c.minor_exponent)?;
        let v = d.rescale(c.minor_exponent)?;
        Money::from_minor(c, v)
    }

    /// The canonical wire `amount` (trailing zeros dropped, so 1.30 USD is `"1.3"`; zero is `"0"`).
    #[must_use]
    pub fn amount(&self) -> String {
        format_decimal(self.minor, self.currency.minor_exponent)
    }
}

/// Price of one pricing unit: `value × 10^-scale` major currency units, scale 0..=12, held canonical (no trailing
/// decimal zero), so equal prices compare equal.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct UnitPrice {
    currency: Currency,
    value: i128,
    scale: u8,
}

impl UnitPrice {
    /// `value × 10^-scale` of `c`, normalised.
    ///
    /// # Errors
    /// `BIL_PRECISION_EXCEEDED` for a scale above 12 after normalising; `BIL_ARITHMETIC_OVERFLOW` for
    /// `|value| ≥ 10^30`.
    pub fn new(c: Currency, value: i128, scale: u8) -> Result<UnitPrice, BilError> {
        let (mut value, mut scale) = (bounded(value)?, scale);
        while scale > 0 && value.checked_rem(10) == Some(0) {
            value = value.checked_div(10).ok_or(BilError::ArithmeticOverflow)?;
            scale = scale.saturating_sub(1);
        }
        if scale > MAX_PRICE_SCALE {
            return Err(BilError::PrecisionExceeded);
        }
        Ok(UnitPrice {
            currency: c,
            value,
            scale,
        })
    }

    /// Parses the §3.5 wire `amount` of a unit price (at most 12 decimals).
    ///
    /// # Errors
    /// `BIL_NUMBER_FORM`, `BIL_PRECISION_EXCEEDED`, `BIL_ARITHMETIC_OVERFLOW`.
    pub fn parse_amount(c: Currency, s: &str) -> Result<UnitPrice, BilError> {
        let d = Decimal::parse(s, MAX_PRICE_SCALE)?;
        UnitPrice::new(c, d.unscaled, d.scale)
    }

    #[must_use]
    pub const fn currency(&self) -> Currency {
        self.currency
    }

    #[must_use]
    pub const fn value(&self) -> i128 {
        self.value
    }

    #[must_use]
    pub const fn scale(&self) -> u8 {
        self.scale
    }

    /// The canonical wire `amount`.
    #[must_use]
    pub fn amount(&self) -> String {
        format_decimal(self.value, self.scale)
    }
}

/// The rounding modes a rate version may name (§3.5), with their append-only wire codes; 0 is never a mode.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RoundingMode {
    HalfEven = 1,
    HalfAwayFromZero = 2,
    AwayFromZero = 3,
    TowardZero = 4,
}

impl RoundingMode {
    /// The mode with wire code `code`; `None` for 0 and every unassigned code (never a default).
    #[must_use]
    pub const fn from_code(code: u8) -> Option<RoundingMode> {
        match code {
            1 => Some(Self::HalfEven),
            2 => Some(Self::HalfAwayFromZero),
            3 => Some(Self::AwayFromZero),
            4 => Some(Self::TowardZero),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// A parsed canonical exact decimal: `unscaled × 10^-scale`, `scale` = the number of decimals written.
struct Decimal {
    unscaled: i128,
    scale: u8,
}

impl Decimal {
    /// SEAM-17 §3.16.4 canonical form: `-?(0|[1-9][0-9]*)(\.[0-9]*[1-9])?`, not `-0`, at most 64 characters, with at
    /// most `max_scale` decimals. Refusal order: form, then precision, then overflow.
    fn parse(s: &str, max_scale: u8) -> Result<Decimal, BilError> {
        if s.is_empty() || s.len() > MAX_AMOUNT_CHARS {
            return Err(BilError::NumberForm);
        }
        let (neg, body) = match s.strip_prefix('-') {
            Some(b) => (true, b),
            None => (false, s),
        };
        let (int, frac) = match body.split_once('.') {
            Some((i, f)) => (i, Some(f)),
            None => (body, None),
        };
        let digits = |t: &str| !t.is_empty() && t.bytes().all(|b| b.is_ascii_digit());
        if !digits(int) || (int.len() > 1 && int.starts_with('0')) {
            return Err(BilError::NumberForm);
        }
        if let Some(f) = frac
            && (!digits(f) || f.ends_with('0'))
        {
            return Err(BilError::NumberForm);
        }
        let frac = frac.unwrap_or("");
        let scale = u8::try_from(frac.len()).map_err(|_| BilError::PrecisionExceeded)?;
        if scale > max_scale {
            return Err(BilError::PrecisionExceeded);
        }
        let mut v: i128 = 0;
        for b in int.bytes().chain(frac.bytes()) {
            v = v
                .checked_mul(10)
                .and_then(|x| x.checked_add(i128::from(b.wrapping_sub(b'0'))))
                .ok_or(BilError::ArithmeticOverflow)?;
        }
        if neg {
            if v == 0 {
                return Err(BilError::NumberForm);
            }
            v = v.checked_neg().ok_or(BilError::ArithmeticOverflow)?;
        }
        Ok(Decimal { unscaled: v, scale })
    }

    /// The value in units of `10^-to` (`to ≥ self.scale`).
    fn rescale(&self, to: u8) -> Result<i128, BilError> {
        let f = 10i128
            .checked_pow(u32::from(to.saturating_sub(self.scale)))
            .ok_or(BilError::ArithmeticOverflow)?;
        self.unscaled
            .checked_mul(f)
            .ok_or(BilError::ArithmeticOverflow)
    }
}

/// `v × 10^-scale` as a canonical exact-decimal string.
fn format_decimal(v: i128, scale: u8) -> String {
    let digits = v.unsigned_abs().to_string();
    let scale = usize::from(scale);
    let padded = if digits.len() <= scale {
        format!(
            "{}{digits}",
            "0".repeat(scale.saturating_sub(digits.len()).saturating_add(1))
        )
    } else {
        digits
    };
    let (int, frac) = padded.split_at(padded.len().saturating_sub(scale));
    let frac = frac.trim_end_matches('0');
    let sign = if v < 0 { "-" } else { "" };
    if frac.is_empty() {
        format!("{sign}{int}")
    } else {
        format!("{sign}{int}.{frac}")
    }
}
