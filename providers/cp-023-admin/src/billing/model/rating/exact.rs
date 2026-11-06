//! The exact rational of rating (SEAM-25 §3.5 `Exact`): `num / den`, `den > 0`, arbitrary precision, and the single
//! rounding step to currency minor units ([`round_to_minor`]). Rating-only: nv-stx-billing never holds it.

use num_bigint::{BigInt, BigUint, Sign};
use nv_stx_billing::{BilError, Currency, Money, RoundingMode};

/// `num / den` major currency units (or any exact quantity); `den > 0`. Not kept reduced: equality is by value
/// only through [`Exact::same_value`].
#[derive(Clone, Debug)]
pub struct Exact {
    num: BigInt,
    den: BigUint,
}

impl Exact {
    /// Zero.
    #[must_use]
    pub fn zero() -> Exact {
        Exact {
            num: BigInt::from(0u8),
            den: BigUint::from(1u8),
        }
    }

    /// `num / den`; `None` for `den = 0`.
    #[must_use]
    pub fn ratio(num: BigInt, den: BigUint) -> Option<Exact> {
        (den != BigUint::from(0u8)).then_some(Exact { num, den })
    }

    /// The sum of two rationals (exact).
    #[must_use]
    pub fn add(&self, o: &Exact) -> Exact {
        let num = &self.num * BigInt::from(o.den.clone()) + &o.num * BigInt::from(self.den.clone());
        Exact {
            num,
            den: &self.den * &o.den,
        }
    }

    /// Whether `self` and `o` are the same number.
    #[must_use]
    pub fn same_value(&self, o: &Exact) -> bool {
        &self.num * BigInt::from(o.den.clone()) == &o.num * BigInt::from(self.den.clone())
    }
}

/// `x` major units of `c`, rounded **once** to minor units by `mode` (SEAM-25 §3.16.2 step 6).
///
/// # Errors
/// `BIL_ARITHMETIC_OVERFLOW` when the rounded amount reaches the `Money` bound (`|minor| ≥ 10^30`).
pub fn round_to_minor(x: &Exact, c: Currency, mode: RoundingMode) -> Result<i128, BilError> {
    let scaled = x.num.magnitude() * BigUint::from(10u8).pow(u32::from(c.minor_exponent()));
    let q = &scaled / &x.den;
    let r = &scaled % &x.den;
    let twice_r = &r * 2u8;
    let up = match mode {
        RoundingMode::TowardZero => false,
        RoundingMode::AwayFromZero => r != BigUint::from(0u8),
        RoundingMode::HalfAwayFromZero => twice_r >= x.den,
        RoundingMode::HalfEven => twice_r > x.den || (twice_r == x.den && q.bit(0)),
    };
    let magnitude = if up { q + 1u8 } else { q };
    let magnitude = i128::try_from(&magnitude).map_err(|_| BilError::ArithmeticOverflow)?;
    let minor = if x.num.sign() == Sign::Minus {
        magnitude
            .checked_neg()
            .ok_or(BilError::ArithmeticOverflow)?
    } else {
        magnitude
    };
    Money::from_minor(c, minor).map(|m| m.minor())
}
