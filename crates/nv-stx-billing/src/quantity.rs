//! Quantity identity (SEAM-25 §3.5): the base units a meter counts in, and the exact signed quantity type.

use crate::money::BilError;

/// The base unit of a meter (§3.5); append-only wire codes, 0 is never a unit.
#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub enum BaseUnit {
    /// Application payload or logical object bytes, per meter.
    Byte = 1,
    /// The time integral of a byte level.
    ByteMillisecond = 2,
    Request = 3,
    Invocation = 4,
    CpuMillisecond = 5,
    /// The time integral of a retained-version count.
    VersionMillisecond = 6,
}

impl BaseUnit {
    /// The unit with wire code `code`; `None` for 0 and every unassigned code.
    #[must_use]
    pub const fn from_code(code: u8) -> Option<BaseUnit> {
        match code {
            1 => Some(Self::Byte),
            2 => Some(Self::ByteMillisecond),
            3 => Some(Self::Request),
            4 => Some(Self::Invocation),
            5 => Some(Self::CpuMillisecond),
            6 => Some(Self::VersionMillisecond),
            _ => None,
        }
    }

    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

/// An exact signed quantity in a meter's base unit. 1 EiB held for a year is about 2^95 byte-ms, so i128 does not
/// overflow for a bounded period; every operation is still checked (`BIL_ARITHMETIC_OVERFLOW`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct Quantity(pub i128);

impl Quantity {
    /// # Errors
    /// `BIL_ARITHMETIC_OVERFLOW`.
    pub fn checked_add(self, o: Quantity) -> Result<Quantity, BilError> {
        self.0
            .checked_add(o.0)
            .map(Quantity)
            .ok_or(BilError::ArithmeticOverflow)
    }

    /// # Errors
    /// `BIL_ARITHMETIC_OVERFLOW`.
    pub fn checked_sub(self, o: Quantity) -> Result<Quantity, BilError> {
        self.0
            .checked_sub(o.0)
            .map(Quantity)
            .ok_or(BilError::ArithmeticOverflow)
    }
}
