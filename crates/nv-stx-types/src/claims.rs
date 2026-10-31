//! `ClaimClass`, the class of an inventory, evidence or admission claim (SEAM-02 §3.7).
//!
//! Declared here so the L1 crates (`nv-stx-telemetry`, `nv-stx-topology`) can carry it; its meaning (which claims
//! belong to which class, and that a class is never upgraded) is SEAM-13's (§3.7 there), and `nv-stx-identity`
//! re-exports it. DM-CBE encodes it like every enum: the 2-byte big-endian variant code, equal to the discriminant,
//! with no payload (SEAM-02 §3.16). Code 0 and every unregistered code are rejected, never mapped to a class.
//! SEAM-02 §3.16 has no text form for it, so this module offers none; SEAM-18's audit field renders its own
//! `snake_case` strings.

use crate::DomainError;

/// The class of a claim (SEAM-02 §3.7; semantics SEAM-13 §3.7).
///
/// Deliberately not `PartialOrd`/`Ord`: the codes are not a trust order, so classes are never compared with `<` or
/// `max()` (use [`ClaimClass::code`] where a map key is needed). Deliberately exhaustive (not `#[non_exhaustive]`):
/// a new class is a SEAM-02/SEAM-13 contract change, and every consumer match must handle it explicitly.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimClass {
    /// Backed by a verifier admission result.
    HardwareMeasured = 1,
    /// Operator tags, operator inventory, approved roles.
    AdministratorAuthorized = 2,
    /// Read by the agent or a provider on the running card.
    RuntimeObserved = 3,
}

impl ClaimClass {
    /// Every class, in code order.
    pub const ALL: [Self; 3] = [
        Self::HardwareMeasured,
        Self::AdministratorAuthorized,
        Self::RuntimeObserved,
    ];

    /// The DM-CBE variant code (equal to the discriminant).
    #[must_use]
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The class with variant code `code`. 0 and unregistered codes are `UnknownRepresentation`, never a class.
    ///
    /// # Errors
    /// [`DomainError::UnknownRepresentation`] carrying `code`.
    pub const fn from_code(code: u16) -> Result<Self, DomainError> {
        match code {
            1 => Ok(Self::HardwareMeasured),
            2 => Ok(Self::AdministratorAuthorized),
            3 => Ok(Self::RuntimeObserved),
            _ => Err(DomainError::UnknownRepresentation { code }),
        }
    }

    /// DM-CBE bytes: the variant code, big-endian (SEAM-02 §3.16).
    #[must_use]
    pub const fn to_cbe(self) -> [u8; 2] {
        self.code().to_be_bytes()
    }

    /// Decodes the DM-CBE bytes of a class.
    ///
    /// # Errors
    /// [`DomainError::UnknownRepresentation`] for code 0 or an unregistered code.
    pub const fn from_cbe(bytes: [u8; 2]) -> Result<Self, DomainError> {
        Self::from_code(u16::from_be_bytes(bytes))
    }
}

impl TryFrom<u16> for ClaimClass {
    type Error = DomainError;

    fn try_from(code: u16) -> Result<Self, DomainError> {
        Self::from_code(code)
    }
}
