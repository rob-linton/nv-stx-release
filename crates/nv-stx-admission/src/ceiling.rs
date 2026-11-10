//! Effective ceilings and remaining admissible capacity (SEAM-21 §3.5, "Effective ceiling").
//!
//! ```text
//! eff(s, d) = min over a in ancestors_or_self(s) of v(a, d)
//!   where v = value for Max(value), +inf for UnlimitedWithinParent and Disabled
//! ancestors(Bucket)    = Bucket, Namespace(grant), Tenant(envelope)
//! ancestors(Namespace) = Namespace(grant), Tenant(envelope)
//! ancestors(PrincipalInNamespace) = PrincipalInNamespace(grant), Principal(envelope)
//! remaining_admissible(s, d) = max(0, min over constraints c in chain(request) of
//!                                  (eff(c, d) - committed(c, d) - reserved(c, d)))
//! ```
//!
//! Pure arithmetic over one dimension. The caller supplies each constraint's ancestors-or-self limits, read in one
//! snapshot with its counters; the reservation itself is one CP-019 transaction (INV-ADM-01, -02), never this.

use crate::limits::LimitValue;

/// A ceiling that may be unbounded (`+inf` in §3.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Ceiling {
    /// A finite ceiling.
    At(u64),
    /// No finite ceiling anywhere in the chain.
    Unbounded,
}

impl Ceiling {
    /// The smaller of two ceilings (`Unbounded` is the largest).
    #[must_use]
    pub fn min(self, other: Self) -> Self {
        core::cmp::min(self, other)
    }
}

impl From<LimitValue> for Ceiling {
    /// §3.5 `v(a, d)`: `Max(n)` is `n`; `UnlimitedWithinParent` and `Disabled` are `+inf` (they defer to ancestors).
    fn from(v: LimitValue) -> Self {
        match v {
            LimitValue::Max(n) => Self::At(n),
            LimitValue::UnlimitedWithinParent | LimitValue::Disabled => Self::Unbounded,
        }
    }
}

/// The scopes a quota chain is made of (§3.5 `ancestors`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChainScope {
    /// A bucket.
    Bucket,
    /// A namespace's grant.
    Namespace,
    /// A tenant's envelope.
    Tenant,
    /// A principal's grant within a namespace.
    PrincipalInNamespace,
    /// A principal's envelope.
    Principal,
}

impl ChainScope {
    /// `ancestors_or_self(self)` in order, self first (§3.5).
    #[must_use]
    pub const fn ancestors_or_self(self) -> &'static [Self] {
        match self {
            Self::Bucket => &[Self::Bucket, Self::Namespace, Self::Tenant],
            Self::Namespace => &[Self::Namespace, Self::Tenant],
            Self::Tenant => &[Self::Tenant],
            Self::PrincipalInNamespace => &[Self::PrincipalInNamespace, Self::Principal],
            Self::Principal => &[Self::Principal],
        }
    }
}

/// `eff(s, d)`: the minimum over the limits of `s`'s ancestors-or-self (§3.5). An empty chain is unbounded.
#[must_use]
pub fn effective_ceiling(ancestors_or_self: &[LimitValue]) -> Ceiling {
    ancestors_or_self
        .iter()
        .map(|v| Ceiling::from(*v))
        .fold(Ceiling::Unbounded, Ceiling::min)
}

/// One constraint of a request's chain: its effective ceiling and what it already holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constraint {
    /// `eff(c, d)`.
    pub effective: Ceiling,
    /// `committed(c, d)`.
    pub committed: u64,
    /// `reserved(c, d)`.
    pub reserved: u64,
}

/// `remaining_admissible`: the minimum over the request's constraints of `eff - committed - reserved`, floored at
/// 0 (§3.5). A constraint already over its ceiling (a ceiling lowered below usage, §3.10) leaves 0, never a
/// negative or wrapped value. With no finite constraint the result is unbounded.
#[must_use]
pub fn remaining_admissible(chain: &[Constraint]) -> Ceiling {
    chain
        .iter()
        .map(|c| match c.effective {
            Ceiling::Unbounded => Ceiling::Unbounded,
            // SEAM-21 INV-ADM-16: Max(0) admits nothing; usage above a lowered ceiling admits nothing
            Ceiling::At(e) => Ceiling::At(e.saturating_sub(c.committed).saturating_sub(c.reserved)),
        })
        .fold(Ceiling::Unbounded, Ceiling::min)
}
