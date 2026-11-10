//! Product policy and the Windows check together (SEAM-14 §3.10 layers L2 and L3; INV-AUZ-23).
//!
//! `allow(L2) ∧ (allow(L3) ∨ L3 not applicable)`: in a namespace in Windows mode both the product decision and the
//! ordered DACL check apply, and an allow in one never bypasses a deny in the other (MVP §13 L987). Deny-overrides is
//! L2's rule only; the Windows layer is never a standalone allow and never overrides a product deny.

use nv_stx_auth::decision::{DecisionEffect, DenyReason};

use crate::access::AccessOutcome;

/// The Windows layer for one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsLayer {
    /// The namespace is not in Windows mode: no ACL applies, and L2 alone decides.
    NotApplicable,
    /// The namespace is in Windows mode; the ordered DACL check answered this.
    Checked(AccessOutcome),
}

/// The combined L2 ∧ L3 answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Composed {
    /// Both layers allow (or L3 does not apply and L2 allows).
    Allowed,
    /// The product decision denied; reported first, whatever the Windows layer said.
    ProductDenied(DenyReason),
    /// The product decision allowed and the Windows check denied these mapped bits.
    WindowsDenied {
        /// The requested bits the DACL left ungranted.
        ungranted: u32,
    },
}

impl Composed {
    /// Whether the request may proceed past L2 and L3.
    #[must_use]
    pub const fn is_allowed(self) -> bool {
        matches!(self, Self::Allowed)
    }
}

/// Compose the product decision with the Windows layer (§3.10 formula, L2 and L3 conjuncts).
#[must_use]
pub fn compose(product: DecisionEffect, windows: WindowsLayer) -> Composed {
    // SEAM-14 INV-AUZ-23: a product deny stands whatever the DACL grants, and a DACL deny stands whatever the product allows
    match (product, windows) {
        (DecisionEffect::Deny(r), _) => Composed::ProductDenied(r),
        (DecisionEffect::Allow, WindowsLayer::Checked(AccessOutcome::Denied { ungranted })) => {
            Composed::WindowsDenied { ungranted }
        }
        (
            DecisionEffect::Allow,
            WindowsLayer::NotApplicable | WindowsLayer::Checked(AccessOutcome::Allowed),
        ) => Composed::Allowed,
        // an effect this crate does not know is not an allow: fail closed
        _ => Composed::ProductDenied(DenyReason::ActionNotPermitted),
    }
}
