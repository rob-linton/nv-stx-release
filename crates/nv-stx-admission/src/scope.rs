//! Tenant and namespace limits (SEAM-21 §3.5 "Who may set what" and "PATCH validation"; WP-D3-19 task 2, slice a):
//! whether a typed `set`/`unset` change ([`LimitsPatch`], the bucket module's request form) may be applied to a
//! tenant or namespace scope by a caller holding a given administrative role, against this binary's
//! [`DimensionRegistry`] and the parent's current effective ceilings.
//!
//! This module is pure. The caller (the CP-023 route) has already authenticated the caller and decided its role for
//! the scope through SEAM-14 (a tenant administrator of *this* tenant, or a super administrator); it reads the parent's
//! effective ceilings and validates the complete candidate in the same transaction that writes it (§3.5 "validated at
//! commit"; a preview never authorises a later write). Rules, in order:
//!
//! 1. A tenant's own ceilings are set only by a super administrator; a tenant administrator reads its own tenant's
//!    limits and never raises them (`NotPermitted`) [ARCH] (ADMIN §2 L85). A namespace's ceilings are set by a super
//!    administrator, or by a tenant administrator within the tenant envelope [ARCH] (ADMIN §4 L142).
//! 2. Every dimension named (set or unset) is a settable row of this scope that the registry enforces, else
//!    `Unsupported` (`ADM_DIMENSION_UNSUPPORTED`, INV-ADM-17).
//! 3. A non-zero `guaranteed` is refused (`GuaranteeUnsupported`): guarantees need the §3.17.1 ledger, not yet built.
//! 4. A namespace `Max(n)` above the tenant's current effective ceiling for that dimension is `ParentLimit`
//!    (`ADM_PARENT_LIMIT`, INV-ADM-18). `Disabled` and `UnlimitedWithinParent` stay bounded by the parent and always
//!    pass; a value below current usage passes too (the scope goes over-limit, §3.10). A tenant has no parent scope
//!    in this release (the platform ceiling is the tenant's own document), so rule 4 never applies to it.

use std::collections::BTreeMap;

use crate::bucket::LimitsPatch;
use crate::ceiling::Ceiling;
use crate::dims::{DimensionCode, DimensionRegistry, Scopes};
use crate::limits::LimitValue;

/// A scope a `/limits` route of this slice changes (SEAM-21 §3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum LimitsScope {
    /// `/v1/tenants/{tenant_id}/limits`.
    Tenant,
    /// `/v1/namespaces/{namespace_id}/limits`.
    Namespace,
}

impl LimitsScope {
    /// The registry's scope letter for this scope.
    const fn scopes(self) -> Scopes {
        match self {
            Self::Tenant => Scopes::T,
            Self::Namespace => Scopes::N,
        }
    }
}

/// The caller's administrative role over the scope, as SEAM-14 decided it for this request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AdminRole {
    /// A super administrator (system authority).
    SuperAdministrator,
    /// An administrator of the tenant that owns the scope.
    TenantAdministrator,
}

/// Why a well-formed tenant or namespace change was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ScopePatchRefusal {
    /// The role may not change this scope's limits (a tenant administrator on its own tenant, INV-ADM-19).
    NotPermitted,
    /// Not a settable row of this scope, or not enforced by this binary (`ADM_DIMENSION_UNSUPPORTED`, INV-ADM-17).
    Unsupported(DimensionCode),
    /// A non-zero `guaranteed`: guarantees need the §3.17.1 ledger, which this release does not offer.
    GuaranteeUnsupported(DimensionCode),
    /// A `Max` above the parent's current effective ceiling (`ADM_PARENT_LIMIT`, INV-ADM-18).
    ParentLimit(DimensionCode),
}

impl DimensionRegistry {
    /// Whether `d` is a settable row of `scopes` that this registry enforces (SEAM-21 INV-ADM-17).
    pub(crate) fn settable_at(&self, d: DimensionCode, scopes: Scopes) -> bool {
        d.row()
            .is_some_and(|r| r.settable() && r.scopes.contains(scopes))
            && self.is_enforced(d)
    }

    /// SEAM-21 §3.5 "PATCH validation" for a tenant or namespace scope (module docs, rules 1-4). `parent_effective`
    /// is the parent's current effective ceiling per dimension (for a namespace, its tenant's); an absent key is
    /// unbounded. It is ignored for a tenant.
    ///
    /// # Errors
    /// [`ScopePatchRefusal::NotPermitted`] before anything else; then the first other refusal in the change's order
    /// (sets, then unsets).
    pub fn check_scope_patch(
        &self,
        scope: LimitsScope,
        role: AdminRole,
        patch: &LimitsPatch,
        parent_effective: &BTreeMap<DimensionCode, Ceiling>,
    ) -> Result<(), ScopePatchRefusal> {
        // SEAM-21 INV-ADM-19: no self-raise; a tenant administrator never changes its own tenant's ceilings
        if scope == LimitsScope::Tenant && role != AdminRole::SuperAdministrator {
            return Err(ScopePatchRefusal::NotPermitted);
        }
        for (d, t) in &patch.set {
            // SEAM-21 INV-ADM-17: only an enforced dimension of this scope accepts a ceiling
            if !self.settable_at(*d, scope.scopes()) {
                return Err(ScopePatchRefusal::Unsupported(*d));
            }
            if t.guaranteed != 0 {
                return Err(ScopePatchRefusal::GuaranteeUnsupported(*d));
            }
            if let (LimitsScope::Namespace, LimitValue::Max(n)) = (scope, t.ceiling) {
                let parent = parent_effective
                    .get(d)
                    .copied()
                    .unwrap_or(Ceiling::Unbounded);
                // SEAM-21 INV-ADM-18: a child is never configured above its parent's effective ceiling
                if Ceiling::At(n) > parent {
                    return Err(ScopePatchRefusal::ParentLimit(*d));
                }
            }
        }
        for d in &patch.unset {
            if !self.settable_at(*d, scope.scopes()) {
                return Err(ScopePatchRefusal::Unsupported(*d));
            }
        }
        Ok(())
    }
}
