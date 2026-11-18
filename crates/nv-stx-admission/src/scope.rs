//! Tenant and namespace limits (SEAM-21 §3.5 "Who may set what" and "PATCH validation"; WP-D3-19 task 2): whether a
//! typed `set`/`unset` change ([`LimitsPatch`], the bucket module's request form) may be applied to a tenant or
//! namespace scope by a caller holding a given administrative role, against this binary's [`DimensionRegistry`] and
//! the parent's current ceilings.
//!
//! This module is pure. The caller (the CP-023 route) has already authenticated the caller and decided its role for
//! the scope through SEAM-14 (a tenant administrator of *this* tenant, or a super administrator); it reads the parent's
//! document and validates the complete candidate in the same transaction that writes it (§3.5 "validated at commit";
//! a preview never authorises a later write). Rules, in order:
//!
//! 1. A tenant's own ceilings are set only by a super administrator; a tenant administrator reads its own tenant's
//!    limits and never raises them (`NotPermitted`) [ARCH] (ADMIN §2 L85). A namespace's ceilings are set by a super
//!    administrator, or by a tenant administrator within the tenant envelope [ARCH] (ADMIN §4 L142). The role match
//!    is exhaustive: a new [`AdminRole`] must be given its rights here before it compiles.
//! 2. Every dimension named (set or unset) is a settable row of this scope that the registry enforces, else
//!    `Unsupported` (`ADM_DIMENSION_UNSUPPORTED`, INV-ADM-17).
//! 3. A non-zero `guaranteed` is refused (`GuaranteeUnsupported`): guarantees need the §3.17.1 ledger, not yet built.
//! 4. A namespace `Max(n)` above its tenant's current ceiling for that dimension is `ParentLimit` (`ADM_PARENT_LIMIT`,
//!    INV-ADM-18). `Disabled` and `UnlimitedWithinParent` stay bounded by the parent and always pass; a value below
//!    current usage passes too (the scope goes over-limit, §3.10). A namespace target carries its tenant's
//!    [`ParentCeilings`], built from the tenant's whole configured document, so the check cannot be run without them.
//!    A tenant has no parent scope in this release (its document is the platform ceiling), so rule 4 never applies.

use std::collections::BTreeMap;

use crate::bucket::LimitsPatch;
use crate::ceiling::Ceiling;
use crate::dims::{DimensionCode, DimensionRegistry, Scopes};
use crate::limits::{LimitTerms, LimitValue};

/// A scope a `/limits` route changes (SEAM-21 §3.3).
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

    /// The scope's `/limits` `scope.kind` and configured-terms `source`.
    #[cfg(feature = "json")]
    const fn name(self) -> &'static str {
        match self {
            Self::Tenant => "tenant",
            Self::Namespace => "namespace",
        }
    }
}

/// SEAM-21 §3.8.3 `apply_state` of a `/limits` view: whether the enforced record (the namespace's accepted grant)
/// carries the configured document's terms into admission.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ApplyState {
    /// The enforced record is in force for admission.
    Applied,
    /// Configured, not yet enforced. (S4.19 T3) Every view in this release: the grant and its namespace shards are
    /// written enforced-first, but nothing charges namespace shards yet, so nothing is reported `applied`.
    Pending,
    /// The apply failed; reported, never silently reverted [ARCH] (PCFG §4 L95).
    Failed,
}

impl ApplyState {
    /// The JSON form.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Applied => "applied",
            Self::Pending => "pending",
            Self::Failed => "failed",
        }
    }
}

#[cfg(feature = "json")]
mod json {
    use std::collections::BTreeMap;

    use serde::Serialize;

    use super::{ApplyState, LimitsScope};
    use crate::bucket::etag;
    use crate::dims::{DimensionCode, DimensionRegistry, scope_rows};
    use crate::limits::LimitTerms;

    #[derive(Serialize)]
    struct ViewEntry<'a> {
        dimension: &'a str,
        unit: &'a str,
        enforced: bool,
        source: &'a str,
        terms: LimitTerms,
    }

    #[derive(Serialize)]
    struct View<'a> {
        scope: &'a str,
        configured_generation: String,
        enforced_generation: String,
        apply_state: &'a str,
        etag: String,
        dimensions: Vec<ViewEntry<'a>>,
    }

    /// The JSON view of a tenant's or namespace's configured limits (SEAM-21 §3.20, the WP-D3-19 task 2 subset; the
    /// bucket view's shape plus §3.20's generation pair): `configured_generation` (0: no document) and `etag`, then one
    /// entry per settable dimension of `scope` in code order, with its unit, whether `registry` enforces it, and its
    /// configured terms (`source` the scope's name) or the registry default (`"default"`).
    ///
    /// SEAM-21 §3.8.3 (S4.19 T3): `enforced_generation` is the namespace's accepted grant's `grant_generation` as its
    /// GrantInstance holds it (`"0"` when there is none, and always for a tenant, whose envelope this view does not
    /// read), and `apply_state` is the caller's [`ApplyState`].
    ///
    /// # Errors
    /// `serde_json`'s, which these types never raise.
    pub fn scope_view(
        scope: LimitsScope,
        registry: &DimensionRegistry,
        generation: u64,
        configured: &BTreeMap<DimensionCode, LimitTerms>,
        enforced_generation: Option<u64>,
        apply_state: ApplyState,
    ) -> Result<Vec<u8>, serde_json::Error> {
        let dimensions = scope_rows(scope.scopes())
            .map(|r| {
                let (source, terms) = configured
                    .get(&r.code)
                    .map_or(("default", r.default_terms()), |t| (scope.name(), *t));
                ViewEntry {
                    dimension: r.name,
                    unit: r.unit,
                    enforced: registry.is_enforced(r.code),
                    source,
                    terms,
                }
            })
            .collect();
        serde_json::to_vec(&View {
            scope: scope.name(),
            configured_generation: generation.to_string(),
            enforced_generation: enforced_generation.unwrap_or(0).to_string(),
            apply_state: apply_state.as_str(),
            etag: etag(generation),
            dimensions,
        })
    }

    #[derive(Serialize)]
    struct Usage<'a> {
        committed: String,
        reserved: String,
        coverage: &'a str,
        uncounted_buckets: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        unreadable_namespaces: Option<String>,
    }

    /// (S4.19 PR-A) One bucket owner's level, as `/usage` reports it in `owners[]`.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct OwnerLevel {
        /// The owner's principal ID, in its lowercase text form (SEAM-02).
        pub principal_id: String,
        /// Its live and deleting buckets in the namespace.
        pub buckets: u64,
        /// The sum of its buckets' committed bytes (a lower bound unless `counted`).
        pub committed: u64,
        /// The sum of their reserved bytes, under the same rule.
        pub reserved: u64,
        /// Every one of its buckets is counted since creation.
        pub counted: bool,
    }

    #[derive(Serialize)]
    struct Owner<'a> {
        principal_id: &'a str,
        buckets: String,
        committed: String,
        reserved: String,
        counted: bool,
    }

    #[derive(Serialize)]
    struct UsageEntry<'a> {
        dimension: &'a str,
        unit: &'a str,
        usage: Usage<'a>,
        #[serde(skip_serializing_if = "Option::is_none")]
        owners: Option<Vec<Owner<'a>>>,
    }

    #[derive(Serialize)]
    struct UsageDoc<'a> {
        scope: &'a str,
        dimensions: Vec<UsageEntry<'a>>,
    }

    /// The JSON view of a namespace's usage (SEAM-21 §3.20; the SEAM-21 owner's ruling (B) of 14 November 2026): the
    /// one dimension this release counts, `logical_total_bytes`, with its `committed` and `reserved` sums, its
    /// `coverage` (`"complete"` when `uncounted_buckets` is 0, else `"partial"`, the sums then a lower bound) and
    /// `uncounted_buckets`. Decimals are strings (SEAM-17 numbers-as-strings). A dimension nothing counts is left out,
    /// never shown as 0.
    ///
    /// A tenant's view (`unreadable_namespaces` `Some`, condition 4) is the sum of its namespaces' and also names how
    /// many of them could not be read: any makes it `"partial"`, never skipped as if empty.
    ///
    /// (S4.19 PR-A) A namespace's view (`owners` `Some`) also lists, per bucket owner of the caller's own tenant, the
    /// sum of its buckets' levels (`owners[]`, decimals as strings), `counted` only when every one of its buckets is.
    ///
    /// # Errors
    /// `serde_json`'s, which these types never raise.
    pub fn usage_view(
        scope: LimitsScope,
        committed: u64,
        reserved: u64,
        uncounted_buckets: u64,
        unreadable_namespaces: Option<u64>,
        owners: Option<&[OwnerLevel]>,
    ) -> Result<Vec<u8>, serde_json::Error> {
        let code = DimensionCode::LOGICAL_TOTAL_BYTES;
        let (dimension, unit) = code
            .row()
            .map_or(("logical_total_bytes", "bytes"), |r| (r.name, r.unit));
        serde_json::to_vec(&UsageDoc {
            scope: scope.name(),
            dimensions: vec![UsageEntry {
                dimension,
                unit,
                usage: Usage {
                    committed: committed.to_string(),
                    reserved: reserved.to_string(),
                    coverage: if uncounted_buckets == 0 && unreadable_namespaces.unwrap_or(0) == 0 {
                        "complete"
                    } else {
                        "partial"
                    },
                    uncounted_buckets: uncounted_buckets.to_string(),
                    unreadable_namespaces: unreadable_namespaces.map(|n| n.to_string()),
                },
                owners: owners.map(|os| {
                    os.iter()
                        .map(|o| Owner {
                            principal_id: &o.principal_id,
                            buckets: o.buckets.to_string(),
                            committed: o.committed.to_string(),
                            reserved: o.reserved.to_string(),
                            counted: o.counted,
                        })
                        .collect()
                }),
            }],
        })
    }
}

#[cfg(feature = "json")]
pub use json::{OwnerLevel, scope_view, usage_view};

/// A tenant's current ceilings, the parent of its namespaces: one per dimension of its configured document. A
/// dimension the document does not name takes the registry default, which is never a `Max` (§3.5), so it is
/// unbounded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ParentCeilings(BTreeMap<DimensionCode, Ceiling>);

impl ParentCeilings {
    /// The ceilings of a tenant whose configured document holds `terms` (all of it, as read in the transaction).
    #[must_use]
    pub fn of_tenant(terms: &BTreeMap<DimensionCode, LimitTerms>) -> Self {
        Self(
            terms
                .iter()
                .map(|(d, t)| (*d, Ceiling::from(t.ceiling)))
                .collect(),
        )
    }

    /// The tenant's ceiling for `d`.
    #[must_use]
    pub fn get(&self, d: DimensionCode) -> Ceiling {
        self.0.get(&d).copied().unwrap_or(Ceiling::Unbounded)
    }
}

/// The scope a change is for, with what its check needs.
#[derive(Clone, Copy, Debug)]
pub enum LimitsTarget<'a> {
    /// A tenant (no parent scope).
    Tenant,
    /// A namespace, under its tenant's current ceilings.
    Namespace(&'a ParentCeilings),
}

impl LimitsTarget<'_> {
    /// The scope.
    #[must_use]
    pub const fn scope(self) -> LimitsScope {
        match self {
            Self::Tenant => LimitsScope::Tenant,
            Self::Namespace(_) => LimitsScope::Namespace,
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
    /// A `Max` above the parent's current ceiling (`ADM_PARENT_LIMIT`, INV-ADM-18).
    ParentLimit(DimensionCode),
}

/// Whether `role` may change `scope`'s limits (rule 1). Exhaustive on purpose: no wildcard arm.
const fn may_set(scope: LimitsScope, role: AdminRole) -> bool {
    match role {
        AdminRole::SuperAdministrator => true,
        AdminRole::TenantAdministrator => matches!(scope, LimitsScope::Namespace),
    }
}

impl DimensionRegistry {
    /// Whether `d` is a settable row of `scopes` that this registry enforces (SEAM-21 INV-ADM-17).
    pub(crate) fn settable_at(&self, d: DimensionCode, scopes: Scopes) -> bool {
        d.row()
            .is_some_and(|r| r.settable() && r.scopes.contains(scopes))
            && self.is_enforced(d)
    }

    /// SEAM-21 §3.5 "PATCH validation" for a tenant or namespace scope (module docs, rules 1-4).
    ///
    /// # Errors
    /// [`ScopePatchRefusal::NotPermitted`] before anything else; then the first other refusal in the change's order
    /// (sets, then unsets).
    pub fn check_scope_patch(
        &self,
        target: LimitsTarget<'_>,
        role: AdminRole,
        patch: &LimitsPatch,
    ) -> Result<(), ScopePatchRefusal> {
        let scope = target.scope();
        // SEAM-21 INV-ADM-19: no self-raise; a tenant administrator never changes its own tenant's ceilings
        if !may_set(scope, role) {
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
            if let (LimitsTarget::Namespace(parent), LimitValue::Max(n)) = (target, t.ceiling) {
                // SEAM-21 INV-ADM-18: a child is never configured above its parent's ceiling
                if Ceiling::At(n) > parent.get(*d) {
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
