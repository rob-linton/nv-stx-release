//! The first-tenant bootstrap funnel (P9 9b-2; kernel feature `bootstrap-mint`, granted to nv-stx-storage alone).
//!
//! SEAM-02 §3.2 names CP-023, through the infrastructure catalog, as the issuer of TenantId 0x0001 and NamespaceId
//! 0x0002. At first-tenant bootstrap no tenant exists for CP-023 to act under, so the cluster's first pair is a narrow
//! exception (nv-stx's SEAM-02 ruling on Q3 (a), 9 November 2026): it is drawn here, by the storage marker, and every
//! later tenant and namespace stays CP-023's.
//!
//! - **One draw site.** [`draw_first_tenant_ids`] is the only place in the workspace that draws either kind
//!   (`ids::mint::<Storage, TenantKind | NamespaceKind>`), and the storage marker admits them only under this feature;
//!   check-layers refuses another draw site, a call of the funnel from outside its listed caller, and any enabler of
//!   `bootstrap-mint` other than nv-stx-storage.
//! - **Exactly once.** The caller draws the pair before its first write (T1) and records it in the cluster's
//!   ClusterBootstrap latch (SEAM-03 administrative `0x2B`); a resume reuses the latched pair and never draws again.
//!   T2's never-reused check (SEAM-03 §3.20 `insert_namespace`, live and tombstoned) refuses a collision and never
//!   draws again silently.

use nv_stx_types::DomainError;
use nv_stx_types::id::{IdEntropy, NamespaceKind, TenantKind, TypedId};

use crate::ids::{self, Storage};

/// The cluster's first tenant and its first namespace, drawn together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FirstTenantIds {
    /// The first TenantId (0x0001).
    pub tenant: TypedId<TenantKind>,
    /// Its first NamespaceId (0x0002).
    pub namespace: TypedId<NamespaceKind>,
}

/// Draws the first tenant's pair from `entropy` (the OS CSPRNG in production). Called once per cluster, before T1;
/// the result is latched, never drawn again.
///
/// # Errors
/// The entropy source's error, unchanged; `InvalidId` if it returned only zeros (SEAM-02 INV-DM-24).
pub fn draw_first_tenant_ids(entropy: &mut impl IdEntropy) -> Result<FirstTenantIds, DomainError> {
    // SEAM-02 INV-DM-32 (nv-stx's Q3 ruling, condition 2): the one draw site of 0x0001 and 0x0002
    Ok(FirstTenantIds {
        tenant: ids::mint::<Storage, TenantKind>(entropy)?,
        namespace: ids::mint::<Storage, NamespaceKind>(entropy)?,
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    struct Counter(u8);
    impl IdEntropy for Counter {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            self.0 += 1;
            *out = [self.0; 16];
            Ok(())
        }
    }

    struct Zeros;
    impl IdEntropy for Zeros {
        fn fill(&mut self, out: &mut [u8; 16]) -> Result<(), DomainError> {
            *out = [0; 16];
            Ok(())
        }
    }

    /// ALLOW (feature on): the storage marker draws the bootstrap pair, two distinct non-zero IDs with their `tn`/`ns`
    /// prefixes. The DENY half (feature off) is the `compile_fail` examples on `ids::Storage`.
    #[test]
    fn the_funnel_draws_a_distinct_nonzero_pair() {
        fn admits<K: ids::IssuedBy<Storage>>() -> u16 {
            K::KIND_CODE
        }
        let drawn = draw_first_tenant_ids(&mut Counter(0)).unwrap();
        assert_eq!(drawn.tenant.as_bytes(), &[1; 16]);
        assert_eq!(drawn.namespace.as_bytes(), &[2; 16]);
        assert!(
            drawn.tenant.to_text().starts_with("tn_"),
            "{}",
            drawn.tenant.to_text()
        );
        assert!(
            drawn.namespace.to_text().starts_with("ns_"),
            "{}",
            drawn.namespace.to_text()
        );
        // the marker admits the pair (only under this feature)
        assert_eq!(
            [admits::<TenantKind>(), admits::<NamespaceKind>()].as_slice(),
            ids::STORAGE_BOOTSTRAP_ISSUED
        );
    }

    /// DENY: a zero source ends in `InvalidId`, never an all-zero ID.
    #[test]
    fn a_zero_source_draws_nothing() {
        assert_eq!(
            draw_first_tenant_ids(&mut Zeros).unwrap_err(),
            DomainError::InvalidId
        );
    }
}
