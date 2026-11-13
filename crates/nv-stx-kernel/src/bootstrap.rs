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

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::ClusterBootstrapGrant;
use nv_stx_types::id::{CommitId, IdEntropy, NamespaceKind, TenantId, TenantKind, TypedId};

use crate::authority::{LiveAuthority, LocalService, SEAL, storage_admitted_now};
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
    // SEAM-02 INV-DM-32: the one draw site of 0x0001 and 0x0002 (nv-stx's Q3 ruling, condition 2)
    Ok(FirstTenantIds {
        tenant: ids::mint::<Storage, TenantKind>(entropy)?,
        namespace: ids::mint::<Storage, NamespaceKind>(entropy)?,
    })
}

/// Mints the [`ClusterBootstrapGrant`] the first-tenant steps' system-scope administrative scope is built from
/// (`MetadataScope::for_cluster_bootstrap`), for the statement whose verified payload digest is `statement_digest`
/// (nv-stx-identity `VerifiedBootstrap::payload_digest`, or `verify_bootstrap_digest` for an expired statement's latch
/// read). Only an admitted storage instance gets one; check-layers lets only storage's listed first-tenant driver call
/// it, and that driver passes a digest only from a verified statement.
///
/// # Errors
/// - `ScopeMismatch` (concealed): `local` is not a storage instance whose admission names it, or it holds no live
///   admission.
/// - `StaleGeneration`: its admission is not the live one.
// SEAM-02 INV-DM-09: the grant's authority comes from the live view; the caller names only the statement and commit
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (P9 9b-2)
pub fn mint_cluster_bootstrap_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    statement_digest: [u8; 32],
    commit: CommitId,
    deadline: Deadline,
) -> Result<ClusterBootstrapGrant, DomainError> {
    storage_admitted_now(live, local)?;
    Ok(ClusterBootstrapGrant::mint(
        &SEAL,
        statement_digest,
        commit,
        local.issuer,
        deadline,
        None,
    ))
}

/// (P9 9b-3; nv-stx5's SEAM-03 ruling of 13 November 2026) Mints the grant T1's tenant rows are written under: as
/// [`mint_cluster_bootstrap_grant`], carrying the latched first tenant `tenant` (the latch's answer after
/// `claim_latch`, never a request field), so the scope's key encoders take the tenant from the scope. CP-019's
/// `insert_tenant` re-reads the latch in the same transaction and refuses a tenant it does not record.
///
/// # Errors
/// As [`mint_cluster_bootstrap_grant`].
// SEAM-02 INV-DM-09: the grant's authority comes from the live view; the tenant is the latched one
pub fn mint_first_tenant_rows_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    statement_digest: [u8; 32],
    commit: CommitId,
    tenant: TenantId,
    deadline: Deadline,
) -> Result<ClusterBootstrapGrant, DomainError> {
    storage_admitted_now(live, local)?;
    Ok(ClusterBootstrapGrant::mint(
        &SEAL,
        statement_digest,
        commit,
        local.issuer,
        deadline,
        Some(tenant),
    ))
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

    mod grant {
        use super::*;
        use crate::authority::{LiveNamespace, LocalService};
        use nv_stx_types::context::{AdmissionRef, BucketContext};
        use nv_stx_types::generation::{AdmissionGeneration, EndpointGeneration};
        use nv_stx_types::id::{AdmissionId, BucketId, EndpointId, NodeId};
        use nv_stx_types::scope::NamespaceScope;
        use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
        use std::time::{Duration, Instant};

        /// A live view that knows one admission.
        struct Live(Option<AdmissionRef>);
        impl LiveAuthority for Live {
            fn admission(&self, _: &ServiceInstanceRef) -> Option<AdmissionRef> {
                self.0
            }
            fn namespace(&self, _: &NamespaceScope) -> Option<LiveNamespace> {
                None
            }
            fn endpoint(&self, _: &NamespaceScope, _: EndpointId) -> Option<EndpointGeneration> {
                None
            }
            fn bucket(&self, _: &NamespaceScope, _: BucketId) -> Option<BucketContext> {
                None
            }
        }

        fn local(role: ServiceRole, generation: u64) -> LocalService {
            let issuer = ServiceInstanceRef {
                node: NodeId::from_bytes([30; 16]).unwrap(),
                role,
            };
            LocalService {
                issuer,
                admission: AdmissionRef {
                    admission: AdmissionId::from_bytes([31; 16]).unwrap(),
                    generation: AdmissionGeneration::new(generation).unwrap(),
                    service: issuer,
                },
            }
        }

        fn mint(live: &Live, local: &LocalService) -> Result<ClusterBootstrapGrant, DomainError> {
            mint_cluster_bootstrap_grant(
                live,
                local,
                [0xD5; 32],
                CommitId::from_bytes([9; 16]).unwrap(),
                Deadline::after(Instant::now(), Duration::from_secs(5)),
            )
        }

        /// ALLOW: an admitted storage instance gets a grant carrying the digest, the commit and itself as actor.
        #[test]
        fn an_admitted_storage_instance_gets_the_bootstrap_grant() {
            let s = local(ServiceRole::Storage, 2);
            let g = mint(&Live(Some(s.admission)), &s).unwrap();
            assert_eq!(g.statement_digest(), [0xD5; 32]);
            assert_eq!(g.commit(), CommitId::from_bytes([9; 16]).unwrap());
            assert_eq!(g.minted_by(), s.issuer);
            // the product ClusterBootstrap scope: system scope, no tenant, namespace or principal, the grant's commit
            let scope = nv_stx_metadata::authority::MetadataScope::for_cluster_bootstrap(
                g,
                Deadline::after(Instant::now(), Duration::from_secs(5)),
            );
            assert_eq!(
                scope.purpose(),
                nv_stx_metadata::authority::ScopePurpose::ClusterBootstrap
            );
            assert_eq!(
                scope.self_marked_commit(),
                Some(&CommitId::from_bytes([9; 16]).unwrap())
            );
            assert!(scope.tenant_id().is_none() && scope.namespace_id().is_none());
            assert!(scope.principal().is_none());
        }

        /// DENY: an lb instance, an unadmitted storage instance and a stale admission get no grant.
        #[test]
        fn no_grant_without_a_live_storage_admission() {
            let lb = local(ServiceRole::Lb, 2);
            assert_eq!(
                mint(&Live(Some(lb.admission)), &lb).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let s = local(ServiceRole::Storage, 2);
            assert_eq!(
                mint(&Live(None), &s).unwrap_err(),
                DomainError::ScopeMismatch
            );
            let live = Live(Some(local(ServiceRole::Storage, 3).admission));
            assert_eq!(mint(&live, &s).unwrap_err(), DomainError::StaleGeneration);
        }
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
