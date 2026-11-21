//! The tenant-create funnel (S3.6 slice 1a, EN-D2-07; kernel feature `tenant-create-mint`, granted to nv-stx-storage
//! alone; nv-stx's SEAM-02 rulings Q1 and Q2 of 19 November 2026).
//!
//! SEAM-02 §3.2 names CP-023 as the issuer of TenantId 0x0001, but CP-023 is a provider process with no mint, so a
//! tenant created through `POST /v1/tenants` is drawn here, by the storage marker, inside the mint of the sealed grant
//! its one write runs under; the "Issued by" note is owed in the daily docs PR.
//!
//! - **One draw site.** [`mint_tenant_create_grant`] is the only product function that draws a later tenant (its
//!   private draw, `ids::mint::<Storage, TenantKind>`), with the tenant's root PrincipalId 0x000F in the same draw (Q2:
//!   a tenant never exists without its root). It never shares a draw function with the bootstrap funnel
//!   ([`crate::bootstrap`]). check-layers refuses another draw site of the kind, a call of this funnel from outside its
//!   listed caller (storage's `scc_metadata/tenant_create.rs`), and any enabler of the feature other than nv-stx-storage.
//! - **Never reused.** The draw is a fresh 128-bit CSPRNG ID per mint; CP-019's `insert_tenant` inserts if absent, so a
//!   collision refuses the write instead of overwriting a tenant.

use std::time::Instant;

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::TenantCreateGrant;
use nv_stx_types::id::{IdEntropy, PrincipalId, PrincipalKind, TenantId, TenantKind};

use crate::authority::{
    LiveAuthority, LocalService, NAMESPACE_PROFILE_GRANT_MAX, SEAL, storage_admitted_now,
};
use crate::ids::{self, Storage};

/// The funnel's draw: a new tenant and its root, from `entropy` (the OS CSPRNG in production).
// SEAM-02 INV-DM-32: (nv-stx's Q1 ruling) the one product draw site of a later 0x0001, beside its root's 0x000F (Q2)
fn draw(entropy: &mut impl IdEntropy) -> Result<(TenantId, PrincipalId), DomainError> {
    let tenant = ids::mint::<Storage, TenantKind>(entropy)?;
    let root = ids::mint::<Storage, PrincipalKind>(entropy)?;
    Ok((tenant, root))
}

/// Mints the [`TenantCreateGrant`] one forwarded `metadata.tenant.create` dispatch writes its new tenant under
/// (`MetadataScope::for_tenant_create`), drawing the tenant and its root from `entropy` here. Its one caller, storage's
/// supervisor endpoint, mints only after the peer is the agent, the origin is the cp-023 provider and the operation is on
/// CP-019's allowlist; the kernel checks this instance is admitted now. The grant grants nothing about the actor (the
/// decision is CP-019's, in the write's own transaction). The deadline is the dispatch's own, cut to
/// [`NAMESPACE_PROFILE_GRANT_MAX`].
///
/// # Errors
/// - `ScopeMismatch` (concealed): this instance is not an admitted storage instance. Nothing is drawn.
/// - `StaleGeneration`: this instance's admission is not the live one, or `deadline` has already passed.
/// - The entropy source's error, or `InvalidId` for an all-zero draw (SEAM-02 INV-DM-24).
// SEAM-02 INV-DM-09: the grant's authority comes from the live view; the IDs from the kernel's draw, never a caller
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else
pub fn mint_tenant_create_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    entropy: &mut impl IdEntropy,
    deadline: Deadline,
) -> Result<TenantCreateGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    let deadline = deadline.earliest(Deadline::after(now, NAMESPACE_PROFILE_GRANT_MAX));
    let (tenant, root) = draw(entropy)?;
    Ok(TenantCreateGrant::mint(
        &SEAL,
        tenant,
        root,
        local.issuer,
        deadline,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::authority::LiveNamespace;
    use nv_stx_types::context::{AdmissionRef, BucketContext};
    use nv_stx_types::generation::{AdmissionGeneration, EndpointGeneration};
    use nv_stx_types::id::{AdmissionId, BucketId, CommitId, EndpointId, NodeId};
    use nv_stx_types::scope::NamespaceScope;
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};
    use std::time::Duration;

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

    fn soon() -> Deadline {
        Deadline::after(Instant::now(), Duration::from_secs(5))
    }

    /// ALLOW (feature on): an admitted storage instance gets a grant naming a fresh tenant (`tn_`) and its root (`pr`
    /// kind 0x000F), drawn here, and the product `TenantCreate` scope built from it carries that tenant and root.
    #[test]
    fn s36_an_admitted_storage_instance_gets_a_grant_with_a_drawn_tenant_and_root() {
        let s = local(ServiceRole::Storage, 2);
        let g = mint_tenant_create_grant(&Live(Some(s.admission)), &s, &mut Counter(0), soon())
            .unwrap();
        assert_eq!(g.tenant().as_bytes(), &[1; 16]);
        assert_eq!(g.root().as_bytes(), &[2; 16]);
        assert!(g.tenant().to_text().starts_with("tn_"));
        assert_eq!(g.minted_by(), s.issuer);
        let actor = PrincipalId::from_bytes([0xA1; 16]).unwrap();
        let commit = CommitId::from_bytes([9; 16]).unwrap();
        let scope = nv_stx_metadata::authority::MetadataScope::for_tenant_create(g, commit, actor);
        assert_eq!(
            scope.purpose(),
            nv_stx_metadata::authority::ScopePurpose::TenantCreate
        );
        assert_eq!(
            scope.tenant_id(),
            Some(TenantId::from_bytes([1; 16]).unwrap())
        );
        assert_eq!(
            scope.binding_subject(),
            Some(&PrincipalId::from_bytes([2; 16]).unwrap())
        );
        assert_eq!(scope.profile_actor(), Some(&actor));
        assert_eq!(scope.self_marked_commit(), Some(&commit));
        assert!(scope.namespace_id().is_none());
    }

    /// DENY: an lb instance, an unadmitted storage instance, a stale admission and a spent deadline get no grant, and
    /// nothing is drawn (the entropy source is never asked); a zero source draws nothing.
    #[test]
    fn s36_no_grant_and_no_draw_without_a_live_storage_admission() {
        let lb = local(ServiceRole::Lb, 2);
        let mut e = Counter(0);
        assert_eq!(
            mint_tenant_create_grant(&Live(Some(lb.admission)), &lb, &mut e, soon()).unwrap_err(),
            DomainError::ScopeMismatch
        );
        let s = local(ServiceRole::Storage, 2);
        assert_eq!(
            mint_tenant_create_grant(&Live(None), &s, &mut e, soon()).unwrap_err(),
            DomainError::ScopeMismatch
        );
        let live = Live(Some(local(ServiceRole::Storage, 3).admission));
        assert_eq!(
            mint_tenant_create_grant(&live, &s, &mut e, soon()).unwrap_err(),
            DomainError::StaleGeneration
        );
        let spent = Deadline::after(Instant::now(), Duration::ZERO);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            mint_tenant_create_grant(&Live(Some(s.admission)), &s, &mut e, spent).unwrap_err(),
            DomainError::StaleGeneration
        );
        assert_eq!(e.0, 0, "a refused mint draws nothing");
        assert_eq!(
            mint_tenant_create_grant(&Live(Some(s.admission)), &s, &mut Zeros, soon()).unwrap_err(),
            DomainError::InvalidId
        );
    }
}
