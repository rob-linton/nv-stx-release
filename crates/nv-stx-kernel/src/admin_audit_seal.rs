//! S1.18 (C) slice 2b: the T2 administrative audit sealer's grant (kernel feature `admin-audit-seal-mint`, granted to
//! nv-stx-storage alone; nv-stx's SEAM-01/SEAM-02 rulings and SEAM-03 owner nv-stx5's AdminAuditSeal = 21 ruling, all
//! of 14 November 2026).
//!
//! - **One grant, one commit.** [`mint_admin_audit_seal_grant`] mints one [`AdminAuditSealGrant`]; the
//!   `AdminAuditSeal` scope is built from it (`MetadataScope::for_admin_audit_seal`, consuming it), and that scope's
//!   one transaction commits under the grant's CommitId, never a caller's value.
//! - **Only an admitted storage instance, now.** The live view must answer this instance's own admission (SEAM-13
//!   INV-ID-09); a non-storage role, no admission or a stale one is refused before anything is minted.
//! - **At most [`ADMIN_AUDIT_SEAL_GRANT_MAX`].** The grant's deadline is the caller's (the sealer loop's step), cut to
//!   10 s after the mint whatever the caller passes; a deadline already spent is refused.
//! - **One caller.** check-layers refuses any enabler of the feature other than nv-stx-storage, and any product caller
//!   of the mint outside storage's T2 sealer module (`services/nv-stx-storage/src/exec/audit_t2_sealer.rs`).
//!
//! The scope ([`AdminAuditSealScope`]: the system's stream or one tenant's) is the sealer's own: the system stream on
//! its sweep, a tenant's when storage's own caller kicked it; never a request's. A tenant ID only has to be
//! well-formed (a `TenantId` is non-zero by construction).

use std::time::{Duration, Instant};

use nv_stx_errors::Deadline;
use nv_stx_types::DomainError;
use nv_stx_types::context::{AdminAuditSealGrant, AdminAuditSealScope};
use nv_stx_types::id::CommitId;

use crate::authority::{LiveAuthority, LocalService, SEAL, storage_admitted_now};

/// The longest an [`AdminAuditSealGrant`] lives, whatever deadline its caller passes (nv-stx's ruling 2):
/// [`mint_admin_audit_seal_grant`] cuts a later deadline to this.
pub const ADMIN_AUDIT_SEAL_GRANT_MAX: Duration = Duration::from_secs(10);

/// Mints the [`AdminAuditSealGrant`] ONE seal commit of `scope`'s T2 administrative audit stream runs under, its
/// transaction committing as `commit`. Only an admitted storage instance gets one; the deadline is the earlier of
/// `deadline` and [`ADMIN_AUDIT_SEAL_GRANT_MAX`] from now. The grant names no principal; its actor is this storage
/// instance.
///
/// # Errors
/// - `ScopeMismatch` (concealed): `local` is not a storage instance whose admission names it, or it holds no live
///   admission.
/// - `StaleGeneration`: its admission is not the live one, or `deadline` has already passed.
// SEAM-02 INV-DM-09: the grant takes its authority from the live view only; the caller names the stream and the commit
// SEAM-14 INV-AUZ-34: an admitted storage instance, now; nothing else (nv-stx's ruling 2)
pub fn mint_admin_audit_seal_grant(
    live: &dyn LiveAuthority,
    local: &LocalService,
    scope: AdminAuditSealScope,
    commit: CommitId,
    deadline: Deadline,
) -> Result<AdminAuditSealGrant, DomainError> {
    storage_admitted_now(live, local)?;
    let now = Instant::now();
    if deadline.expired(now) {
        return Err(DomainError::StaleGeneration);
    }
    // SEAM-14 INV-AUZ-34: (nv-stx's ruling 2, nv-stx5's deadline rule) the grant lives no longer than its caller's step
    // and never more than ADMIN_AUDIT_SEAL_GRANT_MAX, whatever deadline the caller passes
    let deadline = deadline.earliest(Deadline::after(now, ADMIN_AUDIT_SEAL_GRANT_MAX));
    // SEAM-02 INV-DM-32: the kernel's token is the grant's seal
    Ok(AdminAuditSealGrant::mint(
        &SEAL,
        scope,
        commit,
        local.issuer,
        deadline,
    ))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::authority::LiveNamespace;
    use nv_stx_metadata::authority::{MetadataScope, ScopePurpose};
    use nv_stx_types::context::{AdmissionRef, BucketContext};
    use nv_stx_types::generation::{AdmissionGeneration, EndpointGeneration};
    use nv_stx_types::id::{AdmissionId, BucketId, EndpointId, NodeId, TenantId};
    use nv_stx_types::scope::NamespaceScope;
    use nv_stx_types::topology::{ServiceInstanceRef, ServiceRole};

    /// A live view that knows one admission (or none).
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
            node: NodeId::from_bytes([40; 16]).unwrap(),
            role,
        };
        LocalService {
            issuer,
            admission: AdmissionRef {
                admission: AdmissionId::from_bytes([41; 16]).unwrap(),
                generation: AdmissionGeneration::new(generation).unwrap(),
                service: issuer,
            },
        }
    }

    fn commit() -> CommitId {
        CommitId::from_bytes([0x2C; 16]).unwrap()
    }

    fn tenant() -> TenantId {
        TenantId::from_bytes([0x7E; 16]).unwrap()
    }

    fn soon() -> Deadline {
        Deadline::after(Instant::now(), Duration::from_secs(5))
    }

    fn mint(
        live: &Live,
        local: &LocalService,
        d: Deadline,
    ) -> Result<AdminAuditSealGrant, DomainError> {
        mint_admin_audit_seal_grant(live, local, AdminAuditSealScope::System, commit(), d)
    }

    /// ALLOW: an admitted storage instance gets a grant naming the stream, the commit and itself as actor, and the
    /// product `AdminAuditSeal` scope built from it is the system's (or the tenant's) Administrative scope, with no
    /// namespace or principal, committing under the grant's CommitId.
    #[test]
    fn an_admitted_storage_instance_gets_the_seal_grant_and_its_scope() {
        let s = local(ServiceRole::Storage, 2);
        let live = Live(Some(s.admission));
        let g = mint(&live, &s, soon()).unwrap();
        assert_eq!(g.scope(), AdminAuditSealScope::System);
        assert_eq!(g.commit(), commit());
        assert_eq!(g.minted_by(), s.issuer);
        let shown = format!("{g:?}");
        assert!(
            shown.contains("System") && !shown.contains("minted_by"),
            "{shown}"
        );
        let scope = MetadataScope::for_admin_audit_seal(g);
        assert_eq!(scope.purpose(), ScopePurpose::AdminAuditSeal);
        assert_eq!(scope.self_marked_commit(), Some(&commit()));
        assert!(scope.tenant_id().is_none() && scope.namespace_id().is_none());
        assert!(scope.principal().is_none());
        // a tenant's stream: the scope is that tenant's
        let g = mint_admin_audit_seal_grant(
            &live,
            &s,
            AdminAuditSealScope::Tenant(tenant()),
            commit(),
            soon(),
        )
        .unwrap();
        assert_eq!(g.scope(), AdminAuditSealScope::Tenant(tenant()));
        let scope = MetadataScope::for_admin_audit_seal(g);
        assert_eq!(scope.purpose(), ScopePurpose::AdminAuditSeal);
        assert_eq!(scope.tenant_id(), Some(tenant()));
        assert!(scope.namespace_id().is_none() && scope.principal().is_none());
    }

    /// DENY: not a storage instance (an lb instance the live view admits), a storage instance with no live admission,
    /// one at a stale admission and a spent deadline each get no grant. PRESERVE on the same fixtures.
    #[test]
    fn no_seal_grant_without_a_live_storage_admission_or_with_a_spent_deadline() {
        let lb = local(ServiceRole::Lb, 2);
        assert_eq!(
            mint(&Live(Some(lb.admission)), &lb, soon()).unwrap_err(),
            DomainError::ScopeMismatch,
            "not a storage instance"
        );
        let s = local(ServiceRole::Storage, 2);
        assert_eq!(
            mint(&Live(None), &s, soon()).unwrap_err(),
            DomainError::ScopeMismatch,
            "no live admission"
        );
        let stale = Live(Some(local(ServiceRole::Storage, 3).admission));
        assert_eq!(
            mint(&stale, &s, soon()).unwrap_err(),
            DomainError::StaleGeneration,
            "a stale admission"
        );
        let spent = Deadline::after(Instant::now(), Duration::ZERO);
        std::thread::sleep(Duration::from_millis(2));
        assert_eq!(
            mint(&Live(Some(s.admission)), &s, spent).unwrap_err(),
            DomainError::StaleGeneration,
            "an expired deadline"
        );
        assert!(mint(&Live(Some(s.admission)), &s, soon()).is_ok());
    }

    /// The 10 s cap: a deadline a minute away mints a grant spent once ADMIN_AUDIT_SEAL_GRANT_MAX has passed (and the
    /// scope built from it carries that deadline); a deadline inside the cap is the grant's own, unchanged.
    #[test]
    fn a_seal_grant_never_outlives_the_cap() {
        let s = local(ServiceRole::Storage, 2);
        let live = Live(Some(s.admission));
        let before = Instant::now();
        let far = Deadline::after(before, Duration::from_secs(60));
        let g = mint(&live, &s, far).unwrap();
        let after = Instant::now();
        assert!(g.deadline().expired(after + ADMIN_AUDIT_SEAL_GRANT_MAX));
        assert!(
            !g.deadline()
                .expired(before + ADMIN_AUDIT_SEAL_GRANT_MAX / 2)
        );
        assert!(!far.expired(after + ADMIN_AUDIT_SEAL_GRANT_MAX));
        let scope = MetadataScope::for_admin_audit_seal(g);
        assert!(scope.deadline().expired(after + ADMIN_AUDIT_SEAL_GRANT_MAX));
        let near = Deadline::after(Instant::now(), Duration::from_secs(2));
        assert_eq!(mint(&live, &s, near).unwrap().deadline(), near);
    }
}
