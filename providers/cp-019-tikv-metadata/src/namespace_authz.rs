//! S4.21 `internal.auz.evaluate` (nv-stx5's SEAM-03 ruling of 14 November 2026, items 1-6): the CP-019 half of one
//! evaluate dispatch. Storage's Authorization role decides; this reads, under the `NamespaceAuthzRead` scope only (built
//! from a kernel-minted `NamespaceAuthzReadGrant`, `MetadataScope::for_namespace_authz_read`), what one namespace
//! authorization decision needs, in ONE read-only transaction (one start timestamp):
//!
//! - the namespace's NsPolicy stripe 0: its policy generation, and the namespace's presence under the scope's
//!   `[tenant, namespace]` key header (a namespace of another tenant has no row under this tenant's header: absent);
//! - the subject's Principal `0x04` row, by exact key: under the scope's tenant first, then under the system home (a
//!   principal ID lives under one home);
//! - the scope's own namespace's NamespaceRoleBinding `0x43` rows, one bounded range read of at most
//!   [`MAX_SCAN_READ`] rows. A namespace at that bound is `MD_BOUND_EXCEEDED`, fail closed, never truncated (a namespace
//!   holds at most `MAX_SCAN_READ - 1` rows, `role_binding_admin::BINDINGS_MAX`). Only the subject's own `Active` rows
//!   leave this module: another principal's row never does.
//!
//! Every error is the store's or the row's own, never an empty answer: quorum loss stays `MD_QUORUM_UNAVAILABLE`, and a
//! row that fails its checks fails the read. Nothing is cached across dispatches, and nothing here logs a key.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MAX_SCAN_READ, MdError, MetadataAuthority, MetadataScope, PolicyStripeKey,
    PrincipalKey, ScopePurpose, ScopedRange, StripeScope, TxnMode, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::publication::PolicyStripe;
use nv_stx_metadata::records::role_binding::{
    BindingBody as _, NamespaceRoleBinding, RoleBindingState, binding_subject::Subject,
};
use nv_stx_types::principal::PrincipalHome;

/// What one read found for the scope's subject in the scope's namespace.
#[derive(Clone, PartialEq)]
pub struct NamespaceAuthzFacts {
    /// NsPolicy stripe 0's generation; `None`: no stripe row (no such namespace under this tenant).
    pub policy_generation: Option<u64>,
    /// The subject's `0x04` row and the home it was found under; `None`: under neither home.
    pub principal: Option<(PrincipalRecord, PrincipalHome)>,
    /// The subject's own `Active` bindings in the namespace (nobody else's).
    pub bindings: Vec<NamespaceRoleBinding>,
}

impl core::fmt::Debug for NamespaceAuthzFacts {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("NamespaceAuthzFacts")
            .field("policy_generation", &self.policy_generation)
            .field("principal_found", &self.principal.is_some())
            .field("bindings", &self.bindings.len())
            .finish()
    }
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Reads [`NamespaceAuthzFacts`] under `scope` (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `NamespaceAuthzRead` scope with a tenant, namespace and subject, before any read.
/// - `MD_BOUND_EXCEEDED`: the namespace holds [`MAX_SCAN_READ`] or more `0x43` rows.
/// - A row's own failure (`MD_VALUE_MALFORMED`, `MD_OWNERSHIP_MISMATCH`, ...) or the store's failure class
///   (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an empty answer.
pub async fn read_namespace_authz<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<NamespaceAuthzFacts, MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item 1) only the grant's read-only scope reads here
    if scope.purpose() != ScopePurpose::NamespaceAuthzRead {
        return Err(violation());
    }
    let (Some(tenant), Some(_), Some(subject)) = (
        scope.tenant_id(),
        scope.namespace_id(),
        scope.binding_subject().copied(),
    ) else {
        return Err(violation());
    };
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    // SEAM-03 INV-MD-02: (nv-stx5's item 4) one transaction, one start timestamp, for every row below
    let mut txn = authority.begin(scope, options).await?;
    let read = async {
        let stripe = txn
            .get::<PolicyStripe>(&PolicyStripeKey {
                scope: StripeScope::Namespace,
                stripe: 0,
            })
            .await?
            .map(|v| v.record.policy_generation);
        let mut principal = None;
        for home in [Some(tenant), None] {
            if let Some(v) = txn
                .get::<PrincipalRecord>(&PrincipalKey {
                    home,
                    principal: subject,
                })
                .await?
            {
                let h = home.map_or(PrincipalHome::System, PrincipalHome::Tenant);
                principal = Some((v.record, h));
                break;
            }
        }
        let rows = txn
            .scan(
                &ScopedRange::<NamespaceRoleBinding>::family(),
                MAX_SCAN_READ,
            )
            .await?;
        // SEAM-03 INV-MD-19: (nv-stx5's item 2) a namespace at the bound is refused, never answered from a truncated
        // read
        if u32::try_from(rows.len()).unwrap_or(u32::MAX) >= MAX_SCAN_READ {
            tracing::warn!(
                limit = MAX_SCAN_READ,
                "namespace authz read: the namespace's role bindings reach the scan bound; refused"
            );
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        // SEAM-03 INV-MD-02: (nv-stx5's item 2) filtered by subject inside the broker: only the subject's Active
        // bindings leave
        let bindings = rows
            .into_iter()
            .map(|(_, v)| v.record)
            .filter(|b| {
                b.binding_state() == Some(RoleBindingState::Active)
                    && matches!(b.subject(), Some(Subject::PrincipalId(p)) if p.as_slice() == subject.as_bytes().as_slice())
            })
            .collect();
        Ok(NamespaceAuthzFacts {
            policy_generation: stripe,
            principal,
            bindings,
        })
    }
    .await;
    let _ = txn.rollback().await;
    read
}
