//! P9 9b-2: storage's first-tenant driver, the one listed product caller of the kernel's bootstrap funnel (check-layers
//! `BOOTSTRAP_CALLERS`). It turns a configured statement into CP-019's start decision:
//! 1. [`check_statement`]: a statement in its window is held verified; an expired one whose signature, signer and
//!    binding still verify is held by its payload digest only (`verify_bootstrap_digest`, XO ruling of 10 November
//!    2026); any other refusal ends the start.
//! 2. [`run`]: the kernel mints the system-scope [`ClusterBootstrapGrant`](nv_stx_types::context::ClusterBootstrapGrant)
//!    for this admitted storage instance and that digest, which becomes the `ClusterBootstrap` scope; a current
//!    statement draws the first tenant's pair (the funnel) and claims the latch, and an expired one is a no-op only
//!    when the latch already records its digest (CP-019 `first_tenant_start`). Each success logs `first-tenant
//!    latched` with the latched `tenant` and `namespace`: the catalog's `endpoints[].front` row is armed from that
//!    pair after bootstrap, never before (XO ruling of 10 November 2026, option (a); CP-019 `check_front`).
//!
//! The generic storage start has no metadata authority yet (the product MetaHost is P6), so the start does not call
//! [`run`] until then; a configured expired statement is still refused there (fail closed: no latch can be read).
#![allow(
    dead_code,
    reason = "the product start calls it with the product MetaHost (P6); CP-019 and the kernel test the halves"
)]

use nv_stx_cp_019_tikv_metadata::first_tenant::{
    BootstrapLatch, StartOutcome, StartStatement, first_tenant_start,
};
use nv_stx_errors::Deadline;
use nv_stx_identity::bootstrap::{
    BootstrapError, VerifiedBootstrap, verify_bootstrap, verify_bootstrap_digest,
};
use nv_stx_identity::trust::VerifiedTrustBundle;
use nv_stx_kernel::authority::{LiveAuthority, LocalService};
use nv_stx_kernel::bootstrap::{draw_first_tenant_ids, mint_cluster_bootstrap_grant};
use nv_stx_metadata::authority::{MetadataAuthority, MetadataScope};
use nv_stx_types::id::{CommitId, IdEntropy};

/// A configured statement after its check.
pub(crate) enum Checked {
    /// Verified in its window.
    Current(VerifiedBootstrap),
    /// Expired, every other check passed: its payload digest only.
    Expired([u8; 32]),
}

impl Checked {
    fn digest(&self) -> [u8; 32] {
        match self {
            Checked::Current(v) => v.payload_digest(),
            Checked::Expired(d) => *d,
        }
    }
}

/// Step 1 at the caller's synchronised time `now_ms`.
///
/// # Errors
/// Every [`BootstrapError`] of [`verify_bootstrap`] but `Expired`, and for an expired statement every error of
/// [`verify_bootstrap_digest`].
pub(crate) fn check_statement(
    bytes: &[u8],
    bundle: &VerifiedTrustBundle,
    now_ms: u64,
) -> Result<Checked, BootstrapError> {
    match verify_bootstrap(bytes, bundle, now_ms) {
        Ok(v) => Ok(Checked::Current(v)),
        // an expired statement is never acted on (XO ruling, 10 November 2026): its digest may only match a latch
        Err(BootstrapError::Expired) => {
            Ok(Checked::Expired(verify_bootstrap_digest(bytes, bundle)?))
        }
        Err(e) => Err(e),
    }
}

/// Step 2 (module docs). `commit` is the CommitId this attempt's latch would record; `entropy` the OS CSPRNG.
///
/// # Errors
/// A refusal reason for the start: the kernel's grant refused (not an admitted storage instance), the draw failed,
/// or CP-019's decision (`MD_CONFLICT` for another statement's latch or an unlatched expired statement).
pub(crate) async fn run<A: MetadataAuthority>(
    authority: &A,
    live: &dyn LiveAuthority,
    local: &LocalService,
    checked: &Checked,
    entropy: &mut impl IdEntropy,
    commit: CommitId,
    deadline: Deadline,
) -> Result<StartOutcome, String> {
    let digest = checked.digest();
    let grant = mint_cluster_bootstrap_grant(live, local, digest, commit, deadline)
        .map_err(|e| format!("first-tenant bootstrap grant refused: {e:?}"))?;
    let scope = MetadataScope::for_cluster_bootstrap(grant, deadline);
    let statement = match checked {
        Checked::Current(_) => {
            // SEAM-02 INV-DM-32: the pair is drawn once per attempt; a resume answers the latched pair instead
            let ids = draw_first_tenant_ids(entropy)
                .map_err(|e| format!("first-tenant IDs not drawn: {e:?}"))?;
            StartStatement::Current(BootstrapLatch {
                statement_digest: digest,
                tenant: ids.tenant,
                namespace: ids.namespace,
            })
        }
        Checked::Expired(d) => StartStatement::Expired {
            statement_digest: *d,
        },
    };
    let outcome = first_tenant_start(authority, &scope, &statement)
        .await
        .map_err(|e| format!("first-tenant start refused: {}", e.code()))?;
    let (kind, tenant, namespace) = match (&outcome, &statement) {
        (StartOutcome::Claimed, StartStatement::Current(l)) => ("claimed", l.tenant, l.namespace),
        (StartOutcome::Resumed { tenant, namespace }, _) => ("resumed", *tenant, *namespace),
        (StartOutcome::AlreadyLatched { tenant, namespace }, _) => {
            ("already_latched", *tenant, *namespace)
        }
        // CP-019 answers `Claimed` only for a current statement
        (StartOutcome::Claimed, StartStatement::Expired { .. }) => {
            return Err("first-tenant start: Claimed for an expired statement".to_owned());
        }
    };
    // XO ruling of 10 November 2026, option (a): the launcher arms the catalog's `endpoints[].front` row from this
    // latched pair (public IDs only, no key material)
    tracing::info!(
        outcome = kind,
        tenant = %tenant,
        namespace = %namespace,
        "first-tenant latched"
    );
    Ok(outcome)
}
