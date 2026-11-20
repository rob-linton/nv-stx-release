//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 4): a tenant's namespaces, read for a
//! `metadata.tenant_namespaces.list` / `metadata.namespaces.get` dispatch that CP-023 forwarded over the supervisor
//! channel (SEAM-17 §3.2.1), for the tenant's Active root only (SEAM-03 owner nv-stx5's yes of 18 November 2026,
//! conditions (a)-(e); SEAM-14 owner nv-stx7's yes, conditions 1-6).
//!
//! - **Source.** No namespace record body exists (SEAM-03 OD-MD-36, OD-MD-29): which namespaces a tenant owns comes
//!   from the verified catalog stand-in, as the tenant `/usage` read takes it ([`TenantNamespaceSource`], implemented
//!   by [`ProductStandIns`]). The catalog's signature is verified at load (`Catalog::from_signed`); a catalog that does
//!   not verify is never loaded, so it is the absent source here. The catalog lookup is no MD read (nv-stx5's (b)).
//! - **Scope.** Only a self-marked `LimitsAdmin` scope built from a kernel-minted `LimitsAdminGrant` naming the
//!   dispatch's principal as its actor (`MetadataScope::for_limits_admin`): a tenant target for the list (the tenant
//!   limits read's), a namespace target for the get (the namespace limits read's, minted only for a live namespace of
//!   the named tenant). No new purpose and no gate change: that scope's gate already admits the owner check's two point
//!   gets (the scope tenant's `0x01` and the actor's `0x04`).
//! - **One transaction, owner check only (nv-stx5's (b)).** `tenant_installation::owner_check_as`, unlocked: the
//!   tenant Active, its `root_principal` the actor, the actor Active at the session's `principal_state_generation` and
//!   homed in the tenant; plus the route's action in the tenant root's closed implicit set
//!   (`nv_stx_auth::catalogue::tenant_root_holds`). Plain reads in one snapshot, then a rollback, never a commit (a
//!   failed rollback is logged). Nothing here puts, deletes or emits.
//! - **Binding (nv-stx5's (a)).** The list's tenant is the scope's, never a request value. The get answers only a
//!   namespace the catalog lists under the scope's own tenant: another tenant's real namespace, an unknown one and a
//!   refused caller are the one `ERR_CONCEALED_NOT_FOUND`.
//! - **Answers.** The list: a refused caller of the tenant is the plain tenant deny `AUZ_DENIED` (nv-stx7's condition
//!   2), never an empty list; then the catalog's namespaces of the tenant in `NamespaceId` byte order (nv-stx5's (d)),
//!   counted before anything is rendered: at most [`NAMESPACES_LIST_MAX`], one more refuses the whole list with
//!   `MD_BOUND_EXCEEDED` (never truncated, no continuation; (c)). The get: every refusal is the concealed not-found.
//!   No source (no catalog, or one that failed to verify or load) is `ERR_DEPENDENCY_UNAVAILABLE`, the tenant `/usage`
//!   answer, never an empty 200 ((e), nv-stx7's condition 4). The real reason of a refusal goes to tracing only.

use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn as _, MdError, MetadataAuthority, MetadataScope, ScopePurpose, TxnOptions,
};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{NamespaceId, PrincipalId, TenantId};

use crate::catalog::ProductStandIns;
use crate::tenant_installation::owner_check_as;

/// The most namespaces one list answers: the bucket list's bound (SEAM-03 §3.23, nv-stx5's (c)). The catalog itself
/// has no per-tenant count bound; its document length bound (`nv_stx_metadata::catalog::MAX_FILE_LEN`, 64 KiB) holds
/// fewer `namespaces[]` rows than this today, so this bound is reached only once a namespace record replaces it.
pub const NAMESPACES_LIST_MAX: usize = 256;

/// Where a tenant's namespaces come from until a namespace record body exists (module docs, "Source").
pub trait TenantNamespaceSource {
    /// The namespaces the source lists for `tenant` (any order), or `None` when there is no source to ask.
    fn tenant_namespaces(&self, tenant: &TenantId) -> Option<Vec<NamespaceId>>;
}

impl TenantNamespaceSource for ProductStandIns {
    fn tenant_namespaces(&self, tenant: &TenantId) -> Option<Vec<NamespaceId>> {
        // SEAM-03 INV-MD-61 OD-MD-36: the verified catalog's rows of that tenant only; no catalog, no answer
        ProductStandIns::tenant_namespaces(self, tenant)
    }
}

/// A namespace read's caller, as the agent filled SEAM-17 §3.2.1 fields 4 and 14, and the route's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceReader<'a> {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    /// The Principal `0x04` state generation the session was verified at (≥ 1).
    pub principal_state_generation: u64,
    /// The route's `ActionId` text: one of the tenant root's implicit reads (`nv_stx_auth::catalogue`).
    pub action: &'a str,
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

fn no_source() -> MdError {
    tracing::warn!("tenant namespace read: no verified catalog to answer from; refused");
    NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build()
}

/// The read's scope and caller checks, before any transaction: a namespace target for the get, a tenant target for
/// the list.
fn check_reader(
    scope: &MetadataScope,
    reader: &NamespaceReader<'_>,
    namespace_target: bool,
) -> Result<TenantId, MdError> {
    // SEAM-03 INV-MD-02: only a kernel grant's LimitsAdmin scope of the route's target, naming the actor
    if scope.purpose() != ScopePurpose::LimitsAdmin
        || scope.self_marked_commit().is_none()
        || scope.limits_namespace().is_some() != namespace_target
        || scope.profile_actor() != Some(&reader.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if reader.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
}

/// The owner check alone, in one transaction of plain reads that is rolled back (module docs). `Ok` only for the scope
/// tenant's Active root at its session's generation holding the route's action; every refusal of the caller is the
/// concealed not-found (the caller maps it); a store failure is the store's.
async fn owner_only<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &NamespaceReader<'_>,
) -> Result<(), MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    // SEAM-14 OD-AUZ-30: (nv-stx7's condition 3) only the tenant root's closed implicit set, matched exactly; no role
    // or binding is read, so none can grant it
    let holds = nv_stx_auth::catalogue::tenant_root_holds(reader.action);
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62: a read locks nothing: the check reads in the one snapshot
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    // SEAM-03 INV-MD-02: (nv-stx5's (b)) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "tenant namespace read: rollback failed");
    }
    match owner {
        Ok(()) if holds => Ok(()),
        Ok(()) => {
            tracing::info!("tenant namespace read refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    }
}

/// The scope tenant's namespaces in `NamespaceId` byte order, for its Active root at the session's generation (module
/// docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope of a tenant target naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `AUZ_DENIED`: the owner check fails or the action is not the root's (never an empty list).
/// - `ERR_DEPENDENCY_UNAVAILABLE`: `source` has no answer (no verified catalog).
/// - `MD_BOUND_EXCEEDED`: the source lists more than [`NAMESPACES_LIST_MAX`] namespaces for the tenant.
/// - the store's failure class, as it is.
pub async fn list_namespaces<A, S>(
    authority: &A,
    scope: &MetadataScope,
    reader: &NamespaceReader<'_>,
    source: &S,
) -> Result<Vec<NamespaceId>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    S: TenantNamespaceSource + ?Sized,
{
    let tenant = check_reader(scope, reader, false)?;
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: owner-only before anything is enumerated (the tenant usage read's order)
    match owner_only(authority, scope, reader).await {
        Ok(()) => {}
        // (nv-stx7's condition 2) a refused caller of the tenant is the plain tenant deny, never an empty list
        Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => {
            return Err(NvStxError::builder(auz::AUZ_DENIED).build());
        }
        Err(e) => return Err(e),
    }
    // SEAM-03 INV-MD-02: (nv-stx5's (a)) the tenant is the scope's, never a request value
    let Some(mut ids) = source.tenant_namespaces(&tenant) else {
        return Err(no_source());
    };
    ids.sort_unstable_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
    ids.dedup();
    // SEAM-20 INV-ERR-01: (nv-stx5's (c)) counted before anything is rendered: over the bound is refused whole
    if ids.len() > NAMESPACES_LIST_MAX {
        tracing::info!(
            max = NAMESPACES_LIST_MAX,
            "tenant namespace list refused: more namespaces than the bound"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    Ok(ids)
}

/// The scope's namespace, for its tenant's Active root at the session's generation, when the source lists it under the
/// scope's own tenant (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope of a namespace target naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, the action is not the root's, or the source does not list the
///   namespace under the scope's tenant (another tenant's included).
/// - `ERR_DEPENDENCY_UNAVAILABLE`: `source` has no answer (no verified catalog).
/// - the store's failure class, as it is.
pub async fn read_namespace<A, S>(
    authority: &A,
    scope: &MetadataScope,
    reader: &NamespaceReader<'_>,
    source: &S,
) -> Result<NamespaceScope, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    S: TenantNamespaceSource + ?Sized,
{
    let tenant = check_reader(scope, reader, true)?;
    let namespace = scope
        .limits_namespace()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    owner_only(authority, scope, reader).await?;
    let Some(ids) = source.tenant_namespaces(&tenant) else {
        return Err(no_source());
    };
    // SEAM-03 INV-MD-02: (nv-stx5's (a)) the catalog's tenant of the namespace is the scope's, or it is not shown
    if !ids.contains(&namespace) {
        tracing::info!(
            "namespace read refused: the catalog lists no such namespace for the tenant"
        );
        return Err(concealed());
    }
    Ok(NamespaceScope { tenant, namespace })
}

#[cfg(test)]
#[path = "tenant_namespaces_tests.rs"]
mod tests;
