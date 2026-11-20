//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 1): one tenant's TenantRecord `0x01`, read for a
//! `metadata.tenants.get` / `metadata.tenants.list` dispatch that CP-023 forwarded over the supervisor channel (SEAM-17
//! §3.2.1), for that tenant's Active root only (SEAM-03 owner nv-stx5's yes of 18 November 2026, conditions C1-C4;
//! SEAM-14 owner nv-stx7's yes, the S3.6 conditions 1-4 and 5-7).
//!
//! - **Scope (C2).** Only a self-marked `LimitsAdmin` scope of a tenant target (no namespace), built from a kernel-minted
//!   `LimitsAdminGrant` naming the dispatch's principal as its actor (`MetadataScope::for_limits_admin`), as the tenant
//!   limits read's. No new purpose and no gate change: that scope's gate already admits exactly the scope tenant's
//!   `0x01` and its actor's `0x04` by point get (`nv_stx_metadata::scope_gate`, the owner check's two keys). The tenant
//!   read is the scope's, never a path value: no key here is built from anything but the scope.
//! - **Read only (C1).** One transaction that writes nothing: the owner check and the `0x01` get, both plain reads in
//!   its one snapshot, then a rollback, never a commit (a failed rollback is logged). Nothing in this module puts,
//!   deletes or emits, though the scope's gate would admit a `0x09` put.
//! - **Owner check** (`tenant_installation::owner_check_as`, unlocked). The tenant Active, its `root_principal` the
//!   actor, the actor Active at the session's `principal_state_generation` and homed in the tenant; and the route's
//!   action in the tenant root's closed implicit set (`nv_stx_auth::catalogue::tenant_root_holds`). Both the check and
//!   the read always run, and the check's refusal wins, so a caller who is not the root takes the root's path.
//! - **Answers.** [`read_tenant`] (the get): every refusal, an absent tenant and a row that does not read are the one
//!   `ERR_CONCEALED_NOT_FOUND`. [`list_own_tenant`] (the list, whose tenant is the caller's own home): the one record,
//!   and a refusal is the plain tenant deny `AUZ_DENIED` (nv-stx7's condition 6), never an empty list. The record is
//!   returned whole to storage, which projects only the view's five fields (C3).

use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn as _, MdError, MetadataAuthority, MetadataScope, ScopePurpose, TenantRecordKey,
    TxnOptions,
};
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_types::id::PrincipalId;

use crate::tenant_installation::owner_check_as;

/// A tenant read's caller, as the agent filled SEAM-17 §3.2.1 fields 4 and 14, and the route's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TenantReader<'a> {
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

/// The read's scope and caller checks, before any transaction.
fn check_reader(scope: &MetadataScope, reader: &TenantReader<'_>) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's C2) only a kernel grant's LimitsAdmin scope of a tenant target, naming the actor
    if scope.purpose() != ScopePurpose::LimitsAdmin
        || scope.self_marked_commit().is_none()
        || scope.limits_namespace().is_some()
        || scope.tenant_id().is_none()
        || scope.profile_actor() != Some(&reader.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    // SEAM-14 INV-AUZ-62: the owner check needs the generation the session was verified at; 0 names none
    if reader.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    Ok(())
}

/// The scope tenant's TenantRecord, for that tenant's Active root at the session's generation (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `LimitsAdmin` scope of a tenant target naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, the action is not the root's, the tenant has no record, or a
///   stored row does not read.
/// - the store's failure class.
pub async fn read_tenant<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &TenantReader<'_>,
) -> Result<TenantRecord, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_reader(scope, reader)?;
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-14 OD-AUZ-30: (nv-stx7's condition 2) only the tenant root's closed implicit set, matched exactly
    let holds = nv_stx_auth::catalogue::tenant_root_holds(reader.action);
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-14 INV-AUZ-62: (nv-stx5's C3 of S3.6) a read locks nothing: the check reads in the one snapshot
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    // SEAM-03 INV-MD-02: (C2) the key is the scope's tenant's, never a request value
    let got = txn.get::<TenantRecord>(&TenantRecordKey { tenant }).await;
    // SEAM-03 INV-MD-02: (C1) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "tenant read: rollback failed");
    }
    match owner {
        Ok(()) if holds => match got {
            Ok(Some(v)) => Ok(v.record),
            Ok(None) => Err(concealed()),
            // a stored row that fails its read is answered as an absent one, never as a code that tells them apart
            Err(e) if crate::plugin_binding::record_fault(&e) => Err(concealed()),
            Err(e) => Err(e),
        },
        Ok(()) => {
            tracing::info!("tenant read refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    }
}

/// The list's one tenant: the scope tenant (the caller's own home) as [`read_tenant`] reads it, for its Active root.
///
/// # Errors
/// [`read_tenant`]'s, except that every refusal of the caller and an absent record are `AUZ_DENIED`, the plain tenant
/// deny (nv-stx7's condition 6): the list never answers an empty 200.
pub async fn list_own_tenant<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &TenantReader<'_>,
) -> Result<Vec<TenantRecord>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    match read_tenant(authority, scope, reader).await {
        Ok(t) => Ok(vec![t]),
        Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => {
            Err(NvStxError::builder(auz::AUZ_DENIED).build())
        }
        Err(e) => Err(e),
    }
}

#[cfg(test)]
#[path = "tenants_tests.rs"]
mod tests;
