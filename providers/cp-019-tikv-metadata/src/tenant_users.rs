//! S4.19 task 1 (WP-D3-19, read-only inventories, slice 3): one tenant's tenant-homed Principal `0x04` rows, read for a
//! `metadata.tenant_users.get` / `metadata.tenant_users.list` dispatch that CP-023 forwarded over the supervisor channel
//! (SEAM-17 §3.2.1), for that tenant's Active root only (SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 42,
//! C1-C5; SEAM-14 owner nv-stx7's yes of 18 November 2026, the view and conditions (11) and (12)).
//!
//! - **Scope (C2, C5).** Only a `TenantInventoryRead` scope (purpose 42) of the tenant, built from a kernel-minted
//!   `TenantInventoryReadGrant` naming the dispatch's principal as its actor
//!   (`MetadataScope::for_tenant_inventory_read`). Its gate admits exactly the scope tenant's `0x01` and that tenant's
//!   home `0x04` rows, by exact point get and by range reads confined to the tenant-home `0x04` prefix
//!   (`nv_stx_metadata::scope_gate`); never `0x25` credentials, the `0x05` login index, a system-home principal or
//!   another tenant's row. Every key and bound here is built from the scope, never from a request value: the get's key
//!   is the path's principal ID under the scope tenant's home, so a principal of another tenant or of the system home is
//!   simply absent here.
//! - **Read only (C1).** One transaction that writes nothing: the owner check and the reads, all plain (unlocked) reads
//!   in its one snapshot, then a rollback, never a commit (a failed rollback is logged). The purpose's gate refuses every
//!   write, so nothing here could put, delete or emit.
//! - **Owner check** (`tenant_installation::owner_check_as`, unlocked). The tenant Active, its `root_principal` the
//!   actor, the actor Active at the session's `principal_state_generation` and homed in the tenant; and the route's
//!   action in the tenant root's closed implicit set (`nv_stx_auth::catalogue::tenant_root_holds`). Both the check and
//!   the read always run, and the check's refusal wins, so a caller who is not the root never learns whether a user
//!   exists.
//! - **Answers.** [`read_user`] (the get): every refusal of the caller and an absent principal (of another tenant, of
//!   the system home, or unknown) are the one `ERR_CONCEALED_NOT_FOUND`. [`list_users`] (the list, whose tenant is the
//!   caller's own home, the agent and CP-023 refuse any other): a refusal is the plain tenant deny `AUZ_DENIED`, as the
//!   tenant list's, never an empty list. A stored row that does not read is the store's error for the root, never
//!   mapped to absent and never skipped from a list (an unknown kind or state code is a decode refusal: never mapped).
//! - **Bound (nv-stx7's (11), both owners' agreement of 18 November 2026).** The list answers the first
//!   [`USERS_LIST_MAX`] rows in key order (principal-ID byte order) and `truncated` exactly when a further row exists,
//!   read in the same snapshot (one row past the cap, after the last; `GuardedTxn::scan` returns at most
//!   `MAX_SCAN_READ` = 256 rows per read, so the 257th row is the second read's one row): no count, no continuation.
//!
//! The records are returned whole to storage, which projects only the view's fields (C4).

use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, PrincipalKey, ScopePurpose, ScopedRange,
    TxnOptions,
};
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_types::id::PrincipalId;

use crate::tenant_installation::owner_check_as;

/// The most users one list answers (nv-stx7's (11)): the rest is marked `truncated`, never counted or paged.
pub const USERS_LIST_MAX: usize = 256;

/// A user read's caller, as the agent filled SEAM-17 §3.2.1 fields 4 and 14, and the route's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UserReader<'a> {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    /// The Principal `0x04` state generation the session was verified at (≥ 1).
    pub principal_state_generation: u64,
    /// The route's `ActionId` text: one of the tenant root's implicit reads (`nv_stx_auth::catalogue`).
    pub action: &'a str,
}

/// The list's answer: the first [`USERS_LIST_MAX`] tenant-homed principals in key order, whole, and whether more exist.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TenantUsers {
    /// The stored Principal records, in principal-ID byte order.
    pub users: Vec<PrincipalRecord>,
    /// `true` exactly when a row past the first [`USERS_LIST_MAX`] exists in the same snapshot.
    pub truncated: bool,
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

/// The read's scope and caller checks, before any transaction.
fn check_reader(scope: &MetadataScope, reader: &UserReader<'_>) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) only a kernel grant's tenant
    // inventory scope of one tenant, no namespace, naming the actor
    if scope.purpose() != ScopePurpose::TenantInventoryRead
        || scope.tenant_id().is_none()
        || scope.namespace_id().is_some()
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

/// The scope tenant's tenant-homed principal `principal`, for that tenant's Active root at the session's generation
/// (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `TenantInventoryRead` scope of one tenant naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, the action is not the root's, or the tenant has no such
///   tenant-homed principal (another tenant's and a system-home one included).
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn read_user<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &UserReader<'_>,
    principal: PrincipalId,
) -> Result<PrincipalRecord, MdError>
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
    // SEAM-14 INV-AUZ-62: a read locks nothing: the check reads in the one snapshot
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C3) one 0x04 row by key under the scope
    // tenant's home, never a request's home
    let got = txn
        .get::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal,
        })
        .await;
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C1) a read commits nothing: rolled back,
    // whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "tenant user read: rollback failed");
    }
    match owner {
        Ok(()) if holds => match got {
            Ok(Some(v)) => Ok(v.record),
            Ok(None) => Err(concealed()),
            Err(e) => Err(e),
        },
        Ok(()) => {
            tracing::info!("tenant user read refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    }
}

/// The scope tenant's tenant-homed principals in key order, the first [`USERS_LIST_MAX`] whole and whether more exist,
/// for that tenant's Active root at the session's generation (module docs).
///
/// # Errors
/// [`read_user`]'s, except that every refusal of the caller is `AUZ_DENIED`, the plain tenant deny (as the tenant list):
/// the list never answers an empty 200 to a caller who is not the root.
pub async fn list_users<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &UserReader<'_>,
) -> Result<TenantUsers, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_reader(scope, reader)?;
    // SEAM-14 OD-AUZ-30: (nv-stx7's condition 2) only the tenant root's closed implicit set, matched exactly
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
    let out = match owner {
        Ok(()) if holds => scan_users(&mut txn).await,
        Ok(()) => {
            tracing::info!("tenant user list refused: the action is not the root's");
            Err(NvStxError::builder(auz::AUZ_DENIED).build())
        }
        Err(e) if e.code() == err::ERR_CONCEALED_NOT_FOUND => {
            Err(NvStxError::builder(auz::AUZ_DENIED).build())
        }
        Err(e) => Err(e),
    };
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C1) a read commits nothing: rolled back,
    // whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "tenant user list: rollback failed");
    }
    out
}

/// The scope tenant's first [`USERS_LIST_MAX`] tenant-homed principals and whether a further one exists.
async fn scan_users<T: GuardedTxn + Send>(txn: &mut T) -> Result<TenantUsers, MdError> {
    let limit = u32::try_from(USERS_LIST_MAX)
        .map_err(|_| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?;
    // SEAM-03 INV-MD-07: (S4.19 T1 slice 3, nv-stx5's yes, 18 Nov, purpose 42, C2) the bounds are the key codec's,
    // under the transaction's own scope: its tenant's home 0x04 prefix, never a request value; the gate confines them
    let rows = txn
        .scan(&ScopedRange::<PrincipalRecord>::family(), limit)
        .await?;
    // SEAM-20 INV-ERR-01: (nv-stx7's (11)) `truncated` only when a row past the cap exists in this snapshot, never a
    // guess from a full page
    let truncated = match rows.last() {
        Some((last, _)) if rows.len() >= USERS_LIST_MAX => !txn
            .scan(&ScopedRange::<PrincipalRecord>::family().after(*last), 1)
            .await?
            .is_empty(),
        _ => false,
    };
    if truncated {
        tracing::info!(
            max = USERS_LIST_MAX,
            "tenant user list: more users than the bound; the first are answered, marked truncated"
        );
    }
    Ok(TenantUsers {
        users: rows.into_iter().map(|(_, v)| v.record).collect(),
        truncated,
    })
}

#[cfg(test)]
#[path = "tenant_users_tests.rs"]
mod tests;
