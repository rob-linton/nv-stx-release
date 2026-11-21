//! S4.19 task 1 slice 5 (WP-D3-19, SEAM-14 §3.22's super-admin answer, tenants only): every tenant's TenantRecord
//! `0x01`, read for a `metadata.system_tenants.get` / `metadata.system_tenants.list` dispatch that CP-023 forwarded over
//! the supervisor channel (SEAM-17 §3.2.1) for a caller whose System-scope binding storage's `internal.auz.evaluate`
//! already allowed (SEAM-03 owner nv-stx5's yes of 18 November 2026, purpose 44; SEAM-14 owner nv-stx7's yes of
//! 18 November 2026, conditions 1-6).
//!
//! - **Scope.** Only a `SystemInventoryRead` scope (purpose 44) of no tenant and no namespace, built from a kernel-minted
//!   `SystemInventoryReadGrant` (`MetadataScope::for_system_inventory_read`). Its gate admits exactly a range read of the
//!   System header's TenantNameIndex `0x02` rows (start inside `01 20 00 02`, end at most `strinc`, non-empty) and a
//!   point get of one tenant's TenantRecord `0x01` key (`nv_stx_metadata::scope_gate`). Every key and bound here is built
//!   by the key codec under the scope; the get's tenant is the path's ID, which may name any tenant (the system read).
//! - **Authorization is not here.** The system-role decision ran before this transaction (storage's System evaluate,
//!   then the agent's dispatch); this module never repeats or widens it and reads nothing a decision needs.
//! - **Read only.** One transaction that writes nothing: plain (unlocked) snapshot reads, then a rollback, never a commit
//!   (a failed rollback is logged). The purpose's gate refuses every write.
//! - **Answers.** [`read_tenant_system`]: the stored record whole, or `None` for a tenant with no record (the caller
//!   renders the plain 404, never the concealed one). [`list_tenants_system`]: the tenants in TenantNameIndex key order
//!   (the canonical name's byte order), at most [`SYSTEM_TENANTS_LIST_MAX`]; a stored row that does not read is the
//!   store's error, never mapped to absent and never skipped.
//! - **Cross-check (nv-stx5's condition).** A list row answers only when its TenantRecord exists and that record's name
//!   and tenant ID are the index row's; otherwise the row is skipped with one `tracing::warn!` naming the IDs (names are
//!   customer data, SEAM-02 INV-DM-34: never logged).
//! - **Cap.** At most [`SYSTEM_TENANTS_LIST_MAX`] + 1 index rows are read (one page of 256, then one row after the last);
//!   when that 257th row exists the whole answer is refused with `MD_BOUND_EXCEEDED`, never truncated or paged.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, ScopePurpose, ScopedRange,
    TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::TenantRecord;
use nv_stx_types::id::TenantId;

/// The most tenants one list answers; one more index row refuses the whole answer (`MD_BOUND_EXCEEDED`).
pub const SYSTEM_TENANTS_LIST_MAX: usize = 256;

/// The read's scope check, before any transaction.
fn check_scope(scope: &MetadataScope) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: (S4.19 T1 slice 5, purpose 44) only a kernel grant's system inventory scope: no tenant, no
    // namespace, no actor
    if scope.purpose() != ScopePurpose::SystemInventoryRead
        || scope.tenant_id().is_some()
        || scope.namespace_id().is_some()
        || scope.profile_actor().is_some()
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    Ok(())
}

/// The TenantRecord of `tenant`, any tenant, or `None` when it has none (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `SystemInventoryRead` scope.
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn read_tenant_system<A>(
    authority: &A,
    scope: &MetadataScope,
    tenant: TenantId,
) -> Result<Option<TenantRecord>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_scope(scope)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    // SEAM-03 INV-MD-02: (purpose 44) one 0x01 row by its exact key, built by the codec under the scope
    let got = txn.get::<TenantRecord>(&TenantRecordKey { tenant }).await;
    // SEAM-03 INV-MD-02: (purpose 44) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "system tenant read: rollback failed");
    }
    Ok(got?.map(|v| v.record))
}

/// Every tenant in TenantNameIndex key order whose record passes the cross-check, at most
/// [`SYSTEM_TENANTS_LIST_MAX`] (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a `SystemInventoryRead` scope.
/// - `MD_BOUND_EXCEEDED`: more than [`SYSTEM_TENANTS_LIST_MAX`] index rows exist in the snapshot.
/// - a stored row that does not read, and the store's failure class, as they are.
pub async fn list_tenants_system<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Vec<TenantRecord>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    check_scope(scope)?;
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let out = scan_tenants(&mut txn).await;
    // SEAM-03 INV-MD-02: (purpose 44) a read commits nothing: rolled back, whatever it answered
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "system tenant list: rollback failed");
    }
    out
}

/// The index rows (at most the cap, the 257th refusing), each cross-checked against its TenantRecord.
async fn scan_tenants<T: GuardedTxn + Send>(txn: &mut T) -> Result<Vec<TenantRecord>, MdError> {
    let limit = u32::try_from(SYSTEM_TENANTS_LIST_MAX)
        .map_err(|_| NvStxError::builder(md::MD_BOUND_EXCEEDED).build())?;
    // SEAM-03 INV-MD-07: (purpose 44) the bounds are the key codec's under the transaction's own scope, the System
    // header's 0x02 prefix, never a request value; the gate confines them
    let rows = txn
        .scan(&ScopedRange::<TenantNameIndex>::family(), limit)
        .await?;
    // SEAM-03 INV-MD-08: (nv-stx5's cap) one row past the cap, in the same snapshot, refuses the whole answer
    if let Some((last, _)) = rows.last()
        && rows.len() >= SYSTEM_TENANTS_LIST_MAX
        && !txn
            .scan(
                &ScopedRange::<TenantNameIndex>::family().after(last.clone()),
                1,
            )
            .await?
            .is_empty()
    {
        tracing::info!(
            max = SYSTEM_TENANTS_LIST_MAX,
            "system tenant list refused: more tenants than the bound"
        );
        return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
    }
    let mut out = Vec::with_capacity(rows.len());
    for (key, row) in rows {
        let held: [u8; 16] = row
            .record
            .tenant_id
            .as_slice()
            .try_into()
            .map_err(|_| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
        let tenant = TenantId::from_bytes(held)
            .map_err(|_| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
        // SEAM-03 INV-MD-02: (purpose 44) the index row's tenant's 0x01 by its exact key
        let rec = txn.get::<TenantRecord>(&TenantRecordKey { tenant }).await?;
        match rec {
            Some(v)
                if v.record.name == key.name.as_str()
                    && v.record.tenant_id.as_slice() == held.as_slice() =>
            {
                out.push(v.record);
            }
            Some(v) => {
                // SEAM-03 INV-MD-02: (nv-stx5's cross-check) a name the record does not carry is never answered
                tracing::warn!(
                    index_tenant_id = %tenant,
                    record_tenant_id = %hex_of(&v.record.tenant_id),
                    "system tenant list: an index row's TenantRecord names another tenant name or ID; row skipped"
                );
            }
            None => {
                tracing::warn!(
                    index_tenant_id = %tenant,
                    "system tenant list: an index row names a tenant with no TenantRecord; row skipped"
                );
            }
        }
    }
    Ok(out)
}

/// A stored ID's bytes in lowercase hex (it may not be a valid `TenantId`).
fn hex_of(b: &[u8]) -> String {
    use core::fmt::Write as _;
    b.iter().fold(
        String::with_capacity(b.len().saturating_mul(2)),
        |mut s, x| {
            let _ = write!(s, "{x:02x}");
            s
        },
    )
}

#[cfg(test)]
#[path = "system_tenants_tests.rs"]
mod tests;
