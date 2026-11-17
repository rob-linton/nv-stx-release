//! S5.8 slice 1 part D, `GET S/ingress-groups/{ig}` and `.../frontend-config` (nv-stx5's SEAM-03 ruling of 15 November
//! 2026, item 3): the CP-019 half of one CP-023 ingress-group read. Under the `IngressGroups` scope only (built from a
//! kernel-minted `IngressGroupReadGrant`, `MetadataScope::for_ingress_groups`), it reads ONE infrastructure
//! IngressGroup `0x0B` row by exact point get, in one read-only transaction: no range read, no write, nothing else.
//!
//! The row is decoded with every §3.5 check before a field is used (the store's decoder: the value header against the
//! key, the schema, the body's own rules) and its body must name the key it was read under (R9). Every error is the
//! store's or the row's own, never an empty answer: an absent group is `Ok(None)`, quorum loss stays
//! `MD_QUORUM_UNAVAILABLE`, and a row that fails its checks fails the read. Nothing is cached; nothing here logs a key.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    GuardedTxn, IngressGroupKey, MdError, MetadataAuthority, MetadataScope, ScopePurpose, TxnMode,
    TxnOptions,
};
use nv_stx_metadata::records::ingress_group::{IngressGroup, ingress_group_key};
use nv_stx_types::id::IngressGroupId;

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Reads ingress group `group` under `scope`: its body and `record_revision` (the revision CP-023 answers as the
/// group's ETag), or `None` when no such group is stored (module docs).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not an `IngressGroups` scope, before any read.
/// - `MD_VALUE_MALFORMED`: a stored body that names another group (R9), or a row that fails its §3.5 checks
///   (`MD_OWNERSHIP_MISMATCH` and the codec's codes too).
/// - The store's failure class (`MD_QUORUM_UNAVAILABLE`, `MD_DEADLINE`, ...): never an empty answer.
pub async fn read_ingress_group<A: MetadataAuthority>(
    authority: &A,
    scope: &MetadataScope,
    group: IngressGroupId,
) -> Result<Option<(IngressGroup, u64)>, MdError> {
    // SEAM-03 INV-MD-02: (nv-stx5's item 3 (a), (b)) only the kernel-granted read-only scope reads here
    if scope.purpose() != ScopePurpose::IngressGroups {
        return Err(violation());
    }
    let options = TxnOptions {
        mode: TxnMode::Optimistic,
        max_mutations: 0,
        max_write_bytes: 0,
        deadline: scope.deadline(),
    };
    let mut txn = authority.begin(scope, options).await?;
    // SEAM-03 INV-MD-02: (item 3 (c)) one exact point get, the key built from the group ID alone
    let read = txn.get::<IngressGroup>(&IngressGroupKey { group }).await;
    let _ = txn.rollback().await;
    let Some(v) = read? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-38: R9, the body names the group it was read under (the store's decoder checks it too)
    let key = ingress_group_key(group.as_bytes())?;
    if !v.record.is_stored_under(&key) {
        tracing::warn!("ingress group read: a stored body names another group; refused");
        return Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build());
    }
    Ok(Some((v.record, v.revision)))
}

#[cfg(test)]
#[path = "ingress_groups_tests.rs"]
mod tests;
