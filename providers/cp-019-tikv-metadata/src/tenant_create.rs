//! The shared tenant-create write (P9 9b-3; nv-stx5's SEAM-03 ruling and nv-stx's 0x0339 conditions of 13 November
//! 2026): [`insert_tenant`] writes a new tenant's three rows from `nv_stx_metadata::records::tenant_create` into the
//! CALLER's transaction, insert-if-absent, and never commits or rolls back (the caller does, so it can add rows such as
//! 9b-3b's login name in the same commit). The bootstrap's T1 and S1.18's tenant create call this one function.
//!
//! - The tenant comes from the scope: `rows.tenant` must equal `scope.tenant` (`MD_SCOPE_VIOLATION`), and every key is
//!   encoded under the transaction's own scope, whose encoders refuse any other tenant.
//! - Under the bootstrap scope, the ClusterBootstrap `0x2B` latch is re-read in the same transaction and must record
//!   that tenant (`MD_SCOPE_VIOLATION` otherwise, nothing written): the second guard nv-stx5 kept.
//! - The three rows are read (locked) first. A name held by another tenant is [`TenantInsertError::NameTaken`]; a
//!   TenantRecord or root Principal that differs from the request is `TenantExists` or `PrincipalExists`; the same
//!   three rows already present are [`TenantInsert::AlreadyCreated`] (a retried create is idempotent). Nothing is
//!   written in any of those cases: only when all three are absent are all three put, each insert-if-absent.

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, GuardedTxn, MdError, MetadataScope, PrincipalKey, ScopePurpose,
    TenantNameIndexKey, TenantRecordKey,
};
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;
use nv_stx_metadata::records::cluster_session::PrincipalRecord;
use nv_stx_metadata::records::tenant_create::TenantRows;
use nv_stx_metadata::records::tenant_name_index::TenantNameIndex;
use nv_stx_metadata::records::tenant_record::TenantRecord;

/// What [`insert_tenant`] did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TenantInsert {
    /// All three rows were put into the caller's transaction (absent before).
    Inserted,
    /// The same three rows were already present: nothing written.
    AlreadyCreated,
}

/// Why [`insert_tenant`] refused, per family (nothing was written in the caller's transaction).
#[derive(Debug)]
pub enum TenantInsertError {
    /// TenantNameIndex `0x02`: the name is held by another tenant (a route answers 409 name-taken).
    NameTaken,
    /// TenantRecord `0x01`: this tenant exists with other content (409 conflict).
    TenantExists,
    /// The root's Principal `0x04` exists with other content (409 conflict).
    PrincipalExists,
    /// The store or the scope refused (`MD_SCOPE_VIOLATION` and the authority's own errors).
    Md(MdError),
}

impl From<MdError> for TenantInsertError {
    fn from(e: MdError) -> Self {
        Self::Md(e)
    }
}

fn violation() -> TenantInsertError {
    TenantInsertError::Md(NvStxError::builder(md::MD_SCOPE_VIOLATION).build())
}

/// Writes `rows` into `txn`, opened under `scope` (module docs). `txn` is left open either way; on `Err` the caller
/// rolls it back (a store error on the second or third put may follow a buffered first one).
///
/// # Errors
/// [`TenantInsertError`] as in the module docs.
pub async fn insert_tenant<T: GuardedTxn>(
    txn: &mut T,
    scope: &MetadataScope,
    rows: &TenantRows,
) -> Result<TenantInsert, TenantInsertError> {
    // SEAM-03 INV-MD-02: the tenant is the scope's, never the rows' (nv-stx5's ruling of 13 November 2026)
    if scope.tenant_id() != Some(rows.tenant) || scope.namespace_id().is_some() {
        return Err(violation());
    }
    if scope.purpose() == ScopePurpose::ClusterBootstrap {
        // SEAM-03 INV-MD-02: the second guard, the latch records this tenant, read in the same transaction
        let latch = txn.get::<ClusterBootstrap>(&ClusterBootstrapKey).await?;
        let latched =
            latch.is_some_and(|l| l.record.tenant_id == rows.tenant.as_bytes().as_slice());
        if !latched {
            return Err(violation());
        }
    }
    let name_key = TenantNameIndexKey {
        name: rows.name.clone(),
    };
    let tenant_key = TenantRecordKey {
        tenant: rows.tenant,
    };
    let root_key = PrincipalKey {
        home: Some(rows.tenant),
        principal: rows.root,
    };
    let name = txn.get_for_update::<TenantNameIndex>(&name_key).await?;
    let tenant = txn.get_for_update::<TenantRecord>(&tenant_key).await?;
    let root = txn.get_for_update::<PrincipalRecord>(&root_key).await?;
    // SEAM-03 INV-MD-12: a name is unique across tenants, and an existing row is never overwritten
    if name
        .as_ref()
        .is_some_and(|n| n.record.tenant_id != rows.name_index.tenant_id)
    {
        return Err(TenantInsertError::NameTaken);
    }
    if tenant.as_ref().is_some_and(|t| t.record != rows.record) {
        return Err(TenantInsertError::TenantExists);
    }
    if root.as_ref().is_some_and(|p| p.record != rows.principal) {
        return Err(TenantInsertError::PrincipalExists);
    }
    match (name.is_some(), tenant.is_some(), root.is_some()) {
        (true, true, true) => Ok(TenantInsert::AlreadyCreated),
        (false, false, false) => {
            txn.put_if_revision(&tenant_key, &rows.record, None)?;
            txn.put_if_revision(&name_key, &rows.name_index, None)?;
            txn.put_if_revision(&root_key, &rows.principal, None)?;
            Ok(TenantInsert::Inserted)
        }
        // a part of a tenant is never completed or overwritten here: the rows are only ever written together
        _ => Err(TenantInsertError::TenantExists),
    }
}
