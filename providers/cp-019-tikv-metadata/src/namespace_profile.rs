//! KMS slice 2e (ii-a1): a namespace's next NamespaceSecurityProfile `0xC0` version, written for a
//! `metadata.namespace_security_profile.update` dispatch that CP-023 forwarded over the supervisor channel (SEAM-17
//! §3.2.1; nv-stx5's SEAM-03 ruling of 13 November 2026).
//!
//! - **Scope.** Only a `NamespaceProfileAdmin` scope, built from a kernel-minted `NamespaceProfileGrant` and self-marked
//!   with the dispatch's CommitId (`MetadataScope::for_namespace_profile`). The store's gate admits under it only this
//!   namespace's `0xC0` rows: point gets, range reads and insert-if-absent writes (`nv_stx_metadata::scope_gate`).
//! - **One transaction.** The highest stored version is read (absent: version 0, a namespace created before slice 2e),
//!   compared with the caller's `If-Match`, and `If-Match + 1` is inserted if absent. A stale `If-Match` is
//!   `ERR_REVISION_CONFLICT` with nothing written. Two writers that both read version `v` both try to insert `v + 1`:
//!   one commits, the other conflicts (`MD_CONFLICT`). A version is never overwritten or deleted (§3.6 L688).
//! - **Fail closed.** The new body passes the record's own checks (`Body::check`, and the encryption default's
//!   decode) before anything is written; a stored row that does not decode, is stamped for another namespace or names
//!   another version than its key fails the read (`BucketAdminTxn::current_namespace_profile`), never reads as absent.

use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    GuardedTxn, MdError, MetadataAuthority, MetadataScope, NamespaceSecurityProfileKey,
    ScopePurpose, TxnOptions,
};
use nv_stx_metadata::records::namespace_security_profile::{
    EncryptionDefaultBody, NamespaceSecurityProfile,
};

use crate::bucket_admin::BucketAdminTxn;

/// Appends `encryption` as the namespace's next profile version when the highest stored one is `if_match` (module
/// docs). Answers the version written.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not a self-marked `NamespaceProfileAdmin` scope, before anything is read.
/// - `ERR_REVISION_CONFLICT`: the highest stored version is not `if_match`; nothing is written.
/// - `MD_VALUE_MALFORMED`: `encryption` fails the record's checks, or a stored row fails its read; nothing is written.
/// - `MD_CONFLICT` (a concurrent append of the same version), `MD_AMBIGUOUS_COMMIT` with the scope's CommitId, or the
///   store's failure class.
pub async fn update_namespace_profile<A>(
    authority: &A,
    scope: &MetadataScope,
    if_match: u64,
    encryption: EncryptionDefaultBody,
) -> Result<u64, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity, appends a profile version
    if scope.purpose() != ScopePurpose::NamespaceProfileAdmin
        || scope.self_marked_commit().is_none()
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, if_match, encryption).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(v) => txn.commit(None).await.map(|_| v),
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage<T: BucketAdminTxn>(
    txn: &mut T,
    if_match: u64,
    encryption: EncryptionDefaultBody,
) -> Result<u64, MdError> {
    let current = txn
        .current_namespace_profile()
        .await?
        .map_or(0, |p| p.profile_version);
    if current != if_match {
        return Err(NvStxError::builder(err::ERR_REVISION_CONFLICT).build());
    }
    let next = current.checked_add(1).ok_or_else(|| {
        MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(
            "the namespace profile version is exhausted",
        ))
    })?;
    let row = NamespaceSecurityProfile::new(next, Some(encryption));
    // fail closed before any write: the default must decode as the record's reader will (nv-stx5 condition 7)
    row.encryption_default().map_err(MdError::from)?;
    // SEAM-03 INV-MD-12: insert-if-absent; a profile version is appended, never overwritten (§3.6 L688)
    txn.put_if_revision(
        &NamespaceSecurityProfileKey {
            profile_version: next,
        },
        &row,
        None,
    )?;
    Ok(next)
}
