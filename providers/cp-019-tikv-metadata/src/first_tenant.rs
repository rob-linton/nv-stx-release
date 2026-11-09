//! The first-tenant bootstrap's latch (P9 9b-1; nv-stx5's SEAM-03 ruling of 10 Nov 2026, Q1 and Q2).
//!
//! The cluster's first tenant is written as a short resumable sequence (T1-T5, SEAM-03 §3.20's lifecycle), never one
//! transaction (INV-MD-48). T1 starts by claiming the system-scope ClusterBootstrap `0x2B` latch, `01 20 00 2B`: a point
//! read, never a scan across tenants (INV-MD-07), then an insert-if-absent of `{statement_digest, tenant_id,
//! namespace_id, commit_id}` under a `ClusterBootstrap` scope, whose CommitId the latch records. The latch is T1's own
//! reconcile marker: it is written once, its value fully decided by the request, and never mutated. This slice writes
//! the latch only; T1's other rows, T2-T5 and the kernel bootstrap mint are 9b-2 to 9b-6.
//!
//! [`claim_latch`] decides, from the one row:
//! - absent: write it → [`LatchOutcome::Claimed`];
//! - present with this scope's CommitId: an earlier attempt of this same call committed → `Claimed`;
//! - present with the same statement digest and another CommitId: a resume (a re-signed copy of the same statement
//!   included) → [`LatchOutcome::Resumed`] with the latched IDs, which the caller reuses and never draws again;
//! - present with another digest: another statement → `MD_CONFLICT`, nothing written.
//!
//! An undetermined commit (`MD_AMBIGUOUS_COMMIT`) or a lost insert race (`MD_CONFLICT`) is settled by reading the row
//! again in a fresh transaction, whose read resolves the earlier transaction's locks: the same four answers, and an
//! absent row is `MD_CONFLICT` (retry T1 with the same IDs). The outcome is never inferred from absence alone
//! (INV-MD-60).

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, CommitOutcome, GuardedTxn, MdError, MetadataAuthority, MetadataScope,
    ScopePurpose, TxnOptions, conflict,
};
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;
use nv_stx_types::id::{CommitId, NamespaceId, TenantId};

/// What T1 latches: the verified statement's payload digest (nv-stx-identity `VerifiedBootstrap::payload_digest`) and
/// the IDs drawn for it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BootstrapLatch {
    pub statement_digest: [u8; 32],
    pub tenant: TenantId,
    pub namespace: NamespaceId,
}

/// The outcome of [`claim_latch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LatchOutcome {
    /// This scope's CommitId holds the latch: the caller's IDs are the cluster's first tenant and namespace.
    Claimed,
    /// The same statement holds it under an earlier CommitId: continue with these latched IDs.
    Resumed {
        tenant: TenantId,
        namespace: NamespaceId,
    },
}

/// Claims the ClusterBootstrap latch for `latch` under the `ClusterBootstrap` `scope` (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope (before any transaction); `MD_CONFLICT` when another statement holds the
/// latch, or when an ambiguous claim left no row (retry with the same IDs); the authority's own errors.
pub async fn claim_latch<A>(
    authority: &A,
    scope: &MetadataScope,
    latch: &BootstrapLatch,
) -> Result<LatchOutcome, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the system-scope bootstrap scope, with its own reconcile identity, claims the latch
    let commit = match (scope.purpose(), scope.self_marked_commit()) {
        (ScopePurpose::ClusterBootstrap, Some(c)) => *c,
        _ => return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    };
    let row = ClusterBootstrap {
        statement_digest: latch.statement_digest.to_vec(),
        tenant_id: latch.tenant.as_bytes().to_vec(),
        namespace_id: latch.namespace.as_bytes().to_vec(),
        commit_id: commit.as_bytes().to_vec(),
    };
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let held = match txn
        .get_for_update::<ClusterBootstrap>(&ClusterBootstrapKey)
        .await
    {
        Ok(h) => h,
        Err(e) => {
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    if let Some(held) = held {
        let _ = txn.rollback().await;
        return judge(&held.record, latch, &commit);
    }
    // SEAM-03 INV-MD-12: insert-if-absent; the latch is never overwritten
    if let Err(e) = txn.put_if_revision(&ClusterBootstrapKey, &row, None) {
        let _ = txn.rollback().await;
        return Err(e);
    }
    match txn.commit(None).await {
        Ok(CommitOutcome::Committed { .. }) => Ok(LatchOutcome::Claimed),
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT || e.code() == md::MD_CONFLICT => {
            settle(authority, scope, latch, &commit).await
        }
        Err(e) => Err(e),
    }
}

/// Reads the latch in a fresh transaction (its read resolves an earlier claim's locks) and judges it.
async fn settle<A>(
    authority: &A,
    scope: &MetadataScope,
    latch: &BootstrapLatch,
    commit: &CommitId,
) -> Result<LatchOutcome, MdError>
where
    A: MetadataAuthority,
{
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let held = txn.get::<ClusterBootstrap>(&ClusterBootstrapKey).await;
    let _ = txn.rollback().await;
    match held? {
        Some(held) => judge(&held.record, latch, commit),
        // SEAM-03 INV-MD-60: absent after the locks resolved means not committed; the caller retries T1 with the
        // same IDs, never with new ones
        None => Err(conflict()),
    }
}

/// The latch's answer for `latch` under this call's `commit`.
fn judge(
    held: &ClusterBootstrap,
    latch: &BootstrapLatch,
    commit: &CommitId,
) -> Result<LatchOutcome, MdError> {
    // SEAM-03 INV-MD-12: a different statement is refused with nothing written (nv-stx5, Q2)
    if held.statement_digest.as_slice() != latch.statement_digest {
        return Err(conflict());
    }
    if held.commit_id.as_slice() == commit.as_bytes() {
        return Ok(LatchOutcome::Claimed);
    }
    let id = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
    let malformed = || NvStxError::builder(md::MD_VALUE_MALFORMED).build();
    let tenant = id(&held.tenant_id)
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    let namespace = id(&held.namespace_id)
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    Ok(LatchOutcome::Resumed { tenant, namespace })
}
