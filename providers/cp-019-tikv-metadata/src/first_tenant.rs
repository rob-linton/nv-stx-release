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
//!
//! The first tenant's `endpoints[].front` catalog row is armed after bootstrap, from the latched pair, and
//! [`check_front`] refuses a row armed before the latch or naming another pair (XO ruling of 10 November 2026,
//! option (a)).

use nv_stx_errors::{NvStxError, md};
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, CommitOutcome, GuardedTxn, MdError, MetadataAuthority, MetadataScope,
    ScopePurpose, TxnOptions, conflict,
};
use nv_stx_metadata::records::cluster_bootstrap::ClusterBootstrap;
use nv_stx_types::id::{CommitId, NamespaceId, TenantId};

#[path = "first_tenant_system_root.rs"]
mod system_root;
pub use system_root::{
    SystemRootRecord, SystemRootRows, SystemRootWrite, read_system_root, write_system_root,
};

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

/// (P9 9b-2) The statement a storage start acts for: one inside its validity window, with the IDs drawn for it, or an
/// expired one whose signature and binding still verified (nv-stx-identity `verify_bootstrap_digest`), by its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartStatement {
    /// In its window: claim (or resume) the latch.
    Current(BootstrapLatch),
    /// Expired: only a latch this statement already holds lets the start go on.
    Expired { statement_digest: [u8; 32] },
}

/// The outcome of [`first_tenant_start`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// [`LatchOutcome::Claimed`] for a current statement.
    Claimed,
    /// [`LatchOutcome::Resumed`] for a current statement.
    Resumed {
        tenant: TenantId,
        namespace: NamespaceId,
    },
    /// An expired statement whose latch is recorded: a no-op, nothing written, with the latched IDs.
    AlreadyLatched {
        tenant: TenantId,
        namespace: NamespaceId,
    },
}

/// (P9 9b-2; XO ruling of 10 November 2026 on #1840's MED) The first-tenant decision at a storage start: a current
/// statement claims the latch ([`claim_latch`]); an expired statement is a no-op when the latch records its digest,
/// and is refused (`MD_CONFLICT`, nothing written) when the latch is absent or records another statement.
///
/// # Errors
/// `MD_CONFLICT` as above; [`claim_latch`]'s errors; `MD_SCOPE_VIOLATION` for a scope that is not `ClusterBootstrap`.
pub async fn first_tenant_start<A>(
    authority: &A,
    scope: &MetadataScope,
    statement: &StartStatement,
) -> Result<StartOutcome, MdError>
where
    A: MetadataAuthority,
{
    match statement {
        StartStatement::Current(latch) => Ok(match claim_latch(authority, scope, latch).await? {
            LatchOutcome::Claimed => StartOutcome::Claimed,
            LatchOutcome::Resumed { tenant, namespace } => {
                StartOutcome::Resumed { tenant, namespace }
            }
        }),
        StartStatement::Expired { statement_digest } => {
            // SEAM-03 INV-MD-12: an expired statement never writes; only its own recorded latch admits it
            match read_latch(authority, scope).await? {
                Some(l) if l.statement_digest == *statement_digest => {
                    Ok(StartOutcome::AlreadyLatched {
                        tenant: l.tenant,
                        namespace: l.namespace,
                    })
                }
                _ => Err(conflict()),
            }
        }
    }
}

/// (P9 9b-2) Reads the latch under the `ClusterBootstrap` `scope`, a point read of `01 20 00 2B` in a fresh
/// transaction; `None` when no statement holds it.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope; `MD_VALUE_MALFORMED` for a latched ID that does not decode; the
/// authority's own errors.
pub async fn read_latch<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Option<BootstrapLatch>, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the system-scope bootstrap scope reads the latch
    if scope.purpose() != ScopePurpose::ClusterBootstrap {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let held = txn.get::<ClusterBootstrap>(&ClusterBootstrapKey).await;
    let _ = txn.rollback().await;
    let Some(held) = held? else {
        return Ok(None);
    };
    let digest = <[u8; 32]>::try_from(held.record.statement_digest.as_slice())
        .map_err(|_| NvStxError::builder(md::MD_VALUE_MALFORMED).build())?;
    let (tenant, namespace) = latched_ids(&held.record)?;
    Ok(Some(BootstrapLatch {
        statement_digest: digest,
        tenant,
        namespace,
    }))
}

/// (P9 9b-2; XO ruling of 10 November 2026 on nv-stx8's first-tenant gap, option (a)) Why a catalog's
/// `endpoints[].front` row may not bind the first tenant's alias.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontRefusal {
    /// No statement holds the latch yet: the catalog was armed before bootstrap.
    NotLatched,
    /// The row names another tenant than the latched one.
    OtherTenant,
    /// The row names another namespace than the latched one.
    OtherNamespace,
}

/// (P9 9b-2; XO ruling of 10 November 2026, option (a)) Storage alone draws the first tenant's IDs (the kernel funnel,
/// SEAM-02 Q3 (a)), and the latch records them. A catalog's `endpoints[].front` row for the first tenant is armed
/// after bootstrap, from the latched pair, so the lb's alias names the namespace storage created. This judges a row's
/// `(tenant, namespace)` against `latched` (from [`read_latch`], or the start's `Claimed`/`AlreadyLatched` outcome).
///
/// # Errors
/// [`FrontRefusal::NotLatched`] when `latched` is `None`; `OtherTenant` or `OtherNamespace` when the row differs.
pub fn check_front(
    latched: Option<&BootstrapLatch>,
    tenant: TenantId,
    namespace: NamespaceId,
) -> Result<(), FrontRefusal> {
    // SEAM-03 INV-MD-12: the latch is the one record of the first pair; a front row never names another
    let l = latched.ok_or(FrontRefusal::NotLatched)?;
    if l.tenant != tenant {
        return Err(FrontRefusal::OtherTenant);
    }
    if l.namespace != namespace {
        return Err(FrontRefusal::OtherNamespace);
    }
    Ok(())
}

/// [`check_front`] against the latch as the store holds it now ([`read_latch`] under the `ClusterBootstrap` `scope`).
///
/// # Errors
/// The outer error is [`read_latch`]'s; the inner one [`check_front`]'s.
pub async fn check_front_against_latch<A>(
    authority: &A,
    scope: &MetadataScope,
    tenant: TenantId,
    namespace: NamespaceId,
) -> Result<Result<(), FrontRefusal>, MdError>
where
    A: MetadataAuthority,
{
    let latched = read_latch(authority, scope).await?;
    Ok(check_front(latched.as_ref(), tenant, namespace))
}

/// The IDs a latch row records.
fn latched_ids(held: &ClusterBootstrap) -> Result<(TenantId, NamespaceId), MdError> {
    let id = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
    let malformed = || NvStxError::builder(md::MD_VALUE_MALFORMED).build();
    let tenant = id(&held.tenant_id)
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    let namespace = id(&held.namespace_id)
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    Ok((tenant, namespace))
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
    let (tenant, namespace) = latched_ids(held)?;
    Ok(LatchOutcome::Resumed { tenant, namespace })
}
