//! The first-tenant bootstrap's latch (P9 9b-1; nv-stx5's SEAM-03 ruling of 10 Nov 2026, Q1 and Q2), and since R-CRED
//! the first owner minted in the latch's own transaction (XO GO (ii)+(A); nv-stx5's and nv-stx's SEAM-03 rulings of
//! 10 November 2026, points 1-5).
//!
//! The cluster's first tenant is written as a short resumable sequence (T1-T5, SEAM-03 §3.20's lifecycle), never one
//! transaction (INV-MD-48). T1 claims the system-scope ClusterBootstrap `0x2B` latch, `01 20 00 2B`: a point read,
//! never a scan across tenants (INV-MD-07), then an insert-if-absent of the latch under a `ClusterBootstrap` scope,
//! whose CommitId the latch records. The latch is T1's own reconcile marker: written once, its value fully decided by
//! the request, never mutated.
//!
//! **The owner (R-CRED).** A claim writes, in the same transaction and each insert-if-absent, the first owner's
//! principal mirror (`0x05`, `LocalUser` homed in the latched tenant), its S3 credential (`0x08`, the secret sealed by
//! the ring's `Active` member) and its `0x45` index, and records the owner's IDs, access key ID and the secret sealed
//! to the statement's `owner_recipient` in the latch body (v2). The scope is the owner-mint form of the bootstrap scope
//! (the kernel grant carrying the funnel's drawn pair); its gate admits exactly those four rows. All or nothing: an
//! existing row aborts the whole transaction. A resume mints nothing: it answers the owner the latch records.
//!
//! [`claim_latch`] decides, from the one row:
//! - absent: write it with its owner → [`LatchOutcome::Claimed`];
//! - present with this scope's CommitId: an earlier attempt of this same call committed → `Claimed`;
//! - present with the same statement digest and another CommitId: a resume (a re-signed copy of the same statement
//!   included) → [`LatchOutcome::Resumed`] with the latch as stored, which the caller reuses and never draws again;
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

use nv_stx_auth::s3cred::{SECRET_LEN, SecretSealer, is_record_access_key_id};
use nv_stx_errors::{NvStxError, err, md};
use nv_stx_metadata::authority::{
    ClusterBootstrapKey, CommitOutcome, GuardedTxn, MdError, MetadataAuthority, MetadataScope,
    ScopePurpose, TxnOptions, conflict,
};
use nv_stx_metadata::records::cluster_bootstrap::{ClusterBootstrap, OWNER_SECRET_SEALED_LEN};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{CommitId, CredentialId, NamespaceId, PrincipalId, TenantId};

use crate::principal_admin::{CreatePrincipalRequest, credential_record, stage_create};

/// The first owner a latch records (v2): its IDs, its access key ID and its secret sealed to the statement's
/// `owner_recipient`. Holds no secret in clear.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LatchOwner {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    pub access_key_id: String,
    pub owner_secret_sealed: [u8; OWNER_SECRET_SEALED_LEN],
}

/// What T1 latches: the verified statement's payload digest (nv-stx-identity `VerifiedBootstrap::payload_digest`), the
/// IDs drawn for it and (v2) its owner; a latch read back from a v1 row has no owner.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BootstrapLatch {
    pub statement_digest: [u8; 32],
    pub tenant: TenantId,
    pub namespace: NamespaceId,
    pub owner: Option<LatchOwner>,
}

/// The owner a claim mints (R-CRED): the caller (storage) draws the IDs, the access key ID and the 30-byte secret, and
/// seals the secret to the statement's recipient; CP-019 seals it again with `sealer` (the ring's `Active` member) for
/// the credential record, and never stores or logs it in clear.
pub struct OwnerMint<'a> {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    pub access_key_id: &'a str,
    pub secret: &'a [u8; SECRET_LEN],
    pub owner_secret_sealed: [u8; OWNER_SECRET_SEALED_LEN],
    /// Creation time, ms since the epoch (informational; no decision reads it).
    pub created_at_ms: u64,
    pub sealer: &'a dyn SecretSealer,
}

/// The outcome of [`claim_latch`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[allow(
    clippy::large_enum_variant,
    reason = "one value per start attempt, returned once; never stored in a collection"
)]
pub enum LatchOutcome {
    /// This scope's CommitId holds the latch: the request's IDs and owner are the cluster's first.
    Claimed,
    /// The same statement holds it under an earlier CommitId: continue with this latch, as stored.
    Resumed(BootstrapLatch),
}

/// Claims the ClusterBootstrap latch for `latch` and mints `owner` with it, under the owner-mint `ClusterBootstrap`
/// `scope` of `latch`'s pair (module docs).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other scope (before any transaction); `ERR_MALFORMED_MESSAGE` for an access key ID
/// outside its form; `AUZ_DEPENDENCY_UNAVAILABLE` when the sealer holds no `Active` member (nothing begun);
/// `MD_CONFLICT` when another statement holds the latch, an owner row already exists, or an ambiguous claim left no
/// row (retry with the same IDs); the authority's own errors.
pub async fn claim_latch<A>(
    authority: &A,
    scope: &MetadataScope,
    latch: &BootstrapLatch,
    owner: &OwnerMint<'_>,
) -> Result<LatchOutcome, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the bootstrap scope of exactly this pair, with its own reconcile identity, claims
    let commit = match (scope.purpose(), scope.self_marked_commit()) {
        (ScopePurpose::ClusterBootstrap, Some(c)) => *c,
        _ => return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build()),
    };
    if scope.tenant_id() != Some(latch.tenant) || scope.namespace_id() != Some(latch.namespace) {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    if !is_record_access_key_id(owner.access_key_id) {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let ns = NamespaceScope {
        tenant: latch.tenant,
        namespace: latch.namespace,
    };
    let req = CreatePrincipalRequest {
        scope,
        principal: owner.principal,
        credential: owner.credential,
        access_key_id: owner.access_key_id,
        secret: owner.secret,
        created_at_ms: owner.created_at_ms,
        commit_id: commit,
    };
    // SEAM-14 INV-AUZ-42: sealed before anything begins; no Active member refuses the claim, nothing written
    let rec = credential_record(ns, &req, owner.sealer)?;
    let row = ClusterBootstrap {
        statement_digest: latch.statement_digest.to_vec(),
        tenant_id: latch.tenant.as_bytes().to_vec(),
        namespace_id: latch.namespace.as_bytes().to_vec(),
        commit_id: commit.as_bytes().to_vec(),
        principal_id: owner.principal.as_bytes().to_vec(),
        credential_id: owner.credential.as_bytes().to_vec(),
        access_key_id: owner.access_key_id.to_owned(),
        owner_secret_sealed: owner.owner_secret_sealed.to_vec(),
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
        return judge(&held.record, &latch.statement_digest, &commit);
    }
    // SEAM-03 INV-MD-12: the owner rows and the latch, each insert-if-absent, in one transaction; the latch is never
    // overwritten. The CreatePrincipal marker stage_create returns is not written: the commit is self-marked.
    let staged = stage_create(&mut txn, &req, &rec, ns)
        .and_then(|_| txn.put_if_revision(&ClusterBootstrapKey, &row, None));
    if let Err(e) = staged {
        let _ = txn.rollback().await;
        return Err(e);
    }
    match txn.commit(None).await {
        Ok(CommitOutcome::Committed { .. }) => Ok(LatchOutcome::Claimed),
        Err(e) if e.code() == md::MD_AMBIGUOUS_COMMIT || e.code() == md::MD_CONFLICT => {
            settle(authority, scope, &latch.statement_digest, &commit).await
        }
        Err(e) => Err(e),
    }
}

/// (P9 9b-2; R-CRED) The statement a storage start acts for.
#[allow(
    clippy::large_enum_variant,
    reason = "one value per start attempt, built once and borrowed; never stored in a collection"
)]
pub enum StartStatement<'a> {
    /// A v2 statement in its window, with the IDs drawn for it and the owner to mint: claim (or resume) the latch.
    Current {
        latch: BootstrapLatch,
        owner: OwnerMint<'a>,
    },
    /// A v1 statement (no `owner_recipient`) in its window: this release writes no new latch for it; only the latch it
    /// already holds lets the start go on (nv-stx5's and nv-stx's ruling (a), 10 November 2026).
    CurrentWithoutOwner { statement_digest: [u8; 32] },
    /// Expired: only a latch this statement already holds lets the start go on.
    Expired { statement_digest: [u8; 32] },
}

/// The outcome of [`first_tenant_start`]; each carries the latch as the store holds it (the owner from the `0x2B`
/// record only, never from the attempt's draw).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StartOutcome {
    /// [`LatchOutcome::Claimed`] for a current statement: the latch and owner this start wrote.
    Claimed(BootstrapLatch),
    /// [`LatchOutcome::Resumed`] for a current statement.
    Resumed(BootstrapLatch),
    /// An expired statement, or a v1 one, whose latch is recorded: a no-op, nothing written.
    AlreadyLatched(BootstrapLatch),
}

impl StartOutcome {
    /// The latch the outcome names.
    pub fn latch(&self) -> &BootstrapLatch {
        match self {
            Self::Claimed(l) | Self::Resumed(l) | Self::AlreadyLatched(l) => l,
        }
    }
}

/// (P9 9b-2; XO ruling of 10 November 2026 on #1840's MED; R-CRED) The first-tenant decision at a storage start: a
/// current v2 statement claims the latch and mints its owner ([`claim_latch`]); an expired or v1 statement is a no-op
/// when the latch records its digest. Refused, with nothing written: an expired statement no latch records, or another
/// statement's latch (`MD_CONFLICT`); a v1 statement on a store with no latch (`MD_VALUE_MALFORMED`, below).
///
/// # Errors
/// As above; [`claim_latch`]'s errors; `MD_SCOPE_VIOLATION` for a scope that is not `ClusterBootstrap`.
pub async fn first_tenant_start<A>(
    authority: &A,
    scope: &MetadataScope,
    statement: &StartStatement<'_>,
) -> Result<StartOutcome, MdError>
where
    A: MetadataAuthority,
{
    match statement {
        StartStatement::Current { latch, owner } => {
            match claim_latch(authority, scope, latch, owner).await? {
                LatchOutcome::Claimed => {
                    // the latch as written (a settled claim was read back and judged the same)
                    Ok(StartOutcome::Claimed(
                        read_latch(authority, scope)
                            .await?
                            .ok_or_else(|| NvStxError::builder(md::MD_CONFLICT).build())?,
                    ))
                }
                LatchOutcome::Resumed(l) => Ok(StartOutcome::Resumed(l)),
            }
        }
        StartStatement::CurrentWithoutOwner { statement_digest } => {
            match read_latch(authority, scope).await? {
                Some(l) if l.statement_digest == *statement_digest => {
                    Ok(StartOutcome::AlreadyLatched(l))
                }
                Some(_) => Err(conflict()),
                // Interim, SEAM-03: dedicated statement-version code owed. Not stored corruption: the input is a v1
                // bootstrap statement, and a new latch needs owner_recipient (v2). Not retryable, nothing written
                // (nv-stx5's and nv-stx's ruling (a)).
                None => {
                    tracing::warn!(
                        rule =
                            "input: v1 bootstrap statement; a new latch needs owner_recipient (v2)",
                        "first-tenant start refused"
                    );
                    Err(NvStxError::builder(md::MD_VALUE_MALFORMED).build())
                }
            }
        }
        StartStatement::Expired { statement_digest } => {
            // SEAM-03 INV-MD-12: an expired statement never writes; only its own recorded latch admits it
            match read_latch(authority, scope).await? {
                Some(l) if l.statement_digest == *statement_digest => {
                    Ok(StartOutcome::AlreadyLatched(l))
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
/// `MD_SCOPE_VIOLATION` for any other scope; `MD_VALUE_MALFORMED` for a latched ID or owner that does not decode; the
/// authority's own errors.
pub async fn read_latch<A>(
    authority: &A,
    scope: &MetadataScope,
) -> Result<Option<BootstrapLatch>, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: only the bootstrap scope reads the latch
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
    latch_of(&held.record).map(Some)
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
/// `(tenant, namespace)` against `latched` (from [`read_latch`], or the start's outcome).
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

/// The latch a row records: its digest, pair and (v2) owner.
fn latch_of(held: &ClusterBootstrap) -> Result<BootstrapLatch, MdError> {
    let malformed = || NvStxError::builder(md::MD_VALUE_MALFORMED).build();
    let id = |b: &[u8]| <[u8; 16]>::try_from(b).ok();
    let statement_digest =
        <[u8; 32]>::try_from(held.statement_digest.as_slice()).map_err(|_| malformed())?;
    let tenant = id(&held.tenant_id)
        .and_then(|b| TenantId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    let namespace = id(&held.namespace_id)
        .and_then(|b| NamespaceId::from_bytes(b).ok())
        .ok_or_else(malformed)?;
    let owner = if held.owner_absent() {
        None
    } else {
        Some(LatchOwner {
            principal: id(&held.principal_id)
                .and_then(|b| PrincipalId::from_bytes(b).ok())
                .ok_or_else(malformed)?,
            credential: id(&held.credential_id)
                .and_then(|b| CredentialId::from_bytes(b).ok())
                .ok_or_else(malformed)?,
            access_key_id: held.access_key_id.clone(),
            owner_secret_sealed: <[u8; OWNER_SECRET_SEALED_LEN]>::try_from(
                held.owner_secret_sealed.as_slice(),
            )
            .map_err(|_| malformed())?,
        })
    };
    Ok(BootstrapLatch {
        statement_digest,
        tenant,
        namespace,
        owner,
    })
}

/// Reads the latch in a fresh transaction (its read resolves an earlier claim's locks) and judges it.
async fn settle<A>(
    authority: &A,
    scope: &MetadataScope,
    digest: &[u8; 32],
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
        Some(held) => judge(&held.record, digest, commit),
        // SEAM-03 INV-MD-60: absent after the locks resolved means not committed; the caller retries T1 with the
        // same IDs, never with new ones
        None => Err(conflict()),
    }
}

/// The latch's answer for the statement `digest` under this call's `commit`.
fn judge(
    held: &ClusterBootstrap,
    digest: &[u8; 32],
    commit: &CommitId,
) -> Result<LatchOutcome, MdError> {
    // SEAM-03 INV-MD-12: a different statement is refused with nothing written (nv-stx5, Q2)
    if held.statement_digest.as_slice() != digest {
        return Err(conflict());
    }
    if held.commit_id.as_slice() == commit.as_bytes() {
        return Ok(LatchOutcome::Claimed);
    }
    // nv-stx5, point 2: a resume answers the latch as stored, never the attempt's draw
    Ok(LatchOutcome::Resumed(latch_of(held)?))
}
