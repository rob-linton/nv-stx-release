//! CreatePrincipal metadata (S1.14 task 3, PR-A; XO-approved plan): a principal of the scope's tenant becomes a member
//! of the scope's namespace with its first S3 credential, in one guarded transaction committed with a publication
//! marker carrying the caller's storage-minted `CommitId` (the reconcile identity of SEAM-20 INV-ERR-13, as
//! [`crate::bucket_admin`] does).
//!
//! One transaction writes, each insert-if-absent (`put_if_revision(.., None)`):
//! - the namespace's principal mirror row (SEAM-03 OD-MD-24 (a): PolicyStripe `0x05` `scope_kind` `0x03`) at
//!   generation 1: kind `LocalUser`, home the scope's tenant, membership `Active`. `LookupCredential` and
//!   `ReadPolicyState` read it ([`crate::lb_adapter`]);
//! - the credential's coupled `0x08` + `0x45` rows (SEAM-03 §3.6.11 R17/R18), `Permanent`, `Active`, generation 1, no
//!   restriction, its secret sealed by the caller's [`SecretSealer`] with the ring's `Active` member.
//!
//! The entry point is transport-free (lane nv-stx3's ask): typed request in, typed outcome out, no lb or EXEC types, so
//! the pilot's lb/EXEC route (PR-B) and a later agent → CP-023 → broker dispatch (SEAM-17 §3.20, owed) both call it.
//! IDs, the access key ID and the secret are the caller's (storage mints them; CP-019 never generates entity IDs); the
//! secret is only sealed here, never stored or logged in clear.
//!
//! **Out of scope (PR-A):** the administrative-domain records (TenantRecord `0x01`, Principal `0x04`, the login index
//! `0x05`) and a new tenant or namespace; the principal is created inside an existing, seeded tenant and namespace.
//! Its namespace membership is the mirror's `membership` state (OD-MD-24: the mirror carries it); the SEAM-14 `0x42`
//! NamespaceMembership record arrives with the administrative domain.
//!
//! **Retries.** None: `MD_CONFLICT` (a reused principal, credential or access key ID) reaches the caller, which owns the
//! one retry layer (SEAM-20 §3.10). An undetermined commit is `MD_AMBIGUOUS_COMMIT` carrying the `CommitId`.

use nv_stx_auth::s3cred::{
    AuthError, CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, SecretSealer,
    is_record_access_key_id,
};
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    CommitOutcome, GuardedTxn, MarkerPut, MdError, MetadataAuthority, MetadataScope,
    OP_CREATE_PRINCIPAL, PrincipalMirrorKey, S3CredentialByIdKey, S3CredentialKey, ScopePurpose,
    TxnOptions, commit_placed,
};
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_types::NamespaceScope;
use nv_stx_types::generation::CredentialGeneration;
use nv_stx_types::id::{CommitId, CredentialId, PrincipalId};
use nv_stx_types::principal::{PrincipalHome, PrincipalKind};

/// What one CreatePrincipal writes.
pub struct CreatePrincipalRequest<'a> {
    /// A `PrincipalAdmin` scope ([`MetadataScope::for_principal_admin`]): the namespace the principal joins and the
    /// tenant it is homed in, both from the kernel-minted context of an allowed request.
    pub scope: &'a MetadataScope,
    /// The new principal (kernel-minted).
    pub principal: PrincipalId,
    /// The new credential (kernel-minted).
    pub credential: CredentialId,
    /// The new access key ID: `NX` and 18 base32 characters (storage-minted).
    pub access_key_id: &'a str,
    /// The new secret (storage-minted), sealed here and never stored in clear.
    pub secret: &'a [u8; SECRET_LEN],
    /// Creation time, ms since the epoch.
    pub created_at_ms: u64,
    /// The commit's reconcile identity (storage-minted).
    pub commit_id: CommitId,
}

/// What a committed CreatePrincipal created. Holds no secret.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CreatedPrincipal {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    /// The mirror row's generation (1).
    pub mirror_generation: u64,
    pub commit_ts: u64,
}

fn refuse(code: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(code).build()
}

/// The publication marker of a CreatePrincipal commit: the caller's `CommitId`, outcome `Committed`. The marker body
/// names an object publication; a principal create has none, so its key is empty and its bucket and generation fields
/// carry the principal's ID bytes (both must be non-zero 16-byte values), as [`crate::bucket_admin`]'s marker carries
/// the bucket's. A reconciler reads only whether the `CommitId`'s marker exists.
fn marker(principal: PrincipalId, commit_id: CommitId) -> PublicationMarker {
    PublicationMarker {
        commit_id: commit_id.as_bytes().to_vec(),
        outcome: MarkerOutcome::Committed as i32,
        bucket_id: principal.as_bytes().to_vec(),
        key: Vec::new(),
        generation: principal.as_bytes().to_vec(),
        expires_after_ns: 0,
    }
}

/// The credential record the transaction stores: `Permanent`, `Active`, generation 1, no restriction or expiry, in
/// the scope's namespace, its secret sealed by `sealer` (the ring's `Active` member; AAD binds tenant, namespace and
/// credential). (R-CRED) The first-tenant latch's owner credential is built the same way ([`crate::first_tenant`]).
pub(crate) fn credential_record(
    ns: NamespaceScope,
    req: &CreatePrincipalRequest<'_>,
    sealer: &dyn SecretSealer,
) -> Result<S3CredentialRecord, MdError> {
    let sealed = sealer
        .seal_active(ns, req.credential, req.secret)
        .map_err(|e| match e {
            // SEAM-14 INV-AUZ-42: (§3.8) no Active member held is a refusal, never a fallback to a VerifyOnly one
            AuthError::DependencyUnavailable => refuse(auz::AUZ_DEPENDENCY_UNAVAILABLE),
            _ => refuse(err::ERR_INTERNAL),
        })?;
    Ok(S3CredentialRecord {
        credential_id: req.credential,
        access_key_id: req.access_key_id.to_string(),
        scope: ns,
        principal_id: req.principal,
        kind: CredentialKind::Permanent,
        restriction: None,
        sealed_secret: sealed,
        state: CredentialState::Active,
        credential_generation: CredentialGeneration::new(1)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?,
        created_at_ms: req.created_at_ms,
        expires_at_ms: None,
    })
}

/// CreatePrincipal's writes in `txn`, every write queued and nothing committed; returns the marker to commit with.
pub(crate) fn stage_create<T: GuardedTxn>(
    txn: &mut T,
    req: &CreatePrincipalRequest<'_>,
    rec: &S3CredentialRecord,
    ns: NamespaceScope,
) -> Result<PublicationMarker, MdError> {
    // SEAM-02 INV-DM-30: the principal is homed in the scope's own tenant, never another
    let mirror = PrincipalMirror::new(
        &req.principal,
        1,
        PrincipalKind::LocalUser,
        PrincipalHome::Tenant(ns.tenant),
        true,
    );
    // SEAM-03 INV-MD-16: every row insert-if-absent, so a reused principal, credential or access key conflicts and
    // nothing is overwritten
    txn.put_if_revision(
        &PrincipalMirrorKey {
            principal: req.principal,
        },
        &mirror,
        None,
    )?;
    txn.put_if_revision(
        &S3CredentialKey {
            access_key_id: req.access_key_id.as_bytes().to_vec(),
        },
        &crate::record_value::credential_body(rec),
        None,
    )?;
    // SEAM-03 INV-MD-38: R18, the 0x45 index is written with its 0x08 record (commit's coupling check holds it)
    txn.put_if_revision(
        &S3CredentialByIdKey {
            credential: req.credential,
        },
        &S3CredentialById {
            access_key_id: req.access_key_id.as_bytes().to_vec(),
        },
        None,
    )?;
    Ok(marker(req.principal, req.commit_id))
}

/// Creates a principal in the scope's namespace with its first S3 credential, in one guarded transaction (module doc).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: the scope is not `PrincipalAdmin` with operation CreatePrincipal, before anything is read.
/// - `ERR_MALFORMED_MESSAGE`: the access key ID is not `NX` and 18 base32 characters, before anything is read.
/// - `AUZ_DEPENDENCY_UNAVAILABLE`: the sealer holds no `Active` ring member; nothing is written.
/// - `MD_CONFLICT`: a reused principal, credential or access key ID.
/// - `MD_AMBIGUOUS_COMMIT` with the `CommitId`, or the store's failure class.
pub async fn create_principal<A>(
    authority: &A,
    sealer: &dyn SecretSealer,
    req: &CreatePrincipalRequest<'_>,
) -> Result<CreatedPrincipal, MdError>
where
    A: MetadataAuthority,
{
    // SEAM-03 INV-MD-02: the purpose and operation come from the kernel-minted context only
    if req.scope.purpose() != ScopePurpose::PrincipalAdmin
        || req.scope.operation() != Some(OP_CREATE_PRINCIPAL)
    {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    if !is_record_access_key_id(req.access_key_id) {
        return Err(refuse(err::ERR_MALFORMED_MESSAGE));
    }
    let (Some(tenant), Some(namespace)) = (req.scope.tenant_id(), req.scope.namespace_id()) else {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    };
    let ns = NamespaceScope { tenant, namespace };
    let rec = credential_record(ns, req, sealer)?;
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    let staged = stage_create(&mut txn, req, &rec, ns);
    let outcome = match staged {
        // D37 K1: CreatePrincipal publishes no object; its marker stays at `0x16 commit_id`
        Ok(m) => commit_placed(txn, MarkerPut::standalone, m).await?,
        Err(e) => {
            // the stage's refusal wins; a failed rollback leaves locks to their TTL
            let _ = txn.rollback().await;
            return Err(e);
        }
    };
    let CommitOutcome::Committed { commit_ts } = outcome;
    Ok(CreatedPrincipal {
        principal: req.principal,
        credential: req.credential,
        mirror_generation: 1,
        commit_ts,
    })
}

// The unit half is `principal_admin_tests.rs`, a child of `bucket_admin`'s tests (it shares their in-memory authority).
