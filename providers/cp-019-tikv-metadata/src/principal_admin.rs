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
//! NamespaceMembership record arrives with the administrative domain. (S3.6 MAJOR, tenancy) That holds for the S3
//! CreatePrincipal ([`create_principal`]) only: the management create ([`create_tenant_user`]) also writes the new
//! user's Principal `0x04` (homed `Tenant(scope tenant)`, `LocalUser`, `Active`, `state_generation` 1, the one builder
//! `nv_stx_metadata::records::tenant_create::local_user_principal` the tenant root's row uses), insert-if-absent in
//! the same transaction, so `namespaces.role_bindings.create` and the S4.19 T3 user limits, which read that exact row,
//! find the user. It writes no PrincipalByLoginName `0x05`: the route's request carries no login name or realm (its
//! body is the namespace and `initial_s3_credential` only), and none is invented; a user with no login name is an
//! S3-only user.
//!
//! (S3.6 slice 3) [`add_tenant_user_credential`] writes one more credential of an EXISTING user through the same
//! [`stage_credential_rows`], after one locked read of that user's mirror; it never writes the mirror, but for one case
//! (S2.x-M2, XO order of 22 November 2026): a namespace created before S2.x-M holds no mirror of its tenant's root, so
//! when that read answers absent AND the user is the root its tenant's TenantRecord names (read in the same
//! transaction), the root's mirror is inserted-if-absent with the credential (`backfill_root_mirror`). A mirror that
//! exists, in any state, is never written, and no other principal ever gains one.
//!
//! **Retries.** None: `MD_CONFLICT` (a reused principal, credential or access key ID) reaches the caller, which owns the
//! one retry layer (SEAM-20 §3.10). An undetermined commit is `MD_AMBIGUOUS_COMMIT` carrying the `CommitId`.

use nv_stx_auth::s3cred::{
    AuthError, CredentialKind, CredentialState, S3CredentialRecord, SECRET_LEN, SecretSealer,
    is_record_access_key_id,
};
use nv_stx_errors::{NvStxError, auz, err, md};
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, CommitOutcome, GuardedTxn, MarkerPut, MdError,
    MetadataAuthority, MetadataScope, NamespaceFenceKey, OP_CREATE_PRINCIPAL, OutboxEventDraft,
    OutboxPosition, PrincipalKey, PrincipalMirrorKey, S3CredentialByIdKey, S3CredentialKey,
    ScopePurpose, TenantRecordKey, TxnOptions, commit_placed,
};
use nv_stx_metadata::records::credential::S3CredentialBody;
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};
use nv_stx_metadata::records::policy_state::S3CredentialById;
use nv_stx_metadata::records::principal_mirror::PrincipalMirror;
use nv_stx_metadata::records::publication::{MarkerOutcome, PublicationMarker};
use nv_stx_metadata::records::tenant_create::local_user_principal;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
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
/// credential).
fn credential_record(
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
    stage_credential_rows(txn, req, rec)?;
    Ok(marker(req.principal, req.commit_id))
}

/// The credential's coupled `0x08` + `0x45` rows in `txn`, each insert-if-absent: a reused access key ID or credential
/// ID conflicts at commit and nothing is overwritten. Shared by every create of a credential ([`stage_create`] and (S3.6
/// slice 3) [`add_tenant_user_credential`]).
fn stage_credential_rows<T: GuardedTxn>(
    txn: &mut T,
    req: &CreatePrincipalRequest<'_>,
    rec: &S3CredentialRecord,
) -> Result<(), MdError> {
    // SEAM-03 INV-MD-16: insert-if-absent, never an overwrite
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
    )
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

/// (S3.6 slice 2) What the management create committed (or, for a replay, what the first request committed), and where
/// its T1 audit row sits. Holds no secret; its `Debug` never renders the access key ID (SEAM-07 INV-S3-39).
#[derive(Clone, PartialEq, Eq)]
pub struct TenantUserCreated {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    /// The credential's access key ID (`NX` and 18 base32 characters).
    pub access_key_id: String,
    /// The `auz.principal.created` row's outbox position.
    pub audit: OutboxPosition,
    /// That event's SEAM-18 event ID.
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now, and no secret
    /// exists for it (SEAM-14 INV-AUZ-42).
    pub replayed: bool,
}

impl core::fmt::Debug for TenantUserCreated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantUserCreated")
            .field("principal", &self.principal)
            .field("credential", &self.credential)
            .field("audit", &self.audit)
            .field("replayed", &self.replayed)
            .finish_non_exhaustive()
    }
}

/// (S3.6 slice 2) What the audit closure of [`create_tenant_user`] is told: the new principal, its credential and its
/// access key ID, never the secret.
pub struct CreatedIds<'a> {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    pub access_key_id: &'a str,
}

/// The one refusal of the namespace check (SEAM-03 owner nv-stx's ruling Q3: concealed, never `MD_SCOPE_VIOLATION`
/// with detail): an absent namespace, another tenant's and one whose lifecycle admits no principal answer alike.
fn concealed() -> MdError {
    refuse(err::ERR_CONCEALED_NOT_FOUND)
}

fn replay_malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// (S3.6 slice 2, `POST /v1/tenants/{tenant_id}/users`, EN-D2-07; SEAM-03 owner nv-stx's rulings Q1 (b) and Q3 of 20
/// November 2026, SEAM-14 owner nv-stx7's rulings of the same day) The management create of a tenant user and its first
/// S3 credential: the same rows as [`create_principal`] (the mirror at generation 1, the coupled `0x08` + `0x45`, each
/// insert-if-absent, the secret sealed by `sealer`, through the one [`stage_create`]), plus the mutation's own T1 audit
/// row and idempotency record, in one guarded transaction (SEAM-17 §3.6 "Storage"):
///
/// 1. The scope is the grant-built `PrincipalAdmin` scope ([`MetadataScope::for_tenant_user_create`]): operation
///    CreatePrincipal, self-marked with `req.commit_id`, its actor `idem.actor`; anything else is `MD_SCOPE_VIOLATION`
///    before anything is read. The secret is sealed before the transaction opens (no `Active` member:
///    `AUZ_DEPENDENCY_UNAVAILABLE`, nothing begun).
///    First in the transaction, the System allow the grant was minted from ([`MetadataScope::tenant_user_allow`]) is
///    re-read as the ingress-group write re-reads its own (`ingress_groups::recheck_system_allow`, shared): the actor's
///    system-home `0x04` and the deciding System `0x06`, each read FOR UPDATE; an actor that is absent, not `Active`
///    or at another state generation, or a binding that is absent, not `Active`, another subject's, not System-scoped
///    or at another record revision (a revoke bumps it) is `AUZ_POLICY_CHANGED` with nothing written.
/// 2. The actor's AdminIdempotency `0x0B` record for the key fingerprint, under the grant's TENANT administrative
///    header (owner `(tenant, 0)`; nv-stx's M1 ruling, the tenant limits write's key), so one key names one request
///    across the tenant's namespaces: present with the same request digest ([`request_digest`]: the operation, the
///    namespace and the binding digest) and operation, the first request's principal, credential and access key ID are
///    answered (read back from its `0x45` and `0x08` rows) and nothing is written, with no secret; present with another
///    digest or operation (another namespace, another body, another route), `ERR_IDEMPOTENCY_KEY_REUSED`.
/// 3. ONE point read of the namespace's own NamespaceFence `0x0F` row under the scope (its key carries the grant's
///    tenant and namespace, and its value header the owning tenant): absent (no such namespace, or another tenant's) or
///    not `Active` is `ERR_CONCEALED_NOT_FOUND` with nothing written.
/// 4. The rows, then the caller's `audit.required` event (`audit`, told the IDs and never the secret; outbox partition
///    0), then the `0x0B` record of the outcome (status 201, `resource_id` the credential), insert-if-absent; committed
///    with the CreatePrincipal marker. All of it commits together or not at all. (S3.6 MAJOR, tenancy) The rows include
///    the new user's Principal `0x04` (module docs), insert-if-absent: a reused principal ID is `MD_CONFLICT` at
///    commit with nothing written. The scope must name `req.principal` as its created principal
///    ([`MetadataScope::tenant_user_created_principal`], from the kernel's grant).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`, `ERR_MALFORMED_MESSAGE`, `AUZ_DEPENDENCY_UNAVAILABLE`: as [`create_principal`], before any
///   transaction; (S3.6 MAJOR) `MD_SCOPE_VIOLATION` too for a scope whose created principal is not `req.principal`.
/// - `AUZ_POLICY_CHANGED` (step 1, the allow's re-check); `ERR_IDEMPOTENCY_KEY_REUSED`; `ERR_CONCEALED_NOT_FOUND`
///   (step 3); nothing written.
/// - The audit closure's refusal; `MD_CONFLICT` (a reused principal, credential, access key ID or key record),
///   `MD_AMBIGUOUS_COMMIT` with the CommitId, or the store's failure class.
pub async fn create_tenant_user<A, F>(
    authority: &A,
    sealer: &dyn SecretSealer,
    req: &CreatePrincipalRequest<'_>,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<TenantUserCreated, MdError>
where
    A: MetadataAuthority,
    F: FnOnce(&CreatedIds<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the grant's own scope (its CommitId, its actor, its System allow) writes here; the S3
    // context's never does
    if req.scope.purpose() != ScopePurpose::PrincipalAdmin
        || req.scope.operation() != Some(OP_CREATE_PRINCIPAL)
        || req.scope.self_marked_commit() != Some(&req.commit_id)
        || req.scope.profile_actor() != Some(&idem.actor)
        || req
            .scope
            .tenant_user_allow()
            .is_none_or(|f| f.principal != idem.actor)
        // (S3.6 slice 3) an add-credential scope never creates a principal
        || req.scope.tenant_user_credential_principal().is_some()
        // (S3.6 slice 4) nor does a revoke scope
        || req.scope.tenant_user_credential_revoke().is_some()
        // (S3.6 MAJOR) the principal created is the one the kernel's grant names, never another
        || req.scope.tenant_user_created_principal() != Some(req.principal)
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
    match stage_tenant_user(&mut txn, req, &rec, ns, idem, audit).await {
        Ok((created, Some(m))) => {
            let CommitOutcome::Committed { .. } =
                commit_placed(txn, MarkerPut::standalone, m).await?;
            Ok(created)
        }
        // a replay wrote nothing: the transaction is let go
        Ok((created, None)) => {
            let _ = txn.rollback().await;
            Ok(created)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`create_tenant_user`]'s steps 2-4 in `txn`; `None` for the marker: a replay, nothing queued.
async fn stage_tenant_user<T, F>(
    txn: &mut T,
    req: &CreatePrincipalRequest<'_>,
    rec: &S3CredentialRecord,
    ns: NamespaceScope,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<(TenantUserCreated, Option<PublicationMarker>), MdError>
where
    T: GuardedTxn + Send,
    F: FnOnce(&CreatedIds<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let allow = *req
        .scope
        .tenant_user_allow()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?;
    // SEAM-14 INV-AUZ-30: (the M2 re-check, the ingress-group write's own) the actor's 0x04 and the deciding System 0x06
    // re-read in this transaction, locked: a revoke, disable or generation move since the decision is
    // AUZ_POLICY_CHANGED with nothing written, and one after these reads conflicts with the commit
    crate::ingress_groups::recheck_system_allow(txn, &allow, "tenant user create").await?;
    // SEAM-03 INV-MD-02: (nv-stx's M1 ruling) the actor's AdminIdempotency 0x0B under the grant's TENANT header, as the
    // tenant limits write keys its own: one key space per (tenant, actor), whichever namespace the request names
    let key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    let digest = request_digest(idem, ns);
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request (another
    // namespace, another operation, another body), before anything of the request is read or written
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&key).await? {
        return replayed(txn, &prior.record.0, idem, &digest)
            .await
            .map(|c| (c, None));
    }
    // SEAM-03 INV-MD-02: (nv-stx's Q3) the one read of the namespace's own record, keyed from the grant's namespace under
    // its tenant: another tenant's namespace has no row under this key, so it answers exactly as an absent one
    let fence = txn.get::<NamespaceFence>(&NamespaceFenceKey).await?;
    match fence {
        Some(f) if f.record.state()? == FenceState::Active => {}
        _ => {
            tracing::info!(
                "tenant user create: the namespace is not this tenant's Active one; concealed"
            );
            return Err(concealed());
        }
    }
    let marker = stage_create(txn, req, rec, ns)?;
    // SEAM-14 INV-AUZ-62: (S3.6 MAJOR, tenancy) the user's administrative Principal 0x04, homed in the grant's tenant:
    // namespaces.role_bindings.create and the S4.19 T3 user limits read exactly this row, so without it the user can
    // never be bound. The one builder the tenant root's row uses; insert-if-absent (SEAM-03 INV-MD-16), so a reused
    // principal ID conflicts at commit and nothing is written
    txn.put_if_revision(
        &PrincipalKey {
            home: Some(ns.tenant),
            principal: req.principal,
        },
        &local_user_principal(ns.tenant, req.principal),
        None,
    )?;
    // SEAM-18 INV-TEL-02: the create's T1 audit row commits with it or not at all (SEAM-17 §3.6 "Storage")
    let (draft, audit_event_id) = audit(&CreatedIds {
        principal: req.principal,
        credential: req.credential,
        access_key_id: req.access_key_id,
    })?;
    let at = txn.emit(draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, insert-if-absent (a concurrent first request conflicts); it names the
    // credential, never the secret (SEAM-14 INV-AUZ-42: no secret is stored for replay)
    txn.put_if_revision(
        &key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: None,
            commit_id: req.commit_id.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.credential.as_bytes().to_vec(),
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok((
        TenantUserCreated {
            principal: req.principal,
            credential: req.credential,
            access_key_id: req.access_key_id.to_owned(),
            audit: at,
            audit_event_id,
            replayed: false,
        },
        Some(marker),
    ))
}

/// (S3.6 slice 3, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials`; SEAM-03 owner nv-stx's rulings Q1 and
/// Q2' of 20 November 2026, SEAM-14 owner nv-stx7's rulings Q1-Q5 of the same day) One more S3 credential of an EXISTING
/// tenant user: the coupled `0x08` + `0x45` rows only (never the mirror, but for step 4a's root backfill), plus the
/// mutation's T1 audit row and
/// idempotency record, in one guarded transaction. `req.principal` is the user (the scope's
/// [`MetadataScope::tenant_user_credential_principal`]); its credential, access key ID, secret and CommitId are the
/// caller's.
///
/// 1. The scope is the grant-built add-credential `PrincipalAdmin` scope
///    ([`MetadataScope::for_tenant_user_s3_credential_create`]): operation CreatePrincipal, self-marked with
///    `req.commit_id`, its actor `idem.actor`, its credential principal `req.principal`; anything else is
///    `MD_SCOPE_VIOLATION` before anything is read. The access key ID's shape is checked too.
///    In the transaction, first, the System allow is re-read locked (`ingress_groups::recheck_system_allow`, the user
///    create's M2 re-check): moved, revoked or gone is `AUZ_POLICY_CHANGED`, nothing written.
/// 2. The actor's AdminIdempotency `0x0B` under the grant's tenant header, as the user create's: the same digest
///    ([`credential_request_digest`]: its own label, the operation, the namespace, the binding digest and the user)
///    and operation answer the first credential (read back from its `0x45` and `0x08`), nothing written, no secret;
///    another digest or operation (another user, namespace, body or route) is `ERR_IDEMPOTENCY_KEY_REUSED`.
/// 3. The namespace's own NamespaceFence `0x0F`: absent (another tenant's, or none) or not `Active` is
///    `ERR_CONCEALED_NOT_FOUND`, nothing written.
/// 4. ONE locked point read of the user's mirror in the namespace (PolicyStripe `0x05`, `scope_kind` `0x03`, stripe 0;
///    a concurrent disable conflicts with the commit): absent (a user of another tenant or namespace, or none), not an
///    Active member, homed anywhere but the grant's tenant, naming another principal, or undecodable is
///    `ERR_CONCEALED_NOT_FOUND`, nothing written (an unauthorized caller never gets here: storage decided first).
///    (S2.x-M2) 4a. Absent only: ONE locked point read of the tenant's TenantRecord `0x01`; if the tenant is Active and
///    its `root_principal` is the user, the root's mirror (generation 1, `LocalUser`, home the tenant, `Active`) is
///    staged insert-if-absent and the add proceeds; otherwise the same concealed answer, nothing written. A present
///    mirror in any state (an Inactive one included) is never written, so it is never resurrected.
/// 5. The credential record, sealed by `sealer` (`Permanent`, `Active`, generation 1); no `Active` ring member is
///    `AUZ_DEPENDENCY_UNAVAILABLE`, nothing written.
/// 6. The `0x08` and `0x45` rows, insert-if-absent ([`stage_credential_rows`]): a reused access key ID or credential ID
///    is `MD_CONFLICT` at commit, nothing written, never an overwrite.
/// 7. The caller's `audit.required` event (`audit`, told the IDs and never the secret; outbox partition 0).
/// 8. The `0x0B` record of the outcome (status 201, `resource_id` the credential), insert-if-absent; committed with the
///    marker. All of it commits together or not at all.
///
/// The SEAM-14 §3.8 per-namespace credential limit (2, [PROPOSED]) is not enforced here: nv-stx7's ruling Q4 defers it
/// to the rotate/revoke slice (a counter and a shared write, nv-stx's Q3 (b)); the super-admin-only route bounds it.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`, `ERR_MALFORMED_MESSAGE` (step 1, before any transaction).
/// - `AUZ_POLICY_CHANGED`; `ERR_IDEMPOTENCY_KEY_REUSED`; `ERR_CONCEALED_NOT_FOUND`; `AUZ_DEPENDENCY_UNAVAILABLE`;
///   nothing written.
/// - The audit closure's refusal; `MD_CONFLICT` (a reused access key ID, credential ID or key record),
///   `MD_AMBIGUOUS_COMMIT` with the CommitId, or the store's failure class.
pub async fn add_tenant_user_credential<A, F>(
    authority: &A,
    sealer: &dyn SecretSealer,
    req: &CreatePrincipalRequest<'_>,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<TenantUserCreated, MdError>
where
    A: MetadataAuthority,
    F: FnOnce(&CreatedIds<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the add-credential grant's own scope (its CommitId, its actor, its System allow, its one
    // user) writes here; the user create's and the S3 context's never do
    if req.scope.purpose() != ScopePurpose::PrincipalAdmin
        || req.scope.operation() != Some(OP_CREATE_PRINCIPAL)
        || req.scope.self_marked_commit() != Some(&req.commit_id)
        || req.scope.profile_actor() != Some(&idem.actor)
        || req
            .scope
            .tenant_user_allow()
            .is_none_or(|f| f.principal != idem.actor)
        || req.scope.tenant_user_credential_principal() != Some(req.principal)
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
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_add_credential(&mut txn, req, sealer, ns, idem, audit).await {
        Ok((created, Some(m))) => {
            let CommitOutcome::Committed { .. } =
                commit_placed(txn, MarkerPut::standalone, m).await?;
            Ok(created)
        }
        // a replay wrote nothing: the transaction is let go
        Ok((created, None)) => {
            let _ = txn.rollback().await;
            Ok(created)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Whether `m` (the mirror read at `principal`'s key) is an Active member of the scope's namespace homed in `tenant`
/// ([`add_tenant_user_credential`] step 4). An undecodable field is not.
fn member_of(
    m: &PrincipalMirror,
    principal: PrincipalId,
    tenant: nv_stx_types::id::TenantId,
) -> bool {
    m.principal_id.as_slice() == principal.as_bytes().as_slice()
        && matches!(m.membership_active(), Ok(true))
        && matches!(m.principal_home(), Ok(PrincipalHome::Tenant(t)) if t == tenant)
}

/// (S2.x-M2; XO order of 22 November 2026) [`add_tenant_user_credential`] step 4a, run only when the user's mirror
/// read answered absent: whether `principal` is the root of the scope's tenant, an Active tenant, by ONE locked point
/// read of the tenant's own TenantRecord `0x01` in this transaction; if so, the root's mirror is staged
/// insert-if-absent, the exact row a namespace create writes since S2.x-M (generation 1, `LocalUser`, home the
/// tenant, `Active`), and `true` is returned. Any other principal, an absent or non-Active tenant: `false` (the
/// caller's concealed answer), nothing staged. The insert commits with the credential or not at all, so a refused add
/// leaves no mirror behind.
///
/// Why here and not a start-up sweep: a namespace's root needs its mirror only to hold an S3 credential, and this route
/// is the one way it gets one; first touch needs no enumeration of namespaces across tenants (INV-MD-07), no new
/// [`ScopePurpose`], and no process start hook, only two exact keys on this scope's gate (its tenant's TenantRecord,
/// its one mirror key's insert after both reads), the row a pre-S2.x-M create would have written.
// SEAM-14 INV-AUZ-15: only the scope's own tenant's root, resolved from its record in this transaction; never another
// principal, another tenant's root or a route's claim
async fn backfill_root_mirror<T: GuardedTxn + Send>(
    txn: &mut T,
    principal: PrincipalId,
    ns: NamespaceScope,
) -> Result<bool, MdError> {
    let tenant = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant: ns.tenant })
        .await?;
    let root = tenant.is_some_and(|t| {
        t.record.state == TENANT_ACTIVE
            && t.record.root_principal.as_slice() == principal.as_bytes().as_slice()
    });
    if !root {
        return Ok(false);
    }
    // SEAM-03 INV-MD-16: insert-if-absent, never an overwrite: a mirror that exists in any state is never written here
    txn.put_if_revision(
        &PrincipalMirrorKey { principal },
        &PrincipalMirror::new(
            &principal,
            1,
            PrincipalKind::LocalUser,
            PrincipalHome::Tenant(ns.tenant),
            true,
        ),
        None,
    )?;
    tracing::info!(
        "tenant user credential create: the tenant root's namespace mirror was absent (pre-S2.x-M); backfilled"
    );
    Ok(true)
}

/// [`add_tenant_user_credential`]'s steps 1 (the re-check) to 8 in `txn`; `None` for the marker: a replay, nothing
/// queued.
async fn stage_add_credential<T, F>(
    txn: &mut T,
    req: &CreatePrincipalRequest<'_>,
    sealer: &dyn SecretSealer,
    ns: NamespaceScope,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<(TenantUserCreated, Option<PublicationMarker>), MdError>
where
    T: GuardedTxn + Send,
    F: FnOnce(&CreatedIds<'_>) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let allow = *req
        .scope
        .tenant_user_allow()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?;
    // SEAM-14 INV-AUZ-30: (the M2 re-check, the user create's own) the actor's 0x04 and the deciding System 0x06, locked
    crate::ingress_groups::recheck_system_allow(txn, &allow, "tenant user credential create")
        .await?;
    // SEAM-03 INV-MD-02: (nv-stx's M1 ruling) the actor's AdminIdempotency 0x0B under the grant's TENANT header
    let key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    let digest = credential_request_digest(idem, ns, req.principal);
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome or refuses a changed request (another user,
    // namespace, body or route, the user create's included), before anything of the request is read or written
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&key).await? {
        let c = replayed(txn, &prior.record.0, idem, &digest).await?;
        // SEAM-03 INV-MD-38: the replayed credential is the path's user's (the digest names it)
        if c.principal != req.principal {
            return Err(replay_malformed(
                "a replayed credential names another principal",
            ));
        }
        return Ok((c, None));
    }
    // SEAM-03 INV-MD-02: (nv-stx's Q3) the one read of the namespace's own record, keyed from the grant's namespace under
    // its tenant: another tenant's namespace answers exactly as an absent one
    let fence = txn.get::<NamespaceFence>(&NamespaceFenceKey).await?;
    match fence {
        Some(f) if f.record.state()? == FenceState::Active => {}
        _ => {
            tracing::info!(
                "tenant user credential create: the namespace is not this tenant's Active one; concealed"
            );
            return Err(concealed());
        }
    }
    // SEAM-03 INV-MD-02: (nv-stx's Q2') exactly ONE locked point read of the user's mirror (stripe 0) from the grant: a
    // concurrent disable or removal conflicts with this commit
    let mirror = txn
        .get_for_update::<PrincipalMirror>(&PrincipalMirrorKey {
            principal: req.principal,
        })
        .await?;
    // (S2.x-M2) a namespace created before S2.x-M holds no mirror of its tenant's root: an absent one is backfilled
    // here when, and only when, the path's user is that root; a present mirror, in any state, is never touched
    let member = match mirror {
        Some(m) => member_of(&m.record, req.principal, ns.tenant),
        None => backfill_root_mirror(txn, req.principal, ns).await?,
    };
    // SEAM-14 INV-AUZ-41: absent, not an Active member, or not the tenant's: the same concealed answer, nothing written
    if !member {
        tracing::info!(
            "tenant user credential create: the user is not an Active member of this tenant's namespace; concealed"
        );
        return Err(concealed());
    }
    let rec = credential_record(ns, req, sealer)?;
    let marker = marker(req.principal, req.commit_id);
    stage_credential_rows(txn, req, &rec)?;
    // SEAM-18 INV-TEL-02: the add's T1 audit row commits with it or not at all
    let (draft, audit_event_id) = audit(&CreatedIds {
        principal: req.principal,
        credential: req.credential,
        access_key_id: req.access_key_id,
    })?;
    let at = txn.emit(draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, insert-if-absent; it names the credential, never the secret (SEAM-14
    // INV-AUZ-42: no secret is stored for replay)
    txn.put_if_revision(
        &key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: None,
            commit_id: req.commit_id.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.credential.as_bytes().to_vec(),
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok((
        TenantUserCreated {
            principal: req.principal,
            credential: req.credential,
            access_key_id: req.access_key_id.to_owned(),
            audit: at,
            audit_event_id,
            replayed: false,
        },
        Some(marker),
    ))
}

/// (S3.6 slice 4) What one revoke of a tenant user's S3 credential names: the grant-built revoke scope and, from the
/// same grant, its user and credential, and the dispatch's CommitId.
pub struct RevokeCredentialRequest<'a> {
    /// The revoke-credential `PrincipalAdmin` scope ([`MetadataScope::for_tenant_user_s3_credential_revoke`]).
    pub scope: &'a MetadataScope,
    /// The user the credential belongs to (the route's path).
    pub principal: PrincipalId,
    /// The credential revoked (the route's path).
    pub credential: CredentialId,
    /// The commit's reconcile identity (storage-minted; the scope is self-marked with it).
    pub commit_id: CommitId,
}

/// (S3.6 slice 4) What a revoke answered: the credential and its access key ID, now `Revoked`. Holds no secret; its
/// `Debug` never renders the access key ID (SEAM-07 INV-S3-39).
#[derive(Clone, PartialEq, Eq)]
pub struct TenantUserCredentialRevoked {
    pub principal: PrincipalId,
    pub credential: CredentialId,
    /// The credential's access key ID (`NX` and 18 base32 characters).
    pub access_key_id: String,
    /// The `auz.s3_credential.revoked` row's outbox position and SEAM-18 event ID: this revoke's, or a replay's
    /// original. Always present (SEAM-17 INV-MGT-12: a 2xx mutation answer carries its `audit_ref`), an already-`Revoked`
    /// credential under a new key included (its one `already_revoked: true` event, nv-stx7's amended Q1).
    pub audit: (OutboxPosition, [u8; 16]),
    /// `true`: a replay of a committed revoke under the same key and digest; nothing was written now.
    pub replayed: bool,
}

impl core::fmt::Debug for TenantUserCredentialRevoked {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("TenantUserCredentialRevoked")
            .field("principal", &self.principal)
            .field("credential", &self.credential)
            .field("audit", &self.audit.0)
            .field("replayed", &self.replayed)
            .finish_non_exhaustive()
    }
}

/// (S3.6 slice 4, `POST /v1/tenants/{tenant_id}/users/{user_id}/s3-credentials/{credential_id}/revoke`; SEAM-03 owner
/// nv-stx's rulings 14a Q1-Q4 of 20 November 2026, SEAM-14 owner nv-stx7's rulings 14b Q1-Q6 of the same day) The
/// revoke of one S3 credential of a tenant user: its `0x08` row moved to `Revoked` at the next generation and its `0x45`
/// re-put unchanged (SEAM-03 §3.6.11 R18, nv-stx's ruling 14d A1), plus the mutation's T1 audit row and idempotency
/// record, in one guarded transaction committed self-marked (the `0x0B` record carries the CommitId). Nothing else is
/// written: never a changed `0x45` body, the mirror or a marker.
///
/// 1. The scope is the grant-built revoke-credential `PrincipalAdmin` scope
///    ([`MetadataScope::for_tenant_user_s3_credential_revoke`]): operation CreatePrincipal, self-marked with
///    `req.commit_id`, its actor `idem.actor`, its revoke target `(req.principal, req.credential)`; anything else is
///    `MD_SCOPE_VIOLATION` before anything is read. In the transaction, first, the System allow is re-read locked
///    (`ingress_groups::recheck_system_allow`, the M2 re-check): moved, revoked or gone is `AUZ_POLICY_CHANGED`.
/// 2. The actor's AdminIdempotency `0x0B` under the grant's tenant header: the same digest
///    ([`revoke_request_digest`]: its own label, the operation, the namespace, the binding digest, the user and the
///    credential) and operation answer the first revoke (its access key ID read back), nothing written; another digest
///    or operation is `ERR_IDEMPOTENCY_KEY_REUSED`.
/// 3. The namespace's own NamespaceFence `0x0F`: absent (another tenant's, or none) or not `Active` is
///    `ERR_CONCEALED_NOT_FOUND`, nothing written.
/// 4. Exactly three locked point reads, in this order, each from the grant (never a scan, never a tenant-wide `0x45`):
///    the credential's `0x45` in the grant's namespace; the `0x08` at the access key ID it names; the user's mirror at
///    stripe 0. The binding is checked both ways: the `0x08` names the grant's credential and the grant's user (the
///    `0x45` names only the access key ID, whose `0x08` names the credential back). Any absent row or mismatch (a
///    wrong namespace, another principal's credential, a `0x45` whose `0x08` names another credential) is
///    `ERR_CONCEALED_NOT_FOUND`, nothing written; so is a mirror that is not an Active member homed in the tenant.
/// 5. Decided at commit from the locked read (nv-stx7's 14b Q1 as amended, nv-stx's 14d B1): a credential already
///    `Revoked` is left as it is (no `0x08` or `0x45` write, no outbox class beyond its one audit row). Otherwise
///    (`Active`, `Expired` or `Disabled`) the `0x08` is rewritten by compare-and-set at the revision read: state
///    `Revoked`, `credential_generation` + 1 (SEAM-14 §3.8: a revoke advances it, so a mid-body request fails G2),
///    nothing else; and its `0x45` is re-put by compare-and-set at the revision read with the body read (R18).
/// 6. The caller's `audit.required` event (`audit`, told the IDs and whether the credential was already `Revoked`, so
///    that a re-revoke under a new key emits its one `already_revoked: true` event; outbox partition 0), then the `0x0B`
///    record of the outcome (status 200, `resource_id` the credential), insert-if-absent. All of it commits together
///    or not at all; the same key replays the original answer and `audit_ref` through step 2, with no new event.
///
/// After the commit `LookupCredential` answers `AUZ_CREDENTIAL_REVOKED` for the access key ID (SEAM-03 §3.16); the lb
/// grant cache's 5 s bound covers new requests (SEAM-14 §3.18; no invalidation class, nv-stx's 14a Q4).
///
/// # Errors
/// - `MD_SCOPE_VIOLATION` (step 1, before any transaction).
/// - `AUZ_POLICY_CHANGED`; `ERR_IDEMPOTENCY_KEY_REUSED`; `ERR_CONCEALED_NOT_FOUND`; nothing written.
/// - The audit closure's refusal; `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT` with the CommitId, or the store's failure class.
pub async fn revoke_tenant_user_credential<A, F>(
    authority: &A,
    req: &RevokeCredentialRequest<'_>,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<TenantUserCredentialRevoked, MdError>
where
    A: MetadataAuthority,
    F: FnOnce(&CreatedIds<'_>, bool) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the revoke grant's own scope (its CommitId, its actor, its System allow, its one user and
    // credential) writes here
    if req.scope.purpose() != ScopePurpose::PrincipalAdmin
        || req.scope.operation() != Some(OP_CREATE_PRINCIPAL)
        || req.scope.self_marked_commit() != Some(&req.commit_id)
        || req.scope.profile_actor() != Some(&idem.actor)
        || req
            .scope
            .tenant_user_allow()
            .is_none_or(|f| f.principal != idem.actor)
        || req.scope.tenant_user_credential_revoke() != Some((req.principal, req.credential))
        || req.scope.tenant_user_credential_principal().is_some()
    {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    }
    let (Some(tenant), Some(namespace)) = (req.scope.tenant_id(), req.scope.namespace_id()) else {
        return Err(refuse(md::MD_SCOPE_VIOLATION));
    };
    let ns = NamespaceScope { tenant, namespace };
    let mut txn = authority
        .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
        .await?;
    match stage_revoke(&mut txn, req, ns, idem, audit).await {
        Ok((revoked, true)) => {
            // SEAM-20 INV-ERR-13: self-marked: the 0x0B record names the CommitId, so no marker row is written
            let CommitOutcome::Committed { .. } = txn.commit(None).await?;
            Ok(revoked)
        }
        // a replay wrote nothing: the transaction is let go
        Ok((revoked, false)) => {
            let _ = txn.rollback().await;
            Ok(revoked)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// [`revoke_tenant_user_credential`]'s steps 1 (the re-check) to 6 in `txn`; `false`: nothing queued (a replay).
async fn stage_revoke<T, F>(
    txn: &mut T,
    req: &RevokeCredentialRequest<'_>,
    ns: NamespaceScope,
    idem: &crate::namespace_profile::ProfileIdempotency,
    audit: F,
) -> Result<(TenantUserCredentialRevoked, bool), MdError>
where
    T: GuardedTxn + Send,
    F: FnOnce(&CreatedIds<'_>, bool) -> Result<(OutboxEventDraft, [u8; 16]), MdError> + Send,
{
    let allow = *req
        .scope
        .tenant_user_allow()
        .ok_or_else(|| refuse(md::MD_SCOPE_VIOLATION))?;
    // SEAM-14 INV-AUZ-30: (the M2 re-check) the actor's 0x04 and the deciding System 0x06, locked
    crate::ingress_groups::recheck_system_allow(txn, &allow, "tenant user credential revoke")
        .await?;
    // SEAM-03 INV-MD-02: (nv-stx's M1 ruling) the actor's AdminIdempotency 0x0B under the grant's TENANT header
    let key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    let digest = revoke_request_digest(idem, ns, req.principal, req.credential);
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome or refuses a changed request (another user,
    // credential, namespace, body or route), before anything of the request is read or written
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&key).await? {
        return Ok((
            revoke_replayed(txn, &prior.record.0, req, idem, &digest).await?,
            false,
        ));
    }
    // SEAM-03 INV-MD-02: the one read of the namespace's own record, keyed from the grant's namespace under its tenant
    match txn.get::<NamespaceFence>(&NamespaceFenceKey).await? {
        Some(f) if f.record.state()? == FenceState::Active => {}
        _ => {
            tracing::info!(
                "tenant user credential revoke: the namespace is not this tenant's Active one; concealed"
            );
            return Err(concealed());
        }
    }
    // SEAM-03 INV-MD-02: (nv-stx's 14a Q2) locked point read 1 of 3: the grant credential's 0x45, never tenant-wide
    let Some(index) = txn
        .get_for_update::<S3CredentialById>(&S3CredentialByIdKey {
            credential: req.credential,
        })
        .await?
    else {
        tracing::info!(
            "tenant user credential revoke: no such credential in the namespace; concealed"
        );
        return Err(concealed());
    };
    let access_key_id = index.record.access_key_id.clone();
    if !nv_stx_metadata::records::credential::is_access_key_id(&access_key_id) {
        tracing::warn!("tenant user credential revoke: the 0x45 names no access key ID; concealed");
        return Err(concealed());
    }
    // locked point read 2 of 3: the 0x08 at the access key ID that 0x45 names (the gate admits no other)
    let cred_key = S3CredentialKey {
        access_key_id: access_key_id.clone(),
    };
    let Some(row) = txn.get_for_update::<S3CredentialBody>(&cred_key).await? else {
        tracing::warn!("tenant user credential revoke: the 0x45 names no 0x08; concealed");
        return Err(concealed());
    };
    // SEAM-03 INV-MD-38: (nv-stx's 14a Q2 (a)) bound both ways: the 0x08 names the grant's credential and user
    if row.record.credential_id.as_slice() != req.credential.as_bytes().as_slice()
        || row.record.principal_id.as_slice() != req.principal.as_bytes().as_slice()
    {
        tracing::info!(
            "tenant user credential revoke: the credential is not this user's in the namespace; concealed"
        );
        return Err(concealed());
    }
    // locked point read 3 of 3: the user's mirror at stripe 0
    let mirror = txn
        .get_for_update::<PrincipalMirror>(&PrincipalMirrorKey {
            principal: req.principal,
        })
        .await?;
    // SEAM-14 INV-AUZ-41: absent, not an Active member, or not the tenant's: the same concealed answer
    if !mirror.is_some_and(|m| member_of(&m.record, req.principal, ns.tenant)) {
        tracing::info!(
            "tenant user credential revoke: the user is not an Active member of this tenant's namespace; concealed"
        );
        return Err(concealed());
    }
    let access_key_id = String::from_utf8(access_key_id)
        .map_err(|_| replay_malformed("an access key ID is not text"))?;
    let state = nv_stx_metadata::records::credential::CredentialState::try_from(row.record.state)
        .map_err(|_| replay_malformed("a credential state is not 1..=4"))?;
    // SEAM-14 INV-AUZ-30: (nv-stx7's 14b Q1 as amended, nv-stx's 14d B1; decided at commit from the locked read)
    // Revoked is terminal: no credential record is written and no outbox class beyond the one audit row; the attempt
    // is audited once with already_revoked (SEAM-17 INV-MGT-12: the 2xx answer carries its audit_ref)
    let already_revoked = state == nv_stx_metadata::records::credential::CredentialState::Revoked;
    if already_revoked {
        tracing::info!(
            "tenant user credential revoke: the credential is already Revoked; no credential write, the attempt audited"
        );
    } else {
        // SEAM-14 INV-AUZ-30: (§3.8) Active, Expired or Disabled -> Revoked, the generation advanced (a revoke moves
        // G2's guard)
        let next = row
            .record
            .credential_generation
            .checked_add(1)
            .ok_or_else(|| refuse(err::ERR_INTERNAL))?;
        let revoked = S3CredentialBody {
            state: nv_stx_metadata::records::credential::CredentialState::Revoked as i32,
            credential_generation: next,
            ..row.record.clone()
        };
        // SEAM-03 INV-MD-16: compare-and-set at the revision read, never a blind overwrite
        txn.put_if_revision(&cred_key, &revoked, Some(row.revision))?;
        // SEAM-03 INV-MD-38: (R18, nv-stx's 14d A1) the 0x08 put needs its 0x45 put in the same transaction: the 0x45
        // re-put with the body read, at the revision read
        txn.put_if_revision(
            &S3CredentialByIdKey {
                credential: req.credential,
            },
            &index.record,
            Some(index.revision),
        )?;
    }
    // SEAM-18 INV-TEL-02: the revoke's T1 audit row commits with it or not at all
    let (draft, audit_event_id) = audit(
        &CreatedIds {
            principal: req.principal,
            credential: req.credential,
            access_key_id: &access_key_id,
        },
        already_revoked,
    )?;
    let at = txn.emit(draft).await?;
    // SEAM-20 INV-ERR-24: the outcome's record, insert-if-absent; it carries the CommitId (the self-marked identity)
    txn.put_if_revision(
        &key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: None,
            commit_id: req.commit_id.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.credential.as_bytes().to_vec(),
            // (S4.3 merge) no two-phase answer: a revoke replays from its own audit and resource
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok((
        TenantUserCredentialRevoked {
            principal: req.principal,
            credential: req.credential,
            access_key_id,
            audit: (at, audit_event_id),
            replayed: false,
        },
        true,
    ))
}

/// A revoke replay's answer: the first revoke's credential (the record names it, and the digest names the grant's), its
/// access key ID read back from its `0x45` and `0x08` (the gate's own keys), with nothing written. A record of another
/// request digest or operation is `ERR_IDEMPOTENCY_KEY_REUSED`.
async fn revoke_replayed<T: GuardedTxn + Send>(
    txn: &mut T,
    r: &IdempotencyRecord,
    req: &RevokeCredentialRequest<'_>,
    idem: &crate::namespace_profile::ProfileIdempotency,
    digest: &[u8; 32],
) -> Result<TenantUserCredentialRevoked, MdError> {
    // SEAM-20 INV-ERR-24: another user, credential, namespace, operation or body under the same key is a 409
    if r.binding_digest.as_slice() != digest.as_slice() || r.operation != idem.operation {
        return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let (Ok(audit_event_id), Ok(partition)) = (
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(replay_malformed("idempotency record names no audit event"));
    };
    if r.resource_id.as_slice() != req.credential.as_bytes().as_slice() {
        return Err(replay_malformed(
            "a replayed revoke names another credential",
        ));
    }
    let index = txn
        .get::<S3CredentialById>(&S3CredentialByIdKey {
            credential: req.credential,
        })
        .await?
        .ok_or_else(|| replay_malformed("a replayed credential has no 0x45 row"))?;
    let body = txn
        .get::<S3CredentialBody>(&S3CredentialKey {
            access_key_id: index.record.access_key_id.clone(),
        })
        .await?
        .ok_or_else(|| replay_malformed("a replayed credential has no 0x08 row"))?;
    // SEAM-03 INV-MD-38: the coupled rows name each other
    if body.record.credential_id.as_slice() != req.credential.as_bytes().as_slice() {
        return Err(replay_malformed("a replayed credential's rows disagree"));
    }
    let access_key_id = String::from_utf8(index.record.access_key_id)
        .map_err(|_| replay_malformed("a replayed access key ID is not text"))?;
    Ok(TenantUserCredentialRevoked {
        principal: req.principal,
        credential: req.credential,
        access_key_id,
        audit: (
            OutboxPosition {
                partition,
                commit_order: r.audit_commit_order,
            },
            audit_event_id,
        ),
        replayed: true,
    })
}

/// The label [`request_digest`] hashes first.
const REQUEST_DIGEST_LABEL: &[u8] = b"nv-stx/tenant-user-create/request-digest/v1";

/// (nv-stx's M1 ruling (3)) The request digest a tenant user create's `0x0B` record stores and a replay compares:
/// SHA-256 over [`REQUEST_DIGEST_LABEL`], the operation (u32 length, then its bytes), the grant's tenant and namespace,
/// and the dispatch's SEAM-20 §3.16 binding digest (the route's operation, target and JSON body). The operation and
/// the namespace are folded in here from the route and the grant, never taken from the caller's digest alone, so the
/// same key under another namespace, or under another operation sharing the tenant's `0x0B` space, never matches.
fn request_digest(
    idem: &crate::namespace_profile::ProfileIdempotency,
    ns: NamespaceScope,
) -> [u8; 32] {
    digest_of(REQUEST_DIGEST_LABEL, idem, ns, &[])
}

/// The label [`credential_request_digest`] hashes first (S3.6 slice 3).
const CREDENTIAL_REQUEST_DIGEST_LABEL: &[u8] =
    b"nv-stx/tenant-user-s3-credential-create/request-digest/v1";

/// (S3.6 slice 3; nv-stx's M1 ruling (3), applied to the add-credential route) The request digest an add-credential's
/// `0x0B` record stores and a replay compares: SHA-256 over [`CREDENTIAL_REQUEST_DIGEST_LABEL`], the operation (u32
/// length, then its bytes), the grant's tenant and namespace, the binding digest, then the user's 16 bytes (the route's
/// path, from the grant). Its own label and operation keep it apart from a user create's digest under the same
/// `(tenant, actor)` key space: the same key on the other route is `ERR_IDEMPOTENCY_KEY_REUSED`, never a replay.
fn credential_request_digest(
    idem: &crate::namespace_profile::ProfileIdempotency,
    ns: NamespaceScope,
    user: PrincipalId,
) -> [u8; 32] {
    digest_of(
        CREDENTIAL_REQUEST_DIGEST_LABEL,
        idem,
        ns,
        &[user.as_bytes()],
    )
}

/// The label [`revoke_request_digest`] hashes first (S3.6 slice 4).
const REVOKE_REQUEST_DIGEST_LABEL: &[u8] =
    b"nv-stx/tenant-user-s3-credential-revoke/request-digest/v1";

/// (S3.6 slice 4; nv-stx's M1 ruling (3), applied to the revoke route) The request digest a revoke's `0x0B` record
/// stores and a replay compares: SHA-256 over [`REVOKE_REQUEST_DIGEST_LABEL`], the operation (u32 length, then its
/// bytes), the grant's tenant and namespace, the binding digest, then the user's and the credential's 16 bytes (the
/// route's path, from the grant). Its own label and operation keep it apart from the create's and the add's digests
/// under the same `(tenant, actor)` key space: the same key on another route is `ERR_IDEMPOTENCY_KEY_REUSED`.
fn revoke_request_digest(
    idem: &crate::namespace_profile::ProfileIdempotency,
    ns: NamespaceScope,
    user: PrincipalId,
    credential: CredentialId,
) -> [u8; 32] {
    digest_of(
        REVOKE_REQUEST_DIGEST_LABEL,
        idem,
        ns,
        &[user.as_bytes(), credential.as_bytes()],
    )
}

/// SHA-256 over `label`, the operation (u32 length, then its bytes), `ns`'s tenant and namespace, the binding digest
/// and then each of `ids` (16-byte IDs of the route's path, in order).
fn digest_of(
    label: &[u8],
    idem: &crate::namespace_profile::ProfileIdempotency,
    ns: NamespaceScope,
    ids: &[&[u8; 16]],
) -> [u8; 32] {
    use aws_lc_rs::digest::{Context, SHA256};
    let mut c = Context::new(&SHA256);
    c.update(label);
    // an operation name is 1..=128 bytes (SEAM-17), so its length always fits
    c.update(
        &u32::try_from(idem.operation.len())
            .unwrap_or(u32::MAX)
            .to_be_bytes(),
    );
    c.update(idem.operation.as_bytes());
    c.update(ns.tenant.as_bytes());
    c.update(ns.namespace.as_bytes());
    c.update(&idem.binding_digest);
    for id in ids {
        c.update(id.as_slice());
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(c.finish().as_ref());
    out
}

/// A replay's answer: the first request's IDs, read back from its credential's `0x45` and `0x08` rows (the record
/// names the credential), with nothing written and no secret. A record of another request digest or operation is
/// `ERR_IDEMPOTENCY_KEY_REUSED`.
async fn replayed<T: GuardedTxn + Send>(
    txn: &mut T,
    r: &IdempotencyRecord,
    idem: &crate::namespace_profile::ProfileIdempotency,
    digest: &[u8; 32],
) -> Result<TenantUserCreated, MdError> {
    // SEAM-20 INV-ERR-24: (nv-stx's M1 ruling (3)) another namespace, operation or body under the same key is a 409,
    // never a replay of another request's answer
    if r.binding_digest.as_slice() != digest.as_slice() || r.operation != idem.operation {
        return Err(refuse(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    let (Ok(credential), Ok(audit_event_id), Ok(partition)) = (
        <[u8; 16]>::try_from(r.resource_id.as_slice())
            .map_err(|_| ())
            .and_then(|c| CredentialId::from_bytes(c).map_err(|_| ())),
        <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        u16::try_from(r.audit_partition),
    ) else {
        return Err(replay_malformed("idempotency record names no credential"));
    };
    let index = txn
        .get::<S3CredentialById>(&S3CredentialByIdKey { credential })
        .await?
        .ok_or_else(|| replay_malformed("a replayed credential has no 0x45 row"))?;
    let body = txn
        .get::<S3CredentialBody>(&S3CredentialKey {
            access_key_id: index.record.access_key_id.clone(),
        })
        .await?
        .ok_or_else(|| replay_malformed("a replayed credential has no 0x08 row"))?;
    // SEAM-03 INV-MD-38: the coupled rows name each other
    if body.record.credential_id.as_slice() != credential.as_bytes().as_slice() {
        return Err(replay_malformed("a replayed credential's rows disagree"));
    }
    let principal = <[u8; 16]>::try_from(body.record.principal_id.as_slice())
        .ok()
        .and_then(|p| PrincipalId::from_bytes(p).ok())
        .ok_or_else(|| replay_malformed("a replayed credential names no principal"))?;
    let access_key_id = String::from_utf8(index.record.access_key_id.clone())
        .map_err(|_| replay_malformed("a replayed access key ID is not text"))?;
    Ok(TenantUserCreated {
        principal,
        credential,
        access_key_id,
        audit: OutboxPosition {
            partition,
            commit_order: r.audit_commit_order,
        },
        audit_event_id,
        replayed: true,
    })
}

// The unit half is `principal_admin_tests.rs`, a child of `bucket_admin`'s tests (it shares their in-memory authority).
