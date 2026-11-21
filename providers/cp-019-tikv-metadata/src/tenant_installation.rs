//! S2.7 task 3 slice 1: one tenant's new TenantInstallation `0x07`, written for a
//! `metadata.tenant_plugin_installations.create` dispatch that CP-023 forwarded over the supervisor channel (SEAM-17
//! §3.2.1), with its T2 administrative audit event and its idempotency record in the same transaction (SEAM-03 owner
//! nv-stx5's ruling of 14 November 2026; SEAM-14 owner nv-stx7's tenant-root ruling; S3.6 owner nv-stx3's rulings
//! (a)-(i); SEAM-18 owner nv-stx3's T2 ruling; SEAM-02 owner nv-stx's ruling on `InstallationId` for a tenant
//! installation).
//!
//! - **Scope.** Only a self-marked `InstallationAdmin` scope built from a kernel-minted `TenantInstallationGrant`,
//!   naming the dispatch's principal as its actor (`MetadataScope::for_installation_admin`). The store's gate admits
//!   under it one `0x07` row of the scope's tenant, the actor's AdminIdempotency `0x0B` rows, exact locked gets of the
//!   tenant's `0x01` and the actor's `0x04`, and the T2 append's rows (`nv_stx_metadata::scope_gate`).
//! - **Owner check, first** (nv-stx7: tenant root only; re-checked inside the transaction). The tenant's TenantRecord
//!   and the actor's Principal, read with locks: the tenant Active, its `root_principal` the actor, the actor Active at
//!   the session's `principal_state_generation` and homed in the tenant. Anything else, a row that does not decode
//!   included, is `ERR_CONCEALED_NOT_FOUND` with nothing written: another tenant's caller and a non-root look alike.
//! - **Replay.** The actor's `0x0B` record for the key fingerprint: the same binding digest answers the first outcome
//!   (its `resource_id` is the installation) and writes nothing; another digest is `ERR_IDEMPOTENCY_KEY_REUSED`.
//! - **Release.** The release must be the one staged on this node ([`crate::plugin_binding::ReleaseStaging`]), else
//!   `EXT_PROVIDER_MISSING`; nothing is written (nv-stx3's (e): the digest is the only reference).
//! - **One transaction.** The installation at generation 1 (insert-if-absent): Enabled, effective Pending (the cluster
//!   summary; nv-stx3's (a)), `revocation_floor` 0 (b), the schema digest the caller pins for the staged release (its
//!   admitted descriptor's, or all-zero for a configless release, (d); slice 2); the T2 event appended through `audit_t2::append_admin_audit` (a reserve floor is `TEL_AUDIT_RESERVE_FULL`
//!   and the whole transaction rolls back); and the `0x0B` record naming the installation. All or nothing.
//! - **Reads** (S3.6 task 1: [`read_tenant_installation`], [`list_tenant_installations`]). The same scope and the same
//!   owner check, in one transaction that writes nothing and is rolled back, the owner check and the read in its one
//!   snapshot, both always run. The route's action must be in the tenant root's closed implicit set
//!   (`nv_stx_auth::catalogue::tenant_root_holds`). Every refusal of the caller, an absent ID and another tenant's ID
//!   are the same `ERR_CONCEALED_NOT_FOUND`. The list is one range read of the scope tenant's own `0x07` prefix, whole
//!   up to [`MAX_LISTED_INSTALLATIONS`] and `MD_BOUND_EXCEEDED` past it (no paging, no continuation).
//!
//! S2.7 task 3 lend: the tenant root's enable and disable of an existing installation ([`change_tenant_installation`],
//! the inner `metadata.tenant_plugin_installations.enable` and `.disable`), under the same scope, owner check and
//! replay, in one transaction:
//! - **The row.** The one `0x07` row of the scope's tenant, read with a lock; absent or unreadable is
//!   `ERR_CONCEALED_NOT_FOUND`, the answer a non-root gets (the owner check runs first).
//! - **Enable** of an installation with a revocation floor is refused `MGT_FIELD_INVALID` with nothing written (SEAM-17
//!   INV-MGT-51; SEAM-16 INV-EXT-13: an enable never revives a revoked installation), the code a binding's enable gives
//!   for a parent that can no longer be pinned. Otherwise desired `Enabled`, effective `Active` when the release is staged
//!   on this node, else `Pending` (the create's staging check).
//! - **Disable** needs no release, staging or worker (SEAM-17 INV-MGT-18; SEAM-16 INV-EXT-12), a revoked installation
//!   included: desired `Disabled`, effective `Disabled`. It never writes a binding (the host suspends them).
//! - **A change** replaces the row by compare-and-set at its locked revision with the generation one up, appends its T2
//!   event (`ext.tenant_installation.enabled` or `.disabled`) and records the outcome (status 200, ETag the generation),
//!   all or nothing.
//! - **No change** (an enable of an installation already enabled at the state the staging check gives, a disable of a
//!   disabled one) writes no row and no new generation: only its T2 event (old and new desired state equal) and its
//!   idempotency record, so the 200 carries its audit reference (SEAM-17 INV-MGT-12) and a replay answers it.

use nv_stx_errors::{NvStxError, err, ext, md};
use nv_stx_metadata::authority::GuardedTxn;
use nv_stx_metadata::authority::{
    AdminIdempotencyKey, AdminIdempotencyRecord, MdError, MetadataAuthority, MetadataScope,
    PrincipalKey, ScopePurpose, ScopedRange, TenantInstallationKey, TenantRecordKey, TxnOptions,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::plugin_binding::{DesiredState, EffectiveState};
use nv_stx_metadata::records::tenant_installation::TenantInstallation;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::id::{InstallationId, PrincipalId};

use crate::audit_t2::{AdminAuditDraft, AdminAuditPosition, append_admin_audit};
use crate::plugin_binding::ReleaseStaging;

/// What the tenant root asked for (the route body, already parsed and bounded by the caller).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationCreate {
    /// The new installation's ID, minted fresh by the storage kernel (never a request field).
    pub install: InstallationId,
    pub release_digest: [u8; 32],
    /// 1..=26 subscribable hook codes, strictly increasing.
    pub allowed_hooks: Vec<u32>,
    /// The staged release's schema digest (S2.7 task 3 slice 2): its admitted descriptor's `schema_digest`, or
    /// all-zero for a configless release. Every binding of the installation pins it.
    pub schema_digest: [u8; 32],
}

/// The route's idempotency binding and owner-check input as the agent filled them (SEAM-17 §3.2.1 fields 4, 9, 14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstallationIdempotency {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    pub key_fingerprint: [u8; 8],
    pub binding_digest: [u8; 32],
    /// The committed operation, recorded with the outcome.
    pub operation: String,
    /// Unix ms, > 0.
    pub committed_unix_ms: i64,
    /// The Principal `0x04` state generation the session was verified at (≥ 1).
    pub principal_state_generation: u64,
}

/// The committed outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallationCreated {
    pub install: InstallationId,
    /// 1 on create.
    pub generation: u64,
    /// The T2 event's position (partition 0, its seq); on a replay the first commit's.
    pub audit_seq: u64,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

fn concealed() -> MdError {
    NvStxError::builder(err::ERR_CONCEALED_NOT_FOUND).build()
}

fn malformed(why: &'static str) -> MdError {
    MdError::from(nv_stx_metadata::error::MdCodecError::ValueMalformed(why))
}

/// Creates `req` for the scope's tenant (module docs), or answers the first outcome of a replay. `audit` builds the
/// encoded SEAM-18 event of the installation as created, and its 16-byte event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `InstallationAdmin` scope whose actor is `idem.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails; `ERR_IDEMPOTENCY_KEY_REUSED`; `EXT_PROVIDER_MISSING`.
/// - `TEL_AUDIT_RESERVE_FULL` and the append's other refusals (`audit_t2::append_admin_audit`).
/// - `MD_VALUE_MALFORMED` (the record or the audit closure), `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT`, the store's class.
pub async fn create_tenant_installation<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: &InstallationCreate,
    idem: &InstallationIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    audit: F,
) -> Result<InstallationCreated, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    F: FnOnce(&TenantInstallation) -> Result<(Vec<u8>, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor
    if scope.purpose() != ScopePurpose::InstallationAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    if idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage(&mut txn, scope, req, idem, staging, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// The owner check (module docs): `Ok` only for the tenant's Active root, Active at the session's generation.
async fn owner_check<T: GuardedTxn + Send>(
    txn: &mut T,
    scope: &MetadataScope,
    idem: &InstallationIdempotency,
) -> Result<(), MdError> {
    owner_check_as(
        txn,
        scope,
        idem.actor,
        idem.principal_state_generation,
        true,
    )
    .await
}

/// [`owner_check`] for `actor` at `principal_state_generation` (the reads have no idempotency binding). `locked`: the
/// create's locking reads; a get or list reads plainly, in the transaction's one snapshot (nv-stx5's condition C3).
/// (S4.19 task 1) The tenant reads ([`crate::tenants`]) run it too, under their `LimitsAdmin` scope.
pub(crate) async fn owner_check_as<T: GuardedTxn + Send>(
    txn: &mut T,
    scope: &MetadataScope,
    actor_id: PrincipalId,
    principal_state_generation: u64,
    locked: bool,
) -> Result<(), MdError> {
    let tenant = scope
        .tenant_id()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // a stored row that fails its read is answered as the refusal, never as a code that tells the cases apart
    let fault = |e: MdError| {
        if crate::plugin_binding::record_fault(&e) {
            concealed()
        } else {
            e
        }
    };
    // SEAM-14 INV-AUZ-62: (nv-stx7) a write's locked reads, so a concurrent root transfer or suspension conflicts with
    // its commit; a read commits nothing, so it reads in its snapshot and locks nothing
    let tk = TenantRecordKey { tenant };
    let pk = PrincipalKey {
        home: Some(tenant),
        principal: actor_id,
    };
    let (t, p) = if locked {
        (
            txn.get_for_update::<TenantRecord>(&tk)
                .await
                .map_err(fault)?,
            txn.get_for_update::<PrincipalRecord>(&pk)
                .await
                .map_err(fault)?,
        )
    } else {
        (
            txn.get::<TenantRecord>(&tk).await.map_err(fault)?,
            txn.get::<PrincipalRecord>(&pk).await.map_err(fault)?,
        )
    };
    let actor = actor_id.as_bytes().as_slice();
    // SEAM-14 INV-AUZ-62: the Active tenant's root, Active at its session's generation, homed in that tenant
    let root = matches!((&t, &p), (Some(t), Some(p))
        if t.record.state == TENANT_ACTIVE
            && t.record.root_principal.as_slice() == actor
            && p.record.state == PRINCIPAL_ACTIVE
            && p.record.state_generation == principal_state_generation
            && p.record.principal_id.as_slice() == actor
            && p.record.home_tenant_id.as_slice() == tenant.as_bytes().as_slice());
    if root {
        Ok(())
    } else {
        tracing::info!(
            purpose = ?scope.purpose(),
            "tenant root check refused: the caller is not this tenant's active root"
        );
        Err(concealed())
    }
}

/// (S3.6 task 1) At most this many installations are listed; a tenant holding more is refused `MD_BOUND_EXCEEDED`,
/// never truncated and never paged (no continuation exists, so none can carry anything of another tenant).
pub const MAX_LISTED_INSTALLATIONS: u32 = 128;

/// (S3.6 task 1) A read's caller, as the agent filled SEAM-17 §3.2.1 fields 4 and 14, and the route's action.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallationReader<'a> {
    /// The dispatch's principal; equal to the scope's actor.
    pub actor: PrincipalId,
    /// The Principal `0x04` state generation the session was verified at (≥ 1).
    pub principal_state_generation: u64,
    /// The route's `ActionId` text: one of the tenant root's implicit reads (`nv_stx_auth::catalogue`).
    pub action: &'a str,
}

/// The read's scope and caller checks, before anything is read.
fn check_reader(scope: &MetadataScope, reader: &InstallationReader<'_>) -> Result<(), MdError> {
    // SEAM-03 INV-MD-02: only the grant's scope, naming the dispatch's actor
    if scope.purpose() != ScopePurpose::InstallationAdmin
        || scope.tenant_id().is_none()
        || scope.profile_actor() != Some(&reader.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    if reader.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    Ok(())
}

/// What a read asks for.
#[derive(Clone, Copy)]
enum Ask {
    One(InstallationId),
    All,
}

/// `ask`'s rows under the transaction's scope: the one installation (absent: concealed), or every one of the tenant's
/// (more than [`MAX_LISTED_INSTALLATIONS`]: `MD_BOUND_EXCEEDED`).
async fn rows_of<T: GuardedTxn + Send>(
    txn: &mut T,
    ask: Ask,
) -> Result<Vec<TenantInstallation>, MdError> {
    match ask {
        Ask::One(install) => txn
            .get::<TenantInstallation>(&TenantInstallationKey { install })
            .await?
            .map(|v| vec![v.record])
            .ok_or_else(concealed),
        Ask::All => {
            // SEAM-03 INV-MD-07: the codec builds the range under the scope's own tenant; the store's gate confines it
            // to that prefix (`ScopeGate::scan_range`); one row past the cap is read to tell "exactly the cap" from more
            let rows = txn
                .scan(
                    &ScopedRange::<TenantInstallation>::family(),
                    MAX_LISTED_INSTALLATIONS.saturating_add(1),
                )
                .await?;
            if rows.len() > usize::try_from(MAX_LISTED_INSTALLATIONS).unwrap_or(usize::MAX) {
                tracing::warn!(
                    cap = MAX_LISTED_INSTALLATIONS,
                    "tenant installation list refused: the tenant holds more installations than one answer carries"
                );
                return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
            }
            Ok(rows.into_iter().map(|(_, v)| v.record).collect())
        }
    }
}

/// Runs `ask` and the owner check in one transaction that writes nothing and is rolled back, both in its one snapshot.
/// The owner check's refusal wins over whatever the read answered, and both always run, so a caller who is not the root
/// takes the same path as the root asking for an absent row (nv-stx7's condition 1).
async fn read_as_root<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &InstallationReader<'_>,
    ask: Ask,
) -> Result<Vec<TenantInstallation>, MdError>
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
    let owner = owner_check_as(
        &mut txn,
        scope,
        reader.actor,
        reader.principal_state_generation,
        false,
    )
    .await;
    let got = rows_of(&mut txn, ask).await;
    // a read commits nothing
    if let Err(e) = txn.rollback().await {
        tracing::warn!(code = %e.code(), "tenant installation read: rollback failed");
    }
    match owner {
        Ok(()) if holds => got,
        Ok(()) => {
            tracing::info!("tenant installation read refused: the action is not the root's");
            Err(concealed())
        }
        Err(e) => Err(e),
    }
}

/// (S3.6 task 1) One installation of the scope's tenant, for that tenant's Active root at the session's generation.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not an `InstallationAdmin` scope of one tenant naming `reader.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, the action is not the root's, or no such installation exists
///   under the scope's tenant (another tenant's ID is absent here: its key is built under this tenant's header).
/// - `MD_VALUE_MALFORMED` and the store's class for a stored row that does not read.
pub async fn read_tenant_installation<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &InstallationReader<'_>,
    install: InstallationId,
) -> Result<TenantInstallation, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    read_as_root(authority, scope, reader, Ask::One(install))
        .await?
        .pop()
        .ok_or_else(concealed)
}

/// (S3.6 task 1) Every installation of the scope's tenant in key (installation ID) order, for that tenant's Active root
/// at the session's generation: one range read of the tenant's own `0x07` prefix (the store's gate confines it), at
/// most [`MAX_LISTED_INSTALLATIONS`].
///
/// # Errors
/// As [`read_tenant_installation`], and `MD_BOUND_EXCEEDED` when the tenant holds more than
/// [`MAX_LISTED_INSTALLATIONS`] (never a truncated list).
pub async fn list_tenant_installations<A>(
    authority: &A,
    scope: &MetadataScope,
    reader: &InstallationReader<'_>,
) -> Result<Vec<TenantInstallation>, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
{
    read_as_root(authority, scope, reader, Ask::All).await
}

async fn stage<T: GuardedTxn + Send, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: &InstallationCreate,
    idem: &InstallationIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    audit: F,
) -> Result<InstallationCreated, MdError>
where
    F: FnOnce(&TenantInstallation) -> Result<(Vec<u8>, [u8; 16]), MdError> + Send,
{
    owner_check(txn, scope, idem).await?;
    let key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Some(install), Ok(audit_event_id)) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .ok()
                .and_then(|b| InstallationId::from_bytes(b).ok()),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        ) else {
            return Err(malformed(
                "idempotency record names no created installation",
            ));
        };
        return Ok(InstallationCreated {
            install,
            generation: 1,
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        });
    }
    // Rule (SEAM-16 INV-EXT-18): only the release this node has staged; a digest is the only reference (nv-stx3's (e))
    if !staging.staged_here(&req.release_digest) {
        tracing::info!(
            "tenant installation create refused: the release is not staged on this node"
        );
        return Err(NvStxError::builder(ext::EXT_PROVIDER_MISSING).build());
    }
    let install = TenantInstallation {
        install_id: req.install.as_bytes().to_vec(),
        generation: 1,
        release_digest: req.release_digest.to_vec(),
        // (nv-stx3's (d)) the staged release's schema digest as the caller admitted it; all-zero when configless
        schema_digest: req.schema_digest.to_vec(),
        allowed_hooks: req.allowed_hooks.clone(),
        desired_state: DesiredState::Enabled as u32,
        effective_state: EffectiveState::Pending as u32,
        revocation_floor: 0,
    };
    // SEAM-03 INV-MD-38: inserted, never over another (the record's own checks run in the codec)
    txn.put_if_revision(
        &TenantInstallationKey {
            install: req.install,
        },
        &install,
        None,
    )?;
    // SEAM-18 INV-TEL-02: (nv-stx3's T2 ruling) the event commits with the installation or not at all; a reserve floor
    // refuses the whole transaction
    let (event, audit_event_id) = audit(&install)?;
    let AdminAuditPosition { seq, .. } =
        append_admin_audit(txn, scope, AdminAuditDraft::new(event)).await?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, same transaction, insert-if-absent, naming the installation
    txn.put_if_revision(
        &key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 201,
            etag_revision: Some(1),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: 0,
            // the T2 stream has no outbox position: the event's seq is its position
            audit_commit_order: seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.install.as_bytes().to_vec(),
            answer: Vec::new(),
        }),
        None,
    )?;
    Ok(InstallationCreated {
        install: req.install,
        generation: 1,
        audit_seq: seq,
        audit_event_id,
        replayed: false,
    })
}

/// The tenant root's change of one installation's desired state (S2.7 task 3 lend; SEAM-16 §3.7.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InstallationVerb {
    /// Desired `Enabled`: effective `Active` when the release is staged here, else `Pending`.
    Enable,
    /// Desired `Disabled`, effective `Disabled`.
    Disable,
}

/// The change request: the installation (from the route's path) and the verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallationChange {
    pub install: InstallationId,
    pub verb: InstallationVerb,
}

/// What the audit closure of a change is given: the installation as it stands after (its new generation, or the
/// unchanged row) and its desired state before.
pub struct InstallationChangeAudit<'a> {
    pub installation: &'a TenantInstallation,
    pub old_desired: DesiredState,
}

/// A change's committed outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InstallationChanged {
    pub install: InstallationId,
    /// The installation's generation after: one above the current one when it changed, else the current one; on a
    /// replay, the first commit's.
    pub generation: u64,
    /// `true`: a new generation was written.
    pub changed: bool,
    /// The T2 event's position (partition 0, its seq); on a replay the first commit's.
    pub audit_seq: u64,
    pub audit_event_id: [u8; 16],
    /// `true`: a replay of a committed request under the same key and digest; nothing was written now.
    pub replayed: bool,
}

/// `current`'s next generation for `verb`, or `None` when `current` already is there (module docs). `staged`: the
/// installation's release is staged on this node.
///
/// # Errors
/// - `MGT_FIELD_INVALID`: an enable of an installation with a revocation floor.
/// - `MD_VALUE_MALFORMED`: the generation is exhausted.
pub fn next_installation(
    current: &TenantInstallation,
    verb: InstallationVerb,
    staged: bool,
) -> Result<Option<TenantInstallation>, MdError> {
    let (desired, effective) = match verb {
        InstallationVerb::Enable => {
            // SEAM-16 INV-EXT-13: (SEAM-17 INV-MGT-51) a revoked installation is never revived by an enable; refused
            // before the no-op, so a revoked installation that still reads Enabled is refused too
            if current.revocation_floor != 0 {
                tracing::info!("tenant installation enable refused: the installation is revoked");
                return Err(NvStxError::builder(nv_stx_errors::mgt::MGT_FIELD_INVALID).build());
            }
            // DEV-1 reconciler (S3.6 replaces it): Active only when the pinned release is staged on this node
            let effective = if staged {
                EffectiveState::Active
            } else {
                EffectiveState::Pending
            };
            (DesiredState::Enabled, effective)
        }
        // SEAM-16 INV-EXT-12: a disable needs no release, staging or worker
        InstallationVerb::Disable => (DesiredState::Disabled, EffectiveState::Disabled),
    };
    let same_effective = match verb {
        InstallationVerb::Enable => current.effective_state == effective as u32,
        // a disabled installation stays as it is, whatever its summary reads
        InstallationVerb::Disable => true,
    };
    if current.desired_state == desired as u32 && same_effective {
        return Ok(None);
    }
    let generation = current
        .generation
        .checked_add(1)
        .ok_or_else(|| malformed("the installation generation is exhausted"))?;
    Ok(Some(TenantInstallation {
        generation,
        desired_state: desired as u32,
        effective_state: effective as u32,
        ..current.clone()
    }))
}

/// Enables or disables `req.install` of the scope's tenant (module docs), or answers the first outcome of a replay.
/// `audit` builds the encoded SEAM-18 event of the change, and its 16-byte event ID.
///
/// # Errors
/// - `MD_SCOPE_VIOLATION`: not a self-marked `InstallationAdmin` scope whose actor is `idem.actor`.
/// - `ERR_MALFORMED_MESSAGE`: `principal_state_generation` is 0.
/// - `ERR_CONCEALED_NOT_FOUND`: the owner check fails, or the tenant has no such installation (absent or unreadable).
/// - `ERR_IDEMPOTENCY_KEY_REUSED`; (enable) `MGT_FIELD_INVALID` from [`next_installation`]; nothing is written.
/// - `TEL_AUDIT_RESERVE_FULL` and the append's other refusals (`audit_t2::append_admin_audit`).
/// - `MD_VALUE_MALFORMED` (the audit closure, an exhausted generation), `MD_CONFLICT`, `MD_AMBIGUOUS_COMMIT`, the
///   store's class.
pub async fn change_tenant_installation<A, F>(
    authority: &A,
    scope: &MetadataScope,
    req: InstallationChange,
    idem: &InstallationIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    audit: F,
) -> Result<InstallationChanged, MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: Send,
    F: FnOnce(&InstallationChangeAudit<'_>) -> Result<(Vec<u8>, [u8; 16]), MdError> + Send,
{
    // SEAM-03 INV-MD-02: only the grant's scope, with its own reconcile identity and the dispatch's actor
    if scope.purpose() != ScopePurpose::InstallationAdmin
        || scope.self_marked_commit().is_none()
        || scope.profile_actor() != Some(&idem.actor)
    {
        return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
    }
    if idem.principal_state_generation == 0 {
        return Err(NvStxError::builder(err::ERR_MALFORMED_MESSAGE).build());
    }
    let mut txn = authority
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    match stage_change(&mut txn, scope, req, idem, staging, audit).await {
        // the commit is self-marked (the scope's CommitId): no marker row
        Ok(c) if !c.replayed => txn.commit(None).await.map(|_| c),
        Ok(c) => {
            let _ = txn.rollback().await;
            Ok(c)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

async fn stage_change<T: GuardedTxn + Send, F>(
    txn: &mut T,
    scope: &MetadataScope,
    req: InstallationChange,
    idem: &InstallationIdempotency,
    staging: &(impl ReleaseStaging + ?Sized),
    audit: F,
) -> Result<InstallationChanged, MdError>
where
    F: FnOnce(&InstallationChangeAudit<'_>) -> Result<(Vec<u8>, [u8; 16]), MdError> + Send,
{
    let op = match req.verb {
        InstallationVerb::Enable => "enable",
        InstallationVerb::Disable => "disable",
    };
    // SEAM-14 INV-AUZ-62: the tenant root only, first, before the installation is read
    owner_check(txn, scope, idem).await?;
    let key = AdminIdempotencyKey {
        actor_id: *idem.actor.as_bytes(),
        idem_key: idem_key_of(&idem.key_fingerprint),
    };
    // SEAM-20 INV-ERR-24: a key already used answers its first outcome, or refuses a changed request (the binding
    // digest covers the operation and the path, so a create's key never answers an enable)
    if let Some(prior) = txn.get::<AdminIdempotencyRecord>(&key).await? {
        let r = prior.record.0;
        if r.binding_digest.as_slice() != idem.binding_digest {
            return Err(NvStxError::builder(err::ERR_IDEMPOTENCY_KEY_REUSED).build());
        }
        let (Some(install), Some(generation), Ok(audit_event_id)) = (
            <[u8; 16]>::try_from(r.resource_id.as_slice())
                .ok()
                .and_then(|b| InstallationId::from_bytes(b).ok()),
            r.etag_revision.filter(|g| *g >= 1),
            <[u8; 16]>::try_from(r.audit_event_id.as_slice()),
        ) else {
            return Err(malformed(
                "idempotency record names no installation and generation",
            ));
        };
        return Ok(InstallationChanged {
            install,
            generation,
            changed: false,
            audit_seq: r.audit_commit_order,
            audit_event_id,
            replayed: true,
        });
    }
    let fault = |e: MdError| {
        if crate::plugin_binding::record_fault(&e) {
            concealed()
        } else {
            e
        }
    };
    let ik = TenantInstallationKey {
        install: req.install,
    };
    // SEAM-03 INV-MD-02: the one row of the scope's own tenant, locked: a concurrent change conflicts with this commit
    let Some(current) = txn
        .get_for_update::<TenantInstallation>(&ik)
        .await
        .map_err(fault)?
    else {
        tracing::info!(
            op,
            "tenant installation change refused: no such installation"
        );
        return Err(concealed());
    };
    let release = current
        .record
        .release()
        .ok_or_else(|| malformed("tenant installation release_digest is not 32 bytes"))?;
    let old_desired =
        DesiredState::try_from(i32::try_from(current.record.desired_state).unwrap_or(-1))
            .map_err(|_| malformed("tenant installation desired_state is malformed"))?;
    let next = next_installation(&current.record, req.verb, staging.staged_here(&release))?;
    let changed = next.is_some();
    let after = match next {
        None => current.record,
        Some(n) => {
            // SEAM-03 INV-MD-02: replaced only by compare-and-set at the revision read above
            txn.put_if_revision(&ik, &n, Some(current.revision))?;
            n
        }
    };
    // SEAM-18 INV-TEL-02: the change's T2 event commits with it or not at all, a request that changed nothing too
    let (event, audit_event_id) = audit(&InstallationChangeAudit {
        installation: &after,
        old_desired,
    })?;
    let AdminAuditPosition { seq, .. } =
        append_admin_audit(txn, scope, AdminAuditDraft::new(event)).await?;
    let commit = scope
        .self_marked_commit()
        .ok_or_else(|| NvStxError::builder(md::MD_SCOPE_VIOLATION).build())?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, same transaction, insert-if-absent
    txn.put_if_revision(
        &key,
        &AdminIdempotencyRecord(IdempotencyRecord {
            actor_id: idem.actor.as_bytes().to_vec(),
            key_fingerprint: idem.key_fingerprint.to_vec(),
            binding_digest: idem.binding_digest.to_vec(),
            operation: idem.operation.clone(),
            status: 200,
            etag_revision: Some(after.generation),
            commit_id: commit.as_bytes().to_vec(),
            audit_event_id: audit_event_id.to_vec(),
            audit_partition: 0,
            // the T2 stream has no outbox position: the event's seq is its position
            audit_commit_order: seq,
            committed_unix_ms: idem.committed_unix_ms,
            resource_id: req.install.as_bytes().to_vec(),
            // a single-phase route: no stored answer body, a replay rebuilds it from the row
            answer: Vec::new(),
        }),
        None,
    )?;
    tracing::info!(
        op,
        changed,
        generation = after.generation,
        audit.seq = seq,
        "tenant installation change staged"
    );
    Ok(InstallationChanged {
        install: req.install,
        generation: after.generation,
        changed,
        audit_seq: seq,
        audit_event_id,
        replayed: false,
    })
}

// the tests run over bucket_admin_tests' in-memory store (`bucket_admin_tests.rs`, module `tenant_installation`)
