//! S4.18 B3a (the B3a notes D1 and D2): what storage's `repository.get` (0x0102) handler reads before the kernel's
//! backup read mint, in **one** snapshot through the same [`PolicyStateStore`] port and value path `ReadPolicyState`
//! and the broker search use. Read-only; not an adapter operation, so INV-MD-34's closed set is unchanged.
//!
//! In this order, each refusal before any later read:
//! 1. **The namespace.** Its [`GuardStandIns::namespace_authority`] stand-in; none (a product build's `NoStandIns`) is
//!    `AUZ_DEPENDENCY_UNAVAILABLE`, fail closed (D2), never a default.
//! 2. **The Destination.** The `0x0E` row of `dest_id` under the scope's own key, the cp-005 provider's, purpose E-11;
//!    absent (another namespace's `dest_id` is simply not under this key), or held by anyone else: concealed.
//! 3. **The policy (D1).** A bounded scan, at most [`MAX_POLICY_SCAN`] rows, of the namespace's BackupPolicy `0xB0`
//!    kind `0x01` rows for one naming both `dest_id` and `repository_id`; none: concealed. Every row passes the §3.5
//!    owner check, and one that does not decode fails the read closed.
//! 4. **The owner (#2308; nv-stx7 R1).** The tenant's TenantRecord `0x01` is Active with this principal as its root,
//!    and its Principal `0x04` row is Active at exactly the session's verified state generation, homed in the tenant;
//!    anything else, a record fault included, is concealed (nv-stx3: a non-owner reads like an absent policy).
//! 5. **The target.** The caller turns the Destination row into its bucket name and the full object key (it decodes
//!    the SEAM-24 profile, which MD never parses); `None` (not a development loopback, a key outside the root) is
//!    concealed. The bucket by name, Active, with its policy state; absent: concealed.
//! 6. **The decision (nv-stx7 R2, R3, R4).** The principal's mirror facts (Active, homed in the tenant), the tenant
//!    mirror, the namespace's selected evaluator and `s3:GetObject` on the exact bucket and key over the snapshot's
//!    R4 guard set `NsPolicy{0}`, `PrincipalMirror(p)`, `TenantMirror`, `BucketPolicy(b)`. A missing tenant mirror or
//!    an evaluator that is not admitted or gives no decision is `AUZ_DEPENDENCY_UNAVAILABLE`; the decision itself,
//!    deny included, is the caller's to accept (the kernel's `accept_owner_read_decision`).
//!
//! [`read_backup_policy`] is storage's `metadata.backup_policy.get` (nv-stx's CP-005 verify-ids ruling (A)): the same
//! port, owner check and Destination rule over one policy row, read-only. Step 3 above runs again at every read, so a
//! policy deleted after the get is refused at the read (ruling condition 4).

use core::num::NonZeroU64;
use core::str::FromStr as _;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::{
    AuthzDecision, AuthzRequest, AuthzTarget, PolicySnapshot as AuthzSnapshot, choose_evaluator,
    resolve_evaluator,
};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::{
    BackupPolicyKey, BackupStateKey, BucketNameKey, CheckpointKey, DestinationKey,
    FAMILY_BACKUP_RECORD, FAMILY_PRINCIPAL, FAMILY_TENANT_RECORD, ImportRecordKey, MdError,
    NamespaceKey as _, RestoreRecordKey,
};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::lb_adapter::NamespaceAuthorityView;
use nv_stx_metadata::records::backup_import::ImportRecord;
use nv_stx_metadata::records::backup_policy::BackupPolicy;
use nv_stx_metadata::records::backup_state::{BackupState, Checkpoint};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::destination::{Destination, OWNER_PROVIDER, PURPOSE_E11_BACKUP};
use nv_stx_metadata::records::restore::RestoreRecord;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_types::context::BucketContext;
use nv_stx_types::id::{
    BackupPolicyId, CheckpointId, ImportId, PrincipalId, RepositoryId, RestoreId,
};
use nv_stx_types::name::{BucketName, ObjectKey};
use nv_stx_types::principal::PrincipalHome;
use nv_stx_types::{Cbe as _, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::{
    AuthzProviders, GuardStandIns, MembershipFact, PolicySnapshot, PolicyStateStore, error,
    read_bucket, read_record, stored_facts,
};

/// Most BackupPolicy `0xB0` kind `0x01` rows one read examines for the one naming the repository (D1).
pub const MAX_POLICY_SCAN: u32 = 64;
/// The BackupPolicy kind within family `0xB0` (SEAM-03 §3.4; SEAM-24 §3.3).
const BACKUP_KIND_POLICY: u8 = 0x01;
/// The provider that holds every backup Destination (SEAM-24 §3.9).
const BACKUP_PROVIDER: &str = crate::backup_policy::BACKUP_PROVIDER;
/// The read's one action (nv-stx7 R5: GetObject, Read only).
const ACTION_GET_OBJECT: &str = "s3:GetObject";

/// What one repository read names: the pinned namespace, the verified owner and the session's state generation, the
/// Destination and the repository.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BackupReadAsk {
    /// The verify dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The Destination `0x0E` row's ID.
    pub dest_id: [u8; 16],
    /// The repository a BackupPolicy row of the namespace must name.
    pub repository: RepositoryId,
}

/// Everything the kernel's acceptance and mint take, from the one snapshot.
#[derive(Clone, Debug)]
pub struct BackupReadView {
    /// The namespace's view at NsPolicy stripe 0's generation (the live view's namespace).
    pub namespace: NamespaceAuthorityView,
    /// The Destination's bucket, Active, of this namespace (the live view's bucket).
    pub bucket: BucketContext,
    /// The full object key the decision is for.
    pub key: ObjectKey,
    /// The R4 guard pairs as read.
    pub guards: PolicyGuardSet,
    /// The evaluator's decision on `s3:GetObject` of `key` (an allow or a deny; the caller accepts it or refuses).
    pub decision: AuthzDecision,
}

fn code(c: ErrorCode) -> MdError {
    error(c)
}

/// Whether a read failed on the record itself rather than the store (the owner check reads such a fault as "not the
/// owner", concealed; nv-stx7's ruling C of the profile update).
fn record_fault(e: &MdError) -> bool {
    [
        md::MD_VALUE_MALFORMED,
        md::MD_OWNERSHIP_MISMATCH,
        md::MD_UNKNOWN_REQUIRED_CAPABILITY,
        md::MD_SCHEMA_TOO_NEW,
        md::MD_KEY_MALFORMED,
    ]
    .contains(&e.code())
}

/// Step 4: whether `principal` is the tenant's Active root, Active at the verified state generation
/// `principal_state_generation` and homed in the tenant of `scope`, read in this snapshot.
async fn is_owner<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    principal: PrincipalId,
    principal_state_generation: u64,
) -> Result<bool, MdError> {
    let tenant = scope.tenant;
    let admin = AdminScope::Tenant(*tenant.as_bytes());
    // SEAM-03 INV-MD-02: the tenant comes from the pinned chain, never the request body; two exact keys only
    let tenant_key = KeyBuf::administrative(admin, FAMILY_TENANT_RECORD)?.finish()?;
    let mut principal_key = KeyBuf::administrative(admin, FAMILY_PRINCIPAL)?;
    principal_key.id(principal.as_bytes())?;
    let principal_key = principal_key.finish()?;
    let t = match read_record::<TenantRecord, _>(snap, tenant_key).await {
        Ok(t) => t,
        Err(e) if record_fault(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    let p = match read_record::<PrincipalRecord, _>(snap, principal_key).await {
        Ok(p) => p,
        Err(e) if record_fault(&e) => return Ok(false),
        Err(e) => return Err(e),
    };
    let actor = principal.as_bytes().as_slice();
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: the #2308 owner check, read-only: the Active tenant's root, Active at the
    // generation its session was verified at, homed in that tenant; nothing else
    Ok(matches!((&t, &p), (Some(t), Some(p))
        if t.state == TENANT_ACTIVE
            && t.root_principal.as_slice() == actor
            && p.state == PRINCIPAL_ACTIVE
            && p.state_generation == principal_state_generation
            && p.principal_id.as_slice() == actor
            && p.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()))
}

/// Step 3: whether a BackupPolicy row of the namespace names both `dest_id` and the repository.
async fn policy_names<P: PolicySnapshot>(
    snap: &mut P,
    ask: &BackupReadAsk,
) -> Result<bool, MdError> {
    let mut start = KeyBuf::namespace(
        ask.scope.tenant.as_bytes(),
        ask.scope.namespace.as_bytes(),
        FAMILY_BACKUP_RECORD,
    )?;
    start.u8(BACKUP_KIND_POLICY);
    let start = start.finish()?;
    let mut end = start.clone();
    if let Some(last) = end.last_mut() {
        *last = BACKUP_KIND_POLICY + 1;
    }
    // SEAM-03 INV-MD-07: a bounded scan inside the namespace's own family header
    let rows = snap.scan(start, end, MAX_POLICY_SCAN).await?;
    let repository = ask.repository.as_bytes().as_slice();
    for (k, v) in &rows {
        // SEAM-03 INV-MD-05: every row passes the §3.5 owner check before a field is used; one that does not fails closed
        let p = crate::authority::decode_record::<BackupPolicy>(k, v)?.record;
        // SEAM-24 INV-BAK-07: the repository is this namespace's own, named by its policy with this destination
        if p.dest_id.as_slice() == ask.dest_id.as_slice()
            && p.repository_id.as_slice() == repository
        {
            return Ok(true);
        }
    }
    if rows.len() >= MAX_POLICY_SCAN as usize {
        tracing::warn!(
            scanned = rows.len(),
            "md.broker: backup read: no policy names the repository within the scan bound; concealed"
        );
    }
    Ok(false)
}

/// Reads [`BackupReadView`] for `ask` in one snapshot (module docs). `target` turns the Destination row into its bucket
/// name and the full object key (`None`: concealed); `providers` are the host's admitted authorization providers.
/// `Ok(None)` is the one concealed answer.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in, no tenant mirror, or an evaluator not admitted or giving no
/// decision; `MD_VALUE_MALFORMED` for a malformed row or selection; the store's failure class (`MD_QUORUM_UNAVAILABLE`
/// on quorum loss).
pub async fn read_backup_target<S, G, F>(
    store: &S,
    stand_ins: &G,
    providers: Option<&AuthzProviders>,
    ask: &BackupReadAsk,
    target: F,
) -> Result<Option<BackupReadView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    F: FnOnce(&Destination) -> Option<(BucketName, ObjectKey)>,
{
    let source = ImportSourceAsk {
        scope: ask.scope,
        principal: ask.principal,
        principal_state_generation: ask.principal_state_generation,
        dest_id: ask.dest_id,
    };
    read_source(store, stand_ins, providers, &source, Some(ask), target).await
}

/// What one import's package read names (S4.18 T5-2): the pinned destination namespace, the verified requester and
/// the session's state generation, and the Destination `0x0E` row of THIS namespace the package is read through.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportSourceAsk {
    /// The import dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The Destination `0x0E` row's ID.
    pub dest_id: [u8; 16],
}

/// Reads [`BackupReadView`] for one import's package read (S4.18 T5-2; nv-stx5's SEAM-24 ruling (ii), nv-stx7's SEAM-14
/// OK): [`read_backup_target`]'s steps 1, 2, 4, 5 and 6 in one snapshot, without step 3 (an import names no
/// repository). The Destination is still this namespace's cp-005 E-11 row, the caller still the tenant's Active root,
/// the bucket Active and the decision the owner's `s3:GetObject` of the exact key over the R4 guards. `target` turns the
/// Destination row into its bucket name and the package key (`None`: concealed). `Ok(None)` is the one concealed answer.
///
/// # Errors
/// As [`read_backup_target`].
pub async fn read_import_source<S, G, F>(
    store: &S,
    stand_ins: &G,
    providers: Option<&AuthzProviders>,
    ask: &ImportSourceAsk,
    target: F,
) -> Result<Option<BackupReadView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    F: FnOnce(&Destination) -> Option<(BucketName, ObjectKey)>,
{
    read_source(store, stand_ins, providers, ask, None, target).await
}

/// The module docs' steps over `ask`; step 3 (the policy naming the repository) only for `repository`'s ask.
async fn read_source<S, G, F>(
    store: &S,
    stand_ins: &G,
    providers: Option<&AuthzProviders>,
    ask: &ImportSourceAsk,
    repository: Option<&BackupReadAsk>,
    target: F,
) -> Result<Option<BackupReadView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    F: FnOnce(&Destination) -> Option<(BucketName, ObjectKey)>,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    let Some(stand_in) = stand_ins.namespace_authority(scope) else {
        tracing::warn!("md.broker: backup read: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let mut snap = store.snapshot().await?;
    // SEAM-03 INV-MD-05: another namespace's dest_id is not under this key; the same answer as none
    let dest_key = DestinationKey {
        dest_id: ask.dest_id,
    }
    .encode_in(scope)?;
    let Some(dest) = read_record::<Destination, _>(&mut snap, dest_key).await? else {
        return Ok(None);
    };
    // the cp-005 provider's E-11 grant only (SEAM-24 §3.9)
    if dest.owner_kind != OWNER_PROVIDER
        || dest.owner_provider != BACKUP_PROVIDER
        || dest.purpose != PURPOSE_E11_BACKUP
        || dest.dest_id.as_slice() != ask.dest_id.as_slice()
    {
        return Ok(None);
    }
    if let Some(r) = repository
        && !policy_names(&mut snap, r).await?
    {
        return Ok(None);
    }
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: backup read: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    let Some((bucket_name, key)) = target(&dest) else {
        return Ok(None);
    };
    let name = bucket_name.as_str().as_bytes();
    let name_key = BucketNameKey {
        name: name.to_vec(),
    }
    .encode_in(scope)?;
    let Some((bucket, policy, _versioning, _folders)) =
        read_bucket(&mut snap, scope, name, name_key).await?
    else {
        return Ok(None);
    };
    let bucket_id = bucket.context.bucket;
    // the namespace view and the Active bucket context, by exec_reads' own rules, in this snapshot
    let facts = super::exec_reads::facts_in(&mut snap, stand_ins, scope, Some(bucket_id)).await?;
    let (Some(view), Some(bucket_ctx)) = (facts.namespace, facts.bucket) else {
        return Ok(None);
    };
    // SEAM-14 INV-AUZ-13: the owner acts here only as an Active member, homed in this tenant
    let principal = ask.principal;
    let member = match stored_facts(&mut snap, scope, &principal).await {
        Ok(Some(f)) => Some(f),
        Ok(None) => stand_ins.principal_facts(scope, &principal),
        Err(e) if record_fault(&e) => None,
        Err(e) => return Err(e),
    };
    let Some(member) = member.filter(|f| {
        f.facts.membership == MembershipFact::Active
            && matches!(f.facts.home, PrincipalHome::Tenant(t) if t == scope.tenant)
    }) else {
        return Ok(None);
    };
    // nv-stx7's R3 (SEAM-14): a guard the decision needs that cannot be read fails closed, never a guess
    let Some(tenant_mirror) = stand_ins.tenant_mirror(scope) else {
        tracing::warn!("md.broker: backup read: no tenant mirror; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let stripe0 = NonZeroU64::new(view.policy_generation.get())
        .ok_or_else(|| code(md::MD_VALUE_MALFORMED))?;
    let choice = choose_evaluator(Some(&stand_in.authz_selection.to_cbe_vec()))
        .map_err(|_| code(md::MD_VALUE_MALFORMED))?;
    // SEAM-14 INV-AUZ-62: a selected provider with no admitted instance here denies (R3: dependency unavailable), never
    // owner-only
    let evaluator = resolve_evaluator(&choice, |p| providers.and_then(|admitted| admitted(p)))
        .map_err(|_| {
            tracing::warn!(
                "md.broker: backup read: the namespace's authorization provider is not admitted here"
            );
            code(auz::AUZ_DEPENDENCY_UNAVAILABLE)
        })?;
    let guards = PolicyGuardSet::new(vec![
        (PolicyGuardKey::NsPolicy { stripe: 0 }, stripe0),
        (
            PolicyGuardKey::PrincipalMirror { principal },
            member.mirror_generation,
        ),
        (PolicyGuardKey::TenantMirror, tenant_mirror),
        (
            PolicyGuardKey::BucketPolicy { bucket: bucket_id },
            policy.generation,
        ),
    ])
    .map_err(|_| code(err::ERR_INTERNAL))?;
    let snapshot = AuthzSnapshot {
        scope: *scope,
        bucket: Some(bucket_id),
        policy_generation: view.policy_generation,
        bucket_owner: Some(bucket.owner),
        namespace_owner: stand_ins.namespace_owner(scope),
        bucket_policy: Some((policy.generation.get(), policy.document.unwrap_or_default())),
        // SEAM-14 INV-AUZ-62: membership only for this principal, confirmed in this snapshot
        namespace_member: Some(principal),
        guards: guards.clone(),
        // S4.7 slice 3: role bindings grant only the bucket limits so far, never the owner's object read (R2)
        role_grants: None,
    };
    let action = ActionId::from_str(ACTION_GET_OBJECT).map_err(|_| code(err::ERR_INTERNAL))?;
    // nv-stx7's R2 (SEAM-14): the owner's GetObject on the exact bucket and key, through the namespace's evaluator
    let decision = evaluator
        .evaluate(
            &AuthzRequest {
                scope: *scope,
                principal,
                action,
                target: AuthzTarget::Object(bucket_id, key.clone()),
            },
            &snapshot,
        )
        .map_err(|_| code(auz::AUZ_DEPENDENCY_UNAVAILABLE))?;
    Ok(Some(BackupReadView {
        namespace: view,
        bucket: bucket_ctx,
        key,
        guards,
        decision,
    }))
}

/// What one `metadata.backup_policy.get` names (S4.18 B3a, nv-stx's verify-ids ruling (A)): the pinned namespace, the
/// verified owner and the session's state generation, and the policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PolicyAsk {
    /// The verify dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The BackupPolicy `0xB0` kind `0x01` row's ID.
    pub policy: BackupPolicyId,
}

/// The policy's IDs and its Destination row, as one snapshot read them. The caller renders only the Destination's
/// public profile (it decodes the SEAM-24 profile bytes, which MD never parses).
#[derive(Clone, Debug)]
pub struct PolicyView {
    /// The Destination `0x0E` row the policy names.
    pub dest_id: [u8; 16],
    /// The policy's one repository.
    pub repository: RepositoryId,
    /// The Destination row (cp-005's, E-11, of this namespace).
    pub destination: Destination,
    /// (S4.18 T2-1d-3b) The policy's generation as read (the `BuildCheckpoint` request names it).
    pub generation: u64,
}

/// Reads the policy `ask.policy` of `ask.scope` for its owner in **one** snapshot (S4.18 B3a, nv-stx's verify-ids
/// ruling (A) conditions 1 and 2), read-only: the namespace stand-in (none: `AUZ_DEPENDENCY_UNAVAILABLE`, D2); the
/// #2308 owner check ([`is_owner`]); the BackupPolicy row under the scope's own key (another namespace's policy is not
/// under it); the Destination it names, cp-005's E-11 row of this namespace. `Ok(None)` is the one concealed answer for
/// every refusal: a missing policy, another namespace's, a non-owner, a stale session generation, a Destination missing
/// or held by anyone else.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a row that does not decode; the
/// store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss).
pub async fn read_backup_policy<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &PolicyAsk,
) -> Result<Option<PolicyView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: backup policy get: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-14 INV-AUZ-62: the owner check first, so a non-owner reads no row of the namespace (nv-stx3: concealed)
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: backup policy get: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    policy_in(&mut snap, scope, ask.policy).await
}

/// The owner-checked policy's [`PolicyView`] in `snap` ([`read_backup_policy`]'s rows after its owner check).
async fn policy_in<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    policy: BackupPolicyId,
) -> Result<Option<PolicyView>, MdError> {
    // SEAM-03 INV-MD-05: another namespace's policy is not under this key; the same answer as none
    let key = BackupPolicyKey { policy }.encode_in(scope)?;
    let Some(policy) = read_record::<BackupPolicy, _>(snap, key).await? else {
        return Ok(None);
    };
    let (Ok(dest_id), Ok(repository)) = (
        <[u8; 16]>::try_from(policy.dest_id.as_slice()),
        <[u8; 16]>::try_from(policy.repository_id.as_slice()),
    ) else {
        return Err(code(md::MD_VALUE_MALFORMED));
    };
    let repository =
        RepositoryId::from_bytes(repository).map_err(|_| code(md::MD_VALUE_MALFORMED))?;
    let dest_key = DestinationKey { dest_id }.encode_in(scope)?;
    let Some(destination) = read_record::<Destination, _>(snap, dest_key).await? else {
        return Ok(None);
    };
    // the cp-005 provider's E-11 grant only (SEAM-24 §3.9)
    if destination.owner_kind != OWNER_PROVIDER
        || destination.owner_provider != BACKUP_PROVIDER
        || destination.purpose != PURPOSE_E11_BACKUP
        || destination.dest_id.as_slice() != dest_id.as_slice()
    {
        return Ok(None);
    }
    Ok(Some(PolicyView {
        dest_id,
        repository,
        destination,
        generation: policy.generation,
    }))
}

/// What a restore's planning reads before any repository object (S4.18 T4-1c, `metadata.restore.create`): the
/// owner's policy and the sequence of its latest accepted checkpoint (`None`: nothing accepted yet).
#[derive(Clone, Debug)]
pub struct RestoreSourceView {
    /// The policy, as [`read_backup_policy`] reads it.
    pub policy: PolicyView,
    /// `BackupState.accepted.seq` of the policy's BackupState `0xB0` kind `0x03` row.
    pub accepted_seq: Option<u64>,
}

/// Reads the policy `ask.policy` of `ask.scope` for its owner and its latest accepted sequence in **one** snapshot,
/// read-only, by [`read_backup_policy`]'s rules (the namespace stand-in, the #2308 owner check first, the policy under
/// the scope's own key, cp-005's Destination), then the policy's BackupState row under the same key. `Ok(None)` is the
/// one concealed answer. The SEAM-14 condition (1) of the restore: the repository and the destination a restore reads
/// come only from here, never from the request.
///
/// # Errors
/// As [`read_backup_policy`]; `MD_VALUE_MALFORMED` for a BackupState row that does not decode.
pub async fn read_restore_source<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &PolicyAsk,
) -> Result<Option<RestoreSourceView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: restore source: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-14 INV-AUZ-62: the owner check first, so a non-owner reads no row of the namespace (concealed)
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: restore source: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    let Some(policy) = policy_in(&mut snap, scope, ask.policy).await? else {
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: the policy's own BackupState, under this namespace's key
    let key = BackupStateKey { policy: ask.policy }.encode_in(scope)?;
    let state = read_record::<BackupState, _>(&mut snap, key).await?;
    if state
        .as_ref()
        .is_some_and(|s| s.policy_id.as_slice() != ask.policy.as_bytes().as_slice())
    {
        return Err(code(md::MD_VALUE_MALFORMED));
    }
    Ok(Some(RestoreSourceView {
        policy,
        accepted_seq: state.and_then(|s| s.accepted).map(|a| a.seq),
    }))
}

/// What one checkpoint read names (S4.18 T2-1d-3b, `metadata.backup.get`): the pinned namespace, the verified owner and
/// the session's state generation, and the checkpoint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CheckpointAsk {
    /// The dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The Checkpoint `0xB0` kind `0x04` row's ID.
    pub checkpoint: CheckpointId,
}

/// Reads the checkpoint `ask.checkpoint` of `ask.scope` for its owner in **one** snapshot, read-only, by
/// [`read_backup_policy`]'s rules: the namespace stand-in (none: `AUZ_DEPENDENCY_UNAVAILABLE`, D2); the #2308 owner
/// check first ([`is_owner`]); the Checkpoint row under the scope's own key (another namespace's checkpoint is not
/// under it). `Ok(None)` is the one concealed answer: a missing checkpoint, another namespace's, a non-owner, a stale
/// session generation.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a row that does not decode; the
/// store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss).
pub async fn read_backup_checkpoint<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &CheckpointAsk,
) -> Result<Option<Checkpoint>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: backup checkpoint get: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-14 INV-AUZ-62: the owner check first, so a non-owner reads no row of the namespace (concealed)
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: backup checkpoint get: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    // SEAM-03 INV-MD-05: another namespace's checkpoint is not under this key; the same answer as none
    let key = CheckpointKey {
        checkpoint: ask.checkpoint,
    }
    .encode_in(scope)?;
    let Some(c) = read_record::<Checkpoint, _>(&mut snap, key).await? else {
        return Ok(None);
    };
    if c.checkpoint_id.as_slice() != ask.checkpoint.as_bytes().as_slice() {
        return Err(code(md::MD_VALUE_MALFORMED));
    }
    Ok(Some(c))
}

/// What one restore read names (S4.18 T4-1b, `metadata.restore.get`): the pinned namespace, the verified owner and the
/// session's state generation, and the restore.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreAsk {
    /// The dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The RestoreRecord `0xB0` kind `0x06` row's ID.
    pub restore: RestoreId,
}

/// Reads the restore `ask.restore` of `ask.scope` for its owner in **one** snapshot, read-only, by
/// [`read_backup_checkpoint`]'s rules: the namespace stand-in (none: `AUZ_DEPENDENCY_UNAVAILABLE`, D2); the #2308 owner
/// check first ([`is_owner`]); the RestoreRecord row under the scope's own key (another namespace's or tenant's
/// restore is not under it). `Ok(None)` is the one concealed answer: a missing restore, another namespace's, a
/// non-owner, a stale session generation. The record carries the trust anchor's DER; the caller's view shows only its
/// fingerprint (nv-stx3's condition (d)).
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a row that does not decode; the
/// store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss).
pub async fn read_restore<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &RestoreAsk,
) -> Result<Option<RestoreRecord>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: restore get: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-14 INV-AUZ-62: the owner check first, so a non-owner reads no row of the namespace (concealed)
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: restore get: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    // SEAM-03 INV-MD-05: another namespace's restore is not under this key; the same answer as none
    let key = RestoreRecordKey {
        restore: ask.restore,
    }
    .encode_in(scope)?;
    let Some(r) = read_record::<RestoreRecord, _>(&mut snap, key).await? else {
        return Ok(None);
    };
    if r.restore_id.as_slice() != ask.restore.as_bytes().as_slice() {
        return Err(code(md::MD_VALUE_MALFORMED));
    }
    Ok(Some(r))
}

/// What one restart resume reads (S4.18 T4-3f-2b commit C; SEAM-14 owner nv-stx7's Q-S14-2 (2)): the restore's
/// namespace, the restore and its record's stored `requested_by`. No session exists: the generation is read, not given.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RestoreResumeAsk {
    /// The namespace whose open RestoreHead names the restore.
    pub scope: NamespaceScope,
    /// The RestoreRecord's `requested_by` (field 21).
    pub principal: PrincipalId,
    /// The RestoreRecord `0xB0` kind `0x06` row's ID.
    pub restore: RestoreId,
}

/// The current authority a restart resume is guarded by, read in one snapshot ([`read_restore_resume`]).
#[derive(Clone, Debug, PartialEq)]
pub struct RestoreResumeView {
    /// The principal's Principal `0x04` state generation now (the generation a live session would be verified at).
    pub state_generation: u64,
    /// Its namespace PrincipalMirror facts now: Active, homed in the scope's tenant.
    pub facts: nv_stx_metadata::lb_adapter::PrincipalFacts,
    /// The restore's record now.
    pub record: RestoreRecord,
}

/// Reads the current authority of `ask.principal` over `ask.restore` for a restart resume, in **one** snapshot,
/// read-only, exactly as a live request's checks would read it: the namespace stand-in (none:
/// `AUZ_DEPENDENCY_UNAVAILABLE`); the principal's Principal `0x04` row, Active, giving its current state generation;
/// the #2308 owner check at that generation ([`is_owner`]); its namespace PrincipalMirror (Active, homed in the scope's
/// tenant); the RestoreRecord row under the scope's own key, naming the principal as `requested_by`. `Ok(None)` is the
/// one answer for a suspended, deleted or absent principal, a lost ownership or membership, a record fault, or a missing
/// or foreign restore: the caller fails the restore closed.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a restore row that does not
/// decode; the store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss): the caller retries, never fails.
pub async fn read_restore_resume<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &RestoreResumeAsk,
) -> Result<Option<RestoreResumeView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: restore resume: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    let principal = ask.principal;
    let mut key = KeyBuf::administrative(
        AdminScope::Tenant(*scope.tenant.as_bytes()),
        FAMILY_PRINCIPAL,
    )?;
    key.id(principal.as_bytes())?;
    let p = match read_record::<PrincipalRecord, _>(&mut snap, key.finish()?).await {
        Ok(p) => p,
        Err(e) if record_fault(&e) => None,
        Err(e) => return Err(e),
    };
    // SEAM-14 INV-AUZ-30: (nv-stx7's Q-S14-2 (2)) the principal as it stands now: a suspended or deleted one is no
    // longer Active, an absent one has no row; either fails the restore closed
    let Some(state_generation) = p
        .filter(|p| {
            p.state == PRINCIPAL_ACTIVE
                && p.principal_id.as_slice() == principal.as_bytes().as_slice()
        })
        .map(|p| p.state_generation)
    else {
        tracing::info!("md.broker: restore resume: the requester is not an active principal now");
        return Ok(None);
    };
    // SEAM-14 INV-AUZ-62 OD-AUZ-30: the #2308 owner check at the generation read now, as a live session's
    if !is_owner(&mut snap, scope, principal, state_generation).await? {
        tracing::info!(
            "md.broker: restore resume: the requester is not this tenant's active root now"
        );
        return Ok(None);
    }
    // SEAM-14 INV-AUZ-13: the requester acts here only as an Active member, homed in this tenant (its mirror now)
    let member = match stored_facts(&mut snap, scope, &principal).await {
        Ok(Some(f)) => Some(f),
        Ok(None) => stand_ins.principal_facts(scope, &principal),
        Err(e) if record_fault(&e) => None,
        Err(e) => return Err(e),
    };
    let Some(member) = member.filter(|f| {
        f.facts.membership == MembershipFact::Active
            && matches!(f.facts.home, PrincipalHome::Tenant(t) if t == scope.tenant)
    }) else {
        tracing::info!(
            "md.broker: restore resume: the requester's namespace mirror is not active now"
        );
        return Ok(None);
    };
    // SEAM-03 INV-MD-05: another namespace's restore is not under this key; the same answer as none
    let key = RestoreRecordKey {
        restore: ask.restore,
    }
    .encode_in(scope)?;
    let Some(record) = read_record::<RestoreRecord, _>(&mut snap, key).await? else {
        return Ok(None);
    };
    if record.restore_id.as_slice() != ask.restore.as_bytes().as_slice() {
        return Err(code(md::MD_VALUE_MALFORMED));
    }
    // SEAM-14 INV-AUZ-62: the record's own requester only
    if record.requested_by.as_slice() != principal.as_bytes().as_slice() {
        return Ok(None);
    }
    Ok(Some(RestoreResumeView {
        state_generation,
        facts: member.facts,
        record,
    }))
}

/// What one import read names (S4.18 T5-2, `metadata.import.get`): the pinned namespace, the verified owner and the
/// session's state generation, and the import.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ImportAsk {
    /// The dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4).
    pub principal: PrincipalId,
    /// The Principal `0x04` state generation its session was verified at (SEAM-17 field 14; never 0).
    pub principal_state_generation: u64,
    /// The ImportRecord `0xB0` kind `0x08` row's ID.
    pub import: ImportId,
}

/// Reads the import `ask.import` of `ask.scope` for its owner in **one** snapshot, read-only, by
/// [`read_backup_checkpoint`]'s rules: the namespace stand-in (none: `AUZ_DEPENDENCY_UNAVAILABLE`, D2); the #2308 owner
/// check first ([`is_owner`]); the ImportRecord row under the scope's own key (another namespace's import is not under
/// it). `Ok(None)` is the one concealed answer: a missing import, another namespace's, a non-owner, a stale session
/// generation.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a row that does not decode or names
/// another import; the store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss).
pub async fn read_import_record<S, G>(
    store: &S,
    stand_ins: &G,
    ask: &ImportAsk,
) -> Result<Option<ImportRecord>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view (D2)
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: import get: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-14 INV-AUZ-62: the owner check first, so a non-owner reads no row of the namespace (concealed)
    if !is_owner(
        &mut snap,
        scope,
        ask.principal,
        ask.principal_state_generation,
    )
    .await?
    {
        tracing::info!(
            "md.broker: import get: the caller is not this tenant's active root; concealed"
        );
        return Ok(None);
    }
    // SEAM-03 INV-MD-05: another namespace's import is not under this key; the same answer as none
    let key = ImportRecordKey { import: ask.import }.encode_in(scope)?;
    let Some(r) = read_record::<ImportRecord, _>(&mut snap, key).await? else {
        return Ok(None);
    };
    if r.import_id.as_slice() != ask.import.as_bytes().as_slice() {
        return Err(code(md::MD_VALUE_MALFORMED));
    }
    Ok(Some(r))
}

/// What a backup writer's repository object (S4.18 T2-1c-1, recovery host method 0x0219) is published into, as one
/// snapshot read it before the publication: the ticket's policy, the Destination it names, and that Destination's
/// bucket in the ticket's own namespace with the namespace view. The publication re-reads the policy and the Destination
/// locked in its own transaction; this read only names them.
#[derive(Clone, Debug)]
pub struct BackupWriteView {
    /// The BackupPolicy row as read.
    pub policy: BackupPolicy,
    /// The Destination `0x0E` row the policy names (cp-005's, E-11, of this namespace).
    pub destination: Destination,
    /// The policy's one repository.
    pub repository: RepositoryId,
    /// The namespace view and the Destination bucket's Active context, by exec_reads' own rules, in this snapshot.
    pub facts: super::exec_reads::ExecFacts,
}

/// Reads [`BackupWriteView`] for `policy` of `scope` in **one** snapshot, read-only (S4.18 T2-1c-1; SEAM-03 owner
/// nv-stx5; the SEAM-14 YES of nv-stx7: the destination bucket is the namespace's own, its tenant and namespace checked
/// in key and value). No principal: the authority is the kernel's open ticket, re-read in the publication. `bucket_of`
/// names the bucket from the Destination's SEAM-24 profile (MD never parses it), or `None` to refuse. `Ok(None)` is the
/// one concealed answer for a missing policy, another namespace's, a Destination missing or held by anyone but cp-005's
/// E-11 grant, a profile `bucket_of` refuses, or a bucket name this namespace does not hold (another namespace's bucket
/// is not under this namespace's key: SEAM-03 INV-MD-05).
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no namespace stand-in; `MD_VALUE_MALFORMED` for a row that does not decode; the
/// store's failure class (`MD_QUORUM_UNAVAILABLE` on quorum loss).
pub async fn read_backup_write_target<S, G, F>(
    store: &S,
    stand_ins: &G,
    scope: &NamespaceScope,
    policy: BackupPolicyId,
    bucket_of: F,
) -> Result<Option<BackupWriteView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
    F: FnOnce(&Destination) -> Option<BucketName>,
{
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view
    if stand_ins.namespace_authority(scope).is_none() {
        tracing::warn!("md.broker: backup write: no namespace authority here; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    }
    let mut snap = store.snapshot().await?;
    // SEAM-03 INV-MD-05: another namespace's policy is not under this key; the same answer as none
    let key = BackupPolicyKey { policy }.encode_in(scope)?;
    let Some(policy) = read_record::<BackupPolicy, _>(&mut snap, key).await? else {
        return Ok(None);
    };
    let (Ok(dest_id), Ok(repository)) = (
        <[u8; 16]>::try_from(policy.dest_id.as_slice()),
        <[u8; 16]>::try_from(policy.repository_id.as_slice()),
    ) else {
        return Err(code(md::MD_VALUE_MALFORMED));
    };
    let repository =
        RepositoryId::from_bytes(repository).map_err(|_| code(md::MD_VALUE_MALFORMED))?;
    let dest_key = DestinationKey { dest_id }.encode_in(scope)?;
    let Some(destination) = read_record::<Destination, _>(&mut snap, dest_key).await? else {
        return Ok(None);
    };
    // the cp-005 provider's E-11 grant only (SEAM-24 §3.9)
    if destination.owner_kind != OWNER_PROVIDER
        || destination.owner_provider != BACKUP_PROVIDER
        || destination.purpose != PURPOSE_E11_BACKUP
        || destination.dest_id.as_slice() != dest_id.as_slice()
    {
        return Ok(None);
    }
    let Some(bucket_name) = bucket_of(&destination) else {
        return Ok(None);
    };
    let name = bucket_name.as_str().as_bytes();
    let name_key = BucketNameKey {
        name: name.to_vec(),
    }
    .encode_in(scope)?;
    // SEAM-03 INV-MD-05: a name another namespace holds is not under this namespace's key (concealed)
    let Some((bucket, _policy, _versioning, _folders)) =
        read_bucket(&mut snap, scope, name, name_key).await?
    else {
        return Ok(None);
    };
    let facts =
        super::exec_reads::facts_in(&mut snap, stand_ins, scope, Some(bucket.context.bucket))
            .await?;
    Ok(Some(BackupWriteView {
        policy,
        destination,
        repository,
        facts,
    }))
}

#[cfg(test)]
#[path = "lb_adapter_backup_read_tests.rs"]
mod tests;
