//! S3.9 slice 5 (nv-stx's kernel ruling (A) and nv-stx7's SEAM-14 A1-A4 of 18 November 2026): what storage's
//! `metadata.namespace_job.create` handler reads before the kernel's `accept_owner_read_decision`, in **one** snapshot
//! through the same [`PolicyStateStore`] port and value path the backup read uses. Read-only; not an adapter operation.
//!
//! In this order; every refusal is the one concealed answer (`Ok(None)`), byte-identical at the route whichever step
//! refused (A4: a missing version, a foreign namespace, a bucket not visible and a deny all look alike):
//! 1. **The namespace.** Its [`GuardStandIns::namespace_authority`] stand-in; none (another tenant's namespace, a
//!    missing one, one newer than the catalog) is the concealed answer, nothing read and never a default (5b review M2,
//!    XO MAJOR of 19 November 2026: a 503 there told a foreign namespace from a visible one; the same rule as
//!    storage's `namespace_known`).
//! 2. **The bucket**, by ID under the scope's own key (another namespace's ID is not under it), Active, with its policy
//!    state; then the namespace view and the bucket context by exec_reads' own rules.
//! 3. **The caller (A2).** The POST's verified session principal, Active and homed in the tenant (its mirror facts).
//! 4. **The exact version.** `null` is the head's null version (on a never-versioned bucket, its current one), never the
//!    latest; a versioned ID is the generation its token names, read under this exact key. No version row, a kind that
//!    does not match the selector (a versioned ID naming a null version) and a delete marker are concealed.
//! 5. **The decision (A3).** The namespace's selected evaluator on `s3:GetObjectVersion` of the exact bucket and key,
//!    over the R4 guard set `NsPolicy{0}`, `PrincipalMirror(p)`, `TenantMirror`, `BucketPolicy(b)`. A missing tenant
//!    mirror or an evaluator not admitted is `AUZ_DEPENDENCY_UNAVAILABLE`; the decision itself, deny included, is the
//!    caller's to accept through the kernel (unchanged `accept_owner_read_decision`), which conceals a refusal too.

use core::num::NonZeroU64;
use core::str::FromStr as _;

use nv_stx_auth::action::ActionId;
use nv_stx_auth::decision::{
    AuthzDecision, AuthzRequest, AuthzTarget, PolicySnapshot as AuthzSnapshot, choose_evaluator,
    resolve_evaluator,
};
use nv_stx_errors::{ErrorCode, auz, err, md};
use nv_stx_metadata::authority::{
    BucketRecordKey, MdError, NamespaceKey as _, ObjectHeadKey, ObjectVersionKey,
};
use nv_stx_metadata::lb_adapter::NamespaceAuthorityView;
use nv_stx_metadata::records::policy_state::{BucketRecord, Versioning};
use nv_stx_metadata::records::publication::{
    EntryKind, ObjectHead, ObjectVersion, PublicVersionKind,
};
use nv_stx_types::context::BucketContext;
use nv_stx_types::id::{BucketId, InternalGenerationId, PrincipalId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::principal::PrincipalHome;
use nv_stx_types::version::PublicVersionId;
use nv_stx_types::{Cbe as _, NamespaceScope, PolicyGuardKey, PolicyGuardSet};

use super::{
    AuthzProviders, GuardStandIns, MembershipFact, PolicySnapshot, PolicyStateStore, error,
    read_bucket_by_id, read_record, stored_facts,
};

/// The read's one action (nv-stx's ruling (A): the exact version, so `s3:GetObjectVersion`, Read only).
pub const ACTION_GET_OBJECT_VERSION: &str = "s3:GetObjectVersion";

/// What one job request names: the pinned namespace, the verified principal, and the exact source version.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSourceAsk {
    /// The dispatch's pinned `[tenant, namespace]`.
    pub scope: NamespaceScope,
    /// The dispatch's verified principal (SEAM-17 field 4; A2: never anyone else).
    pub principal: PrincipalId,
    /// The source's bucket.
    pub bucket: BucketId,
    /// The source's exact key.
    pub key: ObjectKey,
    /// The source's public version ID (`null` is the null version, never the latest).
    pub version: PublicVersionId,
}

/// Everything the kernel's acceptance and the job request's write take, from the one snapshot.
#[derive(Clone, Debug)]
pub struct JobSourceView {
    /// The namespace's view at NsPolicy stripe 0's generation.
    pub namespace: NamespaceAuthorityView,
    /// The source's bucket, Active, of this namespace.
    pub bucket: BucketContext,
    /// The exact version's generation.
    pub generation: InternalGenerationId,
    /// The version's commit-order sequence at the key.
    pub version_seq: u64,
    /// The version's logical length in bytes.
    pub length: u64,
    /// The R4 guard pairs as read.
    pub guards: PolicyGuardSet,
    /// The evaluator's decision on `s3:GetObjectVersion` of the key (allow or deny; the kernel accepts or refuses it).
    pub decision: AuthzDecision,
}

fn code(c: ErrorCode) -> MdError {
    error(c)
}

fn malformed() -> MdError {
    code(md::MD_VALUE_MALFORMED)
}

/// Whether a read failed on the record itself rather than the store (read as "not a member", concealed).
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

/// Step 4: the generation `version` names under (`bucket`, `key`), `None` for nothing to name.
async fn selected<P: PolicySnapshot>(
    snap: &mut P,
    scope: &NamespaceScope,
    bucket: BucketId,
    key: &ObjectKey,
    version: PublicVersionId,
) -> Result<Option<InternalGenerationId>, MdError> {
    let PublicVersionId::Null = version else {
        let PublicVersionId::Versioned(t) = version else {
            return Ok(None);
        };
        return Ok(Some(t.generation()));
    };
    let head_key = ObjectHeadKey {
        bucket,
        key: key.clone(),
    }
    .encode_in(scope)?;
    let Some(head) = read_record::<ObjectHead, _>(snap, head_key).await? else {
        return Ok(None);
    };
    let null = if !head.null_version.is_empty() {
        head.null_version
    } else {
        // SEAM-03 INV-MD-34: on a never-versioned bucket every version is the null version (as ResolveRead reads it)
        let record =
            read_record::<BucketRecord, _>(snap, BucketRecordKey { bucket }.encode_in(scope)?)
                .await?;
        match record {
            Some(r) if r.versioning == Versioning::Unversioned as i32 => head.current,
            _ => Vec::new(),
        }
    };
    if null.is_empty() {
        return Ok(None);
    }
    let id: [u8; 16] = null.as_slice().try_into().map_err(|_| malformed())?;
    InternalGenerationId::from_bytes(id)
        .map(Some)
        .map_err(|_| malformed())
}

/// Reads [`JobSourceView`] for `ask` in one snapshot (module docs). `providers` are the host's admitted authorization
/// providers. `Ok(None)` is the one concealed answer.
///
/// # Errors
/// `AUZ_DEPENDENCY_UNAVAILABLE` with no tenant mirror, or an evaluator not admitted or giving no decision (no namespace
/// stand-in is the concealed `Ok(None)`); `MD_VALUE_MALFORMED` for a malformed row; the store's failure class (`MD_QUORUM_UNAVAILABLE`).
pub async fn read_job_source<S, G>(
    store: &S,
    stand_ins: &G,
    providers: Option<&AuthzProviders>,
    ask: &JobSourceAsk,
) -> Result<Option<JobSourceView>, MdError>
where
    S: PolicyStateStore,
    G: GuardStandIns,
{
    let scope = &ask.scope;
    // SEAM-03 OD-MD-36: without the namespace's stand-in nothing is read; never a default view. (5b review M2, XO
    // MAJOR) concealed, as a missing source (A4): another tenant's namespace answers what a missing one does
    let Some(stand_in) = stand_ins.namespace_authority(scope) else {
        tracing::info!("md.broker: job source read: no namespace authority here; concealed");
        return Ok(None);
    };
    let mut snap = store.snapshot().await?;
    // SEAM-03 INV-MD-05: another namespace's bucket ID is not under this key; the same answer as none
    let Some((bucket, policy, _folders)) = read_bucket_by_id(&mut snap, scope, ask.bucket).await?
    else {
        return Ok(None);
    };
    let bucket_id = bucket.context.bucket;
    let facts = super::exec_reads::facts_in(&mut snap, stand_ins, scope, Some(bucket_id)).await?;
    let (Some(view), Some(bucket_ctx)) = (facts.namespace, facts.bucket) else {
        return Ok(None);
    };
    // SEAM-14 INV-AUZ-13: (A2) the POST's session principal acts only as an Active member homed in this tenant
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
    // SEAM-02 INV-DM-06: the exact version under this exact key; `null` is never the latest
    let Some(generation) = selected(&mut snap, scope, bucket_id, &ask.key, ask.version).await?
    else {
        return Ok(None);
    };
    let version_key = ObjectVersionKey {
        bucket: bucket_id,
        key: ask.key.clone(),
        generation,
    }
    .encode_in(scope)?;
    let Some(v) = read_record::<ObjectVersion, _>(&mut snap, version_key).await? else {
        return Ok(None);
    };
    let kind_matches = match (ask.version, PublicVersionKind::try_from(v.public_version)) {
        (PublicVersionId::Null, Ok(PublicVersionKind::Null))
        | (PublicVersionId::Versioned(_), Ok(PublicVersionKind::Versioned)) => true,
        (_, Ok(_)) => false,
        (_, Err(_)) => return Err(malformed()),
    };
    // a delete marker is not a source: concealed exactly as a missing version
    if !kind_matches || EntryKind::try_from(v.kind) != Ok(EntryKind::Object) {
        return Ok(None);
    }
    // nv-stx7's R3 (SEAM-14): a guard the decision needs that cannot be read fails closed, never a guess
    let Some(tenant_mirror) = stand_ins.tenant_mirror(scope) else {
        tracing::warn!("md.broker: job source read: no tenant mirror; refused");
        return Err(code(auz::AUZ_DEPENDENCY_UNAVAILABLE));
    };
    let stripe0 = NonZeroU64::new(view.policy_generation.get()).ok_or_else(malformed)?;
    let choice =
        choose_evaluator(Some(&stand_in.authz_selection.to_cbe_vec())).map_err(|_| malformed())?;
    let evaluator = resolve_evaluator(&choice, |p| providers.and_then(|admitted| admitted(p)))
        .map_err(|_| {
            tracing::warn!(
                "md.broker: job source read: the namespace's authorization provider is not admitted here"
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
        role_grants: None,
    };
    let action =
        ActionId::from_str(ACTION_GET_OBJECT_VERSION).map_err(|_| code(err::ERR_INTERNAL))?;
    // SEAM-14 INV-AUZ-21: (A3) the caller's GetObjectVersion on the exact bucket and key, through the namespace's
    // evaluator; the version is pinned by the generation read above and bound in the job's binding digest
    let decision = evaluator
        .evaluate(
            &AuthzRequest {
                scope: *scope,
                principal,
                action,
                target: AuthzTarget::Object(bucket_id, ask.key.clone()),
            },
            &snapshot,
        )
        .map_err(|_| code(auz::AUZ_DEPENDENCY_UNAVAILABLE))?;
    Ok(Some(JobSourceView {
        namespace: view,
        bucket: bucket_ctx,
        generation,
        version_seq: v.version_seq,
        length: v.logical_length,
        guards,
        decision,
    }))
}

#[cfg(test)]
#[path = "lb_adapter_job_source_tests.rs"]
mod tests;
