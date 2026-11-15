//! The authorization-provider contract and the zero-provider owner-only evaluator (SEAM-14 §3.11, §3.11.1).
//!
//! `AuthorizationEvaluator` is the SEAM-16 family `nv-stx.authz.v1`: product policy (role bindings, bucket policy) and
//! ACLs are evaluated by a provider package, never by core (operator directives of 3 November 2026). The credential
//! restriction is not an evaluator input: nv-stx-lb applies credential binding check 6 (SEAM-14 §3.8) before any
//! evaluator runs, and no evaluator applies or widens it (SEAM-14 0.27). Core ships one evaluator, [`OwnerOnlyEvaluator`], used only when a namespace selects no
//! provider: owner-only, private by default, fail closed. It never parses a bucket-policy document or an ACL.
//!
//! Evaluation is synchronous and pure over a [`PolicySnapshot`] the caller read for this request (nv-stx-lb reads it
//! through SEAM-03 `ReadPolicyState` after SigV4 and before minting the capability).

use std::num::NonZeroU64;
use std::sync::Arc;

use aws_lc_rs::digest;
use nv_stx_types::ActionId;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::{BucketId, PrincipalId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::{ProviderRef, Selection};
use nv_stx_types::scope::NamespaceScope;

/// Version of the evaluator API this crate defines (SEAM-14 §3.11 `AUTHZ_EVALUATOR_API`).
pub const AUTHZ_EVALUATOR_API: (u16, u16) = (1, 0);

/// Domain separator of [`DecisionBinding::target_digest`].
const TARGET_DIGEST_DOMAIN: &[u8] = b"nvstx-authz-target-v1";

/// Which evaluator produced a decision; it changes when a namespace swaps providers (SEAM-14 §3.11.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EvaluatorIdentity {
    /// Stable name: a provider's package identity, or `core.owner-only` for the zero-provider evaluator.
    pub name: Box<str>,
    /// Instance generation of the evaluator (a provider's admitted instance; 1 for the core evaluator).
    pub generation: u64,
}

/// What a request acts on.
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthzTarget {
    /// The namespace itself (`s3:CreateBucket`).
    Namespace,
    /// One bucket (`s3:ListBucket`, and `s3:ListBuckets` per candidate).
    Bucket(BucketId),
    /// One object key in a bucket.
    Object(BucketId, ObjectKey),
}

impl AuthzTarget {
    /// The bucket a bucket or object target names.
    #[must_use]
    pub fn bucket(&self) -> Option<&BucketId> {
        match self {
            Self::Namespace => None,
            Self::Bucket(b) | Self::Object(b, _) => Some(b),
        }
    }
}

/// One authorization question (SEAM-14 §3.11 `AuthzRequest`, first-code fields).
#[derive(Clone, Debug)]
pub struct AuthzRequest {
    /// The namespace the request was authenticated into (L0).
    pub scope: NamespaceScope,
    /// The authenticated principal.
    pub principal: PrincipalId,
    /// The data action.
    pub action: ActionId,
    /// What it acts on.
    pub target: AuthzTarget,
}

/// The policy state the caller read for this request (SEAM-14 §3.11 `PolicySnapshot`, first-code fields).
#[derive(Clone, Debug)]
pub struct PolicySnapshot {
    /// The namespace it was read in.
    pub scope: NamespaceScope,
    /// The bucket it was read for; `None` for a namespace-scoped read.
    pub bucket: Option<BucketId>,
    /// The namespace policy generation at the read timestamp.
    pub policy_generation: PolicyGeneration,
    /// The bucket owner (SEAM-03 0.18 `PolicyStateAnswer.bucket_owner`); `None` when not served.
    pub bucket_owner: Option<PrincipalId>,
    /// The namespace owner, its tenant root principal (OD-AUZ-30, XO ruling of 3 November 2026); `None` when not
    /// served. Only it may create a bucket when no authorization provider is selected.
    pub namespace_owner: Option<PrincipalId>,
    /// The bucket-policy document as opaque bytes, with its generation. Core never parses it.
    pub bucket_policy: Option<(u64, Vec<u8>)>,
    /// The principal whose active namespace membership the L1 read confirmed (nv-stx-lb: the C2 `CredentialAnswer`'s
    /// namespace check against the endpoint namespace), or `None`. Bound to a principal so that a snapshot read for
    /// one principal never lends membership to another (SEAM-14 §3.11.1 rule 1).
    pub namespace_member: Option<PrincipalId>,
    /// The guard pairs read for this request (SEAM-14 §3.12): only keys answered `Present`, at the generation read.
    /// An absent key is never a pair. On a non-folder kind an absent answer is a failed read (OD-AUZ-28 (b)), and
    /// SEAM-03 `PolicyStateAnswer::check_against` refuses it at decode, before a snapshot exists.
    pub guards: PolicyGuardSet,
    /// S4.7 slice 3: the [`Self::namespace_member`]'s namespace role bindings read in the same snapshot (SEAM-03
    /// `PolicyStateAnswer.role_bindings`), or `None` when not served. Their writes bump `NsPolicy` (every stripe) or
    /// `BucketPolicy(b)` (§3.12), both already in [`Self::guards`] for a bucket decision.
    pub role_grants: Option<RoleGrants>,
}

/// S4.7 slice 3: what [`role_allows`] reads beside the snapshot: the member's verified home and its own active
/// namespace role bindings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RoleGrants {
    /// The member's home, from the verified credential answer (never a default).
    pub home: nv_stx_types::principal::PrincipalHome,
    /// The member's own bindings in the snapshot's namespace.
    pub bindings: Vec<crate::rbac::HeldBinding>,
}

/// S4.7 slice 3 (SEAM-14 §3.9, §3.11.1): whether a role binding, rather than ownership, allows `req` on a bucket: only
/// on the snapshot's bucket, only for the snapshot's verified member, decided by
/// [`crate::rbac::effective_permission`] for the bucket's namespace over the built-in catalogue (`namespace.admin`
/// holds the bucket limits). No trusted time reaches the decision, so a binding with any time bound grants nothing
/// (never read as unbounded); an S3 access key is assurance 1 and gives no reason.
#[must_use]
pub fn role_allows(req: &AuthzRequest, snap: &PolicySnapshot) -> bool {
    use crate::rbac::{Condition, Permission, PrincipalView, effective_permission};
    let (AuthzTarget::Bucket(b), Some(grants)) = (&req.target, &snap.role_grants) else {
        return false;
    };
    if snap.bucket.as_ref() != Some(b) || snap.namespace_member != Some(req.principal) {
        return false;
    }
    let timeless: Vec<crate::rbac::HeldBinding> = grants
        .bindings
        .iter()
        .filter(|g| {
            g.not_after_ns.is_none()
                && !g
                    .conditions
                    .iter()
                    .any(|c| matches!(c, Condition::NotBefore(_) | Condition::NotAfter(_)))
        })
        .cloned()
        .collect();
    let p = PrincipalView {
        id: req.principal,
        home: grants.home,
        active: true,
        assurance: 1,
        active_tenant_root_of: None,
    };
    let target = crate::rbac::AuthzTarget {
        action: req.action.clone(),
        tenant: snap.scope.tenant,
        namespace: snap.scope.namespace,
        reason_given: false,
    };
    matches!(
        effective_permission(&p, &target, &timeless, 0),
        Permission::Allow(_)
    )
}

/// Why a decision denied. Diagnostic only: it is never shown to the caller, and how a deny is rendered (including
/// SEAM-07 OD-S3-22's absent-versus-existing bucket answer) is the request pipeline's choice (SEAM-14 §3.11.1 rule 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DenyReason {
    /// The principal is not the bucket owner.
    NotOwner,
    /// The snapshot carries no owner.
    OwnerUnknown,
    /// The snapshot was read for another namespace or bucket.
    SnapshotMismatch,
    /// The snapshot confirms no membership for this principal.
    NotMember,
    /// The action is not one this evaluator allows on this kind of target.
    ActionNotPermitted,
    /// The snapshot does not hold a guard pair the decision must bind. Either a consumed key is missing, or the
    /// snapshot does not hold exactly one `NsPolicy` pair, so the stripe the decision read cannot be named.
    GuardMissing,
}

/// A policy snapshot bound to the request it was read for: the scope type of CT-AUZ-18 (SEAM-14 INV-AUZ-20).
///
/// Its fields are private, so the only way to hold one is [`ScopedSnapshot::bind`], which refuses a snapshot read in
/// another namespace (another namespace of the tenant, or the same namespace ID under another tenant) or for another
/// bucket. An evaluator that decides through it therefore cannot read another namespace's policy: the pairing is
/// checked once, at the only constructor, and the borrow ties the view to that request and that snapshot.
///
/// ```
/// use nv_stx_auth::decision::{AuthzRequest, PolicySnapshot, ScopedSnapshot};
/// fn view<'a>(req: &'a AuthzRequest, snap: &'a PolicySnapshot) -> Option<ScopedSnapshot<'a>> {
///     ScopedSnapshot::bind(req, snap).ok()
/// }
/// ```
///
/// A view cannot be assembled around the check:
///
/// ```compile_fail,E0451
/// use nv_stx_auth::decision::{AuthzRequest, PolicySnapshot, ScopedSnapshot};
/// fn forge<'a>(req: &'a AuthzRequest, snap: &'a PolicySnapshot) -> ScopedSnapshot<'a> {
///     ScopedSnapshot { req, snap }
/// }
/// ```
///
/// nor outlive the snapshot it was bound to:
///
/// ```compile_fail,E0515
/// use nv_stx_auth::decision::{AuthzRequest, PolicySnapshot, ScopedSnapshot};
/// fn escape<'a>(req: &'a AuthzRequest, snap: PolicySnapshot) -> ScopedSnapshot<'a> {
///     ScopedSnapshot::bind(req, &snap).unwrap()
/// }
/// ```
#[derive(Clone, Copy, Debug)]
pub struct ScopedSnapshot<'a> {
    req: &'a AuthzRequest,
    snap: &'a PolicySnapshot,
}

impl<'a> ScopedSnapshot<'a> {
    /// Binds `snap` to `req`.
    ///
    /// # Errors
    /// [`DenyReason::SnapshotMismatch`] when the snapshot was read in another namespace scope, or (for a bucket or
    /// object target) for another bucket.
    pub fn bind(req: &'a AuthzRequest, snap: &'a PolicySnapshot) -> Result<Self, DenyReason> {
        // SEAM-14 INV-AUZ-20: policy is read only through the snapshot scoped to this request
        if snap.scope != req.scope {
            return Err(DenyReason::SnapshotMismatch);
        }
        if let AuthzTarget::Bucket(b) | AuthzTarget::Object(b, _) = &req.target
            && snap.bucket.as_ref() != Some(b)
        {
            return Err(DenyReason::SnapshotMismatch);
        }
        Ok(Self { req, snap })
    }

    /// The request.
    #[must_use]
    pub const fn request(&self) -> &'a AuthzRequest {
        self.req
    }

    /// The snapshot, read in the request's scope.
    #[must_use]
    pub const fn snapshot(&self) -> &'a PolicySnapshot {
        self.snap
    }
}

/// The outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum DecisionEffect {
    /// Allowed.
    Allow,
    /// Denied.
    Deny(DenyReason),
}

/// What a decision is bound to; the kernel compares each field with its own values (SEAM-14 §3.11 steps 1-3).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecisionBinding {
    /// The evaluator that decided.
    pub evaluator: EvaluatorIdentity,
    /// The principal it decided for.
    pub principal: PrincipalId,
    /// The action.
    pub action: ActionId,
    /// SHA-256 over the domain separator and the canonical target (see [`target_digest`]).
    pub target_digest: [u8; 32],
    /// The policy generation of the snapshot it read.
    pub policy_generation: PolicyGeneration,
    /// The pairs of the snapshot's guards this decision consumed, sorted (SEAM-14 §3.11 `DecisionBinding.guards`).
    /// The kernel's acceptance checks that each one was read at this generation, then adds the credential.
    pub guards: PolicyGuardSet,
}

/// A decision.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthzDecision {
    /// Allow or deny.
    pub effect: DecisionEffect,
    /// What it is bound to.
    pub binding: DecisionBinding,
}

/// Why an evaluator produced no decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuthzError {
    /// The method is not available at this stage.
    Unsupported,
    /// The provider is unavailable (`AUZ_EVALUATOR_UNAVAILABLE`); the caller fails closed.
    Unavailable,
}

/// The authorization-provider contract, SEAM-16 family `nv-stx.authz.v1` (SEAM-14 §3.11).
///
/// Implemented by an admitted provider package (CP-018 is the product's); core implements only
/// [`OwnerOnlyEvaluator`]. `plan`, `evaluate_visibility` and `effective_rights` arrive at their stages.
pub trait AuthorizationEvaluator: Send + Sync {
    /// Which evaluator this is, at its current instance generation.
    fn identity(&self) -> EvaluatorIdentity;
    /// Pure function of (request, snapshot): no I/O.
    ///
    /// # Errors
    /// [`AuthzError`] when no decision can be made; the caller then denies.
    fn evaluate(
        &self,
        req: &AuthzRequest,
        snap: &PolicySnapshot,
    ) -> Result<AuthzDecision, AuthzError>;
}

/// SHA-256 over `"nvstx-authz-target-v1"` ‖ scope (32 bytes) ‖ tag (u8: 0 namespace, 1 bucket, 2 object) ‖ bucket
/// ID (16 bytes, bucket and object) ‖ object key (DM-CBE, object only). The kernel recomputes it (step 2).
#[must_use]
pub fn target_digest(scope: &NamespaceScope, target: &AuthzTarget) -> [u8; 32] {
    let mut w = Writer::new();
    w.raw(TARGET_DIGEST_DOMAIN);
    scope.encode(&mut w);
    match target {
        AuthzTarget::Namespace => w.u8(0),
        AuthzTarget::Bucket(b) => {
            w.u8(1);
            b.encode(&mut w);
        }
        AuthzTarget::Object(b, k) => {
            w.u8(2);
            b.encode(&mut w);
            k.encode(&mut w);
        }
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(digest::digest(&digest::SHA256, &w.into_bytes()).as_ref());
    out
}

/// What a namespace's product-provider profile selects for authorization (SEAM-14 §3.11.1 rule 8).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EvaluatorChoice {
    /// The profile explicitly selects no authorization provider: the core [`OwnerOnlyEvaluator`].
    OwnerOnly,
    /// The profile selects this provider; only it may decide.
    Provider(ProviderRef),
}

/// Why no evaluator can be used. Every variant denies; none falls back to [`OwnerOnlyEvaluator`].
#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum ChoiceError {
    /// The profile carries no persisted authorization selection (`AUZ_EVALUATOR_UNAVAILABLE`, 503). An absent field
    /// is never read as "no provider" (SEAM-02 INV-DM-14, explicit `none`).
    SelectionMissing,
    /// The persisted selection does not decode: the DM refusal it carries.
    SelectionInvalid(DomainError),
    /// The selected provider is missing, failed or not admitted on this host (`AUZ_EVALUATOR_UNAVAILABLE`, 503).
    ProviderUnavailable,
}

/// Reads the profile's authorization selection, the DM-CBE bytes of a `Selection<ProviderRef>`, or `None` when the
/// profile has no such field. Only an explicit `Selection::None` chooses owner-only (SEAM-14 §3.11.1 rule 8).
///
/// # Errors
/// [`ChoiceError::SelectionMissing`] for an absent field and [`ChoiceError::SelectionInvalid`] for bytes that do not
/// decode completely.
pub fn choose_evaluator(selection: Option<&[u8]>) -> Result<EvaluatorChoice, ChoiceError> {
    // SEAM-14 INV-AUZ-62: owner-only only from a persisted explicit none; a missing field denies.
    let bytes = selection.ok_or(ChoiceError::SelectionMissing)?;
    let mut r = Reader::new(bytes);
    let sel = Selection::<ProviderRef>::decode(&mut r).map_err(ChoiceError::SelectionInvalid)?;
    r.finish().map_err(ChoiceError::SelectionInvalid)?;
    Ok(match sel {
        Selection::None => EvaluatorChoice::OwnerOnly,
        Selection::Selected(p) => EvaluatorChoice::Provider(p),
    })
}

/// The evaluator for a choice. `admitted` returns the host's admitted, healthy instance of a provider, if any; it is
/// never consulted for owner-only, and a selected provider it does not return denies (never owner-only).
///
/// # Errors
/// [`ChoiceError::ProviderUnavailable`] when the selected provider has no admitted instance.
pub fn resolve_evaluator(
    choice: &EvaluatorChoice,
    admitted: impl FnOnce(&ProviderRef) -> Option<Arc<dyn AuthorizationEvaluator>>,
) -> Result<Arc<dyn AuthorizationEvaluator>, ChoiceError> {
    match choice {
        EvaluatorChoice::OwnerOnly => Ok(Arc::new(OwnerOnlyEvaluator)),
        // SEAM-14 INV-AUZ-62: a selected provider that is not available denies; it never falls back.
        EvaluatorChoice::Provider(p) => admitted(p).ok_or(ChoiceError::ProviderUnavailable),
    }
}

/// The zero-provider evaluator: owner-only, private by default, fail closed (SEAM-14 §3.11.1, INV-AUZ-62).
#[derive(Clone, Copy, Debug, Default)]
pub struct OwnerOnlyEvaluator;

impl OwnerOnlyEvaluator {
    /// Its identity, `core.owner-only/1`.
    pub const NAME: &'static str = "core.owner-only";

    /// The closed list of actions the namespace owner (tenant root) may take on the `Namespace` target (OD-AUZ-30):
    /// `s3:CreateBucket` and (S1.14 task 3, pilot allocation in the `nvstx:` plane; the SEAM-14 §3.9 row is owed in
    /// lane nv-stx's docs PR) `nvstx:CreateTenantPrincipal`, which creates a principal of the namespace with its first
    /// S3 credential. (S4.7, WP-D3-07 task 2, XO ruling (d), pilot allocation; the SEAM-14 §3.9 rows are owed in the
    /// docs PR) The four namespace identity-mapping actions (the §3.14 SID realm): `nvstx:PutIdentityMapping`,
    /// `nvstx:GetIdentityMapping`, `nvstx:DeleteIdentityMapping` and `nvstx:ListIdentityMappings`. (S4.7, WP-D3-07,
    /// pilot allocation; the SEAM-14 §3.9 rows are owed in the docs PR) The three namespace folder-security actions (the
    /// §3.14 FolderSecurity records of the namespace's buckets): `nvstx:PutFolderSecurity`, `nvstx:GetFolderSecurity`
    /// and `nvstx:DeleteFolderSecurity`. Anything else is denied on the namespace target.
    pub const OWNER_NAMESPACE_ACTIONS: &'static [&'static str] = &[
        "s3:CreateBucket",
        "nvstx:CreateTenantPrincipal",
        // interim: owner; namespace.security-admin replaces it when namespace role bindings land
        "nvstx:PutIdentityMapping",
        "nvstx:GetIdentityMapping",
        "nvstx:DeleteIdentityMapping",
        "nvstx:ListIdentityMappings",
        // interim: owner; namespace.security-admin replaces it when namespace role bindings land
        "nvstx:PutFolderSecurity",
        "nvstx:GetFolderSecurity",
        "nvstx:DeleteFolderSecurity",
    ];

    /// The closed list of bucket-scoped data actions an owner may take on their own bucket (target `Bucket`): the
    /// bucket rows of the SEAM-14 §3.10 S3 action map, plus `s3:ListBuckets` evaluated per candidate bucket.
    /// Anything else is denied on a bucket target (§3.11.1 rule 2).
    pub const OWNER_BUCKET_ACTIONS: &'static [&'static str] = &[
        "s3:ListBuckets",
        "s3:DeleteBucket",
        "s3:ListBucket",
        "s3:GetBucketVersioning",
        "s3:PutBucketVersioning",
        "s3:ListBucketVersions",
        "s3:ListBucketMultipartUploads",
        "s3:PutLifecycleConfiguration",
        "s3:GetLifecycleConfiguration",
        "s3:PutBucketNotification",
        "s3:GetBucketNotification",
        // (WP-D2-05 task 2 PR-2, pilot actions; SEAM-14 §3.10/§3.16 rows owed in lane nv-stx's docs PR) the bucket
        // owner grants or revokes one extension release's right to write derived output into the bucket
        "nvstx:CreateDestinationGrant",
        "nvstx:RevokeDestinationGrant",
        // (SEAM-21 slice 1, pilot actions; SEAM-14 §3.10 rows owed in lane nv-stx's docs PR) the bucket owner reads or
        // changes the bucket's SEAM-21 limits
        "nvstx:GetBucketLimits",
        "nvstx:PutBucketLimits",
        // S4.6 Object Lock slice 2 step 2c (AWS: the bucket owner's): the bucket's Object Lock configuration, written
        // and read on the bucket target; the version-lifecycle provider decides the change and storage answers 501
        // with none installed. Moved here from `OBJECT_LOCK_ACTIONS` (judgement call: no SEAM-14 owner ruling names
        // these two; the §3.10 rows follow in the docs PR)
        "s3:PutBucketObjectLockConfiguration",
        "s3:GetBucketObjectLockConfiguration",
    ];

    /// The closed list of object-scoped data actions an owner may take on objects in their own bucket (target
    /// `Object`): the object rows of the §3.10 S3 action map, and (S4.6 writer locks, SEAM-14 owner's OK of 9 November
    /// 2026, `s46-locks-nvstx7-ok`; the §3.13 row's Heartbeat is owed in the docs PR) the writer-lock acquire,
    /// heartbeat, release and (slice 3, the SEAM-14 owner's ruling of 9 November 2026) reconcile, which the bucket
    /// owner takes as it takes `s3:PutObject`; storage adds the record-owner and old-token checks. Not here, so only a
    /// provider can grant them: `s3:BypassGovernanceRetention`, `nvstx:WriterLockBreak` (an administrative override,
    /// denied for everyone here, the namespace owner included, CT-AUZ-64) and the security-descriptor actions. The
    /// Object Lock actions are not here either: see [`Self::OBJECT_LOCK_ACTIONS`].
    pub const OWNER_OBJECT_ACTIONS: &'static [&'static str] = &[
        "s3:PutObject",
        "s3:GetObject",
        "s3:GetObjectVersion",
        "s3:DeleteObject",
        "s3:DeleteObjectVersion",
        "s3:GetObjectTagging",
        "s3:PutObjectTagging",
        "s3:DeleteObjectTagging",
        "s3:AbortMultipartUpload",
        "s3:ListMultipartUploadParts",
        "nvstx:WriterLockAcquire",
        "nvstx:WriterLockHeartbeat",
        "nvstx:WriterLockRelease",
        // S4.6 Object Lock slice 1 (the SEAM-14 owner's OK of 10 November 2026, condition 4): the owner places and
        // reads a version's legal hold; a tagging grant never authorizes one (its own action), and the provider decides
        // the state (storage answers 501 with none installed)
        "s3:PutObjectLegalHold",
        "s3:GetObjectLegalHold",
        "nvstx:WriterLockReconcile",
        // S4.6 Object Lock slice 2 (the SEAM-14 owner's OK of 10 November 2026, Q1): the owner sets, extends and reads
        // a version's retention; the provider decides the state (none installed: 501), and storage's SEAM-06 §3.14.2
        // rule decides the change. The GOVERNANCE bypass, `s3:BypassGovernanceRetention`, stays off both owner lists
        "s3:PutObjectRetention",
        "s3:GetObjectRetention",
    ];

    /// The Object Lock actions not yet served: none since S4.6 Object Lock slice 2 (slice 1 moved the legal-hold pair,
    /// slice 2 the retention pair, to [`Self::OWNER_OBJECT_ACTIONS`], and the bucket configuration pair to
    /// [`Self::OWNER_BUCKET_ACTIONS`]). An action listed here is on neither owner list: Object Lock is the
    /// versioning/lock provider's (operator answer 13:3x, 3 November 2026), so with no such provider the request
    /// pipeline answers 501 `ERR_FEATURE_NOT_INSTALLED` before authorization, and this evaluator denies it if asked
    /// (§3.11.1 rule 2).
    pub const OBJECT_LOCK_ACTIONS: &'static [&'static str] = &[];

    /// The guard pairs this evaluator consumes for `req`, taken from `snap.guards` (SEAM-14 §3.12):
    /// - the namespace policy stripe the snapshot holds;
    /// - the requesting principal's mirror (its membership and state);
    /// - the tenant mirror (it fences `namespace_owner`);
    /// - for a bucket or object target, the bucket's policy guard (it fences `bucket_owner`, SEAM-03 0.18).
    ///
    /// Never `Credential(c)`: the kernel's acceptance binds the credential itself, at the generation the authority
    /// verified.
    ///
    /// Exactly one `NsPolicy` pair is expected. With none, or with several, the stripe this decision read cannot be
    /// named, so the decision denies [`DenyReason::GuardMissing`]. It never picks one. A missing mirror or bucket pair
    /// denies the same way. Returns the consumed pairs that were found, and whether every consumed key was.
    fn consumed(
        req: &AuthzRequest,
        snap: &PolicySnapshot,
    ) -> (Vec<(PolicyGuardKey, NonZeroU64)>, bool) {
        let mut found = Vec::new();
        let mut complete = true;
        let mut stripes = snap
            .guards
            .pairs()
            .filter(|(k, _)| matches!(k, PolicyGuardKey::NsPolicy { .. }));
        match (stripes.next(), stripes.next()) {
            (Some((k, g)), None) => found.push((k.clone(), g)),
            _ => complete = false,
        }
        let mut wanted = vec![
            PolicyGuardKey::PrincipalMirror {
                principal: req.principal,
            },
            PolicyGuardKey::TenantMirror,
        ];
        if let Some(b) = req.target.bucket() {
            wanted.push(PolicyGuardKey::BucketPolicy { bucket: *b });
        }
        for key in wanted {
            match snap.guards.pairs().find(|(k, _)| **k == key) {
                Some((_, g)) => found.push((key, g)),
                None => complete = false,
            }
        }
        (found, complete)
    }

    fn decide(req: &AuthzRequest, snap: &PolicySnapshot) -> DecisionEffect {
        use DecisionEffect::{Allow, Deny};
        // SEAM-14 INV-AUZ-62: the snapshot must be the one read for this request (rule 1); the decision reads only
        // through the bound view (INV-AUZ-20, CT-AUZ-18)
        let bound = match ScopedSnapshot::bind(req, snap) {
            Ok(b) => b,
            Err(r) => return Deny(r),
        };
        let (req, snap) = (bound.request(), bound.snapshot());
        // SEAM-14 INV-AUZ-62: membership is a per-principal fact; it counts only for the principal it was read for.
        if snap.namespace_member.as_ref() != Some(&req.principal) {
            return Deny(DenyReason::NotMember);
        }
        let action = req.action.as_str();
        match &req.target {
            AuthzTarget::Namespace => {
                // SEAM-14 INV-AUZ-62 OD-AUZ-30: at namespace scope only the namespace owner (tenant root) may act,
                // and only to create a bucket or (S1.14 task 3, pilot action; SEAM-14 §3.9/§3.11.1 text owed in lane
                // nv-stx's docs PR) a principal of the namespace; an absent owner never matches.
                if !Self::OWNER_NAMESPACE_ACTIONS.contains(&action) {
                    return Deny(DenyReason::ActionNotPermitted);
                }
                match &snap.namespace_owner {
                    None => Deny(DenyReason::OwnerUnknown),
                    Some(owner) if *owner == req.principal => Allow,
                    Some(_) => Deny(DenyReason::NotOwner),
                }
            }
            AuthzTarget::Bucket(b) | AuthzTarget::Object(b, _) => {
                if snap.bucket.as_ref() != Some(b) {
                    return Deny(DenyReason::SnapshotMismatch);
                }
                // SEAM-14 INV-AUZ-62: a closed list per target kind; anything else denies (rule 2).
                let allowed_here = if matches!(req.target, AuthzTarget::Bucket(_)) {
                    Self::OWNER_BUCKET_ACTIONS
                } else {
                    Self::OWNER_OBJECT_ACTIONS
                };
                if !allowed_here.contains(&action) {
                    return Deny(DenyReason::ActionNotPermitted);
                }
                // SEAM-14 INV-AUZ-62: the owner, and only the owner; an absent owner never matches (rule 2).
                // The bucket-policy document and ACLs grant nothing here (rule 5): they are never read.
                match &snap.bucket_owner {
                    None => Deny(DenyReason::OwnerUnknown),
                    Some(owner) if *owner == req.principal => Allow,
                    // S4.7 slice 3: a namespace.admin binding of the member allows the bucket limits too
                    Some(_) if role_allows(req, snap) => Allow,
                    Some(_) => Deny(DenyReason::NotOwner),
                }
            }
        }
    }
}

impl AuthorizationEvaluator for OwnerOnlyEvaluator {
    fn identity(&self) -> EvaluatorIdentity {
        EvaluatorIdentity {
            name: Self::NAME.into(),
            generation: 1,
        }
    }

    fn evaluate(
        &self,
        req: &AuthzRequest,
        snap: &PolicySnapshot,
    ) -> Result<AuthzDecision, AuthzError> {
        let (found, complete) = Self::consumed(req, snap);
        let effect = match Self::decide(req, snap) {
            // SEAM-14 INV-AUZ-62: an allow binds every guard it consumed; one the snapshot lacks denies, never a guess
            DecisionEffect::Allow if !complete => DecisionEffect::Deny(DenyReason::GuardMissing),
            e => e,
        };
        // The pairs are a subset of a valid set (distinct keys, within the bound), so this cannot fail. If it ever did,
        // the evaluator fails closed with no decision rather than bind a set it did not read.
        let guards = PolicyGuardSet::new(found).map_err(|_| AuthzError::Unavailable)?;
        Ok(AuthzDecision {
            effect,
            binding: DecisionBinding {
                evaluator: self.identity(),
                principal: req.principal,
                action: req.action.clone(),
                target_digest: target_digest(&req.scope, &req.target),
                policy_generation: snap.policy_generation,
                guards,
            },
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod ct_auz_64 {
    //! CT-AUZ-64 (SEAM-14 0.14 §3.11.1, INV-AUZ-62): both halves of the owner-only evaluator.
    use super::*;
    use nv_stx_types::id::{NamespaceId, TenantId};

    fn id16(b: u8) -> [u8; 16] {
        let mut a = [0u8; 16];
        a[0] = b;
        a[15] = 0x5a;
        a
    }
    fn scope(n: u8) -> NamespaceScope {
        NamespaceScope {
            tenant: TenantId::from_bytes(id16(1)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(n)).unwrap(),
        }
    }
    fn principal(b: u8) -> PrincipalId {
        PrincipalId::from_bytes(id16(b)).unwrap()
    }
    fn bucket(b: u8) -> BucketId {
        BucketId::from_bytes(id16(b)).unwrap()
    }
    fn action(s: &str) -> ActionId {
        s.parse().unwrap()
    }
    fn gen7() -> PolicyGeneration {
        PolicyGeneration::new(7).unwrap()
    }
    const OWNER: u8 = 0x10;
    const OTHER: u8 = 0x11;
    const NS: u8 = 0x20;
    const BKT: u8 = 0x30;
    const NS_OWNER: u8 = 0x12;

    const CRED: u8 = 0x40;
    fn g(n: u64) -> NonZeroU64 {
        NonZeroU64::new(n).unwrap()
    }
    fn credential() -> nv_stx_types::id::CredentialId {
        nv_stx_types::id::CredentialId::from_bytes(id16(CRED)).unwrap()
    }
    /// What an lb reads for one request by `p` (SEAM-14 §3.12 keys, each `Present`): the namespace stripe at the policy
    /// generation, the bucket's policy guard, the credential, `p`'s mirror and the tenant mirror.
    fn read_for(p: PrincipalId) -> Vec<(PolicyGuardKey, NonZeroU64)> {
        vec![
            (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
            (
                PolicyGuardKey::BucketPolicy {
                    bucket: bucket(BKT),
                },
                g(5),
            ),
            (
                PolicyGuardKey::Credential {
                    credential: credential(),
                },
                g(2),
            ),
            (PolicyGuardKey::PrincipalMirror { principal: p }, g(4)),
            (PolicyGuardKey::TenantMirror, g(6)),
        ]
    }
    fn set(pairs: Vec<(PolicyGuardKey, NonZeroU64)>) -> PolicyGuardSet {
        PolicyGuardSet::new(pairs).unwrap()
    }

    /// A snapshot read for bucket BKT with no membership recorded, and the guards read for OWNER; [`effect`] records
    /// the request's principal as a member, with the guards read for it, as an lb that read for that request would.
    /// [`effect_raw`] uses the snapshot as it is.
    fn snap(owner: Option<u8>) -> PolicySnapshot {
        PolicySnapshot {
            role_grants: None,
            scope: scope(NS),
            bucket: Some(bucket(BKT)),
            policy_generation: gen7(),
            bucket_owner: owner.map(principal),
            namespace_owner: Some(principal(NS_OWNER)),
            bucket_policy: None,
            namespace_member: None,
            guards: set(read_for(principal(OWNER))),
        }
    }
    fn req(p: u8, a: &str, t: AuthzTarget) -> AuthzRequest {
        AuthzRequest {
            scope: scope(NS),
            principal: principal(p),
            action: action(a),
            target: t,
        }
    }
    fn obj() -> AuthzTarget {
        AuthzTarget::Object(
            bucket(BKT),
            ObjectKey::from_wire_bytes(b"reports/q3.csv").unwrap(),
        )
    }
    fn effect(r: &AuthzRequest, s: &PolicySnapshot) -> DecisionEffect {
        let mut s = s.clone();
        s.namespace_member = Some(r.principal);
        s.guards = set(read_for(r.principal));
        effect_raw(r, &s)
    }
    fn effect_raw(r: &AuthzRequest, s: &PolicySnapshot) -> DecisionEffect {
        OwnerOnlyEvaluator.evaluate(r, s).unwrap().effect
    }

    #[test]
    fn preserve_owner_reaches_own_bucket_and_objects() {
        for a in ["s3:GetObject", "s3:PutObject", "s3:DeleteObject"] {
            assert_eq!(
                effect(&req(OWNER, a, obj()), &snap(Some(OWNER))),
                DecisionEffect::Allow,
                "{a}"
            );
        }
        for a in ["s3:ListBucket", "s3:ListBuckets"] {
            let r = req(OWNER, a, AuthzTarget::Bucket(bucket(BKT)));
            assert_eq!(effect(&r, &snap(Some(OWNER))), DecisionEffect::Allow, "{a}");
        }
    }

    #[test]
    fn preserve_namespace_owner_creates_bucket() {
        let mut s = snap(None);
        s.bucket = None;
        let r = req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace);
        assert_eq!(effect(&r, &s), DecisionEffect::Allow);
    }

    /// S1.14 task 3, PRESERVE: the namespace owner may create a principal of the namespace (`nvstx:CreateTenantPrincipal`
    /// on the `Namespace` target), exactly as it may create a bucket (OD-AUZ-30).
    #[test]
    fn preserve_namespace_owner_creates_tenant_principal() {
        let mut s = snap(None);
        s.bucket = None;
        let r = req(
            NS_OWNER,
            "nvstx:CreateTenantPrincipal",
            AuthzTarget::Namespace,
        );
        assert_eq!(effect(&r, &s), DecisionEffect::Allow);
    }

    /// S1.14 task 3, DENY (the XO's: an ordinary principal's signed CreateTenantPrincipal is refused): a member who is
    /// not the namespace owner is `NotOwner`, an unread owner is `OwnerUnknown`, a non-member is `NotMember`, and the
    /// action on a bucket target is not permitted even for that bucket's owner. Paired with the PRESERVE above.
    #[test]
    fn deny_create_tenant_principal_to_anyone_but_the_namespace_owner() {
        const A: &str = "nvstx:CreateTenantPrincipal";
        let mut s = snap(Some(OWNER));
        s.bucket = None;
        // an ordinary member of the namespace
        let r = req(OTHER, A, AuthzTarget::Namespace);
        assert_eq!(effect(&r, &s), DecisionEffect::Deny(DenyReason::NotOwner));
        // a bucket's owner is not the namespace owner
        let r = req(OWNER, A, AuthzTarget::Namespace);
        assert_eq!(effect(&r, &s), DecisionEffect::Deny(DenyReason::NotOwner));
        // no owner read: nobody is the owner
        let mut unread = s.clone();
        unread.namespace_owner = None;
        let r = req(NS_OWNER, A, AuthzTarget::Namespace);
        assert_eq!(
            effect(&r, &unread),
            DecisionEffect::Deny(DenyReason::OwnerUnknown)
        );
        // membership read for another principal never counts, even for the owner's request
        let mut other_member = s.clone();
        other_member.namespace_member = Some(principal(OTHER));
        other_member.guards = set(read_for(principal(NS_OWNER)));
        assert_eq!(
            effect_raw(&r, &other_member),
            DecisionEffect::Deny(DenyReason::NotMember)
        );
        // on a bucket target the action is outside the closed list, even for that bucket's owner
        let b = req(
            OWNER,
            "nvstx:CreateTenantPrincipal",
            AuthzTarget::Bucket(bucket(BKT)),
        );
        assert_eq!(
            effect(&b, &snap(Some(OWNER))),
            DecisionEffect::Deny(DenyReason::ActionNotPermitted)
        );
        // the paired PRESERVE on the same fixture: the namespace owner is allowed
        assert_eq!(effect(&r, &s), DecisionEffect::Allow);
    }

    /// S4.7 (XO ruling (d), interim: owner): the four identity-mapping actions on the `Namespace` target. ALLOW: the
    /// namespace owner, for each. DENY on the same fixture: an ordinary member (`NotOwner`), a bucket's owner who is not
    /// the namespace owner (`NotOwner`), no owner read (`OwnerUnknown`), and each action on a bucket target, even for
    /// that bucket's owner (`ActionNotPermitted`).
    /// S4.7 (WP-D3-07, interim: owner): the three folder-security actions likewise, on the same fixture.
    #[test]
    fn identity_mapping_actions_are_the_namespace_owners_alone() {
        let mut s = snap(Some(OWNER));
        s.bucket = None;
        let mut unread = s.clone();
        unread.namespace_owner = None;
        for a in [
            "nvstx:PutIdentityMapping",
            "nvstx:GetIdentityMapping",
            "nvstx:DeleteIdentityMapping",
            "nvstx:ListIdentityMappings",
            "nvstx:PutFolderSecurity",
            "nvstx:GetFolderSecurity",
            "nvstx:DeleteFolderSecurity",
        ] {
            let owner = req(NS_OWNER, a, AuthzTarget::Namespace);
            assert_eq!(effect(&owner, &s), DecisionEffect::Allow, "{a}");
            assert_eq!(
                effect(&req(OTHER, a, AuthzTarget::Namespace), &s),
                DecisionEffect::Deny(DenyReason::NotOwner),
                "{a}"
            );
            assert_eq!(
                effect(&req(OWNER, a, AuthzTarget::Namespace), &s),
                DecisionEffect::Deny(DenyReason::NotOwner),
                "{a}"
            );
            assert_eq!(
                effect(&owner, &unread),
                DecisionEffect::Deny(DenyReason::OwnerUnknown),
                "{a}"
            );
            assert_eq!(
                effect(
                    &req(OWNER, a, AuthzTarget::Bucket(bucket(BKT))),
                    &snap(Some(OWNER))
                ),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a}"
            );
        }
    }

    /// WP-D2-05 task 2 PR-2 (SEAM-14 §3.16, pilot actions): a destination grant is the bucket owner's to create or
    /// revoke. DENY: a member who does not own the bucket (`NotOwner`), the namespace owner who does not own it, an unread
    /// owner (`OwnerUnknown`), and either action on the namespace or an object target (`ActionNotPermitted`). ALLOW, on
    /// the same fixture: the bucket's owner, for both. SEAM-21 slice 1: the bucket-limits read and write likewise.
    #[test]
    fn destination_grant_writes_are_the_bucket_owners_only() {
        let bkt = || AuthzTarget::Bucket(bucket(BKT));
        for a in [
            "nvstx:CreateDestinationGrant",
            "nvstx:RevokeDestinationGrant",
            "nvstx:GetBucketLimits",
            "nvstx:PutBucketLimits",
        ] {
            let s = snap(Some(OWNER));
            for who in [OTHER, NS_OWNER] {
                assert_eq!(
                    effect(&req(who, a, bkt()), &s),
                    DecisionEffect::Deny(DenyReason::NotOwner),
                    "{a} by a non-owner"
                );
            }
            assert_eq!(
                effect(&req(OWNER, a, bkt()), &snap(None)),
                DecisionEffect::Deny(DenyReason::OwnerUnknown),
                "{a} with no owner read"
            );
            // the namespace target, even for the namespace owner, with the namespace read (no bucket)
            let mut unbucketed = snap(Some(OWNER));
            unbucketed.bucket = None;
            assert_eq!(
                effect(&req(NS_OWNER, a, AuthzTarget::Namespace), &unbucketed),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a} on the namespace target"
            );
            assert_eq!(
                effect(&req(OWNER, a, obj()), &s),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a} on an object target"
            );
            // ALLOW: the bucket's owner
            assert_eq!(
                effect(&req(OWNER, a, bkt()), &s),
                DecisionEffect::Allow,
                "{a} by the owner"
            );
        }
    }

    #[test]
    fn preserve_binding_matches_the_request() {
        let r = req(OWNER, "s3:GetObject", obj());
        let d = OwnerOnlyEvaluator.evaluate(&r, &snap(Some(OWNER))).unwrap();
        assert_eq!(d.binding.evaluator.name.as_ref(), "core.owner-only");
        assert_eq!(d.binding.evaluator.generation, 1);
        assert_eq!(d.binding.principal, principal(OWNER));
        assert_eq!(d.binding.action, action("s3:GetObject"));
        assert_eq!(d.binding.policy_generation, gen7());
        assert_eq!(d.binding.target_digest, target_digest(&scope(NS), &obj()));
        // The digest separates targets: another key, the bucket itself and the namespace all differ.
        let other_key = AuthzTarget::Object(
            bucket(BKT),
            ObjectKey::from_wire_bytes(b"reports/q4.csv").unwrap(),
        );
        let digests = [
            target_digest(&scope(NS), &obj()),
            target_digest(&scope(NS), &other_key),
            target_digest(&scope(NS), &AuthzTarget::Bucket(bucket(BKT))),
            target_digest(&scope(NS), &AuthzTarget::Namespace),
            target_digest(&scope(NS + 1), &obj()),
        ];
        for i in 0..digests.len() {
            for j in (i + 1)..digests.len() {
                assert_ne!(digests[i], digests[j], "{i} vs {j}");
            }
        }
    }

    #[test]
    fn deny_non_owner_and_unknown_owner() {
        assert_eq!(
            effect(&req(OTHER, "s3:GetObject", obj()), &snap(Some(OWNER))),
            DecisionEffect::Deny(DenyReason::NotOwner)
        );
        assert_eq!(
            effect(&req(OWNER, "s3:GetObject", obj()), &snap(None)),
            DecisionEffect::Deny(DenyReason::OwnerUnknown)
        );
        let r = req(OTHER, "s3:ListBuckets", AuthzTarget::Bucket(bucket(BKT)));
        assert_eq!(
            effect(&r, &snap(Some(OWNER))),
            DecisionEffect::Deny(DenyReason::NotOwner)
        );
    }

    #[test]
    fn deny_policy_document_grants_nothing() {
        // A document naming the non-owner as allowed: core never reads it.
        let mut s = snap(Some(OWNER));
        let doc = br#"{"version":"nv-stx-bucket-policy/1","statements":[{"effect":"allow","actions":["s3:*"]}]}"#;
        s.bucket_policy = Some((3, doc.to_vec()));
        assert_eq!(
            effect(&req(OTHER, "s3:GetObject", obj()), &s),
            DecisionEffect::Deny(DenyReason::NotOwner)
        );
        // The owner is unaffected by its presence.
        assert_eq!(
            effect(&req(OWNER, "s3:GetObject", obj()), &s),
            DecisionEffect::Allow
        );
    }

    #[test]
    fn deny_snapshot_for_another_bucket_or_namespace() {
        // The owner of bucket BKT must not reach bucket BKT+1 with BKT's snapshot.
        let r = req(
            OWNER,
            "s3:GetObject",
            AuthzTarget::Object(bucket(BKT + 1), ObjectKey::from_wire_bytes(b"a").unwrap()),
        );
        assert_eq!(
            effect(&r, &snap(Some(OWNER))),
            DecisionEffect::Deny(DenyReason::SnapshotMismatch)
        );
        let mut s = snap(Some(OWNER));
        s.scope = scope(NS + 1);
        assert_eq!(
            effect(&req(OWNER, "s3:GetObject", obj()), &s),
            DecisionEffect::Deny(DenyReason::SnapshotMismatch)
        );
        let mut s = snap(Some(OWNER));
        s.bucket = None;
        assert_eq!(
            effect(&req(OWNER, "s3:GetObject", obj()), &s),
            DecisionEffect::Deny(DenyReason::SnapshotMismatch)
        );
    }

    /// CT-AUZ-18 (SEAM-14 §10, runtime ownership half): the evaluator never decides on a snapshot read for another
    /// namespace: not another namespace of the same tenant, and not the same namespace ID under another tenant. The
    /// snapshot read for the request's own scope still allows the owner. The compile-time scope-type half has no
    /// code on main yet (WP-M0-07 open item).
    #[test]
    fn ct_auz_18_a_snapshot_read_for_another_namespace_is_refused() {
        let own = || req(OWNER, "s3:GetObject", obj());
        // DENY: another namespace of the same tenant.
        let mut s = snap(Some(OWNER));
        s.scope = scope(NS + 1);
        assert_eq!(
            effect(&own(), &s),
            DecisionEffect::Deny(DenyReason::SnapshotMismatch)
        );
        // DENY: the same namespace ID under another tenant.
        let mut s = snap(Some(OWNER));
        s.scope = NamespaceScope {
            tenant: TenantId::from_bytes(id16(2)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(NS)).unwrap(),
        };
        assert_eq!(
            effect(&own(), &s),
            DecisionEffect::Deny(DenyReason::SnapshotMismatch)
        );
        // ALLOW: the snapshot read for the request's own scope.
        assert_eq!(effect(&own(), &snap(Some(OWNER))), DecisionEffect::Allow);
    }

    /// CT-AUZ-18 (scope-type half): `ScopedSnapshot::bind` is the only way to the typed view (the compile_fail
    /// doctests on `ScopedSnapshot` show it cannot be assembled or outlive its snapshot). DENY: a snapshot of another
    /// namespace of the tenant, of the same namespace ID under another tenant, or of another bucket is never bound;
    /// ALLOW: the request's own snapshot binds, and the view hands back exactly that request and snapshot.
    #[test]
    fn ct_auz_18_the_scoped_view_binds_only_the_requests_own_snapshot() {
        let r = req(OWNER, "s3:GetObject", obj());
        let mut other_ns = snap(Some(OWNER));
        other_ns.scope = scope(NS + 1);
        let mut other_tenant = snap(Some(OWNER));
        other_tenant.scope = NamespaceScope {
            tenant: TenantId::from_bytes(id16(2)).unwrap(),
            namespace: NamespaceId::from_bytes(id16(NS)).unwrap(),
        };
        let mut other_bucket = snap(Some(OWNER));
        other_bucket.bucket = Some(bucket(BKT + 1));
        for s in [&other_ns, &other_tenant, &other_bucket] {
            assert_eq!(
                ScopedSnapshot::bind(&r, s).err(),
                Some(DenyReason::SnapshotMismatch)
            );
        }
        let own = snap(Some(OWNER));
        let view = ScopedSnapshot::bind(&r, &own).unwrap();
        assert!(core::ptr::eq(view.request(), &r));
        assert!(core::ptr::eq(view.snapshot(), &own));
        // a namespace-scoped request binds a namespace snapshot whatever bucket it was read for
        let ns_req = req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace);
        assert!(ScopedSnapshot::bind(&ns_req, &own).is_ok());
        assert!(ScopedSnapshot::bind(&ns_req, &other_ns).is_err());
    }

    #[test]
    fn deny_namespace_actions_except_owner_create_and_other_actions() {
        let mut s = snap(None);
        s.bucket = None;
        // OD-AUZ-30 (XO ruling): a member who is not the namespace owner may not create a bucket.
        assert_eq!(
            effect(&req(OTHER, "s3:CreateBucket", AuthzTarget::Namespace), &s),
            DecisionEffect::Deny(DenyReason::NotOwner)
        );
        // A non-member, the namespace owner's identity notwithstanding the snapshot, is refused first.
        assert_eq!(
            effect_raw(
                &req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace),
                &s
            ),
            DecisionEffect::Deny(DenyReason::NotMember)
        );
        let mut unknown = s.clone();
        unknown.namespace_owner = None;
        assert_eq!(
            effect(
                &req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace),
                &unknown
            ),
            DecisionEffect::Deny(DenyReason::OwnerUnknown)
        );
        for a in ["s3:ListBuckets", "s3:GetObject", "mgmt:system.users.list"] {
            assert_eq!(
                effect(&req(OWNER, a, AuthzTarget::Namespace), &s),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a}"
            );
        }
        // A management action on the owner's own bucket is still denied: management has its own path.
        let r = req(
            OWNER,
            "mgmt:system.users.list",
            AuthzTarget::Bucket(bucket(BKT)),
        );
        assert_eq!(
            effect(&r, &snap(Some(OWNER))),
            DecisionEffect::Deny(DenyReason::ActionNotPermitted)
        );
        // Not on the closed list: CreateBucket on a bucket, an unregistered action, retention bypass, a writer
        // lock and a security-descriptor write; only a provider can grant these.
        for a in [
            "s3:CreateBucket",
            "s3:NoSuchAction",
            "s3:BypassGovernanceRetention",
            "nvstx:WriterLockBreak",
            "nvstx:WriteSecurityDescriptor",
        ] {
            let r = req(OWNER, a, obj());
            assert_eq!(
                effect(&r, &snap(Some(OWNER))),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a}"
            );
        }
        // S4.6 slice 3 (the SEAM-14 owner's ruling of 9 November 2026): the administrative break is denied for the
        // namespace owner too, on the object and on its bucket; only a selected evaluator grants it
        for target in [obj(), AuthzTarget::Bucket(bucket(BKT))] {
            let r = req(NS_OWNER, "nvstx:WriterLockBreak", target);
            assert!(
                matches!(effect(&r, &snap(Some(NS_OWNER))), DecisionEffect::Deny(_)),
                "the namespace owner breaks no lock"
            );
        }
    }

    /// S4.6 Object Lock slice 2 (the SEAM-14 owner's Q1 OK, 10 November 2026). ALLOW: the bucket owner, for
    /// `s3:PutObjectRetention` and `s3:GetObjectRetention` on its object. DENY: a member who does not own the bucket and
    /// the namespace owner (`NotOwner`), a request scoped to another namespace (the snapshot does not pair), and
    /// `s3:BypassGovernanceRetention` for the owner itself (on neither owner list; only a provider grants it).
    #[test]
    fn retention_is_the_bucket_owners_and_the_bypass_never_is() {
        let s = snap(Some(OWNER));
        for a in ["s3:PutObjectRetention", "s3:GetObjectRetention"] {
            assert_eq!(
                effect(&req(OWNER, a, obj()), &s),
                DecisionEffect::Allow,
                "{a}"
            );
            for who in [OTHER, NS_OWNER] {
                assert_eq!(
                    effect(&req(who, a, obj()), &s),
                    DecisionEffect::Deny(DenyReason::NotOwner),
                    "{a} by a non-owner"
                );
            }
            let mut foreign = req(OWNER, a, obj());
            foreign.scope = scope(NS + 1);
            assert!(
                OwnerOnlyEvaluator
                    .evaluate(&foreign, &s)
                    .map_or(true, |d| d.effect != DecisionEffect::Allow),
                "{a} from another namespace"
            );
            assert!(!OwnerOnlyEvaluator::OBJECT_LOCK_ACTIONS.contains(&a), "{a}");
        }
        assert_eq!(
            effect(&req(OWNER, "s3:BypassGovernanceRetention", obj()), &s),
            DecisionEffect::Deny(DenyReason::ActionNotPermitted)
        );
        for list in [
            OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS,
            OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS,
        ] {
            assert!(!list.contains(&"s3:BypassGovernanceRetention"));
        }
    }

    #[test]
    fn preserve_every_listed_action_for_the_owner_only_on_its_target_kind() {
        let bkt = || AuthzTarget::Bucket(bucket(BKT));
        for (list, target) in [
            (
                OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS,
                bkt as fn() -> AuthzTarget,
            ),
            (
                OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS,
                obj as fn() -> AuthzTarget,
            ),
        ] {
            for a in list {
                let r = req(OWNER, a, target());
                assert_eq!(effect(&r, &snap(Some(OWNER))), DecisionEffect::Allow, "{a}");
                let r = req(OTHER, a, target());
                assert_eq!(
                    effect(&r, &snap(Some(OWNER))),
                    DecisionEffect::Deny(DenyReason::NotOwner),
                    "{a}"
                );
            }
        }
    }

    #[test]
    fn deny_action_on_the_wrong_target_kind() {
        // A bucket action on an object target, and an object action on a bucket target, are refused.
        for a in OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS {
            assert_eq!(
                effect(&req(OWNER, a, obj()), &snap(Some(OWNER))),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a}"
            );
        }
        for a in OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS {
            let r = req(OWNER, a, AuthzTarget::Bucket(bucket(BKT)));
            assert_eq!(
                effect(&r, &snap(Some(OWNER))),
                DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                "{a}"
            );
        }
    }

    #[test]
    fn deny_object_lock_actions_to_the_owner() {
        // Object Lock is the versioning/lock provider's: with no provider the pipeline answers 501 first, and
        // owner-only never allows these, on either target kind.
        for a in OwnerOnlyEvaluator::OBJECT_LOCK_ACTIONS {
            for t in [obj(), AuthzTarget::Bucket(bucket(BKT))] {
                assert_eq!(
                    effect(&req(OWNER, a, t), &snap(Some(OWNER))),
                    DecisionEffect::Deny(DenyReason::ActionNotPermitted),
                    "{a}"
                );
            }
            assert!(!OwnerOnlyEvaluator::OWNER_BUCKET_ACTIONS.contains(a), "{a}");
            assert!(!OwnerOnlyEvaluator::OWNER_OBJECT_ACTIONS.contains(a), "{a}");
        }
    }

    #[test]
    fn deny_membership_read_for_another_principal() {
        // A snapshot whose membership was read for the owner, reused for another principal, lends nothing.
        let mut s = snap(Some(OTHER));
        s.namespace_member = Some(principal(OWNER));
        assert_eq!(
            effect_raw(&req(OTHER, "s3:GetObject", obj()), &s),
            DecisionEffect::Deny(DenyReason::NotMember)
        );
        let mut ns = snap(None);
        ns.bucket = None;
        ns.namespace_member = Some(principal(OWNER));
        assert_eq!(
            effect_raw(
                &req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace),
                &ns
            ),
            DecisionEffect::Deny(DenyReason::NotMember)
        );
        // The bucket owner who is not (or no longer) a member is refused: ownership alone grants nothing.
        let mut s = snap(Some(OWNER));
        s.namespace_member = None;
        assert_eq!(
            effect_raw(&req(OWNER, "s3:GetObject", obj()), &s),
            DecisionEffect::Deny(DenyReason::NotMember)
        );
    }

    /// A member snapshot for `p` whose guards are those read for `p` with every pair `drop` names removed.
    fn snap_without(p: u8, drop: impl Fn(&PolicyGuardKey) -> bool) -> PolicySnapshot {
        let mut s = snap(Some(OWNER));
        s.namespace_member = Some(principal(p));
        s.guards = set(read_for(principal(p))
            .into_iter()
            .filter(|(k, _)| !drop(k))
            .collect());
        s
    }

    /// PRESERVE (P5-3d-3a, SEAM-14 §3.11 `DecisionBinding.guards`): an allowed decision binds exactly the pairs it
    /// consumed, at the generations read. For a bucket or object target that is the stripe, the bucket's policy guard,
    /// the principal's mirror and the tenant mirror. For the namespace target there is no bucket guard.
    #[test]
    fn preserve_binding_guards_are_exactly_the_consumed_pairs_per_target_kind() {
        let bucket_kind = |p: u8| {
            set(vec![
                (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
                (
                    PolicyGuardKey::BucketPolicy {
                        bucket: bucket(BKT),
                    },
                    g(5),
                ),
                (
                    PolicyGuardKey::PrincipalMirror {
                        principal: principal(p),
                    },
                    g(4),
                ),
                (PolicyGuardKey::TenantMirror, g(6)),
            ])
        };
        let s = snap_without(OWNER, |_| false);
        for (a, t) in [
            ("s3:GetObject", obj()),
            ("s3:ListBucket", AuthzTarget::Bucket(bucket(BKT))),
        ] {
            let d = OwnerOnlyEvaluator.evaluate(&req(OWNER, a, t), &s).unwrap();
            assert_eq!(d.effect, DecisionEffect::Allow, "{a}");
            assert_eq!(d.binding.guards, bucket_kind(OWNER), "{a}");
        }
        let mut ns = snap_without(NS_OWNER, |_| false);
        ns.bucket = None;
        let d = OwnerOnlyEvaluator
            .evaluate(
                &req(NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace),
                &ns,
            )
            .unwrap();
        assert_eq!(d.effect, DecisionEffect::Allow);
        assert_eq!(
            d.binding.guards,
            set(vec![
                (PolicyGuardKey::NsPolicy { stripe: 3 }, g(7)),
                (
                    PolicyGuardKey::PrincipalMirror {
                        principal: principal(NS_OWNER),
                    },
                    g(4),
                ),
                (PolicyGuardKey::TenantMirror, g(6)),
            ])
        );
    }

    /// DENY (P5-3d-3a): the credential pair is never consumed, though the snapshot holds it. The kernel's acceptance
    /// binds `Credential(c)` at the authority's generation; an evaluator never supplies it.
    #[test]
    fn deny_the_credential_pair_is_never_in_the_binding() {
        let cred = PolicyGuardKey::Credential {
            credential: credential(),
        };
        let s = snap_without(OWNER, |_| false);
        assert!(s.guards.pairs().any(|(k, _)| *k == cred), "harness");
        let mut ns = snap_without(NS_OWNER, |_| false);
        ns.bucket = None;
        for (p, a, t, s) in [
            (OWNER, "s3:GetObject", obj(), &s),
            (OWNER, "s3:ListBucket", AuthzTarget::Bucket(bucket(BKT)), &s),
            (NS_OWNER, "s3:CreateBucket", AuthzTarget::Namespace, &ns),
        ] {
            let d = OwnerOnlyEvaluator.evaluate(&req(p, a, t), s).unwrap();
            assert_eq!(d.effect, DecisionEffect::Allow, "{a}");
            assert!(!d.binding.guards.pairs().any(|(k, _)| *k == cred), "{a}");
        }
    }

    /// DENY (P5-3d-3a): an object or bucket decision whose snapshot lacks a consumed pair denies `GuardMissing`, and its
    /// binding holds only the pairs found, never a guessed one. The cases are no `BucketPolicy` pair, a `BucketPolicy` pair
    /// of another bucket only, no mirror for this principal, no tenant mirror, no `NsPolicy` stripe and two stripes. The
    /// paired PRESERVE is the full read above.
    #[test]
    fn deny_a_missing_consumed_pair_is_guard_missing() {
        let r = req(OWNER, "s3:GetObject", obj());
        let missing_bucket =
            snap_without(OWNER, |k| matches!(k, PolicyGuardKey::BucketPolicy { .. }));
        let d = OwnerOnlyEvaluator.evaluate(&r, &missing_bucket).unwrap();
        assert_eq!(d.effect, DecisionEffect::Deny(DenyReason::GuardMissing));
        assert!(
            !d.binding
                .guards
                .pairs()
                .any(|(k, _)| matches!(k, PolicyGuardKey::BucketPolicy { .. })),
            "a bucket guard was bound that the snapshot did not hold"
        );
        let mut other_bucket = missing_bucket.clone();
        let mut pairs: Vec<_> = other_bucket
            .guards
            .pairs()
            .map(|(k, g)| (k.clone(), g))
            .collect();
        pairs.push((
            PolicyGuardKey::BucketPolicy {
                bucket: bucket(BKT + 1),
            },
            g(5),
        ));
        other_bucket.guards = set(pairs);
        let mut two_stripes = snap_without(OWNER, |_| false);
        let mut pairs: Vec<_> = two_stripes
            .guards
            .pairs()
            .map(|(k, g)| (k.clone(), g))
            .collect();
        pairs.push((PolicyGuardKey::NsPolicy { stripe: 9 }, g(7)));
        two_stripes.guards = set(pairs);
        let cases = [
            ("bucket guard of another bucket only", other_bucket),
            (
                "no mirror for this principal",
                snap_without(OWNER, |k| {
                    matches!(k, PolicyGuardKey::PrincipalMirror { .. })
                }),
            ),
            (
                "no tenant mirror",
                snap_without(OWNER, |k| *k == PolicyGuardKey::TenantMirror),
            ),
            (
                "no stripe",
                snap_without(OWNER, |k| matches!(k, PolicyGuardKey::NsPolicy { .. })),
            ),
            ("two stripes", two_stripes),
        ];
        for (what, s) in &cases {
            for t in [obj(), AuthzTarget::Bucket(bucket(BKT))] {
                let a = if matches!(t, AuthzTarget::Bucket(_)) {
                    "s3:ListBucket"
                } else {
                    "s3:GetObject"
                };
                assert_eq!(
                    OwnerOnlyEvaluator
                        .evaluate(&req(OWNER, a, t), s)
                        .unwrap()
                        .effect,
                    DecisionEffect::Deny(DenyReason::GuardMissing),
                    "{what}"
                );
            }
        }
        // The mirror of another principal does not stand in for the requester's.
        let mut foreign_mirror = snap_without(OWNER, |k| {
            matches!(k, PolicyGuardKey::PrincipalMirror { .. })
        });
        let mut pairs: Vec<_> = foreign_mirror
            .guards
            .pairs()
            .map(|(k, g)| (k.clone(), g))
            .collect();
        pairs.push((
            PolicyGuardKey::PrincipalMirror {
                principal: principal(OTHER),
            },
            g(4),
        ));
        foreign_mirror.guards = set(pairs);
        assert_eq!(
            OwnerOnlyEvaluator
                .evaluate(&r, &foreign_mirror)
                .unwrap()
                .effect,
            DecisionEffect::Deny(DenyReason::GuardMissing)
        );
    }

    fn selection_bytes(selected: bool) -> Vec<u8> {
        use nv_stx_types::id::{PackageId, ReleaseId};
        let mut w = Writer::new();
        if selected {
            w.u16(0x0002);
            PackageId::from_bytes(id16(0x40)).unwrap().encode(&mut w);
            ReleaseId::from_bytes(id16(0x41)).unwrap().encode(&mut w);
            w.raw(&[7u8; 32]);
        } else {
            Selection::<ProviderRef>::None.encode(&mut w);
        }
        w.into_bytes()
    }

    #[test]
    fn preserve_explicit_none_chooses_owner_only() {
        let c = choose_evaluator(Some(&selection_bytes(false))).unwrap();
        assert_eq!(c, EvaluatorChoice::OwnerOnly);
        // Owner-only never consults the provider table.
        let e =
            resolve_evaluator(&c, |_| panic!("owner-only must not look up a provider")).unwrap();
        assert_eq!(e.identity().name.as_ref(), OwnerOnlyEvaluator::NAME);
    }

    #[test]
    fn preserve_selected_admitted_provider_is_used() {
        let c = choose_evaluator(Some(&selection_bytes(true))).unwrap();
        let EvaluatorChoice::Provider(p) = &c else {
            panic!("expected a provider choice")
        };
        struct Fake;
        impl AuthorizationEvaluator for Fake {
            fn identity(&self) -> EvaluatorIdentity {
                EvaluatorIdentity {
                    name: "fake.provider".into(),
                    generation: 3,
                }
            }
            fn evaluate(
                &self,
                _: &AuthzRequest,
                _: &PolicySnapshot,
            ) -> Result<AuthzDecision, AuthzError> {
                Err(AuthzError::Unsupported)
            }
        }
        let want = *p;
        let e = resolve_evaluator(&c, |got| {
            assert_eq!(*got, want);
            Some(Arc::new(Fake) as Arc<dyn AuthorizationEvaluator>)
        })
        .unwrap();
        assert_eq!(e.identity().name.as_ref(), "fake.provider");
    }

    #[test]
    fn deny_missing_or_invalid_selection_never_owner_only() {
        // Rule 8: an absent field is not "no provider".
        assert_eq!(choose_evaluator(None), Err(ChoiceError::SelectionMissing));
        // Undecodable: an unknown variant code, a truncated provider and trailing bytes.
        assert!(matches!(
            choose_evaluator(Some(&[0x00, 0x03])),
            Err(ChoiceError::SelectionInvalid(_))
        ));
        let full = selection_bytes(true);
        assert!(matches!(
            choose_evaluator(Some(&full[..full.len() - 1])),
            Err(ChoiceError::SelectionInvalid(_))
        ));
        let mut extra = selection_bytes(false);
        extra.push(0);
        assert!(matches!(
            choose_evaluator(Some(&extra)),
            Err(ChoiceError::SelectionInvalid(_))
        ));
        assert!(matches!(
            choose_evaluator(Some(&[])),
            Err(ChoiceError::SelectionInvalid(_))
        ));
    }

    #[test]
    fn deny_selected_but_unavailable_provider_never_owner_only() {
        let c = choose_evaluator(Some(&selection_bytes(true))).unwrap();
        assert_eq!(
            resolve_evaluator(&c, |_| None).err(),
            Some(ChoiceError::ProviderUnavailable)
        );
    }

    #[test]
    fn usable_as_a_shared_trait_object() {
        let e: std::sync::Arc<dyn AuthorizationEvaluator> = std::sync::Arc::new(OwnerOnlyEvaluator);
        let mut s = snap(Some(OWNER));
        s.namespace_member = Some(principal(OWNER));
        let d = e.evaluate(&req(OWNER, "s3:GetObject", obj()), &s).unwrap();
        assert_eq!(d.effect, DecisionEffect::Allow);
        assert_eq!(AUTHZ_EVALUATOR_API, (1, 0));
    }
}
