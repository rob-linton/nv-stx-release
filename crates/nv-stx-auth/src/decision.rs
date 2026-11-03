//! The authorization-provider contract and the zero-provider owner-only evaluator (SEAM-14 §3.11, §3.11.1).
//!
//! `AuthorizationEvaluator` is the SEAM-16 family `nv-stx.authz.v1`: product policy (role bindings, bucket policy,
//! credential restriction) and ACLs are evaluated by a provider package, never by core (operator directives of
//! 3 November 2026). Core ships one evaluator, [`OwnerOnlyEvaluator`], used only when a namespace selects no
//! provider: owner-only, private by default, fail closed. It never parses a bucket-policy document or an ACL.
//!
//! Evaluation is synchronous and pure over a [`PolicySnapshot`] the caller read for this request (nv-stx-lb reads it
//! through SEAM-03 `ReadPolicyState` after SigV4 and before minting the capability).

use std::sync::Arc;

use aws_lc_rs::digest;
use nv_stx_types::ActionId;
use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::generation::PolicyGeneration;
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
    ];

    /// The closed list of object-scoped data actions an owner may take on objects in their own bucket (target
    /// `Object`): the object rows of the §3.10 S3 action map. Not here, so only a provider can grant them:
    /// `s3:BypassGovernanceRetention`, the writer-lock actions and the security-descriptor actions. The Object Lock
    /// actions are not here either: see [`Self::OBJECT_LOCK_ACTIONS`].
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
    ];

    /// The Object Lock actions. They are on neither owner list. Object Lock is the versioning/lock provider's
    /// (operator answer 13:3x, 3 November 2026), so with no such provider the request pipeline answers 501
    /// `ERR_FEATURE_NOT_INSTALLED` before authorization, and this evaluator denies them if asked (§3.11.1 rule 2).
    pub const OBJECT_LOCK_ACTIONS: &'static [&'static str] = &[
        "s3:PutBucketObjectLockConfiguration",
        "s3:GetBucketObjectLockConfiguration",
        "s3:PutObjectRetention",
        "s3:GetObjectRetention",
        "s3:PutObjectLegalHold",
        "s3:GetObjectLegalHold",
    ];

    fn decide(req: &AuthzRequest, snap: &PolicySnapshot) -> DecisionEffect {
        use DecisionEffect::{Allow, Deny};
        // SEAM-14 INV-AUZ-62: the snapshot must be the one read for this request (rule 1).
        if snap.scope != req.scope {
            return Deny(DenyReason::SnapshotMismatch);
        }
        // SEAM-14 INV-AUZ-62: membership is a per-principal fact; it counts only for the principal it was read for.
        if snap.namespace_member.as_ref() != Some(&req.principal) {
            return Deny(DenyReason::NotMember);
        }
        let action = req.action.as_str();
        match &req.target {
            AuthzTarget::Namespace => {
                // SEAM-14 INV-AUZ-62 OD-AUZ-30: at namespace scope only the namespace owner (tenant root) may act,
                // and only to create a bucket; an absent owner never matches.
                if action != "s3:CreateBucket" {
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
        Ok(AuthzDecision {
            effect: Self::decide(req, snap),
            binding: DecisionBinding {
                evaluator: self.identity(),
                principal: req.principal,
                action: req.action.clone(),
                target_digest: target_digest(&req.scope, &req.target),
                policy_generation: snap.policy_generation,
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

    /// A snapshot read for bucket BKT with no membership recorded; [`effect`] records the request's principal as a
    /// member, as an lb that read membership for that request would. [`effect_raw`] uses the snapshot as it is.
    fn snap(owner: Option<u8>) -> PolicySnapshot {
        PolicySnapshot {
            scope: scope(NS),
            bucket: Some(bucket(BKT)),
            policy_generation: gen7(),
            bucket_owner: owner.map(principal),
            namespace_owner: Some(principal(NS_OWNER)),
            bucket_policy: None,
            namespace_member: None,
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
