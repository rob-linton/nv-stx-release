//! `kernel::authority::accept_decision` (SEAM-14 §3.11 "Kernel acceptance" steps 2-4; D36 P5-3d-3a G1): the kernel
//! accepts an evaluator's decision only when it is bound to this request and to guard values that were read. It then
//! binds the credential and computes the guard set's encoding and digest once. This sits behind the feature
//! `capabilities`, like every other nv-stx-auth use in the kernel (SEAM-01 `[kernel-features]`: nv-stx-lb).
//!
//! [`AcceptedDecision`] is sealed. It has private fields, no `Clone` and no public product constructor, so only
//! [`accept_decision`] produces the guard set, its DM-CBE bytes and its digest. `capability::issue` takes it, never a
//! free set or digest:
//!
//! ```
//! // the compiling twin of the refusals below: accessors only
//! fn digest(d: &nv_stx_kernel::authority::AcceptedDecision) -> [u8; 16] {
//!     d.guard_digest()
//! }
//! ```
//!
//! ```compile_fail
//! // SEAM-14 INV-AUZ-21: no struct literal outside the kernel
//! let _ = nv_stx_kernel::authority::AcceptedDecision {
//!     guards: unreachable!(),
//!     guard_bytes: unreachable!(),
//!     guard_digest: unreachable!(),
//!     principal: unreachable!(),
//!     scope: unreachable!(),
//!     target_digest: unreachable!(),
//! };
//! ```
//!
//! ```compile_fail
//! // SEAM-14 INV-AUZ-21: no copy of an accepted decision
//! fn copy(
//!     d: &nv_stx_kernel::authority::AcceptedDecision,
//! ) -> nv_stx_kernel::authority::AcceptedDecision {
//!     d.clone()
//! }
//! ```
//!
//! Acceptance takes the bound S3 input, which always holds the verified credential, never an authority (a test
//! authority holds none):
//!
//! ```
//! // the compiling twin of the refusal below: the same call with the bound input
//! fn accept(
//!     a: &nv_stx_kernel::authority::S3AuthorityInput,
//!     s: &nv_stx_types::guard::PolicyGuardSet,
//!     t: &nv_stx_auth::decision::AuthzTarget,
//!     x: &nv_stx_types::ActionId,
//!     d: &nv_stx_auth::decision::AuthzDecision,
//! ) {
//!     let _ = nv_stx_kernel::authority::accept_decision(a, s, t, x, d);
//! }
//! ```
//!
//! ```compile_fail
//! // SEAM-14 INV-AUZ-30: no acceptance without a verified credential
//! fn accept(
//!     a: &nv_stx_kernel::authority::AuthenticatedNamespaceAuthority,
//!     s: &nv_stx_types::guard::PolicyGuardSet,
//!     t: &nv_stx_auth::decision::AuthzTarget,
//!     x: &nv_stx_types::ActionId,
//!     d: &nv_stx_auth::decision::AuthzDecision,
//! ) {
//!     let _ = nv_stx_kernel::authority::accept_decision(a, s, t, x, d);
//! }
//! ```

use std::num::NonZeroU64;

use nv_stx_auth::capability::guard_digest;
use nv_stx_auth::decision::{AuthzDecision, AuthzTarget, DecisionEffect, target_digest};
use nv_stx_types::ActionId;
use nv_stx_types::canon::Cbe as _;
use nv_stx_types::generation::PolicyGeneration;
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::PrincipalId;
#[cfg(feature = "backup-read-mint")]
use nv_stx_types::principal::PrincipalContext;
use nv_stx_types::scope::NamespaceScope;

#[cfg(feature = "capabilities")]
use super::S3AuthorityInput;

/// Why a decision is not accepted. One variant per check, in the order [`accept_decision`] runs them. Nothing is
/// accepted, and the caller renders the code each variant names (none is new).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AcceptRefusal {
    /// The effect is not `Allow`; it is carried as a diagnostic. Rendered as nv-stx-lb already renders a deny
    /// (`AUZ_DENIED`, with SEAM-07 OD-S3-22's concealment of an absent bucket).
    NotAllowed(DecisionEffect),
    /// The decision is for another principal than the input's. Rendered `AUZ_POLICY_CHANGED`.
    PrincipalMismatch,
    /// The decision read another namespace policy generation than the input's. Rendered `AUZ_POLICY_CHANGED`.
    PolicyGenerationMismatch,
    /// The decision is for another target (its digest differs from the one recomputed from the input's scope and the
    /// request's target) or another action. Rendered `AUZ_POLICY_CHANGED`.
    TargetMismatch,
    /// A pair the decision binds is not in the snapshot at that generation: the evaluator invented a pair or altered
    /// a generation. Rendered `AUZ_POLICY_CHANGED`.
    GuardNotRead,
    /// The snapshot holds `Credential(c)` at another generation than the one verified (higher or lower). A decision
    /// that binds `Credential(c)` is covered, because its pairs are a subset of the snapshot's. Rendered
    /// `AUZ_POLICY_CHANGED`.
    CredentialGenerationMismatch,
    /// The accepted set cannot be built: more than `MAX_POLICY_GUARDS` pairs with the credential. Rendered
    /// `ERR_INTERNAL`.
    Malformed,
}

/// A decision the kernel accepted, with the guard set it binds, that set's DM-CBE bytes and their digest. It is
/// sealed: only [`accept_decision`] builds one in a product build, and it has accessors only.
#[derive(Debug)]
pub struct AcceptedDecision {
    guards: PolicyGuardSet,
    guard_bytes: Vec<u8>,
    guard_digest: [u8; 16],
    principal: PrincipalId,
    scope: NamespaceScope,
    target_digest: [u8; 32],
    action: ActionId,
    /// (S4.18 B3a) The namespace policy generation the decision was read and accepted at; `None` only for a
    /// [`Self::for_test`] decision that names none. A consumer that re-reads the live view (the backup read mint)
    /// refuses a decision accepted at another generation.
    policy_generation: Option<PolicyGeneration>,
}

impl AcceptedDecision {
    /// (S4.18 B3a) The namespace policy generation the decision was accepted at ([`Self::for_test`]: `None` unless
    /// [`Self::with_policy_generation`] names one).
    pub fn policy_generation(&self) -> Option<PolicyGeneration> {
        self.policy_generation
    }

    /// A test decision accepted at `generation` (tests only, as [`Self::for_test`]).
    // SEAM-01 INV-WS-40: sealed to listed dev edges; INV-WS-15: never in an artifact
    #[cfg(any(test, feature = "test-doubles"))]
    #[must_use]
    pub fn with_policy_generation(mut self, generation: PolicyGeneration) -> Self {
        self.policy_generation = Some(generation);
        self
    }

    /// The bound guard set: the decision's consumed pairs and `Credential(c)` at the verified generation, sorted.
    pub fn guards(&self) -> &PolicyGuardSet {
        &self.guards
    }

    /// The exact SEAM-02 DM-CBE encoding of [`Self::guards`] (the 4-byte count, then the sorted pairs): the bytes
    /// [`Self::guard_digest`] is the digest of, encoded once at acceptance (SEAM-08 `Dispatch.policy_guards` carries
    /// them in P5-3d-3b).
    pub fn guard_bytes(&self) -> &[u8] {
        &self.guard_bytes
    }

    /// The SEAM-14 §3.12 digest of [`Self::guards`], computed once at acceptance.
    pub fn guard_digest(&self) -> [u8; 16] {
        self.guard_digest
    }

    /// The principal the decision was accepted for.
    pub fn principal(&self) -> PrincipalId {
        self.principal
    }

    /// The namespace it was accepted in.
    pub fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// The target digest the kernel recomputed (SEAM-14 §3.11).
    pub fn target_digest(&self) -> [u8; 32] {
        self.target_digest
    }

    /// The action the decision was accepted for (the binding's, equal to the caller's at acceptance). An issuer whose
    /// operations share one target compares it with the context's operation (S1.14 task 3: CreateBucket and
    /// CreateTenantPrincipal both act on the namespace).
    pub fn action(&self) -> &ActionId {
        &self.action
    }

    /// An accepted decision over `guards` that no evaluator made, for tests only: this crate's own and, through the
    /// sealed `test-doubles` feature, those SEAM-01 `layers.toml` `[mint.dev-only]` grants. The bytes and the digest are
    /// computed here exactly as [`accept_decision`] computes them.
    // SEAM-01 INV-WS-40: sealed to listed dev edges; INV-WS-15: never in an artifact
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test(
        guards: PolicyGuardSet,
        principal: PrincipalId,
        scope: NamespaceScope,
        target_digest: [u8; 32],
        action: ActionId,
    ) -> Self {
        let (guard_bytes, guard_digest) = encoded(&guards);
        Self {
            guards,
            guard_bytes,
            guard_digest,
            principal,
            scope,
            target_digest,
            action,
            policy_generation: None,
        }
    }
}

/// The set's DM-CBE bytes and its §3.12 digest, both from the one set, once.
fn encoded(guards: &PolicyGuardSet) -> (Vec<u8>, [u8; 16]) {
    (guards.to_cbe_vec(), guard_digest(guards))
}

/// Accepts `decision` for the request `input` bound, acting on `target` with `action`, over the guard pairs
/// `snapshot_guards` the request read (SEAM-14 §3.11 steps 2-4).
///
/// The checks run in this order, and the first failure is returned:
/// 1. The effect is `Allow`.
/// 2. The principal is the input's.
/// 3. The policy generation is the input's.
/// 4. The target digest, recomputed here from `input.scope()` and `target` and never copied from the binding, and the
///    action, are the request's.
/// 5. Every pair the decision binds is in `snapshot_guards` with the same generation.
/// 6. `snapshot_guards` holds `Credential(c)` at no other generation than the verified one.
///
/// It then binds `decision.binding.guards ∪ {Credential(c) at the verified generation}` and encodes the set and
/// computes its digest once.
///
/// # Errors
/// The [`AcceptRefusal`] of the first failing check, or [`AcceptRefusal::Malformed`].
#[cfg(feature = "capabilities")]
pub fn accept_decision(
    input: &S3AuthorityInput,
    snapshot_guards: &PolicyGuardSet,
    target: &AuthzTarget,
    action: &ActionId,
    decision: &AuthzDecision,
) -> Result<AcceptedDecision, AcceptRefusal> {
    let binding = &decision.binding;
    // SEAM-14 INV-AUZ-21: only an allow is accepted
    if decision.effect != DecisionEffect::Allow {
        return Err(AcceptRefusal::NotAllowed(decision.effect));
    }
    // SEAM-14 INV-AUZ-21: the decision is bound to the input's principal
    if binding.principal != input.principal {
        return Err(AcceptRefusal::PrincipalMismatch);
    }
    // SEAM-14 INV-AUZ-63: read at the input's policy generation, which fences a provider swap
    if binding.policy_generation != input.policy_generation {
        return Err(AcceptRefusal::PolicyGenerationMismatch);
    }
    // SEAM-14 INV-AUZ-21: the target digest is recomputed from the kernel's own values, never taken from the binding
    let target_digest = target_digest(&input.scope, target);
    if binding.target_digest != target_digest || binding.action != *action {
        return Err(AcceptRefusal::TargetMismatch);
    }
    // SEAM-14 INV-AUZ-21: every bound pair was read, at the generation read; an invented or altered pair is refused
    if !binding
        .guards
        .pairs()
        .all(|(k, g)| snapshot_guards.pairs().any(|(sk, sg)| sk == k && sg == g))
    {
        return Err(AcceptRefusal::GuardNotRead);
    }
    // SEAM-14 INV-AUZ-30: the credential is bound at the generation verified, so a withdrawal is caught at publication
    let credential_key = PolicyGuardKey::Credential {
        credential: input.credential.id,
    };
    let credential_generation =
        NonZeroU64::new(input.credential.generation.get()).ok_or(AcceptRefusal::Malformed)?;
    // SEAM-14 INV-AUZ-30: a credential read at another generation is never re-bound at the verified one
    if snapshot_guards
        .pairs()
        .any(|(k, g)| *k == credential_key && g != credential_generation)
    {
        return Err(AcceptRefusal::CredentialGenerationMismatch);
    }
    let mut pairs: Vec<(PolicyGuardKey, NonZeroU64)> = binding
        .guards
        .pairs()
        .filter(|(k, _)| **k != credential_key)
        .map(|(k, g)| (k.clone(), g))
        .collect();
    pairs.push((credential_key, credential_generation));
    let guards = PolicyGuardSet::new(pairs).map_err(|_| AcceptRefusal::Malformed)?;
    // SEAM-14 INV-AUZ-21: the bytes and the digest are computed once, here, over the accepted set
    let (guard_bytes, guard_digest) = encoded(&guards);
    Ok(AcceptedDecision {
        guards,
        guard_bytes,
        guard_digest,
        principal: binding.principal,
        scope: input.scope,
        target_digest,
        // SEAM-14 INV-AUZ-21: the action checked equal to the binding's above, kept so an issuer can match it with
        // the context's operation
        action: action.clone(),
        policy_generation: Some(binding.policy_generation),
    })
}

/// (S4.18 B3a; nv-stx7's SEAM-14 rulings R1-R4 of 15 November 2026) Accepts `decision` for a provider-relayed backup
/// read by `owner`, the verified dispatch owner (never a node or a provider identity; R1), in `scope` at the live
/// `policy_generation`, acting on `target` with `action`, over the guard pairs `snapshot_guards` the read's policy
/// snapshot holds. There is no SigV4 credential: the owner's credential is its cluster session, which no consumer may
/// bind as `Credential(c)` (nv-stx7's ruling of 14 November 2026), so a decision binding any `Credential` pair is
/// refused, and the kernel binds the R4 set instead.
///
/// The checks run in this order, and the first failure is returned:
/// 1. The effect is `Allow` (a bucket-policy deny stays a deny; R2).
/// 2. The principal is `owner`'s.
/// 3. The policy generation is `policy_generation`.
/// 4. The target digest, recomputed here from `scope` and `target`, and the action are the read's.
/// 5. Every pair the decision binds is in `snapshot_guards` with the same generation, and none is a `Credential`.
/// 6. (R4) `snapshot_guards` holds exactly one `NsPolicy` pair, `PrincipalMirror(owner)`, `TenantMirror` and, for a
///    bucket or object target, `BucketPolicy(bucket)`; each is bound at the generation read.
///
/// # Errors
/// The [`AcceptRefusal`] of the first failing check (`GuardNotRead` for a missing R4 pair or a bound credential), or
/// [`AcceptRefusal::Malformed`].
// SEAM-14 INV-AUZ-21: the kernel accepts the owner's decision before any backup-read context exists
#[cfg(feature = "backup-read-mint")]
pub fn accept_owner_read_decision(
    owner: &PrincipalContext,
    scope: &NamespaceScope,
    policy_generation: PolicyGeneration,
    snapshot_guards: &PolicyGuardSet,
    target: &AuthzTarget,
    action: &ActionId,
    decision: &AuthzDecision,
) -> Result<AcceptedDecision, AcceptRefusal> {
    let binding = &decision.binding;
    // SEAM-14 INV-AUZ-21: only an allow is accepted
    if decision.effect != DecisionEffect::Allow {
        return Err(AcceptRefusal::NotAllowed(decision.effect));
    }
    if binding.principal != owner.principal {
        return Err(AcceptRefusal::PrincipalMismatch);
    }
    // SEAM-14 INV-AUZ-63: read at the live policy generation
    if binding.policy_generation != policy_generation {
        return Err(AcceptRefusal::PolicyGenerationMismatch);
    }
    let target_digest = target_digest(scope, target);
    if binding.target_digest != target_digest || binding.action != *action {
        return Err(AcceptRefusal::TargetMismatch);
    }
    let read_at = |k: &PolicyGuardKey| {
        snapshot_guards
            .pairs()
            .find(|(sk, _)| *sk == k)
            .map(|(_, g)| g)
    };
    // SEAM-14 INV-AUZ-21: every bound pair was read, at the generation read; a session is never bound as a credential
    if !binding
        .guards
        .pairs()
        .all(|(k, g)| read_at(k) == Some(g) && !matches!(k, PolicyGuardKey::Credential { .. }))
    {
        return Err(AcceptRefusal::GuardNotRead);
    }
    // nv-stx7's R4 (SEAM-14): NsPolicy{stripe} (exactly one read), PrincipalMirror(p), TenantMirror, BucketPolicy(b)
    let mut ns: Vec<(PolicyGuardKey, NonZeroU64)> = snapshot_guards
        .pairs()
        .filter(|(k, _)| matches!(k, PolicyGuardKey::NsPolicy { .. }))
        .map(|(k, g)| (k.clone(), g))
        .collect();
    if ns.len() != 1 {
        return Err(AcceptRefusal::GuardNotRead);
    }
    let mut required = vec![
        PolicyGuardKey::PrincipalMirror {
            principal: owner.principal,
        },
        PolicyGuardKey::TenantMirror,
    ];
    if let Some(bucket) = target.bucket() {
        required.push(PolicyGuardKey::BucketPolicy { bucket: *bucket });
    }
    let mut pairs: Vec<(PolicyGuardKey, NonZeroU64)> = binding
        .guards
        .pairs()
        .map(|(k, g)| (k.clone(), g))
        .collect();
    pairs.append(&mut ns);
    for k in required {
        let g = read_at(&k).ok_or(AcceptRefusal::GuardNotRead)?;
        pairs.push((k, g));
    }
    // a pair the decision bound and the R4 set both name is one pair (its generation is the snapshot's in both)
    pairs.sort_by(|a, b| a.0.cmp(&b.0));
    pairs.dedup_by(|a, b| a.0 == b.0);
    let guards = PolicyGuardSet::new(pairs).map_err(|_| AcceptRefusal::Malformed)?;
    let (guard_bytes, guard_digest) = encoded(&guards);
    Ok(AcceptedDecision {
        guards,
        guard_bytes,
        guard_digest,
        principal: binding.principal,
        scope: *scope,
        target_digest,
        action: action.clone(),
        policy_generation: Some(binding.policy_generation),
    })
}

#[cfg(test)]
#[path = "accept_tests.rs"]
mod tests;
