//! `kernel::authority::accept_decision` (SEAM-14 §3.11 "Kernel acceptance" steps 2-4; D36 P5-3d-3a G1): the kernel
//! accepts an evaluator's decision only when it is bound to this request and to guard values that were read. It then
//! binds the credential and computes the guard digest once. This sits behind the feature `capabilities`, like every
//! other nv-stx-auth use in the kernel (SEAM-01 `[kernel-features]`: nv-stx-lb).
//!
//! [`AcceptedDecision`] is sealed. It has private fields, no `Clone` and no public constructor, so only
//! [`accept_decision`] produces the guard set and its digest. P5-3d-3b's `capability::issue` takes it, never a free
//! set or digest:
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
//!     guards: todo!(),
//!     guard_digest: todo!(),
//!     principal: todo!(),
//!     scope: todo!(),
//!     target_digest: todo!(),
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

use std::num::NonZeroU64;

use nv_stx_auth::capability::guard_digest;
use nv_stx_auth::decision::{AuthzDecision, AuthzTarget, DecisionEffect, target_digest};
use nv_stx_types::ActionId;
use nv_stx_types::guard::{PolicyGuardKey, PolicyGuardSet};
use nv_stx_types::id::PrincipalId;
use nv_stx_types::scope::NamespaceScope;

use super::AuthenticatedNamespaceAuthority;

/// Why a decision is not accepted. One variant per check, in the order [`accept_decision`] runs them. Nothing is
/// accepted, and the caller renders the code each variant names (none is new).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum AcceptRefusal {
    /// The effect is not `Allow`; it is carried as a diagnostic. Rendered as nv-stx-lb already renders a deny
    /// (`AUZ_DENIED`, with SEAM-07 OD-S3-22's concealment of an absent bucket).
    NotAllowed(DecisionEffect),
    /// The decision is for another principal than the authority's. Rendered `AUZ_POLICY_CHANGED`.
    PrincipalMismatch,
    /// The decision read another namespace policy generation than the authority's. Rendered `AUZ_POLICY_CHANGED`.
    PolicyGenerationMismatch,
    /// The decision is for another target (its digest differs from the one recomputed from the authority's scope and
    /// the request's target) or another action. Rendered `AUZ_POLICY_CHANGED`.
    TargetMismatch,
    /// A pair the decision binds is not in the snapshot at that generation: the evaluator invented a pair or altered
    /// a generation. Rendered `AUZ_POLICY_CHANGED`.
    GuardNotRead,
    /// The authority has no verified credential, or the snapshot holds `Credential(c)` at another generation than the
    /// one verified (higher or lower). A decision that binds `Credential(c)` is covered, because its pairs are a subset
    /// of the snapshot's. Rendered `AUZ_POLICY_CHANGED`.
    CredentialGenerationMismatch,
    /// The accepted set cannot be built: more than `MAX_POLICY_GUARDS` pairs with the credential. Rendered
    /// `ERR_INTERNAL`.
    Malformed,
}

/// A decision the kernel accepted, with the guard set it binds and that set's digest. It is sealed: only
/// [`accept_decision`] builds one, and it has accessors only.
#[derive(Debug)]
pub struct AcceptedDecision {
    guards: PolicyGuardSet,
    guard_digest: [u8; 16],
    principal: PrincipalId,
    scope: NamespaceScope,
    target_digest: [u8; 32],
}

impl AcceptedDecision {
    /// The bound guard set: the decision's consumed pairs and `Credential(c)` at the verified generation, sorted.
    pub fn guards(&self) -> &PolicyGuardSet {
        &self.guards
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
}

/// Accepts `decision` for the request `auth` authenticated, acting on `target` with `action`, over the guard pairs
/// `snapshot_guards` the request read (SEAM-14 §3.11 steps 2-4).
///
/// The checks run in this order, and the first failure is returned:
/// 1. The effect is `Allow`.
/// 2. The principal is the authority's.
/// 3. The policy generation is the authority's.
/// 4. The target digest, recomputed here from `auth.scope()` and `target` and never copied from the binding, and the
///    action, are the request's.
/// 5. Every pair the decision binds is in `snapshot_guards` with the same generation.
/// 6. The authority holds a verified credential, and `snapshot_guards` holds `Credential(c)` at no other generation.
///
/// It then binds `decision.binding.guards ∪ {Credential(c) at the verified generation}` and computes the digest once.
///
/// # Errors
/// The [`AcceptRefusal`] of the first failing check, or [`AcceptRefusal::Malformed`].
pub fn accept_decision(
    auth: &AuthenticatedNamespaceAuthority,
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
    // SEAM-14 INV-AUZ-21: the decision is bound to the authority's principal
    if binding.principal != auth.principal.principal {
        return Err(AcceptRefusal::PrincipalMismatch);
    }
    // SEAM-14 INV-AUZ-63: read at the authority's policy generation, which fences a provider swap
    if binding.policy_generation != auth.policy_generation {
        return Err(AcceptRefusal::PolicyGenerationMismatch);
    }
    // SEAM-14 INV-AUZ-21: the target digest is recomputed from the kernel's own values, never taken from the binding
    let target_digest = target_digest(&auth.scope, target);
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
    let Some((credential, generation)) = auth.credential else {
        return Err(AcceptRefusal::CredentialGenerationMismatch);
    };
    let credential_key = PolicyGuardKey::Credential { credential };
    let credential_generation =
        NonZeroU64::new(generation.get()).ok_or(AcceptRefusal::Malformed)?;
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
    // SEAM-14 INV-AUZ-21: the digest is computed once, here, over the accepted set
    let guard_digest = guard_digest(&guards);
    Ok(AcceptedDecision {
        guards,
        guard_digest,
        principal: binding.principal,
        scope: auth.scope,
        target_digest,
    })
}

#[cfg(test)]
#[path = "accept_tests.rs"]
mod tests;
