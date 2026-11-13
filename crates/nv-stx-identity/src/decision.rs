//! Admission decisions (SEAM-13 §3.2 `src/decision.rs`, §3.10, §3.17).
//!
//! It holds the self-approval rule the admission signer re-checks before signing
//! (SEAM-13 §3.17, [ARCH] MVP §3 L169, L274; ADMIN §1.1 L46; NVI §2 L91; INV-ID-02, INV-ID-41), and since SEAM-13
//! 0.17 the decision codec ([`codec`]): the device and service decision types, COSE_Sign1 signing and the §3.10
//! rule 2 verification (CT-ID-03, CT-ID-39).

pub mod codec;
/// The admission signer prototype (WP-M0-17 task 5): the guard, then the signature; only in `verifier` builds.
#[cfg(feature = "verifier")]
pub mod signer;
/// The bed admission-signers file (§3.15a, 0.22): an unsigned development trust root, only in `bed-files` builds.
#[cfg(feature = "bed-files")]
pub mod signers;
pub mod ttl;

/// The raw, unguarded signer: bed and test fixtures only (a product build signs through `signer::AdmissionSigner`).
#[cfg(feature = "bed-files")]
pub use codec::sign_decision;
pub use codec::{
    AdmissionDecision, DecisionClaim, DecisionCommon, DecisionError, DecisionKind, DecisionMode,
    MemberKey, NamespaceScope, Separation, ServiceScope, ServiceTerms, VerifiedDecision,
    VerifyContext, verify_decision,
};

use crate::evidence::{IdCode, IdentityTypes};

/// The signer-side self-approval refusal (SEAM-13 §3.17).
///
/// A signing member refuses:
/// 1. a device decision whose subject node is the node hosting the member;
/// 2. a decision requested by the member itself, or by the subject's own verifier role;
/// 3. an acceptance verdict that did not come from the member's own worker;
/// 4. the `svc` listener leaf of its own node (INV-ID-41: another member issues it).
///
/// The single-card development verifier of §3.17 runs this guard for functional tests only
/// (CT-ID-06); it issues no device decision for its own card.
#[derive(Debug, Clone)]
pub struct SelfApprovalGuard<T: IdentityTypes> {
    host_node: T::NodeId,
    own_identity: T::Requester,
    own_worker: T::Requester,
}

impl<T: IdentityTypes> SelfApprovalGuard<T> {
    /// A guard for the member hosted on `host_node`, whose signer identity is `own_identity` and
    /// whose worker is `own_worker`.
    pub fn new(host_node: T::NodeId, own_identity: T::Requester, own_worker: T::Requester) -> Self {
        Self {
            host_node,
            own_identity,
            own_worker,
        }
    }

    /// Re-check a device-admission request before signing.
    pub fn check_device_decision(
        &self,
        subject_node: &T::NodeId,
        requester: &T::Requester,
        verdict_origin: &T::Requester,
    ) -> Result<(), IdCode> {
        // SEAM-13 INV-ID-41: never the device decision for the member's own card.
        if *subject_node == self.host_node {
            return Err(IdCode::SelfApprovalForbidden);
        }
        // SEAM-13 INV-ID-02: never a decision the member requested itself, nor one requested by
        // the subject's own verifier role.
        if *requester == self.own_identity || T::is_verifier_on(requester, subject_node) {
            return Err(IdCode::SelfApprovalForbidden);
        }
        // SEAM-13 INV-ID-02: only a verdict from the member's own worker is signed.
        if *verdict_origin != self.own_worker {
            return Err(IdCode::SelfApprovalForbidden);
        }
        Ok(())
    }

    /// Re-check a service-admission request before signing (SEAM-13 §3.12, §3.17): the same three rules as a device
    /// decision, for the service decision's subject node. A service on the member's own card has no device decision
    /// from this member (rule 1), so it is never admitted by it either.
    pub fn check_service_decision(
        &self,
        subject_node: &T::NodeId,
        requester: &T::Requester,
        verdict_origin: &T::Requester,
    ) -> Result<(), IdCode> {
        self.check_device_decision(subject_node, requester, verdict_origin)
    }

    /// Re-check a request for an `svc` listener leaf of role `verifier`.
    pub fn check_listener_leaf(&self, subject_node: &T::NodeId) -> Result<(), IdCode> {
        // SEAM-13 INV-ID-41: a member's own signer never issues its own listener leaf.
        if *subject_node == self.host_node {
            return Err(IdCode::SelfApprovalForbidden);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence::test_types::T;

    /// CT-ID-06 / CT-ID-41 (unit parts): each refusal is paired with the legitimate request
    /// passing in the same test (F61).
    #[test]
    fn ct_id_06_41_self_approval_guard() {
        let host = 1u32;
        let me = (1u32, "signer");
        let worker = (1u32, "worker");
        let g = SelfApprovalGuard::<T>::new(host, me, worker);
        let agent_2 = (2u32, "agent");

        // PRESERVE: another node, requested by that node's agent, verdict from our worker.
        assert_eq!(g.check_device_decision(&2, &agent_2, &worker), Ok(()));
        assert_eq!(g.check_listener_leaf(&2), Ok(()));

        // DENY: own node (CT-ID-06).
        assert_eq!(
            g.check_device_decision(&1, &agent_2, &worker),
            Err(IdCode::SelfApprovalForbidden)
        );
        // DENY: requester is the signer itself (CT-ID-41).
        assert_eq!(
            g.check_device_decision(&2, &me, &worker),
            Err(IdCode::SelfApprovalForbidden)
        );
        // DENY: requested by the subject's own verifier role.
        assert_eq!(
            g.check_device_decision(&2, &(2, "verifier"), &worker),
            Err(IdCode::SelfApprovalForbidden)
        );
        // PRESERVE: a verifier on a third node may request for node 2.
        assert_eq!(
            g.check_device_decision(&2, &(3, "verifier"), &worker),
            Ok(())
        );
        // DENY: verdict not from our own worker.
        assert_eq!(
            g.check_device_decision(&2, &agent_2, &(3, "worker")),
            Err(IdCode::SelfApprovalForbidden)
        );
        // DENY: own listener leaf (INV-ID-41).
        assert_eq!(
            g.check_listener_leaf(&1),
            Err(IdCode::SelfApprovalForbidden)
        );
    }
}
