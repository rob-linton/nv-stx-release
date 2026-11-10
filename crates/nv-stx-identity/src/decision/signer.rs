//! The admission signer prototype (WP-M0-17 task 5; SEAM-13 §3.17, §3.10): the only path from a member's key to a
//! signed device decision, and it runs [`SelfApprovalGuard`] first.
//!
//! - The subject node is the decision's own `node_id` (key 7), never a separate argument, so a caller cannot show
//!   the guard one node and sign another.
//! - The decision must name this member in key 16 (`verifier`); a decision naming another member is not signed.
//! - Device decisions (kind 1) through `sign_device`; service decisions (kind 2, WP-D3-17 slice 2) through
//!   `sign_service`; each refuses the other kind.
//! - Every refusal returns before any signature work, so a refused request yields no bytes.
//!
//! `services/nv-stx-verifier` (DEV-3) is the product home; this module is what it will call. The raw
//! `codec::sign_decision` exists only under `bed-files` (bed and test fixtures), so a product build has no other way
//! to sign a decision.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::EcdsaKeyPair;

use super::SelfApprovalGuard;
use super::codec::{AdmissionDecision, DecisionError, sign_unchecked};
use crate::evidence::{IdCode, IdentityTypes};

/// Why the signer produced no decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignRefusal {
    /// The self-approval rule refused (SEAM-13 §3.17; `ID_SELF_APPROVAL_FORBIDDEN`).
    SelfApproval,
    /// The decision names another signing member in key 16.
    NotThisMember,
    /// The decision is not a device decision.
    NotDevice,
    /// The decision is not a service decision.
    NotService,
    /// The codec refused the decision or the key failed to sign.
    Decision(DecisionError),
}

impl SignRefusal {
    /// The SEAM-13 §6.1 code.
    pub fn code(self) -> IdCode {
        match self {
            Self::SelfApproval => IdCode::SelfApprovalForbidden,
            Self::NotThisMember => DecisionError::VerifierMismatch.code(),
            Self::NotDevice | Self::NotService => DecisionError::WrongKind.code(),
            Self::Decision(e) => e.code(),
        }
    }
}

/// One admission-signer member: its guard, its member ID and its ES256 key.
pub struct AdmissionSigner<T: IdentityTypes<NodeId = [u8; 16]>> {
    guard: SelfApprovalGuard<T>,
    member_id: [u8; 16],
    key: EcdsaKeyPair,
    rng: SystemRandom,
}

impl<T: IdentityTypes<NodeId = [u8; 16]>> std::fmt::Debug for AdmissionSigner<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AdmissionSigner")
            .field("member_id", &self.member_id)
            .finish_non_exhaustive()
    }
}

impl<T: IdentityTypes<NodeId = [u8; 16]>> AdmissionSigner<T> {
    /// A member hosted on `guard`'s node, signing as `member_id` with `key` (an ECDSA P-256 fixed-signature key).
    pub fn new(guard: SelfApprovalGuard<T>, member_id: [u8; 16], key: EcdsaKeyPair) -> Self {
        Self {
            guard,
            member_id,
            key,
            rng: SystemRandom::new(),
        }
    }

    /// Signs the device decision `d`, requested by `requester`, whose acceptance verdict came from `verdict_origin`.
    ///
    /// # Errors
    /// [`SignRefusal`]; nothing is signed on any refusal.
    pub fn sign_device(
        &self,
        d: &AdmissionDecision,
        requester: &T::Requester,
        verdict_origin: &T::Requester,
    ) -> Result<Vec<u8>, SignRefusal> {
        if d.service.is_some() {
            return Err(SignRefusal::NotDevice);
        }
        // SEAM-13 OD-ID-30: (a) on the signer side: the decision's verifier member is the one whose key signs
        if d.common.verifier.0 != self.member_id {
            return Err(SignRefusal::NotThisMember);
        }
        // SEAM-13 INV-ID-02: the subject is the decision's own node_id, re-checked here before any signature work
        self.guard
            .check_device_decision(&d.common.node_id, requester, verdict_origin)
            .map_err(|_| SignRefusal::SelfApproval)?;
        sign_unchecked(d, |tbs| {
            self.key
                .sign(&self.rng, tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .map_err(SignRefusal::Decision)
    }

    /// Signs the service decision `d` (WP-D3-17 slice 2, SEAM-13 §3.12), requested by `requester`, whose verdict came
    /// from `verdict_origin`, under the same guard as [`AdmissionSigner::sign_device`].
    ///
    /// # Errors
    /// [`SignRefusal`]; `NotService` for a device decision; nothing is signed on any refusal.
    pub fn sign_service(
        &self,
        d: &AdmissionDecision,
        requester: &T::Requester,
        verdict_origin: &T::Requester,
    ) -> Result<Vec<u8>, SignRefusal> {
        if d.service.is_none() {
            return Err(SignRefusal::NotService);
        }
        // SEAM-13 OD-ID-30: (a) on the signer side: the decision's verifier member is the one whose key signs
        if d.common.verifier.0 != self.member_id {
            return Err(SignRefusal::NotThisMember);
        }
        // SEAM-13 INV-ID-02: the subject is the decision's own node_id, re-checked here before any signature work
        self.guard
            .check_service_decision(&d.common.node_id, requester, verdict_origin)
            .map_err(|_| SignRefusal::SelfApproval)?;
        sign_unchecked(d, |tbs| {
            self.key
                .sign(&self.rng, tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
        .map_err(SignRefusal::Decision)
    }

    /// Sign a revocation-feed message (SEAM-13 §3.16; WP-D3-17 task 2) with this member's key. The feed is no decision,
    /// so no self-approval rule applies; its content type keeps it from ever verifying as one (§3.4 key 8).
    ///
    /// # Errors
    /// `revocation::FeedError` for a message out of its shape or bounds, or a key that failed to sign.
    pub fn sign_feed(
        &self,
        feed: &crate::revocation::RevocationFeed,
    ) -> Result<Vec<u8>, crate::revocation::FeedError> {
        crate::revocation::sign_feed(feed, |tbs| {
            self.key
                .sign(&self.rng, tbs)
                .ok()
                .map(|s| s.as_ref().to_vec())
        })
    }

    /// This member's ID.
    pub fn member_id(&self) -> [u8; 16] {
        self.member_id
    }
}
