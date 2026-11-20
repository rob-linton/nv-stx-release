//! The verifier's `IdentityTypes` (SEAM-13 §3.8): the SEAM-02 IDs as their 16 bytes, generations as `u64`, the
//! hardware class as its bounded text, and a requester as `(node, role)`.

use nv_stx_identity::evidence::{DeploymentProfile, IdentityTypes};

/// Who asks for, or produced, a decision.
// q74 (c): only the feature-gated development `serve` constructs `Agent` (the production `serve` builds its signer's
// guard with `Signer` and `Worker` in every build)
#[cfg_attr(not(feature = "dev-host-verifier"), allow(dead_code))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    /// A card's agent (the `MK`-authenticated caller before admission, INV-ID-44).
    Agent,
    /// This verifier member's signer.
    Signer,
    /// This verifier member's keyless worker.
    Worker,
    /// A verifier service on a node.
    Verifier,
}

/// A requester or verdict origin: the node and the role on it.
pub(crate) type Requester = ([u8; 16], Role);

/// The verifier's identity types.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerifierTypes;

impl IdentityTypes for VerifierTypes {
    type NodeId = [u8; 16];
    type ChallengeId = [u8; 16];
    type EvidenceId = [u8; 16];
    type VerifierMemberId = [u8; 16];
    type KeyEpoch = u64;
    type PolicyGeneration = u64;
    type HardwareClass = String;
    type Requester = Requester;

    fn is_verifier_on(requester: &Requester, node: &[u8; 16]) -> bool {
        requester.0 == *node && requester.1 == Role::Verifier
    }

    fn class_profile(_class: &String) -> DeploymentProfile {
        // Slice 1 admits only the development class, whose one format (DevelopmentNone) both profiles admit; a
        // hardware class row (and its profile) comes with the provider formats.
        DeploymentProfile::Bluefield
    }
}

/// The one hardware class slice 1 admits, with format `DevelopmentNone` (development trust domain only).
#[cfg(any(test, feature = "dev-host-verifier"))]
pub(crate) const DEV_CLASS: &str = "development";

/// The service roles the development verifier admits for `DEV_CLASS` through `RequestServiceAdmission` (WP-D3-17
/// slice 2): the data plane, the metadata processes and the development KMS. Never `verifier` (INV-ID-41: another
/// member issues a listener leaf) nor `agent` (the development root issues it at mode entry, XO ruling (i)).
pub(crate) const DEV_SERVICE_ROLES: [nv_stx_types::ServiceRole; 5] = [
    nv_stx_types::ServiceRole::Lb,
    nv_stx_types::ServiceRole::Storage,
    nv_stx_types::ServiceRole::MetadataTikv,
    nv_stx_types::ServiceRole::MetadataPd,
    nv_stx_types::ServiceRole::Kms,
];
