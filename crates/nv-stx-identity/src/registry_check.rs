//! Every `ID_*` code this crate raises is a registered, Active SEAM-20 code (SEAM-20 0.12, `schemas/errors/id.v1.toml`).
//!
//! The oracle is the code that raises the errors ([`IdCode`]) checked against the registry that renders them
//! (`nv_stx_errors::registry`, generated from the fragment). The match below is exhaustive inside this crate, so a new
//! `IdCode` variant does not compile until it is listed here, and it fails this test until its code is registered.

use crate::evidence::IdCode;

/// Every variant, by an exhaustive match (a new variant is a compile error here).
fn all() -> Vec<IdCode> {
    let every = [
        IdCode::UnsupportedEvidenceFormat,
        IdCode::EvidenceStale,
        IdCode::EvidenceReplay,
        IdCode::EvidenceNonceMismatch,
        IdCode::EvidenceMalformed,
        IdCode::CertChainInvalid,
        IdCode::CollateralStale,
        IdCode::EvidenceSignatureInvalid,
        IdCode::EvidenceTaskMismatch,
        IdCode::ReferenceMismatch,
        IdCode::SecurityVersionBelowFloor,
        IdCode::DeviceAssociationMismatch,
        IdCode::KeyPossessionFailed,
        IdCode::DevelopmentModeForbidden,
        IdCode::SelfApprovalForbidden,
        IdCode::VerifierOverloaded,
        // the decision codec's consumer codes (added by SEAM-13 0.17, #454)
        IdCode::TrustDomainMismatch,
        IdCode::AudienceMismatch,
        IdCode::AdmissionMissing,
        IdCode::AdmissionExpired,
        IdCode::AdmissionRevoked,
        // the service-chain verifier's expiry code (names::VerifiedLeaf, §3.15 check 2)
        IdCode::CertExpired,
        // the identity-floor refusals (floors::FloorError::code, §3.3)
        IdCode::FloorRollback,
        // the verifier's no-admitted-time refusal (CT-ID-37)
        IdCode::TimeUntrusted,
        // the development verifier's service-admission role refusal (WP-D3-17 slice 2)
        IdCode::RoleMismatch,
        // the revocation feed's consumer refusal (revocation::FeedError::code, §3.16)
        IdCode::RevocationFeedStale,
        // a verifier member admission without a verifying administrator approval (member_approval, INV-ID-40)
        IdCode::PolicyUnauthorized,
    ];
    for c in every {
        match c {
            IdCode::UnsupportedEvidenceFormat
            | IdCode::EvidenceStale
            | IdCode::EvidenceReplay
            | IdCode::EvidenceNonceMismatch
            | IdCode::EvidenceMalformed
            | IdCode::CertChainInvalid
            | IdCode::CollateralStale
            | IdCode::EvidenceSignatureInvalid
            | IdCode::EvidenceTaskMismatch
            | IdCode::ReferenceMismatch
            | IdCode::SecurityVersionBelowFloor
            | IdCode::DeviceAssociationMismatch
            | IdCode::KeyPossessionFailed
            | IdCode::DevelopmentModeForbidden
            | IdCode::SelfApprovalForbidden
            | IdCode::VerifierOverloaded
            | IdCode::TrustDomainMismatch
            | IdCode::AudienceMismatch
            | IdCode::AdmissionMissing
            | IdCode::AdmissionExpired
            | IdCode::AdmissionRevoked
            | IdCode::CertExpired
            | IdCode::FloorRollback
            | IdCode::TimeUntrusted
            | IdCode::RoleMismatch
            | IdCode::RevocationFeedStale
            | IdCode::PolicyUnauthorized => {}
        }
    }
    every.to_vec()
}

/// SEAM-20 0.12 (the ID fragment), both halves. PRESERVE: every `IdCode` string resolves to an Active registered code
/// in domain 0x0D. DENY: a string this crate does not raise, and the two codes SEAM-13 retired before first use, do
/// not resolve.
#[test]
fn id_codes_are_registered() {
    let codes = all();
    assert_eq!(codes.len(), 27);
    for c in codes {
        let e = nv_stx_errors::registry::lookup_name(c.as_str())
            .unwrap_or_else(|| panic!("{} is raised but not registered", c.as_str()));
        assert_eq!(
            e.status(),
            nv_stx_errors::registry::CodeStatus::Active,
            "{}",
            c.as_str()
        );
        assert_eq!(e.code().domain(), 0x0D, "{}", c.as_str());
    }
    for retired in ["ID_ENDPOINT_AUTHORITY_MISMATCH", "ID_ENDPOINT_UNKNOWN"] {
        assert!(nv_stx_errors::registry::lookup_name(retired).is_none());
    }
}
