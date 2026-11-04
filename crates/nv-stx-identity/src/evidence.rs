//! Challenges and evidence bundles (SEAM-13 §3.2 `src/evidence.rs`, §3.8).
//!
//! **Type parameters instead of copies.** The identifiers a challenge carries (`NodeId`,
//! `ChallengeId`, `EvidenceId`, `VerifierMemberId`, `KeyEpoch`, `AdmissionPolicyGeneration`) and
//! `HardwareClass` are SEAM-02 types (SEAM-13 §3.3, OD-ID-12; `nv-stx-types` is still a skeleton).
//! This module is generic over [`IdentityTypes`] so the SEAM-02 types plug in without a rewrite and
//! no second copy is defined here.
//!
//! **What waits.** `EvidenceBundle.collection` (`CollectionReport`) and `observations` (`Vec<Claim>`)
//! arrive with `claims.rs`, which re-exports `nv_stx_types::ClaimClass`; the canonical bundle
//! encoding and its digest arrive with the CBOR codec. `EvidenceSource` (the agent collector,
//! feature `collect-bf3`) needs the BMC collection path qualified on the card (WP-M0-17 tasks 1-2).

use core::fmt;
use core::hash::Hash;
use std::collections::HashMap;

/// The SEAM-02 identity types this seam's evidence model is generic over.
pub trait IdentityTypes {
    /// SEAM-02 `NodeId` (one per card, SEAM-13 §3.5).
    type NodeId: Clone + Eq + Hash + fmt::Debug;
    /// SEAM-02 kind 0x00E0 `ChallengeId` (`ac`).
    type ChallengeId: Clone + Eq + Hash + fmt::Debug;
    /// SEAM-02 kind 0x00E1 `EvidenceId` (`ev`).
    type EvidenceId: Clone + Eq + fmt::Debug;
    /// SEAM-02 verifier member ID kind (OD-ID-12).
    type VerifierMemberId: Clone + Eq + fmt::Debug;
    /// SEAM-13 `KeyEpoch` (a SEAM-02 generation row, §3.3).
    type KeyEpoch: Copy + Eq + fmt::Debug;
    /// SEAM-13 `AdmissionPolicyGeneration` (a SEAM-02 generation row, §3.3).
    type PolicyGeneration: Copy + Eq + fmt::Debug;
    /// SEAM-02 `HardwareClass` (bounded string; exact SKU/PSID, mode, firmware/BSP row, §3.9).
    /// Exact admission (INV-ID-43) rests on this type's `Eq`: nothing else is matched.
    type HardwareClass: Clone + Eq + Hash + fmt::Debug;
    /// The service identity of a decision requester or verdict origin (SEAM-02
    /// `ServiceInstanceRef`-like).
    type Requester: Clone + Eq + fmt::Debug;

    /// Whether `requester` is the verifier role hosted on `node` (SEAM-13 §3.17: the signer refuses
    /// "any decision requested by the subject's own verifier role").
    fn is_verifier_on(requester: &Self::Requester, node: &Self::NodeId) -> bool;

    /// The deployment profile a hardware class belongs to (SEAM-19 §3.28; SEAM-13 §3.27, 0.13). The admission table
    /// refuses a row whose evidence format is not one of that profile's (INV-ID-52). This is the only place a class's
    /// profile is decided.
    fn class_profile(class: &Self::HardwareClass) -> DeploymentProfile;
}

/// The deployment profile of a hardware class (SEAM-19 §3.28 `bluefield` | `generic-host`), as SEAM-13 §3.8 (0.13)
/// reads it for evidence admission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DeploymentProfile {
    /// A BlueField card: NVIDIA device evidence (`Bf3SpdmRedfishV1`, `Bf4Pending`) or `DevelopmentNone`.
    Bluefield,
    /// A generic host: `Tpm20QuoteV1` or `DevelopmentNone`; never NVIDIA evidence.
    GenericHost,
}

impl DeploymentProfile {
    /// Whether `format` may be admitted for a class of this profile (SEAM-13 §3.8 0.13; INV-ID-52).
    pub const fn admits(self, format: EvidenceFormat) -> bool {
        match format {
            EvidenceFormat::DevelopmentNone => true,
            EvidenceFormat::Bf3SpdmRedfishV1 | EvidenceFormat::Bf4Pending => {
                matches!(self, DeploymentProfile::Bluefield)
            }
            EvidenceFormat::Tpm20QuoteV1 => matches!(self, DeploymentProfile::GenericHost),
        }
    }
}

/// The `ID_*` codes this crate raises (SEAM-13 §6.1; kinds and retry classes are the §6.1 rows).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum IdCode {
    /// Hardware class has no admitted format (check 1).
    UnsupportedEvidenceFormat,
    /// Challenge unknown, expired or not issued for this node (check 2).
    EvidenceStale,
    /// Challenge already used (check 2).
    EvidenceReplay,
    /// A well-formed signed response carries another nonce (check 3).
    EvidenceNonceMismatch,
    /// Vendor evidence empty, oversized or unparseable, including an HTTP 2xx without a signed
    /// response (check 3; row 10; SEAM-13 0.2).
    EvidenceMalformed,
    /// Device chain does not reach a pinned NVIDIA root (check 4).
    CertChainInvalid,
    /// Revocation status or reference manifest older than allowed (check 4).
    CollateralStale,
    /// SPDM signature does not verify with the device key (check 5).
    EvidenceSignatureInvalid,
    /// Redfish task/target correlation differs (check 6).
    EvidenceTaskMismatch,
    /// Measurements differ from the approved reference set (check 7).
    ReferenceMismatch,
    /// Security version below the floor (check 7).
    SecurityVersionBelowFloor,
    /// Device identity is not the inventory association (check 8).
    DeviceAssociationMismatch,
    /// Forwarder signature or key epoch invalid (check 9).
    KeyPossessionFailed,
    /// Development identity or mode where production is required.
    DevelopmentModeForbidden,
    /// Subject is the signer's own node or requester (§3.17).
    SelfApprovalForbidden,
    /// Verifier member queue full.
    VerifierOverloaded,
    /// `dev` vs `prod`, or the wrong cluster (§6.1; decision rule 2, 0.17).
    TrustDomainMismatch,
    /// Our audience is not listed in the decision (§6.1; decision rule 2, 0.17).
    AudienceMismatch,
    /// No current decision presented: missing, malformed, or not verifiable with exactly one current member key
    /// (§6.1; decision rule 2, 0.17).
    AdmissionMissing,
    /// The decision is past `not_after` (§6.1; decision rule 2, 0.17).
    AdmissionExpired,
    /// The decision's lineage is revoked at the consumer's feed generation (§6.1; decision rule 2, 0.17).
    AdmissionRevoked,
    /// A certificate of a service chain is outside its validity (§6.1; §3.15 check 2; raised by `names`).
    CertExpired,
}

impl IdCode {
    /// The registered code string (SEAM-13 §6.1).
    pub const fn as_str(self) -> &'static str {
        match self {
            IdCode::UnsupportedEvidenceFormat => "ID_UNSUPPORTED_EVIDENCE_FORMAT",
            IdCode::EvidenceStale => "ID_EVIDENCE_STALE",
            IdCode::EvidenceReplay => "ID_EVIDENCE_REPLAY",
            IdCode::EvidenceNonceMismatch => "ID_EVIDENCE_NONCE_MISMATCH",
            IdCode::EvidenceMalformed => "ID_EVIDENCE_MALFORMED",
            IdCode::CertChainInvalid => "ID_CERT_CHAIN_INVALID",
            IdCode::CollateralStale => "ID_COLLATERAL_STALE",
            IdCode::EvidenceSignatureInvalid => "ID_EVIDENCE_SIGNATURE_INVALID",
            IdCode::EvidenceTaskMismatch => "ID_EVIDENCE_TASK_MISMATCH",
            IdCode::ReferenceMismatch => "ID_REFERENCE_MISMATCH",
            IdCode::SecurityVersionBelowFloor => "ID_SECURITY_VERSION_BELOW_FLOOR",
            IdCode::DeviceAssociationMismatch => "ID_DEVICE_ASSOCIATION_MISMATCH",
            IdCode::KeyPossessionFailed => "ID_KEY_POSSESSION_FAILED",
            IdCode::DevelopmentModeForbidden => "ID_DEVELOPMENT_MODE_FORBIDDEN",
            IdCode::SelfApprovalForbidden => "ID_SELF_APPROVAL_FORBIDDEN",
            IdCode::VerifierOverloaded => "ID_VERIFIER_OVERLOADED",
            IdCode::TrustDomainMismatch => "ID_TRUST_DOMAIN_MISMATCH",
            IdCode::AudienceMismatch => "ID_AUDIENCE_MISMATCH",
            IdCode::AdmissionMissing => "ID_ADMISSION_MISSING",
            IdCode::AdmissionExpired => "ID_ADMISSION_EXPIRED",
            IdCode::AdmissionRevoked => "ID_ADMISSION_REVOKED",
            IdCode::CertExpired => "ID_CERT_EXPIRED",
        }
    }
}

impl fmt::Display for IdCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for IdCode {}

/// The evidence format a hardware class is admitted with (SEAM-13 §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvidenceFormat {
    /// BF3 SPDM via BMC Redfish `ComponentIntegrity`; vendor details qualify in M0 on the dev card
    /// (firmware 32.50.1002, operator decision, 1 November 2026 (D26)).
    Bf3SpdmRedfishV1,
    /// No schema yet: always `ID_UNSUPPORTED_EVIDENCE_FORMAT` (MVP §3 L272; D8, D24).
    Bf4Pending,
    /// Development trust domain only; yields no `HardwareMeasured` claim (INV-ID-45).
    DevelopmentNone,
    /// A TPM 2.0 (or AWS NitroTPM) `TPM2_Quote` on a generic host (SEAM-13 §3.27.1, 0.13; container v1 in
    /// `crate::tpm2`, feature `verify-tpm`). Admitted only for a qualified generic-host class (INV-ID-52).
    Tpm20QuoteV1,
}

impl EvidenceFormat {
    /// The wire code (SEAM-13 §3.8, 0.18; append-only, 0 never valid): 1 `Bf3SpdmRedfishV1`, 2 `Bf4Pending`,
    /// 3 `DevelopmentNone`, 4 `Tpm20QuoteV1`.
    pub const fn code(self) -> u64 {
        match self {
            EvidenceFormat::Bf3SpdmRedfishV1 => 1,
            EvidenceFormat::Bf4Pending => 2,
            EvidenceFormat::DevelopmentNone => 3,
            EvidenceFormat::Tpm20QuoteV1 => 4,
        }
    }

    /// The format of a wire code; 0 and every code this release does not know are `None` (a newer verifier's format
    /// is never read as another).
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(EvidenceFormat::Bf3SpdmRedfishV1),
            2 => Some(EvidenceFormat::Bf4Pending),
            3 => Some(EvidenceFormat::DevelopmentNone),
            4 => Some(EvidenceFormat::Tpm20QuoteV1),
            _ => None,
        }
    }
}

/// The root a generic-host device's evidence chained to (SEAM-13 §3.27.1 item 8, 0.12; reported since 0.15). The
/// admitting `HardwareClass` row already separates them; the decision records it so every consumer, custody reports
/// included (SEAM-22 §3.25.1), can see whose word the evidence rests on. On EC2 that is AWS: NitroTPM evidence says
/// "AWS says this instance booted this image", never independence from AWS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrustRoot {
    /// `tpm-vendor`: a bare-metal TPM's endorsement-key chain to its vendor's root.
    TpmVendor,
    /// `aws`: an AWS NitroTPM, whose endorsement chain ends at AWS.
    Aws,
}

/// The check-6 task identifier of a TPM quote (SEAM-13 §3.27.1 item 1, 0.13; moved here in 0.16 so the challenge and
/// the parser name it alike).
pub const TPM2_QUOTE_TASK_ID: &str = "tpm2-quote";

/// `TPM_ALG_SHA256`, the one PCR bank `Tpm20QuoteV1` container v1 accepts (SEAM-13 §3.27.1 item 1).
pub const TPM_ALG_SHA256: u16 = 0x000B;

/// The PCRs a SHA-256 bank selection may name: 0-23 (`sizeofSelect` = 3).
const PCR_COUNT: u8 = 24;

/// The PCR selection the verifier asks a `Tpm20QuoteV1` to cover (SEAM-13 §3.27.1 item 1, 0.16): the SHA-256 bank,
/// PCRs 0-23, never empty. Not feature-gated: the challenge carries it to the agent, whose collector builds its
/// `TPM2_Quote` from [`PcrSelection::marshal`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PcrSelection {
    /// Bit `i` set = PCR `i` selected (bits 0-23).
    mask: u32,
}

/// Why a PCR selection could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PcrSelectionError {
    /// No PCR selected: container v1 refuses an empty selection.
    Empty,
    /// A PCR index above 23.
    IndexOutOfRange,
    /// The same PCR named twice.
    Duplicate,
    /// A reference measurement outside the SHA-256 bank (`alg` ≠ `TPM_ALG_SHA256`).
    WrongBank,
    /// A reference measurement whose digest is not 32 bytes.
    WrongDigestLength,
    /// A `TPMS_PCR_SELECTION` that is not 6 bytes with `sizeofSelect` 3 (0.18, `PcrSelection::from_tpms`).
    BadEncoding,
}

impl PcrSelection {
    /// A selection of the given PCR indices (any order; each 0-23, no duplicate, not empty).
    pub fn from_indices(indices: &[u8]) -> Result<Self, PcrSelectionError> {
        let mut mask = 0u32;
        for &i in indices {
            if i >= PCR_COUNT {
                return Err(PcrSelectionError::IndexOutOfRange);
            }
            let bit = 1u32 << i;
            if mask & bit != 0 {
                return Err(PcrSelectionError::Duplicate);
            }
            mask |= bit;
        }
        if mask == 0 {
            return Err(PcrSelectionError::Empty);
        }
        Ok(Self { mask })
    }

    /// The selection a reference set approves (SEAM-13 §3.27.1 item 1, 0.16): exactly the set's PCR indices, since
    /// check 7 compares the quoted values with the set exactly. Every approved measurement must be a SHA-256 bank
    /// PCR (`alg` `TPM_ALG_SHA256`, index 0-23, a 32-byte digest); anything else is not a TPM reference set.
    pub fn from_reference_set(
        refs: &crate::policy::ReferenceSet,
    ) -> Result<Self, PcrSelectionError> {
        let mut indices = Vec::new();
        for m in refs.measurements() {
            if m.alg != TPM_ALG_SHA256 {
                return Err(PcrSelectionError::WrongBank);
            }
            if m.digest.len() != 32 {
                return Err(PcrSelectionError::WrongDigestLength);
            }
            let i = u8::try_from(m.index).map_err(|_| PcrSelectionError::IndexOutOfRange)?;
            indices.push(i);
        }
        Self::from_indices(&indices)
    }

    /// The selected PCR indices, ascending.
    pub fn indices(&self) -> Vec<u8> {
        (0..PCR_COUNT)
            .filter(|i| self.mask & (1u32 << i) != 0)
            .collect()
    }

    /// The `TPMS_PCR_SELECTION` (TPM 2.0 Library Specification Part 2): `hash` `TPM_ALG_SHA256` (big-endian),
    /// `sizeofSelect` 3, then `pcrSelect`, where bit `j` of byte `i` selects PCR `8i + j`. The collector sends it as
    /// the single entry of the quote's `TPML_PCR_SELECTION`.
    pub fn marshal(&self) -> [u8; 6] {
        let [b0, b1, b2, _] = self.mask.to_le_bytes();
        let [h0, h1] = TPM_ALG_SHA256.to_be_bytes();
        [h0, h1, 3, b0, b1, b2]
    }

    /// The selection a `TPMS_PCR_SELECTION` names (the inverse of [`PcrSelection::marshal`], SEAM-13 0.18): exactly
    /// 6 bytes, `hash` `TPM_ALG_SHA256`, `sizeofSelect` 3 and a non-empty bitmap. Anything else is refused, so a
    /// challenge can never ask for another bank or for PCRs beyond 23.
    pub fn from_tpms(bytes: &[u8]) -> Result<Self, PcrSelectionError> {
        let [h0, h1, size, b0, b1, b2] = bytes else {
            return Err(PcrSelectionError::BadEncoding);
        };
        if u16::from_be_bytes([*h0, *h1]) != TPM_ALG_SHA256 {
            return Err(PcrSelectionError::WrongBank);
        }
        if *size != 3 {
            return Err(PcrSelectionError::BadEncoding);
        }
        let mask = u32::from_le_bytes([*b0, *b1, *b2, 0]);
        if mask == 0 {
            return Err(PcrSelectionError::Empty);
        }
        Ok(Self { mask })
    }

    /// The check-6 target: `sha256:<comma-separated ascending indices>`, the one formatting both the challenge and
    /// the quote parser use.
    pub fn target(&self) -> String {
        pcr_target(&self.indices())
    }
}

/// `sha256:<comma-separated indices>`, in the order given (callers pass ascending indices).
pub(crate) fn pcr_target(indices: &[u8]) -> String {
    let list: Vec<String> = indices.iter().map(u8::to_string).collect();
    format!("sha256:{}", list.join(","))
}

/// What the challenge asks the collector to produce, beyond the nonce (SEAM-13 §3.8, 0.16). The verifier chooses it;
/// check 6 compares the evidence with it, so the request travels inside the single-use challenge rather than beside
/// it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceRequest {
    /// Nothing beyond the nonce: `Bf3SpdmRedfishV1` (its Redfish task is created at collection), `Bf4Pending` and
    /// `DevelopmentNone`.
    None,
    /// A `Tpm20QuoteV1` over exactly these PCRs (SEAM-13 §3.27.1 item 1).
    Tpm2Quote {
        /// The PCRs to quote.
        pcrs: PcrSelection,
    },
}

impl EvidenceRequest {
    /// Whether this request fits `format`: a TPM quote needs a PCR selection, every other format needs none.
    pub fn fits(&self, format: EvidenceFormat) -> bool {
        match self {
            EvidenceRequest::Tpm2Quote { .. } => format == EvidenceFormat::Tpm20QuoteV1,
            EvidenceRequest::None => format != EvidenceFormat::Tpm20QuoteV1,
        }
    }
}

impl TrustRoot {
    /// The SEAM-13 §3.27.1 item 8 text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            TrustRoot::TpmVendor => "tpm-vendor",
            TrustRoot::Aws => "aws",
        }
    }
}

/// Why a challenge was issued (SEAM-13 §3.8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum ChallengePurpose {
    /// First enrollment.
    Enrollment,
    /// Boot.
    Boot,
    /// Periodic refresh.
    Refresh,
    /// Firmware change.
    FirmwareChange,
    /// Card replacement.
    Replacement,
    /// After an update.
    PostUpdate,
    /// Cluster bootstrap.
    Bootstrap,
}

impl ChallengePurpose {
    /// The wire code (SEAM-13 §3.8, 0.18; append-only, 0 never valid), in declaration order from 1.
    pub const fn code(self) -> u64 {
        match self {
            ChallengePurpose::Enrollment => 1,
            ChallengePurpose::Boot => 2,
            ChallengePurpose::Refresh => 3,
            ChallengePurpose::FirmwareChange => 4,
            ChallengePurpose::Replacement => 5,
            ChallengePurpose::PostUpdate => 6,
            ChallengePurpose::Bootstrap => 7,
        }
    }

    /// The purpose of a wire code; 0 and unknown codes are `None`.
    pub const fn from_code(code: u64) -> Option<Self> {
        match code {
            1 => Some(ChallengePurpose::Enrollment),
            2 => Some(ChallengePurpose::Boot),
            3 => Some(ChallengePurpose::Refresh),
            4 => Some(ChallengePurpose::FirmwareChange),
            5 => Some(ChallengePurpose::Replacement),
            6 => Some(ChallengePurpose::PostUpdate),
            7 => Some(ChallengePurpose::Bootstrap),
            _ => None,
        }
    }
}

/// One attestation challenge (SEAM-13 §3.8).
pub struct Challenge<T: IdentityTypes> {
    /// Challenge ID (SEAM-02 kind 0x00E0).
    pub id: T::ChallengeId,
    /// 32 CSPRNG bytes; 32 bytes matches the documented BF3 BMC flow (CONF §5.7 L266).
    pub nonce: [u8; 32],
    /// The node the challenge was issued for.
    pub node: T::NodeId,
    /// Why it was issued.
    pub purpose: ChallengePurpose,
    /// What the verifier expects from this node's admitted hardware class.
    pub format: EvidenceFormat,
    /// What the collector must produce beyond the nonce (0.16): a TPM quote's PCR selection. Check 6 compares the
    /// evidence with it.
    pub request: EvidenceRequest,
    /// Verifier clock, milliseconds.
    pub issued_at_ms: u64,
    /// `issued_at_ms + identity.challenge_ttl_s` (default 120 s, §3.25); valid while `now < expires`.
    pub expires_at_ms: u64,
    /// Issuing verifier member.
    pub verifier: T::VerifierMemberId,
    /// Admission policy generation at issue.
    pub policy_generation: T::PolicyGeneration,
}

// Manual impls: the bounds belong on the associated types, not on the marker `T`.
impl<T: IdentityTypes> Clone for Challenge<T> {
    fn clone(&self) -> Self {
        Self {
            id: self.id.clone(),
            nonce: self.nonce,
            node: self.node.clone(),
            purpose: self.purpose,
            format: self.format,
            request: self.request,
            issued_at_ms: self.issued_at_ms,
            expires_at_ms: self.expires_at_ms,
            verifier: self.verifier.clone(),
            policy_generation: self.policy_generation,
        }
    }
}

impl<T: IdentityTypes> PartialEq for Challenge<T> {
    fn eq(&self, o: &Self) -> bool {
        self.id == o.id
            && self.nonce == o.nonce
            && self.node == o.node
            && self.purpose == o.purpose
            && self.format == o.format
            && self.request == o.request
            && self.issued_at_ms == o.issued_at_ms
            && self.expires_at_ms == o.expires_at_ms
            && self.verifier == o.verifier
            && self.policy_generation == o.policy_generation
    }
}

impl<T: IdentityTypes> Eq for Challenge<T> {}

impl<T: IdentityTypes> fmt::Debug for Challenge<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // The nonce is public once sent, but it is a one-time value; keep it out of logs anyway.
        f.debug_struct("Challenge")
            .field("id", &self.id)
            .field("node", &self.node)
            .field("purpose", &self.purpose)
            .field("format", &self.format)
            .field("request", &self.request)
            .field("issued_at_ms", &self.issued_at_ms)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("verifier", &self.verifier)
            .field("policy_generation", &self.policy_generation)
            .finish_non_exhaustive()
    }
}

/// What the verifier supplies to issue a challenge; the store adds the nonce and validity window.
#[derive(Debug, Clone)]
pub struct ChallengeRequest<T: IdentityTypes> {
    /// The ID minted by the verifier (`mint-ids`, kind 0x00E0).
    pub id: T::ChallengeId,
    /// Target node.
    pub node: T::NodeId,
    /// Purpose.
    pub purpose: ChallengePurpose,
    /// Expected format (from the node's admitted hardware class).
    pub format: EvidenceFormat,
    /// What the collector must produce (0.16); must fit `format` ([`EvidenceRequest::fits`]). For `Tpm20QuoteV1`
    /// the verifier builds it from the class's approved reference set ([`PcrSelection::from_reference_set`]).
    pub request: EvidenceRequest,
    /// Issuing member.
    pub verifier: T::VerifierMemberId,
    /// Policy generation.
    pub policy_generation: T::PolicyGeneration,
}

/// `identity.challenge_ttl_s` (SEAM-13 §3.25: default 120 s, range 30-300 s).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ChallengeTtl(u64);

impl ChallengeTtl {
    /// Lowest accepted TTL in seconds.
    pub const MIN_S: u64 = 30;
    /// Highest accepted TTL in seconds.
    pub const MAX_S: u64 = 300;
    /// Default TTL in seconds.
    pub const DEFAULT_S: u64 = 120;

    /// A TTL in seconds; `None` outside 30-300 s.
    pub const fn from_secs(secs: u64) -> Option<Self> {
        if secs < Self::MIN_S || secs > Self::MAX_S {
            None
        } else {
            Some(Self(secs))
        }
    }

    /// The TTL in milliseconds (at most 300 000, no overflow).
    pub const fn as_millis(self) -> u64 {
        self.0 * 1000
    }
}

impl Default for ChallengeTtl {
    fn default() -> Self {
        Self(Self::DEFAULT_S)
    }
}

/// Why a challenge could not be issued.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum IssueError {
    /// The store is full of live challenges; nothing is evicted (`ID_VERIFIER_OVERLOADED`).
    Overloaded,
    /// The ID is already present: the caller minted a duplicate (an invariant breach upstream).
    DuplicateId,
    /// The OS CSPRNG failed; no challenge is issued without a fresh nonce.
    RandomUnavailable,
    /// `now_ms + ttl` overflows.
    ClockOverflow,
    /// The request does not fit the format (0.16): a TPM quote without a PCR selection, or a selection for another
    /// format. A caller defect, like `DuplicateId`; nothing is stored.
    RequestMismatch,
}

impl IssueError {
    /// The registered code, where one applies.
    pub const fn code(self) -> Option<IdCode> {
        match self {
            IssueError::Overloaded => Some(IdCode::VerifierOverloaded),
            IssueError::DuplicateId
            | IssueError::RandomUnavailable
            | IssueError::ClockOverflow
            | IssueError::RequestMismatch => None,
        }
    }
}

impl fmt::Display for IssueError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IssueError::Overloaded => "challenge store full",
            IssueError::DuplicateId => "duplicate challenge ID",
            IssueError::RandomUnavailable => "CSPRNG unavailable",
            IssueError::ClockOverflow => "challenge expiry overflows",
            IssueError::RequestMismatch => "evidence request does not fit the format",
        })
    }
}

impl std::error::Error for IssueError {}

/// Issue and single-use consumption of challenges (SEAM-13 §3.8 check 2, INV-ID-06).
///
/// `now_ms` is the verifier's trusted time (SEAM-06); a caller without trusted time refuses with
/// `ID_TIME_UNTRUSTED` before calling. A production implementation is the replicated verifier
/// journal (OD-ID-03), so single use holds across members.
pub trait ChallengeStore<T: IdentityTypes> {
    /// Issue a challenge with a fresh 32-byte nonce. A request that does not fit the format
    /// ([`EvidenceRequest::fits`]) is refused with [`IssueError::RequestMismatch`] before anything is stored (0.16).
    fn issue(&mut self, req: ChallengeRequest<T>, now_ms: u64) -> Result<Challenge<T>, IssueError>;

    /// Consume the challenge for `node`. Unknown, expired or other-node ⇒ `ID_EVIDENCE_STALE`;
    /// already consumed ⇒ `ID_EVIDENCE_REPLAY`. A successful take is final: the challenge can never
    /// be taken again, whatever the outcome of later checks.
    fn take(
        &mut self,
        id: &T::ChallengeId,
        node: &T::NodeId,
        now_ms: u64,
    ) -> Result<Challenge<T>, IdCode>;
}

struct Entry<T: IdentityTypes> {
    challenge: Challenge<T>,
    used: bool,
}

/// In-memory [`ChallengeStore`] with **single-process semantics only**.
///
/// It is correct for one verifier process (unit tests, the single-card development verifier of
/// §3.17). With several verifier members single use must hold across members, which needs the
/// replicated journal (OD-ID-03); a multi-member deployment must not use this store. Capacity is
/// bounded and a full store refuses new challenges rather than evicting live ones. Consumed IDs are
/// remembered until their expiry; after that an ID reads unknown (`ID_EVIDENCE_STALE`), still a deny.
pub struct MemChallengeStore<T: IdentityTypes> {
    ttl: ChallengeTtl,
    capacity: usize,
    entries: HashMap<T::ChallengeId, Entry<T>>,
}

impl<T: IdentityTypes> MemChallengeStore<T> {
    /// A store holding at most `capacity` unexpired challenges (used or not).
    pub fn new(capacity: usize, ttl: ChallengeTtl) -> Self {
        Self {
            ttl,
            capacity,
            entries: HashMap::new(),
        }
    }

    /// Number of unexpired entries currently held (after pruning at `now_ms`).
    pub fn len_at(&mut self, now_ms: u64) -> usize {
        self.prune(now_ms);
        self.entries.len()
    }

    fn prune(&mut self, now_ms: u64) {
        self.entries.retain(|_, e| {
            now_ms < e.challenge.expires_at_ms && now_ms >= e.challenge.issued_at_ms
        });
    }
}

impl<T: IdentityTypes> ChallengeStore<T> for MemChallengeStore<T> {
    fn issue(&mut self, req: ChallengeRequest<T>, now_ms: u64) -> Result<Challenge<T>, IssueError> {
        // SEAM-13 INV-ID-06: the request travels in the single-use challenge, and only a request that fits the format
        // is issued (0.16); refused before anything is stored.
        if !req.request.fits(req.format) {
            return Err(IssueError::RequestMismatch);
        }
        self.prune(now_ms);
        if self.entries.contains_key(&req.id) {
            return Err(IssueError::DuplicateId);
        }
        if self.entries.len() >= self.capacity {
            return Err(IssueError::Overloaded);
        }
        let expires_at_ms = now_ms
            .checked_add(self.ttl.as_millis())
            .ok_or(IssueError::ClockOverflow)?;
        let mut nonce = [0u8; 32];
        // SEAM-13 INV-ID-06: a fresh CSPRNG nonce per challenge; fail closed without one.
        aws_lc_rs::rand::fill(&mut nonce).map_err(|_| IssueError::RandomUnavailable)?;
        let challenge = Challenge {
            id: req.id.clone(),
            nonce,
            node: req.node,
            purpose: req.purpose,
            format: req.format,
            request: req.request,
            issued_at_ms: now_ms,
            expires_at_ms,
            verifier: req.verifier,
            policy_generation: req.policy_generation,
        };
        self.entries.insert(
            req.id,
            Entry {
                challenge: challenge.clone(),
                used: false,
            },
        );
        Ok(challenge)
    }

    fn take(
        &mut self,
        id: &T::ChallengeId,
        node: &T::NodeId,
        now_ms: u64,
    ) -> Result<Challenge<T>, IdCode> {
        // SEAM-13 INV-ID-06: only an unexpired, unused challenge issued for this node is accepted.
        // A clock that moved before the issue time is treated as expiry (fail closed).
        self.prune(now_ms);
        let entry = self.entries.get_mut(id).ok_or(IdCode::EvidenceStale)?;
        if entry.used {
            return Err(IdCode::EvidenceReplay);
        }
        if entry.challenge.node != *node {
            // Not consumed: evidence from another node must not burn this node's challenge.
            return Err(IdCode::EvidenceStale);
        }
        entry.used = true;
        Ok(entry.challenge.clone())
    }
}

pub mod bundle;
pub mod wire;

/// Size limits applied before any parsing (SEAM-13 §3.8 `EvidenceBundle`; INV-ID-32).
pub mod limits {
    /// Maximum vendor evidence length: 256 KiB.
    pub const MAX_VENDOR_EVIDENCE: usize = 256 * 1024;
    /// Maximum certificates in the vendor chain.
    pub const MAX_CHAIN_CERTS: usize = 8;
    /// Maximum length of one DER certificate: 8 KiB.
    pub const MAX_CERT_LEN: usize = 8 * 1024;
}

/// The fields of an evidence bundle that the verification checks use (SEAM-13 §3.8
/// `EvidenceBundle`, without `collection` and `observations`, which wait for `claims.rs`).
#[derive(Clone)]
pub struct EvidenceBundle<T: IdentityTypes> {
    /// Evidence ID (SEAM-02 kind 0x00E1).
    pub id: T::EvidenceId,
    /// The challenge it answers.
    pub challenge: T::ChallengeId,
    /// Claimed format.
    pub format: EvidenceFormat,
    /// Format version.
    pub format_version: u16,
    /// Forwarding node.
    pub node: T::NodeId,
    /// MK key epoch of the forwarder.
    pub key_epoch: T::KeyEpoch,
    /// Opaque vendor evidence, ≤ 256 KiB; parsed only inside the verifier worker.
    pub vendor_evidence: Vec<u8>,
    /// DER device chain, leaf first, ≤ 8 certificates of ≤ 8 KiB each.
    pub vendor_cert_chain: Vec<Vec<u8>>,
    /// MK signature (ECDSA P-256, §3.5) over the bundle digest.
    pub forwarder_sig: Vec<u8>,
}

impl<T: IdentityTypes> fmt::Debug for EvidenceBundle<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Raw evidence needs its own grant (INV-ID-35): lengths only.
        f.debug_struct("EvidenceBundle")
            .field("id", &self.id)
            .field("challenge", &self.challenge)
            .field("format", &self.format)
            .field("format_version", &self.format_version)
            .field("node", &self.node)
            .field("key_epoch", &self.key_epoch)
            .field("vendor_evidence_len", &self.vendor_evidence.len())
            .field("vendor_cert_chain_len", &self.vendor_cert_chain.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod test_types {
    use super::{DeploymentProfile, IdentityTypes};

    /// Test-only identity types: plain integers and strings stand in for the SEAM-02 types.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct T;

    /// `(node, role)` with role `"verifier"` meaning the verifier service.
    pub(crate) type Req = (u32, &'static str);

    impl IdentityTypes for T {
        type NodeId = u32;
        type ChallengeId = u64;
        type EvidenceId = u64;
        type VerifierMemberId = u8;
        type KeyEpoch = u32;
        type PolicyGeneration = u64;
        type HardwareClass = String;
        type Requester = Req;

        fn is_verifier_on(requester: &Req, node: &u32) -> bool {
            requester.0 == *node && requester.1 == "verifier"
        }

        /// Test rule: a class named `generic-…` is a generic host, every other one a BlueField card.
        fn class_profile(class: &String) -> DeploymentProfile {
            if class.starts_with("generic-") {
                DeploymentProfile::GenericHost
            } else {
                DeploymentProfile::Bluefield
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::test_types::T;
    use super::*;

    fn req(id: u64, node: u32) -> ChallengeRequest<T> {
        ChallengeRequest {
            id,
            node,
            purpose: ChallengePurpose::Enrollment,
            format: EvidenceFormat::Bf3SpdmRedfishV1,
            request: EvidenceRequest::None,
            verifier: 1,
            policy_generation: 1,
        }
    }

    fn tpm_request(indices: &[u8]) -> EvidenceRequest {
        EvidenceRequest::Tpm2Quote {
            pcrs: PcrSelection::from_indices(indices).expect("selection"),
        }
    }

    /// CT-ID-61 (issue part). DENY: a TPM challenge without a selection, and a selection on a BF3 or development
    /// challenge, are refused before anything is stored (the ID stays free). PRESERVE: each fitting pair is issued
    /// and the challenge carries its request; two challenges differing only in the request are not equal (MED-1).
    #[test]
    fn ct_id_61_issue_needs_a_fitting_request() {
        let mut store = MemChallengeStore::<T>::new(8, ChallengeTtl::default());
        let now = 5_000;
        let mut tpm_none = req(1, 10);
        tpm_none.format = EvidenceFormat::Tpm20QuoteV1;
        assert_eq!(store.issue(tpm_none, now), Err(IssueError::RequestMismatch));
        let mut bf3_sel = req(1, 10);
        bf3_sel.request = tpm_request(&[0]);
        assert_eq!(store.issue(bf3_sel, now), Err(IssueError::RequestMismatch));
        let mut dev_sel = req(1, 10);
        dev_sel.format = EvidenceFormat::DevelopmentNone;
        dev_sel.request = tpm_request(&[0]);
        assert_eq!(store.issue(dev_sel, now), Err(IssueError::RequestMismatch));
        assert_eq!(IssueError::RequestMismatch.code(), None);

        // PRESERVE: the refused ID 1 is still free; each fitting pair issues and carries its request.
        let mut tpm = req(1, 10);
        tpm.format = EvidenceFormat::Tpm20QuoteV1;
        tpm.request = tpm_request(&[0, 7]);
        let c = store.issue(tpm, now).expect("tpm issue");
        assert_eq!(c.request, tpm_request(&[7, 0]));
        let b = store.issue(req(2, 10), now).expect("bf3 issue");
        assert_eq!(b.request, EvidenceRequest::None);
        let mut dev = req(3, 10);
        dev.format = EvidenceFormat::DevelopmentNone;
        assert!(store.issue(dev, now).is_ok());

        let mut other = c.clone();
        assert_eq!(other, c);
        other.request = tpm_request(&[0]);
        assert_ne!(other, c, "the request is part of the challenge's identity");
        assert_eq!(store.take(&1, &10, now), Ok(c));
    }

    /// CT-ID-61 (selection part). DENY: empty, an index above 23 and a duplicate. PRESERVE: PCRs 0-23, ascending
    /// indices from any order, and the marshalled `TPMS_PCR_SELECTION` for a selection spanning all three bytes,
    /// derived by hand from Part 2 (bit j of byte i = PCR 8i+j): {0, 7, 8, 23} = `00 0B 03 81 01 80`.
    #[test]
    fn ct_id_61_pcr_selection_bounds_and_marshal() {
        assert_eq!(
            PcrSelection::from_indices(&[]),
            Err(PcrSelectionError::Empty)
        );
        assert_eq!(
            PcrSelection::from_indices(&[0, 24]),
            Err(PcrSelectionError::IndexOutOfRange)
        );
        assert_eq!(
            PcrSelection::from_indices(&[3, 3]),
            Err(PcrSelectionError::Duplicate)
        );
        let all: Vec<u8> = (0..24).collect();
        let s = PcrSelection::from_indices(&all).expect("0-23");
        assert_eq!(s.indices(), all);
        assert_eq!(s.marshal(), [0x00, 0x0B, 0x03, 0xFF, 0xFF, 0xFF]);
        let s = PcrSelection::from_indices(&[23, 8, 0, 7]).expect("span");
        assert_eq!(s.indices(), [0, 7, 8, 23]);
        assert_eq!(s.marshal(), [0x00, 0x0B, 0x03, 0x81, 0x01, 0x80]);
        assert_eq!(s.target(), "sha256:0,7,8,23");
    }

    /// CT-ID-61 (reference-set part). DENY: a measurement outside the SHA-256 bank, an index above 23 (also one
    /// beyond `u8`) and a 31-byte digest. PRESERVE: the selection is exactly the set's indices.
    #[test]
    fn ct_id_61_selection_follows_the_reference_set() {
        use crate::policy::{Measurement, ReferenceSet};
        let m = |index: u32, alg: u16, len: usize| Measurement {
            index,
            alg,
            digest: vec![7; len],
        };
        let refs = |ms: Vec<Measurement>| ReferenceSet::new(ms, 0).expect("refs");
        let ok = refs(vec![m(7, TPM_ALG_SHA256, 32), m(0, TPM_ALG_SHA256, 32)]);
        assert_eq!(
            PcrSelection::from_reference_set(&ok).expect("ok").indices(),
            [0, 7]
        );
        let cases = [
            (m(1, 0x0004, 32), PcrSelectionError::WrongBank),
            (
                m(24, TPM_ALG_SHA256, 32),
                PcrSelectionError::IndexOutOfRange,
            ),
            (
                m(300, TPM_ALG_SHA256, 32),
                PcrSelectionError::IndexOutOfRange,
            ),
            (
                m(1, TPM_ALG_SHA256, 31),
                PcrSelectionError::WrongDigestLength,
            ),
        ];
        for (bad, want) in cases {
            let set = refs(vec![m(0, TPM_ALG_SHA256, 32), bad]);
            assert_eq!(PcrSelection::from_reference_set(&set), Err(want));
        }
    }

    /// INV-ID-06 / CT-ID-05 (challenge-state part, unit level). DENY: expired, unknown,
    /// other-node and reused challenges are refused with STALE / REPLAY; a full store refuses with
    /// OVERLOADED. PRESERVE: a fresh challenge for its node is taken exactly once, and an
    /// other-node attempt does not burn it.
    #[test]
    fn challenge_store_single_use() {
        let ttl = ChallengeTtl::default();
        let mut store = MemChallengeStore::<T>::new(2, ttl);
        let now = 1_000_000;
        let c1 = store.issue(req(1, 10), now).expect("issue 1");
        let c2 = store.issue(req(2, 10), now).expect("issue 2");
        assert_eq!(c1.expires_at_ms, now + 120_000);
        assert_ne!(c1.nonce, c2.nonce, "fresh nonce per challenge");
        assert_ne!(c1.nonce, [0u8; 32]);

        // Full store: refuse, never evict a live challenge.
        assert_eq!(store.issue(req(3, 10), now), Err(IssueError::Overloaded));
        assert_eq!(
            IssueError::Overloaded.code(),
            Some(IdCode::VerifierOverloaded)
        );
        assert_eq!(store.issue(req(1, 10), now), Err(IssueError::DuplicateId));

        // Other node: STALE and not consumed.
        assert_eq!(store.take(&1, &11, now + 1), Err(IdCode::EvidenceStale));
        // Unknown ID.
        assert_eq!(store.take(&99, &10, now + 1), Err(IdCode::EvidenceStale));
        // PRESERVE: the right node takes it once.
        let got = store.take(&1, &10, now + 1).expect("take");
        assert_eq!(got, c1);
        // Reuse: REPLAY.
        assert_eq!(store.take(&1, &10, now + 2), Err(IdCode::EvidenceReplay));
        // Expiry is exclusive: at expires_at_ms the challenge is gone.
        assert_eq!(
            store.take(&2, &10, c2.expires_at_ms),
            Err(IdCode::EvidenceStale)
        );
        // Expired entries were pruned, so the store has room again.
        let t = c2.expires_at_ms;
        assert_eq!(store.len_at(t), 0);
        store.issue(req(3, 10), t).expect("issue after prune");
        // A clock before the issue time is treated as expiry (fail closed; the challenge is lost).
        assert_eq!(store.take(&3, &10, t - 1), Err(IdCode::EvidenceStale));
        assert_eq!(store.take(&3, &10, t + 1), Err(IdCode::EvidenceStale));
        // The last valid instant is accepted.
        let c4 = store.issue(req(4, 10), t + 20).expect("issue 4");
        assert_eq!(
            store.take(&4, &10, c4.expires_at_ms - 1).map(|c| c.id),
            Ok(4)
        );
    }

    /// §3.25: TTL bounds 30-300 s; default 120 s.
    #[test]
    fn challenge_ttl_bounds() {
        assert_eq!(ChallengeTtl::from_secs(29), None);
        assert_eq!(ChallengeTtl::from_secs(301), None);
        assert_eq!(ChallengeTtl::from_secs(0), None);
        for s in [30, 120, 300] {
            assert_eq!(
                ChallengeTtl::from_secs(s).map(ChallengeTtl::as_millis),
                Some(s * 1000)
            );
        }
        assert_eq!(ChallengeTtl::default().as_millis(), 120_000);
    }

    #[test]
    fn issue_refuses_expiry_overflow() {
        let mut store = MemChallengeStore::<T>::new(4, ChallengeTtl::default());
        assert_eq!(
            store.issue(req(1, 1), u64::MAX - 1),
            Err(IssueError::ClockOverflow)
        );
    }

    #[test]
    fn codes_are_the_seam_13_strings() {
        assert_eq!(
            IdCode::UnsupportedEvidenceFormat.as_str(),
            "ID_UNSUPPORTED_EVIDENCE_FORMAT"
        );
        assert_eq!(
            IdCode::SelfApprovalForbidden.to_string(),
            "ID_SELF_APPROVAL_FORBIDDEN"
        );
        assert_eq!(
            IdCode::SecurityVersionBelowFloor.as_str(),
            "ID_SECURITY_VERSION_BELOW_FLOOR"
        );
        // The §6.1 row added in seam version 0.2: distinct from the nonce code.
        assert_eq!(IdCode::EvidenceMalformed.as_str(), "ID_EVIDENCE_MALFORMED");
        assert_ne!(
            IdCode::EvidenceMalformed.as_str(),
            IdCode::EvidenceNonceMismatch.as_str()
        );
    }
}
