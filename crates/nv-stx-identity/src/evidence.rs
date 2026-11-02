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
}

impl IssueError {
    /// The registered code, where one applies.
    pub const fn code(self) -> Option<IdCode> {
        match self {
            IssueError::Overloaded => Some(IdCode::VerifierOverloaded),
            IssueError::DuplicateId | IssueError::RandomUnavailable | IssueError::ClockOverflow => {
                None
            }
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
    /// Issue a challenge with a fresh 32-byte nonce.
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
            verifier: 1,
            policy_generation: 1,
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
