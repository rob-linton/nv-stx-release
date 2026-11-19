//! Challenges and evidence bundles (SEAM-13 §3.2 `src/evidence.rs`, §3.8).
//!
//! **Type parameters instead of copies.** The identifiers a challenge carries (`NodeId`,
//! `ChallengeId`, `EvidenceId`, `VerifierMemberId`, `KeyEpoch`, `AdmissionPolicyGeneration`) and
//! `HardwareClass` are SEAM-02 types (SEAM-13 §3.3, OD-ID-12; `nv-stx-types` is still a skeleton).
//! This module is generic over [`IdentityTypes`] so the SEAM-02 types plug in without a rewrite and
//! no second copy is defined here.
//!
//! **Vendor-neutral (0.25).** Core names no hardware evidence format (SEAM-16 INV-EXT-82). A format is a code in the
//! static [`FORMAT_TABLE`] (§3.8 format table): code → owning provider package → deployment profile → whether its
//! challenge carries a selector → whether its signed bytes name their signer → whether its chain must name a trust
//! root. An attestation provider (SEAM-16 §3.19.6) parses its format; it never decides which profile admits it
//! (INV-ID-52, INV-ID-59). A provider's registration is checked against the table ([`ProviderRegistry`]).
//!
//! **What waits.** `EvidenceBundle.collection` (`CollectionReport`) and `observations` (`Vec<Claim>`)
//! arrive with `claims.rs`, which re-exports `nv_stx_types::ClaimClass`; the canonical bundle
//! encoding and its digest arrive with the CBOR codec. `EvidenceSource` (the node-side collector) is a provider
//! process (SEAM-16 §3.19.6 item 1), written with its collector PR.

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
    /// A BlueField card: the formats the table gives the `bluefield` profile, or `DevelopmentNone`.
    Bluefield,
    /// A generic host: the formats the table gives the `generic-host` profile, or `DevelopmentNone`; never a
    /// `bluefield` format.
    GenericHost,
}

impl DeploymentProfile {
    /// Whether `format` may be admitted for a class of this profile (SEAM-13 §3.8; INV-ID-52, 0.25 INV-ID-59). Read
    /// from the static [`FORMAT_TABLE`] only, never from a provider's declaration.
    pub const fn admits(self, format: EvidenceFormat) -> bool {
        // SEAM-13 INV-ID-52: the profile column of the static table decides; no provider can widen it
        match format_row(format.code()) {
            Some(row) => row.profile.includes(self),
            None => false,
        }
    }
}

/// Who implements an evidence format (the format table's owner column, SEAM-13 §3.8, 0.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FormatOwner {
    /// Core itself: `DevelopmentNone`, which carries no device evidence and needs no provider.
    Core,
    /// The attestation provider package that implements the format (SEAM-16 §3.19.6 item 2).
    Provider(&'static str),
    /// Nobody: the code is reserved and always refused (`ID_UNSUPPORTED_EVIDENCE_FORMAT`, INV-ID-07, INV-ID-43).
    Unowned,
}

/// The deployment profiles a format row admits (the format table's profile column).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowProfile {
    /// Exactly one profile.
    Only(DeploymentProfile),
    /// Both profiles (`DevelopmentNone` only).
    Both,
}

impl RowProfile {
    /// Whether `profile` is one this row admits.
    pub const fn includes(self, profile: DeploymentProfile) -> bool {
        match self {
            RowProfile::Both => true,
            RowProfile::Only(p) => matches!(
                (p, profile),
                (DeploymentProfile::Bluefield, DeploymentProfile::Bluefield)
                    | (
                        DeploymentProfile::GenericHost,
                        DeploymentProfile::GenericHost
                    )
            ),
        }
    }
}

/// One row of the static evidence-format table (SEAM-13 §3.8 "Evidence formats", 0.25; INV-ID-59).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FormatRow {
    /// The wire code (append-only, 0 never valid).
    pub code: u64,
    /// Who implements it.
    pub owner: FormatOwner,
    /// Which deployment profile admits it (INV-ID-52).
    pub profile: RowProfile,
    /// Whether its challenge carries a provider selector (challenge v2 key 7): present exactly when this is true.
    pub takes_selector: bool,
    /// Whether its signed bytes name their signer, which row 5 binds to the verifying key (INV-ID-53).
    pub names_signer: bool,
    /// Whether its chain step must name the root it reached, else row 4 fails (INV-ID-53).
    pub needs_trust_root: bool,
}

/// The wire code of `DevelopmentNone`, the one core format.
pub const DEVELOPMENT_NONE_CODE: u64 = 3;

/// The longest provider selector a challenge carries (challenge v2 key 7; SEAM-16 §3.19.6 item 3 `Collect`).
pub const MAX_SELECTOR_LEN: usize = 256;

/// The static evidence-format table (SEAM-13 §3.8, 0.25). Core names only codes and these columns; the format names
/// are the seam text's. A change here is a SEAM-13 change.
pub const FORMAT_TABLE: [FormatRow; 4] = [
    FormatRow {
        code: 1,
        owner: FormatOwner::Provider("nv-stx-attest-bf3"),
        profile: RowProfile::Only(DeploymentProfile::Bluefield),
        takes_selector: false,
        names_signer: false,
        needs_trust_root: false,
    },
    FormatRow {
        code: 2,
        owner: FormatOwner::Unowned,
        profile: RowProfile::Only(DeploymentProfile::Bluefield),
        takes_selector: false,
        names_signer: false,
        needs_trust_root: false,
    },
    FormatRow {
        code: DEVELOPMENT_NONE_CODE,
        owner: FormatOwner::Core,
        profile: RowProfile::Both,
        takes_selector: false,
        names_signer: false,
        needs_trust_root: false,
    },
    FormatRow {
        code: 4,
        owner: FormatOwner::Provider("nv-stx-attest-tpm"),
        profile: RowProfile::Only(DeploymentProfile::GenericHost),
        takes_selector: true,
        names_signer: true,
        needs_trust_root: true,
    },
];

/// The code of the synthetic, test-only format row (unit tests of this crate only; never in any other build).
#[cfg(test)]
pub(crate) const SYNTHETIC_FORMAT_CODE: u64 = 0xFFFF_FF01;

/// Extra rows that exist only in this crate's unit tests: a synthetic format that sets every column, so the core
/// pipeline's table-driven checks (INV-ID-53, row 6) are tested in core without any vendor format.
#[cfg(test)]
const TEST_ROWS: [FormatRow; 1] = [FormatRow {
    code: SYNTHETIC_FORMAT_CODE,
    owner: FormatOwner::Provider("synthetic-test-format"),
    profile: RowProfile::Only(DeploymentProfile::Bluefield),
    takes_selector: true,
    names_signer: true,
    needs_trust_root: true,
}];

/// The table row of `code`, or `None` for a code the table does not list (0 included).
pub const fn format_row(code: u64) -> Option<FormatRow> {
    let mut i = 0;
    while i < FORMAT_TABLE.len() {
        if FORMAT_TABLE[i].code == code {
            return Some(FORMAT_TABLE[i]);
        }
        i += 1;
    }
    #[cfg(test)]
    {
        let mut j = 0;
        while j < TEST_ROWS.len() {
            if TEST_ROWS[j].code == code {
                return Some(TEST_ROWS[j]);
            }
            j += 1;
        }
    }
    None
}

/// A hardware evidence-format code: a code the static table lists that core does not implement itself (never
/// [`DEVELOPMENT_NONE_CODE`], never an unlisted code). Construction is checked against the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FormatCode(u64);

impl FormatCode {
    /// The code, if the table lists it and core does not own it.
    pub const fn new(code: u64) -> Option<Self> {
        match format_row(code) {
            Some(FormatRow {
                owner: FormatOwner::Core,
                ..
            })
            | None => None,
            Some(_) => Some(Self(code)),
        }
    }

    /// The wire code.
    pub const fn get(self) -> u64 {
        self.0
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
    /// Device chain does not reach a pinned root (check 4).
    CertChainInvalid,
    /// Revocation status or reference manifest older than allowed (check 4).
    CollateralStale,
    /// Device signature does not verify with the device key (check 5).
    EvidenceSignatureInvalid,
    /// Task/target correlation differs (check 6).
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
    /// A stored or presented identity floor below the floor, removed, or immutable but changed (§6.1; §3.3; raised by
    /// `floors`, INV-ID-12).
    FloorRollback,
    /// No admitted trusted time source (§6.1 `freshness_unavailable`; CT-ID-37): nothing that needs a validity window is
    /// issued, and readiness is false (raised by `nv-stx-verifier serve`).
    TimeUntrusted,
    /// The caller's role may not make this request, or the requested service role is not admitted for the node
    /// (§6.1; raised by the development verifier's `RequestServiceAdmission`, WP-D3-17 slice 2).
    RoleMismatch,
    /// The consumer holds no current verified revocation feed: a feed or delta that does not verify, does not extend
    /// the held generation, or names a subject this build cannot apply (§6.1; raised by `revocation`, WP-D3-17 task 2).
    RevocationFeedStale,
    /// A change that needs security-administrator approval has none that verifies under the pinned administrator key
    /// (§6.1; raised by `member_approval`, a verifier member admission without its approval, INV-ID-40).
    PolicyUnauthorized,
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
            IdCode::FloorRollback => "ID_FLOOR_ROLLBACK",
            IdCode::TimeUntrusted => "ID_TIME_UNTRUSTED",
            IdCode::RoleMismatch => "ID_ROLE_MISMATCH",
            IdCode::RevocationFeedStale => "ID_REVOCATION_FEED_STALE",
            IdCode::PolicyUnauthorized => "ID_POLICY_UNAUTHORIZED",
        }
    }
}

impl fmt::Display for IdCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::error::Error for IdCode {}

/// The evidence format a hardware class is admitted with (SEAM-13 §3.8). Vendor-neutral since 0.25: the one core
/// format, or a provider format named only by its table code (the seam text's format table names them).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum EvidenceFormat {
    /// Development trust domain only; yields no `HardwareMeasured` claim (INV-ID-45). Code 3.
    DevelopmentNone,
    /// A hardware format implemented by the attestation provider the table names for this code.
    Provider(FormatCode),
}

impl EvidenceFormat {
    /// The wire code (SEAM-13 §3.8, 0.18; append-only, 0 never valid).
    pub const fn code(self) -> u64 {
        match self {
            EvidenceFormat::DevelopmentNone => DEVELOPMENT_NONE_CODE,
            EvidenceFormat::Provider(c) => c.get(),
        }
    }

    /// The format of a wire code; 0 and every code the table does not list are `None` (a newer verifier's format
    /// is never read as another).
    pub const fn from_code(code: u64) -> Option<Self> {
        if code == DEVELOPMENT_NONE_CODE {
            return Some(EvidenceFormat::DevelopmentNone);
        }
        match FormatCode::new(code) {
            Some(c) => Some(EvidenceFormat::Provider(c)),
            None => None,
        }
    }

    /// This format's table row. Always `Some` for a value built through this module (every code is checked against
    /// the table); callers still treat `None` as a refusal.
    pub const fn row(self) -> Option<FormatRow> {
        format_row(self.code())
    }
}

/// The root a device's evidence chained to (SEAM-13 §3.27.1 item 8, 0.12; reported since 0.15; neutral names 0.25).
/// The admitting `HardwareClass` row already separates them; the decision records it so every consumer, custody
/// reports included (SEAM-22 §3.25.1), can see whose word the evidence rests on. A cloud provider's root says "the
/// provider says this instance booted this image", never independence from that provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TrustRoot {
    /// Decision key 23 code 1, text `tpm-vendor`: a bare-metal device's endorsement chain to its hardware vendor's
    /// root.
    HardwareVendor,
    /// Decision key 23 code 2, text `aws`: a cloud provider's virtual device, whose endorsement chain ends at the
    /// provider.
    CloudProvider,
}

impl TrustRoot {
    /// The SEAM-13 §3.27.1 item 8 text form (registered wire strings, unchanged since 0.12).
    pub const fn as_str(self) -> &'static str {
        match self {
            TrustRoot::HardwareVendor => "tpm-vendor",
            TrustRoot::CloudProvider => "aws",
        }
    }
}

/// An opaque provider selector (challenge v2 key 7; SEAM-13 §3.8, 0.25): 1-256 bytes the core never parses. The
/// format's provider builds it from the class's approved reference set and decodes it again at row 6
/// (`attest::EvidenceParser::selector_task`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Selector(Vec<u8>);

/// Why a selector could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SelectorError {
    /// No bytes: a format that takes a selector takes a non-empty one.
    Empty,
    /// More than [`MAX_SELECTOR_LEN`] bytes.
    TooLong,
}

impl Selector {
    /// A selector of 1-256 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, SelectorError> {
        // SEAM-13 INV-ID-59: a selector is 1..=256 bytes wherever it is built, never only at wire decode
        if bytes.is_empty() {
            return Err(SelectorError::Empty);
        }
        if bytes.len() > MAX_SELECTOR_LEN {
            return Err(SelectorError::TooLong);
        }
        Ok(Self(bytes))
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// What the challenge asks the collector to produce, beyond the nonce (SEAM-13 §3.8, 0.16; provider-typed since
/// 0.25). The verifier chooses it; row 6 compares the evidence with it, so the request travels inside the single-use
/// challenge rather than beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum EvidenceRequest {
    /// Nothing beyond the nonce: every format whose row takes no selector.
    None,
    /// A provider selector for the format whose code is `provider`.
    Provider {
        /// The evidence-format code: the provider id (the table maps it to the owning provider). Equals the
        /// challenge's format.
        provider: u64,
        /// The opaque selector.
        selector: Selector,
    },
}

/// Why an evidence request could not be built for a format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RequestError {
    /// The format takes a selector and none was given.
    SelectorRequired,
    /// The format takes no selector and one was given.
    SelectorNotTaken,
    /// The selector is 0 or more than 256 bytes.
    Selector(SelectorError),
    /// The format's code is not in the table.
    UnknownFormat,
}

impl EvidenceRequest {
    /// The checked constructor (SEAM-13 §3.8, 0.25): the request for `format` with the selector its provider built.
    /// `provider` is always `format`'s code, the selector is 1-256 bytes, and it is present exactly when the format's
    /// table row takes one.
    pub fn for_format(
        format: EvidenceFormat,
        selector: Option<Vec<u8>>,
    ) -> Result<Self, RequestError> {
        let row = format.row().ok_or(RequestError::UnknownFormat)?;
        match (row.takes_selector, selector) {
            (false, None) => Ok(EvidenceRequest::None),
            (false, Some(_)) => Err(RequestError::SelectorNotTaken),
            (true, None) => Err(RequestError::SelectorRequired),
            (true, Some(bytes)) => Ok(EvidenceRequest::Provider {
                provider: format.code(),
                selector: Selector::new(bytes).map_err(RequestError::Selector)?,
            }),
        }
    }

    /// Whether this request fits `format`, from the table: a selector exactly when the row takes one, naming that
    /// format's code as its provider, of 1-256 bytes.
    pub fn fits(&self, format: EvidenceFormat) -> bool {
        // SEAM-13 INV-ID-59: the takes-selector column of the static table decides, with provider == format
        let Some(row) = format.row() else {
            return false;
        };
        match self {
            EvidenceRequest::None => !row.takes_selector,
            EvidenceRequest::Provider { provider, selector } => {
                row.takes_selector
                    && *provider == format.code()
                    && (1..=MAX_SELECTOR_LEN).contains(&selector.as_bytes().len())
            }
        }
    }
}

/// Why a provider's registration was refused (SEAM-16 INV-EXT-83; SEAM-13 INV-ID-59). Any refusal stops the verifier
/// before it serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum RegistrationError {
    /// The code is absent from the table.
    UnknownCode,
    /// The table gives the code to core or to nobody, so no provider may register it.
    NotProviderOwned,
    /// The provider registered the code under a deployment profile other than the table's.
    ProfileMismatch,
    /// Another linked provider already holds the code.
    Duplicate,
}

impl fmt::Display for RegistrationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            RegistrationError::UnknownCode => "format code absent from the SEAM-13 format table",
            RegistrationError::NotProviderOwned => "format code not owned by a provider",
            RegistrationError::ProfileMismatch => {
                "format registered under another deployment profile"
            }
            RegistrationError::Duplicate => "format code already held by another provider",
        })
    }
}

impl std::error::Error for RegistrationError {}

/// The format codes the linked attestation providers registered (SEAM-16 §3.19.6 item 5; SEAM-13 §3.8). Built at
/// verifier start; a format with no registered provider gets no challenge and its evidence is refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProviderRegistry {
    held: Vec<u64>,
}

impl ProviderRegistry {
    /// No provider: every hardware format is refused (the zero-provider verifier).
    pub fn new() -> Self {
        Self::default()
    }

    /// Register `code` under `profile`. Refused when the code is not in the table, is not provider-owned, is
    /// registered under another profile than the table's, or is already held.
    pub fn register(
        &mut self,
        code: u64,
        profile: DeploymentProfile,
    ) -> Result<(), RegistrationError> {
        // SEAM-16 INV-EXT-83: registration fails closed on an unknown code, another profile or a duplicate
        // SEAM-13 INV-ID-59: the table decides the code's owner and profile; a provider never widens them
        let row = format_row(code).ok_or(RegistrationError::UnknownCode)?;
        if !matches!(row.owner, FormatOwner::Provider(_)) {
            return Err(RegistrationError::NotProviderOwned);
        }
        if row.profile != RowProfile::Only(profile) {
            return Err(RegistrationError::ProfileMismatch);
        }
        if self.held.contains(&code) {
            return Err(RegistrationError::Duplicate);
        }
        self.held.push(code);
        Ok(())
    }

    /// Whether this verifier serves `format`: `DevelopmentNone` always (core), a provider format only when its
    /// provider registered.
    pub fn serves(&self, format: EvidenceFormat) -> bool {
        match format {
            EvidenceFormat::DevelopmentNone => true,
            EvidenceFormat::Provider(c) => self.held.contains(&c.get()),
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
    /// What the collector must produce beyond the nonce (0.16; a provider selector since 0.25). Row 6 compares the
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
            request: self.request.clone(),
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
    /// What the collector must produce (0.16); must fit `format` ([`EvidenceRequest::fits`]). For a format that
    /// takes a selector, the verifier builds it through the format's provider from the class's approved reference set
    /// (`attest::LinkedProviders::request_for`, 0.25).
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
    /// The request does not fit the format (0.16): a selector-taking format without a selector, or a selector for a
    /// format that takes none or for another format. A caller defect, like `DuplicateId`; nothing is stored.
    RequestMismatch,
    /// No linked provider registered the format (0.25; SEAM-16 INV-EXT-83): no challenge is issued for it
    /// (`ID_UNSUPPORTED_EVIDENCE_FORMAT`).
    NoProvider,
}

impl IssueError {
    /// The registered code, where one applies.
    pub const fn code(self) -> Option<IdCode> {
        match self {
            IssueError::Overloaded => Some(IdCode::VerifierOverloaded),
            IssueError::NoProvider => Some(IdCode::UnsupportedEvidenceFormat),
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
            IssueError::NoProvider => "no attestation provider registered the format",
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
    /// Issue a challenge with a fresh 32-byte nonce. A format no linked provider registered is refused with
    /// [`IssueError::NoProvider`] (0.25), and a request that does not fit the format ([`EvidenceRequest::fits`])
    /// with [`IssueError::RequestMismatch`] (0.16), both before anything is stored.
    fn issue(
        &mut self,
        req: ChallengeRequest<T>,
        providers: &ProviderRegistry,
        now_ms: u64,
    ) -> Result<Challenge<T>, IssueError>;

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
    fn issue(
        &mut self,
        req: ChallengeRequest<T>,
        providers: &ProviderRegistry,
        now_ms: u64,
    ) -> Result<Challenge<T>, IssueError> {
        // SEAM-16 INV-EXT-83: the verifier issues no challenge for a format with no linked provider (0.25)
        if !providers.serves(req.format) {
            return Err(IssueError::NoProvider);
        }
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
    use super::{DeploymentProfile, EvidenceFormat, IdentityTypes};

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

    /// The format of a table code (test helper; every code a test names is in the table).
    #[allow(clippy::expect_used)]
    pub(crate) fn format(code: u64) -> EvidenceFormat {
        EvidenceFormat::from_code(code).expect("a table code")
    }
}

#[cfg(test)]
mod tests {
    use super::test_types::{T, format};
    use super::*;

    /// Code 1: a `bluefield` provider format whose row takes no selector.
    const CARD_FORMAT: u64 = 1;
    /// Code 4: a `generic-host` provider format whose row takes a selector.
    const SELECTOR_FORMAT: u64 = 4;

    fn all_providers() -> ProviderRegistry {
        let mut r = ProviderRegistry::new();
        r.register(CARD_FORMAT, DeploymentProfile::Bluefield)
            .expect("code 1");
        r.register(SELECTOR_FORMAT, DeploymentProfile::GenericHost)
            .expect("code 4");
        r
    }

    fn req(id: u64, node: u32) -> ChallengeRequest<T> {
        ChallengeRequest {
            id,
            node,
            purpose: ChallengePurpose::Enrollment,
            format: format(CARD_FORMAT),
            request: EvidenceRequest::None,
            verifier: 1,
            policy_generation: 1,
        }
    }

    fn selector_request(bytes: &[u8]) -> EvidenceRequest {
        EvidenceRequest::for_format(format(SELECTOR_FORMAT), Some(bytes.to_vec())).expect("fits")
    }

    /// The static format table (SEAM-13 §3.8, 0.25; INV-ID-59): the four codes with their owner, profile and
    /// selector, signer and trust-root columns; 0 and 5 are absent; `DevelopmentNone` is core's and never a
    /// `FormatCode`.
    #[test]
    fn ct_id_69_format_table_columns() {
        let r1 = format_row(1).expect("1");
        assert_eq!(r1.owner, FormatOwner::Provider("nv-stx-attest-bf3"));
        assert_eq!(r1.profile, RowProfile::Only(DeploymentProfile::Bluefield));
        assert!(!r1.takes_selector && !r1.names_signer && !r1.needs_trust_root);
        let r2 = format_row(2).expect("2");
        assert_eq!(r2.owner, FormatOwner::Unowned);
        assert_eq!(r2.profile, RowProfile::Only(DeploymentProfile::Bluefield));
        let r3 = format_row(3).expect("3");
        assert_eq!(r3.owner, FormatOwner::Core);
        assert_eq!(r3.profile, RowProfile::Both);
        assert!(!r3.takes_selector);
        let r4 = format_row(4).expect("4");
        assert_eq!(r4.owner, FormatOwner::Provider("nv-stx-attest-tpm"));
        assert_eq!(r4.profile, RowProfile::Only(DeploymentProfile::GenericHost));
        assert!(r4.takes_selector && r4.names_signer && r4.needs_trust_root);
        for absent in [0u64, 5, u64::MAX] {
            assert_eq!(format_row(absent), None);
            assert_eq!(EvidenceFormat::from_code(absent), None);
        }
        assert_eq!(FormatCode::new(3), None, "DevelopmentNone is core's");
        assert_eq!(
            EvidenceFormat::from_code(3),
            Some(EvidenceFormat::DevelopmentNone)
        );
        for c in [1u64, 2, 3, 4] {
            assert_eq!(
                EvidenceFormat::from_code(c).map(EvidenceFormat::code),
                Some(c)
            );
        }
        // INV-ID-52 from the table: each profile admits its own rows and DevelopmentNone, never the other's.
        let b = DeploymentProfile::Bluefield;
        let g = DeploymentProfile::GenericHost;
        assert!(b.admits(format(1)) && b.admits(format(2)) && b.admits(format(3)));
        assert!(!b.admits(format(4)));
        assert!(g.admits(format(4)) && g.admits(format(3)));
        assert!(!g.admits(format(1)) && !g.admits(format(2)));
    }

    /// Registration (SEAM-16 INV-EXT-83 / CT-EXT-90 verifier half; SEAM-13 INV-ID-59, CT-ID-69). DENY: an unknown
    /// code, code 4 under `bluefield`, code 1 under `generic-host`, the core and unowned codes 3 and 2, and a
    /// duplicate. PRESERVE: code 4 under `generic-host` and code 1 under `bluefield`; a refused registration leaves
    /// the registry unchanged.
    #[test]
    fn ct_id_69_registration_follows_the_table() {
        let mut r = ProviderRegistry::new();
        assert_eq!(
            r.register(5, DeploymentProfile::GenericHost),
            Err(RegistrationError::UnknownCode)
        );
        assert_eq!(
            r.register(0, DeploymentProfile::Bluefield),
            Err(RegistrationError::UnknownCode)
        );
        assert_eq!(
            r.register(4, DeploymentProfile::Bluefield),
            Err(RegistrationError::ProfileMismatch)
        );
        assert_eq!(
            r.register(1, DeploymentProfile::GenericHost),
            Err(RegistrationError::ProfileMismatch)
        );
        assert_eq!(
            r.register(3, DeploymentProfile::Bluefield),
            Err(RegistrationError::NotProviderOwned)
        );
        assert_eq!(
            r.register(2, DeploymentProfile::Bluefield),
            Err(RegistrationError::NotProviderOwned)
        );
        assert_eq!(r, ProviderRegistry::new(), "refusals register nothing");
        assert!(!r.serves(format(4)) && !r.serves(format(1)));
        assert!(r.serves(EvidenceFormat::DevelopmentNone));
        r.register(4, DeploymentProfile::GenericHost).expect("4");
        r.register(1, DeploymentProfile::Bluefield).expect("1");
        assert_eq!(
            r.register(4, DeploymentProfile::GenericHost),
            Err(RegistrationError::Duplicate)
        );
        assert!(r.serves(format(4)) && r.serves(format(1)));
        assert!(!r.serves(format(2)));
    }

    /// The checked request constructor and `fits` (SEAM-13 §3.8, 0.25; INV-ID-59). DENY: a selector of 0 and 257
    /// bytes, a selector for a format that takes none, none for a format that takes one, and a request naming another
    /// provider than its format. PRESERVE: selectors of 1 and 256 bytes, the boundary pair of the 0/257 DENY.
    #[test]
    fn ct_id_69_request_bounds_and_provider() {
        assert_eq!(Selector::new(Vec::new()), Err(SelectorError::Empty));
        assert_eq!(
            Selector::new(vec![0; MAX_SELECTOR_LEN + 1]),
            Err(SelectorError::TooLong)
        );
        let f4 = format(SELECTOR_FORMAT);
        let f1 = format(CARD_FORMAT);
        assert_eq!(
            EvidenceRequest::for_format(f4, Some(Vec::new())),
            Err(RequestError::Selector(SelectorError::Empty))
        );
        assert_eq!(
            EvidenceRequest::for_format(f4, Some(vec![1; 257])),
            Err(RequestError::Selector(SelectorError::TooLong))
        );
        assert_eq!(
            EvidenceRequest::for_format(f4, None),
            Err(RequestError::SelectorRequired)
        );
        assert_eq!(
            EvidenceRequest::for_format(f1, Some(vec![1])),
            Err(RequestError::SelectorNotTaken)
        );
        assert_eq!(
            EvidenceRequest::for_format(f1, None),
            Ok(EvidenceRequest::None)
        );
        for len in [1usize, MAX_SELECTOR_LEN] {
            let r = EvidenceRequest::for_format(f4, Some(vec![7; len])).expect("boundary");
            assert!(r.fits(f4), "{len}");
            assert!(!r.fits(f1), "{len}");
            assert!(!r.fits(EvidenceFormat::DevelopmentNone), "{len}");
        }
        // provider != format: built by hand, refused by `fits`
        let wrong = EvidenceRequest::Provider {
            provider: CARD_FORMAT,
            selector: Selector::new(vec![1]).expect("1 byte"),
        };
        assert!(!wrong.fits(f4));
        assert!(!EvidenceRequest::None.fits(f4));
        assert!(EvidenceRequest::None.fits(f1));
        assert!(EvidenceRequest::None.fits(EvidenceFormat::DevelopmentNone));
    }

    /// CT-ID-61 (issue part, neutral since 0.25) and CT-EXT-90 (issue half). DENY: a selector-taking format without a
    /// selector, a selector on a selector-less or development challenge, and any provider format with no registered
    /// provider (`NoProvider`), each refused before anything is stored (the ID stays free). PRESERVE: each fitting
    /// pair is issued and the challenge carries its request; two challenges differing only in the request are not
    /// equal (MED-1); a development challenge needs no provider.
    #[test]
    fn ct_id_61_issue_needs_a_fitting_request() {
        let providers = all_providers();
        let mut store = MemChallengeStore::<T>::new(8, ChallengeTtl::default());
        let now = 5_000;
        let mut sel_none = req(1, 10);
        sel_none.format = format(SELECTOR_FORMAT);
        assert_eq!(
            store.issue(sel_none, &providers, now),
            Err(IssueError::RequestMismatch)
        );
        let mut card_sel = req(1, 10);
        card_sel.request = selector_request(&[0]);
        assert_eq!(
            store.issue(card_sel, &providers, now),
            Err(IssueError::RequestMismatch)
        );
        let mut dev_sel = req(1, 10);
        dev_sel.format = EvidenceFormat::DevelopmentNone;
        dev_sel.request = selector_request(&[0]);
        assert_eq!(
            store.issue(dev_sel, &providers, now),
            Err(IssueError::RequestMismatch)
        );
        assert_eq!(IssueError::RequestMismatch.code(), None);
        // CT-EXT-90 (issue half): zero providers issue no challenge for either hardware format.
        let none = ProviderRegistry::new();
        let mut sel = req(1, 10);
        sel.format = format(SELECTOR_FORMAT);
        sel.request = selector_request(&[0, 7]);
        assert_eq!(
            store.issue(sel.clone(), &none, now),
            Err(IssueError::NoProvider)
        );
        assert_eq!(
            store.issue(req(1, 10), &none, now),
            Err(IssueError::NoProvider)
        );
        assert_eq!(
            IssueError::NoProvider.code(),
            Some(IdCode::UnsupportedEvidenceFormat)
        );

        // PRESERVE: the refused ID 1 is still free; each fitting pair issues and carries its request.
        let c = store.issue(sel, &providers, now).expect("selector issue");
        assert_eq!(c.request, selector_request(&[0, 7]));
        let b = store
            .issue(req(2, 10), &providers, now)
            .expect("card issue");
        assert_eq!(b.request, EvidenceRequest::None);
        let mut dev = req(3, 10);
        dev.format = EvidenceFormat::DevelopmentNone;
        assert!(
            store.issue(dev, &none, now).is_ok(),
            "core format, no provider"
        );

        let mut other = c.clone();
        assert_eq!(other, c);
        other.request = selector_request(&[0]);
        assert_ne!(other, c, "the request is part of the challenge's identity");
        assert_eq!(store.take(&1, &10, now), Ok(c));
    }

    /// INV-ID-06 / CT-ID-05 (challenge-state part, unit level). DENY: expired, unknown,
    /// other-node and reused challenges are refused with STALE / REPLAY; a full store refuses with
    /// OVERLOADED. PRESERVE: a fresh challenge for its node is taken exactly once, and an
    /// other-node attempt does not burn it.
    #[test]
    fn challenge_store_single_use() {
        let p = all_providers();
        let ttl = ChallengeTtl::default();
        let mut store = MemChallengeStore::<T>::new(2, ttl);
        let now = 1_000_000;
        let c1 = store.issue(req(1, 10), &p, now).expect("issue 1");
        let c2 = store.issue(req(2, 10), &p, now).expect("issue 2");
        assert_eq!(c1.expires_at_ms, now + 120_000);
        assert_ne!(c1.nonce, c2.nonce, "fresh nonce per challenge");
        assert_ne!(c1.nonce, [0u8; 32]);

        // Full store: refuse, never evict a live challenge.
        assert_eq!(
            store.issue(req(3, 10), &p, now),
            Err(IssueError::Overloaded)
        );
        assert_eq!(
            IssueError::Overloaded.code(),
            Some(IdCode::VerifierOverloaded)
        );
        assert_eq!(
            store.issue(req(1, 10), &p, now),
            Err(IssueError::DuplicateId)
        );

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
        store.issue(req(3, 10), &p, t).expect("issue after prune");
        // A clock before the issue time is treated as expiry (fail closed; the challenge is lost).
        assert_eq!(store.take(&3, &10, t - 1), Err(IdCode::EvidenceStale));
        assert_eq!(store.take(&3, &10, t + 1), Err(IdCode::EvidenceStale));
        // The last valid instant is accepted.
        let c4 = store.issue(req(4, 10), &p, t + 20).expect("issue 4");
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
            store.issue(req(1, 1), &all_providers(), u64::MAX - 1),
            Err(IssueError::ClockOverflow)
        );
    }

    /// The trust-root wire strings are unchanged by the neutral names (decision key 23 text forms, 0.12).
    #[test]
    fn trust_root_text_forms_are_unchanged() {
        assert_eq!(TrustRoot::HardwareVendor.as_str(), "tpm-vendor");
        assert_eq!(TrustRoot::CloudProvider.as_str(), "aws");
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
