//! Registries of the `nvkms/1` contract (SEAM-15 §3.1 `registry.rs`).
//!
//! This first slice carries the KMS transport profiles and the `hybrid-kms@1` TLS wire pins
//! (SEAM-15 §3.12.2; WP-M0-10 task 1). The pinned code points were checked against the pinned
//! `rustls` 0.23.46 source (`X25519MLKEM768 => 0x11ec`; PLANS/implementation/notes/
//! WP-M0-10-crypto-tls-pins-and-test-plan.md, fact A3). The rest of the registry (purposes,
//! release modes, wrap algorithms, feature bits) arrives with WP-M0-19 / WP-D3-15.

use core::fmt;

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;

/// TLS protocol version code point for TLS 1.3 (RFC 8446).
pub const TLS_VERSION_1_3: u16 = 0x0304;
/// IANA TLS supported-group code point of the hybrid `X25519MLKEM768` group.
pub const TLS_GROUP_X25519MLKEM768: u16 = 0x11EC;
/// IANA TLS cipher-suite code point of `TLS_AES_256_GCM_SHA384`.
pub const TLS_SUITE_AES_256_GCM_SHA384: u16 = 0x1302;

/// KMS transport profile (SEAM-15 §3.12.2). The text forms are the `ProfileRef` names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum TransportProfile {
    /// `hybrid-kms@1`: TLS 1.3, exactly `X25519MLKEM768` and `TLS_AES_256_GCM_SHA384`, mTLS (M1).
    HybridKms1,
    /// `pqc-authenticated-kms@1`: reserved for M2 (PQ authentication in both directions).
    PqcAuthenticatedKms1,
    /// `legacy-classical-only@1`: only when explicitly selected and audited; never a fallback.
    LegacyClassicalOnly1,
}

impl TransportProfile {
    /// Every profile this build knows, in registry order.
    pub const ALL: [TransportProfile; 3] = [
        TransportProfile::HybridKms1,
        TransportProfile::PqcAuthenticatedKms1,
        TransportProfile::LegacyClassicalOnly1,
    ];

    /// The `ProfileRef` text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            TransportProfile::HybridKms1 => "hybrid-kms@1",
            TransportProfile::PqcAuthenticatedKms1 => "pqc-authenticated-kms@1",
            TransportProfile::LegacyClassicalOnly1 => "legacy-classical-only@1",
        }
    }

    /// Parses a `ProfileRef` text form.
    ///
    /// SEAM-15 INV-KEY-25: an unknown profile is rejected before any key is issued; there is no
    /// default, no prefix match and no case folding.
    pub fn parse(text: &str) -> Result<Self, ProfileError> {
        // SEAM-15 INV-KEY-25: exact match against the registry only.
        Self::ALL
            .into_iter()
            .find(|p| p.as_str() == text)
            .ok_or(ProfileError::Unknown)
    }

    /// The TLS wire pins this profile requires.
    ///
    /// Only `hybrid-kms@1` is implemented. `pqc-authenticated-kms@1` is an M2 profile and is
    /// refused here; `legacy-classical-only@1` has no automatic pins because it may only be
    /// selected explicitly per namespace (SEAM-15 §3.12.2 "never a fallback").
    pub fn tls_pins(self) -> Result<TlsPins, ProfileError> {
        match self {
            // SEAM-15 INV-KEY-15: TLS 1.3 only, the hybrid group only, AES-256-GCM only.
            TransportProfile::HybridKms1 => Ok(HYBRID_KMS_1_PINS),
            TransportProfile::PqcAuthenticatedKms1 => Err(ProfileError::NotImplemented),
            // SEAM-15 INV-KEY-17: no weaker profile is ever chosen automatically.
            TransportProfile::LegacyClassicalOnly1 => Err(ProfileError::ExplicitSelectionRequired),
        }
    }
}

impl fmt::Display for TransportProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The negotiated values a TLS session must match exactly, checked by both sides before the
/// first application frame (SEAM-15 §3.12.2 post-handshake check).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsPins {
    /// The only accepted protocol version.
    pub tls_version: u16,
    /// The only accepted key-exchange group.
    pub kx_group: u16,
    /// The only accepted cipher suite.
    pub cipher_suite: u16,
    /// Whether 0-RTT early data may be sent or accepted (always `false` for key operations).
    pub early_data: bool,
}

/// Pins of `hybrid-kms@1` (SEAM-15 §3.12.2).
pub const HYBRID_KMS_1_PINS: TlsPins = TlsPins {
    tls_version: TLS_VERSION_1_3,
    kx_group: TLS_GROUP_X25519MLKEM768,
    cipher_suite: TLS_SUITE_AES_256_GCM_SHA384,
    // SEAM-15 INV-KEY-16: 0-RTT is off for key operations.
    early_data: false,
};

/// Errors of the profile registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ProfileError {
    /// The text is not a registered profile (SEAM-15 `PROFILE_UNSUPPORTED` → `KEY_PROFILE_UNSUPPORTED`).
    Unknown,
    /// The profile is registered but not implemented in this build (M2 profiles).
    NotImplemented,
    /// The profile needs an explicit, audited per-namespace selection and has no automatic pins.
    ExplicitSelectionRequired,
}

impl ProfileError {
    /// The SEAM-15 §6 error code this condition maps to.
    pub const fn code(self) -> &'static str {
        match self {
            ProfileError::Unknown
            | ProfileError::NotImplemented
            | ProfileError::ExplicitSelectionRequired => "KEY_PROFILE_UNSUPPORTED",
        }
    }
}

impl fmt::Display for ProfileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let what = match self {
            ProfileError::Unknown => "unknown KMS transport profile",
            ProfileError::NotImplemented => "KMS transport profile not implemented in this build",
            ProfileError::ExplicitSelectionRequired => {
                "KMS transport profile requires explicit per-namespace selection"
            }
        };
        write!(f, "{}: {what}", self.code())
    }
}

impl std::error::Error for ProfileError {}

impl ProfileError {
    /// The wire `KeyStatus` this condition is reported with (SEAM-15 §6 code 14).
    pub const fn key_status(self) -> KeyStatus {
        KeyStatus::ProfileUnsupported
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Key purposes, operations, release modes and client roles (SEAM-15 §3.4, §3.6, §3.20)

/// Key purpose (SEAM-15 §3.4; append-only registry, `0x0000` invalid). Only implemented purposes are variants.
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeyPurpose {
    /// 0x0001 `object-record`: IWK lease, or DEK batch / remote unwrap in pool mode.
    ObjectRecord = 0x0001,
    /// 0x0002 `manifest-auth`: working MAC key.
    ManifestAuth = 0x0002,
    /// 0x0003 `fingerprint`: namespace fingerprint secret.
    Fingerprint = 0x0003,
    /// 0x0004 `metadata-value`: working sealing key (CP-019 broker).
    MetadataValue = 0x0004,
    /// 0x0005 `audit-seal`: working sealing key for audit batches.
    AuditSeal = 0x0005,
    /// 0x0006 `backup-wrap`: IWK lease for backup segment DEKs.
    BackupWrap = 0x0006,
    /// 0x0007 `key-record-verify`: public verification keys only.
    KeyRecordVerify = 0x0007,
}

/// Why a purpose code is refused (SEAM-15 INV-KEY-25: before any key is issued).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum PurposeError {
    /// `0x0000`, never a purpose.
    Invalid,
    /// Reserved or confidential-layer purpose this build does not implement (`0x0008`, `0x0009`,
    /// `0x8000`-`0x8FFF`): `PurposeNotImplemented`.
    NotImplemented,
    /// Test-only range `0xF000`-`0xFFFF`, rejected by production KMS and clients.
    TestOnly,
    /// Unregistered code (`0x000A`-`0x7FFF` reserved baseline, `0x9000`-`0xEFFF`).
    Unknown,
}

impl fmt::Display for PurposeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PurposeError::Invalid => "key purpose 0x0000 is invalid",
            PurposeError::NotImplemented => "key purpose not implemented",
            PurposeError::TestOnly => "test-only key purpose",
            PurposeError::Unknown => "unknown key purpose",
        })
    }
}

impl std::error::Error for PurposeError {}

impl KeyPurpose {
    /// Every implemented purpose, in registry order.
    pub const ALL: [KeyPurpose; 7] = [
        KeyPurpose::ObjectRecord,
        KeyPurpose::ManifestAuth,
        KeyPurpose::Fingerprint,
        KeyPurpose::MetadataValue,
        KeyPurpose::AuditSeal,
        KeyPurpose::BackupWrap,
        KeyPurpose::KeyRecordVerify,
    ];

    /// Wire code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Registry name.
    pub const fn name(self) -> &'static str {
        match self {
            KeyPurpose::ObjectRecord => "object-record",
            KeyPurpose::ManifestAuth => "manifest-auth",
            KeyPurpose::Fingerprint => "fingerprint",
            KeyPurpose::MetadataValue => "metadata-value",
            KeyPurpose::AuditSeal => "audit-seal",
            KeyPurpose::BackupWrap => "backup-wrap",
            KeyPurpose::KeyRecordVerify => "key-record-verify",
        }
    }

    /// Namespace-wide purpose: its keys belong to the whole namespace, so a `KeyRef` carries no security domain
    /// (SEAM-15 §3.3 `security_domain_id` rule; §3.9 `KeyDomain.security_domain` is `None` for these). Every other
    /// implemented purpose names exactly one security domain.
    pub const fn is_namespace_wide(self) -> bool {
        matches!(
            self,
            KeyPurpose::Fingerprint
                | KeyPurpose::MetadataValue
                | KeyPurpose::AuditSeal
                | KeyPurpose::BackupWrap
        )
    }

    /// Decodes a wire code; every code outside the implemented set is refused with its class.
    pub const fn from_code(code: u16) -> Result<KeyPurpose, PurposeError> {
        // SEAM-15 INV-KEY-25: unknown or unimplemented purposes are refused, never mapped to a neighbour.
        match code {
            0x0000 => Err(PurposeError::Invalid),
            0x0001 => Ok(KeyPurpose::ObjectRecord),
            0x0002 => Ok(KeyPurpose::ManifestAuth),
            0x0003 => Ok(KeyPurpose::Fingerprint),
            0x0004 => Ok(KeyPurpose::MetadataValue),
            0x0005 => Ok(KeyPurpose::AuditSeal),
            0x0006 => Ok(KeyPurpose::BackupWrap),
            0x0007 => Ok(KeyPurpose::KeyRecordVerify),
            0x0008 | 0x0009 | 0x8000..=0x8FFF => Err(PurposeError::NotImplemented),
            0xF000..=0xFFFF => Err(PurposeError::TestOnly),
            _ => Err(PurposeError::Unknown),
        }
    }

    /// The operations the purpose supports at all (SEAM-15 §3.4 "Ops" column).
    pub const fn ops(self) -> KeyOps {
        match self {
            KeyPurpose::ObjectRecord | KeyPurpose::BackupWrap => KeyOps::WRAP.union(KeyOps::UNWRAP),
            KeyPurpose::ManifestAuth => KeyOps::MAC.union(KeyOps::MAC_VERIFY),
            KeyPurpose::Fingerprint => KeyOps::FINGERPRINT,
            KeyPurpose::MetadataValue | KeyPurpose::AuditSeal => KeyOps::SEAL.union(KeyOps::OPEN),
            KeyPurpose::KeyRecordVerify => KeyOps::VERIFY,
        }
    }
}

/// Key operations (SEAM-15 §3.4 `KeyOps`), a `u16` bit set. Unknown bits are refused when decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct KeyOps(u16);

impl KeyOps {
    /// No operation.
    pub const EMPTY: KeyOps = KeyOps(0);
    /// Wrap a DEK under a working key.
    pub const WRAP: KeyOps = KeyOps(0x0001);
    /// Unwrap a DEK.
    pub const UNWRAP: KeyOps = KeyOps(0x0002);
    /// Compute a MAC.
    pub const MAC: KeyOps = KeyOps(0x0004);
    /// Verify a MAC.
    pub const MAC_VERIFY: KeyOps = KeyOps(0x0008);
    /// Compute a content fingerprint.
    pub const FINGERPRINT: KeyOps = KeyOps(0x0010);
    /// Seal a value.
    pub const SEAL: KeyOps = KeyOps(0x0020);
    /// Open a sealed value.
    pub const OPEN: KeyOps = KeyOps(0x0040);
    /// Verify a signed key record.
    pub const VERIFY: KeyOps = KeyOps(0x0080);
    /// Every defined bit.
    pub const ALL: KeyOps = KeyOps(0x00FF);

    /// Decodes wire bits; any bit outside [`KeyOps::ALL`] is refused (SEAM-15 INV-KEY-25).
    pub const fn from_bits(bits: u16) -> Option<KeyOps> {
        if bits & !KeyOps::ALL.0 == 0 {
            Some(KeyOps(bits))
        } else {
            None
        }
    }

    /// Wire bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Set union.
    pub const fn union(self, other: KeyOps) -> KeyOps {
        KeyOps(self.0 | other.0)
    }

    /// Set intersection.
    pub const fn intersection(self, other: KeyOps) -> KeyOps {
        KeyOps(self.0 & other.0)
    }

    /// Whether every bit of `other` is set.
    pub const fn contains(self, other: KeyOps) -> bool {
        self.0 & other.0 == other.0
    }

    /// Whether no bit is set.
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }
}

/// Release mode (SEAM-15 §3.6), a property of the (namespace, domain, purpose) key policy.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ReleaseMode {
    /// 1 `leased-working-key`: the working key is leased to the worker; per-record operations are local.
    LeasedWorkingKey = 1,
    /// 2 `prewrapped-pool`: single-use pre-wrapped DEKs (`IssueDekBatch`) and remote unwrap (`UnwrapDeks`).
    PrewrappedPool = 2,
    /// 3 `public-only`: public verification keys only.
    PublicOnly = 3,
}

impl ReleaseMode {
    /// Wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire code; unknown codes are `None` (SEAM-15 INV-KEY-25).
    pub const fn from_code(code: u8) -> Option<ReleaseMode> {
        match code {
            1 => Some(ReleaseMode::LeasedWorkingKey),
            2 => Some(ReleaseMode::PrewrappedPool),
            3 => Some(ReleaseMode::PublicOnly),
            _ => None,
        }
    }
}

/// The key role a client declares on an `nvkms/1` session (`Hello.role`; SEAM-15 §3.4). Distinct from SEAM-02's
/// base `ServiceRole`, which the KMS maps to the permitted client roles.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum KmsClientRole {
    /// 1: nv-stx-storage's main key role.
    Storage = 1,
    /// 2: nv-stx-lb, only for configured ingress purposes (§3.20).
    Lb = 2,
    /// 3: backup worker hosted in nv-stx-storage (OD-KEY-19 (a)).
    BackupWorker = 3,
    /// 4: audit reader hosted in nv-stx-storage (OD-KEY-19 (a)).
    AuditReader = 4,
}

impl KmsClientRole {
    /// Wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire code; unknown codes are `None`.
    pub const fn from_code(code: u8) -> Option<KmsClientRole> {
        match code {
            1 => Some(KmsClientRole::Storage),
            2 => Some(KmsClientRole::Lb),
            3 => Some(KmsClientRole::BackupWorker),
            4 => Some(KmsClientRole::AuditReader),
            _ => None,
        }
    }
}

/// The operations `role` may request for `purpose` (SEAM-15 §3.4 role table and §3.20 LB eligibility).
/// `lb_configured` is the LB's configured ingress set; it is ignored for every other role. The KMS enforces the table
/// authoritatively; clients filter with it as defence in depth.
pub fn permitted_ops(
    role: KmsClientRole,
    purpose: KeyPurpose,
    lb_configured: &[KeyPurpose],
) -> KeyOps {
    // SEAM-15 INV-KEY-09: the LB never receives object-record, fingerprint, manifest-auth, backup-wrap or
    // metadata-value, whatever its configuration says.
    match (role, purpose) {
        (KmsClientRole::Storage, KeyPurpose::AuditSeal) => KeyOps::SEAL,
        (
            KmsClientRole::Storage,
            KeyPurpose::ObjectRecord
            | KeyPurpose::ManifestAuth
            | KeyPurpose::Fingerprint
            | KeyPurpose::MetadataValue,
        ) => purpose.ops(),
        (KmsClientRole::BackupWorker, KeyPurpose::BackupWrap) => purpose.ops(),
        (KmsClientRole::AuditReader, KeyPurpose::AuditSeal) => KeyOps::OPEN,
        // §3.20: an LB with no configured purpose has no KMS session at all (`KeyProviderHandle::Absent`).
        (KmsClientRole::Lb, _) if lb_configured.is_empty() => KeyOps::EMPTY,
        (KmsClientRole::Lb, KeyPurpose::AuditSeal)
            if lb_configured.contains(&KeyPurpose::AuditSeal) =>
        {
            KeyOps::SEAL
        }
        (_, KeyPurpose::KeyRecordVerify) => KeyOps::VERIFY,
        _ => KeyOps::EMPTY,
    }
}

/// Whether `role` may request `ops` for `purpose` (all of them, and at least one).
pub fn role_may_request(
    role: KmsClientRole,
    purpose: KeyPurpose,
    ops: KeyOps,
    lb_configured: &[KeyPurpose],
) -> bool {
    !ops.is_empty() && permitted_ops(role, purpose, lb_configured).contains(ops)
}

// ---------------------------------------------------------------------------------------------------------------
// SigAlg (SEAM-15 §3.18)

/// Signature algorithm of signed key records (SEAM-15 §3.18 registry, append-only).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SigAlg {
    /// `0x0001` `ecdsa-p384-sha384` (M1 classical).
    EcdsaP384Sha384 = 0x0001,
    /// `0x0002` `ml-dsa-65`, pure mode (M2).
    MlDsa65 = 0x0002,
}

/// Why a `SigAlg` code is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigAlgError {
    /// `0x0000`.
    Invalid,
    /// `0x0003`: reserved composite.
    Reserved,
    /// Any other code.
    Unknown(u16),
}

impl SigAlg {
    /// Wire code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// Decodes a wire code.
    ///
    /// # Errors
    /// The [`SigAlgError`] naming why the code is refused.
    pub const fn from_code(code: u16) -> Result<SigAlg, SigAlgError> {
        // SEAM-15 INV-KEY-25: an unknown or reserved signature algorithm is refused.
        match code {
            0x0001 => Ok(SigAlg::EcdsaP384Sha384),
            0x0002 => Ok(SigAlg::MlDsa65),
            0x0000 => Err(SigAlgError::Invalid),
            0x0003 => Err(SigAlgError::Reserved),
            other => Err(SigAlgError::Unknown(other)),
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// KeyStatus (SEAM-15 §6)

/// Wire status of a key operation (SEAM-15 §6). It is carried with a SEAM-20 `ErrorStatus`, which is authoritative
/// for code, kind and retry class; `KeyStatus` keeps exhaustive matching and coarse reporting.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum KeyStatus {
    /// 0 `OK`.
    Ok = 0,
    /// 1 `DENIED_ADMISSION`.
    DeniedAdmission = 1,
    /// 2 `DENIED_ROLE`.
    DeniedRole = 2,
    /// 3 `DENIED_POLICY`.
    DeniedPolicy = 3,
    /// 4 `NAMESPACE_MISMATCH`.
    NamespaceMismatch = 4,
    /// 5 `NAMESPACE_INACTIVE`.
    NamespaceInactive = 5,
    /// 6 `KEY_REVOKED`.
    KeyRevoked = 6,
    /// 7 `KEY_UNAVAILABLE`.
    KeyUnavailable = 7,
    /// 8 `NOT_AUTHORITATIVE`.
    NotAuthoritative = 8,
    /// 9 `UNAVAILABLE`.
    Unavailable = 9,
    /// 10 `OVERLOADED`.
    Overloaded = 10,
    /// 11 `RATE_LIMITED`.
    RateLimited = 11,
    /// 12 `MODE_NOT_PERMITTED`.
    ModeNotPermitted = 12,
    /// 13 `TRANSPORT_PROFILE_MISMATCH`.
    TransportProfileMismatch = 13,
    /// 14 `PROFILE_UNSUPPORTED`.
    ProfileUnsupported = 14,
    /// 15 `ENVELOPE_INVALID`.
    EnvelopeInvalid = 15,
    /// 16 `LEASE_UNKNOWN` (the table also names it `LEASE_EXPIRED`: renewal of an unknown or expired lease).
    LeaseUnknown = 16,
    /// 17 `POLICY_GENERATION_STALE`.
    PolicyGenerationStale = 17,
    /// 18 `STALE_AUTHORITY`.
    StaleAuthority = 18,
    /// 19 `REPLAY_REJECTED`.
    ReplayRejected = 19,
    /// 20 `DEVELOPMENT_MODE_CONFLICT`.
    DevelopmentModeConflict = 20,
    /// 21 `VERSION_UNSUPPORTED` (the table also names it `REQUIRED_FEATURE_UNKNOWN`).
    VersionUnsupported = 21,
    /// 22 `PROTOCOL_VIOLATION`.
    ProtocolViolation = 22,
    /// 23 `DEADLINE_EXCEEDED`.
    DeadlineExceeded = 23,
}

impl KeyStatus {
    /// Every status, in code order.
    pub const ALL: [KeyStatus; 24] = [
        KeyStatus::Ok,
        KeyStatus::DeniedAdmission,
        KeyStatus::DeniedRole,
        KeyStatus::DeniedPolicy,
        KeyStatus::NamespaceMismatch,
        KeyStatus::NamespaceInactive,
        KeyStatus::KeyRevoked,
        KeyStatus::KeyUnavailable,
        KeyStatus::NotAuthoritative,
        KeyStatus::Unavailable,
        KeyStatus::Overloaded,
        KeyStatus::RateLimited,
        KeyStatus::ModeNotPermitted,
        KeyStatus::TransportProfileMismatch,
        KeyStatus::ProfileUnsupported,
        KeyStatus::EnvelopeInvalid,
        KeyStatus::LeaseUnknown,
        KeyStatus::PolicyGenerationStale,
        KeyStatus::StaleAuthority,
        KeyStatus::ReplayRejected,
        KeyStatus::DevelopmentModeConflict,
        KeyStatus::VersionUnsupported,
        KeyStatus::ProtocolViolation,
        KeyStatus::DeadlineExceeded,
    ];

    /// Wire code.
    pub const fn code(self) -> u8 {
        self as u8
    }

    /// Decodes a wire code; unknown codes are `None` (the peer then treats the frame as a protocol violation).
    pub fn from_code(code: u8) -> Option<KeyStatus> {
        KeyStatus::ALL.iter().copied().find(|s| s.code() == code)
    }

    /// The §6 table name (the first listed one for codes 16 and 21).
    pub const fn name(self) -> &'static str {
        match self {
            KeyStatus::Ok => "OK",
            KeyStatus::DeniedAdmission => "DENIED_ADMISSION",
            KeyStatus::DeniedRole => "DENIED_ROLE",
            KeyStatus::DeniedPolicy => "DENIED_POLICY",
            KeyStatus::NamespaceMismatch => "NAMESPACE_MISMATCH",
            KeyStatus::NamespaceInactive => "NAMESPACE_INACTIVE",
            KeyStatus::KeyRevoked => "KEY_REVOKED",
            KeyStatus::KeyUnavailable => "KEY_UNAVAILABLE",
            KeyStatus::NotAuthoritative => "NOT_AUTHORITATIVE",
            KeyStatus::Unavailable => "UNAVAILABLE",
            KeyStatus::Overloaded => "OVERLOADED",
            KeyStatus::RateLimited => "RATE_LIMITED",
            KeyStatus::ModeNotPermitted => "MODE_NOT_PERMITTED",
            KeyStatus::TransportProfileMismatch => "TRANSPORT_PROFILE_MISMATCH",
            KeyStatus::ProfileUnsupported => "PROFILE_UNSUPPORTED",
            KeyStatus::EnvelopeInvalid => "ENVELOPE_INVALID",
            KeyStatus::LeaseUnknown => "LEASE_UNKNOWN",
            KeyStatus::PolicyGenerationStale => "POLICY_GENERATION_STALE",
            KeyStatus::StaleAuthority => "STALE_AUTHORITY",
            KeyStatus::ReplayRejected => "REPLAY_REJECTED",
            KeyStatus::DevelopmentModeConflict => "DEVELOPMENT_MODE_CONFLICT",
            KeyStatus::VersionUnsupported => "VERSION_UNSUPPORTED",
            KeyStatus::ProtocolViolation => "PROTOCOL_VIOLATION",
            KeyStatus::DeadlineExceeded => "DEADLINE_EXCEEDED",
        }
    }
}

// Embedded DM-CBE forms (SEAM-15 §3.3, 0.6): enum u16 codes and the `KeyOps` bit set, as SEAM-22's `LeaseProposal` and
// `LeaseRecord` carry them.
// SEAM-15 INV-KEY-25: code 0x0000, an unknown code and an unknown ops bit are refused, never mapped to a neighbour.

impl Cbe for KeyPurpose {
    fn encode(&self, w: &mut Writer) {
        w.u16(self.code());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        KeyPurpose::from_code(r.u16()?).map_err(|_| DomainError::MalformedEncoding)
    }
}

impl Cbe for KeyOps {
    fn encode(&self, w: &mut Writer) {
        w.u16(self.bits());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        KeyOps::from_bits(r.u16()?).ok_or(DomainError::MalformedEncoding)
    }
}

impl Cbe for ReleaseMode {
    fn encode(&self, w: &mut Writer) {
        w.u16(u16::from(self.code()));
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        u8::try_from(r.u16()?)
            .ok()
            .and_then(ReleaseMode::from_code)
            .ok_or(DomainError::MalformedEncoding)
    }
}

impl Cbe for KmsClientRole {
    fn encode(&self, w: &mut Writer) {
        w.u16(u16::from(self.code()));
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        u8::try_from(r.u16()?)
            .ok()
            .and_then(KmsClientRole::from_code)
            .ok_or(DomainError::MalformedEncoding)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ct_key_25_unknown_profile_rejected() {
        // DENY: unknown, near-miss and case-variant strings.
        for bad in [
            "",
            "hybrid-kms",
            "hybrid-kms@2",
            "HYBRID-KMS@1",
            " hybrid-kms@1",
            "hybrid-kms@1 ",
            "classical",
            "legacy-classical-only",
        ] {
            assert_eq!(
                TransportProfile::parse(bad),
                Err(ProfileError::Unknown),
                "{bad:?}"
            );
        }
        // PRESERVE: every registered name round-trips.
        for p in TransportProfile::ALL {
            assert_eq!(TransportProfile::parse(p.as_str()), Ok(p));
            assert_eq!(p.to_string(), p.as_str());
        }
    }

    #[test]
    fn hybrid_kms_1_pins_match_the_pinned_codepoints() {
        let pins = TransportProfile::HybridKms1.tls_pins();
        assert_eq!(
            pins,
            Ok(TlsPins {
                tls_version: 0x0304,
                kx_group: 0x11EC,
                cipher_suite: 0x1302,
                early_data: false,
            })
        );
    }

    #[test]
    fn non_hybrid_profiles_have_no_automatic_pins() {
        assert_eq!(
            TransportProfile::PqcAuthenticatedKms1.tls_pins(),
            Err(ProfileError::NotImplemented)
        );
        assert_eq!(
            TransportProfile::LegacyClassicalOnly1.tls_pins(),
            Err(ProfileError::ExplicitSelectionRequired)
        );
        // Every refusal maps to the documented SEAM-15 code.
        for e in [
            ProfileError::Unknown,
            ProfileError::NotImplemented,
            ProfileError::ExplicitSelectionRequired,
        ] {
            assert_eq!(e.code(), "KEY_PROFILE_UNSUPPORTED");
            assert!(e.to_string().starts_with("KEY_PROFILE_UNSUPPORTED: "));
        }
    }

    #[test]
    fn ct_key_25_unknown_purpose_mode_role_ops_rejected() {
        // DENY: every refused purpose class.
        for (code, want) in [
            (0x0000, PurposeError::Invalid),
            (0x0008, PurposeError::NotImplemented),
            (0x0009, PurposeError::NotImplemented),
            (0x000A, PurposeError::Unknown),
            (0x7FFF, PurposeError::Unknown),
            (0x8000, PurposeError::NotImplemented),
            (0x8FFF, PurposeError::NotImplemented),
            (0x9000, PurposeError::Unknown),
            (0xF000, PurposeError::TestOnly),
            (0xFFFF, PurposeError::TestOnly),
        ] {
            assert_eq!(KeyPurpose::from_code(code), Err(want), "{code:#06x}");
        }
        // PRESERVE: every registered purpose round-trips.
        for p in KeyPurpose::ALL {
            assert_eq!(KeyPurpose::from_code(p.code()), Ok(p));
            assert!(!p.ops().is_empty());
        }
        assert_eq!(KeyPurpose::ObjectRecord.name(), "object-record");
        // Release modes and roles: unknown codes refused, registered ones round-trip.
        for c in [0u8, 4, 255] {
            assert_eq!(ReleaseMode::from_code(c), None);
        }
        for m in [
            ReleaseMode::LeasedWorkingKey,
            ReleaseMode::PrewrappedPool,
            ReleaseMode::PublicOnly,
        ] {
            assert_eq!(ReleaseMode::from_code(m.code()), Some(m));
        }
        for c in [0u8, 5, 255] {
            assert_eq!(KmsClientRole::from_code(c), None);
        }
        for r in [
            KmsClientRole::Storage,
            KmsClientRole::Lb,
            KmsClientRole::BackupWorker,
            KmsClientRole::AuditReader,
        ] {
            assert_eq!(KmsClientRole::from_code(r.code()), Some(r));
        }
        // KeyOps: unknown bits refused; defined bits accepted.
        assert_eq!(KeyOps::from_bits(0x0100), None);
        assert_eq!(KeyOps::from_bits(0x8001), None);
        assert_eq!(KeyOps::from_bits(0x00FF), Some(KeyOps::ALL));
        assert_eq!(
            KeyOps::from_bits(0x0003),
            Some(KeyOps::WRAP.union(KeyOps::UNWRAP))
        );
    }

    #[test]
    fn ct_key_08_client_role_filter() {
        const STORAGE_ONLY: [KeyPurpose; 5] = [
            KeyPurpose::ObjectRecord,
            KeyPurpose::Fingerprint,
            KeyPurpose::ManifestAuth,
            KeyPurpose::BackupWrap,
            KeyPurpose::MetadataValue,
        ];
        let everything = KeyPurpose::ALL;
        // DENY (INV-KEY-09): the LB gets nothing for the five storage purposes, even if a configuration lists them.
        for p in STORAGE_ONLY {
            assert!(
                permitted_ops(KmsClientRole::Lb, p, &everything).is_empty(),
                "lb {p:?}"
            );
            assert!(!role_may_request(
                KmsClientRole::Lb,
                p,
                p.ops(),
                &everything
            ));
        }
        // DENY: an unconfigured LB has no KMS session at all, not even for verification keys (§3.20).
        for p in KeyPurpose::ALL {
            assert!(
                permitted_ops(KmsClientRole::Lb, p, &[]).is_empty(),
                "unconfigured lb {p:?}"
            );
        }
        // DENY: a configured LB may seal audit batches but never open them.
        let cfg = [KeyPurpose::AuditSeal];
        assert_eq!(
            permitted_ops(KmsClientRole::Lb, KeyPurpose::AuditSeal, &cfg),
            KeyOps::SEAL
        );
        assert!(!role_may_request(
            KmsClientRole::Lb,
            KeyPurpose::AuditSeal,
            KeyOps::OPEN,
            &cfg
        ));
        // DENY: the backup worker and audit reader get only their own purpose (plus verification).
        for p in KeyPurpose::ALL {
            let b = permitted_ops(KmsClientRole::BackupWorker, p, &[]);
            let a = permitted_ops(KmsClientRole::AuditReader, p, &[]);
            match p {
                KeyPurpose::BackupWrap => assert_eq!(b, KeyOps::WRAP.union(KeyOps::UNWRAP)),
                KeyPurpose::KeyRecordVerify => assert_eq!(b, KeyOps::VERIFY),
                _ => assert!(b.is_empty(), "backup worker {p:?}"),
            }
            match p {
                KeyPurpose::AuditSeal => assert_eq!(a, KeyOps::OPEN),
                KeyPurpose::KeyRecordVerify => assert_eq!(a, KeyOps::VERIFY),
                _ => assert!(a.is_empty(), "audit reader {p:?}"),
            }
        }
        // DENY: an empty op set is never a valid request; storage cannot open audit batches.
        assert!(!role_may_request(
            KmsClientRole::Storage,
            KeyPurpose::ObjectRecord,
            KeyOps::EMPTY,
            &[]
        ));
        assert!(!role_may_request(
            KmsClientRole::Storage,
            KeyPurpose::AuditSeal,
            KeyOps::OPEN,
            &[]
        ));
        // PRESERVE: storage gets the table ops for every storage purpose and SEAL on audit-seal.
        for p in [
            KeyPurpose::ObjectRecord,
            KeyPurpose::ManifestAuth,
            KeyPurpose::Fingerprint,
            KeyPurpose::MetadataValue,
        ] {
            assert_eq!(permitted_ops(KmsClientRole::Storage, p, &[]), p.ops());
            assert!(role_may_request(KmsClientRole::Storage, p, p.ops(), &[]));
        }
        assert!(role_may_request(
            KmsClientRole::Storage,
            KeyPurpose::AuditSeal,
            KeyOps::SEAL,
            &[]
        ));
        assert!(role_may_request(
            KmsClientRole::Lb,
            KeyPurpose::AuditSeal,
            KeyOps::SEAL,
            &cfg
        ));
        // PRESERVE: every role with a session gets VERIFY on key-record-verify.
        for (r, c) in [
            (KmsClientRole::Storage, &[][..]),
            (KmsClientRole::BackupWorker, &[][..]),
            (KmsClientRole::AuditReader, &[][..]),
            (KmsClientRole::Lb, &cfg[..]),
        ] {
            assert_eq!(
                permitted_ops(r, KeyPurpose::KeyRecordVerify, c),
                KeyOps::VERIFY
            );
        }
    }

    #[test]
    fn key_status_codes_are_the_seam_15_table() {
        assert_eq!(KeyStatus::from_code(24), None);
        assert_eq!(KeyStatus::from_code(255), None);
        for (i, s) in KeyStatus::ALL.iter().enumerate() {
            assert_eq!(usize::from(s.code()), i, "{s:?} out of order");
            assert_eq!(KeyStatus::from_code(s.code()), Some(*s));
        }
        assert_eq!(KeyStatus::DeniedRole.name(), "DENIED_ROLE");
        assert_eq!(KeyStatus::LeaseUnknown.code(), 16);
        assert_eq!(KeyStatus::VersionUnsupported.code(), 21);
        assert_eq!(KeyStatus::DeadlineExceeded.code(), 23);
    }

    #[test]
    fn profile_error_maps_to_profile_unsupported() {
        for e in [
            ProfileError::Unknown,
            ProfileError::NotImplemented,
            ProfileError::ExplicitSelectionRequired,
        ] {
            assert_eq!(e.key_status(), KeyStatus::ProfileUnsupported);
            assert_eq!(e.key_status().code(), 14);
        }
    }
}
