//! `NamespaceSecurityProfile` (SEAM-02 §3.9): the versioned trusted-infrastructure policy persisted at namespace
//! creation, with the change classes that keep a downgrade explicit and a confidential profile tightening only.
//!
//! The profile is plain data with public fields, like the record it mirrors; the rules live in two checks:
//! [`NamespaceSecurityProfile::admit_baseline`] (what a baseline build accepts, INV-DM-10/11) and
//! [`NamespaceSecurityProfile::check_change`] (what a new version may differ in, INV-DM-12 and §3.9's change classes).
//! Neither has a default path: an unknown class, profile or required capability refuses.

use std::collections::BTreeSet;

use core::fmt;
use core::num::NonZeroU16;
use core::str::FromStr;

use super::{
    CodecSelection, DedupSelection, EncryptedProfile, HardwareClass, NamespaceProfileRef,
    ProfileRef, ProviderRef, Selection, TrustClass,
};
use crate::canon::NAME_MAX;
use crate::context::ExtensionContext;
use crate::error::DomainError;
use crate::generation::{PolicyGeneration, ProfileVersion};
use crate::id::NamespaceProfileId;
use crate::name::NameKind;
use crate::repr::ReprTag;
use crate::scope::NamespaceScope;

/// A persisted record's schema version (SEAM-02 §5): readers accept their own major and refuse any other.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SchemaVersion {
    /// Incompatible revisions.
    pub major: u16,
    /// Compatible additions; unknown minor fields are preserved by readers.
    pub minor: u16,
}

impl SchemaVersion {
    /// Schema 1.0, the first version of every DM record.
    pub const V1_0: Self = Self { major: 1, minor: 0 };

    /// `Ok` for major 1, else `UnsupportedSchema` (SEAM-02 §3.9 `schema`: unknown major ⇒ reject).
    pub fn check_supported(self) -> Result<(), DomainError> {
        if self.major == Self::V1_0.major {
            Ok(())
        } else {
            Err(DomainError::UnsupportedSchema)
        }
    }
}

/// A capability registry identifier such as `transport.rdma.plaintext` (SEAM-02 §3.12): 1-63 bytes of
/// `[a-z0-9.-]`, first a letter. JSON and profiles carry the string; binary headers carry `compact_code`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilityId(String);

/// The §3.12 capability registry rows this build implements: `(id, compact_code, minimum version)`. Append-only; a
/// `Required` capability outside it refuses the profile (INV-DM-10).
pub const REGISTERED_CAPABILITIES: &[(&str, u16, u16)] = &[
    ("format.record", 0x0001, 1),
    ("transport.rdma.plaintext", 0x0002, 1),
    ("crypto.suite.aes-256-gcm", 0x0003, 1),
    ("md.binding-settings", 0x0004, 1),
];

impl CapabilityId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// The registry row's `compact_code` and minimum version, or `None` for an unregistered capability.
    pub fn registered(&self) -> Option<(NonZeroU16, u16)> {
        REGISTERED_CAPABILITIES
            .iter()
            .find(|(id, ..)| *id == self.0)
            .and_then(|&(_, code, min)| NonZeroU16::new(code).map(|c| (c, min)))
    }
}

impl FromStr for CapabilityId {
    type Err = DomainError;

    /// `[a-z][a-z0-9.-]{0,62}` only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let b = s.as_bytes();
        let ok = (1..=NAME_MAX).contains(&b.len())
            && b.first().is_some_and(u8::is_ascii_lowercase)
            && b.iter()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'-'));
        if ok {
            Ok(Self(s.into()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::CapabilityId,
            })
        }
    }
}

impl fmt::Display for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for CapabilityId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "CapabilityId({})", self.0)
    }
}

/// A transport capability a namespace allows (SEAM-02 §3.9 `transport.allowed`): a §3.12 capability identifier.
pub type TransportCapabilityId = CapabilityId;

/// Whether a capability must be understood (SEAM-02 §3.12).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CapabilityLevel {
    /// Unknown ⇒ the profile is refused (INV-DM-10).
    Required,
    /// Unknown ⇒ ignored.
    Optional,
}

/// One entry of `NamespaceSecurityProfile.required` (SEAM-02 §3.9).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct CapabilityRequirement {
    /// The capability.
    pub id: CapabilityId,
    /// Required or optional.
    pub level: CapabilityLevel,
    /// The lowest version that satisfies it.
    pub min_version: u16,
}

/// A fingerprint algorithm (SEAM-02 §3.9 `algorithms.fingerprint_algs`; the 0x06xx codes are CP-009's). Never 0.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AlgId(NonZeroU16);

impl AlgId {
    /// `UnknownRepresentation { code: 0 }` for 0: a zeroed field never names an algorithm.
    pub fn new(code: u16) -> Result<Self, DomainError> {
        NonZeroU16::new(code)
            .map(Self)
            .ok_or(DomainError::UnknownRepresentation { code })
    }

    /// The code.
    pub const fn get(self) -> u16 {
        self.0.get()
    }
}

/// The algorithms a namespace admits (SEAM-02 §3.9): registered representation codes only (§3.11).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct AlgorithmCapabilities {
    /// Payload encryption suites (`aes-256-gcm` or the admitted third-party range).
    pub encryption_suites: BTreeSet<ReprTag>,
    /// Compression codecs (`lz4` at a §3.11 version or the admitted third-party range).
    pub compression_codecs: BTreeSet<ReprTag>,
    /// Fingerprint algorithms.
    pub fingerprint_algs: BTreeSet<AlgId>,
}

/// The transports a namespace allows (SEAM-02 §3.9). `plaintext_rdma_permitted` has no default: the plaintext RDMA
/// path is declared explicitly ([ARCH] MVP §4 L337), so this struct has no `Default`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportCapabilities {
    /// Allowed transport capabilities.
    pub allowed: BTreeSet<TransportCapabilityId>,
    /// Whether payload may cross RDMA in plaintext.
    pub plaintext_rdma_permitted: bool,
}

/// The optional providers a namespace admits, per capability (SEAM-02 §3.9; MVP §10 L653: admission never makes a
/// capability mandatory).
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub struct ProviderAdmissions {
    /// Deduplication providers.
    pub dedup: BTreeSet<ProviderRef>,
    /// Compression providers.
    pub compression: BTreeSet<ProviderRef>,
    /// Encryption providers.
    pub encryption: BTreeSet<ProviderRef>,
}

/// The encryption a new bucket gets when its create request names none (SEAM-02 §3.9 `defaults.encryption`): explicit
/// `None`, or the full content of an encrypted profile (provider, payload suite, settings, key authority). Resolved
/// once at bucket creation and persisted there (`CreateTransforms::resolve`).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionDefault {
    /// New buckets default to explicit `none`.
    None,
    /// New buckets default to this encrypted profile content; its suite is a checked `PayloadSuite`.
    Selected(Box<EncryptedProfile>),
}

/// Creation-time defaults for new buckets (SEAM-02 §3.9; never retroactive, MVP §10 L653).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceDefaults {
    /// Encryption.
    pub encryption: EncryptionDefault,
    /// Compression.
    pub compression: Selection<CodecSelection>,
    /// Deduplication.
    pub dedup: Selection<DedupSelection>,
}

/// The key profiles of a namespace (SEAM-02 §3.9): `None` is the no-data-KMS configuration ([ARCH] CHECK L11).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum KeyProfileSelection {
    /// No data KMS.
    None,
    /// Key custody and key transport profile references (§3.12).
    Profiles {
        /// Custody profile.
        custody: ProfileRef,
        /// Transport profile.
        transport: ProfileRef,
    },
}

/// Whether a namespace's metadata record bodies are sealed (S4.15 MV-b; SEAM-02 §3.9 `metadata_value_protection`,
/// owner rulings of nv-stx and nv-stx5, 16 November 2026). Carried as a `u8`: `0x01` none, `0x02` sealed; `0x00` and
/// every other byte are refused, never read as none. Fixed when the namespace's first profile is written and never
/// changed afterwards (sealing every value again is not provided, SEAM-03 §3.22). A value's own header byte, not
/// this selection, decides how that value is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MetadataValueProtection {
    /// `0x01`: record bodies are stored in plaintext; no KMS call on any path.
    None,
    /// `0x02`: record bodies are sealed with the namespace's metadata-value key (SEAM-03 §3.22 `value_protection`).
    Sealed,
}

impl MetadataValueProtection {
    /// The wire byte.
    pub const fn code(self) -> u8 {
        match self {
            Self::None => 0x01,
            Self::Sealed => 0x02,
        }
    }

    /// The protection a byte names.
    ///
    /// # Errors
    /// `MalformedEncoding` for `0x00` and every byte other than `0x01` and `0x02` (fail closed, never none).
    pub const fn from_code(code: u8) -> Result<Self, DomainError> {
        match code {
            0x01 => Ok(Self::None),
            0x02 => Ok(Self::Sealed),
            _ => Err(DomainError::MalformedEncoding),
        }
    }

    /// Whether `trust_class` admits this protection.
    ///
    /// # Errors
    /// `ProfileNotAdmitted` for value-only sealing under `confidential-namespace`, whose metadata is protected by
    /// running TiKV/CP-019 inside protected execution instead (SEAM-03 §3.22 row 6; CONF §5.3 L206-L208).
    pub fn admitted_for(self, trust_class: TrustClass) -> Result<(), DomainError> {
        // SEAM-02 INV-DM-11: value-only sealing is refused for the confidential class (SEAM-03 §3.22 row 6)
        if self == Self::Sealed && trust_class == TrustClass::ConfidentialNamespace {
            return Err(DomainError::ProfileNotAdmitted);
        }
        Ok(())
    }
}

/// What a profile change is (SEAM-02 §3.9 change classes).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ChangeClass {
    /// Neither removes a `Required` capability, adds a transport permission nor widens `admitted_hardware`.
    Ordinary,
    /// A downgrade-class change, admitted only with `allow_downgrade_class` (and, at the API, `If-Match`, a security
    /// administrator grant and an audit record); never for a confidential profile.
    DowngradeClass,
}

/// A namespace's security profile (SEAM-02 §3.9; [ARCH] MVP §4 L322, CONF §1.2 L46).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceSecurityProfile {
    /// Record schema, starts 1.0.
    pub schema: SchemaVersion,
    /// Immutable instance identity (OD-DM-03).
    pub profile_id: NamespaceProfileId,
    /// Advances by one on every change; carried in every context.
    pub profile_version: ProfileVersion,
    /// The registry entry this profile instantiates, e.g. `("trusted-infrastructure", 1)`. Immutable.
    pub base_profile: ProfileRef,
    /// The owning namespace. Immutable.
    pub owner: NamespaceScope,
    /// Immutable for the namespace lifetime.
    pub trust_class: TrustClass,
    /// The policy root generation this version was committed with.
    pub policy_generation: PolicyGeneration,
    /// Qualified hardware classes (values from SEAM-11/SEAM-26 qualification).
    pub admitted_hardware: BTreeSet<HardwareClass>,
    /// Admitted algorithms.
    pub algorithms: AlgorithmCapabilities,
    /// Allowed transports.
    pub transport: TransportCapabilities,
    /// Admitted optional providers.
    pub providers: ProviderAdmissions,
    /// Defaults for buckets created afterwards.
    pub defaults: NamespaceDefaults,
    /// `None` (no data KMS) or custody + transport profiles.
    pub key_profiles: KeyProfileSelection,
    /// Capability requirements.
    pub required: BTreeSet<CapabilityRequirement>,
    /// Reserved authenticated extension context ([ARCH] CONF §1.3 L74).
    pub extensions: ExtensionContext,
    /// Whether metadata record bodies are sealed (S4.15 MV-b). Immutable after creation; never `Sealed` for the
    /// confidential class.
    pub metadata_value_protection: MetadataValueProtection,
}

/// The fields SEAM-02 §3.9's table marks "Mutable after creation: No".
pub const IMMUTABLE_FIELDS: &[&str] = &["profile_id", "base_profile", "owner", "trust_class"];

/// The one namespace base profile a baseline build implements (§3.12).
const BASELINE_PROFILE: &str = "trusted-infrastructure";

impl NamespaceSecurityProfile {
    /// What a request context carries of this profile (SEAM-02 §3.13 `profile`).
    pub fn reference(&self) -> NamespaceProfileRef {
        NamespaceProfileRef {
            profile_id: self.profile_id,
            profile_version: self.profile_version,
            trust_class: self.trust_class,
        }
    }

    /// Whether a baseline build accepts this profile, checked before any key is issued or data is served.
    ///
    /// # Errors
    /// - `UnsupportedSchema`: a schema major other than 1.
    /// - `ProfileNotImplemented`: the `confidential-namespace` class or base profile (INV-DM-11).
    /// - `UnknownProfile`: any other base profile, or a base profile that does not match the trust class.
    /// - `UnknownRequiredCapability`: a `Required` capability this build does not implement at that version
    ///   (INV-DM-10).
    /// - `UnknownRepresentation`: an algorithm or default that is not a registered, selectable code (§3.11).
    pub fn admit_baseline(&self) -> Result<(), DomainError> {
        self.schema.check_supported()?;
        // SEAM-02 INV-DM-11: a baseline build accepts only trusted-infrastructure; the confidential class is
        // recognised and refused, never defaulted to baseline
        let confidential = TrustClass::ConfidentialNamespace.as_str();
        if self.trust_class == TrustClass::ConfidentialNamespace
            || self.base_profile.id.as_str() == confidential
        {
            return Err(DomainError::ProfileNotImplemented);
        }
        if self.base_profile.id.as_str() != BASELINE_PROFILE || self.base_profile.version != 1 {
            return Err(DomainError::UnknownProfile);
        }
        // SEAM-02 INV-DM-10: an unknown Required capability refuses the profile; an unknown Optional one is ignored
        for r in &self.required {
            let known =
                r.id.registered()
                    .is_some_and(|(_, min)| r.min_version <= min);
            if r.level == CapabilityLevel::Required && !known {
                return Err(DomainError::UnknownRequiredCapability);
            }
        }
        for t in &self.algorithms.encryption_suites {
            t.admitted_by(ReprTag::is_payload_suite)?;
        }
        for t in &self.algorithms.compression_codecs {
            t.admitted_by(ReprTag::is_selectable_codec)?;
        }
        Ok(())
    }

    /// Classify `next` as the following version of `self`, refusing what §3.9 forbids.
    ///
    /// # Errors
    /// - `UnsupportedSchema`: either schema major is not 1.
    /// - `TrustClassImmutable`: the trust class differs (CONF §1.2 L46).
    /// - `ProfileDowngradeForbidden`: `profile_id`, `base_profile` or `owner` differs (immutable profile identity,
    ///   MVP §4 L322); a downgrade-class change without `allow_downgrade_class`; for a confidential profile, any
    ///   change that is not a tightening, flag or not (CONF §1.2 L48).
    /// - `StaleGeneration`: `profile_version` is not exactly the next version, or `policy_generation` moves back.
    pub fn check_change(
        &self,
        next: &Self,
        allow_downgrade_class: bool,
    ) -> Result<ChangeClass, DomainError> {
        self.schema.check_supported()?;
        next.schema.check_supported()?;
        // SEAM-02 INV-DM-12: trust class, profile identity, base profile and owner never change
        if next.trust_class != self.trust_class {
            return Err(DomainError::TrustClassImmutable);
        }
        if next.profile_id != self.profile_id
            || next.base_profile != self.base_profile
            || next.owner != self.owner
        {
            return Err(DomainError::ProfileDowngradeForbidden);
        }
        // SEAM-02 INV-DM-12: (S4.15 MV-b, nv-stx's ruling of 16 November 2026) metadata-value protection is fixed at
        // creation; no change class re-seals or un-seals a namespace's values
        if next.metadata_value_protection != self.metadata_value_protection {
            return Err(DomainError::ProfileDowngradeForbidden);
        }
        next.metadata_value_protection
            .admitted_for(next.trust_class)?;
        if next.profile_version != self.profile_version.next()?
            || next.policy_generation < self.policy_generation
        {
            return Err(DomainError::StaleGeneration);
        }
        let downgrade = self.removes_required_in(next)
            || !next.transport.allowed.is_subset(&self.transport.allowed)
            || (next.transport.plaintext_rdma_permitted
                && !self.transport.plaintext_rdma_permitted)
            || !next.admitted_hardware.is_subset(&self.admitted_hardware);
        if self.trust_class == TrustClass::ConfidentialNamespace {
            // SEAM-02 INV-DM-12: a confidential profile only tightens (CONF §1.2 L48); there is no downgrade flag
            let a = (&self.algorithms, &next.algorithms);
            let p = (&self.providers, &next.providers);
            let tightens = !downgrade
                && a.1.encryption_suites.is_subset(&a.0.encryption_suites)
                && a.1.compression_codecs.is_subset(&a.0.compression_codecs)
                && a.1.fingerprint_algs.is_subset(&a.0.fingerprint_algs)
                && p.1.dedup.is_subset(&p.0.dedup)
                && p.1.compression.is_subset(&p.0.compression)
                && p.1.encryption.is_subset(&p.0.encryption)
                && next.key_profiles == self.key_profiles;
            return if tightens {
                Ok(ChangeClass::Ordinary)
            } else {
                Err(DomainError::ProfileDowngradeForbidden)
            };
        }
        match (downgrade, allow_downgrade_class) {
            (false, _) => Ok(ChangeClass::Ordinary),
            (true, true) => Ok(ChangeClass::DowngradeClass),
            (true, false) => Err(DomainError::ProfileDowngradeForbidden),
        }
    }

    /// Whether `next` drops a `Required` capability of `self` or lowers its minimum version.
    fn removes_required_in(&self, next: &Self) -> bool {
        self.required
            .iter()
            .filter(|r| r.level == CapabilityLevel::Required)
            .any(|r| {
                !next.required.iter().any(|n| {
                    n.level == CapabilityLevel::Required
                        && n.id == r.id
                        && n.min_version >= r.min_version
                })
            })
    }
}
