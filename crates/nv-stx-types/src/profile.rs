//! Profile identifiers (SEAM-02 §3.12): `[a-z0-9-]{1,63}` plus a `u16` version. DM owns the identifiers and the
//! admission rule; each consuming seam owns its profile's semantics. The registry and admission arrive later.
//! Also the bucket transform selections of §3.10 (0.10): `Selection<T>`, `ProviderRef`, `CodecSelection` and
//! `DedupSelection`.

use core::fmt;
use core::str::FromStr;

use crate::artifact::ArtifactDigest;
use crate::canon::{Cbe, NAME_MAX, Reader, Writer};
use crate::error::DomainError;
use crate::id::{PackageId, ReleaseId};
use crate::name::NameKind;
use crate::repr::ReprTag;

mod namespace;
pub use namespace::{
    AlgId, AlgorithmCapabilities, CapabilityId, CapabilityLevel, CapabilityRequirement,
    ChangeClass, EncryptionDefault, IMMUTABLE_FIELDS, KeyProfileSelection, MetadataValueProtection,
    NamespaceDefaults, NamespaceSecurityProfile, ProviderAdmissions, REGISTERED_CAPABILITIES,
    SchemaVersion, TransportCapabilities, TransportCapabilityId,
};
mod bucket;
pub use bucket::{
    BUCKET_ENCRYPTION_PROFILE_CODE, BUCKET_ENCRYPTION_PROFILE_VERSION, BucketEncryptionProfile,
    BucketTransformConfig, CanonicalSettings, CreateTransforms, EncryptedProfile, EncryptionMode,
    KeyAuthorityRef, ResolvedTransforms, reuse_compatible,
};

/// A profile identifier such as `trusted-infrastructure` or `kms-custody-dedicated-dpu`.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileId(String);

impl ProfileId {
    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn valid_profile_id(b: &[u8]) -> bool {
    (1..=NAME_MAX).contains(&b.len())
        && b.iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

impl FromStr for ProfileId {
    type Err = DomainError;

    /// `[a-z0-9-]{1,63}` only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if valid_profile_id(s.as_bytes()) {
            Ok(Self(s.to_owned()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::ProfileId,
            })
        }
    }
}

impl fmt::Display for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for ProfileId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ProfileId({})", self.0)
    }
}

/// A registry entry: identifier and version (SEAM-02 §3.12).
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProfileRef {
    /// The profile identifier.
    pub id: ProfileId,
    /// Its version.
    pub version: u16,
}

impl Cbe for ProfileRef {
    /// The identifier as a name type (1-byte length + bytes) then the version; no struct header (SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        // A ProfileId is at most NAME_MAX bytes by construction, so name8 cannot fail here.
        if w.name8(self.id.0.as_bytes()).is_ok() {
            w.u16(self.version);
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let b = r.name8()?;
        let id = core::str::from_utf8(b)
            .ok()
            .filter(|_| valid_profile_id(b))
            .map(|s| ProfileId(s.to_owned()))
            .ok_or(DomainError::InvalidName {
                kind: NameKind::ProfileId,
            })?;
        Ok(Self {
            id,
            version: r.u16()?,
        })
    }
}

/// A qualified hardware class in `NamespaceSecurityProfile.admitted_hardware` (SEAM-02 §3.9, 0.4): a name type of
/// 1-63 bytes matching `[a-z0-9][a-z0-9._-]{0,62}`, so qualified SKU/BSP/vendor-pin class names such as
/// `dev-bf3-b3220-doca-3_5_0098` fit. DM fixes the syntax only; the values come from SEAM-11/SEAM-26 qualification.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HardwareClass(String);

fn valid_hardware_class(b: &[u8]) -> bool {
    let allowed = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit();
    (1..=NAME_MAX).contains(&b.len())
        && b.first().is_some_and(allowed)
        && b.iter()
            .all(|c| allowed(c) || matches!(c, b'.' | b'_' | b'-'))
}

impl HardwareClass {
    /// The class text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl FromStr for HardwareClass {
    type Err = DomainError;

    /// `[a-z0-9][a-z0-9._-]{0,62}` only.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if valid_hardware_class(s.as_bytes()) {
            Ok(Self(s.to_owned()))
        } else {
            Err(DomainError::InvalidName {
                kind: NameKind::HardwareClass,
            })
        }
    }
}

impl fmt::Display for HardwareClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Debug for HardwareClass {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HardwareClass({})", self.0)
    }
}

impl Cbe for HardwareClass {
    /// A name type (1-byte length + bytes; SEAM-02 §3.16).
    fn encode(&self, w: &mut Writer) {
        // A HardwareClass is at most NAME_MAX bytes by construction, so name8 cannot fail here.
        let _ = w.name8(self.0.as_bytes());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let b = r.name8()?;
        core::str::from_utf8(b)
            .ok()
            .filter(|_| valid_hardware_class(b))
            .map(|s| Self(s.to_owned()))
            .ok_or(DomainError::InvalidName {
                kind: NameKind::HardwareClass,
            })
    }
}

/// An explicit two-state selection (SEAM-02 §3.10). Deliberately not `Option<T>`: an absent field is a decode error,
/// never `None`, and there is no `Default` and no conversion from `Option`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum Selection<T> {
    /// Explicitly nothing selected.
    None,
    /// The selected value.
    Selected(T),
}

impl<T: Cbe> Cbe for Selection<T> {
    /// `0x0001` `None`; `0x0002` `Selected` then `T`; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::None => w.u16(0x0001),
            Self::Selected(v) => {
                w.u16(0x0002);
                v.encode(w);
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-14: code 0 and unknown codes are refused, never read as None
        match r.u16()? {
            0x0001 => Ok(Self::None),
            0x0002 => Ok(Self::Selected(T::decode(r)?)),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

/// A provider release (SEAM-02 §3.10, 0.10). The contract family is implied by the selection's kind. Ordered so a
/// namespace's admitted providers form a set (§3.9 `providers`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ProviderRef {
    /// The package (SEAM-16 kind 0x0040).
    pub package: PackageId,
    /// The release (SEAM-16 kind 0x0041), bound 1:1 to `release_digest`.
    pub release: ReleaseId,
    /// The release's artifact digest.
    pub release_digest: ArtifactDigest,
}

impl Cbe for ProviderRef {
    /// `package` 16, `release` 16, `release_digest` 32; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.package.encode(w);
        self.release.encode(w);
        w.raw(&self.release_digest.to_cbe());
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            package: PackageId::decode(r)?,
            release: ReleaseId::decode(r)?,
            release_digest: ArtifactDigest::from_cbe(r.array::<32>()?),
        })
    }
}

/// A selected compression codec (SEAM-02 §3.10, 0.10). Construct with [`CodecSelection::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct CodecSelection {
    provider: ProviderRef,
    codec: ReprTag,
}

impl CodecSelection {
    /// # Errors
    /// `UnknownRepresentation` unless `codec` is a selectable codec (SEAM-02 INV-DM-43).
    pub fn new(provider: ProviderRef, codec: ReprTag) -> Result<Self, DomainError> {
        Ok(Self {
            provider,
            codec: codec.admitted_by(ReprTag::is_selectable_codec)?,
        })
    }
    /// The provider release.
    pub fn provider(&self) -> &ProviderRef {
        &self.provider
    }
    /// The codec.
    pub fn codec(&self) -> ReprTag {
        self.codec
    }
}

/// (S4.8 task 3) The release of the CP-010 software LZ4 codec that nv-stx-storage links statically (feature
/// `provider-cp-010`, an rlib until SEAM-16 OD-EXT-03 selects a link mode), the one `CodecSelection` provider a
/// shipped build compresses with. Defined once here: the namespace-default route admits it, and storage's write path
/// re-checks a bucket's selection against it before compressing any record. Its package and release IDs are fixed
/// CSPRNG draws (never derived from a name); its digest is the SHA-256 of the text "nv-stx built-in CP-010 software
/// LZ4, linked as an rlib until OD-EXT-03", a sentinel until the provider ships as a package with a manifest.
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero ID is a compile error, never a runtime panic"
)]
pub const BUILTIN_CP010_PROVIDER: ProviderRef = match (
    PackageId::from_bytes([
        0x12, 0x17, 0x5c, 0xfe, 0x4a, 0xf0, 0x09, 0x80, 0x4a, 0xe4, 0x15, 0x8d, 0x6b, 0xc9, 0x69,
        0xe8,
    ]),
    ReleaseId::from_bytes([
        0x3f, 0x37, 0x08, 0xe3, 0x0a, 0xc0, 0xd0, 0x52, 0xbe, 0xf0, 0x43, 0xa3, 0xb1, 0x8a, 0xcc,
        0x87,
    ]),
) {
    (Ok(package), Ok(release)) => ProviderRef {
        package,
        release,
        release_digest: ArtifactDigest::from_cbe([
            0x7c, 0xd3, 0xa7, 0x9e, 0x7d, 0xa2, 0xad, 0xf1, 0x49, 0x26, 0x67, 0x29, 0x54, 0xb0,
            0xab, 0x3c, 0x2d, 0x85, 0x9a, 0xdd, 0xd7, 0x75, 0x40, 0xd9, 0x91, 0xca, 0xe2, 0x17,
            0xd4, 0x53, 0x8f, 0x64,
        ]),
    },
    _ => panic!("the built-in CP-010 IDs are non-zero"),
};

/// (S4.8 task 3) The one codec the built-in CP-010 ([`BUILTIN_CP010_PROVIDER`]) writes: `lz4` version 3, the LZ4 frame
/// with block and content checksums (SEAM-02 §3.11). The content checksum checks the decoded bytes themselves, on top
/// of the record's CRC-32C of its stored bytes. Its decoder reads versions 1 to 3.
pub const BUILTIN_CP010_CODEC: ReprTag = ReprTag {
    code: crate::repr::COMPRESSION_LZ4,
    version: crate::repr::LZ4_FRAME_CHECKSUMS,
};

/// (S4.10b) The release of the CP-011 software AES-256-GCM engine that nv-stx-storage links statically (feature
/// `provider-cp-011`, an rlib until SEAM-16 OD-EXT-03 selects a link mode), the one `EncryptedProfile` provider a
/// namespace's encryption default may select. Defined once here, as [`BUILTIN_CP010_PROVIDER`] is: the
/// namespace-default route admits it and storage re-checks it against its build. Its package and release IDs are fixed
/// CSPRNG draws (never derived from a name); its digest is the SHA-256 of the text "nv-stx built-in CP-011 software
/// AES-256-GCM, linked as an rlib until OD-EXT-03", a sentinel until the provider ships as a package with a manifest.
/// (S4.10b2-2, nv-stx's Q4 (a), (b)) The package and release IDs are fresh draws, not [`BUILTIN_CP010_PROVIDER`]'s, and
/// the sentinel's text differs from CP-010's, so its digest does too: no field of one built-in reference can stand for
/// the other's (CP-019's encryption tests check all three, and recompute the digest from the text).
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero ID is a compile error, never a runtime panic"
)]
pub const BUILTIN_CP011_PROVIDER: ProviderRef = match (
    PackageId::from_bytes([
        0xcd, 0x12, 0x67, 0xdf, 0x14, 0x2b, 0x57, 0x5b, 0xe1, 0xe1, 0x58, 0x6e, 0xc4, 0x49, 0x8a,
        0x40,
    ]),
    ReleaseId::from_bytes([
        0x3c, 0xa8, 0x9f, 0xa0, 0xc1, 0x78, 0xdb, 0x15, 0x91, 0x60, 0x54, 0x8c, 0x68, 0x2b, 0x78,
        0xff,
    ]),
) {
    (Ok(package), Ok(release)) => ProviderRef {
        package,
        release,
        release_digest: ArtifactDigest::from_cbe([
            0x2a, 0x97, 0xea, 0xc0, 0x9f, 0x65, 0x47, 0x40, 0xc9, 0xe1, 0xe4, 0xe1, 0xf6, 0x88,
            0xa9, 0x5e, 0xb0, 0xa8, 0xae, 0x37, 0xa6, 0x41, 0xd7, 0xf5, 0x02, 0x3a, 0xe9, 0x47,
            0xfd, 0xc8, 0x37, 0xef,
        ]),
    },
    _ => panic!("the built-in CP-011 IDs are non-zero"),
};

/// (S4.10b) The `settings_digest` of the built-in CP-011 ([`BUILTIN_CP011_PROVIDER`]), which takes no settings: the
/// SHA-256 of the DM-CBE bytes of the empty `CanonicalSettings` (its long byte string, `00 00`), SEAM-02 §3.10. A
/// constant because this crate does no cryptography; the writer's tests recompute it.
pub const BUILTIN_CP011_SETTINGS_DIGEST: [u8; 32] = [
    0x96, 0xa2, 0x96, 0xd2, 0x24, 0xf2, 0x85, 0xc6, 0x7b, 0xee, 0x93, 0xc3, 0x0f, 0x8a, 0x30, 0x91,
    0x57, 0xf0, 0xda, 0xa3, 0x5d, 0xc5, 0xb8, 0x7e, 0x41, 0x0b, 0x78, 0x63, 0x0a, 0x09, 0xcf, 0xc7,
];

/// (S4.9 slice 1) The release of the built-in CP-009 deduplication provider that nv-stx-storage links statically
/// (feature `provider-cp-009`, an rlib until SEAM-16 OD-EXT-03 selects a link mode), the one `DedupSelection` provider
/// a shipped build deduplicates with. Defined once here: the namespace-default route admits it, and storage's write
/// path re-checks a bucket's selection against it before fingerprinting any record. Its package and release IDs are
/// fixed CSPRNG draws (never derived from a name); its digest is the SHA-256 of the text "nv-stx built-in CP-009
/// fixed-size dedup, linked as an rlib until OD-EXT-03", a sentinel until the provider ships as a package.
#[allow(
    clippy::panic,
    reason = "const evaluation: a zero ID is a compile error, never a runtime panic"
)]
pub const BUILTIN_CP009_PROVIDER: ProviderRef = match (
    PackageId::from_bytes([
        0x17, 0xb4, 0xe4, 0xd0, 0x46, 0x95, 0xf6, 0xef, 0xb1, 0x7b, 0xf6, 0x50, 0xec, 0xc9, 0xdb,
        0x6b,
    ]),
    ReleaseId::from_bytes([
        0xb8, 0x74, 0x59, 0x7b, 0x9c, 0x39, 0xf9, 0xf3, 0xc2, 0xdf, 0x5d, 0xcc, 0x06, 0x07, 0x27,
        0x98,
    ]),
) {
    (Ok(package), Ok(release)) => ProviderRef {
        package,
        release,
        release_digest: ArtifactDigest::from_cbe([
            0xa2, 0x9a, 0xb2, 0x8c, 0x0e, 0xb0, 0xae, 0xa8, 0xe4, 0x97, 0x35, 0xa8, 0xe0, 0x7f,
            0x26, 0x3a, 0xb9, 0xa6, 0x8f, 0x1d, 0x32, 0x78, 0xa1, 0x07, 0x09, 0x4b, 0xd3, 0x05,
            0xc1, 0x6d, 0x83, 0x52,
        ]),
    },
    _ => panic!("the built-in CP-009 IDs are non-zero"),
};

/// (S4.9 slice 1) The one chunking the built-in CP-009 ([`BUILTIN_CP009_PROVIDER`]) selects: `fixed-size` version 1,
/// one chunk per record (SEAM-02 §3.11).
pub const BUILTIN_CP009_CHUNKING: ReprTag = ReprTag {
    code: crate::repr::CHUNKING_FIXED_SIZE,
    version: crate::repr::FIXED_SIZE_V1,
};

impl Cbe for CodecSelection {
    /// The `ProviderRef` then `codec`; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.provider.encode(w);
        self.codec.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let provider = ProviderRef::decode(r)?;
        Self::new(provider, ReprTag::decode(r)?)
    }
}

/// A selected deduplication pipeline (SEAM-02 §3.10, 0.10). Construct with [`DedupSelection::new`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DedupSelection {
    provider: ProviderRef,
    chunking: ReprTag,
}

impl DedupSelection {
    /// # Errors
    /// `UnknownRepresentation` unless `chunking` is a selectable chunking (SEAM-02 INV-DM-43).
    pub fn new(provider: ProviderRef, chunking: ReprTag) -> Result<Self, DomainError> {
        Ok(Self {
            provider,
            chunking: chunking.admitted_by(ReprTag::is_selectable_chunking)?,
        })
    }
    /// The provider release.
    pub fn provider(&self) -> &ProviderRef {
        &self.provider
    }
    /// The chunking.
    pub fn chunking(&self) -> ReprTag {
        self.chunking
    }
}

impl Cbe for DedupSelection {
    /// The `ProviderRef` then `chunking`; no struct header (SEAM-02 §3.16, 0.10).
    fn encode(&self, w: &mut Writer) {
        self.provider.encode(w);
        self.chunking.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let provider = ProviderRef::decode(r)?;
        Self::new(provider, ReprTag::decode(r)?)
    }
}

/// A namespace's immutable trust class (SEAM-02 §3.9; CONF §1.2 L46). The baseline accepts only
/// `trusted-infrastructure` (INV-DM-11).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TrustClass {
    /// `trusted-infrastructure`.
    TrustedInfrastructure,
    /// `confidential-namespace`.
    ConfidentialNamespace,
}

impl TrustClass {
    /// The registry text form.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedInfrastructure => "trusted-infrastructure",
            Self::ConfidentialNamespace => "confidential-namespace",
        }
    }
}

// SEAM-02 INV-DM-42: one code per class, others refused (§3.16, 0.24). Whether a build admits a class is INV-DM-11's
// rule at profile resolution, not the decoder's: the code only carries it.
impl Cbe for TrustClass {
    fn encode(&self, w: &mut Writer) {
        w.u16(match self {
            Self::TrustedInfrastructure => 0x0001,
            Self::ConfidentialNamespace => 0x0002,
        });
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        match r.u16()? {
            0x0001 => Ok(Self::TrustedInfrastructure),
            0x0002 => Ok(Self::ConfidentialNamespace),
            _ => Err(DomainError::MalformedEncoding),
        }
    }
}

impl Cbe for NamespaceProfileRef {
    /// `profile_id` (16), `profile_version` u64, `trust_class`; no struct header (§3.16, 0.24).
    fn encode(&self, w: &mut Writer) {
        self.profile_id.encode(w);
        self.profile_version.encode(w);
        self.trust_class.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        Ok(Self {
            profile_id: crate::id::NamespaceProfileId::decode(r)?,
            profile_version: crate::generation::ProfileVersion::decode(r)?,
            trust_class: TrustClass::decode(r)?,
        })
    }
}

/// The namespace security profile a request runs under (SEAM-02 §3.13 `profile`): its identity, version and trust
/// class, carried in the trusted request context (MVP §4 L333; CONF §1.2 L48).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct NamespaceProfileRef {
    /// The profile instance (immutable, OD-DM-03).
    pub profile_id: crate::id::NamespaceProfileId,
    /// The profile version the context was derived at.
    pub profile_version: crate::generation::ProfileVersion,
    /// The trust class (immutable).
    pub trust_class: TrustClass,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// SEAM-02 §3.9 (0.4): accepted and refused hardware class names, and DM-CBE round-trip and refusal.
    #[test]
    fn hardware_class_syntax_and_cbe() {
        for ok in [
            "bf3-b3220",
            "dev-bf3-b3220-doca-3_5_0098",
            "bf4.bsp-4.16",
            "0",
            &"a".repeat(63),
        ] {
            let h: HardwareClass = ok.parse().unwrap();
            assert_eq!(h.as_str(), ok);
            assert_eq!(HardwareClass::from_cbe_slice(&h.to_cbe_vec()), Ok(h));
        }
        let bad_name = Err(DomainError::InvalidName {
            kind: NameKind::HardwareClass,
        });
        for bad in [
            "",
            &"a".repeat(64),
            "BF3",
            "-bf3",
            ".bf3",
            "_bf3",
            "bf3 b3220",
            "bf3/b3220",
            "bf3é",
        ] {
            assert_eq!(bad.parse::<HardwareClass>(), bad_name, "{bad:?}");
        }
        // decode re-validates: a well-framed name8 holding an invalid class is refused
        let mut w = Writer::new();
        w.name8(b"Bad").unwrap();
        assert_eq!(HardwareClass::from_cbe_slice(&w.into_bytes()), bad_name);
    }

    #[test]
    fn profile_id_syntax() {
        for ok in [
            "trusted-infrastructure",
            "kms-custody-dedicated-dpu",
            "a",
            "0",
            &"a".repeat(63),
        ] {
            assert!(ok.parse::<ProfileId>().is_ok(), "{ok}");
        }
        for bad in ["", "Trusted", "a_b", "a b", "é", "a.b", &"a".repeat(64)] {
            assert_eq!(
                bad.parse::<ProfileId>(),
                Err(DomainError::InvalidName {
                    kind: NameKind::ProfileId
                }),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn ct_dm_22_profile_ref_cbe() {
        let p = ProfileRef {
            id: "hybrid-kms".parse().unwrap(),
            version: 1,
        };
        let b = p.to_cbe_vec();
        let mut want = vec![10u8];
        want.extend_from_slice(b"hybrid-kms");
        want.extend_from_slice(&[0, 1]);
        assert_eq!(b, want);
        assert_eq!(ProfileRef::from_cbe_slice(&b), Ok(p));
        let mut bad = b.clone();
        bad[1] = b'H';
        assert_eq!(
            ProfileRef::from_cbe_slice(&bad),
            Err(DomainError::InvalidName {
                kind: NameKind::ProfileId
            })
        );
        assert_eq!(
            ProfileRef::from_cbe_slice(&b[..b.len() - 1]),
            Err(DomainError::MalformedEncoding)
        );
    }
}
