//! `BucketEncryptionProfile` and `BucketTransformConfig` (SEAM-02 §3.10, explicit `none`).
//!
//! A bucket's encryption profile is one record, created atomically with the bucket and never updated: it has no
//! setter, and [`BucketEncryptionProfile::check_update`] refuses every difference (changing encryption means a new
//! bucket and a copy, MVP §10 L655). A create request resolves its absent fields from the namespace defaults once,
//! and a selected provider the namespace does not admit, or that is not installed, fails the request; nothing ever
//! becomes `none` by omission ([ARCH] ADMIN §5 L180; MVP §4 L339).

use super::{
    CodecSelection, DedupSelection, EncryptionDefault, NamespaceSecurityProfile, ProfileRef,
    ProviderRef, SchemaVersion, Selection,
};
use crate::canon::{Cbe, Reader, StructCode, Writer};
use crate::context::{BucketContext, BucketEncryptionSummary, EncryptionSummary, PayloadSuite};
use crate::error::DomainError;
use crate::generation::{BucketGeneration, PipelineGeneration, PolicyGeneration, ProfileVersion};
use crate::id::{BucketEncryptionProfileId, BucketId, KeyAuthorityId, SecurityDomainId};
use crate::repr::ReprTag;
use crate::scope::NamespaceScope;

/// A provider's non-secret settings in their canonical (DM-CBE) bytes, immutable once a profile holds them
/// (MVP §10 L653). At most 65,535 bytes (a DM-CBE long byte string). Never a key or a secret.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CanonicalSettings(Vec<u8>);

impl CanonicalSettings {
    /// # Errors
    /// `MalformedEncoding` above 65,535 bytes.
    pub fn new(bytes: Vec<u8>) -> Result<Self, DomainError> {
        if bytes.len() <= usize::from(u16::MAX) {
            Ok(Self(bytes))
        } else {
            Err(DomainError::MalformedEncoding)
        }
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// The key authority of an encrypted bucket (SEAM-02 §3.10): an nv-stx-kms deployment or external provider, with its
/// custody and transport profiles (§3.12).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct KeyAuthorityRef {
    /// The key authority (SEAM-22 kind 0x0062).
    pub authority: KeyAuthorityId,
    /// Custody profile.
    pub custody: ProfileRef,
    /// Transport profile.
    pub transport: ProfileRef,
}

/// The content of an encrypted profile: what `reuse_compatible` compares, and what a namespace default selects.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct EncryptedProfile {
    /// Package, release and release digest.
    pub provider: ProviderRef,
    /// A payload suite (never `none`, never the backup-segment suite; INV-DM-43).
    pub suite: PayloadSuite,
    /// The provider's non-secret settings.
    pub settings: CanonicalSettings,
    /// sha256 of the settings' DM-CBE bytes, computed by the issuing seam (this crate does no cryptography).
    pub settings_digest: [u8; 32],
    /// The key authority.
    pub key_authority: KeyAuthorityRef,
}

/// A bucket's encryption (SEAM-02 §3.10): explicit; there is no default at the persistence layer.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum EncryptionMode {
    /// No provider, no suite, no KMS reference and no envelope: a supported configuration, not a missing provider.
    None,
    /// Encrypted (boxed: the content is large beside `None`).
    Encrypted(Box<EncryptedProfile>),
}

impl EncryptionMode {
    /// The §3.13 projection of a profile record with this mode, `id` and `security_domain`: the mode and suite only.
    pub fn summary(
        &self,
        id: BucketEncryptionProfileId,
        security_domain: SecurityDomainId,
    ) -> BucketEncryptionSummary {
        BucketEncryptionSummary {
            id,
            mode: match self {
                Self::None => EncryptionSummary::None,
                Self::Encrypted(e) => EncryptionSummary::Encrypted { suite: e.suite },
            },
            security_domain,
        }
    }
}

impl Cbe for EncryptionMode {
    /// `0x0001` `None`; `0x0002` `Encrypted` then provider, suite, settings (long byte string), digest (32),
    /// authority (16), custody, transport. No struct header: a field of a record whose struct code is assigned at the
    /// M0 freeze (§3.16a).
    fn encode(&self, w: &mut Writer) {
        match self {
            Self::None => w.u16(0x0001),
            Self::Encrypted(e) => {
                w.u16(0x0002);
                e.provider.encode(w);
                e.suite.tag().encode(w);
                // A CanonicalSettings is at most u16::MAX bytes by construction, so bytes16 cannot fail here.
                if w.bytes16(e.settings.as_bytes()).is_ok() {
                    w.raw(&e.settings_digest);
                    e.key_authority.authority.encode(w);
                    e.key_authority.custody.encode(w);
                    e.key_authority.transport.encode(w);
                }
            }
        }
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        // SEAM-02 INV-DM-14: an absent (zeroed) mode is MissingRepresentation, never read as none
        match r.u16()? {
            0x0000 => Err(DomainError::MissingRepresentation),
            0x0001 => Ok(Self::None),
            0x0002 => Ok(Self::Encrypted(Box::new(EncryptedProfile {
                provider: ProviderRef::decode(r)?,
                suite: PayloadSuite::new(ReprTag::decode(r)?)?,
                settings: CanonicalSettings(r.bytes16()?.to_vec()),
                settings_digest: r.array::<32>()?,
                key_authority: KeyAuthorityRef {
                    authority: KeyAuthorityId::decode(r)?,
                    custody: ProfileRef::decode(r)?,
                    transport: ProfileRef::decode(r)?,
                },
            }))),
            code => Err(DomainError::UnknownRepresentation { code }),
        }
    }
}

/// A bucket's encryption-profile record (SEAM-02 §3.10). Fields are private and there is no setter: the record is
/// created with the bucket and never updated.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BucketEncryptionProfile {
    schema: SchemaVersion,
    id: BucketEncryptionProfileId,
    owner: NamespaceScope,
    bucket: BucketId,
    mode: EncryptionMode,
    security_domain: SecurityDomainId,
    created_with: (ProfileVersion, PolicyGeneration),
}

impl BucketEncryptionProfile {
    /// The record created with a bucket, schema 1.0.
    pub fn create(
        id: BucketEncryptionProfileId,
        owner: NamespaceScope,
        bucket: BucketId,
        mode: EncryptionMode,
        security_domain: SecurityDomainId,
        created_with: (ProfileVersion, PolicyGeneration),
    ) -> Self {
        Self {
            schema: SchemaVersion::V1_0,
            id,
            owner,
            bucket,
            mode,
            security_domain,
            created_with,
        }
    }

    /// Record schema.
    pub fn schema(&self) -> SchemaVersion {
        self.schema
    }
    /// The record's identity.
    pub fn id(&self) -> BucketEncryptionProfileId {
        self.id
    }
    /// The owning namespace.
    pub fn owner(&self) -> &NamespaceScope {
        &self.owner
    }
    /// The bucket.
    pub fn bucket(&self) -> BucketId {
        self.bucket
    }
    /// The encryption mode.
    pub fn mode(&self) -> &EncryptionMode {
        &self.mode
    }
    /// The security domain (present for both modes).
    pub fn security_domain(&self) -> SecurityDomainId {
        self.security_domain
    }
    /// The namespace profile version and policy generation it was created under.
    pub fn created_with(&self) -> (ProfileVersion, PolicyGeneration) {
        self.created_with
    }

    /// What the LB and storage see of it for a request (SEAM-02 §3.13 `BucketEncryptionSummary`): no provider,
    /// settings, key-authority or envelope field.
    pub fn summary(&self) -> BucketEncryptionSummary {
        self.mode.summary(self.id, self.security_domain)
    }

    /// A request to change the record (a PATCH, a settings update): an identical record is a replay and succeeds;
    /// anything else is refused.
    ///
    /// # Errors
    /// `EncryptionProfileImmutable` for any difference: changing encryption means a new bucket and a copy
    /// ([ARCH] MVP §10 L655; PCFG §4 L97).
    pub fn check_update(&self, requested: &Self) -> Result<(), DomainError> {
        // SEAM-02 INV-DM-13: the record is never updated; a generic PATCH cannot bypass it
        if requested == self {
            Ok(())
        } else {
            Err(DomainError::EncryptionProfileImmutable)
        }
    }
}

/// DM-CBE struct code of `BucketEncryptionProfile v1` (SEAM-02 §3.16a, the first of the DM profile-record codes).
pub const BUCKET_ENCRYPTION_PROFILE_CODE: u16 = 0x0204;
/// The only struct version of [`BUCKET_ENCRYPTION_PROFILE_CODE`].
pub const BUCKET_ENCRYPTION_PROFILE_VERSION: u16 = 1;

/// The validated struct code, checked at compile time: an invalid code would fail the build, never a request.
#[allow(
    clippy::panic,
    reason = "const evaluation: a panic here is a compile error, unreachable at run time"
)]
const PROFILE_CODE: StructCode = match StructCode::new(BUCKET_ENCRYPTION_PROFILE_CODE) {
    Ok(code) => code,
    Err(_) => panic!("BUCKET_ENCRYPTION_PROFILE_CODE is not a valid struct code"),
};

impl Cbe for BucketEncryptionProfile {
    /// Struct code `0x0204`, version 1, then the fields in declared order (§3.10, §3.16): `schema` as major u16 and
    /// minor u16, `id` (16), `owner` as `NamespaceScope` (32), `bucket` (16), `mode` as [`EncryptionMode`],
    /// `security_domain` (16), then `created_with` as `ProfileVersion` u64 and `PolicyGeneration` u64. Decode exactly
    /// one with [`Cbe::from_cbe_slice`], which refuses a trailing byte.
    fn encode(&self, w: &mut Writer) {
        w.struct_header(PROFILE_CODE, BUCKET_ENCRYPTION_PROFILE_VERSION);
        w.u16(self.schema.major);
        w.u16(self.schema.minor);
        self.id.encode(w);
        self.owner.encode(w);
        self.bucket.encode(w);
        self.mode.encode(w);
        self.security_domain.encode(w);
        self.created_with.0.encode(w);
        self.created_with.1.encode(w);
    }
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        if r.struct_header(PROFILE_CODE)? != BUCKET_ENCRYPTION_PROFILE_VERSION {
            return Err(DomainError::UnsupportedSchema);
        }
        let schema = SchemaVersion {
            major: r.u16()?,
            minor: r.u16()?,
        };
        // SEAM-02 INV-DM-10: only schema 1.0 is known, and the bytes carry no room for an unknown minor field, so
        // any other schema is refused rather than read with fields skipped
        if schema != SchemaVersion::V1_0 {
            return Err(DomainError::UnsupportedSchema);
        }
        Ok(Self {
            schema,
            id: BucketEncryptionProfileId::decode(r)?,
            owner: NamespaceScope::decode(r)?,
            bucket: BucketId::decode(r)?,
            // SEAM-02 INV-DM-14: the mode is explicit; a zeroed mode is MissingRepresentation, never `none`
            mode: EncryptionMode::decode(r)?,
            security_domain: SecurityDomainId::decode(r)?,
            created_with: (ProfileVersion::decode(r)?, PolicyGeneration::decode(r)?),
        })
    }
}

/// Whether stored-record reuse (dedup, metadata-only COPY) may cross between the two buckets' profiles (SEAM-02
/// §3.10, INV-DM-38): one namespace, one security domain and equal profile content (mode, provider, suite,
/// settings digest, key authority), never equality of `BucketEncryptionProfileId`. Retention and representation
/// checks stay with IO/MD.
pub fn reuse_compatible(a: &BucketEncryptionProfile, b: &BucketEncryptionProfile) -> bool {
    let content = |p: &BucketEncryptionProfile| match &p.mode {
        EncryptionMode::None => None,
        EncryptionMode::Encrypted(e) => Some((
            e.provider,
            e.suite,
            e.settings_digest,
            e.key_authority.clone(),
        )),
    };
    // SEAM-02 INV-DM-38: same namespace, same domain, equal content
    a.owner == b.owner && a.security_domain == b.security_domain && content(a) == content(b)
}

/// A bucket's transform configuration (SEAM-02 §3.10). All eight combinations of none and selected are valid; an
/// empty pipeline needs no dummy provider ([ARCH] COV §2 L45; MVP §1 L24).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct BucketTransformConfig {
    /// The pinned pipeline generation.
    pub pipeline_generation: PipelineGeneration,
    /// `None` ⇒ CP-014 raw framing, no content lookup.
    pub deduplication: Selection<DedupSelection>,
    /// `None` ⇒ uncompressed records.
    pub compression: Selection<CodecSelection>,
    /// Immutable link to the bucket's encryption profile.
    pub encryption: BucketEncryptionProfileId,
}

impl BucketTransformConfig {
    /// The request-time view of the bucket (SEAM-02 §3.13 `BucketContext`) under this configuration, with the linked
    /// encryption profile's mode and security domain; the summary's ID is always `self.encryption`.
    pub fn bucket_context(
        &self,
        bucket: BucketId,
        bucket_generation: BucketGeneration,
        mode: &EncryptionMode,
        security_domain: SecurityDomainId,
    ) -> BucketContext {
        BucketContext {
            bucket,
            bucket_generation,
            pipeline_generation: self.pipeline_generation,
            deduplication: self.deduplication.clone(),
            compression: self.compression.clone(),
            encryption: mode.summary(self.encryption, security_domain),
        }
    }
}

/// A bucket-create request's transform fields. `Option::None` means absent from the request (resolved from the
/// namespace default); `Selection::None` and `EncryptionMode::None` are the explicit `none`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateTransforms {
    /// Encryption, if the request names it.
    pub encryption: Option<EncryptionMode>,
    /// Compression, if the request names it.
    pub compression: Option<Selection<CodecSelection>>,
    /// Deduplication, if the request names it.
    pub deduplication: Option<Selection<DedupSelection>>,
}

/// The resolved, explicit transforms a bucket is created with; persisted as they are.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResolvedTransforms {
    /// Encryption.
    pub encryption: EncryptionMode,
    /// Compression.
    pub compression: Selection<CodecSelection>,
    /// Deduplication.
    pub deduplication: Selection<DedupSelection>,
}

impl CreateTransforms {
    /// Resolve absent fields from the namespace defaults (once, at creation; never retroactive) and check every
    /// selected provider is admitted by the namespace and installed.
    ///
    /// # Errors
    /// `ProfileNotAdmitted` when a selected provider, requested or defaulted, is not in the namespace's admitted set
    /// for its capability or `installed` reports it missing; it never becomes `none`.
    pub fn resolve(
        self,
        ns: &NamespaceSecurityProfile,
        installed: impl Fn(&ProviderRef) -> bool,
    ) -> Result<ResolvedTransforms, DomainError> {
        let encryption = self
            .encryption
            .unwrap_or_else(|| match &ns.defaults.encryption {
                EncryptionDefault::None => EncryptionMode::None,
                EncryptionDefault::Selected(e) => EncryptionMode::Encrypted(e.clone()),
            });
        let compression = self
            .compression
            .unwrap_or_else(|| ns.defaults.compression.clone());
        let deduplication = self
            .deduplication
            .unwrap_or_else(|| ns.defaults.dedup.clone());
        // SEAM-02 INV-DM-16: a selected provider that is not admitted or not installed fails the operation
        let ok = |p: &ProviderRef, admitted: &std::collections::BTreeSet<ProviderRef>| {
            admitted.contains(p) && installed(p)
        };
        let admitted = match &encryption {
            EncryptionMode::None => true,
            EncryptionMode::Encrypted(e) => ok(&e.provider, &ns.providers.encryption),
        } && match &compression {
            Selection::None => true,
            Selection::Selected(c) => ok(c.provider(), &ns.providers.compression),
        } && match &deduplication {
            Selection::None => true,
            Selection::Selected(d) => ok(d.provider(), &ns.providers.dedup),
        };
        if admitted {
            Ok(ResolvedTransforms {
                encryption,
                compression,
                deduplication,
            })
        } else {
            Err(DomainError::ProfileNotAdmitted)
        }
    }
}
