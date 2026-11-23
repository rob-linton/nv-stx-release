//! SEAM-03 §3.6 / SEAM-02 §3.9 (KMS slice 2e): the NamespaceSecurityProfile `0xC0` body v1 (`schema_id` 0x032D, a
//! pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/namespace-security-profile.v1.proto`.
//!
//! A PARTIAL v1 (XO ruling (B), 13 November 2026; owner conditions of nv-stx, SEAM-02, and nv-stx5, SEAM-03): only
//! `profile_version` and `defaults.encryption`, at the full v1's final field numbers, every other field reserved by
//! number. No field is defaulted: an absent `defaults.encryption` message is the explicit `none` SEAM-02 §3.9 allows,
//! and anything else absent or malformed is refused (`MD_VALUE_MALFORMED`), never read as `none`, because a fallback
//! would silently create an unencrypted bucket. Decoding and encoding use [`super::publication::decode_body`] /
//! [`super::publication::encode_body`]: wire decode, the canonical re-encode check (R4), then [`Body::check`].
//!
//! The tenant and namespace are the value header's (INV-MD-05). [`NamespaceSecurityProfile::encryption_default`] turns
//! a checked body into the SEAM-02 [`EncryptionDefault`] and, for a selected default, the security domain the namespace
//! registered with its key authority (KmsAdmin 0x0201), which SEAM-02 keeps beside the profile, not inside it.
//!
//! (S4.15 MV-b; owner rulings of nv-stx, SEAM-02, and nv-stx5, SEAM-03, 16 November 2026) Field 16
//! `metadata_value_protection` selects whether the namespace's record bodies are sealed:
//! [`NamespaceSecurityProfile::value_protection_selection`]. Every profile written since carries it explicitly (1 or
//! 2); a body without it is a profile written before the field and reads as none; 0 and any other value are refused.
//! Absent, it is not written, so the bytes of every earlier profile are unchanged.
//!
//! (S4.8 task 3 slice B; owner rulings R1-R3 of nv-stx, SEAM-02/SEAM-03, and nv-stx6, SEAM-16, 19 November 2026)
//! `defaults.compression` (NamespaceDefaults field 2, a number the full v1 reserved for it) is the namespace's
//! compression default for buckets created afterwards: [`NamespaceSecurityProfile::compression_default`]. A body
//! without it is a profile written before the field and reads as `none`; a present one says exactly what its kind
//! says. Absent, it is not written, so the bytes of every earlier profile are unchanged.
//!
//! (S4.9 slice 1; owner ruling of nv-stx, SEAM-02/SEAM-03, 22 November 2026) `defaults.dedup` (NamespaceDefaults field
//! 3, the number the full v1 reserved for it) is the namespace's deduplication default for buckets created afterwards:
//! [`NamespaceSecurityProfile::dedup_default`]. It mirrors field 2 exactly: absent reads as `none`, a present one says
//! exactly what its kind says, an unknown kind or chunking is refused (never defaulted), and absent is not written, so
//! the bytes of every earlier profile are unchanged. Old-writer rule (as S4.8 R1-R3): a binary that does not know
//! field 3 refuses a body carrying it (the canonical re-encode check, R4) instead of dropping it, and a drop could only
//! ever turn dedup off for buckets created afterwards, never on; a bucket created with dedup keeps the selection its
//! BucketContext captured at creation.

use std::str::FromStr;

use super::publication::{Body, at_most, bad, id};
use crate::error::MdCodecError;
use nv_stx_types::id::{KeyAuthorityId, PackageId, ReleaseId, SecurityDomainId};
use nv_stx_types::profile::{
    CanonicalSettings, CodecSelection, DedupSelection, EncryptedProfile, EncryptionDefault,
    KeyAuthorityRef, MetadataValueProtection, Selection,
};
use nv_stx_types::repr::{ENCRYPTION_AES_256_GCM, FIXED_SIZE_V1};
use nv_stx_types::{ArtifactDigest, PayloadSuite, ProfileId, ProfileRef, ProviderRef, ReprTag};

/// `schema_id` of the NamespaceSecurityProfile body (pilot allocation).
pub const NAMESPACE_SECURITY_PROFILE_SCHEMA_ID: u16 = 0x032D;
/// `schema_version` of the NamespaceSecurityProfile body.
pub const NAMESPACE_SECURITY_PROFILE_SCHEMA_VERSION: u16 = 1;
/// `EncryptionDefault.kind`: explicit `none`.
pub const ENCRYPTION_KIND_NONE: u32 = 1;
/// `EncryptionDefault.kind`: a selected encrypted profile.
pub const ENCRYPTION_KIND_SELECTED: u32 = 2;
/// `EncryptionDefault.suite_version`: the only version SEAM-02 defines for suite `0x0202` aes-256-gcm.
pub const AES_256_GCM_SUITE_VERSION: u32 = 1;
/// The largest provider settings value (a DM-CBE long byte string, `CanonicalSettings`).
pub const MAX_SETTINGS_LEN: usize = 65_535;
/// (S4.8 task 3) `CompressionDefault.kind`: explicit `none`.
pub const COMPRESSION_KIND_NONE: u32 = 1;
/// (S4.8 task 3) `CompressionDefault.kind`: a selected codec.
pub const COMPRESSION_KIND_SELECTED: u32 = 2;
/// (S4.9 slice 1) `DedupDefault.kind`: explicit `none`.
pub const DEDUP_KIND_NONE: u32 = 1;
/// (S4.9 slice 1) `DedupDefault.kind`: a selected deduplication pipeline.
pub const DEDUP_KIND_SELECTED: u32 = 2;

/// NamespaceSecurityProfile body, family `0xC0`, keyed `(profile_version)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceSecurityProfile {
    /// SEAM-02 `ProfileVersion`, >= 1; equal to the key's.
    #[prost(uint64, tag = "3")]
    pub profile_version: u64,
    /// Required.
    #[prost(message, optional, tag = "12")]
    pub defaults: Option<NamespaceDefaults>,
    /// (S4.15 MV-b) SEAM-02 `MetadataValueProtection` code: 1 none, 2 sealed; 0 and every other value refused. Every
    /// profile written since the field carries it; absent only on a profile written before it (read as none). Field
    /// 16, the first number after the full v1's 1..=15; written only when present, so a pre-field body re-encodes to
    /// its own bytes.
    #[prost(uint32, optional, tag = "16")]
    pub metadata_value_protection: Option<u32>,
}

/// The defaults for buckets created afterwards (SEAM-02 §3.9 `defaults`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceDefaults {
    /// Absent: explicit `none`.
    #[prost(message, optional, tag = "1")]
    pub encryption: Option<EncryptionDefaultBody>,
    /// (S4.8 task 3) Absent: a profile written before the field, read as `none`; present: exactly as its kind says.
    #[prost(message, optional, tag = "2")]
    pub compression: Option<CompressionDefaultBody>,
    /// (S4.9 slice 1) Absent: a profile written before the field, read as `none`; present: exactly as its kind says.
    #[prost(message, optional, tag = "3")]
    pub dedup: Option<DedupDefaultBody>,
}

/// (S4.9 slice 1) SEAM-02 `defaults.dedup`, a `Selection<DedupSelection>`: kind 1 `none` with nothing else, or kind 2
/// with the provider release and the chunking it applies.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct DedupDefaultBody {
    /// [`DEDUP_KIND_NONE`] or [`DEDUP_KIND_SELECTED`]; nothing else.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(message, optional, tag = "2")]
    pub provider: Option<ProviderRefBody>,
    /// A selectable chunking `ReprTag` code (SEAM-02 §3.11): `fixed-size` 0x0302 only.
    #[prost(uint32, tag = "3")]
    pub chunking_code: u32,
    /// Its version: `fixed-size` defines version 1 only.
    #[prost(uint32, tag = "4")]
    pub chunking_version: u32,
}

/// (S4.8 task 3) SEAM-02 `defaults.compression`, a `Selection<CodecSelection>`: kind 1 `none` with nothing else, or
/// kind 2 with the provider release and the codec it writes.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct CompressionDefaultBody {
    /// [`COMPRESSION_KIND_NONE`] or [`COMPRESSION_KIND_SELECTED`]; nothing else.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(message, optional, tag = "2")]
    pub provider: Option<ProviderRefBody>,
    /// A selectable compression `ReprTag` code (SEAM-02 §3.11).
    #[prost(uint32, tag = "3")]
    pub codec_code: u32,
    /// Its version, <= 0xFFFF.
    #[prost(uint32, tag = "4")]
    pub codec_version: u32,
}

/// SEAM-02 `EncryptionDefault` plus the namespace's registered security domain.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct EncryptionDefaultBody {
    /// [`ENCRYPTION_KIND_NONE`] or [`ENCRYPTION_KIND_SELECTED`]; nothing else.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    #[prost(message, optional, tag = "2")]
    pub provider: Option<ProviderRefBody>,
    #[prost(uint32, tag = "3")]
    pub suite_code: u32,
    #[prost(uint32, tag = "4")]
    pub suite_version: u32,
    #[prost(bytes = "vec", tag = "5")]
    pub settings: Vec<u8>,
    #[prost(bytes = "vec", tag = "6")]
    pub settings_digest: Vec<u8>,
    #[prost(message, optional, tag = "7")]
    pub key_authority: Option<KeyAuthorityRefBody>,
    /// SecurityDomainId, 16 B.
    #[prost(bytes = "vec", tag = "8")]
    pub security_domain_id: Vec<u8>,
}

/// SEAM-02 `ProviderRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProviderRefBody {
    #[prost(bytes = "vec", tag = "1")]
    pub package: Vec<u8>,
    #[prost(bytes = "vec", tag = "2")]
    pub release: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    pub release_digest: Vec<u8>,
}

/// SEAM-02 `KeyAuthorityRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct KeyAuthorityRefBody {
    #[prost(bytes = "vec", tag = "1")]
    pub authority: Vec<u8>,
    #[prost(message, optional, tag = "2")]
    pub custody: Option<ProfileRefBody>,
    #[prost(message, optional, tag = "3")]
    pub transport: Option<ProfileRefBody>,
}

/// SEAM-02 `ProfileRef`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ProfileRefBody {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(uint32, tag = "2")]
    pub version: u32,
}

fn id16(b: &[u8], what: &'static str) -> Result<[u8; 16], MdCodecError> {
    id(b, what)?;
    b.try_into().map_err(|_| bad(what))
}

fn digest32(b: &[u8], what: &'static str) -> Result<[u8; 32], MdCodecError> {
    let d: [u8; 32] = b.try_into().map_err(|_| bad(what))?;
    if d.iter().all(|x| *x == 0) {
        return Err(bad(what));
    }
    Ok(d)
}

fn u16_of(v: u32, what: &'static str) -> Result<u16, MdCodecError> {
    u16::try_from(v).map_err(|_| bad(what))
}

impl ProfileRefBody {
    fn decode(&self, what: &'static str) -> Result<ProfileRef, MdCodecError> {
        Ok(ProfileRef {
            id: ProfileId::from_str(&self.id).map_err(|_| bad(what))?,
            version: u16_of(self.version, what)?,
        })
    }
}

impl ProfileRefBody {
    /// (S4.10b2-1) The body of `p`.
    #[must_use]
    pub fn of(p: &ProfileRef) -> Self {
        Self {
            id: p.id.as_str().to_owned(),
            version: u32::from(p.version),
        }
    }
}

impl KeyAuthorityRefBody {
    /// (S4.10b2-1) The SEAM-02 `KeyAuthorityRef`: a 16-byte non-zero authority and both profiles present; every rule,
    /// no defaults.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a zero or wrong-length authority, or an absent or malformed custody or transport profile.
    pub fn key_authority_ref(&self) -> Result<KeyAuthorityRef, MdCodecError> {
        Ok(KeyAuthorityRef {
            authority: KeyAuthorityId::from_bytes(id16(
                &self.authority,
                "key_authority is not a 16-byte non-zero id",
            )?)
            .map_err(|_| bad("key_authority is not a KeyAuthorityId"))?,
            custody: self
                .custody
                .as_ref()
                .ok_or_else(|| bad("key_authority has no custody profile"))?
                .decode("custody profile is not a ProfileRef")?,
            transport: self
                .transport
                .as_ref()
                .ok_or_else(|| bad("key_authority has no transport profile"))?
                .decode("transport profile is not a ProfileRef")?,
        })
    }

    /// (S4.10b2-1) The body of `k`, every field written.
    #[must_use]
    pub fn of(k: &KeyAuthorityRef) -> Self {
        Self {
            authority: k.authority.as_bytes().to_vec(),
            custody: Some(ProfileRefBody::of(&k.custody)),
            transport: Some(ProfileRefBody::of(&k.transport)),
        }
    }
}

impl ProviderRefBody {
    /// The SEAM-02 `ProviderRef`: two 16-byte non-zero IDs and a 32-byte non-zero digest.
    fn provider_ref(&self) -> Result<ProviderRef, MdCodecError> {
        Ok(ProviderRef {
            package: PackageId::from_bytes(id16(
                &self.package,
                "provider package is not a 16-byte non-zero id",
            )?)
            .map_err(|_| bad("provider package is not a PackageId"))?,
            release: ReleaseId::from_bytes(id16(
                &self.release,
                "provider release is not a 16-byte non-zero id",
            )?)
            .map_err(|_| bad("provider release is not a ReleaseId"))?,
            release_digest: ArtifactDigest(digest32(
                &self.release_digest,
                "provider release_digest is not 32 non-zero bytes",
            )?),
        })
    }

    /// The body of `p`.
    #[must_use]
    pub fn of(p: &ProviderRef) -> Self {
        Self {
            package: p.package.as_bytes().to_vec(),
            release: p.release.as_bytes().to_vec(),
            release_digest: p.release_digest.to_cbe().to_vec(),
        }
    }
}

impl CompressionDefaultBody {
    /// (S4.8 task 3) The SEAM-02 selection; every rule of the body, no defaults.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for kind 0 or an unknown kind, a `none` carrying selection fields, a selected default
    /// without its provider, or a codec SEAM-02 does not admit as a selectable compression codec.
    pub fn selection(&self) -> Result<Selection<CodecSelection>, MdCodecError> {
        match self.kind {
            COMPRESSION_KIND_NONE => {
                // SEAM-03 INV-MD-38: an explicit none carries no selection, never a half-written one
                if self.provider.is_some() || self.codec_code != 0 || self.codec_version != 0 {
                    return Err(bad(
                        "a compression default of kind none carries selection fields",
                    ));
                }
                Ok(Selection::None)
            }
            COMPRESSION_KIND_SELECTED => {
                let provider = self
                    .provider
                    .as_ref()
                    .ok_or_else(|| bad("a selected compression default has no provider"))?
                    .provider_ref()?;
                let codec = ReprTag {
                    code: u16_of(self.codec_code, "codec_code is above 0xFFFF")?,
                    version: u16_of(self.codec_version, "codec_version is above 0xFFFF")?,
                };
                // SEAM-02 INV-DM-43: only a selectable codec at a defined version; never a guessed form
                let sel = CodecSelection::new(provider, codec)
                    .map_err(|_| bad("the compression default's codec is not selectable"))?;
                Ok(Selection::Selected(sel))
            }
            // SEAM-03 INV-MD-38: kind 0 (unset) and unknown kinds are refused, never read as none
            _ => Err(bad(
                "the compression default's kind is not 1 (none) or 2 (selected)",
            )),
        }
    }

    /// The body of `sel`, written explicitly (kind 1 for `none`).
    #[must_use]
    pub fn of(sel: &Selection<CodecSelection>) -> Self {
        match sel {
            Selection::None => Self {
                kind: COMPRESSION_KIND_NONE,
                ..Self::default()
            },
            Selection::Selected(c) => Self {
                kind: COMPRESSION_KIND_SELECTED,
                provider: Some(ProviderRefBody::of(c.provider())),
                codec_code: u32::from(c.codec().code),
                codec_version: u32::from(c.codec().version),
            },
        }
    }
}

impl DedupDefaultBody {
    /// (S4.9 slice 1) The SEAM-02 selection; every rule of the body, no defaults.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for kind 0 or an unknown kind, a `none` carrying selection fields, a selected default
    /// without its provider, a chunking SEAM-02 does not admit as selectable, or a chunking version it does not define.
    pub fn selection(&self) -> Result<Selection<DedupSelection>, MdCodecError> {
        match self.kind {
            DEDUP_KIND_NONE => {
                // SEAM-03 INV-MD-38: an explicit none carries no selection, never a half-written one
                if self.provider.is_some() || self.chunking_code != 0 || self.chunking_version != 0
                {
                    return Err(bad("a dedup default of kind none carries selection fields"));
                }
                Ok(Selection::None)
            }
            DEDUP_KIND_SELECTED => {
                let provider = self
                    .provider
                    .as_ref()
                    .ok_or_else(|| bad("a selected dedup default has no provider"))?
                    .provider_ref()?;
                let chunking = ReprTag {
                    code: u16_of(self.chunking_code, "chunking_code is above 0xFFFF")?,
                    version: u16_of(self.chunking_version, "chunking_version is above 0xFFFF")?,
                };
                // SEAM-02 INV-DM-43: fixed-size defines version 1 only; an absent version (proto3 reads 0) or any
                // other one is refused, never defaulted
                if chunking.version != FIXED_SIZE_V1 {
                    return Err(bad(
                        "the dedup default's chunking_version is not 1 (fixed-size v1)",
                    ));
                }
                // SEAM-02 INV-DM-43: only a selectable chunking; never a guessed form
                let sel = DedupSelection::new(provider, chunking)
                    .map_err(|_| bad("the dedup default's chunking is not selectable"))?;
                Ok(Selection::Selected(sel))
            }
            // SEAM-03 INV-MD-38: kind 0 (unset) and unknown kinds are refused, never read as none
            _ => Err(bad(
                "the dedup default's kind is not 1 (none) or 2 (selected)",
            )),
        }
    }

    /// The body of `sel`, written explicitly (kind 1 for `none`).
    #[must_use]
    pub fn of(sel: &Selection<DedupSelection>) -> Self {
        match sel {
            Selection::None => Self {
                kind: DEDUP_KIND_NONE,
                ..Self::default()
            },
            Selection::Selected(d) => Self {
                kind: DEDUP_KIND_SELECTED,
                provider: Some(ProviderRefBody::of(d.provider())),
                chunking_code: u32::from(d.chunking().code),
                chunking_version: u32::from(d.chunking().version),
            },
        }
    }
}

/// (S4.10b2-2) A selected encryption default as a forwarded update names it, before CP-019 binds it to the namespace's
/// SecurityDomainRegistration `0xC3` ([`EncryptionDefaultBody::requested`]): the stored body's fields, with the key
/// authority optional.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RequestedEncryption {
    /// The provider release.
    pub provider: ProviderRef,
    /// The payload suite (AES-256-GCM v1).
    pub suite: PayloadSuite,
    /// The provider settings.
    pub settings: CanonicalSettings,
    /// Their digest.
    pub settings_digest: [u8; 32],
    /// The key authority the caller named, `None` when it named none.
    pub key_authority: Option<KeyAuthorityRef>,
    /// The security domain new buckets join.
    pub security_domain: SecurityDomainId,
}

impl EncryptionDefaultBody {
    /// (S4.10b) The SEAM-02 default and, when selected, its security domain, under every rule of the body (what the
    /// record's reader applies); for a writer's admission check of a forwarded default.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for any rule of the body broken.
    pub fn selection(&self) -> Result<(EncryptionDefault, Option<SecurityDomainId>), MdCodecError> {
        self.decode()
    }

    /// (S4.10b2-2) A forwarded default as its update names it: `None` for kind none, otherwise the selection under every
    /// rule of the stored body except that `key_authority` may be absent. CP-019 fills an absent one from the
    /// namespace's SecurityDomainRegistration `0xC3` before anything is written, so a stored body always carries it.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for any other rule of the body broken.
    pub fn requested(&self) -> Result<Option<RequestedEncryption>, MdCodecError> {
        self.decode_request()
    }

    /// (S4.10b2-2) This default with `k` as its key authority (a selected default bound to its registration).
    #[must_use]
    pub fn with_key_authority(mut self, k: &KeyAuthorityRef) -> Self {
        self.key_authority = Some(KeyAuthorityRefBody::of(k));
        self
    }

    /// The SEAM-02 default and, when selected, its security domain; every rule of the body, no defaults.
    fn decode(&self) -> Result<(EncryptionDefault, Option<SecurityDomainId>), MdCodecError> {
        let Some(r) = self.decode_request()? else {
            return Ok((EncryptionDefault::None, None));
        };
        // SEAM-03 INV-MD-38: a stored default always names its key authority, never a defaulted one
        let key_authority = r
            .key_authority
            .ok_or_else(|| bad("a selected encryption default has no key_authority"))?;
        Ok((
            EncryptionDefault::Selected(Box::new(EncryptedProfile {
                provider: r.provider,
                suite: r.suite,
                settings: r.settings,
                settings_digest: r.settings_digest,
                key_authority,
            })),
            Some(r.security_domain),
        ))
    }

    /// Every rule of the body, the key authority optional (`None`: kind none).
    fn decode_request(&self) -> Result<Option<RequestedEncryption>, MdCodecError> {
        match self.kind {
            ENCRYPTION_KIND_NONE => {
                // SEAM-03 INV-MD-38: an explicit none carries no selection, never a half-written one
                if self.provider.is_some()
                    || self.suite_code != 0
                    || self.suite_version != 0
                    || !self.settings.is_empty()
                    || !self.settings_digest.is_empty()
                    || self.key_authority.is_some()
                    || !self.security_domain_id.is_empty()
                {
                    return Err(bad(
                        "an encryption default of kind none carries selection fields",
                    ));
                }
                Ok(None)
            }
            ENCRYPTION_KIND_SELECTED => {
                let provider = self
                    .provider
                    .as_ref()
                    .ok_or_else(|| bad("a selected encryption default has no provider"))?
                    .provider_ref()?;
                // SEAM-02 INV-DM-43: 2e admits the first-party aes-256-gcm suite only; any other code is refused,
                // never read as none (nv-stx5 condition 3)
                if self.suite_code != u32::from(ENCRYPTION_AES_256_GCM) {
                    return Err(bad(
                        "the encryption default's suite is not 0x0202 aes-256-gcm",
                    ));
                }
                // SEAM-02 INV-DM-43: aes-256-gcm defines version 1 only; an absent suite_version (proto3 reads 0) or
                // any other version is refused, never defaulted (nv-stx's "no defaulting" condition, owner pass H1)
                if self.suite_version != AES_256_GCM_SUITE_VERSION {
                    return Err(bad(
                        "the encryption default's suite_version is not 1 (aes-256-gcm v1)",
                    ));
                }
                let suite = PayloadSuite::new(ReprTag {
                    code: ENCRYPTION_AES_256_GCM,
                    version: u16_of(self.suite_version, "suite_version is above 0xFFFF")?,
                })
                .map_err(|_| bad("the encryption default's suite is not a payload suite"))?;
                at_most(
                    &self.settings,
                    MAX_SETTINGS_LEN,
                    "settings are above 65,535 bytes",
                )?;
                let settings = CanonicalSettings::new(self.settings.clone())
                    .map_err(|_| bad("settings are above 65,535 bytes"))?;
                let settings_digest: [u8; 32] = self
                    .settings_digest
                    .as_slice()
                    .try_into()
                    .map_err(|_| bad("settings_digest is not 32 bytes"))?;
                // (S4.10b2-2) a present key authority is checked in full; an absent one is the registration's to fill
                let key_authority = self
                    .key_authority
                    .as_ref()
                    .map(KeyAuthorityRefBody::key_authority_ref)
                    .transpose()?;
                let security_domain = SecurityDomainId::from_bytes(id16(
                    &self.security_domain_id,
                    "security_domain_id is not a 16-byte non-zero id",
                )?)
                .map_err(|_| bad("security_domain_id is not a SecurityDomainId"))?;
                Ok(Some(RequestedEncryption {
                    provider,
                    suite,
                    settings,
                    settings_digest,
                    key_authority,
                    security_domain,
                }))
            }
            // SEAM-03 INV-MD-38: kind 0 (unset) and unknown kinds are refused, never read as none (nv-stx's rule)
            _ => Err(bad(
                "the encryption default's kind is not 1 (none) or 2 (selected)",
            )),
        }
    }
}

/// Decodes a forwarded encryption default, the body of `metadata.namespace_security_profile.update` (KMS slice 2e
/// (ii-a1); nv-stx5's ruling of 13 November 2026), exactly as [`super::publication::decode_body`] decodes the record
/// it goes into: wire decode, the canonical re-encode check (R4), then the same rules [`Body::check`] applies to the
/// record's `defaults.encryption`. The default is not a record of its own (it has no `schema_id`), so it is not a
/// [`Body`]; the writer's `encode_body` runs `Body::check` on the whole row again before it is stored. (S4.10b2-2) The
/// one rule it does not apply is the key authority's presence ([`EncryptionDefaultBody::requested`]): a forwarded
/// selected default may name none, and CP-019 fills it from the registration before the row is built.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes that do not decode, are not canonical or break a rule.
pub fn decode_encryption_default(bytes: &[u8]) -> Result<EncryptionDefaultBody, MdCodecError> {
    // the wire decode, not the inherent rule check of the same name
    let e = <EncryptionDefaultBody as prost::Message>::decode(bytes)
        .map_err(|_| bad("encryption default does not decode"))?;
    // SEAM-03 INV-MD-38: R4, one encoding per body; an unknown field is refused, never stripped
    if prost::Message::encode_to_vec(&e) != bytes {
        return Err(bad("encryption default is not in canonical form"));
    }
    e.decode_request()?;
    Ok(e)
}

/// (S4.8 task 3) What one forwarded `metadata.namespace_security_profile.update` asks of the namespace's next profile
/// version: its encryption default, and its compression default or `None` to keep the stored one (SEAM-17 INV-MGT-20:
/// a PATCH keeps what it omits). (S4.9 slice 1) Likewise its dedup default, or `None` to keep the stored one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultsUpdate {
    /// The encryption default, always named.
    pub encryption: EncryptionDefaultBody,
    /// The compression default; `None` keeps the stored profile's.
    pub compression: Option<CompressionDefaultBody>,
    /// (S4.9 slice 1) The dedup default; `None` keeps the stored profile's.
    pub dedup: Option<DedupDefaultBody>,
}

impl From<EncryptionDefaultBody> for DefaultsUpdate {
    /// An update naming the encryption default only (the form every update had before S4.8 task 3).
    fn from(encryption: EncryptionDefaultBody) -> Self {
        Self {
            encryption,
            compression: None,
            dedup: None,
        }
    }
}

impl DefaultsUpdate {
    /// The forwarded body: an update naming neither compression nor dedup is exactly the encryption default's encoding
    /// (the form before S4.8 task 3, byte for byte); one naming either is a [`NamespaceDefaults`] with its encryption
    /// and each default it names present (an update naming compression only keeps the bytes it had before S4.9).
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        if self.compression.is_none() && self.dedup.is_none() {
            return prost::Message::encode_to_vec(&self.encryption);
        }
        prost::Message::encode_to_vec(&NamespaceDefaults {
            encryption: Some(self.encryption.clone()),
            compression: self.compression.clone(),
            dedup: self.dedup.clone(),
        })
    }
}

/// (S4.8 task 3) Decodes a forwarded update body ([`DefaultsUpdate::encode`]'s two forms) under the record's own rules,
/// as [`decode_encryption_default`] does. The forms cannot be confused: a [`NamespaceDefaults`] always opens with its
/// field 1 as a message, which the encryption default's field 1 (a varint) refuses on the wire, so a body that decodes
/// as an encryption default is judged as one and never as the other form.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes that decode as neither form, are not canonical, carry a [`NamespaceDefaults`] without
/// its encryption or naming neither a compression nor a dedup default, or break a rule of any default.
pub fn decode_defaults_update(bytes: &[u8]) -> Result<DefaultsUpdate, MdCodecError> {
    if <EncryptionDefaultBody as prost::Message>::decode(bytes).is_ok() {
        return decode_encryption_default(bytes).map(DefaultsUpdate::from);
    }
    let d = <NamespaceDefaults as prost::Message>::decode(bytes)
        .map_err(|_| bad("defaults update does not decode"))?;
    // SEAM-03 INV-MD-38: R4, one encoding per body; an unknown field is refused, never stripped
    if prost::Message::encode_to_vec(&d) != bytes {
        return Err(bad("defaults update is not in canonical form"));
    }
    // an update naming neither compression nor dedup has one form only, the encryption default's own
    let Some(encryption) = d.encryption else {
        return Err(bad("a defaults update does not name its encryption"));
    };
    if d.compression.is_none() && d.dedup.is_none() {
        return Err(bad(
            "a defaults update in the NamespaceDefaults form names neither compression nor dedup",
        ));
    }
    encryption.decode_request()?;
    if let Some(c) = &d.compression {
        c.selection()?;
    }
    if let Some(x) = &d.dedup {
        x.selection()?;
    }
    Ok(DefaultsUpdate {
        encryption,
        compression: d.compression,
        dedup: d.dedup,
    })
}

impl NamespaceSecurityProfile {
    /// (S4.8 task 3) The namespace's default bucket compression: a body written before field 2 reads as `none`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a profile without defaults or a present compression default its rules refuse.
    pub fn compression_default(&self) -> Result<Selection<CodecSelection>, MdCodecError> {
        let d = self
            .defaults
            .as_ref()
            .ok_or_else(|| bad("namespace security profile has no defaults"))?;
        match &d.compression {
            // per SEAM-02 explicit-none rule (owner ruling R3, 19 Nov): absent only on profiles written before the field, none
            None => Ok(Selection::None),
            Some(c) => c.selection(),
        }
    }

    /// (S4.8 task 3) This profile with `compression` as its compression default (`None`: not written, read as none).
    #[must_use]
    pub fn with_compression(mut self, compression: Option<CompressionDefaultBody>) -> Self {
        if let Some(d) = self.defaults.as_mut() {
            d.compression = compression;
        }
        self
    }

    /// (S4.9 slice 1) The namespace's default bucket deduplication: a body written before field 3 reads as `none`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a profile without defaults or a present dedup default its rules refuse.
    pub fn dedup_default(&self) -> Result<Selection<DedupSelection>, MdCodecError> {
        let d = self
            .defaults
            .as_ref()
            .ok_or_else(|| bad("namespace security profile has no defaults"))?;
        match &d.dedup {
            // per SEAM-02 explicit-none rule (owner ruling of nv-stx, 22 Nov): absent only on profiles written before the field, none
            None => Ok(Selection::None),
            Some(x) => x.selection(),
        }
    }

    /// (S4.9 slice 1) This profile with `dedup` as its dedup default (`None`: not written, read as none).
    #[must_use]
    pub fn with_dedup(mut self, dedup: Option<DedupDefaultBody>) -> Self {
        if let Some(d) = self.defaults.as_mut() {
            d.dedup = dedup;
        }
        self
    }

    /// The namespace's default bucket encryption: the SEAM-02 [`EncryptionDefault`] and, for a selected default, the
    /// security domain new buckets join. An absent `defaults.encryption` is explicit `none`.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` (as [`MdCodecError::ValueMalformed`]) for any body [`Body::check`] refuses.
    pub fn encryption_default(
        &self,
    ) -> Result<(EncryptionDefault, Option<SecurityDomainId>), MdCodecError> {
        let d = self
            .defaults
            .as_ref()
            .ok_or_else(|| bad("namespace security profile has no defaults"))?;
        match &d.encryption {
            None => Ok((EncryptionDefault::None, None)),
            Some(e) => e.decode(),
        }
    }

    /// The namespace's metadata-value protection (S4.15 MV-b): whether its record bodies are written sealed. Reads
    /// decide from each value's own header byte, never from this. Use this, never prost's generated
    /// `metadata_value_protection()` getter, which reads an absent field as 0.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a present code other than 1 or 2 (0 included): refused, never read as none.
    pub fn value_protection_selection(&self) -> Result<MetadataValueProtection, MdCodecError> {
        match self.metadata_value_protection {
            // per SEAM-02 explicit-none rule (owner ruling 16 Nov): absent only on profiles written before the field; SEAM-05 INV-IO-08
            None => Ok(MetadataValueProtection::None),
            Some(c) => u8::try_from(c)
                .ok()
                .and_then(|c| MetadataValueProtection::from_code(c).ok())
                .ok_or_else(|| bad("metadata_value_protection is not 1 (none) or 2 (sealed)")),
        }
    }

    /// The body for `profile_version` with `encryption` and `protection`, always written explicitly (part (ii)'s
    /// route and the namespace-creation write; S4.15 MV-b: never absent on a new profile).
    #[must_use]
    pub fn new(
        profile_version: u64,
        encryption: Option<EncryptionDefaultBody>,
        protection: MetadataValueProtection,
    ) -> Self {
        Self {
            profile_version,
            defaults: Some(NamespaceDefaults {
                encryption,
                compression: None,
                dedup: None,
            }),
            metadata_value_protection: Some(u32::from(protection.code())),
        }
    }

    /// Version 1 of a new namespace: explicit `none` encryption default and the namespace's `protection`, fixed from
    /// then on (SEAM-03 §3.6 L688).
    #[must_use]
    pub fn initial(protection: MetadataValueProtection) -> Self {
        Self::new(
            1,
            Some(EncryptionDefaultBody {
                kind: ENCRYPTION_KIND_NONE,
                ..EncryptionDefaultBody::default()
            }),
            protection,
        )
    }

    /// The explicit-`none` version 1 a new namespace is created with (SEAM-03 §3.6 L688): no encryption default and
    /// explicit metadata-value protection none (`0x01`).
    #[must_use]
    pub fn initial_none() -> Self {
        Self::initial(MetadataValueProtection::None)
    }
}

impl Body for NamespaceSecurityProfile {
    const SCHEMA_ID: u16 = NAMESPACE_SECURITY_PROFILE_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.profile_version == 0 {
            return Err(bad("profile_version is 0"));
        }
        self.value_protection_selection()?;
        self.compression_default()?;
        self.dedup_default()?;
        self.encryption_default().map(|_| ())
    }
}

#[cfg(test)]
#[path = "namespace_security_profile_tests.rs"]
mod tests;
