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

use std::str::FromStr;

use super::publication::{Body, at_most, bad, id};
use crate::error::MdCodecError;
use nv_stx_types::id::{KeyAuthorityId, PackageId, ReleaseId, SecurityDomainId};
use nv_stx_types::profile::{
    CanonicalSettings, EncryptedProfile, EncryptionDefault, KeyAuthorityRef,
    MetadataValueProtection,
};
use nv_stx_types::repr::ENCRYPTION_AES_256_GCM;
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

/// The defaults for buckets created afterwards (SEAM-02 §3.9 `defaults`); compression and dedup are reserved.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct NamespaceDefaults {
    /// Absent: explicit `none`.
    #[prost(message, optional, tag = "1")]
    pub encryption: Option<EncryptionDefaultBody>,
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

impl EncryptionDefaultBody {
    /// The SEAM-02 default and, when selected, its security domain; every rule of the body, no defaults.
    fn decode(&self) -> Result<(EncryptionDefault, Option<SecurityDomainId>), MdCodecError> {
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
                Ok((EncryptionDefault::None, None))
            }
            ENCRYPTION_KIND_SELECTED => {
                let p = self
                    .provider
                    .as_ref()
                    .ok_or_else(|| bad("a selected encryption default has no provider"))?;
                let provider = ProviderRef {
                    package: PackageId::from_bytes(id16(
                        &p.package,
                        "provider package is not a 16-byte non-zero id",
                    )?)
                    .map_err(|_| bad("provider package is not a PackageId"))?,
                    release: ReleaseId::from_bytes(id16(
                        &p.release,
                        "provider release is not a 16-byte non-zero id",
                    )?)
                    .map_err(|_| bad("provider release is not a ReleaseId"))?,
                    release_digest: ArtifactDigest(digest32(
                        &p.release_digest,
                        "provider release_digest is not 32 non-zero bytes",
                    )?),
                };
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
                let k = self
                    .key_authority
                    .as_ref()
                    .ok_or_else(|| bad("a selected encryption default has no key_authority"))?;
                let key_authority = KeyAuthorityRef {
                    authority: KeyAuthorityId::from_bytes(id16(
                        &k.authority,
                        "key_authority is not a 16-byte non-zero id",
                    )?)
                    .map_err(|_| bad("key_authority is not a KeyAuthorityId"))?,
                    custody: k
                        .custody
                        .as_ref()
                        .ok_or_else(|| bad("key_authority has no custody profile"))?
                        .decode("custody profile is not a ProfileRef")?,
                    transport: k
                        .transport
                        .as_ref()
                        .ok_or_else(|| bad("key_authority has no transport profile"))?
                        .decode("transport profile is not a ProfileRef")?,
                };
                let sd = SecurityDomainId::from_bytes(id16(
                    &self.security_domain_id,
                    "security_domain_id is not a 16-byte non-zero id",
                )?)
                .map_err(|_| bad("security_domain_id is not a SecurityDomainId"))?;
                Ok((
                    EncryptionDefault::Selected(Box::new(EncryptedProfile {
                        provider,
                        suite,
                        settings,
                        settings_digest,
                        key_authority,
                    })),
                    Some(sd),
                ))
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
/// [`Body`]; the writer's `encode_body` runs `Body::check` on the whole row again before it is stored.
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
    e.decode()?;
    Ok(e)
}

impl NamespaceSecurityProfile {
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
            defaults: Some(NamespaceDefaults { encryption }),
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
        self.encryption_default().map(|_| ())
    }
}

#[cfg(test)]
#[path = "namespace_security_profile_tests.rs"]
mod tests;
