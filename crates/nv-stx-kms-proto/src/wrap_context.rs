//! `WrapContext v1` (SEAM-15 §3.7.2) and the wrap-algorithm registry (§3.7.3).
//!
//! `WrapContext v1` is the associated data every wrapped DEK is bound to: SEAM-02 AAD kind 3 (80 bytes) extended to
//! 104 bytes, all integers big-endian. It names tenant, namespace, bucket encryption profile, security domain,
//! purpose, key version and ID, record suite, wrap algorithm and envelope version (SEAM-15 INV-KEY-14), and it
//! deliberately carries no record ID and no physical field, so pooled DEKs can be wrapped before a record exists and
//! relocation or same-profile rewrap never touches record ciphertext.
//!
//! | Off | Size | Field |
//! |---|---|---|
//! | 0 | 4 | `"NXA1"` (SEAM-02 AAD prefix) |
//! | 4 | 2 | `kind` = 3 |
//! | 6 | 16 | `tenant_id` |
//! | 22 | 16 | `namespace_id` |
//! | 38 | 16 | `bucket_encryption_profile_id` |
//! | 54 | 16 | `security_domain_id` (record header; non-zero exactly for `required` purposes, §3.4 0.4) |
//! | 70 | 2 | `purpose` |
//! | 72 | 8 | `key_version` |
//! | 80 | 16 | `key_id` |
//! | 96 | 2 | `suite_code` (record `encryption_code`) |
//! | 98 | 2 | `suite_version` |
//! | 100 | 2 | `wrap_alg` |
//! | 102 | 2 | `envelope_version` = 1 |
//!
//! This module is bytes only: the wrap constructions (HKDF, AES-KWP, AES-GCM) run where `aws-lc-rs` is linked, and
//! KEY_CONTEXT/WRAPPED_DEK TLV parsing (SEAM-04 positions) is a separate module.

use std::fmt;

use nv_stx_types::canon::{Reader, Writer};
use nv_stx_types::id::{BucketEncryptionProfileId, KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

use crate::keyref::KeyVersion;
use crate::registry::{KeyPurpose, PurposeError};

/// Encoded length.
pub const WRAP_CONTEXT_LEN: usize = 104;
/// The SEAM-02 AAD prefix.
pub const AAD_PREFIX: [u8; 4] = *b"NXA1";
/// SEAM-02 AAD kind 3, key envelope.
pub const AAD_KIND_KEY_ENVELOPE: u16 = 3;
/// Length of the SEAM-02 AAD kind 3 prefix embedded as the first bytes.
pub const AAD_KIND3_LEN: usize = 80;
/// The only envelope version this build reads or writes (SEAM-15 §3.7.1, §5).
pub const ENVELOPE_VERSION: u16 = 1;
/// Encryption suite `none` (SEAM-02 §3.11): a `none` record has no envelope.
pub const SUITE_NONE: u16 = 0x0201;
/// Code `0x0000` is invalid in every representation family (SEAM-02 §3.11).
pub const SUITE_INVALID: u16 = 0x0000;

/// A writable wrap algorithm (SEAM-15 §3.7.3).
#[repr(u16)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WrapAlg {
    /// `0x0001` `aes256-kwp-ctx-v1`: HKDF-SHA-384 over WrapContext v1, then AES-256-KWP; deterministic.
    Aes256KwpCtxV1 = 0x0001,
    /// `0x0002` `aes256-gcm-wrap-v1`: AES-256-GCM with a random 96-bit nonce, AAD = WrapContext v1.
    Aes256GcmWrapV1 = 0x0002,
}

/// Why a `wrap_alg` code is refused (SEAM-15 §3.7.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrapAlgError {
    /// `0x0000`.
    Invalid,
    /// `0x0003`: reserved KEM-based wrap, not writable until separately specified.
    Reserved,
    /// `0x00F0` `test-null-wrap`: fixtures only, refused by production builds.
    TestOnly,
    /// Any other code.
    Unknown(u16),
}

impl WrapAlg {
    /// Wire code.
    pub const fn code(self) -> u16 {
        self as u16
    }

    /// The fixed wrapped length for a 32-byte DEK (`wrapped_dek_len` must equal it, SEAM-15 §3.7.1).
    pub const fn wrapped_len(self) -> u16 {
        match self {
            Self::Aes256KwpCtxV1 => 40,
            Self::Aes256GcmWrapV1 => 60,
        }
    }

    /// Decodes a wire code.
    ///
    /// # Errors
    /// The [`WrapAlgError`] naming why the code is refused.
    pub const fn from_code(code: u16) -> Result<Self, WrapAlgError> {
        // SEAM-15 INV-KEY-25: an unknown, reserved or test-only wrap algorithm is refused before use.
        match code {
            0x0001 => Ok(Self::Aes256KwpCtxV1),
            0x0002 => Ok(Self::Aes256GcmWrapV1),
            0x0000 => Err(WrapAlgError::Invalid),
            0x0003 => Err(WrapAlgError::Reserved),
            0x00F0 => Err(WrapAlgError::TestOnly),
            other => Err(WrapAlgError::Unknown(other)),
        }
    }
}

/// `WrapContext v1` (SEAM-15 §3.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct WrapContext {
    scope: NamespaceScope,
    bep: BucketEncryptionProfileId,
    security_domain: Option<SecurityDomainId>,
    purpose: KeyPurpose,
    key_version: KeyVersion,
    key_id: KeyId,
    suite_code: u16,
    suite_version: u16,
    wrap_alg: WrapAlg,
}

/// Why `WrapContext v1` bytes or fields are refused, one variant per rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum WrapContextError {
    /// Input is not exactly 104 bytes.
    Length(usize),
    /// The first four bytes are not `"NXA1"`.
    Prefix,
    /// `kind` is not 3.
    Kind(u16),
    /// `tenant_id` is all-zero.
    ZeroTenant,
    /// `namespace_id` is all-zero.
    ZeroNamespace,
    /// `bucket_encryption_profile_id` is all-zero.
    ZeroBep,
    /// The purpose code is refused by the §3.4 registry.
    Purpose(PurposeError),
    /// A purpose whose §3.4 `Security domain` column is `required` has an all-zero `security_domain_id` (0.4).
    SecurityDomainRequired,
    /// A purpose whose §3.4 `Security domain` column is `absent` has a non-zero `security_domain_id` (0.4).
    SecurityDomainForbidden,
    /// `key_version` is 0.
    ZeroVersion,
    /// `key_id` is all-zero.
    ZeroKeyId,
    /// `suite_code` is `0x0000`.
    SuiteInvalid,
    /// `suite_code` is `none` (`0x0201`): such a record has no envelope.
    SuiteNone,
    /// The wrap algorithm is refused.
    WrapAlg(WrapAlgError),
    /// `envelope_version` is not 1.
    EnvelopeVersion(u16),
}

impl fmt::Display for WrapContextError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "WrapContext v1 refused: {self:?}")
    }
}

impl std::error::Error for WrapContextError {}

/// The field values a [`WrapContext`] is built from (SEAM-15 §3.7.2; `envelope_version` is always 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WrapContextFields {
    /// Tenant and namespace (record header).
    pub scope: NamespaceScope,
    /// Bucket encryption profile (KEY_CONTEXT).
    pub bep: BucketEncryptionProfileId,
    /// Security domain (record header); `None` encodes all-zero bytes, which only the namespace-wide purposes allow.
    pub security_domain: Option<SecurityDomainId>,
    /// Purpose (KEY_CONTEXT).
    pub purpose: KeyPurpose,
    /// Wrapping key version (WRAPPED_DEK).
    pub key_version: KeyVersion,
    /// Wrapping key (WRAPPED_DEK).
    pub key_id: KeyId,
    /// Record `encryption_code`.
    pub suite_code: u16,
    /// Record `encryption_version`.
    pub suite_version: u16,
    /// Wrap algorithm (WRAPPED_DEK).
    pub wrap_alg: WrapAlg,
}

impl WrapContext {
    /// A context.
    ///
    /// # Errors
    /// `SuiteInvalid` for suite `0x0000`, `SuiteNone` for suite `none` (`0x0201`).
    pub fn new(f: WrapContextFields) -> Result<Self, WrapContextError> {
        check_domain(f.purpose, f.security_domain)?;
        check_suite(f.suite_code)?;
        Ok(Self {
            scope: f.scope,
            bep: f.bep,
            security_domain: f.security_domain,
            purpose: f.purpose,
            key_version: f.key_version,
            key_id: f.key_id,
            suite_code: f.suite_code,
            suite_version: f.suite_version,
            wrap_alg: f.wrap_alg,
        })
    }

    /// The canonical 104 bytes.
    pub fn to_bytes(&self) -> [u8; WRAP_CONTEXT_LEN] {
        let mut w = Writer::new();
        self.write_kind3(&mut w);
        w.raw(self.key_id.as_bytes());
        w.u16(self.suite_code);
        w.u16(self.suite_version);
        w.u16(self.wrap_alg.code());
        w.u16(ENVELOPE_VERSION);
        let bytes = w.into_bytes();
        let mut out = [0u8; WRAP_CONTEXT_LEN];
        // Every field above has a fixed width summing to 104, so the copy is exact.
        if bytes.len() == WRAP_CONTEXT_LEN {
            out.copy_from_slice(&bytes);
        }
        out
    }

    /// The first 80 bytes: SEAM-02 AAD kind 3, as embedded.
    pub fn aad_kind3_prefix(&self) -> [u8; AAD_KIND3_LEN] {
        let mut w = Writer::new();
        self.write_kind3(&mut w);
        let bytes = w.into_bytes();
        let mut out = [0u8; AAD_KIND3_LEN];
        if bytes.len() == AAD_KIND3_LEN {
            out.copy_from_slice(&bytes);
        }
        out
    }

    fn write_kind3(&self, w: &mut Writer) {
        w.raw(&AAD_PREFIX);
        w.u16(AAD_KIND_KEY_ENVELOPE);
        w.raw(self.scope.tenant.as_bytes());
        w.raw(self.scope.namespace.as_bytes());
        w.raw(self.bep.as_bytes());
        match self.security_domain {
            Some(sd) => w.raw(sd.as_bytes()),
            None => w.raw(&[0u8; 16]),
        }
        w.u16(self.purpose.code());
        w.u64(self.key_version.get());
    }

    /// Decodes exactly 104 bytes, checking the fields in order.
    ///
    /// # Errors
    /// The [`WrapContextError`] naming the first rule broken.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, WrapContextError> {
        if bytes.len() != WRAP_CONTEXT_LEN {
            return Err(WrapContextError::Length(bytes.len()));
        }
        let mut r = Reader::new(bytes);
        // The length is fixed and checked, so no read below can run short; a short read maps to Length anyway.
        let short = |_| WrapContextError::Length(bytes.len());
        if r.array::<4>().map_err(short)? != AAD_PREFIX {
            return Err(WrapContextError::Prefix);
        }
        let kind = r.u16().map_err(short)?;
        if kind != AAD_KIND_KEY_ENVELOPE {
            return Err(WrapContextError::Kind(kind));
        }
        let tenant = TenantId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| WrapContextError::ZeroTenant)?;
        let namespace = NamespaceId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| WrapContextError::ZeroNamespace)?;
        let bep = BucketEncryptionProfileId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| WrapContextError::ZeroBep)?;
        // All-zero reads as None here; whether that is allowed depends on the purpose (checked just below, §3.4 0.4).
        let security_domain = SecurityDomainId::from_bytes(r.array().map_err(short)?).ok();
        // SEAM-15 INV-KEY-25: an unknown or unimplemented purpose is refused.
        let purpose =
            KeyPurpose::from_code(r.u16().map_err(short)?).map_err(WrapContextError::Purpose)?;
        check_domain(purpose, security_domain)?;
        let key_version =
            KeyVersion::new(r.u64().map_err(short)?).map_err(|_| WrapContextError::ZeroVersion)?;
        let key_id = KeyId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| WrapContextError::ZeroKeyId)?;
        let suite_code = r.u16().map_err(short)?;
        check_suite(suite_code)?;
        let suite_version = r.u16().map_err(short)?;
        // SEAM-15 INV-KEY-25: an unknown, reserved or test-only wrap algorithm is refused.
        let wrap_alg =
            WrapAlg::from_code(r.u16().map_err(short)?).map_err(WrapContextError::WrapAlg)?;
        let envelope_version = r.u16().map_err(short)?;
        // SEAM-15 INV-KEY-25: an unknown envelope version is refused.
        if envelope_version != ENVELOPE_VERSION {
            return Err(WrapContextError::EnvelopeVersion(envelope_version));
        }
        Ok(Self {
            scope: NamespaceScope { tenant, namespace },
            bep,
            security_domain,
            purpose,
            key_version,
            key_id,
            suite_code,
            suite_version,
            wrap_alg,
        })
    }

    /// Tenant and namespace.
    pub const fn scope(&self) -> &NamespaceScope {
        &self.scope
    }
    /// The bucket encryption profile.
    pub const fn bep(&self) -> BucketEncryptionProfileId {
        self.bep
    }
    /// The security domain (`None` = all-zero bytes).
    pub const fn security_domain(&self) -> Option<SecurityDomainId> {
        self.security_domain
    }
    /// The purpose.
    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }
    /// The wrapping key's version.
    pub const fn key_version(&self) -> KeyVersion {
        self.key_version
    }
    /// The wrapping key.
    pub const fn key_id(&self) -> KeyId {
        self.key_id
    }
    /// The record encryption suite code.
    pub const fn suite_code(&self) -> u16 {
        self.suite_code
    }
    /// The record encryption suite version.
    pub const fn suite_version(&self) -> u16 {
        self.suite_version
    }
    /// The wrap algorithm.
    pub const fn wrap_alg(&self) -> WrapAlg {
        self.wrap_alg
    }
}

/// The §3.4 `Security domain` column (0.4): `required` purposes carry a non-zero domain, the namespace-wide (`absent`)
/// purposes carry all-zero; the other case is refused in both directions.
const fn check_domain(
    purpose: KeyPurpose,
    security_domain: Option<SecurityDomainId>,
) -> Result<(), WrapContextError> {
    // SEAM-15 INV-KEY-14: the domain is bound exactly when the purpose has one, so the bytes never bind less.
    match (purpose.is_namespace_wide(), security_domain.is_some()) {
        (false, false) => Err(WrapContextError::SecurityDomainRequired),
        (true, true) => Err(WrapContextError::SecurityDomainForbidden),
        _ => Ok(()),
    }
}

/// SEAM-15 INV-KEY-14: the suite is bound, and an envelope exists only for an encrypted record: `none` and `0x0000`
/// are refused (SEAM-02 §3.11, INV-DM-14).
const fn check_suite(suite_code: u16) -> Result<(), WrapContextError> {
    match suite_code {
        SUITE_INVALID => Err(WrapContextError::SuiteInvalid),
        SUITE_NONE => Err(WrapContextError::SuiteNone),
        _ => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wrapped_lengths_follow_the_registry() {
        assert_eq!(WrapAlg::Aes256KwpCtxV1.wrapped_len(), 40);
        assert_eq!(WrapAlg::Aes256GcmWrapV1.wrapped_len(), 60);
        assert_eq!(WrapAlg::from_code(0x0001), Ok(WrapAlg::Aes256KwpCtxV1));
        assert_eq!(WrapAlg::from_code(0x0004), Err(WrapAlgError::Unknown(4)));
    }
}
