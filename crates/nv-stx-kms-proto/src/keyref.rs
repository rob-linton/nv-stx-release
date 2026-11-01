//! `KeyRef v1`: the canonical, non-secret reference to one key version (SEAM-15 §3.3). It is stored in metadata
//! (`key_ref` in SEAM-03's RecordDirectory), audit and management responses, and carried in KMS lease records
//! (SEAM-22 `LeaseRecord.key`).
//!
//! Fixed 96 bytes, big-endian, a SEAM-02 DM-CBE struct (code `0x1501`, schema version 1):
//!
//! | Off | Size | Field |
//! |---|---|---|
//! | 0 | 2 | `struct_code` = `0x1501` |
//! | 2 | 2 | `schema_version` = 1 |
//! | 4 | 16 | `authority_id` (`KeyAuthorityId`, non-zero) |
//! | 20 | 16 | `tenant_id` (non-zero) |
//! | 36 | 16 | `namespace_id` (non-zero) |
//! | 52 | 16 | `security_domain_id`: all-zero exactly for namespace-wide purposes |
//! | 68 | 2 | `purpose` (§3.4 registry) |
//! | 70 | 2 | `reserved` = 0 |
//! | 72 | 16 | `key_id` (`KeyId`, non-zero) |
//! | 88 | 8 | `key_version` (≥ 1) |
//!
//! [ARCH] Every key handle carries verified tenant and namespace ownership, and missing or inconsistent ownership is
//! rejected (MVP §6 L413, SEAM-15 §3.3).

use std::fmt;

use nv_stx_types::canon::{Cbe, Reader, Writer};
use nv_stx_types::error::DomainError;
use nv_stx_types::id::{KeyAuthorityId, KeyId, NamespaceId, SecurityDomainId, TenantId};
use nv_stx_types::scope::NamespaceScope;

use crate::registry::{KeyPurpose, PurposeError};

/// DM-CBE struct code of `KeyRef v1` (SEAM-02 §3.16a registry, SEAM-15 block `0x15xx`).
pub const KEYREF_STRUCT_CODE: u16 = 0x1501;
/// The only schema version this build reads or writes.
pub const KEYREF_SCHEMA_VERSION: u16 = 1;
/// Encoded length.
pub const KEYREF_LEN: usize = 96;

/// A key version: starts at 1, strictly increasing per `KeyId`, never reused (SEAM-15 §3.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct KeyVersion(u64);

impl KeyVersion {
    /// A version; 0 is refused.
    ///
    /// # Errors
    /// `ZeroVersion` for 0.
    pub const fn new(v: u64) -> Result<Self, KeyRefError> {
        if v == 0 {
            return Err(KeyRefError::ZeroVersion);
        }
        Ok(Self(v))
    }

    /// The numeric value.
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// The namespace, optional security domain and purpose a key belongs to (SEAM-15 §3.9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyDomain {
    scope: NamespaceScope,
    security_domain: Option<SecurityDomainId>,
    purpose: KeyPurpose,
}

impl KeyDomain {
    /// A domain. A namespace-wide purpose takes no security domain; every other purpose takes exactly one.
    ///
    /// # Errors
    /// `SecurityDomainForbidden` or `SecurityDomainRequired`.
    pub fn new(
        scope: NamespaceScope,
        security_domain: Option<SecurityDomainId>,
        purpose: KeyPurpose,
    ) -> Result<Self, KeyRefError> {
        match (purpose.is_namespace_wide(), security_domain.is_some()) {
            (true, true) => Err(KeyRefError::SecurityDomainForbidden),
            (false, false) => Err(KeyRefError::SecurityDomainRequired),
            _ => Ok(Self {
                scope,
                security_domain,
                purpose,
            }),
        }
    }

    /// Tenant and namespace.
    pub const fn scope(&self) -> &NamespaceScope {
        &self.scope
    }

    /// Security domain (`None` for namespace-wide purposes).
    pub const fn security_domain(&self) -> Option<SecurityDomainId> {
        self.security_domain
    }

    /// Purpose.
    pub const fn purpose(&self) -> KeyPurpose {
        self.purpose
    }
}

impl Cbe for KeyDomain {
    /// 50 bytes, no struct header (SEAM-15 §3.3 embedded forms, 0.6): tenant, namespace, security domain (all-zero
    /// when absent), purpose u16; the `KeyRef v1` bytes 20-69.
    fn encode(&self, w: &mut Writer) {
        self.scope.encode(w);
        w.raw(
            self.security_domain
                .as_ref()
                .map_or(&[0u8; 16], |sd| sd.as_bytes()),
        );
        self.purpose.encode(w);
    }
    // SEAM-15 INV-KEY-25: an unknown purpose and the security-domain column rule are refused, never defaulted.
    fn decode(r: &mut Reader<'_>) -> Result<Self, DomainError> {
        let scope = NamespaceScope::decode(r)?;
        let sd = r.array::<16>()?;
        let security_domain = if sd == [0u8; 16] {
            None
        } else {
            Some(SecurityDomainId::from_bytes(sd).map_err(|_| DomainError::InvalidId)?)
        };
        let purpose = KeyPurpose::decode(r)?;
        Self::new(scope, security_domain, purpose).map_err(|_| DomainError::MalformedEncoding)
    }
}

/// `KeyRef v1` (SEAM-15 §3.3).
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct KeyRef {
    authority: KeyAuthorityId,
    domain: KeyDomain,
    key_id: KeyId,
    version: KeyVersion,
}

/// Why `KeyRef v1` bytes are refused. One variant per §3.3 rule, so a refusal names the rule it broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum KeyRefError {
    /// Input is not exactly 96 bytes.
    Length(usize),
    /// `struct_code` is not `0x1501`.
    WrongStructCode(u16),
    /// `schema_version` is not 1.
    UnknownSchemaVersion(u16),
    /// `authority_id` is all-zero.
    ZeroAuthority,
    /// `tenant_id` is all-zero.
    ZeroTenant,
    /// `namespace_id` is all-zero.
    ZeroNamespace,
    /// `key_id` is all-zero.
    ZeroKeyId,
    /// The purpose code is refused by the §3.4 registry.
    Purpose(PurposeError),
    /// `reserved` is not 0.
    ReservedNonZero,
    /// `key_version` is 0.
    ZeroVersion,
    /// A purpose that is not namespace-wide has an all-zero `security_domain_id`.
    SecurityDomainRequired,
    /// A namespace-wide purpose has a non-zero `security_domain_id`.
    SecurityDomainForbidden,
}

impl fmt::Display for KeyRefError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeyRefError::Length(n) => write!(f, "KeyRef v1 is {KEYREF_LEN} bytes, got {n}"),
            KeyRefError::WrongStructCode(c) => {
                write!(f, "struct code {c:#06x} is not KeyRef v1 (0x1501)")
            }
            KeyRefError::UnknownSchemaVersion(v) => write!(f, "unknown KeyRef schema version {v}"),
            KeyRefError::ZeroAuthority => f.write_str("authority_id is all-zero"),
            KeyRefError::ZeroTenant => f.write_str("tenant_id is all-zero"),
            KeyRefError::ZeroNamespace => f.write_str("namespace_id is all-zero"),
            KeyRefError::ZeroKeyId => f.write_str("key_id is all-zero"),
            KeyRefError::Purpose(e) => write!(f, "purpose: {e}"),
            KeyRefError::ReservedNonZero => f.write_str("reserved field is not zero"),
            KeyRefError::ZeroVersion => f.write_str("key_version is 0"),
            KeyRefError::SecurityDomainRequired => {
                f.write_str("this purpose needs a security domain")
            }
            KeyRefError::SecurityDomainForbidden => {
                f.write_str("a namespace-wide purpose takes no security domain")
            }
        }
    }
}

impl std::error::Error for KeyRefError {}

impl KeyRef {
    /// A reference.
    pub const fn new(
        authority: KeyAuthorityId,
        domain: KeyDomain,
        key_id: KeyId,
        version: KeyVersion,
    ) -> Self {
        Self {
            authority,
            domain,
            key_id,
            version,
        }
    }

    /// The key authority.
    pub const fn authority(&self) -> &KeyAuthorityId {
        &self.authority
    }

    /// The domain (tenant, namespace, security domain, purpose).
    pub const fn domain(&self) -> &KeyDomain {
        &self.domain
    }

    /// The key lineage.
    pub const fn key_id(&self) -> &KeyId {
        &self.key_id
    }

    /// The version.
    pub const fn version(&self) -> KeyVersion {
        self.version
    }

    /// The canonical 96 bytes.
    pub fn to_bytes(&self) -> [u8; KEYREF_LEN] {
        let mut w = Writer::new();
        w.u16(KEYREF_STRUCT_CODE);
        w.u16(KEYREF_SCHEMA_VERSION);
        w.raw(self.authority.as_bytes());
        w.raw(self.domain.scope.tenant.as_bytes());
        w.raw(self.domain.scope.namespace.as_bytes());
        match &self.domain.security_domain {
            Some(sd) => w.raw(sd.as_bytes()),
            None => w.raw(&[0u8; 16]),
        }
        w.u16(self.domain.purpose.code());
        w.u16(0);
        w.raw(self.key_id.as_bytes());
        w.u64(self.version.get());
        let mut out = [0u8; KEYREF_LEN];
        // The writer emitted exactly the 96 bytes above (2+2+16·4+2+2+16+8). The length is compared because the crate
        // forbids panicking paths; should a future edit break the layout, the result stays all-zero, which every
        // decoder refuses (struct code 0), so it can never be read as a valid reference, and the round-trip tests
        // (`constructed_values_round_trip`, the golden vectors) fail.
        let bytes = w.into_bytes();
        if bytes.len() == KEYREF_LEN {
            out.copy_from_slice(&bytes);
        }
        out
    }

    /// Decodes and validates `KeyRef v1` bytes; every §3.3 rule is checked before a value is returned.
    ///
    /// # Errors
    /// The first broken rule, in field order.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyRefError> {
        if bytes.len() != KEYREF_LEN {
            return Err(KeyRefError::Length(bytes.len()));
        }
        let mut r = Reader::new(bytes);
        // The length check above makes every read below in bounds; a short read would still be an error.
        let short = |_| KeyRefError::Length(bytes.len());
        let code = r.u16().map_err(short)?;
        if code != KEYREF_STRUCT_CODE {
            return Err(KeyRefError::WrongStructCode(code));
        }
        let version = r.u16().map_err(short)?;
        // SEAM-15 INV-KEY-25: an unknown schema version is refused, never read as another one.
        if version != KEYREF_SCHEMA_VERSION {
            return Err(KeyRefError::UnknownSchemaVersion(version));
        }
        let authority = KeyAuthorityId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| KeyRefError::ZeroAuthority)?;
        let tenant =
            TenantId::from_bytes(r.array().map_err(short)?).map_err(|_| KeyRefError::ZeroTenant)?;
        let namespace = NamespaceId::from_bytes(r.array().map_err(short)?)
            .map_err(|_| KeyRefError::ZeroNamespace)?;
        let sd_bytes: [u8; 16] = r.array().map_err(short)?;
        let purpose_code = r.u16().map_err(short)?;
        // SEAM-15 INV-KEY-25: an unknown, test-only or unimplemented purpose is refused before any key is issued.
        let purpose = KeyPurpose::from_code(purpose_code).map_err(KeyRefError::Purpose)?;
        if r.u16().map_err(short)? != 0 {
            return Err(KeyRefError::ReservedNonZero);
        }
        let key_id =
            KeyId::from_bytes(r.array().map_err(short)?).map_err(|_| KeyRefError::ZeroKeyId)?;
        let key_version = KeyVersion::new(r.u64().map_err(short)?)?;
        r.finish().map_err(short)?;
        // An all-zero domain is `None` (SecurityDomainId never holds zero); KeyDomain::new applies the rule.
        let security_domain = SecurityDomainId::from_bytes(sd_bytes).ok();
        let domain = KeyDomain::new(
            NamespaceScope { tenant, namespace },
            security_domain,
            purpose,
        )?;
        Ok(Self::new(authority, domain, key_id, key_version))
    }

    /// Text form for logs and audit: `keyref:<authority>/<namespace>/<purpose-name>/<key_id>@<version>`. Never a
    /// metric label (SEAM-15 INV-KEY-27).
    pub fn to_text(&self) -> String {
        format!(
            "keyref:{}/{}/{}/{}@{}",
            self.authority,
            self.domain.scope.namespace,
            self.domain.purpose.name(),
            self.key_id,
            self.version.get()
        )
    }
}

impl fmt::Display for KeyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_text())
    }
}

impl fmt::Debug for KeyRef {
    /// The text form: a `KeyRef` holds no secret (§3.3).
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeyRef({})", self.to_text())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use nv_stx_types::canon::StructCode;

    #[test]
    fn struct_code_is_a_valid_seam_15_dm_cbe_code() {
        let c = StructCode::new(KEYREF_STRUCT_CODE).unwrap();
        assert_eq!(c.seam(), 15);
    }

    #[test]
    fn key_version_zero_refused() {
        assert_eq!(KeyVersion::new(0), Err(KeyRefError::ZeroVersion));
        assert_eq!(KeyVersion::new(1).unwrap().get(), 1);
    }
}
