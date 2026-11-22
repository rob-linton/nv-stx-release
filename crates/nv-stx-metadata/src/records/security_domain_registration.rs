//! SEAM-03 §3.6 (S4.10b2-1; nv-stx's SEAM-03 ruling of 22 November 2026, Q1): the SecurityDomainRegistration `0xC3`
//! body v1 (`schema_id` 0x0353, a pilot allocation in MD's `0x03xx` range), the hand-written prost mirror of
//! `schemas/records/md/security-domain-registration.v1.proto`. One record per (namespace, security domain), keyed
//! `security_domain:id128` under the namespace header: MD's own projection of a key-domain registration the KMS accepted
//! (op `0x0201`); SEAM-15 and SEAM-22 own the KMS state, not this record.
//!
//! Every field is required: an absent or zero field is `MD_VALUE_MALFORMED`, never defaulted (nv-stx's condition 1: the
//! key authority is never invented). The tenant and namespace are the value header's (INV-MD-05). Field 1 must equal the
//! key's security domain, which [`decode_registration`] and [`encode_registration`] check against the key they are
//! given, on every read and every write (nv-stx's condition 3). The suite is a record-encryption code, never `0x0000`
//! or `none` (`0x0201`), and its version is 1..=0xFFFF (condition 4). `registered_at_ms` is informational only: nothing
//! orders, expires or compares on it (condition 2), and [`SecurityDomainRegistration::same_registration`] ignores it.
//!
//! [`RegistrationForward`] is the inner body of the forwarded `metadata.security_domain_registration.record` dispatch
//! (the op body, the storage-signed assertion and the KMS K1 audit index), decoded by [`decode_forward`] with the same
//! one-encoding rule as a record body.

use super::namespace_security_profile::KeyAuthorityRefBody;
use super::publication::{Body, bad, decode_body, encode_body, id};
use crate::error::MdCodecError;
use nv_stx_types::ReprTag;
use nv_stx_types::id::{KmsMemberId, PrincipalId, SecurityDomainId};
use nv_stx_types::profile::KeyAuthorityRef;

/// `schema_id` of the SecurityDomainRegistration body (pilot allocation, nv-stx's Q1).
pub const SECURITY_DOMAIN_REGISTRATION_SCHEMA_ID: u16 = 0x0353;
/// `schema_version` of the SecurityDomainRegistration body.
pub const SECURITY_DOMAIN_REGISTRATION_SCHEMA_VERSION: u16 = 1;
/// The family tag (namespace domain).
pub const SECURITY_DOMAIN_REGISTRATION_FAMILY: u8 = 0xC3;
/// The encryption-family `none` code (SEAM-02 §3.11), never a registered suite.
pub const SUITE_NONE: u16 = 0x0201;
/// The largest relayed op body ([`RegistrationForward::op_body`]): a `RegisterSecurityDomainBody` is at most 46 bytes.
pub const MAX_OP_BODY: usize = 64;
/// The largest relayed assertion ([`RegistrationForward::assertion`]): SEAM-13's `ASSERTION_CAP`.
pub const MAX_ASSERTION: usize = 8192;

/// SecurityDomainRegistration body, family `0xC3`, keyed `(security_domain)`.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct SecurityDomainRegistration {
    /// SEAM-02 `SecurityDomainId`, 16 B, non-zero; equal to the key's.
    #[prost(bytes = "vec", tag = "1")]
    pub security_domain_id: Vec<u8>,
    /// The record-encryption suite code (`ReprTag.code`): an encryption-family code, never `0x0000`, `0x0200` or
    /// `none` (`0x0201`).
    #[prost(uint32, tag = "2")]
    pub suite_code: u32,
    /// Its version, 1..=0xFFFF.
    #[prost(uint32, tag = "3")]
    pub suite_version: u32,
    /// The key authority storage's own KMS client named for the namespace (authority, custody, transport); required.
    #[prost(message, optional, tag = "4")]
    pub key_authority: Option<KeyAuthorityRefBody>,
    /// The `KmsMemberId` that admitted storage's KMS session, 16 B, non-zero.
    #[prost(bytes = "vec", tag = "5")]
    pub kms_member_id: Vec<u8>,
    /// The verified assertion's principal (SEAM-02 `PrincipalId`), 16 B, non-zero.
    #[prost(bytes = "vec", tag = "6")]
    pub registered_by: Vec<u8>,
    /// Storage's trusted-time lower bound at the write, Unix ms, non-zero. Informational only.
    #[prost(uint64, tag = "7")]
    pub registered_at_ms: u64,
    /// 1 at insert; the base of any later compare-and-set.
    #[prost(uint64, tag = "8")]
    pub revision: u64,
}

/// The typed values of one registration, for [`SecurityDomainRegistration::new`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegistrationParts {
    pub security_domain: SecurityDomainId,
    pub suite: ReprTag,
    pub key_authority: KeyAuthorityRef,
    pub kms_member: KmsMemberId,
    pub registered_by: PrincipalId,
    pub registered_at_ms: u64,
}

/// The suite rule (nv-stx's condition 4): an encryption-family code other than `0x0200` and `none`, a version
/// 1..=0xFFFF.
fn suite_of(code: u32, version: u32) -> Result<ReprTag, MdCodecError> {
    let code = u16::try_from(code).map_err(|_| bad("suite_code is above 0xFFFF"))?;
    // SEAM-03 INV-MD-38: (nv-stx's condition 4) never 0x0000 or none, never another family's code
    if code >> 8 != 0x02 || code == 0x0200 || code == SUITE_NONE {
        return Err(bad(
            "suite_code is not a record-encryption suite (0x0000 and none refused)",
        ));
    }
    let version = u16::try_from(version).map_err(|_| bad("suite_version is above 0xFFFF"))?;
    if version == 0 {
        return Err(bad("suite_version is 0"));
    }
    Ok(ReprTag { code, version })
}

fn id16(b: &[u8], what: &'static str) -> Result<[u8; 16], MdCodecError> {
    id(b, what)?;
    b.try_into().map_err(|_| bad(what))
}

impl SecurityDomainRegistration {
    /// A revision-1 registration of `p`, every field written.
    #[must_use]
    pub fn new(p: &RegistrationParts) -> Self {
        Self {
            security_domain_id: p.security_domain.as_bytes().to_vec(),
            suite_code: u32::from(p.suite.code),
            suite_version: u32::from(p.suite.version),
            key_authority: Some(KeyAuthorityRefBody::of(&p.key_authority)),
            kms_member_id: p.kms_member.as_bytes().to_vec(),
            registered_by: p.registered_by.as_bytes().to_vec(),
            registered_at_ms: p.registered_at_ms,
            revision: 1,
        }
    }

    /// The security domain.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a zero or wrong-length ID.
    pub fn security_domain(&self) -> Result<SecurityDomainId, MdCodecError> {
        SecurityDomainId::from_bytes(id16(
            &self.security_domain_id,
            "security_domain_id is not a 16-byte non-zero id",
        )?)
        .map_err(|_| bad("security_domain_id is not a SecurityDomainId"))
    }

    /// The registered suite.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a suite the rule refuses.
    pub fn suite(&self) -> Result<ReprTag, MdCodecError> {
        suite_of(self.suite_code, self.suite_version)
    }

    /// The key authority.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for an absent or malformed key authority.
    pub fn key_authority_ref(&self) -> Result<KeyAuthorityRef, MdCodecError> {
        // SEAM-03 INV-MD-38: (nv-stx's condition 1) never invented or defaulted: absent is refused
        self.key_authority
            .as_ref()
            .ok_or_else(|| bad("key_authority is absent"))?
            .key_authority_ref()
    }

    /// The deciding KMS member.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a zero or wrong-length ID.
    pub fn kms_member(&self) -> Result<KmsMemberId, MdCodecError> {
        KmsMemberId::from_bytes(id16(
            &self.kms_member_id,
            "kms_member_id is not a 16-byte non-zero id",
        )?)
        .map_err(|_| bad("kms_member_id is not a KmsMemberId"))
    }

    /// The registering principal.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a zero or wrong-length ID.
    pub fn registered_by(&self) -> Result<PrincipalId, MdCodecError> {
        PrincipalId::from_bytes(id16(
            &self.registered_by,
            "registered_by is not a 16-byte non-zero id",
        )?)
        .map_err(|_| bad("registered_by is not a PrincipalId"))
    }

    /// Whether `other` registers the same thing: the same security domain and the same suite (code and version), and
    /// nothing else. The key authority, the KMS member, who registered, when, and the revision are not compared: the
    /// deciding member moves on a KMS leader change, so a legitimate retry differs in them.
    #[must_use]
    pub fn same_registration(&self, other: &Self) -> bool {
        // (nv-stx3's SEAM-17 ruling Q5 (b), 22 November 2026) IDENTICAL is the security domain and the suite only; the
        // kms_member_id and key authority are not compared (b2-1 review M1: a retry after a leader change is idempotent)
        // (nv-stx's SEAM-03 condition 2) registered_at_ms is informational: never compared
        self.security_domain_id == other.security_domain_id
            && self.suite_code == other.suite_code
            && self.suite_version == other.suite_version
    }
}

impl Body for SecurityDomainRegistration {
    const SCHEMA_ID: u16 = SECURITY_DOMAIN_REGISTRATION_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.security_domain()?;
        self.suite()?;
        self.key_authority_ref()?;
        self.kms_member()?;
        self.registered_by()?;
        if self.registered_at_ms == 0 {
            return Err(bad("registered_at_ms is 0"));
        }
        if self.revision == 0 {
            return Err(bad("revision is 0"));
        }
        Ok(())
    }
}

/// The body's field 1 against the key's security domain (nv-stx's condition 3).
fn key_matches(
    key_security_domain: SecurityDomainId,
    b: &SecurityDomainRegistration,
) -> Result<(), MdCodecError> {
    // SEAM-03 INV-MD-05: (nv-stx's condition 3) the body names the record its key names, on read and on write
    if b.security_domain()? != key_security_domain {
        return Err(bad("security_domain_id is not the key's security domain"));
    }
    Ok(())
}

/// Decodes the `0xC3` body stored under `key_security_domain`: [`decode_body`] (wire, R4, [`Body::check`]), then field
/// 1 against the key.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for bytes [`decode_body`] refuses or a body naming another security domain.
pub fn decode_registration(
    key_security_domain: SecurityDomainId,
    bytes: &[u8],
) -> Result<SecurityDomainRegistration, MdCodecError> {
    let b: SecurityDomainRegistration = decode_body(bytes)?;
    key_matches(key_security_domain, &b)?;
    Ok(b)
}

/// Encodes `b` for the key of `key_security_domain`: field 1 against the key, then [`encode_body`].
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a body naming another security domain or one [`Body::check`] refuses.
pub fn encode_registration(
    key_security_domain: SecurityDomainId,
    b: &SecurityDomainRegistration,
) -> Result<Vec<u8>, MdCodecError> {
    key_matches(key_security_domain, b)?;
    encode_body(b)
}

/// The inner body of a forwarded `metadata.security_domain_registration.record` (CP-023 sends it only after the KMS
/// answered `STATUS_OK` to op `0x0201`). Storage trusts none of it until it has verified the assertion and bound the op
/// body to it.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct RegistrationForward {
    /// The `RegisterSecurityDomainBody` bytes sent to the KMS, whose SHA-256 the assertion's `op_digest` binds.
    #[prost(bytes = "vec", tag = "1")]
    pub op_body: Vec<u8>,
    /// The storage-signed `KmsAdminAssertion` (COSE_Sign1) the KMS accepted.
    #[prost(bytes = "vec", tag = "2")]
    pub assertion: Vec<u8>,
    /// The KMS K1 audit index of the registration (`KmsAdminResult.audit_index`): recorded in the T1 audit row only.
    #[prost(uint64, tag = "3")]
    pub kms_audit_index: u64,
}

/// Decodes a [`RegistrationForward`]: one encoding only (an unknown field is refused, never stripped), both byte fields
/// present and inside their bounds.
///
/// # Errors
/// `MD_VALUE_MALFORMED` otherwise.
pub fn decode_forward(bytes: &[u8]) -> Result<RegistrationForward, MdCodecError> {
    let f = <RegistrationForward as prost::Message>::decode(bytes)
        .map_err(|_| bad("registration forward does not decode"))?;
    // SEAM-03 INV-MD-38: R4, one encoding per body; an unknown field is refused, never stripped
    if prost::Message::encode_to_vec(&f) != bytes {
        return Err(bad("registration forward is not in canonical form"));
    }
    if f.op_body.is_empty() || f.op_body.len() > MAX_OP_BODY {
        return Err(bad("registration forward op_body is absent or too long"));
    }
    if f.assertion.is_empty() || f.assertion.len() > MAX_ASSERTION {
        return Err(bad("registration forward assertion is absent or too long"));
    }
    Ok(f)
}

#[cfg(test)]
#[path = "security_domain_registration_tests.rs"]
mod tests;
