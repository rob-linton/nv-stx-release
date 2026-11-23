//! S4.20 P1b-1 (SEAM-03 owner nv-stx5's ruling B1-B4 of 18 November 2026): the generic record of a provider-owned
//! administrative family, written only under a `ProviderOwnedRecords` scope (purpose 47).
//!
//! MD names no provider's logic here: the key is the whole encoded key the provider sent, checked against the family
//! registry and the scope; the body is the provider's bytes, which the caller (storage) has already decoded with the
//! family's typed codec and the exact registered `schema_id` before it builds a [`ProviderOwnedBody`]. Which families
//! and which `schema_id`s exist is the caller's static table: the const parameters name one row of it.
//!
//! - [`ProviderOwnedKey::encode`] answers only under a `ProviderOwnedRecords` scope whose table row lists the family:
//!   the key must validate against the registry (INV-MD-06), be administrative under the scope's own tenant header,
//!   name the record's family, and its `namespace_id` component must be the scope's own namespace (B3). (S4.20 P3
//!   prerequisite) A family whose tuple names no namespace is scoped by the registry ([`owned_key_scope`]): a tenant
//!   one's key under the scope's own tenant header, a system one's (SEAM-25 §3.24 `scope = "system"`) under the system
//!   header `01 20 00`. Every other key is `MD_SCOPE_VIOLATION`, before the store is asked.
//! - The value header the store writes is its own (owner = the scope's tenant, namespace zero, as every tenant
//!   administrative value; all-zero for a system-scope family's; INV-MD-05), with `SCHEMA_ID` and `schema_version` 1.

use nv_stx_errors::{NvStxError, md};

use crate::authority::{
    MdError, MetadataScope, OwnedKeyScope, Record, RecordKey, ScopePurpose, owned_key_scope,
};
use crate::families::{tuple_id, validate_key};
use crate::key::{AdminScope, DomainClass};

/// `schema_version` of every provider-owned body v1.
pub const PROVIDER_OWNED_SCHEMA_VERSION: u16 = 1;

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// The key of one provider-owned row of administrative family `FAMILY`: the whole encoded key, as sent.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderOwnedKey<const FAMILY: u8> {
    key: Vec<u8>,
}

impl<const FAMILY: u8> ProviderOwnedKey<FAMILY> {
    /// The key `key` (checked only when it is encoded under a scope).
    #[must_use]
    pub fn new(key: Vec<u8>) -> Self {
        Self { key }
    }
}

impl<const FAMILY: u8> RecordKey for ProviderOwnedKey<FAMILY> {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (nv-stx5's B1, B2) only a ProviderOwnedRecords scope whose table row lists the family
        let (Some(tenant), Some(namespace)) = (scope.tenant_id(), scope.namespace_id()) else {
            return Err(violation());
        };
        // (S4.20 P1b-3a, nv-stx5's C2) and a ProviderOwnedRead scope whose (provider, origin) row lists it
        let owned = matches!(
            scope.purpose(),
            ScopePurpose::ProviderOwnedRecords | ScopePurpose::ProviderOwnedRead
        );
        if !owned || !scope.owned_families().contains(&FAMILY) {
            return Err(violation());
        }
        // SEAM-03 INV-MD-06: the bytes are parsed against the registry, never ad hoc
        let (h, f) = validate_key(&self.key)?;
        let own_family =
            h.domain == DomainClass::Administrative && h.family == FAMILY && f.tag == FAMILY;
        let own_tenant = h.admin_scope == Some(AdminScope::Tenant(*tenant.as_bytes()));
        // SEAM-03 INV-MD-02: (nv-stx5's B3) the row's namespace is the scope's own, never another of the tenant's;
        // (S4.20 P3 prerequisite) a tenant-scope family's row is under the scope's own tenant, a system-scope family's
        // under the system header, as the registry scopes the family
        let own_scope = match owned_key_scope(FAMILY) {
            Some(OwnedKeyScope::Namespace(_)) => {
                own_tenant && tuple_id(&self.key, "namespace_id")? == Some(*namespace.as_bytes())
            }
            Some(OwnedKeyScope::Tenant) => own_tenant,
            Some(OwnedKeyScope::System) => h.admin_scope == Some(AdminScope::System),
            None => false,
        };
        if !own_family || !own_scope {
            return Err(violation());
        }
        Ok(self.key.clone())
    }
}

impl<const FAMILY: u8> ProviderOwnedKey<FAMILY> {
    /// The whole encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.key
    }
}

impl<const FAMILY: u8> crate::authority::ScanKey for ProviderOwnedKey<FAMILY> {
    const FAMILY: u8 = FAMILY;
    fn decode_tail(_r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        // the key is kept whole: only `decode_under` parses one, against the registry and the scope
        Err(crate::error::MdCodecError::KeyMalformed("a provider-owned key is parsed whole").into())
    }
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-06: (S4.20 P1b-3a) a key read back is parsed against the registry and is the scope's own,
        // exactly as one sent for a point read
        let k = Self::new(key.to_vec());
        if k.encode(scope)? != key {
            return Err(violation());
        }
        Ok(k)
    }
}

/// One provider-owned body of administrative family `FAMILY` and registered body `SCHEMA_ID`, version 1: the bytes the
/// caller's typed codec decoded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProviderOwnedBody<const FAMILY: u8, const SCHEMA_ID: u16> {
    body: Vec<u8>,
}

impl<const FAMILY: u8, const SCHEMA_ID: u16> ProviderOwnedBody<FAMILY, SCHEMA_ID> {
    /// The body `body`, which the caller decoded with the family's typed codec.
    #[must_use]
    pub fn new(body: Vec<u8>) -> Self {
        Self { body }
    }

    /// The body bytes.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.body
    }
}

impl<const FAMILY: u8, const SCHEMA_ID: u16> Record for ProviderOwnedBody<FAMILY, SCHEMA_ID> {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY;
    const SCHEMA_ID: u16 = SCHEMA_ID;
    const SCHEMA_VERSION: u16 = PROVIDER_OWNED_SCHEMA_VERSION;
    type Key = ProviderOwnedKey<FAMILY>;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&self.body);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        crate::authority::check_schema_version(schema_version, PROVIDER_OWNED_SCHEMA_VERSION)?;
        Ok(Self {
            body: body.to_vec(),
        })
    }
}

#[cfg(test)]
#[path = "provider_owned_tests.rs"]
mod tests;
