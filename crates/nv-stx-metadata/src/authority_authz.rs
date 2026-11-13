//! S4.7 S1 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026, items 1 and 2): the role-binding keys and their
//! `Record` impls, and the per-range cap of an `AuthzPolicyRead` scope.
//!
//! - [`RoleBindingKey`], administrative RoleBinding `0x06`: `01 20 00 06 ‖ binding_id` (system) or
//!   `01 20 01 ‖ tenant ‖ 06 ‖ binding_id` (a tenant). Only an `AuthzPolicyRead` scope builds one in S1, and only for the
//!   system or the scope's own tenant: the tenant is never the caller's choice (INV-MD-02).
//! - [`NamespaceRoleBindingKey`], NamespaceRoleBinding `0x43`: `ns header ‖ 43 ‖ binding_id`, under the scope's own
//!   namespace like every namespace key.
//!
//! Both bodies name their own key (R9, `Record::self_key`): a body is never released under another binding's key, and
//! an administrative body whose scope names another tenant than its key does not encode a key under the scope at all.

use nv_stx_errors::{NvStxError, md};
use nv_stx_types::NamespaceScope;
use nv_stx_types::id::{RoleBindingId, TenantId};

use super::{
    Body, DomainClass, KeyBuf, MdError, MetadataScope, NamespaceKey, ReadSetKey, Record, RecordKey,
    ScanKey, ScopePurpose, bodies, check_schema_version,
};
use crate::error::MdCodecError;
use crate::key::AdminScope;
use crate::records::role_binding::{
    self as rb, FAMILY_NAMESPACE_ROLE_BINDING, FAMILY_ROLE_BINDING, NamespaceRoleBinding,
    RoleBinding,
};

/// The most rows an `AuthzPolicyRead` scope reads from each of its three ranges (the SEAM-03 owner's ruling, item 2: a
/// hard cap per range). The reader asks for one row more; a range holding more is refused whole (503, never a partial
/// set), and the scope gate refuses a range read that asks for more or resumes a page ([`crate::scope_gate`]).
pub const AUTHZ_POLICY_READ_RANGE_CAP: u32 = 128;

/// Where an administrative RoleBinding `0x06` row lives: the system administrative scope, or one tenant's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AdminBindingScope {
    System,
    Tenant(TenantId),
}

/// RoleBinding `0x06` key (§3.4.6): `(binding_id)` under the system's or a tenant's administrative scope.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleBindingKey {
    pub scope: AdminBindingScope,
    pub binding: RoleBindingId,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn binding_id(b: &[u8]) -> Result<RoleBindingId, MdError> {
    let id: [u8; 16] = b
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed("binding_id is not 16 bytes"))?;
    Ok(RoleBindingId::from_bytes(id)
        .map_err(|_| MdCodecError::ValueMalformed("binding_id is not a RoleBindingId"))?)
}

impl RecordKey for RoleBindingKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.7 S1) only the policy-read scope names an administrative binding row, and only the
        // system's or the scope's own tenant's; another tenant's row cannot be named
        if scope.purpose != ScopePurpose::AuthzPolicyRead {
            return Err(violation());
        }
        let own = scope.ns_header()?.0;
        let admin = match self.scope {
            AdminBindingScope::System => AdminScope::System,
            AdminBindingScope::Tenant(t) if t == *own => AdminScope::Tenant(*t.as_bytes()),
            AdminBindingScope::Tenant(_) => return Err(violation()),
        };
        let mut k = KeyBuf::administrative(admin, FAMILY_ROLE_BINDING)?;
        k.id(self.binding.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl ScanKey for RoleBindingKey {
    const FAMILY: u8 = FAMILY_ROLE_BINDING;
    fn decode_tail(_r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        // the tuple alone does not say which administrative scope the row is in: `decode_under` reads the header
        Err(
            MdCodecError::KeyMalformed("an administrative binding key is parsed with its header")
                .into(),
        )
    }
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = crate::key::read_header(key)?;
        if h.domain != DomainClass::Administrative || h.family != FAMILY_ROLE_BINDING {
            return Err(MdCodecError::KeyMalformed("not a RoleBinding key").into());
        }
        let own = scope.ns_header()?.0;
        let at = match h.admin_scope {
            Some(AdminScope::System) => AdminBindingScope::System,
            Some(AdminScope::Tenant(t)) if &t == own.as_bytes() => AdminBindingScope::Tenant(*own),
            _ => {
                return Err(
                    MdCodecError::KeyMalformed("a RoleBinding key outside the scope").into(),
                );
            }
        };
        let id = r.id()?;
        r.finish()?;
        Ok(Self {
            scope: at,
            binding: RoleBindingId::from_bytes(id)
                .map_err(|_| MdCodecError::KeyMalformed("binding_id is zero"))?,
        })
    }
}

impl Record for RoleBinding {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_ROLE_BINDING;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = rb::ROLE_BINDING_SCHEMA_VERSION;
    type Key = RoleBindingKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, rb::ROLE_BINDING_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a binding is read only under its own binding_id and the administrative scope its own
    // scope names (a System binding under the system's, a Tenant binding under that tenant's)
    fn self_key(&self) -> Result<Option<RoleBindingKey>, MdError> {
        let scope = match rb::admin_scope_of(self)? {
            AdminScope::System => AdminBindingScope::System,
            AdminScope::Tenant(t) => AdminBindingScope::Tenant(
                TenantId::from_bytes(t)
                    .map_err(|_| MdCodecError::ValueMalformed("binding tenant_id is zero"))?,
            ),
        };
        Ok(Some(RoleBindingKey {
            scope,
            binding: binding_id(&self.binding_id)?,
        }))
    }
}

/// NamespaceRoleBinding `0x43` key (§3.4.4): `(binding_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct NamespaceRoleBindingKey {
    pub binding: RoleBindingId,
}

impl ReadSetKey for NamespaceRoleBindingKey {
    const FAMILY: u8 = FAMILY_NAMESPACE_ROLE_BINDING;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.id(self.binding.as_bytes())?;
        Ok(())
    }
}

read_set_key!(NamespaceRoleBindingKey);

impl ScanKey for NamespaceRoleBindingKey {
    const FAMILY: u8 = FAMILY_NAMESPACE_ROLE_BINDING;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Ok(Self {
            binding: RoleBindingId::from_bytes(r.id()?)
                .map_err(|_| MdCodecError::KeyMalformed("binding_id is zero"))?,
        })
    }
}

impl Record for NamespaceRoleBinding {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_NAMESPACE_ROLE_BINDING;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = rb::ROLE_BINDING_SCHEMA_VERSION;
    type Key = NamespaceRoleBindingKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, rb::ROLE_BINDING_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a binding is read only under its own binding_id
    fn self_key(&self) -> Result<Option<NamespaceRoleBindingKey>, MdError> {
        Ok(Some(NamespaceRoleBindingKey {
            binding: binding_id(&self.binding_id)?,
        }))
    }
}

#[cfg(test)]
#[path = "authority_authz_tests.rs"]
mod tests;
