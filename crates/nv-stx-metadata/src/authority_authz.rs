//! S4.7 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026): the NamespaceRoleBinding `0x43` key and its `Record`
//! impl. [`NamespaceRoleBindingKey`]: `ns header ‖ 43 ‖ binding_id`, under the scope's own namespace like every
//! namespace key. The body names its own key (R9, `Record::self_key`), so a body is never released under another
//! binding's key.
//!
//! The administrative RoleBinding `0x06` key comes with its read scope (`ScopePurpose::RoleBindingRead`, the owner's
//! ruling), which no caller needs yet: the namespace read runs inside the existing `ReadPolicyState` snapshot.

use nv_stx_types::NamespaceScope;
use nv_stx_types::id::RoleBindingId;

// `read_set_key!` names RecordKey, NamespaceKey, MetadataScope and NamespaceScope unqualified
use super::{
    Body, DomainClass, KeyBuf, MdError, MetadataScope, NamespaceKey, ReadSetKey, Record, RecordKey,
    ScanKey, bodies, check_schema_version,
};
use crate::error::MdCodecError;
use crate::records::role_binding::{
    self as rb, FAMILY_NAMESPACE_ROLE_BINDING, NamespaceRoleBinding,
};

fn binding_id(b: &[u8]) -> Result<RoleBindingId, MdError> {
    let id: [u8; 16] = b
        .try_into()
        .map_err(|_| MdCodecError::ValueMalformed("binding_id is not 16 bytes"))?;
    Ok(RoleBindingId::from_bytes(id)
        .map_err(|_| MdCodecError::ValueMalformed("binding_id is not a RoleBindingId"))?)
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
