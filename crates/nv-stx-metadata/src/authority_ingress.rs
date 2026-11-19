//! S5.8 slice 1 (nv-stx5's SEAM-03 ruling of 15 November 2026, items 1 and 3): the infrastructure IngressGroup `0x0B`
//! key and its `Record` impl. [`IngressGroupKey`]: `<infrastructure> 0B ‖ group_id`, built only under an
//! `IngressGroups` scope. The body names its own key (R9, `Record::self_key`), so a body is never released under
//! another group's key.

use nv_stx_errors::{NvStxError, md};
use nv_stx_types::id::IngressGroupId;

use super::{Body, DomainClass, MdError, MetadataScope, Record, RecordKey, ScopePurpose, bodies};
use crate::error::MdCodecError;
use crate::records::ingress_group::{
    FAMILY_INGRESS_GROUP, INGRESS_GROUP_SCHEMA_VERSION, IngressGroup, ingress_group_key,
};

/// IngressGroup `0x0B` key (§3.4.5): `(group_id)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IngressGroupKey {
    pub group: IngressGroupId,
}

/// Whether `scope` is an `IngressGroups` scope (or, S5.8 slice 2, an `IngressGroupsWrite` scope): infrastructure
/// domain, no tenant, no namespace.
fn ingress_scope(scope: &MetadataScope) -> bool {
    matches!(
        scope.purpose,
        ScopePurpose::IngressGroups | ScopePurpose::IngressGroupsWrite
    ) && scope.domain == DomainClass::Infrastructure
        && scope.tenant.is_none()
        && scope.namespace.is_none()
}

impl RecordKey for IngressGroupKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (item 3 (a)) only the kernel-granted read scope names an ingress group's row; a namespace
        // or administrative scope never builds an infrastructure key
        if !ingress_scope(scope) {
            return Err(NvStxError::builder(md::MD_SCOPE_VIOLATION).build());
        }
        Ok(ingress_group_key(self.group.as_bytes())?)
    }
}

impl Record for IngressGroup {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_INGRESS_GROUP;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = INGRESS_GROUP_SCHEMA_VERSION;
    type Key = IngressGroupKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        super::check_schema_version(schema_version, INGRESS_GROUP_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a group is read only under its own group_id
    fn self_key(&self) -> Result<Option<IngressGroupKey>, MdError> {
        let id: [u8; 16] = self
            .group_id
            .as_slice()
            .try_into()
            .map_err(|_| MdCodecError::ValueMalformed("group_id is not 16 bytes"))?;
        let group = IngressGroupId::from_bytes(id)
            .map_err(|_| MdCodecError::ValueMalformed("group_id is not an IngressGroupId"))?;
        Ok(Some(IngressGroupKey { group }))
    }
}
