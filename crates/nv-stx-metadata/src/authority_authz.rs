//! S4.7 (WP-D3-07; SEAM-03 owner's ruling of 14 November 2026): the NamespaceRoleBinding `0x43` key and its `Record`
//! impl. [`NamespaceRoleBindingKey`]: `ns header ‖ 43 ‖ binding_id`, under the scope's own namespace like every
//! namespace key. The body names its own key (R9, `Record::self_key`), so a body is never released under another
//! binding's key.
//!
//! (S5.8 slice 1; the owner's ruling of 15 November 2026, item 4) The administrative RoleBinding `0x06` key of the
//! System scope, [`RoleBindingKey`], comes with its read scope (`ScopePurpose::RoleBindingRead`): only that scope
//! builds it, by point get or as the one bounded range of the System rows; a tenant's `0x06` rows have no key here.

use nv_stx_types::NamespaceScope;
use nv_stx_types::id::RoleBindingId;

// `read_set_key!` names RecordKey, NamespaceKey, MetadataScope and NamespaceScope unqualified
use super::{
    Body, DomainClass, KeyBuf, MdError, MetadataScope, NamespaceKey, ReadSetKey, Record, RecordKey,
    ScanKey, bodies, check_schema_version,
};
use crate::error::MdCodecError;
use crate::key::{AdminScope, read_header};
use crate::records::role_binding::{
    self as rb, FAMILY_NAMESPACE_ROLE_BINDING, NamespaceRoleBinding, RoleBinding,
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

/// Whether `scope` is a `RoleBindingRead` scope: administrative System scope, no tenant, no namespace (S5.8 slice 1).
fn role_binding_read_scope(scope: &MetadataScope) -> bool {
    super::cluster_admin_of(scope, &[super::ScopePurpose::RoleBindingRead])
        // SEAM-03 INV-MD-02: (S4.2-B) a tenant target's LimitsAdmin scope reads the System rows for its role check
        // (SEAM-21 INV-ADM-19), never its own tenant's 0x06 rows: the key and range stay the System header's
        || crate::admin_audit::is_tenant_limits_admin(scope)
        // SEAM-03 INV-MD-02: (S4.2-C) the System grant's scope reads the System rows and inserts its one new binding,
        // under the System header only
        || crate::admin_audit::is_system_role_binding_admin(scope)
        // SEAM-03 INV-MD-02: (S3.6 slice 1a) the TenantCreate scope reads the System rows for its super-admin decision
        // (family_admitted keeps them read-only), under the System header only, never its new tenant's
        || crate::admin_audit::created_tenant(scope).is_some()
        // SEAM-03 INV-MD-02: (S3.6 slice 1b) and the NamespaceCreate scope, likewise read-only, under the System header
        || crate::admin_audit::created_namespace(scope).is_some()
        // SEAM-03 INV-MD-02: (S4.10 P2 (b)) and the CredentialResetIssue scope, read-only, under the System header
        || crate::admin_audit::reset_issuer(scope).is_some()
}

/// Administrative RoleBinding `0x06` key (§3.4.6) of the System scope: `01 20 00 06 ‖ binding_id`. (S5.8 slice 1;
/// nv-stx5's SEAM-03 ruling of 15 November 2026, item 4) Only a `RoleBindingRead` scope builds it, and only under the
/// system header: a tenant's `0x06` rows are not reachable through this type, by key or by range.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoleBindingKey {
    pub binding: RoleBindingId,
}

impl RecordKey for RoleBindingKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (item 4 (b)) the System scope's rows only, and only under the read scope; (S5.8 slice 2,
        // nv-stx7's binding-lock ruling) or exactly the one binding an IngressGroupsWrite scope's grant decided on
        let write_binding = scope.purpose == super::ScopePurpose::IngressGroupsWrite
            && scope
                .ingress_write()
                .is_some_and(|f| f.binding == self.binding);
        // SEAM-03 INV-MD-02: (SEAM-06 §3.15.5, XO ruling M1) or exactly the one binding a TimePolicyWrite scope's grant
        // decided on, the 0x06 CP-019's change transaction locks
        let time_policy_binding = scope
            .time_policy_write()
            .is_some_and(|f| f.binding == self.binding);
        // SEAM-03 INV-MD-02: (S3.6 slice 2, the M2 re-check) or exactly the one System binding a grant-built tenant-user
        // PrincipalAdmin scope's allow decided on; the S3 CreatePrincipal scope (no allow) names none
        let tenant_user_binding = scope.purpose == super::ScopePurpose::PrincipalAdmin
            && scope
                .tenant_user_allow()
                .is_some_and(|f| f.binding == self.binding);
        if !role_binding_read_scope(scope)
            && !write_binding
            && !time_policy_binding
            && !tenant_user_binding
        {
            return Err(
                nv_stx_errors::NvStxError::builder(nv_stx_errors::md::MD_SCOPE_VIOLATION).build(),
            );
        }
        let mut k = KeyBuf::administrative(AdminScope::System, rb::FAMILY_ROLE_BINDING)?;
        k.id(self.binding.as_bytes())?;
        Ok(k.finish()?)
    }
}

impl ScanKey for RoleBindingKey {
    const FAMILY: u8 = rb::FAMILY_ROLE_BINDING;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        Ok(Self {
            binding: RoleBindingId::from_bytes(r.id()?)
                .map_err(|_| MdCodecError::KeyMalformed("binding_id is zero"))?,
        })
    }
    // SEAM-03 INV-MD-07: a scanned key is parsed only after its header is proven to be the System scope's 0x06 header,
    // under the read scope (the default `decode_under` reads namespace headers only)
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let (h, mut r) = read_header(key)?;
        if !role_binding_read_scope(scope)
            || h.domain != DomainClass::Administrative
            || h.admin_scope != Some(AdminScope::System)
            || h.family != rb::FAMILY_ROLE_BINDING
            || h.record_family != rb::FAMILY_ROLE_BINDING
        {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the System RoleBinding header",
            )
            .into());
        }
        let k = Self::decode_tail(&mut r)?;
        r.finish()?;
        Ok(k)
    }
}

impl Record for RoleBinding {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = rb::FAMILY_ROLE_BINDING;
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
    // SEAM-03 INV-MD-38: R9, a binding is read only under its own binding_id
    fn self_key(&self) -> Result<Option<RoleBindingKey>, MdError> {
        Ok(Some(RoleBindingKey {
            binding: binding_id(&self.binding_id)?,
        }))
    }
    // SEAM-03 INV-MD-05: a binding is read only under the administrative scope its own scope names (a Tenant-scope
    // binding is never released under the System header)
    fn owns_key(&self, key: &[u8]) -> Result<bool, MdError> {
        let (h, _) = read_header(key)?;
        Ok(h.admin_scope == Some(rb::admin_scope_of(self)?))
    }
}
