//! The infrastructure ServiceAssignment `0x0E` body (S4.21 task 5, slice 5a): one row per (namespace, role, member),
//! keyed `(tenant_id, namespace_id, role:u16, member_id)` (SEAM-03 §3.4.5), saying that the member (a SEAM-11 node,
//! its 16-byte NodeId) holds the role for that namespace. The adapter's acceptance rule (§3.16) reads it: an lb member
//! (role `ingress`) is served a namespace's `AppendMeterCheckpoint` only while it holds an ACTIVE row for it.
//!
//! - **Key**: the role is the SEAM-11 §3.8 [`DeploymentRole`] `u8` code, widened to `u16` in the key (the
//!   key-layout row's width); 0, a code above 255 and every unlisted code are refused (SEAM-11 INV-TOP-51). Every ID is
//!   16 bytes and non-zero.
//! - **Body**: `{revision ≥ 1, state ACTIVE=1 | DRAINING=2}` (0 and other codes refused). The value header's
//!   `record_revision` equals `revision`: the writer's compare-and-set counts both together.
//!
//! Access: CP-019's `infra_assign::put_service_assignment` writes it (one transaction, revision CAS) and its
//! `RecordAcceptance` reads it by a bounded prefix scan of the family. The body has no `Record` impl, so no tenant or
//! namespace `MetadataScope` reaches the family (as MemberLease `0x21`). Encoding and decoding go through
//! [`encode_service_assignment`] / [`decode_service_assignment`]: the §3.5 header (infrastructure domain, no owner
//! stamp), then [`super::publication::decode_body`] (wire decode, R4, [`Body::check`]).
//!
//! Pilot status: `0x0343` is this pilot's allocation in MD's `0x03xx` range (checked free against main and every open
//! `origin/PR/*` branch, 17 November 2026: `0x0340` IngressGroup is on main, `0x0341`/`0x0342` on open heads). The
//! §3.6.11 row and the generated `key-layout.v1.toml` `schemas` entry follow in the daily docs PR (the entry is carried
//! ahead of the document by `md_registry.py`'s `PENDING_BODIES`); until then
//! `schemas/records/md/service-assignment.v1.proto` and this file define the bytes.

use nv_stx_types::id::{NamespaceId, NodeId, TenantId};
use nv_stx_types::{DeploymentRole, NamespaceScope};

use super::publication::{Body, bad, decode_body, encode_body};
use crate::error::MdCodecError;
use crate::key::{DomainClass, KeyBuf, KeyHeader, read_header};
use crate::value::{ValueHeader, ValueProtection, decode_value, encode_value};

/// The infrastructure family tag of ServiceAssignment.
pub const FAMILY_SERVICE_ASSIGNMENT: u8 = 0x0E;
/// `schema_id` of [`ServiceAssignment`] (pilot allocation, see the module note).
pub const SERVICE_ASSIGNMENT_SCHEMA_ID: u16 = 0x0343;
/// `schema_version` of [`ServiceAssignment`].
pub const SERVICE_ASSIGNMENT_SCHEMA_VERSION: u16 = 1;

/// The state of one assignment row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum AssignmentState {
    /// The member serves the namespace in this role.
    Active = 1,
    /// The member is leaving the namespace: it is not served new work (the acceptance rule counts only `Active`).
    Draining = 2,
}

impl AssignmentState {
    /// The state of wire code `code`; `None` for 0 and every unlisted code.
    #[must_use]
    pub const fn from_code(code: u32) -> Option<Self> {
        match code {
            1 => Some(Self::Active),
            2 => Some(Self::Draining),
            _ => None,
        }
    }

    /// The wire code.
    #[must_use]
    pub const fn code(self) -> u32 {
        self as u32
    }
}

/// The ServiceAssignment body v1 (pilot `0x0343`).
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct ServiceAssignment {
    /// The row's revision, ≥ 1: 1 when created, + 1 per write.
    #[prost(uint64, tag = "1")]
    pub revision: u64,
    /// [`AssignmentState`] code: 1 ACTIVE, 2 DRAINING.
    #[prost(uint32, tag = "2")]
    pub state: u32,
}

impl ServiceAssignment {
    /// The row's state (`check` has refused every other code).
    #[must_use]
    pub fn state(&self) -> Option<AssignmentState> {
        AssignmentState::from_code(self.state)
    }
}

impl Body for ServiceAssignment {
    const SCHEMA_ID: u16 = SERVICE_ASSIGNMENT_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        if self.revision == 0 {
            return Err(bad("revision is 0"));
        }
        if AssignmentState::from_code(self.state).is_none() {
            return Err(bad("state is not ACTIVE or DRAINING"));
        }
        Ok(())
    }
}

/// The identity a ServiceAssignment row is stored under: its namespace (tenant and namespace from the key), the role
/// and the member node.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceAssignmentKey {
    /// The namespace the member is assigned to.
    pub scope: NamespaceScope,
    /// The role it holds there.
    pub role: DeploymentRole,
    /// The member's node.
    pub member: NodeId,
}

impl ServiceAssignmentKey {
    /// The key `<infrastructure> 0E <tenant_id> <namespace_id> <role:u16> <member_id>`.
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` from the key codec.
    pub fn encode(&self) -> Result<Vec<u8>, MdCodecError> {
        let mut k = KeyBuf::infrastructure(FAMILY_SERVICE_ASSIGNMENT);
        k.id(self.scope.tenant.as_bytes())?
            .id(self.scope.namespace.as_bytes())?;
        k.u16(u16::from(self.role.code()))
            .id(self.member.as_bytes())?;
        k.finish()
    }

    /// The key's identity, checked: the family, every ID non-zero, the role a listed SEAM-11 code, no trailing byte.
    ///
    /// # Errors
    /// `MD_VALUE_MALFORMED` for a key outside the family or a refused component.
    pub fn decode(key: &[u8]) -> Result<Self, MdCodecError> {
        let (kh, mut r) = read_header(key)?;
        check_family(&kh)?;
        let tenant = r.id()?;
        let namespace = r.id()?;
        let role = r.u16()?;
        let member = r.id()?;
        r.finish()?;
        // SEAM-11 INV-TOP-51: the key's role is a listed u8 code, widened; anything else is refused, never mapped
        let role = u8::try_from(role)
            .ok()
            .and_then(|c| DeploymentRole::from_code(c).ok())
            .ok_or(bad("a ServiceAssignment key with an unknown role"))?;
        let ids = (
            TenantId::from_bytes(tenant),
            NamespaceId::from_bytes(namespace),
            NodeId::from_bytes(member),
        );
        let (Ok(tenant), Ok(namespace), Ok(member)) = ids else {
            return Err(bad("a ServiceAssignment key with a zero id"));
        };
        Ok(Self {
            scope: NamespaceScope { tenant, namespace },
            role,
            member,
        })
    }
}

fn check_family(kh: &KeyHeader) -> Result<(), MdCodecError> {
    if kh.domain != DomainClass::Infrastructure || kh.family != FAMILY_SERVICE_ASSIGNMENT {
        return Err(bad("a key outside the ServiceAssignment family"));
    }
    Ok(())
}

/// The family's key prefix `<infrastructure> 0E`: every ServiceAssignment key starts with it and no other key does.
#[must_use]
pub fn service_assignment_prefix() -> Vec<u8> {
    KeyBuf::infrastructure(FAMILY_SERVICE_ASSIGNMENT)
        .as_bytes()
        .to_vec()
}

/// The stored value of `body` at `key`: the §3.5 header (infrastructure domain, no owner stamp, no protection, no
/// flags, `record_revision` = `body.revision`) and the checked body.
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a key outside the family or a body that breaks a rule.
pub fn encode_service_assignment(
    key: &[u8],
    body: &ServiceAssignment,
) -> Result<Vec<u8>, MdCodecError> {
    let (kh, _) = read_header(key)?;
    check_family(&kh)?;
    ServiceAssignmentKey::decode(key)?;
    let h = ValueHeader {
        domain: DomainClass::Infrastructure,
        family: FAMILY_SERVICE_ASSIGNMENT,
        protection: ValueProtection::None,
        schema_id: SERVICE_ASSIGNMENT_SCHEMA_ID,
        schema_version: SERVICE_ASSIGNMENT_SCHEMA_VERSION,
        flags: 0,
        owner_tenant: [0; 16],
        owner_namespace: [0; 16],
        record_revision: body.revision,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    encode_value(&kh, &h, &encode_body(body)?)
}

/// The key's identity and the body of the stored `bytes` at `key` (header, schema, version, protection and flags
/// checked, then the body rules, then `record_revision` = `revision`).
///
/// # Errors
/// `MD_VALUE_MALFORMED`.
pub fn decode_service_assignment(
    key: &[u8],
    bytes: &[u8],
) -> Result<(ServiceAssignmentKey, ServiceAssignment), MdCodecError> {
    let id = ServiceAssignmentKey::decode(key)?;
    let (kh, _) = read_header(key)?;
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != SERVICE_ASSIGNMENT_SCHEMA_ID
        || v.header.schema_version != SERVICE_ASSIGNMENT_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad(
            "a service assignment with another schema, protection or flags",
        ));
    }
    let body: ServiceAssignment = decode_body(&v.body)?;
    // SEAM-03 INV-MD-16: the row's revision is the one its compare-and-set wrote, in the header and the body alike
    if body.revision != v.header.record_revision {
        return Err(bad("revision differs from the record revision"));
    }
    Ok((id, body))
}

#[cfg(test)]
#[path = "service_assignment_tests.rs"]
mod tests;
