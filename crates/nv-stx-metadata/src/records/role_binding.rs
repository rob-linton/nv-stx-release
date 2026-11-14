//! SEAM-03 §3.6 / SEAM-14 §3.9 (S4.7 slice S1, WP-D3-07; SEAM-03 owner's schema ruling of 14 November 2026, item 1):
//! the role-binding bodies, the hand-written prost mirror of `schemas/records/md/role-binding.v1.proto`.
//!
//! - [`RoleBinding`], administrative RoleBinding `0x06` (`schema_id` 0x0E02, v1): scope System (under the system
//!   administrative scope) or Tenant (under that tenant's).
//! - [`NamespaceRoleBinding`], namespace NamespaceRoleBinding `0x43` (0x0E01, v1): scope Namespace, Bucket or Prefix of
//!   the key's namespace.
//!
//! The IDs' high byte is SEAM-14's, the owner of the logical schema (SEAM-03 §3.6.11; the SEAM-03 owner nv-stx5's
//! re-allocation of 14 November 2026, replacing 0x0333/0x0334 before any row was written).
//!
//! Both are keyed `binding_id:id128`, and the body's `binding_id` is its key's (R9's rule, `Record::self_key`, and
//! [`decode_stored`]). Decoding and encoding use [`super::publication::decode_body`] / [`super::publication::encode_body`]:
//! wire decode, the canonical re-encode check (R4), then [`Body::check`] (R1, R2 and the bounds below); every refusal is
//! `MD_VALUE_MALFORMED`. The owner (tenant, namespace) is the §3.5 value header's, never a body field (INV-MD-05):
//! [`decode_stored`] checks the stamp against the key before any field is used, as CP-019's reader does.
//!
//! A body records a binding; it decides nothing. Whether a binding grants is `nv_stx_auth::rbac::effective_permission`'s
//! question, and group subjects grant nothing until group membership is read (SEAM-03 ruling item 3).

use prost::Message;

use super::publication::{Body, bad, decode_body, id};
use crate::error::MdCodecError;
use crate::key::{AdminScope, DomainClass, read_header};
use crate::value::{ValueProtection, decode_value};

/// `schema_id` of the administrative RoleBinding body (the SEAM-03 owner's allocation).
pub const ROLE_BINDING_SCHEMA_ID: u16 = 0x0E02;
/// `schema_id` of the NamespaceRoleBinding body.
pub const NAMESPACE_ROLE_BINDING_SCHEMA_ID: u16 = 0x0E01;
/// `schema_version` of both bodies.
pub const ROLE_BINDING_SCHEMA_VERSION: u16 = 1;
/// The administrative RoleBinding family tag (§3.4.6 `0x06`).
pub const FAMILY_ROLE_BINDING: u8 = 0x06;
/// The NamespaceRoleBinding family tag (§3.4.4 `0x43`).
pub const FAMILY_NAMESPACE_ROLE_BINDING: u8 = 0x43;
/// SEAM-14 §3.9: a binding carries at most 8 conditions.
pub const MAX_BINDING_CONDITIONS: usize = 8;
/// The bound on the conditions' encoded bytes, all together (each condition message's length summed). Every set of
/// distinct M1 conditions fits; eight conditions of the largest form (11 bytes each) do not, so the bytes stay bounded
/// whatever the count, and a later condition with a variable payload cannot grow a body past it.
pub const MAX_BINDING_CONDITION_BYTES: usize = 64;
/// The bound on a Prefix scope's prefix bytes (SEAM-02 folder prefix).
pub const MAX_BINDING_PREFIX: usize = 1024;
/// SEAM-14 §3.6: the highest authentication assurance level.
pub const MAX_ASSURANCE: u32 = 3;

/// A binding's state, as `role-binding.v1.proto` codes it. 0 is never written and never read as a default.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::prost::Enumeration)]
#[repr(i32)]
pub enum RoleBindingState {
    Invalid = 0,
    Active = 1,
    Revoked = 2,
}

/// The SEAM-14 §3.9 `ResourceScope` kinds a stored binding can carry (a `Node` binding lives in the host journal).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, ::prost::Enumeration)]
#[repr(i32)]
pub enum BindingScopeKind {
    Invalid = 0,
    System = 1,
    Tenant = 2,
    Namespace = 3,
    Bucket = 4,
    Prefix = 5,
}

/// A binding's scope: the kind and exactly the IDs that kind names.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BindingScope {
    #[prost(enumeration = "BindingScopeKind", tag = "1")]
    pub kind: i32,
    /// 16 B, exactly for Tenant, Namespace, Bucket and Prefix.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// 16 B, exactly for Namespace, Bucket and Prefix.
    #[prost(bytes = "vec", tag = "3")]
    pub namespace_id: Vec<u8>,
    /// 16 B, exactly for Bucket and Prefix.
    #[prost(bytes = "vec", tag = "4")]
    pub bucket_id: Vec<u8>,
    /// 1..=[`MAX_BINDING_PREFIX`] bytes, exactly for Prefix.
    #[prost(bytes = "vec", tag = "5")]
    pub prefix: Vec<u8>,
}

impl BindingScope {
    /// The scope's kind (`None` for 0 or an unknown code).
    #[must_use]
    pub fn scope_kind(&self) -> Option<BindingScopeKind> {
        match BindingScopeKind::try_from(self.kind) {
            Ok(BindingScopeKind::Invalid) | Err(_) => None,
            Ok(k) => Some(k),
        }
    }

    fn check(&self, allowed: &[BindingScopeKind]) -> Result<(), MdCodecError> {
        let kind = self
            .scope_kind()
            .filter(|k| allowed.contains(k))
            .ok_or(bad("binding scope kind is not one this family stores"))?;
        let (t, n, b, p) = match kind {
            BindingScopeKind::System => (false, false, false, false),
            BindingScopeKind::Tenant => (true, false, false, false),
            BindingScopeKind::Namespace => (true, true, false, false),
            BindingScopeKind::Bucket => (true, true, true, false),
            BindingScopeKind::Prefix => (true, true, true, true),
            BindingScopeKind::Invalid => return Err(bad("binding scope kind is 0")),
        };
        let named = |present: bool, v: &[u8], what| {
            if present {
                id(v, what)
            } else if v.is_empty() {
                Ok(())
            } else {
                Err(bad("binding scope names an ID its kind does not"))
            }
        };
        named(
            t,
            &self.tenant_id,
            "binding scope tenant_id is not a 16-byte non-zero id",
        )?;
        named(
            n,
            &self.namespace_id,
            "binding scope namespace_id is not a 16-byte non-zero id",
        )?;
        named(
            b,
            &self.bucket_id,
            "binding scope bucket_id is not a 16-byte non-zero id",
        )?;
        if p {
            if self.prefix.is_empty() || self.prefix.len() > MAX_BINDING_PREFIX {
                return Err(bad("binding scope prefix is outside 1..=1024 bytes"));
            }
        } else if !self.prefix.is_empty() {
            return Err(bad("binding scope names a prefix its kind does not"));
        }
        Ok(())
    }
}

/// The one member of a [`BindingCondition`].
pub mod binding_condition {
    /// SEAM-14 §3.9 M1 condition set.
    #[derive(Clone, Copy, PartialEq, Eq, ::prost::Oneof)]
    pub enum Condition {
        /// Not before this Unix ms, `>= 1`.
        #[prost(uint64, tag = "1")]
        NotBeforeMs(u64),
        /// Not after this Unix ms, `>= 1`.
        #[prost(uint64, tag = "2")]
        NotAfterMs(u64),
        /// At least this assurance level at use, 1..=3.
        #[prost(uint32, tag = "3")]
        MinAssurance(u32),
        /// A reason must be given at use; `true` only.
        #[prost(bool, tag = "4")]
        RequireReason(bool),
    }
}

/// One binding condition: exactly one member set.
#[derive(Clone, PartialEq, Eq, ::prost::Message)]
pub struct BindingCondition {
    #[prost(oneof = "binding_condition::Condition", tags = "1, 2, 3, 4")]
    pub condition: Option<binding_condition::Condition>,
}

/// A binding's subject: one principal or one group.
pub mod binding_subject {
    /// The subject oneof (`principal_id` 2, `group_id` 3), each 16 B.
    #[derive(Clone, PartialEq, Eq, ::prost::Oneof)]
    pub enum Subject {
        #[prost(bytes = "vec", tag = "2")]
        PrincipalId(Vec<u8>),
        #[prost(bytes = "vec", tag = "3")]
        GroupId(Vec<u8>),
    }
}

/// The conditions' rules: at most [`MAX_BINDING_CONDITIONS`] and [`MAX_BINDING_CONDITION_BYTES`], each one member set
/// and inside its range.
fn check_conditions(conditions: &[BindingCondition]) -> Result<(), MdCodecError> {
    use binding_condition::Condition as C;
    // SEAM-03 INV-MD-08: the conditions are bounded by count and by bytes; past either the body is refused
    if conditions.len() > MAX_BINDING_CONDITIONS {
        return Err(bad("binding has more than 8 conditions"));
    }
    let bytes: usize = conditions.iter().map(Message::encoded_len).sum();
    if bytes > MAX_BINDING_CONDITION_BYTES {
        return Err(bad("binding conditions exceed 64 bytes"));
    }
    for c in conditions {
        match c.condition {
            Some(C::NotBeforeMs(t) | C::NotAfterMs(t)) if t >= 1 => {}
            Some(C::MinAssurance(a)) if (1..=MAX_ASSURANCE).contains(&a) => {}
            Some(C::RequireReason(true)) => {}
            _ => return Err(bad("binding condition is empty or out of range")),
        }
    }
    Ok(())
}

/// The rules both bodies share; `kinds` are the scope kinds the family stores.
#[allow(clippy::too_many_arguments)]
fn check_binding(
    binding_id: &[u8],
    subject: Option<&binding_subject::Subject>,
    role_id: &[u8],
    scope: Option<&BindingScope>,
    conditions: &[BindingCondition],
    granted_by: &[u8],
    generation: u64,
    state: i32,
    not_after_ns: Option<u64>,
    kinds: &[BindingScopeKind],
) -> Result<(), MdCodecError> {
    id(binding_id, "binding_id is not a 16-byte non-zero id")?;
    match subject {
        Some(binding_subject::Subject::PrincipalId(p)) => {
            id(p, "binding principal_id is not a 16-byte non-zero id")?;
        }
        Some(binding_subject::Subject::GroupId(g)) => {
            id(g, "binding group_id is not a 16-byte non-zero id")?;
        }
        None => return Err(bad("binding names no subject")),
    }
    id(role_id, "binding role_id is not a 16-byte non-zero id")?;
    scope.ok_or(bad("binding names no scope"))?.check(kinds)?;
    check_conditions(conditions)?;
    id(
        granted_by,
        "binding granted_by is not a 16-byte non-zero id",
    )?;
    if generation == 0 {
        return Err(bad("binding generation is 0"));
    }
    // SEAM-03 INV-MD-38: an unknown or zero state is refused, never read as a default
    match RoleBindingState::try_from(state) {
        Ok(RoleBindingState::Active | RoleBindingState::Revoked) => {}
        _ => return Err(bad("binding state is not ACTIVE or REVOKED")),
    }
    if not_after_ns == Some(0) {
        return Err(bad("binding not_after_ns is 0"));
    }
    Ok(())
}

/// What a reader needs of either body, whatever its family.
pub trait BindingBody: Body {
    /// The body's domain.
    const DOMAIN: DomainClass;
    /// The body's family.
    const FAMILY: u8;
    /// The binding ID the body names (its key's, R9).
    fn binding_id(&self) -> &[u8];
    /// The subject.
    fn subject(&self) -> Option<&binding_subject::Subject>;
    /// The role ID bytes.
    fn role_id(&self) -> &[u8];
    /// The scope.
    fn scope(&self) -> Option<&BindingScope>;
    /// The conditions.
    fn conditions(&self) -> &[BindingCondition];
    /// The state code.
    fn state_code(&self) -> i32;
    /// The expiry, Unix ns.
    fn not_after_ns(&self) -> Option<u64>;

    /// The state (`None` for a code `check` refuses). Named apart from prost's generated `state()` getter, which
    /// answers the default for an unknown code.
    fn binding_state(&self) -> Option<RoleBindingState> {
        match RoleBindingState::try_from(self.state_code()) {
            Ok(RoleBindingState::Invalid) | Err(_) => None,
            Ok(s) => Some(s),
        }
    }
}

/// The two bodies share one message layout. The `impl Body` (with its `SCHEMA_ID`) is written out per body below, not
/// generated, so the source scans of `tests/md_schema_id_unique.rs` and `md_registry.py` read each schema_id.
macro_rules! binding_body {
    ($(#[$doc:meta])* $name:ident, $domain:expr, $family:expr, $kinds:expr) => {
        $(#[$doc])*
        #[derive(Clone, PartialEq, Eq, ::prost::Message)]
        pub struct $name {
            /// RoleBindingId (SEAM-02 0x00D4), 16 B; equal to the key's `binding_id`.
            #[prost(bytes = "vec", tag = "1")]
            pub binding_id: Vec<u8>,
            /// One principal or one group.
            #[prost(oneof = "binding_subject::Subject", tags = "2, 3")]
            pub subject: Option<binding_subject::Subject>,
            /// RoleId (SEAM-02 0x00D3), 16 B.
            #[prost(bytes = "vec", tag = "4")]
            pub role_id: Vec<u8>,
            #[prost(message, optional, tag = "5")]
            pub scope: Option<BindingScope>,
            /// At most [`MAX_BINDING_CONDITIONS`] and [`MAX_BINDING_CONDITION_BYTES`].
            #[prost(message, repeated, tag = "6")]
            pub conditions: Vec<BindingCondition>,
            /// The grant option.
            #[prost(bool, tag = "7")]
            pub delegable: bool,
            /// The granting PrincipalId, 16 B.
            #[prost(bytes = "vec", tag = "8")]
            pub granted_by: Vec<u8>,
            /// `>= 1`; + 1 on every rewrite.
            #[prost(uint64, tag = "9")]
            pub generation: u64,
            /// A [`RoleBindingState`] code, Active or Revoked.
            #[prost(enumeration = "RoleBindingState", tag = "10")]
            pub state: i32,
            /// Unix ns on trusted time, `>= 1`; `None`: no expiry.
            #[prost(uint64, optional, tag = "11")]
            pub not_after_ns: Option<u64>,
        }

        impl $name {
            /// The R1/R2 rules of both bodies, with this body's admitted scope kinds.
            fn check_fields(&self) -> Result<(), MdCodecError> {
                check_binding(
                    &self.binding_id,
                    self.subject.as_ref(),
                    &self.role_id,
                    self.scope.as_ref(),
                    &self.conditions,
                    &self.granted_by,
                    self.generation,
                    self.state,
                    self.not_after_ns,
                    $kinds,
                )
            }
        }

        impl BindingBody for $name {
            const DOMAIN: DomainClass = $domain;
            const FAMILY: u8 = $family;
            fn binding_id(&self) -> &[u8] {
                &self.binding_id
            }
            fn subject(&self) -> Option<&binding_subject::Subject> {
                self.subject.as_ref()
            }
            fn role_id(&self) -> &[u8] {
                &self.role_id
            }
            fn scope(&self) -> Option<&BindingScope> {
                self.scope.as_ref()
            }
            fn conditions(&self) -> &[BindingCondition] {
                &self.conditions
            }
            fn state_code(&self) -> i32 {
                self.state
            }
            fn not_after_ns(&self) -> Option<u64> {
                self.not_after_ns
            }
        }
    };
}

binding_body!(
    /// RoleBinding body, administrative family `0x06`, keyed `(binding_id)` under the system or a tenant's
    /// administrative scope; scope System or Tenant.
    RoleBinding,
    DomainClass::Administrative,
    FAMILY_ROLE_BINDING,
    &[BindingScopeKind::System, BindingScopeKind::Tenant]
);

impl Body for RoleBinding {
    const SCHEMA_ID: u16 = ROLE_BINDING_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.check_fields()
    }
}

binding_body!(
    /// NamespaceRoleBinding body, namespace family `0x43`, keyed `(binding_id)`; scope Namespace, Bucket or Prefix.
    NamespaceRoleBinding,
    DomainClass::Namespace,
    FAMILY_NAMESPACE_ROLE_BINDING,
    &[
        BindingScopeKind::Namespace,
        BindingScopeKind::Bucket,
        BindingScopeKind::Prefix
    ]
);

impl Body for NamespaceRoleBinding {
    const SCHEMA_ID: u16 = NAMESPACE_ROLE_BINDING_SCHEMA_ID;
    fn check(&self) -> Result<(), MdCodecError> {
        self.check_fields()
    }
}

/// The body and `record_revision` of the stored `bytes` at `key`, with the owner-stamp check first: the key is one of
/// `B`'s family with exactly a 16-byte `binding_id` tuple; the §3.5 value header's owner equals the key's (a system
/// administrative row all-zero, a tenant's administrative row that tenant, a namespace row its tenant and namespace;
/// `MD_OWNERSHIP_MISMATCH` otherwise, before any field is used); `B`'s schema at version 1, no protection, no flags;
/// then the body's rules and its `binding_id` equal to the key's (R9).
///
/// # Errors
/// `MD_OWNERSHIP_MISMATCH` for another owner's value; `MD_VALUE_MALFORMED` (or the key codec's code) for anything else.
pub fn decode_stored<B: BindingBody>(key: &[u8], bytes: &[u8]) -> Result<(B, u64), MdCodecError> {
    let (kh, mut r) = read_header(key)?;
    if kh.domain != B::DOMAIN || kh.family != B::FAMILY || kh.record_family != B::FAMILY {
        return Err(bad("a key outside the binding's family"));
    }
    let key_id = r.id()?;
    r.finish()?;
    // SEAM-03 INV-MD-05: the owner stamp equals the key's before any field is used (another tenant's or namespace's
    // binding is refused, never read under this key)
    let v = decode_value(&kh, bytes, &[])?;
    if v.header.schema_id != B::SCHEMA_ID
        || v.header.schema_version != ROLE_BINDING_SCHEMA_VERSION
        || v.header.protection != ValueProtection::None
        || v.header.flags != 0
    {
        return Err(bad("a binding with another schema, protection or flags"));
    }
    let body: B = decode_body(&v.body)?;
    // SEAM-03 INV-MD-38: R9, a binding is read only under its own binding_id
    if body.binding_id() != key_id.as_slice() {
        return Err(bad("binding_id is not the key's"));
    }
    Ok((body, v.header.record_revision))
}

/// The administrative scope a [`RoleBinding`] body names for its key: System for a System-scope binding, the tenant
/// for a Tenant-scope one (`check` has refused every other kind).
///
/// # Errors
/// `MD_VALUE_MALFORMED` for a body `check` refuses.
pub fn admin_scope_of(b: &RoleBinding) -> Result<AdminScope, MdCodecError> {
    b.check()?;
    let scope = b.scope.as_ref().ok_or(bad("binding names no scope"))?;
    match scope.scope_kind() {
        Some(BindingScopeKind::System) => Ok(AdminScope::System),
        Some(BindingScopeKind::Tenant) => Ok(AdminScope::Tenant(
            scope
                .tenant_id
                .as_slice()
                .try_into()
                .map_err(|_| bad("binding scope tenant_id is not 16 bytes"))?,
        )),
        _ => Err(bad("an administrative binding of another scope kind")),
    }
}

#[cfg(test)]
#[path = "role_binding_tests.rs"]
mod tests;
