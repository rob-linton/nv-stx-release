//! (S1.18 (C) slice 1; SEAM-18 §3.7 T2; SEAM-03 owner nv-stx5's yes of 14 November 2026, code first under the pilot)
//! The keys, records and range bounds of the Administrative audit families:
//!
//! | Family | Name | Tuple | Body |
//! |---|---|---|---|
//! | `0x20` | AuditEvent | `partition:u16, seq:u64` | [`AdminAuditEvent`], SEAM-18 `AuditEvent` bytes verbatim (0x1202) |
//! | `0x21` | AuditHead | `partition:u16` | [`AdminAuditHead`] (0x1203) |
//! | `0x22` | AuditBatch | `partition:u16, batch_seq:u64` | [`AdminAuditBatch`], SEAM-18 `AuditBatch` verbatim (0x1201) |
//!
//! Every key is built under the scope's own Administrative header (`01 20 00` for the system, `01 20 01 ‖ tenant` for a
//! tenant) and only by an `AdminAudit` or `AdminAuditSeal` scope (INV-MD-02); a scanned key is parsed only after its
//! header is proven to be the scope's ([`AdminAuditEventKey::decode_under`]). Ranges are bounded to one partition of one
//! family under that header (INV-MD-07).

use nv_stx_errors::{NvStxError, md};

use crate::authority::{
    MdError, MetadataScope, Record, RecordKey, ScopePurpose, check_schema_version,
};
use crate::error::MdCodecError;
use crate::key::{AdminScope, DomainClass, KeyBuf, KeyRange, KeyReader, read_header, strinc};
use crate::records::admin_audit::{
    ADMIN_AUDIT_EVENT_SCHEMA_ID, ADMIN_AUDIT_SCHEMA_VERSION, AdminAuditBatch, AdminAuditEvent,
    AdminAuditHead,
};
use crate::records::audit_batch::{
    AUDIT_BATCH_SCHEMA_ID, AUDIT_BATCH_SCHEMA_VERSION, AuditBatchBody,
};
use crate::records::publication::{self as bodies, Body};

/// The Administrative AuditEvent family tag (§3.4.6).
pub const FAMILY_ADMIN_AUDIT_EVENT: u8 = 0x20;
/// The Administrative AuditHead family tag (§3.4.6).
pub const FAMILY_ADMIN_AUDIT_HEAD: u8 = 0x21;
/// The Administrative AuditBatch family tag (§3.4.6).
pub const FAMILY_ADMIN_AUDIT_BATCH: u8 = 0x22;
/// The T2 partition: one administrative stream per Administrative scope (the T2 design note).
pub const T2_PARTITION: u16 = 0;

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// Whether `purpose` reaches the T2 administrative audit rows: the two Administrative audit purposes, and (S2.7 task 3
/// slice 1; nv-stx3's T2 ruling and nv-stx5's SEAM-03 ruling of 14 November 2026) `InstallationAdmin`, a mutator that
/// appends its own event in its own transaction with exactly the `AdminAudit` rights
/// ([`crate::scope_gate::admin_audit_rights`]).
#[must_use]
pub fn is_admin_audit(purpose: ScopePurpose) -> bool {
    matches!(
        purpose,
        ScopePurpose::AdminAudit | ScopePurpose::AdminAuditSeal | ScopePurpose::InstallationAdmin
    )
}

/// (S5.8 slice 2) Whether (`domain`, `family`) is one of the three T2 audit families (Administrative AuditEvent `0x20`,
/// AuditHead `0x21`, AuditBatch `0x22`): the rows a transaction with a joined audit scope
/// (`GuardedTxn::join_admin_audit`) builds, gates and decodes under that scope.
pub fn is_admin_audit_family(domain: DomainClass, family: u8) -> bool {
    domain == DomainClass::Administrative
        && matches!(
            family,
            FAMILY_ADMIN_AUDIT_EVENT | FAMILY_ADMIN_AUDIT_HEAD | FAMILY_ADMIN_AUDIT_BATCH
        )
}

/// (S4.2-B, WP-D3-02 task 5) Whether `scope` is a tenant target's `LimitsAdmin` scope: Administrative, its tenant named,
/// no namespace. Such a scope appends its change's T2 event in its own transaction (`append_admin_audit`), so it builds
/// the AuditEvent `0x20` and AuditHead `0x21` keys and the AuditBatch `0x22` range of its own tenant, and nothing else of
/// these families. A namespace target's `LimitsAdmin` scope never does (its audit is T1).
#[must_use]
pub fn is_tenant_limits_admin(scope: &MetadataScope) -> bool {
    scope.purpose() == ScopePurpose::LimitsAdmin
        && scope.domain() == DomainClass::Administrative
        && scope.tenant_id().is_some()
        && scope.namespace_id().is_none()
        && scope.limits_namespace().is_none()
        && scope.target_user().is_none()
}

/// (S4.19 T3 user grant) Whether `scope` is a tenant user target's `LimitsAdmin` scope (`TenantUser(user_id)`):
/// Administrative, its tenant named, no namespace, its target user named. It appends its change's T2 event like a tenant
/// target (the same `0x20`/`0x21`/`0x22` keys of its own tenant) and its actor's AdminIdempotency `0x0B` rows, reads its
/// owner rows and its target user's Principal `0x04` (homed in its tenant), and nothing else: no LimitsConfig `0x09`
/// document and no System RoleBinding `0x06` row (bindings are not resolvable for a tenant scope on this base).
#[must_use]
pub fn is_tenant_user_limits_admin(scope: &MetadataScope) -> bool {
    scope.purpose() == ScopePurpose::LimitsAdmin
        && scope.domain() == DomainClass::Administrative
        && scope.tenant_id().is_some()
        && scope.namespace_id().is_none()
        && scope.limits_namespace().is_none()
        && scope.target_user().is_some()
}

/// (S4.2-C) Whether `scope` is a `SystemRoleBindingAdmin` scope (purpose 38): Administrative, no tenant, no namespace,
/// an actor and a subject named. Such a scope appends its grant's T2 event to the SYSTEM's administrative stream in its
/// own transaction, so it builds the system's AuditEvent `0x20` and AuditHead `0x21` keys and AuditBatch `0x22` range,
/// and nothing of any tenant's.
#[must_use]
pub fn is_system_role_binding_admin(scope: &MetadataScope) -> bool {
    scope.purpose() == ScopePurpose::SystemRoleBindingAdmin
        && scope.domain() == DomainClass::Administrative
        && scope.tenant_id().is_none()
        && scope.namespace_id().is_none()
        && scope.profile_actor().is_some()
        && scope.binding_subject().is_some()
}

/// (S3.6 slice 1a) The new tenant of a `TenantCreate` scope (purpose 51): Administrative, its new tenant named, no
/// namespace, an actor, a root and a CommitId named; `None` for every other scope. Such a scope appends its create's T2
/// event to the SYSTEM's administrative stream in its own transaction (never the new tenant's), so it builds the
/// system's AuditEvent `0x20` and AuditHead `0x21` keys and AuditBatch `0x22` range, and nothing of any tenant's.
#[must_use]
pub fn created_tenant(scope: &MetadataScope) -> Option<nv_stx_types::id::TenantId> {
    let shape = scope.purpose() == ScopePurpose::TenantCreate
        && scope.domain() == DomainClass::Administrative
        && scope.namespace_id().is_none()
        && scope.profile_actor().is_some()
        && scope.binding_subject().is_some()
        && scope.self_marked_commit().is_some();
    if !shape {
        return None;
    }
    scope.tenant_id()
}

/// (S3.6 slice 1b) The new namespace of a `NamespaceCreate` scope (purpose 52): namespace domain, its tenant and new
/// namespace named, an actor and a CommitId named, no subject; `None` for every other scope. Such a scope appends its
/// create's T2 event to the SYSTEM's administrative stream in its own transaction (never a tenant's), so it builds the
/// system's AuditEvent `0x20` and AuditHead `0x21` keys and AuditBatch `0x22` range.
#[must_use]
pub fn created_namespace(scope: &MetadataScope) -> Option<nv_stx_types::scope::NamespaceScope> {
    let shape = scope.purpose() == ScopePurpose::NamespaceCreate
        && scope.domain() == DomainClass::Namespace
        && scope.profile_actor().is_some()
        && scope.binding_subject().is_none()
        && scope.self_marked_commit().is_some();
    if !shape {
        return None;
    }
    Some(nv_stx_types::scope::NamespaceScope {
        tenant: scope.tenant_id()?,
        namespace: scope.namespace_id()?,
    })
}

/// (S4.10 P2 (b)) The issuing actor of a `CredentialResetIssue` scope (purpose 62) of its one exact shape:
/// Administrative, a tenant, no namespace, a target, an actor and a CommitId named; `None` for every other scope (purpose
/// 61, the redeem's, included). Such a scope appends the issue's T2 event to the SYSTEM's administrative stream, keeps
/// its actor's AdminIdempotency rows under the System header and reads the System rows of its decision.
#[must_use]
pub fn reset_issuer(scope: &MetadataScope) -> Option<nv_stx_types::id::PrincipalId> {
    let shape = scope.purpose() == ScopePurpose::CredentialResetIssue
        && scope.domain() == DomainClass::Administrative
        && scope.namespace_id().is_none()
        && scope.tenant_id().is_some()
        && scope.target_user().is_some()
        && scope.self_marked_commit().is_some();
    if !shape {
        return None;
    }
    scope.profile_actor().copied()
}

/// The Administrative scope of an Administrative audit scope: its tenant's, or the system's when it names no tenant.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` for any other purpose, a non-Administrative scope or one that names a namespace.
// SEAM-03 INV-MD-02: only the two audit purposes, Administrative and namespace-free, build these keys; the tenant comes
// from the scope, never from the key's caller. (S4.2-B) A tenant target's LimitsAdmin scope too, its tenant's only;
// (S4.2-C) a SystemRoleBindingAdmin scope too, the system's only (it names no tenant); (S3.6 slice 1a) a TenantCreate
// scope too, the system's only, though it names its new tenant; (S3.6 slice 1b) a NamespaceCreate scope too, the
// system's only, though it names a tenant and its new namespace
pub fn admin_scope_of(scope: &MetadataScope) -> Result<AdminScope, MdError> {
    // (S4.10 P2 (b)) and a CredentialResetIssue scope, the system's only, though it names the target's tenant
    if created_tenant(scope).is_some()
        || created_namespace(scope).is_some()
        || reset_issuer(scope).is_some()
    {
        return Ok(AdminScope::System);
    }
    if !(is_admin_audit(scope.purpose())
        || is_tenant_limits_admin(scope)
        || is_tenant_user_limits_admin(scope)
        || is_system_role_binding_admin(scope))
        || scope.domain() != DomainClass::Administrative
        || scope.namespace_id().is_some()
    {
        return Err(violation());
    }
    Ok(match scope.tenant_id() {
        Some(t) => AdminScope::Tenant(*t.as_bytes()),
        None => AdminScope::System,
    })
}

/// The key bytes up to and including the family byte, under `scope`'s own Administrative header.
fn family_prefix(scope: &MetadataScope, family: u8) -> Result<KeyBuf, MdError> {
    Ok(KeyBuf::administrative(admin_scope_of(scope)?, family)?)
}

/// The tuple reader of `key` after proving it is an Administrative key of `family` under `scope`'s own header.
fn tail_under<'a>(
    scope: &MetadataScope,
    family: u8,
    key: &'a [u8],
) -> Result<KeyReader<'a>, MdError> {
    let own = admin_scope_of(scope)?;
    let (h, r) = read_header(key)?;
    // SEAM-03 INV-MD-02: a scanned key is parsed only after its header is proven to be the scope's
    if h.domain != DomainClass::Administrative
        || h.family != family
        || h.record_family != family
        || h.admin_scope != Some(own)
    {
        return Err(
            MdCodecError::KeyMalformed("scanned key outside the scope's family header").into(),
        );
    }
    Ok(r)
}

/// AuditEvent `0x20` key: `(partition:u16, seq:u64)`, `seq >= 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminAuditEventKey {
    pub partition: u16,
    pub seq: u64,
}

impl RecordKey for AdminAuditEventKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        if self.seq == 0 {
            return Err(MdCodecError::KeyMalformed("admin audit seq is 0").into());
        }
        let mut k = family_prefix(scope, FAMILY_ADMIN_AUDIT_EVENT)?;
        k.u16(self.partition).u64(self.seq);
        Ok(k.finish()?)
    }
}

impl AdminAuditEventKey {
    /// Parses an AuditEvent `0x20` key read back under `scope` (a range read's row).
    ///
    /// # Errors
    /// `MD_KEY_MALFORMED` for a key outside the scope's `0x20` header, of another shape or with a zero seq;
    /// `MD_SCOPE_VIOLATION` for a scope that is not an Administrative audit scope.
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, FAMILY_ADMIN_AUDIT_EVENT, key)?;
        let k = Self {
            partition: r.u16()?,
            seq: r.u64()?,
        };
        r.finish()?;
        if k.seq == 0 {
            return Err(MdCodecError::KeyMalformed("admin audit seq is 0").into());
        }
        Ok(k)
    }
}

/// AuditHead `0x21` key: `(partition:u16)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminAuditHeadKey {
    pub partition: u16,
}

impl RecordKey for AdminAuditHeadKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        let mut k = family_prefix(scope, FAMILY_ADMIN_AUDIT_HEAD)?;
        k.u16(self.partition);
        Ok(k.finish()?)
    }
}

/// AuditBatch `0x22` key: `(partition:u16, batch_seq:u64)`, `batch_seq >= 1` (SEAM-18 §3.8 numbers batches from 1).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AdminAuditBatchKey {
    pub partition: u16,
    pub batch_seq: u64,
}

impl RecordKey for AdminAuditBatchKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        if self.batch_seq == 0 {
            return Err(MdCodecError::KeyMalformed("admin audit batch_seq is 0").into());
        }
        let mut k = family_prefix(scope, FAMILY_ADMIN_AUDIT_BATCH)?;
        k.u16(self.partition).u64(self.batch_seq);
        Ok(k.finish()?)
    }
}

impl AdminAuditBatchKey {
    /// Parses an AuditBatch `0x22` key read back under `scope`.
    ///
    /// # Errors
    /// As [`AdminAuditEventKey::decode_under`].
    pub fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        let mut r = tail_under(scope, FAMILY_ADMIN_AUDIT_BATCH, key)?;
        let k = Self {
            partition: r.u16()?,
            batch_seq: r.u64()?,
        };
        r.finish()?;
        if k.batch_seq == 0 {
            return Err(MdCodecError::KeyMalformed("admin audit batch_seq is 0").into());
        }
        Ok(k)
    }
}

/// The scan range of [`crate::authority::GuardedTxn::last_admin_audit_batch`]: every AuditBatch `0x22` key of
/// `partition`, `[H ‖ 0x22 ‖ u16, strinc(H ‖ 0x22 ‖ u16))` under the scope's own Administrative header; its last key is
/// the highest `batch_seq`.
///
/// # Errors
/// `MD_SCOPE_VIOLATION` outside an Administrative audit scope.
// SEAM-03 INV-MD-07: both bounds inside one partition of the scope's own 0x22 range, never open-ended
pub fn admin_audit_batch_range(scope: &MetadataScope, partition: u16) -> Result<KeyRange, MdError> {
    let mut p = family_prefix(scope, FAMILY_ADMIN_AUDIT_BATCH)?;
    p.u16(partition);
    let start = p.finish()?;
    let end = strinc(&start)?;
    Ok(KeyRange { start, end })
}

/// The scan range of [`crate::authority::GuardedTxn::admin_audit_events_after`]: AuditEvent `0x20` keys of
/// `partition` with `seq > after`, `[H ‖ 0x20 ‖ u16 ‖ u64(after + 1), strinc(H ‖ 0x20 ‖ u16))`.
///
/// # Errors
/// `MD_KEY_MALFORMED` for `after` = `u64::MAX`; `MD_SCOPE_VIOLATION` outside an Administrative audit scope.
// SEAM-03 INV-MD-07: both bounds inside one partition of the scope's own 0x20 range, never open-ended
pub fn admin_audit_event_range(
    scope: &MetadataScope,
    partition: u16,
    after: u64,
) -> Result<KeyRange, MdError> {
    let first = after
        .checked_add(1)
        .ok_or(MdCodecError::KeyMalformed("admin audit seq exhausted"))?;
    let mut p = family_prefix(scope, FAMILY_ADMIN_AUDIT_EVENT)?;
    p.u16(partition);
    let end = strinc(p.as_bytes())?;
    p.u64(first);
    Ok(KeyRange {
        start: p.finish()?,
        end,
    })
}

impl Record for AdminAuditEvent {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_ADMIN_AUDIT_EVENT;
    const SCHEMA_ID: u16 = ADMIN_AUDIT_EVENT_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = ADMIN_AUDIT_SCHEMA_VERSION;
    type Key = AdminAuditEventKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-59: SEAM-18's event bytes verbatim; MD never decodes or re-encodes them
        out.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, ADMIN_AUDIT_SCHEMA_VERSION)?;
        Ok(AdminAuditEvent::new(body.to_vec())?)
    }
}

impl Record for AdminAuditHead {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_ADMIN_AUDIT_HEAD;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = ADMIN_AUDIT_SCHEMA_VERSION;
    type Key = AdminAuditHeadKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, ADMIN_AUDIT_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
}

// nv-stx5's binding ruling: a Record newtype over the one AuditBatch body, under its one schema ID (an alias, never a
// second literal or a second `Body`)
impl Record for AdminAuditBatch {
    const DOMAIN: DomainClass = DomainClass::Administrative;
    const FAMILY: u8 = FAMILY_ADMIN_AUDIT_BATCH;
    const SCHEMA_ID: u16 = AUDIT_BATCH_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = AUDIT_BATCH_SCHEMA_VERSION;
    type Key = AdminAuditBatchKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-59: SEAM-18's batch bytes verbatim; MD never decodes or re-encodes them
        out.extend_from_slice(self.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, AUDIT_BATCH_SCHEMA_VERSION)?;
        Ok(AdminAuditBatch(AuditBatchBody::new(body.to_vec())?))
    }
}

#[cfg(test)]
#[path = "admin_audit_tests.rs"]
mod tests;
