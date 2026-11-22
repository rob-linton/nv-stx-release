//! S4.19, WP-D3-19 task 3 (SEAM-21 §3.8.1-§3.8.2, BudgetGrant issuance): the keys and `Record` impls of the
//! infrastructure BudgetGrant `0x0A` rows, the namespace GrantInstance `0x62` rows, and the two infrastructure audit
//! rows (`0x12` event, `0x13` head) a BudgetGrantAdmin transaction writes through the generic typed path.
//!
//! - [`BudgetGrantKey`]: `<infrastructure> 0A ‖ tenant_id ‖ grant_kind ‖ namespace_id|zero ‖ user_id|zero`, built only
//!   under a `BudgetGrantAdmin` scope of that same tenant; [`ScopedRange::tenant_budgets`] is its one range read.
//! - [`GrantInstanceKey`]: `<ns header> 62 ‖ grant_kind ‖ grant_id`, a namespace key like any other.
//! - [`InfraAuditEventRow`] / [`InfraAuditHeadRow`]: newtypes over the Administrative T2 bodies with the
//!   infrastructure domain and families, so the bytes a generic write stores are exactly the ones
//!   `records::infra_audit::{decode_infra_audit_event, decode_infra_audit_head}` read (same schema IDs and version, all
//!   zero owner). Their keys are built only under `BudgetGrantAdmin` (the membership raw path does not use them).
//! - [`InfraAuditBatchRow`] (OD-TEL-24 follow-up): the infrastructure AuditBatch `0x14` record type the gate checks a
//!   `BudgetGrantAdmin` newest-batch read against (`GuardedTxn::last_infra_audit_batch`); its one range is
//!   [`infra_audit_batch_scope_range`]. The row is never decoded through it: CP-019's one `sealed_through` parser reads
//!   the raw row.
//!
//! Every body names its own key (R9, `Record::self_key`), so a body is never released under another key (INV-MD-38).

use nv_stx_errors::{Deadline, NvStxError, md};
use nv_stx_types::NamespaceScope;
use nv_stx_types::context::BudgetGrantAdminGrant;
use nv_stx_types::id::{CommitId, GrantId, NamespaceId, PrincipalId, TenantId};

use super::{
    Body, DomainClass, KeyBuf, MdError, MetadataScope, NamespaceKey, ReadSetKey, Record, RecordKey,
    ScanKey, ScopePurpose, ScopedRange, bodies, check_schema_version,
};
use crate::error::MdCodecError;
use crate::key::KeyRange;
use crate::records::admin_audit::AdminAuditBatch;
use crate::records::admin_audit::{
    ADMIN_AUDIT_EVENT_SCHEMA_ID, ADMIN_AUDIT_SCHEMA_VERSION, AdminAuditEvent, AdminAuditHead,
};
use crate::records::audit_batch::{
    AUDIT_BATCH_SCHEMA_ID, AUDIT_BATCH_SCHEMA_VERSION, AuditBatchBody,
};
use crate::records::budget_grant::{
    BUDGET_GRANT_SCHEMA_VERSION, BudgetGrant, GRANT_INSTANCE_SCHEMA_VERSION, GRANT_KIND_NAMESPACE,
    GRANT_KIND_PRINCIPAL_ENVELOPE, GRANT_KIND_PRINCIPAL_NAMESPACE, GRANT_KIND_TENANT_ENVELOPE,
    GrantInstance,
};
use crate::records::infra_audit::{
    FAMILY_INFRA_AUDIT_BATCH, FAMILY_INFRA_AUDIT_EVENT, FAMILY_INFRA_AUDIT_HEAD,
    infra_audit_batch_key, infra_audit_batch_range, infra_audit_event_key, infra_audit_head_key,
};

/// The BudgetGrant family tag (§3.4.5 infrastructure `0x0A`; SEAM-21 §3.8.1; families table row "BudgetGrant").
pub const FAMILY_BUDGET_GRANT: u8 = 0x0A;
/// The GrantInstance family tag (§3.4.4 namespace `0x62`; SEAM-21 §3.8.1).
pub const FAMILY_GRANT_INSTANCE: u8 = 0x62;
/// The most BudgetGrant `0x0A` rows one tenant may hold (SEAM-21 §3.8.1: the envelope and every grant that must fit
/// it, read in one bounded prefix read): a caller reads `MAX_BUDGET_GRANT_SCAN + 1` rows and refuses with
/// `MD_BOUND_EXCEEDED` when that many come back. `MAX_SCAN_READ - 1`, so the probe row fits one scan.
pub const MAX_BUDGET_GRANT_SCAN: u32 = super::MAX_SCAN_READ - 1;

/// (S4.19 T3 multi-namespace user grant) The most namespaces one kind-0x02 issue scope pins (nv-stx5's bound of 64 for
/// the user limits PATCH): [`MetadataScope::for_user_budget_grant_issue`] refuses more with `MD_BOUND_EXCEEDED`.
pub const MAX_USER_GRANT_BATCH: usize = 64;

impl MetadataScope {
    /// (S4.19 T3 multi-namespace user grant) ONE kind-0x02 `BudgetGrantAdmin` issue scope over several kernel-minted
    /// grants (consumed) of the same tenant and user, one per namespace, so every grant of a user limits change is
    /// issued in one infrastructure transaction. Each namespace was checked live under the tenant when its grant was
    /// minted; the scope pins exactly those namespaces' `(t, 0x02, ns, user)` keys, in the grants' order, and the rest
    /// of a kind-0x02 scope's pins ([`crate::scope_gate`]). Its deadline is the earliest grant's.
    ///
    /// # Errors
    /// `MD_BOUND_EXCEEDED` for more than [`MAX_USER_GRANT_BATCH`] grants; `MD_SCOPE_VIOLATION` for none, a grant that
    /// is not kind 0x02, grants of different tenants or users, or a namespace named twice.
    // SEAM-03 INV-MD-02: built only from verified authority (the kernel's grants), never from a request field
    pub fn for_user_budget_grant_issue(
        grants: Vec<BudgetGrantAdminGrant>,
        actor: PrincipalId,
        commit: CommitId,
    ) -> Result<Self, MdError> {
        let first = grants.first().ok_or_else(scope_violation)?;
        let (tenant, user, mut deadline) = (first.tenant(), first.user(), first.deadline());
        let user = user.ok_or_else(scope_violation)?;
        let mut namespaces = Vec::with_capacity(grants.len());
        for g in &grants {
            if g.grant_kind() != GRANT_KIND_PRINCIPAL_NAMESPACE
                || g.tenant() != tenant
                || g.user() != Some(user)
            {
                return Err(scope_violation());
            }
            deadline = deadline.earliest(g.deadline());
            namespaces.push(g.namespace());
        }
        Self::principal_budget_grant_batch(tenant, namespaces, user, actor, commit, deadline)
    }

    /// (S4.19 T3 multi-namespace user grant) A test batch issue scope that no kernel minted, as
    /// [`MetadataScope::for_user_budget_grant_issue`] builds one (the same checks). `test-doubles` only.
    ///
    /// # Errors
    /// As [`MetadataScope::for_user_budget_grant_issue`].
    // SEAM-01 INV-WS-40: `test-doubles` is sealed by layers.toml [mint.dev-only] (CP-019's [dev-dependencies] only)
    #[cfg(any(test, feature = "test-doubles"))]
    pub fn for_test_principal_budget_grant_issue(
        tenant: TenantId,
        namespaces: &[NamespaceId],
        user: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        Self::principal_budget_grant_batch(
            tenant,
            namespaces.to_vec(),
            user,
            actor,
            commit,
            deadline,
        )
    }

    fn principal_budget_grant_batch(
        tenant: TenantId,
        namespaces: Vec<NamespaceId>,
        user: PrincipalId,
        actor: PrincipalId,
        commit: CommitId,
        deadline: Deadline,
    ) -> Result<Self, MdError> {
        // SEAM-03 INV-MD-08: (nv-stx5's bound) a batch above the bound is refused, never truncated
        if namespaces.len() > MAX_USER_GRANT_BATCH {
            return Err(NvStxError::builder(md::MD_BOUND_EXCEEDED).build());
        }
        let first = *namespaces.first().ok_or_else(scope_violation)?;
        let distinct = namespaces
            .iter()
            .enumerate()
            .all(|(i, a)| namespaces.iter().skip(i.saturating_add(1)).all(|b| a != b));
        if !distinct {
            return Err(scope_violation());
        }
        let mut s = Self::budget_grant_admin(
            tenant,
            first,
            GRANT_KIND_PRINCIPAL_NAMESPACE,
            actor,
            commit,
            deadline,
        );
        s.budget_grant = Some((namespaces, GRANT_KIND_PRINCIPAL_NAMESPACE));
        s.target_user = Some(user);
        Ok(s)
    }
}

/// Whether `scope` is a `BudgetGrantAdmin` scope (infrastructure domain, a tenant, no namespace header, a grant) of
/// `tenant` (`None`: of any tenant).
pub(crate) fn budget_admin_of(scope: &MetadataScope, tenant: Option<&TenantId>) -> bool {
    scope.purpose == ScopePurpose::BudgetGrantAdmin
        && scope.domain == DomainClass::Infrastructure
        && scope.namespace.is_none()
        && scope.budget_grant.is_some()
        && scope.tenant.is_some()
        && tenant.is_none_or(|t| scope.tenant.as_ref() == Some(t))
}

fn scope_violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

/// BudgetGrant `0x0A` key (§3.4.5; SEAM-21 §3.8.1): `(tenant_id, grant_kind, namespace_id, user_id)`, `None` written
/// as 16 zero bytes. Kinds 0x01 (namespace, no user), 0x02 (namespace and user), 0x03 (neither) and (S4.19 T3 user
/// grant) 0x04 (user, no namespace) only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetGrantKey {
    pub tenant: TenantId,
    pub grant_kind: u8,
    pub namespace: Option<NamespaceId>,
    pub user: Option<PrincipalId>,
}

impl BudgetGrantKey {
    /// A namespace grant's key (kind 0x01).
    #[must_use]
    pub const fn namespace_grant(tenant: TenantId, namespace: NamespaceId) -> Self {
        Self {
            tenant,
            grant_kind: GRANT_KIND_NAMESPACE,
            namespace: Some(namespace),
            user: None,
        }
    }

    /// The tenant envelope's key (kind 0x03).
    #[must_use]
    pub const fn tenant_envelope(tenant: TenantId) -> Self {
        Self {
            tenant,
            grant_kind: GRANT_KIND_TENANT_ENVELOPE,
            namespace: None,
            user: None,
        }
    }

    /// (S4.19 T3 user grant) A principal's grant in one namespace (kind 0x02): `(tenant, namespace, principal)`.
    #[must_use]
    pub const fn principal_grant(
        tenant: TenantId,
        namespace: NamespaceId,
        principal: PrincipalId,
    ) -> Self {
        Self {
            tenant,
            grant_kind: GRANT_KIND_PRINCIPAL_NAMESPACE,
            namespace: Some(namespace),
            user: Some(principal),
        }
    }

    /// (S4.19 T3 user grant) A principal's envelope (kind 0x04): `(tenant, 0, principal)`.
    #[must_use]
    pub const fn principal_envelope(tenant: TenantId, principal: PrincipalId) -> Self {
        Self {
            tenant,
            grant_kind: GRANT_KIND_PRINCIPAL_ENVELOPE,
            namespace: None,
            user: Some(principal),
        }
    }

    /// Whether the kind's present fields match it EXACTLY (SEAM-21 §3.8.1 table; nv-stx5's condition 1): 0x01 needs a
    /// namespace and no principal, 0x02 both, 0x03 neither, 0x04 a principal and no namespace; 0x00 (no writer) and
    /// every other kind are refused (fail closed). A zero ID is `None` here: `id_or_zero` reads it as absent.
    // SEAM-03 INV-MD-38: a key whose shape does not match its kind is never built or read back
    fn well_formed(&self) -> bool {
        let (n, u) = (self.namespace.is_some(), self.user.is_some());
        match self.grant_kind {
            GRANT_KIND_NAMESPACE => n && !u,
            GRANT_KIND_PRINCIPAL_NAMESPACE => n && u,
            GRANT_KIND_TENANT_ENVELOPE => !n && !u,
            GRANT_KIND_PRINCIPAL_ENVELOPE => !n && u,
            _ => false,
        }
    }

    /// The key bytes, scope-free (the caller checked the scope).
    fn bytes(&self) -> Result<Vec<u8>, MdError> {
        if !self.well_formed() {
            return Err(
                MdCodecError::KeyMalformed("BudgetGrant key of an unkeyed kind or shape").into(),
            );
        }
        let mut k = KeyBuf::infrastructure(FAMILY_BUDGET_GRANT);
        k.id(self.tenant.as_bytes())?
            .u8(self.grant_kind)
            .id_or_zero(self.namespace.as_ref().map(NamespaceId::as_bytes))?
            .id_or_zero(self.user.as_ref().map(PrincipalId::as_bytes))?;
        Ok(k.finish()?)
    }
}

impl RecordKey for BudgetGrantKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.19 T3) only a BudgetGrantAdmin scope builds an infrastructure grant key, and only
        // under its own tenant; a namespace or administrative scope never names one, and another tenant's never forms
        if !budget_admin_of(scope, Some(&self.tenant)) {
            return Err(scope_violation());
        }
        self.bytes()
    }
}

/// The tenant prefix `<infrastructure> 0A ‖ tenant` of the scope's own tenant.
fn tenant_prefix(scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
    let tenant = scope.tenant.ok_or_else(scope_violation)?;
    let mut p = KeyBuf::infrastructure(FAMILY_BUDGET_GRANT);
    p.id(tenant.as_bytes())?;
    Ok(p.as_bytes().to_vec())
}

impl ScanKey for BudgetGrantKey {
    const FAMILY: u8 = FAMILY_BUDGET_GRANT;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let tenant = TenantId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("tenant_id is not a TenantId"))?;
        let grant_kind = r.byte()?;
        let namespace = r
            .id_or_zero()?
            .map(NamespaceId::from_bytes)
            .transpose()
            .map_err(|_| MdCodecError::KeyMalformed("namespace_id is not a NamespaceId"))?;
        let user = r
            .id_or_zero()?
            .map(PrincipalId::from_bytes)
            .transpose()
            .map_err(|_| MdCodecError::KeyMalformed("user_id is not a PrincipalId"))?;
        let k = Self {
            tenant,
            grant_kind,
            namespace,
            user,
        };
        if !k.well_formed() {
            return Err(
                MdCodecError::KeyMalformed("BudgetGrant key of an unkeyed kind or shape").into(),
            );
        }
        Ok(k)
    }
    // SEAM-03 INV-MD-07: (S4.19 T3) a scanned grant key reads back only inside the scope's own tenant prefix; the
    // namespace-header parse `tail_under` does not apply to an infrastructure key
    fn decode_under(scope: &MetadataScope, key: &[u8]) -> Result<Self, MdError> {
        if !budget_admin_of(scope, None) {
            return Err(scope_violation());
        }
        let prefix = tenant_prefix(scope)?;
        let (h, mut r) = crate::key::read_header(key)?;
        if h.domain != DomainClass::Infrastructure
            || h.family != FAMILY_BUDGET_GRANT
            || !key.starts_with(&prefix)
        {
            return Err(MdCodecError::KeyMalformed(
                "scanned key outside the scope's tenant prefix",
            )
            .into());
        }
        let k = Self::decode_tail(&mut r)?;
        r.finish()?;
        Ok(k)
    }
}

impl ScopedRange<BudgetGrant> {
    /// (S4.19 T3) Every BudgetGrant `0x0A` row of the scope's own tenant (the envelope and every grant that must fit
    /// it, SEAM-21 §3.8.1): `[<infrastructure> 0A ‖ tenant, strinc(…))`, under a `BudgetGrantAdmin` scope only. Read
    /// at most [`MAX_BUDGET_GRANT_SCAN`] + 1 rows (the gate refuses a larger limit) and refuse past the cap.
    #[must_use]
    pub fn tenant_budgets() -> Self {
        Self {
            tenant_budgets: true,
            ..Self::family()
        }
    }
}

/// (S4.19 T3) The bounds of a [`ScopedRange::tenant_budgets`] range under `scope`: the scope's own tenant prefix, or
/// `MD_SCOPE_VIOLATION` for any other scope, record or range shape.
pub(super) fn tenant_budget_bounds<R: Record>(
    scope: &MetadataScope,
    r: &ScopedRange<R>,
) -> Result<crate::key::KeyRange, MdError> {
    // SEAM-03 INV-MD-07: (S4.19 T3) the one infrastructure range a scope builds: its own tenant's 0x0A prefix, with no
    // lead; any other domain, family, scope or lead is refused, never widened
    if R::DOMAIN != DomainClass::Infrastructure
        || R::FAMILY != FAMILY_BUDGET_GRANT
        || !budget_admin_of(scope, None)
        || r.lead.is_some()
        || r.lead_byte.is_some()
    {
        return Err(scope_violation());
    }
    let prefix = tenant_prefix(scope)?;
    let end = crate::key::strinc(&prefix)?;
    let start = match &r.after {
        None => prefix,
        Some(k) => {
            let mut s = k.encode(scope)?;
            if !s.starts_with(&prefix) {
                return Err(MdCodecError::KeyMalformed("scan resume key outside its range").into());
            }
            s.push(0x00);
            s
        }
    };
    Ok(crate::key::KeyRange { start, end })
}

/// The 16-byte ID at `b`, or `MD_VALUE_MALFORMED`.
fn id16(b: &[u8], what: &'static str) -> Result<[u8; 16], MdError> {
    Ok(b.try_into()
        .map_err(|_| MdCodecError::ValueMalformed(what))?)
}

impl Record for BudgetGrant {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_BUDGET_GRANT;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = BUDGET_GRANT_SCHEMA_VERSION;
    type Key = BudgetGrantKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, BUDGET_GRANT_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: R9, a grant names its tenant, kind, namespace and user, so it is read and written only under
    // its own key
    fn self_key(&self) -> Result<Option<BudgetGrantKey>, MdError> {
        let tenant =
            TenantId::from_bytes(id16(&self.tenant_id, "grant tenant_id is not 16 bytes")?)
                .map_err(|_| MdCodecError::ValueMalformed("grant tenant_id is not a TenantId"))?;
        let zero_or = |b: &[u8], what| -> Result<Option<[u8; 16]>, MdError> {
            let id = id16(b, what)?;
            Ok((id != [0; 16]).then_some(id))
        };
        let namespace = zero_or(&self.namespace_id, "grant namespace_id is not 16 bytes")?
            .map(NamespaceId::from_bytes)
            .transpose()
            .map_err(|_| MdCodecError::ValueMalformed("grant namespace_id is not a NamespaceId"))?;
        let user = zero_or(&self.user_id, "grant user_id is not 16 bytes")?
            .map(PrincipalId::from_bytes)
            .transpose()
            .map_err(|_| MdCodecError::ValueMalformed("grant user_id is not a PrincipalId"))?;
        let grant_kind = u8::try_from(self.grant_kind)
            .map_err(|_| MdCodecError::ValueMalformed("grant_kind above 0xFF"))?;
        Ok(Some(BudgetGrantKey {
            tenant,
            grant_kind,
            namespace,
            user,
        }))
    }
}

/// GrantInstance `0x62` key (§3.4.4; SEAM-21 §3.8.1): `(grant_kind, grant_id)` in the scope's own namespace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GrantInstanceKey {
    pub grant_kind: u8,
    pub grant: GrantId,
}

impl ReadSetKey for GrantInstanceKey {
    const FAMILY: u8 = FAMILY_GRANT_INSTANCE;
    fn tail(&self, k: &mut KeyBuf) -> Result<(), MdError> {
        k.u8(self.grant_kind).id(self.grant.as_bytes())?;
        Ok(())
    }
}

read_set_key!(GrantInstanceKey);

// SEAM-03 INV-MD-07: (S4.19 T3 orchestration) a namespace's own GrantInstance rows are range-read for `/limits` (the
// enforced generation), under the transaction's scope only
impl ScanKey for GrantInstanceKey {
    const FAMILY: u8 = FAMILY_GRANT_INSTANCE;
    fn decode_tail(r: &mut crate::key::KeyReader<'_>) -> Result<Self, MdError> {
        let grant_kind = r.byte()?;
        let grant = GrantId::from_bytes(r.id()?)
            .map_err(|_| MdCodecError::KeyMalformed("grant_id is not a GrantId"))?;
        Ok(Self { grant_kind, grant })
    }
}

impl GrantInstance {
    fn own_key(&self) -> Result<GrantInstanceKey, MdError> {
        Ok(GrantInstanceKey {
            grant_kind: u8::try_from(self.grant_kind)
                .map_err(|_| MdCodecError::ValueMalformed("instance grant_kind above 0xFF"))?,
            grant: GrantId::from_bytes(id16(&self.grant_id, "instance grant_id is not 16 bytes")?)
                .map_err(|_| MdCodecError::ValueMalformed("instance grant_id is not a GrantId"))?,
        })
    }
}

impl Record for GrantInstance {
    const DOMAIN: DomainClass = DomainClass::Namespace;
    const FAMILY: u8 = FAMILY_GRANT_INSTANCE;
    const SCHEMA_ID: u16 = <Self as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = GRANT_INSTANCE_SCHEMA_VERSION;
    type Key = GrantInstanceKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(self)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, GRANT_INSTANCE_SCHEMA_VERSION)?;
        Ok(bodies::decode_body(body)?)
    }
    // SEAM-03 INV-MD-38: the body names its kind and grant
    fn self_key(&self) -> Result<Option<GrantInstanceKey>, MdError> {
        Ok(Some(self.own_key()?))
    }
    fn self_key_in(&self, ns: &NamespaceScope) -> Result<Option<Vec<u8>>, MdError> {
        Ok(Some(self.own_key()?.encode_in(ns)?))
    }
}

/// Infrastructure AuditEvent `0x12` key (`records::infra_audit`): `(partition, seq)`, `seq >= 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfraAuditEventKey {
    pub partition: u16,
    pub seq: u64,
}

impl RecordKey for InfraAuditEventKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.19 T3) only a BudgetGrantAdmin scope writes the infrastructure audit stream through
        // the typed path (fail closed for every other scope; the membership release keeps its raw path)
        if !budget_admin_of(scope, None) {
            return Err(scope_violation());
        }
        Ok(infra_audit_event_key(self.partition, self.seq)?)
    }
}

/// Infrastructure AuditHead `0x13` key (`records::infra_audit`): `(partition)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfraAuditHeadKey {
    pub partition: u16,
}

impl RecordKey for InfraAuditHeadKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (S4.19 T3) as InfraAuditEventKey
        if !budget_admin_of(scope, None) {
            return Err(scope_violation());
        }
        Ok(infra_audit_head_key(self.partition)?)
    }
}

/// An infrastructure AuditEvent `0x12` row: the Administrative T2 event body (0x1202 v1) under the infrastructure
/// domain, its bytes SEAM-18's verbatim (INV-MD-59).
#[derive(Clone, PartialEq, Eq)]
pub struct InfraAuditEventRow(pub AdminAuditEvent);

impl core::fmt::Debug for InfraAuditEventRow {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        // the event bytes may name tenants and principals: only their length is rendered
        f.debug_struct("InfraAuditEventRow")
            .field("len", &self.0.as_bytes().len())
            .finish()
    }
}

impl Record for InfraAuditEventRow {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_INFRA_AUDIT_EVENT;
    const SCHEMA_ID: u16 = ADMIN_AUDIT_EVENT_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = ADMIN_AUDIT_SCHEMA_VERSION;
    type Key = InfraAuditEventKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-59: SEAM-18's event bytes verbatim; MD never decodes or re-encodes them
        out.extend_from_slice(self.0.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, ADMIN_AUDIT_SCHEMA_VERSION)?;
        Ok(Self(AdminAuditEvent::new(body.to_vec())?))
    }
}

/// An infrastructure AuditHead `0x13` row: the Administrative T2 head body (0x1203 v1) under the infrastructure domain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfraAuditHeadRow(pub AdminAuditHead);

impl Record for InfraAuditHeadRow {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_INFRA_AUDIT_HEAD;
    const SCHEMA_ID: u16 = <AdminAuditHead as Body>::SCHEMA_ID;
    const SCHEMA_VERSION: u16 = ADMIN_AUDIT_SCHEMA_VERSION;
    type Key = InfraAuditHeadKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        out.extend_from_slice(&bodies::encode_body(&self.0)?);
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, ADMIN_AUDIT_SCHEMA_VERSION)?;
        Ok(Self(bodies::decode_body(body)?))
    }
}

/// Infrastructure AuditBatch `0x14` key (`records::infra_audit`): `(partition, batch_seq)`, `batch_seq >= 1`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InfraAuditBatchKey {
    pub partition: u16,
    pub batch_seq: u64,
}

impl RecordKey for InfraAuditBatchKey {
    fn encode(&self, scope: &MetadataScope) -> Result<Vec<u8>, MdError> {
        // SEAM-03 INV-MD-02: (OD-TEL-24 follow-up) as InfraAuditEventKey: only a BudgetGrantAdmin scope names a 0x14 key
        // through the typed path (and its gate admits no point get or write of it, only the one range read)
        if !budget_admin_of(scope, None) {
            return Err(scope_violation());
        }
        Ok(infra_audit_batch_key(self.partition, self.batch_seq)?)
    }
}

/// (OD-TEL-24 follow-up) Every AuditBatch `0x14` key of `partition`, the range of a `BudgetGrantAdmin` transaction's
/// newest-batch read (`GuardedTxn::last_infra_audit_batch`): [`infra_audit_batch_range`], built only under a
/// `BudgetGrantAdmin` scope. The scope's gate then pins it to partition 0 (`ScopeGate::scan_range`).
///
/// # Errors
/// `MD_SCOPE_VIOLATION` under any other scope; the key codec's.
// SEAM-03 INV-MD-02: (OD-TEL-24 follow-up) as the 0x12/0x13 keys: no other scope builds a 0x14 range through the typed
// path, so an unrestricted purpose's gate never sees one
pub fn infra_audit_batch_scope_range(
    scope: &MetadataScope,
    partition: u16,
) -> Result<KeyRange, MdError> {
    if !budget_admin_of(scope, None) {
        return Err(scope_violation());
    }
    Ok(infra_audit_batch_range(partition)?)
}

/// An infrastructure AuditBatch `0x14` row: SEAM-18's `AuditBatch` bytes verbatim (0x1201 v1, INV-MD-59), the type
/// [`crate::scope_gate::ScopeGate`] checks a `0x14` access against. CP-019 reads a batch row raw, through its one
/// `sealed_through` parser (`infra_seal::sealed_through`), never through this type's decode.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InfraAuditBatchRow(pub AdminAuditBatch);

impl Record for InfraAuditBatchRow {
    const DOMAIN: DomainClass = DomainClass::Infrastructure;
    const FAMILY: u8 = FAMILY_INFRA_AUDIT_BATCH;
    const SCHEMA_ID: u16 = AUDIT_BATCH_SCHEMA_ID;
    const SCHEMA_VERSION: u16 = AUDIT_BATCH_SCHEMA_VERSION;
    type Key = InfraAuditBatchKey;
    fn encode_body(&self, out: &mut Vec<u8>) -> Result<(), MdError> {
        // SEAM-03 INV-MD-59: SEAM-18's batch bytes verbatim; MD never decodes or re-encodes them
        out.extend_from_slice(self.0.as_bytes());
        Ok(())
    }
    fn decode_body(body: &[u8], schema_version: u16) -> Result<Self, MdError> {
        check_schema_version(schema_version, AUDIT_BATCH_SCHEMA_VERSION)?;
        Ok(Self(AdminAuditBatch(AuditBatchBody::new(body.to_vec())?)))
    }
}

#[cfg(test)]
#[path = "authority_budget_tests.rs"]
mod tests;
