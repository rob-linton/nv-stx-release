//! (S4.19, WP-D3-19 task 3; nv-stx5's SEAM-03 C2 rules for BudgetGrant issuance) The key, expect and range pins of a
//! [`ScopePurpose::BudgetGrantAdmin`] gate. `family_admitted` fixes the (domain, family, op) set; this module narrows
//! each admitted operation to exact keys built from the verified scope alone:
//!
//! - Infrastructure BudgetGrant `0x0A`: the scope's own grant key `(tenant, grant_kind, namespace, 0)` and its tenant's
//!   envelope `(tenant, 0x03, 0, 0)`, by point get; a put of the grant is insert-if-absent or a compare-and-set at the
//!   revision this transaction point-read there; a put of the envelope is insert-if-absent only. A range read is the
//!   tenant's one prefix `[<infrastructure> 0A ‖ tenant, strinc(…))`, at most [`MAX_BUDGET_GRANT_SCAN`] + 1 rows.
//! - Infrastructure AuditEvent `0x12`: one exact partition-0 event key, insert-if-absent only. AuditHead `0x13`: the
//!   partition-0 head, point get and insert-if-absent or compare-and-set at the revision read.
//! - Administrative: exact point gets of the tenant's own LimitsConfig `0x09` document, its TenantRecord `0x01` and the
//!   actor's Principal `0x04` homed in the tenant.
//!
//! (S4.19 envelope refresh) A scope of the tenant envelope itself (no namespace, `grant_kind` 0x03: a tenant limits
//! change's refresh step) is narrower: the tenant prefix range read, the envelope's point get and its compare-and-set
//! at the revision read with a CHANGED body allowed (never an insert), and the infrastructure audit partition 0 as
//! above. No namespace grant key, no administrative read. A scope of no namespace and any other kind reaches nothing.
//!
//! Nothing else: no delete, no marker, no other key, family or domain (`MD_SCOPE_VIOLATION`).

use crate::authority::{
    BudgetGrantKey, InfraAuditHeadKey, LimitsConfigKey, MAX_BUDGET_GRANT_SCAN, MdError,
    MetadataScope, PrincipalKey, RecordKey, TenantRecordKey,
};
use crate::key::{DomainClass, KeyRange, read_header, strinc};
use crate::records::budget_grant::GRANT_KIND_TENANT_ENVELOPE;
use crate::records::infra_audit::{
    FAMILY_INFRA_AUDIT_EVENT, FAMILY_INFRA_AUDIT_HEAD, INFRA_AUDIT_PARTITION,
};

use super::{
    FAMILY_BUDGET_GRANT, FAMILY_LIMITS_CONFIG, FAMILY_PRINCIPAL, FAMILY_TENANT_RECORD, violation,
};

/// The pins of one `BudgetGrantAdmin` transaction (module doc). A scope the key codec refuses (no product constructor
/// builds one) gets empty pins, so it reaches nothing.
#[derive(Debug, Default)]
pub(super) struct BudgetGate {
    /// The scope's own grant's `0x0A` key.
    grant: Option<Vec<u8>>,
    /// The tenant envelope's `0x0A` key.
    envelope: Option<Vec<u8>>,
    /// `<infrastructure> 0A ‖ tenant`: the one range prefix.
    tenant_prefix: Option<Vec<u8>>,
    /// The exact administrative point-get keys, each with its family.
    admin: Vec<(u8, Vec<u8>)>,
    /// The partition-0 AuditHead `0x13` key.
    audit_head: Option<Vec<u8>>,
    /// `<infrastructure> 12 ‖ u16(0)`: the partition-0 event prefix (an event key is it plus a non-zero `u64`).
    audit_events: Option<Vec<u8>>,
    /// Each `0x0A` or `0x13` row this transaction point-read, with its revision (`None`: absent): the base a
    /// compare-and-set must move from.
    reads: Vec<(Vec<u8>, Option<u64>)>,
    /// The tenant envelope's body bytes as this transaction point-read them (`None`: absent, unread or not
    /// encodable): the only body its compare-and-set rewrite may write back.
    envelope_body: Option<Vec<u8>>,
    /// (S4.19 envelope refresh) The scope is the tenant envelope's own (no namespace, kind 0x03): its compare-and-set
    /// may change the envelope's body, and nothing outside the module doc's narrower set is pinned.
    refresh: bool,
}

impl BudgetGate {
    /// The pins of `scope`, a `BudgetGrantAdmin` scope.
    pub(super) fn new(scope: &MetadataScope) -> Self {
        let (Some(tenant), Some((namespace, kind)), Some(actor)) = (
            scope.tenant_id(),
            scope.budget_grant(),
            scope.profile_actor().copied(),
        ) else {
            return Self::default();
        };
        // SEAM-21 INV-ADM-04: (S4.19 envelope refresh) no namespace is the envelope's own refresh scope, of kind 0x03
        // only; any other kind without a namespace reaches nothing
        let refresh = namespace.is_none();
        if refresh && kind != GRANT_KIND_TENANT_ENVELOPE {
            return Self::default();
        }
        let grant = namespace.and_then(|namespace| {
            BudgetGrantKey {
                tenant,
                grant_kind: kind,
                namespace: Some(namespace),
                user: None,
            }
            .encode(scope)
            .ok()
        });
        let envelope = BudgetGrantKey::tenant_envelope(tenant).encode(scope).ok();
        let tenant_prefix = {
            let mut p = crate::key::KeyBuf::infrastructure(FAMILY_BUDGET_GRANT);
            p.id(tenant.as_bytes()).ok().map(|p| p.as_bytes().to_vec())
        };
        let mut admin = Vec::new();
        // SEAM-03 INV-MD-02: (S4.19 envelope refresh) the refresh reads no administrative row (its amounts come from
        // the tenant change's candidate document, checked in the change's own scope)
        let admin_keys = if refresh {
            Vec::new()
        } else {
            vec![
                (
                    FAMILY_LIMITS_CONFIG,
                    LimitsConfigKey::tenant(tenant).encode(scope),
                ),
                (
                    FAMILY_TENANT_RECORD,
                    TenantRecordKey { tenant }.encode(scope),
                ),
                (
                    FAMILY_PRINCIPAL,
                    PrincipalKey {
                        home: Some(tenant),
                        principal: actor,
                    }
                    .encode(scope),
                ),
            ]
        };
        for (family, key) in admin_keys {
            if let Ok(k) = key {
                admin.push((family, k));
            }
        }
        let audit_head = InfraAuditHeadKey {
            partition: INFRA_AUDIT_PARTITION,
        }
        .encode(scope)
        .ok();
        let audit_events = {
            let mut p = crate::key::KeyBuf::infrastructure(FAMILY_INFRA_AUDIT_EVENT);
            p.u16(INFRA_AUDIT_PARTITION);
            Some(p.as_bytes().to_vec())
        };
        Self {
            grant,
            envelope,
            tenant_prefix,
            admin,
            audit_head,
            audit_events,
            reads: Vec::new(),
            envelope_body: None,
            refresh,
        }
    }

    fn is(pin: Option<&Vec<u8>>, key: &[u8]) -> bool {
        pin.is_some_and(|p| p.as_slice() == key)
    }

    /// Whether `key` is exactly one partition-0 AuditEvent row: the prefix, then a non-zero `u64` seq, nothing more.
    fn audit_event_key(&self, key: &[u8]) -> bool {
        let Some(p) = &self.audit_events else {
            return false;
        };
        let Some(seq) = key.strip_prefix(p.as_slice()) else {
            return false;
        };
        seq.len() == 8
            && seq.iter().any(|b| *b != 0)
            && read_header(key).is_ok_and(|(h, _)| {
                h.domain == DomainClass::Infrastructure && h.family == FAMILY_INFRA_AUDIT_EVENT
            })
    }

    /// `key` (of `family`, whose domain `family_admitted` already fixed) is one this scope may name.
    // SEAM-03 INV-MD-02: (S4.19 T3, nv-stx5's C2 rules) every key is exact and built from the verified scope; another
    // tenant's or namespace's grant, a prefix, a widened key or another partition never reaches the store
    pub(super) fn own_key(&self, family: u8, key: &[u8]) -> Result<(), MdError> {
        let ok = match family {
            FAMILY_BUDGET_GRANT => {
                Self::is(self.grant.as_ref(), key) || Self::is(self.envelope.as_ref(), key)
            }
            FAMILY_INFRA_AUDIT_EVENT => self.audit_event_key(key),
            FAMILY_INFRA_AUDIT_HEAD => Self::is(self.audit_head.as_ref(), key),
            FAMILY_LIMITS_CONFIG | FAMILY_TENANT_RECORD | FAMILY_PRINCIPAL => self
                .admin
                .iter()
                .any(|(f, k)| *f == family && k.as_slice() == key),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// After a point read of `family` at `key` answered at `revision` with `body` (`None`: absent).
    pub(super) fn read(
        &mut self,
        family: u8,
        key: &[u8],
        revision: Option<u64>,
        body: Option<Vec<u8>>,
    ) {
        if matches!(family, FAMILY_BUDGET_GRANT | FAMILY_INFRA_AUDIT_HEAD) {
            self.reads.retain(|(k, _)| k.as_slice() != key);
            self.reads.push((key.to_vec(), revision));
        }
        if family == FAMILY_BUDGET_GRANT && Self::is(self.envelope.as_ref(), key) {
            self.envelope_body = body;
        }
    }

    /// Whether `expected` is a compare-and-set at the revision this transaction point-read at `key`.
    fn cas_at_read(&self, key: &[u8], expected: Option<Option<u64>>) -> bool {
        let Some(Some(r)) = expected else {
            return false;
        };
        self.reads
            .iter()
            .any(|(k, seen)| k.as_slice() == key && *seen == Some(r))
    }

    /// Before a write at `key` (of `family`, already pinned by [`Self::own_key`]) with compare-and-set `expected`
    /// (`Some(None)`: insert-if-absent; `None`: an unconditional put).
    // SEAM-03 INV-MD-02: (S4.19 T3) a grant is inserted or moved by compare-and-set from the row this transaction read
    // (SEAM-21 INV-ADM-04: Σ grants ≤ envelope is checked against what was read); an audit event is inserted only; an
    // unconditional put is refused
    // SEAM-21 INV-ADM-04: the scope tenant's own envelope is inserted, or rewritten by compare-and-set at the revision
    // read with exactly the body read (amounts unchanged): every issuer of a tenant then serializes on that one key
    pub(super) fn put(
        &self,
        family: u8,
        key: &[u8],
        expected: Option<Option<u64>>,
        body: Option<&[u8]>,
    ) -> Result<(), MdError> {
        let insert = expected == Some(None);
        let ok = match family {
            // SEAM-21 INV-ADM-04: (S4.19 envelope refresh) only the envelope's own refresh scope changes its body, by
            // compare-and-set at the revision this transaction read; never an insert (an absent envelope is the first
            // namespace grant's to write) and never an unconditional put
            FAMILY_BUDGET_GRANT if self.refresh && Self::is(self.envelope.as_ref(), key) => {
                self.cas_at_read(key, expected) && body.is_some()
            }
            FAMILY_BUDGET_GRANT if Self::is(self.envelope.as_ref(), key) => {
                insert
                    || (self.cas_at_read(key, expected)
                        && body.is_some()
                        && self.envelope_body.as_deref() == body)
            }
            FAMILY_BUDGET_GRANT => insert || self.cas_at_read(key, expected),
            FAMILY_INFRA_AUDIT_EVENT => insert,
            FAMILY_INFRA_AUDIT_HEAD => insert || self.cas_at_read(key, expected),
            _ => false,
        };
        if ok { Ok(()) } else { Err(violation()) }
    }

    /// Before a range read of `family` over `range` with `limit`.
    // SEAM-03 INV-MD-07: (S4.19 T3) the one range: exactly the tenant's 0x0A prefix (a resume start inside it), never
    // another tenant's; SEAM-03 INV-MD-08: at most the per-tenant cap plus the one probe row
    pub(super) fn scan(&self, family: u8, range: &KeyRange, limit: u32) -> Result<(), MdError> {
        let Some(prefix) = &self.tenant_prefix else {
            return Err(violation());
        };
        let Ok(end) = strinc(prefix) else {
            return Err(violation());
        };
        let ok = family == FAMILY_BUDGET_GRANT
            && range.start.starts_with(prefix)
            && range.end == end
            && range.start < range.end
            && limit >= 1
            && limit <= MAX_BUDGET_GRANT_SCAN.saturating_add(1);
        if ok { Ok(()) } else { Err(violation()) }
    }
}
