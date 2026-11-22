//! (S4.19, WP-D3-19 task 3; nv-stx5's SEAM-03 C2 rules for BudgetGrant issuance) The key, expect and range pins of a
//! [`ScopePurpose::BudgetGrantAdmin`] gate. `family_admitted` fixes the (domain, family, op) set; this module narrows
//! each admitted operation to exact keys built from the verified scope alone:
//!
//! - Infrastructure BudgetGrant `0x0A`: the scope's own grant key `(tenant, grant_kind, namespace, 0)` and its tenant's
//!   envelope `(tenant, 0x03, 0, 0)`, by point get; a put of the grant is insert-if-absent or a compare-and-set at the
//!   revision this transaction point-read there; a put of the envelope is insert-if-absent only. A range read is the
//!   tenant's one prefix `[<infrastructure> 0A ‖ tenant, strinc(…))`, at most [`MAX_BUDGET_GRANT_SCAN`] + 1 rows.
//! - Infrastructure AuditEvent `0x12`: one exact partition-0 event key, insert-if-absent only. AuditHead `0x13`: the
//!   partition-0 head, point get and insert-if-absent or compare-and-set at the revision read. (OD-TEL-24 follow-up)
//!   AuditBatch `0x14`: one range read, exactly `infra_audit_batch_range(INFRA_AUDIT_PARTITION)` (the append's
//!   newest-batch read); no point get or write.
//! - Administrative: exact point gets of the tenant's own LimitsConfig `0x09` document, its TenantRecord `0x01` and the
//!   actor's Principal `0x04` homed in the tenant.
//!
//! (S4.19 T3 user grant) A kind-0x02 scope (PrincipalNamespaceGrant, its target user named) swaps the kind-0x01 pins
//! for its own: the grant key `(tenant, 0x02, namespace, user)`, the user's PrincipalEnvelope `(tenant, 0x04, 0, user)`
//! in the envelope's place (insert-if-absent or the identical-body compare-and-set), and the user's Principal `0x04`
//! homed in the tenant in the LimitsConfig document's place. The tenant range and the audit pins are the same.
//! (S4.19 T3 multi-namespace user grant) A kind-0x02 batch issue scope pins one grant key per namespace it names (at
//! most `MAX_USER_GRANT_BATCH`, each from its own kernel grant), and nothing else beyond a kind-0x02 scope's pins.
//!
//! Nothing else: no delete, no marker, no other key, family or domain (`MD_SCOPE_VIOLATION`).

use crate::authority::{
    BudgetGrantKey, InfraAuditHeadKey, LimitsConfigKey, MAX_BUDGET_GRANT_SCAN,
    MAX_USER_GRANT_BATCH, MdError, MetadataScope, PrincipalKey, RecordKey, TenantRecordKey,
};
use crate::key::{DomainClass, KeyRange, read_header, strinc};
use crate::records::budget_grant::{GRANT_KIND_NAMESPACE, GRANT_KIND_PRINCIPAL_NAMESPACE};
use crate::records::infra_audit::{
    FAMILY_INFRA_AUDIT_EVENT, FAMILY_INFRA_AUDIT_HEAD, INFRA_AUDIT_PARTITION,
    infra_audit_batch_range,
};

use super::{
    FAMILY_BUDGET_GRANT, FAMILY_LIMITS_CONFIG, FAMILY_PRINCIPAL, FAMILY_TENANT_RECORD, violation,
};

/// The pins of one `BudgetGrantAdmin` transaction (module doc). A scope the key codec refuses (no product constructor
/// builds one) gets empty pins, so it reaches nothing.
#[derive(Debug, Default)]
pub(super) struct BudgetGate {
    /// The scope's own grant's `0x0A` key; (S4.19 T3 multi-namespace user grant) a kind-0x02 batch issue scope's one
    /// key per namespace.
    grants: Vec<Vec<u8>>,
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
    /// (OD-TEL-24 follow-up) The partition-0 AuditBatch `0x14` range: the one `0x14` range read.
    audit_batches: Option<KeyRange>,
    /// Each `0x0A` or `0x13` row this transaction point-read, with its revision (`None`: absent): the base a
    /// compare-and-set must move from.
    reads: Vec<(Vec<u8>, Option<u64>)>,
    /// The tenant envelope's body bytes as this transaction point-read them (`None`: absent, unread or not
    /// encodable): the only body its compare-and-set rewrite may write back.
    envelope_body: Option<Vec<u8>>,
}

impl BudgetGate {
    /// The pins of `scope`, a `BudgetGrantAdmin` scope.
    pub(super) fn new(scope: &MetadataScope) -> Self {
        let (Some(tenant), Some((namespaces, kind)), Some(actor)) = (
            scope.tenant_id(),
            scope.budget_grant_namespaces(),
            scope.profile_actor().copied(),
        ) else {
            return Self::default();
        };
        // SEAM-03 INV-MD-02: (S4.19 T3 user grant) the admitted set is a pure function of the scope's (kind, namespace,
        // user): kind 0x01 (no user) pins exactly the namespace's grant, the 0x03 tenant envelope and the tenant's
        // LimitsConfig document; kind 0x02 (its user) pins exactly (t, 0x02, ns, user), that user's 0x04
        // PrincipalEnvelope (t, 0x04, 0, user) and that user's Principal row, and no LimitsConfig document. Any other
        // (kind, user) pairing (the kernel mints none) reaches nothing.
        // SEAM-03 INV-MD-08: (S4.19 T3 multi-namespace user grant) a kind-0x02 batch pins (t, 0x02, ns, user) for each
        // of its at most MAX_USER_GRANT_BATCH namespaces and nothing more; kind 0x01 stays exactly one namespace
        if namespaces.is_empty() || namespaces.len() > MAX_USER_GRANT_BATCH {
            return Self::default();
        }
        let (grants, envelope, doc): (Vec<Vec<u8>>, _, _) =
            match (kind, scope.target_user(), namespaces) {
                (GRANT_KIND_NAMESPACE, None, [namespace]) => (
                    BudgetGrantKey::namespace_grant(tenant, *namespace)
                        .encode(scope)
                        .ok()
                        .into_iter()
                        .collect(),
                    BudgetGrantKey::tenant_envelope(tenant).encode(scope).ok(),
                    Some((
                        FAMILY_LIMITS_CONFIG,
                        LimitsConfigKey::tenant(tenant).encode(scope),
                    )),
                ),
                (GRANT_KIND_PRINCIPAL_NAMESPACE, Some(user), _) => (
                    namespaces
                        .iter()
                        .filter_map(|n| {
                            BudgetGrantKey::principal_grant(tenant, *n, user)
                                .encode(scope)
                                .ok()
                        })
                        .collect(),
                    BudgetGrantKey::principal_envelope(tenant, user)
                        .encode(scope)
                        .ok(),
                    Some((
                        FAMILY_PRINCIPAL,
                        PrincipalKey {
                            home: Some(tenant),
                            principal: user,
                        }
                        .encode(scope),
                    )),
                ),
                _ => return Self::default(),
            };
        let tenant_prefix = {
            let mut p = crate::key::KeyBuf::infrastructure(FAMILY_BUDGET_GRANT);
            p.id(tenant.as_bytes()).ok().map(|p| p.as_bytes().to_vec())
        };
        let mut admin = Vec::new();
        for (family, key) in doc.into_iter().chain([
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
        ]) {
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
            grants,
            envelope,
            tenant_prefix,
            admin,
            audit_head,
            audit_events,
            // SEAM-03 INV-MD-07: (OD-TEL-24 follow-up) built from the partition constant, never the caller's range
            audit_batches: infra_audit_batch_range(INFRA_AUDIT_PARTITION).ok(),
            reads: Vec::new(),
            envelope_body: None,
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
                self.grants.iter().any(|g| g.as_slice() == key)
                    || Self::is(self.envelope.as_ref(), key)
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

    /// (OD-TEL-24 follow-up) Before the newest-batch range read of AuditBatch `0x14` over `range`.
    // SEAM-03 INV-MD-07: (nv-stx5's condition 3) exactly partition 0's 0x14 range, both bounds; another partition, a
    // widened, narrowed or shifted range is refused
    pub(super) fn batch_scan(&self, range: &KeyRange) -> Result<(), MdError> {
        match &self.audit_batches {
            Some(r) if r.start == range.start && r.end == range.end => Ok(()),
            _ => Err(violation()),
        }
    }
}
