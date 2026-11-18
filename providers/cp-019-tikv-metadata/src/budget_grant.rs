//! S4.19 T3 (WP-D3-19 task 3, "BudgetGrant issuance"; SEAM-21 §3.8.2 two-step, §3.8.3 enforced-first): the
//! enforced half of a namespace limits PUT. [`crate::scope_limits::put_namespace_limits`] runs these steps, in this
//! order (owner rulings, nv-stx7 as SEAM-14 owner), each its own transaction with its own self-marked CommitId:
//! different authorities never share a transaction (SEAM-03 §3.13).
//!
//! 1. **PRE** (read-only namespace transaction under the doc write's `LimitsAdmin` scope, rolled back): the doc write's
//!    own checks ([`crate::scope_limits::prepare`]: owner check, idempotency record, `If-Match`, SEAM-21 §3.5 against
//!    the tenant's document). A stored record with the same binding skips steps 2-4 (the doc write answers the replay).
//!    It computes the candidate grant amounts (`Max(n)` and `UnlimitedWithinParent` as configured; `Disabled` is not
//!    in the grant, OD-ADM-03 "not counted here"), the candidate generation (the grant's `source_generation`) and the
//!    revisions of the owner rows (TenantRecord `0x01`, the actor's Principal `0x04`). Any refusal writes nothing.
//! 2. **ISSUE** (infrastructure transaction, `BudgetGrantAdmin` scope): the owner rows again (a moved revision is
//!    `MD_CONFLICT`, a caller who is no longer the Active root `AUZ_DENIED`), the one tenant scan (cap + 1, past it
//!    `MD_BOUND_EXCEEDED`), the tenant envelope written from the tenant's document if absent, `Σ grants <= envelope`
//!    per dimension (else `ADM_PARENT_LIMIT`), the namespace's grant inserted or moved by compare-and-set (equal
//!    amounts: nothing written; a decrease: `ERR_FEATURE_PLANNED`), and its `adm.budget_grant.issued` record appended
//!    to the infrastructure audit stream in the same transaction.
//! 3. **INSTALL** (namespace transaction, a second `LimitsAdmin` scope): the GrantInstance `0x62` Active at the grant's
//!    generation and fence, and one namespace UsageCounterShard `0x61` per granted `Max` dimension (shard 0).
//! 4. **ACCEPT** (infrastructure transaction, `BudgetGrantAdmin` scope): the grant `Issued` -> `Accepted` at the same
//!    generation and fence; a moved generation or fence is `MD_CONFLICT`.
//!
//! A failure after step 2 leaves the committed steps in place; the PUT's retry under the same key finds the grant
//! with equal amounts and finishes the remaining steps as no-ops or completions (no reconciler in this slice).
//!
//! **Envelope refresh** (S4.19, owed by T3; SEAM-21 §3.8.3 enforced-first for a TENANT limits change):
//! [`crate::scope_limits::put_tenant_limits`] runs one ENVELOPE step between its read-only PRE checks and its doc
//! write, in its own infrastructure transaction under a `BudgetGrantAdmin` scope of the tenant's envelope (kind 0x03,
//! no namespace; [`EnvelopeRefresh`]) with its own CommitId ([`stage_refresh`]): the envelope locked; absent, or its
//! amounts already the candidate document's ([`envelope_amounts`], the bootstrap's own function), nothing is written;
//! otherwise the one tenant scan, `Σ` counted NamespaceGrants <= the new envelope per dimension any of them names (else
//! `ADM_PARENT_LIMIT`, nothing written, never clamped), the envelope rewritten by compare-and-set at its read revision
//! at the next generation, and its `adm.budget_grant.issued` record in the same transaction. A failure before the doc
//! write leaves the envelope ahead; the retry under the same key finds it equal and writes only the document.
//!
//! Gaps (fail closed, listed in the slice report): no `limits.changed` emitter exists, so none is emitted; a decrease
//! (reclaim) of a namespace grant is not offered.

use std::collections::BTreeMap;

use nv_stx_admission::dims::{Scopes, scope_rows};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_errors::{NvStxError, adm, auz, err, md, tel};
use nv_stx_metadata::authority::{
    BudgetGrantKey, GrantInstanceKey, GuardedTxn, InfraAuditEventKey, InfraAuditEventRow,
    InfraAuditHeadKey, InfraAuditHeadRow, LimitsConfigKey, MAX_BUDGET_GRANT_SCAN, MdError,
    MetadataAuthority, MetadataScope, PrincipalKey, ScopePurpose, ScopedRange, TenantRecordKey,
    TxnOptions, UsageCounterShardKey, Versioned,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::budget_grant::{
    BudgetGrant, GRANT_KIND_NAMESPACE, GRANT_KIND_TENANT_ENVELOPE, GRANT_STATE_ACCEPTED,
    GRANT_STATE_ISSUED, GRANT_STATE_RECLAIMING, GrantAmount, GrantInstance, INSTANCE_STATE_ACTIVE,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION;
use nv_stx_metadata::records::limits_config::LimitsConfigDocument;
use nv_stx_metadata::records::quota::UsageCounterShard;
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_types::id::{AuditEventId, GrantId, NamespaceId, PrincipalId, TenantId};

use crate::bucket_admin::{BucketAdminTxn, integrity, refuse};
use crate::budget_grant_audit::{BudgetGrantIssuedFacts, budget_grant_issued_event};
use crate::membership_audit::{INFRA_HEAD_BUDGET, InfraAppend};
use crate::namespace_profile::record_fault;
use crate::scope_limits::{Prepared, PutScopeLimitsRequest, limits_of, prepare};

/// SEAM-21 §3.3 `scope_kind` Namespace, the namespace shard's body field (the key codec writes the same byte).
const SCOPE_KIND_NAMESPACE: u32 = 0x03;

/// The most GrantInstance `0x62` rows a namespace's `/limits` read takes in one range read (this slice writes one per
/// namespace; more than this is `MD_BOUND_EXCEEDED`, never a truncated answer).
pub const MAX_INSTANCE_SCAN: u32 = 16;

/// The `adm.budget_grant.issued` facts the dispatch supplies (the rest are the issue's own: tenant, namespace, grant,
/// generation and actor come from the verified scopes and the grant written).
#[derive(Clone, Copy, Debug)]
pub struct IssueAuditContext {
    /// A fresh SEAM-18 event ID (kind 0x00A3), drawn by the storage kernel.
    pub event_id: AuditEventId,
    /// Wall-clock nanoseconds of the change.
    pub occurred_ns: i64,
    /// This node's ID.
    pub node: [u8; 16],
    /// This process's audit boot epoch (>= 1).
    pub boot_epoch: u32,
    /// The dispatch's `RequestId`.
    pub request_id: [u8; 16],
    /// The dispatch's actor key digest, when it carries one.
    pub idempotency_digest: Option<[u8; 32]>,
}

/// The scopes and fresh identities of the enforced-first steps (module docs). Each scope is self-marked with its own
/// CommitId; none is the doc write's.
#[derive(Debug)]
pub struct EnforceFirst<'a> {
    /// `MetadataScope::for_budget_grant_admin` of a kernel-minted grant for the namespace's NamespaceGrant: the issue.
    pub issue_scope: &'a MetadataScope,
    /// A second `MetadataScope::for_limits_admin` of the namespace: the install.
    pub install_scope: &'a MetadataScope,
    /// Another `MetadataScope::for_budget_grant_admin` of the same grant: the acceptance.
    pub accept_scope: &'a MetadataScope,
    /// A fresh GrantId (storage pilot mint); used only when the namespace has no grant yet.
    pub grant_id: GrantId,
    /// Another fresh GrantId, never `grant_id`; used only when the tenant has no envelope yet.
    pub envelope_id: GrantId,
    /// The issue record's facts.
    pub audit: IssueAuditContext,
}

fn violation() -> MdError {
    NvStxError::builder(md::MD_SCOPE_VIOLATION).build()
}

fn bound_exceeded() -> MdError {
    NvStxError::builder(md::MD_BOUND_EXCEEDED).build()
}

impl EnforceFirst<'_> {
    /// Each step's scope is this change's: the issue and accept scopes `BudgetGrantAdmin` of `doc`'s tenant, namespace
    /// and kind 0x01, the install scope a `LimitsAdmin` scope of `doc`'s namespace, all with `doc`'s actor and each with
    /// its own CommitId (four distinct ones with the doc write's).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` otherwise, before anything is read.
    pub fn check(&self, doc: &MetadataScope) -> Result<(), MdError> {
        let (Some(tenant), Some(namespace), Some(actor), Some(c0)) = (
            doc.tenant_id(),
            doc.limits_namespace(),
            doc.profile_actor(),
            doc.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        let budget = |s: &MetadataScope| {
            s.purpose() == ScopePurpose::BudgetGrantAdmin
                && s.tenant_id() == Some(tenant)
                && s.budget_grant() == Some((Some(namespace), GRANT_KIND_NAMESPACE))
                && s.profile_actor() == Some(actor)
        };
        let install = self.install_scope.purpose() == ScopePurpose::LimitsAdmin
            && self.install_scope.tenant_id() == Some(tenant)
            && self.install_scope.limits_namespace() == Some(namespace)
            && self.install_scope.profile_actor() == Some(actor);
        let (Some(c1), Some(c2), Some(c3)) = (
            self.issue_scope.self_marked_commit(),
            self.install_scope.self_marked_commit(),
            self.accept_scope.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        // SEAM-03 INV-MD-02: never one CommitId for two transactions (each step reconciles on its own identity)
        let ids = [c0, c1, c2, c3];
        let distinct = ids
            .iter()
            .enumerate()
            .all(|(i, a)| ids.iter().skip(i.saturating_add(1)).all(|b| a != b));
        // two records never share a GrantId
        if !(budget(self.issue_scope)
            && budget(self.accept_scope)
            && install
            && distinct
            && self.grant_id != self.envelope_id)
        {
            return Err(violation());
        }
        Ok(())
    }
}

/// (S4.19 envelope refresh) The scope and fresh identity of a tenant limits change's ENVELOPE step (module docs).
#[derive(Debug)]
pub struct EnvelopeRefresh<'a> {
    /// `MetadataScope::for_budget_grant_admin` of a kernel-minted grant for the tenant's envelope (kind 0x03, no
    /// namespace), with its own CommitId.
    pub scope: &'a MetadataScope,
    /// The rewrite's `adm.budget_grant.issued` record facts (unused when nothing is written).
    pub audit: IssueAuditContext,
}

impl EnvelopeRefresh<'_> {
    /// The step's scope is this change's: `BudgetGrantAdmin` of `doc`'s tenant's envelope (kind 0x03, no namespace),
    /// `doc`'s actor, and a CommitId of its own (never the doc write's).
    ///
    /// # Errors
    /// `MD_SCOPE_VIOLATION` otherwise, before anything is read.
    pub fn check(&self, doc: &MetadataScope) -> Result<(), MdError> {
        let s = self.scope;
        let (Some(tenant), Some(actor), Some(c0), Some(c1)) = (
            doc.tenant_id(),
            doc.profile_actor(),
            doc.self_marked_commit(),
            s.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        // SEAM-03 INV-MD-02: only the envelope-refresh scope of this tenant and actor, with its own reconcile identity
        let ok = s.purpose() == ScopePurpose::BudgetGrantAdmin
            && s.tenant_id() == Some(tenant)
            && s.budget_grant() == Some((None, GRANT_KIND_TENANT_ENVELOPE))
            && s.profile_actor() == Some(actor)
            && c0 != c1;
        if ok { Ok(()) } else { Err(violation()) }
    }
}

/// What the PRE check captured for the issue.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Candidate {
    /// The candidate grant amounts, dimensions ascending (no `Disabled`).
    pub(crate) amounts: Vec<GrantAmount>,
    /// The candidate configured generation: the grant's `source_generation`.
    pub(crate) source_generation: u64,
    /// The TenantRecord's revision as PRE read it.
    pub(crate) tenant_revision: u64,
    /// The actor's Principal's revision as PRE read it.
    pub(crate) principal_revision: u64,
}

/// The namespace's grant after the issue: what the install and the acceptance move to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Issued {
    pub(crate) grant_id: GrantId,
    pub(crate) generation: u64,
    pub(crate) fence: u64,
    pub(crate) amounts: Vec<GrantAmount>,
}

/// The grant amounts of candidate configured terms: `Max(n)` and `UnlimitedWithinParent` as configured, `Disabled`
/// left out (SEAM-21 OD-ADM-03: not counted here). An absent dimension is not granted either (its registry default
/// defers to the tenant envelope, which this slice does not charge).
fn amounts_of(configured: &BTreeMap<DimensionCode, LimitTerms>) -> Vec<GrantAmount> {
    configured
        .iter()
        .filter(|(_, t)| t.ceiling != LimitValue::Disabled)
        .map(|(d, t)| GrantAmount {
            dimension: u32::from(d.0),
            amount: t.ceiling.to_bytes(),
        })
        .collect()
}

fn value_of(a: &GrantAmount) -> Result<LimitValue, MdError> {
    LimitValue::decode(&a.amount)
        .map_err(|_| MdCodecError::ValueMalformed("grant amount is not a LimitValue").into())
}

fn find(amounts: &[GrantAmount], dimension: u32) -> Option<&GrantAmount> {
    amounts.iter().find(|a| a.dimension == dimension)
}

/// Whether `new` lowers any of `old`'s amounts: a dimension leaving the grant, a lower `Max`, or `Unlimited` -> `Max`.
fn decreases(old: &[GrantAmount], new: &[GrantAmount]) -> Result<bool, MdError> {
    for o in old {
        let Some(n) = find(new, o.dimension) else {
            return Ok(true);
        };
        let lower = match (value_of(o)?, value_of(n)?) {
            (LimitValue::Max(a), LimitValue::Max(b)) => b < a,
            (LimitValue::UnlimitedWithinParent, LimitValue::Max(_)) => true,
            _ => false,
        };
        if lower {
            return Ok(true);
        }
    }
    Ok(false)
}

/// One dimension's amount as it counts against an envelope of `Max(envelope)`: `Max(n)` is `n`, and (fail closed:
/// a grant with no ceiling of its own may draw on the whole envelope) `UnlimitedWithinParent` counts as all of it.
fn counted(v: LimitValue, envelope: u64) -> u64 {
    match v {
        LimitValue::Max(n) => n,
        _ => envelope,
    }
}

/// Whether a tenant-prefix row is a NamespaceGrant that counts against the envelope: Issued and Accepted, and (fail
/// closed: the reclaimed part is not yet returned) Reclaiming. The issue and the envelope refresh count the same rows.
fn counts_against_envelope(g: &BudgetGrant) -> bool {
    g.grant_kind == u32::from(GRANT_KIND_NAMESPACE)
        && (GRANT_STATE_ISSUED..=GRANT_STATE_RECLAIMING).contains(&g.state)
}

/// SEAM-21 INV-ADM-04: `Σ` the other namespaces' grants + `new` <= the envelope, per dimension of `new`.
fn fits(
    envelope: &BudgetGrant,
    others: &[BudgetGrant],
    new: &[GrantAmount],
) -> Result<(), MdError> {
    for a in new {
        let ceiling = match find(&envelope.amounts, a.dimension) {
            Some(e) => value_of(e)?,
            // (fail closed: an envelope that names no amount for a granted dimension cannot account for it)
            None => return Err(refuse(adm::ADM_PARENT_LIMIT)),
        };
        let e = match ceiling {
            // no tenant ceiling: every grant fits
            LimitValue::UnlimitedWithinParent => continue,
            // (fail closed: an envelope that does not count the dimension cannot account for a grant of it)
            LimitValue::Disabled => return Err(refuse(adm::ADM_PARENT_LIMIT)),
            LimitValue::Max(e) => e,
        };
        let mut sum = counted(value_of(a)?, e);
        for g in others {
            if let Some(o) = find(&g.amounts, a.dimension) {
                sum = sum
                    .checked_add(counted(value_of(o)?, e))
                    .ok_or_else(|| refuse(adm::ADM_PARENT_LIMIT))?;
            }
        }
        // SEAM-21 INV-ADM-04: never clamped; a grant that does not fit is refused as above its parent's ceiling
        if sum > e {
            return Err(refuse(adm::ADM_PARENT_LIMIT));
        }
    }
    Ok(())
}

/// The tenant envelope's amounts: the tenant document's ceilings, and the registry default for every tenant-settable
/// dimension this binary enforces that the document lacks.
pub(crate) fn envelope_amounts(
    doc: Option<&LimitsConfigDocument>,
    registry: &DimensionRegistry,
) -> Result<Vec<GrantAmount>, MdError> {
    let mut ceilings: BTreeMap<DimensionCode, LimitValue> = limits_of(doc)?
        .configured
        .iter()
        .map(|(d, t)| (*d, t.ceiling))
        .collect();
    for r in scope_rows(Scopes::T).filter(|r| registry.is_enforced(r.code)) {
        ceilings.entry(r.code).or_insert(r.default_terms().ceiling);
    }
    Ok(ceilings
        .into_iter()
        .map(|(d, v)| GrantAmount {
            dimension: u32::from(d.0),
            amount: v.to_bytes(),
        })
        .collect())
}

/// SEAM-14 INV-AUZ-62 OD-AUZ-30: the owner check's root predicate (the Active tenant's root, Active at the session's
/// generation, homed in the tenant).
fn is_root(
    t: &TenantRecord,
    p: &PrincipalRecord,
    tenant: TenantId,
    actor: PrincipalId,
    generation: u64,
) -> bool {
    let actor = actor.as_bytes().as_slice();
    t.state == TENANT_ACTIVE
        && t.root_principal.as_slice() == actor
        && p.state == PRINCIPAL_ACTIVE
        && p.state_generation == generation
        && p.principal_id.as_slice() == actor
        && p.home_tenant_id.as_slice() == tenant.as_bytes().as_slice()
}

/// Commits `txn` when the stage wrote something, lets it go when it wrote nothing, rolls it back on a refusal.
async fn settle<T: GuardedTxn, X>(txn: T, r: Result<(X, bool), MdError>) -> Result<X, MdError> {
    match r {
        // the commit is self-marked (the step's own CommitId): no marker row
        Ok((x, true)) => txn.commit(None).await.map(|_| x),
        Ok((x, false)) => {
            let _ = txn.rollback().await;
            Ok(x)
        }
        Err(e) => {
            let _ = txn.rollback().await;
            Err(e)
        }
    }
}

/// Step 1 inside the doc write's scope: the doc write's checks, then the candidate (module docs). `None`: a replay.
pub(crate) async fn pre<T: BucketAdminTxn>(
    txn: &mut T,
    req: &PutScopeLimitsRequest<'_>,
) -> Result<Option<Candidate>, MdError> {
    let (configured, next) = match prepare(txn, req).await? {
        Prepared::Replay(_) => return Ok(None),
        Prepared::Fresh {
            configured, next, ..
        } => (configured, next),
    };
    let tenant = req.scope.tenant_id().ok_or_else(violation)?;
    let fault = |e: MdError| {
        if record_fault(&e) {
            refuse(auz::AUZ_DENIED)
        } else {
            e
        }
    };
    let t = txn
        .get::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let p = txn
        .get::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: req.idem.actor,
        })
        .await
        .map_err(fault)?;
    // the owner check passed on these rows, so both exist; their absence now is the owner check's denial
    let (Some(t), Some(p)) = (t, p) else {
        return Err(refuse(auz::AUZ_DENIED));
    };
    Ok(Some(Candidate {
        amounts: amounts_of(&configured),
        source_generation: next,
        tenant_revision: t.revision,
        principal_revision: p.revision,
    }))
}

/// What the issue needs besides its transaction.
pub(crate) struct IssueInput<'a> {
    pub(crate) tenant: TenantId,
    pub(crate) namespace: NamespaceId,
    pub(crate) actor: PrincipalId,
    pub(crate) principal_state_generation: u64,
    pub(crate) candidate: &'a Candidate,
    pub(crate) registry: &'a DimensionRegistry,
    pub(crate) fresh_grant: GrantId,
    pub(crate) fresh_envelope: GrantId,
    pub(crate) audit: &'a IssueAuditContext,
}

/// Appends `event` to the infrastructure audit stream (partition 0) inside `txn`: the head locked, the reserve tier
/// checked first (at either floor `TEL_AUDIT_RESERVE_FULL` and nothing is queued), the event inserted only if absent at
/// the head's `next_seq`, the head moved by compare-and-set (or inserted). The typed equivalent of
/// [`crate::membership_audit::infra_append`].
///
/// # Errors
/// `TEL_AUDIT_RESERVE_FULL`; `MD_VALUE_MALFORMED` for a head at seq 0 or an event outside the body bound;
/// `MD_BOUND_EXCEEDED` for an exhausted seq; the transaction's read and write errors.
pub(crate) async fn append_infra_audit<T: GuardedTxn>(
    txn: &mut T,
    event: Vec<u8>,
) -> Result<InfraAppend, MdError> {
    let event = AdminAuditEvent::new(event)?;
    let head_key = InfraAuditHeadKey {
        partition: INFRA_AUDIT_PARTITION,
    };
    let head = txn.get_for_update::<InfraAuditHeadRow>(&head_key).await?;
    let (next_seq, head_revision) = match &head {
        None => (1, None),
        Some(v) => (v.record.0.next_seq, Some(v.revision)),
    };
    // no sealer yet (OD-TEL-24): every event since seq 1 is unsealed
    let lag = next_seq.checked_sub(1).ok_or(MdCodecError::ValueMalformed(
        "infrastructure audit head next_seq is 0",
    ))?;
    // SEAM-18 INV-TEL-02: §3.9's one classifier and floors, before anything is queued; at either floor nothing is
    // written and the change is refused rather than performed unaudited
    let tier = tier_of(lag, INFRA_HEAD_BUDGET);
    if matches!(
        tier,
        ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
    ) {
        return Err(NvStxError::builder(tel::TEL_AUDIT_RESERVE_FULL).build());
    }
    let following = next_seq.checked_add(1).ok_or(MdCodecError::BoundExceeded(
        "infrastructure audit seq exhausted",
    ))?;
    txn.put_if_revision(
        &InfraAuditEventKey {
            partition: INFRA_AUDIT_PARTITION,
            seq: next_seq,
        },
        &InfraAuditEventRow(event),
        None,
    )?;
    txn.put_if_revision(
        &head_key,
        &InfraAuditHeadRow(AdminAuditHead {
            next_seq: following,
        }),
        head_revision,
    )?;
    Ok(InfraAppend {
        seq: next_seq,
        lag,
        tier,
    })
}

/// Step 2 inside the issue scope's transaction (module docs). `None`: nothing to grant (no amounts and no grant).
/// The `bool` is whether anything was queued.
pub(crate) async fn stage_issue<T: GuardedTxn>(
    txn: &mut T,
    input: &IssueInput<'_>,
) -> Result<(Option<Issued>, bool), MdError> {
    let (tenant, namespace, c) = (input.tenant, input.namespace, input.candidate);
    // (a) SEAM-14 INV-AUZ-62: the owner rows again, exactly; nothing is decided on rows that moved since PRE (no
    // TOCTOU). A caller who is no longer the root is denied (AUZ_DENIED, as the owner check answers); rows that moved
    // while the caller still is the root are a race (fail closed: MD_CONFLICT, so a retry decides on fresh rows)
    let fault = |e: MdError| {
        if record_fault(&e) {
            refuse(auz::AUZ_DENIED)
        } else {
            e
        }
    };
    let t = txn
        .get_for_update::<TenantRecord>(&TenantRecordKey { tenant })
        .await
        .map_err(fault)?;
    let p = txn
        .get_for_update::<PrincipalRecord>(&PrincipalKey {
            home: Some(tenant),
            principal: input.actor,
        })
        .await
        .map_err(fault)?;
    let (Some(t), Some(p)) = (t, p) else {
        return Err(refuse(auz::AUZ_DENIED));
    };
    if !is_root(
        &t.record,
        &p.record,
        tenant,
        input.actor,
        input.principal_state_generation,
    ) {
        tracing::info!("budget grant issue refused: the caller is not this tenant's active root");
        return Err(refuse(auz::AUZ_DENIED));
    }
    if t.revision != c.tenant_revision || p.revision != c.principal_revision {
        return Err(refuse(md::MD_CONFLICT));
    }
    // (b) SEAM-03 INV-MD-08: the one tenant scan, past its cap refused, never truncated
    let rows = txn
        .scan(
            &ScopedRange::<BudgetGrant>::tenant_budgets(),
            MAX_BUDGET_GRANT_SCAN.saturating_add(1),
        )
        .await?;
    if rows.len() > MAX_BUDGET_GRANT_SCAN as usize {
        return Err(bound_exceeded());
    }
    // SEAM-21 INV-ADM-04: the envelope's revision as the scan saw it (its read timestamp): compared below with the
    // locked read, so a grant another issuer committed after this snapshot is never missed
    let scanned_envelope = rows
        .iter()
        .find(|(_, v)| v.record.grant_kind == u32::from(GRANT_KIND_TENANT_ENVELOPE))
        .map(|(_, v)| v.revision);
    let own_ns = namespace.as_bytes().as_slice();
    // the other namespaces' NamespaceGrants that count against the envelope
    let others: Vec<BudgetGrant> = rows
        .into_iter()
        .map(|(_, v)| v.record)
        .filter(|g| counts_against_envelope(g) && g.namespace_id.as_slice() != own_ns)
        .collect();
    // (c) the namespace's own grant and the envelope by point read: the compare-and-set's base (the gate's rule)
    let grant_key = BudgetGrantKey::namespace_grant(tenant, namespace);
    let own = txn.get_for_update::<BudgetGrant>(&grant_key).await?;
    let env_key = BudgetGrantKey::tenant_envelope(tenant);
    let envelope = txn.get_for_update::<BudgetGrant>(&env_key).await?;
    // SEAM-21 INV-ADM-04: every grant-writing issue rewrites the envelope (below), so an envelope locked at another
    // revision than the scan's (or created since it) means a concurrent issuer's grant may be missing from the scan:
    // refused as retryable, nothing written; a retry scans afresh
    if envelope.as_ref().map(|v| v.revision) != scanned_envelope {
        return Err(refuse(md::MD_CONFLICT));
    }
    let now_ms = txn.start_ts() >> 18;
    // (d) what the grant becomes
    let (grant, revision) = match own {
        Some(Versioned {
            record: g,
            revision,
        }) => {
            // (fail closed: a grant being reclaimed or reclaimed has no writer in this slice)
            if g.state != GRANT_STATE_ISSUED && g.state != GRANT_STATE_ACCEPTED {
                return Err(refuse(err::ERR_FEATURE_PLANNED));
            }
            let current = Issued {
                grant_id: GrantId::from_bytes(
                    <[u8; 16]>::try_from(g.grant_id.as_slice())
                        .map_err(|_| integrity("grant_id is not 16 bytes"))?,
                )
                .map_err(|_| integrity("grant_id is not a GrantId"))?,
                generation: g.grant_generation,
                fence: g.fence,
                amounts: g.amounts.clone(),
            };
            // equal amounts: nothing at all is written (no audit row); the grant is carried forward as it stands
            if g.amounts == c.amounts {
                return Ok((Some(current), false));
            }
            // SEAM-21 INV-ADM-05: (fail closed: a decrease is a reclaim, which fences the instance first and needs the
            // namespace's usage, not readable in this infrastructure transaction) refused, nothing written
            if decreases(&g.amounts, &c.amounts)? {
                return Err(refuse(err::ERR_FEATURE_PLANNED));
            }
            let generation = g
                .grant_generation
                .checked_add(1)
                .ok_or_else(|| integrity("the grant generation is exhausted"))?;
            let next = BudgetGrant {
                amounts: c.amounts.clone(),
                grant_generation: generation,
                state: GRANT_STATE_ISSUED,
                source_generation: c.source_generation,
                issued_tso_ms: now_ms,
                accepted_tso_ms: 0,
                ..g
            };
            (next, Some(revision))
        }
        None if c.amounts.is_empty() => return Ok((None, false)),
        None => (
            BudgetGrant {
                grant_id: input.fresh_grant.as_bytes().to_vec(),
                grant_kind: u32::from(GRANT_KIND_NAMESPACE),
                tenant_id: tenant.as_bytes().to_vec(),
                namespace_id: namespace.as_bytes().to_vec(),
                user_id: vec![0; 16],
                amounts: c.amounts.clone(),
                grant_generation: 1,
                fence: 1,
                state: GRANT_STATE_ISSUED,
                source_generation: c.source_generation,
                issued_tso_ms: now_ms,
                ..BudgetGrant::default()
            },
            None,
        ),
    };
    // (e) SEAM-21 INV-ADM-04: the tenant envelope exists before any grant is counted against it: absent, it is written
    // in this transaction from the tenant's document (insert-if-absent, so a concurrent first issue conflicts on it)
    let envelope = match envelope {
        // SEAM-21 INV-ADM-04: rewritten unchanged by compare-and-set at its locked revision, so every issuer of the
        // tenant serializes on this one key (two issuers of different namespaces conflict instead of both fitting)
        Some(v) => {
            txn.put_if_revision(&env_key, &v.record, Some(v.revision))?;
            v.record
        }
        None => {
            let doc = txn
                .get::<LimitsConfigDocument>(&LimitsConfigKey::tenant(tenant))
                .await?;
            let e = BudgetGrant {
                grant_id: input.fresh_envelope.as_bytes().to_vec(),
                grant_kind: u32::from(GRANT_KIND_TENANT_ENVELOPE),
                tenant_id: tenant.as_bytes().to_vec(),
                namespace_id: vec![0; 16],
                user_id: vec![0; 16],
                amounts: envelope_amounts(doc.as_ref().map(|v| &v.record), input.registry)?,
                grant_generation: 1,
                fence: 1,
                state: GRANT_STATE_ACCEPTED,
                source_generation: doc.as_ref().map_or(0, |v| v.record.configured_generation),
                issued_tso_ms: now_ms,
                accepted_tso_ms: now_ms,
                ..BudgetGrant::default()
            };
            txn.put_if_revision(&env_key, &e, None)?;
            e
        }
    };
    // SEAM-21 INV-ADM-04: Σ NamespaceGrant <= TenantEnvelope per dimension, against what this transaction read
    fits(&envelope, &others, &grant.amounts)?;
    txn.put_if_revision(&grant_key, &grant, revision)?;
    let issued = Issued {
        grant_id: GrantId::from_bytes(
            <[u8; 16]>::try_from(grant.grant_id.as_slice())
                .map_err(|_| integrity("grant_id is not 16 bytes"))?,
        )
        .map_err(|_| integrity("grant_id is not a GrantId"))?,
        generation: grant.grant_generation,
        fence: grant.fence,
        amounts: grant.amounts,
    };
    // (f) SEAM-18 INV-TEL-02: the issue's record in the same transaction; a builder or reserve refusal refuses the issue
    let event = budget_grant_issued_event(&BudgetGrantIssuedFacts {
        event_id: input.audit.event_id,
        tenant,
        namespace: Some(namespace),
        grant: issued.grant_id,
        grant_generation: issued.generation,
        actor: input.actor,
        occurred_ns: input.audit.occurred_ns,
        node: input.audit.node,
        boot_epoch: input.audit.boot_epoch,
        request_id: input.audit.request_id,
        idempotency_digest: input.audit.idempotency_digest,
    })?;
    append_infra_audit(txn, event).await?;
    Ok((Some(issued), true))
}

/// Step 3 inside the install scope's transaction (module docs). The `bool` is whether anything was queued.
pub(crate) async fn stage_install<T: GuardedTxn>(
    txn: &mut T,
    namespace: NamespaceId,
    issued: &Issued,
) -> Result<((), bool), MdError> {
    let key = GrantInstanceKey {
        grant_kind: GRANT_KIND_NAMESPACE,
        grant: issued.grant_id,
    };
    let current = txn.get_for_update::<GrantInstance>(&key).await?;
    // the same generation and fence already Active: installed, nothing written
    if current.as_ref().is_some_and(|v| {
        v.record.state == INSTANCE_STATE_ACTIVE
            && v.record.grant_generation == issued.generation
            && v.record.fence == issued.fence
    }) {
        return Ok(((), false));
    }
    let now_ms = txn.start_ts() >> 18;
    let instance = GrantInstance {
        grant_kind: u32::from(GRANT_KIND_NAMESPACE),
        grant_id: issued.grant_id.as_bytes().to_vec(),
        grant_generation: issued.generation,
        fence: issued.fence,
        amounts: issued.amounts.clone(),
        state: INSTANCE_STATE_ACTIVE,
        accepted_tso_ms: now_ms,
    };
    txn.put_if_revision(&key, &instance, current.map(|v| v.revision))?;
    for a in &issued.amounts {
        // (fail closed: an UnlimitedWithinParent dimension has no amount to size a shard from, so it gets none; a
        // shard left by an earlier Max of that dimension keeps its old allowance until a reconciler exists)
        let LimitValue::Max(allowance) = value_of(a)? else {
            continue;
        };
        let dimension =
            u16::try_from(a.dimension).map_err(|_| integrity("grant dimension above 0xFFFF"))?;
        // S = 1: one shard, shard 0
        let skey = UsageCounterShardKey::namespace(namespace, dimension, 0);
        let shard = txn.get_for_update::<UsageCounterShard>(&skey).await?;
        let (committed, reserved) = shard
            .as_ref()
            .map_or((0, 0), |v| (v.record.committed, v.record.reserved));
        // SEAM-21 INV-ADM-03: Σ allowance = the granted amount (one shard), at the grant's fence and generation;
        // committed and reserved usage is carried, never reset
        let body = UsageCounterShard {
            scope_kind: SCOPE_KIND_NAMESPACE,
            scope_id: namespace.as_bytes().to_vec(),
            dimension: a.dimension,
            shard: 0,
            allowance,
            committed,
            reserved,
            fence: issued.fence,
            constraint_generation: issued.generation,
            updated_tso_ms: now_ms,
        };
        txn.put_if_revision(&skey, &body, shard.map(|v| v.revision))?;
    }
    Ok(((), true))
}

/// Step 4 inside the accept scope's transaction (module docs). The `bool` is whether anything was queued.
pub(crate) async fn stage_accept<T: GuardedTxn>(
    txn: &mut T,
    tenant: TenantId,
    namespace: NamespaceId,
    issued: &Issued,
) -> Result<((), bool), MdError> {
    let key = BudgetGrantKey::namespace_grant(tenant, namespace);
    let Some(Versioned {
        record: g,
        revision,
    }) = txn.get_for_update::<BudgetGrant>(&key).await?
    else {
        return Err(refuse(md::MD_CONFLICT));
    };
    // SEAM-21 INV-ADM-04: only the grant that was installed is accepted; a re-issue or a fence in between conflicts
    if g.grant_id.as_slice() != issued.grant_id.as_bytes().as_slice()
        || g.grant_generation != issued.generation
        || g.fence != issued.fence
    {
        return Err(refuse(md::MD_CONFLICT));
    }
    match g.state {
        GRANT_STATE_ACCEPTED => Ok(((), false)),
        GRANT_STATE_ISSUED => {
            let accepted_tso_ms = txn.start_ts() >> 18;
            let next = BudgetGrant {
                state: GRANT_STATE_ACCEPTED,
                accepted_tso_ms,
                ..g
            };
            txn.put_if_revision(&key, &next, Some(revision))?;
            Ok(((), true))
        }
        _ => Err(refuse(md::MD_CONFLICT)),
    }
}

/// Steps 1-4 (module docs) for `req`, under `enforce`'s scopes (already checked by [`EnforceFirst::check`]).
///
/// # Errors
/// As [`crate::scope_limits::put_namespace_limits`]'s for these steps.
pub(crate) async fn apply_enforced_first<A>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    enforce: &EnforceFirst<'_>,
) -> Result<(), MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    let tenant = req.scope.tenant_id().ok_or_else(violation)?;
    let namespace = req.scope.limits_namespace().ok_or_else(violation)?;
    // 1. PRE: read-only, rolled back whatever it found
    let candidate = {
        let mut txn = authority
            .begin(req.scope, TxnOptions::publication(req.scope.deadline()))
            .await?;
        let r = pre(&mut txn, req).await;
        let _ = txn.rollback().await;
        r?
    };
    // a replay: the doc write answers the stored outcome; nothing is issued again
    let Some(candidate) = candidate else {
        return Ok(());
    };
    // 2. ISSUE
    let s = enforce.issue_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let input = IssueInput {
        tenant,
        namespace,
        actor: req.idem.actor,
        principal_state_generation: req.idem.principal_state_generation,
        candidate: &candidate,
        registry: req.registry,
        fresh_grant: enforce.grant_id,
        fresh_envelope: enforce.envelope_id,
        audit: &enforce.audit,
    };
    let r = stage_issue(&mut txn, &input).await;
    let Some(issued) = settle(txn, r).await? else {
        return Ok(());
    };
    // 3. INSTALL
    let s = enforce.install_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let r = stage_install(&mut txn, namespace, &issued).await;
    settle(txn, r).await?;
    // 4. ACCEPT
    let s = enforce.accept_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let r = stage_accept(&mut txn, tenant, namespace, &issued).await;
    settle(txn, r).await
}

/// What the envelope refresh needs besides its transaction.
pub(crate) struct RefreshInput<'a> {
    pub(crate) tenant: TenantId,
    pub(crate) actor: PrincipalId,
    /// The tenant's candidate document (the doc write's body, at its next generation).
    pub(crate) doc: &'a LimitsConfigDocument,
    pub(crate) registry: &'a DimensionRegistry,
    pub(crate) audit: &'a IssueAuditContext,
}

/// (S4.19 envelope refresh) The ENVELOPE step inside the refresh scope's transaction (module docs). The `bool` is
/// whether anything was queued.
pub(crate) async fn stage_refresh<T: GuardedTxn>(
    txn: &mut T,
    input: &RefreshInput<'_>,
) -> Result<((), bool), MdError> {
    let tenant = input.tenant;
    let env_key = BudgetGrantKey::tenant_envelope(tenant);
    // the envelope locked first: the compare-and-set's base, and the serialization point every issuer also rewrites
    let Some(Versioned {
        record: env,
        revision,
    }) = txn.get_for_update::<BudgetGrant>(&env_key).await?
    else {
        // no envelope yet: the tenant's first namespace grant bootstraps it from the then-current document
        return Ok(((), false));
    };
    // SEAM-21 INV-ADM-04: the new envelope by the bootstrap's own function, from the document this change writes
    let amounts = envelope_amounts(Some(input.doc), input.registry)?;
    if amounts == env.amounts {
        return Ok(((), false));
    }
    // SEAM-03 INV-MD-08: the one tenant scan, past its cap refused, never truncated
    let rows = txn
        .scan(
            &ScopedRange::<BudgetGrant>::tenant_budgets(),
            MAX_BUDGET_GRANT_SCAN.saturating_add(1),
        )
        .await?;
    if rows.len() > MAX_BUDGET_GRANT_SCAN as usize {
        return Err(bound_exceeded());
    }
    // SEAM-21 INV-ADM-04: an envelope the scan saw at another revision than the locked read means an issuer committed
    // a grant the scan may miss: refused as retryable, nothing written (as the issue refuses it)
    let scanned = rows
        .iter()
        .find(|(_, v)| v.record.grant_kind == u32::from(GRANT_KIND_TENANT_ENVELOPE))
        .map(|(_, v)| v.revision);
    if scanned != Some(revision) {
        return Err(refuse(md::MD_CONFLICT));
    }
    let grants: Vec<BudgetGrant> = rows
        .into_iter()
        .map(|(_, v)| v.record)
        .filter(counts_against_envelope)
        .collect();
    let generation = env
        .grant_generation
        .checked_add(1)
        .ok_or_else(|| integrity("the envelope generation is exhausted"))?;
    let now_ms = txn.start_ts() >> 18;
    let next = BudgetGrant {
        amounts,
        grant_generation: generation,
        source_generation: input.doc.configured_generation,
        issued_tso_ms: now_ms,
        accepted_tso_ms: now_ms,
        ..env
    };
    // SEAM-21 INV-ADM-04: Σ counted NamespaceGrants <= the NEW envelope, per dimension any grant names: `fits` with a
    // zero candidate (`Max(0)` counts 0) of every such dimension sums exactly the grants read; a raise or a decrease
    // alike, never clamped (ADM_PARENT_LIMIT, nothing written)
    let mut dims: Vec<u32> = grants
        .iter()
        .flat_map(|g| g.amounts.iter().map(|a| a.dimension))
        .collect();
    dims.sort_unstable();
    dims.dedup();
    let zero: Vec<GrantAmount> = dims
        .into_iter()
        .map(|dimension| GrantAmount {
            dimension,
            amount: LimitValue::Max(0).to_bytes(),
        })
        .collect();
    fits(&next, &grants, &zero)?;
    txn.put_if_revision(&env_key, &next, Some(revision))?;
    let grant = GrantId::from_bytes(
        <[u8; 16]>::try_from(next.grant_id.as_slice())
            .map_err(|_| integrity("grant_id is not 16 bytes"))?,
    )
    .map_err(|_| integrity("grant_id is not a GrantId"))?;
    // SEAM-18 INV-TEL-02: the rewrite's record in the same transaction, the issue's own `adm.budget_grant.issued`
    // path for the envelope grant (no audit kind or code of its own); a builder or reserve refusal writes nothing
    let event = budget_grant_issued_event(&BudgetGrantIssuedFacts {
        event_id: input.audit.event_id,
        tenant,
        namespace: None,
        grant,
        grant_generation: generation,
        actor: input.actor,
        occurred_ns: input.audit.occurred_ns,
        node: input.audit.node,
        boot_epoch: input.audit.boot_epoch,
        request_id: input.audit.request_id,
        idempotency_digest: input.audit.idempotency_digest,
    })?;
    append_infra_audit(txn, event).await?;
    Ok(((), true))
}

/// (S4.19 envelope refresh) The ENVELOPE step of a tenant limits change whose candidate document is `doc`, under
/// `refresh`'s scope (already checked by [`EnvelopeRefresh::check`]), in its own transaction.
///
/// # Errors
/// As [`stage_refresh`]: `ADM_PARENT_LIMIT`, `MD_CONFLICT`, `MD_BOUND_EXCEEDED`, `TEL_AUDIT_RESERVE_FULL`, a stored
/// record this binary cannot read, the store's failure class. Every refusal writes nothing.
pub(crate) async fn apply_envelope_refresh<A>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    refresh: &EnvelopeRefresh<'_>,
    doc: &LimitsConfigDocument,
) -> Result<(), MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    let tenant = req.scope.tenant_id().ok_or_else(violation)?;
    let s = refresh.scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let input = RefreshInput {
        tenant,
        actor: req.idem.actor,
        doc,
        registry: req.registry,
        audit: &refresh.audit,
    };
    let r = stage_refresh(&mut txn, &input).await;
    settle(txn, r).await
}

/// SEAM-21 §3.8.3 (`/limits`): the namespace's enforced generation inside a namespace target's `LimitsAdmin`
/// transaction: its Active NamespaceGrant instance's `grant_generation`, `None` with no instance.
///
/// # Errors
/// `MD_BOUND_EXCEEDED` past [`MAX_INSTANCE_SCAN`] rows; `MD_VALUE_MALFORMED` for two Active NamespaceGrant instances
/// (fail closed: one grant per namespace in this release); the transaction's read errors.
pub(crate) async fn enforced_generation<T: GuardedTxn>(
    txn: &mut T,
) -> Result<Option<u64>, MdError> {
    let rows = txn
        .scan(
            &ScopedRange::<GrantInstance>::family(),
            MAX_INSTANCE_SCAN.saturating_add(1),
        )
        .await?;
    if rows.len() > MAX_INSTANCE_SCAN as usize {
        return Err(bound_exceeded());
    }
    let mut found = None;
    for (k, v) in rows {
        if k.grant_kind == GRANT_KIND_NAMESPACE && v.record.state == INSTANCE_STATE_ACTIVE {
            if found.is_some() {
                return Err(integrity("two active namespace grant instances"));
            }
            found = Some(v.record.grant_generation);
        }
    }
    Ok(found)
}

#[cfg(test)]
#[path = "budget_grant_tests.rs"]
pub(crate) mod tests;
