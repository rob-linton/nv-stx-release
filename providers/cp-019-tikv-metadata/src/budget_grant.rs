//! S4.19 T3 (WP-D3-19 task 3, "BudgetGrant issuance"; SEAM-21 §3.8.2 two-step, §3.8.3 enforced-first): the
//! enforced half of a namespace limits PUT. [`crate::scope_limits::put_namespace_limits`] runs these steps, in this
//! order (owner rulings, nv-stx7 as SEAM-14 owner; #3002 M1 order change: nv-stx7, nv-stx8 as SEAM-21 owner, nv-stx5
//! as SEAM-03 owner, 18 Nov), each its own transaction with its own self-marked CommitId: different authorities never
//! share a transaction (SEAM-03 §3.13).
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
//! 3. **INSTALL + DOCUMENT** (ONE namespace transaction under the doc write's `LimitsAdmin` scope): the GrantInstance
//!    `0x62` Active at the grant's generation and fence, one namespace UsageCounterShard `0x61` per granted `Max`
//!    dimension (shard 0), then the doc write with its `If-Match`, T1 audit row and idempotency record. The install
//!    commits only with its document: a PUT whose `If-Match` lost a race to another PUT's document (`ERR_REVISION_CONFLICT`)
//!    installs nothing, so what the namespace enforces never exceeds its configured document (#3002 review M1).
//! 4. **ACCEPT** (infrastructure transaction, `BudgetGrantAdmin` scope): the grant `Issued` -> `Accepted` at the same
//!    generation and fence; a moved generation or fence is `MD_CONFLICT`.
//!
//! A failure after step 2 leaves the committed steps in place; the PUT's retry under the same key finds the grant
//! with equal amounts and finishes the remaining steps as no-ops or completions. A refused step 3 leaves the grant
//! `Issued` and never installed: it still counts toward `Σ grants <= envelope` (the safe direction) until the owed
//! grant reconciler (MINOR-LOG, owner nv-stx8). A replay after a lost step 4 answers the stored outcome and leaves
//! the grant `Issued` with its instance Active (the same reconciler).
//!
//! (S4.19 T3 follow-up, SEAM-21 §3.8.3) The step 3 transaction, when it writes or changes the instance, also appends
//! one `limits.changed { Namespace, namespace_id, grant_generation }` (`limits-changed.v1.proto`) to the namespace's
//! outbox partition 0, with the document's T1 audit row in one `emit_all` (a second `emit` in one transaction would
//! read the head as stored); an install that finds the same generation and fence already Active emits nothing.
//!
//! Gaps (fail closed, listed in the slice report): the tenant envelope is written once and never refreshed by a tenant
//! limits change; a decrease (reclaim) is not offered; bucket and principal scopes emit no `limits.changed` yet.

use std::collections::BTreeMap;

use nv_stx_admission::dims::{Scopes, scope_rows};
use nv_stx_admission::{DimensionCode, DimensionRegistry, LimitTerms, LimitValue};
use nv_stx_errors::{NvStxError, adm, auz, err, md, tel};
use nv_stx_metadata::authority::{
    BudgetGrantKey, GrantInstanceKey, GuardedTxn, InfraAuditEventKey, InfraAuditEventRow,
    InfraAuditHeadKey, InfraAuditHeadRow, LimitsConfigKey, MAX_BUDGET_GRANT_SCAN, MdError,
    MetadataAuthority, MetadataScope, OutboxEventDraft, PrincipalKey, ScopePurpose, ScopedRange,
    TenantRecordKey, TxnOptions, UsageCounterShardKey, Versioned,
};
use nv_stx_metadata::error::MdCodecError;
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::admin_audit::{AdminAuditEvent, AdminAuditHead};
use nv_stx_metadata::records::budget_grant::{
    BudgetGrant, GRANT_KIND_NAMESPACE, GRANT_KIND_TENANT_ENVELOPE, GRANT_STATE_ACCEPTED,
    GRANT_STATE_ISSUED, GRANT_STATE_RECLAIMING, GrantAmount, GrantInstance, INSTANCE_STATE_ACTIVE,
};
use nv_stx_metadata::records::cluster_session::{PRINCIPAL_ACTIVE, PrincipalRecord};
use nv_stx_metadata::records::infra_audit::INFRA_AUDIT_PARTITION;
use nv_stx_metadata::records::limits_changed::LimitsChanged;
use nv_stx_metadata::records::limits_config::LimitsConfigDocument;
use nv_stx_metadata::records::quota::{COVERAGE_UNKNOWN, UsageCounterShard};
use nv_stx_metadata::records::tenant_record::{TENANT_ACTIVE, TenantRecord};
use nv_stx_telemetry::audit::proto::ReserveTier;
use nv_stx_telemetry::audit::reserve::tier_of;
use nv_stx_types::id::{
    AuditEventId, CommitId, GrantId, NamespaceId, OutboxEventId, PrincipalId, TenantId,
};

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
/// CommitId; none is the doc write's (the install runs in the doc write's own transaction and scope, step 3).
#[derive(Debug)]
pub struct EnforceFirst<'a> {
    /// `MetadataScope::for_budget_grant_admin` of a kernel-minted grant for the namespace's NamespaceGrant: the issue.
    pub issue_scope: &'a MetadataScope,
    /// Another `MetadataScope::for_budget_grant_admin` of the same grant: the acceptance.
    pub accept_scope: &'a MetadataScope,
    /// A fresh GrantId (storage pilot mint); used only when the namespace has no grant yet.
    pub grant_id: GrantId,
    /// Another fresh GrantId, never `grant_id`; used only when the tenant has no envelope yet.
    pub envelope_id: GrantId,
    /// (S4.19 T3 follow-up) A fresh OutboxEventId (SEAM-02 0x0022, storage kernel mint) for the install's
    /// `limits.changed`; used only when the install writes.
    pub limits_event_id: OutboxEventId,
    /// (S4.19 T3 follow-up) The namespace's policy generation as the dispatch read it: the `limits.changed` event's
    /// `policy_generation`.
    pub policy_generation: u64,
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
    /// and kind 0x01, both with `doc`'s actor and each with its own CommitId (three distinct ones with the doc
    /// write's, whose scope also carries the install, step 3).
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
                && s.budget_grant() == Some((namespace, GRANT_KIND_NAMESPACE))
                && s.profile_actor() == Some(actor)
        };
        let (Some(c1), Some(c3)) = (
            self.issue_scope.self_marked_commit(),
            self.accept_scope.self_marked_commit(),
        ) else {
            return Err(violation());
        };
        // SEAM-03 INV-MD-02: never one CommitId for two transactions (each step reconciles on its own identity)
        let ids = [c0, c1, c3];
        let distinct = ids
            .iter()
            .enumerate()
            .all(|(i, a)| ids.iter().skip(i.saturating_add(1)).all(|b| a != b));
        // two records never share a GrantId
        if !(budget(self.issue_scope)
            && budget(self.accept_scope)
            && distinct
            && self.grant_id != self.envelope_id)
        {
            return Err(violation());
        }
        Ok(())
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

pub(crate) fn value_of(a: &GrantAmount) -> Result<LimitValue, MdError> {
    LimitValue::decode(&a.amount)
        .map_err(|_| MdCodecError::ValueMalformed("grant amount is not a LimitValue").into())
}

fn find(amounts: &[GrantAmount], dimension: u32) -> Option<&GrantAmount> {
    amounts.iter().find(|a| a.dimension == dimension)
}

/// Whether `new` lowers any of `old`'s amounts: a dimension leaving the grant, a lower `Max`, or `Unlimited` -> `Max`.
pub(crate) fn decreases(old: &[GrantAmount], new: &[GrantAmount]) -> Result<bool, MdError> {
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

/// SEAM-21 INV-ADM-04: `Σ` the other namespaces' grants + `new` <= the envelope, per dimension of `new`.
pub(crate) fn fits(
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
fn envelope_amounts(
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
pub(crate) fn is_root(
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
pub(crate) async fn settle<T: GuardedTxn, X>(
    txn: T,
    r: Result<(X, bool), MdError>,
) -> Result<X, MdError> {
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
/// checked first (at either floor `TEL_AUDIT_RESERVE_FULL` and nothing is queued) against the lag after the newest
/// AuditBatch `0x14` (`GuardedTxn::last_infra_audit_batch`, snapshot-read), the event inserted only if absent at the
/// head's `next_seq`, the head moved by compare-and-set (or inserted). The typed equivalent of
/// [`crate::membership_audit::infra_append`].
///
/// # Errors
/// `TEL_AUDIT_RESERVE_FULL`; `MD_VALUE_MALFORMED` for a head at seq 0, a batch row that does not parse or seals past the
/// head, or an event outside the body bound;
/// `MD_BOUND_EXCEEDED` for an exhausted seq; the transaction's read and write errors.
pub(crate) async fn append_infra_audit<T: GuardedTxn>(
    txn: &mut T,
    event: Vec<u8>,
) -> Result<InfraAppend, MdError> {
    append_infra_audits(txn, vec![event])
        .await?
        .pop()
        .ok_or_else(|| MdCodecError::ValueMalformed("no infrastructure audit event").into())
}

/// (S4.19 T3 multi-namespace user grant) [`append_infra_audit`] for several events, in order, at consecutive seqs,
/// reading and moving the partition-0 head ONCE (a transaction never reads its own unflushed head); the reserve floor
/// judged at the LAST event's lag (at a floor nothing is written). One [`InfraAppend`] per event.
///
/// # Errors
/// As [`append_infra_audit`]; `MD_VALUE_MALFORMED` for no event.
pub(crate) async fn append_infra_audits<T: GuardedTxn>(
    txn: &mut T,
    events: Vec<Vec<u8>>,
) -> Result<Vec<InfraAppend>, MdError> {
    if events.is_empty() {
        return Err(MdCodecError::ValueMalformed("no infrastructure audit event").into());
    }
    let events = events
        .into_iter()
        .map(AdminAuditEvent::new)
        .collect::<Result<Vec<_>, _>>()?;
    let extra = u64::try_from(events.len().saturating_sub(1))
        .map_err(|_| MdCodecError::BoundExceeded("infrastructure audit events above u64"))?;
    let head_key = InfraAuditHeadKey {
        partition: INFRA_AUDIT_PARTITION,
    };
    let head = txn.get_for_update::<InfraAuditHeadRow>(&head_key).await?;
    let (next_seq, head_revision) = match &head {
        None => (1, None),
        Some(v) => (v.record.0.next_seq, Some(v.revision)),
    };
    // OD-TEL-24: the events after the newest AuditBatch 0x14 are unsealed. The head is locked first, then the batch is
    // read at the start timestamp, never locked (a stale read over-reports the lag, so the bound fails closed), and
    // parsed by the one `sealed_through` parser the raw paths use (nv-stx5's conditions 1 and 4). A transaction without
    // the read answers no batch: sealed_through 0, every event since seq 1 unsealed, the bound fails closed
    let newest = txn.last_infra_audit_batch(INFRA_AUDIT_PARTITION).await?;
    let sealed_through = crate::authority::infra_seal::sealed_through(
        INFRA_AUDIT_PARTITION,
        newest.as_ref().map(|(k, v)| (k.as_slice(), v.as_slice())),
    )?;
    // a batch that seals past the head is corruption, never a negative lag (as `infra_append`); nothing is written
    let lag = next_seq
        .checked_sub(1)
        .ok_or(MdCodecError::ValueMalformed(
            "infrastructure audit head next_seq is 0",
        ))?
        .checked_sub(sealed_through)
        .ok_or(MdCodecError::ValueMalformed(
            "infrastructure audit batch seals past the head",
        ))?;
    // SEAM-18 INV-TEL-02: §3.9's one classifier and floors, before anything is queued; at either floor nothing is
    // written and the change is refused rather than performed unaudited
    let last_lag = lag.checked_add(extra).ok_or(MdCodecError::BoundExceeded(
        "infrastructure audit lag exhausted",
    ))?;
    if matches!(
        tier_of(last_lag, INFRA_HEAD_BUDGET),
        ReserveTier::MutationFloor | ReserveTier::RecoveryFloor
    ) {
        return Err(NvStxError::builder(tel::TEL_AUDIT_RESERVE_FULL).build());
    }
    let following = next_seq
        .checked_add(extra)
        .and_then(|s| s.checked_add(1))
        .ok_or(MdCodecError::BoundExceeded(
            "infrastructure audit seq exhausted",
        ))?;
    let mut out = Vec::with_capacity(events.len());
    for (k, event) in (0u64..).zip(events) {
        let (seq, lag) = (next_seq.saturating_add(k), lag.saturating_add(k));
        txn.put_if_revision(
            &InfraAuditEventKey {
                partition: INFRA_AUDIT_PARTITION,
                seq,
            },
            &InfraAuditEventRow(event),
            None,
        )?;
        out.push(InfraAppend {
            seq,
            lag,
            tier: tier_of(lag, INFRA_HEAD_BUDGET),
        });
    }
    txn.put_if_revision(
        &head_key,
        &InfraAuditHeadRow(AdminAuditHead {
            next_seq: following,
        }),
        head_revision,
    )?;
    Ok(out)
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
    // the other namespaces' NamespaceGrants that count against the envelope: Issued and Accepted, and (fail closed:
    // the reclaimed part is not yet returned) Reclaiming
    let others: Vec<BudgetGrant> = rows
        .into_iter()
        .map(|(_, v)| v.record)
        .filter(|g| {
            g.grant_kind == u32::from(GRANT_KIND_NAMESPACE)
                && g.namespace_id.as_slice() != own_ns
                && (GRANT_STATE_ISSUED..=GRANT_STATE_RECLAIMING).contains(&g.state)
        })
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
        namespace,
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

/// (S4.19 T3 follow-up) The outbox facts of the install's `limits.changed` (the rest are the install's own).
#[derive(Clone, Copy, Debug)]
pub(crate) struct InstallEvent {
    pub(crate) event_id: OutboxEventId,
    /// Advisory (ordering is the commit order): the change's wall-clock time.
    pub(crate) time_ns: i64,
    /// The doc write scope's own CommitId (step 3's one transaction).
    pub(crate) commit_id: Option<CommitId>,
    pub(crate) policy_generation: u64,
}

/// Step 3's install, inside the doc write's transaction (module docs), queued before the document. `None`: the same
/// generation and fence are already Active, nothing queued. Otherwise the instance and shards are queued and the
/// install's `limits.changed` draft is returned, for the caller to emit with the document's audit row in one
/// `emit_all` (SEAM-03 INV-MD-31: a second `emit` in one transaction would claim the same order).
pub(crate) async fn stage_install<T: GuardedTxn>(
    txn: &mut T,
    namespace: NamespaceId,
    issued: &Issued,
    event: &InstallEvent,
) -> Result<Option<OutboxEventDraft>, MdError> {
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
        return Ok(None);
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
        // (S4.19 PR-A v2 fields) coverage and the seal are bucket-shard notions: a namespace shard carries what it
        // holds (unknown and unsealed when new), so this install never sets or clears either
        let (coverage, sealed) = shard.as_ref().map_or((COVERAGE_UNKNOWN, false), |v| {
            (v.record.coverage, v.record.sealed)
        });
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
            coverage,
            sealed,
        };
        txn.put_if_revision(&skey, &body, shard.map(|v| v.revision))?;
    }
    // SEAM-21 INV-ADM-17: (§3.8.3, S4.19 T3 follow-up) the transaction that installs or changes the namespace's enforced
    // limits emits exactly one `limits.changed` at the installed grant generation, the value `/limits` reports as
    // `enforced_generation` (never the configured document's); the no-op return above emits nothing
    let data = LimitsChanged::namespace(*namespace.as_bytes(), issued.generation).encode_data()?;
    // SEAM-03 INV-MD-30: a namespace-level event: partition 0, at the head's next order through the caller's `emit_all`
    // (INV-MD-31)
    Ok(Some(OutboxEventDraft {
        event_id: event.event_id,
        class: EventClass::LimitsChanged,
        partition: 0,
        time_ns: event.time_ns,
        commit_id: event.commit_id,
        policy_generation: event.policy_generation,
        trace_id: None,
        data,
    }))
}

/// Step 4 inside the accept scope's transaction (module docs). The `bool` is whether anything was queued.
pub(crate) async fn stage_accept<T: GuardedTxn>(
    txn: &mut T,
    tenant: TenantId,
    namespace: NamespaceId,
    issued: &Issued,
) -> Result<((), bool), MdError> {
    accept_at(
        txn,
        &BudgetGrantKey::namespace_grant(tenant, namespace),
        issued,
    )
    .await
}

/// (S4.19 T3 user grant) Step 4 at `key` (a NamespaceGrant's or a PrincipalNamespaceGrant's): the grant `Issued` ->
/// `Accepted` at the installed generation and fence. The `bool` is whether anything was queued.
pub(crate) async fn accept_at<T: GuardedTxn>(
    txn: &mut T,
    key: &BudgetGrantKey,
    issued: &Issued,
) -> Result<((), bool), MdError> {
    let key = *key;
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

/// Steps 1-2 (module docs) for `req`, under `enforce`'s scopes (already checked by [`EnforceFirst::check`]). `None`: a
/// replay (the doc write answers the stored outcome) or a change that grants nothing; otherwise the namespace's grant
/// as issued, or carried forward with equal amounts, for step 3's install.
///
/// # Errors
/// As [`crate::scope_limits::put_namespace_limits`]'s for these steps.
pub(crate) async fn issue_enforced_first<A>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    enforce: &EnforceFirst<'_>,
) -> Result<Option<Issued>, MdError>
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
        return Ok(None);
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
    settle(txn, r).await
}

/// Step 4 (module docs): accepts `issued` once its install committed with the document (step 3).
///
/// # Errors
/// As [`crate::scope_limits::put_namespace_limits`]'s for this step.
pub(crate) async fn accept_enforced_first<A>(
    authority: &A,
    req: &PutScopeLimitsRequest<'_>,
    enforce: &EnforceFirst<'_>,
    issued: &Issued,
) -> Result<(), MdError>
where
    A: MetadataAuthority,
    for<'t> A::Txn<'t>: BucketAdminTxn,
{
    let tenant = req.scope.tenant_id().ok_or_else(violation)?;
    let namespace = req.scope.limits_namespace().ok_or_else(violation)?;
    let s = enforce.accept_scope;
    let mut txn = authority
        .begin(s, TxnOptions::publication(s.deadline()))
        .await?;
    let r = stage_accept(&mut txn, tenant, namespace, issued).await;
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
