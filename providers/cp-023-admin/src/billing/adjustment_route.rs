//! S4.20 P4b2: CP-023's adjustment routes (SEAM-25 §3.18, §3.25): `POST /v1/tenants/{tenant_id}/billing/adjustments`
//! (201) and `GET …/adjustments/{adjustment_id}?invoice_id=…&namespace_id=…`. They run exactly as the
//! [`super::invoice_route`]s do (a super administrator's rows on the chain `[tenant, namespace]`, every row storage's
//! through host method `0x0101`, every write audited by storage in its own transaction, `bil.adjustment.created`).
//!
//! - **Document.** An adjustment is a BillingDocument `0x1E` of `doc_kind` 1, keyed `tenant ‖ 0x1E ‖ 1 ‖ invoice_id ‖
//!   adjustment_id`, inserted once and never changed (INV-BIL-10); its ID is the one AdjustmentId (0x0096) the agent
//!   lent this dispatch (CP-023 never mints).
//! - **Draft only.** The invoice (concealed when absent or of another namespace) must be a Draft: a Finalized one is
//!   `BIL_INVOICE_FINALIZED` (correct it with a credit note), a Discarded one `ERR_FAILED_PREREQUISITE`. The body's
//!   currency is the invoice's (`BIL_CURRENCY_MISMATCH`).
//! - **Kinds.** `charge` (> 0), `credit` (< 0), `estimate` (>= 0, with `estimate_basis` and the GapRecords it prices),
//!   `accept_gap` (no amount: zero, with the GapRecords it accepts) and `reversal` (no amount: the reversed
//!   adjustment's negated). `reason_code` is a credit note's reason word; `reason_text` is 1..=1 KiB, stored and
//!   answered, never logged or audited. A gap is read by key in this namespace (another tenant's or namespace's is
//!   not found) and must overlap the invoice's period (`MGT_FIELD_INVALID` otherwise). A reversal names a stored
//!   adjustment of the same invoice that is not a reversal (`MGT_FIELD_INVALID`) and not reversed yet
//!   (`ERR_FAILED_PREREQUISITE`); its commit inserts the marker `tenant ‖ "INV-RJ" ‖ reversed id` at 1, so a concurrent
//!   second reversal is `MD_CONFLICT`.
//! - **Re-rate in the same commit.** The draft is recalculated from its inputs with every stored adjustment and the new
//!   one (each its own line: `Adjustment`, or `Estimate` for an estimate; an accept-gap a zero line; an estimate or
//!   accept-gap not reversed covers its gaps, so finalize's precondition 4 passes) and compare-and-set at its revision
//!   (revision + 1) in the adjustment's commit: storage refuses an adjustment without its draft's write. A draft past
//!   one finalize's input pages is `ERR_LIMIT_EXCEEDED`, nothing written. Adjustments enter the inputs digest, so an
//!   adjustment row a draft was not re-rated with makes the finalize `BIL_INVOICE_STALE_INPUTS`.
//! - **Bounds.** At most [`MAX_INVOICE_ADJUSTMENTS`] adjustments per invoice (one read page); one more is
//!   `ERR_LIMIT_EXCEEDED`.
//! - **Replay first** (a commit of no writes): a same-key replay answers the stored adjustment with the original
//!   `AuditRef`.
//! - **Get** (200, no ETag). The adjustment by key under the `invoice_id` query word; another tenant's, namespace's or
//!   invoice's, or none, is the concealed not-found.

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::Currency;
use nv_stx_billing::Money;
use nv_stx_billing::records::{
    self, ADJUSTMENT_REVERSAL_MARKER_PREFIX, AdjustmentBody, BILLING_DOCUMENT_SCHEMA_ID,
    BillingDocument, BillingDocumentKey, DOC_KIND_ADJUSTMENT, MAX_ADJUSTMENT_GAPS,
    MAX_ADJUSTMENT_TEXT, MAX_INPUT_PAGES, adjustment_kind,
};
use nv_stx_errors::{bil, err};
use nv_stx_metadata::key::AdminScope;
use nv_stx_mgmt_api::dispatch::{DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{CommitAnswer, WriteKind, hex, unhex};
use nv_stx_types::id::{
    AdjustmentId, AdjustmentKind, GapRecordId, IdKind, InvoiceId, NamespaceId, TenantId,
};
use serde::{Deserialize, Serialize};

use super::closer::overlaps;
use super::document_route::{
    REASONS, bil_stop, caller, code_of, concealed, counter_write, decode, id16, invalid, kind_byte,
    malformed, money, read_ms, same_namespace, word_of,
};
use super::invoice_record::pages_of;
use super::invoice_route::{self as inv, Run, Stop, audit_bytes, broken, model_stop, replayed_id};
use super::model;
use super::model::invoice::{InvoiceError, InvoiceState};
use super::model::rating::interface::AdjustmentInput;
use crate::security_profile::MetadataForward;

/// `POST /v1/tenants/{tenant_id}/billing/adjustments`.
pub const ADJUSTMENT_CREATE: &str = "tenants.billing.adjustments.create";
/// `GET /v1/tenants/{tenant_id}/billing/adjustments/{adjustment_id}`.
pub const ADJUSTMENT_GET: &str = "tenants.billing.adjustments.get";
/// The get's path parameter (`route-registry.v1.json` `path_params`), carried under the same name in field 6.
pub const PARAM_ADJUSTMENT_ID: &str = "adjustment_id";
/// The most adjustments one invoice holds: one read page of its prefix (module docs, "Bounds").
pub const MAX_INVOICE_ADJUSTMENTS: usize = 256;
const FAMILY_DOCUMENT: u8 = 0x1E;
const FAMILY_GAP: u8 = 0x1A;

/// The adjustment kinds' wire words.
const KINDS: [(&str, u32); 5] = [
    ("charge", adjustment_kind::CHARGE),
    ("credit", adjustment_kind::CREDIT),
    ("estimate", adjustment_kind::ESTIMATE),
    ("accept_gap", adjustment_kind::ACCEPT_GAP),
    ("reversal", adjustment_kind::REVERSAL),
];

/// Whether `operation` is one of the adjustment routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(operation, ADJUSTMENT_CREATE | ADJUSTMENT_GET)
}

/// The route's answer for `request` over `forward` (module docs).
#[must_use]
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    inv::respond(request, answer(request, forward))
}

fn answer(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> Result<DispatchResponse, Stop> {
    let run = inv::run_of(request, forward)?;
    match request.operation.as_str() {
        ADJUSTMENT_CREATE => create(&run),
        ADJUSTMENT_GET => get(&run),
        _ => Err(Stop::Code(err::ERR_FEATURE_PLANNED)),
    }
}

// ---- reads --------------------------------------------------------------------------------------------------------

/// The invoice's adjustments in this namespace, in key (AdjustmentId) order: its own prefix `1 ‖ invoice_id`, one read
/// of at most [`MAX_INVOICE_ADJUSTMENTS`] rows; more is `ERR_LIMIT_EXCEEDED`.
pub(super) fn adjustments_of(
    run: &Run<'_>,
    invoice: &[u8; 16],
) -> Result<Vec<BillingDocument>, Stop> {
    let k = kind_byte(DOC_KIND_ADJUSTMENT)?;
    let prefix = BillingDocumentKey::invoice_prefix(k, invoice);
    let a = run.read_prefix(FAMILY_DOCUMENT, &prefix, None)?;
    if a.next.is_some() || a.rows.len() > MAX_INVOICE_ADJUSTMENTS {
        tracing::warn!(
            provider = "cp-023",
            cap = MAX_INVOICE_ADJUSTMENTS,
            "adjustment route: the invoice's adjustments exceed one read; refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    let mut out = Vec::with_capacity(a.rows.len());
    for row in &a.rows {
        let key = unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?;
        let bk =
            BillingDocumentKey::from_tuple(&key).map_err(|_| broken("a BillingDocument key"))?;
        let d = decode(&row.value)?;
        // SEAM-03 INV-MD-05: the value names its key (this prefix's kind and invoice) and this tenant
        if !key.starts_with(&prefix)
            || d.key().ok() != Some(bk)
            || d.tenant_id != run.tenant
            || d.adjustment.is_none()
        {
            return Err(broken("a BillingDocument of another key"));
        }
        if d.namespace_id == run.namespace {
            out.push(d);
        }
    }
    Ok(out)
}

/// The gaps an invoice's adjustments cover, each by its first covering adjustment.
pub(super) type Covered = BTreeMap<[u8; 16], AdjustmentId>;

/// SEAM-25 INV-BIL-09: the rating inputs of the invoice's adjustments `docs` (all in `currency`), and the gaps the
/// estimates and accept-gaps among them cover (each gap by its first covering adjustment in ID order), a reversed one
/// covering nothing.
pub(super) fn inputs_of(
    docs: &[BillingDocument],
    currency: Currency,
) -> Result<(Vec<AdjustmentInput>, Covered), Stop> {
    let reversed: BTreeSet<&[u8]> = docs
        .iter()
        .filter_map(|d| d.adjustment.as_ref())
        .filter(|a| a.kind == adjustment_kind::REVERSAL)
        .map(|a| a.reverses.as_slice())
        .collect();
    let mut inputs = Vec::with_capacity(docs.len());
    let mut covers = BTreeMap::new();
    for d in docs {
        let a = d
            .adjustment
            .as_ref()
            .ok_or_else(|| broken("a BillingDocument of no kind"))?;
        if d.currency != currency.code() {
            return Err(broken("an adjustment in another currency than its invoice"));
        }
        let id =
            AdjustmentId::from_bytes(id16(&d.doc_id)?).map_err(|_| broken("an AdjustmentId"))?;
        let minor =
            records::amount_minor(&a.amount_minor).map_err(|_| broken("an adjustment amount"))?;
        inputs.push(AdjustmentInput {
            id,
            amount: Money::from_minor(currency, minor).map_err(bil_stop)?,
            estimate: a.kind == adjustment_kind::ESTIMATE,
        });
        let covering = matches!(
            a.kind,
            adjustment_kind::ESTIMATE | adjustment_kind::ACCEPT_GAP
        ) && !reversed.contains(d.doc_id.as_slice());
        if covering {
            for g in &a.gap_ids {
                covers.entry(id16(g)?).or_insert(id);
            }
        }
    }
    Ok((inputs, covers))
}

/// The tenant's adjustment `invoice ‖ id`, read by key (any namespace: the caller checks); `None` when there is none.
fn adjustment(
    run: &Run<'_>,
    invoice: &[u8; 16],
    id: &[u8; 16],
) -> Result<Option<BillingDocument>, Stop> {
    let k = kind_byte(DOC_KIND_ADJUSTMENT)?;
    let (header, whole) = run.key(AdminScope::Tenant(run.tenant), FAMILY_DOCUMENT, |b| {
        b.u8(k)
            .id(invoice)
            .and_then(|b| b.id(id))
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        Ok(())
    })?;
    let a = run.read_keys(
        FAMILY_DOCUMENT,
        vec![hex(whole.get(header..).unwrap_or_default())],
    )?;
    let Some(row) = a.rows.into_iter().find(|r| !r.absent) else {
        return Ok(None);
    };
    let d = decode(&row.value)?;
    // SEAM-03 INV-MD-05: ownership in key and value
    if d.doc_kind != DOC_KIND_ADJUSTMENT
        || d.invoice_id.as_slice() != invoice.as_slice()
        || d.doc_id.as_slice() != id.as_slice()
        || d.tenant_id != run.tenant
    {
        return Err(broken("a BillingDocument of another key"));
    }
    Ok(Some(d))
}

/// SEAM-25 INV-BIL-04: each of `gaps` is a GapRecord of this tenant and namespace (by key: another's is not found)
/// overlapping `[t0, t1)`; any other is `MGT_FIELD_INVALID`.
fn gaps_overlap(run: &Run<'_>, gaps: &[[u8; 16]], t0: i64, t1: i64) -> Result<(), Stop> {
    let ns = run.namespace;
    let mut suffixes = Vec::with_capacity(gaps.len());
    for g in gaps {
        let (header, whole) = run.key(AdminScope::Tenant(run.tenant), FAMILY_GAP, |k| {
            k.id(&ns)
                .and_then(|k| k.id(g))
                .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
            Ok(())
        })?;
        suffixes.push(hex(whole.get(header..).unwrap_or_default()));
    }
    let a = run.read_keys(FAMILY_GAP, suffixes.clone())?;
    for s in &suffixes {
        let row = a
            .rows
            .iter()
            .find(|r| &r.key == s && !r.absent)
            .ok_or_else(invalid)?;
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let g = records::decode_gap_record(&body).map_err(|_| broken("a GapRecord body"))?;
        if !overlaps(&g, t0, t1) {
            return Err(invalid());
        }
    }
    Ok(())
}

// ---- the view -----------------------------------------------------------------------------------------------------

/// `BillingAdjustmentView` (components.v1.json).
#[derive(Debug, Serialize)]
struct AdjustmentView {
    adjustment_id: String,
    tenant_id: String,
    namespace_id: String,
    invoice_id: String,
    kind: &'static str,
    currency: String,
    amount: String,
    reason_code: &'static str,
    reason_text: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    gap_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    estimate_basis: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reverses: Option<String>,
    created_at_ms: String,
}

/// The answer of the stored adjustment `d`: its own bytes, so the create and the get answer the same body.
fn answered(
    d: &BillingDocument,
    status: u32,
    audit_ref: Vec<u8>,
) -> Result<DispatchResponse, Stop> {
    let text = |r: Result<String, nv_stx_types::DomainError>| {
        r.map_err(|_| broken("an ID of the adjustment"))
    };
    let a = d
        .adjustment
        .as_ref()
        .ok_or_else(|| broken("a BillingDocument of no kind"))?;
    let currency = Currency::lookup(&d.currency).map_err(|_| broken("an adjustment currency"))?;
    let body = serde_json::to_vec(&AdjustmentView {
        adjustment_id: text(AdjustmentId::from_bytes(id16(&d.doc_id)?).map(|i| i.to_text()))?,
        tenant_id: text(TenantId::from_bytes(id16(&d.tenant_id)?).map(|i| i.to_text()))?,
        namespace_id: text(NamespaceId::from_bytes(id16(&d.namespace_id)?).map(|i| i.to_text()))?,
        invoice_id: text(InvoiceId::from_bytes(id16(&d.invoice_id)?).map(|i| i.to_text()))?,
        kind: word_of(&KINDS, a.kind).ok_or_else(|| broken("an adjustment kind"))?,
        currency: d.currency.clone(),
        amount: money(currency, &a.amount_minor)?,
        reason_code: word_of(&REASONS, a.reason_code)
            .ok_or_else(|| broken("an adjustment reason"))?,
        reason_text: a.reason_text.clone(),
        gap_ids: a
            .gap_ids
            .iter()
            .map(|g| text(GapRecordId::from_bytes(id16(g)?).map(|i| i.to_text())))
            .collect::<Result<_, Stop>>()?,
        estimate_basis: (!a.estimate_basis.is_empty()).then(|| a.estimate_basis.clone()),
        reverses: if a.reverses.is_empty() {
            None
        } else {
            Some(text(
                AdjustmentId::from_bytes(id16(&a.reverses)?).map(|i| i.to_text()),
            )?)
        },
        created_at_ms: a.created_at_ms.to_string(),
    })
    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(DispatchResponse {
        status,
        body,
        etag_revision: None,
        audit_ref,
    })
}

/// The adjustment a commit answer names as replayed, read back (this namespace's), or `None`.
fn replayed(
    run: &Run<'_>,
    invoice: &[u8; 16],
    a: &CommitAnswer,
) -> Result<Option<BillingDocument>, Stop> {
    match replayed_id(a)? {
        None => Ok(None),
        Some(first) => adjustment(run, invoice, &first)?
            .filter(|d| d.namespace_id == run.namespace)
            .map(Some)
            .ok_or_else(|| broken("a replayed adjustment not found")),
    }
}

// ---- the create ---------------------------------------------------------------------------------------------------

/// `BillingAdjustmentCreate` (components.v1.json). No `Debug`: it carries the reason text, which is never logged.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CreateBody {
    namespace_id: String,
    invoice_id: String,
    kind: String,
    currency: String,
    #[serde(default)]
    amount: Option<String>,
    reason_code: String,
    reason_text: String,
    #[serde(default)]
    gap_ids: Option<Vec<String>>,
    #[serde(default)]
    estimate_basis: Option<String>,
    #[serde(default)]
    reverses: Option<String>,
}

/// A checked create body.
struct Create {
    invoice: [u8; 16],
    kind: u32,
    currency: Currency,
    /// The amount in minor units; a reversal's is filled from the reversed adjustment.
    amount: i128,
    reason: u32,
    reason_text: String,
    gaps: Vec<[u8; 16]>,
    basis: String,
    reverses: Option<[u8; 16]>,
}

fn parse(run: &Run<'_>, b: CreateBody) -> Result<Create, Stop> {
    use adjustment_kind::{ACCEPT_GAP, CHARGE, CREDIT, ESTIMATE, REVERSAL};
    same_namespace(run, &b.namespace_id)?;
    let invoice = *InvoiceId::parse_text(&b.invoice_id)
        .map_err(|_| invalid())?
        .as_bytes();
    let kind = code_of(&KINDS, &b.kind).ok_or_else(invalid)?;
    let currency = Currency::lookup(&b.currency).map_err(bil_stop)?;
    let reason = code_of(&REASONS, &b.reason_code).ok_or_else(invalid)?;
    if b.reason_text.is_empty() || b.reason_text.len() > MAX_ADJUSTMENT_TEXT {
        return Err(invalid());
    }
    // SEAM-25 INV-BIL-06: money only, a canonical exact decimal in the invoice's currency; an accept-gap and a reversal
    // carry none (zero, and the reversed adjustment's negated)
    let amount = match (kind, b.amount.as_deref()) {
        (CHARGE | CREDIT | ESTIMATE, Some(s)) if s.len() <= 64 => {
            Money::parse_amount(currency, s).map_err(bil_stop)?.minor()
        }
        (ACCEPT_GAP | REVERSAL, None) => 0,
        _ => return Err(invalid()),
    };
    let sign_ok = match kind {
        CHARGE => amount > 0,
        CREDIT => amount < 0,
        _ => amount >= 0,
    };
    if !sign_ok {
        return Err(invalid());
    }
    let covers = matches!(kind, ESTIMATE | ACCEPT_GAP);
    let gaps = match (covers, b.gap_ids) {
        (true, Some(g)) if !g.is_empty() && g.len() <= MAX_ADJUSTMENT_GAPS => {
            let mut out = Vec::with_capacity(g.len());
            for t in &g {
                let id = *GapRecordId::parse_text(t)
                    .map_err(|_| invalid())?
                    .as_bytes();
                if out.contains(&id) {
                    return Err(invalid());
                }
                out.push(id);
            }
            out
        }
        (false, None) => Vec::new(),
        _ => return Err(invalid()),
    };
    let basis = match (kind == ESTIMATE, b.estimate_basis) {
        (true, Some(s)) if !s.is_empty() && s.len() <= MAX_ADJUSTMENT_TEXT => s,
        (false, None) => String::new(),
        _ => return Err(invalid()),
    };
    let reverses = match (kind == REVERSAL, b.reverses.as_deref()) {
        (true, Some(r)) => Some(
            *AdjustmentId::parse_text(r)
                .map_err(|_| invalid())?
                .as_bytes(),
        ),
        (false, None) => None,
        _ => return Err(invalid()),
    };
    Ok(Create {
        invoice,
        kind,
        currency,
        amount,
        reason,
        reason_text: b.reason_text,
        gaps,
        basis,
        reverses,
    })
}

/// A reversal of `target` among the invoice's adjustments `docs` (module docs, "Kinds"): the reversed adjustment's
/// amount.
fn reversible(docs: &[BillingDocument], target: &[u8; 16]) -> Result<i128, Stop> {
    let t = docs
        .iter()
        .find(|d| d.doc_id.as_slice() == target.as_slice())
        .ok_or_else(invalid)?;
    let a = t
        .adjustment
        .as_ref()
        .filter(|a| a.kind != adjustment_kind::REVERSAL)
        .ok_or_else(invalid)?;
    // SEAM-25 INV-BIL-10: an adjustment is reversed once
    let reversed = docs.iter().any(|d| {
        d.adjustment.as_ref().is_some_and(|x| {
            x.kind == adjustment_kind::REVERSAL && x.reverses.as_slice() == target.as_slice()
        })
    });
    if reversed {
        return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
    }
    records::amount_minor(&a.amount_minor).map_err(|_| broken("an adjustment amount"))
}

/// The `0x1E` insert of `d` (`1 ‖ invoice_id ‖ adjustment_id`).
fn document_write(
    run: &Run<'_>,
    d: &BillingDocument,
) -> Result<nv_stx_mgmt_api::provider_records::RecordWrite, Stop> {
    let body = records::encode_billing_document(d).map_err(|e| {
        tracing::error!(
            reason = e.0,
            "cp-023: adjustment route: an adjustment its own check refuses"
        );
        Stop::Code(err::ERR_INTERNAL)
    })?;
    let k = kind_byte(d.doc_kind)?;
    let invoice = id16(&d.invoice_id)?;
    let id = id16(&d.doc_id)?;
    let (_, key) = run.key(AdminScope::Tenant(run.tenant), FAMILY_DOCUMENT, |b| {
        b.u8(k)
            .id(&invoice)
            .and_then(|b| b.id(&id))
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        Ok(())
    })?;
    inv::write(
        &key,
        BILLING_DOCUMENT_SCHEMA_ID,
        &body,
        WriteKind::Insert,
        None,
    )
}

fn create(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let body: CreateBody = serde_json::from_slice(&run.request.body).map_err(|_| malformed())?;
    let mut c = parse(run, body)?;
    let (actor, key) = caller(run.request)?;
    // SEAM-02 INV-DM-32: the one AdjustmentId the agent's kernel lent this dispatch; CP-023 never mints
    let id = run
        .request
        .lent_one(u32::from(<AdjustmentKind as IdKind>::KIND_CODE))
        .ok_or_else(|| {
            tracing::error!("cp-023: adjustment route: the dispatch lent no AdjustmentId; refused");
            Stop::Code(err::ERR_INTERNAL)
        })?;
    // SEAM-20 INV-ERR-24: the replay probe first
    let probe = run.commit(Vec::new())?;
    if let Some(d) = replayed(run, &c.invoice, &probe)? {
        tracing::info!(
            provider = "cp-023",
            "adjustment route: a same-key replay answered"
        );
        return answered(&d, 201, audit_bytes(&probe)?);
    }
    let (stored, read_time) = run.invoice(&c.invoice)?;
    // SEAM-25 INV-BIL-17: another tenant's or namespace's invoice, or none, behaves as not found
    let stored = stored.ok_or_else(concealed)?;
    // SEAM-25 INV-BIL-08: a finalized invoice is corrected by a credit note, never adjusted; a discarded one never
    match stored.invoice.state {
        InvoiceState::Finalized => return Err(model_stop(InvoiceError::Finalized)),
        InvoiceState::Draft => {}
        s => return Err(model_stop(InvoiceError::NotDraft(s))),
    }
    if stored.invoice.currency != c.currency {
        return Err(Stop::Code(bil::BIL_CURRENCY_MISMATCH));
    }
    let now_ms = read_ms(read_time.as_ref())?;
    let existing = adjustments_of(run, &c.invoice)?;
    if existing.len() >= MAX_INVOICE_ADJUSTMENTS {
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    if !c.gaps.is_empty() {
        let p = stored.invoice.period;
        gaps_overlap(run, &c.gaps, p.start_ms, p.end_ms)?;
    }
    if let Some(target) = &c.reverses {
        c.amount = reversible(&existing, target)?
            .checked_neg()
            .ok_or_else(|| broken("an adjustment amount"))?;
    }
    let d = BillingDocument {
        doc_kind: DOC_KIND_ADJUSTMENT,
        tenant_id: run.tenant.to_vec(),
        doc_id: id.to_vec(),
        namespace_id: run.namespace.to_vec(),
        invoice_id: c.invoice.to_vec(),
        currency: c.currency.code().to_owned(),
        actor,
        idempotency_key: key,
        adjustment: Some(AdjustmentBody {
            kind: c.kind,
            amount_minor: c.amount.to_string(),
            reason_code: c.reason,
            reason_text: c.reason_text.clone(),
            gap_ids: c.gaps.iter().map(|g| g.to_vec()).collect(),
            estimate_basis: c.basis.clone(),
            reverses: c.reverses.map(|r| r.to_vec()).unwrap_or_default(),
            created_at_ms: now_ms,
        }),
        ..BillingDocument::default()
    };
    // SEAM-25 INV-BIL-08: (§3.17) the draft re-rated with every adjustment, the new one included, in the same commit
    let tenant = TenantId::from_bytes(run.tenant).map_err(|_| malformed())?;
    let mut all = existing;
    all.push(d.clone());
    let inputs = run.draft_inputs_with(stored.invoice.id, stored.invoice.period, &all)?;
    let out = model::invoice::recalculate(&tenant, &stored.invoice, &inputs).map_err(model_stop)?;
    let pages = pages_of(&out, &inputs.rating.usage, &run.tenant).map_err(broken)?;
    if u32::try_from(pages.len()).map_or(true, |n| n > MAX_INPUT_PAGES) {
        tracing::warn!(
            provider = "cp-023",
            pages = pages.len(),
            "adjustment route: the adjusted draft's input pages exceed one finalize commit; refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    let mut writes = vec![
        document_write(run, &d)?,
        run.invoice_write(&out, WriteKind::Replace, Some(stored.revision))?,
    ];
    // SEAM-25 INV-BIL-10: a reversal's marker, insert-if-absent: a second reversal collides on it
    if let Some(target) = &c.reverses {
        let marker = [
            &run.tenant[..],
            ADJUSTMENT_REVERSAL_MARKER_PREFIX.as_bytes(),
            &target[..],
        ]
        .concat();
        writes.push(counter_write(run, &marker, 1, None)?);
    }
    let a = run.commit(writes)?;
    tracing::info!(
        provider = "cp-023",
        kind = c.kind,
        revision = out.revision,
        "adjustment route: adjustment created, draft re-rated"
    );
    let audit_ref = audit_bytes(&a)?;
    let d = replayed(run, &c.invoice, &a)?.unwrap_or(d);
    answered(&d, 201, audit_ref)
}

// ---- the get ------------------------------------------------------------------------------------------------------

/// The path's AdjustmentId (field 6): one that does not parse is the concealed not-found.
fn adjustment_param(request: &DispatchRequest) -> Result<[u8; 16], Stop> {
    match request.path_params.as_slice() {
        [p] if p.name == PARAM_ADJUSTMENT_ID => AdjustmentId::parse_text(&p.value)
            .map(|i| *i.as_bytes())
            .map_err(|_| concealed()),
        _ => Err(malformed()),
    }
}

fn get(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let id = adjustment_param(run.request)?;
    let invoice = super::document_route::invoice_query(run.request)?;
    // SEAM-25 INV-BIL-17: another namespace's adjustment, or none, or one of another invoice, behaves as not found
    let d = adjustment(run, &invoice, &id)?
        .filter(|d| d.namespace_id == run.namespace)
        .ok_or_else(concealed)?;
    answered(&d, 200, Vec::new())
}
