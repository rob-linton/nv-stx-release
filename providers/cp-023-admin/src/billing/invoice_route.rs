//! S4.20 P3: CP-023's invoice routes (SEAM-25 §3.17, §3.25; the XO's scope and tenancy rulings of 23 November 2026):
//! `POST /v1/tenants/{tenant_id}/billing/invoices` (a draft), `GET …/invoices/{invoice_id}` and `POST
//! …/invoices/{invoice_id}/finalize`. CP-023 keeps no store of its own (INV-BIL-26): every row it reads or writes is
//! storage's, through the agent's host method `0x0101` inside the open dispatch, on the dispatch's own chain, and every
//! write is storage's to audit (`records.commit`, ROUTE origin: storage writes the T1 `bil.invoice.*` event and the
//! actor's idempotency record in the invoice's own transaction, and answers its `AuditRef`).
//!
//! - **Who.** The agent sends these rows only for a system principal storage's System evaluate allowed (the
//!   `system.super-admin` actions `mgmt:tenants.billing.invoices.*`). CP-023 checks again that the principal has no
//!   home tenant: a tenant-home principal is `AUZ_DENIED` on its own tenant and the concealed not-found on another's.
//! - **Target.** The chain is exactly `[tenant, namespace]`. Every nested call carries the dispatch's request ID,
//!   principal (4), idempotency binding (9), deadline and principal state generation (14), and no field 3 or 16.
//! - **Draft** (`POST`, 201). The body is exactly `{namespace_id, period_start_ms, period_end_ms}` (the chain's
//!   namespace; canonical decimals, aligned to the ledger interval, at most [`MAX_INTERVALS`] intervals). The invoice
//!   ID is the one the agent lent this dispatch (field 16, kind 0x0095). The inputs are the namespace's IntervalStatus
//!   0x17 rows of the period (by key; an absent row is an open interval), its GapRecords 0x1A overlapping the period
//!   ((S4.20 P4b2) a draft may hold an uncovered gap; its finalize refuses `BIL_UNRESOLVED_GAP` until an `estimate` or
//!   `accept_gap` adjustment covers every overlapping one), its adjustments (BillingDocument kind 1, one prefix read,
//!   at most [`super::adjustment_route::MAX_INVOICE_ADJUSTMENTS`]), and the IntervalUsage 0x16 rows of each closed
//!   interval for each meter the built-in rate version prices ([`builtin_rate_version`], pinned to `rating-v1`). The
//!   model rates them ([`model::invoice::draft`]); the draft is inserted if absent. A same-key replay (storage found
//!   the actor's record) answers the invoice that commit wrote, read back.
//! - **Get** (200). The invoice by key; one of another tenant or namespace, or none, is the concealed not-found.
//!   (S4.20 P4a) A finalized invoice's answer adds `amount_due` and `payment_status`, derived on the read from its
//!   credit notes and payment records ([`super::document_route::settlement_of`], the same bounded scan and cap).
//! - **Finalize** (200, synchronous: SEAM-25's 202 with an operation is a MINOR of this slice). The body is `{}`;
//!   `If-Match` is the invoice revision. The invoice, the tenant's number counter (BillingSystem 0x1F kind 1, key
//!   `tenant ‖ "INV"`), and the draft's inputs again (precondition 7) are read; storage's trusted time of the first
//!   read is the finalization time. The model finalizes ([`model::invoice::finalize`]) and ONE commit writes the
//!   invoice's compare-and-set and the counter's insert or compare-and-set: a lost race on either is `MD_CONFLICT`,
//!   nothing applied, and the whole read is retried, at most [`MAX_FINALIZE_ATTEMPTS`] times, so a refused finalize
//!   consumes no number. A finalized invoice refuses a finalize under another key (`BIL_INVOICE_FINALIZED`, pointing
//!   to a credit note); under its own key it is a replay: a commit of no writes asks storage for the stored outcome,
//!   and the stored invoice is answered with the original `AuditRef` (none stored for this actor and key: refused as
//!   finalized).
//! - **Answer.** `BillingInvoiceView` (components.v1.json) built from the stored record, so the create, the finalize
//!   and the get answer the same bytes for the same revision; the ETag is the invoice revision.
//!
//! (S4.20 P4b1) Pages, discard and the folded ETag:
//!
//! - **Stored form.** A draft may rate to up to 4,096 lines (the model's `MAX_LINES`) over up to [`MAX_INTERVALS`]
//!   intervals. Its `0x1C` row holds the first 256 lines, `line_count`, the totals and digests, and each namespace's
//!   watermark without its intervals ([`super::invoice_record::stored_form`]); a draft whose finalization would need
//!   more than [`records::MAX_INPUT_PAGES`] pages is refused at create (`ERR_LIMIT_EXCEEDED`, nothing written).
//! - **Finalize** re-reads the inputs and, when their digest is the draft's, rates them again (rating is pure: the
//!   stored form of the result must be the stored draft, or the row is broken), which gives every line and interval
//!   back; the same commit then inserts the InvoiceInputPage `0x1D` pages (`tenant ‖ 0x1D ‖ invoice_id ‖ page:u32`,
//!   from 0, each at most 60 KiB): the lines past 256, one roll-up per (meter, interval, state) and the interval row
//!   digests, and sets `FinalizationRecord.input_pages`. A discarded invoice is `ERR_FAILED_PREREQUISITE`.
//! - **Get** takes the optional query word `page` (field 7): 0 (or none) answers the inline lines, `n` in
//!   `1..=input_pages` of a finalized invoice the lines of page `n - 1` with `first_line`; any other is
//!   `MGT_FIELD_INVALID`. A finalized invoice's ETag folds in its documents' count (`revision + n × 2^32`), so it moves
//!   with `amount_due` and `payment_status`; a draft's stays its revision (a finalize's `If-Match`).
//! - **Discard** (200): body `{}`, `If-Match` and `Idempotency-Key` required; Draft to Discarded only (one
//!   compare-and-set, audited `bil.invoice.discarded`); Finalized is `BIL_INVOICE_FINALIZED`; a same-key repeat replays.

use nv_stx_billing::family::LEDGER_INTERVAL_MS;
use nv_stx_billing::meter::{self, MeterOrdinal};
use nv_stx_billing::records::{
    self, BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingSystem,
    INVOICE_INPUT_PAGE_SCHEMA_ID, INVOICE_SCHEMA_ID, IntervalStatus, MAX_INPUT_PAGES,
};
use nv_stx_billing::{Currency, Quantity, RatingEngineVersion, RoundingMode, UnitPrice};
use nv_stx_errors::{ErrorCode, auz, err, mgt};
use nv_stx_locks::time::{ReadTime, TimeQuality};
use nv_stx_metadata::families::validate_key;
use nv_stx_metadata::key::{AdminScope, KeyBuf, read_header};
use nv_stx_metadata::value::{ValueHeader, ValueProtection, encode_value};
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerReadTime, OPERATION_RECORDS_COMMIT, OPERATION_RECORDS_READ, RecordWrite,
    RecordsCommit, RecordsRead, RecordsReadAnswer, WriteKind, hex, unhex,
};
use nv_stx_types::id::{
    BillingAccountId, BillingPlanId, GapRecordId, IdKind, InvoiceId, InvoiceKind, NamespaceId,
    OperationId, RatePlanId, RatePlanVersionId, TenantId,
};
use serde::{Deserialize, Serialize};

use super::closer::overlaps;
use super::invoice_record::{
    from_record, interval_state, page_lines, pages_of, stored_form, to_record,
};
use super::model;
use super::model::invoice::{
    DraftInputs, FinalizeRequest, GapRef, IntervalRef, Invoice, InvoiceError, InvoicePrefix,
    InvoiceState, Mode, NumberCounter,
};
use super::model::pricing::{PriceComponent, Pricing, RatePlanVersion, RateVersionState};
use super::model::rating::interface::{
    BillingPeriod, IntervalState, InvoiceLine, LineKind, PlanSegment, RatingInputs, UsageRollup,
};
use crate::limits;
use crate::security_profile::{Forwarded, MetadataForward};

/// `POST /v1/tenants/{tenant_id}/billing/invoices` (the agent's `OP_TENANT_BILLING_INVOICES_CREATE`).
pub const CREATE_OPERATION: &str = "tenants.billing.invoices.create";
/// `GET /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}`.
pub const GET_OPERATION: &str = "tenants.billing.invoices.get";
/// `POST /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/finalize`.
pub const FINALIZE_OPERATION: &str = "tenants.billing.invoices.finalize";
/// (S4.20 P4b1) `POST /v1/tenants/{tenant_id}/billing/invoices/{invoice_id}/discard`.
pub const DISCARD_OPERATION: &str = "tenants.billing.invoices.discard";
/// The get's and finalize's path parameter (the agent's `PARAM_INVOICE_ID`).
pub const PARAM_INVOICE_ID: &str = "invoice_id";
/// (S4.20 P4b1) The get's optional query word (field 7, the agent's `QUERY_PAGE`): 0 the inline lines, `n` the lines
/// of input page `n - 1`.
pub const QUERY_PAGE: &str = "page";
/// The tenant's invoice number prefix: numbers are `INV-<yyyy>-<seq:06>`, gap-free per tenant.
pub const NUMBER_PREFIX: &str = "INV";
/// Most ledger intervals one invoice period spans: (S4.20 P4b1) a 31-day month of 1 h intervals. Its interval row
/// digests are paged ([`records::MAX_INPUT_PAGES`] pages keep the finalize commit under 1 MiB).
pub const MAX_INTERVALS: i64 = 744;
/// Most finalize attempts on `MD_CONFLICT` (a concurrent finalize moved the counter or the invoice).
pub const MAX_FINALIZE_ATTEMPTS: usize = 3;
/// Most IntervalUsage reads one draft or finalize makes: (S4.20 P4b1) at least one per closed interval and priced
/// meter of the longest period.
const MAX_USAGE_READS: usize = 2048;
/// Most GapRecord reads.
const MAX_GAP_READS: usize = 4;
/// Most rows one read asks for.
const READ_LIMIT: u32 = 256;
/// Most keys one point read names (storage's `MAX_RECORDS_READ`, as [`READ_LIMIT`]).
const READ_CHUNK: usize = 256;
const FAMILY_USAGE: u8 = 0x16;
const FAMILY_STATUS: u8 = 0x17;
const FAMILY_GAP: u8 = 0x1A;
const FAMILY_INVOICE: u8 = 0x1C;
const FAMILY_PAGE: u8 = 0x1D;
pub(super) const FAMILY_SYSTEM: u8 = 0x1F;

/// Whether `operation` is one of the invoice routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(
        operation,
        CREATE_OPERATION | GET_OPERATION | FINALIZE_OPERATION | DISCARD_OPERATION
    )
}

// ---- the built-in rate plan (XO scope ruling: no pricing routes or records yet) ----------------------------------

/// The built-in rate plan's IDs (constants until the pricing routes exist; a MINOR of this slice).
const BUILTIN_RATE_PLAN: [u8; 16] = *b"nvstx-bil-plan01";
const BUILTIN_RATE_VERSION: [u8; 16] = *b"nvstx-bil-rv-v01";
const BUILTIN_BILLING_PLAN: [u8; 16] = *b"nvstx-bil-bplan1";
const BUILTIN_ACCOUNT: [u8; 16] = *b"nvstx-bil-acct01";
/// The built-in version's one price: `requests.read` at 0.0004 USD per pricing unit.
const BUILTIN_METER: &str = "requests.read";
const BUILTIN_PRICE: &str = "0.0004";

/// The built-in rate version, Active, pinned to `rating-v1` (XO scope ruling of 23 November 2026), with its digest
/// the SHA-256 of its name (its canonical encoding arrives with the pricing routes).
///
/// # Errors
/// `ERR_INTERNAL` when the catalogue or the currency table lacks what it names (a build defect).
fn builtin_rate_version() -> Result<RatePlanVersion, ErrorCode> {
    #[cfg(test)]
    if let Some(v) = tests::RATE_VERSION.with(|v| v.borrow().clone()) {
        return Ok(v);
    }
    let internal = |_| err::ERR_INTERNAL;
    let usd = Currency::lookup("USD").map_err(internal)?;
    let row = meter::by_id(BUILTIN_METER).ok_or(err::ERR_INTERNAL)?;
    Ok(RatePlanVersion {
        id: RatePlanVersionId::from_bytes(BUILTIN_RATE_VERSION).map_err(|_| err::ERR_INTERNAL)?,
        rate_plan: RatePlanId::from_bytes(BUILTIN_RATE_PLAN).map_err(|_| err::ERR_INTERNAL)?,
        version: 1,
        state: RateVersionState::Active,
        currency: usd,
        effective_from_ms: 0,
        effective_until_ms: None,
        engine: RatingEngineVersion::V1,
        line_rounding: RoundingMode::from_code(1).ok_or(err::ERR_INTERNAL)?,
        components: vec![PriceComponent {
            meter: (row.id.clone(), row.version),
            pricing: Pricing::PerUnit(
                UnitPrice::parse_amount(usd, BUILTIN_PRICE).map_err(internal)?,
            ),
        }],
        recurring: Vec::new(),
        digest: sha256(b"nvstx-bil-builtin-rate-version-v1"),
    })
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

// ---- answers ------------------------------------------------------------------------------------------------------

/// Why the route stopped with nothing answered (shared with the [`super::document_route`]s).
pub(super) enum Stop {
    /// This problem.
    Code(ErrorCode),
    /// This problem with this detail.
    Detailed(ErrorCode, &'static str),
    /// Storage's own answer, passed through.
    Answer(DispatchResponse),
}

fn refuse(code: ErrorCode, id: &[u8; 16]) -> DispatchResponse {
    dispatch::problem_response(code, id).unwrap_or_else(|| {
        tracing::error!(code = %code, "cp-023: an invoice refusal rendered no problem document");
        DispatchResponse {
            status: 500,
            body: Vec::new(),
            etag_revision: None,
            audit_ref: Vec::new(),
        }
    })
}

/// A stored row CP-023 cannot read fails the call (INV-BIL-04), with one ERROR naming why.
pub(super) fn broken(reason: &'static str) -> Stop {
    tracing::error!(
        reason,
        "cp-023: invoice route: a stored row does not decode; refused"
    );
    Stop::Code(err::ERR_INTERNAL)
}

/// The model's refusal as its registry code (and, for a finalized invoice, the credit-note hint).
pub(super) fn model_stop(e: InvoiceError) -> Stop {
    let code = nv_stx_errors::registry::lookup_name(e.code())
        .map_or(err::ERR_INTERNAL, nv_stx_errors::registry::CodeEntry::code);
    tracing::info!(code = e.code(), "cp-023: invoice route: the model refused");
    match e.hint() {
        Some(h) => Stop::Detailed(code, h),
        None => Stop::Code(code),
    }
}

/// `BillingInvoiceView` (components.v1.json).
#[derive(Debug, Serialize)]
struct View {
    invoice_id: String,
    tenant_id: String,
    namespace_id: String,
    state: &'static str,
    revision: String,
    period_start_ms: String,
    period_end_ms: String,
    currency: String,
    engine: String,
    rate_versions: Vec<RateVersionView>,
    lines: Vec<LineView>,
    /// (S4.20 P4b1) Every line, inline and paged.
    line_count: String,
    /// (S4.20 P4b1) A page past 0 only: the page and the index of its first line.
    #[serde(skip_serializing_if = "Option::is_none")]
    page: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    first_line: Option<String>,
    subtotal: String,
    adjustments_total: String,
    total: String,
    draft_inputs_digest: String,
    labels: LabelsView,
    #[serde(skip_serializing_if = "Option::is_none")]
    finalization: Option<FinalizationView>,
    /// (S4.20 P4a) The get of a finalized invoice only: derived on read, never stored (SEAM-25 INV-BIL-14).
    #[serde(skip_serializing_if = "Option::is_none")]
    amount_due: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    payment_status: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct RateVersionView {
    rate_plan_version_id: String,
    state: &'static str,
    digest: String,
}

#[derive(Debug, Serialize)]
struct LineView {
    kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    meter: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    meter_version: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    segment_start_ms: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    segment_end_ms: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier_index: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    quantity_base_units: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    unit_price: Option<String>,
    amount: String,
}

#[derive(Debug, Serialize)]
struct LabelsView {
    development_clock: bool,
    development_interval: bool,
}

#[derive(Debug, Serialize)]
struct FinalizationView {
    number: String,
    seq: String,
    finalized_at_ms: String,
    time_quality: &'static str,
    inputs_digest: String,
    /// (S4.20 P4b1) The pages the finalization wrote (none in a body from before them).
    #[serde(skip_serializing_if = "Option::is_none")]
    input_pages: Option<String>,
}

fn line_view(l: &InvoiceLine) -> LineView {
    LineView {
        kind: match l.kind {
            LineKind::Usage => "usage",
            LineKind::Recurring => "recurring",
            LineKind::Correction => "correction",
            LineKind::Adjustment => "adjustment",
            LineKind::Estimate => "estimate",
            LineKind::TrueUp => "true_up",
        },
        meter: l.meter.as_ref().map(|(m, _)| m.as_str().to_owned()),
        meter_version: l.meter.as_ref().map(|(_, v)| *v),
        segment_start_ms: l.segment.map(|s| s.0.to_string()),
        segment_end_ms: l.segment.map(|s| s.1.to_string()),
        tier_index: l.tier_index,
        quantity_base_units: l.quantity_base_units.map(|q| q.to_string()),
        unit_price: l.unit_price.map(|p| p.amount()),
        amount: l.amount.amount(),
    }
}

/// The view of `inv`, stored in `namespace`: (S4.20 P4b1) its inline lines (page 0).
fn view(inv: &Invoice, namespace: &[u8; 16]) -> Result<View, Stop> {
    let text = |r: Result<String, nv_stx_types::DomainError>| {
        r.map_err(|_| broken("an ID of the invoice"))
    };
    Ok(View {
        invoice_id: inv.id.to_text(),
        tenant_id: inv.tenant.to_text(),
        namespace_id: text(NamespaceId::from_bytes(*namespace).map(|n| n.to_text()))?,
        state: match inv.state {
            InvoiceState::Draft => "draft",
            InvoiceState::Finalized => "finalized",
            InvoiceState::Discarded => "discarded",
            InvoiceState::Finalizing => return Err(broken("a finalizing invoice")),
        },
        revision: inv.revision.to_string(),
        period_start_ms: inv.period.start_ms.to_string(),
        period_end_ms: inv.period.end_ms.to_string(),
        currency: inv.currency.code().to_owned(),
        engine: inv.engine.as_str().to_owned(),
        rate_versions: inv
            .rate_versions
            .iter()
            .map(|p| RateVersionView {
                rate_plan_version_id: p.id.to_text(),
                state: match p.state {
                    RateVersionState::Draft => "draft",
                    RateVersionState::Active => "active",
                    RateVersionState::Retired => "retired",
                },
                digest: hex(&p.digest),
            })
            .collect(),
        lines: inv
            .lines
            .iter()
            .take(model::invoice::MAX_INLINE_LINES)
            .map(line_view)
            .collect(),
        line_count: inv.line_count.to_string(),
        page: None,
        first_line: None,
        subtotal: inv.subtotal.amount(),
        adjustments_total: inv.adjustments_total.amount(),
        total: inv.total.amount(),
        draft_inputs_digest: hex(&inv.draft_inputs_digest),
        labels: LabelsView {
            development_clock: inv.labels.development_clock,
            development_interval: inv.labels.development_interval,
        },
        finalization: inv.finalization.as_ref().map(|f| FinalizationView {
            number: f.number.clone(),
            seq: f.seq.to_string(),
            finalized_at_ms: f.finalized_at_ms.to_string(),
            time_quality: match f.time_quality {
                TimeQuality::Qualified => "qualified",
                TimeQuality::Unqualified => "unqualified",
                TimeQuality::TestClock => "test_clock",
            },
            inputs_digest: hex(&f.inputs_digest),
            input_pages: (f.input_pages > 0).then(|| f.input_pages.to_string()),
        }),
        amount_due: None,
        payment_status: None,
    })
}

/// The answer of `stored` (the record's own bytes, so every route answers the same view) with `status` and the
/// commit's `audit_ref` (empty for a read); (S4.20 P4b2, #4091 L3) its ETag is the one the invoice's GET answers
/// ([`get_etag`]): a finalize's and a discard's answer carry the GET's ETag, folded.
fn answered(
    run: &Run<'_>,
    stored: &Stored,
    status: u32,
    audit_ref: Vec<u8>,
) -> Result<DispatchResponse, Stop> {
    let body = serde_json::to_vec(&view(&stored.invoice, &run.namespace)?)
        .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(DispatchResponse {
        status,
        body,
        etag_revision: Some(get_etag(run, stored)?),
        audit_ref,
    })
}

/// (S4.20 P4b2, #4091 L3) The ETag the GET of `stored` answers: a finalized invoice's revision folded with its
/// documents' count ([`folded_etag`], the GET's same bounded scan), any other invoice's revision.
///
/// # Errors
/// The scan's refusals.
fn get_etag(run: &Run<'_>, stored: &Stored) -> Result<u64, Stop> {
    if stored.invoice.state != InvoiceState::Finalized {
        return Ok(stored.invoice.revision);
    }
    let (_, _, documents) = super::document_route::settlement_of(run, &stored.invoice)?;
    folded_etag(stored.invoice.revision, documents)
}

// ---- one dispatch's nested calls ----------------------------------------------------------------------------------

/// An IntervalStatus row as read and the SHA-256 of its stored body.
pub(super) type StatusRow = (IntervalStatus, [u8; 32]);

/// A stored invoice: its model and its row revision.
pub(super) struct Stored {
    pub(super) invoice: Invoice,
    pub(super) revision: u64,
}

/// One route dispatch (module docs; shared with the [`super::document_route`]s).
pub(super) struct Run<'a> {
    pub(super) request: &'a DispatchRequest,
    pub(super) forward: &'a dyn MetadataForward,
    pub(super) tenant: [u8; 16],
    pub(super) namespace: [u8; 16],
}

impl Run<'_> {
    /// The nested request of `op` with `body` on the dispatch's own chain: its request ID, principal (4), idempotency
    /// binding (9), deadline and principal state generation (14); no field 3, no field 16.
    fn nested(&self, op: &str, body: Vec<u8>) -> DispatchRequest {
        DispatchRequest {
            request_id: self.request.request_id.clone(),
            operation: op.to_owned(),
            target_chain: self.request.target_chain.clone(),
            principal: self.request.principal.clone(),
            idempotency: self.request.idempotency.clone(),
            body,
            deadline_unix_ms: self.request.deadline_unix_ms,
            principal_state_generation: self.request.principal_state_generation,
            ..DispatchRequest::default()
        }
    }

    /// One nested call's 200, or the stop it gives.
    pub(super) fn call(&self, op: &str, body: Vec<u8>) -> Result<DispatchResponse, Stop> {
        match self.forward.forward(&self.nested(op, body)) {
            Forwarded::Answered(r) if r.status == 200 => Ok(r),
            Forwarded::Answered(r) => Err(Stop::Answer(r)),
            Forwarded::NotSent => Err(Stop::Code(err::ERR_DEPENDENCY_UNAVAILABLE)),
            // a commit may have applied: the caller reconciles by its key; a read wrote nothing
            Forwarded::Unknown => Err(Stop::Code(err::ERR_OUTCOME_UNKNOWN)),
        }
    }

    pub(super) fn read(&self, r: &RecordsRead) -> Result<RecordsReadAnswer, Stop> {
        let body = serde_json::to_vec(r).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let a = self.call(OPERATION_RECORDS_READ, body)?;
        serde_json::from_slice(&a.body).map_err(|_| broken("a records.read answer"))
    }

    /// A point read of `family`'s key `suffixes` (after `header ‖ family`).
    pub(super) fn read_keys(
        &self,
        family: u8,
        suffixes: Vec<String>,
    ) -> Result<RecordsReadAnswer, Stop> {
        let limit = u32::try_from(suffixes.len()).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let a = self.read(&RecordsRead {
            family,
            namespace_id: hex(&self.namespace),
            keys: Some(suffixes),
            prefix: None,
            after: None,
            limit,
        })?;
        if a.next.is_some() {
            return Err(broken("a point read cut short"));
        }
        Ok(a)
    }

    pub(super) fn read_prefix(
        &self,
        family: u8,
        prefix: &[u8],
        after: Option<&[u8]>,
    ) -> Result<RecordsReadAnswer, Stop> {
        self.read(&RecordsRead {
            family,
            namespace_id: hex(&self.namespace),
            keys: None,
            prefix: Some(hex(prefix)),
            after: after.map(hex),
            limit: READ_LIMIT,
        })
    }

    pub(super) fn commit(&self, writes: Vec<RecordWrite>) -> Result<CommitAnswer, Stop> {
        let body = serde_json::to_vec(&RecordsCommit { writes, ack: None })
            .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let a = self.call(OPERATION_RECORDS_COMMIT, body)?;
        serde_json::from_slice(&a.body).map_err(|_| broken("a records.commit answer"))
    }

    /// `header ‖ family` under the tenant (or, for a system family, the system) and the whole key of `build`'s suffix.
    pub(super) fn key(
        &self,
        scope: AdminScope,
        family: u8,
        build: impl FnOnce(&mut KeyBuf) -> Result<(), Stop>,
    ) -> Result<(usize, Vec<u8>), Stop> {
        let mut k =
            KeyBuf::administrative(scope, family).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let header = k.as_bytes().len();
        build(&mut k)?;
        Ok((header, k.as_bytes().to_vec()))
    }

    fn invoice_key(&self, id: &[u8; 16]) -> Result<(usize, Vec<u8>), Stop> {
        self.key(AdminScope::Tenant(self.tenant), FAMILY_INVOICE, |k| {
            k.id(id).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
            Ok(())
        })
    }

    /// The tenant's number counter key: kind 1, prefix `tenant ‖ "INV"` (the XO tenancy ruling of 23 November 2026).
    fn counter_key(&self) -> Result<(usize, Vec<u8>), Stop> {
        let prefix = self.counter_prefix();
        self.key(AdminScope::System, FAMILY_SYSTEM, |k| {
            k.u8(1).esc(&prefix);
            Ok(())
        })
    }

    fn counter_prefix(&self) -> Vec<u8> {
        [&self.tenant[..], NUMBER_PREFIX.as_bytes()].concat()
    }

    /// The invoice `id`, its row revision and the read's trusted time; `None` when there is none in this tenant and
    /// namespace (another tenant's or namespace's is never told apart from none).
    pub(super) fn invoice(
        &self,
        id: &[u8; 16],
    ) -> Result<(Option<Stored>, Option<ConsumerReadTime>), Stop> {
        let (header, whole) = self.invoice_key(id)?;
        let a = self.read_keys(
            FAMILY_INVOICE,
            vec![hex(whole.get(header..).unwrap_or_default())],
        )?;
        let Some(row) = a.rows.into_iter().find(|r| !r.absent) else {
            return Ok((None, a.read_time));
        };
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let r = records::decode_invoice(&body).map_err(|_| broken("an Invoice body"))?;
        // SEAM-03 INV-MD-05: ownership in key and value: the key's invoice, this namespace; another is concealed
        let here = r.invoice_id.as_slice() == id.as_slice()
            && r.namespace().ok().flatten() == Some(self.namespace);
        if !here {
            return Ok((None, a.read_time));
        }
        let invoice = from_record(&r).map_err(broken)?;
        let tenant = TenantId::from_bytes(self.tenant)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
        // SEAM-25 INV-BIL-17: another tenant's invoice behaves as not found, before its state is looked at
        if model::invoice::get(&tenant, &invoice).is_err() {
            return Ok((None, a.read_time));
        }
        Ok((
            Some(Stored {
                invoice,
                revision: row.revision,
            }),
            a.read_time,
        ))
    }

    /// The tenant's number counter and its row revision (`None`: before the first number).
    fn counter(&self) -> Result<(NumberCounter, Option<u64>), Stop> {
        let prefix = InvoicePrefix::new(NUMBER_PREFIX).ok_or(Stop::Code(err::ERR_INTERNAL))?;
        let (header, whole) = self.counter_key()?;
        let a = self.read_keys(
            FAMILY_SYSTEM,
            vec![hex(whole.get(header..).unwrap_or_default())],
        )?;
        let Some(row) = a.rows.into_iter().find(|r| !r.absent) else {
            return Ok((NumberCounter::new(prefix), None));
        };
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let c =
            records::decode_billing_system(&body).map_err(|_| broken("a BillingSystem body"))?;
        if c.kind != BILLING_SYSTEM_KIND_INVOICE_NUMBER
            || c.key != self.counter_prefix()
            || c.tenant_id.as_slice() != self.tenant.as_slice()
        {
            return Err(broken("a number counter of another key"));
        }
        Ok((
            NumberCounter::from_parts(prefix, c.last_number),
            Some(row.revision),
        ))
    }

    /// The period's IntervalStatus rows with each stored body's SHA-256, by interval start (`None`: no row).
    pub(super) fn statuses(&self, starts: &[i64]) -> Result<Vec<(i64, Option<StatusRow>)>, Stop> {
        let ns = self.namespace;
        let mut suffixes = Vec::with_capacity(starts.len());
        for s in starts {
            let start = u64::try_from(*s).map_err(|_| Stop::Code(mgt::MGT_FIELD_INVALID))?;
            let (header, whole) =
                self.key(AdminScope::Tenant(self.tenant), FAMILY_STATUS, |k| {
                    k.id(&ns)
                        .map_err(|_| Stop::Code(err::ERR_INTERNAL))?
                        .u64(start);
                    Ok(())
                })?;
            suffixes.push(hex(whole.get(header..).unwrap_or_default()));
        }
        // (S4.20 P4b1) a point read takes at most READ_LIMIT keys (storage's MAX_RECORDS_READ): one read per chunk
        let mut rows = Vec::with_capacity(suffixes.len());
        for chunk in suffixes.chunks(READ_CHUNK) {
            rows.extend(self.read_keys(FAMILY_STATUS, chunk.to_vec())?.rows);
        }
        let mut out = Vec::with_capacity(starts.len());
        for (s, suffix) in starts.iter().zip(&suffixes) {
            let row = rows.iter().find(|r| &r.key == suffix && !r.absent);
            let found = match row {
                None => None,
                Some(row) => {
                    let body =
                        unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
                    let st = records::decode_interval_status(&body)
                        .map_err(|_| broken("an IntervalStatus body"))?;
                    // SEAM-03 INV-MD-05: the value names its key's namespace
                    if st.namespace_id != ns {
                        return Err(broken("an IntervalStatus of another namespace"));
                    }
                    Some((st, sha256(&body)))
                }
            };
            out.push((*s, found));
        }
        Ok(out)
    }

    /// The namespace's GapRecords overlapping `period` ((S4.20 P4b2) the caller marks those an adjustment covers).
    fn gaps(&self, period: BillingPeriod) -> Result<Vec<GapRef>, Stop> {
        let namespace = NamespaceId::from_bytes(self.namespace)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
        let mut out = Vec::new();
        let mut after: Option<Vec<u8>> = None;
        for _ in 0..MAX_GAP_READS {
            let a = self.read_prefix(FAMILY_GAP, &self.namespace, after.as_deref())?;
            for row in &a.rows {
                let (_, mut whole) =
                    self.key(AdminScope::Tenant(self.tenant), FAMILY_GAP, |_| Ok(()))?;
                whole.extend_from_slice(
                    &unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?,
                );
                let (_, mut r) = read_header(&whole).map_err(|_| broken("a GapRecord key"))?;
                let bad = |_| broken("a GapRecord key");
                if r.id().map_err(bad)? != self.namespace {
                    return Err(broken("a GapRecord of another namespace"));
                }
                let id = r.id().map_err(bad)?;
                r.finish().map_err(bad)?;
                let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
                let g =
                    records::decode_gap_record(&body).map_err(|_| broken("a GapRecord body"))?;
                if overlaps(&g, period.start_ms, period.end_ms) {
                    out.push(GapRef {
                        id: GapRecordId::from_bytes(id).map_err(|_| broken("a gap ID"))?,
                        namespace,
                        covered_by: None,
                    });
                }
            }
            match a.next {
                Some(n) => {
                    after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?)
                }
                None => return Ok(out),
            }
        }
        // more GapRecords than the reads reach: never rate on a partial gap list
        Err(Stop::Code(err::ERR_LIMIT_EXCEEDED))
    }

    /// The IntervalUsage rows of `meter` in the interval `start` (state `state`), each a roll-up.
    fn usage(
        &self,
        start: i64,
        meter: MeterOrdinal,
        state: IntervalState,
        budget: &mut usize,
        out: &mut Vec<UsageRollup>,
    ) -> Result<(), Stop> {
        let ns = self.namespace;
        let s = u64::try_from(start).map_err(|_| Stop::Code(mgt::MGT_FIELD_INVALID))?;
        let (header, whole) = self.key(AdminScope::Tenant(self.tenant), FAMILY_USAGE, |k| {
            k.u64(s)
                .u16(meter.0)
                .id(&ns)
                .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
            Ok(())
        })?;
        let prefix = whole.get(header..).unwrap_or_default().to_vec();
        let mut after: Option<Vec<u8>> = None;
        loop {
            if *budget == 0 {
                return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
            }
            *budget -= 1;
            let a = self.read_prefix(FAMILY_USAGE, &prefix, after.as_deref())?;
            for row in &a.rows {
                if !unhex(&row.key).is_some_and(|k| k.starts_with(&prefix)) {
                    return Err(broken("an IntervalUsage row outside its prefix"));
                }
                let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
                let u = records::decode_interval_usage(&body)
                    .map_err(|_| broken("an IntervalUsage body"))?;
                let q: i128 = u
                    .quantity
                    .parse()
                    .map_err(|_| broken("an IntervalUsage quantity"))?;
                out.push(UsageRollup {
                    meter,
                    interval_start_ms: start,
                    quantity: Quantity(q),
                    state,
                });
            }
            match a.next {
                Some(n) => {
                    after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?)
                }
                None => return Ok(()),
            }
        }
    }

    /// Everything a draft of the STORED invoice `invoice` over `period` reads (module docs, "Draft"), (S4.20 P4b2) its
    /// adjustments included; the finalize reads it again.
    fn draft_inputs(&self, invoice: InvoiceId, period: BillingPeriod) -> Result<DraftInputs, Stop> {
        let adjustments = super::adjustment_route::adjustments_of(self, invoice.as_bytes())?;
        self.draft_inputs_with(invoice, period, &adjustments)
    }

    /// The draft inputs of `invoice` over `period` with `adjustments` (its stored ones, and an adjustment route's new
    /// one): (S4.20 P4b2) each a line of the rating, and every gap one of them covers (an Estimate or AcceptGap not
    /// reversed) marked covered (precondition 4).
    pub(super) fn draft_inputs_with(
        &self,
        invoice: InvoiceId,
        period: BillingPeriod,
        adjustments: &[records::BillingDocument],
    ) -> Result<DraftInputs, Stop> {
        let tenant = TenantId::from_bytes(self.tenant)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
        let namespace = NamespaceId::from_bytes(self.namespace)
            .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
        let version = builtin_rate_version().map_err(Stop::Code)?;
        let starts = starts_of(period)?;
        let mut intervals = Vec::with_capacity(starts.len());
        let mut usage = Vec::new();
        let mut budget = MAX_USAGE_READS;
        let priced: Vec<MeterOrdinal> = version
            .components
            .iter()
            .filter_map(|c| meter::by_id(c.meter.0.as_str()).map(|r| r.ordinal))
            .collect();
        for (start, status) in self.statuses(&starts)? {
            let end = start.saturating_add(LEDGER_INTERVAL_MS);
            let iv = match status {
                // an interval with no IntervalStatus row never closed
                None => IntervalRef {
                    namespace,
                    start_ms: start,
                    end_ms: end,
                    state: IntervalState::Open,
                    time_quality: None,
                    development_clock: false,
                    development_interval: false,
                    status_digest: [0; 32],
                },
                Some((st, digest)) => IntervalRef {
                    namespace,
                    start_ms: start,
                    end_ms: end,
                    state: interval_state(st.state)
                        .ok_or_else(|| broken("an IntervalStatus state"))?,
                    time_quality: match st.time_quality {
                        0 => None,
                        c => Some(
                            u8::try_from(c)
                                .ok()
                                .and_then(TimeQuality::from_code)
                                .ok_or_else(|| broken("an IntervalStatus time quality"))?,
                        ),
                    },
                    development_clock: st.development_clock,
                    development_interval: st.development_interval,
                    status_digest: digest,
                },
            };
            // only a closed interval's usage is rated; the model refuses the draft over any other
            if matches!(
                iv.state,
                IntervalState::Closed | IntervalState::ClosedWithGaps
            ) {
                for m in &priced {
                    self.usage(start, *m, iv.state, &mut budget, &mut usage)?;
                }
            }
            intervals.push(iv);
        }
        // SEAM-25 INV-BIL-09: (S4.20 P4b2) an Estimate or AcceptGap adjustment covers the gaps it names (§3.18)
        let (adjustment_inputs, covers) =
            super::adjustment_route::inputs_of(adjustments, version.currency)?;
        let gaps = self
            .gaps(period)?
            .into_iter()
            .map(|mut g| {
                g.covered_by = covers.get(g.id.as_bytes()).copied();
                g
            })
            .collect();
        Ok(DraftInputs {
            invoice,
            tenant,
            rating: RatingInputs {
                engine: RatingEngineVersion::V1,
                account: BillingAccountId::from_bytes(BUILTIN_ACCOUNT)
                    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?,
                currency: version.currency,
                period,
                segments: vec![PlanSegment {
                    start_ms: period.start_ms,
                    end_ms: period.end_ms,
                    rate_version: version,
                    plan: BillingPlanId::from_bytes(BUILTIN_BILLING_PLAN)
                        .map_err(|_| Stop::Code(err::ERR_INTERNAL))?,
                }],
                usage,
                corrections: Vec::new(),
                entitlements: Vec::new(),
                adjustments: adjustment_inputs,
            },
            intervals,
            gaps,
        })
    }

    /// The `0x1C` write of `invoice` as `kind` at `expected`: (S4.20 P4b1) its [`stored_form`].
    pub(super) fn invoice_write(
        &self,
        invoice: &Invoice,
        kind: WriteKind,
        expected: Option<u64>,
    ) -> Result<RecordWrite, Stop> {
        let body = records::encode_invoice(&to_record(&stored_form(invoice), &self.namespace))
            .map_err(|e| {
                tracing::error!(
                    reason = e.0,
                    "cp-023: invoice route: an invoice its own check refuses"
                );
                Stop::Code(err::ERR_INTERNAL)
            })?;
        let (_, key) = self.invoice_key(invoice.id.as_bytes())?;
        write(&key, INVOICE_SCHEMA_ID, &body, kind, expected)
    }

    /// (S4.20 P4b1) The `0x1D` key of `invoice`'s page `page`.
    fn page_key(&self, invoice: &[u8; 16], page: u32) -> Result<(usize, Vec<u8>), Stop> {
        self.key(AdminScope::Tenant(self.tenant), FAMILY_PAGE, |k| {
            k.id(invoice)
                .map_err(|_| Stop::Code(err::ERR_INTERNAL))?
                .u32(page);
            Ok(())
        })
    }

    /// (S4.20 P4b1) The `0x1D` inserts of `pages` (insert-only, in the finalization's own commit).
    fn page_writes(&self, pages: &[records::InvoiceInputPage]) -> Result<Vec<RecordWrite>, Stop> {
        pages
            .iter()
            .map(|p| {
                let body = records::encode_invoice_input_page(p).map_err(|e| {
                    tracing::error!(
                        reason = e.0,
                        page = p.page,
                        "cp-023: invoice route: an input page its own check refuses"
                    );
                    Stop::Code(err::ERR_INTERNAL)
                })?;
                let id = <[u8; 16]>::try_from(p.invoice_id.as_slice())
                    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
                let (_, key) = self.page_key(&id, p.page)?;
                write(
                    &key,
                    INVOICE_INPUT_PAGE_SCHEMA_ID,
                    &body,
                    WriteKind::Insert,
                    None,
                )
            })
            .collect()
    }

    /// (S4.20 P4b1) Page `page` of the finalized invoice `invoice`, read by key; a page absent or naming another key
    /// fails the read (the finalization wrote `0..input_pages`).
    pub(super) fn page(
        &self,
        invoice: &[u8; 16],
        page: u32,
    ) -> Result<records::InvoiceInputPage, Stop> {
        let (header, whole) = self.page_key(invoice, page)?;
        let a = self.read_keys(
            FAMILY_PAGE,
            vec![hex(whole.get(header..).unwrap_or_default())],
        )?;
        let row = a
            .rows
            .into_iter()
            .find(|r| !r.absent)
            .ok_or_else(|| broken("a finalized invoice's input page absent"))?;
        let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
        let p = records::decode_invoice_input_page(&body)
            .map_err(|_| broken("an InvoiceInputPage body"))?;
        // SEAM-03 INV-MD-05: ownership in key and value: the key's invoice and page, this tenant
        if p.invoice_id.as_slice() != invoice.as_slice()
            || p.page != page
            || p.tenant_id.as_slice() != self.tenant.as_slice()
        {
            return Err(broken("an InvoiceInputPage of another key"));
        }
        Ok(p)
    }

    /// The counter's write after `counter`: an insert before the first number, else a compare-and-set at `revision`.
    fn counter_write(
        &self,
        counter: &NumberCounter,
        revision: Option<u64>,
    ) -> Result<RecordWrite, Stop> {
        let body = records::encode_billing_system(&BillingSystem {
            kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
            key: self.counter_prefix(),
            last_number: counter.last(),
            tenant_id: self.tenant.to_vec(),
            correction: None,
        })
        .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
        let (_, key) = self.counter_key()?;
        let kind = if revision.is_some() {
            WriteKind::Replace
        } else {
            WriteKind::Insert
        };
        write(&key, BILLING_SYSTEM_SCHEMA_ID, &body, kind, revision)
    }
}

/// The whole SEAM-03 value of `body` under `key`, owned as the key's (a tenant key: the tenant; a system key: nobody).
/// (S4.20 P4a) The one `RecordWrite` constructor of the billing routes: the document routes write through it too.
pub(super) fn write(
    key: &[u8],
    schema_id: u16,
    body: &[u8],
    kind: WriteKind,
    expected: Option<u64>,
) -> Result<RecordWrite, Stop> {
    let (h, _) = validate_key(key).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    let value = encode_value(
        &h,
        &ValueHeader {
            domain: h.domain,
            family: h.record_family,
            protection: ValueProtection::None,
            schema_id,
            schema_version: 1,
            flags: 0,
            owner_tenant: h.tenant.unwrap_or([0; 16]),
            owner_namespace: [0; 16],
            record_revision: 1,
            required_caps: Vec::new(),
            ext: Vec::new(),
        },
        body,
    )
    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(RecordWrite {
        family: h.family,
        key: hex(key),
        value: hex(&value),
        kind,
        expected_revision: expected,
    })
}

/// The interval starts of `period`.
fn starts_of(period: BillingPeriod) -> Result<Vec<i64>, Stop> {
    let n = (period.end_ms - period.start_ms) / LEDGER_INTERVAL_MS;
    (0..n)
        .map(|k| {
            k.checked_mul(LEDGER_INTERVAL_MS)
                .and_then(|o| period.start_ms.checked_add(o))
                .ok_or(Stop::Code(mgt::MGT_FIELD_INVALID))
        })
        .collect()
}

/// Whether a commit's refusal is `MD_CONFLICT` (a lost race: retry).
pub(super) fn conflict(r: &DispatchResponse) -> bool {
    serde_json::from_slice::<serde_json::Value>(&r.body)
        .ok()
        .and_then(|v| v.get("detail_code")?.as_str().map(|s| s == "MD_CONFLICT"))
        .unwrap_or(false)
}

/// The commit answer's `AuditRef` bytes.
pub(super) fn audit_bytes(a: &CommitAnswer) -> Result<Vec<u8>, Stop> {
    a.audit_ref
        .as_deref()
        .and_then(unhex)
        .ok_or_else(|| broken("a commit answer with no audit reference"))
}

/// The replayed invoice's (or document's) ID a commit answer names.
pub(super) fn replayed_id(a: &CommitAnswer) -> Result<Option<[u8; 16]>, Stop> {
    a.replayed_resource
        .as_deref()
        .map(|r| {
            unhex(r)
                .and_then(|b| <[u8; 16]>::try_from(b.as_slice()).ok())
                .ok_or_else(|| broken("a replayed resource that is not an ID"))
        })
        .transpose()
}

// ---- the three routes ---------------------------------------------------------------------------------------------

/// The route's answer for `request` over `forward` (module docs).
#[must_use]
pub fn route(request: &DispatchRequest, forward: &dyn MetadataForward) -> DispatchResponse {
    respond(request, answer(request, forward))
}

/// The dispatch's response of `result` (shared with the [`super::document_route`]s).
pub(super) fn respond(
    request: &DispatchRequest,
    result: Result<DispatchResponse, Stop>,
) -> DispatchResponse {
    let id = <[u8; 16]>::try_from(request.request_id.as_slice()).unwrap_or([0; 16]);
    match result {
        Ok(r) | Err(Stop::Answer(r)) => r,
        Err(Stop::Code(code)) => refuse(code, &id),
        Err(Stop::Detailed(code, detail)) => dispatch::problem_response_detailed(code, &id, detail)
            .unwrap_or_else(|| refuse(code, &id)),
    }
}

/// The draft body (components.v1.json `BillingInvoiceDraft`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DraftBody {
    namespace_id: String,
    period_start_ms: String,
    period_end_ms: String,
}

/// The finalize body: exactly `{}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizeBody {}

/// A canonical decimal of epoch milliseconds (the registry's pattern).
pub(super) fn decimal_ms(s: &str) -> Option<i64> {
    let canonical = !s.is_empty()
        && s.len() <= 16
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if canonical { s.parse().ok() } else { None }
}

fn answer(
    request: &DispatchRequest,
    forward: &dyn MetadataForward,
) -> Result<DispatchResponse, Stop> {
    let run = run_of(request, forward)?;
    match request.operation.as_str() {
        CREATE_OPERATION => create(&run),
        GET_OPERATION => get(&run),
        FINALIZE_OPERATION => finalize(&run),
        DISCARD_OPERATION => discard(&run),
        _ => Err(Stop::Code(err::ERR_FEATURE_PLANNED)),
    }
}

/// The dispatch's [`Run`] once its chain and principal pass (module docs, "Who" and "Target"; shared with the
/// [`super::document_route`]s).
pub(super) fn run_of<'a>(
    request: &'a DispatchRequest,
    forward: &'a dyn MetadataForward,
) -> Result<Run<'a>, Stop> {
    // the chain is exactly [tenant, namespace] (records.read's and records.commit's ROUTE origin)
    let Some((tenant, Some(namespace))) = limits::target_of(&request.target_chain, true) else {
        return Err(Stop::Code(err::ERR_MALFORMED_MESSAGE));
    };
    // SEAM-14 INV-AUZ-17: (the XO's tenancy ruling) a super administrator's rows: the agent sends them for a system
    // principal storage allowed only; a tenant-home principal is refused here too, concealed on another's tenant
    let home = request
        .principal
        .as_ref()
        .map_or(&[][..], |p| p.home_tenant_id.as_slice());
    if request.principal.is_none() {
        return Err(Stop::Code(err::ERR_MALFORMED_MESSAGE));
    }
    if !home.is_empty() {
        return Err(Stop::Code(if home == tenant.as_slice() {
            auz::AUZ_DENIED
        } else {
            err::ERR_CONCEALED_NOT_FOUND
        }));
    }
    Ok(Run {
        request,
        forward,
        tenant,
        namespace,
    })
}

/// The path's `{invoice_id}` (field 6): an ID that does not parse is the concealed not-found.
fn invoice_param(request: &DispatchRequest) -> Result<[u8; 16], Stop> {
    match request.path_params.as_slice() {
        [p] if p.name == PARAM_INVOICE_ID => InvoiceId::parse_text(&p.value)
            .map(|i| *i.as_bytes())
            .map_err(|_| Stop::Code(err::ERR_CONCEALED_NOT_FOUND)),
        _ => Err(Stop::Code(err::ERR_MALFORMED_MESSAGE)),
    }
}

fn create(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let request = run.request;
    let body: DraftBody = serde_json::from_slice(&request.body)
        .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    // SEAM-03 INV-MD-02: the agent built the chain from this body's namespace; any other is a host defect
    let ns = NamespaceId::parse_text(&body.namespace_id)
        .map_err(|_| Stop::Code(mgt::MGT_FIELD_INVALID))?;
    if *ns.as_bytes() != run.namespace {
        return Err(Stop::Code(err::ERR_MALFORMED_MESSAGE));
    }
    let invalid = || Stop::Code(mgt::MGT_FIELD_INVALID);
    let (p0, p1) = (
        decimal_ms(&body.period_start_ms).ok_or_else(invalid)?,
        decimal_ms(&body.period_end_ms).ok_or_else(invalid)?,
    );
    let aligned = |t: i64| t.rem_euclid(LEDGER_INTERVAL_MS) == 0;
    if !(p0 < p1 && aligned(p0) && aligned(p1) && (p1 - p0) / LEDGER_INTERVAL_MS <= MAX_INTERVALS) {
        return Err(invalid());
    }
    // SEAM-02 INV-DM-32: the one InvoiceId the agent's kernel lent this dispatch; CP-023 never mints
    let lent = request
        .lent_one(u32::from(<InvoiceKind as IdKind>::KIND_CODE))
        .and_then(|b| InvoiceId::from_bytes(b).ok())
        .ok_or_else(|| {
            tracing::error!("cp-023: invoice draft: the dispatch lent no InvoiceId; refused");
            Stop::Code(err::ERR_INTERNAL)
        })?;
    let tenant =
        TenantId::from_bytes(run.tenant).map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let period = BillingPeriod {
        start_ms: p0,
        end_ms: p1,
    };
    // (S4.20 P4b2) a fresh draft has no adjustment yet: an adjustment targets a stored draft (its lent ID is new)
    let inputs = run.draft_inputs_with(lent, period, &[])?;
    let invoice = model::invoice::draft(&tenant, &inputs).map_err(model_stop)?;
    // (S4.20 P4b1) a draft whose finalization would need more pages than one commit holds is refused now, nothing
    // written: the finalize writes exactly these pages from the same inputs
    let pages = pages_of(&invoice, &inputs.rating.usage, &run.tenant).map_err(broken)?;
    if u32::try_from(pages.len()).map_or(true, |n| n > MAX_INPUT_PAGES) {
        tracing::warn!(
            provider = "cp-023",
            pages = pages.len(),
            lines = invoice.line_count,
            "invoice route: the draft's input pages exceed one finalize commit; refused, nothing written"
        );
        return Err(Stop::Code(err::ERR_LIMIT_EXCEEDED));
    }
    let a = run.commit(vec![run.invoice_write(
        &invoice,
        WriteKind::Insert,
        None,
    )?])?;
    let audit_ref = audit_bytes(&a)?;
    // SEAM-20 INV-ERR-24: a same-key replay answers the invoice the first commit wrote, read back
    let stored = match replayed_id(&a)? {
        Some(first) => run
            .invoice(&first)?
            .0
            .ok_or_else(|| broken("a replayed invoice not found"))?,
        None => Stored {
            invoice: stored_form(&invoice),
            revision: 1,
        },
    };
    tracing::info!(
        provider = "cp-023",
        replayed = a.replayed_resource.is_some(),
        revision = stored.invoice.revision,
        "invoice route: drafted"
    );
    answered(run, &stored, 201, audit_ref)
}

/// (S4.20 P4b1) The get's `page` query word (field 7): absent is 0; any other word, a repeat, or a value that is not a
/// canonical decimal below 100 is `MGT_FIELD_INVALID` (the agent checked the same).
fn page_param(request: &DispatchRequest) -> Result<u32, Stop> {
    let invalid = || Stop::Code(mgt::MGT_FIELD_INVALID);
    match request.query.as_slice() {
        [] => Ok(0),
        [q] if q.name == QUERY_PAGE => {
            let v = &q.value;
            let canonical = (1..=2).contains(&v.len())
                && v.bytes().all(|c| c.is_ascii_digit())
                && (v == "0" || !v.starts_with('0'));
            if canonical {
                v.parse().map_err(|_| invalid())
            } else {
                Err(invalid())
            }
        }
        _ => Err(invalid()),
    }
}

/// (S4.20 P4b1) A finalized invoice's ETag: its revision folded with the count of its documents (credit notes and
/// payment records, the bounded scan), `revision + documents × 2^32`, so the ETag moves whenever `amount_due` or
/// `payment_status` can (a document is insert-only, so the count only grows). The agent renders it `"r<n>"`; a draft's
/// ETag stays its revision, which is what a finalize's `If-Match` names.
///
/// # Errors
/// A revision at or past 2^32 (no invoice reaches it: +1 per draft action) fails the read rather than fold ambiguously.
fn folded_etag(revision: u64, documents: usize) -> Result<u64, Stop> {
    let n = u64::try_from(documents).map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    if revision >= 1 << 32 {
        return Err(broken("an invoice revision past the ETag fold"));
    }
    n.checked_mul(1 << 32)
        .and_then(|d| d.checked_add(revision))
        .ok_or_else(|| broken("an ETag fold overflow"))
}

fn get(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let id = invoice_param(run.request)?;
    let page = page_param(run.request)?;
    let (stored, _) = run.invoice(&id)?;
    let stored = stored.ok_or(Stop::Code(err::ERR_CONCEALED_NOT_FOUND))?;
    let finalized = stored.invoice.state == InvoiceState::Finalized;
    // (S4.20 P4b1) page n >= 1 is input page n - 1 of a finalized invoice; past its pages (or on a draft) the field
    let input_pages = stored
        .invoice
        .finalization
        .as_ref()
        .map_or(0, |f| f.input_pages);
    if page > 0 && (!finalized || page > input_pages) {
        return Err(Stop::Code(mgt::MGT_FIELD_INVALID));
    }
    let mut v = view(&stored.invoice, &run.namespace)?;
    if page > 0 {
        let p = run.page(&id, page - 1)?;
        let lines = page_lines(&p, stored.invoice.currency).map_err(broken)?;
        v.lines = lines.iter().map(line_view).collect();
        v.page = Some(page.to_string());
        v.first_line = Some(p.first_line.to_string());
    }
    if !finalized {
        return Ok(DispatchResponse {
            status: 200,
            body: serde_json::to_vec(&v).map_err(|_| Stop::Code(err::ERR_INTERNAL))?,
            etag_revision: Some(stored.invoice.revision),
            audit_ref: Vec::new(),
        });
    }
    // SEAM-25 INV-BIL-14: (S4.20 P4a) a finalized invoice's amount due and payment status, derived on this read from
    // its credit notes and payment records (the bounded scan), never stored; a draft shows neither
    let (due, status, documents) = super::document_route::settlement_of(run, &stored.invoice)?;
    v.amount_due = Some(due);
    v.payment_status = Some(status);
    Ok(DispatchResponse {
        status: 200,
        body: serde_json::to_vec(&v).map_err(|_| Stop::Code(err::ERR_INTERNAL))?,
        etag_revision: Some(folded_etag(stored.invoice.revision, documents)?),
        audit_ref: Vec::new(),
    })
}

fn finalize(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let request = run.request;
    let _: FinalizeBody = serde_json::from_slice(&request.body)
        .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let id = invoice_param(request)?;
    let if_match = request
        .if_match
        .ok_or(Stop::Code(err::ERR_PRECONDITION_REQUIRED))?;
    let fingerprint = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
        .ok_or(Stop::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED))?;
    // the FinalizationRecord's key: the SEAM-20 key fingerprint's hex (CP-023 never sees the Idempotency-Key)
    let key = hex(&fingerprint);
    let actor = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .map(|p| p.principal)
        .ok_or(Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let operation = <[u8; 16]>::try_from(request.request_id.as_slice())
        .ok()
        .and_then(|b| OperationId::from_bytes(b).ok())
        .ok_or(Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let tenant =
        TenantId::from_bytes(run.tenant).map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let mut last = None;
    for attempt in 1..=MAX_FINALIZE_ATTEMPTS {
        let (stored, read_time) = run.invoice(&id)?;
        let stored = stored.ok_or(Stop::Code(err::ERR_CONCEALED_NOT_FOUND))?;
        if stored.invoice.state == InvoiceState::Finalized {
            return finalized_again(run, &stored, &key);
        }
        // (S4.20 P4b1) a discarded invoice is never finalizable, before anything else is read
        if stored.invoice.state != InvoiceState::Draft {
            return Err(model_stop(InvoiceError::NotDraft(stored.invoice.state)));
        }
        let (counter, counter_revision) = run.counter()?;
        let inputs = run.draft_inputs(stored.invoice.id, stored.invoice.period)?;
        let digest = model::invoice::inputs_digest(&inputs);
        let candidate = whole_draft(&tenant, &stored.invoice, &inputs, &digest)?;
        let (now_ms, time_quality, development) = time_of(read_time.as_ref());
        let req = FinalizeRequest {
            idempotency_key: key.clone(),
            if_match,
            actor,
            operation,
            now_ms,
            time_quality,
            mode: if development && request.development_epoch != 0 {
                Mode::Development
            } else {
                Mode::Production
            },
        };
        let mut fin = model::invoice::finalize(&tenant, &candidate, &counter, &req, &digest)
            .map_err(model_stop)?;
        // SEAM-25 OD-BIL-10: the counter the number was taken from is the one compare-and-set below
        let next = fin.commit(&counter).map_err(model_stop)?;
        // SEAM-25 INV-BIL-08: (S4.20 P4b1) the immutable calculation inputs as insert-only pages in this commit: the
        // lines past the inline ones, the per-meter roll-ups and the interval row digests
        let pages = pages_of(&fin.invoice, &inputs.rating.usage, &run.tenant).map_err(broken)?;
        let n_pages = u32::try_from(pages.len())
            .ok()
            .filter(|n| *n <= MAX_INPUT_PAGES)
            .ok_or(Stop::Code(err::ERR_LIMIT_EXCEEDED))?;
        if let Some(f) = fin.invoice.finalization.as_mut() {
            f.input_pages = n_pages;
        }
        let mut writes = vec![
            run.invoice_write(&fin.invoice, WriteKind::Replace, Some(stored.revision))?,
            run.counter_write(&next, counter_revision)?,
        ];
        writes.extend(run.page_writes(&pages)?);
        match run.commit(writes) {
            Ok(a) => {
                let audit_ref = audit_bytes(&a)?;
                let out = match replayed_id(&a)? {
                    Some(first) => run
                        .invoice(&first)?
                        .0
                        .ok_or_else(|| broken("a replayed invoice not found"))?,
                    None => Stored {
                        revision: stored.revision.saturating_add(1),
                        invoice: stored_form(&fin.invoice),
                    },
                };
                tracing::info!(
                    provider = "cp-023",
                    attempt,
                    pages = n_pages,
                    number = out.invoice.number().unwrap_or(""),
                    "invoice route: finalized"
                );
                return answered(run, &out, 200, audit_ref);
            }
            // SEAM-25 OD-BIL-10: a lost race wrote nothing and consumed no number: read again and retry
            Err(Stop::Answer(r)) if conflict(&r) => {
                tracing::info!(
                    provider = "cp-023",
                    attempt,
                    "invoice route: the finalize lost a race (MD_CONFLICT); retrying"
                );
                last = Some(r);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.map_or(Stop::Code(md_conflict()), Stop::Answer))
}

/// (S4.20 P4b1) The draft `stored` as finalize checks it, from the inputs read now (`digest` their digest): its
/// watermark's intervals are the ones read now (the stored row keeps none; the model re-checks precondition 3 on them).
/// When the inputs are the draft's, the draft is rated again from them, which gives every line (the row holds the
/// inline ones): rating is pure, so its stored form must be the stored draft's, or the row is broken. When they moved,
/// the stored draft is answered as it is and the model refuses it (precondition 7, after 2-6).
fn whole_draft(
    tenant: &TenantId,
    stored: &Invoice,
    inputs: &DraftInputs,
    digest: &[u8; 32],
) -> Result<Invoice, Stop> {
    let mut out = stored.clone();
    for n in &mut out.watermark.namespaces {
        let mut iv: Vec<IntervalRef> = inputs
            .intervals
            .iter()
            .filter(|i| i.namespace == n.namespace)
            .copied()
            .collect();
        iv.sort_by_key(|i| i.start_ms);
        n.intervals = iv;
    }
    if *digest != stored.draft_inputs_digest {
        return Ok(out);
    }
    let mut rerated = model::invoice::draft(tenant, inputs).map_err(model_stop)?;
    rerated.revision = stored.revision;
    if stored_form(&rerated) != stored_form(stored) {
        tracing::error!(
            provider = "cp-023",
            stored_lines = stored.line_count,
            rated_lines = rerated.line_count,
            "cp-023: invoice route: a draft its own inputs do not rate to; refused"
        );
        return Err(broken("a draft its own inputs do not rate to"));
    }
    Ok(rerated)
}

/// The discard body: exactly `{}`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DiscardBody {}

/// (S4.20 P4b1) `POST …/invoices/{invoice_id}/discard` (200): a draft, at its `If-Match` revision, becomes Discarded
/// (§3.17, drafts only), compare-and-set in one commit storage audits (`bil.invoice.discarded`). A finalized invoice is
/// `BIL_INVOICE_FINALIZED`; a discarded one is a replay under its own key (storage's stored outcome, answered with the
/// original `AuditRef`), else `ERR_FAILED_PREREQUISITE`. A discarded invoice is never finalized, credited or paid.
fn discard(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let request = run.request;
    let _: DiscardBody = serde_json::from_slice(&request.body)
        .map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let id = invoice_param(request)?;
    let if_match = request
        .if_match
        .ok_or(Stop::Code(err::ERR_PRECONDITION_REQUIRED))?;
    request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
        .ok_or(Stop::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED))?;
    let tenant =
        TenantId::from_bytes(run.tenant).map_err(|_| Stop::Code(err::ERR_MALFORMED_MESSAGE))?;
    let (stored, _) = run.invoice(&id)?;
    let stored = stored.ok_or(Stop::Code(err::ERR_CONCEALED_NOT_FOUND))?;
    match stored.invoice.state {
        // SEAM-25 INV-BIL-08: a finalized invoice is never changed
        InvoiceState::Finalized => return Err(model_stop(InvoiceError::Finalized)),
        InvoiceState::Discarded => return discarded_again(run, &stored),
        _ => {}
    }
    if if_match != stored.invoice.revision {
        return Err(model_stop(InvoiceError::RevisionConflict));
    }
    let out = model::invoice::discard(&tenant, &stored.invoice).map_err(model_stop)?;
    let a = run.commit(vec![run.invoice_write(
        &out,
        WriteKind::Replace,
        Some(stored.revision),
    )?])?;
    let audit_ref = audit_bytes(&a)?;
    let answer = match replayed_id(&a)? {
        Some(first) => run
            .invoice(&first)?
            .0
            .ok_or_else(|| broken("a replayed invoice not found"))?,
        None => Stored {
            revision: stored.revision.saturating_add(1),
            invoice: stored_form(&out),
        },
    };
    tracing::info!(
        provider = "cp-023",
        revision = answer.invoice.revision,
        "invoice route: discarded"
    );
    answered(run, &answer, 200, audit_ref)
}

/// A discard of an invoice already discarded: storage's stored outcome under this actor's key (the replay probe, a
/// commit of no writes), else `ERR_FAILED_PREREQUISITE`.
fn discarded_again(run: &Run<'_>, stored: &Stored) -> Result<DispatchResponse, Stop> {
    let a = run.commit(Vec::new())?;
    match replayed_id(&a)? {
        Some(first) if first == *stored.invoice.id.as_bytes() => {
            answered(run, stored, 200, audit_bytes(&a)?)
        }
        _ => Err(model_stop(InvoiceError::NotDraft(InvoiceState::Discarded))),
    }
}

pub(super) fn md_conflict() -> ErrorCode {
    nv_stx_errors::md::MD_CONFLICT
}

/// A finalize of an invoice already finalized (module docs, "Finalize"): under another key `BIL_INVOICE_FINALIZED`;
/// under its own, storage's stored outcome for this actor and key, or the same refusal when it holds none.
fn finalized_again(run: &Run<'_>, stored: &Stored, key: &str) -> Result<DispatchResponse, Stop> {
    let refused = || model_stop(InvoiceError::Finalized);
    let own = stored
        .invoice
        .finalization
        .as_ref()
        .is_some_and(|f| f.idempotency_key == key);
    if !own {
        return Err(refused());
    }
    // the replay probe: a commit of no writes reads the actor's record under the key (ERR_IDEMPOTENCY_KEY_REUSED for
    // another binding), and writes nothing
    let a = run.commit(Vec::new())?;
    match replayed_id(&a)? {
        Some(first) if first == *stored.invoice.id.as_bytes() => {
            answered(run, stored, 200, audit_bytes(&a)?)
        }
        _ => Err(refused()),
    }
}

/// Storage's trusted time of a read, `(unix ms, quality, development)`; none, or one that does not decode, is
/// unqualified (the model refuses it: precondition 5).
fn time_of(t: Option<&ConsumerReadTime>) -> (i64, TimeQuality, bool) {
    let decoded = t.and_then(|t| {
        let bytes = unhex(&t.qualified_now)?;
        // SEAM-06 INV-LK-51: decoded only through ReadTime::from_wire, every rule re-checked
        ReadTime::from_wire(&bytes, t.quality, t.development).ok()
    });
    match decoded {
        Some(rt) => (rt.now().lower().as_millis(), rt.quality(), rt.development()),
        None => (0, TimeQuality::Unqualified, false),
    }
}

#[cfg(test)]
mod tests;
