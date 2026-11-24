//! Invoices (SEAM-25 §3.17, §3.18): a draft rated from closed intervals with a pinned rate version, and its one
//! immutable finalization with a gap-free number (S4.20 P3 part 1, the pure model).
//!
//! Pure: no I/O, store, clock, randomness, environment, hash-map iteration or floating point (INV-BIL-07). The caller
//! reads every input (interval status rows, gaps, rate versions, the number counter, trusted time) and commits the
//! result; the record binding (families `0x1C` Invoice and `0x1F` BillingSystem kind 1) and the route arrive later.
//!
//! - [`draft`] and [`recalculate`] rate through [`rate`] and refuse an open or missing interval
//!   (`BIL_INTERVAL_NOT_CLOSED`); (S4.20 P4b2) a gap is recorded in the watermark and refused only at finalization
//!   until an Estimate or AcceptGap adjustment covers it (`BIL_UNRESOLVED_GAP`, precondition 4).
//! - [`finalize`] takes a draft only and checks §3.17 preconditions 2-7 in order (1, the action
//!   [`FINALIZE_ACTION`], is the route's); it assigns the next number of the prefix's [`NumberCounter`]
//!   (OD-BIL-10); the store commits it only through [`Finalization::commit`], a compare-and-swap of the counter, so a
//!   concurrent finalize from the same counter value consumes no number and retries to the next.
//! - A finalized invoice is never rewritten: any change is `BIL_INVOICE_FINALIZED`, whose hint names a credit note or
//!   a next-period adjustment (§3.18); a same-key replay returns the finalized invoice unchanged.
//! - Every entry point takes the caller's tenant scope first; another tenant's invoice is concealed as not found
//!   (INV-BIL-17), before any state is looked at.
//!
//! Differences from the seam's §3.17 sketch, to be closed by the record binding or the daily docs PR: a rating run
//! gives at most [`MAX_LINES`] lines, all held by the model; (S4.20 P4b1) the stored `0x1C` row holds the first
//! [`MAX_INLINE_LINES`] and [`Invoice::line_count`], the rest in the finalization's `InvoiceInputPage` pages
//! ([`FinalizationRecord::input_pages`], written by the route); the watermark holds the interval status rows' digests
//! and the covered gaps, not the intake positions; the finalization record carries no output digest or audit reference
//! yet; the inputs digest is [`inputs_digest`]'s canonical bytes.

use std::collections::BTreeMap;

use nv_stx_billing::{BilError, Currency, Money, RatingEngineVersion};
use nv_stx_locks::time::TimeQuality;
use nv_stx_types::id::{
    AdjustmentId, BillingAccountId, GapRecordId, InvoiceId, NamespaceId, OperationId, PrincipalId,
    RatePlanVersionId, TenantId,
};

use crate::billing::model::pricing::RateVersionState;
use crate::billing::model::rating::interface::{
    AdjustmentInput, BillingPeriod, IntervalState, InvoiceLine,
};
use crate::billing::model::rating::{RatingError, RatingInputs, rate};

/// The action finalization needs (§3.17 precondition 1, §3.25; checked by the route, not here).
pub const FINALIZE_ACTION: &str = "mgmt:tenants.billing.invoices.finalize";
/// Lines an invoice's stored row holds inline (§3.17 `LinesRef`); (S4.20 P4b1) the rest are in its `InvoiceInputPage`
/// pages.
pub const MAX_INLINE_LINES: usize = 256;
/// (S4.20 P4b1) Most lines one invoice has, inline and paged (`nv_stx_billing::records::MAX_TOTAL_INVOICE_LINES`).
pub const MAX_LINES: usize = 4096;
/// Longest accepted `Idempotency-Key`, in bytes.
pub const MAX_IDEMPOTENCY_KEY_LEN: usize = 255;
/// What a finalized invoice's refusal tells the caller (§3.18).
pub const FINALIZED_HINT: &str = "a finalized invoice is never changed; correct it with a credit note or a next-period adjustment";

/// An invoice's lifecycle state (§3.17).
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceState {
    Draft = 1,
    /// Transient inside the finalization transaction; never seen by this model's callers.
    Finalizing = 2,
    Finalized = 3,
    Discarded = 4,
}

/// Development labels (§3.17 `InvoiceLabels`, §9): set at draft from the intervals rated, never cleared.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvoiceLabels {
    /// An interval closed on the development test clock.
    pub development_clock: bool,
    /// A development-run (development `LEDGER_INTERVAL_MS`) interval.
    pub development_interval: bool,
}

impl InvoiceLabels {
    /// Whether the invoice is development-labelled (finalizes only in development mode, precondition 5).
    #[must_use]
    pub const fn is_development(self) -> bool {
        self.development_clock || self.development_interval
    }
}

/// Where finalization runs: development mode enabled on every participating card, or not (precondition 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    Production,
    Development,
}

/// One namespace interval's `IntervalStatus` row as read for the draft (§3.12.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IntervalRef {
    pub namespace: NamespaceId,
    pub start_ms: i64,
    pub end_ms: i64,
    pub state: IntervalState,
    /// The SEAM-06 quality of the closure's read time; `None` = no read time.
    pub time_quality: Option<TimeQuality>,
    pub development_clock: bool,
    pub development_interval: bool,
    /// SHA-256 of the stored status row's bytes (its revision, for precondition 7).
    pub status_digest: [u8; 32],
}

/// A gap overlapping the period and the `Estimate` or `AcceptGap` adjustment covering it, if any (§3.18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GapRef {
    pub id: GapRecordId,
    pub namespace: NamespaceId,
    pub covered_by: Option<AdjustmentId>,
}

/// One namespace's part of the watermark: its period intervals (ascending, contiguous) and covered gaps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NamespaceWatermark {
    pub namespace: NamespaceId,
    pub intervals: Vec<IntervalRef>,
    /// SHA-256 over the intervals' canonical bytes.
    pub intervals_digest: [u8; 32],
    /// Sorted by gap ID; each covered.
    pub gaps: Vec<GapRef>,
}

/// What the invoice was rated from (§3.17 `MeteringWatermark`), sorted by namespace ID.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MeteringWatermark {
    pub period_end_ms: i64,
    pub namespaces: Vec<NamespaceWatermark>,
}

/// A rate version the invoice was rated with, its state at draft and its recorded digest (precondition 6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RateVersionPin {
    pub id: RatePlanVersionId,
    pub state: RateVersionState,
    pub digest: [u8; 32],
}

/// An invoice number prefix: 1 to 16 characters `A-Z` and `0-9`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct InvoicePrefix(String);

impl InvoicePrefix {
    /// `None` when `s` is not 1 to 16 characters `A-Z0-9`.
    #[must_use]
    pub fn new(s: &str) -> Option<InvoicePrefix> {
        let ok = (1..=16).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit());
        ok.then(|| InvoicePrefix(s.to_owned()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// The `BillingSystem` kind 1 number counter of one prefix (§3.17, OD-BIL-10): the last sequence number assigned.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumberCounter {
    prefix: InvoicePrefix,
    last: u64,
}

impl NumberCounter {
    /// A prefix's counter before its first invoice.
    #[must_use]
    pub const fn new(prefix: InvoicePrefix) -> NumberCounter {
        NumberCounter { prefix, last: 0 }
    }

    /// A counter as stored.
    #[must_use]
    pub const fn from_parts(prefix: InvoicePrefix, last: u64) -> NumberCounter {
        NumberCounter { prefix, last }
    }

    #[must_use]
    pub const fn prefix(&self) -> &InvoicePrefix {
        &self.prefix
    }

    /// The last sequence number assigned; 0 before the first.
    #[must_use]
    pub const fn last(&self) -> u64 {
        self.last
    }
}

/// Written once, inline, by the finalization transaction (§3.17 `FinalizationRecord`; INV-BIL-08).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizationRecord {
    pub prefix: InvoicePrefix,
    pub seq: u64,
    /// `<prefix>-<yyyy>-<seq:06>`, the year of `finalized_at_ms` in UTC.
    pub number: String,
    pub finalized_at_ms: i64,
    pub time_quality: TimeQuality,
    /// The inputs digest finalized (equal to the draft's, precondition 7).
    pub inputs_digest: [u8; 32],
    pub idempotency_key: String,
    pub actor: PrincipalId,
    pub operation: OperationId,
    /// (S4.20 P4b1) The `InvoiceInputPage` pages the finalization commit wrote (`0..input_pages`); 0 from [`finalize`],
    /// set by the route that builds the pages.
    pub input_pages: u32,
}

/// An invoice (§3.17). Lines, totals and the watermark come from one rating run; `finalization` is set once.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Invoice {
    pub id: InvoiceId,
    pub tenant: TenantId,
    pub account: BillingAccountId,
    pub period: BillingPeriod,
    pub state: InvoiceState,
    /// 1 at draft; +1 per recalculation, discard and finalization (the `If-Match` value).
    pub revision: u64,
    pub currency: Currency,
    pub engine: RatingEngineVersion,
    /// Sorted by ID, one per version.
    pub rate_versions: Vec<RateVersionPin>,
    /// In §3.16.3 order: every line after a rating run (at most [`MAX_LINES`]); the first [`MAX_INLINE_LINES`] only
    /// when read back from a stored row (S4.20 P4b1).
    pub lines: Vec<InvoiceLine>,
    /// (S4.20 P4b1) How many lines the invoice has, inline and paged (`lines.len()` after a rating run).
    pub line_count: u32,
    pub subtotal: Money,
    pub adjustments_total: Money,
    pub total: Money,
    pub draft_inputs_digest: [u8; 32],
    pub watermark: MeteringWatermark,
    pub labels: InvoiceLabels,
    pub finalization: Option<FinalizationRecord>,
}

impl Invoice {
    /// The invoice number, once finalized.
    #[must_use]
    pub fn number(&self) -> Option<&str> {
        self.finalization.as_ref().map(|f| f.number.as_str())
    }
}

/// Everything a draft reads; nothing else.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DraftInputs {
    /// Lent by the host's kernel (CP-023 never mints, INV-DM-32).
    pub invoice: InvoiceId,
    /// The billing account's tenant.
    pub tenant: TenantId,
    pub rating: RatingInputs,
    /// Every interval of every namespace of the tenant in the period (precondition 3).
    pub intervals: Vec<IntervalRef>,
    /// Every gap overlapping the period (precondition 4).
    pub gaps: Vec<GapRef>,
}

/// A finalize request's caller-supplied part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FinalizeRequest {
    pub idempotency_key: String,
    /// `If-Match`: the draft revision the caller read.
    pub if_match: u64,
    pub actor: PrincipalId,
    pub operation: OperationId,
    /// Trusted time now and its SEAM-06 quality (recorded, informational).
    pub now_ms: i64,
    pub time_quality: TimeQuality,
    pub mode: Mode,
}

/// A finalize result: the invoice to write, the counter read and the counter to write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finalization {
    pub invoice: Invoice,
    /// The counter value the number was taken from.
    pub read: NumberCounter,
    /// The counter after this finalization (equal to `read` on a replay).
    pub counter: NumberCounter,
    /// A same-key replay of a finalized invoice: nothing to write.
    pub replay: bool,
}

impl Finalization {
    /// The counter's compare-and-swap in the finalization transaction (OD-BIL-10: read and incremented there): the
    /// stored counter must still be the one the number was taken from, so a lost race consumes no number.
    ///
    /// # Errors
    /// [`InvoiceError::CounterConflict`] when `stored` moved since the read; nothing is written and the caller
    /// re-reads the counter and finalizes again.
    pub fn commit(&self, stored: &NumberCounter) -> Result<NumberCounter, InvoiceError> {
        if self.replay {
            return Ok(stored.clone());
        }
        if *stored != self.read {
            return Err(InvoiceError::CounterConflict);
        }
        Ok(self.counter.clone())
    }
}

/// An invoice refusal; [`InvoiceError::code`] is its registry code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InvoiceError {
    /// Another tenant's invoice, or inputs naming another tenant (`ERR_CONCEALED_NOT_FOUND`; INV-BIL-17).
    NotFound,
    /// Any change to a finalized invoice, or a finalize under another key (`BIL_INVOICE_FINALIZED`; INV-BIL-08).
    Finalized,
    /// A draft-only action on a discarded (or finalizing) invoice (`ERR_FAILED_PREREQUISITE`).
    NotDraft(InvoiceState),
    /// No `Idempotency-Key` (`ERR_IDEMPOTENCY_KEY_REQUIRED`, precondition 2).
    IdempotencyKeyRequired,
    /// A key longer than [`MAX_IDEMPOTENCY_KEY_LEN`] or not printable ASCII (`ERR_IDEMPOTENCY_KEY_INVALID`).
    IdempotencyKeyInvalid,
    /// The finalizing key replayed with other inputs (`ERR_IDEMPOTENCY_KEY_REUSED`).
    IdempotencyKeyReused,
    /// `If-Match` is not the draft revision (`ERR_REVISION_CONFLICT`, precondition 2).
    RevisionConflict,
    /// An interval of the period open, closing or missing (`BIL_INTERVAL_NOT_CLOSED`, precondition 3).
    IntervalNotClosed,
    /// A gap no `Estimate` or `AcceptGap` adjustment covers (`BIL_UNRESOLVED_GAP`, precondition 4).
    UnresolvedGap,
    /// Unqualified closure or finalization time, or a development-labelled invoice outside development mode
    /// (`BIL_TIME_UNQUALIFIED`, precondition 5).
    TimeUnqualified,
    /// A rate version neither `Active` nor `Retired`, or without a recorded digest (`BIL_RATE_VERSION_INVALID`,
    /// precondition 6).
    RateVersionInvalid,
    /// The inputs changed since the draft was rated (`BIL_INVOICE_STALE_INPUTS`, precondition 7).
    StaleInputs,
    /// More than [`MAX_LINES`] lines (`ERR_LIMIT_EXCEEDED`).
    TooManyLines,
    /// The number counter moved since it was read (`MD_CONFLICT`, the broker's transaction conflict).
    CounterConflict,
    /// Structurally invalid inputs: overlapping intervals, another invoice's inputs (`BIL_RATE_VERSION_INVALID`, the
    /// "rating inputs failed validation" code).
    InvalidInputs(&'static str),
    /// The rating run's refusal.
    Rating(RatingError),
    /// A money or counter overflow.
    Bil(BilError),
}

impl InvoiceError {
    /// The SEAM-20 registry code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::NotFound => "ERR_CONCEALED_NOT_FOUND",
            Self::Finalized => "BIL_INVOICE_FINALIZED",
            Self::NotDraft(_) => "ERR_FAILED_PREREQUISITE",
            Self::IdempotencyKeyRequired => "ERR_IDEMPOTENCY_KEY_REQUIRED",
            Self::IdempotencyKeyInvalid => "ERR_IDEMPOTENCY_KEY_INVALID",
            Self::IdempotencyKeyReused => "ERR_IDEMPOTENCY_KEY_REUSED",
            Self::RevisionConflict => "ERR_REVISION_CONFLICT",
            Self::IntervalNotClosed => "BIL_INTERVAL_NOT_CLOSED",
            Self::UnresolvedGap => "BIL_UNRESOLVED_GAP",
            Self::TimeUnqualified => "BIL_TIME_UNQUALIFIED",
            Self::RateVersionInvalid | Self::InvalidInputs(_) => "BIL_RATE_VERSION_INVALID",
            Self::StaleInputs => "BIL_INVOICE_STALE_INPUTS",
            Self::TooManyLines => "ERR_LIMIT_EXCEEDED",
            Self::CounterConflict => "MD_CONFLICT",
            Self::Rating(e) => e.code(),
            Self::Bil(e) => e.code(),
        }
    }

    /// What to do instead, where the refusal has a fixed answer.
    #[must_use]
    pub const fn hint(self) -> Option<&'static str> {
        match self {
            Self::Finalized => Some(FINALIZED_HINT),
            _ => None,
        }
    }
}

impl From<RatingError> for InvoiceError {
    fn from(e: RatingError) -> Self {
        Self::Rating(e)
    }
}

impl From<BilError> for InvoiceError {
    fn from(e: BilError) -> Self {
        Self::Bil(e)
    }
}

/// Reads an invoice in `scope`.
///
/// # Errors
/// [`InvoiceError::NotFound`] for another tenant's invoice.
pub fn get<'a>(scope: &TenantId, invoice: &'a Invoice) -> Result<&'a Invoice, InvoiceError> {
    // SEAM-25 INV-BIL-17: a foreign invoice behaves as not found, before its state is looked at
    if invoice.tenant == *scope {
        Ok(invoice)
    } else {
        Err(InvoiceError::NotFound)
    }
}

/// A new draft (revision 1) rated from `inputs` (§3.17 `POST invoices`).
///
/// # Errors
/// [`InvoiceError`]: `NotFound` for inputs of another tenant; `IntervalNotClosed`, `UnresolvedGap`; the rating run's
/// refusal; `TooManyLines`.
pub fn draft(scope: &TenantId, inputs: &DraftInputs) -> Result<Invoice, InvoiceError> {
    if inputs.tenant != *scope {
        return Err(InvoiceError::NotFound);
    }
    rated(inputs, 1)
}

/// The draft recalculated from `inputs` (§3.17 `recalculate`): the same invoice, revision + 1.
///
/// # Errors
/// As [`draft`]; `Finalized` (with [`FINALIZED_HINT`]) for a finalized invoice, `NotDraft` for a discarded one,
/// `InvalidInputs` for inputs of another invoice.
pub fn recalculate(
    scope: &TenantId,
    invoice: &Invoice,
    inputs: &DraftInputs,
) -> Result<Invoice, InvoiceError> {
    let invoice = mutable(scope, invoice)?;
    if inputs.tenant != invoice.tenant {
        return Err(InvoiceError::NotFound);
    }
    if inputs.invoice != invoice.id {
        return Err(InvoiceError::InvalidInputs(
            "the inputs are another invoice's",
        ));
    }
    let revision = next_revision(invoice.revision)?;
    rated(inputs, revision)
}

/// The draft recalculated with `adjustment` appended to its inputs (§3.18, target `DraftInvoice`).
///
/// # Errors
/// As [`recalculate`]: a finalized invoice is `Finalized`, whose hint points to a credit note or a next-period
/// adjustment.
pub fn adjust(
    scope: &TenantId,
    invoice: &Invoice,
    inputs: &DraftInputs,
    adjustment: AdjustmentInput,
) -> Result<Invoice, InvoiceError> {
    mutable(scope, invoice)?;
    let mut with = inputs.clone();
    with.rating.adjustments.push(adjustment);
    recalculate(scope, invoice, &with)
}

/// The draft discarded (§3.17, drafts only).
///
/// # Errors
/// `NotFound`, `Finalized`, `NotDraft`.
pub fn discard(scope: &TenantId, invoice: &Invoice) -> Result<Invoice, InvoiceError> {
    let invoice = mutable(scope, invoice)?;
    let mut out = invoice.clone();
    out.state = InvoiceState::Discarded;
    out.revision = next_revision(invoice.revision)?;
    Ok(out)
}

/// Finalizes a draft (§3.17): checks preconditions 2-7 in order, then assigns `counter`'s next number. The caller
/// writes the result only through [`Finalization::commit`] in the same transaction.
///
/// A finalized invoice whose record carries `request.idempotency_key` and `current_inputs_digest` is a replay and
/// comes back unchanged with the counter untouched.
///
/// # Errors
/// [`InvoiceError`]: `NotFound`; `Finalized` (another key on a finalized invoice), `IdempotencyKeyReused` (its key
/// with other inputs); `NotDraft`; preconditions 2-7 (`IdempotencyKeyRequired`/`Invalid`, `RevisionConflict`,
/// `IntervalNotClosed`, `UnresolvedGap`, `TimeUnqualified`, `RateVersionInvalid`, `StaleInputs`); `Bil` on counter
/// overflow. A refusal assigns no number.
pub fn finalize(
    scope: &TenantId,
    invoice: &Invoice,
    counter: &NumberCounter,
    request: &FinalizeRequest,
    current_inputs_digest: &[u8; 32],
) -> Result<Finalization, InvoiceError> {
    let invoice = get(scope, invoice)?;
    match invoice.state {
        InvoiceState::Draft => {}
        InvoiceState::Finalized => {
            // SEAM-25 INV-BIL-08: a finalized invoice is never rewritten; the same key and inputs replay it
            let Some(f) = invoice.finalization.as_ref() else {
                return Err(InvoiceError::Finalized);
            };
            if f.idempotency_key != request.idempotency_key {
                return Err(InvoiceError::Finalized);
            }
            if f.inputs_digest != *current_inputs_digest {
                return Err(InvoiceError::IdempotencyKeyReused);
            }
            return Ok(Finalization {
                invoice: invoice.clone(),
                read: counter.clone(),
                counter: counter.clone(),
                replay: true,
            });
        }
        s @ (InvoiceState::Finalizing | InvoiceState::Discarded) => {
            return Err(InvoiceError::NotDraft(s));
        }
    }
    // precondition 2: Idempotency-Key and If-Match
    let key = &request.idempotency_key;
    if key.is_empty() {
        return Err(InvoiceError::IdempotencyKeyRequired);
    }
    if key.len() > MAX_IDEMPOTENCY_KEY_LEN || !key.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(InvoiceError::IdempotencyKeyInvalid);
    }
    if request.if_match != invoice.revision {
        return Err(InvoiceError::RevisionConflict);
    }
    // SEAM-25 INV-BIL-09: preconditions 3 and 4, re-checked on the recorded watermark
    check_closed(invoice.period, &invoice.watermark)?;
    check_gaps(invoice.watermark.namespaces.iter().flat_map(|n| &n.gaps))?;
    // precondition 5: qualified time; a development-labelled invoice only in development mode (CT-BIL-42)
    check_time(invoice, request)?;
    // precondition 6: pinned rate versions Active or Retired, with a recorded digest
    if invoice.rate_versions.iter().any(|p| {
        !matches!(
            p.state,
            RateVersionState::Active | RateVersionState::Retired
        ) || p.digest == [0; 32]
    }) {
        return Err(InvoiceError::RateVersionInvalid);
    }
    // precondition 7: the inputs at commit are those rated
    if invoice.draft_inputs_digest != *current_inputs_digest {
        return Err(InvoiceError::StaleInputs);
    }
    // SEAM-25 OD-BIL-10: the next gap-free number of the prefix, taken from the counter read in this transaction
    let seq = counter
        .last
        .checked_add(1)
        .ok_or(BilError::ArithmeticOverflow)?;
    let number = format!(
        "{}-{:04}-{seq:06}",
        counter.prefix.as_str(),
        utc_year(request.now_ms)
    );
    let mut out = invoice.clone();
    out.state = InvoiceState::Finalized;
    out.revision = next_revision(invoice.revision)?;
    out.finalization = Some(FinalizationRecord {
        prefix: counter.prefix.clone(),
        seq,
        number,
        finalized_at_ms: request.now_ms,
        time_quality: request.time_quality,
        inputs_digest: *current_inputs_digest,
        idempotency_key: key.clone(),
        actor: request.actor,
        operation: request.operation,
        input_pages: 0,
    });
    Ok(Finalization {
        invoice: out,
        read: counter.clone(),
        counter: NumberCounter {
            prefix: counter.prefix.clone(),
            last: seq,
        },
        replay: false,
    })
}

/// SHA-256 of the draft inputs' canonical bytes: what precondition 7 compares. Order-independent within each set;
/// a rate version enters by its ID, state and recorded digest, an interval by its status row's digest.
#[must_use]
pub fn inputs_digest(inputs: &DraftInputs) -> [u8; 32] {
    let r = &inputs.rating;
    let mut e = Enc(b"nvstx-bil-invoice-inputs-v1\0".to_vec());
    e.bytes(inputs.invoice.as_bytes());
    e.bytes(inputs.tenant.as_bytes());
    e.bytes(r.account.as_bytes());
    e.str(r.currency.code());
    e.str(r.engine.as_str());
    e.i64(r.period.start_ms);
    e.i64(r.period.end_ms);
    let segments = r.segments.iter().map(|s| {
        let mut x = Enc(Vec::new());
        x.i64(s.start_ms);
        x.i64(s.end_ms);
        x.bytes(s.plan.as_bytes());
        x.bytes(s.rate_version.id.as_bytes());
        x.u8(s.rate_version.state as u8);
        x.bytes(&s.rate_version.digest);
        x.0
    });
    e.list(segments.collect(), false);
    let usage = r.usage.iter().map(|u| {
        let mut x = Enc(Vec::new());
        x.u16(u.meter.0);
        x.i64(u.interval_start_ms);
        x.i128(u.quantity.0);
        x.u8(u.state as u8);
        x.0
    });
    e.list(usage.collect(), true);
    let corrections = r.corrections.iter().map(|c| {
        let mut x = Enc(Vec::new());
        x.bytes(c.id.as_bytes());
        x.u16(c.meter.0);
        x.i64(c.interval_start_ms);
        x.i128(c.delta.0);
        x.0
    });
    e.list(corrections.collect(), true);
    let entitlements = r.entitlements.iter().map(|n| {
        let mut x = Enc(Vec::new());
        x.bytes(n.id.as_bytes());
        x.u16(n.meter.0);
        x.i128(n.included.0);
        x.0
    });
    e.list(entitlements.collect(), true);
    let adjustments = r.adjustments.iter().map(|a| {
        let mut x = Enc(Vec::new());
        x.bytes(a.id.as_bytes());
        x.str(a.amount.currency().code());
        x.i128(a.amount.minor());
        // (S4.20 P4b2) an Estimate's marker byte, appended only for one (every digest without an estimate is unchanged)
        if a.estimate {
            x.u8(1);
        }
        x.0
    });
    e.list(adjustments.collect(), true);
    e.list(inputs.intervals.iter().map(interval_bytes).collect(), true);
    let gaps = inputs.gaps.iter().map(|g| {
        let mut x = Enc(Vec::new());
        x.bytes(g.id.as_bytes());
        x.bytes(g.namespace.as_bytes());
        x.bytes(g.covered_by.as_ref().map_or(&[0u8; 16], |a| a.as_bytes()));
        x.0
    });
    e.list(gaps.collect(), true);
    sha256(&e.0)
}

/// Rates `inputs` into a draft at `revision`.
fn rated(inputs: &DraftInputs, revision: u64) -> Result<Invoice, InvoiceError> {
    let r = &inputs.rating;
    let watermark = watermark(r.period, &inputs.intervals, &inputs.gaps)?;
    // SEAM-25 INV-BIL-09: no draft over an open or missing interval
    check_closed(r.period, &watermark)?;
    // SEAM-25 INV-BIL-09: (S4.20 P4b2) a gap is precondition 4's, a FINALIZATION precondition (§3.17): a draft over a
    // gap is drafted with the gap in its watermark, so an Estimate or AcceptGap adjustment can target it (§3.18, target
    // DraftInvoice), and `finalize` refuses it until every gap is covered. The rows of a ClosedWithGaps interval are
    // then rated as closed rows (the engine's step 1 asks for the gap's coverage, which precondition 4 enforces at
    // finalization); with no gap record at all, a ClosedWithGaps row still refuses the run as before.
    let result = if inputs.gaps.is_empty() {
        rate(r)?
    } else {
        rate(&gaps_recorded(r))?
    };
    // (S4.20 P4b1) the total bound; the route stores the first MAX_INLINE_LINES inline and pages the rest
    let line_count = u32::try_from(result.lines.len())
        .ok()
        .filter(|n| usize::try_from(*n).is_ok_and(|n| n <= MAX_LINES))
        .ok_or(InvoiceError::TooManyLines)?;
    let mut pins: BTreeMap<[u8; 16], RateVersionPin> = BTreeMap::new();
    for s in &r.segments {
        let v = &s.rate_version;
        pins.insert(
            *v.id.as_bytes(),
            RateVersionPin {
                id: v.id,
                state: v.state,
                digest: v.digest,
            },
        );
    }
    let labels = InvoiceLabels {
        development_clock: inputs
            .intervals
            .iter()
            .any(|i| i.development_clock || i.time_quality == Some(TimeQuality::TestClock)),
        development_interval: inputs.intervals.iter().any(|i| i.development_interval),
    };
    Ok(Invoice {
        id: inputs.invoice,
        tenant: inputs.tenant,
        account: r.account,
        period: r.period,
        state: InvoiceState::Draft,
        revision,
        currency: r.currency,
        engine: r.engine,
        rate_versions: pins.into_values().collect(),
        lines: result.lines,
        line_count,
        subtotal: result.subtotal,
        adjustments_total: result.adjustments_total,
        total: result.total,
        draft_inputs_digest: inputs_digest(inputs),
        watermark,
        labels,
        finalization: None,
    })
}

/// (S4.20 P4b2) `r` with its ClosedWithGaps usage rows as closed rows: the rating of a draft whose gaps are recorded in
/// its watermark (precondition 4 holds the finalization until each is covered).
fn gaps_recorded(r: &RatingInputs) -> RatingInputs {
    let mut out = r.clone();
    for u in &mut out.usage {
        if u.state == IntervalState::ClosedWithGaps {
            u.state = IntervalState::Closed;
        }
    }
    out
}

/// The invoice in `scope`, if a draft.
fn mutable<'a>(scope: &TenantId, invoice: &'a Invoice) -> Result<&'a Invoice, InvoiceError> {
    let invoice = get(scope, invoice)?;
    match invoice.state {
        InvoiceState::Draft => Ok(invoice),
        // SEAM-25 INV-BIL-10: a finalized invoice is append-only (INV-BIL-08); corrections are separate records
        InvoiceState::Finalized => Err(InvoiceError::Finalized),
        s => Err(InvoiceError::NotDraft(s)),
    }
}

fn next_revision(r: u64) -> Result<u64, InvoiceError> {
    Ok(r.checked_add(1).ok_or(BilError::ArithmeticOverflow)?)
}

/// The watermark of `intervals` and `gaps`: grouped by namespace, sorted, each namespace's intervals digested.
fn watermark(
    period: BillingPeriod,
    intervals: &[IntervalRef],
    gaps: &[GapRef],
) -> Result<MeteringWatermark, InvoiceError> {
    let mut by_ns: BTreeMap<[u8; 16], (Vec<IntervalRef>, Vec<GapRef>)> = BTreeMap::new();
    for i in intervals {
        if i.start_ms >= i.end_ms {
            return Err(InvoiceError::InvalidInputs("an empty interval"));
        }
        by_ns.entry(*i.namespace.as_bytes()).or_default().0.push(*i);
    }
    for g in gaps {
        by_ns.entry(*g.namespace.as_bytes()).or_default().1.push(*g);
    }
    let mut namespaces = Vec::with_capacity(by_ns.len());
    for (_, (mut iv, mut gs)) in by_ns {
        iv.sort_by_key(|i| i.start_ms);
        gs.sort_by_key(|g| *g.id.as_bytes());
        let mut e = Enc(b"nvstx-bil-invoice-intervals-v1\0".to_vec());
        e.list(iv.iter().map(interval_bytes).collect(), false);
        let namespace = match (iv.first(), gs.first()) {
            (Some(i), _) => i.namespace,
            (None, Some(g)) => g.namespace,
            (None, None) => continue,
        };
        namespaces.push(NamespaceWatermark {
            namespace,
            intervals_digest: sha256(&e.0),
            intervals: iv,
            gaps: gs,
        });
    }
    Ok(MeteringWatermark {
        period_end_ms: period.end_ms,
        namespaces,
    })
}

/// Precondition 3: each namespace's intervals are closed and tile the period exactly. A hole is an interval that
/// never closed; an overlap is malformed input.
fn check_closed(period: BillingPeriod, w: &MeteringWatermark) -> Result<(), InvoiceError> {
    for n in &w.namespaces {
        if n.intervals.is_empty() {
            // a namespace known only from a gap has no closed interval in the period
            return Err(InvoiceError::IntervalNotClosed);
        }
        let mut at = period.start_ms;
        for i in &n.intervals {
            if i.start_ms < at {
                return Err(InvoiceError::InvalidInputs("intervals overlap"));
            }
            if i.start_ms > at
                || !matches!(
                    i.state,
                    IntervalState::Closed | IntervalState::ClosedWithGaps
                )
            {
                return Err(InvoiceError::IntervalNotClosed);
            }
            at = i.end_ms;
        }
        if at < period.end_ms {
            return Err(InvoiceError::IntervalNotClosed);
        }
        if at > period.end_ms {
            return Err(InvoiceError::InvalidInputs(
                "an interval reaches past the period",
            ));
        }
    }
    Ok(())
}

/// Precondition 4: every gap covered by an `Estimate` or `AcceptGap` adjustment.
fn check_gaps<'a>(mut gaps: impl Iterator<Item = &'a GapRef>) -> Result<(), InvoiceError> {
    if gaps.any(|g| g.covered_by.is_none()) {
        Err(InvoiceError::UnresolvedGap)
    } else {
        Ok(())
    }
}

/// Precondition 5.
fn check_time(invoice: &Invoice, request: &FinalizeRequest) -> Result<(), InvoiceError> {
    let development = invoice.labels.is_development();
    // closures used qualified time, or the labelled development test clock
    for i in invoice
        .watermark
        .namespaces
        .iter()
        .flat_map(|n| &n.intervals)
    {
        match i.time_quality {
            Some(TimeQuality::Qualified) => {}
            Some(TimeQuality::TestClock) if development => {}
            _ => return Err(InvoiceError::TimeUnqualified),
        }
    }
    // SEAM-25 INV-BIL-33: a development-labelled invoice is never finalized as production (CT-BIL-42)
    if development && request.mode != Mode::Development {
        return Err(InvoiceError::TimeUnqualified);
    }
    match request.time_quality {
        TimeQuality::Qualified => Ok(()),
        TimeQuality::TestClock if development && request.mode == Mode::Development => Ok(()),
        _ => Err(InvoiceError::TimeUnqualified),
    }
}

fn interval_bytes(i: &IntervalRef) -> Vec<u8> {
    let mut x = Enc(Vec::new());
    x.bytes(i.namespace.as_bytes());
    x.i64(i.start_ms);
    x.i64(i.end_ms);
    x.u8(i.state as u8);
    x.u8(i.time_quality.map_or(0, TimeQuality::code));
    x.u8(u8::from(i.development_clock));
    x.u8(u8::from(i.development_interval));
    x.bytes(&i.status_digest);
    x.0
}

/// The UTC civil year of `ms` since the epoch (proleptic Gregorian; Hinnant's `civil_from_days`).
pub(super) fn utc_year(ms: i64) -> i64 {
    let z = ms.div_euclid(86_400_000) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let year = yoe + era * 400;
    if mp >= 10 { year + 1 } else { year }
}

fn sha256(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    let mut out = [0u8; 32];
    out.copy_from_slice(d.as_ref());
    out
}

/// Fixed-width big-endian fields and length-prefixed byte strings: canonical, unambiguous bytes.
struct Enc(Vec<u8>);

impl Enc {
    fn u8(&mut self, v: u8) {
        self.0.push(v);
    }
    fn u16(&mut self, v: u16) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn i64(&mut self, v: i64) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn i128(&mut self, v: i128) {
        self.0.extend_from_slice(&v.to_be_bytes());
    }
    fn bytes(&mut self, b: &[u8]) {
        // every input is far below 4 GiB; saturate rather than wrap
        let n = u32::try_from(b.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&n.to_be_bytes());
        self.0.extend_from_slice(b);
    }
    fn str(&mut self, s: &str) {
        self.bytes(s.as_bytes());
    }
    /// A counted list of items; `sorted` sorts the items' bytes first (a set, order-independent).
    fn list(&mut self, mut items: Vec<Vec<u8>>, sorted: bool) {
        if sorted {
            items.sort();
        }
        let n = u32::try_from(items.len()).unwrap_or(u32::MAX);
        self.0.extend_from_slice(&n.to_be_bytes());
        for i in &items {
            self.bytes(i);
        }
    }
}

#[cfg(test)]
mod tests;
