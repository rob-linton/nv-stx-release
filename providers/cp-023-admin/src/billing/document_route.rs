//! S4.20 P4a: CP-023's credit-note and payment-record routes (SEAM-25 §3.18, §3.19, §3.25): `POST
//! /v1/tenants/{tenant_id}/billing/credit-notes`, `GET …/credit-notes/{credit_note_id}`, `POST …/payment-records` and
//! `GET …/payment-records/{payment_record_id}`. They run exactly as the [`super::invoice_route`]s do (and share their
//! dispatch helpers): a super administrator's rows on the chain `[tenant, namespace]`, every row read or written is
//! storage's through host method `0x0101` (INV-BIL-26), and every write is storage's to audit in its own transaction
//! (`bil.credit_note.issued`, `bil.payment.recorded`).
//!
//! - **Documents.** A credit note is a BillingDocument `0x1E` of `doc_kind` 2, a payment record one of `doc_kind` 3,
//!   keyed (S4.20 P4b1) `tenant ‖ 0x1E ‖ doc_kind ‖ invoice_id ‖ doc_id`, inserted once and never changed
//!   (INV-BIL-10). The `doc_id` is the ID the agent lent this dispatch (field 16: a CreditNoteId 0x0097 or a
//!   PaymentRecordId 0x0098); CP-023 never mints.
//! - **The scan** (S4.20 P4b1) of an invoice's documents reads only its own two prefixes `doc_kind ‖ invoice_id`
//!   (credit notes, then payment records), so the tenant's other invoices never count: at most
//!   [`MAX_INVOICE_DOCUMENTS`] (16 × 256) rows together are read whole; one more is `ERR_LIMIT_EXCEEDED`, nothing
//!   written.
//! - **Replay first.** A create first sends a commit of no writes (storage's replay probe): when the actor's record
//!   under the key names a document, that document is read back and answered with the original `AuditRef`, so a
//!   same-key replay never meets a refusal the first request's own write would now cause (the credit limit, a double
//!   reversal); the same key under another body is storage's `ERR_IDEMPOTENCY_KEY_REUSED`, passed through.
//! - **Credit note.** The invoice (concealed when absent or of another namespace) must be Finalized
//!   (`ERR_FAILED_PREREQUISITE`) in the body's currency (`BIL_CURRENCY_MISMATCH`), and every line must name one of
//!   its lines (`MGT_FIELD_INVALID`). Then, in this order, the tenant's credit-note counter (BillingSystem `0x1F` kind
//!   1, key `tenant ‖ "INV-CN"`) is read with its revision, and the invoice's documents are scanned (the bounded scan
//!   above) for its earlier credit notes; a note whose |total| exceeds the invoice total less them is `BIL_CREDIT_EXCEEDS_INVOICE`. The note takes
//!   the next number `INV-CN-<yyyy>-<seq:06>` (`yyyy` the UTC year of storage's read time, which is also
//!   `issued_at_ms`), and ONE commit inserts it and moves the counter (insert at 1, or compare-and-set at the revision
//!   read). Two concurrent issues move the same counter, so one of them is `MD_CONFLICT` with nothing applied: it is
//!   read and scanned again from the start, with the dispatch's next lent ID (an ID is consumed by the first commit
//!   relayed with it, whatever the outcome), at most [`MAX_ISSUE_ATTEMPTS`] times and never past the lent IDs; then
//!   the `MD_CONFLICT` is answered. No number is used by a refused or lost issue.
//! - **Payment record.** The `external_reference` is screened before anything else (a card-like value is
//!   `BIL_PAYMENT_SECRET_REJECTED` with nothing read or written; INV-BIL-15: the value is never logged or audited),
//!   then bounded to 256 bytes. The invoice must be Finalized in the body's currency; the amount is positive. A
//!   reversal names an external-reference or manual-entry record of the same invoice and namespace with the same
//!   amount (else `MGT_FIELD_INVALID`) that no stored reversal names yet (else `ERR_FAILED_PREREQUISITE`, from the
//!   same bounded scan). `recorded_at_ms` is storage's read time. A reversal's commit also inserts its marker, a
//!   BillingSystem kind-1 row keyed `tenant ‖ "INV-RV" ‖ reverses` at 1 (storage refuses a reversal without it), so a
//!   concurrent second reversal of the same payment is `MD_CONFLICT`; the loser reads again (no further write) and is
//!   `ERR_FAILED_PREREQUISITE` once the stored reversal is seen.
//! - **Get** (200, no ETag: a document has no revision). The document by key, (S4.20 P4b1) its invoice the required
//!   query word `invoice_id` (field 7); one of another tenant, namespace or invoice, or none, is the concealed
//!   not-found. A discarded invoice is never credited or paid (Finalized only, `ERR_FAILED_PREREQUISITE`).
//! - **Settlement.** [`settlement_of`] gives the invoice get's `amount_due` and `payment_status` from the same scan.

use nv_stx_billing::records::{
    self, BILLING_DOCUMENT_SCHEMA_ID, BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID,
    BillingDocument, BillingDocumentKey, BillingSystem, CREDIT_NOTE_PREFIX, CreditLineRecord,
    CreditNoteBody, DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD, MAX_CREDIT_LINES,
    MAX_EXTERNAL_REFERENCE, PaymentRecordBody, payment_kind, reason_code,
};
use nv_stx_billing::{BilError, Currency, Money};
use nv_stx_errors::{bil, err, mgt};
use nv_stx_locks::time::ReadTime;
use nv_stx_metadata::key::AdminScope;
use nv_stx_mgmt_api::dispatch::{self, DispatchRequest, DispatchResponse};
use nv_stx_mgmt_api::provider_records::{
    CommitAnswer, ConsumerReadTime, RecordWrite, WriteKind, hex, unhex,
};
use nv_stx_types::id::{
    CreditNoteId, CreditNoteKind, IdKind, InvoiceId, NamespaceId, PaymentRecordId,
    PaymentRecordKind, TenantId,
};
use serde::{Deserialize, Serialize};

use super::invoice_route::{
    self as inv, FAMILY_SYSTEM, Run, Stop, Stored, audit_bytes, broken, replayed_id,
};
use super::model::documents::{self, DocError, Entry};
use super::model::invoice::{Invoice, InvoiceState};
use crate::security_profile::MetadataForward;

/// `POST /v1/tenants/{tenant_id}/billing/credit-notes` (the agent's `OP_TENANT_BILLING_CREDIT_NOTES_CREATE`).
pub const CREDIT_NOTE_CREATE: &str = "tenants.billing.credit_notes.create";
/// `GET /v1/tenants/{tenant_id}/billing/credit-notes/{credit_note_id}`.
pub const CREDIT_NOTE_GET: &str = "tenants.billing.credit_notes.get";
/// `POST /v1/tenants/{tenant_id}/billing/payment-records`.
pub const PAYMENT_CREATE: &str = "tenants.billing.payment_records.create";
/// `GET /v1/tenants/{tenant_id}/billing/payment-records/{payment_record_id}`.
pub const PAYMENT_GET: &str = "tenants.billing.payment_records.get";
/// The credit-note get's path parameter (the agent's `PARAM_CREDIT_NOTE_ID`).
pub const PARAM_CREDIT_NOTE_ID: &str = "credit_note_id";
/// The payment-record get's path parameter (the agent's `PARAM_PAYMENT_RECORD_ID`).
pub const PARAM_PAYMENT_RECORD_ID: &str = "payment_record_id";
/// Most pages (of 256 rows) of one invoice's documents one scan reads; (S4.20 P4b1) the scan is the invoice's own two
/// prefixes, so the bound is per invoice: [`MAX_INVOICE_DOCUMENTS`].
pub const MAX_DOC_PAGES: usize = 16;
/// (S4.20 P4b1) Most documents (credit notes and payment records together) one invoice has that a scan decides on:
/// `MAX_DOC_PAGES × 256`. Exactly this many is read whole; one more is `ERR_LIMIT_EXCEEDED`, nothing written.
pub const MAX_INVOICE_DOCUMENTS: usize = MAX_DOC_PAGES * 256;
/// (S4.20 P4b1) The document gets' query word naming the document's invoice (field 7; the agent's `PARAM_INVOICE_ID`).
pub const QUERY_INVOICE_ID: &str = "invoice_id";
/// Most issue attempts on `MD_CONFLICT` (a concurrent issue moved the counter), bounded by the lent IDs too.
pub const MAX_ISSUE_ATTEMPTS: usize = 3;
const FAMILY_DOCUMENT: u8 = 0x1E;

/// Whether `operation` is one of the document routes.
#[must_use]
pub fn serves(operation: &str) -> bool {
    matches!(
        operation,
        CREDIT_NOTE_CREATE | CREDIT_NOTE_GET | PAYMENT_CREATE | PAYMENT_GET
    )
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
        CREDIT_NOTE_CREATE => issue(&run),
        CREDIT_NOTE_GET => get(&run, DOC_KIND_CREDIT_NOTE),
        PAYMENT_CREATE => record(&run),
        PAYMENT_GET => get(&run, DOC_KIND_PAYMENT_RECORD),
        _ => Err(Stop::Code(err::ERR_FEATURE_PLANNED)),
    }
}

// ---- refusals -----------------------------------------------------------------------------------------------------

pub(super) fn named(name: &str) -> Stop {
    let code = nv_stx_errors::registry::lookup_name(name)
        .map_or(err::ERR_INTERNAL, nv_stx_errors::registry::CodeEntry::code);
    tracing::info!(code = name, "cp-023: document route: refused");
    Stop::Code(code)
}

fn doc_stop(e: DocError) -> Stop {
    named(e.code())
}

pub(super) fn bil_stop(e: BilError) -> Stop {
    named(e.code())
}

pub(super) fn invalid() -> Stop {
    Stop::Code(mgt::MGT_FIELD_INVALID)
}

pub(super) fn malformed() -> Stop {
    Stop::Code(err::ERR_MALFORMED_MESSAGE)
}

pub(super) fn concealed() -> Stop {
    Stop::Code(err::ERR_CONCEALED_NOT_FOUND)
}

// ---- views --------------------------------------------------------------------------------------------------------

/// `BillingCreditNoteView` (components.v1.json).
#[derive(Debug, Serialize)]
struct CreditNoteView {
    credit_note_id: String,
    tenant_id: String,
    namespace_id: String,
    invoice_id: String,
    number: String,
    seq: String,
    currency: String,
    reason_code: &'static str,
    lines: Vec<CreditLineView>,
    total: String,
    issued_at_ms: String,
}

#[derive(Debug, Serialize)]
struct CreditLineView {
    invoice_line: String,
    amount: String,
}

/// `BillingPaymentRecordView` (components.v1.json). No `Debug`: it carries the external reference (INV-BIL-15).
#[derive(Serialize)]
struct PaymentView {
    payment_record_id: String,
    tenant_id: String,
    namespace_id: String,
    invoice_id: String,
    kind: &'static str,
    currency: String,
    amount: String,
    received_at_ms: String,
    recorded_at_ms: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    external_reference: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    reverses: Option<String>,
}

pub(super) const REASONS: [(&str, u32); 5] = [
    ("billing_error", reason_code::BILLING_ERROR),
    ("service_credit", reason_code::SERVICE_CREDIT),
    ("goodwill", reason_code::GOODWILL),
    ("duplicate_charge", reason_code::DUPLICATE_CHARGE),
    ("other", reason_code::OTHER),
];

const KINDS: [(&str, u32); 4] = [
    ("external_reference", payment_kind::EXTERNAL_REFERENCE),
    ("manual_entry", payment_kind::MANUAL_ENTRY),
    ("refund", payment_kind::REFUND),
    ("reversal", payment_kind::REVERSAL),
];

pub(super) fn word_of(table: &[(&'static str, u32)], code: u32) -> Option<&'static str> {
    table.iter().find(|(_, c)| *c == code).map(|(w, _)| *w)
}

pub(super) fn code_of(table: &[(&'static str, u32)], word: &str) -> Option<u32> {
    table.iter().find(|(w, _)| *w == word).map(|(_, c)| *c)
}

pub(super) fn id16(v: &[u8]) -> Result<[u8; 16], Stop> {
    <[u8; 16]>::try_from(v).map_err(|_| broken("a BillingDocument ID"))
}

/// The minor units of a stored amount as the canonical wire amount of `c`.
pub(super) fn money(c: Currency, minor: &str) -> Result<String, Stop> {
    let v = records::amount_minor(minor).map_err(|_| broken("a BillingDocument amount"))?;
    Ok(Money::from_minor(c, v)
        .map_err(|_| broken("a BillingDocument amount"))?
        .amount())
}

/// The view of the stored document `d` with `status` and the commit's `audit_ref` (empty for a read): the record's own
/// bytes, so the create and the get answer the same body.
fn answered(
    d: &BillingDocument,
    status: u32,
    audit_ref: Vec<u8>,
) -> Result<DispatchResponse, Stop> {
    let text = |r: Result<String, nv_stx_types::DomainError>| {
        r.map_err(|_| broken("an ID of the document"))
    };
    let tenant_id = text(TenantId::from_bytes(id16(&d.tenant_id)?).map(|i| i.to_text()))?;
    let namespace_id = text(NamespaceId::from_bytes(id16(&d.namespace_id)?).map(|i| i.to_text()))?;
    let invoice_id = text(InvoiceId::from_bytes(id16(&d.invoice_id)?).map(|i| i.to_text()))?;
    let currency = Currency::lookup(&d.currency).map_err(|_| broken("a document currency"))?;
    let body = match (&d.credit_note, &d.payment) {
        (Some(c), None) => serde_json::to_vec(&CreditNoteView {
            credit_note_id: text(CreditNoteId::from_bytes(id16(&d.doc_id)?).map(|i| i.to_text()))?,
            tenant_id,
            namespace_id,
            invoice_id,
            number: c.number.clone(),
            seq: c.seq.to_string(),
            currency: d.currency.clone(),
            reason_code: word_of(&REASONS, c.reason_code)
                .ok_or_else(|| broken("a credit-note reason"))?,
            lines: c
                .lines
                .iter()
                .map(|l| {
                    Ok(CreditLineView {
                        invoice_line: l.invoice_line.to_string(),
                        amount: money(currency, &l.amount_minor)?,
                    })
                })
                .collect::<Result<_, Stop>>()?,
            total: money(currency, &c.total_minor)?,
            issued_at_ms: c.issued_at_ms.to_string(),
        }),
        (None, Some(p)) => serde_json::to_vec(&PaymentView {
            payment_record_id: text(
                PaymentRecordId::from_bytes(id16(&d.doc_id)?).map(|i| i.to_text()),
            )?,
            tenant_id,
            namespace_id,
            invoice_id,
            kind: word_of(&KINDS, p.kind).ok_or_else(|| broken("a payment kind"))?,
            currency: d.currency.clone(),
            amount: money(currency, &p.amount_minor)?,
            received_at_ms: p.received_at_ms.to_string(),
            recorded_at_ms: p.recorded_at_ms.to_string(),
            external_reference: (!p.external_reference.is_empty())
                .then(|| p.external_reference.clone()),
            reverses: if p.reverses.is_empty() {
                None
            } else {
                Some(text(
                    PaymentRecordId::from_bytes(id16(&p.reverses)?).map(|i| i.to_text()),
                )?)
            },
        }),
        _ => return Err(broken("a BillingDocument of no kind")),
    }
    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    Ok(DispatchResponse {
        status,
        body,
        etag_revision: None,
        audit_ref,
    })
}

// ---- reads --------------------------------------------------------------------------------------------------------

pub(super) fn kind_byte(kind: u32) -> Result<u8, Stop> {
    u8::try_from(kind).map_err(|_| Stop::Code(err::ERR_INTERNAL))
}

pub(super) fn decode(value: &str) -> Result<BillingDocument, Stop> {
    let body = unhex(value).ok_or_else(|| broken("a value that is not hex"))?;
    records::decode_billing_document(&body).map_err(|_| broken("a BillingDocument body"))
}

/// The tenant's document `kind ‖ invoice ‖ id` (any namespace: the caller checks); `None` when there is none.
fn document(
    run: &Run<'_>,
    kind: u32,
    invoice: &[u8; 16],
    id: &[u8; 16],
) -> Result<Option<BillingDocument>, Stop> {
    let k = kind_byte(kind)?;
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
    // SEAM-03 INV-MD-05: ownership in key and value: the key's kind, invoice and ID, this tenant
    if d.doc_kind != kind
        || d.invoice_id.as_slice() != invoice.as_slice()
        || d.doc_id.as_slice() != id.as_slice()
        || d.tenant_id != run.tenant
    {
        return Err(broken("a BillingDocument of another key"));
    }
    Ok(Some(d))
}

/// The tenant's documents against `invoice` in this namespace (module docs): (S4.20 P4b1) the invoice's own two
/// prefixes `doc_kind ‖ invoice_id` (credit notes, then payment records), never the tenant's other invoices', at most
/// [`MAX_INVOICE_DOCUMENTS`] rows together.
fn documents_of(run: &Run<'_>, invoice: &[u8; 16]) -> Result<Vec<BillingDocument>, Stop> {
    let mut out = Vec::new();
    let mut seen = 0usize;
    // every read but a prefix's last answers 256 rows, so the cap bounds the reads; this bounds them anyway
    let mut reads = 2 * (MAX_DOC_PAGES + 1);
    for kind in [DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD] {
        let k = kind_byte(kind)?;
        let prefix = BillingDocumentKey::invoice_prefix(k, invoice);
        let mut after: Option<Vec<u8>> = None;
        loop {
            reads = reads.checked_sub(1).ok_or_else(too_many_documents)?;
            let a = run.read_prefix(FAMILY_DOCUMENT, &prefix, after.as_deref())?;
            seen = seen.saturating_add(a.rows.len());
            for row in &a.rows {
                let key = unhex(&row.key).ok_or_else(|| broken("a key that is not hex"))?;
                let bk = BillingDocumentKey::from_tuple(&key)
                    .map_err(|_| broken("a BillingDocument key"))?;
                let d = decode(&row.value)?;
                // SEAM-03 INV-MD-05: the value names its key (this prefix's kind and invoice) and this tenant
                if !key.starts_with(&prefix)
                    || d.key().ok() != Some(bk)
                    || d.tenant_id != run.tenant
                {
                    return Err(broken("a BillingDocument of another key"));
                }
                if d.namespace_id == run.namespace {
                    out.push(d);
                }
            }
            // more documents than one decision reads: never decide a limit or a status on a partial list
            if seen > MAX_INVOICE_DOCUMENTS {
                return Err(too_many_documents());
            }
            match a.next {
                Some(n) if seen < MAX_INVOICE_DOCUMENTS => {
                    after = Some(unhex(&n).ok_or_else(|| broken("a resume key that is not hex"))?);
                }
                // a resume past the cap: at least one more row
                Some(_) => return Err(too_many_documents()),
                None => break,
            }
        }
    }
    Ok(out)
}

fn too_many_documents() -> Stop {
    tracing::warn!(
        provider = "cp-023",
        cap = MAX_INVOICE_DOCUMENTS,
        "document route: the invoice's documents exceed the scan; refused, nothing written"
    );
    Stop::Code(err::ERR_LIMIT_EXCEEDED)
}

/// The settlement entries of `docs`, each in `currency`.
fn entries(docs: &[BillingDocument], currency: Currency) -> Result<Vec<Entry>, Stop> {
    let amount = |s: &str| records::amount_minor(s).map_err(|_| broken("a BillingDocument amount"));
    docs.iter()
        .map(|d| {
            if d.currency != currency.code() {
                return Err(broken("a document in another currency than its invoice"));
            }
            match (d.doc_kind, &d.credit_note, &d.payment) {
                (DOC_KIND_CREDIT_NOTE, Some(c), None) => Ok(Entry::Credit(amount(&c.total_minor)?)),
                (DOC_KIND_PAYMENT_RECORD, None, Some(p)) => Ok(Entry::Payment {
                    kind: p.kind,
                    amount: amount(&p.amount_minor)?,
                }),
                _ => Err(broken("a BillingDocument of no kind")),
            }
        })
        .collect()
}

/// SEAM-25 INV-BIL-14: the finalized `invoice`'s `amount_due` (its canonical wire amount) and `payment_status`, derived
/// on this read from its documents and never stored, and (S4.20 P4b1) how many documents it was derived from (the
/// invoice get folds it into its ETag).
///
/// # Errors
/// The scan's `ERR_LIMIT_EXCEEDED`; a stored row that does not decode; an overflow.
pub(super) fn settlement_of(
    run: &Run<'_>,
    invoice: &Invoice,
) -> Result<(String, &'static str, usize), Stop> {
    let docs = documents_of(run, invoice.id.as_bytes())?;
    let s = documents::settle(invoice.total.minor(), &entries(&docs, invoice.currency)?)
        .map_err(doc_stop)?;
    let due = Money::from_minor(invoice.currency, s.amount_due).map_err(bil_stop)?;
    Ok((due.amount(), s.status().as_str(), docs.len()))
}

/// The finalized invoice `id` of this namespace in `currency` with storage's read time (Unix ms) (module docs).
fn finalized_invoice(
    run: &Run<'_>,
    id: &[u8; 16],
    currency: Currency,
) -> Result<(Stored, i64), Stop> {
    let (stored, read_time) = run.invoice(id)?;
    // SEAM-25 INV-BIL-17: another tenant's or namespace's invoice, or none, behaves as not found
    let stored = stored.ok_or_else(concealed)?;
    // SEAM-25 INV-BIL-10: documents are issued against a finalized invoice only
    if stored.invoice.state != InvoiceState::Finalized {
        return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
    }
    if stored.invoice.currency != currency {
        return Err(Stop::Code(bil::BIL_CURRENCY_MISMATCH));
    }
    Ok((stored, read_ms(read_time.as_ref())?))
}

/// Storage's trusted time of a read, Unix ms; none that decodes is `BIL_TIME_UNQUALIFIED`.
pub(super) fn read_ms(t: Option<&ConsumerReadTime>) -> Result<i64, Stop> {
    t.and_then(|t| {
        let bytes = unhex(&t.qualified_now)?;
        // SEAM-06 INV-LK-51: decoded only through ReadTime::from_wire, every rule re-checked
        ReadTime::from_wire(&bytes, t.quality, t.development).ok()
    })
    .map(|rt| rt.now().lower().as_millis())
    .ok_or(Stop::Code(bil::BIL_TIME_UNQUALIFIED))
}

// ---- writes -------------------------------------------------------------------------------------------------------

/// The dispatch's actor and the SEAM-20 key fingerprint's hex (CP-023 never sees the Idempotency-Key).
pub(super) fn caller(request: &DispatchRequest) -> Result<(Vec<u8>, String), Stop> {
    let fingerprint = request
        .idempotency
        .as_ref()
        .and_then(dispatch::IdempotencyBinding::fingerprint)
        .ok_or(Stop::Code(err::ERR_IDEMPOTENCY_KEY_REQUIRED))?;
    let actor = request
        .principal
        .as_ref()
        .and_then(dispatch::PrincipalContext::to_domain)
        .map(|p| p.principal)
        .ok_or_else(malformed)?;
    Ok((actor.as_bytes().to_vec(), hex(&fingerprint)))
}

/// SEAM-02 INV-DM-32: the IDs of `kind` the agent's kernel lent this dispatch, in order (at most
/// [`MAX_ISSUE_ATTEMPTS`]); CP-023 never mints.
fn lent(request: &DispatchRequest, kind: u16) -> Result<Vec<[u8; 16]>, Stop> {
    let ids: Vec<[u8; 16]> = request
        .lent_ids
        .iter()
        .filter(|l| l.kind == u32::from(kind))
        .flat_map(|l| l.ids.iter())
        .filter_map(|i| <[u8; 16]>::try_from(i.as_slice()).ok())
        .take(MAX_ISSUE_ATTEMPTS)
        .collect();
    if ids.is_empty() {
        tracing::error!(
            kind,
            "cp-023: document route: the dispatch lent no ID; refused"
        );
        return Err(Stop::Code(err::ERR_INTERNAL));
    }
    Ok(ids)
}

/// The `0x1E` insert of `d`.
fn document_write(run: &Run<'_>, d: &BillingDocument) -> Result<RecordWrite, Stop> {
    let body = records::encode_billing_document(d).map_err(|e| {
        tracing::error!(
            reason = e.0,
            "cp-023: document route: a document its own check refuses"
        );
        Stop::Code(err::ERR_INTERNAL)
    })?;
    let k = kind_byte(d.doc_kind)?;
    let invoice = id16(&d.invoice_id)?;
    let id = id16(&d.doc_id)?;
    // (S4.20 P4b1) keyed per invoice: `doc_kind ‖ invoice_id ‖ doc_id`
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

/// The tenant's credit-note counter key prefix `tenant ‖ "INV-CN"`.
fn cn_prefix(run: &Run<'_>) -> Vec<u8> {
    [&run.tenant[..], CREDIT_NOTE_PREFIX.as_bytes()].concat()
}

/// (S4.20 P4a) A reversal's marker key `tenant ‖ "INV-RV" ‖ reverses` (38 bytes): storage refuses a reversal commit
/// without its insert, and a second reversal of one payment collides on it (`MD_CONFLICT`).
fn marker_prefix(run: &Run<'_>, reverses: &[u8; 16]) -> Vec<u8> {
    [
        &run.tenant[..],
        records::REVERSAL_MARKER_PREFIX.as_bytes(),
        &reverses[..],
    ]
    .concat()
}

/// A kind-1 BillingSystem key (a number counter, as the invoices'): `esc(key)`, `key` the counter's
/// (`tenant ‖ "INV-CN"`, or a reversal marker's).
pub(super) fn counter_key(run: &Run<'_>, key: &[u8]) -> Result<(usize, Vec<u8>), Stop> {
    let kind = u8::try_from(BILLING_SYSTEM_KIND_INVOICE_NUMBER)
        .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    run.key(AdminScope::System, FAMILY_SYSTEM, |k| {
        k.u8(kind).esc(key);
        Ok(())
    })
}

/// The tenant's credit-note counter's last number and row revision (`None`: before the first note).
fn cn_counter(run: &Run<'_>) -> Result<(u64, Option<u64>), Stop> {
    let (header, whole) = counter_key(run, &cn_prefix(run))?;
    let a = run.read_keys(
        FAMILY_SYSTEM,
        vec![hex(whole.get(header..).unwrap_or_default())],
    )?;
    let Some(row) = a.rows.into_iter().find(|r| !r.absent) else {
        return Ok((0, None));
    };
    let body = unhex(&row.value).ok_or_else(|| broken("a value that is not hex"))?;
    let c = records::decode_billing_system(&body).map_err(|_| broken("a BillingSystem body"))?;
    if c.kind != BILLING_SYSTEM_KIND_INVOICE_NUMBER
        || c.key != cn_prefix(run)
        || c.tenant_id.as_slice() != run.tenant.as_slice()
    {
        return Err(broken("a number counter of another key"));
    }
    Ok((c.last_number, Some(row.revision)))
}

/// SEAM-25 OD-BIL-10: the counter `key` at `seq`: an insert before the first number, else a compare-and-set at
/// `revision` (a reversal marker: always the insert at 1).
pub(super) fn counter_write(
    run: &Run<'_>,
    counter: &[u8],
    seq: u64,
    revision: Option<u64>,
) -> Result<RecordWrite, Stop> {
    let body = records::encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: counter.to_vec(),
        last_number: seq,
        tenant_id: run.tenant.to_vec(),
        correction: None,
    })
    .map_err(|_| Stop::Code(err::ERR_INTERNAL))?;
    let (_, key) = counter_key(run, counter)?;
    let kind = if revision.is_some() {
        WriteKind::Replace
    } else {
        WriteKind::Insert
    };
    inv::write(&key, BILLING_SYSTEM_SCHEMA_ID, &body, kind, revision)
}

/// The document of `kind` against `invoice` a commit answer names as replayed, read back (this namespace's), or
/// `None`. (S4.20 P4b1) The invoice is the request body's: a same-key replay carries the same body (storage's binding
/// digest), so the same invoice.
fn replayed_document(
    run: &Run<'_>,
    kind: u32,
    invoice: &[u8; 16],
    a: &CommitAnswer,
) -> Result<Option<BillingDocument>, Stop> {
    match replayed_id(a)? {
        None => Ok(None),
        Some(first) => document(run, kind, invoice, &first)?
            .filter(|d| d.namespace_id == run.namespace)
            .map(Some)
            .ok_or_else(|| broken("a replayed document not found")),
    }
}

/// SEAM-20 INV-ERR-24: the replay probe (a commit of no writes): the stored outcome of the actor's key, answered, or
/// `None` when there is none.
fn replay(run: &Run<'_>, kind: u32, invoice: &[u8; 16]) -> Result<Option<DispatchResponse>, Stop> {
    let a = run.commit(Vec::new())?;
    match replayed_document(run, kind, invoice, &a)? {
        Some(d) => {
            tracing::info!(
                provider = "cp-023",
                "document route: a same-key replay answered"
            );
            answered(&d, 201, audit_bytes(&a)?).map(Some)
        }
        None => Ok(None),
    }
}

/// The answer of a commit that wrote `d` (or, under a race with the same key, the document it names).
fn committed(
    run: &Run<'_>,
    a: &CommitAnswer,
    d: BillingDocument,
) -> Result<DispatchResponse, Stop> {
    let audit_ref = audit_bytes(a)?;
    let invoice = id16(&d.invoice_id)?;
    let d = replayed_document(run, d.doc_kind, &invoice, a)?.unwrap_or(d);
    answered(&d, 201, audit_ref)
}

// ---- the credit note ----------------------------------------------------------------------------------------------

/// `BillingCreditNoteIssue` (components.v1.json).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct IssueBody {
    namespace_id: String,
    invoice_id: String,
    currency: String,
    reason_code: String,
    lines: Vec<LineBody>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LineBody {
    invoice_line: String,
    amount: String,
}

/// A checked issue body.
struct Issue {
    invoice: [u8; 16],
    currency: Currency,
    reason: u32,
    /// `(invoice line, minor units < 0)`, the body's order.
    lines: Vec<(u32, i128)>,
    total: i128,
}

/// The body's namespace is the chain's (SEAM-03 INV-MD-02: the agent built the chain from it; another is a host
/// defect).
pub(super) fn same_namespace(run: &Run<'_>, text: &str) -> Result<(), Stop> {
    let ns = NamespaceId::parse_text(text).map_err(|_| invalid())?;
    if *ns.as_bytes() == run.namespace {
        Ok(())
    } else {
        Err(malformed())
    }
}

/// A line index: (S4.20 P4b2, #4091 L2) the registry's `^(0|[1-9][0-9]{0,3})$`, below
/// [`records::MAX_TOTAL_INVOICE_LINES`] (any line of an invoice, inline or paged; the issue holds it below the
/// invoice's own `line_count`).
fn line_index(s: &str) -> Option<u32> {
    let canonical = !s.is_empty()
        && s.len() <= 4
        && s.bytes().all(|c| c.is_ascii_digit())
        && (s == "0" || !s.starts_with('0'));
    if !canonical {
        return None;
    }
    let v: u32 = s.parse().ok()?;
    (v < records::MAX_TOTAL_INVOICE_LINES).then_some(v)
}

/// (S4.20 P4b2, #4091 L2) Whether every line `issue` cites is a line of the finalized `stored` invoice: below its
/// `line_count`, and one past the inline lines is held by one of its input pages, read by key in page order (at most
/// `input_pages` reads, once per issue attempt; the pages hold the paged lines first, contiguous from
/// `first_line`).
fn lines_held(run: &Run<'_>, stored: &Stored, issue: &Issue) -> Result<bool, Stop> {
    let inv = &stored.invoice;
    let inline = inv.lines.len();
    let count = usize::try_from(inv.line_count).map_or(inline, |c| c.max(inline));
    let mut paged = Vec::new();
    for (at, _) in &issue.lines {
        let at = usize::try_from(*at).map_err(|_| invalid())?;
        if at >= count {
            return Ok(false);
        }
        if at >= inline {
            paged.push(at);
        }
    }
    if paged.is_empty() {
        return Ok(true);
    }
    let pages = inv.finalization.as_ref().map_or(0, |f| f.input_pages);
    let mut held = std::collections::BTreeSet::new();
    for page in 0..pages {
        let p = run.page(inv.id.as_bytes(), page)?;
        if p.lines.is_empty() {
            // the lines come first: a page with none ends them
            break;
        }
        let first = usize::try_from(p.first_line).map_err(|_| broken("a page's first line"))?;
        held.extend(first..first.saturating_add(p.lines.len()));
        if paged.iter().all(|at| held.contains(at)) {
            break;
        }
    }
    Ok(paged.iter().all(|at| held.contains(at)))
}

fn parse_issue(run: &Run<'_>, b: &IssueBody) -> Result<Issue, Stop> {
    same_namespace(run, &b.namespace_id)?;
    let invoice = *InvoiceId::parse_text(&b.invoice_id)
        .map_err(|_| invalid())?
        .as_bytes();
    let currency = Currency::lookup(&b.currency).map_err(bil_stop)?;
    let reason = code_of(&REASONS, &b.reason_code).ok_or_else(invalid)?;
    if b.lines.is_empty() || b.lines.len() > MAX_CREDIT_LINES {
        return Err(invalid());
    }
    let mut lines = Vec::with_capacity(b.lines.len());
    let mut total: i128 = 0;
    for l in &b.lines {
        let at = line_index(&l.invoice_line).ok_or_else(invalid)?;
        if lines.iter().any(|(i, _)| *i == at) {
            return Err(invalid());
        }
        if l.amount.len() > 64 {
            return Err(invalid());
        }
        let m = Money::parse_amount(currency, &l.amount).map_err(bil_stop)?;
        // SEAM-25 INV-BIL-10: (§3.18) a credit line is negative
        if m.minor() >= 0 {
            return Err(invalid());
        }
        total = total
            .checked_add(m.minor())
            .ok_or_else(|| bil_stop(BilError::ArithmeticOverflow))?;
        lines.push((at, m.minor()));
    }
    Money::from_minor(currency, total).map_err(bil_stop)?;
    Ok(Issue {
        invoice,
        currency,
        reason,
        lines,
        total,
    })
}

/// The sum of the earlier credit notes' totals in `docs` (≤ 0).
fn credited(docs: &[BillingDocument], currency: Currency) -> Result<i128, Stop> {
    let mut sum: i128 = 0;
    for e in entries(docs, currency)? {
        if let Entry::Credit(t) = e {
            sum = sum
                .checked_add(t)
                .ok_or_else(|| bil_stop(BilError::ArithmeticOverflow))?;
        }
    }
    Ok(sum)
}

fn issue(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let body: IssueBody = serde_json::from_slice(&run.request.body).map_err(|_| malformed())?;
    let issue = parse_issue(run, &body)?;
    let (actor, key) = caller(run.request)?;
    let ids = lent(run.request, <CreditNoteKind as IdKind>::KIND_CODE)?;
    if let Some(r) = replay(run, DOC_KIND_CREDIT_NOTE, &issue.invoice)? {
        return Ok(r);
    }
    let mut last = None;
    for (attempt, id) in ids.iter().enumerate() {
        let (stored, now_ms) = finalized_invoice(run, &issue.invoice, issue.currency)?;
        // (S4.20 P4b2, #4091 L2) any line of the invoice, inline or held by its input pages
        if !lines_held(run, &stored, &issue)? {
            return Err(invalid());
        }
        // SEAM-25 OD-BIL-10: the counter FIRST (its revision kept), THEN the scan: a note committed after this read
        // moves the counter, so this commit's compare-and-set loses and the next attempt's scan sees that note
        let (last_number, revision) = cn_counter(run)?;
        let docs = documents_of(run, &issue.invoice)?;
        let earlier = credited(&docs, issue.currency)?;
        // SEAM-25 INV-BIL-10: credits never exceed the creditable amount; nothing written, no number used
        documents::credit_fits(stored.invoice.total.minor(), earlier, issue.total)
            .map_err(doc_stop)?;
        let seq = last_number
            .checked_add(1)
            .ok_or_else(|| bil_stop(BilError::ArithmeticOverflow))?;
        let d = BillingDocument {
            doc_kind: DOC_KIND_CREDIT_NOTE,
            tenant_id: run.tenant.to_vec(),
            doc_id: id.to_vec(),
            namespace_id: run.namespace.to_vec(),
            invoice_id: issue.invoice.to_vec(),
            currency: issue.currency.code().to_owned(),
            actor: actor.clone(),
            idempotency_key: key.clone(),
            credit_note: Some(CreditNoteBody {
                prefix: CREDIT_NOTE_PREFIX.to_owned(),
                seq,
                number: documents::credit_note_number(seq, now_ms),
                lines: issue
                    .lines
                    .iter()
                    .map(|(at, minor)| CreditLineRecord {
                        invoice_line: *at,
                        amount_minor: minor.to_string(),
                    })
                    .collect(),
                total_minor: issue.total.to_string(),
                reason_code: issue.reason,
                issued_at_ms: now_ms,
            }),
            payment: None,
            adjustment: None,
            reconciliation: None,
        };
        let writes = vec![
            document_write(run, &d)?,
            counter_write(run, &cn_prefix(run), seq, revision)?,
        ];
        match run.commit(writes) {
            Ok(a) => {
                tracing::info!(
                    provider = "cp-023",
                    attempt,
                    seq,
                    "document route: credit note issued"
                );
                return committed(run, &a, d);
            }
            // SEAM-25 OD-BIL-10: a lost race wrote nothing and used no number: read and scan again
            Err(Stop::Answer(r)) if inv::conflict(&r) => {
                tracing::info!(
                    provider = "cp-023",
                    attempt,
                    "document route: the issue lost a race (MD_CONFLICT); retrying"
                );
                last = Some(r);
            }
            Err(e) => return Err(e),
        }
    }
    Err(last.map_or(Stop::Code(inv::md_conflict()), Stop::Answer))
}

// ---- the payment record -------------------------------------------------------------------------------------------

/// `BillingPaymentRecordCreate` (components.v1.json). No `Debug`: it carries the external reference (INV-BIL-15).
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PaymentBody {
    namespace_id: String,
    invoice_id: String,
    kind: String,
    currency: String,
    amount: String,
    received_at_ms: String,
    #[serde(default)]
    external_reference: Option<String>,
    #[serde(default)]
    reverses: Option<String>,
}

fn record(run: &Run<'_>) -> Result<DispatchResponse, Stop> {
    let b: PaymentBody = serde_json::from_slice(&run.request.body).map_err(|_| malformed())?;
    // SEAM-25 INV-BIL-15: card-like data is refused before anything is read or written, and never logged
    let reference = b.external_reference.unwrap_or_default();
    documents::screen_reference(&reference).map_err(doc_stop)?;
    if reference.len() > MAX_EXTERNAL_REFERENCE {
        return Err(invalid());
    }
    same_namespace(run, &b.namespace_id)?;
    let invoice = *InvoiceId::parse_text(&b.invoice_id)
        .map_err(|_| invalid())?
        .as_bytes();
    let kind = code_of(&KINDS, &b.kind).ok_or_else(invalid)?;
    let currency = Currency::lookup(&b.currency).map_err(bil_stop)?;
    if b.amount.len() > 64 {
        return Err(invalid());
    }
    let amount = Money::parse_amount(currency, &b.amount).map_err(bil_stop)?;
    if amount.minor() <= 0 {
        return Err(invalid());
    }
    let received_at_ms = inv::decimal_ms(&b.received_at_ms).ok_or_else(invalid)?;
    let reverses = match (kind == payment_kind::REVERSAL, b.reverses.as_deref()) {
        (true, Some(r)) => Some(
            *PaymentRecordId::parse_text(r)
                .map_err(|_| invalid())?
                .as_bytes(),
        ),
        (false, None) => None,
        _ => return Err(invalid()),
    };
    let (actor, key) = caller(run.request)?;
    let ids = lent(run.request, <PaymentRecordKind as IdKind>::KIND_CODE)?;
    let id = ids.first().ok_or(Stop::Code(err::ERR_INTERNAL))?;
    if let Some(r) = replay(run, DOC_KIND_PAYMENT_RECORD, &invoice)? {
        return Ok(r);
    }
    let (_, now_ms) = finalized_invoice(run, &invoice, currency)?;
    if let Some(target) = &reverses {
        reversible(run, &invoice, target, amount.minor())?;
    }
    let d = BillingDocument {
        doc_kind: DOC_KIND_PAYMENT_RECORD,
        tenant_id: run.tenant.to_vec(),
        doc_id: id.to_vec(),
        namespace_id: run.namespace.to_vec(),
        invoice_id: invoice.to_vec(),
        currency: currency.code().to_owned(),
        actor,
        idempotency_key: key,
        credit_note: None,
        payment: Some(PaymentRecordBody {
            kind,
            amount_minor: amount.minor().to_string(),
            external_reference: reference,
            received_at_ms,
            recorded_at_ms: now_ms,
            reverses: reverses.map(|r| r.to_vec()).unwrap_or_default(),
        }),
        adjustment: None,
        reconciliation: None,
    };
    let mut writes = vec![document_write(run, &d)?];
    // SEAM-25 INV-BIL-10: (S4.20 P4a) a reversal inserts its marker `tenant ‖ "INV-RV" ‖ reverses` at 1 in the same
    // commit: a second reversal of the payment collides on it, so two concurrent reversals never both land
    if let Some(target) = &reverses {
        writes.push(counter_write(run, &marker_prefix(run, target), 1, None)?);
    }
    let a = match run.commit(writes) {
        Ok(a) => a,
        // the marker (or nothing else this commit inserts) was taken: a concurrent reversal landed first. Read again
        // with no further write (the one lent ID is spent): a stored reversal now refuses this one
        Err(Stop::Answer(r)) if inv::conflict(&r) => {
            if let Some(target) = &reverses {
                tracing::info!(
                    provider = "cp-023",
                    "document route: the reversal lost a race (MD_CONFLICT); re-reading"
                );
                reversible(run, &invoice, target, amount.minor())?;
            }
            return Err(Stop::Answer(r));
        }
        Err(e) => return Err(e),
    };
    tracing::info!(
        provider = "cp-023",
        kind,
        "document route: payment recorded"
    );
    committed(run, &a, d)
}

/// A reversal of `target` for `amount` on `invoice` (module docs, "Payment record").
fn reversible(
    run: &Run<'_>,
    invoice: &[u8; 16],
    target: &[u8; 16],
    amount: i128,
) -> Result<(), Stop> {
    let t = document(run, DOC_KIND_PAYMENT_RECORD, invoice, target)?
        .filter(|d| {
            d.namespace_id == run.namespace && d.invoice_id.as_slice() == invoice.as_slice()
        })
        .ok_or_else(invalid)?;
    let p = t.payment.as_ref().ok_or_else(invalid)?;
    if !matches!(
        p.kind,
        payment_kind::EXTERNAL_REFERENCE | payment_kind::MANUAL_ENTRY
    ) {
        return Err(invalid());
    }
    // SEAM-25 INV-BIL-10: a record is reversed once
    let reversed = documents_of(run, invoice)?.iter().any(|d| {
        d.payment.as_ref().is_some_and(|q| {
            q.kind == payment_kind::REVERSAL && q.reverses.as_slice() == target.as_slice()
        })
    });
    if reversed {
        return Err(Stop::Code(err::ERR_FAILED_PREREQUISITE));
    }
    let stored = records::amount_minor(&p.amount_minor).map_err(|_| broken("a payment amount"))?;
    if stored != amount {
        return Err(invalid());
    }
    Ok(())
}

// ---- the gets -----------------------------------------------------------------------------------------------------

/// The path's document ID of `kind` (field 6): an ID that does not parse is the concealed not-found.
fn doc_param(request: &DispatchRequest, kind: u32) -> Result<[u8; 16], Stop> {
    match (request.path_params.as_slice(), kind) {
        ([p], DOC_KIND_CREDIT_NOTE) if p.name == PARAM_CREDIT_NOTE_ID => {
            CreditNoteId::parse_text(&p.value)
                .map(|i| *i.as_bytes())
                .map_err(|_| concealed())
        }
        ([p], DOC_KIND_PAYMENT_RECORD) if p.name == PARAM_PAYMENT_RECORD_ID => {
            PaymentRecordId::parse_text(&p.value)
                .map(|i| *i.as_bytes())
                .map_err(|_| concealed())
        }
        _ => Err(malformed()),
    }
}

/// (S4.20 P4b1) The get's `invoice_id` query word (field 7), the document's invoice: required (the agent always sends
/// it), exactly once and nothing else; a text that is no InvoiceId is the concealed not-found.
pub(super) fn invoice_query(request: &DispatchRequest) -> Result<[u8; 16], Stop> {
    match request.query.as_slice() {
        [q] if q.name == QUERY_INVOICE_ID => InvoiceId::parse_text(&q.value)
            .map(|i| *i.as_bytes())
            .map_err(|_| concealed()),
        _ => Err(malformed()),
    }
}

fn get(run: &Run<'_>, kind: u32) -> Result<DispatchResponse, Stop> {
    let id = doc_param(run.request, kind)?;
    let invoice = invoice_query(run.request)?;
    // SEAM-25 INV-BIL-17: another namespace's document, or none, or one of another invoice (another key), behaves as
    // not found
    let d = document(run, kind, &invoice, &id)?
        .filter(|d| d.namespace_id == run.namespace)
        .ok_or_else(concealed)?;
    answered(&d, 200, Vec::new())
}

#[cfg(test)]
mod tests;
