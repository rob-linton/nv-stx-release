//! (S4.20 P3, P4a) A provider ROUTE commit's audit and idempotency rows (SEAM-17 §3.6 "Storage", SEAM-18 INV-TEL-02,
//! SEAM-20 INV-ERR-24, SEAM-25 INV-BIL-35). A route `records.commit` writes CP-023's Invoice `0x1C`, BillingDocument
//! `0x1E` and BillingSystem `0x1F` rows; storage, not the provider, decides what the commit is and audits it in the
//! same transaction:
//!
//! - (S4.20 P4a, P3's storage MED) the transition is tied to the OUTER route operation, which the agent's relay names
//!   in the forward's origin (`ProviderOrigin.route_operation`, never the provider's bytes): `invoices.create` may only
//!   insert a Draft, `invoices.finalize` may only move a Draft to Finalized, `credit_notes.create` may only insert one
//!   credit note (`0x1E` doc_kind 2) with its counter move, `payment_records.create` only one payment record (doc_kind
//!   3), (S4.20 P4b1) `invoices.discard` may only move a stored Draft to Discarded (`bil.invoice.discarded`, 200, no
//!   counter, no page). A route commit naming no route operation, or one these rows do not list, is refused;
//! - (S4.20 P4b1) InvoiceInputPage `0x1D` rows ride only a finalization: exactly its FinalizationRecord's
//!   `input_pages` inserts, pages `0..input_pages` each once, each naming the finalized invoice (each body at most
//!   60 KiB, its tenant the key's: the row's own rules); a page anywhere else, a gap, a repeat or a page of another
//!   invoice is refused before any grant. A stored Finalized or Discarded invoice is never written again;
//! - the commit names exactly one Invoice write (`invoices.*`) or one BillingDocument insert (the document routes),
//!   and it is one of four transitions: an insert of a Draft at revision 1 (`bil.invoice.drafted`, 201); a
//!   compare-and-set to Finalized carrying its FinalizationRecord bound to this dispatch's principal and key
//!   fingerprint (`bil.invoice.finalized`, 200); a credit note's insert (`bil.credit_note.issued`, 201) or a payment
//!   record's (`bil.payment.recorded`, 201), each naming this dispatch's principal and key fingerprint. The invoice or
//!   document names the chain's namespace. The number counter moves only with a finalization (its tenant's counter of
//!   its invoice prefix, at its sequence number) or a credit note (its tenant's `INV-CN` counter, at its sequence
//!   number) (OD-BIL-10); a Reversal payment record inserts (insert-if-absent) its reversed record's marker, the
//!   BillingSystem row `tenant ‖ "INV-RV" ‖ reversed id` at 1, so one record is reversed at most once, also under
//!   concurrency (a second reversal collides on the marker: the store's `MD_CONFLICT`, or [`Refusal::StoredState`] once
//!   it is stored). Anything else is refused before any grant ([`Refusal::Unaudited`]);
//! - (S4.20 P4b2) `adjustments.create` may only insert one adjustment (`0x1E` doc_kind 1) with its own invoice's
//!   compare-and-set, Draft to Draft (the re-rated draft; `bil.adjustment.created`, 201), the invoice read in the
//!   transaction a stored Draft of the chain's tenant and namespace in the adjustment's currency; a reversal also
//!   inserts its marker `tenant ‖ "INV-RJ" ‖ reversed id` at 1 and names a stored, non-reversal adjustment of the same
//!   invoice. `reconciliations.create` may only insert one reconciliation (doc_kind 4; `bil.reconciliation.created`,
//!   200). `reconciliations.accept` may only insert UsageCorrection `0x1B` rows (source kind 4, at most
//!   [`MAX_ACCEPT_CORRECTIONS`]) that match the stored reconciliation's proposals one for one, and its marker `tenant ‖
//!   "INV-RA" ‖ reconciliation id` at 1 (`bil.reconciliation.accepted`, 200), (S4.20 P5a, XO G1/G2) with the
//!   namespace's correction sequence move and one index row per correction (`correction_seq`: the move from the stored
//!   value by exactly the corrections, so a stale or concurrent second accept fails). A `0x1B` row in any other route commit,
//!   and (#4091 M1) a finalization of `input_pages` 0 or whose pages do not hold every line past the inline ones, are
//!   refused;
//! - a commit of no writes is a replay PROBE: it reads the actor's record and writes nothing;
//! - in one transaction under the route scope (`MetadataScope::for_provider_owned_route_records`, the dispatch's
//!   principal as its actor): the actor's namespace Idempotency `0x0B` record of the key fingerprint is read first. A
//!   record of the same binding digest and route answers its stored outcome (the resource ID and the `AuditRef`),
//!   writing nothing; another digest or route is `ERR_IDEMPOTENCY_KEY_REUSED`. (S4.20 P4a) Then storage reads the
//!   stored rows the writes touch and refuses ([`Refusal::StoredState`], nothing written) a write over an invoice
//!   stored Finalized, a finalization of a stored row that is not Draft, a counter compare-and-set whose stored
//!   `last_number` is not `seq − 1` or a counter insert at a `seq` other than 1, and a document whose invoice is not a
//!   Finalized invoice of the chain's namespace in its currency (a reversal: whose reversed record is not a payment of
//!   that invoice). A stale compare-and-set or an insert over a stored row stays the store's `MD_CONFLICT`. Then the
//!   writes are queued, the T1 `audit.required` event is emitted on partition 0 and the `0x0B` record inserted, and
//!   all of it commits or nothing does: the provider's answer then carries the event's `AuditRef` (an acknowledgement
//!   after a durable audit row).
//!
//! The dispatch's fields 4 (principal) and 9 (idempotency binding) are the outer route's, byte for byte (the agent's
//! inner-hop check); a route commit without them is refused: nothing a route writes goes unaudited.

use super::{
    CheckedCommit, CheckedWrite, Failure, MdError, MetadataAuthority, MetadataScope,
    NamespaceScope, NvStxError, Refusal, TxnOptions, err, hex, put_row,
};
use nv_stx_billing::records::{
    ADJUSTMENT_REVERSAL_MARKER_PREFIX, BILLING_DOCUMENT_SCHEMA_ID,
    BILLING_SYSTEM_KIND_INVOICE_NUMBER, BILLING_SYSTEM_SCHEMA_ID, BillingDocument,
    CORRECTION_SOURCE_RECONCILIATION, CREDIT_NOTE_PREFIX, DOC_KIND_ADJUSTMENT,
    DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD, DOC_KIND_RECONCILIATION, INVOICE_SCHEMA_ID,
    Invoice, MAX_INVOICE_LINES, RECONCILIATION_ACCEPT_MARKER_PREFIX, REVERSAL_MARKER_PREFIX,
    UsageCorrection, adjustment_kind, decode_billing_document, decode_billing_system,
    decode_invoice, decode_invoice_input_page, decode_usage_correction, invoice_state,
    payment_kind,
};
use nv_stx_metadata::authority::{GuardedTxn, IdempotencyRecordKey, OutboxEventDraft};
use nv_stx_metadata::key::{AdminScope, KeyBuf};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::provider_owned::{ProviderOwnedBody, ProviderOwnedKey};
use nv_stx_mgmt_api::dispatch::DispatchRequest;
use nv_stx_mgmt_api::provider_records::CommitAnswer;
use nv_stx_types::id::{CommitId, OutboxEventId, PrincipalId};
use prost::Message as _;

/// The create route's registry operation (SEAM-17), recorded in the idempotency record and the audit details.
pub(crate) const CREATE_OPERATION: &str = "tenants.billing.invoices.create";
/// The finalize route's registry operation.
pub(crate) const FINALIZE_OPERATION: &str = "tenants.billing.invoices.finalize";
/// (S4.20 P4a) The credit-note issue route's registry operation.
pub(crate) const CREDIT_NOTE_OPERATION: &str = "tenants.billing.credit_notes.create";
/// (S4.20 P4a) The payment-record route's registry operation.
pub(crate) const PAYMENT_OPERATION: &str = "tenants.billing.payment_records.create";
/// (S4.20 P4b1) The discard route's registry operation.
pub(crate) const DISCARD_OPERATION: &str = "tenants.billing.invoices.discard";
/// The create route's registry `audit_code` (the event's `action`).
pub(crate) const CREATE_ACTION: u32 = 164;
/// The finalize route's registry `audit_code`.
pub(crate) const FINALIZE_ACTION: u32 = 165;
/// (S4.20 P4a) The credit-note issue route's registry `audit_code` (granted by the XO).
pub(crate) const CREDIT_NOTE_ACTION: u32 = 166;
/// (S4.20 P4a) The payment-record route's registry `audit_code` (granted by the XO).
pub(crate) const PAYMENT_ACTION: u32 = 167;
/// (S4.20 P4b1) The discard route's registry `audit_code` (the XO's number register).
pub(crate) const DISCARD_ACTION: u32 = 172;
/// (S4.20 P4b2) The adjustment create route's registry operation.
pub(crate) const ADJUSTMENT_OPERATION: &str = "tenants.billing.adjustments.create";
/// (S4.20 P4b2) The reconciliation create route's registry operation.
pub(crate) const RECONCILIATION_CREATE_OPERATION: &str = "tenants.billing.reconciliations.create";
/// (S4.20 P4b2) The reconciliation accept route's registry operation.
pub(crate) const RECONCILIATION_ACCEPT_OPERATION: &str = "tenants.billing.reconciliations.accept";
/// (S4.20 P4b2) The adjustment create route's registry `audit_code` (the XO's ruling of 24 November 2026).
pub(crate) const ADJUSTMENT_ACTION: u32 = 168;
/// (S4.20 P4b2) The reconciliation create route's registry `audit_code`.
pub(crate) const RECONCILIATION_CREATE_ACTION: u32 = 169;
/// (S4.20 P4b2) The reconciliation accept route's registry `audit_code`.
pub(crate) const RECONCILIATION_ACCEPT_ACTION: u32 = 170;
/// (S4.20 P4b2) The ADMINISTRATIVE UsageCorrection family (a reconciliation accept's corrections).
const FAMILY_CORRECTION: u8 = 0x1B;
/// (S4.20 P4b2; the XO's ruling of 24 November 2026: up to 16 UsageCorrectionIds per accept) The most corrections one
/// accept commit inserts.
pub(crate) const MAX_ACCEPT_CORRECTIONS: usize = 16;
/// (S4.20 P4b1) The InvoiceInputPage family (a finalized invoice's paged inputs).
const FAMILY_PAGE: u8 = 0x1D;
/// The Invoice family.
const FAMILY_INVOICE: u8 = 0x1C;
/// (S4.20 P4a) The BillingDocument family (credit notes, payment records).
const FAMILY_DOCUMENT: u8 = 0x1E;
/// The BillingSystem family (the number counters).
const FAMILY_COUNTER: u8 = 0x1F;

/// (S4.20 P4a) The outer route operation a ROUTE commit was relayed inside, as the agent's relay named it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteOp {
    InvoiceCreate,
    InvoiceFinalize,
    CreditNoteCreate,
    PaymentCreate,
    /// (S4.20 P4b1)
    InvoiceDiscard,
    /// (S4.20 P4b2)
    AdjustmentCreate,
    /// (S4.20 P4b2)
    ReconciliationCreate,
    /// (S4.20 P4b2)
    ReconciliationAccept,
}

impl RouteOp {
    /// The route of registry operation `op`; `None` for any other.
    pub(crate) fn of(op: &str) -> Option<Self> {
        match op {
            CREATE_OPERATION => Some(Self::InvoiceCreate),
            FINALIZE_OPERATION => Some(Self::InvoiceFinalize),
            CREDIT_NOTE_OPERATION => Some(Self::CreditNoteCreate),
            PAYMENT_OPERATION => Some(Self::PaymentCreate),
            DISCARD_OPERATION => Some(Self::InvoiceDiscard),
            ADJUSTMENT_OPERATION => Some(Self::AdjustmentCreate),
            RECONCILIATION_CREATE_OPERATION => Some(Self::ReconciliationCreate),
            RECONCILIATION_ACCEPT_OPERATION => Some(Self::ReconciliationAccept),
            _ => None,
        }
    }

    const fn operation(self) -> &'static str {
        match self {
            Self::InvoiceCreate => CREATE_OPERATION,
            Self::InvoiceFinalize => FINALIZE_OPERATION,
            Self::CreditNoteCreate => CREDIT_NOTE_OPERATION,
            Self::PaymentCreate => PAYMENT_OPERATION,
            Self::InvoiceDiscard => DISCARD_OPERATION,
            Self::AdjustmentCreate => ADJUSTMENT_OPERATION,
            Self::ReconciliationCreate => RECONCILIATION_CREATE_OPERATION,
            Self::ReconciliationAccept => RECONCILIATION_ACCEPT_OPERATION,
        }
    }
}

/// The dispatch's attribution and replay binding (fields 4 and 9), as the agent filled them, and (S4.20 P4a) the outer
/// route operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RouteCaller {
    pub(crate) principal: PrincipalId,
    pub(crate) fingerprint: [u8; 8],
    pub(crate) digest: [u8; 32],
    pub(crate) actor_key_digest: Option<[u8; 32]>,
    pub(crate) route: RouteOp,
}

/// The one audited transition of a route commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Transition {
    /// An insert of a Draft at revision 1.
    Drafted,
    /// A compare-and-set to Finalized.
    Finalized,
    /// (S4.20 P4a) An insert of a credit note (doc_kind 2).
    CreditNoteIssued,
    /// (S4.20 P4a) An insert of a payment record (doc_kind 3).
    PaymentRecorded,
    /// (S4.20 P4b1) A compare-and-set of a Draft to Discarded.
    Discarded,
    /// (S4.20 P4b2) An insert of an adjustment (doc_kind 1) with its draft's compare-and-set, Draft to Draft.
    AdjustmentCreated,
    /// (S4.20 P4b2) An insert of a reconciliation (doc_kind 4).
    ReconciliationCreated,
    /// (S4.20 P4b2) A reconciliation's accept: its corrections' inserts and its accept marker.
    ReconciliationAccepted,
}

impl Transition {
    const fn route(self) -> RouteOp {
        match self {
            Self::Drafted => RouteOp::InvoiceCreate,
            Self::Finalized => RouteOp::InvoiceFinalize,
            Self::CreditNoteIssued => RouteOp::CreditNoteCreate,
            Self::PaymentRecorded => RouteOp::PaymentCreate,
            Self::Discarded => RouteOp::InvoiceDiscard,
            Self::AdjustmentCreated => RouteOp::AdjustmentCreate,
            Self::ReconciliationCreated => RouteOp::ReconciliationCreate,
            Self::ReconciliationAccepted => RouteOp::ReconciliationAccept,
        }
    }
    const fn action(self) -> u32 {
        match self {
            Self::Drafted => CREATE_ACTION,
            Self::Finalized => FINALIZE_ACTION,
            Self::CreditNoteIssued => CREDIT_NOTE_ACTION,
            Self::PaymentRecorded => PAYMENT_ACTION,
            Self::Discarded => DISCARD_ACTION,
            Self::AdjustmentCreated => ADJUSTMENT_ACTION,
            Self::ReconciliationCreated => RECONCILIATION_CREATE_ACTION,
            Self::ReconciliationAccepted => RECONCILIATION_ACCEPT_ACTION,
        }
    }
    const fn status(self) -> u32 {
        match self {
            Self::Finalized
            | Self::Discarded
            | Self::ReconciliationCreated
            | Self::ReconciliationAccepted => 200,
            Self::Drafted
            | Self::CreditNoteIssued
            | Self::PaymentRecorded
            | Self::AdjustmentCreated => 201,
        }
    }
}

/// (S4.20 P4a) The row a transition writes: an invoice or a billing document, or (S4.20 P4b2) a reconciliation's
/// accept (the reconciliation and the corrections its commit inserts).
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Written {
    Invoice(Invoice),
    Document(BillingDocument),
    Accepted {
        reconciliation_id: Vec<u8>,
        corrections: Vec<UsageCorrection>,
    },
}

impl Written {
    /// The 16-byte resource ID (the invoice's, the document's, or the accepted reconciliation's).
    fn resource_id(&self) -> &[u8] {
        match self {
            Self::Invoice(i) => &i.invoice_id,
            Self::Document(d) => &d.doc_id,
            Self::Accepted {
                reconciliation_id, ..
            } => reconciliation_id,
        }
    }

    /// The resource's revision after the transition (a document is inserted once, at 1; an accepted reconciliation's
    /// ETag is 2).
    fn revision(&self) -> u64 {
        match self {
            Self::Invoice(i) => i.revision,
            Self::Document(_) => 1,
            Self::Accepted { .. } => 2,
        }
    }
}

/// A route commit, checked: its caller and its transition (`None`: the replay probe of no writes) with the row written.
#[derive(Clone, Debug, PartialEq)]
pub(crate) struct RouteCommit {
    pub(crate) caller: RouteCaller,
    pub(crate) transition: Option<(Transition, Written)>,
}

/// The dispatch's [`RouteCaller`]: a SEAM-02 principal (field 4), a well-formed binding (field 9) and (S4.20 P4a) a
/// route operation of [`RouteOp`].
fn route_caller(request: &DispatchRequest, route: Option<&str>) -> Option<RouteCaller> {
    let principal = request.principal.as_ref()?.to_domain()?.principal;
    let binding = request.idempotency.as_ref()?;
    let fingerprint = binding.fingerprint()?;
    let digest = <[u8; 32]>::try_from(binding.binding_digest.as_slice()).ok()?;
    if digest == [0; 32] || !binding.actor_key_digest_ok() {
        return None;
    }
    Some(RouteCaller {
        principal,
        fingerprint,
        digest,
        actor_key_digest: binding.actor_key_digest(),
        route: RouteOp::of(route?)?,
    })
}

/// The transition `w` (an Invoice write) is, for `caller` in `ns`.
fn transition_of(
    w: &CheckedWrite,
    caller: &RouteCaller,
    ns: &NamespaceScope,
) -> Result<(Transition, Invoice), Refusal> {
    let invoice = decode_invoice(&w.body).map_err(|_| Refusal::Undecodable)?;
    // SEAM-03 INV-MD-05: the invoice names the chain's namespace (ownership in key and value: the tenant is checked by
    // the row's own rule)
    match invoice.namespace() {
        Ok(Some(n)) if n == *ns.namespace.as_bytes() => {}
        _ => return Err(Refusal::OtherNamespace),
    }
    // SEAM-18 INV-TEL-02: every field the audit event names is checked here, before any grant, so the event's codec
    // never refuses inside the transaction
    let t = match (w.expected, invoice.state, &invoice.finalization) {
        (None, invoice_state::DRAFT, None)
            if invoice.revision == 1
                && invoice.period_start_ms >= 0
                && invoice.period_end_ms > invoice.period_start_ms =>
        {
            Transition::Drafted
        }
        // SEAM-25 INV-BIL-08: the FinalizationRecord is this dispatch's: its actor and its key fingerprint; (S4.20
        // P4a) its prefix is an invoice prefix (`A-Z0-9`), never the credit notes' counter
        (Some(_), invoice_state::FINALIZED, Some(f))
            if invoice.revision >= 2
                && f.actor.as_slice() == caller.principal.as_bytes().as_slice()
                && f.idempotency_key == idem_key_of(&caller.fingerprint)
                && f.seq >= 1
                && (1..=64).contains(&f.number.len())
                && (1..=16).contains(&f.prefix.len())
                && f.prefix
                    .bytes()
                    .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit())
                && f.inputs_digest.len() == 32 =>
        {
            Transition::Finalized
        }
        // SEAM-25 INV-BIL-08: (S4.20 P4b1) a discard is a compare-and-set to Discarded carrying no FinalizationRecord;
        // `stored_rules` holds that the stored row is a Draft at the revision named
        (Some(_), invoice_state::DISCARDED, None) if invoice.revision >= 2 => Transition::Discarded,
        // SEAM-25 INV-BIL-10: (S4.20 P4b2) an adjustment re-rates its draft: a compare-and-set Draft to Draft carrying
        // no FinalizationRecord, inside the adjustment route only (`check_route_commit` pairs it with the document)
        (Some(_), invoice_state::DRAFT, None)
            if invoice.revision >= 2 && caller.route == RouteOp::AdjustmentCreate =>
        {
            Transition::AdjustmentCreated
        }
        _ => return Err(Refusal::Unaudited),
    };
    Ok((t, invoice))
}

/// (S4.20 P4b2) A reconciliation accept's writes (module docs): only UsageCorrection `0x1B` inserts naming one
/// reconciliation (its source kind 4, this namespace) and exactly one accept marker, the BillingSystem insert `tenant ‖
/// "INV-RA" ‖ reconciliation_id` at 1 (`counter_bound`); storage ties the corrections to the stored proposals, one for
/// one, in the transaction (`accept_rules`).
fn accept_of(
    checked: &CheckedCommit,
    ns: &NamespaceScope,
) -> Result<(Transition, Written), Refusal> {
    let mut corrections = Vec::new();
    let mut marker = None;
    for w in &checked.writes {
        match w.family {
            // (S4.20 P5a, XO G1/G2) the correction sequence's move and index rows: `correction_seq` judges them
            FAMILY_COUNTER if super::correction_seq::is_sequence_row(w, ns) => {}
            FAMILY_CORRECTION if w.expected.is_none() => {
                let c = decode_usage_correction(&w.body).map_err(|_| Refusal::Undecodable)?;
                if c.namespace_id.as_slice() != ns.namespace.as_bytes().as_slice()
                    || c.source_cursor_kind != CORRECTION_SOURCE_RECONCILIATION
                {
                    return Err(Refusal::Unaudited);
                }
                corrections.push(c);
            }
            FAMILY_COUNTER if marker.is_none() && w.expected.is_none() => {
                let m = decode_billing_system(&w.body).map_err(|_| Refusal::Undecodable)?;
                let rest = m
                    .key
                    .get(16..)
                    .and_then(|r| r.strip_prefix(RECONCILIATION_ACCEPT_MARKER_PREFIX.as_bytes()))
                    .filter(|id| id.len() == 16)
                    .ok_or(Refusal::Unaudited)?;
                if m.key.get(..16) != Some(ns.tenant.as_bytes().as_slice()) || m.last_number != 1 {
                    return Err(Refusal::Unaudited);
                }
                marker = Some(rest.to_vec());
            }
            _ => return Err(Refusal::Unaudited),
        }
    }
    let reconciliation_id = marker.ok_or(Refusal::Unaudited)?;
    if corrections.len() > MAX_ACCEPT_CORRECTIONS
        || corrections
            .iter()
            .any(|c| c.reconciliation_id != reconciliation_id)
    {
        return Err(Refusal::Unaudited);
    }
    Ok((
        Transition::ReconciliationAccepted,
        Written::Accepted {
            reconciliation_id,
            corrections,
        },
    ))
}

/// (S4.20 P4a) The transition `w` (a BillingDocument write) is, for `caller` in `ns`: an insert of the route's own
/// doc_kind, in the chain's namespace, naming this dispatch's principal and key fingerprint.
fn document_of(
    w: &CheckedWrite,
    caller: &RouteCaller,
    ns: &NamespaceScope,
) -> Result<(Transition, BillingDocument), Refusal> {
    let d = decode_billing_document(&w.body).map_err(|_| Refusal::Undecodable)?;
    if d.namespace().ok() != Some(*ns.namespace.as_bytes()) {
        return Err(Refusal::OtherNamespace);
    }
    let t = match (caller.route, d.doc_kind) {
        (RouteOp::CreditNoteCreate, DOC_KIND_CREDIT_NOTE) => Transition::CreditNoteIssued,
        (RouteOp::PaymentCreate, DOC_KIND_PAYMENT_RECORD) => Transition::PaymentRecorded,
        // (S4.20 P4b2)
        (RouteOp::AdjustmentCreate, DOC_KIND_ADJUSTMENT) => Transition::AdjustmentCreated,
        (RouteOp::ReconciliationCreate, DOC_KIND_RECONCILIATION) => {
            Transition::ReconciliationCreated
        }
        _ => return Err(Refusal::Unaudited),
    };
    // SEAM-25 INV-BIL-10: inserted, never replaced; the document is this dispatch's
    if w.expected.is_some()
        || d.actor.as_slice() != caller.principal.as_bytes().as_slice()
        || d.idempotency_key != idem_key_of(&caller.fingerprint)
    {
        return Err(Refusal::Unaudited);
    }
    Ok((t, d))
}

/// SEAM-25 OD-BIL-10: the number counters move only with a finalization or a credit note, to exactly its number: a
/// draft or a payment commit writes no `0x1F` row, a finalization exactly one (its tenant's counter of its prefix at its
/// sequence number) and a credit note exactly one (its tenant's `INV-CN` counter at its sequence number).
fn counter_bound(
    checked: &CheckedCommit,
    transition: Option<&(Transition, Written)>,
    ns: &NamespaceScope,
) -> Result<(), Refusal> {
    let mut counters = checked.writes.iter().filter(|w| w.family == FAMILY_COUNTER);
    let one = |prefix: &[u8], seq: u64, w: &CheckedWrite| -> Result<bool, Refusal> {
        let c = decode_billing_system(&w.body).map_err(|_| Refusal::Undecodable)?;
        // (S4.20 P5a) a number counter or marker is kind 1, never a correction index row
        Ok(c.kind == BILLING_SYSTEM_KIND_INVOICE_NUMBER
            && c.key == [ns.tenant.as_bytes().as_slice(), prefix].concat()
            && c.last_number == seq)
    };
    let ok = match transition {
        None => checked.writes.is_empty(),
        // SEAM-25 INV-BIL-10: (S4.20 P4a) a reversal inserts its reversed record's marker, `tenant ‖ "INV-RV" ‖ id` at
        // 1, insert-if-absent: a second reversal of one record collides on it (concurrently the store's MD_CONFLICT,
        // afterwards refused from the stored row), so a payment is reversed at most once
        Some((Transition::PaymentRecorded, Written::Document(d)))
            if d.payment
                .as_ref()
                .is_some_and(|p| p.kind == payment_kind::REVERSAL) =>
        {
            let reverses = d
                .payment
                .as_ref()
                .map(|p| p.reverses.clone())
                .unwrap_or_default();
            match (counters.next(), counters.next()) {
                (Some(w), None) if w.expected.is_none() && reverses.len() == 16 => one(
                    &[REVERSAL_MARKER_PREFIX.as_bytes(), reverses.as_slice()].concat(),
                    1,
                    w,
                )?,
                _ => false,
            }
        }
        // SEAM-25 INV-BIL-10: (S4.20 P4b2) an adjustment's reversal inserts its reversed adjustment's marker, `tenant ‖
        // "INV-RJ" ‖ id` at 1, so an adjustment is reversed at most once; any other adjustment moves no counter
        Some((Transition::AdjustmentCreated, Written::Document(d))) => {
            match (d.adjustment.as_ref(), counters.next(), counters.next()) {
                (Some(a), Some(w), None)
                    if a.kind == adjustment_kind::REVERSAL
                        && w.expected.is_none()
                        && a.reverses.len() == 16 =>
                {
                    one(
                        &[
                            ADJUSTMENT_REVERSAL_MARKER_PREFIX.as_bytes(),
                            a.reverses.as_slice(),
                        ]
                        .concat(),
                        1,
                        w,
                    )?
                }
                (Some(a), None, _) => a.kind != adjustment_kind::REVERSAL,
                _ => false,
            }
        }
        // (S4.20 P4b2) an accept inserts its reconciliation's marker, `tenant ‖ "INV-RA" ‖ id` at 1: a second accept
        // collides on it; (S4.20 P5a) beside its correction sequence move and index rows (`correction_seq`'s)
        Some((
            Transition::ReconciliationAccepted,
            Written::Accepted {
                reconciliation_id, ..
            },
        )) => {
            let mut markers = counters.filter(|w| !super::correction_seq::is_sequence_row(w, ns));
            match (markers.next(), markers.next()) {
                (Some(w), None) if w.expected.is_none() => one(
                    &[
                        RECONCILIATION_ACCEPT_MARKER_PREFIX.as_bytes(),
                        reconciliation_id.as_slice(),
                    ]
                    .concat(),
                    1,
                    w,
                )?,
                _ => false,
            }
        }
        Some((
            Transition::Drafted
            | Transition::PaymentRecorded
            | Transition::Discarded
            | Transition::ReconciliationCreated,
            _,
        )) => counters.next().is_none(),
        Some((Transition::Finalized, Written::Invoice(invoice))) => {
            match (counters.next(), counters.next()) {
                (Some(w), None) => {
                    let f = invoice.finalization.as_ref().ok_or(Refusal::Unaudited)?;
                    one(f.prefix.as_bytes(), f.seq, w)?
                }
                _ => false,
            }
        }
        Some((Transition::CreditNoteIssued, Written::Document(d))) => {
            match (counters.next(), counters.next(), d.credit_note.as_ref()) {
                (Some(w), None, Some(c)) => one(CREDIT_NOTE_PREFIX.as_bytes(), c.seq, w)?,
                _ => false,
            }
        }
        Some(_) => false,
    };
    if ok { Ok(()) } else { Err(Refusal::Unaudited) }
}

/// SEAM-25 §3.24: (S4.20 P4b1) InvoiceInputPage `0x1D` rows are written once, only by a finalization, in its own
/// commit: exactly the FinalizationRecord's `input_pages` inserts, pages `0..input_pages` each once (contiguous from
/// 0), each naming the finalized invoice (its tenant is the key's by the row's own rule; its 60 KiB bound is its codec's).
/// Any other route commit carries none.
fn page_bound(
    checked: &CheckedCommit,
    transition: Option<&(Transition, Written)>,
) -> Result<(), Refusal> {
    let pages: Vec<&CheckedWrite> = checked
        .writes
        .iter()
        .filter(|w| w.family == FAMILY_PAGE)
        .collect();
    let Some((Transition::Finalized, Written::Invoice(invoice))) = transition else {
        return if pages.is_empty() {
            Ok(())
        } else {
            Err(Refusal::Unaudited)
        };
    };
    let want = invoice.finalization.as_ref().map_or(0, |f| f.input_pages);
    // SEAM-25 INV-BIL-08: (S4.20 P4b2, #4091 M1) a finalization writes at least one page (the interval digests ride
    // there), never `input_pages = 0`
    if want == 0 || u32::try_from(pages.len()).ok() != Some(want) {
        return Err(Refusal::Unaudited);
    }
    let mut seen = vec![false; pages.len()];
    let mut paged_lines: usize = 0;
    for w in pages {
        let p = decode_invoice_input_page(&w.body).map_err(|_| Refusal::Undecodable)?;
        let slot = usize::try_from(p.page)
            .ok()
            .and_then(|at| seen.get_mut(at))
            .ok_or(Refusal::Unaudited)?;
        if w.expected.is_some() || p.invoice_id != invoice.invoice_id || *slot {
            return Err(Refusal::Unaudited);
        }
        *slot = true;
        paged_lines = paged_lines.saturating_add(p.lines.len());
    }
    // (#4091 M1) the pages hold every line past the inline ones: the invoice's `line_count` is covered, no more and no
    // fewer (a legacy row's 0 is its inline count)
    let line_count = if invoice.line_count == 0 {
        invoice.lines.len()
    } else {
        usize::try_from(invoice.line_count).map_err(|_| Refusal::Unaudited)?
    };
    if paged_lines != line_count.saturating_sub(MAX_INVOICE_LINES) {
        return Err(Refusal::Unaudited);
    }
    Ok(())
}

/// (S4.20 P4b2) UsageCorrection `0x1B` rows ride only a reconciliation accept (its own corrections, `accept_of`); any
/// other route commit carries none.
fn correction_bound(
    checked: &CheckedCommit,
    transition: Option<&(Transition, Written)>,
) -> Result<(), Refusal> {
    let any = checked.writes.iter().any(|w| w.family == FAMILY_CORRECTION);
    match transition {
        Some((Transition::ReconciliationAccepted, _)) => Ok(()),
        _ if any => Err(Refusal::Unaudited),
        _ => Ok(()),
    }
}

/// A route commit's checks, after [`super::check_commit`] and before any grant (module docs).
///
/// # Errors
/// [`Refusal::Unaudited`] for a commit with no principal, binding or route operation, a write the route does not make
/// (an Invoice write on a document route, a document on an invoice route, more than one of either), or another
/// transition; [`Refusal::OtherNamespace`] for an invoice or document of another namespace.
pub(crate) fn check_route_commit(
    request: &DispatchRequest,
    route: Option<&str>,
    ns: &NamespaceScope,
    checked: &CheckedCommit,
) -> Result<RouteCommit, Refusal> {
    let caller = route_caller(request, route).ok_or(Refusal::Unaudited)?;
    let of = |family: u8| checked.writes.iter().filter(move |w| w.family == family);
    let (mut invoices, mut docs) = (of(FAMILY_INVOICE), of(FAMILY_DOCUMENT));
    let transition = match (
        caller.route,
        invoices.next(),
        invoices.next(),
        docs.next(),
        docs.next(),
    ) {
        (_, None, _, None, _) if checked.writes.is_empty() => None,
        (
            RouteOp::InvoiceCreate | RouteOp::InvoiceFinalize | RouteOp::InvoiceDiscard,
            Some(w),
            None,
            None,
            _,
        ) => {
            let (t, i) = transition_of(w, &caller, ns)?;
            Some((t, Written::Invoice(i)))
        }
        (
            RouteOp::CreditNoteCreate | RouteOp::PaymentCreate | RouteOp::ReconciliationCreate,
            None,
            _,
            Some(w),
            None,
        ) => {
            let (t, d) = document_of(w, &caller, ns)?;
            Some((t, Written::Document(d)))
        }
        // SEAM-25 INV-BIL-10: (S4.20 P4b2) an adjustment: its document's insert and its draft's compare-and-set, Draft
        // to Draft, of the document's own invoice
        (RouteOp::AdjustmentCreate, Some(iw), None, Some(dw), None) => {
            let (t, d) = document_of(dw, &caller, ns)?;
            let (ti, i) = transition_of(iw, &caller, ns)?;
            if ti != Transition::AdjustmentCreated || i.invoice_id != d.invoice_id {
                return Err(Refusal::Unaudited);
            }
            Some((t, Written::Document(d)))
        }
        // (S4.20 P4b2) a reconciliation accept: corrections and its marker only
        (RouteOp::ReconciliationAccept, None, _, None, _) => Some(accept_of(checked, ns)?),
        _ => return Err(Refusal::Unaudited),
    };
    // SEAM-25 INV-BIL-08: (S4.20 P4a, P3's storage MED) the transition is the outer route's: a create inserts only a
    // Draft, a finalize only finalizes, a document route inserts only its own document
    if let Some((t, _)) = &transition
        && t.route() != caller.route
    {
        return Err(Refusal::Unaudited);
    }
    counter_bound(checked, transition.as_ref(), ns)?;
    page_bound(checked, transition.as_ref())?;
    correction_bound(checked, transition.as_ref())?;
    Ok(RouteCommit { caller, transition })
}

/// What the T1 event names beside the transition: the kernel-minted IDs, this process's node and boot, the
/// namespace's policy generation, the dispatch's request ID and the time it occurred.
#[derive(Clone, Copy, Debug)]
pub(crate) struct EventIds {
    pub(crate) event_id: [u8; 16],
    pub(crate) outbox_event_id: OutboxEventId,
    pub(crate) commit: CommitId,
    pub(crate) policy_generation: u64,
    pub(crate) node: [u8; 16],
    pub(crate) boot_epoch: u32,
    pub(crate) scope: NamespaceScope,
    pub(crate) request_id: [u8; 16],
    pub(crate) occurred_unix_ns: i64,
}

/// The unencoded `bil.*` event of `t` on `written` by `caller`: ids, counters and numbers only, never an amount or an
/// external reference (SEAM-25 INV-BIL-15).
pub(crate) fn event(
    ids: &EventIds,
    caller: &RouteCaller,
    t: Transition,
    written: &Written,
) -> nv_stx_telemetry::audit::proto::AuditEvent {
    use nv_stx_telemetry::audit::proto::{
        self, actor::Actor as ActorForm, audit_details::Details, audit_outcome::Outcome,
        audit_source::Source, mode_stamp::Mode,
    };
    let common = Some(proto::MgtCommon {
        origin: proto::MgtOrigin::HttpCluster as i32,
        operation_name: t.route().operation().into(),
        route_registry_version: u32::from(nv_stx_mgmt_api::generated::routes::REGISTRY_VERSION),
        accepted_async: false,
    });
    let namespace_id = ids.scope.namespace.as_bytes().to_vec();
    let key_fingerprint = caller.fingerprint.to_vec();
    let (details, kind_code, resource_kind) = match written {
        Written::Invoice(invoice) => {
            let development = invoice.development_clock || invoice.development_interval;
            match (t, &invoice.finalization) {
                (Transition::Finalized, Some(f)) => (
                    Details::BilInvoiceFinalized(proto::BilInvoiceFinalized {
                        common,
                        namespace_id,
                        invoice_id: invoice.invoice_id.clone(),
                        revision: invoice.revision,
                        number: f.number.clone(),
                        seq: f.seq,
                        inputs_digest: f.inputs_digest.clone(),
                        key_fingerprint,
                        development,
                    }),
                    nv_stx_telemetry::audit::kinds::BIL_INVOICE_FINALIZED,
                    "invoice",
                ),
                // (S4.20 P4b1) ids and the revision only
                (Transition::Discarded, _) => (
                    Details::BilInvoiceDiscarded(proto::BilInvoiceDiscarded {
                        common,
                        namespace_id,
                        invoice_id: invoice.invoice_id.clone(),
                        revision: invoice.revision,
                        key_fingerprint,
                    }),
                    nv_stx_telemetry::audit::kinds::BIL_INVOICE_DISCARDED,
                    "invoice",
                ),
                _ => (
                    Details::BilInvoiceDrafted(proto::BilInvoiceDrafted {
                        common,
                        namespace_id,
                        invoice_id: invoice.invoice_id.clone(),
                        revision: invoice.revision,
                        period_start_ms: invoice.period_start_ms,
                        period_end_ms: invoice.period_end_ms,
                        key_fingerprint,
                        development,
                    }),
                    nv_stx_telemetry::audit::kinds::BIL_INVOICE_DRAFTED,
                    "invoice",
                ),
            }
        }
        // (S4.20 P4b2) ids, kinds and counts only: never an amount, a reason text or an estimate basis
        Written::Document(d) if d.adjustment.is_some() => {
            let a = d.adjustment.as_ref();
            (
                Details::BilAdjustmentCreated(proto::BilAdjustmentCreated {
                    common,
                    namespace_id,
                    adjustment_id: d.doc_id.clone(),
                    invoice_id: d.invoice_id.clone(),
                    adjustment_kind: a.map_or(0, |a| a.kind),
                    gap_count: a.map_or(0, |a| u32::try_from(a.gap_ids.len()).unwrap_or(u32::MAX)),
                    reverses: a.map_or_else(Vec::new, |a| a.reverses.clone()),
                    key_fingerprint,
                }),
                nv_stx_telemetry::audit::kinds::BIL_ADJUSTMENT_CREATED,
                "adjustment",
            )
        }
        Written::Document(d) if d.reconciliation.is_some() => {
            let r = d.reconciliation.as_ref();
            (
                Details::BilReconciliationCreated(proto::BilReconciliationCreated {
                    common,
                    namespace_id,
                    reconciliation_id: d.doc_id.clone(),
                    interval_start_ms: r.map_or(0, |r| r.interval_start_ms),
                    interval_end_ms: r.map_or(0, |r| r.interval_end_ms),
                    buckets_compared: r.map_or(0, |r| r.buckets_compared),
                    proposals: r
                        .map_or(0, |r| u32::try_from(r.proposals.len()).unwrap_or(u32::MAX)),
                    key_fingerprint,
                }),
                nv_stx_telemetry::audit::kinds::BIL_RECONCILIATION_CREATED,
                "reconciliation",
            )
        }
        Written::Accepted {
            reconciliation_id,
            corrections,
        } => (
            Details::BilReconciliationAccepted(proto::BilReconciliationAccepted {
                common,
                namespace_id,
                reconciliation_id: reconciliation_id.clone(),
                correction_ids: corrections
                    .iter()
                    .flat_map(|c| c.correction_id.iter().copied())
                    .collect(),
                key_fingerprint,
            }),
            nv_stx_telemetry::audit::kinds::BIL_RECONCILIATION_ACCEPTED,
            "reconciliation",
        ),
        Written::Document(d) => match (&d.credit_note, &d.payment) {
            (Some(c), _) => (
                Details::BilCreditNoteIssued(proto::BilCreditNoteIssued {
                    common,
                    namespace_id,
                    credit_note_id: d.doc_id.clone(),
                    invoice_id: d.invoice_id.clone(),
                    number: c.number.clone(),
                    seq: c.seq,
                    key_fingerprint,
                }),
                nv_stx_telemetry::audit::kinds::BIL_CREDIT_NOTE_ISSUED,
                "credit_note",
            ),
            (None, p) => (
                Details::BilPaymentRecorded(proto::BilPaymentRecorded {
                    common,
                    namespace_id,
                    payment_record_id: d.doc_id.clone(),
                    invoice_id: d.invoice_id.clone(),
                    payment_kind: p.as_ref().map_or(0, |p| p.kind),
                    reverses: p.as_ref().map_or_else(Vec::new, |p| p.reverses.clone()),
                    key_fingerprint,
                }),
                nv_stx_telemetry::audit::kinds::BIL_PAYMENT_RECORDED,
                "payment_record",
            ),
        },
    };
    proto::AuditEvent {
        schema_version: nv_stx_telemetry::audit::SCHEMA_VERSION,
        event_id: ids.event_id.to_vec(),
        kind_code,
        stream: Some(super::super::profile_stream(ids.scope)),
        occurred_unix_ns: ids.occurred_unix_ns,
        clock: Some(proto::ClockQualityStamp {
            state: proto::ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        }),
        source: Some(proto::AuditSource {
            source: Some(Source::Live(proto::LiveSource {
                node_id: ids.node.to_vec(),
                service: "storage".into(),
                boot_epoch: u64::from(ids.boot_epoch),
                console_id: Vec::new(),
            })),
        }),
        actor: Some(proto::Actor {
            actor: Some(ActorForm::Principal(proto::PrincipalActor {
                principal_id: caller.principal.as_bytes().to_vec(),
                ..Default::default()
            })),
        }),
        target: Some(proto::AuditTarget {
            scope: Some(super::super::namespace_scope(ids.scope)),
            resource_kind: resource_kind.into(),
            resource_id: written.resource_id().to_vec(),
        }),
        action: t.action(),
        outcome: Some(proto::AuditOutcome {
            outcome: Some(Outcome::Succeeded(proto::Succeeded {})),
        }),
        request_id: ids.request_id.to_vec(),
        idempotency_digest: caller
            .actor_key_digest
            .map_or_else(Vec::new, |d| d.to_vec()),
        mode: Some(proto::ModeStamp {
            mode: Some(Mode::Production(proto::Production {})),
        }),
        details: Some(proto::AuditDetails {
            details: Some(details),
        }),
        ..Default::default()
    }
}

/// The hex of the `AuditRef` of the T1 event `event_id` at (`partition`, `commit_order`) in `scope`'s stream.
fn audit_ref_hex(
    scope: NamespaceScope,
    event_id: &[u8],
    partition: u32,
    commit_order: u64,
) -> String {
    use nv_stx_telemetry::audit::proto::{AuditRef, OutboxPosition, audit_ref::Position};
    hex(&AuditRef {
        stream: Some(super::super::profile_stream(scope)),
        event_id: event_id.to_vec(),
        position: Some(Position::Outbox(OutboxPosition {
            partition,
            commit_order,
        })),
    }
    .encode_to_vec())
}

fn code(c: nv_stx_errors::ErrorCode) -> MdError {
    NvStxError::builder(c).build()
}

/// The idempotency record's key: the actor's, of the key fingerprint's hex.
fn idem_key(caller: &RouteCaller) -> IdempotencyRecordKey {
    IdempotencyRecordKey {
        actor_id: *caller.principal.as_bytes(),
        idem_key: idem_key_of(&caller.fingerprint),
    }
}

/// The replay answer of the stored record `r` for a commit expecting `operation`.
fn replayed(
    r: &IdempotencyRecord,
    caller: &RouteCaller,
    operation: &str,
    scope: NamespaceScope,
) -> Result<CommitAnswer, MdError> {
    // SEAM-20 INV-ERR-24: a key reused for another request is refused, never answered
    if r.binding_digest.as_slice() != caller.digest.as_slice() || r.operation != operation {
        return Err(code(err::ERR_IDEMPOTENCY_KEY_REUSED));
    }
    if r.resource_id.len() != 16 || r.audit_event_id.len() != 16 {
        return Err(MdError::from(
            nv_stx_metadata::error::MdCodecError::ValueMalformed(
                "idempotency record names no outcome",
            ),
        ));
    }
    Ok(CommitAnswer {
        written: 0,
        acked_order: None,
        audit_ref: Some(audit_ref_hex(
            scope,
            &r.audit_event_id,
            r.audit_partition,
            r.audit_commit_order,
        )),
        replayed_resource: Some(hex(&r.resource_id)),
    })
}

/// The route commit `rc` of `c` in one transaction under `scope` (module docs).
///
/// # Errors
/// `ERR_IDEMPOTENCY_KEY_REUSED`; [`Refusal::StoredState`]; `ERR_INTERNAL` when the SEAM-18 codec refuses the event; the
/// store's errors (`MD_CONFLICT` for a stale compare-and-set or an existing key). Nothing is written on any error.
pub(crate) async fn commit_route<M: MetadataAuthority>(
    md: &M,
    scope: &MetadataScope,
    c: &CheckedCommit,
    rc: &RouteCommit,
    ids: &EventIds,
) -> Result<CommitAnswer, Failure> {
    let mut t = md
        .begin(scope, TxnOptions::publication(scope.deadline()))
        .await?;
    let r = route_in(&mut t, c, rc, ids).await;
    match r {
        Ok((answer, true)) => {
            t.commit(None).await?;
            Ok(answer)
        }
        Ok((answer, false)) => {
            let _ = t.rollback().await;
            Ok(answer)
        }
        Err(e) => {
            let _ = t.rollback().await;
            Err(e)
        }
    }
}

/// A stored row's body and revision at `key`, read in `t` (`None`: absent).
async fn stored<T: GuardedTxn, const F: u8, const S: u16>(
    t: &mut T,
    key: &[u8],
) -> Result<Option<(Vec<u8>, u64)>, MdError> {
    Ok(
        t.get::<ProviderOwnedBody<F, S>>(&ProviderOwnedKey::<F>::new(key.to_vec()))
            .await?
            .map(|v| (v.record.as_bytes().to_vec(), v.revision)),
    )
}

/// (S4.20 P4a, P3's storage MED) Each write's stored row, read in this transaction, admits the transition (module
/// docs). A write whose expectation the stored row does not meet (a stale compare-and-set, an insert over a row) is left
/// to the store, which refuses it `MD_CONFLICT` at commit.
async fn stored_rules<T: GuardedTxn>(
    t: &mut T,
    c: &CheckedCommit,
    rc: &RouteCommit,
    ns: &NamespaceScope,
) -> Result<(), Failure> {
    let refused = || {
        tracing::warn!(
            route = rc.caller.route.operation(),
            "provider records: a route commit the stored rows do not admit; refused, nothing written"
        );
        Failure::Refused(Refusal::StoredState)
    };
    // SEAM-25 INV-BIL-12: (S4.20 P5a, XO G1) an accept's correction sequence moves from the stored value by exactly
    // its corrections: a stale accept, or the second of two concurrent ones, is refused or loses the CAS
    super::correction_seq::check_stored(t, &c.writes, ns).await?;
    for w in &c.writes {
        match w.family {
            // (S4.20 P5a) judged by `correction_seq` above
            FAMILY_COUNTER if super::correction_seq::is_sequence_row(w, ns) => {}
            FAMILY_INVOICE => {
                let Some((body, revision)) =
                    stored::<T, FAMILY_INVOICE, INVOICE_SCHEMA_ID>(t, &w.key).await?
                else {
                    continue;
                };
                let s = decode_invoice(&body).map_err(|_| refused())?;
                // SEAM-25 INV-BIL-08: (a) a Finalized invoice is never written again, under any expectation; (S4.20
                // P4b1) nor a Discarded one (never finalized, credited or paid)
                if s.state == invoice_state::FINALIZED || s.state == invoice_state::DISCARDED {
                    return Err(refused());
                }
                // (b) a finalization (or, S4.20 P4b1, a discard) moves a stored Draft (at the revision it names;
                // another revision is the store's MD_CONFLICT)
                if w.expected == Some(revision) && s.state != invoice_state::DRAFT {
                    return Err(refused());
                }
            }
            // SEAM-25 INV-BIL-08: (S4.20 P4b1, §3.24) an input page is inserted once (an existing page is the store's
            // MD_CONFLICT); `page_bound` tied it to this finalization
            FAMILY_PAGE => {}
            FAMILY_COUNTER => {
                let new = decode_billing_system(&w.body).map_err(|_| refused())?;
                let row = stored::<T, FAMILY_COUNTER, BILLING_SYSTEM_SCHEMA_ID>(t, &w.key).await?;
                // SEAM-25 OD-BIL-10: (b) gap-free: the first number is 1, each later one the stored one plus 1
                // (S4.20 P4a) a reversal marker over a stored one: the record is already reversed
                // (S4.20 P4b2) and an adjustment's reversal marker or a reconciliation's accept marker
                let marker = new.key.get(16..).is_some_and(|rest| {
                    [
                        REVERSAL_MARKER_PREFIX,
                        ADJUSTMENT_REVERSAL_MARKER_PREFIX,
                        RECONCILIATION_ACCEPT_MARKER_PREFIX,
                    ]
                    .iter()
                    .any(|p| rest.starts_with(p.as_bytes()))
                });
                let ok = match (w.expected, row) {
                    (None, None) => new.last_number == 1,
                    (None, Some(_)) if marker => false,
                    (Some(e), Some((body, revision))) if e == revision => {
                        let s = decode_billing_system(&body).map_err(|_| refused())?;
                        s.last_number.checked_add(1) == Some(new.last_number)
                    }
                    _ => true,
                };
                if !ok {
                    return Err(refused());
                }
            }
            FAMILY_DOCUMENT => {
                let Some((_, Written::Document(d))) = &rc.transition else {
                    return Err(refused());
                };
                match d.doc_kind {
                    DOC_KIND_ADJUSTMENT => adjustment_rules(t, d, ns).await?,
                    // (S4.20 P4b2) a reconciliation names no invoice: inserted once (an existing key is the store's
                    // MD_CONFLICT), its namespace checked by `document_of`
                    DOC_KIND_RECONCILIATION => {}
                    _ => document_rules(t, d, ns).await?,
                }
            }
            // (S4.20 P4b2) `correction_bound` admits these only in an accept, judged whole below
            FAMILY_CORRECTION => {}
            _ => return Err(refused()),
        }
    }
    if let Some((
        _,
        Written::Accepted {
            reconciliation_id,
            corrections,
        },
    )) = &rc.transition
    {
        accept_rules(t, reconciliation_id, corrections, ns).await?;
    }
    Ok(())
}

/// The tenant's BillingDocument `kind ‖ lead ‖ id` stored in `t`, decoded (`None`: absent).
async fn stored_document<T: GuardedTxn>(
    t: &mut T,
    tenant: [u8; 16],
    kind: u8,
    lead: &[u8; 16],
    id: &[u8; 16],
) -> Result<Option<BillingDocument>, Failure> {
    let refused = || Failure::Refused(Refusal::StoredState);
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_DOCUMENT)
        .map_err(|_| refused())?;
    k.u8(kind)
        .id(lead)
        .map_err(|_| refused())?
        .id(id)
        .map_err(|_| refused())?;
    let key = k.finish().map_err(|_| refused())?;
    match stored::<T, FAMILY_DOCUMENT, BILLING_DOCUMENT_SCHEMA_ID>(t, &key).await? {
        None => Ok(None),
        Some((body, _)) => Ok(Some(decode_billing_document(&body).map_err(|_| refused())?)),
    }
}

/// SEAM-25 INV-BIL-10: (S4.20 P4b2) An adjustment's invoice, read in this transaction, is a stored Draft of the chain's
/// tenant and namespace in the adjustment's currency (a Finalized or Discarded one is refused, as is none); a reversal's
/// reversed adjustment is a stored adjustment of the same invoice and namespace that is not itself a reversal.
async fn adjustment_rules<T: GuardedTxn>(
    t: &mut T,
    d: &BillingDocument,
    ns: &NamespaceScope,
) -> Result<(), Failure> {
    let refused = || Failure::Refused(Refusal::StoredState);
    let tenant = *ns.tenant.as_bytes();
    let invoice_id = d.invoice().map_err(|_| refused())?;
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_INVOICE)
        .map_err(|_| refused())?;
    k.id(&invoice_id).map_err(|_| refused())?;
    let key = k.finish().map_err(|_| refused())?;
    let Some((body, _)) = stored::<T, FAMILY_INVOICE, INVOICE_SCHEMA_ID>(t, &key).await? else {
        return Err(refused());
    };
    let inv = decode_invoice(&body).map_err(|_| refused())?;
    if inv.state != invoice_state::DRAFT
        || inv.namespace().ok().flatten() != Some(*ns.namespace.as_bytes())
        || inv.currency != d.currency
    {
        return Err(refused());
    }
    let Some(a) = d
        .adjustment
        .as_ref()
        .filter(|a| a.kind == adjustment_kind::REVERSAL)
    else {
        return Ok(());
    };
    let reversed = <[u8; 16]>::try_from(a.reverses.as_slice()).map_err(|_| refused())?;
    let target = stored_document(t, tenant, 1, &invoice_id, &reversed)
        .await?
        .ok_or_else(refused)?;
    let reversible = target
        .adjustment
        .as_ref()
        .is_some_and(|x| x.kind != adjustment_kind::REVERSAL);
    if !reversible || target.namespace_id != d.namespace_id {
        return Err(refused());
    }
    Ok(())
}

/// SEAM-25 INV-BIL-12: (S4.20 P4b2) An accept's corrections are exactly the stored reconciliation's proposals, one for
/// one (the same count; each proposal's meter, bucket, interval and `delta` as a correction's `level_delta`, with no
/// quantity), and the reconciliation is a stored one of the chain's namespace. Nothing else writes a `0x1B` row from
/// a route.
async fn accept_rules<T: GuardedTxn>(
    t: &mut T,
    reconciliation_id: &[u8],
    corrections: &[UsageCorrection],
    ns: &NamespaceScope,
) -> Result<(), Failure> {
    let refused = || {
        tracing::warn!(
            "provider records: an accept whose corrections are not its reconciliation's proposals; refused"
        );
        Failure::Refused(Refusal::StoredState)
    };
    let rid = <[u8; 16]>::try_from(reconciliation_id).map_err(|_| refused())?;
    let d = stored_document(t, *ns.tenant.as_bytes(), 4, ns.namespace.as_bytes(), &rid)
        .await?
        .ok_or_else(refused)?;
    let r = d.reconciliation.as_ref().ok_or_else(refused)?;
    if d.namespace_id.as_slice() != ns.namespace.as_bytes().as_slice()
        || r.proposals.len() != corrections.len()
    {
        return Err(refused());
    }
    let mut used = vec![false; r.proposals.len()];
    for c in corrections {
        let at = r.proposals.iter().enumerate().position(|(i, p)| {
            !used.get(i).copied().unwrap_or(true)
                && p.meter_ordinal == c.meter_ordinal
                && p.bucket_id == c.bucket_id
                && p.interval_start_ms == c.interval_start_ms
                && p.delta == c.level_delta
                && c.quantity == "0"
        });
        let Some(slot) = at.and_then(|i| used.get_mut(i)) else {
            return Err(refused());
        };
        *slot = true;
    }
    Ok(())
}

/// (S4.20 P4a) A document's invoice, read in this transaction, is a Finalized invoice of the chain's namespace in the
/// document's currency; a reversal's reversed record is a payment (not a refund or reversal) of the same invoice.
async fn document_rules<T: GuardedTxn>(
    t: &mut T,
    d: &BillingDocument,
    ns: &NamespaceScope,
) -> Result<(), Failure> {
    let refused = || Failure::Refused(Refusal::StoredState);
    let tenant = *ns.tenant.as_bytes();
    let invoice_id = d.invoice().map_err(|_| refused())?;
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_INVOICE)
        .map_err(|_| refused())?;
    k.id(&invoice_id).map_err(|_| refused())?;
    let key = k.finish().map_err(|_| refused())?;
    let Some((body, _)) = stored::<T, FAMILY_INVOICE, INVOICE_SCHEMA_ID>(t, &key).await? else {
        return Err(refused());
    };
    let inv = decode_invoice(&body).map_err(|_| refused())?;
    // SEAM-25 INV-BIL-10: a credit note or a payment is issued against a finalized invoice, of this namespace, in its
    // currency
    if inv.state != invoice_state::FINALIZED
        || inv.namespace().ok().flatten() != Some(*ns.namespace.as_bytes())
        || inv.currency != d.currency
    {
        return Err(refused());
    }
    // SEAM-25 INV-BIL-10: (S4.20 P4b2, #4091 L2) a credit note cites lines of this invoice only: each below its
    // `line_count` (a legacy row's 0 is its inline count), inline or paged
    if let Some(c) = &d.credit_note {
        let count = inv
            .line_count
            .max(u32::try_from(inv.lines.len()).unwrap_or(u32::MAX));
        if c.lines.iter().any(|l| l.invoice_line >= count) {
            return Err(refused());
        }
    }
    let Some(p) = d
        .payment
        .as_ref()
        .filter(|p| p.kind == payment_kind::REVERSAL)
    else {
        return Ok(());
    };
    let reversed = <[u8; 16]>::try_from(p.reverses.as_slice()).map_err(|_| refused())?;
    // (S4.20 P4b1) the reversed record's key is per invoice: this document's invoice (a record of another invoice is
    // under another key, so it is not found here)
    let mut k = KeyBuf::administrative(AdminScope::Tenant(tenant), FAMILY_DOCUMENT)
        .map_err(|_| refused())?;
    k.u8(3)
        .id(&invoice_id)
        .map_err(|_| refused())?
        .id(&reversed)
        .map_err(|_| refused())?;
    let key = k.finish().map_err(|_| refused())?;
    let Some((body, _)) = stored::<T, FAMILY_DOCUMENT, BILLING_DOCUMENT_SCHEMA_ID>(t, &key).await?
    else {
        return Err(refused());
    };
    let r = decode_billing_document(&body).map_err(|_| refused())?;
    let payment = r.payment.as_ref().is_some_and(|q| {
        matches!(
            q.kind,
            payment_kind::EXTERNAL_REFERENCE | payment_kind::MANUAL_ENTRY
        )
    });
    if !payment || r.invoice_id != d.invoice_id || r.namespace_id != d.namespace_id {
        return Err(refused());
    }
    Ok(())
}

/// The transaction's work: the answer, and whether there is anything to commit.
async fn route_in<T: GuardedTxn>(
    t: &mut T,
    c: &CheckedCommit,
    rc: &RouteCommit,
    ids: &EventIds,
) -> Result<(CommitAnswer, bool), Failure> {
    let operation = rc.caller.route.operation();
    // SEAM-20 INV-ERR-24: the actor's record under the key is read first: a replay writes nothing
    if let Some(prior) = t.get::<IdempotencyRecord>(&idem_key(&rc.caller)).await? {
        return Ok((
            replayed(&prior.record, &rc.caller, operation, ids.scope)?,
            false,
        ));
    }
    let Some((tr, written)) = &rc.transition else {
        // the probe found no record: nothing to answer but that
        return Ok((
            CommitAnswer {
                written: 0,
                acked_order: None,
                audit_ref: None,
                replayed_resource: None,
            },
            false,
        ));
    };
    // SEAM-25 INV-BIL-08: (S4.20 P4a, P3's storage MED; and INV-BIL-10) the stored rows admit the transition, judged
    // in this same transaction
    stored_rules(t, c, rc, &ids.scope).await?;
    for w in &c.writes {
        put_row(t, w)?;
    }
    // SEAM-18 INV-TEL-02: (SEAM-25 INV-BIL-35) the T1 audit row commits with the row or not at all
    let data =
        nv_stx_telemetry::audit::encode(&event(ids, &rc.caller, *tr, written)).map_err(|e| {
            tracing::error!(
                err.reason = e.reason(),
                "provider records: the billing audit event was refused by its codec; nothing commits"
            );
            code(err::ERR_INTERNAL)
        })?;
    let at = t
        .emit(OutboxEventDraft {
            event_id: ids.outbox_event_id,
            class: nv_stx_metadata::outbox::EventClass::AuditRequired,
            partition: super::super::PROFILE_PARTITION,
            time_ns: ids.occurred_unix_ns,
            commit_id: Some(ids.commit),
            policy_generation: ids.policy_generation,
            trace_id: None,
            data,
        })
        .await?;
    // SEAM-20 INV-ERR-24: the outcome's idempotency record, insert-if-absent, in the same transaction
    t.put_if_revision(
        &idem_key(&rc.caller),
        &IdempotencyRecord {
            actor_id: rc.caller.principal.as_bytes().to_vec(),
            key_fingerprint: rc.caller.fingerprint.to_vec(),
            binding_digest: rc.caller.digest.to_vec(),
            operation: operation.into(),
            status: tr.status(),
            etag_revision: Some(written.revision()),
            commit_id: ids.commit.as_bytes().to_vec(),
            audit_event_id: ids.event_id.to_vec(),
            audit_partition: u32::from(at.partition),
            audit_commit_order: at.commit_order,
            committed_unix_ms: ids.occurred_unix_ns.div_euclid(1_000_000).max(1),
            resource_id: written.resource_id().to_vec(),
            answer: Vec::new(),
        },
        None,
    )?;
    Ok((
        CommitAnswer {
            written: u32::try_from(c.writes.len()).unwrap_or(u32::MAX),
            acked_order: None,
            audit_ref: Some(audit_ref_hex(
                ids.scope,
                &ids.event_id,
                u32::from(at.partition),
                at.commit_order,
            )),
            replayed_resource: None,
        },
        true,
    ))
}
