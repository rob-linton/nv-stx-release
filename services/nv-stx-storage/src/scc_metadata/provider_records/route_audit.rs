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
    BILLING_DOCUMENT_SCHEMA_ID, BILLING_SYSTEM_SCHEMA_ID, BillingDocument, CREDIT_NOTE_PREFIX,
    DOC_KIND_CREDIT_NOTE, DOC_KIND_PAYMENT_RECORD, INVOICE_SCHEMA_ID, Invoice,
    REVERSAL_MARKER_PREFIX, decode_billing_document, decode_billing_system, decode_invoice,
    decode_invoice_input_page, invoice_state, payment_kind,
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
}

impl Transition {
    const fn route(self) -> RouteOp {
        match self {
            Self::Drafted => RouteOp::InvoiceCreate,
            Self::Finalized => RouteOp::InvoiceFinalize,
            Self::CreditNoteIssued => RouteOp::CreditNoteCreate,
            Self::PaymentRecorded => RouteOp::PaymentCreate,
            Self::Discarded => RouteOp::InvoiceDiscard,
        }
    }
    const fn action(self) -> u32 {
        match self {
            Self::Drafted => CREATE_ACTION,
            Self::Finalized => FINALIZE_ACTION,
            Self::CreditNoteIssued => CREDIT_NOTE_ACTION,
            Self::PaymentRecorded => PAYMENT_ACTION,
            Self::Discarded => DISCARD_ACTION,
        }
    }
    const fn status(self) -> u32 {
        match self {
            Self::Finalized | Self::Discarded => 200,
            Self::Drafted | Self::CreditNoteIssued | Self::PaymentRecorded => 201,
        }
    }
}

/// (S4.20 P4a) The row a transition writes: an invoice or a billing document.
#[derive(Clone, Debug, PartialEq)]
pub(crate) enum Written {
    Invoice(Invoice),
    Document(BillingDocument),
}

impl Written {
    /// The 16-byte resource ID (the invoice's or the document's).
    fn resource_id(&self) -> &[u8] {
        match self {
            Self::Invoice(i) => &i.invoice_id,
            Self::Document(d) => &d.doc_id,
        }
    }

    /// The resource's revision after the transition (a document is inserted once, at 1).
    fn revision(&self) -> u64 {
        match self {
            Self::Invoice(i) => i.revision,
            Self::Document(_) => 1,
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
        _ => return Err(Refusal::Unaudited),
    };
    Ok((t, invoice))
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
        Ok(c.key == [ns.tenant.as_bytes().as_slice(), prefix].concat() && c.last_number == seq)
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
        Some((Transition::Drafted | Transition::PaymentRecorded | Transition::Discarded, _)) => {
            counters.next().is_none()
        }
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
    if u32::try_from(pages.len()).ok() != Some(want) {
        return Err(Refusal::Unaudited);
    }
    let mut seen = vec![false; pages.len()];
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
    }
    Ok(())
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
        (RouteOp::CreditNoteCreate | RouteOp::PaymentCreate, None, _, Some(w), None) => {
            let (t, d) = document_of(w, &caller, ns)?;
            Some((t, Written::Document(d)))
        }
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
    for w in &c.writes {
        match w.family {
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
                let marker = new
                    .key
                    .get(16..)
                    .is_some_and(|rest| rest.starts_with(REVERSAL_MARKER_PREFIX.as_bytes()));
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
                document_rules(t, d, ns).await?;
            }
            _ => return Err(refused()),
        }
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
