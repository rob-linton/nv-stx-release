//! (S4.20 P4a) The `0x1E` BillingDocument body (SEAM-25 §3.18, §3.19, §3.24), hand-written with prost from
//! `schemas/records/bil/billing-document.v1.proto` (field numbers and types are that file's): a credit note
//! (`doc_kind` 2) or a payment record (`doc_kind` 3), insert-only. (S4.20 P4b1) Keyed per invoice: `tenant ‖ 0x1E ‖
//! doc_kind ‖ invoice_id ‖ doc_id` ([`BillingDocumentKey`]); the key's `invoice_id` is the body's.
//!
//! (S4.20 P4b2) Two more kinds: an adjustment (`doc_kind` 1, [`AdjustmentBody`]) against a DRAFT invoice, keyed like the
//! others `1 ‖ invoice_id ‖ adjustment_id`; and a reconciliation (`doc_kind` 4, [`ReconciliationBody`]) of one
//! namespace, keyed `4 ‖ namespace_id ‖ reconciliation_id`: its key's second ID is the body's `namespace_id` (a
//! reconciliation is issued against no invoice; its body's `invoice_id` and `currency` are empty).
//!
//! (S4.20 P5a c3, CT-BIL-41 intake half) A reconciliation is created by the route (`POST …/reconciliations`) or by the
//! intake from a SEAM-21 `ReconcileDelta` (SEAM-25 §3.11, §3.13). An intake-made one records its source
//! ([`ReconciliationBody::source_reconciliation_id`] and the fields after it), carries no idempotency key (no client
//! request made it), and proposes only the delta's drift: one proposal per drifted reconciled meter of the source bucket,
//! in the one interval holding `effective_ms`, with no ledger or ADM level (both 0).

use prost::Message;

use nv_stx_types::id::{AdjustmentId, CreditNoteId, PaymentRecordId, ReconciliationId};

use super::{RecordError, nonzero_id};

/// `schema_id` of the `BillingDocument` body (SEAM-25 OD-BIL-12; S4.20 P4a).
pub const BILLING_DOCUMENT_SCHEMA_ID: u16 = 0x190A;
/// (S4.20 P4b2) `doc_kind` of an adjustment (§3.24).
pub const DOC_KIND_ADJUSTMENT: u32 = 1;
/// `doc_kind` of a credit note (§3.24).
pub const DOC_KIND_CREDIT_NOTE: u32 = 2;
/// `doc_kind` of a payment record (§3.24).
pub const DOC_KIND_PAYMENT_RECORD: u32 = 3;
/// (S4.20 P4b2) `doc_kind` of a reconciliation (§3.24).
pub const DOC_KIND_RECONCILIATION: u32 = 4;
/// (S4.20 P4b2) The adjustment reversal marker's prefix: a Reversal adjustment's commit also inserts (insert-if-absent)
/// the BillingSystem kind 1 row keyed `tenant_id ‖ "INV-RJ" ‖ reversed adjustment id` with `last_number` 1, so an
/// adjustment is reversed at most once, also under concurrency (the payment reversal's [`REVERSAL_MARKER_PREFIX`]
/// pattern). Never a number counter (an invoice prefix is `A-Z0-9` only).
pub const ADJUSTMENT_REVERSAL_MARKER_PREFIX: &str = "INV-RJ";
/// (S4.20 P4b2) The reconciliation accept marker's prefix: an accept's commit inserts (insert-if-absent) the
/// BillingSystem kind 1 row keyed `tenant_id ‖ "INV-RA" ‖ reconciliation id` with `last_number` 1, so a reconciliation
/// is accepted at most once, also under concurrency.
pub const RECONCILIATION_ACCEPT_MARKER_PREFIX: &str = "INV-RA";
/// (S4.20 P4b2) The longest adjustment `reason_text` and `estimate_basis` (§3.18: ≤ 1 KiB).
pub const MAX_ADJUSTMENT_TEXT: usize = 1024;
/// (S4.20 P4b2) The most GapRecords one Estimate or AcceptGap adjustment covers.
pub const MAX_ADJUSTMENT_GAPS: usize = 16;
/// (S4.20 P4b2) The most proposed corrections one reconciliation holds (two mapped meters per bucket with a
/// difference); more differences refuse the reconciliation, nothing written.
///
/// (S4.20 P5a, nv-stx5 review) Deliberately above CP-023's 16 corrections per accept (the UsageCorrectionIds one accept
/// is lent): a reconciliation is an advisory report first, and a namespace with 9..=32 drifted buckets is shown whole
/// rather than refused with no report at all. Its accept still writes at most 16 and refuses a larger one with
/// `ERR_LIMIT_EXCEEDED`, nothing written, so the bound never lets more than 16 corrections into one commit.
pub const MAX_RECONCILIATION_PROPOSALS: usize = 64;

/// (S4.20 P4b2) `AdjustmentBody.kind` codes (§3.18 `AdjustmentKind`; v1's money kinds).
pub mod adjustment_kind {
    pub const CHARGE: u32 = 1;
    pub const CREDIT: u32 = 2;
    pub const ESTIMATE: u32 = 3;
    pub const ACCEPT_GAP: u32 = 4;
    pub const REVERSAL: u32 = 5;
}
/// The credit-note number prefix: numbers are `INV-CN-<yyyy>-<seq:06>`, gap-free per tenant, from the BillingSystem
/// kind 1 counter keyed `tenant_id ‖ "INV-CN"` (an invoice prefix is `A-Z0-9` only, so the two never share a counter).
pub const CREDIT_NOTE_PREFIX: &str = "INV-CN";
/// (S4.20 P4a) The reversal marker's prefix: a Reversal payment record's commit also inserts (insert-if-absent) the
/// BillingSystem kind 1 row keyed `tenant_id ‖ "INV-RV" ‖ reversed record id` (16 raw bytes) with `last_number` 1, so
/// a payment record is reversed at most once even under concurrency: a second reversal collides on that insert. Never
/// a number counter (an invoice prefix is `A-Z0-9` only; the credit notes' is exactly `INV-CN`).
pub const REVERSAL_MARKER_PREFIX: &str = "INV-RV";
/// The most lines one credit note carries.
pub const MAX_CREDIT_LINES: usize = 256;
/// The longest `external_reference` (§3.19).
pub const MAX_EXTERNAL_REFERENCE: usize = 256;

/// `PaymentRecordBody.kind` codes (§3.19 `PaymentKind`).
pub mod payment_kind {
    pub const EXTERNAL_REFERENCE: u32 = 1;
    pub const MANUAL_ENTRY: u32 = 2;
    pub const REFUND: u32 = 3;
    pub const REVERSAL: u32 = 4;
}

/// `CreditNoteBody.reason_code` codes (§3.18 `ReasonCode`; v1's closed set).
pub mod reason_code {
    pub const BILLING_ERROR: u32 = 1;
    pub const SERVICE_CREDIT: u32 = 2;
    pub const GOODWILL: u32 = 3;
    pub const DUPLICATE_CHARGE: u32 = 4;
    pub const OTHER: u32 = 5;
}

/// `0x1E` BillingDocument (module docs).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BillingDocument {
    /// The key's `doc_kind`: [`DOC_KIND_CREDIT_NOTE`] or [`DOC_KIND_PAYMENT_RECORD`].
    #[prost(uint32, tag = "1")]
    pub doc_kind: u32,
    /// The key's tenant, 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "2")]
    pub tenant_id: Vec<u8>,
    /// The key's `doc_id`, 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "3")]
    pub doc_id: Vec<u8>,
    /// The invoice's namespace (the route's chain namespace), 16 bytes.
    #[prost(bytes = "vec", tag = "4")]
    pub namespace_id: Vec<u8>,
    /// The finalized invoice, 16 bytes.
    #[prost(bytes = "vec", tag = "5")]
    pub invoice_id: Vec<u8>,
    /// The invoice's ISO 4217 currency.
    #[prost(string, tag = "6")]
    pub currency: String,
    /// The issuing `PrincipalId`, 16 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub actor: Vec<u8>,
    /// The SEAM-20 key fingerprint's lowercase hex (never the key).
    #[prost(string, tag = "8")]
    pub idempotency_key: String,
    /// `doc_kind` 2 only.
    #[prost(message, optional, tag = "9")]
    pub credit_note: Option<CreditNoteBody>,
    /// `doc_kind` 3 only.
    #[prost(message, optional, tag = "10")]
    pub payment: Option<PaymentRecordBody>,
    /// (S4.20 P4b2) `doc_kind` 1 only.
    #[prost(message, optional, tag = "11")]
    pub adjustment: Option<AdjustmentBody>,
    /// (S4.20 P4b2) `doc_kind` 4 only.
    #[prost(message, optional, tag = "12")]
    pub reconciliation: Option<ReconciliationBody>,
}

/// (S4.20 P4b2) An adjustment's part of a [`BillingDocument`] (§3.18): money in the draft invoice's currency.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AdjustmentBody {
    /// An [`adjustment_kind`] code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// Minor units, canonical i128: a charge > 0, a credit < 0, an estimate >= 0, an accept-gap 0, a reversal the
    /// reversed adjustment's negated (0 for a reversed accept-gap).
    #[prost(string, tag = "2")]
    pub amount_minor: String,
    /// A [`reason_code`] code.
    #[prost(uint32, tag = "3")]
    pub reason_code: u32,
    /// At most [`MAX_ADJUSTMENT_TEXT`] bytes; never logged or audited.
    #[prost(string, tag = "4")]
    pub reason_text: String,
    /// Estimate and AcceptGap only (and then 1..=[`MAX_ADJUSTMENT_GAPS`], distinct): the covered GapRecordIds, 16 bytes
    /// each.
    #[prost(bytes = "vec", repeated, tag = "5")]
    pub gap_ids: Vec<Vec<u8>>,
    /// Estimate only (and then 1..=[`MAX_ADJUSTMENT_TEXT`] bytes): the documented method and inputs.
    #[prost(string, tag = "6")]
    pub estimate_basis: String,
    /// Reversal only: the reversed `AdjustmentId`, 16 bytes.
    #[prost(bytes = "vec", tag = "7")]
    pub reverses: Vec<u8>,
    /// Storage's trusted time of the creating read, Unix ms.
    #[prost(int64, tag = "8")]
    pub created_at_ms: i64,
}

/// (S4.20 P4b2) A reconciliation's part of a [`BillingDocument`] (§3.13): the ledger's closing levels against the
/// mapped ADM committed counters, per bucket, and the proposed corrections (never `0x1B` rows until accepted).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ReconciliationBody {
    /// The reconciled range's first interval start, Unix ms.
    #[prost(uint64, tag = "1")]
    pub interval_start_ms: u64,
    /// The range's end (exclusive), Unix ms; above the start.
    #[prost(uint64, tag = "2")]
    pub interval_end_ms: u64,
    /// How many buckets were compared (the ledger's and the counters' together).
    #[prost(uint32, tag = "3")]
    pub buckets_compared: u32,
    /// The proposed corrections, at most [`MAX_RECONCILIATION_PROPOSALS`], in (bucket, meter) order, each a distinct
    /// (meter, bucket); none: no discrepancy.
    #[prost(message, repeated, tag = "4")]
    pub proposals: Vec<ProposedCorrection>,
    /// Storage's trusted time of the creating read, Unix ms.
    #[prost(int64, tag = "5")]
    pub created_at_ms: i64,
    /// (S4.20 P5a, XO G1 of 24 November 2026) The namespace's correction sequence (its
    /// [`super::CORRECTION_SEQUENCE_PREFIX`] counter, 0 when absent) the create read: its ledger levels fold every
    /// UsageCorrection up to it. The accept compare-and-sets the counter from exactly this value, so a correction
    /// appended since (another accept, or the intake), or a concurrent accept, fails it and nothing is written.
    #[prost(uint64, tag = "6")]
    pub corrections_seq: u64,
    /// (S4.20 P5a c3) An intake-made reconciliation's source: the SEAM-21 `QuotaReconciliationId` (0x00B2) of the
    /// `ReconcileDelta` it was made from, 16 non-zero bytes. Empty for a route-created reconciliation, whose other source
    /// fields are then zero or empty.
    #[prost(bytes = "vec", tag = "7")]
    pub source_reconciliation_id: Vec<u8>,
    /// (S4.20 P5a c3) The source delta's SEAM-21 `UsageReconciliation` generation.
    #[prost(uint64, tag = "8")]
    pub source_generation: u64,
    /// (S4.20 P5a c3) The source delta's `effective_ms` (the trusted time of its snapshot), inside
    /// `[interval_start_ms, interval_end_ms)`.
    #[prost(int64, tag = "9")]
    pub source_effective_ms: i64,
    /// (S4.20 P5a c3) The source delta's bucket, 16 non-zero bytes: every proposal is of it.
    #[prost(bytes = "vec", tag = "10")]
    pub source_bucket_id: Vec<u8>,
}

impl ReconciliationBody {
    /// (S4.20 P5a c3) Whether the intake made it from a `ReconcileDelta` (it records a source).
    #[must_use]
    pub fn has_source(&self) -> bool {
        !self.source_reconciliation_id.is_empty()
    }
}

/// (S4.20 P4b2) One proposed `UsageCorrection` of a [`ReconciliationBody`]: `(meter, bucket, interval_start, δ)` with the
/// two levels it was derived from (`delta = adm_level − ledger_level`, never 0).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProposedCorrection {
    /// A level meter's ordinal (`storage.logical_retained` or `storage.staged`).
    #[prost(uint32, tag = "1")]
    pub meter_ordinal: u32,
    /// The bucket, 16 non-zero bytes.
    #[prost(bytes = "vec", tag = "2")]
    pub bucket_id: Vec<u8>,
    /// The closed interval the correction links to (the range's last).
    #[prost(uint64, tag = "3")]
    pub interval_start_ms: u64,
    /// The level delta (bytes).
    #[prost(sint64, tag = "4")]
    pub delta: i64,
    /// The ledger's closing level (bytes).
    #[prost(sint64, tag = "5")]
    pub ledger_level: i64,
    /// The mapped ADM committed sum (bytes).
    #[prost(sint64, tag = "6")]
    pub adm_level: i64,
}

/// A credit note's part of a [`BillingDocument`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CreditNoteBody {
    /// [`CREDIT_NOTE_PREFIX`].
    #[prost(string, tag = "1")]
    pub prefix: String,
    /// The gap-free sequence number, >= 1.
    #[prost(uint64, tag = "2")]
    pub seq: u64,
    /// `INV-CN-<yyyy>-<seq:06>`.
    #[prost(string, tag = "3")]
    pub number: String,
    /// The lines, each against one invoice line.
    #[prost(message, repeated, tag = "4")]
    pub lines: Vec<CreditLineRecord>,
    /// The lines' exact sum, minor units, negative.
    #[prost(string, tag = "5")]
    pub total_minor: String,
    /// A [`reason_code`] code.
    #[prost(uint32, tag = "6")]
    pub reason_code: u32,
    /// Storage's trusted time of the issuing read, Unix ms.
    #[prost(int64, tag = "7")]
    pub issued_at_ms: i64,
}

/// One line of a [`CreditNoteBody`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CreditLineRecord {
    /// Index into the invoice's lines: (S4.20 P4b2) any below the invoice's `line_count`, inline or paged (at most
    /// `MAX_TOTAL_INVOICE_LINES`).
    #[prost(uint32, tag = "1")]
    pub invoice_line: u32,
    /// Minor units, negative.
    #[prost(string, tag = "2")]
    pub amount_minor: String,
}

/// A payment record's part of a [`BillingDocument`].
#[derive(Clone, PartialEq, Eq, Message)]
pub struct PaymentRecordBody {
    /// A [`payment_kind`] code.
    #[prost(uint32, tag = "1")]
    pub kind: u32,
    /// Minor units, positive.
    #[prost(string, tag = "2")]
    pub amount_minor: String,
    /// At most [`MAX_EXTERNAL_REFERENCE`] bytes; never logged or audited.
    #[prost(string, tag = "3")]
    pub external_reference: String,
    /// When it was received, Unix ms.
    #[prost(int64, tag = "4")]
    pub received_at_ms: i64,
    /// Storage's trusted time of the recording read, Unix ms.
    #[prost(int64, tag = "5")]
    pub recorded_at_ms: i64,
    /// Kind 4 only: the reversed `PaymentRecordId`.
    #[prost(bytes = "vec", tag = "6")]
    pub reverses: Vec<u8>,
}

/// The key tuple of a `0x1E` BillingDocument after the family byte (S4.20 P4b1, the per-invoice key): `doc_kind:u8 ‖
/// invoice_id:id128 ‖ doc_id:id128`, so one invoice's credit notes (or payment records) are one contiguous range
/// [`BillingDocumentKey::invoice_prefix`] under the tenant's header.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct BillingDocumentKey {
    /// [`DOC_KIND_ADJUSTMENT`], [`DOC_KIND_CREDIT_NOTE`], [`DOC_KIND_PAYMENT_RECORD`] or (S4.20 P4b2)
    /// [`DOC_KIND_RECONCILIATION`].
    pub doc_kind: u8,
    /// The invoice the document is issued against; (S4.20 P4b2) a reconciliation's namespace.
    pub invoice_id: [u8; 16],
    /// The document's ID.
    pub doc_id: [u8; 16],
}

impl BillingDocumentKey {
    /// Bytes of the tuple.
    pub const TUPLE_LEN: usize = 33;
    /// Bytes of one invoice's prefix of a kind, `doc_kind ‖ invoice_id`.
    pub const PREFIX_LEN: usize = 17;

    /// The tuple's bytes.
    #[must_use]
    pub fn to_tuple(&self) -> [u8; Self::TUPLE_LEN] {
        let mut t = [self.doc_kind; Self::TUPLE_LEN];
        for (d, s) in t
            .iter_mut()
            .skip(1)
            .zip(self.invoice_id.iter().chain(self.doc_id.iter()))
        {
            *d = *s;
        }
        t
    }

    /// The prefix of every document of `doc_kind` against `invoice_id`: `doc_kind ‖ invoice_id`.
    #[must_use]
    pub fn invoice_prefix(doc_kind: u8, invoice_id: &[u8; 16]) -> [u8; Self::PREFIX_LEN] {
        let mut t = [doc_kind; Self::PREFIX_LEN];
        for (d, s) in t.iter_mut().skip(1).zip(invoice_id) {
            *d = *s;
        }
        t
    }

    /// Parses [`Self::to_tuple`].
    ///
    /// # Errors
    /// A wrong length, a kind v1 does not define, or a zero invoice or document ID.
    pub fn from_tuple(b: &[u8]) -> Result<BillingDocumentKey, RecordError> {
        let short = || RecordError("a BillingDocument key tuple is not 33 bytes");
        let (kind, rest) = b.split_first().ok_or_else(short)?;
        if rest.len() != 32 {
            return Err(short());
        }
        let (invoice, id) = rest.split_at(16);
        let invoice = id16(invoice, "invoice_id is not 16 non-zero bytes")?;
        let id: [u8; 16] = id.try_into().map_err(|_| short())?;
        check_kind_id(u32::from(*kind), &id)?;
        Ok(BillingDocumentKey {
            doc_kind: *kind,
            invoice_id: invoice,
            doc_id: id,
        })
    }
}

fn check_kind_id(kind: u32, id: &[u8; 16]) -> Result<(), RecordError> {
    let ok = match kind {
        DOC_KIND_ADJUSTMENT => AdjustmentId::from_bytes(*id).is_ok(),
        DOC_KIND_CREDIT_NOTE => CreditNoteId::from_bytes(*id).is_ok(),
        DOC_KIND_PAYMENT_RECORD => PaymentRecordId::from_bytes(*id).is_ok(),
        DOC_KIND_RECONCILIATION => ReconciliationId::from_bytes(*id).is_ok(),
        _ => return Err(RecordError("a BillingDocument kind v1 does not define")),
    };
    if ok {
        Ok(())
    } else {
        Err(RecordError("doc_id is not an ID of its kind"))
    }
}

impl BillingDocument {
    /// The row's key tuple, from its body.
    ///
    /// # Errors
    /// A kind v1 does not define, or an `invoice_id` or `doc_id` that is not 16 non-zero bytes.
    pub fn key(&self) -> Result<BillingDocumentKey, RecordError> {
        let kind = u8::try_from(self.doc_kind).map_err(|_| RecordError("doc_kind above u8"))?;
        let mut t = vec![kind];
        // (S4.20 P4b2) a reconciliation's key names its namespace where the others name their invoice
        if self.doc_kind == DOC_KIND_RECONCILIATION {
            t.extend_from_slice(&self.namespace_id);
        } else {
            t.extend_from_slice(&self.invoice_id);
        }
        t.extend_from_slice(&self.doc_id);
        BillingDocumentKey::from_tuple(&t)
    }

    /// The body's tenant.
    ///
    /// # Errors
    /// A `tenant_id` that is not 16 non-zero bytes.
    pub fn tenant(&self) -> Result<[u8; 16], RecordError> {
        id16(&self.tenant_id, "tenant_id is not 16 non-zero bytes")
    }

    /// The body's namespace.
    ///
    /// # Errors
    /// A `namespace_id` that is not 16 non-zero bytes.
    pub fn namespace(&self) -> Result<[u8; 16], RecordError> {
        id16(&self.namespace_id, "namespace_id is not 16 non-zero bytes")
    }

    /// The invoice the document is issued against.
    ///
    /// # Errors
    /// An `invoice_id` that is not 16 non-zero bytes.
    pub fn invoice(&self) -> Result<[u8; 16], RecordError> {
        id16(&self.invoice_id, "invoice_id is not 16 non-zero bytes")
    }
}

fn id16(v: &[u8], why: &'static str) -> Result<[u8; 16], RecordError> {
    nonzero_id(v, why)?;
    <[u8; 16]>::try_from(v).map_err(|_| RecordError(why))
}

/// A canonical i128 decimal: `0`, or an optional `-` and digits with no leading zero.
fn minor(s: &str) -> Result<i128, RecordError> {
    let digits = s.strip_prefix('-').unwrap_or(s);
    let canonical = !digits.is_empty()
        && digits.len() <= 39
        && digits.bytes().all(|c| c.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'))
        && s != "-0";
    if !canonical {
        return Err(RecordError(
            "an amount that is not a canonical i128 decimal",
        ));
    }
    s.parse()
        .map_err(|_| RecordError("an amount that is not a canonical i128 decimal"))
}

/// A stored amount's minor units (the body passed [`check_billing_document`]).
///
/// # Errors
/// A non-canonical amount.
pub fn amount_minor(s: &str) -> Result<i128, RecordError> {
    minor(s)
}

/// The file's rules on a `BillingDocument` (S4.20 P4a).
///
/// # Errors
/// [`RecordError`].
pub fn check_billing_document(v: &BillingDocument) -> Result<(), RecordError> {
    // SEAM-25 INV-BIL-17: the tenant and the document ID are in the value, so ownership is checked against the key on
    // write and read
    v.tenant()?;
    v.key()?;
    v.namespace()?;
    nonzero_id(&v.actor, "actor is not 16 non-zero bytes")?;
    if v.doc_kind == DOC_KIND_RECONCILIATION {
        // (S4.20 P4b2) a reconciliation is of a namespace, against no invoice, and holds no money
        if !v.invoice_id.is_empty() || !v.currency.is_empty() {
            return Err(RecordError(
                "a reconciliation names an invoice or a currency",
            ));
        }
    } else {
        v.invoice()?;
        if v.currency.len() != 3 || !v.currency.bytes().all(|c| c.is_ascii_uppercase()) {
            return Err(RecordError("currency is not three upper-case letters"));
        }
    }
    // (S4.20 P5a c3) an intake-made reconciliation answers no client request: it carries no idempotency key
    let intake_made = v.doc_kind == DOC_KIND_RECONCILIATION
        && v.reconciliation
            .as_ref()
            .is_some_and(ReconciliationBody::has_source);
    if intake_made {
        if !v.idempotency_key.is_empty() {
            return Err(RecordError(
                "an intake-made reconciliation carries an idempotency_key",
            ));
        }
    } else if v.idempotency_key.len() != 16
        || !v
            .idempotency_key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(RecordError(
            "idempotency_key is not 16 lowercase hex digits",
        ));
    }
    match (
        v.doc_kind,
        &v.credit_note,
        &v.payment,
        &v.adjustment,
        &v.reconciliation,
    ) {
        (DOC_KIND_CREDIT_NOTE, Some(c), None, None, None) => check_credit_note(c),
        (DOC_KIND_PAYMENT_RECORD, None, Some(p), None, None) => check_payment(p),
        (DOC_KIND_ADJUSTMENT, None, None, Some(a), None) => check_adjustment(a),
        (DOC_KIND_RECONCILIATION, None, None, None, Some(r)) => check_reconciliation(r),
        _ => Err(RecordError("a BillingDocument body of another kind")),
    }
}

/// (S4.20 P4b2) An adjustment's rules (module docs; §3.18).
fn check_adjustment(a: &AdjustmentBody) -> Result<(), RecordError> {
    use adjustment_kind::{ACCEPT_GAP, CHARGE, CREDIT, ESTIMATE, REVERSAL};
    let amount = minor(&a.amount_minor)?;
    let sign_ok = match a.kind {
        CHARGE => amount > 0,
        CREDIT => amount < 0,
        ESTIMATE => amount >= 0,
        // SEAM-25 INV-BIL-09: (§3.18) AcceptGap prices its gaps at zero
        ACCEPT_GAP => amount == 0,
        // the reversed adjustment's amount negated: 0 for a reversed accept-gap (which uncovers its gaps)
        REVERSAL => true,
        _ => return Err(RecordError("unknown adjustment kind")),
    };
    if !sign_ok {
        return Err(RecordError("an adjustment amount of the wrong sign"));
    }
    if !(reason_code::BILLING_ERROR..=reason_code::OTHER).contains(&a.reason_code) {
        return Err(RecordError("unknown reason_code"));
    }
    if a.reason_text.len() > MAX_ADJUSTMENT_TEXT || a.estimate_basis.len() > MAX_ADJUSTMENT_TEXT {
        return Err(RecordError("an adjustment text over 1 KiB"));
    }
    // SEAM-25 INV-BIL-09: (§3.18) an Estimate or AcceptGap names the gaps it covers; an Estimate states its basis
    let covers = matches!(a.kind, ESTIMATE | ACCEPT_GAP);
    if covers != !a.gap_ids.is_empty() || a.gap_ids.len() > MAX_ADJUSTMENT_GAPS {
        return Err(RecordError(
            "gap_ids are set exactly for an estimate or accept-gap",
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for g in &a.gap_ids {
        nonzero_id(g, "a gap_id is not 16 non-zero bytes")?;
        if !seen.insert(g.as_slice()) {
            return Err(RecordError("a gap covered twice by one adjustment"));
        }
    }
    if (a.kind == ESTIMATE) == a.estimate_basis.is_empty() {
        return Err(RecordError("estimate_basis is set exactly for an estimate"));
    }
    match (a.kind == REVERSAL, a.reverses.is_empty()) {
        (true, false) => {
            let id = id16(&a.reverses, "reverses is not 16 non-zero bytes")?;
            check_kind_id(DOC_KIND_ADJUSTMENT, &id)
        }
        (false, true) => Ok(()),
        _ => Err(RecordError("reverses is set exactly for a reversal")),
    }
}

/// (S4.20 P4b2) A reconciliation's rules (module docs; §3.13).
fn check_reconciliation(r: &ReconciliationBody) -> Result<(), RecordError> {
    if r.interval_end_ms <= r.interval_start_ms || i64::try_from(r.interval_end_ms).is_err() {
        return Err(RecordError(
            "a reconciliation range that is empty or out of range",
        ));
    }
    if r.proposals.len() > MAX_RECONCILIATION_PROPOSALS {
        return Err(RecordError("more proposals than a reconciliation holds"));
    }
    let source = r.has_source();
    if source {
        // SEAM-25 INV-BIL-12: (S4.20 P5a c3, §3.13) an intake-made reconciliation names the ReconcileDelta it was made
        // from: its QuotaReconciliationId, its bucket and an effective_ms inside the one reconciled interval
        nonzero_id(
            &r.source_reconciliation_id,
            "source_reconciliation_id is not 16 non-zero bytes",
        )?;
        nonzero_id(
            &r.source_bucket_id,
            "source_bucket_id is not 16 non-zero bytes",
        )?;
        let inside = u64::try_from(r.source_effective_ms)
            .is_ok_and(|t| r.interval_start_ms <= t && t < r.interval_end_ms);
        if !inside || r.buckets_compared != 1 {
            return Err(RecordError(
                "an intake-made reconciliation outside its source's interval or bucket",
            ));
        }
    } else if !r.source_bucket_id.is_empty()
        || r.source_generation != 0
        || r.source_effective_ms != 0
    {
        return Err(RecordError("source fields without a source"));
    }
    let mut seen = std::collections::BTreeSet::new();
    for p in &r.proposals {
        let ordinal = u16::try_from(p.meter_ordinal)
            .map_err(|_| RecordError("meter_ordinal not in the catalogue"))?;
        let meter = crate::meter::by_ordinal(crate::meter::MeterOrdinal(ordinal))
            .ok_or(RecordError("meter_ordinal not in the catalogue"))?;
        // SEAM-25 INV-BIL-12: (§3.13) only the two mapped byte levels are reconciled with ADM (never storage.versions)
        if !matches!(
            meter.id.as_str(),
            "storage.logical_retained" | "storage.staged"
        ) {
            return Err(RecordError("a proposal of a meter ADM does not map"));
        }
        nonzero_id(
            &p.bucket_id,
            "a proposal's bucket_id is not 16 non-zero bytes",
        )?;
        if p.interval_start_ms < r.interval_start_ms || p.interval_start_ms >= r.interval_end_ms {
            return Err(RecordError("a proposal outside the reconciled range"));
        }
        if source {
            // SEAM-25 INV-BIL-12: (S4.20 P5a c3) a drift proposal: of the source bucket, δ = the drift (never 0), in
            // the interval holding effective_ms; no ledger or ADM level was read for it, so both are 0
            if p.bucket_id != r.source_bucket_id
                || p.interval_start_ms != r.interval_start_ms
                || p.delta == 0
                || p.ledger_level != 0
                || p.adm_level != 0
            {
                return Err(RecordError(
                    "a drift proposal not of its source's bucket and interval",
                ));
            }
        } else if p.delta == 0 || p.adm_level.checked_sub(p.ledger_level) != Some(p.delta) {
            return Err(RecordError(
                "a proposal's delta is not adm_level - ledger_level",
            ));
        }
        if !seen.insert((p.bucket_id.as_slice(), p.meter_ordinal)) {
            return Err(RecordError("a (meter, bucket) proposed twice"));
        }
    }
    Ok(())
}

fn check_credit_note(c: &CreditNoteBody) -> Result<(), RecordError> {
    if c.prefix != CREDIT_NOTE_PREFIX || c.seq == 0 || !(1..=64).contains(&c.number.len()) {
        return Err(RecordError("a credit note's number"));
    }
    if !(reason_code::BILLING_ERROR..=reason_code::OTHER).contains(&c.reason_code) {
        return Err(RecordError("unknown reason_code"));
    }
    if c.lines.is_empty() || c.lines.len() > MAX_CREDIT_LINES {
        return Err(RecordError("a credit note is not 1..=256 lines"));
    }
    let mut seen = std::collections::BTreeSet::new();
    let mut sum: i128 = 0;
    for l in &c.lines {
        // (S4.20 P4b2, #4091 L2) any line of the invoice, inline or paged: below MAX_TOTAL_INVOICE_LINES (the route
        // and storage hold it below the invoice's own line_count)
        let at = Some(l.invoice_line)
            .filter(|i| *i < super::MAX_TOTAL_INVOICE_LINES)
            .ok_or(RecordError("invoice_line out of range"))?;
        if !seen.insert(at) {
            return Err(RecordError("an invoice line credited twice in one note"));
        }
        let a = minor(&l.amount_minor)?;
        // SEAM-25 INV-BIL-10: (§3.18) credit-note amounts are negative
        if a >= 0 {
            return Err(RecordError("a credit line that is not negative"));
        }
        sum = sum
            .checked_add(a)
            .ok_or(RecordError("a credit total out of range"))?;
    }
    if minor(&c.total_minor)? != sum {
        return Err(RecordError("total_minor is not the lines' sum"));
    }
    Ok(())
}

fn check_payment(p: &PaymentRecordBody) -> Result<(), RecordError> {
    if !(payment_kind::EXTERNAL_REFERENCE..=payment_kind::REVERSAL).contains(&p.kind) {
        return Err(RecordError("unknown payment kind"));
    }
    if minor(&p.amount_minor)? <= 0 {
        return Err(RecordError("a payment amount that is not positive"));
    }
    if p.external_reference.len() > MAX_EXTERNAL_REFERENCE || p.received_at_ms < 0 {
        return Err(RecordError("a payment record over its bounds"));
    }
    match (p.kind == payment_kind::REVERSAL, p.reverses.is_empty()) {
        (true, false) => {
            let id = id16(&p.reverses, "reverses is not 16 non-zero bytes")?;
            check_kind_id(DOC_KIND_PAYMENT_RECORD, &id)
        }
        (false, true) => Ok(()),
        _ => Err(RecordError("reverses is set exactly for a reversal")),
    }
}

/// Checks and encodes a `BillingDocument` body.
///
/// # Errors
/// The check's [`RecordError`], or an encoding over the value bound.
pub fn encode_billing_document(v: &BillingDocument) -> Result<Vec<u8>, RecordError> {
    check_billing_document(v)?;
    super::bound(v.encoded_len())?;
    Ok(v.encode_to_vec())
}

/// Decodes and checks a `BillingDocument` body.
///
/// # Errors
/// [`RecordError`] for bytes over the value bound, bytes that do not decode, or the check's.
pub fn decode_billing_document(bytes: &[u8]) -> Result<BillingDocument, RecordError> {
    super::bound(bytes.len())?;
    let v = BillingDocument::decode(bytes).map_err(|_| RecordError("not a BillingDocument"))?;
    check_billing_document(&v)?;
    Ok(v)
}
