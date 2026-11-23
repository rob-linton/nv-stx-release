//! (S4.20 P4a) The `0x1E` BillingDocument body (SEAM-25 §3.18, §3.19, §3.24), hand-written with prost from
//! `schemas/records/bil/billing-document.v1.proto` (field numbers and types are that file's): a credit note
//! (`doc_kind` 2) or a payment record (`doc_kind` 3), insert-only. (S4.20 P4b1) Keyed per invoice: `tenant ‖ 0x1E ‖
//! doc_kind ‖ invoice_id ‖ doc_id` ([`BillingDocumentKey`]); the key's `invoice_id` is the body's.

use prost::Message;

use nv_stx_types::id::{CreditNoteId, PaymentRecordId};

use super::{RecordError, nonzero_id};

/// `schema_id` of the `BillingDocument` body (SEAM-25 OD-BIL-12; S4.20 P4a).
pub const BILLING_DOCUMENT_SCHEMA_ID: u16 = 0x190A;
/// `doc_kind` of a credit note (§3.24).
pub const DOC_KIND_CREDIT_NOTE: u32 = 2;
/// `doc_kind` of a payment record (§3.24).
pub const DOC_KIND_PAYMENT_RECORD: u32 = 3;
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
    /// Index into the invoice's lines.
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
    /// [`DOC_KIND_CREDIT_NOTE`] or [`DOC_KIND_PAYMENT_RECORD`].
    pub doc_kind: u8,
    /// The invoice the document is issued against.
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
        DOC_KIND_CREDIT_NOTE => CreditNoteId::from_bytes(*id).is_ok(),
        DOC_KIND_PAYMENT_RECORD => PaymentRecordId::from_bytes(*id).is_ok(),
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
        t.extend_from_slice(&self.invoice_id);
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
    v.invoice()?;
    nonzero_id(&v.actor, "actor is not 16 non-zero bytes")?;
    if v.currency.len() != 3 || !v.currency.bytes().all(|c| c.is_ascii_uppercase()) {
        return Err(RecordError("currency is not three upper-case letters"));
    }
    if v.idempotency_key.len() != 16
        || !v
            .idempotency_key
            .bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    {
        return Err(RecordError(
            "idempotency_key is not 16 lowercase hex digits",
        ));
    }
    match (v.doc_kind, &v.credit_note, &v.payment) {
        (DOC_KIND_CREDIT_NOTE, Some(c), None) => check_credit_note(c),
        (DOC_KIND_PAYMENT_RECORD, None, Some(p)) => check_payment(p),
        _ => Err(RecordError("a BillingDocument body of another kind")),
    }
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
        let at = usize::try_from(l.invoice_line)
            .ok()
            .filter(|i| *i < MAX_CREDIT_LINES)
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
