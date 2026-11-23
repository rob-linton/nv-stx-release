//! (S4.20 P4b1) The `0x1D` InvoiceInputPage body (SEAM-25 §3.17 `LinesRef`, `FinalizationRecord.input_pages`, §3.24),
//! hand-written with prost from `schemas/records/bil/invoice-input-page.v1.proto` (field numbers and types are that
//! file's): one page of a finalized invoice's immutable calculation inputs, written once, insert-only, in the
//! finalization's own commit. A page holds, in this order across the pages, the invoice's lines past the inline
//! [`super::MAX_INVOICE_LINES`], its per-meter roll-ups (one per meter and interval) and the rated intervals'
//! `IntervalStatus` row digests; each page's body is at most [`MAX_INPUT_PAGE_BYTES`].

use prost::Message;

use nv_stx_types::id::InvoiceId;

use super::{InvoiceIntervalRef, InvoiceLineRecord, RecordError, nonzero_id};

/// `schema_id` of the `InvoiceInputPage` body (SEAM-25 OD-BIL-12; S4.20 P4b1).
pub const INVOICE_INPUT_PAGE_SCHEMA_ID: u16 = 0x190B;
/// The most bytes one page body takes (§3.24: `InvoiceInputPage` ≤ 60 KiB each).
pub const MAX_INPUT_PAGE_BYTES: usize = 60 * 1024;
/// The most pages one invoice has: 14 pages of at most 60 KiB, the invoice's own row of at most 64 KiB and the
/// commit's counter, audit and idempotency rows stay inside one 1 MiB transaction (SEAM-03 §3.23).
pub const MAX_INPUT_PAGES: u32 = 14;

/// `0x1D` InvoiceInputPage (module docs).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceInputPage {
    /// The key's tenant, 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "1")]
    pub tenant_id: Vec<u8>,
    /// The key's `invoice_id`: a SEAM-02 `InvoiceId` (0x0095), 16 bytes, never zero.
    #[prost(bytes = "vec", tag = "2")]
    pub invoice_id: Vec<u8>,
    /// The key's `page`, from 0, contiguous.
    #[prost(uint32, tag = "3")]
    pub page: u32,
    /// The index of this page's first line among all the invoice's lines (at least the inline bound when the page
    /// holds lines).
    #[prost(uint32, tag = "4")]
    pub first_line: u32,
    /// Lines past the inline ones, in §3.16.3 order.
    #[prost(message, repeated, tag = "5")]
    pub lines: Vec<InvoiceLineRecord>,
    /// Per-meter roll-ups: one per meter and interval, ascending by (meter, interval).
    #[prost(message, repeated, tag = "6")]
    pub rollups: Vec<InvoiceRollup>,
    /// The rated intervals' `IntervalStatus` row digests, ascending by start.
    #[prost(message, repeated, tag = "7")]
    pub intervals: Vec<InvoiceIntervalRef>,
}

/// One meter's usage in one interval, summed over the interval's `IntervalUsage` rows.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct InvoiceRollup {
    /// The meter's ordinal.
    #[prost(uint32, tag = "1")]
    pub meter_ordinal: u32,
    /// The interval's start, Unix ms.
    #[prost(int64, tag = "2")]
    pub interval_start_ms: i64,
    /// Base units, canonical i128 decimal.
    #[prost(string, tag = "3")]
    pub quantity: String,
    /// The interval's [`super::interval_state`] code at rating.
    #[prost(uint32, tag = "4")]
    pub state: u32,
}

/// The key tuple of a `0x1D` InvoiceInputPage after the family byte: `invoice_id:id128 ‖ page:u32` (big-endian).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
pub struct InvoiceInputPageKey {
    /// The invoice.
    pub invoice_id: InvoiceId,
    /// The page.
    pub page: u32,
}

impl InvoiceInputPageKey {
    /// Bytes of the tuple.
    pub const TUPLE_LEN: usize = 20;

    /// The tuple's bytes.
    #[must_use]
    pub fn to_tuple(&self) -> [u8; Self::TUPLE_LEN] {
        let mut t = [0u8; Self::TUPLE_LEN];
        for (d, s) in t.iter_mut().zip(
            self.invoice_id
                .as_bytes()
                .iter()
                .chain(&self.page.to_be_bytes()),
        ) {
            *d = *s;
        }
        t
    }

    /// Parses [`Self::to_tuple`].
    ///
    /// # Errors
    /// A wrong length or a zero invoice ID.
    pub fn from_tuple(b: &[u8]) -> Result<InvoiceInputPageKey, RecordError> {
        let short = || RecordError("an InvoiceInputPage key tuple is not 20 bytes");
        let (id, page) = b.split_first_chunk::<16>().ok_or_else(short)?;
        let page: [u8; 4] = page.try_into().map_err(|_| short())?;
        Ok(InvoiceInputPageKey {
            invoice_id: InvoiceId::from_bytes(*id)
                .map_err(|_| RecordError("invoice_id is not an invoice ID"))?,
            page: u32::from_be_bytes(page),
        })
    }
}

impl InvoiceInputPage {
    /// The row's key tuple, from its body.
    ///
    /// # Errors
    /// An `invoice_id` that is not 16 non-zero bytes.
    pub fn key(&self) -> Result<InvoiceInputPageKey, RecordError> {
        let id: [u8; 16] = self
            .invoice_id
            .as_slice()
            .try_into()
            .map_err(|_| RecordError("invoice_id is not 16 bytes"))?;
        Ok(InvoiceInputPageKey {
            invoice_id: InvoiceId::from_bytes(id)
                .map_err(|_| RecordError("invoice_id is not an invoice ID"))?,
            page: self.page,
        })
    }

    /// The body's tenant.
    ///
    /// # Errors
    /// A `tenant_id` that is not 16 non-zero bytes.
    pub fn tenant(&self) -> Result<[u8; 16], RecordError> {
        nonzero_id(&self.tenant_id, "tenant_id is not 16 non-zero bytes")?;
        <[u8; 16]>::try_from(self.tenant_id.as_slice()).map_err(|_| RecordError("tenant_id"))
    }
}

/// The file's rules on an `InvoiceInputPage` (S4.20 P4b1).
///
/// # Errors
/// [`RecordError`].
pub fn check_invoice_input_page(v: &InvoiceInputPage) -> Result<(), RecordError> {
    // SEAM-25 INV-BIL-17: the tenant and the invoice are in the value, so ownership is checked against the key on
    // write and read
    v.tenant()?;
    v.key()?;
    if v.page >= MAX_INPUT_PAGES {
        return Err(RecordError("an InvoiceInputPage past the page bound"));
    }
    if !v.lines.is_empty()
        && usize::try_from(v.first_line).map_or(true, |f| f < super::MAX_INVOICE_LINES)
    {
        return Err(RecordError(
            "an InvoiceInputPage's lines inside the inline bound",
        ));
    }
    for r in &v.rollups {
        super::quantity(&r.quantity)?;
        if !(super::interval_state::OPEN..=super::interval_state::CLOSED_WITH_GAPS)
            .contains(&r.state)
        {
            return Err(RecordError("an InvoiceRollup of an unknown state"));
        }
    }
    for i in &v.intervals {
        nonzero_id(&i.namespace_id, "namespace_id is not 16 non-zero bytes")?;
        if i.status_digest.len() != super::ROWS_DIGEST_LEN {
            return Err(RecordError("an interval's status digest is not 32 bytes"));
        }
    }
    Ok(())
}

/// Checks and encodes an `InvoiceInputPage` body.
///
/// # Errors
/// The check's [`RecordError`], or an encoding over [`MAX_INPUT_PAGE_BYTES`].
pub fn encode_invoice_input_page(v: &InvoiceInputPage) -> Result<Vec<u8>, RecordError> {
    check_invoice_input_page(v)?;
    if v.encoded_len() > MAX_INPUT_PAGE_BYTES {
        return Err(RecordError("an InvoiceInputPage over 60 KiB"));
    }
    Ok(v.encode_to_vec())
}

/// Decodes and checks an `InvoiceInputPage` body.
///
/// # Errors
/// [`RecordError`] for bytes over [`MAX_INPUT_PAGE_BYTES`], bytes that do not decode, or the check's.
pub fn decode_invoice_input_page(bytes: &[u8]) -> Result<InvoiceInputPage, RecordError> {
    if bytes.len() > MAX_INPUT_PAGE_BYTES {
        return Err(RecordError("an InvoiceInputPage over 60 KiB"));
    }
    let v = InvoiceInputPage::decode(bytes).map_err(|_| RecordError("not an InvoiceInputPage"))?;
    check_invoice_input_page(&v)?;
    Ok(v)
}
