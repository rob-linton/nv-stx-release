//! (S4.20 P4a) The pure part of credit notes and payment records (SEAM-25 §3.18, §3.19): the credit limit, the
//! credit-note number, the settlement of an invoice (`amount_due` and `payment_status`, derived on read and never
//! stored, INV-BIL-14) and the card-data screen of a payment's `external_reference` (INV-BIL-15). No I/O, clock,
//! randomness or floating point (INV-BIL-07); every sum is exact, checked i128 in minor units.
//!
//! This module stays in CP-023: `nv-stx-billing` holds no documents module (CT-BIL-36).

use nv_stx_billing::records::{CREDIT_NOTE_PREFIX, payment_kind};

/// A refusal of the model, named by its registry code ([`DocError::code`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DocError {
    /// `BIL_CREDIT_EXCEEDS_INVOICE`: the note's |total| is above what is still creditable.
    CreditExceeds,
    /// `BIL_PAYMENT_SECRET_REJECTED`: the reference looks like card data.
    SecretRejected,
    /// `BIL_ARITHMETIC_OVERFLOW`: a sum out of the i128 range.
    Overflow,
    /// `MGT_FIELD_INVALID`: a credit total that is not negative, or a payment kind v1 does not define.
    Invalid,
}

impl DocError {
    /// The SEAM-20 registry name.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CreditExceeds => "BIL_CREDIT_EXCEEDS_INVOICE",
            Self::SecretRejected => "BIL_PAYMENT_SECRET_REJECTED",
            Self::Overflow => "BIL_ARITHMETIC_OVERFLOW",
            Self::Invalid => "MGT_FIELD_INVALID",
        }
    }
}

// ---- credit notes -------------------------------------------------------------------------------------------------

/// SEAM-25 INV-BIL-10: a credit note of total `new_total` (negative minor units) fits an invoice of total
/// `invoice_total` that already carries credit notes summing to `earlier` (≤ 0): `|new_total| ≤ invoice_total −
/// |earlier|`.
///
/// # Errors
/// [`DocError::Invalid`] for a total that is not negative or earlier credits above zero; [`DocError::CreditExceeds`];
/// [`DocError::Overflow`].
pub fn credit_fits(invoice_total: i128, earlier: i128, new_total: i128) -> Result<(), DocError> {
    if new_total >= 0 || earlier > 0 {
        return Err(DocError::Invalid);
    }
    // earlier ≤ 0, so invoice_total + earlier is the amount still creditable
    let remaining = invoice_total
        .checked_add(earlier)
        .ok_or(DocError::Overflow)?;
    let asked = new_total.checked_neg().ok_or(DocError::Overflow)?;
    if asked > remaining {
        return Err(DocError::CreditExceeds);
    }
    Ok(())
}

/// The credit note number `INV-CN-<yyyy>-<seq:06>`, `yyyy` the UTC year of `issued_at_ms`.
#[must_use]
pub fn credit_note_number(seq: u64, issued_at_ms: i64) -> String {
    format!(
        "{CREDIT_NOTE_PREFIX}-{:04}-{seq:06}",
        super::invoice::utc_year(issued_at_ms)
    )
}

// ---- settlement ---------------------------------------------------------------------------------------------------

/// One stored document of an invoice as the settlement sums it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Entry {
    /// A credit note's total (negative minor units).
    Credit(i128),
    /// A payment record: its `payment_kind` code and its (positive) amount.
    Payment { kind: u32, amount: i128 },
}

/// The derived payment status (components.v1.json `BillingInvoiceView.payment_status`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PaymentStatus {
    /// Nothing paid net, something due.
    Unpaid,
    /// Something paid net, something still due.
    PartiallyPaid,
    /// Nothing due.
    Paid,
    /// More paid than due.
    Overpaid,
}

impl PaymentStatus {
    /// The wire word.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unpaid => "unpaid",
            Self::PartiallyPaid => "partially_paid",
            Self::Paid => "paid",
            Self::Overpaid => "overpaid",
        }
    }
}

/// An invoice's settlement, derived on read (INV-BIL-14), minor units.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settlement {
    /// `total + Σ credit totals − Σ payments + Σ refunds + Σ reversals`; may be negative.
    pub amount_due: i128,
    /// `Σ payments − Σ refunds − Σ reversals`.
    pub paid_net: i128,
    /// `Σ credit totals` (≤ 0).
    pub credited: i128,
}

impl Settlement {
    /// The status `amount_due` and `paid_net` give.
    #[must_use]
    pub const fn status(&self) -> PaymentStatus {
        if self.amount_due < 0 {
            PaymentStatus::Overpaid
        } else if self.amount_due == 0 {
            PaymentStatus::Paid
        } else if self.paid_net > 0 {
            PaymentStatus::PartiallyPaid
        } else {
            PaymentStatus::Unpaid
        }
    }
}

/// SEAM-25 INV-BIL-14: the settlement of an invoice of total `total` (minor units) under `entries` (its credit notes
/// and payment records): exact, checked, order-independent.
///
/// # Errors
/// [`DocError::Overflow`]; [`DocError::Invalid`] for a payment kind v1 does not define.
pub fn settle(total: i128, entries: &[Entry]) -> Result<Settlement, DocError> {
    let add = |a: i128, b: i128| a.checked_add(b).ok_or(DocError::Overflow);
    let (mut credited, mut paid_net) = (0i128, 0i128);
    for e in entries {
        match *e {
            Entry::Credit(t) => credited = add(credited, t)?,
            Entry::Payment { kind, amount } => {
                let signed = match kind {
                    payment_kind::EXTERNAL_REFERENCE | payment_kind::MANUAL_ENTRY => amount,
                    // a refund or a reversal gives money back: it raises what is due
                    payment_kind::REFUND | payment_kind::REVERSAL => {
                        amount.checked_neg().ok_or(DocError::Overflow)?
                    }
                    _ => return Err(DocError::Invalid),
                };
                paid_net = add(paid_net, signed)?;
            }
        }
    }
    let amount_due = add(total, credited)?
        .checked_sub(paid_net)
        .ok_or(DocError::Overflow)?;
    Ok(Settlement {
        amount_due,
        paid_net,
        credited,
    })
}

// ---- the card-data screen -----------------------------------------------------------------------------------------

/// The card-verification field names refused as whole words before `=` or `:` (case-insensitive).
const CVV_WORDS: [&[u8]; 6] = [b"cvv", b"cvv2", b"cvc", b"cvc2", b"csc", b"cid"];
/// Card-number lengths (ISO/IEC 7812 PANs).
const PAN_MIN: usize = 13;
const PAN_MAX: usize = 19;

/// SEAM-25 INV-BIL-15: refuses an `external_reference` that looks like card data: a 13-19 digit Luhn-valid run
/// (single spaces or dashes between digits ignored), a card-verification field name (`cvv`, `cvv2`, `cvc`, `cvc2`,
/// `csc`, `cid` as a whole word, case-insensitive, followed by optional spaces and `=` or `:`), or a magnetic-track
/// marker (`%B` and a digit; `;`, 13-19 digits and `=`). The value is never logged, here or by the caller.
///
/// # Errors
/// [`DocError::SecretRejected`].
pub fn screen_reference(s: &str) -> Result<(), DocError> {
    let b = s.as_bytes();
    if has_pan(b) || has_cvv_field(b) || has_track_marker(b) {
        return Err(DocError::SecretRejected);
    }
    Ok(())
}

/// The Luhn check of `digits` (each 0..=9).
fn luhn(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for (i, d) in digits.iter().rev().enumerate() {
        let mut v = u32::from(*d);
        if i % 2 == 1 {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
    }
    sum.is_multiple_of(10)
}

fn pan_like(digits: &[u8]) -> bool {
    (PAN_MIN..=PAN_MAX).contains(&digits.len()) && luhn(digits)
}

/// A maximal digit run (single spaces or dashes between two digits joined) or a contiguous digit run of 13-19 digits
/// that is Luhn-valid.
fn has_pan(b: &[u8]) -> bool {
    let mut joined: Vec<u8> = Vec::new();
    let mut contiguous: Vec<u8> = Vec::new();
    let mut i = 0;
    while let Some(&c) = b.get(i) {
        if c.is_ascii_digit() {
            joined.push(c - b'0');
            contiguous.push(c - b'0');
            i += 1;
            continue;
        }
        // contiguous digits end at any non-digit
        if pan_like(&contiguous) {
            return true;
        }
        contiguous.clear();
        let between_digits = matches!(c, b' ' | b'-')
            && !joined.is_empty()
            && b.get(i + 1).is_some_and(u8::is_ascii_digit)
            && i.checked_sub(1)
                .and_then(|p| b.get(p))
                .is_some_and(u8::is_ascii_digit);
        if !between_digits {
            if pan_like(&joined) {
                return true;
            }
            joined.clear();
        }
        i += 1;
    }
    pan_like(&contiguous) || pan_like(&joined)
}

const fn word_byte(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// A card-verification field name as a whole word, then optional spaces and `=` or `:`.
fn has_cvv_field(b: &[u8]) -> bool {
    for start in 0..b.len() {
        let after_word_boundary = start
            .checked_sub(1)
            .and_then(|p| b.get(p))
            .is_none_or(|c| !word_byte(*c));
        if !after_word_boundary {
            continue;
        }
        for w in CVV_WORDS {
            let Some(cand) = b.get(start..start + w.len()) else {
                continue;
            };
            if !cand.eq_ignore_ascii_case(w) {
                continue;
            }
            let rest = b.get(start + w.len()..).unwrap_or_default();
            let mut it = rest.iter().skip_while(|c| **c == b' ');
            if matches!(it.next(), Some(b'=' | b':')) {
                return true;
            }
        }
    }
    false
}

/// A track-1 start (`%B` and a digit) or a track-2 PAN (`;`, 13-19 digits, `=`).
fn has_track_marker(b: &[u8]) -> bool {
    for (i, c) in b.iter().enumerate() {
        match c {
            b'%' => {
                let next = b.get(i + 1).copied();
                if matches!(next, Some(b'B' | b'b')) && b.get(i + 2).is_some_and(u8::is_ascii_digit)
                {
                    return true;
                }
            }
            b';' => {
                let rest = b.get(i + 1..).unwrap_or_default();
                let n = rest.iter().take_while(|d| d.is_ascii_digit()).count();
                if (PAN_MIN..=PAN_MAX).contains(&n) && rest.get(n) == Some(&b'=') {
                    return true;
                }
            }
            _ => {}
        }
    }
    false
}

#[cfg(test)]
mod tests;
