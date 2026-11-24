//! (S4.20 P4a) Unit parts of CT-BIL-19 (credit limit, INV-BIL-10), CT-BIL-20 (derived payment status, INV-BIL-14) and
//! CT-BIL-21 (the card-data screen, INV-BIL-15), each a deny and allow pair.

use super::*;

// ---- credit limit -------------------------------------------------------------------------------------------------

#[test]
fn ct_bil_19_allow_credit_up_to_the_remaining_total() {
    assert_eq!(credit_fits(60, 0, -60), Ok(()));
    assert_eq!(credit_fits(60, -20, -40), Ok(()));
    assert_eq!(credit_fits(60, -20, -1), Ok(()));
}

#[test]
fn ct_bil_19_deny_credit_over_the_remaining_total() {
    assert_eq!(credit_fits(60, 0, -61), Err(DocError::CreditExceeds));
    assert_eq!(credit_fits(60, -20, -41), Err(DocError::CreditExceeds));
    assert_eq!(credit_fits(60, -60, -1), Err(DocError::CreditExceeds));
    assert_eq!(credit_fits(0, 0, -1), Err(DocError::CreditExceeds));
}

#[test]
fn ct_bil_19_deny_a_credit_that_is_not_negative_and_overflow() {
    assert_eq!(credit_fits(60, 0, 0), Err(DocError::Invalid));
    assert_eq!(credit_fits(60, 0, 5), Err(DocError::Invalid));
    assert_eq!(credit_fits(60, 1, -5), Err(DocError::Invalid));
    assert_eq!(credit_fits(60, 0, i128::MIN), Err(DocError::Overflow));
    assert_eq!(credit_fits(i128::MIN, -1, -1), Err(DocError::Overflow));
}

#[test]
fn credit_note_numbers_carry_the_utc_year_and_six_digits() {
    // 1 October 2026 00:00 UTC
    assert_eq!(
        credit_note_number(1, 1_790_812_800_000),
        "INV-CN-2026-000001"
    );
    // 31 December 2026 23:59:59.999 UTC and 1 January 2027 00:00 UTC
    assert_eq!(
        credit_note_number(42, 1_798_761_599_999),
        "INV-CN-2026-000042"
    );
    assert_eq!(
        credit_note_number(1_234_567, 1_798_761_600_000),
        "INV-CN-2027-1234567"
    );
}

// ---- settlement ---------------------------------------------------------------------------------------------------

fn pay(kind: u32, amount: i128) -> Entry {
    Entry::Payment { kind, amount }
}

#[test]
fn ct_bil_20_status_moves_unpaid_partially_paid_paid_overpaid() {
    let s = settle(60, &[]).unwrap();
    assert_eq!((s.amount_due, s.status()), (60, PaymentStatus::Unpaid));
    let s = settle(60, &[pay(payment_kind::EXTERNAL_REFERENCE, 20)]).unwrap();
    assert_eq!(
        (s.amount_due, s.status()),
        (40, PaymentStatus::PartiallyPaid)
    );
    let s = settle(
        60,
        &[
            pay(payment_kind::EXTERNAL_REFERENCE, 20),
            pay(payment_kind::MANUAL_ENTRY, 40),
        ],
    )
    .unwrap();
    assert_eq!((s.amount_due, s.status()), (0, PaymentStatus::Paid));
    let s = settle(60, &[pay(payment_kind::MANUAL_ENTRY, 75)]).unwrap();
    assert_eq!((s.amount_due, s.status()), (-15, PaymentStatus::Overpaid));
}

#[test]
fn ct_bil_20_credit_notes_lower_and_refunds_and_reversals_raise_amount_due() {
    let s = settle(60, &[Entry::Credit(-10)]).unwrap();
    assert_eq!((s.amount_due, s.status()), (50, PaymentStatus::Unpaid));
    assert_eq!(s.credited, -10);
    let s = settle(60, &[Entry::Credit(-60)]).unwrap();
    assert_eq!((s.amount_due, s.status()), (0, PaymentStatus::Paid));
    let s = settle(
        60,
        &[
            pay(payment_kind::EXTERNAL_REFERENCE, 60),
            pay(payment_kind::REFUND, 15),
        ],
    )
    .unwrap();
    assert_eq!((s.amount_due, s.paid_net), (15, 45));
    assert_eq!(s.status(), PaymentStatus::PartiallyPaid);
    let s = settle(
        60,
        &[
            pay(payment_kind::EXTERNAL_REFERENCE, 60),
            pay(payment_kind::REVERSAL, 60),
        ],
    )
    .unwrap();
    assert_eq!((s.amount_due, s.status()), (60, PaymentStatus::Unpaid));
}

#[test]
fn ct_bil_20_settlement_is_order_independent_and_checked() {
    let a = [
        Entry::Credit(-5),
        pay(payment_kind::MANUAL_ENTRY, 7),
        pay(payment_kind::REFUND, 3),
    ];
    let mut b = a;
    b.reverse();
    assert_eq!(settle(100, &a), settle(100, &b));
    assert_eq!(
        settle(i128::MAX, &[pay(payment_kind::REFUND, 1)]),
        Err(DocError::Overflow)
    );
    assert_eq!(settle(1, &[pay(9, 1)]), Err(DocError::Invalid));
}

// ---- card-data screen ---------------------------------------------------------------------------------------------

/// DENY: Luhn-valid 13-19 digit runs, bare and with single spaces or dashes between digits.
#[test]
fn ct_bil_21_deny_a_luhn_valid_card_number() {
    for r in [
        "4111111111111111",
        "card 4111111111111111 paid",
        "4111 1111 1111 1111",
        "4111-1111-1111-1111",
        "ref:5500005555555559",
        "378282246310005",
        "4222222222222",
        "6011000990139424",
        // a contiguous PAN beside a lone extra digit
        "4111111111111111 7",
    ] {
        assert_eq!(
            screen_reference(r),
            Err(DocError::SecretRejected),
            "a PAN passed the screen"
        );
    }
}

/// ALLOW: the twins: a non-Luhn 16-digit run, short and long numeric references, ordinary references.
#[test]
fn ct_bil_21_allow_non_luhn_runs_and_ordinary_references() {
    for r in [
        "4111111111111112",
        "4111 1111 1111 1112",
        "INV-2026-000001",
        "wire 2026-11-24 #883421",
        "SEPA E2E 12345678",
        "123456789012",
        "12345678901234567890123",
        "ach-trace-0001",
        "",
        "paid by cheque, ref cid-77",
    ] {
        assert_eq!(screen_reference(r), Ok(()), "{r:?} refused");
    }
    assert!(!luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2]));
    assert!(luhn(&[4, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]));
}

/// DENY: card-verification field names, whole word, any case, before `=` or `:`.
#[test]
fn ct_bil_21_deny_cvv_like_fields() {
    for r in [
        "cvv=123",
        "CVV2: 123",
        "x cvc =1",
        "Cvc2:9",
        "csc   = 000",
        "note;cid:1234",
        "a,cvv:",
    ] {
        assert_eq!(
            screen_reference(r),
            Err(DocError::SecretRejected),
            "a CVV field passed the screen"
        );
    }
}

/// ALLOW: the same letters inside a word, or not followed by `=`/`:`.
#[test]
fn ct_bil_21_allow_cvv_letters_that_are_not_a_field() {
    for r in [
        "acvv=1",
        "cvv_x=1",
        "cvv3=1",
        "cvv 123",
        "decided: ok",
        "lucid:1",
        "cid-77",
    ] {
        assert_eq!(screen_reference(r), Ok(()), "{r:?} refused");
    }
}

/// DENY: track-data markers.
#[test]
fn ct_bil_21_deny_track_markers() {
    for r in [
        "%B4",
        "x%B1234^DOE/J",
        ";1234567890123=",
        "t2 ;1234567890123456789=2512",
    ] {
        assert_eq!(
            screen_reference(r),
            Err(DocError::SecretRejected),
            "a track marker passed the screen"
        );
    }
}

/// ALLOW: a percent or a semicolon that is not a track marker.
#[test]
fn ct_bil_21_allow_percent_and_semicolons_that_are_not_tracks() {
    for r in [
        "%BX",
        "50%B",
        "a;b=c",
        ";123456789012=",
        ";12345678901234567890=",
        ";1234567890123",
    ] {
        assert_eq!(screen_reference(r), Ok(()), "{r:?} refused");
    }
}
