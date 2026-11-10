//! S4.6 writer locks: the head checks of the five lock operations (`writer_lock_args`), both halves. The token rule
//! per operation (slice 2's acquire, heartbeat and release, and slice 3's reconcile and break), and the break's two
//! headers: `x-nv-stx-lock-expected-counter` (a canonical decimal u64 >= 1) and `x-nv-stx-lock-reason` (1..=1,024
//! printable ASCII bytes). Oracles: the SEAM-06 §3.11/§3.20 bounds and the registered codes read by name.
#![allow(
    clippy::expect_used,
    clippy::unwrap_used,
    clippy::panic,
    clippy::indexing_slicing,
    reason = "tests"
)]

use nv_stx_errors::{ErrorCode, dm, lk, s3 as codes};
use nv_stx_s3::adapter::ParsedParts;
use nv_stx_s3::op::{Addressing, S3OperationId};
use nv_stx_s3::sigv4::{AccessKeyId, SigV4Date};
use nv_stx_types::id::{RequestId, TypedId};

use super::*;

fn rid() -> RequestId {
    TypedId::from_bytes([0x46; 16]).expect("id")
}

fn args(op: S3OperationId, headers: Vec<(&[u8], &[u8])>) -> Result<WriterLockArgs, S3Error> {
    writer_lock_args(&ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"POST",
        raw_path: b"/",
        raw_query: b"",
        headers,
        authority: b"s3.example",
        framing: Framing::None,
        expect_continue: false,
        keep_alive: true,
        op,
        bucket: Some(b"bucket".to_vec()),
        key: Some(b"k/x".to_vec()),
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261109").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: rid(),
    }))
}

fn code(r: Result<WriterLockArgs, S3Error>) -> ErrorCode {
    match r {
        Ok(a) => panic!("expected a refusal, got {a:?}"),
        Err(e) => e.error().code(),
    }
}

const TOKEN: (&[u8], &[u8]) = (b"x-nv-stx-lock-token", b"AAAA");
const COUNTER: (&[u8], &[u8]) = (b"x-nv-stx-lock-expected-counter", b"7");
const REASON: (&[u8], &[u8]) = (b"x-nv-stx-lock-reason", b"owner host lost (ticket 42)");

/// ALLOW: acquire with no token; heartbeat, release and reconcile with exactly one token, returned as its text; none of
/// them carries break fields. DENY: a token on acquire or break, none or two on a token operation, and a non-ASCII
/// token are each the one `LK_TOKEN_INVALID`.
#[test]
fn the_token_follows_the_operation() {
    let a = args(S3OperationId::WriterLockAcquire, vec![]).unwrap();
    assert_eq!(a.token, None);
    assert_eq!((a.expected_counter, a.reason), (None, None));
    for op in [
        S3OperationId::WriterLockHeartbeat,
        S3OperationId::WriterLockRelease,
        S3OperationId::WriterLockReconcile,
    ] {
        let a = args(op, vec![TOKEN]).unwrap();
        assert_eq!(a.token.as_deref(), Some("AAAA"), "{op:?}");
        assert_eq!((a.expected_counter, a.reason.as_deref()), (None, None));
        assert_eq!(
            code(args(op, vec![])),
            lk::LK_TOKEN_INVALID,
            "{op:?} no token"
        );
        assert_eq!(
            code(args(op, vec![TOKEN, TOKEN])),
            lk::LK_TOKEN_INVALID,
            "{op:?} two tokens"
        );
        assert_eq!(
            code(args(op, vec![(b"x-nv-stx-lock-token", "é".as_bytes())])),
            lk::LK_TOKEN_INVALID,
            "{op:?} not ASCII"
        );
    }
    assert_eq!(
        code(args(S3OperationId::WriterLockAcquire, vec![TOKEN])),
        lk::LK_TOKEN_INVALID
    );
    assert_eq!(
        code(args(
            S3OperationId::WriterLockBreak,
            vec![TOKEN, COUNTER, REASON]
        )),
        lk::LK_TOKEN_INVALID,
        "a break presents no token"
    );
}

/// ALLOW: a break with one canonical counter >= 1 (up to u64::MAX) and one printable reason of 1 or 1,024 bytes;
/// surrounding whitespace is the header's, not the value's. DENY (400 InvalidArgument, `DM_NON_CANONICAL_TEXT`): no
/// counter, no reason, two of either, 0, a leading zero, a sign, a space inside, a non-digit, u64::MAX + 1, an empty
/// reason, 1,025 bytes, a control character or a non-ASCII byte.
#[test]
fn a_break_needs_one_canonical_counter_and_one_bounded_printable_reason() {
    let ok = args(S3OperationId::WriterLockBreak, vec![COUNTER, REASON]).unwrap();
    assert_eq!(ok.token, None);
    assert_eq!(ok.expected_counter, Some(7));
    assert_eq!(ok.reason.as_deref(), Some("owner host lost (ticket 42)"));
    let max = u64::MAX.to_string();
    let r1024 = "r".repeat(1024);
    for (c, r) in [
        ("1", "x"),
        (max.as_str(), r1024.as_str()),
        (" 12 ", "  padded reason  "),
    ] {
        let a = args(
            S3OperationId::WriterLockBreak,
            vec![
                (b"x-nv-stx-lock-expected-counter", c.as_bytes()),
                (b"x-nv-stx-lock-reason", r.as_bytes()),
            ],
        )
        .unwrap();
        assert_eq!(a.expected_counter, Some(c.trim().parse().unwrap()));
        assert_eq!(a.reason.as_deref(), Some(r.trim()));
    }
    let over = "18446744073709551616";
    let r1025 = "r".repeat(1025);
    let bad_counters: [&[u8]; 8] = [
        b"0",
        b"07",
        b"+7",
        b"-7",
        b"7 8",
        b"7a",
        over.as_bytes(),
        b"",
    ];
    for c in bad_counters {
        assert_eq!(
            code(args(
                S3OperationId::WriterLockBreak,
                vec![(b"x-nv-stx-lock-expected-counter", c), REASON]
            )),
            dm::DM_NON_CANONICAL_TEXT,
            "counter {:?}",
            String::from_utf8_lossy(c)
        );
    }
    let bad_reasons: [&[u8]; 4] = [b"", r1025.as_bytes(), b"tab\there", "café".as_bytes()];
    for r in bad_reasons {
        assert_eq!(
            code(args(
                S3OperationId::WriterLockBreak,
                vec![COUNTER, (b"x-nv-stx-lock-reason", r)]
            )),
            dm::DM_NON_CANONICAL_TEXT,
            "reason of {} bytes",
            r.len()
        );
    }
    for (headers, why) in [
        (vec![REASON], "no counter"),
        (vec![COUNTER], "no reason"),
        (vec![COUNTER, COUNTER, REASON], "two counters"),
        (vec![COUNTER, REASON, REASON], "two reasons"),
    ] {
        assert_eq!(
            code(args(S3OperationId::WriterLockBreak, headers)),
            dm::DM_NON_CANONICAL_TEXT,
            "{why}"
        );
    }
}

/// SEAM-07 INV-S3-22: a break header on another lock operation is never ignored: 501 `S3_HEADER_UNSUPPORTED`, against
/// the same request without it (ALLOW above).
#[test]
fn a_break_header_on_another_lock_operation_is_refused() {
    for (op, mut headers) in [
        (S3OperationId::WriterLockAcquire, vec![]),
        (S3OperationId::WriterLockHeartbeat, vec![TOKEN]),
        (S3OperationId::WriterLockRelease, vec![TOKEN]),
        (S3OperationId::WriterLockReconcile, vec![TOKEN]),
    ] {
        assert!(args(op, headers.clone()).is_ok(), "{op:?}");
        for extra in [COUNTER, REASON] {
            headers.push(extra);
            assert_eq!(
                code(args(op, headers.clone())),
                codes::S3_HEADER_UNSUPPORTED,
                "{op:?}"
            );
            headers.pop();
        }
    }
}

fn put_token(headers: Vec<(&[u8], &[u8])>) -> Result<Option<String>, S3Error> {
    put_lock_token(&ParsedRequest::new(ParsedParts {
        head_len: 0,
        method: b"PUT",
        raw_path: b"/",
        raw_query: b"",
        headers,
        authority: b"s3.example",
        framing: Framing::Length(5),
        expect_continue: false,
        keep_alive: true,
        op: S3OperationId::PutObject,
        bucket: Some(b"bucket".to_vec()),
        key: Some(b"k/x".to_vec()),
        addressing: Addressing::Path,
        access_key_id: AccessKeyId::new(b"AKIDEXAMPLE").expect("akid"),
        date: SigV4Date::new(*b"20261109").expect("date"),
        region: SigningRegion::new(b"us-east-1").expect("region"),
        request_id: rid(),
    }))
}

/// S4.6 slice 3: a whole PutObject's token. ALLOW: none is `None`; one is its text, trimmed as HTTP trims it. DENY:
/// two, an empty one and a non-ASCII one are each the one `LK_TOKEN_INVALID` (SEAM-06 INV-LK-17).
#[test]
fn a_put_carries_at_most_one_ascii_token() {
    assert_eq!(put_token(vec![]).unwrap(), None);
    assert_eq!(put_token(vec![TOKEN]).unwrap().as_deref(), Some("AAAA"));
    assert_eq!(
        put_token(vec![(b"x-nv-stx-lock-token", b" AAAA ")])
            .unwrap()
            .as_deref(),
        Some("AAAA")
    );
    for bad in [
        vec![TOKEN, TOKEN],
        vec![(b"x-nv-stx-lock-token".as_slice(), b"".as_slice())],
        vec![(b"x-nv-stx-lock-token".as_slice(), "é".as_bytes())],
    ] {
        match put_token(bad) {
            Ok(t) => panic!("expected a refusal, got {t:?}"),
            Err(e) => assert_eq!(e.error().code(), lk::LK_TOKEN_INVALID),
        }
    }
}

/// `Debug` never shows the token, and shows the reason by length only.
#[test]
fn writer_lock_args_debug_redacts_the_token_and_the_reason() {
    let a = WriterLockArgs {
        token: Some("SECRETTOKEN".to_owned()),
        expected_counter: Some(3),
        reason: Some("tenant text".to_owned()),
    };
    let d = format!("{a:?}");
    assert!(
        !d.contains("SECRETTOKEN") && !d.contains("tenant text"),
        "{d}"
    );
    assert!(d.contains("reason_len: Some(11)"), "{d}");
}
