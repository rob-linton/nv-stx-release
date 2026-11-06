//! CT-BIL-05 (SEAM-25 §3.7): every SEAM-07 `S3OperationId` has exactly one request class, and every class entry names
//! an operation SEAM-07 assigns. Here because nv-stx-lb, the canonical request counting point (INV-BIL-24), links both
//! nv-stx-s3 and nv-stx-billing; `S3OperationId` is `#[non_exhaustive]`, so the operations are enumerated through
//! `from_code` over the whole code space (SEAM-07 INV-S3-43: `0x0001`-`0x7FFF`), never from a hand list.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)] // an integration-test file; SEAM-01 §3.11

use nv_stx_billing::meter::by_ordinal;
use nv_stx_billing::request_class::{REQUEST_CLASSES_V1, class_of};
use nv_stx_s3::op::S3OperationId;

#[test]
fn ct_bil_05_every_s3_operation_has_exactly_one_request_class() {
    let mut ops = 0;
    for code in 0u16..=u16::MAX {
        let Some(op) = S3OperationId::from_code(u64::from(code)) else {
            continue;
        };
        assert_eq!(op.code(), code);
        let class =
            class_of(code).unwrap_or_else(|| panic!("{op:?} ({code}) has no request class"));
        let meter = by_ordinal(class).unwrap();
        assert!(
            meter.id.as_str().starts_with("requests."),
            "{op:?} → {}",
            meter.id.as_str()
        );
        assert_eq!(
            REQUEST_CLASSES_V1
                .iter()
                .filter(|(c, _)| *c == code)
                .count(),
            1,
            "{op:?} is listed exactly once"
        );
        ops += 1;
    }
    assert!(
        ops >= 40,
        "SEAM-07 assigns at least the 40 operations of main on 7 November 2026"
    );
    for &(code, _) in REQUEST_CLASSES_V1 {
        assert!(
            S3OperationId::from_code(u64::from(code)).is_some(),
            "class entry {code} names no SEAM-07 operation"
        );
    }
    assert_eq!(
        REQUEST_CLASSES_V1.len(),
        ops,
        "one entry per operation, no extras"
    );
}
