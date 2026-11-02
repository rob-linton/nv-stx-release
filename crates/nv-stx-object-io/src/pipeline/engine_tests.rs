//! X5-a admission (D36-X5 plan §4). Both halves: the context's bucket is admitted with an exact record plan, and a
//! foreign bucket or a context without one is refused with the one concealed answer.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use super::*;

fn bucket(b: u8) -> BucketId {
    BucketId::from_bytes([b; 16]).unwrap()
}

fn put(b: u8, len: u64) -> PutRequest {
    PutRequest {
        bucket: bucket(b),
        key: ObjectKey::from_wire_bytes(b"photos/a.jpg").unwrap(),
        len,
        conditional: PutCondition::None,
    }
}

const L: EngineLimits = EngineLimits {
    record_size: 4096,
    max_inline_records: 16,
};

fn code(r: Result<PutPlan, NvStxError>) -> ErrorCode {
    r.unwrap_err().code()
}

fn sum(p: &PutPlan) -> u64 {
    (0..p.count).map(|i| p.record_len(i).unwrap()).sum()
}

/// PRESERVE: the context's bucket is admitted, and the record lengths sum to the declared length, at every boundary.
#[test]
fn preserve_the_contexts_bucket_gets_an_exact_record_plan() {
    let b = bucket(3);
    for (len, count, last) in [
        (1, 1, 1),
        (4095, 1, 4095),
        (4096, 1, 4096),
        (4097, 2, 1),
        (4096 * 16, 16, 4096),
        (4096 * 16 - 1, 16, 4095),
    ] {
        let p = plan_put(Some(&b), &put(3, len), &L).unwrap();
        assert_eq!((p.count, p.last_len), (count, last), "len {len}");
        assert_eq!(sum(&p), len, "len {len}");
        assert_eq!(p.record_len(p.count), None);
    }
}

/// PRESERVE: a zero-length object has no record (SEAM-04: one ROOT leaf with zero entries).
#[test]
fn preserve_an_empty_object_has_no_record() {
    let p = plan_put(Some(&bucket(3)), &put(3, 0), &L).unwrap();
    assert_eq!(p.count, 0);
    assert_eq!(p.record_len(0), None);
}

/// DENY: a foreign bucket and a context without a bucket get the same concealed answer, the one an absent object gets.
#[test]
fn deny_a_foreign_bucket_answers_like_an_absent_object() {
    let foreign = code(plan_put(Some(&bucket(3)), &put(4, 10), &L));
    let none = code(plan_put(None, &put(4, 10), &L));
    assert_eq!(foreign, err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(none, foreign);
    let get = GetRequest {
        bucket: bucket(4),
        key: ObjectKey::from_wire_bytes(b"k").unwrap(),
        version: VersionSelector::Current,
        range: None,
    };
    assert_eq!(
        bind_bucket(Some(&bucket(3)), &get.bucket)
            .unwrap_err()
            .code(),
        foreign
    );
    // the paired positive: the same request in its own bucket is admitted
    assert!(bind_bucket(Some(&bucket(4)), &get.bucket).is_ok());
}

/// DENY: one byte above the inline bound is unsupported, never truncated; a length near u64::MAX never wraps.
#[test]
fn deny_an_object_above_the_inline_bound() {
    let b = bucket(3);
    assert_eq!(
        code(plan_put(Some(&b), &put(3, 4096 * 16 + 1), &L)),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(
        code(plan_put(Some(&b), &put(3, u64::MAX), &L)),
        err::ERR_UNSUPPORTED
    );
    let huge = EngineLimits {
        record_size: u64::MAX,
        max_inline_records: 16,
    };
    assert_eq!(
        code(plan_put(Some(&b), &put(3, 5), &huge)),
        err::ERR_INTERNAL
    );
}

/// DENY: invalid limits are refused rather than producing a plan.
#[test]
fn deny_invalid_limits() {
    let b = bucket(3);
    for l in [
        EngineLimits {
            record_size: 0,
            max_inline_records: 16,
        },
        EngineLimits {
            record_size: 4096,
            max_inline_records: 0,
        },
        EngineLimits {
            record_size: 4096,
            max_inline_records: 17,
        },
    ] {
        assert_eq!(code(plan_put(Some(&b), &put(3, 1), &l)), err::ERR_INTERNAL);
    }
}
