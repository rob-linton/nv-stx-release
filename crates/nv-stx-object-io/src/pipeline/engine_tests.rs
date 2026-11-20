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
        generation: InternalGenerationId::from_bytes([0x11; 16]).unwrap(),
        metadata: PutMetadata::default(),
        expected_head: None,
    }
}

const L: EngineLimits = EngineLimits {
    record_size: 4096,
    max_inline_records: 16,
    inline_max: 0,
    direct_min_object_bytes: 0,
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
        range: None.into(),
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

/// DENY (PILOT chunked PUT): above one inline page, a narrower configuration is unsupported, never truncated; at the
/// full width a PUT above 5 GiB is `EntityTooLarge` and one of more than 509 × 16 records is unsupported; a length
/// near u64::MAX never wraps. PRESERVE: one byte above the page at the full width is planned as 17 records.
#[test]
fn deny_an_object_above_the_inline_bound() {
    let b = bucket(3);
    let narrow = EngineLimits {
        record_size: 4096,
        max_inline_records: 15,
        inline_max: 0,
        direct_min_object_bytes: 0,
    };
    assert_eq!(
        code(plan_put(Some(&b), &put(3, 4096 * 15 + 1), &narrow)),
        err::ERR_UNSUPPORTED
    );
    let p = plan_put(Some(&b), &put(3, 4096 * 16 + 1), &L).unwrap();
    assert_eq!((p.count, p.last_len), (17, 1));
    assert_eq!(
        code(plan_put(Some(&b), &put(3, 4096 * 509 * 16 + 1), &L)),
        err::ERR_UNSUPPORTED
    );
    assert_eq!(
        code(plan_put(
            Some(&b),
            &put(3, (5 << 30) + 1),
            &EngineLimits::DEFAULT
        )),
        s3::S3_ENTITY_TOO_LARGE
    );
    assert!(plan_put(Some(&b), &put(3, 5 << 30), &EngineLimits::DEFAULT).is_ok());
    assert_eq!(
        code(plan_put(Some(&b), &put(3, u64::MAX), &L)),
        s3::S3_ENTITY_TOO_LARGE
    );
    let huge = EngineLimits {
        record_size: u64::MAX,
        max_inline_records: 16,
        inline_max: 0,
        direct_min_object_bytes: 0,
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
            inline_max: 0,
            direct_min_object_bytes: 0,
        },
        EngineLimits {
            record_size: 4096,
            max_inline_records: 0,
            inline_max: 0,
            direct_min_object_bytes: 0,
        },
        EngineLimits {
            record_size: 4096,
            max_inline_records: 17,
            inline_max: 0,
            direct_min_object_bytes: 0,
        },
    ] {
        assert_eq!(code(plan_put(Some(&b), &put(3, 1), &l)), err::ERR_INTERNAL);
    }
}

fn plan_of(len: u64) -> PutPlan {
    plan_put(Some(&bucket(3)), &put(3, len), &L).unwrap()
}

/// Feeds `body` in windows of `w` bytes; returns the emitted records.
/// The emitted `(index, bytes)` records and the received count.
type Cut = (Vec<(u32, Vec<u8>)>, u64);

fn cut(len: u64, body: &[u8], w: usize) -> Result<Cut, NvStxError> {
    let mut c = RecordCutter::new(plan_of(len));
    let mut out = Vec::new();
    for chunk in body.chunks(w.max(1)) {
        c.feed(chunk, |i, r| {
            out.push((i, r.to_vec()));
            Ok(())
        })?;
    }
    let n = c.finish()?;
    Ok((out, n))
}

fn body(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i % 251) as u8).collect()
}

/// PRESERVE (X5-b): any window size yields the planned records, in order, whose concatenation is the body.
#[test]
fn preserve_windows_of_any_size_cut_into_the_planned_records() {
    for len in [1usize, 4095, 4096, 4097, 3 * 4096 + 7, 16 * 4096] {
        let b = body(len);
        for w in [1, 7, 4096, 5000, len] {
            let (recs, n) = cut(len as u64, &b, w).unwrap();
            let p = plan_of(len as u64);
            assert_eq!(n, len as u64);
            assert_eq!(recs.len() as u32, p.count, "len {len} w {w}");
            for (k, (i, r)) in recs.iter().enumerate() {
                assert_eq!(*i as usize, k);
                assert_eq!(Some(r.len() as u64), p.record_len(*i));
            }
            let joined: Vec<u8> = recs.iter().flat_map(|(_, r)| r.iter().copied()).collect();
            assert_eq!(joined, b, "len {len} w {w}");
        }
    }
}

/// PRESERVE: an empty body emits nothing and finishes.
#[test]
fn preserve_an_empty_body_emits_no_record() {
    let (recs, n) = cut(0, &[], 1).unwrap();
    assert!(recs.is_empty());
    assert_eq!(n, 0);
}

/// DENY: one byte more than declared is refused; one byte less fails at finish. Neither is truncated or padded.
#[test]
fn deny_a_body_longer_or_shorter_than_declared() {
    let b = body(4097);
    assert_eq!(
        cut(4096, &b, 100).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(
        cut(4097, &b[..4096], 100).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
    assert_eq!(
        cut(0, &[1], 1).unwrap_err().code(),
        err::ERR_MALFORMED_MESSAGE
    );
}

/// DENY: an `emit` failure (a store error) stops the stream with that error, and no later record is emitted.
#[test]
fn deny_an_emit_failure_stops_the_stream() {
    let mut c = RecordCutter::new(plan_of(3 * 4096));
    let mut seen = Vec::new();
    let r = c.feed(&body(3 * 4096), |i, _| {
        seen.push(i);
        if i == 1 {
            Err(refuse(err::ERR_DEPENDENCY_UNAVAILABLE))
        } else {
            Ok(())
        }
    });
    assert_eq!(r.unwrap_err().code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(seen, vec![0, 1]);
}

/// The buffer never grows beyond one record (INV-IO-40).
#[test]
fn the_cutter_holds_at_most_one_record() {
    let mut c = RecordCutter::new(plan_of(16 * 4096));
    let b = body(16 * 4096);
    for chunk in b.chunks(3000) {
        c.feed(chunk, |_, _| Ok(())).unwrap();
        assert!(c.buf.capacity() <= 4096, "capacity {}", c.buf.capacity());
    }
    assert_eq!(c.finish().unwrap(), 16 * 4096);
}

/// B3: `ReadRange::resolve` cuts an S3 Range from the length the worker resolved, by SEAM-07 §3.11's rules (as
/// `nv_stx_s3::op::RangeSpec::resolve`): clamp, suffix, 416; an exact range is never clamped.
#[test]
fn b3_read_range_resolves_like_seam_07() {
    let r = |a, b| ByteRange::new(a, b);
    let from = |first, last| ReadRange::From { first, last };
    // PRESERVE
    assert_eq!(ReadRange::Whole.resolve(100), r(0, 100));
    assert_eq!(ReadRange::Whole.resolve(0), r(0, 0));
    assert_eq!(from(0, Some(9)).resolve(100), r(0, 10));
    assert_eq!(from(90, Some(500)).resolve(100), r(90, 100));
    assert_eq!(from(10, None).resolve(100), r(10, 100));
    assert_eq!(ReadRange::Suffix(30).resolve(100), r(70, 100));
    assert_eq!(ReadRange::Suffix(300).resolve(100), r(0, 100));
    assert_eq!(ReadRange::Exact(r(5, 6).unwrap()).resolve(100), r(5, 6));
    // DENY (416): a first byte at or past the end, last < first, a zero suffix, any range of an empty object, and an
    // exact range past the end or empty
    assert_eq!(from(100, None).resolve(100), None);
    assert_eq!(from(5, Some(4)).resolve(100), None);
    assert_eq!(ReadRange::Suffix(0).resolve(100), None);
    assert_eq!(ReadRange::Suffix(1).resolve(0), None);
    assert_eq!(from(0, Some(0)).resolve(0), None);
    assert_eq!(ReadRange::Exact(r(90, 101).unwrap()).resolve(100), None);
    assert_eq!(ReadRange::Exact(r(5, 5).unwrap()).resolve(100), None);
}

/// S6.29 q121, the PUT size gate: 0 is off, every length on the pool's own setting (`Pool`); a gate of G sends a
/// declared length of G or more `Direct` and anything shorter, the empty object included, `Buffered`.
#[test]
fn s629_the_size_gate_follows_the_declared_length() {
    for len in [0, 1, 64 << 20, MAX_PUT_SIZE] {
        assert_eq!(L.write_io_for(len), WriteIo::Pool, "off at {len}");
    }
    let g = EngineLimits {
        direct_min_object_bytes: 64 << 20,
        ..L
    };
    for (len, want) in [
        (0, WriteIo::Buffered),
        ((64 << 20) - 1, WriteIo::Buffered),
        (64 << 20, WriteIo::Direct),
        (1 << 30, WriteIo::Direct),
        (MAX_PUT_SIZE, WriteIo::Direct),
    ] {
        assert_eq!(g.write_io_for(len), want, "gate 64 MiB at {len}");
    }
}

/// S6.29 q121: the default gate is 64 MiB on x86_64 (q121g, XO GO of 20 November 2026: gate 64 MiB beat 128 MiB on
/// CPU with MiB/s equal or better; before, the rwx4 ruling's 128 MiB) and off everywhere else (aarch64 even at every
/// size). Literal numbers, not the constant, so a changed default fails here; and the default limits route a PUT one
/// byte under 64 MiB buffered and a 64 MiB one direct on x86_64, the pool's own setting elsewhere.
#[test]
fn s629_the_default_gate_is_the_measured_per_arch_crossover() {
    let d = EngineLimits::DEFAULT;
    if cfg!(target_arch = "x86_64") {
        assert_eq!(d.direct_min_object_bytes, 67_108_864);
        assert_eq!(d.write_io_for((64 << 20) - 1), WriteIo::Buffered);
        assert_eq!(d.write_io_for(64 << 20), WriteIo::Direct);
        assert_eq!(d.write_io_for(128 << 20), WriteIo::Direct);
        assert_eq!(d.write_io_for(1 << 30), WriteIo::Direct);
    } else {
        assert_eq!(d.direct_min_object_bytes, 0);
        assert_eq!(d.write_io_for(1 << 30), WriteIo::Pool);
    }
}
