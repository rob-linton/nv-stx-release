//! CT-TEL-10, the golden half (SEAM-18 §3.8; WP-D0-11 (e) slice 2b): `AuditBatch` v1 against the vectors of the
//! independent reference `tools/fixture-ref/telemetry/audit_batch_ref.py`. Every batch decodes or is refused with the
//! reference's reason; both digests equal the reference's recomputation; every chain verifies, or fails at the
//! reference's rule and batch, from the genesis (tamper: a flipped event byte, a dropped event, reordered events,
//! reordered and replayed batches, a broken prev digest, a header changed under its digest, an audit-sequence gap and
//! an unscanned source position). Plus the unit cases a vector cannot carry: `seal` round trips, and a batch over
//! 1 MiB is `TooLarge`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::path::PathBuf;

use nv_stx_telemetry::audit::batch::{
    AuditBatch, ChainStart, HeadRange, MAX_BATCH_BYTES, OutboxRange, SealHeader, SealedBy,
    SourceEvent, SourceRange, VerifyFailure, decode_batch, encode_batch, events_digest, seal,
    seal_input, source_range, verify_chain,
};
use nv_stx_telemetry::audit::proto::{
    AuditStreamRef, ClockQualityStamp, ClockState, ScopeKind, StreamKind, TelemetryScope,
};

fn sha(b: &[u8]) -> [u8; 32] {
    let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, b);
    d.as_ref().try_into().unwrap()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Vectors {
    batches: BTreeMap<String, Vec<u8>>,
    decode: BTreeMap<String, String>,
    digest: BTreeMap<String, (String, String)>,
    source: Vec<(u64, Vec<u8>)>,
    chains: Vec<(String, Vec<String>, Vec<String>)>,
}

fn vectors() -> Vectors {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../schemas/telemetry/fixtures/audit-batch/audit-batch.v1.vectors.txt");
    let text = std::fs::read_to_string(path).expect("the vectors (audit_batch_ref.py --write)");
    let mut v = Vectors {
        batches: BTreeMap::new(),
        decode: BTreeMap::new(),
        digest: BTreeMap::new(),
        source: Vec::new(),
        chains: Vec::new(),
    };
    for line in text.lines().filter(|l| !l.starts_with('#')) {
        let f: Vec<&str> = line.split(' ').collect();
        match f[0] {
            "batch" => {
                v.batches.insert(f[1].into(), unhex(f[2]));
            }
            "decode" => {
                v.decode.insert(f[1].into(), f[2..].join(" "));
            }
            "digest" => {
                v.digest.insert(f[1].into(), (f[2].into(), f[3].into()));
            }
            "source" => v.source.push((f[2].parse().unwrap(), unhex(f[3]))),
            "chain" => v.chains.push((
                f[1].into(),
                f[2].split(',').map(str::to_owned).collect(),
                f[3..].iter().map(|s| (*s).to_owned()).collect(),
            )),
            other => panic!("unknown record {other}"),
        }
    }
    // 4 golden batches, 7 tampered, 8 refusals; 2 good chains and 10 tampered (a drift in the reference shows here)
    assert_eq!(
        (v.batches.len(), v.chains.len()),
        (19, 12),
        "the vectors are complete"
    );
    v
}

/// Every batch decodes (and re-encodes to its exact bytes) or is refused with the reference's reason; both digests
/// equal the reference's recomputation.
#[test]
fn ct_tel_10_batches_decode_or_refuse_as_the_reference_says() {
    let v = vectors();
    for (name, bytes) in &v.batches {
        let want = &v.decode[name];
        match decode_batch(bytes) {
            Ok(b) => {
                assert_eq!(want, "ok", "{name}: decoded, the reference refuses it");
                assert_eq!(&encode_batch(&b).unwrap(), bytes, "{name}: exact bytes");
                let (ed, bd) = &v.digest[name];
                assert_eq!(
                    &hex(&events_digest(&b.events, sha)),
                    ed,
                    "{name}: events_digest"
                );
                assert_eq!(
                    &hex(&nv_stx_telemetry::audit::batch::batch_digest(&b, sha)),
                    bd,
                    "{name}: batch_digest"
                );
            }
            Err(e) => assert_eq!(want, &format!("reject {}", e.reason()), "{name}"),
        }
    }
}

/// Every chain verifies, or fails at the reference's rule and batch (CT-TEL-10 tamper cases).
#[test]
fn ct_tel_10_chains_verify_or_fail_where_the_reference_says() {
    let v = vectors();
    let source: Vec<SourceEvent<'_>> = v
        .source
        .iter()
        .map(|(o, d)| SourceEvent {
            commit_order: *o,
            data: d,
        })
        .collect();
    for (chain, names, want) in &v.chains {
        let batches: Vec<AuditBatch> = names
            .iter()
            .map(|n| decode_batch(&v.batches[n]).unwrap())
            .collect();
        let got = verify_chain(&batches, ChainStart::GENESIS, Some(&source), sha);
        match (want[0].as_str(), got) {
            ("ok", Ok(ok)) => {
                let n: Vec<u64> = want[1..].iter().map(|s| s.parse().unwrap()).collect();
                assert_eq!(
                    vec![ok.batches, ok.events, ok.unsigned, ok.signed_unchecked],
                    n,
                    "{chain}"
                );
            }
            ("fail", Err(e)) => {
                let at = match &e {
                    VerifyFailure::BatchSeq { expected, .. } => *expected,
                    VerifyFailure::Structure { batch_seq, .. }
                    | VerifyFailure::Stream { batch_seq }
                    | VerifyFailure::Chain { batch_seq }
                    | VerifyFailure::AuditSeq { batch_seq }
                    | VerifyFailure::EventsDigest { batch_seq }
                    | VerifyFailure::BatchDigest { batch_seq }
                    | VerifyFailure::SourceRange { batch_seq }
                    | VerifyFailure::Completeness { batch_seq } => *batch_seq,
                };
                assert_eq!(
                    (e.reason().to_owned(), at.to_string()),
                    (want[1].clone(), want[2].clone()),
                    "{chain}"
                );
            }
            (w, g) => panic!("{chain}: the reference says {w}, verify_chain answered {g:?}"),
        }
    }
}

fn header(batch_seq: u64, first: u64, range: (u64, u64), prev: [u8; 32]) -> SealHeader {
    SealHeader {
        stream: AuditStreamRef {
            scope: Some(TelemetryScope {
                kind: ScopeKind::Namespace as i32,
                tenant_id: vec![2; 16],
                namespace_id: vec![3; 16],
                ..Default::default()
            }),
            stream_kind: StreamKind::T1 as i32,
            partition: 9u16.to_be_bytes().to_vec(),
        },
        batch_seq,
        first_audit_seq: first,
        source_range: SourceRange {
            range: Some(source_range::Range::Outbox(OutboxRange {
                partition: 9,
                first_order: range.0,
                last_order: range.1,
            })),
        },
        prev_batch_digest: prev,
        sealed_by: SealedBy {
            node_id: vec![1; 16],
            role: 3,
            identity_key_id: Vec::new(),
            sealer_cert_sha256: vec![0; 32],
        },
        sealed_unix_ns: 1,
        clock: ClockQualityStamp {
            state: ClockState::Unqualified as i32,
            uncertainty_ns: None,
            policy_generation: 0,
        },
    }
}

/// `seal` builds what decode and verify accept, unsigned and counted as unsigned (never as verified), and the next
/// batch continues the chain; `seal_input` binds the batch digest.
#[test]
fn sealed_batches_round_trip_and_chain_and_count_as_unsigned() {
    let ev = |n: u8| vec![n; 40];
    let b1 = seal(header(1, 1, (1, 2), [0; 32]), vec![ev(1), ev(2)], sha).unwrap();
    let d1: [u8; 32] = b1.batch_digest.clone().try_into().unwrap();
    let b2 = seal(header(2, 3, (3, 3), d1), vec![ev(3)], sha).unwrap();
    for b in [&b1, &b2] {
        assert_eq!(&decode_batch(&encode_batch(b).unwrap()).unwrap(), b);
    }
    let src: Vec<(u64, Vec<u8>)> = vec![(1, ev(1)), (2, ev(2)), (3, ev(3))];
    let src: Vec<SourceEvent<'_>> = src
        .iter()
        .map(|(o, d)| SourceEvent {
            commit_order: *o,
            data: d,
        })
        .collect();
    let ok = verify_chain(
        &[b1.clone(), b2.clone()],
        ChainStart::GENESIS,
        Some(&src),
        sha,
    )
    .unwrap();
    assert_eq!(
        (ok.batches, ok.events, ok.unsigned, ok.signed_unchecked),
        (2, 3, 2, 0)
    );
    assert_eq!(ok.next.batch_seq, 3);
    assert_eq!(ok.next.audit_seq, 4);
    assert_eq!(ok.next.next_order, 4);
    // resuming from a verified prefix needs that prefix's state, never the genesis
    let resumed = verify_chain(std::slice::from_ref(&b2), ok_after(&b1), Some(&src), sha).unwrap();
    assert_eq!(resumed.batches, 1);
    assert!(verify_chain(std::slice::from_ref(&b2), ChainStart::GENESIS, None, sha).is_err());
    // with a source the completeness check ran; without one it did not, and says so (never a silent pass)
    assert!(ok.completeness_checked);
    let blind = verify_chain(&[b1.clone(), b2.clone()], ChainStart::GENESIS, None, sha).unwrap();
    assert!(!blind.completeness_checked);
    let input = seal_input(&b1);
    assert!(input.starts_with(b"nv-stx audit-seal v1"));
    assert_eq!(&input[20..52], b1.batch_digest.as_slice());
    // the events stay out of Debug
    assert!(!format!("{b1:?}").contains("[1, 1, 1"));
}

fn ok_after(b: &AuditBatch) -> ChainStart {
    let Some(source_range::Range::Outbox(o)) =
        b.source_range.as_ref().and_then(|r| r.range.as_ref())
    else {
        panic!("a T1 batch")
    };
    ChainStart {
        batch_seq: b.batch_seq + 1,
        prev_batch_digest: b.batch_digest.clone().try_into().unwrap(),
        audit_seq: b.last_audit_seq + 1,
        next_order: o.last_order + 1,
    }
}

/// (S1.18 (C)) A T2 batch header: the tenant's administrative stream, partition 0, `range` the source range given.
fn t2_header(
    batch_seq: u64,
    first: u64,
    stream_kind: StreamKind,
    range: source_range::Range,
    prev: [u8; 32],
) -> SealHeader {
    let mut h = header(batch_seq, first, (first, first), prev);
    h.stream = AuditStreamRef {
        scope: Some(TelemetryScope {
            kind: ScopeKind::Tenant as i32,
            tenant_id: vec![2; 16],
            ..Default::default()
        }),
        stream_kind: stream_kind as i32,
        partition: 0u16.to_be_bytes().to_vec(),
    };
    h.source_range = SourceRange { range: Some(range) };
    h
}

fn head(first_seq: u64, last_seq: u64) -> source_range::Range {
    source_range::Range::Head(HeadRange {
        partition: 0,
        first_seq,
        last_seq,
    })
}

/// ALLOW (S1.18 (C)): a T2 batch carries a head range equal to its audit sequence range; it round trips and a chain of
/// two verifies from the genesis, with completeness checked against the head's `0x20` rows keyed by `seq`.
#[test]
fn t2_head_range_batches_round_trip_and_chain() {
    let ev = |n: u8| vec![n; 40];
    let b1 = seal(
        t2_header(1, 1, StreamKind::T2, head(1, 2), [0; 32]),
        vec![ev(1), ev(2)],
        sha,
    )
    .unwrap();
    let d1: [u8; 32] = b1.batch_digest.clone().try_into().unwrap();
    let b2 = seal(
        t2_header(2, 3, StreamKind::T2, head(3, 3), d1),
        vec![ev(3)],
        sha,
    )
    .unwrap();
    for b in [&b1, &b2] {
        assert_eq!(&decode_batch(&encode_batch(b).unwrap()).unwrap(), b);
    }
    let rows: Vec<(u64, Vec<u8>)> = vec![(1, ev(1)), (2, ev(2)), (3, ev(3))];
    let src: Vec<SourceEvent<'_>> = rows
        .iter()
        .map(|(s, d)| SourceEvent {
            commit_order: *s,
            data: d,
        })
        .collect();
    let ok = verify_chain(&[b1.clone(), b2], ChainStart::GENESIS, Some(&src), sha).unwrap();
    assert_eq!((ok.batches, ok.events, ok.next.next_order), (2, 3, 4));
    assert!(ok.completeness_checked);
    // DENY: a second batch that skips head seq 3 never verifies
    let b2_gap = seal(
        t2_header(2, 4, StreamKind::T2, head(4, 4), d1),
        vec![ev(4)],
        sha,
    )
    .unwrap();
    assert!(matches!(
        verify_chain(&[b1, b2_gap], ChainStart::GENESIS, None, sha),
        Err(VerifyFailure::AuditSeq { batch_seq: 2 })
    ));
}

/// DENY (S1.18 (C)): a head range on a T1 batch and an outbox range on a T2 batch are refused, by `seal` and by
/// `decode_batch` alike (`Invalid(source_range)`); ALLOW pair: the T1 outbox range still decodes.
#[test]
fn t2_source_range_members_belong_to_their_stream_kind() {
    let ev = vec![7; 40];
    // DENY: head range on T1
    let e = seal(
        t2_header(1, 1, StreamKind::T1, head(1, 1), [0; 32]),
        vec![ev.clone()],
        sha,
    )
    .unwrap_err();
    assert_eq!(e.reason(), "Invalid(source_range)");
    // DENY: outbox range on T2
    let outbox = source_range::Range::Outbox(OutboxRange {
        partition: 0,
        first_order: 1,
        last_order: 1,
    });
    let e = seal(
        t2_header(1, 1, StreamKind::T2, outbox.clone(), [0; 32]),
        vec![ev.clone()],
        sha,
    )
    .unwrap_err();
    assert_eq!(e.reason(), "Invalid(source_range)");
    // the same two refusals on the decode path: a valid batch with the member swapped, encoded raw
    let t2 = seal(
        t2_header(1, 1, StreamKind::T2, head(1, 1), [0; 32]),
        vec![ev.clone()],
        sha,
    )
    .unwrap();
    let mut swapped = t2.clone();
    swapped.source_range = Some(SourceRange {
        range: Some(outbox.clone()),
    });
    let raw = prost::Message::encode_to_vec(&swapped);
    assert_eq!(
        decode_batch(&raw).unwrap_err().reason(),
        "Invalid(source_range)"
    );
    let t1 = seal(
        t2_header(1, 1, StreamKind::T1, outbox, [0; 32]),
        vec![ev],
        sha,
    )
    .unwrap();
    // ALLOW: T1 with its outbox range decodes
    assert_eq!(decode_batch(&encode_batch(&t1).unwrap()).unwrap(), t1);
    let mut t1_head = t1;
    t1_head.source_range = Some(SourceRange {
        range: Some(head(1, 1)),
    });
    let raw = prost::Message::encode_to_vec(&t1_head);
    assert_eq!(
        decode_batch(&raw).unwrap_err().reason(),
        "Invalid(source_range)"
    );
    // ALLOW: T2 with its head range decodes
    assert_eq!(decode_batch(&encode_batch(&t2).unwrap()).unwrap(), t2);
}

/// DENY (S1.18 (C)): a T2 head range in another partition than the stream's, or not equal to the batch's audit
/// sequence range, is refused.
#[test]
fn t2_head_range_must_equal_the_stream_partition_and_audit_seq_range() {
    let evs = vec![vec![7; 40], vec![8; 40]];
    let ok = seal(
        t2_header(1, 5, StreamKind::T2, head(5, 6), [0; 32]),
        evs.clone(),
        sha,
    )
    .unwrap();
    assert_eq!(ok.last_audit_seq, 6);
    let bad = |r: HeadRange| {
        let mut b = ok.clone();
        b.source_range = Some(SourceRange {
            range: Some(source_range::Range::Head(r)),
        });
        decode_batch(&prost::Message::encode_to_vec(&b))
            .unwrap_err()
            .reason()
    };
    let base = HeadRange {
        partition: 0,
        first_seq: 5,
        last_seq: 6,
    };
    assert_eq!(
        bad(HeadRange {
            partition: 1,
            ..base.clone()
        }),
        "Invalid(source_range.head.partition)"
    );
    assert_eq!(
        bad(HeadRange {
            first_seq: 4,
            ..base.clone()
        }),
        "Invalid(source_range.head.first_seq)"
    );
    assert_eq!(
        bad(HeadRange {
            last_seq: 7,
            ..base.clone()
        }),
        "Invalid(source_range.head.last_seq)"
    );
    // the seal path refuses the same mismatch
    assert_eq!(
        seal(
            t2_header(1, 5, StreamKind::T2, head(5, 5), [0; 32]),
            evs,
            sha
        )
        .unwrap_err()
        .reason(),
        "Invalid(source_range.head.last_seq)"
    );
}

/// A batch over 1 MiB is refused by both encode and decode, before anything is parsed.
#[test]
fn a_batch_over_one_mib_is_too_large() {
    let mut b = seal(header(1, 1, (1, 1), [0; 32]), vec![vec![7; 100]], sha).unwrap();
    b.sealer_cert_chain = vec![vec![0; MAX_BATCH_BYTES]];
    assert_eq!(encode_batch(&b).unwrap_err().reason(), "TooLarge");
    let raw = prost::Message::encode_to_vec(&b);
    assert_eq!(decode_batch(&raw).unwrap_err().reason(), "TooLarge");
}
