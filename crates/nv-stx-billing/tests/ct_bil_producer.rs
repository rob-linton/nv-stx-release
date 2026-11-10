//! SEAM-25 §3.9 producer counter checkpoints and the §3.11 position oracle (WP-D3-20 task 1).
//!
//! Every sealed part is read back only through `evidence::decode` (which runs `check`), and every sequence claim is
//! judged by `ledger::checkpoint_position`, the §3.11 classifier intake uses, not by the counter set's own state.
//! Tests name their CT IDs: CT-BIL-06 (the wire form), CT-BIL-08 (dedup), CT-BIL-09 (gaps), CT-TEL-57 (epochs),
//! CT-BIL-32 and CT-BIL-28 (unit parts: namespace isolation and the producer reserve).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::{BTreeMap, BTreeSet};

use nv_stx_billing::evidence::{
    Body, CounterCheckpoint, MAX_EVIDENCE_BYTES, MAX_SERIES_PER_PART, decode,
};
use nv_stx_billing::ledger::{
    CheckpointCursor, CheckpointPosition, GapSpan, Position, PrincipalRef, checkpoint_position,
    unpack_epoch,
};
use nv_stx_billing::meter::MeterOrdinal;
use nv_stx_billing::producer::{
    CHECKPOINT_PERIOD_MS, CheckpointBoundary, CounterLimits, MAX_UNACKED_AGE_MS,
    MAX_UNACKED_CHECKPOINTS, MeterCounterSet, Producer, ProducerEpoch, ProducerId, ProducerKind,
    ProducerMeteringState, ReserveFull, SealedCheckpoint, SeriesKey, pack_epoch,
};
use nv_stx_billing::request_class::{OTHER, READ, WRITE};
use nv_stx_telemetry::producer::next_boot_seq;
use nv_stx_types::id::{BucketId, NamespaceId, PrincipalId};

const NS_A: u8 = 0x0A;
const NS_B: u8 = 0x0B;
const NS_C: u8 = 0x0C;

fn ns(b: u8) -> NamespaceId {
    NamespaceId::from_bytes([b; 16]).unwrap()
}

fn producer_id() -> ProducerId {
    ProducerId::from_bytes([0x7D; 16]).unwrap()
}

fn producer(boot_seq: u32, boot_nonce: u32) -> Producer {
    Producer {
        id: producer_id(),
        kind: ProducerKind::LbRelay,
        index: 0,
        epoch: ProducerEpoch {
            boot_seq,
            boot_nonce,
        },
    }
}

fn set(boot_seq: u32, boot_nonce: u32) -> MeterCounterSet {
    MeterCounterSet::new(producer(boot_seq, boot_nonce), CounterLimits::DEFAULT).unwrap()
}

/// A series of namespace `n`: its bucket and principal bytes carry the namespace byte in the first position, so a
/// series found in another namespace's checkpoint names where it came from.
fn key(n: u8, bucket: u16, principal: u8, meter: MeterOrdinal) -> SeriesKey {
    let [hi, lo] = bucket.to_be_bytes();
    let mut b = [0x40u8; 16];
    b[0] = n;
    b[1] = hi;
    b[2] = lo;
    let mut p = [0x50u8; 16];
    p[0] = n;
    p[1] = principal;
    SeriesKey {
        namespace: ns(n),
        bucket: Some(BucketId::from_bytes(b).unwrap()),
        principal: PrincipalRef::Principal(PrincipalId::from_bytes(p).unwrap()),
        binding: None,
        meter,
    }
}

/// Period `n`: `[n·60 s, (n+1)·60 s)` of qualified time.
fn period(n: i64, fin: bool) -> CheckpointBoundary {
    CheckpointBoundary {
        interval_start_ms: n * CHECKPOINT_PERIOD_MS,
        interval_end_ms: (n + 1) * CHECKPOINT_PERIOD_MS,
        monotonic_elapsed_ms: 60_000,
        monotonic_now_ms: u64::try_from((n + 1) * CHECKPOINT_PERIOD_MS).unwrap(),
        time_quality: 1,
        topology_generation: 1,
        r#final: fin,
    }
}

/// Every part, through `evidence::decode` (CT-BIL-06: decode runs `check`).
fn parts(s: &SealedCheckpoint) -> Vec<CounterCheckpoint> {
    s.parts
        .iter()
        .map(|bytes| {
            assert!(bytes.len() <= MAX_EVIDENCE_BYTES);
            match decode(bytes)
                .expect("a sealed part decodes and checks")
                .body
            {
                Some(Body::Counter(c)) => c,
                other => panic!("a sealed part is a CounterCheckpoint: {other:?}"),
            }
        })
        .collect()
}

fn position(c: &CounterCheckpoint) -> CheckpointPosition {
    CheckpointPosition {
        producer: ProducerId::from_bytes(c.producer_id.clone().try_into().unwrap()).unwrap(),
        boot_epoch: c.boot_epoch,
        seq: c.seq,
        interval_start_ms: c.interval_start_ms,
    }
}

/// A series as intake keys it: (namespace, bucket bytes, principal bytes, meter ordinal).
type SeriesId = (NamespaceId, Vec<u8>, Vec<u8>, u32);

/// An intake stand-in driven only by the §3.11 oracle: per namespace, the cursor and every series' Σ delta.
#[derive(Default)]
struct Intake {
    cursors: BTreeMap<NamespaceId, CheckpointCursor>,
    sums: BTreeMap<SeriesId, (u64, u64)>,
    gaps: Vec<(NamespaceId, Option<GapSpan>)>,
    resets: usize,
}

impl Intake {
    /// Classifies `s` (its first part's position; parts share it) and applies it when the oracle says so.
    fn offer(&mut self, s: &SealedCheckpoint) -> Position {
        let ps = parts(s);
        let first = &ps[0];
        let pos = checkpoint_position(self.cursors.get(&s.namespace), &position(first));
        let apply = match pos {
            Position::Apply => true,
            Position::NewEpoch { gap } => {
                self.gaps.push((s.namespace, gap));
                true
            }
            Position::ResetSeen => {
                self.resets += 1;
                true
            }
            Position::Duplicate | Position::Hold | Position::ForeignProducer => false,
        };
        if apply {
            for c in &ps {
                for d in &c.series {
                    let e = self
                        .sums
                        .entry((
                            s.namespace,
                            d.bucket_id.clone(),
                            d.principal_id.clone(),
                            d.meter_ordinal,
                        ))
                        .or_default();
                    e.0 += d.delta;
                    e.1 = d.cumulative;
                }
            }
            self.cursors.insert(
                s.namespace,
                CheckpointCursor {
                    producer: position(first).producer,
                    boot_epoch: first.boot_epoch,
                    last_applied_seq: first.seq,
                    last_interval_end_ms: first.interval_end_ms,
                    final_seen: first.r#final,
                },
            );
        }
        pos
    }

    /// Σ delta == cumulative for every series applied in one epoch.
    fn assert_sums(&self) {
        assert!(!self.sums.is_empty(), "harness: no series applied");
        for (k, (sum, cum)) in &self.sums {
            assert_eq!(sum, cum, "Σ delta == cumulative for {k:?}");
        }
    }
}

fn seqs(out: &[SealedCheckpoint]) -> BTreeMap<NamespaceId, u64> {
    out.iter().map(|s| (s.namespace, s.seq)).collect()
}

/// CT-BIL-08, CT-BIL-06: three periods give seq 1, 2, 3 per namespace, counted independently; every checkpoint the
/// oracle sees is `Apply`; an idle period consumes no seq; every part decodes and checks, and carries this start's
/// packed epoch.
#[test]
fn ct_bil_08_seq_is_monotonic_per_namespace_and_an_idle_period_consumes_none() {
    let s = set(5, 0xA5A5_0001);
    let epoch = pack_epoch(ProducerEpoch {
        boot_seq: 5,
        boot_nonce: 0xA5A5_0001,
    });
    assert_eq!(epoch, (5u64 << 32) | 0xA5A5_0001);
    assert_eq!(unpack_epoch(epoch), (5, 0xA5A5_0001));
    let mut intake = Intake::default();
    let mut all = Vec::new();
    // period 0: A and B
    s.add(&key(NS_A, 1, 1, READ), 3).unwrap();
    s.add(&key(NS_A, 1, 1, WRITE), 1).unwrap();
    s.add(&key(NS_B, 9, 2, READ), 7).unwrap();
    let p0 = s.seal(period(0, false)).unwrap();
    assert_eq!(seqs(&p0), BTreeMap::from([(ns(NS_A), 1), (ns(NS_B), 1)]));
    all.extend(p0);
    // period 1: A only, so B gets no checkpoint
    s.add(&key(NS_A, 1, 1, READ), 2).unwrap();
    let p1 = s.seal(period(1, false)).unwrap();
    assert_eq!(seqs(&p1), BTreeMap::from([(ns(NS_A), 2)]));
    all.extend(p1);
    // period 2: both again; B's next is 2, never 3
    s.add(&key(NS_A, 2, 1, OTHER), 1).unwrap();
    s.add(&key(NS_B, 9, 2, READ), 1).unwrap();
    let p2 = s.seal(period(2, false)).unwrap();
    assert_eq!(seqs(&p2), BTreeMap::from([(ns(NS_A), 3), (ns(NS_B), 2)]));
    all.extend(p2);
    // period 3: idle, nothing sealed; period 4: A's next is 4
    assert!(
        s.seal(period(3, false)).unwrap().is_empty(),
        "an idle period seals nothing"
    );
    s.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let p4 = s.seal(period(4, false)).unwrap();
    assert_eq!(seqs(&p4), BTreeMap::from([(ns(NS_A), 4)]));
    all.extend(p4);
    for c in &all {
        assert_eq!(
            intake.offer(c),
            Position::Apply,
            "{:?} seq {}",
            c.namespace,
            c.seq
        );
        for part in parts(c) {
            assert_eq!(
                part.boot_epoch, epoch,
                "CT-BIL-06: boot_epoch = pack_epoch(e)"
            );
            assert_eq!(part.producer_kind, u32::from(ProducerKind::LbRelay.code()));
            assert_eq!((part.part, part.parts), (0, 1));
            assert!(!part.r#final);
            assert_eq!(
                part.interval_end_ms - part.interval_start_ms,
                CHECKPOINT_PERIOD_MS
            );
        }
    }
    intake.assert_sums();
    // the counts: A's (bucket 1, READ) series is 3 + 2 + 1
    let a_read = key(NS_A, 1, 1, READ);
    let total = intake
        .sums
        .iter()
        .find(|((n, b, _, m), _)| {
            *n == ns(NS_A)
                && b.as_slice() == a_read.bucket.unwrap().as_bytes()
                && *m == u32::from(READ.0)
        })
        .map(|(_, v)| v.0);
    assert_eq!(total, Some(6));
}

/// CT-TEL-57, CT-BIL-09: a restart reads boot-seq n and runs as n + 1: its packed epoch is above the old one and its seq
/// restarts at 1, and across both runs no (producer, epoch, seq) repeats. Without `final` the oracle opens the new epoch
/// with a producer-restart gap; with `final` at drain, with none. A lost, garbage or wrapped counter starts at boot_seq
/// 1 with reset_seen, which the oracle classifies `ResetSeen`, and so is an equal boot_seq with another nonce.
#[test]
fn ct_tel_57_a_restart_is_a_new_persisted_epoch_and_never_reuses_a_seq() {
    // run 1: boot-seq file held 4, so this start is 5
    let (b1, reset1) = next_boot_seq(Some("4\n"));
    assert_eq!((b1, reset1), (5, false));
    let run1 = set(b1, 0x1111_1111);
    run1.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let r1a = run1.seal(period(0, false)).unwrap();
    run1.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let r1b = run1.seal(period(1, false)).unwrap();
    // run 2 (a crash, no final): the file now holds 5
    let (b2, reset2) = next_boot_seq(Some(&b1.to_string()));
    assert_eq!((b2, reset2), (6, false));
    let run2 = set(b2, 0x2222_2222);
    run2.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let r2 = run2.seal(period(3, false)).unwrap();
    let e1 = pack_epoch(run1.producer().epoch);
    let e2 = pack_epoch(run2.producer().epoch);
    assert!(e2 > e1, "the new epoch orders above the old");
    assert_eq!(r2[0].seq, 1, "seq restarts at 1 in the new epoch");
    let mut seen = BTreeSet::new();
    for c in r1a.iter().chain(&r1b).chain(&r2) {
        for p in parts(c) {
            assert!(
                seen.insert((p.producer_id.clone(), p.boot_epoch, p.seq, p.part)),
                "(producer, epoch, seq) reused: {:?}",
                (p.boot_epoch, p.seq)
            );
        }
    }
    let mut intake = Intake::default();
    for c in r1a.iter().chain(&r1b) {
        assert_eq!(intake.offer(c), Position::Apply);
    }
    assert_eq!(
        intake.offer(&r2[0]),
        Position::NewEpoch {
            gap: Some(GapSpan {
                from_ms: 2 * CHECKPOINT_PERIOD_MS,
                to_ms: 3 * CHECKPOINT_PERIOD_MS,
            })
        },
        "CT-BIL-09: an epoch without final leaves a producer-restart gap"
    );

    // a graceful drain: final for every namespace seen in the epoch, B's with no new series
    let run3 = set(7, 0x3333_3333);
    run3.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    run3.add(&key(NS_B, 2, 2, READ), 1).unwrap();
    let mut intake = Intake::default();
    for c in run3.seal(period(0, false)).unwrap() {
        assert_eq!(intake.offer(&c), Position::Apply);
    }
    run3.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let drain = run3.seal(period(1, true)).unwrap();
    assert_eq!(seqs(&drain), BTreeMap::from([(ns(NS_A), 2), (ns(NS_B), 2)]));
    let b_final = drain.iter().find(|c| c.namespace == ns(NS_B)).unwrap();
    assert_eq!(b_final.series, 0, "B's final carries no new series");
    for c in &drain {
        assert!(c.r#final);
        assert_eq!(intake.offer(c), Position::Apply);
    }
    let run4 = set(8, 0x4444_4444);
    run4.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let r4 = run4.seal(period(5, false)).unwrap();
    assert_eq!(
        intake.offer(&r4[0]),
        Position::NewEpoch { gap: None },
        "CT-BIL-09: after final at drain, no gap"
    );

    // reset: the counter was lost (missing, garbage or wrapped), so boot_seq restarts at 1 with reset_seen
    for text in [None, Some("garbage"), Some("4294967295")] {
        assert_eq!(next_boot_seq(text), (1, true), "{text:?}");
    }
    let lost = set(1, 0x5555_5555);
    lost.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let rl = lost.seal(period(9, false)).unwrap();
    assert_eq!(
        intake.offer(&rl[0]),
        Position::ResetSeen,
        "a lower boot_seq"
    );
    // and an equal boot_seq with another nonce
    let cursor = intake.cursors[&ns(NS_A)];
    let (bs, nonce) = unpack_epoch(cursor.boot_epoch);
    let same_seq = CheckpointPosition {
        producer: producer_id(),
        boot_epoch: pack_epoch(ProducerEpoch {
            boot_seq: bs,
            boot_nonce: nonce ^ 1,
        }),
        seq: 1,
        interval_start_ms: 0,
    };
    assert_eq!(
        checkpoint_position(Some(&cursor), &same_seq),
        Position::ResetSeen
    );
}

/// CT-BIL-08: a resend before release is byte-identical; the oracle classifies seq ≤ last as `Duplicate` and seq + 2
/// as `Hold`; releasing a seq that is not pending is a no-op; while disabled the producer releases through
/// `discard_unappended` and stays `Normal` (owner ruling B1).
#[test]
fn ct_bil_08_resends_are_identical_and_replays_are_duplicates() {
    let s = set(3, 0x0303_0303);
    s.add(&key(NS_A, 1, 1, READ), 4).unwrap();
    let first = s.seal(period(0, false)).unwrap();
    let sealed1 = first[0].clone();
    assert_eq!(
        s.unappended(ns(NS_A)),
        vec![sealed1.clone()],
        "the resend is the sealed bytes"
    );
    // new counts go into seq 2; seq 1's bytes do not change
    s.add(&key(NS_A, 1, 1, READ), 5).unwrap();
    let second = s.seal(period(1, false)).unwrap();
    let un = s.unappended(ns(NS_A));
    assert_eq!(un.len(), 2);
    assert_eq!(
        un[0].parts, sealed1.parts,
        "byte-identical after a later seal"
    );
    assert_eq!(un[1].parts, second[0].parts);

    let mut intake = Intake::default();
    assert_eq!(intake.offer(&un[0]), Position::Apply);
    assert_eq!(intake.offer(&un[1]), Position::Apply);
    // replays: both are now duplicates and apply nothing
    let before = intake.sums.clone();
    assert_eq!(intake.offer(&un[0]), Position::Duplicate);
    assert_eq!(intake.offer(&un[1]), Position::Duplicate);
    assert_eq!(intake.sums, before, "a replay changes no quantity");
    // seq + 2 waits for its predecessor; seq + 1 applies
    s.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let third = s.seal(period(2, false)).unwrap();
    s.add(&key(NS_A, 1, 1, READ), 1).unwrap();
    let fourth = s.seal(period(3, false)).unwrap();
    assert_eq!(intake.offer(&fourth[0]), Position::Hold, "seq 4 after 2");
    assert_eq!(intake.offer(&third[0]), Position::Apply);
    assert_eq!(intake.offer(&fourth[0]), Position::Apply);
    intake.assert_sums();

    // release: a seq that is not pending is a no-op
    assert!(!s.acknowledge(ns(NS_A), 99));
    assert!(!s.discard_unappended(ns(NS_B), 1), "nothing pending in B");
    assert_eq!(s.unappended(ns(NS_A)).len(), 4);
    assert!(s.discard_unappended(ns(NS_A), 1));
    assert!(!s.discard_unappended(ns(NS_A), 1), "released once");
    assert_eq!(
        s.unappended(ns(NS_A))
            .iter()
            .map(|c| c.seq)
            .collect::<Vec<_>>(),
        vec![2, 3, 4]
    );
    // B1: inspect-then-discard after every seal keeps the producer Normal
    let d = set(4, 0x0404_0404);
    for n in 0..(MAX_UNACKED_CHECKPOINTS as i64 + 4) {
        d.add(&key(NS_A, 1, 1, READ), 1).unwrap();
        for c in d.seal(period(n, false)).unwrap() {
            assert!(d.discard_unappended(c.namespace, c.seq));
        }
        assert_eq!(d.state(ns(NS_A)), ProducerMeteringState::Normal);
    }
}

/// CT-BIL-28 (unit part, §3.22.2): unreleased checkpoints move the namespace to `Lagging` past 2 and to `StopBillable`
/// at 16 or at 15 min of age; a namespace at 16 is not sealed again (its counts carry over, nothing is dropped) while
/// another namespace keeps sealing.
#[test]
fn ct_bil_28_unreleased_checkpoints_drive_the_producer_state() {
    let s = set(2, 0x0202_0202);
    for n in 0..3 {
        s.add(&key(NS_A, 1, 1, READ), 1).unwrap();
        s.seal(period(n, false)).unwrap();
    }
    assert_eq!(s.state(ns(NS_A)), ProducerMeteringState::Lagging);
    for n in 3..16 {
        s.add(&key(NS_A, 1, 1, READ), 1).unwrap();
        s.seal(period(n, false)).unwrap();
    }
    assert_eq!(s.state(ns(NS_A)), ProducerMeteringState::StopBillable);
    // a 17th: A is held back, B still seals
    s.add(&key(NS_A, 1, 1, READ), 10).unwrap();
    s.add(&key(NS_B, 1, 1, READ), 1).unwrap();
    let out = s.seal(period(16, false)).unwrap();
    assert_eq!(seqs(&out), BTreeMap::from([(ns(NS_B), 1)]));
    assert_eq!(s.unappended(ns(NS_A)).len(), MAX_UNACKED_CHECKPOINTS);
    // a release lets A seal again, its held-back 10 included
    assert!(s.acknowledge(ns(NS_A), 1));
    let out = s.seal(period(17, false)).unwrap();
    let a = out.iter().find(|c| c.namespace == ns(NS_A)).unwrap();
    assert_eq!(a.seq, 17);
    assert_eq!(parts(a)[0].series[0].delta, 10);
    assert_eq!(parts(a)[0].series[0].cumulative, 26);
    // age: one unreleased checkpoint 15 min old is StopBillable
    let aged = set(9, 0x0909_0909);
    aged.add(&key(NS_C, 1, 1, READ), 1).unwrap();
    aged.seal(period(0, false)).unwrap();
    assert_eq!(aged.state(ns(NS_C)), ProducerMeteringState::Normal);
    let mut later = period(1, false);
    later.monotonic_now_ms = 60_000 + MAX_UNACKED_AGE_MS;
    aged.seal(later).unwrap();
    assert_eq!(aged.state(ns(NS_C)), ProducerMeteringState::StopBillable);
}

/// CT-BIL-32 (unit part; INV-BIL-17, SEAM-18 INV-TEL-09): namespace isolation inside the counter set.
/// DENY: namespace A's checkpoint holds no series of namespace B, and B's none of A's.
/// ALLOW: each namespace's checkpoint holds exactly its own series with their counts.
/// Also: a seal emits one checkpoint per active namespace only (idle C gets none).
#[test]
fn ct_bil_32_namespace_isolation_deny_and_allow() {
    let s = set(11, 0x0B0B_0B0B);
    let a_keys = [
        key(NS_A, 1, 1, READ),
        key(NS_A, 2, 1, WRITE),
        key(NS_A, 2, 3, OTHER),
    ];
    let b_keys = [key(NS_B, 1, 1, READ), key(NS_B, 7, 4, WRITE)];
    for (i, k) in a_keys.iter().enumerate() {
        s.add(k, 10 + i as u64).unwrap();
    }
    for (i, k) in b_keys.iter().enumerate() {
        s.add(k, 20 + i as u64).unwrap();
    }
    // C has a series from an earlier period only
    s.add(&key(NS_C, 1, 1, READ), 1).unwrap();
    let first = s.seal(period(0, false)).unwrap();
    assert_eq!(first.len(), 3);
    for k in &a_keys {
        s.add(k, 1).unwrap();
    }
    for k in &b_keys {
        s.add(k, 1).unwrap();
    }
    let out = s.seal(period(1, false)).unwrap();
    assert_eq!(
        out.iter().map(|c| c.namespace).collect::<Vec<_>>(),
        vec![ns(NS_A), ns(NS_B)],
        "one checkpoint per active namespace only: idle C gets none"
    );
    for (c, own, other) in [(&first[0], NS_A, NS_B), (&first[1], NS_B, NS_A)] {
        assert_eq!(c.namespace, ns(own));
        let series: Vec<_> = parts(c).into_iter().flat_map(|p| p.series).collect();
        // DENY: no series of the other namespace (its bucket or principal names the other namespace byte)
        for d in &series {
            assert_ne!(
                d.bucket_id[0], other,
                "namespace {own:#x}'s checkpoint holds a series of {other:#x}"
            );
            assert_ne!(
                d.principal_id[0], other,
                "namespace {own:#x}'s checkpoint holds a principal of {other:#x}"
            );
        }
        // ALLOW: exactly its own series, with their counts
        let mut want: Vec<(Vec<u8>, Vec<u8>, u32, u64)> = if own == NS_A {
            a_keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    (
                        k.bucket.unwrap().as_bytes().to_vec(),
                        principal(k),
                        u32::from(k.meter.0),
                        10 + i as u64,
                    )
                })
                .collect()
        } else {
            b_keys
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    (
                        k.bucket.unwrap().as_bytes().to_vec(),
                        principal(k),
                        u32::from(k.meter.0),
                        20 + i as u64,
                    )
                })
                .collect()
        };
        let mut got: Vec<_> = series
            .iter()
            .map(|d| {
                (
                    d.bucket_id.clone(),
                    d.principal_id.clone(),
                    d.meter_ordinal,
                    d.delta,
                )
            })
            .collect();
        want.sort();
        got.sort();
        assert_eq!(got, want, "namespace {own:#x} sees its own series");
    }
}

fn principal(k: &SeriesKey) -> Vec<u8> {
    match k.principal {
        PrincipalRef::Principal(p) | PrincipalRef::Deleted(p) => p.as_bytes().to_vec(),
        PrincipalRef::Anonymous => Vec::new(),
    }
}

/// CT-BIL-28 (unit part, §3.22.1 row 2): namespace A at 8,192 series gets `ReserveFull::Namespace` for a new series
/// while B still adds and A's existing series keep counting; the process holds at most 65,536; A's 8,192 series seal as
/// 52 parts of at most 160 series and 16 KiB, all sharing one seq.
#[test]
fn ct_bil_28_the_reserve_is_per_namespace_and_per_process() {
    let s = set(12, 0x0C0C_0C0C);
    let per_ns = CounterLimits::DEFAULT.per_namespace;
    for b in 0..per_ns {
        s.add(&key(NS_A, u16::try_from(b).unwrap(), 1, READ), 1)
            .unwrap();
    }
    assert_eq!(
        s.add(&key(NS_A, 0, 2, READ), 1),
        Err(ReserveFull::Namespace),
        "A's 8,193rd series"
    );
    assert_eq!(ReserveFull::Namespace.code(), "BIL_METER_RESERVE_FULL");
    s.add(&key(NS_B, 0, 2, READ), 1)
        .expect("B still adds a new series");
    s.add(&key(NS_A, 0, 1, READ), 1)
        .expect("A's existing series keeps counting");
    let out = s.seal(period(0, false)).unwrap();
    let a = out.iter().find(|c| c.namespace == ns(NS_A)).unwrap();
    assert_eq!(a.parts.len(), 52);
    assert_eq!(a.series, 8_192);
    let ps = parts(a);
    for (i, p) in ps.iter().enumerate() {
        assert_eq!((p.part, p.parts, p.seq), (u32::try_from(i).unwrap(), 52, 1));
        assert!(p.series.len() <= MAX_SERIES_PER_PART);
    }
    assert_eq!(ps.iter().map(|p| p.series.len()).sum::<usize>(), 8_192);

    // the process bound: 8 namespaces of 8,192 fill 65,536, then a ninth namespace is refused
    let p = MeterCounterSet::new(producer(13, 1), CounterLimits::DEFAULT).unwrap();
    for n in 0..8u8 {
        for b in 0..per_ns {
            p.add(&key(0x20 + n, u16::try_from(b).unwrap(), 1, READ), 1)
                .unwrap();
        }
    }
    assert_eq!(p.series(), CounterLimits::DEFAULT.per_process);
    assert_eq!(p.add(&key(0x30, 0, 1, READ), 1), Err(ReserveFull::Process));
    p.add(&key(0x20, 0, 1, READ), 1)
        .expect("an existing series still counts");
}

/// CT-BIL-06: a counter set refuses a producer kind that may not produce billing evidence, and an all-zero epoch.
#[test]
fn ct_bil_06_only_billing_producer_kinds_build_a_counter_set() {
    for kind in [
        ProducerKind::LbRelay,
        ProducerKind::StorageWorker,
        ProducerKind::ExtensionHost,
    ] {
        let mut p = producer(1, 1);
        p.kind = kind;
        assert!(
            MeterCounterSet::new(p, CounterLimits::DEFAULT).is_ok(),
            "{kind:?}"
        );
    }
    for kind in [
        ProducerKind::NvidiaAdapter,
        ProducerKind::NicPort,
        ProducerKind::IngressRole,
        ProducerKind::VendorSource,
    ] {
        let mut p = producer(1, 1);
        p.kind = kind;
        assert!(
            MeterCounterSet::new(p, CounterLimits::DEFAULT).is_err(),
            "{kind:?}"
        );
    }
    assert!(MeterCounterSet::new(producer(0, 0), CounterLimits::DEFAULT).is_err());
}
