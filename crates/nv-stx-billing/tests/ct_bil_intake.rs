//! SEAM-25 §3.11 intake planner (CT-BIL-08 and CT-BIL-09 unit parts): [`nv_stx_billing::ledger::plan_batch`] counts
//! duplicates once, holds a reordered checkpoint until its predecessor, records a skipped seq at epoch end, a lost
//! epoch and a restore as explicit gaps, stops a partition whose frontier moves backwards (`BIL_EVIDENCE_SEQUENCE`),
//! and its per-interval totals are exact integers (§3.12.1). The expected quantities are computed by hand here from
//! the §3.12.1 formula, not by the planner's code.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)] // an integration-test file; SEAM-01 §3.11

use std::collections::BTreeMap;

use nv_stx_billing::evidence::{
    Body, CounterCheckpoint, LevelDelta, LifecycleDelta, MeteringBoundary, MeteringEvidence,
    SeriesDelta, boundary_kind, encode,
};
use nv_stx_billing::ledger::{
    Batch, CheckpointCursor, Cursors, LedgerInterval, OutboxEvent, PrincipalRef, plan_batch,
};
use nv_stx_billing::records::{
    CursorKey, UsageKey, encode_gap_record, encode_intake_cursor, encode_usage_batch, gap_reason,
};
use nv_stx_billing::{MeterOrdinal, Quantity};
use nv_stx_types::id::{BucketId, PrincipalId, ProducerId};

const B: [u8; 16] = [0xB1; 16];
const O: [u8; 16] = [0x01; 16];
const N: [u8; 16] = [0x02; 16];
const A: [u8; 16] = [0xAC; 16];
const P: [u8; 16] = [0x9D; 16];
/// An hour-aligned UTC time (2026-10-01T00:00Z).
const T0: i64 = 1_790_812_800_000;
const HOUR: i64 = 3_600_000;
const E1: u64 = (1 << 32) | 0x1111;
const E2: u64 = (2 << 32) | 0x2222;
const STORAGE: u32 = 1; // storage.logical_retained
const VERSIONS: u32 = 3; // storage.versions
const READS: u32 = 0x10; // requests.read

fn producer() -> ProducerId {
    ProducerId::from_bytes(P).unwrap()
}

fn lifecycle(t: i64, deltas: &[(u32, i64)]) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Lifecycle(LifecycleDelta {
            bucket_id: B.to_vec(),
            owner_principal: O.to_vec(),
            actor_principal: A.to_vec(),
            transition: 1,
            deltas: deltas
                .iter()
                .map(|&(m, d)| LevelDelta {
                    meter_ordinal: m,
                    delta: d,
                })
                .collect(),
            effective_ms: t,
            time_quality: 1,
            commit_ref: Vec::new(),
        })),
    })
    .unwrap()
}

/// One part of checkpoint `seq` of epoch `epoch`, covering `[start, start + 60 s)`, with `reads` read requests by A.
fn ckpt(epoch: u64, seq: u64, start: i64, fin: bool, part: u32, parts: u32, reads: u64) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Counter(CounterCheckpoint {
            producer_id: P.to_vec(),
            producer_kind: 1,
            producer_index: 0,
            boot_epoch: epoch,
            seq,
            interval_start_ms: start,
            interval_end_ms: start + 60_000,
            monotonic_elapsed_ms: 60_000,
            time_quality: 1,
            r#final: fin,
            part,
            parts,
            topology_generation: 1,
            series: vec![SeriesDelta {
                bucket_id: B.to_vec(),
                principal_id: A.to_vec(),
                principal_kind: 1,
                binding_id: Vec::new(),
                binding_generation: 0,
                meter_ordinal: READS,
                delta: reads,
                cumulative: reads,
            }],
        })),
    })
    .unwrap()
}

fn ev(partition: u16, commit_order: u64, payload: Vec<u8>) -> OutboxEvent {
    OutboxEvent {
        partition,
        commit_order,
        payload,
    }
}

fn batch(reached: &[(u16, u64)], events: Vec<OutboxEvent>) -> Batch {
    Batch {
        reached: reached.iter().copied().collect(),
        events,
    }
}

fn cursor(epoch: u64, seq: u64, end: i64, fin: bool) -> CheckpointCursor {
    CheckpointCursor {
        producer: producer(),
        boot_epoch: epoch,
        last_applied_seq: seq,
        last_interval_end_ms: end,
        final_seen: fin,
    }
}

fn storage_key(interval: i64, meter: u32, owner: [u8; 16]) -> UsageKey {
    UsageKey {
        interval_start_ms: u64::try_from(interval).unwrap(),
        meter: MeterOrdinal(u16::try_from(meter).unwrap()),
        bucket: Some(BucketId::from_bytes(B).unwrap()),
        principal: PrincipalRef::Principal(PrincipalId::from_bytes(owner).unwrap()),
    }
}

fn reads_key(interval: i64) -> UsageKey {
    UsageKey {
        interval_start_ms: u64::try_from(interval).unwrap(),
        meter: MeterOrdinal(u16::try_from(READS).unwrap()),
        bucket: Some(BucketId::from_bytes(B).unwrap()),
        principal: PrincipalRef::Principal(PrincipalId::from_bytes(A).unwrap()),
    }
}

/// The cursors after a plan was committed (what P1b's admin transaction leaves behind).
fn committed(before: &Cursors, plan: &nv_stx_billing::ledger::Plan) -> Cursors {
    let mut c = before.clone();
    c.partitions.extend(plan.partitions.clone());
    c.producers.extend(plan.producers.clone());
    c
}

#[test]
fn per_interval_totals_are_exact_integers() {
    // 10 PiB arrives 15 min into the hour; 4 PiB leave 45 min in; a version is added: Q = δ × (t1 − t_e) (§3.12.1)
    let ten_pib: i64 = 10 << 50;
    let four_pib: i64 = 4 << 50;
    let b = batch(
        &[(3, 2)],
        vec![
            ev(
                3,
                1,
                lifecycle(T0 + 15 * 60_000, &[(STORAGE, ten_pib), (VERSIONS, 1)]),
            ),
            ev(3, 2, lifecycle(T0 + 45 * 60_000, &[(STORAGE, -four_pib)])),
        ],
    );
    let plan = plan_batch(&b, &Cursors::default(), LedgerInterval::RELEASE);
    assert!(plan.stopped.is_empty(), "{:?}", plan.stopped);
    let expect_q = i128::from(ten_pib) * i128::from(45 * 60_000)
        - i128::from(four_pib) * i128::from(15 * 60_000);
    assert!(expect_q > i128::from(i64::MAX), "the case needs i128");
    let s = plan.usage[&storage_key(T0, STORAGE, O)];
    assert_eq!(s.quantity, Quantity(expect_q));
    assert_eq!(s.level_delta, ten_pib - four_pib);
    let v = plan.usage[&storage_key(T0, VERSIONS, O)];
    assert_eq!(v.quantity, Quantity(i128::from(45 * 60_000)));
    assert_eq!(v.level_delta, 1);
    assert_eq!(plan.partitions, BTreeMap::from([(3, 2)]));
    // the partition's UsageBatch carries the same rows, as exact strings
    let (key, ub) = &plan.batches[0];
    assert_eq!(*key, CursorKey::Partition(3));
    assert_eq!((ub.from_position, ub.to_position), (0, 2));
    assert_eq!(ub.rows.len(), 2);
    assert_eq!(ub.rows[0].quantity, expect_q.to_string());
}

#[test]
fn the_development_interval_is_a_parameter() {
    let b = batch(
        &[(1, 1)],
        vec![ev(1, 1, lifecycle(T0 + 90_000, &[(STORAGE, 1000)]))],
    );
    let plan = plan_batch(&b, &Cursors::default(), LedgerInterval::DEVELOPMENT);
    // 60 s intervals: T0 + 90 s lies in [T0 + 60 s, T0 + 120 s), 30 s before its end
    let u = plan.usage[&storage_key(T0 + 60_000, STORAGE, O)];
    assert_eq!(u.quantity, Quantity(1000 * 30_000));
    assert_eq!(LedgerInterval::new(0), None);
    assert_eq!(LedgerInterval::RELEASE.ms(), HOUR);
}

#[test]
fn a_lifecycle_event_at_or_below_the_cursor_is_counted_once() {
    let events = vec![
        ev(2, 7, lifecycle(T0, &[(STORAGE, 100)])),
        ev(2, 8, lifecycle(T0, &[(STORAGE, 100)])),
    ];
    let first = plan_batch(
        &batch(&[(2, 8)], events.clone()),
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    assert_eq!(first.usage[&storage_key(T0, STORAGE, O)].level_delta, 200);
    // a crash between the admin commit and the ack: the same events are read again from the acked frontier (7)
    let mut cursors = Cursors::default();
    cursors.partitions.insert(2, 7);
    let replay = plan_batch(
        &batch(&[(2, 8)], events.clone()),
        &cursors,
        LedgerInterval::RELEASE,
    );
    assert_eq!(replay.duplicates, 1);
    assert_eq!(
        replay.usage[&storage_key(T0, STORAGE, O)].level_delta,
        100,
        "only order 8 is new"
    );
    // after the commit of the first plan nothing in the batch is new, and no UsageBatch or cursor is written
    let after = committed(&Cursors::default(), &first);
    let again = plan_batch(&batch(&[(2, 8)], events), &after, LedgerInterval::RELEASE);
    assert_eq!(again.duplicates, 2);
    assert!(again.usage.is_empty() && again.batches.is_empty() && again.partitions.is_empty());
}

#[test]
fn the_same_checkpoint_twice_is_counted_once() {
    // the same seq appended twice (a resend whose first commit was not acknowledged), in one batch
    let b = batch(
        &[(0, 2)],
        vec![
            ev(0, 1, ckpt(E1, 1, T0, false, 0, 1, 5)),
            ev(0, 2, ckpt(E1, 1, T0, false, 0, 1, 5)),
        ],
    );
    let plan = plan_batch(&b, &Cursors::default(), LedgerInterval::RELEASE);
    assert!(plan.stopped.is_empty(), "{:?}", plan.stopped);
    assert_eq!(plan.usage[&reads_key(T0)].quantity, Quantity(5));
    assert_eq!(plan.duplicates, 1);
    assert_eq!(plan.partitions[&0], 2);
    // and in a later batch, against the stored epoch cursor
    let after = committed(&Cursors::default(), &plan);
    let later = batch(&[(0, 3)], vec![ev(0, 3, ckpt(E1, 1, T0, false, 0, 1, 5))]);
    let plan2 = plan_batch(&later, &after, LedgerInterval::RELEASE);
    assert!(plan2.usage.is_empty());
    assert_eq!(plan2.duplicates, 1);
    assert_eq!(
        plan2.partitions[&0], 3,
        "partition 0 still advances past it"
    );
}

#[test]
fn a_seq_applies_only_with_all_its_parts() {
    // two parts of seq 1; the read window ends after the first part
    let part0 = ev(0, 1, ckpt(E1, 1, T0, false, 0, 2, 4));
    let cut = plan_batch(
        &batch(&[(0, 1)], vec![part0.clone()]),
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    assert!(cut.usage.is_empty() && cut.producers.is_empty() && cut.partitions.is_empty());
    assert_eq!(cut.held.len(), 1);
    let whole = batch(
        &[(0, 2)],
        vec![part0, ev(0, 2, ckpt(E1, 1, T0, false, 1, 2, 6))],
    );
    let plan = plan_batch(&whole, &Cursors::default(), LedgerInterval::RELEASE);
    assert_eq!(plan.usage[&reads_key(T0)].quantity, Quantity(10));
    assert_eq!(plan.producers[&(producer(), E1)].last_applied_seq, 1);
}

#[test]
fn a_reordered_checkpoint_is_held_then_applied_when_its_predecessor_arrives() {
    let mut cursors = Cursors::default();
    cursors
        .producers
        .insert((producer(), E1), cursor(E1, 1, T0 + 60_000, false));
    cursors.partitions.insert(0, 10);
    // seq 3 committed before seq 2: held, and partition 0 stays below it so the next read returns it
    let early = batch(
        &[(0, 11)],
        vec![ev(0, 11, ckpt(E1, 3, T0 + 120_000, false, 0, 1, 7))],
    );
    let plan = plan_batch(&early, &cursors, LedgerInterval::RELEASE);
    assert!(plan.usage.is_empty() && plan.producers.is_empty() && plan.gaps.is_empty());
    assert_eq!(plan.held.len(), 1);
    assert_eq!(plan.held[0].seq, 3);
    assert!(
        plan.partitions.is_empty(),
        "the cursor does not pass a held seq"
    );
    // seq 2 arrives: the re-read returns seq 3 too, and both apply
    let both = batch(
        &[(0, 12)],
        vec![
            ev(0, 11, ckpt(E1, 3, T0 + 120_000, false, 0, 1, 7)),
            ev(0, 12, ckpt(E1, 2, T0 + 60_000, false, 0, 1, 2)),
        ],
    );
    let plan = plan_batch(&both, &cursors, LedgerInterval::RELEASE);
    assert!(plan.held.is_empty() && plan.gaps.is_empty());
    assert_eq!(plan.usage[&reads_key(T0)].quantity, Quantity(9));
    assert_eq!(plan.producers[&(producer(), E1)].last_applied_seq, 3);
    assert_eq!(plan.partitions[&0], 12);
    let (key, ub) = &plan.batches[0];
    assert_eq!(
        *key,
        CursorKey::Producer {
            producer: producer(),
            boot_epoch: E1
        }
    );
    assert_eq!((ub.from_position, ub.to_position), (1, 3));
}

#[test]
fn a_held_checkpoint_holds_back_later_partition_0_events() {
    // a Restored boundary after a held seq waits with it: it must be read again, so it is not applied now
    let restored = encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Boundary(MeteringBoundary {
            kind: boundary_kind::RESTORED,
            effective_ms: T0,
            time_quality: 1,
            config_generation: 0,
            restore_id: vec![0x8E; 16],
            levels: Vec::new(),
        })),
    })
    .unwrap();
    let mut cursors = Cursors::default();
    cursors
        .producers
        .insert((producer(), E1), cursor(E1, 1, T0 + 60_000, false));
    let b = batch(
        &[(0, 2)],
        vec![
            ev(0, 1, ckpt(E1, 3, T0, false, 0, 1, 1)),
            ev(0, 2, restored),
        ],
    );
    let plan = plan_batch(&b, &cursors, LedgerInterval::RELEASE);
    assert!(plan.gaps.is_empty() && plan.partitions.is_empty());
}

#[test]
fn a_skipped_seq_at_epoch_end_is_a_gap() {
    let mut cursors = Cursors::default();
    cursors
        .producers
        .insert((producer(), E1), cursor(E1, 1, T0 + 60_000, false));
    // seq 2 of E1 is never appended; seq 3 (final) is, then the producer restarts as E2
    let b = batch(
        &[(0, 2)],
        vec![
            ev(0, 1, ckpt(E1, 3, T0 + 120_000, true, 0, 1, 3)),
            ev(0, 2, ckpt(E2, 1, T0 + 300_000, false, 0, 1, 4)),
        ],
    );
    let plan = plan_batch(&b, &cursors, LedgerInterval::RELEASE);
    assert!(plan.stopped.is_empty() && plan.held.is_empty());
    assert_eq!(
        plan.gaps.len(),
        1,
        "seq 3 was final, so the restart itself leaves no gap: {:?}",
        plan.gaps
    );
    let g = &plan.gaps[0];
    assert_eq!(g.reason, gap_reason::PRODUCER_RESTART);
    assert_eq!(
        (g.from_ms, g.to_ms),
        (T0 + 60_000, T0 + 120_000),
        "seq 2's span"
    );
    assert_eq!(
        (g.producer_id.as_slice(), g.boot_epoch, g.reset_seen),
        (P.as_slice(), E1, false)
    );
    assert_eq!(
        plan.usage[&reads_key(T0)].quantity,
        Quantity(7),
        "both seqs that arrived count"
    );
    assert_eq!(plan.producers[&(producer(), E1)].last_applied_seq, 3);
    assert_eq!(plan.producers[&(producer(), E2)].last_applied_seq, 1);
    assert_eq!(plan.partitions[&0], 2);
    encode_gap_record(g).unwrap();
}

#[test]
fn a_lost_epoch_is_a_gap_and_lost_producer_state_is_reset_seen() {
    let mut cursors = Cursors::default();
    cursors
        .producers
        .insert((producer(), E1), cursor(E1, 4, T0 + 240_000, false));
    // a higher boot_seq without E1's final: producer-restart from E1's last checkpoint to E2's first
    let restart = batch(
        &[(0, 1)],
        vec![ev(0, 1, ckpt(E2, 1, T0 + 600_000, false, 0, 1, 1))],
    );
    let plan = plan_batch(&restart, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.gaps.len(), 1);
    let g = &plan.gaps[0];
    assert_eq!(
        (g.reason, g.from_ms, g.to_ms, g.reset_seen),
        (1, T0 + 240_000, T0 + 600_000, false)
    );
    assert_eq!(g.boot_epoch, E1);
    // the same boot_seq as E1 with another nonce: lost producer state
    let same_seq = (1 << 32) | 0x9999;
    let reset = batch(
        &[(0, 1)],
        vec![ev(0, 1, ckpt(same_seq, 1, T0 + 600_000, false, 0, 1, 1))],
    );
    let plan = plan_batch(&reset, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.gaps.len(), 1);
    assert!(plan.gaps[0].reset_seen);
    assert_eq!(plan.producers[&(producer(), same_seq)].last_applied_seq, 1);
    // with E1 final, the next epoch leaves no gap
    let mut clean = Cursors::default();
    clean
        .producers
        .insert((producer(), E1), cursor(E1, 4, T0 + 240_000, true));
    assert!(
        plan_batch(&restart, &clean, LedgerInterval::RELEASE)
            .gaps
            .is_empty()
    );
}

#[test]
fn a_restore_without_levels_is_an_open_rebaseline_gap() {
    let restored = |levels| {
        encode(&MeteringEvidence {
            schema_version: 1,
            body: Some(Body::Boundary(MeteringBoundary {
                kind: boundary_kind::RESTORED,
                effective_ms: T0 + HOUR,
                time_quality: 1,
                config_generation: 0,
                restore_id: vec![0x8E; 16],
                levels,
            })),
        })
        .unwrap()
    };
    let plan = plan_batch(
        &batch(&[(0, 1)], vec![ev(0, 1, restored(Vec::new()))]),
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    assert_eq!(plan.gaps.len(), 1);
    let g = &plan.gaps[0];
    assert_eq!(
        (g.reason, g.from_ms, g.to_ms),
        (gap_reason::RESTORE_REBASELINE, T0 + HOUR, 0)
    );
    encode_gap_record(g).unwrap();
    // restored levels (OD-BIL-24 (a), not the interim default) stop the cursor rather than being ignored
    let levels = vec![nv_stx_billing::evidence::BucketLevels {
        bucket_id: B.to_vec(),
        owner_principal: O.to_vec(),
        levels: vec![LevelDelta {
            meter_ordinal: STORAGE,
            delta: 1,
        }],
    }];
    let plan = plan_batch(
        &batch(&[(0, 1)], vec![ev(0, 1, restored(levels))]),
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    assert_eq!(plan.stopped[0].code, "BIL_EVIDENCE_UNSUPPORTED");
    assert!(plan.partitions.is_empty() && plan.gaps.is_empty());
}

#[test]
fn a_transfer_moves_the_level_at_its_boundary() {
    let transfer = encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Transfer(
            nv_stx_billing::evidence::AttributionTransfer {
                bucket_id: B.to_vec(),
                from_owner: O.to_vec(),
                to_owner: N.to_vec(),
                effective_ms: T0 + 20 * 60_000,
                time_quality: 1,
                levels: vec![LevelDelta {
                    meter_ordinal: STORAGE,
                    delta: 1_000,
                }],
                transfer_operation: vec![0x7C; 16],
            },
        )),
    })
    .unwrap();
    let plan = plan_batch(
        &batch(&[(0, 1)], vec![ev(0, 1, transfer)]),
        &Cursors::default(),
        LedgerInterval::RELEASE,
    );
    let old = plan.usage[&storage_key(T0, STORAGE, O)];
    let new = plan.usage[&storage_key(T0, STORAGE, N)];
    assert_eq!(old.quantity, Quantity(-1_000 * 40 * 60_000));
    assert_eq!(new.quantity, Quantity(1_000 * 40 * 60_000));
    assert_eq!(
        old.level_delta + new.level_delta,
        0,
        "the bucket is never uncharged or double-billed"
    );
}

#[test]
fn a_backwards_frontier_or_an_event_above_it_stops_the_partition() {
    let mut cursors = Cursors::default();
    cursors.partitions.insert(4, 10);
    let back = batch(&[(4, 5)], Vec::new());
    let plan = plan_batch(&back, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.stopped.len(), 1);
    assert_eq!(plan.stopped[0].code, "BIL_EVIDENCE_SEQUENCE");
    assert_eq!(plan.stopped[0].cursor, CursorKey::Partition(4));
    assert!(plan.partitions.is_empty());
    let above = batch(&[(4, 11)], vec![ev(4, 12, lifecycle(T0, &[(STORAGE, 1)]))]);
    let plan = plan_batch(&above, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.stopped[0].code, "BIL_EVIDENCE_SEQUENCE");
    assert!(plan.usage.is_empty() && plan.partitions.is_empty());
    // other partitions of the batch still advance
    let mixed = batch(
        &[(4, 5), (5, 1)],
        vec![ev(5, 1, lifecycle(T0, &[(STORAGE, 1)]))],
    );
    let plan = plan_batch(&mixed, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.partitions, BTreeMap::from([(5, 1)]));
}

#[test]
fn evidence_intake_cannot_read_stops_the_cursor_at_it() {
    let mut unknown = lifecycle(T0, &[(STORAGE, 1)]);
    unknown[1] = 2; // schema_version 2
    let b = batch(
        &[(6, 3)],
        vec![
            ev(6, 1, lifecycle(T0, &[(STORAGE, 5)])),
            ev(6, 2, unknown),
            ev(6, 3, lifecycle(T0, &[(STORAGE, 7)])),
        ],
    );
    let plan = plan_batch(&b, &Cursors::default(), LedgerInterval::RELEASE);
    assert_eq!(plan.stopped[0].code, "BIL_EVIDENCE_UNSUPPORTED");
    assert_eq!(plan.stopped[0].at, 2);
    assert_eq!(
        plan.partitions[&6], 1,
        "applied up to the event before, never past it"
    );
    assert_eq!(plan.usage[&storage_key(T0, STORAGE, O)].level_delta, 5);
}

#[test]
fn every_plan_output_encodes_as_its_record() {
    let mut cursors = Cursors::default();
    cursors
        .producers
        .insert((producer(), E1), cursor(E1, 1, T0 + 60_000, false));
    let b = batch(
        &[(0, 2), (1, 1)],
        vec![
            ev(0, 1, ckpt(E1, 2, T0 + 60_000, false, 0, 1, 3)),
            ev(0, 2, ckpt(E2, 1, T0 + 300_000, false, 0, 1, 4)),
            ev(1, 1, lifecycle(T0, &[(STORAGE, 9)])),
        ],
    );
    let plan = plan_batch(&b, &cursors, LedgerInterval::RELEASE);
    assert_eq!(plan.batches.len(), 3, "partition 1 and both epochs");
    for (_, ub) in &plan.batches {
        let mut ub = ub.clone();
        assert!(ub.rows_digest.is_empty());
        ub.rows_digest = vec![0x5A; 32];
        encode_usage_batch(&ub).unwrap();
    }
    for g in &plan.gaps {
        encode_gap_record(g).unwrap();
    }
    for c in plan.producers.values() {
        let (key, body) = c.to_record();
        encode_intake_cursor(&body).unwrap();
        let CursorKey::Producer {
            producer,
            boot_epoch,
        } = key
        else {
            panic!("a producer cursor key");
        };
        assert_eq!(
            CheckpointCursor::from_record(producer, boot_epoch, &body).unwrap(),
            *c
        );
    }
}
