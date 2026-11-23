//! S4.20 P2-5: late evidence for a production-closed interval becomes linked UsageCorrections (SEAM-25 §3.12.3,
//! CT-BIL-11 intake part), over the intake tests' fake storage. Conditions: the SEAM-03 owner nv-stx5's Q4 (and its
//! addition: an absent row is refused too), the SEAM-16 owner nv-stx6's Q8 and the XO's ruling (no records.commit
//! assert: cp-023 reads the 0x17 row and refuses unless it is production-closed).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::Path;

use nv_stx_billing::records::{UsageCorrection, close_reason};

use super::*;

const P2: [u8; 16] = [0x9F; 16];

/// `count` lent UsageCorrectionIds of tick `tick_no`, distinct across ticks and from every lent GapRecordId.
fn corr(tick_no: u8, count: usize) -> Vec<[u8; 16]> {
    (0..count)
        .map(|i| {
            let mut id = [0xCC; 16];
            id[0] = tick_no;
            id[1] = u8::try_from(i).unwrap();
            id
        })
        .collect()
}

/// A tick lending `gaps` (0x009B) and `corrections` (0x009C).
fn lending(gaps: &[[u8; 16]], corrections: &[[u8; 16]]) -> DispatchRequest {
    let mut r = tick_request(gaps);
    let body = TickBody {
        lent_ids: vec![
            LentIds {
                kind: 0x009B,
                ids: gaps.iter().map(|i| hex(i)).collect(),
            },
            LentIds {
                kind: 0x009C,
                ids: corrections.iter().map(|i| hex(i)).collect(),
            },
        ],
    };
    r.body = serde_json::to_vec(&body).unwrap();
    r
}

fn run_lending(fake: &Fake, i: &mut Intake, tick_no: u8, corrections: usize) -> TickReport {
    tick(
        i,
        &lending(&lent(tick_no, 16), &corr(tick_no, corrections)),
        fake,
    )
}

/// Every stored UsageCorrection, by key.
fn corrections(m: &Model) -> Vec<(Vec<u8>, UsageCorrection)> {
    m.family(0x1B)
        .into_iter()
        .map(|(k, (b, _))| (k.clone(), records::decode_usage_correction(b).unwrap()))
        .collect()
}

/// The closed interval of [`hold_setup`]: P1's seq 1 applied there before it closed.
const CLOSED: i64 = T0 + 60_000;

/// (For the usage route's tests) What the intake really writes for `(TA, NA)` when P2's late checkpoint corrects the
/// production-closed interval `T0 + 1 min` of [`hold_setup`]: every stored row (whole key -> (body, revision)), the
/// tenant and the namespace. It holds exactly one UsageCorrection.
pub(crate) fn corrections_written() -> (StoredRows, [u8; 16], [u8; 16]) {
    let (f, mut i, _) = hold_setup();
    let r = tick(&mut i, &lending(&lent(2, 16), &corr(2, 16)), &f);
    assert_eq!((r.conflicts, r.held), (0, 0), "{r:?}");
    assert_eq!(corrections(&f.m.borrow()).len(), 1, "one correction");
    let rows = f.m.borrow().rows.clone();
    (rows, TA, NA)
}

/// The IntervalUsage row of `(TA, NA)`'s READS series in interval `start` and its revision.
fn reads_row(m: &Model, start: i64) -> Option<(Vec<u8>, u64)> {
    m.family(0x16)
        .into_iter()
        .find(|(k, _)| {
            let (_, mut r) = read_header(k).unwrap();
            r.u64().unwrap() == u64::try_from(start).unwrap()
                && u32::from(r.u16().unwrap()) == READS
        })
        .map(|(_, row)| row.clone())
}

/// Late evidence after a PRODUCTION close (P2's checkpoint for the closed interval, between P1's seq 2 and seq 3):
/// exactly one correction for its one series, under a lent 0x009C ID, linked to the closed interval, carrying the
/// delta and its source (P2's epoch batch); it travels in the commit of P2's cursor CAS. The cursor and the ack move
/// past it, P1's later seq 3 applies (the partition is no longer blocked), nothing is held, and neither the closed
/// IntervalStatus row nor the closed interval's IntervalUsage row is written.
#[test]
fn s420_p2_5_late_evidence_after_a_production_close_becomes_one_linked_correction_per_series() {
    let (f, mut i, closed) = hold_setup();
    let usage_before = reads_row(&f.m.borrow(), CLOSED).unwrap();
    let first = f.m.borrow().commits.len();
    let ids = corr(2, 16);
    let r = tick(&mut i, &lending(&lent(2, 16), &ids), &f);
    assert_eq!(
        (r.conflicts, r.held, r.events, r.stopped),
        (0, 0, 3, 0),
        "{r:?}"
    );
    let m = f.m.borrow();
    let all = corrections(&m);
    assert_eq!(all.len(), 1, "one correction per series");
    let (key, c) = &all[0];
    assert!(ids.contains(&<[u8; 16]>::try_from(c.correction_id.as_slice()).unwrap()));
    assert_eq!(
        c.interval_start_ms,
        u64::try_from(CLOSED).unwrap(),
        "the link"
    );
    assert_eq!(c.namespace_id, NA.to_vec());
    assert_eq!(
        (c.meter_ordinal, c.quantity.as_str(), c.level_delta),
        (READS, "4", 0)
    );
    assert_eq!(
        (c.bucket_id.as_slice(), c.principal_id.as_slice()),
        (&BUCKET[..], &ACTOR[..])
    );
    assert_eq!(
        (
            c.source_cursor_kind,
            c.producer_id.as_slice(),
            c.boot_epoch,
            c.seq,
            c.partition
        ),
        (2, &P2[..], E1, 1, 0)
    );
    assert!(c.development_interval);
    // the key is namespace ‖ interval ‖ correction_id, and names the body's
    assert_eq!(tuple_id(key, "namespace_id").unwrap(), Some(NA));
    assert_eq!(
        tuple_id(key, "correction_id").unwrap().unwrap().to_vec(),
        c.correction_id
    );
    // the cursor and the ack pass it; P1's later seq 3 applies
    assert_eq!(m.cursor(TA, NA, 0), Some(4));
    assert_eq!(m.acked.get(&(NA, 0)), Some(&4));
    assert_eq!(
        m.total(READS),
        5 + 3 + 2,
        "the late delta is a correction, not usage"
    );
    // nothing closed is edited
    assert_eq!(m.status(CLOSED), Some(closed));
    assert_eq!(reads_row(&m, CLOSED), Some(usage_before));
    for c in &m.commits[first..] {
        for w in &c.writes {
            if matches!(w.family, 0x16 | 0x17) {
                assert_ne!(
                    interval_of(w.family, &w.key),
                    u64::try_from(CLOSED).unwrap(),
                    "a write to the closed interval"
                );
            }
        }
    }
    // the correction rides with P2's cursor CAS
    let with = m
        .commits
        .iter()
        .find(|c| c.writes.iter().any(|w| w.family == 0x1B))
        .unwrap();
    let p2_cursor = with.writes.iter().any(|w| {
        w.family == 0x14 && {
            let (kind, key) = cursor_of(&w.key);
            kind == 2 && key.starts_with(&P2)
        }
    });
    assert!(p2_cursor, "the correction beside its cursor's CAS");
    assert!(
        with.writes
            .iter()
            .filter(|w| w.family == 0x1B)
            .all(|w| w.kind == WriteKind::Insert)
    );
}

/// (S4.20 P5a, XO G1/G2) The tick path is the correction writer too: the commit carrying the late correction also
/// inserts its index row at seq 1 (naming the correction field for field: interval, ID, meter, bucket, δ) and the
/// namespace's sequence `TA ‖ "INV-UC" ‖ NA` at 1, both SYSTEM-scoped; the stored sequence then counts it. (Every
/// commit of every intake test also passes the fake's `sequence_rule`, storage's rule.)
#[test]
fn s420p5a_the_tick_writes_each_correction_with_its_index_row_and_moves_the_sequence() {
    use nv_stx_billing::records::{
        BILLING_SYSTEM_KIND_CORRECTION_INDEX, CorrectionIndexEntry, correction_index_key,
        correction_sequence_key, decode_billing_system,
    };
    let (f, mut i, _) = hold_setup();
    let r = tick(&mut i, &lending(&lent(2, 16), &corr(2, 16)), &f);
    assert_eq!((r.conflicts, r.held, r.stopped), (0, 0, 0), "{r:?}");
    let m = f.m.borrow();
    let all = corrections(&m);
    assert_eq!(all.len(), 1);
    let c = &all[0].1;
    let with = m
        .commits
        .iter()
        .find(|c| c.writes.iter().any(|w| w.family == 0x1B))
        .unwrap();
    let systems: Vec<_> = with.writes.iter().filter(|w| w.family == 0x1F).collect();
    assert_eq!(systems.len(), 2, "the index row and the sequence");
    let system = |body_key: &[u8], kind: u8| {
        let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
        k.u8(kind).esc(body_key);
        k.finish().unwrap()
    };
    let seq_key = system(&correction_sequence_key(&TA, &NA), 1);
    let ix_key = system(&correction_index_key(&TA, &NA, 1), 2);
    let (seq, _) = m.rows.get(&seq_key).expect("the sequence row");
    let seq = decode_billing_system(seq).unwrap();
    assert_eq!((seq.kind, seq.last_number, seq.correction), (1, 1, None));
    let (ix, _) = m.rows.get(&ix_key).expect("the index row at seq 1");
    let ix = decode_billing_system(ix).unwrap();
    assert_eq!(
        (ix.kind, ix.last_number),
        (BILLING_SYSTEM_KIND_CORRECTION_INDEX, 1)
    );
    assert_eq!(ix.correction, Some(CorrectionIndexEntry::of(c)));
    assert!(
        systems
            .iter()
            .all(|w| w.kind == WriteKind::Insert && w.expected_revision.is_none()),
        "the first sequence move and the index row are inserts"
    );
}

/// Lent correction IDs exhausted: the tick lends none, so the late event holds as before (one WARN for the interval,
/// the cursor stops before it, nothing written for it); the next tick, lent 16, corrects it under its own ID.
#[test]
fn s420_p2_5_no_lent_correction_id_holds_then_the_next_tick_corrects() {
    let (f, mut i, closed) = hold_setup();
    let (r, log) = crate::provider::tests::captured(|| run_lending(&f, &mut i, 2, 0));
    assert_eq!((r.held, r.conflicts), (2, 0), "{r:?}");
    assert_eq!(
        log.lines()
            .filter(|l| l.contains("evidence for a closed interval is held"))
            .count(),
        1,
        "{log}"
    );
    {
        let m = f.m.borrow();
        assert!(corrections(&m).is_empty());
        assert_eq!(m.cursor(TA, NA, 0), Some(2));
        assert_eq!(m.acked.get(&(NA, 0)), Some(&2));
    }
    let r = run_lending(&f, &mut i, 3, 16);
    assert_eq!((r.held, r.conflicts), (0, 0), "{r:?}");
    let m = f.m.borrow();
    let all = corrections(&m);
    assert_eq!(all.len(), 1);
    assert!(
        corr(3, 16).contains(&<[u8; 16]>::try_from(all[0].1.correction_id.as_slice()).unwrap())
    );
    assert_eq!(m.cursor(TA, NA, 0), Some(4));
    assert_eq!(m.total(READS), 5 + 3 + 2);
    assert_eq!(m.status(CLOSED), Some(closed));
}

/// The gate itself: only a production closure admits a correction; Open, Closing, a development-clock closure (Closed
/// or ClosedWithGaps) and an absent row are refused.
#[test]
fn s420_p2_5_correction_allowed_only_for_a_production_closure() {
    let s = |state: u32, dev: bool| IntervalStatus {
        state,
        reasons: if state == interval_state::CLOSED_WITH_GAPS {
            vec![close_reason::RECONCILIATION_NOT_RUN]
        } else {
            Vec::new()
        },
        closed_at_ms: if closed_state(&IntervalStatus {
            state,
            ..IntervalStatus::default()
        }) {
            1
        } else {
            0
        },
        time_quality: if dev { 3 } else { 1 },
        development_clock: dev,
        namespace_id: NA.to_vec(),
        ..IntervalStatus::default()
    };
    assert!(correction_allowed(Some(&s(interval_state::CLOSED, false))));
    assert!(correction_allowed(Some(&s(
        interval_state::CLOSED_WITH_GAPS,
        false
    ))));
    for (why, row) in [
        ("open", Some(s(interval_state::OPEN, false))),
        ("closing", Some(s(interval_state::CLOSING, false))),
        ("dev closed", Some(s(interval_state::CLOSED, true))),
        (
            "dev closed with gaps",
            Some(s(interval_state::CLOSED_WITH_GAPS, true)),
        ),
        ("absent", None),
    ] {
        assert!(!correction_allowed(row.as_ref()), "{why}");
    }
}

/// XO-required (condition (5)) and nv-stx5's addition: the plan read the interval production-closed, but the commit's
/// re-read finds it Open, Closing, closed on the development clock, or absent (the namespace deleted). The commit is
/// refused whole: no correction, no cursor or ack movement, nothing else of it applied.
#[test]
fn s420_p2_5_a_correction_for_an_interval_not_production_closed_is_refused() {
    type Edit = fn(&mut Model);
    let reopen = |state: u32, dev: bool| {
        move |m: &mut Model| {
            let key = Model::status_key(CLOSED);
            let mut s = m.status(CLOSED).unwrap().0;
            s.state = state;
            if !closed_state(&s) {
                s.reasons.clear();
                s.closed_at_ms = 0;
            }
            s.development_clock = dev;
            s.time_quality = if dev { 3 } else { s.time_quality };
            m.revision += 1;
            let rev = m.revision;
            m.rows
                .insert(key, (records::encode_interval_status(&s).unwrap(), rev));
        }
    };
    type Case = Box<dyn Fn(&mut Model)>;
    let cases: Vec<(&str, Case)> = vec![
        ("open", Box::new(reopen(interval_state::OPEN, false))),
        ("closing", Box::new(reopen(interval_state::CLOSING, false))),
        (
            "development-clock closed",
            Box::new(reopen(interval_state::CLOSED_WITH_GAPS, true)),
        ),
        (
            "absent",
            Box::new(
                (|m: &mut Model| {
                    m.rows.remove(&Model::status_key(CLOSED));
                }) as Edit,
            ),
        ),
    ];
    for (why, edit) in cases {
        let (f, mut i, _) = hold_setup();
        let before = f.m.borrow().commits.len();
        f.status_reads.set(0);
        // read 1 is the plan's (production-closed), read 2 the first commit's re-read
        let edit: Hook = Box::new(move |fake: &Fake| edit(&mut fake.m.borrow_mut()));
        *f.status_hook.borrow_mut() = Some((2, edit));
        let r = run_lending(&f, &mut i, 2, 16);
        assert!(f.status_hook.borrow().is_none(), "{why}: the hook ran");
        assert_eq!(r.committed, 0, "{why}: {r:?}");
        let m = f.m.borrow();
        assert!(corrections(&m).is_empty(), "{why}: no correction");
        assert_eq!(m.commits.len(), before, "{why}: nothing committed");
        assert_eq!(m.cursor(TA, NA, 0), Some(1), "{why}");
        assert_eq!(m.acked.get(&(NA, 0)), Some(&1), "{why}");
        assert_eq!(m.total(READS), 5, "{why}");
    }
}

/// Two ticks racing on one cursor revision leave one correction set: tick B runs whole between tick A's reads and A's
/// first commit; A's commit loses its cursor CAS and writes no correction; every correction carries B's lent IDs.
#[test]
fn s420_p2_5_two_ticks_racing_leave_one_correction_set() {
    let (f, mut i, _) = hold_setup();
    let ids_b = corr(9, 16);
    {
        let ids_b = ids_b.clone();
        *f.hook.borrow_mut() = Some(Box::new(move |fake: &Fake| {
            let r = tick(&mut intake(), &lending(&lent(9, 16), &ids_b), fake);
            assert_eq!((r.conflicts, r.held), (0, 0), "{r:?}");
        }));
    }
    let a = run_lending(&f, &mut i, 2, 16);
    assert_eq!(a.conflicts, 1, "{a:?}");
    let m = f.m.borrow();
    let all = corrections(&m);
    assert_eq!(all.len(), 1, "one correction set");
    assert!(ids_b.contains(&<[u8; 16]>::try_from(all[0].1.correction_id.as_slice()).unwrap()));
    assert_eq!(m.total(READS), 5 + 3 + 2, "each event counted once");
    assert_eq!(m.cursor(TA, NA, 0), Some(4));
}

/// Held evidence across a reopen is then corrected, not lost: held for want of lent correction IDs, the store
/// reopened under a fresh harness and intake, the next tick corrects it.
#[test]
fn s420_p2_5_held_evidence_across_a_reopen_is_then_corrected() {
    let (f, mut i, closed) = hold_setup();
    let r = run_lending(&f, &mut i, 2, 0);
    assert_eq!(r.held, 2);
    let store = std::mem::take(&mut *f.m.borrow_mut());
    drop((f, i));
    let reopened = Fake::default();
    *reopened.m.borrow_mut() = store;
    let r = run_lending(&reopened, &mut intake(), 3, 16);
    assert_eq!((r.held, r.conflicts), (0, 0), "{r:?}");
    let m = reopened.m.borrow();
    assert_eq!(corrections(&m).len(), 1);
    assert_eq!(corrections(&m)[0].1.quantity, "4");
    assert_eq!(m.acked.get(&(NA, 0)), Some(&4));
    assert_eq!(m.status(CLOSED), Some(closed));
}

/// A development-clock closure keeps P2-3/P2-4's behaviour even with correction IDs lent: held off production time,
/// re-applied as usage (the closer re-closes it) on production time; never a correction.
#[test]
fn s420_p2_5_a_development_clock_closure_is_never_corrected() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let mut i = intake();
    run_lending(&f, &mut i, 1, 16);
    {
        let mut m = f.m.borrow_mut();
        m.close(T0, true);
        m.push(NA, 1, lifecycle(50));
    }
    let r = run_lending(&f, &mut i, 2, 16);
    assert_eq!(r.held, 1, "{r:?}");
    assert!(corrections(&f.m.borrow()).is_empty());
    f.m.borrow_mut().read_time = Some(ConsumerReadTime {
        qualified_now: "00".repeat(48),
        quality: 1,
        development: false,
    });
    let r = run_lending(&f, &mut i, 3, 16);
    assert_eq!((r.held, r.conflicts), (0, 0), "{r:?}");
    let m = f.m.borrow();
    assert!(
        corrections(&m).is_empty(),
        "re-applied as usage, not corrected"
    );
    assert_eq!(m.total(STORAGE), 150 * 59_000);
}

/// P2-5 review HIGH (SEAM-25 §3.12.3): late LEVEL-meter evidence (a nonzero `level_delta`) for a production-closed
/// interval is held, not corrected, even with correction IDs lent: its carry into later intervals is P3. No 0x1B is
/// written, the cursor and the ack stop before it (the open-interval counter after it waits too), nothing closed is
/// edited, the outbox keeps it, and one WARN names the interval and the count, with no tenant data.
#[test]
fn s420_p2_5_review_late_level_meter_evidence_for_a_production_close_is_held() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 0, lifecycle(100));
    let mut i = intake();
    run_lending(&f, &mut i, 1, 16);
    let (closed, usage_before) = {
        let mut m = f.m.borrow_mut();
        m.close(T0, false);
        m.push(NA, 0, lifecycle(50));
        m.push(NA, 0, ckpt(E1, 1, 5));
        (m.status(T0).unwrap(), m.total(STORAGE))
    };
    assert_eq!(usage_before, 100 * 59_000);
    let first = f.m.borrow().commits.len();
    let (r, log) = crate::provider::tests::captured(|| run_lending(&f, &mut i, 2, 16));
    assert_eq!((r.held, r.conflicts, r.stopped), (2, 0, 0), "{r:?}");
    let m = f.m.borrow();
    assert!(corrections(&m).is_empty(), "no 0x1B for level evidence");
    assert_eq!(m.cursor(TA, NA, 0), Some(1), "the cursor stops before it");
    assert_eq!(m.acked.get(&(NA, 0)), Some(&1), "the ack does not pass it");
    assert_eq!(m.outbox[&(NA, 0)].len(), 3, "the outbox keeps it");
    assert_eq!(m.status(T0), Some(closed), "no closed row is written");
    assert_eq!(m.total(STORAGE), usage_before);
    assert_eq!(m.total(READS), 0, "the later event waits behind it");
    assert!(
        m.commits[first..]
            .iter()
            .all(|c| c.writes.iter().all(|w| w.family != 0x1B)),
        "no correction committed"
    );
    let warns: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("evidence for a closed interval is held"))
        .collect();
    assert_eq!(warns.len(), 1, "{log}");
    assert!(
        warns[0].contains(&format!("interval_start_ms={T0}")) && warns[0].contains("held_events=2"),
        "{log}"
    );
    assert!(!warns[0].contains(&hex(&NA)), "no tenant data: {log}");
}

/// P2-5 review HIGH: a late counter checkpoint and then a late level event for the same production-closed interval:
/// the counter still becomes its correction and the cursor passes it; the level event is held whole at its cursor.
#[test]
fn s420_p2_5_review_counter_late_evidence_is_corrected_and_the_level_event_after_it_held() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 0, lifecycle(100));
    let mut i = intake();
    run_lending(&f, &mut i, 1, 16);
    let closed = {
        let mut m = f.m.borrow_mut();
        m.close(T0, false);
        m.push(NA, 0, ckpt_of(P2, E1, 1, T0, 4));
        m.push(NA, 0, lifecycle(50));
        m.status(T0).unwrap()
    };
    let r = run_lending(&f, &mut i, 2, 16);
    assert_eq!((r.held, r.conflicts, r.stopped), (1, 0, 0), "{r:?}");
    let m = f.m.borrow();
    let all = corrections(&m);
    assert_eq!(all.len(), 1, "the counter's one correction");
    assert_eq!(
        (
            all[0].1.meter_ordinal,
            all[0].1.quantity.as_str(),
            all[0].1.level_delta
        ),
        (READS, "4", 0)
    );
    assert_eq!(
        m.cursor(TA, NA, 0),
        Some(2),
        "past the counter, before the level event"
    );
    assert_eq!(m.acked.get(&(NA, 0)), Some(&2));
    assert_eq!(m.status(T0), Some(closed));
    assert_eq!(m.total(STORAGE), 100 * 59_000);
}

/// P2-5 review HIGH, the predicate the cut uses: a batch mixing a counter row and a level row of a production-closed
/// interval is held whole (the plan does not fit, so no row of it applies); a level meter's row moving only its
/// quantity, and any nonzero `level_delta`, count as level; counter-only rows are corrections; an interval that is not
/// production-closed is not concerned. (One decoded event never mixes the two: evidence::decode refuses a counter meter
/// in a lifecycle body and a level meter in a checkpoint, and the cut never splits an event.)
#[test]
fn s420_p2_5_review_a_mixed_counter_and_level_batch_is_held_whole() {
    let start = u64::try_from(T0).unwrap();
    let row = |meter: u32, quantity: &str, level_delta: i64| records::UsageRow {
        interval_start_ms: start,
        meter_ordinal: meter,
        bucket_id: BUCKET.to_vec(),
        principal_kind: 1,
        principal_id: ACTOR.to_vec(),
        quantity: quantity.to_owned(),
        level_delta,
    };
    let plan = |rows: Vec<records::UsageRow>| Plan {
        batches: vec![(
            CursorKey::Partition(0),
            records::UsageBatch {
                rows,
                ..records::UsageBatch::default()
            },
        )],
        ..Plan::default()
    };
    let closed: BTreeSet<u64> = [start].into_iter().collect();
    let mixed = plan(vec![row(READS, "4", 0), row(STORAGE, "2950000", 50)]);
    assert_eq!(level_late(&mixed, &closed), closed, "held whole");
    assert_eq!(corrections_needed(&mixed, &closed), 1);
    let counter = plan(vec![row(READS, "4", 0)]);
    assert!(level_late(&counter, &closed).is_empty(), "counter-only");
    assert_eq!(corrections_needed(&counter, &closed), 1);
    assert_eq!(
        level_late(&plan(vec![row(STORAGE, "1000", 0)]), &closed),
        closed,
        "a level meter's quantity alone"
    );
    assert_eq!(
        level_late(&plan(vec![row(READS, "0", 7)]), &closed),
        closed,
        "any nonzero level_delta"
    );
    assert!(level_late(&plan(vec![row(STORAGE, "0", 0)]), &closed).is_empty());
    assert!(level_late(&mixed, &BTreeSet::new()).is_empty());
}

/// nv-stx5's Q4 (1): a source guard over every product source file of cp-023 (each module the crate compiles): the
/// ADMINISTRATIVE 0x1B is named only by `FAMILY_CORRECTION`; that name builds a key only in `correction_key`, and is
/// otherwise only a `records.read` family field; `correction_key` is called only by `correction_write`, which is
/// called once; and the `RecordWrite` constructors (intake's and, since S4.20 P3, the invoice route's) take their
/// family from their key. So cp-023 has no other 0x1B write path.
#[test]
fn s420_p2_5_cp023_has_one_usage_correction_write_path() {
    fn walk(dir: &Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            let name = p.to_string_lossy().into_owned();
            if p.is_dir() {
                if !name.ends_with("/tests") {
                    walk(&p, out);
                }
            } else if name.ends_with(".rs") && !name.ends_with("tests.rs") {
                out.push((name, std::fs::read_to_string(&p).unwrap()));
            }
        }
    }
    let mut files = Vec::new();
    walk(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
        &mut files,
    );
    assert!(
        files.len() > 10,
        "the walk found {} files (harness)",
        files.len()
    );
    // code only: a line's comment is not code (test modules live in the files the walk skips)
    let code = |text: &str| -> Vec<String> {
        text.lines()
            .map(|line| line.split("//").next().unwrap_or_default().to_owned())
            .collect()
    };
    let mut family_uses = Vec::new();
    let mut writes: Vec<(String, String)> = Vec::new();
    let (mut key_calls, mut write_calls) = (0, 0);
    for (name, text) in &files {
        let lines = code(text);
        for (i, l) in lines.iter().enumerate() {
            let l = l.as_str();
            assert!(
                !(l.contains("0x1B") || l.contains("0x1b"))
                    || l.contains("FAMILY_CORRECTION: u8 = 0x1B;"),
                "{name}: a 0x1B literal outside FAMILY_CORRECTION: {l}"
            );
            if l.contains("FAMILY_CORRECTION") && !l.contains("const FAMILY_CORRECTION") {
                family_uses.push((name.clone(), l.trim().to_owned()));
            }
            for _ in l.matches("RecordWrite {") {
                // the constructor's family line, which must take the family from the validated key
                let family = lines
                    .get(i + 1)
                    .map(|f| f.trim().to_owned())
                    .unwrap_or_default();
                writes.push((name.clone(), family));
            }
            key_calls += l.matches("correction_key(").count();
            write_calls += l.matches("correction_write(").count();
        }
    }
    for (name, l) in &family_uses {
        let builds_key =
            name.ends_with("billing/intake.rs") && l.starts_with("self.key(FAMILY_CORRECTION");
        let reads = l.starts_with("family: FAMILY_CORRECTION");
        assert!(
            builds_key || reads,
            "{name}: FAMILY_CORRECTION outside the one key and the reads: {l}"
        );
    }
    assert_eq!(
        family_uses
            .iter()
            .filter(|(_, l)| l.starts_with("self.key(FAMILY_CORRECTION"))
            .count(),
        1
    );
    // (S4.20 P3) two RecordWrite constructors: NamespaceRun::write (intake) and the invoice route's `write`; each takes
    // its family from its key, and the invoice route names no 0x1B (above), so neither is another 0x1B write path
    let mut sites: Vec<&str> = writes
        .iter()
        .map(|(n, f)| {
            assert_eq!(
                f, "family: h.family,",
                "{n}: a RecordWrite family not from its key"
            );
            if n.ends_with("billing/intake.rs") {
                "intake"
            } else if n.ends_with("billing/invoice_route.rs") {
                "invoice_route"
            } else {
                panic!("{n}: a RecordWrite constructor outside intake.rs and invoice_route.rs")
            }
        })
        .collect();
    sites.sort_unstable();
    assert_eq!(
        sites,
        ["intake", "invoice_route"],
        "one RecordWrite constructor each in NamespaceRun::write and the invoice route's write"
    );
    assert_eq!(key_calls, 2, "correction_key: its definition and one call");
    assert_eq!(
        write_calls, 2,
        "correction_write: its definition and one call"
    );
}
