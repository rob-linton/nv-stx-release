//! S4.20 P2-4: the closer over the intake tests' fake storage (CT-BIL-10 closure parts, CT-BIL-07 level integration,
//! the SEAM-03 owner nv-stx5's (a), (b) and (d) tests, the SEAM-16 owner nv-stx6's condition 2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_billing::ledger::CLOSING_GRACE_MS;
use nv_stx_billing::records::{GapRecord, LevelCarry, close_reason, gap_reason};
use nv_stx_locks::time::{QualifiedNow, ReadTime, TimeEvidenceId, TimeQuality, UnixMillis};
use nv_stx_metadata::authority::MAX_TXN_LIFETIME_MS;
use nv_stx_metadata::records::time_state::{TimePolicy, TimePolicySource, TimeSourceKind};
use nv_stx_types::generation::TimePolicyGeneration;
use nv_stx_types::id::NodeId;

use super::*;

/// One interval of the 60 s development run.
const MS: i64 = 60_000;

/// The read time a storage node sampled at `lower` (upper 250 ms later), as `consumer_read` carries it.
fn rt(lower: i64, quality: TimeQuality, development: bool) -> ConsumerReadTime {
    let now = QualifiedNow::new(
        UnixMillis::from_millis(lower),
        UnixMillis::from_millis(lower + 250),
        TimePolicyGeneration::new(1).unwrap(),
        TimeEvidenceId::new(1).unwrap(),
        NodeId::from_bytes([0x5A; 16]).unwrap(),
    )
    .unwrap();
    let (bytes, code, dev) = ReadTime::sampled(now, quality, development)
        .unwrap()
        .to_wire();
    ConsumerReadTime {
        qualified_now: hex(&bytes),
        quality: code,
        development: dev,
    }
}

fn set_time(f: &Fake, lower: i64, quality: TimeQuality, development: bool) {
    f.m.borrow_mut().read_time = Some(rt(lower, quality, development));
}

/// Production time at `lower`.
fn qualified(f: &Fake, lower: i64) {
    set_time(f, lower, TimeQuality::Qualified, false);
}

/// The barrier of the interval starting `t0`: `t1 + CLOSING_GRACE_MS`.
const fn barrier(t0: i64) -> i64 {
    t0 + MS + CLOSING_GRACE_MS
}

/// A lifecycle delta of `bytes` of `bucket`, owned by OWNER, effective at `effective_ms`.
fn lifecycle_at(bucket: [u8; 16], bytes: i64, effective_ms: i64) -> Vec<u8> {
    encode(&MeteringEvidence {
        schema_version: 1,
        body: Some(Body::Lifecycle(LifecycleDelta {
            bucket_id: bucket.to_vec(),
            owner_principal: OWNER.to_vec(),
            actor_principal: ACTOR.to_vec(),
            transition: 1,
            deltas: vec![LevelDelta {
                meter_ordinal: STORAGE,
                delta: bytes,
            }],
            effective_ms,
            time_quality: 1,
            commit_ref: Vec::new(),
        })),
    })
    .unwrap()
}

/// Bucket number `i` (never zero).
fn bucket(i: usize) -> [u8; 16] {
    let mut b = [0xB2; 16];
    b[0] = u8::try_from(i >> 8).unwrap() + 1;
    b[1] = u8::try_from(i & 0xFF).unwrap();
    b
}

impl Model {
    /// `(TA, NA)`'s closer cursor.
    fn closer(&self) -> Option<(i64, u64)> {
        let mut k = KeyBuf::administrative(AdminScope::Tenant(TA), 0x14).unwrap();
        k.id(&NA).unwrap().u8(3).esc(&CursorKey::Closer.key_bytes());
        let (body, rev) = self.rows.get(&k.finish().unwrap())?;
        let c = records::decode_intake_cursor(body).unwrap();
        Some((
            CloserCursor::from_record(&c).unwrap().closed_through_ms,
            *rev,
        ))
    }

    /// Every LevelCarry: (bucket, meter) -> body.
    fn carries(&self) -> BTreeMap<([u8; 16], u16), LevelCarry> {
        self.family(0x18)
            .into_iter()
            .map(|(k, (b, _))| {
                let (_, mut r) = read_header(k).unwrap();
                assert_eq!(r.id().unwrap(), NA);
                let bucket = r.id().unwrap();
                assert_eq!(r.id().unwrap(), OWNER);
                let meter = r.u16().unwrap();
                ((bucket, meter), records::decode_level_carry(b).unwrap())
            })
            .collect()
    }

    /// The summed IntervalUsage quantity of interval `start`, meter `meter`.
    fn usage_at(&self, start: i64, meter: u32) -> i128 {
        self.family(0x16)
            .into_iter()
            .filter(|(k, _)| {
                let (_, mut r) = read_header(k).unwrap();
                r.u64().unwrap() == u64::try_from(start).unwrap()
                    && u32::from(r.u16().unwrap()) == meter
            })
            .map(|(_, (b, _))| {
                records::decode_interval_usage(b)
                    .unwrap()
                    .quantity()
                    .unwrap()
                    .0
            })
            .sum()
    }

    fn gaps(&self) -> Vec<GapRecord> {
        self.family(0x1A)
            .into_iter()
            .map(|(_, (b, _))| records::decode_gap_record(b).unwrap())
            .collect()
    }

    fn state(&self, start: i64) -> Option<u32> {
        self.status(start).map(|(s, _)| s.state)
    }
}

/// CT-BIL-10 (nv-stx6 condition 2, allow half): a present, qualified read time past the barrier closes the interval
/// in the tick that applied its evidence: ClosedWithGaps `reconciliation-not-run` (owner ruling R2), closed at the read
/// time's lower bound, the closer cursor at its end and the level carried; one INFO names the namespace's counts.
#[test]
fn ct_bil_10_a_qualified_read_time_past_the_barrier_closes_with_gaps() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    qualified(&f, barrier(T0));
    let (r, log) = crate::provider::tests::captured(|| run(&f, &mut intake(), &lent(1, 16)));
    assert_eq!(
        (r.conflicts, r.closed, r.close_deferred),
        (0, 1, 0),
        "{r:?}"
    );
    let m = f.m.borrow();
    let (s, _) = m.status(T0).unwrap();
    assert_eq!(s.state, interval_state::CLOSED_WITH_GAPS);
    assert_eq!(s.reasons, vec![close_reason::RECONCILIATION_NOT_RUN]);
    assert_eq!(
        (s.closed_at_ms, s.barrier_time_ms),
        (barrier(T0), barrier(T0))
    );
    assert_eq!(s.time_quality, 1);
    assert!(!s.development_clock && s.development_interval);
    assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + MS));
    let c = &m.carries()[&(BUCKET, 1)];
    assert_eq!(
        (c.level, c.through_interval_start_ms),
        (100, u64::try_from(T0).unwrap())
    );
    assert_eq!(
        m.usage_at(T0, STORAGE),
        100 * 59_000,
        "L_open 0 adds nothing"
    );
    assert_eq!(
        m.state(T0 + MS),
        None,
        "the next interval is before its barrier"
    );
    let info: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("billing closer: namespace pass"))
        .collect();
    assert_eq!(info.len(), 1, "{log}");
    assert!(
        info[0].starts_with("INFO") && info[0].contains("closed=1"),
        "{log}"
    );
}

/// CT-BIL-10 (nv-stx6 condition 2, deny half; nv-stx8 (b)): no read time delays the close; a read time one
/// millisecond before `t1 + CLOSING_GRACE_MS` leaves it Open; at the barrier it closes.
#[test]
fn ct_bil_10_absent_or_early_read_time_never_closes() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let mut i = intake();
    let r = run(&f, &mut i, &lent(1, 16));
    assert_eq!(r.closed, 0);
    assert_eq!(f.m.borrow().state(T0), Some(interval_state::OPEN));
    assert_eq!(f.m.borrow().closer(), None);
    qualified(&f, barrier(T0) - 1);
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!(r.closed, 0);
    assert_eq!(f.m.borrow().state(T0), Some(interval_state::OPEN));
    assert!(f.m.borrow().carries().is_empty());
    qualified(&f, barrier(T0));
    assert_eq!(run(&f, &mut i, &lent(3, 16)).closed, 1);
}

/// P1's checkpoint covers `[T0 + 1 min, T0 + 2 min)`: T0 and T0 + 1 min close, T0 + 2 min stays Closing while P1 is
/// incomplete (C2, inside the 1 h development close delay).
fn incomplete_producer() -> (Fake, Intake) {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 1, lifecycle(100));
    }
    let mut i = intake();
    qualified(&f, barrier(T0 + 2 * MS));
    let r = run(&f, &mut i, &lent(1, 16));
    assert_eq!((r.closed, r.conflicts), (2, 0), "{r:?}");
    (f, i)
}

/// CT-BIL-10: a producer whose newest epoch has not reached `t1` keeps the interval Closing, with no reason.
#[test]
fn ct_bil_10_an_incomplete_producer_keeps_the_interval_closing() {
    let (f, _) = incomplete_producer();
    let m = f.m.borrow();
    assert_eq!(m.state(T0), Some(interval_state::CLOSED_WITH_GAPS));
    assert_eq!(m.state(T0 + MS), Some(interval_state::CLOSED_WITH_GAPS));
    let (s, _) = m.status(T0 + 2 * MS).unwrap();
    assert_eq!((s.state, s.closed_at_ms), (interval_state::CLOSING, 0));
    assert!(s.reasons.is_empty());
    assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + 2 * MS));
    assert!(m.gaps().is_empty());
}

/// CT-BIL-10 C2: past `t1 + MAX_CLOSE_DELAY` the silent producer gets exactly one `producer-silent` GapRecord under a
/// lent ID and the interval closes `producer-silent` + `reconciliation-not-run`; the next silent interval, with the
/// lent IDs exhausted, is deferred (it stays Closing) and the tick after closes it with a fresh lent ID.
#[test]
fn ct_bil_10_producer_silent_gaps_use_lent_ids_and_defer_when_exhausted() {
    let (f, mut i) = incomplete_producer();
    let t = T0 + 2 * MS;
    qualified(
        &f,
        t + MS + nv_stx_billing::ledger::MAX_CLOSE_DELAY_DEVELOPMENT_MS + MS,
    );
    let ids = lent(2, 1);
    let r = run(&f, &mut i, &ids);
    assert_eq!((r.closed, r.close_deferred), (1, 1), "{r:?}");
    {
        let m = f.m.borrow();
        let (s, _) = m.status(t).unwrap();
        assert_eq!(s.state, interval_state::CLOSED_WITH_GAPS);
        assert_eq!(
            s.reasons,
            vec![
                close_reason::PRODUCER_SILENT,
                close_reason::RECONCILIATION_NOT_RUN
            ]
        );
        assert_eq!(m.gap_ids(), ids.iter().copied().collect());
        let g = &m.gaps()[0];
        assert_eq!(g.reason, gap_reason::PRODUCER_SILENT);
        assert_eq!((g.from_ms, g.to_ms, g.boot_epoch), (t, t + MS, E1));
        assert_eq!(g.producer_id, P1.to_vec());
        assert_eq!(m.state(t + MS), Some(interval_state::CLOSING), "deferred");
        assert_eq!(m.closer().map(|(c, _)| c), Some(t + MS));
    }
    let r = run(&f, &mut i, &lent(3, 1));
    assert_eq!((r.closed, r.close_deferred), (1, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.state(t + MS), Some(interval_state::CLOSED_WITH_GAPS));
    assert_eq!(
        m.state(t + 2 * MS),
        Some(interval_state::CLOSING),
        "inside its close delay"
    );
    assert_eq!(
        m.gaps().len(),
        2,
        "one gap per silent producer per interval"
    );
}

/// nv-stx5 (a): the grace covers the writer's in-flight bound plus the widest qualified interval. The bound is SEAM-06's
/// TimePolicy rule `max_uncertainty_ms` 1..=60,000 (nv-stx-metadata `records::time_state`, schemas/records/lk/
/// time-policy.v1.proto), a half-width: checked here against the validator itself, then doubled for the full width.
#[test]
fn s420_p2_4_closing_grace_covers_txn_lifetime_and_max_uncertainty() {
    const MAX_UNCERTAINTY_MS: u32 = 60_000;
    let nts = |id: &str| TimePolicySource {
        id: id.to_owned(),
        kind: TimeSourceKind::Nts as i32,
        endpoint_ref: "ssm:nts-a".to_owned(),
        trust_anchor_ref: "ssm:anchor-a".to_owned(),
    };
    let mut p = TimePolicy::with_defaults(vec![nts("a"), nts("b")]);
    p.max_uncertainty_ms = MAX_UNCERTAINTY_MS;
    assert!(p.check_production().is_ok(), "the bound is admitted");
    p.max_uncertainty_ms = MAX_UNCERTAINTY_MS + 1;
    assert!(p.check_production().is_err(), "and is the largest admitted");
    assert!(
        CLOSING_GRACE_MS >= i64::from(MAX_TXN_LIFETIME_MS) + 2 * i64::from(MAX_UNCERTAINTY_MS),
        "CLOSING_GRACE_MS {CLOSING_GRACE_MS} < MAX_TXN_LIFETIME_MS {MAX_TXN_LIFETIME_MS} + 2 x {MAX_UNCERTAINTY_MS}"
    );
}

/// nv-stx5 (d): an event stamped before the read time's lower bound that commits after the closing read (here during
/// the closing tick, before its first commit) is not dropped: the next tick holds it at the cursor, it stays in the
/// outbox and the closed interval is unchanged.
#[test]
fn s420_p2_4_an_event_committed_after_the_closing_read_is_held_not_dropped() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    qualified(&f, barrier(T0));
    *f.hook.borrow_mut() = Some(Box::new(|fake: &Fake| {
        fake.m.borrow_mut().push(NA, 1, lifecycle(50));
    }));
    let mut i = intake();
    assert_eq!(run(&f, &mut i, &lent(1, 16)).closed, 1);
    let closed = f.m.borrow().status(T0).unwrap();
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.held, r.closed, r.conflicts), (1, 0, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.status(T0), Some(closed));
    assert_eq!(m.usage_at(T0, STORAGE), 100 * 59_000);
    assert_eq!(m.outbox[&(NA, 1)].len(), 2, "still in the outbox");
    assert_eq!(m.acked.get(&(NA, 1)), Some(&1), "the ack stops before it");
}

/// Two closers race on one interval: another node's tick closes it between this tick's reads and its commit. This
/// tick's last commit loses its CAS and writes nothing; the interval is closed once, and the next tick finds nothing
/// to close.
#[test]
fn s420_p2_4_two_ticks_race_and_close_once() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut().push(NA, 1, lifecycle(100));
    let mut i = intake();
    run(&f, &mut i, &lent(1, 16));
    qualified(&f, barrier(T0));
    *f.hook.borrow_mut() = Some(Box::new(|fake: &Fake| {
        let r = run(fake, &mut intake(), &lent(9, 16));
        assert_eq!(r.closed, 1, "the other node closes first");
    }));
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.closed, r.conflicts), (0, 1), "{r:?}");
    let won = f.m.borrow().status(T0).unwrap();
    assert_eq!(won.0.state, interval_state::CLOSED_WITH_GAPS);
    let r = run(&f, &mut i, &lent(3, 16));
    assert_eq!((r.closed, r.conflicts), (0, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.status(T0), Some(won), "closed once, never rewritten");
    assert_eq!(m.carries()[&(BUCKET, 1)].level, 100);
    assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + MS));
}

/// A partial close resumes idempotently: 200 level series make the close of `T0 + 1 min` two commits; the first lands
/// (integrals and carries), the last loses its CAS (an intake opened the row meanwhile). The next tick closes it with
/// no second integral.
#[test]
fn s420_p2_4_a_partial_close_resumes_without_counting_twice() {
    const N: usize = 200;
    let f = fake_with(&[(TA, NA)]);
    for b in 0..N {
        f.m.borrow_mut()
            .push(NA, 1, lifecycle_at(bucket(b), 100, T0 + 1_000));
    }
    let mut i = intake();
    qualified(&f, barrier(T0));
    assert_eq!(run(&f, &mut i, &lent(1, 16)).closed, 1);
    qualified(&f, barrier(T0 + MS));
    *f.hook.borrow_mut() = Some(Box::new(|fake: &Fake| {
        // another node's intake opens the row of T0 + 1 min after this closer read it
        let mut m = fake.m.borrow_mut();
        let body = records::encode_interval_status(&IntervalStatus {
            state: interval_state::OPEN,
            development_interval: true,
            namespace_id: NA.to_vec(),
            ..IntervalStatus::default()
        })
        .unwrap();
        m.revision += 1;
        let rev = m.revision;
        m.rows.insert(Model::status_key(T0 + MS), (body, rev));
    }));
    let before = f.m.borrow().commits.len();
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.closed, r.conflicts), (0, 1), "{r:?}");
    {
        let m = f.m.borrow();
        assert_eq!(m.commits.len(), before + 1, "the first commit landed");
        assert_eq!(m.state(T0 + MS), Some(interval_state::OPEN));
        assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + MS));
    }
    let r = run(&f, &mut i, &lent(3, 16));
    assert_eq!((r.closed, r.conflicts), (1, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.state(T0 + MS), Some(interval_state::CLOSED_WITH_GAPS));
    let n = i128::try_from(N).unwrap();
    assert_eq!(
        m.usage_at(T0 + MS, STORAGE),
        n * 100 * i128::from(MS),
        "integrated once"
    );
    assert_eq!(m.usage_at(T0, STORAGE), n * 100 * 59_000);
    let carries = m.carries();
    assert_eq!(carries.len(), N);
    assert!(
        carries
            .values()
            .all(|c| c.level == 100
                && c.through_interval_start_ms == u64::try_from(T0 + MS).unwrap())
    );
    assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + 2 * MS));
}

/// CT-BIL-07 / INV-BIL-39: exact level integration across three intervals: +100 at T0 + 1 s, −30 at T0 + 70 s, none
/// in the third, whose IntervalUsage row the closer inserts from the carry alone.
#[test]
fn ct_bil_07_level_integration_is_exact_across_intervals() {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 1, lifecycle_at(BUCKET, 100, T0 + 1_000));
        m.push(NA, 1, lifecycle_at(BUCKET, -30, T0 + 70_000));
    }
    let mut i = intake();
    qualified(&f, barrier(T0 + MS));
    assert_eq!(run(&f, &mut i, &lent(1, 16)).closed, 2);
    {
        let m = f.m.borrow();
        assert_eq!(m.usage_at(T0, STORAGE), 100 * 59_000);
        assert_eq!(
            m.usage_at(T0 + MS, STORAGE),
            100 * 60_000 - 30 * 50_000,
            "L_open x (t1 - t0) + δ x (t1 - t_e)"
        );
        assert_eq!(m.carries()[&(BUCKET, 1)].level, 70);
    }
    qualified(&f, barrier(T0 + 2 * MS));
    assert_eq!(run(&f, &mut i, &lent(2, 16)).closed, 1);
    let m = f.m.borrow();
    assert_eq!(m.usage_at(T0 + 2 * MS, STORAGE), 70 * 60_000);
    let c = &m.carries()[&(BUCKET, 1)];
    assert_eq!(
        (c.level, c.through_interval_start_ms),
        (70, u64::try_from(T0 + 2 * MS).unwrap())
    );
}

/// The prefix-cap rule (SEAM-25 owner, P2-2): 257 level series in one (interval, meter) cannot be read in one exact
/// prefix read, so the interval is deferred (Closing) with one WARN naming the interval and the count, never closed on
/// a partial read.
#[test]
fn s420_p2_4_a_capped_series_read_defers_the_interval() {
    let f = fake_with(&[(TA, NA)]);
    // two lifecycle partitions, so each intake commit stays within 256 writes
    for b in 0..257 {
        let part = if b < 129 { 1 } else { 2 };
        f.m.borrow_mut()
            .push(NA, part, lifecycle_at(bucket(b), 1, T0 + 1_000));
    }
    qualified(&f, barrier(T0));
    let (r, log) = crate::provider::tests::captured(|| run(&f, &mut intake(), &lent(1, 16)));
    assert_eq!((r.closed, r.close_deferred), (0, 1), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.state(T0), Some(interval_state::CLOSING));
    assert!(m.carries().is_empty());
    assert_eq!(m.closer(), None);
    let warns: Vec<&str> = log
        .lines()
        .filter(|l| l.contains("level series exceed one read"))
        .collect();
    assert_eq!(warns.len(), 1, "{log}");
    assert!(
        warns[0].starts_with("WARN")
            && warns[0].contains(&format!("interval_start_ms={T0}"))
            && warns[0].contains("series=256"),
        "{log}"
    );
}

/// INV-BIL-39: a level that would close below zero is a data error: WARN, the interval stays Closing, nothing clamped.
#[test]
fn s420_p2_4_a_negative_closing_level_stays_closing() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut()
        .push(NA, 1, lifecycle_at(BUCKET, -10, T0 + 1_000));
    qualified(&f, barrier(T0));
    let (r, log) = crate::provider::tests::captured(|| run(&f, &mut intake(), &lent(1, 16)));
    assert_eq!((r.closed, r.close_deferred), (0, 1), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.state(T0), Some(interval_state::CLOSING));
    assert!(m.carries().is_empty());
    assert!(log.contains("closes below zero"), "{log}");
}

/// nv-stx5 (b), closer half: the test clock with the development flag closes `development_clock` (time quality 3) and
/// integrates no level, writes no gap and leaves the cursor unmoved; production time then re-closes each such interval
/// once, integrating once, and the development closures are gone. A further production tick changes nothing.
#[test]
fn s420_p2_4_development_clock_closures_are_reclosed_once_on_production_time() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut()
        .push(NA, 1, lifecycle_at(BUCKET, 100, T0 + 1_000));
    let mut i = intake();
    set_time(&f, barrier(T0 + MS), TimeQuality::TestClock, true);
    let r = run(&f, &mut i, &lent(1, 16));
    assert_eq!(r.closed, 2, "{r:?}");
    {
        let m = f.m.borrow();
        for t in [T0, T0 + MS] {
            let (s, _) = m.status(t).unwrap();
            assert_eq!(s.state, interval_state::CLOSED_WITH_GAPS);
            assert!(s.development_clock && s.time_quality == 3, "{s:?}");
        }
        assert!(m.carries().is_empty(), "no level integration");
        assert!(m.gaps().is_empty());
        assert_eq!(m.usage_at(T0 + MS, STORAGE), 0);
        assert_eq!(
            m.closer().map(|(c, _)| c),
            Some(T0),
            "the cursor never passes a development closure"
        );
    }
    // the test clock again: the closures stand, nothing is rewritten
    let rows = f.m.borrow().rows.clone();
    assert_eq!(run(&f, &mut i, &lent(2, 16)).closed, 0);
    assert_eq!(f.m.borrow().rows, rows);
    // production re-entry
    qualified(&f, barrier(T0 + MS));
    let r = run(&f, &mut i, &lent(3, 16));
    assert_eq!((r.closed, r.conflicts), (2, 0), "{r:?}");
    let after = {
        let m = f.m.borrow();
        for t in [T0, T0 + MS] {
            let (s, _) = m.status(t).unwrap();
            assert_eq!(s.state, interval_state::CLOSED_WITH_GAPS);
            assert!(!s.development_clock && s.time_quality == 1, "{s:?}");
        }
        assert_eq!(m.usage_at(T0 + MS, STORAGE), 100 * i128::from(MS));
        assert_eq!(m.carries()[&(BUCKET, 1)].level, 100);
        assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + 2 * MS));
        m.rows.clone()
    };
    assert_eq!(run(&f, &mut i, &lent(4, 16)).closed, 0);
    assert_eq!(f.m.borrow().rows, after, "integrated once");
}

/// One step of [`closer_steps`]: what it exercised, every stored row after it, and the 0x14 closer cursor's
/// `closed_through_ms` (`None`: no cursor row yet).
pub(crate) struct CloserStep {
    pub(crate) name: &'static str,
    pub(crate) rows: StoredRows,
    pub(crate) closed_through_ms: Option<u64>,
}

fn snap(f: &Fake, name: &'static str) -> CloserStep {
    let m = f.m.borrow();
    CloserStep {
        name,
        rows: m.rows.clone(),
        closed_through_ms: m.closer().map(|(c, _)| u64::try_from(c).unwrap()),
    }
}

/// (S4.20 P2-6; the SEAM-17 co-owner nv-stx's oracle condition 1) One fixture, `(TA, NA)` at the 60 s development
/// interval, the closer run for real over it step by step: each step's rows and closer cursor, as the usage route's
/// oracle test reads them. P1's checkpoint covers `[T0 + 1 min, T0 + 2 min)`, so P1 is silent from `T0 + 2 min`.
pub(crate) fn closer_steps() -> (Vec<CloserStep>, [u8; 16], [u8; 16]) {
    let f = fake_with(&[(TA, NA)]);
    {
        let mut m = f.m.borrow_mut();
        m.push(NA, 0, ckpt(E1, 1, 5));
        m.push(NA, 1, lifecycle(100));
    }
    let mut i = intake();
    let mut steps = Vec::new();
    // no read time: nothing closes, the window's first interval is open
    assert_eq!(run(&f, &mut i, &lent(1, 16)).closed, 0);
    assert_eq!(f.m.borrow().closer(), None);
    steps.push(snap(&f, "first interval not closed"));
    // the test clock: development_clock closures from the window start, the cursor guarded at T0, unmoved
    set_time(&f, barrier(T0 + MS), TimeQuality::TestClock, true);
    assert_eq!(run(&f, &mut i, &lent(2, 16)).closed, 2);
    assert!(f.m.borrow().status(T0).unwrap().0.development_clock);
    steps.push(snap(&f, "development_clock from the window start"));
    // production time: T0 and T0 + 1 min re-closed in order; T0 + 2 min Closing (P1 incomplete)
    qualified(&f, barrier(T0 + 2 * MS));
    assert_eq!(run(&f, &mut i, &lent(3, 16)).closed, 2);
    assert_eq!(f.m.borrow().closer().map(|(c, _)| c), Some(T0 + 2 * MS));
    steps.push(snap(&f, "in-order closes"));
    // past the close delay: T0 + 2 min closed_with_gaps producer-silent, T0 + 3 min deferred (one lent ID)
    let late = T0 + 3 * MS + nv_stx_billing::ledger::MAX_CLOSE_DELAY_DEVELOPMENT_MS + MS;
    qualified(&f, late);
    let r = run(&f, &mut i, &lent(4, 1));
    assert_eq!((r.closed, r.close_deferred), (1, 1), "{r:?}");
    {
        let m = f.m.borrow();
        let (s, _) = m.status(T0 + 2 * MS).unwrap();
        assert_eq!(s.state, interval_state::CLOSED_WITH_GAPS);
        assert!(s.reasons.contains(&close_reason::PRODUCER_SILENT));
    }
    steps.push(snap(&f, "closed_with_gaps producer-silent"));
    // the test clock again: development_clock closures past the production run, the cursor unmoved
    set_time(&f, late + 2 * MS, TimeQuality::TestClock, true);
    assert!(run(&f, &mut i, &lent(5, 16)).closed >= 1);
    {
        let m = f.m.borrow();
        assert!(m.status(T0 + 3 * MS).unwrap().0.development_clock);
        assert_eq!(m.closer().map(|(c, _)| c), Some(T0 + 3 * MS));
    }
    steps.push(snap(&f, "development_clock past production closes"));
    // production re-entry: re-closed in order, the cursor moves past them
    qualified(&f, late + 2 * MS);
    assert!(run(&f, &mut i, &lent(6, 16)).closed >= 1);
    assert!(f.m.borrow().closer().unwrap().0 > T0 + 3 * MS);
    steps.push(snap(&f, "production re-close"));
    (steps, TA, NA)
}

/// Every LevelCarry with its principal (`None`: the anonymous carry): (bucket, principal, meter) -> body.
type CarriesByPrincipal = BTreeMap<([u8; 16], Option<[u8; 16]>, u16), LevelCarry>;

fn carries_by_principal(m: &Model) -> CarriesByPrincipal {
    m.family(0x18)
        .into_iter()
        .map(|(k, (b, _))| {
            let (_, mut r) = read_header(k).unwrap();
            assert_eq!(r.id().unwrap(), NA);
            let bucket = r.id().unwrap();
            let principal = r.id_or_zero().unwrap();
            let meter = r.u16().unwrap();
            (
                (bucket, principal, meter),
                records::decode_level_carry(b).unwrap(),
            )
        })
        .collect()
}

/// (S4.20 P5a, XO G2; SEAM-25 §3.12.3, INV-BIL-39) The closer folds a level correction into the carry: with a stored
/// correction of B's `storage.logical_retained` linked to the closed T0 (δ = +40, index seq 1, the sequence at 1), the
/// close of T0 + 1 min carries it into B's anonymous carry (level 40) and records `corrections_seq` 1 on every carry it
/// writes; the correction enters the closing level, not this interval's integral (100 × 60 s). The next close
/// integrates it as part of the opening level ((100 + 40) × 60 s) and folds nothing again (still 40).
#[test]
fn s420p5a_the_closer_folds_a_level_correction_into_the_carry_once() {
    use nv_stx_billing::records::{
        BILLING_SYSTEM_KIND_CORRECTION_INDEX, BILLING_SYSTEM_KIND_INVOICE_NUMBER, BillingSystem,
        CorrectionIndexEntry, correction_index_key, correction_sequence_key, encode_billing_system,
    };
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut()
        .push(NA, 1, lifecycle_at(BUCKET, 100, T0 + 1_000));
    let mut i = intake();
    qualified(&f, barrier(T0));
    assert_eq!(run(&f, &mut i, &lent(1, 16)).closed, 1);
    {
        // an accepted correction (route side, not this harness): its index row and the sequence it moved
        let mut m = f.m.borrow_mut();
        let system = |body_key: &[u8], kind: u8| {
            let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
            k.u8(kind).esc(body_key);
            k.finish().unwrap()
        };
        let ix = encode_billing_system(&BillingSystem {
            kind: BILLING_SYSTEM_KIND_CORRECTION_INDEX,
            key: correction_index_key(&TA, &NA, 1),
            last_number: 1,
            tenant_id: TA.to_vec(),
            correction: Some(CorrectionIndexEntry {
                interval_start_ms: u64::try_from(T0).unwrap(),
                correction_id: vec![0x0C; 16],
                meter_ordinal: STORAGE,
                bucket_id: BUCKET.to_vec(),
                level_delta: 40,
            }),
        })
        .unwrap();
        let sq = encode_billing_system(&BillingSystem {
            kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
            key: correction_sequence_key(&TA, &NA),
            last_number: 1,
            tenant_id: TA.to_vec(),
            correction: None,
        })
        .unwrap();
        m.revision += 1;
        let rev = m.revision;
        m.rows
            .insert(system(&correction_index_key(&TA, &NA, 1), 2), (ix, rev));
        m.rows
            .insert(system(&correction_sequence_key(&TA, &NA), 1), (sq, rev));
    }
    qualified(&f, barrier(T0 + MS));
    assert_eq!(run(&f, &mut i, &lent(2, 16)).closed, 1);
    {
        let m = f.m.borrow();
        let c = carries_by_principal(&m);
        let owner = &c[&(BUCKET, Some(OWNER), 1)];
        let anon = &c[&(BUCKET, None, 1)];
        assert_eq!((owner.level, owner.corrections_seq), (100, 1));
        assert_eq!((anon.level, anon.corrections_seq), (40, 1), "folded once");
        assert_eq!(
            anon.through_interval_start_ms,
            u64::try_from(T0 + MS).unwrap()
        );
        assert_eq!(
            m.usage_at(T0 + MS, STORAGE),
            100 * 60_000,
            "the fold enters the closing level, not this integral"
        );
    }
    qualified(&f, barrier(T0 + 2 * MS));
    assert_eq!(run(&f, &mut i, &lent(3, 16)).closed, 1);
    let m = f.m.borrow();
    assert_eq!(m.usage_at(T0 + 2 * MS, STORAGE), (100 + 40) * 60_000);
    let c = carries_by_principal(&m);
    assert_eq!(c[&(BUCKET, None, 1)].level, 40, "not folded twice");
    assert!(c.values().all(|x| x.corrections_seq == 1));
}

/// (S4.20 P5a c4) The whole BillingSystem key of `body_key` of `kind` (system header).
fn system_key(body_key: &[u8], kind: u8) -> Vec<u8> {
    let mut k = KeyBuf::administrative(AdminScope::System, 0x1F).unwrap();
    k.u8(kind).esc(body_key);
    k.finish().unwrap()
}

/// (S4.20 P5a c4) Stores `(TA, NA)`'s correction sequence at `n` (the counter alone: the corrections it counts are the
/// tick's counter-only ones, which have no index row).
fn put_sequence(f: &Fake, n: u64) {
    use nv_stx_billing::records::{
        BILLING_SYSTEM_KIND_INVOICE_NUMBER, BillingSystem, correction_sequence_key,
        encode_billing_system,
    };
    let sq = encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_INVOICE_NUMBER,
        key: correction_sequence_key(&TA, &NA),
        last_number: n,
        tenant_id: TA.to_vec(),
        correction: None,
    })
    .unwrap();
    let mut m = f.m.borrow_mut();
    m.revision += 1;
    let rev = m.revision;
    m.rows
        .insert(system_key(&correction_sequence_key(&TA, &NA), 1), (sq, rev));
}

/// (S4.20 P5a c4) Stores a level correction's index row of `(TA, NA)` at `seq`: B's `storage.logical_retained`, δ +1,
/// linked to the interval before T0.
fn put_level_index(f: &Fake, seq: u64) {
    use nv_stx_billing::records::{
        BILLING_SYSTEM_KIND_CORRECTION_INDEX, BillingSystem, CorrectionIndexEntry,
        correction_index_key, encode_billing_system,
    };
    let mut id = [0x0C; 16];
    id[8..].copy_from_slice(&seq.to_be_bytes());
    let ix = encode_billing_system(&BillingSystem {
        kind: BILLING_SYSTEM_KIND_CORRECTION_INDEX,
        key: correction_index_key(&TA, &NA, seq),
        last_number: seq,
        tenant_id: TA.to_vec(),
        correction: Some(CorrectionIndexEntry {
            interval_start_ms: u64::try_from(T0 - MS).unwrap(),
            correction_id: id.to_vec(),
            meter_ordinal: STORAGE,
            bucket_id: BUCKET.to_vec(),
            level_delta: 1,
        }),
    })
    .unwrap();
    let mut m = f.m.borrow_mut();
    m.revision += 1;
    let rev = m.revision;
    m.rows.insert(
        system_key(&correction_index_key(&TA, &NA, seq), 2),
        (ix, rev),
    );
}

/// (S4.20 P5a c4, review MED-1; SEAM-25 INV-BIL-33, INV-BIL-39) ALLOW: a namespace with no LevelCarry whose sequence
/// stands at 20,000 counter-only tick corrections (the sequence alone, no index row: they have none) still closes: the
/// first close (no carry, so the fold's bound is 0) folds nothing and records `corrections_seq` 20,000 on every carry
/// it writes; with 20,000 more landing while it waits (the sequence at 40,000, past the carries' 20,000 by more than
/// 16,384), the next interval closes too and records 40,000. Before c4 the bound counted the sequence, so both stayed
/// Closing forever.
#[test]
fn s420p5a_c4_allow_counter_only_corrections_past_the_bound_never_strand_the_closer() {
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut()
        .push(NA, 1, lifecycle_at(BUCKET, 100, T0 + 1_000));
    put_sequence(&f, 20_000);
    assert!(f.m.borrow().family(0x18).is_empty(), "no LevelCarry yet");
    let mut i = intake();
    qualified(&f, barrier(T0));
    let r = run(&f, &mut i, &lent(1, 16));
    assert_eq!((r.closed, r.close_deferred, r.stopped), (1, 0, 0), "{r:?}");
    {
        let m = f.m.borrow();
        assert_eq!(m.state(T0), Some(interval_state::CLOSED_WITH_GAPS));
        let c = carries_by_principal(&m);
        assert!(!c.is_empty());
        assert!(c.values().all(|x| x.corrections_seq == 20_000));
        assert_eq!(c[&(BUCKET, Some(OWNER), 1)].level, 100, "nothing folded");
    }
    put_sequence(&f, 40_000);
    qualified(&f, barrier(T0 + MS));
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.closed, r.close_deferred, r.stopped), (1, 0, 0), "{r:?}");
    let m = f.m.borrow();
    assert_eq!(m.state(T0 + MS), Some(interval_state::CLOSED_WITH_GAPS));
    let c = carries_by_principal(&m);
    assert!(c.values().all(|x| x.corrections_seq == 40_000));
    assert_eq!(c[&(BUCKET, Some(OWNER), 1)].level, 100);
}

/// (S4.20 P5a c4; SEAM-25 INV-BIL-39) DENY: the fail-closed bound still holds for LEVEL corrections: 16,385 unfolded
/// level index rows (seqs 1..=16,385, the sequence at 16,385) defer the close (it stays Closing, one WARN), never a fold
/// of part of them. ALLOW: at exactly the bound (seq 16,385's row absent, the index sparse) the interval closes and
/// folds all 16,384 (B's anonymous carry at 16,384).
#[test]
fn s420p5a_c4_deny_more_unfolded_level_corrections_than_the_bound_defers_the_close() {
    assert_eq!(
        crate::billing::reconcile_route::MAX_UNFOLDED_CORRECTIONS,
        16_384
    );
    let f = fake_with(&[(TA, NA)]);
    f.m.borrow_mut()
        .push(NA, 1, lifecycle_at(BUCKET, 100, T0 + 1_000));
    for seq in 1..=16_385 {
        put_level_index(&f, seq);
    }
    put_sequence(&f, 16_385);
    let mut i = intake();
    qualified(&f, barrier(T0));
    let (r, log) = crate::provider::tests::captured(|| run(&f, &mut i, &lent(1, 16)));
    assert_eq!((r.closed, r.close_deferred), (0, 1), "{r:?}");
    assert_ne!(
        f.m.borrow().state(T0),
        Some(interval_state::CLOSED_WITH_GAPS)
    );
    assert!(f.m.borrow().family(0x18).is_empty(), "no carry written");
    assert_eq!(
        log.lines()
            .filter(|l| l.contains("more unfolded level corrections than one close reads"))
            .count(),
        1,
        "{log}"
    );
    f.m.borrow_mut()
        .rows
        .remove(&system_key(
            &nv_stx_billing::records::correction_index_key(&TA, &NA, 16_385),
            2,
        ))
        .unwrap();
    let r = run(&f, &mut i, &lent(2, 16));
    assert_eq!((r.closed, r.close_deferred), (1, 0), "{r:?}");
    let c = carries_by_principal(&f.m.borrow());
    assert_eq!(c[&(BUCKET, None, 1)].level, 16_384, "all of them folded");
    assert!(c.values().all(|x| x.corrections_seq == 16_385));
}
