//! S4.3 C2: the publication guard of SEAM-03 ruling R-S43C1-c ([`crate::pipeline::lease_guard`]) on the PUT
//! publication, over the metadata double. The boot clock is a double that answers its readings in order, so the
//! check before any transaction, the check inside the transaction and the commit bound D are each driven on their own.

use std::collections::VecDeque;

use nv_stx_errors::map::s3::{S3Resource, to_s3};
use nv_stx_locks::time::MonotonicClock;

use super::*;
use crate::pipeline::lease_guard::PublicationTiming;

/// R-S43C1-c's numbers, as storage passes them (`retire::PUBLISH_GRACE_MS`, `retire::PUBLICATION_COMMIT_MAX_MS`).
pub(crate) const TIMING: PublicationTiming = PublicationTiming {
    grace_ms: 3_600_000,
    commit_max_ms: 30_000,
};
/// The records' oldest lease deadline (`CLOCK_BOOTTIME` ns).
pub(crate) const DEADLINE: u64 = 5_000_000_000_000;
/// G and D in ns.
pub(crate) const G_NS: u64 = 3_600_000 * 1_000_000;
const D_NS: u64 = 30_000 * 1_000_000;

/// A `CLOCK_BOOTTIME` double: its readings in order, the last one repeated; [`StepClock::set`] replaces them.
pub(crate) struct StepClock(Mutex<VecDeque<u64>>);

impl StepClock {
    pub(crate) fn at(ns: u64) -> Self {
        Self::steps(&[ns])
    }
    pub(crate) fn steps(readings: &[u64]) -> Self {
        Self(Mutex::new(readings.iter().copied().collect()))
    }
    pub(crate) fn set(&self, ns: u64) {
        *self.0.lock().unwrap() = VecDeque::from([ns]);
    }
}

impl MonotonicClock for StepClock {
    fn boottime_ns(&self) -> u64 {
        let mut q = self.0.lock().unwrap();
        if q.len() > 1 {
            q.pop_front().unwrap()
        } else {
            q[0]
        }
    }
}

fn guarded<'a>(
    c: &'a Case,
    ctx: &'a RequestContext,
    clock: &'a StepClock,
    answered: bool,
) -> PublishRequest<'a> {
    PublishRequest {
        lease_guard: Some(LeaseGuard::new(DEADLINE, TIMING, clock)),
        answered,
        ..c.req(ctx)
    }
}

fn version_row(md: &Mem, ctx: &RequestContext, c: &Case) -> bool {
    read::<ObjectVersion>(
        md,
        ctx,
        &ObjectVersionKey {
            bucket: c.put.bucket,
            key: c.put.key.clone(),
            generation: c.put.generation,
        },
    )
    .is_some()
}

/// DENY (R-S43C1-c): a PUT whose oldest record's DEK lease deadline + G has passed is refused with the retryable
/// `IO_ADMISSION_REJECTED`, which renders as S3 `503 SlowDown` (SEAM-20's own S3 map, the independent oracle), effect
/// none. Late from the start, nothing at all is opened or written; late only by the in-transaction check (the check
/// before any transaction passed), the transaction is rolled back: no commit, marker, version, head or directory row.
#[test]
fn s43c2_deny_a_put_past_its_lease_deadline_plus_g_is_refused_503_and_publishes_nothing() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[10, 20]);
    let late = DEADLINE + G_NS + 1;
    // late before any transaction
    let md = Mem::default();
    let clock = StepClock::at(late);
    let e = block_on(publish_paced(
        &md,
        &guarded(&c, &ctx, &clock, false),
        &TestPacer::new(),
    ))
    .unwrap_err();
    assert_eq!(e.code(), io::IO_ADMISSION_REJECTED);
    assert_eq!(e.effect(), nv_stx_errors::Effect::None);
    let s3 = to_s3(&e, S3Resource::Object);
    assert_eq!((s3.code, s3.http), ("SlowDown", 503));
    assert_eq!(counts(&md), (0, 0, 0, 0), "nothing opened or written");
    // late at the in-transaction check, just before the commit
    let md = Mem::default();
    let clock = StepClock::steps(&[DEADLINE, late]);
    let e = block_on(publish_paced(
        &md,
        &guarded(&c, &ctx, &clock, false),
        &TestPacer::new(),
    ))
    .unwrap_err();
    assert_eq!(e.code(), io::IO_ADMISSION_REJECTED);
    assert_eq!(
        counts(&md),
        (1, 0, 0, 0),
        "one transaction, rolled back: no commit, marker or row"
    );
    assert!(!version_row(&md, &ctx, &c));
    assert!(read::<RecordDirectoryEntry>(&md, &ctx, &c.dir_key(c.receipts[0].record_id)).is_none());
}

/// ALLOW: the same PUT inside G (at `deadline + G` exactly, and well before it) publishes its version.
#[test]
fn s43c2_allow_a_put_inside_g_publishes() {
    let ctx = context();
    for now in [DEADLINE + G_NS, DEADLINE - 1] {
        let md = Mem::default();
        let c = Case::new(0x11, 0x61, &[10, 20]);
        let clock = StepClock::at(now);
        let out = block_on(publish_paced(
            &md,
            &guarded(&c, &ctx, &clock, false),
            &TestPacer::new(),
        ))
        .unwrap();
        assert_eq!(out.commit_id, c.commit, "{now}");
        assert_eq!(counts(&md).1, 1, "{now}");
        assert!(version_row(&md, &ctx, &c), "{now}");
    }
}

/// DENY (the guard must not refuse it): an acknowledged one-sync publication (answered before it: a background
/// publication, its retry, or its replay at a start) whose lease deadline + G passed long ago still publishes.
#[test]
fn s43c2_an_acknowledged_publication_past_its_lease_deadline_plus_g_still_publishes() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10]);
    let clock = StepClock::at(DEADLINE + 10 * G_NS);
    let out = block_on(publish_paced(
        &md,
        &guarded(&c, &ctx, &clock, true),
        &TestPacer::new(),
    ))
    .unwrap();
    assert_eq!(out.commit_id, c.commit);
    assert!(version_row(&md, &ctx, &c));
}

/// DENY (the bound D): with D spent between the in-transaction check and the commit, the commit never runs: refused,
/// rolled back, nothing committed. ALLOW: one ns of D left still commits.
#[test]
fn s43c2_deny_no_time_left_of_d_after_the_check_commits_nothing() {
    let ctx = context();
    let c = Case::new(0x11, 0x61, &[10]);
    // readings: the check before any transaction, the check in it, then the commit bound's
    let md = Mem::default();
    let clock = StepClock::steps(&[DEADLINE, DEADLINE, DEADLINE + D_NS]);
    let e = block_on(publish_paced(
        &md,
        &guarded(&c, &ctx, &clock, false),
        &TestPacer::new(),
    ))
    .unwrap_err();
    assert_eq!(e.code(), io::IO_ADMISSION_REJECTED);
    assert_eq!(counts(&md), (1, 0, 0, 0));
    let md = Mem::default();
    let clock = StepClock::steps(&[DEADLINE, DEADLINE, DEADLINE + D_NS - 1]);
    block_on(publish_paced(
        &md,
        &guarded(&c, &ctx, &clock, false),
        &TestPacer::new(),
    ))
    .unwrap();
    assert_eq!(counts(&md).1, 1);
}

/// A guarded member never shares a group transaction (its guard is checked in its own, `publish_scoped`): it is given
/// back before any transaction; an answered one may group.
#[test]
fn s43c2_a_guarded_member_is_given_back_from_a_group() {
    let ctx = context();
    let md = Mem::default();
    let c = Case::new(0x11, 0x61, &[10]);
    let clock = StepClock::at(DEADLINE);
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let out = block_on(publish_group_paced(
        &md,
        &scope,
        &[guarded(&c, &ctx, &clock, false)],
        &TestPacer::new(),
        Metering::Disabled,
    ));
    assert!(matches!(out, GroupOutcome::Member(0, _)), "{out:?}");
    assert_eq!(counts(&md), (0, 0, 0, 0));
    let out = block_on(publish_group_paced(
        &md,
        &scope,
        &[guarded(&c, &ctx, &clock, true)],
        &TestPacer::new(),
        Metering::Disabled,
    ));
    assert!(matches!(out, GroupOutcome::Committed(_)), "{out:?}");
}
