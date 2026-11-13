//! The job steps over the audit sealer's in-memory metadata double (test-only, never integration evidence; the
//! real-TiKV half is the bed). Each test drives its own clock, so the lease arithmetic is exact.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::sync::atomic::{AtomicU64, Ordering};

use nv_stx_metadata::authority::JobQueueIndexKey;

use super::*;
use crate::exec::audit_sealer::run_tests::{Mem, block_on, bucket, ctx, scope};

const A: [u8; 16] = [0xA1; 16];
const B: [u8; 16] = [0xB2; 16];

/// A job input with a key of its own (each call a new version's delivery).
fn input() -> JobInput {
    static N: AtomicU64 = AtomicU64::new(1);
    let mut idempotency = [0x1D; 32];
    idempotency[..8].copy_from_slice(&N.fetch_add(1, Ordering::SeqCst).to_be_bytes());
    JobInput {
        binding: None,
        hook: "object.committed",
        partition: 9,
        order: 3,
        commit_id: Some([0x21; 16]),
        idempotency,
    }
}

/// The key of the event of source generation `[src; 16]` (revision 0, action `object.committed`) under binding
/// `[0xBD; 16]` at `generation`, in `s`'s namespace: the key slice 4d's rebind derives for it.
fn rk_src(s: &MetadataScope, src: u8, generation: u64) -> [u8; 32] {
    idempotency_key(
        s.namespace_id().expect("a namespace scope").as_bytes(),
        Some((&[0xBD; 16], generation)),
        Some(&[src; 16]),
        0,
        "object.committed",
    )
    .expect("a short action")
}

fn rk(s: &MetadataScope, generation: u64) -> [u8; 32] {
    rk_src(s, 0x03, generation)
}

fn job(mem: &Mem, s: &MetadataScope, j: JobId) -> Job {
    mem.get::<Job>(s, &JobKey { job: j }).expect("the job row")
}

fn entry(
    mem: &Mem,
    s: &MetadataScope,
    state: JobState,
    due_ms: u64,
    j: JobId,
) -> Option<JobQueueEntry> {
    mem.get::<JobQueueEntry>(
        s,
        &JobQueueIndexKey {
            state: state.code(),
            due_ns: due_ms * 1_000_000,
            job: j,
        },
    )
}

fn fenced_code(r: Result<impl core::fmt::Debug, NvStxError>) {
    assert_eq!(r.map(|_| ()).unwrap_err().code(), md::MD_LEASE_FENCED);
}

/// ALLOW: a job is enqueued `queued`, claimed (`leased`, fence 1, attempt 1), heartbeated (`running`, lease renewed),
/// checkpointed and finished `succeeded`; its queue entry follows each state and leaves the queue at the end.
#[test]
fn a_job_is_claimed_heartbeated_checkpointed_and_finished_under_its_lease() {
    static NOW: AtomicU64 = AtomicU64::new(1_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let j = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let q = job(&mem, &s, j);
    assert_eq!(q.job_state(), Some(JobState::Queued));
    assert_eq!((q.fence, q.attempts, q.input_order), (0, 0, 3));
    assert!(entry(&mem, &s, JobState::Queued, 1_000_000, j).is_some());

    let lease = block_on(jobs.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!((lease.fence, lease.attempt), (1, 1));
    let l = job(&mem, &s, j);
    assert_eq!(l.job_state(), Some(JobState::Leased));
    assert_eq!(l.lease_holder, A.to_vec());
    assert_eq!(l.lease_expires_ms, 1_000_000 + LEASE_MS);
    assert!(entry(&mem, &s, JobState::Queued, 1_000_000, j).is_none());
    assert!(entry(&mem, &s, JobState::Leased, 1_000_000 + LEASE_MS, j).is_some());

    NOW.store(1_010_000, Ordering::SeqCst);
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    let r = job(&mem, &s, j);
    assert_eq!(r.job_state(), Some(JobState::Running));
    assert_eq!(r.lease_expires_ms, 1_010_000 + LEASE_MS);

    block_on(jobs.checkpoint(&mem, &s, bucket(), &lease, b"ack")).unwrap();
    assert_eq!(job(&mem, &s, j).progress, b"ack".to_vec());
    // a checkpoint over 4 KiB is refused
    assert!(block_on(jobs.checkpoint(&mem, &s, bucket(), &lease, &[0; 4097])).is_err());

    let done = block_on(jobs.finish(&mem, &s, bucket(), &lease, Finish::Done)).unwrap();
    assert_eq!(done, JobState::Succeeded);
    assert_eq!(job(&mem, &s, j).job_state(), Some(JobState::Succeeded));
    assert!(entry(&mem, &s, JobState::Running, 1_010_000 + LEASE_MS, j).is_none());
}

/// DENY: a second claimer is refused while the first holder's lease runs (and until the skew allowance after it
/// ends), with nothing written; after that it takes the job over with the next fence, and the first holder's lease is
/// then refused explicitly.
#[test]
fn a_second_claimer_is_refused_while_the_lease_runs_and_takes_over_only_after_it_and_the_skew() {
    static NOW: AtomicU64 = AtomicU64::new(2_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let (a, b) = (Jobs::with_holder(A, now), Jobs::with_holder(B, now));
    let j = block_on(a.enqueue(&mem, &s, bucket(), input())).unwrap();
    let la = block_on(a.claim(&mem, &s, bucket(), j)).unwrap();
    let before = job(&mem, &s, j);
    fenced_code(block_on(b.claim(&mem, &s, bucket(), j)));
    assert_eq!(job(&mem, &s, j), before, "a refused claim writes nothing");
    // the lease ended, but within the skew allowance: still refused
    NOW.store(2_000_000 + LEASE_MS + SKEW_MS - 1, Ordering::SeqCst);
    fenced_code(block_on(b.claim(&mem, &s, bucket(), j)));
    assert_eq!(job(&mem, &s, j), before);
    // after it: B takes over with the next fence and attempt
    NOW.store(2_000_000 + LEASE_MS + SKEW_MS, Ordering::SeqCst);
    let lb = block_on(b.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!((lb.fence, lb.attempt), (2, 2));
    assert_eq!(job(&mem, &s, j).lease_holder, B.to_vec());
    // A's lease is gone: each of its steps is refused, and nothing is written
    let taken = job(&mem, &s, j);
    fenced_code(block_on(a.heartbeat(&mem, &s, bucket(), &la)));
    fenced_code(block_on(a.checkpoint(&mem, &s, bucket(), &la, b"late")));
    fenced_code(block_on(a.finish(&mem, &s, bucket(), &la, Finish::Done)));
    assert_eq!(job(&mem, &s, j), taken);
}

/// DENY: a holder resuming a job after its own lease expired fails explicitly at its first step, with nothing written,
/// and the job is claimable again only after the skew allowance.
#[test]
fn a_resume_after_the_lease_expired_fails_explicitly() {
    static NOW: AtomicU64 = AtomicU64::new(3_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let j = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lease = block_on(jobs.claim(&mem, &s, bucket(), j)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    let held = job(&mem, &s, j);
    NOW.store(3_000_000 + LEASE_MS, Ordering::SeqCst);
    fenced_code(block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)));
    fenced_code(block_on(jobs.checkpoint(&mem, &s, bucket(), &lease, b"x")));
    fenced_code(block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &lease,
        Finish::Done,
    )));
    assert_eq!(
        job(&mem, &s, j),
        held,
        "nothing written after the lease expired"
    );
}

/// Slice 4, ALLOW: a queued job is cancelled with its fence unchanged and leaves the queue; a running one is cancelled
/// with `fence + 1`. DENY: the old holder's checkpoint and finish are refused after the cancel, a cancelled job is not
/// claimable, and a second cancel of a job that ended is refused, each with nothing written.
#[test]
fn a_cancel_is_durable_fences_the_holder_and_refuses_an_ended_job() {
    static NOW: AtomicU64 = AtomicU64::new(9_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    // a queued job
    let q = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    block_on(jobs.cancel(&mem, &s, bucket(), q)).unwrap();
    let jq = job(&mem, &s, q);
    assert_eq!(jq.job_state(), Some(JobState::Cancelled));
    assert_eq!(jq.fence, 0);
    assert_eq!(
        entry(&mem, &s, JobState::Queued, now(), q),
        None,
        "off the queue"
    );
    fenced_code(block_on(jobs.claim(&mem, &s, bucket(), q)));
    fenced_code(block_on(jobs.cancel(&mem, &s, bucket(), q)));
    assert_eq!(job(&mem, &s, q), jq, "refused steps write nothing");
    // a running job
    let r = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lease = block_on(jobs.claim(&mem, &s, bucket(), r)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    block_on(Jobs::with_holder(B, now).cancel(&mem, &s, bucket(), r)).unwrap();
    let jr = job(&mem, &s, r);
    assert_eq!(jr.job_state(), Some(JobState::Cancelled));
    assert_eq!(jr.fence, 2);
    fenced_code(block_on(jobs.checkpoint(
        &mem,
        &s,
        bucket(),
        &lease,
        b"late",
    )));
    fenced_code(block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &lease,
        Finish::Done,
    )));
    assert_eq!(job(&mem, &s, r), jr);
}

/// S3.4 slice 4 (CT-EXT-34): a job on a binding records its `(id, generation)`, and a lease carries the generation.
/// ALLOW: a binding bump while the job runs rebinds it, queued and claimable at once, and a fresh claimer serves it
/// under the new generation to `succeeded`. DENY: the old generation's worker is fenced from the coordinator's record,
/// so its heartbeat and its late `finish` are refused with nothing written, and a stale, equal, foreign or unbound
/// rebind is refused too.
#[test]
fn a_binding_bump_while_the_job_runs_refuses_the_old_worker_s_late_finish() {
    static NOW: AtomicU64 = AtomicU64::new(12_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    const BD: [u8; 16] = [0xBD; 16];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let old = Jobs::with_holder(A, now);
    let bound = JobInput {
        binding: Some((BD, 4)),
        idempotency: rk(&s, 4),
        ..input()
    };
    let j = block_on(old.enqueue(&mem, &s, bucket(), bound)).unwrap();
    let q = job(&mem, &s, j);
    assert_eq!(
        (q.binding_id.as_slice(), q.binding_generation),
        (&BD[..], 4)
    );
    let lease = block_on(old.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!(lease.binding_generation, 4);
    block_on(old.heartbeat(&mem, &s, bucket(), &lease)).unwrap();

    // DENY: a rebind to a generation not later than the job's, or for another binding, writes nothing
    let before = job(&mem, &s, j);
    fenced_code(block_on(old.rebind(
        &mem,
        &s,
        bucket(),
        j,
        &BD,
        4,
        Some(&[0x03; 16]),
        0,
    )));
    fenced_code(block_on(old.rebind(
        &mem,
        &s,
        bucket(),
        j,
        &BD,
        3,
        Some(&[0x03; 16]),
        0,
    )));
    fenced_code(block_on(old.rebind(
        &mem,
        &s,
        bucket(),
        j,
        &[0xEE; 16],
        9,
        Some(&[0x03; 16]),
        0,
    )));
    assert_eq!(job(&mem, &s, j), before, "refused rebinds write nothing");

    // the binding moves to generation 5 while the old worker still runs
    block_on(Jobs::with_holder(B, now).rebind(&mem, &s, bucket(), j, &BD, 5, Some(&[0x03; 16]), 0))
        .unwrap();
    let r = job(&mem, &s, j);
    assert_eq!(r.job_state(), Some(JobState::Queued));
    assert_eq!((r.binding_generation, r.fence), (5, 2));
    assert!(
        entry(&mem, &s, JobState::Queued, now(), j).is_some(),
        "claimable at once"
    );

    // DENY: the old generation's worker never saw the bump; its steps are refused from the record alone
    fenced_code(block_on(old.heartbeat(&mem, &s, bucket(), &lease)));
    fenced_code(block_on(old.finish(
        &mem,
        &s,
        bucket(),
        &lease,
        Finish::Done,
    )));
    assert_eq!(job(&mem, &s, j), r, "the late finish wrote nothing");

    // ALLOW: a fresh worker of generation 5 claims and finishes the job
    let fresh = Jobs::with_holder(B, now);
    let l5 = block_on(fresh.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!((l5.binding_generation, l5.fence), (5, 3));
    block_on(fresh.heartbeat(&mem, &s, bucket(), &l5)).unwrap();
    block_on(fresh.finish(&mem, &s, bucket(), &l5, Finish::Done)).unwrap();
    assert_eq!(job(&mem, &s, j).job_state(), Some(JobState::Succeeded));
    // DENY: an ended job is never rebound
    fenced_code(block_on(fresh.rebind(
        &mem,
        &s,
        bucket(),
        j,
        &BD,
        6,
        Some(&[0x03; 16]),
        0,
    )));

    // DENY: a job with no binding (the dev feeds today) is never rebound
    let u = block_on(old.enqueue(&mem, &s, bucket(), input())).unwrap();
    assert_eq!(job(&mem, &s, u).binding_generation, 0);
    fenced_code(block_on(old.rebind(
        &mem,
        &s,
        bucket(),
        u,
        &BD,
        1,
        Some(&[0x03; 16]),
        0,
    )));
}

/// Slice 5 (XO Q3, owed since slice 1): DENY a hostile heartbeat flood. A worker heartbeating a running job in a tight
/// loop gets answers from reads of the durable record: the coordinator writes the job at most once per `RENEW_MIN_MS`,
/// and a worker whose lease moved on is still refused inside that window. ALLOW: the worker's 15 s cadence renews
/// the lease every time.
#[test]
fn a_heartbeat_flood_writes_the_job_at_most_once_per_renew_interval() {
    static NOW: AtomicU64 = AtomicU64::new(13_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let w = Jobs::with_holder(A, now);
    let j = block_on(w.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lease = block_on(w.claim(&mem, &s, bucket(), j)).unwrap();
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap(); // leased -> running: written
    assert_eq!(job(&mem, &s, j).job_state(), Some(JobState::Running));
    let renewed = job(&mem, &s, j);
    let _ = (mem.counts(), mem.locked_rollbacks());

    // DENY: 10,000 heartbeats inside one interval write nothing
    for _ in 0..10_000 {
        block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    }
    NOW.fetch_add(RENEW_MIN_MS - 1, Ordering::SeqCst);
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    let (_, commits, _) = mem.counts();
    assert_eq!(
        commits, 0,
        "a flood inside the renew interval commits nothing"
    );
    assert_eq!(job(&mem, &s, j), renewed, "and the record is unchanged");
    assert_eq!(mem.locked_rollbacks(), 0, "and takes no lock");

    // ALLOW: the next heartbeat after the interval renews, once; the worker's 15 s cadence renews every time
    NOW.fetch_add(1, Ordering::SeqCst);
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    assert_eq!(mem.counts().1, 1, "one write per interval");
    assert_eq!(job(&mem, &s, j).lease_expires_ms, now() + LEASE_MS);
    for _ in 0..3 {
        NOW.fetch_add(15_000, Ordering::SeqCst);
        block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
        assert_eq!(job(&mem, &s, j).lease_expires_ms, now() + LEASE_MS);
    }
    assert_eq!(mem.counts().1, 3);

    // DENY: inside the read-only window (the job running, just renewed), a lease the record does not name is refused
    // by the read check, with nothing written: another fence, another holder
    let forged = Lease {
        fence: lease.fence + 7,
        ..lease
    };
    fenced_code(block_on(w.heartbeat(&mem, &s, bucket(), &forged)));
    fenced_code(block_on(Jobs::with_holder(B, now).heartbeat(
        &mem,
        &s,
        bucket(),
        &lease,
    )));
    assert_eq!(mem.counts().1, 0, "refused on the read, nothing committed");
    // and once the job is cancelled (fenced), the worker's own lease is refused too
    block_on(Jobs::with_holder(B, now).cancel(&mem, &s, bucket(), j)).unwrap();
    fenced_code(block_on(w.heartbeat(&mem, &s, bucket(), &lease)));
}

/// Slice 5b (5a's review M1): DENY a hostile checkpoint flood. A lease's checkpoint is written at most once per
/// `CHECKPOINT_MIN_MS`; a sooner one is refused `ADM_RATE_LIMITED` with nothing written (never answered as written),
/// and a worker whose lease moved on is refused as fenced first, from the record. ALLOW: the next checkpoint after the
/// interval is written, and a new lease is not held back by the old lease's last write.
#[test]
fn a_checkpoint_flood_writes_the_job_at_most_once_per_interval() {
    static NOW: AtomicU64 = AtomicU64::new(14_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    fn rate_limited(r: Result<(), NvStxError>) {
        assert_eq!(r.unwrap_err().code(), adm::ADM_RATE_LIMITED);
    }
    const BD: [u8; 16] = [0xBD; 16];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let w = Jobs::with_holder(A, now);
    let bound = JobInput {
        binding: Some((BD, 1)),
        idempotency: rk(&s, 1),
        ..input()
    };
    let j = block_on(w.enqueue(&mem, &s, bucket(), bound)).unwrap();
    let lease = block_on(w.claim(&mem, &s, bucket(), j)).unwrap();
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    let _ = (mem.counts(), mem.locked_rollbacks());

    // DENY: 10,000 distinct checkpoints inside one interval: the first is written, every other one refused
    block_on(w.worker_checkpoint(&mem, &s, bucket(), &lease, b"p0")).unwrap();
    for i in 1..10_000u32 {
        rate_limited(block_on(w.worker_checkpoint(
            &mem,
            &s,
            bucket(),
            &lease,
            &i.to_be_bytes(),
        )));
    }
    NOW.fetch_add(CHECKPOINT_MIN_MS - 1, Ordering::SeqCst);
    rate_limited(block_on(w.worker_checkpoint(
        &mem,
        &s,
        bucket(),
        &lease,
        b"late",
    )));
    assert_eq!(mem.counts().1, 1, "one commit for the flood");
    assert_eq!(mem.locked_rollbacks(), 0, "the refusals take no lock");
    assert_eq!(
        job(&mem, &s, j).progress,
        b"p0",
        "the stored checkpoint is the one answered as written"
    );

    // ALLOW: after the interval the next checkpoint is written
    NOW.fetch_add(1, Ordering::SeqCst);
    block_on(w.worker_checkpoint(&mem, &s, bucket(), &lease, b"p1")).unwrap();
    assert_eq!(job(&mem, &s, j).progress, b"p1");
    assert_eq!(mem.counts().1, 1);
    // ALLOW: the coordinator's own checkpoint (the feed records the observer's answer) right after a worker's is
    // written: only the worker's host method is counted
    block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"ack")).unwrap();
    assert_eq!(job(&mem, &s, j).progress, b"ack");
    assert_eq!(mem.counts().1, 1);

    // DENY: inside the interval, a worker whose lease moved on is refused as fenced (from the record), not rate limited
    let forged = Lease {
        fence: lease.fence + 7,
        ..lease
    };
    fenced_code(block_on(w.worker_checkpoint(
        &mem,
        &s,
        bucket(),
        &forged,
        b"x",
    )));
    assert_eq!(
        (mem.counts().1, mem.locked_rollbacks()),
        (0, 0),
        "refused on the read"
    );

    // ALLOW: inside p1's interval the job is rebound and re-claimed by the same coordinator (a new fence, the same
    // instant): the new lease checkpoints at once, since the counter is per lease, not per job; the old one is fenced
    rate_limited(block_on(w.worker_checkpoint(
        &mem,
        &s,
        bucket(),
        &lease,
        b"p2",
    )));
    block_on(w.rebind(&mem, &s, bucket(), j, &BD, 2, Some(&[0x03; 16]), 0)).unwrap();
    let l2 = block_on(w.claim(&mem, &s, bucket(), j)).unwrap();
    assert_ne!(l2.fence, lease.fence);
    block_on(w.heartbeat(&mem, &s, bucket(), &l2)).unwrap();
    block_on(w.worker_checkpoint(&mem, &s, bucket(), &l2, b"q0")).unwrap();
    rate_limited(block_on(w.worker_checkpoint(
        &mem,
        &s,
        bucket(),
        &l2,
        b"q1",
    )));
    fenced_code(block_on(w.worker_checkpoint(
        &mem,
        &s,
        bucket(),
        &lease,
        b"stale",
    )));
    assert_eq!(job(&mem, &s, j).progress, b"q0");
}

/// Slice 4c (slice 4's review M1): ALLOW a re-drive of the event after a rebind, under the new generation's key and
/// under the old one's, resolves to the rebound job with nothing written (one job, never two). DENY: a rebind whose new
/// key another job already holds is refused with nothing written.
#[test]
fn a_re_drive_after_a_rebind_resolves_to_the_rebound_job() {
    static NOW: AtomicU64 = AtomicU64::new(15_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    const BD: [u8; 16] = [0xBD; 16];
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let w = Jobs::with_holder(A, now);
    let under = |g: u64, key: [u8; 32]| JobInput {
        binding: Some((BD, g)),
        idempotency: key,
        ..input()
    };
    let j = block_on(w.enqueue(&mem, &s, bucket(), under(1, rk(&s, 1)))).unwrap();
    let lease = block_on(w.claim(&mem, &s, bucket(), j)).unwrap();
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    block_on(w.rebind(&mem, &s, bucket(), j, &BD, 2, Some(&[0x03; 16]), 0)).unwrap();
    let r = job(&mem, &s, j);
    assert_eq!(
        (r.binding_generation, r.idempotency_key.as_slice()),
        (2, &rk(&s, 2)[..])
    );

    // ALLOW: the re-drive under generation 2, and a late one under generation 1, both resolve to the rebound job
    let _ = mem.counts();
    assert_eq!(
        block_on(w.enqueue(&mem, &s, bucket(), under(2, rk(&s, 2)))).unwrap(),
        j
    );
    assert_eq!(
        block_on(w.enqueue(&mem, &s, bucket(), under(1, rk(&s, 1)))).unwrap(),
        j
    );
    assert_eq!(mem.counts().1, 0, "the re-drives write nothing");
    assert_eq!(mem.rows_of::<Job>().len(), 1, "one job, never two");

    // DENY: job x (source 0x04) cannot be rebound to generation 3 while job y already holds x's generation-3 key
    let x = block_on(w.enqueue(&mem, &s, bucket(), under(1, rk_src(&s, 0x04, 1)))).unwrap();
    let y = block_on(w.enqueue(&mem, &s, bucket(), under(3, rk_src(&s, 0x04, 3)))).unwrap();
    assert_ne!(x, y);
    let before = job(&mem, &s, x);
    let _ = mem.counts();
    fenced_code(block_on(w.rebind(
        &mem,
        &s,
        bucket(),
        x,
        &BD,
        3,
        Some(&[0x04; 16]),
        0,
    )));
    assert_eq!(mem.counts().1, 0);
    assert_eq!(job(&mem, &s, x), before, "the refused rebind wrote nothing");

    // DENY (slice 4d): the coordinator derives the key; the caller's inputs must be the job's own. Another event's
    // source generation (j's), another revision, no source generation: each refused, nothing written
    let _ = mem.counts();
    fenced_code(block_on(w.rebind(
        &mem,
        &s,
        bucket(),
        x,
        &BD,
        4,
        Some(&[0x03; 16]),
        0,
    )));
    fenced_code(block_on(w.rebind(
        &mem,
        &s,
        bucket(),
        x,
        &BD,
        4,
        Some(&[0x04; 16]),
        1,
    )));
    fenced_code(block_on(w.rebind(&mem, &s, bucket(), x, &BD, 4, None, 0)));
    assert_eq!(mem.counts().1, 0);
    assert_eq!(job(&mem, &s, x), before);
    // and a job whose stored key is not the derived one is never rebound
    let z = block_on(w.enqueue(
        &mem,
        &s,
        bucket(),
        JobInput {
            binding: Some((BD, 1)),
            ..input()
        },
    ))
    .unwrap();
    fenced_code(block_on(w.rebind(
        &mem,
        &s,
        bucket(),
        z,
        &BD,
        2,
        Some(&[0x03; 16]),
        0,
    )));
    // ALLOW: x's own inputs rebind it to generation 4, whose key is free, and x now holds it
    block_on(w.rebind(&mem, &s, bucket(), x, &BD, 4, Some(&[0x04; 16]), 0)).unwrap();
    assert_eq!(
        job(&mem, &s, x).idempotency_key.as_slice(),
        &rk_src(&s, 0x04, 4)[..]
    );
    assert_eq!(
        block_on(w.enqueue(&mem, &s, bucket(), under(4, rk_src(&s, 0x04, 4)))).unwrap(),
        x
    );
}

/// Slice 4: a refusal for good ends the job `dead-letter` at once with its code as the recorded outcome (never
/// retried, off the queue); a retry past `max_attempts` (5) dead-letters too, keeping the last failure's code. DENY: an
/// outcome that is not a code name is refused before anything is written.
#[test]
fn a_refused_or_exhausted_job_is_dead_lettered_with_its_outcome() {
    static NOW: AtomicU64 = AtomicU64::new(11_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let r = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lease = block_on(jobs.claim(&mem, &s, bucket(), r)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    let before = job(&mem, &s, r);
    assert!(
        block_on(jobs.finish(&mem, &s, bucket(), &lease, Finish::Refused("not a code"))).is_err()
    );
    assert_eq!(job(&mem, &s, r), before);
    let st = block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &lease,
        Finish::Refused("EXT_HOOK_DENIED"),
    ))
    .unwrap();
    assert_eq!(st, JobState::DeadLetter);
    let jr = job(&mem, &s, r);
    assert_eq!((jr.outcome.as_str(), jr.attempts), ("EXT_HOOK_DENIED", 1));
    fenced_code(block_on(jobs.claim(&mem, &s, bucket(), r)));
    // exhausted: five attempts, each retried once due
    let e = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    for attempt in 1..=5u32 {
        let l = block_on(jobs.claim(&mem, &s, bucket(), e)).unwrap();
        assert_eq!(l.attempt, attempt);
        block_on(jobs.heartbeat(&mem, &s, bucket(), &l)).unwrap();
        let st = block_on(jobs.finish(
            &mem,
            &s,
            bucket(),
            &l,
            Finish::Retry("EXT_PROVIDER_UNAVAILABLE"),
        ))
        .unwrap();
        let want = if attempt < 5 {
            JobState::Retryable
        } else {
            JobState::DeadLetter
        };
        assert_eq!(st, want, "attempt {attempt}");
        NOW.store(job(&mem, &s, e).next_due_ms.max(now()), Ordering::SeqCst);
    }
    let je = job(&mem, &s, e);
    assert_eq!(
        (je.outcome.as_str(), je.attempts),
        ("EXT_PROVIDER_UNAVAILABLE", 5)
    );
    fenced_code(block_on(jobs.claim(&mem, &s, bucket(), e)));
}

/// Slice 5: an enqueue with a key a job already holds resolves to that job, whatever its state, with nothing written;
/// a different key is a new job.
#[test]
fn an_enqueue_with_a_held_idempotency_key_resolves_to_its_job() {
    static NOW: AtomicU64 = AtomicU64::new(13_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let i = input();
    let first = block_on(jobs.enqueue(&mem, &s, bucket(), i)).unwrap();
    let lease = block_on(jobs.claim(&mem, &s, bucket(), first)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    block_on(jobs.finish(&mem, &s, bucket(), &lease, Finish::Done)).unwrap();
    let done = job(&mem, &s, first);
    let again = JobInput { order: 9, ..i };
    assert_eq!(
        block_on(jobs.enqueue(&mem, &s, bucket(), again)).unwrap(),
        first
    );
    assert_eq!(job(&mem, &s, first), done, "nothing written");
    assert_eq!(jobs.enqueued.lock().unwrap().len(), 1);
    let other = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    assert_ne!(other, first);
}

/// Slice 5: only an exhausted dead-letter job with an availability outcome is replayed, and only once its revive time
/// passed: DENY a refused one, a not-yet-due one and a running one, each with nothing written; ALLOW the due one, which
/// is queued again with its attempts restarted and claimable.
#[test]
fn only_an_exhausted_availability_dead_letter_is_replayed_and_only_when_due() {
    static NOW: AtomicU64 = AtomicU64::new(15_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let refused = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let l = block_on(jobs.claim(&mem, &s, bucket(), refused)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &l)).unwrap();
    block_on(jobs.finish(&mem, &s, bucket(), &l, Finish::Refused("EXT_HOOK_DENIED"))).unwrap();
    let e = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    for _ in 0..5 {
        let l = block_on(jobs.claim(&mem, &s, bucket(), e)).unwrap();
        block_on(jobs.heartbeat(&mem, &s, bucket(), &l)).unwrap();
        block_on(jobs.finish(
            &mem,
            &s,
            bucket(),
            &l,
            Finish::Retry("EXT_PROVIDER_UNAVAILABLE"),
        ))
        .unwrap();
        NOW.store(job(&mem, &s, e).next_due_ms.max(now()), Ordering::SeqCst);
    }
    let running = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lr = block_on(jobs.claim(&mem, &s, bucket(), running)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lr)).unwrap();
    let je = job(&mem, &s, e);
    assert!(je.exhausted);
    assert!(
        entry(&mem, &s, JobState::DeadLetter, je.next_due_ms, e).is_some(),
        "kept for replay"
    );
    let listed = block_on(jobs.replayable(&mem, &s, 16)).unwrap();
    assert_eq!(listed.iter().map(|(j, _)| *j).collect::<Vec<_>>(), vec![e]);
    // DENY
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), e)));
    assert_eq!(job(&mem, &s, e), je, "not due: nothing written");
    NOW.store(revive_due_ms(&je), Ordering::SeqCst);
    let jr = job(&mem, &s, refused);
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), refused)));
    assert_eq!(job(&mem, &s, refused), jr);
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), running)));
    // ALLOW
    block_on(jobs.replay(&mem, &s, bucket(), e)).unwrap();
    let j = job(&mem, &s, e);
    assert_eq!(
        (j.job_state(), j.attempts, j.replays, j.exhausted),
        (Some(JobState::Queued), 0, 1, false)
    );
    assert!(entry(&mem, &s, JobState::DeadLetter, je.next_due_ms, e).is_none());
    let l = block_on(jobs.claim(&mem, &s, bucket(), e)).unwrap();
    assert_eq!(l.attempt, 1);
}
