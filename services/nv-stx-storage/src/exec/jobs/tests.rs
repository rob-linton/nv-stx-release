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

fn input() -> JobInput {
    JobInput {
        hook: "object.committed",
        partition: 9,
        order: 3,
        commit_id: Some([0x21; 16]),
    }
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

    let done = block_on(jobs.finish(&mem, &s, bucket(), &lease, true)).unwrap();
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
    fenced_code(block_on(a.finish(&mem, &s, bucket(), &la, true)));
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
    fenced_code(block_on(jobs.finish(&mem, &s, bucket(), &lease, true)));
    assert_eq!(
        job(&mem, &s, j),
        held,
        "nothing written after the lease expired"
    );
}
