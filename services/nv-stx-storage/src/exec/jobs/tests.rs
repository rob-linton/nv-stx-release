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

    let done =
        block_on(jobs.finish(&mem, &s, bucket(), &lease, Finish::Done, test_audit_node())).unwrap();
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
    fenced_code(block_on(a.finish(
        &mem,
        &s,
        bucket(),
        &la,
        Finish::Done,
        test_audit_node(),
    )));
    assert_eq!(job(&mem, &s, j), taken);
}

/// (S4.25 sweep) A takeover keeps Job field 22 `delete_cursor` as it keeps field 19: the claim rewrites only the lease
/// fields of the locked row. ALLOW: under the new fence the next key above the cursor is admitted. DENY: under the new
/// fence a key at or below the cursor is still `Behind` (a redelivery's re-scan deletes nothing), and the first
/// holder's stale fence can write no cursor.
#[test]
fn s425_sweep_a_takeover_keeps_the_jobs_delete_cursor() {
    use nv_stx_object_io::pipeline::delete::{DeleteJobRowRefusal, admit_delete_job_row};
    static NOW: AtomicU64 = AtomicU64::new(2_500_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let (a, b) = (Jobs::with_holder(A, now), Jobs::with_holder(B, now));
    let j = block_on(a.enqueue(&mem, &s, bucket(), input())).unwrap();
    let la = block_on(a.claim(&mem, &s, bucket(), j)).unwrap();
    // A's sweep deleted up to `k/5` (and published an output) before its lease lapsed
    let written = mem.replace_all::<Job>(|mut r| {
        r.delete_cursor = b"k/5".to_vec();
        r.output_generation = vec![0x6E; 16];
        r
    });
    assert_eq!(written, 1);
    NOW.store(2_500_000 + LEASE_MS + SKEW_MS, Ordering::SeqCst);
    let lb = block_on(b.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!(lb.fence, la.fence + 1, "taken over");
    let taken = job(&mem, &s, j);
    assert_eq!(taken.delete_cursor, b"k/5".to_vec(), "field 22 kept");
    assert_eq!(taken.output_generation, vec![0x6E; 16], "as field 19 is");
    for k in [&b"k/5"[..], &b"k/1"[..]] {
        assert_eq!(
            admit_delete_job_row(Some(&taken), lb.fence, k),
            Err(DeleteJobRowRefusal::Behind),
            "{k:?}"
        );
    }
    assert_eq!(
        admit_delete_job_row(Some(&taken), la.fence, b"k/6"),
        Err(DeleteJobRowRefusal::Fenced),
        "the first holder's stale fence"
    );
    let next = admit_delete_job_row(Some(&taken), lb.fence, b"k/6").unwrap();
    assert_eq!(next.delete_cursor, b"k/6".to_vec());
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
        test_audit_node(),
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
    block_on(jobs.cancel(&mem, &s, bucket(), q, test_audit_node())).unwrap();
    let jq = job(&mem, &s, q);
    assert_eq!(jq.job_state(), Some(JobState::Cancelled));
    assert_eq!(jq.fence, 0);
    assert_eq!(
        entry(&mem, &s, JobState::Queued, now(), q),
        None,
        "off the queue"
    );
    fenced_code(block_on(jobs.claim(&mem, &s, bucket(), q)));
    fenced_code(block_on(jobs.cancel(
        &mem,
        &s,
        bucket(),
        q,
        test_audit_node(),
    )));
    assert_eq!(job(&mem, &s, q), jq, "refused steps write nothing");
    // a running job
    let r = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lease = block_on(jobs.claim(&mem, &s, bucket(), r)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    block_on(Jobs::with_holder(B, now).cancel(&mem, &s, bucket(), r, test_audit_node())).unwrap();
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
        test_audit_node(),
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
    fenced_code(block_on(old.rebind(&mem, &s, bucket(), j, &BD, 4)));
    fenced_code(block_on(old.rebind(&mem, &s, bucket(), j, &BD, 3)));
    fenced_code(block_on(old.rebind(&mem, &s, bucket(), j, &[0xEE; 16], 9)));
    assert_eq!(job(&mem, &s, j), before, "refused rebinds write nothing");

    // the binding moves to generation 5 while the old worker still runs
    block_on(Jobs::with_holder(B, now).rebind(&mem, &s, bucket(), j, &BD, 5)).unwrap();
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
        test_audit_node(),
    )));
    assert_eq!(job(&mem, &s, j), r, "the late finish wrote nothing");

    // ALLOW: a fresh worker of generation 5 claims and finishes the job
    let fresh = Jobs::with_holder(B, now);
    let l5 = block_on(fresh.claim(&mem, &s, bucket(), j)).unwrap();
    assert_eq!((l5.binding_generation, l5.fence), (5, 3));
    block_on(fresh.heartbeat(&mem, &s, bucket(), &l5)).unwrap();
    block_on(fresh.finish(&mem, &s, bucket(), &l5, Finish::Done, test_audit_node())).unwrap();
    assert_eq!(job(&mem, &s, j).job_state(), Some(JobState::Succeeded));
    // DENY: an ended job is never rebound
    fenced_code(block_on(fresh.rebind(&mem, &s, bucket(), j, &BD, 6)));

    // DENY: a job with no binding (the dev feeds today) is never rebound
    let u = block_on(old.enqueue(&mem, &s, bucket(), input())).unwrap();
    assert_eq!(job(&mem, &s, u).binding_generation, 0);
    fenced_code(block_on(old.rebind(&mem, &s, bucket(), u, &BD, 1)));
}

/// S3.9 (CT-EXT-38): the binding `BD` of `bucket()` at `generation`, in the given desired state and mode, written to the
/// double in place of every row of the binding (one live row, as CP-019's change leaves it).
fn set_binding(
    mem: &Mem,
    s: &MetadataScope,
    generation: u64,
    desired: nv_stx_metadata::records::plugin_binding::DesiredState,
    mode: nv_stx_metadata::records::plugin_binding::DisableMode,
) {
    use nv_stx_metadata::authority::{PluginBindingKey, Record, RecordKey};
    use nv_stx_metadata::records::plugin_binding::{
        DesiredState, EffectiveState, HookMode, PluginBinding, Subscription,
    };
    const BD: [u8; 16] = [0xBD; 16];
    let key = |g| {
        PluginBindingKey::binding(
            bucket(),
            nv_stx_types::id::BindingId::from_bytes(BD).unwrap(),
            g,
        )
        .unwrap()
        .encode(s)
        .unwrap()
    };
    let b = PluginBinding {
        binding_id: BD.to_vec(),
        generation,
        bucket_id: bucket().as_bytes().to_vec(),
        installation_id: vec![0x55; 16],
        installation_generation: 1,
        release_digest: vec![0x5E; 32],
        schema_digest: vec![0xCD; 32],
        desired_state: desired as i32,
        disable_mode: mode as i32,
        effective_state: if desired == DesiredState::Enabled {
            EffectiveState::Active as i32
        } else {
            EffectiveState::Disabled as i32
        },
        reason: 0,
        subscriptions: vec![Subscription {
            hook: 8,
            mode: HookMode::Async as i32,
            required: false,
            deadline_ms: 0,
        }],
        order: 1,
        output: None,
        created_by: None,
        settings: None,
    };
    let mut body = Vec::new();
    b.encode_body(&mut body).unwrap();
    let mut rows = mem.rows.lock().unwrap();
    for g in 1..generation {
        rows.remove(&key(g));
    }
    rows.insert(key(generation), (1, body));
}

/// S3.9 (CT-EXT-38; the existing fence path: Job field 21 and the lease). A job enqueued under binding generation 1,
/// its lease bound to the binding's bucket. ALLOW: while generation 1 is live, its checkpoint is written and
/// `check_lease` (the output port's begin/finish check) passes; a drain (generation 2 disabled with drain) still
/// serves the recorded old-generation work. DENY: once a cancel committed (generation 2 disabled with cancel) the stale
/// worker's checkpoint is refused `MD_LEASE_FENCED` (`EXT_LEASE_FENCED` at the worker boundary) with nothing written,
/// and so is `check_lease`.
#[test]
fn s39_a_cancelled_bindings_stale_lease_is_fenced_at_checkpoint_and_output() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode};
    static NOW: AtomicU64 = AtomicU64::new(12_500_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let w = Jobs::with_holder(A, now);
    let bound = JobInput {
        binding: Some(([0xBD; 16], 1)),
        ..input()
    };
    let j = block_on(w.enqueue(&mem, &s, bucket(), bound)).unwrap();
    let lease = block_on(w.claim(&mem, &s, bucket(), j))
        .unwrap()
        .bound_in(bucket());
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    // ALLOW: generation 1 live
    set_binding(&mem, &s, 1, DesiredState::Enabled, DisableMode::Unspecified);
    block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"one")).unwrap();
    block_on(w.check_lease(&mem, &s, &lease)).unwrap();
    // ALLOW: a drain lets the recorded old-generation work go on
    set_binding(&mem, &s, 2, DesiredState::Disabled, DisableMode::Drain);
    block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"two")).unwrap();
    block_on(w.check_lease(&mem, &s, &lease)).unwrap();
    // DENY: the cancel committed (moved on from the drain to generation 3)
    set_binding(&mem, &s, 3, DesiredState::Disabled, DisableMode::Cancel);
    let before = job(&mem, &s, j);
    fenced_code(block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"three")));
    fenced_code(block_on(w.check_lease(&mem, &s, &lease)));
    assert_eq!(
        job(&mem, &s, j),
        before,
        "the fenced checkpoint wrote nothing"
    );
    assert_eq!(before.progress, b"two".to_vec());
    // DENY: a cancel straight from generation 1 fences the same way
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let j = block_on(w.enqueue(&mem, &s, bucket(), bound)).unwrap();
    let lease = block_on(w.claim(&mem, &s, bucket(), j))
        .unwrap()
        .bound_in(bucket());
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    set_binding(&mem, &s, 2, DesiredState::Disabled, DisableMode::Cancel);
    fenced_code(block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"x")));
    fenced_code(block_on(w.check_lease(&mem, &s, &lease)));
}

/// S3.9 (CT-EXT-38; the pilot review's HIGH): a job recorded with no binding (a `job.requested` job enqueued before
/// its binding was read) is bound at its claim, in the claim's transaction, to the binding its delivery runs under: the
/// lease and the record carry generation 1 before any worker step. DENY: once the binding is cancelled, the stale
/// worker's checkpoint and `check_lease` (its `finish_output`'s check) are refused `MD_LEASE_FENCED` with nothing
/// written. ALLOW: on the live binding both pass; a job that already names a binding keeps it at a later claim.
#[test]
fn s39_a_requested_job_with_no_binding_is_bound_at_its_claim_and_fenced_by_a_cancel() {
    use nv_stx_metadata::records::plugin_binding::{DesiredState, DisableMode};
    static NOW: AtomicU64 = AtomicU64::new(12_600_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let w = Jobs::with_holder(A, now);
    let j = block_on(w.enqueue(&mem, &s, bucket(), input())).unwrap();
    assert!(job(&mem, &s, j).binding_id.is_empty(), "enqueued with none");
    let lease = block_on(w.claim_bound(&mem, &s, bucket(), j, Some(([0xBD; 16], 1))))
        .unwrap()
        .bound_in(bucket());
    let r = job(&mem, &s, j);
    assert_eq!(
        (r.binding_id.as_slice(), r.binding_generation),
        (&[0xBD; 16][..], 1)
    );
    assert_eq!(lease.binding_generation, 1);
    block_on(w.heartbeat(&mem, &s, bucket(), &lease)).unwrap();
    // ALLOW: the live binding
    set_binding(&mem, &s, 1, DesiredState::Enabled, DisableMode::Unspecified);
    block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"live")).unwrap();
    block_on(w.check_lease(&mem, &s, &lease)).unwrap();
    // DENY: the cancel committed
    set_binding(&mem, &s, 2, DesiredState::Disabled, DisableMode::Cancel);
    let before = job(&mem, &s, j);
    fenced_code(block_on(w.checkpoint(&mem, &s, bucket(), &lease, b"stale")));
    fenced_code(block_on(w.check_lease(&mem, &s, &lease)));
    assert_eq!(
        job(&mem, &s, j),
        before,
        "the fenced checkpoint wrote nothing"
    );
    // a job that names a binding keeps it: a takeover claim offering another never rewrites fields 20/21
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let bound = JobInput {
        binding: Some(([0xBD; 16], 3)),
        ..input()
    };
    let j = block_on(w.enqueue(&mem, &s, bucket(), bound)).unwrap();
    block_on(w.claim_bound(&mem, &s, bucket(), j, Some(([0xEE; 16], 9)))).unwrap();
    let r = job(&mem, &s, j);
    assert_eq!(
        (r.binding_id.as_slice(), r.binding_generation),
        (&[0xBD; 16][..], 3)
    );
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
    block_on(Jobs::with_holder(B, now).cancel(&mem, &s, bucket(), j, test_audit_node())).unwrap();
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
    block_on(w.rebind(&mem, &s, bucket(), j, &BD, 2)).unwrap();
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
        block_on(jobs.finish(
            &mem,
            &s,
            bucket(),
            &lease,
            Finish::Refused("not a code"),
            test_audit_node()
        ))
        .is_err()
    );
    assert_eq!(job(&mem, &s, r), before);
    let st = block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &lease,
        Finish::Refused("EXT_HOOK_DENIED"),
        test_audit_node(),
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
            test_audit_node(),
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
    block_on(jobs.finish(&mem, &s, bucket(), &lease, Finish::Done, test_audit_node())).unwrap();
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
    block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &l,
        Finish::Refused("EXT_HOOK_DENIED"),
        test_audit_node(),
    ))
    .unwrap();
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
            test_audit_node(),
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
    let n = test_audit_node();
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), e, n)));
    assert_eq!(job(&mem, &s, e), je, "not due: nothing written");
    NOW.store(revive_due_ms(&je), Ordering::SeqCst);
    let jr = job(&mem, &s, refused);
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), refused, n)));
    assert_eq!(job(&mem, &s, refused), jr);
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), running, n)));
    // ALLOW
    block_on(jobs.replay(&mem, &s, bucket(), e, n)).unwrap();
    let j = job(&mem, &s, e);
    assert_eq!(
        (j.job_state(), j.attempts, j.replays, j.exhausted),
        (Some(JobState::Queued), 0, 1, false)
    );
    assert!(entry(&mem, &s, JobState::DeadLetter, je.next_due_ms, e).is_none());
    let l = block_on(jobs.claim(&mem, &s, bucket(), e)).unwrap();
    assert_eq!(l.attempt, 1);
}

/// Every job audit event in the double's outbox, in `(partition, order)` order: its partition and decoded event.
fn job_events(mem: &Mem) -> Vec<(u16, nv_stx_telemetry::audit::proto::AuditEvent)> {
    use nv_stx_metadata::outbox::EventClass;
    use nv_stx_metadata::records::outbox::event_type;
    mem.outbox
        .lock()
        .unwrap()
        .iter()
        .filter(|(_, (_, e))| e.r#type == event_type(EventClass::AuditRequired))
        .map(|(&(p, _), (_, e))| {
            let d = nv_stx_telemetry::audit::decode(&e.data).expect("a SEAM-18 event");
            (p, d.event().clone())
        })
        .collect()
}

/// The `ext.job.replayed` details of `ev`, or a panic naming the kind it is.
fn replayed_of(
    ev: &nv_stx_telemetry::audit::proto::AuditEvent,
) -> nv_stx_telemetry::audit::proto::ExtJobReplayed {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    match ev.details.as_ref().and_then(|d| d.details.clone()) {
        Some(Details::ExtJobReplayed(x)) => x,
        other => panic!("not ext.job.replayed: {other:?}"),
    }
}

/// The `ext.job.finished` details of `ev`, or a panic naming the kind it is.
fn finished_of(
    ev: &nv_stx_telemetry::audit::proto::AuditEvent,
) -> nv_stx_telemetry::audit::proto::ExtJobFinished {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    match ev.details.as_ref().and_then(|d| d.details.clone()) {
        Some(Details::ExtJobFinished(x)) => x,
        other => panic!("not ext.job.finished: {other:?}"),
    }
}

/// Enqueues a job and spends its five attempts on an availability failure, so it ends an exhausted dead-letter
/// (replayable); `now`'s store follows each retry's due time.
fn exhaust(mem: &Mem, s: &MetadataScope, jobs: &Jobs, clock: &AtomicU64) -> JobId {
    let e = block_on(jobs.enqueue(mem, s, bucket(), input())).unwrap();
    exhaust_again(mem, s, jobs, clock, e);
    e
}

/// Claims queued job `e` and fails it five times on an availability failure, ending it an exhausted dead-letter.
fn exhaust_again(mem: &Mem, s: &MetadataScope, jobs: &Jobs, clock: &AtomicU64, e: JobId) {
    for _ in 0..5 {
        let l = block_on(jobs.claim(mem, s, bucket(), e)).unwrap();
        block_on(jobs.heartbeat(mem, s, bucket(), &l)).unwrap();
        block_on(jobs.finish(
            mem,
            s,
            bucket(),
            &l,
            Finish::Retry("EXT_PROVIDER_UNAVAILABLE"),
            test_audit_node(),
        ))
        .unwrap();
        let due = job(mem, s, e).next_due_ms;
        clock.fetch_max(due, Ordering::SeqCst);
    }
    assert_eq!(job(mem, s, e).job_state(), Some(JobState::DeadLetter));
}

/// S3.7 (nv-stx3's SEAM-18 ruling R45), ALLOW: a committed dead-letter replay writes exactly one `ext.job.replayed`
/// event in its transaction: outbox partition 0, kind 0x00080016, action 135, the system actor `storage` sourced at the
/// replaying node, the bucket as target, and details naming the job with `replays` = n + 1 (1, then 2), the fence the
/// replay kept and the last outcome as its code name; no binding for an unbound job.
#[test]
fn a_committed_replay_writes_one_ext_job_replayed_event_with_replays_n_plus_one() {
    use nv_stx_telemetry::audit::kinds::EXT_JOB_REPLAYED;
    use nv_stx_telemetry::audit::proto::{actor::Actor, audit_source::Source};
    static NOW: AtomicU64 = AtomicU64::new(20_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let e = exhaust(&mem, &s, &jobs, &NOW);
    for n in 0..2u32 {
        let dead = job(&mem, &s, e);
        assert_eq!(dead.replays, n);
        NOW.store(revive_due_ms(&dead), Ordering::SeqCst);
        let before = job_events(&mem).len();
        block_on(jobs.replay(&mem, &s, bucket(), e, test_audit_node())).unwrap();
        let evs = job_events(&mem);
        assert_eq!(evs.len(), before + 1, "replay {n}: exactly one new event");
        let (p, ev) = evs.last().unwrap();
        assert_eq!(*p, 0, "outbox partition 0");
        assert_eq!((ev.kind_code, ev.action), (EXT_JOB_REPLAYED, 135));
        assert!(matches!(
            ev.actor.as_ref().and_then(|a| a.actor.as_ref()),
            Some(Actor::System(x)) if x.service == "storage"
        ));
        assert!(matches!(
            ev.source.as_ref().and_then(|x| x.source.as_ref()),
            Some(Source::Live(l)) if l.node_id == test_audit_node().0.as_bytes().to_vec()
        ));
        let t = ev.target.as_ref().unwrap();
        assert_eq!(
            (t.resource_kind.as_str(), t.resource_id.as_slice()),
            ("bucket", bucket().as_bytes().as_slice())
        );
        let x = replayed_of(ev);
        let after = job(&mem, &s, e);
        assert_eq!(after.fence, dead.fence, "the replay keeps the fence");
        assert_eq!(
            (
                x.job_id.as_slice(),
                x.hook.as_str(),
                x.replays,
                x.lease_fence,
                x.last_outcome_code.as_str(),
                x.binding_id.len(),
                x.binding_generation,
            ),
            (
                dead.job_id.as_slice(),
                "object.committed",
                n + 1,
                dead.fence,
                "EXT_PROVIDER_UNAVAILABLE",
                0,
                0,
            )
        );
        assert_eq!(after.replays, n + 1);
        if n == 0 {
            exhaust_again(&mem, &s, &jobs, &NOW, e);
        }
    }
}

/// S3.7 (ruling R45), DENY: a refused replay writes no event: one not yet due, one of a job dead-lettered by a
/// refusal, one of a running job and one of a succeeded job each leave the outbox as it was. A raced replay (two
/// replays read the same dead-letter; the second's compare-and-set loses at commit) writes none either: exactly one
/// of the two commits, with exactly one `ext.job.replayed` event and `replays` = 1.
#[test]
fn a_refused_or_raced_replay_writes_no_event() {
    use core::pin::pin;
    use core::task::{Context, Poll, Waker};

    use crate::exec::audit_sealer::run_tests::Pace;
    static NOW: AtomicU64 = AtomicU64::new(30_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let n = test_audit_node();
    let e = exhaust(&mem, &s, &jobs, &NOW);
    let refused = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let l = block_on(jobs.claim(&mem, &s, bucket(), refused)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &l)).unwrap();
    block_on(jobs.finish(
        &mem,
        &s,
        bucket(),
        &l,
        Finish::Refused("EXT_HOOK_DENIED"),
        n,
    ))
    .unwrap();
    let running = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let lr = block_on(jobs.claim(&mem, &s, bucket(), running)).unwrap();
    block_on(jobs.heartbeat(&mem, &s, bucket(), &lr)).unwrap();
    let done = block_on(jobs.enqueue(&mem, &s, bucket(), input())).unwrap();
    let ld = block_on(jobs.claim(&mem, &s, bucket(), done)).unwrap();
    block_on(jobs.finish(&mem, &s, bucket(), &ld, Finish::Done, n)).unwrap();
    let before = job_events(&mem);
    // DENY: not yet due
    fenced_code(block_on(jobs.replay(&mem, &s, bucket(), e, n)));
    NOW.store(revive_due_ms(&job(&mem, &s, e)), Ordering::SeqCst);
    // DENY: not a replayable dead-letter
    for j in [refused, running, done] {
        fenced_code(block_on(jobs.replay(&mem, &s, bucket(), j, n)));
    }
    assert_eq!(job_events(&mem), before, "a refused replay writes no event");

    // DENY: the raced replay. Both read the dead-letter before either commits; the second's commit loses
    mem.set_pace(Pace {
        yields: true,
        commit_delay: None,
    });
    let mut cx = Context::from_waker(Waker::noop());
    let mut a = pin!(jobs.replay(&mem, &s, bucket(), e, n));
    let mut b = pin!(jobs.replay(&mem, &s, bucket(), e, n));
    assert!(a.as_mut().poll(&mut cx).is_pending(), "A read the job");
    assert!(b.as_mut().poll(&mut cx).is_pending(), "B read the job");
    let (mut ra, mut rb) = (None, None);
    while ra.is_none() || rb.is_none() {
        if ra.is_none()
            && let Poll::Ready(r) = a.as_mut().poll(&mut cx)
        {
            ra = Some(r);
        }
        if rb.is_none()
            && let Poll::Ready(r) = b.as_mut().poll(&mut cx)
        {
            rb = Some(r);
        }
    }
    mem.set_pace(Pace::default());
    let (ra, rb) = (ra.unwrap(), rb.unwrap());
    assert_eq!(
        [ra.is_ok(), rb.is_ok()].iter().filter(|ok| **ok).count(),
        1,
        "exactly one replay commits: {ra:?} {rb:?}"
    );
    let evs = job_events(&mem);
    assert_eq!(evs.len(), before.len() + 1, "the CAS loser wrote no event");
    assert_eq!(replayed_of(&evs.last().unwrap().1).replays, 1);
    assert_eq!(job(&mem, &s, e).replays, 1);
}

/// S3.7 (ruling R45): a job's trail reads back in order. It ends dead-letter (`ext.job.finished`, replays 0), is
/// replayed (`ext.job.replayed`, replays 1) and then ends succeeded (`ext.job.finished`, replays 1): finished(r),
/// replayed(r + 1), finished(r + 1), in partition 0's order, all naming the one job.
#[test]
fn finish_replay_finish_reads_back_in_order() {
    use nv_stx_telemetry::audit::proto::ExtJobOutcome;
    static NOW: AtomicU64 = AtomicU64::new(40_000_000);
    fn now() -> u64 {
        NOW.load(Ordering::SeqCst)
    }
    let (mem, c) = (Mem::default(), ctx());
    let s = scope(&c);
    let jobs = Jobs::with_holder(A, now);
    let e = exhaust(&mem, &s, &jobs, &NOW);
    NOW.store(revive_due_ms(&job(&mem, &s, e)), Ordering::SeqCst);
    block_on(jobs.replay(&mem, &s, bucket(), e, test_audit_node())).unwrap();
    let l = block_on(jobs.claim(&mem, &s, bucket(), e)).unwrap();
    block_on(jobs.finish(&mem, &s, bucket(), &l, Finish::Done, test_audit_node())).unwrap();
    let id = job(&mem, &s, e).job_id;
    let evs = job_events(&mem);
    assert_eq!(evs.len(), 3, "{evs:?}");
    assert!(evs.iter().all(|(p, _)| *p == 0), "all in partition 0");
    let f0 = finished_of(&evs[0].1);
    let r1 = replayed_of(&evs[1].1);
    let f1 = finished_of(&evs[2].1);
    assert_eq!(
        (f0.job_id.as_slice(), f0.outcome, f0.replays),
        (id.as_slice(), ExtJobOutcome::DeadLetter as i32, 0)
    );
    assert_eq!((r1.job_id.as_slice(), r1.replays), (id.as_slice(), 1));
    assert_eq!(
        (f1.job_id.as_slice(), f1.outcome, f1.replays),
        (id.as_slice(), ExtJobOutcome::Succeeded as i32, 1)
    );
}
