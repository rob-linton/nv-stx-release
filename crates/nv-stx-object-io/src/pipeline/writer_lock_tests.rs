//! S4.6 writer locks over the publication tests' in-memory `MetadataAuthority` double (the XO's and nv-stx7's lists):
//! acquire → heartbeat (seq + 1) → release with the `0x18` row moving; a second acquire while held is `LK_LOCK_HELD`; a
//! released lock re-acquired gets counter + 1; a heartbeat by another principal is refused with the record unchanged;
//! the namespace floor; another bucket is concealed.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

use nv_stx_errors::lk;
use nv_stx_metadata::authority::{Record, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketState, Versioning};
use nv_stx_types::Cbe;

use crate::pipeline::publication::tests::{
    KEY, Mem, block_on, bucket_ctx, context, read, seed_fence,
};

fn seed_bucket(md: &Mem, ctx: &RequestContext) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Unversioned as i32,
        encryption_profile: b.encryption.id.as_bytes().to_vec(),
        pipeline_generation: b.pipeline_generation.get(),
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: b.to_cbe_vec(),
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = BucketRecordKey { bucket: b.bucket }.encode(&scope).unwrap();
    let mut body = Vec::new();
    rec.encode_body(&mut body).unwrap();
    md.0.lock().unwrap().rows.insert(key, (body, 1));
}

fn setup(floor: u64) -> (Mem, std::sync::Arc<RequestContext>) {
    let ctx = context();
    let md = Mem::default();
    let epoch = ctx.fencing().namespace_epoch.get();
    seed_fence(
        &md,
        &ctx,
        &NamespaceFence {
            lock_counter_floor: floor,
            ..NamespaceFence::active(epoch)
        },
    );
    seed_bucket(&md, &ctx);
    (md, ctx)
}

fn principal(n: u8) -> PrincipalId {
    PrincipalId::from_bytes([n; 16]).unwrap()
}

fn session(n: u8) -> LockSessionId {
    LockSessionId::from_bytes([n; 16]).unwrap()
}

fn key() -> ObjectKey {
    ObjectKey::from_wire_bytes(KEY).unwrap()
}

/// A fresh commit and marker generation per call, as storage mints them (a reused one collides on its marker).
fn fresh() -> (CommitId, InternalGenerationId) {
    static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0x80);
    let c = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    (
        CommitId::from_bytes([c; 16]).unwrap(),
        InternalGenerationId::from_bytes([c; 16]).unwrap(),
    )
}

fn run(
    md: &Mem,
    ctx: &RequestContext,
    caller: u8,
    op: &LockOp<'_>,
) -> Result<LockOutcome, NvStxError> {
    run_guarded(md, ctx, caller, op, None)
}

/// [`run`] with S6.25 slice 2b's window guard.
fn run_guarded(
    md: &Mem,
    ctx: &RequestContext,
    caller: u8,
    op: &LockOp<'_>,
    window: Option<WindowGuard<'_>>,
) -> Result<LockOutcome, NvStxError> {
    let k = key();
    let (commit_id, marker_generation) = fresh();
    block_on(writer_lock(
        md,
        &LockRequest {
            ctx,
            bucket: bucket_ctx().bucket,
            key: &k,
            caller: principal(caller),
            now: UnixMillis::from_millis(1_000),
            commit_id,
            marker_generation,
            window,
        },
        op,
    ))
}

fn acquire_by(
    md: &Mem,
    ctx: &RequestContext,
    caller: u8,
    s: u8,
) -> Result<LockOutcome, NvStxError> {
    run(
        md,
        ctx,
        caller,
        &LockOp::Acquire {
            session: session(s),
            idempotency_key_digest: [s; 32],
            token_key_generation: LockTokenKeyGeneration::FIRST,
        },
    )
}

/// The payload the holder's token carries (what storage opened).
fn payload(r: &WriterLockRecord) -> LockTokenPayload {
    LockTokenPayload {
        workflow: true,
        identity_digest: [0; 32],
        namespace_epoch: r.acquired_epoch,
        fencing_counter: r.fencing_counter,
        lock_session_id: r.owner_session,
        owner_principal_id: r.owner_principal,
        issued_at_ms: 0,
    }
}

fn stored(md: &Mem, ctx: &RequestContext) -> Option<WriterLock> {
    read::<WriterLock>(
        md,
        ctx,
        &WriterLockKey {
            bucket: bucket_ctx().bucket,
            key: key(),
        },
    )
    .map(|v| v.record)
}

fn index_row(md: &Mem, ctx: &RequestContext, state: u8) -> bool {
    read::<WriterLockStateIndexEntry>(
        md,
        ctx,
        &WriterLockStateIndexKey {
            state,
            bucket: bucket_ctx().bucket,
            key: key(),
        },
    )
    .is_some()
}

/// ALLOW: the owner acquires a key with no object yet (counter 1, seq 0, active row), heartbeats (seq 1, the active
/// row stays) and releases (released row, the active row gone, the counter kept).
#[test]
fn acquire_then_heartbeat_then_release() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    assert!(a.commit_ts.is_some());
    assert_eq!(a.record.state, WriterLockState::Active);
    assert_eq!(a.record.fencing_counter.get(), 1);
    assert_eq!(a.record.heartbeat_seq, 0);
    assert_eq!(a.record.base_generation, None);
    assert_eq!(stored(&md, &ctx).unwrap().state, 1);
    assert!(index_row(&md, &ctx, 1));
    let p = payload(&a.record);
    let h = run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap();
    assert_eq!(h.record.heartbeat_seq, 1);
    assert_eq!(stored(&md, &ctx).unwrap().heartbeat_seq, 1);
    assert!(index_row(&md, &ctx, 1));
    let r = run(&md, &ctx, 8, &LockOp::Release { presented: &p }).unwrap();
    assert_eq!(r.record.state, WriterLockState::Released);
    assert_eq!(r.record.fencing_counter.get(), 1);
    assert_eq!(stored(&md, &ctx).unwrap().state, 4);
    assert!(index_row(&md, &ctx, 4));
    assert!(!index_row(&md, &ctx, 1));
}

/// DENY: a second acquire while the lock is held, by another principal or another session of the owner, is
/// `LK_LOCK_HELD` with the record unchanged. PRESERVE: once released, another principal re-acquires with counter + 1,
/// and the released row moves back to active.
#[test]
fn a_held_lock_refuses_a_second_acquire_and_a_released_one_reacquires_above_its_counter() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let before = stored(&md, &ctx).unwrap();
    for (caller, s) in [(9, 2), (8, 3)] {
        let e = acquire_by(&md, &ctx, caller, s).unwrap_err();
        assert_eq!(e.code(), lk::LK_LOCK_HELD, "caller {caller}");
        assert_eq!(stored(&md, &ctx).unwrap(), before, "record unchanged");
    }
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Release { presented: &p }).unwrap();
    let again = acquire_by(&md, &ctx, 9, 4).unwrap();
    assert_eq!(again.record.fencing_counter.get(), 2);
    assert_eq!(again.record.owner_principal, principal(9));
    assert!(index_row(&md, &ctx, 1));
    assert!(!index_row(&md, &ctx, 4));
    // the old holder's token is now stale: fenced, never a heartbeat on the new lock
    let e = run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap_err();
    assert_eq!(e.code(), lk::LK_LOCK_HELD);
}

/// DENY (nv-stx7's list): a heartbeat or release by another principal presenting a well-formed payload is refused
/// `LK_LOCK_HELD` with the record unchanged; a heartbeat of a key with no lock is `LK_FENCED`; a heartbeat with a
/// stale counter is `LK_FENCED`.
#[test]
fn another_principals_heartbeat_or_release_is_refused_and_changes_nothing() {
    let (md, ctx) = setup(0);
    let e = {
        let a = WriterLockRecord {
            ..to_record(
                &WriterLock {
                    format_version: 1,
                    kind: 1,
                    state: 1,
                    owner_principal: vec![8; 16],
                    owner_session: vec![1; 16],
                    fencing_counter: 1,
                    acquired_epoch: 1,
                    lock_policy_generation: 1,
                    token_key_generation: 1,
                    ..WriterLock::default()
                },
                0,
            )
            .unwrap()
        };
        let p = payload(&a);
        run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap_err()
    };
    assert_eq!(e.code(), lk::LK_FENCED, "no lock record");
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let before = stored(&md, &ctx).unwrap();
    let mut forged = payload(&a.record);
    forged.owner_principal_id = principal(9);
    for op in [
        LockOp::Heartbeat { presented: &forged },
        LockOp::Release { presented: &forged },
    ] {
        let e = run(&md, &ctx, 9, &op).unwrap_err();
        assert_eq!(e.code(), lk::LK_LOCK_HELD);
        assert_eq!(stored(&md, &ctx).unwrap(), before, "record unchanged");
    }
    let mut stale = payload(&a.record);
    stale.fencing_counter = FencingCounter::new(7).unwrap();
    let e = run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &stale }).unwrap_err();
    assert_eq!(e.code(), lk::LK_FENCED);
    assert_eq!(stored(&md, &ctx).unwrap(), before);
}

/// SEAM-06 INV-LK-03: the first counter is above the namespace's floor.
#[test]
fn the_first_counter_starts_above_the_namespace_floor() {
    let (md, ctx) = setup(10);
    assert_eq!(
        acquire_by(&md, &ctx, 8, 1)
            .unwrap()
            .record
            .fencing_counter
            .get(),
        11
    );
}

/// DENY: a request naming another bucket than its context's is concealed, with nothing written.
#[test]
fn another_bucket_is_concealed() {
    let (md, ctx) = setup(0);
    let k = key();
    let (commit_id, marker_generation) = fresh();
    let e = block_on(writer_lock(
        &md,
        &LockRequest {
            ctx: &ctx,
            bucket: nv_stx_types::id::BucketId::from_bytes([0x77; 16]).unwrap(),
            key: &k,
            caller: principal(8),
            now: UnixMillis::from_millis(0),
            commit_id,
            marker_generation,
            window: None,
        },
        &LockOp::Acquire {
            session: session(1),
            idempotency_key_digest: [1; 32],
            token_key_generation: LockTokenKeyGeneration::FIRST,
        },
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert!(stored(&md, &ctx).is_none());
}

// ---------------------------------------------------------------- S6.25 slice 2b: the in-transaction window check

fn node(n: u8) -> NodeId {
    NodeId::from_bytes([n; 16]).unwrap()
}

/// Node `n`'s NodeWindow `0x1B` row listing `buckets` (ascending), written at TSO `s` with mark `mark`: the key and the
/// body bytes as CP-019 stores them.
fn window_row(
    ctx: &RequestContext,
    n: u8,
    buckets: &[BucketId],
    s: u64,
    mark: u64,
) -> (Vec<u8>, Vec<u8>) {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let row = NodeWindow {
        node: vec![n; 16],
        s,
        mark,
        buckets: buckets.iter().map(|b| b.as_bytes().to_vec()).collect(),
        epoch: 1,
        seen: 0,
    };
    let mut body = Vec::new();
    row.encode_body(&mut body).unwrap();
    (
        NodeWindowKey { node: node(n) }.encode(&scope).unwrap(),
        body,
    )
}

/// Commits node `n`'s row (as that node's writer does, outside any lock transaction).
fn seed_window(md: &Mem, ctx: &RequestContext, n: u8, buckets: &[BucketId], s: u64, mark: u64) {
    let (key, body) = window_row(ctx, n, buckets, s, mark);
    let mut st = md.0.lock().unwrap();
    let rev = st.rows.get(&key).map_or(1, |(_, r)| r + 1);
    st.rows.insert(key, (body, rev));
}

fn acquire_op(s: u8) -> LockOp<'static> {
    LockOp::Acquire {
        session: session(s),
        idempotency_key_digest: [s; 32],
        token_key_generation: LockTokenKeyGeneration::FIRST,
    }
}

/// Nothing a refused lock change could have written: no lock record, no state-index row, no marker.
fn nothing_written(md: &Mem, ctx: &RequestContext) {
    assert!(stored(md, ctx).is_none(), "no lock record");
    assert!(
        !index_row(md, ctx, 1) && !index_row(md, ctx, 4),
        "no 0x18 row"
    );
    assert!(md.0.lock().unwrap().markers.is_empty(), "no marker");
}

/// S6.25 slice 2b DENY (SEAM-06 INV-LK-04; q90 #1830 review M2 shape): another storage node's committed window row
/// lists the bucket (an answered, unpublished one-sync PUT there may be of this key), so the lock transaction refuses
/// `MD_AUTHORITY_UNAVAILABLE` (retryable; the storage loop re-runs its barrier) with nothing written: no record, no
/// `0x18` row, no marker. A release under the same row is refused too and leaves the active record unchanged. Goes red
/// with the in-transaction check removed (the acquire commits).
#[test]
fn s625_2b_another_nodes_listing_refuses_the_lock_change_and_writes_nothing() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    seed_window(&md, &ctx, 2, &[b], 100, 90);
    let others = [node(2), node(3)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    nothing_written(&md, &ctx);
    // a release (state change active → released) under the same listing: refused, the record unchanged
    let (md2, ctx2) = setup(0);
    let a = run(&md2, &ctx2, 8, &acquire_op(1)).unwrap();
    let before = stored(&md2, &ctx2).unwrap();
    seed_window(&md2, &ctx2, 2, &[b], 100, 90);
    let p = payload(&a.record);
    let e = run_guarded(&md2, &ctx2, 8, &LockOp::Release { presented: &p }, guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(stored(&md2, &ctx2).unwrap(), before, "record unchanged");
    assert!(index_row(&md2, &ctx2, 1) && !index_row(&md2, &ctx2, 4));
}

/// S6.25 slice 2b DENY (the brief's `holds(bucket, start_ts)` corrected to "lists"): a row that is settled past the
/// transaction's start timestamp (`s` and `mark` far above it) but still lists the bucket refuses. CP-019's later
/// locking reads return the newest row, which can be written after the start timestamp while a PUT listed under it
/// reads its view before this commit. Goes red if the check is `NodeWindow::holds` at `start_ts`.
#[test]
fn s625_2b_a_listing_row_refuses_even_when_settled_past_the_start_timestamp() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    seed_window(&md, &ctx, 2, &[b], 1 << 40, 1 << 40);
    let others = [node(2)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    nothing_written(&md, &ctx);
}

/// S6.25 slice 2b DENY (absent row): node 2 has no row when the lock transaction reads it; its first listing commits
/// between that read and the lock's commit. The double answers that commit `MD_CONFLICT` (`locked_reads_conflict`: a
/// key read under lock changed, the outcome CP-019's pessimistic lock gives), the retry reads the new row and refuses
/// `MD_AUTHORITY_UNAVAILABLE`, nothing written. Goes red if the rows are not read under lock (the first commit lands).
#[test]
fn s625_2b_a_listing_written_during_the_lock_transaction_conflicts_it() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    let (key, body) = window_row(&ctx, 2, &[b], 100, 90);
    {
        let mut st = md.0.lock().unwrap();
        st.locked_reads_conflict = true;
        st.before_commit = Some(Box::new(move |n, rows| {
            if n == 1 {
                rows.insert(key.clone(), (body.clone(), 1));
            }
        }));
    }
    let others = [node(2)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert_eq!(
        md.0.lock().unwrap().commits,
        1,
        "the first attempt reached its commit and conflicted; the retry refused before committing"
    );
    nothing_written(&md, &ctx);
}

/// S6.25 slice 2b PRESERVE: rows that do not list the bucket never refuse: another node's row listing another bucket,
/// one listing nothing, an absent row, and this node's own row listing the bucket (its PUTs are the local fence's). The
/// acquire, a heartbeat and the release all commit under the guard, with the locked-read check on and no concurrent
/// writer. `None` is today's transaction: a listing row is never read.
#[test]
fn s625_2b_rows_that_do_not_list_the_bucket_never_refuse_and_none_reads_no_row() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    let other_bucket = BucketId::from_bytes([0x77; 16]).unwrap();
    seed_window(&md, &ctx, 1, &[b], 100, 90);
    seed_window(&md, &ctx, 2, &[other_bucket], 100, 90);
    seed_window(&md, &ctx, 3, &[], 100, 100);
    md.0.lock().unwrap().locked_reads_conflict = true;
    let others = [node(1), node(2), node(3), node(4)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
    });
    let a = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap();
    assert_eq!(a.record.state, WriterLockState::Active);
    let p = payload(&a.record);
    let h = run_guarded(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }, guard).unwrap();
    assert_eq!(h.record.heartbeat_seq, 1);
    let r = run_guarded(&md, &ctx, 8, &LockOp::Release { presented: &p }, guard).unwrap();
    assert_eq!(r.record.state, WriterLockState::Released);
    // None: another node's listing row is never read
    let (md, ctx) = setup(0);
    seed_window(&md, &ctx, 2, &[b], 100, 90);
    assert_eq!(
        run(&md, &ctx, 8, &acquire_op(1)).unwrap().record.state,
        WriterLockState::Active
    );
}
