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
use crate::pipeline::writer_lock_events::{LockEventIds, audit_acquire_denied};
use nv_stx_locks::{LockChangeEvent, LockTransition};
use nv_stx_types::id::{AuditEventId, OutboxEventId};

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
        provider_attachment: Vec::new(),
        folders_ever: false,
        require_whole_sha256: false,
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
    let c = next_id();
    (
        CommitId::from_bytes(c).unwrap(),
        InternalGenerationId::from_bytes(c).unwrap(),
    )
}

/// A fresh non-zero 16-byte ID per call, unique across every test of this module (a u8 counter wraps to the
/// all-zero ID, which SEAM-02 refuses).
fn next_id() -> [u8; 16] {
    static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut id = [0xE7; 16];
    id[8..].copy_from_slice(&n.to_be_bytes());
    id
}

/// Fresh event IDs per call, as storage mints them.
fn event_ids() -> LockEventIds {
    LockEventIds {
        lock_changed: [
            OutboxEventId::from_bytes(next_id()).unwrap(),
            OutboxEventId::from_bytes(next_id()).unwrap(),
        ],
        audit_outbox: [
            OutboxEventId::from_bytes(next_id()).unwrap(),
            OutboxEventId::from_bytes(next_id()).unwrap(),
        ],
        audit: [
            AuditEventId::from_bytes(next_id()).unwrap(),
            AuditEventId::from_bytes(next_id()).unwrap(),
        ],
    }
}

/// A request for `caller` on `bucket` and `k`, with fresh commit and event identities.
fn request<'a>(
    ctx: &'a RequestContext,
    bucket: BucketId,
    k: &'a ObjectKey,
    caller: u8,
) -> LockRequest<'a> {
    let (commit_id, marker_generation) = fresh();
    LockRequest {
        ctx,
        bucket,
        key: k,
        caller: principal(caller),
        now: UnixMillis::from_millis(1_000),
        commit_id,
        marker_generation,
        occurred_at_ns: 1_793_000_000_000_000_000,
        events: event_ids(),
        window: None,
    }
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
    block_on(writer_lock(
        md,
        &LockRequest {
            window,
            ..request(ctx, bucket_ctx().bucket, &k, caller)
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
    let e = block_on(writer_lock(
        &md,
        &request(&ctx, BucketId::from_bytes([0x77; 16]).unwrap(), &k, 8),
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
        features: 0,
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
        fresh: None,
        membership: false,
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
        fresh: None,
        membership: false,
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
        fresh: None,
        membership: false,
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
        fresh: None,
        membership: false,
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
/// S6.23 M3: a [`FreshWindows`] double over the store's committed rows, counting its calls.
struct Fresh {
    md: Mem,
    scope: MetadataScope,
    calls: std::sync::atomic::AtomicUsize,
}

impl core::fmt::Debug for Fresh {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Fresh").finish_non_exhaustive()
    }
}

impl FreshWindows for Fresh {
    fn rows(
        &self,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<Vec<NodeWindow>, NvStxError>> + Send + '_>,
    > {
        self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let st = self.md.0.lock().unwrap();
        // the namespace's 0x1B rows only (the tests' nodes are [n; 16])
        let rows: Vec<NodeWindow> = (1..=u8::MAX)
            .filter_map(|n| {
                let k = NodeWindowKey { node: node(n) }.encode(&self.scope).ok()?;
                let (b, _) = st.rows.get(&k)?;
                Some(NodeWindow::decode_body(b, NodeWindow::SCHEMA_VERSION).unwrap())
            })
            .collect();
        Box::pin(async move { Ok(rows) })
    }
}

/// S6.23 M3 DENY (joiner): node 9 is in no caller set (`others` names only node 2), yet its committed row lists the
/// bucket: the fresh scan after the bucket lock refuses `MD_AUTHORITY_UNAVAILABLE`, nothing written. ALLOW: once node 9
/// lists nothing the acquire commits; this node's own row listing the bucket never refuses. Goes red with the fresh
/// scan removed (the first acquire commits).
#[test]
fn s623_m3_a_joiners_listing_outside_the_callers_set_refuses_the_lock_change() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    seed_window(&md, &ctx, 9, &[b], 100, 90);
    seed_window(&md, &ctx, 1, &[b], 100, 90);
    let fresh = Fresh {
        md: md.clone(),
        scope: MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap(),
        calls: Default::default(),
    };
    let others = [node(2)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
        fresh: Some(&fresh),
        membership: false,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    nothing_written(&md, &ctx);
    seed_window(&md, &ctx, 9, &[], 200, 200);
    let a = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap();
    assert_eq!(a.record.state, WriterLockState::Active);
}

/// S6.23 M3 order: the bucket record is locked before the fresh scan. With the record held by another transaction (a
/// DeleteBucket, or a listing's `get_for_update`), the lock change's locking read conflicts on every attempt and the
/// scan never runs; nothing is written. Goes red if the scan is taken before the lock (`calls` > 0).
#[test]
fn s623_m3_the_bucket_record_is_locked_before_the_fresh_scan() {
    let (md, ctx) = setup(0);
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let bk = BucketRecordKey {
        bucket: bucket_ctx().bucket,
    }
    .encode(&scope)
    .unwrap();
    md.0.lock().unwrap().held.insert(bk);
    let fresh = Fresh {
        md: md.clone(),
        scope: MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap(),
        calls: Default::default(),
    };
    let guard = Some(WindowGuard {
        own: node(1),
        others: &[],
        fresh: Some(&fresh),
        membership: false,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::io::IO_PUBLISH_CONFLICT);
    assert_eq!(
        fresh.calls.load(std::sync::atomic::Ordering::SeqCst),
        0,
        "no scan before the lock"
    );
    nothing_written(&md, &ctx);
}

// ---- S6.29-P4b: the multi-holder product's lock-change fence with liveness ----

/// A [`FreshWindows`] double that also notes how many membership reads the store had answered when it scanned.
struct OrderFresh {
    inner: Fresh,
    membership_reads_at_scan: std::sync::Mutex<Vec<usize>>,
}

impl core::fmt::Debug for OrderFresh {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OrderFresh").finish_non_exhaustive()
    }
}

impl FreshWindows for OrderFresh {
    fn rows(
        &self,
    ) -> core::pin::Pin<
        Box<dyn core::future::Future<Output = Result<Vec<NodeWindow>, NvStxError>> + Send + '_>,
    > {
        let n = self.inner.md.0.lock().unwrap().membership_reads.len();
        self.membership_reads_at_scan.lock().unwrap().push(n);
        self.inner.rows()
    }
}

fn order_fresh(md: &Mem, ctx: &RequestContext) -> OrderFresh {
    OrderFresh {
        inner: Fresh {
            md: md.clone(),
            scope: MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap(),
            calls: Default::default(),
        },
        membership_reads_at_scan: Default::default(),
    }
}

/// A ClusterMembership record naming node 1 Active and node `n` in state `s` (a valid entry for its state).
fn membership_with(
    n: u8,
    s: nv_stx_metadata::records::cluster_membership::MemberState,
) -> nv_stx_metadata::records::cluster_membership::ClusterMembership {
    use nv_stx_metadata::records::cluster_membership::{ClusterMembership, Member, MemberState};
    let entry = |n: u8, s: MemberState| {
        let running = !s.declared();
        Member {
            node: node(n).as_bytes().to_vec(),
            state: s as i32,
            instance_generation: u64::from(running),
            protocol: u32::from(running),
            fenced_at_generation: 0,
            windowless_acks: false,
            pending_buckets: Vec::new(),
            pending_all: false,
        }
    };
    ClusterMembership {
        cluster_epoch: 1,
        protocol_floor: 1,
        created_on_empty: false,
        members: vec![entry(1, MemberState::Active), entry(n, s)],
    }
}

/// S6.29-P4b DENY/ALLOW (ruling 1, membership off): with `membership` on and no ClusterMembership record, node 2's row
/// listing the bucket (in `others` and in the fresh scan) counts as a live node's: the acquire is refused
/// `MD_AUTHORITY_UNAVAILABLE` (retryable 503) with nothing written. ALLOW: once node 2's row settles, it commits.
#[test]
fn p4b_product_lock_change_refuses_while_a_live_nodes_row_lists_the_bucket() {
    let (md, ctx) = setup(0);
    let b = bucket_ctx().bucket;
    seed_window(&md, &ctx, 2, &[b], 100, 90);
    let fresh = order_fresh(&md, &ctx);
    let others = [node(2)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
        fresh: Some(&fresh),
        membership: true,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    nothing_written(&md, &ctx);
    seed_window(&md, &ctx, 2, &[], 200, 200);
    let a = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap();
    assert_eq!(a.record.state, WriterLockState::Active);
}

/// S6.29-P4b ruling 2: node 2's row lists the bucket. With node 2 Fenced, Removed, Drained or Declared-api in the
/// record, the product fence skips the row (ALLOW: the acquire commits); with it Joining, Active, Draining or
/// Declared-seeded (a may-hold-ack member, whatever its lease) it refuses `MD_AUTHORITY_UNAVAILABLE`, nothing written.
/// PRESERVE: the bed fence (`membership` off) counts the row of a Fenced member too, and reads no record.
#[test]
fn p4b_only_rows_of_members_that_hold_no_ack_are_skipped_by_the_lock_change() {
    use nv_stx_metadata::records::cluster_membership::MemberState;
    let b = bucket_ctx().bucket;
    for (s, allowed) in [
        (MemberState::Fenced, true),
        (MemberState::Removed, true),
        (MemberState::Drained, true),
        (MemberState::DeclaredApi, true),
        (MemberState::Joining, false),
        (MemberState::Active, false),
        (MemberState::Draining, false),
        (MemberState::DeclaredSeeded, false),
    ] {
        let (md, ctx) = setup(0);
        seed_window(&md, &ctx, 2, &[b], 100, 90);
        md.0.lock().unwrap().membership = Some(membership_with(2, s));
        let fresh = order_fresh(&md, &ctx);
        let others = [node(2)];
        let guard = Some(WindowGuard {
            own: node(1),
            others: &others,
            fresh: Some(&fresh),
            membership: true,
        });
        let out = run_guarded(&md, &ctx, 8, &acquire_op(1), guard);
        if allowed {
            assert_eq!(
                out.unwrap_or_else(|e| panic!("{s:?}: {}", e.code()))
                    .record
                    .state,
                WriterLockState::Active,
                "{s:?}"
            );
        } else {
            assert_eq!(
                out.unwrap_err().code(),
                md::MD_AUTHORITY_UNAVAILABLE,
                "{s:?}"
            );
            nothing_written(&md, &ctx);
        }
    }
    let (md, ctx) = setup(0);
    seed_window(&md, &ctx, 2, &[b], 100, 90);
    md.0.lock().unwrap().membership = Some(membership_with(2, MemberState::Fenced));
    let fresh = order_fresh(&md, &ctx);
    let others = [node(2)];
    let guard = Some(WindowGuard {
        own: node(1),
        others: &others,
        fresh: Some(&fresh),
        membership: false,
    });
    let e = run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap_err();
    assert_eq!(e.code(), md::MD_AUTHORITY_UNAVAILABLE);
    assert!(
        md.0.lock().unwrap().membership_reads.is_empty(),
        "the bed reads no record"
    );
}

/// S6.29-P4b ruling 2 (the 0x22 read is in the lock transaction): with `membership` on, the record is read once per
/// attempt, through the lock transaction, while it already holds the bucket record locked, and before the fresh scan.
#[test]
fn p4b_the_membership_read_sits_inside_the_lock_transaction_after_the_bucket_lock() {
    let (md, ctx) = setup(0);
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let bk = BucketRecordKey {
        bucket: bucket_ctx().bucket,
    }
    .encode(&scope)
    .unwrap();
    let fresh = order_fresh(&md, &ctx);
    let guard = Some(WindowGuard {
        own: node(1),
        others: &[],
        fresh: Some(&fresh),
        membership: true,
    });
    run_guarded(&md, &ctx, 8, &acquire_op(1), guard).unwrap();
    let reads = md.0.lock().unwrap().membership_reads.clone();
    assert_eq!(reads.len(), 1, "one membership read, in the one attempt");
    assert!(
        reads.first().unwrap().contains(&bk),
        "the bucket record is locked before the 0x22 read"
    );
    assert_eq!(
        *fresh.membership_reads_at_scan.lock().unwrap(),
        vec![1],
        "the fresh scan after the 0x22 read"
    );
}

// ---- slice 3: use-site orphaning, owner reconcile and administrative break (SEAM-06 §3.7, §3.11) ----

/// The stored lock body and its header revision.
fn stored_rev(md: &Mem, ctx: &RequestContext) -> Option<(WriterLock, u64)> {
    read::<WriterLock>(
        md,
        ctx,
        &WriterLockKey {
            bucket: bucket_ctx().bucket,
            key: key(),
        },
    )
    .map(|v| (v.record, v.revision))
}

/// What a storage process saw of `r`, `elapsed_ms` ago.
fn seen(r: &WriterLockRecord, elapsed_ms: u64) -> Option<Observed> {
    Some(Observed {
        heartbeat_seq: r.heartbeat_seq,
        record_revision: r.record_revision,
        elapsed_ms,
    })
}

const DUE: u64 = DEFAULT_ORPHAN_AFTER_MS as u64;

const REASON: &str = "owner host lost (ticket 42)";

fn break_op(expected_counter: u64, observed: Option<Observed>) -> LockOp<'static> {
    LockOp::Break {
        expected_counter,
        reason: REASON,
        observed,
    }
}

fn reconcile_op(presented: &LockTokenPayload, observed: Option<Observed>) -> LockOp<'_> {
    LockOp::Reconcile {
        presented,
        session: session(0x51),
        idempotency_key_digest: [0x51; 32],
        token_key_generation: LockTokenKeyGeneration::FIRST,
        observed,
    }
}

/// INV-LK-36, no early orphaning. DENY: a break or reconcile right after acquire (no observation: a first sight), with
/// an observation 1 ms short of `orphan_after_ms`, or of another revision, is `LK_LOCK_HELD` with the record, its
/// revision and the `0x18` rows unchanged. [`observe`] reports the seq and revision the caller then records.
#[test]
fn no_early_orphaning_a_break_or_reconcile_without_a_due_observation_writes_nothing() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let before = stored_rev(&md, &ctx).unwrap();
    let p = payload(&a.record);
    let mut stale_rev = seen(&a.record, DUE);
    if let Some(o) = stale_rev.as_mut() {
        o.record_revision += 1;
    }
    for observed in [None, seen(&a.record, DUE - 1), stale_rev] {
        for op in [
            break_op(a.record.fencing_counter.get(), observed),
            reconcile_op(&p, observed),
        ] {
            let e = run(&md, &ctx, 8, &op).unwrap_err();
            assert_eq!(e.code(), lk::LK_LOCK_HELD, "{observed:?}");
            assert_eq!(stored_rev(&md, &ctx).unwrap(), before, "nothing written");
            assert!(
                index_row(&md, &ctx, 1) && !index_row(&md, &ctx, 2) && !index_row(&md, &ctx, 4)
            );
        }
    }
    let k = key();
    let o = block_on(observe(&md, &request(&ctx, bucket_ctx().bucket, &k, 8)))
        .unwrap()
        .expect("a lock record");
    assert_eq!(
        (o.state, o.heartbeat_seq, o.record_revision),
        (WriterLockState::Active, 0, before.1)
    );
}

/// ALLOW (INV-LK-08): with an observation of the current seq and revision at least `orphan_after_ms` old, a break
/// naming the counter commits active → orphaned → released in one write: counter + 1, revision + 1, the `0x18` row
/// moved from active to released with no orphaned row; the next acquire starts above it. DENY: another expected counter
/// is `LK_FENCED` with nothing written.
#[test]
fn a_due_break_releases_with_counter_plus_one_and_a_wrong_counter_is_fenced() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    let before = stored_rev(&md, &ctx).unwrap();
    for wrong in [c - 1, c + 1] {
        let e = run(&md, &ctx, 9, &break_op(wrong, seen(&a.record, DUE))).unwrap_err();
        assert_eq!(e.code(), lk::LK_FENCED, "expected {wrong}");
        assert_eq!(stored_rev(&md, &ctx).unwrap(), before, "nothing written");
    }
    // the break needs no owner: the caller passed admission under the decision's nvstx:WriterLockBreak
    let b = run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    assert!(b.commit_ts.is_some());
    assert_eq!(b.record.state, WriterLockState::Released);
    assert_eq!(b.record.fencing_counter.get(), c + 1);
    let (body, rev) = stored_rev(&md, &ctx).unwrap();
    assert_eq!((body.state, body.fencing_counter), (4, c + 1));
    assert_eq!(rev, before.1 + 1);
    assert_eq!(b.record.record_revision, rev);
    assert!(index_row(&md, &ctx, 4));
    assert!(!index_row(&md, &ctx, 1) && !index_row(&md, &ctx, 2));
    assert_eq!(
        acquire_by(&md, &ctx, 9, 2)
            .unwrap()
            .record
            .fencing_counter
            .get(),
        c + 2
    );
}

/// ALLOW (§3.7 "orphaned → reconcile reactivate"): the owner presenting its old token with a due observation
/// reactivates in one write: active, counter + 1, the new session, seq 0, revision + 1, the active row kept and no
/// orphaned row; the old token is then fenced for a heartbeat. DENY: another principal presenting the same token is
/// refused with nothing written.
#[test]
fn the_owner_reconciles_a_due_lock_and_another_principal_writes_nothing() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let old = payload(&a.record);
    let before = stored_rev(&md, &ctx).unwrap();
    let e = run(&md, &ctx, 9, &reconcile_op(&old, seen(&a.record, DUE))).unwrap_err();
    assert_eq!(e.code(), lk::LK_LOCK_HELD);
    assert_eq!(stored_rev(&md, &ctx).unwrap(), before, "nothing written");
    let r = run(&md, &ctx, 8, &reconcile_op(&old, seen(&a.record, DUE))).unwrap();
    assert!(r.commit_ts.is_some());
    assert_eq!(r.record.state, WriterLockState::Active);
    assert_eq!(
        r.record.fencing_counter.get(),
        a.record.fencing_counter.get() + 1
    );
    assert_eq!(r.record.owner_session, session(0x51));
    assert_eq!(r.record.owner_principal, principal(8));
    assert_eq!(r.record.heartbeat_seq, 0);
    let (body, rev) = stored_rev(&md, &ctx).unwrap();
    assert_eq!((body.state, body.owner_session), (1, vec![0x51; 16]));
    assert_eq!(rev, before.1 + 1);
    assert_eq!(r.record.record_revision, rev);
    assert!(index_row(&md, &ctx, 1) && !index_row(&md, &ctx, 2));
    let e = run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &old }).unwrap_err();
    assert_eq!(e.code(), lk::LK_FENCED);
    let new = payload(&r.record);
    assert!(run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &new }).is_ok());
}

/// The CAS of §3.11 step 3: a heartbeat that commits between the observation and the break advances the seq and the
/// revision, so the break's orphaning does not apply: `LK_LOCK_HELD`, with nothing written by the break.
#[test]
fn a_heartbeat_after_the_observation_defeats_the_orphaning() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let observed = seen(&a.record, DUE);
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap();
    let after_hb = stored_rev(&md, &ctx).unwrap();
    for op in [
        break_op(a.record.fencing_counter.get(), observed),
        reconcile_op(&p, observed),
    ] {
        let e = run(&md, &ctx, 8, &op).unwrap_err();
        assert_eq!(e.code(), lk::LK_LOCK_HELD);
        assert_eq!(stored_rev(&md, &ctx).unwrap(), after_hb, "nothing written");
        assert!(index_row(&md, &ctx, 1) && !index_row(&md, &ctx, 4));
    }
}

/// A break or reconcile of a key with no lock, or of a released one, is `LK_FENCED` and writes nothing.
#[test]
fn a_break_or_reconcile_of_no_lock_or_a_released_one_is_fenced() {
    let (md, ctx) = setup(0);
    let none = WriterLockRecord {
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
    let p = payload(&none);
    for op in [break_op(1, None), reconcile_op(&p, None)] {
        assert_eq!(run(&md, &ctx, 8, &op).unwrap_err().code(), lk::LK_FENCED);
        assert!(stored(&md, &ctx).is_none());
    }
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Release { presented: &p }).unwrap();
    let before = stored_rev(&md, &ctx).unwrap();
    for op in [break_op(1, None), reconcile_op(&p, None)] {
        assert_eq!(run(&md, &ctx, 8, &op).unwrap_err().code(), lk::LK_FENCED);
        assert_eq!(stored_rev(&md, &ctx).unwrap(), before);
    }
}

// ---- slice 3 step 2: lock.changed and the lk.writer_lock.* T1 records (SEAM-06 §3.18, §3.19) ----

/// What one lock transaction wrote to the outbox, read back through SEAM-03's outbox codec and each payload's own
/// decoder (independent of the producer's builders).
#[derive(Debug)]
enum Written {
    Changed(LockChangeEvent),
    Audit(Box<nv_stx_telemetry::audit::proto::AuditEvent>),
}

/// Every lock.changed and audit.required event in the outbox, in (partition, commit order) order.
fn written(md: &Mem, ctx: &RequestContext) -> Vec<Written> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope, p, 0).unwrap();
        for (_k, (b, _)) in s.rows.range(r.start..r.end) {
            let ev = OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION).unwrap();
            match ev.r#type.as_str() {
                "nvstx.lock.changed.v1" => {
                    out.push(Written::Changed(LockChangeEvent::decode(&ev.data).unwrap()));
                }
                "nvstx.audit.required.v1" => out.push(Written::Audit(Box::new(
                    nv_stx_telemetry::audit::decode(&ev.data)
                        .unwrap()
                        .event()
                        .clone(),
                ))),
                other => panic!("an unexpected outbox event {other}"),
            }
        }
    }
    out
}

/// The audit record's kind, its outcome as a code name ("" for succeeded), and whether it carries details.
fn audit_of(w: &Written) -> (u32, String, bool) {
    use nv_stx_telemetry::audit::proto::audit_outcome::Outcome;
    let Written::Audit(a) = w else {
        panic!("not an audit record: {w:?}")
    };
    let outcome = match a.outcome.as_ref().and_then(|o| o.outcome.as_ref()) {
        Some(Outcome::Succeeded(_)) => String::new(),
        Some(Outcome::Denied(d)) => d.reason.clone(),
        other => panic!("outcome {other:?}"),
    };
    // actor the caller's principal, target the bucket, the context's operation
    let t = a.target.as_ref().unwrap();
    assert_eq!(
        (t.resource_kind.as_str(), t.resource_id.as_slice()),
        ("bucket", bucket_ctx().bucket.as_bytes().as_slice())
    );
    assert_eq!(a.action, 1, "the context's operation code");
    (a.kind_code, outcome, a.details.is_some())
}

fn changed_of(w: &Written) -> &LockChangeEvent {
    let Written::Changed(c) = w else {
        panic!("not a lock.changed event: {w:?}")
    };
    c
}

use nv_stx_telemetry::audit::kinds as tk;

/// ALLOW: an acquire and a release each write exactly one `lock.changed` and one T1 record of its kind, in that order,
/// with no details; the change names the identity digest, the states, the counters, the owner, the session and the
/// actor. DENY: a heartbeat that only advances `heartbeat_seq` writes neither; a second acquire refused
/// `LK_LOCK_HELD` writes nothing. No event carries the key's bytes.
#[test]
fn acquire_and_release_write_one_change_and_one_audit_record_and_a_heartbeat_neither() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let w = written(&md, &ctx);
    assert_eq!(w.len(), 2, "{w:?}");
    let c = changed_of(&w[0]);
    assert_eq!(c.transition, LockTransition::Acquired);
    assert_eq!(
        (c.old_state, c.new_state, c.fencing_counter_old),
        (None, WriterLockState::Active, None)
    );
    assert_eq!(c.fencing_counter_new, a.record.fencing_counter);
    assert_eq!(
        (c.owner_principal, c.owner_session, c.actor),
        (principal(8), session(1), principal(8))
    );
    let ns = ctx.scope();
    let identity = nv_stx_locks::LockIdentity {
        tenant: ns.tenant,
        namespace: ns.namespace,
        bucket: bucket_ctx().bucket,
        key: key(),
    };
    assert_eq!(c.identity_digest, identity.digest());
    assert!(c.reason.is_empty());
    assert_eq!(
        audit_of(&w[1]),
        (tk::LK_WRITER_LOCK_ACQUIRED, String::new(), false)
    );
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap();
    assert_eq!(written(&md, &ctx).len(), 2, "a heartbeat writes no event");
    assert_eq!(
        acquire_by(&md, &ctx, 9, 2).unwrap_err().code(),
        lk::LK_LOCK_HELD
    );
    assert_eq!(written(&md, &ctx).len(), 2, "a refused acquire writes none");
    let p = payload(&stored_record(&md, &ctx));
    run(&md, &ctx, 8, &LockOp::Release { presented: &p }).unwrap();
    let w = written(&md, &ctx);
    assert_eq!(w.len(), 4);
    let c = changed_of(&w[2]);
    assert_eq!(c.transition, LockTransition::Released);
    assert_eq!(
        (c.old_state, c.new_state),
        (Some(WriterLockState::Active), WriterLockState::Released)
    );
    assert_eq!(c.fencing_counter_old, Some(a.record.fencing_counter));
    assert_eq!(
        audit_of(&w[3]),
        (tk::LK_WRITER_LOCK_RELEASED, String::new(), false)
    );
    for data in outbox_data(&md, &ctx) {
        assert!(
            !data.windows(KEY.len()).any(|x| x == KEY),
            "no event carries the key's bytes"
        );
    }
}

/// Every outbox event's `data`.
fn outbox_data(md: &Mem, ctx: &RequestContext) -> Vec<Vec<u8>> {
    use nv_stx_metadata::records::outbox::OutboxEvent;
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let s = md.0.lock().unwrap();
    let mut out = Vec::new();
    for p in 0..nv_stx_metadata::authority::OUTBOX_PARTITIONS {
        let r = nv_stx_metadata::authority::outbox_after_range(&scope, p, 0).unwrap();
        for (_k, (b, _)) in s.rows.range(r.start..r.end) {
            out.push(
                OutboxEvent::decode_body(b, OutboxEvent::SCHEMA_VERSION)
                    .unwrap()
                    .data,
            );
        }
    }
    out
}

/// The current record, decoded.
fn stored_record(md: &Mem, ctx: &RequestContext) -> WriterLockRecord {
    let (body, rev) = stored_rev(md, ctx).unwrap();
    to_record(&body, rev).unwrap()
}

/// ALLOW: a due break writes the orphaning's pair and then the break's (`lk.writer_lock.orphaned`, then `broken`), the
/// break's `lock.changed` carrying the request's reason and counter + 1. DENY: a break naming a stale counter
/// (`LK_FENCED`) and a break whose observation a heartbeat defeated (the CAS lost, `LK_LOCK_HELD`) write nothing.
#[test]
fn a_due_break_writes_the_orphaning_and_the_break_and_a_refused_one_nothing() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c0 = a.record.fencing_counter;
    // the CAS lost: a heartbeat after the observation
    let observed = seen(&a.record, DUE);
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Heartbeat { presented: &p }).unwrap();
    assert_eq!(
        run(&md, &ctx, 9, &break_op(c0.get(), observed))
            .unwrap_err()
            .code(),
        lk::LK_LOCK_HELD
    );
    assert_eq!(written(&md, &ctx).len(), 2, "the acquire's pair only");
    let now = stored_record(&md, &ctx);
    assert_eq!(
        run(&md, &ctx, 9, &break_op(c0.get() + 1, seen(&now, DUE)))
            .unwrap_err()
            .code(),
        lk::LK_FENCED
    );
    assert_eq!(
        written(&md, &ctx).len(),
        2,
        "a stale counter writes nothing"
    );
    run(&md, &ctx, 9, &break_op(c0.get(), seen(&now, DUE))).unwrap();
    let w = written(&md, &ctx);
    assert_eq!(w.len(), 6, "{w:?}");
    let o = changed_of(&w[2]);
    assert_eq!(o.transition, LockTransition::Orphaned);
    assert_eq!(
        (o.old_state, o.new_state),
        (Some(WriterLockState::Active), WriterLockState::Orphaned)
    );
    assert_eq!(
        (o.fencing_counter_old, o.fencing_counter_new),
        (Some(c0), c0)
    );
    assert!(o.reason.is_empty());
    assert_eq!(o.actor, principal(9));
    assert_eq!(
        audit_of(&w[3]),
        (tk::LK_WRITER_LOCK_ORPHANED, String::new(), false)
    );
    let b = changed_of(&w[4]);
    assert_eq!(b.transition, LockTransition::Broken);
    assert_eq!(
        (b.old_state, b.new_state),
        (Some(WriterLockState::Orphaned), WriterLockState::Released)
    );
    assert_eq!(b.fencing_counter_old, Some(c0));
    assert_eq!(b.fencing_counter_new.get(), c0.get() + 1);
    assert_eq!(b.reason, REASON);
    assert_eq!(
        audit_of(&w[5]),
        (tk::LK_WRITER_LOCK_BROKEN, String::new(), true)
    );
}

/// The principal an audit record names as its actor.
fn actor_of(w: &Written) -> Vec<u8> {
    let Written::Audit(a) = w else {
        panic!("not an audit record: {w:?}")
    };
    match a.actor.as_ref().and_then(|x| x.actor.as_ref()) {
        Some(nv_stx_telemetry::audit::proto::actor::Actor::Principal(p)) => p.principal_id.clone(),
        other => panic!("actor {other:?}"),
    }
}

/// The XO's ruling (a break is an administrative override). ALLOW/DENY: an owner's release and a break write different
/// audit kinds (`released`, `broken`), never the released kind for a break; the release names the owner and has no
/// details; the break names the breaker (not the owner) and carries the request's reason and the counter it named.
/// Neither record carries the key, a token, its fingerprint or a hash: the break's details are exactly the two fields.
#[test]
fn a_break_and_a_release_audit_apart_and_the_break_names_breaker_reason_and_counter() {
    use nv_stx_telemetry::audit::proto::audit_details::Details;
    // the owner's release
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let p = payload(&a.record);
    run(&md, &ctx, 8, &LockOp::Release { presented: &p }).unwrap();
    let w = written(&md, &ctx);
    let release = w.last().unwrap();
    assert_eq!(
        audit_of(release),
        (tk::LK_WRITER_LOCK_RELEASED, String::new(), false)
    );
    assert_eq!(actor_of(release), principal(8).as_bytes().to_vec());
    // a break of another lock by principal 9
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    let w = written(&md, &ctx);
    let kinds: Vec<u32> = w
        .iter()
        .filter(|x| matches!(x, Written::Audit(_)))
        .map(|x| audit_of(x).0)
        .collect();
    assert_eq!(
        kinds,
        [
            tk::LK_WRITER_LOCK_ACQUIRED,
            tk::LK_WRITER_LOCK_ORPHANED,
            tk::LK_WRITER_LOCK_BROKEN
        ]
    );
    assert!(!kinds.contains(&tk::LK_WRITER_LOCK_RELEASED));
    let brk = w.last().unwrap();
    assert_eq!(actor_of(brk), principal(9).as_bytes().to_vec());
    let Written::Audit(ev) = brk else {
        unreachable!()
    };
    match ev.details.as_ref().and_then(|d| d.details.as_ref()) {
        Some(Details::LkWriterLockBroken(b)) => {
            assert_eq!(b.reason, REASON);
            assert_eq!(b.expected_fencing_counter, c);
        }
        other => panic!("not the break's details: {other:?}"),
    }
}

/// ALLOW: the owner's due reconcile writes the orphaning's pair, then `lk.writer_lock.reconciled` with the new session
/// and counter + 1. DENY: another principal's reconcile (`LK_LOCK_HELD`) writes nothing.
#[test]
fn a_due_reconcile_writes_the_orphaning_and_the_reconcile_and_another_principals_nothing() {
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let old = payload(&a.record);
    assert_eq!(
        run(&md, &ctx, 9, &reconcile_op(&old, seen(&a.record, DUE)))
            .unwrap_err()
            .code(),
        lk::LK_LOCK_HELD
    );
    assert_eq!(written(&md, &ctx).len(), 2);
    run(&md, &ctx, 8, &reconcile_op(&old, seen(&a.record, DUE))).unwrap();
    let w = written(&md, &ctx);
    assert_eq!(w.len(), 6, "{w:?}");
    assert_eq!(changed_of(&w[2]).transition, LockTransition::Orphaned);
    assert_eq!(audit_of(&w[3]).0, tk::LK_WRITER_LOCK_ORPHANED);
    let r = changed_of(&w[4]);
    assert_eq!(r.transition, LockTransition::Reconciled);
    assert_eq!(
        (r.old_state, r.new_state),
        (Some(WriterLockState::Orphaned), WriterLockState::Active)
    );
    assert_eq!(r.owner_session, session(0x51));
    assert_eq!(
        r.fencing_counter_new.get(),
        a.record.fencing_counter.get() + 1
    );
    assert_eq!(
        audit_of(&w[5]),
        (tk::LK_WRITER_LOCK_RECONCILED, String::new(), false)
    );
}

/// ALLOW: a refused acquire's `lk.writer_lock.acquire_denied` is one T1 record, outcome denied with the LK code, no
/// details, and no `lock.changed`. DENY: for another bucket it is concealed and writes nothing; when the store cannot
/// begin a transaction it fails and writes nothing (the caller keeps its denial).
#[test]
fn an_acquire_denial_writes_one_denied_record_only() {
    let (md, ctx) = setup(0);
    acquire_by(&md, &ctx, 8, 1).unwrap();
    let k = key();
    let other = request(&ctx, BucketId::from_bytes([0x77; 16]).unwrap(), &k, 9);
    assert_eq!(
        block_on(audit_acquire_denied(&md, &other, lk::LK_LOCK_HELD))
            .unwrap_err()
            .code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    md.0.lock().unwrap().unavailable_begins = 1;
    let req = request(&ctx, bucket_ctx().bucket, &k, 9);
    assert!(block_on(audit_acquire_denied(&md, &req, lk::LK_LOCK_HELD)).is_err());
    assert_eq!(written(&md, &ctx).len(), 2, "nothing written");
    let req = request(&ctx, bucket_ctx().bucket, &k, 9);
    block_on(audit_acquire_denied(&md, &req, lk::LK_LOCK_HELD)).unwrap();
    let w = written(&md, &ctx);
    assert_eq!(w.len(), 3, "{w:?}");
    assert_eq!(
        audit_of(&w[2]),
        (
            tk::LK_WRITER_LOCK_ACQUIRE_DENIED,
            "LK_LOCK_HELD".to_owned(),
            false
        )
    );
    let Written::Audit(a) = &w[2] else {
        unreachable!()
    };
    match a.actor.as_ref().and_then(|x| x.actor.as_ref()) {
        Some(nv_stx_telemetry::audit::proto::actor::Actor::Principal(p)) => {
            assert_eq!(p.principal_id, principal(9).as_bytes().to_vec());
        }
        other => panic!("actor {other:?}"),
    }
}

/// SEAM-06 INV-LK-05, §3.9 "Multipart on a held object": the stale-writer publish of 20 November (an upload created and
/// filled with no token while another session held the key's lock completed once that lock was broken). No multipart
/// step carries a token yet, so while principal 8 holds the lock:
/// - DENY: a Create is `LK_LOCK_HELD` with nothing written; a part (plain path) is `LK_LOCK_HELD` with nothing written;
///   an order-ruled part, answered before its publication, is `Orphaned`, never stored; Complete stays `LK_LOCK_HELD`.
/// - ALLOW: Create with no lock; once principal 9's break releases the lock, Create and the parts go through.
/// - S5.12 step 2a: the Complete of the upload created before that lock is `LK_FENCED` (its pinned writer fence is the
///   absent record, the record is now released at the break's counter), as
///   [`a_lock_held_since_create_fences_a_tokenless_complete_after_its_break`] proves for the race itself.
#[test]
fn a_held_lock_refuses_tokenless_multipart_create_and_parts_and_a_released_one_admits_them() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::PartFate;
    use crate::pipeline::multipart::tests::{E1, E2, complete, create, part_at, part_with};
    fn written(md: &Mem) -> (usize, usize) {
        let s = md.0.lock().unwrap();
        (s.rows.len(), s.commits)
    }
    let code = |r: Result<(), NvStxError>| r.unwrap_err().code();

    // Create under a held lock
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let before = written(&md);
    assert_eq!(code(create(&md, &ctx, KEY)), lk::LK_LOCK_HELD);
    assert_eq!(written(&md), before, "a refused Create writes nothing");
    let c = a.record.fencing_counter.get();
    let b = run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    assert_eq!(b.record.state, WriterLockState::Released);
    create(&md, &ctx, KEY).expect("a released lock admits Create");

    // parts and Complete of an upload created with no lock, under a lock acquired after it
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("no lock admits Create");
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let before = written(&md);
    assert_eq!(
        part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1)
            .map(|_| ())
            .unwrap_err()
            .code(),
        lk::LK_LOCK_HELD
    );
    assert_eq!(written(&md), before, "a refused part writes nothing");
    assert_eq!(part_at(&md, &ctx, 3, 0x23, 0x33, 7).1, PartFate::Orphaned);
    let c = a.record.fencing_counter.get();
    run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1 after the release");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2 after the release");
    assert_eq!(
        complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)
            .map(|_| ())
            .unwrap_err()
            .code(),
        lk::LK_FENCED,
        "S5.12 step 2a: a lock was held on the key since Create"
    );
}

use crate::pipeline::multipart::CompleteOutcome;
use nv_stx_metadata::authority::MultipartUploadKey;
use nv_stx_metadata::records::multipart::{MultipartUpload, UploadState};

/// S5.12 step 2a: the upload row of [`crate::pipeline::multipart::tests::create`]'s upload.
fn upload_row(md: &Mem, ctx: &RequestContext) -> MultipartUpload {
    read::<MultipartUpload>(
        md,
        ctx,
        &MultipartUploadKey {
            bucket: bucket_ctx().bucket,
            upload: crate::pipeline::multipart::tests::upload_id(),
        },
    )
    .unwrap()
    .record
}

/// S5.12 step 2a: KEY's object head, if any.
fn head_row(md: &Mem, ctx: &RequestContext) -> Option<ObjectHead> {
    read::<ObjectHead>(
        md,
        ctx,
        &ObjectHeadKey {
            bucket: bucket_ctx().bucket,
            key: key(),
        },
    )
    .map(|v| v.record)
}

/// The rows and commits of `md`, unchanged by a refusal that writes nothing.
fn written_rows(md: &Mem) -> (usize, usize) {
    let s = md.0.lock().unwrap();
    (s.rows.len(), s.commits)
}

/// SEAM-06 INV-LK-05, §3.9 "the upload record pins WriterFenceRef; completion requires the pinned fence to equal the
/// current record" (S5.12 step 2a): the residual race of #3474. A part's snapshot read sees no lock, a lock is then
/// acquired and the part commits under it; after a break releases that lock, a token-less Complete passed
/// `Guard::NoWriterLock` (released admits) and published bytes staged under the lock. The double runs one transaction at
/// a time, so the parts commit before the acquire here: at the record level the same history (Create, parts with no
/// lock seen, acquire, break), which is all the pin and Complete see.
/// - DENY: Create pins the absent record; both parts commit; principal 8 acquires; principal 9 breaks (released,
///   counter + 1); the token-less Complete is `LK_FENCED` with nothing written, no head, the upload still `Initiated`;
///   an ordered (acked) Complete of the same parts is `LK_FENCED` too.
/// - DENY: the same after the lock was broken, re-acquired by principal 9 and released by it (counter + 2).
#[test]
fn a_lock_held_since_create_fences_a_tokenless_complete_after_its_break() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{E1, E2, complete, create, ordered, part_with, plan};
    use nv_stx_metadata::records::writer_lock::WriterFencePin;
    let code = |r: Result<CompleteOutcome, NvStxError>| r.map(|_| ()).unwrap_err().code();

    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("no lock admits Create");
    assert_eq!(
        upload_row(&md, &ctx).writer_fence,
        WriterFencePin::Absent.to_bytes(),
        "Create pins the absent record"
    );
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1, no lock seen");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2, no lock seen");
    let acked = plan(&md, &ctx, &[(1, E1), (2, E2)]).expect("the acked Complete's plan");
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    let b = run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    assert_eq!(b.record.state, WriterLockState::Released);
    let before = written_rows(&md);
    assert_eq!(
        code(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)),
        lk::LK_FENCED
    );
    assert_eq!(
        ordered(&md, &ctx, &acked, 0xC7, 1).unwrap_err().code(),
        lk::LK_FENCED
    );
    assert_eq!(
        written_rows(&md),
        before,
        "a fenced Complete writes nothing"
    );
    assert!(head_row(&md, &ctx).is_none(), "nothing published");
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Initiated
    );

    // broken, then re-acquired and released by principal 9: the record is released again, at another counter
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("no lock admits Create");
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2");
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    let r = acquire_by(&md, &ctx, 9, 2).unwrap();
    let p = payload(&r.record);
    let released = run(&md, &ctx, 9, &LockOp::Release { presented: &p }).unwrap();
    assert_eq!(released.record.state, WriterLockState::Released);
    let before = written_rows(&md);
    assert_eq!(
        code(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)),
        lk::LK_FENCED
    );
    assert_eq!(
        written_rows(&md),
        before,
        "a fenced Complete writes nothing"
    );
    assert!(head_row(&md, &ctx).is_none(), "nothing published");
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Initiated
    );
}

/// SEAM-06 INV-LK-05, S5.12 step 2a, the legitimate cases the pin keeps:
/// - ALLOW: Create with no lock ever taken on the key, the parts, then Complete (and, on a second upload, an ordered
///   Complete) publish.
/// - ALLOW: Create after a lock was acquired and broken pins the record released at the break's counter; with the
///   record unchanged since, the parts and Complete publish.
#[test]
fn an_unchanged_writer_lock_record_since_create_admits_complete() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{E1, E2, complete, create, ordered, part_with, plan};
    use nv_stx_metadata::records::writer_lock::WriterFencePin;

    // no lock ever: two-sync Complete
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("Create");
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2");
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6).expect("Complete with no lock ever");
    assert!(head_row(&md, &ctx).is_some_and(|h| !h.current.is_empty()));
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Completed
    );

    // no lock ever: the ordered (acked) Complete
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("Create");
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2");
    let acked = plan(&md, &ctx, &[(1, E1), (2, E2)]).expect("plan");
    ordered(&md, &ctx, &acked, 0xC7, 1).expect("ordered Complete with no lock ever");
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Completed
    );

    // Create after a broken lock: the pin is the released record, unchanged at Complete
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    let b = run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    assert_eq!(b.record.state, WriterLockState::Released);
    create(&md, &ctx, KEY).expect("a released lock admits Create");
    assert_eq!(
        upload_row(&md, &ctx).writer_fence,
        WriterFencePin::Released {
            fencing_counter: b.record.fencing_counter.get()
        }
        .to_bytes(),
        "Create pins the released record at its counter"
    );
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2");
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6).expect("Complete, record unchanged");
    assert!(head_row(&md, &ctx).is_some_and(|h| !h.current.is_empty()));
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Completed
    );
}

/// S5.12 step 2a: an upload created before the pin (an empty `writer_fence`, as every upload before this change) is
/// not pinned: its Complete keeps only `Guard::NoWriterLock`, today's behaviour (released admits).
#[test]
fn an_upload_created_before_the_pin_keeps_the_guard_only() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{E1, E2, complete, create, part_with};
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("Create");
    // rewrite the row as a pre-pin binary wrote it
    {
        let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
        let k = MultipartUploadKey {
            bucket: bucket_ctx().bucket,
            upload: crate::pipeline::multipart::tests::upload_id(),
        }
        .encode(&scope)
        .unwrap();
        let mut u = upload_row(&md, &ctx);
        u.writer_fence = Vec::new();
        let mut body = Vec::new();
        u.encode_body(&mut body).unwrap();
        let mut s = md.0.lock().unwrap();
        let rev = s.rows.get(&k).map_or(1, |r| r.1);
        s.rows.insert(k, (body, rev));
    }
    part_with(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1).expect("part 1");
    part_with(&md, &ctx, 2, (0x22, 0x32), 7, E2).expect("part 2");
    let a = acquire_by(&md, &ctx, 8, 1).unwrap();
    let c = a.record.fencing_counter.get();
    run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)
        .expect("not pinned: the released lock admits, as before step 2a");
}

/// S5.12 step 2b: the holding an opened token of `r`'s lock names, presented by `ctx`'s principal (as storage's
/// `open_put_lock` builds it: the token's fence, the request's principal).
fn held_by(r: &WriterLockRecord, ctx: &RequestContext) -> crate::pipeline::publication::HeldWriter {
    crate::pipeline::publication::HeldWriter {
        fence: nv_stx_types::generation::WriterFenceRef {
            identity_digest: [0x1D; 32],
            fencing_counter: r.fencing_counter,
            session: r.owner_session,
            namespace_epoch: r.acquired_epoch,
        },
        owner: ctx.principal().principal,
    }
}

/// The principal byte of `context()` (`publication::tests::context_principal`'s default), the lock owner of these
/// tests' holder.
const OWNER_BYTE: u8 = 6;

/// SEAM-06 INV-LK-05, §3.9 "Multipart on a held object" (S5.12 step 2b), the holder's own multipart upload:
/// - ALLOW: principal 6 acquires; presenting its token it creates (the upload pins the held form: its counter and
///   session), uploads two parts and completes under its own lock: the object publishes, the upload is `Completed`, and
///   the lock is still the holder's, active and unchanged.
/// - ALLOW: an answered (order-ruled) part of the holder is `Stored`, never orphaned.
/// - PRESERVE: a token-less Create on the same held key stays `LK_LOCK_HELD` (#3474).
#[test]
fn the_holder_creates_uploads_parts_and_completes_under_its_own_lock() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::PartFate;
    use crate::pipeline::multipart::tests::{
        E1, E2, complete_held, create, create_held, part_at_as, part_held,
    };
    use nv_stx_metadata::records::writer_lock::WriterFencePin;

    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, OWNER_BYTE, 1).unwrap();
    let held = held_by(&a.record, &ctx);
    assert_eq!(
        create(&md, &ctx, KEY).unwrap_err().code(),
        lk::LK_LOCK_HELD,
        "PRESERVE: a token-less Create on the held key"
    );
    create_held(&md, &ctx, KEY, &held).expect("the holder's Create");
    assert_eq!(
        upload_row(&md, &ctx).writer_fence,
        WriterFencePin::Held {
            fencing_counter: a.record.fencing_counter.get(),
            session: *a.record.owner_session.as_bytes(),
        }
        .to_bytes(),
        "Create pins the holder's holding"
    );
    part_held(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &held).expect("the holder's part 1");
    part_held(&md, &ctx, 2, (0x22, 0x32), 7, E2, &held).expect("the holder's part 2");
    assert_eq!(
        part_at_as(&md, &ctx, 3, (0x23, 0x33), 7, Some(held)).1,
        PartFate::Stored,
        "the holder's answered part"
    );
    complete_held(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6, &held)
        .expect("the holder's Complete under its own lock");
    assert!(head_row(&md, &ctx).is_some_and(|h| !h.current.is_empty()));
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Completed
    );
    let still = stored(&md, &ctx).unwrap();
    assert_eq!(still.state, 1, "the lock is still active");
    assert_eq!(still.fencing_counter, a.record.fencing_counter.get());
}

/// SEAM-06 INV-LK-05, S5.12 step 2b DENY, nothing written each time:
/// - another principal presenting the holder's token (principal 8, the lock principal 6's): Create, a part and Complete
///   are each `LK_LOCK_HELD` (§3.9 row 6), an answered part `Orphaned`;
/// - a stale token after a break (principal 9 breaks principal 6's lock): Create, a part and the holder's Complete are
///   `LK_FENCED` (row 4), an answered part `Orphaned`; a token presented for a key with no lock record is `LK_FENCED`;
/// - a token-less Complete of the holder's upload: `LK_LOCK_HELD` while the lock is held, `LK_FENCED` once it is broken
///   (the held pin is not the released record).
#[test]
fn another_principals_or_a_stale_token_never_creates_stages_or_completes() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::PartFate;
    use crate::pipeline::multipart::tests::{
        E1, E2, complete, complete_held, create_held, part_at_as, part_held,
    };
    use crate::pipeline::publication::tests::context_as;
    let code = |r: Result<CompleteOutcome, NvStxError>| r.map(|_| ()).unwrap_err().code();
    let part_code = |r: Result<crate::pipeline::multipart::PartOutcome, NvStxError>| {
        r.map(|_| ()).unwrap_err().code()
    };

    // the holder's upload with two parts, under principal 6's lock
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, OWNER_BYTE, 1).unwrap();
    let held = held_by(&a.record, &ctx);
    create_held(&md, &ctx, KEY, &held).expect("the holder's Create");
    part_held(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &held).expect("part 1");
    part_held(&md, &ctx, 2, (0x22, 0x32), 7, E2, &held).expect("part 2");

    // another principal presenting it
    let other = context_as(8);
    let stolen = held_by(&a.record, &other);
    let before = written_rows(&md);
    assert_eq!(
        create_held(&md, &other, KEY, &stolen).unwrap_err().code(),
        lk::LK_LOCK_HELD
    );
    assert_eq!(
        part_code(part_held(&md, &other, 3, (0x23, 0x33), 7, E2, &stolen)),
        lk::LK_LOCK_HELD
    );
    assert_eq!(
        code(complete_held(
            &md,
            &other,
            KEY,
            &[(1, E1), (2, E2)],
            0xC6,
            &stolen
        )),
        lk::LK_LOCK_HELD
    );
    // the token-less Complete of the holder's upload while the lock is held
    assert_eq!(
        code(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)),
        lk::LK_LOCK_HELD
    );
    assert_eq!(written_rows(&md), before, "nothing written");
    assert_eq!(
        part_at_as(&md, &other, 4, (0x24, 0x34), 7, Some(stolen)).1,
        PartFate::Orphaned
    );

    // principal 9 breaks the lock: the holder's token is stale
    let c = a.record.fencing_counter.get();
    run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
    let before = written_rows(&md);
    assert_eq!(
        create_held(&md, &ctx, KEY, &held).unwrap_err().code(),
        lk::LK_FENCED
    );
    assert_eq!(
        part_code(part_held(&md, &ctx, 5, (0x25, 0x35), 7, E2, &held)),
        lk::LK_FENCED
    );
    assert_eq!(
        code(complete_held(
            &md,
            &ctx,
            KEY,
            &[(1, E1), (2, E2)],
            0xC6,
            &held
        )),
        lk::LK_FENCED
    );
    // the token-less Complete of the holder's upload once the lock is broken
    assert_eq!(
        code(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)),
        lk::LK_FENCED
    );
    assert_eq!(written_rows(&md), before, "nothing written");
    assert!(head_row(&md, &ctx).is_none(), "nothing published");
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Initiated
    );
    assert_eq!(
        part_at_as(&md, &ctx, 6, (0x26, 0x36), 7, Some(held)).1,
        PartFate::Orphaned
    );

    // a token presented for a key with no lock record
    let (md, ctx) = setup(0);
    let before = written_rows(&md);
    assert_eq!(
        create_held(&md, &ctx, KEY, &held).unwrap_err().code(),
        lk::LK_FENCED
    );
    assert_eq!(written_rows(&md), before, "nothing written");
}

/// OLD PEER (S5.12 step 2b, the XO's required case; SEAM-08 UploadTarget 7, PartTarget 8 and CompleteTarget 10 carry the
/// holder's token with no feature bit): a storage that ignores the new field runs each step token-less (`writer`
/// `None`) while the holder's lock is held. DENY, nothing written or published each time:
/// - the holder's Create is `LK_LOCK_HELD`;
/// - on the holder's upload (created with its token, two parts staged under it), a token-less part is `LK_LOCK_HELD`
///   and an answered one on the ordered path `Orphaned`;
/// - the token-less Complete of that upload is `LK_LOCK_HELD`: no head, the upload still `Initiated`.
///
/// PRESERVE: the same steps with the token (the new storage) create, stage and complete.
#[test]
fn old_peer_storage_dropping_the_holders_token_never_creates_stages_or_completes() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::PartFate;
    use crate::pipeline::multipart::tests::{
        E1, E2, complete, complete_held, create, create_held, part_at_as, part_held, part_with,
    };
    let code = |r: Result<CompleteOutcome, NvStxError>| r.map(|_| ()).unwrap_err().code();

    // the holder's Create, its token dropped
    let (md, ctx) = setup(0);
    let a = acquire_by(&md, &ctx, OWNER_BYTE, 1).unwrap();
    let held = held_by(&a.record, &ctx);
    let before = written_rows(&md);
    assert_eq!(create(&md, &ctx, KEY).unwrap_err().code(), lk::LK_LOCK_HELD);
    assert_eq!(
        written_rows(&md),
        before,
        "a dropped-token Create writes nothing"
    );

    // the holder's upload, created and filled with its token; then its steps arrive with the token dropped
    create_held(&md, &ctx, KEY, &held).expect("PRESERVE: the holder's Create with its token");
    part_held(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &held).expect("PRESERVE: part 1");
    part_held(&md, &ctx, 2, (0x22, 0x32), 7, E2, &held).expect("PRESERVE: part 2");
    let before = written_rows(&md);
    assert_eq!(
        part_with(&md, &ctx, 3, (0x23, 0x33), 7, E2)
            .map(|_| ())
            .unwrap_err()
            .code(),
        lk::LK_LOCK_HELD,
        "a dropped-token part"
    );
    assert_eq!(
        code(complete(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6)),
        lk::LK_LOCK_HELD,
        "a dropped-token Complete"
    );
    assert_eq!(written_rows(&md), before, "nothing written");
    assert!(head_row(&md, &ctx).is_none(), "nothing published");
    assert_eq!(
        upload_row(&md, &ctx).upload_state().unwrap(),
        UploadState::Initiated
    );
    assert_eq!(
        part_at_as(&md, &ctx, 4, (0x24, 0x34), 7, None).1,
        PartFate::Orphaned,
        "a dropped-token part on the ordered path"
    );

    // PRESERVE: the new storage's Complete, with the token, publishes the holder's upload
    complete_held(&md, &ctx, KEY, &[(1, E1), (2, E2)], 0xC6, &held)
        .expect("the holder's Complete with its token");
    assert!(head_row(&md, &ctx).is_some_and(|h| !h.current.is_empty()));
}

/// SEAM-06 INV-LK-05, §3.9 rows 7-9 (S5.12 step 2b): completion requires the pinned holding to be the current one.
/// DENY (`LK_FENCED`, nothing written, nothing published, the upload still `Initiated`):
/// - the holder's upload after a break and a re-acquire by principal 9: principal 9's Complete with its own valid token
///   (another holding than the Create's), and the old holder's with its stale token;
/// - the same after the old holder itself re-acquired: its new token is another holding than the Create's;
/// - an upload created with no token before principal 6 locked the key, then filled and completed by the holder.
#[test]
fn a_holders_upload_completes_only_under_the_holding_it_was_created_under() {
    use crate::pipeline::multipart::MIN_PART_SIZE;
    use crate::pipeline::multipart::tests::{
        E1, E2, complete_held, create, create_held, part_held,
    };
    use crate::pipeline::publication::tests::context_as;
    let code = |r: Result<CompleteOutcome, NvStxError>| r.map(|_| ()).unwrap_err().code();
    let fenced = |md: &Mem, ctx: &RequestContext, w: &crate::pipeline::publication::HeldWriter| {
        let before = written_rows(md);
        assert_eq!(
            code(complete_held(md, ctx, KEY, &[(1, E1), (2, E2)], 0xC6, w)),
            lk::LK_FENCED
        );
        assert_eq!(written_rows(md), before, "nothing written");
        assert!(head_row(md, ctx).is_none(), "nothing published");
        assert_eq!(
            upload_row(md, ctx).upload_state().unwrap(),
            UploadState::Initiated
        );
    };
    let holders_upload = || {
        let (md, ctx) = setup(0);
        let a = acquire_by(&md, &ctx, OWNER_BYTE, 1).unwrap();
        let held = held_by(&a.record, &ctx);
        create_held(&md, &ctx, KEY, &held).expect("the holder's Create");
        part_held(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &held).expect("part 1");
        part_held(&md, &ctx, 2, (0x22, 0x32), 7, E2, &held).expect("part 2");
        let c = a.record.fencing_counter.get();
        run(&md, &ctx, 9, &break_op(c, seen(&a.record, DUE))).unwrap();
        (md, ctx, held)
    };

    // broken, then re-acquired by principal 9
    let (md, ctx, held) = holders_upload();
    let nine = context_as(9);
    let r = acquire_by(&md, &ctx, 9, 2).unwrap();
    fenced(&md, &nine, &held_by(&r.record, &nine));
    fenced(&md, &ctx, &held);

    // broken, then re-acquired by the old holder itself
    let (md, ctx, _) = holders_upload();
    let r = acquire_by(&md, &ctx, OWNER_BYTE, 3).unwrap();
    fenced(&md, &ctx, &held_by(&r.record, &ctx));

    // created with no token before the lock, then filled and completed by the holder
    let (md, ctx) = setup(0);
    create(&md, &ctx, KEY).expect("no lock admits Create");
    let a = acquire_by(&md, &ctx, OWNER_BYTE, 1).unwrap();
    let held = held_by(&a.record, &ctx);
    part_held(&md, &ctx, 1, (0x21, 0x31), MIN_PART_SIZE, E1, &held).expect("part 1");
    part_held(&md, &ctx, 2, (0x22, 0x32), 7, E2, &held).expect("part 2");
    fenced(&md, &ctx, &held);
}
