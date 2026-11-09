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
