// CT-LK-03 of SEAM-06 (writer-lock transition table, §3.7, unit; the acquire/heartbeat/release rows, and slice 3's
// orphaning, owner reconcile and administrative break) and the unit part of CT-LK-08 (an orphaned lock is never
// reactivated by a heartbeat, and orphaning needs an unchanged seq over local elapsed time; INV-LK-06, -07, -36). Each
// refusal is compared with its registered LK_* code (SEAM-06 §6.2).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use nv_stx_locks::time::UnixMillis;
use nv_stx_locks::writer::FORMAT_VERSION;
use nv_stx_locks::{
    AcquireRequest, ClientSessionLabel, LkRefusal, LockIdentity, LockKind, LockTokenPayload,
    ReconcileRequest, Transition, WriterLockRecord, WriterLockState, acquire, break_lock,
    heartbeat, orphan, reconcile, release,
};
use nv_stx_types::generation::{LockPolicyGeneration, LockTokenKeyGeneration, NamespaceEpoch};
use nv_stx_types::id::{BucketId, LockSessionId, NamespaceId, PrincipalId, TenantId};
use nv_stx_types::name::ObjectKey;

fn principal(b: u8) -> PrincipalId {
    PrincipalId::from_bytes([b; 16]).unwrap()
}
fn session(b: u8) -> LockSessionId {
    LockSessionId::from_bytes([b; 16]).unwrap()
}
fn epoch(v: u64) -> NamespaceEpoch {
    NamespaceEpoch::new(v).unwrap()
}
fn at(ms: i64) -> UnixMillis {
    UnixMillis::from_millis(ms)
}

const ALICE: u8 = 0xA1;
const BOB: u8 = 0xB0;
const EPOCH: u64 = 7;

fn identity() -> LockIdentity {
    LockIdentity {
        tenant: TenantId::from_bytes([0x11; 16]).unwrap(),
        namespace: NamespaceId::from_bytes([0x22; 16]).unwrap(),
        bucket: BucketId::from_bytes([0x42; 16]).unwrap(),
        key: ObjectKey::from_wire_bytes(b"dir/obj").unwrap(),
    }
}

fn req(who: u8, sess: u8, idem: u8) -> AcquireRequest {
    AcquireRequest {
        principal: principal(who),
        session: session(sess),
        client_session_label: ClientSessionLabel::new("workstation-3"),
        idempotency_key_digest: [idem; 32],
        namespace_epoch: epoch(EPOCH),
        lock_policy_generation: LockPolicyGeneration::FIRST,
        token_key_generation: LockTokenKeyGeneration::FIRST,
        base_generation: None,
        heartbeat_interval_ms: 10_000,
        orphan_after_ms: 60_000,
        now: at(1_000),
    }
}

fn token_of(rec: &WriterLockRecord) -> LockTokenPayload {
    rec.token_payload(&identity(), 1_000)
}

fn acquired(who: u8, sess: u8) -> WriterLockRecord {
    let t = acquire(None, 0, &req(who, sess, 1)).unwrap();
    assert!(t.changed);
    t.record
}

fn expect_err(r: Result<Transition, LkRefusal>, want: LkRefusal, code: &str) {
    let got = r.unwrap_err();
    assert_eq!(got, want);
    assert_eq!(got.code().name(), Some(code));
}

#[test]
fn ct_lk_03_acquire_heartbeat_release_happy_path() {
    let rec = acquired(ALICE, 1);
    assert_eq!(rec.format_version, FORMAT_VERSION);
    assert_eq!(rec.kind, LockKind::Workflow);
    assert_eq!(rec.state, WriterLockState::Active);
    assert_eq!(rec.fencing_counter.get(), 1);
    assert_eq!(rec.heartbeat_seq, 0);
    assert_eq!(rec.record_revision, 1);
    assert_eq!(rec.acquired_epoch, epoch(EPOCH));

    let tok = token_of(&rec);
    let hb = heartbeat(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)).unwrap();
    assert!(hb.changed);
    assert_eq!(hb.record.heartbeat_seq, 1);
    assert_eq!(hb.record.record_revision, 2);
    assert_eq!(hb.record.fencing_counter, rec.fencing_counter);
    assert_eq!(hb.record.state, WriterLockState::Active);
    assert_eq!(hb.record.last_heartbeat_at, at(2_000));

    let rel = release(&hb.record, &tok, principal(ALICE), epoch(EPOCH), at(3_000)).unwrap();
    assert!(rel.changed);
    assert_eq!(rel.record.state, WriterLockState::Released);
    // INV-LK-03: the tombstone keeps the counter
    assert_eq!(rel.record.fencing_counter, rec.fencing_counter);
    assert_eq!(rel.record.record_revision, 3);

    // §3.12 rule 3: the same token against its own tombstone is the original success, nothing to write
    let again = release(&rel.record, &tok, principal(ALICE), epoch(EPOCH), at(4_000)).unwrap();
    assert!(!again.changed);
    assert_eq!(again.record, rel.record);
}

#[test]
fn ct_lk_03_acquire_counter_uses_floor() {
    let t = acquire(None, 41, &req(ALICE, 1, 1)).unwrap();
    assert_eq!(t.record.fencing_counter.get(), 42);
    // counter overflow refuses, never wraps
    expect_err(
        acquire(None, u64::MAX, &req(ALICE, 1, 1)),
        LkRefusal::UnsupportedRecord,
        "LK_UNSUPPORTED_RECORD",
    );
}

#[test]
fn ct_lk_03_second_acquire_while_active_is_held() {
    let rec = acquired(ALICE, 1);
    expect_err(
        acquire(Some(&rec), 0, &req(BOB, 2, 9)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    // the owner with a different idempotency key is held too: one session per identity
    expect_err(
        acquire(Some(&rec), 0, &req(ALICE, 2, 9)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    // another principal reusing the owner's idempotency key gets no replay
    expect_err(
        acquire(Some(&rec), 0, &req(BOB, 2, 1)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
}

#[test]
fn ct_lk_03_acquire_replay_returns_the_existing_lock_unchanged() {
    let rec = acquired(ALICE, 1);
    let t = acquire(Some(&rec), 0, &req(ALICE, 3, 1)).unwrap();
    assert!(!t.changed);
    assert_eq!(t.record, rec);
    assert_eq!(t.record.owner_session, session(1));
}

#[test]
fn ct_lk_03_released_lock_reacquired_by_another_principal_gets_counter_plus_one() {
    let rec = acquired(ALICE, 1);
    let tok = token_of(&rec);
    let rel = release(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000))
        .unwrap()
        .record;
    let bob = acquire(Some(&rel), 0, &req(BOB, 2, 7)).unwrap();
    assert!(bob.changed);
    assert_eq!(bob.record.state, WriterLockState::Active);
    assert_eq!(bob.record.owner_principal, principal(BOB));
    assert_eq!(bob.record.owner_session, session(2));
    assert_eq!(
        bob.record.fencing_counter.get(),
        rec.fencing_counter.get() + 1
    );
    assert_eq!(bob.record.record_revision, rel.record_revision + 1);
    // a floor above the tombstone wins
    let high = acquire(Some(&rel), 100, &req(BOB, 2, 7)).unwrap();
    assert_eq!(high.record.fencing_counter.get(), 101);
    // Alice's old token is fenced against Bob's lock (same principal check fails first: held)
    expect_err(
        heartbeat(&bob.record, &tok, principal(ALICE), epoch(EPOCH), at(3_000)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
}

#[test]
fn ct_lk_03_heartbeat_after_release_is_refused() {
    let rec = acquired(ALICE, 1);
    let tok = token_of(&rec);
    let rel = release(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000))
        .unwrap()
        .record;
    expect_err(
        heartbeat(&rel, &tok, principal(ALICE), epoch(EPOCH), at(3_000)),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
}

#[test]
fn ct_lk_08_orphaned_lock_is_never_reactivated_by_heartbeat() {
    let mut rec = acquired(ALICE, 1);
    let tok = token_of(&rec);
    rec.state = WriterLockState::Orphaned;
    let before = rec.clone();
    expect_err(
        heartbeat(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)),
        LkRefusal::LockOrphaned,
        "LK_LOCK_ORPHANED",
    );
    expect_err(
        release(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)),
        LkRefusal::LockOrphaned,
        "LK_LOCK_ORPHANED",
    );
    expect_err(
        acquire(Some(&rec), 0, &req(BOB, 2, 2)),
        LkRefusal::LockOrphaned,
        "LK_LOCK_ORPHANED",
    );
    assert_eq!(rec, before);

    rec.state = WriterLockState::RecoveryBlocked;
    expect_err(
        heartbeat(&rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)),
        LkRefusal::LockRecoveryBlocked,
        "LK_LOCK_RECOVERY_BLOCKED",
    );
    expect_err(
        acquire(Some(&rec), 0, &req(ALICE, 2, 1)),
        LkRefusal::LockRecoveryBlocked,
        "LK_LOCK_RECOVERY_BLOCKED",
    );
}

#[test]
fn ct_lk_03_heartbeat_by_another_principal_with_well_formed_payload_is_refused() {
    let rec = acquired(ALICE, 1);
    let before = rec.clone();
    // Bob presents a well-formed payload naming himself, Alice's session and counter: held, record unchanged
    let mut forged = token_of(&rec);
    forged.owner_principal_id = principal(BOB);
    expect_err(
        heartbeat(&rec, &forged, principal(BOB), epoch(EPOCH), at(2_000)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    // Bob presents Alice's genuine token: still held (a token is bound to its principal)
    expect_err(
        heartbeat(
            &rec,
            &token_of(&rec),
            principal(BOB),
            epoch(EPOCH),
            at(2_000),
        ),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    expect_err(
        release(
            &rec,
            &token_of(&rec),
            principal(BOB),
            epoch(EPOCH),
            at(2_000),
        ),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    assert_eq!(rec, before);
}

#[test]
fn ct_lk_03_stale_session_counter_or_epoch_is_refused() {
    let rec = acquired(ALICE, 1);
    let good = token_of(&rec);

    let mut stale_session = good;
    stale_session.lock_session_id = session(9);
    expect_err(
        heartbeat(
            &rec,
            &stale_session,
            principal(ALICE),
            epoch(EPOCH),
            at(2_000),
        ),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    let mut stale_counter = good;
    stale_counter.fencing_counter = rec.fencing_counter.next().unwrap();
    expect_err(
        release(
            &rec,
            &stale_counter,
            principal(ALICE),
            epoch(EPOCH),
            at(2_000),
        ),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    let mut not_workflow = good;
    not_workflow.workflow = false;
    expect_err(
        heartbeat(
            &rec,
            &not_workflow,
            principal(ALICE),
            epoch(EPOCH),
            at(2_000),
        ),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    // the namespace epoch advanced since acquire
    expect_err(
        heartbeat(&rec, &good, principal(ALICE), epoch(EPOCH + 1), at(2_000)),
        LkRefusal::NamespaceEpochStale,
        "LK_NAMESPACE_EPOCH_STALE",
    );
    expect_err(
        release(&rec, &good, principal(ALICE), epoch(EPOCH + 1), at(2_000)),
        LkRefusal::NamespaceEpochStale,
        "LK_NAMESPACE_EPOCH_STALE",
    );
    // a released tombstone refuses a token of another session
    let rel = release(&rec, &good, principal(ALICE), epoch(EPOCH), at(2_000))
        .unwrap()
        .record;
    expect_err(
        release(
            &rel,
            &stale_session,
            principal(ALICE),
            epoch(EPOCH),
            at(3_000),
        ),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
}

#[test]
fn ct_lk_34_unknown_state_kind_or_format_is_held() {
    // CT-LK-34 (unit part, INV-LK-47): an unknown record value fails closed
    let base = acquired(ALICE, 1);
    let tok = token_of(&base);
    let mut cases = Vec::new();
    let mut r = base.clone();
    r.state = WriterLockState::from_code(9);
    cases.push(r);
    let mut r = base.clone();
    r.kind = LockKind::from_code(7);
    cases.push(r);
    let mut r = base.clone();
    r.format_version = 2;
    cases.push(r);
    let mut r = base.clone();
    r.state = WriterLockState::from_code(9);
    r.kind = LockKind::Workflow;
    // even a "released"-looking unknown is never free to acquire
    cases.push(r);
    for rec in &cases {
        expect_err(
            acquire(Some(rec), 0, &req(BOB, 2, 2)),
            LkRefusal::UnsupportedRecord,
            "LK_UNSUPPORTED_RECORD",
        );
        expect_err(
            heartbeat(rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)),
            LkRefusal::UnsupportedRecord,
            "LK_UNSUPPORTED_RECORD",
        );
        expect_err(
            release(rec, &tok, principal(ALICE), epoch(EPOCH), at(2_000)),
            LkRefusal::UnsupportedRecord,
            "LK_UNSUPPORTED_RECORD",
        );
    }
    // codes round-trip
    for c in 0..=255u8 {
        assert_eq!(WriterLockState::from_code(c).code(), c);
        assert_eq!(LockKind::from_code(c).code(), c);
    }
}

#[test]
fn ct_lk_03_client_session_label_is_bounded_and_redacted() {
    assert!(ClientSessionLabel::new(&"x".repeat(128)).is_some());
    assert!(ClientSessionLabel::new(&"x".repeat(129)).is_none());
    let l = ClientSessionLabel::new("secret-host").unwrap();
    let dbg = format!("{l:?}");
    assert!(!dbg.contains("secret-host"));
    assert!(dbg.contains("len=11"));
}

// ---- slice 3: orphaning by observation, owner reconcile and administrative break (§3.7, §3.11) ----

const ORPHAN_AFTER: u64 = 60_000;

/// The lock after `orphan` with an observation of its own seq and revision, `ORPHAN_AFTER` ms old.
fn orphaned(who: u8, sess: u8) -> WriterLockRecord {
    let rec = acquired(who, sess);
    let t = orphan(
        &rec,
        rec.heartbeat_seq,
        rec.record_revision,
        ORPHAN_AFTER,
        at(5_000),
    )
    .unwrap();
    assert!(t.changed);
    t.record
}

fn reconcile_req<'a>(who: u8, presented: &'a LockTokenPayload, sess: u8) -> ReconcileRequest<'a> {
    ReconcileRequest {
        caller: principal(who),
        presented,
        session: session(sess),
        idempotency_key_digest: [0xEE; 32],
        namespace_epoch: epoch(EPOCH),
        lock_policy_generation: LockPolicyGeneration::FIRST,
        token_key_generation: LockTokenKeyGeneration::FIRST,
        now: at(6_000),
    }
}

/// CT-LK-08 (INV-LK-36): ALLOW an active lock seen at the same `heartbeat_seq` and revision for at least
/// `orphan_after_ms` of local elapsed time becomes orphaned with its counter and session kept. DENY (unchanged, nothing
/// to write): too early by 1 ms, another seq (a heartbeat since), another revision (any other write since), a lock
/// that is not active.
#[test]
fn ct_lk_08_orphan_needs_an_unchanged_seq_and_revision_for_orphan_after() {
    let rec = acquired(ALICE, 1);
    let t = orphan(&rec, 0, rec.record_revision, ORPHAN_AFTER, at(5_000)).unwrap();
    assert!(t.changed);
    assert_eq!(t.record.state, WriterLockState::Orphaned);
    assert_eq!(t.record.fencing_counter, rec.fencing_counter);
    assert_eq!(t.record.owner_session, rec.owner_session);
    assert_eq!(t.record.record_revision, rec.record_revision + 1);
    assert_eq!(t.record.state_changed_at, at(5_000));
    for (seq, rev, elapsed, why) in [
        (0, rec.record_revision, ORPHAN_AFTER - 1, "too early"),
        (1, rec.record_revision, ORPHAN_AFTER, "a heartbeat since"),
        (
            0,
            rec.record_revision + 1,
            ORPHAN_AFTER,
            "another write since",
        ),
    ] {
        let t = orphan(&rec, seq, rev, elapsed, at(5_000)).unwrap();
        assert!(!t.changed, "{why}");
        assert_eq!(t.record, rec, "{why}");
    }
    let o = t.record;
    let again = orphan(&o, o.heartbeat_seq, o.record_revision, u64::MAX, at(6_000)).unwrap();
    assert!(!again.changed, "an orphaned lock is not orphaned again");
    let mut released = rec.clone();
    released.state = WriterLockState::Released;
    assert!(
        !orphan(&released, 0, released.record_revision, u64::MAX, at(6_000))
            .unwrap()
            .changed
    );
}

/// CT-LK-03 row "orphaned → reconcile reactivate": ALLOW the owner presenting the old token reactivates: active,
/// counter + 1, the new session, seq reset, the old token no longer heartbeats (fenced) and the new one does; the same
/// idempotency key again is a replay. DENY: another principal (held), the old token with another session, counter or
/// epoch (fenced), an active lock (held), a released lock (fenced), a recovery-blocked one.
#[test]
fn ct_lk_03_owner_reconciles_an_orphaned_lock_and_nobody_else_can() {
    let rec = orphaned(ALICE, 1);
    let old = token_of(&rec);
    let t = reconcile(&rec, &reconcile_req(ALICE, &old, 9)).unwrap();
    assert!(t.changed);
    let r = &t.record;
    assert_eq!(r.state, WriterLockState::Active);
    assert_eq!(r.fencing_counter.get(), rec.fencing_counter.get() + 1);
    assert_eq!(r.owner_session, session(9));
    assert_eq!(r.owner_principal, principal(ALICE));
    assert_eq!(r.heartbeat_seq, 0);
    assert_eq!(r.record_revision, rec.record_revision + 1);
    // INV-LK-07: the old token is fenced on the reactivated lock; the new one heartbeats
    expect_err(
        heartbeat(r, &old, principal(ALICE), epoch(EPOCH), at(7_000)),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    assert!(heartbeat(r, &token_of(r), principal(ALICE), epoch(EPOCH), at(7_000)).is_ok());
    // the same request again is a replay of the reactivated lock, nothing to write
    let replay = reconcile(r, &reconcile_req(ALICE, &old, 10)).unwrap();
    assert!(!replay.changed);
    assert_eq!(&replay.record, r);

    // DENY: another principal presenting the owner's token
    expect_err(
        reconcile(&rec, &reconcile_req(BOB, &old, 9)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    // DENY: the old token with another session, counter or epoch
    let mut other_session = old;
    other_session.lock_session_id = session(2);
    let mut other_counter = old;
    other_counter.fencing_counter = nv_stx_types::generation::FencingCounter::new(5).unwrap();
    let mut other_epoch = old;
    other_epoch.namespace_epoch = epoch(EPOCH + 1);
    for bad in [other_session, other_counter, other_epoch] {
        expect_err(
            reconcile(&rec, &reconcile_req(ALICE, &bad, 9)),
            LkRefusal::Fenced,
            "LK_FENCED",
        );
    }
    // DENY: an active (not orphaned) lock is held, even for its owner with its own token
    let active = acquired(ALICE, 1);
    expect_err(
        reconcile(&active, &reconcile_req(ALICE, &token_of(&active), 9)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    let mut released = rec.clone();
    released.state = WriterLockState::Released;
    expect_err(
        reconcile(&released, &reconcile_req(ALICE, &old, 9)),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    let mut blocked = rec.clone();
    blocked.state = WriterLockState::RecoveryBlocked;
    expect_err(
        reconcile(&blocked, &reconcile_req(ALICE, &old, 9)),
        LkRefusal::LockRecoveryBlocked,
        "LK_LOCK_RECOVERY_BLOCKED",
    );
}

/// CT-LK-03 row "orphaned → administrative-break" (INV-LK-08): ALLOW a break naming the current counter releases the
/// orphaned lock with counter + 1; the next acquire starts above it and the broken owner's token is fenced. DENY: another
/// expected counter (fenced), an active lock (held), a released one (fenced), a recovery-blocked one.
#[test]
fn ct_lk_03_break_releases_an_orphaned_lock_naming_its_counter_only() {
    let rec = orphaned(ALICE, 1);
    let c = rec.fencing_counter.get();
    let t = break_lock(&rec, c, at(6_000)).unwrap();
    assert!(t.changed);
    assert_eq!(t.record.state, WriterLockState::Released);
    assert_eq!(t.record.fencing_counter.get(), c + 1);
    assert_eq!(t.record.record_revision, rec.record_revision + 1);
    let next = acquire(Some(&t.record), 0, &req(BOB, 2, 2)).unwrap();
    assert_eq!(next.record.fencing_counter.get(), c + 2);
    expect_err(
        release(
            &t.record,
            &token_of(&rec),
            principal(ALICE),
            epoch(EPOCH),
            at(7_000),
        ),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    for wrong in [c - 1, c + 1, 0] {
        expect_err(
            break_lock(&rec, wrong, at(6_000)),
            LkRefusal::Fenced,
            "LK_FENCED",
        );
    }
    let active = acquired(ALICE, 1);
    expect_err(
        break_lock(&active, active.fencing_counter.get(), at(6_000)),
        LkRefusal::LockHeld,
        "LK_LOCK_HELD",
    );
    expect_err(
        break_lock(&t.record, t.record.fencing_counter.get(), at(7_000)),
        LkRefusal::Fenced,
        "LK_FENCED",
    );
    let mut blocked = rec.clone();
    blocked.state = WriterLockState::RecoveryBlocked;
    expect_err(
        break_lock(&blocked, c, at(6_000)),
        LkRefusal::LockRecoveryBlocked,
        "LK_LOCK_RECOVERY_BLOCKED",
    );
}

/// CT-LK-34: an unknown record is held for orphan, reconcile and break alike.
#[test]
fn ct_lk_34_unknown_record_is_held_for_orphan_reconcile_and_break() {
    let mut rec = orphaned(ALICE, 1);
    let tok = token_of(&rec);
    rec.state = WriterLockState::Unknown(9);
    assert_eq!(
        orphan(&rec, 0, rec.record_revision, u64::MAX, at(1)).unwrap_err(),
        LkRefusal::UnsupportedRecord
    );
    expect_err(
        reconcile(&rec, &reconcile_req(ALICE, &tok, 9)),
        LkRefusal::UnsupportedRecord,
        "LK_UNSUPPORTED_RECORD",
    );
    expect_err(
        break_lock(&rec, rec.fencing_counter.get(), at(1)),
        LkRefusal::UnsupportedRecord,
        "LK_UNSUPPORTED_RECORD",
    );
}

#[test]
fn ct_lk_03_fence_ref_matches_the_token() {
    let rec = acquired(ALICE, 1);
    let id = identity();
    let fence = rec.fence_ref(&id);
    let tok = token_of(&rec);
    assert_eq!(fence.identity_digest, tok.identity_digest);
    assert_eq!(fence.fencing_counter, tok.fencing_counter);
    assert_eq!(fence.session, tok.lock_session_id);
    assert_eq!(fence.namespace_epoch, tok.namespace_epoch);
}
