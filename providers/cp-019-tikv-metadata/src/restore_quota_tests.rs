//! S4.18 T4-3e (V7): a restore's kind-12 namespace quota reservation over the in-memory double, every read and write
//! through the real `ScopeGate` (`Mem::gated`, as `TikvTxn`), under the restore's own RestoreAdmin and RestoreStage
//! scopes (SEAM-21 INV-ADM-01, -03, -09; the SEAM-21 owner nv-stx8's binding conditions (a)-(d)).
//!
//! - take: DENY over the grant (100 granted, 150 asked): nothing written. ALLOW 60 of 100: one reservation row and the
//!   shard's `reserved` 60, field 30 naming it; a replayed start and a resume debit nothing more; no `Max` grant writes
//!   nothing.
//! - release: an abort, a staging failure and a quota failure return the amount and delete the row in the terminal
//!   transaction; a second release answers Gone and a second abort is refused. Field 30 absent: found by anchor.
//! - backstop: a start releases the reservations of an absent and of a terminal restore.
//! - true-up: ALLOW (c): after `Verified` the namespace counter's `reserved` equals Σ field 24. DENY (d): an increase
//!   over the ceiling never writes `Verified`; the restore is `Failed{ADM_QUOTA_EXCEEDED}` and the counter is back where
//!   it stood before the start. PRESERVE: a transient hook error or a failed commit leaves it `Staged`, nothing released.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::restore_quota::{Released, RestoreTrueUp, release};
use nv_stx_errors::{NvStxError, adm, bak, md};
use nv_stx_metadata::authority::{QuotaReservationKey, QuotaScope, UsageCounterShardKey};
use nv_stx_metadata::records::quota::{
    QuotaReservation, RESERVATION_KIND_RESTORE, RESERVATION_STATE_RESERVED, ReservationEntry,
    SCOPE_KIND_NAMESPACE, UsageCounterShard,
};
use nv_stx_types::id::ReservationId;

const RES: [u8; 16] = [0x5E; 16];

fn nsid() -> NamespaceId {
    NamespaceId::from_bytes([A; 16]).unwrap()
}

fn shard_key() -> UsageCounterShardKey {
    UsageCounterShardKey::namespace(nsid(), 0x0004, 0)
}

fn res_key(id: [u8; 16]) -> QuotaReservationKey {
    QuotaReservationKey {
        scope: QuotaScope::Namespace(nsid()),
        reservation: ReservationId::from_bytes(id).unwrap(),
    }
}

/// Namespace [`A`]'s grant shard, as the grant install writes it: `Max(allowance)`, `committed`, `reserved`.
fn grant(mem: &Mem, s: &MetadataScope, allowance: u64, committed: i64, reserved: u64) {
    plant(
        mem,
        s,
        shard_key().encode(s).unwrap(),
        &UsageCounterShard {
            scope_kind: SCOPE_KIND_NAMESPACE,
            scope_id: vec![A; 16],
            dimension: 0x0004,
            shard: 0,
            allowance,
            committed,
            reserved,
            fence: 1,
            constraint_generation: 1,
            updated_tso_ms: 0,
            coverage: 0,
            sealed: false,
        },
    );
}

/// A kind-12 reservation `id` of `amount` anchored on restore `r`, planted as a leaked one.
fn leaked(mem: &Mem, s: &MetadataScope, id: [u8; 16], r: u8, amount: u64) {
    plant(
        mem,
        s,
        res_key(id).encode(s).unwrap(),
        &QuotaReservation {
            reservation_id: id.to_vec(),
            kind: RESERVATION_KIND_RESTORE,
            anchor: vec![r; 16],
            entries: vec![ReservationEntry {
                scope_kind: SCOPE_KIND_NAMESPACE,
                scope_id: vec![A; 16],
                dimension: 0x0004,
                shard: 0,
                amount,
            }],
            state: RESERVATION_STATE_RESERVED,
            created_tso_ms: 0,
            expires_tso_ms: 0,
        },
    );
}

/// The shard's (committed, reserved).
fn counter(mem: &Mem, s: &MetadataScope) -> (i64, u64) {
    let v = mem
        .get::<UsageCounterShard>(s, &shard_key())
        .unwrap()
        .record;
    (v.committed, v.reserved)
}

fn reservations(mem: &Mem) -> usize {
    mem.count_rows(DomainClass::Namespace, 0x60)
}

fn held(mem: &Mem, s: &MetadataScope) -> Option<QuotaReservation> {
    mem.get::<QuotaReservation>(s, &res_key(RES))
        .map(|v| v.record)
}

/// Restore [`R`] validated in namespace [`A`] with a grant of `allowance` (`committed` used), then started with
/// `estimate`.
fn granted_staging(allowance: u64, committed: i64, estimate: u64) -> (Mem, MetadataScope) {
    granted_staging_beside(allowance, committed, 0, estimate)
}

/// As [`granted_staging`], with `others` already reserved on the shard by other holders.
fn granted_staging_beside(
    allowance: u64,
    committed: i64,
    others: u64,
    estimate: u64,
) -> (Mem, MetadataScope) {
    let (mem, s) = validated_restore_with(R, Some(estimate));
    grant(&mem, &s, allowance, committed, others);
    started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

/// As [`granted_staging`], then staged as `staged_restore` stages (13 rows, one bucket of 8 restored bytes) and
/// completed: `Staged` at generation 1.
fn granted_staged(allowance: u64, committed: i64, estimate: u64) -> (Mem, MetadataScope) {
    granted_staged_beside(allowance, committed, 0, estimate)
}

/// As [`granted_staged`], with `others` already reserved on the shard.
fn granted_staged_beside(
    allowance: u64,
    committed: i64,
    others: u64,
    estimate: u64,
) -> (Mem, MetadataScope) {
    let (mem, s) = granted_staging_beside(allowance, committed, others, estimate);
    let batches = [frames_of(&namespace_rows()), frames(A, 0, 3)];
    let mut chain = CHAIN_ZERO;
    for (i, b) in batches.iter().enumerate() {
        chain = next_chain(&chain, &batch_digest(b));
        staged(&mem, A, R, 1, u32::try_from(i).unwrap(), b).unwrap();
    }
    // (S4.18 T4-3f-2a, I7) a non-zero estimate is the Σ stored_length of the records the plan lists: one filled record
    // of `estimate` bytes is staged as batch 2, so verification's I7 holds and the true-up is what these tests judge
    let (mut batches, mut rows) = (2, 13);
    if estimate > 0 {
        let (records, fills) = records::record_batch(&[([0x5A; 16], estimate)]);
        let b = frames_of(&records);
        chain = next_chain(&chain, &batch_digest(&b));
        block_on(crate::restore_stage::stage_batch_with_records(
            &mem,
            &sscope(A, R),
            &fence(R, 1),
            2,
            &b,
            &fills,
        ))
        .unwrap();
        (batches, rows) = (3, 14);
    }
    let report = CompleteReport {
        batches,
        rows,
        chain,
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

/// The verify-time fresh ID, used only when the start reserved nothing.
const FRESH: [u8; 16] = [0x6E; 16];

fn true_up() -> RestoreTrueUp {
    RestoreTrueUp::new(&sscope(A, R), ReservationId::from_bytes(FRESH).unwrap()).unwrap()
}

fn verify_quota(mem: &Mem, seen: &Seen) -> Result<VerifyWritten, MdError> {
    verify_with(mem, &sscope(A, R), &fence(R, 1), &true_up(), seen)
}

/// `release` of restore [`R`]'s reservation in its own RestoreAdmin transaction, rolled back.
fn release_now(mem: &Mem, s: &MetadataScope) -> Result<Released, MdError> {
    let mut rec = record_of(mem, s, R).unwrap();
    block_on(async {
        let mut txn = mem.begin(s, TxnOptions::publication(s.deadline())).await?;
        let r = release(&mut txn, nsid(), rd(R), &mut rec).await;
        let _ = txn.rollback().await;
        r
    })
}

#[test]
fn t43e_deny_start_over_quota_writes_nothing() {
    let (mem, s) = validated_restore_with(R, Some(150));
    grant(&mem, &s, 100, 0, 0);
    let before = mem.snapshot();
    // SEAM-21 INV-ADM-01: DENY: 150 asked of a 100 grant: refused, nothing written (no reservation, no Staging)
    let e = started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().state(),
        RestoreRecordState::Validated
    );
    // and 60 beside 50 committed of 100 likewise
    let (mem, s) = validated_restore_with(R, Some(60));
    grant(&mem, &s, 100, 50, 0);
    let before = mem.snapshot();
    let e = started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap_err();
    assert_eq!(e.code(), adm::ADM_QUOTA_EXCEEDED);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t43e_allow_start_reserves_once_and_replay_or_resume_debit_nothing() {
    let (mem, s) = granted_staging(100, 0, 60);
    // SEAM-21 INV-ADM-01: ALLOW: one reservation row of 60, the shard debited 60, field 30 naming it
    assert_eq!(reservations(&mem), 1);
    assert_eq!(counter(&mem, &s), (0, 60));
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(
        (r.state(), r.stage_generation, r.reservation_id.as_slice()),
        (RestoreRecordState::Staging, 1, RES.as_slice())
    );
    let q = held(&mem, &s).unwrap();
    assert_eq!(
        (q.kind, q.anchor.as_slice(), q.expires_tso_ms),
        (RESERVATION_KIND_RESTORE, [R; 16].as_slice(), 0)
    );
    assert_eq!(
        q.entries,
        vec![ReservationEntry {
            scope_kind: SCOPE_KIND_NAMESPACE,
            scope_id: vec![A; 16],
            dimension: 0x0004,
            shard: 0,
            amount: 60,
        }]
    );
    // SEAM-21 INV-ADM-09: a replayed start (the same key) answers and debits nothing
    let before = mem.snapshot();
    let again = started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
    assert!(again.replayed);
    assert_eq!(mem.snapshot(), before);
    // a resume (a new key, g -> 2) keeps the one reservation, debits nothing more, even with another fresh ID
    let other = crate::restore_quota::RestoreReserve {
        reservation: ReservationId::from_bytes([0x5F; 16]).unwrap(),
        record_lease: nv_stx_types::id::StagingLeaseId::from_bytes([0x44; 16]).unwrap(),
    };
    let first_lease = record_of(&mem, &s, R).unwrap().record_lease;
    assert_eq!(first_lease, vec![0x43; 16]);
    let w = started_with(&mem, &s, R, 5, &other, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(w.stage_generation, 2);
    assert_eq!(reservations(&mem), 1);
    assert_eq!(counter(&mem, &s), (0, 60));
    assert_eq!(record_of(&mem, &s, R).unwrap().reservation_id, RES.to_vec());
    // SEAM-24 INV-BAK-12: the record lease minted by the first start survives g -> g + 1, whatever the caller mints
    assert_eq!(record_of(&mem, &s, R).unwrap().record_lease, first_lease);
}

/// S4.18 T4-3f ALLOW: the start reserves exactly the plan's recorded estimate (field 31), whatever the caller passes
/// (it passes only an ID); an explicit 0 (a plan whose inventory lists no records) starts and reserves nothing.
#[test]
fn t43f_start_reserves_the_record_estimate() {
    for (estimate, rows, reserved) in [(60, 1, 60), (100, 1, 100), (0, 0, 0)] {
        let (mem, s) = validated_restore_with(R, Some(estimate));
        grant(&mem, &s, 100, 0, 0);
        // SEAM-21 INV-ADM-01: the amount is the record's estimate, pinned exactly
        let w = started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
        assert_eq!(w.state, RestoreRecordState::Staging, "{estimate}");
        assert_eq!(reservations(&mem), rows, "{estimate}");
        assert_eq!(counter(&mem, &s), (0, reserved), "{estimate}");
        if rows == 1 {
            assert_eq!(held(&mem, &s).unwrap().entries[0].amount, estimate);
        }
        assert_eq!(
            record_of(&mem, &s, R).unwrap().reserve_estimate,
            Some(estimate),
            "the start keeps the plan's estimate"
        );
    }
}

/// S4.18 T4-3f DENY (nv-stx2's Q-2 condition): a validated record written before field 31 carries no estimate; its
/// start is refused with `BAK_SCHEMA_UNSUPPORTED` and writes nothing (never a reservation of 0), with or without a grant.
#[test]
fn t43f_start_refuses_an_old_shape_record() {
    for granted in [true, false] {
        let (mem, s) = validated_restore_with(R, None);
        if granted {
            grant(&mem, &s, 100, 0, 0);
        }
        let before = mem.snapshot();
        let e = started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap_err();
        assert_eq!(e.code(), bak::BAK_SCHEMA_UNSUPPORTED, "granted {granted}");
        assert_eq!(mem.snapshot(), before, "granted {granted}");
        assert_eq!(reservations(&mem), 0);
        assert_eq!(
            record_of(&mem, &s, R).unwrap().state(),
            RestoreRecordState::Validated
        );
    }
}

#[test]
fn t43e_allow_no_max_grant_writes_nothing() {
    let (mem, s) = validated_restore_with(R, Some(60));
    // OD-ADM-03: no namespace shard (no Max grant): the start writes no reservation and no shard, field 30 empty
    started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
    assert_eq!(reservations(&mem), 0);
    assert_eq!(mem.count_rows(DomainClass::Namespace, 0x61), 0);
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.state(), RestoreRecordState::Staging);
    assert!(r.reservation_id.is_empty());
    // and its abort releases nothing (looked up by anchor, none found)
    aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(mem.count_rows(DomainClass::Namespace, 0x61), 0);
}

/// (S4.18 T4-3f-2b; nv-stx's conditions C3 and C6, CT-BAK-21) PRESERVE: a Verified restore, whose copies the reclaimer
/// holds by its state, keeps its quota reservation (the pin stays accounted) for as long as it is Verified. ALLOW drain:
/// its abort releases the reservation in the abort's own transaction, the same commit that writes Aborted with the
/// discard owed (which ends the reclaimer's hold: storage's
/// `ct_bak_21_t43f2b_verified_restore_keeps_copies_past_ttl_and_grace_with_no_driver`).
#[test]
fn ct_bak_21_t43f2b_abort_of_a_verified_restore_releases_its_reservation_in_the_abort_commit() {
    let (mem, s) = granted_staged(100, 0, 60);
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    // PRESERVE: Verified holds the reservation (trued up to the restored 8 bytes)
    assert_eq!(reservations(&mem), 1);
    assert_eq!(counter(&mem, &s), (0, 8));
    assert_eq!(record_of(&mem, &s, R).unwrap().reservation_id, RES.to_vec());
    // SEAM-21 INV-ADM-09: the abort is one transaction: Aborted, the discard owed and the release together
    let begins = mem.begins();
    let w = aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(mem.begins(), begins + 1, "one commit");
    assert_eq!(w.state, RestoreRecordState::Aborted);
    let r = record_of(&mem, &s, R).unwrap();
    assert!(r.discard_pending, "the staged rows' discard is owed");
    assert!(r.reservation_id.is_empty());
    assert_eq!(reservations(&mem), 0, "the reservation row is gone");
    assert_eq!(
        counter(&mem, &s),
        (0, 0),
        "the shard's reserved is given back"
    );
}

/// (S4.18 T4-3f-2b item 2) ALLOW: the RestoreStage scope of a Staged restore reads its staged record rows (the one
/// filled record of the fixture, with its placement), writing nothing. DENY: a RestoreAdmin scope is refused, and
/// another restore's staging scope reads none of them.
#[test]
fn ct_bak_20_t43f2b_staged_records_reads_only_the_restores_own_rows() {
    let (mem, s) = granted_staged(100, 0, 60);
    let before = mem.snapshot();
    let rows = block_on(crate::restore_verify::staged_records(&mem, &sscope(A, R))).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].record_id, vec![0x5A; 16]);
    assert_eq!(rows[0].stored_length, 60);
    assert!(!rows[0].placements.is_empty());
    assert_eq!(mem.snapshot(), before, "a read writes nothing");
    let e = block_on(crate::restore_verify::staged_records(&mem, &s)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    assert!(
        block_on(crate::restore_verify::staged_records(
            &mem,
            &sscope(A, 0xD2)
        ))
        .unwrap()
        .is_empty()
    );
}

/// (S4.18 T4-3f-2b item 2) DENY: the verify re-read's refusal fails a Staged restore: Failed{BAK_REPOSITORY_INTEGRITY}
/// with its discard owed and its reservation released in the same transaction, never Verified. A Verified restore is
/// never failed this way (a state conflict, nothing written).
#[test]
fn ct_bak_20_t43f2b_fail_staging_fails_a_staged_restore_and_releases_its_reservation() {
    let (mem, s) = granted_staged(100, 0, 60);
    assert_eq!(reservations(&mem), 1);
    let begins = mem.begins();
    let w = block_on(fail_staging(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        "BAK_REPOSITORY_INTEGRITY",
        |_: &StagingFailedFacts| Ok(draft(0x98)),
    ))
    .unwrap();
    assert_eq!(mem.begins(), begins + 1, "one commit");
    assert_eq!(
        (w.state, w.discard_pending),
        (RestoreRecordState::Failed, true)
    );
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.failure_code, "BAK_REPOSITORY_INTEGRITY");
    assert!(r.reservation_id.is_empty());
    assert_eq!(reservations(&mem), 0);
    assert_eq!(counter(&mem, &s), (0, 0));
    // a Verified restore: refused, nothing written
    let (mem, _) = granted_staged(100, 0, 60);
    verify_quota(&mem, &Seen::default()).unwrap();
    let before = mem.snapshot();
    let e = block_on(fail_staging(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        "BAK_REPOSITORY_INTEGRITY",
        |_: &StagingFailedFacts| Ok(draft(0x99)),
    ))
    .unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t43e_release_on_abort_and_a_second_answers_gone() {
    let (mem, s) = granted_staging(100, 0, 60);
    // SEAM-21 INV-ADM-09: the abort returns the 60 and deletes the row in its own transaction, field 30 cleared
    let begins = mem.begins();
    let w = aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(mem.begins(), begins + 1);
    assert_eq!(w.state, RestoreRecordState::Aborted);
    assert_eq!(reservations(&mem), 0);
    assert_eq!(counter(&mem, &s), (0, 0));
    assert!(record_of(&mem, &s, R).unwrap().reservation_id.is_empty());
    // a second release finds nothing and answers Gone; a second abort is refused, nothing written
    let before = mem.snapshot();
    assert_eq!(release_now(&mem, &s).unwrap(), Released::Gone);
    let e = aborted(&mem, &s, R, 8, &Mutex::new(Vec::new())).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t43e_release_finds_the_reservation_by_anchor_when_field_30_is_absent() {
    let (mem, s) = granted_staging(100, 0, 60);
    // the record as one written without field 30: the reservation must still be found (the SEAM-21 owner's rule)
    let mut r = record_of(&mem, &s, R).unwrap();
    r.reservation_id.clear();
    plant(
        &mem,
        &s,
        RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap(),
        &r,
    );
    aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(reservations(&mem), 0);
    assert_eq!(counter(&mem, &s), (0, 0));
}

#[test]
fn t43e_release_on_a_staging_failure() {
    let (mem, s) = granted_staging(100, 0, 60);
    block_on(fail_staging(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        "BAK_REPOSITORY_INTEGRITY",
        |_: &StagingFailedFacts| Ok(draft(0x97)),
    ))
    .unwrap();
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.state(), RestoreRecordState::Failed);
    assert!(r.reservation_id.is_empty());
    assert_eq!(reservations(&mem), 0);
    assert_eq!(counter(&mem, &s), (0, 0));
}

#[test]
fn t43e_backstop_releases_an_absent_or_terminal_restores_reservation() {
    let (mem, s) = validated_restore_with(R, Some(60));
    grant(&mem, &s, 100, 0, 50);
    // restore 0xEE is absent; 0xEF is Failed
    leaked(&mem, &s, [0x71; 16], 0xEE, 30);
    plant(
        &mem,
        &s,
        RestoreRecordKey { restore: rd(0xEF) }.encode(&s).unwrap(),
        &failed(0xEF),
    );
    leaked(&mem, &s, [0x72; 16], 0xEF, 20);
    assert_eq!(reservations(&mem), 2);
    // SEAM-21 INV-ADM-09: the start releases both (50) before it takes its own 60
    started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
    assert_eq!(reservations(&mem), 1);
    assert!(held(&mem, &s).is_some());
    assert_eq!(counter(&mem, &s), (0, 60));
}

/// D6 (the SEAM-21 owner's condition): a live restore's reservation is kept (the record re-read for update in the
/// releasing transaction), and one start releases at most 16; the next start releases the rest.
#[test]
fn t43e_backstop_keeps_a_live_restores_reservation_and_stops_at_16() {
    let (mem, s) = validated_restore_with(R, Some(0));
    // a live (Staging) restore 0xE1 holding 10, and 17 leaked reservations of absent restores, 1 byte each
    plant(
        &mem,
        &s,
        RestoreRecordKey { restore: rd(0xE1) }.encode(&s).unwrap(),
        &RestoreRecord {
            state: RestoreRecordState::Staging as i32,
            stage_generation: 1,
            driver_node: nv_stx_metadata::authority::TEST_RESTORE_DRIVER.to_vec(),
            ..planned(0xE1)
        },
    );
    leaked(&mem, &s, [0x70; 16], 0xE1, 10);
    for i in 0..17u8 {
        leaked(&mem, &s, [0x80 + i; 16], 0x20 + i, 1);
    }
    grant(&mem, &s, 100, 0, 27);
    assert_eq!(reservations(&mem), 18);
    // SEAM-21 INV-ADM-09: 16 released, the 17th and the live restore's kept
    started_with(&mem, &s, R, 3, &reserve(), &Mutex::new(Vec::new())).unwrap();
    assert_eq!(reservations(&mem), 2);
    assert!(
        mem.get::<QuotaReservation>(&s, &res_key([0x70; 16]))
            .is_some()
    );
    assert_eq!(counter(&mem, &s), (0, 11));
    // a resume (the next start) releases the last leaked one; the live restore keeps its 10
    started_with(&mem, &s, R, 4, &reserve(), &Mutex::new(Vec::new())).unwrap();
    assert_eq!(reservations(&mem), 1);
    assert_eq!(counter(&mem, &s), (0, 10));
}

/// D3 (the SEAM-21 owner's condition): the verify-time recheck counts the shard's other reservations, not this
/// restore's sum alone, and the reserve commits in the verifying transaction with `Verified`.
#[test]
fn t43e_d3_true_up_recheck_counts_the_shards_other_reservations() {
    // 50 held by others; the start reserves 4 (54 of 57); the true-up to 8 would make 58 of 57: refused
    let (mem, s) = granted_staged_beside(57, 0, 50, 4);
    assert_eq!(counter(&mem, &s), (0, 54));
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    assert!(w.quota_refused);
    assert_eq!(counter(&mem, &s), (0, 50), "the others' 50 untouched");
    // and with nothing reserved at the start: 50 + 8 of 57 refused, of 58 admitted
    let (mem, s) = granted_staged_beside(57, 0, 50, 0);
    assert!(verify_quota(&mem, &Seen::default()).unwrap().quota_refused);
    assert_eq!(counter(&mem, &s), (0, 50));
    let (mem, s) = granted_staged_beside(58, 0, 50, 0);
    let begins = mem.begins();
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    // one transaction: the reserve, the counter's compare-and-set and Verified together
    assert_eq!(mem.begins(), begins + 1);
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    assert_eq!(counter(&mem, &s), (0, 58));
    assert_eq!(
        record_of(&mem, &s, R).unwrap().reservation_id,
        FRESH.to_vec()
    );
}

#[test]
fn t43e_c_allow_verified_counter_equals_the_sum_of_field_24() {
    // a decrease (60 reserved, 8 restored) and an increase within the ceiling (4 reserved, 8 restored)
    for estimate in [60, 4, 8] {
        let (mem, s) = granted_staged(100, 0, estimate);
        let seen = Seen::default();
        let w = verify_quota(&mem, &seen).unwrap();
        assert_eq!(w.written.state, RestoreRecordState::Verified, "{estimate}");
        assert!(!w.quota_refused);
        let r = record_of(&mem, &s, R).unwrap();
        let sum: u64 = r
            .restored_levels
            .iter()
            .map(|l| l.logical_total_bytes)
            .sum();
        assert_eq!(sum, 8);
        // SEAM-21 INV-ADM-03: binding condition (c): the namespace counter's reservation is the sum of field 24
        assert_eq!(counter(&mem, &s), (0, sum), "{estimate}");
        assert_eq!(held(&mem, &s).unwrap().entries[0].amount, sum);
        assert_eq!(reservations(&mem), 1);
        assert_eq!(r.reservation_id, RES.to_vec());
        assert_eq!(seen.verified.lock().unwrap().len(), 1);
    }
}

#[test]
fn t43e_d_deny_true_up_over_the_ceiling_fails_releases_and_never_verifies() {
    // 5 committed of 10: the start's 4 fits, the true-up to 8 does not (5 + 8 > 10)
    let (mem, s) = granted_staged(10, 5, 4);
    assert_eq!(counter(&mem, &s), (5, 4));
    // binding condition (d), first half: the verifying transaction wrote nothing (the fresh failure transaction's commit
    // is made to fail too): still Staged, never Verified, the counter as it was
    let staged_state = mem.snapshot();
    mem.fail_next_commit(md::MD_QUORUM_UNAVAILABLE);
    let e = verify_quota(&mem, &Seen::default()).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(mem.snapshot(), staged_state);
    // then: Failed{ADM_QUOTA_EXCEEDED} in ONE fresh transaction, the reservation released, Verified never written
    let seen = Seen::default();
    let begins = mem.begins();
    let w = verify_quota(&mem, &seen).unwrap();
    assert_eq!(
        mem.begins(),
        begins + 2,
        "the verification, then one failure"
    );
    assert!(w.quota_refused);
    assert_eq!(
        (w.written.state, w.refused),
        (RestoreRecordState::Failed, None)
    );
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.state(), RestoreRecordState::Failed);
    assert_eq!(r.failure_code, crate::restore_verify::CODE_QUOTA_EXCEEDED);
    assert_eq!(
        Some(r.failure_code.as_str()),
        adm::ADM_QUOTA_EXCEEDED.name()
    );
    assert!(r.discard_pending);
    assert!(r.restored_levels.is_empty(), "no level is ever written");
    assert!(r.reservation_id.is_empty());
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));
    // SEAM-21 INV-ADM-03: the counter is where it stood before the start: committed unchanged, nothing reserved
    assert_eq!(counter(&mem, &s), (5, 0));
    assert_eq!(reservations(&mem), 0);
    assert!(seen.verified.lock().unwrap().is_empty());
    let failed = seen.failed.lock().unwrap();
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].code, "ADM_QUOTA_EXCEEDED");
    assert!(failed[0].discard_pending);
    drop(failed);
    // the failed restore is never verified later
    assert_eq!(
        verify_quota(&mem, &Seen::default()).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
}

/// The real true-up, then a transient refusal: its writes must roll back with the verification.
struct Transient(RestoreTrueUp);

impl VerifyTrueUp for Transient {
    async fn true_up<T: GuardedTxn + Send>(
        &self,
        txn: &mut T,
        facts: &VerifiedFacts,
        record: &mut RestoreRecord,
    ) -> Result<(), MdError> {
        self.0.true_up(txn, facts, record).await?;
        Err(NvStxError::builder(md::MD_CONFLICT).build())
    }
}

#[test]
fn t43e_preserve_transient_hook_error_keeps_staged_and_releases_nothing() {
    let (mem, s) = granted_staged(100, 0, 60);
    let before = mem.snapshot();
    let seen = Seen::default();
    // nv-stx8's condition: a transient hook error never fails the restore and releases nothing
    let e = verify_with(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        &Transient(true_up()),
        &seen,
    )
    .unwrap_err();
    assert_eq!(e.code(), md::MD_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.state(), RestoreRecordState::Staged);
    assert_eq!(r.reservation_id, RES.to_vec());
    assert_eq!(counter(&mem, &s), (0, 60));
    assert!(seen.failed.lock().unwrap().is_empty());
    // nor does a failed commit of the verification
    mem.fail_next_commit(md::MD_QUORUM_UNAVAILABLE);
    let e = verify_quota(&mem, &seen).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(mem.snapshot(), before);
    // and the retry verifies
    assert_eq!(
        verify_quota(&mem, &seen).unwrap().written.state,
        RestoreRecordState::Verified
    );
    assert_eq!(counter(&mem, &s), (0, 8));
}

#[test]
fn t43e_true_up_reserves_when_the_start_reserved_nothing() {
    // an estimate of 0 (an inventory with no data records) reserves nothing at the start
    let (mem, s) = granted_staged(100, 0, 0);
    assert_eq!(reservations(&mem), 0);
    assert!(record_of(&mem, &s, R).unwrap().reservation_id.is_empty());
    // SEAM-21 INV-ADM-03: ALLOW: the true-up reserves the levels under its fresh ID, counter == Σ field 24
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.reservation_id, FRESH.to_vec());
    assert_eq!(counter(&mem, &s), (0, 8));
    assert_eq!(
        mem.get::<QuotaReservation>(&s, &res_key(FRESH))
            .unwrap()
            .record
            .entries[0]
            .amount,
        8
    );
    // DENY: the same over the ceiling (5 committed of 10) fails the restore, nothing reserved, never Verified
    let (mem, s) = granted_staged(10, 5, 0);
    let w = verify_quota(&mem, &Seen::default()).unwrap();
    assert!(w.quota_refused);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().state(),
        RestoreRecordState::Failed
    );
    assert_eq!(counter(&mem, &s), (5, 0));
    assert_eq!(reservations(&mem), 0);
    // DENY: a field 30 naming a reservation that is gone is fenced: nothing written, still Staged
    let (mem, s) = granted_staged(100, 0, 60);
    mem.remove_value(&res_key(RES).encode(&s).unwrap());
    let before = mem.snapshot();
    let e = verify_quota(&mem, &Seen::default()).unwrap_err();
    assert_eq!(e.code(), adm::ADM_RESERVATION_FENCED);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().state(),
        RestoreRecordState::Staged
    );
    // with no grant at all, nothing is reserved or required
    let (mem, s) = staged_restore();
    assert_eq!(
        verify_quota(&mem, &Seen::default()).unwrap().written.state,
        RestoreRecordState::Verified
    );
    assert!(record_of(&mem, &s, R).unwrap().reservation_id.is_empty());
    assert_eq!(reservations(&mem), 0);
}

// S4.18 T4-3f-2a: record staging fills and the record verification, reusing the staging, verify and quota fixtures
#[path = "restore_record_tests.rs"]
mod records;
