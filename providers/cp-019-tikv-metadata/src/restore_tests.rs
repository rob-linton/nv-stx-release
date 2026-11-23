//! S4.18 T4-1b: the restore create and abort over the in-memory double, every read and write through the real
//! `ScopeGate` (`Mem::gated`, as `TikvTxn`).
//!
//! - create ALLOW: a `Planned` record, the head naming it, one audit row and the `0x0B` record (202, naming the
//!   restore) commit together in one transaction; a `Failed` plan writes the record and its audit row without taking
//!   the head; a replay answers the first restore and writes nothing.
//! - create DENY, each with nothing written: another body under the key (`ERR_IDEMPOTENCY_KEY_REUSED`); a second
//!   restore while one is not terminal (`BAK_RESTORE_STATE_CONFLICT`); another namespace's policy
//!   (`ERR_CONCEALED_NOT_FOUND`); a repository that is not the policy's or a scope of another purpose or actor
//!   (`MD_SCOPE_VIOLATION`). A `Planned` record whose checkpoint is not this cluster's accepted one is written `Failed`.
//! - abort: `Planned` → `Aborted` clears the head and audits; a terminal restore is `BAK_RESTORE_STATE_CONFLICT`, an
//!   unknown one `ERR_CONCEALED_NOT_FOUND`, nothing written.
//! - (S4.18 T4-2) validate, start, the stage fence and abort from `Validated` and `Staging`.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::namespace_profile::{actor, idem};
use super::*;
use crate::namespace_profile::ProfileIdempotency;
use crate::restore::{AbortedFacts, CreatedFacts, RestoreWritten, abort, create};
use nv_stx_errors::{bak, err};
use nv_stx_metadata::authority::{
    BackupPolicyKey, CheckpointKey, IdempotencyRecordKey, OutboxEventDraft, RestoreHeadKey,
    RestoreRecordKey,
};
use nv_stx_metadata::outbox::EventClass;
use nv_stx_metadata::records::backup_policy::{BackupPolicy, ENCRYPTION_NONE, STATE_ACTIVE};
use nv_stx_metadata::records::backup_state::{BarrierBody, Checkpoint, CheckpointState, KIND_FULL};
use nv_stx_metadata::records::idempotency::{IdempotencyRecord, idem_key_of};
use nv_stx_metadata::records::restore::{
    RestoreDependenciesBody, RestoreHead, RestoreRecord, RestoreRecordState, RestoreSelectorBody,
    SCOPE_NAMESPACE, SELECTOR_SEQ, TARGET_REPLACE,
};
use nv_stx_types::id::{BackupPolicyId, CheckpointId, OutboxEventId, RestoreId};

const A: u8 = 0xA1;
const B: u8 = 0xB2;
const POLICY: u8 = 0xB1;
const CK: u8 = 0xC4;

fn rscope_as(ns: u8, who: Option<PrincipalId>) -> MetadataScope {
    MetadataScope::for_test_restore_admin(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        commit(0x7D),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        who,
    )
}

fn rscope(ns: u8) -> MetadataScope {
    rscope_as(ns, Some(actor()))
}

fn rd(r: u8) -> RestoreId {
    RestoreId::from_bytes([r; 16]).unwrap()
}

/// Stores `record` at `key` as CP-019 stores a namespace row (owner stamp of `scope`), bypassing every gate.
fn plant<R: Record>(mem: &Mem, scope: &MetadataScope, key: Vec<u8>, record: &R) {
    let mut body = Vec::new();
    record.encode_body(&mut body).unwrap();
    let header = ValueHeader {
        domain: R::DOMAIN,
        family: R::FAMILY,
        protection: ValueProtection::None,
        schema_id: R::SCHEMA_ID,
        schema_version: R::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *scope.tenant_id().unwrap().as_bytes(),
        owner_namespace: *scope.namespace_id().unwrap().as_bytes(),
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = validate_key(&key).unwrap();
    mem.insert_value(key, encode_value(&kh, &header, &body).unwrap());
}

/// Namespace `ns` with policy [`POLICY`] (Active) and its checkpoint [`CK`] `Accepted` at seq 1.
fn seeded(ns: u8) -> Mem {
    let mem = Mem::gated();
    let s = rscope(ns);
    let policy = BackupPolicyId::from_bytes([POLICY; 16]).unwrap();
    plant(
        &mem,
        &s,
        BackupPolicyKey { policy }.encode(&s).unwrap(),
        &BackupPolicy {
            policy_id: vec![POLICY; 16],
            generation: 1,
            dest_id: vec![0x0D; 16],
            egress_grant: vec![0x49; 16],
            repository_id: vec![0xB2; 16],
            interval_s: 3600,
            verify_every_s: 86_400,
            state: STATE_ACTIVE,
            required: false,
            backup_encryption: ENCRYPTION_NONE,
        },
    );
    let checkpoint = CheckpointId::from_bytes([CK; 16]).unwrap();
    plant(
        &mem,
        &s,
        CheckpointKey { checkpoint }.encode(&s).unwrap(),
        &Checkpoint {
            checkpoint_id: vec![CK; 16],
            attempt: vec![0xBA; 16],
            policy_id: vec![POLICY; 16],
            seq: 1,
            kind: KIND_FULL,
            base_seq: 1,
            barrier: Some(BarrierBody {
                barrier_ts: 77,
                partitions: 1,
                last_order: vec![0],
            }),
            manifest_digest: Some(vec![0xD9; 32]),
            state: CheckpointState::Accepted as i32,
            code: String::new(),
            bytes: Some(4096),
            accepted_commit_ts: Some(78),
        },
    );
    mem
}

/// A `Planned` record `r` of [`POLICY`], seq 1, checkpoint [`CK`], requested by the profile tests' actor.
fn planned(r: u8) -> RestoreRecord {
    RestoreRecord {
        restore_id: vec![r; 16],
        operation_id: Vec::new(),
        policy_id: vec![POLICY; 16],
        dest_id: vec![0x0D; 16],
        repository_id: vec![0xB2; 16],
        selector: Some(RestoreSelectorBody {
            kind: SELECTOR_SEQ,
            requested_seq: 1,
        }),
        resolved_seq: 1,
        allow_unsealed: false,
        target_mode: TARGET_REPLACE,
        scope: SCOPE_NAMESPACE,
        trust_anchor_spki: vec![0x30; 91],
        trust_anchor_sha256: vec![0xA5; 32],
        checkpoint_id: vec![CK; 16],
        manifest_digest: vec![0xD9; 32],
        base_seq: 1,
        plan_digest: vec![0x9D; 32],
        stage_generation: 0,
        state: RestoreRecordState::Planned as i32,
        failure_code: String::new(),
        dependencies: Some(RestoreDependenciesBody::default()),
        requested_by: actor().as_bytes().to_vec(),
        staged_batches: 0,
        staged_rows: 0,
        stage_chain: Vec::new(),
        last_batch_digest: Vec::new(),
        discard_pending: false,
        restored_levels: Vec::new(),
        reservation_id: Vec::new(),
        // (S4.18 T4-3f) the plan's estimate, recorded with it
        reserve_estimate: Some(4096),
        record_lease: Vec::new(),
        driver_node: Vec::new(),
    }
}

/// The plan of `r` refused V4 by the kernel: `Failed{BAK_SCHEMA_UNSUPPORTED}` with its listed item.
fn failed(r: u8) -> RestoreRecord {
    RestoreRecord {
        state: RestoreRecordState::Failed as i32,
        failure_code: "BAK_SCHEMA_UNSUPPORTED".into(),
        checkpoint_id: Vec::new(),
        manifest_digest: Vec::new(),
        plan_digest: Vec::new(),
        base_seq: 0,
        reserve_estimate: None,
        dependencies: Some(RestoreDependenciesBody {
            unsupported_schemas: vec!["checkpoint kind incremental".into()],
            ..RestoreDependenciesBody::default()
        }),
        ..planned(r)
    }
}

fn draft(e: u8) -> OutboxEventDraft {
    OutboxEventDraft {
        event_id: OutboxEventId::from_bytes([e; 16]).unwrap(),
        class: EventClass::AuditRequired,
        partition: 0,
        time_ns: 1,
        commit_id: Some(commit(0x7D)),
        policy_generation: 1,
        trace_id: None,
        data: vec![e],
    }
}

fn restore_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.restore.create".into(),
        ..idem(fp, d)
    }
}

fn abort_idem(fp: u64, d: u8) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.restore.abort".into(),
        ..idem(fp, d)
    }
}

/// Creates `record` under `s` with idempotency key `fp` and digest `d`; the audit closure records its facts.
fn created(
    mem: &Mem,
    s: &MetadataScope,
    record: RestoreRecord,
    fp: u64,
    d: u8,
    seen: &Mutex<Vec<CreatedFacts>>,
) -> Result<RestoreWritten, MdError> {
    let i = restore_idem(fp, d);
    let e = record.restore_id[0];
    block_on(create(mem, s, record, &i, |f: &CreatedFacts| {
        seen.lock().unwrap().push(f.clone());
        Ok((draft(e), [e; 16]))
    }))
}

fn aborted(
    mem: &Mem,
    s: &MetadataScope,
    r: u8,
    fp: u64,
    seen: &Mutex<Vec<AbortedFacts>>,
) -> Result<RestoreWritten, MdError> {
    let i = abort_idem(fp, 0x33);
    block_on(abort(mem, s, rd(r), &i, |f: &AbortedFacts| {
        seen.lock().unwrap().push(*f);
        Ok((draft(r.wrapping_add(0x40)), [r.wrapping_add(0x40); 16]))
    }))
}

fn record_of(mem: &Mem, s: &MetadataScope, r: u8) -> Option<RestoreRecord> {
    mem.get::<RestoreRecord>(s, &RestoreRecordKey { restore: rd(r) })
        .map(|v| v.record)
}

fn head_of(mem: &Mem, s: &MetadataScope) -> Option<RestoreHead> {
    mem.get::<RestoreHead>(
        s,
        &RestoreHeadKey {
            namespace: s.namespace_id().unwrap(),
        },
    )
    .map(|v| v.record)
}

fn idem_row(mem: &Mem, s: &MetadataScope, i: &ProfileIdempotency) -> Option<IdempotencyRecord> {
    mem.get::<IdempotencyRecord>(
        s,
        &IdempotencyRecordKey {
            actor_id: *i.actor.as_bytes(),
            idem_key: idem_key_of(&i.key_fingerprint),
        },
    )
    .map(|v| v.record)
}

#[test]
fn t41_create_writes_planned_record_head_audit_and_idem_in_one_commit() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    let before = mem.snapshot().len();
    let begins = mem.begins();
    let w = created(&mem, &s, planned(0xD1), 7, 0x11, &seen).unwrap();
    // SEAM-03 INV-MD-12: one transaction carried every write
    assert_eq!(mem.begins(), begins + 1);
    assert!(!w.replayed);
    assert_eq!(
        (w.restore, w.state, w.audit.partition, w.audit_event_id),
        (rd(0xD1), RestoreRecordState::Planned, 0, [0xD1; 16])
    );
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(r, planned(0xD1));
    assert_eq!(
        head_of(&mem, &s).unwrap().open,
        Some(vec![0xD1; 16]),
        "SEAM-24 INV-BAK-12: the head names the open restore"
    );
    let rec = idem_row(&mem, &s, &restore_idem(7, 0x11)).unwrap();
    assert_eq!(
        (rec.status, rec.resource_id, rec.audit_event_id),
        (202, vec![0xD1; 16], vec![0xD1; 16])
    );
    assert_eq!(rec.audit_commit_order, w.audit.commit_order);
    let facts = seen.lock().unwrap();
    assert_eq!(facts.len(), 1);
    assert_eq!(
        (
            facts[0].state,
            facts[0].resolved_seq,
            facts[0].failure_code.as_str()
        ),
        (RestoreRecordState::Planned, 1, "")
    );
    // the record, the head, the idempotency record, the audit event and its partition head
    assert_eq!(mem.snapshot().len(), before + 5);
}

#[test]
fn t41_replay_answers_the_first() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    let first = created(&mem, &s, planned(0xD1), 7, 0x11, &seen).unwrap();
    let before = mem.snapshot();
    // the resend carries the same key and body (the storage minted a fresh rd for it, which is never written)
    let again = created(&mem, &s, planned(0xD9), 7, 0x11, &seen).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (
            again.restore,
            again.state,
            again.audit,
            again.audit_event_id
        ),
        (
            first.restore,
            RestoreRecordState::Planned,
            first.audit,
            first.audit_event_id
        )
    );
    assert_eq!(mem.snapshot(), before, "a replay writes nothing");
    assert!(record_of(&mem, &s, 0xD9).is_none());
    assert_eq!(seen.lock().unwrap().len(), 1, "a replay emits no audit row");
}

#[test]
fn t41_key_reuse_other_body_refused() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    created(&mem, &s, planned(0xD1), 7, 0x11, &seen).unwrap();
    let before = mem.snapshot();
    // SEAM-20 INV-ERR-24: the same key with another body (another binding digest) is refused, nothing written
    let e = created(&mem, &s, planned(0xD2), 7, 0x22, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before);
    // and the same key under another operation (an abort reusing the create's key) is refused alike
    let i = ProfileIdempotency {
        operation: "metadata.restore.abort".into(),
        ..restore_idem(7, 0x11)
    };
    let e = block_on(abort(&mem, &s, rd(0xD1), &i, |_: &AbortedFacts| {
        Ok((draft(9), [9; 16]))
    }))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t41_deny_second_non_terminal_restore_writes_nothing() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    created(&mem, &s, planned(0xD1), 1, 0x11, &seen).unwrap();
    let before = mem.snapshot();
    // SEAM-24 INV-BAK-12: DENY: a second restore (Planned or Failed) while one is open, nothing written
    for (fp, r) in [(2, planned(0xD2)), (3, failed(0xD3))] {
        let e = created(&mem, &s, r, fp, 0x12, &seen).unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
        assert_eq!(mem.snapshot(), before);
    }
    // ALLOW: once the open restore is aborted, the next one takes the head
    aborted(&mem, &s, 0xD1, 9, &Mutex::new(Vec::new())).unwrap();
    let w = created(&mem, &s, planned(0xD4), 4, 0x14, &seen).unwrap();
    assert_eq!(w.state, RestoreRecordState::Planned);
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![0xD4; 16]));
}

#[test]
fn t41_failed_plan_writes_failed_without_head() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    let w = created(&mem, &s, failed(0xD1), 1, 0x11, &seen).unwrap();
    assert_eq!(w.state, RestoreRecordState::Failed);
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(
        (r.state(), r.failure_code.as_str()),
        (RestoreRecordState::Failed, "BAK_SCHEMA_UNSUPPORTED")
    );
    assert!(
        head_of(&mem, &s).is_none(),
        "a failed plan never takes the head"
    );
    let first = seen.lock().unwrap()[0].clone();
    assert_eq!(
        (first.state, first.failure_code),
        (
            RestoreRecordState::Failed,
            "BAK_SCHEMA_UNSUPPORTED".to_owned()
        )
    );
    assert_eq!(
        idem_row(&mem, &s, &restore_idem(1, 0x11)).unwrap().status,
        202
    );
    // the slot stays free: a planned restore after it opens
    created(&mem, &s, planned(0xD2), 2, 0x12, &seen).unwrap();
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![0xD2; 16]));
}

#[test]
fn t41_planned_without_this_clusters_accepted_checkpoint_is_written_failed() {
    let mem = seeded(A);
    let s = rscope(A);
    let seen = Mutex::new(Vec::new());
    // SEAM-24 INV-BAK-07: a plan naming another manifest digest than the accepted checkpoint's fails V1
    let other_digest = RestoreRecord {
        manifest_digest: vec![0xEE; 32],
        ..planned(0xD1)
    };
    let w = created(&mem, &s, other_digest, 1, 0x11, &seen).unwrap();
    assert_eq!(w.state, RestoreRecordState::Failed);
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(r.failure_code, "BAK_REPOSITORY_INTEGRITY");
    assert!(head_of(&mem, &s).is_none());
    // and a plan naming a checkpoint this cluster never accepted
    let unknown = RestoreRecord {
        checkpoint_id: vec![0xC9; 16],
        ..planned(0xD2)
    };
    assert_eq!(
        created(&mem, &s, unknown, 2, 0x12, &seen).unwrap().state,
        RestoreRecordState::Failed
    );
}

#[test]
fn t41_deny_foreign_policy_wrong_repository_and_wrong_scope() {
    let mem = seeded(A);
    let seen = Mutex::new(Vec::new());
    let before = mem.snapshot();
    // SEAM-03 INV-MD-05: namespace B has no policy POLICY (A's is not under B's key): concealed, nothing written
    let e = created(&mem, &rscope(B), planned(0xD1), 1, 0x11, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    // SEAM-24 INV-BAK-21: a repository that is not the policy's is refused
    let other_repo = RestoreRecord {
        repository_id: vec![0xB3; 16],
        ..planned(0xD2)
    };
    let e = created(&mem, &rscope(A), other_repo, 2, 0x12, &seen).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    // SEAM-03 INV-MD-02: another actor's scope, a scope of another purpose, a record of another requester
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let e = created(
        &mem,
        &rscope_as(A, Some(other)),
        planned(0xD3),
        3,
        0x13,
        &seen,
    )
    .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let ticket = MetadataScope::for_test_backup_ticket(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x7D),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(actor()),
    );
    let e = created(&mem, &ticket, planned(0xD4), 4, 0x14, &seen).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let not_mine = RestoreRecord {
        requested_by: vec![0x5B; 16],
        ..planned(0xD5)
    };
    let e = created(&mem, &rscope(A), not_mine, 5, 0x15, &seen).unwrap_err();
    assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
    assert_eq!(mem.snapshot(), before);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn t41_abort_clears_head_and_audits() {
    let mem = seeded(A);
    let s = rscope(A);
    created(&mem, &s, planned(0xD1), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    let seen = Mutex::new(Vec::new());
    let begins = mem.begins();
    let w = aborted(&mem, &s, 0xD1, 2, &seen).unwrap();
    assert_eq!(mem.begins(), begins + 1);
    assert_eq!(
        (w.state, w.replayed, w.audit_event_id),
        (RestoreRecordState::Aborted, false, [0x11; 16])
    );
    assert_eq!(
        record_of(&mem, &s, 0xD1).unwrap().state(),
        RestoreRecordState::Aborted
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, None, "the head is cleared");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![AbortedFacts {
            restore: rd(0xD1),
            policy: BackupPolicyId::from_bytes([POLICY; 16]).unwrap(),
            from: RestoreRecordState::Planned,
        }]
    );
    assert_eq!(
        idem_row(&mem, &s, &abort_idem(2, 0x33)).unwrap().status,
        200
    );
    // the abort's replay answers it and writes nothing
    let before = mem.snapshot();
    let again = aborted(&mem, &s, 0xD1, 2, &seen).unwrap();
    assert!(again.replayed && again.state == RestoreRecordState::Aborted);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn t41_deny_abort_of_terminal() {
    let mem = seeded(A);
    let s = rscope(A);
    let none = Mutex::new(Vec::new());
    created(&mem, &s, planned(0xD1), 1, 0x11, &none).unwrap();
    aborted(&mem, &s, 0xD1, 2, &Mutex::new(Vec::new())).unwrap();
    created(&mem, &s, failed(0xD2), 3, 0x13, &none).unwrap();
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    // SEAM-24 INV-BAK-12: DENY: an Aborted or a Failed restore is over; a second abort is a state conflict
    for (r, fp) in [(0xD1, 4), (0xD2, 5)] {
        let e = aborted(&mem, &s, r, fp, &seen).unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT, "{r:#x}");
    }
    // DENY: an unknown restore and another namespace's are concealed alike
    let e = aborted(&mem, &s, 0xD7, 6, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    let e = aborted(&mem, &rscope(B), 0xD2, 7, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    assert_eq!(mem.snapshot(), before);
    assert!(seen.lock().unwrap().is_empty());
}

// ------------------------------------------------------------------------------------------------ S4.18 T4-2

use crate::restore::{
    StartedFacts, ValidateAsk, ValidateOutcome, ValidatedFacts, check_stage, replay_only, start,
    validate,
};
use core::num::NonZeroU64;
use nv_stx_backup::restore::StageFence;
use nv_stx_metadata::authority::TxnOptions;

fn validate_idem(fp: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.restore.validate".into(),
        ..idem(fp, 0x44)
    }
}

fn start_idem(fp: u64) -> ProfileIdempotency {
    ProfileIdempotency {
        operation: "metadata.restore.start".into(),
        ..idem(fp, 0x55)
    }
}

/// Validates restore `r` bound to `digest` with `outcome` under key `fp`.
fn validated_with(
    mem: &Mem,
    s: &MetadataScope,
    r: u8,
    digest: [u8; 32],
    outcome: ValidateOutcome,
    fp: u64,
    seen: &Mutex<Vec<ValidatedFacts>>,
) -> Result<RestoreWritten, MdError> {
    let ask = ValidateAsk {
        restore: rd(r),
        plan_digest: digest,
        outcome,
    };
    block_on(validate(
        mem,
        s,
        ask,
        &validate_idem(fp),
        |f: &ValidatedFacts| {
            seen.lock().unwrap().push(f.clone());
            Ok((draft(r.wrapping_add(0x50)), [r.wrapping_add(0x50); 16]))
        },
    ))
}

fn validated(
    mem: &Mem,
    s: &MetadataScope,
    r: u8,
    fp: u64,
    seen: &Mutex<Vec<ValidatedFacts>>,
) -> Result<RestoreWritten, MdError> {
    validated_with(mem, s, r, [0x9D; 32], ValidateOutcome::Validated, fp, seen)
}

fn started(
    mem: &Mem,
    s: &MetadataScope,
    r: u8,
    fp: u64,
    seen: &Mutex<Vec<StartedFacts>>,
) -> Result<RestoreWritten, MdError> {
    started_with(mem, s, r, fp, &reserve(), seen)
}

/// (S4.18 T4-3e) The fresh reservation ID `0x5E…` a start reserves under; (T4-3f) the estimate is the record's.
fn reserve() -> crate::restore_quota::RestoreReserve {
    crate::restore_quota::RestoreReserve {
        reservation: nv_stx_types::id::ReservationId::from_bytes([0x5E; 16]).unwrap(),
        record_lease: nv_stx_types::id::StagingLeaseId::from_bytes([0x43; 16]).unwrap(),
    }
}

fn started_with(
    mem: &Mem,
    s: &MetadataScope,
    r: u8,
    fp: u64,
    ask: &crate::restore_quota::RestoreReserve,
    seen: &Mutex<Vec<StartedFacts>>,
) -> Result<RestoreWritten, MdError> {
    // each start key emits its own audit event ID
    let e = r
        .wrapping_add(0x60)
        .wrapping_add(u8::try_from(fp & 0x0F).unwrap());
    block_on(start(
        mem,
        s,
        rd(r),
        ask,
        &start_idem(fp),
        |f: &StartedFacts| {
            seen.lock().unwrap().push(*f);
            Ok((draft(e), [e; 16]))
        },
    ))
}

/// The stage fence of `r` at generation `g` with the planned digest, checked in its own transaction.
fn fence_check(mem: &Mem, s: &MetadataScope, r: u8, g: u64) -> Result<(), MdError> {
    let fence = StageFence {
        restore: rd(r),
        plan_digest: [0x9D; 32],
        generation: NonZeroU64::new(g).unwrap(),
    };
    block_on(async {
        let mut txn = mem.begin(s, TxnOptions::publication(s.deadline())).await?;
        let r = check_stage(&mut txn, &fence).await.map(|_| ());
        let _ = txn.rollback().await;
        r
    })
}

/// A created and validated restore `r` in namespace [`A`]. (S4.18 T4-3f-2a) Its plan's estimate is 0, as a plan
/// without records records it (Q-3: records 0 exactly when stored bytes 0): verification holds the staged records'
/// Σ `stored_length` to it (I7), and these fixtures stage none.
fn validated_restore(r: u8) -> (Mem, MetadataScope) {
    validated_restore_with(r, Some(0))
}

/// (S4.18 T4-3f) As [`validated_restore`], its plan recording `estimate` (field 31; `None`: a record written before it).
fn validated_restore_with(r: u8, estimate: Option<u64>) -> (Mem, MetadataScope) {
    let mem = seeded(A);
    let s = rscope(A);
    let record = RestoreRecord {
        reserve_estimate: estimate,
        ..planned(r)
    };
    created(&mem, &s, record, 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    validated(&mem, &s, r, 2, &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

#[test]
fn t42_validate_allow_writes_validated_audit_and_idem_in_one_commit() {
    let mem = seeded(A);
    let s = rscope(A);
    created(&mem, &s, planned(0xD1), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    let seen = Mutex::new(Vec::new());
    let begins = mem.begins();
    let w = validated(&mem, &s, 0xD1, 2, &seen).unwrap();
    assert_eq!(mem.begins(), begins + 1);
    assert_eq!(
        (w.state, w.stage_generation, w.replayed),
        (RestoreRecordState::Validated, 0, false)
    );
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(
        r,
        RestoreRecord {
            state: RestoreRecordState::Validated as i32,
            ..planned(0xD1)
        }
    );
    assert_eq!(
        head_of(&mem, &s).unwrap().open,
        Some(vec![0xD1; 16]),
        "a validated restore keeps the head"
    );
    assert_eq!(idem_row(&mem, &s, &validate_idem(2)).unwrap().status, 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![ValidatedFacts {
            restore: rd(0xD1),
            state: RestoreRecordState::Validated,
            policy: BackupPolicyId::from_bytes([POLICY; 16]).unwrap(),
            resolved_seq: 1,
            failure_code: String::new(),
        }]
    );
    // the replay answers the first and writes nothing; the replay probe answers it before any other read
    let before = mem.snapshot();
    let again = validated(&mem, &s, 0xD1, 2, &seen).unwrap();
    assert!(again.replayed && again.state == RestoreRecordState::Validated);
    let probed = block_on(replay_only(&mem, &s, &validate_idem(2))).unwrap();
    assert_eq!(
        probed.map(|p| (p.restore, p.replayed)),
        Some((rd(0xD1), true))
    );
    assert_eq!(
        block_on(replay_only(&mem, &s, &validate_idem(3))).unwrap(),
        None
    );
    assert_eq!(mem.snapshot(), before);
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[test]
fn t42_deny_validate_twice_or_a_changed_digest_writes_nothing() {
    let (mem, s) = validated_restore(0xD1);
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    // SEAM-24 INV-BAK-12: DENY: a second validate (another key) of a Validated restore is a state conflict
    let e = validated(&mem, &s, 0xD1, 3, &seen).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    // SEAM-24 INV-BAK-07: DENY: a plan digest other than the record's is a state conflict
    let mem2 = seeded(A);
    created(&mem2, &s, planned(0xD2), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    let before2 = mem2.snapshot();
    let e = validated_with(
        &mem2,
        &s,
        0xD2,
        [0x9E; 32],
        ValidateOutcome::Validated,
        4,
        &seen,
    )
    .unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(mem2.snapshot(), before2);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn t42_failed_validate_clears_the_head_and_frees_the_slot() {
    let mem = seeded(A);
    let s = rscope(A);
    created(&mem, &s, planned(0xD1), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    let seen = Mutex::new(Vec::new());
    let w = validated_with(
        &mem,
        &s,
        0xD1,
        [0x9D; 32],
        ValidateOutcome::Failed {
            code: "BAK_TRUST_CLASS_MISMATCH".into(),
            unsupported: Vec::new(),
        },
        2,
        &seen,
    )
    .unwrap();
    assert_eq!(w.state, RestoreRecordState::Failed);
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(
        (r.state(), r.failure_code.as_str()),
        (RestoreRecordState::Failed, "BAK_TRUST_CLASS_MISMATCH")
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, None, "the head is cleared");
    assert_eq!(seen.lock().unwrap()[0].state, RestoreRecordState::Failed);
    // the slot is free: the next create takes the head
    created(&mem, &s, planned(0xD2), 3, 0x13, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![0xD2; 16]));
}

#[test]
fn t42_validate_of_a_checkpoint_no_longer_accepted_is_written_failed() {
    let mem = seeded(A);
    let s = rscope(A);
    created(&mem, &s, planned(0xD1), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    // the checkpoint row is no longer Accepted
    let checkpoint = CheckpointId::from_bytes([CK; 16]).unwrap();
    let mut ck = mem
        .get::<Checkpoint>(&s, &CheckpointKey { checkpoint })
        .unwrap()
        .record;
    ck.state = CheckpointState::Rejected as i32;
    ck.code = "BAK_PROPOSAL_GAP".into();
    ck.manifest_digest = None;
    ck.bytes = None;
    ck.accepted_commit_ts = None;
    plant(
        &mem,
        &s,
        CheckpointKey { checkpoint }.encode(&s).unwrap(),
        &ck,
    );
    let seen = Mutex::new(Vec::new());
    let w = validated(&mem, &s, 0xD1, 2, &seen).unwrap();
    assert_eq!(w.state, RestoreRecordState::Failed);
    assert_eq!(
        record_of(&mem, &s, 0xD1).unwrap().failure_code,
        "BAK_REPOSITORY_INTEGRITY"
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, None);
    assert_eq!(
        seen.lock().unwrap()[0].failure_code,
        "BAK_REPOSITORY_INTEGRITY"
    );
}

#[test]
fn t42_start_moves_validated_to_staging_one_and_a_resume_to_two() {
    let mem = seeded(A);
    let s = rscope(A);
    created(&mem, &s, planned(0xD1), 1, 0x11, &Mutex::new(Vec::new())).unwrap();
    let seen = Mutex::new(Vec::new());
    // SEAM-24 INV-BAK-12: DENY: a Planned restore is not started, nothing written
    let before = mem.snapshot();
    let e = started(&mem, &s, 0xD1, 2, &seen).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    validated(&mem, &s, 0xD1, 3, &Mutex::new(Vec::new())).unwrap();
    // ALLOW: Validated -> Staging(1), the head untouched
    let begins = mem.begins();
    let w = started(&mem, &s, 0xD1, 4, &seen).unwrap();
    assert_eq!(mem.begins(), begins + 1);
    assert_eq!(
        (w.state, w.stage_generation, w.replayed),
        (RestoreRecordState::Staging, 1, false)
    );
    let r = record_of(&mem, &s, 0xD1).unwrap();
    assert_eq!(
        (r.state(), r.stage_generation),
        (RestoreRecordState::Staging, 1)
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![0xD1; 16]));
    assert_eq!(idem_row(&mem, &s, &start_idem(4)).unwrap().status, 202);
    // the replay under the same key answers generation 1 and does not bump (ruling R-a)
    let before = mem.snapshot();
    let again = started(&mem, &s, 0xD1, 4, &seen).unwrap();
    assert!(again.replayed);
    assert_eq!(
        (again.state, again.stage_generation),
        (RestoreRecordState::Staging, 1)
    );
    assert_eq!(mem.snapshot(), before);
    // a resume under a new key moves 1 -> 2
    let w = started(&mem, &s, 0xD1, 5, &seen).unwrap();
    assert_eq!(
        (w.state, w.stage_generation),
        (RestoreRecordState::Staging, 2)
    );
    assert_eq!(record_of(&mem, &s, 0xD1).unwrap().stage_generation, 2);
    let facts = seen.lock().unwrap();
    assert_eq!(facts.len(), 2);
    assert_eq!(
        (
            facts[0].from,
            facts[0].stage_generation.get(),
            facts[0].plan_digest
        ),
        (RestoreRecordState::Validated, 1, [0x9D; 32])
    );
    assert_eq!(
        (facts[1].from, facts[1].stage_generation.get()),
        (RestoreRecordState::Staging, 2)
    );
}

#[test]
fn t42_check_stage_refuses_a_stale_generation_and_an_aborted_restore() {
    let (mem, s) = validated_restore(0xD1);
    let none = Mutex::new(Vec::new());
    // Validated is not Staging: refused
    assert_eq!(
        fence_check(&mem, &s, 0xD1, 1).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    started(&mem, &s, 0xD1, 3, &none).unwrap();
    // ALLOW: the current generation and plan
    fence_check(&mem, &s, 0xD1, 1).unwrap();
    started(&mem, &s, 0xD1, 4, &none).unwrap();
    // SEAM-24 INV-BAK-12: DENY (ruling R-c): generation 1 after the bump to 2 is stale
    assert_eq!(
        fence_check(&mem, &s, 0xD1, 1).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    fence_check(&mem, &s, 0xD1, 2).unwrap();
    // DENY: another plan digest at the current generation
    let other = StageFence {
        restore: rd(0xD1),
        plan_digest: [0x9E; 32],
        generation: NonZeroU64::new(2).unwrap(),
    };
    let e = block_on(async {
        let mut txn = mem.begin(&s, TxnOptions::publication(s.deadline())).await?;
        let r = check_stage(&mut txn, &other).await.map(|_| ());
        let _ = txn.rollback().await;
        r
    })
    .unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    // DENY: an unknown restore, and once aborted, the current generation too
    assert_eq!(
        fence_check(&mem, &s, 0xD7, 2).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    aborted(&mem, &s, 0xD1, 6, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(
        fence_check(&mem, &s, 0xD1, 2).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
}

#[test]
fn t42_abort_from_validated_and_from_staging_frees_the_head() {
    for staging in [false, true] {
        let (mem, s) = validated_restore(0xD1);
        if staging {
            started(&mem, &s, 0xD1, 3, &Mutex::new(Vec::new())).unwrap();
        }
        let seen = Mutex::new(Vec::new());
        let w = aborted(&mem, &s, 0xD1, 4, &seen).unwrap();
        assert_eq!(w.state, RestoreRecordState::Aborted);
        let r = record_of(&mem, &s, 0xD1).unwrap();
        assert_eq!(r.state(), RestoreRecordState::Aborted);
        assert_eq!(
            r.stage_generation,
            u64::from(staging),
            "the generation reached is kept"
        );
        assert_eq!(head_of(&mem, &s).unwrap().open, None);
        let from = if staging {
            RestoreRecordState::Staging
        } else {
            RestoreRecordState::Validated
        };
        assert_eq!(seen.lock().unwrap()[0].from, from);
        // the slot is free: a new create plans
        let w = created(&mem, &s, planned(0xD2), 5, 0x15, &Mutex::new(Vec::new())).unwrap();
        assert_eq!(w.state, RestoreRecordState::Planned);
        assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![0xD2; 16]));
    }
}

#[test]
fn t42_deny_foreign_namespace_and_wrong_purpose_write_nothing() {
    let (mem, s) = validated_restore(0xD1);
    let before = mem.snapshot();
    let vseen = Mutex::new(Vec::new());
    let sseen = Mutex::new(Vec::new());
    // SEAM-03 INV-MD-05: another namespace's restore is concealed for validate and start
    let e = validated(&mem, &rscope(B), 0xD1, 7, &vseen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    let e = started(&mem, &rscope(B), 0xD1, 8, &sseen).unwrap_err();
    assert_eq!(e.code(), err::ERR_CONCEALED_NOT_FOUND);
    // SEAM-03 INV-MD-02: a scope of another purpose or another actor is MD_SCOPE_VIOLATION
    let ticket = MetadataScope::for_test_backup_ticket(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([A; 16]).unwrap(),
        commit(0x7D),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
        Some(actor()),
    );
    let e = validated(&mem, &ticket, 0xD1, 9, &vseen).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = started(&mem, &ticket, 0xD1, 10, &sseen).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let other = PrincipalId::from_bytes([0x5B; 16]).unwrap();
    let e = started(&mem, &rscope_as(A, Some(other)), 0xD1, 11, &sseen).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = block_on(replay_only(&mem, &ticket, &validate_idem(2))).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    // a start key reused for a validate is refused (another operation under the key)
    started(&mem, &s, 0xD1, 12, &sseen).unwrap();
    let before_reuse = mem.snapshot();
    let reuse = ProfileIdempotency {
        operation: "metadata.restore.validate".into(),
        ..start_idem(12)
    };
    let e = block_on(validate(
        &mem,
        &s,
        ValidateAsk {
            restore: rd(0xD1),
            plan_digest: [0x9D; 32],
            outcome: ValidateOutcome::Validated,
        },
        &reuse,
        |_: &ValidatedFacts| Ok((draft(9), [9; 16])),
    ))
    .unwrap_err();
    assert_eq!(e.code(), err::ERR_IDEMPOTENCY_KEY_REUSED);
    assert_eq!(mem.snapshot(), before_reuse);
    assert_ne!(mem.snapshot(), before, "only the owner's start wrote");
    assert!(vseen.lock().unwrap().is_empty());
    assert_eq!(sseen.lock().unwrap().len(), 1);
}

// S4.18 T4-3a: staging into 0x31, completion and the discard, reusing this module's restore facts
#[path = "restore_stage_tests.rs"]
mod stage;
