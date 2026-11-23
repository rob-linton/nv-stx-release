//! S4.18 T4-3a: restore staging into `0x31` over the in-memory double, every read and write through the real
//! `ScopeGate` (`Mem::gated`, as `TikvTxn`), under the RestoreStage scope of one restore (CT-BAK-20, CT-BAK-46 staging
//! half).
//!
//! - stage ALLOW: a batch at the current generation writes its rows verbatim under the restore's own `0x31` header and
//!   advances the cursor in one transaction; a replay of the last batch writes nothing; after a start's `g → g + 1` the
//!   next batch continues the cursor, and completion moves `Staging → Staged` with its audit row.
//! - stage DENY, each with nothing written: a stale generation, an index out of turn, the last index with other bytes,
//!   a row already staged, a foreign owner stamp, frames that do not parse, a scope of another purpose or restore.
//! - discard: abort or failure of a restore that staged rows keeps the head and owes a discard; bounded steps delete
//!   only its own `0x31` rows (another restore's and every `0x30` row byte-identical), the last one frees the head; a
//!   create is refused while one is owed and succeeds after; a failed step writes nothing and the next one resumes.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::restore_stage::{
    DISCARD_PAGE, StagedFacts, StagingFailedFacts, complete_stage, discard_step, fail_staging,
    pending_discard, stage_batch,
};
use nv_stx_backup::restore_stage::{CHAIN_ZERO, CompleteReport, batch_digest, next_chain};
use nv_stx_backup::snapshot::push_row;
use nv_stx_metadata::key::{DomainClass, KeyBuf};

const R: u8 = 0xD1;

/// The RestoreStage scope of restore `r` in namespace `ns` (tenant 1), self-marked with the drafts' CommitId.
fn sscope(ns: u8, r: u8) -> MetadataScope {
    MetadataScope::for_test_restore_stage(
        TenantId::from_bytes([1; 16]).unwrap(),
        NamespaceId::from_bytes([ns; 16]).unwrap(),
        rd(r),
        commit(0x7D),
        Deadline::after(Instant::now(), Duration::from_secs(5)),
    )
}

fn fence(r: u8, g: u64) -> StageFence {
    StageFence {
        restore: rd(r),
        plan_digest: [0x9D; 32],
        generation: NonZeroU64::new(g).unwrap(),
    }
}

/// Source row `i` of namespace `ns` as a backup carries it: a BackupPolicy `0xB0` kind `0x01` row's key tuple (after
/// the family byte) and its §3.5 value with the namespace's own owner stamp (`owner` overrides the namespace).
fn source_row(ns: u8, owner: u8, i: u32) -> (Vec<u8>, Vec<u8>) {
    let s = rscope(owner);
    let mut id = [0x5A; 16];
    id[0] = 0xA0;
    id[1..5].copy_from_slice(&i.to_be_bytes());
    let policy = BackupPolicyId::from_bytes(id).unwrap();
    let key = BackupPolicyKey { policy }.encode(&rscope(ns)).unwrap();
    let mut body = Vec::new();
    BackupPolicy {
        policy_id: id.to_vec(),
        generation: 1,
        dest_id: vec![0x0D; 16],
        egress_grant: vec![0x49; 16],
        repository_id: vec![0xB2; 16],
        interval_s: 3600,
        verify_every_s: 86_400,
        state: STATE_ACTIVE,
        required: false,
        backup_encryption: ENCRYPTION_NONE,
    }
    .encode_body(&mut body)
    .unwrap();
    let header = ValueHeader {
        domain: DomainClass::Namespace,
        family: BackupPolicy::FAMILY,
        protection: ValueProtection::None,
        schema_id: <BackupPolicy as Record>::SCHEMA_ID,
        schema_version: <BackupPolicy as Record>::SCHEMA_VERSION,
        flags: 0,
        owner_tenant: *s.tenant_id().unwrap().as_bytes(),
        owner_namespace: *s.namespace_id().unwrap().as_bytes(),
        record_revision: 3,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    // the value as its owner's own key stores it (the codec writes no foreign stamp; the tuple is the same shape)
    let owned = BackupPolicyKey { policy }.encode(&s).unwrap();
    let (kh, _) = validate_key(&owned).unwrap();
    let value = encode_value(&kh, &header, &body).unwrap();
    // the tuple: the key after `01 30 tenant namespace family`
    (key[35..].to_vec(), value)
}

/// The frames of source rows `from..to` of namespace `ns`.
fn frames(ns: u8, from: u32, to: u32) -> Vec<u8> {
    let mut out = Vec::new();
    for i in from..to {
        let (tuple, value) = source_row(ns, ns, i);
        push_row(&mut out, BackupPolicy::FAMILY, &tuple, &value).unwrap();
    }
    out
}

/// The `0x31` key restore `r` of namespace `ns` stages source row `i` at.
fn staged_key(ns: u8, r: u8, i: u32) -> Vec<u8> {
    let (tuple, _) = source_row(ns, ns, i);
    let mut k = KeyBuf::staging(&[1; 16], &[ns; 16], &[r; 16], BackupPolicy::FAMILY)
        .unwrap()
        .finish()
        .unwrap();
    k.extend_from_slice(&tuple);
    k
}

/// The `0x31` rows of restore `r` in namespace `ns` now stored.
fn staged_rows(mem: &Mem, ns: u8, r: u8) -> usize {
    let mut header = KeyBuf::staging(&[1; 16], &[ns; 16], &[r; 16], 0)
        .unwrap()
        .finish()
        .unwrap();
    header.pop();
    mem.snapshot()
        .keys()
        .filter(|k| k.starts_with(&header))
        .count()
}

/// Every stored row that is not a `0x31` row.
fn live_rows(mem: &Mem) -> BTreeMap<Vec<u8>, Vec<u8>> {
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| k.get(1) != Some(&0x31))
        .collect()
}

fn staged(
    mem: &Mem,
    ns: u8,
    r: u8,
    g: u64,
    index: u32,
    batch: &[u8],
) -> Result<crate::restore_stage::StageWritten, MdError> {
    block_on(stage_batch(mem, &sscope(ns, r), &fence(r, g), index, batch))
}

fn completed(
    mem: &Mem,
    r: u8,
    g: u64,
    report: CompleteReport,
    seen: &Mutex<Vec<StagedFacts>>,
) -> Result<crate::restore_stage::StageWritten, MdError> {
    block_on(complete_stage(
        mem,
        &sscope(A, r),
        &fence(r, g),
        &report,
        |f: &StagedFacts| {
            seen.lock().unwrap().push(*f);
            Ok(draft(r.wrapping_add(0x70)))
        },
    ))
}

fn discarded(mem: &Mem, r: u8) -> Result<crate::restore_stage::DiscardStep, MdError> {
    block_on(discard_step(mem, &sscope(A, r)))
}

/// A restore `R` in namespace [`A`] started once: `Staging` at generation 1.
fn staging_restore() -> (Mem, MetadataScope) {
    let (mem, s) = validated_restore(R);
    started(&mem, &s, R, 3, &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

#[test]
fn ct_bak_20_current_generation_batch_writes_rows_and_cursor() {
    let (mem, s) = staging_restore();
    let batch = frames(A, 0, 3);
    let live = live_rows(&mem);
    let begins = mem.begins();
    let w = staged(&mem, A, R, 1, 0, &batch).unwrap();
    assert_eq!(mem.begins(), begins + 1);
    let digest = batch_digest(&batch);
    assert_eq!(
        (w.state, w.cursor.batches, w.cursor.rows, w.replayed),
        (RestoreRecordState::Staging, 1, 3, false)
    );
    assert_eq!(w.cursor.chain, next_chain(&CHAIN_ZERO, &digest));
    assert_eq!(w.cursor.last_digest, digest);
    // SEAM-24 INV-BAK-29: each row verbatim (its 0x30 header, owner stamp and revision) under the restore's own header
    let rows = mem.snapshot();
    for i in 0..3 {
        assert_eq!(rows.get(&staged_key(A, R, i)), Some(&source_row(A, A, i).1));
    }
    assert_eq!(staged_rows(&mem, A, R), 3);
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!((r.staged_batches, r.staged_rows), (1, 3));
    assert_eq!(r.stage_chain, w.cursor.chain.to_vec());
    // nothing but the record changed among the live rows; no audit row for a batch
    let mut after = live_rows(&mem);
    let rk = RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap();
    after.remove(&rk);
    let mut before = live;
    before.remove(&rk);
    assert_eq!(after, before);
}

#[test]
fn ct_bak_20_stale_generation_batch_refused_writes_nothing() {
    let (mem, s) = staging_restore();
    staged(&mem, A, R, 1, 0, &frames(A, 0, 2)).unwrap();
    // a resume moves the generation to 2; the cursor survives it (ruling Q4)
    started(&mem, &s, R, 4, &Mutex::new(Vec::new())).unwrap();
    let before = mem.snapshot();
    // SEAM-24 INV-BAK-12: DENY: the old generation's writer is fenced, even for the next index
    let e = staged(&mem, A, R, 1, 1, &frames(A, 2, 4)).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    // ALLOW: generation 2 continues at index 1
    let w = staged(&mem, A, R, 2, 1, &frames(A, 2, 4)).unwrap();
    assert_eq!((w.cursor.batches, w.cursor.rows), (2, 4));
}

#[test]
fn ct_bak_20_replay_writes_nothing_and_out_of_turn_or_duplicate_is_refused() {
    let (mem, _) = staging_restore();
    let first = frames(A, 0, 3);
    staged(&mem, A, R, 1, 0, &first).unwrap();
    let before = mem.snapshot();
    // the last batch again, same bytes: a replay answering the cursor, nothing written
    let again = staged(&mem, A, R, 1, 0, &first).unwrap();
    assert!(again.replayed);
    assert_eq!((again.cursor.batches, again.cursor.rows), (1, 3));
    assert_eq!(mem.snapshot(), before);
    // DENY: the last index with other bytes, a gap, and index 1 carrying a row batch 0 staged
    for (index, batch, code) in [
        (0, frames(A, 0, 2), bak::BAK_RESTORE_STATE_CONFLICT),
        (2, frames(A, 3, 5), bak::BAK_RESTORE_STATE_CONFLICT),
        (1, frames(A, 2, 5), bak::BAK_REPOSITORY_INTEGRITY),
    ] {
        let e = staged(&mem, A, R, 1, index, &batch).unwrap_err();
        assert_eq!(e.code(), code, "index {index}");
        assert_eq!(mem.snapshot(), before, "index {index}");
    }
}

#[test]
fn ct_bak_20_deny_foreign_owner_malformed_frames_and_wrong_scope_write_nothing() {
    let (mem, s) = staging_restore();
    let before = mem.snapshot();
    // SEAM-24 INV-BAK-07: a row stamped with another namespace's owner
    let mut foreign = Vec::new();
    let (tuple, value) = source_row(A, B, 0);
    push_row(&mut foreign, BackupPolicy::FAMILY, &tuple, &value).unwrap();
    let e = staged(&mem, A, R, 1, 0, &foreign).unwrap_err();
    assert_eq!(e.code(), bak::BAK_SCOPE_MISMATCH);
    // bytes that are not whole frames
    let mut cut = frames(A, 0, 2);
    cut.pop();
    let e = staged(&mem, A, R, 1, 0, &cut).unwrap_err();
    assert_eq!(e.code(), bak::BAK_REPOSITORY_INTEGRITY);
    // SEAM-03 INV-MD-02: the RestoreAdmin scope, and the staging scope of another restore, are refused
    let batch = frames(A, 0, 2);
    let e = block_on(stage_batch(&mem, &s, &fence(R, 1), 0, &batch)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = block_on(stage_batch(&mem, &sscope(A, 0xD7), &fence(R, 1), 0, &batch)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    // another namespace's staging scope of the same restore ID finds no record there
    let e = staged(&mem, B, R, 1, 0, &frames(B, 0, 2)).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn ct_bak_20_crash_resume_continues_and_completion_reaches_staged() {
    let (mem, s) = staging_restore();
    let (b0, b1) = (frames(A, 0, 3), frames(A, 3, 8));
    staged(&mem, A, R, 1, 0, &b0).unwrap();
    // the writer crashed; a resume bumps 1 -> 2 and the new writer continues at index 1
    started(&mem, &s, R, 4, &Mutex::new(Vec::new())).unwrap();
    staged(&mem, A, R, 2, 1, &b1).unwrap();
    let chain = next_chain(
        &next_chain(&CHAIN_ZERO, &batch_digest(&b0)),
        &batch_digest(&b1),
    );
    let seen = Mutex::new(Vec::new());
    // DENY: a report that is not the record's cursor, or the old generation's, writes nothing
    let before = mem.snapshot();
    for (g, report) in [
        (
            2,
            CompleteReport {
                batches: 2,
                rows: 7,
                chain,
            },
        ),
        (
            2,
            CompleteReport {
                batches: 1,
                rows: 3,
                chain,
            },
        ),
        (
            1,
            CompleteReport {
                batches: 2,
                rows: 8,
                chain,
            },
        ),
    ] {
        let e = completed(&mem, R, g, report, &seen).unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
        assert_eq!(mem.snapshot(), before);
    }
    // ALLOW: Staging -> Staged at generation 2 with its audit row
    let report = CompleteReport {
        batches: 2,
        rows: 8,
        chain,
    };
    let w = completed(&mem, R, 2, report, &seen).unwrap();
    assert_eq!((w.state, w.replayed), (RestoreRecordState::Staged, false));
    assert!(w.audit.is_some());
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(
        (r.state(), r.stage_generation, r.staged_rows),
        (RestoreRecordState::Staged, 2, 8)
    );
    assert_eq!(staged_rows(&mem, A, R), 8);
    {
        let facts = seen.lock().unwrap();
        assert_eq!(facts.len(), 1);
        assert_eq!(
            (
                facts[0].stage_generation.get(),
                facts[0].batches,
                facts[0].rows,
                facts[0].chain,
                facts[0].plan_digest
            ),
            (2, 2, 8, chain, [0x9D; 32])
        );
    }
    // a replay of the completion answers and writes nothing; staging after Staged is refused
    let before = mem.snapshot();
    let again = completed(&mem, R, 2, report, &seen).unwrap();
    assert!(again.replayed);
    assert_eq!(seen.lock().unwrap().len(), 1);
    let e = staged(&mem, A, R, 2, 2, &frames(A, 8, 9)).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

/// Stages 600 rows in three batches (255, 255, 90) of restore `R` at generation 1.
fn stage_600(mem: &Mem) -> CompleteReport {
    let mut chain = CHAIN_ZERO;
    for (i, (from, to)) in [(0, 255), (255, 510), (510, 600)].into_iter().enumerate() {
        let batch = frames(A, from, to);
        chain = next_chain(&chain, &batch_digest(&batch));
        staged(mem, A, R, 1, u32::try_from(i).unwrap(), &batch).unwrap();
    }
    CompleteReport {
        batches: 3,
        rows: 600,
        chain,
    }
}

#[test]
fn ct_bak_46_abort_discards_only_its_own_rows_in_bounded_steps() {
    for complete in [false, true] {
        let (mem, s) = staging_restore();
        let report = stage_600(&mem);
        if complete {
            completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
        }
        // another restore's 0x31 row in the same namespace (a fixture no CP-019 writer would leave)
        let neighbour = staged_key(A, 0xD9, 0);
        mem.insert_value(neighbour.clone(), source_row(A, A, 0).1);
        // SEAM-24 INV-BAK-12: (ruling Q5) the abort keeps the head while rows are owed a discard
        aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
        let r = record_of(&mem, &s, R).unwrap();
        assert_eq!(
            (r.state(), r.discard_pending),
            (RestoreRecordState::Aborted, true)
        );
        assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));
        assert_eq!(
            block_on(pending_discard(&mem, &s)).unwrap(),
            Some(rd(R)),
            "complete {complete}"
        );
        // DENY: a create while the discard is owed
        let before = mem.snapshot();
        let e = created(&mem, &s, planned(0xD2), 8, 0x18, &Mutex::new(Vec::new())).unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
        assert_eq!(mem.snapshot(), before);
        // the discard: 254 + 254 + 92, the last step clears the flag and frees the head
        let live = live_rows(&mem);
        let mut steps = Vec::new();
        loop {
            let step = discarded(&mem, R).unwrap();
            steps.push(step.deleted);
            if step.done {
                break;
            }
            assert!(steps.len() < 10, "the discard does not end");
        }
        assert_eq!(
            steps,
            vec![DISCARD_PAGE, DISCARD_PAGE, 600 - 2 * DISCARD_PAGE]
        );
        assert_eq!(staged_rows(&mem, A, R), 0);
        // SEAM-03 INV-MD-07: another restore's 0x31 row and every 0x30 row but the record and head are untouched
        assert_eq!(mem.snapshot().get(&neighbour), Some(&source_row(A, A, 0).1));
        let rk = RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap();
        let hk = RestoreHeadKey {
            namespace: s.namespace_id().unwrap(),
        }
        .encode(&s)
        .unwrap();
        let strip = |mut m: BTreeMap<Vec<u8>, Vec<u8>>| {
            m.remove(&rk);
            m.remove(&hk);
            m
        };
        assert_eq!(strip(live_rows(&mem)), strip(live));
        assert!(!record_of(&mem, &s, R).unwrap().discard_pending);
        assert_eq!(head_of(&mem, &s).unwrap().open, None);
        assert_eq!(block_on(pending_discard(&mem, &s)).unwrap(), None);
        // a further step is a no-op; a create plans again
        let before = mem.snapshot();
        assert_eq!(
            discarded(&mem, R).unwrap(),
            crate::restore_stage::DiscardStep {
                deleted: 0,
                done: true
            }
        );
        assert_eq!(mem.snapshot(), before);
        let w = created(&mem, &s, planned(0xD2), 8, 0x18, &Mutex::new(Vec::new())).unwrap();
        assert_eq!(w.state, RestoreRecordState::Planned);
    }
}

#[test]
fn ct_bak_46_a_failed_discard_step_writes_nothing_and_the_next_resumes() {
    let (mem, s) = staging_restore();
    stage_600(&mem);
    aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(discarded(&mem, R).unwrap().deleted, DISCARD_PAGE);
    let before = mem.snapshot();
    mem.fail_next_commit(md::MD_QUORUM_UNAVAILABLE);
    let e = discarded(&mem, R).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(discarded(&mem, R).unwrap().deleted, DISCARD_PAGE);
    assert!(discarded(&mem, R).unwrap().done);
    assert_eq!(staged_rows(&mem, A, R), 0);
    assert_eq!(head_of(&mem, &s).unwrap().open, None);
    // DENY: a staging step of a restore that owes nothing, or under another scope, changes nothing
    let e = block_on(discard_step(&mem, &s)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    let e = block_on(pending_discard(&mem, &sscope(A, R))).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
}

#[test]
fn ct_bak_20_fail_staging_keeps_the_head_only_when_rows_are_owed() {
    for rows in [false, true] {
        let (mem, s) = staging_restore();
        if rows {
            staged(&mem, A, R, 1, 0, &frames(A, 0, 3)).unwrap();
        }
        let seen = Mutex::new(Vec::new());
        // DENY: a code that is not a registered code name, and a stale fence, write nothing
        let before = mem.snapshot();
        let e = block_on(fail_staging(
            &mem,
            &sscope(A, R),
            &fence(R, 1),
            "not a code",
            |_: &StagingFailedFacts| Ok(draft(0x91)),
        ))
        .unwrap_err();
        assert_eq!(e.code(), md::MD_VALUE_MALFORMED);
        let e = block_on(fail_staging(
            &mem,
            &sscope(A, R),
            &fence(R, 2),
            "BAK_SCHEMA_UNSUPPORTED",
            |_: &StagingFailedFacts| Ok(draft(0x91)),
        ))
        .unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
        assert_eq!(mem.snapshot(), before);
        let w = block_on(fail_staging(
            &mem,
            &sscope(A, R),
            &fence(R, 1),
            "BAK_SCHEMA_UNSUPPORTED",
            |f: &StagingFailedFacts| {
                seen.lock().unwrap().push(f.clone());
                Ok(draft(0x91))
            },
        ))
        .unwrap();
        assert_eq!(
            (w.state, w.discard_pending),
            (RestoreRecordState::Failed, rows)
        );
        let r = record_of(&mem, &s, R).unwrap();
        assert_eq!(r.failure_code, "BAK_SCHEMA_UNSUPPORTED");
        assert_eq!(seen.lock().unwrap()[0].discard_pending, rows);
        // (T4-3d) the stage_failed row names the batches the record had staged
        assert_eq!(seen.lock().unwrap()[0].batches_staged, u64::from(rows));
        let open = head_of(&mem, &s).unwrap().open;
        assert_eq!(open, rows.then(|| vec![R; 16]));
        if rows {
            assert!(discarded(&mem, R).unwrap().done);
            assert_eq!(staged_rows(&mem, A, R), 0);
            assert_eq!(head_of(&mem, &s).unwrap().open, None);
        }
    }
}

/// (S4.18 T4-3d) ALLOW: the RestoreStage scope of a restore reads its own record now (the storage kernel's fence check
/// before any staging call), writing nothing. DENY: a scope of another restore of the same namespace reads none of it,
/// and a scope of another purpose is refused.
#[test]
fn ct_bak_20_t43d_staging_record_reads_only_the_scopes_own_restore() {
    let (mem, s) = staging_restore();
    let before = mem.snapshot();
    let r = block_on(crate::restore_stage::staging_record(&mem, &sscope(A, R)))
        .unwrap()
        .unwrap();
    assert_eq!(r.restore_id, vec![R; 16]);
    assert_eq!(r.stage_generation, 1);
    assert_eq!(mem.snapshot(), before);
    // another restore's scope: its own record, which does not exist
    assert_eq!(
        block_on(crate::restore_stage::staging_record(&mem, &sscope(A, 0xD2))).unwrap(),
        None
    );
    // a RestoreAdmin scope is not a staging scope
    let e = block_on(crate::restore_stage::staging_record(&mem, &s)).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
}

/// S4.18 T4-3f-2b commit C: a restart's re-drive finds the namespace's open restore through its RestoreHead, under the
/// RestoreAdmin scope only: `Staging` and `Staged` are found, a terminal restore and an empty head are not; a staging
/// scope reads nothing (`MD_SCOPE_VIOLATION`).
#[test]
fn ct_bak_21_t43f2b_c_open_staging_finds_only_a_staging_or_staged_restore() {
    use crate::restore_stage::open_staging;
    let (mem, s) = validated_restore(R);
    assert_eq!(block_on(open_staging(&mem, &s)).unwrap(), None, "Validated");
    started(&mem, &s, R, 3, &Mutex::new(Vec::new())).unwrap();
    let r = block_on(open_staging(&mem, &s)).unwrap().unwrap();
    assert_eq!(
        (r.state(), r.restore_id.clone()),
        (RestoreRecordState::Staging, vec![R; 16])
    );
    let report = stage_600(&mem);
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    let r = block_on(open_staging(&mem, &s)).unwrap().unwrap();
    assert_eq!(r.state(), RestoreRecordState::Staged);
    aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(block_on(open_staging(&mem, &s)).unwrap(), None, "Aborted");
    let e = block_on(open_staging(&mem, &sscope(A, R))).unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
}

/// S4.18 T4-3f-2b commit C (nv-stx3's SEAM-18 ruling): a resumed restore's `bak.restore.resumed` row commits in the
/// transaction of the first step that writes, exactly one row more than the same step without it; a replayed batch
/// writes nothing, the row included; a Failed transition carries it too.
#[test]
fn ct_bak_21_t43f2b_c_the_resumed_row_commits_with_the_step_that_writes() {
    use crate::restore_stage::{fail_staging_resumed, stage_batch_resumed};
    let batch = frames(A, 0, 3);
    let (plain, _) = staging_restore();
    block_on(stage_batch_resumed(
        &plain,
        &sscope(A, R),
        &fence(R, 1),
        0,
        &batch,
        &[],
        None,
    ))
    .unwrap();
    let (mem, _) = staging_restore();
    let w = block_on(stage_batch_resumed(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        0,
        &batch,
        &[],
        Some(draft(0x71)),
    ))
    .unwrap();
    assert!(!w.replayed);
    assert_eq!(
        live_rows(&mem).len(),
        live_rows(&plain).len() + 1,
        "one row more: the resumed row"
    );
    // a replay writes nothing, the resumed row included
    let before = mem.snapshot();
    let w = block_on(stage_batch_resumed(
        &mem,
        &sscope(A, R),
        &fence(R, 1),
        0,
        &batch,
        &[],
        Some(draft(0x72)),
    ))
    .unwrap();
    assert!(w.replayed);
    assert_eq!(mem.snapshot(), before);
    // the Failed transition carries it in its own transaction
    let (failed_plain, _) = staging_restore();
    block_on(fail_staging(
        &failed_plain,
        &sscope(A, R),
        &fence(R, 1),
        "BAK_RESTORE_STATE_CONFLICT",
        |_: &StagingFailedFacts| Ok(draft(0x73)),
    ))
    .unwrap();
    let (failed, _) = staging_restore();
    block_on(fail_staging_resumed(
        &failed,
        &sscope(A, R),
        &fence(R, 1),
        "BAK_RESTORE_STATE_CONFLICT",
        |_: &StagingFailedFacts| Ok(draft(0x73)),
        Some(draft(0x74)),
    ))
    .unwrap();
    assert_eq!(live_rows(&failed).len(), live_rows(&failed_plain).len() + 1);
    // the completion: its own bak.restore.staged row and the resumed row in ONE emit (two consecutive outbox orders,
    // never one order claimed twice)
    let (done_plain, _) = staging_restore();
    let report = stage_600(&done_plain);
    completed(&done_plain, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    let (done, _) = staging_restore();
    let report = stage_600(&done);
    let w = block_on(crate::restore_stage::complete_stage_resumed(
        &done,
        &sscope(A, R),
        &fence(R, 1),
        &report,
        |_: &StagedFacts| Ok(draft(0x75)),
        Some(draft(0x76)),
    ))
    .unwrap();
    assert!(!w.replayed);
    assert_eq!(live_rows(&done).len(), live_rows(&done_plain).len() + 1);
}

/// (S4.18 T4-3f-2b) The node the test restore scopes name (their grant's minter): node A.
const NODE_A: [u8; 16] = nv_stx_metadata::authority::TEST_RESTORE_DRIVER;
/// (S4.18 T4-3f-2b) A second storage node of the same cluster.
const NODE_B: [u8; 16] = [0xB7; 16];

/// The RestoreStage scope of restore [`R`] in namespace [`A`] as node `node`'s kernel mints it.
fn sscope_on(node: [u8; 16]) -> MetadataScope {
    sscope(A, R).with_test_restore_driver(node)
}

/// S4.18 T4-3f-2b: every start names its own node (its scope's grant minter) as the driver in the generation's
/// transaction; a start on another node (`g → g + 1`, a live re-dispatch) takes the restore over, and the old driver's
/// writes at the old generation stop at the generation fence.
#[test]
fn ct_bak_20_t43f2b_d_a_start_names_its_node_as_the_driver() {
    let (mem, s) = staging_restore();
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(
        (r.stage_generation, r.driver_node.clone()),
        (1, NODE_A.to_vec())
    );
    started(
        &mem,
        &s.clone().with_test_restore_driver(NODE_B),
        R,
        4,
        &Mutex::new(Vec::new()),
    )
    .unwrap();
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!((r.stage_generation, r.driver_node), (2, NODE_B.to_vec()));
    let e = block_on(stage_batch(
        &mem,
        &sscope_on(NODE_A),
        &fence(R, 2),
        0,
        &frames(A, 0, 3),
    ))
    .unwrap_err();
    assert_eq!(
        e.code(),
        bak::BAK_RESTORE_STATE_CONFLICT,
        "A no longer drives it"
    );
    block_on(stage_batch(
        &mem,
        &sscope_on(NODE_B),
        &fence(R, 2),
        0,
        &frames(A, 0, 3),
    ))
    .unwrap();
}

/// S4.18 T4-3f-2b DENY (XO MAJOR, store-side fence): node B's resumed writes on node A's restore (a batch, the
/// completion and its replay, the failure a restart's past-TTL path writes) are refused in-txn with
/// `BAK_RESTORE_STATE_CONFLICT` and write nothing, the resumed row included; so is every write on an unowned restore
/// (no `driver_node`). ALLOW: the same writes under node A's scope commit.
#[test]
fn ct_bak_20_t43f2b_d_deny_a_resumed_write_by_another_node_allow_the_drivers() {
    use crate::restore_stage::{complete_stage_resumed, fail_staging_resumed, stage_batch_resumed};
    let conflict = bak::BAK_RESTORE_STATE_CONFLICT;
    let batch = frames(A, 0, 3);
    let (mem, s) = staging_restore();
    let before = mem.snapshot();
    let e = block_on(stage_batch_resumed(
        &mem,
        &sscope_on(NODE_B),
        &fence(R, 1),
        0,
        &batch,
        &[],
        Some(draft(0x71)),
    ))
    .unwrap_err();
    assert_eq!(e.code(), conflict);
    let e = block_on(fail_staging_resumed(
        &mem,
        &sscope_on(NODE_B),
        &fence(R, 1),
        "BAK_RESTORE_STATE_CONFLICT",
        |_: &StagingFailedFacts| Ok(draft(0x73)),
        None,
    ))
    .unwrap_err();
    assert_eq!(e.code(), conflict);
    assert_eq!(mem.snapshot(), before, "nothing written");
    // ALLOW: node A's batch commits
    let w = block_on(stage_batch_resumed(
        &mem,
        &sscope_on(NODE_A),
        &fence(R, 1),
        0,
        &batch,
        &[],
        Some(draft(0x71)),
    ))
    .unwrap();
    assert_eq!((w.replayed, w.cursor.batches), (false, 1));
    let report = CompleteReport {
        batches: 1,
        rows: 3,
        chain: w.cursor.chain,
    };
    let complete_as = |node: [u8; 16]| {
        block_on(complete_stage_resumed(
            &mem,
            &sscope_on(node),
            &fence(R, 1),
            &report,
            |_: &StagedFacts| Ok(draft(0x75)),
            Some(draft(0x76)),
        ))
    };
    let before = mem.snapshot();
    assert_eq!(complete_as(NODE_B).unwrap_err().code(), conflict);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        complete_as(NODE_A).unwrap().state,
        RestoreRecordState::Staged
    );
    // a replay of the completion answers its driver only
    assert!(complete_as(NODE_A).unwrap().replayed);
    let before = mem.snapshot();
    assert_eq!(complete_as(NODE_B).unwrap_err().code(), conflict);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().driver_node,
        NODE_A.to_vec(),
        "carried unchanged by every write"
    );
    // ALLOW: node A's failure commits (a restart's past-TTL failure)
    let (failed, _) = staging_restore();
    block_on(fail_staging_resumed(
        &failed,
        &sscope_on(NODE_A),
        &fence(R, 1),
        "BAK_RESTORE_STATE_CONFLICT",
        |_: &StagingFailedFacts| Ok(draft(0x73)),
        None,
    ))
    .unwrap();
    // DENY: an unowned restore (written before field 33) is driven by no node
    let (unowned, s) = staging_restore();
    let mut r = record_of(&unowned, &s, R).unwrap();
    r.driver_node = Vec::new();
    plant(
        &unowned,
        &s,
        RestoreRecordKey { restore: rd(R) }.encode(&s).unwrap(),
        &r,
    );
    let before = unowned.snapshot();
    let e = block_on(stage_batch_resumed(
        &unowned,
        &sscope_on(NODE_A),
        &fence(R, 1),
        0,
        &batch,
        &[],
        None,
    ))
    .unwrap_err();
    assert_eq!(e.code(), conflict);
    assert_eq!(unowned.snapshot(), before);
}

// S4.18 T4-3b: Staged → Verified, reusing this module's staging fixtures
#[path = "restore_verify_tests.rs"]
mod verify;
