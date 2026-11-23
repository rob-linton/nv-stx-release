//! S4.18 T4-3b: `Staged → Verified` over the in-memory double, every read and write through the real `ScopeGate`
//! (`Mem::gated`, as `TikvTxn`), under the RestoreStage scope of one restore (CT-BAK-20, CT-BAK-21, CT-BAK-28).
//!
//! - ALLOW: a staged namespace (a bucket and its name, inline versions, a delete marker, their heads and order rows,
//!   policy rows) verifies in one transaction: the levels, `Verified` and the `bak.restore.verified` row commit together,
//!   the staged rows byte-identical and no live object row written; a replay writes nothing.
//! - DENY, nothing written: a restore that is not `Staged` at the fence (Validated, Staging, Aborted, another generation
//!   or plan) and a scope of another purpose or restore.
//! - Refusals: a foreign owner, a `0x41` row CP-018's parse refuses, an orphan version and a row count that is not the record's each fail the
//!   restore with its code, `discard_pending` and the head kept, with the failure's row.
//! - Condition (5): no live read serves a staged row; the `0x31` range is refused to every other scope.
//! - The T4-3e hook runs once inside the transaction; its refusal, like a failed commit, writes nothing.
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use super::*;
use crate::restore_stage::StagingTxn as _;
use crate::restore_verify::{NoTrueUp, VerifiedFacts, VerifyTrueUp, VerifyWritten, verify_stage};
use nv_stx_backup::restore_stage::StageCode;
use nv_stx_backup::restore_verify::RestoredLevel;
use nv_stx_errors::NvStxError;
use nv_stx_metadata::authority::{GuardedTxn, ObjectHeadKey};
use nv_stx_metadata::records::folder_security::{FolderSecurity, SecurityDescriptorBody};
use nv_stx_metadata::records::policy_state::{
    BucketNameEntry, BucketRecord, BucketState, Versioning,
};
use nv_stx_metadata::records::publication::{
    Body, EntryKind as Kind, HeadSummary, ObjectHead, ObjectVersion, ObjectVersionOrder,
    Representation, encode_body,
};
use nv_stx_metadata::records::restore::RestoredLevelBody;
use nv_stx_types::generation::{BucketGeneration, PipelineGeneration};
use nv_stx_types::id::{BucketEncryptionProfileId, BucketId, SecurityDomainId};
use nv_stx_types::name::ObjectKey;
use nv_stx_types::profile::Selection;
use nv_stx_types::{BucketContext, BucketEncryptionSummary, EncryptionSummary};
use std::sync::atomic::{AtomicUsize, Ordering};

const BKT: [u8; 16] = [0x42; 16];
const PROFILE: [u8; 16] = [0x0E; 16];
const G1: [u8; 16] = [0x61; 16];
const G2: [u8; 16] = [0x62; 16];
const G3: [u8; 16] = [0x63; 16];

type SourceRow = (u8, Vec<u8>, Vec<u8>);

/// A source row of `family` in namespace [`A`] (tenant 1): the key tuple after the family byte and its §3.5 value,
/// stamped for namespace `owner` (encoded as the owner's own key stores it), body `body` (its v1 rules checked).
fn row_of<B: Body>(owner: u8, family: u8, tuple: impl Fn(&mut KeyBuf), body: &B) -> SourceRow {
    let schema_id = B::SCHEMA_ID;
    let body = encode_body(body).unwrap();
    let body = body.as_slice();
    let build = |ns: u8| {
        let mut k = KeyBuf::namespace(&[1; 16], &[ns; 16], family).unwrap();
        tuple(&mut k);
        k.finish().unwrap()
    };
    let key = build(A);
    let header = nv_stx_metadata::value::ValueHeader {
        domain: DomainClass::Namespace,
        family,
        protection: nv_stx_metadata::value::ValueProtection::None,
        schema_id,
        schema_version: 1,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [owner; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let (kh, _) = nv_stx_metadata::families::validate_key(&build(owner)).unwrap();
    let value = nv_stx_metadata::value::encode_value(&kh, &header, body).unwrap();
    (family, key[35..].to_vec(), value)
}

fn ctx() -> BucketContext {
    BucketContext {
        bucket: BucketId::from_bytes(BKT).unwrap(),
        bucket_generation: BucketGeneration::new(1).unwrap(),
        pipeline_generation: PipelineGeneration::new(2).unwrap(),
        deduplication: Selection::None,
        compression: Selection::None,
        encryption: BucketEncryptionSummary {
            id: BucketEncryptionProfileId::from_bytes(PROFILE).unwrap(),
            mode: EncryptionSummary::None,
            security_domain: SecurityDomainId::from_bytes([0x0C; 16]).unwrap(),
        },
    }
}

fn name_row() -> SourceRow {
    let body = BucketNameEntry {
        bucket_id: BKT.to_vec(),
        owner_principal: vec![6; 16],
        generation: 1,
        encryption_profile: PROFILE.to_vec(),
    };
    row_of(
        A,
        0x02,
        |k| {
            k.esc(b"photos");
        },
        &body,
    )
}

fn bucket_row() -> SourceRow {
    let body = BucketRecord {
        bucket_id: BKT.to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: Versioning::Enabled as i32,
        encryption_profile: PROFILE.to_vec(),
        pipeline_generation: 2,
        bucket_policy_generation: 1,
        state: BucketState::Active as i32,
        context: ctx().to_cbe_vec(),
        ..BucketRecord::default()
    };
    row_of(
        A,
        0x03,
        |k| {
            k.id(&BKT).unwrap();
        },
        &body,
    )
}

fn version_body(g: [u8; 16], seq: u64, kind: Kind, len: u64) -> ObjectVersion {
    let object = kind == Kind::Object;
    ObjectVersion {
        generation: g.to_vec(),
        version_seq: seq,
        public_version: 2,
        kind: kind as i32,
        commit_id: vec![0x33; 16],
        committed_at_ns: 1,
        logical_length: len,
        representation: Some(Representation {
            encryption_profile: PROFILE.to_vec(),
            pipeline_digest_alg: 1,
            pipeline_digest: vec![0x37; 32],
            record_format_version: 1,
        }),
        policy_generation: 4,
        owner_principal: vec![6; 16],
        payload_sha256: if object { vec![0x5A; 32] } else { Vec::new() },
        inline_payload: if object {
            vec![b'x'; usize::try_from(len).unwrap()]
        } else {
            Vec::new()
        },
        ..ObjectVersion::default()
    }
}

/// An ObjectVersion row of `key` in bucket `b`, stamped for namespace `owner`.
fn version_row(
    owner: u8,
    b: [u8; 16],
    key: &'static [u8],
    g: [u8; 16],
    seq: u64,
    kind: Kind,
) -> SourceRow {
    let len = match (kind, key) {
        (Kind::DeleteMarker, _) => 0,
        (_, b"k") if g == G1 => 5,
        _ => 3,
    };
    row_of(
        owner,
        0x11,
        |k| {
            k.id(&b).unwrap().esc(key).id(&g).unwrap();
        },
        &version_body(g, seq, kind, len),
    )
}

fn head_row(key: &'static [u8], g: [u8; 16], kind: Kind, last: u64) -> SourceRow {
    let body = ObjectHead {
        current: g.to_vec(),
        current_kind: kind as i32,
        last_version_seq: last,
        summary: Some(HeadSummary {
            logical_length: if kind == Kind::Object { 3 } else { 0 },
            etag: vec![],
            last_modified_ns: 1,
            storage_class: 0,
            tso_ordered: false,
        }),
        head_revision: 1,
        last_commit_id: vec![0x33; 16],
        payload_inline: kind == Kind::Object,
        ..ObjectHead::default()
    };
    row_of(
        A,
        0x10,
        |k| {
            k.id(&BKT).unwrap().esc(key);
        },
        &body,
    )
}

fn order_row(key: &'static [u8], seq: u64, g: [u8; 16], kind: Kind) -> SourceRow {
    let body = ObjectVersionOrder {
        generation: g.to_vec(),
        kind: kind as i32,
    };
    row_of(
        A,
        0x19,
        |k| {
            k.id(&BKT).unwrap().esc(key).inv_u64(seq);
        },
        &body,
    )
}

/// The staged namespace: bucket "photos" (its name and record), key "k" with two inline versions (5 and 3 bytes), key
/// "d" whose only version is a delete marker, their heads and order rows; sorted in `0x31` key order.
fn namespace_rows() -> Vec<SourceRow> {
    let mut rows = vec![
        name_row(),
        bucket_row(),
        head_row(b"k", G2, Kind::Object, 2),
        head_row(b"d", G3, Kind::DeleteMarker, 1),
        version_row(A, BKT, b"k", G1, 1, Kind::Object),
        version_row(A, BKT, b"k", G2, 2, Kind::Object),
        version_row(A, BKT, b"d", G3, 1, Kind::DeleteMarker),
        order_row(b"k", 1, G1, Kind::Object),
        order_row(b"k", 2, G2, Kind::Object),
        order_row(b"d", 1, G3, Kind::DeleteMarker),
    ];
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    rows
}

fn frames_of(rows: &[SourceRow]) -> Vec<u8> {
    let mut out = Vec::new();
    for (f, t, v) in rows {
        push_row(&mut out, *f, t, v).unwrap();
    }
    out
}

/// The `0x31` key restore `R` of namespace `A` stages `(family, tuple)` at.
fn staged_at(family: u8, tuple: &[u8]) -> Vec<u8> {
    let mut k = KeyBuf::staging(&[1; 16], &[A; 16], &[R; 16], family)
        .unwrap()
        .finish()
        .unwrap();
    k.extend_from_slice(tuple);
    k
}

/// Restore `R` staged with the namespace rows (batch 0) and three policy rows (batch 1), completed: `Staged` at
/// generation 1 with 13 rows.
fn staged_restore() -> (Mem, MetadataScope) {
    let (mem, s) = staging_restore();
    let batches = [frames_of(&namespace_rows()), frames(A, 0, 3)];
    let mut chain = CHAIN_ZERO;
    for (i, b) in batches.iter().enumerate() {
        chain = next_chain(&chain, &batch_digest(b));
        staged(&mem, A, R, 1, u32::try_from(i).unwrap(), b).unwrap();
    }
    let report = CompleteReport {
        batches: 2,
        rows: 13,
        chain,
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    (mem, s)
}

/// Every `0x31` row stored now.
fn staged_snapshot(mem: &Mem) -> BTreeMap<Vec<u8>, Vec<u8>> {
    mem.snapshot()
        .into_iter()
        .filter(|(k, _)| k.get(1) == Some(&0x31))
        .collect()
}

#[derive(Default)]
struct Seen {
    verified: Mutex<Vec<VerifiedFacts>>,
    failed: Mutex<Vec<StagingFailedFacts>>,
}

fn verify_with<H: VerifyTrueUp>(
    mem: &Mem,
    scope: &MetadataScope,
    fence: &StageFence,
    hook: &H,
    seen: &Seen,
) -> Result<VerifyWritten, MdError> {
    block_on(verify_stage(
        mem,
        scope,
        fence,
        hook,
        |f: &VerifiedFacts| {
            seen.verified.lock().unwrap().push(f.clone());
            Ok(draft(0x95))
        },
        |f: &StagingFailedFacts| {
            seen.failed.lock().unwrap().push(f.clone());
            Ok(draft(0x96))
        },
    ))
}

fn verify(mem: &Mem, seen: &Seen) -> Result<VerifyWritten, MdError> {
    verify_with(mem, &sscope(A, R), &fence(R, 1), &NoTrueUp, seen)
}

fn expected_level() -> RestoredLevelBody {
    RestoredLevelBody {
        bucket_id: BKT.to_vec(),
        logical_total_bytes: 8,
        versions: 3,
    }
}

/// S4.18 T4-3f-2b DENY: node B's verification of node A's Staged restore (a restart resume's step) is refused in-txn
/// with `BAK_RESTORE_STATE_CONFLICT`, nothing written and no audit drafted; node A's verifies (ALLOW), and B's replay
/// after it is refused too.
#[test]
fn ct_bak_20_t43f2b_d_deny_another_nodes_verify_allow_the_drivers() {
    let (mem, _) = staged_restore();
    let seen = Seen::default();
    let before = mem.snapshot();
    let as_b = || verify_with(&mem, &sscope_on(NODE_B), &fence(R, 1), &NoTrueUp, &seen);
    let e = as_b().unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before, "nothing written");
    assert!(seen.verified.lock().unwrap().is_empty());
    assert!(seen.failed.lock().unwrap().is_empty());
    let w = verify(&mem, &seen).unwrap();
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    let before = mem.snapshot();
    assert_eq!(as_b().unwrap_err().code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
}

#[test]
fn ct_bak_20_t43b_allow_staged_verifies_one_cas_and_audit() {
    let (mem, s) = staged_restore();
    let staged_before = staged_snapshot(&mem);
    assert_eq!(staged_before.len(), 13);
    let begins = mem.begins();
    let seen = Seen::default();
    let w = verify(&mem, &seen).unwrap();
    assert_eq!(mem.begins(), begins + 1, "one transaction");
    assert_eq!(
        (w.written.state, w.written.replayed, w.refused),
        (RestoreRecordState::Verified, false, None)
    );
    assert!(w.written.audit.is_some());
    assert_eq!(w.levels, vec![expected_level()]);
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(r.state(), RestoreRecordState::Verified);
    assert_eq!(r.restored_levels, vec![expected_level()]);
    assert_eq!(
        (r.staged_batches, r.staged_rows, r.stage_generation),
        (2, 13, 1)
    );
    assert!(!r.discard_pending);
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));
    assert_eq!(
        *seen.verified.lock().unwrap(),
        vec![VerifiedFacts {
            restore: rd(R),
            policy: BackupPolicyId::from_bytes([POLICY; 16]).unwrap(),
            stage_generation: NonZeroU64::new(1).unwrap(),
            plan_digest: [0x9D; 32],
            rows: 13,
            levels: vec![RestoredLevel {
                bucket_id: BKT,
                logical_total_bytes: 8,
                versions: 3,
            }],
        }]
    );
    assert!(seen.failed.lock().unwrap().is_empty());
    // SEAM-24 INV-BAK-12: verification reads the staged rows only; it changes none and publishes no live object
    assert_eq!(staged_snapshot(&mem), staged_before);
    assert!(
        !mem.snapshot().keys().any(|k| k.get(1) == Some(&0x30)
            && matches!(k.get(34), Some(0x02 | 0x03 | 0x10 | 0x11 | 0x19))),
        "no live bucket or object row exists"
    );
    // a replay answers and writes nothing
    let before = mem.snapshot();
    let again = verify(&mem, &seen).unwrap();
    assert!(again.written.replayed);
    assert_eq!(again.written.state, RestoreRecordState::Verified);
    assert_eq!(again.levels, vec![expected_level()]);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(seen.verified.lock().unwrap().len(), 1);
}

/// (S4.18 T4-3d, ruling M2) ALLOW: a completion replayed after the kernel's verify (`Verified` at the same generation
/// and plan, the same report) answers `Verified` and writes nothing, no second `bak.restore.staged`. DENY: another
/// report, or the fence of another generation, is still a state conflict and writes nothing.
#[test]
fn ct_bak_20_t43d_allow_complete_replay_after_verified_writes_nothing() {
    let (mem, _) = staged_restore();
    verify(&mem, &Seen::default()).unwrap();
    let batches = [frames_of(&namespace_rows()), frames(A, 0, 3)];
    let chain = batches
        .iter()
        .fold(CHAIN_ZERO, |c, b| next_chain(&c, &batch_digest(b)));
    let report = |rows| CompleteReport {
        batches: 2,
        rows,
        chain,
    };
    let before = mem.snapshot();
    let seen = Mutex::new(Vec::new());
    let w = completed(&mem, R, 1, report(13), &seen).unwrap();
    assert_eq!(
        (w.state, w.replayed, w.audit),
        (RestoreRecordState::Verified, true, None)
    );
    assert!(seen.lock().unwrap().is_empty(), "no second staged row");
    assert_eq!(mem.snapshot(), before);
    // DENY: another report, another generation
    let e = completed(&mem, R, 1, report(12), &seen).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    let e = completed(&mem, R, 2, report(13), &seen).unwrap_err();
    assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    assert_eq!(mem.snapshot(), before);
    assert!(seen.lock().unwrap().is_empty());
}

#[test]
fn ct_bak_20_t43b_allow_a_policy_only_namespace_verifies_with_no_levels() {
    let (mem, s) = staging_restore();
    let report = stage_600(&mem);
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    let w = verify(&mem, &Seen::default()).unwrap();
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    assert!(w.levels.is_empty());
    assert_eq!(record_of(&mem, &s, R).unwrap().staged_rows, 600);
}

#[test]
fn ct_bak_20_t43b_deny_not_staged_or_stale_fence_writes_nothing() {
    let seen = Seen::default();
    // Validated, and Staging (not yet complete)
    let (mem, _) = validated_restore(R);
    let before = mem.snapshot();
    assert_eq!(
        verify(&mem, &seen).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    let (mem, _) = staging_restore();
    staged(&mem, A, R, 1, 0, &frames(A, 0, 3)).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        verify(&mem, &seen).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    // Staged, but another generation or plan, another purpose's or another restore's scope
    let (mem, s) = staged_restore();
    let before = mem.snapshot();
    let other_plan = StageFence {
        plan_digest: [0x11; 32],
        ..fence(R, 1)
    };
    for f in [fence(R, 2), other_plan] {
        let e = verify_with(&mem, &sscope(A, R), &f, &NoTrueUp, &seen).unwrap_err();
        assert_eq!(e.code(), bak::BAK_RESTORE_STATE_CONFLICT);
    }
    for sc in [s.clone(), sscope(A, 0xD9)] {
        let e = verify_with(&mem, &sc, &fence(R, 1), &NoTrueUp, &seen).unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
    }
    assert_eq!(mem.snapshot(), before);
    // Aborted
    aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    let before = mem.snapshot();
    assert_eq!(
        verify(&mem, &seen).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
    assert_eq!(mem.snapshot(), before);
    assert!(seen.verified.lock().unwrap().is_empty());
    assert!(seen.failed.lock().unwrap().is_empty());
}

/// A refusal case: what it injects into the staged rows, and the code it fails the restore with.
type RefusalCase = (&'static str, Box<dyn Fn(&Mem)>, StageCode);

#[test]
fn ct_bak_28_t43b_deny_each_refusal_fails_keeps_head_discard_pending() {
    let foreign = version_row(B, BKT, b"a", G1, 1, Kind::Object);
    let orphan = version_row(A, [0x77; 16], b"k", G1, 1, Kind::Object);
    // (S4.18 T4-3f) a well-formed descriptor row whose descriptor CP-018's parse refuses (revision 2)
    let mut unsupported = hex(OWNER_GROUP_DACL);
    unsupported[0] = 2;
    let acl = descriptor_row(A, [0x41; 16], [0x41; 16], unsupported);
    let gone = name_row();
    let cases: Vec<RefusalCase> = vec![
        (
            "a value of another namespace",
            Box::new(move |m: &Mem| {
                m.insert_value(staged_at(foreign.0, &foreign.1), foreign.2.clone());
            }),
            StageCode::ScopeMismatch,
        ),
        (
            "an ACL row CP-018's parse refuses (ruling Q10)",
            Box::new(move |m: &Mem| m.insert_value(staged_at(acl.0, &acl.1), acl.2.clone())),
            StageCode::SchemaUnsupported,
        ),
        (
            "an orphan version",
            Box::new(move |m: &Mem| {
                m.insert_value(staged_at(orphan.0, &orphan.1), orphan.2.clone());
            }),
            StageCode::Integrity,
        ),
        (
            "a staged row gone",
            Box::new(move |m: &Mem| m.remove_value(&staged_at(gone.0, &gone.1))),
            StageCode::Integrity,
        ),
    ];
    for (what, inject, code) in cases {
        let (mem, s) = staged_restore();
        inject(&mem);
        let staged_before = staged_snapshot(&mem);
        let seen = Seen::default();
        let w = verify(&mem, &seen).unwrap();
        assert_eq!(
            (w.written.state, w.refused, w.written.discard_pending),
            (RestoreRecordState::Failed, Some(code), true),
            "{what}"
        );
        assert!(w.levels.is_empty(), "{what}");
        let r = record_of(&mem, &s, R).unwrap();
        assert_eq!(r.failure_code, code.as_str(), "{what}");
        assert!(r.restored_levels.is_empty(), "{what}");
        // SEAM-24 INV-BAK-12: (ruling Q5) the staged rows are owed a discard: the head stays held, the rows unchanged
        assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]), "{what}");
        assert_eq!(staged_snapshot(&mem), staged_before, "{what}");
        let failed = seen.failed.lock().unwrap().clone();
        assert_eq!(failed.len(), 1, "{what}");
        assert_eq!(
            (failed[0].code.as_str(), failed[0].discard_pending),
            (code.as_str(), true),
            "{what}"
        );
        assert!(seen.verified.lock().unwrap().is_empty(), "{what}");
        // the failed restore drains like any other, and its head is freed with the last step
        let mut steps = 0;
        while !discarded(&mem, R).unwrap().done {
            steps += 1;
            assert!(steps < 4, "{what}: the discard does not end");
        }
        assert_eq!(staged_rows(&mem, A, R), 0, "{what}");
        assert_eq!(head_of(&mem, &s).unwrap().open, None, "{what}");
    }
}

#[test]
fn ct_bak_20_t43b_condition5_no_live_reader_serves_staged() {
    let (mem, s) = staged_restore();
    verify(&mem, &Seen::default()).unwrap();
    // SEAM-03 INV-MD-05: (nv-stx2's condition (5)) the namespace's own live read of a staged object finds nothing
    let live = crate::bucket_admin::tests::scope(A, 6, None);
    for key in [&b"k"[..], b"d"] {
        let head = mem.get::<ObjectHead>(
            &live,
            &ObjectHeadKey {
                bucket: BucketId::from_bytes(BKT).unwrap(),
                key: ObjectKey::from_wire_bytes(key).unwrap(),
            },
        );
        assert!(head.is_none());
    }
    // SEAM-03 INV-MD-07: the 0x31 range is refused to every other scope, and from a key of another restore
    for sc in [s.clone(), live] {
        let e = block_on(async {
            let mut txn = mem
                .begin(&sc, TxnOptions::publication(sc.deadline()))
                .await?;
            let r = txn.staged_scan(None, 16).await.map(|_| ());
            let _ = txn.rollback().await;
            r
        })
        .unwrap_err();
        assert_eq!(e.code(), md::MD_SCOPE_VIOLATION, "{:?}", sc.purpose());
    }
    let ss = sscope(A, R);
    let foreign = KeyBuf::staging(&[1; 16], &[A; 16], &[0xD9; 16], 0x11)
        .unwrap()
        .finish()
        .unwrap();
    let e = block_on(async {
        let mut txn = mem
            .begin(&ss, TxnOptions::publication(ss.deadline()))
            .await?;
        let r = txn.staged_scan(Some(foreign), 16).await.map(|_| ());
        let _ = txn.rollback().await;
        r
    })
    .unwrap_err();
    assert_eq!(e.code(), md::MD_SCOPE_VIOLATION);
}

#[test]
fn ct_bak_21_t43b_abort_from_verified_discards_and_frees_head() {
    let (mem, s) = staged_restore();
    verify(&mem, &Seen::default()).unwrap();
    let w = aborted(&mem, &s, R, 7, &Mutex::new(Vec::new())).unwrap();
    assert_eq!(w.state, RestoreRecordState::Aborted);
    let r = record_of(&mem, &s, R).unwrap();
    assert!(r.discard_pending);
    assert_eq!(r.restored_levels, vec![expected_level()]);
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));
    assert!(discarded(&mem, R).unwrap().done);
    assert_eq!(staged_rows(&mem, A, R), 0);
    assert_eq!(head_of(&mem, &s).unwrap().open, None);
    // and a verification of the aborted restore is refused
    assert_eq!(
        verify(&mem, &Seen::default()).unwrap_err().code(),
        bak::BAK_RESTORE_STATE_CONFLICT
    );
}

/// A true-up that counts its calls and, when `fail`, refuses.
struct Hook {
    calls: AtomicUsize,
    fail: bool,
}

impl VerifyTrueUp for Hook {
    async fn true_up<T: GuardedTxn + Send>(
        &self,
        _: &mut T,
        facts: &VerifiedFacts,
        _: &mut RestoreRecord,
    ) -> Result<(), MdError> {
        assert_eq!(facts.levels.len(), 1);
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(NvStxError::builder(err::ERR_DEPENDENCY_UNAVAILABLE).build())
        } else {
            Ok(())
        }
    }
}

#[test]
fn t43b_true_up_hook_runs_once_and_its_refusal_writes_nothing() {
    let (mem, s) = staged_restore();
    let seen = Seen::default();
    let refusing = Hook {
        calls: AtomicUsize::new(0),
        fail: true,
    };
    let before = mem.snapshot();
    let e = verify_with(&mem, &sscope(A, R), &fence(R, 1), &refusing, &seen).unwrap_err();
    assert_eq!(e.code(), err::ERR_DEPENDENCY_UNAVAILABLE);
    assert_eq!(refusing.calls.load(Ordering::SeqCst), 1);
    assert_eq!(mem.snapshot(), before);
    // a failed commit writes nothing either; the next verification resumes from Staged
    mem.fail_next_commit(md::MD_QUORUM_UNAVAILABLE);
    let e = verify(&mem, &seen).unwrap_err();
    assert_eq!(e.code(), md::MD_QUORUM_UNAVAILABLE);
    assert_eq!(mem.snapshot(), before);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().state(),
        RestoreRecordState::Staged
    );
    let passing = Hook {
        calls: AtomicUsize::new(0),
        fail: false,
    };
    let w = verify_with(&mem, &sscope(A, R), &fence(R, 1), &passing, &seen).unwrap();
    assert_eq!(w.written.state, RestoreRecordState::Verified);
    assert_eq!(passing.calls.load(Ordering::SeqCst), 1);
    // a replay does not run the hook again
    verify_with(&mem, &sscope(A, R), &fence(R, 1), &passing, &seen).unwrap();
    assert_eq!(passing.calls.load(Ordering::SeqCst), 1);
}

/// (S4.18 T4-3f) The row the product writer stores at the full key `key`, framed as storage frames a snapshot row (its
/// PHYSICAL family byte and the rest of the key, `recovery_methods.rs` `push_row(h.family, tuple.remaining(), v)`),
/// its value encoded under `key` by SEAM-03's own codec (a grouped value names the family it groups).
fn product_row<B: Body>(key: &[u8], body: &B) -> SourceRow {
    let (kh, _) = nv_stx_metadata::families::validate_key(key).unwrap();
    let header = nv_stx_metadata::value::ValueHeader {
        domain: DomainClass::Namespace,
        family: kh.record_family,
        protection: nv_stx_metadata::value::ValueProtection::None,
        schema_id: B::SCHEMA_ID,
        schema_version: 1,
        flags: 0,
        owner_tenant: [1; 16],
        owner_namespace: [A; 16],
        record_revision: 1,
        required_caps: Vec::new(),
        ext: Vec::new(),
    };
    let value =
        nv_stx_metadata::value::encode_value(&kh, &header, &encode_body(body).unwrap()).unwrap();
    let (h, r) = nv_stx_metadata::key::read_header(key).unwrap();
    (h.family, r.remaining().to_vec(), value)
}

/// The namespace of [`namespace_rows`] in main's layout: each version, order row and release row at the key the
/// publication transaction writes it (`nv_stx_metadata::authority::publication_keys`, D37 K1: under the object's
/// ObjectGroup `0xE7` key), buckets and heads top-level (layout 3); sorted in `0x31` key order.
fn product_rows() -> Vec<SourceRow> {
    use nv_stx_metadata::authority::{PublicationTarget, publication_keys};
    use nv_stx_metadata::records::publication::{ReleaseStateCode, VersionReleaseRow};
    let mut rows = vec![
        name_row(),
        bucket_row(),
        head_row(b"k", G2, Kind::Object, 2),
        head_row(b"d", G3, Kind::DeleteMarker, 1),
    ];
    for (key, g, seq, kind, len) in [
        (&b"k"[..], G1, 1, Kind::Object, 5),
        (b"k", G2, 2, Kind::Object, 3),
        (b"d", G3, 1, Kind::DeleteMarker, 0),
    ] {
        let keys = publication_keys(
            &PublicationTarget {
                tenant: &[1; 16],
                namespace: &[A; 16],
                bucket: &BKT,
                key,
                generation: &g,
                version_seq: seq,
            },
            0,
        )
        .unwrap();
        // the product's head key is the top-level one this fixture stages (layout 3)
        assert!(
            rows.iter()
                .any(|r| r.0 == 0x10 && r.1.as_slice() == &keys.head[35..])
        );
        rows.push(product_row(&keys.version, &version_body(g, seq, kind, len)));
        rows.push(product_row(
            &keys.order,
            &ObjectVersionOrder {
                generation: g.to_vec(),
                kind: kind as i32,
            },
        ));
        rows.push(product_row(
            &keys.release_row,
            &VersionReleaseRow {
                release_state: ReleaseStateCode::Released as i32,
                ..VersionReleaseRow::default()
            },
        ));
    }
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    rows
}

/// CT-BAK-20 ALLOW (S4.18 T4-3f; the independent oracle of the 0xE7 layout): rows at the keys the product publication
/// writes, framed as storage frames a snapshot, stage, complete and verify to the levels the top-level fixture gives;
/// the grouped rows are staged under the restore's own `0x31` header, still grouped, and no live read finds them
/// (nv-stx2's condition (5)).
#[test]
fn ct_bak_20_t43f_real_layout_round_trip() {
    let rows = product_rows();
    assert_eq!(rows.iter().filter(|r| r.0 == 0xE7).count(), 9);
    let (mem, s) = staging_restore();
    let batch = frames_of(&rows);
    staged(&mem, A, R, 1, 0, &batch).unwrap();
    let report = CompleteReport {
        batches: 1,
        rows: u64::try_from(rows.len()).unwrap(),
        chain: next_chain(&CHAIN_ZERO, &batch_digest(&batch)),
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    // every row is staged at 0x31 ‖ t ‖ n ‖ rd ‖ its physical family ‖ its tuple, the grouped ones under 0xE7
    let staged_now = staged_snapshot(&mem);
    for (f, t, v) in &rows {
        assert_eq!(staged_now.get(&staged_at(*f, t)), Some(v));
    }
    let seen = Seen::default();
    let w = verify(&mem, &seen).unwrap();
    assert_eq!(
        (w.written.state, w.refused),
        (RestoreRecordState::Verified, None)
    );
    assert_eq!(w.levels, vec![expected_level()]);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().restored_levels,
        vec![expected_level()]
    );
    // SEAM-03 INV-MD-05: (nv-stx2's condition (5)) the namespace's own live read of a staged grouped version finds
    // nothing; the staged rows are unchanged
    let live = crate::bucket_admin::tests::scope(A, 6, None);
    for (key, g) in [(&b"k"[..], G1), (b"k", G2), (b"d", G3)] {
        let v = mem.get::<ObjectVersion>(
            &live,
            &nv_stx_metadata::authority::ObjectVersionKey {
                bucket: BucketId::from_bytes(BKT).unwrap(),
                key: ObjectKey::from_wire_bytes(key).unwrap(),
                generation: nv_stx_types::id::InternalGenerationId::from_bytes(g).unwrap(),
            },
        );
        assert!(v.is_none());
    }
    assert_eq!(staged_snapshot(&mem), staged_now);
}

/// CT-BAK-28 DENY (S4.18 T4-3f): in main's layout, a grouped order row whose version is not staged fails the restore
/// (`BAK_REPOSITORY_INTEGRITY`, `discard_pending`, the head kept); a grouped row owned by another namespace is refused
/// at staging (`BAK_SCOPE_MISMATCH`), nothing staged.
#[test]
fn ct_bak_28_t43f_deny_grouped_orphan_fails_and_foreign_grouped_row_refused() {
    use nv_stx_metadata::authority::{PublicationTarget, publication_keys};
    let orphan = publication_keys(
        &PublicationTarget {
            tenant: &[1; 16],
            namespace: &[A; 16],
            bucket: &BKT,
            key: b"k",
            generation: &[0x6F; 16],
            version_seq: 9,
        },
        0,
    )
    .unwrap();
    let mut rows = product_rows();
    rows.push(product_row(
        &orphan.order,
        &ObjectVersionOrder {
            generation: vec![0x6F; 16],
            kind: Kind::Object as i32,
        },
    ));
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let (mem, s) = staging_restore();
    let batch = frames_of(&rows);
    staged(&mem, A, R, 1, 0, &batch).unwrap();
    let report = CompleteReport {
        batches: 1,
        rows: u64::try_from(rows.len()).unwrap(),
        chain: next_chain(&CHAIN_ZERO, &batch_digest(&batch)),
    };
    completed(&mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
    let w = verify(&mem, &Seen::default()).unwrap();
    assert_eq!(w.refused, Some(StageCode::Integrity));
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(
        (r.state(), r.failure_code.as_str(), r.discard_pending),
        (RestoreRecordState::Failed, "BAK_REPOSITORY_INTEGRITY", true)
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));

    // a grouped version stamped for another namespace: refused before anything is staged
    let (mem, _) = staging_restore();
    let mut foreign = product_rows();
    // the first grouped row is a version (0x11 sorts first in its group); its value's owner namespace becomes another's
    let at = foreign.iter().position(|r| r.0 == 0xE7).unwrap();
    assert_eq!(foreign[at].2[4], 0x11, "the value names the grouped family");
    foreign[at].2[28..44].copy_from_slice(&[0x5B; 16]);
    let before = staged_snapshot(&mem);
    let e = staged(&mem, A, R, 1, 0, &frames_of(&foreign)).unwrap_err();
    assert_eq!(e.code(), nv_stx_errors::bak::BAK_SCOPE_MISMATCH);
    assert_eq!(staged_snapshot(&mem), before);
}

/// `nv-stx-auth`'s vector `accept owner-group-dacl` (crates/nv-stx-auth/tests/vectors/windows-sd-v1.txt): a canonical
/// descriptor CP-018 accepts.
const OWNER_GROUP_DACL: &str = "01000480540000007000000000000000140000000200400002000000000014008900120001010000000000010000000001002400020000000105000000000005150000006f000000de0000004d010000eb0300000105000000000005150000006f000000de0000004d010000e90300000105000000000005150000006f000000de0000004d010000ea030000";
/// The same file's `reject dacl-protected-without-present` (`FlagWithoutPresent`).
const DACL_PROTECTED_WITHOUT_PRESENT: &str = "01000090140000003000000000000000000000000105000000000005150000006f000000de0000004d010000e90300000105000000000005150000006f000000de0000004d010000ea030000";
const DSC: [u8; 16] = [0xD5; 16];

fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A SecurityDescriptor `0x41` row of namespace `owner`, keyed `key_id`, its body naming `body_id`.
fn descriptor_row(owner: u8, key_id: [u8; 16], body_id: [u8; 16], canonical: Vec<u8>) -> SourceRow {
    row_of(
        owner,
        0x41,
        |k| {
            k.id(&key_id).unwrap();
        },
        &SecurityDescriptorBody {
            descriptor_id: body_id.to_vec(),
            generation: 1,
            canonical,
        },
    )
}

/// A FolderSecurity `0x40` row of bucket [`BKT`] at prefix `a/`, naming descriptor `d` at generation 1.
fn folder_row(d: [u8; 16]) -> SourceRow {
    row_of(
        A,
        0x40,
        |k| {
            k.id(&BKT).unwrap().esc(b"a/");
        },
        &FolderSecurity {
            descriptor_id: d.to_vec(),
            descriptor_generation: 1,
            guard_generation: 1,
        },
    )
}

/// Stages `rows` (sorted) as restore `R`'s one batch and completes it.
fn stage_and_complete(mem: &Mem, mut rows: Vec<SourceRow>) {
    rows.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
    let batch = frames_of(&rows);
    staged(mem, A, R, 1, 0, &batch).unwrap();
    let report = CompleteReport {
        batches: 1,
        rows: u64::try_from(rows.len()).unwrap(),
        chain: next_chain(&CHAIN_ZERO, &batch_digest(&batch)),
    };
    completed(mem, R, 1, report, &Mutex::new(Vec::new())).unwrap();
}

/// CT-BAK-20 ALLOW (S4.18 T4-3f, ruling Q10): a folder ACL and the canonical descriptor it names (CP-018 accepts it)
/// stage byte-identical beside the namespace rows and verify; the levels are the namespace's.
#[test]
fn ct_bak_20_t43f_allow_acl_pair_stages_and_verifies() {
    let mut rows = namespace_rows();
    rows.push(folder_row(DSC));
    rows.push(descriptor_row(A, DSC, DSC, hex(OWNER_GROUP_DACL)));
    let (mem, s) = staging_restore();
    stage_and_complete(&mem, rows.clone());
    let staged_now = staged_snapshot(&mem);
    for (f, t, v) in &rows {
        assert_eq!(staged_now.get(&staged_at(*f, t)), Some(v));
    }
    let w = verify(&mem, &Seen::default()).unwrap();
    assert_eq!(
        (w.written.state, w.refused),
        (RestoreRecordState::Verified, None)
    );
    assert_eq!(w.levels, vec![expected_level()]);
    assert_eq!(
        record_of(&mem, &s, R).unwrap().state(),
        RestoreRecordState::Verified
    );
    assert_eq!(staged_snapshot(&mem), staged_now);
}

/// CT-BAK-20 DENY (S4.18 T4-3f, ruling Q10; SEAM-14 INV-AUZ-25), nothing staged: a descriptor CP-018's parse refuses
/// (revision 2, a protected flag without its ACL) is `BAK_SCHEMA_UNSUPPORTED`, refused as it is and never repaired; a
/// key naming another descriptor than its body is `BAK_REPOSITORY_INTEGRITY`; a descriptor of another namespace is
/// `BAK_SCOPE_MISMATCH`.
#[test]
fn ct_bak_20_t43f_deny_acl_rows_at_staging() {
    let mut revision2 = hex(OWNER_GROUP_DACL);
    revision2[0] = 2;
    let cases = [
        (
            "revision 2",
            descriptor_row(A, DSC, DSC, revision2),
            nv_stx_errors::bak::BAK_SCHEMA_UNSUPPORTED,
        ),
        (
            "protected without present",
            descriptor_row(A, DSC, DSC, hex(DACL_PROTECTED_WITHOUT_PRESENT)),
            nv_stx_errors::bak::BAK_SCHEMA_UNSUPPORTED,
        ),
        (
            "key and body ids differ",
            descriptor_row(A, DSC, [0xD6; 16], hex(OWNER_GROUP_DACL)),
            nv_stx_errors::bak::BAK_REPOSITORY_INTEGRITY,
        ),
        (
            "another namespace's descriptor",
            descriptor_row(B, DSC, DSC, hex(OWNER_GROUP_DACL)),
            nv_stx_errors::bak::BAK_SCOPE_MISMATCH,
        ),
    ];
    for (what, row, code) in cases {
        let (mem, _) = staging_restore();
        let before = staged_snapshot(&mem);
        let e = staged(&mem, A, R, 1, 0, &frames_of(&[row])).unwrap_err();
        assert_eq!(e.code(), code, "{what}");
        assert_eq!(staged_snapshot(&mem), before, "{what}");
    }
}

/// CT-BAK-28 DENY (S4.18 T4-3f): a folder ACL whose descriptor is not staged stages (pairs are checked at
/// verification) and then fails the restore `BAK_REPOSITORY_INTEGRITY`, `discard_pending`, the head kept.
#[test]
fn ct_bak_28_t43f_deny_folder_without_its_descriptor_fails() {
    let mut rows = namespace_rows();
    rows.push(folder_row(DSC));
    let (mem, s) = staging_restore();
    stage_and_complete(&mem, rows);
    let w = verify(&mem, &Seen::default()).unwrap();
    assert_eq!(w.refused, Some(StageCode::Integrity));
    let r = record_of(&mem, &s, R).unwrap();
    assert_eq!(
        (r.state(), r.failure_code.as_str(), r.discard_pending),
        (RestoreRecordState::Failed, "BAK_REPOSITORY_INTEGRITY", true)
    );
    assert_eq!(head_of(&mem, &s).unwrap().open, Some(vec![R; 16]));
}

// S4.18 T4-3e: the V7 restore reservation, reusing the staging and verify fixtures
#[path = "restore_quota_tests.rs"]
mod quota;
