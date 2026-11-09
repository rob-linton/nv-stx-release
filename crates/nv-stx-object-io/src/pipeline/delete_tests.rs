//! The pilot DELETE (XO ruling R2) over the publication tests' in-memory `MetadataAuthority` double: a PUT is
//! published through the real `publish`, then deleted.

use super::*;

use nv_stx_metadata::authority::{BucketRecordKey, Record, RecordKey};
use nv_stx_metadata::records::policy_state::{BucketRecord, BucketState};
use nv_stx_types::Cbe;

use crate::pipeline::publication::publish;
use crate::pipeline::publication::tests::{
    Case, KEY, Mem, block_on, bucket_ctx, context, head_key, read, seed_fence,
};
use nv_stx_metadata::records::namespace_fence::{FenceState, NamespaceFence};

const GEN_A: u8 = 0x31;
const GEN_B: u8 = 0x32;

fn generation(g: u8) -> InternalGenerationId {
    InternalGenerationId::from_bytes([g; 16]).unwrap()
}

/// The bucket's record, with `versioning`, as the bed seeds it.
fn seed_bucket(md: &Mem, ctx: &RequestContext, versioning: Versioning) {
    let b = bucket_ctx();
    let rec = BucketRecord {
        bucket_id: b.bucket.as_bytes().to_vec(),
        name: b"photos".to_vec(),
        owner_principal: vec![6; 16],
        created_at_ns: 1,
        versioning: versioning as i32,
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

/// Publishes a 5-byte PUT at generation `g` (commit `c`).
fn put(md: &Mem, ctx: &RequestContext, g: u8, c: u8) {
    let case = Case::new(g, c, &[5]);
    block_on(publish(md, &case.req(ctx))).unwrap();
}

fn delete(md: &Mem, ctx: &RequestContext, g: u8) -> Result<DeleteOutcome, NvStxError> {
    delete_withdrawing(md, ctx, g, &[])
}

fn delete_withdrawing(
    md: &Mem,
    ctx: &RequestContext,
    g: u8,
    withdraw: &[(CommitId, InternalGenerationId)],
) -> Result<DeleteOutcome, NvStxError> {
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(delete_current(
        md,
        &DeleteRequest {
            ctx,
            bucket: bucket_ctx().bucket,
            key: &key,
            generation: generation(g),
            commit_id: CommitId::from_bytes([0xD0; 16]).unwrap(),
            handoff_event_id: nv_stx_types::id::OutboxEventId::from_bytes([0x26; 16]).unwrap(),
            now_ns: 1_762_000_000_000_000_000,
            withdraw,
        },
    ))
}

/// The marker row of commit `c` (generation `g`'s given-up PUT), as stored: `None` when absent.
fn marker_row(md: &Mem, ctx: &RequestContext, c: CommitId) -> Option<PublicationMarker> {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let k = MarkerPut::withdrawal_of(
        bucket_ctx().bucket,
        ObjectKey::from_wire_bytes(KEY).unwrap(),
        c,
        generation(GEN_B),
    )
    .key()
    .encode(&scope)
    .unwrap();
    let s = md.0.lock().unwrap();
    s.rows.get(&k).map(|(b, _)| {
        nv_stx_metadata::records::publication::decode_body::<PublicationMarker>(b).unwrap()
    })
}

fn given_up(c: u8, g: u8) -> (CommitId, InternalGenerationId) {
    (CommitId::from_bytes([c; 16]).unwrap(), generation(g))
}

/// S6.23 slice D2-1 (Z′). ALLOW: a DELETE that commits withdraws each given-up PUT of its key in its own transaction:
/// an `Abandoned` marker under that PUT's CommitId, naming its generation, which a later replay reads and never
/// publishes over.
#[test]
fn d2_allow_a_committed_delete_withdraws_the_keys_given_up_puts() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    let commits_before = md.0.lock().unwrap().commits;
    delete_withdrawing(&md, &ctx, GEN_A, &w).unwrap();
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits_before + 1,
        "one transaction"
    );
    for (c, g) in w {
        let m = marker_row(&md, &ctx, c).expect("withdrawn");
        assert_eq!(m.outcome, MarkerOutcome::Abandoned as i32);
        assert_eq!(m.generation, g.as_bytes().to_vec());
        assert_eq!(m.commit_id, c.as_bytes().to_vec());
    }
}

/// S6.23 slice D2-1. DENY: a DELETE that does not commit (another generation is current) withdraws nothing, so an
/// answered PUT is never dropped without a committed DELETE of its key.
#[test]
fn d2_deny_a_refused_delete_withdraws_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B)];
    assert_eq!(
        delete_withdrawing(&md, &ctx, GEN_B, &w).unwrap_err().code(),
        io::IO_PUBLISH_CONFLICT
    );
    assert!(marker_row(&md, &ctx, w[0].0).is_none());
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
}

/// The marker row of given-up commit `w` (its withdrawal), as an earlier DELETE left it: (key, body).
fn settled_row(ctx: &RequestContext, w: (CommitId, InternalGenerationId)) -> (Vec<u8>, Vec<u8>) {
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let m = MarkerPut::withdrawal_of(
        bucket_ctx().bucket,
        ObjectKey::from_wire_bytes(KEY).unwrap(),
        w.0,
        w.1,
    );
    let mut body = Vec::new();
    m.body().encode_body(&mut body).unwrap();
    (m.key().encode(&scope).unwrap(), body)
}

/// S6.23 slice D2-1 (review HIGH on 7873360b2). A given-up commit whose marker already exists (withdrawn by an earlier
/// DELETE, then re-quarantined and noted again by a later start) is settled: it is skipped, its marker is never
/// rewritten (SEAM-03 INV-MD-60), and the DELETE commits, withdrawing the rest of its list.
#[test]
fn d2_an_already_settled_given_up_put_is_skipped_and_the_delete_commits() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    let (k, body) = settled_row(&ctx, w[0]);
    md.0.lock()
        .unwrap()
        .rows
        .insert(k.clone(), (body.clone(), 1));
    delete_withdrawing(&md, &ctx, GEN_A, &w).unwrap();
    assert_eq!(
        md.0.lock().unwrap().rows.get(&k),
        Some(&(body, 1)),
        "never rewritten"
    );
    let m = marker_row(&md, &ctx, w[1].0).expect("the other one withdrawn");
    assert_eq!(m.outcome, MarkerOutcome::Abandoned as i32);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
}

/// S6.23 slice D2-1. DENY (SEAM-03 INV-MD-60): a marker that appears between the DELETE's read and its commit fails
/// that attempt as a whole (expected absent: nothing is overwritten or removed); the retry reads it, skips it and
/// commits.
#[test]
fn d2_a_marker_written_after_the_read_conflicts_and_the_retry_skips_it() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let w = [given_up(0xE1, GEN_B)];
    let (k, body) = settled_row(&ctx, w[0]);
    let first = md.0.lock().unwrap().commits + 1;
    let (hk, hb) = (k.clone(), body.clone());
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == first {
            rows.insert(hk.clone(), (hb.clone(), 1));
        }
    }));
    let commits_before = md.0.lock().unwrap().commits;
    delete_withdrawing(&md, &ctx, GEN_A, &w).unwrap();
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits_before + 2,
        "one conflict, one retry"
    );
    assert_eq!(
        md.0.lock().unwrap().rows.get(&k),
        Some(&(body, 1)),
        "never rewritten"
    );
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
}

fn withdraw_only(
    md: &Mem,
    ctx: &RequestContext,
    bucket: BucketId,
    withdraw: &[(CommitId, InternalGenerationId)],
) -> Result<Withdrawn, NvStxError> {
    let key = ObjectKey::from_wire_bytes(KEY).unwrap();
    block_on(withdraw_given_up_only(
        md,
        &WithdrawRequest {
            ctx,
            bucket,
            key: &key,
            withdraw,
        },
    ))
}

/// S6.23 D2-3 (shape A). ALLOW: the blind DELETE of a key with no head withdraws each given-up PUT in one transaction
/// whose own marker is the first withdrawal (CP-019 needs a marker on a write commit); the bucket's versioning is never
/// read, so a versioned bucket withdraws too.
#[test]
fn d23_allow_a_blind_delete_withdraws_the_keys_given_up_puts() {
    for versioning in [Versioning::Unversioned, Versioning::Enabled] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, versioning);
        let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
        let commits_before = md.0.lock().unwrap().commits;
        let done = withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
        assert_eq!(done.withdrawn, vec![w[0].0, w[1].0]);
        assert_eq!(
            md.0.lock().unwrap().commits,
            commits_before + 1,
            "one transaction"
        );
        for (c, g) in w {
            let m = marker_row(&md, &ctx, c).expect("withdrawn");
            assert_eq!(m.outcome, MarkerOutcome::Abandoned as i32);
            assert_eq!(m.generation, g.as_bytes().to_vec());
            assert_eq!(m.commit_id, c.as_bytes().to_vec());
        }
        assert!(
            read::<ObjectHead>(&md, &ctx, &head_key()).is_none(),
            "no head written"
        );
    }
}

/// S6.23 D2-3 (nv-stx3's #1775 review MED). A key with more given-up commits than one transaction may carry is withdrawn
/// in batches of at most `WITHDRAW_BATCH`, one transaction each, so no transaction nears SEAM-03's 256-mutation bound:
/// 300 commits take five transactions and all are withdrawn.
#[test]
fn d23_many_given_up_puts_are_withdrawn_in_bounded_batches() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w: Vec<(CommitId, InternalGenerationId)> = (0u16..300)
        .map(|i| {
            let mut c = [0xC0; 16];
            c[..2].copy_from_slice(&i.to_be_bytes());
            (CommitId::from_bytes(c).unwrap(), generation(GEN_B))
        })
        .collect();
    assert!(WITHDRAW_BATCH * 2 < usize::from(nv_stx_metadata::authority::MAX_MUTATIONS));
    let commits_before = md.0.lock().unwrap().commits;
    let done = withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert_eq!(done.withdrawn.len(), 300);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits_before + 300usize.div_ceil(WITHDRAW_BATCH),
        "one transaction per batch"
    );
    for (c, _) in &w {
        assert!(marker_row(&md, &ctx, *c).is_some());
    }
}

/// S6.23 D2-3. DENY (SEAM-14 INV-AUZ-68, the owner's condition 2): a blind DELETE never touches a live head. A key
/// whose current version was published after the lb resolved it as absent keeps its head and version; only the
/// given-up record is withdrawn.
#[test]
fn d23_deny_a_blind_delete_never_removes_a_live_head() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let head_before = read::<ObjectHead>(&md, &ctx, &head_key()).expect("a head");
    let w = [given_up(0xE1, GEN_B)];
    withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert_eq!(
        read::<ObjectHead>(&md, &ctx, &head_key()),
        Some(head_before),
        "head untouched"
    );
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    assert!(marker_row(&md, &ctx, w[0].0).is_some());
}

/// S6.23 D2-3. DENY: a refused blind DELETE (the context names another bucket) runs no transaction and withdraws
/// nothing.
#[test]
fn d23_deny_a_refused_blind_delete_withdraws_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w = [given_up(0xE1, GEN_B)];
    let commits_before = md.0.lock().unwrap().commits;
    let other = BucketId::from_bytes([0x5A; 16]).unwrap();
    assert_eq!(
        withdraw_only(&md, &ctx, other, &w).unwrap_err().code(),
        err::ERR_CONCEALED_NOT_FOUND
    );
    assert_eq!(md.0.lock().unwrap().commits, commits_before);
    assert!(marker_row(&md, &ctx, w[0].0).is_none());
}

/// S6.23 D2-3 (nv-stx5's point 2). Every listed commit settled already: nothing is written and no transaction commits,
/// so a re-noted record never makes its key's blind DELETEs conflict.
#[test]
fn d23_all_settled_writes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w = [given_up(0xE1, GEN_B)];
    let (k, body) = settled_row(&ctx, w[0]);
    md.0.lock()
        .unwrap()
        .rows
        .insert(k.clone(), (body.clone(), 1));
    let commits_before = md.0.lock().unwrap().commits;
    let done = withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert!(done.withdrawn.is_empty());
    assert_eq!(md.0.lock().unwrap().commits, commits_before);
    assert_eq!(md.0.lock().unwrap().rows.get(&k), Some(&(body, 1)));
}

/// S6.23 D2-3. DENY (SEAM-03 INV-MD-60): a marker written between the blind DELETE's read and its commit fails that
/// attempt as a whole (the first withdrawal, the transaction's own marker, did not land either); the retry reads it,
/// skips it and commits the rest, never rewriting it.
#[test]
fn d23_a_marker_written_after_the_read_conflicts_and_the_retry_skips_it() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let w = [given_up(0xE1, GEN_B), given_up(0xE2, 0x33)];
    let (k, body) = settled_row(&ctx, w[1]);
    let first = md.0.lock().unwrap().commits + 1;
    let (hk, hb) = (k.clone(), body.clone());
    md.0.lock().unwrap().before_commit = Some(Box::new(move |n, rows| {
        if n == first {
            rows.insert(hk.clone(), (hb.clone(), 1));
        }
    }));
    let commits_before = md.0.lock().unwrap().commits;
    let done = withdraw_only(&md, &ctx, bucket_ctx().bucket, &w).unwrap();
    assert_eq!(done.withdrawn, vec![w[0].0]);
    assert_eq!(
        md.0.lock().unwrap().commits,
        commits_before + 2,
        "one conflict, one retry"
    );
    assert_eq!(
        md.0.lock().unwrap().rows.get(&k),
        Some(&(body, 1)),
        "never rewritten"
    );
    assert!(marker_row(&md, &ctx, w[0].0).is_some());
}

fn version_key(g: u8) -> ObjectVersionKey {
    ObjectVersionKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(g),
    }
}

/// ALLOW (R2): on an unversioned bucket, a DELETE bound to the current generation removes the version, its order row
/// and its release row, and leaves the head with no current version, in one commit carrying the DELETE's own marker.
/// A second DELETE then finds nothing current: `IO_NOT_FOUND`.
#[test]
fn r2_allow_unversioned_delete_of_the_current_generation_removes_it() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_some());
    let rows_before = md.0.lock().unwrap().rows.len();

    let o = delete(&md, &ctx, GEN_A).unwrap();
    assert_eq!(o.generation, generation(GEN_A));
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty() && head.record.null_version.is_empty());
    assert_eq!(head.record.last_version_seq, 1);
    assert_eq!(head.record.last_commit_id, vec![0xD0; 16]);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    {
        let s = md.0.lock().unwrap();
        // version, order and release removed; the head rewritten in place; the DELETE's marker added, and (WP-D0-13
        // task 6) its gc.handoff event, in the partition the PUT's audit event already opened
        assert_eq!(s.rows.len(), rows_before - 3 + 2);
        let m = s.markers.last().unwrap();
        assert_eq!(m.commit_id, vec![0xD0; 16]);
        assert_eq!(m.generation, vec![GEN_A; 16]);
    }
    assert_eq!(
        delete(&md, &ctx, GEN_A).unwrap_err().code(),
        io::IO_NOT_FOUND
    );
}

fn tags_key(g: u8) -> ObjectTagsKey {
    ObjectTagsKey {
        bucket: bucket_ctx().bucket,
        key: ObjectKey::from_wire_bytes(KEY).unwrap(),
        generation: generation(g),
    }
}

/// Writes generation `g`'s ObjectTags `0x15` row directly (one tag), as a tagging write would.
fn seed_tags(md: &Mem, ctx: &RequestContext, g: u8) {
    let body = ObjectTags {
        bucket: bucket_ctx().bucket.as_bytes().to_vec(),
        key: KEY.to_vec(),
        generation: vec![g; 16],
        tags: vec![nv_stx_metadata::records::object_tags::Tag {
            key: b"env".to_vec(),
            value: b"prod".to_vec(),
        }],
    };
    let scope = MetadataScope::from_verified(ctx, ScopePurpose::ObjectIo).unwrap();
    let key = tags_key(g).encode(&scope).unwrap();
    let mut bytes = Vec::new();
    body.encode_body(&mut bytes).unwrap();
    md.0.lock().unwrap().rows.insert(key, (bytes, 1));
}

/// ALLOW (S4.6, nv-stx6's review of #1626/#1644): a DELETE of a tagged version removes its ObjectTags `0x15` row in
/// the same commit as the version, so no tag row outlives its version (backup would copy it). The PUT's own tags are
/// written by `publish`. PRESERVE: another generation's tag row of the same key is left alone; an untagged version's
/// DELETE (the R2 test above, row count unchanged) has nothing extra to remove, the tag row's delete being blind.
#[test]
fn r2_delete_of_a_tagged_version_removes_its_tags_row() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let tagged = Case::new(GEN_A, 0x41, &[5]).with_metadata(crate::pipeline::engine::PutMetadata {
        tags: vec![(b"env".to_vec(), b"prod".to_vec())],
        ..Default::default()
    });
    block_on(publish(&md, &tagged.req(&ctx))).unwrap();
    seed_tags(&md, &ctx, GEN_B);
    assert!(read::<ObjectTags>(&md, &ctx, &tags_key(GEN_A)).is_some());

    delete(&md, &ctx, GEN_A).unwrap();
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_A)).is_none(),
        "the deleted version's tag row is gone"
    );
    assert!(
        read::<ObjectTags>(&md, &ctx, &tags_key(GEN_B)).is_some(),
        "another generation's tag row stays"
    );
}

/// D9 S1.13 (bed run 1): a PUT, then the same key's DELETE, while another key's DELETE in the same bucket is in flight
/// and holds its locks (on the bed, the eight workers' DELETEs after a PD/TiKV restart). The DELETE commits: it locks
/// only its own key's head and version, never the bucket's one record, so it is not refused `IO_PUBLISH_CONFLICT`
/// (503) for a key nobody else touched. The bucket record is still read, so a versioned bucket stays refused.
#[test]
fn r2_put_then_delete_commits_while_another_keys_delete_holds_the_bucket() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    let scope = MetadataScope::from_verified(&ctx, ScopePurpose::ObjectIo).unwrap();
    let bucket = bucket_ctx().bucket;
    let other = ObjectKey::from_wire_bytes(b"another-key").unwrap();
    {
        let mut s = md.0.lock().unwrap();
        // what the other key's in-flight DELETE holds: the bucket record (before this fix) and its own head
        s.held
            .insert(BucketRecordKey { bucket }.encode(&scope).unwrap());
        s.held
            .insert(ObjectHeadKey { bucket, key: other }.encode(&scope).unwrap());
    }
    let o = delete(&md, &ctx, GEN_A).unwrap();
    assert_eq!(o.generation, generation(GEN_A));
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_none());
    // one transaction, one commit: no conflict retry
    assert_eq!(md.0.lock().unwrap().commits, 2);

    // the same held locks on a versioned bucket: still refused, removing nothing
    let ctx = context();
    let md2 = Mem::default();
    seed_bucket(&md2, &ctx, Versioning::Enabled);
    md2.0
        .lock()
        .unwrap()
        .held
        .insert(BucketRecordKey { bucket }.encode(&scope).unwrap());
    assert_eq!(
        delete(&md2, &ctx, GEN_A).unwrap_err().code(),
        err::ERR_UNSUPPORTED
    );
}

/// Review HIGH-1: after an overwrite and a DELETE, the key takes a new PUT. The overwritten version's order row still
/// holds sequence 1, so the head must keep `last_version_seq` (2) for the new PUT to take sequence 3; a deleted head
/// would restart at 1 and conflict on every retry.
#[test]
fn r2_a_put_after_overwrite_and_delete_publishes() {
    const GEN_C: u8 = 0x33;
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    put(&md, &ctx, GEN_B, 0x42);
    delete(&md, &ctx, GEN_B).unwrap();
    put(&md, &ctx, GEN_C, 0x43);
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.current, vec![GEN_C; 16]);
    assert_eq!(head.record.last_version_seq, 3);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_C)).is_some());
}

/// DENY (R2): a DELETE on a versioning-enabled bucket is refused `ERR_UNSUPPORTED` and removes nothing, so no token
/// ever creates a delete marker.
#[test]
fn r2_deny_versioned_bucket_is_unsupported_and_removes_nothing() {
    for v in [Versioning::Enabled, Versioning::Suspended] {
        let ctx = context();
        let md = Mem::default();
        seed_bucket(&md, &ctx, v);
        put(&md, &ctx, GEN_A, 0x41);
        let e = delete(&md, &ctx, GEN_A).unwrap_err();
        assert_eq!(e.code(), err::ERR_UNSUPPORTED, "{v:?}");
        assert!(read::<ObjectHead>(&md, &ctx, &head_key()).is_some());
        assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_A)).is_some());
    }
}

/// DENY (R2): once a later PUT made another generation current, a DELETE bound to the old one is refused
/// `IO_PUBLISH_CONFLICT` (the lb resolves again) and the current version stays.
#[test]
fn r2_deny_generation_moved_is_a_conflict_and_removes_nothing() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    put(&md, &ctx, GEN_A, 0x41);
    put(&md, &ctx, GEN_B, 0x42);
    let e = delete(&md, &ctx, GEN_A).unwrap_err();
    assert_eq!(e.code(), io::IO_PUBLISH_CONFLICT);
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert_eq!(head.record.current, vec![GEN_B; 16]);
    assert!(read::<ObjectVersion>(&md, &ctx, &version_key(GEN_B)).is_some());
}

/// A key with no head (a concurrent DELETE won) is `IO_NOT_FOUND`, never a success for a DELETE that did not happen.
#[test]
fn r2_absent_head_is_not_found() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    let e = delete(&md, &ctx, GEN_A).unwrap_err();
    assert_eq!(e.code(), io::IO_NOT_FOUND);
    assert!(md.0.lock().unwrap().markers.is_empty());
}

/// WP-D0-13 task 5, ALLOW (tenancy): under an Active fence at the admitted epoch the DELETE commits.
#[test]
fn a_delete_commits_under_an_active_fence_at_its_epoch() {
    let ctx = context();
    let md = Mem::default();
    seed_bucket(&md, &ctx, Versioning::Unversioned);
    seed_fence(&md, &ctx, &NamespaceFence::active(1));
    put(&md, &ctx, GEN_A, 0x41);
    delete(&md, &ctx, GEN_A).unwrap();
    let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
    assert!(head.record.current.is_empty());
    // the D36 fold: the PUT and the DELETE read the fence with the BucketRecord, never by a round trip of its own
    assert_eq!(md.0.lock().unwrap().separate_fence_reads, 0);
}

/// WP-D0-13 task 5, DENY (tenancy): a fence that moved to another epoch, or left Active, after the PUT refuses the
/// DELETE with `LK_NAMESPACE_EPOCH_STALE`; the object stays.
#[test]
fn a_delete_is_refused_by_a_stale_or_inactive_fence() {
    let ctx = context();
    let suspended = NamespaceFence {
        fence_state: FenceState::Suspended as i32,
        ..NamespaceFence::active(1)
    };
    for after in [NamespaceFence::active(2), suspended] {
        let md = Mem::default();
        seed_bucket(&md, &ctx, Versioning::Unversioned);
        seed_fence(&md, &ctx, &NamespaceFence::active(1));
        put(&md, &ctx, GEN_A, 0x41);
        seed_fence(&md, &ctx, &after);
        let e = delete(&md, &ctx, GEN_A).unwrap_err();
        assert_eq!(e.code(), nv_stx_errors::lk::LK_NAMESPACE_EPOCH_STALE);
        let head = read::<ObjectHead>(&md, &ctx, &head_key()).unwrap();
        assert_eq!(head.record.current, vec![GEN_A; 16], "the object stays");
    }
}
